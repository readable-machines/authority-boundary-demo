#!/usr/bin/python3 -I
import datetime
import hashlib
import hmac
import json
import os
import secrets
import subprocess
import tempfile
from pathlib import Path

from common import (
    append_chained_jsonl,
    atomic_create_excl,
    atomic_replace,
    fmt_utc,
    has_unsafe_chars,
    parse_json_no_dups,
    parse_utc,
    utc_now,
    write_all,
)

PROP_SCHEMA = "ceak-pro.workstation.proposal.v3"
HANDOFF_SCHEMA = "ceak-pro.workstation.handoff.v1"
MAC_DOMAIN = b"ceak-pro.handoff.v1\x00"
ALLOWED_PROP_KEYS = frozenset({
    "schema", "timestamp_utc", "expires_utc", "nonce", "host_id",
    "target_uid", "sponsor_fpr", "sponsor_subkey_fpr", "cwd",
    "action", "argv", "input_digests",
})
DENY_STATUS = frozenset({"REVKEYSIG", "EXPKEYSIG", "EXPSIG", "BADSIG", "ERRSIG", "NODATA", "UNEXPECTED"})
DENIED_BINARIES = frozenset({
    "sh", "bash", "dash", "zsh", "fish", "ksh", "csh", "tcsh", "ash", "busybox",
    "env", "xargs", "nohup", "setsid", "stdbuf", "timeout", "script",
    "sudo", "su", "pkexec", "doas", "eval", "exec",
})
MAX_FUTURE_SKEW = 30
CAP_TTL_SECONDS = 30


def verify_detached_signature(
    raw_prop: bytes,
    raw_sig: bytes,
    keyring_path: Path,
    expected_primary_fpr: str,
    expected_subkey_fpr: str,
) -> tuple[bool, str]:
    if not keyring_path.is_file():
        return False, f"missing keyring {keyring_path}"
    try:
        sig_text = raw_sig.decode("ascii")
    except UnicodeDecodeError:
        return False, "signature not ASCII-armored detached PGP"
    if not (sig_text.startswith("-----BEGIN PGP SIGNATURE-----\n") or sig_text.startswith("-----BEGIN PGP SIGNATURE-----\r\n")):
        return False, "not a detached PGP signature header"
    if "-----BEGIN PGP SIGNED MESSAGE-----" in sig_text or "-----BEGIN PGP MESSAGE-----" in sig_text:
        return False, "inline/clearsigned message rejected"
    end_marker = "-----END PGP SIGNATURE-----"
    end_idx = sig_text.find(end_marker)
    if end_idx == -1:
        return False, "truncated PGP signature"
    if sig_text[end_idx + len(end_marker):].strip() != "":
        return False, "trailing data after PGP signature block rejected"

    fd, tmp_sig = tempfile.mkstemp(prefix=".sig-", suffix=".asc")
    try:
        os.chmod(tmp_sig, 0o600)
        write_all(fd, raw_sig)
        os.close(fd)
        res = subprocess.run(
            ["/usr/bin/gpgv", "--status-fd", "1", "--keyring", str(keyring_path), "--", tmp_sig, "-"],
            input=raw_prop,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
    finally:
        try:
            os.unlink(tmp_sig)
        except OSError:
            pass

    stderr_txt = res.stderr.decode("utf-8", errors="replace")
    if res.returncode != 0 or "not a detached signature" in stderr_txt.lower():
        return False, f"gpgv failed (rc={res.returncode})"

    goodsig = 0
    validsig = 0
    vfields = None
    for line in res.stdout.decode("utf-8", errors="replace").splitlines():
        parts = line.split()
        if len(parts) < 2 or parts[0] != "[GNUPG:]":
            continue
        code = parts[1]
        if code in DENY_STATUS:
            return False, f"denied gpgv status: {code}"
        if code == "GOODSIG":
            goodsig += 1
        elif code == "VALIDSIG":
            validsig += 1
            vfields = parts

    if goodsig != 1 or validsig != 1 or vfields is None or len(vfields) < 12:
        return False, "unexpected GOODSIG/VALIDSIG count"
    if vfields[2] != expected_subkey_fpr or vfields[10] != "00" or vfields[11] != expected_primary_fpr:
        return False, "key/class mismatch"
    return True, "ok"


def append_rejection(audit_dir: Path, reason: str, manifest_hash: str = "") -> None:
    audit_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    rec = json.dumps({
        "timestamp_utc": fmt_utc(utc_now()),
        "disposition": "REJECTED",
        "reason": reason,
        "manifest_sha256": manifest_hash,
    }, sort_keys=True, separators=(",", ":")) + "\n"
    rej_path = audit_dir / "rejections.jsonl"
    fd = os.open(str(rej_path), os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    try:
        write_all(fd, rec.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)


def authorize_and_issue_capability(
    raw_prop: bytes,
    raw_sig: bytes,
    *,
    audit_dir: Path,
    keyring_path: Path,
    handoff_key: bytes,
    expected_primary_fpr: str,
    expected_subkey_fpr: str,
    expected_host_id: str,
    expected_uid: int,
    expected_gid: int,
) -> tuple[bool, bytes | str, str | None]:
    for sub in ("proposals", "seen", "dispositions"):
        (audit_dir / sub).mkdir(mode=0o700, parents=True, exist_ok=True)

    prop_hash = hashlib.sha256(raw_prop).hexdigest()
    sig_hash = hashlib.sha256(raw_sig).hexdigest()

    ok, sig_reason = verify_detached_signature(
        raw_prop, raw_sig, keyring_path, expected_primary_fpr, expected_subkey_fpr
    )
    if not ok:
        append_rejection(audit_dir, f"signature rejected: {sig_reason}", prop_hash)
        return False, f"DENIED: Signature verification failed ({sig_reason}).", None

    try:
        doc = parse_json_no_dups(raw_prop)
        if set(doc.keys()) != ALLOWED_PROP_KEYS or doc["schema"] != PROP_SCHEMA:
            raise ValueError("schema mismatch")
        if doc["sponsor_fpr"] != expected_primary_fpr or doc["sponsor_subkey_fpr"] != expected_subkey_fpr:
            raise ValueError("sponsor key fingerprint mismatch")
        if doc["host_id"] != expected_host_id:
            raise ValueError("host_id mismatch")
        target_uid = doc["target_uid"]
        if isinstance(target_uid, bool) or not isinstance(target_uid, int) or target_uid != expected_uid or target_uid < 1000:
            raise ValueError(f"forbidden or mismatched target_uid: {target_uid}")
        if not isinstance(doc["nonce"], str) or len(doc["nonce"]) != 32:
            raise ValueError("invalid nonce")
        now = utc_now()
        ts = parse_utc(doc["timestamp_utc"])
        exp = parse_utc(doc["expires_utc"])
        if ts > now + datetime.timedelta(seconds=MAX_FUTURE_SKEW) or now > exp:
            raise ValueError("manifest expired or clock-skewed")

        argv = doc["argv"]
        cwd = doc["cwd"]
        action = doc["action"]
        input_digests = doc["input_digests"]
        if not isinstance(argv, list) or not argv or not all(isinstance(x, str) and x and not has_unsafe_chars(x) for x in argv):
            raise ValueError("invalid argv")
        if not os.path.isabs(argv[0]):
            raise ValueError("argv[0] must be absolute")
        base = os.path.basename(argv[0])
        real_base = os.path.basename(os.path.realpath(argv[0])) if os.path.exists(argv[0]) else base
        if base in DENIED_BINARIES or real_base in DENIED_BINARIES:
            raise ValueError(f"shell/wrapper binary forbidden: {argv[0]}")
        if not isinstance(cwd, str) or not os.path.isabs(cwd) or has_unsafe_chars(cwd):
            raise ValueError("invalid cwd")
        if not isinstance(action, str) or not action or has_unsafe_chars(action):
            raise ValueError("invalid action")
        if not isinstance(input_digests, list):
            raise ValueError("invalid input_digests")
        for item in input_digests:
            if not isinstance(item, dict) or set(item.keys()) != {"path", "algorithm", "digest"}:
                raise ValueError("malformed input_digests item")
            if item["algorithm"] != "sha256" or not os.path.isabs(item["path"]) or len(item["digest"]) != 64:
                raise ValueError("invalid input_digests values")
            if item["path"] not in argv[1:]:
                raise ValueError("bound file path does not match any argv argument")
    except Exception as exc:
        append_rejection(audit_dir, f"schema validation failed: {exc}", prop_hash)
        return False, f"DENIED: Invalid manifest ({exc}).", None

    lock_file = audit_dir / "seen" / f"{prop_hash}.lock"
    disp_file = audit_dir / "dispositions" / f"{prop_hash}.disposition.txt"
    prop_file = audit_dir / "proposals" / f"{prop_hash}.proposal.json"
    sig_file = audit_dir / "proposals" / f"{prop_hash}.proposal.json.asc"
    request_id = secrets.token_hex(16)

    try:
        atomic_create_excl(lock_file, f"{fmt_utc(utc_now())} {request_id}\n".encode("utf-8"), mode=0o600)
    except FileExistsError:
        append_rejection(audit_dir, "REPLAY_DETECTED", prop_hash)
        return False, f"DENIED: REPLAY_DETECTED (manifest {prop_hash[:12]} already authorized).", None

    atomic_create_excl(prop_file, raw_prop, mode=0o600)
    atomic_create_excl(sig_file, raw_sig, mode=0o600)
    auth_header = (
        f"State: EXECUTION_AUTHORIZED\n"
        f"Request-ID: {request_id}\n"
        f"Manifest-SHA256: {prop_hash}\n"
        f"Authorized-UTC: {fmt_utc(utc_now())}\n"
    )
    atomic_create_excl(disp_file, auth_header.encode("utf-8"), mode=0o600)
    ledger_tip = append_chained_jsonl(audit_dir, "ledger.jsonl", "ledger.lock", {
        "event": "EXECUTION_AUTHORIZED",
        "request_id": request_id,
        "proposal_sha256": prop_hash,
        "approval_sig_sha256": sig_hash,
        "target_uid": target_uid,
        "executable": doc["argv"][0],
    })

    cap_now = utc_now()
    argv_sha = hashlib.sha256(json.dumps(doc["argv"], separators=(",", ":")).encode("utf-8")).hexdigest()
    capability = {
        "schema": HANDOFF_SCHEMA,
        "state": "EXECUTION_AUTHORIZED",
        "request_id": request_id,
        "proposal_sha256": prop_hash,
        "approval_subkey_fpr": expected_subkey_fpr,
        "approval_sig_sha256": sig_hash,
        "plane_b_ledger_tip": ledger_tip,
        "executable": doc["argv"][0],
        "argv": doc["argv"],
        "argv_sha256": argv_sha,
        "cwd": doc["cwd"],
        "input_digests": doc["input_digests"],
        "target_uid": target_uid,
        "target_gid": expected_gid,
        "host_id": expected_host_id,
        "nonce": secrets.token_hex(16),
        "issued_utc": fmt_utc(cap_now),
        "expires_utc": fmt_utc(cap_now + datetime.timedelta(seconds=CAP_TTL_SECONDS)),
    }
    canonical_cap = json.dumps(capability, sort_keys=True, separators=(",", ":")).encode("utf-8")
    mac_hex = hmac.new(handoff_key, MAC_DOMAIN + canonical_cap, hashlib.sha256).hexdigest()
    envelope = (json.dumps({"capability": capability, "mac_hex": mac_hex}, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    return True, envelope, prop_hash


def record_plane_b_outcome(audit_dir: Path, prop_hash: str, request_id: str, rc: int) -> None:
    disp_file = audit_dir / "dispositions" / f"{prop_hash}.disposition.txt"
    prior = disp_file.read_text(encoding="utf-8")
    disposition = "APPLIED" if rc == 0 else ("INDETERMINATE" if rc >= 128 else "FAULTED")
    atomic_replace(
        disp_file,
        (prior + f"Disposition: {disposition}\nExit-Code: {rc}\nCompleted-UTC: {fmt_utc(utc_now())}\n").encode("utf-8"),
    )
    append_chained_jsonl(audit_dir, "ledger.jsonl", "ledger.lock", {
        "event": disposition,
        "request_id": request_id,
        "proposal_sha256": prop_hash,
        "exit_code": rc,
    })
