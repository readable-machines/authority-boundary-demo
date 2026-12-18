#!/usr/bin/python3 -I
import datetime
import hashlib
import hmac
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from common import (
    append_chained_jsonl,
    atomic_create_excl,
    has_unsafe_chars,
    is_hex,
    open_and_hash_regular,
    parse_json_no_dups,
    parse_utc,
    read_regular_bounded,
    utc_now,
)
from policy import validate_command_policy

SCHEMA_ID = "ceak-pro.workstation.handoff.v2"
MAC_DOMAIN = b"ceak-pro.handoff.v2\x00"
MAX_BOUND_BYTES = 16 * 1024 * 1024
MAX_EXEC_BYTES = 128 * 1024 * 1024
MAX_TTL_SECONDS = 35
MAX_FUTURE_SKEW = 5
CAP_KEYS = frozenset({
    "schema", "state", "request_id", "proposal_sha256", "approval_subkey_fpr",
    "approval_sig_sha256", "plane_b_ledger_tip", "executable", "executable_sha256",
    "argv", "argv_sha256", "cwd", "input_digests", "target_uid", "target_gid",
    "host_id", "nonce", "issued_utc", "expires_utc",
})


def execute_capability(
    raw_envelope: bytes,
    *,
    handoff_key: bytes,
    state_dir: Path,
    stage_root: Path,
    expected_subkey_fpr: str,
    expected_host_id: str,
    skip_mac_check_for_break_test: bool = False,
) -> tuple[int, str]:
    try:
        env_doc = parse_json_no_dups(raw_envelope)
        if set(env_doc.keys()) != {"capability", "mac_hex"}:
            raise ValueError("invalid envelope keys")
        cap = env_doc["capability"]
        mac_hex = env_doc["mac_hex"]
        if not isinstance(cap, dict) or set(cap.keys()) != CAP_KEYS or not is_hex(mac_hex, 64):
            raise ValueError("invalid capability schema or MAC format")
    except Exception as exc:
        return 1, f"PLANE_C_DENIED: malformed envelope ({exc})."

    if not skip_mac_check_for_break_test:
        canonical_cap = json.dumps(cap, sort_keys=True, separators=(",", ":")).encode("utf-8")
        expected_mac = hmac.new(handoff_key, MAC_DOMAIN + canonical_cap, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected_mac, mac_hex):
            return 1, "PLANE_C_DENIED: forged or tampered capability MAC."

    try:
        if cap["schema"] != SCHEMA_ID or cap["state"] != "EXECUTION_AUTHORIZED":
            raise ValueError("invalid schema or state")
        if not is_hex(cap["request_id"], 32) or not is_hex(cap["nonce"], 32):
            raise ValueError("invalid request_id or nonce")
        for hf in ("proposal_sha256", "approval_sig_sha256", "plane_b_ledger_tip", "executable_sha256", "argv_sha256"):
            if not is_hex(cap[hf], 64):
                raise ValueError(f"invalid hex hash field {hf}")
        if cap["approval_subkey_fpr"] != expected_subkey_fpr:
            raise ValueError("approval_subkey_fpr mismatch")
        if cap["host_id"] != expected_host_id:
            raise ValueError("host_id mismatch")

        now = utc_now()
        issued = parse_utc(cap["issued_utc"])
        expires = parse_utc(cap["expires_utc"])
        if issued > now + datetime.timedelta(seconds=MAX_FUTURE_SKEW):
            raise ValueError("capability issued in future")
        if now > expires or (expires - issued).total_seconds() > MAX_TTL_SECONDS or expires <= issued:
            raise ValueError("capability expired or invalid TTL")

        target_uid = cap["target_uid"]
        target_gid = cap["target_gid"]
        if not isinstance(target_uid, int) or isinstance(target_uid, bool) or target_uid < 1000:
            raise ValueError(f"forbidden target_uid: {target_uid}")
        if not isinstance(target_gid, int) or isinstance(target_gid, bool) or target_gid < 1000:
            raise ValueError(f"forbidden target_gid: {target_gid}")

        privileged_drop = os.geteuid() == 0
        if not privileged_drop and (target_uid != os.getuid() or target_gid != os.getgid()):
            raise ValueError(f"single-UID demo requires target_uid/gid match caller ({os.getuid()}:{os.getgid()})")

        exe = cap["executable"]
        argv = cap["argv"]
        cwd = cap["cwd"]
        input_digests = cap["input_digests"]
        if not isinstance(exe, str) or not os.path.isabs(exe) or has_unsafe_chars(exe):
            raise ValueError("invalid executable")
        if not isinstance(argv, list) or not argv or argv[0] != exe or not all(isinstance(x, str) and x and not has_unsafe_chars(x) for x in argv):
            raise ValueError("invalid argv")
        actual_argv_hash = hashlib.sha256(json.dumps(argv, separators=(",", ":")).encode("utf-8")).hexdigest()
        if actual_argv_hash != cap["argv_sha256"]:
            raise ValueError("argv_sha256 mismatch")
        if not isinstance(cwd, str) or not os.path.isabs(cwd) or has_unsafe_chars(cwd):
            raise ValueError("invalid cwd")
        if not isinstance(input_digests, list):
            raise ValueError("invalid input_digests")

        bound_paths: list[str] = []
        for item in input_digests:
            if not isinstance(item, dict) or set(item.keys()) != {"path", "algorithm", "digest"}:
                raise ValueError("malformed input_digests item")
            if item["algorithm"] != "sha256" or not os.path.isabs(item["path"]) or not is_hex(item["digest"], 64):
                raise ValueError("invalid input_digests values")
            bound_paths.append(item["path"])

        validate_command_policy(argv, bound_paths)
    except Exception as exc:
        return 1, f"PLANE_C_DENIED: {exc}"

    exec_fd: int | None = None
    stage_dir: Path | None = None
    exec_argv = list(argv)
    try:
        try:
            exec_fd, actual_exec_sha, _ = open_and_hash_regular(Path(exe), MAX_EXEC_BYTES)
        except Exception as exc:
            return 1, f"PLANE_C_DENIED: cannot open canonical executable ({exc})."
        if actual_exec_sha != cap["executable_sha256"]:
            return 1, f"PLANE_C_DENIED: Executable digest mismatch ({exe})."

        if input_digests:
            stage_root.mkdir(mode=0o700, parents=True, exist_ok=True)
            stage_dir = Path(tempfile.mkdtemp(prefix=f"req-{cap['request_id'][:12]}-", dir=str(stage_root)))
            path_map = {}
            for idx, item in enumerate(input_digests):
                orig_path = Path(item["path"])
                data, mode = read_regular_bounded(orig_path, MAX_BOUND_BYTES)
                actual = hashlib.sha256(data).hexdigest()
                if actual != item["digest"]:
                    return 1, f"PLANE_C_DENIED: Bound file modified ({orig_path})."
                staged_file = stage_dir / f"{idx}_{orig_path.name}"
                atomic_create_excl(staged_file, data, mode=(0o500 if (mode & 0o111) else 0o400))
                if privileged_drop:
                    os.chown(staged_file, target_uid, target_gid)
                path_map[str(orig_path)] = str(staged_file)
            if privileged_drop:
                os.chown(stage_dir, target_uid, target_gid)
            os.chmod(stage_dir, 0o500)
            exec_argv = [path_map.get(a, a) for a in argv]

        seen_dir = state_dir / "seen-tokens"
        seen_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        token_lock = seen_dir / f"{cap['request_id']}.lock"
        try:
            atomic_create_excl(token_lock, f"{cap['proposal_sha256']}\n".encode("utf-8"), mode=0o600)
        except FileExistsError:
            return 1, f"PLANE_C_DENIED: CAPABILITY_REPLAY ({cap['request_id'][:12]})."

        exec_mode = "uid_dropped" if privileged_drop else "single_uid_demo"
        append_chained_jsonl(state_dir, "checkpoints.jsonl", "checkpoints.lock", {
            "event": "CAPABILITY_AUTHORIZED",
            "request_id": cap["request_id"],
            "proposal_sha256": cap["proposal_sha256"],
            "plane_b_ledger_tip": cap["plane_b_ledger_tip"],
            "target_uid": target_uid,
            "executable": exe,
            "executable_sha256": cap["executable_sha256"],
            "execution_mode": exec_mode,
        })

        clean_env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}
        run_kwargs: dict = {
            "cwd": cwd,
            "env": clean_env,
            "shell": False,
            "check": False,
            "executable": f"/proc/self/fd/{exec_fd}",
            "pass_fds": (exec_fd,),
        }
        if privileged_drop:
            run_kwargs["user"] = target_uid
            run_kwargs["group"] = target_gid
            run_kwargs["extra_groups"] = []

        proc = subprocess.run(exec_argv, **run_kwargs)
        rc = proc.returncode
        term_event = "CAPABILITY_APPLIED" if rc == 0 else ("CAPABILITY_INDETERMINATE" if (rc < 0 or rc >= 128) else "CAPABILITY_FAULTED")
        append_chained_jsonl(state_dir, "checkpoints.jsonl", "checkpoints.lock", {
            "event": term_event,
            "request_id": cap["request_id"],
            "proposal_sha256": cap["proposal_sha256"],
            "exit_code": rc,
        })
        return rc, "ok"
    finally:
        if exec_fd is not None:
            try:
                os.close(exec_fd)
            except OSError:
                pass
        if stage_dir is not None and stage_dir.exists():
            try:
                os.chmod(stage_dir, 0o700)
                shutil.rmtree(stage_dir)
            except OSError:
                pass
