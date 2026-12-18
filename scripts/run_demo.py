#!/usr/bin/python3 -I
import datetime
import hashlib
import hmac
import hmac
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from audit_check import reconcile
from common import fmt_utc, utc_now
from plane_a_seam import validate_proposal_json
from plane_b_verify import authorize_and_issue_capability, record_plane_b_outcome
from plane_c_exec import MAC_DOMAIN, execute_capability

PYTHON_BIN = os.path.realpath(sys.executable)


def make_ephemeral_gpg_key(gnupg_home: Path) -> tuple[str, str, Path]:
    os.chmod(gnupg_home, 0o700)
    batch = gnupg_home / "gen.batch"
    batch.write_text(
        "Key-Type: eddsa\nKey-Curve: ed25519\nKey-Usage: cert\n"
        "Subkey-Type: eddsa\nSubkey-Curve: ed25519\nSubkey-Usage: sign\n"
        "Name-Real: Demo Sponsor\nName-Email: demo-sponsor@example.invalid\n"
        "Expire-Date: 1d\n%no-protection\n%commit\n",
        encoding="utf-8",
    )
    subprocess.run(["/usr/bin/gpg", "--homedir", str(gnupg_home), "--batch", "--gen-key", str(batch)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    colons = subprocess.run(
        ["/usr/bin/gpg", "--homedir", str(gnupg_home), "--list-secret-keys", "--with-colons"],
        check=True, capture_output=True, text=True,
    ).stdout
    fprs = [ln.split(":")[9] for ln in colons.splitlines() if ln.startswith("fpr:")]
    primary_fpr, subkey_fpr = fprs[0], fprs[1]
    keyring = gnupg_home / "sponsor.gpg"
    pub = subprocess.run(["/usr/bin/gpg", "--homedir", str(gnupg_home), "--export", primary_fpr], check=True, capture_output=True).stdout
    keyring.write_bytes(pub)
    return primary_fpr, subkey_fpr, keyring


def sign_proposal(
    gnupg_home: Path,
    subkey_fpr: str,
    primary_fpr: str,
    host_id: str,
    action: str,
    argv: list[str],
    bind_files: list[str],
    cwd: str,
    *,
    target_uid: int | None = None,
) -> tuple[bytes, bytes, str]:
    now = utc_now()
    digests = []
    for bf in bind_files:
        digests.append({"path": bf, "algorithm": "sha256", "digest": hashlib.sha256(Path(bf).read_bytes()).hexdigest()})
    exec_sha = hashlib.sha256(Path(argv[0]).read_bytes()).hexdigest()
    prop = {
        "schema": "ceak-pro.workstation.proposal.v4",
        "timestamp_utc": fmt_utc(now),
        "expires_utc": fmt_utc(now + datetime.timedelta(seconds=120)),
        "nonce": secrets.token_hex(16),
        "host_id": host_id,
        "target_uid": max(os.getuid(), 1000) if target_uid is None else target_uid,
        "sponsor_fpr": primary_fpr,
        "sponsor_subkey_fpr": subkey_fpr,
        "cwd": cwd,
        "action": action,
        "executable_sha256": exec_sha,
        "argv": argv,
        "input_digests": digests,
    }
    raw_prop = (json.dumps(prop, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    sig = subprocess.run(
        ["/usr/bin/gpg", "--homedir", str(gnupg_home), "--batch", "--local-user", f"{subkey_fpr}!", "--detach-sign", "--armor"],
        input=raw_prop, check=True, capture_output=True,
    ).stdout
    return raw_prop, sig, hashlib.sha256(raw_prop).hexdigest()


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="authority-boundary-demo-"))
    results = []
    try:
        gnupg = work / "gnupg"
        pb_dir = work / "plane-b-audit"
        pc_dir = work / "plane-c-state"
        stage_root = work / "plane-c-stage"
        ws = work / "workspace"
        for d in (gnupg, pb_dir, pc_dir, stage_root, ws):
            d.mkdir(mode=0o700)

        primary_fpr, subkey_fpr, keyring = make_ephemeral_gpg_key(gnupg)
        handoff_key = secrets.token_bytes(32)
        host_id = "demo-host-" + secrets.token_hex(8)
        eff_uid = max(os.getuid(), 1000)
        eff_gid = max(os.getgid(), 1000)

        py_ok = ws / "emit_ok.py"
        py_ok.write_text(f"from pathlib import Path\nPath({str(ws / 'out.txt')!r}).write_text('APPLIED_OK\\n')\n", encoding="utf-8")
        py_fail = ws / "fail_42.py"
        py_fail.write_text("import sys\nsys.exit(42)\n", encoding="utf-8")

        def record(name: str, ok: bool, detail: str) -> None:
            results.append((name, ok, detail))
            print(f"[{'PASS' if ok else 'FAIL'}] {name}: {detail}")

        # 1. Plane A seam rejections (shells, -c, combined -Ic, unbound python, BiDi)
        for tid, bad_json in [
            ("SEAM-01 bash -c", '{"action":"x","argv":["/bin/bash","-c","id"],"bind_files":[]}'),
            ("SEAM-02 python3 -c", json.dumps({"action": "x", "argv": [PYTHON_BIN, "-c", "print(1)"], "bind_files": []})),
            ("SEAM-03 unbound python", json.dumps({"action": "x", "argv": [PYTHON_BIN, str(py_ok)], "bind_files": []})),
            ("SEAM-04 BiDi spoof", '{"action":"Safe\\u202eevil","argv":["/usr/bin/true"],"bind_files":[]}'),
            ("SEAM-05 combined -Ic", json.dumps({"action": "x", "argv": [PYTHON_BIN, "-Ic", "print(1)"], "bind_files": []})),
            ("SEAM-06 module -m", json.dumps({"action": "x", "argv": [PYTHON_BIN, "-m", "http.server", str(py_ok)], "bind_files": [str(py_ok)]})),
            ("SEAM-06 module -m", json.dumps({"action": "x", "argv": [PYTHON_BIN, "-m", "http.server", str(py_ok)], "bind_files": [str(py_ok)]})),
        ]:
            try:
                validate_proposal_json(bad_json)
                record(tid, False, "unexpectedly accepted")
            except ValueError as exc:
                record(tid, True, str(exc))

        # 2. Live APPLIED end-to-end routed through Plane A -> Plane B -> Plane C
        raw_pa_ok = json.dumps({"action": "Emit artifact", "argv": [PYTHON_BIN, str(py_ok)], "bind_files": [str(py_ok)]})
        act_ok, argv_ok, binds_ok = validate_proposal_json(raw_pa_ok)
        raw_p, raw_s, ph = sign_proposal(gnupg, subkey_fpr, primary_fpr, host_id, act_ok, argv_ok, binds_ok, str(ws))
        ok, env_or_err, _ = authorize_and_issue_capability(raw_p, raw_s, audit_dir=pb_dir, keyring_path=keyring, handoff_key=handoff_key, expected_primary_fpr=primary_fpr, expected_subkey_fpr=subkey_fpr, expected_host_id=host_id, expected_uid=eff_uid, expected_gid=eff_gid)
        assert ok and isinstance(env_or_err, bytes), env_or_err
        cap_obj = json.loads(env_or_err)["capability"]
        rc, msg = execute_capability(env_or_err, handoff_key=handoff_key, state_dir=pc_dir, stage_root=stage_root, expected_subkey_fpr=subkey_fpr, expected_host_id=host_id)
        record_plane_b_outcome(pb_dir, ph, cap_obj["request_id"], rc)
        record("DEMO-APPLIED", rc == 0 and (ws / "out.txt").read_text().strip() == "APPLIED_OK", f"rc={rc}, msg={msg}")

        # 3. Live FAULTED (exit 42) routed through Plane A -> Plane B -> Plane C
        raw_pa_fail = json.dumps({"action": "Fault 42", "argv": [PYTHON_BIN, str(py_fail)], "bind_files": [str(py_fail)]})
        act_f, argv_f, binds_f = validate_proposal_json(raw_pa_fail)
        raw_p2, raw_s2, ph2 = sign_proposal(gnupg, subkey_fpr, primary_fpr, host_id, act_f, argv_f, binds_f, str(ws))
        ok2, env2, _ = authorize_and_issue_capability(raw_p2, raw_s2, audit_dir=pb_dir, keyring_path=keyring, handoff_key=handoff_key, expected_primary_fpr=primary_fpr, expected_subkey_fpr=subkey_fpr, expected_host_id=host_id, expected_uid=eff_uid, expected_gid=eff_gid)
        assert ok2 and isinstance(env2, bytes), env2
        cap2 = json.loads(env2)["capability"]
        rc2, _ = execute_capability(env2, handoff_key=handoff_key, state_dir=pc_dir, stage_root=stage_root, expected_subkey_fpr=subkey_fpr, expected_host_id=host_id)
        record_plane_b_outcome(pb_dir, ph2, cap2["request_id"], rc2)
        record("DEMO-FAULTED", rc2 == 42, f"rc={rc2}")

        # 4. Negative controls: tamper, clearsign bypass, replay, forged MAC, Plane B bypass, executable swap, UID mismatch
        ok_t, msg_t, _ = authorize_and_issue_capability(raw_p.replace(b"Emit artifact", b"Evil artifact"), raw_s, audit_dir=pb_dir, keyring_path=keyring, handoff_key=handoff_key, expected_primary_fpr=primary_fpr, expected_subkey_fpr=subkey_fpr, expected_host_id=host_id, expected_uid=eff_uid, expected_gid=eff_gid)
        record("NEG-01 manifest tamper", not ok_t, str(msg_t))

        clearsig = b"-----BEGIN PGP SIGNED MESSAGE-----\n\nfake\n-----BEGIN PGP SIGNATURE-----\nAAA\n-----END PGP SIGNATURE-----\n"
        ok_cs, msg_cs, _ = authorize_and_issue_capability(raw_p, clearsig, audit_dir=pb_dir, keyring_path=keyring, handoff_key=handoff_key, expected_primary_fpr=primary_fpr, expected_subkey_fpr=subkey_fpr, expected_host_id=host_id, expected_uid=eff_uid, expected_gid=eff_gid)
        record("NEG-02 clearsigned bypass", not ok_cs, str(msg_cs))

        ok_rp, msg_rp, _ = authorize_and_issue_capability(raw_p, raw_s, audit_dir=pb_dir, keyring_path=keyring, handoff_key=handoff_key, expected_primary_fpr=primary_fpr, expected_subkey_fpr=subkey_fpr, expected_host_id=host_id, expected_uid=eff_uid, expected_gid=eff_gid)
        record("NEG-03 proposal replay", not ok_rp and "REPLAY_DETECTED" in str(msg_rp), str(msg_rp))

        rc_cr, msg_cr = execute_capability(env_or_err, handoff_key=handoff_key, state_dir=pc_dir, stage_root=stage_root, expected_subkey_fpr=subkey_fpr, expected_host_id=host_id)
        record("NEG-04 capability replay", rc_cr == 1 and "CAPABILITY_REPLAY" in msg_cr, msg_cr)

        forged_doc = json.loads(env_or_err)
        forged_doc["mac_hex"] = ("0" if forged_doc["mac_hex"][0] != "0" else "1") + forged_doc["mac_hex"][1:]
        rc_fm, msg_fm = execute_capability(json.dumps(forged_doc).encode("utf-8"), handoff_key=handoff_key, state_dir=pc_dir, stage_root=stage_root, expected_subkey_fpr=subkey_fpr, expected_host_id=host_id)
        record("NEG-05 forged capability MAC", rc_fm == 1 and "forged or tampered" in msg_fm, msg_fm)

        # NEG-06: validly signed python3 -c proposal bypassing Plane A must be rejected independently by Plane B
        raw_pb_bypass, raw_sb_bypass, _ = sign_proposal(gnupg, subkey_fpr, primary_fpr, host_id, "Bypass Plane A", [PYTHON_BIN, "-c", "print(1)"], [], str(ws))
        ok_byp, msg_byp, _ = authorize_and_issue_capability(raw_pb_bypass, raw_sb_bypass, audit_dir=pb_dir, keyring_path=keyring, handoff_key=handoff_key, expected_primary_fpr=primary_fpr, expected_subkey_fpr=subkey_fpr, expected_host_id=host_id, expected_uid=eff_uid, expected_gid=eff_gid)
        record("NEG-06 plane-b rejects signed python -c", not ok_byp and "inline interpreter flag" in str(msg_byp), str(msg_byp))

        # NEG-07: post-authorization executable swap caught by Plane C executable_sha256 check (isolated pb/pc dirs)
        iso_pb = work / "iso-pb"
        iso_pc = work / "iso-pc"
        shutil.copytree(pb_dir, iso_pb)
        shutil.copytree(pc_dir, iso_pc)
        swapped_bin = ws / "custom_tool"
        swapped_bin.write_bytes(b"#!/bin/sh\nexit 0\n")
        raw_p_sw, raw_s_sw, _ = sign_proposal(gnupg, subkey_fpr, primary_fpr, host_id, "Run pinned binary", [str(swapped_bin)], [], str(ws))
        ok_sw, env_sw, _ = authorize_and_issue_capability(raw_p_sw, raw_s_sw, audit_dir=iso_pb, keyring_path=keyring, handoff_key=handoff_key, expected_primary_fpr=primary_fpr, expected_subkey_fpr=subkey_fpr, expected_host_id=host_id, expected_uid=eff_uid, expected_gid=eff_gid)
        assert ok_sw and isinstance(env_sw, bytes), env_sw
        swapped_bin.write_bytes(b"TAMPERED_BINARY_BYTES\n")
        rc_sw, msg_sw = execute_capability(env_sw, handoff_key=handoff_key, state_dir=iso_pc, stage_root=stage_root, expected_subkey_fpr=subkey_fpr, expected_host_id=host_id)
        record("NEG-07 post-signing executable swap caught", rc_sw == 1 and "Executable digest mismatch" in msg_sw, msg_sw)

        # NEG-08: mismatched target_uid rejected by Plane C (validly signed/MAC'd for wrong UID)
        other_uid = eff_uid + 1
        raw_p_uid, raw_s_uid, _ = sign_proposal(gnupg, subkey_fpr, primary_fpr, host_id, "Wrong UID", [PYTHON_BIN, str(py_ok)], [str(py_ok)], str(ws), target_uid=other_uid)
        ok_uid, env_uid, _ = authorize_and_issue_capability(raw_p_uid, raw_s_uid, audit_dir=iso_pb, keyring_path=keyring, handoff_key=handoff_key, expected_primary_fpr=primary_fpr, expected_subkey_fpr=subkey_fpr, expected_host_id=host_id, expected_uid=other_uid, expected_gid=eff_gid)
        assert ok_uid and isinstance(env_uid, bytes), env_uid
        rc_uid, msg_uid = execute_capability(env_uid, handoff_key=handoff_key, state_dir=iso_pc, stage_root=stage_root, expected_subkey_fpr=subkey_fpr, expected_host_id=host_id)
        record("NEG-08 uid mismatch rejected", rc_uid == 1 and "PLANE_C_DENIED" in msg_uid, msg_uid)

        # 5. Clean three-way reconciliation verification on untampered Plane B + Plane C state
        ok_clean, counts_clean, issues_clean = reconcile(pb_dir, pc_dir)
        record(
            "DEMO-RECONCILE-CLEAN",
            ok_clean and counts_clean["APPLIED"] == 1 and counts_clean["FAULTED"] == 1 and counts_clean["REJECTED"] == 4,
            f"counts={counts_clean}, issues={issues_clean}",
        )

        # 6. Purposeful-Break Witness in an isolated Plane C copy so clean chain state stays unpolluted
        brk_pc = work / "brk-pc"
        shutil.copytree(pc_dir, brk_pc)
        forged_fresh = json.loads(env_or_err)
        forged_fresh["capability"]["request_id"] = secrets.token_hex(16)
        rc_brk, _ = execute_capability(
            json.dumps(forged_fresh).encode("utf-8"),
            handoff_key=handoff_key,
            state_dir=brk_pc,
            stage_root=stage_root,
            expected_subkey_fpr=subkey_fpr,
            expected_host_id=host_id,
            skip_mac_check_for_break_test=True,
        )
        record("WITNESS-PURPOSEFUL-BREAK", rc_brk == 0, "disabling MAC guard turns test Red as expected (non-vacuous)")

        # 7. Cross-plane ledger rewrite tamper test (on isolated copies)
        sim_pb = work / "sim-pb"
        sim_pc = work / "sim-pc"
        shutil.copytree(pb_dir, sim_pb)
        shutil.copytree(pc_dir, sim_pc)
        entries = [json.loads(ln) for ln in (sim_pb / "ledger.jsonl").read_text().splitlines() if ln.strip()]
        entries[0]["executable"] = "/usr/bin/forged"
        prev = "0" * 64
        rebuilt = []
        for idx, e in enumerate(entries, 1):
            b = {k: v for k, v in e.items() if k != "entry_hash"}
            b["seq"] = idx
            b["prev_hash"] = prev
            b["entry_hash"] = hashlib.sha256(json.dumps(b, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            prev = b["entry_hash"]
            rebuilt.append(json.dumps(b, sort_keys=True, separators=(",", ":")))
        (sim_pb / "ledger.jsonl").write_text("\n".join(rebuilt) + "\n")
        ok_tamper, _, issues_t = reconcile(sim_pb, sim_pc)
        record("NEG-09 cross-plane ledger rewrite caught", (not ok_tamper) and any("CROSS-PLANE TAMPER" in i for i in issues_t), str(issues_t[0] if issues_t else "none"))

        # 8. Fail-closed missing ledger check
        miss_pb = work / "miss-pb"
        shutil.copytree(pb_dir, miss_pb)
        (miss_pb / "ledger.jsonl").unlink()
        ok_miss, _, issues_m = reconcile(miss_pb, pc_dir)
        record("NEG-10 missing ledger fail-closed", (not ok_miss) and any("missing required log file" in i for i in issues_m), str(issues_m[0] if issues_m else "none"))

        # NEG-11: Plane C independently enforces policy even on a MAC-valid capability carrying python -c
        now_d = utc_now()
        bad_argv = [PYTHON_BIN, "-c", "print(1)"]
        direct_cap = {
            "schema": "ceak-pro.workstation.handoff.v2",
            "state": "EXECUTION_AUTHORIZED",
            "request_id": secrets.token_hex(16),
            "proposal_sha256": "a" * 64,
            "approval_subkey_fpr": subkey_fpr,
            "approval_sig_sha256": "b" * 64,
            "plane_b_ledger_tip": "c" * 64,
            "executable": PYTHON_BIN,
            "executable_sha256": hashlib.sha256(Path(PYTHON_BIN).read_bytes()).hexdigest(),
            "argv": bad_argv,
            "argv_sha256": hashlib.sha256(json.dumps(bad_argv, separators=(",", ":")).encode("utf-8")).hexdigest(),
            "cwd": str(ws),
            "input_digests": [],
            "target_uid": eff_uid,
            "target_gid": eff_gid,
            "host_id": host_id,
            "nonce": secrets.token_hex(16),
            "issued_utc": fmt_utc(now_d),
            "expires_utc": fmt_utc(now_d + datetime.timedelta(seconds=20)),
        }
        direct_mac = hmac.new(handoff_key, MAC_DOMAIN + json.dumps(direct_cap, sort_keys=True, separators=(",", ":")).encode("utf-8"), hashlib.sha256).hexdigest()
        direct_env = json.dumps({"capability": direct_cap, "mac_hex": direct_mac}, sort_keys=True, separators=(",", ":")).encode("utf-8")
        rc_dc, msg_dc = execute_capability(direct_env, handoff_key=handoff_key, state_dir=iso_pc, stage_root=stage_root, expected_subkey_fpr=subkey_fpr, expected_host_id=host_id)
        record("NEG-11 plane-c independently blocks python -c capability", rc_dc == 1 and "inline interpreter flag forbidden" in msg_dc, msg_dc)

        # NEG-11: Plane C independently enforces policy even on a MAC-valid capability carrying python -c
        now_d = utc_now()
        bad_argv = [PYTHON_BIN, "-c", "print(1)"]
        direct_cap = {
            "schema": "ceak-pro.workstation.handoff.v2",
            "state": "EXECUTION_AUTHORIZED",
            "request_id": secrets.token_hex(16),
            "proposal_sha256": "a" * 64,
            "approval_subkey_fpr": subkey_fpr,
            "approval_sig_sha256": "b" * 64,
            "plane_b_ledger_tip": "c" * 64,
            "executable": PYTHON_BIN,
            "executable_sha256": hashlib.sha256(Path(PYTHON_BIN).read_bytes()).hexdigest(),
            "argv": bad_argv,
            "argv_sha256": hashlib.sha256(json.dumps(bad_argv, separators=(",", ":")).encode("utf-8")).hexdigest(),
            "cwd": str(ws),
            "input_digests": [],
            "target_uid": eff_uid,
            "target_gid": eff_gid,
            "host_id": host_id,
            "nonce": secrets.token_hex(16),
            "issued_utc": fmt_utc(now_d),
            "expires_utc": fmt_utc(now_d + datetime.timedelta(seconds=20)),
        }
        direct_mac = hmac.new(handoff_key, MAC_DOMAIN + json.dumps(direct_cap, sort_keys=True, separators=(",", ":")).encode("utf-8"), hashlib.sha256).hexdigest()
        direct_env = json.dumps({"capability": direct_cap, "mac_hex": direct_mac}, sort_keys=True, separators=(",", ":")).encode("utf-8")
        rc_dc, msg_dc = execute_capability(direct_env, handoff_key=handoff_key, state_dir=iso_pc, stage_root=stage_root, expected_subkey_fpr=subkey_fpr, expected_host_id=host_id)
        record("NEG-11 plane-c independently blocks python -c capability", rc_dc == 1 and "inline interpreter flag forbidden" in msg_dc, msg_dc)

        passed = sum(1 for _, ok_i, _ in results if ok_i)
        print(f"\nSUMMARY: {passed}/{len(results)} checks passed.")
        return 0 if passed == len(results) else 1
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
