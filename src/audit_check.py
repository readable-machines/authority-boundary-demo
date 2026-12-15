#!/usr/bin/python3 -I
import hashlib
import json
from pathlib import Path


def verify_hash_chain(path: Path, label: str, *, require_nonempty: bool = True) -> tuple[list[dict], list[str]]:
    entries = []
    errs = []
    if not path.is_file():
        if require_nonempty:
            errs.append(f"{label}: missing required log file")
        return entries, errs
    prev = "0" * 64
    expected_seq = 1
    for lineno, raw in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        if not raw.strip():
            continue
        try:
            rec = json.loads(raw)
        except json.JSONDecodeError as exc:
            errs.append(f"{label}:{lineno}: corrupt JSON ({exc})")
            continue
        if rec.get("seq") != expected_seq or rec.get("prev_hash") != prev:
            errs.append(f"{label}:{lineno}: chain break")
        eh = rec.get("entry_hash", "")
        body = {k: v for k, v in rec.items() if k != "entry_hash"}
        actual = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        if actual != eh:
            errs.append(f"{label}:{lineno}: entry_hash mismatch")
        prev = eh
        expected_seq += 1
        entries.append(rec)
    if require_nonempty and not entries and not errs:
        errs.append(f"{label}: empty required log file")
    return entries, errs


def reconcile(pb_dir: Path, pc_dir: Path) -> tuple[bool, dict[str, int], list[str]]:
    issues = []
    counts = {"APPLIED": 0, "FAULTED": 0, "INDETERMINATE": 0, "REJECTED": 0}
    pb_ledger, pb_errs = verify_hash_chain(pb_dir / "ledger.jsonl", "plane-b/ledger.jsonl", require_nonempty=True)
    pc_checks, pc_errs = verify_hash_chain(pc_dir / "checkpoints.jsonl", "plane-c/checkpoints.jsonl", require_nonempty=True)
    issues.extend(pb_errs)
    issues.extend(pc_errs)

    rej_f = pb_dir / "rejections.jsonl"
    if rej_f.is_file():
        for lineno, ln in enumerate(rej_f.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if not ln.strip():
                continue
            try:
                rec = json.loads(ln)
                if rec.get("disposition") != "REJECTED":
                    issues.append(f"plane-b/rejections.jsonl:{lineno}: invalid disposition")
                counts["REJECTED"] += 1
            except json.JSONDecodeError as exc:
                issues.append(f"plane-b/rejections.jsonl:{lineno}: corrupt JSON ({exc})")

    seen_hashes = {p.stem for p in (pb_dir / "seen").glob("*.lock")} if (pb_dir / "seen").is_dir() else set()
    disp_hashes = set()
    disp_states: dict[str, str] = {}
    if (pb_dir / "dispositions").is_dir():
        for p in sorted((pb_dir / "dispositions").glob("*.disposition.txt")):
            h = p.name.removesuffix(".disposition.txt")
            disp_hashes.add(h)
            txt = p.read_text(encoding="utf-8")
            has_auth = "State: EXECUTION_AUTHORIZED" in txt
            states = [s for s in ("Disposition: APPLIED", "Disposition: FAULTED", "Disposition: INDETERMINATE") if s in txt]
            if has_auth and len(states) == 1:
                state = states[0].removeprefix("Disposition: ")
                disp_states[h] = state
                counts[state] += 1
                if state == "INDETERMINATE":
                    issues.append(f"{p.name}: explicit INDETERMINATE")
            else:
                counts["INDETERMINATE"] += 1
                issues.append(f"{p.name}: missing terminal disposition")

    for h in sorted(seen_hashes - disp_hashes):
        issues.append(f"plane-b/seen/{h}.lock: missing disposition")
    for h in sorted(disp_hashes - seen_hashes):
        issues.append(f"plane-b/dispositions/{h}.disposition.txt: missing anti-replay lock")

    pb_by_hash = {e["entry_hash"]: e for e in pb_ledger if "entry_hash" in e}
    pb_auth: dict[str, str] = {}
    pb_term: dict[str, str] = {}
    for e in pb_ledger:
        ev = e.get("event")
        rid = e.get("request_id", "")
        ph = e.get("proposal_sha256", "")
        if ev == "EXECUTION_AUTHORIZED":
            pb_auth[rid] = ph
        elif ev in ("APPLIED", "FAULTED", "INDETERMINATE"):
            pb_term[rid] = ev
            if ph in disp_states and disp_states[ph] != ev:
                issues.append(f"plane-b/ledger vs disposition mismatch for {ph[:12]}: {ev} != {disp_states[ph]}")

    for rid, ph in pb_auth.items():
        if rid not in pb_term:
            issues.append(f"plane-b/ledger req={rid[:12]}: missing terminal ledger event")
        if ph not in disp_states:
            issues.append(f"plane-b/ledger req={rid[:12]}: missing disposition file")

    pc_auth = set()
    pc_term = set()
    for e in pc_checks:
        ev = e.get("event")
        rid = e.get("request_id", "")
        if ev == "CAPABILITY_AUTHORIZED":
            pc_auth.add(rid)
            tip = e.get("plane_b_ledger_tip", "")
            pb_entry = pb_by_hash.get(tip)
            if pb_entry is None:
                issues.append(f"CROSS-PLANE TAMPER: checkpoint req={rid[:12]} missing Plane B tip={tip[:12]}")
            else:
                if (
                    pb_entry.get("event") != "EXECUTION_AUTHORIZED"
                    or pb_entry.get("request_id") != rid
                    or pb_entry.get("proposal_sha256") != e.get("proposal_sha256")
                    or pb_entry.get("executable") != e.get("executable")
                    or pb_entry.get("target_uid") != e.get("target_uid")
                ):
                    issues.append(f"CROSS-PLANE TAMPER: checkpoint req={rid[:12]} metadata diverges from Plane B tip={tip[:12]}")
        elif ev in ("CAPABILITY_APPLIED", "CAPABILITY_FAULTED", "CAPABILITY_INDETERMINATE"):
            pc_term.add(rid)

    pc_seen = {p.stem for p in (pc_dir / "seen-tokens").glob("*.lock")} if (pc_dir / "seen-tokens").is_dir() else set()
    for rid in sorted(pc_seen - pc_term):
        issues.append(f"plane-c/seen-tokens/{rid}.lock: missing terminal checkpoint")
    for rid in sorted(pc_auth - pc_seen):
        issues.append(f"plane-c req={rid[:12]}: missing root seen-token")

    return not issues, counts, issues
