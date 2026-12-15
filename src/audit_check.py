#!/usr/bin/python3 -I
import hashlib
import json
from pathlib import Path


def verify_hash_chain(path: Path, label: str) -> tuple[list[dict], list[str]]:
    entries = []
    errs = []
    if not path.is_file():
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
    return entries, errs


def reconcile(pb_dir: Path, pc_dir: Path) -> tuple[bool, dict[str, int], list[str]]:
    issues = []
    counts = {"APPLIED": 0, "FAULTED": 0, "INDETERMINATE": 0, "REJECTED": 0}
    pb_ledger, pb_errs = verify_hash_chain(pb_dir / "ledger.jsonl", "plane-b/ledger.jsonl")
    pc_checks, pc_errs = verify_hash_chain(pc_dir / "checkpoints.jsonl", "plane-c/checkpoints.jsonl")
    issues.extend(pb_errs)
    issues.extend(pc_errs)

    rej_f = pb_dir / "rejections.jsonl"
    if rej_f.is_file():
        counts["REJECTED"] = sum(1 for ln in rej_f.read_text(encoding="utf-8").splitlines() if ln.strip())

    seen_hashes = {p.stem for p in (pb_dir / "seen").glob("*.lock")} if (pb_dir / "seen").is_dir() else set()
    disp_hashes = set()
    if (pb_dir / "dispositions").is_dir():
        for p in sorted((pb_dir / "dispositions").glob("*.disposition.txt")):
            h = p.name.removesuffix(".disposition.txt")
            disp_hashes.add(h)
            txt = p.read_text(encoding="utf-8")
            has_auth = "State: EXECUTION_AUTHORIZED" in txt
            states = [s for s in ("Disposition: APPLIED", "Disposition: FAULTED", "Disposition: INDETERMINATE") if s in txt]
            if has_auth and len(states) == 1:
                if states[0] == "Disposition: APPLIED":
                    counts["APPLIED"] += 1
                elif states[0] == "Disposition: FAULTED":
                    counts["FAULTED"] += 1
                else:
                    counts["INDETERMINATE"] += 1
                    issues.append(f"{p.name}: explicit INDETERMINATE")
            else:
                counts["INDETERMINATE"] += 1
                issues.append(f"{p.name}: missing terminal disposition")

    for h in sorted(seen_hashes - disp_hashes):
        issues.append(f"plane-b/seen/{h}.lock: missing disposition")
    for h in sorted(disp_hashes - seen_hashes):
        issues.append(f"plane-b/dispositions/{h}.disposition.txt: missing anti-replay lock")

    pb_hashes = {e["entry_hash"] for e in pb_ledger}
    pc_auth = set()
    pc_term = set()
    for e in pc_checks:
        ev = e.get("event")
        rid = e.get("request_id", "")
        if ev == "CAPABILITY_AUTHORIZED":
            pc_auth.add(rid)
            tip = e.get("plane_b_ledger_tip", "")
            if tip not in pb_hashes:
                issues.append(f"CROSS-PLANE TAMPER: checkpoint req={rid[:12]} missing Plane B tip={tip[:12]}")
        elif ev in ("CAPABILITY_APPLIED", "CAPABILITY_FAULTED"):
            pc_term.add(rid)

    pc_seen = {p.stem for p in (pc_dir / "seen-tokens").glob("*.lock")} if (pc_dir / "seen-tokens").is_dir() else set()
    for rid in sorted(pc_seen - pc_term):
        issues.append(f"plane-c/seen-tokens/{rid}.lock: missing terminal checkpoint")
    for rid in sorted(pc_auth - pc_seen):
        issues.append(f"plane-c req={rid[:12]}: missing root seen-token")

    return not issues, counts, issues
