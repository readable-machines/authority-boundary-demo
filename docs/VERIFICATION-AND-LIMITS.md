---
title: Verification Checks, Purposeful Break, and Explicit Limits
version: 0.2.1
last_updated: 2026-12-18
owner: readable-machines
status: active
---

# Verification Checks, Purposeful Break, and Explicit Limits

## 1. Checks Exercised by `scripts/run_demo.py` (21 Checks)

- `SEAM-01` .. `SEAM-06`: Plane A seam rejects `/bin/bash -c`, `python3 -c`, unbound Python scripts, Unicode BiDi (`U+202E`), combined `-Ic`, and module execution `-m`.
- `DEMO-APPLIED` & `DEMO-FAULTED`: Full `Plane A -> Plane B -> Plane C` positive path (`rc=0`) and deterministic fault (`rc=42`).
- `NEG-01` .. `NEG-05`: Rejects manifest tampering, clearsigned bypass, proposal replay, capability replay, and forged capability MAC.
- `NEG-06` & `NEG-11`: Plane B and Plane C independently reject `python3 -c` payloads bypassing earlier planes.
- `NEG-07`: Rejects post-sign executable byte swap (`Executable digest mismatch`) before execution.
- `NEG-08`: Rejects `target_uid` mismatch in single-UID demo mode (`single-UID demo requires target_uid/gid match caller`).
- `DEMO-RECONCILE-CLEAN`: Confirms `APPLIED=1`, `FAULTED=1`, `REJECTED=4`, `INDETERMINATE=0`, `issues=[]`.
- `WITNESS-PURPOSEFUL-BREAK`: Disabling MAC verification in an isolated copy makes a forged capability succeed (`rc=0`), proving non-vacuity.
- `NEG-09` & `NEG-10`: Cross-plane `ledger.jsonl` rewrite caught via `checkpoints.jsonl`, and missing required logs fail closed.

See [`SECURITY-BOUNDARIES.md`](SECURITY-BOUNDARIES.md) for implemented vs.
deployment-dependent controls and explicit non-claims.
