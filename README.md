---
title: authority-boundary-demo
version: 0.2.1
last_updated: 2026-12-18
owner: readable-machines
status: active
---

# Authority Boundary Demo (`Plane A -> Seam -> Plane B -> Plane C`)

> **Governing Principles:**
> *Computation is not authority, and authority is not consequence.*
> *Unknown is not permission.*

An offline reference demonstration of three separated authority planes,
capability-constrained execution, and cross-plane tamper detection:

| Plane | Role | Authority |
| :--- | :--- | :--- |
| **Plane A** (`src/plane_a_seam.py`) | Untrusted proposal parsing (`{action, argv, bind_files}`) using shared `src/policy.py` | **None** |
| **Plane B** (`src/plane_b_verify.py`) | Detached-only `/usr/bin/gpgv` verification over exact in-memory bytes, `proposal.v4` validation, independent `policy.py` enforcement, `executable_sha256` verification (`O_NOFOLLOW`), single-use `seen/*.lock`, hash-chained `ledger.jsonl`, and 30s domain-separated `HMAC-SHA256` capability issuance (`handoff.v2`) | **Authorization** |
| **Plane C** (`src/plane_c_exec.py`) | Constant-time MAC verification, independent `policy.py` check, TTL validation, `argv_sha256` + `executable_sha256` fd-pinned `/proc/self/fd/<fd>` execution, UID/GID drop (when root) or caller UID/GID match validation (when non-root demo), `--bind-file` re-hashing + read-only `0500` staging, single-use `seen-tokens/*.lock`, and hash-chained `checkpoints.jsonl` anchoring `plane_b_ledger_tip` | **Bounded Capability Execution** |
| **Reconciler** (`src/audit_check.py`) | Fail-closed three-way verification of `ledger.jsonl`, `checkpoints.jsonl`, `rejections.jsonl`, `seen/`, `dispositions/`, and `seen-tokens/` | **Audit Verification** |

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — Plane separation, independent shared `src/policy.py`, descriptor-bound execution, and cross-plane hash anchoring.
- [`docs/SECURITY-BOUNDARIES.md`](docs/SECURITY-BOUNDARIES.md) — Explicit matrix of implemented, deployment-dependent, and out-of-scope controls + non-claims.
- [`docs/VERIFICATION-AND-LIMITS.md`](docs/VERIFICATION-AND-LIMITS.md) — Guide to all 21 checks in `scripts/run_demo.py` and the purposeful-break control.
- [`docs/READING-THE-ASSESSMENT.md`](docs/READING-THE-ASSESSMENT.md) — Interpreting `vps-assess --profile boundary` over this repository.

## Quick Start

Requires Python 3.10+ and `/usr/bin/gpg` + `/usr/bin/gpgv` (or Podman/Docker):

```bash
# Run directly in an ephemeral temp sandbox:
python3 scripts/run_demo.py

# Or run inside an isolated --network=none --read-only container:
podman build -t authority-boundary-demo:pinned .
podman run --rm --pull=never --network=none --read-only --cap-drop=ALL \
  --security-opt=no-new-privileges --tmpfs /tmp:rw,nosuid,nodev,size=128M \
  authority-boundary-demo:pinned
```
