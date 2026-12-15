---
title: authority-boundary-demo
version: 0.2.0
last_updated: 2026-12-15
owner: readable-machines
status: active
---

# Authority Boundary Demo (`Plane A -> Seam -> Plane B -> Plane C`)

> **Governing Principles:**
> *Computation is not authority, and authority is not consequence.*
> *Unknown is not permission.*

A self-contained, offline reference demonstration of three separated authority
planes and cross-plane tamper detection:

| Plane | Role | Authority |
| :--- | :--- | :--- |
| **Plane A** (`src/plane_a_seam.py`) | Untrusted proposal parsing (`{action, argv, bind_files}`) using shared `src/policy.py` | **None** |
| **Plane B** (`src/plane_b_verify.py`) | Detached-only `/usr/bin/gpgv` verification over exact in-memory bytes, `proposal.v4` validation, independent `policy.py` enforcement, `executable_sha256` verification (`O_NOFOLLOW`), single-use `seen/*.lock`, hash-chained `ledger.jsonl`, and 30s domain-separated `HMAC-SHA256` capability issuance (`handoff.v2`) | **Authorization** |
| **Plane C** (`src/plane_c_exec.py`) | Constant-time MAC verification, independent `policy.py` check, TTL validation, `argv_sha256` + `executable_sha256` fd-pinned `/proc/self/fd/<fd>` execution, UID/GID drop (when root) or caller UID/GID match validation (when non-root demo), `--bind-file` re-hashing + read-only `0500` staging, single-use `seen-tokens/*.lock`, and hash-chained `checkpoints.jsonl` anchoring `plane_b_ledger_tip` | **Bounded Capability Execution** |
| **Reconciler** (`src/audit_check.py`) | Fail-closed three-way verification of `ledger.jsonl`, `checkpoints.jsonl`, `rejections.jsonl`, `seen/`, `dispositions/`, and `seen-tokens/` | **Audit Verification** |

## Quick Start (Zero External Dependencies)

Requires Python 3.10+ and `/usr/bin/gpg` + `/usr/bin/gpgv`:

```bash
python3 scripts/run_demo.py
```

The runner creates a disposable temp directory with an ephemeral Ed25519 demo
signing key, routes positive proposals through `Plane A -> Plane B -> Plane C`
(`APPLIED` and `FAULTED`), exercises `REJECTED` controls, verifies clean
three-way reconciliation, runs 10 adversarial negative tests (including
Plane-A bypass attempts, executable swap, UID mismatch, cross-plane ledger
rewrites, and fail-closed missing logs), and executes a **purposeful-break
control** proving the verifier fails `Red` when the MAC check is disabled.

## Security Boundaries & Explicit Non-Claims

See [`docs/SECURITY-BOUNDARIES.md`](docs/SECURITY-BOUNDARIES.md) for the exact
separation between **Implemented & Tested Controls**, **Deployment-Dependent
Controls** (multi-UID OS privilege separation), and **Out-of-Scope / Explicit
Non-Claims** (network/filesystem confinement, `cwd` jailing, asymmetric
capability signing, host kernel or signing-key compromise).
