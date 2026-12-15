---
title: authority-boundary-demo
version: 0.1.0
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
| **Plane A** (`src/plane_a_seam.py`) | Untrusted proposal parsing (`{action, argv, bind_files}`); rejects shells, inline interpreter flags, unbound scripts, relative binaries, and UI control/BiDi spoofing | **None** |
| **Plane B** (`src/plane_b_verify.py`) | Detached-only `/usr/bin/gpgv` verification over exact in-memory bytes, `proposal.v3` validation, single-use `seen/*.lock`, hash-chained `ledger.jsonl`, and 30-second domain-separated `HMAC-SHA256` capability issuance | **Authorization** |
| **Plane C** (`src/plane_c_exec.py`) | Constant-time MAC verification, TTL & non-root UID (`>= 1000`) enforcement, `argv_sha256` check, `--bind-file` re-hashing + read-only `0500` staging, single-use `seen-tokens/*.lock`, and independent hash-chained `checkpoints.jsonl` anchoring `plane_b_ledger_tip` | **Bounded Execution** |
| **Reconciler** (`src/audit_check.py`) | Independent three-way verification of `ledger.jsonl`, `checkpoints.jsonl`, `seen/`, `dispositions/`, and `seen-tokens/` | **Audit Verification** |

## Quick Start (Zero External Dependencies)

Requires Python 3.10+ and `/usr/bin/gpg` + `/usr/bin/gpgv`:

```bash
python3 scripts/run_demo.py
```

The runner creates a disposable temp directory with an ephemeral Ed25519 demo
signing key, demonstrates `APPLIED`, `FAULTED`, and `REJECTED` outcomes plus
clean three-way reconciliation, runs the adversarial negative suite (including a
simulated full `Plane B` ledger rewrite caught by `Plane C` checkpoints), and
executes a **purposeful-break control** proving the verifier fails `Red` when
the MAC check is disabled.

## Assumptions & Explicit Non-Claims

- **Sandboxed demo mode vs. multi-UID deployment:** When run by a single desktop
  user for demonstration, all files share one OS UID; production deployments
  separate Plane B and Plane C across OS UIDs (`plane-b` + narrow `sudo` /
  service boundary) so the proposer UID cannot touch keys or audit directories.
- **Explicit Non-Claims:** `Signed != True`, `Auditable != Correct`,
  `Tamper-evident != Tamper-proof`, `Substrates != Policy`. Passing this
  suite demonstrates the tested checks on the declared sandbox; it does not
  claim formal verification, certification, or immunity against compromise of
  the host kernel or signing key.
