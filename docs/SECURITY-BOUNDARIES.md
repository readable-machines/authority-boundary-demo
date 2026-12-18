---
title: Security Boundaries & Non-Claims
version: 0.2.1
last_updated: 2026-12-18
owner: readable-machines
status: active
---

# Security Boundaries & Explicit Non-Claims

This document separates what `authority-boundary-demo` enforces and tests in
code today from controls that require OS-level deployment separation or sit
outside the scope of a standalone reference demonstration.

## 1. Implemented & Tested in This Repository

| Control | Enforcing Module(s) | Tested By |
| :--- | :--- | :--- |
| Untrusted Plane A JSON & policy sanitization | `plane_a_seam.py`, `policy.py` | `SEAM-01`..`SEAM-05`, `DEMO-APPLIED`, `DEMO-FAULTED` |
| Independent policy enforcement at Plane B & Plane C | `plane_b_verify.py`, `plane_c_exec.py`, `policy.py` | `NEG-06` (signed `python3 -c` bypassing Plane A) |
| Detached-only OpenPGP (`gpgv`) verification + subkey pinning | `plane_b_verify.py` | `DEMO-*`, `NEG-01`, `NEG-02` |
| Proposal & capability single-use anti-replay (`O_EXCL`) | `plane_b_verify.py`, `plane_c_exec.py` | `NEG-03`, `NEG-04` |
| Domain-separated `HMAC-SHA256` capability integrity | `plane_b_verify.py`, `plane_c_exec.py` | `NEG-05`, `WITNESS-PURPOSEFUL-BREAK` |
| Executable SHA-256 binding (`O_NOFOLLOW`) + `/proc/self/fd/<fd>` exec | `plane_b_verify.py`, `plane_c_exec.py` | `DEMO-*`, `NEG-07` |
| Bound input file re-hashing + read-only `0500` staging | `plane_c_exec.py` | `DEMO-APPLIED`, `DEMO-FAULTED` |
| Non-root `target_uid`/`target_gid` validation (and drop when root) | `plane_c_exec.py` | `DEMO-*`, `NEG-08` |
| Fail-closed cross-plane hash-chain reconciliation | `audit_check.py` | `DEMO-RECONCILE-CLEAN`, `NEG-09`, `NEG-10` |

## 2. Deployment-Dependent Controls (Not Established by Single-User Demo)

- **Cross-UID filesystem isolation:** When `scripts/run_demo.py` runs under one
  unprivileged desktop UID, all files share one OS owner. Production
  deployments must isolate Plane B (`plane-b` UID) and Plane C (narrow privileged
  service / `sudo-rs` boundary) so the proposer UID cannot read `handoff_key`
  or modify `seen/`, `ledger.jsonl`, or `checkpoints.jsonl`.
- **Actual UID/GID transition:** Plane C performs `user=target_uid,
  group=target_gid, extra_groups=[]` when `geteuid() == 0`. In unprivileged
  single-UID demo mode, Plane C cannot call `setuid`; instead it enforces
  `target_uid == os.getuid()` and `target_gid == os.getgid()`.

## 3. Out of Scope / Explicit Non-Claims

- **Child process filesystem/network confinement:** `shell=False` and a minimal
  `env` prevent shell injection and env poisoning, not arbitrary filesystem
  writes, `cwd` escapes, or network sockets opened by an authorized binary. Pair
  Plane C with container/namespace (`--network=none`, Landlock, seccomp, or
  mount confinement) when executing untrusted workloads.
- **Symmetric handoff key model:** `handoff.v2` uses a shared `HMAC-SHA256`
  secret between Plane B and Plane C (adequate when Plane C is trusted/isolated,
  but a compromised Plane C could forge MACs). Production multi-host or
  untrusted-executor designs should use asymmetric Plane B signatures.
- **Adages:** `Signed != True`, `Auditable != Correct`,
  `Tamper-evident != Tamper-proof`, `Substrates != Policy`.
