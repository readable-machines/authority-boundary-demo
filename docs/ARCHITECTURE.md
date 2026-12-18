---
title: Authority Boundary Architecture
version: 0.2.1
last_updated: 2026-12-18
owner: readable-machines
status: active
---

# Authority Boundary Architecture

## 1. Separation of Planes

```text
  [ Plane A: Untrusted Proposal ]  (Authority: None)
         |  strict JSON {action, argv[], bind_files[]}
         |  enforces src/policy.py (advisory pre-filter only)
         v
  [ Plane B: Authorization Gate ]  (Authority: Authorize + Journal)
         |  gpgv detached-only + independent src/policy.py + executable_sha256
         |  TTL + non-root UID + seen/*.lock -> hash-chained ledger.jsonl
         |  mints 30s domain-separated HMAC capability (with plane_b_ledger_tip)
         v
  [ Plane C: Bounded Capability Executor ]  (Authority: Validate + Execute)
         |  constant-time MAC + independent src/policy.py + TTL + argv_sha256
         |  O_RDONLY fd executable hash -> staged 0500 bind_files -> seen-tokens/*.lock
         |  appends checkpoints.jsonl -> execve(/proc/self/fd/<fd>, shell=False)
         v
  [ Three-Way Reconciler        ]  fails closed on missing/broken/mismatched chains
```

## 2. Independent Policy Enforcement (`src/policy.py`)

Plane B and Plane C never assume an incoming payload passed through Plane A.
All three planes independently invoke `validate_command_policy`, blocking shells,
wrapper binaries, inline/module interpreter flags (`-c`, `-e`, `-Ic`, `-m`),
and unbound interpreter invocations (`NEG-06`, `NEG-11`).

## 3. Executable & Input Descriptor Binding

Signing an executable pathname alone leaves a path-replacement window after
approval. Both `proposal.v4` and `handoff.v2` bind `executable_sha256` and
`input_digests`. Plane C opens the executable once (`O_NOFOLLOW`), hashes its
bytes, stages bound inputs into a `0500` directory (`chown`ed to `target_uid`
when running privileged), and executes via `/proc/self/fd/<fd>` (`NEG-07`).

## 4. Cross-Plane Audit Anchoring

Plane B appends `EXECUTION_AUTHORIZED` to `ledger.jsonl` and embeds its
`entry_hash` (`plane_b_ledger_tip`) inside `handoff.v2`. Plane C commits that
`plane_b_ledger_tip` into `checkpoints.jsonl` before execution.
`src/audit_check.py` fails closed if either log is missing (`NEG-10`), if a
rewritten Plane B chain breaks Plane C's anchor (`NEG-09`), or if authorization
and execution chains diverge.
