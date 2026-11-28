# MS1-01–03 independent slice review

**Result: PASS**

**Reviewed implementation commit:** `0d40ff14279031191d244ed2736748fa3f89b3d3`

**Review date:** 2026-11-28

This review covers the locally integrated MS1-01/02 changes based on `aec174085c7a3e67a249f381099fee671b17f78c` and the frozen MS1-03 implementation at the pinned commit above. It focuses on changed migration behavior, service authorization and mutation dispatch, durable operation lifecycle, and disconnect/reconnect behavior. The prior independent MS1-01 migration review remains applicable to the established backup and rollback guarantees.

## Findings

No blocking or nonblocking findings remain in the reviewed slice.

- Schema 7 is preserved as the historical DDL snapshot. Migration to schema 8 validates the old shape before backup or writes, creates the operation table in one adjacent migration step, and appends only the actual schema-8 ledger transition. Fresh schema-8 stores record only their initialization; they do not invent prior transitions.
- The in-process service has a typed internal request boundary and uses the protected-operation matrix as the authority source. Client-supplied identity, roles, and mode are rejected. Only the implemented `policy.trust` mutation is accepted; its exact expected ref/head is checked before acceptance and again by the existing owner before the effect.
- Accepted handles persist a canonical bounded request and digest, server-bound principal and mode generation, bounded progress, terminal outcome, and typed durable evidence references. The successful trust result references a `trusted_policy` digest only when that record exists in the store.
- Operation execution uses a durable accepted-to-running compare-and-set before dispatch. Reopened clients can retrieve an accepted or terminal handle. A running/parked handle is surfaced as requiring reconciliation and is not automatically replayed. Owner exceptions, unserializable outcomes, and terminal-write failure preserve uncertainty rather than turning it into a pass or repeating the owner effect.
- The implementation does not claim client idempotency keys, complete API error coverage, audit events, or automated reconciliation of uncertain external effects; these remain later work.

## Independent verification

- `PYTHONPATH=src:tests python3 -m unittest test_operations test_service test_store_migrations -v` — exit 0; 37 tests passed at the reviewed commit.
- `ruff check .` — passed.
- `git diff --check` — passed; the review worktree was otherwise clean before this report was added.
- Separate-process CAS exercise: two processes opened independent Store connections and attempted to execute the same accepted handle. One observed `running`, the other `succeeded`; the final handle was `succeeded` and exactly one trusted-policy owner row existed.

## Author qualification evidence

The implementation author ran the captured full suite at the same frozen implementation commit with the configured private operator denylist. The command was `STARLINGS_DENYLIST=<configured private denylist> PYTHONPATH=src python3 -m unittest discover -s tests -v`. It exited 0: 238 tests ran, 1 was skipped, with 0 failures and 0 errors (`OK (skipped=1)`). The captured status and log are retained in the repository's private Git evidence directory under `codex-evidence/ms1-03/`; private operator-guard values and paths are intentionally omitted here.

The review worktree contains only this independent review record. No implementation files, canonical plan, task index, or remote branch were changed by this review.
