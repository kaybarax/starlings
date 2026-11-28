# MS1-03 integration evidence

This is a proposed evidence record for coordinator review. The implementation was reviewed at `0d40ff14279031191d244ed2736748fa3f89b3d3` (independent review commit `8cc4d428f61c4512daa1cd00534f0ddcede18ec2`, PASS). The implementation and author evidence were fast-forwarded onto `codex/starlings-development`; the independent review note was cherry-picked as `c02efd7`. The repository is local only; no remote write or canonical plan/index status change was made.

- `PYTHONPATH=src:tests python3 -m unittest test_operations test_service test_store_migrations -v` — exit 0; 37 tests passed at the frozen implementation commit. This run is recorded by the author and independently repeated by the reviewer.
- `STARLINGS_DENYLIST=<configured-private-operator-denylist> PYTHONPATH=src python3 -m unittest tests.test_no_private_terms -v` — exit 0; 14 tests passed with the external denylist enabled. The path and values are omitted. Log: `logs/operator-guard.log`.
- `STARLINGS_DENYLIST=<configured-private-operator-denylist> PYTHONPATH=src python3 -m unittest discover -s tests -v` — exit 0; 238 tests, 1 skipped, 0 failures, and 0 errors at the frozen implementation commit. The captured stdout, stderr, combined output, and status are under `evidence/ms1-03-operation-handles/`.
- `ruff check .` — exit 0. Log: `logs/ruff.log`.
- `git diff --check` — exit 0. Log: `logs/diff-check.log`.
- Separate-process compare-and-set exercise — one process observed `running`, one observed `succeeded`; final operation state was `succeeded` and exactly one trusted-policy owner row existed. See `independent-review.md`.

The slice adds durable authority operation handles, bounded request/progress/outcome persistence, and compare-and-set execution. The proposal makes no claim of client idempotency keys, complete API error coverage, audit events, or automated reconciliation of uncertain external effects. All public evidence blobs have byte-identical mirrors under the repair-root evidence directory and are listed in `repository-artifacts-manifest.json`.
