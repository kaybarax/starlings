# MS1-04 integration evidence

This is a proposed evidence record for coordinator review. The author source commit `fe215ad9c21c9f6f4acd38e4ee2ed383a3678615` was cherry-picked onto the current primary integration branch as `6aad6cee68b8b275d2b787841b6d6e73f866c9f6`. All checks below ran on the integrated source commit. No remote write or canonical plan/index status change was made.

- `PYTHONPATH=src:tests python3 -m unittest test_operations test_service test_store_migrations -v` — exit 0; 46 tests passed. Captured command output and exit code: `logs/focused-tests.log` and `logs/focused-tests.exit`.
- `STARLINGS_DENYLIST=<configured-private-operator-denylist> PYTHONPATH=src python3 -m unittest tests.test_no_private_terms -v` — exit 0; 14 tests passed with the external denylist enabled. The private path and values are omitted. Captured output and exit code: `logs/operator-guard.log` and `logs/operator-guard.exit`.
- `ruff check .` — exit 0; `logs/ruff.log` and `logs/ruff.exit`.
- `git diff --check` — exit 0; `logs/diff-check.log` and `logs/diff-check.exit`.

The change adds durable client-key reservation and lookup for authority operations, rejects key reuse with a conflicting principal, request digest, method, service mode, or mode generation, and performs new-request validation within the reservation transaction. It preserves the existing rule that operations left running are not replayed. The concurrency test uses separate thread-local SQLite stores in one process; it does not establish an OS-process concurrency result. The full suite was not run for this slice; it remains scheduled after MS1-06.

All public artifacts are mirrored byte-for-byte under the repair-root evidence directory and listed in `repository-artifacts-manifest.json`. The proposal remains pending coordinator review and acceptance.
