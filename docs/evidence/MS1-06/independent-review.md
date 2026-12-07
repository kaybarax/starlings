# Independent review: MS1-04 through MS1-06

**Disposition: PASS.** No open blocker remains for this slice.

## Reviewed pins

- MS1-04/05 integration: `34e9ccd6221cba0de844679680f90ce21c73d2e4`, including idempotency commit `6aad6cee68b8b275d2b787841b6d6e73f866c9f6` and structured-error commits `e27129f491baaf3344224fea5db63dd3d5861d3f` and `40f66c7aefe2a409a28d3d32a15f7e7e244821d4`.
- MS1-06 source: `0eff7ad7732a4df723dfcd532063f8bd01f0ff9f`.
- MS1-06 evidence record: `05b9b2c95094d669ccd038c0e678abd2dda068be`.

## Review findings and coverage

The MS1-04 key reservation is serialized across independent SQLite connections. I ran two independent Python processes against the same disposable store and request. Both received the same operation handle; the owner-dispatch witness ran once, and one trusted-policy effect was recorded. The existing accepted-operation tests also cover exact retry after ref movement, foreign-principal/method/digest conflicts without handle disclosure, and non-replay of running or parked work.

The MS1-05 error catalog is constructor-validated and immutable. Bounded nested JSON details are detached and deep-frozen, remediation is catalog-owned, and stored legacy failures are normalized without rewriting their stored JSON. The prior MS1-05 integration evidence covers every code; the independent focused run below re-exercised API errors, service behavior, operation behavior, the contract, and migrations.

MS1-06 records intent, dispatch, outcome, authority evaluation, Git activity, and check-evidence references with shared correlation IDs. The review verified denied API audit records, legacy schema-8/9 operation reevaluation without invented UID or roles, saved request fences and digests, parking on mode-digest changes, append-only database guards, local and upstream Git audit events, and safe behavior when logging fails before or after an owner effect. The public CLI run/check path preserves the evidence content ID and correlates its Git and check-evidence events. A returned `parked` CLI result is recorded as `returned:parked`; it is not marked completed. Context nesting and concurrent correlations remain separate.

Review findings from the unfrozen draft were corrected before the final source pin, including denied-request logging, CLI result classification, legacy accepted-operation authority evaluation, and digest/fence preservation. These cases are covered by tests on the final source pin. The audit is explicitly cooperative: it does not claim kernel-authenticated identity, tamper resistance, or cross-system atomicity.

## Independent verification

- `PYTHONPATH=src:tests python3 -m unittest test_audit test_api_errors test_service test_operations test_authority_contract test_store_migrations -v` on `0eff7ad7732a4df723dfcd532063f8bd01f0ff9f`: 78 passed.
- Author-captured full suite on the same source pin: exit 0, 269 tests, 1 skipped. Raw output and numeric status remain in the private evidence bundle; the repository evidence summary is [MS1-06.md](../MS1-06.md).
- `ruff check .`: passed.
- `git diff --check 34e9ccd6221cba0de844679680f90ce21c73d2e4 HEAD`: passed for the final review tree.
- Actual configured external operator-denylist guard: 14 passed against the final review tree.

Raw independent focused-test, two-process race, lint, diff, and denylist-guard outputs and exit codes are under `reviewlogs/`; `SHA256SUMS` records their digests.
