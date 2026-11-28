# MS1-09 — primary integration verification

The implementation and sanitized task report were cherry-picked onto the local primary development branch at `09fa032613b2e9ed8585be29967ba1c21000b4af`, following the accepted MS1-24 pin `565ec6a44493a55e0dc2f01cca0afc182636a04f`. The integration was local only; no push or evidence-index acceptance was made.

Focused checks on the integrated pin passed:

- Release-window and release-flow tests: 29 total.
- Port-plan tests: 23.
- Protected-binding and runner tests: 11.
- Full `ruff check .` and source `git diff --check`: passed.
- The loaded operator-denylist guard was rerun after the integrated report was force-added: 14 tests, passed.

The earlier source worktree run also passed the affected upstream (41), promotion (17), and assembly/stage (17) suites, for 104 focused tests across the five source suites. Raw stdout, stderr, and exit records remain in the private MS1-09 evidence folder; the operator denylist itself is not copied.

The evidence preserves the bounded claim: Starlings-owned writes are serialized while the window is active. Direct Git and provider writes remain outside the cooperative hold. Enrolled mirror movement during a release is verified and unexplained heads are parked before an authority ref refresh; no checks are rerun on that path.

Standard packet pinning and manifest review remain preview-only. No canonical plan checkbox or evidence-index entry was changed.
