# MS1-24 primary integration verification

## Integrated source

The approved MS1-24 source series was cherry-picked onto `codex/starlings-development` in this order:

- `2e53b4590ee593dc132479e65f6a98061b8912fa` — deterministic port plan comparison.
- `a226d39604ed865578e303c5168ca161261a1d5f` — bound project port process cleanup.
- `720fecf07617fd43b4e42155f35d1288f6538137` — port comparison fixtures.
- `1f54afda480e5e5bb9bc26851a7bf926d21f722e` — fail closed on comparison errors.
- `b41c0353ce786c9d7493d8664b1719c32dd973dc` — admit project port planning processes.
- `1d8a383476950cbba108b794b8a960487774ac07` — record pending MS1-24 evidence.

The primary integration pin tested below is `8e54b63425d7f995b9c83355185ccb0105217fb9`, based on `b1095d9fd3ed8d3a3a8dfef0972f2c62a338a8d6`. This record adds integration evidence only; it does not mark MS1-24 accepted.

## Verification

Commands ran at the integration pin. Raw stdout, stderr, and numeric exit records are in `docs/evidence/MS1-24/integration/`.

| Check | Command | Result |
|---|---|---:|
| Port planning | `PYTHONPATH=src:tests python3 -m unittest -v test_port_plans` | 23 passed, exit 0 |
| Adapter contract | `PYTHONPATH=src:tests python3 -m unittest -v test_check_adapter_protocol` | 9 passed, exit 0 |
| Verifier regressions | `PYTHONPATH=src:tests python3 -m unittest -v test_verifier.ProtectedBindingTests test_verifier.RunTests` | 11 passed, exit 0 |
| Historical publication and recovery | `PYTHONPATH=src:tests python3 -m unittest -v test_upstream` | 41 passed, exit 0 |
| Lint | `ruff check .` | exit 0 |
| Operator denylist guard | `STARLINGS_DENYLIST=<external operator denylist> PYTHONPATH=src:tests python3 -m unittest -v test_no_private_terms` | 14 passed, exit 0 |
| Whitespace check | `git diff --check b1095d9fd3ed8d3a3a8dfef0972f2c62a338a8d6..HEAD` | exit 0 |
| Evidence whitespace check | `git diff --cached --check` | exit 0 |

The upstream suite includes the retained historical signer-allowlist behavior, exact recorded publication bridges, journalled publication recovery, and staging provenance regressions. Protected binding checks and receipt reuse / fresh-run behavior also passed. No tests were skipped. The real denylist contents are external and are not included in the record.

The source evidence at `docs/evidence/MS1-24.md` remains pending review. No canonical evidence index or acceptance checkbox was changed; no package build, push, or ingestion acceptance was performed. The cooperative execution and uncertain-cleanup limitations remain as documented in the source evidence.
