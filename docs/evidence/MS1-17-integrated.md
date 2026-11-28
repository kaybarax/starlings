# MS1-17 primary integration verification

## Integrated source

The reviewed MS1-17 source commits are integrated on `codex/starlings-development`:

- `c9dc87f58971568d79f4bdb1eebde80a1d086718` — enrolled provenance guards and persistent parks.
- `d302b696b96b84246cdacaef15119327d73ec5a3` — target-scoped staging publication transitions.
- `e3bfc07ad8190c6cd7e2e28c6475dec786afcbd7` — enrolled publication fencing and historical receipt checks.

The resulting code integration pin tested below is `45120f83efec8dcd61e222c3be2215b49d710eea`. The overlapping versioning entry retains the accepted protected check-port and schema-12 notes while recording MS1-17's schema-13 provenance parks. Existing D23 verifier and protected-binding tests were retained.

## Verification

All commands ran from the primary repository at the code integration pin above. Raw stdout, stderr, and numeric exit files are retained in the private integration evidence packet.

| Check | Command | Result |
|---|---|---:|
| Focused integration | `STARLINGS_DENYLIST=<operator denylist> PYTHONPATH=src:tests python3 -m unittest -v test_provenance test_provenance_baseline test_upstream test_promotion test_store_migrations test_verifier.SignerTests test_verifier.ProtectedBindingTests` | 104 passed, 0 skipped, exit 0 |
| Lint | `ruff check .` | exit 0 |
| Operator denylist guard | `STARLINGS_DENYLIST=<operator denylist> PYTHONPATH=src:tests python3 -m unittest test_no_private_terms` | 14 passed, 0 skipped, exit 0 |
| Whitespace/error check | `git diff --check` | exit 0 |

The focused selection exercises provenance enrollment and parks, staging publication transition proof, release and upstream paths, store migrations, signer behavior, and the already accepted protected-binding verifier regressions. This is integration evidence only; canonical task acceptance remains pending coordinator review.
