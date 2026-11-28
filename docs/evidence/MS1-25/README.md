# MS1-25 evidence files

`manifest.json` records each command, numeric process exit code, test count,
and SHA-256 digest and byte size for its raw stdout/stderr capture. Captures
are retained as plain text without test output being rewritten. The operator
denylist used by the privacy guard remains outside the repository; its path and
contents are not included here.

| Check | Result | Captures |
| --- | --- | --- |
| Affected integration slice | 258 tests; exit 0; one optional guest-parity test skipped | [stdout](affected-slice.stdout.txt), [stderr](affected-slice.stderr.txt) |
| Policy and port compatibility | 14 tests; exit 0 | [stdout](policy-port-compat.stdout.txt), [stderr](policy-port-compat.stderr.txt) |
| Operator private-term guard | 14 tests; exit 0 | [stdout](operator-privacy-guard.stdout.txt), [stderr](operator-privacy-guard.stderr.txt) |
| Ruff | passed; exit 0 | [stdout](ruff.stdout.txt), [stderr](ruff.stderr.txt) |
| Committed source diff whitespace check | passed; exit 0 | [stdout](committed-diff-check.stdout.txt), [stderr](committed-diff-check.stderr.txt) |

The affected slice command was:

```sh
PYTHONPATH=src:tests python3 -m unittest test_port_plans test_weakening test_operations test_staging_queue test_service test_authority_contract test_store_migrations test_promotion test_release test_upstream test_provenance test_verifier -v
```

The compatibility and privacy commands were:

```sh
PYTHONPATH=src:tests python3 -m unittest test_port_binding test_starlings.PolicyTests -v
PYTHONPATH=src:tests python3 -m unittest test_no_private_terms -v
```

The recorded lint command was `ruff check .`. The source whitespace check
compared the tested pin with its current-primary integration base. Review
references and the behavior summary are in [MS1-25](../MS1-25.md).
