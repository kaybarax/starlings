# MS1-21 check-adapter contract evidence

Implemented the version 1 `describe`, `plan`, and `run` child protocol in
`docs/check-adapter.md`, `src/starlings/schemas/check-adapter-v1.json`, and
`src/starlings/check_adapter.py`. The validator treats all child output as
untrusted JSON data, rejects unknown protocol keys, non-finite values,
duplicate JSON keys, and over-limit responses, and allows bounded nested
project evidence. It validates selection, optional declared counts, exact
candidate/binding/plan linkage fields, plan self-fingerprints, and fixed exit
status mappings. Decoder recursion and integer-limit errors are normalized to
protocol errors. It does not execute the child or alter runtime binding
behavior.

The schema-1 opaque `[checks]` path remains unchanged and has no inventory;
weakening detection for it is `unsupported`. The contract only describes
candidate/binding linkage and does not claim the later runtime protections are
implemented.

## Checks

All commands below were run from the repository root. Each has separate raw
stdout, raw stderr, and numeric exit files in `logs/`.

| Check | Result | Captured files |
| --- | --- | --- |
| Focused protocol tests (`python3 -m unittest discover -s tests -p test_check_adapter_protocol.py -v`) | 9 tests passed; exit 0 | `logs/focused-tests.*` |
| Focused protocol tests on Python 3.11, 3.12 and 3.14 | 9 tests passed on each; exit 0 | `logs/focused-py311.*`, `logs/focused-py312.*`, `logs/focused-py314.*` |
| Repository lint (`ruff check .`) | passed; exit 0 | `logs/ruff.*` |
| Private-term guard with the configured external operator denylist | 14 tests passed; exit 0 | `logs/operator-guard.*` |
| `git diff --check` | passed; exit 0 | `logs/diff-check.*` |

The full suite was not run; this track requires focused conformance and the
real private-term guard only. Shared integration and full-suite review remain
coordinator work after the parallel MS1 tracks complete.
