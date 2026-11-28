# Check-adapter conformance fixtures

These fictional Python and JavaScript projects demonstrate the version 1 project check-port protocol in `docs/check-adapter.md`. Each port discovers its own test files, reports a deterministic group and ordered step inventory, echoes caller context, and fingerprints the complete plan with the protocol's canonical JSON rule. The Python fixture uses only Python's standard library and `unittest`; the JavaScript fixture uses only Node built-ins and `node:test`.

The port runs the project's real tests. Test output stays on stderr or in bounded JSON evidence; stdout contains one protocol response and a newline. A test failure returns the documented failed status and exit code. These fixtures are conformance examples, not a security boundary or proof that a project adapter's claims are complete or honest.

Run the conformance tests from the Starlings source checkout with:

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -p test_check_adapter_fixtures.py -v
```

The JavaScript fixture requires Node.js with the built-in test runner. Neither project downloads or installs dependencies.
