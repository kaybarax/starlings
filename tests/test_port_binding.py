import hashlib
import json
from pathlib import Path
import unittest

from starlings import check_adapter
from starlings.policy import PolicyError, parse, port_binding_status, preset, render, validate


class PortBindingTests(unittest.TestCase):
    def schema1(self):
        policy = preset("release-only")
        policy["checks"] = {"legacy": ["./checks/run", "--suite", "unit"]}
        policy["gates"]["release"]["checks"] = ["legacy"]
        return policy

    def test_schema1_opaque_checks_roundtrip_without_reinterpretation(self):
        policy = self.schema1()

        text = render(policy)
        parsed = parse(text)

        self.assertEqual(parsed, policy)
        self.assertEqual(parsed["schema"], 1)
        self.assertNotIn("port", parsed)
        self.assertEqual(parsed["checks"]["legacy"], ["./checks/run", "--suite", "unit"])
        self.assertEqual(port_binding_status(parsed), {"binding": "opaque", "weakening_detection": "unsupported"})

    def test_schema1_rejects_explicit_port_binding(self):
        policy = self.schema1()
        policy["port"] = {"schema": 1, "argv": ["./checks/port"]}

        with self.assertRaisesRegex(PolicyError, r"port: the \[port\] binding requires policy schema 2"):
            validate(policy)

    def test_schema2_accepts_versioned_port_and_roundtrips(self):
        policy = self.schema1() | {"schema": 2, "port": {"schema": 1, "argv": ["./checks/port", "--config", "qa.toml"]}}

        parsed = parse(render(policy))

        self.assertEqual(parsed, policy)
        self.assertIn("[port]", render(policy))
        self.assertEqual(parsed["port"], {"schema": 1, "argv": ["./checks/port", "--config", "qa.toml"]})
        self.assertEqual(port_binding_status(parsed), {"binding": "configured", "weakening_detection": "not-run", "port_schema": 1})

    def test_port_argv_preserves_repeated_and_empty_fixed_arguments(self):
        policy = self.schema1() | {"schema": 2, "port": {"schema": 1, "argv": ["./checks/port", "", "--flag", "--flag"]}}

        self.assertEqual(parse(render(policy))["port"]["argv"], ["./checks/port", "", "--flag", "--flag"])

    def test_schema2_without_port_remains_valid_for_opaque_policy_migration(self):
        policy = self.schema1() | {"schema": 2}

        parsed = parse(render(policy))

        self.assertEqual(parsed, policy)
        self.assertNotIn("port", parsed)
        self.assertEqual(port_binding_status(parsed), {"binding": "opaque", "weakening_detection": "unsupported"})

    def test_schema_and_port_shapes_fail_closed(self):
        policy = self.schema1()
        for schema in (0, 3, True):
            with self.subTest(schema=schema), self.assertRaisesRegex(PolicyError, "schema: only integer schema versions 1 and 2 are supported"):
                validate(policy | {"schema": schema})

        cases = (
            ({"schema": 1, "argv": ["./checks/port"], "extra": "closed"}, "port: unknown fields"),
            ({"schema": True, "argv": ["./checks/port"]}, "port.schema: only integer port binding schema version 1 is supported"),
            ({"schema": 2, "argv": ["./checks/port"]}, "port.schema: only integer port binding schema version 1 is supported"),
            ({"schema": 1, "argv": []}, "port.argv: expected a nonempty argv array, not a shell command"),
            ({"schema": 1, "argv": [""]}, "port.argv[0]: expected a string without NUL; executable must be nonempty"),
            ({"schema": 1, "argv": ["./checks/port", "bad\x00arg"]}, "port.argv[1]: expected a string without NUL; executable must be nonempty"),
        )
        for port, message in cases:
            with self.subTest(port=port), self.assertRaises(PolicyError) as error:
                validate(policy | {"schema": 2, "port": port})
            self.assertIn(message, str(error.exception))

    def test_port_status_never_reports_a_pass_and_validates_before_inspection(self):
        opaque = self.schema1()
        explicit = opaque | {"schema": 2, "port": {"schema": 1, "argv": ["./checks/port"]}}
        self.assertNotIn("passed", str(port_binding_status(opaque)))
        self.assertNotIn("passed", str(port_binding_status(explicit)))

        malformed = explicit | {"port": {"schema": 2, "argv": ["./checks/port"]}}
        with self.assertRaisesRegex(PolicyError, "port.schema: only integer port binding schema version 1 is supported"):
            port_binding_status(malformed)

    def test_binding_fingerprint_is_deterministic_and_uses_the_complete_binding(self):
        binding = {"schema": 1, "argv": ["./checks/port", "", "--suite", "unit", "--suite", "résumé"]}
        record = {"binding": binding, "port_contract": check_adapter.port_contract_record()}
        canonical = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")

        fingerprint = check_adapter.binding_fingerprint(binding)

        self.assertEqual(fingerprint, hashlib.sha256(canonical).hexdigest())
        self.assertEqual(fingerprint, check_adapter.binding_fingerprint(binding))
        self.assertNotEqual(fingerprint, check_adapter.binding_fingerprint({"schema": 1, "argv": ["./checks/port", "--suite", "unit", "--suite", ""]}))
        self.assertNotEqual(fingerprint, check_adapter.binding_fingerprint({"schema": 1, "argv": ["./checks/port", "", "--suite", "unit"]}))

    def test_port_contract_version_is_part_of_protected_binding_identity(self):
        binding = {"schema": 1, "argv": ["./checks/port"]}
        contract = check_adapter.port_contract_record()
        changed_contract = contract | {"schema": contract["schema"] + 1}

        self.assertNotEqual(
            check_adapter.binding_fingerprint(binding),
            check_adapter.binding_fingerprint(binding, changed_contract),
        )

    def test_port_contract_is_detached_and_fingerprints_the_shipped_schema(self):
        contract = check_adapter.port_contract_record()
        schema = json.loads((Path(check_adapter.__file__).parent / "schemas" / "check-adapter-v1.json").read_text(encoding="utf-8"))
        canonical = json.dumps(schema, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")

        self.assertEqual(contract["schema_sha256"], hashlib.sha256(canonical).hexdigest())
        before = check_adapter.binding_fingerprint({"schema": 1, "argv": ["./port"]})
        contract["verbs"]["describe"].append("--candidate-controlled")
        self.assertNotEqual(contract, check_adapter.port_contract_record())
        self.assertEqual(before, check_adapter.binding_fingerprint({"schema": 1, "argv": ["./port"]}))

    def test_opaque_schema_one_and_schema_two_have_no_passing_binding_status(self):
        schema1 = self.schema1()
        schema2 = schema1 | {"schema": 2}

        for policy in (schema1, schema2):
            with self.subTest(schema=policy["schema"]):
                status = port_binding_status(policy)
                self.assertEqual(status["weakening_detection"], "unsupported")
                self.assertNotIn("passed", status.values())


if __name__ == "__main__":
    unittest.main()
