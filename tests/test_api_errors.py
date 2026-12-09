import json
from pathlib import Path
import re
import unittest

from starlings.errors import ApiError, CATALOG, MAX_DETAILS_BYTES, Remediation


ROOT = Path(__file__).resolve().parents[1]


class ApiErrorTests(unittest.TestCase):
    def test_every_catalog_error_matches_the_schema_and_has_nonretryable_remediation(self):
        schema = json.loads((ROOT / "src/starlings/schemas/authority-api-v1.json").read_text())
        api_error = schema["$defs"]["ApiError"]
        docs = (ROOT / "docs/authority-api.md").read_text()
        documented_actions = {
            code: action for code, action in re.findall(
                r"^\| `([^`]+)` \|[^\n]*\| no \| `([^`]+)`", docs, re.MULTILINE
            )
        }
        self.assertEqual(set(CATALOG), set(api_error["properties"]["code"]["enum"]))
        self.assertEqual(set(CATALOG), set(documented_actions))
        for code, (_, action) in CATALOG.items():
            with self.subTest(code=code):
                value = ApiError.create(code).to_dict()
                self.assertEqual(set(value), set(api_error["required"]))
                self.assertEqual(value["code"], code)
                self.assertEqual(value["message"], CATALOG[code][0])
                self.assertGreaterEqual(len(value["message"]), api_error["properties"]["message"]["minLength"])
                self.assertLessEqual(len(value["message"]), api_error["properties"]["message"]["maxLength"])
                self.assertFalse(value["retryable"])
                self.assertEqual(value["remediation"], {"action": action})
                self.assertEqual(documented_actions[code], action)
                self.assertIn(value["apiVersion"], api_error["properties"]["apiVersion"]["enum"])
                self.assertEqual(value["apiVersion"], api_error["properties"]["apiVersion"]["enum"][-1])
                self.assertEqual(value["schemaId"], api_error["properties"]["schemaId"]["const"])

    def test_optional_resource_reference_and_details_are_bounded_json(self):
        details = {
            "expected": {"head": "abc123"},
            "observed": {"head": "def456", "notes": ["reference moved", {"generation": 2}]},
        }
        error = ApiError.create("invalid_request", resource_ref="operation:abc", details=details)
        serialized = error.to_dict()
        schema = json.loads((ROOT / "src/starlings/schemas/authority-api-v1.json").read_text())
        api_error = schema["$defs"]["ApiError"]
        remediation_schema = api_error["properties"]["remediation"]["properties"]
        details_schema = api_error["properties"]["details"]
        value_schema = schema["$defs"]["ErrorDetailValue"]
        self.assertEqual(serialized["remediation"], {"action": "correct_request", "resourceRef": "operation:abc"})
        self.assertLessEqual(len(serialized["remediation"]["resourceRef"]), remediation_schema["resourceRef"]["maxLength"])
        self.assertEqual(serialized["details"], details)
        self.assertLessEqual(len(serialized["details"]), details_schema["maxProperties"])
        self.assertLessEqual(max(map(len, serialized["details"])), details_schema["propertyNames"]["maxLength"])
        self.assertEqual(details_schema["additionalProperties"]["$ref"], "#/$defs/ErrorDetailValue")
        self.assertTrue(any(branch.get("type") == "object" for branch in value_schema["anyOf"]))
        self.assertTrue(any(branch.get("type") == "array" for branch in value_schema["anyOf"]))
        self.assertEqual(serialized["details"]["observed"]["notes"][1]["generation"], 2)
        bounded_detail = "leaf"
        for _ in range(7):
            bounded_detail = [bounded_detail]
        self.assertEqual(
            ApiError.create("invalid_request", details={"nested": bounded_detail}).to_dict()["details"]["nested"],
            bounded_detail,
        )
        for resource_ref in (True, "", "r" * 513):
            with self.subTest(resource_ref=type(resource_ref).__name__), self.assertRaises(ValueError):
                ApiError.create("invalid_request", resource_ref=resource_ref)
        for details in (
            [], {1: "bad"}, {"value": float("nan")}, {"value": object()},
            {"value": [object()]}, {"x" * 65: 1}, {"x": "v" * MAX_DETAILS_BYTES},
            {"value": ["v"] * 33}, {"x" + str(i): i for i in range(17)},
            {"value": {"x" * 65: "bad"}}, {"value": {"x" + str(i): i for i in range(17)}},
        ):
            with self.subTest(details=type(details).__name__), self.assertRaises(ValueError):
                ApiError.create("invalid_request", details=details)
        deep = "leaf"
        for _ in range(9):
            deep = [deep]
        with self.assertRaises(ValueError):
            ApiError.create("invalid_request", details={"nested": deep})

    def test_direct_constructor_cannot_bypass_catalog_or_retain_mutable_aliases(self):
        with self.assertRaises(TypeError):
            CATALOG["invalid_request"] = ("unsafe", "unsafe")
        for args in (
            ("secret-code", "safe?", False, Remediation("correct_request"), None),
            ("invalid_request", "/secret/path", False, Remediation("correct_request"), None),
            ("invalid_request", CATALOG["invalid_request"][0], True, Remediation("correct_request"), None),
            ("invalid_request", CATALOG["invalid_request"][0], False, Remediation("skip_checks"), None),
        ):
            with self.subTest(args=args[:3]), self.assertRaises(ValueError):
                ApiError(*args)
        details = {"safe": {"head": "value", "notes": ["summary"]}}
        error = ApiError.create("invalid_request", details=details)
        details["safe"]["notes"].append("/secret")
        first = error.to_dict()
        first["details"]["safe"]["notes"].append("caller-change")
        self.assertEqual(error.to_dict()["details"], {"safe": {"head": "value", "notes": ["summary"]}})
        with self.assertRaises(TypeError):
            error.details["unsafe"] = "value"
        with self.assertRaises(TypeError):
            error.details["safe"]["head"] = "changed"


if __name__ == "__main__":
    unittest.main()
