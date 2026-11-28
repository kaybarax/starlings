import copy
import importlib.resources
import json
import math
from pathlib import Path
import unittest
from unittest.mock import patch

from starlings import check_adapter as contract

ROOT = Path(__file__).parents[1]
DIGEST = "a" * 64
FINGERPRINT = "d" * 64
BASE = "b" * 40
HEAD = "c" * 40
CANDIDATE_ID = "candidate:" + "d" * 64


def description():
    return {
        "schema": 1,
        "kind": "check-port-description",
        "status": "supported",
        "candidate_fingerprint": FINGERPRINT,
        "binding_fingerprint": "e" * 64,
        "port_version": "1.2",
        "groups": [{"id": "unit", "label": "Unit tests", "steps": ["fast", "full"]}],
        "counts": [{"id": "tests", "meaning": "discovered test cases", "lower_is_weaker": True}],
    }


def plan():
    value = {
        "schema": 1,
        "kind": "check-port-plan",
        "status": "supported",
        "candidate_id": CANDIDATE_ID,
        "candidate_fingerprint": FINGERPRINT,
        "binding_fingerprint": "e" * 64,
        "base": BASE,
        "head": HEAD,
        "groups": [{
            "id": "unit",
            "status": "selected",
            "steps": [{"id": "fast", "status": "selected"}, {"id": "full", "status": "not_selected"}],
            "counts": {"tests": 36},
        }],
    }
    value["plan_fingerprint"] = contract.plan_fingerprint(value)
    return value


def run_evidence(status="passed"):
    return {
        "schema": 1,
        "kind": "check-port-evidence",
        "status": status,
        "candidate_id": CANDIDATE_ID,
        "candidate_fingerprint": FINGERPRINT,
        "binding_fingerprint": "e" * 64,
        "base": BASE,
        "head": HEAD,
        "plan_fingerprint": "f" * 64,
        "checks": [{"id": "unit", "status": status, "evidence": {"suite": {"counts": [36, 2], "metadata": {"shard": 0}}}}],
    }


class CheckAdapterProtocolTests(unittest.TestCase):
    def test_supported_and_unsupported_describe_are_valid(self):
        value = description()
        self.assertIs(contract.validate_describe(value), value)
        self.assertIs(contract.validate_inventory_exit(0, value), value)
        value = {"schema": 1, "kind": "check-port-description", "status": "unsupported", "candidate_fingerprint": FINGERPRINT,
                 "binding_fingerprint": "e" * 64, "reason": "Inventory is not available."}
        self.assertIs(contract.validate_describe(value), value)
        self.assertIs(contract.validate_inventory_exit(2, value), value)
        self.assertIsNone(contract.validate_inventory_exit(4, None))
        with self.assertRaisesRegex(contract.ContractError, "maps to 'unsupported'"):
            contract.validate_inventory_exit(2, description())

    def test_describe_rejects_unknown_and_duplicate_capability_ids(self):
        value = description() | {"new_top_level": True}
        with self.assertRaisesRegex(contract.ContractError, "unknown fields"):
            contract.validate_describe(value)
        value = description()
        value["counts"].append(copy.deepcopy(value["counts"][0]))
        with self.assertRaisesRegex(contract.ContractError, "duplicate identifier"):
            contract.validate_describe(value)
        value = description() | {"status": "unsupported", "reason": "opaque"}
        with self.assertRaisesRegex(contract.ContractError, "may not claim inventory"):
            contract.validate_describe(value)

    def test_plan_allows_conditional_selection_and_declared_counts(self):
        value = plan()
        self.assertIs(contract.validate_plan(value, {"tests"}), value)
        self.assertIs(contract.validate_inventory_exit(0, value, {"tests"}), value)
        unsupported = {key: item for key, item in value.items() if key != "groups"}
        unsupported.update(status="unsupported", reason="This pair cannot be inventoried.")
        unsupported["plan_fingerprint"] = contract.plan_fingerprint(unsupported)
        self.assertIs(contract.validate_plan(unsupported), unsupported)
        self.assertIs(contract.validate_inventory_exit(2, unsupported), unsupported)
        self.assertIsNone(contract.validate_inventory_exit(3, None))
        with self.assertRaisesRegex(contract.ContractError, "do not yield accepted inventory"):
            contract.validate_inventory_exit(3, value)

    def test_plan_rejects_undeclared_counts_bad_fingerprint_and_unknown_keys(self):
        value = plan()
        with self.assertRaisesRegex(contract.ContractError, "undeclared count"):
            contract.validate_plan(value, set())
        value = plan()
        value["groups"][0]["steps"][0]["new"] = "unknown"
        value["plan_fingerprint"] = contract.plan_fingerprint(value)
        with self.assertRaisesRegex(contract.ContractError, "expected exactly id and status"):
            contract.validate_plan(value, {"tests"})
        value = plan()
        value["head"] = "c" * 64
        with self.assertRaisesRegex(contract.ContractError, "same hash length"):
            value["plan_fingerprint"] = contract.plan_fingerprint(value)
            contract.validate_plan(value, {"tests"})
        value = plan()
        value["groups"][0]["status"] = "not_selected"
        value["plan_fingerprint"] = contract.plan_fingerprint(value)
        with self.assertRaisesRegex(contract.ContractError, "cannot contain a selected step"):
            contract.validate_plan(value, {"tests"})

    def test_run_accepts_nested_bounded_json_evidence(self):
        value = run_evidence()
        self.assertIs(contract.validate_run(value), value)
        self.assertIs(contract.validate_run_exit(0, value), value)
        paired_plan = plan()
        value["plan_fingerprint"] = paired_plan["plan_fingerprint"]
        self.assertIs(contract.validate_run(value, paired_plan, {"tests"}), value)
        value["checks"][0]["id"] = "not-selected"
        with self.assertRaisesRegex(contract.ContractError, "only selected plan group IDs"):
            contract.validate_run(value, paired_plan, {"tests"})

    def test_run_distinguishes_failure_unsupported_and_infrastructure(self):
        for code, status in ((1, "failed"), (2, "unsupported"), (4, "infrastructure_failure")):
            with self.subTest(code=code):
                value = run_evidence(status)
                value["reason"] = "The adapter reported this result."
                self.assertIs(contract.validate_run_exit(code, value), value)
        mixed = run_evidence("failed")
        mixed["reason"] = "One check failed; another could not start."
        mixed["checks"].append({"id": "integration", "status": "infrastructure_failure"})
        self.assertIs(contract.validate_run_exit(1, mixed), mixed)
        mismatch = run_evidence("failed")
        mismatch["reason"] = "A project check failed."
        with self.assertRaisesRegex(contract.ContractError, "exit status maps"):
            contract.validate_run_exit(0, mismatch)
        protocol_error = run_evidence()
        with self.assertRaisesRegex(contract.ContractError, "protocol errors do not"):
            contract.validate_run_exit(3, protocol_error)
        empty = run_evidence()
        empty["checks"] = []
        with self.assertRaisesRegex(contract.ContractError, "at least one executed check"):
            contract.validate_run(empty)
        for status in ("unsupported", "infrastructure_failure"):
            empty_result = run_evidence(status)
            empty_result["checks"] = []
            empty_result["reason"] = "No check could be executed."
            self.assertIs(contract.validate_run(empty_result), empty_result)

    def test_run_rejects_status_disagreement_nonfinite_and_unknown_fields(self):
        value = run_evidence("passed")
        value["checks"][0]["status"] = "failed"
        with self.assertRaisesRegex(contract.ContractError, "must be 'failed'"):
            contract.validate_run(value)
        value = run_evidence()
        value["checks"][0]["evidence"]["stdout"] = "line one\nline two\n"
        self.assertIs(contract.validate_run(value), value)
        value["checks"][0]["evidence"]["metric"] = math.inf
        with self.assertRaisesRegex(contract.ContractError, "non-finite"):
            contract.validate_run(value)
        value = run_evidence() | {"surprise": 1}
        with self.assertRaisesRegex(contract.ContractError, "unknown fields"):
            contract.validate_run(value)

    def test_parser_rejects_duplicate_keys_nonfinite_oversize_and_excessive_depth(self):
        for raw, message in (
            (b'{"schema":1,"schema":1}', "duplicate object key"),
            (b'{"x":NaN}', "non-finite token"),
            (b" " * (contract.MAX_BYTES + 1), "expected at most"),
            ((b"[" * (contract.MAX_DEPTH + 2) + b"0" + b"]" * (contract.MAX_DEPTH + 2)), "nesting limit"),
            ((b"[" * 1100 + b"0" + b"]" * 1100), "nesting limit|invalid UTF-8 JSON"),
            (b"{" + b"\"x\":" + b"9" * 5000 + b"}", "integer exceeds 256 digits"),
        ):
            with self.subTest(message=message), self.assertRaisesRegex(contract.ContractError, message):
                contract.parse_response(raw)
        with patch("starlings.check_adapter.json.loads", side_effect=RecursionError("decoder nesting cap")):
            with self.assertRaisesRegex(contract.ContractError, "invalid UTF-8 JSON"):
                contract.parse_response(b"{}")
        oversized = {"schema": 1, "kind": "check-port-evidence", "status": "passed", "candidate_id": CANDIDATE_ID,
                     "candidate_fingerprint": FINGERPRINT, "binding_fingerprint": "e" * 64, "base": BASE, "head": HEAD,
                     "plan_fingerprint": "f" * 64, "checks": [{"id": "unit", "status": "passed", "evidence": "x" * (contract.MAX_STRING + 1)}]}
        with self.assertRaisesRegex(contract.ContractError, "string exceeds"):
            contract.validate_run(oversized)

    def test_schema_and_docs_publish_the_same_protocol_contract(self):
        schema = json.loads((ROOT / "src/starlings/schemas/check-adapter-v1.json").read_text())
        packaged = importlib.resources.files("starlings").joinpath("schemas/check-adapter-v1.json")
        self.assertTrue(packaged.is_file())
        self.assertEqual(json.loads(packaged.read_text()), schema)
        self.assertEqual(schema["$schema"], "https://json-schema.org/draft/2020-12/schema")
        self.assertEqual(set(schema["$defs"]), {
            "Id", "Sha256", "GitObjectId", "CandidateId", "Text", "Extensions", "GroupDescription", "CountDeclaration",
            "DescriptionSupported", "DescriptionUnsupported", "Selection", "StepSelection", "Counts", "GroupPlan", "PlanBase",
            "PlanSupported", "PlanUnsupported", "CheckStatus", "CheckEvidence", "RunEvidence",
        })
        docs = (ROOT / "docs/check-adapter.md").read_text()
        for phrase in ("describe", "plan", "run", "not_selected", "infrastructure_failure", "plan_fingerprint", "unsupported", "batches.EXIT", "candidate_fingerprint", "binding_fingerprint"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, docs)
        for response in (description(), plan(), run_evidence()):
            raw = (json.dumps(response, separators=(",", ":")) + "\n").encode()
            self.assertEqual(contract.parse_response(raw), response)


if __name__ == "__main__":
    unittest.main()
