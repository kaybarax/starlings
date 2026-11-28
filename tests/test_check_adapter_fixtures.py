"""Run the official v1 protocol against the generic language fixtures."""

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from starlings import check_adapter


FIXTURE_ROOT = Path(__file__).parent / "../examples/check-adapter-fixtures"
BASE = "1" * 40
HEAD = "2" * 40
CANDIDATE_FP = "a" * 64
BINDING_FP = "b" * 64
CANDIDATE_ID = f"candidate:{CANDIDATE_FP}"
PLAN_FP = "c" * 64


class AdapterFixtureConformanceTests(unittest.TestCase):
    maxDiff = None

    def projects(self):
        return (
            ("python", [sys.executable, "port.py"], ("tests",)),
            ("javascript", ["node", "port.mjs"], ()),
        )

    def invoke(self, directory, command, extra_args=()):
        result = subprocess.run(
            [*command, *extra_args],
            cwd=directory,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertLessEqual(len(result.stdout), check_adapter.MAX_BYTES)
        self.assertEqual(result.stdout.count(b"\n"), 1 if result.stdout else 0, result.stderr.decode("utf-8", "replace"))
        if result.stdout:
            self.assertTrue(result.stdout.endswith(b"\n"))
        return result

    def common(self):
        return ["--candidate-fingerprint", CANDIDATE_FP, "--binding-fingerprint", BINDING_FP]

    def plan_args(self):
        return ["--base", BASE, "--head", HEAD, "--candidate-id", CANDIDATE_ID, *self.common()]

    def get_plan(self, directory, command, count_ids=()):
        result = self.invoke(directory, command, ["plan", *self.plan_args()])
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))
        response = check_adapter.parse_response(result.stdout)
        check_adapter.validate_inventory_exit(result.returncode, response, count_ids)
        self.assertEqual(response["candidate_id"], CANDIDATE_ID)
        self.assertEqual(response["candidate_fingerprint"], CANDIDATE_FP)
        self.assertEqual(response["binding_fingerprint"], BINDING_FP)
        self.assertEqual(response["base"], BASE)
        self.assertEqual(response["head"], HEAD)
        self.assertEqual(response["plan_fingerprint"], check_adapter.plan_fingerprint(response))
        return response

    def test_supported_describe_plan_and_run_for_both_languages(self):
        for language, command, count_ids in self.projects():
            with self.subTest(language=language):
                directory = FIXTURE_ROOT / language
                described = self.invoke(directory, command, ["describe", *self.common()])
                self.assertEqual(described.returncode, 0, described.stderr.decode("utf-8", "replace"))
                description = check_adapter.parse_response(described.stdout)
                check_adapter.validate_inventory_exit(described.returncode, description)
                self.assertEqual(description["candidate_fingerprint"], CANDIDATE_FP)
                self.assertEqual(description["binding_fingerprint"], BINDING_FP)
                self.assertTrue(description["groups"][0]["steps"])

                plan = self.get_plan(directory, command, count_ids)
                repeated = self.get_plan(directory, command, count_ids)
                self.assertEqual(plan, repeated)

                run = self.invoke(directory, command, ["run", *self.plan_args(), "--plan-fingerprint", plan["plan_fingerprint"]])
                self.assertEqual(run.returncode, 0, run.stderr.decode("utf-8", "replace"))
                evidence = check_adapter.parse_response(run.stdout)
                check_adapter.validate_run_exit(run.returncode, evidence, plan, count_ids)
                self.assertEqual(evidence["status"], "passed")
                self.assertEqual([item["id"] for item in evidence["checks"]], ["unit"])
                payload = evidence["checks"][0]["evidence"]
                self.assertEqual(payload["exit_code"], 0)
                self.assertIsInstance(payload["stdout"], str)
                self.assertIsInstance(payload["stderr"], str)

    def test_actual_broken_check_fails_with_bounded_inert_diagnostics(self):
        for language, command, count_ids in self.projects():
            with self.subTest(language=language), tempfile.TemporaryDirectory(prefix="starlings-fixture-") as temporary:
                source = FIXTURE_ROOT / language
                copied = Path(temporary) / language
                shutil.copytree(source, copied)
                if language == "python":
                    test_file = copied / "tests/test_arithmetic.py"
                    content = test_file.read_text(encoding="utf-8").replace("self.assertEqual(2 + 3, 5)", "self.assertEqual(2 + 3, 6)")
                else:
                    test_file = copied / "tests/math.test.mjs"
                    content = test_file.read_text(encoding="utf-8").replace("assert.equal(2 + 3, 5)", "assert.equal(2 + 3, 6)")
                test_file.write_text(content, encoding="utf-8")
                plan = self.get_plan(copied, command, count_ids)
                run = self.invoke(copied, command, ["run", *self.plan_args(), "--plan-fingerprint", plan["plan_fingerprint"]])
                self.assertEqual(run.returncode, 1, run.stderr.decode("utf-8", "replace"))
                evidence = check_adapter.parse_response(run.stdout)
                check_adapter.validate_run_exit(run.returncode, evidence, plan, count_ids)
                self.assertEqual(evidence["status"], "failed")
                check = evidence["checks"][0]
                self.assertEqual(check["status"], "failed")
                payload = check["evidence"]
                self.assertNotEqual(payload["exit_code"], 0)
                self.assertLessEqual(len(payload["stdout"].encode("utf-8")), 4096)
                self.assertLessEqual(len(payload["stderr"].encode("utf-8")), 4096)
                self.assertIsInstance(payload["truncated"], bool)

    def test_inventory_updates_when_project_test_files_change(self):
        for language, command, count_ids in self.projects():
            with self.subTest(language=language), tempfile.TemporaryDirectory(prefix="starlings-inventory-") as temporary:
                copied = Path(temporary) / language
                shutil.copytree(FIXTURE_ROOT / language, copied)
                if language == "python":
                    added = copied / "tests/test_strings.py"
                    added.write_text("import unittest\n\nclass StringTests(unittest.TestCase):\n    def test_upper(self):\n        self.assertEqual('a'.upper(), 'A')\n", encoding="utf-8")
                else:
                    added = copied / "tests/strings.test.mjs"
                    added.write_text("import test from 'node:test';\nimport assert from 'node:assert/strict';\ntest('upper case', () => assert.equal('a'.toUpperCase(), 'A'));\n", encoding="utf-8")
                before = self.get_plan(copied, command, count_ids)
                added.unlink()
                after = self.get_plan(copied, command, count_ids)
                self.assertNotEqual(before["groups"][0]["steps"], after["groups"][0]["steps"])

    def test_empty_inventory_is_explicitly_unsupported_and_bad_invocation_is_protocol_error(self):
        for language, command, _count_ids in self.projects():
            with self.subTest(language=language), tempfile.TemporaryDirectory(prefix="starlings-empty-") as temporary:
                copied = Path(temporary) / language
                shutil.copytree(FIXTURE_ROOT / language, copied)
                for path in (copied / "tests").iterdir():
                    if path.is_file():
                        path.unlink()
                description = self.invoke(copied, command, ["describe", *self.common()])
                self.assertEqual(description.returncode, 2)
                response = check_adapter.parse_response(description.stdout)
                check_adapter.validate_inventory_exit(description.returncode, response)
                self.assertEqual(response["status"], "unsupported")

                plan = self.invoke(copied, command, ["plan", *self.plan_args()])
                self.assertEqual(plan.returncode, 2)
                plan_response = check_adapter.parse_response(plan.stdout)
                check_adapter.validate_inventory_exit(plan.returncode, plan_response)
                self.assertEqual(plan_response["status"], "unsupported")
                self.assertNotIn("groups", plan_response)

                run = self.invoke(copied, command, ["run", *self.plan_args(), "--plan-fingerprint", plan_response["plan_fingerprint"]])
                self.assertEqual(run.returncode, 2)
                evidence = check_adapter.parse_response(run.stdout)
                check_adapter.validate_run_exit(run.returncode, evidence)
                self.assertEqual(evidence["status"], "unsupported")
                self.assertEqual(evidence["checks"], [])

                invalid = self.invoke(copied, command, ["describe", "--candidate-fingerprint", "bad", "--binding-fingerprint", BINDING_FP])
                self.assertEqual(invalid.returncode, 3)
                self.assertEqual(invalid.stdout, b"")
                self.assertTrue(invalid.stderr)

    def test_unexpected_argument_is_rejected_without_protocol_output(self):
        for language, command, _count_ids in self.projects():
            with self.subTest(language=language):
                invalid = self.invoke(FIXTURE_ROOT / language, command, ["describe", *self.common(), "--extra", "value"])
                self.assertEqual(invalid.returncode, 3)
                self.assertEqual(invalid.stdout, b"")


if __name__ == "__main__":
    unittest.main()
