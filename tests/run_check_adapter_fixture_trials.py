"""Opt-in public CLI trials for real port planning, runs, and receipts.

Run after configured-port run support is integrated:
    PYTHONPATH=src python3 tests/run_check_adapter_fixture_trials.py /private/evidence/root
"""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from fixtures import Fixture, git
from starlings.policy import parse, preset, render


REPOSITORY = Path(__file__).resolve().parents[1]
FIXTURES = REPOSITORY / "examples/check-adapter-fixtures"
EVIDENCE_ROOT = None


class ConfiguredPortReceiptTrials(unittest.TestCase):
    def setUp(self):
        self.trial_dir = tempfile.TemporaryDirectory(prefix="starlings-port-trial-")
        self.addCleanup(self.trial_dir.cleanup)
        self.root = Path(self.trial_dir.name)

    def cli(self, fixture, label, *args):
        command = [
            sys.executable,
            "-c",
            "import sys; from starlings.cli import main; raise SystemExit(main(sys.argv[1:]))",
            "--json",
            *args,
            "--state-dir",
            str(fixture.state),
            "--directory",
            str(fixture.project),
        ]
        env = os.environ.copy()
        env["PYTHONPATH"] = str(REPOSITORY / "src")
        env.update({"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C"})
        result = subprocess.run(command, cwd=REPOSITORY, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        self.assertEqual(result.stdout.count(b"\n"), 1, result.stderr.decode("utf-8", "replace"))
        self.assertTrue(result.stdout.endswith(b"\n"))
        if EVIDENCE_ROOT is not None:
            directory = EVIDENCE_ROOT / self.current_language / self.current_variant
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(directory, 0o700)
            stem = directory / label
            for suffix, data in (("stdout", result.stdout), ("stderr", result.stderr), ("exit", f"{result.returncode}\n".encode())):
                path = Path(f"{stem}.{suffix}")
                path.write_bytes(data)
                os.chmod(path, 0o600)
        try:
            response = json.loads(result.stdout)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            self.fail(f"{label} did not return one JSON CLI response: {exc}")
        return result.returncode, response

    def fixture_files(self, language):
        result = {}
        for path in sorted((FIXTURES / language).rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts:
                relative = path.relative_to(FIXTURES / language).as_posix()
                result[relative] = path.read_text(encoding="utf-8")
        return result

    def policy(self, language):
        data = parse(render(preset("each-lane-release"))) | {"schema": 2}
        data["project"] = f"adapter-fixture-{language}"
        data["checks"] = {"smoke": ["python3", "-c", "pass"]}
        data["gates"]["staging"].update({"scope": "full", "checks": ["smoke"]})
        data["gates"]["release"]["checks"] = ["smoke"]
        data["port"] = {"schema": 1, "argv": ["python3", "port.py"]} if language == "python" else {"schema": 1, "argv": ["node", "port.mjs"]}
        data["artifacts"] = {}
        data["limits"]["timeout_seconds"] = 120
        return render(data)

    def prepare_candidate(self, language, broken):
        self.current_language = language
        self.current_variant = "broken" if broken else "passing"
        fixture = Fixture(policy=self.policy(language), files=self.fixture_files(language), parent=self.root)
        self.addCleanup(fixture.close)
        code, response = self.cli(fixture, "policy-trust", "policy", "trust", "--authority", str(fixture.authority), "--commit", fixture.head("dev"), "--review", "review:fixture-policy")
        self.assertEqual(code, 0, response)
        code, response = self.cli(fixture, "signer-init", "signer", "init")
        self.assertEqual(code, 0, response)
        code, response = self.cli(fixture, "batch-prepare", "batch", "prepare", "b1", "--lanes", "solo", "--authority", str(fixture.authority))
        self.assertEqual(code, 0, response)
        code, response = self.cli(fixture, "task-assign", "task", "assign", "b1", "check-fixture", "--lane", "solo", "--owner", "fixture-worker")
        self.assertEqual(code, 0, response)
        worktree = Path(response["data"]["worktree"])
        if broken:
            if language == "python":
                path = worktree / "tests/test_arithmetic.py"
                content = path.read_text(encoding="utf-8").replace("self.assertEqual(2 + 3, 5)", "self.assertEqual(2 + 3, 6)")
            else:
                path = worktree / "tests/math.test.mjs"
                content = path.read_text(encoding="utf-8").replace("assert.equal(2 + 3, 5)", "assert.equal(2 + 3, 6)")
            path.write_text(content, encoding="utf-8")
        else:
            (worktree / "trial-note.txt").write_text("candidate source update\n", encoding="utf-8")
        git(worktree, "add", "-A")
        git(worktree, "commit", "--quiet", "-m", "candidate fixture update")
        head = git(worktree, "rev-parse", "HEAD")
        code, response = self.cli(fixture, "task-handoff", "task", "handoff", "b1", "check-fixture", "--head", head, "--review", "review:fixture-change")
        self.assertEqual(code, 0, response)
        for label, argv in (
            ("lane-assemble", ("lane", "assemble", "b1", "solo")),
            ("lane-freeze", ("lane", "freeze", "b1", "solo")),
        ):
            code, response = self.cli(fixture, label, *argv)
            self.assertEqual(code, 0, response)
        code, response = self.cli(fixture, "stage", "stage", "b1", "--lanes", "solo")
        self.assertEqual(response.get("status"), "pending", response)
        self.assertIn(code, (0, 4), response)
        candidate = response["data"]["candidates"][0]["id"]
        return fixture, candidate

    def test_python_and_javascript_configured_ports_issue_only_real_outcomes(self):
        for language in ("python", "javascript"):
            with self.subTest(language=language):
                fixture, candidate = self.prepare_candidate(language, broken=False)
                code, planned = self.cli(fixture, "plan", "plan", "b1", "--gate", "staging", "--candidate", candidate)
                self.assertEqual(code, 0, planned)
                self.assertEqual(planned["data"]["candidate"]["id"], candidate)
                self.assertEqual(planned["data"]["weakening_detection"], "compared")
                plan_id = planned["data"]["plan_id"]

                code, run = self.cli(fixture, "run", "run", plan_id)
                self.assertEqual(code, 0, run)
                self.assertEqual(run["data"]["outcome"], "passed")
                receipt = run["data"]["receipt_id"]
                self.assertTrue(Path(run["data"]["signature_path"]).is_file())
                self.assertTrue(Path(run["data"]["receipt_path"]).is_file())
                code, checked = self.cli(fixture, "check", "check", receipt)
                self.assertEqual(code, 0, checked)
                self.assertEqual(checked["data"]["status"], "valid")
                self.assertTrue(checked["data"]["authorizes"])

                code, reused = self.cli(fixture, "run-reused", "run", plan_id)
                self.assertEqual(code, 0, reused)
                self.assertTrue(reused["data"]["reused"])
                self.assertEqual(reused["data"]["receipt_id"], receipt)

                broken_fixture, broken_candidate = self.prepare_candidate(language, broken=True)
                code, broken_plan = self.cli(broken_fixture, "broken-plan", "plan", "b1", "--gate", "staging", "--candidate", broken_candidate)
                self.assertEqual(code, 0, broken_plan)
                self.assertEqual(broken_plan["data"]["weakening_detection"], "compared")
                code, failed_run = self.cli(broken_fixture, "broken-run", "run", broken_plan["data"]["plan_id"])
                self.assertNotEqual(code, 0, failed_run)
                self.assertEqual(failed_run["data"]["outcome"], "failed")
                code, failed_check = self.cli(broken_fixture, "broken-check", "check", failed_run["data"]["receipt_id"])
                self.assertNotEqual(code, 0)
                self.assertEqual(failed_check["data"]["status"], "failed")
                self.assertFalse(failed_check["data"]["authorizes"])


def main():
    global EVIDENCE_ROOT
    if len(sys.argv) < 2:
        raise SystemExit("usage: run_check_adapter_fixture_trials.py PRIVATE_EVIDENCE_DIR [unittest options]")
    evidence_path = Path(sys.argv.pop(1)).resolve()
    evidence_path.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(evidence_path, 0o700)
    EVIDENCE_ROOT = evidence_path
    unittest.main(module=__name__)


if __name__ == "__main__":
    main()
