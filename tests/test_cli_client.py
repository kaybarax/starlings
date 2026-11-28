"""Public subprocess coverage for the first quality ClientPort CLI slice."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import unittest
from types import SimpleNamespace

from fixtures import Fixture, environment, git
from starlings import batches, runner, signer, verifier
from starlings.policy import preset, render
from starlings.cli_service_bootstrap import _legacy_02_proven
from starlings.store import MIGRATION_NAMES, SCHEMA_VERSION
from starlings.cli_client import _complete


def quality_policy(command=None):
    policy = preset("each-lane-release")
    policy["project"] = "fixture-project"
    policy["checks"] = {"pass": command or ["python3", "-c", "print('pass')"]}
    for gate in ("task", "staging", "release"):
        policy["gates"][gate]["checks"] = ["pass"]
    policy["gates"]["staging"]["scope"] = "full"
    return render(policy)


class CliClientTests(unittest.TestCase):
    def setUp(self):
        self.fixture = Fixture(policy=quality_policy())
        self.addCleanup(self.fixture.close)
        self.prepare_fixture(self.fixture)

    def prepare_fixture(self, fixture):
        with fixture.context() as ctx:
            verifier.trust(ctx, str(fixture.authority), fixture.head("dev"), "review:policy")
            signer.init(ctx.root)
            batches.prepare(ctx, "b1", ["ledger"], str(fixture.authority))
            assigned = batches.assign(ctx, "b1", "solo", "ledger", "worker-a", [])[1]
            worktree = Path(assigned["worktree"])
            (worktree / "ledger.txt").write_text("total = 1\n")
            generated = worktree / "generated"
            generated.mkdir()
            for index in range(1000):
                (generated / f"path-{index:04}.txt").write_text(f"fixture {index}\n")
            git(worktree, "add", "-A")
            git(worktree, "commit", "--quiet", "-m", "change")
            head = git(worktree, "rev-parse", "HEAD")
            batches.handoff(ctx, "b1", "solo", head, "review:task", [])
            batches.assemble(ctx, "b1", "ledger")
            batches.freeze(ctx, "b1", "ledger")
            batches.stage(ctx, "b1", ["ledger"])
        config = {
            "schema": 1,
            "authority": str(fixture.authority),
            "deploymentMode": "cooperative",
            "modeGeneration": "cli-test-v1",
        }
        encoded = json.dumps(config, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
        (fixture.state / "starlings-service.json").write_text(encoded)
        (fixture.state / "starlings-service.json").chmod(0o600)

    def cli(self, *args):
        env = environment()
        env.pop("STARLINGS_TEST_GUEST_IMAGE", None)
        env.pop("STARLINGS_TEST_GUEST_ROOT", None)
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
        command = [sys.executable, "-m", "starlings", *args,
                   "--state-dir", str(self.fixture.state),
                   "--directory", str(self.fixture.project), "--json"]
        result = subprocess.run(command, cwd=Path(__file__).resolve().parents[1], env=env,
                                capture_output=True, text=True, check=False)
        self.assertEqual(result.stderr, "", result.stderr)
        evidence_root = os.environ.get("STARLINGS_CLI_EVIDENCE_DIR")
        if evidence_root:
            root = Path(evidence_root)
            root.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(root, 0o700)
            record = {"argv": command[3:], "exit": result.returncode,
                      "stdout": result.stdout, "stderr": result.stderr}
            self._write_evidence(root / "public-cli.jsonl", record)
        return result.returncode, json.loads(result.stdout)

    @staticmethod
    def _write_evidence(path, record):
        with path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(record, sort_keys=True, ensure_ascii=True) + "\n")
        os.chmod(path, 0o600)

    def test_legacy_owner_schema1_baseline_before_clientport_routing(self):
        fixture = self.fixture
        evidence_root = os.environ.get("STARLINGS_CLI_EVIDENCE_DIR")
        if evidence_root:
            root = Path(evidence_root)
            root.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(root, 0o700)

        def capture(command, outcome):
            status, data = outcome
            code = batches.EXIT[status]
            envelope = {"schema": 1, "ok": code == 0, "status": status, "data": data}
            stdout = json.dumps(envelope, sort_keys=True, ensure_ascii=True) + "\n"
            self.assertIn('"schema": 1', stdout)
            if evidence_root:
                self._write_evidence(Path(evidence_root) / "legacy-owner-baseline.jsonl", {
                    "command": command, "exit": code, "stdout": stdout, "stderr": "",
                })
            return data

        with fixture.context() as ctx:
            plan = capture("plan b1 --gate staging --json", verifier.plan(ctx, "b1", "staging"))
            run = capture("run PLAN --json", runner.run(
                ctx, plan["plan_id"], False, None, "baseline-owner", threading.Event(),
            ))
            checked = capture("check RECEIPT --json", verifier.check(ctx, run["receipt_id"]))
        self.assertIn("plan", plan)
        self.assertIn("receipt", run)
        self.assertEqual(checked["status"], "valid")

    def test_legacy_installation_proof_requires_migrated_schema6_lineage(self):
        legacy_ledger = [(version, "create-migration-ledger" if version == 7 else MIGRATION_NAMES[version - 1])
                         for version in range(7, SCHEMA_VERSION + 1)]
        self.assertTrue(_legacy_02_proven(legacy_ledger))
        self.assertFalse(_legacy_02_proven([(SCHEMA_VERSION, f"initialize-schema-{SCHEMA_VERSION}")]))
        self.assertFalse(_legacy_02_proven(legacy_ledger[:-1]))

    def test_nonterminal_operation_keeps_structured_handle_without_fake_success(self):
        handle = {"id": "operation-test", "state": "running", "terminalOutcome": None}
        response = SimpleNamespace(ok=True, data=handle, error=None, operation_handle=handle)
        _, result = _complete(None, response)
        self.assertEqual(result, ("pending", {"operation_handle": handle}))

    def test_public_plan_run_cached_and_forced_run_check_and_cancel(self):
        code, planned = self.cli("plan", "b1", "--gate", "staging")
        self.assertEqual(code, 0, planned)
        data = planned["data"]
        self.assertIn("plan", data)
        self.assertIn("candidate", data)
        self.assertEqual(data["plan"]["id"], data["plan_id"])
        self.assertEqual(len(data["changed"]), 1001)
        self.assertEqual(data["candidate"]["base"], git(self.fixture.authority, "rev-parse", data["candidate"]["target"]))
        self.assertNotEqual(data["candidate"]["commit"], data["candidate"]["base"])

        code, fresh = self.cli("run", data["plan_id"])
        self.assertEqual(code, 0, fresh)
        self.assertFalse(fresh["data"]["reused"])
        self.assertIn("receipt", fresh["data"])
        self.assertIn("files", fresh["data"]["checks"][0])
        self.assertIn("metrics", fresh["data"]["checks"][0])

        code, cached = self.cli("run", data["plan_id"])
        self.assertEqual(code, 0, cached)
        self.assertTrue(cached["data"]["reused"])
        self.assertIn("receipt", cached["data"])

        code, forced = self.cli("run", data["plan_id"], "--force-fresh")
        self.assertEqual(code, 0, forced)
        self.assertFalse(forced["data"]["reused"])
        self.assertNotEqual(forced["data"]["run_id"], fresh["data"]["run_id"])

        receipt = fresh["data"]["receipt_id"]
        code, checked = self.cli("check", receipt)
        self.assertEqual(code, 0, checked)
        self.assertEqual(checked["status"], "ok")
        self.assertEqual(checked["data"]["status"], "valid")
        self.assertTrue(checked["data"]["authorizes"])
        self.assertIn("receipt", checked["data"])

        code, invalid = self.cli("check", receipt, "--target", "refs/heads/not-the-target")
        self.assertEqual(code, 2, invalid)
        self.assertEqual(invalid["data"]["status"], "invalid")

        self.fixture.external_commit("dev", "ledger.txt", "total = 2\n")
        code, stale = self.cli("check", receipt)
        self.assertEqual(code, 6, stale)
        self.assertEqual(stale["status"], "stale")

        code, cancelled = self.cli("cancel", fresh["data"]["run_id"])
        self.assertEqual(code, 0, cancelled)
        self.assertEqual(cancelled["data"]["state"], "completed")
        self.assertFalse(cancelled["data"]["cancel_requested"])

        with self.fixture.context() as ctx:
            self.assertEqual(ctx.store.connection.execute("SELECT count(*) FROM runs").fetchone()[0], 2)
            methods = {row[0] for row in ctx.store.connection.execute("SELECT DISTINCT method FROM operations")}
        self.assertTrue({"plan.create", "run.start", "run.cancel"}.issubset(methods))

    def test_failed_run_and_failed_receipt_check_keep_legacy_exit_classes(self):
        failed = Fixture(policy=quality_policy(["python3", "-c", "raise SystemExit(7)"]))
        self.addCleanup(failed.close)
        self.prepare_fixture(failed)
        original = self.fixture
        self.fixture = failed
        try:
            code, planned = self.cli("plan", "b1", "--gate", "staging")
            self.assertEqual(code, 0, planned)
            code, run_result = self.cli("run", planned["data"]["plan_id"])
            self.assertEqual(code, 7, run_result)
            self.assertEqual(run_result["status"], "failed")
            self.assertIn("receipt_id", run_result["error"].get("data", {}))
            receipt = run_result["error"]["data"]["receipt_id"]
            code, checked = self.cli("check", receipt)
            self.assertEqual(code, 7, checked)
            self.assertEqual(checked["status"], "failed")
            self.assertEqual(checked["data"]["status"], "failed")
            self.assertFalse(checked["data"]["authorizes"])
        finally:
            self.fixture = original

    def test_fresh_unconfigured_state_and_enforced_record_fail_closed(self):
        path = self.fixture.state / "starlings-service.json"
        path.unlink()
        code, result = self.cli("plan", "b1", "--gate", "staging")
        self.assertEqual(code, 2, result)
        self.assertEqual(result["error"]["code"], "service_configuration")
        config = {
            "schema": 1, "authority": str(self.fixture.authority),
            "deploymentMode": "enforced", "modeGeneration": "enforced-v1",
        }
        path.write_text(json.dumps(config, sort_keys=True, separators=(",", ":")) + "\n")
        path.chmod(0o600)
        code, result = self.cli("plan", "b1", "--gate", "staging")
        self.assertEqual(code, 2, result)
        self.assertEqual(result["error"]["code"], "service_configuration")


if __name__ == "__main__":
    unittest.main()
