"""Public subprocess coverage for authority-bound read-only inspection."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

from fixtures import Fixture, environment, git
from starlings import audit, batches, gitops, release_windows, signer, verifier
from starlings.policy import preset, render
from starlings.service import AuthorityContext, AuthorityService, InProcessClient, ModeConfiguration, Request


class CliInspectionTests(unittest.TestCase):
    def setUp(self):
        self.marker_root = tempfile.TemporaryDirectory(prefix="starlings-inspection-")
        self.addCleanup(self.marker_root.cleanup)
        marker = Path(self.marker_root.name)
        started = marker / "check-started"
        release = marker / "release-check"
        wait_check = [
            "python3", "-c",
            "import pathlib,time; started=pathlib.Path(%r); release=pathlib.Path(%r); started.write_text('ready'); "
            "exec(\"while not release.exists(): time.sleep(0.01)\")" % (str(started), str(release)),
        ]
        policy = preset("each-lane-release")
        policy["project"] = "fixture-project"
        policy["checks"] = {"pass": wait_check}
        for gate in ("task", "staging", "release"):
            policy["gates"][gate]["checks"] = ["pass"]
        policy["gates"]["staging"]["scope"] = "full"
        self.policy = render(policy)
        self.fixture = Fixture(policy=self.policy)
        self.addCleanup(self.fixture.close)
        with self.fixture.context() as context:
            verifier.trust(context, str(self.fixture.authority), self.fixture.head("dev"), "review:policy")
            signer.init(context.root)
            batches.prepare(context, "b1", ["ledger"], str(self.fixture.authority))
            assigned = batches.assign(context, "b1", "solo", "ledger", "cooperative-local-owner", [])[1]
            worktree = Path(assigned["worktree"])
            (worktree / "ledger.txt").write_text("total = 1\n")
            git(worktree, "add", "-A")
            git(worktree, "commit", "--quiet", "-m", "change")
            head = git(worktree, "rev-parse", "HEAD")
            batches.handoff(context, "b1", "solo", head, "review:task", [])
            batches.assemble(context, "b1", "ledger")
            batches.freeze(context, "b1", "ledger")
            batches.stage(context, "b1", ["ledger"])
        config = {
            "schema": 1,
            "authority": str(self.fixture.authority),
            "deploymentMode": "cooperative",
            "modeGeneration": "cli-inspection-v1",
        }
        path = self.fixture.state / "starlings-service.json"
        path.write_text(json.dumps(config, sort_keys=True, separators=(",", ":")) + "\n")
        path.chmod(0o600)
        self.marker = release
        self.started = started

    def command(self, *args):
        env = environment()
        env.pop("STARLINGS_TEST_GUEST_IMAGE", None)
        env.pop("STARLINGS_TEST_GUEST_ROOT", None)
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
        argv = [sys.executable, "-m", "starlings", *args,
                "--state-dir", str(self.fixture.state),
                "--directory", str(self.fixture.project), "--json"]
        return subprocess.run(argv, cwd=Path(__file__).resolve().parents[1], env=env,
                               capture_output=True, text=True, check=False)

    def cli(self, *args):
        result = self.command(*args)
        self.assertEqual(result.stderr, "", result.stderr)
        return result.returncode, json.loads(result.stdout)

    def state_snapshot(self):
        state_files = []
        for suffix in ("", "-wal", "-shm"):
            path = Path(str(self.fixture.state / "starlings.db") + suffix)
            state_files.append((path.exists(), path.read_bytes() if path.exists() else None,
                                path.stat().st_mode if path.exists() else None,
                                path.stat().st_mtime_ns if path.exists() else None))
        config = self.fixture.state / "starlings-service.json"
        config_state = (config.exists(), config.read_bytes() if config.exists() else None,
                        config.stat().st_mode if config.exists() else None,
                        config.stat().st_mtime_ns if config.exists() else None)
        return state_files, config_state, git(self.fixture.authority, "show-ref")

    def _window(self, identifier, target, *, foreign=False, close=False, parked=False):
        authority = str(self.fixture.root / "foreign-authority.git") if foreign else str(self.fixture.authority)
        operation = "inspection-" + identifier
        with self.fixture.context() as context:
            with audit.scope(context.store, method="release.execute", operation_id=operation,
                             correlation_id="corr-" + operation):
                window = release_windows.begin(
                    context.store, authority, target,
                    operation_id=operation, correlation_id="corr-" + operation,
                    request_digest=("a" if not foreign else "b") * 64,
                )
                if parked:
                    permit = release_windows.issue_write_permit(context.store, window["id"], window["_lease"])
                    window = release_windows.transition(
                        context.store, window["id"], window["version"], "parked",
                        evidence={"phase": "waiting", "secret": "must-not-appear"}, permit=permit,
                    )
                elif close:
                    permit = release_windows.issue_write_permit(context.store, window["id"], window["_lease"])
                    window = release_windows.close(
                        context.store, window["id"], window["version"], "success",
                        evidence={"observed": "done", "secret": "must-not-appear"}, permit=permit,
                    )
        return window["id"]

    def test_release_window_public_inspection_is_bound_and_does_not_mutate_state(self):
        active_id = self._window("active", "refs/heads/active")
        parked_id = self._window("parked", "refs/heads/parked", parked=True)
        closed_id = self._window("closed", "refs/heads/closed", close=True)
        foreign_id = self._window("foreign", "refs/heads/foreign", foreign=True)
        before_db = (self.fixture.state / "starlings.db").read_bytes()
        config = self.fixture.state / "starlings-service.json"
        before_config = (config.read_bytes(), config.stat().st_mode, config.stat().st_mtime_ns)
        before_refs = git(self.fixture.authority, "show-ref")
        with self.fixture.context() as context:
            before_counts = tuple(context.store.connection.execute(
                f"SELECT COUNT(*) FROM {table}",
            ).fetchone()[0] for table in ("release_windows", "operations", "audit_events", "leases"))

        code, result = self.cli("inspect", "release-window", "--id", active_id)
        self.assertEqual(code, 0, result)
        self.assertEqual(result["data"]["resourceType"], "release-window")
        self.assertEqual(result["data"]["resource"]["state"], "open")
        self.assertNotIn(str(self.fixture.authority), json.dumps(result))
        self.assertNotIn("secret", json.dumps(result))
        code, active = self.cli("inspect", "release-window", "--active", "--target", "refs/heads/active")
        self.assertEqual(code, 0, active)
        self.assertEqual(active["data"]["resource"]["id"], active_id)
        code, ambiguous = self.cli("inspect", "release-window", "--active")
        self.assertEqual(code, 3, ambiguous)
        self.assertEqual(ambiguous["error"]["code"], "active_window_ambiguous")
        code, result = self.cli("inspect", "release-window", "--id", parked_id)
        self.assertEqual((code, result["data"]["resource"]["state"]), (0, "parked"))
        code, result = self.cli("inspect", "release-window", "--id", closed_id)
        self.assertEqual((code, result["data"]["resource"]["state"], result["data"]["resource"]["outcome"]),
                         (0, "closed", "success"))
        for identifier in ("window_missing", foreign_id):
            code, result = self.cli("inspect", "release-window", "--id", identifier)
            self.assertEqual(code, 2, result)
            self.assertEqual(result["error"]["code"], "not_found")
        code, result = self.cli("inspect", "release-window", "--active", "--target", "refs/heads/foreign")
        self.assertEqual(code, 2, result)
        self.assertEqual(result["error"]["code"], "not_found")

        self.assertEqual((self.fixture.state / "starlings.db").read_bytes(), before_db)
        self.assertEqual((config.read_bytes(), config.stat().st_mode, config.stat().st_mtime_ns), before_config)
        self.assertEqual(git(self.fixture.authority, "show-ref"), before_refs)
        with self.fixture.context() as context:
            after_counts = tuple(context.store.connection.execute(
                f"SELECT COUNT(*) FROM {table}",
            ).fetchone()[0] for table in ("release_windows", "operations", "audit_events", "leases"))
        self.assertEqual(after_counts, before_counts)

    def test_public_operation_inspection_covers_queued_terminal_and_running_rows(self):
        code, planned = self.cli("plan", "b1", "--gate", "staging")
        self.assertEqual(code, 0, planned)
        with self.fixture.context() as context:
            plan_operation = context.store.connection.execute(
                "SELECT id FROM operations WHERE method='plan.create' ORDER BY created DESC LIMIT 1",
            ).fetchone()["id"]
        before_inspect = self.state_snapshot()
        code, terminal = self.cli("inspect", "operation", plan_operation)
        self.assertEqual(code, 0, terminal)
        terminal_resource = terminal["data"]["resource"]
        self.assertEqual(terminal_resource["method"], "plan.create")
        self.assertEqual(len(terminal_resource["requestDigest"]), 64)
        self.assertEqual(terminal["data"]["resource"]["state"], "succeeded")
        self.assertIs(terminal_resource["terminalOutcome"]["ok"], True)
        self.assertEqual(len(terminal_resource["terminalOutcome"]["data"]["resultArtifact"]["digest"]), 64)
        self.assertEqual(self.state_snapshot(), before_inspect)
        code, missing = self.cli("inspect", "operation", "operation_missing")
        self.assertEqual(code, 2, missing)
        self.assertEqual(missing["error"]["code"], "not_found")
        self.assertEqual(self.state_snapshot(), before_inspect)
        with self.fixture.context() as context:
            authority_context = AuthorityContext(
                ModeConfiguration.bootstrap({
                    "deploymentMode": "cooperative", "modeGeneration": "cli-inspection-v1",
                    "modeConfigurationDigest": "sha256:" + "a" * 64,
                }), principal_id="cooperative-local-owner", roles=frozenset({"policy_role"}),
            )
            service = AuthorityService(context, authority_context, self.fixture.authority)
            foreign_operation_id, error = service.operations.accept(
                Request("release.execute", {}, {}, "foreign-operation-key"),
                authority_evaluation=service._audit_evaluation("release.execute"),
            )
            self.assertIsNone(error)
            foreign_authority = str(self.fixture.root / "foreign-authority.git")
            with audit.scope(
                context.store, method="release.execute", operation_id=foreign_operation_id,
                correlation_id="corr_" + foreign_operation_id[3:],
            ):
                release_windows.begin(
                    context.store, foreign_authority, "refs/heads/main",
                    operation_id=foreign_operation_id,
                    correlation_id="corr_" + foreign_operation_id[3:],
                    request_digest="d" * 64,
                )
        before_foreign_inspect = self.state_snapshot()
        code, foreign = self.cli("inspect", "operation", foreign_operation_id)
        self.assertEqual(code, 2, foreign)
        self.assertEqual(foreign["error"]["code"], "not_found")
        self.assertNotIn(str(self.fixture.root / "foreign-authority.git"), json.dumps(foreign))
        self.assertEqual(self.state_snapshot(), before_foreign_inspect)

        # A real staging-queue acceptance provides an accepted queued handle.
        with self.fixture.context() as context:
            authority_context = AuthorityContext(
                ModeConfiguration.bootstrap({
                    "deploymentMode": "cooperative", "modeGeneration": "cli-inspection-v1",
                    "modeConfigurationDigest": "sha256:" + "a" * 64,
                }), principal_id="cooperative-local-owner",
                roles=frozenset({"policy_role", "staging", "worker"}),
            )
            client = InProcessClient(AuthorityService(context, authority_context, self.fixture.authority))
            # Prepare one real worker request while an owner-created active
            # window pins its batch to the authority.
            batches.prepare(context, "queue-batch", ["queued"], str(self.fixture.authority))
            batches.assign(
                context, "queue-batch", "queue-task", "queued", "cooperative-local-owner", [],
            )[1]
            batch_row = context.store.connection.execute(
                "SELECT staging FROM batches WHERE name='queue-batch'",
            ).fetchone()
            target = "refs/heads/" + batch_row["staging"]
            current_head = gitops.ref_value(self.fixture.authority, target)
            operation_id = "queued-inspection-op"
            with audit.scope(context.store, method="release.execute", operation_id=operation_id,
                             correlation_id="corr-" + operation_id):
                window = release_windows.begin(
                    context.store, str(self.fixture.authority), target,
                    operation_id=operation_id, correlation_id="corr-" + operation_id,
                    request_digest="c" * 64,
                )
            accepted = client.accept_operation(Request(
                "release.enqueue", {"batch": "queue-batch", "laneId": "queued",
                                    "assignmentId": "queue-task"},
                {"resourceVersion": 0, "expectedRef": target, "expectedObjectId": current_head},
                "queued-inspection-key",
            ))
            self.assertTrue(accepted.ok, accepted.error)
            queued_id = accepted.data["operation"]["id"]
            self.assertEqual(accepted.data["operation"]["phase"], "release-window-queued")
            with audit.scope(context.store, method="release.execute", operation_id=operation_id,
                             correlation_id="corr-" + operation_id):
                permit = release_windows.issue_write_permit(context.store, window["id"], window["_lease"])
                release_windows.close(
                    context.store, window["id"], window["version"], "success",
                    evidence={"observed": "queued-request-retained"}, permit=permit,
                )
        before_queued_inspect = self.state_snapshot()
        code, queued = self.cli("inspect", "operation", queued_id)
        self.assertEqual(code, 0, queued)
        self.assertEqual(queued["data"]["resource"]["state"], "accepted")
        self.assertEqual(queued["data"]["resource"]["phase"], "release-window-queued")
        self.assertNotIn(str(self.fixture.authority), json.dumps(queued))
        self.assertEqual(self.state_snapshot(), before_queued_inspect)

        code, planned = self.cli("plan", "b1", "--gate", "staging")
        self.assertEqual(code, 0, planned)
        run_plan = self.cli("plan", "b1", "--gate", "staging")
        self.assertEqual(run_plan[0], 0, run_plan[1])
        env = environment()
        env.pop("STARLINGS_TEST_GUEST_IMAGE", None)
        env.pop("STARLINGS_TEST_GUEST_ROOT", None)
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
        process = subprocess.Popen(
            [sys.executable, "-m", "starlings", "run", run_plan[1]["data"]["plan_id"],
             "--state-dir", str(self.fixture.state), "--directory", str(self.fixture.project), "--json"],
            cwd=Path(__file__).resolve().parents[1], env=env,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        reached_barrier = False
        try:
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline and not self.started.exists():
                time.sleep(0.01)
            reached_barrier = self.started.exists()
            if reached_barrier:
                with self.fixture.context() as context:
                    row = context.store.connection.execute(
                        "SELECT id FROM operations WHERE method='run.start' AND state='running' ORDER BY created DESC LIMIT 1",
                    ).fetchone()
                self.assertIsNotNone(row)
                code, running = self.cli("inspect", "operation", row["id"])
                self.assertEqual(code, 0, running)
                self.assertEqual(running["data"]["resource"]["state"], "running")
                self.assertTrue(running["data"]["resource"]["reconciliationRequired"])
        finally:
            self.marker.touch()
            stdout, stderr = process.communicate(timeout=30)
        self.assertTrue(reached_barrier, f"the real local check did not reach its barrier: {stdout!r} {stderr!r}")
        self.assertEqual(stderr, "", stderr)
        self.assertEqual(process.returncode, 0, stdout)
        self.assertEqual(json.loads(stdout)["ok"], True)

    def test_bootstrap_rejects_unconfigured_and_enforced_modes_without_state_writes(self):
        config = self.fixture.state / "starlings-service.json"
        before_db = (self.fixture.state / "starlings.db").read_bytes()
        config.unlink()
        code, result = self.cli("inspect", "release-window", "--active")
        self.assertEqual(code, 2, result)
        self.assertEqual(result["error"]["code"], "service_configuration")
        self.assertEqual((self.fixture.state / "starlings.db").read_bytes(), before_db)
        config.write_text(json.dumps({
            "schema": 1, "authority": str(self.fixture.authority),
            "deploymentMode": "enforced", "modeGeneration": "enforced-v1",
        }, sort_keys=True, separators=(",", ":")) + "\n")
        config.chmod(0o600)
        before_config = (config.read_bytes(), config.stat().st_mode, config.stat().st_mtime_ns)
        code, result = self.cli("inspect", "operation", "unknown")
        self.assertEqual(code, 2, result)
        self.assertEqual(result["error"]["code"], "service_configuration")
        self.assertEqual((self.fixture.state / "starlings.db").read_bytes(), before_db)
        self.assertEqual((config.read_bytes(), config.stat().st_mode, config.stat().st_mtime_ns), before_config)


if __name__ == "__main__":
    unittest.main()
