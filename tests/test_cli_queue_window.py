"""Public CLI coverage for worker enqueue and exact window recovery."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import unittest

from fixtures import Fixture, environment
from starlings import audit, batches, gitops, release_windows


class CliQueueWindowTests(unittest.TestCase):
    def setUp(self):
        self.fixture = Fixture()
        self.addCleanup(self.fixture.close)

    def configure(self, roles):
        with self.fixture.context():
            pass
        path = self.fixture.state / "starlings-service.json"
        value = {
            "schema": 2, "authority": str(self.fixture.authority),
            "deploymentMode": "cooperative", "modeGeneration": "queue-window-cli-v1",
            "cooperativeRoles": list(roles),
        }
        path.write_text(json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
        path.chmod(0o600)

    def cli(self, *arguments):
        env = environment()
        env.pop("STARLINGS_TEST_GUEST_IMAGE", None)
        env.pop("STARLINGS_TEST_GUEST_ROOT", None)
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
        command = [
            sys.executable, "-m", "starlings", *arguments,
            "--state-dir", str(self.fixture.state),
            "--directory", str(self.fixture.project), "--json",
        ]
        result = subprocess.run(command, cwd=Path(__file__).resolve().parents[1],
                                env=env, capture_output=True, text=True, check=False)
        self.assertEqual(result.stderr, "", result.stderr)
        return result.returncode, json.loads(result.stdout)

    def _active_window(self, target, name):
        operation = "window-cli-" + name
        with self.fixture.context() as context:
            with audit.scope(context.store, method="release.execute", operation_id=operation,
                             correlation_id="corr-" + operation):
                window = release_windows.begin(
                    context.store, str(self.fixture.authority), target,
                    operation_id=operation, correlation_id="corr-" + operation,
                    request_digest="a" * 64,
                    protected_targets=(f"target:{self.fixture.authority}:{target}",),
                )
            context.store.connection.execute(
                "UPDATE leases SET expires=0 WHERE resource=?",
                ("release-window:" + window["id"],),
            )
        return window["id"]

    def test_enqueue_uses_trusted_assignment_and_returns_only_pending_queue_state(self):
        self.configure(["worker"])
        with self.fixture.context() as context:
            batches.prepare(context, "queue-one", ["lane-one"], str(self.fixture.authority))
            batches.assign(context, "queue-one", "task-one", "lane-one", "cooperative-local-owner", [])[1]
            batches.assign(context, "queue-one", "task-other", "lane-one", "different-worker", [])[1]
            batch = context.store.connection.execute(
                "SELECT staging FROM batches WHERE name='queue-one'",
            ).fetchone()
            target = "refs/heads/" + batch["staging"]
            expected_head = gitops.ref_value(self.fixture.authority, target)
            baseline = context.store.connection.execute(
                "SELECT COUNT(*) FROM provenance_active_baselines",
            ).fetchone()[0]
            self.assertEqual(baseline, 0)
        self._active_window(target, "enqueue")

        code, result = self.cli(
            "enqueue", "queue-one", "--lane", "lane-one", "--assignment", "task-one",
        )
        self.assertEqual(code, batches.EXIT["pending"], result)
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], "pending")
        data = result["data"]
        self.assertEqual(data["state"], "accepted")
        self.assertEqual(data["phase"], "release-window-queued")
        self.assertTrue(data["operation_handle"]["id"])
        with self.fixture.context() as context:
            operation = context.store.connection.execute(
                "SELECT request_json,principal_id FROM operations WHERE method='release.enqueue'",
            ).fetchone()
            parsed = json.loads(operation["request_json"])
            self.assertEqual(operation["principal_id"], "cooperative-local-owner")
            self.assertEqual(parsed["arguments"], {
                "batch": "queue-one", "laneId": "lane-one", "assignmentId": "task-one",
            })
            self.assertEqual(parsed["expected"], {
                "resourceVersion": 0, "expectedRef": target,
                "expectedObjectId": expected_head,
            })
            self.assertEqual(context.store.connection.execute(
                "SELECT COUNT(*) FROM operations WHERE method='candidate.stage'",
            ).fetchone()[0], 0)

        code, refusal = self.cli(
            "enqueue", "queue-one", "--lane", "lane-one", "--assignment", "task-other",
        )
        self.assertEqual(code, batches.EXIT["blocked"], refusal)
        self.assertEqual(refusal["error"]["code"], "policy_denied")
        with self.fixture.context() as context:
            self.assertEqual(context.store.connection.execute(
                "SELECT COUNT(*) FROM operations WHERE method='release.enqueue'",
            ).fetchone()[0], 1)

    def test_enqueue_without_active_window_is_refused_without_accepting_work(self):
        self.configure(["worker"])
        with self.fixture.context() as context:
            batches.prepare(context, "queue-none", ["lane-none"], str(self.fixture.authority))
            batches.assign(context, "queue-none", "task-none", "lane-none", "cooperative-local-owner", [])[1]
        code, result = self.cli(
            "enqueue", "queue-none", "--lane", "lane-none", "--assignment", "task-none",
        )
        self.assertEqual(code, batches.EXIT["blocked"], result)
        self.assertEqual(result["error"]["code"], "policy_denied")
        with self.fixture.context() as context:
            self.assertEqual(context.store.connection.execute(
                "SELECT COUNT(*) FROM operations WHERE method='release.enqueue'",
            ).fetchone()[0], 0)

    def test_window_recovery_reports_ambiguous_as_parked_and_keeps_window_active(self):
        self.configure(["coordinator"])
        target = "refs/heads/dev"
        window_id = self._active_window(target, "ambiguous")
        # An unconfirmed publication intent bound to the operation means the
        # durable state cannot prove that nothing landed or was published.
        with self.fixture.context() as context:
            context.store.connection.execute(
                "INSERT INTO authority_journal(id, operation, state, details, created, updated) VALUES (?,?,?,?,?,?)",
                ("authority-window-cli-ambiguous", "publish", "intent", json.dumps({
                    "authority": str(self.fixture.authority), "operationId": "window-cli-ambiguous",
                    "correlationId": "corr-window-cli-ambiguous",
                }), context.store.clock(), context.store.clock()),
            )
            context.store.connection.commit()
        code, result = self.cli(
            "recover", "--window", window_id, "--evidence-ref", "evidence:fictional-operator-record",
        )
        self.assertEqual(code, batches.EXIT["parked"], result)
        self.assertEqual(result["status"], "parked")
        self.assertEqual(result["data"]["state"], "ambiguous")
        self.assertEqual(result["data"]["outcome"], "ambiguous")
        with self.fixture.context() as context:
            current = release_windows.get(context.store, window_id)
            self.assertEqual(current["state"], "ambiguous")
            active = release_windows.active(context.store, str(self.fixture.authority), target)
            self.assertEqual(active["id"], window_id)

    def test_window_recovery_closes_a_window_that_landed_and_published_nothing(self):
        self.configure(["coordinator"])
        target = "refs/heads/dev"
        window_id = self._active_window(target, "nothing-landed")
        code, result = self.cli(
            "recover", "--window", window_id, "--evidence-ref", "evidence:fictional-operator-record",
        )
        self.assertEqual(code, batches.EXIT["ok"], result)
        self.assertEqual((result["data"]["state"], result["data"]["outcome"]), ("closed", "reconciled"))
        self.assertEqual(result["data"]["evidence"]["resolution"], "not-applied")
        with self.fixture.context() as context:
            self.assertIsNone(release_windows.active(context.store, str(self.fixture.authority), target))

    def test_window_recovery_rejects_foreign_window_id_in_trusted_factory(self):
        self.configure(["coordinator"])
        operation = "window-cli-foreign"
        foreign_authority = str(self.fixture.root / "foreign.git")
        with self.fixture.context() as context:
            with audit.scope(context.store, method="release.execute", operation_id=operation,
                             correlation_id="corr-" + operation):
                foreign = release_windows.begin(
                    context.store, foreign_authority, "refs/heads/dev",
                    operation_id=operation, correlation_id="corr-" + operation,
                    request_digest="b" * 64,
                    protected_targets=(f"target:{foreign_authority}:refs/heads/dev",),
                )
        code, result = self.cli(
            "recover", "--window", foreign["id"], "--evidence-ref", "evidence:foreign-window",
        )
        self.assertEqual(code, batches.EXIT["invalid"], result)
        self.assertEqual(result["error"]["code"], "invalid")
