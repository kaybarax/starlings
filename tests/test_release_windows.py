from pathlib import Path
import json
import sqlite3
import tempfile
import threading
import unittest
from unittest.mock import patch

from starlings import audit, release_windows, store, upstream
from test_release import FAIL, ReleaseCase


class ReleaseWindowStateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "state.sqlite3"
        self.store = store.Store(self.path)
        self.addCleanup(self.store.close)

    def start(self, operation="op-1", authority="authority-A", target="refs/heads/main", digest="a" * 64):
        with audit.scope(self.store, method="release.execute", operation_id=operation, correlation_id="corr-" + operation) as context:
            return release_windows.begin(
                self.store, authority, target, operation_id=context.operation_id,
                correlation_id=context.correlation_id, request_digest=digest,
            )

    def mutate(self, operation, callback):
        with audit.scope(self.store, method="release.execute", operation_id=operation, correlation_id="corr-" + operation):
            return callback()

    def test_success_failure_and_reconciliation_are_explicit_terminal_outcomes(self):
        success = self.start()
        self.assertEqual((success["state"], success["version"], success["outcome"]), ("open", 1, None))
        closed = self.mutate("op-1", lambda: release_windows.close(
            self.store, success["id"], 1, "success", evidence={"observed": "published"},
        ))
        self.assertEqual((closed["state"], closed["outcome"], closed["version"]), ("closed", "success", 2))

        failed = self.start("op-2", target="refs/heads/stable")
        failed = self.mutate("op-2", lambda: release_windows.close(
            self.store, failed["id"], 1, "failure", evidence={"reason": "check-failed"},
        ))
        self.assertEqual((failed["state"], failed["outcome"]), ("closed", "failure"))

        pending = self.start("op-parked", target="refs/heads/pending")
        parked = self.mutate("op-parked", lambda: release_windows.transition(
            self.store, pending["id"], 1, "parked", evidence={"phase": "run", "status": "pending"},
        ))
        with self.assertRaises(release_windows.WindowConflict):
            self.mutate("op-parked", lambda: release_windows.close(
                self.store, pending["id"], 2, "failure", evidence={"reason": "not-terminal"},
            ))
        reconciled_parked = self.mutate("op-parked", lambda: release_windows.close(
            self.store, pending["id"], parked["version"], "reconciled", evidence={"observed": "runner-finished"},
        ))
        self.assertEqual((reconciled_parked["state"], reconciled_parked["outcome"]), ("closed", "reconciled"))

        uncertain = self.start("op-3", target="refs/heads/next")
        parked = self.mutate("op-3", lambda: release_windows.transition(
            self.store, uncertain["id"], 1, "ambiguous", evidence={"phase": "publish", "ack": "unknown"},
        ))
        self.assertEqual((parked["state"], parked["version"]), ("ambiguous", 2))
        with self.assertRaises(release_windows.WindowConflict):
            self.mutate("op-3", lambda: release_windows.close(
                self.store, uncertain["id"], 2, "success", evidence={"published": True},
            ))
        reconciled = self.mutate("op-3", lambda: release_windows.close(
            self.store, uncertain["id"], 2, "reconciled", evidence={"observed": "published"},
        ))
        self.assertEqual((reconciled["state"], reconciled["outcome"], reconciled["version"]), ("closed", "reconciled", 3))

    def test_operation_retries_conflicts_and_stale_versions_are_honest(self):
        opened = self.start()
        replay = self.start()
        self.assertEqual(replay["id"], opened["id"])
        self.assertTrue(replay["replayed"])
        with self.assertRaises(release_windows.WindowConflict):
            self.start("op-1", digest="b" * 64)
        with self.assertRaises(release_windows.WindowConflict):
            self.start("op-2")
        closed = self.mutate("op-1", lambda: release_windows.close(
            self.store, opened["id"], 1, "success", evidence={"result": "done"},
        ))
        again = self.mutate("op-1", lambda: release_windows.close(
            self.store, opened["id"], 1, "success", evidence={"result": "done"},
        ))
        self.assertEqual(again, closed)
        with self.assertRaises(release_windows.WindowConflict):
            self.mutate("op-1", lambda: release_windows.close(
                self.store, opened["id"], 2, "failure", evidence={"result": "conflict"},
            ))
        with self.assertRaises(release_windows.StaleWindowVersion):
            self.mutate("op-1", lambda: release_windows.transition(
                self.store, opened["id"], 1, "parked", evidence={"reason": "stale"},
            ))

    def test_audit_failure_rolls_back_window_open(self):
        with audit.scope(self.store, method="release.execute", operation_id="op-audit", correlation_id="corr-audit") as context:
            with patch("starlings.release_windows.audit.append", side_effect=audit.AuditFailure("injected")):
                with self.assertRaises(audit.AuditFailure):
                    release_windows.begin(
                        self.store, "authority-A", "refs/heads/main",
                        operation_id=context.operation_id, correlation_id=context.correlation_id,
                        request_digest="a" * 64,
                    )
        self.assertEqual(self.store.connection.execute("SELECT count(*) FROM release_windows").fetchone()[0], 0)

    def test_active_window_survives_store_reopen(self):
        opened = self.start()
        self.store.close()
        self.store = store.Store(self.path)
        self.assertEqual(release_windows.active(self.store, "authority-A", "refs/heads/main")["id"], opened["id"])

    def test_frozen_inputs_are_immutable_across_retry_and_store_reopen(self):
        opened = self.start()
        supplied = {
            "authority": "authority-A", "target": "refs/heads/main",
            "candidate": {"commit": "a" * 40},
            "policy": {"digest": "b" * 64, "source": "[gates]\n"},
            "plan": {"id": "plan:exact"},
            "refs": {"release": "c" * 40, "staging": "d" * 40},
            "approvals": [{"id": "approval-1", "record": {"review": "review:1"}}],
        }
        frozen = self.mutate("op-1", lambda: release_windows.freeze_inputs(self.store, opened["id"], supplied))
        supplied["candidate"]["commit"] = "e" * 40
        supplied["approvals"].clear()
        replay = self.mutate("op-1", lambda: release_windows.freeze_inputs(self.store, opened["id"], {
            "authority": "authority-A", "target": "refs/heads/main",
            "candidate": {"commit": "a" * 40}, "policy": {"digest": "b" * 64, "source": "[gates]\n"},
            "plan": {"id": "plan:exact"}, "refs": {"release": "c" * 40, "staging": "d" * 40},
            "approvals": [{"id": "approval-1", "record": {"review": "review:1"}}],
        }))
        self.assertTrue(replay["replayed"])
        self.assertEqual(replay["inputs"]["candidate"]["commit"], "a" * 40)
        self.assertEqual(replay["inputs"]["approvals"][0]["id"], "approval-1")
        with self.assertRaises(release_windows.WindowConflict):
            self.mutate("op-1", lambda: release_windows.freeze_inputs(
                self.store, opened["id"], {**replay["inputs"], "refs": {"release": "f" * 40}},
            ))
        with self.assertRaises(release_windows.WindowConflict):
            self.mutate("op-1", lambda: release_windows.freeze_inputs(
                self.store, opened["id"], {**replay["inputs"], "target": "refs/heads/other"},
            ))
        with self.assertRaises(audit.AuditFailure):
            self.mutate("unrelated-operation", lambda: release_windows.freeze_inputs(
                self.store, opened["id"], replay["inputs"],
            ))
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.connection.execute(
                "UPDATE release_window_inputs SET inputs_json = '{}' WHERE window_id = ?", (opened["id"],),
            )
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.connection.execute("DELETE FROM release_window_inputs WHERE window_id = ?", (opened["id"],))
        self.store.close()
        self.store = store.Store(self.path)
        pinned = release_windows.frozen_inputs(self.store, opened["id"])
        self.assertEqual((pinned["inputs"], pinned["digest"]), (frozen["inputs"], frozen["digest"]))
        self.assertEqual(release_windows.active(self.store, "authority-A", "refs/heads/main")["state"], "open")
        drifted = json.loads(json.dumps(pinned["inputs"]))
        drifted["refs"]["release"] = "f" * 40
        drifted["approvals"][0]["record"]["review"] = "review:changed"
        with self.assertRaises(release_windows.WindowConflict):
            self.mutate("op-1", lambda: release_windows.freeze_inputs(self.store, opened["id"], drifted))

    def test_freeze_validates_the_serialized_snapshot_not_a_mutated_alias(self):
        opened = self.start(target="refs/heads/toctou")
        supplied = {"authority": "authority-A", "target": "refs/heads/toctou", "refs": {"main": "a" * 40}}
        encode = release_windows._json

        def mutate_after_encode(value, max_bytes=64 * 1024):
            encoded = encode(value, max_bytes)
            value["target"] = "refs/heads/replaced"
            value["refs"]["main"] = "b" * 40
            return encoded

        with patch("starlings.release_windows._json", side_effect=mutate_after_encode):
            frozen = self.mutate("op-1", lambda: release_windows.freeze_inputs(self.store, opened["id"], supplied))
        self.assertEqual(frozen["inputs"]["target"], "refs/heads/toctou")
        self.assertEqual(frozen["inputs"]["refs"]["main"], "a" * 40)

    def test_concurrent_openers_cannot_create_two_active_windows(self):
        gate = threading.Barrier(2)
        outcomes = []

        def worker(index):
            operation = f"race-{index}"
            worker_store = store.Store(self.path)
            try:
                with audit.scope(worker_store, method="release.execute", operation_id=operation, correlation_id="corr-" + operation) as context:
                    gate.wait(timeout=5)
                    result = release_windows.begin(
                        worker_store, "authority-race", "refs/heads/main",
                        operation_id=context.operation_id, correlation_id=context.correlation_id,
                        request_digest=str(index) * 64,
                    )
                outcomes.append(("opened", result["id"]))
            except release_windows.WindowConflict:
                outcomes.append(("refused", None))
            finally:
                worker_store.close()

        threads = [threading.Thread(target=worker, args=(index,)) for index in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)
        self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assertCountEqual([item[0] for item in outcomes], ["opened", "refused"])
        self.assertEqual(self.store.connection.execute(
            "SELECT count(*) FROM release_windows WHERE authority = 'authority-race' AND state != 'closed'"
        ).fetchone()[0], 1)


class ReleaseWindowIntegrationTests(ReleaseCase):
    def window_rows(self, mirror):
        with mirror.context() as ctx:
            return [dict(row) for row in ctx.store.connection.execute("SELECT * FROM release_windows ORDER BY opened")]

    def test_actual_release_path_closes_window_after_success_and_failure(self):
        mirror = self.make()
        mirror.commit({"feature.txt": "ok\n"})
        self.ready(mirror)
        done = self.release(mirror, "publish")
        self.assertEqual(done["state"], "published")
        rows = self.window_rows(mirror)
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["target"], rows[0]["state"], rows[0]["outcome"]), ("refs/heads/main", "closed", "success"))
        with mirror.context() as ctx:
            events = [dict(row) for row in ctx.store.connection.execute(
                "SELECT * FROM audit_events WHERE correlation_id = ? ORDER BY created", (rows[0]["correlation_id"],)
            )]
        self.assertTrue(any(rows[0]["id"] in event["record"] for event in events))
        self.assertTrue(all(event["operation_id"] == rows[0]["operation_id"] for event in events))
        with mirror.context() as ctx:
            pinned = release_windows.frozen_inputs(ctx.store, rows[0]["id"])
        self.assertEqual(done["release_inputs"]["digest"], pinned["digest"])
        self.assertEqual(pinned["inputs"]["candidate"]["commit"], done["commit"])
        self.assertEqual(pinned["inputs"]["plan"]["id"], done["plan_id"])
        self.assertEqual(pinned["inputs"]["policy"]["digest"], pinned["inputs"]["plan"]["record"]["policy_digest"])
        self.assertEqual(pinned["inputs"]["refs"]["upstream"]["main"], done["release_head"])

        failed = self.make(checks={"unit": FAIL})
        failed.commit({"feature.txt": "fail\n"})
        self.ready(failed)
        refused = self.release(failed, "publish", "failed")
        self.assertEqual(refused.code, "checks-failed")
        rows = self.window_rows(failed)
        self.assertEqual((rows[0]["state"], rows[0]["outcome"]), ("closed", "failure"))

    def test_lost_publish_ack_leaves_actual_release_window_ambiguous_and_active(self):
        mirror = self.make()
        mirror.commit({"feature.txt": "one\n"})
        self.ready(mirror)
        actual_publish = upstream.publish

        def publish_then_lose_ack(*args, **kwargs):
            actual_publish(*args, **kwargs)
            raise RuntimeError("simulated lost acknowledgement")

        with patch("starlings.release.upstream.publish", side_effect=publish_then_lose_ack):
            with self.assertRaisesRegex(RuntimeError, "lost acknowledgement"):
                self.release(mirror, "publish")
        rows = self.window_rows(mirror)
        self.assertEqual((rows[0]["state"], rows[0]["outcome"]), ("ambiguous", None))
        self.assertEqual(mirror.head("main"), mirror.head("main", mirror.authority))
        retry = self.release(mirror, "publish", "blocked")
        self.assertEqual(retry.code, "release-window-active")
