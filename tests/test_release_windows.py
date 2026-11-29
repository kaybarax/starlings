from pathlib import Path
import json
import inspect
import sqlite3
import subprocess
import tempfile
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from starlings import audit, batches, gitops, promotion, provenance, release_windows, store, upstream
from starlings.service import AuthorityContext, AuthorityService, ModeConfiguration, Request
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

    def mutate(self, operation, callback, window=None):
        with audit.scope(self.store, method="release.execute", operation_id=operation, correlation_id="corr-" + operation):
            state = release_windows.get(self.store, window["id"]) if window else None
            permit = release_windows.issue_write_permit(self.store, window["id"], window["_lease"]) if window and window.get("_lease") and state["state"] == "open" else None
            return callback(permit) if inspect.signature(callback).parameters else callback()

    def test_success_failure_and_reconciliation_are_explicit_terminal_outcomes(self):
        success = self.start()
        self.assertEqual((success["state"], success["version"], success["outcome"]), ("open", 1, None))
        closed = self.mutate("op-1", lambda permit: release_windows.close(
            self.store, success["id"], 1, "success", evidence={"observed": "published"}, permit=permit,
        ), success)
        self.assertEqual((closed["state"], closed["outcome"], closed["version"]), ("closed", "success", 2))

        failed = self.start("op-2", target="refs/heads/stable")
        failed = self.mutate("op-2", lambda permit: release_windows.close(
            self.store, failed["id"], 1, "failure", evidence={"reason": "check-failed"}, permit=permit,
        ), failed)
        self.assertEqual((failed["state"], failed["outcome"]), ("closed", "failure"))

        pending = self.start("op-parked", target="refs/heads/pending")
        parked = self.mutate("op-parked", lambda permit: release_windows.transition(
            self.store, pending["id"], 1, "parked", evidence={"phase": "run", "status": "pending"}, permit=permit,
        ), pending)
        with self.assertRaises(release_windows.WindowConflict):
            self.mutate("op-parked", lambda permit: release_windows.close(
                self.store, pending["id"], 2, "failure", evidence={"reason": "not-terminal"}, permit=permit,
            ), pending)
        with self.assertRaises(release_windows.WindowConflict):
            self.mutate("op-parked", lambda permit: release_windows.close(
                self.store, pending["id"], parked["version"], "reconciled", evidence={"observed": "runner-finished"},
            ), pending)

        uncertain = self.start("op-3", target="refs/heads/next")
        parked = self.mutate("op-3", lambda permit: release_windows.transition(
            self.store, uncertain["id"], 1, "ambiguous", evidence={"phase": "publish", "ack": "unknown"}, permit=permit,
        ), uncertain)
        self.assertEqual((parked["state"], parked["version"]), ("ambiguous", 2))
        with self.assertRaises(release_windows.WindowConflict):
            self.mutate("op-3", lambda permit: release_windows.close(
                self.store, uncertain["id"], 2, "success", evidence={"published": True},
                permit=permit,
            ), uncertain)
        with self.assertRaises(release_windows.WindowConflict):
            self.mutate("op-3", lambda permit: release_windows.close(
                self.store, uncertain["id"], 2, "reconciled", evidence={"observed": "published"},
            ), uncertain)

    def test_operation_retries_conflicts_and_stale_versions_are_honest(self):
        opened = self.start()
        replay = self.start()
        self.assertEqual(replay["id"], opened["id"])
        self.assertTrue(replay["replayed"])
        with self.assertRaises(release_windows.WindowConflict):
            self.start("op-1", digest="b" * 64)
        with self.assertRaises(release_windows.WindowConflict):
            self.start("op-2")
        closed = self.mutate("op-1", lambda permit: release_windows.close(
            self.store, opened["id"], 1, "success", evidence={"result": "done"}, permit=permit,
        ), opened)
        again = self.mutate("op-1", lambda permit: release_windows.close(
            self.store, opened["id"], 1, "success", evidence={"result": "done"}, permit=permit,
        ), opened)
        self.assertEqual(again, closed)
        with self.assertRaises(release_windows.WindowConflict):
            self.mutate("op-1", lambda permit: release_windows.close(
                self.store, opened["id"], 2, "failure", evidence={"result": "conflict"},
                permit=permit,
            ), opened)
        with self.assertRaises(release_windows.StaleWindowVersion):
            self.mutate("op-1", lambda permit: release_windows.transition(
                self.store, opened["id"], 1, "parked", evidence={"reason": "stale"},
                permit=permit,
            ), opened)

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
        self.addCleanup(self.store.close)
        self.assertEqual(release_windows.active(self.store, "authority-A", "refs/heads/main")["id"], opened["id"])

    def test_window_lease_renews_exact_token_and_is_bounded_by_immutable_deadline(self):
        now = [100.0]
        self.store.clock = lambda: now[0]
        with audit.scope(self.store, method="release.execute", operation_id="op-lease", correlation_id="corr-op-lease") as context:
            opened = release_windows.begin(
                self.store, "authority-A", "refs/heads/main", operation_id=context.operation_id,
                correlation_id=context.correlation_id, request_digest="f" * 64, seconds=60,
            )
            token = opened["_lease"]["token"]
            permit = release_windows.issue_write_permit(self.store, opened["id"], opened["_lease"])
            audit_rows = self.store.connection.execute(
                "SELECT record FROM audit_events WHERE operation_id = ?", (context.operation_id,),
            ).fetchall()
            self.assertNotIn(opened["_lease"]["token"], "".join(row["record"] for row in audit_rows))
            self.assertEqual(opened["_lease"]["token"], permit.lease["token"])
            now[0] = 125
            with self.store.transaction() as connection:
                release_windows.require_write_admission(self.store, "authority-A", permit, connection=connection)
            row = self.store.connection.execute(
                "SELECT owner, token, expires FROM leases WHERE resource = ?", (opened["_lease"]["resource"],),
            ).fetchone()
            self.assertEqual((row["owner"], row["token"], row["expires"]), ("op-lease", token, 155))
            now[0] = 156
            with self.assertRaises(release_windows.WindowConflict):
                with self.store.transaction() as connection:
                    release_windows.require_write_admission(self.store, "authority-A", permit, connection=connection)
        self.assertEqual(release_windows.get(self.store, opened["id"])["state"], "open")

    def test_background_heartbeat_uses_separate_store_connection_and_exact_token(self):
        now = [100.0]
        self.store.clock = lambda: now[0]
        renewed = threading.Event()
        original = store.Store.renew_in

        def observe_renewal(instance, connection, lease, seconds, deadline):
            result = original(instance, connection, lease, seconds, deadline)
            if instance.path == self.store.path and instance is not self.store:
                renewed.set()
            return result

        with audit.scope(self.store, method="release.execute", operation_id="op-heartbeat", correlation_id="corr-op-heartbeat") as context:
            opened = release_windows.begin(
                self.store, "authority-A", "refs/heads/main", operation_id=context.operation_id,
                correlation_id=context.correlation_id, request_digest="d" * 64, seconds=60,
            )
            permit = release_windows.issue_write_permit(self.store, opened["id"], opened["_lease"])
            now[0] = 110
            with patch("starlings.release_windows._HEARTBEAT_INTERVAL_MAX", 0.01), patch.object(store.Store, "renew_in", observe_renewal):
                with release_windows.heartbeat(self.store, permit):
                    self.assertTrue(renewed.wait(2), "background heartbeat did not renew the operation lease")
                    with self.store.transaction() as connection:
                        row = connection.execute(
                            "SELECT owner, token, expires FROM leases WHERE resource = ?", (permit.lease["resource"],),
                        ).fetchone()
                    self.assertEqual((row["owner"], row["token"], row["expires"]), ("op-heartbeat", permit.lease["token"], 140))

    def test_replaced_window_lease_rejects_old_permit_and_keeps_window_blocking(self):
        with audit.scope(self.store, method="release.execute", operation_id="op-replaced", correlation_id="corr-op-replaced") as context:
            opened = release_windows.begin(
                self.store, "authority-A", "refs/heads/main", operation_id=context.operation_id,
                correlation_id=context.correlation_id, request_digest="e" * 64,
            )
            permit = release_windows.issue_write_permit(self.store, opened["id"], opened["_lease"])
            self.store.connection.execute(
                "UPDATE leases SET token = ? WHERE resource = ?", ("replacement", opened["_lease"]["resource"]),
            )
            with self.assertRaises(release_windows.WindowConflict):
                with self.store.transaction() as connection:
                    release_windows.require_write_admission(self.store, "authority-A", permit, connection=connection)
        with self.assertRaises(release_windows.WindowConflict):
            self.store.acquire("target:authority-A:refs/heads/main", "competitor", 10,
                               admission_check=lambda connection: release_windows.require_write_admission(
                                   self.store, "authority-A", connection=connection,
                               ))

    def test_stale_window_version_invalidates_the_write_permit(self):
        with audit.scope(self.store, method="release.execute", operation_id="op-stale-version", correlation_id="corr-op-stale-version"):
            opened = self.start("op-stale-version")
            permit = release_windows.issue_write_permit(self.store, opened["id"], opened["_lease"])
            release_windows.transition(self.store, opened["id"], 1, "parked",
                                       evidence={"phase": "run", "status": "pending"}, permit=permit)
            with self.assertRaises(release_windows.WindowConflict):
                with self.store.transaction() as connection:
                    release_windows.require_write_admission(self.store, "authority-A", permit, connection=connection)

    def test_stale_permit_is_rejected_after_authorized_window_close(self):
        opened = self.start("op-closed-permit")
        def close_then_reuse(permit):
            release_windows.close(self.store, opened["id"], opened["version"], "success",
                                  evidence={"result": "complete"}, permit=permit)
            with self.store.transaction() as connection:
                release_windows.require_write_admission(self.store, "authority-A", permit, connection=connection)
        with self.assertRaises(release_windows.WindowConflict):
            self.mutate("op-closed-permit", close_then_reuse, opened)

    def test_begin_and_writer_admission_serialize_both_sides_of_the_race(self):
        authority = "authority-A"
        targets = ("target:authority-A:refs/heads/main", "target:authority-A:refs/heads/dev")
        clock = [100.0]
        self.store.clock = lambda: clock[0]

        # A command that got its integration lease first prevents the window
        # from opening while its admitted write is still in flight.
        writer = self.store.acquire(targets[1], "writer-first", 30)
        barrier = threading.Barrier(2, timeout=5)
        result = {}

        def opener_after_writer():
            barrier.wait()
            other_store = store.Store(self.path, clock=lambda: clock[0])
            try:
                with audit.scope(other_store, method="release.execute", operation_id="op-writer-first") as context:
                    result["first"] = release_windows.begin(
                        other_store, authority, "refs/heads/main",
                        operation_id=context.operation_id, correlation_id=context.correlation_id,
                        request_digest="a" * 64, protected_targets=targets,
                    )
            except release_windows.WindowConflict as exc:
                result["first"] = exc
            finally:
                other_store.close()

        thread = threading.Thread(target=opener_after_writer)
        thread.start()
        barrier.wait()
        thread.join()
        self.assertIsInstance(result["first"], release_windows.WindowConflict)
        self.assertEqual(self.store.connection.execute("SELECT count(*) FROM release_windows").fetchone()[0], 0)
        self.store.release(writer)

        # If the opener gets the transaction first, a later target lease and
        # the admission check are one transaction: no competing ref writer can
        # slip between them. The injected clock keeps expiry deterministic.
        with audit.scope(self.store, method="release.execute", operation_id="op-window-first", correlation_id="corr-op-window-first") as context:
            opened = release_windows.begin(
                self.store, authority, "refs/heads/main",
                operation_id=context.operation_id, correlation_id=context.correlation_id,
                request_digest="b" * 64, protected_targets=targets,
            )
        writer_barrier = threading.Barrier(2, timeout=5)
        writer_result = {}

        def writer_after_window():
            writer_store = store.Store(self.path, clock=lambda: clock[0])
            try:
                writer_barrier.wait()
                writer_store.acquire(
                    targets[1], "writer-after-window", 30,
                    admission_check=lambda connection: release_windows.require_write_admission(
                        writer_store, authority, connection=connection,
                    ),
                )
            except release_windows.WindowConflict as exc:
                writer_result["outcome"] = exc
            finally:
                writer_store.close()

        thread = threading.Thread(target=writer_after_window)
        thread.start()
        writer_barrier.wait()
        thread.join()
        self.assertIsInstance(writer_result.get("outcome"), release_windows.WindowConflict)
        self.assertIsNone(self.store.connection.execute(
            "SELECT 1 FROM leases WHERE resource = ?", (targets[1],),
        ).fetchone())
        self.assertEqual(opened["state"], "open")
        self.mutate("op-window-first", lambda permit: release_windows.close(
                self.store, opened["id"], opened["version"], "success",
                evidence={"fixture": "writer-admission-checked"}, permit=permit,
        ), opened)

        # Even a matching persisted operation ID and correlation ID in a new
        # audit context does not reproduce the request-bound capability.
        with audit.scope(self.store, method="release.execute", operation_id="op-capability", correlation_id="corr-capability") as context:
            window = release_windows.begin(
                self.store, authority, "refs/heads/main",
                operation_id=context.operation_id, correlation_id=context.correlation_id,
                request_digest="c" * 64,
            )
            permit = release_windows.issue_write_permit(self.store, window["id"], window["_lease"])
        with audit.scope(self.store, method="release.execute", operation_id="op-capability", correlation_id="corr-capability"):
            with self.assertRaises(release_windows.WindowConflict):
                release_windows.require_write_admission(self.store, authority, permit)
        clock[0] += 1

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
        self.addCleanup(self.store.close)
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

    def test_coordinator_reconciles_expired_window_from_landed_journal_and_observed_ref(self):
        mirror = self.make()
        mirror.commit({"feature.txt": "reconcile me\n"})
        self.ready(mirror)
        close = release_windows.close

        def lose_terminal_close(store, window_id, expected_version, outcome, **kwargs):
            if outcome == "success":
                raise RuntimeError("simulated crash before terminal close")
            return close(store, window_id, expected_version, outcome, **kwargs)

        with patch("starlings.release_windows.close", side_effect=lose_terminal_close):
            with self.assertRaises(RuntimeError):
                self.release(mirror)
        with mirror.context() as ctx:
            window = release_windows.active_for_authority(ctx.store, str(mirror.authority))
            frozen = release_windows.frozen_inputs(ctx.store, window["id"])
            head = gitops.ref_value(mirror.authority, window["target"])
            lease = ctx.store.connection.execute(
                "SELECT expires FROM leases WHERE resource = ?", ("release-window:" + window["id"],),
            ).fetchone()
            now = [lease["expires"] + 1]
            ctx.store.clock = lambda: now[0]
            service = AuthorityService(
                ctx,
                AuthorityContext(
                    ModeConfiguration.bootstrap({
                        "deploymentMode": "cooperative", "modeGeneration": "1",
                        "modeConfigurationDigest": "sha256:" + "a" * 64,
                    }),
                    principal_id="coordinator-1", roles=frozenset({"coordinator"}),
                ),
                mirror.authority,
            )
            response = service.call(Request(
                "recovery.reconcile",
                {"resourceType": "release-window", "windowId": window["id"],
                 "requestDigest": window["request_digest"], "inputDigest": frozen["digest"],
                 "evidenceRef": "test:landed-promotion"},
                {"resourceVersion": window["version"], "expectedRef": window["target"], "expectedObjectId": head},
            ))
            self.assertTrue(response.ok, response.error)
            self.assertEqual((response.data["state"], response.data["outcome"]), ("closed", "reconciled"))
            self.assertIsNone(release_windows.active_for_authority(ctx.store, str(mirror.authority)))

    def reconcile_publish_window(self, mirror, evidence_ref):
        with mirror.context() as ctx:
            window = release_windows.active_for_authority(ctx.store, str(mirror.authority))
            frozen = release_windows.frozen_inputs(ctx.store, window["id"])
            head = gitops.ref_value(mirror.authority, window["target"])
            lease = ctx.store.connection.execute(
                "SELECT expires FROM leases WHERE resource = ?", ("release-window:" + window["id"],),
            ).fetchone()
            ctx.store.clock = lambda: lease["expires"] + 1
            service = AuthorityService(
                ctx,
                AuthorityContext(
                    ModeConfiguration.bootstrap({
                        "deploymentMode": "cooperative", "modeGeneration": "1",
                        "modeConfigurationDigest": "sha256:" + "a" * 64,
                    }),
                    principal_id="coordinator-1", roles=frozenset({"coordinator"}),
                ),
                mirror.authority,
            )
            request = Request(
                "recovery.reconcile",
                {"resourceType": "release-window", "windowId": window["id"],
                 "requestDigest": window["request_digest"], "inputDigest": frozen["digest"],
                 "evidenceRef": evidence_ref},
                {"resourceVersion": window["version"], "expectedRef": window["target"], "expectedObjectId": head},
            )
            refs_before = [
                gitops.git(repository, "for-each-ref", "--format=%(refname) %(objectname)").stdout
                for repository in (mirror.authority, mirror.upstream)
            ]
            journal_query = "SELECT * FROM authority_journal ORDER BY id"
            journal_before = ctx.store.connection.execute(journal_query).fetchall()
            with patch("starlings.upstream.run", wraps=upstream.run) as remote_git, patch(
                    "starlings.upstream.recover_publish") as recover:
                response = service.call(request)
            recover.assert_not_called()
            self.assertEqual([call.args[1] for call in remote_git.call_args_list], ["ls-remote"])
            self.assertEqual(ctx.store.connection.execute(journal_query).fetchall(), journal_before)
            self.assertEqual([
                gitops.git(repository, "for-each-ref", "--format=%(refname) %(objectname)").stdout
                for repository in (mirror.authority, mirror.upstream)
            ], refs_before)
            self.assertTrue(response.ok, response.error)
            return response.data, release_windows.active_for_authority(ctx.store, str(mirror.authority))

    def test_coordinator_reconciles_publish_only_from_matching_journal_and_fresh_remote_heads(self):
        mirror = self.make()
        mirror.commit({"feature.txt": "publish reconcile\n"})
        self.ready(mirror)
        close = release_windows.close

        def lose_terminal_close(store, window_id, expected_version, outcome, **kwargs):
            if outcome == "success":
                raise RuntimeError("simulated crash before terminal close")
            return close(store, window_id, expected_version, outcome, **kwargs)

        with patch("starlings.release_windows.close", side_effect=lose_terminal_close):
            with self.assertRaises(RuntimeError):
                self.release(mirror, "publish")
        data, active = self.reconcile_publish_window(mirror, "test:published-journal")
        self.assertEqual((data["state"], data["outcome"]), ("closed", "reconciled"))
        self.assertEqual(data["evidence"]["resolution"], "published")
        self.assertEqual(data["evidence"]["basis"], "observed-publication-postcondition")
        self.assertIsNone(active)

    def test_coordinator_keeps_unconfirmed_publish_ambiguous_when_fresh_remote_is_pre_state(self):
        mirror = self.make()
        mirror.commit({"feature.txt": "unknown publish\n"})
        self.ready(mirror)
        actual_run, actual_heads = upstream.run, upstream.heads
        state = {"push": False}

        def uncertain_push(repository, *args):
            if args and args[0] == "push":
                state["push"] = True
                return SimpleNamespace(returncode=1, stdout="", stderr="lost push response")
            return actual_run(repository, *args)

        def fail_owner_readback(authority, policy):
            if state["push"]:
                state["push"] = False
                raise upstream.Failure("failed", "upstream", "injected unavailable owner readback")
            return actual_heads(authority, policy)

        with patch("starlings.upstream.run", side_effect=uncertain_push), patch(
                "starlings.upstream.heads", side_effect=fail_owner_readback):
            refused = self.release(mirror, "publish", "failed")
        self.assertEqual(refused.code, "publish-unconfirmed")
        data, active = self.reconcile_publish_window(mirror, "test:ambiguous-publish")
        self.assertEqual((data["state"], data["outcome"]), ("ambiguous", "ambiguous"))
        self.assertIsNotNone(active)

    def test_coordinator_keeps_publish_intent_ambiguous_when_fresh_remote_is_pre_state(self):
        mirror = self.make()
        mirror.commit({"feature.txt": "publish intent\n"})
        self.ready(mirror)
        pre = {branch: mirror.head(branch) for branch in ("main", "dev")}
        actual_run = subprocess.run

        def interrupt_dispatch(argv, *args, **kwargs):
            if "push" in argv and "--atomic" in argv:
                raise RuntimeError("interrupted after durable push dispatch record")
            return actual_run(argv, *args, **kwargs)

        with patch("starlings.upstream.subprocess.run", side_effect=interrupt_dispatch):
            with self.assertRaisesRegex(RuntimeError, "after durable push dispatch record"):
                self.release(mirror, "publish")
        self.assertEqual({branch: mirror.head(branch) for branch in pre}, pre)
        with mirror.context() as ctx:
            row = ctx.store.connection.execute(
                "SELECT state FROM authority_journal WHERE operation = 'publish'",
            ).fetchone()
            self.assertEqual(row["state"], "intent")

        data, active = self.reconcile_publish_window(mirror, "test:publish-intent")
        self.assertEqual((data["state"], data["outcome"]), ("ambiguous", "ambiguous"))
        self.assertIsNotNone(active)

    def test_coordinator_keeps_applied_then_reverted_publish_ambiguous(self):
        mirror = self.make()
        mirror.commit({"feature.txt": "publish refused\n"})
        self.ready(mirror)
        actual_run = subprocess.run
        pre = {branch: mirror.head(branch) for branch in ("main", "dev")}

        def lose_acknowledgement_after_revert(argv, *args, **kwargs):
            result = actual_run(argv, *args, **kwargs)
            if "push" in argv and "--atomic" in argv:
                self.assertEqual(result.returncode, 0, result.stderr)
                applied = {branch: mirror.head(branch) for branch in pre}
                candidate = mirror.head("main", mirror.authority)
                self.assertNotEqual(pre, applied)
                self.assertEqual(applied, dict.fromkeys(pre, candidate))
                transaction = "".join(
                    f"update refs/heads/{branch} {old} {applied[branch]}\n"
                    for branch, old in pre.items()
                )
                reverted = actual_run(
                    ["git", "-C", str(mirror.upstream), "update-ref", "--stdin"],
                    input=transaction, text=True, capture_output=True, check=True,
                )
                self.assertEqual({branch: mirror.head(branch) for branch in pre}, pre)
                self.assertEqual(reverted.returncode, 0, reverted.stderr)
                return subprocess.CompletedProcess(argv, 1, "", "injected lost push acknowledgement")
            return result

        with patch("starlings.upstream.subprocess.run", side_effect=lose_acknowledgement_after_revert):
            refused = self.release(mirror, "publish", "failed")
        self.assertEqual(refused.code, "publish-unconfirmed")
        with mirror.context() as ctx:
            window = release_windows.active_for_authority(ctx.store, str(mirror.authority))
            frozen = release_windows.frozen_inputs(ctx.store, window["id"])
            journal = ctx.store.connection.execute(
                "SELECT state, details FROM authority_journal WHERE operation = 'publish' ORDER BY created DESC LIMIT 1",
            ).fetchone()
            self.assertIsNotNone(journal)
            details = json.loads(journal["details"])
            self.assertEqual(journal["state"], "ambiguous")
            self.assertTrue(details["observed_precondition"])
            self.assertEqual(details["observed_heads"], [pre["main"], pre["dev"]])
            self.assertEqual(details["operationId"], window["operation_id"])
            self.assertEqual(details["correlationId"], window["correlation_id"])
            self.assertEqual(details["expected"], frozen["inputs"]["refs"]["upstream"])
            self.assertEqual(gitops.ref_value(mirror.authority, "refs/heads/dev"), frozen["inputs"]["refs"]["authority"]["refs/heads/dev"])
            publish_policy = upstream.governing(ctx, mirror.authority, trusted_only=True)
            publish_staging = bool(publish_policy["authority"].get("publish_staging", False))
            self.assertEqual(details["publish_staging"], publish_staging)
            expected_refspecs = [f"{frozen['inputs']['candidate']['commit']}:refs/heads/main"]
            if publish_staging:
                expected_refspecs.append(f"{frozen['inputs']['candidate']['commit']}:refs/heads/dev")
            self.assertEqual(details["refspecs"], expected_refspecs)
            push_events = [
                json.loads(event["record"]) for event in ctx.store.connection.execute(
                    "SELECT record FROM audit_events WHERE operation_id = ? AND event = 'git' ORDER BY rowid",
                    (window["operation_id"],),
                )
                if json.loads(event["record"])["operation"] == "push"
            ]
            self.assertEqual([event["status"] for event in push_events], [None, 1])
            self.assertTrue(all(event["correlationId"] == window["correlation_id"] for event in push_events))

        data, active = self.reconcile_publish_window(mirror, "test:reverted-publish")
        self.assertEqual((data["state"], data["outcome"]), ("ambiguous", "ambiguous"))
        self.assertIsNotNone(active)

    def test_coordinator_reconciles_publish_refused_before_intent_and_dispatch(self):
        mirror = self.make()
        mirror.commit({"feature.txt": "pre-dispatch refusal\n"})
        self.ready(mirror)
        pre = {branch: mirror.head(branch) for branch in ("main", "dev")}

        def refuse_before_dispatch(point, _details):
            if point == "before-push":
                raise upstream.Failure("failed", "test-pre-dispatch-refusal", "refused before Git dispatch")

        refused = self.release(mirror, "publish", "failed", hook=refuse_before_dispatch)
        self.assertEqual(refused.code, "test-pre-dispatch-refusal")
        self.assertEqual({branch: mirror.head(branch) for branch in pre}, pre)
        with mirror.context() as ctx:
            window = release_windows.active_for_authority(ctx.store, str(mirror.authority))
            self.assertIsNone(ctx.store.connection.execute(
                "SELECT id FROM authority_journal WHERE operation = 'publish'",
            ).fetchone())
            events = [json.loads(row["record"]) for row in ctx.store.connection.execute(
                "SELECT record FROM audit_events WHERE operation_id = ? AND event = 'git'",
                (window["operation_id"],),
            )]
            self.assertNotIn("push", [event["operation"] for event in events])

        data, active = self.reconcile_publish_window(mirror, "test:pre-dispatch-refusal")
        self.assertEqual((data["state"], data["outcome"]), ("closed", "reconciled"))
        self.assertEqual(data["evidence"]["resolution"], "not-published")
        self.assertEqual(data["evidence"]["basis"], "no-publish-intent-or-push-dispatch")
        self.assertIsNone(active)

    def test_release_capability_allows_own_journaled_writes_and_refuses_competitors(self):
        mirror = self.make()
        mirror.commit({"feature.txt": "serialized\n"})
        self.ready(mirror)
        self.call(mirror, batches.prepare, "competitor", ["ledger"], str(mirror.authority))
        self.call(mirror, batches.freeze, "competitor", "ledger")
        refusals = []

        def compete(point, info):
            if point != "release-before-promote":
                return
            attempts = (
                (upstream.sync, (), {}),
                (upstream.publish, (), {}),
                (upstream.discard, (), {}),
                (upstream.sync, (), {"_release_permit": {"held": True, "soleWriter": True}}),
                (promotion.promote, (info["plan"], info["receipt"]), {}),
                (batches.stage, ("competitor", ["ledger"]), {}),
            )
            for function, args, kwargs in attempts:
                refused = self.call(mirror, function, *args, expected="blocked", **kwargs)
                refusals.append(refused.code)

        outcome = self.release(mirror, "publish", hook=compete)
        self.assertEqual(outcome["state"], "published")
        self.assertEqual(refusals, ["release-window-active"] * 6)
        self.assertEqual(len(self.landed(mirror)), 1)
        with mirror.context() as ctx:
            rows = [dict(row) for row in ctx.store.connection.execute(
                "SELECT operation, state FROM authority_journal ORDER BY created"
            )]
        self.assertTrue(any(row == {"operation": "publish", "state": "complete"} for row in rows))

    def test_release_opens_window_before_sync_and_parks_real_remote_movement(self):
        mirror = self.make()
        self.ready(mirror)
        original = {branch: mirror.head(branch, mirror.authority) for branch in ("main", "dev")}
        with mirror.context() as ctx:
            for branch, head in original.items():
                provenance.set_active_baseline(
                    ctx.store, mirror.authority, str(mirror.authority),
                    f"refs/heads/{branch}", head,
                    expected_version=0, expected_record_id=None,
                )
        moved = mirror.commit({"external.txt": "out of band\n"}, branch="dev")
        refused = self.release(mirror, "publish", "blocked")
        self.assertEqual((refused.code, refused.data["stopped_at"]), ("provenance-unexplained", "sync"))
        self.assertEqual(
            {branch: mirror.head(branch, mirror.authority) for branch in ("main", "dev")},
            original,
        )
        with mirror.context() as ctx:
            park = provenance.active_park(ctx.store, str(mirror.authority), "refs/heads/dev")
        self.assertEqual((park["expected_head"], park["observed_head"]), (original["dev"], moved))
        rows = self.window_rows(mirror)
        self.assertEqual((rows[0]["state"], rows[0]["outcome"]), ("closed", "failure"))

    def test_release_parks_enrolled_remote_movement_during_checks_without_refresh_or_rerun(self):
        mirror = self.make()
        mirror.commit({"feature.txt": "frozen input\n"})
        self.ready(mirror)
        original = {branch: mirror.head(branch, mirror.authority) for branch in ("main", "dev")}
        with mirror.context() as ctx:
            for branch, head in original.items():
                provenance.set_active_baseline(
                    ctx.store, mirror.authority, str(mirror.authority),
                    f"refs/heads/{branch}", head,
                    expected_version=0, expected_record_id=None,
                )
        moved = {}

        def move_during_window(point, info):
            if point == "release-before-promote":
                moved["dev"] = mirror.commit({"external.txt": "out of band\n"}, branch="dev")

        refused = self.release(mirror, "publish", "blocked", hook=move_during_window)
        self.assertEqual((refused.code, refused.data["stopped_at"]), (
            "provenance-unexplained", "verify-upstream-movement",
        ))
        self.assertEqual(
            {branch: mirror.head(branch, mirror.authority) for branch in ("main", "dev")},
            original,
        )
        with mirror.context() as ctx:
            park = provenance.active_park(ctx.store, str(mirror.authority), "refs/heads/dev")
            self.assertEqual(ctx.store.connection.execute("SELECT count(*) FROM runs").fetchone()[0], 1)
            self.assertEqual(ctx.store.connection.execute("SELECT count(*) FROM promotions").fetchone()[0], 0)
        self.assertEqual((park["expected_head"], park["observed_head"]), (original["dev"], moved["dev"]))
        self.assertEqual(self.window_rows(mirror)[0]["outcome"], "failure")

    def test_unwindowed_mirror_sync_remains_compatible(self):
        mirror = self.make()
        synced = self.call(mirror, upstream.sync)
        self.assertEqual(synced["state"], "synced")
        self.assertEqual(self.window_rows(mirror), [])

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
