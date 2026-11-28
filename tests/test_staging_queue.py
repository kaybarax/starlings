import json
import threading
import unittest
from unittest.mock import patch

from fixtures import Fixture, policy_text
from starlings import audit, batches, provenance, release_windows, staging_queue
from starlings.audit import AuditFailure
from starlings.service import AuthorityContext, AuthorityService, InProcessClient, ModeConfiguration, Request
from starlings.store import LeaseHeld
from starlings.policy import parse, render


def mode():
    return ModeConfiguration.bootstrap({
        "deploymentMode": "cooperative",
        "modeGeneration": "queue-test",
        "modeConfigurationDigest": "sha256:" + "c" * 64,
    })


class StagingQueueTests(unittest.TestCase):
    def setUp(self):
        policy = parse(policy_text())
        policy["gates"]["staging"]["scope"] = "full"
        self.fixture = Fixture(policy=render(policy))
        self.addCleanup(self.fixture.close)
        self.context = self.fixture.context()
        self.addCleanup(lambda: self.context.close())
        batches.prepare(self.context, "queue-batch", ["lane-a", "lane-b"], self.fixture.authority)
        batches.freeze(self.context, "queue-batch", "lane-a")
        batches.freeze(self.context, "queue-batch", "lane-b")
        self.target = "refs/heads/dev"
        self.head = self.fixture.head("dev")

    def service(self, principal="stage-coordinator", roles=("staging",)):
        authority = AuthorityContext(mode(), principal_id=principal, roles=frozenset(roles))
        return InProcessClient(AuthorityService(self.context, authority, self.fixture.authority))

    def stage_request(self, key="queue-stage-0001", lanes=None):
        return Request(
            "candidate.stage",
            {"batch": "queue-batch", "laneIds": list(lanes or ["lane-a"])},
            {"resourceVersion": 0, "expectedRef": self.target, "expectedObjectId": self.head},
            key,
        )

    def open_window(self, operation="window-queue-test", protected_targets=()):
        with audit.scope(
            self.context.store, method="release.execute", operation_id=operation,
            correlation_id="corr-" + operation, principal_id="release-owner",
            mode="cooperative", generation="queue-test",
            configuration_digest="sha256:" + "c" * 64,
        ) as audit_context:
            return release_windows.begin(
                self.context.store, str(self.fixture.authority), "refs/heads/main",
                operation_id=audit_context.operation_id,
                correlation_id=audit_context.correlation_id,
                request_digest="d" * 64,
                protected_targets=protected_targets,
            )

    def close_window(self, window, operation="window-queue-test", outcome="success", evidence=None):
        with audit.scope(
            self.context.store, method="release.execute", operation_id=operation,
            correlation_id="corr-" + operation, principal_id="release-owner",
            mode="cooperative", generation="queue-test",
            configuration_digest="sha256:" + "c" * 64,
        ):
            lease = window.get("_lease")
            if lease is None:
                row = self.context.store.connection.execute(
                    "SELECT owner, token, expires FROM leases WHERE resource = ?",
                    ("release-window:" + window["id"],),
                ).fetchone()
                if row is not None:
                    lease = {"resource": "release-window:" + window["id"], **dict(row)}
            permit = release_windows.issue_write_permit(self.context.store, window["id"], lease) if outcome != "reconciled" else None
            return release_windows.close(
                self.context.store, window["id"], window["version"], outcome,
                evidence=evidence or {"observed": self.head}, permit=permit,
            )

    def test_window_queue_survives_reopen_and_generic_execute_cannot_bypass(self):
        window = self.open_window()
        client = self.service()
        accepted = client.accept_operation(self.stage_request())
        self.assertTrue(accepted.ok)
        handle = accepted.data["operation"]
        self.assertEqual((handle["state"], handle["phase"]), ("accepted", "release-window-queued"))
        visible = json.dumps(handle)
        self.assertNotIn("policy", visible)
        self.assertNotIn(str(self.fixture.authority), visible)
        public_queue = next(item["stageQueue"] for item in handle["progress"] if "stageQueue" in item)
        self.assertEqual(public_queue["activeWindowId"], window["id"])
        self.assertEqual(public_queue["laneIds"], ["lane-a"])
        self.assertEqual(len(public_queue["snapshotDigest"]), 64)
        private = staging_queue.snapshot_for_operation(self.context.store, handle["id"])
        self.assertEqual(private["digest"], public_queue["snapshotDigest"])
        snapshot = private["snapshot"]
        self.assertEqual(snapshot["target"]["resourceVersion"], 0)
        self.assertEqual(snapshot["target"]["baselineRecordId"], None)
        self.assertEqual(snapshot["selectedLanes"][0]["frozenTip"], self.head)
        self.assertEqual(snapshot["releaseWindow"]["id"], window["id"])

        self.close_window(window)
        self.context.close()
        self.context = self.fixture.context()
        resumed = self.service()
        reattached = resumed.get_operation(handle["id"])
        self.assertTrue(reattached.ok)
        self.assertEqual(reattached.data["phase"], "release-window-queued")
        self.assertNotIn("policy", json.dumps(reattached.data))
        exact_retry = resumed.accept_operation(self.stage_request())
        self.assertTrue(exact_retry.ok)
        self.assertEqual(exact_retry.data["operation"]["id"], handle["id"])
        executed = resumed.execute_operation(handle["id"])
        self.assertTrue(executed.ok)
        self.assertEqual(executed.operation_handle["phase"], "release-window-queued")
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM candidates").fetchone()[0], 0)

    def test_queue_snapshot_is_pinned_after_more_than_32_progress_updates(self):
        self.open_window("window-drain-pinned-origin")
        client = self.service()
        accepted = client.accept_operation(self.stage_request(key="queue-stage-pinned-origin"))
        operation_id = accepted.data["operation"]["id"]
        before = staging_queue.snapshot_for_operation(self.context.store, operation_id)
        with self.context.store.transaction() as connection:
            row = connection.execute("SELECT progress_json FROM operations WHERE id = ?", (operation_id,)).fetchone()
            progress = json.loads(row["progress_json"])
            progress.extend({"phase": "readiness-held", "at": 2000 + index, "reason": "not_ready"} for index in range(40))
            from starlings.operations import _bounded_progress
            connection.execute("UPDATE operations SET progress_json = ? WHERE id = ?",
                               (json.dumps(_bounded_progress(progress), separators=(",", ":")), operation_id))
        after = staging_queue.snapshot_for_operation(self.context.store, operation_id)
        self.assertEqual(after, before)
        handle = client.get_operation(operation_id).data
        self.assertNotIn("policy", json.dumps(handle))
        self.assertEqual(client.execute_operation(operation_id).operation_handle["phase"], "release-window-queued")

    def test_owner_read_seam_returns_durable_queue_in_created_then_id_order(self):
        self.open_window("window-ordering")
        self.context.store.clock = lambda: 1234.0
        client = self.service()
        first = client.accept_operation(self.stage_request(key="queue-stage-order-a", lanes=["lane-a"]))
        second = client.accept_operation(self.stage_request(key="queue-stage-order-b", lanes=["lane-b"]))
        self.assertTrue(first.ok and second.ok)
        entries = staging_queue.queued_for_drain(self.context.store, str(self.fixture.authority))
        self.assertEqual([entry["operationId"] for entry in entries], sorted(
            [first.data["operation"]["id"], second.data["operation"]["id"]],
        ))
        self.assertEqual([entry["queueOrder"]["created"] for entry in entries], [1234.0, 1234.0])
        self.assertEqual({entry["snapshot"]["selectedLanes"][0]["id"] for entry in entries}, {"lane-a", "lane-b"})
        window = release_windows.get(self.context.store, entries[0]["releaseWindowId"])
        self.close_window(window, "window-ordering")
        selected = entries[0]
        result = client.submit(Request(
            "release.advance",
            {"windowId": selected["releaseWindowId"], "operationId": selected["operationId"],
             "expectedRef": self.target, "expectedHead": self.head, "expectedVersion": 0},
            {"resourceVersion": 0, "expectedRef": self.target, "expectedObjectId": self.head},
            "queue-stage-equal-clock-order",
        ))
        self.assertTrue(result.ok, result.error)
        self.assertEqual(client.get_operation(selected["operationId"]).data["state"], "succeeded")
        remaining = client.get_operation(entries[1]["operationId"]).data
        self.assertEqual(remaining["phase"], "release-window-queued")

    def test_private_snapshot_projection_holds_for_every_operation_phase(self):
        self.open_window()
        client = self.service()
        accepted = client.accept_operation(self.stage_request(key="queue-stage-projection"))
        operation_id = accepted.data["operation"]["id"]
        original = self.context.store.connection.execute(
            "SELECT progress_json FROM operations WHERE id = ?", (operation_id,),
        ).fetchone()["progress_json"]
        for state, phase in (
            ("accepted", "accepted"), ("running", "owner-dispatch"),
            ("parked", "reconciliation-required"), ("failed", "failed"),
            ("succeeded", "succeeded"),
        ):
            with self.subTest(state=state):
                with self.context.store.transaction() as connection:
                    connection.execute(
                        "UPDATE operations SET state = ?, phase = ?, progress_json = ? WHERE id = ?",
                        (state, phase, original, operation_id),
                    )
                handle = client.get_operation(operation_id).data
                rendered = json.dumps(handle)
                self.assertNotIn("policy", rendered)
                self.assertNotIn("mirror", rendered)
                self.assertNotIn(str(self.fixture.authority), rendered)
                queue = next(item["stageQueue"] for item in handle["progress"] if "stageQueue" in item)
                self.assertEqual(len(queue["snapshotDigest"]), 64)
                self.assertEqual(queue["batch"], "queue-batch")

    def test_same_key_changed_request_conflicts_and_audit_failure_leaves_no_queue(self):
        self.open_window()
        client = self.service()
        first = client.accept_operation(self.stage_request())
        self.assertTrue(first.ok)
        conflicting = client.accept_operation(self.stage_request(lanes=["lane-a", "lane-b"]))
        self.assertFalse(conflicting.ok)
        self.assertEqual(conflicting.error.code, "idempotency_conflict")
        other_principal = self.service("other-stage-coordinator", ("staging",))
        principal_conflict = other_principal.accept_operation(self.stage_request())
        self.assertFalse(principal_conflict.ok)
        self.assertEqual(principal_conflict.error.code, "idempotency_conflict")

        before = self.context.store.connection.execute("SELECT count(*) FROM operations").fetchone()[0]
        with patch("starlings.operations.audit.append", side_effect=AuditFailure("injected")):
            refused = client.accept_operation(self.stage_request(key="queue-stage-audit-fail"))
        self.assertFalse(refused.ok)
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM operations").fetchone()[0], before)

    def test_no_window_candidate_stage_keeps_ordinary_validated_owner_path(self):
        response = self.service().submit(self.stage_request(key="queue-stage-direct"))
        self.assertTrue(response.ok, response.error)
        self.assertEqual(response.operation_handle["state"], "succeeded")
        self.assertEqual(response.data["value"]["batch"], "queue-batch")
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM candidates").fetchone()[0], 0)

    def test_release_advance_reserves_and_runs_one_linked_child_with_truthful_pending_result(self):
        window = self.open_window("window-drain-success")
        coordinator = self.service()
        queued = coordinator.accept_operation(self.stage_request(key="queue-stage-drain-success"))
        self.assertTrue(queued.ok)
        parent_id = queued.data["operation"]["id"]
        self.close_window(window, "window-drain-success")
        advance = Request(
            "release.advance",
            {"windowId": window["id"], "operationId": parent_id,
             "expectedRef": self.target, "expectedHead": self.head, "expectedVersion": 0},
            {"resourceVersion": 0, "expectedRef": self.target, "expectedObjectId": self.head},
            "queue-advance-drain-success",
        )
        response = coordinator.submit(advance)
        self.assertTrue(response.ok, response.error)
        parent = coordinator.get_operation(parent_id).data
        self.assertEqual(parent["state"], "succeeded")
        terminal = parent["terminalOutcome"]["data"]
        self.assertFalse(terminal["candidateCreated"])
        self.assertFalse(terminal["targetAdvanced"])
        self.assertFalse(terminal["followupNeeded"])
        child_id = terminal["candidateOperationId"]
        child = coordinator.get_operation(child_id).data
        self.assertEqual((child["method"], child["state"]), ("candidate.stage", "succeeded"))
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM candidates").fetchone()[0], 0)
        self.assertEqual(coordinator.execute_operation(child_id).operation_handle["state"], "succeeded")

    def test_frozen_empty_lane_is_a_noop_without_candidate_or_target_effect(self):
        before = self.fixture.head("dev")
        status, result = batches.stage(self.context, "queue-batch", ["lane-a"], owner="empty-lane-noop")
        self.assertEqual(status, "ok")
        self.assertEqual(result["no_op_lanes"], ["lane-a"])
        self.assertEqual(result["candidates"], [])
        self.assertEqual(result["staging_head"], before)
        self.assertEqual(self.fixture.head("dev"), before)
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM candidates").fetchone()[0], 0)
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM staged_candidate_provenance").fetchone()[0], 0)

    def test_release_advance_wrong_parent_fence_does_not_drain_later_queue(self):
        window = self.open_window("window-drain-fence")
        coordinator = self.service()
        first = coordinator.accept_operation(self.stage_request(key="queue-stage-drain-first", lanes=["lane-a"]))
        second = coordinator.accept_operation(self.stage_request(key="queue-stage-drain-second", lanes=["lane-b"]))
        self.close_window(window, "window-drain-fence")
        request = Request(
            "release.advance",
            {"windowId": window["id"], "operationId": second.data["operation"]["id"],
             "expectedRef": self.target, "expectedHead": self.head, "expectedVersion": 0},
            {"resourceVersion": 0, "expectedRef": self.target, "expectedObjectId": self.head},
            "queue-advance-wrong-selected-parent",
        )
        refused = coordinator.submit(request)
        self.assertFalse(refused.ok)
        self.assertEqual(refused.error.code, "stale_candidate")
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM candidates").fetchone()[0], 0)
        self.assertEqual(first.data["operation"]["phase"], "release-window-queued")

    def test_first_ready_skips_and_terminalizes_an_earlier_stale_queue(self):
        window = self.open_window("window-drain-readiness-order")
        coordinator = self.service()
        first = coordinator.accept_operation(self.stage_request(key="queue-stage-readiness-first", lanes=["lane-a"]))
        second = coordinator.accept_operation(self.stage_request(key="queue-stage-readiness-second", lanes=["lane-b"]))
        with self.context.store.transaction() as connection:
            connection.execute("UPDATE lanes SET tip = ? WHERE batch = ? AND name = ?",
                               ("0" * 40, "queue-batch", "lane-a"))
        self.close_window(window, "window-drain-readiness-order")
        request = Request(
            "release.advance",
            {"windowId": window["id"], "operationId": second.data["operation"]["id"],
             "expectedRef": self.target, "expectedHead": self.head, "expectedVersion": 0},
            {"resourceVersion": 0, "expectedRef": self.target, "expectedObjectId": self.head},
            "queue-advance-first-ready",
        )
        response = coordinator.submit(request)
        self.assertTrue(response.ok, response.error)
        stale = coordinator.get_operation(first.data["operation"]["id"]).data
        self.assertEqual((stale["state"], stale["phase"]), ("parked", "readiness-held"))
        self.assertIn("queued_frozen_lane_tip_changed", json.dumps(stale["progress"]))
        self.assertEqual(coordinator.get_operation(second.data["operation"]["id"]).data["state"], "succeeded")

    def test_owner_entry_revalidates_selection_after_a_barriered_lane_tip_change(self):
        window = self.open_window("window-drain-owner-race")
        coordinator = self.service()
        queued = coordinator.accept_operation(self.stage_request(key="queue-stage-owner-race"))
        parent_id = queued.data["operation"]["id"]
        self.close_window(window, "window-drain-owner-race")
        changed = False

        def mutate_after_selection(point, info):
            nonlocal changed
            if point == "release-drain-owner-entry" and not changed:
                changed = True
                with self.context.store.transaction() as connection:
                    connection.execute("UPDATE lanes SET tip = ? WHERE batch = ? AND name = ?",
                                       ("0" * 40, "queue-batch", "lane-a"))

        self.context.hook = mutate_after_selection
        response = coordinator.submit(Request(
            "release.advance",
            {"windowId": window["id"], "operationId": parent_id,
             "expectedRef": self.target, "expectedHead": self.head, "expectedVersion": 0},
            {"resourceVersion": 0, "expectedRef": self.target, "expectedObjectId": self.head},
            "queue-advance-owner-race",
        ))
        self.assertFalse(response.ok)
        parent = coordinator.get_operation(parent_id).data
        self.assertEqual(parent["state"], "failed")
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM candidates").fetchone()[0], 0)
        self.assertEqual(self.fixture.head("dev"), self.head)

    def test_closed_success_and_failure_windows_each_allow_revalidated_drain(self):
        coordinator = self.service()
        for index, outcome in enumerate(("success", "failure")):
            with self.subTest(outcome=outcome):
                name = f"window-drain-outcome-{index}"
                window = self.open_window(name)
                parent = coordinator.accept_operation(self.stage_request(
                    key=f"queue-stage-outcome-{index}", lanes=["lane-a" if index != 1 else "lane-b"],
                )).data["operation"]["id"]
                self.close_window(window, name, outcome=outcome,
                                  evidence={"phase": "completed", "observed": self.head})
                response = coordinator.submit(Request(
                    "release.advance",
                    {"windowId": window["id"], "operationId": parent,
                     "expectedRef": self.target, "expectedHead": self.head, "expectedVersion": 0},
                    {"resourceVersion": 0, "expectedRef": self.target, "expectedObjectId": self.head},
                    f"queue-advance-outcome-{index}",
                ))
                self.assertTrue(response.ok, response.error)
                self.assertEqual(coordinator.get_operation(parent).data["state"], "succeeded")

    def test_authorized_evidence_reconciliation_closes_window_before_queue_drain(self):
        name = "window-drain-authorized-reconcile"
        protected = (f"target:{self.fixture.authority}:refs/heads/main",
                     f"target:{self.fixture.authority}:refs/heads/dev")
        window = self.open_window(name, protected_targets=protected)
        coordinator = self.service()
        parent = coordinator.accept_operation(self.stage_request(key="queue-stage-authorized-reconcile")).data["operation"]["id"]
        inputs = {
            "authority": str(self.fixture.authority), "target": "refs/heads/main", "mode": "promote",
            "refs": {"authority": {"refs/heads/main": self.head, "refs/heads/dev": self.fixture.head("dev")}},
            "candidate": {"commit": "1" * 40}, "plan": {"id": "plan-no-promotion"},
        }
        with audit.scope(
            self.context.store, method="release.execute", operation_id=name,
            correlation_id="corr-" + name, principal_id="release-owner",
            mode="cooperative", generation="queue-test", configuration_digest="sha256:" + "c" * 64,
        ):
            frozen = release_windows.freeze_inputs(self.context.store, window["id"], inputs)
        # A queue child remains held while the release owner lease is live.
        held = coordinator.submit(Request(
            "release.advance",
            {"windowId": window["id"], "operationId": parent, "expectedRef": self.target,
             "expectedHead": self.head, "expectedVersion": 0},
            {"resourceVersion": 0, "expectedRef": self.target, "expectedObjectId": self.head},
            "queue-advance-authorized-reconcile-held",
        ))
        self.assertTrue(held.ok, held.error)
        self.assertFalse(held.data["advanced"])
        expiry = self.context.store.connection.execute(
            "SELECT expires FROM leases WHERE resource = ?", ("release-window:" + window["id"],),
        ).fetchone()["expires"]
        self.context.store.clock = lambda: expiry + 1
        release_coordinator = InProcessClient(AuthorityService(
            self.context, AuthorityContext(mode(), principal_id="coordinator-1", roles=frozenset({"coordinator"})),
            self.fixture.authority,
        ))
        reconciled = release_coordinator.call(Request(
            "recovery.reconcile",
            {"resourceType": "release-window", "windowId": window["id"],
             "requestDigest": window["request_digest"], "inputDigest": frozen["digest"],
             "evidenceRef": "test:release-not-applied"},
            {"resourceVersion": window["version"], "expectedRef": window["target"], "expectedObjectId": self.head},
        ))
        self.assertTrue(reconciled.ok, reconciled.error)
        self.assertEqual((reconciled.data["state"], reconciled.data["outcome"]), ("closed", "reconciled"))
        advanced = coordinator.submit(Request(
            "release.advance",
            {"windowId": window["id"], "operationId": parent, "expectedRef": self.target,
             "expectedHead": self.head, "expectedVersion": 0},
            {"resourceVersion": 0, "expectedRef": self.target, "expectedObjectId": self.head},
            "queue-advance-authorized-reconcile-drain",
        ))
        self.assertTrue(advanced.ok, advanced.error)
        self.assertEqual(coordinator.get_operation(parent).data["state"], "succeeded")

    def test_open_or_mislinked_window_cannot_authorize_a_drain(self):
        window = self.open_window("window-drain-open")
        coordinator = self.service()
        queued = coordinator.accept_operation(self.stage_request(key="queue-stage-open-window"))
        parent_id = queued.data["operation"]["id"]
        advance = Request(
            "release.advance",
            {"windowId": window["id"], "operationId": parent_id,
             "expectedRef": self.target, "expectedHead": self.head, "expectedVersion": 0},
            {"resourceVersion": 0, "expectedRef": self.target, "expectedObjectId": self.head},
            "queue-advance-open-window",
        )
        held = coordinator.submit(advance)
        self.assertTrue(held.ok)
        self.assertFalse(held.data["advanced"])
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM candidates").fetchone()[0], 0)
        self.close_window(window, "window-drain-open")
        wrong_link = Request(
            "release.advance",
            {**advance.arguments, "windowId": "window_wrong"}, advance.expected,
            "queue-advance-wrong-window-link",
        )
        refused = coordinator.submit(wrong_link)
        self.assertFalse(refused.ok)
        self.assertEqual(refused.error.code, "stale_candidate")

    def test_reservation_audit_failure_rolls_back_parent_claim_and_child(self):
        window = self.open_window("window-drain-audit-rollback")
        coordinator = self.service()
        queued = coordinator.accept_operation(self.stage_request(key="queue-stage-audit-rollback"))
        parent_id = queued.data["operation"]["id"]
        self.close_window(window, "window-drain-audit-rollback")
        before = self.context.store.connection.execute("SELECT count(*) FROM operations").fetchone()[0]
        original_append = audit.append

        def fail_only_child_intent(store, context, event, **fields):
            if context.method == "candidate.stage" and event == "intent":
                raise AuditFailure("injected child audit failure", context)
            return original_append(store, context, event, **fields)

        with patch("starlings.operations.audit.append", side_effect=fail_only_child_intent):
            refused = coordinator.submit(Request(
                "release.advance",
                {"windowId": window["id"], "operationId": parent_id,
                 "expectedRef": self.target, "expectedHead": self.head, "expectedVersion": 0},
                {"resourceVersion": 0, "expectedRef": self.target, "expectedObjectId": self.head},
                "queue-advance-audit-rollback",
            ))
        self.assertFalse(refused.ok)
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM operations").fetchone()[0], before + 1)
        self.assertIsNone(staging_queue.drain_child_for_operation(self.context.store, parent_id))
        self.assertEqual(coordinator.get_operation(parent_id).data["phase"], "release-window-queued")

    def test_two_drainers_reserve_one_child_and_effect(self):
        self._race_drainers(restart=False)

    def test_two_restarted_drainers_dispatch_the_same_accepted_child_once(self):
        self._race_drainers(restart=True)

    def _race_drainers(self, *, restart):
        window = self.open_window("window-drain-two-connections")
        coordinator = self.service()
        queued = coordinator.accept_operation(self.stage_request(key="queue-stage-two-drainers"))
        parent_id = queued.data["operation"]["id"]
        self.close_window(window, "window-drain-two-connections")
        barrier = threading.Barrier(2)
        owner_calls = []
        def hook(point, info):
            if point == "release-drain-selected":
                barrier.wait(timeout=5)
            if point == "release-drain-owner-entry":
                owner_calls.append(info["child"])
        request_values = [Request(
            "release.advance",
            {"windowId": window["id"], "operationId": parent_id,
             "expectedRef": self.target, "expectedHead": self.head, "expectedVersion": 0},
            {"resourceVersion": 0, "expectedRef": self.target, "expectedObjectId": self.head},
            f"queue-advance-two-drainers-{i}",
        ) for i in range(2)]
        reserved = None
        if restart:
            interrupted = Request(
                request_values[0].method, request_values[0].arguments, request_values[0].expected,
                "queue-advance-before-restart",
            )
            with patch.object(staging_queue, "_issue_drain_capability", side_effect=RuntimeError("before dispatch")):
                self.assertFalse(coordinator.submit(interrupted).ok)
            reserved = staging_queue.drain_child_for_operation(self.context.store, parent_id)["operationId"]
        results = [None, None]

        def drain_in_independent_connection(index):
            context = self.fixture.context()
            context.hook = hook
            client = InProcessClient(AuthorityService(
                context, AuthorityContext(mode(), principal_id="stage-coordinator", roles=frozenset({"staging"})),
                self.fixture.authority,
            ))
            try:
                results[index] = client.submit(request_values[index])
            finally:
                context.close()

        threads = [threading.Thread(target=drain_in_independent_connection, args=(i,)) for i in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)
        self.assertTrue(all(not thread.is_alive() for thread in threads))
        children = [row for row in self.context.store.connection.execute(
            "SELECT id FROM operations WHERE method = 'candidate.stage' AND idempotency_key LIKE 'release-drain-%'")]
        self.assertTrue(any(result is not None and result.ok for result in results), results)
        self.assertEqual(len(children), 1)
        self.assertEqual(owner_calls, [children[0]["id"]])
        if restart:
            self.assertEqual(children[0]["id"], reserved)
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM candidates").fetchone()[0], 0)

    def test_accepted_child_requires_original_actor_mode_and_request_digest(self):
        window = self.open_window("window-drain-scope")
        coordinator = self.service()
        parent = coordinator.accept_operation(self.stage_request(key="queue-stage-scope")).data["operation"]["id"]
        self.close_window(window, "window-drain-scope")

        def advance(client, key):
            return client.submit(Request(
                "release.advance",
                {"windowId": window["id"], "operationId": parent, "expectedRef": self.target,
                 "expectedHead": self.head, "expectedVersion": 0},
                {"resourceVersion": 0, "expectedRef": self.target, "expectedObjectId": self.head}, key,
            ))

        with patch.object(staging_queue, "_issue_drain_capability", side_effect=RuntimeError("before dispatch")):
            self.assertFalse(advance(coordinator, "queue-scope-interrupted").ok)
        store = self.context.store
        reserved = staging_queue.drain_child_for_operation(store, parent)
        child_id = reserved["operationId"]

        def assert_fenced(response):
            self.assertFalse(response.ok)
            self.assertEqual(response.error.code, "parked_conflict")
            self.assertEqual(coordinator.get_operation(child_id).data["state"], "accepted")
            self.assertEqual(staging_queue.drain_child_for_operation(store, parent), reserved)
            self.assertEqual(self.fixture.head("dev"), self.head)

        assert_fenced(advance(self.service(principal="different-stager"), "queue-scope-other-stager"))
        for label, generation, digest in (
            ("generation", "different-generation", "c"),
            ("configuration", "queue-test", "d"),
        ):
            with self.subTest(label=label):
                other_mode = ModeConfiguration.bootstrap({
                    "deploymentMode": "cooperative", "modeGeneration": generation,
                    "modeConfigurationDigest": "sha256:" + digest * 64,
                })
                other = InProcessClient(AuthorityService(
                    self.context, AuthorityContext(other_mode, principal_id="stage-coordinator",
                                                   roles=frozenset({"staging"})),
                    self.fixture.authority,
                ))
                assert_fenced(advance(other, "queue-scope-other-" + label))

        original = store.connection.execute("SELECT request_digest FROM operations WHERE id = ?", (child_id,)).fetchone()[0]
        with store.transaction() as connection:
            connection.execute("UPDATE operations SET request_digest = ? WHERE id = ?", ("0" * 64, child_id))
        assert_fenced(advance(coordinator, "queue-scope-invalid-digest"))
        with store.transaction() as connection:
            connection.execute("UPDATE operations SET request_digest = ? WHERE id = ?", (original, child_id))
        recovered = advance(coordinator, "queue-scope-original")
        self.assertTrue(recovered.ok, recovered.error)
        self.assertEqual(recovered.data["candidateOperationId"], child_id)

    def test_linked_child_with_unknown_owner_outcome_is_never_replayed(self):
        window = self.open_window("window-drain-owner-unknown")
        coordinator = self.service()
        queued = coordinator.accept_operation(self.stage_request(key="queue-stage-owner-unknown"))
        parent_id = queued.data["operation"]["id"]
        self.close_window(window, "window-drain-owner-unknown")

        owner_calls = []

        def hook(point, info):
            if point == "release-drain-owner-entry":
                owner_calls.append(info["child"])
                raise RuntimeError("injected lost owner outcome")

        def advance(key):
            return self.service().submit(Request(
                "release.advance",
                {"windowId": window["id"], "operationId": parent_id, "expectedRef": self.target,
                 "expectedHead": self.head, "expectedVersion": 0},
                {"resourceVersion": 0, "expectedRef": self.target, "expectedObjectId": self.head}, key,
            ))

        self.context.hook = hook
        first = advance("queue-owner-unknown")
        self.assertFalse(first.ok)
        child_id = staging_queue.drain_child_for_operation(self.context.store, parent_id)["operationId"]
        self.assertEqual(coordinator.get_operation(child_id).data["state"], "parked")
        retry = advance("queue-owner-unknown-retry")
        self.assertFalse(retry.ok)
        self.assertEqual(retry.error.code, "parked_conflict")
        self.assertEqual(owner_calls, [child_id])
        self.assertEqual(self.fixture.head("dev"), self.head)
        children = self.context.store.connection.execute(
            "SELECT id FROM operations WHERE idempotency_key LIKE 'release-drain-%'",
        ).fetchall()
        self.assertEqual([child["id"] for child in children], [child_id])

    def test_terminal_child_is_mirrored_before_post_effect_readiness_can_park_parent(self):
        fixture = Fixture(policy=policy_text("full"))
        self.addCleanup(fixture.close)
        context = fixture.context()
        self.addCleanup(context.close)
        batches.prepare(context, "queue-crash", ["lane-a"], fixture.authority)
        batches.freeze(context, "queue-crash", "lane-a")
        target = "refs/heads/dev"
        before = fixture.head("dev")
        window_context = {
            "operation_id": "window-child-terminal", "correlation_id": "corr-window-child-terminal",
            "principal_id": "release-owner", "mode": "cooperative", "generation": "queue-test",
            "configuration_digest": "sha256:" + "c" * 64,
        }
        with audit.scope(context.store, method="release.execute", **window_context) as audit_context:
            window = release_windows.begin(
                context.store, str(fixture.authority), "refs/heads/main",
                operation_id=audit_context.operation_id, correlation_id=audit_context.correlation_id,
                request_digest="f" * 64,
            )
        client = InProcessClient(AuthorityService(
            context, AuthorityContext(mode(), principal_id="stage-coordinator", roles=frozenset({"staging"})),
            fixture.authority,
        ))
        queued = client.accept_operation(Request(
            "candidate.stage", {"batch": "queue-crash", "laneIds": ["lane-a"]},
            {"resourceVersion": 0, "expectedRef": target, "expectedObjectId": before},
            "queue-stage-child-terminal-crash",
        ))
        parent_id = queued.data["operation"]["id"]
        with audit.scope(context.store, method="release.execute", **window_context):
            permit = release_windows.issue_write_permit(context.store, window["id"], window["_lease"])
            release_windows.close(context.store, window["id"], window["version"], "success",
                                  evidence={"phase": "completed", "result_state": "success"}, permit=permit)
        original_snapshot = staging_queue.snapshot_for_operation(context.store, parent_id)
        interrupted = False

        def stop_after_child(point, info):
            nonlocal interrupted
            if point == "release-drain-child-terminal" and not interrupted:
                interrupted = True
                with context.store.transaction() as connection:
                    connection.execute("UPDATE lanes SET tip = ? WHERE batch = ? AND name = ?",
                                       ("0" * 40, "queue-crash", "lane-a"))
                raise RuntimeError("injected stop after child terminal write")

        context.hook = stop_after_child
        def advance(key, expected_head):
            return client.submit(Request(
                "release.advance",
                {"windowId": window["id"], "operationId": parent_id,
                 "expectedRef": target, "expectedHead": expected_head, "expectedVersion": 0},
                {"resourceVersion": 0, "expectedRef": target, "expectedObjectId": expected_head}, key,
            ))
        uncertain = advance("queue-advance-child-terminal-interrupted", before)
        self.assertFalse(uncertain.ok)
        child_link = staging_queue.drain_child_for_operation(context.store, parent_id)
        child_row = context.store.connection.execute("SELECT state FROM operations WHERE id = ?", (child_link["operationId"],)).fetchone()
        self.assertEqual(child_row["state"], "succeeded")
        after = fixture.head("dev")
        self.assertEqual(after, before)
        context.hook = None
        recovered = advance("queue-advance-child-terminal-recovery", after)
        self.assertTrue(recovered.ok, recovered.error)
        self.assertFalse(recovered.data["targetAdvanced"])
        self.assertFalse(recovered.data["followupNeeded"])
        self.assertEqual(client.get_operation(parent_id).data["state"], "succeeded")
        self.assertEqual(staging_queue.snapshot_for_operation(context.store, parent_id), original_snapshot)
        self.assertEqual(context.store.connection.execute("SELECT count(*) FROM candidates").fetchone()[0], 0)
        self.assertEqual(fixture.head("dev"), after)

    def test_close_winning_before_stage_admission_keeps_direct_path_single(self):
        window = self.open_window("window-close-wins")
        self.close_window(window, "window-close-wins")
        response = self.service().submit(self.stage_request(key="queue-stage-close-wins"))
        self.assertTrue(response.ok, response.error)
        self.assertEqual(response.operation_handle["state"], "succeeded")
        self.assertNotEqual(response.operation_handle["phase"], "release-window-queued")
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM operations").fetchone()[0], 1)
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM candidates").fetchone()[0], 0)

    def test_window_opened_after_acceptance_moves_operation_to_queue_before_running(self):
        client = self.service()
        accepted = client.accept_operation(self.stage_request(key="queue-stage-window-race"))
        self.assertTrue(accepted.ok)
        operation_id = accepted.data["operation"]["id"]
        window = self.open_window("window-before-dispatch")
        result = client.execute_operation(operation_id)
        self.assertTrue(result.ok)
        self.assertEqual(result.operation_handle["phase"], "release-window-queued")
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM candidates").fetchone()[0], 0)
        self.close_window(window, "window-before-dispatch")

    def test_resource_version_is_selected_baseline_version_with_exact_head_cas(self):
        provenance.set_active_baseline(
            self.context.store, self.fixture.authority, str(self.fixture.authority),
            self.target, self.head, expected_version=0, expected_record_id=None,
        )
        window = self.open_window("window-baseline-version")
        request = Request(
            "candidate.stage", {"batch": "queue-batch", "laneIds": ["lane-a"]},
            {"resourceVersion": 1, "expectedRef": self.target, "expectedObjectId": self.head},
            "queue-stage-baseline-v1",
        )
        queued = self.service().accept_operation(request)
        self.assertTrue(queued.ok, queued.error)
        private = staging_queue.snapshot_for_operation(self.context.store, queued.data["operation"]["id"])
        self.assertEqual(private["snapshot"]["target"]["resourceVersion"], 1)
        self.assertIsNotNone(private["snapshot"]["target"]["baselineRecordId"])
        stale_version = self.service().accept_operation(Request(
            "candidate.stage", {"batch": "queue-batch", "laneIds": ["lane-a"]},
            {"resourceVersion": 0, "expectedRef": self.target, "expectedObjectId": self.head},
            "queue-stage-baseline-stale-version",
        ))
        self.assertFalse(stale_version.ok)
        self.assertEqual(stale_version.error.code, "stale_candidate")
        stale_head = self.service().accept_operation(Request(
            "candidate.stage", {"batch": "queue-batch", "laneIds": ["lane-a"]},
            {"resourceVersion": 1, "expectedRef": self.target, "expectedObjectId": "0" * 40},
            "queue-stage-baseline-stale-head",
        ))
        self.assertFalse(stale_head.ok)
        self.assertEqual(stale_head.error.code, "stale_candidate")
        self.close_window(window, "window-baseline-version")

    def test_real_target_lease_closes_window_open_race_before_owner_stage(self):
        client = self.service()
        accepted = client.accept_operation(self.stage_request(key="queue-stage-lease-race"))
        self.assertTrue(accepted.ok)
        entered = threading.Event()
        continue_stage = threading.Event()

        def hook(name, payload):
            if name == "target-lease":
                entered.set()
                if not continue_stage.wait(timeout=10):
                    raise RuntimeError("test barrier timed out")

        result = {}

        # Build the service on the same connection-owning thread so the
        # barrier models two real Store connections without sharing SQLite.
        def run_with_reopened_service():
            reopened = self.fixture.context(hook=hook)
            try:
                principal = AuthorityContext(mode(), principal_id="stage-coordinator", roles=frozenset({"staging"}))
                client_on_thread = InProcessClient(AuthorityService(reopened, principal, self.fixture.authority))
                result["operation"] = client_on_thread.execute_operation(accepted.data["operation"]["id"])
            finally:
                reopened.close()

        thread = threading.Thread(target=run_with_reopened_service)
        thread.start()
        self.assertTrue(entered.wait(timeout=10), "stage owner did not reach its protected target fence")
        held = self.context.store.connection.execute(
            "SELECT owner FROM leases WHERE resource = ?",
            (f"target:{self.fixture.authority}:{self.target}",),
        ).fetchone()
        self.assertEqual(held["owner"], accepted.data["operation"]["id"])
        with self.assertRaises(release_windows.WindowConflict):
            self.open_window(
                "window-blocked-by-stage-lease",
                protected_targets=(f"target:{self.fixture.authority}:{self.target}",),
            )
        continue_stage.set()
        thread.join(timeout=10)
        self.assertFalse(thread.is_alive())
        self.assertTrue(result["operation"].ok, result["operation"].error)
        self.assertEqual(result["operation"].operation_handle["state"], "succeeded")
        self.assertIsNone(self.context.store.connection.execute(
            "SELECT 1 FROM leases WHERE resource = ?", (f"target:{self.fixture.authority}:{self.target}",),
        ).fetchone())

    def test_running_operation_lost_before_owner_is_parked_and_not_replayed(self):
        client = self.service()
        accepted = client.accept_operation(self.stage_request(key="queue-stage-preowner-crash"))
        self.assertTrue(accepted.ok)
        calls = []

        def stop_before_owner(request):
            calls.append(request.method)
            raise RuntimeError("injected process loss before service owner")

        self.context.store.clock = lambda: 100.0
        service = client._service
        service.operations.dispatcher = stop_before_owner
        operation_id = accepted.data["operation"]["id"]
        first = client.execute_operation(operation_id)
        self.assertFalse(first.ok)
        self.assertEqual(first.operation_handle["state"], "parked")
        self.assertEqual(calls, ["candidate.stage"])
        lease = self.context.store.connection.execute(
            "SELECT owner, token FROM leases WHERE resource = ?",
            (f"target:{self.fixture.authority}:{self.target}",),
        ).fetchone()
        self.assertEqual(lease["owner"], operation_id)
        second = client.execute_operation(operation_id)
        self.assertEqual(second.operation_handle["state"], "parked")
        self.assertEqual(calls, ["candidate.stage"])
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM candidates").fetchone()[0], 0)

    def test_pre_owner_audit_failure_releases_only_its_reserved_admission(self):
        client = self.service()
        accepted = client.accept_operation(self.stage_request(key="queue-stage-audit-scope"))
        self.assertTrue(accepted.ok)
        with patch("starlings.operations.audit.operation_scope", side_effect=AuditFailure("injected scope failure")):
            result = client.execute_operation(accepted.data["operation"]["id"])
        self.assertFalse(result.ok)
        self.assertEqual(result.operation_handle["state"], "parked")
        self.assertIsNone(self.context.store.connection.execute(
            "SELECT 1 FROM leases WHERE resource = ?", (f"target:{self.fixture.authority}:{self.target}",),
        ).fetchone())
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM candidates").fetchone()[0], 0)
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM audit_events WHERE event = 'dispatch-intent' AND operation_id = ?", (accepted.data["operation"]["id"],)).fetchone()[0], 1)

    def test_owner_prelease_refusal_releases_reserved_target_without_writes(self):
        client = self.service()
        accepted = client.accept_operation(self.stage_request(key="queue-stage-hook-refusal"))
        self.assertTrue(accepted.ok)
        refusal = batches.Failure("blocked", "unprotected-authority", "test hook refusal")
        with patch("starlings.enforcement.hook_guard", side_effect=refusal):
            result = client.execute_operation(accepted.data["operation"]["id"])
        self.assertFalse(result.ok)
        self.assertEqual(result.operation_handle["state"], "failed")
        self.assertIsNone(self.context.store.connection.execute(
            "SELECT 1 FROM leases WHERE resource = ?", (f"target:{self.fixture.authority}:{self.target}",),
        ).fetchone())
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM candidates").fetchone()[0], 0)

    def test_worker_enqueue_is_queue_only_and_bound_to_authenticated_assignment(self):
        batches.assign(self.context, "queue-batch", "task-a", "lane-a", "worker-A", [])
        window = self.open_window()
        worker = self.service("worker-A", ("worker",))
        request = Request(
            "release.enqueue", {"batch": "queue-batch", "laneId": "lane-a", "assignmentId": "task-a"},
            {"resourceVersion": 0, "expectedRef": self.target, "expectedObjectId": self.head},
            "queue-worker-request-1",
        )
        queued = worker.submit(request)
        self.assertTrue(queued.ok, queued.error)
        self.assertEqual(queued.operation_handle["phase"], "release-window-queued")
        self.assertEqual(queued.data["phase"], "release-window-queued")
        private = staging_queue.snapshot_for_operation(self.context.store, queued.operation_handle["id"])
        self.assertEqual(private["snapshot"]["requesterPrincipalId"], "worker-A")
        self.assertEqual(private["snapshot"]["assignmentId"], "task-a")
        self.assertIsNone(private["snapshot"]["stagedBy"])
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM candidates").fetchone()[0], 0)

        forged = worker.accept_operation(Request(
            "release.enqueue", {"batch": "queue-batch", "laneId": "lane-a", "assignmentId": "missing"},
            {"resourceVersion": 0, "expectedRef": self.target, "expectedObjectId": self.head},
            "queue-worker-forged-1",
        ))
        self.assertFalse(forged.ok)
        self.assertEqual(forged.error.code, "policy_denied")
        closed = self.close_window(window)
        self.assertEqual(closed["state"], "closed")

    def test_unfinished_worker_enqueue_waits_then_drains_after_canonical_handoff_and_freeze(self):
        fixture = Fixture(policy=policy_text("full"))
        self.addCleanup(fixture.close)
        context = fixture.context()
        self.addCleanup(context.close)
        batches.prepare(context, "queue-lifecycle", ["lane-a"], fixture.authority)
        assignment = batches.assign(context, "queue-lifecycle", "task-a", "lane-a", "worker-A", [])[1]
        target = "refs/heads/dev"
        initial_head = fixture.head("dev")
        with audit.scope(
            context.store, method="release.execute", operation_id="window-worker-lifecycle",
            correlation_id="corr-window-worker-lifecycle", principal_id="release-owner",
            mode="cooperative", generation="queue-test", configuration_digest="sha256:" + "c" * 64,
        ) as audit_context:
            window = release_windows.begin(
                context.store, str(fixture.authority), "refs/heads/main",
                operation_id=audit_context.operation_id, correlation_id=audit_context.correlation_id,
                request_digest="e" * 64,
            )
        worker = InProcessClient(AuthorityService(
            context, AuthorityContext(mode(), principal_id="worker-A", roles=frozenset({"worker"})),
            fixture.authority,
        ))
        queued = worker.submit(Request(
            "release.enqueue", {"batch": "queue-lifecycle", "laneId": "lane-a", "assignmentId": "task-a"},
            {"resourceVersion": 0, "expectedRef": target, "expectedObjectId": initial_head},
            "queue-worker-lifecycle-request",
        ))
        self.assertTrue(queued.ok, queued.error)
        parent_id = queued.operation_handle["id"]
        original_snapshot = staging_queue.snapshot_for_operation(context.store, parent_id)
        original_request = context.store.connection.execute(
            "SELECT request_json, request_digest, idempotency_key FROM operations WHERE id = ?", (parent_id,),
        ).fetchone()
        with audit.scope(
            context.store, method="release.execute", operation_id="window-worker-lifecycle",
            correlation_id="corr-window-worker-lifecycle", principal_id="release-owner",
            mode="cooperative", generation="queue-test", configuration_digest="sha256:" + "c" * 64,
        ):
            permit = release_windows.issue_write_permit(context.store, window["id"], window["_lease"])
            release_windows.close(context.store, window["id"], window["version"], "success",
                                  evidence={"phase": "completed", "result_state": "success"}, permit=permit)
        coordinator = InProcessClient(AuthorityService(
            context, AuthorityContext(mode(), principal_id="stage-coordinator", roles=frozenset({"staging"})),
            fixture.authority,
        ))
        def advance(key):
            return coordinator.submit(Request(
                "release.advance",
                {"windowId": window["id"], "operationId": parent_id,
                 "expectedRef": target, "expectedHead": initial_head, "expectedVersion": 0},
                {"resourceVersion": 0, "expectedRef": target, "expectedObjectId": initial_head}, key,
            ))
        waiting = advance("queue-advance-worker-not-ready")
        self.assertTrue(waiting.ok, waiting.error)
        self.assertFalse(waiting.data["advanced"])
        self.assertEqual(context.store.connection.execute("SELECT count(*) FROM candidates").fetchone()[0], 0)

        task_head = fixture.work(assignment["worktree"], {"feature.txt": "worker change\n"}, "task work")
        batches.handoff(context, "queue-lifecycle", "task-a", task_head, "review:task-a", [])
        batches.assemble(context, "queue-lifecycle", "lane-a")
        batches.freeze(context, "queue-lifecycle", "lane-a")
        drained = advance("queue-advance-worker-ready")
        self.assertTrue(drained.ok, drained.error)
        parent = worker.get_operation(parent_id).data
        self.assertEqual(parent["state"], "succeeded")
        child_id = parent["terminalOutcome"]["data"]["candidateOperationId"]
        child = coordinator.get_operation(child_id).data
        self.assertEqual(child["principalId"], "stage-coordinator")
        self.assertEqual(parent["principalId"], "worker-A")
        self.assertEqual(staging_queue.snapshot_for_operation(context.store, parent_id), original_snapshot)
        final_request = context.store.connection.execute(
            "SELECT request_json, request_digest, idempotency_key FROM operations WHERE id = ?", (parent_id,),
        ).fetchone()
        self.assertEqual(tuple(final_request), tuple(original_request))

    def test_task_backed_landing_recovers_accepted_and_terminal_child(self):
        fixture = Fixture(policy=policy_text("none"))
        self.addCleanup(fixture.close)
        context = fixture.context()
        self.addCleanup(context.close)
        batches.prepare(context, "queue-landed", ["lane-a"], fixture.authority)
        assignment = batches.assign(context, "queue-landed", "task-a", "lane-a", "worker-A", [])[1]
        target = "refs/heads/dev"
        initial_head = fixture.head("dev")
        window_ctx = {
            "operation_id": "window-task-landing", "correlation_id": "corr-window-task-landing",
            "principal_id": "release-owner", "mode": "cooperative", "generation": "queue-test",
            "configuration_digest": "sha256:" + "c" * 64,
        }
        with audit.scope(context.store, method="release.execute", **window_ctx) as audit_context:
            window = release_windows.begin(
                context.store, str(fixture.authority), "refs/heads/main",
                operation_id=audit_context.operation_id, correlation_id=audit_context.correlation_id,
                request_digest="a" * 64,
            )
        worker = InProcessClient(AuthorityService(
            context, AuthorityContext(mode(), principal_id="worker-A", roles=frozenset({"worker"})),
            fixture.authority,
        ))
        queued = worker.submit(Request(
            "release.enqueue", {"batch": "queue-landed", "laneId": "lane-a", "assignmentId": "task-a"},
            {"resourceVersion": 0, "expectedRef": target, "expectedObjectId": initial_head},
            "queue-worker-landed-request",
        ))
        self.assertTrue(queued.ok, queued.error)
        parent_id = queued.operation_handle["id"]
        with audit.scope(context.store, method="release.execute", **window_ctx):
            permit = release_windows.issue_write_permit(context.store, window["id"], window["_lease"])
            release_windows.close(context.store, window["id"], window["version"], "success",
                                  evidence={"phase": "completed", "result_state": "success"}, permit=permit)
        coordinator = InProcessClient(AuthorityService(
            context, AuthorityContext(mode(), principal_id="stage-coordinator", roles=frozenset({"staging"})),
            fixture.authority,
        ))

        def advance(key, expected_head):
            return coordinator.submit(Request(
                "release.advance",
                {"windowId": window["id"], "operationId": parent_id,
                 "expectedRef": target, "expectedHead": expected_head, "expectedVersion": 0},
                {"resourceVersion": 0, "expectedRef": target, "expectedObjectId": expected_head}, key,
            ))

        held = advance("queue-landed-waiting", initial_head)
        self.assertTrue(held.ok, held.error)
        self.assertFalse(held.data["advanced"])
        task_head = fixture.work(assignment["worktree"], {"feature.txt": "worker landed change\n"}, "task landed work")
        batches.handoff(context, "queue-landed", "task-a", task_head, "review:task-a", [])
        batches.assemble(context, "queue-landed", "lane-a")
        batches.freeze(context, "queue-landed", "lane-a")
        interrupted = False

        def stop_after_terminal(point, info):
            nonlocal interrupted
            if point == "release-drain-child-terminal" and not interrupted:
                interrupted = True
                raise RuntimeError("injected crash after landed child terminal write")

        with patch.object(staging_queue, "_issue_drain_capability", side_effect=RuntimeError("before dispatch")):
            self.assertFalse(advance("queue-landed-reservation-interrupted", initial_head).ok)
        reserved = staging_queue.drain_child_for_operation(context.store, parent_id)
        reserved_id = reserved["operationId"]
        self.assertEqual(coordinator.execute_operation(reserved_id).operation_handle["state"], "accepted")
        self.assertEqual(fixture.head("dev"), initial_head)
        self.assertEqual(context.store.connection.execute("SELECT count(*) FROM candidates").fetchone()[0], 0)

        # Reopen the authority and resume the durable child with the same staging identity.
        restarted = fixture.context()
        try:
            coordinator = InProcessClient(AuthorityService(
                restarted, AuthorityContext(mode(), principal_id="stage-coordinator", roles=frozenset({"staging"})),
                fixture.authority,
            ))
            restarted.hook = stop_after_terminal
            uncertain = advance("queue-landed-interrupted", initial_head)
        finally:
            restarted.close()
        self.assertFalse(uncertain.ok)
        after = fixture.head("dev")
        self.assertNotEqual(after, initial_head)
        link = staging_queue.drain_child_for_operation(context.store, parent_id)
        child = context.store.connection.execute(
            "SELECT state FROM operations WHERE id = ?", (link["operationId"],),
        ).fetchone()
        self.assertEqual(child["state"], "succeeded")
        self.assertEqual(link["operationId"], reserved_id)
        coordinator = InProcessClient(AuthorityService(
            context, AuthorityContext(mode(), principal_id="stage-coordinator", roles=frozenset({"staging"})),
            fixture.authority,
        ))
        recovered = advance("queue-landed-recovery", after)
        self.assertTrue(recovered.ok, recovered.error)
        self.assertTrue(recovered.data["targetAdvanced"])
        self.assertTrue(recovered.data["candidateCreated"])
        parent = worker.get_operation(parent_id).data
        self.assertEqual(parent["state"], "succeeded")
        self.assertEqual(parent["principalId"], "worker-A")
        self.assertEqual(context.store.connection.execute("SELECT count(*) FROM candidates").fetchone()[0], 1)
        self.assertEqual(fixture.head("dev"), after)

    def test_worker_enqueue_without_window_refuses_without_creating_handle(self):
        batches.assign(self.context, "queue-batch", "task-a", "lane-a", "worker-A", [])
        response = self.service("worker-A", ("worker",)).accept_operation(Request(
            "release.enqueue", {"batch": "queue-batch", "laneId": "lane-a", "assignmentId": "task-a"},
            {"resourceVersion": 0, "expectedRef": self.target, "expectedObjectId": self.head},
            "queue-worker-no-window",
        ))
        self.assertFalse(response.ok)
        self.assertEqual(response.error.code, "policy_denied")
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM operations").fetchone()[0], 0)

    def test_legacy_direct_stage_is_blocked_by_closed_window_backlog(self):
        window = self.open_window("window-legacy-backlog")
        queued = self.service().accept_operation(self.stage_request(key="queue-stage-legacy-backlog"))
        self.assertTrue(queued.ok)
        self.close_window(window, "window-legacy-backlog")
        with self.assertRaises(batches.Failure) as error:
            batches.stage(self.context, "queue-batch", ["lane-a"], owner="legacy-direct-stage")
        self.assertEqual(error.exception.code, "release-window-active")
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM candidates").fetchone()[0], 0)
        self.assertIsNone(self.context.store.connection.execute(
            "SELECT 1 FROM leases WHERE resource = ?", (f"target:{self.fixture.authority}:{self.target}",),
        ).fetchone())

    def test_store_scoped_lease_acquisition_preserves_collision_expiry_and_rollback(self):
        now = [100.0]
        store = self.context.store
        store.clock = lambda: now[0]
        with store.transaction() as connection:
            first = store.acquire_in(connection, "target:test:refs/heads/dev", "first", 5)
        with store.transaction() as connection:
            with self.assertRaises(LeaseHeld):
                store.acquire_in(connection, "target:test:refs/heads/dev", "second", 5)
        now[0] = 106.0
        with store.transaction() as connection:
            second = store.acquire_in(connection, "target:test:refs/heads/dev", "second", 5)
        self.assertTrue(second["taken_over"])
        self.assertNotEqual(first["token"], second["token"])
        with self.assertRaises(RuntimeError):
            with store.transaction() as connection:
                store.acquire_in(connection, "target:test:refs/heads/rollback", "owner", 5)
                raise RuntimeError("rollback")
        self.assertIsNone(store.connection.execute(
            "SELECT 1 FROM leases WHERE resource = ?", ("target:test:refs/heads/rollback",),
        ).fetchone())


if __name__ == "__main__":
    unittest.main()
