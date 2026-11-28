from __future__ import annotations

import unittest
from unittest.mock import patch
from pathlib import Path
import base64
import json
import subprocess
import shutil

from fixtures import Fixture, policy_text
from starlings import audit, batches, gitops, promotion, release_windows, runner, service_recovery, verifier
from starlings.contracts import RecoveryWindowFenceQuery
from starlings.service import AuthorityContext, AuthorityService, InProcessClient, ModeConfiguration, Request
from test_promotion import PromotionCase, gated_policy
import test_verifier as tv


def coordinator_context():
    mode = ModeConfiguration.bootstrap({
        "deploymentMode": "cooperative", "modeGeneration": "recovery-test",
        "modeConfigurationDigest": "sha256:" + "d" * 64,
    })
    return AuthorityContext(mode, "recovery-coordinator", frozenset({"coordinator"}))


class ServiceRecoveryFenceTests(unittest.TestCase):
    def setUp(self):
        self.fixture = Fixture(policy=policy_text())
        self.addCleanup(self.fixture.close)
        self.context = self.fixture.context()
        self.addCleanup(self.context.close)
        commit = self.fixture.head("dev")
        verifier.trust(self.context, str(self.fixture.authority), commit, "review:recovery-test")
        batches.prepare(self.context, "batch1", ["ledger"], str(self.fixture.authority))
        self.service = AuthorityService(self.context, coordinator_context(), self.fixture.authority)

    def request(self, *, batch="batch1", resource_type="promotion-batch", owner="test-owner", seconds=60):
        args = {"resourceType": resource_type, "batch": batch, "owner": owner, "leaseSeconds": seconds}
        if resource_type == "promotion":
            args.update({"promotionId": "promotion-1", "outcome": "landed"})
        return Request("recovery.reconcile" if resource_type == "promotion-batch" else "recovery.resolve", args)

    def test_batch_fence_is_owned_bounded_and_validated(self):
        request = self.request()
        observed = service_recovery.fence(self.service, request)
        self.assertTrue(observed.ok, observed.error)
        self.assertEqual(set(observed.data), {"resourceVersion", "policyDigest", "journalDigest", "refDigest"})
        request = Request(request.method, request.arguments, observed.data, "recover-batch-key-001")
        self.assertIsNone(service_recovery.validate(self.service, request, require_key=True))
        self.assertTrue(service_recovery.owner_fence(self.service, request))

    def test_rejects_foreign_batch_and_resource_type_collision(self):
        foreign = self.request(batch="missing-batch")
        self.assertFalse(service_recovery.fence(self.service, foreign).ok)
        self.context.store.connection.execute(
            "UPDATE batches SET authority=? WHERE name=?", ("different-authority", "batch1"),
        )
        try:
            self.assertFalse(service_recovery.fence(self.service, self.request()).ok)
        finally:
            self.context.store.connection.execute(
                "UPDATE batches SET authority=? WHERE name=?", (str(self.fixture.authority), "batch1"),
            )
        window_shape = Request("recovery.reconcile", {
            "resourceType": "release-window", "windowId": "window1",
        })
        self.assertFalse(service_recovery.validate(self.service, window_shape).ok)

    def test_exact_window_fence_is_snapshot_bound_and_refuses_live_or_foreign_windows(self):
        target = "refs/heads/dev"
        operation_id = "window-fence-owner"
        with audit.scope(self.context.store, method="release.execute", operation_id=operation_id,
                         correlation_id="corr-window-fence"):
            window = release_windows.begin(
                self.context.store, str(self.fixture.authority), target,
                operation_id=operation_id, correlation_id="corr-window-fence",
                request_digest="e" * 64,
                protected_targets=(f"target:{self.fixture.authority}:{target}",),
            )
        query = RecoveryWindowFenceQuery(window["id"])
        request = Request(query.method(), query.to_arguments())
        live = self.service.call(request)
        self.assertFalse(live.ok)
        self.assertEqual(live.error.code, "parked_conflict")

        self.context.store.connection.execute(
            "UPDATE leases SET expires=0 WHERE resource=?", ("release-window:" + window["id"],),
        )
        before_audit = self.context.store.connection.execute(
            "SELECT COUNT(*) FROM audit_events",
        ).fetchone()[0]
        observed = self.service.call(request)
        self.assertTrue(observed.ok, observed.error)
        self.assertEqual(set(observed.data), {
            "windowId", "requestDigest", "inputDigest", "resourceVersion", "targetRef", "observedObjectId",
        })
        self.assertEqual(observed.data["windowId"], window["id"])
        self.assertEqual(observed.data["requestDigest"], "e" * 64)
        self.assertIsNone(observed.data["inputDigest"])
        self.assertEqual(observed.data["resourceVersion"], 1)
        self.assertEqual(observed.data["targetRef"], target)
        self.assertEqual(observed.data["observedObjectId"], self.fixture.head("dev"))
        self.assertEqual(self.context.store.connection.execute(
            "SELECT COUNT(*) FROM audit_events",
        ).fetchone()[0], before_audit)

        missing = self.service.call(Request(
            "recovery.fence.get", {"resourceType": "release-window", "windowId": "window-missing"},
        ))
        self.assertFalse(missing.ok)
        foreign_operation = "window-fence-foreign"
        with audit.scope(self.context.store, method="release.execute", operation_id=foreign_operation,
                         correlation_id="corr-window-fence-foreign"):
            foreign = release_windows.begin(
                self.context.store, str(self.fixture.root / "foreign-authority.git"), target,
                operation_id=foreign_operation, correlation_id="corr-window-fence-foreign",
                request_digest="f" * 64,
                protected_targets=(f"target:{self.fixture.root / 'foreign-authority.git'}:{target}",),
            )
        other_authority = self.service.call(Request(
            "recovery.fence.get", {"resourceType": "release-window", "windowId": foreign["id"]},
        ))
        self.assertFalse(other_authority.ok)

    def test_exact_window_fence_accepts_real_frozen_timestamp_and_rejects_malformed_markers(self):
        target = "refs/heads/dev"
        operation_id = "window-frozen-timestamp"
        with audit.scope(self.context.store, method="release.execute", operation_id=operation_id,
                         correlation_id="corr-window-frozen-timestamp"):
            window = release_windows.begin(
                self.context.store, str(self.fixture.authority), target,
                operation_id=operation_id, correlation_id="corr-window-frozen-timestamp",
                request_digest="a" * 64,
                protected_targets=(f"target:{self.fixture.authority}:{target}",),
            )
            frozen = release_windows.freeze_inputs(self.context.store, window["id"], {
                "authority": str(self.fixture.authority), "target": target,
            })
        self.assertIs(type(frozen["frozen"]), float)
        self.context.store.connection.execute(
            "UPDATE leases SET expires=0 WHERE resource=?", ("release-window:" + window["id"],),
        )
        request = Request("recovery.fence.get", {
            "resourceType": "release-window", "windowId": window["id"],
        })
        accepted = self.service.call(request)
        self.assertTrue(accepted.ok, accepted.error)
        self.assertEqual(accepted.data["inputDigest"], frozen["digest"])

        for marker in (True, False, float("nan"), float("inf"), 0, "now"):
            with self.subTest(marker=marker):
                malformed = {**frozen, "frozen": marker}
                with patch("starlings.service_recovery_window_read.release_windows.frozen_inputs",
                           return_value=malformed):
                    response = self.service.call(request)
                self.assertFalse(response.ok)
                self.assertEqual(response.error.code, "parked_conflict")

    def test_rejects_booleans_as_lease_seconds_and_malformed_record_ids(self):
        invalid_seconds = self.request(seconds=True)
        fence = service_recovery.fence(self.service, self.request())
        self.assertFalse(service_recovery.validate(
            self.service, Request(invalid_seconds.method, invalid_seconds.arguments, fence.data),
        ).ok)
        malformed = self.request(resource_type="promotion")
        malformed.arguments["promotionId"] = "../promotion-1"
        self.assertFalse(service_recovery.validate(
            self.service, Request(malformed.method, malformed.arguments, {}),
        ).ok)

    def test_exact_expected_fence_mismatch_is_stale(self):
        request = self.request()
        fence = service_recovery.fence(self.service, request).data
        changed = {**fence, "journalDigest": "0" * 64}
        response = service_recovery.validate(
            self.service, Request(request.method, request.arguments, changed, "recover-batch-key-002"),
        )
        self.assertFalse(response.ok)
        self.assertEqual(response.error.code, "stale_candidate")

    def test_recovery_guard_advances_only_declared_owner_row_transition(self):
        request = self.request()
        accepted = service_recovery.fence(self.service, request)
        request = Request(request.method, request.arguments, accepted.data, "recover-causal-key-001")
        guard = service_recovery.owner_fence(self.service, request)
        self.assertIsNotNone(guard)
        lease = self.context.store.acquire("lane:batch1/ledger", "test-owner", 60)
        self.addCleanup(lambda: self.context.store.release(lease))
        subject = {"kind": "lane", "id": "ledger"}
        self.assertTrue(guard.before_effect(subject, lease))
        before = guard.expected["lane:ledger"]
        after = {**before, "tip": "f" * 40}
        with self.context.store.transaction() as connection:
            connection.execute("UPDATE lanes SET tip=? WHERE batch=? AND name=?", ("f" * 40, "batch1", "ledger"))
        transitions = {"lane:ledger": {"before": before, "after": after}}
        self.assertTrue(guard.effect_succeeded(subject, lease, transitions))
        self.assertTrue(guard.before_effect(subject, lease))

    def test_recovery_guard_rejects_undeclared_or_foreign_drift(self):
        request = self.request()
        accepted = service_recovery.fence(self.service, request)
        request = Request(request.method, request.arguments, accepted.data, "recover-causal-key-002")
        guard = service_recovery.owner_fence(self.service, request)
        lease = self.context.store.acquire("lane:batch1/ledger", "test-owner", 60)
        self.addCleanup(lambda: self.context.store.release(lease))
        subject = {"kind": "lane", "id": "ledger"}
        with self.context.store.transaction() as connection:
            connection.execute("UPDATE lanes SET tip=? WHERE batch=? AND name=?", ("f" * 40, "batch1", "ledger"))
        self.assertFalse(guard.before_effect(subject, lease))
        self.assertFalse(guard.effect_succeeded(subject, lease, {}))

    def test_bounded_projection_omits_local_paths_and_private_fields(self):
        value = {
            "batch": "batch1",
            "actions": [{"kind": "run", "run_id": "run-1", "job": "/private/job",
                         "state": "interrupted", "groups_reaped": True}],
            "skipped": [{"lane": "ledger", "reason": "/private/state/lease"}],
            "parked": [{"promotion_id": "promotion-1", "target": "refs/heads/main",
                        "observed": "a" * 40, "repository": "/private/authority.git"}],
        }
        projected = service_recovery.bounded_result("blocked", value)
        self.assertLessEqual(len(str(projected).encode()), 65536)
        self.assertNotIn("/private", str(projected))
        self.assertEqual(projected["actions"][0]["groupsReaped"], True)
        self.assertEqual(projected["parked"][0]["observedObjectId"], "a" * 40)

    def test_client_port_durably_recovers_and_pages_full_result_for_owned_batch(self):
        client = InProcessClient(self.service)
        fence = client.call(Request("recovery.fence.get", {
            "resourceType": "promotion-batch", "batch": "batch1",
        }))
        self.assertTrue(fence.ok, fence.error)
        request = Request("recovery.reconcile", {
            "resourceType": "promotion-batch", "batch": "batch1",
        }, fence.data, "recovery-port-key-0001")
        accepted = client.accept_operation(request)
        self.assertTrue(accepted.ok, accepted.error)
        operation_id = accepted.data["operation"]["id"]
        with patch("starlings.service_recovery.promotion.promote",
                   side_effect=AssertionError("recovery must not re-execute promotion")):
            executed = client.execute_operation(operation_id)
        self.assertTrue(executed.ok, executed.error)
        self.assertEqual(executed.data["status"], "ok")
        artifact = executed.data["resultArtifact"]
        self.assertEqual((artifact["kind"], artifact["resourceId"]), ("recovery.result", "batch1"))
        replay = client.accept_operation(request)
        self.assertTrue(replay.ok, replay.error)
        self.assertEqual(replay.data["operation"]["id"], operation_id)
        self.assertEqual(client.execute_operation(operation_id).data["resultArtifact"], artifact)

        page = client.call(Request("artifact.read", {"reference": artifact}))
        self.assertTrue(page.ok, page.error)
        value = json.loads(base64.b64decode(page.data["contentBase64"]))
        self.assertEqual(value["payload"]["data"]["batch"], "batch1")
        wrong_owner = Request("artifact.read", {"reference": {**artifact, "resourceId": "another-batch"}})
        self.assertFalse(client.call(wrong_owner).ok)
        self.context.store.connection.execute(
            "UPDATE batches SET authority=? WHERE name=?", ("different-authority", "batch1"),
        )
        try:
            self.assertFalse(client.call(Request("artifact.read", {"reference": artifact})).ok)
        finally:
            self.context.store.connection.execute(
                "UPDATE batches SET authority=? WHERE name=?", (str(self.fixture.authority), "batch1"),
            )

class ServiceRecoveryOwnerTests(PromotionCase):
    def _guarded_request(self, service, batch="b1"):
        request = Request("recovery.reconcile", {
            "resourceType": "promotion-batch", "batch": batch, "owner": "service-test", "leaseSeconds": 60,
        })
        accepted = service_recovery.fence(service, request)
        self.assertTrue(accepted.ok, accepted.error)
        request = Request(request.method, request.arguments, accepted.data, "service-recover-key-0001")
        guard = service_recovery.owner_fence(service, request)
        self.assertIsNotNone(guard)
        return request, guard

    def test_client_port_resolves_only_observed_not_applied_ambiguous_promotion(self):
        fixture = self.make(gated_policy())
        self.ready(fixture)
        self.staged(fixture)
        plan, run = self.release(fixture)

        def crash_before_write(point, _info):
            if point == "before-write":
                raise KeyboardInterrupt("injected pre-write interruption")

        with fixture.context(hook=crash_before_write) as owner_context:
            with self.assertRaises(KeyboardInterrupt):
                promotion.promote(owner_context, plan["plan_id"], run["receipt_id"])
        unrelated = fixture.external_commit("main", "reports.txt", "report = unrelated\n")
        with fixture.context() as legacy_context:
            status, recovered = promotion.recover(legacy_context, "b1")
        self.assertEqual(status, "blocked")
        promotion_id = recovered["parked"][0]["promotion_id"]

        context = fixture.context()
        self.addCleanup(context.close)
        service = AuthorityService(context, coordinator_context(), fixture.authority)
        client = InProcessClient(service)
        args = {
            "resourceType": "promotion", "batch": "b1", "promotionId": promotion_id,
            "outcome": "not-applied", "owner": "resolve-owner", "leaseSeconds": 60,
        }
        fence = client.call(Request("recovery.fence.get", {
            "resourceType": "promotion", "batch": "b1", "promotionId": promotion_id,
            "outcome": "not-applied",
        }))
        self.assertTrue(fence.ok, fence.error)
        self.assertEqual(fence.data["expectedObjectId"], unrelated)
        request = Request("recovery.resolve", args, fence.data, "recovery-resolve-key-001")
        accepted = client.accept_operation(request)
        self.assertTrue(accepted.ok, accepted.error)
        result = client.execute_operation(accepted.data["operation"]["id"])
        self.assertTrue(result.ok, result.error)
        replay = client.accept_operation(request)
        self.assertTrue(replay.ok, replay.error)
        self.assertEqual(replay.data["operation"]["id"], accepted.data["operation"]["id"])
        self.assertEqual(result.data["status"], "ok")
        artifact = result.data["resultArtifact"]
        self.assertEqual((artifact["kind"], artifact["resourceId"]), ("recovery.result", "b1"))

    def _client_with_dead_run(self):
        fixture = self.make(gated_policy())
        self.ready(fixture)
        self.staged(fixture)
        plan, run = self.release(fixture)
        worker = subprocess.Popen(["python3", "-c", "import time; time.sleep(60)"], start_new_session=True)
        try:
            worker.terminate()
            worker.wait(timeout=5)
            job = fixture.root / "dead-run-job-fixture"
            job.mkdir()
            with fixture.context() as setup:
                with setup.store.transaction() as connection:
                    connection.execute(
                        "UPDATE runs SET state='running',receipt_id=NULL,finished=NULL,reason=NULL WHERE id=?",
                        (run["run_id"],),
                    )
                    connection.execute(
                        "INSERT INTO run_processes(run_id,check_id,pgid,job,worktree) VALUES (?,?,?,?,?)",
                        (run["run_id"], "dead-child", worker.pid, str(job), str(job)),
                    )
            context = fixture.context()
            self.addCleanup(context.close)
            service = AuthorityService(context, coordinator_context(), fixture.authority)
            client = InProcessClient(service)
            fence = client.call(Request("recovery.fence.get", {
                "resourceType": "promotion-batch", "batch": "b1",
            }))
            self.assertTrue(fence.ok, fence.error)
            request = Request("recovery.reconcile", {
                "resourceType": "promotion-batch", "batch": "b1",
                "owner": "dead-run-owner", "leaseSeconds": 60,
            }, fence.data, "recovery-dead-run-key-001")
            accepted = client.accept_operation(request)
            self.assertTrue(accepted.ok, accepted.error)
            return fixture, context, client, accepted, run["run_id"], worker, job
        except BaseException:
            if worker.poll() is None:
                worker.kill()
                worker.wait(timeout=5)
            raise

    def test_job_cleanup_before_late_fence_failure_is_returned_as_truthful_partial_result(self):
        fixture, context, client, accepted, run_id, worker, job = self._client_with_dead_run()
        self.addCleanup(lambda: worker.kill() if worker.poll() is None else None)
        real_rmtree = shutil.rmtree

        def remove_job_then_drift(path, *args, **kwargs):
            value = real_rmtree(path, *args, **kwargs)
            if Path(path) == job:
                with context.store.transaction() as connection:
                    connection.execute("UPDATE runs SET reason='late unrelated drift' WHERE id=?", (run_id,))
            return value

        with patch("starlings.promotion.shutil.rmtree", side_effect=remove_job_then_drift):
            result = client.execute_operation(accepted.data["operation"]["id"])
        self.assertTrue(result.ok, result.error)
        self.assertEqual(result.data["status"], "blocked")
        self.assertFalse(job.exists())
        run_action = next(item for item in result.data["actions"] if item["kind"] == "run")
        self.assertEqual(run_action["state"], "running")
        self.assertTrue(run_action["groupsReaped"])
        self.assertEqual(run_action["removedJobs"], ["dead-child"])
        self.assertNotIn(str(job), json.dumps(result.data))
        page = client.call(Request("artifact.read", {"reference": result.data["resultArtifact"]}))
        self.assertTrue(page.ok, page.error)
        payload = json.loads(base64.b64decode(page.data["contentBase64"]))["payload"]["data"]
        partial = next(item for item in payload["actions"] if item["kind"] == "run")
        self.assertEqual(partial["state"], "running")
        self.assertEqual(partial["removed_jobs"], ["dead-child"])
        self.assertEqual(partial["released_leases"], [])
        self.assertFalse(partial["run_worktree_root_removed"])
        self.assertFalse(partial["mirror_pruned"])
        state = context.store.connection.execute(
            "SELECT state,receipt_id,reason FROM runs WHERE id=?", (run_id,),
        ).fetchone()
        self.assertEqual((state["state"], state["receipt_id"], state["reason"]),
                         ("running", None, "late unrelated drift"))

    def test_git_prune_failure_keeps_prior_cleanup_in_full_error_artifact(self):
        fixture, context, client, accepted, run_id, worker, job = self._client_with_dead_run()
        self.addCleanup(lambda: worker.kill() if worker.poll() is None else None)
        owner_git = gitops.git

        def fail_prune(repository, *args, **kwargs):
            if tuple(args[:2]) == ("worktree", "prune"):
                raise OSError("injected mirror prune failure")
            return owner_git(repository, *args, **kwargs)

        with patch("starlings.promotion.gitops.git", side_effect=fail_prune):
            result = client.execute_operation(accepted.data["operation"]["id"])
        self.assertFalse(result.ok)
        self.assertEqual(result.error.code, "parked_conflict")
        details = result.error.details
        self.assertIn("resultArtifact", details)
        summary = next(item for item in details["result"]["actions"] if item["kind"] == "run")
        self.assertEqual(summary["state"], "running")
        self.assertEqual(list(summary["removedJobs"]), ["dead-child"])
        self.assertTrue(summary["runWorktreeRootRemoved"])
        self.assertFalse(summary["mirrorPruned"])
        self.assertNotIn(str(job), str(details))
        page = client.call(Request("artifact.read", {"reference": details["resultArtifact"]}))
        self.assertTrue(page.ok, page.error)
        payload = json.loads(base64.b64decode(page.data["contentBase64"]))["payload"]["data"]
        partial = next(item for item in payload["actions"] if item["kind"] == "run")
        self.assertEqual(partial["state"], "running")
        self.assertEqual(partial["removed_jobs"], ["dead-child"])
        self.assertEqual(partial["released_leases"], [])
        self.assertTrue(partial["run_worktree_root_removed"])
        self.assertFalse(partial["mirror_pruned"])
        self.assertFalse(job.exists())
        self.assertFalse((context.root / "worktrees" / "runs" / run_id).exists())
        state = context.store.connection.execute(
            "SELECT state,receipt_id FROM runs WHERE id=?", (run_id,),
        ).fetchone()
        self.assertEqual((state["state"], state["receipt_id"]), ("running", None))

    def test_typed_owner_error_artifact_preserves_original_error_and_partial_result(self):
        fixture = self.make(gated_policy())
        self.ready(fixture)
        tv.ok(self, fixture.call("prepare", "b1", ["ledger"], str(fixture.authority)))
        context = fixture.context()
        self.addCleanup(context.close)
        service = AuthorityService(context, coordinator_context(), fixture.authority)
        client = InProcessClient(service)
        request_args = {
            "resourceType": "promotion-batch", "batch": "b1",
            "owner": "error-parity-owner", "leaseSeconds": 60,
        }
        partial = {
            "batch": "b1",
            "actions": [{"kind": "run", "run_id": "run-partial", "state": "running",
                         "removed_jobs": ["worker-fixture"]}],
            "skipped": [], "parked": [],
        }
        owner_data = {"target": "refs/heads/main", "nested": {"expected": "before", "observed": "after"}}
        original_failure = batches.Failure(
            "stale", "recovery-fence", "owner rejected /private/recovery/state after cleanup", owner_data,
        )
        second_failure = batches.Failure(
            "blocked", "lease-held", "a second owner rejection /private/lease/token", owner_data,
        )
        no_data_failure = batches.Failure("failed", "owner-failed", "failure without optional data")
        owner_failures = iter((original_failure, second_failure, no_data_failure))

        def fail_at_owner_boundary(*_args, **kwargs):
            kwargs["_progress_sink"]("pending", partial)
            raise next(owner_failures)

        def accepted_for(key):
            fence = client.call(Request("recovery.fence.get", {
                "resourceType": "promotion-batch", "batch": "b1",
            }))
            self.assertTrue(fence.ok, fence.error)
            request = Request("recovery.reconcile", request_args, fence.data, key)
            accepted = client.accept_operation(request)
            self.assertTrue(accepted.ok, accepted.error)
            return request, accepted.data["operation"]["id"]

        with patch("starlings.service_recovery.promotion.recover", side_effect=fail_at_owner_boundary):
            request, operation_id = accepted_for("recovery-error-parity-key-01")
            first = client.execute_operation(operation_id)
            self.assertFalse(first.ok)
            self.assertEqual(first.error.code, "stale_candidate")
            self.assertNotIn(original_failure.message, str(first.error.to_dict()))
            self.assertNotIn("/private/recovery/state", str(first.error.to_dict()))
            reference = first.error.details["resultArtifact"]
            replay = client.accept_operation(request)
            self.assertTrue(replay.ok, replay.error)
            self.assertEqual(replay.data["operation"]["id"], operation_id)
            self.assertEqual(client.execute_operation(operation_id).error.details["resultArtifact"], reference)

            _, second_id = accepted_for("recovery-error-parity-key-02")
            second = client.execute_operation(second_id)
            self.assertFalse(second.ok)
            second_reference = second.error.details["resultArtifact"]
            self.assertNotEqual(reference, second_reference)
            _, third_id = accepted_for("recovery-error-parity-key-03")
            third = client.execute_operation(third_id)
            self.assertFalse(third.ok)
            third_reference = third.error.details["resultArtifact"]
            self.assertNotEqual(second_reference, third_reference)

        for artifact_ref, expected_failure in zip((reference, second_reference, third_reference),
                                                   (original_failure, second_failure, no_data_failure)):
            page = client.call(Request("artifact.read", {"reference": artifact_ref}))
            self.assertTrue(page.ok, page.error)
            artifact = json.loads(base64.b64decode(page.data["contentBase64"]))
            self.assertEqual(artifact["payload"]["status"], expected_failure.status)
            self.assertEqual(artifact["payload"]["data"], partial)
            expected_error = {
                "status": expected_failure.status, "code": expected_failure.code,
                "message": expected_failure.message,
            }
            if expected_failure.data is not None:
                expected_error["data"] = expected_failure.data
            self.assertEqual(artifact["payload"]["error"], expected_error)

    def test_unknown_owner_exception_stays_generic_and_non_authorizing(self):
        fixture = self.make(gated_policy())
        self.ready(fixture)
        tv.ok(self, fixture.call("prepare", "b1", ["ledger"], str(fixture.authority)))
        context = fixture.context()
        self.addCleanup(context.close)
        client = InProcessClient(AuthorityService(context, coordinator_context(), fixture.authority))
        args = {"resourceType": "promotion-batch", "batch": "b1",
                "owner": "unknown-error-owner", "leaseSeconds": 60}
        fence = client.call(Request("recovery.fence.get", {
            "resourceType": "promotion-batch", "batch": "b1",
        }))
        self.assertTrue(fence.ok, fence.error)
        request = Request("recovery.reconcile", args, fence.data, "recovery-unknown-error-key-01")
        accepted = client.accept_operation(request)
        self.assertTrue(accepted.ok, accepted.error)
        secret_text = "unexpected /private/operator/runtime traceback"
        with patch("starlings.service_recovery.promotion.recover", side_effect=RuntimeError(secret_text)):
            result = client.execute_operation(accepted.data["operation"]["id"])
        self.assertFalse(result.ok)
        self.assertEqual(result.error.code, "parked_conflict")
        self.assertNotIn(secret_text, str(result.error.to_dict()))
        page = client.call(Request("artifact.read", {"reference": result.error.details["resultArtifact"]}))
        self.assertTrue(page.ok, page.error)
        payload = json.loads(base64.b64decode(page.data["contentBase64"]))["payload"]
        self.assertEqual(payload["status"], "interrupted")
        self.assertEqual(payload["error"], {
            "code": "owner_recovery_interrupted", "message": "owner_recovery_did_not_complete",
        })
        self.assertNotIn(secret_text, json.dumps(payload))


    def test_real_journal_recovery_runs_under_service_guard(self):
        fixture = self.make(gated_policy())
        self.ready(fixture)
        self.staged(fixture)
        plan, run = self.release(fixture)

        def crash(point, _info):
            if point == "before-write":
                raise KeyboardInterrupt("injected promotion crash")

        with fixture.context(hook=crash) as owner_context:
            with self.assertRaises(KeyboardInterrupt):
                promotion.promote(owner_context, plan["plan_id"], run["receipt_id"])
        context = fixture.context()
        self.addCleanup(context.close)
        service = AuthorityService(context, coordinator_context(), fixture.authority)
        request, guard = self._guarded_request(service)
        status, result = promotion.recover(context, "b1", owner="service-test", seconds=60, _service_fence=guard)
        self.assertEqual(status, "ok")
        self.assertEqual([(action["kind"], action["state"]) for action in result["actions"]], [("promotion", "not-applied")])
        self.assertFalse(result["parked"])
        self.assertTrue(service_recovery.fence(service, request).ok)

    def test_landed_ref_is_confirmed_from_journal_and_observed_history(self):
        fixture = self.make(gated_policy())
        self.ready(fixture)
        self.staged(fixture)
        plan, run = self.release(fixture)

        def crash_after_ref_write(point, _info):
            if point == "after-write":
                raise KeyboardInterrupt("injected post-write crash")

        with fixture.context(hook=crash_after_ref_write) as owner_context:
            with self.assertRaises(KeyboardInterrupt):
                promotion.promote(owner_context, plan["plan_id"], run["receipt_id"])
        context = fixture.context()
        self.addCleanup(context.close)
        service = AuthorityService(context, coordinator_context(), fixture.authority)
        _, guard = self._guarded_request(service)
        status, result = promotion.recover(context, "b1", owner="service-test", seconds=60, _service_fence=guard)
        self.assertEqual(status, "ok")
        self.assertEqual([(action["kind"], action["state"]) for action in result["actions"]], [("promotion", "landed")])
        self.assertEqual(fixture.head("main"), plan["candidate"]["commit"])

    def test_task_promotion_recovery_advances_only_task_and_lane_rows(self):
        fixture = self.make(gated_policy(task="full"))
        self.ready(fixture)
        self.assertEqual(fixture.call("prepare", "b1", ["ledger"], str(fixture.authority))[0], "ok")
        self.lane(fixture, "b1", "ledger", "ledger-task", {"ledger.txt": "updated total\n"})
        pending = tv.ok(self, fixture.call("assemble", "b1", "ledger"), "pending")["pending"]
        plan = tv.ok(self, tv.call(fixture, verifier.plan, "b1", "task", pending["candidate_id"]))
        run = tv.ok(self, tv.call(fixture, runner.run, plan["plan_id"]))

        def crash_after_ref_write(point, _info):
            if point == "after-write":
                raise KeyboardInterrupt("injected task-promotion crash")

        with fixture.context(hook=crash_after_ref_write) as owner_context:
            with self.assertRaises(KeyboardInterrupt):
                promotion.promote(owner_context, plan["plan_id"], run["receipt_id"])
        context = fixture.context()
        self.addCleanup(context.close)
        service = AuthorityService(context, coordinator_context(), fixture.authority)
        _, guard = self._guarded_request(service)
        status, result = promotion.recover(context, "b1", owner="service-test", seconds=60, _service_fence=guard)
        self.assertEqual(status, "ok")
        action = next(item for item in result["actions"] if item.get("kind") == "promotion")
        self.assertEqual(action["state"], "landed")
        task = context.store.connection.execute(
            "SELECT state,included_commit FROM tasks WHERE batch='b1' AND name='ledger-task'",
        ).fetchone()
        self.assertEqual((task["state"], task["included_commit"]), ("included", pending["candidate"]["commit"]))

    def test_staging_promotion_recovery_confirms_provenance_and_finalize_rows(self):
        fixture = self.make(gated_policy(staging="full"))
        self.ready(fixture)
        self.assertEqual(fixture.call("prepare", "b1", ["ledger"], str(fixture.authority))[0], "ok")
        self.lane(fixture, "b1", "ledger", "ledger-task", {"ledger.txt": "updated total\n"})
        tv.ok(self, fixture.call("assemble", "b1", "ledger"))
        tv.ok(self, fixture.call("freeze", "b1", "ledger"))
        staged = tv.ok(self, fixture.call("stage", "b1", ["ledger"]), "pending")
        candidate = staged["candidates"][0]
        plan = tv.ok(self, tv.call(fixture, verifier.plan, "b1", "staging", candidate["id"]))
        run = tv.ok(self, tv.call(fixture, runner.run, plan["plan_id"]))

        def crash_after_ref_write(point, _info):
            if point == "after-write":
                raise KeyboardInterrupt("injected staging-promotion crash")

        with fixture.context(hook=crash_after_ref_write) as owner_context:
            with self.assertRaises(KeyboardInterrupt):
                promotion.promote(owner_context, plan["plan_id"], run["receipt_id"])
        context = fixture.context()
        self.addCleanup(context.close)
        service = AuthorityService(context, coordinator_context(), fixture.authority)
        _, guard = self._guarded_request(service)
        status, result = promotion.recover(context, "b1", owner="service-test", seconds=60, _service_fence=guard)
        self.assertEqual(status, "ok")
        action = next(item for item in result["actions"] if item.get("kind") == "promotion")
        self.assertEqual(action["state"], "landed")
        staged_row = context.store.connection.execute("SELECT state FROM candidates WHERE id=?", (candidate["id"],)).fetchone()
        self.assertEqual(staged_row["state"], "staged")
        self.assertEqual(context.store.connection.execute(
            "SELECT COUNT(*) FROM staged_candidate_provenance WHERE candidate_id=?", (candidate["id"],),
        ).fetchone()[0], 1)

    def test_injected_live_group_simulation_stays_pending(self):
        fixture = self.make(gated_policy())
        self.ready(fixture)
        self.staged(fixture)
        plan, run = self.release(fixture)
        process_job = fixture.root / "recovery-job-fixture"
        process_job.mkdir()
        with fixture.context() as owner_context:
            with owner_context.store.transaction() as connection:
                connection.execute("UPDATE runs SET state='running',receipt_id=NULL,finished=NULL WHERE id=?", (run["run_id"],))
                connection.execute(
                    "INSERT INTO run_processes(run_id,check_id,pgid,job,worktree) VALUES (?,?,?,?,?)",
                    (run["run_id"], "injected", 12345, str(process_job), str(process_job)),
                )
        context = fixture.context()
        self.addCleanup(context.close)
        service = AuthorityService(context, coordinator_context(), fixture.authority)
        _, guard = self._guarded_request(service)
        with patch("starlings.promotion.group_alive", return_value=True):
            status, result = promotion.recover(context, "b1", owner="service-test", seconds=60, _service_fence=guard)
        self.assertEqual(status, "blocked")
        self.assertIn({"run_id": run["run_id"], "reason": "worker-still-live"}, result["skipped"])
        row = context.store.connection.execute("SELECT state,receipt_id FROM runs WHERE id=?", (run["run_id"],)).fetchone()
        self.assertEqual((row["state"], row["receipt_id"]), ("running", None))
        self.assertEqual(context.store.connection.execute("SELECT COUNT(*) FROM run_processes WHERE run_id=?", (run["run_id"],)).fetchone()[0], 1)

    def test_resolution_choice_is_checked_against_observed_history(self):
        fixture = self.make(gated_policy())
        self.ready(fixture)
        self.staged(fixture)
        plan, run = self.release(fixture)

        def crash(point, _info):
            if point == "before-write":
                raise KeyboardInterrupt("injected ambiguous promotion")

        with fixture.context(hook=crash) as owner_context:
            with self.assertRaises(KeyboardInterrupt):
                promotion.promote(owner_context, plan["plan_id"], run["receipt_id"])
        unrelated = fixture.external_commit("main", "reports.txt", "report = unrelated\n")
        context = fixture.context()
        self.addCleanup(context.close)
        service = AuthorityService(context, coordinator_context(), fixture.authority)
        _, guard = self._guarded_request(service)
        status, result = promotion.recover(context, "b1", owner="service-test", seconds=60, _service_fence=guard)
        self.assertEqual(status, "blocked")
        promotion_id = result["parked"][0]["promotion_id"]

        landed_args = {
            "resourceType": "promotion", "batch": "b1", "promotionId": promotion_id,
            "outcome": "landed", "owner": "service-test", "leaseSeconds": 60,
        }
        landed_request = Request("recovery.resolve", landed_args)
        landed_fence = service_recovery.fence(service, landed_request)
        self.assertTrue(landed_fence.ok, landed_fence.error)
        landed_request = Request(landed_request.method, landed_args, landed_fence.data, "resolve-landed-key-001")
        landed_guard = service_recovery.owner_fence(service, landed_request)
        with self.assertRaisesRegex(batches.Failure, "does not contain the promoted commit"):
            promotion.recover(context, "b1", resolve=promotion_id, outcome="landed", owner="service-test",
                              seconds=60, _service_fence=landed_guard)
        row = context.store.connection.execute("SELECT state,observed FROM promotions WHERE id=?", (promotion_id,)).fetchone()
        self.assertEqual((row["state"], row["observed"]), ("ambiguous", unrelated))

        not_applied_args = {**landed_args, "outcome": "not-applied"}
        resolution = Request("recovery.resolve", not_applied_args)
        resolution_fence = service_recovery.fence(service, resolution)
        self.assertTrue(resolution_fence.ok, resolution_fence.error)
        resolution = Request(resolution.method, not_applied_args, resolution_fence.data, "resolve-not-applied-key-1")
        resolution_guard = service_recovery.owner_fence(service, resolution)
        _, resolved = promotion.recover(context, "b1", resolve=promotion_id, outcome="not-applied",
                                        owner="service-test", seconds=60, _service_fence=resolution_guard)
        self.assertEqual((resolved["state"], resolved["observed"]), ("not-applied", unrelated))


if __name__ == "__main__":
    unittest.main()
