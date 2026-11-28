"""Owner-backed tests for the cooperative quality ClientPort surface."""

from __future__ import annotations

import os
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor

from fixtures import Fixture
from starlings import batches, signer, verifier
from starlings.policy import parse, preset, render
from starlings.service import AuthorityContext, AuthorityService, InProcessClient, ModeConfiguration, Request


def policy_text(checks=None, *, timeout=60):
    policy = preset("each-lane-release")
    policy["project"] = "fixture-project"
    policy["checks"] = dict(checks if checks is not None else {"pass": ["python3", "-c", "pass"]})
    for gate in ("task", "staging", "release"):
        policy["gates"][gate]["checks"] = list(policy["checks"])
    policy["gates"]["staging"]["scope"] = "full"
    policy["limits"]["timeout_seconds"] = timeout
    return render(policy)


def service_context(**kwargs):
    mode = ModeConfiguration.bootstrap({
        "deploymentMode": "cooperative", "modeGeneration": "quality-test",
        "modeConfigurationDigest": "sha256:" + "a" * 64,
    })
    principal = kwargs.pop("principal_id", "local-state-owner")
    roles = kwargs.pop("roles", frozenset({"policy_role"}))
    return AuthorityContext(mode, principal_id=principal, roles=roles, **kwargs)


def stage_fixture(fixture):
    with fixture.context() as ctx:
        verifier.trust(ctx, str(fixture.authority), fixture.head("dev"), "review:policy")
        signer.init(ctx.root)
        batches.prepare(ctx, "b1", ["ledger"], str(fixture.authority))
        assigned = batches.assign(ctx, "b1", "solo", "ledger", "worker-a", [])[1]
        head = fixture.work(assigned["worktree"], {"ledger.txt": "total = 1\n"}, "change")
        batches.handoff(ctx, "b1", "solo", head, "review:task", [])
        batches.assemble(ctx, "b1", "ledger")
        batches.freeze(ctx, "b1", "ledger")
        batches.stage(ctx, "b1", ["ledger"])


class QualityServiceTests(unittest.TestCase):
    def make(self, checks=None, *, timeout=60):
        fixture = Fixture(policy=policy_text(checks, timeout=timeout))
        self.addCleanup(fixture.close)
        stage_fixture(fixture)
        return fixture

    def open(self, fixture, *, principal="quality-owner", roles=frozenset({"policy_role"}), hook=None):
        context = fixture.context(hook=hook)
        self.addCleanup(context.close)
        service = AuthorityService(context, service_context(principal_id=principal, roles=roles), fixture.authority)
        return context, InProcessClient(service)

    def plan_request(self, client, candidate_id=None, key="plan-quality-key-01"):
        args = {"batch": "b1", "gate": "staging"}
        if candidate_id is not None:
            args["candidateId"] = candidate_id
        fence = client.call(Request("quality.fence.get", args))
        self.assertTrue(fence.ok, fence.error)
        f = fence.data
        args["candidateId"] = f["candidateId"]
        expected = {key: f[key] for key in ("resourceVersion", "expectedRef", "expectedObjectId", "policyDigest", "candidateId")}
        return Request("plan.create", args, expected, key), f

    def start_request(self, client, plan, *, force_fresh=False, timeout=None, key="run-quality-key-01"):
        arguments = {"planId": plan["planId"], "forceFresh": force_fresh}
        if timeout is not None:
            arguments["timeout"] = timeout
        expected = {
            "resourceVersion": 1, "expectedRef": plan["target"],
            "expectedObjectId": plan["candidate"]["commit"], "candidateId": plan["candidate"]["id"],
        }
        return Request("run.start", arguments, expected, key)

    def create_plan(self, client):
        request, _ = self.plan_request(client)
        result = client.submit(request)
        self.assertTrue(result.ok, result.error)
        self.assertEqual(result.operation_handle["state"], "succeeded")
        return request, result

    def test_plan_creation_fenced_replay_conflict_and_narrow_read_projection(self):
        fixture = self.make()
        context, client = self.open(fixture)
        request, result = self.plan_request(client)
        created = client.submit(request)
        self.assertTrue(created.ok, created.error)
        plan_id = created.data["planId"]
        before = context.store.connection.execute("SELECT count(*) FROM plans").fetchone()[0]
        replay = client.submit(request)
        self.assertEqual(replay.operation_handle["id"], created.operation_handle["id"])
        self.assertEqual(context.store.connection.execute("SELECT count(*) FROM plans").fetchone()[0], before)
        changed = Request("plan.create", dict(request.arguments), dict(request.expected, expectedObjectId="0" * 40), request.idempotency_key)
        conflict = client.submit(changed)
        self.assertFalse(conflict.ok)
        self.assertEqual(conflict.error.code, "idempotency_conflict")
        self.assertEqual(client.call(Request("plan.get", {"resourceId": plan_id})).data["planId"], plan_id)
        self.assertNotIn("record", client.call(Request("plan.get", {"resourceId": plan_id})).data)
        stale = Request("plan.create", dict(request.arguments), dict(request.expected, expectedObjectId="0" * 40), "plan-quality-key-02")
        self.assertEqual(client.submit(stale).error.code, "stale_candidate")

    def test_plan_create_dispatch_rejects_trust_aba_after_acceptance_and_replay_is_stable(self):
        fixture = self.make()
        context, client = self.open(fixture)
        request, _ = self.plan_request(client)
        accepted = client.accept_operation(request)
        self.assertTrue(accepted.ok, accepted.error)
        operation_id = accepted.data["operation"]["id"]
        old_commit = fixture.head("dev")
        old_digest = context.store.connection.execute(
            "SELECT digest FROM trusted_policies ORDER BY seq DESC LIMIT 1",
        ).fetchone()[0]
        changed = parse((fixture.project / "starlings.toml").read_text())
        changed["project"] = "fixture-project-b"
        new_commit = fixture.external_commit("dev", "starlings.toml", render(changed))
        new_trust = verifier.trust(context, str(fixture.authority), new_commit, "review:policy-b", old_digest)[1]
        verifier.trust(context, str(fixture.authority), old_commit, "review:policy-a-again", new_trust["digest"])
        result = client.execute_operation(operation_id)
        self.assertFalse(result.ok)
        self.assertEqual(result.error.code, "stale_candidate")
        self.assertEqual(result.operation_handle["state"], "failed")
        self.assertEqual(context.store.connection.execute("SELECT count(*) FROM plans").fetchone()[0], 0)
        replay = client.submit(request)
        self.assertFalse(replay.ok)
        self.assertEqual(replay.operation_handle["id"], operation_id)
        self.assertEqual(replay.operation_handle["state"], "failed")
        self.assertEqual(context.store.connection.execute("SELECT count(*) FROM plans").fetchone()[0], 0)

    def test_run_start_exact_replay_cached_run_and_force_fresh_are_distinct(self):
        fixture = self.make()
        context, client = self.open(fixture)
        _, planned = self.create_plan(client)
        request = self.start_request(client, planned.data)
        first = client.submit(request)
        self.assertTrue(first.ok, first.error)
        self.assertEqual(first.data["status"], "ok")
        self.assertEqual(first.operation_handle["state"], "succeeded")
        self.assertEqual(first.operation_handle["evidenceRefs"], [
            {"type": "run", "id": first.data["runId"]},
            {"type": "receipt", "id": first.data["receiptId"]},
        ])
        foreign = InProcessClient(AuthorityService(context, service_context(), fixture.seed))
        self.assertEqual(foreign.call(Request("plan.get", {"resourceId": planned.data["planId"]})).error.code, "invalid_request")
        self.assertEqual(foreign.call(Request("run.get", {"resourceId": first.data["runId"]})).error.code, "invalid_request")
        self.assertEqual(foreign.call(Request("receipt.get", {"resourceId": first.data["receiptId"]})).error.code, "invalid_request")
        self.assertEqual(foreign.call(Request("receipt.check", {"receiptId": first.data["receiptId"]})).error.code, "invalid_request")
        count = context.store.connection.execute("SELECT count(*) FROM runs").fetchone()[0]
        replay_interrupt = threading.Event()
        replay_interrupt.set()
        replay = client.submit(request, interrupt=replay_interrupt)
        self.assertEqual(replay.operation_handle["id"], first.operation_handle["id"])
        self.assertEqual(replay.data["runId"], first.data["runId"])
        self.assertEqual(context.store.connection.execute("SELECT count(*) FROM runs").fetchone()[0], count)
        changed_same_key = Request(
            "run.start", dict(request.arguments, forceFresh=True), request.expected, request.idempotency_key,
        )
        self.assertEqual(client.submit(changed_same_key).error.code, "idempotency_conflict")
        cached = client.submit(self.start_request(client, planned.data, key="run-quality-key-02"))
        self.assertTrue(cached.ok, cached.error)
        self.assertTrue(cached.data["reused"])
        self.assertEqual(cached.operation_handle["evidenceRefs"], [
            {"type": "receipt", "id": cached.data["receiptId"]},
        ])
        self.assertEqual(context.store.connection.execute("SELECT count(*) FROM runs").fetchone()[0], count)
        fresh = client.submit(self.start_request(client, planned.data, force_fresh=True, key="run-quality-key-03"))
        self.assertTrue(fresh.ok, fresh.error)
        self.assertFalse(fresh.data["reused"])
        self.assertEqual(context.store.connection.execute("SELECT count(*) FROM runs").fetchone()[0], count + 1)
        lower_timeout = client.submit(self.start_request(client, planned.data, timeout=1, key="run-quality-key-04"))
        self.assertTrue(lower_timeout.ok, lower_timeout.error)
        self.assertTrue(lower_timeout.data["reused"])

    def test_run_timeout_is_only_a_lower_bound_and_role_denial_is_enforced(self):
        fixture = self.make(timeout=20)
        _, client = self.open(fixture)
        _, planned = self.create_plan(client)
        excessive = client.submit(self.start_request(client, planned.data, timeout=21))
        self.assertFalse(excessive.ok)
        self.assertEqual(excessive.error.code, "invalid_request")
        _, denied = self.open(fixture, principal="read-only", roles=frozenset())
        denial = denied.submit(self.start_request(denied, planned.data, key="run-quality-key-09"))
        self.assertFalse(denial.ok)
        self.assertEqual(denial.error.code, "policy_denied")

    def test_receipt_check_recomputes_valid_invalid_stale_and_failed_states(self):
        fixture = self.make()
        context, client = self.open(fixture)
        _, planned = self.create_plan(client)
        first = client.submit(self.start_request(client, planned.data))
        self.assertTrue(first.ok, first.error)
        receipt_id = first.data["receiptId"]
        checked = client.call(Request("receipt.check", {"receiptId": receipt_id}))
        self.assertTrue(checked.ok, checked.error)
        self.assertEqual(checked.data["status"], "valid")
        self.assertTrue(checked.data["authorizes"])
        signature = context.store.connection.execute("SELECT signature FROM receipts WHERE id=?", (receipt_id,)).fetchone()[0]
        context.store.connection.execute("UPDATE receipts SET signature='invalid' WHERE id=?", (receipt_id,))
        invalid = client.call(Request("receipt.check", {"receiptId": receipt_id}))
        self.assertEqual(invalid.data["status"], "invalid")
        self.assertFalse(invalid.data["authorizes"])
        # Currentness is evaluated from the live target head, not the stored outcome.
        context.store.connection.execute("UPDATE receipts SET signature=? WHERE id=?", (signature, receipt_id))
        fixture.external_commit("dev", "reports.txt", "moved\n")
        stale = client.call(Request("receipt.check", {"receiptId": receipt_id}))
        self.assertEqual(stale.data["status"], "stale")
        self.assertFalse(stale.data["authorizes"])
        failed_fixture = self.make({"failing": ["python3", "-c", "raise SystemExit(1)"]})
        _, failed_client = self.open(failed_fixture)
        _, failed_plan = self.create_plan(failed_client)
        failed = failed_client.submit(self.start_request(failed_client, failed_plan.data, key="run-quality-key-02"))
        self.assertFalse(failed.ok)
        self.assertEqual(failed.error.code, "failed_check")
        self.assertIn("runId", failed.error.details)
        failed_receipt = failed.error.details["receiptId"]
        self.assertEqual(failed.operation_handle["evidenceRefs"], [
            {"type": "run", "id": failed.error.details["runId"]},
            {"type": "receipt", "id": failed_receipt},
        ])
        failed_check = failed_client.call(Request("receipt.check", {"receiptId": failed_receipt}))
        self.assertEqual(failed_check.data["status"], "failed")
        self.assertFalse(failed_check.data["authorizes"])

    def test_cancel_uses_immutable_run_fingerprint_and_replays_without_rerun(self):
        fixture = self.make()
        _, client = self.open(fixture)
        _, planned = self.create_plan(client)
        started = client.submit(self.start_request(client, planned.data))
        run_id = started.data["runId"]
        run = client.call(Request("run.get", {"resourceId": run_id}))
        self.assertTrue(run.ok, run.error)
        expected = {"expectedRunFingerprint": run.data["runFingerprint"]}
        cancel = Request("run.cancel", {"runId": run_id}, expected, "cancel-quality-key-01")
        one = client.submit(cancel)
        self.assertTrue(one.ok, one.error)
        self.assertEqual(one.data["cancelRequested"], False)
        self.assertEqual(one.operation_handle["evidenceRefs"], [{"type": "run", "id": run_id}])
        two = client.submit(cancel)
        self.assertEqual(two.operation_handle["id"], one.operation_handle["id"])
        malformed = Request("run.cancel", {"runId": run_id}, {"expectedRunFingerprint": "sha256:" + "z" * 64}, "cancel-quality-key-02")
        self.assertEqual(client.submit(malformed).error.code, "invalid_request")

    def test_active_cancel_crosses_separate_service_connection_and_reattach_never_replays(self):
        fixture = self.make({"long": ["python3", "-c", "import time; time.sleep(30)"]})
        _, client = self.open(fixture)
        _, planned = self.create_plan(client)
        request = self.start_request(client, planned.data)
        accepted = client.accept_operation(request)
        self.assertTrue(accepted.ok, accepted.error)
        operation_id = accepted.data["operation"]["id"]
        process_started = threading.Event()
        started_pid = []

        def hook(point, info):
            if point == "process-started":
                started_pid.append(info["pid"])
                process_started.set()

        def execute_reattached():
            context = fixture.context(hook=hook)
            service = AuthorityService(context, service_context(principal_id="quality-owner"), fixture.authority)
            try:
                return InProcessClient(service).execute_operation(operation_id)
            finally:
                context.close()

        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(execute_reattached)
            self.assertTrue(process_started.wait(5), "runner did not start its child")
            other_context, other_client = self.open(fixture, principal="cancel-owner")
            run_row = other_context.store.connection.execute("SELECT id FROM runs WHERE plan_id=?", (planned.data["planId"],)).fetchone()
            run = other_client.call(Request("run.get", {"resourceId": run_row["id"]}))
            cancel = Request("run.cancel", {"runId": run_row["id"]},
                             {"expectedRunFingerprint": run.data["runFingerprint"]}, "cancel-active-key-01")
            canceled = other_client.submit(cancel)
            self.assertTrue(canceled.ok, canceled.error)
            outcome = future.result(timeout=10)
        self.assertFalse(outcome.ok)
        self.assertEqual(outcome.error.code, "failed_check")
        self.assertEqual(outcome.error.details["runId"], run_row["id"])
        self.assertEqual(len(started_pid), 1)
        with self.assertRaises(ProcessLookupError):
            os.kill(started_pid[0], 0)
        replay = client.submit(request)
        self.assertEqual(replay.operation_handle["id"], operation_id)
        self.assertEqual(other_context.store.connection.execute("SELECT count(*) FROM runs WHERE plan_id=?", (planned.data["planId"],)).fetchone()[0], 1)

    def test_uncertain_owner_stop_parks_and_exact_retry_does_not_start_a_second_run(self):
        fixture = self.make()

        def fail_after_run_insert(point, info):
            if point == "run-started":
                raise RuntimeError("simulated owner interruption")

        context, client = self.open(fixture, hook=fail_after_run_insert)
        _, planned = self.create_plan(client)
        request = self.start_request(client, planned.data)
        first = client.submit(request)
        self.assertFalse(first.ok)
        self.assertEqual(first.operation_handle["state"], "parked")
        self.assertEqual(context.store.connection.execute("SELECT count(*) FROM runs").fetchone()[0], 1)
        replay = client.submit(request)
        self.assertEqual(replay.operation_handle["id"], first.operation_handle["id"])
        self.assertEqual(replay.operation_handle["state"], "parked")
        self.assertEqual(context.store.connection.execute("SELECT count(*) FROM runs").fetchone()[0], 1)

    def test_interrupt_context_is_scoped_and_invalid_control_cannot_dispatch(self):
        fixture = self.make()
        context, client = self.open(fixture)
        _, planned = self.create_plan(client)
        request = self.start_request(client, planned.data)
        invalid = client.submit(request, interrupt=object())
        self.assertFalse(invalid.ok)
        self.assertEqual(invalid.error.code, "invalid_request")
        self.assertEqual(context.store.connection.execute("SELECT count(*) FROM runs").fetchone()[0], 0)
        event = threading.Event()
        result = client.submit(request, interrupt=event)
        self.assertTrue(result.ok, result.error)
        self.assertIsNone(__import__("starlings.service", fromlist=["execution_interrupt"]).execution_interrupt())


if __name__ == "__main__":
    unittest.main()
