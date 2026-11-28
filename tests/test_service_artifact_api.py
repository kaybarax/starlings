"""Public ClientPort integration tests for immutable result artifact reads."""

from __future__ import annotations

import base64
import hashlib
import json
import unittest
from unittest.mock import patch

from fixtures import Fixture
from starlings import batches, runner, signer, verifier
from starlings.policy import parse, preset, render
from starlings.service import AuthorityContext, AuthorityService, InProcessClient, ModeConfiguration, Request
from starlings.service_artifacts import capture_service_result
from test_port_run_binding import port_source
from test_verifier import FILES, standard_policy


def _policy(failing=False):
    policy = preset("each-lane-release")
    policy["project"] = "fixture-project"
    command = ["python3", "-c", "raise SystemExit(1)"] if failing else ["python3", "-c", "pass"]
    policy["checks"] = {"check": command}
    for gate in ("task", "staging", "release"):
        policy["gates"][gate]["checks"] = ["check"]
    policy["gates"]["staging"]["scope"] = "full"
    return render(policy)


def _mode(deployment="cooperative"):
    return ModeConfiguration.bootstrap({
        "deploymentMode": deployment,
        "modeGeneration": "artifact-api-test",
        "modeConfigurationDigest": "sha256:" + "b" * 64,
    })


def _stage(fixture):
    with fixture.context() as context:
        verifier.trust(context, str(fixture.authority), fixture.head("dev"), "review:policy")
        signer.init(context.root)
        batches.prepare(context, "b1", ["ledger"], str(fixture.authority))
        assigned = batches.assign(context, "b1", "solo", "ledger", "worker-a", [])[1]
        head = fixture.work(assigned["worktree"], {"ledger.txt": "total = 1\n"}, "change")
        batches.handoff(context, "b1", "solo", head, "review:task", [])
        batches.assemble(context, "b1", "ledger")
        batches.freeze(context, "b1", "ledger")
        batches.stage(context, "b1", ["ledger"])


class ServiceArtifactApiTests(unittest.TestCase):
    def make_fixture(self, *, failing=False):
        fixture = Fixture(policy=_policy(failing))
        self.addCleanup(fixture.close)
        _stage(fixture)
        return fixture

    def make_configured_port_fixture(self):
        policy = parse(standard_policy(scope="full"))
        policy["schema"] = 2
        policy["port"] = {"schema": 1, "argv": ["python3", "checks/port.py"]}
        policy["retry"] = {"schema": 1, "max_attempts": 2, "classes": ["dependency_unavailable"]}
        fixture = Fixture(policy=render(policy), files=FILES | {"checks/port.py": port_source()})
        self.addCleanup(fixture.close)
        _stage(fixture)
        return fixture

    def client(self, fixture, *, principal="artifact-owner", roles=frozenset({"policy_role"})):
        context = fixture.context()
        self.addCleanup(context.close)
        authority_context = AuthorityContext(_mode(), principal_id=principal, roles=roles)
        return context, InProcessClient(AuthorityService(context, authority_context, fixture.authority))

    def create_plan(self, client, *, key="artifact-plan-key-01"):
        fence = client.call(Request("quality.fence.get", {"batch": "b1", "gate": "staging"}))
        self.assertTrue(fence.ok, fence.error)
        value = fence.data
        request = Request("plan.create", {"batch": "b1", "gate": "staging", "candidateId": value["candidateId"]}, {
            key: value[key] for key in ("resourceVersion", "expectedRef", "expectedObjectId", "policyDigest", "candidateId")
        }, key)
        result = client.submit(request)
        self.assertTrue(result.ok, result.error)
        return request, result

    @staticmethod
    def start_request(plan, key="artifact-run-key-01", *, force_fresh=False):
        data = plan.data
        return Request("run.start", {"planId": data["planId"], "forceFresh": force_fresh}, {
            "resourceVersion": 1, "expectedRef": data["target"],
            "expectedObjectId": data["candidate"]["commit"], "candidateId": data["candidate"]["id"],
        }, key)

    def read_all(self, client, reference):
        chunks, cursor, offset = [], None, 0
        while True:
            args = {"reference": reference}
            if cursor is not None:
                args["cursor"] = cursor
            with patch("starlings.service_quality.verifier.plan", side_effect=AssertionError("artifact read planned")), \
                    patch("starlings.service_quality.runner.run", side_effect=AssertionError("artifact read ran checks")):
                response = client.call(Request("artifact.read", args))
            self.assertTrue(response.ok, response.error)
            page = response.data
            self.assertEqual(page["offset"], offset)
            self.assertEqual(page["reference"], reference)
            chunk = base64.b64decode(page["contentBase64"], validate=True)
            self.assertLessEqual(len(chunk), 32 * 1024)
            chunks.append(chunk)
            offset += len(chunk)
            cursor = page["nextCursor"]
            if cursor is None:
                break
        raw = b"".join(chunks)
        self.assertEqual(len(raw), reference["byteLength"])
        self.assertEqual(hashlib.sha256(raw).hexdigest(), reference["digest"])
        return raw

    def test_plan_run_and_receipt_check_publish_compact_refs_and_exact_snapshots(self):
        fixture = self.make_fixture()
        _, client = self.client(fixture)
        plan_results = []
        plan_owner = verifier.plan
        def capture_plan(*args, **kwargs):
            value = plan_owner(*args, **kwargs)
            plan_results.append(value)
            return value
        with patch("starlings.service_quality.verifier.plan", side_effect=capture_plan):
            plan_request, plan = self.create_plan(client)
        plan_ref = plan.data["resultArtifact"]
        self.assertEqual(set(plan_ref), {"schema", "profile", "kind", "resourceId", "authorityScope", "digest", "byteLength"})
        plan_snapshot = json.loads(self.read_all(client, plan_ref))
        self.assertEqual(plan_snapshot["payload"], {"status": plan_results[0][0], "data": plan_results[0][1]})
        self.assertEqual(plan_snapshot["kind"], "plan.result")
        self.assertEqual(plan_snapshot["resourceId"], plan.data["planId"])
        self.assertEqual(plan_snapshot["payload"]["data"]["plan_id"], plan.data["planId"])
        self.assertIn("candidate", plan_snapshot["payload"]["data"])
        self.assertIsInstance(plan_snapshot["payload"]["data"]["candidate"]["parents"], list)
        replay = client.submit(plan_request)
        self.assertEqual(replay.data["resultArtifact"], plan_ref)

        run_request = self.start_request(plan)
        run_results = []
        run_owner = runner.run
        def capture_run(*args, **kwargs):
            value = run_owner(*args, **kwargs)
            run_results.append(value)
            return value
        with patch("starlings.service_quality.runner.run", side_effect=capture_run):
            run = client.submit(run_request)
        self.assertTrue(run.ok, run.error)
        run_ref = run.data["resultArtifact"]
        run_snapshot = json.loads(self.read_all(client, run_ref))
        self.assertEqual(run_snapshot["payload"], {"status": run_results[0][0], "data": run_results[0][1]})
        self.assertEqual(run_snapshot["kind"], "run.result")
        self.assertEqual(run_snapshot["resourceId"], run.data["runId"])
        self.assertEqual(run_snapshot["payload"]["data"]["receipt_id"], run.data["receiptId"])
        self.assertIn("checks", run_snapshot["payload"]["data"])
        run_replay = client.submit(run_request)
        self.assertEqual(run_replay.data["resultArtifact"], run_ref)

        check_results = []
        check_owner = verifier.check
        def capture_check(*args, **kwargs):
            value = check_owner(*args, **kwargs)
            check_results.append(value)
            return value
        with patch("starlings.service_quality.verifier.check", side_effect=capture_check) as check:
            check_one = client.call(Request("receipt.check", {"receiptId": run.data["receiptId"]}))
            check_two = client.call(Request("receipt.check", {"receiptId": run.data["receiptId"]}))
        self.assertEqual(check.call_count, 2)
        check_ref = check_two.data["resultArtifact"]
        check_snapshot = json.loads(self.read_all(client, check_ref))
        self.assertEqual(check_snapshot["payload"], {"status": check_results[1][0], "data": check_results[1][1]})
        self.assertEqual(check_snapshot["kind"], "receipt.check")
        self.assertEqual(check_snapshot["payload"]["data"]["receipt_id"], run.data["receiptId"])
        self.assertEqual(check_snapshot["payload"]["data"]["status"], check_two.data["status"])
        self.assertTrue(check_one.data["resultArtifact"])

    def test_cached_and_failed_run_results_keep_the_owner_snapshot(self):
        fixture = self.make_fixture()
        _, client = self.client(fixture)
        _, plan = self.create_plan(client)
        run_results = []
        run_owner = runner.run
        def capture_run(*args, **kwargs):
            value = run_owner(*args, **kwargs)
            run_results.append(value)
            return value
        with patch("starlings.service_quality.runner.run", side_effect=capture_run):
            first = client.submit(self.start_request(plan))
        self.assertTrue(first.ok, first.error)
        with patch("starlings.service_quality.runner.run", side_effect=capture_run):
            cached = client.submit(self.start_request(plan, "artifact-run-key-02"))
        self.assertTrue(cached.ok, cached.error)
        self.assertTrue(cached.data["reused"])
        cached_snapshot = json.loads(self.read_all(client, cached.data["resultArtifact"]))
        self.assertEqual(cached_snapshot["payload"], {"status": run_results[1][0], "data": run_results[1][1]})

        failed_fixture = self.make_fixture(failing=True)
        _, failed_client = self.client(failed_fixture)
        _, failed_plan = self.create_plan(failed_client, key="artifact-plan-key-02")
        failed_results = []
        failed_owner = runner.run
        def capture_failed_run(*args, **kwargs):
            try:
                value = failed_owner(*args, **kwargs)
                failed_results.append(value)
                return value
            except batches.Failure as exc:
                failed_results.append((exc.status, exc.data))
                raise
        with patch("starlings.service_quality.runner.run", side_effect=capture_failed_run):
            failed = failed_client.submit(self.start_request(failed_plan, "artifact-run-key-03"))
        self.assertFalse(failed.ok)
        self.assertEqual(failed.error.code, "failed_check")
        failed_ref = failed.error.details["resultArtifact"]
        snapshot = json.loads(self.read_all(failed_client, failed_ref))
        self.assertEqual(snapshot["payload"], {"status": failed_results[0][0], "data": failed_results[0][1]})
        self.assertEqual(snapshot["resourceId"], failed.error.details["runId"])

    def test_configured_project_port_plan_snapshot_preserves_binding_comparison_and_retry_fields(self):
        fixture = self.make_configured_port_fixture()
        _, client = self.client(fixture)
        owner_results = []
        plan_owner = verifier.plan
        def capture_plan(*args, **kwargs):
            value = plan_owner(*args, **kwargs)
            owner_results.append(value)
            return value
        with patch("starlings.service_quality.verifier.plan", side_effect=capture_plan):
            _, planned = self.create_plan(client, key="artifact-port-plan-key-01")
        ref = planned.data["resultArtifact"]
        snapshot = json.loads(self.read_all(client, ref))
        self.assertEqual(snapshot["payload"], {"status": owner_results[0][0], "data": owner_results[0][1]})
        data = snapshot["payload"]["data"]
        self.assertEqual(data["plan"]["schema"], 5)
        self.assertEqual(data["plan"]["check_port_run"]["candidate_id"], data["candidate"]["id"])
        self.assertEqual(data["plan"]["check_port_run"]["head"], data["candidate"]["commit"])
        self.assertEqual(data["port_comparison"]["status"], "compared")
        self.assertEqual(data["port_comparison"]["head_plan_fingerprint"],
                         data["plan"]["check_port_run"]["head_plan"]["plan_fingerprint"])
        self.assertEqual(data["plan"]["retry_contract"]["max_attempts"], 2)
        self.assertTrue(data["protected_binding_fingerprint"])
        self.assertTrue(data["weakening_comparison_id"])

    def test_pagination_is_bounded_and_owner_scope_is_shared_across_principals(self):
        fixture = self.make_fixture()
        context, client = self.client(fixture)
        _, plan = self.create_plan(client)
        payload = {"opaque": "x" * (70 * 1024)}
        # This is synthetic transport data, not a maximum-size owner result.
        service = client._service
        ref = capture_service_result(service, kind="plan.result", resource_id=plan.data["planId"],
                                     payload={"synthetic": payload}).to_dict()
        raw = self.read_all(client, ref)
        self.assertGreater(len(raw), 64 * 1024)
        first = client.call(Request("artifact.read", {"reference": ref}))
        self.assertEqual(len(base64.b64decode(first.data["contentBase64"])), 32 * 1024)
        self.assertIsNotNone(first.data["nextCursor"])
        stale_cursor = client.call(Request("artifact.read", {
            "reference": plan.data["resultArtifact"], "cursor": first.data["nextCursor"],
        }))
        self.assertEqual(stale_cursor.error.code, "invalid_request")

        context.store.connection.execute("UPDATE plans SET authority=? WHERE id=?", ("other-authority", plan.data["planId"]))
        try:
            page_after_owner_change = client.call(Request("artifact.read", {
                "reference": ref, "cursor": first.data["nextCursor"],
            }))
            self.assertEqual(page_after_owner_change.error.code, "invalid_request")
        finally:
            context.store.connection.execute("UPDATE plans SET authority=? WHERE id=?", (str(fixture.authority), plan.data["planId"]))

        peer = InProcessClient(AuthorityService(context, AuthorityContext(_mode(), principal_id="peer", roles=frozenset()), fixture.authority))
        peer_read = peer.call(Request("artifact.read", {"reference": ref}))
        self.assertTrue(peer_read.ok, peer_read.error)
        self.assertEqual(peer_read.data["reference"], ref)

        other_fixture = self.make_fixture()
        _, other_client = self.client(other_fixture)
        self.assertEqual(other_client.call(Request("artifact.read", {"reference": ref})).error.code, "invalid_request")

        malformed = dict(ref, byteLength=True)
        self.assertEqual(client.call(Request("artifact.read", {"reference": malformed})).error.code, "invalid_request")
        self.assertEqual(client.call(Request("artifact.read", {"reference": ref, "cursor": True})).error.code, "invalid_request")
        self.assertEqual(client.call(Request("artifact.read", {"reference": ref, "cursor": "bad.cursor"})).error.code, "invalid_request")
        cross_resource = dict(ref, resourceId="missing-resource")
        self.assertEqual(client.call(Request("artifact.read", {"reference": cross_resource})).error.code, "invalid_request")
        self.assertEqual(client.call(Request("artifact.read", {"reference": ref, "unexpected": 1})).error.code, "invalid_request")

    def test_enforced_mode_denies_legacy_reference_before_artifact_storage_io(self):
        fixture = self.make_fixture()
        _, client = self.client(fixture)
        _, plan = self.create_plan(client)
        reference = plan.data["resultArtifact"]
        enforced_service = AuthorityService.__new__(AuthorityService)
        enforced_service.context = client._service.context
        enforced_service.authority_context = AuthorityContext(_mode("enforced"), principal_id="enforced", roles=frozenset())
        enforced_service.authority = str(fixture.authority)
        enforced = InProcessClient(enforced_service)
        references = [reference, {**reference, "kind": "recovery.result", "resourceId": "b1"}]
        for candidate in references:
            with self.subTest(kind=candidate["kind"]):
                with patch("starlings.service_artifacts.ArtifactStore", side_effect=AssertionError("artifact storage opened")) as store, \
                        patch("starlings.service_artifacts._service_owns_resource", side_effect=AssertionError("owner lookup ran")) as owns:
                    denied = enforced.call(Request("artifact.read", {"reference": candidate}))
                self.assertFalse(denied.ok)
                self.assertEqual(denied.error.code, "policy_denied")
                store.assert_not_called()
                owns.assert_not_called()
