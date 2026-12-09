"""ClientPort and public-result coverage for governance CLI adapters."""

from __future__ import annotations

import json
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from io import StringIO
import unittest
from unittest.mock import patch

from fixtures import Fixture, git, policy_text
from starlings import audit, batches, gitops, provenance, release_windows, verifier
from starlings.cli_governance import _finish, approve, policy_trust, revoke, stage
from starlings.cli import main
from starlings.cooperative_bootstrap import PRINCIPAL_ID
from starlings.policy import preset, render
from starlings.service import (
    AuthorityContext, AuthorityService, InProcessClient, ModeConfiguration, Request,
)


def cooperative_context(*, principal="governance-operator", roles=("policy_role", "coordinator", "staging"), local_state_owner=True):
    mode = ModeConfiguration.bootstrap({
        "deploymentMode": "cooperative", "modeGeneration": "governance-tests",
        "modeConfigurationDigest": "sha256:" + "a" * 64,
    })
    return AuthorityContext(
        mode, principal_id=principal, roles=frozenset(roles),
        local_state_owner=local_state_owner,
    )


class CliGovernanceTests(unittest.TestCase):
    def setUp(self):
        self.fixture = Fixture(policy=policy_text())
        self.addCleanup(self.fixture.close)
        self.context = self.fixture.context()
        self.addCleanup(self.context.close)
        self.service = AuthorityService(
            self.context, cooperative_context(), self.fixture.authority,
        )
        self.client = InProcessClient(self.service)

    def _approval_fixture(self):
        policy = preset("each-lane-release")
        policy["project"] = "fixture-project"
        policy["gates"]["staging"]["scope"] = "none"
        policy["gates"]["staging"]["checks"] = []
        policy["gates"]["staging"]["approvals"] = 1
        fixture = Fixture(policy=render(policy))
        self.addCleanup(fixture.close)
        context = fixture.context()
        self.addCleanup(context.close)
        client = InProcessClient(AuthorityService(context, cooperative_context(), fixture.authority))
        self.assertEqual(policy_trust(
            client, commit=fixture.head("dev"), review="review:policy",
        )[0], "ok")
        batches.prepare(context, "batch1", ["ledger"], str(fixture.authority))
        task = batches.assign(context, "batch1", "task1", "ledger", "author", [])[1]
        head = fixture.work(task["worktree"], {"ledger.txt": "approval candidate\n"}, "approval candidate")
        batches.handoff(context, "batch1", "task1", head, "review:task", [])
        batches.assemble(context, "batch1", "ledger")
        batches.freeze(context, "batch1", "ledger")
        self.assertEqual(stage(client, batch="batch1", lanes=["ledger"])[0], "pending")
        plan = verifier.plan(context, "batch1", "staging")[1]
        return fixture, context, client, plan

    def test_policy_trust_reads_commit_policy_fence_and_restores_paged_full_result(self):
        commit = self.fixture.head("dev")
        fence = self.client.call(Request("policy.trust.fence.get", {"commitId": commit}))
        self.assertTrue(fence.ok, fence.error)
        self.assertEqual(fence.data["expectedRef"], "refs/heads/dev")
        self.assertEqual(fence.data["expectedObjectId"], commit)

        owner_result = {
            "authority": str(self.fixture.authority), "commit": commit,
            "history": [{"sequence": i, "note": "x" * 128} for i in range(800)],
            "mixed": [None, True, False, 7, 1.25, "value", {"nested": [None, 2]}],
            "path": "/private/fictional/policy.toml", "repeated": False,
        }
        with patch("starlings.verifier.trust", return_value=("ok", owner_result)):
            status, result = policy_trust(
                self.client, commit=commit, review="review:large-result",
                owner="trust-label", lease_seconds=37,
            )
        self.assertEqual(status, "ok")
        self.assertEqual(result, owner_result)
        operation = self.context.store.connection.execute(
            "SELECT request_json FROM operations WHERE method='policy.trust' ORDER BY created DESC LIMIT 1",
        ).fetchone()
        request = json.loads(operation["request_json"])
        self.assertEqual(request["arguments"]["owner"], "trust-label")
        self.assertEqual(request["arguments"]["leaseSeconds"], 37)

    def test_policy_trust_rejects_prior_terminal_response_for_current_request(self):
        commit = self.fixture.head("dev")
        fence = self.client.call(Request("policy.trust.fence.get", {"commitId": commit}))
        prior_request = Request(
            "policy.trust", {"commitId": commit, "reviewRef": "review:prior", "leaseSeconds": 600},
            {"expectedRef": fence.data["expectedRef"],
             "expectedObjectId": fence.data["expectedObjectId"]},
            "governance-prior-response",
        )
        prior = self.client.submit(prior_request)
        self.assertTrue(prior.ok, prior.error)
        self.assertEqual(prior.data["resultArtifact"]["resourceId"], fence.data["resourceId"])

        class PriorResponseClient:
            def call(inner, request):
                return self.client.call(request)

            def submit(inner, request, *, interrupt=None):
                self.assertNotEqual(request.idempotency_key, prior_request.idempotency_key)
                return prior

        with self.assertRaises(batches.Failure) as caught:
            policy_trust(PriorResponseClient(), commit=commit, review="review:current-new-request")
        self.assertEqual((caught.exception.status, caught.exception.code),
                         ("parked", "operation_handle_invalid"))

    def test_policy_trust_rejects_malformed_nonterminal_and_mismatched_terminal_responses(self):
        commit = self.fixture.head("dev")
        original = self.client.submit(Request(
            "policy.trust", {"commitId": commit, "reviewRef": "review:terminal"},
            {"expectedRef": "refs/heads/dev", "expectedObjectId": commit},
            "governance-handle-source",
        ))
        self.assertTrue(original.ok, original.error)
        self.assertEqual(original.operation_handle["state"], "succeeded")
        variants = [
            None,
            {},
            {**dict(original.operation_handle), "state": "accepted", "terminalOutcome": None},
            {**dict(original.operation_handle), "state": "running", "terminalOutcome": None},
            {**dict(original.operation_handle), "method": "approval.create"},
            {**dict(original.operation_handle), "idempotencyKey": "different-key"},
            {**dict(original.operation_handle), "terminalOutcome": {"ok": False, "error": {"code": "policy_denied"}}},
        ]
        for handle in variants:
            with self.subTest(handle_state=handle.get("state") if type(handle) is dict else None):
                class AlteredClient:
                    def call(inner, request):
                        return self.client.call(request)

                    def submit(inner, request, *, interrupt=None):
                        return type(original)(original.ok, original.data, original.error, handle)

                with self.assertRaises(batches.Failure) as caught:
                    policy_trust(AlteredClient(), commit=commit, review="review:altered-handle")
                self.assertEqual(caught.exception.status, "parked")
                self.assertEqual(caught.exception.code, "operation_handle_invalid")

    def test_policy_trust_requires_full_artifact_for_terminal_success(self):
        commit = self.fixture.head("dev")
        class ArtifactOmittingClient:
            def call(inner, request):
                return self.client.call(request)

            def submit(inner, request, *, interrupt=None):
                original = self.client.submit(request, interrupt=interrupt)
                data = dict(original.data)
                data.pop("resultArtifact", None)
                return type(original)(True, data, original.error, original.operation_handle)

        with self.assertRaises(batches.Failure) as caught:
            policy_trust(ArtifactOmittingClient(), commit=commit, review="review:omitted-artifact")
        self.assertEqual(caught.exception.status, "parked")
        self.assertEqual(caught.exception.code, "owner_result_unavailable")

    def test_owner_error_artifact_status_must_match_full_error_status(self):
        commit = self.fixture.head("dev")
        fence = self.client.call(Request("policy.trust.fence.get", {"commitId": commit}))
        request = Request(
            "policy.trust", {"commitId": commit, "reviewRef": "review:owner-error"},
            {"expectedRef": fence.data["expectedRef"],
             "expectedObjectId": fence.data["expectedObjectId"]},
            "governance-owner-error-status",
        )
        owner_failure = batches.Failure("conflict", "owner-conflict", "original owner error", {"path": "fictional"})
        with patch("starlings.verifier.trust", side_effect=owner_failure):
            response = self.client.submit(request)
        self.assertFalse(response.ok)
        artifact_error = {
            "status": "conflict", "code": "owner-conflict", "message": "original owner error",
            "data": {"path": "fictional"},
        }
        mismatched_payload = {
            "schema": "starlings.owner-result.v1", "method": "policy.trust",
            "operationId": response.operation_handle["id"], "status": "blocked",
            "data": None, "error": artifact_error,
        }
        with patch("starlings.cli_governance._read_owner_result", return_value=mismatched_payload):
            with self.assertRaises(batches.Failure) as caught:
                _finish(
                    self.client, response, request, method="policy.trust",
                    resource_id=fence.data["resourceId"],
                )
        self.assertEqual((caught.exception.status, caught.exception.code),
                         ("parked", "owner_error_unavailable"))

    def test_an_operation_recorded_before_an_upgrade_keeps_its_owner_error_when_replayed(self):
        commit = self.fixture.head("dev")
        fence = self.client.call(Request("policy.trust.fence.get", {"commitId": commit})).data
        request = Request(
            "policy.trust", {"commitId": commit, "reviewRef": "review:before-upgrade"},
            {"expectedRef": fence["expectedRef"], "expectedObjectId": fence["expectedObjectId"]},
            "governance-before-upgrade",
        )
        failure = batches.Failure("conflict", "owner-conflict", "original owner message")
        with patch("starlings.verifier.trust", side_effect=failure), patch(
            "starlings.service_compat_results.owner_failure",
            return_value={"status": failure.status, "code": failure.code, "message": failure.message},
        ):
            original = self.client.submit(request)
        # Recorded by a 1.0 connection; the stored terminal error says 1.0.
        self.assertEqual(original.error.to_dict()["apiVersion"], "1.0")
        stored = self.context.store.connection.execute(
            "SELECT terminal_json FROM operations WHERE id = ?", (original.operation_handle["id"],)).fetchone()[0]
        self.assertEqual(json.loads(stored)["error"]["apiVersion"], "1.0")
        upgraded = InProcessClient(self.service, api_version="1.1")
        replayed = upgraded.submit(request)
        self.assertEqual((replayed.error.to_dict()["apiVersion"],
                          replayed.operation_handle["terminalOutcome"]["error"]["apiVersion"]), ("1.1", "1.1"))
        # A 1.1 reading of an outcome whose handle still carries the stored 1.0 stamp.
        for response in (replayed, replace(replayed, operation_handle=original.operation_handle)):
            with self.subTest(handle_version=response.operation_handle["terminalOutcome"]["error"]["apiVersion"]):
                with self.assertRaises(batches.Failure) as caught:
                    _finish(upgraded, response, request, method=request.method, resource_id=fence["resourceId"])
                self.assertEqual((caught.exception.status, caught.exception.code, caught.exception.message),
                                 ("conflict", "owner-conflict", "original owner message"))

    def test_owner_error_artifact_agrees_with_optional_api_metadata(self):
        commit = self.fixture.head("dev")
        fence = self.client.call(Request("policy.trust.fence.get", {"commitId": commit})).data
        request = Request(
            "policy.trust", {"commitId": commit, "reviewRef": "review:owner-error"},
            {"expectedRef": fence["expectedRef"], "expectedObjectId": fence["expectedObjectId"]},
            "governance-owner-error-metadata",
        )
        original_failure = batches.Failure("conflict", "owner-conflict", "original owner message")
        with patch("starlings.verifier.trust", side_effect=original_failure), patch(
            "starlings.service_compat_results.owner_failure",
            return_value={"status": original_failure.status, "code": original_failure.code,
                          "message": original_failure.message},
        ):
            original = self.client.submit(request)
        self.assertNotEqual(original.error.message, original_failure.message)
        reference = dict(original.error.details["resultArtifact"])

        for metadata, accepted in (
            ({}, True),
            ({"ownerStatus": "conflict"}, True),
            ({"ownerCode": "owner-conflict"}, True),
            ({"ownerStatus": "blocked"}, False),
            ({"ownerStatus": "ok"}, False),
            ({"ownerStatus": None}, False),
            ({"ownerStatus": ["conflict"]}, False),
            ({"ownerCode": "different-code"}, False),
            ({"ownerCode": ""}, False),
            ({"ownerCode": None}, False),
            ({"ownerCode": ["owner-conflict"]}, False),
        ):
            with self.subTest(metadata=metadata):
                # Keep the response and its terminal handle in agreement while
                # changing only the summary metadata. Read the original artifact.
                error = replace(original.error, details={"resultArtifact": reference, **metadata})
                handle = {
                    **original.operation_handle,
                    "terminalOutcome": {"ok": False, "error": error.to_dict()},
                }
                response = replace(original, error=error, operation_handle=handle)
                with self.assertRaises(batches.Failure) as caught:
                    _finish(self.client, response, request, method=request.method,
                            resource_id=fence["resourceId"])
                if accepted:
                    self.assertEqual((caught.exception.status, caught.exception.code,
                                      caught.exception.message),
                                     ("conflict", "owner-conflict", "original owner message"))
                    self.assertFalse(getattr(caught.exception, "owner_data_present", False))
                else:
                    self.assertEqual((caught.exception.status, caught.exception.code),
                                     ("parked", "owner_error_unavailable"))

    def test_owner_result_artifact_agrees_with_explicit_stage_status(self):
        batches.prepare(self.context, "batch1", ["ledger"], str(self.fixture.authority))
        batches.freeze(self.context, "batch1", "ledger")
        owner_result = {"paths": ["ledger.txt"]}

        class AlteredClient:
            def __init__(inner, status):
                inner.status = status

            def call(inner, request):
                return self.client.call(request)

            def submit(inner, request, *, interrupt=None):
                original = self.client.submit(request, interrupt=interrupt)
                self.assertTrue(original.ok)
                self.assertEqual(original.data["status"], "conflict")
                data = {**original.data, "status": inner.status}
                handle = {
                    **original.operation_handle,
                    "terminalOutcome": {"ok": True, "data": data},
                }
                return replace(original, data=data, operation_handle=handle)

        with patch("starlings.service.batches.stage", return_value=("conflict", owner_result)):
            self.assertEqual(stage(self.client, batch="batch1", lanes=["ledger"]),
                             ("conflict", owner_result))
            for status in ("ok", None, ["conflict"]):
                with self.subTest(status=status):
                    with self.assertRaises(batches.Failure) as caught:
                        stage(AlteredClient(status), batch="batch1", lanes=["ledger"])
                    self.assertEqual((caught.exception.status, caught.exception.code),
                                     ("parked", "owner_result_unavailable"))

    def test_queued_stage_is_pending_with_safe_bound_handle(self):
        batches.prepare(self.context, "queue-batch", ["lane-a"], str(self.fixture.authority))
        batches.freeze(self.context, "queue-batch", "lane-a")
        window_operation = "governance-active-window"
        with audit.scope(
            self.context.store, method="release.execute", operation_id=window_operation,
            correlation_id="corr-" + window_operation, principal_id="release-owner",
            mode="cooperative", generation="governance-tests",
            configuration_digest="sha256:" + "a" * 64,
        ) as audit_context:
            release_windows.begin(
                self.context.store, str(self.fixture.authority), "refs/heads/main",
                operation_id=audit_context.operation_id,
                correlation_id=audit_context.correlation_id,
                request_digest="d" * 64,
            )

        status, data = stage(self.client, batch="queue-batch", lanes=["lane-a"])
        self.assertEqual(status, "pending")
        handle = data["operation_handle"]
        self.assertEqual((handle["method"], handle["state"], handle["phase"]),
                         ("candidate.stage", "accepted", "release-window-queued"))
        self.assertIsNone(handle["terminalOutcome"])
        self.assertEqual(self.context.store.connection.execute(
            "SELECT COUNT(*) FROM candidates WHERE batch='queue-batch'",
        ).fetchone()[0], 0)

    def test_public_cli_queued_stage_exits_pending_and_returns_safe_handle(self):
        fixture = Fixture(policy=policy_text())
        self.addCleanup(fixture.close)
        with fixture.context() as context:
            batches.prepare(context, "queue-public", ["lane-a"], str(fixture.authority))
            batches.freeze(context, "queue-public", "lane-a")
            operation_id = "public-governance-window"
            with audit.scope(
                context.store, method="release.execute", operation_id=operation_id,
                correlation_id="corr-" + operation_id, principal_id="release-owner",
                mode="cooperative", generation="public-queue-tests",
                configuration_digest="sha256:" + "b" * 64,
            ) as audit_context:
                release_windows.begin(
                    context.store, str(fixture.authority), "refs/heads/main",
                    operation_id=audit_context.operation_id,
                    correlation_id=audit_context.correlation_id,
                    request_digest="e" * 64,
                )
        config = fixture.state / "starlings-service.json"
        config.write_text(json.dumps({
            "schema": 2,
            "authority": str(fixture.authority),
            "deploymentMode": "cooperative",
            "modeGeneration": "public-queue-tests",
            "cooperativeRoles": ["coordinator", "policy_role", "staging"],
        }, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
        config.chmod(0o600)
        stdout, stderr = StringIO(), StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = main([
                "--json", "stage", "queue-public", "--lanes", "lane-a",
                "--state-dir", str(fixture.state), "--directory", str(fixture.project),
            ])
        self.assertEqual(stderr.getvalue(), "")
        payload = json.loads(stdout.getvalue())
        self.assertEqual((code, payload["schema"], payload["ok"], payload["status"]),
                         (4, 1, False, "pending"))
        handle = payload["data"]["operation_handle"]
        self.assertEqual((handle["method"], handle["state"], handle["phase"]),
                         ("candidate.stage", "accepted", "release-window-queued"))
        self.assertIsNone(handle["terminalOutcome"])
        self.assertNotIn("authority", handle)

    def test_policy_trust_preserves_typed_owner_error_and_conflict(self):
        commit = self.fixture.head("dev")
        owner_data = {"nested": [None, True, 3, 2.5, "kept", {"deep": [False, None]}]}
        owner_error = batches.Failure("conflict", "trust-conflict", "exact owner conflict", owner_data)
        with patch("starlings.verifier.trust", side_effect=owner_error):
            with self.assertRaises(batches.Failure) as caught:
                policy_trust(self.client, commit=commit, review="review:conflict")
        self.assertEqual((caught.exception.status, caught.exception.code, caught.exception.message),
                         ("conflict", "trust-conflict", "exact owner conflict"))
        self.assertEqual(caught.exception.data, owner_data)
        self.assertTrue(caught.exception.owner_data_present)

    def test_policy_trust_accepts_arbitrary_object_and_truthful_absent_ref_fence(self):
        commit = self.fixture.head("dev")
        # The selected staging ref is absent although the commit object remains
        # in the bare authority; the trust target commit is not constrained to
        # equal the observed ref head.
        git(self.fixture.authority, "update-ref", "-d", "refs/heads/dev")
        git(self.fixture.authority, "update-ref", "-d", "refs/heads/main")
        status, result = policy_trust(
            self.client, commit=commit, review="review:branchless",
        )
        self.assertEqual(status, "ok")
        self.assertEqual(result["commit"], commit)
        self.assertIsNone(self.client.call(Request(
            "policy.trust.fence.get", {"commitId": commit},
        )).data["expectedObjectId"])

    def test_policy_trust_ref_created_after_absence_read_is_stale(self):
        commit = self.fixture.head("dev")
        git(self.fixture.authority, "update-ref", "-d", "refs/heads/dev")
        git(self.fixture.authority, "update-ref", "-d", "refs/heads/main")

        class CreatingClient:
            def call(inner, request):
                return self.client.call(request)

            def submit(inner, request, *, interrupt=None):
                self.assertIsNone(request.expected["expectedObjectId"])
                git(self.fixture.authority, "update-ref", request.expected["expectedRef"], commit)
                return self.client.submit(request, interrupt=interrupt)

        with self.assertRaises(batches.Failure) as caught:
            policy_trust(CreatingClient(), commit=commit, review="review:ref-created")
        self.assertEqual((caught.exception.status, caught.exception.code), ("stale", "stale_candidate"))
        self.assertIsNone(verifier.current_trust(self.context.store.connection, str(self.fixture.authority)))

    def test_policy_trust_ref_movement_after_fence_is_stale(self):
        commit = self.fixture.head("dev")

        class MovingClient:
            def call(inner, request):
                return self.client.call(request)

            def submit(inner, request, *, interrupt=None):
                tree = git(self.fixture.authority, "rev-parse", f"{commit}^{{tree}}")
                moved = git(self.fixture.authority, "commit-tree", tree, "-p", commit, "-m", "fence moved")
                git(self.fixture.authority, "update-ref", "refs/heads/dev", moved)
                return self.client.submit(request, interrupt=interrupt)

        with self.assertRaises(batches.Failure) as caught:
            policy_trust(MovingClient(), commit=commit, review="review:moved")
        self.assertEqual((caught.exception.status, caught.exception.code), ("stale", "stale_candidate"))
        self.assertIsNone(verifier.current_trust(self.context.store.connection, str(self.fixture.authority)))

    def test_policy_trust_denial_uses_fixed_service_authority(self):
        denied = InProcessClient(AuthorityService(
            self.context,
            cooperative_context(roles=(), local_state_owner=False),
            self.fixture.authority,
        ))
        with self.assertRaises(batches.Failure) as caught:
            policy_trust(
                denied, commit=self.fixture.head("dev"), review="review:denied",
            )
        self.assertEqual((caught.exception.status, caught.exception.code), ("blocked", "policy_denied"))
        self.assertIsNone(verifier.current_trust(self.context.store.connection, str(self.fixture.authority)))

    def test_stage_uses_batch_fence_flags_and_full_result_artifact(self):
        batches.prepare(self.context, "batch1", ["ledger"], str(self.fixture.authority))
        task = batches.assign(self.context, "batch1", "task1", "ledger", "author", [])[1]
        head = self.fixture.work(task["worktree"], {"ledger.txt": "updated\n"}, "task update")
        batches.handoff(self.context, "batch1", "task1", head, "review:task", [])
        batches.assemble(self.context, "batch1", "ledger")
        batches.freeze(self.context, "batch1", "ledger")

        fence = self.client.call(Request("candidate.stage.fence.get", {"batch": "batch1"}))
        self.assertTrue(fence.ok, fence.error)
        self.assertEqual(fence.data["targetRef"], "refs/heads/dev")
        self.assertEqual(fence.data["expected"]["expectedObjectId"], self.fixture.head("dev"))
        status, result = stage(
            self.client, batch="batch1", lanes=["ledger"],
            allow_unprotected=True, owner="stage-trace", lease_seconds=31,
        )
        self.assertIn(status, {"ok", "pending"})
        self.assertEqual(result["batch"], "batch1")
        self.assertTrue(result["candidates"])
        self.assertEqual(result["candidates"][0]["lanes"], ["ledger"])
        operation = self.context.store.connection.execute(
            "SELECT request_json FROM operations WHERE method='candidate.stage'",
        ).fetchone()
        arguments = json.loads(operation["request_json"])["arguments"]
        self.assertTrue(arguments["allowUnprotected"])
        self.assertEqual(arguments["leaseSeconds"], 31)
        self.assertEqual(arguments["owner"], "stage-trace")

    def test_enqueue_fence_uses_active_baseline_version_while_stage_refuses_park(self):
        batches.prepare(self.context, "batch1", ["ledger"], str(self.fixture.authority))
        target = "refs/heads/dev"
        head = gitops.ref_value(self.fixture.authority, target)
        first = provenance.set_active_baseline(
            self.context.store, self.fixture.authority, str(self.fixture.authority),
            target, head, expected_version=0, expected_record_id=None,
        )
        observed = self.fixture.external_commit("dev", "ledger.txt", "second baseline\n")
        second = provenance.set_active_baseline(
            self.context.store, self.fixture.authority, str(self.fixture.authority),
            target, observed, expected_version=first["version"],
            expected_record_id=first["record"]["id"],
        )
        self.assertEqual(second["version"], 2)
        provenance.park(
            self.context.store, str(self.fixture.authority), target,
            expected_head=head, observed_head=observed, baseline=second,
            reason="fictional unresolved provenance discrepancy",
        )
        counts = tuple(self.context.store.connection.execute(
            f"SELECT COUNT(*) FROM {table}",
        ).fetchone()[0] for table in (
            "operations", "audit_events", "leases", "provenance_parks",
            "provenance_active_baselines",
        ))

        enqueue = self.client.call(Request("release.enqueue.fence.get", {"batch": "batch1"}))
        self.assertTrue(enqueue.ok, enqueue.error)
        self.assertEqual(enqueue.data["expected"], {
            "resourceVersion": 2, "expectedRef": target, "expectedObjectId": observed,
        })
        self.assertEqual(enqueue.data["targetRef"], target)
        stage_fence = self.client.call(Request("candidate.stage.fence.get", {"batch": "batch1"}))
        self.assertFalse(stage_fence.ok)
        self.assertEqual(stage_fence.error.code, "parked_conflict")
        current = provenance.active_park(self.context.store, str(self.fixture.authority), target)
        self.assertEqual(current["reason"], "fictional unresolved provenance discrepancy")
        self.assertEqual(counts, tuple(self.context.store.connection.execute(
            f"SELECT COUNT(*) FROM {table}",
        ).fetchone()[0] for table in (
            "operations", "audit_events", "leases", "provenance_parks",
            "provenance_active_baselines",
        )))

    def test_stage_preserves_owner_conflict_and_refuses_stale_fence(self):
        batches.prepare(self.context, "batch1", ["ledger"], str(self.fixture.authority))
        task = batches.assign(self.context, "batch1", "task1", "ledger", "author", [])[1]
        head = self.fixture.work(task["worktree"], {"ledger.txt": "updated\n"}, "task update")
        batches.handoff(self.context, "batch1", "task1", head, "review:task", [])
        batches.assemble(self.context, "batch1", "ledger")
        batches.freeze(self.context, "batch1", "ledger")
        owner_data = {"paths": ["ledger.txt"], "mixed": [None, True, 4, 0.5, {"why": "kept"}]}
        owner_failure = batches.Failure("blocked", "conflict", "exact staging conflict", owner_data)
        with patch("starlings.service.batches.stage", side_effect=owner_failure):
            with self.assertRaises(batches.Failure) as caught:
                stage(self.client, batch="batch1", lanes=["ledger"])
        self.assertEqual((caught.exception.status, caught.exception.code, caught.exception.message),
                         ("blocked", "conflict", "exact staging conflict"))
        self.assertEqual(caught.exception.data, owner_data)

        class MovingClient:
            def call(inner, request):
                return self.client.call(request)

            def submit(inner, request, *, interrupt=None):
                current = request.expected["expectedObjectId"]
                tree = git(self.fixture.authority, "rev-parse", f"{current}^{{tree}}")
                moved = git(self.fixture.authority, "commit-tree", tree, "-p", current, "-m", "stage fence moved")
                git(self.fixture.authority, "update-ref", request.expected["expectedRef"], moved)
                return self.client.submit(request, interrupt=interrupt)

        with self.assertRaises(batches.Failure) as stale:
            stage(MovingClient(), batch="batch1", lanes=["ledger"])
        self.assertEqual((stale.exception.status, stale.exception.code), ("stale", "stale_candidate"))
        self.assertEqual(self.context.store.connection.execute(
            "SELECT COUNT(*) FROM candidates WHERE batch='batch1'",
        ).fetchone()[0], 0)

    def test_stage_and_approval_denials_do_not_become_caller_identity(self):
        denied_client = InProcessClient(AuthorityService(
            self.context,
            cooperative_context(roles=("policy_role",), local_state_owner=False),
            self.fixture.authority,
        ))
        batches.prepare(self.context, "batch1", ["ledger"], str(self.fixture.authority))
        with self.assertRaises(batches.Failure) as stage_denied:
            stage(denied_client, batch="batch1", lanes=["ledger"])
        self.assertEqual((stage_denied.exception.status, stage_denied.exception.code),
                         ("blocked", "policy_denied"))

        approval_fixture, approval_context, _, plan = self._approval_fixture()
        no_policy_role = InProcessClient(AuthorityService(
            approval_context,
            cooperative_context(roles=("staging",), local_state_owner=False),
            approval_fixture.authority,
        ))
        with self.assertRaises(batches.Failure) as approval_denied:
            approve(no_policy_role, plan_id=plan["plan_id"], expires_in=3600)
        self.assertEqual((approval_denied.exception.status, approval_denied.exception.code),
                         ("blocked", "policy_denied"))

    def test_legacy_label_is_ignored_for_approval_only_plans_and_needs_policy_role(self):
        fixture, context, client, plan = self._approval_fixture()
        self.assertEqual(plan["selection"], "approval-only")
        status, approval = approve(
            client, plan_id=plan["plan_id"], expires_in=3600, review="review:only", label="alice",
        )
        self.assertEqual((status, approval["by"], approval["identity_kind"]),
                         ("ok", "governance-operator", "trusted-principal"))
        self.assertNotIn("enforcement", approval)
        rows = context.store.connection.execute(
            "SELECT by_identity, identity_kind FROM approvals WHERE plan_id=?", (plan["plan_id"],),
        ).fetchall()
        self.assertEqual([tuple(row) for row in rows], [("governance-operator", "trusted-principal")])

        no_policy_role = InProcessClient(AuthorityService(
            context, cooperative_context(roles=("staging",), local_state_owner=False), fixture.authority,
        ))
        with self.assertRaises(batches.Failure) as denied:
            approve(no_policy_role, plan_id=plan["plan_id"], expires_in=3600, label="bob")
        self.assertEqual((denied.exception.status, denied.exception.code), ("blocked", "policy_denied"))
        self.assertEqual(context.store.connection.execute(
            "SELECT COUNT(*) FROM approvals WHERE plan_id=?", (plan["plan_id"],),
        ).fetchone()[0], 1)

    def test_legacy_label_equal_to_the_principal_is_refused(self):
        _, context, client, plan = self._approval_fixture()
        fence = client.call(Request("approval.create.fence.get", {"resourceId": plan["plan_id"]})).data
        response = client.submit(Request("approval.create", {
            "resourceId": plan["plan_id"], "candidateId": fence["candidateId"], "gate": fence["gate"],
            "expiresIn": 3600, "legacyLabel": "governance-operator",
        }, {"expectedRef": fence["expectedRef"], "expectedHead": fence["expectedHead"]}, "label-equals-principal"))
        self.assertFalse(response.ok)
        self.assertEqual(response.error.code, "invalid_request")
        self.assertEqual(context.store.connection.execute(
            "SELECT COUNT(*) FROM approvals WHERE plan_id=?", (plan["plan_id"],),
        ).fetchone()[0], 0)

    def test_public_policy_stage_approve_and_revoke_commands_use_trusted_factory(self):
        policy = preset("each-lane-release")
        policy["project"] = "fixture-project"
        policy["gates"]["staging"]["scope"] = "none"
        policy["gates"]["staging"]["checks"] = []
        policy["gates"]["staging"]["approvals"] = 1
        fixture = Fixture(policy=render(policy))
        self.addCleanup(fixture.close)
        with fixture.context():
            pass
        config = fixture.state / "starlings-service.json"
        config.write_text(json.dumps({
            "schema": 2,
            "authority": str(fixture.authority),
            "deploymentMode": "cooperative",
            "modeGeneration": "governance-public-cli",
            "cooperativeRoles": ["coordinator", "policy_role", "staging"],
        }, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
        config.chmod(0o600)

        def invoke(*arguments):
            stdout, stderr = StringIO(), StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = main([
                    "--json", *arguments,
                    "--state-dir", str(fixture.state),
                    "--directory", str(fixture.project),
                ])
            self.assertEqual(stderr.getvalue(), "")
            return code, json.loads(stdout.getvalue())

        code, trusted = invoke(
            "policy", "trust", "--authority", str(fixture.authority),
            "--commit", fixture.head("dev"), "--review", "review:public-cli",
        )
        self.assertEqual((code, trusted["schema"], trusted["ok"], trusted["status"]), (0, 1, True, "ok"))
        self.assertIn("history", trusted["data"])

        with fixture.context() as context:
            batches.prepare(context, "batch-public", ["ledger"], str(fixture.authority))
            task = batches.assign(context, "batch-public", "task-public", "ledger", "author", [])[1]
            head = fixture.work(task["worktree"], {"ledger.txt": "public candidate\n"}, "public candidate")
            batches.handoff(context, "batch-public", "task-public", head, "review:task", [])
            batches.assemble(context, "batch-public", "ledger")
            batches.freeze(context, "batch-public", "ledger")

        code, staged = invoke("stage", "batch-public", "--lanes", "ledger")
        self.assertEqual((code, staged["schema"], staged["ok"], staged["status"]), (4, 1, False, "pending"))
        self.assertEqual(staged["data"]["candidates"][0]["lanes"], ["ledger"])
        with fixture.context() as context:
            plan = verifier.plan(context, "batch-public", "staging")[1]

        code, approved = invoke(
            "approve", plan["plan_id"], "--by", "untrusted-legacy-label",
            "--expires-in", "3600", "--review", "review:public-approval",
        )
        self.assertEqual((code, approved["schema"], approved["ok"]), (0, 1, True))
        approval_id = approved["data"]["approval_id"]
        self.assertEqual(approved["data"]["by"], PRINCIPAL_ID)
        self.assertNotEqual(approved["data"]["by"], "untrusted-legacy-label")

        code, revoked = invoke("revoke", approval_id)
        self.assertEqual((code, revoked["schema"], revoked["ok"]), (0, 1, True))
        self.assertEqual(revoked["data"]["approval_id"], approval_id)
        self.assertFalse(revoked["data"]["live"])

    def test_approval_create_uses_authenticated_principal_and_revoke_exact_grant(self):
        fixture, context, client, plan = self._approval_fixture()
        create_fence = client.call(Request("approval.create.fence.get", {"resourceId": plan["plan_id"]}))
        self.assertTrue(create_fence.ok, create_fence.error)
        self.assertEqual(create_fence.data["candidateId"], plan["candidate"]["id"])
        self.assertEqual(create_fence.data["expectedHead"], plan["candidate"]["commit"])
        status, approval = approve(
            client, plan_id=plan["plan_id"], expires_in=3600, review="review:approval",
        )
        self.assertEqual(status, "ok")
        self.assertEqual(approval["by"], "governance-operator")
        self.assertNotEqual(approval["by"], "legacy-caller-label")
        approval_id = approval["approval_id"]
        revoke_fence = client.call(Request("approval.revoke.fence.get", {"resourceId": approval_id}))
        self.assertTrue(revoke_fence.ok, revoke_fence.error)
        self.assertEqual(revoke_fence.data["resourceId"], approval_id)
        revoke_status, revoked = revoke(client, approval_id=approval_id, owner="revoke-label", lease_seconds=41)
        self.assertEqual(revoke_status, "ok")
        self.assertEqual(revoked["approval_id"], approval_id)
        self.assertIsNotNone(revoked["revoked_at"])
        self.assertFalse(revoked["live"])
        self.assertIsNotNone(context.store.connection.execute(
            "SELECT 1 FROM approvals WHERE id=? AND revoked_at IS NOT NULL", (approval_id,),
        ).fetchone())

    def test_approval_conflict_and_stale_revoke_fences_remain_typed(self):
        fixture, context, client, plan = self._approval_fixture()
        _, approval = approve(client, plan_id=plan["plan_id"], expires_in=3600, review="review:first")
        with self.assertRaises(batches.Failure) as conflict:
            approve(client, plan_id=plan["plan_id"], expires_in=3600, review="review:other")
        self.assertEqual(conflict.exception.status, "conflict")
        self.assertEqual(conflict.exception.code, "approval-exists")

        class MovingClient:
            def call(inner, request):
                return client.call(request)

            def submit(inner, request, *, interrupt=None):
                target = request.expected["expectedRef"]
                current = gitops.ref_value(fixture.authority, target)
                tree = git(fixture.authority, "rev-parse", f"{current}^{{tree}}")
                moved = git(fixture.authority, "commit-tree", tree, "-p", current, "-m", "approval target moved")
                git(fixture.authority, "update-ref", target, moved)
                return client.submit(request, interrupt=interrupt)

        with self.assertRaises(batches.Failure) as stale:
            revoke(MovingClient(), approval_id=approval["approval_id"])
        self.assertEqual((stale.exception.status, stale.exception.code), ("stale", "stale_candidate"))
        row = context.store.connection.execute(
            "SELECT revoked_at FROM approvals WHERE id=?", (approval["approval_id"],),
        ).fetchone()
        self.assertIsNone(row["revoked_at"])


if __name__ == "__main__":
    unittest.main()
