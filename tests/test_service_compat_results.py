"""Public ClientPort tests for legacy-compatible owner snapshots."""

from __future__ import annotations

import base64
import hashlib
import json
import unittest
from unittest.mock import patch

from fixtures import Fixture, policy_text
from starlings import batches, gitops, promotion, verifier
from starlings.audit import AuditFailure
from starlings.policy import preset, render
from starlings.service import (
    AuthorityContext, AuthorityService, InProcessClient, ModeConfiguration, Request,
)
from test_service_authority import service_context
from test_upstream import MirrorCase


def _mode(generation="compat-test"):
    return ModeConfiguration.bootstrap({
        "deploymentMode": "cooperative", "modeGeneration": generation,
        "modeConfigurationDigest": "sha256:" + "e" * 64,
    })


def _client(context, authority, *, principal="compat-operator", roles=frozenset({"coordinator", "policy_role"})):
    return InProcessClient(AuthorityService(
        context, AuthorityContext(_mode(), principal_id=principal, roles=roles), authority,
    ))


def _snapshot(client, reference):
    cursor = None
    pieces = []
    while True:
        args = {"reference": reference}
        if cursor is not None:
            args["cursor"] = cursor
        page = client.call(Request("artifact.read", args))
        if not page.ok:
            raise AssertionError(page.error)
        pieces.append(base64.b64decode(page.data["contentBase64"]))
        cursor = page.data["nextCursor"]
        if cursor is None:
            break
    return json.loads(b"".join(pieces))["payload"]


class ServiceCompatResultTests(unittest.TestCase):
    def setUp(self):
        self.fixture = Fixture(policy=policy_text())
        self.addCleanup(self.fixture.close)
        self.context = self.fixture.context()
        self.addCleanup(self.context.close)
        self.client = _client(self.context, self.fixture.authority)

    def test_trust_snapshots_full_result_error_paging_and_replay(self):
        head = self.fixture.head("dev")
        large_owner_result = {
            "authority": str(self.fixture.authority),
            "digest": "a" * 64,
            "commit": head,
            "review": "review:compat",
            "previous_digest": None,
            "trusted_at": 1,
            "path": str(self.fixture.state / "policy" / "private.toml"),
            "project": "fixture-project",
            "repeated": False,
            "history": [{"row": index, "note": "x" * 128} for index in range(900)],
        }
        request = Request(
            "policy.trust",
            {"commitId": head, "reviewRef": "review:compat", "owner": "trust-lease-label", "leaseSeconds": 29},
            {"expectedRef": "refs/heads/dev", "expectedObjectId": head},
            "compat-trust-large-result-key-01",
        )
        with patch("starlings.service.verifier.trust", return_value=("ok", large_owner_result)) as owner:
            first = self.client.submit(request)
            self.assertTrue(first.ok, first.error)
            owner.assert_called_once()
            self.assertEqual(owner.call_args.kwargs["owner"], "trust-lease-label")
            self.assertEqual(owner.call_args.kwargs["seconds"], 29)
            self.assertLess(len(json.dumps(first.data, separators=(",", ":"))), 64 * 1024)
            ref = first.data["resultArtifact"]
            self.assertEqual(ref["kind"], "policy.trust.result")
            self.assertTrue(ref["resourceId"].startswith("authority-"))
            self.assertNotIn(str(self.fixture.authority), json.dumps(first.data))
            snapshot = _snapshot(self.client, ref)
            self.assertEqual(snapshot["operationId"], first.operation_handle["id"])
            self.assertEqual(snapshot["method"], "policy.trust")
            self.assertEqual(snapshot["status"], "ok")
            self.assertEqual(snapshot["data"], large_owner_result)
            self.assertGreater(ref["byteLength"], 64 * 1024)
            peer = _client(self.context, self.fixture.authority, principal="same-authority-peer")
            self.assertEqual(_snapshot(peer, ref), snapshot)
            other_generation = InProcessClient(AuthorityService(
                self.context,
                AuthorityContext(_mode("different-generation"), principal_id="peer", roles=frozenset({"policy_role"})),
                self.fixture.authority,
            ))
            denied = other_generation.call(Request("artifact.read", {"reference": ref}))
            self.assertFalse(denied.ok)
            self.assertEqual(denied.error.code, "invalid_request")
            count = self.context.store.connection.execute("SELECT COUNT(*) FROM operations").fetchone()[0]
            replay = self.client.submit(request)
            self.assertTrue(replay.ok, replay.error)
            self.assertEqual(replay.operation_handle["id"], first.operation_handle["id"])
            self.assertEqual(replay.data["resultArtifact"], ref)
            self.assertEqual(self.context.store.connection.execute("SELECT COUNT(*) FROM operations").fetchone()[0], count)
            owner.assert_called_once()

        invalid = Request(
            "policy.trust",
            {"commitId": "f" * 40, "reviewRef": "review:invalid-owner"},
            {"expectedRef": "refs/heads/dev", "expectedObjectId": head},
            "compat-trust-owner-error-key-01",
        )
        error = self.client.submit(invalid)
        self.assertFalse(error.ok)
        self.assertEqual(error.error.code, "invalid_request")
        error_ref = error.error.details["resultArtifact"]
        owner_error = _snapshot(self.client, error_ref)["error"]
        self.assertEqual(owner_error["status"], "invalid")
        self.assertEqual(owner_error["code"], "invalid")
        self.assertIsInstance(owner_error["message"], str)
        self.assertEqual(self.context.store.connection.execute("SELECT COUNT(*) FROM trusted_policies").fetchone()[0], 0)

        oversized_request = Request(
            "policy.trust",
            {"commitId": head, "reviewRef": "review:oversized"},
            {"expectedRef": "refs/heads/dev", "expectedObjectId": head},
            "compat-trust-oversized-key-01",
        )
        oversized_result = {"history": ["x" * 512 for _ in range(4)], "repeated": False}
        with patch("starlings.service.verifier.trust", return_value=("ok", oversized_result)) as owner, \
                patch("starlings.service_artifacts.MAX_ARTIFACT_BYTES", 1024):
            rejected = self.client.submit(oversized_request)
            self.assertFalse(rejected.ok)
            self.assertEqual(rejected.error.code, "parked_conflict")
            self.assertEqual(rejected.error.details["ownerStatus"], "ok")
            self.assertEqual(rejected.error.details["resultCaptureError"], "artifact_too_large")
            self.assertNotIn("resultArtifact", rejected.error.details)
            replay = self.client.submit(oversized_request)
            self.assertFalse(replay.ok)
            self.assertEqual(replay.error.details["resultCaptureError"], "artifact_too_large")
            owner.assert_called_once()

    def test_stage_forwards_resolution_allowance_and_lease_but_keeps_admission_owner(self):
        batches.prepare(self.context, "batch1", ["ledger"], str(self.fixture.authority))
        expected_ref = "refs/heads/dev"
        expected_head = gitops.ref_value(self.fixture.authority, expected_ref)
        request = Request(
            "candidate.stage",
            {
                "batch": "batch1", "laneIds": ["ledger"],
                "resolution": self.fixture.head("dev"), "review": "review:resolution",
                "allowUnprotected": True, "owner": "stage-trace-label", "leaseSeconds": 37,
            },
            {"resourceVersion": 0, "expectedRef": expected_ref, "expectedObjectId": expected_head},
            "compat-stage-flags-key-01",
        )
        owner_result = {
            "batch": "batch1", "authority": str(self.fixture.authority), "status": "staged",
            "candidates": [{"id": "candidate-1", "state": "staged", "path": "/fictional/owner-output"}],
            "history": [{"row": 1}],
        }
        with patch("starlings.service.batches.stage", return_value=("pending", owner_result)) as owner:
            response = self.client.submit(request)
        self.assertTrue(response.ok, response.error)
        self.assertEqual(response.data["status"], "pending")
        self.assertEqual(response.data["value"]["ownerLabel"], "stage-trace-label")
        self.assertNotIn(str(self.fixture.authority), json.dumps(response.data))
        args, kwargs = owner.call_args
        operation_id = response.operation_handle["id"]
        self.assertEqual(args[1:3], ("batch1", ["ledger"]))
        self.assertEqual(kwargs["owner"], operation_id)
        self.assertEqual(kwargs["seconds"], 37)
        self.assertEqual(kwargs["resolution"], self.fixture.head("dev"))
        self.assertEqual(kwargs["review"], "review:resolution")
        self.assertTrue(kwargs["allow_unprotected"])
        self.assertEqual(kwargs["_admitted_lease"]["owner"], operation_id)
        operation = self.context.store.connection.execute(
            "SELECT request_json,request_digest,principal_id FROM operations WHERE id=?", (operation_id,),
        ).fetchone()
        accepted = json.loads(operation["request_json"])
        self.assertEqual(accepted["arguments"]["owner"], "stage-trace-label")
        self.assertEqual(operation["principal_id"], "compat-operator")
        audit_record = self.context.store.connection.execute(
            "SELECT record FROM audit_events WHERE operation_id=? AND event='intent'", (operation_id,),
        ).fetchone()
        self.assertIsNotNone(audit_record)
        audit_payload = json.loads(audit_record["record"])
        self.assertEqual(audit_payload["operationId"], operation_id)
        self.assertEqual(audit_payload["requestDigest"], operation["request_digest"])
        self.assertNotIn("stage-trace-label", audit_record["record"])
        self.assertEqual(audit_payload["authorityEvaluations"][0]["result"], "not_enforced_cooperative")
        ref = response.data["resultArtifact"]
        self.assertEqual(ref["kind"], "candidate.stage.result")
        self.assertEqual(ref["resourceId"], "batch1")
        snapshot = _snapshot(self.client, ref)
        self.assertEqual(snapshot["operationId"], operation_id)
        self.assertEqual(snapshot["data"], owner_result)
        self.assertEqual(snapshot["status"], "pending")

    def test_stage_allow_unprotected_is_denied_in_enforced_mode(self):
        batches.prepare(self.context, "batch1", ["ledger"], str(self.fixture.authority))
        enforced_mode = ModeConfiguration.bootstrap({
            "deploymentMode": "enforced", "modeGeneration": "enforced-stage",
            "modeConfigurationDigest": "sha256:" + "8" * 64,
        })
        service = AuthorityService.__new__(AuthorityService)
        service.context = self.context
        service.authority_context = AuthorityContext(
            enforced_mode, principal_id="enforced-stage-operator", roles=frozenset({"coordinator"}),
            local_state_owner=False,
        )
        service.authority = self.fixture.authority
        request = Request("candidate.stage", {"batch": "batch1", "laneIds": ["ledger"], "allowUnprotected": True})
        decision, denial = service._authorize("candidate.stage", request)
        self.assertIsNone(decision)
        self.assertIsNotNone(denial)
        self.assertEqual(denial.code, "policy_denied")

    def test_stage_owner_failure_keeps_full_structured_error(self):
        batches.prepare(self.context, "batch1", ["ledger"], str(self.fixture.authority))
        expected_ref = "refs/heads/dev"
        expected_head = gitops.ref_value(self.fixture.authority, expected_ref)
        request = Request(
            "candidate.stage", {"batch": "batch1", "laneIds": ["ledger"]},
            {"resourceVersion": 0, "expectedRef": expected_ref, "expectedObjectId": expected_head},
            "compat-stage-owner-error-key-01",
        )
        stage_client = _client(self.context, self.fixture.authority, roles=frozenset({"staging"}))
        owner_error = batches.Failure(
            "pending", "review-required", "staging resolution needs a review",
            {"conflict": {"lane": "ledger", "paths": ["ledger.txt"]}, "waiting_lanes": ["ledger"]},
        )
        with patch("starlings.service.batches.stage", side_effect=owner_error):
            response = stage_client.submit(request)
        self.assertFalse(response.ok)
        self.assertEqual(response.error.code, "parked_conflict")
        self.assertIsNotNone(response.error.details, response.error.to_dict())
        self.assertEqual(response.error.details["ownerStatus"], "pending")
        self.assertEqual(response.error.details["ownerCode"], "review-required")
        snapshot = _snapshot(self.client, response.error.details["resultArtifact"])
        self.assertEqual(snapshot["error"], {
            "status": "pending", "code": "review-required",
            "message": "staging resolution needs a review",
            "data": {"conflict": {"lane": "ledger", "paths": ["ledger.txt"]}, "waiting_lanes": ["ledger"]},
        })
        self.assertEqual(self.context.store.connection.execute(
            "SELECT COUNT(*) FROM candidates WHERE batch=?", ("batch1",),
        ).fetchone()[0], 0)

    def test_stage_unknown_and_audit_failures_park_without_fake_snapshot_or_replay(self):
        batches.prepare(self.context, "batch1", ["ledger"], str(self.fixture.authority))
        expected_ref = "refs/heads/dev"
        expected_head = gitops.ref_value(self.fixture.authority, expected_ref)
        cases = (
            ("runtime", RuntimeError("owner outcome unknown")),
            ("audit", AuditFailure("audit write outcome unknown")),
        )
        for label, failure in cases:
            with self.subTest(label=label):
                request = Request(
                    "candidate.stage",
                    {"batch": "batch1", "laneIds": ["ledger"], "allowUnprotected": True},
                    {"resourceVersion": 0, "expectedRef": expected_ref, "expectedObjectId": expected_head},
                    f"compat-stage-unknown-{label}-key-01",
                )
                owner_effects = []

                def unknown_owner(*args, **kwargs):
                    owner_effects.append("entered")
                    raise failure

                with patch("starlings.service.batches.stage", side_effect=unknown_owner) as owner:
                    response = self.client.submit(request)
                    self.assertFalse(response.ok)
                    self.assertEqual(response.error.code, "parked_conflict")
                    self.assertIsNone(response.error.details)
                    handle = response.operation_handle
                    self.assertEqual(handle["state"], "parked")
                    self.assertIsNone(handle["terminalOutcome"])
                    self.assertFalse(any(ref.get("type") == "artifact" for ref in handle["evidenceRefs"]))
                    replay = self.client.submit(request)
                    self.assertFalse(replay.ok)
                    self.assertEqual(replay.error.code, "parked_conflict")
                    self.assertEqual(replay.operation_handle["id"], handle["id"])
                    self.assertIsNone(replay.operation_handle["terminalOutcome"])
                    owner.assert_called_once()
                self.assertEqual(owner_effects, ["entered"])

    def test_approval_ci_grant_uses_authenticated_principal_and_snapshots_create_revoke(self):
        policy = preset("each-lane-release")
        policy["project"] = "fixture-project"
        policy["gates"]["staging"]["scope"] = "none"
        policy["gates"]["staging"]["checks"] = []
        policy["gates"]["staging"]["approvals"] = 1
        fixture = Fixture(policy=render(policy))
        self.addCleanup(fixture.close)
        context = fixture.context()
        self.addCleanup(context.close)
        verifier.trust(context, str(fixture.authority), fixture.head("dev"), "review:policy")
        batches.prepare(context, "batch1", ["ledger"], str(fixture.authority))
        task = batches.assign(context, "batch1", "task1", "ledger", "author-1", [])[1]
        head = fixture.work(task["worktree"], {"ledger.txt": "updated total"}, "task update")
        batches.handoff(context, "batch1", "task1", head, "review:task1", [])
        batches.assemble(context, "batch1", "ledger")
        batches.freeze(context, "batch1", "ledger")
        batches.stage(context, "batch1", ["ledger"])
        plan = verifier.plan(context, "batch1", "staging")[1]
        client = _client(context, fixture.authority, principal="ci-reviewer")
        arguments = {
            "resourceId": plan["plan_id"], "candidateId": plan["candidate"]["id"],
            "gate": "staging", "reviewRef": "review:ci-stage",
        }
        expected = {"expectedRef": plan["target"], "expectedHead": plan["candidate"]["commit"]}
        grant_request = Request("approval.create", arguments, expected, "compat-ci-approval-key-001")
        forged = client.submit(Request(
            "approval.create", {**arguments, "by": "forged-principal"}, expected,
            "compat-ci-forged-identity-key-01",
        ))
        self.assertFalse(forged.ok)
        self.assertEqual(forged.error.code, "invalid_request")
        created = client.submit(grant_request)
        self.assertTrue(created.ok, created.error)
        self.assertEqual(created.data["by"], "ci-reviewer")
        self.assertEqual(created.data["identity_kind"], "trusted-principal")
        create_ref = created.data["resultArtifact"]
        self.assertEqual(create_ref["kind"], "approval.create.result")
        self.assertEqual(create_ref["resourceId"], plan["plan_id"])
        create_snapshot = _snapshot(client, create_ref)
        self.assertEqual(create_snapshot["data"]["by"], "ci-reviewer")
        self.assertEqual(create_snapshot["method"], "approval.create")
        replay = client.submit(grant_request)
        self.assertTrue(replay.ok, replay.error)
        self.assertEqual(replay.operation_handle["id"], created.operation_handle["id"])
        self.assertEqual(replay.data["resultArtifact"], create_ref)
        self.assertEqual(context.store.connection.execute(
            "SELECT COUNT(*) FROM approvals WHERE plan_id=?", (plan["plan_id"],),
        ).fetchone()[0], 1)

        revoke_request = Request(
            "approval.revoke",
            {"resourceId": created.data["approval_id"], "candidateId": plan["candidate"]["id"],
             "gate": "staging", "owner": "revoke-lease-label", "leaseSeconds": 23},
            {"expectedRef": plan["target"], "expectedHead": plan["candidate"]["base"]},
            "compat-revoke-key-001",
        )
        with patch("starlings.service.promotion.revoke", wraps=promotion.revoke) as revoke_owner:
            revoked = client.submit(revoke_request)
        self.assertTrue(revoked.ok, revoked.error)
        self.assertEqual(revoke_owner.call_args.kwargs["owner"], "revoke-lease-label")
        self.assertEqual(revoke_owner.call_args.kwargs["seconds"], 23)
        revoke_ref = revoked.data["resultArtifact"]
        self.assertEqual(revoke_ref["kind"], "approval.revoke.result")
        self.assertEqual(revoke_ref["resourceId"], plan["plan_id"])
        revoke_snapshot = _snapshot(client, revoke_ref)
        self.assertEqual(revoke_snapshot["data"]["revoked_at"], revoked.data["revoked_at"])

    def test_enforced_mode_rejects_cooperative_result_artifacts_before_reads(self):
        head = self.fixture.head("dev")
        trust = self.client.submit(Request(
            "policy.trust", {"commitId": head, "reviewRef": "review:enforced-check"},
            {"expectedRef": "refs/heads/dev", "expectedObjectId": head},
            "cooperative-artifact-setup-key-01",
        ))
        self.assertTrue(trust.ok, trust.error)
        ref = trust.data["resultArtifact"]
        enforced_mode = ModeConfiguration.bootstrap({
            "deploymentMode": "enforced", "modeGeneration": "enforced-gen",
            "modeConfigurationDigest": "sha256:" + "9" * 64,
        })
        enforced_service = AuthorityService.__new__(AuthorityService)
        enforced_service.context = self.context
        enforced_service.authority_context = AuthorityContext(
            enforced_mode, principal_id="enforced-reader", roles=frozenset({"policy_role"}),
            local_state_owner=False,
        )
        enforced_service.authority = self.fixture.authority
        enforced = InProcessClient(enforced_service)
        from pathlib import Path
        self.assertTrue(Path(self.context.store.path + ".artifacts").exists())
        with patch("starlings.service_artifacts.ArtifactStore", side_effect=AssertionError("artifact storage opened")) as store, \
                patch("starlings.service_artifacts._service_owns_resource", side_effect=AssertionError("owner lookup ran")) as owns:
            response = enforced.call(Request("artifact.read", {"reference": ref}))
        self.assertFalse(response.ok)
        self.assertEqual(response.error.code, "policy_denied")
        store.assert_not_called()
        owns.assert_not_called()


class AuthorityCompatResultTests(MirrorCase):
    def open_port(self, mirror):
        context = mirror.context()
        self.addCleanup(context.close)
        client = InProcessClient(AuthorityService(context, service_context(), mirror.authority))
        return context, client

    def fence(self, client):
        response = client.call(Request("authority.fence.get"))
        self.assertTrue(response.ok, response.error)
        return response.data

    def request(self, client, method="authority.sync", *, key, args=None, expected=None):
        return Request(method, args or {}, expected or self.fence(client), key)

    def test_sync_and_publish_error_keep_full_owner_snapshots_without_reexecution(self):
        mirror = self.make()
        context, client = self.open_port(mirror)
        expected = self.fence(client)
        request = self.request(client, key="compat-sync-result-key-01", expected=expected,
                               args={"owner": "mirror-label", "leaseSeconds": 19})
        sync_result = {
            "authority": str(mirror.authority),
            "upstream": "file:///private/fixture.git",
            "release": "main", "staging": "dev", "upstream_heads": {"main": mirror.head("main"), "dev": mirror.head("dev")},
            "first_use": False, "state": "synchronized", "unpublished": {"commit": "a" * 40},
            "updated": [{"branch": "main", "old": "b" * 40, "new": "a" * 40}],
            "promotion_recovery": {"state": "nothing-to-recover", "actions": ["kept"]},
            "note": "full owner note",
        }
        with patch("starlings.service_authority.upstream.sync", return_value=("ok", sync_result)) as owner:
            first = client.submit(request)
        self.assertTrue(first.ok, first.error)
        self.assertEqual(owner.call_args.kwargs["owner"], "mirror-label")
        self.assertEqual(owner.call_args.kwargs["seconds"], 19)
        ref = first.data["resultArtifact"]
        self.assertEqual(ref["kind"], "authority.sync.result")
        self.assertEqual(ref["resourceId"], "authority-" + hashlib.sha256(str(mirror.authority).encode()).hexdigest())
        snapshot = _snapshot(client, ref)
        self.assertEqual(snapshot["data"], sync_result)
        self.assertEqual(snapshot["operationId"], first.operation_handle["id"])
        self.assertNotIn("upstream", first.data)
        self.assertNotIn("promotion_recovery", first.data)
        replay = client.submit(request)
        self.assertTrue(replay.ok, replay.error)
        self.assertEqual(replay.operation_handle["id"], first.operation_handle["id"])
        owner.assert_called_once()

        discard_request = self.request(
            client, method="authority.discard", key="compat-discard-result-key-01",
            args={"owner": "discard-label", "leaseSeconds": 31, "force": True},
        )
        discard_result = {
            "authority": str(mirror.authority), "upstream": "file:///private/fixture.git",
            "discarded": [{"branch": "dev", "commit": "c" * 40,
                           "kept_at": "refs/discarded/dev/test", "now": "d" * 40}],
            "note": "discard owner note",
        }
        with patch("starlings.service_authority.upstream.discard", return_value=("ok", discard_result)) as owner:
            discarded = client.submit(discard_request)
        self.assertTrue(discarded.ok, discarded.error)
        self.assertEqual(owner.call_args.kwargs["owner"], "discard-label")
        self.assertEqual(owner.call_args.kwargs["seconds"], 31)
        self.assertTrue(owner.call_args.kwargs["force"])
        discard_ref = discarded.data["resultArtifact"]
        self.assertEqual(discard_ref["kind"], "authority.discard.result")
        self.assertEqual(_snapshot(client, discard_ref)["data"], discard_result)

        failure_request = self.request(client, method="authority.publish", key="compat-publish-error-key-01")
        owner_failure = __import__("starlings.upstream", fromlist=["Failure"]).Failure(
            "failed", "publish-unconfirmed", "owner diagnostic",
            {"publication_state": "ambiguous", "journal_id": "journal-1", "push": {"stderr": "redacted"}},
        )
        with patch("starlings.service_authority.upstream.publish", side_effect=owner_failure):
            failed = client.submit(failure_request)
        self.assertFalse(failed.ok)
        self.assertEqual(failed.error.code, "parked_conflict")
        failure_ref = failed.error.details["resultArtifact"]
        saved = _snapshot(client, failure_ref)
        self.assertEqual(saved["error"]["status"], "failed")
        self.assertEqual(saved["error"]["code"], "publish-unconfirmed")
        self.assertEqual(saved["error"]["message"], "owner diagnostic")
        self.assertEqual(saved["error"]["data"]["publication_state"], "ambiguous")

    def test_unknown_mirror_owner_outcomes_keep_legacy_parked_response_without_snapshot(self):
        mirror = self.make()
        _, client = self.open_port(mirror)
        expected = self.fence(client)
        cases = (
            ("runtime", RuntimeError("mirror outcome unknown")),
            ("audit", AuditFailure("audit outcome unknown")),
        )
        for label, failure in cases:
            with self.subTest(label=label):
                request = self.request(
                    client, method="authority.sync", key=f"compat-sync-unknown-{label}-key-01",
                    args={"owner": "mirror-owner", "leaseSeconds": 11}, expected=expected,
                )
                owner_effects = []

                def unknown_owner(*args, **kwargs):
                    owner_effects.append("entered")
                    raise failure

                with patch("starlings.service_authority.upstream.sync", side_effect=unknown_owner) as owner:
                    first = client.submit(request)
                    self.assertFalse(first.ok)
                    self.assertEqual(first.error.code, "parked_conflict")
                    self.assertIsNone(first.error.details)
                    self.assertEqual(first.operation_handle["state"], "failed")
                    self.assertIsNotNone(first.operation_handle["terminalOutcome"])
                    self.assertEqual(first.operation_handle["terminalOutcome"]["error"]["code"], "parked_conflict")
                    self.assertNotIn("resultArtifact", first.operation_handle["terminalOutcome"]["error"].get("details") or {})
                    replay = client.submit(request)
                    self.assertFalse(replay.ok)
                    self.assertEqual(replay.error.code, "parked_conflict")
                    self.assertEqual(replay.operation_handle["id"], first.operation_handle["id"])
                    owner.assert_called_once()
                self.assertEqual(owner_effects, ["entered"])
