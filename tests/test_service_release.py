"""Focused owner-backed tests for the composed release ClientPort foundation."""

from __future__ import annotations

import json
import base64
import threading
import unittest

from fixtures import Mirror, git
from starlings import audit, service_authority, service_release, signer, upstream, verifier
from starlings.service import AuthorityContext, AuthorityService, ModeConfiguration, Request


def _authority_context(principal="release-principal", roles=frozenset({"staging", "policy_role", "coordinator"})):
    mode = ModeConfiguration.bootstrap({
        "deploymentMode": "cooperative", "modeGeneration": "release-test",
        "modeConfigurationDigest": "sha256:" + "e" * 64,
    })
    return AuthorityContext(mode, principal_id=principal, roles=roles, local_state_owner=True)


class ServiceReleaseFoundationTests(unittest.TestCase):
    def make(self, *, checks=None, approvals=0):
        mirror = Mirror(checks=checks, approvals=approvals)
        self.addCleanup(mirror.close)
        mirror.commit({"feature.txt": "release this\n"})
        with mirror.context() as ctx:
            upstream.sync(ctx, mirror.authority)
            verifier.trust(ctx, str(mirror.authority), mirror.head("dev", mirror.authority), "review:policy")
            signer.init(ctx.root)
        context = mirror.context()
        self.addCleanup(context.close)
        service = AuthorityService(context, _authority_context(), mirror.authority)
        return mirror, context, service

    def fence(self, service):
        response = service_authority.fence(service, Request("authority.fence.get"))
        self.assertTrue(response.ok, response.error)
        return response.data

    def request(self, service, *, mode="dry-run", key="release-service-key-001", **args):
        arguments = {"releaseMode": mode, **args}
        return Request("release.execute", arguments, self.fence(service), key)

    def execute(self, service, request, *, interrupt=None):
        evaluation = service._audit_evaluation(request.method, request)
        sequence = getattr(self, "_operation_sequence", 0) + 1
        self._operation_sequence = sequence
        with audit.scope(
            service.context.store, method="release.execute",
            principal_id=service.authority_context.principal_id,
            mode=service.authority_context.mode.deployment_mode,
            generation=service.authority_context.mode.generation,
            configuration_digest=service.authority_context.mode.digest,
            operation_id=f"op_release_service_test_{sequence:04d}",
            correlation_id=f"corr_release_service_test_{sequence:04d}",
            expected={"requestDigest": "test-request-digest"},
        ) as operation:
            # The service dispatcher supplies this immutable method evaluation.
            operation.authority_evaluations = (evaluation,)
            return service_release.dispatch(service, request, "authorized_cooperative")

    def test_expected_fence_is_complete_typed_and_stale_is_not_refreshed(self):
        _mirror, _context, service = self.make()
        request = self.request(service)
        self.assertIsNone(service_release.validate(service, request))
        for arguments, expected in (
            ({"mode": "dry-run"}, request.expected),
            ({"releaseMode": "deploy"}, request.expected),
            ({"releaseMode": "dry-run", "leaseSeconds": True}, request.expected),
            ({"releaseMode": "dry-run", "timeoutSeconds": 0}, request.expected),
            ({"releaseMode": "dry-run", "allowUnprotected": 1}, request.expected),
            ({"releaseMode": "dry-run", "ownerLabel": ""}, request.expected),
            ({"releaseMode": "dry-run", "ownerLabel": "x" * 129}, request.expected),
            ({"releaseMode": "dry-run"}, {key: value for key, value in request.expected.items() if key != "provenanceDigest"}),
        ):
            malformed = Request(request.method, arguments, expected, request.idempotency_key)
            self.assertEqual(service_release.validate(service, malformed).error.code, "invalid_request")

        original = request.expected["expectedUpstreamStagingObjectId"]
        branch = "dev"
        moved = git(service.authority, "rev-parse", f"refs/heads/{branch}")
        changed = git(service.authority, "commit-tree", f"{moved}^{{tree}}", "-p", moved, "-m", "fence drift")
        git(service.authority, "update-ref", f"refs/heads/{branch}", changed, moved)
        stale = service_release.dispatch(service, request, "authorized_cooperative")
        self.assertFalse(stale.ok)
        self.assertEqual(stale.error.code, "stale_candidate")
        self.assertEqual(service.context.store.connection.execute("SELECT count(*) FROM release_windows").fetchone()[0], 0)
        self.assertEqual(request.expected["expectedUpstreamStagingObjectId"], original)

    def test_trust_digest_aba_after_acceptance_stays_stale(self):
        mirror, context, service = self.make()
        request = self.request(service)
        accepted = request.expected["resourceVersion"]
        initial = verifier.current_trust(context.store.connection, str(mirror.authority))
        source = (mirror.seed / "starlings.toml").read_text() + "\n# trust rotation fixture\n"
        rotated = mirror.commit({"starlings.toml": source}, branch="dev")
        with mirror.context() as ctx:
            upstream.sync(ctx, mirror.authority)
            next_trust = verifier.trust(ctx, str(mirror.authority), rotated,
                                        "review:trust-rotate", initial["digest"])[1]
            verifier.trust(ctx, str(mirror.authority), initial["commit_sha"],
                           "review:trust-restore", next_trust["digest"])
        restored = verifier.current_trust(context.store.connection, str(mirror.authority))
        self.assertEqual(restored["digest"], initial["digest"])
        self.assertGreater(restored["seq"], accepted)
        stale = service_release.dispatch(service, request, "authorized_cooperative")
        self.assertFalse(stale.ok)
        self.assertEqual(stale.error.code, "stale_candidate")
        self.assertEqual(context.store.connection.execute("SELECT count(*) FROM release_windows").fetchone()[0], 0)

    def test_upstream_head_movement_between_acceptance_and_sync_write_is_not_refreshed(self):
        mirror, context, service = self.make()
        first = mirror.commit({"external.txt": "accepted head\n"}, branch="dev")
        request = self.request(service, mode="promote", key="release-head-race-key01")
        self.assertEqual(request.expected["expectedUpstreamStagingObjectId"], first)
        local_before = mirror.head("dev", mirror.authority)

        moved = []

        def hook(event, data):
            if event == "mirror-before-write" and data.get("branch") == "dev" and not moved:
                moved.append(mirror.commit({"external.txt": "moved during accepted release\n"}, branch="dev"))

        context.hook = hook
        response = self.execute(service, request)
        self.assertFalse(response.ok)
        self.assertEqual(response.error.code, "stale_candidate")
        self.assertTrue(moved)
        self.assertEqual(mirror.head("dev", mirror.authority), local_before)
        self.assertNotEqual(mirror.head("dev"), first)
        self.assertEqual(context.store.connection.execute("SELECT count(*) FROM promotions").fetchone()[0], 0)
        self.assertEqual(context.store.connection.execute("SELECT state FROM release_windows").fetchone()[0], "closed")

    def test_dry_run_runs_and_checks_real_candidate_without_promoting_or_publishing(self):
        mirror, context, service = self.make()
        request = self.request(service)
        response = self.execute(service, request)
        self.assertTrue(response.ok, response.error)
        self.assertEqual(response.data["releaseMode"], "dry-run")
        self.assertEqual(response.data["state"], "verified")
        self.assertIn("check", response.data["completedSteps"])
        self.assertEqual(mirror.head("main", mirror.authority), mirror.head("main"))
        self.assertEqual(mirror.head("dev", mirror.authority), mirror.head("dev"))
        self.assertEqual(context.store.connection.execute("SELECT count(*) FROM promotions").fetchone()[0], 0)
        window = context.store.connection.execute("SELECT state,outcome FROM release_windows").fetchone()
        self.assertEqual((window["state"], window["outcome"]), ("closed", "success"))
        audit_ids = [json.loads(row["record"]) for row in context.store.connection.execute(
            "SELECT record FROM audit_events WHERE operation_id=?",
            ("op_release_service_test_0001",),
        ).fetchall()]
        self.assertTrue(audit_ids)
        self.assertTrue(all(item["method"] == "release.execute" for item in audit_ids))
        self.assertEqual({(row["operationId"], row["correlationId"]) for row in audit_ids},
                         {("op_release_service_test_0001", "corr_release_service_test_0001")})

    def test_client_port_persists_one_typed_operation_and_full_result_artifact(self):
        mirror, context, service = self.make()
        request = self.request(service, key="release-client-port-key-01")
        response = service.submit(request)
        self.assertTrue(response.ok, response.error)
        self.assertEqual(response.operation_handle["method"], "release.execute")
        self.assertEqual(response.operation_handle["state"], "succeeded")
        reference = response.data["resultArtifact"]
        self.assertEqual(reference["kind"], "release.result")
        self.assertEqual(reference["resourceId"], response.operation_handle["id"])
        page = service.call(Request("artifact.read", {"reference": reference}))
        self.assertTrue(page.ok, page.error)
        payload = json.loads(base64.b64decode(page.data["contentBase64"], validate=True))
        self.assertEqual(payload["payload"]["method"], "release.execute")
        self.assertEqual(payload["payload"]["operationId"], response.operation_handle["id"])
        self.assertIsNone(payload["payload"]["ownerError"])
        self.assertIn("release_inputs", payload["payload"]["result"])
        peer = AuthorityService(
            context, _authority_context(principal="same-authority-peer"), mirror.authority,
        )
        self.assertTrue(peer.call(Request("artifact.read", {"reference": reference})).ok)
        other = Mirror()
        self.addCleanup(other.close)
        with other.context() as other_context:
            upstream.sync(other_context, other.authority)
        foreign = AuthorityService(
            context, _authority_context(principal="foreign-peer"), other.authority,
        )
        self.assertEqual(foreign.call(Request("artifact.read", {"reference": reference})).error.code,
                         "invalid_request")
        replay = service.submit(request)
        self.assertTrue(replay.ok, replay.error)
        self.assertEqual(replay.operation_handle["id"], response.operation_handle["id"])
        self.assertEqual(replay.data["resultArtifact"], reference)
        self.assertEqual(service.context.store.connection.execute(
            "SELECT count(*) FROM release_windows",
        ).fetchone()[0], 1)

    def _scoped(self, service, roles, principal):
        return AuthorityService(
            service.context, _authority_context(principal=principal, roles=frozenset(roles)),
            service.authority,
        )

    def test_staging_only_publish_is_refused_before_the_window_opens(self):
        # MS0-X2 N2 option B: the composed publish phase needs coordinator.
        mirror, context, service = self.make()
        staging_only = self._scoped(service, {"staging", "policy_role"}, "staging-only")
        request = self.request(staging_only, mode="publish", key="release-n2-publish-denied")
        tables = ("release_windows", "authority_journal", "promotions")

        def counts():
            return {table: context.store.connection.execute(
                f"SELECT count(*) FROM {table}").fetchone()[0] for table in tables}

        before = counts()
        refused = staging_only.submit(request)
        self.assertFalse(refused.ok)
        self.assertEqual(refused.error.code, "policy_denied")
        self.assertEqual(counts(), before)
        self.assertEqual((before["release_windows"], before["promotions"]), (0, 0))
        self.assertEqual(mirror.head("main"), request.expected["expectedUpstreamReleaseObjectId"])
        evaluation = staging_only._audit_evaluation(request.method, request)
        self.assertEqual((evaluation["requiredAuthority"], evaluation["result"]),
                         ("coordinator", "denied_role"))

    def test_staging_and_coordinator_publish_succeeds(self):
        mirror, context, service = self.make()
        publisher = self._scoped(service, {"staging", "policy_role", "coordinator"}, "publisher")
        published = publisher.submit(self.request(publisher, mode="publish", key="release-n2-publish-allowed"))
        self.assertTrue(published.ok, published.error)
        self.assertEqual(published.data["state"], "published")
        self.assertEqual(mirror.head("main"), published.data["commit"])

    def test_staging_only_non_publish_release_is_unchanged(self):
        # The window-bound initial sync stays a deliberate staging exception.
        mirror, context, service = self.make()
        staging_only = self._scoped(service, {"staging", "policy_role"}, "staging-only")
        promoted = staging_only.submit(self.request(staging_only, mode="promote", key="release-n2-promote-staging"))
        self.assertTrue(promoted.ok, promoted.error)
        self.assertEqual(mirror.head("main", mirror.authority), promoted.data["commit"])
        self.assertEqual(context.store.connection.execute(
            "SELECT count(*) FROM authority_journal WHERE operation='publish'").fetchone()[0], 0)

    def test_promote_then_publish_reuses_verified_landing_and_confirms_remote_progress(self):
        mirror, context, service = self.make()
        promote = self.request(service, mode="promote", key="release-promote-key-001")
        promoted = self.execute(service, promote)
        self.assertTrue(promoted.ok, promoted.error)
        commit = promoted.data["commit"]
        self.assertEqual(mirror.head("main", mirror.authority), commit)
        self.assertEqual(mirror.head("main"), promote.expected["expectedUpstreamReleaseObjectId"])

        publish_request = self.request(service, mode="publish", key="release-publish-key-001")
        published = self.execute(service, publish_request)
        self.assertTrue(published.ok, published.error)
        self.assertEqual(published.data["state"], "published")
        self.assertEqual(mirror.head("main"), commit)
        self.assertEqual(mirror.head("dev"), commit)
        journal = context.store.connection.execute(
            "SELECT count(*) FROM authority_journal WHERE operation='publish' AND state='complete'"
        ).fetchone()[0]
        self.assertEqual(journal, 1)

    def test_failed_check_is_not_promoted_and_approval_requires_policy_role(self):
        _mirror, context, service = self.make(checks={"unit": ["python3", "-c", "raise SystemExit(9)"]})
        request = self.request(service, mode="promote", key="release-fail-key-0001")
        failed = service.submit(request)
        self.assertFalse(failed.ok)
        self.assertEqual(failed.error.code, "failed_check")
        reference = failed.error.details["resultArtifact"]
        page = service.call(Request("artifact.read", {"reference": reference}))
        self.assertTrue(page.ok, page.error)
        failure_artifact = json.loads(base64.b64decode(page.data["contentBase64"], validate=True))["payload"]
        self.assertEqual(failure_artifact["ownerError"]["status"], "failed")
        self.assertEqual(failure_artifact["ownerError"]["code"], "checks-failed")
        self.assertIn("release stopped at run [checks-failed]", failure_artifact["ownerError"]["message"])
        self.assertEqual(failure_artifact["error"]["code"], "failed_check")
        self.assertEqual(context.store.connection.execute("SELECT count(*) FROM promotions").fetchone()[0], 0)

        approval = self.request(service, mode="dry-run", key="release-approval-key-01", approvalReview="review:release")
        restricted = AuthorityService(
            context, _authority_context(principal="release-only", roles=frozenset({"staging"})),
            service.authority,
        )
        refused = self.execute(restricted, approval)
        self.assertFalse(refused.ok)
        self.assertEqual(refused.error.code, "policy_denied")

    def test_ci_approval_review_uses_authenticated_principal_and_the_shared_gate(self):
        _mirror, context, service = self.make(approvals=1)
        request = self.request(service, mode="promote", key="release-ci-approval-key1",
                               approvalReview="review:release")
        response = self.execute(service, request)
        self.assertTrue(response.ok, response.error)
        approval = context.store.connection.execute(
            "SELECT by_identity,identity_kind,review FROM approvals"
        ).fetchone()
        self.assertEqual((approval["by_identity"], approval["identity_kind"], approval["review"]),
                         (service.authority_context.principal_id, "trusted-principal", "review:release"))
        self.assertEqual(context.store.connection.execute(
            "SELECT count(*) FROM promotions WHERE state='landed'"
        ).fetchone()[0], 1)
        nested = [json.loads(row["record"]) for row in context.store.connection.execute(
            "SELECT record FROM audit_events WHERE operation_id='op_release_service_test_0001'"
        ).fetchall()]
        self.assertTrue(any(
            any(item.get("rule") == "approval.create" for item in record.get("authorityEvaluations", []))
            for record in nested
        ))
        plan = context.store.connection.execute("SELECT * FROM plans").fetchone()
        candidate = json.loads(plan["candidate"])
        standalone = service.submit(Request(
            "approval.create",
            {"resourceId": plan["id"], "candidateId": plan["candidate_id"],
             "gate": plan["gate"], "reviewRef": "review:release"},
            {"expectedRef": plan["target"], "expectedHead": candidate["commit"]},
            "release-ci-standalone-approval-01",
        ))
        self.assertTrue(standalone.ok, standalone.error)
        self.assertTrue(standalone.data["repeated"])

    def test_pre_set_interrupt_is_reported_without_promoting_or_publishing(self):
        mirror, context, service = self.make()
        request = self.request(service, mode="publish", key="release-interrupt-key-01")
        event = threading.Event()
        event.set()
        from unittest.mock import patch
        with patch("starlings.service_release.execution_interrupt", return_value=event):
            response = self.execute(service, request)
        self.assertFalse(response.ok)
        self.assertEqual(response.error.code, "parked_conflict")
        self.assertEqual(mirror.head("main", mirror.authority), mirror.head("main"))
        self.assertEqual(context.store.connection.execute("SELECT count(*) FROM promotions").fetchone()[0], 0)
        self.assertEqual(context.store.connection.execute("SELECT count(*) FROM authority_journal WHERE operation='publish'").fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main()
