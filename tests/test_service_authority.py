"""Owner-backed tests for the cooperative authority mirror ClientPort surface."""

from __future__ import annotations

import json
import unittest
from unittest.mock import patch

from fixtures import git
from starlings import audit, release_windows, upstream
from starlings.service import AuthorityContext, AuthorityService, InProcessClient, ModeConfiguration, Request
from test_upstream import MirrorCase


def service_context(*, roles=frozenset({"coordinator"}), principal="mirror-coordinator", local_owner=True):
    mode = ModeConfiguration.bootstrap({
        "deploymentMode": "cooperative", "modeGeneration": "mirror-test",
        "modeConfigurationDigest": "sha256:" + "c" * 64,
    })
    return AuthorityContext(mode, principal_id=principal, roles=roles, local_state_owner=local_owner)


class AuthorityServiceMirrorTests(MirrorCase):
    def open_port(self, mirror, *, roles=frozenset({"coordinator"}), principal="mirror-coordinator", local_owner=True, hook=None):
        context = mirror.context(hook=hook)
        service = AuthorityService(
            context,
            service_context(roles=roles, principal=principal, local_owner=local_owner),
            mirror.authority,
        )
        self.addCleanup(context.close)
        return context, InProcessClient(service)

    def fence(self, client):
        response = client.call(Request("authority.fence.get"))
        self.assertTrue(response.ok, response.error)
        return response.data

    def request(self, client, method="authority.sync", *, key="mirror-operation-key-001", args=None, expected=None):
        return Request(method, args or {}, expected or self.fence(client), key)

    def test_first_use_fence_is_read_only_then_durable_sync_replays_once(self):
        mirror = self.make()
        context, client = self.open_port(mirror)
        self.assertFalse(mirror.authority.exists())
        fence = self.fence(client)
        self.assertFalse(mirror.authority.exists(), "fence read must not initialize a bare repository")
        self.assertIsNone(fence["expectedLocalReleaseObjectId"])
        self.assertIsNone(fence["expectedLocalStagingObjectId"])
        self.assertNotIn("authority", fence)
        self.assertNotIn("upstream", fence)
        self.assertNotIn(str(mirror.root), repr(fence))
        request = self.request(client, expected=fence)
        first = client.submit(request)
        self.assertTrue(first.ok, first.error)
        self.assertEqual(first.data["status"], "ok")
        self.assertTrue(first.data["firstUse"])
        self.assertEqual(len(first.operation_handle["evidenceRefs"]), 2)
        self.assertTrue(all(item["type"] == "authority_journal" for item in first.operation_handle["evidenceRefs"]))
        self.assertEqual(mirror.head("main", mirror.authority), mirror.head("main"))
        self.assertEqual(mirror.head("dev", mirror.authority), mirror.head("dev"))
        count = context.store.connection.execute("SELECT count(*) FROM operations").fetchone()[0]
        replay = client.submit(request)
        self.assertTrue(replay.ok, replay.error)
        self.assertEqual(replay.operation_handle["id"], first.operation_handle["id"])
        self.assertEqual(context.store.connection.execute("SELECT count(*) FROM operations").fetchone()[0], count)
        changed = Request("authority.sync", {}, dict(request.expected, expectedUpstreamStagingObjectId="0" * 40), request.idempotency_key)
        conflict = client.submit(changed)
        self.assertFalse(conflict.ok)
        self.assertEqual(conflict.error.code, "idempotency_conflict")

    def test_dispatch_fence_refuses_stale_remote_before_authority_refs_move(self):
        mirror = self.make()
        self.sync(mirror)
        context, client = self.open_port(mirror)
        old_release = mirror.head("main", mirror.authority)
        stale_fence = self.fence(client)
        request = self.request(client, key="mirror-stale-key-0001", expected=stale_fence)
        accepted = client.accept_operation(request)
        self.assertTrue(accepted.ok, accepted.error)
        operation_id = accepted.data["operation"]["id"]
        new_release = mirror.commit({"feature.txt": "advanced upstream\n"}, branch="main")
        replay = client.accept_operation(request)
        self.assertTrue(replay.ok, replay.error)
        self.assertEqual(replay.data["operation"]["id"], operation_id)
        stale = client.execute_operation(operation_id)
        self.assertFalse(stale.ok)
        self.assertEqual(stale.error.code, "stale_candidate")
        self.assertEqual(mirror.head("main", mirror.authority), old_release)
        self.assertEqual(mirror.head("main"), new_release)

    def test_provenance_version_change_after_acceptance_refuses_mirror_dispatch(self):
        mirror = self.make()
        self.sync(mirror)
        context, client = self.open_port(mirror)
        request = self.request(client, key="mirror-provenance-key-01")
        accepted = client.accept_operation(request)
        self.assertTrue(accepted.ok, accepted.error)
        operation_id = accepted.data["operation"]["id"]
        branch_head = mirror.head("dev", mirror.authority)
        baseline = client.call(Request(
            "provenance.baseline.set",
            {"targetRef": "refs/heads/dev", "reason": "anchor for fence test"},
            {"resourceVersion": 0, "expectedRef": "refs/heads/dev", "expectedObjectId": branch_head,
             "expectedBaselineRecordId": None},
            "mirror-baseline-key-0001",
        ))
        self.assertTrue(baseline.ok, baseline.error)
        before = (mirror.head("main", mirror.authority), mirror.head("dev", mirror.authority))
        response = client.execute_operation(operation_id)
        self.assertFalse(response.ok)
        self.assertEqual(response.error.code, "stale_candidate")
        self.assertEqual((mirror.head("main", mirror.authority), mirror.head("dev", mirror.authority)), before)

    def test_closed_fence_and_argument_shapes_reject_malformed_json_values(self):
        mirror = self.make()
        self.sync(mirror)
        _, client = self.open_port(mirror)
        expected = self.fence(client)
        malformed = [
            ("authority.sync", {"owner": None}, expected),
            ("authority.sync", {"leaseSeconds": True}, expected),
            ("authority.discard", {"force": None}, expected),
            ("authority.sync", {}, dict(expected, policySource=[])),
            ("authority.sync", {}, dict(expected, provenanceDigest={})),
            ("authority.sync", {}, dict(expected, expectedLocalReleaseObjectId=False)),
        ]
        for index, (method, arguments, fence) in enumerate(malformed):
            with self.subTest(index=index):
                response = client.submit(Request(method, arguments, fence, f"mirror-invalid-key-{index:03d}"))
                self.assertFalse(response.ok)
                self.assertEqual(response.error.code, "invalid_request")

    def test_racing_upstream_move_after_owner_fence_is_rechecked_before_ref_write(self):
        mirror = self.make()
        self.sync(mirror)
        previous = mirror.head("main", mirror.authority)
        moved = []

        def hook(point, info):
            if point == "mirror-before-write" and info["operation"] == "sync" and not moved:
                moved.append(mirror.commit({"raced.txt": "raced\n"}, branch="main"))

        context, client = self.open_port(mirror, hook=hook)
        mirror.commit({"next.txt": "next\n"}, branch="main")
        request = self.request(client, key="mirror-race-key-00001")
        response = client.submit(request)
        self.assertFalse(response.ok)
        self.assertEqual(response.error.code, "stale_candidate")
        self.assertEqual(mirror.head("main", mirror.authority), previous)
        self.assertTrue(moved)

    def test_external_move_to_pinned_target_is_not_accepted_as_owner_progress(self):
        mirror = self.make()
        self.sync(mirror)
        old_release = mirror.head("main", mirror.authority)
        target = mirror.commit({"target.txt": "already at requested destination\n"}, branch="main")

        def hook(point, info):
            if point == "mirror-before-write" and info["operation"] == "sync" and info["branch"] == "main":
                git(mirror.authority, "update-ref", "refs/heads/main", target, old_release)

        context, client = self.open_port(mirror, hook=hook)
        response = client.submit(self.request(client, key="mirror-external-target-001"))
        self.assertFalse(response.ok)
        self.assertEqual(response.error.code, "stale_candidate")
        details = response.operation_handle["terminalOutcome"]["error"]["details"]
        self.assertEqual(details["updated"], [])
        self.assertEqual(details["authorityHeads"]["main"], target)
        self.assertEqual(mirror.head("main", mirror.authority), target)

    def test_late_fence_failure_reports_first_completed_sync_ref_and_journals(self):
        mirror = self.make()
        self.sync(mirror)
        old_main = mirror.head("main", mirror.authority)
        old_dev = mirror.head("dev", mirror.authority)
        new_main = mirror.commit({"next-main.txt": "main moved\n"}, branch="main")
        mirror.commit({"next-dev.txt": "dev moved\n"}, branch="dev")
        moved = []

        def hook(point, info):
            if point == "mirror-after-write" and info["operation"] == "sync" and info["branch"] == "main" and not moved:
                moved.append(mirror.commit({"raced-dev.txt": "dev moved again\n"}, branch="dev"))

        context, client = self.open_port(mirror, hook=hook)
        response = client.submit(self.request(client, key="mirror-partial-key-0001"))
        self.assertFalse(response.ok)
        self.assertEqual(response.error.code, "stale_candidate")
        details = response.operation_handle["terminalOutcome"]["error"]["details"]
        self.assertEqual(details["updated"], [{
            "branch": "main", "oldObjectId": old_main, "newObjectId": new_main,
        }])
        self.assertEqual(details["authorityHeads"], {"main": new_main, "dev": old_dev})
        self.assertEqual(len(details["journalIds"]), 2)
        self.assertEqual(len(response.operation_handle["evidenceRefs"]), 2)
        self.assertTrue(moved)

    def test_authority_scoped_reads_role_denial_and_active_window_refusal(self):
        mirror = self.make()
        self.sync(mirror)
        context, owner = self.open_port(mirror, roles=frozenset(), local_owner=False, principal="read-only")
        denied = owner.submit(self.request(owner, key="mirror-denied-key-001"))
        self.assertFalse(denied.ok)
        self.assertEqual(denied.error.code, "policy_denied")
        remote_projection = owner.call(Request("authority.fence.get", {"authority": str(mirror.seed)}))
        self.assertEqual(remote_projection.error.code, "invalid_request")
        scoped = owner.get_operation(denied.error.remediation.resource_ref)
        self.assertFalse(scoped.ok)
        self.assertEqual(owner.call(Request("authority.fence.get")).ok, True)

        window_context, client = self.open_port(mirror)
        with audit.scope(window_context.store, method="release.execute", operation_id="window-open-op", correlation_id="window-open-corr") as audit_context:
            release_windows.begin(
                window_context.store, str(mirror.authority), "refs/heads/main",
                operation_id=audit_context.operation_id, correlation_id=audit_context.correlation_id,
                request_digest="a" * 64,
            )
        before = mirror.head("main", mirror.authority)
        blocked = client.submit(self.request(client, key="mirror-window-key-001"))
        self.assertFalse(blocked.ok)
        self.assertEqual(blocked.error.code, "parked_conflict")
        self.assertEqual(mirror.head("main", mirror.authority), before)

    def test_publish_and_discard_force_preserve_existing_owner_provenance_rules(self):
        mirror = self.make()
        mirror.commit({"feature.txt": "publishable\n"})
        self.ready(mirror)
        plan, _, _ = self.land(mirror)
        landed = plan["candidate"]["commit"]
        context, client = self.open_port(mirror)
        publish = client.submit(self.request(client, "authority.publish", key="mirror-publish-key-001"))
        self.assertTrue(publish.ok, publish.error)
        self.assertTrue(publish.data["published"])
        self.assertEqual(mirror.head("main"), landed)
        self.assertEqual(mirror.head("dev"), landed)

        # Create a second valid landed promotion and exercise both discard modes.
        mirror.commit({"later.txt": "keep unless forced\n"})
        self.sync(mirror)
        self.ready(mirror)
        plan2, _, _ = self.land(mirror, batch="r2")
        local_release = plan2["candidate"]["commit"]
        safe_discard = client.submit(self.request(client, "authority.discard", key="mirror-discard-key-001"))
        self.assertFalse(safe_discard.ok)
        self.assertEqual(safe_discard.error.code, "policy_denied")
        self.assertEqual(mirror.head("main", mirror.authority), local_release)
        forced = client.submit(self.request(
            client, "authority.discard", key="mirror-discard-key-002", args={"force": True},
        ))
        self.assertTrue(forced.ok, forced.error)
        self.assertEqual(mirror.head("main", mirror.authority), mirror.head("main"))
        self.assertEqual(git(mirror.authority, "rev-parse", f"refs/discarded/{local_release}"), local_release)
        audit_record = next(
            json.loads(row["record"]) for row in context.store.connection.execute(
                "SELECT record FROM audit_events WHERE operation_id=? AND event='intent'",
                (forced.operation_handle["id"],),
            )
        )
        self.assertEqual(audit_record["authorityEvaluations"][0]["result"], "not_enforced_cooperative")

    def test_ambiguous_publication_reports_divergent_readback_heads(self):
        mirror = self.make()
        mirror.commit({"feature.txt": "publish before upstream advances\n"})
        self.ready(mirror)
        plan, _, _ = self.land(mirror)
        candidate = plan["candidate"]["commit"]
        after_push = []

        def advance_upstream(point, _info):
            if point == "after-push":
                after_push.append(mirror.commit({"race.txt": "upstream advanced\n"}, branch="dev"))

        _, client = self.open_port(mirror, hook=advance_upstream)
        request = self.request(client, "authority.publish", key="mirror-divergent-readback")
        with (
            patch("starlings.upstream.run", wraps=upstream.run) as git_run,
            patch("starlings.upstream.heads", wraps=upstream.heads) as heads,
        ):
            response = client.submit(request)
            read_count = heads.call_count
            replay = client.submit(request)
            self.assertEqual(heads.call_count, read_count)
            self.assertEqual(sum(call.args[1] == "push" for call in git_run.call_args_list), 1)
        self.assertFalse(response.ok)
        self.assertEqual(response.error.code, "parked_conflict")
        handle = response.operation_handle
        details = handle["terminalOutcome"]["error"]["details"]
        self.assertEqual(details["publicationState"], "ambiguous")
        self.assertEqual(len(after_push), 1)
        self.assertEqual(details["upstreamHeads"], {"main": candidate, "dev": after_push[0]})
        self.assertEqual(handle["evidenceRefs"], [{"type": "authority_journal", "id": details["journalId"]}])
        self.assertEqual(replay.operation_handle["id"], handle["id"])
        self.assertEqual(len(after_push), 1)

    def test_uncertain_publication_keeps_ambiguous_journal_and_durable_operation_truth(self):
        mirror = self.make()
        mirror.commit({"feature.txt": "uncertain publish\n"})
        self.ready(mirror)
        self.land(mirror)
        context, client = self.open_port(mirror)
        request = self.request(client, "authority.publish", key="mirror-ambiguous-key-01")
        real_heads = upstream.heads
        calls = []

        def fail_confirmation(authority, policy):
            calls.append(1)
            if len(calls) == 4:
                raise upstream.Failure("failed", "upstream", "confirmation unavailable")
            return real_heads(authority, policy)

        with (
            patch("starlings.upstream.run", wraps=upstream.run) as git_run,
            patch("starlings.upstream.heads", side_effect=fail_confirmation),
        ):
            response = client.submit(request)
            retry = client.submit(request)
            self.assertEqual(sum(call.args[1] == "push" for call in git_run.call_args_list), 1)
        self.assertFalse(response.ok)
        self.assertEqual(response.error.code, "parked_conflict")
        self.assertEqual(response.operation_handle["state"], "failed")
        terminal = response.operation_handle["terminalOutcome"]
        self.assertEqual(terminal["error"]["details"]["publicationState"], "ambiguous")
        self.assertNotIn("upstreamHeads", terminal["error"]["details"])
        journal_id = terminal["error"]["details"]["journalId"]
        row = context.store.connection.execute("SELECT state FROM authority_journal WHERE id=?", (journal_id,)).fetchone()
        self.assertEqual(row["state"], "ambiguous")
        self.assertEqual(response.operation_handle["evidenceRefs"], [{"type": "authority_journal", "id": journal_id}])
        self.assertEqual(response.error.remediation.resource_ref, journal_id)
        self.assertNotIn(str(mirror.root), repr(response.operation_handle))
        self.assertEqual(mirror.head("main"), mirror.head("main", mirror.authority))
        self.assertEqual(retry.operation_handle["id"], response.operation_handle["id"])
        self.assertEqual(len(calls), 4)


if __name__ == "__main__":
    unittest.main()
