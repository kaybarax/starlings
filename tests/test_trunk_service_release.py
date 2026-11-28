"""Focused public service tests for one-target trunk release wiring."""

from __future__ import annotations

import unittest

from fixtures import Mirror, git
from starlings import batches, policy, provenance, service_authority, service_release, upstream, verifier
from starlings.service import AuthorityContext, AuthorityService, ModeConfiguration, Request


class TrunkServiceFenceTests(unittest.TestCase):
    def make(self):
        mirror = Mirror()
        self.addCleanup(mirror.close)
        managed = policy.parse(mirror.policy)
        managed["schema"] = 2
        managed.pop("staging")
        managed.pop("release")
        managed["managed"] = {"schema": 1, "topology": "trunk-only", "target": "main"}
        text = policy.render(managed)
        mirror.policy = text
        (mirror.project / "starlings.toml").write_text(text)
        (mirror.seed / "starlings.toml").write_text(text)
        git(mirror.seed, "add", "starlings.toml")
        git(mirror.seed, "commit", "--quiet", "-m", "select managed trunk")
        git(mirror.seed, "push", "--quiet", str(mirror.upstream),
            "HEAD:refs/heads/dev", "HEAD:refs/heads/main")
        with mirror.context() as ctx:
            upstream.sync(ctx, mirror.authority)
            verifier.trust(ctx, str(mirror.authority), git(mirror.seed, "rev-parse", "HEAD"), "review:trunk")
            head = mirror.head("main", mirror.authority)
            provenance.set_active_baseline(
                ctx.store, mirror.authority, str(mirror.authority), "refs/heads/main", head,
                expected_version=0, expected_record_id=None,
            )
            batches.prepare(ctx, "trunk-batch", ["ledger"], str(mirror.authority))
        context = mirror.context()
        self.addCleanup(context.close)
        mode = ModeConfiguration.bootstrap({
            "deploymentMode": "cooperative", "modeGeneration": "trunk-service-test",
            "modeConfigurationDigest": "sha256:" + "b" * 64,
        })
        authority_context = AuthorityContext(mode, roles=frozenset({"staging", "policy_role", "worker", "coordinator"}))
        return mirror, context, AuthorityService(context, authority_context, mirror.authority)

    def test_trunk_fence_is_exact_single_target_and_cas_callback_has_no_aliases(self):
        mirror, _context, service = self.make()
        response = service.call(Request("authority.fence.get", {"trunkBatch": "trunk-batch"}))
        self.assertTrue(response.ok, response.error)
        expected = response.data
        self.assertEqual(set(expected), {
            "resourceVersion", "policyDigest", "policySource", "topology", "targetRef",
            "expectedLocalTargetObjectId", "expectedUpstreamTargetObjectId", "provenanceDigest",
        })
        self.assertEqual(expected["topology"], "trunk-only")
        self.assertEqual(expected["targetRef"], "refs/heads/main")
        self.assertEqual(expected["expectedLocalTargetObjectId"], mirror.head("main", mirror.authority))
        self.assertEqual(expected["expectedUpstreamTargetObjectId"], mirror.head("main"))
        fence = service_authority._ServiceDispatchFence(service, expected)
        self.assertEqual(fence.expected_local, {"main": expected["expectedLocalTargetObjectId"]})
        self.assertEqual(fence.expected_upstream, {"main": expected["expectedUpstreamTargetObjectId"]})
        self.assertNotIn("release", fence.expected_local)
        with self.assertRaises(upstream.Failure):
            fence.local_write_succeeded("dev", expected["expectedLocalTargetObjectId"], "a" * 40)

        managed_fence = service_authority._ServiceDispatchFence(
            service, expected, trunk_batch="trunk-batch",
        )
        trusted = verifier.current_trust(service.context.store.connection, str(service.authority))
        trusted_policy = verifier.trusted_policy(service.context, trusted["digest"])
        base = managed_fence.expected_local["main"]
        candidate = git(service.authority, "commit-tree", f"{base}^{{tree}}", "-p", base, "-m", "verified owner CAS")
        git(service.authority, "update-ref", "refs/heads/main", candidate, base)
        managed_fence.local_write_succeeded("main", base, candidate)
        managed_fence(trusted_policy, {"main": candidate}, {"main": expected["expectedUpstreamTargetObjectId"]})

    def test_selector_rejects_unknown_or_foreign_batches_and_closed_fence_union(self):
        _mirror, _context, service = self.make()
        for args in ({"trunkBatch": "missing"}, {"trunkBatch": "x" * 129}, {"trunkBatch": "trunk-batch", "targetRef": "refs/heads/dev"}):
            response = service.call(Request("authority.fence.get", args))
            self.assertFalse(response.ok)
        fence = service_authority.fence(service, Request("authority.fence.get", {"trunkBatch": "trunk-batch"})).data
        mixed = {**fence, "releaseRef": "refs/heads/main"}
        request = Request("release.execute", {"releaseMode": "dry-run", "trunkBatch": "trunk-batch"}, mixed, "trunk-service-test-key")
        self.assertEqual(service_release.validate(service, request).error.code, "invalid_request")
        legacy = Request("release.execute", {"releaseMode": "dry-run"}, fence, "trunk-service-test-key")
        self.assertEqual(service_release.validate(service, legacy).error.code, "invalid_request")

    def test_trunk_fence_fails_closed_when_batch_is_not_owned_by_configured_authority(self):
        _mirror, context, service = self.make()
        expected = service_authority.fence(
            service, Request("authority.fence.get", {"trunkBatch": "trunk-batch"}),
        ).data
        fence = service_authority._ServiceDispatchFence(
            service, expected, trunk_batch="trunk-batch",
        )
        trusted = verifier.current_trust(context.store.connection, str(service.authority))
        current_policy = verifier.trusted_policy(context, trusted["digest"])
        local_heads = {"main": expected["expectedLocalTargetObjectId"]}
        upstream_heads = {"main": expected["expectedUpstreamTargetObjectId"]}
        fence(current_policy, local_heads, upstream_heads)
        context.store.connection.execute(
            "UPDATE batches SET authority=? WHERE name=?", ("/foreign/authority.git", "trunk-batch"),
        )
        response = service.call(Request("authority.fence.get", {"trunkBatch": "trunk-batch"}))
        self.assertFalse(response.ok)
        with self.assertRaises(upstream.Failure):
            fence(current_policy, local_heads, upstream_heads)

    def test_public_authority_sync_uses_one_target_and_publish_discard_are_unsupported(self):
        mirror, context, service = self.make()
        expected = service_authority.fence(
            service, Request("authority.fence.get", {"trunkBatch": "trunk-batch"}),
        ).data
        before = context.store.connection.execute("SELECT count(*) FROM operations").fetchone()[0]
        for method, arguments in (
                ("authority.publish", {"trunkBatch": "trunk-batch", "leaseSeconds": 60}),
                ("authority.discard", {"trunkBatch": "trunk-batch", "leaseSeconds": 60, "force": False}),
        ):
            response = service.submit(Request(method, arguments, expected, f"unsupported-{method}"))
            self.assertFalse(response.ok)
            self.assertEqual(response.error.code, "unsupported")
        self.assertEqual(context.store.connection.execute("SELECT count(*) FROM operations").fetchone()[0], before)
        mixed = {**expected, "releaseRef": "refs/heads/main"}
        malformed = service.submit(Request(
            "authority.sync", {"trunkBatch": "trunk-batch", "leaseSeconds": 60},
            mixed, "trunk-authority-sync-mixed-key",
        ))
        self.assertFalse(malformed.ok)
        self.assertEqual(malformed.error.code, "invalid_request")
        self.assertEqual(context.store.connection.execute("SELECT count(*) FROM operations").fetchone()[0], before)

        response = service.submit(Request(
            "authority.sync", {"trunkBatch": "trunk-batch", "leaseSeconds": 60},
            expected, "trunk-authority-sync-key-001",
        ))
        self.assertTrue(response.ok, response.error)
        data = response.data
        self.assertEqual(data["authorityHeads"], {"main": mirror.head("main", mirror.authority)})
        self.assertEqual(data["upstreamHeads"], {"main": mirror.head("main")})
        self.assertNotIn("release", data["authorityHeads"])
        self.assertNotIn("staging", data["authorityHeads"])
        self.assertIn("resultArtifact", data)

    def test_managed_batch_stage_and_enqueue_are_rejected_before_operation_or_queue_record(self):
        _mirror, context, service = self.make()
        before = context.store.connection.execute("SELECT count(*) FROM operations").fetchone()[0]
        stage = service.submit(Request(
            "candidate.stage", {"batch": "trunk-batch", "laneIds": ["ledger"]},
            {"resourceVersion": 0, "expectedRef": "refs/heads/", "expectedObjectId": None},
            "trunk-stage-rejected-key",
        ))
        enqueue = service.submit(Request(
            "release.enqueue", {"batch": "trunk-batch", "laneId": "ledger", "assignmentId": "task"},
            {"resourceVersion": 0, "expectedRef": "refs/heads/", "expectedObjectId": None},
            "trunk-enqueue-rejected-key",
        ))
        self.assertFalse(stage.ok)
        self.assertFalse(enqueue.ok)
        self.assertEqual(stage.error.code, "unsupported")
        self.assertEqual(enqueue.error.code, "unsupported")
        self.assertEqual(context.store.connection.execute("SELECT count(*) FROM operations").fetchone()[0], before)
        context.store.connection.execute(
            "UPDATE batches SET policy=? WHERE name=?", ("not-json", "trunk-batch"),
        )
        malformed_stage = service.submit(Request(
            "candidate.stage", {"batch": "trunk-batch", "laneIds": ["ledger"]},
            {"resourceVersion": 0, "expectedRef": "refs/heads/", "expectedObjectId": None},
            "trunk-stage-malformed-key",
        ))
        malformed_enqueue = service.submit(Request(
            "release.enqueue", {"batch": "trunk-batch", "laneId": "ledger", "assignmentId": "task"},
            {"resourceVersion": 0, "expectedRef": "refs/heads/", "expectedObjectId": None},
            "trunk-enqueue-malformed-key",
        ))
        self.assertEqual(malformed_stage.error.code, "invalid_request")
        self.assertEqual(malformed_enqueue.error.code, "invalid_request")
        self.assertEqual(context.store.connection.execute("SELECT count(*) FROM operations").fetchone()[0], before)


if __name__ == "__main__":
    unittest.main()
