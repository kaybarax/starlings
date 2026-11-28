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
        authority_context = AuthorityContext(mode, roles=frozenset({"staging", "policy_role"}))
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
        context.store.connection.execute(
            "UPDATE batches SET authority=? WHERE name=?", ("/foreign/authority.git", "trunk-batch"),
        )
        response = service.call(Request("authority.fence.get", {"trunkBatch": "trunk-batch"}))
        self.assertFalse(response.ok)


if __name__ == "__main__":
    unittest.main()
