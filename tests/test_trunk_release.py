import json
import hashlib
import unittest

from fixtures import git
from starlings import provenance, release, signer, verifier
from starlings.batches import Failure
from starlings.contracts import Receipt
from starlings.policy import render
from starlings.service import AuthorityContext, AuthorityService, ModeConfiguration, Request
import test_trunk_candidates


class TrunkReleaseCompositionTests(unittest.TestCase):
    """Exercise the public release owner on fictional bare Git and SQLite fixtures."""

    def setUp(self):
        self.fixture = test_trunk_candidates.TrunkCandidateFlowTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

    def prepare(self, *, no_op=False, local_bare=False, scope="full", approvals=0):
        lanes = (("lane-a", self.fixture.base),) if no_op else (("lane-a", self.fixture.tip_a),)
        ctx = self.fixture._context(lanes, scope=scope, approvals=approvals)
        local = ctx.root / "authority.git"
        git(ctx.root, "clone", "--quiet", "--mirror", str(self.fixture.mirror.upstream), str(local))
        with ctx.store.transaction() as tx:
            tx.execute("UPDATE batches SET authority=? WHERE name='trunk-batch'", (str(local),))
            tx.execute("UPDATE trusted_policies SET authority=? WHERE authority=?", (str(local), str(self.fixture.mirror.upstream)))
        if local_bare:
            row = ctx.store.connection.execute("SELECT policy FROM batches WHERE name='trunk-batch'").fetchone()
            policy = json.loads(row["policy"])
            policy["authority"] = {"mode": "local-bare"}
            source = render(policy).encode("utf-8")
            digest = hashlib.sha256(source).hexdigest()
            blob = ctx.root / "policy" / f"{digest}.toml"
            blob.write_bytes(source)
            blob.chmod(0o600)
            (ctx.directory / "starlings.toml").write_bytes(source)
            with ctx.store.transaction() as tx:
                tx.execute("UPDATE batches SET policy_digest=?,policy=? WHERE name='trunk-batch'", (digest, json.dumps(policy, sort_keys=True)))
                tx.execute("UPDATE trusted_policies SET digest=? WHERE authority=?", (digest, str(local)))
        provenance.set_active_baseline(
            ctx.store, local, str(local), "refs/heads/main", self.fixture.base,
            expected_version=0, expected_record_id=None,
        )
        signer.init(ctx.root)
        return ctx, local

    def call_release(self, ctx, local, mode, *, batch="trunk-batch"):
        try:
            return release.release(ctx, str(local), mode, batch=batch)
        except Failure as exc:
            return exc.status, exc

    def test_managed_release_requires_explicit_batch_before_window_or_target_write(self):
        ctx, local = self.prepare()
        before = git(local, "rev-parse", "refs/heads/main")
        missing_authority = ctx.root / "uncreated-authority.git"
        with self.assertRaises(Failure) as missing:
            release.release(ctx, str(missing_authority), "publish")
        self.assertEqual(missing.exception.code, "explicit-batch-required")
        self.assertFalse(missing_authority.exists())
        self.assertEqual(git(local, "rev-parse", "refs/heads/main"), before)
        self.assertEqual(ctx.store.connection.execute("SELECT COUNT(*) FROM release_windows").fetchone()[0], 0)

    def test_mirror_requires_publish_before_opening_window(self):
        ctx, local = self.prepare()
        before = git(local, "rev-parse", "refs/heads/main")
        with self.assertRaises(Failure) as missing:
            release.release(ctx, str(local), None, batch="trunk-batch")
        self.assertEqual(missing.exception.code, "publish-mode-required")
        self.assertEqual(git(local, "rev-parse", "refs/heads/main"), before)
        self.assertEqual(ctx.store.connection.execute("SELECT COUNT(*) FROM release_windows").fetchone()[0], 0)

    def test_mirror_release_runs_check_and_lands_through_one_provider_promotion(self):
        ctx, local = self.prepare()
        provider_before = git(self.fixture.mirror.upstream, "rev-parse", "refs/heads/main")
        status, result = self.call_release(ctx, local, "publish")
        self.assertEqual(status, "ok", result)
        self.assertEqual(result["state"], "published")
        self.assertEqual(result["topology"], "trunk-only")
        self.assertEqual(result["target"], "main")
        self.assertEqual(result["batch"], "trunk-batch")
        self.assertEqual(git(local, "rev-parse", "refs/heads/main"), result["commit"])
        self.assertEqual(git(self.fixture.mirror.upstream, "rev-parse", "refs/heads/main"), result["commit"])
        self.assertNotEqual(result["commit"], provider_before)
        window = ctx.store.connection.execute("SELECT * FROM release_windows WHERE id=?", (result["release_window"]["id"],)).fetchone()
        self.assertEqual((window["state"], window["outcome"]), ("closed", "success"))
        evidence = json.loads(window["evidence_json"])
        self.assertEqual(evidence["trunk_inputs_id"], result["trunk_inputs_id"])
        self.assertEqual(evidence["trunk_candidate_id"], result["trunk_candidate_id"])
        self.assertEqual(ctx.store.connection.execute("SELECT state FROM promotions WHERE plan_id=?", (result["plan_id"],)).fetchone()[0], "landed")
        self.assertEqual(ctx.store.connection.execute("SELECT state FROM authority_journal WHERE operation='trunk-provider'").fetchone()[0], "complete")

    def test_dry_run_checks_candidate_and_closes_without_target_or_provider_write(self):
        ctx, local = self.prepare()
        local_before = git(local, "rev-parse", "refs/heads/main")
        provider_before = git(self.fixture.mirror.upstream, "rev-parse", "refs/heads/main")
        status, result = self.call_release(ctx, local, "dry-run")
        self.assertEqual(status, "ok", result)
        self.assertEqual(result["state"], "verified")
        self.assertEqual(git(local, "rev-parse", "refs/heads/main"), local_before)
        self.assertEqual(git(self.fixture.mirror.upstream, "rev-parse", "refs/heads/main"), provider_before)
        self.assertEqual(ctx.store.connection.execute("SELECT COUNT(*) FROM promotions").fetchone()[0], 0)
        window = ctx.store.connection.execute("SELECT * FROM release_windows WHERE id=?", (result["release_window"]["id"],)).fetchone()
        self.assertEqual((window["state"], window["outcome"]), ("closed", "success"))

    def test_local_bare_noop_runs_gate_closes_as_noop_and_creates_no_promotion(self):
        ctx, local = self.prepare(no_op=True, local_bare=True)
        before = git(local, "rev-parse", "refs/heads/main")
        status, result = self.call_release(ctx, local, None)
        self.assertEqual(status, "ok", result)
        self.assertEqual(result["state"], "no-op")
        self.assertTrue(result["no_op"])
        self.assertFalse(result["written"])
        self.assertEqual(result["commit"], before)
        self.assertEqual(git(local, "rev-parse", "refs/heads/main"), before)
        self.assertEqual(ctx.store.connection.execute("SELECT COUNT(*) FROM promotions").fetchone()[0], 0)
        window = ctx.store.connection.execute("SELECT * FROM release_windows WHERE id=?", (result["release_window"]["id"],)).fetchone()
        self.assertEqual((window["state"], window["outcome"]), ("closed", "success"))
        evidence = json.loads(window["evidence_json"])
        self.assertTrue(evidence["no_op"])

    def test_local_bare_release_runs_check_and_lands_with_one_local_cas(self):
        ctx, local = self.prepare(local_bare=True)
        before = git(local, "rev-parse", "refs/heads/main")
        status, result = self.call_release(ctx, local, None)
        self.assertEqual(status, "ok", result)
        self.assertEqual(result["state"], "promoted")
        self.assertEqual(result["target"], "main")
        self.assertEqual(git(local, "rev-parse", "refs/heads/main"), result["commit"])
        self.assertNotEqual(result["commit"], before)
        self.assertEqual(ctx.store.connection.execute("SELECT COUNT(*) FROM authority_journal WHERE operation='trunk-provider'").fetchone()[0], 0)
        self.assertEqual(ctx.store.connection.execute("SELECT state FROM promotions WHERE plan_id=?", (result["plan_id"],)).fetchone()[0], "landed")

    def test_scope_none_dry_run_records_approval_gate_without_running_checks(self):
        ctx, local = self.prepare(no_op=True, local_bare=True, scope="none", approvals=1)
        before = git(local, "rev-parse", "refs/heads/main")
        status, result = self.call_release(ctx, local, "dry-run")
        self.assertEqual(status, "ok", result)
        self.assertEqual(result["state"], "awaiting-approvals")
        self.assertEqual(result["quality_checks"], "not-executed")
        self.assertEqual(result["required_approvals"], 1)
        self.assertEqual(result["eligible_approvals"], 0)
        self.assertEqual(result["commit"], before)
        self.assertEqual(git(local, "rev-parse", "refs/heads/main"), before)
        self.assertEqual(ctx.store.connection.execute("SELECT COUNT(*) FROM promotions").fetchone()[0], 0)
        plan = ctx.store.connection.execute("SELECT record FROM plans WHERE id=?", (result["plan_id"],)).fetchone()
        self.assertEqual(json.loads(plan["record"])["kind"], "approval-plan")

    def test_changed_trunk_after_check_stops_before_promotion(self):
        ctx, local = self.prepare()
        before = git(local, "rev-parse", "refs/heads/main")
        provider_before = git(self.fixture.mirror.upstream, "rev-parse", "refs/heads/main")

        def move_target(point, _facts):
            if point == "release-before-promote":
                git(local, "update-ref", "refs/heads/main", self.fixture.tip_a, before)

        ctx.hook = move_target
        status, failure = self.call_release(ctx, local, "publish")
        self.assertEqual(status, "blocked", failure)
        self.assertEqual(failure.code, "provenance-unexplained")
        self.assertEqual(git(self.fixture.mirror.upstream, "rev-parse", "refs/heads/main"), provider_before)
        self.assertEqual(ctx.store.connection.execute("SELECT COUNT(*) FROM promotions").fetchone()[0], 0)
        window = ctx.store.connection.execute("SELECT state,outcome FROM release_windows").fetchone()
        self.assertEqual((window["state"], window["outcome"]), ("closed", "failure"))

    def test_real_service_fence_accepts_own_local_cas_then_provider_confirmation(self):
        ctx, local = self.prepare()
        mode = ModeConfiguration.bootstrap({
            "deploymentMode": "cooperative", "modeGeneration": "trunk-composition-service-test",
            "modeConfigurationDigest": "sha256:" + "c" * 64,
        })
        authority_context = AuthorityContext(
            mode, principal_id="trunk-composition-service-principal",
            roles=frozenset({"staging", "policy_role"}), local_state_owner=True,
        )
        service = AuthorityService(ctx, authority_context, local)
        expected = service.call(Request("authority.fence.get", {"trunkBatch": "trunk-batch"}))
        self.assertTrue(expected.ok, expected.error)
        self.assertEqual(expected.data["topology"], "trunk-only")
        self.assertEqual(expected.data["targetRef"], "refs/heads/main")
        self.assertEqual(
            expected.data["expectedUpstreamTargetObjectId"],
            git(self.fixture.mirror.upstream, "rev-parse", "refs/heads/main"),
        )
        before = expected.data["expectedLocalTargetObjectId"]
        provider_before = expected.data["expectedUpstreamTargetObjectId"]
        response = service.submit(Request(
            "release.execute",
            {"releaseMode": "publish", "trunkBatch": "trunk-batch", "leaseSeconds": 600},
            expected.data,
            "trunk-composition-service-release-001",
        ))
        self.assertTrue(response.ok, response.error)
        self.assertEqual(response.operation_handle["state"], "succeeded")
        self.assertEqual(response.data["state"], "published")
        self.assertNotEqual(git(local, "rev-parse", "refs/heads/main"), before)
        self.assertEqual(git(local, "rev-parse", "refs/heads/main"), response.data["commit"])
        self.assertNotEqual(provider_before, response.data["commit"])
        self.assertEqual(
            git(self.fixture.mirror.upstream, "rev-parse", "refs/heads/main"),
            response.data["commit"],
        )
        self.assertEqual(ctx.store.connection.execute(
            "SELECT state FROM promotions WHERE plan_id=?", (response.data["planId"],),
        ).fetchone()[0], "landed")
        self.assertEqual(ctx.store.connection.execute(
            "SELECT state FROM authority_journal WHERE operation='trunk-provider'",
        ).fetchone()[0], "complete")
        window = ctx.store.connection.execute(
            "SELECT state,outcome FROM release_windows",
        ).fetchone()
        self.assertEqual((window["state"], window["outcome"]), ("closed", "success"))

    def test_real_service_fence_parks_trust_version_drift_before_provider_dispatch(self):
        ctx, local = self.prepare()
        mode = ModeConfiguration.bootstrap({
            "deploymentMode": "cooperative", "modeGeneration": "trunk-composition-stale-test",
            "modeConfigurationDigest": "sha256:" + "d" * 64,
        })
        authority_context = AuthorityContext(
            mode, principal_id="trunk-composition-stale-principal",
            roles=frozenset({"staging", "policy_role"}), local_state_owner=True,
        )
        service = AuthorityService(ctx, authority_context, local)
        expected = service.call(Request("authority.fence.get", {"trunkBatch": "trunk-batch"}))
        self.assertTrue(expected.ok, expected.error)
        old_provider = expected.data["expectedUpstreamTargetObjectId"]
        provider = self.fixture.mirror.upstream
        changed = []

        def rotate_trust_version_before_dispatch(point, _facts):
            if point == "trunk-provider-before-dispatch" and not changed:
                with ctx.store.transaction() as tx:
                    tx.execute(
                        "UPDATE trusted_policies SET seq=seq+1 WHERE authority=?", (str(local),),
                    )
                changed.append(True)

        ctx.hook = rotate_trust_version_before_dispatch
        response = service.submit(Request(
            "release.execute",
            {"releaseMode": "publish", "trunkBatch": "trunk-batch", "leaseSeconds": 600},
            expected.data,
            "trunk-composition-stale-release-001",
        ))
        self.assertTrue(changed, "the test must reach the provider pre-dispatch fence")
        self.assertFalse(response.ok)
        self.assertEqual(
            git(self.fixture.mirror.upstream, "rev-parse", "refs/heads/main"), old_provider,
        )
        self.assertNotEqual(
            git(provider, "rev-parse", "refs/heads/main"),
            git(local, "rev-parse", "refs/heads/main"),
        )
        journal = ctx.store.connection.execute(
            "SELECT state,details FROM authority_journal WHERE operation='trunk-provider'",
        ).fetchone()
        self.assertEqual(journal["state"], "complete")
        self.assertEqual(json.loads(journal["details"])["providerReadback"], "owner-fence-refused-before-dispatch")
        window = ctx.store.connection.execute(
            "SELECT state,outcome FROM release_windows",
        ).fetchone()
        self.assertEqual((window["state"], window["outcome"]), ("ambiguous", None))

    def make_trunk_service(self, ctx, local, generation):
        mode = ModeConfiguration.bootstrap({
            "deploymentMode": "cooperative", "modeGeneration": generation,
            "modeConfigurationDigest": "sha256:" + "e" * 64,
        })
        authority_context = AuthorityContext(
            mode, principal_id=f"{generation}-principal",
            roles=frozenset({"staging", "policy_role"}), local_state_owner=True,
        )
        return AuthorityService(ctx, authority_context, local)

    def test_real_service_local_bare_fence_checks_signed_ci_and_one_local_cas(self):
        ctx, local = self.prepare(local_bare=True)
        service = self.make_trunk_service(ctx, local, "trunk-composition-local-service")
        expected = service.call(Request("authority.fence.get", {"trunkBatch": "trunk-batch"}))
        self.assertTrue(expected.ok, expected.error)
        self.assertEqual(expected.data["targetRef"], "refs/heads/main")
        self.assertIsNone(expected.data["expectedUpstreamTargetObjectId"])
        before = expected.data["expectedLocalTargetObjectId"]
        response = service.submit(Request(
            "release.execute",
            {"releaseMode": "promote", "trunkBatch": "trunk-batch", "leaseSeconds": 600},
            expected.data,
            "trunk-composition-local-service-001",
        ))
        self.assertTrue(response.ok, response.error)
        self.assertEqual(response.operation_handle["state"], "succeeded")
        self.assertEqual(response.data["state"], "promoted")
        self.assertEqual(response.data["completedSteps"], [
            "freeze-inputs", "build-candidate", "plan", "run", "check", "promote",
        ])
        self.assertEqual(response.data["commit"], git(local, "rev-parse", "refs/heads/main"))
        self.assertNotEqual(response.data["commit"], before)
        receipt_row = ctx.store.connection.execute(
            "SELECT record,signature FROM receipts WHERE id=?", (response.data["receiptId"],),
        ).fetchone()
        receipt = Receipt.from_dict(json.loads(receipt_row["record"]))
        self.assertEqual(receipt.outcome, "passed")
        self.assertTrue(signer.verify(ctx.root, receipt.payload(), receipt_row["signature"]))
        self.assertEqual(ctx.store.connection.execute(
            "SELECT state FROM promotions WHERE plan_id=?", (response.data["planId"],),
        ).fetchone()[0], "landed")
        self.assertEqual(ctx.store.connection.execute(
            "SELECT COUNT(*) FROM authority_journal WHERE operation='trunk-provider'",
        ).fetchone()[0], 0)

    def test_real_service_local_bare_noop_runs_ci_gate_without_write(self):
        ctx, local = self.prepare(no_op=True, local_bare=True)
        service = self.make_trunk_service(ctx, local, "trunk-composition-noop-service")
        expected = service.call(Request("authority.fence.get", {"trunkBatch": "trunk-batch"}))
        self.assertTrue(expected.ok, expected.error)
        self.assertIsNone(expected.data["expectedUpstreamTargetObjectId"])
        before = expected.data["expectedLocalTargetObjectId"]
        response = service.submit(Request(
            "release.execute",
            {"releaseMode": "promote", "trunkBatch": "trunk-batch", "leaseSeconds": 600},
            expected.data,
            "trunk-composition-noop-service-001",
        ))
        self.assertTrue(response.ok, response.error)
        self.assertEqual(response.operation_handle["state"], "succeeded")
        self.assertEqual(response.data["state"], "no-op")
        self.assertIn("check", response.data["completedSteps"])
        self.assertEqual(response.data["commit"], before)
        self.assertEqual(git(local, "rev-parse", "refs/heads/main"), before)
        self.assertEqual(ctx.store.connection.execute("SELECT COUNT(*) FROM promotions").fetchone()[0], 0)
        check_status, checked = verifier.check(ctx, response.data["receiptId"])
        self.assertEqual((check_status, checked["status"]), ("ok", "valid"))
        window = ctx.store.connection.execute(
            "SELECT state,outcome FROM release_windows",
        ).fetchone()
        self.assertEqual((window["state"], window["outcome"]), ("closed", "success"))

    def test_real_service_scope_none_approval_only_dry_run_uses_nullable_upstream_fence(self):
        ctx, local = self.prepare(no_op=True, local_bare=True, scope="none", approvals=1)
        service = self.make_trunk_service(ctx, local, "trunk-composition-approval-service")
        expected = service.call(Request("authority.fence.get", {"trunkBatch": "trunk-batch"}))
        self.assertTrue(expected.ok, expected.error)
        self.assertIsNone(expected.data["expectedUpstreamTargetObjectId"])
        before = expected.data["expectedLocalTargetObjectId"]
        response = service.submit(Request(
            "release.execute",
            {"releaseMode": "dry-run", "trunkBatch": "trunk-batch", "leaseSeconds": 600},
            expected.data,
            "trunk-composition-approval-service-001",
        ))
        self.assertTrue(response.ok, response.error)
        self.assertEqual(response.data["state"], "awaiting-approvals")
        self.assertEqual(response.data["releaseMode"], "dry-run")
        self.assertEqual(response.data["completedSteps"], ["freeze-inputs", "build-candidate", "plan"])
        self.assertEqual(response.data["commit"], before)
        self.assertEqual(git(local, "rev-parse", "refs/heads/main"), before)
        self.assertEqual(ctx.store.connection.execute("SELECT COUNT(*) FROM receipts").fetchone()[0], 0)
        self.assertEqual(ctx.store.connection.execute("SELECT COUNT(*) FROM promotions").fetchone()[0], 0)
        plan = ctx.store.connection.execute(
            "SELECT record FROM plans WHERE id=?", (response.data["planId"],),
        ).fetchone()
        self.assertEqual(json.loads(plan["record"])["kind"], "approval-plan")


if __name__ == "__main__":
    unittest.main()
