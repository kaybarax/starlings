import hashlib
import json
import unittest
from pathlib import Path
from unittest.mock import patch

from starlings import audit, gitops, promotion, release_windows, runner, signer, trunk_candidates, verifier
from starlings.batches import Failure
from starlings.contracts import Approval
from starlings import upstream
from starlings.policy import render
from fixtures import git
from test_trunk_candidates import TrunkCandidateFlowTests as _TrunkCandidateFlowTests

_FLOW_FIXTURE = _TrunkCandidateFlowTests
del _TrunkCandidateFlowTests


class TrunkPromotionTests(unittest.TestCase):
    """Unit fixtures exercise protected host Git/SQLite boundaries only."""

    def setUp(self):
        self.fixture = _FLOW_FIXTURE()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

    def prepare(self, *, mode="publish", hook=None, no_op=False, scope="none", local_bare=False):
        lane_tips = (("lane-a", self.fixture.base),) if no_op else (("lane-a", self.fixture.tip_a),)
        ctx = self.fixture._context(lane_tips, scope=scope, approvals=1 if scope == "none" else 0)
        if hook is not None:
            ctx.hook = hook
        local_authority = ctx.root / "authority.git"
        git(self.fixture.mirror.root, "clone", "--mirror", str(self.fixture.mirror.upstream), str(local_authority))
        with ctx.store.transaction() as tx:
            tx.execute("UPDATE batches SET authority=? WHERE name='trunk-batch'", (str(local_authority),))
            tx.execute("UPDATE trusted_policies SET authority=? WHERE authority=?",
                       (str(local_authority), str(self.fixture.mirror.upstream)))
        if local_bare:
            batch = ctx.store.connection.execute("SELECT * FROM batches WHERE name='trunk-batch'").fetchone()
            policy = json.loads(batch["policy"])
            policy["authority"] = {"mode": "local-bare"}
            policy_source = render(policy).encode("utf-8")
            digest = hashlib.sha256(policy_source).hexdigest()
            policy_path = ctx.root / "policy" / f"{digest}.toml"
            policy_path.write_bytes(policy_source)
            policy_path.chmod(0o600)
            with ctx.store.transaction() as tx:
                tx.execute("UPDATE batches SET policy_digest=?,policy=? WHERE name='trunk-batch'",
                           (digest, json.dumps(policy, sort_keys=True)))
                tx.execute("UPDATE trusted_policies SET digest=? WHERE authority=?",
                           (digest, str(local_authority)))
        audit_scope = audit.scope(ctx.store, method="release.execute", operation_id="trunk-release-op", correlation_id="trunk-release-corr")
        audit_scope.__enter__()
        self.addCleanup(audit_scope.__exit__, None, None, None)
        target = "refs/heads/main"
        resource = f"target:{local_authority}:{target}"
        window = release_windows.begin(
            ctx.store, str(local_authority), target, operation_id="trunk-release-op",
            correlation_id="trunk-release-corr", request_digest=hashlib.sha256(b"trunk-release-op").hexdigest(),
            protected_targets=(resource,), seconds=600,
        )
        ctx.store.acquire(resource, "trunk-release-op", 600)
        permit = release_windows.issue_write_permit(ctx.store, window["id"], window["_lease"])
        target_lease = {"resource": resource, "owner": "trunk-release-op", "token": None,
                        "expires": ctx.store.clock() + 600, "taken_over": False, "_release_permit": permit}
        lease_row = ctx.store.connection.execute("SELECT token,expires FROM leases WHERE resource=?", (resource,)).fetchone()
        target_lease["token"], target_lease["expires"] = lease_row["token"], lease_row["expires"]
        trunk_candidates.freeze_inputs(ctx, "trunk-batch", window["id"], release_permit=permit)
        output, _ = trunk_candidates.build(
            ctx, ctx.store.connection.execute("SELECT id FROM trunk_candidate_inputs WHERE window_id=?", (window["id"],)).fetchone()[0],
            release_permit=permit,
        )
        _, plan_result = verifier.plan(ctx, "trunk-batch", "release", release_permit=permit)
        plan_id = plan_result["plan_id"]
        plan_row = promotion.load_plan(ctx.store.connection, plan_id)
        now = ctx.store.clock()
        approvals = []
        if scope == "none":
            approval = Approval(plan_id, plan_row["candidate_id"], "independent:reviewer", None, now, now + 3600)
            ctx.store.connection.execute(
                "INSERT INTO approvals(id,plan_id,candidate_id,by_identity,review,granted_at,expires_at,revoked_at,record,identity_kind) "
                "VALUES (?,?,?,?,?,?,?,NULL,?,'trusted-principal')",
                (approval.id, plan_id, plan_row["candidate_id"], approval.by, approval.review,
                 approval.granted_at, approval.expires_at, json.dumps(approval.to_dict(), sort_keys=True)),
            )
            approvals = [{"approval_id": approval.id, "candidate_id": approval.candidate_id,
                          "by": approval.by, "review": approval.review, "granted_at": approval.granted_at,
                          "expires_at": approval.expires_at, "revoked_at": None, "record": approval.to_dict()}]
        plan_row = promotion.load_plan(ctx.store.connection, plan_id)
        policy_digest = json.loads(plan_row["record"])["policy_digest"]
        release_windows.freeze_inputs(ctx.store, window["id"], {
            "schema": 1, "authority": str(local_authority), "target": "refs/heads/main",
            "mode": mode, "candidate": json.loads(plan_row["candidate"]),
            "plan": {"id": plan_id, "record": json.loads(plan_row["record"]), "policy": json.loads(plan_row["policy"])},
            "policy": {"digest": policy_digest}, "approvals": approvals,
            "refs": {"candidate_ref": output.candidate_ref, "authority": {"refs/heads/main": self.fixture.base}},
        })
        return ctx, window, permit, target_lease, plan_id, plan_row, output

    def test_mirror_landing_refuses_without_frozen_publish_mode_before_intent_or_write(self):
        ctx, _, permit, _, plan_id, _, output = self.prepare(mode="promote")
        before = gitops.resolve(self.fixture.mirror.upstream, "refs/heads/main")
        with self.assertRaises(Failure) as raised:
            promotion.promote(ctx, plan_id, None, _release_permit=permit, _trunk_provider=True)
        self.assertEqual(raised.exception.code, "publish-mode-required")
        self.assertEqual(gitops.resolve(self.fixture.mirror.upstream, "refs/heads/main"), before)
        self.assertEqual(ctx.store.connection.execute("SELECT COUNT(*) FROM promotions").fetchone()[0], 0)
        self.assertFalse(output.no_op)

    def test_crash_after_local_cas_keeps_mirror_promotion_in_flight_for_recovery(self):
        def crash(point, facts):
            if point == "after-write":
                raise RuntimeError("fixture crash after local trunk CAS")

        ctx, _, permit, target_lease, plan_id, _, output = self.prepare(hook=crash)
        with self.assertRaisesRegex(RuntimeError, "fixture crash"):
            promotion.promote(ctx, plan_id, None, _release_permit=permit, _trunk_provider=True)
        row = ctx.store.connection.execute("SELECT * FROM promotions WHERE plan_id=?", (plan_id,)).fetchone()
        self.assertEqual(row["state"], "intent")
        self.assertEqual(gitops.resolve(Path(row["repository"]), row["target"]), row["new"])
        self.assertEqual(gitops.resolve(self.fixture.mirror.upstream, "refs/heads/main"), row["old"])
        action = promotion.reconcile_target(ctx, target_lease, row["repository"], row["target"])
        self.assertEqual(action[0]["state"], "provider-pending")
        self.assertEqual(ctx.store.connection.execute("SELECT state FROM promotions WHERE id=?", (row["id"],)).fetchone()[0], "intent")

    def test_provider_candidate_confirmation_completes_one_trunk_promotion(self):
        ctx, _, permit, _, plan_id, plan_row, output = self.prepare()
        status, result = promotion.promote(ctx, plan_id, None, _release_permit=permit, _trunk_provider=True)
        self.assertEqual(status, "ok")
        self.assertEqual(result["state"], "landed")
        self.assertEqual(gitops.resolve(self.fixture.mirror.upstream, "refs/heads/main"), json.loads(plan_row["candidate"])["commit"])
        row = ctx.store.connection.execute("SELECT * FROM promotions WHERE id=?", (result["promotion_id"],)).fetchone()
        self.assertEqual(row["state"], "landed")
        journal = ctx.store.connection.execute("SELECT * FROM authority_journal WHERE operation='trunk-provider'").fetchone()
        self.assertEqual(journal["state"], "complete")
        proof = json.loads(bytes.fromhex(json.loads(journal["details"])["proofBytes"]))
        self.assertEqual(proof["promotionId"], row["id"])
        self.assertEqual(proof["trunkCandidateId"], output.id)

    def test_local_bare_lands_after_local_cas_without_provider_phase(self):
        ctx, _, permit, _, plan_id, plan_row, _ = self.prepare(mode="promote", local_bare=True)
        status, result = promotion.promote(ctx, plan_id, None, _release_permit=permit)
        self.assertEqual(status, "ok")
        self.assertEqual(result["state"], "landed")
        self.assertEqual(gitops.resolve(Path(result["repository"]), result["target"]), json.loads(plan_row["candidate"])["commit"])
        self.assertEqual(gitops.resolve(self.fixture.mirror.upstream, "refs/heads/main"), json.loads(plan_row["candidate"])["base"])
        self.assertEqual(ctx.store.connection.execute("SELECT COUNT(*) FROM authority_journal WHERE operation='trunk-provider'").fetchone()[0], 0)

    def test_signed_ci_receipt_gates_trunk_provider_promotion(self):
        ctx, _, permit, _, plan_id, plan_row, _ = self.prepare(scope="full")
        signer.init(ctx.root)
        run_status, run_result = runner.run(ctx, plan_id)
        self.assertEqual(run_status, "ok")
        receipt_id = run_result["receipt_id"]
        status, check_result = verifier.check(ctx, receipt_id)
        self.assertEqual(status, "ok")
        self.assertEqual(check_result["status"], "valid")
        status, result = promotion.promote(ctx, plan_id, receipt_id, _release_permit=permit, _trunk_provider=True)
        self.assertEqual(status, "ok")
        self.assertEqual(result["state"], "landed")
        row = ctx.store.connection.execute("SELECT * FROM promotions WHERE id=?", (result["promotion_id"],)).fetchone()
        self.assertEqual(row["proof_kind"], "ci-receipt")
        self.assertEqual(row["proof_id"], receipt_id)
        self.assertEqual(gitops.resolve(Path(row["repository"]), row["target"]), json.loads(plan_row["candidate"])["commit"])

    def test_recovery_completes_only_after_exact_provider_confirmation(self):
        ctx, _, permit, target_lease, plan_id, _, _ = self.prepare()
        ctx.store.connection.execute(
            "CREATE TEMP TRIGGER stop_promotion_finalize BEFORE UPDATE OF state ON promotions "
            "WHEN NEW.state='landed' BEGIN SELECT RAISE(ABORT,'fixture finalization interruption'); END"
        )
        with self.assertRaisesRegex(Exception, "fixture finalization interruption"):
            promotion.promote(ctx, plan_id, None, _release_permit=permit, _trunk_provider=True)
        row = ctx.store.connection.execute("SELECT * FROM promotions WHERE plan_id=?", (plan_id,)).fetchone()
        self.assertEqual(row["state"], "intent")
        self.assertEqual(ctx.store.connection.execute("SELECT state FROM authority_journal WHERE operation='trunk-provider'").fetchone()[0], "complete")
        ctx.store.connection.execute("DROP TRIGGER stop_promotion_finalize")
        actions = promotion.reconcile_target(ctx, target_lease, row["repository"], row["target"])
        self.assertEqual(actions[0]["state"], "landed")
        self.assertTrue(actions[0]["provider_confirmed"])
        self.assertEqual(ctx.store.connection.execute("SELECT state FROM promotions WHERE id=?", (row["id"],)).fetchone()[0], "landed")

    def test_lost_provider_readback_parks_and_retry_does_not_replay(self):
        ctx, _, permit, _, plan_id, _, _ = self.prepare()
        original_readback, original_run = upstream._trunk_provider_readback, upstream.run
        reads, pushes = [], []

        def uncertain_readback(authority, url, ref):
            reads.append(ref)
            if len(reads) == 3:
                raise Failure("failed", "provider-readback", "fixture lost provider readback")
            return original_readback(authority, url, ref)

        def count_push(*args, **kwargs):
            if len(args) > 1 and args[1] == "push":
                pushes.append(args)
            return original_run(*args, **kwargs)

        with patch.object(upstream, "_trunk_provider_readback", side_effect=uncertain_readback), patch.object(upstream, "run", side_effect=count_push):
            with self.assertRaises(Failure) as raised:
                promotion.promote(ctx, plan_id, None, _release_permit=permit, _trunk_provider=True)
            self.assertEqual(raised.exception.code, "provider-landing-ambiguous")
            row = ctx.store.connection.execute("SELECT * FROM promotions WHERE plan_id=?", (plan_id,)).fetchone()
            self.assertEqual(row["state"], "ambiguous")
            with self.assertRaises(Failure) as retry:
                promotion.promote(ctx, plan_id, None, _release_permit=permit, _trunk_provider=True)
            self.assertEqual(retry.exception.code, "ambiguous-landing")
        self.assertEqual(len(pushes), 1)

    def test_noop_has_no_promotion_or_trunk_write(self):
        ctx, _, permit, _, plan_id, _, output = self.prepare(no_op=True)
        before = gitops.resolve(self.fixture.mirror.upstream, "refs/heads/main")
        self.assertTrue(output.no_op)
        status, result = promotion.promote(ctx, plan_id, None, _release_permit=permit, _trunk_provider=True)
        self.assertEqual(status, "ok")
        self.assertTrue(result["no_op"])
        self.assertFalse(result["written"])
        self.assertEqual(gitops.resolve(self.fixture.mirror.upstream, "refs/heads/main"), before)
        self.assertEqual(ctx.store.connection.execute("SELECT COUNT(*) FROM promotions").fetchone()[0], 0)

    def test_uncomposed_call_cannot_land_trunk(self):
        ctx, _, _, _, plan_id, _, _ = self.prepare()
        with self.assertRaises(Failure) as raised:
            promotion.promote(ctx, plan_id, None, _trunk_provider=True)
        self.assertEqual(raised.exception.code, "release-permit")
        self.assertEqual(ctx.store.connection.execute("SELECT COUNT(*) FROM promotions").fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main()
