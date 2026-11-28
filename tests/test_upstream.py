import stat
import subprocess
import shutil
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

from fixtures import Mirror, git, mirror_policy
import test_verifier as tv
from starlings import batches, promotion, provenance, runner, signer, upstream, verifier
from starlings.policy import PolicyError, parse, preset, render, validate


class MirrorCase(unittest.TestCase):
    def make(self, **options):
        mirror = Mirror(**options)
        self.addCleanup(mirror.close)
        return mirror

    def call(self, m, function, *args, expected="ok", hook=None, **kwargs):
        with m.context(hook=hook) as ctx:
            try:
                outcome = function(ctx, *args, **kwargs)
            except batches.Failure as exc:
                outcome = (exc.status, exc)
        return tv.ok(self, outcome, expected)

    def sync(self, m, expected="ok"):
        return self.call(m, upstream.sync, expected=expected)

    def ready(self, m):
        self.sync(m)
        self.call(m, verifier.trust, str(m.authority), m.head("dev"), "review:policy")
        with m.context() as ctx:
            signer.init(ctx.root)

    def land(self, m, batch="r1"):
        """Plan, run and promote the release of the synced heads; the authority is then ahead of the upstream."""
        self.call(m, batches.prepare, batch, ["release"], str(m.authority))
        plan = self.call(m, verifier.plan, batch, "release")
        run = self.call(m, runner.run, plan["plan_id"])
        landed = self.call(m, promotion.promote, plan["plan_id"], run["receipt_id"])
        self.assertEqual(m.head("main", m.authority), plan["candidate"]["commit"])
        return plan, run, landed

    def promoted(self, m):
        m.commit({"feature.txt": "one\n"})
        self.ready(m)
        return self.land(m)


class SyncTests(MirrorCase):
    def test_enrolled_sync_parks_unexplained_upstream_head_and_stays_parked_after_rewind(self):
        m = self.make()
        self.sync(m)
        original = m.head("dev", m.authority)
        with m.context() as ctx:
            provenance.set_active_baseline(
                ctx.store, m.authority, str(m.authority), "refs/heads/dev", original,
                expected_version=0, expected_record_id=None,
            )
        unexplained = m.commit({"out-of-band.txt": "external\n"}, branch="dev")
        refused = self.sync(m, "blocked")
        self.assertEqual(refused.code, "provenance-unexplained")
        self.assertEqual(m.head("dev", m.authority), original)
        with m.context() as ctx:
            park = provenance.active_park(ctx.store, str(m.authority), "refs/heads/dev")
            self.assertEqual((park["expected_head"], park["observed_head"]), (original, unexplained))
        git(m.upstream, "update-ref", "refs/heads/dev", original, unexplained)
        repeated = self.sync(m, "blocked")
        self.assertEqual(repeated.code, "provenance-parked")
        self.assertEqual(m.head("dev", m.authority), original)

    def test_enrolled_release_sync_parks_unexplained_release_before_branch_update(self):
        m = self.make()
        self.sync(m)
        original = m.head("main", m.authority)
        with m.context() as ctx:
            provenance.set_active_baseline(
                ctx.store, m.authority, str(m.authority), "refs/heads/main", original,
                expected_version=0, expected_record_id=None,
            )
        unexplained = m.commit({"out-of-band.txt": "external\n"}, branch="main")
        refused = self.sync(m, "blocked")
        self.assertEqual(refused.code, "provenance-unexplained")
        self.assertEqual(m.head("main", m.authority), original)
        with m.context() as ctx:
            park = provenance.active_park(ctx.store, str(m.authority), "refs/heads/main")
            self.assertEqual((park["expected_head"], park["observed_head"]), (original, unexplained))

    def test_enrolled_sync_parks_unexplained_local_head_before_refresh(self):
        m = self.make()
        self.sync(m)
        original = m.head("dev", m.authority)
        with m.context() as ctx:
            provenance.set_active_baseline(
                ctx.store, m.authority, str(m.authority), "refs/heads/dev", original,
                expected_version=0, expected_record_id=None,
            )
        unexplained = git(m.authority, "commit-tree", f"{original}^{{tree}}", "-p", original, "-m", "local out-of-band")
        git(m.authority, "update-ref", "refs/heads/dev", unexplained, original)
        refused = self.sync(m, "blocked")
        self.assertEqual(refused.code, "provenance-unexplained")
        self.assertEqual(m.head("dev", m.authority), unexplained)
        with m.context() as ctx:
            park = provenance.active_park(ctx.store, str(m.authority), "refs/heads/dev")
            self.assertEqual((park["expected_head"], park["observed_head"]), (original, unexplained))

    def test_recorded_release_history_accepts_linked_staging_receipt_and_promotion(self):
        m = self.make()
        self.ready(m)
        initial_release = m.head("main", m.authority)
        initial_staging = m.head("dev", m.authority)
        with m.context() as ctx:
            provenance.set_active_baseline(
                ctx.store, m.authority, str(m.authority), "refs/heads/main", initial_release,
                expected_version=0, expected_record_id=None,
            )
            provenance.set_active_baseline(
                ctx.store, m.authority, str(m.authority), "refs/heads/dev", initial_staging,
                expected_version=0, expected_record_id=None,
            )
        self.call(m, batches.prepare, "stage-one", ["ledger"], str(m.authority))
        assigned = self.call(m, batches.assign, "stage-one", "change", "ledger", "worker-a", [])
        worktree = Path(assigned["worktree"])
        (worktree / "ledger.txt").write_text("total = 1\n")
        git(worktree, "add", "ledger.txt")
        git(worktree, "commit", "--quiet", "-m", "stage one")
        staged_tip = git(worktree, "rev-parse", "HEAD")
        self.call(m, batches.handoff, "stage-one", "change", staged_tip, "review:stage-one", [])
        self.call(m, batches.assemble, "stage-one", "ledger")
        self.call(m, batches.freeze, "stage-one", "ledger")
        staged = self.call(m, batches.stage, "stage-one", ["ledger"])
        self.assertEqual(staged["staging_head"], staged["candidates"][0]["commit"])
        git(m.authority, "push", str(m.upstream), "refs/heads/dev:refs/heads/dev")
        self.sync(m)
        plan, run, landed = self.land(m)
        self.assertEqual(landed["promotion"]["new"], plan["candidate"]["commit"])
        next_policy = parse(m.policy)
        next_policy["limits"]["timeout_seconds"] += 1
        next_policy_source = render(next_policy)
        self.call(m, batches.prepare, "stage-two", ["ledger"], str(m.authority), source=m.policy.encode("utf-8"))
        assigned = self.call(m, batches.assign, "stage-two", "policy-change", "ledger", "worker-b", [])
        worktree = Path(assigned["worktree"])
        (worktree / "starlings.toml").write_text(next_policy_source)
        git(worktree, "add", "starlings.toml")
        git(worktree, "commit", "--quiet", "-m", "stage trusted policy update")
        policy_commit = git(worktree, "rev-parse", "HEAD")
        self.call(m, batches.handoff, "stage-two", "policy-change", policy_commit, "review:stage-two", [])
        self.call(m, batches.assemble, "stage-two", "ledger")
        self.call(m, batches.freeze, "stage-two", "ledger")
        self.call(m, batches.stage, "stage-two", ["ledger"])
        git(m.authority, "push", str(m.upstream), "refs/heads/dev:refs/heads/dev")
        (m.project / "starlings.toml").write_text(next_policy_source)
        self.call(
            m, verifier.trust, str(m.authority), policy_commit, "review:policy-rotation",
            supersedes=plan["policy_digest"],
        )
        alternate = m.state / "alternate-signer"
        alternate.mkdir(mode=0o700)
        rotated = signer.init(alternate)
        shutil.copyfile(rotated["allowed_signers"], m.state / "signer-references" / "allowed_signers")
        shutil.copyfile(rotated["public_key"], m.state / "signer-references" / "verifier.pub")
        with m.context() as ctx:
            policy = upstream.governing(ctx, m.authority)
            remote_release, remote_staging = upstream.heads(m.authority, policy)
            provenance_status = {}
            upstream.verify_enrolled_heads(
                ctx, m.authority, policy,
                {"main": m.head("main", m.authority), "dev": m.head("dev", m.authority)},
                {"main": remote_release, "dev": remote_staging}, provenance_status,
            )
            self.assertEqual(provenance_status["provenance"]["main"]["status"], "verified")
            self.assertEqual(provenance_status["provenance"]["dev"]["status"], "verified")
        blocked = self.sync(m, "blocked")
        self.assertEqual(blocked.code, "release-ahead")
        with m.context() as ctx:
            self.assertIsNone(provenance.active_park(ctx.store, str(m.authority), "refs/heads/main"))
        self.assertEqual(run["receipt_id"], landed["promotion"]["receipt_id"])

    def test_recorded_publish_staging_is_exact_bridge_from_enrolled_dev_baseline(self):
        m = self.make()
        m.commit({"feature.txt": "one\n"})
        self.ready(m)
        initial_staging = m.head("dev", m.authority)
        with m.context() as ctx:
            provenance.set_active_baseline(
                ctx.store, m.authority, str(m.authority), "refs/heads/dev", initial_staging,
                expected_version=0, expected_record_id=None,
            )
        self.land(m)
        with m.context() as ctx:
            self.assertEqual(upstream.publish(ctx, str(m.authority))[0], "ok")
        published = m.head("dev")
        self.assertEqual(published, m.head("main"))
        with m.context() as ctx:
            result = provenance.verify_staged_history(
                ctx.store, m.authority, str(m.authority), "refs/heads/dev",
                published, required=True, ctx=ctx,
            )
        self.assertEqual(result["status"], "verified")

    def stage_for_publication(self, m, number, *, push=True):
        batch = f"stage-{number}"
        self.call(m, batches.prepare, batch, ["ledger"], str(m.authority))
        assigned = self.call(m, batches.assign, batch, "change", "ledger", "worker-a", [])
        worktree = Path(assigned["worktree"])
        (worktree / "ledger.txt").write_text(f"total = {number}\n")
        git(worktree, "add", "ledger.txt")
        git(worktree, "commit", "--quiet", "-m", f"stage change {number}")
        tip = git(worktree, "rev-parse", "HEAD")
        self.call(m, batches.handoff, batch, "change", tip, f"review:{batch}", [])
        self.call(m, batches.assemble, batch, "ledger")
        self.call(m, batches.freeze, batch, "ledger")
        staged = self.call(m, batches.stage, batch, ["ledger"])["staging_head"]
        if push:
            git(m.authority, "push", str(m.upstream), "refs/heads/dev:refs/heads/dev")
            self.sync(m)
        return staged

    def enroll(self, m, *branches):
        with m.context() as ctx:
            for branch in branches:
                provenance.set_active_baseline(
                    ctx.store, m.authority, str(m.authority), f"refs/heads/{branch}",
                    m.head(branch, m.authority), expected_version=0, expected_record_id=None,
                )

    def check_publication_rounds(self, m, rounds, initial_steps):
        for number in range(1, rounds + 1):
            staging = self.stage_for_publication(m, number) if number > 1 or initial_steps else m.head("dev")
            release = m.head("main")
            plan, _, _ = self.land(m, f"release-{number}")
            self.assertEqual(plan["candidate"]["parents"], [release, staging])
            published = self.call(m, upstream.publish, str(m.authority))
            self.assertTrue(published["published"])
            self.assertEqual(m.head("main"), m.head("dev"))
            status = self.sync(m)["provenance"]
            expected_steps = initial_steps + 2 * number - 1
            self.assertEqual(status["dev"]["upstream"]["transitions"], expected_steps)
            self.assertEqual(status["dev"]["authority"]["transitions"], expected_steps)
            with m.context() as ctx:
                result = provenance.verify_staged_history(
                    ctx.store, m.authority, str(m.authority), "refs/heads/dev",
                    m.head("dev"), required=True, ctx=ctx,
                )
            self.assertEqual(result["transitions"], expected_steps)

    def test_published_staging_walk_uses_journalled_staging_parent_even_with_shared_baseline(self):
        m = self.make()
        self.ready(m)
        self.assertEqual(m.head("main"), m.head("dev"))
        self.enroll(m, "main", "dev")
        self.check_publication_rounds(m, rounds=3, initial_steps=1)
        with m.context() as ctx, patch.object(
            provenance, "verify_landed_release_edge", wraps=provenance.verify_landed_release_edge,
        ) as edge:
            release = provenance.verify_release_history(
                ctx, m.authority, str(m.authority), "refs/heads/main",
                m.head("main"), required=True,
            )
        self.assertEqual(release["transitions"], 3)
        self.assertEqual(edge.call_count, 3)

    def test_published_staging_walk_across_three_releases_with_only_dev_enrolled(self):
        m = self.make()
        self.ready(m)
        self.stage_for_publication(m, 99)
        self.enroll(m, "dev")
        self.check_publication_rounds(m, rounds=3, initial_steps=0)
        self.assertEqual(self.sync(m)["provenance"]["main"]["status"], "unsupported")

    def test_published_staging_rejects_cross_authority_plan_evidence(self):
        m = self.make()
        self.ready(m)
        self.enroll(m, "dev")
        self.stage_for_publication(m, 1)
        plan, _, _ = self.land(m)
        self.call(m, upstream.publish, str(m.authority))
        with m.context() as ctx:
            ctx.store.connection.execute(
                "UPDATE plans SET authority=? WHERE id=?", ("different-authority", plan["plan_id"]),
            )
        refused = self.sync(m, "blocked")
        self.assertEqual(refused.code, "provenance-unexplained")
        with m.context() as ctx:
            park = provenance.active_park(ctx.store, str(m.authority), "refs/heads/dev")
        self.assertEqual(park["observed_head"], m.head("dev"))

    def test_enrolled_publish_preserves_newer_local_staging_without_a_remote_write(self):
        m = self.make()
        self.ready(m)
        self.enroll(m, "dev")
        prior_release = m.head("main")
        prior_staging = self.stage_for_publication(m, 1)
        plan, _, _ = self.land(m)
        newer_staging = self.stage_for_publication(m, 2, push=False)

        refused = self.call(m, upstream.publish, str(m.authority), expected="blocked")
        self.assertEqual(refused.code, "staging-ahead")
        self.assertEqual((m.head("main"), m.head("dev")), (prior_release, prior_staging))
        self.assertEqual(m.head("main", m.authority), plan["candidate"]["commit"])
        self.assertEqual(m.head("dev", m.authority), newer_staging)
        with m.context() as ctx:
            self.assertIsNone(provenance.active_park(ctx.store, str(m.authority), "refs/heads/dev"))
            self.assertIsNone(ctx.store.connection.execute(
                "SELECT id FROM authority_journal WHERE operation='publish'",
            ).fetchone())

    def test_enrolled_publish_keeps_local_ref_that_moves_after_push(self):
        m = self.make()
        self.ready(m)
        self.enroll(m, "dev")
        staging = self.stage_for_publication(m, 1)
        plan, _, _ = self.land(m)
        moved = git(m.authority, "commit-tree", f"{staging}^{{tree}}", "-p", staging, "-m", "local out-of-band")

        def move_local(point, _):
            if point == "after-push":
                git(m.authority, "update-ref", "refs/heads/dev", moved, staging)

        refused = self.call(m, upstream.publish, str(m.authority), expected="stale", hook=move_local)
        self.assertEqual(refused.code, "stale")
        self.assertEqual(m.head("dev", m.authority), moved)
        self.assertEqual(m.head("dev"), plan["candidate"]["commit"])

    def test_published_staging_uses_recorded_signer_after_current_allowlist_removal(self):
        m = self.make()
        self.ready(m)
        self.enroll(m, "dev")
        self.stage_for_publication(m, 1)
        _, run, _ = self.land(m)
        self.call(m, upstream.publish, str(m.authority))
        accepted_fingerprint = signer.fingerprint(m.state)
        (m.state / "signer-references" / "allowed_signers").unlink()
        self.assertEqual(signer.fingerprint(m.state), accepted_fingerprint)
        with m.context() as ctx:
            fresh_status, _ = verifier.assess(ctx, run["receipt_id"])
        self.assertEqual(fresh_status, "invalid")
        self.assertEqual(self.sync(m)["provenance"]["dev"]["upstream"]["transitions"], 2)

    def test_published_staging_requires_one_exact_completed_journal(self):
        m = self.make()
        self.ready(m)
        self.enroll(m, "dev")
        self.stage_for_publication(m, 1)
        self.land(m)
        self.call(m, upstream.publish, str(m.authority))
        with m.context() as ctx:
            ctx.store.connection.execute(
                "INSERT INTO authority_journal(id, operation, state, details, created, updated) "
                "SELECT 'duplicate-publication', operation, state, details, created, updated "
                "FROM authority_journal WHERE operation='publish' AND state='complete'",
            )
        refused = self.sync(m, "blocked")
        self.assertEqual(refused.code, "provenance-unexplained")
        with m.context() as ctx:
            park = provenance.active_park(ctx.store, str(m.authority), "refs/heads/dev")
        self.assertEqual(park["observed_head"], m.head("dev"))

    def interrupt_staging_publication(self, m):
        self.ready(m)
        self.enroll(m, "main", "dev")
        staging = self.stage_for_publication(m, 1)
        plan, _, _ = self.land(m)

        def interrupt(point, _):
            if point == "after-push":
                raise RuntimeError("interrupted after publication push")

        with m.context(hook=interrupt) as ctx, self.assertRaisesRegex(RuntimeError, "interrupted after publication push"):
            upstream.publish(ctx, str(m.authority))
        commit = plan["candidate"]["commit"]
        self.assertEqual((m.head("main"), m.head("dev"), m.head("dev", m.authority)), (commit, commit, staging))
        return staging, commit

    def test_enrolled_sync_leaves_exact_incomplete_publication_for_publish_recovery(self):
        m = self.make()
        staging, commit = self.interrupt_staging_publication(m)
        refused = self.sync(m, "blocked")
        self.assertEqual(refused.code, "publish-recovery")
        self.assertEqual(m.head("dev", m.authority), staging)
        with m.context() as ctx:
            self.assertIsNone(provenance.active_park(ctx.store, str(m.authority), "refs/heads/dev"))
        recovered = self.call(m, upstream.publish, str(m.authority))
        self.assertTrue(recovered["recovered"])
        self.assertFalse(recovered["published"])
        self.assertEqual(m.head("dev", m.authority), commit)
        self.assertEqual(self.sync(m)["provenance"]["dev"]["upstream"]["transitions"], 2)

    def test_enrolled_sync_parks_unexplained_head_despite_incomplete_publish_intent(self):
        m = self.make()
        staging, _ = self.interrupt_staging_publication(m)
        unrelated = m.commit({"out-of-band.txt": "external\n"}, branch="dev")
        refused = self.sync(m, "blocked")
        self.assertEqual(refused.code, "provenance-unexplained")
        self.assertEqual(m.head("dev", m.authority), staging)
        with m.context() as ctx:
            park = provenance.active_park(ctx.store, str(m.authority), "refs/heads/dev")
        self.assertEqual(park["observed_head"], unrelated)

    def test_published_staging_uses_approval_at_landing_and_requires_retained_receipt(self):
        m = self.make(approvals=1)
        self.ready(m)
        self.enroll(m, "dev")
        self.stage_for_publication(m, 1)
        self.call(m, batches.prepare, "approved-release", ["release"], str(m.authority))
        plan = self.call(m, verifier.plan, "approved-release", "release")
        grant = self.call(m, promotion.approve, plan["plan_id"], "reviewer", 86400, "review:release")
        run = self.call(m, runner.run, plan["plan_id"])
        self.call(m, promotion.promote, plan["plan_id"], run["receipt_id"])
        self.call(m, upstream.publish, str(m.authority))
        self.call(m, promotion.revoke, grant["approval_id"])
        self.assertEqual(self.sync(m)["provenance"]["dev"]["upstream"]["transitions"], 2)
        retained = m.state / run["receipt"]["artifacts"][0][0]
        retained.unlink()
        refused = self.sync(m, "blocked")
        self.assertEqual(refused.code, "provenance-unexplained")

    def test_release_commit_copied_to_dev_without_publish_staging_is_parked(self):
        m = self.make(publish_staging=False)
        m.commit({"feature.txt": "one\n"})
        self.ready(m)
        initial_release, initial_staging = m.head("main", m.authority), m.head("dev", m.authority)
        with m.context() as ctx:
            provenance.set_active_baseline(
                ctx.store, m.authority, str(m.authority), "refs/heads/main", initial_release,
                expected_version=0, expected_record_id=None,
            )
            provenance.set_active_baseline(
                ctx.store, m.authority, str(m.authority), "refs/heads/dev", initial_staging,
                expected_version=0, expected_record_id=None,
            )
        self.land(m)
        with m.context() as ctx:
            self.assertEqual(upstream.publish(ctx, str(m.authority))[0], "ok")
        release_commit = m.head("main")
        git(m.upstream, "update-ref", "refs/heads/dev", release_commit, initial_staging)
        refused = self.sync(m, "blocked")
        self.assertEqual(refused.code, "provenance-unexplained")
        with m.context() as ctx:
            self.assertEqual(
                provenance.active_park(ctx.store, str(m.authority), "refs/heads/dev")["observed_head"],
                release_commit,
            )

    def test_policy_changed_before_target_lease_is_rejected(self):
        m = self.make()
        original = upstream.target_leases

        @contextmanager
        def changed_policy(ctx, authority, policy, owner, seconds, result):
            (m.project / "starlings.toml").write_text(mirror_policy(m.upstream, publish_staging=False))
            with original(ctx, authority, policy, owner, seconds, result) as held:
                yield held

        with patch.object(upstream, "target_leases", changed_policy):
            refused = self.sync(m, "stale")
        self.assertEqual(refused.code, "policy-changed")
        self.assertIsNone(m.head("main", m.authority))
        self.assertIsNone(m.head("dev", m.authority))

    def test_sync_creates_and_follows_the_upstream(self):
        m = self.make()
        self.assertFalse(m.authority.exists())
        first = self.sync(m)
        self.assertTrue(first["first_use"])
        self.assertEqual(first["state"], "synced")
        self.assertEqual([item["branch"] for item in first["updated"]], ["main", "dev"])
        self.assertEqual((m.head("main", m.authority), m.head("dev", m.authority)), (m.head("main"), m.head("dev")))
        self.assertEqual(self.sync(m)["updated"], [])
        moved = m.commit({"feature.txt": "one\n"})
        again = self.sync(m)
        self.assertEqual(again["updated"], [{"branch": "dev", "old": first["upstream_heads"]["dev"], "new": moved}])
        self.assertEqual(m.head("dev", m.authority), moved)
        self.assertEqual(git(m.authority, "rev-parse", "refs/upstream/dev"), moved)

    def test_staging_ahead_of_the_upstream_is_refused(self):
        m = self.make()
        self.sync(m)
        before = m.head("dev", m.authority)
        local = git(m.authority, "commit-tree", before + "^{tree}", "-p", before, "-m", "local only")
        git(m.authority, "update-ref", "refs/heads/dev", local, before)
        m.commit({"feature.txt": "one\n"})
        refused = self.sync(m, "blocked")
        self.assertEqual(refused.code, "staging-ahead")
        self.assertIn("starlings authority discard", refused.message)
        self.assertEqual((m.head("dev", m.authority), m.head("main", m.authority)), (local, m.head("main")))

    def test_release_ahead_needs_a_recorded_valid_promotion(self):
        m = self.make()
        self.sync(m)
        before = m.head("main", m.authority)
        stray = git(m.authority, "commit-tree", before + "^{tree}", "-p", before, "-m", "stray")
        git(m.authority, "update-ref", "refs/heads/main", stray, before)
        self.assertEqual(self.sync(m, "blocked").code, "release-ahead")
        self.assertEqual(m.head("main", m.authority), stray)

    def test_unpublished_promotion_is_recognised_until_its_receipt_breaks(self):
        m = self.make()
        plan, run, landed = self.promoted(m)
        state = self.sync(m)
        self.assertEqual(state["state"], "unpublished")
        self.assertEqual(state["unpublished"], {"commit": plan["candidate"]["commit"], "promotion_id": landed["promotion_id"], "plan_id": plan["plan_id"], "receipt_id": run["receipt_id"], "proof_kind": "ci-receipt", "proof_id": run["receipt_id"]})
        self.assertEqual(m.head("main", m.authority), plan["candidate"]["commit"])
        (m.state / "logs" / run["run_id"] / "unit.out").write_text("edited")
        self.assertEqual(self.sync(m, "blocked").code, "release-ahead")

    def test_first_use_reads_the_local_manifest_then_the_trusted_policy_decides(self):
        m = self.make()
        self.ready(m)
        other = m.root / "other.git"
        git(m.root, "clone", "--quiet", "--bare", str(m.upstream), str(other))
        (m.project / "starlings.toml").write_text(mirror_policy(other))
        differing = self.sync(m)
        self.assertEqual(differing["upstream"], str(m.upstream))
        self.assertIn("the trusted policy decides", differing["note"])
        (m.project / "starlings.toml").unlink()
        matching = self.sync(m)
        self.assertEqual(matching["upstream"], str(m.upstream))
        self.assertNotIn("note", matching)

    def test_local_bare_policy_has_no_upstream(self):
        m = self.make()
        policy = preset("release-only")
        from starlings.policy import render
        (m.project / "starlings.toml").write_text(render(policy))
        self.assertEqual(self.sync(m, "blocked").code, "not-mirror")
        self.assertFalse(m.authority.exists())


class PublishTests(MirrorCase):
    def test_publish_pushes_release_and_staging_together(self):
        m = self.make()
        plan, run, landed = self.promoted(m)
        commit = plan["candidate"]["commit"]
        self.assertNotEqual(m.head("main"), commit)
        done = self.call(m, upstream.publish)
        self.assertEqual((done["published"], done["state"], done["receipt_id"]), (True, "published", run["receipt_id"]))
        self.assertEqual(done["refspecs"], [f"{commit}:refs/heads/main", f"{commit}:refs/heads/dev"])
        self.assertEqual((m.head("main"), m.head("dev")), (commit, commit))
        self.assertEqual(m.head("dev", m.authority), commit)
        again = self.call(m, upstream.publish)
        self.assertEqual((again["published"], again["state"]), (False, "up-to-date"))
        self.assertEqual(self.sync(m)["state"], "synced")

    def test_publish_release_only_leaves_upstream_staging(self):
        m = self.make(publish_staging=False)
        plan, _, _ = self.promoted(m)
        staging = m.head("dev")
        done = self.call(m, upstream.publish)
        self.assertEqual(done["refspecs"], [f"{plan['candidate']['commit']}:refs/heads/main"])
        self.assertEqual((m.head("main"), m.head("dev")), (plan["candidate"]["commit"], staging))

    def test_publish_needs_a_trusted_policy_and_a_verified_release(self):
        m = self.make()
        m.commit({"feature.txt": "one\n"})
        self.sync(m)
        self.assertEqual(self.call(m, upstream.publish, expected="blocked").code, "untrusted-policy")
        self.call(m, verifier.trust, str(m.authority), m.head("dev"), "review:policy")
        before = m.head("main", m.authority)
        stray = git(m.authority, "commit-tree", before + "^{tree}", "-p", before, "-p", m.head("dev"), "-m", "stray")
        git(m.authority, "update-ref", "refs/heads/main", stray, before)
        upstream_main = m.head("main")
        self.assertEqual(self.call(m, upstream.publish, expected="blocked").code, "unverified-release")
        self.assertEqual(m.head("main"), upstream_main)

    def test_publish_retry_requires_a_live_minimum_approval(self):
        m = self.make(approvals=1)
        m.commit({"feature.txt": "one\n"})
        self.ready(m)
        self.call(m, batches.prepare, "approved-release", ["release"], str(m.authority))
        plan = self.call(m, verifier.plan, "approved-release", "release")
        approval = self.call(m, promotion.approve, plan["plan_id"], "reviewer", 86400, "review:release")
        run = self.call(m, runner.run, plan["plan_id"])
        self.call(m, verifier.check, run["receipt_id"])
        self.call(m, promotion.promote, plan["plan_id"], run["receipt_id"])
        self.call(m, promotion.revoke, approval["approval_id"])

        refused = self.call(m, upstream.publish, expected="blocked")
        self.assertEqual(refused.code, "unverified-release")
        self.assertNotEqual(m.head("main"), plan["candidate"]["commit"])
        discarded = self.call(m, upstream.discard)
        self.assertEqual(discarded["discarded"][0]["commit"], plan["candidate"]["commit"])

    def test_upstream_moved_after_promotion_is_stale_and_pushes_nothing(self):
        m = self.make()
        plan, _, _ = self.promoted(m)
        moved = m.commit({"late.txt": "late\n"})
        main = m.head("main")
        refused = self.call(m, upstream.publish, expected="stale")
        self.assertEqual(refused.code, "upstream-moved")
        self.assertIn("starlings authority discard", refused.message)
        self.assertEqual((m.head("main"), m.head("dev")), (main, moved))
        self.assertEqual(m.head("main", m.authority), plan["candidate"]["commit"])

    def test_upstream_moving_between_the_reread_and_the_push_is_refused_by_the_upstream(self):
        m = self.make()
        plan, _, _ = self.promoted(m)
        main = m.head("main")
        moved = {}

        def race(point, info):
            if point == "before-push":
                moved["dev"] = m.commit({"late.txt": "late\n"})

        refused = self.call(m, upstream.publish, expected="failed", hook=race)
        self.assertEqual(refused.code, "publish-unconfirmed")
        self.assertEqual((m.head("main"), m.head("dev")), (main, moved["dev"]))

    def test_publish_rejects_a_release_rewind_between_head_read_and_push(self):
        m = self.make()
        old_main = m.head("main")
        m.commit({"release.txt": "advance\n"}, branch="main")
        plan, _, _ = self.promoted(m)
        main = m.head("main")

        def race(point, info):
            if point == "before-push":
                git(m.upstream, "update-ref", "refs/heads/main", old_main, main)

        refused = self.call(m, upstream.publish, expected="failed", hook=race)
        self.assertEqual(refused.code, "publish-unconfirmed")
        self.assertEqual(m.head("main"), old_main)
        self.assertEqual(m.head("main", m.authority), plan["candidate"]["commit"])

    def test_release_only_publish_reports_a_staging_move_after_advertisement(self):
        m = self.make(publish_staging=False)
        plan, _, _ = self.promoted(m)
        dev = m.head("dev")
        moved = {}

        def race(point, info):
            if point == "before-push":
                moved["dev"] = m.commit({"late.txt": "late\n"})

        refused = self.call(m, upstream.publish, expected="failed", hook=race)
        self.assertEqual(refused.code, "publish-unconfirmed")
        self.assertEqual(m.head("main"), plan["candidate"]["commit"])
        self.assertEqual(m.head("dev"), moved["dev"])
        self.assertNotEqual(moved["dev"], dev)
        self.assertEqual(m.head("main", m.authority), plan["candidate"]["commit"])
        with m.context() as ctx:
            self.assertEqual(ctx.store.connection.execute("SELECT state FROM authority_journal WHERE operation = 'publish' ORDER BY created DESC LIMIT 1").fetchone()[0], "ambiguous")
        retry = self.call(m, upstream.publish, expected="stale")
        self.assertEqual(retry.code, "publish-recovery")
        self.assertIn("expected_post", retry.data["expected"])
        self.assertEqual(retry.data["observed"]["upstream_heads"], {"main": m.head("main"), "dev": m.head("dev")})

    def test_publish_retry_reconciles_remote_postcondition_before_up_to_date_return(self):
        m = self.make()
        plan, _, _ = self.promoted(m)

        def crash(point, info):
            if point == "after-push":
                raise RuntimeError("simulated interruption after remote update")

        with m.context(hook=crash) as ctx, self.assertRaisesRegex(RuntimeError, "simulated interruption"):
            upstream.publish(ctx)
        with m.context() as ctx:
            row = ctx.store.connection.execute("SELECT id, state FROM authority_journal WHERE operation = 'publish' ORDER BY created DESC LIMIT 1").fetchone()
            self.assertEqual(row["state"], "intent")
        retried = self.call(m, upstream.publish)
        self.assertEqual((retried["state"], retried["recovered"]), ("up-to-date", True))
        self.assertEqual(m.head("main"), plan["candidate"]["commit"])
        with m.context() as ctx:
            self.assertEqual(ctx.store.connection.execute("SELECT state FROM authority_journal WHERE operation = 'publish' ORDER BY created DESC LIMIT 1").fetchone()[0], "complete")


    def test_a_refused_branch_fails_the_whole_atomic_push(self):
        m = self.make()
        plan, _, _ = self.promoted(m)
        main, dev = m.head("main"), m.head("dev")
        hook = m.upstream / "hooks" / "update"
        hook.write_text('#!/bin/sh\n[ "$1" = refs/heads/dev ] && { echo "dev is closed" >&2; exit 1; }\nexit 0\n')
        hook.chmod(hook.stat().st_mode | stat.S_IXUSR)
        refused = self.call(m, upstream.publish, expected="failed")
        self.assertEqual(refused.code, "publish-unconfirmed")
        self.assertIn("matches the pre-push heads", refused.message)
        self.assertIn("cannot rule out an intervening apply-and-revert", refused.message)
        self.assertEqual((m.head("main"), m.head("dev")), (main, dev))
        self.assertEqual(m.head("main", m.authority), plan["candidate"]["commit"])
        hook.unlink()
        self.assertTrue(self.call(m, upstream.publish)["published"])
        self.assertEqual(m.head("main"), plan["candidate"]["commit"])

    def test_publish_confirms_remote_success_after_lost_push_acknowledgement(self):
        m = self.make()
        plan, _, _ = self.promoted(m)
        original = upstream.run

        def lost_ack(authority, *args):
            result = original(authority, *args)
            if args and args[0] == "push":
                return subprocess.CompletedProcess(["git", "push"], 1, "", "connection closed after update")
            return result

        with patch.object(upstream, "run", side_effect=lost_ack):
            done = self.call(m, upstream.publish)
        self.assertTrue(done["published"])
        self.assertEqual(m.head("main"), plan["candidate"]["commit"])
        with m.context() as ctx:
            row = ctx.store.connection.execute("SELECT state FROM authority_journal WHERE operation = 'publish' ORDER BY created DESC LIMIT 1").fetchone()
            self.assertEqual(row["state"], "complete")


class DiscardTests(MirrorCase):
    def test_sync_and_discard_retry_reconcile_written_refs(self):
        m = self.make()
        self.sync(m)
        moved = m.commit({"feature.txt": "one\n"})
        original_journal = upstream.journal

        def crash_sync(ctx, operation, state, details, journal_id=None):
            if operation == "sync" and state == "complete":
                raise RuntimeError("simulated interruption after sync ref update")
            return original_journal(ctx, operation, state, details, journal_id)

        with m.context() as ctx, patch.object(upstream, "journal", side_effect=crash_sync), self.assertRaisesRegex(RuntimeError, "sync ref update"):
            upstream.sync(ctx)
        synced = self.call(m, upstream.sync)
        self.assertEqual(synced["updated"], [])
        self.assertEqual(m.head("dev", m.authority), moved)
        with m.context() as ctx:
            self.assertEqual(ctx.store.connection.execute("SELECT state FROM authority_journal WHERE operation = 'sync' ORDER BY created DESC LIMIT 1").fetchone()[0], "complete")

        before = m.head("dev", m.authority)
        stray = git(m.authority, "commit-tree", before + "^{tree}", "-p", before, "-m", "local stray")
        git(m.authority, "update-ref", "refs/heads/dev", stray, before)

        def crash_discard(ctx, operation, state, details, journal_id=None):
            if operation == "discard" and state == "complete":
                raise RuntimeError("simulated interruption after discard ref update")
            return original_journal(ctx, operation, state, details, journal_id)

        with m.context() as ctx, patch.object(upstream, "journal", side_effect=crash_discard), self.assertRaisesRegex(RuntimeError, "discard ref update"):
            upstream.discard(ctx)
        discarded = self.call(m, upstream.discard)
        self.assertEqual(discarded["discarded"], [])
        self.assertEqual(m.head("dev", m.authority), moved)
        with m.context() as ctx:
            self.assertEqual(ctx.store.connection.execute("SELECT state FROM authority_journal WHERE operation = 'discard' ORDER BY created DESC LIMIT 1").fetchone()[0], "complete")

    def test_unapplied_sync_discard_and_publish_intents_are_retried(self):
        m = self.make()
        def fail_move(*args, **kwargs):
            raise RuntimeError("interrupted before sync ref write")

        with m.context() as ctx, patch.object(upstream, "move", side_effect=fail_move), self.assertRaisesRegex(RuntimeError, "before sync"):
            upstream.sync(ctx)
        synced = self.call(m, upstream.sync)
        self.assertEqual(synced["state"], "synced")
        with m.context() as ctx:
            self.assertEqual(ctx.store.connection.execute("SELECT COUNT(*) FROM authority_journal WHERE operation = 'sync'").fetchone()[0], 2)

        before = m.head("dev", m.authority)
        stray = git(m.authority, "commit-tree", before + "^{tree}", "-p", before, "-m", "local stray")
        git(m.authority, "update-ref", "refs/heads/dev", stray, before)
        def fail_transaction(*args, **kwargs):
            raise RuntimeError("interrupted before discard ref write")

        with m.context() as ctx, patch.object(upstream.gitops, "ref_transaction", side_effect=fail_transaction), self.assertRaisesRegex(RuntimeError, "before discard"):
            upstream.discard(ctx)
        discarded = self.call(m, upstream.discard)
        self.assertEqual(discarded["discarded"][0]["commit"], stray)

        plan, _, _ = self.promoted(m)
        original_run = upstream.run

        def fail_push(authority, *args):
            if args and args[0] == "push":
                raise RuntimeError("interrupted before publish push")
            return original_run(authority, *args)

        with m.context() as ctx, patch.object(upstream, "run", side_effect=fail_push), self.assertRaisesRegex(RuntimeError, "before publish"):
            upstream.publish(ctx)
        published = self.call(m, upstream.publish)
        self.assertTrue(published["published"])
        self.assertEqual(m.head("main"), plan["candidate"]["commit"])

    def test_mirror_writes_are_journalled(self):
        m = self.make()
        self.sync(m)
        with m.context() as ctx:
            self.assertEqual({row["operation"] for row in ctx.store.connection.execute("SELECT operation FROM authority_journal")}, {"sync"})
        self.promoted(m)
        self.call(m, upstream.publish)
        m.commit({"next.txt": "next\n"})
        self.sync(m)
        before = m.head("main", m.authority)
        stray = git(m.authority, "commit-tree", before + "^{tree}", "-p", before, "-m", "local stray")
        git(m.authority, "update-ref", "refs/heads/main", stray, before)
        self.call(m, upstream.discard)
        with m.context() as ctx:
            rows = ctx.store.connection.execute("SELECT operation, state FROM authority_journal").fetchall()
            self.assertEqual({row["operation"] for row in rows}, {"sync", "publish", "discard"})
            self.assertTrue(all(row["state"] == "complete" for row in rows))

    def test_discard_refuses_a_publishable_promotion_until_the_upstream_moves(self):
        m = self.make()
        plan, _, _ = self.promoted(m)
        commit = plan["candidate"]["commit"]
        refused = self.call(m, upstream.discard, expected="blocked")
        self.assertEqual(refused.code, "publishable")
        self.assertEqual(m.head("main", m.authority), commit)
        moved = m.commit({"late.txt": "late\n"})
        self.assertEqual(self.sync(m, "blocked").code, "release-ahead")
        done = self.call(m, upstream.discard)
        self.assertEqual(done["discarded"], [{"branch": "main", "commit": commit, "kept_at": f"refs/discarded/{commit}", "now": m.head("main")}])
        self.assertEqual(git(m.authority, "rev-parse", f"refs/discarded/{commit}"), commit)
        self.assertEqual(m.head("main", m.authority), m.head("main"))
        self.assertEqual(self.call(m, upstream.discard)["discarded"], [])
        self.assertEqual(self.sync(m)["authority_heads"], {"main": m.head("main"), "dev": moved})

    def test_force_sets_aside_a_publishable_promotion_and_staging(self):
        m = self.make()
        plan, _, _ = self.promoted(m)
        commit = plan["candidate"]["commit"]
        done = self.call(m, upstream.discard, force=True)
        self.assertEqual([item["commit"] for item in done["discarded"]], [commit])
        self.assertEqual(m.head("main", m.authority), m.head("main"))
        before = m.head("dev", m.authority)
        local = git(m.authority, "commit-tree", before + "^{tree}", "-p", before, "-m", "local only")
        git(m.authority, "update-ref", "refs/heads/dev", local, before)
        done = self.call(m, upstream.discard)
        self.assertEqual(done["discarded"], [{"branch": "dev", "commit": local, "kept_at": f"refs/discarded/{local}", "now": before}])


class SafetyTests(unittest.TestCase):
    def test_credentials_are_redacted_and_refused_in_the_policy(self):
        self.assertEqual(upstream.redact("fatal: https://user:secret@host.example/x.git not found"), "fatal: https://***@host.example/x.git not found")
        self.assertEqual(upstream.redact("ssh://token@host.example/x"), "ssh://***@host.example/x")
        policy = preset("release-only")
        for value in ("https://user:secret@host.example/x.git", "https://token@host.example/x.git", "ext::sh -c evil", "ext::evil", "--upload-pack=evil", "relative/path", "http://host.example/x.git", ""):
            with self.subTest(value=value), self.assertRaises(PolicyError):
                validate({**policy, "authority": {"mode": "mirror", "upstream": value}})
        for value in ("/srv/git/x.git", "https://host.example/x.git", "ssh://git@host.example/x.git", "git@host.example:team/x.git", "file:///srv/git/x.git"):
            with self.subTest(value=value):
                validate({**policy, "authority": {"mode": "mirror", "upstream": value}})
        for table in ({"mode": "mirror"}, {"mode": "local-bare", "upstream": "/srv/x.git"}, {"mode": "mirror", "upstream": "/srv/x.git", "publish_staging": 1}):
            with self.subTest(table=table), self.assertRaises(PolicyError):
                validate({**policy, "authority": table})
        self.assertEqual(parse(mirror_policy("/srv/x.git"))["authority"], {"mode": "mirror", "upstream": "/srv/x.git", "publish_staging": True})

    def test_network_git_never_prompts_or_forces(self):
        env = upstream.environment()
        self.assertEqual((env["GIT_TERMINAL_PROMPT"], env["GIT_ALLOW_PROTOCOL"]), ("0", "file:https:ssh"))
        import inspect
        source = inspect.getsource(upstream)
        self.assertNotIn('"--force"', source)
        self.assertNotIn('"+{', source)
        self.assertIn('"push", "--atomic"', source)
        from starlings import gitops
        self.assertNotIn("https", " ".join(gitops.CONFIG))


if __name__ == "__main__":
    unittest.main()
