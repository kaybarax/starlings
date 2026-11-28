import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from fixtures import Mirror, git
from starlings import batches, gitops, provenance
from starlings.policy import parse, render


class TrunkBatchPreparationTests(unittest.TestCase):
    def setUp(self):
        self.fixture = Mirror()
        self.addCleanup(self.fixture.close)

    def trunk_policy(self, target="main"):
        policy = parse(self.fixture.policy)
        policy["schema"] = 2
        policy.pop("staging")
        policy.pop("release")
        policy["managed"] = {"schema": 1, "topology": "trunk-only", "target": target}
        return render(policy)

    def prepare_context(self, target="main"):
        source = self.trunk_policy(target).encode("utf-8")
        self.fixture.project.joinpath("starlings.toml").write_bytes(source)
        return source, self.fixture.context().__enter__()

    def select_baseline(self, ctx, target):
        head = self.fixture.head(target)
        provenance.set_active_baseline(
            ctx.store, self.fixture.upstream, str(self.fixture.upstream), f"refs/heads/{target}", head,
            expected_version=0, expected_record_id=None,
        )
        return head

    def test_prepare_and_repeat_pin_one_arbitrary_trunk_target_without_public_aliases(self):
        # The fixture has main and dev; add an arbitrary valid managed target.
        git(self.fixture.seed, "push", "--quiet", str(self.fixture.upstream), "main:refs/heads/release/preview")
        source, ctx = self.prepare_context("release/preview")
        self.addCleanup(ctx.close)
        head = self.select_baseline(ctx, "release/preview")

        first_status, first = batches.prepare(ctx, "trunk-batch", ["api"], self.fixture.upstream, source)
        second_status, second = batches.prepare(ctx, "trunk-batch", ["api"], self.fixture.upstream, source)

        self.assertEqual((first_status, second_status), ("ok", "ok"))
        self.assertFalse(first["repeated"])
        self.assertTrue(second["repeated"])
        self.assertEqual(first["topology"], "trunk-only")
        self.assertEqual(first["target"], "release/preview")
        self.assertNotIn("staging", first)
        self.assertNotIn("release", first)
        self.assertEqual(first["base"], head)
        row = ctx.store.connection.execute("SELECT * FROM batches WHERE name='trunk-batch'").fetchone()
        self.assertEqual((row["staging"], row["release"], row["base"], row["release_base"]), ("", "release/preview", head, head))
        lane = ctx.store.connection.execute("SELECT * FROM lanes WHERE batch='trunk-batch' AND name='api'").fetchone()
        self.assertEqual(lane["tip"], head)
        mirror_head = git(ctx.store.connection.execute("SELECT mirror FROM batches WHERE name='trunk-batch'").fetchone()[0], "rev-parse", "refs/remotes/authority/release/preview")
        self.assertEqual(mirror_head, head)

        status, view = batches.status(ctx, "trunk-batch")
        self.assertEqual(status, "ok")
        self.assertEqual(view["authority_heads"], {"release/preview": head})
        self.assertEqual(view["target_head"], head)
        self.assertNotIn("staging", view)
        self.assertNotIn("release", view)

        with self.assertRaises(batches.Failure) as blocked:
            batches.stage(ctx, "trunk-batch", ["api"])
        self.assertEqual(blocked.exception.code, "trunk-promotion-required")
        self.assertEqual(self.fixture.head("release/preview"), head)

    def test_unexplained_trunk_advance_is_parked_before_refresh(self):
        source, ctx = self.prepare_context()
        self.addCleanup(ctx.close)
        self.select_baseline(ctx, "main")
        with tempfile.TemporaryDirectory(prefix="starlings-trunk-advance-") as temporary:
            clone = Path(temporary) / "clone"
            git(Path(temporary), "clone", "--quiet", "--branch", "main", str(self.fixture.upstream), str(clone))
            (clone / "unexpected.txt").write_text("unexpected\n")
            git(clone, "add", "unexpected.txt")
            git(clone, "commit", "--quiet", "-m", "unrecorded trunk advance")
            after = git(clone, "rev-parse", "HEAD")
            git(clone, "push", "--quiet", "origin", "HEAD:refs/heads/main")
        with patch("starlings.gitops.fetch", side_effect=AssertionError("refresh must not happen")):
            with self.assertRaises(batches.Failure) as blocked:
                batches.prepare(ctx, "trunk-batch", ["api"], self.fixture.upstream, source)
        self.assertEqual(blocked.exception.code, "provenance-unexplained")
        self.assertEqual(self.fixture.head("main"), after)
        park = provenance.active_park(ctx.store, str(self.fixture.upstream), "refs/heads/main")
        self.assertIsNotNone(park)
        self.assertEqual(park["observed_head"], after)

    def test_in_flight_trunk_promotion_blocks_refresh_even_if_head_matches_baseline(self):
        source, ctx = self.prepare_context()
        self.addCleanup(ctx.close)
        target = "refs/heads/main"
        self.select_baseline(ctx, "main")
        batches.prepare(ctx, "trunk-batch", ["api"], self.fixture.upstream, source)
        ctx.store.connection.execute("PRAGMA foreign_keys=OFF")
        with ctx.store.transaction() as tx:
            tx.execute(
                "INSERT INTO promotions(id,batch,gate,plan_id,receipt_id,candidate_id,approvals,authority,repository,target,old,new,tree,parents,sources,state,created) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                ("promotion:in-flight", "trunk-batch", "release", "plan:" + "a" * 64, "receipt:" + "b" * 64,
                 "candidate:" + "c" * 64, "[]", str(self.fixture.upstream), str(self.fixture.upstream), target,
                 self.fixture.head("main"), "c" * 40, "d" * 40, json.dumps([self.fixture.head("main"), "c" * 40]),
                 "[]", "intent", 1700000000),
            )
        ctx.store.connection.execute("PRAGMA foreign_keys=ON")
        with patch("starlings.gitops.fetch", side_effect=AssertionError("refresh must not happen")):
            with self.assertRaises(batches.Failure) as blocked:
                batches.prepare(ctx, "trunk-batch", ["api"], self.fixture.upstream, source)
        self.assertEqual(blocked.exception.code, "promotion-in-flight")

    def test_ambiguous_trunk_promotion_blocks_refresh_even_if_head_matches_baseline(self):
        source, ctx = self.prepare_context()
        self.addCleanup(ctx.close)
        target = "refs/heads/main"
        head = self.select_baseline(ctx, "main")
        batches.prepare(ctx, "trunk-batch", ["api"], self.fixture.upstream, source)
        ctx.store.connection.execute("PRAGMA foreign_keys=OFF")
        with ctx.store.transaction() as tx:
            tx.execute(
                "INSERT INTO promotions(id,batch,gate,plan_id,receipt_id,candidate_id,approvals,authority,repository,target,old,new,tree,parents,sources,state,created) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                ("promotion:ambiguous", "trunk-batch", "release", "plan:" + "a" * 64, "receipt:" + "b" * 64,
                 "candidate:" + "c" * 64, "[]", str(self.fixture.upstream), str(self.fixture.upstream), target,
                 head, "c" * 40, "d" * 40, json.dumps([head, "c" * 40]), "[]", "ambiguous", 1700000001),
            )
        ctx.store.connection.execute("PRAGMA foreign_keys=ON")
        with patch("starlings.gitops.fetch", wraps=gitops.fetch) as fetch:
            with self.assertRaises(batches.Failure) as blocked:
                batches.prepare(ctx, "trunk-batch", ["api"], self.fixture.upstream, source)
        self.assertEqual(blocked.exception.code, "promotion-in-flight")
        fetch.assert_not_called()
        self.assertEqual(self.fixture.head("main"), head)


if __name__ == "__main__":
    unittest.main()
