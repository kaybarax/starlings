"""Managed-lane operations: durable lanes, rolling batches, assembly, readiness, staging and refresh."""

import copy
import unittest

from fixtures import Fixture, git, policy_text
from starlings import batches, managed_lanes, principals, verifier
from starlings.policy import parse, render
from starlings.service import AuthorityContext, ModeConfiguration

DIGEST = "sha256:" + "a" * 64


def managed_policy_text():
    data = copy.deepcopy(parse(policy_text()))
    data["schema"] = 2
    data["lanes"] = {"schema": 1, "mode": "managed"}
    return render(data)


def authority_context(roles=("coordinator", "worker", "reviewer", "staging"), principal_id="cooperative-local-owner"):
    mode = ModeConfiguration("cooperative", "gen-1", DIGEST, "trusted_startup_configuration")
    return AuthorityContext(mode, principal_id=principal_id, roles=frozenset(roles))


class ManagedCase(unittest.TestCase):
    """A disposable authority whose trusted policy opts in to managed lanes."""

    def setUp(self):
        self.fixture = Fixture(policy=managed_policy_text())
        self.addCleanup(self.fixture.close)
        self.authority = str(self.fixture.authority)
        with self.fixture.context() as ctx:
            self.trust = verifier.trust(ctx, self.authority, self.fixture.head("dev"), "review:lanes")[1]

    def call(self, name, *args, hook=None, clock=None, **kwargs):
        with self.fixture.context(hook, clock) as ctx:
            try:
                return getattr(managed_lanes, name)(ctx, self.authority, *args, **kwargs)
            except batches.Failure as exc:
                return exc.status, exc

    def ok(self, name, *args, **kwargs):
        status, data = self.call(name, *args, **kwargs)
        self.assertEqual(status, "ok", getattr(data, "message", data))
        return data

    def refused(self, name, *args, **kwargs):
        status, failure = self.call(name, *args, **kwargs)
        self.assertIsInstance(failure, batches.Failure, f"{name} unexpectedly returned {status}")
        return status, failure

    def lanes(self, *names, harness="harness-a"):
        return {name: self.ok("create_lane", name, owner=f"principal-{name}", harness=harness)["lane_id"] for name in names}

    def ref(self, lane):
        return git(self.fixture.authority, "rev-parse", "--verify", "--quiet", managed_lanes.lane_ref(lane), check=False) or None

    def tips(self, lane_id):
        with self.fixture.context() as ctx:
            return [dict(row) for row in ctx.store.connection.execute("SELECT * FROM lane_tips WHERE lane_id = ? ORDER BY seq", (lane_id,))]

    def move_target(self, path="shared.txt", content="moved\n"):
        return self.fixture.external_commit("dev", path, content)


class LaneIdentityTests(ManagedCase):
    def test_lane_identity_is_independent_of_the_harness_label(self):
        first = self.ok("create_lane", "ledger", owner="principal-a", harness="harness-a")
        second = self.ok("create_lane", "reports", owner="principal-b", harness="harness-a")
        self.assertRegex(first["lane_id"], r"^lane_[0-9a-f]{32}$")
        self.assertNotIn("harness-a", first["lane_id"])
        self.assertNotEqual(first["lane_id"], second["lane_id"])
        # A harness label is not a lane identity.
        status, failure = self.call("lane_view", "harness-a")
        self.assertEqual((status, failure.code), ("invalid", "invalid"))
        # The same name is one lane per authority, whatever harness asks again.
        status, failure = self.call("create_lane", "ledger", owner="principal-c", harness="harness-c")
        self.assertEqual((status, failure.code), ("conflict", "lane-exists"))
        repeated = self.ok("create_lane", "ledger", owner="principal-a", harness="harness-a")
        self.assertEqual((repeated["lane_id"], repeated["repeated"]), (first["lane_id"], True))

    def test_one_harness_runs_many_lanes_and_another_runs_none(self):
        for name in ("ledger", "reports", "shared"):
            self.ok("create_lane", name, owner=f"principal-{name}", harness="harness-a")
        self.ok("create_lane", "docs", owner="principal-docs", harness="harness-b")
        many = self.ok("lanes_for_harness", "harness-a")
        self.assertEqual([item["name"] for item in many["lanes"]], ["ledger", "reports", "shared"])
        self.assertEqual(self.ok("lanes_for_harness", "harness-review-only")["lanes"], [])

    def test_reassignment_keeps_lane_id_history_and_reviews(self):
        created = self.ok("create_lane", "ledger", owner="principal-a", harness="harness-a")
        lane_id = created["lane_id"]
        head = self.fixture.head("dev")
        with self.fixture.context() as ctx:
            author = principals.record_author(ctx.store, authority_context(principal_id="principal-a"), authority_context(principal_id="principal-a"), lane_id=lane_id, task="t1", head=head)
            review = principals.record_review(ctx.store, authority_context(principal_id="principal-r"), authority_context(principal_id="principal-r"), lane_id=lane_id, task="t1", head=head, verdict="pass")
        moved = self.ok("set_owner", "ledger", owner="principal-b", harness="harness-b", reason="harness-a retired")
        self.assertEqual(moved["lane_id"], lane_id)
        self.assertEqual(moved["owner"], {"principal": "principal-b", "harness": "harness-b", "seq": 2})
        self.assertEqual([(item["principal"], item["harness"], item["reason"]) for item in moved["owners"]],
                         [("principal-a", "harness-a", "create"), ("principal-b", "harness-b", "harness-a retired")])
        with self.fixture.context() as ctx:
            kept = principals.attributions(ctx.store, lane_id, "t1", head)
        self.assertEqual([item["id"] for item in kept], [author["id"], review["id"]])
        self.assertEqual(self.ok("lanes_for_harness", "harness-a")["lanes"], [])
        self.assertEqual([item["lane_id"] for item in self.ok("lanes_for_harness", "harness-b")["lanes"]], [lane_id])
        again = self.ok("set_owner", lane_id, owner="principal-b", harness="harness-b", reason="no change")
        self.assertTrue(again["repeated"])
        self.assertEqual(len(again["owners"]), 2)

    def test_managed_lane_operations_require_a_trusted_managed_lane_policy(self):
        fixture = Fixture(policy=policy_text())
        self.addCleanup(fixture.close)
        with fixture.context() as ctx:
            with self.assertRaises(batches.Failure) as raised:
                managed_lanes.create_lane(ctx, str(fixture.authority), "ledger", owner="principal-a")
            self.assertEqual(raised.exception.code, "untrusted-policy")
            verifier.trust(ctx, str(fixture.authority), fixture.head("dev"), "review:policy")
            with self.assertRaises(batches.Failure) as raised:
                managed_lanes.create_lane(ctx, str(fixture.authority), "ledger", owner="principal-a")
            self.assertEqual((raised.exception.status, raised.exception.code), ("blocked", "not-managed-lanes"))
            self.assertEqual(ctx.store.connection.execute("SELECT count(*) FROM lane_identities").fetchone()[0], 0)


class RollingBatchTests(ManagedCase):
    def test_every_lane_in_a_batch_starts_from_one_pinned_shared_head(self):
        ids = self.lanes("ledger", "reports", "shared")
        pinned = self.fixture.head("dev")
        moved = []

        def hook(point, info):
            # The target moves after the head is pinned and before any lane is written.
            if point == "managed-batch-pinned" and not moved:
                moved.append(self.move_target())

        opened = self.ok("open_batch", "b1", ["ledger", "reports", "shared"], hook=hook)
        self.assertEqual(opened["pinned_head"], pinned)
        self.assertNotEqual(self.fixture.head("dev"), pinned)
        self.assertEqual(self.fixture.head("dev"), moved[0])
        self.assertEqual([item["joined_tip"] for item in opened["lanes"]], [pinned] * 3)
        self.assertEqual([item["lane"] for item in opened["joined"]], ["ledger", "reports", "shared"])
        for name, lane_id in ids.items():
            with self.subTest(lane=name):
                self.assertEqual(self.ref(name), pinned)
                [tip] = self.tips(lane_id)
                self.assertEqual((tip["tip"], tip["previous_tip"], tip["cause"], tip["batch"]), (pinned, None, "initialize", "b1"))
        repeated = self.ok("open_batch", "b1", ["shared", "ledger", "reports"])
        self.assertTrue(repeated["repeated"])
        self.assertEqual(repeated["pinned_head"], pinned)

    def test_a_lane_joining_later_starts_from_the_pinned_head_not_the_moved_target(self):
        self.lanes("ledger")
        pinned = self.ok("open_batch", "b1", ["ledger"])["pinned_head"]
        self.move_target()
        late = self.lanes("reports")["reports"]
        joined = self.ok("join_lane", "b1", "reports")
        self.assertEqual((joined["tip"], joined["pinned_head"], joined["carried"]), (pinned, pinned, False))
        self.assertEqual(self.ref("reports"), pinned)
        self.assertEqual(self.tips(late)[0]["tip"], pinned)

    def test_one_open_batch_per_authority_and_integrated_lanes_restart_from_the_next_pinned_head(self):
        ids = self.lanes("ledger", "reports")
        first = self.ok("open_batch", "b1", ["ledger", "reports"])["pinned_head"]
        status, failure = self.refused("open_batch", "b2", ["ledger"])
        self.assertEqual((status, failure.code), ("conflict", "batch-open"))
        ended = self.ok("end_batch", "b1")
        self.assertIsNotNone(ended["ended"])
        self.assertEqual({item["readiness"] for item in ended["carried"]}, {"reset"})
        second_head = self.move_target()
        second = self.ok("open_batch", "b2", ["ledger", "reports"])
        self.assertEqual(second["pinned_head"], second_head)
        for name, lane_id in ids.items():
            with self.subTest(lane=name):
                self.assertEqual(self.ref(name), second_head)
                self.assertEqual([(row["seq"], row["tip"], row["cause"], row["batch"]) for row in self.tips(lane_id)],
                                 [(1, first, "initialize", "b1"), (2, second_head, "refresh", "b2")])
        # The lane ID and its history are the same lane across batches.
        self.assertEqual({item["lane_id"] for item in second["lanes"]}, set(ids.values()))

    def test_an_authority_lane_ref_moved_outside_the_record_parks_the_lane(self):
        ids = self.lanes("ledger")
        self.ok("open_batch", "b1", ["ledger"])
        self.ok("end_batch", "b1")
        git(self.fixture.authority, "update-ref", managed_lanes.lane_ref("ledger"), self.move_target())
        status, failure = self.refused("open_batch", "b2", ["ledger"])
        self.assertEqual((status, failure.code), ("blocked", "lane-diverged"))
        self.assertEqual(failure.data["park"]["reason"], "lane-diverged")
        self.assertEqual(len(self.tips(ids["ledger"])), 1)
        with self.fixture.context() as ctx:
            self.assertIsNone(ctx.store.connection.execute("SELECT 1 FROM managed_lane_batches WHERE name = 'b2'").fetchone())


if __name__ == "__main__":
    unittest.main()
