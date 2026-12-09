"""Managed-lane operations: durable lanes, rolling batches, assembly, readiness, staging and refresh."""

import copy
import unittest

from fixtures import Fixture, policy_text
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


if __name__ == "__main__":
    unittest.main()
