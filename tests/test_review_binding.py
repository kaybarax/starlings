"""Ordinary review bound to exact head, reviewer and every author; changed candidates and resolutions park."""

import json
import unittest

from group_fixtures import Authority
from starlings import principals, review_binding
from starlings.principals import PrincipalError


class ReviewBindingTests(unittest.TestCase):
    def setUp(self):
        self.authority = Authority()
        self.addCleanup(self.authority.close)
        self.store = self.authority.store
        self.head = self.authority.commit("ledger", {"ledger.txt": "total = 1\n"}, "ledger work")
        self.authority.lane("ledger", self.head)
        self.first = self.authority.session("author-1", harness="harness-a")
        self.second = self.authority.session("author-2", harness="harness-b")
        self.reviewer = self.authority.session("reviewer-1", roles=("reviewer",), harness="harness-a")
        self.authority.author(self.first, "ledger", "t-ledger", self.head)
        self.authority.author(self.second, "ledger", "t-ledger", self.head)

    def review(self, actor, head=None, task="t-ledger", verdict="pass"):
        return review_binding.record_review(self.authority.ctx, self.authority.context, actor, lane_id="ledger", task=task,
                                            head=head or self.head, verdict=verdict)

    def decision(self, head=None, task="t-ledger"):
        return review_binding.review_decision(self.authority.ctx, "ledger", task, head or self.head)

    def codes(self, decision):
        return [reason["code"] for reason in decision["reasons"]]

    def test_a_review_binds_the_exact_head_the_reviewer_and_every_author(self):
        self.assertEqual((self.decision()["disposition"], self.codes(self.decision())), ("parked", ["review-missing"]))
        result = self.review(self.reviewer)
        self.assertEqual((result["review"]["head"], result["review"]["principal_id"], result["review"]["kind"]),
                         (self.head, self.reviewer.id, "reviewer"))
        self.assertEqual({author["principalId"] for author in result["authors"]}, {self.first.id, self.second.id})
        decision = self.decision()
        self.assertEqual((decision["ok"], decision["disposition"]), (True, "valid"))
        self.assertEqual(decision["reviews"], [result["review"]["id"]])
        self.assertEqual(decision["authors"], result["authors"])
        # The binding is fixed: a further author on the reviewed head is refused.
        with self.assertRaises(PrincipalError):
            self.authority.author(self.authority.session("author-3"), "ledger", "t-ledger", self.head)

    def test_a_changed_candidate_parks_until_its_exact_head_is_reviewed(self):
        self.review(self.reviewer)
        changed = self.authority.commit("ledger", {"ledger.txt": "total = 2\n"}, "ledger changed")
        self.authority.author(self.first, "ledger", "t-ledger", changed)
        decision = self.decision(changed)
        self.assertEqual((decision["disposition"], self.codes(decision)), ("parked", ["review-stale"]))
        self.assertEqual(decision["reasons"][0]["reviewedHeads"], [self.head])
        # The old review still names only the old head.
        self.assertTrue(self.decision()["ok"])
        self.review(self.reviewer, changed)
        self.assertTrue(self.decision(changed)["ok"])

    def test_a_conflict_resolution_parks_until_an_exact_resolution_review(self):
        resolution = self.authority.commit("ledger-resolution", {"shared.txt": "alpha\nresolved\ngamma\n"}, "resolve refresh conflict")
        subject = "resolution/refresh-1"
        resolver = self.authority.session("resolver", harness="harness-c")
        self.authority.author(resolver, "ledger", subject, resolution)
        self.assertEqual(self.codes(self.decision(resolution, subject)), ["review-missing"])
        # The resolver cannot review their own resolution, and the refusal is audited.
        both = self.authority.session("resolver-reviewer", roles=("worker", "reviewer"), harness="harness-d")
        self.authority.author(both, "ledger", subject, resolution)
        with self.assertRaises(PrincipalError):
            self.review(both, resolution, subject)
        self.assertEqual(self.decision(resolution, subject)["disposition"], "parked")
        self.review(self.reviewer, resolution, subject)
        self.assertTrue(self.decision(resolution, subject)["ok"])
        # A different resolution commit for the same conflict needs its own review.
        again = self.authority.commit("ledger-resolution", {"shared.txt": "alpha\nresolved again\ngamma\n"}, "resolve again")
        self.authority.author(resolver, "ledger", subject, again)
        self.assertEqual(self.codes(self.decision(again, subject)), ["review-stale"])

    def test_rejecting_verdicts_and_missing_authors_park(self):
        self.review(self.reviewer, verdict="fail")
        self.assertEqual(self.codes(self.decision()), ["review-rejected"])
        unattributed = self.authority.commit("ledger", {"ledger.txt": "total = 9\n"}, "nobody")
        self.assertEqual(self.codes(self.decision(unattributed)), ["authors-missing"])

    def test_a_session_minted_by_an_author_is_refused_and_audited(self):
        owner_head = self.authority.commit("owner", {"owner.txt": "x\n"}, "owner work")
        principals.record_author(self.store, self.authority.context, self.authority.context, lane_id="ledger", task="t-owner", head=owner_head)
        with self.assertRaises(PrincipalError) as caught:
            self.review(self.reviewer, owner_head, "t-owner")
        self.assertEqual(caught.exception.code, "policy_denied")
        events = [json.loads(row["record"]) for row in self.store.connection.execute(
            "SELECT record FROM audit_events WHERE event = 'lane-attribution' ORDER BY created, rowid")]
        self.assertEqual((events[-1]["outcome"], events[-1]["reason"], events[-1]["kind"]), ("denied", "self-review", "reviewer"))
        self.assertEqual(principals.attributions_of(self.store, "ledger", "t-owner", owner_head, "reviewer"), [])
        self.assertEqual(self.codes(self.decision(owner_head, "t-owner")), ["review-missing"])


if __name__ == "__main__":
    unittest.main()
