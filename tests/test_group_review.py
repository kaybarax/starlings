"""Group review bound to the combined candidate and every author principal; rebuild and re-review on movement."""

import json
import unittest

from group_fixtures import Authority
from starlings import principals, stage_groups
from starlings.stage_groups import GroupError


class GroupReviewTests(unittest.TestCase):
    def setUp(self):
        self.authority = Authority()
        self.addCleanup(self.authority.close)
        self.store = self.authority.store
        self.repository = self.authority.repository
        self.ledger_tip = self.authority.commit("ledger", {"ledger.txt": "total = 1\n"}, "ledger work")
        self.reports_tip = self.authority.commit("reports", {"reports.txt": "report = ready\n"}, "reports work")
        self.authority.lane("ledger", self.ledger_tip)
        self.authority.lane("reports", self.reports_tip)
        self.ledger_author = self.authority.session("ledger-author", harness="harness-a")
        self.reports_author = self.authority.session("reports-author", harness="harness-b")
        self.reviewer = self.authority.session("reviewer-1", roles=("reviewer",), harness="harness-a")
        self.authority.author(self.ledger_author, "ledger", "t-ledger", self.ledger_tip)
        self.authority.author(self.reports_author, "reports", "t-reports", self.reports_tip)
        self.group = stage_groups.create_group(self.store, self.authority.context, authority=str(self.repository),
                                               name="pair", lanes=["ledger", "reports"])
        self.candidate = self.build()

    def build(self):
        return stage_groups.build_candidate(self.store, self.authority.context, self.repository, self.group["id"], "refs/heads/dev")

    def review(self, actor, candidate_id=None, verdict="pass"):
        return stage_groups.record_group_review(self.authority.ctx, self.authority.context, actor, repository=self.repository,
                                                candidate_id=candidate_id or self.candidate["id"], verdict=verdict)

    def decision(self, candidate_id=None):
        return stage_groups.group_review_decision(self.authority.ctx, self.repository, candidate_id or self.candidate["id"])

    def codes(self, decision):
        return [reason["code"] for reason in decision["reasons"]]

    def events(self):
        return [json.loads(row["record"]) for row in self.store.connection.execute(
            "SELECT record FROM audit_events WHERE event = 'lane-group-review' ORDER BY created, rowid")]

    def test_a_review_binds_the_combined_candidate_and_every_member_author(self):
        self.assertEqual(self.codes(self.decision()), ["review-missing"])
        review = self.review(self.reviewer)
        self.assertEqual(review["candidate_id"], self.candidate["id"])
        self.assertEqual({author["principalId"] for author in review["authors"]}, {self.ledger_author.id, self.reports_author.id})
        self.assertEqual((review["principal_id"], review["session_id"], review["harness"]), (self.reviewer.id, "reviewer-1", "harness-a"))
        decision = self.decision()
        self.assertTrue(decision["ok"], decision)
        self.assertEqual(decision["reviews"], [review["id"]])
        [event] = self.events()
        self.assertEqual((event["outcome"], event["method"], event["candidateId"]), ("recorded", "review.record", self.candidate["id"]))
        self.assertEqual(sorted(event["authors"]), sorted([self.ledger_author.id, self.reports_author.id]))

    def test_an_author_of_any_member_is_refused_as_group_reviewer(self):
        both = self.authority.session("both-roles", roles=("worker", "reviewer"), harness="harness-c")
        extra = self.authority.commit("reports", {"reports.txt": "report = final\n"}, "more reports")
        self.authority.author(both, "reports", "t-reports-2", extra)
        self.authority.move_lane("reports", extra)
        candidate = self.build()
        with self.assertRaises(GroupError) as caught:
            self.review(both, candidate["id"])
        self.assertEqual((caught.exception.code, caught.exception.reason), ("policy_denied", "self-review"))
        self.assertEqual(self.events()[-1]["outcome"], "denied")
        self.assertEqual(stage_groups.reviews(self.store, candidate["id"]), [])
        # A session minted by an author is treated as that author.
        owner_authored = self.authority.commit("ledger", {"ledger.txt": "total = 3\n"}, "owner ledger")
        principals.record_author(self.store, self.authority.context, self.authority.context, lane_id="ledger", task="t-owner", head=owner_authored)
        self.authority.move_lane("ledger", owner_authored)
        candidate = self.build()
        with self.assertRaises(GroupError) as caught:
            self.review(self.reviewer, candidate["id"])
        self.assertEqual(caught.exception.reason, "self-review")
        self.assertIn("minted by an author", str(caught.exception))

    def test_a_moved_target_or_member_tip_needs_a_rebuild_and_a_new_review(self):
        self.review(self.reviewer)
        self.authority.advance_target({"shared.txt": "alpha\nbeta\ngamma\ndelta\n"})
        decision = self.decision()
        self.assertEqual(self.codes(decision), ["candidate-stale"])
        self.assertEqual([item["code"] for item in decision["reasons"][0]["inputs"]], ["target-moved"])
        with self.assertRaises(GroupError) as caught:
            self.review(self.authority.session("reviewer-2", roles=("reviewer",), harness="harness-d"))
        self.assertEqual((caught.exception.code, caught.exception.reason), ("stale_candidate", "candidate-stale"))
        rebuilt = self.build()
        self.assertEqual(self.codes(self.decision(rebuilt["id"])), ["review-missing"])
        self.review(self.reviewer, rebuilt["id"])
        self.assertTrue(self.decision(rebuilt["id"])["ok"])
        moved = self.authority.commit("ledger", {"ledger.txt": "total = 2\n"}, "more ledger")
        self.authority.author(self.ledger_author, "ledger", "t-ledger-2", moved)
        self.authority.move_lane("ledger", moved)
        decision = self.decision(rebuilt["id"])
        self.assertEqual([item["code"] for item in decision["reasons"][0]["inputs"]], ["member-moved"])
        again = self.build()
        self.assertEqual(self.codes(self.decision(again["id"])), ["review-missing"])
        self.review(self.reviewer, again["id"])
        self.assertTrue(self.decision(again["id"])["ok"])

    def test_an_author_recorded_after_the_review_invalidates_it(self):
        self.review(self.reviewer)
        late = self.authority.session("late-author", harness="harness-e")
        # A late author on a head inside the member tip changes the bound author set.
        self.authority.author(late, "ledger", "t-ledger-late", self.ledger_tip)
        decision = self.decision()
        self.assertEqual(self.codes(decision), ["authors-changed"])
        self.assertEqual(decision["reasons"][0]["reviewers"], [self.reviewer.id])
        second = self.authority.session("reviewer-3", roles=("reviewer",), harness="harness-f")
        self.review(second)
        self.assertTrue(self.decision()["ok"])

    def test_a_rejecting_verdict_blocks_and_unattributed_members_cannot_be_reviewed(self):
        self.review(self.reviewer, verdict="request_changes")
        self.assertEqual(self.codes(self.decision()), ["review-rejected"])
        with self.assertRaises(GroupError) as caught:
            self.review(self.reviewer)
        self.assertEqual(caught.exception.code, "idempotency_conflict")
        bare = self.authority.commit("bare", {"bare.txt": "x\n"}, "unattributed work")
        self.authority.lane("bare", bare)
        stage_groups.close_group(self.store, self.authority.context, self.group["id"])
        group = stage_groups.create_group(self.store, self.authority.context, authority=str(self.repository), name="with-bare", lanes=["bare", "reports"])
        candidate = stage_groups.build_candidate(self.store, self.authority.context, self.repository, group["id"], "refs/heads/dev")
        with self.assertRaises(GroupError) as caught:
            self.review(self.reviewer, candidate["id"])
        self.assertEqual(caught.exception.reason, "unattributed-member")
        self.assertEqual(self.codes(self.decision(candidate["id"])), ["unattributed-member"])

    def test_a_commit_above_the_last_attributed_head_leaves_its_member_unattributed(self):
        # The ledger lane gains a commit nobody recorded as author: the
        # attributed head no longer covers the member tip, so the unrecorded
        # author could otherwise review the group.
        above = self.authority.commit("ledger", {"ledger.txt": "total = 2\n"}, "unrecorded work")
        self.authority.move_lane("ledger", above)
        candidate = self.build()
        unrecorded = self.authority.session("unrecorded-author", roles=("reviewer",), harness="harness-z")
        with self.assertRaises(GroupError) as caught:
            self.review(unrecorded, candidate["id"])
        self.assertEqual(caught.exception.reason, "unattributed-member")
        self.assertEqual(self.decision(candidate["id"])["reasons"], [{"code": "unattributed-member", "lanes": ["ledger"]}])
        # Recording the author of the new head covers the member again.
        self.authority.author(self.ledger_author, "ledger", "t-ledger-2", above)
        self.review(self.reviewer, candidate["id"])
        self.assertTrue(self.decision(candidate["id"])["ok"])

    def test_reviewer_role_and_live_session_are_required(self):
        with self.assertRaises(GroupError) as caught:
            self.review(self.ledger_author)
        self.assertEqual(caught.exception.code, "policy_denied")
        self.authority.clock.value += 7200
        with self.assertRaises(GroupError) as caught:
            self.review(self.reviewer)
        self.assertEqual(caught.exception.code, "expired_authority")


if __name__ == "__main__":
    unittest.main()
