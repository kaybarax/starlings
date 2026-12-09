"""Reviewer independence as versioned policy: each ST-D16 option, and self-review denied under all of them."""

import json
import unittest

from fixtures import git
from group_fixtures import Authority, context
from starlings import principals, review_binding, stage_groups
from starlings.policy import LaneReviewPolicy, PolicyError, lane_review_policy, parse, preset, render
from starlings.principals import Actor, PrincipalError
from starlings.stage_groups import GroupError

HUMAN = "operator-human"


def managed(lanes):
    data = preset("each-lane-release")
    data["schema"] = 2
    data["lanes"] = lanes
    return data


class ReviewPolicyParsingTests(unittest.TestCase):
    def test_the_default_is_a_separate_session_for_every_gate(self):
        for data in (preset("each-lane-release"), managed({"schema": 1, "mode": "managed"}), managed({"schema": 2, "mode": "managed"})):
            with self.subTest(lanes=data.get("lanes")):
                self.assertEqual(lane_review_policy(parse(render(data))), LaneReviewPolicy("session", "session", ()))

    def test_lanes_schema_2_raises_gates_explicitly_and_roundtrips(self):
        data = managed({"schema": 2, "mode": "managed", "task_reviewer": "harness", "staging_reviewer": "human", "human_reviewers": [HUMAN]})
        text = render(data)
        self.assertIn('task_reviewer = "harness"', text)
        policy = lane_review_policy(parse(text))
        self.assertEqual(policy, LaneReviewPolicy("harness", "human", (HUMAN,)))
        self.assertEqual((policy.level("task"), policy.level("staging")), ("harness", "human"))
        with self.assertRaises(PolicyError):
            policy.level("release")

    def test_review_keys_are_versioned_and_fail_closed(self):
        cases = (
            ({"schema": 1, "mode": "managed", "task_reviewer": "harness"}, "unknown fields"),
            ({"schema": 2, "mode": "managed", "task_reviewer": "different"}, "expected one of session, harness, human"),
            ({"schema": 2, "mode": "managed", "staging_reviewer": "human"}, "needs at least one named human reviewer"),
            ({"schema": 2, "mode": "managed", "staging_reviewer": "human", "human_reviewers": []}, "at least one entry"),
            ({"schema": 2, "mode": "managed", "human_reviewers": [HUMAN, HUMAN]}, "duplicate entries"),
            ({"schema": 2, "mode": "managed", "release_reviewer": "human"}, "unknown fields"),
        )
        for lanes, message in cases:
            with self.subTest(lanes=lanes), self.assertRaisesRegex(PolicyError, message):
                lane_review_policy(managed(lanes))


class IndependenceRuleTests(unittest.TestCase):
    AUTHORS = [{"principalId": "sp-author", "sessionId": "author", "harness": "harness-a"}]

    def refusal(self, reviewer, level, authors=None, humans=(HUMAN,)):
        found = review_binding.independence_refusal(reviewer, authors or self.AUTHORS, level, humans)
        return None if found is None else found[0]

    def test_each_option(self):
        same_harness = Actor("sp-r1", "r1", "harness-a", frozenset(), "owner")
        other_harness = Actor("sp-r2", "r2", "harness-b", frozenset(), "owner")
        unlabelled = Actor("sp-r3", "r3", None, frozenset(), "owner")
        human = Actor(HUMAN, None, None, frozenset(), None)
        unnamed_account = Actor("someone", None, None, frozenset(), None)
        expected = {
            "session": {same_harness: None, other_harness: None, unlabelled: None, human: None, unnamed_account: None},
            "harness": {same_harness: "same-harness", other_harness: None, unlabelled: "harness-unknown", human: None, unnamed_account: "harness-unknown"},
            "human": {same_harness: "human-required", other_harness: "human-required", unlabelled: "human-required", human: None, unnamed_account: "human-required"},
        }
        for level, cases in expected.items():
            for reviewer, reason in cases.items():
                with self.subTest(level=level, reviewer=reviewer.principal_id):
                    self.assertEqual(self.refusal(reviewer, level), reason)
        # Under the harness option every author's label must be known too.
        self.assertEqual(self.refusal(other_harness, "harness", [{"principalId": "owner-x", "sessionId": None, "harness": None}]), "harness-unknown")

    def test_the_author_is_never_eligible_under_any_option(self):
        for level in ("session", "harness", "human"):
            for reviewer in (Actor("sp-author", "author", "harness-z", frozenset(), "owner"),
                             Actor("sp-other", "author", "harness-z", frozenset(), "owner"),
                             Actor("sp-minted", "minted", "harness-z", frozenset(), "sp-author")):
                with self.subTest(level=level, reviewer=reviewer.principal_id):
                    self.assertEqual(self.refusal(reviewer, level), "self-review")
            self.assertEqual(self.refusal(Actor(HUMAN, None, None, frozenset(), None), level,
                                          [{"principalId": HUMAN, "sessionId": None, "harness": None}]), "self-review")
        with self.assertRaises(ValueError):
            self.refusal(Actor("x", None, None, frozenset(), None), "different-harness")


class StoredIndependenceTests(unittest.TestCase):
    def setUp(self):
        self.authority = Authority()
        self.addCleanup(self.authority.close)
        self.store = self.authority.store
        # The author commits under an unrelated Git identity.
        self.head = self.authority.commit("ledger", {"ledger.txt": "total = 1\n"}, "ledger work", author="someone-else")
        self.authority.lane("ledger", self.head)
        self.author = self.authority.session("author", roles=("worker", "reviewer"), harness="harness-a")
        self.authority.author(self.author, "ledger", "t-ledger", self.head)
        self.current = LaneReviewPolicy()

    def use(self, policy):
        """Make ``policy``'s levels the authority's trusted policy (a new, superseding trust)."""
        if policy != self.current:
            keys = {"task_reviewer": policy.task, "staging_reviewer": policy.staging}
            if policy.human_reviewers:
                keys["human_reviewers"] = list(policy.human_reviewers)
            self.authority.trust(keys)
            self.current = policy

    def review(self, actor, policy, ctx=None, head=None, task="t-ledger", gate="task"):
        self.use(policy)
        return review_binding.record_review(self.authority.ctx, ctx or self.authority.context, actor, lane_id="ledger", task=task,
                                            head=head or self.head, verdict="pass", gate=gate)

    def decision(self, policy, head=None, task="t-ledger"):
        self.use(policy)
        return review_binding.review_decision(self.authority.ctx, "ledger", task, head or self.head)

    def group_review(self, actor, policy, candidate_id):
        self.use(policy)
        return stage_groups.record_group_review(self.authority.ctx, self.authority.context, actor, repository=self.authority.repository,
                                                candidate_id=candidate_id, verdict="pass")

    def group_decision(self, policy, candidate_id):
        self.use(policy)
        return stage_groups.group_review_decision(self.authority.ctx, self.authority.repository, candidate_id)

    def denied_reasons(self):
        return [json.loads(row["record"])["reason"] for row in self.store.connection.execute(
            "SELECT record FROM audit_events WHERE event = 'lane-attribution' ORDER BY created, rowid")
            if json.loads(row["record"])["outcome"] == "denied"]

    def test_self_review_is_denied_whatever_the_git_identity_or_option(self):
        self.assertEqual(git(self.authority.work, "log", "-1", "--format=%an", self.head), "someone-else")
        for level in ("session", "harness", "human"):
            policy = LaneReviewPolicy(level, level, (HUMAN,))
            with self.subTest(level=level), self.assertRaises(PrincipalError) as caught:
                self.review(self.author, policy)
            self.assertEqual(caught.exception.code, "policy_denied")
        self.assertEqual(self.denied_reasons(), ["self-review"] * 3)
        self.assertEqual(principals.attributions_of(self.store, "ledger", "t-ledger", self.head, "reviewer"), [])

    def test_self_review_is_denied_across_harness_labels(self):
        # The same principal cannot present another harness label: the label
        # is bound when the session is minted, and re-minting the session ID
        # with another label is refused.
        with self.assertRaises(PrincipalError) as caught:
            self.authority.session("author", roles=("worker", "reviewer"), harness="harness-b")
        self.assertEqual(caught.exception.code, "idempotency_conflict")
        # An account principal authoring under no harness label is refused as
        # its own reviewer, and so is every session it minted.
        owner_head = self.authority.commit("owner", {"owner.txt": "x\n"}, "owner work")
        principals.record_author(self.store, self.authority.context, self.authority.context, lane_id="ledger", task="t-owner", head=owner_head)
        other_harness = self.authority.session("reviewer-b", roles=("reviewer",), harness="harness-b")
        for actor in (self.authority.context, other_harness):
            with self.subTest(actor=getattr(actor, "id", "account")), self.assertRaises(PrincipalError):
                self.review(actor, LaneReviewPolicy(), head=owner_head, task="t-owner")
        self.assertEqual(self.denied_reasons(), ["self-review", "self-review"])

    def test_option_a_a_separate_session_on_the_same_harness_qualifies(self):
        same = self.authority.session("reviewer-a", roles=("reviewer",), harness="harness-a")
        self.review(same, LaneReviewPolicy())
        self.assertTrue(self.decision(LaneReviewPolicy())["ok"])

    def test_option_b_requires_a_different_known_harness(self):
        policy = LaneReviewPolicy("harness", "session", ())
        same = self.authority.session("reviewer-a", roles=("reviewer",), harness="harness-a")
        unlabelled = self.authority.session("reviewer-x", roles=("reviewer",), harness=None)
        with self.assertRaises(PrincipalError):
            self.review(same, policy)
        with self.assertRaises(PrincipalError):
            self.review(unlabelled, policy)
        self.assertEqual(self.denied_reasons(), ["same-harness", "harness-unknown"])
        self.assertEqual(self.decision(policy)["reasons"], [{"code": "review-missing"}])
        other = self.authority.session("reviewer-b", roles=("reviewer",), harness="harness-b")
        self.review(other, policy)
        self.assertTrue(self.decision(policy)["ok"])

    def test_option_c_requires_a_named_human_reviewer(self):
        policy = LaneReviewPolicy("human", "session", (HUMAN,))
        other = self.authority.session("reviewer-b", roles=("reviewer",), harness="harness-b")
        with self.assertRaises(PrincipalError):
            self.review(other, policy)
        unnamed = context(roles={"reviewer"}, principal_id="unnamed-account")
        with self.assertRaises(PrincipalError):
            self.review(unnamed, policy, ctx=unnamed)
        self.assertEqual(self.denied_reasons(), ["human-required", "human-required"])
        human = context(roles={"reviewer"}, principal_id=HUMAN)
        self.review(human, policy, ctx=human)
        self.assertTrue(self.decision(policy)["ok"])

    def test_a_raised_policy_stops_counting_an_earlier_weaker_review(self):
        same = self.authority.session("reviewer-a", roles=("reviewer",), harness="harness-a")
        self.review(same, LaneReviewPolicy())
        self.assertTrue(self.decision(LaneReviewPolicy())["ok"])
        raised = self.decision(LaneReviewPolicy("harness", "session", ()))
        self.assertEqual((raised["disposition"], raised["reasons"][0]["code"]), ("parked", "reviewer-not-independent"))

    def test_gates_are_independent_and_group_reviews_use_the_staging_gate(self):
        policy = LaneReviewPolicy("session", "harness", ())
        same = self.authority.session("reviewer-a", roles=("reviewer",), harness="harness-a")
        self.review(same, policy)
        self.assertTrue(self.decision(policy)["ok"])
        # A conflict resolution is reviewed under the staging gate.
        resolution = self.authority.commit("resolution", {"shared.txt": "alpha\nresolved\ngamma\n"}, "resolve")
        self.authority.author(self.author, "ledger", "resolution/r1", resolution)
        with self.assertRaises(PrincipalError):
            self.review(same, policy, head=resolution, task="resolution/r1", gate="staging")
        # A group of two lanes reviewed by a same-harness session is refused.
        reports = self.authority.commit("reports", {"reports.txt": "report = ready\n"}, "reports work")
        self.authority.lane("reports", reports)
        self.authority.author(self.authority.session("reports-author", harness="harness-c"), "reports", "t-reports", reports)
        group = stage_groups.create_group(self.store, self.authority.context, authority=str(self.authority.repository),
                                          name="pair", lanes=["ledger", "reports"])
        candidate = stage_groups.build_candidate(self.store, self.authority.context, self.authority.repository, group["id"], "refs/heads/dev")
        with self.assertRaises(GroupError) as caught:
            self.group_review(same, policy, candidate["id"])
        self.assertEqual(caught.exception.reason, "same-harness")
        independent = self.authority.session("reviewer-d", roles=("reviewer",), harness="harness-d")
        review = self.group_review(independent, policy, candidate["id"])
        self.assertEqual(review["independence"], "harness")
        self.assertTrue(self.group_decision(policy, candidate["id"])["ok"])
        stricter = LaneReviewPolicy("session", "human", (HUMAN,))
        decision = self.group_decision(stricter, candidate["id"])
        self.assertEqual(decision["reasons"][0]["code"], "reviewer-not-independent")


class TrustedPolicySourceTests(unittest.TestCase):
    """The levels come only from the policy the authority trusts now; no caller passes them in."""

    def test_reviews_need_a_trusted_policy_and_take_no_levels_from_the_caller(self):
        authority = Authority(trust=False)
        self.addCleanup(authority.close)
        head = authority.commit("ledger", {"ledger.txt": "total = 1\n"}, "ledger work")
        authority.lane("ledger", head)
        authority.author(authority.session("author"), "ledger", "t-ledger", head)
        reviewer = authority.session("reviewer", roles=("reviewer",), harness="harness-b")
        with self.assertRaises(PrincipalError) as caught:
            review_binding.record_review(authority.ctx, authority.context, reviewer, lane_id="ledger", task="t-ledger", head=head, verdict="pass")
        self.assertEqual(caught.exception.code, "policy_denied")
        with self.assertRaises(TypeError):
            review_binding.record_review(authority.ctx, authority.context, reviewer, lane_id="ledger", task="t-ledger", head=head,
                                         verdict="pass", review_policy=LaneReviewPolicy())
        with self.assertRaises(PrincipalError):
            review_binding.review_decision(authority.ctx, "ledger", "t-ledger", head)
        authority.trust({"task_reviewer": "human", "human_reviewers": [HUMAN]})
        policy = review_binding.trusted_review_policy(authority.ctx, authority.repository)
        self.assertEqual((policy.digest, policy.levels.task), (authority.trusted["digest"], "human"))
        with self.assertRaises(PrincipalError) as caught:
            review_binding.record_review(authority.ctx, authority.context, reviewer, lane_id="ledger", task="t-ledger", head=head, verdict="pass")
        self.assertEqual(caught.exception.code, "policy_denied")


if __name__ == "__main__":
    unittest.main()
