"""Named atomic stage groups and the combined candidate built from exact member tips and the target."""

import json
import unittest

from fixtures import git
from group_fixtures import Authority, context
from starlings import stage_groups
from starlings.stage_groups import GroupError


class StageGroupCase(unittest.TestCase):
    def setUp(self):
        self.authority = Authority()
        self.addCleanup(self.authority.close)
        self.store = self.authority.store
        self.ledger_tip = self.authority.commit("ledger", {"ledger.txt": "total = 1\n"}, "ledger work")
        self.reports_tip = self.authority.commit("reports", {"reports.txt": "report = ready\n"}, "reports work")
        self.authority.lane("ledger", self.ledger_tip)
        self.authority.lane("reports", self.reports_tip)
        self.authority.lane("solo", self.authority.commit("solo", {"solo.txt": "solo\n"}, "solo work"))

    def create(self, name="pair", lanes=("ledger", "reports"), ctx=None):
        return stage_groups.create_group(self.store, ctx or self.authority.context, authority=str(self.authority.repository),
                                         name=name, lanes=list(lanes))

    def events(self):
        return [json.loads(row["record"]) for row in self.store.connection.execute(
            "SELECT record FROM audit_events WHERE event = 'lane-stage-group' ORDER BY created, rowid")]


class GroupDefinitionTests(StageGroupCase):
    def test_the_staging_authority_names_an_ordered_group_and_an_identical_retry_returns_it(self):
        group = self.create()
        self.assertEqual(group["lanes"], ["ledger", "reports"])
        self.assertEqual(group["created_by"], "cooperative-local-owner")
        self.assertEqual(self.create(), group)
        self.assertEqual(stage_groups.open_group_of(self.store, "ledger"), group["id"])
        self.assertEqual(self.events()[0]["outcome"], "created")
        self.assertEqual(self.events()[0]["method"], "candidate.stage")

    def test_only_the_staging_role_names_a_group_and_the_refusal_is_audited(self):
        with self.assertRaises(GroupError) as caught:
            self.create(ctx=context(roles={"coordinator", "worker"}))
        self.assertEqual(caught.exception.code, "policy_denied")
        [event] = self.events()
        self.assertEqual((event["outcome"], event["authorityDecision"]), ("denied", "denied_role"))
        self.assertIsNone(stage_groups.open_group_of(self.store, "ledger"))

    def test_membership_rules(self):
        for lanes in (("ledger",), ("ledger", "ledger"), ()):
            with self.subTest(lanes=lanes), self.assertRaises(GroupError):
                self.create(lanes=lanes)
        with self.assertRaises(GroupError) as caught:
            self.create(lanes=("ledger", "missing"))
        self.assertEqual(caught.exception.reason, "unknown-lane")
        group = self.create()
        with self.assertRaises(GroupError) as caught:
            self.create(name="other", lanes=("reports", "solo"))
        self.assertEqual(caught.exception.reason, "lane-in-open-group")
        with self.assertRaises(GroupError) as caught:
            self.create(lanes=("ledger", "solo"))
        self.assertEqual(caught.exception.reason, "name-taken")
        stage_groups.close_group(self.store, self.authority.context, group["id"])
        self.assertIsNone(stage_groups.open_group_of(self.store, "ledger"))
        self.assertEqual(self.create(name="other", lanes=("reports", "solo"))["lanes"], ["reports", "solo"])
        with self.assertRaises(GroupError):
            stage_groups.close_group(self.store, self.authority.context, group["id"])


class CombinedCandidateTests(StageGroupCase):
    def build(self, group_id, ctx=None):
        return stage_groups.build_candidate(self.store, ctx or self.authority.context, self.authority.repository, group_id, "refs/heads/dev")

    def test_one_combined_candidate_binds_the_exact_member_tips_and_target(self):
        group = self.create()
        target = self.authority.head()
        built = self.build(group["id"])
        self.assertEqual(built["target_head"], target)
        self.assertEqual(built["members"], [{"laneId": "ledger", "tip": self.ledger_tip}, {"laneId": "reports", "tip": self.reports_tip}])
        parents = git(self.authority.repository, "rev-list", "--parents", "-n", "1", built["commit_id"]).split()[1:]
        self.assertEqual(parents, [target, self.ledger_tip, self.reports_tip])
        self.assertEqual(git(self.authority.repository, "show", f"{built['commit_id']}:ledger.txt"), "total = 1")
        self.assertEqual(git(self.authority.repository, "show", f"{built['commit_id']}:reports.txt"), "report = ready")
        self.assertEqual(git(self.authority.repository, "rev-parse", f"{built['commit_id']}^{{tree}}"), built["tree"])
        # Building does not move any ref.
        self.assertEqual(self.authority.head(), target)
        self.assertEqual(self.build(group["id"]), built)
        self.assertEqual(self.store.connection.execute("SELECT count(*) FROM lane_group_candidates").fetchone()[0], 1)
        self.assertTrue(stage_groups.candidate_status(self.store, self.authority.repository, built["id"])["current"])
        self.assertEqual([event["outcome"] for event in self.events()], ["created", "built"])

    def test_a_moved_target_or_member_tip_makes_the_candidate_stale_and_a_rebuild_new(self):
        group = self.create()
        first = self.build(group["id"])
        self.authority.advance_target({"shared.txt": "alpha\nbeta\ngamma\ndelta\n"})
        status = stage_groups.candidate_status(self.store, self.authority.repository, first["id"])
        self.assertFalse(status["current"])
        self.assertEqual([reason["code"] for reason in status["reasons"]], ["target-moved"])
        second = self.build(group["id"])
        self.assertNotEqual(second["id"], first["id"])
        self.assertEqual(second["target_head"], self.authority.head())
        self.assertEqual([reason["code"] for reason in stage_groups.candidate_status(self.store, self.authority.repository, first["id"])["reasons"]],
                         ["superseded", "target-moved"])
        moved = self.authority.commit("ledger", {"ledger.txt": "total = 2\n"}, "more ledger work")
        self.authority.move_lane("ledger", moved)
        status = stage_groups.candidate_status(self.store, self.authority.repository, second["id"])
        self.assertEqual(status["reasons"], [{"code": "member-moved", "laneId": "ledger", "expected": self.ledger_tip, "observed": moved}])
        third = self.build(group["id"])
        self.assertEqual(third["members"][0]["tip"], moved)
        self.assertTrue(stage_groups.candidate_status(self.store, self.authority.repository, third["id"])["current"])

    def test_conflicting_members_refuse_the_build_and_name_the_lane_and_path(self):
        ledger = self.authority.commit("ledger-x", {"shared.txt": "alpha\nLEDGER\ngamma\n"}, "ledger edit")
        reports = self.authority.commit("reports-x", {"shared.txt": "alpha\nREPORTS\ngamma\n"}, "reports edit")
        self.authority.lane("lx", ledger)
        self.authority.lane("rx", reports)
        group = self.create(name="clash", lanes=("lx", "rx"))
        with self.assertRaises(GroupError) as caught:
            self.build(group["id"])
        self.assertEqual((caught.exception.code, caught.exception.reason), ("parked_conflict", "member-conflict"))
        self.assertEqual(caught.exception.data, {"laneId": "rx", "paths": ["shared.txt"]})
        self.assertEqual(self.store.connection.execute("SELECT count(*) FROM lane_group_candidates").fetchone()[0], 0)
        self.assertEqual(self.events()[-1]["outcome"], "denied")

    def test_build_preconditions_are_refused(self):
        group = self.create()
        with self.assertRaises(GroupError) as caught:
            self.build(group["id"], ctx=context(roles={"worker"}))
        self.assertEqual(caught.exception.code, "policy_denied")
        with self.assertRaises(GroupError) as caught:
            stage_groups.build_candidate(self.store, self.authority.context, self.authority.root / "other.git", group["id"], "refs/heads/dev")
        self.assertEqual(caught.exception.reason, "wrong-authority")
        with self.assertRaises(GroupError) as caught:
            stage_groups.build_candidate(self.store, self.authority.context, self.authority.repository, group["id"], "refs/heads/missing")
        self.assertEqual(caught.exception.reason, "missing-target")
        self.authority.move_lane("reports", "0" * 40)
        with self.assertRaises(GroupError) as caught:
            self.build(group["id"])
        self.assertEqual(caught.exception.reason, "member-tip-missing")
        self.authority.move_lane("reports", self.authority.head())
        with self.assertRaises(GroupError) as caught:
            self.build(group["id"])
        self.assertEqual(caught.exception.reason, "member-integrated")
        stage_groups.close_group(self.store, self.authority.context, group["id"])
        with self.assertRaises(GroupError) as caught:
            self.build(group["id"])
        self.assertEqual(caught.exception.reason, "unknown-group")


if __name__ == "__main__":
    unittest.main()
