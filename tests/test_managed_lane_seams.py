"""Managed-lane operations wired to the dependency graph, review binding and atomic stage groups."""

import copy
import json
from pathlib import Path
import unittest
from unittest import mock

import test_managed_lanes as base
from fixtures import git, policy_text
from starlings import lane_deps, managed_lanes, stage_groups, verifier
from starlings.policy import parse, render

authority_context = base.authority_context


class SeamCase(base.LaneWorkCase):
    def store_call(self, function, *args, **kwargs):
        with self.fixture.context() as ctx:
            return function(ctx, *args, **kwargs)

    def retrust(self, lanes):
        """Trust a new managed-lane policy with the given ``[lanes]`` table, superseding the current one."""
        data = copy.deepcopy(parse(policy_text()))
        data["schema"] = 2
        data["lanes"] = lanes
        clone = self.fixture.root / "policy-clone"
        git(self.fixture.root, "clone", "--quiet", "--branch", "dev", str(self.fixture.authority), str(clone))
        git(clone, "checkout", "--quiet", "-b", "policy")
        (clone / "starlings.toml").write_text(render(data))
        git(clone, "commit", "--quiet", "-am", "raise the staging reviewer level")
        git(clone, "push", "--quiet", "origin", "HEAD:refs/starlings/policy/2")
        commit = git(clone, "rev-parse", "HEAD")
        with self.fixture.context() as ctx:
            status, self.trust = verifier.trust(ctx, self.authority, commit, "review:reviewer-levels", self.trust["digest"])
        self.assertEqual(status, "ok", self.trust)

    def reasons(self, lane):
        status, failure = self.refused("mark_ready", "b1", lane)
        self.assertEqual(failure.code, "not-ready")
        return failure.data["reasons"]


class PrerequisiteAdapterTests(SeamCase):
    """Readiness and revalidation ask the dependency graph through ``managed_lanes.prerequisites_satisfied``."""

    def depend(self, lane, task, prerequisite_lane, prerequisite_task):
        with self.fixture.context() as ctx:
            lane_deps.add_dependency(ctx.store, authority_context(), lane_id=self.ids[lane], task=task,
                                     prerequisite_lane_id=self.ids[prerequisite_lane], prerequisite_task=prerequisite_task)

    def test_a_lane_is_ready_only_once_its_prerequisite_is_staged(self):
        self.depend("alpha", "t1", "beta", "t2")
        self.work("alpha", "t1", {"ledger.txt": "entry = 1\n"})
        [reason] = self.reasons("alpha")
        self.assertEqual((reason["code"], reason["prerequisiteLaneId"], reason["prerequisiteTask"]), ("prerequisite-missing", self.ids["beta"], "t2"))
        self.task("b1", "beta", "t2", {"reports.txt": "report = 1\n"}, reviewed=False)
        [reason] = self.reasons("alpha")
        self.assertEqual((reason["code"], reason["state"]), ("prerequisite-pending", "pending"))
        self.review("beta", "t2", self.ok("assemble", "b1", "beta")["skipped"][0]["head"])
        self.ok("assemble", "b1", "beta")
        self.ok("mark_ready", "b1", "beta")
        [reason] = self.reasons("alpha")
        self.assertEqual((reason["code"], reason["state"]), ("prerequisite-pending", "ready"))
        self.assertEqual(self.ok("stage", "b1")["staged"]["lane"], "beta")
        self.assertEqual(self.ok("mark_ready", "b1", "alpha")["tip"], self.ok("lane_view", "alpha")["tip"])

    def test_a_parked_prerequisite_holds_the_dependent_lane_at_revalidation(self):
        self.depend("alpha", "t1", "beta", "t2")
        self.work("beta", "t2", {"reports.txt": "report = 1\n"})
        self.ok("mark_ready", "b1", "beta")
        self.work("alpha", "t1", {"ledger.txt": "entry = 1\n"})
        # Beta's readiness lets alpha be ready only once beta is staged; stage beta, then alpha.
        self.assertEqual(self.ok("stage", "b1")["staged"]["lane"], "beta")
        self.ok("mark_ready", "b1", "alpha")
        with self.fixture.context() as ctx:
            managed_lanes.park_lane(ctx, self.ids["beta"], "lane-diverged", {"explanation": "test park"})
        result = self.ok("stage", "b1")
        self.assertIsNone(result["staged"])
        [skipped] = result["skipped"]
        self.assertEqual((skipped["lane"], skipped["reason"]), ("alpha", "prerequisites-unsatisfied"))
        self.assertEqual(skipped["reasons"][0]["reasons"][0]["code"], "prerequisite-parked")

    def test_lanes_without_dependencies_are_decided_without_reading_task_states(self):
        self.work("alpha", "t1", {"ledger.txt": "entry = 1\n"})
        with mock.patch.object(managed_lanes, "task_state", side_effect=AssertionError("no edge names this lane")):
            self.ok("mark_ready", "b1", "alpha")


class ReviewGateTests(SeamCase):
    """Task heads are reviewed at the task gate; @refresh and @external at the staging gate."""

    def setUp(self):
        super().setUp()
        self.retrust({"schema": 2, "mode": "managed", "staging_reviewer": "human", "human_reviewers": ["reviewer-h"]})

    def test_an_accepted_outside_tip_needs_a_staging_gate_review_while_task_heads_keep_the_task_gate(self):
        tip = self.work("alpha", "t1", {"ledger.txt": "entry = 1\n"})
        outside = git(self.fixture.authority, "commit-tree", f"{tip}^{{tree}}", "-p", tip, "-m", "outside")
        git(self.fixture.authority, "update-ref", managed_lanes.lane_ref("alpha"), outside)
        self.refused("assemble", "b1", "alpha")
        status, _ = self.call("resolve_lane_park", "alpha", action="accept", context=authority_context(principal_id="coordinator-1"), reason="operator review")
        self.assertEqual(status, "ok")
        self.assertEqual([(item["code"], item["task"]) for item in self.reasons("alpha")], [("unreviewed", "@external")])
        # A session-independent reviewer satisfies the task gate (t1 above) but not the human staging gate.
        self.review("alpha", "@external", outside, reviewer="reviewer-1")
        self.assertEqual([(item["code"], item["task"]) for item in self.reasons("alpha")], [("reviewer-not-independent", "@external")])
        self.review("alpha", "@external", outside, reviewer="reviewer-h")
        self.assertEqual(self.ok("mark_ready", "b1", "alpha")["tip"], outside)

    def test_a_refresh_resolution_needs_a_staging_gate_review(self):
        tip = self.work("alpha", "t1", {"shared.txt": "lane\nbeta\ngamma\n"})
        self.ok("mark_ready", "b1", "alpha")
        self.ok("stage", "b1")
        self.move_target("shared.txt", "alpha\nbeta\ntarget\n")
        worktree = Path(self.ok("refresh", "b1", "alpha")["resolution"]["worktree"])
        git(worktree, "merge", "--quiet", "--no-edit", "authority-target/dev")
        head = git(worktree, "rev-parse", "HEAD")
        self.ok("submit_resolution", "b1", "alpha", head, context=authority_context(), actor=authority_context(principal_id="resolver"))
        self.review("alpha", "@refresh", head, reviewer="reviewer-1")
        status, failure = self.refused("resolve_refresh", "b1", "alpha", head)
        self.assertEqual((failure.code, failure.data["reason"]), ("resolution-unreviewed", "reviewer-not-independent"))
        self.review("alpha", "@refresh", head, reviewer="reviewer-h")
        self.assertEqual(self.ok("resolve_refresh", "b1", "alpha", head)["old"], tip)


class AssemblyMergeGroupTests(SeamCase):
    """Lane tips built by managed-lane assembly are merge commits; a group review must not read them as unattributed."""

    def group(self):
        with self.fixture.context() as ctx:
            authority = ctx.store.connection.execute("SELECT authority FROM lane_identities WHERE id = ?", (self.ids["alpha"],)).fetchone()[0]
            group = stage_groups.create_group(ctx.store, authority_context(), authority=authority, name="pair", lanes=[self.ids["alpha"], self.ids["beta"]])
            candidate = stage_groups.build_candidate(ctx.store, authority_context(), Path(authority), group["id"], "refs/heads/dev")
            return Path(authority), candidate

    def authors(self, repository, candidate):
        with self.fixture.context() as ctx:
            return stage_groups.group_authors(ctx.store, repository, candidate)

    def assemble_two(self):
        first = self.task("b1", "alpha", "t1", {"ledger.txt": "entry = 1\n"})
        second = self.task("b1", "alpha", "t2", {"notes.txt": "note\n"})
        included = self.ok("assemble", "b1", "alpha")["included"]
        merge = included[1]["tip"]
        self.assertEqual(git(self.fixture.authority, "rev-list", "--parents", "-n", "1", merge).split()[1:], [first, second])
        self.work("beta", "t3", {"reports.txt": "report = 1\n"})
        return first, second, merge

    def test_an_assembly_merge_needs_no_author_and_the_group_review_binds_every_task_author(self):
        self.assemble_two()
        repository, candidate = self.group()
        authors, unattributed = self.authors(repository, candidate)
        self.assertEqual(unattributed, [])
        self.assertEqual(sorted((item["task"], item["principalId"]) for item in authors), [("t1", "worker-1"), ("t2", "worker-1"), ("t3", "worker-1")])
        with self.fixture.context() as ctx:
            review = stage_groups.record_group_review(ctx, authority_context(), authority_context(principal_id="reviewer-9", roles=("reviewer",)),
                                                      repository=repository, candidate_id=candidate["id"], verdict="pass")
        self.assertEqual(review["verdict"], "pass")

    def test_a_clean_refresh_merge_needs_no_author(self):
        self.work("alpha", "t1", {"ledger.txt": "entry = 1\n"})
        self.work("beta", "t3", {"reports.txt": "report = 1\n"})
        self.move_target("shared.txt", "moved\n")
        for lane in ("alpha", "beta"):
            self.assertEqual(self.ok("refresh", "b1", lane)["kind"], "clean")
        repository, candidate = self.group()
        self.assertEqual(self.authors(repository, candidate)[1], [])

    def test_a_recorded_merge_whose_tree_is_not_the_clean_merge_stays_unattributed(self):
        first, second, merge = self.assemble_two()
        # A merge recorded as an assembly tip but carrying only one side's tree
        # is content no recorded author wrote.
        forged = git(self.fixture.authority, "commit-tree", f"{first}^{{tree}}", "-p", first, "-p", second, "-m", "not the clean merge")
        with self.fixture.context() as ctx:
            gov = managed_lanes.governing(ctx, self.authority)
            row = managed_lanes.load_lane(ctx.store.connection, gov.authority, "alpha")
            lease = managed_lanes.lane_lease(ctx, gov, row["id"], "test", 600)
            managed_lanes.write_tips(ctx, gov, [lease], [(row, merge, forged, "assemble")], batch="b1")
            managed_lanes._release(ctx, [lease])
        repository, candidate = self.group()
        self.assertEqual(self.authors(repository, candidate)[1], [self.ids["alpha"]])

    def test_an_unrecorded_merge_stays_unattributed(self):
        first, second, merge = self.assemble_two()
        repository, candidate = self.group()
        with self.fixture.context() as ctx:
            self.assertEqual(stage_groups.system_merges(ctx.store, repository, self.ids["beta"], [merge]), set())
            self.assertEqual(stage_groups.system_merges(ctx.store, repository, self.ids["alpha"], [merge]), {merge})

    def test_stacked_merges_are_accepted_whatever_order_the_commits_are_listed_in(self):
        # Three assembled tasks give a merge whose first parent is another merge.
        self.task("b1", "alpha", "t1", {"ledger.txt": "entry = 1\n"})
        self.task("b1", "alpha", "t2", {"notes.txt": "note\n"})
        self.task("b1", "alpha", "t4", {"totals.txt": "total = 1\n"})
        included = self.ok("assemble", "b1", "alpha")["included"]
        inner, outer = included[1]["tip"], included[2]["tip"]
        self.assertEqual(git(self.fixture.authority, "rev-list", "--parents", "-n", "1", outer).split()[1], inner)
        self.work("beta", "t3", {"reports.txt": "report = 1\n"})
        repository, candidate = self.group()
        self.assertEqual(self.authors(repository, candidate)[1], [])
        with self.fixture.context() as ctx:
            for order in ([outer, inner], [inner, outer]):
                self.assertEqual(stage_groups.system_merges(ctx.store, repository, self.ids["alpha"], order), {inner, outer})


class DeletedLaneRefParkTests(SeamCase):
    """A discard claims to have recovered a deleted lane ref only if its own intent was journalled."""

    def park_deleted(self):
        tip = self.work("alpha", "t1", {"ledger.txt": "entry = 1\n"})
        git(self.fixture.authority, "update-ref", "-d", managed_lanes.lane_ref("alpha"))
        status, failure = self.refused("assemble", "b1", "alpha")
        self.assertEqual(failure.code, "lane-diverged")
        self.assertIsNone(failure.data["park"]["detail"]["observed"])
        return tip

    def resolve(self, action="discard"):
        return self.call("resolve_lane_park", "alpha", action=action, context=authority_context(principal_id="coordinator-1"), reason="operator review")

    def outcomes(self):
        with self.fixture.context() as ctx:
            return [json.loads(row[0])["outcome"] for row in ctx.store.connection.execute(
                "SELECT record FROM audit_events WHERE event = 'lane-park-resolution' ORDER BY rowid")]

    def test_a_ref_restored_from_outside_is_not_claimed_as_recovered(self):
        tip = self.park_deleted()
        git(self.fixture.authority, "update-ref", managed_lanes.lane_ref("alpha"), tip)
        status, resolved = self.resolve()
        self.assertEqual(status, "ok")
        self.assertEqual((resolved["tip"], resolved["discarded"], resolved["restored"]), (tip, None, "outside"))
        self.assertNotIn("recovered", resolved)
        self.assertEqual(self.outcomes(), ["resolved"])

    def test_an_interrupted_discard_of_a_deleted_ref_is_recovered_from_its_intent(self):
        tip = self.park_deleted()
        real = managed_lanes.gitops.ref_transaction

        def crash_after_ref_write(*args, **kwargs):
            real(*args, **kwargs)
            raise RuntimeError("killed after the discard's ref write")

        with mock.patch.object(managed_lanes.gitops, "ref_transaction", crash_after_ref_write), self.assertRaises(RuntimeError):
            self.resolve()
        self.assertEqual(self.ref("alpha"), tip)
        status, resolved = self.resolve()
        self.assertEqual((status, resolved["tip"], resolved["recovered"]), ("ok", tip, True))
        self.assertNotIn("restored", resolved)
        self.assertEqual(self.outcomes(), ["intent", "resolved"])


if __name__ == "__main__":
    unittest.main()
