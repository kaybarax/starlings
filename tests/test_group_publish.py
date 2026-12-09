"""All-or-nothing group staging and publication with the exact outcome journalled, under injected faults."""

import json
import unittest
from unittest import mock

from fixtures import git
from group_fixtures import Authority, context
from starlings import audit, enforcement, group_publish, lane_deps, managed_lanes, provenance, release_windows, stage_groups, upstream
from starlings.batches import Failure
from starlings.policy import preset, render
from starlings.stage_groups import GroupError

# The authority lane ref of the ledger lane and the upstream lane branch it publishes to.
LANE_REF = managed_lanes.lane_ref("ledger")
REMOTE_LANE = "refs/heads/lanes/ledger"


class Crash(RuntimeError):
    pass


def crash_at(point):
    def hook(name, data):
        if name == point:
            raise Crash(name)
    return hook


class GroupPublishCase(unittest.TestCase):
    def setUp(self):
        self.authority = Authority(trust=False)
        self.addCleanup(self.authority.close)
        self.store = self.authority.store
        self.repository = self.authority.repository
        self.upstream = self.authority.root / "upstream.git"
        self.mirror = {"mode": "mirror", "upstream": str(self.upstream)}
        self.authority.trust(authority=self.mirror)
        self.ledger_tip = self.authority.commit("ledger", {"ledger.txt": "total = 1\n"}, "ledger work")
        self.reports_tip = self.authority.commit("reports", {"reports.txt": "report = ready\n"}, "reports work")
        self.authority.lane("ledger", self.ledger_tip)
        self.authority.lane("reports", self.reports_tip)
        self.authority.author(self.authority.session("ledger-author"), "ledger", "t-ledger", self.ledger_tip)
        self.authority.author(self.authority.session("reports-author", harness="harness-b"), "reports", "t-reports", self.reports_tip)
        self.group = stage_groups.create_group(self.store, self.authority.context, authority=str(self.repository),
                                               name="pair", lanes=["ledger", "reports"])
        self.base = self.authority.head()
        self.candidate = stage_groups.build_candidate(self.store, self.authority.context, self.repository, self.group["id"], "refs/heads/dev")
        reviewer = self.authority.session("reviewer", roles=("reviewer",), harness="harness-c")
        stage_groups.record_group_review(self.authority.ctx, self.authority.context, reviewer, repository=self.repository,
                                         candidate_id=self.candidate["id"], verdict="pass")
        git(self.authority.root, "init", "--quiet", "--bare", "--initial-branch=dev", str(self.upstream))
        git(self.repository, "push", "--quiet", str(self.upstream), "refs/heads/dev:refs/heads/dev")
        self.extra = ((LANE_REF, self.ledger_tip, self.ledger_tip),)

    def stage(self, **kwargs):
        kwargs.setdefault("extra_updates", self.extra)
        return group_publish.stage_group(self.authority.ctx, kwargs.pop("as_context", self.authority.context), self.candidate["id"], **kwargs)

    def publish(self, **kwargs):
        return group_publish.publish_group(self.authority.ctx, kwargs.pop("as_context", self.authority.context), self.candidate["id"], **kwargs)

    def reconcile(self, publication_id):
        return group_publish.reconcile(self.authority.ctx, self.authority.context, publication_id)

    def resolve(self, publication_id, outcome, review="review:operator"):
        return group_publish.resolve(self.authority.ctx, self.authority.context, publication_id, outcome=outcome, review=review)

    def local(self, ref):
        return git(self.repository, "rev-parse", "--verify", "--quiet", ref, check=False) or None

    def remote(self, ref):
        return git(self.upstream, "rev-parse", "--verify", "--quiet", ref, check=False) or None

    def only(self, kind):
        [row] = group_publish.publications(self.store, self.candidate["id"], kind)
        return row

    def beyond(self, commit, message="beyond"):
        return git(self.repository, "commit-tree", f"{commit}^{{tree}}", "-p", commit, "-m", message)


class GroupStageTests(GroupPublishCase):
    def test_a_group_stages_every_ref_in_one_transaction_and_journals_the_read_back(self):
        result = self.stage()
        self.assertEqual(result["state"], "applied")
        self.assertEqual(self.local("refs/heads/dev"), self.candidate["commit_id"])
        self.assertEqual(self.local(LANE_REF), self.ledger_tip)
        self.assertEqual(result["updates"], [
            {"ref": "refs/heads/dev", "new": self.candidate["commit_id"], "old": self.base},
            {"ref": LANE_REF, "new": self.ledger_tip, "old": self.ledger_tip},
        ])
        self.assertEqual(result["outcome"]["transaction"], "committed")
        self.assertEqual(result["outcome"]["observed"], {"refs/heads/dev": self.candidate["commit_id"], LANE_REF: self.ledger_tip})
        self.assertTrue(result["outcome"]["provenance"].startswith("staged-candidate-provenance:"))
        self.assertEqual(self.stage(), result)
        events = [json.loads(row["record"]) for row in self.store.connection.execute(
            "SELECT record FROM audit_events WHERE event = 'lane-stage-group' ORDER BY created, rowid")]
        self.assertEqual([event.get("state") for event in events if event.get("publicationId")], ["intent", "applied"])

    def test_a_lane_ref_that_fails_its_verification_leaves_the_target_unmoved(self):
        outside = self.beyond(self.ledger_tip, "outside the record")

        def move_lane(name, data):
            if name == "group-before-write":
                git(self.repository, "update-ref", LANE_REF, outside)

        with self.assertRaises(GroupError) as caught:
            self.stage(hook=move_lane)
        self.assertEqual((caught.exception.code, caught.exception.reason), ("stale_candidate", "not-applied"))
        self.assertEqual(self.local("refs/heads/dev"), self.base)
        self.assertEqual(self.local(LANE_REF), outside)
        row = self.only("stage")
        self.assertEqual((row["state"], row["outcome"]["transaction"]), ("not-applied", "refused"))
        self.assertEqual(row["outcome"]["observed"], {"refs/heads/dev": self.base, LANE_REF: outside})

    def test_death_after_the_write_is_reconciled_as_applied_and_blocks_until_then(self):
        with self.assertRaises(Crash):
            self.stage(hook=crash_at("group-after-write"))
        self.assertEqual(self.local("refs/heads/dev"), self.candidate["commit_id"])
        row = self.only("stage")
        self.assertEqual((row["state"], row["outcome"]), ("intent", None))
        with self.assertRaises(GroupError) as caught:
            self.stage()
        self.assertEqual(caught.exception.reason, "publication-pending")
        reconciled = self.reconcile(row["id"])
        self.assertEqual(reconciled["state"], "applied")
        self.assertTrue(reconciled["outcome"]["reconciled"])
        self.assertEqual(self.stage()["id"], row["id"])

    def test_death_before_the_write_is_reconciled_as_not_applied_and_may_be_retried(self):
        with self.assertRaises(Crash):
            self.stage(hook=crash_at("group-before-write"))
        self.assertEqual(self.local("refs/heads/dev"), self.base)
        first = self.reconcile(self.only("stage")["id"])
        self.assertEqual(first["state"], "not-applied")
        self.assertEqual(self.stage()["state"], "applied")
        self.assertEqual([row["state"] for row in group_publish.publications(self.store, self.candidate["id"], "stage")], ["not-applied", "applied"])

    def test_a_partial_read_back_is_ambiguous_and_stays_blocking(self):
        with self.assertRaises(Crash):
            self.stage(hook=crash_at("group-after-write"))
        elsewhere = self.beyond(self.candidate["commit_id"])
        git(self.repository, "update-ref", "refs/heads/dev", elsewhere)
        row = self.reconcile(self.only("stage")["id"])
        self.assertEqual(row["state"], "ambiguous")
        self.assertEqual(row["outcome"]["observed"], {"refs/heads/dev": elsewhere, LANE_REF: self.ledger_tip})
        self.assertEqual(self.reconcile(row["id"])["state"], "ambiguous")
        with self.assertRaises(GroupError) as caught:
            self.stage()
        self.assertEqual(caught.exception.reason, "publication-pending")
        git(self.repository, "update-ref", "refs/heads/dev", self.candidate["commit_id"])
        self.assertEqual(self.reconcile(row["id"])["state"], "applied")

    def test_a_stale_or_unreviewed_candidate_is_refused_before_any_journal(self):
        with self.assertRaises(GroupError) as caught:
            self.stage(as_context=context(roles={"worker"}))
        self.assertEqual(caught.exception.code, "policy_denied")
        self.authority.advance_target({"shared.txt": "alpha\nbeta\ngamma\ndelta\n"})
        with self.assertRaises(GroupError) as caught:
            self.stage()
        self.assertEqual(caught.exception.code, "stale_candidate")
        self.assertEqual(group_publish.publications(self.store, self.candidate["id"]), [])

    def test_a_parked_member_lane_is_not_staged(self):
        managed_lanes.park_lane(self.authority.ctx, "reports", "lane-diverged", {"explanation": "test park"})
        with self.assertRaises(GroupError) as caught:
            self.stage()
        self.assertEqual((caught.exception.code, caught.exception.reason, caught.exception.data["lanes"]), ("parked_conflict", "member-parked", ["reports"]))
        self.assertEqual(self.local("refs/heads/dev"), self.base)
        self.assertEqual(group_publish.publications(self.store, self.candidate["id"]), [])

    def test_an_unstaged_group_is_not_published(self):
        with self.assertRaises(GroupError) as caught:
            self.publish()
        self.assertEqual(caught.exception.reason, "not-staged")
        self.assertIsNone(self.remote(REMOTE_LANE))



class GroupPrerequisiteTests(GroupPublishCase):
    """The group stage revalidates the authority's own dependency graph under the target lease; the caller supplies nothing."""

    def depend(self, lane_id, task, prerequisite_lane_id, prerequisite_task):
        lane_deps.add_dependency(self.store, self.authority.context, lane_id=lane_id, task=task,
                                 prerequisite_lane_id=prerequisite_lane_id, prerequisite_task=prerequisite_task)

    def schema_lane(self, tip=None):
        tip = tip or self.authority.commit("schema", {"schema.txt": "v2\n"}, "schema work")
        self.authority.lane("schema", tip)
        return tip

    def refused(self):
        with self.assertRaises(GroupError) as caught:
            self.stage()
        self.assertEqual(self.local("refs/heads/dev"), self.base)
        self.assertEqual(group_publish.publications(self.store, self.candidate["id"]), [])
        return caught.exception

    def test_a_recorded_prerequisite_outside_the_group_refuses_the_stage(self):
        # The task the prerequisite names is unknown to the authority, then included in its lane but never staged.
        tip = self.schema_lane()
        self.depend("ledger", "t-ledger", "schema", "t-schema")
        error = self.refused()
        self.assertEqual((error.code, error.reason, sorted(error.data["lanes"])), ("missing_dependency", "prerequisites-unsatisfied", ["ledger"]))
        self.assertEqual([reason["code"] for reason in error.data["lanes"]["ledger"]], ["prerequisite-missing"])
        self.authority.include_task("schema", "t-schema", tip)
        error = self.refused()
        self.assertEqual([reason["code"] for reason in error.data["lanes"]["ledger"]], ["prerequisite-pending"])
        events = [json.loads(row["record"]) for row in self.store.connection.execute(
            "SELECT record FROM audit_events WHERE event = 'lane-stage-group' ORDER BY created, rowid")]
        self.assertEqual([event["reason"].split(":")[0] for event in events if event.get("reason")], ["prerequisites-unsatisfied"] * 2)

    def test_a_prerequisite_inside_the_group_whose_task_is_in_the_member_tip_is_admitted(self):
        self.depend("reports", "t-reports", "ledger", "t-ledger")
        # Not yet included in the ledger lane: the group cannot vouch for it.
        self.assertEqual([reason["code"] for reason in self.refused().data["lanes"]["reports"]], ["prerequisite-missing"])
        self.authority.include_task("ledger", "t-ledger", self.ledger_tip)
        self.assertEqual(self.stage()["state"], "applied")
        self.assertEqual(self.local("refs/heads/dev"), self.candidate["commit_id"])

    def test_only_a_task_head_inside_the_member_tip_in_the_candidate_counts_ready(self):
        later = self.beyond(self.ledger_tip, "ledger work after the candidate")
        self.authority.include_task("ledger", "t-ledger", later)
        gov = managed_lanes.governing(self.authority.ctx, str(self.repository))

        def state(tips):
            return managed_lanes.task_state(self.authority.ctx, gov, "ledger", "t-ledger", self.base, candidate_tips=tips)

        self.assertEqual([state(None), state({"ledger": self.ledger_tip}), state({"reports": later}), state({"ledger": later})],
                         ["pending", "pending", "pending", "ready"])

    def test_a_prerequisite_already_integrated_in_the_target_is_admitted(self):
        self.schema_lane(self.base)
        self.authority.include_task("schema", "t-schema", self.base)
        self.depend("ledger", "t-ledger", "schema", "t-schema")
        self.assertEqual(self.stage()["state"], "applied")

    def test_a_parked_prerequisite_refuses_the_stage(self):
        tip = self.schema_lane()
        self.authority.include_task("schema", "t-schema", tip)
        self.depend("ledger", "t-ledger", "schema", "t-schema")
        managed_lanes.park_lane(self.authority.ctx, "schema", "lane-diverged", {"explanation": "test park"})
        self.assertEqual([reason["code"] for reason in self.refused().data["lanes"]["ledger"]], ["prerequisite-parked"])

    def test_the_stage_takes_no_caller_supplied_dependencies(self):
        self.schema_lane()
        self.depend("ledger", "t-ledger", "schema", "t-schema")
        with self.assertRaises(TypeError):
            self.stage(dependencies=((), ()))
        self.assertEqual(self.refused().code, "missing_dependency")


class GroupPublicationTests(GroupPublishCase):
    def setUp(self):
        super().setUp()
        self.staged = self.stage()

    def test_publication_moves_every_upstream_ref_and_journals_the_exact_outcome(self):
        result = self.publish()
        self.assertEqual(result["state"], "applied")
        self.assertEqual(self.remote("refs/heads/dev"), self.candidate["commit_id"])
        self.assertEqual(self.remote(REMOTE_LANE), self.ledger_tip)
        # The private authority lane ref itself is never pushed.
        self.assertIsNone(self.remote(LANE_REF))
        self.assertEqual(result["outcome"]["push"]["status"], 0)
        self.assertEqual(set(result["outcome"]["push"]["refs"]), {"refs/heads/dev", REMOTE_LANE})
        self.assertEqual(result["outcome"]["push"]["refs"][REMOTE_LANE]["flag"], "*")
        self.assertEqual(result["outcome"]["observed"], {"refs/heads/dev": self.candidate["commit_id"], REMOTE_LANE: self.ledger_tip})
        # The journal names both the authority ref and the upstream ref of every item.
        self.assertEqual(result["updates"], [
            {"ref": "refs/heads/dev", "remote": "refs/heads/dev", "new": self.candidate["commit_id"], "old": self.base},
            {"ref": LANE_REF, "remote": REMOTE_LANE, "new": self.ledger_tip, "old": None},
        ])
        # The lane branch is recorded as the managed lane's publication.
        self.assertEqual(result["outcome"]["lanePublications"], ["ledger"])
        last = managed_lanes.last_publication(self.store.connection, "ledger")
        self.assertEqual((last["branch"], last["tip"], last["remote_before"]), ("lanes/ledger", self.ledger_tip, None))
        self.assertEqual(result["destination"], str(self.upstream))
        self.assertEqual(self.publish()["id"], result["id"])

    def test_a_rejected_ref_rejects_the_whole_push_and_the_journal_says_which(self):
        (self.upstream / "refs" / "heads" / "dev.lock").write_text("held\n")
        with self.assertRaises(GroupError) as caught:
            self.publish()
        self.assertEqual(caught.exception.reason, "not-applied")
        self.assertEqual(self.remote("refs/heads/dev"), self.base)
        self.assertIsNone(self.remote(REMOTE_LANE))
        row = self.only("publish")
        self.assertEqual(row["state"], "not-applied")
        self.assertNotEqual(row["outcome"]["push"]["status"], 0)
        self.assertEqual(row["outcome"]["observed"], {"refs/heads/dev": self.base, REMOTE_LANE: None})
        self.assertIsNone(managed_lanes.last_publication(self.store.connection, "ledger"))
        (self.upstream / "refs" / "heads" / "dev.lock").unlink()
        self.assertEqual(self.publish()["state"], "applied")

    def test_an_upstream_that_moved_since_staging_is_refused_before_any_push(self):
        moved = self.authority.commit("elsewhere", {"other.txt": "x\n"}, "out of band")
        git(self.repository, "push", "--quiet", str(self.upstream), f"{moved}:refs/heads/dev")
        with self.assertRaises(GroupError) as caught:
            self.publish()
        self.assertEqual((caught.exception.code, caught.exception.reason), ("stale_candidate", "upstream-moved"))
        self.assertEqual(group_publish.publications(self.store, self.candidate["id"], "publish"), [])
        self.assertIsNone(self.remote(REMOTE_LANE))

    def test_death_after_the_push_is_reconciled_from_the_upstream(self):
        with self.assertRaises(Crash):
            self.publish(hook=crash_at("group-after-push"))
        row = self.only("publish")
        self.assertEqual(row["state"], "intent")
        with self.assertRaises(GroupError) as caught:
            self.publish()
        self.assertEqual((caught.exception.code, caught.exception.reason), ("ambiguous_publication", "publication-pending"))
        self.assertIsNone(managed_lanes.last_publication(self.store.connection, "ledger"))
        reconciled = self.reconcile(row["id"])
        self.assertEqual(reconciled["state"], "applied")
        self.assertEqual(reconciled["outcome"]["observed"], {"refs/heads/dev": self.candidate["commit_id"], REMOTE_LANE: self.ledger_tip})
        # Recovery records the lane publication as the publication itself would have.
        self.assertEqual(managed_lanes.last_publication(self.store.connection, "ledger")["tip"], self.ledger_tip)

    def test_death_before_the_push_is_reconciled_as_not_applied(self):
        with self.assertRaises(Crash):
            self.publish(hook=crash_at("group-before-push"))
        self.assertEqual(self.reconcile(self.only("publish")["id"])["state"], "not-applied")
        self.assertEqual(self.publish()["state"], "applied")

    def test_a_lost_acknowledgement_is_decided_by_the_read_back(self):
        real = upstream.push_atomic

        def lost(*args):
            real(*args)
            return 128, {}

        with mock.patch.object(upstream, "push_atomic", lost):
            result = self.publish()
        self.assertEqual((result["state"], result["outcome"]["push"]["status"]), ("applied", 128))

    def test_a_push_that_reports_success_without_effect_is_ambiguous(self):
        with mock.patch.object(upstream, "push_atomic", lambda *args: (0, {})):
            with self.assertRaises(GroupError) as caught:
                self.publish()
        self.assertEqual((caught.exception.code, caught.exception.reason), ("ambiguous_publication", "ambiguous"))
        self.assertEqual(self.only("publish")["state"], "ambiguous")

    def test_an_unreadable_upstream_after_the_push_is_ambiguous_until_reconciled(self):
        real = upstream.remote_refs
        calls = []

        def flaky(*args):
            calls.append(args)
            if len(calls) == 2:
                raise Failure("failed", "upstream", "connection reset")
            return real(*args)

        with mock.patch.object(upstream, "remote_refs", flaky):
            with self.assertRaises(GroupError) as caught:
                self.publish()
        self.assertEqual(caught.exception.code, "ambiguous_publication")
        row = self.only("publish")
        self.assertEqual((row["state"], row["outcome"]["observed"], row["outcome"]["readError"]), ("ambiguous", None, "connection reset"))
        self.assertEqual(self.reconcile(row["id"])["state"], "applied")

    def test_publication_requires_a_local_stage_and_the_coordinator(self):
        with self.assertRaises(GroupError) as caught:
            self.publish(as_context=context(roles={"staging"}))
        self.assertEqual(caught.exception.code, "policy_denied")
        git(self.repository, "update-ref", "refs/heads/dev", self.base)
        with self.assertRaises(GroupError) as caught:
            self.publish()
        self.assertEqual(caught.exception.reason, "authority-moved")

    def test_an_upstream_already_at_the_staged_values_is_recorded_without_a_push(self):
        git(self.repository, "push", "--quiet", str(self.upstream), f"{self.candidate['commit_id']}:refs/heads/dev", f"{self.ledger_tip}:{REMOTE_LANE}")
        result = self.publish()
        self.assertEqual((result["state"], result["outcome"]["push"]), ("applied", None))
        self.assertEqual(managed_lanes.last_publication(self.store.connection, "ledger")["tip"], self.ledger_tip)

    def test_a_lane_whose_record_left_the_staged_tip_is_not_published(self):
        # A recorded tip that does not contain the staged tip (here a rewrite from the target head).
        elsewhere = self.beyond(self.base, "lane rewritten away from the staged tip")
        self.authority.move_lane("ledger", elsewhere, cause="accept-external")
        with self.assertRaises(GroupError) as caught:
            self.publish()
        self.assertEqual((caught.exception.code, caught.exception.reason), ("stale_candidate", "lane-moved"))
        self.assertEqual(self.remote("refs/heads/dev"), self.base)
        self.assertIsNone(self.remote(REMOTE_LANE))

    def test_a_lane_already_published_beyond_its_staged_tip_is_verified_and_the_target_published_alone(self):
        # Stage group, then the lane advances legitimately and publish_lanes
        # publishes the later tip, which contains the staged tip.
        advanced = self.beyond(self.ledger_tip, "ledger advances after the group stage")
        self.authority.move_lane("ledger", advanced)
        status, lanes = managed_lanes.publish_lanes(self.authority.ctx, str(self.repository))
        self.assertEqual(status, "ok")
        self.assertIn({"lane": "ledger", "branch": "lanes/ledger", "tip": advanced, "remote_before": None}, lanes["published"])
        self.assertEqual(self.remote(REMOTE_LANE), advanced)
        result = self.publish()
        self.assertEqual(result["state"], "applied")
        self.assertEqual(self.remote("refs/heads/dev"), self.candidate["commit_id"])
        # The lane branch is verified, never pushed back to the staged tip.
        self.assertEqual(self.remote(REMOTE_LANE), advanced)
        self.assertEqual(set(result["outcome"]["push"]["refs"]), {"refs/heads/dev"})
        self.assertEqual(result["updates"], [
            {"ref": "refs/heads/dev", "remote": "refs/heads/dev", "new": self.candidate["commit_id"], "old": self.base},
            {"ref": LANE_REF, "remote": REMOTE_LANE, "new": advanced, "old": advanced, "staged": self.ledger_tip},
        ])
        self.assertEqual(result["outcome"]["lanePublications"], [])
        last = managed_lanes.last_publication(self.store.connection, "ledger")
        self.assertEqual(last["tip"], advanced)
        # The next sync verification finds the branch where the authority published it.
        status, verified = managed_lanes.verify_lanes(self.authority.ctx, str(self.repository))
        self.assertEqual((status, verified["parked"]), ("ok", []))
        self.assertEqual(self.publish()["id"], result["id"])

    def test_a_verified_lane_whose_target_push_is_rejected_is_not_applied(self):
        advanced = self.beyond(self.ledger_tip, "ledger advances after the group stage")
        self.authority.move_lane("ledger", advanced)
        managed_lanes.publish_lanes(self.authority.ctx, str(self.repository))
        (self.upstream / "refs" / "heads" / "dev.lock").write_text("held\n")
        with self.assertRaises(GroupError) as caught:
            self.publish()
        self.assertEqual(caught.exception.reason, "not-applied")
        self.assertEqual((self.remote("refs/heads/dev"), self.remote(REMOTE_LANE)), (self.base, advanced))
        (self.upstream / "refs" / "heads" / "dev.lock").unlink()
        self.assertEqual(self.publish()["state"], "applied")

    def test_a_verified_lane_branch_that_moves_during_the_push_makes_the_publication_ambiguous(self):
        # Git never sends an up-to-date ref, so a verified lane branch cannot
        # be fenced inside the atomic push; its read-back decides instead.
        advanced = self.beyond(self.ledger_tip, "ledger advances after the group stage")
        self.authority.move_lane("ledger", advanced)
        managed_lanes.publish_lanes(self.authority.ctx, str(self.repository))
        outside = self.beyond(advanced, "someone else moves the upstream lane branch")
        git(self.repository, "push", "--quiet", str(self.upstream), f"{outside}:refs/heads/scratch-outside")

        def move_branch(name, data):
            if name == "group-before-push":
                git(self.upstream, "update-ref", REMOTE_LANE, outside, advanced)

        with self.assertRaises(GroupError) as caught:
            self.publish(hook=move_branch)
        self.assertEqual((caught.exception.code, caught.exception.reason), ("ambiguous_publication", "ambiguous"))
        row = self.only("publish")
        self.assertEqual((row["state"], row["outcome"]["verifiedMoved"]), ("ambiguous", [REMOTE_LANE]))
        # The target push itself went through; nothing records the lane branch as published again.
        self.assertEqual((self.remote("refs/heads/dev"), self.remote(REMOTE_LANE)), (self.candidate["commit_id"], outside))
        self.assertEqual(managed_lanes.last_publication(self.store.connection, "ledger")["tip"], advanced)

    def moved_verified_branch(self):
        """Publish while someone else moves the verified ledger lane branch; return the ambiguous row and the outside tip."""
        advanced = self.beyond(self.ledger_tip, "ledger advances after the group stage")
        self.authority.move_lane("ledger", advanced)
        managed_lanes.publish_lanes(self.authority.ctx, str(self.repository))
        outside = self.beyond(advanced, "someone else moves the upstream lane branch")
        git(self.repository, "push", "--quiet", str(self.upstream), f"{outside}:refs/heads/scratch-outside")

        def move_branch(name, data):
            if name == "group-before-push":
                git(self.upstream, "update-ref", REMOTE_LANE, outside, advanced)

        with self.assertRaises(GroupError):
            self.publish(hook=move_branch)
        row = self.only("publish")
        self.assertEqual((row["state"], row["outcome"]["verifiedMoved"]), ("ambiguous", [REMOTE_LANE]))
        return row, advanced, outside

    def port(self, roles=None):
        from starlings import service_lanes

        service = service_lanes.LaneService(self.authority.ctx, self.authority.context if roles is None else context(roles=roles), self.repository)
        return service_lanes.LaneClient(service)

    def test_a_moved_verified_lane_branch_is_settled_by_reconcile_through_the_lane_port(self):
        # The target was published; the moved lane branch is outside movement
        # that the next lane verification parks, never published again.
        from starlings.service import Request

        row, advanced, outside = self.moved_verified_branch()
        retry = self.port().call(Request("lane.group.publish", {"candidateId": self.candidate["id"]}))
        self.assertEqual((retry.error.code, retry.error.api_code, retry.error.data), ("publication-pending", "ambiguous_publication", {"publicationId": row["id"]}))
        denied = self.port(roles={"staging"}).call(Request("lane.group.reconcile", {"publicationId": row["id"]}))
        self.assertEqual((denied.error.code, denied.error.data["requiredRole"]), ("policy_denied", "coordinator"))
        settled = self.port().call(Request("lane.group.reconcile", {"publicationId": row["id"]}))
        self.assertTrue(settled.ok, settled.error)
        self.assertEqual((settled.data["publication_id"], settled.data["state"]), (row["id"], "applied"))
        self.assertEqual(settled.data["outcome"]["verifiedMoved"], [REMOTE_LANE])
        self.assertTrue(settled.data["outcome"]["reconciled"])
        self.assertEqual((self.remote("refs/heads/dev"), self.remote(REMOTE_LANE)), (self.candidate["commit_id"], outside))
        self.assertEqual(managed_lanes.last_publication(self.store.connection, "ledger")["tip"], advanced)
        # Publishing again is a no-op on the applied journal, and the moved branch is parked for an operator.
        self.assertEqual(self.port().call(Request("lane.group.publish", {"candidateId": self.candidate["id"]})).data["state"], "applied")
        _, verified = managed_lanes.verify_lanes(self.authority.ctx, str(self.repository))
        self.assertEqual([item["lane"] for item in verified["parked"]], ["ledger"])
        self.assertIsNotNone(managed_lanes.open_park(self.store.connection, "ledger"))

    def test_a_moved_verified_lane_branch_can_be_resolved_by_an_operator_through_the_lane_port(self):
        from starlings.service import Request

        row, _, _ = self.moved_verified_branch()
        refused = self.port().call(Request("lane.group.resolve", {"publicationId": row["id"], "outcome": "maybe", "review": "review:op"}))
        self.assertEqual((refused.error.status, refused.error.api_code), ("invalid", "invalid_request"))
        resolved = self.port().call(Request("lane.group.resolve", {"publicationId": row["id"], "outcome": "applied", "review": "review:op"}))
        self.assertTrue(resolved.ok, resolved.error)
        self.assertEqual((resolved.data["state"], resolved.data["outcome"]["resolution"]["outcome"]), ("applied", "applied"))
        again = self.port().call(Request("lane.group.resolve", {"publicationId": row["id"], "outcome": "applied", "review": "review:op"}))
        self.assertEqual(again.error.code, "not-ambiguous")
        unknown = self.port().call(Request("lane.group.reconcile", {"publicationId": "gpub_unknown"}))
        self.assertEqual((unknown.error.status, unknown.error.api_code), ("invalid", "invalid_request"))

    def test_a_lost_lane_lease_is_caught_right_before_the_push(self):
        def take_lane_leases(name, data):
            if name == "group-before-push":
                # The lane lease expired while the publication waited and another holder took it.
                with self.store.transaction() as connection:
                    connection.execute("DELETE FROM leases WHERE resource LIKE 'managed-lane:%'")
                self.store.acquire(f"managed-lane:{self.repository}:ledger", "another-holder", 600)

        with self.assertRaises(GroupError) as caught:
            self.publish(hook=take_lane_leases)
        self.assertEqual((caught.exception.code, caught.exception.reason), ("parked_conflict", "lease-lost"))
        self.assertEqual(self.remote("refs/heads/dev"), self.base)
        self.assertIsNone(self.remote(REMOTE_LANE))
        self.assertEqual(self.reconcile(self.only("publish")["id"])["state"], "not-applied")


class GroupStageGuardTests(GroupPublishCase):
    """The group stage passes every guard ``stage`` passes before it moves the integration target."""

    def assert_nothing_staged(self):
        self.assertEqual(self.local("refs/heads/dev"), self.base)
        self.assertEqual(self.local(LANE_REF), self.ledger_tip)
        self.assertEqual(group_publish.publications(self.store, self.candidate["id"], "stage"), [])

    def test_a_target_lease_held_by_another_owner_is_refused(self):
        lease = self.store.acquire(f"target:{self.repository}:refs/heads/dev", "someone-else", 600)
        with self.assertRaises(GroupError) as caught:
            self.stage()
        self.assertEqual((caught.exception.code, caught.exception.reason), ("parked_conflict", "lease-held"))
        self.assert_nothing_staged()
        self.store.release(lease)
        self.assertEqual(self.stage()["state"], "applied")
        # The stage released its own lease.
        self.assertIsNone(self.store.connection.execute("SELECT 1 FROM leases WHERE resource = ?", (f"target:{self.repository}:refs/heads/dev",)).fetchone())

    def test_an_open_release_window_is_refused(self):
        with audit.scope(self.store, method="release.execute", operation_id="group-window", correlation_id="corr-group-window",
                         principal_id="release-owner", mode="cooperative", generation="group-test", configuration_digest="sha256:" + "f" * 64) as scope:
            release_windows.begin(self.store, str(self.repository), "refs/heads/main", operation_id=scope.operation_id,
                                  correlation_id=scope.correlation_id, request_digest="e" * 64)
        with self.assertRaises(GroupError) as caught:
            self.stage()
        self.assertEqual((caught.exception.code, caught.exception.reason), ("parked_conflict", "release-window-active"))
        self.assert_nothing_staged()

    def test_a_parked_target_is_refused(self):
        provenance.park(self.store, str(self.repository), "refs/heads/dev", expected_head=self.base, observed_head=self.base,
                        baseline=None, reason="provenance-unexplained")
        with self.assertRaises(GroupError) as caught:
            self.stage()
        self.assertEqual(caught.exception.code, "parked_conflict")
        self.assert_nothing_staged()

    def test_the_stage_records_provenance_that_explains_the_new_head(self):
        provenance.set_active_baseline(self.store, self.repository, str(self.repository), "refs/heads/dev", self.base,
                                       expected_version=0, expected_record_id=None)
        self.stage()
        verified = provenance.verify_staged_history(self.store, self.repository, str(self.repository), "refs/heads/dev",
                                                    self.candidate["commit_id"], required=True, ctx=self.authority.ctx)
        self.assertEqual((verified["status"], verified["transitions"]), ("verified", 1))
        # An unexplained head on top would not verify: the record is what explains this one.
        moved = self.authority.advance_target({"shared.txt": "alpha\nbeta\ngamma\ndelta\n"})
        with self.assertRaises(provenance.ProvenanceError):
            provenance.verify_staged_history(self.store, self.repository, str(self.repository), "refs/heads/dev", moved, required=True, ctx=self.authority.ctx)

    def enroll(self):
        provenance.set_active_baseline(self.store, self.repository, str(self.repository), "refs/heads/dev", self.base,
                                       expected_version=0, expected_record_id=None)

    def verify_new_head(self):
        return provenance.verify_staged_history(self.store, self.repository, str(self.repository), "refs/heads/dev",
                                                self.candidate["commit_id"], required=True, ctx=self.authority.ctx)

    def test_a_stage_recovered_by_reconcile_records_the_same_provenance(self):
        self.enroll()
        with self.assertRaises(Crash):
            self.stage(hook=crash_at("group-after-write"))
        row = self.only("stage")
        self.assertEqual(row["state"], "intent")
        with self.assertRaises(provenance.ProvenanceError):
            self.verify_new_head()
        reconciled = self.reconcile(row["id"])
        self.assertEqual(reconciled["state"], "applied")
        self.assertTrue(reconciled["outcome"]["provenance"].startswith("staged-candidate-provenance:"))
        self.assertEqual(self.verify_new_head()["status"], "verified")
        # The recorded provenance names the reviews that authorized the write.
        [candidate_id] = [row["candidate_id"] for row in self.store.connection.execute(
            "SELECT candidate_id FROM staged_candidate_provenance WHERE candidate_commit = ?", (self.candidate["commit_id"],))]
        record = provenance.get_staged_candidate(self.store, str(self.repository), "refs/heads/dev", candidate_id)
        self.assertEqual(record["policy_digest"], self.authority.trusted["digest"])
        reviews = [item["id"] for item in stage_groups.reviews(self.store, self.candidate["id"])]
        self.assertEqual({entry[3] for entry in record["assembly"]["entries"]}, {"group-review:" + ",".join(reviews)})

    def test_a_stage_resolved_as_applied_records_the_same_provenance(self):
        self.enroll()
        with self.assertRaises(Crash):
            self.stage(hook=crash_at("group-after-write"))
        # A descendant is not exactly the journalled value: not evidence that this write applied.
        ahead = self.beyond(self.candidate["commit_id"], "beyond the candidate")
        git(self.repository, "update-ref", "refs/heads/dev", ahead)
        row = self.reconcile(self.only("stage")["id"])
        self.assertEqual(row["state"], "ambiguous")
        with self.assertRaises(GroupError) as caught:
            self.resolve(row["id"], "applied")
        self.assertEqual((caught.exception.reason, caught.exception.data["refs"]), ("not-applied-exactly", ["refs/heads/dev"]))
        git(self.repository, "update-ref", "refs/heads/dev", self.candidate["commit_id"])
        resolved = self.resolve(row["id"], "applied")
        self.assertEqual(resolved["state"], "applied")
        self.assertTrue(resolved["outcome"]["provenance"].startswith("staged-candidate-provenance:"))
        self.assertEqual(self.verify_new_head()["status"], "verified")

    def test_a_protected_authority_admits_the_journalled_group_stage_through_its_hook(self):
        self.assertEqual(enforcement.protect(self.authority.ctx, str(self.repository))[0], "ok")
        self.assertEqual(self.stage()["state"], "applied")
        self.assertEqual(self.local("refs/heads/dev"), self.candidate["commit_id"])
        # Without an intent the same hook refuses a direct write of the target.
        refused = git(self.repository, "-c", "core.hooksPath=hooks", "update-ref", "refs/heads/dev", self.base, check=False)
        self.assertEqual(self.local("refs/heads/dev"), self.candidate["commit_id"], refused)

    def test_a_modified_protect_hook_blocks_the_stage_unless_unprotected_is_allowed(self):
        enforcement.protect(self.authority.ctx, str(self.repository))
        (self.repository / "hooks" / "reference-transaction").write_text("#!/bin/sh\nexit 0\n")
        with self.assertRaises(GroupError) as caught:
            self.stage()
        self.assertEqual((caught.exception.code, caught.exception.reason), ("parked_conflict", "unprotected-authority"))
        self.assert_nothing_staged()
        self.assertEqual(self.stage(allow_unprotected=True)["state"], "applied")

    def test_extra_updates_may_name_only_member_lane_refs_verified_at_their_tips(self):
        cases = (
            (("refs/heads/main", self.reports_tip, None), "gated-ref"),
            (("refs/starlings/b1/lanes/ledger", self.ledger_tip, None), "gated-ref"),
            ((managed_lanes.lane_ref("other"), self.ledger_tip, self.ledger_tip), "gated-ref"),
            ((REMOTE_LANE, self.ledger_tip, None), "ref-not-allowed"),
            (("refs/heads/feature", self.ledger_tip, None), "ref-not-allowed"),
            ((LANE_REF, self.reports_tip, self.reports_tip), "lane-ref-not-member-tip"),
            ((LANE_REF, self.ledger_tip, None), "lane-ref-moves"),
            ((LANE_REF, self.ledger_tip, self.base), "lane-ref-moves"),
        )
        for update, reason in cases:
            with self.subTest(ref=update[0], reason=reason), self.assertRaises(GroupError) as caught:
                self.stage(extra_updates=(update,))
            self.assertEqual(caught.exception.reason, reason)
        self.assertIsNone(self.local("refs/heads/main"))
        self.assert_nothing_staged()

    def test_a_lane_ref_away_from_its_recorded_tip_is_never_moved_back(self):
        # The authority lane ref left the recorded tip the candidate used: the
        # group only verifies it, so the stage writes nothing and leaves the
        # difference to the managed-lane park.
        ahead = self.beyond(self.ledger_tip, "ahead of the candidate")
        git(self.repository, "update-ref", LANE_REF, ahead)
        with self.assertRaises(GroupError) as caught:
            self.stage()
        self.assertEqual((caught.exception.code, caught.exception.reason), ("stale_candidate", "not-applied"))
        self.assertEqual(self.local(LANE_REF), ahead)
        self.assertEqual(self.local("refs/heads/dev"), self.base)

    def test_a_retry_with_different_updates_is_an_idempotency_conflict(self):
        first = self.stage()
        with self.assertRaises(GroupError) as caught:
            self.stage(extra_updates=())
        self.assertEqual((caught.exception.code, caught.exception.reason), ("idempotency_conflict", "different-updates"))
        self.assertEqual(self.stage()["id"], first["id"])

    def test_a_concurrent_second_attempt_is_refused_as_pending_not_as_a_database_error(self):
        with self.assertRaises(Crash):
            self.stage(hook=crash_at("group-before-write"))
        # The outer check misses the open intent (as a racing attempt would);
        # the check inside the intent transaction still refuses it.
        real = group_publish._pending_in
        calls = []

        def racing(connection, candidate_id, kind):
            calls.append(kind)
            return None if len(calls) == 1 else real(connection, candidate_id, kind)

        with mock.patch.object(group_publish, "_pending_in", racing), self.assertRaises(GroupError) as caught:
            self.stage()
        self.assertEqual((caught.exception.code, caught.exception.reason), ("parked_conflict", "publication-pending"))

    def test_policies_without_managed_lanes_or_on_another_branch_are_refused(self):
        self.authority.trust(text=batch_lane_policy(self.mirror))
        with self.assertRaises(GroupError) as caught:
            self.stage()
        self.assertEqual((caught.exception.code, caught.exception.reason), ("unsupported", "not-managed-lanes"))
        self.assert_nothing_staged()


def batch_lane_policy(authority):
    data = preset("each-lane-release")
    data["project"] = "group-fixture"
    data["authority"] = authority
    return render(data)


class GroupPublishGuardTests(GroupPublishCase):
    """The publication holds every target lease, uses only the trusted upstream and needs managed lanes with a mirror."""

    def setUp(self):
        super().setUp()
        self.stage()

    def assert_nothing_pushed(self):
        self.assertEqual(self.remote("refs/heads/dev"), self.base)
        self.assertIsNone(self.remote(REMOTE_LANE))
        self.assertEqual(group_publish.publications(self.store, self.candidate["id"], "publish"), [])

    def test_a_mirror_policy_without_managed_lanes_is_refused_before_any_push(self):
        self.authority.trust(text=batch_lane_policy(self.mirror))
        with self.assertRaises(GroupError) as caught:
            self.publish()
        self.assertEqual((caught.exception.code, caught.exception.reason), ("unsupported", "not-managed-lanes"))
        self.assert_nothing_pushed()

    def test_a_local_bare_managed_policy_is_refused_before_any_push(self):
        self.authority.trust()
        with self.assertRaises(GroupError) as caught:
            self.publish()
        self.assertEqual((caught.exception.code, caught.exception.reason), ("unsupported", "not-mirror"))
        self.assert_nothing_pushed()

    def test_the_upstream_is_the_trusted_policys_not_the_callers(self):
        with self.assertRaises(TypeError):
            group_publish.publish_group(self.authority.ctx, self.authority.context, self.candidate["id"], url=str(self.authority.root / "elsewhere.git"))
        elsewhere = self.authority.root / "elsewhere.git"
        git(self.authority.root, "init", "--quiet", "--bare", "--initial-branch=dev", str(elsewhere))
        git(self.repository, "push", "--quiet", str(elsewhere), f"{self.base}:refs/heads/dev")
        self.authority.trust(authority={"mode": "mirror", "upstream": str(elsewhere)})
        self.assertEqual(self.publish()["destination"], str(elsewhere))
        self.assertEqual(git(elsewhere, "rev-parse", "refs/heads/dev"), self.candidate["commit_id"])
        self.assertEqual(self.remote("refs/heads/dev"), self.base)
        self.assertIsNone(self.remote(REMOTE_LANE))

    def test_a_held_target_lease_or_release_window_is_refused_before_any_push(self):
        lease = self.store.acquire(f"target:{self.repository}:refs/heads/main", "someone-else", 600)
        with self.assertRaises(GroupError) as caught:
            self.publish()
        self.assertEqual((caught.exception.code, caught.exception.reason), ("parked_conflict", "lease-held"))
        self.assert_nothing_pushed()
        self.store.release(lease)
        with audit.scope(self.store, method="release.execute", operation_id="group-window", correlation_id="corr-group-window",
                         principal_id="release-owner", mode="cooperative", generation="group-test", configuration_digest="sha256:" + "f" * 64) as scope:
            release_windows.begin(self.store, str(self.repository), "refs/heads/main", operation_id=scope.operation_id,
                                  correlation_id=scope.correlation_id, request_digest="e" * 64)
        with self.assertRaises(GroupError) as caught:
            self.publish()
        self.assertEqual((caught.exception.code, caught.exception.reason), ("parked_conflict", "release-window-active"))
        self.assert_nothing_pushed()

    def test_a_lane_branch_moved_upstream_outside_the_authority_is_never_overwritten(self):
        ahead = self.beyond(self.ledger_tip, "pushed to the lane branch outside the authority")
        git(self.repository, "push", "--quiet", str(self.upstream), f"{ahead}:{REMOTE_LANE}")
        with self.assertRaises(GroupError) as caught:
            self.publish()
        self.assertEqual((caught.exception.code, caught.exception.reason), ("stale_candidate", "upstream-moved"))
        self.assertEqual(self.remote(REMOTE_LANE), ahead)
        self.assertEqual(self.remote("refs/heads/dev"), self.base)

    def test_a_lane_branch_last_published_ahead_of_the_tip_is_never_rewound(self):
        # The authority last published the lane branch at a commit beyond the
        # lane's current tip: publishing the tip there would rewind it.
        ahead = self.beyond(self.ledger_tip, "published, then the lane was moved back")
        git(self.repository, "push", "--quiet", str(self.upstream), f"{ahead}:{REMOTE_LANE}")
        with self.store.transaction() as connection:
            managed_lanes._record_publication(connection, "ledger", "lanes/ledger", ahead, None, self.store.clock())
        with self.assertRaises(GroupError) as caught:
            self.publish()
        self.assertEqual((caught.exception.code, caught.exception.reason), ("policy_denied", "non-fast-forward"))
        self.assertEqual(self.remote(REMOTE_LANE), ahead)
        self.assertEqual(self.remote("refs/heads/dev"), self.base)


class UnguardedJournalTests(GroupPublishCase):
    """A stage row written without the stage guards (as an older build or a hostile writer could) never publishes a rewind."""

    def inject(self, updates):
        with self.store.transaction() as connection:
            connection.execute(
                "INSERT INTO lane_group_publications(id, candidate_id, kind, destination, updates_json, state, outcome_json, created, updated) "
                "VALUES ('gpub_unguarded', ?, 'stage', ?, ?, 'applied', '{}', ?, ?)",
                (self.candidate["id"], str(self.repository), json.dumps(updates, sort_keys=True), self.store.clock() + 1, self.store.clock() + 1))

    def test_a_staged_target_rewind_is_never_pushed(self):
        ahead = self.beyond(self.base, "the upstream target is ahead")
        git(self.repository, "push", "--quiet", str(self.upstream), f"{ahead}:refs/heads/dev")
        self.inject([{"ref": "refs/heads/dev", "new": self.base, "old": ahead}])
        with self.assertRaises(GroupError) as caught:
            self.publish()
        self.assertEqual((caught.exception.code, caught.exception.reason), ("policy_denied", "non-fast-forward"))
        self.assertEqual(self.remote("refs/heads/dev"), ahead)

    def test_a_staged_lane_item_that_moves_its_lane_ref_never_rewinds_the_lane_branch(self):
        ahead = self.beyond(self.ledger_tip, "published ahead of the staged tip")
        git(self.repository, "push", "--quiet", str(self.upstream), f"{ahead}:{REMOTE_LANE}")
        with self.store.transaction() as connection:
            managed_lanes._record_publication(connection, "ledger", "lanes/ledger", ahead, None, self.store.clock())
        git(self.repository, "update-ref", "refs/heads/dev", self.candidate["commit_id"])
        self.inject([{"ref": "refs/heads/dev", "new": self.candidate["commit_id"], "old": self.base},
                     {"ref": LANE_REF, "new": self.ledger_tip, "old": ahead}])
        with self.assertRaises(GroupError) as caught:
            self.publish()
        self.assertEqual((caught.exception.code, caught.exception.reason), ("policy_denied", "non-fast-forward"))
        self.assertEqual((self.remote(REMOTE_LANE), self.remote("refs/heads/dev")), (ahead, self.base))


class GroupOutcomeResolutionTests(GroupPublishCase):
    def setUp(self):
        super().setUp()
        self.stage()

    def test_an_atomic_push_rejected_for_every_ref_is_not_applied_even_if_a_ref_moved(self):
        other = self.authority.commit("other", {"other.txt": "x\n"}, "someone else's lane work")

        def race(name, data):
            if name == "group-before-push":
                git(self.repository, "push", "--quiet", str(self.upstream), f"{other}:{REMOTE_LANE}")

        with self.assertRaises(GroupError) as caught:
            self.publish(hook=race)
        self.assertEqual((caught.exception.code, caught.exception.reason), ("stale_candidate", "not-applied"))
        row = self.only("publish")
        self.assertEqual(row["state"], "not-applied")
        self.assertEqual(row["outcome"]["observed"], {"refs/heads/dev": self.base, REMOTE_LANE: other})
        self.assertEqual({item["flag"] for item in row["outcome"]["push"]["refs"].values()}, {"!"})

    def test_an_ambiguous_publication_has_an_audited_operator_resolution(self):
        with mock.patch.object(upstream, "push_atomic", lambda *args: (0, {})):
            with self.assertRaises(GroupError):
                self.publish()
        row = self.only("publish")
        self.assertEqual(row["state"], "ambiguous")
        with self.assertRaises(GroupError) as caught:
            self.resolve(row["id"], "applied")
        self.assertEqual(caught.exception.reason, "not-applied-exactly")
        with self.assertRaises(GroupError) as caught:
            group_publish.resolve(self.authority.ctx, context(roles={"staging"}), row["id"], outcome="not-applied", review="review:x")
        self.assertEqual(caught.exception.code, "policy_denied")
        resolved = self.resolve(row["id"], "not-applied")
        self.assertEqual(resolved["state"], "not-applied")
        self.assertEqual(resolved["outcome"]["resolution"], {"outcome": "not-applied", "review": "review:operator", "by": "cooperative-local-owner"})
        events = [json.loads(item["record"]) for item in self.store.connection.execute(
            "SELECT record FROM audit_events WHERE event = 'lane-stage-group' ORDER BY created, rowid")]
        self.assertEqual(events[-1]["reason"], "operator-resolution: review:operator")
        with self.assertRaises(GroupError) as caught:
            self.resolve(row["id"], "not-applied")
        self.assertEqual(caught.exception.reason, "not-ambiguous")
        self.assertEqual(self.publish()["state"], "applied")

    def test_resolving_as_applied_needs_the_new_values_upstream(self):
        with mock.patch.object(upstream, "push_atomic", lambda *args: (0, {})):
            with self.assertRaises(GroupError):
                self.publish()
        row = self.only("publish")
        git(self.repository, "push", "--quiet", str(self.upstream), f"{self.candidate['commit_id']}:refs/heads/dev", f"{self.ledger_tip}:{REMOTE_LANE}")
        # The reconcile read-back now decides it; resolve is only for what it cannot.
        self.assertEqual(self.reconcile(row["id"])["state"], "applied")


class LaneNamespaceTests(GroupPublishCase):
    """Group staging and publication against the managed-lane ref namespace and its verification."""

    def setUp(self):
        super().setUp()
        # authority sync reads both branches of the staging and release pair.
        git(self.repository, "update-ref", "refs/heads/main", self.base)
        git(self.repository, "push", "--quiet", str(self.upstream), "refs/heads/main:refs/heads/main")

    def test_stage_publish_then_authority_sync_parks_no_lane(self):
        self.stage(extra_updates=((LANE_REF, self.ledger_tip, self.ledger_tip),
                                  (managed_lanes.lane_ref("reports"), self.reports_tip, self.reports_tip)))
        published = self.publish()
        self.assertEqual(published["outcome"]["lanePublications"], ["ledger", "reports"])
        self.assertEqual(self.remote("refs/heads/lanes/reports"), self.reports_tip)
        status, synced = upstream.sync(self.authority.ctx, str(self.repository))
        self.assertEqual(status, "ok", synced)
        lanes = synced["lanes"]
        self.assertEqual((lanes["parked"], lanes["deferred"]), ([], []))
        self.assertEqual(sorted((item["lane"], item["state"], item["tip"]) for item in lanes["verified"]),
                         [("ledger", "published", self.ledger_tip), ("reports", "published", self.reports_tip)])
        for lane in ("ledger", "reports"):
            self.assertIsNone(managed_lanes.open_park(self.store.connection, lane))

    def test_a_lane_that_advanced_after_the_stage_still_publishes_the_staged_tip(self):
        self.stage()
        moved = self.authority.commit("ledger", {"ledger.txt": "total = 2\n"}, "more ledger work")
        self.authority.move_lane("ledger", moved)
        published = self.publish()
        self.assertEqual((published["state"], published["outcome"]["lanePublications"]), ("applied", ["ledger"]))
        self.assertEqual((self.remote("refs/heads/dev"), self.remote(REMOTE_LANE)), (self.candidate["commit_id"], self.ledger_tip))
        self.assertEqual(managed_lanes.last_publication(self.store.connection, "ledger")["tip"], self.ledger_tip)
        self.assertEqual((self.local(LANE_REF), managed_lanes.current_tip(self.store.connection, "ledger")["tip"]), (moved, moved))
        status, synced = upstream.sync(self.authority.ctx, str(self.repository))
        self.assertEqual(status, "ok", synced)
        self.assertEqual(synced["lanes"]["parked"], [])
        self.assertIsNone(managed_lanes.open_park(self.store.connection, "ledger"))

    def test_a_lane_branch_left_unpublished_by_the_group_still_verifies(self):
        self.stage()
        self.publish()
        status, synced = upstream.sync(self.authority.ctx, str(self.repository))
        self.assertEqual(status, "ok", synced)
        self.assertEqual(synced["lanes"]["parked"], [])
        self.assertEqual({item["lane"]: item["state"] for item in synced["lanes"]["verified"]}, {"ledger": "published", "reports": "unpublished"})

    def test_a_protected_authority_verifies_lane_refs_through_its_hook_and_never_protects_them(self):
        self.assertEqual(enforcement.protect(self.authority.ctx, str(self.repository))[0], "ok")
        protected = enforcement.probe(self.authority.ctx.root, str(self.repository))["protected_refs"]
        self.assertFalse([ref for ref in protected if ref.startswith(managed_lanes.LANE_REF_PREFIX)])
        outside = self.beyond(self.ledger_tip, "outside the record")

        def move_lane(name, data):
            if name == "group-before-write":
                git(self.repository, "update-ref", LANE_REF, outside)

        # A lane ref that left its tip fails the verify line: the hooked transaction writes nothing.
        with self.assertRaises(GroupError) as caught:
            self.stage(hook=move_lane)
        self.assertEqual(caught.exception.reason, "not-applied")
        self.assertEqual(self.local("refs/heads/dev"), self.base)
        git(self.repository, "update-ref", LANE_REF, self.ledger_tip)
        # The same stage with the lane ref at its tip passes the hook and verifies it.
        staged = self.stage()
        self.assertEqual(staged["state"], "applied")
        self.assertEqual((self.local("refs/heads/dev"), self.local(LANE_REF)), (self.candidate["commit_id"], self.ledger_tip))
        # Managed-lane verification still finds the lane ref at its recorded tip.
        status, verified = managed_lanes.verify_lanes(self.authority.ctx, str(self.repository))
        self.assertEqual(verified["parked"], [])


# Protected staging gates, by the batch-lane stage's rule: a scope other than
# none, or any required approval.
GATED = (("full", {"scope": "full", "checks": ["example"]}), ("approvals", {"scope": "none", "approvals": 1}))


class GatedTargetTests(GroupPublishCase):
    """Only promote advances a gated target: a group never writes or publishes one, locally or upstream."""

    def gated(self, gate):
        self.authority.trust(authority=self.mirror, staging_gate=gate)

    def denials(self, reason):
        events = [json.loads(row["record"]) for row in self.store.connection.execute(
            "SELECT record FROM audit_events WHERE event = 'lane-stage-group' ORDER BY created, rowid")]
        return [event for event in events if event.get("outcome") == "denied" and event.get("reason", "").startswith(reason + ":")]

    def assert_untouched(self, staged=False):
        self.assertEqual(self.local("refs/heads/dev"), self.candidate["commit_id"] if staged else self.base)
        self.assertEqual(self.local(LANE_REF), self.ledger_tip)
        self.assertEqual(self.remote("refs/heads/dev"), self.base)
        self.assertIsNone(self.remote(REMOTE_LANE))
        self.assertEqual(group_publish.publications(self.store, self.candidate["id"], "publish"), [])
        self.assertEqual(self.store.connection.execute("SELECT count(*) FROM promotions").fetchone()[0], 0)

    def test_a_gated_staging_target_refuses_the_group_stage_and_writes_nothing(self):
        for label, gate in GATED:
            with self.subTest(label):
                self.gated(gate)
                before = len(self.denials("gated-target"))
                with self.assertRaises(GroupError) as caught:
                    self.stage()
                self.assertEqual((caught.exception.code, caught.exception.reason), ("policy_denied", "gated-target"))
                self.assertEqual(caught.exception.data["target"], "refs/heads/dev")
                self.assertEqual(group_publish.publications(self.store, self.candidate["id"], "stage"), [])
                self.assertEqual(len(self.denials("gated-target")), before + 1)
                self.assert_untouched()

    def test_a_gated_staging_target_refuses_the_publication_of_an_earlier_stage(self):
        # A stage applied while the target was ungated (or journalled by an
        # earlier build) is never published once the trusted policy gates it.
        self.stage()
        for label, gate in GATED:
            with self.subTest(label):
                self.gated(gate)
                before = len(self.denials("gated-target"))
                with self.assertRaises(GroupError) as caught:
                    self.publish()
                self.assertEqual((caught.exception.code, caught.exception.reason), ("policy_denied", "gated-target"))
                self.assertEqual(len(self.denials("gated-target")), before + 1)
                self.assert_untouched(staged=True)

    def test_a_gate_that_cannot_be_read_refuses_both_steps(self):
        real = group_publish.trusted_policy

        def unreadable(ctx, digest):
            policy = json.loads(json.dumps(real(ctx, digest)))
            del policy["gates"]["staging"]
            return policy

        with mock.patch.object(group_publish, "trusted_policy", unreadable), self.assertRaises(GroupError) as caught:
            self.stage()
        self.assertEqual((caught.exception.code, caught.exception.reason), ("policy_denied", "gated-target"))
        self.assert_untouched()
        self.stage()
        with mock.patch.object(group_publish, "trusted_policy", unreadable), self.assertRaises(GroupError) as caught:
            self.publish()
        self.assertEqual((caught.exception.code, caught.exception.reason), ("policy_denied", "gated-target"))
        self.assert_untouched(staged=True)

    def test_a_gate_trusted_while_the_stage_waits_for_its_lease_refuses_the_write(self):
        real = group_publish.stage_write_admission
        calls = []

        def trust_gate_first(*args, **kwargs):
            # Policy trust takes the same target lease, so it completes before the stage holds it.
            if not calls:
                calls.append(True)
                self.gated(GATED[0][1])
            return real(*args, **kwargs)

        with mock.patch.object(group_publish, "stage_write_admission", trust_gate_first), self.assertRaises(GroupError) as caught:
            self.stage()
        self.assertEqual((caught.exception.code, caught.exception.reason), ("stale_candidate", "policy-changed"))
        self.assertEqual(group_publish.publications(self.store, self.candidate["id"], "stage"), [])
        self.assert_untouched()

    def test_an_ungated_target_still_stages_and_publishes(self):
        self.gated({"scope": "none", "approvals": 0})
        self.assertEqual(self.stage()["state"], "applied")
        self.assertEqual(self.publish()["state"], "applied")
        self.assertEqual((self.remote("refs/heads/dev"), self.remote(REMOTE_LANE)), (self.candidate["commit_id"], self.ledger_tip))
        self.assertEqual(self.denials("gated-target"), [])

    def test_reconcile_still_records_a_stage_written_before_the_gate(self):
        # Recovery never writes a ref; it records what an earlier write did.
        with self.assertRaises(Crash):
            self.stage(hook=crash_at("group-after-write"))
        self.gated(GATED[0][1])
        self.assertEqual(self.reconcile(self.only("stage")["id"])["state"], "applied")
        with self.assertRaises(GroupError) as caught:
            self.publish()
        self.assertEqual(caught.exception.reason, "gated-target")
        self.assertEqual(self.remote("refs/heads/dev"), self.base)


class GroupLandsSingleStageTests(GroupPublishCase):
    """A group stage ends, as landed, every open single-lane stage whose tip the new target contains."""

    def single_stage(self, lane, tip, batch="b-single"):
        with self.store.transaction() as c:
            c.execute("INSERT OR IGNORE INTO managed_lane_batches VALUES (?, ?, 'refs/heads/dev', ?, 'fixture', 1, NULL)",
                      (batch, str(self.repository), self.base))
            seq = c.execute("INSERT INTO lane_ready(lane_id, tip, target_ref, target_head, first_ready, cleared, clear_reason) "
                            "VALUES (?, ?, 'refs/heads/dev', ?, 1, 1, 'staged')", (lane, tip, self.base)).lastrowid
            c.execute("INSERT INTO lane_stages(id, batch, lane_id, ready_seq, tip, target_ref, target_head, refreshed_from, created) "
                      "VALUES (?, ?, ?, ?, ?, 'refs/heads/dev', ?, NULL, 1)", (f"lstage_{lane}", batch, lane, seq, tip, self.base))
        return f"lstage_{lane}"

    def stage_end(self, stage_id):
        return tuple(self.store.connection.execute("SELECT ended IS NOT NULL, end_reason FROM lane_stages WHERE id = ?", (stage_id,)).fetchone())

    def test_a_member_staged_singly_ends_landed_in_the_closing_transaction(self):
        staged = self.single_stage("ledger", self.ledger_tip)
        other = self.authority.commit("elsewhere", {"elsewhere.txt": "outside the group\n"}, "not in the group")
        self.authority.lane("elsewhere", other)
        outside = self.single_stage("elsewhere", other)
        result = self.stage()
        self.assertEqual(result["outcome"]["landedStages"], [staged])
        self.assertEqual(self.stage_end(staged), (1, "landed"))
        self.assertEqual(self.stage_end(outside), (0, None))

    def test_a_reconciled_stage_ends_the_single_stage_landed(self):
        staged = self.single_stage("reports", self.reports_tip)
        with self.assertRaises(Crash):
            self.stage(hook=crash_at("group-after-write"))
        self.assertEqual(self.stage_end(staged), (0, None))
        reconciled = self.reconcile(self.only("stage")["id"])
        self.assertEqual(reconciled["outcome"]["landedStages"], [staged])
        self.assertEqual(self.stage_end(staged), (1, "landed"))

    def test_a_stage_resolved_applied_ends_the_single_stage_landed(self):
        staged = self.single_stage("ledger", self.ledger_tip)
        with self.assertRaises(Crash):
            self.stage(hook=crash_at("group-after-write"))
        git(self.repository, "update-ref", "refs/heads/dev", self.beyond(self.candidate["commit_id"]))
        row = self.reconcile(self.only("stage")["id"])
        self.assertEqual((row["state"], self.stage_end(staged)), ("ambiguous", (0, None)))
        git(self.repository, "update-ref", "refs/heads/dev", self.candidate["commit_id"])
        resolved = self.resolve(row["id"], "applied")
        self.assertEqual(resolved["outcome"]["landedStages"], [staged])
        self.assertEqual(self.stage_end(staged), (1, "landed"))

    def test_a_stage_that_did_not_apply_ends_no_single_stage(self):
        staged = self.single_stage("ledger", self.ledger_tip)
        outside = self.beyond(self.ledger_tip, "outside the record")

        def move_lane(name, data):
            if name == "group-before-write":
                git(self.repository, "update-ref", LANE_REF, outside)

        with self.assertRaises(GroupError):
            self.stage(hook=move_lane)
        self.assertEqual(self.stage_end(staged), (0, None))


if __name__ == "__main__":
    unittest.main()
