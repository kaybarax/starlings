"""All-or-nothing group staging and publication with the exact outcome journalled, under injected faults."""

import json
import unittest
from unittest import mock

from fixtures import git
from group_fixtures import Authority, context
from starlings import audit, enforcement, group_publish, managed_lanes, provenance, release_windows, stage_groups, upstream
from starlings.batches import Failure
from starlings.lane_deps import Edge, TaskState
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

    def test_a_stale_or_unreviewed_candidate_or_unmet_prerequisite_is_refused_before_any_journal(self):
        with self.assertRaises(GroupError) as caught:
            self.stage(as_context=context(roles={"worker"}))
        self.assertEqual(caught.exception.code, "policy_denied")
        edges = (Edge("ledger", "t-ledger", "schema", "t-schema"), Edge("reports", "t-reports", "ledger", "t-ledger"))
        tasks = (TaskState("ledger", "t-ledger", "ready"), TaskState("reports", "t-reports", "ready"), TaskState("schema", "t-schema", "pending"))
        with self.assertRaises(GroupError) as caught:
            self.stage(dependencies=(edges, tasks))
        self.assertEqual((caught.exception.code, sorted(caught.exception.data["lanes"])), ("missing_dependency", ["ledger"]))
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

    def test_satisfied_prerequisites_inside_the_group_allow_the_stage(self):
        edges = (Edge("reports", "t-reports", "ledger", "t-ledger"),)
        tasks = (TaskState("ledger", "t-ledger", "ready"), TaskState("reports", "t-reports", "ready"))
        self.assertEqual(self.stage(dependencies=(edges, tasks))["state"], "applied")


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

    def test_a_lane_whose_recorded_tip_moved_since_staging_is_not_published(self):
        moved = self.authority.commit("ledger", {"ledger.txt": "total = 2\n"}, "more ledger work")
        self.authority.move_lane("ledger", moved)
        with self.assertRaises(GroupError) as caught:
            self.publish()
        self.assertEqual((caught.exception.code, caught.exception.reason), ("stale_candidate", "lane-moved"))
        self.assertEqual(self.remote("refs/heads/dev"), self.base)
        self.assertIsNone(self.remote(REMOTE_LANE))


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


if __name__ == "__main__":
    unittest.main()
