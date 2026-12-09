"""Managed-lane operations: durable lanes, rolling batches, assembly, readiness, staging and refresh."""

import copy
import json
import time
from pathlib import Path
import unittest
from unittest import mock

from fixtures import Fixture, Mirror, git, policy_text
from starlings import batches, managed_lanes, principals, upstream, verifier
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

    def lane_id(self, lane):
        return self.ok("lane_view", lane)["lane_id"]

    def review(self, lane, task, head, author="worker-1", reviewer="reviewer-1", verdict="pass"):
        lane_id = self.lane_id(lane)
        with self.fixture.context() as ctx:
            if not any(row["kind"] == "author" for row in principals.attributions(ctx.store, lane_id, task, head)):
                principals.record_author(ctx.store, authority_context(), authority_context(principal_id=author), lane_id=lane_id, task=task, head=head)
            principals.record_review(ctx.store, authority_context(), authority_context(principal_id=reviewer), lane_id=lane_id, task=task, head=head, verdict=verdict)

    def task(self, batch, lane, task, files, reviewed=True, principal="worker-1"):
        """Assign, work, hand off and (by default) review one task; return its head."""
        assigned = self.ok("assign_task", batch, lane, task, principal=principal)
        head = self.fixture.work(assigned["worktree"], files, f"{task} work")
        self.ok("handoff", batch, lane, task, head)
        if reviewed:
            self.review(lane, task, head, author=principal)
        else:
            # Review binding needs the head's author on record; the review comes later or never.
            lane_id = self.lane_id(lane)
            with self.fixture.context() as ctx:
                principals.record_author(ctx.store, authority_context(), authority_context(principal_id=principal), lane_id=lane_id, task=task, head=head)
        return head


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


class AssignmentTests(ManagedCase):
    def setUp(self):
        super().setUp()
        self.ids = self.lanes("ledger", "reports")
        self.pinned = self.ok("open_batch", "b1", ["ledger", "reports"])["pinned_head"]

    def test_assignment_records_the_exact_lane_tip_the_task_starts_from(self):
        assigned = self.ok("assign_task", "b1", "ledger", "t1", principal="worker-1", harness="harness-a")
        self.assertEqual(assigned["start_tip"], self.pinned)
        self.assertEqual(git(assigned["worktree"], "rev-parse", "HEAD"), self.pinned)
        self.assertEqual(git(assigned["worktree"], "rev-parse", "--abbrev-ref", "HEAD"), "starlings-lanes/ledger/t1")
        with self.fixture.context() as ctx:
            row = ctx.store.connection.execute("SELECT * FROM lane_assignments WHERE id = ?", (assigned["assignment_id"],)).fetchone()
        self.assertEqual((row["lane_id"], row["start_tip"], row["principal_id"], row["harness"]), (self.ids["ledger"], self.pinned, "worker-1", "harness-a"))
        again = self.ok("assign_task", "b1", "ledger", "t1", principal="worker-1", harness="harness-a")
        self.assertEqual((again["assignment_id"], again["repeated"]), (assigned["assignment_id"], True))
        status, failure = self.refused("assign_task", "b1", "reports", "t1", principal="worker-2")
        self.assertEqual((status, failure.code), ("conflict", "claimed"))

    def test_handoff_requires_ancestry_from_the_recorded_start_tip(self):
        assigned = self.ok("assign_task", "b1", "ledger", "t1", principal="worker-1")
        worktree = assigned["worktree"]
        head = self.fixture.work(worktree, {"ledger.txt": "entry = 1\n"}, "t1 work")
        handed = self.ok("handoff", "b1", "ledger", "t1", head)
        self.assertEqual((handed["head"], handed["start_tip"]), (head, self.pinned))
        self.assertEqual(git(self.fixture.authority, "rev-parse", "refs/starlings/@tasks/ledger/t1"), head)
        self.assertTrue(self.ok("handoff", "b1", "ledger", "t1", head)["repeated"])
        # A head that does not descend from the start tip is refused.
        orphan = git(worktree, "commit-tree", git(worktree, "rev-parse", "HEAD^{tree}"), "-m", "unrelated history")
        git(worktree, "reset", "--quiet", "--hard", orphan)
        status, failure = self.refused("handoff", "b1", "ledger", "t1", orphan)
        self.assertEqual((status, failure.code), ("invalid", "ancestry"))
        self.assertEqual(failure.data, {"start_tip": self.pinned, "head": orphan})
        # The start tip itself carries no work.
        status, failure = self.refused("handoff", "b1", "ledger", "t1", self.pinned)
        self.assertEqual(failure.code, "ancestry")
        status, failure = self.refused("handoff", "b1", "ledger", "t1", "f" * 40)
        self.assertEqual(status, "invalid")
        with self.fixture.context() as ctx:
            self.assertEqual(ctx.store.connection.execute("SELECT count(*) FROM lane_handoffs").fetchone()[0], 1)

    def session(self, session_id, roles=("worker",), harness="harness-a"):
        from datetime import datetime, timezone
        expires = datetime.fromtimestamp(time.time() + 3600, timezone.utc).isoformat().replace("+00:00", "Z")
        with self.fixture.context() as ctx:
            grant = principals.mint_session(ctx.store, authority_context(), session_id=session_id, roles=list(roles), expires_at=expires, harness=harness)
            return principals.resolve_session(ctx.store, authority_context(), grant["sessionToken"])

    def test_handoff_records_the_authenticated_worker_session_as_author_of_the_exact_head(self):
        worker = self.session("worker-a")
        assigned = self.ok("assign_task", "b1", "ledger", "t1", principal=worker.id, harness="harness-a")
        head = self.fixture.work(assigned["worktree"], {"ledger.txt": "entry = 1\n"}, "t1 work")
        handed = self.ok("handoff", "b1", "ledger", "t1", head, context=principals.session_context(authority_context(), worker), actor=worker)
        self.assertEqual((handed["author"]["principal"], handed["author"]["session"], handed["author"]["recorded"]), (worker.id, "worker-a", True))
        with self.fixture.context() as ctx:
            authors = principals.attributions_of(ctx.store, self.ids["ledger"], "t1", head, "author")
        self.assertEqual([(row["principal_id"], row["session_id"], row["harness"]) for row in authors], [(worker.id, "worker-a", "harness-a")])
        # A repeat records nothing twice.
        again = self.ok("handoff", "b1", "ledger", "t1", head, context=principals.session_context(authority_context(), worker), actor=worker)
        self.assertEqual((again["repeated"], again["author"]["recorded"]), (True, False))
        with self.fixture.context() as ctx:
            self.assertEqual(len(principals.attributions_of(ctx.store, self.ids["ledger"], "t1", head, "author")), 1)

    def test_handoff_author_is_never_forged_from_the_assignment_principal(self):
        assignee = self.session("worker-a")
        other = self.session("worker-b", harness="harness-b")
        assigned = self.ok("assign_task", "b1", "ledger", "t1", principal=assignee.id)
        head = self.fixture.work(assigned["worktree"], {"ledger.txt": "entry = 1\n"}, "t1 work")
        # Another worker's session cannot hand off (and so cannot author) the assignee's task.
        status, failure = self.refused("handoff", "b1", "ledger", "t1", head, context=principals.session_context(authority_context(), other), actor=other)
        self.assertEqual((status, failure.code), ("blocked", "not-assignee"))
        # A session without the worker role is refused as author; nothing is written.
        reviewer = self.session("reviewer-a", roles=("reviewer",))
        self.ok("reassign_task", "ledger", "t1", principal=reviewer.id, reason="test a non-worker assignee")
        status, failure = self.refused("handoff", "b1", "ledger", "t1", head, context=principals.session_context(authority_context(), reviewer), actor=reviewer)
        self.assertEqual((status, failure.code), ("blocked", "handoff-author-refused"))
        with self.fixture.context() as ctx:
            c = ctx.store.connection
            self.assertEqual(c.execute("SELECT count(*) FROM lane_handoffs").fetchone()[0], 0)
            self.assertEqual(c.execute("SELECT count(*) FROM lane_attributions").fetchone()[0], 0)
        self.assertEqual(self.ref("ledger"), self.pinned)
        self.assertEqual(git(self.fixture.authority, "rev-parse", "--verify", "--quiet", "refs/starlings/@tasks/ledger/t1", check=False), "")

    def test_reassigning_a_task_keeps_its_start_tip_history_and_reviews(self):
        first = self.ok("assign_task", "b1", "ledger", "t1", principal="worker-1", harness="harness-a")
        head = self.fixture.work(first["worktree"], {"ledger.txt": "entry = 1\n"}, "t1 work")
        self.ok("handoff", "b1", "ledger", "t1", head)
        with self.fixture.context() as ctx:
            author = principals.record_author(ctx.store, authority_context(), authority_context(principal_id="worker-1"), lane_id=self.ids["ledger"], task="t1", head=head)
        moved = self.ok("reassign_task", "ledger", "t1", principal="worker-2", harness="harness-b", reason="harness-a retired")
        self.assertEqual((moved["start_tip"], moved["supersedes"], moved["harness"]), (self.pinned, first["assignment_id"], "harness-b"))
        # The new assignee hands off against the same start tip; history stays.
        second = self.fixture.work(first["worktree"], {"ledger.txt": "entry = 2\n"}, "t1 follow-up")
        handed = self.ok("handoff", "b1", "ledger", "t1", second)
        self.assertEqual((handed["assignment_id"], handed["start_tip"]), (moved["assignment_id"], self.pinned))
        with self.fixture.context() as ctx:
            c = ctx.store.connection
            self.assertEqual(c.execute("SELECT count(*) FROM lane_assignments WHERE task = 't1'").fetchone()[0], 2)
            self.assertEqual(c.execute("SELECT count(*) FROM lane_handoffs WHERE task = 't1'").fetchone()[0], 2)
            self.assertEqual([item["id"] for item in principals.attributions(ctx.store, self.ids["ledger"], "t1", head)], [author["id"]])
        self.assertEqual([item["name"] for item in self.ok("lanes_for_harness", "harness-b")["lanes"]], ["ledger"])
        self.assertEqual(self.ok("lane_view", "ledger")["lane_id"], self.ids["ledger"])

    def test_assignment_needs_a_lane_in_the_open_batch(self):
        self.lanes("docs")
        status, failure = self.refused("assign_task", "b1", "docs", "t9", principal="worker-1")
        self.assertEqual((status, failure.code), ("blocked", "lane-not-in-batch"))


class AssemblyTests(ManagedCase):
    def setUp(self):
        super().setUp()
        self.ids = self.lanes("ledger", "reports")
        self.pinned = self.ok("open_batch", "b1", ["ledger", "reports"])["pinned_head"]

    def test_reviewed_handoffs_are_included_under_the_lane_lease(self):
        first = self.task("b1", "ledger", "t1", {"ledger.txt": "entry = 1\n"})
        second = self.task("b1", "ledger", "t2", {"notes.txt": "note\n"})
        unreviewed = self.task("b1", "ledger", "t3", {"more.txt": "more\n"}, reviewed=False)
        assembled = self.ok("assemble", "b1", "ledger")
        self.assertEqual([item["task"] for item in assembled["included"]], ["t1", "t2"])
        self.assertEqual(assembled["included"][0]["tip"], first)
        merge = assembled["included"][1]["tip"]
        self.assertEqual(git(self.fixture.authority, "rev-list", "--parents", "-n", "1", merge).split()[1:], [first, second])
        self.assertEqual([(item["task"], item["reason"]) for item in assembled["skipped"]], [("t3", "unreviewed")])
        self.assertEqual(self.ref("ledger"), merge)
        self.assertEqual([(row["cause"], row["operation_id"] is not None) for row in self.tips(self.ids["ledger"])],
                         [("initialize", False), ("assemble", True), ("assemble", True)])
        # A failing verdict keeps the head out; a passing review lets it in.
        self.review("ledger", "t3", unreviewed, author="worker-1", reviewer="reviewer-2", verdict="request_changes")
        self.assertEqual(self.ok("assemble", "b1", "ledger")["skipped"][0]["reason"], "review-not-passed")
        nothing = self.ok("assemble", "b1", "ledger")
        self.assertEqual(nothing["included"], [])

    def test_conflicting_and_excluded_handoffs_are_skipped_without_a_write(self):
        self.task("b1", "ledger", "t1", {"shared.txt": "one\n"})
        clash = self.task("b1", "ledger", "t2", {"shared.txt": "two\n"})
        workflow = self.task("b1", "ledger", "t3", {".github/workflows/ci.yml": "on: push\n"})
        assembled = self.ok("assemble", "b1", "ledger")
        self.assertEqual([item["task"] for item in assembled["included"]], ["t1"])
        skipped = {item["task"]: item for item in assembled["skipped"]}
        self.assertEqual((skipped["t2"]["reason"], skipped["t2"]["paths"], skipped["t2"]["head"]), ("conflict", ["shared.txt"], clash))
        self.assertEqual((skipped["t3"]["reason"], skipped["t3"]["paths"], skipped["t3"]["head"]), ("excluded-path", [".github/workflows/ci.yml"], workflow))
        self.assertEqual(len(self.tips(self.ids["ledger"])), 2)

    def test_a_second_assembler_is_refused_while_the_lane_lease_is_held(self):
        self.task("b1", "ledger", "t1", {"ledger.txt": "entry = 1\n"})
        seen = []

        def hook(point, info):
            if point == "managed-lane-lease" and not seen:
                seen.append(self.call("assemble", "b1", "ledger", owner="second"))

        assembled = self.ok("assemble", "b1", "ledger", owner="first", hook=hook)
        self.assertEqual([item["task"] for item in assembled["included"]], ["t1"])
        status, failure = seen[0]
        self.assertEqual((status, failure.code), ("blocked", "lease-held"))
        self.assertEqual(len(self.tips(self.ids["ledger"])), 2)

    def test_a_lease_taker_wins_and_the_stalled_writer_fails_its_compare_and_swap(self):
        head = self.task("b1", "ledger", "t1", {"ledger.txt": "entry = 1\n"})
        later = lambda: time.time() + 10_000  # noqa: E731 - the stalled lease has expired for the taker
        taken = []

        def stall(point, info):
            if point == "managed-lane-before-write" and not taken:
                taken.append(self.ok("assemble", "b1", "ledger", owner="taker", clock=later))

        status, failure = self.refused("assemble", "b1", "ledger", owner="stalled", hook=stall)
        self.assertEqual((status, failure.code), ("stale", "lane-moved"))
        self.assertTrue(taken[0]["lease_taken_over"])
        self.assertEqual([item["tip"] for item in taken[0]["included"]], [head])
        tips = self.tips(self.ids["ledger"])
        self.assertEqual([(row["tip"], row["cause"]) for row in tips], [(self.pinned, "initialize"), (head, "assemble")])
        self.assertEqual(self.ref("ledger"), head)
        with self.fixture.context() as ctx:
            self.assertEqual(ctx.store.connection.execute("SELECT count(*) FROM lane_tip_intents").fetchone()[0], 0)

    def test_a_writer_that_lost_its_lease_after_the_ref_write_is_finished_by_the_next_holder(self):
        head = self.task("b1", "ledger", "t1", {"ledger.txt": "entry = 1\n"})
        later = lambda: time.time() + 10_000  # noqa: E731
        stolen = []

        def lose(point, info):
            if point == "managed-lane-after-write":
                return
            if point == "managed-lane-before-write" and not stolen:
                # Another owner takes the expired lease but writes nothing.
                with self.fixture.context(clock=later) as ctx:
                    stolen.append(ctx.store.acquire(f"managed-lane:{self.fixture.authority}:{self.ids['ledger']}", "idle", 600))

        status, failure = self.refused("assemble", "b1", "ledger", owner="slow", hook=lose)
        self.assertEqual((status, failure.code), ("stale", "lease-lost"))
        self.assertEqual(self.ref("ledger"), head)
        self.assertEqual(len(self.tips(self.ids["ledger"])), 1)
        with self.fixture.context(clock=lambda: time.time() + 20_000) as ctx:
            recovered = managed_lanes.assemble(ctx, self.authority, "b1", "ledger", owner="next")[1]
        self.assertEqual(recovered["recovery"], [{"lane": "ledger", "action": "finished", "tip": head}])
        self.assertEqual([row["tip"] for row in self.tips(self.ids["ledger"])], [self.pinned, head])
        self.assertEqual(recovered["included"], [])

    def test_assemblers_on_different_lanes_proceed_concurrently(self):
        ledger = self.task("b1", "ledger", "t1", {"ledger.txt": "entry = 1\n"})
        reports = self.task("b1", "reports", "t2", {"reports.txt": "report = 1\n"})
        inner = []

        def hook(point, info):
            if point == "managed-lane-before-write" and info["lanes"] == ["ledger"] and not inner:
                inner.append(self.ok("assemble", "b1", "reports", owner="other"))

        self.ok("assemble", "b1", "ledger", owner="one", hook=hook)
        self.assertEqual(inner[0]["tip"], reports)
        self.assertEqual((self.ref("ledger"), self.ref("reports")), (ledger, reports))

    def test_a_parked_lane_is_not_assembled(self):
        self.task("b1", "ledger", "t1", {"ledger.txt": "entry = 1\n"})
        git(self.fixture.authority, "update-ref", managed_lanes.lane_ref("ledger"), self.move_target())
        status, failure = self.refused("assemble", "b1", "ledger")
        self.assertEqual((status, failure.code), ("blocked", "lane-diverged"))
        status, failure = self.refused("assemble", "b1", "ledger")
        self.assertEqual((status, failure.code), ("blocked", "lane-parked"))


FIXED = 1_800_000_000.0


class LaneWorkCase(ManagedCase):
    def setUp(self):
        super().setUp()
        self.ids = self.lanes("alpha", "beta", "gamma")
        self.pinned = self.ok("open_batch", "b1", ["alpha", "beta", "gamma"])["pinned_head"]

    def work(self, lane, task, files):
        self.task("b1", lane, task, files)
        self.assertEqual([item["task"] for item in self.ok("assemble", "b1", lane)["included"]], [task])
        return self.ok("lane_view", lane)["tip"]

    def land(self, tip):
        """Stand in for the gated promotion path landing a staged candidate."""
        git(self.fixture.authority, "update-ref", "refs/heads/dev", tip)



class ReadinessTests(LaneWorkCase):
    def test_readiness_needs_assembled_reviewed_work_against_the_current_target(self):
        status, failure = self.refused("mark_ready", "b1", "alpha")
        self.assertEqual((status, failure.code, [item["code"] for item in failure.data["reasons"]]), ("blocked", "not-ready", ["nothing-to-stage"]))
        self.task("b1", "alpha", "t1", {"ledger.txt": "entry = 1\n"})
        status, failure = self.refused("mark_ready", "b1", "alpha")
        self.assertEqual([item["code"] for item in failure.data["reasons"]], ["nothing-to-stage", "handoff-pending"])
        self.ok("assemble", "b1", "alpha")
        ready = self.ok("mark_ready", "b1", "alpha")
        self.assertEqual((ready["tip"], ready["target_head"], ready["target_ref"], ready["repeated"]),
                         (self.ok("lane_view", "alpha")["tip"], self.pinned, "refs/heads/dev", False))
        self.assertTrue(self.ok("mark_ready", "b1", "alpha")["repeated"])

    def test_staging_follows_recorded_first_ready_order_not_lane_order(self):
        self.work("alpha", "t1", {"ledger.txt": "entry = 1\n"})
        self.work("beta", "t2", {"reports.txt": "report = 1\n"})
        beta = self.ok("mark_ready", "b1", "beta")
        alpha = self.ok("mark_ready", "b1", "alpha")
        self.assertLess(beta["seq"], alpha["seq"])
        first = self.ok("stage", "b1")
        self.assertEqual([item["lane"] for item in first["order"]], ["beta", "alpha"])
        self.assertEqual(first["staged"]["lane"], "beta")
        second = self.ok("stage", "b1")
        self.assertEqual((second["staged"]["lane"], [item["lane"] for item in second["order"]]), ("alpha", ["alpha"]))
        self.assertIsNone(self.ok("stage", "b1")["staged"])

    def test_simultaneous_eligibility_is_resolved_by_the_recorded_sequence_under_the_staging_lease(self):
        fixed = lambda: FIXED  # noqa: E731 - both lanes become ready at the same instant
        self.work("gamma", "t1", {"ledger.txt": "entry = 1\n"})
        self.work("alpha", "t2", {"reports.txt": "report = 1\n"})
        gamma = self.ok("mark_ready", "b1", "gamma", clock=fixed)
        contenders = []

        def hook(point, info):
            if point == "managed-stage-lease" and not contenders:
                # Alpha becomes ready at the same instant while the stager holds the lease,
                # and a second stager is refused rather than racing for the order.
                contenders.append(self.ok("mark_ready", "b1", "alpha", clock=fixed))
                contenders.append(self.call("stage", "b1", owner="second", clock=fixed))

        first = self.ok("stage", "b1", owner="first", hook=hook, clock=fixed)
        alpha, (status, failure) = contenders
        self.assertEqual((gamma["first_ready"], alpha["first_ready"]), (FIXED, FIXED))
        self.assertEqual((status, failure.code), ("blocked", "lease-held"))
        self.assertEqual([(item["lane"], item["seq"]) for item in first["order"]], [("gamma", gamma["seq"]), ("alpha", alpha["seq"])])
        self.assertEqual(first["staged"]["lane"], "gamma")
        self.assertEqual(self.ok("stage", "b1", clock=fixed)["staged"]["lane"], "alpha")

    def test_ready_state_is_reusable_after_a_staged_lane_lands(self):
        tip = self.work("alpha", "t1", {"ledger.txt": "entry = 1\n"})
        first_ready = self.ok("mark_ready", "b1", "alpha")
        staged = self.ok("stage", "b1")["staged"]
        self.assertEqual((staged["tip"], staged["target_head"], staged["ready_seq"]), (tip, self.pinned, first_ready["seq"]))
        self.task("b1", "alpha", "t2", {"notes.txt": "note\n"})
        status, failure = self.refused("assemble", "b1", "alpha")
        self.assertEqual((status, failure.code), ("blocked", "lane-staged"))
        self.land(tip)
        settled = self.ok("stage", "b1")
        self.assertEqual((settled["landed"], settled["staged"]), ([staged["stage_id"]], None))
        # The same lane rolls on: new work, ready again, staged again.
        self.ok("assemble", "b1", "alpha")
        again = self.ok("mark_ready", "b1", "alpha")
        self.assertGreater(again["seq"], first_ready["seq"])
        self.assertEqual(again["target_head"], tip)
        restaged = self.ok("stage", "b1")["staged"]
        self.assertEqual((restaged["lane"], restaged["ready_seq"]), ("alpha", again["seq"]))
        with self.fixture.context() as ctx:
            rows = ctx.store.connection.execute("SELECT end_reason FROM lane_stages WHERE lane_id = ? ORDER BY created, rowid", (self.ids["alpha"],)).fetchall()
        self.assertEqual([row["end_reason"] for row in rows], ["landed", None])
        # Other lanes must refresh from the moved target before they can be ready.
        self.work("beta", "t3", {"reports.txt": "report = 2\n"})
        status, failure = self.refused("mark_ready", "b1", "beta")
        self.assertIn("refresh-required", [item["code"] for item in failure.data["reasons"]])


class RevalidationTests(LaneWorkCase):
    """Each input readiness rests on is rechecked under the staging lease, after the order is read."""

    def setUp(self):
        super().setUp()
        self.alpha = self.work("alpha", "t1", {"ledger.txt": "entry = 1\n"})
        self.beta = self.work("beta", "t2", {"reports.txt": "report = 1\n"})
        self.ok("mark_ready", "b1", "alpha")
        self.ok("mark_ready", "b1", "beta")

    def stage_with(self, change):
        done = []

        def hook(point, info):
            if point == "managed-stage-candidate" and info["lane"] == "alpha" and not done:
                done.append(change())

        return self.ok("stage", "b1", hook=hook)

    def assert_skipped_then_next(self, result, code):
        [skipped] = result["skipped"]
        self.assertEqual((skipped["lane"], skipped["reason"]), ("alpha", code))
        self.assertEqual(result["staged"]["lane"], "beta")
        with self.fixture.context() as ctx:
            row = ctx.store.connection.execute("SELECT cleared, clear_reason FROM lane_ready WHERE lane_id = ? ORDER BY seq DESC LIMIT 1",
                                               (self.ids["alpha"],)).fetchone()
        self.assertIsNotNone(row["cleared"])
        return skipped

    def test_a_readiness_cleared_after_the_order_was_read_is_not_staged(self):
        def clear():
            with self.fixture.context() as ctx, ctx.store.transaction() as tx:
                managed_lanes.clear_ready(tx, self.ids["alpha"], "tip-moved", time.time())

        skipped = self.assert_skipped_then_next(self.stage_with(clear), "readiness-cleared")
        self.assertEqual(skipped["reasons"][0]["clear_reason"], "tip-moved")

    def test_a_candidate_ref_moved_outside_the_record_is_parked_not_staged(self):
        outside = git(self.fixture.authority, "commit-tree", f"{self.alpha}^{{tree}}", "-p", self.alpha, "-m", "outside")
        skipped = self.assert_skipped_then_next(self.stage_with(lambda: git(self.fixture.authority, "update-ref", managed_lanes.lane_ref("alpha"), outside)),
                                                "lane-diverged")
        self.assertEqual(skipped["reasons"][0]["park"]["reason"], "lane-diverged")
        self.assertEqual(self.ok("lane_view", "alpha")["park"]["reason"], "lane-diverged")

    def test_a_review_withdrawn_after_readiness_is_not_staged(self):
        skipped = self.assert_skipped_then_next(
            self.stage_with(lambda: self.review("alpha", "t1", self.alpha, reviewer="reviewer-2", verdict="request_changes")), "review-stale")
        self.assertEqual((skipped["reasons"][0]["review"], skipped["reasons"][0]["task"]), ("review-not-passed", "t1"))

    def test_unsatisfied_prerequisites_are_not_staged(self):
        def blocked(ctx, gov, row):
            return (False, [{"code": "prerequisite-pending", "lane": "beta"}]) if row["name"] == "alpha" else (True, [])

        with mock.patch.object(managed_lanes, "prerequisites_satisfied", blocked):
            skipped = self.assert_skipped_then_next(self.ok("stage", "b1"), "prerequisites-unsatisfied")
        self.assertEqual(skipped["reasons"][0]["reasons"], [{"code": "prerequisite-pending", "lane": "beta"}])

    def test_a_target_moved_after_readiness_stages_nothing(self):
        moved = []
        result = self.stage_with(lambda: moved.append(self.move_target("shared.txt", "outside\n")))
        self.assertIsNone(result["staged"])
        self.assertEqual([(item["lane"], item["reason"]) for item in result["skipped"]], [("alpha", "target-moved"), ("beta", "target-moved")])
        self.assertEqual(result["skipped"][0]["reasons"][0]["target_head"], moved[0])
        # Both lanes must refresh before they can be ready again.
        status, failure = self.refused("mark_ready", "b1", "alpha")
        self.assertIn("refresh-required", [item["code"] for item in failure.data["reasons"]])

    def test_current_inputs_stage_the_exact_ready_candidate(self):
        result = self.ok("stage", "b1")
        self.assertEqual((result["skipped"], result["staged"]["lane"], result["staged"]["tip"]), ([], "alpha", self.alpha))


class RefreshTests(LaneWorkCase):
    def submit(self, lane, head, resolver="resolver"):
        submitted = self.ok("submit_resolution", "b1", lane, head, context=authority_context(), actor=authority_context(principal_id=resolver))
        self.assertEqual(submitted["head"], head)
        return submitted

    def stage_alpha(self, files):
        tip = self.work("alpha", "t1", files)
        self.ok("mark_ready", "b1", "alpha")
        staged = self.ok("stage", "b1")["staged"]
        self.assertEqual((staged["lane"], staged["tip"]), ("alpha", tip))
        return tip, staged

    def open_stages(self):
        with self.fixture.context() as ctx:
            return ctx.store.connection.execute("SELECT * FROM lane_stages WHERE lane_id = ? ORDER BY created, rowid", (self.ids["alpha"],)).fetchall()

    def batch_open(self):
        with self.fixture.context() as ctx:
            return ctx.store.connection.execute("SELECT ended FROM managed_lane_batches WHERE name = 'b1'").fetchone()["ended"] is None

    def test_a_clean_refresh_keeps_the_batch_and_needs_no_new_review(self):
        tip, staged = self.stage_alpha({"ledger.txt": "entry = 1\n"})
        moved = self.move_target("shared.txt", "moved\n")
        refreshed = self.ok("refresh", "b1", "alpha")
        self.assertEqual((refreshed["kind"], refreshed["old"], refreshed["target_head"]), ("clean", tip, moved))
        new = refreshed["tip"]
        self.assertEqual(git(self.fixture.authority, "rev-list", "--parents", "-n", "1", new).split()[1:], [tip, moved])
        self.assertEqual(self.ref("alpha"), new)
        self.assertEqual(self.tips(self.ids["alpha"])[-1]["cause"], "refresh")
        # The staged candidate is replaced in place: same first-ready position, no new review recorded.
        restaged = refreshed["restaged"]
        self.assertEqual((restaged["tip"], restaged["target_head"], restaged["refreshed_from"]), (new, moved, staged["stage_id"]))
        self.assertEqual([(row["id"], row["end_reason"]) for row in self.open_stages()], [(staged["stage_id"], "refreshed"), (restaged["stage_id"], None)])
        with self.fixture.context() as ctx:
            reviews = [row for row in principals.attributions(ctx.store, self.ids["alpha"], "@refresh", new)]
        self.assertEqual(reviews, [])
        self.assertTrue(self.batch_open())
        # The refreshed lane still satisfies readiness on its reviewed task content alone.
        with self.fixture.context() as ctx:
            gov = managed_lanes.governing(ctx, self.authority)
            row = managed_lanes.load_lane(ctx.store.connection, gov.authority, "alpha")
            self.assertEqual(managed_lanes._review_reasons(ctx, gov, row, moved), [])
        self.assertEqual(self.ok("refresh", "b1", "alpha")["kind"], "current")

    def test_an_unstaged_lane_refreshes_and_becomes_ready_again(self):
        tip = self.work("beta", "t1", {"reports.txt": "report = 1\n"})
        moved = self.move_target("shared.txt", "moved\n")
        status, failure = self.refused("mark_ready", "b1", "beta")
        self.assertIn("refresh-required", [item["code"] for item in failure.data["reasons"]])
        refreshed = self.ok("refresh", "b1", "beta")
        self.assertEqual((refreshed["kind"], refreshed["restaged"]), ("clean", None))
        ready = self.ok("mark_ready", "b1", "beta")
        self.assertEqual((ready["tip"], ready["target_head"]), (refreshed["tip"], moved))
        self.assertNotEqual(ready["tip"], tip)

    def test_a_lane_the_target_contains_fast_forwards(self):
        tip, staged = self.stage_alpha({"ledger.txt": "entry = 1\n"})
        self.land(tip)
        refreshed = self.ok("refresh", "b1", "gamma")
        self.assertEqual((refreshed["kind"], refreshed["tip"]), ("fast-forward", tip))
        self.assertEqual(refreshed["landed"], [staged["stage_id"]])

    def test_a_conflicting_refresh_parks_until_an_exact_resolution_review(self):
        tip, staged = self.stage_alpha({"shared.txt": "lane\nbeta\ngamma\n"})
        moved = self.move_target("shared.txt", "target\nbeta\ngamma\n")
        parked = self.ok("refresh", "b1", "alpha")
        self.assertEqual((parked["kind"], parked["paths"], parked["tip"], parked["ended_stage"]), ("conflict", ["shared.txt"], tip, staged["stage_id"]))
        self.assertEqual(parked["park"]["reason"], "refresh-conflict")
        self.assertEqual(self.ref("alpha"), tip)
        self.assertEqual([row["end_reason"] for row in self.open_stages()], ["refresh-parked"])
        self.assertTrue(self.batch_open())
        status, failure = self.refused("mark_ready", "b1", "alpha")
        self.assertEqual(failure.code, "lane-parked")
        # The resolver works in the worktree the park names, merging the target head in.
        resolution = parked["resolution"]
        worktree = Path(resolution["worktree"])
        git(worktree, "merge", "--quiet", "--no-edit", "authority-target/dev", check=False)
        (worktree / "shared.txt").write_text("lane and target\nbeta\ngamma\n")
        git(worktree, "add", "-A")
        git(worktree, "commit", "--quiet", "--no-edit")
        head = git(worktree, "rev-parse", "HEAD")
        self.assertEqual(git(worktree, "rev-list", "--parents", "-n", "1", head).split()[1:], [tip, moved])
        # Unsubmitted, a head that skips the target, unreviewed, a review of another head
        # and the resolver reviewing its own resolution are all refused.
        status, failure = self.refused("resolve_refresh", "b1", "alpha", head)
        self.assertEqual((status, failure.code), ("blocked", "resolution-not-submitted"))
        status, failure = self.refused("submit_resolution", "b1", "alpha", tip, context=authority_context(), actor=authority_context(principal_id="resolver"))
        self.assertEqual((status, failure.code), ("invalid", "ancestry"))
        self.submit("alpha", head)
        status, failure = self.refused("resolve_refresh", "b1", "alpha", head)
        self.assertEqual((status, failure.code), ("blocked", "resolution-unreviewed"))
        self.review("alpha", "@refresh", tip, author="other", reviewer="reviewer-1")
        status, failure = self.refused("resolve_refresh", "b1", "alpha", head)
        self.assertEqual(failure.code, "resolution-unreviewed")
        with self.fixture.context() as ctx, self.assertRaises(principals.PrincipalError):
            principals.record_review(ctx.store, authority_context(), authority_context(principal_id="resolver"),
                                     lane_id=self.ids["alpha"], task="@refresh", head=head, verdict="pass")
        self.review("alpha", "@refresh", head, reviewer="reviewer-1")
        resolved = self.ok("resolve_refresh", "b1", "alpha", head)
        self.assertEqual((resolved["old"], resolved["tip"], resolved["park_id"]), (tip, head, parked["park"]["id"]))
        self.assertEqual((self.ref("alpha"), self.tips(self.ids["alpha"])[-1]["cause"]), (head, "resolve"))
        self.assertIsNone(self.ok("lane_view", "alpha")["park"])
        ready = self.ok("mark_ready", "b1", "alpha")
        self.assertEqual((ready["tip"], ready["target_head"]), (head, moved))
        restaged = self.ok("stage", "b1")["staged"]
        self.assertEqual((restaged["lane"], restaged["tip"]), ("alpha", head))

    def test_a_clean_merge_over_paths_both_sides_changed_parks_for_review(self):
        tip, staged = self.stage_alpha({"shared.txt": "lane\nbeta\ngamma\n"})
        moved = self.move_target("shared.txt", "alpha\nbeta\ntarget\n")
        parked = self.ok("refresh", "b1", "alpha")
        self.assertEqual((parked["kind"], parked["paths"], parked["park"]["reason"]), ("review", ["shared.txt"], "refresh-review"))
        self.assertEqual(self.ref("alpha"), tip)
        worktree = Path(parked["resolution"]["worktree"])
        git(worktree, "merge", "--quiet", "--no-edit", "authority-target/dev")
        head = git(worktree, "rev-parse", "HEAD")
        self.assertEqual((worktree / "shared.txt").read_text(), "lane\nbeta\ntarget\n")
        self.submit("alpha", head)
        self.review("alpha", "@refresh", head, reviewer="reviewer-1")
        self.ok("resolve_refresh", "b1", "alpha", head)
        self.assertEqual(self.ok("mark_ready", "b1", "alpha")["target_head"], moved)

    def test_a_withdrawn_resolution_review_blocks_readiness(self):
        tip, _ = self.stage_alpha({"shared.txt": "lane\nbeta\ngamma\n"})
        self.move_target("shared.txt", "alpha\nbeta\ntarget\n")
        worktree = Path(self.ok("refresh", "b1", "alpha")["resolution"]["worktree"])
        git(worktree, "merge", "--quiet", "--no-edit", "authority-target/dev")
        head = git(worktree, "rev-parse", "HEAD")
        self.submit("alpha", head)
        self.review("alpha", "@refresh", head, reviewer="reviewer-1")
        self.ok("resolve_refresh", "b1", "alpha", head)
        self.review("alpha", "@refresh", head, reviewer="reviewer-2", verdict="request_changes")
        status, failure = self.refused("mark_ready", "b1", "alpha")
        self.assertEqual([(item["code"], item.get("task")) for item in failure.data["reasons"]], [("review-not-passed", "@refresh")])


MANAGED = {"schema": 2, "lanes": {"schema": 1, "mode": "managed"}}


class ManagedMirrorCase(ManagedCase):
    """A mirror authority following a local bare upstream, trusting a managed-lane policy."""

    def setUp(self):
        self.fixture = Mirror(extra=copy.deepcopy(MANAGED))
        self.addCleanup(self.fixture.close)
        self.authority = str(self.fixture.authority)
        self.sync()
        with self.fixture.context() as ctx:
            self.trust = verifier.trust(ctx, self.authority, self.fixture.head("dev"), "review:lanes")[1]

    def sync(self, hook=None):
        with self.fixture.context(hook) as ctx:
            return upstream.sync(ctx)

    def upstream_branch(self, lane):
        return self.fixture.head(managed_lanes.lane_branch(lane))

    def move_target(self, path="shared.txt", content="moved\n"):
        head = self.fixture.commit({path: content})
        self.assertEqual(self.sync()[0], "ok")
        return head

    def publications(self, lane_id):
        with self.fixture.context() as ctx:
            return [dict(row) for row in ctx.store.connection.execute("SELECT * FROM lane_publications WHERE lane_id = ? ORDER BY seq", (lane_id,))]


class PublicationTests(ManagedMirrorCase):
    def test_managed_lane_branches_are_published_through_the_authority(self):
        ids = self.lanes("ledger", "reports")
        pinned = self.ok("open_batch", "b1", ["ledger", "reports"])["pinned_head"]
        self.assertIsNone(self.upstream_branch("ledger"))
        pushes = []
        published = self.ok("publish_lanes", hook=lambda point, info: pushes.append(info) if point == "managed-lane-before-push" else None)
        self.assertEqual(published["publication"], "mirror")
        self.assertEqual([(item["lane"], item["branch"], item["tip"], item["remote_before"]) for item in published["published"]],
                         [("ledger", "lanes/ledger", pinned, None), ("reports", "lanes/reports", pinned, None)])
        self.assertEqual([info["branches"] for info in pushes], [["lanes/ledger", "lanes/reports"]])
        for name in ids:
            self.assertEqual(self.upstream_branch(name), pinned)
        # Nothing new to publish: no push, nothing recorded.
        again = self.ok("publish_lanes")
        self.assertEqual((again["published"], [item["lane"] for item in again["current"]]), ([], ["ledger", "reports"]))
        self.assertEqual(len(self.publications(ids["ledger"])), 1)
        # A lane tip the authority moved is published as a fast-forward of the last publication.
        self.ok("end_batch", "b1")
        second = self.move_target()
        self.ok("open_batch", "b2", ["ledger"])
        moved = self.ok("publish_lanes")
        self.assertEqual([(item["lane"], item["tip"], item["remote_before"]) for item in moved["published"]], [("ledger", second, pinned)])
        self.assertEqual(self.upstream_branch("ledger"), second)
        self.assertEqual(self.upstream_branch("reports"), pinned)
        self.assertEqual([(row["seq"], row["tip"], row["remote_before"]) for row in self.publications(ids["ledger"])],
                         [(1, pinned, None), (2, second, pinned)])

    def test_a_refused_push_publishes_and_records_nothing(self):
        ids = self.lanes("ledger")
        self.ok("open_batch", "b1", ["ledger"])
        elsewhere = self.fixture.commit({"other.txt": "elsewhere\n"}, branch="main")

        def refuse(point, info):
            # Another writer creates the branch between the read and the push.
            if point == "managed-lane-before-push":
                git(self.fixture.seed, "push", "--quiet", str(self.fixture.upstream), f"{elsewhere}:refs/heads/lanes/ledger")

        status, failure = self.refused("publish_lanes", hook=refuse)
        self.assertEqual((status, failure.code), ("stale", "publish-refused"))
        self.assertEqual(self.publications(ids["ledger"]), [])

    def clone_lane(self, lane):
        clone = self.fixture.root / f"outside-{lane}"
        if not clone.exists():
            git(self.fixture.root, "clone", "--quiet", "--branch", managed_lanes.lane_branch(lane), str(self.fixture.upstream), str(clone))
        return clone

    def outside_push(self, lane, files, message="outside change"):
        clone = self.clone_lane(lane)
        for path, content in files.items():
            (clone / path).write_text(content)
        git(clone, "add", "-A")
        git(clone, "commit", "--quiet", "-m", message)
        git(clone, "push", "--quiet", "origin", f"HEAD:refs/heads/{managed_lanes.lane_branch(lane)}")
        return git(clone, "rev-parse", "HEAD")

    def test_sync_verifies_lane_branches_and_parks_out_of_band_pushes(self):
        ids = self.lanes("ledger", "reports", "shared", "docs")
        pinned = self.ok("open_batch", "b1", ["ledger", "reports", "shared", "docs"])["pinned_head"]
        self.ok("publish_lanes")
        status, clean = self.sync()
        self.assertEqual(status, "ok")
        self.assertEqual(clean["lanes"]["parked"], [])
        self.assertEqual({item["lane"] for item in clean["lanes"]["verified"]}, set(ids))
        # A provider pull-request merge into one lane branch.
        clone = self.clone_lane("ledger")
        git(clone, "checkout", "--quiet", "-b", "feature")
        (clone / "ledger.txt").write_text("entry = outside\n")
        git(clone, "add", "-A")
        git(clone, "commit", "--quiet", "-m", "feature")
        git(clone, "checkout", "--quiet", "lanes/ledger")
        git(clone, "merge", "--quiet", "--no-ff", "-m", "Merge pull request #7", "feature")
        merge = git(clone, "rev-parse", "HEAD")
        feature = git(clone, "rev-parse", "feature")
        git(clone, "push", "--quiet", "origin", "HEAD:refs/heads/lanes/ledger")
        # A direct push, a force-push rewrite and a deletion on the others.
        pushed = self.outside_push("reports", {"reports.txt": "report = outside\n"})
        rewrite = self.clone_lane("shared")
        git(rewrite, "commit", "--quiet", "--amend", "-m", "rewritten seed")
        git(rewrite, "push", "--quiet", "--force", "origin", "HEAD:refs/heads/lanes/shared")
        rewritten = git(rewrite, "rev-parse", "HEAD")
        git(self.fixture.upstream, "update-ref", "-d", "refs/heads/lanes/docs")
        status, result = self.sync()
        self.assertEqual(status, "ok")
        found = {item["lane"]: item for item in result["lanes"]["parked"]}
        self.assertEqual(set(found), {"ledger", "reports", "shared", "docs"})
        self.assertEqual((found["ledger"]["kind"], found["ledger"]["merged"], found["ledger"]["observed"], found["ledger"]["expected"]),
                         ("merge-into-lane", [feature], merge, pinned))
        self.assertIn("pull-request", found["ledger"]["explanation"])
        self.assertEqual((found["reports"]["kind"], found["reports"]["observed"]), ("fast-forward", pushed))
        self.assertEqual((found["shared"]["kind"], found["shared"]["observed"]), ("rewrite", rewritten))
        self.assertEqual((found["docs"]["kind"], found["docs"]["observed"]), ("deleted", None))
        for name, lane_id in ids.items():
            with self.subTest(lane=name):
                view = self.ok("lane_view", name)
                self.assertEqual((view["park"]["reason"], view["park"]["detail"]["kind"]), ("external-movement", found[name]["kind"]))
                # Nothing read from the upstream became a lane tip.
                self.assertEqual(view["tip"], pinned)
                self.assertEqual(self.ref(name), pinned)
        # Parked lanes are not republished over the outside change; the park stays explained.
        again = self.ok("publish_lanes")
        self.assertEqual(again["published"], [])
        self.assertEqual({item["lane"] for item in again["skipped"]}, set(ids))
        self.assertEqual(self.upstream_branch("ledger"), merge)
        repeated = self.sync()[1]
        self.assertEqual({item["lane"]: item["park"]["id"] for item in repeated["lanes"]["parked"]},
                         {name: item["park"]["id"] for name, item in found.items()})

    def test_sync_parks_a_lane_whose_authority_ref_moved_and_leaves_other_lanes_alone(self):
        self.lanes("ledger", "reports")
        pinned = self.ok("open_batch", "b1", ["ledger", "reports"])["pinned_head"]
        self.ok("publish_lanes")
        outside = self.move_target()
        git(self.fixture.authority, "update-ref", managed_lanes.lane_ref("ledger"), outside)
        status, result = self.sync()
        self.assertEqual(status, "ok")
        [parked] = result["lanes"]["parked"]
        self.assertEqual((parked["lane"], parked["kind"], parked["recorded"], parked["observed"]), ("ledger", "lane-diverged", pinned, outside))
        self.assertEqual([item["lane"] for item in result["lanes"]["verified"]], ["reports"])

    def test_default_mirror_sync_carries_no_lane_section(self):
        mirror = Mirror()
        self.addCleanup(mirror.close)
        with mirror.context() as ctx:
            status, result = upstream.sync(ctx)
            verifier.trust(ctx, str(mirror.authority), mirror.head("dev"), "review:policy")
            status, again = upstream.sync(ctx)
        self.assertEqual(status, "ok")
        self.assertNotIn("lanes", result)
        self.assertNotIn("lanes", again)

    def test_a_local_bare_authority_publishes_nothing(self):
        case = ManagedCase("run")
        case.setUp()
        self.addCleanup(case.doCleanups)
        case.lanes("ledger")
        case.ok("open_batch", "b1", ["ledger"])
        published = case.ok("publish_lanes")
        self.assertEqual((published["publication"], published["published"]), ("authority", []))


if __name__ == "__main__":
    unittest.main()


class LeaseDisciplineTests(LaneWorkCase):
    """Only a lane lease holder finishes or drops an in-flight tip write; staging keeps first-ready order."""

    def leaseless_reconcile(self, lane):
        with self.fixture.context() as ctx:
            gov = managed_lanes.governing(ctx, self.authority)
            row = managed_lanes.load_lane(ctx.store.connection, gov.authority, lane)
            try:
                return "ok", managed_lanes.reconcile(ctx, gov, [], row)
            except batches.Failure as exc:
                return exc.status, exc

    def intents(self):
        with self.fixture.context() as ctx:
            return [dict(row) for row in ctx.store.connection.execute("SELECT * FROM lane_tip_intents")]

    def test_a_leaseless_reconcile_after_the_ref_move_leaves_the_writers_intent_alone(self):
        self.work("alpha", "t1", {"ledger.txt": "entry = 1\n"})
        head = self.task("b1", "alpha", "t2", {"notes.txt": "n\n"})
        seen = {}
        real = managed_lanes.gitops.ref_transaction

        def after_ref_move(*args, **kwargs):
            out = real(*args, **kwargs)
            # What a verifier without the lane lease does, between the writer's ref move and its record.
            seen["reconcile"] = self.leaseless_reconcile("alpha")
            seen["intents"] = self.intents()
            return out

        with mock.patch.object(managed_lanes.gitops, "ref_transaction", after_ref_move):
            assembled = self.ok("assemble", "b1", "alpha")
        status, failure = seen["reconcile"]
        self.assertEqual((status, failure.code), ("blocked", "write-in-flight"))
        self.assertEqual(len(seen["intents"]), 1)
        self.assertEqual([item["task"] for item in assembled["included"]], ["t2"])
        self.assertEqual(self.tips(self.ids["alpha"])[-1]["cause"], "assemble")
        self.assertEqual((self.ref("alpha"), assembled["tip"]), (head, head))
        self.assertEqual(self.intents(), [])
        self.assertIsNone(self.ok("lane_view", "alpha")["park"])

    def test_a_leaseless_reconcile_before_the_ref_move_then_a_crash_is_finished_by_the_next_holder(self):
        head = self.task("b1", "alpha", "t1", {"ledger.txt": "entry = 1\n"})
        seen = {}
        real = managed_lanes.gitops.ref_transaction

        def before_ref_move(point, info):
            # The intent is recorded and the ref has not moved: a leaseless reader must not drop it.
            if point == "managed-lane-before-write":
                seen["reconcile"] = self.leaseless_reconcile("alpha")

        def crash_after_ref_move(*args, **kwargs):
            real(*args, **kwargs)
            raise RuntimeError("writer killed after its ref write")

        with mock.patch.object(managed_lanes.gitops, "ref_transaction", crash_after_ref_move), self.assertRaises(RuntimeError):
            self.call("assemble", "b1", "alpha", hook=before_ref_move)
        status, failure = seen["reconcile"]
        self.assertEqual((status, failure.code), ("blocked", "write-in-flight"))
        self.assertEqual([(item["old_tip"], item["new_tip"]) for item in self.intents()], [(self.pinned, head)])
        self.assertEqual(self.ref("alpha"), head)
        # A leaseless reader still reports the write in flight and parks nothing.
        status, failure = self.leaseless_reconcile("alpha")
        self.assertEqual(failure.code, "write-in-flight")
        self.assertIsNone(self.ok("lane_view", "alpha")["park"])
        # The next lease holder finishes it.
        recovered = self.ok("assemble", "b1", "alpha")
        self.assertEqual(recovered["recovery"], [{"lane": "alpha", "action": "finished", "tip": head}])
        self.assertEqual([row["tip"] for row in self.tips(self.ids["alpha"])], [self.pinned, head])
        self.assertIsNone(self.ok("lane_view", "alpha")["park"])

    def test_verification_defers_a_lane_whose_lease_another_operation_holds(self):
        self.task("b1", "alpha", "t1", {"ledger.txt": "entry = 1\n"})
        seen = {}

        def hook(point, info):
            if point == "managed-lane-before-write":
                seen["verify"] = self.ok("verify_lanes")

        assembled = self.ok("assemble", "b1", "alpha", owner="assembler", hook=hook)
        deferred = {item["lane"]: item["reason"] for item in seen["verify"]["deferred"]}
        self.assertEqual(deferred, {"alpha": "lease-held"})
        self.assertEqual(seen["verify"]["parked"], [])
        self.assertEqual(self.ref("alpha"), assembled["tip"])
        self.assertEqual(self.tips(self.ids["alpha"])[-1]["cause"], "assemble")

    def test_open_batch_never_finishes_an_in_flight_write_without_the_lease(self):
        head = self.task("b1", "alpha", "t1", {"ledger.txt": "entry = 1\n"})
        real = managed_lanes.gitops.ref_transaction

        def crash_after_ref_move(*args, **kwargs):
            real(*args, **kwargs)
            raise RuntimeError("writer killed after its ref write")

        with mock.patch.object(managed_lanes.gitops, "ref_transaction", crash_after_ref_move), self.assertRaises(RuntimeError):
            self.call("assemble", "b1", "alpha")
        self.ok("end_batch", "b1")
        self.assertEqual(len(self.intents()), 1)
        opened = self.ok("open_batch", "b2", ["alpha"])
        # The join reconciled the write under the lane lease.
        self.assertEqual(self.intents(), [])
        self.assertEqual([row["tip"] for row in self.tips(self.ids["alpha"])], [self.pinned, head])
        self.assertEqual(opened["joined"][0]["lane"], "alpha")

    def test_staging_stops_when_the_first_ready_lane_is_busy(self):
        self.work("alpha", "t1", {"ledger.txt": "entry = 1\n"})
        self.work("beta", "t2", {"reports.txt": "report = 1\n"})
        alpha = self.ok("mark_ready", "b1", "alpha")
        beta = self.ok("mark_ready", "b1", "beta")
        self.assertLess(alpha["seq"], beta["seq"])
        with self.fixture.context() as ctx:
            held = ctx.store.acquire(f"managed-lane:{self.fixture.authority}:{self.ids['alpha']}", "other-operation", 600)
        status, failure = self.refused("stage", "b1")
        self.assertEqual((status, failure.code, failure.data["lane"]), ("blocked", "lease-held", "alpha"))
        with self.fixture.context() as ctx:
            self.assertEqual(ctx.store.connection.execute("SELECT count(*) FROM lane_stages").fetchone()[0], 0)
            open_ready = [row["lane_id"] for row in ctx.store.connection.execute("SELECT lane_id FROM lane_ready WHERE cleared IS NULL ORDER BY seq")]
            ctx.store.release(held)
        self.assertEqual(open_ready, [self.ids["alpha"], self.ids["beta"]])
        self.assertEqual(self.ok("stage", "b1")["staged"]["lane"], "alpha")

    def test_staging_waits_for_queued_stage_requests(self):
        self.work("alpha", "t1", {"ledger.txt": "entry = 1\n"})
        self.ok("mark_ready", "b1", "alpha")
        from starlings import staging_queue

        with mock.patch.object(staging_queue, "_queued_for_authority", return_value=True):
            status, failure = self.refused("stage", "b1")
            self.assertEqual((status, failure.code), ("blocked", "release-window-active"))
            status, failure = self.refused("refresh", "b1", "alpha")
            self.assertEqual(failure.code, "release-window-active")
        self.assertEqual(self.ok("stage", "b1")["staged"]["lane"], "alpha")


class RestageRevalidationTests(LaneWorkCase):
    def test_a_refresh_does_not_restage_a_lane_whose_prerequisites_are_unsatisfied(self):
        tip = self.work("alpha", "t1", {"ledger.txt": "entry = 1\n"})
        self.ok("mark_ready", "b1", "alpha")
        staged = self.ok("stage", "b1")["staged"]
        self.move_target("shared.txt", "moved\n")
        with mock.patch.object(managed_lanes, "prerequisites_satisfied", lambda ctx, gov, row: (False, [{"code": "prerequisite-pending"}])):
            refreshed = self.ok("refresh", "b1", "alpha")
        self.assertEqual((refreshed["kind"], refreshed["restaged"], refreshed["ended_stage"]), ("clean", None, staged["stage_id"]))
        self.assertEqual([item["code"] for item in refreshed["restage_refused"]], ["prerequisites-unsatisfied"])
        self.assertNotEqual(refreshed["tip"], tip)
        with self.fixture.context() as ctx:
            rows = ctx.store.connection.execute("SELECT end_reason FROM lane_stages WHERE lane_id = ?", (self.ids["alpha"],)).fetchall()
        self.assertEqual([row["end_reason"] for row in rows], ["refresh-stale"])
        # With prerequisites met it becomes ready and stages again through the normal path.
        self.ok("mark_ready", "b1", "alpha")
        self.assertEqual(self.ok("stage", "b1")["staged"]["tip"], refreshed["tip"])

    def test_a_refresh_is_refused_while_the_target_is_parked(self):
        self.work("alpha", "t1", {"ledger.txt": "entry = 1\n"})

        def parked(ctx, gov):
            raise batches.Failure("blocked", "target-parked", "target parked")

        with mock.patch.object(managed_lanes, "_target_unparked", parked):
            status, failure = self.refused("refresh", "b1", "alpha")
        self.assertEqual(failure.code, "target-parked")


class LaneParkResolutionTests(LaneWorkCase):
    def resolve(self, lane, action, roles=("coordinator", "worker", "reviewer", "staging"), principal="coordinator-1"):
        return self.call("resolve_lane_park", lane, action=action, context=authority_context(roles=roles, principal_id=principal), reason="operator review")

    def diverge(self):
        tip = self.work("alpha", "t1", {"ledger.txt": "entry = 1\n"})
        outside = git(self.fixture.authority, "commit-tree", f"{tip}^{{tree}}", "-p", tip, "-m", "outside")
        git(self.fixture.authority, "update-ref", managed_lanes.lane_ref("alpha"), outside)
        status, failure = self.refused("assemble", "b1", "alpha")
        self.assertEqual(failure.code, "lane-diverged")
        return tip, outside

    def audit_events(self):
        with self.fixture.context() as ctx:
            return [json.loads(row["record"]) for row in ctx.store.connection.execute("SELECT record FROM audit_events WHERE event = 'lane-park-resolution' ORDER BY rowid")]

    def test_accepting_outside_movement_follows_the_out_of_band_history_row(self):
        from starlings.service import AuthorityContext, ModeConfiguration

        tip, outside = self.diverge()
        # A session principal never satisfies uid-0, whatever roles it holds.
        worker = AssignmentTests.session(self, "coordinating-session", roles=("worker", "reviewer", "staging"))
        status, failure = self.call("resolve_lane_park", "alpha", action="accept", context=principals.session_context(authority_context(), worker), reason="operator review")
        self.assertEqual((status, failure.code, failure.data["requiredRole"], failure.data["rule"]), ("blocked", "policy_denied", "uid-0", "history.accept_out_of_band"))
        # Neither does any in-process context in enforced mode.
        enforced = AuthorityContext(ModeConfiguration("enforced", "gen-1", "sha256:" + "b" * 64, "trusted_startup_configuration"),
                                    principal_id="uid-0-claim", roles=frozenset({"coordinator"}))
        status, failure = self.call("resolve_lane_park", "alpha", action="accept", context=enforced, reason="operator review")
        self.assertEqual((status, failure.code, failure.data["requiredRole"]), ("blocked", "policy_denied", "uid-0"))
        self.assertEqual(self.ok("lane_view", "alpha")["park"]["reason"], "lane-diverged")
        denials = [event for event in self.audit_events() if event["outcome"] == "denied"]
        self.assertEqual([event["authorityEvaluations"][0]["requiredAuthority"] for event in denials], ["uid-0", "uid-0"])
        self.assertEqual([event["authorityEvaluations"][0]["result"] for event in denials], ["not_enforced_cooperative", "denied_role"])
        # The cooperative local state owner accepts as it would accept out-of-band history, coordinator or not (it is
        # recorded as the @external author, which needs the worker role).
        status, accepted = self.resolve("alpha", "accept", roles=("worker",), principal="cooperative-local-owner")
        self.assertEqual(status, "ok", getattr(accepted, "message", accepted))
        self.assertEqual(self.ok("lane_view", "alpha")["tip"], outside)

    def test_only_a_coordinator_resolves_a_park_and_the_denial_is_audited(self):
        self.diverge()
        status, failure = self.resolve("alpha", "discard", roles=("worker",), principal="worker-9")
        self.assertEqual((status, failure.code), ("blocked", "policy_denied"))
        self.assertEqual(self.ok("lane_view", "alpha")["park"]["reason"], "lane-diverged")
        [denied] = self.audit_events()
        self.assertEqual((denied["outcome"], denied["principalId"], denied["action"]), ("denied", "worker-9", "discard"))

    def test_discard_moves_a_diverged_lane_ref_back_and_keeps_the_outside_commit(self):
        tip, outside = self.diverge()
        status, resolved = self.resolve("alpha", "discard")
        self.assertEqual(status, "ok")
        self.assertEqual((resolved["tip"], resolved["discarded"]), (tip, outside))
        self.assertEqual(self.ref("alpha"), tip)
        park_id = resolved["park_id"]
        self.assertEqual(git(self.fixture.authority, "rev-parse", f"refs/discarded/lanes/alpha/{park_id}"), outside)
        self.assertIsNone(self.ok("lane_view", "alpha")["park"])
        self.assertEqual(self.audit_events()[-1]["outcome"], "resolved")
        self.ok("mark_ready", "b1", "alpha")

    def test_accept_adopts_the_outside_tip_and_needs_an_independent_review(self):
        tip, outside = self.diverge()
        status, resolved = self.resolve("alpha", "accept")
        self.assertEqual((status, resolved["tip"], resolved["review_task"]), ("ok", outside, "@external"))
        self.assertEqual((self.ref("alpha"), self.tips(self.ids["alpha"])[-1]["cause"]), (outside, "accept-external"))
        status, failure = self.refused("mark_ready", "b1", "alpha")
        self.assertEqual([(item["code"], item.get("task")) for item in failure.data["reasons"]], [("unreviewed", "@external")])
        with self.fixture.context() as ctx, self.assertRaises(principals.PrincipalError):
            principals.record_review(ctx.store, authority_context(), authority_context(principal_id="coordinator-1"),
                                     lane_id=self.ids["alpha"], task="@external", head=outside, verdict="pass")
        self.review("alpha", "@external", outside, reviewer="reviewer-1")
        self.assertEqual(self.ok("mark_ready", "b1", "alpha")["tip"], outside)

    def test_a_park_that_no_longer_describes_the_ref_is_not_resolved(self):
        tip, outside = self.diverge()
        git(self.fixture.authority, "update-ref", managed_lanes.lane_ref("alpha"), tip)
        status, failure = self.resolve("alpha", "accept")
        self.assertEqual((status, failure.code), ("stale", "park-outdated"))
        self.assertEqual(self.ok("lane_view", "alpha")["park"]["reason"], "lane-diverged")

    def test_a_discard_interrupted_after_its_ref_write_is_resolved_on_retry(self):
        tip, outside = self.diverge()
        real = managed_lanes.gitops.ref_transaction

        def crash_after_ref_write(*args, **kwargs):
            real(*args, **kwargs)
            raise RuntimeError("killed after the discard's ref write")

        with mock.patch.object(managed_lanes.gitops, "ref_transaction", crash_after_ref_write), self.assertRaises(RuntimeError):
            self.resolve("alpha", "discard")
        # The ref is restored and the outside commit kept, but the park is still open.
        park_id = self.ok("lane_view", "alpha")["park"]["id"]
        self.assertEqual(self.ref("alpha"), tip)
        self.assertEqual(git(self.fixture.authority, "rev-parse", f"refs/discarded/lanes/alpha/{park_id}"), outside)
        self.assertEqual([event["outcome"] for event in self.audit_events()], ["intent"])
        # Accepting is now outdated; discarding again recognises the restore and resolves.
        status, failure = self.resolve("alpha", "accept")
        self.assertEqual((status, failure.code), ("stale", "park-outdated"))
        status, resolved = self.resolve("alpha", "discard")
        self.assertEqual((status, resolved["tip"], resolved["discarded"], resolved["recovered"]), ("ok", tip, outside, True))
        self.assertIsNone(self.ok("lane_view", "alpha")["park"])
        events = self.audit_events()
        self.assertEqual([(event["outcome"], event.get("refusalCode")) for event in events], [("intent", None), ("refused", "park-outdated"), ("resolved", None)])
        self.assertEqual({event["parkId"] for event in events}, {park_id})

    def test_every_refused_attempt_after_the_role_check_is_audited(self):
        status, failure = self.resolve("alpha", "discard")
        self.assertEqual((status, failure.code), ("blocked", "no-movement-park"))
        tip, outside = self.diverge()
        git(self.fixture.authority, "update-ref", managed_lanes.lane_ref("alpha"), self.pinned)
        status, failure = self.resolve("alpha", "accept")
        self.assertEqual(failure.code, "park-outdated")
        with self.fixture.context() as ctx:
            held = ctx.store.acquire(f"managed-lane:{self.fixture.authority}:{self.ids['alpha']}", "other-operation", 600)
        status, failure = self.resolve("alpha", "discard")
        self.assertEqual(failure.code, "lease-held")
        with self.fixture.context() as ctx:
            ctx.store.release(held)
        self.assertEqual([(event["outcome"], event["refusalCode"], event["principalId"]) for event in self.audit_events()],
                         [("refused", "no-movement-park", "coordinator-1"), ("refused", "park-outdated", "coordinator-1"),
                          ("refused", "lease-held", "coordinator-1")])


class PolicyCollisionTests(unittest.TestCase):
    def test_a_managed_mirror_policy_targeting_the_lane_namespace_cannot_be_trusted(self):
        import tomllib

        from starlings import policy
        from fixtures import mirror_policy

        data = tomllib.loads(mirror_policy("/tmp/upstream.git", extra=copy.deepcopy(MANAGED)))
        policy.validate(copy.deepcopy(data))
        data["staging"] = "lanes/dev"
        with self.assertRaisesRegex(policy.PolicyError, "lane branch namespace"):
            policy.validate(data)
        del data["lanes"]
        policy.validate(data)


class MirrorParkResolutionTests(ManagedMirrorCase):
    def setUp(self):
        super().setUp()
        self.ids = self.lanes("ledger")
        self.pinned = self.ok("open_batch", "b1", ["ledger"])["pinned_head"]
        self.ok("publish_lanes")
        clone = self.fixture.root / "outside-ledger"
        git(self.fixture.root, "clone", "--quiet", "--branch", "lanes/ledger", str(self.fixture.upstream), str(clone))
        (clone / "ok.txt").write_text("outside\n")
        git(clone, "add", "-A")
        git(clone, "commit", "--quiet", "-m", "outside")
        git(clone, "push", "--quiet", "origin", "HEAD:refs/heads/lanes/ledger")
        self.outside = git(clone, "rev-parse", "HEAD")
        [parked] = self.sync()[1]["lanes"]["parked"]
        self.assertEqual(parked["kind"], "fast-forward")

    def resolve(self, action):
        return self.call("resolve_lane_park", "ledger", action=action, context=authority_context(principal_id="coordinator-1"), reason="operator review")

    def test_discard_never_force_pushes_and_resolves_once_the_branch_is_restored(self):
        status, failure = self.resolve("discard")
        self.assertEqual((status, failure.code), ("blocked", "upstream-still-moved"))
        self.assertEqual(self.upstream_branch("ledger"), self.outside)
        # The operator restores the branch upstream; discard then resolves.
        git(self.fixture.seed, "push", "--quiet", "--force", str(self.fixture.upstream), f"{self.pinned}:refs/heads/lanes/ledger")
        status, resolved = self.resolve("discard")
        self.assertEqual((status, resolved["tip"]), ("ok", self.pinned))
        self.assertIsNone(self.ok("lane_view", "ledger")["park"])
        self.assertEqual(self.sync()[1]["lanes"]["parked"], [])

    def test_discard_recreates_a_deleted_branch_with_the_recorded_tip(self):
        git(self.fixture.upstream, "update-ref", "-d", "refs/heads/lanes/ledger")
        status, resolved = self.resolve("discard")
        self.assertEqual((status, resolved["republished"]), ("ok", True))
        self.assertEqual(self.upstream_branch("ledger"), self.pinned)
        self.assertEqual(self.sync()[1]["lanes"]["parked"], [])

    def test_accept_adopts_the_upstream_branch_as_the_lane_tip(self):
        status, resolved = self.resolve("accept")
        self.assertEqual((status, resolved["tip"]), ("ok", self.outside))
        self.assertEqual((self.ref("ledger"), self.tips(self.ids["ledger"])[-1]["cause"]), (self.outside, "accept-external"))
        self.assertEqual(self.publications(self.ids["ledger"])[-1]["tip"], self.outside)
        status, result = self.sync()
        self.assertEqual(result["lanes"]["parked"], [])

    def test_a_lane_check_that_cannot_finish_never_fails_a_sync_that_moved_its_targets(self):
        moved = self.fixture.commit({"more.txt": "more\n"})

        def broken(*args, **kwargs):
            raise batches.Failure("failed", "upstream-readback", "the upstream returned an invalid read-back")

        with mock.patch.object(upstream, "lane_branch_heads", broken):
            status, result = self.sync()
        self.assertEqual(status, "ok")
        self.assertEqual(result["lanes"]["error"]["code"], "upstream-readback")
        self.assertEqual(git(self.fixture.authority, "rev-parse", "refs/heads/dev"), moved)


class PublicationReadBackTests(ManagedMirrorCase):
    def test_a_publication_records_the_value_the_push_actually_replaced(self):
        self.lanes("ledger")
        pinned = self.ok("open_batch", "b1", ["ledger"])["pinned_head"]
        self.ok("publish_lanes")
        assigned = self.ok("assign_task", "b1", "ledger", "t1", principal="worker-1")
        worktree = Path(assigned["worktree"])
        for index in (1, 2):
            (worktree / f"step{index}.txt").write_text(f"{index}\n")
            git(worktree, "add", "-A")
            git(worktree, "commit", "--quiet", "-m", f"step {index}")
        head = git(worktree, "rev-parse", "HEAD")
        middle = git(worktree, "rev-parse", "HEAD~1")
        self.ok("handoff", "b1", "ledger", "t1", head)
        lane_id = self.lane_id("ledger")
        with self.fixture.context() as ctx:
            principals.record_author(ctx.store, authority_context(), authority_context(principal_id="worker-1"), lane_id=lane_id, task="t1", head=head)
            principals.record_review(ctx.store, authority_context(), authority_context(principal_id="reviewer-1"), lane_id=lane_id, task="t1", head=head, verdict="pass")
        self.assertEqual(self.ok("assemble", "b1", "ledger")["tip"], head)

        def outsider(point, info):
            # Between the read and the push someone fast-forwards the branch part of the way.
            if point == "managed-lane-before-push":
                git(self.fixture.authority, "push", "--quiet", str(self.fixture.upstream), f"{middle}:refs/heads/lanes/ledger")

        published = self.ok("publish_lanes", hook=outsider)
        self.assertEqual([(item["tip"], item["remote_before"]) for item in published["published"]], [(head, middle)])
        self.assertEqual([(row["tip"], row["remote_before"]) for row in self.publications(lane_id)], [(pinned, None), (head, middle)])


class TaskNameTests(LaneWorkCase):
    def test_an_included_task_name_is_not_reused(self):
        self.work("alpha", "t1", {"ledger.txt": "entry = 1\n"})
        status, failure = self.refused("assign_task", "b1", "alpha", "t1", principal="worker-1")
        self.assertEqual((status, failure.code), ("conflict", "task-included"))

    def test_a_repeated_assignment_recreates_a_missing_worktree(self):
        assigned = self.ok("assign_task", "b1", "alpha", "t1", principal="worker-1")
        worktree = Path(assigned["worktree"])
        with self.fixture.context() as ctx:
            mirror = managed_lanes.mirror_path(ctx, managed_lanes.governing(ctx, self.authority))
        git(mirror, "worktree", "remove", "--force", str(worktree))
        git(mirror, "branch", "-D", assigned["branch"])
        self.assertFalse(worktree.exists())
        again = self.ok("assign_task", "b1", "alpha", "t1", principal="worker-1")
        self.assertTrue(again["repeated"])
        self.assertTrue(worktree.exists())
        self.assertEqual(git(worktree, "rev-parse", "HEAD"), assigned["start_tip"])
