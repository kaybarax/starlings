"""Landing one staged managed lane on the integration target through its landing batch, and releasing under [lanes]."""

import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import unittest
from unittest import mock

import test_verifier as tv
from fixtures import git, policy_text
from test_cli_lanes import LaneCliCase, gated_staging_policy
from test_managed_lanes import authority_context
from starlings import batches, gitops, lane_status, managed_lanes, principals, promotion, runner, upstream, verifier
from starlings.policy import parse, render

SRC = str(Path(__file__).resolve().parents[1] / "src")
CHECK = ["python3", "-c", "import pathlib, sys; sys.exit(0 if pathlib.Path('ledger.txt').is_file() else 1)"]
PROMOTE_CRASH = """import pathlib, sys
from starlings import batches, promotion
state, project, plan, receipt, marker, fifo = sys.argv[1:]
def hook(point, info):
    if point == "after-write":
        pathlib.Path(marker).write_text(info["promotion"])
        open(fifo).read()
with batches.Context(state, project, hook=hook) as ctx:
    promotion.promote(ctx, plan, receipt)
"""
STAGE_CRASH = """import pathlib, sys
from starlings import batches
state, project, batch, lane, marker, fifo = sys.argv[1:]
def hook(point, info):
    if point == "after-write":
        pathlib.Path(marker).write_text(info["commit"])
        open(fifo).read()
with batches.Context(state, project, hook=hook) as ctx:
    batches.stage(ctx, batch, [lane])
"""


def managed_policy(staging="none", approvals=0, release="full"):
    data = copy.deepcopy(parse(policy_text()))
    data["schema"] = 2
    data["lanes"] = {"schema": 1, "mode": "managed"}
    data["checks"] = {"ledger": list(CHECK)}
    for gate, scope in (("staging", staging), ("release", release)):
        data["gates"][gate].update({"scope": scope, "executor": "local", "environment": "native",
                                    "checks": ["ledger"] if scope != "none" else []})
    data["gates"]["staging"]["approvals"] = approvals
    data["limits"]["timeout_seconds"] = 60
    return render(data)


class LandingCase(tv.VerifierCase):
    """A local-bare authority trusting a managed-lane policy, with lanes alpha and beta in open batch b1."""

    policy = managed_policy()
    names = ("alpha", "beta")

    def setUp(self):
        self.f = self.make(self.policy, files={})
        self.authority = str(self.f.authority)
        self.ready(self.f)
        self.ids = {name: self.lanes("create_lane", name, owner=f"principal-{name}")["lane_id"] for name in self.names}
        self.pinned = self.lanes("open_batch", "b1", list(self.names))["pinned_head"]

    def lanes(self, name, *args, expected="ok", **kwargs):
        with self.f.context(kwargs.pop("hook", None), kwargs.pop("clock", None)) as ctx:
            try:
                outcome = getattr(managed_lanes, name)(ctx, self.authority, *args, **kwargs)
            except batches.Failure as exc:
                outcome = (exc.status, exc)
        return tv.ok(self, outcome, expected)

    def batch(self, name, *args, expected="ok", hook=None, clock=None, **kwargs):
        with self.f.context(hook, clock) as ctx:
            try:
                outcome = getattr(batches, name)(ctx, *args, **kwargs)
            except batches.Failure as exc:
                outcome = (exc.status, exc)
        return tv.ok(self, outcome, expected)

    def call(self, function, *args, expected="ok", hook=None, clock=None, **kwargs):
        with self.f.context(hook, clock) as ctx:
            try:
                outcome = function(ctx, *args, **kwargs)
            except batches.Failure as exc:
                outcome = (exc.status, exc)
        return tv.ok(self, outcome, expected)

    def staged(self, lane="alpha", task="t1", files=None, author="worker-1"):
        """Assign, work, hand off, review, assemble, mark ready and stage one lane; return the stage."""
        files = files or {f"{lane}.txt": f"{lane} work\n"}
        assigned = self.lanes("assign_task", "b1", lane, task, principal=author)
        head = self.f.work(assigned["worktree"], files, f"{lane} {task}")
        self.lanes("handoff", "b1", lane, task, head)
        lane_id = self.ids[lane]
        with self.f.context() as ctx:
            principals.record_author(ctx.store, authority_context(), authority_context(principal_id=author), lane_id=lane_id, task=task, head=head)
            principals.record_review(ctx.store, authority_context(), authority_context(principal_id="reviewer-1"), lane_id=lane_id, task=task, head=head, verdict="pass")
        self.lanes("assemble", "b1", lane)
        self.lanes("mark_ready", "b1", lane)
        staged = self.lanes("stage", "b1")["staged"]
        self.assertEqual(staged["lane"], lane)
        return staged

    def stages(self, lane):
        with self.f.context() as ctx:
            return [dict(row) for row in ctx.store.connection.execute(
                "SELECT id, tip, target_head, end_reason FROM lane_stages WHERE lane_id = ? ORDER BY created, rowid", (self.ids[lane],))]

    def state(self, lane):
        with self.f.context() as ctx:
            status = lane_status.status(ctx, self.authority)[1]
        return next(item for item in status["lanes"] if item["lane"] == lane)["state"]

    def counts(self, *tables):
        with self.f.context() as ctx:
            return {table: ctx.store.connection.execute(f"SELECT count(*) FROM {table}").fetchone()[0] for table in tables}


class UngatedLandingTests(LandingCase):
    def test_a_staged_lane_lands_on_an_ungated_target_through_its_landing_batch(self):
        stage = self.staged()
        self.assertEqual(self.state("alpha"), "staged")
        prepared = self.batch("prepare", "land-alpha", ["alpha"], self.authority)
        self.assertEqual((prepared["lanes"], prepared["base"]), (["alpha"], self.pinned))
        self.assertEqual({key: prepared["landing"][key] for key in ("lane", "stage_id", "tip", "target_head")},
                         {"lane": "alpha", "stage_id": stage["stage_id"], "tip": stage["tip"], "target_head": self.pinned})
        # The lane ID names the same landing batch.
        again = self.batch("prepare", "land-alpha", [self.ids["alpha"]], self.authority)
        self.assertTrue(again["repeated"])
        landed = self.batch("stage", "land-alpha", ["alpha"])
        candidate = landed["candidates"][0]
        self.assertEqual(candidate["state"], "staged")
        head = self.f.head("dev")
        self.assertEqual((head, landed["staging_head"]), (candidate["commit"], candidate["commit"]))
        # The target fast-forwards to a recorded candidate: first parent the staged target head, second the lane tip, the lane tip's tree.
        self.assertEqual(git(self.f.authority, "rev-list", "--parents", "-n", "1", head).split()[1:], [self.pinned, stage["tip"]])
        self.assertEqual(gitops.tree_of(self.f.authority, head), gitops.tree_of(self.f.authority, stage["tip"]))
        self.assertEqual([row["end_reason"] for row in self.stages("alpha")], ["landed"])
        self.assertEqual(self.state("alpha"), "integrated")
        with self.f.context() as ctx:
            provenance_rows = ctx.store.connection.execute("SELECT candidate_commit FROM staged_candidate_provenance").fetchall()
        self.assertEqual([row["candidate_commit"] for row in provenance_rows], [head])
        # A repeat is a no-op: the landing batch is recorded, its lane already staged.
        self.assertEqual(self.batch("stage", "land-alpha", ["alpha"])["already_staged"], [{"lane": "alpha", "candidate": candidate["id"]}])
        self.assertTrue(self.batch("prepare", "land-alpha", ["alpha"], self.authority)["repeated"])
        # The lane rolls on: it takes the landed target in, then new work stages against it.
        refreshed = self.lanes("refresh", "b1", "alpha")
        self.assertEqual((refreshed["kind"], refreshed["tip"]), ("fast-forward", head))
        self.staged(task="t2", files={"alpha.txt": "alpha more\n"})
        self.assertEqual(self.stages("alpha")[-1]["target_head"], head)

    def test_only_the_landing_operations_apply_to_a_landing_batch(self):
        self.staged()
        self.batch("prepare", "land-alpha", ["alpha"], self.authority)
        for name, args in (("assemble", ("land-alpha", "alpha")), ("freeze", ("land-alpha", "alpha")),
                           ("assign", ("land-alpha", "t9", "alpha", "worker-9", []))):
            with self.subTest(command=name):
                failure = self.batch(name, *args, expected="blocked")
                self.assertEqual(failure.code, "unsupported")
                self.assertIn("landing batch", failure.message)
        for gate in ("task", "release"):
            with self.subTest(gate=gate):
                failure = self.call(verifier.plan, "land-alpha", gate, expected="blocked")
                self.assertEqual(failure.code, "unsupported")
        # The ungated staging gate has nothing to plan.
        self.assertEqual(self.call(verifier.plan, "land-alpha", "staging", expected="blocked").code, "gate-disabled")

    def test_prepare_refuses_what_a_landing_batch_cannot_land(self):
        before = self.counts("batches", "requests")
        # Batch lanes, and a name that is no managed lane, keep the managed-lane refusal.
        for lanes in (["ledger"], ["alpha", "beta"]):
            with self.subTest(lanes=lanes):
                failure = self.batch("prepare", "x1", lanes, self.authority, expected="blocked")
                self.assertEqual((failure.code, failure.data), ("unsupported", {"lanes": {"schema": 1, "mode": "managed"}}))
        self.assertEqual(self.batch("prepare", "x1", ["alpha"], self.authority, expected="blocked").code, "not-staged")
        stage = self.staged()
        # A policy that is not the trusted one cannot land the lane.
        (self.f.project / "starlings.toml").write_text(self.policy + "\n")
        failure = self.batch("prepare", "x1", ["alpha"], self.authority, expected="blocked")
        self.assertEqual(failure.code, "untrusted-policy")
        (self.f.project / "starlings.toml").write_text(self.policy)
        # A lane ref moved outside the record is not landed.
        git(self.f.authority, "update-ref", managed_lanes.lane_ref("alpha"), self.pinned)
        self.assertEqual(self.batch("prepare", "x1", ["alpha"], self.authority, expected="stale").code, "stale-source")
        git(self.f.authority, "update-ref", managed_lanes.lane_ref("alpha"), stage["tip"])
        # A target moved since the stage needs a refresh first.
        self.f.external_commit("dev", "reports.txt", "report = moved\n")
        self.assertEqual(self.batch("prepare", "x1", ["alpha"], self.authority, expected="stale").code, "target-moved")
        self.assertEqual(self.counts("batches", "requests"), before)

    def test_a_stage_that_changed_after_prepare_is_not_landed(self):
        stage = self.staged()
        self.batch("prepare", "land-alpha", ["alpha"], self.authority)
        moved = self.f.external_commit("dev", "reports.txt", "report = moved\n")
        refreshed = self.lanes("refresh", "b1", "alpha")
        self.assertEqual(refreshed["kind"], "clean")
        failure = self.batch("stage", "land-alpha", ["alpha"], expected="stale")
        self.assertEqual(failure.code, "stale-source")
        self.assertEqual(self.f.head("dev"), moved)
        self.assertEqual([row["end_reason"] for row in self.stages("alpha")], ["refreshed", None])
        self.assertNotEqual(self.stages("alpha")[-1]["tip"], stage["tip"])
        # The refreshed stage lands through a new landing batch.
        self.batch("prepare", "land-alpha-2", ["alpha"], self.authority)
        self.batch("stage", "land-alpha-2", ["alpha"])
        self.assertEqual(self.state("alpha"), "integrated")

    def test_a_lane_ref_moved_after_prepare_writes_nothing(self):
        stage = self.staged()
        self.batch("prepare", "land-alpha", ["alpha"], self.authority)
        before = self.f.head("dev")

        def move(point, info):
            if point == "before-write":
                git(self.f.authority, "update-ref", managed_lanes.lane_ref("alpha"), self.pinned)
        failure = self.batch("stage", "land-alpha", ["alpha"], expected="stale", hook=move)
        self.assertEqual(failure.code, "stale-source")
        self.assertEqual(self.f.head("dev"), before)
        self.assertEqual(self.stages("alpha")[0]["end_reason"], None)
        self.assertEqual(self.stages("alpha")[0]["tip"], stage["tip"])

    def test_a_stager_killed_after_the_ref_write_is_finished_by_the_next_stage(self):
        stage = self.staged()
        self.batch("prepare", "land-alpha", ["alpha"], self.authority)
        marker, fifo = self.f.root / "after-write", self.f.root / "block.fifo"
        os.mkfifo(fifo)
        env = {**os.environ, "PYTHONPATH": SRC}
        process = subprocess.Popen([sys.executable, "-c", STAGE_CRASH, str(self.f.state), str(self.f.project), "land-alpha", "alpha", str(marker), str(fifo)],
                                   env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        tv.wait_for(lambda: marker.exists() or process.poll() is not None)
        self.assertIsNone(process.poll(), process.stderr.read() if process.poll() is not None else "")
        process.kill()
        process.communicate(timeout=30)
        self.assertEqual(process.returncode, -9)
        landed = marker.read_text()
        self.assertEqual(self.f.head("dev"), landed)
        # The write is on the target but not yet recorded: the stage is still open.
        self.assertEqual([row["end_reason"] for row in self.stages("alpha")], [None])
        self.assertEqual(self.batch("stage", "land-alpha", ["alpha"], expected="blocked").code, "lease-held")
        finished = self.batch("stage", "land-alpha", ["alpha"], clock=lambda: time.time() + 700)
        self.assertEqual([(item["commit"], item["state"], item["reconciled"]) for item in finished["candidates"]], [(landed, "staged", True)])
        self.assertEqual(self.f.head("dev"), landed)
        self.assertEqual(git(self.f.authority, "rev-list", "--first-parent", "--count", f"{self.pinned}..dev"), "1")
        self.assertEqual([row["end_reason"] for row in self.stages("alpha")], ["landed"])
        self.assertEqual(self.stages("alpha")[0]["tip"], stage["tip"])


class LaneNamedReleaseTests(LandingCase):
    names = ("release", "beta")

    def test_a_lane_named_release_lands_through_its_landing_batch_by_lane_id(self):
        stage = self.staged(lane="release")
        # --lanes release always names the release batch; the lane is landed by its ID.
        prepared = self.batch("prepare", "land-release", [self.ids["release"]], self.authority)
        self.assertEqual((prepared["lanes"], prepared["landing"]["stage_id"]), (["release"], stage["stage_id"]))
        with self.f.context() as ctx:
            c = ctx.store.connection
            self.assertEqual(batches.managed_batch_kind(c, batches.load_batch(c, "land-release")), "landing")
        self.assertTrue(self.batch("prepare", "land-release", [self.ids["release"]], self.authority)["repeated"])
        landed = self.batch("stage", "land-release", ["release"])
        self.assertEqual(self.f.head("dev"), landed["candidates"][0]["commit"])
        self.assertEqual(self.state("release"), "integrated")
        # The release batch is still the release batch, and lands only through the release gate.
        self.batch("prepare", "r1", ["release"], self.authority)
        with self.f.context() as ctx:
            c = ctx.store.connection
            self.assertEqual(batches.managed_batch_kind(c, batches.load_batch(c, "r1")), "release")
        self.assertEqual(self.batch("stage", "r1", ["release"], expected="blocked").code, "unsupported")


class GatedLandingTests(LandingCase):
    policy = managed_policy(staging="full")

    def pending(self):
        stage = self.staged()
        self.batch("prepare", "land-alpha", ["alpha"], self.authority)
        staged = self.batch("stage", "land-alpha", ["alpha"], expected="pending")
        self.assertEqual(staged["candidates"][0]["state"], "pending")
        self.assertEqual(self.f.head("dev"), self.pinned)
        self.assertEqual([row["end_reason"] for row in self.stages("alpha")], [None])
        return stage, staged["candidates"][0]

    def test_a_gated_landing_goes_through_plan_run_check_and_promote_with_a_signed_receipt(self):
        stage, candidate = self.pending()
        plan = self.call(verifier.plan, "land-alpha", "staging")
        self.assertEqual((plan["candidate"]["id"], plan["target"], plan["checks"]), (candidate["id"], "refs/heads/dev", ["ledger"]))
        run = self.call(runner.run, plan["plan_id"])
        self.assertEqual(run["outcome"], "passed")
        checked = self.call(verifier.check, run["receipt_id"])
        self.assertEqual(checked["status"], "valid")
        self.assertEqual(self.state("alpha"), "staged")
        landed = self.call(promotion.promote, plan["plan_id"], run["receipt_id"])
        self.assertEqual(landed["state"], "landed")
        self.assertEqual(landed["sources"][managed_lanes.lane_ref("alpha")], stage["tip"])
        self.assertEqual(self.f.head("dev"), candidate["commit"])
        self.assertEqual([row["end_reason"] for row in self.stages("alpha")], ["landed"])
        self.assertEqual(self.state("alpha"), "integrated")
        with self.f.context() as ctx:
            row = ctx.store.connection.execute("SELECT gate, state, proof_kind, receipt_id FROM promotions").fetchone()
            self.assertTrue(ctx.store.connection.execute("SELECT signature FROM receipts WHERE id = ?", (run["receipt_id"],)).fetchone()["signature"])
        self.assertEqual(tuple(row), ("staging", "landed", "ci-receipt", run["receipt_id"]))

    def test_promote_refuses_a_landing_whose_stage_or_lane_moved(self):
        stage, candidate = self.pending()
        plan = self.call(verifier.plan, "land-alpha", "staging")
        run = self.call(runner.run, plan["plan_id"])
        # Moved outside the record before the promotion: refused before any intent.
        git(self.f.authority, "update-ref", managed_lanes.lane_ref("alpha"), self.pinned)
        refused = self.call(promotion.promote, plan["plan_id"], run["receipt_id"], expected="stale")
        self.assertEqual(refused.code, "stale-source")
        self.assertEqual(self.counts("promotions")["promotions"], 0)
        git(self.f.authority, "update-ref", managed_lanes.lane_ref("alpha"), stage["tip"])

        # Moved between the intent and the ref transaction: the lane ref is a verify line, so nothing is written.
        def move(point, info):
            if point == "before-write":
                git(self.f.authority, "update-ref", managed_lanes.lane_ref("alpha"), self.pinned)
        refused = self.call(promotion.promote, plan["plan_id"], run["receipt_id"], expected="stale", hook=move)
        self.assertEqual((refused.code, refused.data["state"]), ("stale", "not-applied"))
        self.assertEqual(self.f.head("dev"), self.pinned)
        self.assertEqual([row["end_reason"] for row in self.stages("alpha")], [None])

    def test_a_lane_parked_between_stage_and_promote_is_refused(self):
        stage, candidate = self.pending()
        plan = self.call(verifier.plan, "land-alpha", "staging")
        run = self.call(runner.run, plan["plan_id"])
        with self.f.context() as ctx:
            managed_lanes.park_lane(ctx, self.ids["alpha"], "external-movement", "moved outside the record")
        refused = self.call(promotion.promote, plan["plan_id"], run["receipt_id"], expected="stale")
        self.assertEqual(refused.code, "stale-source")
        self.assertIn("parked", refused.message)
        self.assertEqual(self.f.head("dev"), self.pinned)
        self.assertEqual(self.counts("promotions")["promotions"], 0)
        self.assertEqual([row["end_reason"] for row in self.stages("alpha")], [None])

    def test_ungated_stage_never_writes_a_gated_target(self):
        self.pending()
        # Repeating the stage keeps the candidate pending; only promote writes.
        self.assertEqual(self.batch("stage", "land-alpha", ["alpha"], expected="pending")["candidates"][0]["state"], "pending")
        self.assertEqual(self.f.head("dev"), self.pinned)

    def test_a_killed_promoter_after_the_write_is_recovered_as_landed_and_ends_the_stage(self):
        stage, candidate = self.pending()
        plan = self.call(verifier.plan, "land-alpha", "staging")
        run = self.call(runner.run, plan["plan_id"])
        marker, fifo = self.f.root / "after-write", self.f.root / "block.fifo"
        os.mkfifo(fifo)
        env = {**os.environ, "PYTHONPATH": SRC}
        process = subprocess.Popen([sys.executable, "-c", PROMOTE_CRASH, str(self.f.state), str(self.f.project), plan["plan_id"], run["receipt_id"], str(marker), str(fifo)],
                                   env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        tv.wait_for(lambda: marker.exists() or process.poll() is not None)
        self.assertIsNone(process.poll(), process.stderr.read() if process.poll() is not None else "")
        process.kill()
        process.communicate(timeout=30)
        self.assertEqual(process.returncode, -9)
        self.assertEqual(self.f.head("dev"), candidate["commit"])
        self.assertEqual([row["end_reason"] for row in self.stages("alpha")], [None])
        recovered = self.call(promotion.recover, "land-alpha", clock=lambda: time.time() + 700)
        action = next(item for item in recovered["actions"] if item["kind"] == "promotion")
        self.assertEqual((action["state"], action["promotion_id"]), ("landed", marker.read_text()))
        self.assertEqual([row["end_reason"] for row in self.stages("alpha")], ["landed"])
        self.assertEqual(self.state("alpha"), "integrated")
        again = self.call(promotion.promote, plan["plan_id"], run["receipt_id"], clock=lambda: time.time() + 700)
        self.assertTrue(again["repeated"])
        self.assertEqual(stage["tip"], self.stages("alpha")[0]["tip"])


class ApprovalGatedLandingTests(LandingCase):
    policy = managed_policy(staging="none", approvals=1)

    def test_an_approval_gated_landing_needs_an_independent_recorded_approval(self):
        self.staged(author="worker-1")
        self.batch("prepare", "land-alpha", ["alpha"], self.authority)
        candidate = self.batch("stage", "land-alpha", ["alpha"], expected="pending")["candidates"][0]
        plan = self.call(verifier.plan, "land-alpha", "staging")
        self.assertEqual((plan["plan"]["kind"], plan["authors"]), ("approval-plan", ["worker-1"]))
        with self.f.context() as ctx:
            with self.assertRaisesRegex(batches.Failure, "candidate author cannot create"):
                promotion.approve_principal(ctx, plan["plan_id"], "worker-1", 86400, "self-review")
            with self.assertRaisesRegex(batches.Failure, "independent recorded approval"):
                promotion.promote(ctx, plan["plan_id"], None)
        self.assertEqual(self.f.head("dev"), self.pinned)
        self.call(promotion.approve_principal, plan["plan_id"], "reviewer-2", 86400, "review:landing")
        landed = self.call(promotion.promote, plan["plan_id"], None)
        self.assertEqual(landed["state"], "landed")
        self.assertEqual(self.f.head("dev"), candidate["commit"])
        self.assertEqual(self.state("alpha"), "integrated")


class ReleaseUnderLanesTests(LandingCase):
    policy = managed_policy(release="full")

    def test_a_release_batch_releases_what_managed_lanes_landed(self):
        self.staged()
        self.batch("prepare", "land-alpha", ["alpha"], self.authority)
        staged = self.batch("stage", "land-alpha", ["alpha"])["staging_head"]
        main = self.f.head("main")
        prepared = self.batch("prepare", "r1", ["release"], self.authority)
        self.assertNotIn("landing", prepared)
        # A release batch is for the release gate only.
        self.assertEqual(self.call(verifier.plan, "r1", "staging", expected="blocked").code, "unsupported")
        self.assertEqual(self.batch("assign", "r1", "t1", "release", "worker-1", [], expected="blocked").code, "unsupported")
        plan = self.call(verifier.plan, "r1", "release")
        self.assertEqual(plan["candidate"]["parents"], [main, staged])
        run = self.call(runner.run, plan["plan_id"])
        self.assertEqual(self.call(verifier.check, run["receipt_id"])["status"], "valid")
        landed = self.call(promotion.promote, plan["plan_id"], run["receipt_id"])
        self.assertEqual(landed["state"], "landed")
        self.assertEqual(self.f.head("main"), plan["candidate"]["commit"])
        self.assertEqual(self.f.head("dev"), staged)



class Crash(BaseException):
    pass


class LandingPublicationCase(LaneCliCase):
    """A mirror authority under [lanes] whose staging branch holds one single-lane landing the upstream lacks."""

    gated = False

    def setUp(self):
        super().setUp()
        self.open("gamma")
        self.mint("worker-gamma", ["worker"])
        self.mint("reviewer-r", ["reviewer"])
        self.task("gamma", "t-gamma", "worker-gamma", {"gamma.txt": "gamma 1\n"})
        self.ok("lanes", "assemble", "b1", "gamma")
        self.ok("lanes", "ready", "b1", "gamma")
        self.ok("lanes", "stage", "b1")
        self.ok("signer", "init")
        self.ok("batch", "prepare", "land-gamma", "--lanes", "gamma", "--authority", str(self.fixture.authority))
        code, payload = self.cli("stage", "land-gamma", "--lanes", "gamma")
        if self.gated == "approval":
            self.assertEqual(payload["status"], "pending", payload)
            plan = self.ok("plan", "land-gamma", "--gate", "staging")
            with self.fixture.context() as ctx:
                self.approval = promotion.approve_principal(ctx, plan["plan_id"], "reviewer-2", 86400, "review:landing")[1]
            self.ok("promote", plan["plan_id"])
        elif self.gated:
            self.assertEqual(payload["status"], "pending", payload)
            plan = self.ok("plan", "land-gamma", "--gate", "staging")
            self.run_record = self.ok("run", plan["plan_id"])
            self.ok("promote", plan["plan_id"], "--receipt", self.run_record["receipt_id"])
        else:
            self.assertEqual(code, 0, payload)
        self.landed = git(self.fixture.authority, "rev-parse", "refs/heads/dev")
        self.base = self.fixture.head("dev", self.fixture.upstream)
        self.assertNotEqual(self.landed, self.base)

    def publish(self, expected="ok", hook=None, clock=None):
        with self.fixture.context(hook=hook) as ctx:
            try:
                outcome = upstream.publish(ctx)
            except batches.Failure as exc:
                outcome = (exc.status, exc)
        return tv.ok(self, outcome, expected)

    def journals(self):
        with self.fixture.context() as ctx:
            return [(row["state"], json.loads(row["details"])) for row in ctx.store.connection.execute(
                "SELECT state, details FROM authority_journal WHERE operation = ? ORDER BY created", (upstream.LANDINGS,))]


class UngatedLandingPublicationTests(LandingPublicationCase):
    def test_an_upstream_that_moved_is_refused_and_nothing_is_pushed(self):
        moved = self.fixture.commit({"other.txt": "out of band\n"})
        refused = self.publish(expected="stale")
        self.assertEqual(refused.code, "upstream-moved")
        self.assertEqual(self.fixture.head("dev", self.fixture.upstream), moved)
        self.assertEqual(self.journals(), [])

    def test_a_gated_target_is_refused_on_the_ungated_path(self):
        with mock.patch.object(upstream, "gate_required", return_value=True):
            refused = self.publish(expected="blocked")
        self.assertEqual((refused.code, refused.data["refused"]), ("unverified-landing", [self.landed]))
        self.assertEqual(self.fixture.head("dev", self.fixture.upstream), self.base)
        self.assertEqual(self.journals(), [])

    def test_work_that_is_not_a_recorded_landing_is_refused(self):
        stray = git(self.fixture.authority, "commit-tree", self.landed + "^{tree}", "-p", self.landed, "-m", "stray")
        git(self.fixture.authority, "update-ref", "refs/heads/dev", stray, self.landed)
        refused = self.publish(expected="blocked")
        self.assertEqual((refused.code, refused.data["refused"]), ("unverified-landing", [stray]))
        self.assertEqual(self.fixture.head("dev", self.fixture.upstream), self.base)

    def test_a_crash_after_the_push_is_reconciled_from_the_read_back(self):
        def crash(point, info):
            if point == "after-push":
                raise Crash(point)
        with self.assertRaises(Crash):
            self.publish(hook=crash)
        self.assertEqual(self.fixture.head("dev", self.fixture.upstream), self.landed)
        self.assertEqual([state for state, _ in self.journals()], ["intent"])
        settled = self.publish()
        self.assertEqual((settled["state"], [item["state"] for item in settled["recovered"]]), ("up-to-date", ["complete"]))
        self.assertEqual([state for state, _ in self.journals()], ["complete"])
        self.ok("release", "--publish")
        self.assertEqual(self.fixture.head("main", self.fixture.upstream), git(self.fixture.authority, "rev-parse", "refs/heads/main"))
        self.assertEqual(git(self.fixture.authority, "rev-list", "--parents", "-n", "1", "refs/heads/main").split()[2], self.landed)

    def test_a_crash_before_the_push_is_reconciled_as_not_applied_and_retried(self):
        def crash(point, info):
            if point == "before-push":
                raise Crash(point)
        with self.assertRaises(Crash):
            self.publish(hook=crash)
        self.assertEqual(self.fixture.head("dev", self.fixture.upstream), self.base)
        published = self.publish()
        self.assertEqual((published["state"], [item["state"] for item in published["recovered"]]), ("published", ["failed"]))
        self.assertEqual(self.fixture.head("dev", self.fixture.upstream), self.landed)
        self.assertEqual([state for state, _ in self.journals()], ["failed", "complete"])


class GatedLandingPublicationTests(LandingPublicationCase):
    gated = True
    policy = gated_staging_policy()

    def test_a_landing_whose_receipt_no_longer_checks_out_is_refused(self):
        with self.fixture.context() as ctx:
            ctx.store.connection.execute("UPDATE receipts SET signature = 'invalid' WHERE id = ?", (self.run_record["receipt_id"],))
        refused = self.publish(expected="blocked")
        self.assertEqual((refused.code, refused.data["refused"]), ("unverified-landing", [self.landed]))
        self.assertEqual(self.fixture.head("dev", self.fixture.upstream), self.base)
        self.assertEqual(self.journals(), [])

    def test_a_landed_promotion_is_published_with_its_receipt(self):
        published = self.publish()
        self.assertEqual(published["landings"], [{"commit": self.landed, "promotion_id": published["landings"][0]["promotion_id"],
                                                  "receipt_id": self.run_record["receipt_id"], "proof_kind": "ci-receipt"}])
        self.assertEqual(self.fixture.head("dev", self.fixture.upstream), self.landed)



def approval_staging_policy():
    policy = gated_staging_policy()
    policy["gates"]["staging"].update({"scope": "none", "checks": [], "approvals": 1})
    return policy


class ApprovalLandingPublicationTests(LandingPublicationCase):
    """An approval-only staging gate: the landing is published only while its recorded edge and live approvals both hold."""

    gated = "approval"
    policy = approval_staging_policy()

    def test_an_approved_landing_is_published_with_its_authorization(self):
        published = self.publish()
        self.assertEqual([(item["commit"], item["proof_kind"]) for item in published["landings"]], [(self.landed, "approval-authorization")])
        self.assertEqual(self.fixture.head("dev", self.fixture.upstream), self.landed)

    def test_a_revoked_approval_is_not_published(self):
        with self.fixture.context() as ctx:
            promotion.revoke(ctx, self.approval["approval_id"])
        refused = self.publish(expected="blocked")
        self.assertEqual((refused.code, refused.data["refused"]), ("unverified-landing", [self.landed]))
        self.assertEqual(self.fixture.head("dev", self.fixture.upstream), self.base)

    def test_a_landing_whose_recorded_edge_no_longer_verifies_is_not_published(self):
        # The approval is still live, but its grant row no longer matches the canonical record bound at intent.
        with self.fixture.context() as ctx:
            ctx.store.connection.execute("UPDATE approvals SET review = 'review:other' WHERE id = ?", (self.approval["approval_id"],))
        refused = self.publish(expected="blocked")
        self.assertEqual((refused.code, refused.data["refused"]), ("unverified-landing", [self.landed]))
        self.assertEqual(self.fixture.head("dev", self.fixture.upstream), self.base)
        self.assertEqual(self.journals(), [])


if __name__ == "__main__":
    unittest.main()
