import hashlib
import json
import sqlite3
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fixtures import Mirror, git
from starlings import audit, gitops, promotion, release_windows, trunk_candidates, verifier
from starlings.batches import Failure
from starlings import store as store_module
from starlings.contracts import ApprovalPlan, Candidate, TrunkCandidate, TrunkCandidateInputs
from starlings.policy import parse, render
from starlings.store import SCHEMA_VERSION, Store


class TrunkCandidateRecordTests(unittest.TestCase):
    def inputs(self, *, window="window-a", lanes=None):
        return TrunkCandidateInputs(
            authority="authority-A", batch="batch-A", repository="fixture-project", topology="trunk-only", target="refs/heads/main",
            window_id=window, window_opened=1700000000.0, base="a" * 40,
            policy_digest="b" * 64, author_name="Fixture", author_email="fixture@example.invalid",
            lane_tips=tuple(lanes or (("lane-a", "c" * 40), ("lane-b", "c" * 40))),
            closure_json='{"available":false,"schema":1}', git_version="git version 2.54.0", merge_algorithm="ort", object_format="sha1",
        )

    def test_complete_lane_identity_order_survives_duplicate_tip_oids(self):
        record = self.inputs()
        self.assertEqual(record.lane_tips, (("lane-a", "c" * 40), ("lane-b", "c" * 40)))
        self.assertNotEqual(record.id, self.inputs(window="window-b").id)
        self.assertNotEqual(record.id, self.inputs(lanes=(("lane-x", "c" * 40), ("lane-b", "c" * 40))).id)

    def test_noop_candidate_uses_real_root_commit_metadata_without_synthetic_parent(self):
        core = Candidate("fixture-project", "authority-A", "refs/heads/main", "a" * 40, (), "d" * 40, "a" * 40)
        self.assertEqual(core.parents, ())
        output = TrunkCandidate(
            self.inputs().id, self.inputs().id.split(":", 1)[1], "authority-A", "fixture-project",
            "refs/heads/main", "a" * 40, True,
            json.dumps(core.to_dict(), sort_keys=True, separators=(",", ":")), None, "d" * 40,
        )
        self.assertTrue(output.no_op)
        with self.assertRaisesRegex(ValueError, "parents"):
            Candidate("fixture-project", "authority-A", "refs/heads/main", "a" * 40, (), "d" * 40, "e" * 40)

    def test_legacy_approval_plan_loader_remains_compatible_without_database_connection(self):
        plan = ApprovalPlan("candidate:" + "a" * 64, "b" * 64, "release", "refs/heads/main", "c" * 40,
                            "d" * 40, "e" * 40, 1, ("owner@example.invalid",))
        candidate = {"id": plan.candidate_id, "base": plan.base, "commit": plan.commit, "tree": plan.tree}
        row = {"id": plan.id, "record": json.dumps(plan.to_dict()), "candidate": json.dumps(candidate), "policy": "{}"}
        loaded, _, _, valid = verifier.validate_stored_plan(row)
        self.assertEqual(loaded.id, plan.id)
        self.assertTrue(valid)


class TrunkCandidateFlowTests(unittest.TestCase):
    def setUp(self):
        self.mirror = Mirror()
        self.addCleanup(self.mirror.close)
        git(self.mirror.seed, "checkout", "--quiet", "main")
        git(self.mirror.seed, "checkout", "--quiet", "-b", "lane-a")
        (self.mirror.seed / "lane-a.txt").write_text("lane a\n")
        git(self.mirror.seed, "add", "lane-a.txt")
        git(self.mirror.seed, "commit", "--quiet", "-m", "lane a")
        self.tip_a = git(self.mirror.seed, "rev-parse", "HEAD")
        git(self.mirror.seed, "push", "--quiet", str(self.mirror.upstream), "HEAD:refs/heads/lane-a")
        git(self.mirror.seed, "checkout", "--quiet", "main")
        git(self.mirror.seed, "checkout", "--quiet", "-b", "lane-b")
        (self.mirror.seed / "lane-b.txt").write_text("lane b\n")
        git(self.mirror.seed, "add", "lane-b.txt")
        git(self.mirror.seed, "commit", "--quiet", "-m", "lane b")
        self.tip_b = git(self.mirror.seed, "rev-parse", "HEAD")
        git(self.mirror.seed, "push", "--quiet", str(self.mirror.upstream), "HEAD:refs/heads/lane-b")
        self.base = self.mirror.head("main")

    def _context(self, lane_tips, *, scope="full", approvals=0, clock=None, register_cleanup=True):
        policy = parse(self.mirror.policy)
        policy["schema"] = 2
        policy.pop("staging")
        policy.pop("release")
        policy["managed"] = {"schema": 1, "topology": "trunk-only", "target": "main"}
        policy["identity"] = {"name": "Fixture Starlings", "email": "starlings@example.invalid"}
        policy["fully_verified_release"] = False
        policy["gates"]["release"]["scope"] = scope
        policy["gates"]["release"]["approvals"] = approvals
        source = render(policy).encode("utf-8")
        self.mirror.project.joinpath("starlings.toml").write_bytes(source)
        ctx = self.mirror.context(clock=clock).__enter__()
        if register_cleanup:
            self.addCleanup(ctx.close)
        digest = hashlib.sha256(source).hexdigest()
        policy_dir = ctx.root / "policy"
        policy_dir.mkdir(mode=0o700, exist_ok=True)
        policy_dir.chmod(0o700)
        trusted_blob = policy_dir / f"{digest}.toml"
        trusted_blob.write_bytes(source)
        trusted_blob.chmod(0o600)
        mirror_path = ctx.root / "mirrors" / "trunk-fixture.git"
        gitops.init_mirror(mirror_path)
        gitops.fetch(mirror_path, self.mirror.upstream, "+refs/heads/*:refs/heads/*")
        with ctx.store.transaction() as tx:
            tx.execute(
                "INSERT INTO batches(name,project,authority,mirror,staging,release,policy_digest,policy,base,release_base,created) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                ("trunk-batch", policy["project"], str(self.mirror.upstream), str(mirror_path), "", "", digest,
                 json.dumps(policy, sort_keys=True), self.base, "", 1700000000),
            )
            for position, (lane, tip) in enumerate(lane_tips):
                tx.execute("INSERT INTO lanes(batch,name,position,tip) VALUES (?,?,?,?)", ("trunk-batch", lane, position, tip))
                if tip != self.base:
                    tx.execute(
                        "INSERT INTO tasks(batch,name,lane,owner,seq,worktree,branch,state,head,included_commit,included_position) "
                        "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                        ("trunk-batch", f"{lane}-task", lane, f"owner:{lane}", position + 1,
                         str(self.mirror.project / f"{lane}-work"), f"tasks/{lane}-task", "included", tip, tip, 1),
                    )
            tx.execute(
                "INSERT INTO trusted_policies(authority,digest,commit_sha,review,previous_digest,trusted_at) VALUES (?,?,?,?,?,?)",
                (str(self.mirror.upstream), digest, self.base, "review:trunk-policy", None, 1700000000),
            )
        return ctx

    def _window(self, ctx, operation="trunk-release-op", correlation="trunk-release-corr"):
        target = "refs/heads/main"
        resource = f"target:{self.mirror.upstream}:{target}"
        window = release_windows.begin(
            ctx.store, str(self.mirror.upstream), target, operation_id=operation,
            correlation_id=correlation, request_digest=hashlib.sha256(operation.encode()).hexdigest(),
            protected_targets=(resource,), seconds=600,
        )
        target_lease = ctx.store.acquire(resource, operation, 600)
        permit = release_windows.issue_write_permit(ctx.store, window["id"], window["_lease"])
        return window, permit, target_lease

    def test_freeze_then_build_keeps_duplicate_lane_identities_but_unique_parents_and_never_moves_trunk(self):
        ctx = self._context((("lane-a", self.tip_a), ("lane-b", self.tip_a), ("lane-c", self.tip_b)))
        before = gitops.resolve(self.mirror.upstream, "refs/heads/main")
        with audit.scope(ctx.store, method="release.execute", operation_id="trunk-release-op", correlation_id="trunk-release-corr"):
            window, permit, _ = self._window(ctx)
            inputs, replayed = trunk_candidates.freeze_inputs(ctx, "trunk-batch", window["id"], release_permit=permit)
            self.assertFalse(replayed)
            self.assertEqual(inputs.lane_tips, (("lane-a", self.tip_a), ("lane-b", self.tip_a), ("lane-c", self.tip_b)))
            self.assertEqual(trunk_candidates.freeze_inputs(ctx, "trunk-batch", window["id"], release_permit=permit)[1], True)
            output, built_again = trunk_candidates.build(ctx, inputs.id, release_permit=permit)
            self.assertFalse(built_again)
            self.assertFalse(output.no_op)
            core = json.loads(output.candidate_json)
            self.assertEqual(core["parents"], [before, self.tip_a, self.tip_b])
            self.assertEqual(gitops.parents_of(Path(ctx.store.connection.execute("SELECT mirror FROM batches WHERE name='trunk-batch'").fetchone()[0]), core["commit"]), tuple(core["parents"]))
            self.assertEqual(gitops.resolve(self.mirror.upstream, "refs/heads/main"), before)
            with patch("starlings.gitops.version", side_effect=RuntimeError("stored output needs no reconstruction")):
                again, replay = trunk_candidates.build(ctx, inputs.id, release_permit=permit)
            self.assertTrue(replay)
            self.assertEqual(again.id, output.id)

    def test_noop_is_durable_and_scope_none_plan_id_binds_exact_window_without_trunk_write(self):
        now = [1700000000.0]
        ctx = self._context((("lane-a", self.base),), scope="none", approvals=1, clock=lambda: now[0])
        before = gitops.resolve(self.mirror.upstream, "refs/heads/main")
        with audit.scope(ctx.store, method="release.execute", operation_id="trunk-release-op", correlation_id="trunk-release-corr"):
            window, permit, _ = self._window(ctx)
            inputs, _ = trunk_candidates.freeze_inputs(ctx, "trunk-batch", window["id"], release_permit=permit)
            output, _ = trunk_candidates.build(ctx, inputs.id, release_permit=permit)
            self.assertTrue(output.no_op)
            self.assertIsNone(output.candidate_ref)
            self.assertEqual(json.loads(output.candidate_json)["commit"], before)
            self.assertEqual(json.loads(output.candidate_json)["parents"], list(gitops.parents_of(self.mirror.upstream, before)))
            _, plan = verifier.plan(ctx, "trunk-batch", "release", release_permit=permit)
            self.assertEqual(plan["plan"]["kind"], "approval-plan")
            self.assertEqual(plan["plan"]["schema"], 2)
            self.assertEqual(plan["authors"], [])
            closure = json.loads(inputs.closure_json)
            self.assertTrue(closure["zero_contributor_noop"])
            self.assertEqual(closure["authors"], [])
            self.assertTrue(all(tip == inputs.base for _, tip in inputs.lane_tips))
            plan_row = ctx.store.connection.execute("SELECT * FROM plans WHERE id=?", (plan["plan_id"],)).fetchone()
            model, candidate, _, _ = verifier.validate_stored_plan(plan_row, ctx.store.connection)
            self.assertEqual(candidate["commit"], before)
            self.assertEqual(model.inputs_id, inputs.id)
            with self.assertRaisesRegex(ValueError, "persisted candidate-record validation"):
                verifier.validate_stored_plan(plan_row)
            self.assertEqual(gitops.resolve(self.mirror.upstream, "refs/heads/main"), before)
            self.assertEqual(ctx.store.connection.execute("SELECT COUNT(*) FROM trunk_candidates WHERE window_id=?", (window["id"],)).fetchone()[0], 1)

    def test_trunk_approval_authors_are_bound_and_self_approval_is_rejected(self):
        ctx = self._context((("lane-a", self.tip_a),), scope="none", approvals=1)
        with audit.scope(ctx.store, method="release.execute", operation_id="trunk-release-op", correlation_id="trunk-release-corr"):
            window, permit, target_lease = self._window(ctx)
            inputs, _ = trunk_candidates.freeze_inputs(ctx, "trunk-batch", window["id"], release_permit=permit)
            trunk_candidates.build(ctx, inputs.id, release_permit=permit)
            _, plan = verifier.plan(ctx, "trunk-batch", "release", release_permit=permit)
            owner = "owner:lane-a"
            self.assertEqual(plan["authors"], [owner])
            plan_row = ctx.store.connection.execute("SELECT * FROM plans WHERE id=?", (plan["plan_id"],)).fetchone()
            model, candidate, _, _ = verifier.validate_stored_plan(plan_row, ctx.store.connection)
            with self.assertRaisesRegex(ValueError, "authors differ"):
                trunk_candidates.validate_plan_binding(
                    ctx.store.connection, plan_row, replace(model, authors=("owner:substituted",)), candidate,
                )
            with self.assertRaises(sqlite3.IntegrityError):
                ctx.store.connection.execute(
                    "UPDATE trunk_candidate_inputs SET record_json='{}' WHERE id=?", (inputs.id,),
                )
            release_windows.close(ctx.store, window["id"], window["version"], "failure", evidence={"test": "approval attribution"}, permit=permit)
            ctx.store.release(target_lease)
            with self.assertRaises(Failure) as self_approval:
                promotion.approve_principal(ctx, plan["plan_id"], owner, 3600, "review:self")
            self.assertEqual((self_approval.exception.status, self_approval.exception.code), ("blocked", "self-approval"))
            granted = promotion.approve_principal(ctx, plan["plan_id"], "independent:reviewer", 3600, "review:independent")
            self.assertEqual(granted[1]["by"], "independent:reviewer")

    def test_git_environment_mismatch_or_detection_failure_blocks_before_candidate_writes(self):
        ctx = self._context((("lane-a", self.tip_a),))
        trunk_ref = "refs/heads/main"
        before = gitops.resolve(self.mirror.upstream, trunk_ref)
        with audit.scope(ctx.store, method="release.execute", operation_id="trunk-release-op", correlation_id="trunk-release-corr"):
            window, permit, _ = self._window(ctx)
            inputs, _ = trunk_candidates.freeze_inputs(ctx, "trunk-batch", window["id"], release_permit=permit)
            with patch("starlings.gitops.version", return_value="git version 2.53.9"):
                with self.assertRaises(Failure) as mismatch:
                    trunk_candidates.build(ctx, inputs.id, release_permit=permit)
            self.assertEqual((mismatch.exception.status, mismatch.exception.code), ("blocked", "git-environment-mismatch"))
            real_git = gitops.git
            def wrong_object_format(repository, *args, **kwargs):
                if args == ("rev-parse", "--show-object-format"):
                    return SimpleNamespace(stdout="sha256\n")
                return real_git(repository, *args, **kwargs)
            with patch("starlings.gitops.git", side_effect=wrong_object_format):
                with self.assertRaises(Failure) as format_mismatch:
                    trunk_candidates.build(ctx, inputs.id, release_permit=permit)
            self.assertEqual((format_mismatch.exception.status, format_mismatch.exception.code), ("blocked", "git-environment-mismatch"))
            with patch("starlings.gitops.version", side_effect=RuntimeError("probe failure")):
                with self.assertRaises(Failure) as unavailable:
                    trunk_candidates.build(ctx, inputs.id, release_permit=permit)
            self.assertEqual((unavailable.exception.status, unavailable.exception.code), ("blocked", "git-environment-unavailable"))
            real_git = gitops.git
            def failed_object_format(repository, *args, **kwargs):
                if args == ("rev-parse", "--show-object-format"):
                    raise RuntimeError("object-format probe failure")
                return real_git(repository, *args, **kwargs)
            with patch("starlings.gitops.git", side_effect=failed_object_format):
                with self.assertRaises(Failure) as format_unavailable:
                    trunk_candidates.build(ctx, inputs.id, release_permit=permit)
            self.assertEqual((format_unavailable.exception.status, format_unavailable.exception.code), ("blocked", "git-environment-unavailable"))
            self.assertEqual(ctx.store.connection.execute("SELECT COUNT(*) FROM trunk_candidates WHERE inputs_id=?", (inputs.id,)).fetchone()[0], 0)
            candidate_ref = f"refs/starlings/trunk-candidates/{inputs.id.split(':', 1)[1]}"
            mirror_path = Path(ctx.store.connection.execute("SELECT mirror FROM batches WHERE name='trunk-batch'").fetchone()[0])
            self.assertIsNone(gitops.ref_value(mirror_path, candidate_ref))
            self.assertEqual(gitops.resolve(self.mirror.upstream, trunk_ref), before)

    def test_nonbase_lane_without_canonical_owner_fails_before_input_is_persisted(self):
        ctx = self._context((("lane-a", self.tip_a),))
        with audit.scope(ctx.store, method="release.execute", operation_id="trunk-release-op", correlation_id="trunk-release-corr"):
            window, permit, _ = self._window(ctx)
            ctx.store.connection.execute("UPDATE tasks SET owner='' WHERE batch='trunk-batch' AND lane='lane-a'")
            with self.assertRaises(Failure) as attribution:
                trunk_candidates.freeze_inputs(ctx, "trunk-batch", window["id"], release_permit=permit)
            self.assertEqual((attribution.exception.status, attribution.exception.code), ("blocked", "attribution-required"))
            self.assertEqual(ctx.store.connection.execute("SELECT COUNT(*) FROM trunk_candidate_inputs WHERE window_id=?", (window["id"],)).fetchone()[0], 0)

    def test_frozen_git_environment_is_rechecked_when_reconstructing_after_restart(self):
        ctx = self._context((("lane-a", self.tip_a),), register_cleanup=False)
        with audit.scope(ctx.store, method="release.execute", operation_id="trunk-release-op", correlation_id="trunk-release-corr"):
            window, permit, _ = self._window(ctx)
            inputs, _ = trunk_candidates.freeze_inputs(ctx, "trunk-batch", window["id"], release_permit=permit)
        inputs_id = inputs.id
        ctx.close()
        with self.mirror.context() as reopened:
            loaded = trunk_candidates.load_inputs(reopened, inputs_id)
            self.assertEqual(loaded.id, inputs.id)
            mirror_path = Path(reopened.store.connection.execute("SELECT mirror FROM batches WHERE name='trunk-batch'").fetchone()[0])
            with patch("starlings.gitops.version", return_value="git version 2.53.9"):
                with self.assertRaisesRegex(Failure, "differs from frozen"):
                    trunk_candidates.verify_construction_environment(mirror_path, loaded)
            self.assertEqual(reopened.store.connection.execute("SELECT COUNT(*) FROM trunk_candidates WHERE inputs_id=?", (inputs_id,)).fetchone()[0], 0)
            candidate_ref = f"refs/starlings/trunk-candidates/{inputs_id.split(':', 1)[1]}"
            self.assertIsNone(gitops.ref_value(mirror_path, candidate_ref))

    def test_build_reconstructs_identical_candidate_after_ref_write_before_output_persistence(self):
        ctx = self._context((("lane-a", self.tip_a), ("lane-b", self.tip_b)))
        trunk_ref = "refs/heads/main"
        trunk_before = gitops.resolve(self.mirror.upstream, trunk_ref)
        with audit.scope(ctx.store, method="release.execute", operation_id="trunk-release-op", correlation_id="trunk-release-corr"):
            window, permit, _ = self._window(ctx)
            inputs, _ = trunk_candidates.freeze_inputs(ctx, "trunk-batch", window["id"], release_permit=permit)
            ctx.store.connection.execute(
                "CREATE TEMP TRIGGER fail_candidate_output_insert BEFORE INSERT ON trunk_candidates "
                "BEGIN SELECT RAISE(ABORT, 'injected candidate output persistence failure'); END"
            )
            with self.assertRaisesRegex(sqlite3.IntegrityError, "injected candidate output persistence failure"):
                trunk_candidates.build(ctx, inputs.id, release_permit=permit)
            ctx.store.connection.execute("DROP TRIGGER fail_candidate_output_insert")
            self.assertEqual(ctx.store.connection.execute("SELECT COUNT(*) FROM trunk_candidate_inputs WHERE id=?", (inputs.id,)).fetchone()[0], 1)
            self.assertEqual(ctx.store.connection.execute("SELECT COUNT(*) FROM trunk_candidates WHERE inputs_id=?", (inputs.id,)).fetchone()[0], 0)
            mirror_path = Path(ctx.store.connection.execute("SELECT mirror FROM batches WHERE name='trunk-batch'").fetchone()[0])
            candidate_ref = f"refs/starlings/trunk-candidates/{inputs.id.split(':', 1)[1]}"
            interrupted_commit = gitops.ref_value(mirror_path, candidate_ref)
            self.assertIsNotNone(interrupted_commit)
            interrupted_tree = gitops.tree_of(mirror_path, interrupted_commit)
            interrupted_parents = gitops.parents_of(mirror_path, interrupted_commit)
            rebuilt, replayed = trunk_candidates.build(ctx, inputs.id, release_permit=permit)
            self.assertFalse(replayed)
            rebuilt_core = json.loads(rebuilt.candidate_json)
            self.assertEqual(rebuilt_core["commit"], interrupted_commit)
            self.assertEqual(rebuilt_core["tree"], interrupted_tree)
            self.assertEqual(tuple(rebuilt_core["parents"]), interrupted_parents)
            self.assertEqual(gitops.ref_value(mirror_path, candidate_ref), interrupted_commit)
            self.assertEqual(gitops.resolve(self.mirror.upstream, trunk_ref), trunk_before)
            self.assertEqual(ctx.store.connection.execute("SELECT COUNT(*) FROM trunk_candidates WHERE inputs_id=?", (inputs.id,)).fetchone()[0], 1)

    def test_ci_plan_hashes_candidate_input_and_output_bindings(self):
        ctx = self._context((("lane-a", self.tip_a), ("lane-b", self.tip_b)))
        with audit.scope(ctx.store, method="release.execute", operation_id="trunk-release-op", correlation_id="trunk-release-corr"):
            window, permit, _ = self._window(ctx)
            inputs, _ = trunk_candidates.freeze_inputs(ctx, "trunk-batch", window["id"], release_permit=permit)
            output, _ = trunk_candidates.build(ctx, inputs.id, release_permit=permit)
            _, plan = verifier.plan(ctx, "trunk-batch", "release", release_permit=permit)
            binding = ctx.store.connection.execute("SELECT * FROM trunk_candidate_plan_bindings WHERE plan_id=?", (plan["plan_id"],)).fetchone()
            self.assertEqual((binding["input_id"], binding["candidate_id"]), (inputs.id, output.id))
            plan_row = ctx.store.connection.execute("SELECT * FROM plans WHERE id=?", (plan["plan_id"],)).fetchone()
            model, candidate, _, valid = verifier.validate_stored_plan(plan_row, ctx.store.connection)
            self.assertTrue(valid)
            self.assertEqual(candidate["id"], model.candidate_id)
            self.assertEqual(json.loads(binding["hashed_inputs_json"])["trunk_binding"]["candidate_digest"], output.id.split(":", 1)[1])
            with self.assertRaises(sqlite3.IntegrityError):
                ctx.store.connection.execute("UPDATE trunk_candidate_plan_bindings SET input_digest=? WHERE plan_id=?", ("0" * 64, plan["plan_id"]))

    def test_same_noop_git_candidate_across_windows_gets_distinct_approval_plans(self):
        now = 1700000000.0
        ctx = self._context((("lane-a", self.base),), scope="none", approvals=1, clock=lambda: now)
        plans, candidates, inputs = [], [], []
        first_op, first_corr = "trunk-release-op-one", "trunk-release-corr-one"
        with audit.scope(ctx.store, method="release.execute", operation_id=first_op, correlation_id=first_corr):
            window, permit, target_lease = self._window(ctx, first_op, first_corr)
            frozen, _ = trunk_candidates.freeze_inputs(ctx, "trunk-batch", window["id"], release_permit=permit)
            output, _ = trunk_candidates.build(ctx, frozen.id, release_permit=permit)
            _, plan = verifier.plan(ctx, "trunk-batch", "release", release_permit=permit)
            inputs.append(frozen.id)
            candidates.append(json.loads(output.candidate_json)["id"])
            plans.append(plan["plan_id"])
            release_windows.close(ctx.store, window["id"], window["version"], "failure", evidence={"test": "next window"}, permit=permit)
            ctx.store.release(target_lease)
        second_op, second_corr = "trunk-release-op-two", "trunk-release-corr-two"
        with audit.scope(ctx.store, method="release.execute", operation_id=second_op, correlation_id=second_corr):
            window, permit, target_lease = self._window(ctx, second_op, second_corr)
            frozen, _ = trunk_candidates.freeze_inputs(ctx, "trunk-batch", window["id"], release_permit=permit)
            output, _ = trunk_candidates.build(ctx, frozen.id, release_permit=permit)
            _, plan = verifier.plan(ctx, "trunk-batch", "release", release_permit=permit)
            inputs.append(frozen.id)
            candidates.append(json.loads(output.candidate_json)["id"])
            plans.append(plan["plan_id"])
            self.assertEqual(candidates[0], candidates[1])
            self.assertNotEqual(inputs[0], inputs[1])
            self.assertNotEqual(plans[0], plans[1])
            ctx.store.release(target_lease)

    def test_conflict_is_durable_across_reopen_and_new_resolved_input_can_build(self):
        for branch, value in (("lane-a", "lane a conflict\n"), ("lane-b", "lane b conflict\n")):
            git(self.mirror.seed, "checkout", "--quiet", branch)
            (self.mirror.seed / "shared.txt").write_text(value)
            git(self.mirror.seed, "add", "shared.txt")
            git(self.mirror.seed, "commit", "--quiet", "-m", f"{branch} shared conflict")
            tip = git(self.mirror.seed, "rev-parse", "HEAD")
            git(self.mirror.seed, "push", "--quiet", str(self.mirror.upstream), f"HEAD:refs/heads/{branch}")
            if branch == "lane-a":
                self.tip_a = tip
            else:
                self.tip_b = tip
        ctx = self._context(((("lane-a", self.tip_a)), (("lane-b", self.tip_b))), register_cleanup=False)
        before = gitops.resolve(self.mirror.upstream, "refs/heads/main")
        first_op, first_corr = "trunk-conflict-op", "trunk-conflict-corr"
        with audit.scope(ctx.store, method="release.execute", operation_id=first_op, correlation_id=first_corr):
            window, permit, target_lease = self._window(ctx, first_op, first_corr)
            inputs, _ = trunk_candidates.freeze_inputs(ctx, "trunk-batch", window["id"], release_permit=permit)
            with self.assertRaises(Failure) as blocked:
                trunk_candidates.build(ctx, inputs.id, release_permit=permit)
            self.assertEqual((blocked.exception.status, blocked.exception.code), ("blocked", "merge-conflict"))
            failure = ctx.store.connection.execute("SELECT * FROM trunk_candidate_failures WHERE inputs_id=?", (inputs.id,)).fetchone()
            self.assertIsNotNone(failure)
            self.assertEqual(ctx.store.connection.execute("SELECT COUNT(*) FROM trunk_candidates WHERE inputs_id=?", (inputs.id,)).fetchone()[0], 0)
            self.assertEqual(gitops.resolve(self.mirror.upstream, "refs/heads/main"), before)
            release_windows.close(ctx.store, window["id"], window["version"], "failure", evidence={"candidateFailure": failure["id"]}, permit=permit)
            ctx.store.release(target_lease)
        inputs_id = inputs.id
        ctx.close()
        with self.mirror.context() as reopened:
            saved = reopened.store.connection.execute("SELECT id,record_json FROM trunk_candidate_failures WHERE inputs_id=?", (inputs_id,)).fetchone()
            self.assertIsNotNone(saved)
            saved_record = trunk_candidates._from_failure(json.loads(saved["record_json"]))
            self.assertEqual(saved_record.id, saved["id"])
            with self.assertRaises(sqlite3.IntegrityError):
                reopened.store.connection.execute("DELETE FROM trunk_candidate_failures WHERE inputs_id=?", (inputs_id,))
            with self.assertRaises(sqlite3.IntegrityError):
                reopened.store.connection.execute("UPDATE trunk_candidate_failures SET code='tampered' WHERE inputs_id=?", (inputs_id,))
            with self.assertRaises(Failure) as replayed:
                trunk_candidates.build(reopened, inputs_id)
            self.assertEqual((replayed.exception.status, replayed.exception.code), ("blocked", "merge-conflict"))

            git(self.mirror.seed, "checkout", "--quiet", "lane-a")
            git(self.mirror.seed, "merge", "--no-commit", "lane-b", check=False)
            (self.mirror.seed / "shared.txt").write_text("resolved together\n")
            git(self.mirror.seed, "add", "shared.txt")
            git(self.mirror.seed, "commit", "--quiet", "-m", "resolve lane conflict")
            resolved_tip = git(self.mirror.seed, "rev-parse", "HEAD")
            git(self.mirror.seed, "push", "--quiet", str(self.mirror.upstream), "HEAD:refs/heads/lane-resolved")
            batch_row = reopened.store.connection.execute("SELECT * FROM batches WHERE name='trunk-batch'").fetchone()
            gitops.fetch(Path(batch_row["mirror"]), self.mirror.upstream, "+refs/heads/lane-resolved:refs/heads/lane-resolved")
            with reopened.store.transaction() as tx:
                tx.execute(
                    "INSERT INTO batches(name,project,authority,mirror,staging,release,policy_digest,policy,base,release_base,created) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    ("trunk-resolved", batch_row["project"], batch_row["authority"], batch_row["mirror"], "", "",
                     batch_row["policy_digest"], batch_row["policy"], batch_row["base"], "", batch_row["created"] + 1),
                )
                tx.execute("INSERT INTO lanes(batch,name,position,tip) VALUES (?,?,?,?)", ("trunk-resolved", "resolved", 0, resolved_tip))
                tx.execute(
                    "INSERT INTO tasks(batch,name,lane,owner,seq,worktree,branch,state,head,included_commit,included_position) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    ("trunk-resolved", "resolved-task", "resolved", "owner:resolved", 1,
                     str(self.mirror.project / "resolved-work"), "tasks/resolved-task", "included", resolved_tip, resolved_tip, 1),
                )
            second_op, second_corr = "trunk-resolved-op", "trunk-resolved-corr"
            with audit.scope(reopened.store, method="release.execute", operation_id=second_op, correlation_id=second_corr):
                window = release_windows.begin(
                    reopened.store, str(self.mirror.upstream), "refs/heads/main", operation_id=second_op,
                    correlation_id=second_corr, request_digest=hashlib.sha256(second_op.encode()).hexdigest(),
                    protected_targets=(f"target:{self.mirror.upstream}:refs/heads/main",), seconds=600,
                )
                target_lease = reopened.store.acquire(f"target:{self.mirror.upstream}:refs/heads/main", second_op, 600)
                permit = release_windows.issue_write_permit(reopened.store, window["id"], window["_lease"])
                resolved_inputs, _ = trunk_candidates.freeze_inputs(reopened, "trunk-resolved", window["id"], release_permit=permit)
                output, replayed = trunk_candidates.build(reopened, resolved_inputs.id, release_permit=permit)
                self.assertFalse(output.no_op)
                self.assertFalse(replayed)
                self.assertNotEqual(resolved_inputs.id, inputs_id)
                self.assertEqual(output.inputs_id, resolved_inputs.id)
                reopened.store.release(target_lease)

    def test_schema17_upgrade_adds_append_only_candidate_and_plan_binding_tables(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "schema17.sqlite3"
            connection = sqlite3.connect(path)
            try:
                for statement in store_module._schema_statements(store_module.SCHEMA_V17):
                    connection.execute(statement)
                connection.execute("CREATE UNIQUE INDEX operations_idempotency_key_unique ON operations(idempotency_key) WHERE idempotency_key IS NOT NULL")
                connection.execute("CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, name TEXT NOT NULL)")
                connection.execute("INSERT INTO schema_migrations VALUES (17,'initialize-schema-17')")
                connection.execute("INSERT INTO schema_version VALUES (17)")
                connection.commit()
            finally:
                connection.close()
            with Store(path) as upgraded:
                self.assertEqual(upgraded.connection.execute("SELECT version FROM schema_version").fetchone()[0], SCHEMA_VERSION)
                self.assertGreaterEqual(SCHEMA_VERSION, 18)
                self.assertIn("trunk_candidate_plan_bindings", {row[0] for row in upgraded.connection.execute("SELECT name FROM sqlite_master WHERE type='table'")})
                upgraded.connection.execute("PRAGMA foreign_keys=OFF")
                upgraded.connection.execute(
                    "INSERT INTO trunk_candidate_inputs(id,digest,window_id,batch,authority,target,base,record_json,created) VALUES (?,?,?,?,?,?,?,?,?)",
                    ("trunk-candidate-inputs:" + "a" * 64, "a" * 64, "window", "batch", "authority", "refs/heads/main", "b" * 40, "{}", 0),
                )
                with self.assertRaises(sqlite3.IntegrityError):
                    upgraded.connection.execute("UPDATE trunk_candidate_inputs SET record_json='tampered'")
                with self.assertRaises(sqlite3.IntegrityError):
                    upgraded.connection.execute("DELETE FROM trunk_candidate_inputs")
                upgraded.connection.execute(
                    "INSERT INTO trunk_candidate_failures(id,inputs_id,window_id,authority,target,base,code,record_json,created) VALUES (?,?,?,?,?,?,?,?,?)",
                    ("trunk-candidate-failure:" + "c" * 64, "trunk-candidate-inputs:" + "a" * 64,
                     "window", "authority", "refs/heads/main", "b" * 40, "merge-conflict", "{}", 0),
                )
                with self.assertRaises(sqlite3.IntegrityError):
                    upgraded.connection.execute("UPDATE trunk_candidate_failures SET code='other'")
                with self.assertRaises(sqlite3.IntegrityError):
                    upgraded.connection.execute("DELETE FROM trunk_candidate_failures")


if __name__ == "__main__":
    unittest.main()
