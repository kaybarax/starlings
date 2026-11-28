import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import threading
import unittest
from unittest.mock import patch

from fixtures import Mirror, git
import test_verifier as tv
from test_upstream import MirrorCase
from starlings import batches, promotion, provenance, release, release_windows, upstream, verifier
from starlings.policy import parse, render
from starlings.service import AuthorityContext, AuthorityService, ModeConfiguration, Request

SRC = Path(__file__).resolve().parent.parent / "src"
FAIL = ["python3", "-c", "import sys; sys.exit(3)"]
KILLED = ["python3", "-c", "import os, signal; os.kill(os.getpid(), signal.SIGKILL)"]


class ReleaseCase(MirrorCase):
    def release(self, m, mode=None, expected="ok", hook=None, **kwargs):
        return self.call(m, release.release, None, mode, expected=expected, hook=hook, **kwargs)

    def landed(self, m):
        with m.context() as ctx:
            return [dict(row) for row in ctx.store.connection.execute("SELECT * FROM promotions WHERE state = 'landed' ORDER BY created")]


class EndToEndTests(unittest.TestCase):
    """A project that holds only starlings.toml and a one-line check releases with no project code."""

    def cli(self, m, *args, cwd=None):
        home = m.root / "home"
        home.mkdir(exist_ok=True)
        env = {key: value for key, value in os.environ.items() if not key.startswith(("GIT_", "STARLINGS_"))}
        env.update({"PYTHONPATH": str(SRC), "STARLINGS_STATE_DIR": str(m.state), "HOME": str(home), "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"})
        result = subprocess.run([sys.executable, "-B", "-m", "starlings", *args], capture_output=True, text=True, env=env, cwd=cwd or m.project, timeout=300, check=False)
        return result.returncode, result.stdout, result.stderr

    def test_release_publish_from_a_policy_and_one_check(self):
        m = Mirror()
        self.addCleanup(m.close)
        m.state.mkdir(mode=0o700)
        m.state.chmod(0o700)
        with m.context():
            pass
        service_config = {
            "schema": 2,
            "authority": str(m.authority),
            "deploymentMode": "cooperative",
            "modeGeneration": "release-e2e-fixture-v1",
            "cooperativeRoles": ["coordinator", "staging"],
        }
        service_record = m.state / "starlings-service.json"
        service_record.write_text(
            json.dumps(service_config, sort_keys=True, separators=(",", ":")) + "\n",
            encoding="utf-8",
        )
        service_record.chmod(0o600)
        feature = m.commit({"feature.txt": "one\n"})
        self.assertEqual(sorted(path.name for path in m.project.iterdir()), ["starlings.toml"])
        code, out, err = self.cli(m, "--json", "release", "--publish")
        self.assertEqual(code, 5, out + err)
        error = json.loads(out)["error"]
        self.assertEqual(error["code"], "untrusted-policy")
        command = error["data"]["detail"]["trust_command"]
        self.assertIn(command, error["message"])
        self.assertIn("BLOCKED (exit 5)", error["message"])
        self.assertIn(f"--commit {feature}", command)
        self.assertEqual(m.head("main"), git(m.upstream, "rev-parse", "refs/heads/main"))
        argv = shlex.split(command.replace("<review-reference>", "review:policy"))
        self.assertEqual(argv[0], "starlings")
        code, out, err = self.cli(m, *argv[1:])
        self.assertEqual(code, 0, out + err)
        code, out, err = self.cli(m, "release", "--publish")
        self.assertEqual(code, 5, out + err)
        self.assertIn("no-signer", err)
        self.assertIn("starlings signer init", err)
        self.assertEqual(self.cli(m, "signer", "init")[0], 0)
        before = m.head("main")
        code, out, err = self.cli(m, "release", "--publish")
        self.assertEqual(code, 0, out + err)
        published = m.head("main")
        self.assertNotEqual(published, before)
        self.assertEqual(m.head("dev"), published)
        self.assertEqual(git(m.upstream, "rev-list", "--parents", "-n", "1", published).split()[1:], [before, feature])
        self.assertIn(f"published: upstream dev and main at {published}", out)
        self.assertIn("unit: passed (exit 0)", out)
        self.assertEqual(sorted(path.name for path in m.project.iterdir()), ["starlings.toml"])
        code, out, err = self.cli(m, "release", "--publish")
        self.assertEqual(code, 0, out + err)
        self.assertIn("Nothing to release", out)
        code, out, err = self.cli(m, "--json", "authority", "sync")
        self.assertEqual((code, json.loads(out)["data"]["state"]), (0, "synced"))
        self.assertFalse((m.root / "home" / ".local").exists())


class ReleaseFlowTests(ReleaseCase):
    def test_scope_none_release_uses_recorded_authorization_through_publish_and_sync(self):
        m = self.make()
        policy = parse(m.policy)
        policy["fully_verified_release"] = False
        policy["gates"]["release"].update({"scope": "none", "checks": [], "approvals": 1})
        source = render(policy)
        m.commit({"starlings.toml": source}, "dev", "approval-only release policy")
        m.policy = source
        (m.project / "starlings.toml").write_text(source)
        self.sync(m)
        self.call(m, verifier.trust, str(m.authority), m.head("dev", m.authority), "review:approval-only-policy")
        with m.context() as ctx:
            for ref in ("refs/heads/dev", "refs/heads/main"):
                provenance.set_active_baseline(
                    ctx.store, m.authority, str(m.authority), ref, git(m.authority, "rev-parse", ref),
                    expected_version=0, expected_record_id=None,
                )
            batches.prepare(ctx, "stage-source", ["ledger"], str(m.authority), source=source.encode())
            assignment = batches.assign(ctx, "stage-source", "feature", "ledger", "author-feature", [])[1]
            worktree = Path(assignment["worktree"])
            (worktree / "feature.txt").write_text("new feature\n")
            git(worktree, "add", "feature.txt")
            git(worktree, "commit", "--quiet", "-m", "feature task")
            head = git(worktree, "rev-parse", "HEAD")
            batches.handoff(ctx, "stage-source", "feature", head, "review:feature", [])
            batches.assemble(ctx, "stage-source", "ledger")
            batches.freeze(ctx, "stage-source", "ledger")
            staged = batches.stage(ctx, "stage-source", ["ledger"])
            self.assertEqual(staged[0], "ok")
            git(m.authority, "push", str(m.upstream), "refs/heads/dev:refs/heads/dev")
        self.sync(m)
        blocked = self.release(m, "publish", "blocked")
        self.assertEqual(blocked.code, "approval-required")
        plan_id = blocked.data["plan_id"]
        with m.context() as ctx:
            plan = ctx.store.connection.execute("SELECT * FROM plans WHERE id=?", (plan_id,)).fetchone()
            candidate = json.loads(plan["candidate"])
            mode = ModeConfiguration.bootstrap({
                "deploymentMode": "cooperative", "modeGeneration": "1",
                "modeConfigurationDigest": "sha256:" + "a" * 64,
            })
            service = AuthorityService(
                ctx, AuthorityContext(mode, "independent-reviewer", frozenset({"policy_role"})), m.authority,
            )
            grant = service.call(Request(
                "approval.create",
                {"resourceId": plan_id, "candidateId": candidate["id"], "gate": "release", "reviewRef": "review:release"},
                {"expectedRef": plan["target"], "expectedHead": candidate["commit"]},
                "approval-release-001",
            ))
            self.assertTrue(grant.ok, grant.error)
        published = self.release(m, "publish")
        self.assertEqual(published["state"], "published")
        self.assertIsNone(published.get("receipt_id"))
        self.assertEqual(published["proof_kind"], "approval-authorization")
        self.assertTrue(published["approval_authorization_id"].startswith("approval-authorization:"))
        with m.context() as ctx:
            promotion_row = ctx.store.connection.execute("SELECT receipt_id,proof_kind,proof_id FROM promotions WHERE plan_id=?", (plan_id,)).fetchone()
            self.assertIsNone(promotion_row["receipt_id"])
            self.assertEqual(promotion_row["proof_kind"], "approval-authorization")
            self.assertEqual(promotion_row["proof_id"], published["approval_authorization_id"])
            self.assertEqual(ctx.store.connection.execute("SELECT COUNT(*) FROM receipts WHERE plan_id=?", (plan_id,)).fetchone()[0], 0)
        self.assertEqual((m.head("main"), m.head("dev")), (published["commit"], published["commit"]))
        self.assertEqual(self.sync(m)["state"], "synced")

    def test_landed_approval_release_survives_later_staging_baseline(self):
        m = self.make()
        policy = parse(m.policy)
        policy["fully_verified_release"] = False
        policy["gates"]["release"].update({"scope": "none", "checks": [], "approvals": 1})
        m.policy = render(policy)
        m.commit({"starlings.toml": m.policy}, "dev", "approval-only release policy")
        (m.project / "starlings.toml").write_text(m.policy)
        self.sync(m)
        authority = str(m.authority)
        dev, main = "refs/heads/dev", "refs/heads/main"
        self.call(m, verifier.trust, authority, m.head("dev", m.authority), "review:policy")
        with m.context() as ctx:
            baselines = {
                ref: provenance.set_active_baseline(
                    ctx.store, m.authority, authority, ref, git(m.authority, "rev-parse", ref),
                    expected_version=0, expected_record_id=None,
                )
                for ref in (dev, main)
            }

        def stage(batch):
            with m.context() as ctx:
                batches.prepare(ctx, batch, ["ledger"], authority)
                _, assignment = batches.assign(ctx, batch, "change", "ledger", f"author-{batch}", [])
                worktree = Path(assignment["worktree"])
                (worktree / f"{batch}.txt").write_text(f"{batch} feature\n")
                git(worktree, "add", f"{batch}.txt")
                git(worktree, "commit", "--quiet", "-m", f"{batch} task")
                head = git(worktree, "rev-parse", "HEAD")
                batches.handoff(ctx, batch, "change", head, f"review:{batch}", [])
                batches.assemble(ctx, batch, "ledger")
                batches.freeze(ctx, batch, "ledger")
                status, result = batches.stage(ctx, batch, ["ledger"])
                self.assertEqual(status, "ok")
                git(m.authority, "push", str(m.upstream), f"{dev}:{dev}")
            self.sync(m)
            return result["staging_head"]

        def land(batch):
            stage(batch)
            blocked = self.release(m, "publish", "blocked")
            self.assertEqual(blocked.code, "approval-required")
            plan_id = blocked.data["plan_id"]
            grant = self.call(m, promotion.approve_principal, plan_id, "independent", 86400, f"review:{batch}")
            return self.release(m, "publish")["commit"], grant["approval_id"]

        first, grant_id = land("source-one")
        second, _ = land("source-two")
        with (
            m.context() as ctx,
            patch.object(provenance, "verify_staged_history", side_effect=AssertionError("nested staging proof")),
            patch.object(provenance, "verify_landed_release_edge", wraps=provenance.verify_landed_release_edge) as edge,
        ):
            result = provenance.verify_release_history(ctx, m.authority, authority, main, second, required=True)
            self.assertEqual(result["transitions"], 2)
            self.assertEqual([call.args[-1] for call in edge.call_args_list], [second, first])

        next_stage = stage("source-three")
        with m.context() as ctx:
            selected = provenance.set_active_baseline(
                ctx.store, m.authority, authority, dev, next_stage,
                expected_version=baselines[dev]["version"],
                expected_record_id=baselines[dev]["record"]["id"],
            )
            self.assertEqual(selected["version"], 2)
            c = ctx.store.connection
            row = c.execute("SELECT * FROM promotions WHERE new=? AND state='landed'", (first,)).fetchone()
            edge_args = (ctx, m.authority, authority, main, row["old"], row["new"])
            self.assertEqual(provenance.verify_landed_release_edge(*edge_args), (dev, row["finished"]))

            # A later revocation does not rewrite the grant's intent-time state.
            promotion.revoke(ctx, grant_id)
            self.assertEqual(provenance.verify_landed_release_edge(*edge_args), (dev, row["finished"]))
            grant = c.execute("SELECT * FROM approvals WHERE id=?", (grant_id,)).fetchone()
            c.execute("UPDATE approvals SET revoked_at=? WHERE id=?", (row["created"], grant_id))
            with self.assertRaisesRegex(ValueError, "was not valid.*promotion intent"):
                provenance.verify_landed_release_edge(*edge_args)
            c.execute("UPDATE approvals SET revoked_at=? WHERE id=?", (grant["revoked_at"], grant_id))

            plan = c.execute("SELECT record FROM plans WHERE id=?", (row["plan_id"],)).fetchone()["record"]
            changed = json.loads(plan)
            changed["authors"] = ["different-principal"]
            c.execute("UPDATE plans SET record=? WHERE id=?", (json.dumps(changed), row["plan_id"]))
            with self.assertRaisesRegex(ValueError, "approval plan content ID"):
                provenance.verify_landed_release_edge(*edge_args)
            c.execute("UPDATE plans SET record=? WHERE id=?", (plan, row["plan_id"]))

            # A changed assignment row cannot redefine authors of a landed plan.
            c.execute("UPDATE tasks SET owner=? WHERE batch=?", ("independent", "source-one"))
            self.assertEqual(provenance.verify_landed_release_edge(*edge_args), (dev, row["finished"]))

            _, fresh = verifier.plan(ctx, "source-three", "release")
            fresh_id = fresh["plan_id"]
            self.assertEqual(fresh["authors"], ["author-source-three"])
            fresh_record = c.execute("SELECT record FROM plans WHERE id=?", (fresh_id,)).fetchone()["record"]
            changed = json.loads(fresh_record)
            changed["authors"] = ["different-principal"]
            c.execute("UPDATE plans SET record=? WHERE id=?", (json.dumps(changed), fresh_id))
            with self.assertRaisesRegex(batches.Failure, "approval plan content ID"):
                promotion.promote(ctx, fresh_id, None)
            c.execute("UPDATE plans SET record=? WHERE id=?", (fresh_record, fresh_id))

            # Reselecting at the source itself skips that edge in the graph.
            # The fresh planner must still validate its content-addressed assembly.
            trigger = c.execute(
                "SELECT sql FROM sqlite_master WHERE name='staged_candidate_provenance_no_update'",
            ).fetchone()["sql"]
            assembly = c.execute(
                "SELECT assembly_record_json FROM staged_candidate_provenance WHERE candidate_commit=?",
                (next_stage,),
            ).fetchone()["assembly_record_json"]
            c.execute("DROP TRIGGER staged_candidate_provenance_no_update")
            c.execute(
                "UPDATE staged_candidate_provenance SET assembly_record_json='{}' WHERE candidate_commit=?",
                (next_stage,),
            )
            with self.assertRaisesRegex(batches.Failure, "release staged source evidence is invalid"):
                verifier.plan(ctx, "source-three", "release")
            c.execute(
                "UPDATE staged_candidate_provenance SET assembly_record_json=? WHERE candidate_commit=?",
                (assembly, next_stage),
            )
            c.execute(trigger)

            # Enroll main at its current head so the sync below can test an
            # out-of-band dev change under the newly selected dev baseline.
            provenance.set_active_baseline(
                ctx.store, m.authority, authority, main, second,
                expected_version=baselines[main]["version"],
                expected_record_id=baselines[main]["record"]["id"],
            )
            accepted = m.commit({"out-of-band.txt": "unknown contributor\n"})
            blocked = self.sync(m, "blocked")
            self.assertEqual(blocked.code, "provenance-unexplained")
            park = provenance.active_park(ctx.store, authority, dev)
            mode = ModeConfiguration.bootstrap({
                "deploymentMode": "cooperative", "modeGeneration": "1",
                "modeConfigurationDigest": "sha256:" + "a" * 64,
            })
            service = AuthorityService(ctx, AuthorityContext(mode), m.authority)
            outcome = service.call(Request(
                "history.accept_out_of_band",
                {
                    "parkId": park["park_id"], "acceptedHead": accepted, "sourceDirection": "upstream",
                    "reviewReason": "Reviewed external content", "evidenceRefs": [],
                },
                {
                    "resourceVersion": selected["version"], "expectedRef": dev,
                    "expectedLocalObjectId": next_stage, "expectedOtherObjectId": accepted,
                    "expectedBaselineRecordId": selected["record"]["id"],
                    "expectedParkExpectedHead": next_stage, "expectedParkObservedHead": accepted,
                },
                "approval-history-external-001",
            ))
            self.assertTrue(outcome.ok, outcome.error)
            self.sync(m)
            with self.assertRaisesRegex(batches.Failure, "reviewed external content without canonical author"):
                verifier.plan(ctx, "source-three", "release")
            self.assertEqual(provenance.verify_landed_release_edge(*edge_args), (dev, row["finished"]))

    def test_approval_only_release_cannot_replace_frozen_grant_after_target_lease(self):
        from test_promotion import Clock
        from starlings import store as store_module

        m = self.make()
        m.clock = Clock(1_000_000_000)
        policy = parse(m.policy)
        policy["fully_verified_release"] = False
        policy["gates"]["release"].update({"scope": "none", "checks": [], "approvals": 1})
        source = render(policy)
        m.commit({"starlings.toml": source}, "dev", "approval-only race policy")
        m.policy = source
        (m.project / "starlings.toml").write_text(source)
        self.sync(m)
        self.call(m, verifier.trust, str(m.authority), m.head("dev", m.authority), "review:approval-only-policy")
        with m.context() as ctx:
            for ref in ("refs/heads/dev", "refs/heads/main"):
                provenance.set_active_baseline(
                    ctx.store, m.authority, str(m.authority), ref, git(m.authority, "rev-parse", ref),
                    expected_version=0, expected_record_id=None,
                )
            batches.prepare(ctx, "stage-source", ["ledger"], str(m.authority), source=source.encode())
            assignment = batches.assign(ctx, "stage-source", "feature", "ledger", "author-feature", [])[1]
            worktree = Path(assignment["worktree"])
            (worktree / "feature.txt").write_text("replacement race\n")
            git(worktree, "add", "feature.txt")
            git(worktree, "commit", "--quiet", "-m", "feature task")
            head = git(worktree, "rev-parse", "HEAD")
            batches.handoff(ctx, "stage-source", "feature", head, "review:feature", [])
            batches.assemble(ctx, "stage-source", "ledger")
            batches.freeze(ctx, "stage-source", "ledger")
            self.assertEqual(batches.stage(ctx, "stage-source", ["ledger"])[0], "ok")
            git(m.authority, "push", str(m.upstream), "refs/heads/dev:refs/heads/dev")
        self.sync(m)
        blocked = self.release(m, "publish", "blocked")
        self.assertEqual(blocked.code, "approval-required")
        plan_id = blocked.data["plan_id"]
        with m.context() as ctx:
            plan = ctx.store.connection.execute("SELECT * FROM plans WHERE id=?", (plan_id,)).fetchone()
            candidate = json.loads(plan["candidate"])
            mode = ModeConfiguration.bootstrap({
                "deploymentMode": "cooperative", "modeGeneration": "1",
                "modeConfigurationDigest": "sha256:" + "a" * 64,
            })
            service = AuthorityService(
                ctx, AuthorityContext(mode, "independent-reviewer", frozenset({"policy_role"})), m.authority,
            )
            self.assertTrue(service.call(Request(
                "approval.create",
                {"resourceId": plan_id, "candidateId": candidate["id"], "gate": "release", "reviewRef": "review:release", "expiresIn": 60},
                {"expectedRef": plan["target"], "expectedHead": candidate["commit"]},
                "approval-release-race-001",
            )).ok)
        replacement_attempt = {}
        heartbeat_renewed = threading.Event()
        last_heartbeat_time = [m.clock()]
        original_renew_in = store_module.Store.renew_in

        def observe_heartbeat(instance, connection, lease, seconds, deadline):
            renewed = original_renew_in(instance, connection, lease, seconds, deadline)
            if instance.clock is m.clock and threading.current_thread() is not threading.main_thread():
                last_heartbeat_time[0] = instance.clock()
                heartbeat_renewed.set()
            return renewed

        def replace_after_freeze(point, _info):
            if point != "target-lease":
                return
            # Keep the release operation live while the target lease expires.
            # The real heartbeat thread renews the same window lease after each
            # injected-clock step; the lease's total deadline remains immutable.
            for _ in range(61):
                expected_time = m.clock() + 1
                m.clock.advance(1)
                while last_heartbeat_time[0] < expected_time:
                    self.assertTrue(heartbeat_renewed.wait(2), "release heartbeat did not renew after injected clock step")
                    heartbeat_renewed.clear()
            with m.context() as ctx:
                try:
                    promotion.approve_principal(ctx, plan_id, "late-reviewer", 86400, "review:late")
                except batches.Failure as exc:
                    replacement_attempt["failure"] = exc
                else:
                    replacement_attempt["inserted"] = True

        authority_main_before = m.head("main", m.authority)
        with (
            patch("starlings.release_windows._HEARTBEAT_INTERVAL_MAX", 0.001),
            patch.object(store_module.Store, "renew_in", observe_heartbeat),
        ):
            result = self.release(m, "publish", "blocked", hook=replace_after_freeze)
        self.assertEqual(result.code, "approval-required")
        self.assertEqual(replacement_attempt["failure"].code, "lease-held")
        self.assertFalse(replacement_attempt.get("inserted"))
        self.assertEqual(m.head("main", m.authority), authority_main_before)
        self.assertEqual(self.landed(m), [])

    def test_dry_run_receipt_is_reused_then_promote_then_publish(self):
        m = self.make()
        m.commit({"feature.txt": "one\n"})
        self.ready(m)
        main = m.head("main")
        dry = self.release(m, "dry-run")
        self.assertEqual((dry["state"], dry["reused"], dry["steps"]), ("verified", False, ["sync", "prepare", "plan", "run", "check"]))
        self.assertEqual((m.head("main"), m.head("main", m.authority)), (main, main))
        self.assertRegex(dry["batch"], r"^release-[0-9a-f]{12}-[0-9a-f]{12}$")
        promoted = self.release(m)
        self.assertEqual((promoted["state"], promoted["reused"], promoted["receipt_id"], promoted["batch"]), ("promoted", True, dry["receipt_id"], dry["batch"]))
        self.assertEqual((m.head("main"), m.head("main", m.authority)), (main, promoted["commit"]))
        self.assertIn("waits for starlings release --publish", promoted["summary"][-1])
        earlier = self.release(m, "dry-run")
        self.assertEqual((earlier["state"], earlier["steps"]), ("unpublished", ["sync"]))
        published = self.release(m, "publish")
        self.assertEqual((published["state"], published["steps"], published["commit"]), ("published", ["sync", "publish"], promoted["commit"]))
        self.assertEqual((m.head("main"), m.head("dev")), (promoted["commit"], promoted["commit"]))
        self.assertEqual(self.release(m, "publish")["state"], "nothing-to-release")
        self.assertEqual(len(self.landed(m)), 1)

    def test_staging_ahead_stops_before_anything_is_planned(self):
        m = self.make()
        m.commit({"feature.txt": "one\n"})
        self.ready(m)
        before = m.head("dev", m.authority)
        local = git(m.authority, "commit-tree", before + "^{tree}", "-p", before, "-m", "local only")
        git(m.authority, "update-ref", "refs/heads/dev", local, before)
        refused = self.release(m, "publish", "blocked")
        self.assertEqual((refused.code, refused.data["stopped_at"], refused.data["steps"]), ("staging-ahead", "sync", []))
        self.assertIn("BLOCKED (exit 5)", refused.message)
        self.assertEqual(m.head("main"), m.head("main", m.authority))

    def test_upstream_moving_during_the_run_promotes_and_publishes_nothing(self):
        for branch in ("dev", "main"):
            with self.subTest(moved=branch):
                m = self.make()
                m.commit({"feature.txt": "one\n"})
                self.ready(m)
                before = {"main": m.head("main"), "dev": m.head("dev")}
                moved = {}

                def move(point, info):
                    if point == "release-before-promote":
                        moved[branch] = m.commit({"late.txt": "late\n"}, branch=branch)
                refused = self.release(m, "publish", "stale", hook=move)
                self.assertEqual((refused.code, refused.data["stopped_at"]), ("upstream-moved", "reread"))
                self.assertIn("STALE (exit 6)", refused.message)
                self.assertIn("Nothing was promoted or published", refused.message)
                self.assertEqual((m.head("main"), m.head("dev")), tuple({**before, **moved}[name] for name in ("main", "dev")))
                self.assertEqual(m.head("main", m.authority), before["main"])
                self.assertEqual(self.landed(m), [])
                again = self.release(m, "publish")
                self.assertEqual((again["state"], again["reused"]), ("published", False))
                self.assertEqual(m.head("main"), again["commit"])

    def test_unrelated_upstream_branch_and_tag_movement_does_not_rerun_release(self):
        m = self.make()
        m.commit({"feature.txt": "one\n"})
        self.ready(m)
        upstream_heads = {branch: m.head(branch) for branch in ("main", "dev")}
        frozen_at_hook = {}

        def move_unrelated_refs(point, info):
            if point != "release-before-promote":
                return
            self.assertNotIn("plan_id", frozen_at_hook)
            self.assertEqual({branch: m.head(branch) for branch in ("main", "dev")}, upstream_heads)
            git(m.seed, "push", "--quiet", str(m.upstream), "refs/heads/main:refs/heads/ms1-13-unrelated")
            git(m.seed, "tag", "ms1-13-unrelated-tag", upstream_heads["main"])
            git(m.seed, "push", "--quiet", str(m.upstream), "refs/tags/ms1-13-unrelated-tag:refs/tags/ms1-13-unrelated-tag")

            with m.context() as ctx:
                plan = ctx.store.connection.execute("SELECT * FROM plans WHERE id=?", (info["plan"],)).fetchone()
                window = ctx.store.connection.execute(
                    "SELECT * FROM release_windows WHERE authority=? AND state='open'",
                    (str(m.authority),),
                ).fetchone()
                approvals = ctx.store.connection.execute(
                    "SELECT * FROM approvals WHERE plan_id=? ORDER BY id", (info["plan"],),
                ).fetchall()
                frozen = release_windows.frozen_inputs(ctx.store, window["id"])
                frozen_at_hook.update({
                    "plan_id": info["plan"],
                    "candidate": json.loads(plan["candidate"]),
                    "plan_record": json.loads(plan["record"]),
                    "plan_policy": json.loads(plan["policy"]),
                    "frozen": frozen,
                    "approval_rows": [dict(row) for row in approvals],
                    "window_id": window["id"],
                    "window_target": window["target"],
                })

            inputs = frozen_at_hook["frozen"]["inputs"]
            self.assertEqual(inputs["refs"]["upstream"], upstream_heads)
            self.assertEqual(inputs["candidate"], frozen_at_hook["candidate"])
            self.assertEqual(inputs["plan"], {
                "id": frozen_at_hook["plan_id"],
                "record": frozen_at_hook["plan_record"],
                "policy": frozen_at_hook["plan_policy"],
            })
            self.assertEqual(inputs["approvals"], [])
            self.assertEqual(upstream.heads(m.authority, parse(m.policy)), (upstream_heads["main"], upstream_heads["dev"]))
            self.assertEqual({branch: m.head(branch) for branch in ("main", "dev")}, upstream_heads)

        published = self.release(m, "publish", hook=move_unrelated_refs)
        self.assertEqual(published["state"], "published")
        self.assertEqual(published["release_inputs"]["digest"], frozen_at_hook["frozen"]["digest"])
        self.assertEqual(published["commit"], frozen_at_hook["candidate"]["commit"])
        self.assertEqual(m.head("main"), published["commit"])
        self.assertEqual(m.head("dev"), published["commit"])
        self.assertEqual(m.head("ms1-13-unrelated"), upstream_heads["main"])
        self.assertEqual(git(m.upstream, "rev-parse", "refs/tags/ms1-13-unrelated-tag"), upstream_heads["main"])

        with m.context() as ctx:
            c = ctx.store.connection
            windows = c.execute("SELECT * FROM release_windows ORDER BY opened").fetchall()
            runs = c.execute("SELECT * FROM runs ORDER BY started").fetchall()
            receipts = c.execute("SELECT * FROM receipts ORDER BY issued_at").fetchall()
            promotions = c.execute("SELECT * FROM promotions WHERE state='landed' ORDER BY created").fetchall()
            plan = c.execute("SELECT * FROM plans WHERE id=?", (frozen_at_hook["plan_id"],)).fetchone()
            current_approvals = c.execute(
                "SELECT * FROM approvals WHERE plan_id=? ORDER BY id", (frozen_at_hook["plan_id"],),
            ).fetchall()
            trust = verifier.current_trust(c, str(m.authority))
            trusted_source = (ctx.root / "policy" / f"{trust['digest']}.toml").read_text()
            trusted_canonical = verifier.trusted_policy(ctx, trust["digest"])
            persisted = release_windows.frozen_inputs(ctx.store, frozen_at_hook["window_id"])
        self.assertEqual((len(windows), windows[0]["state"], windows[0]["outcome"]), (1, "closed", "success"))
        self.assertEqual((windows[0]["id"], windows[0]["target"]), (frozen_at_hook["window_id"], "refs/heads/main"))
        self.assertEqual(len(runs), 1)
        self.assertEqual((runs[0]["plan_id"], runs[0]["state"]), (frozen_at_hook["plan_id"], "completed"))
        self.assertEqual(len(receipts), 1)
        self.assertEqual((receipts[0]["plan_id"], receipts[0]["outcome"]), (frozen_at_hook["plan_id"], "passed"))
        self.assertEqual(len(promotions), 1)
        self.assertEqual((promotions[0]["plan_id"], promotions[0]["receipt_id"]), (frozen_at_hook["plan_id"], receipts[0]["id"]))
        self.assertEqual(json.loads(plan["candidate"]), frozen_at_hook["candidate"])
        self.assertEqual(json.loads(plan["record"]), frozen_at_hook["plan_record"])
        self.assertEqual(json.loads(plan["policy"]), frozen_at_hook["plan_policy"])
        self.assertEqual(trust["digest"], frozen_at_hook["frozen"]["inputs"]["policy"]["digest"])
        self.assertEqual(trusted_source, frozen_at_hook["frozen"]["inputs"]["policy"]["source"])
        self.assertEqual(trusted_canonical, frozen_at_hook["frozen"]["inputs"]["policy"]["canonical"])
        self.assertEqual(persisted, frozen_at_hook["frozen"])
        self.assertEqual((frozen_at_hook["approval_rows"], current_approvals), ([], []))

    def test_failed_and_signal_killed_checks_never_promote(self):
        for argv, ended in ((FAIL, "exit 3"), (KILLED, "killed by signal 9")):
            with self.subTest(ended=ended):
                m = self.make(checks={"unit": argv})
                m.commit({"feature.txt": "one\n"})
                self.ready(m)
                main = m.head("main")
                refused = self.release(m, "publish", "failed")
                self.assertEqual((refused.code, refused.data["stopped_at"]), ("checks-failed", "run"))
                self.assertIn(f"unit: failed ({ended})", refused.message)
                self.assertIn("FAILED (exit 7)", refused.message)
                self.assertEqual((m.head("main"), m.head("main", m.authority)), (main, main))

    def test_signal_stops_before_the_next_step(self):
        m = self.make()
        m.commit({"feature.txt": "one\n"})
        self.ready(m)
        event = threading.Event()
        event.set()
        refused = self.release(m, "publish", "failed", interrupt=event)
        self.assertEqual(refused.code, "interrupted")
        self.assertIn("INTERRUPTED", refused.message)
        self.assertIn("Nothing was promoted or published", refused.message)
        self.assertEqual(m.head("main"), m.head("main", m.authority) or m.head("main"))

    def test_unpublishable_promotion_is_a_dead_end_until_discarded(self):
        m = self.make()
        m.commit({"feature.txt": "one\n"})
        self.ready(m)
        first = self.release(m)
        m.commit({"late.txt": "late\n"})
        refused = self.release(m, "publish", "blocked")
        self.assertEqual((refused.code, refused.data["stopped_at"]), ("release-ahead", "sync"))
        self.assertIn("starlings authority discard", refused.message)
        self.assertNotEqual(m.head("main"), first["commit"])
        done = self.call(m, upstream.discard)
        self.assertEqual([item["commit"] for item in done["discarded"]], [first["commit"]])
        second = self.release(m, "publish")
        self.assertEqual(second["state"], "published")
        self.assertNotEqual(second["commit"], first["commit"])
        self.assertNotEqual(second["batch"], first["batch"])
        self.assertEqual(m.head("main"), second["commit"])
        self.assertFalse(tv.git(m.upstream, "branch", "--contains", first["commit"], check=False))

    def test_releasing_the_same_heads_again_restores_the_set_aside_promotion(self):
        m = self.make()
        m.commit({"feature.txt": "one\n"})
        self.ready(m)
        first = self.release(m)
        self.call(m, upstream.discard, force=True)
        self.assertEqual(m.head("main", m.authority), m.head("main"))
        again = self.release(m, "publish")
        self.assertEqual((again["state"], again["commit"], again["reused"]), ("published", first["commit"], True))
        self.assertIn("restore", again["steps"])
        self.assertEqual((m.head("main"), m.head("dev")), (first["commit"], first["commit"]))
        self.assertEqual(len(self.landed(m)), 1)

    def test_hook_protected_authority_releases_restores_and_refuses_direct_writes(self):
        from starlings import enforcement
        m = self.make()
        m.commit({"feature.txt": "one\n"})
        self.ready(m)
        protected = self.call(m, enforcement.protect, str(m.authority))
        self.assertEqual(protected["protected_refs"], ["refs/heads/dev", "refs/heads/main"])
        main = m.head("main", m.authority)
        stray = git(m.authority, "commit-tree", main + "^{tree}", "-p", main, "-m", "stray")
        self.assertIn("ref-update-refused", self.raw_update(m, "refs/heads/main", stray, main))
        first = self.release(m)
        self.assertEqual(m.head("main", m.authority), first["commit"])
        self.call(m, upstream.discard, force=True)
        self.assertEqual(m.head("main", m.authority), main)
        again = self.release(m, "publish")
        self.assertIn("restore", again["steps"])
        self.assertEqual((m.head("main"), m.head("dev"), m.head("dev", m.authority)), (first["commit"],) * 3)
        m.commit({"next.txt": "two\n"})
        self.assertEqual(self.release(m, "publish")["state"], "published")
        self.assertEqual(m.head("main", m.authority), m.head("main"))

    def raw_update(self, m, ref, new, old):
        import subprocess
        from fixtures import environment
        result = subprocess.run(["git", "-C", str(m.authority), "update-ref", ref, new, old], capture_output=True, text=True, env={**environment(), "PYTHONPATH": str(SRC)}, check=False)
        self.assertNotEqual(result.returncode, 0)
        return result.stderr + result.stdout

    def test_policy_change_on_staging_names_the_superseding_trust_command(self):
        m = self.make()
        self.ready(m)
        with m.context() as ctx:
            trusted = verifier.current_trust(ctx.store.connection, str(m.authority))["digest"]
        head = m.commit({"starlings.toml": m.policy + "\n# reviewed change\n"})
        refused = self.release(m, "dry-run", "blocked")
        self.assertEqual(refused.code, "untrusted-policy")
        command = refused.data["detail"]["trust_command"]
        self.assertIn(f"--commit {head}", command)
        self.assertTrue(command.endswith(f"--supersedes {trusted}"))


NEEDS = ["python3", "-c", "import json, sys; sys.exit(0 if any(a['review'] == 'exception:1' for a in json.load(open(sys.argv[1]))['approvals']) else 1)", "{context}"]


class ConsumedApprovalTests(ReleaseCase):
    def verified(self, clock=None):
        m = self.make(checks={"unit": NEEDS})
        m.clock = clock
        m.commit({"feature.txt": "one\n"})
        self.ready(m)
        self.assertEqual(self.release(m, "dry-run", "failed").code, "checks-failed")
        dry = self.release(m, "dry-run", approve="exception:1", by="alice")
        self.assertEqual((dry["state"], dry["approval"]["review"]), ("verified", "exception:1"))
        return m, dry

    def test_revoked_approval_stops_the_promotion(self):
        m, dry = self.verified()
        approval = dry["approval"]["approval_id"]
        checked = self.call(m, verifier.check, dry["receipt_id"])
        self.assertEqual(checked["consumed_approvals"], [{"id": approval, "by": "alice", "review": "exception:1", "live": True}])
        main = m.head("main")

        def revoke(point, info):
            if point == "release-before-promote":
                self.call(m, promotion.revoke, approval)
        refused = self.release(m, "publish", "stale", hook=revoke)
        self.assertEqual((refused.code, refused.data["stopped_at"]), ("stale-receipt", "promote"))
        self.assertIn(approval, refused.message)
        self.assertIn("no longer live", refused.message)
        self.assertEqual((m.head("main"), m.head("main", m.authority)), (main, main))
        self.assertEqual(self.call(m, verifier.check, dry["receipt_id"], expected="stale")["consumed_approvals"][0]["live"], False)
        self.assertEqual(self.call(m, promotion.promote, dry["plan_id"], dry["receipt_id"], expected="stale").code, "stale-receipt")
        rerun = self.release(m, "publish", "failed")
        self.assertEqual(rerun.code, "checks-failed")
        again = self.release(m, "publish", approve="exception:1", by="alice")
        self.assertEqual((again["state"], again["reused"]), ("published", True))
        self.assertEqual(m.head("main"), again["commit"])

    def test_approval_added_after_freeze_cannot_replace_the_recorded_set(self):
        m = self.make()
        m.commit({"feature.txt": "approval-set\n"})
        self.ready(m)

        def add_approval(point, info):
            if point == "release-before-promote":
                self.call(m, promotion.approve, info["plan"], "late-reviewer", 600, "review:late")

        refused = self.release(m, "publish", "stale", hook=add_approval)
        self.assertEqual((refused.code, refused.data["stopped_at"]), ("release-inputs-changed", "check"))
        self.assertEqual(m.head("main", m.authority), m.head("main"))
        self.assertEqual(self.landed(m), [])

    def test_expired_approval_stops_until_it_is_granted_again(self):
        import time
        from test_promotion import Clock
        clock = Clock(time.time())
        m, dry = self.verified(clock)
        clock.advance(86401)
        refused = self.call(m, promotion.promote, dry["plan_id"], dry["receipt_id"], expected="stale")
        self.assertEqual(refused.code, "stale-receipt")
        self.call(m, promotion.approve, dry["plan_id"], "bob", 600, "exception:1")
        self.assertEqual(self.call(m, promotion.promote, dry["plan_id"], dry["receipt_id"], expected="stale").code, "stale-receipt")
        self.call(m, promotion.approve, dry["plan_id"], "alice", 600, "exception:1")
        self.assertEqual(self.call(m, promotion.promote, dry["plan_id"], dry["receipt_id"])["state"], "landed")

    def test_revocation_after_landing_stops_the_publish(self):
        m, dry = self.verified()
        promoted = self.release(m)
        self.assertEqual(promoted["state"], "promoted")
        self.call(m, promotion.revoke, dry["approval"]["approval_id"])
        main = m.head("main")
        refused = self.release(m, "publish", "blocked")
        self.assertEqual(refused.code, "release-ahead")
        self.assertEqual(self.call(m, upstream.publish, expected="blocked").code, "unverified-release")
        self.assertEqual(m.head("main"), main)

    def test_checks_that_ignore_the_context_consume_nothing(self):
        m = self.make()
        m.commit({"feature.txt": "one\n"})
        self.ready(m)
        dry = self.release(m, "dry-run", approve="note:1", by="alice")
        self.call(m, promotion.revoke, dry["approval"]["approval_id"])
        self.assertEqual(self.call(m, verifier.check, dry["receipt_id"])["consumed_approvals"], [])
        self.assertEqual(self.release(m, "publish")["state"], "published")


if __name__ == "__main__":
    unittest.main()
