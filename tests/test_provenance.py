from pathlib import Path
import unittest
import copy
import json
import sqlite3
from unittest.mock import patch

from fixtures import Fixture, git
from starlings import promotion, provenance, runner, signer, verifier
from starlings.contracts import Assembly, Candidate
from starlings.store import Store
from test_promotion import gated_policy
from test_verifier import call, ok


class ProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.fixture = Fixture()
        self.addCleanup(self.fixture.close)

    def stage_one_candidate(self):
        f = self.fixture
        self.assertEqual(f.call("prepare", "b1", ["ledger"], str(f.authority))[0], "ok")
        baseline = f.head("dev")
        with Store(f.state / "starlings.db") as store:
            provenance.record_baseline(store, f.authority, str(f.authority), "refs/heads/dev", baseline)
        assigned = f.call("assign", "b1", "change", "ledger", "worker-a", [])[1]
        head = f.work(assigned["worktree"], {"ledger.txt": "total = 1\n"}, "ledger change")
        self.assertEqual(f.call("handoff", "b1", "change", head, "review:change", [])[0], "ok")
        self.assertEqual(f.call("assemble", "b1", "ledger")[0], "ok")
        self.assertEqual(f.call("freeze", "b1", "ledger")[0], "ok")
        staged = f.call("stage", "b1", ["ledger"])
        self.assertEqual(staged[0], "ok", getattr(staged[1], "message", staged[1]))
        return staged[1]["candidates"][0]

    def test_staging_handoff_persists_and_reopens_exact_candidate_lineage(self):
        f = self.fixture
        baseline = f.head("dev")
        entry = self.stage_one_candidate()
        self.assertEqual(entry["parents"][0], baseline)
        with Store(f.state / "starlings.db") as store:
            stored = provenance.get_staged_candidate(store, str(f.authority), "refs/heads/dev", entry["id"])
            self.assertIsNotNone(stored)
            self.assertEqual(stored["candidate"]["commit"], entry["commit"])
            self.assertEqual(stored["assembly"]["candidate_id"], entry["id"])
            batch_policy_digest = store.connection.execute("SELECT policy_digest FROM batches WHERE name='b1'").fetchone()[0]
            self.assertEqual(stored["policy_digest"], batch_policy_digest)
            with self.assertRaises(sqlite3.IntegrityError):
                store.connection.execute("UPDATE staged_candidate_provenance SET candidate_commit=? WHERE candidate_id=?", ("0" * 40, entry["id"]))
            with self.assertRaises(sqlite3.IntegrityError):
                store.connection.execute("DELETE FROM staged_candidate_provenance WHERE candidate_id=?", (entry["id"],))
        with Store(f.state / "starlings.db") as reopened:
            again = provenance.get_staged_candidate(reopened, str(f.authority), "refs/heads/dev", entry["id"])
            self.assertEqual(again, stored)
            wrong_authority = provenance.get_staged_candidate(reopened, str(f.authority) + ".other", "refs/heads/dev", entry["id"])
            wrong_target = provenance.get_staged_candidate(reopened, str(f.authority), "refs/heads/main", entry["id"])
            self.assertIsNone(wrong_authority)
            self.assertIsNone(wrong_target)
            baseline_record = provenance.get_baseline(reopened, str(f.authority), "refs/heads/dev", baseline)
            self.assertIsNotNone(baseline_record)
            with self.assertRaises(sqlite3.IntegrityError):
                reopened.connection.execute("UPDATE provenance_baselines SET baseline_head=? WHERE record_id=?", ("0" * 40, baseline_record["id"]))
            with self.assertRaises(sqlite3.IntegrityError):
                reopened.connection.execute("DELETE FROM provenance_baselines WHERE record_id=?", (baseline_record["id"],))
            self.assertIsNone(provenance.get_baseline(reopened, str(f.authority), "refs/heads/main", baseline))

    def test_baseline_refuses_head_not_equal_to_authority_target(self):
        f = self.fixture
        baseline = f.head("dev")
        self.assertEqual(f.call("prepare", "b1", ["ledger"], str(f.authority))[0], "ok")
        with Store(f.state / "starlings.db") as store:
            with self.assertRaisesRegex(ValueError, "not an actual commit"):
                provenance.record_baseline(store, f.authority, str(f.authority), "refs/heads/dev", "0" * len(baseline))
            # Same repository, different valid branch head is still not this target's baseline.
            other_commit = f.external_commit("main", "ledger.txt", "main-only change\n")
            with self.assertRaisesRegex(ValueError, "does not equal"):
                provenance.record_baseline(store, f.authority, str(f.authority), "refs/heads/dev", other_commit)

    def test_second_stage_links_to_first_without_moving_recorded_anchor(self):
        f = self.fixture
        self.assertEqual(f.call("prepare", "b1", ["ledger", "reports"], str(f.authority))[0], "ok")
        original_anchor = f.head("dev")
        with Store(f.state / "starlings.db") as store:
            provenance.set_active_baseline(
                store, f.authority, str(f.authority), "refs/heads/dev", original_anchor,
                expected_version=0, expected_record_id=None,
            )
        tips = {}
        for lane in ("ledger", "reports"):
            name = "change-" + lane
            assigned = f.call("assign", "b1", name, lane, "worker-" + lane, [])[1]
            filename = "ledger.txt" if lane == "ledger" else "reports.txt"
            content = "total = 1\n" if lane == "ledger" else "report = filled\n"
            tips[lane] = f.work(assigned["worktree"], {filename: content}, name)
            self.assertEqual(f.call("handoff", "b1", name, tips[lane], "review:" + name, [])[0], "ok")
            self.assertEqual(f.call("assemble", "b1", lane)[0], "ok")
            self.assertEqual(f.call("freeze", "b1", lane)[0], "ok")
        first = f.call("stage", "b1", ["ledger"])[1]["candidates"][0]
        second = f.call("stage", "b1", ["reports"])[1]["candidates"][0]
        self.assertEqual(first["parents"][0], original_anchor)
        self.assertEqual(second["parents"][0], first["commit"])
        with Store(f.state / "starlings.db") as store:
            anchor = provenance.get_baseline(store, str(f.authority), "refs/heads/dev", original_anchor)
            self.assertIsNotNone(anchor)
            self.assertEqual(store.connection.execute("SELECT COUNT(*) FROM provenance_baselines").fetchone()[0], 1)
            second_record = provenance.get_staged_candidate(store, str(f.authority), "refs/heads/dev", second["id"])
            self.assertEqual(second_record["candidate"]["base"], first["commit"])
            verified = provenance.verify_staged_history(
                store, f.authority, str(f.authority), "refs/heads/dev", f.head("dev"), required=True,
            )
            self.assertEqual((verified["status"], verified["transitions"]), ("verified", 2))

    def test_enrolled_unknown_head_parks_before_refresh_and_survives_reopen_and_baseline_change(self):
        f = self.fixture
        self.assertEqual(f.call("prepare", "b1", ["ledger"], str(f.authority))[0], "ok")
        original = f.head("dev")
        with Store(f.state / "starlings.db") as store:
            selected = provenance.set_active_baseline(
                store, f.authority, str(f.authority), "refs/heads/dev", original,
                expected_version=0, expected_record_id=None,
            )
        unexplained = f.external_commit("dev", "ledger.txt", "external change\n")
        status, failure = f.call("prepare", "b2", ["ledger"], str(f.authority))
        self.assertEqual(status, "blocked")
        self.assertEqual(failure.code, "provenance-unexplained")
        with Store(f.state / "starlings.db") as store:
            park = provenance.active_park(store, str(f.authority), "refs/heads/dev")
            self.assertEqual(park["expected_head"], original)
            self.assertEqual(park["observed_head"], unexplained)
            self.assertEqual(park["baseline_record_id"], selected["record"]["id"])
            self.assertEqual(park["baseline_version"], 1)
            changed = provenance.set_active_baseline(
                store, f.authority, str(f.authority), "refs/heads/dev", unexplained,
                expected_version=1, expected_record_id=selected["record"]["id"],
            )
            self.assertEqual(changed["version"], 2)
        with Store(f.state / "starlings.db") as reopened:
            with self.assertRaises(provenance.ProvenanceError) as parked:
                provenance.verify_staged_history(
                    reopened, f.authority, str(f.authority), "refs/heads/dev", unexplained,
                )
            self.assertEqual(parked.exception.code, "provenance-parked")
            self.assertEqual(reopened.connection.execute("SELECT count(*) FROM provenance_parks").fetchone()[0], 1)

    def test_missing_baseline_is_explicitly_unsupported_or_refused_when_required(self):
        f = self.fixture
        self.assertEqual(f.call("prepare", "b1", ["ledger"], str(f.authority))[0], "ok")
        with Store(f.state / "starlings.db") as store:
            result = provenance.verify_staged_history(
                store, f.authority, str(f.authority), "refs/heads/dev", f.head("dev"),
            )
            self.assertEqual(result["status"], "unsupported")
            with self.assertRaises(provenance.ProvenanceError) as missing:
                provenance.verify_staged_history(
                    store, f.authority, str(f.authority), "refs/heads/dev", f.head("dev"), required=True,
                )
            self.assertEqual(missing.exception.code, "provenance-not-configured")

    def test_post_write_retry_repairs_missing_provenance_once(self):
        f = self.fixture
        self.assertEqual(f.call("prepare", "b1", ["ledger"], str(f.authority))[0], "ok")
        assigned = f.call("assign", "b1", "change", "ledger", "worker-a", [])[1]
        head = f.work(assigned["worktree"], {"ledger.txt": "total = 1\n"}, "ledger change")
        self.assertEqual(f.call("handoff", "b1", "change", head, "review:change", [])[0], "ok")
        self.assertEqual(f.call("assemble", "b1", "ledger")[0], "ok")
        self.assertEqual(f.call("freeze", "b1", "ledger")[0], "ok")
        before = f.head("dev")
        with Store(f.state / "starlings.db") as store:
            provenance.set_active_baseline(
                store, f.authority, str(f.authority), "refs/heads/dev", before,
                expected_version=0, expected_record_id=None,
            )

        def interrupt_after_write(point, _info):
            if point == "after-write":
                raise RuntimeError("simulated lost acknowledgement after ref write")

        with self.assertRaisesRegex(RuntimeError, "lost acknowledgement"):
            f.call("stage", "b1", ["ledger"], hook=interrupt_after_write)
        landed = f.head("dev")
        self.assertNotEqual(landed, before)
        with Store(f.state / "starlings.db") as store:
            candidate = store.connection.execute("SELECT id FROM candidates WHERE batch='b1'").fetchone()[0]
            self.assertIsNone(provenance.get_staged_candidate(store, str(f.authority), "refs/heads/dev", candidate))

        retried = f.call("stage", "b1", ["ledger"])
        self.assertEqual(retried[0], "ok")
        self.assertTrue(retried[1]["candidates"][0]["reconciled"])
        with Store(f.state / "starlings.db") as store:
            record = provenance.get_staged_candidate(store, str(f.authority), "refs/heads/dev", candidate)
            self.assertIsNotNone(record)
            self.assertEqual(store.connection.execute("SELECT COUNT(*) FROM staged_candidate_provenance").fetchone()[0], 1)

    def test_provenance_record_snapshots_nested_inputs_and_validates_content_ids(self):
        f = self.fixture
        entry = self.stage_one_candidate()
        candidate = entry["candidate"]
        assembly = entry["assembly"]
        fresh_candidate = copy.deepcopy(candidate)
        fresh_assembly = copy.deepcopy(assembly)
        record = provenance.StagedCandidateProvenance(
            str(f.authority), "refs/heads/dev", candidate["base"], candidate["id"],
            candidate["commit"], candidate["parents"][0], tuple(candidate["parents"]),
            candidate, assembly,
        )
        original_id = record.id
        candidate["target"] = "refs/heads/other"
        assembly["lanes"].append("mutated")
        self.assertEqual(record.id, original_id)
        detached = record.to_dict()
        detached["candidate_record"]["target"] = "refs/heads/other"
        self.assertEqual(record.to_dict()["candidate_record"]["target"], "refs/heads/dev")
        with self.assertRaises(TypeError):
            record.candidate_record["target"] = "refs/heads/other"
        with self.assertRaises(TypeError):
            record.candidate_record |= {"target": "refs/heads/other"}

        for bad_candidate in (
            {**fresh_candidate, "kind": "other"},
            {**fresh_candidate, "schema": 2},
            {**fresh_candidate, "extra": True},
        ):
            with self.subTest(candidate=bad_candidate), self.assertRaises(ValueError):
                provenance.StagedCandidateProvenance(
                    str(f.authority), "refs/heads/dev", fresh_candidate["base"], fresh_candidate["id"],
                    fresh_candidate["commit"], fresh_candidate["parents"][0], tuple(fresh_candidate["parents"]),
                    bad_candidate, fresh_assembly,
                )
        forged_assembly = {**fresh_assembly, "id": "assembly:" + "0" * 64}
        with self.assertRaisesRegex(ValueError, "content ID"):
            provenance.StagedCandidateProvenance(
                str(f.authority), "refs/heads/dev", fresh_candidate["base"], fresh_candidate["id"],
                fresh_candidate["commit"], fresh_candidate["parents"][0], tuple(fresh_candidate["parents"]),
                fresh_candidate, forged_assembly,
            )

    def test_original_inputs_mutated_during_git_checks_cannot_change_persisted_content(self):
        f = self.fixture
        self.assertEqual(f.call("prepare", "b1", ["ledger"], str(f.authority))[0], "ok")
        assigned = f.call("assign", "b1", "change", "ledger", "worker-a", [])[1]
        head = f.work(assigned["worktree"], {"ledger.txt": "total = 1\n"}, "ledger change")
        self.assertEqual(f.call("handoff", "b1", "change", head, "review:change", [])[0], "ok")
        self.assertEqual(f.call("assemble", "b1", "ledger")[0], "ok")
        self.assertEqual(f.call("freeze", "b1", "ledger")[0], "ok")

        original_writer = provenance.record_staged_candidate
        observed = {}

        def mutate_after_snapshot(store, repository, **kwargs):
            candidate_record = kwargs["candidate_record"]
            assembly_record = kwargs["assembly_record"]
            kwargs.pop("evidence_refs", None)
            evidence_refs = []
            observed.update({
                "candidate_record": copy.deepcopy(candidate_record),
                "assembly_record": copy.deepcopy(assembly_record),
                "evidence_refs": evidence_refs,
            })
            resolve = provenance.gitops.resolve
            mutated = False

            def mutate_inputs(repo, ref):
                nonlocal mutated
                if not mutated:
                    candidate_record["target"] = "refs/heads/forged"
                    assembly_record["batch"] = "forged"
                    evidence_refs.append("evidence:" + "a" * 64)
                    mutated = True
                return resolve(repo, ref)

            with patch("starlings.provenance.gitops.resolve", side_effect=mutate_inputs):
                observed["record"] = original_writer(
                    store, repository, **kwargs, evidence_refs=evidence_refs,
                )
            return observed["record"]

        with patch("starlings.batches.provenance.record_staged_candidate", side_effect=mutate_after_snapshot):
            staged = f.call("stage", "b1", ["ledger"])
        self.assertEqual(staged[0], "ok", getattr(staged[1], "message", staged[1]))
        self.assertEqual(observed["record"].candidate_record["target"], "refs/heads/dev")
        self.assertEqual(observed["record"].assembly_record["batch"], "b1")
        self.assertEqual(candidate_record_value := staged[1]["candidates"][0]["candidate"], observed["candidate_record"])
        self.assertEqual(assembly_record_value := staged[1]["candidates"][0]["assembly"], observed["assembly_record"])
        self.assertNotEqual(observed["record"].evidence_refs, tuple(observed["evidence_refs"]))
        with Store(f.state / "starlings.db") as store:
            row = store.connection.execute("SELECT * FROM staged_candidate_provenance WHERE candidate_id=?", (staged[1]["candidates"][0]["id"],)).fetchone()
            self.assertEqual(row["record_id"], observed["record"].id)
            self.assertEqual(json.loads(row["candidate_record_json"]), candidate_record_value)
            self.assertEqual(json.loads(row["assembly_record_json"]), assembly_record_value)
            self.assertEqual(json.loads(row["evidence_refs_json"]), [])

    def test_first_parent_must_be_recorded_baseline_and_actual_git_parent(self):
        f = self.fixture
        entry = self.stage_one_candidate()
        batch = f.call("status", "b1")[1]
        candidate = entry["candidate"]
        assembly = entry["assembly"]
        baseline = candidate["base"]
        mirror = Path(batch["mirror"])
        unrelated_tree = git(mirror, "rev-parse", f"{baseline}^{{tree}}")
        unrelated = git(mirror, "commit-tree", unrelated_tree, "-m", "unrelated provenance test")
        claims = Candidate(candidate["repository"], candidate["authority"], candidate["target"], baseline,
                           (unrelated, baseline), candidate["tree"], candidate["commit"])
        with self.assertRaisesRegex(ValueError, "first parent"):
            provenance.StagedCandidateProvenance(
                str(f.authority), "refs/heads/dev", baseline, claims.id, claims.commit,
                claims.parents[0], claims.parents, claims.to_dict(), assembly,
            )
        with Store(f.state / "starlings.db") as store:
            with self.assertRaisesRegex(ValueError, "first parent"):
                provenance.record_staged_candidate(
                    store, mirror, authority=str(f.authority), target_ref="refs/heads/dev",
                    base_head=baseline, candidate_record=claims.to_dict(),
                    assembly_record=assembly,
                )

    def test_duplicate_candidate_identity_with_conflicting_binding_is_refused(self):
        f = self.fixture
        entry = self.stage_one_candidate()
        batch = f.call("status", "b1")[1]
        mirror = Path(batch["mirror"])
        with Store(f.state / "starlings.db") as store:
            policy_digest = store.connection.execute("SELECT policy_digest FROM batches WHERE name='b1'").fetchone()[0]
            repeated = provenance.record_staged_candidate(
                store, mirror, authority=str(f.authority), target_ref="refs/heads/dev",
                base_head=entry["candidate"]["base"], candidate_record=entry["candidate"],
                assembly_record=entry["assembly"], policy_digest=policy_digest,
            )
            self.assertEqual(repeated.id, provenance.get_staged_candidate(store, str(f.authority), "refs/heads/dev", entry["id"])["record_id"])
            with self.assertRaisesRegex(ValueError, "conflict"):
                provenance.record_staged_candidate(
                    store, mirror, authority=str(f.authority), target_ref="refs/heads/dev",
                    base_head=entry["candidate"]["base"],
                    candidate_record=entry["candidate"], assembly_record=entry["assembly"],
                    policy_digest="f" * 64,
                )

    def test_git_parent_mismatch_is_refused_even_for_a_valid_candidate_record(self):
        f = self.fixture
        entry = self.stage_one_candidate()
        batch = f.call("status", "b1")[1]
        mirror = Path(batch["mirror"])
        baseline = entry["candidate"]["base"]
        tree = git(mirror, "rev-parse", f"{baseline}^{{tree}}")
        root_commit = git(mirror, "commit-tree", tree, "-m", "root commit without integration parent")
        candidate = Candidate(str(f.authority), str(f.authority), "refs/heads/dev", baseline,
                              (baseline,), tree, root_commit)
        assembly = Assembly(candidate.id, "b1", ("ledger",), (), ()).to_dict()
        with Store(f.state / "starlings.db") as store:
            with self.assertRaisesRegex(ValueError, "parent list"):
                provenance.record_staged_candidate(
                    store, mirror, authority=str(f.authority), target_ref="refs/heads/dev",
                    base_head=baseline, candidate_record=candidate.to_dict(), assembly_record=assembly,
                )

    def test_pending_candidate_has_no_staged_record_until_verified_promotion(self):
        f = Fixture(policy=gated_policy(staging="full", checks={"ok": ["python3", "-c", "pass"]}))
        self.addCleanup(f.close)
        original_base = f.head("dev")
        ok(self, call(f, verifier.trust, str(f.authority), original_base, "review:policy"))
        with f.context() as ctx:
            signer.init(ctx.root)
        ok(self, f.call("prepare", "b1", ["ledger"], str(f.authority)))
        assigned = ok(self, f.call("assign", "b1", "change", "ledger", "worker-a", []))
        head = f.work(assigned["worktree"], {"ledger.txt": "total = 1\n"}, "ledger change")
        ok(self, f.call("handoff", "b1", "change", head, "review:change", []))
        ok(self, f.call("assemble", "b1", "ledger"))
        ok(self, f.call("freeze", "b1", "ledger"))
        pending = ok(self, f.call("stage", "b1", ["ledger"]), "pending")
        candidate = pending["candidates"][0]
        self.assertEqual(f.head("dev"), original_base)
        with Store(f.state / "starlings.db") as store:
            self.assertIsNone(provenance.get_staged_candidate(store, str(f.authority), "refs/heads/dev", candidate["id"]))
        plan = ok(self, call(f, verifier.plan, "b1", "staging", candidate["id"]))
        run = ok(self, call(f, runner.run, plan["plan_id"]))
        landed = ok(self, call(f, promotion.promote, plan["plan_id"], run["receipt_id"]))
        self.assertEqual(landed["state"], "landed")
        with Store(f.state / "starlings.db") as store:
            stored = provenance.get_staged_candidate(store, str(f.authority), "refs/heads/dev", candidate["id"])
            receipt_evidence = json.loads(store.connection.execute("SELECT record FROM receipts WHERE id=?", (run["receipt_id"],)).fetchone()[0])["evidence"]
            self.assertEqual(stored["evidence_refs"], receipt_evidence)
            self.assertEqual(stored["candidate"]["base"], original_base)


if __name__ == "__main__":
    unittest.main()
