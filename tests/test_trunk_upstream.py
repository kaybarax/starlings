import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from fixtures import git
from starlings import batches, gitops, provenance, upstream
from starlings.policy import preset, render, parse


def _policy(upstream_path, target="production/trunk"):
    data = preset("release-only")
    data.pop("staging")
    data.pop("release")
    data["schema"] = 2
    data["managed"] = {"schema": 1, "topology": "trunk-only", "target": target}
    data["authority"] = {"mode": "mirror", "upstream": str(upstream_path)}
    return render(data)


class TrunkUpstreamTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="starlings-trunk-upstream-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.upstream = self.root / "upstream.git"
        self.seed = self.root / "seed"
        git(self.root, "init", "--quiet", "--bare", str(self.upstream))
        git(self.root, "init", "--quiet", "--initial-branch=main", str(self.seed))
        (self.seed / "seed.txt").write_text("trunk\n", encoding="utf-8")
        git(self.seed, "add", ".")
        git(self.seed, "commit", "--quiet", "-m", "initial trunk")
        self.target = "production/trunk"
        self._push_seed(self.target)
        self.project = self.root / "project"
        self.project.mkdir()
        (self.project / "starlings.toml").write_text(_policy(self.upstream, self.target), encoding="utf-8")
        self.authority = self.root / "authority.git"
        self.state = self.root / "state"

    def _push_seed(self, target, old=None):
        local_ref = "refs/heads/main"
        head = git(self.seed, "rev-parse", "HEAD")
        if old is None:
            git(self.seed, "push", "--quiet", str(self.upstream), f"{local_ref}:refs/heads/{target}")
        else:
            git(self.seed, "push", "--quiet", str(self.upstream), f"{local_ref}:refs/heads/{target}")
        return head

    def _context(self, hook=None):
        return batches.Context(self.state, self.project, hook=hook)

    def _sync(self, *, expected="ok", hook=None):
        with self._context(hook=hook) as ctx:
            try:
                result = upstream.sync(ctx, str(self.authority))
            except batches.Failure as exc:
                result = (exc.status, exc)
        if isinstance(result, tuple):
            self.assertEqual(result[0], expected, result[1])
            return result[1]
        self.assertEqual(result[0], expected)
        return result[1]

    def _advance_upstream(self, content="moved\n"):
        (self.seed / "seed.txt").write_text(content, encoding="utf-8")
        git(self.seed, "add", "seed.txt")
        git(self.seed, "commit", "--quiet", "-m", "external trunk movement")
        return self._push_seed(self.target)

    def test_heads_fetch_and_sync_use_one_configured_ref(self):
        result = self._sync()
        local = gitops.ref_value(self.authority, f"refs/heads/{self.target}")
        self.assertEqual(upstream.heads(self.authority, parse((self.project / "starlings.toml").read_text())), {self.target: local})
        self.assertEqual(result["topology"], "trunk-only")
        self.assertEqual(result["target"], self.target)
        self.assertEqual(result["upstream_heads"], {self.target: local})
        self.assertEqual(result["authority_heads"], {self.target: local})
        self.assertNotIn("staging", result)
        self.assertNotIn("release", result)
        with self.assertRaises(batches.Failure) as raised:
            upstream.branches(parse((self.project / "starlings.toml").read_text()))
        self.assertEqual(raised.exception.code, "topology-shape")
        refs = gitops.git(self.authority, "for-each-ref", "--format=%(refname)", "refs/heads").stdout.splitlines()
        self.assertEqual(refs, [f"refs/heads/{self.target}"])
        upstream_refs = gitops.git(self.authority, "for-each-ref", "--format=%(refname)", "refs/upstream").stdout.splitlines()
        self.assertEqual(upstream_refs, [f"refs/upstream/{self.target}"])

    def test_unexplained_remote_movement_is_refused_without_target_write(self):
        self._sync()
        before = gitops.ref_value(self.authority, f"refs/heads/{self.target}")
        moved = self._advance_upstream()
        refused = self._sync(expected="blocked")
        self.assertEqual(refused.code, "trunk-provenance-unexplained")
        self.assertEqual(gitops.ref_value(self.authority, f"refs/heads/{self.target}"), before)
        self.assertNotEqual(moved, before)

    def test_deleted_local_ref_with_enrolled_baseline_does_not_rebootstrap_unexplained_provider(self):
        self._sync()
        ref = f"refs/heads/{self.target}"
        baseline = gitops.ref_value(self.authority, ref)
        with self._context() as ctx:
            provenance.set_active_baseline(
                ctx.store, self.authority, str(self.authority), ref, baseline,
                expected_version=0, expected_record_id=None,
            )
        gitops.git(self.authority, "update-ref", "-d", ref, baseline)
        moved = self._advance_upstream("unrecorded provider movement after local ref loss\n")
        refused = self._sync(expected="blocked")
        self.assertIn(refused.code, {"trunk-baseline-missing", "trunk-provenance-unexplained"})
        self.assertIsNone(gitops.ref_value(self.authority, ref))
        self.assertNotEqual(moved, baseline)

    def test_deleted_local_ref_after_bootstrap_does_not_rebootstrap_provider(self):
        self._sync()
        ref = f"refs/heads/{self.target}"
        old = gitops.ref_value(self.authority, ref)
        gitops.git(self.authority, "update-ref", "-d", ref, old)
        moved = self._advance_upstream("unrecorded provider movement after completed bootstrap\n")
        refused = self._sync(expected="blocked")
        self.assertEqual(refused.code, "trunk-rebootstrap")
        self.assertIsNone(gitops.ref_value(self.authority, ref))
        self.assertNotEqual(moved, old)

    def test_equal_local_and_provider_heads_still_validate_enrolled_baseline_history(self):
        self._sync()
        ref = f"refs/heads/{self.target}"
        baseline = gitops.ref_value(self.authority, ref)
        with self._context() as ctx:
            provenance.set_active_baseline(
                ctx.store, self.authority, str(self.authority), ref, baseline,
                expected_version=0, expected_record_id=None,
            )
        moved = self._advance_upstream("unrecorded provider movement\n")
        policy = parse((self.project / "starlings.toml").read_text())
        upstream.fetch(self.authority, policy, {self.target: moved})
        gitops.git(self.authority, "update-ref", ref, moved, baseline)
        refused = self._sync(expected="blocked")
        self.assertIn(refused.code, {"trunk-provenance-unexplained", "provenance-unexplained"})
        self.assertEqual(gitops.ref_value(self.authority, ref), moved)

    def test_exact_pending_trunk_sync_postcondition_is_completed_before_synced(self):
        def interrupt_after_local_cas(point, details):
            if point == "mirror-after-write" and details.get("operation") == "sync":
                raise RuntimeError("fixture interruption after local target CAS")

        with self.assertRaisesRegex(RuntimeError, "fixture interruption"):
            self._sync(hook=interrupt_after_local_cas)
        with self._context() as ctx:
            pending_id = ctx.store.connection.execute(
                "SELECT id FROM authority_journal WHERE operation='sync' AND state='intent' ORDER BY created DESC LIMIT 1",
            ).fetchone()[0]
        retried = self._sync()
        self.assertEqual(retried["state"], "synced")
        with self._context() as ctx:
            row = ctx.store.connection.execute("SELECT state, details FROM authority_journal WHERE id=?", (pending_id,)).fetchone()
        self.assertEqual(row["state"], "complete")
        self.assertEqual(json.loads(row["details"])["recovered"], True)

    def test_malformed_pending_trunk_sync_journal_parks_without_success(self):
        self._sync()
        ref = f"refs/heads/{self.target}"
        local = gitops.ref_value(self.authority, ref)
        with self._context() as ctx:
            pending_id = upstream.journal(ctx, "sync", "intent", {
                "authority": str(self.authority), "topology": "trunk-only",
                "targetRef": ref, "old": "not-an-object-id", "new": local,
                "expected_upstream_heads": {self.target: local},
            })
        refused = self._sync(expected="blocked")
        self.assertIn("sync", refused.code)
        with self._context() as ctx:
            row = ctx.store.connection.execute("SELECT state FROM authority_journal WHERE id=?", (pending_id,)).fetchone()
        self.assertEqual(row["state"], "intent")

    def test_sync_journal_without_classifiable_authority_is_not_ignored_on_same_head(self):
        self._sync()
        local = gitops.ref_value(self.authority, f"refs/heads/{self.target}")
        with self._context() as ctx:
            pending_id = upstream.journal(ctx, "sync", "intent", {
                "topology": "trunk-only", "old": None, "new": local,
                "expected_upstream_heads": {self.target: local},
            })
        refused = self._sync(expected="blocked")
        self.assertEqual(refused.code, "sync-journal-corrupt")
        with self._context() as ctx:
            row = ctx.store.connection.execute("SELECT state FROM authority_journal WHERE id=?", (pending_id,)).fetchone()
        self.assertEqual(row["state"], "intent")

    def test_ambiguous_trunk_sync_journal_stays_parked_even_at_exact_postcondition(self):
        self._sync()
        ref = f"refs/heads/{self.target}"
        local = gitops.ref_value(self.authority, ref)
        with self._context() as ctx:
            pending_id = upstream.journal(ctx, "sync", "ambiguous", {
                "authority": str(self.authority), "topology": "trunk-only",
                "targetRef": ref, "old": None, "new": local,
                "expected_upstream_heads": {self.target: local},
            })
        refused = self._sync(expected="blocked")
        self.assertEqual(refused.code, "sync-intent-ambiguous")
        with self._context() as ctx:
            row = ctx.store.connection.execute("SELECT state FROM authority_journal WHERE id=?", (pending_id,)).fetchone()
        self.assertEqual(row["state"], "ambiguous")

    def test_trunk_sync_precondition_intent_is_not_blindly_replayed(self):
        self._sync()
        ref = f"refs/heads/{self.target}"
        old = gitops.ref_value(self.authority, ref)
        new = self._advance_upstream("unrecorded provider advance with prewrite intent\n")
        with self._context() as ctx:
            pending_id = upstream.journal(ctx, "sync", "intent", {
                "authority": str(self.authority), "topology": "trunk-only",
                "targetRef": ref, "old": old, "new": new,
                "expected_upstream_heads": {self.target: new},
            })
        refused = self._sync(expected="blocked")
        self.assertEqual(refused.code, "sync-intent-pending")
        self.assertEqual(gitops.ref_value(self.authority, ref), old)
        with self._context() as ctx:
            states = [row[0] for row in ctx.store.connection.execute(
                "SELECT state FROM authority_journal WHERE operation='sync' ORDER BY created, id",
            )]
            pending_state = ctx.store.connection.execute(
                "SELECT state FROM authority_journal WHERE id=?", (pending_id,),
            ).fetchone()[0]
        self.assertEqual(states.count("intent"), 1)
        self.assertEqual(pending_state, "intent")

    def test_recorded_landed_edge_is_the_only_remote_refresh_seam(self):
        self._sync()
        before = gitops.ref_value(self.authority, f"refs/heads/{self.target}")
        moved = self._advance_upstream()
        with patch("starlings.provenance.verify_landed_release_edge", return_value=(f"refs/heads/{self.target}", 123)) as verify:
            result = self._sync()
        verify.assert_called_once_with(
            unittest.mock.ANY, self.authority, str(self.authority),
            f"refs/heads/{self.target}", before, moved,
        )
        self.assertEqual(gitops.ref_value(self.authority, f"refs/heads/{self.target}"), moved)
        self.assertEqual(result["updated"], [{"target": self.target, "old": before, "new": moved}])

    def test_sync_accepts_real_mirror_trunk_history_from_an_enrolled_baseline(self):
        from test_trunk_candidates import TrunkCandidateFlowTests
        from test_trunk_provenance import TrunkHistoricalProvenanceTests

        proof_case = TrunkHistoricalProvenanceTests("test_landed_mirror_trunk_edge_requires_confirmed_provider_journal_and_exact_proof")
        proof_case.setUp()
        self.addCleanup(proof_case.doCleanups)
        provider = proof_case.mirror.upstream
        local_authority = proof_case.mirror.root / "local-authority.git"
        gitops.init_mirror(local_authority)
        gitops.fetch(local_authority, provider, "+refs/heads/*:refs/heads/*")

        # Reuse the accepted immutable trunk promotion fixture while placing
        # its candidate repository and authority target in a separate local
        # bare repo from the provider named in the trusted policy.
        proof_case.mirror.upstream = local_authority
        original_context = TrunkCandidateFlowTests._context

        def context_with_local_authority_repository(case, lane_tips, **options):
            ctx = original_context(case, lane_tips, **options)
            with ctx.store.transaction() as connection:
                connection.execute("UPDATE batches SET mirror=? WHERE name='trunk-batch'", (str(local_authority),))
            return ctx

        with patch.object(TrunkCandidateFlowTests, "_context", side_effect=context_with_local_authority_repository):
            ctx, repository, _, _, _, _, candidate, _, _ = proof_case._create_landed(mode="mirror")

        self.assertEqual(repository, local_authority)
        ref = candidate["target"]
        with ctx.store.transaction() as connection:
            row = connection.execute("SELECT id,details FROM authority_journal WHERE operation='trunk-provider'").fetchone()
            details = json.loads(row["details"])
            details["providerUrl"] = str(provider)
            details["providerPhase"]["store"] = str(provider)
            connection.execute("UPDATE authority_journal SET details=? WHERE id=?", (json.dumps(details, sort_keys=True), row["id"]))
        provenance.set_active_baseline(
            ctx.store, local_authority, str(local_authority), ref, candidate["base"],
            expected_version=0, expected_record_id=None,
        )
        gitops.git(local_authority, "update-ref", ref, candidate["commit"], candidate["base"])
        gitops.git(local_authority, "push", str(provider), f"{candidate['commit']}:{ref}")

        manifest = ctx.directory / "starlings.toml"
        original_policy = manifest.read_text(encoding="utf-8")
        changed_policy = parse(original_policy)
        changed_policy["managed"]["target"] = "another/trunk"
        manifest.write_text(render(changed_policy), encoding="utf-8")
        mismatch = {}
        trusted = upstream.governing(ctx, local_authority, result=mismatch)
        self.assertEqual(trusted["managed"]["target"], "main")
        self.assertIn("different authority, managed topology or target refs", mismatch["note"])
        manifest.write_text(original_policy, encoding="utf-8")

        result = upstream.sync(ctx, str(local_authority))[1]
        self.assertEqual(result["state"], "synced")
        self.assertEqual(result["topology"], "trunk-only")
        self.assertEqual(result["target_head"], {"local": candidate["commit"], "upstream": candidate["commit"]})
        self.assertEqual(gitops.ref_value(local_authority, ref), candidate["commit"])

    def _test_pending_local_provider_phase_is_read_only_in_flight_evidence(self, state):
        self._sync()
        ref = f"refs/heads/{self.target}"
        old = gitops.ref_value(self.authority, ref)
        candidate = gitops.git(self.authority, "commit-tree", f"{old}^{{tree}}", "-p", old, "-m", "local landing").stdout.strip()
        self.assertTrue(gitops.update_ref(self.authority, ref, candidate, old, "fixture pending landing"))
        proof = b"fictional provider proof"
        url = str(self.upstream)
        with self._context() as ctx:
            upstream.journal(ctx, "trunk-provider", state, {
                "authority": str(self.authority), "targetRef": ref,
                "expectedProviderOld": old, "candidate": candidate,
                "operationId": "fixture-operation", "proofBytes": proof.hex(),
                "proofSha256": hashlib.sha256(proof).hexdigest(),
                "providerUrl": url, "refspec": f"{candidate}:{ref}",
                "localPhase": {"store": str(self.authority), "targetRef": ref, "old": old, "new": candidate, "confirmed": True},
                "providerPhase": {"store": url, "targetRef": ref, "old": old, "candidate": candidate},
            })
        result = self._sync()
        self.assertEqual(result["state"], "promotion-in-flight")
        self.assertEqual(result["in_flight"], candidate)
        self.assertEqual(gitops.ref_value(self.authority, ref), candidate)

    def test_pending_local_provider_intent_is_read_only_in_flight_evidence(self):
        self._test_pending_local_provider_phase_is_read_only_in_flight_evidence("intent")

    def test_ambiguous_local_provider_intent_is_read_only_in_flight_evidence(self):
        self._test_pending_local_provider_phase_is_read_only_in_flight_evidence("ambiguous")

    def test_publish_and_discard_do_not_rewrite_managed_trunk(self):
        self._sync()
        before = gitops.ref_value(self.authority, f"refs/heads/{self.target}")
        policy = parse((self.project / "starlings.toml").read_text())
        with self._context() as ctx, patch.object(upstream, "governing", return_value=policy):
            for operation in (upstream.publish, upstream.discard):
                with self.subTest(operation=operation.__name__), self.assertRaises(batches.Failure) as raised:
                    operation(ctx, str(self.authority))
                self.assertEqual(raised.exception.code, "unsupported")
        self.assertEqual(gitops.ref_value(self.authority, f"refs/heads/{self.target}"), before)
        refs = gitops.git(self.authority, "for-each-ref", "--format=%(refname)", "refs/heads").stdout.splitlines()
        self.assertEqual(refs, [f"refs/heads/{self.target}"])


if __name__ == "__main__":
    unittest.main()
