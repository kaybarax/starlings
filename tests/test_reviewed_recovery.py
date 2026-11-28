"""Reviewed MS1-18 recovery of one exact externally observed history edge."""

import json
import unittest
from pathlib import Path
from unittest.mock import patch

from fixtures import Fixture, Mirror, git
from starlings import audit, batches, provenance, upstream, promotion, runner, signer, verifier
from starlings.service import (
    AuthorityContext,
    AuthorityService,
    InProcessClient,
    ModeConfiguration,
    Request,
)


def cooperative_context(**kwargs):
    mode = ModeConfiguration.bootstrap({
        "deploymentMode": "cooperative",
        "modeGeneration": "1",
        "modeConfigurationDigest": "sha256:" + "a" * 64,
    })
    return AuthorityContext(mode, **kwargs)


class ReviewedHistoryGraphTests(unittest.TestCase):
    def test_ordinary_reviewed_and_publication_choices_share_a_bounded_walk(self):
        proof = provenance._HistoryProof(None, None, "authority", None)
        reviewed = {
            "head": [provenance._HistoryEdge("reviewed", "review-id")],
            "staged": [provenance._HistoryEdge("head", "cycle-id")],
        }

        def baseline(head, version):
            return {"record": {"id": f"baseline-{head}", "baseline_head": head}, "version": version}

        with (
            patch.object(provenance, "_external_transitions", side_effect=lambda _, a, r, h, limit: reviewed.get(h, [])),
            patch.object(proof, "stage_predecessor", side_effect=lambda _, head: {"head": "staged"}.get(head)),
            patch.object(proof, "publication_predecessor", side_effect=lambda _, head: {"head": "root", "reviewed": "root"}.get(head)),
        ):
            # Both ordinary publication and reviewed paths reach this root.
            ordinary = proof.history_path("refs/heads/dev", "head", baseline("root", 1))
            self.assertEqual(ordinary.depth, 1)
            self.assertEqual(ordinary.reviewed_ids(), [])
            external = proof.history_path("refs/heads/dev", "head", baseline("reviewed", 2))
            self.assertEqual(external.depth, 1)
            self.assertEqual(external.reviewed_ids(), ["review-id"])
            with self.assertRaises(provenance.ProvenanceError) as dead_end:
                proof.history_path("refs/heads/dev", "head", baseline("unrelated", 3))
            self.assertEqual(dead_end.exception.code, "provenance-unexplained")
            self.assertIn("no exact transition path", str(dead_end.exception))
            proof.remaining = 0
            with self.assertRaises(provenance.ProvenanceError) as bounded:
                proof.history_path("refs/heads/dev", "head", baseline("root", 4))
            self.assertIn("history bound", str(bounded.exception))


class ReviewedRecoveryMirrorTests(unittest.TestCase):
    def call(self, mirror, function, *args):
        with mirror.context() as ctx:
            try:
                result = function(ctx, *args)
            except batches.Failure as exc:
                self.fail(f"{function.__name__} failed: {exc.code}: {exc}")
        self.assertEqual(result[0], "ok", result[1])
        return result[1]

    def parked_upstream_mirror(self):
        mirror = Mirror()
        self.addCleanup(mirror.close)
        with mirror.context() as ctx:
            self.assertEqual(upstream.sync(ctx)[0], "ok")
        predecessor = mirror.head("dev", mirror.authority)
        target_ref = "refs/heads/dev"
        with mirror.context() as ctx:
            provenance.set_active_baseline(
                ctx.store, mirror.authority, str(mirror.authority), target_ref,
                predecessor, expected_version=0, expected_record_id=None,
            )
            baseline = provenance.get_active_baseline(ctx.store, str(mirror.authority), target_ref)
        accepted = mirror.commit({"oob.txt": "external\n"}, branch="dev")
        with mirror.context() as ctx:
            with self.assertRaises(batches.Failure):
                upstream.sync(ctx)
            park = provenance.active_park(ctx.store, str(mirror.authority), target_ref)
        context = mirror.context()
        self.addCleanup(context.close)
        client = InProcessClient(AuthorityService(context, cooperative_context(), mirror.authority))
        request = Request(
            "history.accept_out_of_band",
            {"parkId": park["park_id"], "acceptedHead": accepted,
             "sourceDirection": "upstream", "reviewReason": "Reviewed external change",
             "evidenceRefs": []},
            {"resourceVersion": baseline["version"], "expectedRef": target_ref,
             "expectedLocalObjectId": predecessor, "expectedOtherObjectId": accepted,
             "expectedBaselineRecordId": baseline["record"]["id"],
             "expectedParkExpectedHead": predecessor, "expectedParkObservedHead": accepted},
            "reviewed-helper-idempotency-001",
        )
        return mirror, context, client, request, park, baseline, predecessor, accepted

    def select_baseline(self, mirror, context, client, target_ref, head, request_key):
        authority = str(mirror.authority)
        previous = provenance.get_active_baseline(context.store, authority, target_ref)
        response = client.call(Request(
            "provenance.baseline.set",
            {"targetRef": target_ref, "reason": "Reviewed explicit baseline selection"},
            {"resourceVersion": previous["version"], "expectedRef": target_ref,
             "expectedObjectId": head, "expectedBaselineRecordId": previous["record"]["id"]},
            request_key,
        ))
        self.assertTrue(response.ok, response.error)
        return provenance.get_active_baseline(context.store, authority, target_ref)

    def accept_repeated_endpoint(self, mirror, context, client, target_ref, previous_id, head, accepted):
        authority = str(mirror.authority)
        baseline = self.select_baseline(mirror, context, client, target_ref, head, f"repeat-baseline-{target_ref}")
        with mirror.context() as ctx:
            with self.assertRaises(batches.Failure) as failure:
                upstream.sync(ctx)
            self.assertEqual(failure.exception.code, "provenance-unexplained")
            park = provenance.active_park(ctx.store, authority, target_ref)
        self.assertNotEqual(park["park_id"], previous_id)
        self.assertEqual((park["expected_head"], park["observed_head"]), (head, accepted))
        response = client.call(Request(
            "history.accept_out_of_band",
            {"parkId": park["park_id"], "acceptedHead": accepted, "sourceDirection": "upstream",
             "reviewReason": "Reviewed the same endpoint under a new baseline", "evidenceRefs": []},
            {"resourceVersion": baseline["version"], "expectedRef": target_ref,
             "expectedLocalObjectId": head, "expectedOtherObjectId": accepted,
             "expectedBaselineRecordId": baseline["record"]["id"],
             "expectedParkExpectedHead": head, "expectedParkObservedHead": accepted},
            f"repeat-review-{target_ref}",
        ))
        self.assertTrue(response.ok, response.error)
        return baseline, response.data["record"]["id"]

    def test_repeated_staging_endpoint_uses_the_selected_baseline_including_restored_root(self):
        mirror, context, client, request, park, baseline_a, root, accepted = self.parked_upstream_mirror()
        target_ref = "refs/heads/dev"
        authority = str(mirror.authority)
        first = client.call(request)
        self.assertTrue(first.ok, first.error)
        first_id = first.data["record"]["id"]
        self.call(mirror, upstream.sync)
        self.call(mirror, batches.prepare, "repeat-stage", ["ledger"], authority)
        assigned = self.call(mirror, batches.assign, "repeat-stage", "change", "ledger", "worker-a", [])
        worktree = Path(assigned["worktree"])
        (worktree / "ledger.txt").write_text("total = 7\n")
        git(worktree, "add", "ledger.txt")
        git(worktree, "commit", "--quiet", "-m", "stage after first reviewed incident")
        tip = git(worktree, "rev-parse", "HEAD")
        self.call(mirror, batches.handoff, "repeat-stage", "change", tip, "review:repeated-endpoint", [])
        self.call(mirror, batches.assemble, "repeat-stage", "ledger")
        self.call(mirror, batches.freeze, "repeat-stage", "ledger")
        staged = self.call(mirror, batches.stage, "repeat-stage", ["ledger"])["staging_head"]

        def verify(head, ref=target_ref):
            return provenance.verify_staged_history(
                context.store, mirror.authority, authority, ref, head, required=True, ctx=context,
            )

        self.assertEqual(verify(staged)["transitions"], 2)
        baseline_b, second_id = self.accept_repeated_endpoint(
            mirror, context, client, target_ref, park["park_id"], staged, accepted,
        )
        self.assertNotEqual(first_id, second_id)
        self.assertEqual(verify(accepted)["baseline"], baseline_b)
        self.assertEqual(verify(accepted)["reviewedExternalTransitions"], [second_id])
        self.assertEqual(verify(accepted)["transitions"], 1)
        self.assertEqual(mirror.head("dev", mirror.authority), staged)

        # Restore the old ref in the fixture, then reselect it through the
        # service. The newer reviewed edge now forms a cycle with the stage.
        git(mirror.authority, "update-ref", target_ref, root, staged)
        restored = self.select_baseline(mirror, context, client, target_ref, root, "repeat-stage-restore-root")
        self.assertEqual(restored["record"], baseline_a["record"])
        self.assertEqual(restored["version"], baseline_b["version"] + 1)
        self.assertEqual(verify(accepted)["reviewedExternalTransitions"], [first_id])
        self.assertEqual(verify(staged)["reviewedExternalTransitions"], [first_id])
        self.assertEqual(verify(staged)["transitions"], 2)
        self.assertEqual(context.store.connection.execute(
            "SELECT COUNT(*) FROM provenance_park_resolutions WHERE accepted_head=?", (accepted,),
        ).fetchone()[0], 2)

        other_ref = "refs/heads/other"
        git(mirror.authority, "update-ref", other_ref, root)
        provenance.set_active_baseline(
            context.store, mirror.authority, authority, other_ref, root,
            expected_version=0, expected_record_id=None,
        )
        with self.assertRaises(provenance.ProvenanceError) as unexplained:
            verify(accepted, other_ref)
        self.assertEqual(unexplained.exception.code, "provenance-unexplained")

        other_authority = "other-authority"
        provenance.set_active_baseline(
            context.store, mirror.authority, other_authority, target_ref, root,
            expected_version=0, expected_record_id=None,
        )
        with self.assertRaises(provenance.ProvenanceError) as unexplained:
            provenance.verify_staged_history(
                context.store, mirror.authority, other_authority, target_ref, accepted, required=True, ctx=context,
            )
        self.assertEqual(unexplained.exception.code, "provenance-unexplained")

    def test_external_upstream_edge_is_reviewed_then_ordinary_sync_ff_reconciles_it(self):
        mirror = Mirror()
        self.addCleanup(mirror.close)
        with mirror.context() as ctx:
            initial = upstream.sync(ctx)
        self.assertEqual(initial[0], "ok", initial[1])
        initial = initial[1]
        self.assertEqual(initial["state"], "synced")
        predecessor = mirror.head("dev", mirror.authority)
        target_ref = "refs/heads/dev"
        with mirror.context() as ctx:
            provenance.set_active_baseline(
                ctx.store, mirror.authority, str(mirror.authority), target_ref,
                predecessor, expected_version=0, expected_record_id=None,
            )
            baseline = provenance.get_active_baseline(ctx.store, str(mirror.authority), target_ref)

        accepted_endpoint = mirror.commit({"out-of-band.txt": "external\n"}, branch="dev")
        with mirror.context() as ctx:
            with self.assertRaises(batches.Failure) as parked:
                upstream.sync(ctx)
            self.assertEqual(parked.exception.code, "provenance-unexplained")
            park = provenance.active_park(ctx.store, str(mirror.authority), target_ref)
            self.assertEqual((park["expected_head"], park["observed_head"]), (predecessor, accepted_endpoint))
            self.assertEqual(mirror.head("dev", mirror.authority), predecessor)

        context = mirror.context()
        self.addCleanup(context.close)
        client = InProcessClient(AuthorityService(context, cooperative_context(), mirror.authority))
        before = {
            table: context.store.connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            for table in ("provenance_baselines", "staged_candidate_provenance", "release_candidates", "receipts", "promotions")
        }
        request = Request(
            "history.accept_out_of_band",
            {
                "parkId": park["park_id"],
                "acceptedHead": accepted_endpoint,
                "sourceDirection": "upstream",
                "reviewReason": "Reviewed upstream merge and verified the external change",
                "evidenceRefs": [],
            },
            {
                "resourceVersion": baseline["version"],
                "expectedRef": target_ref,
                "expectedLocalObjectId": predecessor,
                "expectedOtherObjectId": accepted_endpoint,
                "expectedBaselineRecordId": baseline["record"]["id"],
                "expectedParkExpectedHead": predecessor,
                "expectedParkObservedHead": accepted_endpoint,
            },
            "reviewed-upstream-edge-0001",
        )
        resolved = client.call(request)
        self.assertTrue(resolved.ok, resolved.error)
        self.assertEqual(resolved.data["authorityResult"], "not_enforced_cooperative")
        self.assertEqual(resolved.data["remoteFreshness"], "retained_park_snapshot_only")
        self.assertEqual(mirror.head("dev", mirror.authority), predecessor)
        self.assertIsNone(provenance.active_park(context.store, str(mirror.authority), target_ref))
        after = {
            table: context.store.connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            for table in before
        }
        self.assertEqual(after, before)
        self.assertEqual(context.store.connection.execute("SELECT COUNT(*) FROM provenance_park_resolutions").fetchone()[0], 1)
        event = json.loads(context.store.connection.execute(
            "SELECT record FROM audit_events WHERE event='provenance-park-resolution'"
        ).fetchone()[0])
        self.assertEqual(event["authorityEvaluations"][0]["result"], "not_enforced_cooperative")
        self.assertEqual(event["parkId"], park["park_id"])

        verified = provenance.verify_staged_history(
            context.store, mirror.authority, str(mirror.authority), target_ref,
            accepted_endpoint, required=True,
        )
        self.assertEqual(verified["status"], "verified")
        self.assertEqual(verified["reviewedExternalTransitions"], [resolved.data["record"]["id"]])
        reread = client.call(request)
        self.assertTrue(reread.ok, reread.error)
        changed = client.call(Request(
            request.method, {**request.arguments, "reviewReason": "changed"}, request.expected,
            request.idempotency_key,
        ))
        self.assertFalse(changed.ok)
        self.assertEqual(changed.error.code, "idempotency_conflict")

        with mirror.context() as ctx:
            synced = upstream.sync(ctx)
        self.assertEqual(synced[0], "ok", synced[1])
        synced = synced[1]
        self.assertEqual(synced["state"], "synced")
        self.assertEqual(mirror.head("dev", mirror.authority), accepted_endpoint)
        self.assertIsNone(provenance.active_park(context.store, str(mirror.authority), target_ref))
        baseline_after = provenance.get_active_baseline(context.store, str(mirror.authority), target_ref)
        self.assertEqual(baseline_after, baseline)
        self.call(mirror, batches.prepare, "stage-after-reviewed-edge", ["ledger"], str(mirror.authority))
        assigned = self.call(mirror, batches.assign, "stage-after-reviewed-edge", "change", "ledger", "worker-a", [])
        worktree = Path(assigned["worktree"])
        (worktree / "ledger.txt").write_text("total = 7\n")
        git(worktree, "add", "ledger.txt")
        git(worktree, "commit", "--quiet", "-m", "stage after reviewed history")
        tip = git(worktree, "rev-parse", "HEAD")
        self.call(mirror, batches.handoff, "stage-after-reviewed-edge", "change", tip, "review:after-reviewed-edge", [])
        self.call(mirror, batches.assemble, "stage-after-reviewed-edge", "ledger")
        self.call(mirror, batches.freeze, "stage-after-reviewed-edge", "ledger")
        staged = self.call(mirror, batches.stage, "stage-after-reviewed-edge", ["ledger"])
        stage_history = provenance.verify_staged_history(
            context.store, mirror.authority, str(mirror.authority), target_ref,
            staged["staging_head"], required=True, ctx=context,
        )
        self.assertEqual(stage_history["status"], "verified")
        self.assertEqual(stage_history["reviewedExternalTransitions"], [resolved.data["record"]["id"]])

    def test_baseline_set_and_malformed_recovery_body_cannot_clear_a_park(self):
        mirror = Mirror()
        self.addCleanup(mirror.close)
        with mirror.context() as ctx:
            upstream.sync(ctx)
        predecessor = mirror.head("dev", mirror.authority)
        target_ref = "refs/heads/dev"
        with mirror.context() as ctx:
            provenance.set_active_baseline(
                ctx.store, mirror.authority, str(mirror.authority), target_ref,
                predecessor, expected_version=0, expected_record_id=None,
            )
            baseline = provenance.get_active_baseline(ctx.store, str(mirror.authority), target_ref)
        accepted_endpoint = mirror.commit({"external.txt": "external\n"}, branch="dev")
        with mirror.context() as ctx:
            with self.assertRaises(batches.Failure):
                upstream.sync(ctx)
        context = mirror.context()
        self.addCleanup(context.close)
        client = InProcessClient(AuthorityService(context, cooperative_context(), mirror.authority))
        baseline_change = Request(
            "provenance.baseline.set",
            {"targetRef": target_ref, "reason": "try to clear the incident"},
            {"resourceVersion": baseline["version"], "expectedRef": target_ref,
             "expectedObjectId": predecessor, "expectedBaselineRecordId": baseline["record"]["id"]},
            "baseline-cannot-clear-park-001",
        )
        refused = client.call(baseline_change)
        self.assertFalse(refused.ok)
        self.assertEqual(context.store.connection.execute("SELECT COUNT(*) FROM provenance_park_resolutions").fetchone()[0], 0)
        park = provenance.active_park(context.store, str(mirror.authority), target_ref)
        bad = Request(
            "history.accept_out_of_band",
            {"parkId": park["park_id"], "acceptedHead": accepted_endpoint,
             "sourceDirection": "upstream", "reviewReason": "ok", "evidenceRefs": [],
             "actorUid": 0},
            {"resourceVersion": baseline["version"], "expectedRef": target_ref,
             "expectedLocalObjectId": predecessor, "expectedOtherObjectId": accepted_endpoint,
             "expectedBaselineRecordId": baseline["record"]["id"],
             "expectedParkExpectedHead": predecessor, "expectedParkObservedHead": accepted_endpoint},
            "bad-review-body-fields-0001",
        )
        invalid = client.call(bad)
        self.assertFalse(invalid.ok)
        self.assertEqual(invalid.error.code, "invalid_request")
        self.assertEqual(provenance.active_park(context.store, str(mirror.authority), target_ref)["park_id"], park["park_id"])
        self.assertEqual(mirror.head("dev", mirror.authority), predecessor)

    def test_resolved_park_is_retained_and_later_incident_gets_a_new_park(self):
        mirror, context, client, request, park, _, _, accepted = self.parked_upstream_mirror()
        resolved = client.call(request)
        self.assertTrue(resolved.ok, resolved.error)
        with mirror.context() as ctx:
            self.assertEqual(upstream.sync(ctx)[0], "ok")
        newer = mirror.commit({"oob.txt": "later external incident\n"}, branch="dev")
        with mirror.context() as ctx:
            with self.assertRaises(batches.Failure):
                upstream.sync(ctx)
            second_park = provenance.active_park(ctx.store, str(mirror.authority), "refs/heads/dev")
        self.assertNotEqual(second_park["park_id"], park["park_id"])
        self.assertEqual((second_park["expected_head"], second_park["observed_head"]), (accepted, newer))
        self.assertEqual(context.store.connection.execute("SELECT COUNT(*) FROM provenance_parks WHERE target_ref='refs/heads/dev'").fetchone()[0], 2)
        self.assertEqual(context.store.connection.execute("SELECT COUNT(*) FROM provenance_park_resolutions WHERE target_ref='refs/heads/dev'").fetchone()[0], 1)

    def test_new_fetched_remote_endpoint_rejects_acceptance_of_stale_park_snapshot(self):
        mirror, context, client, request, park, _, predecessor, accepted = self.parked_upstream_mirror()
        newer = mirror.commit({"oob.txt": "newer external change\n"}, branch="dev")
        with mirror.context() as ctx:
            policy = upstream.governing(ctx, mirror.authority)
            heads = upstream.heads(mirror.authority, policy)
            upstream.fetch(mirror.authority, policy, heads)
        self.assertEqual(
            git(mirror.authority, "rev-parse", "refs/upstream/dev"), newer,
        )
        refused = client.call(request)
        self.assertFalse(refused.ok)
        self.assertEqual(refused.error.code, "stale_candidate")
        self.assertEqual(provenance.active_park(context.store, str(mirror.authority), "refs/heads/dev")["park_id"], park["park_id"])
        self.assertEqual(mirror.head("dev", mirror.authority), predecessor)
        self.assertEqual(context.store.connection.execute("SELECT COUNT(*) FROM provenance_park_resolutions").fetchone()[0], 0)

    def test_missing_audit_linkage_and_corrupt_resolution_fail_closed(self):
        mirror, context, client, request, park, _, predecessor, accepted_head = self.parked_upstream_mirror()
        resolved = client.call(request)
        self.assertTrue(resolved.ok, resolved.error)
        record = context.store.connection.execute(
            "SELECT * FROM provenance_park_resolutions WHERE park_id=?", (park["park_id"],)
        ).fetchone()
        event = context.store.connection.execute(
            "SELECT * FROM audit_events WHERE operation_id=? AND event='provenance-park-resolution'",
            (record["operation_id"],),
        ).fetchone()
        with context.store.transaction() as connection:
            connection.execute("DROP TRIGGER audit_events_no_delete")
            connection.execute("DELETE FROM audit_events WHERE id=?", (event["id"],))
            connection.execute("CREATE TRIGGER audit_events_no_delete BEFORE DELETE ON audit_events BEGIN SELECT RAISE(ABORT, 'audit events are append-only'); END")
        with self.assertRaises(provenance.ProvenanceError) as missing_audit:
            provenance.active_park(context.store, str(mirror.authority), "refs/heads/dev")
        self.assertEqual(missing_audit.exception.code, "provenance-corrupt")

        with context.store.transaction() as connection:
            connection.execute("DROP TRIGGER audit_events_no_update")
            connection.execute(
                "INSERT INTO audit_events(id, correlation_id, operation_id, event, record, created) VALUES (?, ?, ?, ?, ?, ?)",
                tuple(event),
            )
            connection.execute("CREATE TRIGGER audit_events_no_update BEFORE UPDATE ON audit_events BEGIN SELECT RAISE(ABORT, 'audit events are append-only'); END")
            connection.execute("DROP TRIGGER provenance_park_resolutions_no_update")
            connection.execute(
                "UPDATE provenance_park_resolutions SET predecessor_head=? WHERE park_id=?",
                ("0" * len(predecessor), park["park_id"]),
            )
            connection.execute("CREATE TRIGGER provenance_park_resolutions_no_update BEFORE UPDATE ON provenance_park_resolutions BEGIN SELECT RAISE(ABORT, 'provenance park resolutions are immutable'); END")
        with self.assertRaises(provenance.ProvenanceError) as corrupt_proof:
            provenance.verify_staged_history(
                context.store, mirror.authority, str(mirror.authority), "refs/heads/dev",
                accepted_head, required=True,
            )
        self.assertEqual(corrupt_proof.exception.code, "provenance-corrupt")

    def test_review_request_rejects_wrong_scope_control_text_and_oversized_references(self):
        mirror, context, client, request, park, _, _, accepted_head = self.parked_upstream_mirror()
        invalid_values = [
            ("wrong-source", {"sourceDirection": "coordinator"}, {}),
            ("control-review", {"reviewReason": "approved\x01override"}, {}),
            ("oversized-review", {"reviewReason": "r" * 1025}, {}),
            ("too-many-evidence", {"evidenceRefs": ["evidence:" + "a" * 64] * 33}, {}),
            ("bad-evidence-id", {"evidenceRefs": ["evidence:not-a-digest"]}, {}),
            ("spoofed-uid", {"actorUid": 0}, {}),
            ("wrong-target", {}, {"expectedRef": "refs/heads/main"}),
            ("wrong-park", {"parkId": "provenance-park:" + "f" * 64}, {}),
            ("wrong-endpoint", {"acceptedHead": "e" * len(accepted_head)}, {}),
            ("wrong-baseline-version", {}, {"resourceVersion": request.expected["resourceVersion"] + 1}),
        ]
        before_operations = context.store.connection.execute(
            "SELECT COUNT(*) FROM operations WHERE method='history.accept_out_of_band'"
        ).fetchone()[0]
        for index, (name, argument_changes, expected_changes) in enumerate(invalid_values):
            args = {**request.arguments, **argument_changes}
            expected = {**request.expected, **expected_changes}
            result = client.call(Request(
                request.method, args, expected, f"invalid-reviewed-request-{index:04d}"
            ))
            with self.subTest(name=name):
                self.assertFalse(result.ok)
                self.assertEqual(result.error.code, "invalid_request" if name not in {"wrong-target", "wrong-park", "wrong-baseline-version"} else "stale_candidate")
        self.assertEqual(context.store.connection.execute(
            "SELECT COUNT(*) FROM operations WHERE method='history.accept_out_of_band'"
        ).fetchone()[0], before_operations)
        self.assertEqual(context.store.connection.execute("SELECT COUNT(*) FROM provenance_park_resolutions").fetchone()[0], 0)
        self.assertEqual(provenance.active_park(context.store, str(mirror.authority), "refs/heads/dev")["park_id"], park["park_id"])

    def test_audit_failure_and_lease_expiry_leave_the_original_park_unresolved(self):
        mirror, context, client, request, park, _, predecessor, _ = self.parked_upstream_mirror()
        original_append = audit.append

        def fail_resolution(store, audit_context, event, **kwargs):
            if event == "provenance-park-resolution":
                raise audit.AuditFailure("simulated resolution audit failure", audit_context)
            return original_append(store, audit_context, event, **kwargs)

        with patch("starlings.service.audit.append", side_effect=fail_resolution):
            failed = client.call(request)
        self.assertFalse(failed.ok)
        self.assertEqual(context.store.connection.execute("SELECT COUNT(*) FROM provenance_park_resolutions").fetchone()[0], 0)
        self.assertEqual(provenance.active_park(context.store, str(mirror.authority), "refs/heads/dev")["park_id"], park["park_id"])
        self.assertEqual(mirror.head("dev", mirror.authority), predecessor)

        now = [1000.0]
        context.store.clock = lambda: now[0]
        check = context.store.check
        checks = []

        def expire_final_check(connection, lease):
            checks.append(lease["token"])
            check(connection, lease)
            if len(checks) == 1:
                now[0] = lease["expires"] + 0.001

        with patch.object(context.store, "check", side_effect=expire_final_check):
            expired = client.call(Request(
                request.method, request.arguments, request.expected,
                "reviewed-expired-lease-0001",
            ))
        self.assertFalse(expired.ok)
        self.assertEqual(expired.error.code, "stale_candidate")
        self.assertEqual(len(checks), 2)
        self.assertEqual(context.store.connection.execute("SELECT COUNT(*) FROM provenance_park_resolutions").fetchone()[0], 0)
        self.assertEqual(context.store.connection.execute("SELECT COUNT(*) FROM audit_events WHERE event='provenance-park-resolution'").fetchone()[0], 0)
        self.assertEqual(provenance.active_park(context.store, str(mirror.authority), "refs/heads/dev")["park_id"], park["park_id"])
        self.assertEqual(mirror.head("dev", mirror.authority), predecessor)

    def test_baseline_set_rechecks_park_after_preflight_under_target_lease(self):
        mirror = Mirror()
        self.addCleanup(mirror.close)
        with mirror.context() as ctx:
            upstream.sync(ctx)
        predecessor = mirror.head("dev", mirror.authority)
        target_ref = "refs/heads/dev"
        with mirror.context() as ctx:
            provenance.set_active_baseline(
                ctx.store, mirror.authority, str(mirror.authority), target_ref,
                predecessor, expected_version=0, expected_record_id=None,
            )
            baseline = provenance.get_active_baseline(ctx.store, str(mirror.authority), target_ref)
        accepted = mirror.commit({"oob.txt": "raced park\n"}, branch="dev")
        service_context = mirror.context()
        self.addCleanup(service_context.close)
        client = InProcessClient(AuthorityService(service_context, cooperative_context(), mirror.authority))
        request = Request(
            "provenance.baseline.set",
            {"targetRef": target_ref, "reason": "approved baseline move"},
            {"resourceVersion": baseline["version"], "expectedRef": target_ref,
             "expectedObjectId": predecessor, "expectedBaselineRecordId": baseline["record"]["id"]},
            "baseline-race-with-new-park-001",
        )
        original_acquire = service_context.store.acquire

        def acquire_after_sync_park(resource, owner, seconds):
            with mirror.context() as sync_context:
                result = upstream.sync(sync_context)
            self.assertEqual(result[0], "blocked")
            return original_acquire(resource, owner, seconds)

        with patch.object(service_context.store, "acquire", side_effect=acquire_after_sync_park):
            refused = client.call(request)
        self.assertFalse(refused.ok)
        active = provenance.get_active_baseline(service_context.store, str(mirror.authority), target_ref)
        self.assertEqual((active["record"]["id"], active["version"]), (baseline["record"]["id"], baseline["version"]))
        park = provenance.active_park(service_context.store, str(mirror.authority), target_ref)
        self.assertEqual((park["expected_head"], park["observed_head"]), (predecessor, accepted))
        self.assertEqual(service_context.store.connection.execute("SELECT COUNT(*) FROM provenance_park_resolutions").fetchone()[0], 0)

    def test_local_source_direction_accepts_only_while_fetched_other_endpoint_matches(self):
        mirror = Mirror()
        self.addCleanup(mirror.close)
        with mirror.context() as ctx:
            upstream.sync(ctx)
        predecessor = mirror.head("dev", mirror.authority)
        with mirror.context() as ctx:
            provenance.set_active_baseline(
                ctx.store, mirror.authority, str(mirror.authority), "refs/heads/dev",
                predecessor, expected_version=0, expected_record_id=None,
            )
        accepted = git(mirror.authority, "commit-tree", f"{predecessor}^{{tree}}", "-p", predecessor, "-m", "local unexplained endpoint")
        git(mirror.authority, "update-ref", "refs/heads/dev", accepted, predecessor)
        with mirror.context() as ctx:
            with self.assertRaises(batches.Failure):
                upstream.sync(ctx)
            park = provenance.active_park(ctx.store, str(mirror.authority), "refs/heads/dev")
            self.assertEqual((park["expected_head"], park["observed_head"]), (predecessor, accepted))
            baseline = provenance.get_active_baseline(ctx.store, str(mirror.authority), "refs/heads/dev")
        context = mirror.context()
        self.addCleanup(context.close)
        client = InProcessClient(AuthorityService(context, cooperative_context(), mirror.authority))
        request = Request(
            "history.accept_out_of_band",
            {"parkId": park["park_id"], "acceptedHead": accepted,
             "sourceDirection": "local", "reviewReason": "Reviewed local out-of-band commit",
             "evidenceRefs": []},
            {"resourceVersion": baseline["version"], "expectedRef": "refs/heads/dev",
             "expectedLocalObjectId": accepted, "expectedOtherObjectId": predecessor,
             "expectedBaselineRecordId": baseline["record"]["id"],
             "expectedParkExpectedHead": predecessor, "expectedParkObservedHead": accepted},
            "reviewed-local-source-0001",
        )
        resolved = client.call(request)
        self.assertTrue(resolved.ok, resolved.error)
        self.assertEqual(mirror.head("dev", mirror.authority), accepted)
        with mirror.context() as ctx:
            with self.assertRaises(batches.Failure) as failed_sync:
                upstream.sync(ctx)
        self.assertEqual(failed_sync.exception.code, "staging-ahead")
        self.assertEqual(mirror.head("dev", mirror.authority), accepted)
        self.assertEqual(mirror.head("dev"), predecessor)

    def test_local_bare_recovery_records_no_fabricated_remote_snapshot(self):
        fixture = Fixture()
        self.addCleanup(fixture.close)
        context = fixture.context()
        self.addCleanup(context.close)
        target_ref = "refs/heads/dev"
        predecessor = fixture.head("dev")
        baseline = provenance.set_active_baseline(
            context.store, fixture.authority, str(fixture.authority), target_ref,
            predecessor, expected_version=0, expected_record_id=None,
        )
        accepted_head = fixture.external_commit("dev", "ledger.txt", "total = 42\n")
        park = provenance.park(
            context.store, str(fixture.authority), target_ref,
            expected_head=predecessor, observed_head=accepted_head,
            baseline=baseline, reason="provenance-unexplained",
        )
        before_ref = git(fixture.authority, "rev-parse", target_ref)
        client = InProcessClient(AuthorityService(context, cooperative_context(), fixture.authority))
        response = client.call(Request(
            "history.accept_out_of_band",
            {"parkId": park["park_id"], "acceptedHead": accepted_head,
             "sourceDirection": "local", "reviewReason": "Reviewed local bare authority update",
             "evidenceRefs": []},
            {"resourceVersion": baseline["version"], "expectedRef": target_ref,
             "expectedLocalObjectId": accepted_head, "expectedOtherObjectId": predecessor,
             "expectedBaselineRecordId": baseline["record"]["id"],
             "expectedParkExpectedHead": predecessor, "expectedParkObservedHead": accepted_head},
            "reviewed-local-bare-0001",
        ))
        self.assertTrue(response.ok, response.error)
        self.assertEqual(response.data["remoteFreshness"], "not_applicable_no_upstream")
        self.assertEqual(git(fixture.authority, "rev-parse", target_ref), before_ref)
        baseline_after = provenance.get_active_baseline(context.store, str(fixture.authority), target_ref)
        self.assertEqual((baseline_after["record"]["id"], baseline_after["version"]), (baseline["record"]["id"], baseline["version"]))
        verified = provenance.verify_staged_history(
            context.store, fixture.authority, str(fixture.authority), target_ref,
            accepted_head, required=True,
        )
        self.assertEqual(verified["reviewedExternalTransitions"], [response.data["record"]["id"]])

    def test_diverged_external_endpoint_is_accepted_as_evidence_but_sync_preserves_both_refs(self):
        mirror = Mirror()
        self.addCleanup(mirror.close)
        with mirror.context() as ctx:
            upstream.sync(ctx)
        predecessor = mirror.head("dev", mirror.authority)
        with mirror.context() as ctx:
            provenance.set_active_baseline(
                ctx.store, mirror.authority, str(mirror.authority), "refs/heads/dev",
                predecessor, expected_version=0, expected_record_id=None,
            )
            baseline = provenance.get_active_baseline(ctx.store, str(mirror.authority), "refs/heads/dev")
        unrelated = git(mirror.upstream, "commit-tree", f"{predecessor}^{{tree}}", "-m", "diverged upstream root")
        git(mirror.upstream, "update-ref", "refs/heads/dev", unrelated, mirror.head("dev"))
        with mirror.context() as ctx:
            with self.assertRaises(batches.Failure):
                upstream.sync(ctx)
            park = provenance.active_park(ctx.store, str(mirror.authority), "refs/heads/dev")
        context = mirror.context()
        self.addCleanup(context.close)
        client = InProcessClient(AuthorityService(context, cooperative_context(), mirror.authority))
        accepted = client.call(Request(
            "history.accept_out_of_band",
            {"parkId": park["park_id"], "acceptedHead": unrelated,
             "sourceDirection": "upstream", "reviewReason": "Reviewed divergent upstream history",
             "evidenceRefs": []},
            {"resourceVersion": baseline["version"], "expectedRef": "refs/heads/dev",
             "expectedLocalObjectId": predecessor, "expectedOtherObjectId": unrelated,
             "expectedBaselineRecordId": baseline["record"]["id"],
             "expectedParkExpectedHead": predecessor, "expectedParkObservedHead": unrelated},
            "reviewed-diverged-endpoint-001",
        ))
        self.assertTrue(accepted.ok, accepted.error)
        with mirror.context() as ctx:
            with self.assertRaises(batches.Failure) as failed_sync:
                upstream.sync(ctx)
        self.assertEqual(failed_sync.exception.code, "staging-ahead")
        self.assertEqual(mirror.head("dev", mirror.authority), predecessor)
        self.assertEqual(mirror.head("dev"), unrelated)

    def test_release_external_endpoint_is_verified_then_supports_a_later_real_promotion(self):
        mirror = Mirror()
        self.addCleanup(mirror.close)
        with mirror.context() as ctx:
            self.assertEqual(upstream.sync(ctx)[0], "ok")
        predecessor = mirror.head("main", mirror.authority)
        with mirror.context() as ctx:
            provenance.set_active_baseline(
                ctx.store, mirror.authority, str(mirror.authority), "refs/heads/main",
                predecessor, expected_version=0, expected_record_id=None,
            )
            baseline = provenance.get_active_baseline(ctx.store, str(mirror.authority), "refs/heads/main")
            provenance.set_active_baseline(
                ctx.store, mirror.authority, str(mirror.authority), "refs/heads/dev",
                mirror.head("dev", mirror.authority), expected_version=0, expected_record_id=None,
            )
        accepted_head = mirror.commit({"release-oob.txt": "external release endpoint\n"}, branch="main")
        with mirror.context() as ctx:
            with self.assertRaises(batches.Failure):
                upstream.sync(ctx)
            park = provenance.active_park(ctx.store, str(mirror.authority), "refs/heads/main")
        context = mirror.context()
        self.addCleanup(context.close)
        client = InProcessClient(AuthorityService(context, cooperative_context(), mirror.authority))
        accepted = client.call(Request(
            "history.accept_out_of_band",
            {"parkId": park["park_id"], "acceptedHead": accepted_head,
             "sourceDirection": "upstream", "reviewReason": "Reviewed external release commit",
             "evidenceRefs": []},
            {"resourceVersion": baseline["version"], "expectedRef": "refs/heads/main",
             "expectedLocalObjectId": predecessor, "expectedOtherObjectId": accepted_head,
             "expectedBaselineRecordId": baseline["record"]["id"],
             "expectedParkExpectedHead": predecessor, "expectedParkObservedHead": accepted_head},
            "reviewed-release-source-0001",
        ))
        self.assertTrue(accepted.ok, accepted.error)
        release_history = provenance.verify_release_history(
            context, mirror.authority, str(mirror.authority), "refs/heads/main", accepted_head, required=True,
        )
        self.assertEqual(release_history["reviewedExternalTransitions"], [accepted.data["record"]["id"]])
        with mirror.context() as ctx:
            sync_result = upstream.sync(ctx)
        self.assertEqual(sync_result[0], "ok", sync_result[1])
        self.assertEqual(mirror.head("main", mirror.authority), accepted_head)

        self.call(mirror, verifier.trust, str(mirror.authority), mirror.head("dev", mirror.authority), "review:policy")
        with mirror.context() as ctx:
            signer.init(ctx.root)
        self.call(mirror, batches.prepare, "after-oob-stage", ["ledger"], str(mirror.authority))
        assigned = self.call(mirror, batches.assign, "after-oob-stage", "change", "ledger", "worker-a", [])
        worktree = Path(assigned["worktree"])
        (worktree / "ledger.txt").write_text("total = 2\n")
        git(worktree, "add", "ledger.txt")
        git(worktree, "commit", "--quiet", "-m", "stage after reviewed release endpoint")
        tip = git(worktree, "rev-parse", "HEAD")
        self.call(mirror, batches.handoff, "after-oob-stage", "change", tip, "review:after-oob", [])
        self.call(mirror, batches.assemble, "after-oob-stage", "ledger")
        self.call(mirror, batches.freeze, "after-oob-stage", "ledger")
        self.call(mirror, batches.stage, "after-oob-stage", ["ledger"])
        self.call(mirror, batches.prepare, "after-oob-release", ["release"], str(mirror.authority))
        plan = self.call(mirror, verifier.plan, "after-oob-release", "release")
        run = self.call(mirror, runner.run, plan["plan_id"])
        promoted = self.call(mirror, promotion.promote, plan["plan_id"], run["receipt_id"])
        self.assertEqual(promoted["promotion"]["old"], accepted_head)
        latest_history = provenance.verify_release_history(
            context, mirror.authority, str(mirror.authority), "refs/heads/main",
            promoted["promotion"]["new"], required=True,
        )
        self.assertIn(accepted.data["record"]["id"], latest_history["reviewedExternalTransitions"])

        release_ref = "refs/heads/main"
        latest = promoted["promotion"]["new"]
        _, repeated_id = self.accept_repeated_endpoint(
            mirror, context, client, release_ref, park["park_id"], latest, accepted_head,
        )
        repeated = provenance.verify_release_history(
            context, mirror.authority, str(mirror.authority), release_ref, accepted_head, required=True,
        )
        self.assertEqual(repeated["reviewedExternalTransitions"], [repeated_id])
        self.assertEqual(repeated["transitions"], 1)
        git(mirror.authority, "update-ref", release_ref, predecessor, latest)
        self.select_baseline(mirror, context, client, release_ref, predecessor, "repeat-release-restore-root")
        restored = provenance.verify_release_history(
            context, mirror.authority, str(mirror.authority), release_ref, latest, required=True,
        )
        self.assertEqual(restored["reviewedExternalTransitions"], [accepted.data["record"]["id"]])
        self.assertEqual(restored["transitions"], 2)

    def test_reviewed_recovery_predecessor_can_walk_prior_publish_staging_bridge(self):
        mirror = Mirror()
        self.addCleanup(mirror.close)
        with mirror.context() as ctx:
            self.assertEqual(upstream.sync(ctx)[0], "ok")
        predecessor = mirror.head("dev", mirror.authority)
        target_ref = "refs/heads/dev"
        with mirror.context() as ctx:
            provenance.set_active_baseline(
                ctx.store, mirror.authority, str(mirror.authority), target_ref,
                predecessor, expected_version=0, expected_record_id=None,
            )
        self.call(mirror, verifier.trust, str(mirror.authority), predecessor, "review:policy")
        with mirror.context() as ctx:
            signer.init(ctx.root)

        self.call(mirror, batches.prepare, "recovery-stage", ["ledger"], str(mirror.authority))
        assigned = self.call(mirror, batches.assign, "recovery-stage", "change", "ledger", "worker-a", [])
        worktree = Path(assigned["worktree"])
        (worktree / "ledger.txt").write_text("total = 1\n")
        git(worktree, "add", "ledger.txt")
        git(worktree, "commit", "--quiet", "-m", "stage before publication")
        tip = git(worktree, "rev-parse", "HEAD")
        self.call(mirror, batches.handoff, "recovery-stage", "change", tip, "review:recovery-stage", [])
        self.call(mirror, batches.assemble, "recovery-stage", "ledger")
        self.call(mirror, batches.freeze, "recovery-stage", "ledger")
        staged = self.call(mirror, batches.stage, "recovery-stage", ["ledger"])
        git(mirror.authority, "push", str(mirror.upstream), "refs/heads/dev:refs/heads/dev")
        self.call(mirror, upstream.sync)
        self.call(mirror, batches.prepare, "recovery-release", ["release"], str(mirror.authority))
        plan = self.call(mirror, verifier.plan, "recovery-release", "release")
        run = self.call(mirror, runner.run, plan["plan_id"])
        self.call(mirror, promotion.promote, plan["plan_id"], run["receipt_id"])
        self.call(mirror, upstream.publish, str(mirror.authority))
        published_predecessor = mirror.head("dev", mirror.authority)
        self.assertNotEqual(published_predecessor, staged["staging_head"])
        accepted_endpoint = mirror.commit({"oob.txt": "after publish\n"}, branch="dev")
        with mirror.context() as ctx:
            with self.assertRaises(batches.Failure):
                upstream.sync(ctx)
            park = provenance.active_park(ctx.store, str(mirror.authority), target_ref)
            baseline = provenance.get_active_baseline(ctx.store, str(mirror.authority), target_ref)
        service_context = mirror.context()
        self.addCleanup(service_context.close)
        client = InProcessClient(AuthorityService(service_context, cooperative_context(), mirror.authority))
        request = Request(
            "history.accept_out_of_band",
            {"parkId": park["park_id"], "acceptedHead": accepted_endpoint,
             "sourceDirection": "upstream", "reviewReason": "Reviewed commit after recorded publication",
             "evidenceRefs": []},
            {"resourceVersion": baseline["version"], "expectedRef": target_ref,
             "expectedLocalObjectId": published_predecessor, "expectedOtherObjectId": accepted_endpoint,
             "expectedBaselineRecordId": baseline["record"]["id"],
             "expectedParkExpectedHead": published_predecessor,
             "expectedParkObservedHead": accepted_endpoint},
            "reviewed-after-publication-0001",
        )
        accepted = client.call(request)
        self.assertTrue(accepted.ok, accepted.error)
        verified = provenance.verify_staged_history(
            service_context.store, mirror.authority, str(mirror.authority), target_ref,
            accepted_endpoint, required=True, ctx=service_context,
        )
        self.assertEqual(verified["status"], "verified")
        self.assertEqual(verified["reviewedExternalTransitions"], [accepted.data["record"]["id"]])
        with mirror.context() as ctx:
            synced = upstream.sync(ctx)
        self.assertEqual(synced[0], "ok", synced[1])
        self.assertEqual(mirror.head("dev", mirror.authority), accepted_endpoint)


if __name__ == "__main__":
    unittest.main()
