"""Reviewed MS1-18 recovery of one exact externally observed history edge."""

import json
import unittest

from fixtures import Mirror
from starlings import batches, provenance, upstream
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


class ReviewedRecoveryMirrorTests(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
