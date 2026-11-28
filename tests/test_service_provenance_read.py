"""Read-only typed construction for protected provenance request fences."""

import unittest
from unittest.mock import patch

from fixtures import Fixture, Mirror, git
from starlings import batches, gitops, provenance, upstream
from starlings.contracts import ProvenanceFenceQuery
from starlings.service import (
    AuthorityContext, AuthorityService, InProcessClient, ModeConfiguration, Request,
)


def cooperative_context():
    mode = ModeConfiguration.bootstrap({
        "deploymentMode": "cooperative", "modeGeneration": "1",
        "modeConfigurationDigest": "sha256:" + "a" * 64,
    })
    return AuthorityContext(mode)


class ProvenanceReadPortTests(unittest.TestCase):
    def client(self, context, authority):
        return InProcessClient(AuthorityService(context, cooperative_context(), authority))

    def query(self, target, purpose, **selectors):
        return Request("provenance.fence.get", {
            "targetRef": target, "purpose": purpose, **selectors,
        })

    def test_baseline_absent_active_and_write_vector_are_exact_and_read_only(self):
        fixture = Fixture()
        self.addCleanup(fixture.close)
        context = fixture.context()
        self.addCleanup(context.close)
        client = self.client(context, fixture.authority)
        target = "refs/heads/dev"
        head = fixture.head("dev")
        refs_before = git(fixture.authority, "show-ref")
        config_before = (fixture.project / "starlings.toml").read_bytes()
        counts_before = tuple(context.store.connection.execute(
            f"SELECT COUNT(*) FROM {table}"
        ).fetchone()[0] for table in ("operations", "audit_events", "leases", "provenance_baselines", "provenance_parks"))

        absent = client.call(self.query(target, "baseline"))
        self.assertTrue(absent.ok, absent.error)
        self.assertEqual(absent.data["expected"], {
            "resourceVersion": 0, "expectedRef": target, "expectedObjectId": head,
            "expectedBaselineRecordId": None,
        })
        self.assertEqual(refs_before, git(fixture.authority, "show-ref"))
        self.assertEqual(config_before, (fixture.project / "starlings.toml").read_bytes())
        self.assertEqual(counts_before, tuple(context.store.connection.execute(
            f"SELECT COUNT(*) FROM {table}"
        ).fetchone()[0] for table in ("operations", "audit_events", "leases", "provenance_baselines", "provenance_parks")))

        mutation = client.call(Request(
            "provenance.baseline.set",
            {"targetRef": target, "reason": "approved initial anchor"},
            absent.data["expected"], "baseline-read-port-0001",
        ))
        self.assertTrue(mutation.ok, mutation.error)
        active = client.call(self.query(target, "baseline"))
        self.assertTrue(active.ok, active.error)
        self.assertEqual(active.data["expected"]["resourceVersion"], 1)
        self.assertEqual(active.data["expected"]["expectedBaselineRecordId"], mutation.data["record"]["id"])

    def test_history_upstream_vector_accepts_exact_real_park_and_stale_heads_fail(self):
        mirror = Mirror()
        self.addCleanup(mirror.close)
        context = mirror.context()
        self.addCleanup(context.close)
        client = self.client(context, mirror.authority)
        target = "refs/heads/dev"
        self.assertEqual(upstream.sync(context)[0], "ok")
        predecessor = gitops.ref_value(mirror.authority, target)
        provenance.set_active_baseline(
            context.store, mirror.authority, str(mirror.authority), target, predecessor,
            expected_version=0, expected_record_id=None,
        )
        observed = mirror.commit({"external.txt": "upstream change\n"})
        setup_context = mirror.context()
        self.addCleanup(setup_context.close)
        with self.assertRaises(batches.Failure):
            upstream.sync(setup_context)
        park = provenance.active_park(setup_context.store, str(mirror.authority), target)
        self.assertEqual((park["expected_head"], park["observed_head"]), (predecessor, observed))

        read = client.call(self.query(target, "history", parkId=park["park_id"], sourceDirection="upstream"))
        self.assertTrue(read.ok, read.error)
        self.assertEqual(read.data["arguments"], {
            "parkId": park["park_id"], "acceptedHead": observed, "sourceDirection": "upstream",
        })
        expected = read.data["expected"]
        self.assertEqual((expected["expectedLocalObjectId"], expected["expectedOtherObjectId"]), (predecessor, observed))
        accepted = client.call(Request(
            "history.accept_out_of_band",
            {**read.data["arguments"], "reviewReason": "Reviewed exact upstream transition", "evidenceRefs": []},
            expected, "mirror-history-read-port-0001",
        ))
        self.assertTrue(accepted.ok, accepted.error)

        # The same park selector becomes stale when local state no longer has
        # the expected endpoint; the read does not invent the old vector.
        stale_park = provenance.park(
            context.store, str(mirror.authority), target,
            expected_head=predecessor, observed_head=observed,
            baseline=provenance.get_active_baseline(context.store, str(mirror.authority), target),
            reason="stale-read test",
        )
        git(mirror.authority, "update-ref", target, observed)
        stale = client.call(self.query(target, "history", parkId=stale_park["park_id"], sourceDirection="upstream"))
        self.assertFalse(stale.ok)
        self.assertEqual(stale.error.code, "stale_candidate")

    def test_history_local_vector_accepts_real_local_head_without_read_side_effects(self):
        fixture = Fixture()
        self.addCleanup(fixture.close)
        context = fixture.context()
        self.addCleanup(context.close)
        client = self.client(context, fixture.authority)
        target = "refs/heads/dev"
        baseline_read = client.call(self.query(target, "baseline"))
        baseline_write = client.call(Request(
            "provenance.baseline.set",
            {"targetRef": target, "reason": "approved initial anchor"},
            baseline_read.data["expected"], "local-baseline-read-port-0001",
        ))
        self.assertTrue(baseline_write.ok, baseline_write.error)
        expected_head = baseline_write.data["record"]["baseline_head"]
        observed_head = fixture.external_commit("dev", "ledger.txt", "local change\n")
        park = provenance.park(
            context.store, str(fixture.authority), target,
            expected_head=expected_head, observed_head=observed_head,
            baseline=provenance.get_active_baseline(context.store, str(fixture.authority), target),
            reason="unexplained local change",
        )
        refs_before = git(fixture.authority, "show-ref")
        counts_before = tuple(context.store.connection.execute(
            f"SELECT COUNT(*) FROM {table}"
        ).fetchone()[0] for table in ("operations", "audit_events", "leases", "provenance_park_resolutions"))
        read = client.call(self.query(target, "history", parkId=park["park_id"], sourceDirection="local"))
        self.assertTrue(read.ok, read.error)
        self.assertEqual(read.data["expected"]["expectedLocalObjectId"], observed_head)
        self.assertEqual(read.data["expected"]["expectedOtherObjectId"], expected_head)
        self.assertEqual(refs_before, git(fixture.authority, "show-ref"))
        self.assertEqual(counts_before, tuple(context.store.connection.execute(
            f"SELECT COUNT(*) FROM {table}"
        ).fetchone()[0] for table in ("operations", "audit_events", "leases", "provenance_park_resolutions")))
        accepted = client.call(Request(
            "history.accept_out_of_band",
            {**read.data["arguments"], "reviewReason": "Reviewed exact local transition", "evidenceRefs": []},
            read.data["expected"], "local-history-read-port-0001",
        ))
        self.assertTrue(accepted.ok, accepted.error)

    def test_rejects_bad_shapes_foreign_park_and_preserves_outer_transaction(self):
        fixture = Fixture()
        self.addCleanup(fixture.close)
        context = fixture.context()
        self.addCleanup(context.close)
        client = self.client(context, fixture.authority)
        target = "refs/heads/dev"
        for args in (
            {"targetRef": target, "purpose": "history", "parkId": "bad", "sourceDirection": "local"},
            {"targetRef": target, "purpose": "history", "parkId": "provenance-park:" + "a" * 64, "sourceDirection": "other"},
            {"targetRef": "refs/heads/../escape", "purpose": "baseline"},
            {"targetRef": target, "purpose": "baseline", "unexpected": True},
        ):
            result = client.call(Request("provenance.fence.get", args))
            self.assertFalse(result.ok)
            self.assertEqual(result.error.code, "invalid_request")
        unknown = client.call(self.query(target, "history", parkId="provenance-park:" + "b" * 64, sourceDirection="local"))
        self.assertFalse(unknown.ok)
        self.assertEqual(unknown.error.code, "invalid_request")
        foreign_park = provenance.park(
            context.store, str(fixture.authority), "refs/heads/main",
            expected_head=fixture.head("main"), observed_head=fixture.head("main"),
            baseline=None, reason="foreign selector fixture",
        )
        foreign = client.call(self.query(target, "history", parkId=foreign_park["park_id"], sourceDirection="local"))
        self.assertFalse(foreign.ok)
        self.assertEqual(foreign.error.code, "invalid_request")

        connection = context.store.connection
        connection.execute("BEGIN IMMEDIATE")
        try:
            result = client.call(self.query(target, "baseline"))
            self.assertTrue(result.ok, result.error)
            self.assertTrue(connection.in_transaction)
        finally:
            connection.rollback()

    def test_baseline_database_fields_share_the_read_snapshot_during_concurrent_update(self):
        fixture = Fixture()
        self.addCleanup(fixture.close)
        context = fixture.context()
        self.addCleanup(context.close)
        writer = fixture.context()
        self.addCleanup(writer.close)
        client = self.client(context, fixture.authority)
        target = "refs/heads/dev"
        first = client.call(self.query(target, "baseline"))
        selected = client.call(Request(
            "provenance.baseline.set", {"targetRef": target, "reason": "first anchor"},
            first.data["expected"], "snapshot-baseline-first-0001",
        ))
        self.assertTrue(selected.ok, selected.error)
        next_head = fixture.external_commit("dev", "ledger.txt", "second anchor\n")
        original_ref_value = gitops.ref_value
        inserted = False

        def concurrent_update(repository, ref):
            nonlocal inserted
            if not inserted:
                inserted = True
                provenance.set_active_baseline(
                    writer.store, fixture.authority, str(fixture.authority), target, next_head,
                    expected_version=1, expected_record_id=selected.data["record"]["id"],
                )
            return original_ref_value(repository, ref)

        with patch("starlings.service_provenance_read.gitops.ref_value", side_effect=concurrent_update):
            snapshot = client.call(self.query(target, "baseline"))
        self.assertTrue(snapshot.ok, snapshot.error)
        self.assertTrue(inserted)
        self.assertEqual(snapshot.data["expected"]["resourceVersion"], 1)
        self.assertEqual(snapshot.data["expected"]["expectedBaselineRecordId"], selected.data["record"]["id"])
        current = provenance.get_active_baseline(context.store, str(fixture.authority), target)
        self.assertEqual(current["version"], 2)

    def test_query_contract_rejects_open_or_mistyped_selectors(self):
        with self.assertRaises(ValueError):
            ProvenanceFenceQuery("refs/heads/dev", "history", source_direction="local")
        with self.assertRaises(ValueError):
            ProvenanceFenceQuery("refs/heads/dev", "baseline", park_id="provenance-park:" + "a" * 64)
        query = ProvenanceFenceQuery("refs/heads/dev", "history", "provenance-park:" + "a" * 64, "upstream")
        self.assertEqual(query.to_arguments(), {
            "targetRef": "refs/heads/dev", "purpose": "history",
            "parkId": "provenance-park:" + "a" * 64, "sourceDirection": "upstream",
        })


if __name__ == "__main__":
    unittest.main()
