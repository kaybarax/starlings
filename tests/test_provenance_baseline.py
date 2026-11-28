import json
import unittest
from unittest.mock import patch

from fixtures import Fixture
from starlings import audit, provenance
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


class ProvenanceBaselineServiceTests(unittest.TestCase):
    def setUp(self):
        self.fixture = Fixture()
        self.addCleanup(self.fixture.close)
        self.context = self.fixture.context()
        self.addCleanup(self.context.close)
        self.service = AuthorityService(
            self.context, cooperative_context(), self.fixture.authority,
        )
        self.client = InProcessClient(self.service)

    def request(self, head, *, version=0, record_id=None, key="baseline-request-0001"):
        return Request(
            "provenance.baseline.set",
            {"targetRef": "refs/heads/dev", "reason": "approved initial anchor"},
            {
                "resourceVersion": version,
                "expectedRef": "refs/heads/dev",
                "expectedObjectId": head,
                "expectedBaselineRecordId": record_id,
            },
            key,
        )

    def test_capability_and_accepted_cooperative_path_are_audited_record_only(self):
        capabilities = self.client.call(Request("capabilities.get"))
        self.assertIn("provenance.baseline.set", capabilities.data["supportedMethods"])
        head = self.fixture.head("dev")

        result = self.client.call(self.request(head))

        self.assertTrue(result.ok, result.error)
        self.assertEqual(result.data["authorityResult"], "not_enforced_cooperative")
        self.assertEqual(result.data["version"], 1)
        self.assertTrue(result.data["changed"])
        active = provenance.get_active_baseline(
            self.context.store, str(self.fixture.authority), "refs/heads/dev",
        )
        self.assertEqual(active["record"]["baseline_head"], head)
        events = [
            json.loads(row[0]) for row in self.context.store.connection.execute(
                "SELECT record FROM audit_events WHERE event='provenance-baseline'"
            )
        ]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["authorityEvaluations"][0]["requiredAuthority"], "uid-0")
        self.assertEqual(events[0]["authorityEvaluations"][0]["result"], "not_enforced_cooperative")
        self.assertEqual(events[0]["authorityEvaluations"][0]["identitySource"], "cooperative-local-owner")
        self.assertNotIn("uid", events[0])

        replay = self.client.call(self.request(head))
        self.assertTrue(replay.ok, replay.error)
        self.assertEqual(replay.data["version"], 1)
        same_selection = self.client.call(self.request(
            head, version=1, record_id=active["record"]["id"],
            key="baseline-request-0002",
        ))
        self.assertTrue(same_selection.ok, same_selection.error)
        self.assertFalse(same_selection.data["changed"])
        self.assertEqual(same_selection.data["version"], 1)

    def test_refusal_without_local_state_owner_records_denial_and_writes_nothing(self):
        denied_service = AuthorityService(
            self.context,
            cooperative_context(roles=frozenset({"uid-0", "root"}), local_state_owner=False),
            self.fixture.authority,
        )
        result = denied_service.call(self.request(self.fixture.head("dev"), key="baseline-denied-0001"))

        self.assertFalse(result.ok)
        self.assertEqual(result.error.code, "policy_denied")
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM provenance_baselines").fetchone()[0], 0)
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM provenance_active_baselines").fetchone()[0], 0)
        denied = next(
            json.loads(row[0]) for row in self.context.store.connection.execute(
                "SELECT record FROM audit_events WHERE event='intent' ORDER BY created DESC"
            )
            if json.loads(row[0])["method"] == "provenance.baseline.set"
        )
        self.assertEqual(denied["authorityEvaluations"][0]["result"], "not_enforced_cooperative")
        self.assertNotIn("uid", denied)

    def test_compare_and_swap_change_preserves_history_and_rejects_stale_fence(self):
        first_head = self.fixture.head("dev")
        first = self.client.call(self.request(first_head))
        self.assertTrue(first.ok, first.error)
        first_id = first.data["record"]["id"]

        second_head = self.fixture.external_commit("dev", "ledger.txt", "new approved anchor\n")
        second = self.client.call(self.request(
            second_head, version=1, record_id=first_id, key="baseline-request-0002",
        ))

        self.assertTrue(second.ok, second.error)
        self.assertEqual(second.data["version"], 2)
        self.assertEqual(second.data["record"]["baseline_head"], second_head)
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM provenance_baselines").fetchone()[0], 2)
        stale_pointer = self.client.call(self.request(
            second_head, key="baseline-stale-pointer-1",
        ))
        self.assertFalse(stale_pointer.ok)
        self.assertEqual(stale_pointer.error.code, "stale_candidate")
        stale = self.client.call(self.request(
            first_head, version=1, record_id=first_id, key="baseline-request-0003",
        ))
        self.assertFalse(stale.ok)
        self.assertEqual(stale.error.code, "stale_candidate")
        active = provenance.get_active_baseline(
            self.context.store, str(self.fixture.authority), "refs/heads/dev",
        )
        self.assertEqual(active["version"], 2)
        self.assertEqual(active["record"]["id"], second.data["record"]["id"])

    def test_baseline_and_selection_roll_back_if_audit_record_cannot_be_written(self):
        head = self.fixture.head("dev")
        original_append = audit.append

        def fail_selection(store, context, event, **kwargs):
            if event == "provenance-baseline":
                raise audit.AuditFailure("simulated audit storage failure", context)
            return original_append(store, context, event, **kwargs)

        with patch("starlings.service.audit.append", side_effect=fail_selection):
            result = self.client.call(self.request(head, key="baseline-audit-failure-1"))

        self.assertFalse(result.ok)
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM provenance_baselines").fetchone()[0], 0)
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM provenance_active_baselines").fetchone()[0], 0)

    def test_target_lease_contention_refuses_selection(self):
        head = self.fixture.head("dev")
        lease = self.context.store.acquire(
            f"target:{self.fixture.authority}:refs/heads/dev", "stage-owner", 600,
        )
        try:
            result = self.client.call(self.request(head, key="baseline-lease-held-0001"))
        finally:
            self.context.store.release(lease)

        self.assertFalse(result.ok)
        self.assertEqual(result.error.code, "parked_conflict")
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM provenance_baselines").fetchone()[0], 0)
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM provenance_active_baselines").fetchone()[0], 0)

    def test_target_ref_movement_after_lease_acquisition_refuses_selection(self):
        expected_head = self.fixture.head("dev")
        acquire = self.context.store.acquire

        def acquire_then_move(resource, owner, seconds):
            lease = acquire(resource, owner, seconds)
            self.fixture.external_commit("dev", "ledger.txt", "moved during selection\n")
            return lease

        with patch.object(self.context.store, "acquire", side_effect=acquire_then_move):
            result = self.client.call(self.request(expected_head, key="baseline-ref-moved-0001"))

        self.assertFalse(result.ok)
        self.assertEqual(result.error.code, "stale_candidate")
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM provenance_baselines").fetchone()[0], 0)
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM provenance_active_baselines").fetchone()[0], 0)

    def test_expired_target_lease_before_commit_rolls_back_selection_and_audit(self):
        head = self.fixture.head("dev")
        now = [1000.0]
        self.context.store.clock = lambda: now[0]
        check = self.context.store.check
        checks = []

        def expire_after_first_check(connection, lease):
            checks.append(lease["token"])
            check(connection, lease)
            if len(checks) == 1:
                now[0] = lease["expires"] + 0.001

        with patch.object(self.context.store, "check", side_effect=expire_after_first_check):
            result = self.client.call(self.request(head, key="baseline-lease-expiry-0001"))

        self.assertFalse(result.ok)
        self.assertEqual(result.error.code, "stale_candidate")
        self.assertEqual(len(checks), 2)
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM provenance_baselines").fetchone()[0], 0)
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM provenance_active_baselines").fetchone()[0], 0)
        self.assertEqual(self.context.store.connection.execute(
            "SELECT count(*) FROM audit_events WHERE event='provenance-baseline'"
        ).fetchone()[0], 0)
        lease_row = self.context.store.connection.execute(
            "SELECT expires FROM leases WHERE resource=?",
            (f"target:{self.fixture.authority}:refs/heads/dev",),
        ).fetchone()
        self.assertIsNone(lease_row)

    def test_invalid_ref_or_head_does_not_create_history_or_selection(self):
        head = self.fixture.head("dev")
        request = self.request(head, key="baseline-invalid-0001")
        invalid = Request(
            request.method,
            request.arguments,
            {**request.expected, "expectedObjectId": "0" * len(head)},
            request.idempotency_key,
        )
        result = self.client.call(invalid)
        self.assertFalse(result.ok)
        self.assertEqual(result.error.code, "stale_candidate")
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM provenance_baselines").fetchone()[0], 0)
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM provenance_active_baselines").fetchone()[0], 0)

    def test_ordinary_stage_does_not_initialize_an_active_baseline(self):
        f = self.fixture
        self.assertEqual(f.call("prepare", "b1", ["ledger"], str(f.authority))[0], "ok")
        assigned = f.call("assign", "b1", "change", "ledger", "worker-a", [])[1]
        head = f.work(assigned["worktree"], {"ledger.txt": "total = 1\n"}, "ledger change")
        self.assertEqual(f.call("handoff", "b1", "change", head, "review:change", [])[0], "ok")
        self.assertEqual(f.call("assemble", "b1", "ledger")[0], "ok")
        self.assertEqual(f.call("freeze", "b1", "ledger")[0], "ok")

        result = f.call("stage", "b1", ["ledger"])

        self.assertEqual(result[0], "ok", getattr(result[1], "message", result[1]))
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM provenance_active_baselines").fetchone()[0], 0)
        self.assertGreater(self.context.store.connection.execute("SELECT count(*) FROM staged_candidate_provenance").fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main()
