"""The approval-counting mode never defaults to cooperative for an enforced store."""

import tempfile
from types import SimpleNamespace
from unittest import mock
from pathlib import Path
import unittest

from starlings import audit, batches, promotion
from starlings.store import Store


def _record_operation(store, operation_id, mode):
    store.connection.execute(
        "INSERT INTO operations(id, method, principal_id, service_mode, mode_generation, idempotency_key, "
        "request_digest, request_json, state, phase, progress_json, terminal_json, evidence_json, "
        "created, updated, version) VALUES (?, 'promotion.promote', 'p', ?, 'g', NULL, 'd', '{}', "
        "'succeeded', 'done', '[]', NULL, '[]', 0, 0, 1)",
        (operation_id, mode),
    )


class DeploymentModeFailClosedTests(unittest.TestCase):
    def open(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        store = Store(Path(directory.name).resolve() / "state.db")
        self.addCleanup(store.close)
        return store

    def test_legacy_and_cooperative_stores_keep_the_owner_default(self):
        store = self.open()
        self.assertEqual(promotion.active_deployment_mode(store), "cooperative")
        _record_operation(store, "op_cooperative", "cooperative")
        self.assertEqual(promotion.active_deployment_mode(store), "cooperative")

    def test_enforced_store_without_its_audit_context_fails_closed(self):
        store = self.open()
        _record_operation(store, "op_enforced", "enforced")
        with self.assertRaises(batches.Failure) as denied:
            promotion.active_deployment_mode(store)
        self.assertEqual((denied.exception.status, denied.exception.code),
                         ("blocked", "enforced-context-required"))

    def test_enforced_store_inside_its_audit_context_reports_enforced(self):
        store = self.open()
        _record_operation(store, "op_enforced", "enforced")
        with audit.scope(store, method="promotion.promote", principal_id="enforced-principal",
                         mode="enforced", generation="g", configuration_digest="sha256:" + "d" * 64):
            self.assertEqual(promotion.active_deployment_mode(store), "enforced")

    def test_cooperative_context_on_an_enforced_store_fails_closed(self):
        # A cooperative audit context must not unlock cooperative counting on
        # a store bound to an enforced authority.
        store = self.open()
        _record_operation(store, "op_enforced", "enforced")
        cooperative = SimpleNamespace(mode="cooperative")
        with mock.patch.object(audit, "current", return_value=(store, cooperative)):
            with self.assertRaises(batches.Failure) as denied:
                promotion.active_deployment_mode(store)
        self.assertEqual(denied.exception.code, "enforced-context-required")

    def test_cooperative_audit_scope_refuses_an_enforced_store(self):
        store = self.open()
        _record_operation(store, "op_enforced", "enforced")
        before = store.connection.execute("SELECT count(*) FROM audit_events").fetchone()[0]
        with self.assertRaises(batches.Failure) as denied:
            with audit.scope(store, method="release.execute"):
                self.fail("a cooperative scope must not open on an enforced store")
        self.assertEqual((denied.exception.status, denied.exception.code),
                         ("blocked", "enforced-context-required"))
        self.assertIsNone(audit.current())
        self.assertEqual(store.connection.execute("SELECT count(*) FROM audit_events").fetchone()[0], before)

    def test_a_context_bound_to_another_store_does_not_count(self):
        store, other = self.open(), self.open()
        _record_operation(store, "op_enforced", "enforced")
        with audit.scope(other, method="promotion.promote", mode="cooperative"):
            with self.assertRaises(batches.Failure):
                promotion.active_deployment_mode(store)


if __name__ == "__main__":
    unittest.main()
