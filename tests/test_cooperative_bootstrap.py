"""Focused tests for schema-2 cooperative roles and the positive legacy bridge."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sqlite3
import unittest
from unittest.mock import patch

from fixtures import Fixture
from starlings import batches, store
from starlings.cli_service_bootstrap import BootstrapError, _private_state, _startup_bundle
from starlings.cooperative_bootstrap import (
    COOPERATIVE_ROLE_VOCABULARY,
    LEGACY_BRIDGE_ROLES,
    PRINCIPAL_ID,
    activate_legacy_owner_bridge,
    activate_configured_role_snapshot,
    canonical_digest,
)
from starlings.store import SCHEMA_VERSION


def _write_raw_schema6(fixture):
    state = fixture.state
    state.mkdir(mode=0o700, exist_ok=True)
    (state / "mirrors").mkdir(mode=0o700, exist_ok=True)
    (state / "worktrees").mkdir(mode=0o700, exist_ok=True)
    database = state / "starlings.db"
    connection = sqlite3.connect(database)
    try:
        for statement in store._schema_statements(store.SCHEMA_V7):
            connection.execute(statement)
        authority = str(fixture.authority)
        connection.execute("INSERT INTO schema_version(version) VALUES (6)")
        connection.execute(
            "INSERT INTO batches VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ("legacy-batch", "fixture-project", authority, authority, "staging", "main",
             "policy-digest", '{"authority":{}}', "base", "", 1),
        )
        connection.commit()
    finally:
        connection.close()
    database.chmod(0o600)


def rewind_current_store_to_raw_schema6(fixture):
    """Project compatible real store rows into a raw schema-6 test fixture."""
    database = fixture.state / "starlings.db"
    temporary = fixture.state / ".starlings-schema6-fixture.db"
    source = sqlite3.connect(database)
    source.row_factory = sqlite3.Row
    target = sqlite3.connect(temporary)
    try:
        target.execute("PRAGMA foreign_keys=OFF")
        for statement in store._schema_statements(store.SCHEMA_V7):
            target.execute(statement)
        target.execute("INSERT INTO schema_version(version) VALUES (6)")
        target_tables = {row[0] for row in target.execute(
            "SELECT name FROM sqlite_master WHERE type='table'",
        )}
        source_tables = {row[0] for row in source.execute(
            "SELECT name FROM sqlite_master WHERE type='table'",
        )}
        for table in sorted((target_tables & source_tables) - {"schema_version", "schema_migrations"}):
            destination_columns = {row[1] for row in target.execute(f'PRAGMA table_info("{table}")')}
            source_columns = {row[1] for row in source.execute(f'PRAGMA table_info("{table}")')}
            columns = sorted(destination_columns & source_columns)
            if not columns:
                continue
            quoted = ",".join('"' + name + '"' for name in columns)
            rows = source.execute(f'SELECT {quoted} FROM "{table}"').fetchall()
            placeholders = ",".join("?" for _ in columns)
            for row in rows:
                target.execute(f'INSERT INTO "{table}" ({quoted}) VALUES ({placeholders})',
                               tuple(row[column] for column in columns))
        target.commit()
    finally:
        target.close()
        source.close()
    for suffix in ("", "-wal", "-shm"):
        path = Path(str(database) + suffix)
        if path.exists():
            path.unlink()
    temporary.replace(database)
    database.chmod(0o600)


class CooperativeBootstrapTests(unittest.TestCase):
    def setUp(self):
        self.fixture = Fixture()
        self.addCleanup(self.fixture.close)

    def _write_config(self, record):
        path = self.fixture.state / "starlings-service.json"
        path.write_text(json.dumps(record, sort_keys=True, separators=(",", ":")))
        path.chmod(0o600)
        return path

    def _prepare_batch(self):
        with self.fixture.context() as context:
            batches.prepare(context, "b1", ["lane"], str(self.fixture.authority))

    def test_schema2_roles_are_closed_and_digest_covers_the_snapshot(self):
        with self.fixture.context():
            pass
        record = {
            "schema": 2,
            "authority": str(self.fixture.authority),
            "deploymentMode": "cooperative",
            "modeGeneration": "operator-local-v2",
            "cooperativeRoles": ["policy_role", "coordinator", "staging"],
        }
        self._write_config(record)
        _, version, ledger = _private_state(self.fixture.state)
        bundle = _startup_bundle(self.fixture.state, version, ledger)
        self.assertEqual(bundle.principal_id, PRINCIPAL_ID)
        self.assertTrue(bundle.local_state_owner)
        self.assertEqual(bundle.roles, frozenset(record["cooperativeRoles"]))
        self.assertEqual(bundle.mode.digest, canonical_digest(record))

        bad_roles = (
            ["policy_role", "policy_role"],
            ["uid-0"],
            ["service_policy"],
            ["grantor-or-uid-0"],
            ["unrecognized"],
            [1],
        )
        for roles in bad_roles:
            with self.subTest(roles=roles):
                self._write_config({**record, "cooperativeRoles": roles})
                with self.assertRaises(BootstrapError):
                    _startup_bundle(self.fixture.state, version, ledger)

        changed = {**record, "cooperativeRoles": ["policy_role"]}
        self.assertNotEqual(canonical_digest(record), canonical_digest(changed))
        self.assertEqual(COOPERATIVE_ROLE_VOCABULARY, frozenset({
            "coordinator", "staging", "worker", "reviewer", "policy_role",
            "distinct_approver_role", "operator",
        }))

    def test_schema1_remains_policy_only_and_enforced_is_rejected(self):
        with self.fixture.context():
            pass
        _, version, ledger = _private_state(self.fixture.state)
        schema1 = {
            "schema": 1,
            "authority": str(self.fixture.authority),
            "deploymentMode": "cooperative",
            "modeGeneration": "operator-local-v1",
        }
        self._write_config(schema1)
        self.assertEqual(_startup_bundle(self.fixture.state, version, ledger).roles,
                         frozenset({"policy_role"}))
        self._write_config({**schema1, "schema": 2, "cooperativeRoles": ["coordinator"],
                            "deploymentMode": "enforced"})
        with self.assertRaises(BootstrapError):
            _startup_bundle(self.fixture.state, version, ledger)

    def test_explicit_schema2_audit_is_idempotent_and_generation_reuse_fails(self):
        self._prepare_batch()
        with self.fixture.context() as context:
            record = {
                "schema": 2,
                "authority": str(self.fixture.authority),
                "deploymentMode": "cooperative",
                "modeGeneration": "operator-roles-v1",
                "cooperativeRoles": ["policy_role", "coordinator"],
            }
            self._write_config(record)
            _, version, ledger = _private_state(self.fixture.state)
            bundle = _startup_bundle(self.fixture.state, version, ledger)
            activate_configured_role_snapshot(
                state_dir=self.fixture.state, command="plan", resource_id="b1",
                expected_authority=self.fixture.authority, store=context.store,
                expected_bundle=bundle,
            )
            activate_configured_role_snapshot(
                state_dir=self.fixture.state, command="plan", resource_id="b1",
                expected_authority=self.fixture.authority, store=context.store,
                expected_bundle=bundle,
            )
            grants = context.store.connection.execute(
                "SELECT operation_id,record FROM audit_events WHERE event='intent'",
            ).fetchall()
            grants = [json.loads(row["record"]) for row in grants
                      if json.loads(row["record"]).get("method") == "role.grant"]
            self.assertEqual(len(grants), 1)

            changed = {**record, "cooperativeRoles": ["policy_role", "staging"]}
            self._write_config(changed)
            changed_bundle = _startup_bundle(self.fixture.state, version, ledger)
            with self.assertRaises(ValueError):
                activate_configured_role_snapshot(
                    state_dir=self.fixture.state, command="plan", resource_id="b1",
                    expected_authority=self.fixture.authority, store=context.store,
                    expected_bundle=changed_bundle,
                )
            self.assertEqual(context.store.connection.execute(
                "SELECT count(*) FROM audit_events WHERE event='intent'",
            ).fetchone()[0], 1)

    def test_explicit_schema2_audit_failure_denies_activation(self):
        self._prepare_batch()
        with self.fixture.context() as context:
            record = {
                "schema": 2,
                "authority": str(self.fixture.authority),
                "deploymentMode": "cooperative",
                "modeGeneration": "operator-roles-failure",
                "cooperativeRoles": ["policy_role", "staging"],
            }
            self._write_config(record)
            _, version, ledger = _private_state(self.fixture.state)
            bundle = _startup_bundle(self.fixture.state, version, ledger)
            with patch("starlings.cooperative_bootstrap.audit.append", side_effect=OSError("injected")):
                with self.assertRaises(OSError):
                    activate_configured_role_snapshot(
                        state_dir=self.fixture.state, command="plan", resource_id="b1",
                        expected_authority=self.fixture.authority, store=context.store,
                        expected_bundle=bundle,
                    )
            self.assertEqual(context.store.connection.execute(
                "SELECT count(*) FROM audit_events",
            ).fetchone()[0], 0)

    def test_positive_legacy_bridge_is_idempotent_and_audited_before_return(self):
        _write_raw_schema6(self.fixture)
        database = self.fixture.state / "starlings.db"
        # Store migration resumes only from the exact schema-6 legacy lineage.
        state = store.Store(database)
        self.addCleanup(state.close)
        _, version, ledger = _private_state(self.fixture.state)
        self.assertEqual(version, SCHEMA_VERSION)
        self.assertTrue(ledger)

        bundle = activate_legacy_owner_bridge(
            state_dir=self.fixture.state, command="plan", resource_id="legacy-batch",
            expected_authority=self.fixture.authority, store=state,
        )
        self.assertEqual(bundle.authority, self.fixture.authority.resolve())
        self.assertEqual(bundle.principal_id, PRINCIPAL_ID)
        self.assertEqual(bundle.roles, LEGACY_BRIDGE_ROLES)
        path = self.fixture.state / "starlings-service.json"
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        record = json.loads(path.read_text())
        self.assertEqual(record["schema"], 2)
        self.assertEqual(set(record["cooperativeRoles"]), LEGACY_BRIDGE_ROLES)
        digest = canonical_digest(record)
        # The event's trusted method is inside the immutable JSON record.
        intents = state.connection.execute(
            "SELECT operation_id,record FROM audit_events WHERE event='intent'",
        ).fetchall()
        grants = [json.loads(row["record"]) for row in intents
                  if json.loads(row["record"]).get("method") == "role.grant"]
        self.assertEqual(len(grants), 1)
        grant = grants[0]
        self.assertEqual(grant["principalId"], PRINCIPAL_ID)
        self.assertEqual(grant["modeGeneration"], record["modeGeneration"])
        self.assertEqual(grant["modeConfigurationDigest"], digest)
        self.assertEqual(grant["expected"]["roles"], record["cooperativeRoles"])
        evaluation = grant["authorityEvaluations"][0]
        self.assertEqual(evaluation["requiredAuthority"], "uid-0")
        self.assertEqual(evaluation["result"], "not_enforced_cooperative")
        self.assertEqual(evaluation["identitySource"], "cooperative-local-owner")
        self.assertNotIn("peerUid", evaluation)

        second = activate_legacy_owner_bridge(
            state_dir=self.fixture.state, command="plan", resource_id="legacy-batch",
            expected_authority=self.fixture.authority, store=state,
        )
        self.assertEqual(second, bundle)
        grant_count = state.connection.execute(
            "SELECT count(*) FROM audit_events WHERE event='intent' AND operation_id=?",
            (intents[0]["operation_id"],),
        ).fetchone()[0]
        self.assertEqual(grant_count, 1)
        self.assertEqual(state.connection.execute(
            "SELECT count(*) FROM audit_events WHERE event='outcome' AND operation_id=?",
            (intents[0]["operation_id"],),
        ).fetchone()[0], 1)

    def test_legacy_bridge_rechecks_stored_authority_and_will_not_overwrite(self):
        _write_raw_schema6(self.fixture)
        database = self.fixture.state / "starlings.db"
        state = store.Store(database)
        self.addCleanup(state.close)
        other = self.fixture.root / "other.git"
        other.mkdir()
        with self.assertRaises(ValueError):
            activate_legacy_owner_bridge(
                state_dir=self.fixture.state, command="plan", resource_id="legacy-batch",
                expected_authority=other, store=state,
            )
        self.assertFalse((self.fixture.state / "starlings-service.json").exists())

        # A pre-existing explicit operator record is never replaced by bridge.
        record = {
            "schema": 1, "authority": str(self.fixture.authority),
            "deploymentMode": "cooperative", "modeGeneration": "operator-v1",
        }
        self._write_config(record)
        with self.assertRaises(ValueError):
            activate_legacy_owner_bridge(
                state_dir=self.fixture.state, command="plan", resource_id="legacy-batch",
                expected_authority=self.fixture.authority, store=state,
            )
        self.assertEqual(json.loads((self.fixture.state / "starlings-service.json").read_text()), record)

    def test_legacy_bridge_retries_crash_after_noreplace_link_without_duplicate_grant(self):
        _write_raw_schema6(self.fixture)
        state = store.Store(self.fixture.state / "starlings.db")
        self.addCleanup(state.close)
        original_link = os.link

        def link_then_interrupt(*args, **kwargs):
            original_link(*args, **kwargs)
            raise OSError("injected crash after no-replace link")

        with patch("starlings.cooperative_bootstrap.os.link", side_effect=link_then_interrupt):
            with self.assertRaises(ValueError):
                activate_legacy_owner_bridge(
                    state_dir=self.fixture.state, command="plan", resource_id="legacy-batch",
                    expected_authority=self.fixture.authority, store=state,
                )

        config = self.fixture.state / "starlings-service.json"
        self.assertEqual(config.stat().st_nlink, 2)
        bundle = activate_legacy_owner_bridge(
            state_dir=self.fixture.state, command="plan", resource_id="legacy-batch",
            expected_authority=self.fixture.authority, store=state,
        )
        self.assertEqual(config.stat().st_nlink, 1)
        self.assertEqual(bundle.roles, LEGACY_BRIDGE_ROLES)
        intents = state.connection.execute(
            "SELECT record FROM audit_events WHERE event='intent'",
        ).fetchall()
        records = [json.loads(row["record"]) for row in intents]
        self.assertEqual(sum(record.get("method") == "role.grant" for record in records), 1)


if __name__ == "__main__":
    unittest.main()
