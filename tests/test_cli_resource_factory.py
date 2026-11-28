"""Focused checks for the shared trusted resource-client factory."""

from __future__ import annotations

import json
import sqlite3
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from fixtures import Fixture, policy_text
from starlings import verifier
from starlings.cli_service_bootstrap import (
    BootstrapError,
    local_resource_client,
)
from starlings.service import Request


class CliResourceFactoryTests(unittest.TestCase):
    def setUp(self):
        self.fixture = Fixture(policy=policy_text())
        self.addCleanup(self.fixture.close)
        with self.fixture.context() as context:
            verifier.trust(
                context, str(self.fixture.authority), self.fixture.head("dev"),
                "review:resource-factory",
            )
            from starlings import batches
            batches.prepare(context, "batch-a", ["lane-a"], str(self.fixture.authority))
        self.write_config(authority=self.fixture.authority)

    def args(self, *, authority=None):
        return SimpleNamespace(
            state_dir=self.fixture.state, directory=self.fixture.project,
            authority=authority,
        )

    def write_config(self, *, authority=None, schema=1, roles=None):
        if authority is None:
            authority = self.fixture.authority
        value = {
            "schema": schema,
            "authority": str(authority),
            "deploymentMode": "cooperative",
            "modeGeneration": "factory-test-v1",
        }
        if schema == 2:
            value["cooperativeRoles"] = roles or ["policy_role", "staging"]
        path = self.fixture.state / "starlings-service.json"
        path.write_text(json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n")
        path.chmod(0o600)
        return path

    def test_row_binding_and_cli_path_are_match_only(self):
        with local_resource_client(
            self.args(authority=self.fixture.authority),
            "candidate.stage", "batch-a", access="read",
        ) as client:
            self.assertEqual(client._service.authority, self.fixture.authority)
            self.assertEqual(client._service.authority_context.roles, frozenset())
        with self.assertRaises(BootstrapError):
            with local_resource_client(self.args(), "candidate.stage", "missing", access="read"):
                pass
        with self.assertRaises(BootstrapError):
            with local_resource_client(
                self.args(authority=self.fixture.root / "another.git"),
                "candidate.stage", "batch-a", access="read",
            ):
                pass

    def test_mismatched_startup_authority_and_cli_only_path_fail_closed(self):
        foreign = self.fixture.root / "foreign.git"
        from fixtures import git
        git(self.fixture.root, "init", "--quiet", "--bare", "--initial-branch=dev", str(foreign))
        self.write_config(authority=foreign)
        with self.assertRaises(BootstrapError):
            with local_resource_client(self.args(), "candidate.stage", "batch-a", access="read"):
                pass
        (self.fixture.state / "starlings-service.json").unlink()
        with self.assertRaises(BootstrapError):
            with local_resource_client(
                self.args(authority=self.fixture.authority), "candidate.stage", "batch-a", access="read",
            ):
                pass

    def test_resource_binding_is_rechecked_after_context_opens(self):
        from starlings import cli_service_bootstrap
        foreign = self.fixture.root / "foreign.git"
        from fixtures import git
        git(self.fixture.root, "init", "--quiet", "--bare", "--initial-branch=dev", str(foreign))
        original = cli_service_bootstrap._readonly_resource_authority

        def change_after_read(database, command, resource_id, **kwargs):
            authority = original(database, command, resource_id, **kwargs)
            with self.fixture.context() as context:
                context.store.connection.execute(
                    "UPDATE batches SET authority=?, mirror=? WHERE name=?",
                    (str(foreign), str(foreign), "batch-a"),
                )
            return authority

        with patch.object(cli_service_bootstrap, "_readonly_resource_authority", change_after_read):
            with self.assertRaises(BootstrapError):
                with local_resource_client(self.args(), "candidate.stage", "batch-a"):
                    pass
        with self.fixture.context() as context:
            context.store.connection.execute(
                "UPDATE batches SET authority=?, mirror=? WHERE name=?",
                (str(self.fixture.authority), str(self.fixture.authority), "batch-a"),
            )

    def test_read_access_is_query_only_and_never_activates_schema2_roles(self):
        self.write_config(schema=2)
        config = self.fixture.state / "starlings-service.json"
        before = (config.read_bytes(), config.stat().st_mode, config.stat().st_mtime_ns)
        lock = self.fixture.state / ".starlings-cooperative-bootstrap.lock"
        self.assertFalse(lock.exists())
        with self.fixture.context() as context:
            before_events = context.store.connection.execute(
                "SELECT COUNT(*) FROM audit_events WHERE method='role.grant'",
            ).fetchone()[0] if "method" in {
                row[1] for row in context.store.connection.execute("PRAGMA table_info(audit_events)")
            } else context.store.connection.execute(
                "SELECT COUNT(*) FROM audit_events WHERE record LIKE '%role.grant%'",
            ).fetchone()[0]
        with local_resource_client(self.args(), "candidate.stage", "batch-a", access="read") as client:
            self.assertEqual(client._service.authority_context.roles, frozenset())
        self.assertEqual((config.read_bytes(), config.stat().st_mode, config.stat().st_mtime_ns), before)
        self.assertFalse(lock.exists())
        with self.fixture.context() as context:
            after_events = context.store.connection.execute(
                "SELECT COUNT(*) FROM audit_events WHERE record LIKE '%role.grant%'",
            ).fetchone()[0]
        self.assertEqual(after_events, before_events)

    def test_explicit_first_use_authority_is_bound_without_bootstrap_creation(self):
        absent = self.fixture.root / "first-use.git"
        self.write_config(authority=absent)
        with local_resource_client(
            self.args(authority=absent), "release", None, access="mutation",
        ) as client:
            self.assertEqual(client._service.authority, absent)
        self.assertFalse(absent.exists())
        with local_resource_client(
            self.args(), "authority.fence.get", None, access="read",
        ) as client:
            client.call(Request("authority.fence.get", {}))
        self.assertFalse(absent.exists())

    def test_first_use_missing_parent_and_symlink_parent_fail_closed(self):
        absent_parent = self.fixture.root / "missing" / "authority.git"
        self.write_config(authority=absent_parent)
        with self.assertRaises(BootstrapError):
            with local_resource_client(self.args(), "authority.sync", None):
                pass
        self.assertFalse(absent_parent.parent.exists())

        linked_parent = self.fixture.root / "linked-parent"
        linked_parent.symlink_to(self.fixture.root, target_is_directory=True)
        self.write_config(authority=linked_parent / "authority.git")
        with self.assertRaises(BootstrapError):
            with local_resource_client(self.args(), "release", None):
                pass

        unsafe_parent = self.fixture.root / "unsafe-parent"
        unsafe_parent.mkdir(mode=0o700)
        unsafe_parent.chmod(0o777)
        self.write_config(authority=unsafe_parent / "authority.git")
        with self.assertRaises(BootstrapError):
            with local_resource_client(self.args(), "authority.sync", None):
                pass
        unsafe_parent.chmod(0o700)

    def test_read_access_rejects_legacy_schema_without_migrating(self):
        from test_cli_client import CliClientTests
        CliClientTests._write_schema6_state(self.fixture)
        config = self.fixture.state / "starlings-service.json"
        config.unlink(missing_ok=True)
        with self.assertRaises(BootstrapError):
            with local_resource_client(self.args(), "check", "receipt-a", access="read"):
                pass
        connection = sqlite3.connect(self.fixture.state / "starlings.db")
        try:
            self.assertEqual(connection.execute("SELECT version FROM schema_version").fetchone()[0], 6)
            self.assertIsNone(connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='schema_migrations'",
            ).fetchone())
        finally:
            connection.close()
        self.assertFalse((self.fixture.state / "migration-backups").exists())

    def test_authority_scoped_selectors_reject_resource_ids(self):
        with self.assertRaises(BootstrapError):
            with local_resource_client(
                self.args(), "authority.sync", "caller-selected.git", access="mutation",
            ):
                pass


if __name__ == "__main__":
    unittest.main()
