"""Public CLI tests for the promotion/recovery ClientPort slice."""

from __future__ import annotations

import json
import io
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from fixtures import Fixture, environment
from starlings import batches, gitops, store
from test_service_promotion import _policy, _ready


def _rewind_to_raw_schema6(fixture):
    """Build a schema-6 fixture from real old-table rows, dropping later tables."""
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
            for row in rows:
                placeholders = ",".join("?" for _ in columns)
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


def _service_config(fixture, authority=None, mode="cooperative", roles=None):
    config = {
        "schema": 2 if roles is not None else 1,
        "authority": str(authority or fixture.authority),
        "deploymentMode": mode,
        "modeGeneration": "cli-promotion-recovery-v1",
    }
    if roles is not None:
        config["cooperativeRoles"] = roles
    path = fixture.state / "starlings-service.json"
    path.write_text(json.dumps(config, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
    path.chmod(0o600)


class CliPromotionRecoveryTests(unittest.TestCase):
    def fixture(self, *, approval_only=False):
        fixture = Fixture(policy=_policy(approval_only=approval_only))
        self.addCleanup(fixture.close)
        plan = _ready(fixture, approval_only=approval_only)
        _service_config(fixture)
        return fixture, plan

    def cli(self, fixture, *arguments):
        env = environment()
        env.pop("STARLINGS_TEST_GUEST_IMAGE", None)
        env.pop("STARLINGS_TEST_GUEST_ROOT", None)
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
        if hasattr(self, "transaction_log"):
            env["STARLINGS_TEST_REF_TRANSACTION_LOG"] = str(self.transaction_log)
            env["STARLINGS_TEST_REAL_GIT"] = shutil.which("git")
            env["PATH"] = f"{self.git_wrapper_dir}{os.pathsep}{env['PATH']}"
        command = [
            sys.executable, "-m", "starlings", *arguments,
            "--state-dir", str(fixture.state), "--directory", str(fixture.project), "--json",
        ]
        result = subprocess.run(command, cwd=Path(__file__).resolve().parents[1], env=env,
                                capture_output=True, text=True, check=False)
        self.assertEqual(result.stderr, "", result.stderr)
        return result.returncode, json.loads(result.stdout)

    def test_public_cli_promotes_ci_candidate_and_repeated_landing_does_not_add_journal_or_ref_write(self):
        fixture, plan = self.fixture()
        self.transaction_log = fixture.root / "reference-transactions.log"
        self.git_wrapper_dir = fixture.root / "git-wrapper"
        self.git_wrapper_dir.mkdir()
        wrapper = self.git_wrapper_dir / "git"
        wrapper.write_text(
            "#!/bin/sh\n"
            "case \" $* \" in\n"
            "  *\" update-ref \"*) printf 'update-ref\\n' >> \"$STARLINGS_TEST_REF_TRANSACTION_LOG\" ;;\n"
            "esac\n"
            "exec \"$STARLINGS_TEST_REAL_GIT\" \"$@\"\n",
            encoding="utf-8",
        )
        wrapper.chmod(0o700)
        target = plan["target"]
        base = gitops.ref_value(fixture.authority, target)
        arguments = (
            "promote", plan["plan_id"], "--receipt", plan["receipt_id"],
            "--allow-unprotected", "--owner", "cli-owner-label", "--lease-seconds", "61",
        )
        code, first = self.cli(fixture, *arguments)
        self.assertEqual(code, batches.EXIT["ok"], first)
        self.assertEqual(first["schema"], 1)
        self.assertTrue(first["ok"])
        self.assertEqual(first["data"]["state"], "landed")
        landed = first["data"]["landed"]["commit"]
        self.assertNotEqual(landed, base)
        self.assertEqual(gitops.ref_value(fixture.authority, target), landed)
        self.assertEqual(len(self.transaction_log.read_text(encoding="utf-8").splitlines()), 1)
        with fixture.context() as ctx:
            rows = ctx.store.connection.execute(
                "SELECT id,state FROM promotions WHERE plan_id=?", (plan["plan_id"],),
            ).fetchall()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["state"], "landed")

        second_code, second = self.cli(fixture, *arguments)
        self.assertEqual(second_code, batches.EXIT["ok"], second)
        self.assertEqual(second["data"]["promotion_id"], first["data"]["promotion_id"])
        self.assertTrue(second["data"].get("repeated"))
        self.assertEqual(gitops.ref_value(fixture.authority, target), landed)
        self.assertEqual(len(self.transaction_log.read_text(encoding="utf-8").splitlines()), 1)
        with fixture.context() as ctx:
            self.assertEqual(ctx.store.connection.execute(
                "SELECT COUNT(*) FROM promotions WHERE plan_id=?", (plan["plan_id"],),
            ).fetchone()[0], 1)

    def test_public_cli_promotes_approval_only_plan_without_receipt(self):
        fixture, plan = self.fixture(approval_only=True)
        self.assertNotIn("receipt_id", plan)
        code, result = self.cli(
            fixture, "promote", plan["plan_id"], "--allow-unprotected",
            "--owner", "approval-owner-label", "--lease-seconds", "73",
        )
        self.assertEqual(code, batches.EXIT["ok"], result)
        self.assertEqual(result["data"]["proof_kind"], "approval-authorization")
        self.assertEqual(result["data"]["state"], "landed")

    def test_schema2_staging_role_promotes_through_clientport_with_audited_grant(self):
        fixture, plan = self.fixture()
        roles = ["policy_role", "staging"]
        _service_config(fixture, roles=roles)
        code, result = self.cli(
            fixture, "promote", plan["plan_id"], "--receipt", plan["receipt_id"],
            "--allow-unprotected", "--owner", "cli-owner-label",
        )
        self.assertEqual(code, batches.EXIT["ok"], result)
        self.assertEqual(result["data"]["state"], "landed")
        with fixture.context() as ctx:
            rows = ctx.store.connection.execute(
                "SELECT record FROM audit_events WHERE event='intent'",
            ).fetchall()
        grants = [json.loads(row["record"]) for row in rows
                  if json.loads(row["record"]).get("method") == "role.grant"]
        self.assertEqual(len(grants), 1)
        grant = grants[0]
        self.assertEqual(grant["expected"]["roles"], roles)
        self.assertEqual(grant["authorityEvaluations"][0]["requiredAuthority"], "uid-0")
        self.assertEqual(grant["authorityEvaluations"][0]["result"], "not_enforced_cooperative")
        self.assertNotIn("peerUid", grant["authorityEvaluations"][0])

    def test_schema2_coordinator_role_reconciles_through_public_recover(self):
        fixture, _plan = self.fixture()
        _service_config(fixture, roles=["policy_role", "coordinator"])
        code, result = self.cli(fixture, "recover", "b1")
        self.assertEqual(code, batches.EXIT["ok"], result)
        self.assertTrue(result["ok"])

    def test_positive_legacy_bridge_runs_before_public_recover_and_only_once(self):
        fixture = Fixture(policy=_policy())
        self.addCleanup(fixture.close)
        _ready(fixture)
        _rewind_to_raw_schema6(fixture)
        code, result = self.cli(fixture, "recover", "b1")
        self.assertEqual(code, batches.EXIT["ok"], result)
        self.assertTrue(result["ok"])
        config_path = fixture.state / "starlings-service.json"
        config = json.loads(config_path.read_text(encoding="utf-8"))
        self.assertEqual(config["schema"], 2)
        self.assertEqual(set(config["cooperativeRoles"]), {"policy_role", "coordinator", "staging"})
        self.assertEqual(config_path.stat().st_mode & 0o777, 0o600)
        with fixture.context() as ctx:
            rows = ctx.store.connection.execute(
                "SELECT record FROM audit_events WHERE event='intent'",
            ).fetchall()
        grants = [json.loads(row["record"]) for row in rows
                  if json.loads(row["record"]).get("method") == "role.grant"]
        self.assertEqual(len(grants), 1)
        self.assertEqual(grants[0]["authorityEvaluations"][0]["result"], "not_enforced_cooperative")
        again_code, again = self.cli(fixture, "recover", "b1")
        self.assertEqual(again_code, batches.EXIT["ok"], again)
        with fixture.context() as ctx:
            records = [json.loads(row[0]) for row in ctx.store.connection.execute(
                "SELECT record FROM audit_events WHERE event='intent'",
            )]
        self.assertEqual(sum(record.get("method") == "role.grant" for record in records), 1)

    def test_public_cli_reconstructs_exact_promotion_owner_error_from_typed_artifact(self):
        fixture, plan = self.fixture()
        owner_data = {
            "promotion_id": "promotion-fixture",
            "state": "not-applied",
            "observed": gitops.ref_value(fixture.authority, plan["target"]),
            "actions": [{"kind": "promotion", "recovered": False}],
        }

        def fail_owner(*_args, **_kwargs):
            raise batches.Failure("blocked", "approval-required", "fixture owner message", owner_data)

        argv = [
            "promote", plan["plan_id"], "--receipt", plan["receipt_id"], "--allow-unprotected",
            "--state-dir", str(fixture.state), "--directory", str(fixture.project), "--json",
        ]
        from starlings import cli
        output = io.StringIO()
        with patch("starlings.service_promotion.promotion.promote", side_effect=fail_owner):
            with redirect_stdout(output):
                code = cli.main(argv)
        envelope = json.loads(output.getvalue())
        self.assertEqual(code, batches.EXIT["blocked"])
        self.assertEqual(envelope["status"], "blocked")
        self.assertEqual(envelope["error"], {
            "code": "approval-required", "message": "fixture owner message", "data": owner_data,
        })

    def test_public_cli_rejects_stale_promotion_fence_without_owner_write(self):
        fixture, plan = self.fixture()
        before = gitops.ref_value(fixture.authority, plan["target"])
        branch = plan["target"].removeprefix("refs/heads/")
        advanced = fixture.external_commit(branch, "ledger.txt", "external = stale\n")
        self.assertNotEqual(advanced, before)
        code, result = self.cli(
            fixture, "promote", plan["plan_id"], "--receipt", plan["receipt_id"],
            "--allow-unprotected",
        )
        self.assertEqual(code, batches.EXIT["stale"], result)
        self.assertEqual(result["error"]["code"], "stale_candidate")
        self.assertEqual(result["error"]["data"]["serviceError"]["version"], 1)
        self.assertEqual(gitops.ref_value(fixture.authority, plan["target"]), advanced)
        with fixture.context() as ctx:
            self.assertEqual(ctx.store.connection.execute("SELECT COUNT(*) FROM promotions").fetchone()[0], 0)

    def test_unknown_resource_id_does_not_establish_authority_or_open_mutation(self):
        fixture, _plan = self.fixture()
        code, result = self.cli(fixture, "promote", "missing-plan-id")
        self.assertEqual(code, batches.EXIT["invalid"], result)
        self.assertEqual(result["error"]["code"], "service_configuration")
        with fixture.context() as ctx:
            self.assertEqual(ctx.store.connection.execute("SELECT COUNT(*) FROM promotions").fetchone()[0], 0)

    def test_public_recover_routes_to_client_and_preserves_versioned_role_denial(self):
        fixture, _plan = self.fixture()
        code, result = self.cli(
            fixture, "recover", "b1", "--owner", "recover-owner-label", "--lease-seconds", "67",
        )
        # The currently published operation matrix requires coordinator for
        # recovery. Startup intentionally gives this process policy_role only;
        # no synthetic role is minted while the role-bootstrap contract is
        # under review.
        self.assertEqual(code, batches.EXIT["blocked"], result)
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"]["code"], "policy_denied")
        service_error = result["error"]["data"]["serviceError"]
        self.assertEqual(service_error["version"], 1)
        self.assertEqual(service_error["code"], "policy_denied")

        resolve_code, resolved = self.cli(
            fixture, "recover", "b1", "--resolve", "promotion-fixture",
            "--as", "landed", "--owner", "resolve-owner-label", "--lease-seconds", "68",
        )
        self.assertEqual(resolve_code, batches.EXIT["blocked"], resolved)
        self.assertEqual(resolved["error"]["code"], "policy_denied")

        invalid_code, invalid = self.cli(fixture, "recover", "b1", "--as", "landed")
        self.assertEqual(invalid_code, batches.EXIT["invalid"], invalid)
        self.assertEqual(invalid["error"]["code"], "invalid")

    def test_startup_authority_must_match_actual_resource_binding(self):
        fixture, plan = self.fixture()
        foreign = Fixture(policy=_policy())
        self.addCleanup(foreign.close)
        _service_config(fixture, authority=foreign.authority)
        before = gitops.ref_value(fixture.authority, plan["target"])
        code, result = self.cli(
            fixture, "promote", plan["plan_id"], "--receipt", plan["receipt_id"],
        )
        self.assertEqual(code, batches.EXIT["invalid"], result)
        self.assertEqual(result["error"]["code"], "service_configuration")
        self.assertEqual(gitops.ref_value(fixture.authority, plan["target"]), before)
        with fixture.context() as ctx:
            self.assertEqual(ctx.store.connection.execute("SELECT COUNT(*) FROM promotions").fetchone()[0], 0)

    def test_enforced_startup_fails_closed_without_authenticated_connector(self):
        fixture, plan = self.fixture()
        _service_config(fixture, mode="enforced")
        code, result = self.cli(
            fixture, "promote", plan["plan_id"], "--receipt", plan["receipt_id"],
            "--allow-unprotected",
        )
        self.assertEqual(code, batches.EXIT["invalid"], result)
        self.assertEqual(result["error"]["code"], "service_configuration")
        self.assertIn("authenticated local service connector", result["error"]["message"])


if __name__ == "__main__":
    unittest.main()
