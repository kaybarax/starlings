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
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

from fixtures import Fixture, environment
from starlings import batches, gitops, promotion, store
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

    def cli_inline(self, fixture, *arguments):
        from starlings import cli

        argv = [*arguments, "--state-dir", str(fixture.state),
                "--directory", str(fixture.project), "--json"]
        output, errors = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            code = cli.main(argv)
        self.assertEqual(errors.getvalue(), "")
        return code, json.loads(output.getvalue())

    @staticmethod
    def operations(fixture, method):
        with fixture.context() as ctx:
            rows = ctx.store.connection.execute(
                "SELECT idempotency_key,request_json,principal_id FROM operations "
                "WHERE method=? ORDER BY created,id", (method,),
            ).fetchall()
        return [
            {"key": row["idempotency_key"], "request": json.loads(row["request_json"]),
             "principal": row["principal_id"]}
            for row in rows
        ]

    def test_public_cli_promotes_ci_candidate_and_repeated_landing_does_not_add_journal_or_ref_write(self):
        fixture, plan = self.fixture()
        _service_config(fixture, roles=["policy_role", "staging"])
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
            "--owner", "cli-owner-label", "--lease-seconds", "61",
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
        first_operation = self.operations(fixture, "promotion.promote")[-1]
        self.assertEqual(first_operation["principal"], "cooperative-local-owner")
        self.assertEqual(first_operation["request"]["arguments"]["owner"], "cli-owner-label")
        self.assertEqual(first_operation["request"]["arguments"]["leaseSeconds"], 61)
        self.assertFalse(first_operation["request"]["arguments"]["allowUnprotected"])
        with fixture.context() as ctx:
            intent_rows = ctx.store.connection.execute(
                "SELECT record FROM audit_events WHERE event='intent'",
            ).fetchall()
        grants = [json.loads(row["record"]) for row in intent_rows
                  if json.loads(row["record"]).get("method") == "role.grant"]
        self.assertEqual(len(grants), 1)
        self.assertEqual(grants[0]["expected"]["roles"], ["policy_role", "staging"])
        promotion_intents = [json.loads(row["record"]) for row in intent_rows
                             if json.loads(row["record"]).get("method") == "promotion.promote"]
        self.assertEqual(len(promotion_intents), 1)
        evaluation = promotion_intents[0]["authorityEvaluations"][0]
        self.assertEqual(evaluation["requiredAuthority"], "staging")
        self.assertEqual(evaluation["result"], "authorized_role")
        self.assertEqual(evaluation["identitySource"], "cooperative-local-owner")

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
        operations = self.operations(fixture, "promotion.promote")
        self.assertEqual(len(operations), 2)
        self.assertNotEqual(operations[0]["key"], operations[1]["key"])

    def test_public_cli_promotes_approval_only_plan_without_receipt(self):
        fixture, plan = self.fixture(approval_only=True)
        _service_config(fixture, roles=["policy_role", "staging"])
        self.assertNotIn("receipt_id", plan)
        code, result = self.cli(
            fixture, "promote", plan["plan_id"],
            "--owner", "approval-owner-label", "--lease-seconds", "73",
        )
        self.assertEqual(code, batches.EXIT["ok"], result)
        self.assertEqual(result["data"]["proof_kind"], "approval-authorization")
        self.assertEqual(result["data"]["state"], "landed")

    def test_real_clientport_prior_promotion_response_cannot_satisfy_new_mutation_key(self):
        fixture, plan = self.fixture()
        _service_config(fixture, roles=["policy_role", "staging"])
        from starlings import cli_promotion_recovery

        original_submit = cli_promotion_recovery._submit
        saved = []

        def substitute_prior(client, request):
            current = original_submit(client, request)
            if not saved:
                saved.append(current)
                return current
            return saved[0]

        with patch("starlings.cli_promotion_recovery._submit", side_effect=substitute_prior):
            first_code, first = self.cli_inline(fixture, "promote", plan["plan_id"], "--receipt", plan["receipt_id"])
            second_code, second = self.cli_inline(fixture, "promote", plan["plan_id"], "--receipt", plan["receipt_id"])
        self.assertEqual(first_code, batches.EXIT["ok"], first)
        self.assertEqual(second_code, batches.EXIT["parked"], second)
        self.assertEqual(second["error"]["code"], "operation_handle_invalid")
        operations = self.operations(fixture, "promotion.promote")
        self.assertEqual(len(operations), 2)
        self.assertNotEqual(operations[0]["key"], operations[1]["key"])

    def test_real_clientport_prior_recovery_response_cannot_satisfy_new_mutation_key(self):
        fixture, _plan = self.fixture()
        _service_config(fixture, roles=["policy_role", "coordinator"])
        from starlings import cli_promotion_recovery

        original_submit = cli_promotion_recovery._submit
        saved = []

        def substitute_prior(client, request):
            current = original_submit(client, request)
            if not saved:
                saved.append(current)
                return current
            return saved[0]

        with patch("starlings.cli_promotion_recovery._submit", side_effect=substitute_prior):
            first_code, first = self.cli_inline(fixture, "recover", "b1")
            second_code, second = self.cli_inline(fixture, "recover", "b1")
        self.assertEqual(first_code, batches.EXIT["ok"], first)
        self.assertEqual(second_code, batches.EXIT["parked"], second)
        self.assertEqual(second["error"]["code"], "operation_handle_invalid")
        operations = self.operations(fixture, "recovery.reconcile")
        self.assertEqual(len(operations), 2)
        self.assertNotEqual(operations[0]["key"], operations[1]["key"])

    def test_terminal_promotion_requires_response_artifact_and_terminal_handle_coherence(self):
        from starlings.service import Response
        from starlings import cli_promotion_recovery

        for altered in ("missing-artifact", "nonterminal-handle"):
            with self.subTest(altered=altered):
                fixture, plan = self.fixture()
                _service_config(fixture, roles=["policy_role", "staging"])
                original_submit = cli_promotion_recovery._submit

                def alter_response(client, request):
                    response = original_submit(client, request)
                    if altered == "missing-artifact":
                        data = dict(response.data or {})
                        data.pop("resultArtifact", None)
                        return Response(response.ok, data, response.error, response.operation_handle)
                    handle = dict(response.operation_handle)
                    handle["state"] = "accepted"
                    handle["terminalOutcome"] = None
                    return Response(response.ok, response.data, response.error, handle)

                with patch("starlings.cli_promotion_recovery._submit", side_effect=alter_response):
                    code, result = self.cli_inline(
                        fixture, "promote", plan["plan_id"], "--receipt", plan["receipt_id"],
                    )
                self.assertEqual(code, batches.EXIT["parked"], result)
                self.assertIn(result["error"]["code"], {"operation_handle_invalid", "artifact_missing"})

    def test_schema2_coordinator_role_reconciles_through_public_recover(self):
        fixture, _plan = self.fixture()
        _service_config(fixture, roles=["policy_role", "coordinator"])
        code, result = self.cli(
            fixture, "recover", "b1", "--owner", "recover-owner-label", "--lease-seconds", "67",
        )
        self.assertEqual(code, batches.EXIT["ok"], result)
        self.assertTrue(result["ok"])
        operation = self.operations(fixture, "recovery.reconcile")[0]
        self.assertEqual(operation["principal"], "cooperative-local-owner")
        self.assertEqual(operation["request"]["arguments"]["owner"], "recover-owner-label")
        self.assertEqual(operation["request"]["arguments"]["leaseSeconds"], 67)
        with fixture.context() as ctx:
            intents = [json.loads(row[0]) for row in ctx.store.connection.execute(
                "SELECT record FROM audit_events WHERE event='intent'",
            )]
        recovery = [item for item in intents if item.get("method") == "recovery.reconcile"]
        self.assertEqual(len(recovery), 1)
        evaluation = recovery[0]["authorityEvaluations"][0]
        self.assertEqual(evaluation["requiredAuthority"], "coordinator")
        self.assertEqual(evaluation["result"], "authorized_role")

    def test_public_recover_installs_and_restores_process_interrupt_handlers(self):
        fixture, _plan = self.fixture()
        _service_config(fixture, roles=["policy_role", "coordinator"])
        from starlings import runner

        original_install = runner.install_signals
        installed, restored = [], []

        def install_and_record(event):
            restore = original_install(event)
            installed.append(event)

            def restore_and_record():
                restore()
                restored.append(True)

            return restore_and_record

        with patch("starlings.runner.install_signals", side_effect=install_and_record):
            code, result = self.cli_inline(fixture, "recover", "b1")
        self.assertEqual(code, batches.EXIT["ok"], result)
        self.assertEqual(len(installed), 1)
        self.assertEqual(restored, [True])
        self.assertFalse(installed[0].is_set())

    def test_public_cli_recover_preserves_exact_owner_error_and_separate_paged_partial_result(self):
        fixture, _plan = self.fixture()
        _service_config(fixture, roles=["policy_role", "coordinator", "staging"])
        error_data = ["owner-data", 17, {"detail": "kept-exactly"}]
        partial_result = {
            "batch": "b1",
            "actions": [{"kind": "run", "run_id": "run-fixture", "fixture_detail": "x" * 90000}],
            "skipped": [], "parked": [],
        }
        failure = batches.Failure(
            "blocked", "recovery-fixture-error", "exact recovery owner message", error_data,
        )
        failure.recovery_partial_result = partial_result

        with patch("starlings.service_recovery.promotion.recover", side_effect=failure):
            code, envelope = self.cli_inline(
                fixture, "recover", "b1", "--owner", "recover-error-owner", "--lease-seconds", "79",
            )
        self.assertEqual(code, batches.EXIT["blocked"])
        self.assertEqual(envelope["status"], "blocked")
        self.assertEqual(envelope["error"], {
            "code": "recovery-fixture-error",
            "message": "exact recovery owner message",
            "data": error_data,
        })
        self.assertEqual(envelope["recoveryResult"], partial_result)
        request = self.operations(fixture, "recovery.reconcile")[-1]["request"]
        self.assertEqual(request["arguments"]["owner"], "recover-error-owner")
        self.assertEqual(request["arguments"]["leaseSeconds"], 79)

    def test_public_cli_recover_does_not_duplicate_shaped_owner_data_as_partial_progress(self):
        fixture, _plan = self.fixture()
        _service_config(fixture, roles=["policy_role", "coordinator"])
        owner_data = {
            "batch": "b1",
            "actions": [{"kind": "owner-data-only"}],
            "skipped": [],
            "parked": [],
        }
        failure = batches.Failure(
            "blocked", "owner-shaped-error-data", "original owner message", owner_data,
        )
        with patch("starlings.service_recovery.promotion.recover", side_effect=failure):
            code, envelope = self.cli_inline(fixture, "recover", "b1")
        self.assertEqual(code, batches.EXIT["blocked"])
        self.assertEqual(envelope["error"], {
            "code": "owner-shaped-error-data",
            "message": "original owner message",
            "data": owner_data,
        })
        self.assertNotIn("recoveryResult", envelope)

    def test_recovery_error_data_comparison_preserves_json_type_distinctions(self):
        from starlings.cli_promotion_recovery import _same_json_value

        self.assertTrue(_same_json_value({"value": [1, True]}, {"value": [1, True]}))
        self.assertFalse(_same_json_value({"value": True}, {"value": 1}))
        self.assertFalse(_same_json_value({"value": [1]}, {"value": [1.0]}))

    def test_public_cli_recover_omits_owner_data_when_error_artifact_omits_it(self):
        fixture, _plan = self.fixture()
        _service_config(fixture, roles=["policy_role", "coordinator"])
        partial_result = {
            "batch": "b1", "actions": [{"kind": "promotion", "state": "ambiguous"}],
            "skipped": [], "parked": [],
        }
        failure = batches.Failure("stale", "recovery-stale-fixture", "owner message without data")
        failure.recovery_partial_result = partial_result
        with patch("starlings.service_recovery.promotion.recover", side_effect=failure):
            code, envelope = self.cli_inline(fixture, "recover", "b1")
        self.assertEqual(code, batches.EXIT["stale"])
        self.assertEqual(envelope["error"], {
            "code": "recovery-stale-fixture", "message": "owner message without data",
        })
        self.assertEqual(envelope["recoveryResult"], partial_result)

    def test_public_cli_recover_preserves_scalar_owner_data(self):
        fixture, _plan = self.fixture()
        _service_config(fixture, roles=["policy_role", "coordinator"])
        data = "owner scalar"
        failure = batches.Failure("blocked", "recovery-owner-error", "original owner message", data)
        failure.recovery_partial_result = {
            "batch": "b1", "actions": [], "skipped": [], "parked": [],
        }
        with patch("starlings.service_recovery.promotion.recover", side_effect=failure):
            code, envelope = self.cli_inline(fixture, "recover", "b1")
        self.assertEqual(code, batches.EXIT["blocked"])
        self.assertEqual(envelope["error"], {
            "code": "recovery-owner-error", "message": "original owner message", "data": data,
        })
        self.assertNotIn("recoveryResult", envelope)

    def test_public_cli_recover_keeps_untyped_owner_exceptions_generic_and_parked(self):
        fixture, _plan = self.fixture()
        _service_config(fixture, roles=["policy_role", "coordinator"])
        partial_result = {
            "batch": "b1", "actions": [{"kind": "run", "run_id": "run-confirmed"}],
            "skipped": [], "parked": [],
        }

        def unexpected(*_args, **kwargs):
            kwargs["_progress_sink"]("blocked", partial_result)
            raise RuntimeError("private exception details must not escape")

        with patch("starlings.service_recovery.promotion.recover", side_effect=unexpected):
            code, envelope = self.cli_inline(fixture, "recover", "b1")
        self.assertEqual(code, batches.EXIT["parked"])
        self.assertEqual(envelope["status"], "parked")
        self.assertEqual(envelope["error"]["code"], "parked_conflict")
        self.assertNotIn("private exception details", json.dumps(envelope))
        self.assertEqual(envelope["recoveryResult"], partial_result)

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

    def test_public_recover_reconciles_ambiguous_intent_and_requires_observed_resolution(self):
        fixture, plan = self.fixture()

        def interrupt_before_ref_write(point, _info):
            if point == "before-write":
                raise KeyboardInterrupt("fixture stops before ref transaction")

        with fixture.context(hook=interrupt_before_ref_write) as ctx:
            with self.assertRaises(KeyboardInterrupt):
                promotion.promote(
                    ctx, plan["plan_id"], plan["receipt_id"], owner="interrupted-owner", seconds=60,
                )
        branch = plan["target"].removeprefix("refs/heads/")
        unrelated = fixture.external_commit(branch, "ledger.txt", "external = unrelated\n")
        _service_config(fixture, roles=["policy_role", "coordinator", "staging"])

        recover_code, recovered = self.cli(
            fixture, "recover", "b1", "--owner", "recover-owner-label", "--lease-seconds", "83",
        )
        self.assertEqual(recover_code, batches.EXIT["blocked"], recovered)
        self.assertTrue(recovered["data"]["parked"])
        promotion_id = recovered["data"]["parked"][0]["promotion_id"]
        row = self.operations(fixture, "recovery.reconcile")[0]["request"]
        self.assertEqual(row["arguments"]["owner"], "recover-owner-label")
        self.assertEqual(row["arguments"]["leaseSeconds"], 83)

        landed_code, refused = self.cli(
            fixture, "recover", "b1", "--resolve", promotion_id, "--as", "landed",
            "--owner", "resolve-owner-label", "--lease-seconds", "84",
        )
        self.assertEqual(landed_code, batches.EXIT["blocked"], refused)
        self.assertEqual(refused["error"]["code"], "resolution-refused")
        self.assertEqual(refused["error"]["data"]["observed"], unrelated)

        resolved_code, resolved = self.cli(
            fixture, "recover", "b1", "--resolve", promotion_id, "--as", "not-applied",
            "--owner", "resolve-owner-label", "--lease-seconds", "84",
        )
        self.assertEqual(resolved_code, batches.EXIT["ok"], resolved)
        self.assertEqual(resolved["data"]["state"], "not-applied")
        self.assertEqual(resolved["data"]["observed"], unrelated)
        self.assertEqual(gitops.ref_value(fixture.authority, plan["target"]), unrelated)
        with fixture.context() as ctx:
            state = ctx.store.connection.execute(
                "SELECT state,observed FROM promotions WHERE id=?", (promotion_id,),
            ).fetchone()
        self.assertEqual((state["state"], state["observed"]), ("not-applied", unrelated))
        resolve_ops = self.operations(fixture, "recovery.resolve")
        self.assertEqual(len(resolve_ops), 2)
        self.assertNotEqual(resolve_ops[0]["key"], resolve_ops[1]["key"])
        for operation in resolve_ops:
            self.assertEqual(operation["request"]["arguments"]["owner"], "resolve-owner-label")
            self.assertEqual(operation["request"]["arguments"]["leaseSeconds"], 84)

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

        _service_config(fixture, roles=["policy_role", "staging"])
        argv = [
            "promote", plan["plan_id"], "--receipt", plan["receipt_id"],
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
        _service_config(fixture, roles=["policy_role", "staging"])
        before = gitops.ref_value(fixture.authority, plan["target"])
        branch = plan["target"].removeprefix("refs/heads/")
        advanced = fixture.external_commit(branch, "ledger.txt", "external = stale\n")
        self.assertNotEqual(advanced, before)
        code, result = self.cli(
            fixture, "promote", plan["plan_id"], "--receipt", plan["receipt_id"],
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
        )
        self.assertEqual(code, batches.EXIT["invalid"], result)
        self.assertEqual(result["error"]["code"], "service_configuration")
        self.assertIn("authenticated local service connector", result["error"]["message"])


if __name__ == "__main__":
    unittest.main()
