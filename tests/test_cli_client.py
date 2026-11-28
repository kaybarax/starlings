"""Public subprocess coverage for the first quality ClientPort CLI slice."""

from __future__ import annotations

import json
import hashlib
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import threading
import unittest
from types import SimpleNamespace

from fixtures import Fixture, environment, git
from starlings import batches, cli_client, migrations, runner, signer, store, verifier
from starlings.policy import preset, render
from starlings.cli_service_bootstrap import BootstrapError, _configuration, _legacy_02_proven, _private_state
from starlings.store import MIGRATION_NAMES, SCHEMA_VERSION
from starlings.cli_client import _complete
from starlings.cli_service_bootstrap import local_quality_client
from starlings.service import Request
from test_cooperative_bootstrap import rewind_current_store_to_raw_schema6


def quality_policy(command=None):
    policy = preset("each-lane-release")
    policy["project"] = "fixture-project"
    policy["checks"] = {"pass": command or ["python3", "-c", "print('pass')"]}
    for gate in ("task", "staging", "release"):
        policy["gates"][gate]["checks"] = ["pass"]
    policy["gates"]["staging"]["scope"] = "full"
    return render(policy)


class CliClientTests(unittest.TestCase):
    def setUp(self):
        self.fixture = Fixture(policy=quality_policy())
        self.addCleanup(self.fixture.close)
        self.prepare_fixture(self.fixture)

    def prepare_fixture(self, fixture):
        with fixture.context() as ctx:
            verifier.trust(ctx, str(fixture.authority), fixture.head("dev"), "review:policy")
            signer.init(ctx.root)
            batches.prepare(ctx, "b1", ["ledger"], str(fixture.authority))
            assigned = batches.assign(ctx, "b1", "solo", "ledger", "worker-a", [])[1]
            worktree = Path(assigned["worktree"])
            (worktree / "ledger.txt").write_text("total = 1\n")
            generated = worktree / "generated"
            generated.mkdir()
            for index in range(1000):
                (generated / f"path-{index:04}.txt").write_text(f"fixture {index}\n")
            git(worktree, "add", "-A")
            git(worktree, "commit", "--quiet", "-m", "change")
            head = git(worktree, "rev-parse", "HEAD")
            batches.handoff(ctx, "b1", "solo", head, "review:task", [])
            batches.assemble(ctx, "b1", "ledger")
            batches.freeze(ctx, "b1", "ledger")
            batches.stage(ctx, "b1", ["ledger"])
        config = {
            "schema": 1,
            "authority": str(fixture.authority),
            "deploymentMode": "cooperative",
            "modeGeneration": "cli-test-v1",
        }
        encoded = json.dumps(config, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
        (fixture.state / "starlings-service.json").write_text(encoded)
        (fixture.state / "starlings-service.json").chmod(0o600)

    def cli(self, *args):
        env = environment()
        env.pop("STARLINGS_TEST_GUEST_IMAGE", None)
        env.pop("STARLINGS_TEST_GUEST_ROOT", None)
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
        command = [sys.executable, "-m", "starlings", *args,
                   "--state-dir", str(self.fixture.state),
                   "--directory", str(self.fixture.project), "--json"]
        result = subprocess.run(command, cwd=Path(__file__).resolve().parents[1], env=env,
                                capture_output=True, text=True, check=False)
        self.assertEqual(result.stderr, "", result.stderr)
        evidence_root = os.environ.get("STARLINGS_CLI_EVIDENCE_DIR")
        if evidence_root:
            root = Path(evidence_root)
            root.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(root, 0o700)
            record = {"argv": command[3:], "exit": result.returncode,
                      "stdout": result.stdout, "stderr": result.stderr}
            self._write_evidence(root / "public-cli.jsonl", record)
        return result.returncode, json.loads(result.stdout)

    @staticmethod
    def _write_evidence(path, record):
        with path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(record, sort_keys=True, ensure_ascii=True) + "\n")
        os.chmod(path, 0o600)

    @staticmethod
    def _write_schema6_state(fixture, *, interrupted_after_first_migration=False):
        state = fixture.state
        state.mkdir(mode=0o700, exist_ok=True)
        for name in ("mirrors", "worktrees"):
            (state / name).mkdir(mode=0o700, exist_ok=True)
        database = state / "starlings.db"
        for suffix in ("", "-wal", "-shm"):
            stale = Path(str(database) + suffix)
            if stale.exists():
                stale.unlink()
        connection = sqlite3.connect(database)
        try:
            for statement in store._schema_statements(store.SCHEMA_V7):
                connection.execute(statement)
            authority = str(fixture.authority)
            connection.execute("INSERT INTO schema_version(version) VALUES (6)")
            connection.execute(
                "INSERT INTO batches VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                ("b1", "fixture-project", authority, authority, "staging", "main",
                 "policy-digest", '{"authority":{}}', "base", "", 1),
            )
            connection.execute(
                "INSERT INTO lanes(batch,name,position,tip) VALUES ('b1','ledger',0,'commit-a')",
            )
            connection.execute(
                "INSERT INTO tasks(batch,name,lane,owner,seq,worktree,branch,state,head,review) "
                "VALUES ('b1','task-a','ledger','worker',1,'/work','branch','included','commit-a','review-a')",
            )
            connection.execute(
                "INSERT INTO trusted_policies(authority,digest,commit_sha,review,previous_digest,trusted_at) "
                "VALUES (?, 'digest', 'commit-a', 'review', NULL, 1.5)", (authority,),
            )
            connection.execute(
                "INSERT INTO plans VALUES ('plan-a','b1','staging','candidate-a','{\"id\":\"candidate-a\"}',"
                "'{\"plan\":1}','{\"policy\":1}',?,'refs/heads/dev','[]','[]',1)", (authority,),
            )
            connection.execute(
                "INSERT INTO runs(id,plan_id,owner,state,started) VALUES ('run-a','plan-a','worker','completed',1)",
            )
            connection.execute(
                "INSERT INTO receipts VALUES ('receipt-a','run-a','plan-a',?,'passed','{\"receipt\":1}',"
                "'signature-bytes',2)", (authority,),
            )
            connection.commit()
            if interrupted_after_first_migration:
                store._migration_step(connection, 6)
                connection.commit()
        finally:
            connection.close()
        database.chmod(0o600)

    def test_legacy_owner_schema1_baseline_before_clientport_routing(self):
        fixture = self.fixture
        evidence_root = os.environ.get("STARLINGS_CLI_EVIDENCE_DIR")
        if evidence_root:
            root = Path(evidence_root)
            root.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(root, 0o700)

        def capture(command, outcome):
            status, data = outcome
            code = batches.EXIT[status]
            envelope = {"schema": 1, "ok": code == 0, "status": status, "data": data}
            stdout = json.dumps(envelope, sort_keys=True, ensure_ascii=True) + "\n"
            self.assertIn('"schema": 1', stdout)
            if evidence_root:
                self._write_evidence(Path(evidence_root) / "legacy-owner-baseline.jsonl", {
                    "command": command, "exit": code, "stdout": stdout, "stderr": "",
                })
            return data

        with fixture.context() as ctx:
            plan = capture("plan b1 --gate staging --json", verifier.plan(ctx, "b1", "staging"))
            run = capture("run PLAN --json", runner.run(
                ctx, plan["plan_id"], False, None, "baseline-owner", threading.Event(),
            ))
            checked = capture("check RECEIPT --json", verifier.check(ctx, run["receipt_id"]))
        self.assertIn("plan", plan)
        self.assertIn("receipt", run)
        self.assertEqual(checked["status"], "valid")

    def test_legacy_installation_proof_requires_migrated_schema6_lineage(self):
        legacy_ledger = [(version, "create-migration-ledger" if version == 7 else MIGRATION_NAMES[version - 1])
                         for version in range(7, SCHEMA_VERSION + 1)]
        self.assertTrue(_legacy_02_proven(SCHEMA_VERSION, legacy_ledger))
        self.assertTrue(_legacy_02_proven(7, legacy_ledger[:1]))
        self.assertTrue(_legacy_02_proven(6, []))
        self.assertFalse(_legacy_02_proven(SCHEMA_VERSION, [(SCHEMA_VERSION, f"initialize-schema-{SCHEMA_VERSION}")]))
        self.assertFalse(_legacy_02_proven(8, legacy_ledger[:1]))
        self.assertFalse(_legacy_02_proven(6, [(6, "initialize-schema-6")]))
        self.assertFalse(_legacy_02_proven(7, [(7, "initialize-schema-7")]))

    def test_raw_and_interrupted_schema6_legacy_stores_resume_through_public_cli(self):
        cases = ((self.fixture, False), (Fixture(policy=quality_policy()), True))
        if cases[1][0] is not self.fixture:
            self.addCleanup(cases[1][0].close)
        for fixture, interrupted in cases:
            with self.subTest(interrupted=interrupted):
                config = fixture.state / "starlings-service.json"
                if config.exists():
                    config.unlink()
                self._write_schema6_state(fixture, interrupted_after_first_migration=interrupted)
                _, version, ledger = _private_state(fixture.state)
                self.assertTrue(_legacy_02_proven(version, ledger))
                env = environment()
                env.pop("STARLINGS_TEST_GUEST_IMAGE", None)
                env.pop("STARLINGS_TEST_GUEST_ROOT", None)
                env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
                result = subprocess.run(
                    [sys.executable, "-m", "starlings", "cancel", "run-a", "--state-dir", str(fixture.state),
                     "--directory", str(fixture.project), "--json"],
                    cwd=Path(__file__).resolve().parents[1], env=env,
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(result.stderr, "")
                self.assertEqual(result.returncode, 0, result.stdout)
                output = json.loads(result.stdout)
                self.assertEqual(output["data"]["run_id"], "run-a")
                self.assertEqual(output["data"]["state"], "completed")
                connection = migrations.readonly_connection(fixture.state / "starlings.db")
                try:
                    self.assertEqual(store._validate_database(connection), SCHEMA_VERSION)
                    rows = [(row[0], row[1]) for row in connection.execute(
                        "SELECT version,name FROM schema_migrations ORDER BY version",
                    )]
                finally:
                    connection.close()
                self.assertEqual(rows[0], (7, "create-migration-ledger"))
                self.assertEqual(rows[-1][0], SCHEMA_VERSION)

    def test_operator_config_shape_duplicate_types_permissions_and_canonical_digest(self):
        fixture = self.fixture
        path = fixture.state / "starlings-service.json"
        _, version, ledger = _private_state(fixture.state)
        base = {
            "schema": 1,
            "authority": str(fixture.authority),
            "deploymentMode": "cooperative",
            "modeGeneration": "cli-test-v1",
        }

        def write(raw, mode=0o600):
            if path.exists() or path.is_symlink():
                path.unlink()
            path.write_text(raw)
            path.chmod(mode)

        canonical = json.dumps(base, sort_keys=True, separators=(",", ":")) + "\n"
        write(canonical)
        first_mode, first_authority = _configuration(fixture.state, version, ledger)
        reordered = json.dumps(base, indent=2) + "\n"
        write(reordered)
        second_mode, second_authority = _configuration(fixture.state, version, ledger)
        self.assertEqual(first_mode.digest, second_mode.digest)
        self.assertEqual(first_authority, second_authority)

        malformed = [
            {**base, "schema": True},
            {**base, "authority": 7},
            {**base, "deploymentMode": ["cooperative"]},
            {**base, "modeGeneration": "   "},
            {**base, "extra": "closed"},
        ]
        for value in malformed:
            with self.subTest(config=value):
                write(json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n")
                with self.assertRaises(BootstrapError):
                    _configuration(fixture.state, version, ledger)

        duplicate = ('{"schema":1,"schema":1,"authority":' + json.dumps(str(fixture.authority))
                     + ',"deploymentMode":"cooperative","modeGeneration":"cli-test-v1"}\n')
        write(duplicate)
        with self.assertRaises(BootstrapError):
            _configuration(fixture.state, version, ledger)

        write(canonical, mode=0o644)
        with self.assertRaises(BootstrapError):
            _configuration(fixture.state, version, ledger)
        write(" " * (64 * 1024 + 1))
        with self.assertRaises(BootstrapError):
            _configuration(fixture.state, version, ledger)
        path.unlink()
        alias = fixture.state / "service-record.json"
        alias.write_text(canonical)
        alias.chmod(0o600)
        path.symlink_to(alias)
        with self.assertRaises(BootstrapError):
            _configuration(fixture.state, version, ledger)

    def test_schema2_quality_client_uses_one_role_snapshot_and_audits_before_operation(self):
        config = {
            "schema": 2,
            "authority": str(self.fixture.authority),
            "deploymentMode": "cooperative",
            "modeGeneration": "cli-quality-roles-v2",
            "cooperativeRoles": ["policy_role", "coordinator", "staging"],
        }
        path = self.fixture.state / "starlings-service.json"
        path.write_text(json.dumps(config, sort_keys=True, separators=(",", ":")) + "\n")
        path.chmod(0o600)
        code, result = self.cli("plan", "b1", "--gate", "staging")
        self.assertEqual(code, 0, result)
        connection = migrations.readonly_connection(self.fixture.state / "starlings.db")
        try:
            rows = connection.execute(
                "SELECT record FROM audit_events WHERE event='intent'",
            ).fetchall()
        finally:
            connection.close()
        grants = [json.loads(row[0]) for row in rows if json.loads(row[0]).get("method") == "role.grant"]
        self.assertEqual(len(grants), 1)
        self.assertEqual(grants[0]["modeConfigurationDigest"],
                         "sha256:" + hashlib.sha256(
                             json.dumps(config, sort_keys=True, separators=(",", ":"),
                                        ensure_ascii=True).encode("ascii")).hexdigest())
        self.assertEqual(grants[0]["expected"]["roles"], sorted(config["cooperativeRoles"]))

    def _valid_receipt(self):
        with self.fixture.context() as context:
            plan = verifier.plan(context, "b1", "staging")[1]
            run = runner.run(context, plan["plan_id"])[1]
            return run["receipt_id"]

    def _assert_role_free_client(self, client):
        service = client._service
        self.assertEqual(service.authority_context.roles, frozenset())
        for method in ("promotion.promote", "recovery.reconcile"):
            _, denial = service._authorize(method, Request(method, {}))
            self.assertIsNotNone(denial, method)
            self.assertEqual(denial.code, "policy_denied", method)
        decision, denial = service._authorize("role.grant", Request("role.grant", {}))
        self.assertIsNone(denial)
        self.assertEqual(decision, "not_enforced_cooperative")
        unsupported = client.call(Request("role.grant", {}))
        self.assertFalse(unsupported.ok)
        self.assertEqual(unsupported.error.code, "unsupported")

    def test_legacy_receipt_check_does_not_activate_role_bridge_or_yield_roles(self):
        receipt = self._valid_receipt()
        config = self.fixture.state / "starlings-service.json"
        config.unlink()
        rewind_current_store_to_raw_schema6(self.fixture)

        code, result = self.cli("check", receipt)
        self.assertEqual(code, 0, result)
        self.assertEqual(result["data"]["status"], "valid")
        self.assertFalse(config.exists())
        self.assertFalse((self.fixture.state / ".starlings-cooperative-bootstrap.lock").exists())

        with self.fixture.context() as context:
            grant_records = [json.loads(row[0]) for row in context.store.connection.execute(
                "SELECT record FROM audit_events WHERE event='intent'",
            )]
        self.assertEqual(sum(record.get("method") == "role.grant" for record in grant_records), 0)
        args = SimpleNamespace(state_dir=self.fixture.state, directory=self.fixture.project)
        with local_quality_client(args, "check", receipt) as client:
            self._assert_role_free_client(client)

    def test_unactivated_schema2_receipt_check_is_role_free_and_side_effect_bounded(self):
        receipt = self._valid_receipt()
        config = {
            "schema": 2,
            "authority": str(self.fixture.authority),
            "deploymentMode": "cooperative",
            "modeGeneration": "unactivated-read-v2",
            "cooperativeRoles": ["policy_role", "coordinator", "staging"],
        }
        path = self.fixture.state / "starlings-service.json"
        path.write_text(json.dumps(config, sort_keys=True, separators=(",", ":")) + "\n")
        path.chmod(0o600)
        original = path.read_bytes()

        code, result = self.cli("check", receipt)
        self.assertEqual(code, 0, result)
        self.assertEqual(result["data"]["status"], "valid")
        self.assertEqual(path.read_bytes(), original)
        self.assertFalse((self.fixture.state / ".starlings-cooperative-bootstrap.lock").exists())
        with self.fixture.context() as context:
            grant_records = [json.loads(row[0]) for row in context.store.connection.execute(
                "SELECT record FROM audit_events WHERE event='intent'",
            )]
        self.assertEqual(sum(record.get("method") == "role.grant" for record in grant_records), 0)

        args = SimpleNamespace(state_dir=self.fixture.state, directory=self.fixture.project)
        with local_quality_client(args, "check", receipt) as client:
            self._assert_role_free_client(client)

    def test_nonterminal_operation_keeps_structured_handle_without_fake_success(self):
        from starlings.operations import snapshot_request

        request = Request("plan.create", {"batch": "b1", "gate": "staging"}, {}, "cli-test")
        _, digest, _ = snapshot_request(request)
        handle = {"id": "operation-test", "method": request.method,
                  "idempotencyKey": request.idempotency_key, "requestDigest": digest,
                  "state": "running", "terminalOutcome": None}
        response = SimpleNamespace(ok=True, data=handle, error=None, operation_handle=handle)
        _, result = _complete(None, response, request=request)
        self.assertEqual(result, ("pending", {"operation_handle": handle}))

    def test_successful_cancel_without_current_request_handle_fails_closed(self):
        from starlings.service import Response

        code, planned = self.cli("plan", "b1", "--gate", "staging")
        self.assertEqual(code, 0, planned)
        code, fresh = self.cli("run", planned["data"]["plan_id"])
        self.assertEqual(code, 0, fresh)
        args = SimpleNamespace(state_dir=self.fixture.state, directory=self.fixture.project)

        class MaskCancelHandleClient:
            def __init__(self, delegate):
                self.delegate = delegate

            def call(self, request):
                return self.delegate.call(request)

            def submit(self, request, *, interrupt=None):
                response = self.delegate.submit(request, interrupt=interrupt)
                if request.method == "run.cancel":
                    return Response(response.ok, response.data, response.error, None)
                return response

        with local_quality_client(args, "cancel", fresh["data"]["run_id"]) as client:
            with self.assertRaises(batches.Failure) as caught:
                cli_client.cancel(MaskCancelHandleClient(client), run_id=fresh["data"]["run_id"])
        self.assertEqual(caught.exception.code, "operation_handle_invalid")

    def test_real_clientport_prior_run_response_cannot_satisfy_new_force_fresh_request(self):
        args = SimpleNamespace(state_dir=self.fixture.state, directory=self.fixture.project)
        with local_quality_client(args, "plan", "b1") as client:
            plan = cli_client.plan(client, batch="b1", gate="staging")[1]

        class SubstitutePriorResponse:
            def __init__(self, delegate):
                self.delegate = delegate
                self.saved = None

            def call(self, request):
                return self.delegate.call(request)

            def submit(self, request, *, interrupt=None):
                current = self.delegate.submit(request, interrupt=interrupt)
                if self.saved is None:
                    self.saved = current
                    return current
                return self.saved

        with local_quality_client(args, "run", plan["plan_id"]) as client:
            substituted = SubstitutePriorResponse(client)
            self.assertEqual(cli_client.run(substituted, plan_id=plan["plan_id"])[0], "ok")
            with self.assertRaises(batches.Failure) as caught:
                cli_client.run(substituted, plan_id=plan["plan_id"], force_fresh=True)
        self.assertEqual(caught.exception.code, "operation_handle_invalid")

    def test_terminal_run_artifact_removed_from_response_fails_closed(self):
        from starlings.service import Response

        args = SimpleNamespace(state_dir=self.fixture.state, directory=self.fixture.project)
        with local_quality_client(args, "plan", "b1") as client:
            plan = cli_client.plan(client, batch="b1", gate="staging")[1]

        class RemoveResponseArtifact:
            def __init__(self, delegate):
                self.delegate = delegate
                self.request = None

            def call(self, request):
                return self.delegate.call(request)

            def submit(self, request, *, interrupt=None):
                self.request = request
                response = self.delegate.submit(request, interrupt=interrupt)
                data = dict(response.data or {})
                data.pop("resultArtifact", None)
                return Response(response.ok, data, response.error, response.operation_handle)

        with local_quality_client(args, "run", plan["plan_id"]) as client:
            adapted = RemoveResponseArtifact(client)
            with self.assertRaises(batches.Failure) as caught:
                cli_client.run(adapted, plan_id=plan["plan_id"])
        self.assertEqual(caught.exception.code, "operation_handle_invalid")

    def test_public_plan_run_cached_and_forced_run_check_and_cancel(self):
        code, planned = self.cli("plan", "b1", "--gate", "staging")
        self.assertEqual(code, 0, planned)
        data = planned["data"]
        self.assertIn("plan", data)
        self.assertIn("candidate", data)
        self.assertEqual(data["plan"]["id"], data["plan_id"])
        self.assertEqual(len(data["changed"]), 1001)
        self.assertEqual(data["candidate"]["base"], git(self.fixture.authority, "rev-parse", data["candidate"]["target"]))
        self.assertNotEqual(data["candidate"]["commit"], data["candidate"]["base"])

        run_owner = "cli-selected-runner-label"
        code, fresh = self.cli("run", data["plan_id"], "--owner", run_owner)
        self.assertEqual(code, 0, fresh)
        self.assertFalse(fresh["data"]["reused"])
        self.assertIn("receipt", fresh["data"])
        self.assertIn("files", fresh["data"]["checks"][0])
        self.assertIn("metrics", fresh["data"]["checks"][0])

        code, cached = self.cli("run", data["plan_id"])
        self.assertEqual(code, 0, cached)
        self.assertTrue(cached["data"]["reused"])
        self.assertIn("receipt", cached["data"])

        code, forced = self.cli("run", data["plan_id"], "--force-fresh")
        self.assertEqual(code, 0, forced)
        self.assertFalse(forced["data"]["reused"])
        self.assertNotEqual(forced["data"]["run_id"], fresh["data"]["run_id"])

        receipt = fresh["data"]["receipt_id"]
        code, checked = self.cli("check", receipt)
        self.assertEqual(code, 0, checked)
        self.assertEqual(checked["status"], "ok")
        self.assertEqual(checked["data"]["status"], "valid")
        self.assertTrue(checked["data"]["authorizes"])
        self.assertIn("receipt", checked["data"])

        code, invalid = self.cli("check", receipt, "--target", "refs/heads/not-the-target")
        self.assertEqual(code, 2, invalid)
        self.assertEqual(invalid["data"]["status"], "invalid")

        self.fixture.external_commit("dev", "ledger.txt", "total = 2\n")
        code, stale = self.cli("check", receipt)
        self.assertEqual(code, 6, stale)
        self.assertEqual(stale["status"], "stale")

        code, cancelled = self.cli("cancel", fresh["data"]["run_id"])
        self.assertEqual(code, 0, cancelled)
        self.assertEqual(cancelled["data"]["state"], "completed")
        self.assertFalse(cancelled["data"]["cancel_requested"])

        with self.fixture.context() as ctx:
            self.assertEqual(ctx.store.connection.execute("SELECT count(*) FROM runs").fetchone()[0], 2)
            persisted_owner = ctx.store.connection.execute(
                "SELECT owner FROM runs WHERE id=?", (fresh["data"]["run_id"],),
            ).fetchone()[0]
            self.assertEqual(persisted_owner, run_owner)
            principals = {row[0] for row in ctx.store.connection.execute(
                "SELECT DISTINCT principal_id FROM operations WHERE method='run.start'",
            )}
            self.assertEqual(principals, {"cooperative-local-owner"})
            self.assertNotIn(run_owner, principals)
            methods = {row[0] for row in ctx.store.connection.execute("SELECT DISTINCT method FROM operations")}
        self.assertTrue({"plan.create", "run.start", "run.cancel"}.issubset(methods))

    def test_receipt_check_artifact_status_must_match_its_historical_payload(self):
        from unittest.mock import patch

        code, planned = self.cli("plan", "b1", "--gate", "staging")
        self.assertEqual(code, 0, planned)
        code, fresh = self.cli("run", planned["data"]["plan_id"])
        self.assertEqual(code, 0, fresh)

        # Protocol fault injection: the artifact reader reports a top-level
        # status that contradicts the historical verifier payload. The real
        # producer is expected to pair these fields consistently.
        with local_quality_client(
                SimpleNamespace(state_dir=self.fixture.state, directory=self.fixture.project),
                "check", fresh["data"]["receipt_id"]) as client:
            read_result = cli_client._read_result
            historical = None

            def contradictory_status(port, reference):
                nonlocal historical
                status, historical = read_result(port, reference)
                return "stale", historical

            with patch("starlings.cli_client._read_result", side_effect=contradictory_status):
                with self.assertRaises(batches.Failure) as caught:
                    cli_client.check(client, receipt_id=fresh["data"]["receipt_id"])
        self.assertEqual(historical["status"], "valid")
        self.assertEqual(caught.exception.code, "artifact_invalid_content")

    def test_interrupted_run_result_is_bound_and_replayed_without_receipt(self):
        args = SimpleNamespace(state_dir=self.fixture.state, directory=self.fixture.project)
        with local_quality_client(args, "plan", "b1") as client:
            plan = cli_client.plan(client, batch="b1", gate="staging")[1]

        interrupt = threading.Event()
        interrupt.set()
        with local_quality_client(args, "run", plan["plan_id"]) as client:
            with self.assertRaises(batches.Failure) as caught:
                cli_client.run(client, plan_id=plan["plan_id"], interrupt=interrupt)
            failure = caught.exception
            operation = client._service.context.store.connection.execute(
                "SELECT id FROM operations WHERE method='run.start' ORDER BY created DESC LIMIT 1",
            ).fetchone()
            replay = client.get_operation(operation["id"])
            self.assertEqual(replay.operation_handle["state"], "failed")
            self.assertEqual(replay.operation_handle["terminalOutcome"]["error"]["details"]["ownerCode"], "interrupted")

        self.assertEqual(failure.status, "failed")
        self.assertEqual(failure.code, "interrupted")
        self.assertIn("no receipt was signed", failure.message)
        self.assertEqual(failure.data["outcome"], "interrupted")
        self.assertEqual(failure.data["plan_id"], plan["plan_id"])
        self.assertEqual(failure.data["status"], "failed")
        self.assertNotIn("receipt_id", failure.data)
        with self.fixture.context() as context:
            run = context.store.connection.execute(
                "SELECT id, state, receipt_id FROM runs WHERE plan_id=?", (plan["plan_id"],),
            ).fetchone()
            self.assertIsNotNone(run)
            self.assertEqual(run["state"], "interrupted")
            self.assertIsNone(run["receipt_id"])
            self.assertEqual(context.store.connection.execute(
                "SELECT count(*) FROM receipts WHERE run_id=?", (run["id"],),
            ).fetchone()[0], 0)

    def test_interrupted_run_rejects_missing_and_malformed_owner_artifact(self):
        from dataclasses import replace
        from unittest.mock import patch
        from starlings.service import Response

        args = SimpleNamespace(state_dir=self.fixture.state, directory=self.fixture.project)
        with local_quality_client(args, "plan", "b1") as client:
            plan = cli_client.plan(client, batch="b1", gate="staging")[1]

        class RemoveInterruptedArtifact:
            def __init__(self, delegate):
                self.delegate = delegate

            def call(self, request):
                return self.delegate.call(request)

            def submit(self, request, *, interrupt=None):
                response = self.delegate.submit(request, interrupt=interrupt)
                details = dict(response.error.details)
                details.pop("resultArtifact", None)
                return Response(False, error=replace(response.error, details=details),
                                operation_handle=response.operation_handle)

        interrupt = threading.Event()
        interrupt.set()
        with local_quality_client(args, "run", plan["plan_id"]) as client:
            with self.assertRaises(batches.Failure) as missing:
                cli_client.run(RemoveInterruptedArtifact(client), plan_id=plan["plan_id"], interrupt=interrupt)
        self.assertEqual(missing.exception.code, "operation_handle_invalid")

        # A fresh plan/run pair keeps this probe independent from the persisted
        # failed operation above; only the authenticated artifact payload is
        # fault-injected, while the real handle and response remain unchanged.
        with local_quality_client(args, "plan", "b1") as client:
            second_plan = cli_client.plan(client, batch="b1", gate="staging")[1]
        with local_quality_client(args, "run", second_plan["plan_id"]) as client:
            actual_reader = cli_client._read_result

            def contradictory_owner_outcome(port, reference):
                status, data = actual_reader(port, reference)
                return status, {**data, "outcome": "passed"}

            with patch("starlings.cli_client._read_result", side_effect=contradictory_owner_outcome):
                with self.assertRaises(batches.Failure) as malformed:
                    cli_client.run(client, plan_id=second_plan["plan_id"], interrupt=interrupt)
        self.assertEqual(malformed.exception.code, "owner_result_unavailable")

    def test_interrupted_run_rejects_coherent_wrong_artifact_resource(self):
        from dataclasses import replace
        from unittest.mock import patch
        from starlings.service import Response
        from starlings import service_artifacts

        args = SimpleNamespace(state_dir=self.fixture.state, directory=self.fixture.project)
        with local_quality_client(args, "plan", "b1") as client:
            plan = cli_client.plan(client, batch="b1", gate="staging")[1]

        class WrongResourceInterruptedArtifact:
            def __init__(self, delegate):
                self.delegate = delegate
                self.wrong_reference = None
                self.artifact_data = None

            def call(self, request):
                return self.delegate.call(request)

            def submit(self, request, *, interrupt=None):
                response = self.delegate.submit(request, interrupt=interrupt)
                original_reference = cli_client._plain(response.error.details["resultArtifact"])
                status, data = original_reader(self.delegate, original_reference)
                assert status == "failed"
                payload = {"status": status, "data": data}
                envelope = {
                    "schema": original_reference["schema"],
                    "profile": original_reference["profile"],
                    "kind": original_reference["kind"],
                    "resourceId": plan["plan_id"],
                    "authorityScope": original_reference["authorityScope"],
                    "payload": payload,
                }
                encoded = service_artifacts._canonical(envelope)
                wrong_reference = {**original_reference, "resourceId": plan["plan_id"],
                                   "digest": hashlib.sha256(encoded).hexdigest(),
                                   "byteLength": len(encoded)}
                self.wrong_reference = wrong_reference
                self.artifact_data = (status, data)
                details = dict(response.error.details)
                details["resultArtifact"] = wrong_reference
                handle = dict(response.operation_handle)
                terminal = dict(handle["terminalOutcome"])
                terminal_error = dict(terminal["error"])
                terminal_error["details"] = details
                terminal["error"] = terminal_error
                handle["terminalOutcome"] = terminal
                return Response(False, error=replace(response.error, details=details),
                                operation_handle=handle)

        interrupt = threading.Event()
        interrupt.set()
        original_reader = cli_client._read_result
        with local_quality_client(args, "run", plan["plan_id"]) as client:
            adapted = WrongResourceInterruptedArtifact(client)
            def verified_resource_fault(port, reference):
                if reference == adapted.wrong_reference:
                    # Protocol fault injection: model a trusted reader
                    # returning the canonical, digest-bound artifact whose
                    # envelope names planId. The run body and request-bound
                    # terminal error otherwise remain coherent.
                    return adapted.artifact_data
                return original_reader(port, reference)

            try:
                with patch("starlings.cli_client._read_result", side_effect=verified_resource_fault):
                    cli_client.run(adapted, plan_id=plan["plan_id"], interrupt=interrupt)
            except batches.Failure as failure:
                caught = failure
            else:
                self.fail("coherent wrong-resource interrupted result was accepted")
        self.assertEqual(caught.status, "parked")
        self.assertEqual(caught.code, "owner_result_unavailable")

    def test_failed_run_and_failed_receipt_check_keep_legacy_exit_classes(self):
        failed = Fixture(policy=quality_policy(["python3", "-c", "raise SystemExit(7)"]))
        self.addCleanup(failed.close)
        self.prepare_fixture(failed)
        original = self.fixture
        self.fixture = failed
        try:
            code, planned = self.cli("plan", "b1", "--gate", "staging")
            self.assertEqual(code, 0, planned)
            code, run_result = self.cli("run", planned["data"]["plan_id"])
            self.assertEqual(code, 7, run_result)
            self.assertEqual(run_result["status"], "failed")
            self.assertIn("receipt_id", run_result["error"].get("data", {}))
            receipt = run_result["error"]["data"]["receipt_id"]
            code, checked = self.cli("check", receipt)
            self.assertEqual(code, 7, checked)
            self.assertEqual(checked["status"], "failed")
            self.assertEqual(checked["data"]["status"], "failed")
            self.assertFalse(checked["data"]["authorizes"])
        finally:
            self.fixture = original

    def test_fresh_unconfigured_state_and_enforced_record_fail_closed(self):
        path = self.fixture.state / "starlings-service.json"
        path.unlink()
        code, result = self.cli("plan", "b1", "--gate", "staging")
        self.assertEqual(code, 2, result)
        self.assertEqual(result["error"]["code"], "service_configuration")
        config = {
            "schema": 1, "authority": str(self.fixture.authority),
            "deploymentMode": "enforced", "modeGeneration": "enforced-v1",
        }
        path.write_text(json.dumps(config, sort_keys=True, separators=(",", ":")) + "\n")
        path.chmod(0o600)
        code, result = self.cli("plan", "b1", "--gate", "staging")
        self.assertEqual(code, 2, result)
        self.assertEqual(result["error"]["code"], "service_configuration")


if __name__ == "__main__":
    unittest.main()
