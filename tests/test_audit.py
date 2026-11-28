import io
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from fixtures import Fixture, mirror_policy
from starlings import audit, gitops, signer, store, upstream, verifier
from starlings import cli
from starlings.audit import AuditContext, AuditFailure
from starlings.cli import main
from starlings.policy import parse
from test_verifier import standard_policy


class AuditFoundationTests(unittest.TestCase):
    def test_store_rejects_audit_mutation_and_delete(self):
        with tempfile.TemporaryDirectory() as directory:
            with store.Store(Path(directory) / "state.db") as db:
                context = AuditContext("corr_test", "op_test", "test.method", "owner", "cooperative", "legacy", None)
                audit.append(db, context, "intent")
                event_id = db.connection.execute("SELECT id FROM audit_events").fetchone()[0]
                with self.assertRaises(sqlite3.IntegrityError):
                    db.connection.execute("UPDATE audit_events SET event = 'changed' WHERE id = ?", (event_id,))
                with self.assertRaises(sqlite3.IntegrityError):
                    db.connection.execute("DELETE FROM audit_events WHERE id = ?", (event_id,))

    def test_git_logging_failure_before_write_prevents_ref_effect(self):
        fixture = Fixture(policy=standard_policy())
        self.addCleanup(fixture.close)
        with fixture.context() as ctx:
            sha = fixture.head("dev")
            context = AuditContext("corr_git", "cli_git", "authority.write", "cooperative-state-owner", "cooperative", "legacy", None)
            original = audit.append

            def fail_git(store_value, audit_context, event, **kwargs):
                if event == "git":
                    raise AuditFailure("injected", audit_context)
                return original(store_value, audit_context, event, **kwargs)

            with audit.operation_scope(ctx.store, context), patch.object(audit, "append", side_effect=fail_git):
                with self.assertRaises(AuditFailure):
                    gitops.update_ref(fixture.authority, "refs/heads/audit-test", sha, gitops.zero(fixture.authority))
            self.assertIsNone(gitops.ref_value(fixture.authority, "refs/heads/audit-test"))

    def test_upstream_write_logging_failure_prevents_git_subprocess(self):
        fixture = Fixture(policy=standard_policy())
        self.addCleanup(fixture.close)
        with fixture.context() as ctx:
            context = AuditContext("corr_upstream", "cli_upstream", "authority.publish", "cooperative-state-owner", "cooperative", "legacy", None)
            original = audit.append

            def fail_git(store_value, audit_context, event, **kwargs):
                if event == "git":
                    raise AuditFailure("injected", audit_context)
                return original(store_value, audit_context, event, **kwargs)

            with audit.operation_scope(ctx.store, context), patch.object(audit, "append", side_effect=fail_git), patch.object(upstream.subprocess, "run") as subprocess_run:
                with self.assertRaises(AuditFailure):
                    upstream.run(fixture.authority, "push", "--atomic", "https://user:secret@example.test/repo", "refs/heads/main")
            subprocess_run.assert_not_called()

    def test_upstream_git_call_joins_public_scope_without_recording_remote(self):
        fixture = Fixture(policy=standard_policy())
        self.addCleanup(fixture.close)
        with fixture.context() as ctx, audit.scope(ctx.store, method="authority.sync"):
            # Replace the remote for this actual file-protocol ls-remote probe.
            policy = parse(mirror_policy(fixture.authority))
            heads = upstream.heads(fixture.authority, policy)
            self.assertEqual(len(heads), 2)
            upstream.fetch(fixture.authority, policy, heads)
            fake_result = upstream.subprocess.CompletedProcess(["git"], 0, "", "")
            with patch.object(upstream.subprocess, "run", return_value=fake_result):
                upstream.run(fixture.authority, "ls-remote", "https://user:secret@example.test/repo")
            rows = ctx.store.connection.execute("SELECT record FROM audit_events WHERE event = 'git'").fetchall()
            self.assertTrue(rows)
            self.assertTrue(all("secret" not in row["record"] for row in rows))
            self.assertTrue(any(json.loads(row["record"])["operation"] == "fetch" for row in rows))

    def test_cli_non_success_result_is_not_a_completed_audit_outcome(self):
        fixture = Fixture(policy=standard_policy())
        self.addCleanup(fixture.close)
        with fixture.context():
            pass
        output = io.StringIO()
        with patch("sys.stdout", output), patch.object(cli, "_batch_command", return_value=("parked", {"example": True})):
            code = main(["status", "audit-batch", "--state-dir", str(fixture.state), "--directory", str(fixture.project), "--json"])
        self.assertNotEqual(code, 0)
        with fixture.context() as ctx:
            row = ctx.store.connection.execute("SELECT record FROM audit_events WHERE event = 'outcome'").fetchone()
            self.assertEqual(json.loads(row["record"])["outcome"], "returned:parked")

    def test_cli_run_correlates_git_and_check_evidence_without_changing_content_id(self):
        fixture = Fixture(policy=standard_policy())
        self.addCleanup(fixture.close)
        with fixture.context() as ctx:
            verifier.trust(ctx, str(fixture.authority), fixture.head("dev"), "review:policy")
        with fixture.context() as ctx:
            signer.init(ctx.root)
        fixture.call("prepare", "audit-batch", ["ledger"], str(fixture.authority))
        work = fixture.call("assign", "audit-batch", "solo", "ledger", "worker", [])
        head = fixture.work(work[1]["worktree"], {"ledger.txt": "total = 1\n"}, "audit check candidate")
        fixture.call("handoff", "audit-batch", "solo", head, "review:solo", [])
        fixture.call("assemble", "audit-batch", "ledger")
        fixture.call("freeze", "audit-batch", "ledger")
        staged = fixture.call("stage", "audit-batch", ["ledger"])
        candidate_id = staged[1]["candidates"][0]["id"]
        with fixture.context() as ctx:
            _, plan = verifier.plan(ctx, "audit-batch", "staging", candidate_id)

        service_configuration = {
            "schema": 1,
            "authority": str(fixture.authority),
            "deploymentMode": "cooperative",
            "modeGeneration": "audit-cli-test-v1",
        }
        service_record = fixture.state / "starlings-service.json"
        service_record.write_text(json.dumps(service_configuration, sort_keys=True, separators=(",", ":")) + "\n")
        service_record.chmod(0o600)

        output = io.StringIO()
        with patch("sys.stdout", output):
            code = main(["run", plan["plan_id"], "--state-dir", str(fixture.state), "--directory", str(fixture.project), "--json"])
        self.assertEqual(code, 0, output.getvalue())
        response = json.loads(output.getvalue())
        receipt_id = response["data"]["receipt_id"]
        with fixture.context() as ctx:
            operations = ctx.store.connection.execute(
                "SELECT id, principal_id FROM operations WHERE method='run.start' ORDER BY created",
            ).fetchall()
            self.assertEqual(len(operations), 1)
            self.assertEqual(operations[0]["principal_id"], "cooperative-local-owner")
            run_operation_id = operations[0]["id"]
            audit_rows = ctx.store.connection.execute("SELECT correlation_id, operation_id, event, record FROM audit_events WHERE event IN ('intent', 'git', 'check-evidence', 'outcome') ORDER BY rowid").fetchall()
            rows = [json.loads(row["record"]) for row in audit_rows if row["operation_id"] == run_operation_id]
            self.assertTrue(rows)
            self.assertTrue(any(row["event"] == "git" and row["status"] == 0 for row in rows), rows)
            evidence_refs = [row for row in rows if row["event"] == "check-evidence"]
            self.assertTrue(evidence_refs)
            self.assertEqual({row["correlationId"] for row in rows}, {audit_rows[-1]["correlation_id"]})
            self.assertTrue(all("peerUid" not in row["authorityEvaluations"][0] for row in rows))
            evaluation = rows[0]["authorityEvaluations"][0]
            self.assertEqual(evaluation["rule"], "run.start")
            self.assertEqual(evaluation["requiredAuthority"], "policy_role")
            self.assertEqual(evaluation["mode"], "cooperative")
            self.assertEqual(evaluation["result"], "authorized_policy")
            checked = verifier.check(ctx, receipt_id)
            self.assertEqual(checked[0], "ok")
            self.assertEqual(checked[1]["receipt"]["evidence"][0], ctx.store.connection.execute("SELECT evidence_id FROM evidence WHERE run_id = (SELECT run_id FROM receipts WHERE id = ?) ORDER BY position LIMIT 1", (receipt_id,)).fetchone()[0])
            serialized = " ".join(row["record"] for row in audit_rows)
            self.assertNotIn(str(fixture.state), serialized)
            self.assertNotIn(str(fixture.project), serialized)

    def test_contextvars_keep_concurrent_correlations_separate(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.db"
            with store.Store(path) as db:
                pass

            def write(index):
                with store.Store(path) as db:
                    context = AuditContext(f"corr_{index}", f"op_{index}", "cli.status", "owner", "cooperative", "legacy", None)
                    with audit.operation_scope(db, context):
                        outer = audit.current()[1]
                        nested = AuditContext(f"nested_{index}", f"nested_op_{index}", "nested", "owner", "cooperative", "legacy", None)
                        with audit.operation_scope(db, nested):
                            self.assertEqual(audit.current()[1].correlation_id, f"nested_{index}")
                        self.assertIs(audit.current()[1], outer)
                    with audit.scope(db, method="cli.status", correlation_id=context.correlation_id, operation_id=context.operation_id):
                        audit.record_git(operation="fetch", status=0)

            with ThreadPoolExecutor(max_workers=2) as pool:
                list(pool.map(write, (1, 2)))
            with store.Store(path) as db:
                rows = db.connection.execute("SELECT correlation_id, operation_id, event FROM audit_events").fetchall()
                grouped = {}
                for row in rows:
                    grouped.setdefault(row["operation_id"], set()).add(row["correlation_id"])
                self.assertEqual(grouped, {"op_1": {"corr_1"}, "op_2": {"corr_2"}})
