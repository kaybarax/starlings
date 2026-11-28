import json
import os
from pathlib import Path
import sqlite3
import shutil
import tempfile
import unittest

from starlings import migrations, store


class StoreMigrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        os.chmod(self.root, 0o700)
        self.path = self.root / "starlings.db"

    def schema6(self, task_check=None):
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        for statement in store.SCHEMA_V7.split(";"):
            if statement.strip():
                if task_check is not None and statement.lstrip().startswith("CREATE TABLE IF NOT EXISTS tasks("):
                    statement = statement.replace("'assigned'", task_check)
                connection.execute(statement)
        connection.execute("INSERT INTO schema_version(version) VALUES (6)")
        connection.execute("INSERT INTO batches VALUES ('b1', 'project', '/authority.git', '/mirror.git', 'staging', 'release', 'policy-digest', '{\"authority\":{}}', 'base', '', 1)")
        connection.execute("INSERT INTO lanes(batch, name, position, tip) VALUES ('b1', 'ledger', 0, 'commit-a')")
        connection.execute("INSERT INTO tasks(batch, name, lane, owner, seq, worktree, branch, state, head, review) VALUES ('b1', 'task-a', 'ledger', 'worker', 1, '/work', 'branch', 'included', 'commit-a', 'review-a')")
        connection.execute("INSERT INTO trusted_policies(authority, digest, commit_sha, review, previous_digest, trusted_at) VALUES ('/authority.git', 'digest', 'commit-a', 'review', NULL, 1.5)")
        connection.execute("INSERT INTO plans VALUES ('plan-a', 'b1', 'gate', 'candidate-a', '{\"id\":\"candidate-a\"}', '{\"plan\":1}', '{\"policy\":1}', '/authority.git', 'release', '[]', '[]', 1)")
        connection.execute("INSERT INTO runs(id, plan_id, owner, state, started) VALUES ('run-a', 'plan-a', 'worker', 'completed', 1)")
        connection.execute("INSERT INTO receipts VALUES ('receipt-a', 'run-a', 'plan-a', '/authority.git', 'passed', '{\"receipt\":1}', 'signature-bytes', 2)")
        connection.execute("INSERT INTO authority_journal(id, operation, state, details, created, updated) VALUES ('journal-a', 'publish', 'pending', '{\"release\":\"abc\"}', 1, 2)")
        connection.commit()
        return connection

    def schema16(self):
        connection = sqlite3.connect(self.path)
        for statement in store._schema_statements(store.SCHEMA_V16):
            connection.execute(statement)
        connection.execute("CREATE UNIQUE INDEX operations_idempotency_key_unique ON operations(idempotency_key) WHERE idempotency_key IS NOT NULL")
        connection.execute("INSERT INTO schema_version(version) VALUES (16)")
        connection.execute("CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, name TEXT NOT NULL)")
        connection.execute("INSERT INTO schema_migrations(version,name) VALUES (16,'initialize-schema-16')")
        connection.commit()
        connection.close()

    def test_schema16_to18_adds_attempt_and_trunk_candidate_tables(self):
        self.schema16()
        preview = store.migration_preview(self.path)
        self.assertEqual(preview["from_version"], 16)
        self.assertEqual(preview["to_version"], 18)
        self.assertEqual(preview["steps"], [16, 17])
        with store.Store(self.path) as migrated:
            connection = migrated.connection
            connection.execute("PRAGMA foreign_keys=OFF")
            connection.execute("INSERT INTO runs(id,plan_id,owner,state,started) VALUES ('attempt-run','missing-plan','test','failed',1)")
            connection.execute("INSERT INTO run_attempt_starts VALUES ('attempt-run','journey',1,'{}','" + "a" * 64 + "',1)")
            connection.execute("INSERT INTO run_attempt_outcomes VALUES ('attempt-run','journey',1,'{}','" + "b" * 64 + "',2)")
            connection.execute("PRAGMA foreign_keys=ON")
            for table in ("run_attempt_starts", "run_attempt_outcomes"):
                with self.assertRaisesRegex(sqlite3.IntegrityError, "immutable"):
                    connection.execute(f"UPDATE {table} SET ordinal=2 WHERE run_id='attempt-run'")
                with self.assertRaisesRegex(sqlite3.IntegrityError, "immutable"):
                    connection.execute(f"DELETE FROM {table} WHERE run_id='attempt-run'")
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("INSERT INTO run_attempt_outcomes VALUES ('attempt-run','journey',2,'{}','" + "c" * 64 + "',3)")
            self.assertEqual(connection.execute("SELECT version FROM schema_version").fetchone()[0], 18)

    @staticmethod
    def drop_schema14_resolution(connection):
        for name in ("provenance_park_resolutions_no_update", "provenance_park_resolutions_no_delete"):
            connection.execute(f"DROP TRIGGER {name}")
        connection.execute("DROP INDEX provenance_park_resolutions_target")
        connection.execute("DROP TABLE provenance_park_resolutions")

    @staticmethod
    def drop_schema18(connection):
        for name in (
            "trunk_candidate_inputs_no_update", "trunk_candidate_inputs_no_delete",
            "trunk_candidates_no_update", "trunk_candidates_no_delete",
            "trunk_candidate_plan_bindings_no_update", "trunk_candidate_plan_bindings_no_delete",
            "trunk_candidate_failures_no_update", "trunk_candidate_failures_no_delete",
        ):
            connection.execute(f"DROP TRIGGER {name}")
        connection.execute("DROP INDEX trunk_candidates_target")
        connection.execute("PRAGMA foreign_keys=OFF")
        connection.execute("DROP TABLE trunk_candidate_plan_bindings")
        connection.execute("DROP TABLE trunk_candidate_failures")
        connection.execute("DROP TABLE trunk_candidates")
        connection.execute("DROP TABLE trunk_candidate_inputs")

    @staticmethod
    def drop_schema17(connection):
        StoreMigrationTests.drop_schema18(connection)
        for name in (
            "run_attempt_starts_no_update", "run_attempt_starts_no_delete",
            "run_attempt_outcomes_no_update", "run_attempt_outcomes_no_delete",
        ):
            connection.execute(f"DROP TRIGGER {name}")
        connection.execute("DROP TABLE run_attempt_outcomes")
        connection.execute("DROP TABLE run_attempt_starts")

    @staticmethod
    def drop_schema16(connection):
        StoreMigrationTests.drop_schema17(connection)
        connection.execute("PRAGMA foreign_keys=OFF")
        for name in (
            "test_weakening_comparisons_no_update", "test_weakening_comparisons_no_delete",
            "plan_weakening_comparisons_no_update", "plan_weakening_comparisons_no_delete",
            "test_weakening_authorizations_no_update", "test_weakening_authorizations_no_delete",
            "promotion_test_weakening_authorizations_no_update", "promotion_test_weakening_authorizations_no_delete",
        ):
            connection.execute(f"DROP TRIGGER {name}")
        for name in (
            "promotion_test_weakening_authorizations", "test_weakening_authorizations",
            "test_weakening_approvals", "plan_weakening_comparisons", "test_weakening_comparisons",
        ):
            connection.execute(f"DROP TABLE {name}")

    @staticmethod
    def drop_schema15(connection):
        StoreMigrationTests.drop_schema16(connection)
        for name in ("approval_authorizations_no_update", "approval_authorizations_no_delete"):
            connection.execute(f"DROP TRIGGER {name}")
        connection.execute("DROP TABLE approval_authorizations")
        connection.execute("ALTER TABLE approvals DROP COLUMN identity_kind")
        promotion_v14 = next(
            statement for statement in store._schema_statements(store.SCHEMA_V14)
            if statement.strip().startswith("CREATE TABLE IF NOT EXISTS promotions")
        )
        connection.execute("ALTER TABLE promotions RENAME TO promotions_v15")
        connection.execute(promotion_v14)
        connection.execute(
            "INSERT INTO promotions SELECT id,batch,gate,plan_id,receipt_id,candidate_id,approvals,authority,repository,target,old,new,tree,parents,sources,state,observed,resolution,record_id,record,created,finished FROM promotions_v15"
        )
        connection.execute("DROP TABLE promotions_v15")

    def schema7(self):
        self.schema6().close()
        with store.Store(self.path) as migrated:
            migrated.connection.execute(
                "INSERT INTO authority_journal(id, operation, state, details, created, updated) VALUES ('schema7-row', 'publish', 'pending', '{}', 4, 5)"
            )
        shutil.rmtree(self.root / "migration-backups")
        connection = sqlite3.connect(self.path)
        self.drop_schema15(connection)
        connection.execute("DROP TABLE operations")
        connection.execute("DROP TRIGGER audit_events_no_update")
        connection.execute("DROP TRIGGER audit_events_no_delete")
        connection.execute("DROP TABLE audit_events")
        for name in (
            "provenance_baselines_no_update", "provenance_baselines_no_delete",
            "staged_candidate_provenance_no_update", "staged_candidate_provenance_no_delete",
        ):
            connection.execute(f"DROP TRIGGER {name}")
        for name in ("provenance_parks_no_update", "provenance_parks_no_delete"):
            connection.execute(f"DROP TRIGGER {name}")
        self.drop_schema14_resolution(connection)
        connection.execute("DROP INDEX provenance_parks_target")
        connection.execute("DROP TABLE provenance_parks")
        for name in ("release_window_inputs_no_update", "release_window_inputs_no_delete"):
            connection.execute(f"DROP TRIGGER {name}")
        connection.execute("DROP TABLE release_window_inputs")
        connection.execute("DROP TABLE provenance_active_baselines")
        connection.execute("DROP TABLE staged_candidate_provenance")
        connection.execute("DROP TABLE provenance_baselines")
        connection.execute("DROP TABLE release_windows")
        connection.execute("UPDATE schema_version SET version = 7")
        connection.execute("DELETE FROM schema_migrations")
        connection.execute("INSERT INTO schema_migrations(version, name) VALUES (7, 'initialize-schema-7')")
        connection.commit()
        return connection

    def schema8_with_operation(self):
        connection = sqlite3.connect(self.path)
        for statement in store.SCHEMA_V8.split(";"):
            if statement.strip():
                connection.execute(statement)
        connection.execute("CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, name TEXT NOT NULL)")
        connection.execute("INSERT INTO schema_migrations VALUES (8, 'initialize-schema-8')")
        connection.execute("INSERT INTO schema_version VALUES (8)")
        connection.execute(
            "INSERT INTO operations VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "op_historical", "policy.trust", "legacy-principal", "cooperative", "old-generation",
                "d" * 64,
                '{"arguments":{"commitId":"abc","reviewRef":"historical"},"expected":{"expectedObjectId":"abc","expectedRef":"refs/heads/dev"},"method":"policy.trust"}',
                "accepted", "accepted", '[{"phase":"accepted","at":1}]', None, "[]", 1, 1, 1,
            ),
        )
        connection.commit()
        return connection

    def schema10(self):
        with store.Store(self.path) as initialized:
            initialized.connection.execute(
                "INSERT INTO audit_events(id, correlation_id, operation_id, event, record, created) VALUES ('audit-old', 'corr-old', 'op-old', 'outcome', '{}', 1)"
            )
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        self.drop_schema15(connection)
        for name in (
            "provenance_baselines_no_update", "provenance_baselines_no_delete",
            "staged_candidate_provenance_no_update", "staged_candidate_provenance_no_delete",
            "release_window_inputs_no_update", "release_window_inputs_no_delete",
            "provenance_parks_no_update", "provenance_parks_no_delete",
        ):
            connection.execute(f"DROP TRIGGER {name}")
        self.drop_schema14_resolution(connection)
        connection.execute("DROP INDEX provenance_parks_target")
        connection.execute("DROP TABLE provenance_parks")
        connection.execute("DROP TABLE release_window_inputs")
        connection.execute("DROP TABLE provenance_active_baselines")
        connection.execute("DROP TABLE staged_candidate_provenance")
        connection.execute("DROP TABLE provenance_baselines")
        connection.execute("DROP TABLE release_windows")
        connection.execute("UPDATE schema_version SET version = 10")
        connection.execute("DELETE FROM schema_migrations")
        connection.execute("INSERT INTO schema_migrations(version, name) VALUES (10, 'initialize-schema-10')")
        connection.commit()
        self.assertEqual(store._validate_database(connection), 10)
        return connection

    def schema11(self):
        with store.Store(self.path) as initialized:
            connection = initialized.connection
            connection.execute(
                "INSERT INTO release_windows(id, authority, target, operation_id, correlation_id, request_digest, state, outcome, evidence_json, version, opened, updated, closed) VALUES ('window-old', '/authority.git', 'refs/heads/main', 'op-old', 'corr-old', ?, 'ambiguous', NULL, '{}', 2, 1, 2, NULL)",
                ("a" * 64,),
            )
            connection.execute(
                "INSERT INTO provenance_baselines(record_id, authority, target_ref, baseline_head, record_json, created) VALUES ('baseline-old', '/authority.git', 'refs/heads/main', ?, '{}', 3)",
                ("b" * 40,),
            )
            connection.execute(
                "INSERT INTO staged_candidate_provenance(record_id, candidate_id, authority, target_ref, base_head, candidate_commit, first_parent, parents_json, candidate_record_json, assembly_record_json, policy_digest, evidence_refs_json, created) VALUES ('provenance-old', 'candidate-old', '/authority.git', 'refs/heads/main', ?, ?, ?, '[]', '{}', '{}', NULL, '[]', 4)",
                ("b" * 40, "c" * 40, "b" * 40),
            )
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        self.drop_schema15(connection)
        for name in ("release_window_inputs_no_update", "release_window_inputs_no_delete"):
            connection.execute(f"DROP TRIGGER {name}")
        for name in ("provenance_parks_no_update", "provenance_parks_no_delete"):
            connection.execute(f"DROP TRIGGER {name}")
        self.drop_schema14_resolution(connection)
        connection.execute("DROP INDEX provenance_parks_target")
        connection.execute("DROP TABLE provenance_parks")
        connection.execute("DROP TABLE release_window_inputs")
        connection.execute("DROP TABLE provenance_active_baselines")
        connection.execute("UPDATE schema_version SET version = 11")
        connection.execute("DELETE FROM schema_migrations")
        connection.execute("INSERT INTO schema_migrations(version, name) VALUES (11, 'initialize-schema-11')")
        connection.commit()
        self.assertEqual(store._validate_database(connection), 11)
        return connection

    def schema12_direct(self):
        with store.Store(self.path) as initialized:
            connection = initialized.connection
            connection.execute(
                "INSERT INTO release_windows(id, authority, target, operation_id, correlation_id, request_digest, state, outcome, evidence_json, version, opened, updated, closed) VALUES ('window-12', '/authority.git', 'refs/heads/main', 'op-12', 'corr-12', ?, 'ambiguous', NULL, '{}', 1, 1, 1, NULL)",
                ("c" * 64,),
            )
            connection.execute(
                "INSERT INTO release_window_inputs(window_id, inputs_json, digest, frozen) VALUES ('window-12', '{}', ?, 1)",
                ("d" * 64,),
            )
            connection.execute(
                "INSERT INTO provenance_baselines(record_id, authority, target_ref, baseline_head, record_json, created) VALUES ('baseline-12', '/authority.git', 'refs/heads/main', ?, '{}', 1)",
                ("e" * 40,),
            )
            connection.execute(
                "INSERT INTO provenance_active_baselines(authority, target_ref, record_id, version, updated) VALUES ('/authority.git', 'refs/heads/main', 'baseline-12', 4, 2)"
            )
        connection = sqlite3.connect(self.path)
        self.drop_schema15(connection)
        self.drop_schema14_resolution(connection)
        connection.execute("DROP TRIGGER provenance_parks_no_update")
        connection.execute("DROP TRIGGER provenance_parks_no_delete")
        connection.execute("DROP INDEX provenance_parks_target")
        connection.execute("DROP TABLE provenance_parks")
        connection.execute("UPDATE schema_version SET version = 12")
        connection.execute("DELETE FROM schema_migrations")
        connection.execute("INSERT INTO schema_migrations(version, name) VALUES (12, 'initialize-schema-12')")
        connection.commit()
        connection.close()
        return store.migration_preview(self.path)

    def schema13_direct(self):
        with store.Store(self.path) as initialized:
            initialized.connection.execute(
                "INSERT INTO provenance_parks(park_id, authority, target_ref, expected_head, observed_head, baseline_record_id, baseline_version, reason, created) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                ("provenance-park:" + "a" * 64, "/authority.git", "refs/heads/main", "b" * 40, "c" * 40, "baseline-provenance:" + "d" * 64, 3, "provenance-unexplained", 4),
            )
        connection = sqlite3.connect(self.path)
        self.drop_schema15(connection)
        connection.execute("DROP TRIGGER provenance_park_resolutions_no_update")
        connection.execute("DROP TRIGGER provenance_park_resolutions_no_delete")
        connection.execute("DROP INDEX provenance_park_resolutions_target")
        connection.execute("DROP TABLE provenance_park_resolutions")
        connection.execute("UPDATE schema_version SET version = 13")
        connection.execute("DELETE FROM schema_migrations")
        connection.execute("INSERT INTO schema_migrations(version, name) VALUES (13, 'initialize-schema-13')")
        connection.commit()
        connection.close()
        return store.migration_preview(self.path)

    def test_populated_schema6_migrates_preserving_ids_and_serialized_records(self):
        source = self.schema6()
        source.close()
        with store.Store(self.path) as migrated:
            connection = migrated.connection
            self.assertEqual(connection.execute("SELECT version FROM schema_version").fetchone()[0], 18)
            self.assertIn("provenance_active_baselines", store._tables(connection))
            self.assertEqual(connection.execute("SELECT count(*) FROM provenance_active_baselines").fetchone()[0], 0)
            self.assertEqual(connection.execute("SELECT count(*) FROM audit_events").fetchone()[0], 0)
            self.assertEqual(tuple(connection.execute("SELECT id, details FROM authority_journal").fetchone()), ("journal-a", '{"release":"abc"}'))
            self.assertEqual(tuple(connection.execute("SELECT authority, digest, commit_sha, review FROM trusted_policies").fetchone()), ("/authority.git", "digest", "commit-a", "review"))
            self.assertEqual(tuple(connection.execute("SELECT batch, name, lane, head, review FROM tasks").fetchone()), ("b1", "task-a", "ledger", "commit-a", "review-a"))
            self.assertEqual(tuple(connection.execute("SELECT id, run_id, plan_id, record, signature FROM receipts").fetchone()), ("receipt-a", "run-a", "plan-a", '{"receipt":1}', "signature-bytes"))
            self.assertEqual(connection.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            self.assertEqual(connection.execute("PRAGMA foreign_key_check").fetchall(), [])
        with store.Store(self.path) as reopened:
            self.assertEqual(reopened.connection.execute("SELECT version FROM schema_version").fetchone()[0], 18)
        backups = list((self.root / "migration-backups").glob("*.sqlite3"))
        self.assertEqual(len(backups), 1)
        self.assertEqual(backups[0].stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.root / "migration-backups").stat().st_mode & 0o777, 0o700)
        metadata = json.loads(Path(str(backups[0]) + ".json").read_text())
        self.assertEqual(metadata["source_schema"], 6)
        backup_connection = sqlite3.connect(backups[0])
        self.assertEqual(metadata["source_logical_sha256"], migrations.logical_digest(backup_connection))
        backup_connection.close()

    def test_schema14_promotion_migration_preserves_ci_receipt_proof_and_legacy_ledger(self):
        self.schema6().close()
        with store.Store(self.path) as current:
            connection = current.connection
            connection.execute(
                "INSERT INTO promotions(id,batch,gate,plan_id,receipt_id,candidate_id,approvals,authority,repository,target,old,new,tree,parents,sources,state,observed,resolution,record_id,record,created,finished) VALUES ('promotion-old','b1','release','plan-a','receipt-a','candidate-a','[]','/authority.git','/authority.git','refs/heads/release','a','b','c','[\"a\",\"b\"]','{}','landed','b',NULL,'promotion:old','{\"kind\":\"promotion\"}',3,4)"
            )
            self.drop_schema15(connection)
            connection.execute("UPDATE schema_version SET version=14")
            connection.execute("DELETE FROM schema_migrations")
            connection.execute("INSERT INTO schema_migrations(version,name) VALUES (14,'initialize-schema-14')")
        with store.Store(self.path) as migrated:
            connection = migrated.connection
            row = connection.execute("SELECT * FROM promotions WHERE id='promotion-old'").fetchone()
            self.assertEqual((row["receipt_id"], row["proof_kind"], row["proof_id"], row["record_id"], row["record"]), ("receipt-a", "ci-receipt", "receipt-a", "promotion:old", '{"kind":"promotion"}'))
            self.assertEqual(connection.execute("SELECT version FROM schema_version").fetchone()[0], 18)
            self.assertEqual([tuple(item) for item in connection.execute("SELECT version,name FROM schema_migrations ORDER BY version")], [(14, "initialize-schema-14"), (15, "add-approval-only-authorization-proofs"), (16, "add-test-weakening-authorization"), (17, "record-immutable-run-attempts"), (18, "record-trunk-candidate-inputs-and-outputs")])

    def test_schema15_to16_preserves_c19_proofs_receipts_and_promotions(self):
        self.schema6().close()
        with store.Store(self.path) as current:
            connection = current.connection
            connection.execute(
                "INSERT INTO approval_authorizations(id,plan_id,candidate_id,target,base,commit_sha,policy_digest,required,approvals,intent_at,record,created) VALUES ('approval-auth-old','plan-a','candidate-a','refs/heads/release','base','commit','policy',1,'[]',1,'{\"kind\":\"approval-authorization\"}',1)"
            )
            connection.execute(
                "INSERT INTO promotions(id,batch,gate,plan_id,receipt_id,proof_kind,proof_id,candidate_id,approvals,authority,repository,target,old,new,tree,parents,sources,state,record_id,record,created) VALUES ('promotion-old','b1','release','plan-a','receipt-a','ci-receipt','receipt-a','candidate-a','[]','/authority.git','/authority.git','refs/heads/release','base','commit','tree','[]','{}','landed','promotion-old','{\"kind\":\"promotion\"}',1)"
            )
            self.drop_schema16(connection)
            connection.execute("UPDATE schema_version SET version=15")
            connection.execute("DELETE FROM schema_migrations")
            connection.execute("INSERT INTO schema_migrations(version,name) VALUES (15,'initialize-schema-15')")
        with store.Store(self.path) as migrated:
            connection = migrated.connection
            self.assertEqual(connection.execute("SELECT version FROM schema_version").fetchone()[0], 18)
            self.assertEqual(tuple(connection.execute("SELECT id,record FROM approval_authorizations").fetchone()), ("approval-auth-old", '{"kind":"approval-authorization"}'))
            row = connection.execute("SELECT id,proof_kind,proof_id,receipt_id,record FROM promotions").fetchone()
            self.assertEqual(tuple(row), ("promotion-old", "ci-receipt", "receipt-a", "receipt-a", '{"kind":"promotion"}'))
            self.assertEqual(tuple(connection.execute("SELECT id,record FROM receipts").fetchone()), ("receipt-a", '{"receipt":1}'))
            self.assertEqual(connection.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            self.assertEqual(connection.execute("PRAGMA foreign_key_check").fetchall(), [])

    def test_populated_schema7_migrates_without_fabricating_older_ledger_steps(self):
        self.schema7().close()
        with store.Store(self.path) as migrated:
            connection = migrated.connection
            self.assertEqual(connection.execute("SELECT version FROM schema_version").fetchone()[0], 18)
            self.assertEqual(
                tuple(connection.execute("SELECT id, details FROM authority_journal WHERE id = 'schema7-row'").fetchone()),
                ("schema7-row", "{}"),
            )
            self.assertEqual(
                [tuple(row) for row in connection.execute("SELECT version, name FROM schema_migrations ORDER BY version")],
                [(7, "initialize-schema-7"), (8, "create-durable-operations"), (9, "add-operation-idempotency-keys"), (10, "add-audit-events"), (11, "add-release-windows-and-provenance"), (12, "freeze-release-window-inputs"), (13, "park-unexplained-provenance-heads"), (14, "add-reviewed-provenance-park-resolutions"), (15, "add-approval-only-authorization-proofs"), (16, "add-test-weakening-authorization"), (17, "record-immutable-run-attempts"), (18, "record-trunk-candidate-inputs-and-outputs")],
            )
            self.assertEqual(connection.execute("SELECT count(*) FROM operations").fetchone()[0], 0)
        backups = list((self.root / "migration-backups").glob("*.sqlite3"))
        self.assertEqual(len(backups), 1)
        metadata = json.loads(Path(str(backups[0]) + ".json").read_text())
        self.assertEqual(metadata["source_schema"], 7)

    def test_schema8_migration_preserves_accepted_operation_without_manufacturing_key(self):
        self.schema8_with_operation().close()
        with store.Store(self.path) as migrated:
            connection = migrated.connection
            self.assertEqual(connection.execute("SELECT version FROM schema_version").fetchone()[0], 18)
            row = connection.execute(
                "SELECT id, state, request_digest, request_json, idempotency_key FROM operations WHERE id = 'op_historical'"
            ).fetchone()
            self.assertEqual(tuple(row), (
                "op_historical", "accepted", "d" * 64,
                '{"arguments":{"commitId":"abc","reviewRef":"historical"},"expected":{"expectedObjectId":"abc","expectedRef":"refs/heads/dev"},"method":"policy.trust"}',
                None,
            ))
            self.assertEqual(
                [tuple(row) for row in connection.execute("SELECT version, name FROM schema_migrations ORDER BY version")],
                [(8, "initialize-schema-8"), (9, "add-operation-idempotency-keys"), (10, "add-audit-events"), (11, "add-release-windows-and-provenance"), (12, "freeze-release-window-inputs"), (13, "park-unexplained-provenance-heads"), (14, "add-reviewed-provenance-park-resolutions"), (15, "add-approval-only-authorization-proofs"), (16, "add-test-weakening-authorization"), (17, "record-immutable-run-attempts"), (18, "record-trunk-candidate-inputs-and-outputs")],
            )

    def test_schema9_migration_preserves_existing_idempotency_and_legacy_ledger_marker(self):
        with store.Store(self.path) as current:
            connection = current.connection
            connection.execute(
                "INSERT INTO operations(id, method, principal_id, service_mode, mode_generation, idempotency_key, request_digest, request_json, state, phase, progress_json, evidence_json, created, updated, version) VALUES ('op-nine', 'policy.trust', 'owner', 'cooperative', 'g1', 'key-nine', ?, '{}', 'accepted', 'accepted', '[]', '[]', 1, 1, 1)",
                ("a" * 64,),
            )
            self.drop_schema15(connection)
            connection.execute("DROP TRIGGER audit_events_no_update")
            connection.execute("DROP TRIGGER audit_events_no_delete")
            connection.execute("DROP TABLE audit_events")
            for name in ("release_window_inputs_no_update", "release_window_inputs_no_delete"):
                connection.execute(f"DROP TRIGGER {name}")
            connection.execute("DROP TABLE release_window_inputs")
            connection.execute("DROP TABLE provenance_active_baselines")
            for name in (
                "provenance_baselines_no_update", "provenance_baselines_no_delete",
                "staged_candidate_provenance_no_update", "staged_candidate_provenance_no_delete",
            ):
                connection.execute(f"DROP TRIGGER {name}")
            for name in ("provenance_parks_no_update", "provenance_parks_no_delete"):
                connection.execute(f"DROP TRIGGER {name}")
            self.drop_schema14_resolution(connection)
            connection.execute("DROP INDEX provenance_parks_target")
            connection.execute("DROP TABLE provenance_parks")
            connection.execute("DROP TABLE staged_candidate_provenance")
            connection.execute("DROP TABLE provenance_baselines")
            connection.execute("DROP TABLE release_windows")
            connection.execute("UPDATE schema_version SET version = 9")
            connection.execute("DELETE FROM schema_migrations")
            connection.execute("INSERT INTO schema_migrations(version, name) VALUES (9, 'initialize-schema-9')")
        with store.Store(self.path) as migrated:
            connection = migrated.connection
            self.assertEqual(connection.execute("SELECT version FROM schema_version").fetchone()[0], 18)
            self.assertEqual(tuple(connection.execute("SELECT id, idempotency_key, state FROM operations WHERE id = 'op-nine'").fetchone()), ("op-nine", "key-nine", "accepted"))
            self.assertEqual([tuple(row) for row in connection.execute("SELECT version, name FROM schema_migrations ORDER BY version")], [(9, "initialize-schema-9"), (10, "add-audit-events"), (11, "add-release-windows-and-provenance"), (12, "freeze-release-window-inputs"), (13, "park-unexplained-provenance-heads"), (14, "add-reviewed-provenance-park-resolutions"), (15, "add-approval-only-authorization-proofs"), (16, "add-test-weakening-authorization"), (17, "record-immutable-run-attempts"), (18, "record-trunk-candidate-inputs-and-outputs")])

    def test_schema10_migration_adds_release_and_provenance_storage_as_one_transition(self):
        self.schema10().close()
        preview = store.migration_preview(self.path)
        self.assertEqual(preview["steps"], [10, 11, 12, 13, 14, 15, 16, 17])
        with store.Store(self.path) as migrated:
            connection = migrated.connection
            self.assertEqual(connection.execute("SELECT version FROM schema_version").fetchone()[0], 18)
            self.assertEqual(tuple(connection.execute("SELECT id, record FROM audit_events WHERE id = 'audit-old'").fetchone()), ("audit-old", "{}"))
            self.assertEqual(
                [tuple(row) for row in connection.execute("SELECT version, name FROM schema_migrations ORDER BY version")],
                [(10, "initialize-schema-10"), (11, "add-release-windows-and-provenance"), (12, "freeze-release-window-inputs"), (13, "park-unexplained-provenance-heads"), (14, "add-reviewed-provenance-park-resolutions"), (15, "add-approval-only-authorization-proofs"), (16, "add-test-weakening-authorization"), (17, "record-immutable-run-attempts"), (18, "record-trunk-candidate-inputs-and-outputs")],
            )
            connection.execute(
                "INSERT INTO provenance_baselines(record_id, authority, target_ref, baseline_head, record_json, created) VALUES ('base-1', 'authority', 'refs/heads/main', 'head-a', '{}', 1)"
            )
            connection.execute(
                "INSERT INTO staged_candidate_provenance(record_id, candidate_id, authority, target_ref, base_head, candidate_commit, first_parent, parents_json, candidate_record_json, assembly_record_json, policy_digest, evidence_refs_json, created) VALUES ('candidate-1', 'candidate:1', 'authority', 'refs/heads/main', 'head-a', 'commit-a', 'head-a', '[\"head-a\",\"staging-a\"]', '{}', '{}', NULL, '[]', 2)"
            )
            with self.assertRaisesRegex(sqlite3.IntegrityError, "immutable"):
                connection.execute("UPDATE provenance_baselines SET record_json = '{\"changed\":true}' WHERE record_id = 'base-1'")
            with self.assertRaisesRegex(sqlite3.IntegrityError, "immutable"):
                connection.execute("DELETE FROM staged_candidate_provenance WHERE record_id = 'candidate-1'")
            self.assertEqual(connection.execute("PRAGMA integrity_check").fetchone()[0], "ok")
        backup = sqlite3.connect(next((self.root / "migration-backups").glob("*.sqlite3")))
        self.assertEqual(backup.execute("SELECT version FROM schema_version").fetchone()[0], 10)
        self.assertEqual(backup.execute("SELECT id FROM audit_events WHERE id = 'audit-old'").fetchone()[0], "audit-old")
        backup.close()

    def test_schema11_migration_preserves_open_window_and_provenance_history(self):
        self.schema11().close()
        with store.Store(self.path) as migrated:
            connection = migrated.connection
            self.assertEqual(connection.execute("SELECT version FROM schema_version").fetchone()[0], 18)
            self.assertEqual(tuple(connection.execute("SELECT id, state, version FROM release_windows WHERE id = 'window-old'").fetchone()), ("window-old", "ambiguous", 2))
            self.assertEqual(tuple(connection.execute("SELECT record_id, baseline_head FROM provenance_baselines").fetchone()), ("baseline-old", "b" * 40))
            self.assertEqual(tuple(connection.execute("SELECT record_id, candidate_commit FROM staged_candidate_provenance").fetchone()), ("provenance-old", "c" * 40))
            self.assertEqual([tuple(row) for row in connection.execute("SELECT version, name FROM schema_migrations ORDER BY version")], [(11, "initialize-schema-11"), (12, "freeze-release-window-inputs"), (13, "park-unexplained-provenance-heads"), (14, "add-reviewed-provenance-park-resolutions"), (15, "add-approval-only-authorization-proofs"), (16, "add-test-weakening-authorization"), (17, "record-immutable-run-attempts"), (18, "record-trunk-candidate-inputs-and-outputs")])
            self.assertEqual(connection.execute("PRAGMA integrity_check").fetchone()[0], "ok")

    def test_direct_populated_schema12_migration_preserves_active_pointer_and_window(self):
        preview = self.schema12_direct()
        self.assertEqual(preview["steps"], [12, 13, 14, 15, 16, 17])
        with store.Store(self.path) as migrated:
            connection = migrated.connection
            self.assertEqual(connection.execute("SELECT version FROM schema_version").fetchone()[0], 18)
            self.assertEqual(tuple(connection.execute("SELECT id, state FROM release_windows WHERE id='window-12'").fetchone()), ("window-12", "ambiguous"))
            self.assertEqual(tuple(connection.execute("SELECT window_id, inputs_json FROM release_window_inputs").fetchone()), ("window-12", "{}"))
            self.assertEqual(tuple(connection.execute("SELECT authority, target_ref, record_id, version FROM provenance_active_baselines").fetchone()), ("/authority.git", "refs/heads/main", "baseline-12", 4))
            self.assertEqual(connection.execute("SELECT count(*) FROM provenance_parks").fetchone()[0], 0)
            self.assertEqual([tuple(row) for row in connection.execute("SELECT version, name FROM schema_migrations ORDER BY version")], [(12, "initialize-schema-12"), (13, "park-unexplained-provenance-heads"), (14, "add-reviewed-provenance-park-resolutions"), (15, "add-approval-only-authorization-proofs"), (16, "add-test-weakening-authorization"), (17, "record-immutable-run-attempts"), (18, "record-trunk-candidate-inputs-and-outputs")])

    def test_direct_populated_schema13_migration_preserves_park_and_initializer_ledger(self):
        preview = self.schema13_direct()
        self.assertEqual(preview["steps"], [13, 14, 15, 16, 17])
        with store.Store(self.path) as migrated:
            connection = migrated.connection
            self.assertEqual(connection.execute("SELECT version FROM schema_version").fetchone()[0], 18)
            self.assertEqual(
                tuple(connection.execute("SELECT park_id, authority, target_ref, expected_head, observed_head, baseline_record_id, baseline_version FROM provenance_parks").fetchone()),
                ("provenance-park:" + "a" * 64, "/authority.git", "refs/heads/main", "b" * 40, "c" * 40, "baseline-provenance:" + "d" * 64, 3),
            )
            self.assertEqual(
                [tuple(row) for row in connection.execute("SELECT version, name FROM schema_migrations ORDER BY version")],
                [(13, "initialize-schema-13"), (14, "add-reviewed-provenance-park-resolutions"), (15, "add-approval-only-authorization-proofs"), (16, "add-test-weakening-authorization"), (17, "record-immutable-run-attempts"), (18, "record-trunk-candidate-inputs-and-outputs")],
            )

    def test_malformed_schema7_operation_table_collision_is_refused_before_backup(self):
        self.schema7().close()
        connection = sqlite3.connect(self.path)
        connection.execute("CREATE TABLE operations(id TEXT PRIMARY KEY)")
        connection.commit()
        before = migrations.logical_digest(connection)
        connection.close()
        with self.assertRaisesRegex(ValueError, "unexpected operations"):
            store.Store(self.path)
        unchanged = sqlite3.connect(self.path)
        self.assertEqual(migrations.logical_digest(unchanged), before)
        unchanged.close()
        self.assertFalse((self.root / "migration-backups").exists())

    def test_online_backup_includes_committed_wal_rows_and_preview_is_stable(self):
        source = self.schema6()
        source.execute("PRAGMA journal_mode = WAL")
        source.execute("INSERT INTO authority_journal(id, operation, state, details, created, updated) VALUES ('wal-row', 'publish', 'pending', '{}', 3, 4)")
        source.commit()
        self.assertTrue(Path(str(self.path) + "-wal").exists())
        before_preview = self.path.read_bytes()
        preview = store.migration_preview(self.path)
        self.assertEqual(preview, store.migration_preview(self.path))
        self.assertEqual(self.path.read_bytes(), before_preview)
        self.assertEqual(preview["steps"], [6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17])
        self.assertNotEqual(preview["input_digest"], preview["output_digest"])
        with store.Store(self.path):
            pass
        backup = sqlite3.connect(next((self.root / "migration-backups").glob("*.sqlite3")))
        self.assertEqual(backup.execute("SELECT details FROM authority_journal WHERE id = 'wal-row'").fetchone()[0], "{}")
        restored = sqlite3.connect(self.root / "restored.db")
        backup.backup(restored)
        self.assertEqual(restored.execute("PRAGMA integrity_check").fetchone()[0], "ok")
        self.assertEqual(restored.execute("SELECT id FROM authority_journal WHERE id = 'wal-row'").fetchone()[0], "wal-row")
        restored.close()
        backup.close()
        source.close()

    def test_interrupted_step_rolls_back_and_reopen_resumes(self):
        self.schema6().close()

        def interrupt(point, step):
            if step["from_version"] == 6:
                raise KeyboardInterrupt("injected interruption")

        with self.assertRaises(KeyboardInterrupt):
            store.Store(self.path, _migration_hook=interrupt)
        raw = sqlite3.connect(self.path)
        self.assertEqual(raw.execute("SELECT version FROM schema_version").fetchone()[0], 6)
        self.assertNotIn("schema_migrations", {row[0] for row in raw.execute("SELECT name FROM sqlite_master WHERE type='table'")})
        raw.close()
        with store.Store(self.path) as migrated:
            self.assertEqual(migrated.connection.execute("SELECT version FROM schema_version").fetchone()[0], 18)
        self.assertEqual(len(list((self.root / "migration-backups").glob("*.sqlite3"))), 1)

    def test_injected_step_failure_rolls_back_and_preserves_recoverable_backup(self):
        self.schema6().close()

        def fail(point, step):
            if step["from_version"] == 6:
                raise RuntimeError("injected migration failure")

        with self.assertRaisesRegex(RuntimeError, "injected"):
            store.Store(self.path, _migration_hook=fail)
        raw = sqlite3.connect(self.path)
        self.assertEqual(raw.execute("SELECT version FROM schema_version").fetchone()[0], 6)
        self.assertNotIn("schema_migrations", {row[0] for row in raw.execute("SELECT name FROM sqlite_master WHERE type='table'")})
        raw.close()
        backup = sqlite3.connect(next((self.root / "migration-backups").glob("*.sqlite3")))
        self.assertEqual(backup.execute("PRAGMA integrity_check").fetchone()[0], "ok")
        backup.close()

    def test_foreign_key_corruption_is_refused_before_backup_or_database_mutation(self):
        connection = self.schema6()
        connection.execute("INSERT INTO lanes(batch, name, position, tip) VALUES ('missing-batch', 'bad', 1, 'x')")
        connection.commit()
        connection.close()
        before_connection = sqlite3.connect(self.path)
        before = migrations.logical_digest(before_connection)
        before_connection.close()
        with self.assertRaisesRegex(ValueError, "foreign key violations"):
            store.Store(self.path)
        raw = sqlite3.connect(self.path)
        self.assertEqual(raw.execute("SELECT version FROM schema_version").fetchone()[0], 6)
        self.assertEqual(migrations.logical_digest(raw), before)
        raw.close()
        self.assertFalse((self.root / "migration-backups").exists())

    def test_invalid_versions_and_unversioned_nonempty_refuse_without_database_mutation(self):
        cases = {
            "missing": "CREATE TABLE unrelated(value TEXT)",
            "malformed": "CREATE TABLE schema_version(value TEXT PRIMARY KEY); INSERT INTO schema_version VALUES ('6')",
            "duplicate": "CREATE TABLE schema_version(version INTEGER); INSERT INTO schema_version VALUES (6); INSERT INTO schema_version VALUES (6)",
            "negative": "CREATE TABLE schema_version(version INTEGER PRIMARY KEY); INSERT INTO schema_version VALUES (-1)",
            "newer": "CREATE TABLE schema_version(version INTEGER PRIMARY KEY); INSERT INTO schema_version VALUES (19)",
        }
        for label, sql in cases.items():
            with self.subTest(label=label):
                path = self.root / f"{label}.db"
                connection = sqlite3.connect(path)
                connection.executescript(sql)
                connection.commit()
                connection.close()
                original = path.read_bytes()
                with self.assertRaises(ValueError):
                    store.Store(path)
                self.assertEqual(path.read_bytes(), original)
                self.assertFalse(Path(str(path) + "-wal").exists())
                self.assertFalse((self.root / "migration-backups").exists())

    def test_incomplete_schema6_is_refused_before_backup(self):
        connection = self.schema6()
        connection.execute("DROP TABLE authority_journal")
        connection.commit()
        connection.close()
        original = self.path.read_bytes()
        with self.assertRaisesRegex(ValueError, "missing required tables"):
            store.Store(self.path)
        self.assertEqual(self.path.read_bytes(), original)
        self.assertFalse((self.root / "migration-backups").exists())

    def test_malformed_schema6_table_definition_is_refused_before_backup(self):
        connection = self.schema6()
        connection.execute("DROP TABLE authority_journal")
        connection.execute("CREATE TABLE authority_journal(id TEXT)")
        connection.commit()
        connection.close()
        original = self.path.read_bytes()
        with self.assertRaisesRegex(ValueError, "definition is malformed: authority_journal"):
            store.Store(self.path)
        self.assertEqual(self.path.read_bytes(), original)
        self.assertFalse((self.root / "migration-backups").exists())

    def test_schema6_check_literal_is_compared_case_sensitively(self):
        self.schema6(task_check="'ASSIGNED'").close()
        original = self.path.read_bytes()
        with self.assertRaisesRegex(ValueError, "definition is malformed: tasks"):
            store.Store(self.path)
        self.assertEqual(self.path.read_bytes(), original)
        self.assertFalse((self.root / "migration-backups").exists())

    def test_new_empty_store_initializes_and_backup_symlink_collision_refuses(self):
        self.path.touch(mode=0o600)
        with store.Store(self.path) as initialized:
            self.assertEqual(initialized.connection.execute("SELECT version FROM schema_version").fetchone()[0], 18)
            self.assertEqual(initialized.connection.execute("PRAGMA journal_mode").fetchone()[0], "wal")
            self.assertEqual(tuple(initialized.connection.execute("SELECT version, name FROM schema_migrations").fetchone()), (18, store.INITIAL_SCHEMA_NAME))
        with store.Store(self.path) as reopened:
            self.assertEqual(reopened.connection.execute("SELECT version FROM schema_version").fetchone()[0], 18)

        self.path.unlink()
        self.schema6().close()
        backup_dir = self.root / "migration-backups"
        backup_dir.mkdir(mode=0o700)
        source = sqlite3.connect(self.path)
        digest = migrations.logical_digest(source)
        source.close()
        name = f"schema-6-{digest}.sqlite3"
        (backup_dir / name).symlink_to(self.path)
        before = self.path.read_bytes()
        with self.assertRaisesRegex(ValueError, "collision"):
            store.Store(self.path)
        self.assertEqual(self.path.read_bytes(), before)

    def test_schema7_with_empty_migration_ledger_is_refused(self):
        with store.Store(self.path):
            pass
        connection = sqlite3.connect(self.path)
        connection.execute("DELETE FROM schema_migrations")
        connection.commit()
        connection.close()
        before_connection = sqlite3.connect(self.path)
        before = migrations.logical_digest(before_connection)
        before_connection.close()
        with self.assertRaisesRegex(ValueError, "ledger is empty"):
            store.Store(self.path)
        after_connection = sqlite3.connect(self.path)
        self.assertEqual(migrations.logical_digest(after_connection), before)
        after_connection.close()

    def test_hardlinked_existing_backup_is_rejected_without_changing_source(self):
        self.schema6().close()
        backup_dir = self.root / "migration-backups"
        backup_dir.mkdir(mode=0o700)
        source = sqlite3.connect(self.path)
        digest = migrations.logical_digest(source)
        source.close()
        name = f"schema-6-{digest}.sqlite3"
        target = backup_dir / name
        os.link(self.path, target)
        metadata = {
            "format": 1,
            "source": str(self.path.resolve()),
            "source_schema": 6,
            "source_logical_sha256": digest,
            "backup": name,
            "backup_file_sha256": migrations._sha256_file(target),
        }
        Path(str(target) + ".json").write_text(json.dumps(metadata))
        os.chmod(Path(str(target) + ".json"), 0o600)
        before = self.path.read_bytes()
        with self.assertRaisesRegex(ValueError, "singly linked"):
            store.Store(self.path)
        self.assertEqual(self.path.read_bytes(), before)
        hardlink = sqlite3.connect(target)
        self.assertEqual(hardlink.execute("SELECT version FROM schema_version").fetchone()[0], 6)
        hardlink.close()

    def test_hardlinked_schema7_backup_is_rejected_without_changing_source(self):
        self.schema7().close()
        backup_dir = self.root / "migration-backups"
        backup_dir.mkdir(mode=0o700)
        source = sqlite3.connect(self.path)
        digest = migrations.logical_digest(source)
        source.close()
        name = f"schema-7-{digest}.sqlite3"
        target = backup_dir / name
        os.link(self.path, target)
        metadata = {
            "format": 1,
            "source": str(self.path.resolve()),
            "source_schema": 7,
            "source_logical_sha256": digest,
            "backup": name,
            "backup_file_sha256": migrations._sha256_file(target),
        }
        Path(str(target) + ".json").write_text(json.dumps(metadata))
        os.chmod(Path(str(target) + ".json"), 0o600)
        before = self.path.read_bytes()
        with self.assertRaisesRegex(ValueError, "singly linked"):
            store.Store(self.path)
        self.assertEqual(self.path.read_bytes(), before)
        hardlink = sqlite3.connect(target)
        self.assertEqual(hardlink.execute("SELECT version FROM schema_version").fetchone()[0], 7)
        hardlink.close()


if __name__ == "__main__":
    unittest.main()
