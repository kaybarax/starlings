import json
import os
from pathlib import Path
import sqlite3
import shutil
import tempfile
import unittest

from starlings import migrations, store

# Ledger steps after schema 18, which each schema-specific test below pins
# explicitly; older fixtures only need to reach the current version.
LATER_STEPS = [(version, store.MIGRATION_NAMES[version - 1]) for version in range(19, store.SCHEMA_VERSION + 1)]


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

    LANE_TABLES = (
        "lane_identities", "lane_tips", "lane_owners", "lane_assignments", "lane_dependencies",
        "lane_stage_groups", "lane_stage_group_members", "lane_ready",
    )

    def schema18(self):
        connection = sqlite3.connect(self.path)
        for statement in store._schema_statements(store.SCHEMA_V18):
            connection.execute(statement)
        connection.execute("CREATE UNIQUE INDEX operations_idempotency_key_unique ON operations(idempotency_key) WHERE idempotency_key IS NOT NULL")
        connection.execute("INSERT INTO schema_version(version) VALUES (18)")
        connection.execute("CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, name TEXT NOT NULL)")
        connection.execute("INSERT INTO schema_migrations(version,name) VALUES (18,'initialize-schema-18')")
        connection.execute("INSERT INTO batches VALUES ('b1', 'project', '/authority.git', '/mirror.git', 'staging', 'release', 'policy-digest', '{}', 'base', '', 1)")
        connection.execute("INSERT INTO lanes(batch, name, position, tip) VALUES ('b1', 'ledger', 0, 'commit-a')")
        connection.commit()
        connection.close()

    def test_schema18_to19_adds_durable_lane_tables_and_keeps_batch_lanes(self):
        self.schema18()
        preview = store.migration_preview(self.path)
        self.assertEqual((preview["from_version"], preview["to_version"]), (18, store.SCHEMA_VERSION))
        self.assertEqual(preview["steps"][0], 18)
        with store.Store(self.path) as migrated:
            connection = migrated.connection
            tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            self.assertLessEqual(set(self.LANE_TABLES), tables)
            self.assertIsNotNone(connection.execute("SELECT 1 FROM sqlite_master WHERE type='index' AND name='lane_ready_open'").fetchone())
            self.assertIsNotNone(connection.execute("SELECT 1 FROM sqlite_master WHERE type='trigger' AND name='lane_ready_clear_only'").fetchone())
            self.assertEqual(tuple(connection.execute("SELECT batch, name, tip FROM lanes").fetchone()), ("b1", "ledger", "commit-a"))
            ledger = [tuple(row) for row in connection.execute("SELECT version, name FROM schema_migrations ORDER BY version")]
            self.assertEqual(ledger[:2], [(18, "initialize-schema-18"), (19, "add-durable-lane-tables")])
        backups = list((self.root / "migration-backups").glob("*.sqlite3"))
        self.assertEqual(len(backups), 1)
        backup = sqlite3.connect(backups[0])
        self.assertEqual(backup.execute("SELECT version FROM schema_version").fetchone()[0], 18)
        self.assertFalse({row[0] for row in backup.execute("SELECT name FROM sqlite_master WHERE type='table'")} & set(self.LANE_TABLES))
        backup.close()

    def test_schema18_to19_step_failure_rolls_back_without_lane_tables(self):
        self.schema18()

        def fail(point, step):
            if step["from_version"] == 18:
                raise RuntimeError("injected lane migration failure")

        with self.assertRaisesRegex(RuntimeError, "injected lane"):
            store.Store(self.path, _migration_hook=fail)
        raw = sqlite3.connect(self.path)
        self.assertEqual(raw.execute("SELECT version FROM schema_version").fetchone()[0], 18)
        names = {row[0] for row in raw.execute("SELECT name FROM sqlite_master WHERE type IN ('table', 'trigger')")}
        self.assertFalse({name for name in names if name.startswith("lane_")})
        self.assertEqual(raw.execute("SELECT max(version) FROM schema_migrations").fetchone()[0], 18)
        raw.close()
        with store.Store(self.path) as resumed:
            self.assertEqual(resumed.connection.execute("SELECT version FROM schema_version").fetchone()[0], store.SCHEMA_VERSION)

    def schema19(self):
        connection = sqlite3.connect(self.path)
        for statement in store._schema_statements(store.SCHEMA_V19):
            connection.execute(statement)
        connection.execute("CREATE UNIQUE INDEX operations_idempotency_key_unique ON operations(idempotency_key) WHERE idempotency_key IS NOT NULL")
        connection.execute("INSERT INTO schema_version(version) VALUES (19)")
        connection.execute("CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, name TEXT NOT NULL)")
        connection.execute("INSERT INTO schema_migrations(version,name) VALUES (19,'initialize-schema-19')")
        connection.execute("INSERT INTO lane_identities VALUES ('lane-1', '/authority.git', 'ledger', 'coordinator', 1)")
        connection.execute("INSERT INTO lane_tips VALUES ('lane-1', 1, 'tip-a', NULL, 'initialize', NULL, NULL, 1)")
        connection.commit()
        connection.close()

    def test_schema19_to20_adds_session_principals_and_lane_attributions(self):
        self.schema19()
        preview = store.migration_preview(self.path)
        self.assertEqual((preview["from_version"], preview["to_version"], preview["steps"]), (19, store.SCHEMA_VERSION, list(range(19, store.SCHEMA_VERSION))))
        with store.Store(self.path) as migrated:
            connection = migrated.connection
            self.assertEqual(connection.execute("SELECT version FROM schema_version").fetchone()[0], store.SCHEMA_VERSION)
            self.assertEqual([tuple(row) for row in connection.execute("SELECT version, name FROM schema_migrations ORDER BY version")],
                             [(19, "initialize-schema-19"), (20, "add-session-principals-and-lane-attribution"),
                              *((version, store.MIGRATION_NAMES[version - 1]) for version in range(21, store.SCHEMA_VERSION + 1))])
            self.assertEqual(tuple(connection.execute("SELECT id, name FROM lane_identities").fetchone()), ("lane-1", "ledger"))
            tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            self.assertLessEqual({"session_principals", "lane_attributions"}, tables)
            # A session lives at most 24 hours and carries no peer uid in cooperative mode.
            insert = ("INSERT INTO session_principals(id, session_id, token_digest, issuer, roles_json, harness, mode, mode_generation, peer_uid, created, expires, audit_ref) "
                      "VALUES (?, ?, ?, 'owner', '[\"worker\"]', NULL, ?, 'gen', ?, 10, ?, 'audit-1')")
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(insert, ("sp-1", "s-1", "d-1", "cooperative", None, 10 + 86401))
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(insert, ("sp-1", "s-1", "d-1", "cooperative", None, 10))
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(insert, ("sp-1", "s-1", "d-1", "cooperative", 501, 100))
            # An enforced session must carry the minting peer uid.
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(insert, ("sp-e", "s-e", "d-e", "enforced", None, 100))
            connection.execute(insert, ("sp-e", "s-e", "d-e", "enforced", 501, 100))
            connection.execute(insert, ("sp-1", "s-1", "d-1", "cooperative", None, 10 + 86400))
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(insert, ("sp-2", "s-1", "d-2", "cooperative", None, 100))
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(insert, ("sp-2", "s-2", "d-1", "cooperative", None, 100))
            attribution = ("INSERT INTO lane_attributions(id, lane_id, task, head, kind, principal_id, session_id, harness, verdict, audit_ref, recorded) "
                           "VALUES (?, 'lane-1', 'task-a', 'head-a', ?, ?, NULL, NULL, ?, 'audit-2', 1)")
            connection.execute(attribution, ("at-1", "author", "sp-1", None))
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(attribution, ("at-2", "author", "sp-2", "pass"))
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(attribution, ("at-2", "reviewer", "sp-2", None))
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(attribution, ("at-2", "author", "sp-1", None))
            connection.execute(attribution, ("at-2", "reviewer", "sp-2", "pass"))
            for statement in ("UPDATE session_principals SET roles_json = '[\"staging\"]'", "DELETE FROM session_principals",
                              "UPDATE lane_attributions SET verdict = 'fail'", "DELETE FROM lane_attributions"):
                with self.subTest(statement=statement):
                    with self.assertRaisesRegex(sqlite3.IntegrityError, "immutable"):
                        connection.execute(statement)
        backup = sqlite3.connect(next((self.root / "migration-backups").glob("*.sqlite3")))
        self.assertEqual(backup.execute("SELECT version FROM schema_version").fetchone()[0], 19)
        backup.close()

    def test_schema19_to20_step_failure_rolls_back(self):
        self.schema19()

        def fail(point, step):
            if step["from_version"] == 19:
                raise RuntimeError("injected principal migration failure")

        with self.assertRaisesRegex(RuntimeError, "injected principal"):
            store.Store(self.path, _migration_hook=fail)
        raw = sqlite3.connect(self.path)
        self.assertEqual(raw.execute("SELECT version FROM schema_version").fetchone()[0], 19)
        names = {row[0] for row in raw.execute("SELECT name FROM sqlite_master WHERE type IN ('table', 'trigger')")}
        self.assertFalse({name for name in names if name.startswith(("session_principals", "lane_attributions"))})
        raw.close()
        with store.Store(self.path) as resumed:
            self.assertEqual(resumed.connection.execute("SELECT version FROM schema_version").fetchone()[0], store.SCHEMA_VERSION)

    def schema20(self):
        connection = sqlite3.connect(self.path)
        for statement in store._schema_statements(store.SCHEMA_V20):
            connection.execute(statement)
        connection.execute("CREATE UNIQUE INDEX operations_idempotency_key_unique ON operations(idempotency_key) WHERE idempotency_key IS NOT NULL")
        connection.execute("INSERT INTO schema_version(version) VALUES (20)")
        connection.execute("CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, name TEXT NOT NULL)")
        connection.execute("INSERT INTO schema_migrations(version,name) VALUES (20,'initialize-schema-20')")
        connection.execute("INSERT INTO lane_identities VALUES ('lane-1', '/authority.git', 'ledger', 'coordinator', 1)")
        connection.execute("INSERT INTO lane_tips VALUES ('lane-1', 1, 'tip-a', NULL, 'initialize', NULL, NULL, 1)")
        connection.execute("INSERT INTO lane_assignments VALUES ('as-1', 'lane-1', 'task-a', 'principal-a', 'harness-a', 'tip-a', NULL, 1)")
        connection.execute("INSERT INTO lane_ready(lane_id, tip, target_ref, target_head, first_ready) VALUES ('lane-1', 'tip-a', 'refs/heads/dev', 'head-a', 1)")
        connection.execute("INSERT INTO lane_ready(lane_id, tip, target_ref, target_head, first_ready) VALUES ('lane-1', 'tip-b', 'refs/heads/dev', 'head-a', 2)")
        connection.commit()
        connection.close()

    def test_schema20_to21_adds_managed_lane_batches_handoffs_parks_stages_and_publications(self):
        self.schema20()
        preview = store.migration_preview(self.path)
        self.assertEqual((preview["from_version"], preview["to_version"], preview["steps"]), (20, 22, [20, 21]))
        with store.Store(self.path) as migrated:
            connection = migrated.connection
            self.assertEqual(connection.execute("SELECT version FROM schema_version").fetchone()[0], 22)
            self.assertEqual([tuple(row) for row in connection.execute("SELECT version, name FROM schema_migrations ORDER BY version")],
                             [(20, "initialize-schema-20"), (21, "add-managed-lane-batches-handoffs-parks-and-stages"),
                              (22, "add-lane-group-candidates-reviews-and-publications")])
            self.assertEqual(tuple(connection.execute("SELECT id, name FROM lane_identities").fetchone()), ("lane-1", "ledger"))
            tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            self.assertLessEqual(set(self.MANAGED_LANE_TABLES), tables)
            # One open batch per authority; ending is one-way and keeps every other column.
            batch = "INSERT INTO managed_lane_batches(name, authority, target_ref, pinned_head, policy_digest, created) VALUES (?, '/authority.git', 'refs/heads/dev', 'head-a', 'digest', 1)"
            connection.execute(batch, ("b1",))
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(batch, ("b2",))
            connection.execute("UPDATE managed_lane_batches SET ended = 2 WHERE name = 'b1'")
            connection.execute(batch, ("b2",))
            for statement in ("UPDATE managed_lane_batches SET ended = 3 WHERE name = 'b1'",
                              "UPDATE managed_lane_batches SET pinned_head = 'other' WHERE name = 'b2'",
                              "DELETE FROM managed_lane_batches"):
                with self.subTest(statement=statement):
                    with self.assertRaisesRegex(sqlite3.IntegrityError, "managed lane batch"):
                        connection.execute(statement)
            connection.execute("INSERT INTO managed_lane_batch_lanes VALUES ('b2', 'lane-1', 'head-a', 0, 2)")
            connection.execute("INSERT INTO lane_handoffs VALUES ('h-1', 'as-1', 'lane-1', 'task-a', 'head-t', 'tip-a', 'b2', 3)")
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("INSERT INTO lane_handoffs VALUES ('h-2', 'as-1', 'lane-1', 'task-a', 'head-t', 'tip-a', 'b2', 3)")
            # One open park per lane, resolved once, never deleted.
            park = "INSERT INTO lane_parks(id, lane_id, reason, detail_json, created) VALUES (?, 'lane-1', ?, '{}', 4)"
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(park, ("p-0", "pushed"))
            connection.execute(park, ("p-1", "external-movement"))
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(park, ("p-2", "refresh-conflict"))
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("UPDATE lane_parks SET resolved = 5 WHERE id = 'p-1'")
            connection.execute("UPDATE lane_parks SET resolved = 5, resolution_json = '{}' WHERE id = 'p-1'")
            connection.execute(park, ("p-2", "refresh-conflict"))
            # One open stage per lane, each bound to one readiness record.
            stage = "INSERT INTO lane_stages(id, batch, lane_id, ready_seq, tip, target_ref, target_head, refreshed_from, created) VALUES (?, 'b2', 'lane-1', ?, 'tip-a', 'refs/heads/dev', 'head-a', ?, 6)"
            connection.execute(stage, ("s-1", 1, None))
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(stage, ("s-2", 2, None))
            connection.execute("UPDATE lane_stages SET ended = 7, end_reason = 'refreshed' WHERE id = 's-1'")
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(stage, ("s-2", 1, "s-1"))
            connection.execute(stage, ("s-2", 2, "s-1"))
            connection.execute("INSERT INTO lane_publications VALUES ('lane-1', 1, 'lanes/ledger', 'tip-a', NULL, 8)")
            for statement in ("UPDATE managed_lane_batch_lanes SET joined_tip = 'x'", "DELETE FROM managed_lane_batch_lanes",
                              "UPDATE lane_handoffs SET head = 'x'", "DELETE FROM lane_handoffs",
                              "UPDATE lane_parks SET resolved = 9, resolution_json = '{}' WHERE id = 'p-1'", "DELETE FROM lane_parks",
                              "UPDATE lane_stages SET ended = 9, end_reason = 'again' WHERE id = 's-1'",
                              "UPDATE lane_stages SET tip = 'x' WHERE id = 's-2'", "DELETE FROM lane_stages",
                              "UPDATE lane_publications SET tip = 'x'", "DELETE FROM lane_publications"):
                with self.subTest(statement=statement):
                    with self.assertRaises(sqlite3.IntegrityError):
                        connection.execute(statement)
            # Tip intents are working records, removed once the tip is recorded.
            connection.execute("INSERT INTO lane_tip_intents VALUES ('lane-1', 'tip-a', 'tip-b', 'assemble', 'b2', 'h-1', 9)")
            connection.execute("DELETE FROM lane_tip_intents")
        backup = sqlite3.connect(next((self.root / "migration-backups").glob("*.sqlite3")))
        self.assertEqual(backup.execute("SELECT version FROM schema_version").fetchone()[0], 20)
        backup.close()

    def test_schema20_to21_step_failure_rolls_back(self):
        self.schema20()

        def fail(point, step):
            if step["from_version"] == 20:
                raise RuntimeError("injected managed-lane migration failure")

        with self.assertRaisesRegex(RuntimeError, "injected managed-lane"):
            store.Store(self.path, _migration_hook=fail)
        raw = sqlite3.connect(self.path)
        self.assertEqual(raw.execute("SELECT version FROM schema_version").fetchone()[0], 20)
        names = {row[0] for row in raw.execute("SELECT name FROM sqlite_master")}
        self.assertFalse(names & set(self.MANAGED_LANE_TABLES))
        raw.close()
        with store.Store(self.path) as resumed:
            self.assertEqual(resumed.connection.execute("SELECT version FROM schema_version").fetchone()[0], 22)

    def test_schema_steps_21_and_22_add_exactly_their_own_tables(self):
        self.assertEqual(store.MIGRATION_NAMES[20], "add-managed-lane-batches-handoffs-parks-and-stages")
        self.assertEqual(store.MIGRATION_NAMES[21], "add-lane-group-candidates-reviews-and-publications")
        self.assertEqual(store.SCHEMA_TABLES_V21 - store.SCHEMA_TABLES_V20, set(self.MANAGED_LANE_TABLES))
        self.assertEqual(store.SCHEMA_TABLES - store.SCHEMA_TABLES_V21, set(self.GROUP_TABLES))

    def schema21(self):
        connection = sqlite3.connect(self.path)
        for statement in store._schema_statements(store.SCHEMA_V21):
            connection.execute(statement)
        connection.execute("CREATE UNIQUE INDEX operations_idempotency_key_unique ON operations(idempotency_key) WHERE idempotency_key IS NOT NULL")
        connection.execute("INSERT INTO schema_version(version) VALUES (21)")
        connection.execute("CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, name TEXT NOT NULL)")
        connection.execute("INSERT INTO schema_migrations(version,name) VALUES (21,'initialize-schema-21')")
        connection.execute("INSERT INTO lane_identities VALUES ('lane-1', '/authority.git', 'ledger', 'coordinator', 1)")
        connection.execute("INSERT INTO managed_lane_batches(name, authority, target_ref, pinned_head, policy_digest, created) VALUES ('b1', '/authority.git', 'refs/heads/dev', 'head-a', 'digest', 1)")
        connection.execute("INSERT INTO lane_stage_groups VALUES ('group-1', '/authority.git', 'pair', 'staging', 1, NULL)")
        connection.commit()
        connection.close()

    def test_schema21_to22_adds_group_candidates_reviews_and_publication_journal(self):
        self.schema21()
        preview = store.migration_preview(self.path)
        self.assertEqual((preview["from_version"], preview["to_version"], preview["steps"]), (21, 22, [21]))
        with store.Store(self.path) as migrated:
            connection = migrated.connection
            self.assertEqual([tuple(row) for row in connection.execute("SELECT version, name FROM schema_migrations ORDER BY version")],
                             [(21, "initialize-schema-21"), (22, "add-lane-group-candidates-reviews-and-publications")])
            self.assertEqual(tuple(connection.execute("SELECT id, name FROM lane_stage_groups").fetchone()), ("group-1", "pair"))
            self.assertEqual(connection.execute("SELECT name FROM managed_lane_batches").fetchone()[0], "b1")
            connection.execute("INSERT INTO lane_group_candidates VALUES ('gc-1', 'group-1', 'refs/heads/dev', 'h0', '[]', 'd-1', 'c-1', 't-1', 'staging', 'audit-1', 1)")
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("INSERT INTO lane_group_candidates VALUES ('gc-2', 'group-1', 'refs/heads/dev', 'h0', '[]', 'd-1', 'c-2', 't-1', 'staging', 'audit-1', 1)")
            review = "INSERT INTO lane_group_reviews VALUES (?, 'gc-1', ?, NULL, NULL, ?, '[]', ?, 'audit-2', 2)"
            connection.execute(review, ("gr-1", "sp-1", "pass", "session"))
            for values in (("gr-2", "sp-1", "pass", "session"), ("gr-2", "sp-2", "maybe", "session"), ("gr-2", "sp-2", "pass", "anyone")):
                with self.subTest(values=values):
                    with self.assertRaises(sqlite3.IntegrityError):
                        connection.execute(review, values)
            publication = "INSERT INTO lane_group_publications VALUES (?, 'gc-1', ?, '/authority.git', '[]', ?, ?, 3, 3)"
            connection.execute(publication, ("gp-1", "stage", "intent", None))
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(publication, ("gp-x", "stage", "intent", None))
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(publication, ("gp-y", "publish", "applied", None))
            connection.execute(publication, ("gp-2", "publish", "intent", None))
            # The journal moves from intent to one outcome; an ambiguous outcome may be resolved once.
            with self.assertRaisesRegex(sqlite3.IntegrityError, "one recorded outcome"):
                connection.execute("UPDATE lane_group_publications SET updates_json = '[1]', state = 'applied', outcome_json = '{}' WHERE id = 'gp-1'")
            connection.execute("UPDATE lane_group_publications SET state = 'ambiguous', outcome_json = '{}' WHERE id = 'gp-1'")
            connection.execute("UPDATE lane_group_publications SET state = 'applied', outcome_json = '{}' WHERE id = 'gp-1'")
            with self.assertRaisesRegex(sqlite3.IntegrityError, "one recorded outcome"):
                connection.execute("UPDATE lane_group_publications SET state = 'not-applied' WHERE id = 'gp-1'")
            connection.execute("UPDATE lane_group_publications SET state = 'not-applied', outcome_json = '{}' WHERE id = 'gp-2'")
            for statement in ("UPDATE lane_group_candidates SET commit_id = 'c-9'", "DELETE FROM lane_group_candidates",
                              "UPDATE lane_group_reviews SET verdict = 'fail'", "DELETE FROM lane_group_reviews",
                              "DELETE FROM lane_group_publications"):
                with self.subTest(statement=statement):
                    with self.assertRaisesRegex(sqlite3.IntegrityError, "immutable|journalled"):
                        connection.execute(statement)
        backup = sqlite3.connect(next((self.root / "migration-backups").glob("*.sqlite3")))
        self.assertEqual(backup.execute("SELECT version FROM schema_version").fetchone()[0], 21)
        backup.close()

    def test_schema21_to22_step_failure_rolls_back_and_resumes(self):
        self.schema21()

        def fail(point, step):
            if step["from_version"] == 21:
                raise RuntimeError("injected group migration failure")

        with self.assertRaisesRegex(RuntimeError, "injected group"):
            store.Store(self.path, _migration_hook=fail)
        raw = sqlite3.connect(self.path)
        self.assertEqual(raw.execute("SELECT version FROM schema_version").fetchone()[0], 21)
        names = {row[0] for row in raw.execute("SELECT name FROM sqlite_master WHERE type IN ('table', 'trigger', 'index')")}
        self.assertFalse({name for name in names if name.startswith("lane_group_")})
        self.assertLessEqual(set(self.MANAGED_LANE_TABLES), names)
        raw.close()
        with store.Store(self.path) as resumed:
            self.assertEqual(resumed.connection.execute("SELECT version FROM schema_version").fetchone()[0], 22)

    def test_a_failure_in_the_group_step_of_a_two_step_migration_restores_schema20(self):
        # 20 -> 21 succeeds, 21 -> 22 fails: the whole migration rolls back, leaving no half-migrated 21.
        self.schema20()

        def fail(point, step):
            if step["from_version"] == 21:
                raise RuntimeError("injected group migration failure")

        with self.assertRaisesRegex(RuntimeError, "injected group"):
            store.Store(self.path, _migration_hook=fail)
        raw = sqlite3.connect(self.path)
        self.assertEqual(raw.execute("SELECT version FROM schema_version").fetchone()[0], 20)
        self.assertEqual(raw.execute("SELECT max(version) FROM schema_migrations").fetchone()[0], 20)
        names = {row[0] for row in raw.execute("SELECT name FROM sqlite_master WHERE type IN ('table', 'trigger', 'index')")}
        self.assertFalse({name for name in names if name.startswith("lane_group_")})
        self.assertFalse(names & set(self.MANAGED_LANE_TABLES))
        raw.close()
        with store.Store(self.path) as resumed:
            self.assertEqual(resumed.connection.execute("SELECT version FROM schema_version").fetchone()[0], 22)
            self.assertEqual([row[0] for row in resumed.connection.execute("SELECT version FROM schema_migrations WHERE version >= 20 ORDER BY version")],
                             [20, 21, 22])

    def test_tampered_group_publication_guard_or_index_is_refused(self):
        for drop in ("DROP INDEX lane_group_publications_open", "DROP TRIGGER lane_group_publications_resolve_only",
                     "DROP TRIGGER lane_group_candidates_no_update", "DROP TRIGGER lane_group_reviews_no_delete"):
            with self.subTest(drop=drop):
                if self.path.exists():
                    self.path.unlink()
                with store.Store(self.path):
                    pass
                connection = sqlite3.connect(self.path)
                connection.execute(drop)
                connection.commit()
                connection.close()
                with self.assertRaisesRegex(ValueError, "malformed|unsupported"):
                    store.Store(self.path)

    def test_tampered_managed_lane_index_or_guard_is_refused(self):
        for drop in ("DROP INDEX managed_lane_batches_open", "DROP INDEX lane_parks_open", "DROP INDEX lane_stages_open",
                     "DROP TRIGGER lane_stages_end_only", "DROP TRIGGER lane_parks_resolve_only",
                     "DROP TRIGGER managed_lane_batches_end_only", "DROP TRIGGER lane_handoffs_no_update"):
            with self.subTest(drop=drop):
                if self.path.exists():
                    self.path.unlink()
                with store.Store(self.path):
                    pass
                connection = sqlite3.connect(self.path)
                connection.execute(drop)
                connection.commit()
                connection.close()
                with self.assertRaisesRegex(ValueError, "malformed|unsupported"):
                    store.Store(self.path)

    def test_lane_tables_keep_durable_identity_history_and_order(self):
        with store.Store(self.path) as current:
            c = current.connection
            c.execute("INSERT INTO lane_identities VALUES ('lane-1', '/authority.git', 'ledger', 'coordinator', 1)")
            c.execute("INSERT INTO lane_identities VALUES ('lane-2', '/authority.git', 'reports', 'coordinator', 1)")
            with self.assertRaises(sqlite3.IntegrityError):
                c.execute("INSERT INTO lane_identities VALUES ('lane-3', '/authority.git', 'ledger', 'coordinator', 2)")
            c.execute("INSERT INTO lane_identities VALUES ('lane-3', '/other.git', 'ledger', 'coordinator', 2)")
            # Tip history: the first entry has no predecessor; later ones must name one.
            c.execute("INSERT INTO lane_tips VALUES ('lane-1', 1, 'tip-a', NULL, 'initialize', 'b1', NULL, 1)")
            with self.assertRaises(sqlite3.IntegrityError):
                c.execute("INSERT INTO lane_tips VALUES ('lane-1', 2, 'tip-b', NULL, 'assemble', 'b1', NULL, 2)")
            with self.assertRaises(sqlite3.IntegrityError):
                c.execute("INSERT INTO lane_tips VALUES ('lane-1', 2, 'tip-b', 'tip-a', 'push', 'b1', NULL, 2)")
            c.execute("INSERT INTO lane_tips VALUES ('lane-1', 2, 'tip-b', 'tip-a', 'assemble', 'b1', NULL, 2)")
            c.execute("INSERT INTO lane_tips VALUES ('lane-1', 3, 'tip-c', 'tip-b', 'refresh', 'b2', 'op-1', 3)")
            # Ownership moves between harnesses without a new lane.
            c.execute("INSERT INTO lane_owners VALUES ('lane-1', 1, 'principal-a', 'harness-x', 'created', 1)")
            c.execute("INSERT INTO lane_owners VALUES ('lane-1', 2, 'principal-b', 'harness-y', 'reassigned', 2)")
            c.execute("INSERT INTO lane_owners VALUES ('lane-2', 1, 'principal-b', 'harness-y', 'created', 2)")
            # Reassigning a task supersedes its assignment exactly once.
            c.execute("INSERT INTO lane_assignments VALUES ('as-1', 'lane-1', 'task-a', 'principal-a', 'harness-x', 'tip-b', NULL, 2)")
            c.execute("INSERT INTO lane_assignments VALUES ('as-2', 'lane-1', 'task-a', 'principal-b', 'harness-y', 'tip-b', 'as-1', 3)")
            with self.assertRaises(sqlite3.IntegrityError):
                c.execute("INSERT INTO lane_assignments VALUES ('as-3', 'lane-1', 'task-a', 'principal-c', NULL, 'tip-b', 'as-1', 4)")
            with self.assertRaises(sqlite3.IntegrityError):
                c.execute("INSERT INTO lane_assignments VALUES ('as-4', 'lane-1', 'task-a', 'principal-c', NULL, 'tip-b', 'as-4', 4)")
            # Dependencies are cross-lane only and withdrawn rather than deleted.
            c.execute("INSERT INTO lane_dependencies VALUES ('lane-2', 'task-r', 'lane-1', 'task-a', 3, NULL)")
            with self.assertRaises(sqlite3.IntegrityError):
                c.execute("INSERT INTO lane_dependencies VALUES ('lane-1', 'task-b', 'lane-1', 'task-a', 3, NULL)")
            c.execute("UPDATE lane_dependencies SET withdrawn = 4 WHERE lane_id = 'lane-2'")
            # Atomic stage groups: one name per authority and an ordered member list.
            c.execute("INSERT INTO lane_stage_groups VALUES ('group-1', '/authority.git', 'release-pair', 'coordinator', 3, NULL)")
            with self.assertRaises(sqlite3.IntegrityError):
                c.execute("INSERT INTO lane_stage_groups VALUES ('group-2', '/authority.git', 'release-pair', 'coordinator', 3, NULL)")
            c.execute("INSERT INTO lane_stage_group_members VALUES ('group-1', 'lane-1', 0)")
            c.execute("INSERT INTO lane_stage_group_members VALUES ('group-1', 'lane-2', 1)")
            with self.assertRaises(sqlite3.IntegrityError):
                c.execute("INSERT INTO lane_stage_group_members VALUES ('group-1', 'lane-3', 1)")
            # First-ready order is a durable sequence per exact tip and target head.
            c.execute("INSERT INTO lane_ready(lane_id, tip, target_ref, target_head, first_ready) VALUES ('lane-2', 'tip-r', 'refs/heads/dev', 'head-1', 5)")
            c.execute("INSERT INTO lane_ready(lane_id, tip, target_ref, target_head, first_ready) VALUES ('lane-1', 'tip-c', 'refs/heads/dev', 'head-1', 5)")
            with self.assertRaises(sqlite3.IntegrityError):
                c.execute("INSERT INTO lane_ready(lane_id, tip, target_ref, target_head, first_ready) VALUES ('lane-1', 'tip-c', 'refs/heads/dev', 'head-1', 6)")
            with self.assertRaises(sqlite3.IntegrityError):
                c.execute("UPDATE lane_ready SET cleared = 7 WHERE lane_id = 'lane-1'")
            c.execute("UPDATE lane_ready SET cleared = 7, clear_reason = 'tip-moved' WHERE lane_id = 'lane-1'")
            self.assertEqual([row[0] for row in c.execute("SELECT lane_id FROM lane_ready ORDER BY seq")], ["lane-2", "lane-1"])
            c.execute("UPDATE lane_stage_groups SET closed = 8 WHERE id = 'group-1'")
            self.assertEqual(
                [tuple(row) for row in c.execute("SELECT seq, tip, previous_tip, cause FROM lane_tips WHERE lane_id='lane-1' ORDER BY seq")],
                [(1, "tip-a", None, "initialize"), (2, "tip-b", "tip-a", "assemble"), (3, "tip-c", "tip-b", "refresh")],
            )
            for statement, message in (
                ("UPDATE lane_identities SET name = 'renamed' WHERE id = 'lane-1'", "lane identities are immutable"),
                ("DELETE FROM lane_identities WHERE id = 'lane-3'", "lane identities are immutable"),
                ("UPDATE lane_tips SET tip = 'forged' WHERE lane_id = 'lane-1' AND seq = 3", "append-only"),
                ("DELETE FROM lane_tips WHERE lane_id = 'lane-1'", "append-only"),
                ("UPDATE lane_owners SET principal_id = 'forged' WHERE lane_id = 'lane-1'", "append-only"),
                ("DELETE FROM lane_owners WHERE lane_id = 'lane-1'", "append-only"),
                ("UPDATE lane_assignments SET principal_id = 'forged' WHERE id = 'as-1'", "append-only"),
                ("DELETE FROM lane_assignments WHERE id = 'as-2'", "append-only"),
                ("DELETE FROM lane_dependencies", "withdrawn, not deleted"),
                ("DELETE FROM lane_stage_groups", "closed, not deleted"),
                ("UPDATE lane_stage_group_members SET position = 5 WHERE lane_id = 'lane-1'", "immutable"),
                ("DELETE FROM lane_stage_group_members", "immutable"),
                ("DELETE FROM lane_ready", "cleared, not deleted"),
                # Only the one-way set of withdrawn, closed or cleared is an allowed update.
                ("UPDATE lane_dependencies SET withdrawn = NULL", "withdrawn once"),
                ("UPDATE lane_dependencies SET withdrawn = 9", "withdrawn once"),
                ("UPDATE lane_dependencies SET prerequisite_task = 'other'", "withdrawn once"),
                ("UPDATE lane_stage_groups SET closed = NULL", "closed once"),
                ("UPDATE lane_stage_groups SET closed = 9", "closed once"),
                ("UPDATE lane_stage_groups SET name = 'renamed'", "closed once"),
                ("UPDATE lane_ready SET cleared = NULL, clear_reason = NULL WHERE lane_id = 'lane-1'", "cleared once"),
                ("UPDATE lane_ready SET first_ready = 0 WHERE lane_id = 'lane-2'", "cleared once"),
                ("UPDATE lane_ready SET tip = 'forged', cleared = 9, clear_reason = 'x' WHERE lane_id = 'lane-2'", "cleared once"),
                ("UPDATE lane_ready SET seq = 99, cleared = 9, clear_reason = 'x' WHERE lane_id = 'lane-2'", "cleared once"),
            ):
                with self.subTest(statement=statement):
                    with self.assertRaisesRegex(sqlite3.IntegrityError, message):
                        c.execute(statement)
            with self.assertRaisesRegex(sqlite3.IntegrityError, "FOREIGN KEY"):
                c.execute("INSERT INTO lane_tips VALUES ('missing-lane', 1, 'tip-x', NULL, 'initialize', NULL, NULL, 1)")

    def test_cleared_readiness_can_be_recorded_again_with_a_new_position(self):
        with store.Store(self.path) as current:
            c = current.connection
            for lane in ("lane-1", "lane-2"):
                c.execute(f"INSERT INTO lane_identities VALUES ('{lane}', '/authority.git', '{lane}', 'coordinator', 1)")
            ready = "INSERT INTO lane_ready(lane_id, tip, target_ref, target_head, first_ready) VALUES (?, 'tip-a', 'refs/heads/dev', 'head-1', ?)"
            c.execute(ready, ("lane-1", 1))
            # A batch boundary clears it; tip and target head are unchanged.
            c.execute("UPDATE lane_ready SET cleared = 2, clear_reason = 'batch-boundary' WHERE lane_id = 'lane-1'")
            c.execute(ready, ("lane-2", 3))
            c.execute(ready, ("lane-1", 4))
            with self.assertRaises(sqlite3.IntegrityError):
                c.execute(ready, ("lane-1", 5))
            rows = [tuple(row) for row in c.execute("SELECT lane_id, first_ready, cleared FROM lane_ready ORDER BY seq")]
            self.assertEqual(rows, [("lane-1", 1, 2), ("lane-2", 3, None), ("lane-1", 4, None)])

    def test_tampered_lane_readiness_index_or_guard_is_refused(self):
        for drop in ("DROP INDEX lane_ready_open", "DROP TRIGGER lane_ready_clear_only",
                     "DROP TRIGGER lane_stage_groups_close_only", "DROP TRIGGER lane_dependencies_withdraw_only"):
            with self.subTest(drop=drop):
                if self.path.exists():
                    self.path.unlink()
                with store.Store(self.path):
                    pass
                raw = sqlite3.connect(self.path)
                raw.execute(drop)
                raw.commit()
                raw.close()
                with self.assertRaisesRegex(ValueError, "index is missing|unsupported views or triggers"):
                    store.Store(self.path)

    def test_tampered_lane_trigger_is_refused(self):
        with store.Store(self.path):
            pass
        raw = sqlite3.connect(self.path)
        raw.execute("DROP TRIGGER lane_tips_no_update")
        raw.commit()
        raw.close()
        with self.assertRaisesRegex(ValueError, "unsupported views or triggers"):
            store.Store(self.path)
        raw = sqlite3.connect(self.path)
        raw.execute("CREATE TRIGGER lane_tips_no_update BEFORE UPDATE ON lane_tips BEGIN SELECT 1; END")
        raw.commit()
        raw.close()
        with self.assertRaisesRegex(ValueError, "unsupported views or triggers"):
            store.Store(self.path)

    def test_schema16_to18_adds_attempt_and_trunk_candidate_tables(self):
        self.schema16()
        preview = store.migration_preview(self.path)
        self.assertEqual(preview["from_version"], 16)
        self.assertEqual(preview["to_version"], store.SCHEMA_VERSION)
        self.assertEqual(preview["steps"], list(range(16, store.SCHEMA_VERSION)))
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
            self.assertEqual(connection.execute("SELECT version FROM schema_version").fetchone()[0], store.SCHEMA_VERSION)

    @staticmethod
    def drop_schema14_resolution(connection):
        for name in ("provenance_park_resolutions_no_update", "provenance_park_resolutions_no_delete"):
            connection.execute(f"DROP TRIGGER {name}")
        connection.execute("DROP INDEX provenance_park_resolutions_target")
        connection.execute("DROP TABLE provenance_park_resolutions")

    MANAGED_LANE_TABLES = (
        "managed_lane_batches", "managed_lane_batch_lanes", "lane_tip_intents", "lane_handoffs",
        "lane_parks", "lane_stages", "lane_publications",
    )

    @staticmethod
    def drop_schema21(connection):
        connection.execute("PRAGMA foreign_keys=OFF")
        for prefix in store._SCHEMA21_TRIGGER_PREFIXES:
            for (name,) in connection.execute("SELECT name FROM sqlite_master WHERE type='trigger' AND substr(name, 1, ?) = ?", (len(prefix), prefix)).fetchall():
                connection.execute(f"DROP TRIGGER {name}")
        for name in store._SCHEMA21_INDEXES:
            connection.execute(f"DROP INDEX {name}")
        for name in reversed(StoreMigrationTests.MANAGED_LANE_TABLES):
            connection.execute(f"DROP TABLE {name}")

    GROUP_TABLES = ("lane_group_candidates", "lane_group_reviews", "lane_group_publications")

    @staticmethod
    def drop_schema22(connection):
        connection.execute("PRAGMA foreign_keys=OFF")
        for prefix in store._SCHEMA22_TRIGGER_PREFIXES:
            for (name,) in connection.execute("SELECT name FROM sqlite_master WHERE type='trigger' AND substr(name, 1, ?) = ?", (len(prefix), prefix)).fetchall():
                connection.execute(f"DROP TRIGGER {name}")
        for name in store._SCHEMA22_INDEXES:
            connection.execute(f"DROP INDEX {name}")
        for name in reversed(StoreMigrationTests.GROUP_TABLES):
            connection.execute(f"DROP TABLE {name}")

    @staticmethod
    def drop_schema20(connection):
        StoreMigrationTests.drop_schema22(connection)
        StoreMigrationTests.drop_schema21(connection)
        connection.execute("PRAGMA foreign_keys=OFF")
        for name in ("session_principals", "lane_attributions"):
            connection.execute(f"DROP TRIGGER {name}_no_update")
            connection.execute(f"DROP TRIGGER {name}_no_delete")
            connection.execute(f"DROP TABLE {name}")

    @staticmethod
    def drop_schema19(connection):
        StoreMigrationTests.drop_schema20(connection)
        connection.execute("PRAGMA foreign_keys=OFF")
        for (name,) in connection.execute("SELECT name FROM sqlite_master WHERE type='trigger' AND name LIKE 'lane\\_%' ESCAPE '\\'").fetchall():
            connection.execute(f"DROP TRIGGER {name}")
        for name in ("lane_ready", "lane_stage_group_members", "lane_stage_groups", "lane_dependencies",
                     "lane_assignments", "lane_owners", "lane_tips", "lane_identities"):
            connection.execute(f"DROP TABLE {name}")

    @staticmethod
    def drop_schema18(connection):
        StoreMigrationTests.drop_schema19(connection)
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
            self.assertEqual(connection.execute("SELECT version FROM schema_version").fetchone()[0], store.SCHEMA_VERSION)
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
            self.assertEqual(reopened.connection.execute("SELECT version FROM schema_version").fetchone()[0], store.SCHEMA_VERSION)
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
            self.assertEqual(connection.execute("SELECT version FROM schema_version").fetchone()[0], store.SCHEMA_VERSION)
            self.assertEqual([tuple(item) for item in connection.execute("SELECT version,name FROM schema_migrations ORDER BY version")], [(14, "initialize-schema-14"), (15, "add-approval-only-authorization-proofs"), (16, "add-test-weakening-authorization"), (17, "record-immutable-run-attempts"), (18, "record-trunk-candidate-inputs-and-outputs"), *LATER_STEPS])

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
            self.assertEqual(connection.execute("SELECT version FROM schema_version").fetchone()[0], store.SCHEMA_VERSION)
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
            self.assertEqual(connection.execute("SELECT version FROM schema_version").fetchone()[0], store.SCHEMA_VERSION)
            self.assertEqual(
                tuple(connection.execute("SELECT id, details FROM authority_journal WHERE id = 'schema7-row'").fetchone()),
                ("schema7-row", "{}"),
            )
            self.assertEqual(
                [tuple(row) for row in connection.execute("SELECT version, name FROM schema_migrations ORDER BY version")],
                [(7, "initialize-schema-7"), (8, "create-durable-operations"), (9, "add-operation-idempotency-keys"), (10, "add-audit-events"), (11, "add-release-windows-and-provenance"), (12, "freeze-release-window-inputs"), (13, "park-unexplained-provenance-heads"), (14, "add-reviewed-provenance-park-resolutions"), (15, "add-approval-only-authorization-proofs"), (16, "add-test-weakening-authorization"), (17, "record-immutable-run-attempts"), (18, "record-trunk-candidate-inputs-and-outputs"), *LATER_STEPS],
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
            self.assertEqual(connection.execute("SELECT version FROM schema_version").fetchone()[0], store.SCHEMA_VERSION)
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
                [(8, "initialize-schema-8"), (9, "add-operation-idempotency-keys"), (10, "add-audit-events"), (11, "add-release-windows-and-provenance"), (12, "freeze-release-window-inputs"), (13, "park-unexplained-provenance-heads"), (14, "add-reviewed-provenance-park-resolutions"), (15, "add-approval-only-authorization-proofs"), (16, "add-test-weakening-authorization"), (17, "record-immutable-run-attempts"), (18, "record-trunk-candidate-inputs-and-outputs"), *LATER_STEPS],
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
            self.assertEqual(connection.execute("SELECT version FROM schema_version").fetchone()[0], store.SCHEMA_VERSION)
            self.assertEqual(tuple(connection.execute("SELECT id, idempotency_key, state FROM operations WHERE id = 'op-nine'").fetchone()), ("op-nine", "key-nine", "accepted"))
            self.assertEqual([tuple(row) for row in connection.execute("SELECT version, name FROM schema_migrations ORDER BY version")], [(9, "initialize-schema-9"), (10, "add-audit-events"), (11, "add-release-windows-and-provenance"), (12, "freeze-release-window-inputs"), (13, "park-unexplained-provenance-heads"), (14, "add-reviewed-provenance-park-resolutions"), (15, "add-approval-only-authorization-proofs"), (16, "add-test-weakening-authorization"), (17, "record-immutable-run-attempts"), (18, "record-trunk-candidate-inputs-and-outputs"), *LATER_STEPS])

    def test_schema10_migration_adds_release_and_provenance_storage_as_one_transition(self):
        self.schema10().close()
        preview = store.migration_preview(self.path)
        self.assertEqual(preview["steps"], list(range(10, store.SCHEMA_VERSION)))
        with store.Store(self.path) as migrated:
            connection = migrated.connection
            self.assertEqual(connection.execute("SELECT version FROM schema_version").fetchone()[0], store.SCHEMA_VERSION)
            self.assertEqual(tuple(connection.execute("SELECT id, record FROM audit_events WHERE id = 'audit-old'").fetchone()), ("audit-old", "{}"))
            self.assertEqual(
                [tuple(row) for row in connection.execute("SELECT version, name FROM schema_migrations ORDER BY version")],
                [(10, "initialize-schema-10"), (11, "add-release-windows-and-provenance"), (12, "freeze-release-window-inputs"), (13, "park-unexplained-provenance-heads"), (14, "add-reviewed-provenance-park-resolutions"), (15, "add-approval-only-authorization-proofs"), (16, "add-test-weakening-authorization"), (17, "record-immutable-run-attempts"), (18, "record-trunk-candidate-inputs-and-outputs"), *LATER_STEPS],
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
            self.assertEqual(connection.execute("SELECT version FROM schema_version").fetchone()[0], store.SCHEMA_VERSION)
            self.assertEqual(tuple(connection.execute("SELECT id, state, version FROM release_windows WHERE id = 'window-old'").fetchone()), ("window-old", "ambiguous", 2))
            self.assertEqual(tuple(connection.execute("SELECT record_id, baseline_head FROM provenance_baselines").fetchone()), ("baseline-old", "b" * 40))
            self.assertEqual(tuple(connection.execute("SELECT record_id, candidate_commit FROM staged_candidate_provenance").fetchone()), ("provenance-old", "c" * 40))
            self.assertEqual([tuple(row) for row in connection.execute("SELECT version, name FROM schema_migrations ORDER BY version")], [(11, "initialize-schema-11"), (12, "freeze-release-window-inputs"), (13, "park-unexplained-provenance-heads"), (14, "add-reviewed-provenance-park-resolutions"), (15, "add-approval-only-authorization-proofs"), (16, "add-test-weakening-authorization"), (17, "record-immutable-run-attempts"), (18, "record-trunk-candidate-inputs-and-outputs"), *LATER_STEPS])
            self.assertEqual(connection.execute("PRAGMA integrity_check").fetchone()[0], "ok")

    def test_direct_populated_schema12_migration_preserves_active_pointer_and_window(self):
        preview = self.schema12_direct()
        self.assertEqual(preview["steps"], list(range(12, store.SCHEMA_VERSION)))
        with store.Store(self.path) as migrated:
            connection = migrated.connection
            self.assertEqual(connection.execute("SELECT version FROM schema_version").fetchone()[0], store.SCHEMA_VERSION)
            self.assertEqual(tuple(connection.execute("SELECT id, state FROM release_windows WHERE id='window-12'").fetchone()), ("window-12", "ambiguous"))
            self.assertEqual(tuple(connection.execute("SELECT window_id, inputs_json FROM release_window_inputs").fetchone()), ("window-12", "{}"))
            self.assertEqual(tuple(connection.execute("SELECT authority, target_ref, record_id, version FROM provenance_active_baselines").fetchone()), ("/authority.git", "refs/heads/main", "baseline-12", 4))
            self.assertEqual(connection.execute("SELECT count(*) FROM provenance_parks").fetchone()[0], 0)
            self.assertEqual([tuple(row) for row in connection.execute("SELECT version, name FROM schema_migrations ORDER BY version")], [(12, "initialize-schema-12"), (13, "park-unexplained-provenance-heads"), (14, "add-reviewed-provenance-park-resolutions"), (15, "add-approval-only-authorization-proofs"), (16, "add-test-weakening-authorization"), (17, "record-immutable-run-attempts"), (18, "record-trunk-candidate-inputs-and-outputs"), *LATER_STEPS])

    def test_direct_populated_schema13_migration_preserves_park_and_initializer_ledger(self):
        preview = self.schema13_direct()
        self.assertEqual(preview["steps"], list(range(13, store.SCHEMA_VERSION)))
        with store.Store(self.path) as migrated:
            connection = migrated.connection
            self.assertEqual(connection.execute("SELECT version FROM schema_version").fetchone()[0], store.SCHEMA_VERSION)
            self.assertEqual(
                tuple(connection.execute("SELECT park_id, authority, target_ref, expected_head, observed_head, baseline_record_id, baseline_version FROM provenance_parks").fetchone()),
                ("provenance-park:" + "a" * 64, "/authority.git", "refs/heads/main", "b" * 40, "c" * 40, "baseline-provenance:" + "d" * 64, 3),
            )
            self.assertEqual(
                [tuple(row) for row in connection.execute("SELECT version, name FROM schema_migrations ORDER BY version")],
                [(13, "initialize-schema-13"), (14, "add-reviewed-provenance-park-resolutions"), (15, "add-approval-only-authorization-proofs"), (16, "add-test-weakening-authorization"), (17, "record-immutable-run-attempts"), (18, "record-trunk-candidate-inputs-and-outputs"), *LATER_STEPS],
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
        self.assertEqual(preview["steps"], list(range(6, store.SCHEMA_VERSION)))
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
            self.assertEqual(migrated.connection.execute("SELECT version FROM schema_version").fetchone()[0], store.SCHEMA_VERSION)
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
            self.assertEqual(initialized.connection.execute("SELECT version FROM schema_version").fetchone()[0], store.SCHEMA_VERSION)
            self.assertEqual(initialized.connection.execute("PRAGMA journal_mode").fetchone()[0], "wal")
            self.assertEqual(tuple(initialized.connection.execute("SELECT version, name FROM schema_migrations").fetchone()), (store.SCHEMA_VERSION, store.INITIAL_SCHEMA_NAME))
        with store.Store(self.path) as reopened:
            self.assertEqual(reopened.connection.execute("SELECT version FROM schema_version").fetchone()[0], store.SCHEMA_VERSION)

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
