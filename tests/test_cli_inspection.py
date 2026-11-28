"""Public subprocess coverage for authority-bound read-only inspection."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from fixtures import Fixture, environment, git
from starlings import audit, batches, gitops, release_windows, signer, verifier
from starlings.policy import preset, render
from starlings.service import AuthorityContext, AuthorityService, InProcessClient, ModeConfiguration, Request
from starlings.cli_service_bootstrap import local_inspection_client
from test_cooperative_bootstrap import rewind_current_store_to_raw_schema6


class CliInspectionTests(unittest.TestCase):
    def setUp(self):
        self.marker_root = tempfile.TemporaryDirectory(prefix="starlings-inspection-")
        self.addCleanup(self.marker_root.cleanup)
        marker = Path(self.marker_root.name)
        started = marker / "check-started"
        release = marker / "release-check"
        wait_check = [
            "python3", "-c",
            "import pathlib,time; started=pathlib.Path(%r); release=pathlib.Path(%r); started.write_text('ready'); "
            "exec(\"while not release.exists(): time.sleep(0.01)\")" % (str(started), str(release)),
        ]
        policy = preset("each-lane-release")
        policy["project"] = "fixture-project"
        policy["checks"] = {"pass": wait_check}
        for gate in ("task", "staging", "release"):
            policy["gates"][gate]["checks"] = ["pass"]
        policy["gates"]["staging"]["scope"] = "full"
        self.policy = render(policy)
        self.fixture = Fixture(policy=self.policy)
        self.addCleanup(self.fixture.close)
        with self.fixture.context() as context:
            verifier.trust(context, str(self.fixture.authority), self.fixture.head("dev"), "review:policy")
            signer.init(context.root)
            batches.prepare(context, "b1", ["ledger"], str(self.fixture.authority))
            assigned = batches.assign(context, "b1", "solo", "ledger", "cooperative-local-owner", [])[1]
            worktree = Path(assigned["worktree"])
            (worktree / "ledger.txt").write_text("total = 1\n")
            git(worktree, "add", "-A")
            git(worktree, "commit", "--quiet", "-m", "change")
            head = git(worktree, "rev-parse", "HEAD")
            batches.handoff(context, "b1", "solo", head, "review:task", [])
            batches.assemble(context, "b1", "ledger")
            batches.freeze(context, "b1", "ledger")
            batches.stage(context, "b1", ["ledger"])
        config = {
            "schema": 1,
            "authority": str(self.fixture.authority),
            "deploymentMode": "cooperative",
            "modeGeneration": "cli-inspection-v1",
        }
        path = self.fixture.state / "starlings-service.json"
        path.write_text(json.dumps(config, sort_keys=True, separators=(",", ":")) + "\n")
        path.chmod(0o600)
        self.marker = release
        self.started = started
        (marker / "sitecustomize.py").write_text(
            "import os, sqlite3, time\n"
            "from pathlib import Path\n"
            "_connect = sqlite3.connect\n"
            "def _barrier_connect(database, *args, **kwargs):\n"
            "    connection = _connect(database, *args, **kwargs)\n"
            "    value = os.environ.get('STARLINGS_INSPECTION_CONNECTION_BARRIER')\n"
            "    if value and 'starlings.db?' in str(database):\n"
            "        marker = Path(value)\n"
            "        marker.write_text('connection-open')\n"
            "        release = marker.with_suffix('.release')\n"
            "        while not release.exists():\n"
            "            time.sleep(0.01)\n"
            "    return connection\n"
            "sqlite3.connect = _barrier_connect\n"
            "_owner_value = os.environ.get('STARLINGS_INSPECTION_OWNER_READ_BARRIER')\n"
            "if _owner_value:\n"
            "    from starlings import release_windows as _release_windows\n"
            "    _active_for_authority = _release_windows.active_for_authority\n"
            "    def _barrier_active_for_authority(store, authority):\n"
            "        marker = Path(_owner_value)\n"
            "        marker.write_text('owner-read')\n"
            "        release = marker.with_suffix('.release')\n"
            "        while not release.exists():\n"
            "            time.sleep(0.01)\n"
            "        return _active_for_authority(store, authority)\n"
            "    _release_windows.active_for_authority = _barrier_active_for_authority\n"
            "_operation_value = os.environ.get('STARLINGS_INSPECTION_OPERATION_READ_BARRIER')\n"
            "if _operation_value:\n"
            "    from starlings.operations import OperationManager as _OperationManager\n"
            "    _operation_get = _OperationManager.get\n"
            "    def _barrier_operation_get(self, operation_id):\n"
            "        marker = Path(_operation_value)\n"
            "        marker.write_text('operation-row-selected')\n"
            "        release = marker.with_suffix('.release')\n"
            "        while not release.exists():\n"
            "            time.sleep(0.01)\n"
            "        return _operation_get(self, operation_id)\n"
            "    _OperationManager.get = _barrier_operation_get\n",
        )

    def _command(self, *args, connection_barrier=None, owner_barrier=None, operation_barrier=None):
        env = environment()
        env.pop("STARLINGS_TEST_GUEST_IMAGE", None)
        env.pop("STARLINGS_TEST_GUEST_ROOT", None)
        source_path = str(Path(__file__).resolve().parents[1] / "src")
        env["PYTHONPATH"] = source_path
        if connection_barrier is not None:
            env["STARLINGS_INSPECTION_CONNECTION_BARRIER"] = str(connection_barrier)
            env["PYTHONPATH"] = str(self.marker_root.name) + os.pathsep + source_path
        if owner_barrier is not None:
            env["STARLINGS_INSPECTION_OWNER_READ_BARRIER"] = str(owner_barrier)
            env["PYTHONPATH"] = str(self.marker_root.name) + os.pathsep + source_path
        if operation_barrier is not None:
            env["STARLINGS_INSPECTION_OPERATION_READ_BARRIER"] = str(operation_barrier)
            env["PYTHONPATH"] = str(self.marker_root.name) + os.pathsep + source_path
        argv = [sys.executable, "-m", "starlings", *args,
                "--state-dir", str(self.fixture.state),
                "--directory", str(self.fixture.project), "--json"]
        return argv, env

    def command(self, *args, connection_barrier=None, owner_barrier=None, operation_barrier=None):
        argv, env = self._command(*args, connection_barrier=connection_barrier,
                                  owner_barrier=owner_barrier, operation_barrier=operation_barrier)
        return subprocess.run(argv, cwd=Path(__file__).resolve().parents[1], env=env,
                               capture_output=True, text=True, check=False)

    def popen(self, *args, connection_barrier=None, owner_barrier=None, operation_barrier=None):
        argv, env = self._command(*args, connection_barrier=connection_barrier,
                                  owner_barrier=owner_barrier, operation_barrier=operation_barrier)
        return subprocess.Popen(argv, cwd=Path(__file__).resolve().parents[1], env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def cli(self, *args):
        result = self.command(*args)
        self.assertEqual(result.stderr, "", result.stderr)
        return result.returncode, json.loads(result.stdout)

    def _assert_role_free_inspection_client(self, client):
        service = client._service
        self.assertEqual(service.authority_context.roles, frozenset())
        for method in ("promotion.promote", "recovery.reconcile"):
            _, denial = service._authorize(method, Request(method, {}))
            self.assertIsNotNone(denial, method)
            self.assertEqual(denial.code, "policy_denied", method)
        decision, denial = service._authorize("role.grant", Request("role.grant", {}))
        self.assertIsNone(denial)
        self.assertEqual(decision, "not_enforced_cooperative")
        response = client.call(Request("role.grant", {}))
        self.assertFalse(response.ok)
        self.assertEqual(response.error.code, "unsupported")

    def state_snapshot(self):
        with self.fixture.context() as context:
            return self._domain_snapshot(context)

    def _domain_snapshot(self, context):
        counts = tuple(context.store.connection.execute(
            f"SELECT COUNT(*) FROM {table}",
        ).fetchone()[0] for table in (
            "release_windows", "operations", "audit_events", "authority_journal", "leases",
        ))
        config = self.fixture.state / "starlings-service.json"
        config_state = (config.exists(), config.read_bytes() if config.exists() else None,
                        config.stat().st_mode if config.exists() else None,
                        config.stat().st_mtime_ns if config.exists() else None)
        lock = self.fixture.state / ".starlings-cooperative-bootstrap.lock"
        lock_state = (lock.exists(), lock.read_bytes() if lock.exists() else None,
                      lock.stat().st_mode if lock.exists() else None,
                      lock.stat().st_mtime_ns if lock.exists() else None)
        schema_state = (
            context.store.connection.execute("SELECT version FROM schema_version").fetchone()[0],
            tuple((row[0], row[1]) for row in context.store.connection.execute(
                "SELECT version,name FROM schema_migrations ORDER BY version",
            )),
        )
        return counts, config_state, lock_state, schema_state, git(self.fixture.authority, "show-ref")

    def _window(self, identifier, target, *, foreign=False, close=False, parked=False):
        authority = str(self.fixture.root / "foreign-authority.git") if foreign else str(self.fixture.authority)
        operation = "inspection-" + identifier
        with self.fixture.context() as context:
            with audit.scope(context.store, method="release.execute", operation_id=operation,
                             correlation_id="corr-" + operation):
                window = release_windows.begin(
                    context.store, authority, target,
                    operation_id=operation, correlation_id="corr-" + operation,
                    request_digest=("a" if not foreign else "b") * 64,
                )
                if parked:
                    permit = release_windows.issue_write_permit(context.store, window["id"], window["_lease"])
                    window = release_windows.transition(
                        context.store, window["id"], window["version"], "parked",
                        evidence={"phase": "waiting", "secret": "must-not-appear"}, permit=permit,
                    )
                elif close:
                    permit = release_windows.issue_write_permit(context.store, window["id"], window["_lease"])
                    window = release_windows.close(
                        context.store, window["id"], window["version"], "success",
                        evidence={"observed": "done", "secret": "must-not-appear"}, permit=permit,
                    )
        return window["id"]

    @staticmethod
    def _close_window(context, window_id):
        window = release_windows.get(context.store, window_id)
        lease_row = context.store.connection.execute(
            "SELECT resource, owner, token, expires FROM leases WHERE resource = ?",
            ("release-window:" + window_id,),
        ).fetchone()
        if window is None or lease_row is None:
            raise AssertionError("fixture release window or lease disappeared")
        with audit.scope(
            context.store, method="release.execute", operation_id=window["operation_id"],
            correlation_id=window["correlation_id"],
        ):
            permit = release_windows.issue_write_permit(context.store, window_id, dict(lease_row))
            return release_windows.close(
                context.store, window_id, window["version"], "success",
                evidence={"observed": "concurrent-owner-close"}, permit=permit,
            )

    def _service(self, context):
        authority_context = AuthorityContext(
            ModeConfiguration.bootstrap({
                "deploymentMode": "cooperative", "modeGeneration": "cli-inspection-v1",
                "modeConfigurationDigest": "sha256:" + "a" * 64,
            }), principal_id="cooperative-local-owner", roles=frozenset({"policy_role"}),
        )
        return AuthorityService(context, authority_context, self.fixture.authority)

    def _accept_plan_operation(self):
        with self.fixture.context() as context:
            service = self._service(context)
            fence_response = service.call(Request("quality.fence.get", {"batch": "b1", "gate": "staging"}))
            self.assertTrue(fence_response.ok, fence_response.error)
            fence = fence_response.data
            arguments = {"batch": "b1", "gate": "staging"}
            if fence.get("candidateId") is not None:
                arguments["candidateId"] = fence["candidateId"]
            keys = ("resourceVersion", "expectedRef", "expectedObjectId", "policyDigest", "candidateId")
            request = Request("plan.create", arguments, {key: fence[key] for key in keys}, "inspection-plan-race-key")
            accepted = service.accept_operation(request)
            self.assertTrue(accepted.ok, accepted.error)
            return accepted.data["operation"]["id"]

    def _wait_for_barrier(self, process, marker):
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline and not marker.exists() and process.poll() is None:
            time.sleep(0.01)
        if marker.exists():
            return
        stdout, stderr = process.communicate(timeout=5)
        self.fail(f"inspection subprocess did not reach its barrier: {stdout!r} {stderr!r}")

    def _release_barrier(self, marker):
        marker.with_suffix(".release").touch()

    def test_connection_open_snapshot_observes_concurrent_window_commit(self):
        window_id = self._window("wal-window", "refs/heads/wal-window")
        marker = Path(self.marker_root.name) / "wal-window.pause"
        process = self.popen("inspect", "release-window", "--id", window_id,
                             connection_barrier=marker)
        writer = None
        try:
            self._wait_for_barrier(process, marker)
            writer = self.fixture.context()
            self._close_window(writer, window_id)
            expected_after_commit = self._domain_snapshot(writer)
            self._release_barrier(marker)
            stdout, stderr = process.communicate(timeout=30)
            self.assertEqual(stderr, "", stderr)
            self.assertEqual(process.returncode, 0, stdout)
            result = json.loads(stdout)
            resource = result["data"]["resource"]
            self.assertEqual((resource["id"], resource["state"], resource["outcome"], resource["version"]),
                             (window_id, "closed", "success", 2))
            self.assertEqual(self._domain_snapshot(writer), expected_after_commit)
        finally:
            self._release_barrier(marker)
            if process.poll() is None:
                process.communicate(timeout=30)
            if writer is not None:
                writer.close()

    def test_operation_snapshot_observes_owner_completion_committed_after_open(self):
        operation_id = self._accept_plan_operation()
        marker = Path(self.marker_root.name) / "wal-operation.pause"
        process = self.popen("inspect", "operation", operation_id, connection_barrier=marker)
        writer = None
        try:
            self._wait_for_barrier(process, marker)
            writer = self.fixture.context()
            response = self._service(writer).execute_operation(operation_id)
            self.assertTrue(response.ok, response.error)
            self.assertEqual(response.operation_handle["state"], "succeeded")
            expected_after_commit = self._domain_snapshot(writer)
            self._release_barrier(marker)
            stdout, stderr = process.communicate(timeout=30)
            self.assertEqual(stderr, "", stderr)
            self.assertEqual(process.returncode, 0, stdout)
            result = json.loads(stdout)
            resource = result["data"]["resource"]
            self.assertEqual(resource["id"], operation_id)
            self.assertEqual(resource["state"], "succeeded")
            self.assertIs(resource["terminalOutcome"]["ok"], True)
            self.assertEqual(self._domain_snapshot(writer), expected_after_commit)
        finally:
            self._release_barrier(marker)
            if process.poll() is None:
                process.communicate(timeout=30)
            if writer is not None:
                writer.close()

    def test_operation_projection_queries_one_transaction_snapshot(self):
        operation_id = self._accept_plan_operation()
        marker = Path(self.marker_root.name) / "operation-row-selected.pause"
        process = self.popen("inspect", "operation", operation_id, operation_barrier=marker)
        writer = None
        try:
            self._wait_for_barrier(process, marker)
            writer = self.fixture.context()
            response = self._service(writer).execute_operation(operation_id)
            self.assertTrue(response.ok, response.error)
            self.assertEqual(response.operation_handle["state"], "succeeded")
            expected_after_commit = self._domain_snapshot(writer)
            self._release_barrier(marker)
            stdout, stderr = process.communicate(timeout=30)
            self.assertEqual(stderr, "", stderr)
            self.assertEqual(process.returncode, 0, stdout)
            resource = json.loads(stdout)["data"]["resource"]
            # The first operation-row SELECT established the snapshot before
            # the owner committed. Manager.get and authority binding must read
            # from that same snapshot rather than mixing old and new versions.
            self.assertEqual(resource["state"], "accepted")
            self.assertIsNone(resource["terminalOutcome"])
            self.assertEqual(self._domain_snapshot(writer), expected_after_commit)
        finally:
            self._release_barrier(marker)
            if process.poll() is None:
                process.communicate(timeout=30)
            if writer is not None:
                writer.close()

    def test_active_selector_reports_new_ambiguity_committed_after_connection_open(self):
        first_id = self._window("active-first", "refs/heads/active-first")
        marker = Path(self.marker_root.name) / "active-ambiguous.pause"
        process = self.popen("inspect", "release-window", "--active", connection_barrier=marker)
        writer = None
        try:
            self._wait_for_barrier(process, marker)
            writer = self.fixture.context()
            second_operation = "inspection-active-second"
            with audit.scope(writer.store, method="release.execute", operation_id=second_operation,
                             correlation_id="corr-" + second_operation):
                second = release_windows.begin(
                    writer.store, str(self.fixture.authority), "refs/heads/active-second",
                    operation_id=second_operation, correlation_id="corr-" + second_operation,
                    request_digest="e" * 64,
                )
            expected_after_commit = self._domain_snapshot(writer)
            self._release_barrier(marker)
            stdout, stderr = process.communicate(timeout=30)
            self.assertEqual(stderr, "", stderr)
            self.assertEqual(process.returncode, 3, stdout)
            result = json.loads(stdout)
            self.assertEqual(result["error"]["code"], "active_window_ambiguous")
            self.assertNotIn(first_id, stdout)
            self.assertNotIn(second["id"], stdout)
            self.assertEqual(self._domain_snapshot(writer), expected_after_commit)
        finally:
            self._release_barrier(marker)
            if process.poll() is None:
                process.communicate(timeout=30)
            if writer is not None:
                writer.close()

    def test_active_selector_keeps_owner_lookups_in_one_read_snapshot(self):
        first_id = self._window("snapshot-first", "refs/heads/snapshot-first")
        marker = Path(self.marker_root.name) / "active-owner-read.pause"
        process = self.popen("inspect", "release-window", "--active", owner_barrier=marker)
        writer = None
        try:
            self._wait_for_barrier(process, marker)
            writer = self.fixture.context()
            self._close_window(writer, first_id)
            second_operation = "inspection-snapshot-second"
            with audit.scope(writer.store, method="release.execute", operation_id=second_operation,
                             correlation_id="corr-" + second_operation):
                second = release_windows.begin(
                    writer.store, str(self.fixture.authority), "refs/heads/snapshot-second",
                    operation_id=second_operation, correlation_id="corr-" + second_operation,
                    request_digest="f" * 64,
                )
            expected_after_commit = self._domain_snapshot(writer)
            self._release_barrier(marker)
            stdout, stderr = process.communicate(timeout=30)
            self.assertEqual(stderr, "", stderr)
            self.assertEqual(process.returncode, 0, stdout)
            resource = json.loads(stdout)["data"]["resource"]
            self.assertEqual((resource["id"], resource["state"]), (first_id, "open"))
            self.assertNotEqual(resource["id"], second["id"])
            self.assertEqual(self._domain_snapshot(writer), expected_after_commit)
        finally:
            self._release_barrier(marker)
            if process.poll() is None:
                process.communicate(timeout=30)
            if writer is not None:
                writer.close()

    def test_direct_client_active_selector_uses_one_snapshot_then_reports_ambiguity(self):
        first_id = self._window("direct-first", "refs/heads/direct-first")
        second_target = "refs/heads/direct-second"
        second_id = self._window("direct-second", second_target, foreign=True)
        original = release_windows.active_for_authority
        with self.fixture.context() as reader, self.fixture.context() as writer:
            client = InProcessClient(self._service(reader))

            def commit_during_lookup(store, authority):
                # The first row's new version only exists with two active
                # windows. Returning it as the sole active row mixes snapshots.
                with writer.store.transaction() as connection:
                    connection.execute("UPDATE release_windows SET version = 2 WHERE id = ?", (first_id,))
                    connection.execute("UPDATE release_windows SET authority = ?, opened = opened + 1 WHERE id = ?",
                                       (authority, second_id))
                return original(store, authority)

            with patch.object(release_windows, "active_for_authority", commit_during_lookup):
                selected = client.call(Request("release_window.active.get", {}))
            self.assertTrue(selected.ok, selected.error)
            self.assertEqual((selected.data["id"], selected.data["version"]), (first_id, 1))
            self.assertFalse(reader.store.connection.in_transaction)

            before = self._domain_snapshot(writer)
            ambiguous = client.call(Request("release_window.active.get", {}))
            self.assertFalse(ambiguous.ok)
            self.assertEqual(ambiguous.error.details["reason"], "active_window_ambiguous")
            self.assertFalse(reader.store.connection.in_transaction)
            exact = client.call(Request("release_window.get", {"windowId": first_id}))
            self.assertTrue(exact.ok, exact.error)
            self.assertEqual((exact.data["state"], exact.data["version"]), ("open", 2))
            target = client.call(Request("release_window.active.get", {"target": second_target}))
            self.assertTrue(target.ok, target.error)
            self.assertEqual((target.data["id"], target.data["target"]), (second_id, second_target))
            self.assertEqual(self._domain_snapshot(writer), before)
            with patch.object(release_windows, "get", side_effect=RuntimeError("injected lookup failure")):
                failed = client.call(Request("release_window.get", {"windowId": first_id}))
            self.assertEqual(failed.error.code, "parked_conflict")
            self.assertFalse(reader.store.connection.in_transaction)
            self.assertEqual(reader.store.connection.total_changes, 0)
            self._close_window(reader, first_id)

    def test_direct_client_operation_reads_handle_and_binding_in_one_snapshot(self):
        operation_id = self._accept_plan_operation()
        request = Request("operation.get", {"resourceId": operation_id})
        with self.fixture.context() as reader, self.fixture.context() as writer:
            service = self._service(reader)
            client = InProcessClient(service)
            accepted = client.call(request)
            self.assertTrue(accepted.ok, accepted.error)
            get = service.operations.get

            def complete_during_lookup(handle):
                result = self._service(writer).execute_operation(handle)
                self.assertTrue(result.ok, result.error)
                return get(handle)

            with patch.object(service.operations, "get", complete_during_lookup):
                self.assertEqual(client.call(request), accepted)
            self.assertFalse(reader.store.connection.in_transaction)
            completed = client.call(request)
            self.assertTrue(completed.ok, completed.error)
            self.assertEqual(completed.data["state"], "succeeded")

            def change_binding_during_lookup(handle):
                with writer.store.transaction() as connection:
                    connection.execute("UPDATE batches SET authority = ? WHERE name = 'b1'",
                                       (str(self.fixture.root / "foreign-authority.git"),))
                return get(handle)

            with patch.object(service.operations, "get", change_binding_during_lookup):
                self.assertEqual(client.call(request), completed)
            self.assertFalse(reader.store.connection.in_transaction)
            before = self._domain_snapshot(writer)
            foreign = client.call(request)
            missing = client.call(Request("operation.get", {"resourceId": "unknown-operation"}))
            self.assertFalse(foreign.ok)
            self.assertEqual(foreign, missing)
            self.assertEqual(reader.store.connection.total_changes, 0)
            self.assertEqual(self._domain_snapshot(writer), before)
            self.assertFalse(reader.store.connection.in_transaction)

    def test_direct_client_leaves_caller_transaction_open(self):
        window_id = self._window("outer-transaction", "refs/heads/outer-transaction")
        request = Request("release_window.get", {"windowId": window_id})
        with self.fixture.context() as reader, self.fixture.context() as observer:
            client = InProcessClient(self._service(reader))
            with reader.store.transaction() as connection:
                connection.execute("UPDATE release_windows SET version = 2 WHERE id = ?", (window_id,))
                before = connection.total_changes
                exact = client.call(request)
                self.assertTrue(exact.ok, exact.error)
                self.assertEqual(exact.data["version"], 2)
                self.assertTrue(connection.in_transaction)
                with patch.object(release_windows, "get", side_effect=RuntimeError("injected lookup failure")):
                    failed = client.call(request)
                self.assertEqual(failed.error.code, "parked_conflict")
                self.assertTrue(connection.in_transaction)
                self.assertEqual(connection.total_changes, before)
                observed = InProcessClient(self._service(observer)).call(request)
                self.assertTrue(observed.ok, observed.error)
                self.assertEqual(observed.data["version"], 1)
            self.assertEqual(InProcessClient(self._service(observer)).call(request).data["version"], 2)

    def test_release_window_public_inspection_is_bound_and_does_not_mutate_state(self):
        active_id = self._window("active", "refs/heads/active")
        parked_id = self._window("parked", "refs/heads/parked", parked=True)
        closed_id = self._window("closed", "refs/heads/closed", close=True)
        foreign_id = self._window("foreign", "refs/heads/foreign", foreign=True)
        before_state = self.state_snapshot()

        code, result = self.cli("inspect", "release-window", "--id", active_id)
        self.assertEqual(code, 0, result)
        self.assertEqual(result["data"]["resourceType"], "release-window")
        self.assertEqual(result["data"]["resource"]["state"], "open")
        self.assertNotIn(str(self.fixture.authority), json.dumps(result))
        self.assertNotIn("secret", json.dumps(result))
        code, active = self.cli("inspect", "release-window", "--active", "--target", "refs/heads/active")
        self.assertEqual(code, 0, active)
        self.assertEqual(active["data"]["resource"]["id"], active_id)
        code, ambiguous = self.cli("inspect", "release-window", "--active")
        self.assertEqual(code, 3, ambiguous)
        self.assertEqual(ambiguous["error"]["code"], "active_window_ambiguous")
        code, result = self.cli("inspect", "release-window", "--id", parked_id)
        self.assertEqual((code, result["data"]["resource"]["state"]), (0, "parked"))
        code, result = self.cli("inspect", "release-window", "--id", closed_id)
        self.assertEqual((code, result["data"]["resource"]["state"], result["data"]["resource"]["outcome"]),
                         (0, "closed", "success"))
        for identifier in ("window_missing", foreign_id):
            code, result = self.cli("inspect", "release-window", "--id", identifier)
            self.assertEqual(code, 2, result)
            self.assertEqual(result["error"]["code"], "not_found")
        code, result = self.cli("inspect", "release-window", "--active", "--target", "refs/heads/foreign")
        self.assertEqual(code, 2, result)
        self.assertEqual(result["error"]["code"], "not_found")

        # The fixture carries an explicit schema-1 cooperative record. Its
        # public read path must still yield no coordinator/staging capability.
        args = SimpleNamespace(
            state_dir=self.fixture.state, directory=self.fixture.project,
            resource_kind="release-window", window_id=active_id,
            active=False, target=None,
        )
        with local_inspection_client(args) as client:
            self._assert_role_free_inspection_client(client)

        self.assertEqual(self.state_snapshot(), before_state)

    def test_unactivated_schema2_inspection_is_read_only_and_role_free(self):
        window_id = self._window("unactivated-schema2", "refs/heads/unactivated-schema2")
        config = {
            "schema": 2,
            "authority": str(self.fixture.authority),
            "deploymentMode": "cooperative",
            "modeGeneration": "inspection-unactivated-v2",
            "cooperativeRoles": ["policy_role", "coordinator", "staging"],
        }
        path = self.fixture.state / "starlings-service.json"
        path.write_text(json.dumps(config, sort_keys=True, separators=(",", ":")) + "\n")
        path.chmod(0o600)
        before = self.state_snapshot()
        code, result = self.cli("inspect", "release-window", "--id", window_id)
        self.assertEqual(code, 0, result)
        self.assertEqual(result["data"]["resource"]["id"], window_id)
        self.assertEqual(self.state_snapshot(), before)
        self.assertFalse((self.fixture.state / ".starlings-cooperative-bootstrap.lock").exists())
        args = SimpleNamespace(
            state_dir=self.fixture.state, directory=self.fixture.project,
            resource_kind="release-window", window_id=window_id,
            active=False, target=None,
        )
        with local_inspection_client(args) as client:
            self._assert_role_free_inspection_client(client)

    def test_migrated_legacy_inspection_uses_stored_window_without_bridge(self):
        self._window("discard-before-legacy", "refs/heads/discard-before-legacy")
        rewind_current_store_to_raw_schema6(self.fixture)
        with self.fixture.context():
            pass
        config = self.fixture.state / "starlings-service.json"
        config.unlink()
        window_id = self._window("legacy-inspection", "refs/heads/legacy-inspection")
        before = self.state_snapshot()

        code, result = self.cli("inspect", "release-window", "--id", window_id)
        self.assertEqual(code, 0, result)
        self.assertEqual(result["data"]["resource"]["id"], window_id)
        self.assertEqual(self.state_snapshot(), before)
        self.assertFalse(config.exists())
        self.assertFalse((self.fixture.state / ".starlings-cooperative-bootstrap.lock").exists())
        args = SimpleNamespace(
            state_dir=self.fixture.state, directory=self.fixture.project,
            resource_kind="release-window", window_id=window_id,
            active=False, target=None,
        )
        with local_inspection_client(args) as client:
            self._assert_role_free_inspection_client(client)

    def test_legacy_inspection_fails_closed_when_authority_selection_is_ambiguous(self):
        self._window("discard-before-legacy-ambiguous", "refs/heads/discard-before-legacy-ambiguous")
        rewind_current_store_to_raw_schema6(self.fixture)
        with self.fixture.context():
            pass
        config = self.fixture.state / "starlings-service.json"
        config.unlink()
        self._window("legacy-local", "refs/heads/legacy-local")
        self._window("legacy-foreign", "refs/heads/legacy-foreign", foreign=True)
        before = self.state_snapshot()

        code, result = self.cli("inspect", "release-window", "--active")
        self.assertEqual(code, 2, result)
        self.assertEqual(result["error"]["code"], "service_configuration")
        self.assertEqual(self.state_snapshot(), before)
        self.assertFalse(config.exists())
        self.assertFalse((self.fixture.state / ".starlings-cooperative-bootstrap.lock").exists())

        code, missing = self.cli("inspect", "release-window", "--id", "window_missing")
        self.assertEqual(code, 2, missing)
        self.assertEqual(missing["error"]["code"], "service_configuration")
        self.assertEqual(self.state_snapshot(), before)
        with self.fixture.context() as context:
            grants = [json.loads(row[0]) for row in context.store.connection.execute(
                "SELECT record FROM audit_events WHERE event='intent'",
            )]
        self.assertEqual(sum(record.get("method") == "role.grant" for record in grants), 0)

    def test_public_operation_inspection_covers_queued_terminal_and_running_rows(self):
        code, planned = self.cli("plan", "b1", "--gate", "staging")
        self.assertEqual(code, 0, planned)
        with self.fixture.context() as context:
            plan_operation = context.store.connection.execute(
                "SELECT id FROM operations WHERE method='plan.create' ORDER BY created DESC LIMIT 1",
            ).fetchone()["id"]
        before_inspect = self.state_snapshot()
        code, terminal = self.cli("inspect", "operation", plan_operation)
        self.assertEqual(code, 0, terminal)
        terminal_resource = terminal["data"]["resource"]
        self.assertEqual(terminal_resource["method"], "plan.create")
        self.assertEqual(len(terminal_resource["requestDigest"]), 64)
        self.assertEqual(terminal["data"]["resource"]["state"], "succeeded")
        self.assertIs(terminal_resource["terminalOutcome"]["ok"], True)
        self.assertEqual(len(terminal_resource["terminalOutcome"]["data"]["resultArtifact"]["digest"]), 64)
        self.assertEqual(self.state_snapshot(), before_inspect)
        code, missing = self.cli("inspect", "operation", "operation_missing")
        self.assertEqual(code, 2, missing)
        self.assertEqual(missing["error"]["code"], "not_found")
        self.assertEqual(self.state_snapshot(), before_inspect)
        with self.fixture.context() as context:
            authority_context = AuthorityContext(
                ModeConfiguration.bootstrap({
                    "deploymentMode": "cooperative", "modeGeneration": "cli-inspection-v1",
                    "modeConfigurationDigest": "sha256:" + "a" * 64,
                }), principal_id="cooperative-local-owner", roles=frozenset({"policy_role"}),
            )
            service = AuthorityService(context, authority_context, self.fixture.authority)
            foreign_operation_id, error = service.operations.accept(
                Request("release.execute", {}, {}, "foreign-operation-key"),
                authority_evaluation=service._audit_evaluation("release.execute"),
            )
            self.assertIsNone(error)
            foreign_authority = str(self.fixture.root / "foreign-authority.git")
            with audit.scope(
                context.store, method="release.execute", operation_id=foreign_operation_id,
                correlation_id="corr_" + foreign_operation_id[3:],
            ):
                release_windows.begin(
                    context.store, foreign_authority, "refs/heads/main",
                    operation_id=foreign_operation_id,
                    correlation_id="corr_" + foreign_operation_id[3:],
                    request_digest="d" * 64,
                )
        before_foreign_inspect = self.state_snapshot()
        code, foreign = self.cli("inspect", "operation", foreign_operation_id)
        self.assertEqual(code, 2, foreign)
        self.assertEqual(foreign["error"]["code"], "not_found")
        self.assertNotIn(str(self.fixture.root / "foreign-authority.git"), json.dumps(foreign))
        self.assertEqual(self.state_snapshot(), before_foreign_inspect)

        # A real staging-queue acceptance provides an accepted queued handle.
        with self.fixture.context() as context:
            authority_context = AuthorityContext(
                ModeConfiguration.bootstrap({
                    "deploymentMode": "cooperative", "modeGeneration": "cli-inspection-v1",
                    "modeConfigurationDigest": "sha256:" + "a" * 64,
                }), principal_id="cooperative-local-owner",
                roles=frozenset({"policy_role", "staging", "worker"}),
            )
            client = InProcessClient(AuthorityService(context, authority_context, self.fixture.authority))
            # Prepare one real worker request while an owner-created active
            # window pins its batch to the authority.
            batches.prepare(context, "queue-batch", ["queued"], str(self.fixture.authority))
            batches.assign(
                context, "queue-batch", "queue-task", "queued", "cooperative-local-owner", [],
            )[1]
            batch_row = context.store.connection.execute(
                "SELECT staging FROM batches WHERE name='queue-batch'",
            ).fetchone()
            target = "refs/heads/" + batch_row["staging"]
            current_head = gitops.ref_value(self.fixture.authority, target)
            operation_id = "queued-inspection-op"
            with audit.scope(context.store, method="release.execute", operation_id=operation_id,
                             correlation_id="corr-" + operation_id):
                window = release_windows.begin(
                    context.store, str(self.fixture.authority), target,
                    operation_id=operation_id, correlation_id="corr-" + operation_id,
                    request_digest="c" * 64,
                )
            accepted = client.accept_operation(Request(
                "release.enqueue", {"batch": "queue-batch", "laneId": "queued",
                                    "assignmentId": "queue-task"},
                {"resourceVersion": 0, "expectedRef": target, "expectedObjectId": current_head},
                "queued-inspection-key",
            ))
            self.assertTrue(accepted.ok, accepted.error)
            queued_id = accepted.data["operation"]["id"]
            self.assertEqual(accepted.data["operation"]["phase"], "release-window-queued")
            with audit.scope(context.store, method="release.execute", operation_id=operation_id,
                             correlation_id="corr-" + operation_id):
                permit = release_windows.issue_write_permit(context.store, window["id"], window["_lease"])
                release_windows.close(
                    context.store, window["id"], window["version"], "success",
                    evidence={"observed": "queued-request-retained"}, permit=permit,
                )
        before_queued_inspect = self.state_snapshot()
        code, queued = self.cli("inspect", "operation", queued_id)
        self.assertEqual(code, 0, queued)
        self.assertEqual(queued["data"]["resource"]["state"], "accepted")
        self.assertEqual(queued["data"]["resource"]["phase"], "release-window-queued")
        self.assertNotIn(str(self.fixture.authority), json.dumps(queued))
        self.assertEqual(self.state_snapshot(), before_queued_inspect)

        code, planned = self.cli("plan", "b1", "--gate", "staging")
        self.assertEqual(code, 0, planned)
        run_plan = self.cli("plan", "b1", "--gate", "staging")
        self.assertEqual(run_plan[0], 0, run_plan[1])
        env = environment()
        env.pop("STARLINGS_TEST_GUEST_IMAGE", None)
        env.pop("STARLINGS_TEST_GUEST_ROOT", None)
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
        process = subprocess.Popen(
            [sys.executable, "-m", "starlings", "run", run_plan[1]["data"]["plan_id"],
             "--state-dir", str(self.fixture.state), "--directory", str(self.fixture.project), "--json"],
            cwd=Path(__file__).resolve().parents[1], env=env,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        reached_barrier = False
        try:
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline and not self.started.exists():
                time.sleep(0.01)
            reached_barrier = self.started.exists()
            if reached_barrier:
                with self.fixture.context() as context:
                    row = context.store.connection.execute(
                        "SELECT id FROM operations WHERE method='run.start' AND state='running' ORDER BY created DESC LIMIT 1",
                    ).fetchone()
                self.assertIsNotNone(row)
                code, running = self.cli("inspect", "operation", row["id"])
                self.assertEqual(code, 0, running)
                self.assertEqual(running["data"]["resource"]["state"], "running")
                self.assertTrue(running["data"]["resource"]["reconciliationRequired"])
        finally:
            self.marker.touch()
            stdout, stderr = process.communicate(timeout=30)
        self.assertTrue(reached_barrier, f"the real local check did not reach its barrier: {stdout!r} {stderr!r}")
        self.assertEqual(stderr, "", stderr)
        self.assertEqual(process.returncode, 0, stdout)
        self.assertEqual(json.loads(stdout)["ok"], True)

    def test_bootstrap_rejects_unconfigured_and_enforced_modes_without_state_writes(self):
        config = self.fixture.state / "starlings-service.json"
        before_state = self.state_snapshot()
        config.unlink()
        code, result = self.cli("inspect", "release-window", "--active")
        self.assertEqual(code, 2, result)
        self.assertEqual(result["error"]["code"], "service_configuration")
        after_config_unlink = self.state_snapshot()
        self.assertEqual(after_config_unlink[0], before_state[0])
        self.assertEqual(after_config_unlink[2], before_state[2])
        self.assertEqual(after_config_unlink[3], before_state[3])
        self.assertEqual(after_config_unlink[4], before_state[4])
        config.write_text(json.dumps({
            "schema": 1, "authority": str(self.fixture.authority),
            "deploymentMode": "enforced", "modeGeneration": "enforced-v1",
        }, sort_keys=True, separators=(",", ":")) + "\n")
        config.chmod(0o600)
        before_enforced_state = self.state_snapshot()
        code, result = self.cli("inspect", "operation", "unknown")
        self.assertEqual(code, 2, result)
        self.assertEqual(result["error"]["code"], "service_configuration")
        after_enforced_state = self.state_snapshot()
        self.assertEqual(after_enforced_state, before_enforced_state)

    def test_inspection_rejects_malformed_config_and_hides_synthetic_private_paths(self):
        config = self.fixture.state / "starlings-service.json"
        config.write_text(
            '{"schema":1,"schema":1,"authority":'
            + json.dumps(str(self.fixture.authority))
            + ',"deploymentMode":"cooperative","modeGeneration":"cli-inspection-v1"}\n',
        )
        config.chmod(0o600)
        malformed_snapshot = self.state_snapshot()
        code, malformed = self.cli("inspect", "release-window", "--active")
        self.assertEqual(code, 2, malformed)
        self.assertEqual(malformed["error"]["code"], "service_configuration")
        self.assertEqual(self.state_snapshot(), malformed_snapshot)

        synthetic_path = str(Path(self.marker_root.name) / "synthetic-private-authority.git")
        config.write_text(json.dumps({
            "schema": 1, "authority": synthetic_path,
            "deploymentMode": "cooperative", "modeGeneration": "cli-inspection-v1",
        }, sort_keys=True, separators=(",", ":")) + "\n")
        config.chmod(0o600)
        path_snapshot = self.state_snapshot()
        code, result = self.cli("inspect", "operation", "unknown")
        self.assertEqual(code, 2, result)
        self.assertEqual(result["error"]["code"], "service_configuration")
        self.assertNotIn(synthetic_path, json.dumps(result))
        self.assertEqual(self.state_snapshot(), path_snapshot)

    def test_synthetic_private_path_in_progress_is_removed_by_public_projection(self):
        synthetic_path = str(Path(self.marker_root.name) / "private-source-root" / "check-cache")
        with self.fixture.context() as context:
            service = self._service(context)
            request = Request("plan.create", {"batch": "b1", "gate": "staging"}, {},
                              "inspection-private-path-key")
            with context.store.transaction() as connection:
                operation_id, error = service.operations.accept_in(
                    connection, request,
                    authority_evaluation=service._audit_evaluation("plan.create", request),
                    acceptance={"phase": "accepted", "progress": [
                        {"phase": "inspection-diagnostic", "reason": synthetic_path},
                    ]},
                )
            self.assertIsNone(error)
        before = self.state_snapshot()
        code, result = self.cli("inspect", "operation", operation_id)
        self.assertEqual(code, 0, result)
        self.assertNotIn(synthetic_path, json.dumps(result))
        phases = [item["phase"] for item in result["data"]["resource"]["progress"]]
        self.assertIn("accepted", phases)
        self.assertNotIn(synthetic_path, json.dumps(result["data"]["resource"]["progress"]))
        self.assertEqual(self.state_snapshot(), before)


if __name__ == "__main__":
    unittest.main()
