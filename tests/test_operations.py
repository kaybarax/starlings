import json
import itertools
import os
from concurrent.futures import ThreadPoolExecutor
import sqlite3
import threading
import unittest
from unittest.mock import patch

from fixtures import Fixture, policy_text
from starlings import audit, errors, store
from starlings.audit import AuditFailure
from starlings.operations import IdempotencyConflict, OperationManager
from starlings.service import (
    AuthorityContext,
    AuthorityService,
    InProcessClient,
    ModeConfiguration,
    Request,
    Response,
)


def cooperative_context():
    mode = ModeConfiguration.bootstrap({
        "deploymentMode": "cooperative",
        "modeGeneration": "operation-test",
        "modeConfigurationDigest": "sha256:" + "a" * 64,
    })
    return AuthorityContext(mode)


class OperationTests(unittest.TestCase):
    def setUp(self):
        self.fixture = Fixture(policy=policy_text())
        self.addCleanup(self.fixture.close)
        self.context = self.fixture.context()
        self.addCleanup(lambda: self.context.close())
        self.service = AuthorityService(self.context, cooperative_context(), self.fixture.authority)
        self.client = InProcessClient(self.service)
        self.keys = itertools.count(1)

    def request(self, arguments=None, idempotency_key=None):
        head = self.fixture.head("dev")
        return Request(
            "policy.trust",
            arguments if arguments is not None else {"commitId": head, "reviewRef": "review:operation"},
            {"expectedRef": "refs/heads/dev", "expectedObjectId": head},
            idempotency_key or f"operation-test-{next(self.keys)}",
        )

    def test_direct_call_records_terminal_handle_and_keeps_response_payload(self):
        result = self.client.call(self.request())
        self.assertTrue(result.ok, result.error)
        self.assertIn("status", result.data)
        self.assertIn("digest", result.data["value"])
        self.assertEqual(result.operation_handle["state"], "succeeded")
        row = self.context.store.connection.execute(
            "SELECT state, request_digest, terminal_json, evidence_json FROM operations"
        ).fetchone()
        self.assertEqual(row["state"], "succeeded")
        self.assertEqual(len(row["request_digest"]), 64)
        self.assertIsNotNone(json.loads(row["terminal_json"])["data"])
        evidence = json.loads(row["evidence_json"])
        self.assertEqual(len(evidence), 1)
        self.assertEqual(evidence[0]["type"], "trusted_policy")
        self.assertEqual(evidence[0]["digest"], result.data["value"]["digest"])
        self.assertEqual(result.operation_handle["evidenceRefs"], evidence)

    def test_accept_survives_disconnect_and_new_service_executes_once(self):
        request = self.request()
        accepted = self.client.accept_operation(request)
        self.assertTrue(accepted.ok)
        operation_id = accepted.data["operation"]["id"]
        retry = self.client.accept_operation(request)
        self.assertTrue(retry.ok)
        self.assertEqual(retry.data["operation"]["id"], operation_id)
        self.context.close()
        self.context = self.fixture.context()
        service = AuthorityService(self.context, cooperative_context(), self.fixture.authority)
        reattached = InProcessClient(service)
        handle = reattached.get_operation(operation_id)
        self.assertEqual(handle.data["state"], "accepted")
        retried_accept = reattached.accept_operation(request)
        self.assertTrue(retried_accept.ok)
        self.assertEqual(retried_accept.data["operation"]["id"], operation_id)
        result = reattached.execute_operation(operation_id)
        self.assertTrue(result.ok, result.error)
        self.assertEqual(result.operation_handle["state"], "succeeded")
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM trusted_policies").fetchone()[0], 1)
        self.assertTrue(reattached.execute_operation(operation_id).ok)
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM trusted_policies").fetchone()[0], 1)

    def test_lost_terminal_response_is_read_after_reopen(self):
        accepted = self.client.accept_operation(self.request())
        operation_id = accepted.data["operation"]["id"]
        completed = self.client.execute_operation(operation_id)
        self.assertTrue(completed.ok)
        self.context.close()
        self.context = self.fixture.context()
        service = AuthorityService(self.context, cooperative_context(), self.fixture.authority)
        recovered = InProcessClient(service).get_operation(operation_id)
        self.assertEqual(recovered.data["state"], "succeeded")
        self.assertEqual(recovered.data["terminalOutcome"]["data"]["value"]["digest"], completed.data["value"]["digest"])
        self.assertEqual(len(recovered.data["evidenceRefs"]), 1)

    def test_lost_terminal_response_exact_retry_returns_same_handle_without_second_effect(self):
        request = self.request()
        first = self.client.submit(request)
        self.assertTrue(first.ok, first.error)
        retry = self.client.submit(request)
        self.assertTrue(retry.ok, retry.error)
        self.assertEqual(retry.operation_handle["id"], first.operation_handle["id"])
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM operations").fetchone()[0], 1)
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM trusted_policies").fetchone()[0], 1)

    def test_exact_accepted_retry_resolves_original_after_head_moves(self):
        request = self.request()
        accepted = self.client.accept_operation(request)
        operation = accepted.data["operation"]
        self.fixture.external_commit("dev", "ledger.txt", "total = 4\n")
        retry = self.client.accept_operation(request)
        self.assertTrue(retry.ok, retry.error)
        self.assertEqual(retry.data["operation"]["id"], operation["id"])
        self.assertEqual(retry.data["operation"]["state"], "accepted")

    def test_accepted_schema8_operation_migrates_then_remains_gettable_and_executable(self):
        request = self.request()
        accepted = self.client.accept_operation(request)
        operation_id = accepted.data["operation"]["id"]
        database = self.fixture.state / "starlings.db"
        accepted_row = dict(self.context.store.connection.execute(
            "SELECT id, method, principal_id, service_mode, mode_generation, request_digest, request_json, "
            "state, phase, progress_json, terminal_json, evidence_json, created, updated, version "
            "FROM operations WHERE id = ?", (operation_id,),
        ).fetchone())
        self.context.close()
        schema8_database = database.with_suffix(".schema8")
        connection = sqlite3.connect(schema8_database)
        for statement in store.SCHEMA_V8.split(";"):
            if statement.strip():
                connection.execute(statement)
        connection.execute("CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, name TEXT NOT NULL)")
        connection.execute("INSERT INTO schema_migrations(version, name) VALUES (8, 'initialize-schema-8')")
        connection.execute("INSERT INTO schema_version(version) VALUES (8)")
        connection.execute(
            "INSERT INTO operations(id, method, principal_id, service_mode, mode_generation, request_digest, request_json, "
            "state, phase, progress_json, terminal_json, evidence_json, created, updated, version) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            tuple(accepted_row[key] for key in (
                "id", "method", "principal_id", "service_mode", "mode_generation", "request_digest", "request_json",
                "state", "phase", "progress_json", "terminal_json", "evidence_json", "created", "updated", "version",
            )),
        )
        connection.commit()
        connection.close()
        os.chmod(schema8_database, 0o600)
        schema8_database.replace(database)
        self.context = self.fixture.context()
        service = AuthorityService(self.context, cooperative_context(), self.fixture.authority)
        client = InProcessClient(service)
        handle = client.get_operation(operation_id)
        self.assertTrue(handle.ok)
        self.assertEqual(handle.data["state"], "accepted")
        self.assertIsNone(handle.data["idempotencyKey"])
        completed = client.execute_operation(operation_id)
        self.assertTrue(completed.ok, completed.error)
        self.assertEqual(completed.operation_handle["state"], "succeeded")
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM trusted_policies").fetchone()[0], 1)
        audit_rows = self.context.store.connection.execute(
            "SELECT event, record FROM audit_events WHERE operation_id = ? ORDER BY rowid", (operation_id,)
        ).fetchall()
        dispatch = next(json.loads(row["record"]) for row in audit_rows if row["event"] == "dispatch-intent")
        evaluation = dispatch["authorityEvaluations"][0]
        self.assertEqual(evaluation["requiredAuthority"], "uid-0")
        self.assertEqual(evaluation["result"], "not_enforced_cooperative")
        self.assertNotIn("peerUid", evaluation)
        self.assertEqual(dispatch["expected"], request.expected)
        self.assertEqual(dispatch["requestDigest"], completed.operation_handle["requestDigest"])

    def test_key_conflicts_for_principal_method_or_digest_do_not_disclose_handle(self):
        original = self.request()
        accepted = self.client.accept_operation(original)
        original_handle = accepted.data["operation"]
        key = original_handle["idempotencyKey"]
        cases = (
            (AuthorityContext(self.service.authority_context.mode, principal_id="foreign"),
             Request("policy.trust", dict(original.arguments), dict(original.expected), key)),
            (self.service.authority_context,
             Request("policy.trust", {**original.arguments, "reviewRef": "review:different"}, dict(original.expected), key)),
            (self.service.authority_context,
             Request("other.method", dict(original.arguments), dict(original.expected), key)),
        )
        for context, changed in cases:
            with self.subTest(principal=context.principal_id, method=changed.method, arguments=changed.arguments):
                manager = self.service.operations
                if context is not self.service.authority_context:
                    manager = OperationManager(self.context.store, context, self.service._dispatch)
                with self.assertRaises(IdempotencyConflict):
                    manager.accept(changed)
                self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM operations").fetchone()[0], 1)
                found = manager.get(original_handle["id"])
                if context.principal_id == "foreign":
                    self.assertIsNone(found)
                else:
                    self.assertEqual(found["id"], original_handle["id"])

        foreign = AuthorityService(
            self.context, cases[0][0], self.fixture.authority
        ).accept_operation(cases[0][1])
        self.assertFalse(foreign.ok)
        self.assertEqual(foreign.error.code, "idempotency_conflict")
        self.assertIsNone(foreign.data)
        digest_conflict = self.client.accept_operation(cases[1][1])
        self.assertFalse(digest_conflict.ok)
        self.assertEqual(digest_conflict.error.code, "idempotency_conflict")
        self.assertIsNone(digest_conflict.data)

    def test_mode_generation_change_conflicts_without_dispatching_old_operation(self):
        request = self.request()
        accepted = self.client.accept_operation(request)
        self.assertTrue(accepted.ok)
        new_mode = ModeConfiguration.bootstrap({
            "deploymentMode": "cooperative",
            "modeGeneration": "new-generation",
            "modeConfigurationDigest": "sha256:" + "b" * 64,
        })
        new_service = AuthorityService(
            self.context, AuthorityContext(new_mode), self.fixture.authority
        )
        result = new_service.accept_operation(request)
        self.assertFalse(result.ok)
        self.assertEqual(result.error.code, "idempotency_conflict")
        self.assertIsNone(result.data)
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM trusted_policies").fetchone()[0], 0)

    def test_mode_configuration_digest_change_parks_before_owner_dispatch(self):
        accepted = self.client.accept_operation(self.request())
        operation_id = accepted.data["operation"]["id"]
        changed_mode = ModeConfiguration.bootstrap({
            "deploymentMode": "cooperative",
            "modeGeneration": "operation-test",
            "modeConfigurationDigest": "sha256:" + "b" * 64,
        })
        service = AuthorityService(self.context, AuthorityContext(changed_mode), self.fixture.authority)
        response = InProcessClient(service).execute_operation(operation_id)
        self.assertFalse(response.ok)
        self.assertEqual(response.error.code, "parked_conflict")
        self.assertEqual(response.operation_handle["state"], "parked")
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM trusted_policies").fetchone()[0], 0)
        self.assertEqual(accepted.data["operation"]["state"], "accepted")

    def test_missing_and_malformed_keys_are_refused_on_all_mutation_entrypoints(self):
        valid = self.request()
        missing = Request(valid.method, valid.arguments, valid.expected)
        for invoke in (self.client.call, self.client.submit, self.client.accept_operation):
            result = invoke(missing)
            self.assertFalse(result.ok)
            self.assertEqual(result.error.code, "invalid_request")
        for key in ("", True, [], "k" * 257):
            result = self.client.accept_operation(Request(valid.method, valid.arguments, valid.expected, key))
            self.assertFalse(result.ok)
            self.assertEqual(result.error.code, "invalid_request")
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM operations").fetchone()[0], 0)

    def test_concurrent_separate_store_reservations_share_one_operation_and_owner_effect(self):
        request = self.request()
        dispatches = []
        dispatch_lock = threading.Lock()
        start = threading.Barrier(2)
        def submit_in_own_store(_):
            context = self.fixture.context()
            try:
                service = AuthorityService(context, cooperative_context(), self.fixture.authority)
                def witnessed_dispatch(owner_request):
                    with dispatch_lock:
                        dispatches.append(owner_request.method)
                    return service._dispatch(owner_request)
                service.operations.dispatcher = witnessed_dispatch
                start.wait()
                return InProcessClient(service).submit(request)
            finally:
                context.close()
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(submit_in_own_store, range(2)))
        self.assertTrue(all(result.ok for result in results), [result.error for result in results])
        self.assertEqual(len({result.operation_handle["id"] for result in results}), 1)
        self.assertEqual(dispatches, ["policy.trust"])
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM operations").fetchone()[0], 1)
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM trusted_policies").fetchone()[0], 1)

    def test_canonical_digest_ignores_object_key_order_and_input_is_snapshotted(self):
        arguments = {"commitId": self.fixture.head("dev"), "reviewRef": "review:stable"}
        request = self.request(arguments)
        first = self.client.accept_operation(request).data["operation"]
        digest = first["requestDigest"]
        arguments["reviewRef"] = "review:mutated-after-accept"
        second = self.client.accept_operation(Request(
            "policy.trust",
            {"reviewRef": "review:stable", "commitId": self.fixture.head("dev")},
            {"expectedObjectId": self.fixture.head("dev"), "expectedRef": "refs/heads/dev"},
            first["idempotencyKey"],
        )).data["operation"]
        self.assertEqual(digest, second["requestDigest"])
        self.assertEqual(first["id"], second["id"])
        self.assertEqual(json.loads(self.context.store.connection.execute(
            "SELECT request_json FROM operations WHERE id = ?", (first["id"],)
        ).fetchone()[0])["arguments"]["reviewRef"], "review:stable")

    def test_canonical_digest_excludes_client_key(self):
        head = self.fixture.head("dev")
        first = self.client.accept_operation(self.request(
            {"commitId": head, "reviewRef": "review:key-excluded"}, "key-excluded-a"
        )).data["operation"]
        second = self.client.accept_operation(self.request(
            {"commitId": head, "reviewRef": "review:key-excluded"}, "key-excluded-b"
        )).data["operation"]
        self.assertNotEqual(first["id"], second["id"])
        self.assertEqual(first["requestDigest"], second["requestDigest"])

    def test_invalid_json_payloads_are_refused_before_acceptance(self):
        for value in (float("nan"), object(), ("not", "json"), {1: "not a JSON key"}, "x" * 300_000):
            request = self.request({"commitId": self.fixture.head("dev"), "reviewRef": value})
            result = self.client.accept_operation(request)
            self.assertFalse(result.ok)
            self.assertEqual(result.error.code, "invalid_request")
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM operations").fetchone()[0], 0)

    def test_owner_failure_is_terminal_failed_and_never_reported_as_pass(self):
        accepted = self.client.accept_operation(self.request())
        operation_id = accepted.data["operation"]["id"]
        self.fixture.external_commit("dev", "ledger.txt", "total = 1\n")
        result = self.client.execute_operation(operation_id)
        self.assertFalse(result.ok)
        self.assertEqual(result.error.code, "stale_candidate")
        self.assertEqual(result.operation_handle["state"], "failed")
        self.assertFalse(result.operation_handle["terminalOutcome"]["ok"])

    def test_unsupported_or_forged_claims_do_not_create_owner_operation(self):
        bad = self.client.call(Request(
            "policy.trust",
            {"commitId": self.fixture.head("dev"), "reviewRef": "review:forged", "roles": ["uid-0"]},
            {"expectedRef": "refs/heads/dev", "expectedObjectId": self.fixture.head("dev")},
            "forged-request",
        ))
        self.assertFalse(bad.ok)
        unsupported = self.client.call(Request("release.open"))
        self.assertFalse(unsupported.ok)
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM trusted_policies").fetchone()[0], 0)
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM operations").fetchone()[0], 0)

    def test_running_operation_is_honest_nonterminal_and_not_replayed(self):
        request = self.request()
        accepted = self.client.accept_operation(request)
        operation_id = accepted.data["operation"]["id"]
        with self.context.store.transaction() as connection:
            connection.execute(
                "UPDATE operations SET state = 'running', phase = 'owner-dispatch' WHERE id = ?",
                (operation_id,),
            )
        handle = self.client.get_operation(operation_id).data
        self.assertEqual(handle["state"], "running")
        self.assertTrue(handle["reconciliationRequired"])
        result = self.client.execute_operation(operation_id)
        self.assertTrue(result.ok)
        self.assertEqual(result.data["state"], "running")
        self.assertEqual(result.operation_handle["state"], "running")
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM trusted_policies").fetchone()[0], 0)
        self.assertEqual(self.client.submit(request).operation_handle["id"], operation_id)

    def test_owner_exception_and_unserializable_result_are_parked_not_replayed(self):
        for result_kind in ("exception", "invalid-result"):
            with self.subTest(result_kind=result_kind):
                request = self.request()
                accepted = self.client.accept_operation(request)
                operation_id = accepted.data["operation"]["id"]
                calls = []

                def dispatch(_request):
                    calls.append(1)
                    if result_kind == "exception":
                        raise RuntimeError("failure after uncertain effect")
                    return Response(True, {"unsupported": object()})

                self.service.operations.dispatcher = dispatch
                result = self.client.execute_operation(operation_id)
                self.assertEqual(result.operation_handle["state"], "parked")
                self.assertFalse(result.ok)
                self.assertEqual(result.error.code, "parked_conflict")
                self.assertEqual(result.error.remediation.action, "inspect_operation_and_reconcile")
                self.assertTrue(result.operation_handle["reconciliationRequired"])
                self.assertIsNone(result.operation_handle["terminalOutcome"])
                self.client.submit(request)
                self.assertEqual(calls, [1])
                self.service.operations.dispatcher = self.service._dispatch

    def test_legacy_terminal_error_is_normalized_after_reopen_without_rewriting_storage(self):
        ids = []
        for state in ("failed", "parked"):
            operation_id = self.client.accept_operation(self.request()).data["operation"]["id"]
            ids.append(operation_id)
            legacy = json.dumps({"ok": False, "error": {
                "code": "stale_candidate", "message": "old unstructured message",
                "retryable": False, "remediation": "refresh_candidate_and_replan",
            }})
            self.context.store.connection.execute(
                "UPDATE operations SET state = ?, phase = ?, terminal_json = ? WHERE id = ?",
                (state, state, legacy, operation_id),
            )
        stored_before = [self.context.store.connection.execute(
            "SELECT terminal_json FROM operations WHERE id = ?", (operation_id,)
        ).fetchone()[0] for operation_id in ids]
        self.context.close()
        self.context = self.fixture.context()
        client = InProcessClient(AuthorityService(self.context, cooperative_context(), self.fixture.authority))
        for operation_id in ids:
            with self.subTest(operation_id=operation_id):
                result = client.execute_operation(operation_id)
                self.assertFalse(result.ok)
                self.assertEqual(result.error.code, "stale_candidate")
                self.assertEqual(result.error.remediation.action, "refresh_candidate_and_replan")
                self.assertEqual(result.operation_handle["terminalOutcome"]["error"]["apiVersion"], errors.API_VERSION)
                self.assertEqual(client.get_operation(operation_id).data["state"], "failed" if operation_id == ids[0] else "parked")
        stored_after = [self.context.store.connection.execute(
            "SELECT terminal_json FROM operations WHERE id = ?", (operation_id,)
        ).fetchone()[0] for operation_id in ids]
        self.assertEqual(stored_after, stored_before)

    def test_parked_uncertainty_is_reported_as_reconciliation_conflict(self):
        accepted = self.client.accept_operation(self.request())
        operation_id = accepted.data["operation"]["id"]
        self.service.operations.dispatcher = lambda _: (_ for _ in ()).throw(RuntimeError("secret path /private/token"))
        result = self.client.execute_operation(operation_id)
        self.assertEqual(result.operation_handle["state"], "parked")
        self.assertEqual(result.error.code, "parked_conflict")
        self.assertNotIn("secret", result.error.message)
        self.assertEqual(result.error.to_dict()["remediation"]["action"], "inspect_operation_and_reconcile")

    def test_failed_terminal_write_leaves_running_and_does_not_repeat_owner(self):
        accepted = self.client.accept_operation(self.request())
        operation_id = accepted.data["operation"]["id"]
        self.context.store.connection.execute(
            "CREATE TRIGGER block_terminal BEFORE UPDATE ON operations "
            "WHEN NEW.state = 'succeeded' BEGIN SELECT RAISE(ABORT, 'terminal write failed'); END"
        )
        failure = self.client.execute_operation(operation_id)
        self.assertFalse(failure.ok)
        self.assertEqual(failure.error.code, "parked_conflict")
        self.assertNotIn("terminal write failed", failure.error.message)
        self.assertEqual(failure.operation_handle["id"], operation_id)
        self.assertEqual(failure.operation_handle["state"], "parked")
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM trusted_policies").fetchone()[0], 1)
        handle = self.client.get_operation(operation_id).data
        self.assertEqual(handle["state"], "parked")
        self.assertTrue(handle["reconciliationRequired"])
        repeated = self.client.execute_operation(operation_id)
        self.assertFalse(repeated.ok)
        self.assertEqual(repeated.operation_handle["state"], "parked")
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM trusted_policies").fetchone()[0], 1)

    def test_public_operation_handle_methods_reject_malformed_ids_without_sql_binding(self):
        for value in ({"id": "op"}, ["op"], True, ""):
            for invoke in (self.client.get_operation, self.client.execute_operation):
                with self.subTest(value=type(value).__name__, method=invoke.__name__):
                    result = invoke(value)
                    self.assertFalse(result.ok)
                    self.assertEqual(result.error.code, "invalid_request")
                    self.assertNotIn("ProgrammingError", result.error.message)

    def test_acceptance_storage_failure_is_a_safe_conflict_without_a_handle(self):
        request = self.request()
        self.context.store.connection.execute(
            "CREATE TRIGGER block_accept BEFORE INSERT ON operations "
            "BEGIN SELECT RAISE(ABORT, 'sensitive-marker'); END"
        )
        result = self.client.accept_operation(request)
        self.assertFalse(result.ok)
        self.assertEqual(result.error.code, "parked_conflict")
        self.assertNotIn("sensitive-marker", result.error.message)
        self.assertIsNone(result.operation_handle)
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM operations").fetchone()[0], 0)

    def test_audit_failure_before_owner_prevents_operation_acceptance(self):
        original = audit.append

        def fail_intent(store, context, event, **kwargs):
            if event == "intent":
                raise AuditFailure("injected", context)
            return original(store, context, event, **kwargs)

        with patch.object(audit, "append", side_effect=fail_intent):
            result = self.client.accept_operation(self.request())
        self.assertFalse(result.ok)
        self.assertEqual(result.error.code, "parked_conflict")
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM operations").fetchone()[0], 0)
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM trusted_policies").fetchone()[0], 0)

    def test_audit_failure_after_owner_effect_parks_and_never_replays(self):
        accepted = self.client.accept_operation(self.request())
        operation_id = accepted.data["operation"]["id"]
        original = audit.append

        def fail_outcome(store, context, event, **kwargs):
            if event == "outcome":
                raise AuditFailure("injected", context)
            return original(store, context, event, **kwargs)

        with patch.object(audit, "append", side_effect=fail_outcome):
            result = self.client.execute_operation(operation_id)
        self.assertFalse(result.ok)
        self.assertEqual(result.error.code, "parked_conflict")
        self.assertEqual(result.operation_handle["id"], operation_id)
        self.assertEqual(result.operation_handle["state"], "parked")
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM trusted_policies").fetchone()[0], 1)
        retry = self.client.execute_operation(operation_id)
        self.assertFalse(retry.ok)
        self.assertEqual(retry.operation_handle["state"], "parked")
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM trusted_policies").fetchone()[0], 1)

    def test_denied_authority_attempt_is_audited_without_accepting_operation(self):
        blocked = AuthorityContext(cooperative_context().mode, local_state_owner=False)
        service = AuthorityService(self.context, blocked, self.fixture.authority)
        result = InProcessClient(service).accept_operation(self.request())
        self.assertFalse(result.ok)
        self.assertEqual(result.error.code, "policy_denied")
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM operations").fetchone()[0], 0)
        rows = self.context.store.connection.execute("SELECT event, record FROM audit_events ORDER BY rowid").fetchall()
        self.assertEqual([row["event"] for row in rows[-2:]], ["intent", "outcome"])
        denied = json.loads(rows[-1]["record"])
        self.assertEqual(denied["authorityDecision"], "denied")
        self.assertEqual(denied["outcome"], "denied")
        self.assertNotIn("peerUid", denied["authorityEvaluations"][0])

    def test_postaccept_read_failure_returns_known_reference_and_exact_retry_recovers_handle(self):
        request = self.request()
        with patch.object(self.service.operations, "get", side_effect=RuntimeError("sensitive-marker")):
            failed_read = self.client.accept_operation(request)
        self.assertFalse(failed_read.ok)
        self.assertEqual(failed_read.error.code, "parked_conflict")
        self.assertNotIn("sensitive-marker", failed_read.error.message)
        operation_id = self.context.store.connection.execute("SELECT id FROM operations").fetchone()[0]
        self.assertEqual(failed_read.error.remediation.resource_ref, operation_id)
        self.assertIsNone(failed_read.operation_handle)
        recovered = self.client.accept_operation(request)
        self.assertTrue(recovered.ok)
        self.assertEqual(recovered.data["operation"]["id"], operation_id)
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM operations").fetchone()[0], 1)
        executed = self.client.execute_operation(operation_id)
        self.assertTrue(executed.ok)
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM trusted_policies").fetchone()[0], 1)

    def test_operation_and_resource_read_port_failures_return_safe_conflicts(self):
        with patch.object(self.service.operations, "get", side_effect=RuntimeError("sensitive-marker")):
            operation = self.client.get_operation("op_known")
        self.assertFalse(operation.ok)
        self.assertEqual(operation.error.code, "parked_conflict")
        self.assertNotIn("sensitive-marker", operation.error.message)
        with patch("starlings.service.batches.status", side_effect=RuntimeError("sensitive-marker")):
            resource = self.client.call(Request("resource.list", {"batch": "b", "resourceType": "lane"}))
        self.assertFalse(resource.ok)
        self.assertEqual(resource.error.code, "parked_conflict")
        self.assertNotIn("sensitive-marker", resource.error.message)

    def test_operation_handles_are_scoped_to_principal_and_mode_generation(self):
        accepted = self.client.accept_operation(self.request())
        operation_id = accepted.data["operation"]["id"]
        other_context = AuthorityContext(
            self.service.authority_context.mode,
            principal_id="another-local-principal",
        )
        other_service = AuthorityService(self.context, other_context, self.fixture.authority)
        other_client = InProcessClient(other_service)
        self.assertFalse(other_client.get_operation(operation_id).ok)
        self.assertFalse(other_client.execute_operation(operation_id).ok)
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM trusted_policies").fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main()
