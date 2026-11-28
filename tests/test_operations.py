import json
import unittest

from fixtures import Fixture, policy_text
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

    def request(self, arguments=None):
        head = self.fixture.head("dev")
        return Request(
            "policy.trust",
            arguments if arguments is not None else {"commitId": head, "reviewRef": "review:operation"},
            {"expectedRef": "refs/heads/dev", "expectedObjectId": head},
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
        accepted = self.client.accept_operation(self.request())
        self.assertTrue(accepted.ok)
        operation_id = accepted.data["operation"]["id"]
        self.context.close()
        self.context = self.fixture.context()
        service = AuthorityService(self.context, cooperative_context(), self.fixture.authority)
        reattached = InProcessClient(service)
        handle = reattached.get_operation(operation_id)
        self.assertEqual(handle.data["state"], "accepted")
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
        )).data["operation"]
        self.assertEqual(digest, second["requestDigest"])
        self.assertEqual(json.loads(self.context.store.connection.execute(
            "SELECT request_json FROM operations WHERE id = ?", (first["id"],)
        ).fetchone()[0])["arguments"]["reviewRef"], "review:stable")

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
        ))
        self.assertFalse(bad.ok)
        unsupported = self.client.call(Request("release.open"))
        self.assertFalse(unsupported.ok)
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM trusted_policies").fetchone()[0], 0)
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM operations").fetchone()[0], 0)

    def test_running_operation_is_honest_nonterminal_and_not_replayed(self):
        accepted = self.client.accept_operation(self.request())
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
        self.assertEqual(result.data["state"], "running")
        self.assertEqual(result.operation_handle["state"], "running")
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM trusted_policies").fetchone()[0], 0)

    def test_owner_exception_and_unserializable_result_are_parked_not_replayed(self):
        for result_kind in ("exception", "invalid-result"):
            with self.subTest(result_kind=result_kind):
                accepted = self.client.accept_operation(self.request())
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
                self.assertTrue(result.operation_handle["reconciliationRequired"])
                self.assertIsNone(result.operation_handle["terminalOutcome"])
                self.client.execute_operation(operation_id)
                self.assertEqual(calls, [1])
                self.service.operations.dispatcher = self.service._dispatch

    def test_failed_terminal_write_leaves_running_and_does_not_repeat_owner(self):
        accepted = self.client.accept_operation(self.request())
        operation_id = accepted.data["operation"]["id"]
        self.context.store.connection.execute(
            "CREATE TRIGGER block_terminal BEFORE UPDATE ON operations "
            "WHEN NEW.state = 'succeeded' BEGIN SELECT RAISE(ABORT, 'terminal write failed'); END"
        )
        with self.assertRaisesRegex(Exception, "terminal write failed"):
            self.client.execute_operation(operation_id)
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM trusted_policies").fetchone()[0], 1)
        handle = self.client.get_operation(operation_id).data
        self.assertEqual(handle["state"], "running")
        self.assertTrue(handle["reconciliationRequired"])
        self.client.execute_operation(operation_id)
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM trusted_policies").fetchone()[0], 1)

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
