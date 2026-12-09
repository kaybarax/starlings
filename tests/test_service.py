import importlib.resources
import json
import unittest
from unittest.mock import patch

from fixtures import Fixture, policy_text
from starlings import audit, batches, errors, gitops, promotion, release_windows, verifier
from starlings.policy import preset, render
from starlings.service import (
    AuthorityContext,
    AuthorityService,
    InProcessClient,
    ModeConfiguration,
    Request,
    ServiceConfigurationError,
)


def cooperative_context(**kwargs):
    mode = ModeConfiguration.bootstrap(
        {
            "deploymentMode": "cooperative",
            "modeGeneration": "1",
            "modeConfigurationDigest": "sha256:" + "a" * 64,
        }
    )
    return AuthorityContext(mode, **kwargs)


class AuthorityServiceTests(unittest.TestCase):
    def setUp(self):
        self.fixture = Fixture(policy=policy_text())
        self.addCleanup(self.fixture.close)
        self.context = self.fixture.context()
        self.addCleanup(self.context.close)
        self.client = InProcessClient(
            AuthorityService(self.context, cooperative_context(), self.fixture.authority)
        )

    def test_capabilities_only_advertise_implemented_service_surface(self):
        result = self.client.call(Request("capabilities.get"))
        self.assertTrue(result.ok)
        self.assertEqual(result.data["serviceMode"], "cooperative")
        api = json.loads(
            importlib.resources.files("starlings").joinpath("schemas", "authority-api-v1.json").read_text()
        )
        declared_methods = set(api["$defs"]["MethodId"]["enum"])
        self.assertTrue(set(result.data["supportedMethods"]).issubset(declared_methods))
        self.assertIn("assignment.create", declared_methods)
        self.assertNotIn("assignment.create", result.data["supportedMethods"])
        self.assertEqual(
            result.data["supportedMethods"],
            [
                "approval.create", "approval.create.fence.get", "approval.revoke", "approval.revoke.fence.get", "artifact.read", "authority.discard", "authority.fence.get",
                "authority.publish", "authority.sync", "candidate.stage", "candidate.stage.fence.get", "capabilities.get",
                "history.accept_out_of_band", "operation.get", "plan.create", "plan.get", "policy.trust",
                "policy.trust.fence.get",
                "promotion.fence.get", "promotion.promote",
                "provenance.baseline.set", "provenance.fence.get", "quality.fence.get", "receipt.check", "receipt.get",
                "recovery.fence.get", "recovery.reconcile", "recovery.resolve",
                "release.advance", "release.enqueue", "release.enqueue.fence.get", "release.execute", "release_window.active.get",
                "release_window.get", "resource.list",
                "run.cancel", "run.get", "run.start", "test_weakening.approve", "test_weakening.fence.get",
                "test_weakening.revoke",
            ],
        )
        self.assertIn("authority.operations.durable.v1", result.data["capabilityIds"])
        self.assertIn("authority.result_artifacts.v1", result.data["capabilityIds"])
        self.assertNotIn("durable_operations", result.data["deferredFeatures"])
        self.assertNotIn("idempotency", result.data["deferredFeatures"])
        self.assertNotIn("audit_events", result.data["deferredFeatures"])
        self.assertIn("provenance.baseline.set", result.data["supportedMethods"])
        self.assertIn("approval.create", result.data["supportedMethods"])
        self.assertIn("test_weakening.approve", result.data["supportedMethods"])
        self.assertIn("approval.revoke", result.data["supportedMethods"])

    def test_approval_create_uses_trusted_context_principal_and_rejects_body_identity(self):
        policy = preset("each-lane-release")
        policy["project"] = "fixture-project"
        policy["gates"]["staging"]["scope"] = "none"
        policy["gates"]["staging"]["checks"] = []
        policy["gates"]["staging"]["approvals"] = 1
        fixture = Fixture(policy=render(policy))
        self.addCleanup(fixture.close)
        context = fixture.context()
        self.addCleanup(context.close)
        verifier.trust(context, str(fixture.authority), fixture.head("dev"), "review:policy")
        batches.prepare(context, "batch1", ["ledger"], str(fixture.authority))
        task = batches.assign(context, "batch1", "task1", "ledger", "author-1", [])[1]
        head = fixture.work(task["worktree"], {"ledger.txt": "updated total"}, "task update")
        batches.handoff(context, "batch1", "task1", head, "review:task1", [])
        batches.assemble(context, "batch1", "ledger")
        batches.freeze(context, "batch1", "ledger")
        batches.stage(context, "batch1", ["ledger"])
        plan = verifier.plan(context, "batch1", "staging")[1]
        mode = ModeConfiguration.bootstrap({
            "deploymentMode": "cooperative", "modeGeneration": "1",
            "modeConfigurationDigest": "sha256:" + "a" * 64,
        })
        service = AuthorityService(
            context, AuthorityContext(mode, "reviewer-1", frozenset({"policy_role"})),
            fixture.authority,
        )
        arguments = {
            "resourceId": plan["plan_id"], "candidateId": plan["candidate"]["id"],
            "gate": "staging", "reviewRef": "review:stage",
        }
        expected = {"expectedRef": plan["target"], "expectedHead": plan["candidate"]["commit"]}
        forged = service.call(Request("approval.create", {**arguments, "by": "fake-reviewer"}, expected, "forged-approval-key"))
        self.assertFalse(forged.ok)
        created = service.call(Request("approval.create", arguments, expected, "recorded-approval-key"))
        self.assertTrue(created.ok, created.error)
        self.assertEqual(created.data["by"], "reviewer-1")
        self.assertEqual(created.data["identity_kind"], "trusted-principal")
        revoke_arguments = {
            "resourceId": created.data["approval_id"], "candidateId": plan["candidate"]["id"],
            "gate": "staging",
        }
        revoked = service.call(Request(
            "approval.revoke", revoke_arguments,
            {"expectedRef": plan["target"], "expectedHead": plan["candidate"]["base"]},
            "revoke-before-land-key",
        ))
        self.assertTrue(revoked.ok, revoked.error)
        with self.assertRaisesRegex(batches.Failure, "independent recorded approval"):
            promotion.promote(context, plan["plan_id"], None)
        before = context.store.connection.execute("SELECT COUNT(*) FROM approvals WHERE plan_id=?", (plan["plan_id"],)).fetchone()[0]
        with patch.object(context.store, "clock", side_effect=[1000, 1000, 1000, 1600]):
            with self.assertRaisesRegex(batches.Failure, "no longer owned"):
                promotion.approve_principal(context, plan["plan_id"], "reviewer-expired", 86400, "review:expired")
        after = context.store.connection.execute("SELECT COUNT(*) FROM approvals WHERE plan_id=?", (plan["plan_id"],)).fetchone()[0]
        self.assertEqual(after, before)

    def test_resource_list_reads_current_owner_state(self):
        batches.prepare(self.context, "batch1", ["lane1"], self.fixture.authority)
        result = self.client.call(Request("resource.list", {"batch": "batch1", "resourceType": "lane"}))
        self.assertTrue(result.ok)
        self.assertEqual([row["lane"] for row in result.data["items"]], ["lane1"])

    def test_policy_trust_delegates_once_to_verifier_with_exact_head_fence(self):
        head = self.fixture.head("dev")
        result = self.client.call(
            Request(
                "policy.trust",
                {"commitId": head, "reviewRef": "review:policy-1"},
                {"expectedRef": "refs/heads/dev", "expectedObjectId": head},
                "service-policy-trust-1",
            )
        )
        self.assertTrue(result.ok, result.error)
        self.assertEqual(result.data["authorityResult"], "not_enforced_cooperative")
        row = self.context.store.connection.execute("SELECT digest, review FROM trusted_policies").fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(row["review"], "review:policy-1")

    def test_stale_expected_head_fails_before_domain_owner_write(self):
        head = self.fixture.head("dev")
        result = self.client.call(
            Request(
                "policy.trust",
                {"commitId": head, "reviewRef": "review:policy-1"},
                {"expectedRef": "refs/heads/dev", "expectedObjectId": "0" * 40},
                "service-stale-1",
            )
        )
        self.assertFalse(result.ok)
        self.assertEqual(result.error.code, "stale_candidate")
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM trusted_policies").fetchone()[0], 0)

    def test_supersedes_rejects_nonstring_values_before_domain_owner_call(self):
        head = self.fixture.head("dev")
        for value in (7, True, [], {}):
            with self.subTest(value=value):
                result = self.client.call(
                    Request(
                        "policy.trust",
                        {"commitId": head, "reviewRef": "review:malformed", "supersedes": value},
                        {"expectedRef": "refs/heads/dev", "expectedObjectId": head},
                        f"service-malformed-{type(value).__name__}",
                    )
                )
                self.assertFalse(result.ok)
                self.assertEqual(result.error.code, "invalid_request")
                self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM trusted_policies").fetchone()[0], 0)

    def test_valid_supersedes_string_reaches_existing_owner(self):
        head = self.fixture.head("dev")
        first = self.client.call(
            Request(
                "policy.trust",
                {"commitId": head, "reviewRef": "review:policy-1"},
                {"expectedRef": "refs/heads/dev", "expectedObjectId": head},
                "service-supersedes-1",
            )
        )
        self.assertTrue(first.ok, first.error)
        digest = first.data["value"]["digest"]
        repeated = self.client.call(
            Request(
                "policy.trust",
                {"commitId": head, "reviewRef": "review:policy-1", "supersedes": digest},
                {"expectedRef": "refs/heads/dev", "expectedObjectId": head},
                "service-supersedes-2",
            )
        )
        self.assertTrue(repeated.ok, repeated.error)
        self.assertTrue(repeated.data["value"]["repeated"])

    def test_request_cannot_forge_actor_roles_or_mode(self):
        head = self.fixture.head("dev")
        result = self.client.call(
            Request(
                "policy.trust",
                {
                    "commitId": head,
                    "reviewRef": "review:forged",
                    "roles": ["root", "uid-0"],
                    "deploymentMode": "enforced",
                },
                {"expectedRef": "refs/heads/dev", "expectedObjectId": head},
                "service-forged-1",
            )
        )
        self.assertFalse(result.ok)
        self.assertEqual(result.error.code, "invalid_request")
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM trusted_policies").fetchone()[0], 0)

    def test_cooperative_uid_zero_check_is_record_only_and_not_claim_grantable(self):
        context = AuthorityContext(
            cooperative_context().mode,
            roles=frozenset({"uid-0", "root"}),
            local_state_owner=False,
        )
        service = AuthorityService(self.context, context, self.fixture.authority)
        head = self.fixture.head("dev")
        result = service.call(
            Request(
                "policy.trust",
                {"commitId": head, "reviewRef": "review:policy-1"},
                {"expectedRef": "refs/heads/dev", "expectedObjectId": head},
                "service-role-denied-1",
            )
        )
        self.assertFalse(result.ok)
        self.assertEqual(result.error.code, "policy_denied")
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM trusted_policies").fetchone()[0], 0)

    def test_unimplemented_protected_operations_fail_closed_before_writes(self):
        for method in ("authority.mode.configure", "release.open", "assignment.create"):
            with self.subTest(method=method):
                result = self.client.call(Request(method))
                self.assertFalse(result.ok)
                self.assertEqual(result.error.code, "unsupported")
        self.assertEqual(self.context.store.connection.execute("SELECT count(*) FROM trusted_policies").fetchone()[0], 0)

    def test_release_window_reconcile_requires_coordinator_and_refuses_live_owner(self):
        authority = str(self.fixture.authority)
        target = "refs/heads/main"
        head = gitops.ref_value(self.fixture.authority, target)
        with audit.scope(self.context.store, method="release.execute", operation_id="live-release", correlation_id="corr-live-release") as context:
            window = release_windows.begin(
                self.context.store, authority, target, operation_id=context.operation_id,
                correlation_id=context.correlation_id, request_digest="a" * 64, seconds=120,
                protected_targets=(f"target:{authority}:refs/heads/main", f"target:{authority}:refs/heads/dev"),
            )
        arguments = {"resourceType": "release-window", "windowId": window["id"],
                     "requestDigest": "a" * 64, "inputDigest": None, "evidenceRef": "operator:ticket-1"}
        expected = {"resourceVersion": window["version"], "expectedRef": target, "expectedObjectId": head}
        denied = AuthorityService(self.context, cooperative_context(), self.fixture.authority).call(
            Request("recovery.reconcile", arguments, expected),
        )
        self.assertFalse(denied.ok)
        self.assertEqual(denied.error.code, "policy_denied")
        coordinator = AuthorityService(
            self.context, cooperative_context(principal_id="coordinator-1", roles=frozenset({"coordinator"})),
            self.fixture.authority,
        )
        live = coordinator.call(Request("recovery.reconcile", arguments, expected))
        self.assertFalse(live.ok)
        self.assertEqual(live.error.code, "parked_conflict")
        current = release_windows.get(self.context.store, window["id"])
        self.assertEqual((current["state"], current["version"]), ("open", 1))
        expiry = self.context.store.connection.execute(
            "SELECT expires FROM leases WHERE resource = ?", (window["_lease"]["resource"],),
        ).fetchone()["expires"]
        now = [expiry + 1]
        self.context.store.clock = lambda: now[0]
        self.context.store.connection.execute(
            "UPDATE leases SET token = 'replacement' WHERE resource = ?", (window["_lease"]["resource"],),
        )
        replaced = coordinator.call(Request("recovery.reconcile", arguments, expected))
        self.assertFalse(replaced.ok)
        self.assertEqual(replaced.error.code, "parked_conflict")
        self.assertEqual(release_windows.get(self.context.store, window["id"])["state"], "open")
        self.context.store.connection.execute(
            "UPDATE leases SET token = ? WHERE resource = ?", (window["_lease"]["token"], window["_lease"]["resource"]),
        )
        target_lease = self.context.store.acquire(f"target:{authority}:refs/heads/main", "live-substep", 120)
        abandoned = coordinator.call(Request("recovery.reconcile", arguments, expected))
        self.assertFalse(abandoned.ok)
        self.assertEqual(abandoned.error.code, "parked_conflict")
        self.assertEqual(release_windows.get(self.context.store, window["id"])["state"], "open")
        now[0] = target_lease["expires"] + 1
        self.context.store.connection.execute("DELETE FROM leases WHERE resource = ?", (window["_lease"]["resource"],))
        abandoned = coordinator.call(Request("recovery.reconcile", arguments, expected))
        self.assertTrue(abandoned.ok, abandoned.error)
        # The abandoned operation never froze inputs, journalled nothing and
        # recorded no ref write, and both protected refs are unchanged: the
        # durable state proves nothing was applied, so the window closes.
        self.assertEqual((abandoned.data["state"], abandoned.data["outcome"], abandoned.data["version"]),
                         ("closed", "reconciled", 2))
        self.assertEqual(abandoned.data["evidence"]["resolution"], "not-applied")
        self.assertFalse(abandoned.data["evidence"]["inputsFrozen"])
        self.assertIsNone(release_windows.active(self.context.store, authority, target))

    def test_each_connection_receives_the_minor_it_selected(self):
        service = self.client._service
        for client, version in ((self.client, "1.0"), (InProcessClient(service, api_version="1.0"), "1.0"),
                                (InProcessClient(service, api_version="1.1"), "1.1")):
            with self.subTest(version=version):
                self.assertEqual(client.call(Request("capabilities.get")).data["apiVersion"], version)
                self.assertEqual(client.call(Request("assignment.create")).error.to_dict()["apiVersion"], version)
                self.assertEqual(client.get_operation("op_missing").error.to_dict()["apiVersion"], version)
        with self.assertRaises(ValueError):
            InProcessClient(service, api_version="1.2")
        self.assertEqual(errors.ApiError.create("unsupported").to_dict()["apiVersion"], "1.0")

    def test_immediate_errors_use_owned_versioned_messages_and_remediations(self):
        results = (
            self.client.call(Request("method-with-secret-/private/token")),
            self.client.call(Request("capabilities.get", {"secret": "/private/token"})),
            self.client.call(Request("assignment.create")),
        )
        for result in results:
            self.assertFalse(result.ok)
            serialized = result.error.to_dict()
            self.assertEqual(serialized["apiVersion"], "1.0")
            self.assertEqual(serialized["schemaId"], "urn:starlings:authority-api:1")
            self.assertFalse(serialized["retryable"])
            self.assertNotIn("private", serialized["message"])
            self.assertIsInstance(serialized["remediation"], dict)
        self.assertEqual(results[0].error.code, "unsupported")
        self.assertEqual(results[0].error.remediation.action, "inspect_supported_methods")
        self.assertEqual(results[1].error.code, "invalid_request")
        self.assertEqual(results[1].error.remediation.action, "correct_request")
        self.assertEqual(results[2].error.code, "unsupported")
        self.assertEqual(results[2].error.remediation.action, "inspect_supported_methods")

    def test_bootstrap_requires_explicit_new_mode_and_only_legacy_gets_default(self):
        with self.assertRaises(ServiceConfigurationError):
            ModeConfiguration.bootstrap(None)
        legacy = ModeConfiguration.bootstrap(None, existing_legacy_schema1=True)
        self.assertEqual(legacy.deployment_mode, "cooperative")
        self.assertEqual(legacy.source, "legacy_compat_default")
        with self.assertRaises(ServiceConfigurationError):
            AuthorityContext(ModeConfiguration("cooperative", "", "bad", "untrusted"))
        for value in (
            {"deploymentMode": "oops", "modeGeneration": "1", "modeConfigurationDigest": "sha256:" + "a" * 64},
            {"deploymentMode": "cooperative", "modeGeneration": "", "modeConfigurationDigest": "sha256:" + "a" * 64},
            {"deploymentMode": "cooperative", "modeGeneration": "1", "modeConfigurationDigest": "bad"},
        ):
            with self.subTest(value=value), self.assertRaises(ServiceConfigurationError):
                ModeConfiguration.bootstrap(value)

    def test_enforced_instance_cannot_use_direct_in_process_entry(self):
        mode = ModeConfiguration.bootstrap(
            {
                "deploymentMode": "enforced",
                "modeGeneration": "2",
                "modeConfigurationDigest": "sha256:" + "b" * 64,
            }
        )
        with self.assertRaisesRegex(ServiceConfigurationError, "direct in-process entry is disabled"):
            AuthorityService(self.context, AuthorityContext(mode), self.fixture.authority)


if __name__ == "__main__":
    unittest.main()
