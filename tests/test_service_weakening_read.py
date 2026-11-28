"""Read-only discovery of the exact public test-weakening mutation fence."""

from __future__ import annotations

import json
from starlings.policy import parse, render
from starlings.service import AuthorityContext, AuthorityService, InProcessClient, ModeConfiguration, Request
from test_port_plans import port_source
from test_verifier import VerifierCase


BASE_GROUPS = [{"id": "unit", "status": "selected", "steps": [{"id": "all", "status": "selected"}]}]
WEAK_GROUPS = [{"id": "unit", "status": "selected", "steps": [{"id": "all", "status": "not_selected"}]}]


class WeakeningReadPortTests(VerifierCase):
    def port_policy(self, *, authority=None):
        from test_verifier import standard_policy
        value = parse(standard_policy()) | {"schema": 2}
        value["port"] = {"schema": 1, "argv": ["python3", "checks/port.py"]}
        if authority is not None:
            value["gates"]["staging"]["test_weakening_authority"] = authority
        return render(value)

    def planned_decrease(self, *, authority=None):
        fixture = self.make(self.port_policy(authority=authority), files={"checks/port.py": port_source(BASE_GROUPS)})
        self.ready(fixture)
        self.stage(fixture, {"checks/port.py": port_source(WEAK_GROUPS)})
        planned = self.plan(fixture, "staging")
        self.assertTrue(planned["weakening_comparison_id"])
        mode = ModeConfiguration.bootstrap({
            "deploymentMode": "cooperative", "modeGeneration": "weakening-read-test",
            "modeConfigurationDigest": "sha256:" + "a" * 64,
        })
        context = fixture.context()
        self.addCleanup(context.close)
        service = AuthorityService(context, AuthorityContext(mode), fixture.authority)
        return fixture, planned, context, InProcessClient(service), service

    def test_plan_id_discovers_approval_vector_and_grant_read_discovers_revoke_vector(self):
        fixture, planned, context, client, service = self.planned_decrease()
        before = context.store.connection.total_changes
        approval_fence = client.call(Request("test_weakening.fence.get", {"planId": planned["plan_id"]}))
        self.assertTrue(approval_fence.ok, approval_fence.error)
        args = approval_fence.data
        self.assertEqual(args["operation"], "approve")
        self.assertEqual(args["comparisonId"], planned["weakening_comparison_id"])
        self.assertEqual(args["candidateId"], planned["candidate"]["id"])
        self.assertEqual(args["expectedRef"], planned["target"])
        self.assertEqual(args["expectedHead"], planned["candidate"]["commit"])
        self.assertEqual(context.store.connection.total_changes, before)

        reviewer = AuthorityService(context, AuthorityContext(
            service.authority_context.mode, "independent-reviewer", frozenset({"distinct_approver_role"}),
        ), fixture.authority)
        stale_head = reviewer.call(Request(
            "test_weakening.approve",
            {key: args[key] for key in ("candidateId", "comparisonId")},
            {"expectedRef": args["expectedRef"], "expectedHead": "0" * len(args["expectedHead"])},
            "weakening-read-stale-head",
        ))
        self.assertFalse(stale_head.ok)
        stale_candidate = reviewer.call(Request(
            "test_weakening.approve",
            {"candidateId": "candidate:" + "f" * 64, "comparisonId": args["comparisonId"]},
            {key: args[key] for key in ("expectedRef", "expectedHead")},
            "weakening-read-stale-candidate",
        ))
        self.assertFalse(stale_candidate.ok)
        stale_comparison = reviewer.call(Request(
            "test_weakening.approve",
            {"candidateId": args["candidateId"], "comparisonId": "test-weakening-comparison:" + "0" * 64},
            {key: args[key] for key in ("expectedRef", "expectedHead")},
            "weakening-read-stale-comparison",
        ))
        self.assertFalse(stale_comparison.ok)
        approved = reviewer.call(Request(
            "test_weakening.approve",
            {key: args[key] for key in ("candidateId", "comparisonId")},
            {key: args[key] for key in ("expectedRef", "expectedHead")},
            "weakening-read-approve-01",
        ))
        self.assertTrue(approved.ok, approved.error)
        self.assertEqual(approved.data["authorityResult"], "authorized_cooperative")

        revocation_fence = client.call(Request(
            "test_weakening.fence.get", {"resourceId": approved.data["approval_id"]},
        ))
        self.assertTrue(revocation_fence.ok, revocation_fence.error)
        revoke_args = revocation_fence.data
        self.assertEqual(revoke_args["operation"], "revoke")
        self.assertEqual(revoke_args["resourceId"], approved.data["approval_id"])
        self.assertEqual(revoke_args["expectedRef"], planned["target"])
        # Revocation deliberately uses the current target ref head, which can
        # differ from the approved candidate head returned for approval.
        self.assertNotEqual(revoke_args["expectedHead"], planned["candidate"]["commit"])
        stale_revoke = reviewer.call(Request(
            "test_weakening.revoke",
            {key: revoke_args[key] for key in ("candidateId", "comparisonId", "resourceId")},
            {"expectedRef": revoke_args["expectedRef"], "expectedHead": "0" * len(revoke_args["expectedHead"])},
            "weakening-read-stale-revoke",
        ))
        self.assertFalse(stale_revoke.ok)
        revoked = reviewer.call(Request(
            "test_weakening.revoke",
            {key: revoke_args[key] for key in ("candidateId", "comparisonId", "resourceId")},
            {key: revoke_args[key] for key in ("expectedRef", "expectedHead")},
            "weakening-read-revoke-01",
        ))
        self.assertTrue(revoked.ok, revoked.error)
        after = client.call(Request("test_weakening.fence.get", {"resourceId": approved.data["approval_id"]}))
        self.assertFalse(after.ok)
        self.assertEqual(after.error.code, "invalid_request")

    def test_candidate_record_fields_must_match_canonical_content_id_and_comparison(self):
        fixture, planned, context, client, _ = self.planned_decrease()
        plan_id = planned["plan_id"]
        original = json.loads(context.store.connection.execute(
            "SELECT candidate FROM plans WHERE id=?", (plan_id,),
        ).fetchone()["candidate"])
        alternate = "0" * len(original["base"])
        if alternate == original["base"]:
            alternate = "1" * len(original["base"])
        tampering = {
            "base": alternate,
            "tree": "0" * len(original["tree"]),
            "repository": "forged-repository",
            "authority": "forged-authority",
            "target": "refs/heads/forged-target",
            "parents": ["0" * len(original["commit"])],
        }
        for field, value in tampering.items():
            with self.subTest(field=field):
                corrupted = dict(original)
                corrupted[field] = value
                context.store.connection.execute(
                    "UPDATE plans SET candidate=? WHERE id=?",
                    (json.dumps(corrupted, sort_keys=True), plan_id),
                )
                result = client.call(Request("test_weakening.fence.get", {"planId": plan_id}))
                self.assertFalse(result.ok, f"read accepted candidate with altered {field}")
        context.store.connection.execute(
            "UPDATE plans SET candidate=? WHERE id=?",
            (json.dumps(original, sort_keys=True), plan_id),
        )

    def test_plan_record_content_id_and_candidate_binding_are_validated(self):
        fixture, planned, context, client, _ = self.planned_decrease()
        plan_id = planned["plan_id"]
        original = json.loads(context.store.connection.execute(
            "SELECT record FROM plans WHERE id=?", (plan_id,),
        ).fetchone()["record"])
        corrupted = dict(original)
        corrupted["candidate_id"] = "candidate:" + "f" * 64
        context.store.connection.execute(
            "UPDATE plans SET record=? WHERE id=?",
            (json.dumps(corrupted, sort_keys=True), plan_id),
        )
        result = client.call(Request("test_weakening.fence.get", {"planId": plan_id}))
        self.assertFalse(result.ok)

    def test_read_reuses_caller_transaction_and_owns_no_persistent_snapshot(self):
        fixture, planned, context, client, _ = self.planned_decrease()
        connection = context.store.connection
        start_changes = connection.total_changes
        self.assertFalse(connection.in_transaction)
        result = client.call(Request("test_weakening.fence.get", {"planId": planned["plan_id"]}))
        self.assertTrue(result.ok, result.error)
        self.assertFalse(connection.in_transaction)
        self.assertEqual(connection.total_changes, start_changes)
        connection.execute("BEGIN")
        try:
            result = client.call(Request("test_weakening.fence.get", {"planId": planned["plan_id"]}))
            self.assertTrue(result.ok, result.error)
            self.assertTrue(connection.in_transaction)
        finally:
            connection.rollback()
        self.assertFalse(connection.in_transaction)

    def test_invalid_missing_foreign_and_revoked_grants_fail_closed(self):
        fixture, planned, context, client, service = self.planned_decrease()
        for args in (
            {}, {"planId": 2}, {"planId": "x" * 257},
            {"resourceId": 7}, {"resourceId": "bad"},
            {"planId": planned["plan_id"], "resourceId": "x"},
        ):
            self.assertFalse(client.call(Request("test_weakening.fence.get", args)).ok)
        self.assertFalse(client.call(Request("test_weakening.fence.get", {"resourceId": "test-weakening-approval:" + "0" * 64})).ok)
        foreign = AuthorityService(context, service.authority_context, fixture.project)
        self.assertFalse(foreign.call(Request("test_weakening.fence.get", {"planId": planned["plan_id"]})).ok)

    def test_self_author_and_uid_zero_policy_are_still_decided_by_mutation(self):
        fixture, planned, context, client, service = self.planned_decrease()
        fence = client.call(Request("test_weakening.fence.get", {"planId": planned["plan_id"]}))
        self.assertTrue(fence.ok, fence.error)
        comparison = json.loads(context.store.connection.execute(
            "SELECT record FROM test_weakening_comparisons WHERE id=?", (fence.data["comparisonId"],),
        ).fetchone()["record"])
        author = comparison["authors"][0]
        self_authority = AuthorityService(context, AuthorityContext(
            service.authority_context.mode, author, frozenset({"distinct_approver_role"}),
        ), fixture.authority)
        self_refusal = self_authority.call(Request(
            "test_weakening.approve",
            {key: fence.data[key] for key in ("candidateId", "comparisonId")},
            {key: fence.data[key] for key in ("expectedRef", "expectedHead")},
            "weakening-read-self-author",
        ))
        self.assertFalse(self_refusal.ok)
        self.assertEqual(self_refusal.error.code, "policy_denied")

        fixture2, planned2, context2, client2, _ = self.planned_decrease(authority="uid-0")
        fence2 = client2.call(Request("test_weakening.fence.get", {"planId": planned2["plan_id"]}))
        self.assertTrue(fence2.ok, fence2.error)
        owner = AuthorityService(context2, AuthorityContext(
            context2_service_mode(context2, client2), "local-state-owner", frozenset(), True,
        ), fixture2.authority)
        approved = owner.call(Request(
            "test_weakening.approve",
            {key: fence2.data[key] for key in ("candidateId", "comparisonId")},
            {key: fence2.data[key] for key in ("expectedRef", "expectedHead")},
            "weakening-read-uid-zero",
        ))
        self.assertTrue(approved.ok, approved.error)
        self.assertEqual(approved.data["authorityResult"], "not_enforced_cooperative")


def context2_service_mode(context, client):
    # Keep the helper local to the fixture's trusted cooperative mode.
    return ModeConfiguration.bootstrap({
        "deploymentMode": "cooperative", "modeGeneration": "weakening-read-test",
        "modeConfigurationDigest": "sha256:" + "a" * 64,
    })
