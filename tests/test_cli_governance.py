"""ClientPort and public-result coverage for governance CLI adapters."""

from __future__ import annotations

import json
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import unittest
from unittest.mock import patch

from fixtures import Fixture, git, policy_text
from starlings import batches, gitops, provenance, verifier
from starlings.cli_governance import approve, policy_trust, revoke, stage
from starlings.cli import main
from starlings.cooperative_bootstrap import PRINCIPAL_ID
from starlings.policy import preset, render
from starlings.service import (
    AuthorityContext, AuthorityService, InProcessClient, ModeConfiguration, Request,
)


def cooperative_context(*, principal="governance-operator", roles=("policy_role", "coordinator", "staging"), local_state_owner=True):
    mode = ModeConfiguration.bootstrap({
        "deploymentMode": "cooperative", "modeGeneration": "governance-tests",
        "modeConfigurationDigest": "sha256:" + "a" * 64,
    })
    return AuthorityContext(
        mode, principal_id=principal, roles=frozenset(roles),
        local_state_owner=local_state_owner,
    )


class CliGovernanceTests(unittest.TestCase):
    def setUp(self):
        self.fixture = Fixture(policy=policy_text())
        self.addCleanup(self.fixture.close)
        self.context = self.fixture.context()
        self.addCleanup(self.context.close)
        self.service = AuthorityService(
            self.context, cooperative_context(), self.fixture.authority,
        )
        self.client = InProcessClient(self.service)

    def _approval_fixture(self):
        policy = preset("each-lane-release")
        policy["project"] = "fixture-project"
        policy["gates"]["staging"]["scope"] = "none"
        policy["gates"]["staging"]["checks"] = []
        policy["gates"]["staging"]["approvals"] = 1
        fixture = Fixture(policy=render(policy))
        self.addCleanup(fixture.close)
        context = fixture.context()
        self.addCleanup(context.close)
        client = InProcessClient(AuthorityService(context, cooperative_context(), fixture.authority))
        self.assertEqual(policy_trust(
            client, commit=fixture.head("dev"), review="review:policy",
        )[0], "ok")
        batches.prepare(context, "batch1", ["ledger"], str(fixture.authority))
        task = batches.assign(context, "batch1", "task1", "ledger", "author", [])[1]
        head = fixture.work(task["worktree"], {"ledger.txt": "approval candidate\n"}, "approval candidate")
        batches.handoff(context, "batch1", "task1", head, "review:task", [])
        batches.assemble(context, "batch1", "ledger")
        batches.freeze(context, "batch1", "ledger")
        self.assertEqual(stage(client, batch="batch1", lanes=["ledger"])[0], "pending")
        plan = verifier.plan(context, "batch1", "staging")[1]
        return fixture, context, client, plan

    def test_policy_trust_reads_commit_policy_fence_and_restores_paged_full_result(self):
        commit = self.fixture.head("dev")
        fence = self.client.call(Request("policy.trust.fence.get", {"commitId": commit}))
        self.assertTrue(fence.ok, fence.error)
        self.assertEqual(fence.data["expectedRef"], "refs/heads/dev")
        self.assertEqual(fence.data["expectedObjectId"], commit)

        owner_result = {
            "authority": str(self.fixture.authority), "commit": commit,
            "history": [{"sequence": i, "note": "x" * 128} for i in range(800)],
            "mixed": [None, True, False, 7, 1.25, "value", {"nested": [None, 2]}],
            "path": "/private/fictional/policy.toml", "repeated": False,
        }
        with patch("starlings.verifier.trust", return_value=("ok", owner_result)):
            status, result = policy_trust(
                self.client, commit=commit, review="review:large-result",
                owner="trust-label", lease_seconds=37,
            )
        self.assertEqual(status, "ok")
        self.assertEqual(result, owner_result)
        operation = self.context.store.connection.execute(
            "SELECT request_json FROM operations WHERE method='policy.trust' ORDER BY created DESC LIMIT 1",
        ).fetchone()
        request = json.loads(operation["request_json"])
        self.assertEqual(request["arguments"]["owner"], "trust-label")
        self.assertEqual(request["arguments"]["leaseSeconds"], 37)

    def test_policy_trust_preserves_typed_owner_error_and_conflict(self):
        commit = self.fixture.head("dev")
        owner_data = {"nested": [None, True, 3, 2.5, "kept", {"deep": [False, None]}]}
        owner_error = batches.Failure("conflict", "trust-conflict", "exact owner conflict", owner_data)
        with patch("starlings.verifier.trust", side_effect=owner_error):
            with self.assertRaises(batches.Failure) as caught:
                policy_trust(self.client, commit=commit, review="review:conflict")
        self.assertEqual((caught.exception.status, caught.exception.code, caught.exception.message),
                         ("conflict", "trust-conflict", "exact owner conflict"))
        self.assertEqual(caught.exception.data, owner_data)
        self.assertTrue(caught.exception.owner_data_present)

    def test_policy_trust_accepts_arbitrary_object_and_truthful_absent_ref_fence(self):
        commit = self.fixture.head("dev")
        # The selected staging ref is absent although the commit object remains
        # in the bare authority; the trust target commit is not constrained to
        # equal the observed ref head.
        git(self.fixture.authority, "update-ref", "-d", "refs/heads/dev")
        git(self.fixture.authority, "update-ref", "-d", "refs/heads/main")
        status, result = policy_trust(
            self.client, commit=commit, review="review:branchless",
        )
        self.assertEqual(status, "ok")
        self.assertEqual(result["commit"], commit)
        self.assertIsNone(self.client.call(Request(
            "policy.trust.fence.get", {"commitId": commit},
        )).data["expectedObjectId"])

    def test_policy_trust_ref_created_after_absence_read_is_stale(self):
        commit = self.fixture.head("dev")
        git(self.fixture.authority, "update-ref", "-d", "refs/heads/dev")
        git(self.fixture.authority, "update-ref", "-d", "refs/heads/main")

        class CreatingClient:
            def call(inner, request):
                return self.client.call(request)

            def submit(inner, request, *, interrupt=None):
                self.assertIsNone(request.expected["expectedObjectId"])
                git(self.fixture.authority, "update-ref", request.expected["expectedRef"], commit)
                return self.client.submit(request, interrupt=interrupt)

        with self.assertRaises(batches.Failure) as caught:
            policy_trust(CreatingClient(), commit=commit, review="review:ref-created")
        self.assertEqual((caught.exception.status, caught.exception.code), ("stale", "stale_candidate"))
        self.assertIsNone(verifier.current_trust(self.context.store.connection, str(self.fixture.authority)))

    def test_policy_trust_ref_movement_after_fence_is_stale(self):
        commit = self.fixture.head("dev")

        class MovingClient:
            def call(inner, request):
                return self.client.call(request)

            def submit(inner, request, *, interrupt=None):
                tree = git(self.fixture.authority, "rev-parse", f"{commit}^{{tree}}")
                moved = git(self.fixture.authority, "commit-tree", tree, "-p", commit, "-m", "fence moved")
                git(self.fixture.authority, "update-ref", "refs/heads/dev", moved)
                return self.client.submit(request, interrupt=interrupt)

        with self.assertRaises(batches.Failure) as caught:
            policy_trust(MovingClient(), commit=commit, review="review:moved")
        self.assertEqual((caught.exception.status, caught.exception.code), ("stale", "stale_candidate"))
        self.assertIsNone(verifier.current_trust(self.context.store.connection, str(self.fixture.authority)))

    def test_policy_trust_denial_uses_fixed_service_authority(self):
        denied = InProcessClient(AuthorityService(
            self.context,
            cooperative_context(roles=(), local_state_owner=False),
            self.fixture.authority,
        ))
        with self.assertRaises(batches.Failure) as caught:
            policy_trust(
                denied, commit=self.fixture.head("dev"), review="review:denied",
            )
        self.assertEqual((caught.exception.status, caught.exception.code), ("blocked", "policy_denied"))
        self.assertIsNone(verifier.current_trust(self.context.store.connection, str(self.fixture.authority)))

    def test_stage_uses_batch_fence_flags_and_full_result_artifact(self):
        batches.prepare(self.context, "batch1", ["ledger"], str(self.fixture.authority))
        task = batches.assign(self.context, "batch1", "task1", "ledger", "author", [])[1]
        head = self.fixture.work(task["worktree"], {"ledger.txt": "updated\n"}, "task update")
        batches.handoff(self.context, "batch1", "task1", head, "review:task", [])
        batches.assemble(self.context, "batch1", "ledger")
        batches.freeze(self.context, "batch1", "ledger")

        fence = self.client.call(Request("candidate.stage.fence.get", {"batch": "batch1"}))
        self.assertTrue(fence.ok, fence.error)
        self.assertEqual(fence.data["targetRef"], "refs/heads/dev")
        self.assertEqual(fence.data["expected"]["expectedObjectId"], self.fixture.head("dev"))
        status, result = stage(
            self.client, batch="batch1", lanes=["ledger"],
            allow_unprotected=True, owner="stage-trace", lease_seconds=31,
        )
        self.assertIn(status, {"ok", "pending"})
        self.assertEqual(result["batch"], "batch1")
        self.assertTrue(result["candidates"])
        self.assertEqual(result["candidates"][0]["lanes"], ["ledger"])
        operation = self.context.store.connection.execute(
            "SELECT request_json FROM operations WHERE method='candidate.stage'",
        ).fetchone()
        arguments = json.loads(operation["request_json"])["arguments"]
        self.assertTrue(arguments["allowUnprotected"])
        self.assertEqual(arguments["leaseSeconds"], 31)
        self.assertEqual(arguments["owner"], "stage-trace")

    def test_enqueue_fence_uses_active_baseline_version_while_stage_refuses_park(self):
        batches.prepare(self.context, "batch1", ["ledger"], str(self.fixture.authority))
        target = "refs/heads/dev"
        head = gitops.ref_value(self.fixture.authority, target)
        first = provenance.set_active_baseline(
            self.context.store, self.fixture.authority, str(self.fixture.authority),
            target, head, expected_version=0, expected_record_id=None,
        )
        observed = self.fixture.external_commit("dev", "ledger.txt", "second baseline\n")
        second = provenance.set_active_baseline(
            self.context.store, self.fixture.authority, str(self.fixture.authority),
            target, observed, expected_version=first["version"],
            expected_record_id=first["record"]["id"],
        )
        self.assertEqual(second["version"], 2)
        provenance.park(
            self.context.store, str(self.fixture.authority), target,
            expected_head=head, observed_head=observed, baseline=second,
            reason="fictional unresolved provenance discrepancy",
        )
        counts = tuple(self.context.store.connection.execute(
            f"SELECT COUNT(*) FROM {table}",
        ).fetchone()[0] for table in (
            "operations", "audit_events", "leases", "provenance_parks",
            "provenance_active_baselines",
        ))

        enqueue = self.client.call(Request("release.enqueue.fence.get", {"batch": "batch1"}))
        self.assertTrue(enqueue.ok, enqueue.error)
        self.assertEqual(enqueue.data["expected"], {
            "resourceVersion": 2, "expectedRef": target, "expectedObjectId": observed,
        })
        self.assertEqual(enqueue.data["targetRef"], target)
        stage_fence = self.client.call(Request("candidate.stage.fence.get", {"batch": "batch1"}))
        self.assertFalse(stage_fence.ok)
        self.assertEqual(stage_fence.error.code, "parked_conflict")
        current = provenance.active_park(self.context.store, str(self.fixture.authority), target)
        self.assertEqual(current["reason"], "fictional unresolved provenance discrepancy")
        self.assertEqual(counts, tuple(self.context.store.connection.execute(
            f"SELECT COUNT(*) FROM {table}",
        ).fetchone()[0] for table in (
            "operations", "audit_events", "leases", "provenance_parks",
            "provenance_active_baselines",
        )))

    def test_stage_preserves_owner_conflict_and_refuses_stale_fence(self):
        batches.prepare(self.context, "batch1", ["ledger"], str(self.fixture.authority))
        task = batches.assign(self.context, "batch1", "task1", "ledger", "author", [])[1]
        head = self.fixture.work(task["worktree"], {"ledger.txt": "updated\n"}, "task update")
        batches.handoff(self.context, "batch1", "task1", head, "review:task", [])
        batches.assemble(self.context, "batch1", "ledger")
        batches.freeze(self.context, "batch1", "ledger")
        owner_data = {"paths": ["ledger.txt"], "mixed": [None, True, 4, 0.5, {"why": "kept"}]}
        owner_failure = batches.Failure("blocked", "conflict", "exact staging conflict", owner_data)
        with patch("starlings.service.batches.stage", side_effect=owner_failure):
            with self.assertRaises(batches.Failure) as caught:
                stage(self.client, batch="batch1", lanes=["ledger"])
        self.assertEqual((caught.exception.status, caught.exception.code, caught.exception.message),
                         ("blocked", "conflict", "exact staging conflict"))
        self.assertEqual(caught.exception.data, owner_data)

        class MovingClient:
            def call(inner, request):
                return self.client.call(request)

            def submit(inner, request, *, interrupt=None):
                current = request.expected["expectedObjectId"]
                tree = git(self.fixture.authority, "rev-parse", f"{current}^{{tree}}")
                moved = git(self.fixture.authority, "commit-tree", tree, "-p", current, "-m", "stage fence moved")
                git(self.fixture.authority, "update-ref", request.expected["expectedRef"], moved)
                return self.client.submit(request, interrupt=interrupt)

        with self.assertRaises(batches.Failure) as stale:
            stage(MovingClient(), batch="batch1", lanes=["ledger"])
        self.assertEqual((stale.exception.status, stale.exception.code), ("stale", "stale_candidate"))
        self.assertEqual(self.context.store.connection.execute(
            "SELECT COUNT(*) FROM candidates WHERE batch='batch1'",
        ).fetchone()[0], 0)

    def test_stage_and_approval_denials_do_not_become_caller_identity(self):
        denied_client = InProcessClient(AuthorityService(
            self.context,
            cooperative_context(roles=("policy_role",), local_state_owner=False),
            self.fixture.authority,
        ))
        batches.prepare(self.context, "batch1", ["ledger"], str(self.fixture.authority))
        with self.assertRaises(batches.Failure) as stage_denied:
            stage(denied_client, batch="batch1", lanes=["ledger"])
        self.assertEqual((stage_denied.exception.status, stage_denied.exception.code),
                         ("blocked", "policy_denied"))

        approval_fixture, approval_context, _, plan = self._approval_fixture()
        no_policy_role = InProcessClient(AuthorityService(
            approval_context,
            cooperative_context(roles=("staging",), local_state_owner=False),
            approval_fixture.authority,
        ))
        with self.assertRaises(batches.Failure) as approval_denied:
            approve(no_policy_role, plan_id=plan["plan_id"], expires_in=3600)
        self.assertEqual((approval_denied.exception.status, approval_denied.exception.code),
                         ("blocked", "policy_denied"))

    def test_public_policy_stage_approve_and_revoke_commands_use_trusted_factory(self):
        policy = preset("each-lane-release")
        policy["project"] = "fixture-project"
        policy["gates"]["staging"]["scope"] = "none"
        policy["gates"]["staging"]["checks"] = []
        policy["gates"]["staging"]["approvals"] = 1
        fixture = Fixture(policy=render(policy))
        self.addCleanup(fixture.close)
        with fixture.context():
            pass
        config = fixture.state / "starlings-service.json"
        config.write_text(json.dumps({
            "schema": 2,
            "authority": str(fixture.authority),
            "deploymentMode": "cooperative",
            "modeGeneration": "governance-public-cli",
            "cooperativeRoles": ["coordinator", "policy_role", "staging"],
        }, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
        config.chmod(0o600)

        def invoke(*arguments):
            stdout, stderr = StringIO(), StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = main([
                    "--json", *arguments,
                    "--state-dir", str(fixture.state),
                    "--directory", str(fixture.project),
                ])
            self.assertEqual(stderr.getvalue(), "")
            return code, json.loads(stdout.getvalue())

        code, trusted = invoke(
            "policy", "trust", "--authority", str(fixture.authority),
            "--commit", fixture.head("dev"), "--review", "review:public-cli",
        )
        self.assertEqual((code, trusted["schema"], trusted["ok"], trusted["status"]), (0, 1, True, "ok"))
        self.assertIn("history", trusted["data"])

        with fixture.context() as context:
            batches.prepare(context, "batch-public", ["ledger"], str(fixture.authority))
            task = batches.assign(context, "batch-public", "task-public", "ledger", "author", [])[1]
            head = fixture.work(task["worktree"], {"ledger.txt": "public candidate\n"}, "public candidate")
            batches.handoff(context, "batch-public", "task-public", head, "review:task", [])
            batches.assemble(context, "batch-public", "ledger")
            batches.freeze(context, "batch-public", "ledger")

        code, staged = invoke("stage", "batch-public", "--lanes", "ledger")
        self.assertEqual((code, staged["schema"], staged["ok"], staged["status"]), (4, 1, False, "pending"))
        self.assertEqual(staged["data"]["candidates"][0]["lanes"], ["ledger"])
        with fixture.context() as context:
            plan = verifier.plan(context, "batch-public", "staging")[1]

        code, approved = invoke(
            "approve", plan["plan_id"], "--by", "untrusted-legacy-label",
            "--expires-in", "3600", "--review", "review:public-approval",
        )
        self.assertEqual((code, approved["schema"], approved["ok"]), (0, 1, True))
        approval_id = approved["data"]["approval_id"]
        self.assertEqual(approved["data"]["by"], PRINCIPAL_ID)
        self.assertNotEqual(approved["data"]["by"], "untrusted-legacy-label")

        code, revoked = invoke("revoke", approval_id)
        self.assertEqual((code, revoked["schema"], revoked["ok"]), (0, 1, True))
        self.assertEqual(revoked["data"]["approval_id"], approval_id)
        self.assertFalse(revoked["data"]["live"])

    def test_approval_create_uses_authenticated_principal_and_revoke_exact_grant(self):
        fixture, context, client, plan = self._approval_fixture()
        create_fence = client.call(Request("approval.create.fence.get", {"resourceId": plan["plan_id"]}))
        self.assertTrue(create_fence.ok, create_fence.error)
        self.assertEqual(create_fence.data["candidateId"], plan["candidate"]["id"])
        self.assertEqual(create_fence.data["expectedHead"], plan["candidate"]["commit"])
        status, approval = approve(
            client, plan_id=plan["plan_id"], expires_in=3600, review="review:approval",
        )
        self.assertEqual(status, "ok")
        self.assertEqual(approval["by"], "governance-operator")
        self.assertNotEqual(approval["by"], "legacy-caller-label")
        approval_id = approval["approval_id"]
        revoke_fence = client.call(Request("approval.revoke.fence.get", {"resourceId": approval_id}))
        self.assertTrue(revoke_fence.ok, revoke_fence.error)
        self.assertEqual(revoke_fence.data["resourceId"], approval_id)
        revoke_status, revoked = revoke(client, approval_id=approval_id, owner="revoke-label", lease_seconds=41)
        self.assertEqual(revoke_status, "ok")
        self.assertEqual(revoked["approval_id"], approval_id)
        self.assertIsNotNone(revoked["revoked_at"])
        self.assertFalse(revoked["live"])
        self.assertIsNotNone(context.store.connection.execute(
            "SELECT 1 FROM approvals WHERE id=? AND revoked_at IS NOT NULL", (approval_id,),
        ).fetchone())

    def test_approval_conflict_and_stale_revoke_fences_remain_typed(self):
        fixture, context, client, plan = self._approval_fixture()
        _, approval = approve(client, plan_id=plan["plan_id"], expires_in=3600, review="review:first")
        with self.assertRaises(batches.Failure) as conflict:
            approve(client, plan_id=plan["plan_id"], expires_in=3600, review="review:other")
        self.assertEqual(conflict.exception.status, "conflict")
        self.assertEqual(conflict.exception.code, "approval-exists")

        class MovingClient:
            def call(inner, request):
                return client.call(request)

            def submit(inner, request, *, interrupt=None):
                target = request.expected["expectedRef"]
                current = gitops.ref_value(fixture.authority, target)
                tree = git(fixture.authority, "rev-parse", f"{current}^{{tree}}")
                moved = git(fixture.authority, "commit-tree", tree, "-p", current, "-m", "approval target moved")
                git(fixture.authority, "update-ref", target, moved)
                return client.submit(request, interrupt=interrupt)

        with self.assertRaises(batches.Failure) as stale:
            revoke(MovingClient(), approval_id=approval["approval_id"])
        self.assertEqual((stale.exception.status, stale.exception.code), ("stale", "stale_candidate"))
        row = context.store.connection.execute(
            "SELECT revoked_at FROM approvals WHERE id=?", (approval["approval_id"],),
        ).fetchone()
        self.assertIsNone(row["revoked_at"])


if __name__ == "__main__":
    unittest.main()
