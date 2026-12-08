"""Historical trunk proof checks over frozen candidate records and journal fixtures."""

import hashlib
import json
import unittest
from pathlib import Path

from fixtures import Mirror, git
from starlings import audit, gitops, promotion, provenance, release_windows, runner, signer, trunk_candidates, trunk_proof, verifier
from starlings.contracts import Approval, ApprovalAuthorization, ApprovalOnlyPromotion, Candidate, Promotion
from starlings.policy import parse, render
from starlings.service import AuthorityContext, AuthorityService, ModeConfiguration, Request


class TrunkProofBytesTests(unittest.TestCase):
    def proof(self, **overrides):
        fields = {
            "authority": "/tmp/fictional-authority.git", "repository": "fixture-project",
            "target": "refs/heads/main", "old": "a" * 40, "new": "b" * 40,
            "tree": "c" * 40, "parents": ("a" * 40, "d" * 40),
            "window_id": "window-1", "operation_id": "operation-1",
            "promotion_id": "promotion-1", "plan_id": "approval-plan:" + "1" * 64,
            "candidate_id": "candidate:" + "2" * 64, "input_id": "trunk-candidate-inputs:" + "3" * 64,
            "input_digest": "3" * 64, "trunk_candidate_id": "trunk-candidate:" + "4" * 64,
            "trunk_candidate_digest": "4" * 64, "policy_digest": "5" * 64,
            "proof_kind": "approval-authorization", "proof_id": "approval-authorization:" + "6" * 64,
        }
        fields.update(overrides)
        return trunk_proof.encode_landing_proof(**fields)

    def test_canonical_proof_round_trips_and_has_no_journal_identity(self):
        proof = self.proof()
        value = trunk_proof.parse_landing_proof(proof)
        self.assertEqual(value["schema"], 1)
        self.assertEqual(value["kind"], "trunk-landing-proof")
        self.assertEqual(value["parents"], ["a" * 40, "d" * 40])
        self.assertNotIn("journalId", value)
        self.assertLessEqual(len(proof), 16 * 1024)

    def test_parser_rejects_noncanonical_unknown_and_malformed_identity_bytes(self):
        proof = self.proof()
        with self.assertRaisesRegex(ValueError, "canonical"):
            trunk_proof.parse_landing_proof(json.dumps(json.loads(proof), indent=2).encode())
        value = json.loads(proof)
        value["journalId"] = "cycle"
        with self.assertRaisesRegex(ValueError, "malformed"):
            trunk_proof.parse_landing_proof(json.dumps(value, sort_keys=True, separators=(",", ":")).encode())
        value = json.loads(proof)
        value["new"] = value["old"]
        with self.assertRaisesRegex(ValueError, "real trunk advance"):
            trunk_proof.encode_landing_proof(
                authority=value["authority"], repository=value["repository"], target=value["target"],
                old=value["old"], new=value["new"], tree=value["tree"], parents=value["parents"],
                window_id=value["windowId"], operation_id=value["operationId"],
                promotion_id=value["promotionId"], plan_id=value["planId"],
                candidate_id=value["candidateId"], input_id=value["inputId"],
                input_digest=value["inputDigest"], trunk_candidate_id=value["trunkCandidateId"],
                trunk_candidate_digest=value["trunkCandidateDigest"], policy_digest=value["policyDigest"],
                proof_kind=value["proofKind"], proof_id=value["proofId"],
            )


class TrunkHistoricalProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.mirror = Mirror()
        self.addCleanup(self.mirror.close)
        git(self.mirror.seed, "checkout", "--quiet", "main")
        git(self.mirror.seed, "checkout", "--quiet", "-b", "lane-a")
        (self.mirror.seed / "lane-a.txt").write_text("lane a\n")
        git(self.mirror.seed, "add", "lane-a.txt")
        git(self.mirror.seed, "commit", "--quiet", "-m", "lane a")
        self.tip_a = git(self.mirror.seed, "rev-parse", "HEAD")
        git(self.mirror.seed, "push", "--quiet", str(self.mirror.upstream), "HEAD:refs/heads/lane-a")
        git(self.mirror.seed, "checkout", "--quiet", "main")
        git(self.mirror.seed, "checkout", "--quiet", "-b", "lane-b")
        (self.mirror.seed / "lane-b.txt").write_text("lane b\n")
        git(self.mirror.seed, "add", "lane-b.txt")
        git(self.mirror.seed, "commit", "--quiet", "-m", "lane b")
        self.tip_b = git(self.mirror.seed, "rev-parse", "HEAD")
        git(self.mirror.seed, "push", "--quiet", str(self.mirror.upstream), "HEAD:refs/heads/lane-b")
        self.base = self.mirror.head("main")

    def _create_landed(self, *, mode="local-bare", journal_state="complete"):
        if mode == "local-bare":
            legacy_policy = parse(self.mirror.policy)
            legacy_policy["authority"] = {"mode": "local-bare"}
            self.mirror.policy = render(legacy_policy)
        from test_trunk_candidates import TrunkCandidateFlowTests

        ctx = TrunkCandidateFlowTests._context(
            self, (("lane-a", self.tip_a), ("lane-b", self.tip_b)), scope="none", approvals=1,
            clock=lambda: 1700000000.0,
        )
        self.addCleanup(ctx.close)
        with audit.scope(ctx.store, method="release.execute", operation_id="trunk-release-op", correlation_id="trunk-release-corr"):
            window, permit, target_lease = TrunkCandidateFlowTests._window(self, ctx)
            inputs, _ = trunk_candidates.freeze_inputs(ctx, "trunk-batch", window["id"], release_permit=permit)
            output, _ = trunk_candidates.build(ctx, inputs.id, release_permit=permit)
            _, plan_result = verifier.plan(ctx, "trunk-batch", "release", release_permit=permit)
            plan_id = plan_result["plan_id"]
            plan_row = ctx.store.connection.execute("SELECT * FROM plans WHERE id=?", (plan_id,)).fetchone()
            plan_model, candidate_value, _, valid = verifier.validate_stored_plan(plan_row, ctx.store.connection)
            self.assertTrue(valid)
            self.assertEqual(candidate_value["base"], self.base)
            release_windows.close(ctx.store, window["id"], window["version"], "success",
                                  evidence={"fixture": "later-owner promotion verification only"}, permit=permit)
            ctx.store.release(target_lease)

        if plan_model.authors:
            with self.assertRaises(Exception) as self_approval:
                promotion.approve_principal(ctx, plan_id, plan_model.authors[0], 3600, "review:self")
            self.assertEqual(self_approval.exception.code, "self-approval")
        grant = promotion.approve_principal(ctx, plan_id, "independent:reviewer", 3600, "review:independent")
        approval_id = grant[1]["approval_id"]
        approval = ctx.store.connection.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
        now = max(ctx.store.clock(), approval["granted_at"] + 1)
        auth = ApprovalAuthorization(
            plan_id, candidate_value["id"], candidate_value["target"], candidate_value["base"],
            candidate_value["commit"], plan_model.policy_digest, 1,
            ((approval_id, "independent:reviewer", "review:independent"),), now,
        )
        candidate = verifier.validate_stored_plan(plan_row, ctx.store.connection)[1]
        promoted = ApprovalOnlyPromotion(
            plan_id, auth.id, (approval_id,), candidate["target"], candidate["base"], candidate["commit"],
            candidate["tree"], tuple(candidate["parents"]), now + 1,
        )
        repository = Path(ctx.store.connection.execute(
            "SELECT mirror FROM batches WHERE name='trunk-batch'",
        ).fetchone()[0])
        with ctx.store.transaction() as tx:
            tx.execute(
                "INSERT INTO approval_authorizations(id,plan_id,candidate_id,target,base,commit_sha,policy_digest,required,approvals,intent_at,record,created) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (auth.id, plan_id, candidate["id"], candidate["target"], candidate["base"], candidate["commit"],
                 plan_model.policy_digest, 1, json.dumps([approval_id]), now,
                 json.dumps(auth.to_dict(), sort_keys=True), now),
            )
            tx.execute(
                "INSERT INTO promotions(id,batch,gate,plan_id,receipt_id,proof_kind,proof_id,candidate_id,approvals,authority,repository,target,old,new,tree,parents,sources,state,observed,record_id,record,created,finished) "
                "VALUES (?,?, 'release', ?,NULL,'approval-authorization',?,?,?,?,?,?,?,?,?,?,?,'landed',?,?,?, ?,?)",
                ("promotion-fixture-1", "trunk-batch", plan_id, auth.id, candidate["id"],
                 json.dumps([approval_id]), str(self.mirror.upstream), str(repository), candidate["target"],
                 candidate["base"], candidate["commit"], candidate["tree"], json.dumps(candidate["parents"]),
                 "{}", candidate["commit"], promoted.id, json.dumps(promoted.to_dict(), sort_keys=True), now, now + 1),
            )
            if mode == "mirror":
                proof = trunk_proof.encode_landing_proof(
                    authority=str(self.mirror.upstream), repository=str(repository), target=candidate["target"],
                    old=candidate["base"], new=candidate["commit"], tree=candidate["tree"],
                    parents=candidate["parents"], window_id=inputs.window_id, operation_id=window["operation_id"],
                    promotion_id="promotion-fixture-1", plan_id=plan_id, candidate_id=candidate["id"],
                    input_id=inputs.id, input_digest=inputs.id.split(":", 1)[1], trunk_candidate_id=output.id,
                    trunk_candidate_digest=output.id.split(":", 1)[1], policy_digest=plan_model.policy_digest,
                    proof_kind="approval-authorization", proof_id=auth.id,
                )
                details = {
                    "authority": str(self.mirror.upstream), "targetRef": candidate["target"],
                    "expectedProviderOld": candidate["base"], "candidate": candidate["commit"],
                    "operationId": window["operation_id"], "proofBytes": proof.hex(),
                    "proofSha256": hashlib.sha256(proof).hexdigest(), "providerUrl": str(self.mirror.upstream),
                    "refspec": f"{candidate['commit']}:{candidate['target']}",
                    "localPhase": {"store": str(self.mirror.upstream), "targetRef": candidate["target"],
                                   "old": candidate["base"], "new": candidate["commit"], "confirmed": True},
                    "providerPhase": {"store": str(self.mirror.upstream), "targetRef": candidate["target"],
                                      "old": candidate["base"], "candidate": candidate["commit"]},
                    "providerState": "landed", "providerObserved": candidate["commit"],
                    "providerReadback": "exact-candidate",
                }
                if journal_state != "complete":
                    details["providerState"] = journal_state
                    details["providerReadback"] = "unreadable"
                tx.execute(
                    "INSERT INTO authority_journal(id,operation,state,details,created,updated) VALUES (?,?,?,?,?,?)",
                    ("trunk-provider-fixture-1", "trunk-provider", journal_state,
                     json.dumps(details, sort_keys=True), now, now + 1),
                )
        return ctx, repository, window, inputs, output, plan_row, candidate, auth, promoted

    def _create_ci_landed(self, *, duplicate_principal=False, legacy_label=False):
        policy = parse(self.mirror.policy)
        policy["authority"] = {"mode": "local-bare"}
        policy["gates"]["release"]["approvals"] = 2
        self.mirror.policy = render(policy)
        from test_trunk_candidates import TrunkCandidateFlowTests
        now = 1700000000.0
        ctx = TrunkCandidateFlowTests._context(
            self, (("lane-a", self.tip_a), ("lane-b", self.tip_b)),
            scope="full", approvals=2, clock=lambda: now,
        )
        self.addCleanup(ctx.close)
        signer.init(ctx.root)
        operation_id = "trunk-ci-release-op"
        correlation_id = "trunk-ci-release-corr"
        with audit.scope(ctx.store, method="release.execute", operation_id=operation_id, correlation_id=correlation_id):
            window, permit, target_lease = TrunkCandidateFlowTests._window(
                self, ctx, operation_id, correlation_id,
            )
            inputs, _ = trunk_candidates.freeze_inputs(ctx, "trunk-batch", window["id"], release_permit=permit)
            output, _ = trunk_candidates.build(ctx, inputs.id, release_permit=permit)
            _, plan_result = verifier.plan(ctx, "trunk-batch", "release", release_permit=permit)
            plan_id = plan_result["plan_id"]
            plan_row = ctx.store.connection.execute("SELECT * FROM plans WHERE id=?", (plan_id,)).fetchone()
            plan_model, candidate_value, _, valid = verifier.validate_stored_plan(plan_row, ctx.store.connection)
            self.assertTrue(valid)
            self.assertEqual(json.loads(plan_row["policy"])["gates"]["release"]["approvals"], 2)
            # Release-window admission remains bound to its operation lease;
            # approval grants use the authenticated approval service below.
            ctx.store.release(target_lease)

            def approve_as(principal, review, key):
                mode = ModeConfiguration.bootstrap({
                    "deploymentMode": "cooperative", "modeGeneration": "trunk-provenance-fixture",
                    "modeConfigurationDigest": "sha256:" + "f" * 64,
                })
                service = AuthorityService(
                    ctx, AuthorityContext(
                        mode, principal_id=principal, roles=frozenset({"policy_role"}),
                        local_state_owner=True,
                    ), self.mirror.upstream,
                )
                request = Request(
                    "approval.create",
                    {"resourceId": plan_id, "candidateId": candidate_value["id"],
                     "gate": "release", "reviewRef": review, "expiresIn": 86400,
                     # A trunk plan ignores a legacy label: the principal is recorded.
                     **({"legacyLabel": "label-for-" + principal.replace(":", "-")} if legacy_label else {})},
                    {"expectedRef": candidate_value["target"], "expectedHead": candidate_value["commit"]},
                    key,
                )
                evaluation = service._audit_evaluation(request.method, request)
                with audit.scope(
                    ctx.store, method=request.method, principal_id=principal,
                    mode=mode.deployment_mode, generation=mode.generation,
                    configuration_digest=mode.digest,
                    operation_id="trunk-ci-" + principal.replace(":", "-") + "-approval",
                    correlation_id="trunk-ci-" + principal.replace(":", "-") + "-corr",
                    expected={"requestDigest": key},
                ) as operation:
                    operation.authority_evaluations = (evaluation,)
                    response = service.submit(request)
                self.assertTrue(response.ok, response.error)
                row = ctx.store.connection.execute(
                    "SELECT id,identity_kind,review FROM approvals WHERE plan_id=? AND by_identity=?",
                    (plan_id, principal),
                ).fetchone()
                self.assertIsNotNone(row)
                self.assertEqual((row["identity_kind"], row["review"]), ("trusted-principal", review))
                return row["id"]

            approvals = [approve_as("independent:one", "review:one", "trunk-ci-approval-key-one")]
            if duplicate_principal:
                duplicate = Approval(plan_id, candidate_value["id"], "independent:one", "review:forged-second",
                                     now, now + 86400)
                with ctx.store.transaction() as tx:
                    tx.execute(
                        "INSERT INTO approvals(id,plan_id,candidate_id,by_identity,review,granted_at,expires_at,revoked_at,record,identity_kind) "
                        "VALUES (?,?,?,?,?,?,?,?,?,'trusted-principal')",
                        (duplicate.id, plan_id, candidate_value["id"], "independent:one", "review:forged-second",
                         now, now + 86400, None, json.dumps(duplicate.to_dict(), sort_keys=True)),
                    )
                approvals.append(duplicate.id)
            else:
                approvals.append(approve_as("independent:two", "review:two", "trunk-ci-approval-key-two"))

            run_status, run_result = runner.run(ctx, plan_id)
            self.assertEqual(run_status, "ok", getattr(run_result, "message", run_result))
            receipt_id = run_result["receipt_id"]
            check_status, check_result = verifier.check(ctx, receipt_id, target=candidate_value["target"])
            self.assertEqual(check_status, "ok", getattr(check_result, "message", check_result))
            receipt = ctx.store.connection.execute("SELECT * FROM receipts WHERE id=?", (receipt_id,)).fetchone()
            self.assertEqual(receipt["outcome"], "passed")
            self.assertEqual(receipt["signature"][:6], "-----B")
            historical_status, historical_check = verifier.assess(
                ctx, receipt_id, target=candidate_value["target"], historical=True,
            )
            self.assertEqual((historical_status, historical_check["outcome"]), ("evidence-valid", "passed"))

            release_windows.close(ctx.store, window["id"], window["version"], "success",
                                  evidence={"fixture": "real signed CI receipt; promotion row is a verification fixture"},
                                  permit=permit)

        candidate = Candidate(
            candidate_value["repository"], candidate_value["authority"], candidate_value["target"],
            candidate_value["base"], tuple(candidate_value["parents"]), candidate_value["tree"],
            candidate_value["commit"],
        )
        created, finished = now, now + 1
        promoted = Promotion(
            plan_id, receipt_id, tuple(approvals), candidate.target, candidate.base, candidate.commit,
            candidate.tree, candidate.parents, finished,
        )
        repository = Path(ctx.store.connection.execute(
            "SELECT mirror FROM batches WHERE name='trunk-batch'",
        ).fetchone()[0])
        with ctx.store.transaction() as tx:
            tx.execute(
                "INSERT INTO promotions(id,batch,gate,plan_id,receipt_id,proof_kind,proof_id,candidate_id,approvals,authority,repository,target,old,new,tree,parents,sources,state,observed,record_id,record,created,finished) "
                "VALUES (?,?, 'release', ?,?,'ci-receipt',?,?,?,?,?,?,?,?,?,?,?,'landed',?,?,?, ?,?)",
                ("promotion-ci-fixture-1", "trunk-batch", plan_id, receipt_id, receipt_id,
                 candidate.id, json.dumps(approvals), str(self.mirror.upstream), str(repository),
                 candidate.target, candidate.base, candidate.commit, candidate.tree,
                 json.dumps(candidate.parents), "{}", candidate.commit, promoted.id,
                 json.dumps(promoted.to_dict(), sort_keys=True), created, finished),
            )
        return ctx, repository, candidate.to_dict()

    def test_landed_local_bare_trunk_edge_uses_real_candidate_and_closed_window(self):
        ctx, repository, _, _, _, _, candidate, _, _ = self._create_landed()
        before = gitops.ref_value(repository, candidate["target"])
        counts = tuple(ctx.store.connection.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
                       for table in ("promotions", "release_windows", "authority_journal"))
        result = provenance.verify_landed_release_edge(
            ctx, repository, str(self.mirror.upstream), candidate["target"], candidate["base"], candidate["commit"],
        )
        self.assertEqual(result[0], candidate["target"])
        self.assertGreater(result[1], 0)
        self.assertEqual(len(candidate["parents"]), 3)
        provenance.set_active_baseline(
            ctx.store, repository, str(self.mirror.upstream), candidate["target"], candidate["base"],
            expected_version=0, expected_record_id=None,
        )
        history = provenance.verify_release_history(
            ctx, repository, str(self.mirror.upstream), candidate["target"], candidate["commit"], required=True,
        )
        self.assertEqual(history["transitions"], 1)
        self.assertEqual(gitops.ref_value(repository, candidate["target"]), before)
        self.assertEqual(
            tuple(ctx.store.connection.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
                  for table in ("promotions", "release_windows", "authority_journal")), counts,
        )
        with self.assertRaisesRegex(ValueError, "no unique landed"):
            provenance.verify_landed_release_edge(
                ctx, repository, str(self.mirror.upstream), candidate["target"], candidate["parents"][1], candidate["commit"],
            )

    def test_landed_mirror_trunk_edge_requires_confirmed_provider_journal_and_exact_proof(self):
        ctx, repository, _, _, _, _, candidate, _, _ = self._create_landed(mode="mirror")
        result = provenance.verify_landed_release_edge(
            ctx, repository, str(self.mirror.upstream), candidate["target"], candidate["base"], candidate["commit"],
        )
        self.assertEqual(result[0], candidate["target"])
        journal = ctx.store.connection.execute("SELECT details FROM authority_journal WHERE operation='trunk-provider'").fetchone()
        details = json.loads(journal["details"])
        details["proofSha256"] = "0" * 64
        ctx.store.connection.execute(
            "UPDATE authority_journal SET details=? WHERE operation='trunk-provider'",
            (json.dumps(details, sort_keys=True),),
        )
        with self.assertRaisesRegex(ValueError, "provider phase journal"):
            provenance.verify_landed_release_edge(
                ctx, repository, str(self.mirror.upstream), candidate["target"], candidate["base"], candidate["commit"],
            )

    def test_missing_or_foreign_provider_journal_never_proves_a_mirror_edge(self):
        ctx, repository, _, _, _, _, candidate, _, _ = self._create_landed(mode="mirror")
        journal = ctx.store.connection.execute("SELECT id,details FROM authority_journal WHERE operation='trunk-provider'").fetchone()
        foreign = json.loads(journal["details"])
        foreign["targetRef"] = "refs/heads/foreign"
        ctx.store.connection.execute(
            "UPDATE authority_journal SET details=? WHERE id=?",
            (json.dumps(foreign, sort_keys=True), journal["id"]),
        )
        with self.assertRaisesRegex(ValueError, "provider phase journal"):
            provenance.verify_landed_release_edge(
                ctx, repository, str(self.mirror.upstream), candidate["target"], candidate["base"], candidate["commit"],
            )
        ctx.store.connection.execute("DELETE FROM authority_journal WHERE operation='trunk-provider'")
        with self.assertRaisesRegex(ValueError, "unique journal"):
            provenance.verify_landed_release_edge(
                ctx, repository, str(self.mirror.upstream), candidate["target"], candidate["base"], candidate["commit"],
            )
        # This fixture record uses a different target and cannot be selected
        # by the requested operation proof.
        self.assertEqual(ctx.store.connection.execute("SELECT count(*) FROM authority_journal WHERE operation='trunk-provider'").fetchone()[0], 0)

    def test_tampered_output_record_is_rejected_even_when_promotion_and_plan_are_untouched(self):
        ctx, repository, _, _, output, _, candidate, _, _ = self._create_landed()
        ctx.store.connection.execute("DROP TRIGGER trunk_candidates_no_update")
        ctx.store.connection.execute(
            "UPDATE trunk_candidates SET record_json='{}' WHERE id=?", (output.id,),
        )
        with self.assertRaises((ValueError, KeyError)):
            provenance.verify_landed_release_edge(
                ctx, repository, str(self.mirror.upstream), candidate["target"], candidate["base"], candidate["commit"],
            )

    def test_tampered_input_record_is_rejected_even_when_candidate_commit_still_exists(self):
        ctx, repository, _, inputs, _, _, candidate, _, _ = self._create_landed()
        ctx.store.connection.execute("DROP TRIGGER trunk_candidate_inputs_no_update")
        ctx.store.connection.execute(
            "UPDATE trunk_candidate_inputs SET record_json='{}' WHERE id=?", (inputs.id,),
        )
        with self.assertRaises((ValueError, KeyError)):
            provenance.verify_landed_release_edge(
                ctx, repository, str(self.mirror.upstream), candidate["target"], candidate["base"], candidate["commit"],
            )

    def test_tampered_authorization_or_plan_record_cannot_be_laundered_by_candidate_id(self):
        ctx, repository, _, _, _, plan_row, candidate, auth, _ = self._create_landed()
        ctx.store.connection.execute("DROP TRIGGER approval_authorizations_no_update")
        auth_value = json.loads(ctx.store.connection.execute(
            "SELECT record FROM approval_authorizations WHERE id=?", (auth.id,),
        ).fetchone()[0])
        auth_value["intent_at"] += 10
        ctx.store.connection.execute(
            "UPDATE approval_authorizations SET record=? WHERE id=?",
            (json.dumps(auth_value, sort_keys=True), auth.id),
        )
        with self.assertRaisesRegex(ValueError, "authorization proof"):
            provenance.verify_landed_release_edge(
                ctx, repository, str(self.mirror.upstream), candidate["target"], candidate["base"], candidate["commit"],
            )
        ctx.store.connection.execute(
            "UPDATE approval_authorizations SET record=? WHERE id=?",
            (json.dumps(auth.to_dict(), sort_keys=True), auth.id),
        )
        changed_plan = json.loads(plan_row["record"])
        changed_plan["authors"] = ["different:principal"]
        ctx.store.connection.execute(
            "UPDATE plans SET record=? WHERE id=?",
            (json.dumps(changed_plan, sort_keys=True), plan_row["id"]),
        )
        with self.assertRaises((ValueError, KeyError)):
            provenance.verify_landed_release_edge(
                ctx, repository, str(self.mirror.upstream), candidate["target"], candidate["base"], candidate["commit"],
            )

    def test_pending_or_ambiguous_promotion_is_classified_as_in_flight_not_completed_history(self):
        ctx, repository, _, _, _, _, candidate, _, _ = self._create_landed(mode="mirror")
        ctx.store.connection.execute("UPDATE promotions SET state='ambiguous' WHERE id='promotion-fixture-1'")
        journal = ctx.store.connection.execute("SELECT details FROM authority_journal WHERE operation='trunk-provider'").fetchone()
        details = json.loads(journal["details"])
        details["providerState"] = "ambiguous"
        details["providerReadback"] = "unreadable"
        ctx.store.connection.execute(
            "UPDATE authority_journal SET state='ambiguous',details=? WHERE operation='trunk-provider'",
            (json.dumps(details, sort_keys=True),),
        )
        provenance.set_active_baseline(
            ctx.store, repository, str(self.mirror.upstream), candidate["target"], candidate["base"],
            expected_version=0, expected_record_id=None,
        )
        with self.assertRaises(provenance.ProvenanceError) as pending:
            provenance.verify_release_history(
                ctx, repository, str(self.mirror.upstream), candidate["target"], candidate["commit"], required=True,
            )
        self.assertEqual(pending.exception.code, "provenance-in-flight")

    def test_confirmed_local_only_mirror_candidate_is_not_completed_trunk_history(self):
        ctx, repository, _, _, _, _, candidate, _, _ = self._create_landed(mode="mirror")
        ctx.store.connection.execute("UPDATE promotions SET state='intent' WHERE id='promotion-fixture-1'")
        journal = ctx.store.connection.execute("SELECT id,details FROM authority_journal WHERE operation='trunk-provider'").fetchone()
        details = json.loads(journal["details"])
        for field in ("providerState", "providerObserved", "providerReadback"):
            details.pop(field, None)
        ctx.store.connection.execute(
            "UPDATE authority_journal SET state='intent',details=? WHERE id=?",
            (json.dumps(details, sort_keys=True), journal["id"]),
        )
        provenance.set_active_baseline(
            ctx.store, repository, str(self.mirror.upstream), candidate["target"], candidate["base"],
            expected_version=0, expected_record_id=None,
        )
        with self.assertRaises(provenance.ProvenanceError) as pending:
            provenance.verify_release_history(
                ctx, repository, str(self.mirror.upstream), candidate["target"], candidate["commit"], required=True,
            )
        self.assertEqual(pending.exception.code, "provenance-in-flight")

    def test_same_git_candidate_from_another_window_cannot_reuse_approval_authorization(self):
        ctx, _, first_window, first_inputs, first_output, first_plan, candidate, auth, _ = self._create_landed()
        first_commit_id = json.loads(first_output.candidate_json)["id"]
        from test_trunk_candidates import TrunkCandidateFlowTests
        with audit.scope(ctx.store, method="release.execute", operation_id="trunk-release-op-two", correlation_id="trunk-release-corr-two"):
            second_window, permit, lease = TrunkCandidateFlowTests._window(
                self, ctx, "trunk-release-op-two", "trunk-release-corr-two",
            )
            second_inputs, _ = trunk_candidates.freeze_inputs(
                ctx, "trunk-batch", second_window["id"], release_permit=permit,
            )
            second_output, _ = trunk_candidates.build(ctx, second_inputs.id, release_permit=permit)
            _, second_plan_result = verifier.plan(ctx, "trunk-batch", "release", release_permit=permit)
            second_plan = ctx.store.connection.execute(
                "SELECT * FROM plans WHERE id=?", (second_plan_result["plan_id"],),
            ).fetchone()
            second_model, second_candidate, _, _ = verifier.validate_stored_plan(second_plan, ctx.store.connection)
            release_windows.close(ctx.store, second_window["id"], second_window["version"], "failure",
                                  evidence={"fixture": "same commit, distinct proof input"}, permit=permit)
            ctx.store.release(lease)
        self.assertEqual(first_window["id"], first_inputs.window_id)
        self.assertEqual(second_inputs.window_id, second_window["id"])
        self.assertEqual(first_commit_id, second_candidate["id"])
        self.assertEqual(first_commit_id, json.loads(second_output.candidate_json)["id"])
        self.assertNotEqual(first_inputs.id, second_inputs.id)
        self.assertNotEqual(first_output.id, second_output.id)
        self.assertNotEqual(first_plan["id"], second_plan["id"])
        landed = ctx.store.connection.execute("SELECT * FROM promotions WHERE id='promotion-fixture-1'").fetchone()
        with self.assertRaisesRegex(ValueError, "intent"):
            provenance._validate_approval_authorization(
                ctx, landed, second_model, Candidate(
                    second_candidate["repository"], second_candidate["authority"], second_candidate["target"],
                    second_candidate["base"], tuple(second_candidate["parents"]), second_candidate["tree"],
                    second_candidate["commit"],
                ),
                json.loads(second_plan["policy"]),
            )

    def test_noop_candidate_has_no_historical_landing_edge(self):
        from test_trunk_candidates import TrunkCandidateFlowTests
        self.mirror.policy = render(parse(self.mirror.policy))
        ctx = TrunkCandidateFlowTests._context(self, (("lane-a", self.base),), scope="none", approvals=1)
        self.addCleanup(ctx.close)
        with audit.scope(ctx.store, method="release.execute", operation_id="trunk-noop-op", correlation_id="trunk-noop-corr"):
            window, permit, lease = TrunkCandidateFlowTests._window(self, ctx, "trunk-noop-op", "trunk-noop-corr")
            inputs, _ = trunk_candidates.freeze_inputs(ctx, "trunk-batch", window["id"], release_permit=permit)
            output, _ = trunk_candidates.build(ctx, inputs.id, release_permit=permit)
            _, plan = verifier.plan(ctx, "trunk-batch", "release", release_permit=permit)
            self.assertTrue(output.no_op)
            self.assertEqual(json.loads(output.candidate_json)["commit"], self.base)
            release_windows.close(ctx.store, window["id"], window["version"], "success",
                                  evidence={"fixture": "no-op only"}, permit=permit)
            ctx.store.release(lease)
        with self.assertRaisesRegex(ValueError, "no unique landed"):
            provenance.verify_landed_release_edge(
                ctx, Path(ctx.store.connection.execute("SELECT mirror FROM batches WHERE name='trunk-batch'").fetchone()[0]),
                str(self.mirror.upstream), "refs/heads/main", self.base, self.base,
            )
        self.assertEqual(ctx.store.connection.execute("SELECT count(*) FROM promotions WHERE plan_id=?", (plan["plan_id"],)).fetchone()[0], 0)

    def test_tampered_plan_binding_digest_cannot_validate_as_landed_edge(self):
        ctx, repository, _, inputs, _, _, candidate, _, _ = self._create_landed()
        ctx.store.connection.execute("DROP TRIGGER trunk_candidate_plan_bindings_no_update")
        plan_id = ctx.store.connection.execute("SELECT plan_id FROM promotions WHERE id='promotion-fixture-1'").fetchone()[0]
        ctx.store.connection.execute(
            "UPDATE trunk_candidate_plan_bindings SET input_digest=? WHERE plan_id=?",
            ("0" * 64, plan_id),
        )
        with self.assertRaisesRegex(ValueError, "binding digests"):
            provenance.verify_landed_release_edge(
                ctx, repository, str(self.mirror.upstream), candidate["target"], inputs.base, candidate["commit"],
            )

    def test_ci_signed_trunk_receipt_accepts_two_distinct_historical_approval_principals(self):
        ctx, repository, candidate = self._create_ci_landed()
        status, check = verifier.assess(ctx, ctx.store.connection.execute(
            "SELECT receipt_id FROM promotions WHERE id='promotion-ci-fixture-1'",
        ).fetchone()[0], target=candidate["target"], historical=True)
        self.assertEqual((status, check["outcome"]), ("evidence-valid", "passed"))
        result = provenance.verify_landed_release_edge(
            ctx, repository, str(self.mirror.upstream), candidate["target"], candidate["base"], candidate["commit"],
        )
        self.assertEqual(result[0], candidate["target"])

    def test_ci_trunk_plan_ignores_legacy_labels_and_records_trusted_principals(self):
        ctx, repository, candidate = self._create_ci_landed(legacy_label=True)
        rows = ctx.store.connection.execute(
            "SELECT by_identity, identity_kind FROM approvals ORDER BY by_identity",
        ).fetchall()
        self.assertEqual([tuple(row) for row in rows], [
            ("independent:one", "trusted-principal"), ("independent:two", "trusted-principal"),
        ])
        result = provenance.verify_landed_release_edge(
            ctx, repository, str(self.mirror.upstream), candidate["target"], candidate["base"], candidate["commit"],
        )
        self.assertEqual(result[0], candidate["target"])

    def test_ci_signed_trunk_receipt_rejects_distinct_approval_ids_from_one_principal(self):
        ctx, repository, candidate = self._create_ci_landed(duplicate_principal=True)
        with self.assertRaisesRegex(ValueError, "distinct non-author principals"):
            provenance.verify_landed_release_edge(
                ctx, repository, str(self.mirror.upstream), candidate["target"], candidate["base"], candidate["commit"],
            )


if __name__ == "__main__":
    unittest.main()
