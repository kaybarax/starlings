import json
import hashlib
import unittest

from fixtures import git
from starlings import provenance, release, signer, verifier
from starlings.batches import Failure
from starlings.contracts import ApprovalAuthorization, Receipt
from starlings.policy import render
from starlings.service import AuthorityContext, AuthorityService, ModeConfiguration, Request
import test_trunk_candidates


class TrunkReleaseCompositionTests(unittest.TestCase):
    """Exercise the public release owner on fictional bare Git and SQLite fixtures."""

    def setUp(self):
        self.fixture = test_trunk_candidates.TrunkCandidateFlowTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

    def prepare(self, *, no_op=False, local_bare=False, scope="full", approvals=0):
        lanes = (("lane-a", self.fixture.base),) if no_op else (("lane-a", self.fixture.tip_a),)
        ctx = self.fixture._context(lanes, scope=scope, approvals=approvals)
        local = ctx.root / "authority.git"
        git(ctx.root, "clone", "--quiet", "--mirror", str(self.fixture.mirror.upstream), str(local))
        with ctx.store.transaction() as tx:
            tx.execute("UPDATE batches SET authority=? WHERE name='trunk-batch'", (str(local),))
            tx.execute("UPDATE trusted_policies SET authority=? WHERE authority=?", (str(local), str(self.fixture.mirror.upstream)))
        if local_bare:
            row = ctx.store.connection.execute("SELECT policy FROM batches WHERE name='trunk-batch'").fetchone()
            policy = json.loads(row["policy"])
            policy["authority"] = {"mode": "local-bare"}
            source = render(policy).encode("utf-8")
            digest = hashlib.sha256(source).hexdigest()
            blob = ctx.root / "policy" / f"{digest}.toml"
            blob.write_bytes(source)
            blob.chmod(0o600)
            (ctx.directory / "starlings.toml").write_bytes(source)
            with ctx.store.transaction() as tx:
                tx.execute("UPDATE batches SET policy_digest=?,policy=? WHERE name='trunk-batch'", (digest, json.dumps(policy, sort_keys=True)))
                tx.execute("UPDATE trusted_policies SET digest=? WHERE authority=?", (digest, str(local)))
        provenance.set_active_baseline(
            ctx.store, local, str(local), "refs/heads/main", self.fixture.base,
            expected_version=0, expected_record_id=None,
        )
        signer.init(ctx.root)
        return ctx, local

    def call_release(self, ctx, local, mode, *, batch="trunk-batch"):
        try:
            return release.release(ctx, str(local), mode, batch=batch)
        except Failure as exc:
            return exc.status, exc

    def test_managed_release_requires_explicit_batch_before_window_or_target_write(self):
        ctx, local = self.prepare()
        before = git(local, "rev-parse", "refs/heads/main")
        missing_authority = ctx.root / "uncreated-authority.git"
        with self.assertRaises(Failure) as missing:
            release.release(ctx, str(missing_authority), "publish")
        self.assertEqual(missing.exception.code, "explicit-batch-required")
        self.assertFalse(missing_authority.exists())
        self.assertEqual(git(local, "rev-parse", "refs/heads/main"), before)
        self.assertEqual(ctx.store.connection.execute("SELECT COUNT(*) FROM release_windows").fetchone()[0], 0)

    def test_mirror_requires_publish_before_opening_window(self):
        ctx, local = self.prepare()
        before = git(local, "rev-parse", "refs/heads/main")
        with self.assertRaises(Failure) as missing:
            release.release(ctx, str(local), None, batch="trunk-batch")
        self.assertEqual(missing.exception.code, "publish-mode-required")
        self.assertEqual(git(local, "rev-parse", "refs/heads/main"), before)
        self.assertEqual(ctx.store.connection.execute("SELECT COUNT(*) FROM release_windows").fetchone()[0], 0)

    def test_direct_label_approval_is_refused_before_opening_window(self):
        # Trunk plans count only trusted-principal grants, so a label approval
        # from the direct library path could never satisfy the gate.
        ctx, local = self.prepare(approvals=1)
        before = git(local, "rev-parse", "refs/heads/main")
        with self.assertRaises(Failure) as refused:
            release.release(ctx, str(local), "publish", approve="review:label", batch="trunk-batch")
        self.assertEqual((refused.exception.status, refused.exception.code),
                         ("invalid", "label-approval-unsupported"))
        self.assertEqual(git(local, "rev-parse", "refs/heads/main"), before)
        self.assertEqual(ctx.store.connection.execute("SELECT COUNT(*) FROM release_windows").fetchone()[0], 0)
        self.assertEqual(ctx.store.connection.execute("SELECT COUNT(*) FROM approvals").fetchone()[0], 0)

    def test_mirror_release_runs_check_and_lands_through_one_provider_promotion(self):
        ctx, local = self.prepare()
        provider_before = git(self.fixture.mirror.upstream, "rev-parse", "refs/heads/main")
        status, result = self.call_release(ctx, local, "publish")
        self.assertEqual(status, "ok", result)
        self.assertEqual(result["state"], "published")
        self.assertEqual(result["topology"], "trunk-only")
        self.assertEqual(result["target"], "main")
        self.assertEqual(result["batch"], "trunk-batch")
        self.assertEqual(git(local, "rev-parse", "refs/heads/main"), result["commit"])
        self.assertEqual(git(self.fixture.mirror.upstream, "rev-parse", "refs/heads/main"), result["commit"])
        self.assertNotEqual(result["commit"], provider_before)
        window = ctx.store.connection.execute("SELECT * FROM release_windows WHERE id=?", (result["release_window"]["id"],)).fetchone()
        self.assertEqual((window["state"], window["outcome"]), ("closed", "success"))
        evidence = json.loads(window["evidence_json"])
        self.assertEqual(evidence["trunk_inputs_id"], result["trunk_inputs_id"])
        self.assertEqual(evidence["trunk_candidate_id"], result["trunk_candidate_id"])
        self.assertEqual(ctx.store.connection.execute("SELECT state FROM promotions WHERE plan_id=?", (result["plan_id"],)).fetchone()[0], "landed")
        self.assertEqual(ctx.store.connection.execute("SELECT state FROM authority_journal WHERE operation='trunk-provider'").fetchone()[0], "complete")

    def test_dry_run_checks_candidate_and_closes_without_target_or_provider_write(self):
        ctx, local = self.prepare()
        local_before = git(local, "rev-parse", "refs/heads/main")
        provider_before = git(self.fixture.mirror.upstream, "rev-parse", "refs/heads/main")
        status, result = self.call_release(ctx, local, "dry-run")
        self.assertEqual(status, "ok", result)
        self.assertEqual(result["state"], "verified")
        self.assertEqual(git(local, "rev-parse", "refs/heads/main"), local_before)
        self.assertEqual(git(self.fixture.mirror.upstream, "rev-parse", "refs/heads/main"), provider_before)
        self.assertEqual(ctx.store.connection.execute("SELECT COUNT(*) FROM promotions").fetchone()[0], 0)
        window = ctx.store.connection.execute("SELECT * FROM release_windows WHERE id=?", (result["release_window"]["id"],)).fetchone()
        self.assertEqual((window["state"], window["outcome"]), ("closed", "success"))

    def test_local_bare_noop_runs_gate_closes_as_noop_and_creates_no_promotion(self):
        ctx, local = self.prepare(no_op=True, local_bare=True)
        before = git(local, "rev-parse", "refs/heads/main")
        status, result = self.call_release(ctx, local, None)
        self.assertEqual(status, "ok", result)
        self.assertEqual(result["state"], "no-op")
        self.assertTrue(result["no_op"])
        self.assertFalse(result["written"])
        self.assertEqual(result["commit"], before)
        self.assertEqual(git(local, "rev-parse", "refs/heads/main"), before)
        self.assertEqual(ctx.store.connection.execute("SELECT COUNT(*) FROM promotions").fetchone()[0], 0)
        window = ctx.store.connection.execute("SELECT * FROM release_windows WHERE id=?", (result["release_window"]["id"],)).fetchone()
        self.assertEqual((window["state"], window["outcome"]), ("closed", "success"))
        evidence = json.loads(window["evidence_json"])
        self.assertTrue(evidence["no_op"])

    def test_local_bare_release_runs_check_and_lands_with_one_local_cas(self):
        ctx, local = self.prepare(local_bare=True)
        before = git(local, "rev-parse", "refs/heads/main")
        status, result = self.call_release(ctx, local, None)
        self.assertEqual(status, "ok", result)
        self.assertEqual(result["state"], "promoted")
        self.assertEqual(result["target"], "main")
        self.assertEqual(git(local, "rev-parse", "refs/heads/main"), result["commit"])
        self.assertNotEqual(result["commit"], before)
        self.assertEqual(ctx.store.connection.execute("SELECT COUNT(*) FROM authority_journal WHERE operation='trunk-provider'").fetchone()[0], 0)
        self.assertEqual(ctx.store.connection.execute("SELECT state FROM promotions WHERE plan_id=?", (result["plan_id"],)).fetchone()[0], "landed")

    def test_scope_none_dry_run_records_approval_gate_without_running_checks(self):
        ctx, local = self.prepare(no_op=True, local_bare=True, scope="none", approvals=1)
        before = git(local, "rev-parse", "refs/heads/main")
        status, result = self.call_release(ctx, local, "dry-run")
        self.assertEqual(status, "ok", result)
        self.assertEqual(result["state"], "awaiting-approvals")
        self.assertEqual(result["quality_checks"], "not-executed")
        self.assertEqual(result["required_approvals"], 1)
        self.assertEqual(result["eligible_approvals"], 0)
        self.assertEqual(result["commit"], before)
        self.assertEqual(git(local, "rev-parse", "refs/heads/main"), before)
        self.assertEqual(ctx.store.connection.execute("SELECT COUNT(*) FROM promotions").fetchone()[0], 0)
        plan = ctx.store.connection.execute("SELECT record FROM plans WHERE id=?", (result["plan_id"],)).fetchone()
        self.assertEqual(json.loads(plan["record"])["kind"], "approval-plan")

    def test_changed_trunk_after_check_stops_before_promotion(self):
        ctx, local = self.prepare()
        before = git(local, "rev-parse", "refs/heads/main")
        provider_before = git(self.fixture.mirror.upstream, "rev-parse", "refs/heads/main")

        def move_target(point, _facts):
            if point == "release-before-promote":
                git(local, "update-ref", "refs/heads/main", self.fixture.tip_a, before)

        ctx.hook = move_target
        status, failure = self.call_release(ctx, local, "publish")
        self.assertEqual(status, "blocked", failure)
        self.assertEqual(failure.code, "provenance-unexplained")
        self.assertEqual(git(self.fixture.mirror.upstream, "rev-parse", "refs/heads/main"), provider_before)
        self.assertEqual(ctx.store.connection.execute("SELECT COUNT(*) FROM promotions").fetchone()[0], 0)
        window = ctx.store.connection.execute("SELECT state,outcome FROM release_windows").fetchone()
        self.assertEqual((window["state"], window["outcome"]), ("closed", "failure"))

    def test_real_service_fence_accepts_own_local_cas_then_provider_confirmation(self):
        ctx, local = self.prepare()
        mode = ModeConfiguration.bootstrap({
            "deploymentMode": "cooperative", "modeGeneration": "trunk-composition-service-test",
            "modeConfigurationDigest": "sha256:" + "c" * 64,
        })
        authority_context = AuthorityContext(
            mode, principal_id="trunk-composition-service-principal",
            roles=frozenset({"staging", "policy_role", "coordinator"}), local_state_owner=True,
        )
        service = AuthorityService(ctx, authority_context, local)
        expected = service.call(Request("authority.fence.get", {"trunkBatch": "trunk-batch"}))
        self.assertTrue(expected.ok, expected.error)
        self.assertEqual(expected.data["topology"], "trunk-only")
        self.assertEqual(expected.data["targetRef"], "refs/heads/main")
        self.assertEqual(
            expected.data["expectedUpstreamTargetObjectId"],
            git(self.fixture.mirror.upstream, "rev-parse", "refs/heads/main"),
        )
        before = expected.data["expectedLocalTargetObjectId"]
        provider_before = expected.data["expectedUpstreamTargetObjectId"]
        response = service.submit(Request(
            "release.execute",
            {"releaseMode": "publish", "trunkBatch": "trunk-batch", "leaseSeconds": 600},
            expected.data,
            "trunk-composition-service-release-001",
        ))
        self.assertTrue(response.ok, response.error)
        self.assertEqual(response.operation_handle["state"], "succeeded")
        self.assertEqual(response.data["state"], "published")
        self.assertNotEqual(git(local, "rev-parse", "refs/heads/main"), before)
        self.assertEqual(git(local, "rev-parse", "refs/heads/main"), response.data["commit"])
        self.assertNotEqual(provider_before, response.data["commit"])
        self.assertEqual(
            git(self.fixture.mirror.upstream, "rev-parse", "refs/heads/main"),
            response.data["commit"],
        )
        self.assertEqual(ctx.store.connection.execute(
            "SELECT state FROM promotions WHERE plan_id=?", (response.data["planId"],),
        ).fetchone()[0], "landed")
        self.assertEqual(ctx.store.connection.execute(
            "SELECT state FROM authority_journal WHERE operation='trunk-provider'",
        ).fetchone()[0], "complete")
        window = ctx.store.connection.execute(
            "SELECT state,outcome FROM release_windows",
        ).fetchone()
        self.assertEqual((window["state"], window["outcome"]), ("closed", "success"))

    def test_real_service_fence_parks_trust_version_drift_before_provider_dispatch(self):
        ctx, local = self.prepare()
        mode = ModeConfiguration.bootstrap({
            "deploymentMode": "cooperative", "modeGeneration": "trunk-composition-stale-test",
            "modeConfigurationDigest": "sha256:" + "d" * 64,
        })
        authority_context = AuthorityContext(
            mode, principal_id="trunk-composition-stale-principal",
            roles=frozenset({"staging", "policy_role", "coordinator"}), local_state_owner=True,
        )
        service = AuthorityService(ctx, authority_context, local)
        expected = service.call(Request("authority.fence.get", {"trunkBatch": "trunk-batch"}))
        self.assertTrue(expected.ok, expected.error)
        old_provider = expected.data["expectedUpstreamTargetObjectId"]
        provider = self.fixture.mirror.upstream
        changed = []

        def rotate_trust_version_before_dispatch(point, _facts):
            if point == "trunk-provider-before-dispatch" and not changed:
                with ctx.store.transaction() as tx:
                    tx.execute(
                        "UPDATE trusted_policies SET seq=seq+1 WHERE authority=?", (str(local),),
                    )
                changed.append(True)

        ctx.hook = rotate_trust_version_before_dispatch
        response = service.submit(Request(
            "release.execute",
            {"releaseMode": "publish", "trunkBatch": "trunk-batch", "leaseSeconds": 600},
            expected.data,
            "trunk-composition-stale-release-001",
        ))
        self.assertTrue(changed, "the test must reach the provider pre-dispatch fence")
        self.assertFalse(response.ok)
        self.assertEqual(
            git(self.fixture.mirror.upstream, "rev-parse", "refs/heads/main"), old_provider,
        )
        self.assertNotEqual(
            git(provider, "rev-parse", "refs/heads/main"),
            git(local, "rev-parse", "refs/heads/main"),
        )
        journal = ctx.store.connection.execute(
            "SELECT state,details FROM authority_journal WHERE operation='trunk-provider'",
        ).fetchone()
        self.assertEqual(journal["state"], "complete")
        self.assertEqual(json.loads(journal["details"])["providerReadback"], "owner-fence-refused-before-dispatch")
        window = ctx.store.connection.execute(
            "SELECT state,outcome FROM release_windows",
        ).fetchone()
        self.assertEqual((window["state"], window["outcome"]), ("ambiguous", None))

    def test_real_service_refuses_tampered_prepared_provider_record_before_dispatch(self):
        for tamper in ("missing", "malformed", "foreign-operation", "stale-state", "wrong-proof", "wrong-authority",
                       "stale-time", "duplicate-key"):
            with self.subTest(tamper=tamper):
                self.setUp()
                ctx, local = self.prepare()
                service = self.make_trunk_service(ctx, local, f"trunk-dispatch-{tamper}")
                expected = service.call(Request("authority.fence.get", {"trunkBatch": "trunk-batch"}))
                self.assertTrue(expected.ok, expected.error)
                old = expected.data["expectedUpstreamTargetObjectId"]
                touched = []

                def tamper_before_dispatch(point, facts):
                    if point != "trunk-provider-before-dispatch":
                        return
                    with ctx.store.transaction() as tx:
                        journal = tx.execute("SELECT * FROM authority_journal WHERE id=?", (facts["journal_id"],)).fetchone()
                        self.assertEqual(journal["state"], "prepared")
                        prepared_details = json.loads(journal["details"])
                        self.assertEqual((prepared_details["dispatchVersion"], prepared_details["dispatchState"]), (1, "prepared"))
                        touched.append(journal["id"])
                        if tamper == "missing":
                            tx.execute("DELETE FROM authority_journal WHERE id=?", (journal["id"],))
                        elif tamper == "stale-state":
                            tx.execute("UPDATE authority_journal SET state='complete' WHERE id=?", (journal["id"],))
                        elif tamper == "stale-time":
                            tx.execute("UPDATE authority_journal SET created=0,updated=0 WHERE id=?", (journal["id"],))
                        else:
                            details = json.loads(journal["details"])
                            if tamper == "malformed":
                                encoded = "[]"
                            elif tamper == "duplicate-key":
                                encoded = '{"operationId":"foreign-operation",' + journal["details"][1:]
                            else:
                                if tamper == "foreign-operation":
                                    details["operationId"] = "foreign-operation"
                                elif tamper == "wrong-authority":
                                    details["authority"] += ".foreign"
                                else:
                                    proof = json.loads(bytes.fromhex(details["proofBytes"]))
                                    proof["windowId"] = "foreign-window"
                                    raw = json.dumps(proof, sort_keys=True, separators=(",", ":")).encode("ascii")
                                    details["proofBytes"] = raw.hex()
                                    details["proofSha256"] = hashlib.sha256(raw).hexdigest()
                                encoded = json.dumps(details)
                            tx.execute("UPDATE authority_journal SET details=? WHERE id=?", (encoded, journal["id"]))

                ctx.hook = tamper_before_dispatch
                response = service.submit(Request(
                    "release.execute", {"releaseMode": "publish", "trunkBatch": "trunk-batch"},
                    expected.data, f"trunk-dispatch-{tamper}",
                ))
                self.assertEqual(len(touched), 1)
                self.assertFalse(response.ok)
                self.assertEqual(git(self.fixture.mirror.upstream, "rev-parse", "refs/heads/main"), old)
                self.assertNotEqual(git(local, "rev-parse", "refs/heads/main"), old)
                self.assertEqual(ctx.store.connection.execute("SELECT state FROM promotions").fetchone()[0], "intent")
                self.assertEqual(ctx.store.connection.execute("SELECT state FROM release_windows").fetchone()[0], "ambiguous")

    def make_trunk_service(self, ctx, local, generation):
        mode = ModeConfiguration.bootstrap({
            "deploymentMode": "cooperative", "modeGeneration": generation,
            "modeConfigurationDigest": "sha256:" + "e" * 64,
        })
        authority_context = AuthorityContext(
            mode, principal_id=f"{generation}-principal",
            roles=frozenset({"staging", "policy_role", "coordinator"}), local_state_owner=True,
        )
        return AuthorityService(ctx, authority_context, local)

    def test_real_service_local_bare_fence_checks_signed_ci_and_one_local_cas(self):
        ctx, local = self.prepare(local_bare=True)
        service = self.make_trunk_service(ctx, local, "trunk-composition-local-service")
        expected = service.call(Request("authority.fence.get", {"trunkBatch": "trunk-batch"}))
        self.assertTrue(expected.ok, expected.error)
        self.assertEqual(expected.data["targetRef"], "refs/heads/main")
        self.assertIsNone(expected.data["expectedUpstreamTargetObjectId"])
        before = expected.data["expectedLocalTargetObjectId"]
        response = service.submit(Request(
            "release.execute",
            {"releaseMode": "promote", "trunkBatch": "trunk-batch", "leaseSeconds": 600},
            expected.data,
            "trunk-composition-local-service-001",
        ))
        self.assertTrue(response.ok, response.error)
        self.assertEqual(response.operation_handle["state"], "succeeded")
        self.assertEqual(response.data["state"], "promoted")
        self.assertEqual(response.data["completedSteps"], [
            "freeze-inputs", "build-candidate", "plan", "run", "check", "promote",
        ])
        self.assertEqual(response.data["commit"], git(local, "rev-parse", "refs/heads/main"))
        self.assertNotEqual(response.data["commit"], before)
        receipt_row = ctx.store.connection.execute(
            "SELECT record,signature FROM receipts WHERE id=?", (response.data["receiptId"],),
        ).fetchone()
        receipt = Receipt.from_dict(json.loads(receipt_row["record"]))
        self.assertEqual(receipt.outcome, "passed")
        self.assertTrue(signer.verify(ctx.root, receipt.payload(), receipt_row["signature"]))
        self.assertEqual(ctx.store.connection.execute(
            "SELECT state FROM promotions WHERE plan_id=?", (response.data["planId"],),
        ).fetchone()[0], "landed")
        self.assertEqual(ctx.store.connection.execute(
            "SELECT COUNT(*) FROM authority_journal WHERE operation='trunk-provider'",
        ).fetchone()[0], 0)

    def test_real_service_local_bare_noop_runs_ci_gate_without_write(self):
        ctx, local = self.prepare(no_op=True, local_bare=True)
        service = self.make_trunk_service(ctx, local, "trunk-composition-noop-service")
        expected = service.call(Request("authority.fence.get", {"trunkBatch": "trunk-batch"}))
        self.assertTrue(expected.ok, expected.error)
        self.assertIsNone(expected.data["expectedUpstreamTargetObjectId"])
        before = expected.data["expectedLocalTargetObjectId"]
        response = service.submit(Request(
            "release.execute",
            {"releaseMode": "promote", "trunkBatch": "trunk-batch", "leaseSeconds": 600},
            expected.data,
            "trunk-composition-noop-service-001",
        ))
        self.assertTrue(response.ok, response.error)
        self.assertEqual(response.operation_handle["state"], "succeeded")
        self.assertEqual(response.data["state"], "no-op")
        self.assertIn("check", response.data["completedSteps"])
        self.assertEqual(response.data["commit"], before)
        self.assertEqual(git(local, "rev-parse", "refs/heads/main"), before)
        self.assertEqual(ctx.store.connection.execute("SELECT COUNT(*) FROM promotions").fetchone()[0], 0)
        check_status, checked = verifier.check(ctx, response.data["receiptId"])
        self.assertEqual((check_status, checked["status"]), ("ok", "valid"))
        window = ctx.store.connection.execute(
            "SELECT state,outcome FROM release_windows",
        ).fetchone()
        self.assertEqual((window["state"], window["outcome"]), ("closed", "success"))

    def test_real_service_noop_proof_is_durable_before_close_and_terminal_response(self):
        for scope, local_bare in (("full", True), ("full", False), ("none", True)):
            with self.subTest(scope=scope, local_bare=local_bare):
                self.setUp()
                ctx, local = self.prepare(no_op=True, local_bare=local_bare, scope=scope, approvals=1)
                release_mode = "promote" if local_bare else "publish"
                service = self.make_trunk_service(ctx, local, f"trunk-noop-proof-{scope}-{release_mode}")
                expected = service.call(Request("authority.fence.get", {"trunkBatch": "trunk-batch"}))
                self.assertTrue(expected.ok, expected.error)
                observed = []

                def observe_durable_proof(point, facts):
                    if point != "release-trunk-noop-proof-recorded":
                        return
                    connection = ctx.store.connection
                    self.assertFalse(connection.in_transaction)
                    window = connection.execute("SELECT * FROM release_windows WHERE id=?", (facts["window_id"],)).fetchone()
                    operation = connection.execute("SELECT * FROM operations WHERE id=?", (window["operation_id"],)).fetchone()
                    self.assertEqual(window["state"], "open")
                    self.assertIsNone(operation["terminal_json"])
                    rows = connection.execute(
                        "SELECT * FROM audit_events WHERE operation_id=? AND event='check-evidence'",
                        (operation["id"],),
                    ).fetchall()
                    events = [json.loads(row["record"]) for row in rows]
                    event, = (item for item in events if item.get("evidenceId") == facts["evidence_id"])
                    self.assertEqual(event["method"], "release.execute")
                    self.assertEqual(event["operationId"], operation["id"])
                    self.assertEqual(event["outcome"], "passed")
                    self.assertEqual(connection.execute("SELECT COUNT(*) FROM promotions").fetchone()[0], 0)
                    observed.append(event)

                ctx.hook = observe_durable_proof
                response = service.submit(Request(
                    "release.execute",
                    {"releaseMode": release_mode, "trunkBatch": "trunk-batch", "approvalReview": "Reviewed the frozen no-op"},
                    expected.data, f"trunk-noop-proof-{scope}-{release_mode}",
                ))
                self.assertTrue(response.ok, response.error)
                self.assertEqual(response.data["state"], "no-op")
                self.assertEqual(git(local, "rev-parse", "refs/heads/main"), expected.data["expectedLocalTargetObjectId"])
                if not local_bare:
                    self.assertEqual(git(self.fixture.mirror.upstream, "rev-parse", "refs/heads/main"),
                                     expected.data["expectedUpstreamTargetObjectId"])
                    self.assertEqual(ctx.store.connection.execute(
                        "SELECT COUNT(*) FROM authority_journal WHERE operation='trunk-provider'",
                    ).fetchone()[0], 0)
                event, = observed
                connection = ctx.store.connection
                window = connection.execute("SELECT * FROM release_windows").fetchone()
                plan = connection.execute("SELECT * FROM plans WHERE id=?", (response.data["planId"],)).fetchone()
                frozen = release.release_windows.frozen_inputs(ctx.store, window["id"])["inputs"]["trunk"]
                approval, = connection.execute("SELECT id FROM approvals WHERE plan_id=?", (plan["id"],)).fetchall()
                if scope == "none":
                    authorization, = connection.execute("SELECT * FROM approval_authorizations").fetchall()
                    record = json.loads(authorization["record"])
                    typed = ApprovalAuthorization(
                        record["plan_id"], record["candidate_id"], record["target"], record["base"], record["commit"],
                        record["policy_digest"], record["required"], tuple(tuple(item) for item in record["approvals"]),
                        record["intent_at"],
                    )
                    self.assertEqual(record, typed.to_dict())
                    proof_id = typed.id
                    self.assertEqual(authorization["id"], proof_id)
                    self.assertEqual(json.loads(authorization["approvals"]), [approval["id"]])
                else:
                    proof_id = response.data["receiptId"]
                refs = [f"release-window:{window['id']}", "batch:trunk-batch", plan["id"],
                        plan["candidate_id"], frozen["input_id"], frozen["candidate_id"], proof_id, approval["id"]]
                self.assertEqual(event["resourceRefs"], refs)
                encoded = json.dumps({"resourceRefs": refs, "outcome": "passed"}, sort_keys=True, separators=(",", ":")).encode("ascii")
                self.assertEqual(event["evidenceId"], "trunk-noop:v1:" + hashlib.sha256(encoded).hexdigest())

    def test_real_service_noop_without_required_approval_has_no_proof(self):
        ctx, local = self.prepare(no_op=True, local_bare=True, scope="none", approvals=1)
        service = self.make_trunk_service(ctx, local, "trunk-noop-missing-approval")
        expected = service.call(Request("authority.fence.get", {"trunkBatch": "trunk-batch"}))
        self.assertTrue(expected.ok, expected.error)
        response = service.submit(Request(
            "release.execute", {"releaseMode": "promote", "trunkBatch": "trunk-batch"},
            expected.data, "trunk-noop-missing-approval",
        ))
        self.assertFalse(response.ok)
        self.assertEqual(response.error.details["ownerCode"], "approval-required")
        connection = ctx.store.connection
        self.assertEqual(connection.execute("SELECT COUNT(*) FROM approval_authorizations").fetchone()[0], 0)
        self.assertEqual(connection.execute("SELECT COUNT(*) FROM audit_events WHERE event='check-evidence'").fetchone()[0], 0)
        self.assertEqual(connection.execute("SELECT COUNT(*) FROM promotions").fetchone()[0], 0)
        self.assertEqual(git(local, "rev-parse", "refs/heads/main"), expected.data["expectedLocalTargetObjectId"])

    def test_real_service_scope_none_approval_only_dry_run_uses_nullable_upstream_fence(self):
        ctx, local = self.prepare(no_op=True, local_bare=True, scope="none", approvals=1)
        service = self.make_trunk_service(ctx, local, "trunk-composition-approval-service")
        expected = service.call(Request("authority.fence.get", {"trunkBatch": "trunk-batch"}))
        self.assertTrue(expected.ok, expected.error)
        self.assertIsNone(expected.data["expectedUpstreamTargetObjectId"])
        before = expected.data["expectedLocalTargetObjectId"]
        response = service.submit(Request(
            "release.execute",
            {"releaseMode": "dry-run", "trunkBatch": "trunk-batch", "leaseSeconds": 600},
            expected.data,
            "trunk-composition-approval-service-001",
        ))
        self.assertTrue(response.ok, response.error)
        self.assertEqual(response.data["state"], "awaiting-approvals")
        self.assertEqual(response.data["releaseMode"], "dry-run")
        self.assertEqual(response.data["completedSteps"], ["freeze-inputs", "build-candidate", "plan"])
        self.assertEqual(response.data["commit"], before)
        self.assertEqual(git(local, "rev-parse", "refs/heads/main"), before)
        self.assertEqual(ctx.store.connection.execute("SELECT COUNT(*) FROM receipts").fetchone()[0], 0)
        self.assertEqual(ctx.store.connection.execute("SELECT COUNT(*) FROM promotions").fetchone()[0], 0)
        plan = ctx.store.connection.execute(
            "SELECT record FROM plans WHERE id=?", (response.data["planId"],),
        ).fetchone()
        self.assertEqual(json.loads(plan["record"])["kind"], "approval-plan")

    def make_recovery_service(self, ctx, local, generation):
        mode = ModeConfiguration.bootstrap({
            "deploymentMode": "cooperative", "modeGeneration": generation,
            "modeConfigurationDigest": "sha256:" + "f" * 64,
        })
        authority_context = AuthorityContext(
            mode, principal_id=f"{generation}-principal", roles=frozenset({"coordinator"}),
        )
        return AuthorityService(ctx, authority_context, local)

    def reconcile_ambiguous_window(self, ctx, local, window_id, generation):
        coordinator = self.make_recovery_service(ctx, local, generation)
        fence = coordinator.call(Request(
            "recovery.fence.get", {"resourceType": "release-window", "windowId": window_id},
        ))
        if not fence.ok:
            from starlings import service_recovery_window_read
            import hashlib
            from starlings import release_windows
            window = ctx.store.connection.execute(
                "SELECT * FROM release_windows WHERE id=?", (window_id,),
            ).fetchone()
            binding = release_windows._window_binding(ctx.store, window)
            leases = [dict(row) for row in ctx.store.connection.execute(
                "SELECT resource,owner,expires FROM leases WHERE resource LIKE 'target:%' OR resource=?",
                ("release-window:" + window_id,),
            ).fetchall()]
            owner_lease = ctx.store.connection.execute(
                "SELECT owner,token,expires FROM leases WHERE resource=?",
                ("release-window:" + window_id,),
            ).fetchone()
            frozen = release_windows.frozen_inputs(ctx.store, window_id)
            prefix = f"target:{coordinator.authority}:"
            protected = binding.get("protectedTargets")
            diagnostics = {
                "state": window["state"], "closed": window["closed"],
                "version": window["version"], "target": window["target"],
                "request_digest_length": len(window["request_digest"]),
                "binding": binding, "now": ctx.store.clock(), "leases": leases,
                "authority_digest_matches": binding.get("authorityDigest") == hashlib.sha256(
                    window["authority"].encode("utf-8"),
                ).hexdigest(),
                "binding_matches": {
                    "resource": binding.get("resource") == "release-window:" + window_id,
                    "request_digest": binding.get("requestDigest") == window["request_digest"],
                    "target": binding.get("target") == window["target"],
                    "owner": binding.get("owner") == window["operation_id"],
                    "correlation": binding.get("correlationId") == window["correlation_id"],
                    "deadline": type(binding.get("deadline")) in (int, float),
                    "seconds": type(binding.get("seconds")) is int and 0 < binding["seconds"] <= 86400,
                    "version": type(window["version"]) is int and window["version"] >= 1,
                    "target_ref": type(window["target"]) is str and window["target"].startswith("refs/heads/"),
                },
                "owner_token_matches": hashlib.sha256(owner_lease["token"].encode("ascii")).hexdigest() == binding["tokenDigest"],
                "protected_valid": type(protected) is list and all(
                    type(resource) is str and resource.startswith(prefix)
                    and resource[len(prefix):].startswith("refs/heads/") for resource in protected
                ),
                "protected_live": [dict(row) for row in ctx.store.connection.execute(
                    "SELECT resource,expires FROM leases WHERE resource IN ("
                    + ",".join("?" for _ in protected) + ")", protected,
                ).fetchall()],
                "input_digest_matches": frozen is not None and hashlib.sha256(json.dumps(
                    frozen["inputs"], sort_keys=True, separators=(",", ":"), allow_nan=False,
                ).encode("utf-8")).hexdigest() == frozen["digest"],
                "observed": git(local, "rev-parse", window["target"]),
            }
            direct = service_recovery_window_read.fence(coordinator, Request(
                "recovery.fence.get", {"resourceType": "release-window", "windowId": window_id},
            ))
            self.fail(f"window recovery fence failed: {fence.error}; direct={direct}; facts={diagnostics}")
        response = coordinator.call(Request(
            "recovery.reconcile",
            {"resourceType": "release-window", "windowId": window_id,
             "requestDigest": fence.data["requestDigest"],
             "inputDigest": fence.data["inputDigest"],
             "evidenceRef": "fixture:trunk-window-recovery"},
            {"resourceVersion": fence.data["resourceVersion"],
             "expectedRef": fence.data["targetRef"],
             "expectedObjectId": fence.data["observedObjectId"]},
        ))
        return response

    def expire_recovery_leases(self, ctx, local, window_id):
        with ctx.store.transaction() as tx:
            tx.execute(
                "UPDATE leases SET expires=0 WHERE resource IN (?, ?)",
                ("release-window:" + window_id, f"target:{local}:refs/heads/main"),
            )

    def test_real_service_recovery_reconciles_exact_completed_mirror_proof(self):
        ctx, local = self.prepare()
        service = self.make_trunk_service(ctx, local, "trunk-window-recovery-success")
        fence = service.call(Request("authority.fence.get", {"trunkBatch": "trunk-batch"}))
        self.assertTrue(fence.ok, fence.error)
        release_response = service.submit(Request(
            "release.execute",
            {"releaseMode": "publish", "trunkBatch": "trunk-batch", "leaseSeconds": 600},
            fence.data,
            "trunk-window-recovery-success-release",
        ))
        self.assertTrue(release_response.ok, release_response.error)
        window_id = release_response.data["releaseWindowId"]
        with ctx.store.transaction() as tx:
            tx.execute(
                "UPDATE release_windows SET state='ambiguous',outcome=NULL,closed=NULL WHERE id=?",
                (window_id,),
            )
        self.expire_recovery_leases(ctx, local, window_id)
        reconciled = self.reconcile_ambiguous_window(
            ctx, local, window_id, "trunk-window-recovery-coordinator",
        )
        self.assertTrue(reconciled.ok, reconciled.error)
        self.assertEqual(reconciled.data["outcome"], "reconciled")
        self.assertEqual(reconciled.data["evidence"]["resolution"], "landed")
        self.assertEqual(
            reconciled.data["evidence"]["basis"],
            "same-operation-trunk-promotion-and-provider-proof",
        )
        self.assertEqual(
            git(self.fixture.mirror.upstream, "rev-parse", "refs/heads/main"),
            release_response.data["commit"],
        )
        window = ctx.store.connection.execute(
            "SELECT state,outcome FROM release_windows WHERE id=?", (window_id,),
        ).fetchone()
        self.assertEqual((window["state"], window["outcome"]), ("closed", "reconciled"))

    def test_real_service_recovery_leaves_local_only_prepared_provider_phase_ambiguous(self):
        ctx, local = self.prepare()
        service = self.make_trunk_service(ctx, local, "trunk-window-recovery-pending")
        fence = service.call(Request("authority.fence.get", {"trunkBatch": "trunk-batch"}))
        self.assertTrue(fence.ok, fence.error)
        provider_before = fence.data["expectedUpstreamTargetObjectId"]

        def interrupt_before_provider_dispatch(point, _facts):
            if point == "trunk-provider-before-dispatch":
                raise RuntimeError("fixture interruption before provider dispatch")

        ctx.hook = interrupt_before_provider_dispatch
        response = service.submit(Request(
            "release.execute",
            {"releaseMode": "publish", "trunkBatch": "trunk-batch", "leaseSeconds": 600},
            fence.data,
            "trunk-window-recovery-pending-release",
        ))
        self.assertFalse(response.ok)
        window = ctx.store.connection.execute(
            "SELECT id,state,outcome FROM release_windows",
        ).fetchone()
        self.assertEqual(window["state"], "ambiguous")
        self.assertEqual(
            git(self.fixture.mirror.upstream, "rev-parse", "refs/heads/main"), provider_before,
        )
        local_after = git(local, "rev-parse", "refs/heads/main")
        self.assertNotEqual(local_after, provider_before)
        promotion = ctx.store.connection.execute(
            "SELECT state,new FROM promotions",
        ).fetchone()
        self.assertIn(promotion["state"], {"intent", "ambiguous"})
        self.assertEqual(promotion["new"], local_after)
        provider_journal = ctx.store.connection.execute(
            "SELECT state,details FROM authority_journal WHERE operation='trunk-provider'",
        ).fetchone()
        self.assertEqual(provider_journal["state"], "prepared")
        prepared_details = json.loads(provider_journal["details"])
        self.assertEqual((prepared_details["dispatchVersion"], prepared_details["dispatchState"]), (1, "prepared"))
        self.expire_recovery_leases(ctx, local, window["id"])
        reconciled = self.reconcile_ambiguous_window(
            ctx, local, window["id"], "trunk-window-recovery-pending-coordinator",
        )
        self.assertTrue(reconciled.ok, reconciled.error)
        self.assertEqual(reconciled.data["outcome"], "ambiguous")
        self.assertEqual(reconciled.data["state"], "ambiguous")
        self.assertEqual(
            git(self.fixture.mirror.upstream, "rev-parse", "refs/heads/main"), provider_before,
        )


if __name__ == "__main__":
    unittest.main()
