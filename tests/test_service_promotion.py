"""Focused tests for promotion's service fence and owner classifications."""

from __future__ import annotations

import base64
import json
import unittest
from pathlib import Path
from unittest.mock import patch

from fixtures import Fixture
from starlings import batches, gitops, promotion, runner, signer, verifier
from starlings.service import AuthorityContext, AuthorityService, InProcessClient, ModeConfiguration, Request
from starlings import service_promotion

from test_service_quality import policy_text, stage_fixture


def _service(fixture, *, principal="promotion-owner"):
    ctx = fixture.context()
    mode = ModeConfiguration.bootstrap({
        "deploymentMode": "cooperative", "modeGeneration": "promotion-test",
        "modeConfigurationDigest": "sha256:" + "b" * 64,
    })
    trusted = AuthorityContext(mode, principal_id=principal, roles=frozenset({"policy_role", "staging"}))
    return ctx, AuthorityService(ctx, trusted, fixture.authority)


def _policy(*, approval_only=False):
    text = policy_text()
    if approval_only:
        from starlings.policy import parse, render
        policy = parse(text)
        policy["gates"]["staging"]["scope"] = "none"
        policy["gates"]["staging"]["checks"] = []
        policy["gates"]["staging"]["approvals"] = 1
        text = render(policy)
    return text


def _ready(fixture, *, approval_only=False, approve=True):
    with fixture.context() as ctx:
        verifier.trust(ctx, str(fixture.authority), fixture.head("dev"), "review:policy")
        signer.init(ctx.root)
    stage_fixture(fixture)
    with fixture.context() as ctx:
        plan = verifier.plan(ctx, "b1", "staging")[1]
        if plan["plan"]["kind"] == "approval-plan" and approve:
            promotion.approve_principal(ctx, plan["plan_id"], "reviewer", 86400, "review:promotion")
        elif plan["plan"]["kind"] != "approval-plan":
            run = runner.run(ctx, plan["plan_id"])[1]
            plan["receipt_id"] = run["receipt_id"]
    return plan


def _request(service, plan, *, key="promotion-key-01", allow_unprotected=False):
    receipt_id = plan.get("receipt_id")
    fenced = service_promotion.current_fence(service, plan["plan_id"], receipt_id)
    if not fenced.ok:
        raise AssertionError(fenced.error)
    data = fenced.data
    expected = {name: data[name] for name in (
        "resourceVersion", "expectedRef", "expectedObjectId", "policyDigest", "candidateId",
    )}
    args = {"planId": plan["plan_id"], "allowUnprotected": allow_unprotected}
    if receipt_id is not None:
        args["receiptId"] = receipt_id
    return Request(service_promotion.METHOD, args, expected, key), data


class PromotionServiceFoundationTests(unittest.TestCase):
    def make(self, *, approval_only=False):
        fixture = Fixture(policy=_policy(approval_only=approval_only))
        self.addCleanup(fixture.close)
        plan = _ready(fixture, approval_only=approval_only)
        ctx, service = _service(fixture)
        self.addCleanup(ctx.close)
        return fixture, ctx, service, plan

    def test_current_fence_and_request_require_exact_target_candidate_and_policy_values(self):
        _fixture, _ctx, service, plan = self.make()
        request, fence = _request(service, plan)
        self.assertEqual(service_promotion.validate(service, request), None)
        self.assertEqual(fence["candidateId"], plan["candidate"]["id"])
        changed = Request(request.method, dict(request.arguments),
                          dict(request.expected, expectedObjectId="0" * 40), request.idempotency_key)
        self.assertEqual(service_promotion.validate(service, changed).error.code, "stale_candidate")
        malformed = Request(request.method, dict(request.arguments),
                            {key: value for key, value in request.expected.items() if key != "policyDigest"},
                            request.idempotency_key)
        self.assertEqual(service_promotion.validate(service, malformed).error.code, "invalid_request")

    def test_approval_only_plan_uses_none_receipt_and_real_journal_reference(self):
        fixture, ctx, service, plan = self.make(approval_only=True)
        request, fence = _request(service, plan)
        guard = service_promotion._owner_fence_guard(service, request.expected, plan["plan_id"], None)
        _status, result = promotion.promote(
            ctx, plan["plan_id"], None, owner="operation:approval-only",
            _service_fence=guard,
        )
        self.assertEqual(result["state"], "landed")
        self.assertEqual(result["proof_kind"], "approval-authorization")
        self.assertIsNone(ctx.store.connection.execute("SELECT receipt_id FROM promotions").fetchone()["receipt_id"])
        self.assertTrue(ctx.store.connection.execute(
            "SELECT 1 FROM promotions WHERE id = ? AND state = 'landed'",
            (result["promotion_id"],),
        ).fetchone())
        self.assertEqual(gitops.ref_value(fixture.authority, fence["expectedRef"]), result["landed"]["commit"])

    def test_insufficient_approval_remains_blocked_and_does_not_write(self):
        # Generate an approval-only plan without granting an eligible approval.
        from starlings.policy import parse, render
        text = parse(policy_text())
        text["gates"]["staging"]["scope"] = "none"
        text["gates"]["staging"]["checks"] = []
        text["gates"]["staging"]["approvals"] = 1
        fixture = Fixture(policy=render(text))
        self.addCleanup(fixture.close)
        with fixture.context() as ctx:
            verifier.trust(ctx, str(fixture.authority), fixture.head("dev"), "review:policy")
            signer.init(ctx.root)
        stage_fixture(fixture)
        with fixture.context() as ctx:
            plan = verifier.plan(ctx, "b1", "staging")[1]
            before = gitops.ref_value(fixture.authority, plan["target"])
            with self.assertRaises(batches.Failure) as caught:
                promotion.promote(ctx, plan["plan_id"], None, owner="operation:approval-short")
            self.assertEqual((caught.exception.status, caught.exception.code), ("blocked", "approval-required"))
            self.assertEqual(gitops.ref_value(fixture.authority, plan["target"]), before)

    def test_owner_rechecks_trust_sequence_after_acceptance_before_ref_effect(self):
        fixture, ctx, service, plan = self.make()
        request, _fence = _request(service, plan)
        self.assertIsNone(service_promotion.validate(service, request))
        original = ctx.store.connection.execute(
            "SELECT seq,digest,commit_sha,review FROM trusted_policies WHERE authority=? ORDER BY seq DESC LIMIT 1",
            (str(fixture.authority),),
        ).fetchone()
        policy_commit = fixture.external_commit(
            "dev", "starlings.toml", (fixture.seed / "starlings.toml").read_text() + "\n# retrust ABA fixture\n",
        )
        new_trust = verifier.trust(
            ctx, str(fixture.authority), policy_commit, "review:trust-aba-new", original["digest"],
        )[1]
        verifier.trust(
            ctx, str(fixture.authority), original["commit_sha"], "review:trust-aba-back", new_trust["digest"],
        )
        before = gitops.ref_value(fixture.authority, request.expected["expectedRef"])
        guard = service_promotion._owner_fence_guard(
            service, request.expected, plan["plan_id"], plan["receipt_id"],
        )
        with self.assertRaises(batches.Failure) as caught:
            promotion.promote(ctx, plan["plan_id"], plan["receipt_id"],
                              owner="operation:trust-aba", _service_fence=guard)
        self.assertEqual(caught.exception.code, "service-fence-stale")
        self.assertEqual(gitops.ref_value(fixture.authority, request.expected["expectedRef"]), before)
        self.assertEqual(ctx.store.connection.execute(
            "SELECT COUNT(*) FROM promotions WHERE plan_id=?", (plan["plan_id"],),
        ).fetchone()[0], 0)

    def test_owner_rechecks_exact_expected_head_after_acceptance(self):
        fixture, ctx, service, plan = self.make()
        request, _fence = _request(service, plan)
        self.assertIsNone(service_promotion.validate(service, request))
        # Move the target after acceptance. The promotion owner must retain stale truth.
        branch = request.expected["expectedRef"].removeprefix("refs/heads/")
        new_head = fixture.external_commit(branch, "ledger.txt", "external = 2\n")
        guard = service_promotion._owner_fence_guard(
            service, request.expected, plan["plan_id"], plan["receipt_id"],
        )
        with self.assertRaises(batches.Failure) as caught:
            promotion.promote(ctx, plan["plan_id"], plan["receipt_id"],
                              owner="operation:head-race", _service_fence=guard)
        self.assertEqual(caught.exception.code, "service-fence-stale")
        self.assertEqual(gitops.ref_value(fixture.authority, request.expected["expectedRef"]), new_head)
        self.assertEqual(ctx.store.connection.execute(
            "SELECT COUNT(*) FROM promotions WHERE plan_id=?", (plan["plan_id"],),
        ).fetchone()[0], 0)

    def test_owner_rechecks_late_head_movement_for_ci_and_approval_only(self):
        for approval_only in (False, True):
            with self.subTest(approval_only=approval_only):
                fixture = Fixture(policy=_policy(approval_only=approval_only))
                try:
                    plan = _ready(fixture, approval_only=approval_only)
                    ctx, service = _service(fixture)
                    try:
                        request, fence = _request(service, plan)
                        self.assertIsNone(service_promotion.validate(service, request))
                        branch = fence["expectedRef"].removeprefix("refs/heads/")
                        def move_at_write(point, _info):
                            if point == "before-write":
                                fixture.external_commit(branch, "ledger.txt", "external = late-head\n")
                        ctx.hook = move_at_write
                        guard = service_promotion._owner_fence_guard(
                            service, request.expected, plan["plan_id"], plan.get("receipt_id"),
                        )
                        with patch("starlings.promotion.gitops.ref_transaction") as ref_write:
                            with self.assertRaises(batches.Failure) as caught:
                                promotion.promote(
                                    ctx, plan["plan_id"], plan.get("receipt_id"),
                                    owner="operation:late-head", _service_fence=guard,
                                )
                        self.assertEqual(caught.exception.code, "service-fence-stale")
                        self.assertEqual(caught.exception.data["state"], "not-applied")
                        self.assertNotEqual(
                            gitops.ref_value(fixture.authority, fence["expectedRef"]),
                            fence["expectedObjectId"],
                        )
                        ref_write.assert_not_called()
                        journal = ctx.store.connection.execute(
                            "SELECT state FROM promotions WHERE id=?",
                            (caught.exception.data["promotion_id"],),
                        ).fetchone()
                        self.assertEqual(journal["state"], "not-applied")
                    finally:
                        ctx.close()
                finally:
                    fixture.close()

    def test_late_trust_aba_after_intent_is_not_applied_and_returns_journal_reference(self):
        for approval_only in (False, True):
            with self.subTest(approval_only=approval_only):
                fixture = Fixture(policy=_policy(approval_only=approval_only))
                try:
                    plan = _ready(fixture, approval_only=approval_only)
                    ctx, service = _service(fixture)
                    try:
                        request, _fence = _request(service, plan)
                        self.assertIsNone(service_promotion.validate(service, request))
                        trusted = ctx.store.connection.execute(
                            "SELECT seq,digest,commit_sha,review,previous_digest,trusted_at "
                            "FROM trusted_policies WHERE authority=? ORDER BY seq DESC LIMIT 1",
                            (str(fixture.authority),),
                        ).fetchone()

                        def retrust_at_write(point, _info):
                            if point == "before-write":
                                with ctx.store.transaction() as connection:
                                    connection.execute(
                                        "INSERT INTO trusted_policies(authority,digest,commit_sha,review,previous_digest,trusted_at) "
                                        "VALUES (?,?,?,?,?,?)",
                                        (str(fixture.authority), trusted["digest"], trusted["commit_sha"],
                                         "review:late-trust-aba", trusted["previous_digest"], ctx.store.clock()),
                                    )

                        ctx.hook = retrust_at_write
                        before = gitops.ref_value(fixture.authority, request.expected["expectedRef"])
                        guard = service_promotion._owner_fence_guard(
                            service, request.expected, plan["plan_id"], plan.get("receipt_id"),
                        )
                        with self.assertRaises(batches.Failure) as caught:
                            promotion.promote(
                                ctx, plan["plan_id"], plan.get("receipt_id"),
                                owner="operation:late-trust-aba", _service_fence=guard,
                            )
                        self.assertEqual(caught.exception.code, "service-fence-stale")
                        self.assertEqual(caught.exception.data["state"], "not-applied")
                        self.assertTrue(caught.exception.data["promotion_id"].startswith("promotion-"))
                        self.assertEqual(gitops.ref_value(fixture.authority, request.expected["expectedRef"]), before)
                        row = ctx.store.connection.execute(
                            "SELECT state FROM promotions WHERE id=?", (caught.exception.data["promotion_id"],),
                        ).fetchone()
                        self.assertEqual(row["state"], "not-applied")
                    finally:
                        ctx.close()
                finally:
                    fixture.close()

    def test_allow_unprotected_is_strict_boolean_and_owner_failure_statuses_are_preserved(self):
        _fixture, _ctx, service, plan = self.make()
        request, _fence = _request(service, plan)
        bad = Request(request.method, dict(request.arguments, allowUnprotected="yes"),
                      dict(request.expected), request.idempotency_key)
        self.assertEqual(service_promotion.validate(service, bad).error.code, "invalid_request")
        classifications = {
            ("invalid", "invalid-receipt"): "invalid_request",
            ("failed", "receipt-failed"): "failed_check",
            ("stale", "stale-receipt"): "stale_candidate",
            ("blocked", "approval-required"): "policy_denied",
            ("blocked", "ambiguous-landing"): "parked_conflict",
        }
        for (status, code), expected in classifications.items():
            with self.subTest(status=status, code=code):
                failure = batches.Failure(status, code, "fixture", {"promotion_id": "promotion-fixture"})
                response = service_promotion._owner_failure(failure)
                self.assertEqual(response.error.code, expected)
                if status == "blocked":
                    self.assertEqual(response.error.details["ownerCode"], code)

    @staticmethod
    def _port_request(client, plan, *, key="promotion-port-key-01", allow_unprotected=False):
        args = {"planId": plan["plan_id"]}
        receipt_id = plan.get("receipt_id")
        if receipt_id is not None:
            args["receiptId"] = receipt_id
        fenced = client.call(Request("promotion.fence.get", args))
        if not fenced.ok:
            raise AssertionError(fenced.error)
        data = fenced.data
        expected = {name: data[name] for name in (
            "resourceVersion", "expectedRef", "expectedObjectId", "policyDigest", "candidateId",
        )}
        request_args = {"planId": plan["plan_id"], "allowUnprotected": allow_unprotected}
        if receipt_id is not None:
            request_args["receiptId"] = receipt_id
        return Request(service_promotion.METHOD, request_args, expected, key), data

    @staticmethod
    def _read_artifact(client, reference):
        offset, content = 0, bytearray()
        cursor = None
        while True:
            args = {"reference": reference}
            if cursor is not None:
                args["cursor"] = cursor
            page = client.call(Request("artifact.read", args))
            if not page.ok:
                raise AssertionError(page.error)
            if page.data["offset"] != offset:
                raise AssertionError("artifact page offset changed")
            block = base64.b64decode(page.data["contentBase64"], validate=True)
            content.extend(block)
            offset += len(block)
            cursor = page.data["nextCursor"]
            if cursor is None:
                break
        return json.loads(bytes(content))

    def test_real_client_port_captures_full_owner_result_replays_once_and_reattaches_known_landing(self):
        fixture, ctx, service, plan = self.make()
        client = InProcessClient(service)
        request, _fence = self._port_request(client, plan)
        original = promotion.promote
        owner_calls, owner_results = [], []

        def record_owner(*args, **kwargs):
            value = original(*args, **kwargs)
            owner_calls.append(1)
            owner_results.append({"status": value[0], "data": value[1]})
            return value

        with patch("starlings.service_promotion.promotion.promote", side_effect=record_owner) as owner, \
                patch("starlings.service_promotion.capture_service_result", wraps=service_promotion.capture_service_result) as capture:
            first = client.submit(request)
            self.assertTrue(first.ok, first.error)
            self.assertEqual(first.operation_handle["state"], "succeeded")
            artifact = first.data["resultArtifact"]
            payload = self._read_artifact(client, artifact)["payload"]
            self.assertEqual(payload, owner_results[0])
            self.assertEqual(artifact["kind"], "promotion.result")
            self.assertEqual(artifact["resourceId"], plan["plan_id"])
            self.assertEqual(first.operation_handle["evidenceRefs"], [
                {"type": "receipt", "id": plan["receipt_id"]},
                {"type": "promotion", "id": first.data["promotionJournalRef"]},
            ])
            replay = client.submit(request)
            self.assertTrue(replay.ok, replay.error)
            self.assertEqual(replay.operation_handle["id"], first.operation_handle["id"])
            self.assertEqual(replay.data["resultArtifact"], artifact)
            self.assertEqual(owner.call_count, 1)
            self.assertEqual(capture.call_count, 1)

            repeated_request, _ = self._port_request(client, plan, key="promotion-port-key-02")
            repeated = client.submit(repeated_request)
            self.assertTrue(repeated.ok, repeated.error)
            self.assertTrue(repeated.data["repeated"])
            self.assertEqual(repeated.data["promotionJournalRef"], first.data["promotionJournalRef"])
            self.assertEqual(ctx.store.connection.execute(
                "SELECT COUNT(*) FROM promotions WHERE plan_id=? AND state='landed'", (plan["plan_id"],),
            ).fetchone()[0], 1)
            # The owner was called for the fresh-key repeated request, but it only
            # reattached to its exact journal under the target lease.
            self.assertEqual(owner.call_count, 2)

    def test_real_client_port_supports_approval_only_without_receipt(self):
        _fixture, ctx, service, plan = self.make(approval_only=True)
        client = InProcessClient(service)
        request, _ = self._port_request(client, plan)
        owner_result = []
        original = promotion.promote
        def record(*args, **kwargs):
            value = original(*args, **kwargs)
            owner_result.append({"status": value[0], "data": value[1]})
            return value
        with patch("starlings.service_promotion.promotion.promote", side_effect=record):
            result = client.submit(request)
        self.assertTrue(result.ok, result.error)
        self.assertNotIn("receiptId", request.arguments)
        self.assertEqual(result.data["proofKind"], "approval-authorization")
        self.assertEqual(result.operation_handle["evidenceRefs"], [
            {"type": "promotion", "id": result.data["promotionJournalRef"]},
        ])
        artifact = self._read_artifact(client, result.data["resultArtifact"])
        self.assertEqual(artifact["payload"], owner_result[0])
        self.assertEqual(artifact["payload"]["data"]["proof_kind"], "approval-authorization")

    def test_real_client_port_records_cooperative_bypass_as_not_enforced(self):
        _fixture, _ctx, service, plan = self.make()
        client = InProcessClient(service)
        request, _ = self._port_request(client, plan, key="promotion-cooperative-bypass", allow_unprotected=True)
        response = client.submit(request)
        self.assertTrue(response.ok, response.error)
        self.assertEqual(response.data["authorityResult"], "not_enforced_cooperative")

    def test_real_client_port_preserves_failed_invalid_and_stale_receipt_classifications(self):
        cases = ("failed", "invalid", "stale")
        for case in cases:
            with self.subTest(case=case):
                if case == "failed":
                    failing_policy = policy_text({"fail": ["python3", "-c", "raise SystemExit(1)"]})
                    fixture = Fixture(policy=failing_policy)
                    self.addCleanup(fixture.close)
                    plan = _ready(fixture)
                else:
                    fixture = Fixture(policy=_policy())
                    self.addCleanup(fixture.close)
                    plan = _ready(fixture)
                ctx, service = _service(fixture)
                self.addCleanup(ctx.close)
                if case == "invalid":
                    with ctx.store.transaction() as connection:
                        connection.execute("UPDATE receipts SET signature='invalid-signature' WHERE id=?", (plan["receipt_id"],))
                elif case == "stale":
                    # Change the current verifier fingerprint while leaving the receipt intact.
                    alternate = fixture.root / "alternate-verifier"
                    result = signer.keygen("-q", "-t", "ed25519", "-N", "", "-f", str(alternate))
                    self.assertEqual(result.returncode, 0)
                    signer.paths(ctx.root)["public"].write_text(Path(str(alternate) + ".pub").read_text())
                client = InProcessClient(service)
                request, _ = self._port_request(client, plan, key=f"promotion-receipt-{case}")
                owner_failures = []
                original = promotion.promote
                def capture_failure(*args, **kwargs):
                    try:
                        return original(*args, **kwargs)
                    except batches.Failure as exc:
                        owner_failures.append({"status": exc.status,
                                               "error": {"code": exc.code, "message": exc.message},
                                               "data": exc.data})
                        raise
                with patch("starlings.service_promotion.promotion.promote", side_effect=capture_failure):
                    response = client.submit(request)
                self.assertFalse(response.ok)
                expected = {"failed": "failed_check", "invalid": "invalid_request", "stale": "stale_candidate"}[case]
                self.assertEqual(response.error.code, expected)
                self.assertIn("resultArtifact", response.error.details)
                artifact = self._read_artifact(client, response.error.details["resultArtifact"])
                self.assertEqual(artifact["payload"], owner_failures[0])
                self.assertEqual(artifact["payload"]["status"], {
                    "failed": "failed", "invalid": "invalid", "stale": "stale",
                }[case])
                self.assertEqual(artifact["payload"]["error"]["code"], {
                    "failed": "receipt-failed", "invalid": "invalid-receipt", "stale": "stale-receipt",
                }[case])
                self.assertEqual(ctx.store.connection.execute(
                    "SELECT COUNT(*) FROM promotions WHERE plan_id=?", (plan["plan_id"],),
                ).fetchone()[0], 0)

    def test_real_client_port_rejects_insufficient_approval_before_any_landing(self):
        fixture = Fixture(policy=_policy(approval_only=True))
        self.addCleanup(fixture.close)
        with fixture.context() as ctx:
            verifier.trust(ctx, str(fixture.authority), fixture.head("dev"), "review:policy")
            signer.init(ctx.root)
        stage_fixture(fixture)
        with fixture.context() as ctx:
            plan = verifier.plan(ctx, "b1", "staging")[1]
        context, service = _service(fixture)
        self.addCleanup(context.close)
        client = InProcessClient(service)
        request, fence = self._port_request(client, plan, key="promotion-approval-short")
        before = gitops.ref_value(fixture.authority, fence["expectedRef"])
        response = client.submit(request)
        self.assertFalse(response.ok)
        self.assertEqual(response.error.code, "policy_denied")
        self.assertEqual(response.error.details["ownerCode"], "approval-required")
        self.assertIn("resultArtifact", response.error.details)
        self.assertEqual(gitops.ref_value(fixture.authority, fence["expectedRef"]), before)
        self.assertEqual(context.store.connection.execute("SELECT COUNT(*) FROM promotions").fetchone()[0], 0)

    def test_real_client_port_acceptance_fence_rejects_trust_aba_and_head_race_without_owner_io(self):
        for race in ("trust-aba", "head"):
            with self.subTest(race=race):
                fixture = Fixture(policy=_policy())
                self.addCleanup(fixture.close)
                plan = _ready(fixture)
                ctx, service = _service(fixture)
                self.addCleanup(ctx.close)
                client = InProcessClient(service)
                request, fence = self._port_request(client, plan, key=f"promotion-accept-{race}")
                accepted = client.accept_operation(request)
                self.assertTrue(accepted.ok, accepted.error)
                operation_id = accepted.data["operation"]["id"]
                if race == "trust-aba":
                    old = ctx.store.connection.execute(
                        "SELECT digest,commit_sha FROM trusted_policies WHERE authority=? ORDER BY seq DESC LIMIT 1",
                        (str(fixture.authority),),
                    ).fetchone()
                    changed = fixture.external_commit(
                        "dev", "starlings.toml", (fixture.seed / "starlings.toml").read_text() + "\n# trust ABA\n",
                    )
                    new = verifier.trust(ctx, str(fixture.authority), changed, "review:trust-new", old["digest"])[1]
                    verifier.trust(ctx, str(fixture.authority), old["commit_sha"], "review:trust-back", new["digest"])
                else:
                    branch = fence["expectedRef"].removeprefix("refs/heads/")
                    fixture.external_commit(branch, "ledger.txt", "external = 3\n")
                with patch("starlings.service_promotion.promotion.promote") as owner:
                    response = client.execute_operation(operation_id)
                self.assertFalse(response.ok)
                self.assertEqual(response.error.code, "stale_candidate")
                self.assertEqual(response.operation_handle["state"], "failed")
                owner.assert_not_called()
                self.assertEqual(ctx.store.connection.execute("SELECT COUNT(*) FROM promotions").fetchone()[0], 0)

    def test_external_desired_head_without_exact_landing_journal_is_stale(self):
        fixture, ctx, service, plan = self.make()
        client = InProcessClient(service)
        request, fence = self._port_request(client, plan, key="promotion-external-desired")
        batch = ctx.store.connection.execute("SELECT mirror FROM batches WHERE name='b1'").fetchone()
        candidate_ref = batches.refs("b1")["candidate"](plan["candidate"]["id"])
        gitops.fetch(fixture.authority, batch["mirror"], f"{candidate_ref}:refs/starlings/candidate")
        gitops.update_ref(fixture.authority, fence["expectedRef"], plan["candidate"]["commit"], fence["expectedObjectId"])
        self.assertEqual(client.call(Request("promotion.fence.get", {"planId": plan["plan_id"], "receiptId": plan["receipt_id"]})).error.code, "stale_candidate")
        with patch("starlings.service_promotion.promotion.promote") as owner:
            response = client.submit(request)
        self.assertFalse(response.ok)
        self.assertEqual(response.error.code, "stale_candidate")
        owner.assert_not_called()

    def test_fresh_key_landed_reattachment_race_does_not_start_second_ref_transaction(self):
        fixture, ctx, service, plan = self.make()
        client = InProcessClient(service)
        first_request, _ = self._port_request(client, plan, key="promotion-repeat-seed")
        first = client.submit(first_request)
        self.assertTrue(first.ok, first.error)
        repeat_request, fence = self._port_request(client, plan, key="promotion-repeat-race")
        target_branch = fence["expectedRef"].removeprefix("refs/heads/")
        def move_after_lease(point, _info):
            if point == "target-lease":
                fixture.external_commit(target_branch, "ledger.txt", "external = 4\n")
        ctx.hook = move_after_lease
        with patch("starlings.service_promotion.gitops.ref_transaction") as ref_write:
            repeated = client.submit(repeat_request)
        self.assertFalse(repeated.ok)
        self.assertEqual(repeated.error.code, "stale_candidate")
        ref_write.assert_not_called()
        self.assertNotEqual(gitops.ref_value(fixture.authority, fence["expectedRef"]), fence["expectedObjectId"])
        self.assertEqual(ctx.store.connection.execute(
            "SELECT COUNT(*) FROM promotions WHERE plan_id=? AND state='landed'", (plan["plan_id"],),
        ).fetchone()[0], 1)

    def test_real_client_port_denies_conditional_bypass_before_owner_dispatch(self):
        fixture, ctx, service, plan = self.make()
        # A separate cooperative caller lacks the trusted local-owner uid-0 result.
        mode = service.authority_context.mode
        denied_context = AuthorityContext(
            mode, principal_id="staging-caller", roles=frozenset({"staging"}), local_state_owner=False,
        )
        denied_service = AuthorityService(ctx, denied_context, fixture.authority)
        client = InProcessClient(denied_service)
        request, _ = self._port_request(client, plan, key="promotion-bypass-denied", allow_unprotected=True)
        with patch("starlings.service_promotion.promotion.promote") as owner:
            response = client.accept_operation(request)
            self.assertFalse(response.ok)
            self.assertEqual(response.error.code, "policy_denied")
            owner.assert_not_called()

    def test_unknown_running_operation_is_not_replayed(self):
        _fixture, ctx, service, plan = self.make()
        client = InProcessClient(service)
        request, _ = self._port_request(client, plan)
        accepted = client.accept_operation(request)
        self.assertTrue(accepted.ok, accepted.error)
        operation_id = accepted.data["operation"]["id"]
        with ctx.store.transaction() as connection:
            connection.execute("UPDATE operations SET state='running',phase='owner-dispatch' WHERE id=?", (operation_id,))
        with patch("starlings.service_promotion.promotion.promote") as owner:
            response = client.submit(request)
            self.assertTrue(response.ok, response.error)
            self.assertEqual(response.operation_handle["state"], "running")
            owner.assert_not_called()


if __name__ == "__main__":
    unittest.main()
