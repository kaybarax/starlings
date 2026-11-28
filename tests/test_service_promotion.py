"""Focused tests for promotion's service fence and owner classifications."""

from __future__ import annotations

import unittest

from fixtures import Fixture
from starlings import batches, gitops, promotion, runner, signer, verifier
from starlings.service import AuthorityContext, AuthorityService, ModeConfiguration, Request
from starlings import service_promotion

from test_service_quality import policy_text, stage_fixture


def _service(fixture, *, principal="promotion-owner"):
    ctx = fixture.context()
    mode = ModeConfiguration.bootstrap({
        "deploymentMode": "cooperative", "modeGeneration": "promotion-test",
        "modeConfigurationDigest": "sha256:" + "b" * 64,
    })
    trusted = AuthorityContext(mode, principal_id=principal, roles=frozenset({"policy_role"}))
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


def _ready(fixture, *, approval_only=False):
    with fixture.context() as ctx:
        verifier.trust(ctx, str(fixture.authority), fixture.head("dev"), "review:policy")
        signer.init(ctx.root)
    stage_fixture(fixture)
    with fixture.context() as ctx:
        plan = verifier.plan(ctx, "b1", "staging")[1]
        if plan["plan"]["kind"] == "approval-plan":
            promotion.approve_principal(ctx, plan["plan_id"], "reviewer", 86400, "review:promotion")
        else:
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


if __name__ == "__main__":
    unittest.main()
