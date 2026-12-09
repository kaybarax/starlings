"""Cooperative session principals, audited minting, and lane authorship and review identity."""

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import tempfile
import unittest

from starlings import principals
from starlings.principals import PrincipalError
from starlings.service import AuthorityContext, ModeConfiguration
from starlings.store import Store

NOW = 1_800_000_000.0
DIGEST = "sha256:" + "a" * 64
COORDINATOR_ROLES = frozenset({"coordinator", "worker", "reviewer", "staging"})


def iso(value):
    return datetime.fromtimestamp(value, timezone.utc).isoformat().replace("+00:00", "Z")


def context(roles=COORDINATOR_ROLES, generation="gen-1", principal_id="cooperative-local-owner"):
    mode = ModeConfiguration("cooperative", generation, DIGEST, "trusted_startup_configuration")
    return AuthorityContext(mode, principal_id=principal_id, roles=frozenset(roles))


class Clock:
    def __init__(self, value=NOW):
        self.value = value

    def __call__(self):
        return self.value


class PrincipalStoreCase(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        os.chmod(root, 0o700)
        self.clock = Clock()
        self.store = Store(root / "starlings.db", self.clock)
        self.addCleanup(self.store.close)

    def audit_events(self, event):
        return [json.loads(row["record"]) for row in self.store.connection.execute(
            "SELECT record FROM audit_events WHERE event = ? ORDER BY created, rowid", (event,))]

    def mint(self, session_id="worker-1", roles=("worker",), lifetime=3600, ctx=None, harness="harness-a"):
        return principals.mint_session(
            self.store, ctx or context(), session_id=session_id, roles=list(roles),
            expires_at=iso(NOW + lifetime), harness=harness,
        )



class SessionPrincipalTests(PrincipalStoreCase):
    def test_coordinator_mints_a_subset_session_with_a_one_time_token_and_an_audit_entry(self):
        grant = self.mint(roles=("worker", "reviewer"))
        token = grant["sessionToken"]
        principal = grant["principal"]
        self.assertGreaterEqual(len(token), 43)
        self.assertRegex(token, r"^[A-Za-z0-9_-]+$")
        self.assertEqual(set(principal), {"id", "roles", "sessionId", "issuer", "createdAt", "expiresAt", "auditRef"})
        self.assertEqual(principal["roles"], ["reviewer", "worker"])
        self.assertEqual(principal["issuer"], "cooperative-local-owner")
        self.assertEqual(principal["sessionId"], "worker-1")
        self.assertEqual(principal["expiresAt"], iso(NOW + 3600))
        row = self.store.connection.execute("SELECT * FROM session_principals").fetchone()
        self.assertNotIn(token, json.dumps(dict(row)))
        self.assertTrue(row["token_digest"].startswith("sha256:"))
        self.assertIsNone(row["peer_uid"])
        self.assertEqual((row["mode"], row["mode_generation"], row["harness"]), ("cooperative", "gen-1", "harness-a"))
        [event] = self.audit_events("principal-session-mint")
        self.assertEqual(event["id"], principal["auditRef"])
        self.assertEqual(event["method"], "principal.session.mint")
        self.assertEqual(event["principalId"], "cooperative-local-owner")
        self.assertEqual(event["sessionPrincipalId"], principal["id"])
        self.assertEqual(event["roles"], ["reviewer", "worker"])
        self.assertEqual(event["outcome"], "minted")
        self.assertEqual(event["authorityEvaluations"][0]["requiredAuthority"], "coordinator")
        self.assertEqual(event["authorityEvaluations"][0]["result"], "authorized_role")
        stored_audit = "".join(row[0] for row in self.store.connection.execute("SELECT record FROM audit_events"))
        self.assertNotIn(token, stored_audit)

    def test_identical_retry_returns_the_principal_without_a_token_and_a_different_one_conflicts(self):
        first = self.mint()
        retry = self.mint()
        self.assertEqual(retry, {"principal": first["principal"]})
        with self.assertRaises(PrincipalError) as raised:
            self.mint(roles=("reviewer",))
        self.assertEqual(raised.exception.code, "idempotency_conflict")
        events = self.audit_events("principal-session-mint")
        self.assertEqual([event["outcome"] for event in events], ["minted", "replayed", "denied"])
        self.assertTrue(events[2]["reason"].startswith("idempotency_conflict"))
        self.assertNotIn("sessionToken", json.dumps(events))

    def test_only_a_coordinator_mints_and_every_denied_attempt_is_audited(self):
        with self.assertRaises(PrincipalError) as raised:
            self.mint(ctx=context(roles={"worker", "reviewer"}))
        self.assertEqual(raised.exception.code, "policy_denied")
        with self.assertRaises(PrincipalError) as raised:
            self.mint(roles=("operator",))
        self.assertEqual(raised.exception.code, "policy_denied")
        self.assertIn("missing operator", str(raised.exception))
        self.assertEqual(self.store.connection.execute("SELECT count(*) FROM session_principals").fetchone()[0], 0)
        denied = self.audit_events("principal-session-mint")
        self.assertEqual([event["outcome"] for event in denied], ["denied", "denied"])
        self.assertEqual({event["authorityEvaluations"][0]["result"] for event in denied}, {"denied_role"})
        self.assertNotIn("sessionToken", json.dumps(denied))

    def test_escalation_shape_and_expiry_refusals_are_audited(self):
        # A non-coordinator asking for coordinator is an authorization refusal, audited.
        with self.assertRaises(PrincipalError) as raised:
            self.mint(roles=("coordinator",), ctx=context(roles={"worker"}))
        self.assertEqual(raised.exception.code, "policy_denied")
        # A coordinator with a bad shape or an out-of-range expiry is audited too.
        with self.assertRaises(PrincipalError) as raised:
            self.mint(roles=("coordinator",))
        self.assertEqual(raised.exception.code, "invalid_request")
        with self.assertRaises(PrincipalError) as raised:
            self.mint(lifetime=10**6)
        self.assertEqual(raised.exception.code, "invalid_request")
        with self.assertRaises(PrincipalError) as raised:
            self.mint(session_id="a\nb")
        self.assertEqual(raised.exception.code, "invalid_request")
        events = self.audit_events("principal-session-mint")
        self.assertEqual([event["outcome"] for event in events], ["denied"] * 4)
        self.assertEqual([event["reason"].split(":")[0] for event in events],
                         ["policy_denied", "invalid_request", "invalid_request", "invalid_request"])
        self.assertEqual([event["authorityEvaluations"][0]["result"] for event in events],
                         ["denied_role", "authorized_role", "authorized_role", "authorized_role"])
        self.assertEqual(events[0]["roles"], ["coordinator"])
        self.assertIsNone(events[3]["sessionId"])
        self.assertEqual(self.store.connection.execute("SELECT count(*) FROM session_principals").fetchone()[0], 0)

    def test_minting_and_resolution_are_refused_outside_cooperative_mode(self):
        grant = self.mint()
        mode = ModeConfiguration("enforced", "gen-1", DIGEST, "trusted_startup_configuration")
        enforced = AuthorityContext(mode, principal_id="uid:501", roles=COORDINATOR_ROLES)
        with self.assertRaises(PrincipalError) as raised:
            self.mint(session_id="enforced-1", ctx=enforced)
        self.assertEqual(raised.exception.code, "unsupported")
        with self.assertRaises(PrincipalError) as raised:
            principals.resolve_session(self.store, enforced, grant["sessionToken"])
        self.assertEqual(raised.exception.code, "unsupported")
        self.assertEqual(self.store.connection.execute("SELECT count(*) FROM session_principals").fetchone()[0], 1)
        self.assertEqual([event["outcome"] for event in self.audit_events("principal-session-mint")], ["minted", "denied"])

    def test_reserved_and_unknown_roles_and_bad_shapes_are_invalid(self):
        for roles in (("coordinator",), ("distinct_approver_role",), ("root",), (), ("worker", "worker"),
                      ("worker", "reviewer", "staging", "operator", "policy_role", "worker")):
            with self.subTest(roles=roles):
                with self.assertRaises(PrincipalError) as raised:
                    self.mint(roles=roles, ctx=context(roles=COORDINATOR_ROLES | {"distinct_approver_role"}))
                self.assertEqual(raised.exception.code, "invalid_request")
        for session_id in ("", " ", "a\nb", 7):
            with self.subTest(session_id=session_id):
                with self.assertRaises(PrincipalError):
                    self.mint(session_id=session_id)

    def test_lifetime_is_capped_at_the_table_maximum(self):
        self.assertEqual(principals.MAX_LIFETIME_SECONDS, 86400)
        for value in (iso(NOW + 86401), iso(NOW), iso(NOW - 1), "tomorrow", "2027-01-01T00:00:00", 1234):
            with self.subTest(value=value):
                with self.assertRaises(PrincipalError) as raised:
                    principals.mint_session(self.store, context(), session_id="s", roles=["worker"], expires_at=value)
                self.assertEqual(raised.exception.code, "invalid_request")
        self.assertIn("sessionToken", self.mint(lifetime=86400))

    def test_token_resolves_until_expiry_and_only_in_the_minting_generation(self):
        grant = self.mint(lifetime=60)
        principal = principals.resolve_session(self.store, context(), grant["sessionToken"])
        self.assertEqual(principal.id, grant["principal"]["id"])
        self.assertEqual(principal.roles, frozenset({"worker"}))
        bound = principals.session_context(context(), principal)
        self.assertEqual((bound.principal_id, bound.roles, bound.local_state_owner), (principal.id, frozenset({"worker"}), False))
        for token, ctx in ((grant["sessionToken"], context(generation="gen-2")), ("not-a-token", context()), ("", context()), (None, context())):
            with self.subTest(token=token, generation=ctx.mode.generation):
                with self.assertRaises(PrincipalError) as raised:
                    principals.resolve_session(self.store, ctx, token)
                self.assertEqual(raised.exception.code, "expired_authority")
        self.clock.value = NOW + 60
        with self.assertRaises(PrincipalError) as raised:
            principals.resolve_session(self.store, context(), grant["sessionToken"])
        self.assertEqual(raised.exception.code, "expired_authority")

    def test_a_session_cannot_mint_because_coordinator_is_never_mintable(self):
        grant = self.mint(roles=("worker", "staging"))
        session = principals.session_context(context(), principals.resolve_session(self.store, context(), grant["sessionToken"]))
        with self.assertRaises(PrincipalError) as raised:
            self.mint(session_id="nested", ctx=session)
        self.assertEqual(raised.exception.code, "policy_denied")


class LaneAttributionTests(PrincipalStoreCase):
    def setUp(self):
        super().setUp()
        self.store.connection.execute("INSERT INTO lane_identities VALUES ('lane-1', '/authority.git', 'ledger', 'coordinator', 1)")
        self.author = self.session("author-1", ("worker",), "harness-a")
        self.co_author = self.session("author-2", ("worker",), "harness-b")
        self.reviewer = self.session("reviewer-1", ("reviewer",), "harness-a")
        self.head = "c" * 40

    def session(self, session_id, roles, harness):
        grant = self.mint(session_id=session_id, roles=roles, harness=harness)
        return principals.resolve_session(self.store, context(), grant["sessionToken"])

    def test_authors_and_a_distinct_reviewer_are_recorded_against_the_exact_head_and_audited(self):
        for author in (self.author, self.co_author):
            principals.record_author(self.store, context(), author, lane_id="lane-1", task="task-a", head=self.head)
        # Same harness as an author is allowed: a separate session is the generic minimum.
        review = principals.record_review(self.store, context(), self.reviewer, lane_id="lane-1", task="task-a", head=self.head, verdict="pass")
        self.assertEqual((review["kind"], review["principal_id"], review["session_id"], review["harness"], review["verdict"]),
                         ("reviewer", self.reviewer.id, "reviewer-1", "harness-a", "pass"))
        rows = principals.attributions(self.store, "lane-1", "task-a", self.head)
        self.assertEqual([(row["kind"], row["principal_id"]) for row in rows],
                         [("author", self.author.id), ("author", self.co_author.id), ("reviewer", self.reviewer.id)])
        events = self.audit_events("lane-attribution")
        self.assertEqual([event["kind"] for event in events], ["author", "author", "reviewer"])
        self.assertEqual([event["principalId"] for event in events], [self.author.id, self.co_author.id, self.reviewer.id])
        self.assertEqual({row["audit_ref"] for row in rows}, {event["id"] for event in events})
        self.assertEqual(events[2]["authorityEvaluations"][0]["requiredAuthority"], "reviewer")

    def test_an_author_never_reviews_its_own_head_under_any_harness_label(self):
        both = self.session("both-1", ("worker", "reviewer"), "harness-a")
        principals.record_author(self.store, context(), both, lane_id="lane-1", task="task-a", head=self.head)
        with self.assertRaises(PrincipalError) as raised:
            principals.record_review(self.store, context(), both, lane_id="lane-1", task="task-a", head=self.head, verdict="pass")
        self.assertEqual(raised.exception.code, "policy_denied")
        # The account principal that authored is likewise refused as reviewer.
        owner = context()
        principals.record_author(self.store, owner, owner, lane_id="lane-1", task="task-b", head=self.head)
        with self.assertRaises(PrincipalError):
            principals.record_review(self.store, owner, owner, lane_id="lane-1", task="task-b", head=self.head, verdict="pass")
        # A reviewer of a head cannot then be added as its author.
        principals.record_author(self.store, context(), self.author, lane_id="lane-1", task="task-c", head=self.head)
        principals.record_review(self.store, context(), both, lane_id="lane-1", task="task-c", head=self.head, verdict="request_changes")
        with self.assertRaises(PrincipalError):
            principals.record_author(self.store, context(), both, lane_id="lane-1", task="task-c", head=self.head)
        denied = [event for event in self.audit_events("lane-attribution") if event["outcome"] == "denied"]
        self.assertEqual([(event["kind"], event["reason"]) for event in denied],
                         [("reviewer", "self-review"), ("reviewer", "self-review"), ("author", "author-after-review")])
        self.assertEqual(denied[0]["principalId"], both.id)
        self.assertEqual(len(principals.attributions(self.store, "lane-1", "task-c", self.head)), 2)

    def test_a_reviewed_head_takes_no_further_authors(self):
        principals.record_author(self.store, context(), self.author, lane_id="lane-1", task="task-a", head=self.head)
        principals.record_review(self.store, context(), self.reviewer, lane_id="lane-1", task="task-a", head=self.head, verdict="pass")
        with self.assertRaises(PrincipalError) as raised:
            principals.record_author(self.store, context(), self.co_author, lane_id="lane-1", task="task-a", head=self.head)
        self.assertEqual(raised.exception.code, "policy_denied")
        self.assertEqual([(row["kind"], row["principal_id"]) for row in principals.attributions(self.store, "lane-1", "task-a", self.head)],
                         [("author", self.author.id), ("reviewer", self.reviewer.id)])

    def test_attribution_revalidates_session_expiry_and_generation(self):
        with self.assertRaises(PrincipalError) as raised:
            principals.record_author(self.store, context(generation="gen-2"), self.author, lane_id="lane-1", task="task-a", head=self.head)
        self.assertEqual(raised.exception.code, "expired_authority")
        self.clock.value = NOW + 3600
        with self.assertRaises(PrincipalError) as raised:
            principals.record_author(self.store, context(), self.author, lane_id="lane-1", task="task-a", head=self.head)
        self.assertEqual(raised.exception.code, "expired_authority")
        self.assertEqual(principals.attributions(self.store, "lane-1", "task-a", self.head), [])

    def test_review_needs_recorded_authors_roles_a_known_lane_and_a_closed_verdict(self):
        with self.assertRaises(PrincipalError) as raised:
            principals.record_review(self.store, context(), self.reviewer, lane_id="lane-1", task="task-a", head=self.head, verdict="pass")
        self.assertEqual(raised.exception.code, "invalid_request")
        with self.assertRaises(PrincipalError) as raised:
            principals.record_author(self.store, context(), self.reviewer, lane_id="lane-1", task="task-a", head=self.head)
        self.assertEqual(raised.exception.code, "policy_denied")
        principals.record_author(self.store, context(), self.author, lane_id="lane-1", task="task-a", head=self.head)
        with self.assertRaises(PrincipalError) as raised:
            principals.record_review(self.store, context(), self.co_author, lane_id="lane-1", task="task-a", head=self.head, verdict="pass")
        self.assertEqual(raised.exception.code, "policy_denied")
        with self.assertRaises(PrincipalError) as raised:
            principals.record_review(self.store, context(), self.reviewer, lane_id="lane-1", task="task-a", head=self.head, verdict="approve")
        self.assertEqual(raised.exception.code, "invalid_request")
        with self.assertRaises(PrincipalError) as raised:
            principals.record_author(self.store, context(), self.co_author, lane_id="missing", task="task-a", head=self.head)
        self.assertEqual(raised.exception.code, "invalid_request")
        with self.assertRaises(PrincipalError) as raised:
            principals.record_author(self.store, context(), self.author, lane_id="lane-1", task="task-a", head=self.head)
        self.assertEqual(raised.exception.code, "idempotency_conflict")

    def test_review_binds_to_the_exact_head(self):
        principals.record_author(self.store, context(), self.author, lane_id="lane-1", task="task-a", head=self.head)
        other = "d" * 40
        with self.assertRaises(PrincipalError):
            principals.record_review(self.store, context(), self.reviewer, lane_id="lane-1", task="task-a", head=other, verdict="pass")
        principals.record_review(self.store, context(), self.reviewer, lane_id="lane-1", task="task-a", head=self.head, verdict="pass")
        self.assertEqual(principals.attributions(self.store, "lane-1", "task-a", other), [])


if __name__ == "__main__":
    unittest.main()
