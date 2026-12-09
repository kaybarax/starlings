"""Reviewer independence and review binding for managed lanes.

A review is bound to exactly what it reviewed and to everyone who wrote it.
The independence rule decides whether a reviewer may review work by a set of
author principals. The author's own principal and the author's own session
are never eligible, whatever harness label or Git identity either side uses,
and a session minted by one of the authors is treated as that author. On top
of that, the trusted policy (``[lanes]`` schema 2, see
``policy.lane_review_policy``) may require, per gate, a reviewer on a
different harness or a named human reviewer (decision ST-D16). The default
is the generic minimum, a separate session.

These identities are cooperative: on one uid they rest on honest principal
minting by the launcher, and a harness label is what the coordinator recorded
when it minted the session. In particular the ``human`` level is recorded,
not enforced: in cooperative mode every process on the uid that presents no
session token acts as the account principal, so an agent process can stand
in for a listed human. It becomes enforceable only once an enforced mode
binds principals to peer uids.

The rule is directional: a session minted by an author counts as that
author, but an author session minted by the reviewer does not make the
reviewer an author. The account (or coordinator) that launches sessions may
review work those sessions did, at every level.
"""

from __future__ import annotations

from dataclasses import dataclass

from . import principals
from .policy import LaneReviewPolicy, lane_review_policy


def author_key(author):
    """The identity facts of one author record kept in a review binding."""
    return {"principalId": author["principalId"], "sessionId": author.get("sessionId"), "harness": author.get("harness")}


def bound_authors(authors):
    """Deduplicated, sorted author identities: the set a review is bound to."""
    unique = {}
    for author in authors:
        key = author_key(author)
        unique[(key["principalId"], key["sessionId"] or "", key["harness"] or "")] = key
    return [unique[key] for key in sorted(unique)]


def is_human(reviewer, human_reviewers):
    """A named human reviewer is an account principal (never a session) listed in the trusted policy.

    Cooperative-only: this checks the recorded principal, which on one uid
    any process presenting no session token also is.
    """
    return reviewer.session_id is None and reviewer.principal_id in human_reviewers


def independence_refusal(reviewer, authors, level="session", human_reviewers=()):
    """Return ``(reason, message)`` when ``reviewer`` may not review work by ``authors``, else None.

    ``reviewer`` is a ``principals.Actor``; ``authors`` are author identity
    records with ``principalId``, ``sessionId`` and ``harness``. ``level`` is
    the ST-D16 option the policy requires for the gate:

    - ``session`` (the generic minimum): a separate session qualifies; the
      reviewer is not an author principal, not an author's session and not a
      session minted by an author.
    - ``harness``: additionally, the reviewer's harness label and every
      author's harness label are known and the reviewer's differs from each.
      A named human reviewer also qualifies.
    - ``human``: additionally, the reviewer is a named human reviewer.

    The first rule holds at every level, whatever harness label or Git
    identity either side uses.
    """
    if level not in ("session", "harness", "human"):
        raise ValueError("unknown reviewer independence level")
    principals_ = {author["principalId"] for author in authors}
    sessions = {author["sessionId"] for author in authors if author.get("sessionId") is not None}
    if reviewer.principal_id in principals_ or (reviewer.session_id is not None and reviewer.session_id in sessions):
        return "self-review", "an author of the reviewed work cannot review it"
    if reviewer.issuer is not None and reviewer.issuer in principals_:
        return "self-review", "a session minted by an author of the reviewed work cannot review it"
    human = is_human(reviewer, human_reviewers)
    if level == "human" and not human:
        return "human-required", "the policy requires a named human reviewer for this gate"
    if level == "harness" and not human:
        if reviewer.harness is None or any(author.get("harness") is None for author in authors):
            return "harness-unknown", "the policy requires a reviewer on a different harness, and a harness label is not known"
        if reviewer.harness in {author["harness"] for author in authors}:
            return "same-harness", "the policy requires a reviewer on a different harness from every author"
    return None


@dataclass(frozen=True)
class TrustedReviewPolicy:
    """The reviewer-independence levels of the policy an authority trusts now, with that policy's digest."""

    authority: str
    digest: str
    levels: LaneReviewPolicy

    def requirement(self, gate):
        """``(level, human_reviewers)`` for ``gate``."""
        return self.levels.level(gate), tuple(self.levels.human_reviewers)


def trusted_review_policy(ctx, authority):
    """Read the reviewer-independence policy from the policy ``authority`` trusts now.

    ``ctx`` is the command context (its store and its state root, where
    trusted policy blobs live). This is the only source of the levels: no
    caller passes them in, so no caller can substitute weaker ones. Raises
    ``principals.PrincipalError("policy_denied")`` when the authority trusts
    no policy, or when the trusted blob is missing or does not match its
    digest.
    """
    from .batches import Failure
    from .verifier import current_trust, trusted_policy

    trusted = current_trust(ctx.store.connection, str(authority))
    if trusted is None:
        raise principals.PrincipalError("policy_denied", f"authority {authority} trusts no policy; reviews need its trusted reviewer-independence policy")
    try:
        policy = trusted_policy(ctx, trusted["digest"])
    except Failure as exc:
        raise principals.PrincipalError("policy_denied", exc.message) from exc
    return TrustedReviewPolicy(str(authority), trusted["digest"], lane_review_policy(policy))


def lane_authority(store, lane_id):
    row = store.connection.execute("SELECT authority FROM lane_identities WHERE id = ?", (lane_id,)).fetchone()
    if row is None:
        raise principals.PrincipalError("invalid_request", f"unknown lane {lane_id!r}")
    return row["authority"]


# Ordinary review binding: a review on an exact lane, task and head.


def _authors_from_rows(rows):
    return bound_authors([{"principalId": row["principal_id"], "sessionId": row["session_id"], "harness": row["harness"]} for row in rows])


def stored_reviewer(store, row):
    """The reviewer identity recorded on a review row, with the issuer of its session if any."""
    issuer = None
    if row["session_id"] is not None:
        found = store.connection.execute("SELECT issuer FROM session_principals WHERE id = ?", (row["principal_id"],)).fetchone()
        issuer = None if found is None else found["issuer"]
    return principals.Actor(row["principal_id"], row["session_id"], row["harness"], frozenset(), issuer)


def record_review(ctx, context, actor, *, lane_id, task, head, verdict, gate="task"):
    """Record ``actor``'s verdict on an exact lane, task and head, bound to every author of that head.

    The independence level comes from the policy the lane's authority trusts
    now (``trusted_review_policy``); ``gate`` is ``task`` for a task
    candidate and ``staging`` for a conflict resolution. The review is refused (and the refusal audited as a
    ``lane-attribution`` event) when the reviewer does not meet the gate's
    independence level against every author of that exact head. A conflict
    resolution is reviewed the same way: its ``task`` is the resolution's own
    subject and ``head`` the exact resolution commit. Returns ``{"review":
    row, "authors": [...]}``.
    """
    store = ctx.store
    level, humans = trusted_review_policy(ctx, lane_authority(store, lane_id)).requirement(gate)
    reviewer = principals.actor_identity(store, context, actor)

    def independence(connection, authors):
        return independence_refusal(reviewer, _authors_from_rows(authors), level, humans)

    row = principals.record_review(store, context, actor, lane_id=lane_id, task=task, head=head, verdict=verdict,
                                   independence=independence)
    return {"review": row, "authors": _authors_from_rows(principals.attributions_of(store, lane_id, task, head, "author"))}


def review_decision(ctx, lane_id, task, head, *, gate="task"):
    """Whether an exact lane, task and head has a valid review now; otherwise it is parked.

    Independence is evaluated under the policy the lane's authority trusts
    now, for ``gate``, so a review recorded under a weaker policy stops counting once
    the policy is raised. Returns ``{"ok", "disposition", "reasons", "reviews", "authors"}`` with
    ``disposition`` ``valid`` or ``parked``. Valid means: the head has
    recorded authors; no reviewer of that exact head gave ``fail`` or
    ``request_changes``; and a ``pass`` review recorded after every author
    is by a reviewer independent of all of them. Reasons carry the stable
    codes ``authors-missing``, ``review-missing``, ``review-stale`` (reviews
    exist only for earlier heads of the same task or resolution, listed in
    ``reviewedHeads``: the candidate changed), ``review-rejected``,
    ``authors-changed`` and ``reviewer-not-independent``. A changed candidate
    or a conflict resolution stays parked until a valid review of its exact
    head exists.
    """
    store = ctx.store
    level, humans = trusted_review_policy(ctx, lane_authority(store, lane_id)).requirement(gate)
    authors_rows = principals.attributions_of(store, lane_id, task, head, "author")
    authors = _authors_from_rows(authors_rows)
    reviews = principals.attributions_of(store, lane_id, task, head, "reviewer")
    reasons = []
    if not authors_rows:
        reasons.append({"code": "authors-missing"})
    rejected = [row["principal_id"] for row in reviews if row["verdict"] != "pass"]
    if rejected:
        reasons.append({"code": "review-rejected", "reviewers": rejected})
    latest_author = max((row["recorded"] for row in authors_rows), default=None)
    valid, late, dependent = [], [], []
    for row in reviews:
        if row["verdict"] != "pass":
            continue
        if latest_author is not None and row["recorded"] < latest_author:
            late.append(row["principal_id"])
        elif independence_refusal(stored_reviewer(store, row), authors, level, humans) is not None:
            dependent.append(row["principal_id"])
        else:
            valid.append(row)
    if authors_rows and not valid and not rejected:
        if late:
            reasons.append({"code": "authors-changed", "reviewers": late})
        elif dependent:
            reasons.append({"code": "reviewer-not-independent", "reviewers": dependent})
        elif not reviews:
            earlier = [row["head"] for row in store.connection.execute(
                "SELECT DISTINCT head FROM lane_attributions WHERE lane_id = ? AND task = ? AND kind = 'reviewer' AND head <> ? ORDER BY head",
                (lane_id, task, head))]
            reasons.append({"code": "review-stale", "reviewedHeads": earlier} if earlier else {"code": "review-missing"})
        else:
            reasons.append({"code": "review-missing"})
    return {"ok": not reasons, "disposition": "valid" if not reasons else "parked", "reasons": reasons,
            "reviews": [row["id"] for row in valid], "authors": authors}
