"""Cooperative session principals and lane authorship and review identity.

A session principal is minted by a caller whose trusted context holds the
``coordinator`` role. Its roles are drawn from the protected-operation table's
``principal.session.mint`` constraints and must be a subset of the minting
caller's own roles. The token is returned once; only its digest is stored. A
session is bound to the authority mode and configuration generation it was
minted under and expires at most ``maxLifetimeSeconds`` after minting. Every
mint attempt is audited: a mint in the same transaction as its record, and a
refusal (authorization, shape, expiry or conflict) as a ``denied`` event.

Minting and resolution are cooperative only. Enforced mode needs the session
bound to the minting peer uid, which arrives with the socket transport, so an
enforced context is refused as ``unsupported`` rather than minting an unbound
session.

Authorship and reviewer identity are recorded against an exact lane, task and
head. A reviewer is never one of the recorded authors of that exact head,
whatever harness label or Git identity either side uses, and once a head has a
recorded review no further author can be added to it.

On one uid these identities are cooperative: they rest on honest minting by
the launcher and are not proof that two agents are distinct.

The in-process interface is close to, but not the same as, the API 1.0
declarations: ``harness`` is an in-process extension that the API request
``principalMint`` does not carry yet (it needs an additive minor field), and an
identical retry returns ``{"principal": ...}`` without a token, which is the
replayed operation's view, not a ``SessionGrant``.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
from importlib.resources import files
import json
import secrets

from . import audit

MINT_METHOD = "principal.session.mint"
REVIEW_METHOD = "review.record"
AUTHOR_METHOD = "task.handoff"
VERDICTS = ("pass", "fail", "request_changes")


def _table_rows():
    matrix = json.loads(files("starlings").joinpath("schemas/protected-operations-v1.json").read_text(encoding="utf-8"))
    return {entry["method"]: entry for entry in matrix["operations"]}


_ROWS = _table_rows()
_MINT = _ROWS[MINT_METHOD]
MINTABLE_ROLES = frozenset(_MINT["constraints"]["mintableRoles"])
RESERVED_ROLES = frozenset(_MINT["constraints"]["reservedToRoleGrant"])
MAX_LIFETIME_SECONDS = _MINT["constraints"]["maxLifetimeSeconds"]
MAX_SESSION_ROLES = 5


class PrincipalError(ValueError):
    """A refused principal operation; ``code`` is a stable API error code and ``reason`` an optional stable refusal reason (for example ``self-review``)."""

    def __init__(self, code, message, reason=None):
        super().__init__(message)
        self.code = code
        self.reason = reason


@dataclass(frozen=True)
class SessionPrincipal:
    id: str
    session_id: str
    issuer: str
    roles: frozenset
    harness: str | None
    mode: str
    generation: str
    created: float
    expires: float
    audit_ref: str

    def resource(self):
        """The API ``Principal`` shape; it never contains the token."""
        return {
            "id": self.id,
            "roles": sorted(self.roles),
            "sessionId": self.session_id,
            "issuer": self.issuer,
            "createdAt": _iso(self.created),
            "expiresAt": _iso(self.expires),
            "auditRef": self.audit_ref,
        }


def _iso(value):
    return datetime.fromtimestamp(value, timezone.utc).isoformat().replace("+00:00", "Z")


def _valid_text(value, limit=256):
    return type(value) is str and bool(value.strip()) and len(value) <= limit and not any(ord(c) < 32 or ord(c) == 127 for c in value)


def _text(value, label, limit=256):
    if not _valid_text(value, limit):
        raise PrincipalError("invalid_request", f"{label} must be a nonempty string of at most {limit} characters without control characters")
    return value


def _digest(token):
    return "sha256:" + hashlib.sha256(token.encode("ascii")).hexdigest()


def _require_cooperative(context):
    if context.mode.deployment_mode != "cooperative":
        raise PrincipalError("unsupported", "session principals are available only in cooperative mode until sessions are bound to a peer uid")


def _evaluation(context, method, authority, result):
    return {
        "rule": method,
        "mode": context.mode.deployment_mode,
        "requiredAuthority": authority,
        "result": result,
        "identitySource": "cooperative-local-owner" if context.mode.deployment_mode == "cooperative" else "kernel-peer-uid",
        "modeGeneration": context.mode.generation,
        "modeConfigurationDigest": context.mode.digest,
    }


def _audit_context(context, method, principal_id, authority, allowed, result=None):
    result = result or ("authorized_role" if allowed else "denied_role")
    return audit.AuditContext(
        correlation_id="corr_" + secrets.token_hex(16),
        operation_id="principal_" + secrets.token_hex(16),
        method=method, principal_id=principal_id,
        mode=context.mode.deployment_mode, generation=context.mode.generation,
        configuration_digest=context.mode.digest,
        authority_evaluations=(_evaluation(context, method, authority, result),),
        authority_decision=result,
    )


def audit_context(context, method, principal_id, authority, allowed, result=None):
    """A correlated audit context for one lane-model write evaluated against ``authority``.

    ``result`` overrides the evaluation result (for a ``uid-0`` decision, the
    service's ``not_enforced_cooperative`` or ``denied_role``).
    """
    return _audit_context(context, method, principal_id, authority, allowed, result)


def park_resolution_authority(context, action):
    """The authority a lane park resolution needs, whether ``context`` holds it, and its audit result.

    ``discard`` keeps the recorded lane tip: the ``recovery.resolve`` row
    (coordinator). ``accept`` makes an outside commit the lane tip, which is
    an out-of-band history acceptance: the ``history.accept_out_of_band`` row
    (``uid-0``), decided exactly as the authority service decides it
    (``service.uid0_satisfied``).
    """
    from .service import uid0_satisfied

    if action == "accept":
        allowed = uid0_satisfied(context)
        # As the service records a uid-0 evaluation: not enforced in cooperative mode, denied otherwise.
        result = "not_enforced_cooperative" if context.mode.deployment_mode == "cooperative" else "denied_role"
        return "uid-0", "history.accept_out_of_band", allowed, result
    allowed = "coordinator" in context.roles
    return "coordinator", "recovery.resolve", allowed, "authorized_role" if allowed else "denied_role"


def _row(row):
    return SessionPrincipal(
        row["id"], row["session_id"], row["issuer"], frozenset(json.loads(row["roles_json"])), row["harness"],
        row["mode"], row["mode_generation"], row["created"], row["expires"], row["audit_ref"],
    )


def _parse_expiry(value):
    if type(value) is not str:
        raise PrincipalError("invalid_request", "expiresAt must be an RFC 3339 date-time string")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        raise PrincipalError("invalid_request", "expiresAt must be an RFC 3339 date-time string") from None
    if parsed.tzinfo is None:
        raise PrincipalError("invalid_request", "expiresAt must carry a time zone")
    return parsed.timestamp()


def _validate_roles(roles):
    if type(roles) is not list or not roles or len(roles) > MAX_SESSION_ROLES or len(set(map(str, roles))) != len(roles):
        raise PrincipalError("invalid_request", f"roles must be a nonempty list of at most {MAX_SESSION_ROLES} distinct session roles")
    for role in roles:
        if type(role) is not str or role not in MINTABLE_ROLES:
            reserved = " (reserved to role.grant)" if role in RESERVED_ROLES else ""
            raise PrincipalError("invalid_request", f"role {role!r} cannot be minted{reserved}; session roles are {', '.join(sorted(MINTABLE_ROLES))}")
    return frozenset(roles)


def _audit_roles(roles):
    """A bounded, JSON-safe copy of requested roles for a refusal event."""
    if type(roles) is not list:
        return None
    return sorted({role[:64] for role in roles[:16] if type(role) is str})


def _record_mint_refusal(store, context, session_id, roles, error, *, authorized):
    record = _audit_context(context, MINT_METHOD, context.principal_id, _MINT["authority"], authorized)
    with store.transaction() as connection:
        audit.append(store, record, "principal-session-mint", connection=connection,
                     sessionId=session_id if _valid_text(session_id) else None,
                     roles=_audit_roles(roles), outcome="denied", reason=f"{error.code}: {error}"[:512])


def mint_session(store, context, *, session_id, roles, expires_at, harness=None):
    """Mint one session principal for the trusted caller context.

    Returns ``{"principal": Principal, "sessionToken": token}`` for a new mint.
    An identical retry for the same session ID returns only the principal; a
    different request for it is an ``idempotency_conflict``. Every refusal,
    including the mode, authorization, shape and expiry checks, is audited
    as ``denied`` with its reason.
    """
    authorized = _MINT["authority"] in context.roles
    try:
        _require_cooperative(context)
        if not authorized:
            raise PrincipalError("policy_denied", "minting a session principal requires the coordinator role")
        _text(session_id, "sessionId")
        if harness is not None:
            _text(harness, "harness")
        granted = _validate_roles(roles)
        missing = sorted(granted - context.roles)
        if missing:
            raise PrincipalError("policy_denied", f"a session can hold only roles the minting caller holds; missing {', '.join(missing)}")
        now = store.clock()
        expires = _parse_expiry(expires_at)
        if expires <= now or expires - now > MAX_LIFETIME_SECONDS:
            raise PrincipalError("invalid_request", f"expiresAt must be in the future and at most {MAX_LIFETIME_SECONDS} seconds after the mint")
        with store.transaction() as connection:
            existing = connection.execute("SELECT * FROM session_principals WHERE session_id = ?", (session_id,)).fetchone()
            if existing is not None:
                prior = _row(existing)
                if (prior.issuer, prior.roles, prior.harness, prior.expires, prior.generation) != (
                        context.principal_id, granted, harness, expires, context.mode.generation):
                    raise PrincipalError("idempotency_conflict", "this session ID was already minted with a different request")
                record = _audit_context(context, MINT_METHOD, context.principal_id, _MINT["authority"], True)
                audit.append(store, record, "principal-session-mint", connection=connection,
                             sessionId=session_id, sessionPrincipalId=prior.id, roles=sorted(prior.roles),
                             expiresAt=_iso(prior.expires), harness=prior.harness, outcome="replayed")
                return {"principal": prior.resource()}
            token = secrets.token_urlsafe(32)
            principal_id = "sp_" + secrets.token_hex(16)
            record = _audit_context(context, MINT_METHOD, context.principal_id, _MINT["authority"], True)
            event = audit.append(store, record, "principal-session-mint", connection=connection,
                                 sessionId=session_id, sessionPrincipalId=principal_id, roles=sorted(granted),
                                 expiresAt=_iso(expires), harness=harness, outcome="minted")
            connection.execute(
                "INSERT INTO session_principals(id, session_id, token_digest, issuer, roles_json, harness, mode, mode_generation, peer_uid, created, expires, audit_ref) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?)",
                (principal_id, session_id, _digest(token), context.principal_id, json.dumps(sorted(granted)), harness,
                 context.mode.deployment_mode, context.mode.generation, now, expires, event["id"]),
            )
            principal = _row(connection.execute("SELECT * FROM session_principals WHERE id = ?", (principal_id,)).fetchone())
    except PrincipalError as error:
        _record_mint_refusal(store, context, session_id, roles, error,
                             authorized=authorized and error.code != "policy_denied")
        raise
    return {"principal": principal.resource(), "sessionToken": token}


def _check_live(store, context, principal):
    if principal.mode != context.mode.deployment_mode or principal.generation != context.mode.generation:
        raise PrincipalError("expired_authority", "the session was minted under an earlier configuration generation")
    if store.clock() >= principal.expires:
        raise PrincipalError("expired_authority", "the session has expired")


def resolve_session(store, context, token):
    """Return the session principal a presented token names, or refuse with ``expired_authority``.

    The token must be known, unexpired and minted under the same authority mode
    and configuration generation as ``context``. A refused token never falls
    back to the account context.
    """
    _require_cooperative(context)
    if type(token) is not str or not token or len(token) > 512:
        raise PrincipalError("expired_authority", "the session token is not accepted")
    row = store.connection.execute("SELECT * FROM session_principals WHERE token_digest = ?", (_digest(token),)).fetchone()
    if row is None:
        raise PrincipalError("expired_authority", "the session token is not accepted")
    principal = _row(row)
    _check_live(store, context, principal)
    return principal


def session_context(context, principal):
    """The immutable context a connection carries after presenting ``principal``."""
    from .service import AuthorityContext

    if not isinstance(principal, SessionPrincipal):
        raise PrincipalError("invalid_request", "expected a resolved session principal")
    return AuthorityContext(context.mode, principal_id=principal.id, roles=frozenset(principal.roles), local_state_owner=False)


def _actor(actor):
    if isinstance(actor, SessionPrincipal):
        return actor.id, actor.session_id, actor.harness, actor.roles
    return actor.principal_id, None, None, actor.roles


@dataclass(frozen=True)
class Actor:
    """The identity facts of a live reviewer or author: principal, session, harness label, roles and issuer."""

    principal_id: str
    session_id: str | None
    harness: str | None
    roles: frozenset
    issuer: str | None


def actor_identity(store, context, actor):
    """Resolve ``actor`` (a session principal or the account context) after the cooperative and liveness checks."""
    _require_cooperative(context)
    if isinstance(actor, SessionPrincipal):
        _check_live(store, context, actor)
        return Actor(actor.id, actor.session_id, actor.harness, frozenset(actor.roles), actor.issuer)
    principal_id, session_id, harness, roles = _actor(actor)
    return Actor(principal_id, session_id, harness, frozenset(roles), None)


def attributions(store, lane_id, task, head):
    return [dict(row) for row in store.connection.execute(
        "SELECT * FROM lane_attributions WHERE lane_id = ? AND task = ? AND head = ? ORDER BY recorded, rowid",
        (lane_id, task, head),
    )]


def attributions_of(store, lane_id, task, head, kind):
    """The ``author`` or ``reviewer`` records of one exact lane, task and head, in recording order."""
    return [dict(row) for row in store.connection.execute(
        "SELECT * FROM lane_attributions WHERE lane_id = ? AND task = ? AND head = ? AND kind = ? ORDER BY recorded, rowid",
        (lane_id, task, head, kind),
    )]


def _attribution_refusal(connection, kind, lane_id, task, head, principal_id, session_id):
    """Return the policy refusal for this attribution, or None when it may be recorded."""
    recorded = connection.execute(
        "SELECT kind, principal_id, session_id FROM lane_attributions WHERE lane_id = ? AND task = ? AND head = ?",
        (lane_id, task, head),
    ).fetchall()
    authors = [row for row in recorded if row["kind"] == "author"]
    reviewers = [row for row in recorded if row["kind"] == "reviewer"]
    if kind == "reviewer":
        if any(row["principal_id"] == principal_id or (session_id is not None and row["session_id"] == session_id) for row in authors):
            return "self-review", "an author of this exact head cannot review it"
    elif reviewers:
        # Conservative: a review covers the authors recorded when it was
        # given, so a reviewed head takes no further authors.
        return "author-after-review", "this exact head already has a recorded review; a new author needs a new head"
    return None


def _attribute(store, context, actor, *, kind, lane_id, task, head, verdict=None, independence=None):
    _require_cooperative(context)
    if isinstance(actor, SessionPrincipal):
        _check_live(store, context, actor)
    principal_id, session_id, harness, roles = _actor(actor)
    method, required = (AUTHOR_METHOD, "worker") if kind == "author" else (REVIEW_METHOD, "reviewer")
    for value, label in ((lane_id, "laneId"), (task, "task"), (head, "head")):
        _text(value, label)
    if required not in roles:
        raise PrincipalError("policy_denied", f"recording {kind}ship requires the {required} role")
    refusal = None
    with store.transaction() as connection:
        if connection.execute("SELECT 1 FROM lane_identities WHERE id = ?", (lane_id,)).fetchone() is None:
            raise PrincipalError("invalid_request", f"unknown lane {lane_id!r}")
        if kind == "reviewer" and connection.execute(
            "SELECT 1 FROM lane_attributions WHERE lane_id = ? AND task = ? AND head = ? AND kind = 'author'",
            (lane_id, task, head),
        ).fetchone() is None:
            raise PrincipalError("invalid_request", "a review needs the recorded authors of the exact head")
        if connection.execute(
            "SELECT 1 FROM lane_attributions WHERE lane_id = ? AND task = ? AND head = ? AND kind = ? AND principal_id = ?",
            (lane_id, task, head, kind, principal_id),
        ).fetchone() is not None:
            raise PrincipalError("idempotency_conflict", f"this principal is already recorded as {kind} of this exact head")
        refusal = _attribution_refusal(connection, kind, lane_id, task, head, principal_id, session_id)
        if refusal is None and independence is not None:
            # A further reviewer rule (review binding policy) decided inside
            # the same transaction against the authors recorded now.
            refusal = independence(connection, [dict(row) for row in connection.execute(
                "SELECT principal_id, session_id, harness FROM lane_attributions WHERE lane_id = ? AND task = ? AND head = ? AND kind = 'author' ORDER BY recorded, rowid",
                (lane_id, task, head))])
        if refusal is not None:
            # A refused attribution is audited and committed; nothing else is written.
            record = _audit_context(context, method, principal_id, required, True)
            audit.append(store, record, "lane-attribution", connection=connection,
                         laneId=lane_id, task=task, head=head, kind=kind, sessionId=session_id,
                         harness=harness, verdict=verdict, outcome="denied", reason=refusal[0])
        else:
            record = _audit_context(context, method, principal_id, required, True)
            event = audit.append(store, record, "lane-attribution", connection=connection,
                                 laneId=lane_id, task=task, head=head, kind=kind, sessionId=session_id,
                                 harness=harness, verdict=verdict, outcome="recorded")
            attribution_id = "attr_" + secrets.token_hex(16)
            connection.execute(
                "INSERT INTO lane_attributions(id, lane_id, task, head, kind, principal_id, session_id, harness, verdict, audit_ref, recorded) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (attribution_id, lane_id, task, head, kind, principal_id, session_id, harness, verdict, event["id"], store.clock()),
            )
            recorded = dict(connection.execute("SELECT * FROM lane_attributions WHERE id = ?", (attribution_id,)).fetchone())
    if refusal is not None:
        raise PrincipalError("policy_denied", refusal[1], refusal[0])
    return recorded


def record_author(store, context, actor, *, lane_id, task, head):
    """Record ``actor`` (a live session principal or the account context) as an author of an exact head.

    Refused once the head has a recorded review.
    """
    return _attribute(store, context, actor, kind="author", lane_id=lane_id, task=task, head=head)


def record_review(store, context, actor, *, lane_id, task, head, verdict, independence=None):
    """Record a reviewer verdict on an exact head; an author of that head is refused and the refusal audited.

    ``independence(connection, authors)`` may add a further refusal, returned
    as ``(reason, message)``, decided in the same transaction.
    """
    if verdict not in VERDICTS:
        raise PrincipalError("invalid_request", f"verdict must be one of {', '.join(VERDICTS)}")
    return _attribute(store, context, actor, kind="reviewer", lane_id=lane_id, task=task, head=head, verdict=verdict,
                      independence=independence)
