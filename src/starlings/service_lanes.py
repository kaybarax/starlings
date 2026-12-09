"""The managed-lane client port of authority API 1.1: lanes, dependencies, groups and session principals.

This is the seam the ``starlings lanes`` and ``starlings session`` commands
call, the same way the other commands reach the authority service through a
client port. API 1.1 defines it as a separate port beside the authority
service: the ``lanePort`` section of ``schemas/authority-api-v1.json`` gives
each method's request, result and error shape, the protected-operation row it
follows (``Method.rule``) and how its caller is presented, and
``authority-api-v1.1-freeze.json`` freezes them. None of these methods is in
``AuthorityService.supported_methods``: the authority service's frozen 1.0
rules (an idempotency key and an expected fence on every mutation, no session
binding) do not apply here, and the lane port's own rules below are the
contract. The port is in-process only; no socket serves it yet.

**Identity.** A client is bound once to the trusted account context its
startup configuration grants (``cooperativeRoles``). Before its first call it
may present one session token with ``handshake``, as the frozen API
handshake presents ``sessionToken`` for a whole connection: the token must
resolve to a live session principal minted under the same mode and
configuration generation (``principals.resolve_session``), otherwise the
handshake is refused with ``expired_authority`` and never falls back to the
account context. After a handshake every call runs as that session principal
with its minted roles. No request field names or switches the principal.

**Roles and guards.** Every mutation needs the role of the protected-operation
row it follows (``Method.rule``) in the bound context, checked before the
owner runs, and every mutation (allowed or denied) is audited with that
evaluation as an intent and outcome pair. The owners keep all their own
guards (trusted managed-lane policy, leases, release windows, parks, review
binding, reviewer independence, dependency checks), and the owners that check
roles themselves still do. A handoff and a refresh-resolution submission
need a presented worker session: the session principal, never an
assignment's principal ID, is recorded as the author of the exact head. A
review (lane or group) needs a presented session too, unless the account
principal is a named human reviewer of the trusted policy
(``lanes.human_reviewers``): the account issues every session and holds
every configured role, so it is never an anonymous reviewer.

Reads (``lane.status``, ``lane.explain``) are role-free and write nothing.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from . import audit, batches, managed_lanes, principals
from .batches import Failure
from .errors import SCHEMA_ID
from .service import Request, Response

API_VERSION = "1.1"


@dataclass(frozen=True)
class Method:
    role: str | None
    rule: str | None
    required: tuple = ()
    optional: tuple = ()
    session: bool = False
    read: bool = False
    # A session, or the account principal named a human reviewer by the trusted policy.
    session_or_human: bool = False


_LEASE = ("owner", "leaseSeconds")

# The protected-operation row each method follows, and so the role it needs.
METHODS = {
    "lane.status": Method(None, None, optional=("batch",), read=True),
    "lane.explain": Method(None, None, ("lane",), ("batch",), read=True),
    "principal.session.mint": Method("coordinator", "principal.session.mint", ("sessionId", "roles", "expiresInSeconds"), ("harness",)),
    "lane.create": Method("coordinator", "assignment.create", ("name", "owner"), ("harness",)),
    "lane.batch.open": Method("coordinator", "assignment.create", ("batch", "lanes"), _LEASE),
    "lane.batch.join": Method("coordinator", "assignment.create", ("batch", "lane"), _LEASE),
    "lane.batch.end": Method("coordinator", "assignment.create", ("batch",)),
    "lane.task.assign": Method("coordinator", "assignment.create", ("batch", "lane", "task", "principal"), ("harness", *_LEASE)),
    "lane.task.handoff": Method("worker", "task.handoff", ("batch", "lane", "task", "head"), session=True),
    "lane.review.record": Method("reviewer", "review.record", ("lane", "task", "head", "verdict"), session_or_human=True),
    "lane.assemble": Method("staging", "lane.assemble", ("batch", "lane"), _LEASE),
    "lane.ready": Method("staging", "lane.freeze", ("batch", "lane"), _LEASE),
    "lane.stage": Method("staging", "candidate.stage", ("batch",), _LEASE),
    "lane.refresh": Method("staging", "candidate.refresh", ("batch", "lane"), _LEASE),
    "lane.resolution.submit": Method("worker", "task.handoff", ("batch", "lane", "head"), _LEASE, session=True),
    "lane.resolution.resolve": Method("staging", "lane.resolve", ("batch", "lane", "head"), _LEASE),
    "lane.dependency.add": Method("coordinator", "assignment.create", ("lane", "task", "prerequisiteLane", "prerequisiteTask")),
    "lane.dependency.withdraw": Method("coordinator", "assignment.create", ("lane", "task", "prerequisiteLane", "prerequisiteTask")),
    "lane.group.create": Method("staging", "candidate.stage", ("name", "lanes")),
    "lane.group.build": Method("staging", "candidate.stage", ("group",)),
    "lane.group.review": Method("reviewer", "review.record", ("candidateId", "verdict"), session_or_human=True),
    "lane.group.stage": Method("staging", "candidate.stage", ("candidateId",), _LEASE),
    "lane.group.publish": Method("coordinator", "authority.publish", ("candidateId",), _LEASE),
    "lane.group.reconcile": Method("coordinator", "recovery.reconcile", ("publicationId",)),
    "lane.group.resolve": Method("coordinator", "recovery.resolve", ("publicationId", "outcome", "review")),
    "lane.publish": Method("coordinator", "authority.publish", (), _LEASE),
    "lane.park.resolve": Method("coordinator", "recovery.resolve", ("lane", "action", "reason"), _LEASE),
}

# Request fields that would claim an identity or a mode; never accepted.
_IDENTITY_FIELDS = frozenset({"actorUid", "actor_uid", "uid", "principalId", "principal_id", "sessionToken", "deploymentMode", "mode"})

# API error codes the owners raise, and the CLI status each maps to.
_API_STATUS = {
    "invalid_request": "invalid", "stale_candidate": "stale", "stale_review": "stale", "failed_check": "failed",
    "policy_denied": "blocked", "parked_conflict": "parked", "expired_authority": "conflict",
    "ambiguous_publication": "parked", "idempotency_conflict": "conflict", "missing_dependency": "blocked",
    "unsupported": "invalid",
}


@dataclass(frozen=True)
class LaneError:
    """A lane port refusal (``LanePortError``): the owner's status, stable code, message and data, and the API error code it maps to."""

    status: str
    code: str
    message: str
    data: object = None
    api_code: str = "invalid_request"

    def to_dict(self):
        value = {"status": self.status, "code": self.code, "message": self.message, "apiCode": self.api_code}
        if self.data is not None:
            value["data"] = self.data
        return value


# Each not-ready hold reason and the frozen API error code whose remediation
# fits it. A refusal whose holds all fall in one class maps to that class's
# code; mixed holds, or any other hold (a pending handoff, a missing or
# rejected review, nothing to stage), map to invalid_request.
_HOLD_CODES = {
    "review-stale": "stale_review", "authors-changed": "stale_review",
    "refresh-required": "stale_candidate", "target-moved": "stale_candidate", "candidate-moved": "stale_candidate",
    "lane-parked": "parked_conflict",
}
_DEPENDENCY_REASONS = ("dependency-", "prerequisite-", "prerequisites-")


def _hold_code(code):
    if code.startswith(_DEPENDENCY_REASONS):
        return "missing_dependency"
    return _HOLD_CODES.get(code, "invalid_request")


def _api_code(status, code, data=None):
    if code in _API_STATUS:
        return code
    if code == "not-ready":
        # Not ready is not parked: map the holds to the closest frozen code.
        reasons = data.get("reasons") if type(data) is dict else None
        classes = {_hold_code(item.get("code", "")) for item in reasons or () if type(item) is dict}
        return classes.pop() if len(classes) == 1 else "invalid_request"
    if code in ("policy_denied", "session-required", "not-assignee") or code.endswith("-refused") and "author" in code:
        return "policy_denied"
    if "prerequisite" in code or "dependency" in code:
        return "missing_dependency"
    return {"invalid": "invalid_request", "stale": "stale_candidate", "conflict": "idempotency_conflict",
            "parked": "parked_conflict", "blocked": "parked_conflict", "failed": "failed_check"}.get(status, "parked_conflict")


def _refusal(status, code, message, data=None):
    return Response(False, error=LaneError(status, code, message, data, _api_code(status, code, data)))


def _owner_error(exc):
    """Map an owner exception to a refusal, keeping its stable code and data."""
    from .lane_deps import DependencyError
    from .stage_groups import GroupError

    if isinstance(exc, Failure):
        return _refusal(exc.status, exc.code, exc.message, exc.data)
    if isinstance(exc, (GroupError, principals.PrincipalError, DependencyError)):
        code = getattr(exc, "reason", None) or exc.code
        data = getattr(exc, "data", None) or None
        return Response(False, error=LaneError(_API_STATUS.get(exc.code, "invalid"), code, str(exc), data, exc.code))
    raise exc


class LaneService:
    """Dispatch the API 1.1 lane port methods to their owners for one bound authority and principal."""

    def __init__(self, ctx, authority_context, authority):
        self.ctx = ctx
        self.account = authority_context
        self.authority = Path(authority)
        self.context = authority_context
        self.session = None
        self._called = False
        self._refused = False

    # Connection identity.

    def handshake(self, session_token=None):
        """Bind a session principal for every later call, once and before any call; refuse any token the store does not accept."""
        if self._called or self.session is not None:
            return _refusal("invalid", "handshake-order", "a session is presented once, before the first call")
        if session_token is None:
            self._called = True
            return Response(True, self._identity())
        try:
            principal = principals.resolve_session(self.ctx.store, self.account, session_token)
        except principals.PrincipalError as exc:
            # Never fall back to the account context: every later call is refused too.
            self._called = True
            self._refused = True
            return Response(False, error=LaneError("conflict", "expired_authority", str(exc), None, "expired_authority"))
        self.session = principal
        self.context = principals.session_context(self.account, principal)
        self._called = True
        return Response(True, self._identity())

    def _identity(self):
        return {"apiVersion": API_VERSION, "schemaId": SCHEMA_ID, "principalId": self.context.principal_id,
                "sessionId": None if self.session is None else self.session.session_id,
                "harness": None if self.session is None else self.session.harness,
                "roles": sorted(self.context.roles), "supportedMethods": sorted(METHODS)}

    @property
    def actor(self):
        return self.session if self.session is not None else self.context

    # Dispatch.

    def call(self, request):
        self._called = True
        if self._refused:
            return Response(False, error=LaneError("conflict", "expired_authority", "the presented session was not accepted; this connection carries no principal", None, "expired_authority"))
        if not isinstance(request, Request) or type(request.arguments) is not dict:
            return _refusal("invalid", "invalid", "a lane call is a typed Request with an arguments object")
        method = METHODS.get(request.method)
        if method is None:
            return _refusal("invalid", "unsupported", f"method {request.method!r} is not a lane port method")
        arguments = dict(request.arguments)
        if _IDENTITY_FIELDS.intersection(arguments) or request.expected:
            return _refusal("invalid", "invalid", "caller identity and mode are not request fields, and lane methods take no fence")
        missing = [name for name in method.required if name not in arguments]
        unknown = sorted(set(arguments) - set(method.required) - set(method.optional))
        if missing or unknown:
            return _refusal("invalid", "invalid", f"{request.method}: missing {', '.join(missing) or 'nothing'}; unknown {', '.join(unknown) or 'nothing'}")
        handler = getattr(self, "_" + request.method.replace(".", "_"))
        if method.read:
            try:
                status, data = handler(arguments)
            except (Failure, principals.PrincipalError) as exc:
                return _owner_error(exc)
            return Response(True, {"status": status, **data})
        return self._mutate(request.method, method, arguments, handler)

    def _authority(self, name, method, arguments):
        """The authority, rule, decision and audit result of one call (park accept follows the uid-0 row)."""
        if name == "lane.park.resolve":
            return principals.park_resolution_authority(self.context, arguments.get("action"))
        allowed = method.role in self.context.roles
        return method.role, method.rule, allowed, "authorized_role" if allowed else "denied_role"

    def _mutate(self, name, method, arguments, handler):
        required, rule, allowed, result = self._authority(name, method, arguments)
        record = principals.audit_context(self.context, name, self.context.principal_id, required, allowed, result)
        expected = {key: value for key, value in arguments.items()
                    if type(value) is str and key in ("batch", "lane", "task", "head", "name", "group", "candidateId", "publicationId")
                    and len(value) <= 128}
        with audit.scope(self.ctx.store, method=name, record=record, expected=expected) as scope:
            if not allowed:
                audit.set_outcome(scope, "denied:policy_denied")
                message = (f"{name} with action accept is an out-of-band history acceptance ({rule}) and needs uid 0: the cooperative local state owner, never a session principal"
                           if required == "uid-0" else f"{name} requires the {required} role, which this principal does not hold")
                return _refusal("blocked", "policy_denied", message, {"requiredRole": required, "rule": rule})
            if method.session and self.session is None:
                audit.set_outcome(scope, "denied:session-required")
                return _refusal("blocked", "session-required",
                                f"{name} records the caller as an author and needs a presented worker session; the account context is never used as an author",
                                {"rule": method.rule})
            if method.session_or_human and self.session is None and not self._named_human():
                audit.set_outcome(scope, "denied:session-required")
                return _refusal("blocked", "session-required",
                                f"{name} records the caller as a reviewer and needs a presented reviewer session, unless the account principal "
                                "is a named human reviewer of the trusted policy (lanes.human_reviewers)", {"rule": method.rule})
            try:
                status, data = handler(arguments)
            except Exception as exc:
                response = _owner_error(exc)
                audit.set_outcome(scope, "refused:" + response.error.code[:100])
                return response
            audit.set_outcome(scope, "returned:" + status)
        return Response(True, {"status": status, **data})

    # Helpers.

    def _named_human(self):
        """Whether the account principal is a named human reviewer of the policy the authority trusts now."""
        from . import review_binding

        try:
            humans = review_binding.trusted_review_policy(self.ctx, self.authority).levels.human_reviewers
        except (Failure, principals.PrincipalError):
            return False
        return self.context.principal_id in humans

    def _lease(self, arguments):
        seconds = arguments.get("leaseSeconds", 600)
        if type(seconds) is not int or not 1 <= seconds <= 86400:
            raise batches.invalid("leaseSeconds: expected 1..86400")
        owner = arguments.get("owner")
        if owner is not None:
            batches.check_text(owner, "--owner")
        return {"owner": owner, "seconds": seconds}

    def _gov(self):
        return managed_lanes.governing(self.ctx, self.authority)

    def _lane_id(self, lane):
        gov = self._gov()
        return managed_lanes.load_lane(self.ctx.store.connection, gov.authority, lane)["id"]

    def _lane_name(self, lane_id):
        row = self.ctx.store.connection.execute("SELECT name FROM lane_identities WHERE id = ?", (lane_id,)).fetchone()
        return None if row is None else row["name"]

    def _group(self, group):
        gov = self._gov()
        row = self.ctx.store.connection.execute(
            "SELECT id FROM lane_stage_groups WHERE authority = ? AND (id = ? OR name = ?) AND closed IS NULL ORDER BY created DESC LIMIT 1",
            (str(gov.authority), group, group)).fetchone()
        if row is None:
            raise batches.invalid(f"no open stage group {group!r} for authority {gov.authority}")
        return gov, row["id"]

    def _candidate_authority(self, candidate_id):
        from . import stage_groups

        gov = self._gov()
        value = stage_groups.candidate(self.ctx.store, candidate_id) if type(candidate_id) is str else None
        if value is None or stage_groups.group(self.ctx.store, value["group_id"])["authority"] != str(gov.authority):
            raise batches.invalid(f"unknown group candidate {candidate_id!r} for authority {gov.authority}")
        return gov, value

    # Reads.

    def _lane_status(self, arguments):
        from . import lane_status
        return lane_status.status(self.ctx, self.authority, batch=arguments.get("batch"))

    def _lane_explain(self, arguments):
        from . import lane_status
        return lane_status.explain(self.ctx, self.authority, arguments["lane"], batch=arguments.get("batch"))

    # Session principals.

    def _principal_session_mint(self, arguments):
        seconds = arguments["expiresInSeconds"]
        if type(seconds) is not int or seconds < 1:
            raise batches.invalid("expiresInSeconds: expected a positive number of seconds")
        roles = arguments["roles"]
        if type(roles) is not list:
            raise batches.invalid("roles: expected a list of session roles")
        expires = datetime.fromtimestamp(self.ctx.store.clock() + seconds, timezone.utc).isoformat().replace("+00:00", "Z")
        return "ok", principals.mint_session(self.ctx.store, self.context, session_id=arguments["sessionId"], roles=roles,
                                             expires_at=expires, harness=arguments.get("harness"))

    # Lanes and batches.

    def _lane_create(self, arguments):
        return managed_lanes.create_lane(self.ctx, self.authority, arguments["name"], owner=arguments["owner"],
                                         harness=arguments.get("harness"), created_by=self.context.principal_id)

    def _lane_batch_open(self, arguments):
        if type(arguments["lanes"]) is not list:
            raise batches.invalid("lanes: expected a list of lane names")
        return managed_lanes.open_batch(self.ctx, self.authority, arguments["batch"], arguments["lanes"], **self._lease(arguments))

    def _lane_batch_join(self, arguments):
        return managed_lanes.join_lane(self.ctx, self.authority, arguments["batch"], arguments["lane"], **self._lease(arguments))

    def _lane_batch_end(self, arguments):
        return managed_lanes.end_batch(self.ctx, self.authority, arguments["batch"])

    def _lane_task_assign(self, arguments):
        return managed_lanes.assign_task(self.ctx, self.authority, arguments["batch"], arguments["lane"], arguments["task"],
                                         principal=arguments["principal"], harness=arguments.get("harness"), **self._lease(arguments))

    def _lane_task_handoff(self, arguments):
        return managed_lanes.handoff(self.ctx, self.authority, arguments["batch"], arguments["lane"], arguments["task"], arguments["head"],
                                     context=self.context, actor=self.actor)

    def _lane_review_record(self, arguments):
        from . import review_binding

        task = arguments["task"]
        # Refresh resolutions and accepted outside tips are reviewed at the
        # staging gate, as the review seam decides them; tasks at the task gate.
        gate = "staging" if task in (managed_lanes.RESOLUTION_TASK, managed_lanes.EXTERNAL_TASK) else "task"
        lane_id = self._lane_id(arguments["lane"])
        recorded = review_binding.record_review(self.ctx, self.context, self.actor, lane_id=lane_id, task=task,
                                                head=arguments["head"], verdict=arguments["verdict"], gate=gate)
        review = recorded["review"]
        return "ok", {"review_id": review["id"], "lane": arguments["lane"], "lane_id": lane_id, "task": task, "head": review["head"],
                      "gate": gate, "verdict": review["verdict"], "reviewer": {"principal": review["principal_id"], "session": review["session_id"],
                                                                                 "harness": review["harness"]},
                      "authors": recorded["authors"]}

    def _lane_assemble(self, arguments):
        return managed_lanes.assemble(self.ctx, self.authority, arguments["batch"], arguments["lane"], **self._lease(arguments))

    def _lane_ready(self, arguments):
        return managed_lanes.mark_ready(self.ctx, self.authority, arguments["batch"], arguments["lane"], **self._lease(arguments))

    def _lane_stage(self, arguments):
        return managed_lanes.stage(self.ctx, self.authority, arguments["batch"], **self._lease(arguments))

    def _lane_refresh(self, arguments):
        return managed_lanes.refresh(self.ctx, self.authority, arguments["batch"], arguments["lane"], **self._lease(arguments))

    def _lane_resolution_submit(self, arguments):
        return managed_lanes.submit_resolution(self.ctx, self.authority, arguments["batch"], arguments["lane"], arguments["head"],
                                               context=self.context, actor=self.actor, **self._lease(arguments))

    def _lane_resolution_resolve(self, arguments):
        return managed_lanes.resolve_refresh(self.ctx, self.authority, arguments["batch"], arguments["lane"], arguments["head"],
                                             **self._lease(arguments))

    def _dependency(self, arguments, write):
        lane_id, prerequisite = self._lane_id(arguments["lane"]), self._lane_id(arguments["prerequisiteLane"])
        row = write(self.ctx.store, self.context, lane_id=lane_id, task=arguments["task"], prerequisite_lane_id=prerequisite,
                    prerequisite_task=arguments["prerequisiteTask"])
        return "ok", {"lane": self._lane_name(lane_id), "lane_id": lane_id, "task": row["task"],
                      "prerequisite_lane": self._lane_name(prerequisite), "prerequisite_lane_id": prerequisite,
                      "prerequisite_task": row["prerequisite_task"], "created": row["created"], "withdrawn": row["withdrawn"]}

    def _lane_dependency_add(self, arguments):
        from . import lane_deps
        return self._dependency(arguments, lane_deps.add_dependency)

    def _lane_dependency_withdraw(self, arguments):
        from . import lane_deps
        return self._dependency(arguments, lane_deps.withdraw_dependency)

    # Atomic stage groups.

    def _group_view(self, value):
        return {"group_id": value["id"], "name": value["name"], "authority": value["authority"], "lane_ids": value["lanes"],
                "lanes": [self._lane_name(lane_id) for lane_id in value["lanes"]], "closed": value["closed"]}

    def _candidate_view(self, value):
        return {"candidate_id": value["id"], "group_id": value["group_id"], "commit": value["commit_id"], "target_ref": value["target_ref"],
                "target_head": value["target_head"],
                "members": [{"lane": self._lane_name(item["laneId"]), "lane_id": item["laneId"], "tip": item["tip"]} for item in value["members"]]}

    def _lane_group_create(self, arguments):
        from . import stage_groups

        if type(arguments["lanes"]) is not list:
            raise batches.invalid("lanes: expected a list of lane names")
        gov = self._gov()
        lane_ids = [self._lane_id(lane) for lane in arguments["lanes"]]
        value = stage_groups.create_group(self.ctx.store, self.context, authority=str(gov.authority), name=arguments["name"], lanes=lane_ids)
        return "ok", self._group_view(value)

    def _lane_group_build(self, arguments):
        from . import stage_groups

        gov, group_id = self._group(arguments["group"])
        value = stage_groups.build_candidate(self.ctx.store, self.context, gov.authority, group_id, gov.target_ref)
        return "ok", {**self._candidate_view(value), "group": self._group_view(stage_groups.group(self.ctx.store, group_id))["name"]}

    def _lane_group_review(self, arguments):
        from . import stage_groups

        gov, value = self._candidate_authority(arguments["candidateId"])
        review = stage_groups.record_group_review(self.ctx, self.context, self.actor, repository=gov.authority,
                                                  candidate_id=value["id"], verdict=arguments["verdict"])
        return "ok", {"review_id": review["id"], "candidate_id": value["id"], "verdict": review["verdict"],
                      "reviewer": {"principal": review["principal_id"], "session": review["session_id"], "harness": review["harness"]},
                      "independence": review["independence"], "authors": review["authors"]}

    def _publication_view(self, row):
        return {"publication_id": row["id"], "candidate_id": row["candidate_id"], "kind": row["kind"], "state": row["state"],
                "destination": row["destination"], "updates": row["updates"], "outcome": row["outcome"]}

    def _lane_group_stage(self, arguments):
        from . import group_publish

        _, value = self._candidate_authority(arguments["candidateId"])
        # Every member lane ref is verified at its tip in the candidate in the
        # same transaction: the target moves only if each still holds it.
        extra = tuple((managed_lanes.lane_ref(self._lane_name(item["laneId"])), item["tip"], item["tip"]) for item in value["members"])
        lease = self._lease(arguments)
        row = group_publish.stage_group(self.ctx, self.context, value["id"], extra_updates=extra, owner=lease["owner"], seconds=lease["seconds"])
        return "ok", self._publication_view(row)

    def _lane_group_publish(self, arguments):
        from . import group_publish

        _, value = self._candidate_authority(arguments["candidateId"])
        lease = self._lease(arguments)
        row = group_publish.publish_group(self.ctx, self.context, value["id"], owner=lease["owner"], seconds=lease["seconds"])
        return "ok", self._publication_view(row)

    def _group_publication(self, publication_id):
        """A group stage or publication journal row of a candidate of the bound authority."""
        from . import group_publish

        row = group_publish.publication(self.ctx.store, publication_id) if type(publication_id) is str else None
        if row is None:
            raise batches.invalid(f"unknown group publication {publication_id!r}")
        self._candidate_authority(row["candidate_id"])
        return row

    def _lane_group_reconcile(self, arguments):
        from . import group_publish

        row = self._group_publication(arguments["publicationId"])
        return "ok", self._publication_view(group_publish.reconcile(self.ctx, self.context, row["id"]))

    def _lane_group_resolve(self, arguments):
        from . import group_publish

        row = self._group_publication(arguments["publicationId"])
        resolved = group_publish.resolve(self.ctx, self.context, row["id"], outcome=arguments["outcome"], review=arguments["review"])
        return "ok", self._publication_view(resolved)

    def _lane_publish(self, arguments):
        return managed_lanes.publish_lanes(self.ctx, self.authority, **self._lease(arguments))

    def _lane_park_resolve(self, arguments):
        return managed_lanes.resolve_lane_park(self.ctx, self.authority, arguments["lane"], action=arguments["action"],
                                               context=self.context, reason=arguments["reason"], **self._lease(arguments))


class LaneClient:
    """In-process client port for the API 1.1 lane methods of one bound ``LaneService``."""

    def __init__(self, service):
        self._service = service

    def handshake(self, session_token=None):
        return self._service.handshake(session_token)

    def call(self, request):
        return self._service.call(request)
