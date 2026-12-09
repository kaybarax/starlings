"""Correlated cooperative audit events.

Events are append-only records for the cooperative state owner. They are not
tamper-resistant and do not attest to a kernel identity.
"""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
import json
import secrets
from datetime import datetime, timezone


class AuditFailure(RuntimeError):
    """A required audit event could not be made durable."""

    def __init__(self, message, context=None):
        super().__init__(message)
        self.correlation_id = context.correlation_id if context else None
        self.operation_id = context.operation_id if context else None


@dataclass
class AuditContext:
    correlation_id: str
    operation_id: str
    method: str
    principal_id: str
    mode: str
    generation: str
    configuration_digest: str | None
    authority_evaluations: tuple[dict, ...] = ()
    final_outcome: str | None = None
    authority_decision: str = "recorded_cooperative_owner"


_current: ContextVar[tuple[object, AuditContext] | None] = ContextVar("starlings_audit", default=None)


def current():
    return _current.get()


def append(store, context, event, *, connection=None, **fields):
    """Append one bounded event; caller-supplied data must already be sanitized."""
    reserved = {"id", "timestamp", "correlationId", "principalId", "operationId", "method", "mode", "modeGeneration", "modeConfigurationDigest", "authorityDecision", "authorityEvaluations", "event"}
    if reserved.intersection(fields):
        raise AuditFailure("audit event attempts to replace trusted context", context)
    authority = fields.pop("authority_evaluations", None) or context.authority_evaluations
    allowed_fields = {
        "intent": {"expected", "requestDigest"},
        "dispatch-intent": {"expected", "requestDigest"},
        "outcome": {"outcome"},
        "provenance-baseline": {
            "targetRef", "baselineRecordId", "previousBaselineRecordId",
            "version", "changed", "reason", "outcome",
        },
        "provenance-park-resolution": {
            "targetRef", "parkId", "resolutionRecordId", "predecessorHead",
            "acceptedHead", "sourceDirection", "reviewReason", "evidenceRefs", "outcome",
        },
        "git": {"operation", "refs", "digest", "status"},
        "check-evidence": {"resourceRefs", "evidenceId", "outcome"},
        # A session token never appears in an audit event.
        "principal-session-mint": {"sessionId", "sessionPrincipalId", "roles", "expiresAt", "harness", "outcome", "reason"},
        "lane-attribution": {"laneId", "task", "head", "kind", "sessionId", "harness", "verdict", "outcome", "reason"},
        "lane-park-resolution": {"laneId", "parkId", "parkReason", "action", "recordedTip", "observedTip", "reviewReason", "outcome", "refusalCode"},
        "lane-dependency": {"laneId", "task", "prerequisiteLaneId", "prerequisiteTask", "outcome", "reason"},
        "lane-stage-group": {"groupId", "name", "lanes", "candidateId", "commit", "targetRef", "targetHead",
                             "publicationId", "kind", "state", "outcome", "reason", "reviews", "policyDigest"},
        "lane-group-review": {"groupId", "candidateId", "sessionId", "harness", "verdict", "independence", "authors", "outcome", "reason"},
    }
    if event not in allowed_fields or set(fields) - allowed_fields[event]:
        raise AuditFailure("audit event shape is unsupported", context)
    payload = {
        "id": "audit_" + secrets.token_hex(16),
        "timestamp": datetime.fromtimestamp(store.clock(), timezone.utc).isoformat().replace("+00:00", "Z"),
        "correlationId": context.correlation_id,
        "principalId": context.principal_id,
        "operationId": context.operation_id,
        "method": context.method,
        "mode": context.mode,
        "modeGeneration": context.generation,
        "modeConfigurationDigest": context.configuration_digest,
        "authorityDecision": context.authority_decision,
        "authorityEvaluations": authority or [{
            "rule": context.method,
            "mode": context.mode,
            "requiredAuthority": "any-client",
            "result": "not_enforced_cooperative" if context.mode == "cooperative" else "denied_enforced",
            "identitySource": "cooperative-local-owner" if context.mode == "cooperative" else "kernel-peer-uid",
            "modeGeneration": context.generation,
            "modeConfigurationDigest": context.configuration_digest,
        }],
        "event": event,
        **fields,
    }
    try:
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False)
        if len(encoded) > 64 * 1024:
            raise ValueError("audit event exceeds size limit")
        if connection is not None:
            connection.execute("INSERT INTO audit_events(id, correlation_id, operation_id, event, record, created) VALUES (?, ?, ?, ?, ?, ?)", (payload["id"], context.correlation_id, context.operation_id, event, encoded, store.clock()))
        elif store.connection.in_transaction:
            store.connection.execute("INSERT INTO audit_events(id, correlation_id, operation_id, event, record, created) VALUES (?, ?, ?, ?, ?, ?)", (payload["id"], context.correlation_id, context.operation_id, event, encoded, store.clock()))
        else:
            with store.transaction() as connection:
                connection.execute("INSERT INTO audit_events(id, correlation_id, operation_id, event, record, created) VALUES (?, ?, ?, ?, ?, ?)", (payload["id"], context.correlation_id, context.operation_id, event, encoded, store.clock()))
    except Exception as exc:
        raise AuditFailure("required audit event could not be persisted", context) from exc
    return payload


def enforced_store(store):
    """Whether this state has recorded an operation under an enforced authority."""
    return store.connection.execute(
        "SELECT 1 FROM operations WHERE service_mode='enforced' LIMIT 1"
    ).fetchone() is not None


def enforced_context_required():
    from .batches import Failure

    return Failure(
        "blocked", "enforced-context-required",
        "this state is bound to an enforced authority; protected owner work runs only inside its audited enforced service operation",
    )


@contextmanager
def scope(store, *, method, principal_id="cooperative-state-owner", mode="cooperative", generation="legacy", configuration_digest=None, operation_id=None, correlation_id=None, expected=None, record=None):
    """Persist intent before dispatch and outcome before returning to a client.

    ``record`` is an already evaluated ``AuditContext`` (for example
    ``principals.audit_context`` for a role-checked lane operation); it then
    replaces the context built here from the protected-operation table.
    """
    if mode == "cooperative" and enforced_store(store):
        # A cooperative owner path must not run against enforced state.
        raise enforced_context_required()
    if record is not None:
        if not isinstance(record, AuditContext) or record.method != method:
            raise AuditFailure("audit scope record does not match its method", record if isinstance(record, AuditContext) else None)
        yield from _scoped(store, record, expected)
        return
    from importlib.resources import files
    matrix = json.loads(files("starlings").joinpath("schemas/protected-operations-v1.json").read_text(encoding="utf-8"))
    entry = next((item for item in matrix["operations"] if item["method"] == method), None)
    authority = entry["authority"] if entry else "any-client"
    evaluation = {
        "rule": method,
        "mode": mode,
        "requiredAuthority": authority,
        "result": "not_enforced_cooperative" if mode == "cooperative" else "denied_enforced",
        "identitySource": "cooperative-local-owner" if mode == "cooperative" else "kernel-peer-uid",
        "modeGeneration": generation,
        "modeConfigurationDigest": configuration_digest,
    }
    context = AuditContext(
        correlation_id or "corr_" + secrets.token_hex(16),
        operation_id or "cli_" + secrets.token_hex(16), method, principal_id,
        mode, generation, configuration_digest, (evaluation,),
    )
    yield from _scoped(store, context, expected)


def _scoped(store, context, expected):
    token = _current.set((store, context))
    try:
        append(store, context, "intent", expected=expected or {})
        try:
            yield context
        except AuditFailure:
            raise
        except BaseException:
            append(store, context, "outcome", outcome="reconciliation-required")
            raise
        else:
            append(store, context, "outcome", outcome=context.final_outcome or "completed")
    finally:
        _current.reset(token)


def record_git(*, operation, refs=(), digest=None, status=None):
    active = current()
    if active is None:
        return
    store, context = active
    categories = {"update-ref", "fetch", "push", "ls-remote", "worktree", "init", "commit-tree", "pack-refs", "gc", "prune", "other"}
    category = operation if operation in categories else "other"
    append(store, context, "git", operation=category, refs=list(refs), digest=digest, status=status)


def check_reference(ctx, run_id, check_id):
    """Return trusted outer correlation metadata without changing evidence IDs."""
    active = current()
    if active is None:
        return None
    _, context = active
    record(ctx.store, context, "check-evidence", resourceRefs=[f"run:{run_id}/check:{check_id}"])
    return {"correlationId": context.correlation_id, "operationId": context.operation_id}


def record(store, context, event, **fields):
    return append(store, context, event, **fields)


def set_outcome(context, outcome):
    if type(outcome) is not str or not outcome:
        raise ValueError("audit outcome must be nonempty text")
    context.final_outcome = outcome


@contextmanager
def operation_scope(store, context):
    token = _current.set((store, context))
    try:
        yield context
    finally:
        _current.reset(token)
