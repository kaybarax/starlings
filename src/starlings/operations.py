"""Durable lifecycle records for cooperative authority operations.

This module stores accepted requests and outcomes; domain rules remain in the
service owners. Client keys are reserved atomically with their durable handles;
an operation whose process may have stopped after entering ``running`` is never
replayed.
"""

from __future__ import annotations

import hashlib
import json
import math
import secrets

from .errors import ApiError, from_stored
from . import audit


MAX_REQUEST_BYTES = 256 * 1024
MAX_TERMINAL_BYTES = 64 * 1024
MAX_IDEMPOTENCY_KEY_LENGTH = 256


class InvalidOperation(ValueError):
    """The request cannot be represented as a bounded canonical JSON value."""


class IdempotencyConflict(ValueError):
    """A client key is already bound to another request or service context."""


def _validate_json(value, depth=0):
    if depth > 64:
        raise InvalidOperation("operation payload exceeds the maximum nesting depth")
    if value is None or type(value) in (bool, int, str):
        return
    if type(value) is float:
        if not math.isfinite(value):
            raise InvalidOperation("operation request must contain only finite JSON numbers")
        return
    if type(value) is list:
        for item in value:
            _validate_json(item, depth + 1)
        return
    if type(value) is dict:
        if any(type(key) is not str for key in value):
            raise InvalidOperation("operation request JSON object keys must be strings")
        for item in value.values():
            _validate_json(item, depth + 1)
        return
    raise InvalidOperation("operation request must contain only JSON values")


def _canonical(value, limit):
    try:
        _validate_json(value)
        encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")
        decoded = json.loads(encoded)
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise InvalidOperation("operation request must contain only finite JSON values") from exc
    if len(encoded) > limit:
        raise InvalidOperation("operation payload exceeds the configured size limit")
    return decoded, encoded


def snapshot_request(request):
    """Return a detached typed request copy and its stable canonical digest."""
    from .service import Request

    if not isinstance(request, Request):
        raise InvalidOperation("operation request must be a typed Request")
    value = {
        "method": request.method,
        "arguments": request.arguments,
        "expected": request.expected,
    }
    copied, encoded = _canonical(value, MAX_REQUEST_BYTES)
    frozen = Request(
        copied["method"], copied["arguments"], copied["expected"], request.idempotency_key
    )
    return frozen, hashlib.sha256(encoded).hexdigest(), encoded.decode("ascii")


class OperationManager:
    """Persist handles and make a single compare-and-set owner dispatch."""

    def __init__(self, store, authority_context, dispatcher, audit_evaluator=None):
        self.store = store
        self.authority_context = authority_context
        self.dispatcher = dispatcher
        self.audit_evaluator = audit_evaluator

    def accept(self, request, validate_new=None, authority_evaluation=None):
        detached, digest, request_json = snapshot_request(request)
        key = detached.idempotency_key
        if type(key) is not str or not key or len(key) > MAX_IDEMPOTENCY_KEY_LENGTH:
            raise InvalidOperation("idempotency key must be a nonempty string of at most 256 characters")
        now = self.store.clock()
        operation_id = "op_" + secrets.token_hex(16)
        context = self.authority_context
        with self.store.transaction() as connection:
            existing = connection.execute(
                "SELECT o.* FROM operations o WHERE o.idempotency_key = ?", (key,)
            ).fetchone()
            if existing is not None:
                if (
                    existing["principal_id"] != context.principal_id
                    or existing["method"] != detached.method
                    or existing["request_digest"] != digest
                    or existing["service_mode"] != context.mode.deployment_mode
                    or existing["mode_generation"] != context.mode.generation
                ):
                    raise IdempotencyConflict("idempotency key is already bound")
                return existing["id"], None
            if validate_new is not None:
                validation_error = validate_new()
                if validation_error is not None:
                    return None, validation_error
            connection.execute(
                "INSERT INTO operations(id, method, principal_id, service_mode, mode_generation, idempotency_key, "
                "request_digest, request_json, state, phase, progress_json, terminal_json, "
                "evidence_json, created, updated, version) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'accepted', ?, ?, NULL, ?, ?, ?, 1)",
                (
                    operation_id, detached.method, context.principal_id,
                    context.mode.deployment_mode, context.mode.generation, key, digest, request_json,
                    "accepted", json.dumps([{"phase": "accepted", "at": now}], separators=(",", ":")),
                    "[]", now, now,
                ),
            )
            context_value = audit.AuditContext(
                "corr_" + operation_id[3:], operation_id, detached.method,
                context.principal_id, context.mode.deployment_mode,
                context.mode.generation, context.mode.digest,
                (authority_evaluation,) if authority_evaluation else (),
            )
            audit.append(self.store, context_value, "intent", connection=connection,
                         expected=detached.expected, requestDigest=digest,
                         authority_evaluations=[authority_evaluation] if authority_evaluation else [])
        return operation_id, None

    def execute(self, operation_id):
        if type(operation_id) is not str or not operation_id:
            return None
        with self.store._operation_lock:
            with self.store.transaction() as connection:
                row = connection.execute("SELECT * FROM operations WHERE id = ?", (operation_id,)).fetchone()
                if row is None:
                    return None
                if not self._in_scope(row):
                    return None
                if row["state"] != "accepted":
                    return self._resource(row)
                accepted_record = connection.execute(
                    "SELECT record FROM audit_events WHERE operation_id = ? AND event = 'intent' ORDER BY created LIMIT 1",
                    (operation_id,),
                ).fetchone()
                evaluations = tuple(json.loads(accepted_record["record"]).get("authorityEvaluations", [])) if accepted_record else ()
                accepted_event = json.loads(accepted_record["record"]) if accepted_record else None
                if accepted_event and accepted_event.get("modeConfigurationDigest") != self.authority_context.mode.digest:
                    now = self.store.clock()
                    progress = json.loads(row["progress_json"])
                    progress.append({"phase": "reconciliation-required", "reason": "mode_configuration_changed", "at": now})
                    connection.execute(
                        "UPDATE operations SET state = 'parked', phase = 'reconciliation-required', progress_json = ?, updated = ?, version = version + 1 WHERE id = ? AND state = 'accepted'",
                        (json.dumps(progress[-32:], separators=(",", ":")), now, operation_id),
                    )
                    context_value = audit.AuditContext(
                        "corr_" + operation_id[3:], operation_id, row["method"],
                        row["principal_id"], row["service_mode"], row["mode_generation"],
                        accepted_event.get("modeConfigurationDigest"), evaluations,
                    )
                    audit.append(self.store, context_value, "outcome", connection=connection, outcome="reconciliation-required")
                    return self._resource(connection.execute("SELECT * FROM operations WHERE id = ?", (operation_id,)).fetchone())
                if not evaluations:
                    if self.audit_evaluator is None:
                        raise audit.AuditFailure("legacy protected operation has no trusted audit evaluator")
                    evaluation = self.audit_evaluator(row["method"])
                    if evaluation is None:
                        raise audit.AuditFailure("legacy protected operation cannot be evaluated")
                    evaluations = (evaluation,)
                context_value = audit.AuditContext(
                    "corr_" + operation_id[3:], operation_id, row["method"],
                    row["principal_id"], row["service_mode"], row["mode_generation"],
                    self.authority_context.mode.digest, evaluations,
                )
                now = self.store.clock()
                progress = json.loads(row["progress_json"])
                progress.append({"phase": "running", "at": now})
                claimed = connection.execute(
                    "UPDATE operations SET state = 'running', phase = 'owner-dispatch', progress_json = ?, updated = ?, version = version + 1 WHERE id = ? AND state = 'accepted'",
                    (json.dumps(progress[-32:], separators=(",", ":")), now, operation_id),
                ).rowcount
                if claimed != 1:
                    current = connection.execute("SELECT * FROM operations WHERE id = ?", (operation_id,)).fetchone()
                    return self._resource(current) if current is not None else None
                request_value = json.loads(row["request_json"])
                audit.append(self.store, context_value, "dispatch-intent", connection=connection,
                             expected=request_value["expected"], requestDigest=row["request_digest"])
        # The running CAS is committed before crossing the owner boundary. If
        # the process stops here, get() reports the uncertainty and never replays.
        try:
            from .service import Request

            with audit.operation_scope(self.store, context_value):
                response = self.dispatcher(Request(
                    request_value["method"], request_value["arguments"], request_value["expected"],
                    row["idempotency_key"],
                ))
                outcome = self._response_value(response)
        except Exception:
            return self._park(operation_id, "owner_outcome_uncertain", context_value)
        try:
            outcome, encoded = _canonical(outcome, MAX_TERMINAL_BYTES)
        except InvalidOperation:
            return self._park(operation_id, "owner_result_unserializable", context_value)
        state = "succeeded" if outcome.get("ok") is True else "failed"
        evidence_refs = self._evidence_refs(outcome)
        now = self.store.clock()
        try:
            with self.store.transaction() as connection:
                row = connection.execute("SELECT progress_json FROM operations WHERE id = ? AND state = 'running'", (operation_id,)).fetchone()
                if row is not None:
                    audit.append(self.store, context_value, "outcome", connection=connection, outcome=state)
                    progress = json.loads(row["progress_json"])
                    progress.append({"phase": state, "at": now})
                    connection.execute(
                        "UPDATE operations SET state = ?, phase = ?, progress_json = ?, terminal_json = ?, evidence_json = ?, updated = ?, version = version + 1 WHERE id = ? AND state = 'running'",
                        (state, state, json.dumps(progress[-32:], separators=(",", ":")), encoded.decode("ascii"), json.dumps(evidence_refs, separators=(",", ":")), now, operation_id),
                    )
        except Exception:
            return self._park(operation_id, "audit_outcome_unavailable", context_value)
        return self.get(operation_id)

    @staticmethod
    def _response_value(response):
        if response.ok:
            value = {"ok": True, "data": response.data}
        else:
            error = response.error
            value = {"ok": False, "error": (
                error.to_dict() if isinstance(error, ApiError)
                else ApiError.create("parked_conflict").to_dict()
            )}
        return value

    def _evidence_refs(self, outcome):
        """Return typed references only when the owner record exists durably."""
        if outcome.get("ok") is not True:
            return []
        data = outcome.get("data")
        value = data.get("value") if type(data) is dict else None
        digest = value.get("digest") if type(value) is dict else None
        if type(digest) is not str or len(digest) != 64 or any(char not in "0123456789abcdef" for char in digest):
            return []
        with self.store._operation_lock:
            row = self.store.connection.execute(
                "SELECT 1 FROM trusted_policies WHERE digest = ? LIMIT 1", (digest,)
            ).fetchone()
        if row is None:
            return []
        return [{"type": "trusted_policy", "digest": digest}]

    def get(self, operation_id):
        if type(operation_id) is not str or not operation_id:
            return None
        with self.store._operation_lock:
            row = self.store.connection.execute("SELECT * FROM operations WHERE id = ?", (operation_id,)).fetchone()
            return self._resource(row) if row is not None and self._in_scope(row) else None

    def _in_scope(self, row):
        context = self.authority_context
        return (
            row["principal_id"] == context.principal_id
            and row["service_mode"] == context.mode.deployment_mode
            and row["mode_generation"] == context.mode.generation
        )

    def _park(self, operation_id, reason, audit_context=None):
        now = self.store.clock()
        with self.store.transaction() as connection:
            row = connection.execute(
                "SELECT progress_json FROM operations WHERE id = ? AND state = 'running'",
                (operation_id,),
            ).fetchone()
            if row is not None:
                progress = json.loads(row["progress_json"])
                progress.append({"phase": "reconciliation-required", "reason": reason, "at": now})
                connection.execute(
                    "UPDATE operations SET state = 'parked', phase = 'reconciliation-required', progress_json = ?, updated = ?, version = version + 1 WHERE id = ? AND state = 'running'",
                    (json.dumps(progress[-32:], separators=(",", ":")), now, operation_id),
                )
        if audit_context is not None:
            try:
                audit.append(self.store, audit_context, "outcome", outcome="reconciliation-required")
            except audit.AuditFailure:
                pass
        return self.get(operation_id)

    @staticmethod
    def _resource(row):
        state = row["state"]
        terminal = json.loads(row["terminal_json"]) if row["terminal_json"] else None
        if type(terminal) is dict and terminal.get("ok") is False:
            terminal = dict(terminal)
            terminal["error"] = from_stored(terminal.get("error")).to_dict()
        return {
            "id": row["id"],
            "method": row["method"],
            "principalId": row["principal_id"],
            "idempotencyKey": row["idempotency_key"],
            "serviceMode": row["service_mode"],
            "modeGeneration": row["mode_generation"],
            "requestDigest": row["request_digest"],
            "state": state,
            "phase": row["phase"],
            "progress": json.loads(row["progress_json"]),
            "terminalOutcome": terminal,
            "evidenceRefs": json.loads(row["evidence_json"]),
            "reconciliationRequired": state in {"running", "parked"},
            "created": row["created"],
            "updated": row["updated"],
            "version": row["version"],
        }

