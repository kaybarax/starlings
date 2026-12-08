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
from contextvars import ContextVar

from .errors import ApiError, from_stored
from . import audit


MAX_REQUEST_BYTES = 256 * 1024
MAX_TERMINAL_BYTES = 64 * 1024
MAX_IDEMPOTENCY_KEY_LENGTH = 256
# The authority-api-v1 wire envelope accepts 16-128 characters. The in-process
# cooperative port accepts the documented superset 1-256 for existing callers;
# a socket adapter must reject keys outside the wire range before dispatch.
WIRE_IDEMPOTENCY_KEY_MIN_LENGTH = 16
WIRE_IDEMPOTENCY_KEY_MAX_LENGTH = 128


def wire_idempotency_key_valid(key):
    """Return whether ``key`` fits the authority-api-v1 wire bounds."""
    return (type(key) is str
            and WIRE_IDEMPOTENCY_KEY_MIN_LENGTH <= len(key) <= WIRE_IDEMPOTENCY_KEY_MAX_LENGTH)

_dispatch_admission: ContextVar[object | None] = ContextVar("operation_dispatch_admission", default=None)
_release_drain: ContextVar[object | None] = ContextVar("operation_release_drain", default=None)


def current_dispatch_admission():
    """Internal service-to-owner handoff; never serialized or request supplied."""
    return _dispatch_admission.get()


def current_release_drain():
    """Internal capability for one validated queue child; never request supplied."""
    return _release_drain.get()


def _bounded_progress(progress):
    """Keep queue and reserved-child origins pinned while bounding history."""
    pinned = []
    origin = next((item for item in progress if type(item) is dict and
                   type(item.get("stageQueue")) is dict), None)
    child = next((item for item in progress if type(item) is dict and
                  type(item.get("releaseDrainChild")) is dict), None)
    for item in (origin, child):
        if item is not None and item not in pinned:
            pinned.append(item)
    recent = progress[-32:]
    combined = {id(item): item for item in (*pinned, *recent)}
    if len(combined) <= 32:
        return list(combined.values())
    selected = list(pinned)
    for item in reversed(recent):
        if item not in selected:
            selected.append(item)
        if len(selected) == 32:
            break
    # Preserve source order while retaining both immutable origin records.
    selected_ids = {id(item) for item in selected}
    return [item for item in progress if id(item) in selected_ids]


def _queue_origin(progress):
    return next((item.get("stageQueue") for item in progress
                 if type(item) is dict and type(item.get("stageQueue")) is dict), None)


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

    def __init__(self, store, authority_context, dispatcher, audit_evaluator=None,
                 dispatch_admission=None, dispatch_admission_cleanup=None):
        self.store = store
        self.authority_context = authority_context
        self.dispatcher = dispatcher
        self.audit_evaluator = audit_evaluator
        self.dispatch_admission = dispatch_admission
        self.dispatch_admission_cleanup = dispatch_admission_cleanup

    def accept(self, request, validate_new=None, authority_evaluation=None, acceptance_hook=None):
        detached, digest, request_json = snapshot_request(request)
        key = detached.idempotency_key
        if type(key) is not str or not key or len(key) > MAX_IDEMPOTENCY_KEY_LENGTH:
            raise InvalidOperation("idempotency key must be a nonempty string of at most 256 characters")
        with self.store.transaction() as connection:
            return self.accept_in(connection, detached, validate_new=validate_new,
                                  authority_evaluation=authority_evaluation,
                                  acceptance_hook=acceptance_hook)

    def accept_in(self, connection, request, *, validate_new=None, authority_evaluation=None,
                  acceptance_hook=None, acceptance=None, return_context=False):
        """Reserve a durable operation using a caller-owned SQL transaction.

        Used by owners composing a parent claim with its uniquely linked child;
        it does not open a nested transaction or cross the owner boundary.
        """
        detached, digest, request_json = snapshot_request(request)
        key = detached.idempotency_key
        if type(key) is not str or not key or len(key) > MAX_IDEMPOTENCY_KEY_LENGTH:
            raise InvalidOperation("idempotency key must be a nonempty string of at most 256 characters")
        now = self.store.clock()
        operation_id = "op_" + secrets.token_hex(16)
        context = self.authority_context
        existing = connection.execute(
            "SELECT o.* FROM operations o WHERE o.idempotency_key = ?", (key,)
        ).fetchone()
        if existing is not None:
            if (existing["principal_id"] != context.principal_id or existing["method"] != detached.method
                    or existing["request_digest"] != digest
                    or existing["service_mode"] != context.mode.deployment_mode
                    or existing["mode_generation"] != context.mode.generation):
                raise IdempotencyConflict("idempotency key is already bound")
            return (existing["id"], None, None) if return_context else (existing["id"], None)
        if validate_new is not None:
            validation_error = validate_new()
            if validation_error is not None:
                return None, validation_error
        accepted = acceptance_hook(connection, detached, operation_id, now) if acceptance_hook is not None else acceptance
        if accepted is not None and type(accepted) is not dict:
            raise InvalidOperation("operation acceptance metadata must be an object")
        initial_phase = accepted.get("phase", "accepted") if accepted else "accepted"
        initial_progress = [{"phase": "accepted", "at": now}]
        if accepted is not None:
            initial_progress.extend(accepted.get("progress", []))
        audit_expected = detached.expected
        if accepted is not None and accepted.get("auditExpected") is not None:
            audit_expected = {**detached.expected, "stagingQueue": accepted["auditExpected"]}
        connection.execute(
            "INSERT INTO operations(id, method, principal_id, service_mode, mode_generation, idempotency_key, "
            "request_digest, request_json, state, phase, progress_json, terminal_json, "
            "evidence_json, created, updated, version) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'accepted', ?, ?, NULL, ?, ?, ?, 1)",
            (operation_id, detached.method, context.principal_id, context.mode.deployment_mode,
             context.mode.generation, key, digest, request_json, initial_phase,
             json.dumps(_bounded_progress(initial_progress), separators=(",", ":")),
             "[]", now, now),
        )
        context_value = audit.AuditContext(
            "corr_" + operation_id[3:], operation_id, detached.method, context.principal_id,
            context.mode.deployment_mode, context.mode.generation, context.mode.digest,
            (authority_evaluation,) if authority_evaluation else (),
        )
        audit.append(self.store, context_value, "intent", connection=connection,
                     expected=audit_expected, requestDigest=digest,
                     authority_evaluations=[authority_evaluation] if authority_evaluation else [])
        return (operation_id, None, context_value) if return_context else (operation_id, None)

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
                progress = json.loads(row["progress_json"])
                queue_origin = _queue_origin(progress)
                drain_link = next((item.get("releaseDrainChild") for item in progress
                                   if type(item) is dict and type(item.get("releaseDrainChild")) is dict), None)
                # A queued parent is never generic-client-dispatchable, even
                # after its private lifecycle phase advances. A reserved drain
                # child is also private; only the owner capability may execute it.
                drain_capability = _release_drain.get()
                private_child = drain_link is not None
                if queue_origin is not None or (private_child and (
                    drain_capability is None
                    or getattr(drain_capability, "child_id", None) != operation_id
                    or getattr(drain_capability, "parent_id", None) != drain_link.get("parentId")
                    or getattr(drain_capability, "snapshot_digest", None) != drain_link.get("snapshotDigest")
                    or getattr(drain_capability, "readiness_digest", None) != drain_link.get("readinessDigest")
                )):
                    return self._resource(row)
                accepted_record = connection.execute(
                    "SELECT record FROM audit_events WHERE operation_id = ? AND event = 'intent' ORDER BY created LIMIT 1",
                    (operation_id,),
                ).fetchone()
                evaluations = tuple(json.loads(accepted_record["record"]).get("authorityEvaluations", [])) if accepted_record else ()
                accepted_event = json.loads(accepted_record["record"]) if accepted_record else None
                if accepted_event and accepted_event.get("modeConfigurationDigest") != self.authority_context.mode.digest:
                    now = self.store.clock()
                    progress.append({"phase": "reconciliation-required", "reason": "mode_configuration_changed", "at": now})
                    connection.execute(
                        "UPDATE operations SET state = 'parked', phase = 'reconciliation-required', progress_json = ?, updated = ?, version = version + 1 WHERE id = ? AND state = 'accepted'",
                        (json.dumps(_bounded_progress(progress), separators=(",", ":")), now, operation_id),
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
                if private_child and drain_capability is not None:
                    context_value = drain_capability.audit_context
                request_value = json.loads(row["request_json"])
                now = self.store.clock()
                progress = json.loads(row["progress_json"])
                dispatch_admission = None
                if self.dispatch_admission is not None:
                    decision = self.dispatch_admission(connection, row, request_value, context_value)
                    if decision and decision.get("deferred"):
                        return self._resource(row)
                    if decision and decision.get("queued") is not None:
                        queued = decision["queued"]
                        progress.extend(queued.get("progress", []))
                        queue_expected = queued.get("auditExpected", {})
                        audit.append(self.store, context_value, "intent", connection=connection,
                                     expected={**request_value["expected"], "stagingQueue": queue_expected},
                                     requestDigest=row["request_digest"])
                        now = self.store.clock()
                        connection.execute(
                            "UPDATE operations SET phase = 'release-window-queued', progress_json = ?, updated = ?, version = version + 1 WHERE id = ? AND state = 'accepted'",
                            (json.dumps(_bounded_progress(progress), separators=(",", ":")), now, operation_id),
                        )
                        return self._resource(connection.execute("SELECT * FROM operations WHERE id = ?", (operation_id,)).fetchone())
                    if decision and decision.get("terminal") is not None:
                        outcome = decision["terminal"]
                        terminal, encoded = _canonical(outcome, MAX_TERMINAL_BYTES)
                        state = "succeeded" if terminal.get("ok") is True else "failed"
                        audit.append(self.store, context_value, "outcome", connection=connection, outcome=state)
                        progress.append({"phase": state, "at": now})
                        connection.execute(
                            "UPDATE operations SET state = ?, phase = ?, progress_json = ?, terminal_json = ?, updated = ?, version = version + 1 WHERE id = ? AND state = 'accepted'",
                            (state, state, json.dumps(_bounded_progress(progress), separators=(",", ":")), encoded.decode("ascii"), now, operation_id),
                        )
                        return self._resource(connection.execute("SELECT * FROM operations WHERE id = ?", (operation_id,)).fetchone())
                    if decision is not None:
                        dispatch_admission = decision.get("admission")
                now = self.store.clock()
                progress = json.loads(row["progress_json"])
                progress.append({"phase": "running", "at": now})
                claimed = connection.execute(
                    "UPDATE operations SET state = 'running', phase = 'owner-dispatch', progress_json = ?, updated = ?, version = version + 1 WHERE id = ? AND state = 'accepted'",
                    (json.dumps(_bounded_progress(progress), separators=(",", ":")), now, operation_id),
                ).rowcount
                if claimed != 1:
                    current = connection.execute("SELECT * FROM operations WHERE id = ?", (operation_id,)).fetchone()
                    return self._resource(current) if current is not None else None
                audit.append(self.store, context_value, "dispatch-intent", connection=connection,
                             expected=request_value["expected"], requestDigest=row["request_digest"])
        # The running CAS is committed before crossing the owner boundary. If
        # the process stops here, get() reports the uncertainty and never replays.
        try:
            from .service import Request

            admission_token = _dispatch_admission.set(dispatch_admission)
            owner_called = False
            try:
                with audit.operation_scope(self.store, context_value):
                    owner_called = True
                    response = self.dispatcher(Request(
                        request_value["method"], request_value["arguments"], request_value["expected"],
                        row["idempotency_key"],
                    ))
            finally:
                _dispatch_admission.reset(admission_token)
            outcome = self._response_value(response)
        except Exception:
            if not locals().get("owner_called", False) and self.dispatch_admission_cleanup is not None:
                try:
                    self.dispatch_admission_cleanup(dispatch_admission)
                except Exception:
                    pass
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
                        (state, state, json.dumps(_bounded_progress(progress), separators=(",", ":")), encoded.decode("ascii"), json.dumps(evidence_refs, separators=(",", ":")), now, operation_id),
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
        data = outcome.get("data") if outcome.get("ok") is True else None
        error = outcome.get("error") if outcome.get("ok") is not True else None
        details = error.get("details") if type(error) is dict and type(error.get("details")) is dict else {}
        projection = data if type(data) is dict else details
        references = []
        run_id = projection.get("runId", projection.get("run_id")) if type(projection) is dict else None
        receipt_id = projection.get("receiptId", projection.get("receipt_id")) if type(projection) is dict else None
        promotion_id = (projection.get("promotionJournalRef", projection.get("promotionId", projection.get("promotion_id")))
                        if type(projection) is dict else None)
        with self.store._operation_lock:
            if type(run_id) is str and len(run_id) <= 128:
                row = self.store.connection.execute("SELECT 1 FROM runs WHERE id=?", (run_id,)).fetchone()
                if row is not None:
                    references.append({"type": "run", "id": run_id})
            if type(receipt_id) is str and len(receipt_id) <= 128:
                row = self.store.connection.execute("SELECT 1 FROM receipts WHERE id=?", (receipt_id,)).fetchone()
                if row is not None:
                    references.append({"type": "receipt", "id": receipt_id})
            if type(promotion_id) is str and len(promotion_id) <= 128:
                row = self.store.connection.execute(
                    "SELECT 1 FROM promotions WHERE id=?", (promotion_id,),
                ).fetchone()
                if row is not None:
                    references.append({"type": "promotion", "id": promotion_id})
        value = data.get("value") if type(data) is dict else None
        digest = value.get("digest") if type(value) is dict else None
        if type(digest) is str and len(digest) == 64 and not any(char not in "0123456789abcdef" for char in digest):
            with self.store._operation_lock:
                row = self.store.connection.execute(
                    "SELECT 1 FROM trusted_policies WHERE digest = ? LIMIT 1", (digest,)
                ).fetchone()
            if row is not None:
                references.append({"type": "trusted_policy", "digest": digest})
        journal_ids = []
        if type(projection) is dict:
            journal_id = projection.get("journalId", projection.get("journal_id"))
            if type(journal_id) is str:
                journal_ids.append(journal_id)
            plural = projection.get("journalIds", projection.get("journal_ids"))
            if type(plural) is list:
                journal_ids.extend(plural)
        seen_journals = set()
        for journal_id in journal_ids:
            if type(journal_id) is not str or len(journal_id) > 128 or journal_id in seen_journals:
                continue
            seen_journals.add(journal_id)
            with self.store._operation_lock:
                row = self.store.connection.execute(
                    "SELECT 1 FROM authority_journal WHERE id = ? LIMIT 1", (journal_id,)
                ).fetchone()
            if row is not None:
                references.append({"type": "authority_journal", "id": journal_id})
        return references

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
                    (json.dumps(_bounded_progress(progress), separators=(",", ":")), now, operation_id),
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
        progress = json.loads(row["progress_json"])
        visible_progress = []
        for item in progress:
            item = dict(item)
            queue = item.get("stageQueue")
            if type(queue) is dict:
                snapshot = queue.get("snapshot") if type(queue.get("snapshot")) is dict else {}
                item["stageQueue"] = {
                    "releaseWindowId": queue.get("releaseWindowId"),
                    "activeWindowId": queue.get("activeWindowId"),
                    "queueOrder": queue.get("queueOrder"),
                    "snapshotDigest": queue.get("snapshotDigest"),
                    "disposition": snapshot.get("disposition"),
                    "batch": (snapshot.get("batch") or {}).get("name") if type(snapshot.get("batch")) is dict else None,
                    "laneIds": [lane.get("id") for lane in snapshot.get("selectedLanes", []) if type(lane) is dict],
                    "requesterPrincipalId": queue.get("requesterPrincipalId"),
                    "stagedBy": queue.get("stagedBy"),
                }
            drain = item.pop("releaseDrainChild", None)
            if type(drain) is dict:
                item["drainChild"] = {"operationId": drain.get("operationId"),
                                      "state": drain.get("state"),
                                      "readiness": drain.get("readiness")}
            visible_progress.append(item)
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
            "progress": visible_progress,
            "terminalOutcome": terminal,
            "evidenceRefs": json.loads(row["evidence_json"]),
            "reconciliationRequired": state in {"running", "parked"},
            "created": row["created"],
            "updated": row["updated"],
            "version": row["version"],
        }

