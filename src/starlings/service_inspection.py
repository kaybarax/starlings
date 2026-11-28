"""Read-only, authority-bound projections for operation and release-window handles.

The projections deliberately exclude the accepted request, raw terminal payloads,
frozen inputs, filesystem paths, and artifact contents. These entry points only
read an existing authority row; they never reconcile, initialize, or drain work.
"""

from __future__ import annotations

from contextlib import contextmanager
import json
import re

from . import release_windows
from .service import Response, ServiceError, _failure


@contextmanager
def read_snapshot(store):
    """Use the caller's transaction or own a deferred read for one request."""
    with store._operation_lock:
        connection = store.connection
        if connection.in_transaction:
            yield
            return
        connection.execute("BEGIN")
        try:
            yield
        finally:
            connection.execute("ROLLBACK")


_SAFE_KEYS = frozenset({
    "id", "method", "state", "phase", "outcome", "ok", "code", "reason",
    "data", "error", "details",
    "serviceMode", "modeGeneration", "principalId", "requestDigest",
    "resultArtifact", "profile", "kind", "schema", "byteLength", "authorityScope",
    "version", "opened", "updated", "closed", "created", "at",
    "target", "ref", "expectedRef", "resourceId", "operationId",
    "parentOperationId", "childOperationId", "windowId", "releaseWindowId",
    "activeWindowId", "queueOrder", "snapshotDigest", "readinessDigest", "digest",
    "disposition", "stageQueue", "drainChild", "requesterPrincipalId", "stagedBy",
    "batch", "batchId", "lane", "laneId", "laneIds",
    "candidateId", "planId", "runId", "receiptId", "artifactId",
    "count", "total", "completed", "attempted", "succeeded", "failed",
    "pending", "readiness", "status", "reconciliationRequired",
})
_SAFE_STRING = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}\Z")
_SAFE_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_SAFE_CODE = re.compile(r"[a-z][a-z0-9_-]{0,127}\Z")
_CODE_KEYS = frozenset({"reason", "phase", "state", "outcome", "status", "code", "disposition"})


def _safe_value(value, depth=0, key=None):
    """Copy only a small, stable allowlist of scalar metadata."""
    if depth > 4:
        return None
    if type(value) is dict:
        result = {}
        for key in sorted(value):
            if type(key) is not str or key not in _SAFE_KEYS:
                continue
            safe = _safe_value(value[key], depth + 1, key)
            if safe is not None:
                result[key] = safe
        return result
    if type(value) is list:
        return [item for raw in value if (item := _safe_value(raw, depth + 1, key)) is not None]
    if type(value) is bool or value is None:
        return value
    if type(value) is int:
        return value
    if type(value) is float:
        return value if value >= 0 else None
    if type(value) is str:
        if key in _CODE_KEYS:
            return value if _SAFE_CODE.fullmatch(value) else None
        if _SAFE_STRING.fullmatch(value) or _SAFE_DIGEST.fullmatch(value):
            return value
    return None


def _request_authority(service, row):
    """Resolve authority from the immutable accepted request/resource binding.

    Unknown request shapes fail closed. The caller's configured authority by
    itself is not evidence that an arbitrary operation belongs to it.
    """
    try:
        snapshot = json.loads(row["request_json"])
        arguments = snapshot["arguments"]
        if type(arguments) is not dict:
            return None
    except (KeyError, TypeError, ValueError, json.JSONDecodeError):
        return None
    connection = service.context.store.connection
    # A release-window operation is directly bound by the owner's unique
    # operation_id relation, including parked and closed windows.
    linked = connection.execute(
        "SELECT authority FROM release_windows WHERE operation_id = ?", (row["id"],),
    ).fetchone()
    if linked is not None:
        return linked["authority"]
    method = row["method"]
    if method in {"candidate.stage", "release.enqueue"}:
        batch = arguments.get("batch")
        if type(batch) is not str:
            return None
        bound = connection.execute("SELECT authority FROM batches WHERE name = ?", (batch,)).fetchone()
        return bound["authority"] if bound is not None else None
    if method == "release.advance":
        window_id = arguments.get("windowId")
        if type(window_id) is not str:
            return None
        bound = connection.execute("SELECT authority FROM release_windows WHERE id = ?", (window_id,)).fetchone()
        return bound["authority"] if bound is not None else None
    if method == "plan.create":
        batch = arguments.get("batch")
        if type(batch) is not str:
            return None
        bound = connection.execute("SELECT authority FROM batches WHERE name = ?", (batch,)).fetchone()
        return bound["authority"] if bound is not None else None
    if method in {"run.start", "run.cancel"}:
        plan_id = arguments.get("planId")
        if type(plan_id) is not str and method == "run.cancel":
            run_id = arguments.get("runId")
            bound = connection.execute(
                "SELECT p.authority FROM runs r JOIN plans p ON p.id = r.plan_id WHERE r.id = ?",
                (run_id,),
            ).fetchone() if type(run_id) is str else None
        else:
            bound = connection.execute("SELECT authority FROM plans WHERE id = ?", (plan_id,)).fetchone() if type(plan_id) is str else None
        return bound["authority"] if bound is not None else None
    return None


def inspect_operation(service, operation_id):
    if type(operation_id) is not str or not operation_id:
        return _failure("invalid_request")
    try:
        row = service.context.store.connection.execute(
            "SELECT * FROM operations WHERE id = ?", (operation_id,),
        ).fetchone()
        handle = service.operations.get(operation_id)
    except Exception:
        return _failure("parked_conflict")
    if row is None or handle is None:
        return _failure("invalid_request", details={"reason": "resource_not_found"})
    authority = _request_authority(service, row)
    if authority is None or service.authority is None or authority != str(service.authority):
        return _failure("invalid_request", details={"reason": "resource_not_found"})
    projection = {
        "id": handle["id"],
        "method": handle["method"],
        "principalId": handle["principalId"],
        "serviceMode": handle["serviceMode"],
        "modeGeneration": handle["modeGeneration"],
        "requestDigest": handle["requestDigest"],
        "state": handle["state"],
        "phase": handle["phase"],
        "progress": _safe_value(handle.get("progress", [])),
        "terminalOutcome": _safe_value(handle.get("terminalOutcome")),
        "reconciliationRequired": bool(handle.get("reconciliationRequired")),
        "created": row["created"],
        "updated": row["updated"],
    }
    return Response(True, projection)


def _window_projection(row):
    return {
        "id": row["id"],
        "target": row["target"],
        "operationId": row["operation_id"],
        "state": row["state"],
        "outcome": row["outcome"],
        "version": row["version"],
        "opened": row["opened"],
        "updated": row["updated"],
        "closed": row["closed"],
    }


def inspect_window(service, *, window_id=None, target=None, active=False):
    if service.authority is None:
        return _failure("unsupported")
    authority = str(service.authority)
    try:
        if active:
            if target is not None:
                row = release_windows.active(service.context.store, authority, target)
            else:
                rows = service.context.store.connection.execute(
                    "SELECT id FROM release_windows WHERE authority = ? "
                    "AND state IN ('open', 'parked', 'closing', 'ambiguous') ORDER BY opened, id LIMIT 2",
                    (authority,),
                ).fetchall()
                if len(rows) > 1:
                    return Response(False, error=ServiceError.create(
                        "invalid_request", details={"reason": "active_window_ambiguous"},
                    ))
                row = release_windows.active_for_authority(service.context.store, authority)
        else:
            row = release_windows.get(service.context.store, window_id)
    except Exception:
        return _failure("parked_conflict")
    if row is None or row.get("authority") != authority:
        return _failure("invalid_request", details={"reason": "resource_not_found"})
    return Response(True, _window_projection(row))
