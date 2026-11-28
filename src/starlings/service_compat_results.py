"""Lossless, bounded owner-result snapshots for legacy-compatible seams.

These immutable artifacts are an adapter input, not a second owner store. The
server supplies the resource binding and ``capture_service_result`` includes
the trusted authority/mode scope in the digest-bound envelope. Historical
private paths are captured only for the legacy cooperative profile.
"""

from __future__ import annotations

import hashlib
import json

from .service_artifacts import ArtifactError, capture_service_result


SCHEMA = "starlings.owner-result.v1"


def authority_resource_id(service):
    """Return a stable opaque identifier for the server-bound authority."""
    authority = getattr(service, "authority", None)
    if authority is None:
        raise ArtifactError("artifact_authority_mismatch")
    digest = hashlib.sha256(str(authority).encode("utf-8")).hexdigest()
    return f"authority-{digest}"


def owner_failure(exc):
    """Freeze the structured public fields of a domain-owner failure."""
    status = getattr(exc, "status", None)
    code = getattr(exc, "code", None)
    message = getattr(exc, "message", None)
    if type(status) is not str:
        status = "failed"
    if type(code) is not str:
        code = "owner-error"
    if type(message) is not str:
        message = "owner operation failed"
    value = {"status": status, "code": code, "message": message}
    if hasattr(exc, "data"):
        value["data"] = exc.data
    return value


def capture_owner_result(service, method, resource_id, operation_id, *, status, result=None, error=None):
    """Capture one full owner tuple/error, or return ``None`` outside legacy mode.

    Capture happens only after the owner returns. Enforced-mode service results
    remain on their existing path; the profile guard on artifact reads rejects
    cooperative snapshots before any lookup or storage access.
    """
    mode = getattr(getattr(service, "authority_context", None), "mode", None)
    if mode is None or mode.deployment_mode != "cooperative":
        return None
    payload = {
        "schema": SCHEMA,
        "method": method,
        "operationId": operation_id,
        "status": status,
        "data": result,
        "error": error,
    }
    kind = f"{method}.result"
    artifact = capture_service_result(
        service, kind=kind, resource_id=resource_id, payload=payload,
    )
    return artifact.to_dict()


def try_capture_owner_result(service, method, resource_id, operation_id, *, status, result=None, error=None):
    """Return a typed reference or an explicit capture-failure code."""
    try:
        return capture_owner_result(
            service, method, resource_id, operation_id,
            status=status, result=result, error=error,
        ), None
    except ArtifactError as exc:
        return None, exc.code


def result_summary(value, *, max_items=32, _depth=0):
    """Build a compact response summary without changing the stored snapshot."""
    if type(value) is not dict:
        return {}
    if _depth >= 4:
        return {"omitted": True, "field_count": len(value)}
    summary = {}
    items = list(value.items())
    for key, item in items[:64]:
        normalized = key.casefold().replace("_", "")
        if normalized in {"note", "message", "push", "stderr", "stdout", "diagnostic", "prose"}:
            continue
        if key == "history":
            if type(item) is list:
                summary["history_count"] = len(item)
            continue
        if any(token in normalized for token in ("path", "root", "directory", "worktree", "repository", "mirror", "upstream")) or key == "authority":
            # These may contain private local paths or remote URLs. The full
            # historical representation remains available in the cooperative
            # result artifact for the schema-1 adapter.
            continue
        if type(item) is list:
            if any(word in normalized for word in ("message", "note", "diagnostic", "prose")):
                summary[f"{key}_count"] = len(item)
                continue
            summary[key] = [
                result_summary(value, max_items=max_items, _depth=_depth + 1)
                if type(value) is dict else value[:512] if type(value) is str else value
                for value in item[:max_items]
            ]
            if len(item) > max_items:
                summary[f"{key}_count"] = len(item)
        elif type(item) is dict:
            summary[key] = result_summary(item, max_items=max_items, _depth=_depth + 1)
        elif type(item) is str:
            summary[key] = item[:512]
            if len(item) > 512:
                summary[f"{key}_truncated"] = True
        elif type(item) in (int, float, bool) or item is None:
            summary[key] = item
    if len(items) > 64:
        summary["_omitted_field_count"] = len(items) - 64
    if _depth == 0 and len(json.dumps(summary, separators=(",", ":"), ensure_ascii=True).encode("ascii")) > 48 * 1024:
        compact = {}
        for key, item in summary.items():
            if type(item) is dict:
                compact[f"{key}_count"] = len(item)
            elif type(item) is list:
                compact[f"{key}_count"] = len(item)
            elif type(item) is str:
                compact[key] = item[:256]
            else:
                compact[key] = item
        summary = compact
    return summary
