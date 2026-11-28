"""Typed, read-only exact release-window recovery fence."""

from __future__ import annotations

import hashlib
import json
import math
import re

from . import gitops, release_windows
from .service import Response, _failure


_SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")
_SAFE_REF = re.compile(r"refs/heads/[A-Za-z0-9._/-]{1,256}\Z")


def _digest(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def fence(service, request):
    """Observe the complete exact-window fence in the caller's read snapshot."""
    if (type(request.arguments) is not dict
            or set(request.arguments) != {"resourceType", "windowId"}
            or request.arguments.get("resourceType") != "release-window"
            or request.expected
            or request.idempotency_key is not None):
        return _failure("invalid_request")
    window_id = request.arguments["windowId"]
    if type(window_id) is not str or not _SAFE_ID.fullmatch(window_id) or service.authority is None:
        return _failure("invalid_request")
    connection = service.context.store.connection
    row = connection.execute(
        "SELECT * FROM release_windows WHERE id = ? AND authority = ?",
        (window_id, str(service.authority)),
    ).fetchone()
    if row is None or row["state"] not in {"open", "parked", "ambiguous"}:
        return _failure("stale_candidate")
    if (type(row["target"]) is not str or not _SAFE_REF.fullmatch(row["target"])
            or not _digest(row["request_digest"])
            or type(row["version"]) is not int or row["version"] < 1):
        return _failure("parked_conflict")

    binding = release_windows._window_binding(service.context.store, row)
    owner_lease = connection.execute(
        "SELECT owner,token,expires FROM leases WHERE resource = ?",
        ("release-window:" + window_id,),
    ).fetchone()
    if (binding["resource"] != "release-window:" + window_id
            or binding["requestDigest"] != row["request_digest"]
            or binding["target"] != row["target"]
            or binding["owner"] != row["operation_id"]
            or binding["authorityDigest"] != hashlib.sha256(row["authority"].encode("utf-8")).hexdigest()
            or binding["correlationId"] != row["correlation_id"]
            or type(binding.get("deadline")) not in (int, float)
            or type(binding.get("seconds")) is not int
            or not 0 < binding["seconds"] <= 86400
            or (owner_lease is not None and (
                owner_lease["owner"] != row["operation_id"]
                or hashlib.sha256(owner_lease["token"].encode("ascii")).hexdigest() != binding["tokenDigest"]
            ))):
        return _failure("parked_conflict")
    now = service.context.store.clock()
    if owner_lease is not None and owner_lease["expires"] > now:
        return _failure("parked_conflict")
    protected = binding.get("protectedTargets")
    authority_prefix = f"target:{service.authority}:"
    if (type(protected) is not list or not protected or len(set(protected)) != len(protected)
            or any(type(resource) is not str or not resource.startswith(authority_prefix)
                   or not _SAFE_REF.fullmatch(resource[len(authority_prefix):])
                   for resource in protected)):
        return _failure("parked_conflict")
    for resource in protected:
        lease = connection.execute(
            "SELECT expires FROM leases WHERE resource = ?", (resource,),
        ).fetchone()
        if lease is not None and lease["expires"] > now:
            return _failure("parked_conflict")

    frozen = release_windows.frozen_inputs(service.context.store, window_id)
    if frozen is not None:
        frozen_at = frozen.get("frozen")
        if (type(frozen_at) not in (int, float) or not math.isfinite(frozen_at)
                or frozen_at <= 0):
            return _failure("parked_conflict")
    input_digest = None if frozen is None else frozen.get("digest")
    if frozen is not None:
        try:
            content_digest = hashlib.sha256(json.dumps(
                frozen["inputs"], sort_keys=True, separators=(",", ":"), allow_nan=False,
            ).encode("utf-8")).hexdigest()
        except (KeyError, TypeError, ValueError, UnicodeError):
            return _failure("parked_conflict")
        if not _digest(input_digest) or content_digest != input_digest:
            return _failure("parked_conflict")
    try:
        observed = gitops.ref_value(service.authority, row["target"])
    except Exception:
        return _failure("parked_conflict")
    if (type(observed) is not str or len(observed) not in (40, 64)
            or any(ch not in "0123456789abcdef" for ch in observed)):
        return _failure("stale_candidate")
    return Response(True, {
        "windowId": window_id,
        "requestDigest": row["request_digest"],
        "inputDigest": input_digest,
        "resourceVersion": row["version"],
        "targetRef": row["target"],
        "observedObjectId": observed,
    })
