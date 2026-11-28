"""Schema-1 CLI adapter for the quality ClientPort operations.

This module contains no Store access. Authority bootstrap and resource
resolution live in :mod:`cli_service_bootstrap`; after startup, every
operation and artifact read goes through ClientPort.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
from collections.abc import Mapping

from . import batches
from .service import Request


_ERROR_STATUS = {
    "invalid_request": "invalid",
    "stale_candidate": "stale",
    "stale_review": "stale",
    "failed_check": "failed",
    "policy_denied": "blocked",
    "parked_conflict": "parked",
    "expired_authority": "conflict",
    "ambiguous_publication": "parked",
    "idempotency_conflict": "conflict",
    "missing_dependency": "blocked",
    "unsupported": "invalid",
}


def _operation_key(prefix):
    # A new CLI invocation is an intentional new operation. Retries inside
    # this invocation reuse this exact Request and key through ClientPort.
    return f"cli-{prefix}-{secrets.token_hex(16)}"


def _plain(value):
    if isinstance(value, Mapping):
        return {key: _plain(item) for key, item in value.items()}
    if type(value) in (list, tuple):
        return [_plain(item) for item in value]
    return value


def _raise_response(response):
    error = response.error
    code = error.code if error is not None else "parked_conflict"
    status = _ERROR_STATUS.get(code, "parked")
    safe = {
        "invalid": ("invalid", "The request is invalid."),
        "stale": ("stale", "The candidate or expected reference is stale."),
        "failed": ("failed", "A required check completed unsuccessfully."),
        "blocked": ("blocked", "The request is not authorized by the effective policy."),
        "parked": ("parked", "The operation is parked and needs reconciliation."),
        "conflict": ("conflict", "The operation conflicts with an accepted request."),
    }
    failure_status, message = safe[status]
    data = _plain(error.details) if error is not None and error.details else None
    handle = response.operation_handle
    if handle is not None:
        data = dict(data or {})
        data["operationHandle"] = _plain(handle)
    # Keep the stable schema-1 error shape; API prose and owner exceptions are
    # intentionally not reflected in CLI output.
    raise batches.Failure(failure_status, code, message, data)


def _response_data(response):
    if not response.ok:
        _raise_response(response)
    return dict(response.data or {})


def _read_result(client, reference):
    """Reassemble and authenticate a typed result artifact via ClientPort."""
    if type(reference) is not dict or set(reference) != {
        "schema", "profile", "kind", "resourceId", "authorityScope", "digest", "byteLength",
    }:
        raise batches.Failure("parked", "artifact_invalid_reference", "The operation result is unavailable.")
    expected_digest = reference.get("digest")
    expected_length = reference.get("byteLength")
    if (type(expected_digest) is not str or len(expected_digest) != 64
            or type(expected_length) is not int or not 1 <= expected_length <= 32 * 1024 * 1024):
        raise batches.Failure("parked", "artifact_invalid_reference", "The operation result is unavailable.")
    chunks, cursor, offset = [], None, 0
    while True:
        arguments = {"reference": reference}
        if cursor is not None:
            arguments["cursor"] = cursor
        page = _response_data(client.call(Request("artifact.read", arguments)))
        if page.get("reference") != reference or page.get("offset") != offset:
            raise batches.Failure("parked", "artifact_invalid_content", "The operation result could not be verified.")
        try:
            chunk = base64.b64decode(page["contentBase64"], validate=True)
        except (KeyError, ValueError, TypeError):
            raise batches.Failure("parked", "artifact_invalid_content", "The operation result could not be verified.") from None
        if not chunk or len(chunk) > 32 * 1024 or offset + len(chunk) > expected_length:
            raise batches.Failure("parked", "artifact_invalid_content", "The operation result could not be verified.")
        chunks.append(chunk)
        offset += len(chunk)
        cursor = page.get("nextCursor")
        if cursor is None:
            break
        if type(cursor) is not str or offset >= expected_length:
            raise batches.Failure("parked", "artifact_invalid_content", "The operation result could not be verified.")
    content = b"".join(chunks)
    if len(content) != expected_length or hashlib.sha256(content).hexdigest() != expected_digest:
        raise batches.Failure("parked", "artifact_digest_mismatch", "The operation result could not be verified.")
    try:
        payload = json.loads(content)
    except (ValueError, UnicodeError):
        raise batches.Failure("parked", "artifact_invalid_content", "The operation result could not be verified.") from None
    if (type(payload) is not dict
            or set(payload) != {"schema", "profile", "kind", "resourceId", "authorityScope", "payload"}
            or payload.get("schema") != reference["schema"]
            or payload.get("profile") != reference["profile"]
            or payload.get("kind") != reference["kind"]
            or payload.get("resourceId") != reference["resourceId"]
            or payload.get("authorityScope") != reference["authorityScope"]
            or type(payload.get("payload")) is not dict
            or set(payload["payload"]) != {"status", "data"}
            or type(payload["payload"].get("data")) is not dict):
        raise batches.Failure("parked", "artifact_invalid_content", "The operation result could not be verified.")
    return payload["payload"]["status"], payload["payload"]["data"]


def _complete(client, response, *, failure_artifact=None):
    if not response.ok:
        if failure_artifact is not None and response.error is not None:
            details = _plain(response.error.details or {})
            reference = details.pop("resultArtifact", None)
            if reference is not None:
                try:
                    status, data = _read_result(client, reference)
                    if status == "failed":
                        # Failed owner responses retain structured diagnostics;
                        # full artifacts are returned as the historical run data.
                        raise batches.Failure("failed", "failed_check", "A required check completed unsuccessfully.", data)
                except batches.Failure as exc:
                    if exc.status == "failed":
                        raise
        _raise_response(response)
    data = dict(response.data or {})
    reference = data.pop("resultArtifact", None)
    if reference is None:
        handle = response.operation_handle
        if handle and handle.get("state") in {"accepted", "running", "parked"}:
            return response, ("pending", {"operation_handle": _plain(handle)})
        return response, None
    status, historical = _read_result(client, reference)
    if response.operation_handle and response.operation_handle.get("state") in {"accepted", "running", "parked"}:
        historical["operation_handle"] = dict(response.operation_handle)
    return response, (status, historical)


def plan(client, *, batch, gate, candidate=None):
    args = {"batch": batch, "gate": gate}
    if candidate is not None:
        args["candidateId"] = candidate
    fence = _response_data(client.call(Request("quality.fence.get", args)))
    arguments = {"batch": batch, "gate": gate}
    if fence.get("candidateId") is not None:
        arguments["candidateId"] = fence["candidateId"]
    expected_keys = ("resourceVersion", "expectedRef", "expectedObjectId", "policyDigest", "candidateId")
    expected = {key: fence[key] for key in expected_keys}
    if gate == "release":
        expected.update({key: fence[key] for key in ("stagingRef", "expectedStagingObjectId")})
    request = Request("plan.create", arguments, expected, _operation_key("plan"))
    response, result = _complete(client, client.submit(request))
    if result is None:
        raise batches.Failure("parked", "artifact_missing", "The operation result is unavailable.")
    return result


def run(client, *, plan_id, force_fresh=False, timeout=None, owner=None, interrupt=None):
    plan_data = _response_data(client.call(Request("plan.get", {"resourceId": plan_id})))
    candidate = plan_data.get("candidate") or {}
    arguments = {"planId": plan_id, "forceFresh": bool(force_fresh)}
    if timeout is not None:
        arguments["timeout"] = timeout
    if owner:
        arguments["owner"] = owner
    expected = {
        "resourceVersion": 1,
        "expectedRef": plan_data["target"],
        "expectedObjectId": candidate["commit"],
        "candidateId": candidate["id"],
    }
    request = Request("run.start", arguments, expected, _operation_key("run"))
    response, result = _complete(client, client.submit(request, interrupt=interrupt), failure_artifact=True)
    if result is None:
        raise batches.Failure("parked", "artifact_missing", "The operation result is unavailable.")
    return result


def cancel(client, *, run_id):
    current = _response_data(client.call(Request("run.get", {"resourceId": run_id})))
    request = Request(
        "run.cancel", {"runId": run_id},
        {"expectedRunFingerprint": current["runFingerprint"]}, _operation_key("cancel"),
    )
    response = client.submit(request)
    handle = response.operation_handle
    if response.ok and handle and handle.get("state") in {"accepted", "running", "parked"}:
        return "pending", {"operation_handle": _plain(handle)}
    received = _response_data(response)
    data = {
        "run_id": received["runId"],
        "state": received["state"],
        "cancel_requested": received["cancelRequested"],
    }
    if received.get("note"):
        data["note"] = received["note"]
    if response.operation_handle and response.operation_handle.get("state") in {"accepted", "running", "parked"}:
        data["operation_handle"] = _plain(response.operation_handle)
    return data.get("status", "ok"), data


def check(client, *, receipt_id, target=None):
    arguments = {"receiptId": receipt_id}
    if target is not None:
        arguments["target"] = target
    response = client.call(Request("receipt.check", arguments))
    if not response.ok:
        _raise_response(response)
    data = dict(response.data or {})
    reference = data.pop("resultArtifact", None)
    if reference is None:
        raise batches.Failure("parked", "artifact_missing", "The check result is unavailable.")
    return _read_result(client, reference)


def perform(args):
    """Route one of the converted public CLI commands through ClientPort."""
    from .cli_service_bootstrap import BootstrapError, local_quality_client

    command = args.command
    resource_id = (args.batch if command == "plan" else args.plan_id if command == "run"
                   else args.run_id if command == "cancel" else args.receipt_id)
    try:
        with local_quality_client(args, command, resource_id) as client:
            if command == "plan":
                return plan(client, batch=args.batch, gate=args.gate, candidate=args.candidate)
            if command == "run":
                import threading
                from . import runner
                event = threading.Event()
                restore = runner.install_signals(event)
                try:
                    return run(client, plan_id=args.plan_id, force_fresh=args.force_fresh,
                               timeout=args.timeout, owner=args.owner, interrupt=event)
                finally:
                    restore()
            if command == "cancel":
                return cancel(client, run_id=args.run_id)
            return check(client, receipt_id=args.receipt_id, target=args.target)
    except BootstrapError as exc:
        raise batches.Failure("invalid", "service_configuration", str(exc)) from None
