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


def _request_handle(response, request):
    """Return only a handle bound to this exact accepted mutation request."""
    from .operations import snapshot_request

    try:
        _, digest, _ = snapshot_request(request)
    except (TypeError, ValueError):
        return None
    handle = _plain(response.operation_handle) if response.operation_handle is not None else None
    if (type(handle) is not dict or type(handle.get("id")) is not str or not handle["id"]
            or handle.get("method") != request.method
            or handle.get("idempotencyKey") != request.idempotency_key
            or handle.get("requestDigest") != digest
            or handle.get("state") not in {"accepted", "running", "parked", "succeeded", "failed"}):
        return None
    return handle


def _terminal_matches(response, handle):
    outcome = handle.get("terminalOutcome")
    if type(outcome) is not dict or outcome.get("ok") is not response.ok:
        return False
    if response.ok:
        return (handle["state"] == "succeeded" and set(outcome) == {"ok", "data"}
                and type(outcome.get("data")) is dict
                and outcome["data"] == _plain(response.data))
    if handle["state"] != "failed" or set(outcome) != {"ok", "error"}:
        return False
    terminal_error = outcome["error"]
    response_error = response.error
    return (type(terminal_error) is dict and response_error is not None
            and terminal_error.get("code") == response_error.code
            and terminal_error.get("details") == (_plain(response_error.details) or {}))


def _complete(client, response, *, request=None, failure_artifact=None):
    # Mutation results are accepted only when the durable receipt names the
    # exact Request submitted by this invocation. receipt.check is synchronous
    # and intentionally does not pass through this helper.
    handle = _request_handle(response, request) if request is not None else None
    if not response.ok:
        details = _plain(response.error.details) if response.error is not None else {}
        has_artifact = type(details) is dict and details.get("resultArtifact") is not None
        if handle is not None and handle["state"] == "parked" and handle.get("terminalOutcome") is None:
            _raise_response(response)
        if handle is not None and handle["state"] in {"accepted", "running"}:
            if handle.get("terminalOutcome") is not None or response.ok:
                raise batches.Failure("parked", "operation_handle_invalid", "The operation outcome could not be verified.")
            return response, ("pending", {"operation_handle": handle})
        if has_artifact and (handle is None or not _terminal_matches(response, handle)):
            raise batches.Failure("parked", "operation_handle_invalid", "The operation outcome could not be verified.")
        if handle is not None and not _terminal_matches(response, handle):
            raise batches.Failure("parked", "operation_handle_invalid", "The operation outcome could not be verified.")
        if failure_artifact is not None and response.error is not None:
            reference = details.pop("resultArtifact", None)
            if response.error.code == "failed_check" and reference is None:
                raise batches.Failure("parked", "artifact_missing", "The operation result is unavailable.")
            if reference is not None:
                try:
                    if (type(reference) is not dict or reference.get("kind") != "run.result"):
                        raise batches.Failure("parked", "artifact_invalid_reference", "The operation result is unavailable.")
                    status, data = _read_result(client, reference)
                    if (status not in batches.EXIT or status != details.get("status")
                            or reference.get("resourceId") not in {
                                data.get("run_id"), data.get("receipt_id"), data.get("plan_id"),
                            }
                            or data.get("plan_id") != request.arguments.get("planId")):
                        raise batches.Failure("parked", "artifact_invalid_content", "The operation result could not be verified.")
                    if status == "failed":
                        if details.get("ownerCode") == "interrupted":
                            run_id = data.get("run_id")
                            owner_message = details.get("ownerMessage")
                            if (reference.get("resourceId") != run_id
                                    or response.error.code != "failed_check"
                                    or details.get("ownerStatus") != "failed"
                                    or details.get("outcome") != "interrupted"
                                    or details.get("runId") != run_id
                                    or details.get("planId") != data.get("plan_id")
                                    or data.get("outcome") != "interrupted"
                                    or data.get("status") != "failed"
                                    or "receipt_id" in data
                                    or type(run_id) is not str or not run_id
                                    or owner_message != f"run {run_id} was interrupted; no receipt was signed"):
                                raise batches.Failure("parked", "artifact_invalid_content", "The operation result could not be verified.")
                            raise batches.Failure("failed", "interrupted", owner_message, data)
                        # Failed owner responses retain structured diagnostics;
                        # full artifacts are returned as the historical run data.
                        raise batches.Failure("failed", "failed_check", "A required check completed unsuccessfully.", data)
                    raise batches.Failure("parked", "artifact_invalid_content", "The operation result could not be verified.")
                except batches.Failure as exc:
                    if exc.status == "failed":
                        raise
                    raise batches.Failure("parked", "owner_result_unavailable",
                                          "The full run result could not be verified.") from None
        _raise_response(response)
    if handle is None:
        raise batches.Failure("parked", "operation_handle_invalid", "The operation outcome could not be verified.")
    if handle["state"] == "parked":
        raise batches.Failure("parked", "parked_conflict", "The operation is parked and needs reconciliation.",
                              {"operationHandle": handle})
    if handle["state"] in {"accepted", "running"}:
        if handle.get("terminalOutcome") is not None:
            raise batches.Failure("parked", "operation_handle_invalid", "The operation outcome could not be verified.")
        data = _plain(response.data)
        if handle["state"] in {"accepted", "running"} and data != handle:
            raise batches.Failure("parked", "operation_handle_invalid", "The operation outcome could not be verified.")
        return response, ("pending", {"operation_handle": handle})
    if not _terminal_matches(response, handle):
        raise batches.Failure("parked", "operation_handle_invalid", "The operation outcome could not be verified.")
    data = dict(response.data or {})
    reference = data.pop("resultArtifact", None)
    if reference is None:
        return response, None
    expected_kind = {"plan.create": "plan.result", "run.start": "run.result"}.get(request.method)
    if type(reference) is not dict or reference.get("kind") != expected_kind:
        raise batches.Failure("parked", "artifact_invalid_reference", "The operation result is unavailable.")
    terminal_data = handle["terminalOutcome"]["data"]
    if terminal_data.get("resultArtifact") != reference:
        raise batches.Failure("parked", "operation_handle_invalid", "The operation outcome could not be verified.")
    status, historical = _read_result(client, reference)
    if status not in batches.EXIT:
        raise batches.Failure("parked", "artifact_invalid_content", "The operation result could not be verified.")
    if request.method == "plan.create":
        if (reference.get("resourceId") != historical.get("plan_id")
                or historical.get("batch") != request.arguments.get("batch")
                or historical.get("gate") != request.arguments.get("gate")):
            raise batches.Failure("parked", "artifact_invalid_content", "The operation result could not be verified.")
    elif (reference.get("resourceId") not in {historical.get("run_id"), historical.get("receipt_id"), historical.get("plan_id")}
            or historical.get("plan_id") != request.arguments.get("planId")
            or status != data.get("status")):
        raise batches.Failure("parked", "artifact_invalid_content", "The operation result could not be verified.")
    if status == "ok" and not response.ok:
        raise batches.Failure("parked", "operation_handle_invalid", "The operation outcome could not be verified.")
    historical["operation_handle"] = handle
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
    response, result = _complete(client, client.submit(request), request=request)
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
    response, result = _complete(client, client.submit(request, interrupt=interrupt), request=request,
                                 failure_artifact=True)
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
    handle = _request_handle(response, request)
    if response.operation_handle is not None and handle is None:
        raise batches.Failure("parked", "operation_handle_invalid", "The operation outcome could not be verified.")
    if response.ok and handle is None:
        raise batches.Failure("parked", "operation_handle_invalid", "The operation outcome could not be verified.")
    if handle and handle.get("state") == "parked":
        raise batches.Failure("parked", "parked_conflict", "The operation is parked and needs reconciliation.",
                              {"operationHandle": handle})
    if handle and handle.get("state") in {"accepted", "running"}:
        if handle.get("terminalOutcome") is not None:
            raise batches.Failure("parked", "operation_handle_invalid", "The operation outcome could not be verified.")
        return "pending", {"operation_handle": handle}
    if handle is not None and not _terminal_matches(response, handle):
        raise batches.Failure("parked", "operation_handle_invalid", "The operation outcome could not be verified.")
    received = _response_data(response)
    if received.get("runId") != run_id or received.get("status") not in batches.EXIT:
        raise batches.Failure("parked", "operation_handle_invalid", "The operation outcome could not be verified.")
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
    if (type(reference) is not dict or reference.get("kind") != "receipt.check"
            or reference.get("resourceId") != receipt_id):
        raise batches.Failure("parked", "artifact_missing", "The check result is unavailable.")
    status, historical = _read_result(client, reference)
    from .service_quality import receipt_check_projection
    from .verifier import normalize_target
    historical_status = historical.get("status", status)
    expected_status = "ok" if historical_status == "valid" else historical_status
    projected = receipt_check_projection(historical_status, historical)
    if (status != expected_status
            or historical.get("receipt_id") != receipt_id
            or target is not None and historical.get("expected_target") != normalize_target(target)
            or projected != data):
        raise batches.Failure("parked", "artifact_invalid_content", "The check result could not be verified.")
    return status, historical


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
