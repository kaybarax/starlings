"""Public CLI adapter for promotion and batch promotion recovery.

The adapter is deliberately a ClientPort caller. The trusted startup factory
binds one local resource to its stored authority; owner logic, fences,
idempotency, audit and artifacts stay behind the service boundary.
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
_MAX_ARTIFACT_BYTES = 32 * 1024 * 1024
_MAX_PAGE_BYTES = 32 * 1024


class RecoveryOwnerFailure(batches.Failure):
    """Exact owner error plus a separately captured confirmed partial result."""

    def __init__(self, status, code, message, data=None, recovery_result=None, *, data_present=None):
        super().__init__(status, code, message, data)
        self.recovery_result = recovery_result
        self.owner_data_present = data is not None if data_present is None else data_present


def _has_confirmed_recovery_progress(value):
    return type(value) is dict and any(
        type(value.get(name)) is list and value[name]
        for name in ("actions", "skipped", "parked")
    )


def _same_json_value(left, right):
    """Compare artifact JSON values without Python's bool/int equality alias."""
    try:
        left_bytes = json.dumps(
            left, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False,
        ).encode("ascii")
        right_bytes = json.dumps(
            right, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False,
        ).encode("ascii")
    except (TypeError, ValueError, OverflowError, RecursionError):
        return None
    return left_bytes == right_bytes


def _distinct_confirmed_recovery_result(payload, owner_error):
    recovery_result = payload["data"]
    if not _has_confirmed_recovery_progress(recovery_result):
        return None
    if type(owner_error) is dict and "data" in owner_error:
        same = _same_json_value(recovery_result, owner_error["data"])
        if same is not False:
            return None
    return recovery_result


def _plain(value):
    if isinstance(value, Mapping):
        return {key: _plain(item) for key, item in value.items()}
    if type(value) in (list, tuple):
        return [_plain(item) for item in value]
    return value


def _parse_constant(_value):
    raise ValueError("non-finite JSON value")


def _read_result(client, reference, *, kind, resource_id):
    """Read and authenticate a complete typed result through ClientPort."""
    fields = {
        "schema", "profile", "kind", "resourceId", "authorityScope", "digest", "byteLength",
    }
    if type(reference) is not dict or set(reference) != fields:
        raise batches.Failure("parked", "artifact_invalid_reference", "The operation result is unavailable.")
    if (type(reference.get("schema")) is not int or type(reference.get("profile")) is not str
            or reference.get("kind") != kind or reference.get("resourceId") != resource_id
            or type(reference.get("authorityScope")) is not str
            or type(reference.get("digest")) is not str or len(reference["digest"]) != 64
            or any(char not in "0123456789abcdef" for char in reference["digest"])
            or type(reference.get("byteLength")) is not int
            or not 1 <= reference["byteLength"] <= _MAX_ARTIFACT_BYTES):
        raise batches.Failure("parked", "artifact_invalid_reference", "The operation result is unavailable.")

    chunks, cursor, seen_cursors, offset, page_count = [], None, set(), 0, 0
    while True:
        arguments = {"reference": reference}
        if cursor is not None:
            arguments["cursor"] = cursor
        response = client.call(Request("artifact.read", arguments))
        if not response.ok:
            _raise_service_error(response)
        page = dict(response.data or {})
        if page.get("reference") != reference or page.get("offset") != offset:
            raise batches.Failure("parked", "artifact_invalid_content", "The operation result could not be verified.")
        try:
            chunk = base64.b64decode(page["contentBase64"], validate=True)
        except (KeyError, ValueError, TypeError):
            raise batches.Failure("parked", "artifact_invalid_content", "The operation result could not be verified.") from None
        if not chunk or len(chunk) > _MAX_PAGE_BYTES or offset + len(chunk) > reference["byteLength"]:
            raise batches.Failure("parked", "artifact_invalid_content", "The operation result could not be verified.")
        chunks.append(chunk)
        offset += len(chunk)
        page_count += 1
        if page_count > (_MAX_ARTIFACT_BYTES // _MAX_PAGE_BYTES + 1):
            raise batches.Failure("parked", "artifact_invalid_content", "The operation result could not be verified.")
        cursor = page.get("nextCursor")
        if cursor is None:
            break
        if (type(cursor) is not str or not cursor or cursor in seen_cursors
                or offset >= reference["byteLength"]):
            raise batches.Failure("parked", "artifact_invalid_content", "The operation result could not be verified.")
        seen_cursors.add(cursor)

    content = b"".join(chunks)
    if (len(content) != reference["byteLength"]
            or hashlib.sha256(content).hexdigest() != reference["digest"]):
        raise batches.Failure("parked", "artifact_digest_mismatch", "The operation result could not be verified.")
    try:
        envelope = json.loads(content, parse_constant=_parse_constant)
    except (ValueError, UnicodeError, RecursionError):
        raise batches.Failure("parked", "artifact_invalid_content", "The operation result could not be verified.") from None
    if (type(envelope) is not dict
            or set(envelope) != {"schema", "profile", "kind", "resourceId", "authorityScope", "payload"}
            or envelope.get("schema") != reference["schema"]
            or envelope.get("profile") != reference["profile"]
            or envelope.get("kind") != reference["kind"]
            or envelope.get("resourceId") != reference["resourceId"]
            or envelope.get("authorityScope") != reference["authorityScope"]):
        raise batches.Failure("parked", "artifact_invalid_content", "The operation result could not be verified.")
    payload = envelope.get("payload")
    if (type(payload) is not dict or not {"status", "data"} <= set(payload)
            or set(payload) - {"status", "data", "error"}
            or type(payload.get("status")) is not str or type(payload.get("data")) is not dict
            or ("error" in payload and type(payload["error"]) is not dict)):
        raise batches.Failure("parked", "artifact_invalid_content", "The operation result could not be verified.")
    return payload


def _service_details(error):
    details = _plain(error.details) if error is not None and error.details else {}
    return {
        "serviceError": {
            "version": 1,
            "code": error.code if error is not None else "parked_conflict",
            "message": error.message if error is not None else "The service operation could not be completed.",
            "details": details,
        },
    }


def _raise_service_error(response, *, recovery_result=None):
    error = response.error
    code = error.code if error is not None else "parked_conflict"
    status = _ERROR_STATUS.get(code, "parked")
    message = error.message if error is not None else "The service operation could not be completed."
    data = _service_details(error)
    if response.operation_handle is not None:
        data["operationHandle"] = _plain(response.operation_handle)
    failure = batches.Failure(status, code, message, data)
    if recovery_result is not None:
        failure.recovery_result = recovery_result
    raise failure


def _owner_result_unavailable(response, reason):
    """Fail explicitly when a referenced full owner result cannot be used."""
    data = _service_details(response.error)
    data["ownerResult"] = {"available": False, "reason": reason}
    raise batches.Failure(
        "parked", "owner_result_unavailable",
        "The full owner result could not be verified; the original owner response is unavailable.",
        data,
    )


def _raise_promotion_owner_error(client, response, plan_id):
    details = _plain(response.error.details) if response.error and response.error.details else {}
    reference = details.get("resultArtifact")
    if reference is not None:
        try:
            payload = _read_result(client, reference, kind="promotion.result", resource_id=plan_id)
        except batches.Failure as exc:
            _owner_result_unavailable(response, exc.code)
        if payload is None or "error" not in payload:
            _owner_result_unavailable(response, "owner_error_profile_missing")
        owner_error = payload["error"]
        status, code, message = payload["status"], owner_error.get("code"), owner_error.get("message")
        if (status not in batches.EXIT or type(code) is not str or type(message) is not str
                or set(owner_error) - {"code", "message"}):
            _owner_result_unavailable(response, "owner_error_profile_invalid")
        # Promotion's legacy owner profile stores the full owner data as the
        # artifact's data member; the error object carries status/code/message.
        owner_data = payload["data"]
        raise batches.Failure(status, code, message, owner_data)
    _raise_service_error(response)


def _raise_recovery_error(client, response, batch):
    details = _plain(response.error.details) if response.error and response.error.details else {}
    reference = details.get("resultArtifact")
    if reference is not None:
        try:
            payload = _read_result(client, reference, kind="recovery.result", resource_id=batch)
        except batches.Failure as exc:
            _owner_result_unavailable(response, exc.code)
        owner_error = payload.get("error") if payload is not None else None
        if (type(owner_error) is dict
                and type(owner_error.get("status")) is str
                and owner_error["status"] in batches.EXIT
                and type(owner_error.get("code")) is str
                and type(owner_error.get("message")) is str
                and set(owner_error) <= {"status", "code", "message", "data"}):
            recovery_result = _distinct_confirmed_recovery_result(payload, owner_error)
            owner_data = owner_error.get("data")
            raise RecoveryOwnerFailure(
                owner_error["status"], owner_error["code"], owner_error["message"],
                owner_data, recovery_result,
                data_present="data" in owner_error,
            )
        _raise_service_error(
            response,
            recovery_result=_distinct_confirmed_recovery_result(payload, owner_error),
        )
    _raise_service_error(response)


def _complete(client, response, *, command, resource_id):
    if not response.ok:
        if command == "promote":
            _raise_promotion_owner_error(client, response, resource_id)
        _raise_recovery_error(client, response, resource_id)
    data = dict(response.data or {})
    reference = data.get("resultArtifact")
    if reference is None:
        handle = _plain(response.operation_handle) if response.operation_handle is not None else None
        if handle and handle.get("state") in {"accepted", "running", "parked"}:
            return "pending", {"operation_handle": handle}
        raise batches.Failure("parked", "artifact_missing", "The operation result is unavailable.")
    kind = "promotion.result" if command == "promote" else "recovery.result"
    payload = _read_result(client, reference, kind=kind, resource_id=resource_id)
    result = dict(payload["data"])
    status = payload["status"]
    if status not in batches.EXIT:
        raise batches.Failure("parked", "artifact_invalid_content", "The operation result could not be verified.")
    handle = _plain(response.operation_handle) if response.operation_handle is not None else None
    if handle and handle.get("state") in {"accepted", "running", "parked"}:
        result["operation_handle"] = handle
    return status, result


def _submit(client, request):
    """Use the same process interrupt protocol as quality ClientPort calls."""
    import threading

    from . import runner

    event = threading.Event()
    restore = runner.install_signals(event)
    try:
        return client.submit(request, interrupt=event)
    finally:
        restore()


def _promote(client, args):
    fence_arguments = {"planId": args.plan_id}
    if args.receipt is not None:
        fence_arguments["receiptId"] = args.receipt
    fenced = client.call(Request("promotion.fence.get", fence_arguments))
    if not fenced.ok:
        _raise_service_error(fenced)
    fence = dict(fenced.data or {})
    expected = {key: fence[key] for key in (
        "resourceVersion", "expectedRef", "expectedObjectId", "policyDigest", "candidateId",
    ) if key in fence}
    if len(expected) != 5:
        raise batches.Failure("parked", "service_fence_invalid", "The promotion fence could not be verified.")
    arguments = {
        "planId": args.plan_id,
        "allowUnprotected": bool(args.allow_unprotected),
        "leaseSeconds": args.lease_seconds,
    }
    if args.receipt is not None:
        arguments["receiptId"] = args.receipt
    if args.owner is not None:
        arguments["owner"] = args.owner
    request = Request(
        "promotion.promote", arguments, expected,
        f"cli-promote-{secrets.token_hex(16)}",
    )
    response = _submit(client, request)
    return _complete(client, response, command="promote", resource_id=args.plan_id)


def _recover(client, args):
    if (args.resolve is None) != (args.outcome is None):
        raise batches.Failure("invalid", "invalid", "--resolve and --as must be given together")
    resolving = args.resolve is not None
    fence_arguments = {"resourceType": "promotion" if resolving else "promotion-batch", "batch": args.batch}
    if resolving:
        fence_arguments.update({"promotionId": args.resolve, "outcome": args.outcome})
    fenced = client.call(Request("recovery.fence.get", fence_arguments))
    if not fenced.ok:
        _raise_service_error(fenced)
    fence = dict(fenced.data or {})
    if resolving:
        required = (
            "resourceVersion", "policyDigest", "journalDigest", "refDigest",
            "promotionDigest", "expectedRef", "expectedObjectId",
        )
        method = "recovery.resolve"
        arguments = {
            "resourceType": "promotion", "batch": args.batch,
            "promotionId": args.resolve, "outcome": args.outcome,
        }
    else:
        required = ("resourceVersion", "policyDigest", "journalDigest", "refDigest")
        method = "recovery.reconcile"
        arguments = {"resourceType": "promotion-batch", "batch": args.batch}
    expected = {key: fence[key] for key in required if key in fence}
    if len(expected) != len(required):
        raise batches.Failure("parked", "service_fence_invalid", "The recovery fence could not be verified.")
    if args.owner is not None:
        arguments["owner"] = args.owner
    arguments["leaseSeconds"] = args.lease_seconds
    request = Request(method, arguments, expected, f"cli-recover-{secrets.token_hex(16)}")
    response = _submit(client, request)
    return _complete(client, response, command="recover", resource_id=args.batch)


def perform(args):
    """Route one public promote/recover invocation through a trusted ClientPort."""
    from .cli_mutation_bootstrap import BootstrapError, local_mutation_client

    command = args.command
    resource_id = args.plan_id if command == "promote" else args.batch
    try:
        with local_mutation_client(args, command, resource_id) as client:
            if command == "promote":
                return _promote(client, args)
            if command == "recover":
                return _recover(client, args)
            raise batches.Failure("invalid", "invalid", "unsupported ClientPort mutation command")
    except BootstrapError as exc:
        raise batches.Failure("invalid", "service_configuration", str(exc)) from None
