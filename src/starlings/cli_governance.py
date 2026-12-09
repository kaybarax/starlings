"""Schema-1 adapters for policy trust, staging and approval mutations."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
from collections.abc import Mapping

from . import batches, cli_client, operations
from .service import Request


_OWNER_RESULT_SCHEMA = "starlings.owner-result.v1"
_OWNER_STATUSES = frozenset(batches.EXIT)


def _key(prefix):
    return f"cli-{prefix}-{secrets.token_hex(16)}"


def _plain(value):
    if isinstance(value, Mapping):
        return {key: _plain(item) for key, item in value.items()}
    if type(value) in (list, tuple):
        return [_plain(item) for item in value]
    return value


def _read_owner_result(client, reference, *, method, resource_id, operation_id=None):
    expected_fields = {
        "schema", "profile", "kind", "resourceId", "authorityScope", "digest", "byteLength",
    }
    if (type(reference) is not dict or set(reference) != expected_fields
            or reference.get("kind") != f"{method}.result"
            or reference.get("resourceId") != resource_id
            or reference.get("schema") != 1
            or reference.get("profile") != "legacy_cooperative"
            or type(reference.get("authorityScope")) is not str
            or len(reference["authorityScope"]) != 71
            or not reference["authorityScope"].startswith("sha256:")
            or any(ch not in "0123456789abcdef" for ch in reference["authorityScope"][7:])):
        raise batches.Failure("parked", "artifact_invalid_reference", "The operation result is unavailable.")
    digest, length = reference.get("digest"), reference.get("byteLength")
    if (type(digest) is not str or len(digest) != 64
            or type(length) is not int or not 1 <= length <= 32 * 1024 * 1024):
        raise batches.Failure("parked", "artifact_invalid_reference", "The operation result is unavailable.")
    chunks, offset, cursor = [], 0, None
    while True:
        arguments = {"reference": reference}
        if cursor is not None:
            arguments["cursor"] = cursor
        page = cli_client._response_data(client.call(Request("artifact.read", arguments)))
        if page.get("reference") != reference or page.get("offset") != offset:
            raise batches.Failure("parked", "artifact_invalid_content", "The operation result could not be verified.")
        try:
            chunk = base64.b64decode(page["contentBase64"], validate=True)
        except (KeyError, ValueError, TypeError):
            raise batches.Failure("parked", "artifact_invalid_content", "The operation result could not be verified.") from None
        if not chunk or len(chunk) > 32 * 1024 or offset + len(chunk) > length:
            raise batches.Failure("parked", "artifact_invalid_content", "The operation result could not be verified.")
        chunks.append(chunk)
        offset += len(chunk)
        cursor = page.get("nextCursor")
        if cursor is None:
            break
        if type(cursor) is not str or offset >= length:
            raise batches.Failure("parked", "artifact_invalid_content", "The operation result could not be verified.")
    content = b"".join(chunks)
    if len(content) != length or hashlib.sha256(content).hexdigest() != digest:
        raise batches.Failure("parked", "artifact_digest_mismatch", "The operation result could not be verified.")
    try:
        envelope = json.loads(content)
    except (ValueError, UnicodeError):
        raise batches.Failure("parked", "artifact_invalid_content", "The operation result could not be verified.") from None
    payload = envelope.get("payload") if type(envelope) is dict else None
    envelope_fields = {"schema", "profile", "kind", "resourceId", "authorityScope", "payload"}
    if type(envelope) is not dict or set(envelope) != envelope_fields:
        raise batches.Failure("parked", "artifact_invalid_content", "The operation result could not be verified.")
    if (envelope.get("schema") != reference["schema"]
            or envelope.get("profile") != reference["profile"]
            or envelope.get("kind") != reference["kind"]
            or envelope.get("resourceId") != reference["resourceId"]
            or envelope.get("authorityScope") != reference["authorityScope"]
            or type(payload) is not dict
            or set(payload) != {"schema", "method", "operationId", "status", "data", "error"}
            or payload.get("schema") != _OWNER_RESULT_SCHEMA
            or payload.get("method") != method
            or type(payload.get("operationId")) is not str
            or operation_id is None or payload.get("operationId") != operation_id
            or type(payload.get("status")) is not str or payload.get("status") not in _OWNER_STATUSES):
        raise batches.Failure("parked", "artifact_invalid_content", "The operation result could not be verified.")
    return payload


def _read(client, method, arguments):
    return cli_client._response_data(client.call(Request(method, arguments)))


def _invalid_handle():
    raise batches.Failure("parked", "operation_handle_invalid", "The operation outcome could not be verified.")


def _bound_handle(response, request):
    handle = _plain(response.operation_handle)
    try:
        request_digest = operations.snapshot_request(request)[1]
    except (TypeError, ValueError):
        _invalid_handle()
    if (type(handle) is not dict
            or type(handle.get("id")) is not str or not handle["id"] or len(handle["id"]) > 256
            or handle.get("method") != request.method
            or handle.get("idempotencyKey") != request.idempotency_key
            or handle.get("requestDigest") != request_digest
            or handle.get("state") not in {"accepted", "running", "parked", "succeeded", "failed"}):
        _invalid_handle()
    return handle


def _terminal_reference(response, handle):
    state = handle["state"]
    outcome = handle.get("terminalOutcome")
    if state not in {"succeeded", "failed"} or type(outcome) is not dict:
        return None
    if outcome.get("ok") is not response.ok:
        return None
    if response.ok:
        if state != "succeeded" or set(outcome) != {"ok", "data"} or type(outcome["data"]) is not dict:
            return None
        data = _plain(response.data)
        if type(data) is not dict or data != outcome["data"]:
            return None
        reference = outcome["data"].get("resultArtifact")
        return reference if type(reference) is dict else None
    if state != "failed" or set(outcome) != {"ok", "error"} or type(outcome["error"]) is not dict:
        return None
    if response.error is None:
        return None
    try:
        response_error = _plain(response.error.to_dict())
    except (AttributeError, TypeError, ValueError):
        return None
    # The API version names the minor the reading connection selected, not a
    # property of the stored outcome: an operation recorded before an upgrade
    # keeps its owner-error detail when replayed under a later minor.
    if {key: value for key, value in response_error.items() if key != "apiVersion"} != {
            key: value for key, value in outcome["error"].items() if key != "apiVersion"}:
        return None
    details = outcome["error"].get("details")
    reference = details.get("resultArtifact") if type(details) is dict else None
    return reference if type(reference) is dict else None


def _owner_error(client, *, method, resource_id, operation_id, reference, details):
    payload = _read_owner_result(
        client, reference, method=method, resource_id=resource_id, operation_id=operation_id,
    )
    value = payload.get("error")
    if (type(value) is not dict
            or set(value) not in ({"status", "code", "message"}, {"status", "code", "message", "data"})
            or type(value.get("status")) is not str or value["status"] not in _OWNER_STATUSES
            or value["status"] == "ok" or payload.get("status") != value["status"]
            or type(value.get("code")) is not str or not value["code"] or len(value["code"]) > 128
            or type(value.get("message")) is not str or len(value["message"]) > 32 * 1024
            or details.get("ownerStatus", value["status"]) != value["status"]
            or details.get("ownerCode", value["code"]) != value["code"]):
        raise batches.Failure("parked", "owner_error_unavailable", "The operation is parked and needs reconciliation.")
    data = value.get("data")
    failure = batches.Failure(value["status"], value["code"], value["message"], data)
    if "data" in value:
        failure.owner_data_present = True
    raise failure


def _finish(client, response, request, *, method, resource_id):
    supplied_reference = None
    if response.ok:
        response_data = _plain(response.data)
        if type(response_data) is dict:
            supplied_reference = response_data.get("resultArtifact")
    elif response.error is not None:
        error_details = _plain(response.error.details or {})
        if type(error_details) is dict:
            supplied_reference = error_details.get("resultArtifact")

    if response.operation_handle is None:
        if supplied_reference is not None or response.ok:
            _invalid_handle()
        cli_client._raise_response(response)

    handle = _bound_handle(response, request)
    state = handle["state"]
    outcome = handle.get("terminalOutcome")
    if state in {"accepted", "running"}:
        response_data = _plain(response.data)
        if (not response.ok or response.error is not None or outcome is not None
                or response_data != handle or supplied_reference is not None):
            _invalid_handle()
        return "pending", {"operation_handle": handle}
    if state == "parked":
        if response.ok or type(outcome) not in (dict, type(None)):
            _invalid_handle()
        cli_client._raise_response(response)

    reference = _terminal_reference(response, handle)
    if supplied_reference is not None and (reference is None or supplied_reference != reference):
        _invalid_handle()
    if not response.ok:
        if reference is not None:
            _owner_error(
                client, method=method, resource_id=resource_id,
                operation_id=handle["id"], reference=reference, details=outcome["error"]["details"],
            )
        cli_client._raise_response(response)
    if reference is None:
        raise batches.Failure("parked", "owner_result_unavailable", "The operation result is unavailable.")

    payload = _read_owner_result(
        client, reference, method=method, resource_id=resource_id, operation_id=handle["id"],
    )
    # Trust and stage report the owner status explicitly. Successful approvals
    # omit it, and their owners return "ok".
    status = outcome["data"].get("status", "ok")
    if (payload.get("error") is not None or type(payload.get("data")) is not dict
            or status != payload["status"]):
        raise batches.Failure("parked", "owner_result_unavailable", "The operation result is unavailable.")
    return payload["status"], payload["data"]


def policy_trust(client, *, commit, review, supersedes=None, owner=None, lease_seconds=600):
    fence = _read(client, "policy.trust.fence.get", {"commitId": commit})
    arguments = {"commitId": commit, "reviewRef": review, "leaseSeconds": lease_seconds}
    if supersedes is not None:
        arguments["supersedes"] = supersedes
    if owner is not None:
        arguments["owner"] = owner
    request = Request(
        "policy.trust", arguments,
        {"expectedRef": fence["expectedRef"], "expectedObjectId": fence["expectedObjectId"]},
        _key("trust"),
    )
    response = client.submit(request)
    return _finish(
        client, response, request, method="policy.trust", resource_id=fence["resourceId"],
    )


def stage(client, *, batch, lanes, resolution=None, review=None, allow_unprotected=False,
          owner=None, lease_seconds=600):
    fence = _read(client, "candidate.stage.fence.get", {"batch": batch})
    arguments = {
        "batch": batch, "laneIds": list(lanes), "allowUnprotected": bool(allow_unprotected),
        "leaseSeconds": lease_seconds,
    }
    if resolution is not None:
        arguments["resolution"] = resolution
    if review is not None:
        arguments["review"] = review
    if owner is not None:
        arguments["owner"] = owner
    request = Request("candidate.stage", arguments, fence["expected"], _key("stage"))
    response = client.submit(request)
    return _finish(client, response, request, method="candidate.stage", resource_id=batch)


def approve(client, *, plan_id, expires_in, review=None, label=None):
    fence = _read(client, "approval.create.fence.get", {"resourceId": plan_id})
    arguments = {
        "resourceId": plan_id, "candidateId": fence["candidateId"],
        "gate": fence["gate"], "expiresIn": expires_in,
    }
    if review is not None:
        arguments["reviewRef"] = review
    if label is not None:
        # The service decides whether this 0.2 label counts (cooperative mode,
        # schema-1 CI gate) or is ignored in favour of the authenticated principal.
        arguments["legacyLabel"] = label
    expected = {"expectedRef": fence["expectedRef"], "expectedHead": fence["expectedHead"]}
    request = Request("approval.create", arguments, expected, _key("approval-create"))
    response = client.submit(request)
    return _finish(client, response, request, method="approval.create", resource_id=plan_id)


def revoke(client, *, approval_id, owner=None, lease_seconds=600):
    fence = _read(client, "approval.revoke.fence.get", {"resourceId": approval_id})
    arguments = {
        "resourceId": approval_id, "candidateId": fence["candidateId"],
        "gate": fence["gate"], "leaseSeconds": lease_seconds,
    }
    if owner is not None:
        arguments["owner"] = owner
    expected = {"expectedRef": fence["expectedRef"], "expectedHead": fence["expectedHead"]}
    request = Request("approval.revoke", arguments, expected, _key("approval-revoke"))
    response = client.submit(request)
    return _finish(client, response, request, method="approval.revoke", resource_id=fence["planId"])


def perform(args):
    """Route selected public commands through the trusted local ClientPort."""
    from .cli_service_bootstrap import BootstrapError, local_resource_client

    if args.command == "policy":
        command, resource_id = "policy.trust", None
    elif args.command == "stage":
        command, resource_id = "candidate.stage", args.batch
    elif args.command == "approve":
        command, resource_id = "approval.create", args.plan_id
    else:
        command, resource_id = "approval.revoke", args.approval_id
    try:
        with local_resource_client(args, command, resource_id, access="mutation") as client:
            if args.command == "policy":
                for name in ("authority", "commit", "review"):
                    if getattr(args, name) is None:
                        raise batches.invalid(f"policy trust requires --{name}")
                return policy_trust(
                    client, commit=args.commit, review=args.review, supersedes=args.supersedes,
                    owner=args.owner, lease_seconds=args.lease_seconds,
                )
            if args.command == "stage":
                return stage(
                    client, batch=args.batch, lanes=args.lanes, resolution=args.resolution,
                    review=args.review, allow_unprotected=args.allow_unprotected,
                    owner=args.owner, lease_seconds=args.lease_seconds,
                )
            if args.command == "approve":
                # --by is a 0.2 label. It counts only where the service restores
                # 0.2 cooperative counting and is never treated as identity proof.
                return approve(
                    client, plan_id=args.plan_id, expires_in=args.expires_in, review=args.review,
                    label=args.by,
                )
            return revoke(
                client, approval_id=args.approval_id, owner=args.owner,
                lease_seconds=args.lease_seconds,
            )
    except BootstrapError as exc:
        raise batches.Failure("invalid", "service_configuration", str(exc)) from None
