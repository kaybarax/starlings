"""Schema-1 adapters for policy trust, staging and approval mutations."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
from collections.abc import Mapping

from . import batches, cli_client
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


def _legacy_fallback(response, *, status_field=False):
    data = dict(response.data or {})
    data.pop("authorityResult", None)
    data.pop("identity_kind", None)
    data.pop("resultArtifact", None)
    if status_field:
        status = data.pop("status", "ok")
        value = data.pop("value", {})
        if type(value) is not dict:
            raise batches.Failure("parked", "result_invalid", "The operation result is unavailable.")
        value.update(data)
        return status, value
    return "ok", data


def _owner_error(client, response, *, method, resource_id):
    error = response.error
    details = _plain(error.details or {}) if error is not None else {}
    reference = details.get("resultArtifact")
    if reference is None:
        cli_client._raise_response(response)
    operation_id = (response.operation_handle or {}).get("id")
    try:
        payload = _read_owner_result(
            client, reference, method=method, resource_id=resource_id, operation_id=operation_id,
        )
    except batches.Failure:
        raise
    value = payload.get("error")
    if (type(value) is not dict or type(value.get("status")) is not str
            or value.get("status") not in _OWNER_STATUSES
            or type(value.get("code")) is not str or not value["code"]
            or type(value.get("message")) is not str):
        raise batches.Failure("parked", "owner_error_unavailable", "The operation is parked and needs reconciliation.")
    data = value.get("data")
    failure = batches.Failure(value["status"], value["code"], value["message"], data)
    if "data" in value:
        failure.owner_data_present = True
    raise failure


def _finish(client, response, *, method, resource_id, status_field=False):
    if not response.ok:
        return _owner_error(client, response, method=method, resource_id=resource_id)
    data = dict(response.data or {})
    reference = data.get("resultArtifact")
    if reference is None:
        return _legacy_fallback(response, status_field=status_field)
    operation_id = (response.operation_handle or {}).get("id")
    payload = _read_owner_result(
        client, reference, method=method, resource_id=resource_id, operation_id=operation_id,
    )
    if payload.get("error") is not None or type(payload.get("data")) is not dict:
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
        client, response, method="policy.trust",
        resource_id=fence["resourceId"],
        status_field=True,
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
    response = client.submit(Request("candidate.stage", arguments, fence["expected"], _key("stage")))
    return _finish(client, response, method="candidate.stage", resource_id=batch, status_field=True)


def approve(client, *, plan_id, expires_in, review=None):
    fence = _read(client, "approval.create.fence.get", {"resourceId": plan_id})
    arguments = {
        "resourceId": plan_id, "candidateId": fence["candidateId"],
        "gate": fence["gate"], "expiresIn": expires_in,
    }
    if review is not None:
        arguments["reviewRef"] = review
    expected = {"expectedRef": fence["expectedRef"], "expectedHead": fence["expectedHead"]}
    response = client.submit(Request("approval.create", arguments, expected, _key("approval-create")))
    return _finish(client, response, method="approval.create", resource_id=plan_id)


def revoke(client, *, approval_id, owner=None, lease_seconds=600):
    fence = _read(client, "approval.revoke.fence.get", {"resourceId": approval_id})
    arguments = {
        "resourceId": approval_id, "candidateId": fence["candidateId"],
        "gate": fence["gate"], "leaseSeconds": lease_seconds,
    }
    if owner is not None:
        arguments["owner"] = owner
    expected = {"expectedRef": fence["expectedRef"], "expectedHead": fence["expectedHead"]}
    response = client.submit(Request("approval.revoke", arguments, expected, _key("approval-revoke")))
    return _finish(client, response, method="approval.revoke", resource_id=fence["planId"])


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
                # --by is an old display label. The service records its fixed
                # authenticated principal and never treats this value as identity.
                return approve(
                    client, plan_id=args.plan_id, expires_in=args.expires_in, review=args.review,
                )
            return revoke(
                client, approval_id=args.approval_id, owner=args.owner,
                lease_seconds=args.lease_seconds,
            )
    except BootstrapError as exc:
        raise batches.Failure("invalid", "service_configuration", str(exc)) from None
