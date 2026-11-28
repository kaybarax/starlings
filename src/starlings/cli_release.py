"""Schema-1 CLI adapter for the composed release ClientPort operation.

The release owner remains responsible for the whole window. This adapter only
freezes the authority fence, submits one typed request and authenticates the
durable full-result artifact returned by the service.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
from collections.abc import Mapping

from . import batches, cli_client
from .service import Request


def _operation_key():
    # One fresh key per intentional CLI invocation; any internal reattachment
    # must retain this exact Request identity.
    return f"cli-release-{secrets.token_hex(16)}"


def _plain(value):
    if isinstance(value, Mapping):
        return {key: _plain(item) for key, item in value.items()}
    if type(value) in (list, tuple):
        return [_plain(item) for item in value]
    return value


def _read_release_result(client, reference):
    """Read and validate the complete typed release result through ClientPort."""
    if (type(reference) is not dict or set(reference) != {
            "schema", "profile", "kind", "resourceId", "authorityScope", "digest", "byteLength",
    } or reference.get("kind") != "release.result"):
        raise batches.Failure("parked", "artifact_invalid_reference", "The release result is unavailable.")
    digest, length = reference.get("digest"), reference.get("byteLength")
    if (type(digest) is not str or len(digest) != 64
            or any(char not in "0123456789abcdef" for char in digest)
            or type(length) is not int or not 1 <= length <= 32 * 1024 * 1024):
        raise batches.Failure("parked", "artifact_invalid_reference", "The release result is unavailable.")

    chunks, cursor, offset = [], None, 0
    while True:
        arguments = {"reference": reference}
        if cursor is not None:
            arguments["cursor"] = cursor
        page = cli_client._response_data(client.call(Request("artifact.read", arguments)))
        if page.get("reference") != reference or page.get("offset") != offset:
            raise batches.Failure("parked", "artifact_invalid_content", "The release result could not be verified.")
        try:
            chunk = base64.b64decode(page["contentBase64"], validate=True)
        except (KeyError, ValueError, TypeError):
            raise batches.Failure("parked", "artifact_invalid_content", "The release result could not be verified.") from None
        if not chunk or len(chunk) > 32 * 1024 or offset + len(chunk) > length:
            raise batches.Failure("parked", "artifact_invalid_content", "The release result could not be verified.")
        chunks.append(chunk)
        offset += len(chunk)
        cursor = page.get("nextCursor")
        if cursor is None:
            break
        if type(cursor) is not str or offset >= length:
            raise batches.Failure("parked", "artifact_invalid_content", "The release result could not be verified.")

    content = b"".join(chunks)
    if len(content) != length or hashlib.sha256(content).hexdigest() != digest:
        raise batches.Failure("parked", "artifact_digest_mismatch", "The release result could not be verified.")
    try:
        envelope = json.loads(content)
    except (ValueError, UnicodeError):
        raise batches.Failure("parked", "artifact_invalid_content", "The release result could not be verified.") from None
    expected = {"schema", "profile", "kind", "resourceId", "authorityScope", "payload"}
    if (type(envelope) is not dict or set(envelope) != expected
            or envelope.get("schema") != reference["schema"]
            or envelope.get("profile") != reference["profile"]
            or envelope.get("kind") != reference["kind"]
            or envelope.get("resourceId") != reference["resourceId"]
            or envelope.get("authorityScope") != reference["authorityScope"]):
        raise batches.Failure("parked", "artifact_invalid_content", "The release result could not be verified.")
    payload = envelope.get("payload")
    if (type(payload) is not dict or set(payload) != {
            "schema", "operationId", "method", "status", "result", "error", "ownerError",
    } or payload.get("schema") != "starlings.release-result.v1"
            or payload.get("method") != "release.execute"
            or payload.get("operationId") != reference["resourceId"]
            or type(payload.get("status")) is not str
            or payload.get("error") is not None and type(payload["error"]) is not dict
            or payload.get("result") is not None and type(payload["result"]) is not dict
            or payload.get("ownerError") is not None and type(payload["ownerError"]) is not dict):
        raise batches.Failure("parked", "artifact_invalid_content", "The release result could not be verified.")
    owner_error = payload["ownerError"]
    if owner_error is not None and (
            set(owner_error) not in ({"status", "code", "message"}, {"status", "code", "message", "data"})
            or owner_error.get("status") not in batches.EXIT or owner_error.get("status") == "ok"
            or type(owner_error.get("code")) is not str or not owner_error["code"]
            or len(owner_error["code"]) > 128
            or type(owner_error.get("message")) is not str or len(owner_error["message"]) > 32 * 1024):
        raise batches.Failure("parked", "artifact_invalid_content", "The release result could not be verified.")
    return payload


def execute(client, args, *, interrupt=None):
    """Submit one fenced release.execute request and project its full result."""
    fence = cli_client._response_data(client.call(Request("authority.fence.get", {})))
    arguments = {
        "releaseMode": "dry-run" if args.dry_run else "publish" if args.publish else "promote",
        "leaseSeconds": args.lease_seconds,
        "allowUnprotected": bool(args.allow_unprotected),
    }
    if args.timeout is not None:
        arguments["timeoutSeconds"] = args.timeout
    if args.approve is not None:
        arguments["approvalReview"] = args.approve
    if args.owner is not None:
        arguments["ownerLabel"] = args.owner
    request = Request("release.execute", arguments, fence, _operation_key())
    response = client.submit(request, interrupt=interrupt)
    handle = response.operation_handle
    if response.ok and handle and handle.get("state") in {"accepted", "running", "parked"}:
        return "pending", {"operation_handle": _plain(handle)}

    # A result artifact may accompany either terminal owner success or a known
    # owner failure. Its contents are authority-scoped and digest-checked.
    error_details = _plain(response.error.details) if response.error is not None else {}
    error_details = error_details or {}
    reference = error_details.pop("resultArtifact", None)
    if response.ok:
        data = dict(response.data or {})
        reference = data.pop("resultArtifact", reference)
        if reference is None:
            cli_client._raise_response(response)
        payload = _read_release_result(client, reference)
        if handle and payload["operationId"] != handle.get("id"):
            raise batches.Failure("parked", "artifact_invalid_content", "The release result could not be verified.")
        if (payload["error"] is not None or payload["ownerError"] is not None
                or payload["status"] != "ok"):
            # The service's terminal error and full owner artifact disagreed.
            raise batches.Failure("parked", "artifact_invalid_content", "The release result could not be verified.")
        status, result = payload["status"], payload["result"]
        if status == "ok" and result is not None:
            return status, result
        raise batches.Failure("parked", "release_result_invalid", "The release result could not be verified.")

    if reference is not None:
        payload = _read_release_result(client, reference)
        owner_error = payload["error"]
        owner = payload["ownerError"]
        if handle and payload["operationId"] != handle.get("id"):
            raise batches.Failure("parked", "artifact_invalid_content", "The release result could not be verified.")
        if (owner_error is not None and type(owner) is dict
                and set(owner) in ({"status", "code", "message"}, {"status", "code", "message", "data"})
                and owner.get("status") in batches.EXIT
                and type(owner.get("code")) is str and type(owner.get("message")) is str):
            raise batches.Failure(owner["status"], owner["code"], owner["message"], owner.get("data"))
    cli_client._raise_response(response)


def perform(args, *, client_factory=None):
    """Bind the shared trusted resource factory and install release signals."""
    if client_factory is None:
        # The shared factory is owned by the CLI startup work, not this adapter.
        from .cli_service_bootstrap import local_resource_client
        client_factory = local_resource_client
    from . import runner
    from .cli_service_bootstrap import BootstrapError

    try:
        with client_factory(args, "release", None, access="mutation") as client:
            import threading
            event = threading.Event()
            restore = runner.install_signals(event)
            try:
                return execute(client, args, interrupt=event)
            finally:
                restore()
    except BootstrapError:
        raise
