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
from .service import Request, Response


def _release_denied(client, request):
    """Name the release step and the role a refused release needs."""
    mode = request.arguments.get("releaseMode")
    needed = ["staging"] + (["coordinator"] if mode == "publish" else [])
    if request.arguments.get("allowUnprotected"):
        needed.append("uid-0")
    # Only an in-process client can say which roles it holds; any other
    # client yields None and the message falls back to generic text.
    granted = getattr(client, "granted_roles", None)
    roles = granted() if callable(granted) else None
    missing = [role for role in needed if role != "uid-0" and roles is not None and role not in roles]
    command = "release --publish" if mode == "publish" else "release --dry-run" if mode == "dry-run" else "release"
    if missing:
        reason = f"the local service grants no `{'` or `'.join(missing)}` role"
    else:
        reason = "the local service does not grant every role it needs"
    hint = (" Add `coordinator` to `cooperativeRoles` in the startup record starlings-service.json"
            " (see docs/local-service-bootstrap.md) to publish, or release without --publish."
            if "coordinator" in missing else "")
    from .release import MEANING
    return batches.Failure(
        "blocked", "policy_denied",
        f"release stopped at authorization [policy_denied]: `starlings {command}` needs the "
        f"{' and '.join(f'`{role}`' for role in needed)} role{'s' if len(needed) > 1 else ''}; {reason}. "
        f"No release window was opened and nothing was written.{hint}\n{MEANING[5]}",
        {"stopped_at": "authorization", "required_roles": needed, "missing_roles": missing},
    )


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


def _release_handle(response, request):
    """Require the operation receipt to bind this submitted request."""
    handle = _plain(response.operation_handle)
    if (type(handle) is not dict
            or type(handle.get("id")) is not str or not handle["id"]
            or len(handle["id"]) > 256
            or handle.get("method") != "release.execute"
            or handle.get("idempotencyKey") != request.idempotency_key
            or handle.get("state") not in {"accepted", "running", "parked", "succeeded", "failed"}):
        return None
    return handle


def _terminal_artifact_reference(response, handle):
    """Cross-check service response against its exact durable terminal record."""
    state = handle["state"]
    outcome = handle.get("terminalOutcome")
    if state not in {"succeeded", "failed"} or type(outcome) is not dict:
        return None
    if outcome.get("ok") is not response.ok:
        return None
    if response.ok:
        if state != "succeeded" or set(outcome) != {"ok", "data"} or type(outcome.get("data")) is not dict:
            return None
        response_data = _plain(response.data)
        reference = outcome["data"].get("resultArtifact")
        if (type(response_data) is not dict or response_data != outcome["data"]
                or type(reference) is not dict):
            return None
        return reference
    if state != "failed" or set(outcome) != {"ok", "error"} or type(outcome.get("error")) is not dict:
        return None
    terminal_error = outcome["error"]
    response_error = response.error
    if (response_error is None or terminal_error.get("code") != response_error.code):
        return None
    terminal_details = terminal_error.get("details")
    response_details = _plain(response_error.details) or {}
    if type(terminal_details) is not dict or terminal_details != response_details:
        return None
    reference = terminal_details.get("resultArtifact")
    return reference if type(reference) is dict else None


def _typed_owner_failure(payload):
    """Restore one service-captured owner failure without status inference."""
    status = payload["status"]
    api_error = payload["error"]
    owner = payload["ownerError"]
    if status == "ok":
        if api_error is not None or owner is not None:
            raise batches.Failure("parked", "artifact_invalid_content", "The release result could not be verified.")
        return None
    if (status not in batches.EXIT or status == "ok" or api_error is None
            or owner is None or owner["status"] != status):
        raise batches.Failure("parked", "artifact_invalid_content", "The release result could not be verified.")
    return batches.Failure(status, owner["code"], owner["message"], owner.get("data"))


def _reject_unconfirmed_trunk_success(result):
    """A terminal service success must not hide an unresolved provider phase."""
    if type(result) is not dict:
        raise batches.Failure("parked", "release_result_invalid", "The trunk release result could not be verified.")
    unresolved = {"pending", "provider-pending", "ambiguous", "intent"}
    if result.get("state") in unresolved or result.get("publication_state") in unresolved:
        raise batches.Failure("parked", "release_outcome_unconfirmed", "The trunk release outcome remains pending and was not confirmed.")
    provider = result.get("provider")
    if type(provider) is dict and provider.get("provider_state") in unresolved | {"not-applied"}:
        raise batches.Failure("parked", "release_outcome_unconfirmed", "The trunk provider outcome was not confirmed.")


def execute(client, args, *, interrupt=None):
    """Submit one fenced release.execute request and project its full result."""
    batch = getattr(args, "batch", None)
    fence_arguments = {"trunkBatch": batch} if batch is not None else {}
    fence = cli_client._response_data(client.call(Request("authority.fence.get", fence_arguments)))
    arguments = {
        "releaseMode": "dry-run" if args.dry_run else "publish" if args.publish else "promote",
        "leaseSeconds": args.lease_seconds,
        "allowUnprotected": bool(args.allow_unprotected),
    }
    if batch is not None:
        if fence.get("topology") != "trunk-only":
            raise batches.Failure("invalid", "trunk-batch-required", "--batch requires a registered trusted trunk-only batch.")
        arguments["trunkBatch"] = batch
    if args.timeout is not None:
        arguments["timeoutSeconds"] = args.timeout
    if args.approve is not None:
        arguments["approvalReview"] = args.approve
    if args.owner is not None:
        arguments["ownerLabel"] = args.owner
    request = Request("release.execute", arguments, fence, _operation_key())
    response = client.submit(request, interrupt=interrupt)
    handle = _release_handle(response, request)
    if response.ok and handle is not None and handle["state"] in {"accepted", "running", "parked"}:
        pending_data = _plain(response.data)
        if (handle.get("terminalOutcome") is not None
                or type(pending_data) is dict and pending_data.get("resultArtifact") is not None):
            raise batches.Failure("parked", "operation_handle_invalid", "The release operation outcome could not be verified.")
        return "pending", {"operation_handle": handle}

    # A result artifact may accompany either terminal owner success or a known
    # owner failure. Its contents are authority-scoped and digest-checked.
    error_details = _plain(response.error.details) if response.error is not None else {}
    error_details = error_details or {}
    supplied_reference = error_details.pop("resultArtifact", None)
    reference = _terminal_artifact_reference(response, handle) if handle is not None else None
    if supplied_reference is not None or (response.data and response.data.get("resultArtifact") is not None):
        if handle is None or reference is None:
            raise batches.Failure("parked", "operation_handle_invalid", "The release operation outcome could not be verified.")
    if response.ok:
        data = dict(response.data or {})
        response_reference = data.pop("resultArtifact", None)
        if response_reference != reference:
            raise batches.Failure("parked", "operation_handle_invalid", "The release operation outcome could not be verified.")
        if reference is None:
            cli_client._raise_response(response)
        payload = _read_release_result(client, reference)
        if (payload["operationId"] != handle["id"]
                or reference.get("resourceId") != handle["id"]
                or handle.get("method") != payload["method"]):
            raise batches.Failure("parked", "artifact_invalid_content", "The release result could not be verified.")
        if (payload["error"] is not None or payload["ownerError"] is not None
                or payload["status"] != "ok"):
            # The service's terminal error and full owner artifact disagreed.
            raise batches.Failure("parked", "artifact_invalid_content", "The release result could not be verified.")
        _typed_owner_failure(payload)
        status, result = payload["status"], payload["result"]
        if status == "ok" and result is not None:
            if batch is not None:
                _reject_unconfirmed_trunk_success(result)
            return status, result
        raise batches.Failure("parked", "release_result_invalid", "The release result could not be verified.")

    if reference is not None:
        payload = _read_release_result(client, reference)
        if (payload["operationId"] != handle["id"]
                or reference.get("resourceId") != handle["id"]
                or handle.get("method") != payload["method"]):
            raise batches.Failure("parked", "artifact_invalid_content", "The release result could not be verified.")
        owner_failure = _typed_owner_failure(payload)
        if owner_failure is not None:
            raise owner_failure
    if (response.error is not None and response.error.code == "policy_denied"
            and response.operation_handle is None and handle is None):
        raise _release_denied(client, request)
    if response.error is not None and response.operation_handle is not None and handle is None:
        cli_client._raise_response(Response(False, error=response.error))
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
