"""Public ClientPort adapters for authority, provenance, and weakening actions.

The CLI builds only requests from typed service fences. This module never opens
the Store or invokes an owner module directly.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets

from . import batches, cli_client
from .service import Request


def _call_data(response):
    return cli_client._response_data(response)


def _submit(client, request):
    import threading

    from . import runner

    event = threading.Event()
    restore = runner.install_signals(event)
    try:
        return client.submit(request, interrupt=event)
    finally:
        restore()


def _handle(response, method):
    handle = response.operation_handle
    if type(handle) is not dict or handle.get("method") != method or type(handle.get("id")) is not str:
        return None
    return handle


def _authority_complete(client, response, method):
    """Restore only an immutable mirror owner result tied to this operation."""
    details = cli_client._plain(response.error.details or {}) if response.error is not None else {}
    data = cli_client._plain(response.data or {}) if response.ok else {}
    reference = details.get("resultArtifact") if not response.ok else data.get("resultArtifact")
    handle = _handle(response, method)
    if reference is not None:
        if handle is None or handle.get("state") not in {"succeeded", "failed"}:
            # A result artifact without an exact terminal operation is not a
            # license to replay or claim completion.
            raise batches.Failure("parked", "owner_result_unavailable", "The mirror result is unavailable.")
        payload = _read_owner_result(client, reference, method, handle["id"])
        if (type(payload) is not dict
                or set(payload) != {"schema", "method", "operationId", "status", "data", "error"}
                or payload.get("schema") != "starlings.owner-result.v1"
                or payload.get("method") != method
                or payload.get("operationId") != handle["id"]
                or type(payload.get("status")) is not str):
            raise batches.Failure("parked", "owner_result_unavailable", "The mirror result could not be verified.")
        if response.ok:
            if type(payload.get("data")) is not dict or payload.get("error") is not None:
                raise batches.Failure("parked", "owner_result_unavailable", "The mirror result could not be verified.")
            if payload["status"] not in batches.EXIT:
                raise batches.Failure("parked", "owner_result_unavailable", "The mirror result could not be verified.")
            result = dict(payload["data"])
            return payload["status"], result
        error = payload.get("error")
        if (type(error) is not dict or set(error) - {"status", "code", "message", "data"}
                or type(error.get("status")) is not str or error["status"] not in batches.EXIT
                or type(error.get("code")) is not str or type(error.get("message")) is not str):
            raise batches.Failure("parked", "owner_result_unavailable", "The mirror result could not be verified.")
        raise batches.Failure(error["status"], error["code"], error["message"], error.get("data"))
    if response.ok:
        if handle is not None and handle.get("state") in {"accepted", "running", "parked"}:
            return "pending", {"operation_handle": cli_client._plain(handle)}
        return _call_data(response)
    # Service terminal errors without a known full owner artifact stay on the
    # bounded, sanitized API error path.
    cli_client._raise_response(response)


def _read_owner_result(client, reference, method, operation_id):
    fields = {"schema", "profile", "kind", "resourceId", "authorityScope", "digest", "byteLength"}
    if type(reference) is not dict or set(reference) != fields:
        raise batches.Failure("parked", "owner_result_unavailable", "The mirror result could not be verified.")
    if (type(reference.get("schema")) is not int or reference["schema"] != 1
            or reference.get("profile") != "legacy_cooperative"
            or reference.get("kind") != f"{method}.result"
            or type(reference.get("resourceId")) is not str
            or not reference["resourceId"].startswith("authority-")
            or type(reference.get("authorityScope")) is not str
            or not reference["authorityScope"].startswith("sha256:")
            or type(reference.get("digest")) is not str or len(reference["digest"]) != 64
            or any(ch not in "0123456789abcdef" for ch in reference["digest"])
            or type(reference.get("byteLength")) is not int
            or not 1 <= reference["byteLength"] <= 32 * 1024 * 1024):
        raise batches.Failure("parked", "owner_result_unavailable", "The mirror result could not be verified.")
    chunks, cursor, offset, seen = [], None, 0, set()
    while True:
        args = {"reference": reference}
        if cursor is not None:
            args["cursor"] = cursor
        page = _call_data(client.call(Request("artifact.read", args)))
        if page.get("reference") != reference or page.get("offset") != offset:
            raise batches.Failure("parked", "owner_result_unavailable", "The mirror result could not be verified.")
        try:
            chunk = base64.b64decode(page["contentBase64"], validate=True)
        except (KeyError, ValueError, TypeError):
            raise batches.Failure("parked", "owner_result_unavailable", "The mirror result could not be verified.") from None
        if not chunk or len(chunk) > 32 * 1024 or offset + len(chunk) > reference["byteLength"]:
            raise batches.Failure("parked", "owner_result_unavailable", "The mirror result could not be verified.")
        chunks.append(chunk)
        offset += len(chunk)
        cursor = page.get("nextCursor")
        if cursor is None:
            break
        if type(cursor) is not str or not cursor or cursor in seen or offset >= reference["byteLength"]:
            raise batches.Failure("parked", "owner_result_unavailable", "The mirror result could not be verified.")
        seen.add(cursor)
    content = b"".join(chunks)
    if len(content) != reference["byteLength"] or hashlib.sha256(content).hexdigest() != reference["digest"]:
        raise batches.Failure("parked", "owner_result_unavailable", "The mirror result could not be verified.")
    try:
        envelope = json.loads(content)
    except (ValueError, UnicodeError, RecursionError):
        raise batches.Failure("parked", "owner_result_unavailable", "The mirror result could not be verified.") from None
    if (type(envelope) is not dict
            or set(envelope) != {"schema", "profile", "kind", "resourceId", "authorityScope", "payload"}
            or any(envelope.get(key) != reference[key] for key in fields - {"digest", "byteLength"})
            or type(envelope.get("payload")) is not dict):
        raise batches.Failure("parked", "owner_result_unavailable", "The mirror result could not be verified.")
    payload = envelope["payload"]
    if (set(payload) != {"schema", "method", "operationId", "status", "data", "error"}
            or payload.get("schema") != "starlings.owner-result.v1"
            or payload.get("method") != method
            or payload.get("operationId") != operation_id):
        raise batches.Failure("parked", "owner_result_unavailable", "The mirror result could not be verified.")
    return payload


def authority(args):
    from .cli_service_bootstrap import BootstrapError, local_resource_client

    method = f"authority.{args.action}"
    try:
        with local_resource_client(args, method) as client:
            fence = _call_data(client.call(Request("authority.fence.get")))
            expected_keys = (
                "resourceVersion", "policyDigest", "policySource", "releaseRef",
                "expectedLocalReleaseObjectId", "stagingRef", "expectedLocalStagingObjectId",
                "expectedUpstreamReleaseObjectId", "expectedUpstreamStagingObjectId", "provenanceDigest",
            )
            if any(key not in fence for key in expected_keys):
                raise batches.Failure("parked", "service_fence_invalid", "The authority fence could not be verified.")
            expected = {key: fence[key] for key in expected_keys}
            arguments = {"leaseSeconds": args.lease_seconds}
            if args.owner is not None:
                arguments["owner"] = args.owner
            if args.action == "discard":
                arguments["force"] = bool(args.force)
            request = Request(method, arguments, expected,
                              f"cli-authority-{secrets.token_hex(16)}")
            return _authority_complete(client, _submit(client, request), method)
    except BootstrapError as exc:
        raise batches.Failure("invalid", "service_configuration", str(exc)) from None


def provenance_baseline(args):
    from .cli_service_bootstrap import BootstrapError, local_resource_client

    try:
        with local_resource_client(args, "provenance.baseline.set") as client:
            fence = _call_data(client.call(Request("provenance.fence.get", {
                "targetRef": args.target_ref, "purpose": "baseline",
            })))
            expected = fence.get("expected")
            required = {"resourceVersion", "expectedRef", "expectedObjectId", "expectedBaselineRecordId"}
            if type(expected) is not dict or set(expected) != required:
                raise batches.Failure("parked", "service_fence_invalid", "The provenance fence could not be verified.")
            request = Request(
                "provenance.baseline.set",
                {"targetRef": args.target_ref, "reason": args.reason},
                expected, f"cli-provenance-{secrets.token_hex(16)}",
            )
            return _call_data(_submit(client, request))
    except BootstrapError as exc:
        raise batches.Failure("invalid", "service_configuration", str(exc)) from None


def provenance_accept_history(args):
    from .cli_service_bootstrap import BootstrapError, local_resource_client

    try:
        with local_resource_client(args, "history.accept_out_of_band") as client:
            fence = _call_data(client.call(Request("provenance.fence.get", {
                "targetRef": args.target_ref, "purpose": "history",
                "parkId": args.park_id, "sourceDirection": args.source_direction,
            })))
            expected = fence.get("expected")
            arguments = fence.get("arguments")
            required_expected = {
                "resourceVersion", "expectedRef", "expectedLocalObjectId", "expectedOtherObjectId",
                "expectedBaselineRecordId", "expectedParkExpectedHead", "expectedParkObservedHead",
            }
            if type(expected) is not dict or set(expected) != required_expected:
                raise batches.Failure("parked", "service_fence_invalid", "The provenance fence could not be verified.")
            if (type(arguments) is not dict
                    or set(arguments) != {"parkId", "acceptedHead", "sourceDirection"}
                    or arguments.get("parkId") != args.park_id
                    or arguments.get("sourceDirection") != args.source_direction):
                raise batches.Failure("stale", "service_fence_invalid", "The provenance fence could not be verified.")
            request_arguments = {
                **arguments, "reviewReason": args.review,
                "evidenceRefs": list(args.evidence_ref or []),
            }
            request = Request("history.accept_out_of_band", request_arguments, expected,
                              f"cli-history-{secrets.token_hex(16)}")
            return _call_data(_submit(client, request))
    except BootstrapError as exc:
        raise batches.Failure("invalid", "service_configuration", str(exc)) from None


def weakening(args):
    from .cli_service_bootstrap import BootstrapError, local_resource_client

    method = "test_weakening.approve" if args.action == "approve" else "test_weakening.revoke"
    resource_id = args.plan_id if args.action == "approve" else args.grant_id
    try:
        with local_resource_client(args, method, resource_id) as client:
            selector = {"planId": args.plan_id} if args.action == "approve" else {"resourceId": args.grant_id}
            fence = _call_data(client.call(Request("test_weakening.fence.get", selector)))
            if fence.get("operation") != args.action:
                raise batches.Failure("stale", "service_fence_invalid", "The weakening fence could not be verified.")
            expected = {key: fence[key] for key in ("expectedRef", "expectedHead") if key in fence}
            if set(expected) != {"expectedRef", "expectedHead"}:
                raise batches.Failure("parked", "service_fence_invalid", "The weakening fence could not be verified.")
            if args.action == "approve":
                arguments = {key: fence[key] for key in ("candidateId", "comparisonId")}
                arguments["expiresIn"] = args.expires_in
                if args.review is not None:
                    arguments["reviewRef"] = args.review
            else:
                arguments = {key: fence[key] for key in ("candidateId", "comparisonId", "resourceId")}
            request = Request(method, arguments, expected, f"cli-weakening-{secrets.token_hex(16)}")
            response = _submit(client, request)
            if not response.ok:
                cli_client._raise_response(response)
            return _call_data(response)
    except BootstrapError as exc:
        raise batches.Failure("invalid", "service_configuration", str(exc)) from None
