"""Public queue enqueue and exact release-window recovery adapters.

All authority-bound reads and mutations cross ClientPort. This module contains
no Store access, SQL, owner calls, or caller-selected identity fields.
"""

from __future__ import annotations

import secrets

from . import batches
from .cli_service_bootstrap import local_resource_client
from .contracts import RecoveryWindowFenceQuery
from .service import Request


def _key(prefix):
    return f"cli-{prefix}-{secrets.token_hex(16)}"


def _service_failure(response):
    error = response.error
    code = error.code if error is not None else "parked_conflict"
    status = {
        "invalid_request": "invalid", "stale_candidate": "stale",
        "policy_denied": "blocked", "parked_conflict": "parked",
        "unsupported": "invalid", "idempotency_conflict": "conflict",
    }.get(code, "parked")
    message = {
        "invalid": "The request is invalid.", "stale": "The expected resource state changed.",
        "blocked": "The request is not authorized by the effective policy.",
        "parked": "The operation is parked and needs reconciliation.",
        "conflict": "The request conflicts with an accepted operation.",
    }[status]
    details = dict(error.details or {}) if error is not None else {}
    if response.operation_handle is not None:
        details["operationHandle"] = dict(response.operation_handle)
    raise batches.Failure(status, code, message, details or None)


def enqueue(args):
    with local_resource_client(args, "release.enqueue", args.batch) as client:
        fence_response = client.call(Request(
            "release.enqueue.fence.get", {"batch": args.batch},
        ))
        if not fence_response.ok:
            _service_failure(fence_response)
        fence = dict(fence_response.data or {})
        if (set(fence) != {"batch", "targetRef", "expected"}
                or fence.get("batch") != args.batch
                or type(fence.get("expected")) is not dict
                or set(fence["expected"]) != {"resourceVersion", "expectedRef", "expectedObjectId"}
                or fence["expected"].get("expectedRef") != fence.get("targetRef")):
            raise batches.Failure("parked", "queue_fence_invalid", "The queue acceptance fence is unavailable.")
        request = Request(
            "release.enqueue",
            {"batch": args.batch, "laneId": args.lane, "assignmentId": args.assignment},
            fence["expected"], _key("enqueue"),
        )
        accepted = client.accept_operation(request)
        if not accepted.ok:
            _service_failure(accepted)
        operation = dict((accepted.data or {}).get("operation") or {})
        if (operation.get("state") != "accepted"
                or operation.get("phase") != "release-window-queued"
                or type(operation.get("id")) is not str):
            raise batches.Failure("parked", "queue_acceptance_uncertain", "The queue request was accepted but its pending state could not be verified.")
        return "pending", {
            "batch": args.batch,
            "state": "accepted",
            "phase": "release-window-queued",
            "operation_handle": operation,
        }


def recover_window(args):
    with local_resource_client(args, "recovery.window.reconcile", args.window) as client:
        query = RecoveryWindowFenceQuery(args.window)
        fenced = client.call(Request(query.method(), query.to_arguments()))
        if not fenced.ok:
            _service_failure(fenced)
        observation = dict(fenced.data or {})
        fields = {
            "windowId", "requestDigest", "inputDigest", "resourceVersion",
            "targetRef", "observedObjectId",
        }
        if (set(observation) != fields or observation.get("windowId") != args.window
                or type(observation.get("requestDigest")) is not str
                or type(observation.get("resourceVersion")) is not int
                or type(observation.get("targetRef")) is not str
                or type(observation.get("observedObjectId")) is not str
                or (observation.get("inputDigest") is not None
                    and type(observation.get("inputDigest")) is not str)):
            raise batches.Failure("parked", "window_fence_invalid", "The release-window recovery fence is unavailable.")
        arguments = {
            "resourceType": "release-window",
            "windowId": args.window,
            "requestDigest": observation["requestDigest"],
            "inputDigest": observation["inputDigest"],
            "evidenceRef": args.evidence_ref,
        }
        if getattr(args, "continue_provider", False):
            arguments["continueProvider"] = True
        expected = {
            "resourceVersion": observation["resourceVersion"],
            "expectedRef": observation["targetRef"],
            "expectedObjectId": observation["observedObjectId"],
        }
        response = client.call(Request("recovery.reconcile", arguments, expected))
        if not response.ok:
            _service_failure(response)
        result = dict(response.data or {})
        if (result.get("state") == "open" and result.get("outcome") == "provider-continued"):
            return "pending", {"window_id": args.window, **result}
        if result.get("state") == "ambiguous" or result.get("outcome") == "ambiguous":
            # The service intentionally leaves the queue fence unresolved.
            return "parked", {"window_id": args.window, **result}
        if result.get("state") != "closed" or result.get("outcome") != "reconciled":
            raise batches.Failure("parked", "window_recovery_unconfirmed", "Release-window recovery did not establish a closed outcome.")
        return {"window_id": args.window, **result}
