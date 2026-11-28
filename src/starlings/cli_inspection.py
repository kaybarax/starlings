"""Public CLI adapters for read-only operation and release-window inspection."""

from __future__ import annotations

from . import batches
from .contracts import OperationQuery, ReleaseWindowQuery
from .service import Request


def _response_data(response):
    if response.ok:
        return dict(response.data or {})
    error = response.error
    if error is not None and error.code == "invalid_request":
        details = dict(error.details or {})
        if details.get("reason") == "resource_not_found":
            raise batches.Failure(
                "invalid", "not_found",
                "The requested resource was not found in this authority.",
            )
        if details.get("reason") == "active_window_ambiguous":
            raise batches.Failure(
                "conflict", "active_window_ambiguous",
                "More than one release window is active for this authority; select an exact target.",
            )
    code = error.code if error is not None else "parked_conflict"
    status = "parked" if code == "parked_conflict" else "invalid"
    message = ("The operation is parked and needs reconciliation." if status == "parked"
               else "The inspection request is invalid or unsupported.")
    raise batches.Failure(status, code, message)


def inspect_operation(client, operation_id):
    query = OperationQuery(operation_id)
    resource = _response_data(client.call(Request(
        "operation.get", query.to_arguments(),
    )))
    return {"resourceType": "operation", "resource": resource}


def inspect_window(client, *, window_id=None, active=False, target=None):
    query = ReleaseWindowQuery(window_id=window_id, active=active, target=target)
    resource = _response_data(client.call(Request(query.method(), query.to_arguments())))
    return {"resourceType": "release-window", "resource": resource}


def perform(args):
    from .cli_service_bootstrap import BootstrapError, local_inspection_client

    try:
        with local_inspection_client(args) as client:
            if args.resource_kind == "operation":
                return inspect_operation(client, args.handle)
            return inspect_window(
                client, window_id=args.window_id,
                active=args.active, target=args.target,
            )
    except BootstrapError as exc:
        raise batches.Failure("invalid", "service_configuration", str(exc)) from None
