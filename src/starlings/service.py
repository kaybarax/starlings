"""Provisional in-process authority service and cooperative client port.

The request objects here are deliberately internal and typed. They are not the
wire API: negotiation and audit events remain later work. Durable operation
handles and client idempotency are managed here; domain effects stay in owners.
"""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
import base64
import contextvars
from importlib.resources import files
import json
import hashlib
import math
from pathlib import Path
import secrets
from typing import Mapping, Protocol
from datetime import datetime

from . import audit, batches, gitops, promotion, provenance, release_windows, staging_queue, upstream, verifier, weakening
from . import policy as policy_module
from .errors import DEFAULT_API_VERSION, SUPPORTED_API_VERSIONS, ApiError, from_stored
from .operations import (
    MAX_IDEMPOTENCY_KEY_LENGTH,
    IdempotencyConflict,
    InvalidOperation,
    OperationManager,
    current_dispatch_admission,
    current_release_drain,
    snapshot_request,
)
from .refs import valid_heads_ref
from .store import LeaseLost


class ServiceConfigurationError(ValueError):
    """Trusted authority startup configuration is missing or malformed."""


@dataclass(frozen=True)
class ModeConfiguration:
    deployment_mode: str
    generation: str
    digest: str | None
    source: str

    @classmethod
    def bootstrap(cls, value, *, existing_legacy_schema1=False):
        """Resolve a mode without accepting request or client supplied values.

        The legacy default is available only when the bootstrap caller has
        established that this is an existing schema-1 installation.
        """
        if value is None:
            if existing_legacy_schema1 is True:
                return cls("cooperative", "legacy", None, "legacy_compat_default")
            raise ServiceConfigurationError("deploymentMode is required for a new authority")
        if type(value) is not dict or set(value) != {
            "deploymentMode", "modeGeneration", "modeConfigurationDigest"
        }:
            raise ServiceConfigurationError("authority mode configuration has an invalid shape")
        mode, generation, digest = (
            value["deploymentMode"], value["modeGeneration"], value["modeConfigurationDigest"]
        )
        if mode not in ("cooperative", "enforced"):
            raise ServiceConfigurationError("deploymentMode must be cooperative or enforced")
        if type(generation) is not str or not generation.strip():
            raise ServiceConfigurationError("modeGeneration must be a nonempty string")
        if type(digest) is not str or not digest.startswith("sha256:") or len(digest) != 71:
            raise ServiceConfigurationError("modeConfigurationDigest must be a SHA-256 digest")
        if any(char not in "0123456789abcdef" for char in digest[7:]):
            raise ServiceConfigurationError("modeConfigurationDigest must be a SHA-256 digest")
        return cls(mode, generation, digest, "trusted_startup_configuration")


@dataclass(frozen=True)
class AuthorityContext:
    """Server-created identity and immutable mode for one service instance.

    ``roles`` and ``local_state_owner`` are trusted bootstrap inputs, not
    request fields. Cooperative roles make no OS-level identity claim.
    """

    mode: ModeConfiguration
    principal_id: str = "local-state-owner"
    roles: frozenset[str] = field(default_factory=frozenset)
    local_state_owner: bool = True

    def __post_init__(self):
        if not isinstance(self.mode, ModeConfiguration):
            raise ServiceConfigurationError("authority context requires trusted mode configuration")
        if self.mode.deployment_mode not in ("cooperative", "enforced"):
            raise ServiceConfigurationError("invalid authority deployment mode")
        if type(self.mode.generation) is not str or not self.mode.generation.strip():
            raise ServiceConfigurationError("invalid authority mode generation")
        if self.mode.source == "legacy_compat_default":
            if self.mode.deployment_mode != "cooperative" or self.mode.digest is not None:
                raise ServiceConfigurationError("invalid legacy cooperative mode configuration")
        elif (
            self.mode.source != "trusted_startup_configuration"
            or type(self.mode.digest) is not str
            or not self.mode.digest.startswith("sha256:")
            or len(self.mode.digest) != 71
            or any(char not in "0123456789abcdef" for char in self.mode.digest[7:])
        ):
            raise ServiceConfigurationError("invalid trusted authority mode configuration")
        if type(self.principal_id) is not str or not self.principal_id.strip():
            raise ServiceConfigurationError("principal id must be a nonempty string")
        if type(self.roles) is not frozenset or any(type(role) is not str for role in self.roles):
            raise ServiceConfigurationError("trusted roles must be a frozenset of strings")
        if type(self.local_state_owner) is not bool:
            raise ServiceConfigurationError("local state-owner context must be boolean")


@dataclass(frozen=True)
class Request:
    method: str
    arguments: Mapping[str, object] = field(default_factory=dict)
    expected: Mapping[str, object] = field(default_factory=dict)
    idempotency_key: str | None = None


ServiceError = ApiError

_execution_interrupt = contextvars.ContextVar("starlings_service_interrupt", default=None)


def execution_interrupt():
    """Return cooperative execution control for the current owner dispatch."""
    return _execution_interrupt.get()


@dataclass(frozen=True)
class Response:
    ok: bool
    data: Mapping[str, object] | None = None
    error: ServiceError | None = None
    operation_handle: Mapping[str, object] | None = None


class ClientPort(Protocol):
    def call(self, request: Request) -> Response: ...
    def submit(self, request: Request, *, interrupt=None) -> Response: ...
    def accept_operation(self, request: Request) -> Response: ...
    def execute_operation(self, operation_id: str, *, interrupt=None) -> Response: ...
    def get_operation(self, operation_id: str) -> Response: ...


def _protected_operations():
    path = files("starlings").joinpath("schemas/protected-operations-v1.json")
    matrix = json.loads(path.read_text(encoding="utf-8"))
    result = {}
    for entry in matrix["operations"]:
        method = entry["method"]
        if method in result:
            raise RuntimeError(f"duplicate protected operation {method}")
        result[method] = entry
    return result


_AUTHORITY_MATRIX = _protected_operations()


def uid0_satisfied(authority_context):
    """Whether ``authority_context`` satisfies a ``uid-0`` row on the in-process path.

    Only the cooperative local state owner does (``not_enforced_cooperative``):
    a session principal never does, and in enforced mode the in-process path
    never does, because uid 0 is proven only by the authenticated connector.
    Every in-process ``uid-0`` decision (the service's rows and the lane
    operations that follow them) uses this one function.
    """
    return authority_context.mode.deployment_mode == "cooperative" and authority_context.local_state_owner
# Features this in-process instance does not provide; capabilities report them
# as `unsupported` (wire) and, for existing in-process callers, `deferredFeatures`.
_DEFERRED_FEATURES = ("socket_transport", "mcp_adapter")


def _failure(code, message=None, remediation=None, *, resource_ref=None, details=None):
    # Caller text may include an untrusted method, ref or exception string.
    # Public messages and remediation always come from the owned stable catalog.
    return Response(False, error=ServiceError.create(code, resource_ref=resource_ref, details=details))


class AuthorityService:
    """Dispatch a deliberately small supported surface to existing owners."""

    def __init__(self, context, authority_context: AuthorityContext, authority=None):
        self.context = context
        self.authority_context = authority_context
        self.authority = self._bind_authority_path(authority)
        if authority_context.mode.deployment_mode != "cooperative":
            raise ServiceConfigurationError(
                "direct in-process entry is disabled for an enforced authority"
            )
        self.operations = OperationManager(
            self.context.store, self.authority_context, self._dispatch,
            self._audit_evaluation,
            self._admit_operation_dispatch,
            self._cleanup_dispatch_admission,
        )

    @staticmethod
    def _bind_authority_path(authority):
        """Resolve trusted startup authority binding, allowing sync first-use."""
        if authority is None:
            return None
        path = Path(authority)
        if path.exists():
            return path.resolve(strict=True)
        if path.is_symlink():
            raise ServiceConfigurationError("authority path is invalid")
        parent = path.parent.resolve(strict=True)
        if path.name in {"", ".", ".."}:
            raise ServiceConfigurationError("authority path is invalid")
        return parent / path.name

    @property
    def supported_methods(self):
        return frozenset({
            "capabilities.get", "resource.list", "policy.trust",
            "provenance.baseline.set", "history.accept_out_of_band", "provenance.fence.get", "candidate.stage", "release.enqueue",
            "release.advance", "release.execute",
            "recovery.fence.get", "recovery.reconcile", "recovery.resolve",
            "approval.create", "approval.revoke",
            "test_weakening.fence.get", "test_weakening.approve", "test_weakening.revoke",
            "promotion.fence.get", "promotion.promote",
            "plan.create", "quality.fence.get", "plan.get", "run.start", "run.cancel", "run.get",
            "receipt.get", "receipt.check", "artifact.read", "operation.get",
            "release_window.get", "release_window.active.get",
            "authority.fence.get", "authority.sync", "authority.publish", "authority.discard",
            "policy.trust.fence.get", "candidate.stage.fence.get",
            "approval.create.fence.get", "approval.revoke.fence.get",
            "release.enqueue.fence.get",
        })

    def capabilities(self, api_version=DEFAULT_API_VERSION):
        mode = self.authority_context.mode
        return {
            "apiVersion": api_version,
            "serviceMode": mode.deployment_mode,
            "modeGeneration": mode.generation,
            "modeConfigurationDigest": mode.digest,
            "modeSource": mode.source,
            "capabilityIds": [
                "authority.service.in_process.v1", "authority.operations.durable.v1",
                "authority.result_artifacts.v1",
            ],
            "supportedMethods": sorted(self.supported_methods),
            "unsupported": list(_DEFERRED_FEATURES),
            "deferredFeatures": list(_DEFERRED_FEATURES),
        }

    def _required_authority(self, method, request=None):
        entry = _AUTHORITY_MATRIX.get(method)
        if entry is None:
            return None
        if method in {"test_weakening.approve", "test_weakening.revoke"} and isinstance(request, Request):
            comparison_id = request.arguments.get("comparisonId")
            candidate_id = request.arguments.get("candidateId")
            if type(comparison_id) is str and type(candidate_id) is str:
                row = self.context.store.connection.execute(
                    "SELECT p.policy,p.gate FROM plan_weakening_comparisons pc JOIN plans p ON p.id=pc.plan_id "
                    "WHERE pc.comparison_id=? AND p.candidate_id=? ORDER BY p.created,p.id LIMIT 1",
                    (comparison_id, candidate_id),
                ).fetchone()
                if row is not None:
                    try:
                        configured = json.loads(row["policy"])["gates"][row["gate"]].get("test_weakening_authority")
                    except (KeyError, TypeError, json.JSONDecodeError):
                        configured = None
                    if configured == "uid-0":
                        return "uid-0"
        if (method in {"promotion.promote", "release.execute", "candidate.stage"} and isinstance(request, Request)
                and request.arguments.get("allowUnprotected") is True):
            return "uid-0"
        return entry["authority"]

    @staticmethod
    def _composed_authorities(method, request=None):
        """Role authorities a composed operation needs beyond its own row.

        Read from the table's ``conditionalAuthorities`` entries marked
        ``in_addition_to_row_authority``: ``release.execute`` with
        ``releaseMode: "publish"`` reaches the coordinator-gated
        ``authority.publish`` phase. The window-bound initial sync is a
        documented staging exception (``composedExceptions``).
        """
        entry = _AUTHORITY_MATRIX.get(method)
        if entry is None or not isinstance(request, Request) or type(request.arguments) is not dict:
            return ()
        required = []
        for rule in entry.get("conditionalAuthorities", {}).values():
            when = rule.get("when")
            if (rule.get("composition") == "in_addition_to_row_authority" and type(when) is dict
                    and when.get("argument") in request.arguments
                    and request.arguments[when["argument"]] == when.get("equals")):
                required.append(rule["authority"])
        return tuple(required)

    def _missing_composed_authority(self, method, request=None):
        for authority in self._composed_authorities(method, request):
            if authority not in self.authority_context.roles:
                return authority
        return None

    def _authorize(self, method, request=None):
        decision, denial = self._authorize_row(method, request)
        if denial is None and self._missing_composed_authority(method, request) is not None:
            return None, ServiceError.create("policy_denied")
        return decision, denial

    def _authorize_row(self, method, request=None):
        entry = _AUTHORITY_MATRIX.get(method)
        if entry is None:
            return None, ServiceError.create("unsupported")
        authority = self._required_authority(method, request)
        if authority == "uid-0":
            if uid0_satisfied(self.authority_context):
                return "not_enforced_cooperative", None
            return None, ServiceError.create("policy_denied")
        if authority == "distinct_approver_role":
            if authority not in self.authority_context.roles:
                return None, ServiceError.create("policy_denied")
            return "authorized_cooperative", None
        if authority not in self.authority_context.roles:
            return None, ServiceError.create("policy_denied")
        return "authorized_cooperative", None

    def _audit_evaluation(self, method, request=None):
        """Use the service's same matrix and authority decision for audit data."""
        entry = _AUTHORITY_MATRIX.get(method)
        if entry is None:
            return None
        decision, denial = self._authorize_row(method, request)
        authority = self._required_authority(method, request)
        composed = self._missing_composed_authority(method, request) if denial is None else None
        if composed is not None:
            # Report the composed role the caller lacks, not the satisfied row.
            authority, decision, denial = composed, None, ServiceError.create("policy_denied")
        if decision == "not_enforced_cooperative":
            result = decision
        elif denial is not None:
            result = "denied_policy" if authority in {"policy_role", "service_policy"} else "denied_role"
            if self.authority_context.mode.deployment_mode == "cooperative" and authority == "uid-0":
                result = "not_enforced_cooperative"
        else:
            result = "authorized_policy" if authority in {"policy_role", "service_policy"} else "authorized_role"
        return {
            "rule": method,
            "mode": self.authority_context.mode.deployment_mode,
            "requiredAuthority": authority,
            "result": result,
            "identitySource": "cooperative-local-owner",
            "modeGeneration": self.authority_context.mode.generation,
            "modeConfigurationDigest": self.authority_context.mode.digest,
        }

    @staticmethod
    def _validate_request(request):
        if not isinstance(request, Request):
            return "request must be a typed Request"
        if type(request.method) is not str or not request.method:
            return "method must be a nonempty string"
        if type(request.arguments) is not dict or type(request.expected) is not dict:
            return "arguments and expected must be dictionaries"
        if request.idempotency_key is not None and (
            type(request.idempotency_key) is not str
            or not request.idempotency_key
            or len(request.idempotency_key) > MAX_IDEMPOTENCY_KEY_LENGTH
        ):
            return "idempotency key must be a nonempty string of at most 256 characters"
        forbidden = {"actorUid", "actor_uid", "uid", "roles", "principalId", "principal_id", "deploymentMode", "mode"}
        if forbidden.intersection(request.arguments) or forbidden.intersection(request.expected):
            return "caller identity and service mode are not request fields"
        return None

    def call(self, request: Request) -> Response:
        if isinstance(request, Request) and request.method == "authority.mode.configure":
            return _failure("unsupported", "authority.mode.configure is unavailable in cooperative mode")
        if isinstance(request, Request) and request.method == "policy.trust":
            return self.submit(request)
        if isinstance(request, Request) and request.method == "provenance.baseline.set":
            return self.submit(request)
        if isinstance(request, Request) and request.method in {"history.accept_out_of_band", "candidate.stage", "release.enqueue", "release.advance", "release.execute"}:
            return self.submit(request)
        if isinstance(request, Request) and request.method in {"plan.create", "run.start", "run.cancel"}:
            return self.submit(request)
        if isinstance(request, Request) and request.method in {"approval.create", "approval.revoke", "test_weakening.approve", "test_weakening.revoke"}:
            return self.submit(request)
        if isinstance(request, Request) and request.method in {"authority.sync", "authority.publish", "authority.discard"}:
            return self.submit(request)
        if isinstance(request, Request) and request.method == "promotion.promote":
            return self.submit(request)
        if isinstance(request, Request) and request.method == "recovery.reconcile":
            resource_type = request.arguments.get("resourceType") if type(request.arguments) is dict else None
            if resource_type == "release-window":
                return self._reconcile_abandoned_window(request)
            if resource_type == "promotion-batch":
                return self.submit(request)
            return _failure("invalid_request")
        if isinstance(request, Request) and request.method == "recovery.resolve":
            return self.submit(request)
        invalid = self._validate_request(request)
        if invalid:
            return _failure("invalid_request", invalid)
        if request.method not in self.supported_methods:
            return _failure("unsupported", f"method {request.method!r} is not implemented")
        if request.method == "capabilities.get":
            if request.arguments or request.expected:
                return _failure("invalid_request", "capabilities.get takes no arguments or fence")
            return Response(True, self.capabilities())
        if request.method == "artifact.read":
            from . import service_quality
            try:
                return service_quality.read_artifact(self, request)
            except Exception:
                return _failure("parked_conflict")
        if request.method == "provenance.fence.get":
            from . import service_provenance_read
            try:
                return service_provenance_read.fence(self, request)
            except Exception:
                return _failure("parked_conflict")
        if request.method == "recovery.fence.get":
            _, denial = self._authorize("recovery.reconcile")
            if denial:
                return Response(False, error=denial)
            try:
                from . import service_inspection
                with service_inspection.read_snapshot(self.context.store):
                    if (type(request.arguments) is dict
                            and request.arguments.get("resourceType") == "release-window"):
                        from . import service_recovery_window_read
                        return service_recovery_window_read.fence(self, request)
                    from . import service_recovery
                    return service_recovery.fence(self, request)
            except Exception:
                return _failure("parked_conflict")
        if request.method == "promotion.fence.get":
            from . import service_promotion
            try:
                return service_promotion.fence(self, request)
            except Exception:
                return _failure("parked_conflict")
        if request.method == "resource.list":
            try:
                return self._list_resources(request)
            except Exception:
                return _failure("parked_conflict")
        if request.method in {"operation.get", "release_window.get", "release_window.active.get"}:
            from . import service_inspection
            try:
                with service_inspection.read_snapshot(self.context.store):
                    if request.method == "operation.get":
                        if set(request.arguments) != {"resourceId"} or request.expected:
                            return _failure("invalid_request")
                        return service_inspection.inspect_operation(self, request.arguments["resourceId"])
                    if request.method == "release_window.get":
                        if set(request.arguments) != {"windowId"} or request.expected:
                            return _failure("invalid_request")
                        return service_inspection.inspect_window(
                            self, window_id=request.arguments["windowId"],
                        )
                    if set(request.arguments) - {"target"} or request.expected:
                        return _failure("invalid_request")
                    target = request.arguments.get("target")
                    if target is not None and not valid_heads_ref(target):
                        return _failure("invalid_request")
                    return service_inspection.inspect_window(self, target=target, active=True)
            except Exception:
                return _failure("parked_conflict")
        if request.method == "test_weakening.fence.get":
            from . import service_inspection, service_weakening_read
            try:
                with service_inspection.read_snapshot(self.context.store):
                    return service_weakening_read.fence(self, request)
            except Exception:
                return _failure("parked_conflict")
        if request.method in {"quality.fence.get", "plan.get", "run.get", "receipt.get", "receipt.check"}:
            from . import service_quality
            handlers = {
                "quality.fence.get": service_quality.fence,
                "plan.get": service_quality.get_plan,
                "run.get": service_quality.get_run,
                "receipt.get": service_quality.get_receipt,
                "receipt.check": service_quality.check_receipt,
            }
            try:
                return handlers[request.method](self, request)
            except Exception:
                return _failure("parked_conflict")
        if request.method == "authority.fence.get":
            from . import service_authority
            try:
                return service_authority.fence(self, request)
            except Exception:
                return _failure("parked_conflict")
        if request.method in {
            "policy.trust.fence.get", "candidate.stage.fence.get",
            "approval.create.fence.get", "approval.revoke.fence.get",
            "release.enqueue.fence.get",
        }:
            from . import service_inspection
            from . import service_governance_read
            try:
                with service_inspection.read_snapshot(self.context.store):
                    return service_governance_read.dispatch(self, request)
            except Exception:
                return _failure("parked_conflict")
        return self._dispatch(request)

    def _dispatch(self, request: Request) -> Response:
        """Validated owner dispatch used only after the operation record exists."""
        authority_result, denial = self._authorize(request.method, request)
        if denial:
            return Response(False, error=denial)
        if request.method == "policy.trust":
            return self._trust(request, authority_result)
        if request.method in {"authority.sync", "authority.publish", "authority.discard"}:
            from . import service_authority
            return service_authority.dispatch(self, request)
        if request.method == "promotion.promote":
            from . import service_promotion
            return service_promotion.dispatch(self, request, authority_result)
        if request.method == "release.execute":
            from . import service_release
            return service_release.dispatch(self, request, authority_result)
        if request.method in {"recovery.reconcile", "recovery.resolve"}:
            from . import service_recovery
            return service_recovery.dispatch(self, request, authority_result)
        if request.method in {"plan.create", "run.start", "run.cancel"}:
            from . import service_quality
            if request.method == "plan.create":
                return service_quality.create_plan(self, request)
            if request.method == "run.start":
                return service_quality.start_run(self, request)
            return service_quality.cancel_run(self, request)
        if request.method == "provenance.baseline.set":
            return self._set_baseline(request, authority_result)
        if request.method == "history.accept_out_of_band":
            return self._accept_out_of_band(request, authority_result)
        if request.method == "candidate.stage":
            return self._stage_candidate(request)
        if request.method == "release.enqueue":
            # This method is a queue-only worker request. All accepted rows are
            # parked in the durable queue and generic execute cannot dispatch it.
            return _failure("parked_conflict")
        if request.method == "release.advance":
            return self._advance_release(request)
        if request.method in {"approval.create", "approval.revoke"}:
            return self._approval(request, authority_result)
        if request.method in {"test_weakening.approve", "test_weakening.revoke"}:
            return self._test_weakening(request, authority_result)
        return _failure("unsupported", f"method {request.method!r} is not implemented")

    def _reconcile_abandoned_window(self, request):
        """Reconcile one release window only from trusted coordinator context and observed durable truth."""
        invalid = self._validate_request(request)
        if invalid:
            return _failure("invalid_request", invalid)
        request_fields = {"resourceType", "windowId", "requestDigest", "inputDigest", "evidenceRef"}
        continue_provider = request.arguments.get("continueProvider", False) if type(request.arguments) is dict else False
        if (set(request.arguments) - request_fields - {"continueProvider"}
                or not request_fields <= set(request.arguments)
                or request.arguments.get("resourceType") != "release-window"
                or type(continue_provider) is not bool
                or set(request.expected) != {"resourceVersion", "expectedRef", "expectedObjectId"}):
            return _failure("invalid_request")
        args, expected = request.arguments, request.expected
        if (type(args["windowId"]) is not str or not args["windowId"]
                or type(args["requestDigest"]) is not str or len(args["requestDigest"]) != 64
                or any(char not in "0123456789abcdef" for char in args["requestDigest"])
                or type(args["inputDigest"]) not in (str, type(None))
                or (type(args["inputDigest"]) is str and (len(args["inputDigest"]) != 64 or any(char not in "0123456789abcdef" for char in args["inputDigest"])))
                or type(args["evidenceRef"]) is not str or not args["evidenceRef"]
                or type(expected["resourceVersion"]) is not int or expected["resourceVersion"] < 1
                or type(expected["expectedRef"]) is not str or not expected["expectedRef"]
                or type(expected["expectedObjectId"]) is not str or len(expected["expectedObjectId"]) not in (40, 64)
                or any(char not in "0123456789abcdef" for char in expected["expectedObjectId"])):
            return _failure("invalid_request")
        authority_result, denial = self._authorize("recovery.reconcile")
        if denial:
            try:
                operation_id = self._record_denied("recovery.reconcile")
            except audit.AuditFailure as exc:
                return Response(False, error=ServiceError.create("parked_conflict", resource_ref=exc.operation_id))
            return Response(False, error=ServiceError.create(denial.code, resource_ref=operation_id))
        if self.authority is None:
            return _failure("unsupported")
        release_authority_result = None
        # A prepared provider phase exists only for a publishing release, so
        # continuing it composes authority.publish under the same table rule.
        provider_request = Request("release.execute", {"releaseMode": "publish"})
        if continue_provider:
            release_authority_result, release_denial = self._authorize("release.execute", provider_request)
            if release_denial:
                try:
                    operation_id = self._record_denied("release.execute", provider_request)
                except audit.AuditFailure as exc:
                    return Response(False, error=ServiceError.create("parked_conflict", resource_ref=exc.operation_id))
                return Response(False, error=ServiceError.create(release_denial.code, resource_ref=operation_id))
        operation_id = "reconcile_" + secrets.token_hex(16)
        evaluations = [self._audit_evaluation("recovery.reconcile")]
        if continue_provider:
            evaluations.append(self._audit_evaluation("release.execute", provider_request))
            evaluations.append(self._audit_evaluation("authority.publish"))
        audit_context = audit.AuditContext(
            "corr_" + operation_id[10:], operation_id, "recovery.reconcile",
            self.authority_context.principal_id, self.authority_context.mode.deployment_mode,
            self.authority_context.mode.generation, self.authority_context.mode.digest,
            tuple(evaluations), authority_decision=authority_result,
        )
        try:
            audit.append(self.context.store, audit_context, "intent", expected={
                "windowId": args["windowId"], "resourceVersion": expected["resourceVersion"],
                "requestDigest": args["requestDigest"], "inputDigest": args["inputDigest"],
                "target": expected["expectedRef"], "evidenceRef": args["evidenceRef"],
                "continueProvider": continue_provider,
                "releaseAuthorityDecision": release_authority_result,
            })
            with audit.operation_scope(self.context.store, audit_context):
                if continue_provider:
                    response = self._continue_prepared_provider(args, expected, audit_context)
                else:
                    response = self._reconcile_window_from_observed_state(args, expected, audit_context)
            outcome = response.data.get("outcome", "reconciliation-required") if response.ok and type(response.data) is dict else "reconciliation-required"
            audit.append(self.context.store, audit_context, "outcome", outcome=outcome)
            return response
        except Exception:
            return _failure("parked_conflict")

    def _continue_prepared_provider(self, args, expected, audit_context):
        """Run the explicitly requested continuation for one proven prepared phase."""
        store = self.context.store
        window = release_windows.get(store, args["windowId"])
        if (window is None or window["authority"] != str(self.authority)
                or window["version"] != expected["resourceVersion"]
                or window["target"] != expected["expectedRef"]
                or window["request_digest"] != args["requestDigest"]
                or window["state"] not in {"open", "parked", "ambiguous"}):
            return _failure("stale_candidate")
        if gitops.ref_value(self.authority, window["target"]) != expected["expectedObjectId"]:
            return _failure("stale_candidate")
        binding = release_windows._window_binding(store, store.connection.execute(
            "SELECT * FROM release_windows WHERE id=?", (window["id"],),
        ).fetchone())
        owner_lease = store.connection.execute(
            "SELECT owner,token,expires FROM leases WHERE resource=?", ("release-window:" + window["id"],),
        ).fetchone()
        if (binding.get("owner") != window["operation_id"]
                or binding.get("requestDigest") != window["request_digest"]
                or binding.get("target") != window["target"]
                or binding.get("correlationId") != window["correlation_id"]
                or (owner_lease is not None and (
                    owner_lease["owner"] != window["operation_id"]
                    or hashlib.sha256(owner_lease["token"].encode("ascii")).hexdigest() != binding.get("tokenDigest")
                    or owner_lease["expires"] > store.clock()))):
            return _failure("parked_conflict")
        frozen = release_windows.frozen_inputs(store, window["id"])
        if (frozen is None or frozen["digest"] != args["inputDigest"]
                or hashlib.sha256(json.dumps(frozen["inputs"], sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")).hexdigest() != frozen["digest"]):
            return _failure("stale_candidate")
        inputs = frozen["inputs"]
        if (inputs.get("mode") != "publish" or inputs.get("target") != window["target"]
                or inputs.get("authority") != str(self.authority)
                or type(inputs.get("policy", {}).get("canonical")) is not dict
                or "managed" not in inputs["policy"]["canonical"]):
            return _failure("parked_conflict")
        current_trust = verifier.current_trust(store.connection, str(self.authority))
        if (current_trust is None
                or current_trust["digest"] != inputs.get("policy", {}).get("digest")):
            return _failure("stale_candidate")
        try:
            provider_url = inputs["policy"]["canonical"]["authority"]["upstream"]
            candidate = inputs["candidate"]["commit"]
            old = inputs["candidate"]["base"]
        except (KeyError, TypeError):
            return _failure("parked_conflict")
        journals = store.connection.execute(
            "SELECT * FROM authority_journal WHERE operation='trunk-provider' ORDER BY created,id",
        ).fetchall()
        relevant = []
        for row in journals:
            try:
                details = json.loads(row["details"])
            except (TypeError, ValueError):
                return _failure("parked_conflict")
            if (type(details) is dict and details.get("authority") == str(self.authority)
                    and details.get("targetRef") == window["target"]
                    and details.get("operationId") == window["operation_id"]):
                relevant.append((row, details))
        if len(relevant) != 1:
            return _failure("parked_conflict")
        journal_row, details = relevant[0]
        if (journal_row["state"] == "complete"
                and details.get("providerState") == "landed"
                and details.get("providerObserved") == details.get("candidate")
                and details.get("providerReadback") == "exact-candidate"):
            # A repeated explicit request observes and reconciles the already
            # confirmed result; it does not acquire a lease or dispatch again.
            return self._reconcile_window_from_observed_state(args, expected, audit.current()[1])
        if (journal_row["state"] != "prepared" or details.get("dispatchVersion") != 1
                or details.get("dispatchState") != "prepared"
                or details.get("expectedProviderOld") != old
                or details.get("candidate") != candidate
                or details.get("providerUrl") != upstream.redact(provider_url)
                or details.get("correlationId") != window["correlation_id"]):
            return _failure("parked_conflict")
        if (gitops.ref_value(self.authority, window["target"]) != candidate
                or upstream._trunk_provider_readback(Path(str(self.authority)), provider_url, window["target"])
                not in {old, candidate}):
            return _failure("stale_candidate")
        target_resource = f"target:{self.authority}:{window['target']}"
        try:
            target_lease = store.acquire(target_resource, audit_context.operation_id, 600)
        except Exception:
            return _failure("parked_conflict")
        try:
            permit = release_windows.issue_provider_continuation_permit(
                store, window_id=window["id"], authority=str(self.authority), target=window["target"],
                request_digest=window["request_digest"], input_digest=frozen["digest"],
                expected_version=window["version"], journal_id=journal_row["id"],
                lease=target_lease, principal_id=self.authority_context.principal_id,
            )
            result = promotion.resume_prepared_trunk_provider(self.context, permit, target_lease)
            return Response(True, {**result, "windowId": window["id"], "state": "open",
                                   "outcome": "provider-continued", "version": window["version"],
                                   "evidenceRef": args["evidenceRef"]})
        except (batches.Failure, release_windows.WindowConflict, audit.AuditFailure) as exc:
            return _failure("parked_conflict", details={"reason": getattr(exc, "code", type(exc).__name__)})
        finally:
            try:
                store.release(target_lease)
            except Exception:
                pass

    def _reconcile_window_from_observed_state(self, args, expected, audit_context):
        store = self.context.store
        window = release_windows.get(store, args["windowId"])
        if (window is None or window["authority"] != str(self.authority)
                or window["version"] != expected["resourceVersion"]
                or window["target"] != expected["expectedRef"]
                or window["request_digest"] != args["requestDigest"]
                or window["state"] not in {"open", "parked", "ambiguous"}):
            return _failure("stale_candidate")
        if gitops.ref_value(self.authority, window["target"]) != expected["expectedObjectId"]:
            return _failure("stale_candidate")
        owner_lease = store.connection.execute(
            "SELECT owner, token, expires FROM leases WHERE resource = ?",
            ("release-window:" + window["id"],),
        ).fetchone()
        binding = release_windows._window_binding(store, store.connection.execute(
            "SELECT * FROM release_windows WHERE id = ?", (window["id"],),
        ).fetchone())
        if (binding["resource"] != "release-window:" + window["id"]
                or binding["requestDigest"] != window["request_digest"]
                or binding["target"] != window["target"]
                or binding["owner"] != window["operation_id"]
                or binding["authorityDigest"] != hashlib.sha256(window["authority"].encode("utf-8")).hexdigest()
                or binding["correlationId"] != window["correlation_id"]):
            return _failure("parked_conflict", details={"reason": "release_lease_binding_missing_or_replaced"})
        if owner_lease is not None and (
                owner_lease["owner"] != window["operation_id"]
                or hashlib.sha256(owner_lease["token"].encode("ascii")).hexdigest() != binding["tokenDigest"]):
            return _failure("parked_conflict", details={"reason": "release_lease_binding_missing_or_replaced"})
        if owner_lease is not None and owner_lease["expires"] > store.clock():
            return _failure("parked_conflict", details={"reason": "release_owner_lease_live"})
        frozen = release_windows.frozen_inputs(store, window["id"])
        if frozen is None:
            if args["inputDigest"] is not None:
                return _failure("stale_candidate")
            evidence = self._prove_window_not_applied(window, None, args["evidenceRef"])
            if evidence is not None:
                return self._close_reconciled_window(window, expected, evidence)
            permit = release_windows.issue_reconcile_permit(store, self.authority_context.principal_id)
            updated = release_windows.mark_ambiguous(
                store, window["id"], expected["resourceVersion"], reconciler=permit,
                evidence={"reason": "release_inputs_not_frozen; outcome_not_established",
                          "target": window["target"], "observed": expected["expectedObjectId"]},
            )
            return Response(True, {"windowId": updated["id"], "state": updated["state"], "outcome": "ambiguous",
                                   "version": updated["version"], "reason": "release_inputs_not_frozen; outcome_not_established"})
        if (frozen["digest"] != args["inputDigest"]
                or hashlib.sha256(json.dumps(frozen["inputs"], sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")).hexdigest() != frozen["digest"]):
            return _failure("stale_candidate")
        inputs = frozen["inputs"]
        plan_id = inputs.get("plan", {}).get("id")
        candidate = inputs.get("candidate", {}).get("commit")
        mode = inputs.get("mode")
        promotions = store.connection.execute(
            "SELECT * FROM promotions WHERE plan_id = ? AND target = ? ORDER BY created",
            (plan_id, window["target"]),
        ).fetchall()
        frozen_policy = inputs.get("policy", {}).get("canonical")
        managed_selector = type(frozen_policy) is dict and "managed" in frozen_policy
        if managed_selector:
            evidence = self._classify_trunk_window(
                window, inputs, promotions, expected["expectedObjectId"], frozen["digest"],
                args["evidenceRef"],
            )
        elif (mode == "promote" and candidate == expected["expectedObjectId"]
                and any(row["state"] == "landed" and row["new"] == candidate for row in promotions)):
            evidence = {"resolution": "landed", "target": window["target"], "observed": expected["expectedObjectId"],
                        "inputDigest": frozen["digest"], "evidenceRef": args["evidenceRef"]}
        elif (mode == "promote" and expected["expectedObjectId"] == inputs.get("refs", {}).get("authority", {}).get(window["target"])
              and not promotions):
            evidence = {"resolution": "not-applied", "target": window["target"], "observed": expected["expectedObjectId"],
                        "inputDigest": frozen["digest"], "evidenceRef": args["evidenceRef"]}
        elif mode == "publish":
            if any(row["state"] == "landed" and row["new"] == candidate for row in promotions):
                evidence = self._classify_publish_window(window, inputs, candidate, expected["expectedObjectId"], frozen["digest"], args["evidenceRef"])
            else:
                evidence = None
        else:
            evidence = None
        if evidence is None:
            evidence = self._prove_window_not_applied(window, frozen, args["evidenceRef"])
        if evidence is None:
            permit = release_windows.issue_reconcile_permit(store, self.authority_context.principal_id)
            updated = release_windows.mark_ambiguous(
                store, window["id"], expected["resourceVersion"], reconciler=permit,
                evidence={"reason": "durable_journal_and_observed_refs_do_not_establish_outcome",
                          "target": window["target"], "observed": expected["expectedObjectId"],
                          "inputDigest": frozen["digest"]},
            )
            return Response(True, {"windowId": updated["id"], "state": updated["state"], "outcome": "ambiguous",
                                   "version": updated["version"], "reason": "durable_journal_and_observed_refs_do_not_establish_outcome"})
        return self._close_reconciled_window(window, expected, evidence)

    def _close_reconciled_window(self, window, expected, evidence):
        store = self.context.store
        permit = release_windows.issue_reconcile_permit(store, self.authority_context.principal_id)
        closed = release_windows.close(
            store, window["id"], expected["resourceVersion"], "reconciled",
            evidence=evidence, reconciler=permit,
        )
        return Response(True, {"windowId": closed["id"], "state": closed["state"], "outcome": closed["outcome"],
                               "version": closed["version"], "evidence": evidence})

    def _prove_window_not_applied(self, window, frozen, evidence_ref):
        """Return not-applied evidence only when durable state proves no write.

        All of these must hold, or the window stays ambiguous:

        * every authority journal row bound to the window's operation or
          correlation is a complete ``sync`` for this authority (staging and
          release rows name a ``branch``; managed trunk-only rows name a
          ``targetRef``); there is no publish, trunk-provider, discard or
          unfinished sync; and no row for this authority dated after the
          window opened is unattributed or, from any other operation,
          unresolved;
        * the operation dispatched no ``push`` and no ``update-ref --stdin``
          transaction (the form only promotion, restore and discard use);
        * no promotion on a protected target is ``intent`` or ``ambiguous``;
          every promotion of the frozen plan, or created on a protected target
          since the window opened, is ``not-applied`` or a landing that
          predates the window and equals the frozen target value;
        * each protected ref (target, and staging where bound) equals its
          frozen value; without frozen inputs, it equals the last complete
          sync of this operation, or the operation recorded no ref write
          naming it at all.
        """
        try:
            store = self.context.store
            connection = store.connection
            authority = window["authority"]
            if authority != str(self.authority):
                return None
            operation_id, correlation_id = window["operation_id"], window["correlation_id"]
            row = connection.execute("SELECT * FROM release_windows WHERE id = ?", (window["id"],)).fetchone()
            binding = release_windows._window_binding(store, row)
            prefix = f"target:{authority}:"
            resources = binding.get("protectedTargets")
            if type(resources) is not list or not resources:
                return None
            protected = []
            for resource in resources:
                if type(resource) is not str or not resource.startswith(prefix):
                    return None
                ref = resource[len(prefix):]
                if not ref.startswith("refs/heads/"):
                    return None
                protected.append(ref)
            if window["target"] not in protected:
                return None
            synced = {}
            for journal in connection.execute(
                    "SELECT id, operation, state, details, created FROM authority_journal ORDER BY created, id"):
                details = json.loads(journal["details"])
                if type(details) is not dict:
                    return None
                bound = (details.get("operationId") == operation_id
                         or details.get("correlationId") == correlation_id)
                if not bound:
                    # Any unattributed row, and any unresolved row from another
                    # operation, for this authority since the window opened
                    # may record a write; do not rely on admission alone.
                    if (details.get("authority") == authority and journal["created"] >= window["opened"]
                            and ("operationId" not in details or journal["state"] != "complete")):
                        return None
                    continue
                if (journal["operation"] != "sync" or journal["state"] != "complete"
                        or details.get("authority") != authority or type(details.get("new")) is not str):
                    return None
                if details.get("topology") == "trunk-only":
                    synced_ref = details.get("targetRef")
                    if type(synced_ref) is not str or not synced_ref.startswith("refs/heads/"):
                        return None
                elif type(details.get("branch")) is str:
                    synced_ref = f"refs/heads/{details['branch']}"
                else:
                    return None
                synced[synced_ref] = details["new"]
            touched = set()
            for event in connection.execute(
                    "SELECT record FROM audit_events WHERE operation_id = ? AND event = 'git'", (operation_id,)):
                record = json.loads(event["record"])
                operation = record.get("operation")
                if operation == "push":
                    return None
                if operation == "update-ref":
                    refs = record.get("refs")
                    if type(refs) is not list or not refs:
                        return None
                    touched.update(ref for ref in refs if ref in protected)
            inputs = frozen["inputs"] if frozen is not None else None
            if inputs is not None:
                frozen_refs = inputs.get("refs", {}).get("authority")
                if type(frozen_refs) is not dict or any(type(frozen_refs.get(ref)) is not str for ref in protected):
                    return None
                expected_refs = {ref: frozen_refs[ref] for ref in protected}
                if any(ref in synced and synced[ref] != expected_refs[ref] for ref in protected):
                    return None
                plan_id = inputs.get("plan", {}).get("id")
                if type(plan_id) is not str:
                    return None
            else:
                expected_refs = {}
                for ref in protected:
                    if ref in synced:
                        expected_refs[ref] = synced[ref]
                    elif ref in touched:
                        return None
                plan_id = None
            observed = {ref: gitops.ref_value(self.authority, ref) for ref in protected}
            if any(observed[ref] != value for ref, value in expected_refs.items()):
                return None
            marks = ",".join("?" * len(protected))
            promotions = connection.execute(
                f"SELECT * FROM promotions WHERE (repository = ? AND target IN ({marks})) OR plan_id = ?",
                (authority, *protected, plan_id),
            ).fetchall()
            for promotion_row in promotions:
                on_target = promotion_row["repository"] == authority and promotion_row["target"] in protected
                if on_target and promotion_row["state"] in ("intent", "ambiguous"):
                    return None
                if promotion_row["plan_id"] != plan_id and not (
                        on_target and promotion_row["created"] >= window["opened"]):
                    continue
                if promotion_row["state"] == "not-applied":
                    continue
                if (promotion_row["state"] == "landed" and promotion_row["created"] < window["opened"]
                        and expected_refs.get(promotion_row["target"]) == promotion_row["new"]):
                    continue
                return None
            return {"resolution": "not-applied", "basis": "no-write-in-journal-promotions-audit-or-refs",
                    "target": window["target"], "observedRefs": observed,
                    "inputsFrozen": frozen is not None,
                    "mode": inputs.get("mode") if inputs is not None else None,
                    "inputDigest": frozen["digest"] if frozen is not None else None,
                    "evidenceRef": evidence_ref}
        except Exception:
            return None

    def _classify_trunk_window(self, window, inputs, promotions, local_head, input_digest, evidence_ref):
        """Accept only the same release operation's verified one-target landing."""
        try:
            from . import promotion as promotion_owner, trunk_candidates, trunk_proof

            authority = str(self.authority)
            trust = verifier.current_trust(self.context.store.connection, authority)
            policy_snapshot = inputs["policy"]
            if (trust is None or trust["digest"] != policy_snapshot["digest"]
                    or hashlib.sha256(policy_snapshot["source"].encode("utf-8")).hexdigest() != trust["digest"]):
                return None
            policy = verifier.trusted_policy(self.context, trust["digest"])
            managed = policy_module.managed_topology(policy)
            target = f"refs/heads/{managed.target}" if managed is not None else None
            if (managed is None or policy != policy_snapshot["canonical"]
                    or window["authority"] != authority or window["target"] != target
                    or inputs.get("authority") != authority or inputs.get("target") != target
                    or inputs.get("refs", {}).get("target") != target):
                return None
            plan_snapshot = inputs["plan"]
            plan_id = plan_snapshot["id"]
            plan_row = self.context.store.connection.execute(
                "SELECT * FROM plans WHERE id=?", (plan_id,),
            ).fetchone()
            batch = self.context.store.connection.execute(
                "SELECT * FROM batches WHERE name=?", (plan_row["batch"],),
            ).fetchone() if plan_row is not None else None
            if (plan_row is None or batch is None or batch["authority"] != authority
                    or batch["policy_digest"] != trust["digest"]
                    or json.loads(batch["policy"]) != policy
                    or plan_row["authority"] != authority or plan_row["target"] != target
                    or plan_row["gate"] != "release"
                    or json.loads(plan_row["record"]) != plan_snapshot["record"]
                    or json.loads(plan_row["policy"]) != plan_snapshot["policy"]
                    or json.loads(plan_row["candidate"]) != inputs["candidate"]):
                return None
            model, candidate, stored_policy, _ = verifier.validate_stored_plan(
                plan_row, self.context.store.connection,
            )
            binding = trunk_candidates.validate_plan_binding(
                self.context.store.connection, plan_row, model, candidate,
            )
            if binding is None or stored_policy != policy:
                return None
            trunk_inputs, output = binding["inputs"], binding["output"]
            trunk = inputs["trunk"]
            current_approvals = [{
                "approval_id": row["id"], "candidate_id": row["candidate_id"],
                "by": row["by_identity"], "review": row["review"],
                "granted_at": row["granted_at"], "expires_at": row["expires_at"],
                "revoked_at": row["revoked_at"], "record": json.loads(row["record"]),
            } for row in self.context.store.connection.execute(
                "SELECT * FROM approvals WHERE plan_id=? ORDER BY id", (plan_id,),
            ).fetchall()]
            if (trunk.get("window_id") != window["id"]
                    or trunk.get("window_id") != trunk_inputs.window_id
                    or trunk.get("input_id") != trunk_inputs.id
                    or trunk.get("input_digest") != trunk_inputs.id.split(":", 1)[1]
                    or trunk.get("candidate_id") != output.id
                    or trunk.get("candidate_digest") != output.id.split(":", 1)[1]
                    or trunk.get("candidate_ref") != output.candidate_ref
                    or trunk.get("no_op") != output.no_op
                    or trunk_inputs.authority != authority or trunk_inputs.target != target
                    or trunk_inputs.batch != plan_row["batch"]
                    or trunk_inputs.base != candidate.get("base")
                    or candidate.get("authority") != authority
                    or candidate.get("target") != target
                    or inputs.get("approvals") != current_approvals):
                return None
            branch = managed.target
            base = candidate.get("base")
            commit = candidate.get("commit")
            authority_refs = inputs.get("refs", {}).get("authority")
            if authority_refs != {target: base}:
                return None
            if output.no_op:
                return self._classify_trunk_noop_window(
                    window, inputs, plan_row, model, candidate, trunk_inputs, output,
                    policy, promotions, local_head, input_digest, evidence_ref,
                )
            if (local_head != commit or gitops.ref_value(self.authority, target) != commit
                    or len(promotions) != 1):
                return None
            landed = promotions[0]
            if (landed["state"] != "landed" or landed["authority"] != authority
                    or landed["repository"] != authority or landed["target"] != target
                    or landed["batch"] != plan_row["batch"] or landed["gate"] != "release"
                    or landed["plan_id"] != plan_id or landed["candidate_id"] != candidate["id"]
                    or landed["old"] != base or landed["new"] != commit
                    or landed["observed"] != commit or landed["tree"] != candidate.get("tree")
                    or json.loads(landed["parents"]) != candidate.get("parents")):
                return None
            from .contracts import ApprovalOnlyPromotion, Promotion
            stored_record = json.loads(landed["record"])
            if stored_record.get("kind") == "promotion":
                typed_record = Promotion(
                    stored_record["plan_id"], stored_record["receipt_id"],
                    tuple(stored_record["approvals"]), stored_record["target"],
                    stored_record["old"], stored_record["new"], stored_record["tree"],
                    tuple(stored_record["parents"]), stored_record["landed_at"],
                )
            elif stored_record.get("kind") == "approval-only-promotion":
                typed_record = ApprovalOnlyPromotion(
                    stored_record["plan_id"], stored_record["approval_authorization_id"],
                    tuple(stored_record["approvals"]), stored_record["target"],
                    stored_record["old"], stored_record["new"], stored_record["tree"],
                    tuple(stored_record["parents"]), stored_record["landed_at"],
                )
            else:
                return None
            if (stored_record != typed_record.to_dict()
                    or typed_record.plan_id != plan_id or typed_record.target != target
                    or typed_record.old != base or typed_record.new != commit
                    or typed_record.tree != candidate.get("tree")
                    or list(typed_record.parents) != candidate.get("parents")
                    or list(typed_record.approvals) != json.loads(landed["approvals"])):
                return None
            if (isinstance(typed_record, Promotion)
                    and (landed["proof_kind"] != "ci-receipt"
                         or typed_record.receipt_id != landed["receipt_id"]
                         or landed["proof_id"] != landed["receipt_id"])
                    or isinstance(typed_record, ApprovalOnlyPromotion)
                    and (landed["proof_kind"] != "approval-authorization"
                         or typed_record.approval_authorization_id != landed["proof_id"])):
                return None

            if policy["authority"]["mode"] == "local-bare":
                if (inputs.get("mode") != "promote" or trunk_inputs.window_id != window["id"]
                        or inputs.get("refs", {}).get("upstream") != {}):
                    return None
                unrelated = self.context.store.connection.execute(
                    "SELECT 1 FROM authority_journal WHERE operation='trunk-provider'",
                ).fetchall()
                for row in unrelated:
                    details = json.loads(row[0])
                    if details.get("operationId") == window["operation_id"]:
                        return None
            elif policy["authority"]["mode"] == "mirror":
                if inputs.get("mode") != "publish":
                    return None
                frozen_upstream = inputs.get("refs", {}).get("upstream")
                if frozen_upstream != {branch: base}:
                    return None
                journals = self.context.store.connection.execute(
                    "SELECT id,state,details FROM authority_journal WHERE operation='trunk-provider' ORDER BY created,id",
                ).fetchall()
                same_operation = []
                for journal in journals:
                    details = json.loads(journal["details"])
                    if details.get("operationId") == window["operation_id"]:
                        same_operation.append((journal, details))
                if len(same_operation) != 1:
                    return None
                journal, details = same_operation[0]
                expected_proof = promotion_owner._trunk_proof_bytes(
                    plan_row=plan_row, candidate=candidate,
                    inputs=trunk_inputs, output=output,
                    promotion_id=landed["id"], operation_id=window["operation_id"],
                    proof_kind=landed["proof_kind"], proof_id=landed["proof_id"],
                )
                proof_bytes = bytes.fromhex(details["proofBytes"])
                proof = trunk_proof.parse_landing_proof(proof_bytes)
                if (journal["state"] != "complete"
                        or not upstream._trunk_provider_validate_journal_detail(details, authority, target)
                        or details.get("authority") != authority or details.get("targetRef") != target
                        or details.get("expectedProviderOld") != base or details.get("candidate") != commit
                        or details.get("providerState") != "landed"
                        or details.get("providerObserved") != commit
                        or details.get("providerReadback") != "exact-candidate"
                        or proof_bytes != expected_proof
                        or hashlib.sha256(proof_bytes).hexdigest() != details.get("proofSha256")
                        or proof.get("operationId") != window["operation_id"]
                        or proof.get("windowId") != window["id"]
                        or proof.get("promotionId") != landed["id"]
                        or promotion_owner._trunk_provider_journal_evidence(self.context, landed) != "landed"):
                    return None
                observed = upstream.heads(self.context.root, policy)
                if observed != {branch: commit}:
                    return None
            else:
                return None
            return {
                "resolution": "landed", "basis": "same-operation-trunk-promotion-and-provider-proof",
                "target": target, "observed": commit, "promotionId": landed["id"],
                "inputDigest": input_digest, "evidenceRef": evidence_ref,
                **({"providerJournalId": journal["id"], "upstreamHead": commit}
                   if policy["authority"]["mode"] == "mirror" else {}),
            }
        except Exception:
            return None

    def _classify_trunk_noop_window(self, window, inputs, plan_row, model, candidate,
                                    trunk_inputs, output, policy, promotions, local_head,
                                    input_digest, evidence_ref):
        """Require a same-operation durable gate proof for the frozen no-op."""
        try:
            from . import service_artifacts, service_authority
            if (promotions or not output.no_op or candidate.get("commit") != candidate.get("base")
                    or local_head != candidate.get("base")
                    or gitops.ref_value(self.authority, window["target"]) != candidate.get("base")):
                return None
            try:
                provenance.assert_unparked(
                    self.context.store, str(self.authority), window["target"],
                )
            except provenance.ProvenanceError:
                return None
            branch = window["target"].removeprefix("refs/heads/")
            if policy["authority"]["mode"] == "mirror":
                if (inputs.get("mode") != "publish"
                        or inputs.get("refs", {}).get("upstream") != {branch: candidate.get("base")}
                        or upstream.heads(self.context.root, policy) != {branch: candidate.get("base")}):
                    return None
            elif policy["authority"]["mode"] == "local-bare":
                if (inputs.get("mode") != "promote"
                        or inputs.get("refs", {}).get("upstream") != {}):
                    return None
            else:
                return None

            # The no-op gate proof is appended only after gate validation and
            # before window close. The operation row binds it to the accepted
            # release request even if a crash prevented a terminal response.
            operation = self.context.store.connection.execute(
                "SELECT method,principal_id,request_digest,request_json,state,terminal_json FROM operations WHERE id=?",
                (window["operation_id"],),
            ).fetchone()
            if (operation is None or operation["method"] != "release.execute"
                    or operation["principal_id"] != self.authority_context.principal_id):
                return None
            request = json.loads(operation["request_json"])
            request_args = request.get("arguments")
            if (type(request_args) is not dict
                    or request_args.get("trunkBatch") != plan_row["batch"]
                    or request_args.get("releaseMode", "promote") != inputs.get("mode")):
                return None
            operation_digest = hashlib.sha256(json.dumps(
                {"method": request.get("method"), "arguments": request_args,
                 "expected": request.get("expected")},
                sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False,
            ).encode("ascii")).hexdigest()
            expected_fence = service_authority.fence(self, Request(
                "authority.fence.get", {"trunkBatch": plan_row["batch"]},
            ))
            if (operation_digest != operation["request_digest"] or not expected_fence.ok
                    or request.get("expected") != expected_fence.data
                    or request.get("expected", {}).get("targetRef") != window["target"]
                    or request.get("expected", {}).get("expectedLocalTargetObjectId") != candidate.get("base")):
                return None
            service_request_digest = hashlib.sha256(json.dumps(
                {"arguments": request_args, "expected": request["expected"],
                 "principalId": operation["principal_id"]},
                sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False,
            ).encode("ascii")).hexdigest()
            digest_input = {
                "authority": str(self.authority), "target": window["target"],
                "mode": inputs["mode"], "batch": plan_row["batch"],
                "seconds": request_args.get("leaseSeconds", 600),
                "serviceFenceDigest": hashlib.sha256(json.dumps(
                    request["expected"], sort_keys=True, separators=(",", ":"), allow_nan=False,
                ).encode("ascii")).hexdigest(),
                "serviceRequestDigest": service_request_digest,
            }
            expected_window_digest = hashlib.sha256(json.dumps(
                digest_input, sort_keys=True, separators=(",", ":"),
            ).encode("utf-8")).hexdigest()
            if expected_window_digest != window["request_digest"]:
                return None
            evidence_rows = self.context.store.connection.execute(
                "SELECT id,correlation_id,operation_id,record,created FROM audit_events "
                "WHERE operation_id=? AND event='check-evidence' ORDER BY created,id",
                (window["operation_id"],),
            ).fetchall()
            matching = []
            for row in evidence_rows:
                record = json.loads(row["record"])
                if (type(record.get("evidenceId")) is str
                        and record["evidenceId"].startswith("trunk-noop:v1:")):
                    matching.append((row, record))
            if len(matching) != 1:
                return None
            event_row, proof = matching[0]
            refs = proof.get("resourceRefs")
            base_refs = [
                "release-window:" + window["id"], "batch:" + plan_row["batch"],
                plan_row["id"], candidate["id"], trunk_inputs.id, output.id,
            ]
            if (type(refs) is not list or len(refs) < len(base_refs) + 1
                    or refs[:len(base_refs)] != base_refs or proof.get("outcome") != "passed"
                    or event_row["correlation_id"] != window["correlation_id"]
                    or proof.get("operationId") != window["operation_id"]
                    or proof.get("correlationId") != window["correlation_id"]
                    or proof.get("method") != "release.execute"):
                return None
            try:
                event_created = event_row["created"]
                timestamp_text = proof["timestamp"]
                event_timestamp = datetime.fromisoformat(
                    timestamp_text[:-1] + "+00:00" if timestamp_text.endswith("Z") else timestamp_text,
                ).timestamp()
                frozen_at = release_windows.frozen_inputs(
                    self.context.store, window["id"],
                )["frozen"]
                bounds = (event_created, event_timestamp, window["opened"], frozen_at, self.context.store.clock())
                if (any(type(value) not in (int, float) or not math.isfinite(value) for value in bounds)
                        or event_created < max(window["opened"], frozen_at)
                        or event_timestamp < max(window["opened"], frozen_at)
                        or event_created > self.context.store.clock()
                        or event_timestamp > self.context.store.clock()):
                    return None
            except (KeyError, TypeError, ValueError, OverflowError):
                return None

            gate_id = refs[len(base_refs)]
            approval_refs = refs[len(base_refs) + 1:]
            if len(set(refs)) != len(refs):
                return None
            digest_body = json.dumps(
                {"resourceRefs": refs, "outcome": "passed"},
                sort_keys=True, separators=(",", ":"), allow_nan=False,
            ).encode("utf-8")
            if proof.get("evidenceId") != "trunk-noop:v1:" + hashlib.sha256(digest_body).hexdigest():
                return None

            if type(gate_id) is str and gate_id.startswith("receipt:"):
                receipt_id = gate_id
                status, checked = promotion.assess(self.context, receipt_id, target=window["target"])
                if (status != "valid" or checked.get("plan_id") != plan_row["id"]
                        or checked.get("candidate_id") != candidate.get("id")
                        or checked.get("target") != window["target"]
                        or checked.get("base") != candidate.get("base")
                        or checked.get("policy_digest") != inputs["policy"]["digest"]
                        or checked.get("outcome") != "passed"
                        or len(checked.get("consumed_approvals", [])) < promotion.required_approvals(plan_row)
                        ):
                    return None
                selected = promotion._trunk_ci_approval_rows(
                    self.context.store.connection, plan_row,
                    promotion.required_approvals(plan_row), self.context.store.clock(),
                )
                expected_approval_refs = sorted({row["id"] for row in selected} | {
                    item["id"] for item in checked.get("consumed_approvals", [])
                })
                if expected_approval_refs != approval_refs:
                    return None
                receipt = checked.get("receipt")
                gate_time = receipt.get("issued_at") if type(receipt) is dict else None
                gate = {"kind": "ci-receipt", "receiptId": receipt_id}
            elif type(gate_id) is str and gate_id.startswith("approval-authorization:"):
                auth_id = gate_id
                auth_rows = self.context.store.connection.execute(
                    "SELECT * FROM approval_authorizations WHERE id=? AND plan_id=? AND candidate_id=? "
                    "AND target=? AND base=? AND commit_sha=? AND policy_digest=? ORDER BY created",
                    (auth_id, plan_row["id"], candidate["id"], window["target"],
                     candidate["base"], candidate["commit"], inputs["policy"]["digest"]),
                ).fetchall()
                if len(auth_rows) != 1:
                    return None
                auth = auth_rows[0]
                from .contracts import ApprovalAuthorization
                stored_auth = json.loads(auth["record"])
                auth_fields = {
                    key: value for key, value in stored_auth.items()
                    if key not in {"schema", "kind", "id"}
                }
                auth_fields["approvals"] = tuple(
                    tuple(item) if type(item) is list else item
                    for item in auth_fields.get("approvals", ())
                )
                typed_auth = ApprovalAuthorization(**auth_fields)
                if (stored_auth != typed_auth.to_dict()
                        or auth["id"] != typed_auth.id
                        or json.loads(auth["approvals"]) != [item[0] for item in typed_auth.approvals]
                        or approval_refs != sorted(item[0] for item in typed_auth.approvals)
                        or typed_auth.required != promotion.required_approvals(plan_row)
                        or proof.get("evidenceId") != "trunk-noop:v1:" + hashlib.sha256(digest_body).hexdigest()):
                    return None
                gate_time = typed_auth.intent_at
                gate = {"kind": "approval-authorization", "authorizationId": auth["id"]}
            else:
                return None
            if (type(gate_time) not in (int, float) or not math.isfinite(gate_time)
                    or event_created < gate_time or event_timestamp < gate_time):
                return None

            # If the operation reached a successful terminal response, retain
            # the full owner artifact as a corroborating result. Recovery after
            # an interrupted terminal write relies on the audit proof above.
            if operation["state"] == "succeeded":
                terminal = json.loads(operation["terminal_json"] or "null")
                data = terminal.get("data") if type(terminal) is dict else None
                artifact_ref = data.get("resultArtifact") if type(data) is dict else None
                if (terminal.get("ok") is not True or type(artifact_ref) is not dict
                        or data.get("state") != "no-op" or data.get("batch") != plan_row["batch"]
                        or data.get("planId") != plan_row["id"]
                        or data.get("releaseWindowId") != window["id"]
                        or data.get("inputDigest") != input_digest):
                    return None
                cursor, content = None, bytearray()
                while True:
                    page = service_artifacts.read_service_result_page(
                        self, artifact_ref, resource_id=window["operation_id"],
                        kind="release.result", cursor=cursor,
                    )
                    if page.offset != len(content):
                        return None
                    content.extend(base64.b64decode(page.content_base64, validate=True))
                    cursor = page.next_cursor
                    if cursor is None:
                        break
                if len(content) != page.reference.byte_length or hashlib.sha256(content).hexdigest() != page.reference.digest:
                    return None
                envelope = json.loads(content)
                payload = envelope.get("payload") if type(envelope) is dict else None
                result = payload.get("result") if type(payload) is dict else None
                if (type(payload) is not dict or payload.get("operationId") != window["operation_id"]
                        or payload.get("method") != "release.execute" or payload.get("status") != "ok"
                        or type(result) is not dict or result.get("state") != "no-op"
                        or result.get("no_op") is not True or result.get("written") is not False
                        or result.get("plan_id") != plan_row["id"]
                        or result.get("commit") != candidate.get("base")
                        or result.get("release_inputs", {}).get("digest") != input_digest):
                    return None
            return {
                "resolution": "landed", "basis": "same-operation-durable-trunk-noop-gate-proof",
                "target": window["target"], "observed": candidate["base"], "noOp": True,
                "trunkCandidateId": output.id, "inputDigest": input_digest,
                "evidenceRef": evidence_ref, "gateProof": gate,
            }
        except Exception:
            return None

    def _classify_publish_window(self, window, inputs, candidate, local_head, input_digest, evidence_ref):
        """Classify the logical publish outcome using the audit, journal and current refs."""
        try:
            connection = self.context.store.connection
            authority = str(self.authority)
            trust = verifier.current_trust(connection, authority)
            if trust is None or trust["digest"] != inputs["policy"]["digest"]:
                return None
            policy = upstream.governing(self.context, self.authority, trusted_only=True)
            if policy != inputs["policy"]["canonical"]:
                return None
            release_branch, staging_branch = upstream.branches(policy)
            release_ref, staging_ref = f"refs/heads/{release_branch}", f"refs/heads/{staging_branch}"
            if window["target"] != release_ref or candidate != local_head:
                return None
            local_staging = gitops.ref_value(self.authority, staging_ref)
            frozen_refs = inputs.get("refs", {}).get("upstream", {})
            pre = {release_branch: frozen_refs.get(release_branch), staging_branch: frozen_refs.get(staging_branch)}
            if not all(type(value) is str and len(value) in (40, 64) for value in pre.values()):
                return None
            observed_tuple = upstream.heads(self.authority, policy)
            observed = {release_branch: observed_tuple[0], staging_branch: observed_tuple[1]}
            publish_staging = bool(policy["authority"].get("publish_staging", False))
            post = {release_branch: candidate, staging_branch: candidate if publish_staging else pre[staging_branch]}
            local_pre_staging = inputs.get("refs", {}).get("authority", {}).get(staging_ref)
            local_post_staging = candidate if publish_staging else local_pre_staging
            if type(local_pre_staging) is not str:
                return None
            journal_rows = connection.execute(
                "SELECT id, state, details FROM authority_journal WHERE operation = 'publish' ORDER BY created",
            ).fetchall()
            matching = []
            for row in journal_rows:
                details = json.loads(row["details"])
                same_subject = details.get("authority") == authority and details.get("commit") == candidate
                same_operation = details.get("operationId") == window["operation_id"]
                same_correlation = details.get("correlationId") == window["correlation_id"]
                if same_subject or same_operation or same_correlation:
                    if not (same_subject and same_operation and same_correlation):
                        return None
                    matching.append((row, details))
            if len(matching) > 1:
                return None
            if not matching and observed == pre and local_staging == local_pre_staging:
                # The immutable window intent binds the original audited operation.
                # upstream.run commits a git/push event before starting Git.
                push_events = connection.execute(
                    "SELECT record FROM audit_events WHERE operation_id = ? AND event = 'git'",
                    (window["operation_id"],),
                ).fetchall()
                if any(json.loads(event["record"]).get("operation") == "push" for event in push_events):
                    return None
                return {"resolution": "not-published", "basis": "no-publish-intent-or-push-dispatch",
                        "target": window["target"], "localHead": local_head,
                        "upstreamHeads": observed, "inputDigest": input_digest, "evidenceRef": evidence_ref}
            if not matching:
                return None
            row, details = matching[0]
            expected_refspecs = [f"{candidate}:refs/heads/{release_branch}"]
            if publish_staging:
                expected_refspecs.append(f"{candidate}:refs/heads/{staging_branch}")
            if (details.get("upstream") != upstream.redact(policy["authority"]["upstream"])
                    or details.get("expected") != pre or details.get("publish_staging") is not publish_staging
                    or details.get("refspecs") != expected_refspecs):
                return None
            if (row["state"] in {"intent", "ambiguous", "complete"} and observed == post and post != pre
                    and local_staging == local_post_staging):
                # The classification is scoped to the observed publication postcondition.
                return {"resolution": "published", "basis": "observed-publication-postcondition",
                        "journalId": row["id"], "journalState": row["state"],
                        "target": window["target"], "localHead": local_head, "upstreamHeads": observed,
                        "inputDigest": input_digest, "evidenceRef": evidence_ref}
            # A dispatched push can have applied and then been externally reverted.
            # Nonzero status plus pre-heads cannot establish historical nonpublication.
        except Exception:
            return None
        return None

    def accept_operation(self, request: Request) -> Response:
        """Durably accept a supported mutation without starting its owner."""
        try:
            request, _, _ = snapshot_request(request)
        except InvalidOperation as exc:
            return _failure("invalid_request", str(exc))
        invalid = self._validate_request(request)
        if invalid:
            return _failure("invalid_request", invalid)
        if request.method not in {"policy.trust", "provenance.baseline.set", "history.accept_out_of_band", "approval.create", "approval.revoke", "test_weakening.approve", "test_weakening.revoke", "candidate.stage", "release.enqueue", "release.advance", "release.execute", "promotion.promote", "recovery.reconcile", "recovery.resolve", "plan.create", "run.start", "run.cancel", "authority.sync", "authority.publish", "authority.discard"}:
            return _failure("unsupported", f"method {request.method!r} is not implemented")
        authority_result, denial = self._authorize(request.method, request)
        if denial:
            try:
                operation_id = self._record_denied(request.method, request)
            except audit.AuditFailure as exc:
                return Response(False, error=ServiceError.create("parked_conflict", resource_ref=exc.operation_id))
            return Response(False, error=ServiceError.create(denial.code, resource_ref=operation_id))
        # Shape and trusted-context validation must still hold on a retry. The
        # current ref fence runs only for a key that has not been accepted.
        validator = {
            "provenance.baseline.set": self._validate_baseline_request,
            "policy.trust": self._validate_trust_request,
            "history.accept_out_of_band": self._validate_out_of_band_request,
            "approval.create": self._validate_approval_request,
            "approval.revoke": self._validate_approval_request,
            "test_weakening.approve": self._validate_weakening_request,
            "test_weakening.revoke": self._validate_weakening_request,
            "candidate.stage": self._validate_candidate_stage_request,
            "release.enqueue": self._validate_release_enqueue_request,
            "release.advance": self._validate_release_advance_request,
            "release.execute": lambda value, **kwargs: self._validate_release_execute_request(value, **kwargs),
            "plan.create": lambda value, **kwargs: self._validate_quality_request("plan.create", value, **kwargs),
            "run.start": lambda value, **kwargs: self._validate_quality_request("run.start", value, **kwargs),
            "run.cancel": lambda value, **kwargs: self._validate_quality_request("run.cancel", value, **kwargs),
            "authority.sync": lambda value, **kwargs: self._validate_authority_request(value, **kwargs),
            "authority.publish": lambda value, **kwargs: self._validate_authority_request(value, **kwargs),
            "authority.discard": lambda value, **kwargs: self._validate_authority_request(value, **kwargs),
            "promotion.promote": lambda value, **kwargs: self._validate_promotion_request(value, **kwargs),
            "recovery.reconcile": lambda value, **kwargs: self._validate_recovery_request(value, **kwargs),
            "recovery.resolve": lambda value, **kwargs: self._validate_recovery_request(value, **kwargs),
        }[request.method]
        shape_error = validator(request, check_head=False, require_key=True)
        if shape_error is not None:
            return shape_error
        try:
            evaluation = self._audit_evaluation(request.method, request)
            operation_id, validation_error = self.operations.accept(
                request,
                validate_new=lambda: validator(request, require_key=True),
                authority_evaluation=evaluation,
                acceptance_hook=lambda connection, detached, opid, created: self._queue_acceptance(
                    connection, detached, opid, created,
                ) if detached.method in {"candidate.stage", "release.enqueue"} else None,
            )
            if operation_id is None and validation_error is not None:
                return validation_error
        except staging_queue.QueueRefusal as exc:
            return _failure(exc.code, details=exc.details)
        except IdempotencyConflict:
            return _failure("idempotency_conflict", "idempotency key is already bound to another request")
        except InvalidOperation as exc:
            return _failure("invalid_request", str(exc))
        except Exception:
            return _failure("parked_conflict")
        try:
            handle = self.operations.get(operation_id)
        except Exception:
            return _failure("parked_conflict", resource_ref=operation_id)
        if handle is None:
            return _failure("parked_conflict", resource_ref=operation_id)
        return Response(True, {"operation": handle})

    def _validate_promotion_request(self, request, *, check_head=True, require_key=False):
        from . import service_promotion
        return service_promotion.validate(
            self, request, check_fence=check_head, require_key=require_key,
        )

    def _validate_recovery_request(self, request, *, check_head=True, require_key=False):
        from . import service_recovery
        return service_recovery.validate(
            self, request, check_fence=check_head, require_key=require_key,
        )

    def _validate_quality_request(self, method, request, *, check_head=True, require_key=False):
        from . import service_quality
        validators = {
            "plan.create": service_quality.validate_plan_request,
            "run.start": service_quality.validate_run_start,
            "run.cancel": service_quality.validate_run_cancel,
        }
        return validators[method](self, request, check_fence=check_head, require_key=require_key)

    def _validate_authority_request(self, request, *, check_head=True, require_key=False):
        from . import service_authority
        return service_authority.validate(self, request, check_fence=check_head, require_key=require_key)

    def _record_denied(self, method, request=None):
        context = self.authority_context
        evaluation = self._audit_evaluation(method, request)
        if evaluation is None:
            raise audit.AuditFailure("denied operation has no protected-operation evaluation")
        operation_id = "denied_" + secrets.token_hex(16)
        audit_context = audit.AuditContext(
            "corr_" + operation_id[7:], operation_id, method,
            context.principal_id, context.mode.deployment_mode,
            context.mode.generation, context.mode.digest, (evaluation,),
            authority_decision="denied",
        )
        audit.append(self.context.store, audit_context, "intent")
        audit.append(self.context.store, audit_context, "outcome", outcome="denied")
        return operation_id

    def _queue_acceptance(self, connection, request, operation_id, created):
        if self.authority is None:
            raise ValueError("stage queue requires an authority bound to the service")
        authority = str(self.authority)
        assignment = None
        if request.method == "release.enqueue":
            assignment = request.arguments["assignmentId"]
            task = connection.execute(
                "SELECT name, lane, owner FROM tasks WHERE batch = ? AND name = ?",
                (request.arguments["batch"], assignment),
            ).fetchone()
            if task is None or task["lane"] != request.arguments["laneId"] or task["owner"] != self.authority_context.principal_id:
                raise staging_queue.QueueRefusal(details={"reason": "assignment_not_owned_by_authenticated_worker"})
        return staging_queue.acceptance_metadata(
            self.context.store, connection, request, operation_id, created, authority,
            mode_generation=self.authority_context.mode.generation,
            mode_configuration_digest=self.authority_context.mode.digest,
            queue_only=request.method == "release.enqueue",
            requester=self.authority_context.principal_id, assignment=assignment,
        )

    def _validate_candidate_stage_request(self, request, *, check_head=True, require_key=False):
        if require_key and request.idempotency_key is None:
            return _failure("invalid_request")
        allowed = {"batch", "laneIds", "resolution", "review", "allowUnprotected", "owner", "leaseSeconds"}
        if set(request.arguments) - allowed or not {"batch", "laneIds"}.issubset(request.arguments) or set(request.expected) != {"resourceVersion", "expectedRef", "expectedObjectId"}:
            return _failure("invalid_request")
        batch, lanes = request.arguments["batch"], request.arguments["laneIds"]
        if (type(batch) is not str or not batch or type(lanes) is not list or not lanes
                or any(type(lane) is not str or not lane for lane in lanes) or len(set(lanes)) != len(lanes)):
            return _failure("invalid_request")
        if "resolution" in request.arguments and (type(request.arguments["resolution"]) is not str or not request.arguments["resolution"].strip()):
            return _failure("invalid_request")
        if "review" in request.arguments and (type(request.arguments["review"]) is not str or not request.arguments["review"].strip()):
            return _failure("invalid_request")
        if "review" in request.arguments and "resolution" not in request.arguments:
            return _failure("invalid_request")
        if "allowUnprotected" in request.arguments and type(request.arguments["allowUnprotected"]) is not bool:
            return _failure("invalid_request")
        owner = request.arguments.get("owner")
        if "owner" in request.arguments and (type(owner) is not str or not owner.strip() or len(owner) > 128):
            return _failure("invalid_request")
        seconds = request.arguments.get("leaseSeconds", 600)
        if type(seconds) is not int or not 1 <= seconds <= 86400:
            return _failure("invalid_request")
        row = self.context.store.connection.execute("SELECT * FROM batches WHERE name = ?", (batch,)).fetchone()
        if row is None or self.authority is None or row["authority"] != str(self.authority):
            return _failure("invalid_request")
        managed_batch = self._managed_queue_batch(row)
        if managed_batch is None:
            return _failure("invalid_request", details={"reason": "stored_batch_policy_invalid"})
        if managed_batch:
            return _failure("unsupported", details={"reason": "managed_trunk_stage_requires_candidate_workflow"})
        target = f"refs/heads/{row['staging']}"
        if row["staging"] == row["release"] or any(
            self.context.store.connection.execute("SELECT 1 FROM lanes WHERE batch = ? AND name = ?", (batch, lane)).fetchone() is None
            for lane in lanes
        ):
            return _failure("invalid_request")
        version = request.expected["resourceVersion"]
        if type(version) is not int or version < 0 or request.expected["expectedRef"] != target:
            return _failure("invalid_request")
        if check_head and not staging_queue.validate_expected(self.context.store, str(self.authority), target, request.expected):
            return _failure("stale_candidate")
        return None

    def _validate_release_enqueue_request(self, request, *, check_head=True, require_key=False):
        if require_key and request.idempotency_key is None:
            return _failure("invalid_request")
        if set(request.arguments) != {"batch", "laneId", "assignmentId"} or set(request.expected) != {"resourceVersion", "expectedRef", "expectedObjectId"}:
            return _failure("invalid_request")
        batch, lane, assignment = request.arguments["batch"], request.arguments["laneId"], request.arguments["assignmentId"]
        if any(type(value) is not str or not value for value in (batch, lane, assignment)):
            return _failure("invalid_request")
        row = self.context.store.connection.execute("SELECT * FROM batches WHERE name = ?", (batch,)).fetchone()
        if row is not None and self.authority is not None and row["authority"] == str(self.authority):
            managed_batch = self._managed_queue_batch(row)
            if managed_batch is None:
                return _failure("invalid_request", details={"reason": "stored_batch_policy_invalid"})
            if managed_batch:
                return _failure("unsupported", details={"reason": "managed_trunk_enqueue_requires_window_workflow"})
        task = self.context.store.connection.execute("SELECT * FROM tasks WHERE batch = ? AND name = ?", (batch, assignment)).fetchone()
        if row is None or task is None or self.authority is None or row["authority"] != str(self.authority) or task["lane"] != lane or task["owner"] != self.authority_context.principal_id:
            return _failure("policy_denied", details={"reason": "assignment_not_owned_by_authenticated_worker"})
        target = f"refs/heads/{row['staging']}"
        version = request.expected["resourceVersion"]
        if type(version) is not int or version < 0 or request.expected["expectedRef"] != target:
            return _failure("invalid_request")
        if check_head and not staging_queue.validate_expected(self.context.store, str(self.authority), target, request.expected):
            return _failure("stale_candidate")
        return None

    @staticmethod
    def _managed_queue_batch(row):
        """Return true only for the explicit managed selector in stored policy."""
        try:
            managed = policy_module.managed_topology(json.loads(row["policy"]))
        except (TypeError, ValueError, policy_module.PolicyError):
            return None
        return managed is not None

    def _validate_release_advance_request(self, request, *, check_head=True, require_key=False):
        if require_key and request.idempotency_key is None:
            return _failure("invalid_request")
        if set(request.arguments) != {"windowId", "operationId", "expectedRef", "expectedHead", "expectedVersion"}:
            return _failure("invalid_request")
        if set(request.expected) != {"resourceVersion", "expectedRef", "expectedObjectId"}:
            return _failure("invalid_request")
        args, expected = request.arguments, request.expected
        if (type(args["windowId"]) is not str or not args["windowId"]
                or type(args["operationId"]) is not str or not args["operationId"]
                or type(args["expectedRef"]) is not str or not args["expectedRef"]
                or type(args["expectedHead"]) is not str or len(args["expectedHead"]) not in (40, 64)
                or any(char not in "0123456789abcdef" for char in args["expectedHead"])
                or type(args["expectedVersion"]) is not int or args["expectedVersion"] < 0):
            return _failure("invalid_request")
        if (expected["expectedRef"] != args["expectedRef"]
                or expected["expectedObjectId"] != args["expectedHead"]
                or expected["resourceVersion"] != args["expectedVersion"]
                or type(expected["resourceVersion"]) is not int or expected["resourceVersion"] < 0):
            return _failure("invalid_request")
        if not check_head:
            return None
        try:
            head = gitops.ref_value(self.authority, expected["expectedRef"])
            baseline = provenance.get_active_baseline(self.context.store, str(self.authority), expected["expectedRef"])
            version = baseline["version"] if baseline else 0
            if head != expected["expectedObjectId"] or version != expected["resourceVersion"]:
                return _failure("stale_candidate")
        except (OSError, ValueError, TypeError):
            return _failure("stale_candidate")
        return None

    def _validate_release_execute_request(self, request, *, check_head=True, require_key=False):
        from . import service_release
        return service_release.validate(self, request, check_fence=check_head, require_key=require_key)

    def _advance_release(self, request):
        """Select and drain exactly the server's first-ready queued request."""
        from . import operations
        if self.authority is None:
            return _failure("unsupported")
        authority = str(self.authority)
        try:
            queued = staging_queue.queued_for_drain(self.context.store, authority)
            uncertain_parents = set()
            for pending in queued:
                link = staging_queue.drain_child_for_operation(self.context.store, pending["operationId"])
                child = self.context.store.connection.execute(
                    "SELECT * FROM operations WHERE id = ?", (link.get("operationId"),),
                ).fetchone() if link else None
                if child is not None and child["state"] in {"succeeded", "failed"}:
                    self._settle_drain_parent(pending["operationId"], child, link)
                elif link is not None and (child is None or child["state"] != "accepted"):
                    uncertain_parents.add(pending["operationId"])
                    self._mark_drain_uncertain(pending["operationId"], link,
                                               "reserved_child_missing" if child is None else "child_outcome_uncertain")
            requested_link = staging_queue.drain_child_for_operation(
                self.context.store, request.arguments["operationId"],
            )
            if requested_link is not None:
                if requested_link.get("releaseWindowId") != request.arguments["windowId"]:
                    return _failure("stale_candidate", details={"reason": "reserved_child_window_mismatch"})
                child = self.context.store.connection.execute(
                    "SELECT * FROM operations WHERE id = ?", (requested_link.get("operationId"),),
                ).fetchone()
                if child is not None and child["state"] in {"succeeded", "failed"}:
                    self._settle_drain_parent(request.arguments["operationId"], child, requested_link)
                    return self._drain_parent_response(request.arguments["operationId"], [])
                if child is not None and child["state"] in {"running", "parked"}:
                    self._mark_drain_uncertain(request.arguments["operationId"], requested_link,
                                               "child_outcome_uncertain")
                    return _failure("parked_conflict", resource_ref=child["id"],
                                    details={"reason": "child_outcome_uncertain", "childOperationId": child["id"]})
            queued = staging_queue.queued_for_drain(self.context.store, authority)
            ready = []
            holds = []
            for item in queued:
                if item["operationId"] in uncertain_parents:
                    holds.append({"operationId": item["operationId"], "reason": "child_outcome_uncertain"})
                    continue
                check = staging_queue.readiness(self.context.store, authority, item)
                if check.get("ready"):
                    ready.append((item, check))
                else:
                    holds.append({"operationId": item["operationId"], "reason": check.get("reason")})
                    if check.get("stale"):
                        self._hold_stale_parent(item["operationId"], check.get("reason", "readiness_changed"))
            if not ready:
                if request.arguments["operationId"] in uncertain_parents:
                    return _failure("parked_conflict", details={"reason": "child_outcome_uncertain"})
                return Response(True, {"advanced": False, "readiness": holds})
            item, selected = ready[0]
            args = request.arguments
            if (args["operationId"] != item["operationId"] or args["windowId"] != selected["windowId"]
                    or request.expected != {"resourceVersion": selected["resourceVersion"],
                                            "expectedRef": selected["target"],
                                            "expectedObjectId": selected["expectedHead"]}):
                return _failure("stale_candidate", details={
                    "reason": "selected_parent_or_current_fence_changed",
                    "selectedOperationId": item["operationId"], "selectedWindowId": selected["windowId"],
                    "target": selected["target"], "expectedHead": selected["expectedHead"],
                    "resourceVersion": selected["resourceVersion"], "readiness": holds,
                })
            self.context.hook("release-drain-selected", {
                "operationId": item["operationId"], "snapshotDigest": selected["snapshotDigest"],
                "expectedHead": selected["expectedHead"], "resourceVersion": selected["resourceVersion"],
            })
            child_link = staging_queue.drain_child_for_operation(self.context.store, item["operationId"])
            child_context = None
            if child_link is not None:
                child_id = child_link.get("operationId")
                child_row = self.context.store.connection.execute("SELECT * FROM operations WHERE id = ?", (child_id,)).fetchone()
                if child_row is None:
                    return _failure("parked_conflict", details={"reason": "reserved_child_missing"})
                if child_row["state"] in {"running", "parked"}:
                    self._mark_drain_uncertain(item["operationId"], child_link, "child_outcome_uncertain")
                    return _failure("parked_conflict", resource_ref=child_id,
                                    details={"reason": "child_outcome_uncertain", "childOperationId": child_id})
                if child_row["state"] in {"succeeded", "failed"}:
                    self._settle_drain_parent(item["operationId"], child_row, child_link)
                    return self._drain_parent_response(item["operationId"], holds)
                if (child_link.get("snapshotDigest") != selected["snapshotDigest"]
                        or child_link.get("readinessDigest") != selected["readinessDigest"]
                        or child_link.get("expectedHead") != selected["expectedHead"]
                        or child_link.get("resourceVersion") != selected["resourceVersion"]):
                    self._hold_stale_parent(item["operationId"], "reserved_child_readiness_fence_changed")
                    return _failure("stale_candidate", details={"reason": "reserved_child_readiness_fence_changed"})
                intent = staging_queue.drain_child_intent(
                    self.context.store, item["operationId"], child_row, child_link,
                )
                if (not intent or child_row["phase"] != "accepted"
                        or not self.operations._in_scope(child_row)
                        or intent.get("modeConfigurationDigest") != self.authority_context.mode.digest):
                    return _failure("parked_conflict", details={"reason": "reserved_child_identity_or_scope_changed"})
                child_context = self._audit_context_from_intent(child_row, intent)
            else:
                reserved = self._reserve_drain_child(item, selected, holds)
                if isinstance(reserved, Response):
                    return reserved
                child_id, child_context, child_link = reserved
            capability = staging_queue._issue_drain_capability(
                self.context.store, item["operationId"], child_id, selected["snapshotDigest"], selected["readinessDigest"],
                selected["target"], selected["expectedHead"], selected["resourceVersion"],
                self.authority_context.principal_id, child_context,
            )
            token = operations._release_drain.set(capability)
            try:
                child_response = self.execute_operation(child_id)
            finally:
                operations._release_drain.reset(token)
            handle = child_response.operation_handle
            if handle is None:
                handle_response = self.get_operation(child_id)
                handle = handle_response.data if handle_response.ok else None
            if handle is None or handle["state"] in {"running", "parked"}:
                if handle is not None:
                    self._mark_drain_uncertain(item["operationId"], child_link, "child_outcome_uncertain")
                return _failure("parked_conflict", resource_ref=child_id,
                                details={"reason": "child_outcome_uncertain", "childOperationId": child_id})
            if handle["state"] == "accepted":
                return _failure("parked_conflict", resource_ref=child_id,
                                details={"reason": "reserved_child_not_dispatched"})
            child_row = self.context.store.connection.execute("SELECT * FROM operations WHERE id = ?", (child_id,)).fetchone()
            self.context.hook("release-drain-child-terminal", {
                "parent": item["operationId"], "child": child_id,
                "state": child_row["state"] if child_row is not None else None,
            })
            self._settle_drain_parent(item["operationId"], child_row, child_link)
            return self._drain_parent_response(item["operationId"], holds)
        except Exception:
            return _failure("parked_conflict")

    def _reserve_drain_child(self, item, selected, holds):
        from . import operations
        parent_id = item["operationId"]
        parent_row = self.context.store.connection.execute("SELECT * FROM operations WHERE id = ?", (parent_id,)).fetchone()
        if parent_row is None or parent_row["state"] != "accepted" or parent_row["phase"] != "release-window-queued":
            return _failure("stale_candidate", details={"reason": "selected_parent_changed"})
        parent_request = json.loads(parent_row["request_json"])
        arguments = parent_request["arguments"]
        if parent_row["method"] == "release.enqueue":
            child_arguments = {"batch": arguments["batch"], "laneIds": [arguments["laneId"]]}
        else:
            child_arguments = {"batch": arguments["batch"], "laneIds": list(arguments["laneIds"])}
        child_request = Request("candidate.stage", child_arguments, {
            "resourceVersion": selected["resourceVersion"], "expectedRef": selected["target"],
            "expectedObjectId": selected["expectedHead"],
        }, "release-drain-" + secrets.token_hex(16))
        child_eval = self._audit_evaluation("candidate.stage")
        child_id = "op_" + secrets.token_hex(16)
        now = self.context.store.clock()
        link = {"operationId": child_id, "releaseWindowId": selected["windowId"],
                "snapshotDigest": selected["snapshotDigest"], "target": selected["target"],
                "expectedHead": selected["expectedHead"], "resourceVersion": selected["resourceVersion"],
                "readinessDigest": selected["readinessDigest"],
                "readinessSnapshot": selected["readinessSnapshot"],
                "readiness": "reserved"}
        progress = json.loads(parent_row["progress_json"])
        progress.append({"phase": "release-window-draining", "at": now,
                        "releaseDrainChild": link})
        with self.context.store.transaction() as connection:
            current = connection.execute("SELECT * FROM operations WHERE id = ?", (parent_id,)).fetchone()
            if (current is None or current["state"] != "accepted" or current["phase"] != "release-window-queued"
                    or current["version"] != parent_row["version"]
                    or staging_queue.drain_child_for_operation(self.context.store, parent_id) is not None):
                return _failure("stale_candidate", details={"reason": "parent_claim_changed"})
            latest = staging_queue.snapshot_for_operation(self.context.store, parent_id)
            if latest is None or latest["digest"] != selected["snapshotDigest"]:
                return _failure("stale_candidate", details={"reason": "queue_snapshot_changed"})
            fresh = staging_queue.readiness(self.context.store, str(self.authority), item)
            if (not fresh.get("ready") or fresh.get("expectedHead") != selected["expectedHead"]
                    or fresh.get("resourceVersion") != selected["resourceVersion"]
                    or fresh.get("readinessDigest") != selected["readinessDigest"]):
                return _failure("stale_candidate", details={"reason": fresh.get("reason", "readiness_changed")})
            first_ready = staging_queue.first_ready_for_drain(self.context.store, str(self.authority))
            if first_ready is None or first_ready["operationId"] != parent_id:
                return _failure("stale_candidate", details={"reason": "first_ready_parent_changed",
                                                              "selectedOperationId": first_ready["operationId"] if first_ready else None})
            parent_request_current = json.loads(current["request_json"])
            if parent_request_current != parent_request:
                return _failure("stale_candidate", details={"reason": "parent_request_changed"})
            child_id, _, child_context = self.operations.accept_in(
                connection, child_request, authority_evaluation=child_eval,
                acceptance={"phase": "accepted", "progress": [{"phase": "release-drain-child", "at": now,
                    "releaseDrainChild": {"parentId": parent_id, "snapshotDigest": selected["snapshotDigest"],
                                           "readinessDigest": selected["readinessDigest"],
                                           "releaseWindowId": selected["windowId"], "target": selected["target"],
                                           "expectedHead": selected["expectedHead"], "resourceVersion": selected["resourceVersion"]}}],
                    "auditExpected": {"parentOperationId": parent_id, "releaseWindowId": selected["windowId"],
                                      "snapshotDigest": selected["snapshotDigest"], "target": selected["target"],
                                      "readinessDigest": selected["readinessDigest"],
                                      "expectedHead": selected["expectedHead"], "resourceVersion": selected["resourceVersion"]}},
                return_context=True,
            )
            link["operationId"] = child_id
            changed = connection.execute(
                "UPDATE operations SET progress_json = ?, updated = ?, version = version + 1 "
                "WHERE id = ? AND state = 'accepted' AND phase = 'release-window-queued' AND version = ?",
                (json.dumps(operations._bounded_progress(progress), separators=(",", ":")), now, parent_id, parent_row["version"]),
            ).rowcount
            if changed != 1:
                raise RuntimeError("queued parent claim lost its compare-and-set")
        return child_id, child_context, link

    def _child_audit_context(self, child_row):
        intent = self.context.store.connection.execute(
            "SELECT record FROM audit_events WHERE operation_id = ? AND event = 'intent' ORDER BY created LIMIT 1",
            (child_row["id"],),
        ).fetchone()
        return self._audit_context_from_intent(child_row, json.loads(intent["record"]) if intent else {})

    @staticmethod
    def _audit_context_from_intent(child_row, record):
        evaluations = tuple(record.get("authorityEvaluations", []))
        return audit.AuditContext("corr_" + child_row["id"][3:], child_row["id"], child_row["method"],
                                  child_row["principal_id"], child_row["service_mode"],
                                  child_row["mode_generation"], record.get("modeConfigurationDigest"), evaluations)

    def _mark_drain_uncertain(self, parent_id, link, reason):
        from . import operations
        with self.context.store.transaction() as connection:
            row = connection.execute("SELECT progress_json FROM operations WHERE id = ?", (parent_id,)).fetchone()
            if row is None:
                return
            progress = json.loads(row["progress_json"])
            for item in progress:
                child = item.get("releaseDrainChild") if type(item) is dict else None
                if child and child.get("operationId") == link.get("operationId"):
                    child["readiness"] = "reconciliation-required"
                    child["reason"] = reason
            connection.execute("UPDATE operations SET progress_json = ?, updated = ?, version = version + 1 WHERE id = ?",
                               (json.dumps(operations._bounded_progress(progress), separators=(",", ":")),
                                self.context.store.clock(), parent_id))

    def _hold_stale_parent(self, parent_id, reason):
        from . import operations
        with self.context.store.transaction() as connection:
            parent = connection.execute("SELECT * FROM operations WHERE id = ?", (parent_id,)).fetchone()
            if parent is None or parent["state"] != "accepted" or parent["phase"] != "release-window-queued":
                return
            link = staging_queue.drain_child_for_operation(self.context.store, parent_id)
            if link is not None:
                child = connection.execute(
                    "SELECT state FROM operations WHERE id = ?", (link.get("operationId"),),
                ).fetchone()
                if child is None or child["state"] != "accepted":
                    return
            context = self._child_audit_context(parent)
            now = self.context.store.clock()
            progress = json.loads(parent["progress_json"])
            progress.append({"phase": "readiness-held", "at": now, "reason": reason})
            error = ServiceError.create("stale_candidate", details={"reason": reason}).to_dict()
            terminal, encoded = operations._canonical({"ok": False, "error": error}, operations.MAX_TERMINAL_BYTES)
            audit.append(self.context.store, context, "intent", connection=connection,
                         expected={"reason": reason, "requestDigest": parent["request_digest"]})
            changed = connection.execute(
                "UPDATE operations SET state = 'parked', phase = 'readiness-held', terminal_json = ?, progress_json = ?, "
                "updated = ?, version = version + 1 WHERE id = ? AND state = 'accepted' AND phase = 'release-window-queued'",
                (encoded.decode("ascii"), json.dumps(operations._bounded_progress(progress), separators=(",", ":")),
                 now, parent_id),
            ).rowcount
            if changed == 1:
                audit.append(self.context.store, context, "outcome", connection=connection, outcome="parked")

    def _settle_drain_parent(self, parent_id, child_row, link):
        from . import operations
        with self.context.store.transaction() as connection:
            parent = connection.execute("SELECT * FROM operations WHERE id = ?", (parent_id,)).fetchone()
            if parent is None or parent["state"] in {"succeeded", "failed", "parked"}:
                return
            current_link = staging_queue.drain_child_for_operation(self.context.store, parent_id)
            if (current_link is None or current_link.get("operationId") != link.get("operationId")
                    or not staging_queue.drain_child_intent(self.context.store, parent_id, child_row, current_link)):
                return
            child_outcome = json.loads(child_row["terminal_json"]) if child_row["terminal_json"] else None
            if child_outcome is None or child_row["state"] not in {"succeeded", "failed"}:
                return
            state = "succeeded" if child_outcome.get("ok") is True else "failed"
            child_value = child_outcome.get("data") if type(child_outcome) is dict else None
            child_result = child_value.get("value") if type(child_value) is dict else None
            child_request = json.loads(child_row["request_json"])
            expected_head = child_request.get("expected", {}).get("expectedObjectId")
            candidates = child_result.get("candidates") if type(child_result) is dict else None
            actual_head = child_result.get("staging_head") if type(child_result) is dict else None
            outcome = {"ok": state == "succeeded", "data": {
                "candidateOperationId": child_row["id"], "candidateOutcome": child_outcome,
                "candidateCreated": bool(child_outcome.get("ok") is True and candidates),
                "targetAdvanced": bool(child_outcome.get("ok") is True and type(actual_head) is str
                                        and actual_head != expected_head),
                "followupNeeded": bool(child_outcome.get("ok") is True and type(child_value) is dict
                                        and child_value.get("status") == "pending"),
                "stagedBy": child_row["principal_id"],
            }} if state == "succeeded" else {"ok": False, "error": child_outcome.get("error")}
            _, encoded = operations._canonical(outcome, operations.MAX_TERMINAL_BYTES)
            progress = json.loads(parent["progress_json"])
            progress.append({"phase": "release-drain-complete", "at": self.context.store.clock(),
                             "releaseDrainChild": {"operationId": child_row["id"], "state": child_row["state"],
                                                   "readiness": "complete"}})
            changed = connection.execute(
                "UPDATE operations SET state = ?, phase = ?, terminal_json = ?, progress_json = ?, updated = ?, version = version + 1 "
                "WHERE id = ? AND state = 'accepted'",
                (state, "release-drain-complete", encoded.decode("ascii"),
                 json.dumps(operations._bounded_progress(progress), separators=(",", ":")),
                 self.context.store.clock(), parent_id),
            ).rowcount
            if changed == 1:
                parent_context = self._child_audit_context(parent)
                audit.append(self.context.store, parent_context, "intent", connection=connection,
                             expected={"childOperationId": child_row["id"],
                                       "snapshotDigest": link.get("snapshotDigest"),
                                       "releaseWindowId": link.get("releaseWindowId")})
                audit.append(self.context.store, parent_context, "outcome", connection=connection,
                             outcome="succeeded" if state == "succeeded" else "failed")

    def _drain_parent_response(self, parent_id, holds):
        row = self.context.store.connection.execute("SELECT state, terminal_json FROM operations WHERE id = ?", (parent_id,)).fetchone()
        if row is None:
            return _failure("parked_conflict")
        terminal = json.loads(row["terminal_json"]) if row["terminal_json"] else None
        if row["state"] == "failed" and terminal:
            error = terminal.get("error")
            return Response(False, error=from_stored(error),
                            )
        if row["state"] != "succeeded" or not terminal:
            return _failure("parked_conflict", details={"reason": "parent_outcome_not_terminal"})
        data = terminal.get("data") if type(terminal.get("data")) is dict else {}
        return Response(True, {
            "operationId": parent_id,
            "state": row["state"],
            "candidateOperationId": data.get("candidateOperationId"),
            "candidateCreated": data.get("candidateCreated", False),
            "targetAdvanced": data.get("targetAdvanced", False),
            "followupNeeded": data.get("followupNeeded", False),
            "stagedBy": data.get("stagedBy"),
            "readiness": holds,
        })

    def _admit_operation_dispatch(self, connection, row, request_value, audit_context):
        if row["method"] != "candidate.stage":
            return None
        request = Request(row["method"], request_value["arguments"], request_value["expected"], row["idempotency_key"])
        authority = str(self.authority)
        drain_capability = current_release_drain()
        if drain_capability is not None:
            if not staging_queue.validate_drain_capability(
                self.context.store, drain_capability, row["id"], request.expected,
            ):
                return {"deferred": True}
            first_ready = staging_queue.first_ready_for_drain(self.context.store, authority)
            if (first_ready is None or first_ready["operationId"] != drain_capability.parent_id
                    or first_ready["readinessDigest"] != drain_capability.readiness_digest):
                return {"deferred": True}
        validation = self._validate_candidate_stage_request(request)
        if validation is not None:
            return {"terminal": OperationManager._response_value(validation)}
        if drain_capability is None:
            metadata = staging_queue.acceptance_metadata(
                self.context.store, connection, request, row["id"], row["created"], authority,
                mode_generation=row["mode_generation"],
                mode_configuration_digest=audit_context.configuration_digest,
                requester=row["principal_id"],
            )
            if metadata["phase"] == "release-window-queued":
                return {"queued": metadata}
        batch_row = connection.execute("SELECT staging FROM batches WHERE name = ?", (request.arguments["batch"],)).fetchone()
        target = f"refs/heads/{batch_row['staging']}"
        reserved = staging_queue.reserve_stage_lease(
            connection, self.context.store, authority=authority, target=target,
            owner=row["id"], seconds=request.arguments.get("leaseSeconds", 600), principal_id=row["principal_id"],
            mode_generation=row["mode_generation"],
            mode_configuration_digest=audit_context.configuration_digest,
            audit_context=audit_context,
            drain_capability=drain_capability,
            expected_head=request.expected["expectedObjectId"],
            resource_version=request.expected["resourceVersion"],
        )
        if reserved.get("queue"):
            queued = staging_queue.acceptance_metadata(
                self.context.store, connection, request, row["id"], row["created"], authority,
                mode_generation=row["mode_generation"],
                mode_configuration_digest=audit_context.configuration_digest,
                requester=row["principal_id"],
            )
            return {"queued": queued}
        if reserved.get("busy"):
            return {"terminal": {"ok": False, "error": ServiceError.create("parked_conflict").to_dict()}}
        return {"admission": reserved["admission"]}

    def _stage_candidate(self, request):
        current = audit.current()
        audit_context = current[1] if current is not None and current[0] is self.context.store else None
        admission = current_dispatch_admission()
        row = self.context.store.connection.execute("SELECT staging FROM batches WHERE name = ?", (request.arguments["batch"],)).fetchone()
        if row is None or audit_context is None or self.authority is None:
            staging_queue.release_unstarted_admission(admission, store=self.context.store)
            return _failure("parked_conflict")
        target = f"refs/heads/{row['staging']}"
        lease = staging_queue.get_admitted_stage_lease(
            admission, store=self.context.store, authority=str(self.authority),
            target=target, owner=audit_context.operation_id, audit_context=audit_context,
        )
        if lease is None:
            staging_queue.release_unstarted_admission(admission, store=self.context.store)
            return _failure("parked_conflict")
        owner_entered = False
        try:
            drain_capability = current_release_drain()
            if drain_capability is not None:
                self.context.hook("release-drain-owner-entry", {
                    "parent": drain_capability.parent_id, "child": audit_context.operation_id,
                })
                if not staging_queue.validate_drain_owner(self.context.store, str(self.authority), drain_capability):
                    return _failure("stale_candidate")
            owner_entered = True
            status, result = batches.stage(
                self.context, request.arguments["batch"], request.arguments["laneIds"],
                owner=audit_context.operation_id,
                seconds=request.arguments.get("leaseSeconds", 600),
                resolution=request.arguments.get("resolution"),
                review=request.arguments.get("review"),
                allow_unprotected=request.arguments.get("allowUnprotected", False),
                _admitted_lease=lease, _expected_head=request.expected["expectedObjectId"],
                _drain_capability=drain_capability,
            )
            from .service_compat_results import result_summary, try_capture_owner_result
            artifact, capture_error = try_capture_owner_result(
                self, "candidate.stage", request.arguments["batch"], audit_context.operation_id,
                status=status, result=result,
            )
            if capture_error is not None:
                return _failure("parked_conflict", details={
                    "ownerStatus": status, "resultCaptureError": capture_error,
                })
        except batches.Failure as exc:
            if not owner_entered:
                raise
            code = "stale_candidate" if exc.status == "stale" else ("invalid_request" if exc.status == "invalid" else "parked_conflict")
            from .service_compat_results import owner_failure, try_capture_owner_result
            artifact, capture_error = try_capture_owner_result(
                self, "candidate.stage", request.arguments["batch"], audit_context.operation_id,
                status=exc.status, error=owner_failure(exc),
            )
            details = {"ownerStatus": exc.status, "ownerCode": exc.code}
            if artifact is not None:
                details["resultArtifact"] = artifact
            if capture_error is not None:
                details["resultCaptureError"] = capture_error
            return _failure(code, details=details)
        finally:
            # The owner normally releases the lease in its own finally. This
            # exact-token cleanup also covers failures before its lease guard
            # (for example hook policy refusal); it cannot delete a replacement.
            staging_queue.release_unstarted_admission(admission, store=self.context.store)
        value = result_summary(result)
        # `owner` remains an operational trace label. The staging admission
        # lease is server-owned by the durable operation ID.
        value["ownerLabel"] = request.arguments.get("owner")
        data = {"status": status, "value": value}
        if artifact is not None:
            data["resultArtifact"] = artifact
        return Response(True, data)

    def _cleanup_dispatch_admission(self, admission):
        staging_queue.release_unstarted_admission(admission, store=self.context.store)

    def submit(self, request: Request, *, interrupt=None) -> Response:
        """Accept and execute one operation while returning its durable handle."""
        if not _valid_interrupt(interrupt):
            return _failure("invalid_request")
        accepted = self.accept_operation(request)
        if not accepted.ok:
            return accepted
        operation_id = accepted.data["operation"]["id"]
        return self.execute_operation(operation_id, interrupt=interrupt)

    def execute_operation(self, operation_id: str, *, interrupt=None) -> Response:
        if not _valid_interrupt(interrupt):
            return _failure("invalid_request")
        token = _execution_interrupt.set(interrupt)
        try:
            handle = self.operations.execute(operation_id)
        except Exception:
            # Domain execution or its durable outcome write may have crossed
            # the owner boundary. Never claim success or replay; return the
            # last retained handle if readable and keep the error generic.
            try:
                handle = self.operations.get(operation_id)
            except Exception:
                handle = None
            return Response(False, error=ServiceError.create("parked_conflict"), operation_handle=handle)
        finally:
            _execution_interrupt.reset(token)
        if handle is None:
            return _failure("invalid_request", "operation handle was not found")
        terminal = handle["terminalOutcome"]
        if terminal is None:
            if handle["state"] == "parked":
                return Response(False, error=ServiceError.create("parked_conflict"), operation_handle=handle)
            return Response(True, handle, operation_handle=handle)
        if terminal["ok"]:
            return Response(True, terminal.get("data"), operation_handle=handle)
        value = terminal["error"]
        return Response(
            False,
            error=ServiceError.create(value["code"], details=value.get("details"),
                resource_ref=(value.get("remediation") or {}).get("resourceRef")
                if type(value.get("remediation")) is dict else None),
            operation_handle=handle,
        )

    def get_operation(self, operation_id: str) -> Response:
        try:
            handle = self.operations.get(operation_id)
        except Exception:
            return _failure("parked_conflict")
        if handle is None:
            return _failure("invalid_request", "operation handle was not found")
        return Response(True, handle, operation_handle=handle)

    def _preflight_mutation(self, request):
        # Identity/mode protection remains centralized in the original guard.
        _, denial = self._authorize(request.method, request)
        if denial:
            return Response(False, error=denial)
        return self._validate_trust_request(request)

    def _validate_weakening_request(self, request, *, check_head=True, require_key=False):
        if request.method not in {"test_weakening.approve", "test_weakening.revoke"}:
            return _failure("invalid_request")
        if require_key and request.idempotency_key is None:
            return _failure("invalid_request", f"{request.method} requires an idempotency key")
        if request.method == "test_weakening.approve":
            allowed = {"candidateId", "comparisonId", "reviewRef", "expiresIn"}
            required = {"candidateId", "comparisonId"}
        else:
            allowed = {"candidateId", "comparisonId", "resourceId"}
            required = {"candidateId", "comparisonId", "resourceId"}
        if set(request.arguments) - allowed or not required.issubset(request.arguments):
            return _failure("invalid_request")
        args, expected = request.arguments, request.expected
        if any(type(args[key]) is not str or not args[key].strip() for key in required):
            return _failure("invalid_request")
        if set(expected) != {"expectedRef", "expectedHead"}:
            return _failure("invalid_request")
        ref = expected["expectedRef"]
        if not (valid_heads_ref(ref) or (type(ref) is str and ref.startswith("refs/starlings/"))):
            return _failure("invalid_request")
        if type(expected["expectedHead"]) is not str or len(expected["expectedHead"]) not in (40, 64) or any(ch not in "0123456789abcdef" for ch in expected["expectedHead"]):
            return _failure("invalid_request")
        if "reviewRef" in args and (type(args["reviewRef"]) is not str or not args["reviewRef"].strip()):
            return _failure("invalid_request")
        if "expiresIn" in args and (type(args["expiresIn"]) is not int or not 60 <= args["expiresIn"] <= 2592000):
            return _failure("invalid_request")
        if self.authority is None:
            return _failure("unsupported")
        link = self.context.store.connection.execute(
            "SELECT p.* FROM plan_weakening_comparisons pc JOIN plans p ON p.id=pc.plan_id "
            "WHERE pc.comparison_id=? AND p.candidate_id=? ORDER BY p.created,p.id LIMIT 1",
            (args["comparisonId"], args["candidateId"]),
        ).fetchone()
        if link is None or link["target"] != expected["expectedRef"]:
            return _failure("stale_candidate")
        try:
            comparison = verifier.stored_weakening_comparison(self.context.store.connection, link["id"])
            if comparison is None or comparison.id != args["comparisonId"]:
                return _failure("stale_candidate")
            candidate = json.loads(link["candidate"])
            if request.method == "test_weakening.approve":
                if candidate["commit"] != expected["expectedHead"]:
                    return _failure("stale_candidate")
            else:
                if not args["resourceId"]:
                    return _failure("invalid_request")
                grant = self.context.store.connection.execute(
                    "SELECT comparison_id,candidate_id FROM test_weakening_approvals WHERE id=?", (args["resourceId"],),
                ).fetchone()
                if grant is None or (grant["comparison_id"], grant["candidate_id"]) != (args["comparisonId"], args["candidateId"]):
                    return _failure("stale_candidate")
                batch = batches.load_batch(self.context.store.connection, link["batch"])
                repository = promotion.repository_for(batch, link["gate"])
                if gitops.resolve(Path(repository), expected["expectedRef"]) != expected["expectedHead"]:
                    return _failure("stale_candidate")
        except Exception:
            return _failure("parked_conflict")
        return None

    def _test_weakening(self, request, authority_result):
        validation = self._validate_weakening_request(request)
        if validation is not None:
            return validation
        audit_context = audit.current()
        if audit_context is None or audit_context[0] is not self.context.store or audit_context[1].method != request.method:
            return _failure("parked_conflict")
        args, expected = request.arguments, request.expected
        operation = audit_context[1]
        try:
            if request.method == "test_weakening.approve":
                status, result = weakening.approve_test_weakening(
                    self.context, args["comparisonId"], args["candidateId"],
                    self.authority_context.principal_id, args.get("expiresIn", 86400),
                    args.get("reviewRef"), owner=operation.operation_id,
                    expected_ref=expected["expectedRef"], expected_head=expected["expectedHead"],
                )
            else:
                status, result = weakening.revoke_test_weakening(
                    self.context, args["resourceId"], owner=operation.operation_id,
                    expected_ref=expected["expectedRef"], expected_head=expected["expectedHead"],
                )
        except batches.Failure as exc:
            return _failure("stale_candidate" if exc.status == "stale" else "policy_denied" if exc.status == "blocked" else "invalid_request")
        except audit.AuditFailure:
            raise
        except Exception:
            return _failure("parked_conflict")
        return Response(True, {**result, "authorityResult": authority_result})

    def _validate_approval_request(self, request, *, check_head=True, require_key=False):
        if request.method not in {"approval.create", "approval.revoke"}:
            return _failure("invalid_request")
        if require_key and request.idempotency_key is None:
            return _failure("invalid_request", f"{request.method} requires an idempotency key")
        allowed = {"resourceId", "candidateId", "gate", "reviewRef", "expiresIn", "reason", "owner", "leaseSeconds", "legacyLabel"}
        required = {"resourceId", "candidateId", "gate"}
        if set(request.arguments) - allowed or not required.issubset(request.arguments):
            return _failure("invalid_request")
        if request.method == "approval.create" and {"owner", "leaseSeconds"}.intersection(request.arguments):
            return _failure("invalid_request")
        if "legacyLabel" in request.arguments:
            label = request.arguments["legacyLabel"]
            if (request.method != "approval.create" or type(label) is not str or not label.strip()
                    or len(label) > 128 or any(ord(char) < 32 or ord(char) == 127 for char in label)
                    or label == self.authority_context.principal_id):
                # A label may not reuse the authenticated principal's name.
                return _failure("invalid_request")
        if set(request.expected) != {"expectedRef", "expectedHead"}:
            return _failure("invalid_request")
        args, expected = request.arguments, request.expected
        if any(type(args[key]) is not str or not args[key].strip() for key in ("resourceId", "candidateId", "gate")):
            return _failure("invalid_request")
        if args["gate"] not in ("task", "staging", "release"):
            return _failure("invalid_request")
        ref = expected["expectedRef"]
        if not (valid_heads_ref(ref) or (type(ref) is str and ref.startswith("refs/starlings/"))):
            return _failure("invalid_request")
        head = expected["expectedHead"]
        if type(head) is not str or len(head) not in (40, 64) or any(char not in "0123456789abcdef" for char in head):
            return _failure("invalid_request")
        if "reviewRef" in args and (type(args["reviewRef"]) is not str or not args["reviewRef"].strip()):
            return _failure("invalid_request")
        if "expiresIn" in args and (type(args["expiresIn"]) is not int or not 60 <= args["expiresIn"] <= 2592000):
            return _failure("invalid_request")
        if "reason" in args and (type(args["reason"]) is not str or not args["reason"].strip()):
            return _failure("invalid_request")
        owner = args.get("owner")
        if request.method == "approval.revoke" and "owner" in args and (
            type(owner) is not str or not owner.strip() or len(owner) > 128
        ):
            return _failure("invalid_request")
        seconds = args.get("leaseSeconds", 600)
        if type(seconds) is not int or not 1 <= seconds <= 86400:
            return _failure("invalid_request")
        if self.authority is None:
            return _failure("unsupported")
        if check_head:
            if request.method == "approval.create":
                plan = self.context.store.connection.execute("SELECT * FROM plans WHERE id=?", (args["resourceId"],)).fetchone()
                grant = None
            else:
                grant = self.context.store.connection.execute("SELECT plan_id,candidate_id FROM approvals WHERE id=?", (args["resourceId"],)).fetchone()
                plan = self.context.store.connection.execute("SELECT * FROM plans WHERE id=?", (grant["plan_id"],)).fetchone() if grant else None
            if (plan is None or plan["candidate_id"] != args["candidateId"]
                    or (grant is not None and grant["candidate_id"] != args["candidateId"])
                    or plan["gate"] != args["gate"] or plan["target"] != expected["expectedRef"]):
                return _failure("stale_candidate")
            candidate = json.loads(plan["candidate"])
            if request.method == "approval.create":
                if candidate.get("commit") != head:
                    return _failure("stale_candidate")
                if json.loads(plan["record"]).get("kind") != "approval-plan":
                    current = audit.current()
                    if current is not None:
                        if (current[0] is not self.context.store
                                or current[1].method != "approval.create"
                                or current[1].principal_id != self.authority_context.principal_id
                                or not any(
                                    item.get("rule") == "approval.create"
                                    and item.get("result") in {
                                        "authorized_role", "authorized_policy", "not_enforced_cooperative",
                                    }
                                    for item in current[1].authority_evaluations
                                )):
                            return _failure("policy_denied")
            else:
                batch = batches.load_batch(self.context.store.connection, plan["batch"])
                repository = promotion.repository_for(batch, plan["gate"])
                if gitops.resolve(Path(repository), expected["expectedRef"]) != head:
                    return _failure("stale_candidate")
        return None

    def _legacy_label_counts(self, args):
        """Route a CLI `--by` label to the 0.2 label owner only where it may count.

        Elsewhere (enforced mode, approval-only and trunk plans, schema-2
        policies) the label is ignored and the authenticated principal is
        recorded exactly as without it.
        """
        if "legacyLabel" not in args:
            return False
        plan_row = self.context.store.connection.execute(
            "SELECT * FROM plans WHERE id=?", (args["resourceId"],),
        ).fetchone()
        return plan_row is not None and promotion.legacy_label_counts(
            self.authority_context.mode.deployment_mode, plan_row,
        )

    def _audit_legacy_label(self, operation, plan_id, label):
        """Record that a caller-supplied label, not an identity, will count."""
        mode = self.authority_context.mode
        audit.append(
            self.context.store, operation, "dispatch-intent",
            expected={
                "planId": plan_id, "approvalIdentityKind": "legacy-label",
                "labelDigest": "sha256:" + hashlib.sha256(label.encode("utf-8")).hexdigest(),
            },
            authority_evaluations=(*operation.authority_evaluations, {
                "rule": "approval.create.legacy-label",
                "mode": mode.deployment_mode,
                "requiredAuthority": "trusted-principal",
                "result": "not_enforced_cooperative",
                "identitySource": "legacy-label",
                "modeGeneration": mode.generation,
                "modeConfigurationDigest": mode.digest,
            }),
        )

    def _approval(self, request, authority_result):
        validation = self._validate_approval_request(request)
        if validation is not None:
            return validation
        args = request.arguments
        audit_context = audit.current()
        if audit_context is None or audit_context[0] is not self.context.store or audit_context[1].method != request.method:
            return _failure("parked_conflict")
        operation = audit_context[1]
        if operation.principal_id != self.authority_context.principal_id:
            return _failure("policy_denied")
        if request.method == "approval.create":
            plan_id = args["resourceId"]
        else:
            grant = self.context.store.connection.execute(
                "SELECT plan_id FROM approvals WHERE id=?", (args["resourceId"],),
            ).fetchone()
            plan_id = grant["plan_id"] if grant is not None else None
        if type(plan_id) is not str:
            return _failure("stale_candidate")
        try:
            if request.method == "approval.create" and self._legacy_label_counts(args):
                self._audit_legacy_label(operation, plan_id, args["legacyLabel"])
                status, result = promotion.approve(
                    self.context, args["resourceId"], args["legacyLabel"],
                    args.get("expiresIn", 86400), args.get("reviewRef"),
                )
                result = {**result, "identity_kind": "legacy-label", "enforcement": "not_enforced_cooperative"}
            elif request.method == "approval.create":
                status, result = promotion.approve_principal(
                    self.context, args["resourceId"], self.authority_context.principal_id,
                    args.get("expiresIn", 86400), args.get("reviewRef"), owner=operation.operation_id,
                )
            else:
                status, result = promotion.revoke(
                    self.context, args["resourceId"], owner=args.get("owner") or operation.operation_id,
                    seconds=args.get("leaseSeconds", 600),
                    expected_ref=request.expected["expectedRef"],
                    expected_head=request.expected["expectedHead"],
                )
        except batches.Failure as exc:
            from .service_compat_results import owner_failure, try_capture_owner_result
            artifact, capture_error = try_capture_owner_result(
                self, request.method, plan_id, operation.operation_id,
                status=exc.status, error=owner_failure(exc),
            )
            details = {"ownerStatus": exc.status, "ownerCode": exc.code}
            if artifact is not None:
                details["resultArtifact"] = artifact
            if capture_error is not None:
                details["resultCaptureError"] = capture_error
            return _failure("stale_candidate" if exc.status == "stale" else "policy_denied" if exc.status == "blocked" else "invalid_request", details=details)
        except audit.AuditFailure:
            raise
        except Exception:
            return _failure("parked_conflict")
        from .service_compat_results import result_summary, try_capture_owner_result
        artifact, capture_error = try_capture_owner_result(
            self, request.method, plan_id, operation.operation_id,
            status=status, result=result,
        )
        if capture_error is not None:
            return _failure("parked_conflict", details={
                "ownerStatus": status, "resultCaptureError": capture_error,
            })
        data = {**result_summary(result), "authorityResult": authority_result}
        if artifact is not None:
            data["resultArtifact"] = artifact
        return Response(True, data)

    def _validate_trust_request(self, request, *, check_head=True, require_key=False):
        if require_key and request.idempotency_key is None:
            return _failure("invalid_request", "policy.trust requires an idempotency key")
        allowed = {"commitId", "reviewRef", "supersedes", "owner", "leaseSeconds"}
        if set(request.arguments) - allowed or not {"commitId", "reviewRef"}.issubset(request.arguments):
            return _failure("invalid_request", "policy.trust arguments have an invalid shape")
        if set(request.expected) != {"expectedRef", "expectedObjectId"}:
            return _failure("invalid_request", "policy.trust requires an exact expected ref and object id")
        if self.authority is None:
            return _failure("unsupported", "policy.trust has no authority bound to this service")
        ref, expected_head = request.expected["expectedRef"], request.expected["expectedObjectId"]
        if not valid_heads_ref(ref):
            return _failure("invalid_request", "expectedRef must name a branch")
        if expected_head is not None and (type(expected_head) is not str or len(expected_head) not in (40, 64)
                                          or any(c not in "0123456789abcdef" for c in expected_head)):
            return _failure("invalid_request", "expectedObjectId must be a complete Git object id")
        if type(request.arguments["commitId"]) is not str or type(request.arguments["reviewRef"]) is not str or not request.arguments["reviewRef"].strip():
            return _failure("invalid_request", "commitId and reviewRef must be nonempty strings")
        supersedes = request.arguments.get("supersedes")
        if supersedes is not None and type(supersedes) is not str:
            return _failure("invalid_request", "supersedes must be a string when provided")
        owner = request.arguments.get("owner")
        if "owner" in request.arguments and (type(owner) is not str or not owner.strip() or len(owner) > 128):
            return _failure("invalid_request", "owner must be a nonempty operational label of at most 128 characters")
        seconds = request.arguments.get("leaseSeconds", 600)
        if type(seconds) is not int or not 1 <= seconds <= 86400:
            return _failure("invalid_request", "leaseSeconds must be an integer from 1 through 86400")
        if check_head:
            try:
                observed = gitops.ref_value(self.authority, ref)
            except (ValueError, OSError):
                return _failure("invalid_request", "expected ref could not be read")
            if observed != expected_head:
                return _failure("stale_candidate", "expected authority ref head is stale", "refresh_candidate_and_replan")
        return None

    def _validate_baseline_request(self, request, *, check_head=True, require_key=False):
        if require_key and request.idempotency_key is None:
            return _failure("invalid_request")
        if set(request.arguments) != {"targetRef", "reason"}:
            return _failure("invalid_request")
        if set(request.expected) != {
            "resourceVersion", "expectedRef", "expectedObjectId",
            "expectedBaselineRecordId",
        }:
            return _failure("invalid_request")
        if self.authority is None:
            return _failure("unsupported")
        target_ref = request.arguments["targetRef"]
        reason = request.arguments["reason"]
        expected = request.expected
        if type(target_ref) is not str or expected["expectedRef"] != target_ref:
            return _failure("invalid_request")
        if type(reason) is not str or not reason.strip() or len(reason) > 1024 or any(ord(char) < 32 for char in reason):
            return _failure("invalid_request")
        try:
            provenance._authority_ref(str(self.authority), target_ref)
        except (TypeError, ValueError):
            return _failure("invalid_request")
        version = expected["resourceVersion"]
        record_id = expected["expectedBaselineRecordId"]
        object_id = expected["expectedObjectId"]
        if type(version) is not int or version < 0:
            return _failure("invalid_request")
        if (version == 0) != (record_id is None):
            return _failure("invalid_request")
        if record_id is not None:
            if type(record_id) is not str or not record_id.startswith("baseline-provenance:"):
                return _failure("invalid_request")
            try:
                provenance.digest(record_id.split(":", 1)[1], "expected baseline record id")
            except ValueError:
                return _failure("invalid_request")
        if type(object_id) is not str or len(object_id) not in (40, 64) or any(char not in "0123456789abcdef" for char in object_id):
            return _failure("invalid_request")
        if not check_head:
            return None
        try:
            provenance.assert_unparked(self.context.store, str(self.authority), target_ref)
            active = provenance.get_active_baseline(
                self.context.store, str(self.authority), target_ref,
            )
            observed = gitops.ref_value(self.authority, target_ref)
        except (ValueError, OSError):
            return _failure("invalid_request")
        if observed != object_id:
            return _failure("stale_candidate")
        actual_version = active["version"] if active is not None else 0
        actual_record = active["record"]["id"] if active is not None else None
        if (actual_version, actual_record) != (version, record_id):
            return _failure("stale_candidate")
        return None

    def _set_baseline(self, request, authority_result):
        validation = self._validate_baseline_request(request)
        if validation is not None:
            return validation
        expected = request.expected
        target_ref = request.arguments["targetRef"]
        reason = request.arguments["reason"]
        context = audit.current()
        if context is None or context[0] is not self.context.store or context[1].method != request.method:
            return _failure("parked_conflict")
        audit_context = context[1]
        lease = None
        try:
            lease = self.context.store.acquire(
                f"target:{self.authority}:{target_ref}", audit_context.operation_id, 600,
            )
            with self.context.store.transaction() as connection:
                self.context.store.check(connection, lease)
                validation = self._validate_baseline_request(request)
                if validation is not None:
                    return validation
                previous = provenance.get_active_baseline(
                    self.context.store, str(self.authority), target_ref,
                )
                selected = provenance.set_active_baseline(
                    self.context.store, self.authority, str(self.authority),
                    target_ref, expected["expectedObjectId"],
                    expected_version=expected["resourceVersion"],
                    expected_record_id=expected["expectedBaselineRecordId"],
                    connection=connection,
                )
                audit.append(
                    self.context.store, audit_context, "provenance-baseline",
                    connection=connection, targetRef=target_ref,
                    baselineRecordId=selected["record"]["id"],
                    previousBaselineRecordId=previous["record"]["id"] if previous else None,
                    version=selected["version"], changed=selected["changed"],
                    reason=reason,
                    outcome="selected" if selected["changed"] else "unchanged",
                )
                # Keep the same lease valid through the final state and audit
                # writes; an expired fence rolls the entire transaction back.
                self.context.store.check(connection, lease)
        except LeaseLost:
            return _failure("stale_candidate")
        except ValueError as exc:
            if any(marker in str(exc) for marker in ("changed", "refresh", "does not equal")):
                return _failure("stale_candidate")
            return _failure("invalid_request")
        except audit.AuditFailure:
            raise
        except Exception:
            return _failure("parked_conflict")
        finally:
            if lease is not None:
                try:
                    self.context.store.release(lease)
                except LeaseLost:
                    pass
        return Response(True, {
            "record": selected["record"], "version": selected["version"],
            "changed": selected["changed"], "authorityResult": authority_result,
        })

    def _validate_out_of_band_request(self, request, *, check_head=True, require_key=False):
        if require_key and request.idempotency_key is None:
            return _failure("invalid_request", "history.accept_out_of_band requires an idempotency key")
        if set(request.arguments) != {"parkId", "acceptedHead", "sourceDirection", "reviewReason", "evidenceRefs"}:
            return _failure("invalid_request")
        if set(request.expected) != {
            "resourceVersion", "expectedRef", "expectedLocalObjectId", "expectedOtherObjectId",
            "expectedBaselineRecordId", "expectedParkExpectedHead", "expectedParkObservedHead",
        }:
            return _failure("invalid_request")
        if self.authority is None:
            return _failure("unsupported")
        target_ref = request.expected["expectedRef"]
        args, expected = request.arguments, request.expected
        try:
            provenance._authority_ref(str(self.authority), target_ref)
        except (TypeError, ValueError):
            return _failure("invalid_request")
        park_id = args["parkId"]
        if type(park_id) is not str or not park_id.startswith("provenance-park:"):
            return _failure("invalid_request")
        try:
            provenance.digest(park_id.split(":", 1)[1], "park id")
        except ValueError:
            return _failure("invalid_request")
        for name in ("acceptedHead", "expectedLocalObjectId", "expectedOtherObjectId",
                     "expectedParkExpectedHead", "expectedParkObservedHead"):
            value = args[name] if name == "acceptedHead" else expected[name]
            if type(value) is not str or not provenance._OID.fullmatch(value):
                return _failure("invalid_request")
        if (type(args["sourceDirection"]) is not str or args["sourceDirection"] not in ("upstream", "local")
                or type(args["reviewReason"]) is not str or not args["reviewReason"].strip()
                or len(args["reviewReason"]) > 1024
                or any(ord(char) < 32 or ord(char) == 127 for char in args["reviewReason"])):
            return _failure("invalid_request")
        refs = args["evidenceRefs"]
        if type(refs) is not list or len(refs) > 32:
            return _failure("invalid_request")
        try:
            for item in refs:
                provenance.reference(item, "evidence")
                if len(item) > 512:
                    raise ValueError("evidence reference exceeds size limit")
        except (TypeError, ValueError):
            return _failure("invalid_request")
        version, baseline_id = expected["resourceVersion"], expected["expectedBaselineRecordId"]
        if type(version) is not int or version <= 0 or type(baseline_id) is not str:
            return _failure("invalid_request")
        if not baseline_id.startswith("baseline-provenance:"):
            return _failure("invalid_request")
        try:
            provenance.digest(baseline_id.split(":", 1)[1], "expected baseline record id")
        except ValueError:
            return _failure("invalid_request")
        if not check_head:
            if (args["acceptedHead"] != expected["expectedParkObservedHead"]
                    or expected["expectedOtherObjectId"] != (
                        expected["expectedParkObservedHead"] if args["sourceDirection"] == "upstream"
                        else expected["expectedParkExpectedHead"]
                    )
                    or expected["expectedLocalObjectId"] != (
                        expected["expectedParkExpectedHead"] if args["sourceDirection"] == "upstream"
                        else expected["expectedParkObservedHead"]
                    )):
                return _failure("invalid_request")
            return None
        try:
            park = provenance.active_park(self.context.store, str(self.authority), target_ref)
            if park is None or park["park_id"] != park_id:
                return _failure("stale_candidate")
            if ((expected["expectedParkExpectedHead"], expected["expectedParkObservedHead"])
                    != (park["expected_head"], park["observed_head"])):
                return _failure("stale_candidate")
            active = provenance.get_active_baseline(self.context.store, str(self.authority), target_ref)
            if (active is None or (active["version"], active["record"]["id"])
                    != (version, baseline_id)
                    or (park["baseline_version"], park["baseline_record_id"])
                    != (version, baseline_id)):
                return _failure("stale_candidate")
        except (ValueError, TypeError, KeyError):
            return _failure("parked_conflict")
        if (args["acceptedHead"] != park["observed_head"]
                or expected["expectedOtherObjectId"] != (
                    park["observed_head"] if args["sourceDirection"] == "upstream" else park["expected_head"]
                )
                or expected["expectedLocalObjectId"] != (
                    park["expected_head"] if args["sourceDirection"] == "upstream" else park["observed_head"]
                )):
            return _failure("invalid_request")
        try:
            local = gitops.ref_value(self.authority, target_ref)
            if local != expected["expectedLocalObjectId"]:
                return _failure("stale_candidate")
            policy = self._history_policy(target_ref)
            is_mirror = policy is not None and policy.get("authority", {}).get("mode") == "mirror"
            if args["sourceDirection"] == "upstream" and not is_mirror:
                return _failure("invalid_request")
            if is_mirror:
                branch = target_ref.removeprefix("refs/heads/")
                fetched = gitops.ref_value(self.authority, f"refs/upstream/{branch}")
                if fetched != expected["expectedOtherObjectId"]:
                    return _failure("stale_candidate")
            if gitops.resolve(self.authority, args["acceptedHead"]) != args["acceptedHead"]:
                return _failure("invalid_request")
            if gitops.resolve(self.authority, expected["expectedOtherObjectId"]) != expected["expectedOtherObjectId"]:
                return _failure("stale_candidate")
            gitops.parents_of(self.authority, args["acceptedHead"])
            gitops.parents_of(self.authority, expected["expectedOtherObjectId"])
        except (ValueError, OSError, gitops.GitError):
            return _failure("invalid_request")
        return None

    def _history_policy(self, target_ref):
        connection = self.context.store.connection
        for row in connection.execute(
            "SELECT policy, staging, release FROM batches WHERE authority=?", (str(self.authority),)
        ):
            if target_ref in {f"refs/heads/{row['staging']}", f"refs/heads/{row['release']}"}:
                return json.loads(row["policy"])
        trusted = verifier.current_trust(connection, str(self.authority))
        if trusted is not None:
            return verifier.trusted_policy(self.context, trusted["digest"])
        from .policy import parse
        source = (self.context.directory / "starlings.toml").read_bytes()
        return parse(source.decode("utf-8"))

    def _accept_out_of_band(self, request, authority_result):
        validation = self._validate_out_of_band_request(request)
        if validation is not None:
            return validation
        active_context = audit.current()
        if (active_context is None or active_context[0] is not self.context.store
                or active_context[1].method != request.method):
            return _failure("parked_conflict")
        audit_context = active_context[1]
        target_ref = request.expected["expectedRef"]
        args = request.arguments
        lease = None
        try:
            lease = self.context.store.acquire(
                f"target:{self.authority}:{target_ref}", audit_context.operation_id, 600,
            )
            with self.context.store.transaction() as connection:
                self.context.store.check(connection, lease)
                validation = self._validate_out_of_band_request(request)
                if validation is not None:
                    return validation
                park = provenance.active_park(self.context.store, str(self.authority), target_ref)
                try:
                    policy = self._history_policy(target_ref)
                except Exception:
                    return _failure("parked_conflict")
                is_release = target_ref == f"refs/heads/{policy['release']}"
                remote_freshness = (
                    "retained_park_snapshot_only"
                    if policy.get("authority", {}).get("mode") == "mirror"
                    else "not_applicable_no_upstream"
                )
                try:
                    provenance.validate_park_predecessor(
                        self.context.store, self.authority, str(self.authority), park,
                        release=is_release, ctx=self.context,
                    )
                except provenance.ProvenanceError as exc:
                    return _failure("stale_candidate" if exc.code == "stale-candidate" else "parked_conflict")
                record_id = provenance.resolution_record_id(
                    authority=str(self.authority), target_ref=target_ref, park=park,
                    source_direction=args["sourceDirection"], review_reason=args["reviewReason"],
                    evidence_refs=args["evidenceRefs"],
                )
                audit.append(
                    self.context.store, audit_context, "provenance-park-resolution",
                    connection=connection, targetRef=target_ref, parkId=park["park_id"],
                    resolutionRecordId=record_id, predecessorHead=park["expected_head"],
                    acceptedHead=args["acceptedHead"], sourceDirection=args["sourceDirection"],
                    reviewReason=args["reviewReason"], evidenceRefs=args["evidenceRefs"],
                    outcome="accepted",
                )
                selected = provenance.create_park_resolution(
                    self.context.store, authority=str(self.authority), target_ref=target_ref,
                    park=park, source_direction=args["sourceDirection"],
                    review_reason=args["reviewReason"], evidence_refs=args["evidenceRefs"],
                    operation_id=audit_context.operation_id, connection=connection,
                )
                if selected["record_id"] != record_id:
                    raise ValueError("resolution content ID changed during transaction")
                self.context.store.check(connection, lease)
        except LeaseLost:
            return _failure("stale_candidate")
        except audit.AuditFailure:
            raise
        except (ValueError, TypeError, KeyError, gitops.GitError):
            return _failure("parked_conflict")
        except Exception:
            return _failure("parked_conflict")
        finally:
            if lease is not None:
                try:
                    self.context.store.release(lease)
                except LeaseLost:
                    pass
        return Response(True, {
            "record": provenance.resolution_record_document(selected),
            "authorityResult": authority_result,
            "remoteFreshness": remote_freshness,
        })

    def _trust(self, request, authority_result):
        validation = self._validate_trust_request(request)
        if validation is not None:
            return validation
        commit = request.arguments["commitId"]
        review = request.arguments["reviewRef"]
        supersedes = request.arguments.get("supersedes")
        current = audit.current()
        if current is None or current[0] is not self.context.store or current[1].method != request.method:
            return _failure("parked_conflict")
        operation = current[1]
        try:
            status, value = verifier.trust(
                self.context,
                self.authority,
                commit,
                review,
                supersedes=supersedes,
                owner=request.arguments.get("owner") or operation.operation_id,
                seconds=request.arguments.get("leaseSeconds", 600),
                _expected_fence=request.expected,
            )
        except batches.Failure as exc:
            code = ("policy_denied" if exc.status == "denied" else
                    "stale_candidate" if exc.status == "stale" else "invalid_request")
            from .service_compat_results import authority_resource_id, owner_failure, try_capture_owner_result
            artifact, capture_error = try_capture_owner_result(
                self, request.method, authority_resource_id(self), operation.operation_id,
                status=exc.status, error=owner_failure(exc),
            )
            details = {"ownerStatus": exc.status, "ownerCode": exc.code}
            if artifact is not None:
                details["resultArtifact"] = artifact
            if capture_error is not None:
                details["resultCaptureError"] = capture_error
            return _failure(code, details=details)
        from .service_compat_results import authority_resource_id, result_summary, try_capture_owner_result
        artifact, capture_error = try_capture_owner_result(
            self, request.method, authority_resource_id(self), operation.operation_id,
            status=status, result=value,
        )
        if capture_error is not None:
            return _failure("parked_conflict", details={
                "ownerStatus": status, "resultCaptureError": capture_error,
            })
        data = {"status": status, "value": result_summary(value), "authorityResult": authority_result}
        if artifact is not None:
            data["resultArtifact"] = artifact
        return Response(True, data)

    def _list_resources(self, request):
        if set(request.arguments) != {"batch", "resourceType"} or request.expected:
            return _failure("invalid_request", "resource.list requires batch and resourceType")
        batch, resource_type = request.arguments["batch"], request.arguments["resourceType"]
        if type(batch) is not str or not batch:
            return _failure("invalid_request", "batch must be a nonempty string")
        if resource_type not in ("lane", "candidate"):
            return _failure("unsupported", f"resource type {resource_type!r} is not supported")
        try:
            status, data = batches.status(self.context, batch)
        except batches.Failure:
            return _failure("invalid_request", "resource query was rejected by the current owner")
        keys = {"lane": "lanes", "candidate": "candidates"}
        return Response(True, {"resourceType": resource_type, "items": data[keys[resource_type]]})


class InProcessClient:
    """Cooperative client-port implementation for the same service object.

    ``api_version`` is the minor this connection selected, as a handshake's
    ``selectedMinor`` would; a caller that selects none gets 1.0. Every error
    and the ``capabilities.get`` result name that minor, never simply the
    newest one, and a stored terminal error is reported under it too.
    """

    def __init__(self, service: AuthorityService, api_version=DEFAULT_API_VERSION):
        if api_version not in SUPPORTED_API_VERSIONS:
            raise ValueError("unsupported authority API version")
        self._service = service
        self.api_version = api_version

    def _stamped(self, response, request=None):
        version = self.api_version
        changes = {}
        if response.error is not None and response.error.api_version != version:
            changes["error"] = response.error.for_version(version)
        if (response.ok and request is not None and request.method == "capabilities.get"
                and type(response.data) is dict and "apiVersion" in response.data):
            changes["data"] = {**response.data, "apiVersion": version}
        handle = response.operation_handle
        outcome = handle.get("terminalOutcome") if type(handle) is dict else None
        error = outcome.get("error") if type(outcome) is dict else None
        if type(error) is dict and error.get("apiVersion") != version:
            changes["operation_handle"] = {**handle, "terminalOutcome": {**outcome, "error": {**error, "apiVersion": version}}}
        return dataclasses.replace(response, **changes) if changes else response

    def call(self, request: Request) -> Response:
        return self._stamped(self._service.call(request), request)

    def granted_roles(self):
        """Roles the in-process service grants its caller, for refusal text only.

        Not part of the client port: remote clients cannot see them, and
        callers must treat a missing method or ``None`` as unknown.
        """
        return getattr(self._service.authority_context, "roles", None)

    def submit(self, request: Request, *, interrupt=None) -> Response:
        return self._stamped(self._service.submit(request, interrupt=interrupt), request)

    def accept_operation(self, request: Request) -> Response:
        return self._stamped(self._service.accept_operation(request), request)

    def execute_operation(self, operation_id: str, *, interrupt=None) -> Response:
        return self._stamped(self._service.execute_operation(operation_id, interrupt=interrupt))

    def get_operation(self, operation_id: str) -> Response:
        return self._stamped(self._service.get_operation(operation_id))


def _valid_interrupt(interrupt):
    if interrupt is None:
        return True
    import threading
    return isinstance(interrupt, threading.Event)
