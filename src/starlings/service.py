"""Provisional in-process authority service and cooperative client port.

The request objects here are deliberately internal and typed. They are not the
wire API: negotiation and audit events remain later work. Durable operation
handles and client idempotency are managed here; domain effects stay in owners.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from importlib.resources import files
import json
from pathlib import Path
import secrets
from typing import Mapping, Protocol

from . import audit, batches, gitops, promotion, provenance, staging_queue, verifier, weakening
from .errors import ApiError
from .operations import (
    MAX_IDEMPOTENCY_KEY_LENGTH,
    IdempotencyConflict,
    InvalidOperation,
    OperationManager,
    current_dispatch_admission,
    snapshot_request,
)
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


@dataclass(frozen=True)
class Response:
    ok: bool
    data: Mapping[str, object] | None = None
    error: ServiceError | None = None
    operation_handle: Mapping[str, object] | None = None


class ClientPort(Protocol):
    def call(self, request: Request) -> Response: ...
    def submit(self, request: Request) -> Response: ...
    def accept_operation(self, request: Request) -> Response: ...
    def execute_operation(self, operation_id: str) -> Response: ...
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


def _failure(code, message=None, remediation=None, *, resource_ref=None, details=None):
    # Caller text may include an untrusted method, ref or exception string.
    # Public messages and remediation always come from the owned stable catalog.
    return Response(False, error=ServiceError.create(code, resource_ref=resource_ref, details=details))


class AuthorityService:
    """Dispatch a deliberately small supported surface to existing owners."""

    def __init__(self, context, authority_context: AuthorityContext, authority=None):
        self.context = context
        self.authority_context = authority_context
        self.authority = Path(authority).resolve(strict=True) if authority is not None else None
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

    @property
    def supported_methods(self):
        return frozenset({
            "capabilities.get", "resource.list", "policy.trust",
            "provenance.baseline.set", "history.accept_out_of_band",
            "approval.create", "approval.revoke", "candidate.stage", "release.enqueue",
            "test_weakening.approve", "test_weakening.revoke",
        })

    def capabilities(self):
        mode = self.authority_context.mode
        return {
            "serviceMode": mode.deployment_mode,
            "modeGeneration": mode.generation,
            "modeConfigurationDigest": mode.digest,
            "modeSource": mode.source,
            "capabilityIds": ["authority.service.in_process.v1", "authority.operations.durable.v1"],
            "supportedMethods": sorted(self.supported_methods),
            "deferredFeatures": ["socket_transport", "mcp_adapter"],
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
        return entry["authority"]

    def _authorize(self, method, request=None):
        entry = _AUTHORITY_MATRIX.get(method)
        if entry is None:
            return None, ServiceError.create("unsupported")
        authority = self._required_authority(method, request)
        mode = self.authority_context.mode.deployment_mode
        if authority == "uid-0":
            if mode == "cooperative" and self.authority_context.local_state_owner:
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
        decision, denial = self._authorize(method, request)
        authority = self._required_authority(method, request)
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
        if isinstance(request, Request) and request.method in {"history.accept_out_of_band", "candidate.stage", "release.enqueue"}:
            return self.submit(request)
        if isinstance(request, Request) and request.method in {"approval.create", "approval.revoke", "test_weakening.approve", "test_weakening.revoke"}:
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
        if request.method == "resource.list":
            try:
                return self._list_resources(request)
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
        if request.method in {"approval.create", "approval.revoke"}:
            return self._approval(request, authority_result)
        if request.method in {"test_weakening.approve", "test_weakening.revoke"}:
            return self._test_weakening(request, authority_result)
        return _failure("unsupported", f"method {request.method!r} is not implemented")

    def accept_operation(self, request: Request) -> Response:
        """Durably accept a supported mutation without starting its owner."""
        try:
            request, _, _ = snapshot_request(request)
        except InvalidOperation as exc:
            return _failure("invalid_request", str(exc))
        invalid = self._validate_request(request)
        if invalid:
            return _failure("invalid_request", invalid)
        if request.method not in {"policy.trust", "provenance.baseline.set", "history.accept_out_of_band", "approval.create", "approval.revoke", "test_weakening.approve", "test_weakening.revoke", "candidate.stage", "release.enqueue"}:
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
        if set(request.arguments) != {"batch", "laneIds"} or set(request.expected) != {"resourceVersion", "expectedRef", "expectedObjectId"}:
            return _failure("invalid_request")
        batch, lanes = request.arguments["batch"], request.arguments["laneIds"]
        if (type(batch) is not str or not batch or type(lanes) is not list or not lanes
                or any(type(lane) is not str or not lane for lane in lanes) or len(set(lanes)) != len(lanes)):
            return _failure("invalid_request")
        row = self.context.store.connection.execute("SELECT * FROM batches WHERE name = ?", (batch,)).fetchone()
        if row is None or self.authority is None or row["authority"] != str(self.authority):
            return _failure("invalid_request")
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

    def _admit_operation_dispatch(self, connection, row, request_value, audit_context):
        if row["method"] != "candidate.stage":
            return None
        request = Request(row["method"], request_value["arguments"], request_value["expected"], row["idempotency_key"])
        validation = self._validate_candidate_stage_request(request)
        if validation is not None:
            return {"terminal": OperationManager._response_value(validation)}
        authority = str(self.authority)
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
            owner=row["id"], seconds=600, principal_id=row["principal_id"],
            mode_generation=row["mode_generation"],
            mode_configuration_digest=audit_context.configuration_digest,
            audit_context=audit_context,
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
        try:
            status, result = batches.stage(
                self.context, request.arguments["batch"], request.arguments["laneIds"],
                owner=audit_context.operation_id, allow_unprotected=False,
                _admitted_lease=lease, _expected_head=request.expected["expectedObjectId"],
            )
        except batches.Failure as exc:
            code = "stale_candidate" if exc.status == "stale" else ("invalid_request" if exc.status == "invalid" else "parked_conflict")
            return _failure(code)
        finally:
            # The owner normally releases the lease in its own finally. This
            # exact-token cleanup also covers failures before its lease guard
            # (for example hook policy refusal); it cannot delete a replacement.
            staging_queue.release_unstarted_admission(admission, store=self.context.store)
        return Response(True, {"status": status, "value": result})

    def _cleanup_dispatch_admission(self, admission):
        staging_queue.release_unstarted_admission(admission, store=self.context.store)

    def submit(self, request: Request) -> Response:
        """Accept and execute one operation while returning its durable handle."""
        accepted = self.accept_operation(request)
        if not accepted.ok:
            return accepted
        operation_id = accepted.data["operation"]["id"]
        return self.execute_operation(operation_id)

    def execute_operation(self, operation_id: str) -> Response:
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
        if type(expected["expectedRef"]) is not str or not expected["expectedRef"].startswith(("refs/heads/", "refs/starlings/")):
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
        allowed = {"resourceId", "candidateId", "gate", "reviewRef", "expiresIn", "reason"}
        required = {"resourceId", "candidateId", "gate"}
        if set(request.arguments) - allowed or not required.issubset(request.arguments):
            return _failure("invalid_request")
        if set(request.expected) != {"expectedRef", "expectedHead"}:
            return _failure("invalid_request")
        args, expected = request.arguments, request.expected
        if any(type(args[key]) is not str or not args[key].strip() for key in ("resourceId", "candidateId", "gate")):
            return _failure("invalid_request")
        if args["gate"] not in ("task", "staging", "release"):
            return _failure("invalid_request")
        if type(expected["expectedRef"]) is not str or not expected["expectedRef"].startswith(("refs/heads/", "refs/starlings/")):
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
            else:
                batch = batches.load_batch(self.context.store.connection, plan["batch"])
                repository = promotion.repository_for(batch, plan["gate"])
                if gitops.resolve(Path(repository), expected["expectedRef"]) != head:
                    return _failure("stale_candidate")
            if request.method == "approval.create" and json.loads(plan["record"]).get("kind") != "approval-plan":
                return _failure("policy_denied")
        return None

    def _approval(self, request, authority_result):
        validation = self._validate_approval_request(request)
        if validation is not None:
            return validation
        args = request.arguments
        audit_context = audit.current()
        if audit_context is None or audit_context[0] is not self.context.store or audit_context[1].method != request.method:
            return _failure("parked_conflict")
        operation = audit_context[1]
        try:
            if request.method == "approval.create":
                status, result = promotion.approve_principal(
                    self.context, args["resourceId"], self.authority_context.principal_id,
                    args.get("expiresIn", 86400), args.get("reviewRef"), owner=operation.operation_id,
                )
            else:
                status, result = promotion.revoke(
                    self.context, args["resourceId"], owner=operation.operation_id,
                    expected_ref=request.expected["expectedRef"],
                    expected_head=request.expected["expectedHead"],
                )
        except batches.Failure as exc:
            return _failure("stale_candidate" if exc.status == "stale" else "policy_denied" if exc.status == "blocked" else "invalid_request")
        except audit.AuditFailure:
            raise
        except Exception:
            return _failure("parked_conflict")
        return Response(True, {**result, "authorityResult": authority_result})

    def _validate_trust_request(self, request, *, check_head=True, require_key=False):
        if require_key and request.idempotency_key is None:
            return _failure("invalid_request", "policy.trust requires an idempotency key")
        allowed = {"commitId", "reviewRef", "supersedes"}
        if set(request.arguments) - allowed or not {"commitId", "reviewRef"}.issubset(request.arguments):
            return _failure("invalid_request", "policy.trust arguments have an invalid shape")
        if set(request.expected) != {"expectedRef", "expectedObjectId"}:
            return _failure("invalid_request", "policy.trust requires an exact expected ref and object id")
        if self.authority is None:
            return _failure("unsupported", "policy.trust has no authority bound to this service")
        ref, expected_head = request.expected["expectedRef"], request.expected["expectedObjectId"]
        if type(ref) is not str or not ref.startswith("refs/heads/"):
            return _failure("invalid_request", "expectedRef must name a branch")
        if type(expected_head) is not str or len(expected_head) not in (40, 64) or any(c not in "0123456789abcdef" for c in expected_head):
            return _failure("invalid_request", "expectedObjectId must be a complete Git object id")
        if type(request.arguments["commitId"]) is not str or type(request.arguments["reviewRef"]) is not str or not request.arguments["reviewRef"].strip():
            return _failure("invalid_request", "commitId and reviewRef must be nonempty strings")
        supersedes = request.arguments.get("supersedes")
        if supersedes is not None and type(supersedes) is not str:
            return _failure("invalid_request", "supersedes must be a string when provided")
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
        try:
            status, value = verifier.trust(
                self.context,
                self.authority,
                commit,
                review,
                supersedes=supersedes,
            )
        except batches.Failure as exc:
            code = "policy_denied" if exc.status == "denied" else "invalid_request"
            return _failure(code, "policy.trust was rejected by the policy owner")
        return Response(True, {"status": status, "value": value, "authorityResult": authority_result})

    def _list_resources(self, request):
        if set(request.arguments) != {"batch", "resourceType"} or request.expected:
            return _failure("invalid_request", "resource.list requires batch and resourceType")
        batch, resource_type = request.arguments["batch"], request.arguments["resourceType"]
        if type(batch) is not str or not batch:
            return _failure("invalid_request", "batch must be a nonempty string")
        if resource_type not in ("lane", "assignment", "candidate"):
            return _failure("unsupported", f"resource type {resource_type!r} is not supported")
        try:
            status, data = batches.status(self.context, batch)
        except batches.Failure:
            return _failure("invalid_request", "resource query was rejected by the current owner")
        keys = {"lane": "lanes", "assignment": "tasks", "candidate": "candidates"}
        return Response(True, {"resourceType": resource_type, "items": data[keys[resource_type]]})


class InProcessClient:
    """Cooperative client-port implementation for the same service object."""

    def __init__(self, service: AuthorityService):
        self._service = service

    def call(self, request: Request) -> Response:
        return self._service.call(request)

    def submit(self, request: Request) -> Response:
        return self._service.submit(request)

    def accept_operation(self, request: Request) -> Response:
        return self._service.accept_operation(request)

    def execute_operation(self, operation_id: str) -> Response:
        return self._service.execute_operation(operation_id)

    def get_operation(self, operation_id: str) -> Response:
        return self._service.get_operation(operation_id)
