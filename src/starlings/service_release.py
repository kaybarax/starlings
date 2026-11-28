"""Composed mirror release operation for the cooperative ClientPort.

This module adapts a typed service request to :mod:`starlings.release`, which
remains the owner of the existing sync/prepare/plan/run/check/promote/publish
sequence. It creates no alternate release rules.
"""

from __future__ import annotations

import json

from . import audit, batches, promotion, release, service_authority, upstream, verifier
from .errors import ApiError
from .service import Request, Response, _failure, execution_interrupt


METHOD = "release.execute"
_EXPECTED_KEYS = {
    "resourceVersion", "policyDigest", "policySource", "releaseRef",
    "expectedLocalReleaseObjectId", "stagingRef", "expectedLocalStagingObjectId",
    "expectedUpstreamReleaseObjectId", "expectedUpstreamStagingObjectId",
    "provenanceDigest",
}
_TRUNK_EXPECTED_KEYS = {
    "resourceVersion", "policyDigest", "policySource", "topology", "targetRef",
    "expectedLocalTargetObjectId", "expectedUpstreamTargetObjectId", "provenanceDigest",
}
_ARGUMENT_KEYS = {
    "releaseMode", "timeoutSeconds", "leaseSeconds", "approvalReview", "allowUnprotected", "ownerLabel", "trunkBatch",
}
_MODES = {"dry-run", "promote", "publish"}

# Full legacy owner output must be captured before the durable operation becomes
# terminal as kind `release.result`, resourceId=operation ID, with the complete
# owner result/error envelope. Its reader must prove the referenced operation
# is release.execute in this authority scope; the operation result stays small.


def _digest(value):
    return type(value) is str and len(value) == 64 and all(
        char in "0123456789abcdef" for char in value
    )


def _object_id(value):
    return value is None or (
        type(value) is str and len(value) in (40, 64)
        and all(char in "0123456789abcdef" for char in value)
    )


def _valid_expected(expected, *, trunk=False):
    if trunk:
        return (
            type(expected) is dict and set(expected) == _TRUNK_EXPECTED_KEYS
            and type(expected.get("resourceVersion")) is int and expected["resourceVersion"] >= 0
            and _digest(expected.get("policyDigest"))
            and expected.get("policySource") == "trusted"
            and expected.get("topology") == "trunk-only"
            and type(expected.get("targetRef")) is str
            and expected["targetRef"].startswith("refs/heads/")
            and len(expected["targetRef"]) <= 512
            and all(_object_id(expected.get(key)) for key in (
                "expectedLocalTargetObjectId", "expectedUpstreamTargetObjectId",
            ))
            and _digest(expected.get("provenanceDigest"))
        )
    return (
        type(expected) is dict and set(expected) == _EXPECTED_KEYS
        and type(expected.get("resourceVersion")) is int and expected["resourceVersion"] >= 0
        and _digest(expected.get("policyDigest"))
        and type(expected.get("policySource")) is str
        and expected["policySource"] in {"local", "trusted"}
        and type(expected.get("releaseRef")) is str
        and expected["releaseRef"].startswith("refs/heads/") and len(expected["releaseRef"]) <= 512
        and type(expected.get("stagingRef")) is str
        and expected["stagingRef"].startswith("refs/heads/") and len(expected["stagingRef"]) <= 512
        and all(_object_id(expected.get(key)) for key in (
            "expectedLocalReleaseObjectId", "expectedLocalStagingObjectId",
            "expectedUpstreamReleaseObjectId", "expectedUpstreamStagingObjectId",
        ))
        and expected["expectedUpstreamReleaseObjectId"] is not None
        and expected["expectedUpstreamStagingObjectId"] is not None
        and _digest(expected.get("provenanceDigest"))
    )


class _FenceRequest:
    """Read-only shape for the existing authority.fence.get owner."""

    def __init__(self, arguments=None):
        self.arguments = arguments or {}
    expected = {}
    idempotency_key = None


class _ReleaseApprovalGrant:
    """Private principal-bound approval adapter for one composed release."""

    def __init__(self, service, fence, review, evaluation):
        self.service = service
        self.fence = fence
        self.review = review
        self.evaluation = evaluation

    def _owner_fence(self, ctx, plan_row, candidate, target):
        if self.fence.trunk:
            branch = self.fence.expected["targetRef"].removeprefix("refs/heads/")
            base = self.fence.expected_local[branch]
            if (plan_row["authority"] != str(self.service.authority)
                    or plan_row["gate"] != "release"
                    or target != self.fence.expected["targetRef"]
                    or candidate.get("target") not in (target, branch)
                    or candidate.get("base") != base):
                raise batches.Failure("stale", "service-fence", "the accepted trunk candidate or base changed")
            policy = verifier.trusted_policy(
                ctx, self.fence.expected["policyDigest"],
            )
            observed = None if policy["authority"]["mode"] == "mirror" else {branch: None}
            upstream._service_fence_check(
                self.fence, self.service.authority, policy, observed,
            )
            return
        release_branch = self.fence.expected["releaseRef"].removeprefix("refs/heads/")
        staging_branch = self.fence.expected["stagingRef"].removeprefix("refs/heads/")
        expected_parents = [
            self.fence.expected_local[release_branch],
            self.fence.expected_local[staging_branch],
        ]
        if (plan_row["authority"] != str(self.service.authority)
                or plan_row["gate"] != "release" or target != self.fence.expected["releaseRef"]
                or candidate.get("target") != self.fence.expected["releaseRef"]
                or list(candidate.get("parents", [])) != expected_parents):
            raise batches.Failure("stale", "service-fence", "the accepted release candidate changed")
        policy = upstream.governing(ctx, self.service.authority, trusted_only=True)
        upstream._service_fence_check(self.fence, self.service.authority, policy)

    def __call__(self, ctx, plan, permit, owner, seconds):
        active = audit.current()
        if (active is None or active[0] is not self.service.context.store
                or active[1].method != METHOD
                or active[1].principal_id != self.service.authority_context.principal_id):
            raise audit.AuditFailure("nested approval requires its bound release operation")
        context = active[1]
        if not any(item.get("rule") == "approval.create" for item in context.authority_evaluations):
            context.authority_evaluations = (*context.authority_evaluations, self.evaluation)
            audit.append(
                self.service.context.store, context, "dispatch-intent",
                expected={"nestedMethod": "approval.create", "planId": plan["plan_id"]},
                authority_evaluations=context.authority_evaluations,
            )
        try:
            status, result = promotion.approve_principal(
                ctx, plan["plan_id"], self.service.authority_context.principal_id,
                86400, self.review, owner=owner, seconds=seconds,
                _release_permit=permit, _service_fence=self._owner_fence,
            )
        except batches.Failure:
            raise
        except Exception:
            raise batches.Failure("failed", "approval-failed", "the trusted principal approval was not recorded") from None
        if status != "ok":
            raise batches.Failure("failed", "approval-failed", "the trusted principal approval was not recorded")
        return result


def validate(service, request, *, check_fence=True, require_key=False):
    """Validate the complete accepted authority fence and bounded arguments."""
    if not isinstance(request, Request) or request.method != METHOD:
        return _failure("invalid_request")
    if require_key and request.idempotency_key is None:
        return _failure("invalid_request")
    if service.authority is None:
        return _failure("unsupported")
    args = request.arguments
    if type(args) is not dict or set(args) - _ARGUMENT_KEYS:
        return _failure("invalid_request")
    mode = args.get("releaseMode", "promote")
    if type(mode) is not str or mode not in _MODES:
        return _failure("invalid_request")
    timeout = args.get("timeoutSeconds")
    if timeout is not None and (type(timeout) is not int or not 1 <= timeout <= 86400):
        return _failure("invalid_request")
    lease = args.get("leaseSeconds", 600)
    if type(lease) is not int or not 1 <= lease <= 86400:
        return _failure("invalid_request")
    review = args.get("approvalReview")
    if review is not None and (type(review) is not str or not review.strip() or len(review) > 512):
        return _failure("invalid_request")
    if "allowUnprotected" in args and type(args["allowUnprotected"]) is not bool:
        return _failure("invalid_request")
    if "ownerLabel" in args and (
            type(args["ownerLabel"]) is not str or not args["ownerLabel"].strip()
            or len(args["ownerLabel"]) > 128):
        return _failure("invalid_request")
    trunk_batch = args.get("trunkBatch")
    if "trunkBatch" in args and (type(trunk_batch) is not str or not trunk_batch or len(trunk_batch) > 128):
        return _failure("invalid_request")
    trunk = "trunkBatch" in args
    if not _valid_expected(request.expected, trunk=trunk):
        return _failure("invalid_request")
    if check_fence:
        observed = service_authority.fence(service, _FenceRequest(
            {"trunkBatch": trunk_batch} if trunk else {},
        ))
        if not observed.ok:
            return observed
        if observed.data != request.expected:
            return _failure("stale_candidate")
    return None


def _bound_fence(service, request):
    """Construct the existing causal authority fence for this accepted release."""
    active = audit.current()
    if (active is None or active[0] is not service.context.store
            or active[1].method != METHOD
            or active[1].principal_id != service.authority_context.principal_id):
        raise audit.AuditFailure("release service requires its current durable release operation")
    evaluations = [item for item in active[1].authority_evaluations if item.get("rule") == METHOD]
    if len(evaluations) != 1 or evaluations[0].get("result") not in {
        "authorized_role", "authorized_policy", "not_enforced_cooperative",
    }:
        raise audit.AuditFailure("release service requires its recorded authority decision")
    fence = service_authority._ServiceDispatchFence(
        service, request.expected, trunk_batch=request.arguments.get("trunkBatch"),
    )
    import hashlib

    canonical = json.dumps(
        {"arguments": request.arguments, "expected": request.expected,
         "principalId": service.authority_context.principal_id},
        sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False,
    )
    fence.request_digest = hashlib.sha256(canonical.encode("ascii")).hexdigest()
    return fence


def _owner_error(exc):
    code = {"stale": "stale_candidate", "invalid": "invalid_request"}.get(
        exc.status, "parked_conflict",
    )
    details = {"ownerStatus": exc.status, "ownerCode": exc.code}
    data = exc.data if type(exc.data) is dict else {}
    owner_detail = data.get("detail") if type(data.get("detail")) is dict else data
    for source, target in (("promotion_id", "promotionId"), ("receipt_id", "receiptId"),
                           ("journal_id", "journalId")):
        value = owner_detail.get(source)
        if type(value) is str and 0 < len(value) <= 128:
            details[target] = value
    window = data.get("release_window")
    if type(window) is dict and type(window.get("id")) is str and len(window["id"]) <= 128:
        details["releaseWindowId"] = window["id"]
    if exc.code == "publish-unconfirmed" or owner_detail.get("publication_state") == "ambiguous":
        code = "ambiguous_publication"
        details["publicationState"] = "ambiguous"
        observed = owner_detail.get("upstream_heads")
        if type(observed) is dict:
            projected = {
                branch: head for branch, head in observed.items()
                if type(branch) is str and len(branch) <= 128
                and _object_id(head) and head is not None
            }
            if projected:
                details["upstreamHeads"] = projected
    elif exc.code == "checks-failed":
        code = "failed_check"
    return Response(False, error=ApiError.create(code, resource_ref=details.get("journalId") or details.get("promotionId"), details=details))


def _capture_result(service, active, status, result, error=None, owner_error=None):
    from . import service_artifacts
    payload = {
        "schema": "starlings.release-result.v1", "operationId": active[1].operation_id,
        "method": METHOD, "status": status,
        "result": result,
        "error": error.to_dict() if error is not None else None,
        "ownerError": owner_error,
    }
    try:
        return service_artifacts.capture_service_result(
            service, kind="release.result", resource_id=active[1].operation_id,
            payload=payload,
        )
    except Exception as exc:
        raise audit.AuditFailure("full release result artifact could not be made durable", active[1]) from exc


def _projection(result, request, status, artifact):
    """Keep the operation terminal bounded; full owner output belongs in an artifact."""
    result = result if type(result) is dict else {}
    value = {"status": status, "releaseMode": request.arguments.get("releaseMode", "promote")}
    value["resultArtifact"] = artifact.to_dict()
    for source, target in (
        ("state", "state"), ("batch", "batch"), ("plan_id", "planId"),
        ("commit", "commit"), ("run_id", "runId"), ("receipt_id", "receiptId"),
        ("promotion_id", "promotionId"), ("approval_authorization_id", "approvalAuthorizationId"),
    ):
        field = result.get(source)
        if type(field) is str and len(field) <= 256:
            value[target] = field
    window = result.get("release_window")
    if type(window) is dict and type(window.get("id")) is str:
        value["releaseWindowId"] = window["id"]
    frozen = result.get("release_inputs")
    if type(frozen) is dict and _digest(frozen.get("digest")):
        value["inputDigest"] = frozen["digest"]
    steps = result.get("steps")
    if type(steps) is list:
        value["completedSteps"] = [item for item in steps if type(item) is str][:16]
    if type(request.arguments.get("ownerLabel")) is str:
        value["ownerLabel"] = request.arguments["ownerLabel"]
    return value


def dispatch(service, request, authority_result):
    """Execute the existing composed release owner under the durable audit scope."""
    error = validate(service, request)
    if error is not None:
        return error
    active = audit.current()
    if (active is None or active[0] is not service.context.store
            or active[1].method != METHOD
            or active[1].principal_id != service.authority_context.principal_id):
        return _failure("parked_conflict")
    fence = _bound_fence(service, request)
    args = request.arguments
    service_approval = None
    if args.get("approvalReview") is not None:
        _, denial = service._authorize("approval.create")
        if denial is not None:
            return Response(False, error=denial)
        service_approval = _ReleaseApprovalGrant(
            service, fence, args["approvalReview"], service._audit_evaluation("approval.create"),
        )
    interrupt = execution_interrupt()
    if interrupt is not None and not hasattr(interrupt, "is_set"):
        return _failure("invalid_request")
    try:
        owner_kwargs = {"batch": args["trunkBatch"]} if "trunkBatch" in args else {}
        status, result = release.release(
            service.context, authority=service.authority, mode=(
                "dry-run" if args.get("releaseMode", "promote") == "dry-run" else
                "publish" if args.get("releaseMode", "promote") == "publish" else None
            ),
            # The private callback records a principal-bound grant through the
            # approval owner; legacy `approve` remains label-only for CLI use.
            approve=None,
            # No client identity label is forwarded to the legacy approval path.
            by=None,
            timeout=args.get("timeoutSeconds"), owner=active[1].operation_id,
            seconds=args.get("leaseSeconds", 600),
            allow_unprotected=args.get("allowUnprotected", False), interrupt=interrupt,
            **owner_kwargs,
            _service_fence=fence, _service_approval=service_approval,
        )
    except batches.Failure as exc:
        response = _owner_error(exc)
        owner_error = {"status": exc.status, "code": exc.code, "message": exc.message}
        if exc.data is not None:
            owner_error["data"] = exc.data
        artifact = _capture_result(
            service, active, exc.status, exc.data, response.error, owner_error,
        )
        error = ApiError.create(
            response.error.code, resource_ref=artifact.resource_id,
            details={**dict(response.error.details or {}), "resultArtifact": artifact.to_dict()},
        )
        return Response(False, error=error)
    except audit.AuditFailure:
        raise
    except Exception:
        # An unexpected owner exception after dispatch may follow an effect;
        # keep the durable operation uncertain instead of asserting failure.
        raise audit.AuditFailure("release owner result is uncertain", active[1])
    artifact = _capture_result(service, active, status, result)
    data = _projection(result, request, status, artifact)
    data["authorityResult"] = authority_result
    return Response(status == "ok", data,
                    None if status == "ok" else ApiError.create("parked_conflict"))
