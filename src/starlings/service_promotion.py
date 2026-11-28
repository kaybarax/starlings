"""Protected promotion service owner for the cooperative ClientPort.

The request fence is derived from the exact stored plan and current trusted
policy. The legacy promotion owner remains responsible for approvals, receipt
checks, source verification, the journal and the ref transaction.
"""

from __future__ import annotations

import json

from . import audit, batches, gitops, promotion, verifier
from .errors import ApiError
from .service_artifacts import ArtifactError, capture_service_result
from .service import Response, _failure


METHOD = "promotion.promote"
_EXPECTED_KEYS = {
    "resourceVersion", "expectedRef", "expectedObjectId", "policyDigest", "candidateId",
}


def _digest(value):
    return (type(value) is str and len(value) == 64
            and all(char in "0123456789abcdef" for char in value))


def _object_id(value):
    return (type(value) is str and len(value) in (40, 64)
            and all(char in "0123456789abcdef" for char in value))


def _ref(value):
    return type(value) is str and value.startswith("refs/heads/") and 0 < len(value) <= 512


def _plan(service, plan_id):
    row = service.context.store.connection.execute(
        "SELECT * FROM plans WHERE id = ?", (plan_id,),
    ).fetchone()
    if row is None or service.authority is None:
        return None
    batch = service.context.store.connection.execute(
        "SELECT * FROM batches WHERE name = ?", (row["batch"],),
    ).fetchone()
    if batch is None or batch["authority"] != str(service.authority):
        return None
    return row, batch


def _landed_promotion(service, plan_id, receipt_id):
    connection = service.context.store.connection
    if receipt_id is None:
        return connection.execute(
            "SELECT * FROM promotions WHERE plan_id=? AND proof_kind='approval-authorization' "
            "AND state='landed' ORDER BY created DESC LIMIT 1", (plan_id,),
        ).fetchone()
    return connection.execute(
        "SELECT * FROM promotions WHERE plan_id=? AND receipt_id=? AND proof_kind='ci-receipt' "
        "AND state='landed' ORDER BY created DESC LIMIT 1", (plan_id, receipt_id),
    ).fetchone()


def _matches_landed(service, row, batch, candidate, receipt_id, observed):
    landed = _landed_promotion(service, row["id"], receipt_id)
    if landed is None:
        return False
    repository = promotion.repository_for(batch, row["gate"])
    return (
        landed["authority"] == batch["authority"]
        and landed["repository"] == repository
        and landed["target"] == row["target"]
        and landed["candidate_id"] == candidate.get("id")
        and landed["new"] == candidate.get("commit")
        and landed["observed"] == observed
        and observed == candidate.get("commit")
    )


def current_fence(service, plan_id, receipt_id=None):
    """Construct the exact fence for one already-created plan."""
    loaded = _plan(service, plan_id)
    if loaded is None:
        return _failure("invalid_request")
    plan_row, batch = loaded
    try:
        record = json.loads(plan_row["record"])
        candidate = json.loads(plan_row["candidate"])
        trusted = verifier.current_trust(service.context.store.connection, batch["authority"])
    except (TypeError, ValueError):
        return _failure("parked_conflict")
    if (trusted is None or trusted["digest"] != record.get("policy_digest")
            or trusted["digest"] != batch["policy_digest"]):
        return _failure("stale_candidate")
    approval_only = record.get("kind") == "approval-plan"
    if approval_only != (receipt_id is None):
        return _failure("invalid_request")
    if receipt_id is not None:
        receipt = service.context.store.connection.execute(
            "SELECT plan_id FROM receipts WHERE id = ?", (receipt_id,),
        ).fetchone()
        if receipt is None or receipt["plan_id"] != plan_id:
            return _failure("invalid_request")
    repository = promotion.repository_for(batch, plan_row["gate"])
    try:
        observed = gitops.ref_value(repository, plan_row["target"])
    except Exception:
        return _failure("parked_conflict")
    if observed != candidate.get("base"):
        if not _matches_landed(service, plan_row, batch, candidate, receipt_id, observed):
            return _failure("stale_candidate")
    return Response(True, {
        "planId": plan_id,
        "receiptId": receipt_id,
        "resourceVersion": trusted["seq"],
        "expectedRef": plan_row["target"],
        "expectedObjectId": observed,
        "policyDigest": trusted["digest"],
        "candidateId": candidate["id"],
    })


def _fence_state(service, request):
    """Return bound rows and current values, or a stable service failure."""
    args, expected = request.arguments, request.expected
    loaded = _plan(service, args.get("planId"))
    if loaded is None:
        return None, _failure("invalid_request")
    plan_row, batch = loaded
    try:
        plan_record = json.loads(plan_row["record"])
        candidate = json.loads(plan_row["candidate"])
    except (TypeError, ValueError):
        return None, _failure("parked_conflict")
    if (plan_row["target"] != expected["expectedRef"]
            or candidate.get("id") != expected["candidateId"]
            or candidate.get("target") != expected["expectedRef"]):
        return None, _failure("stale_candidate")
    try:
        trusted = verifier.current_trust(service.context.store.connection, batch["authority"])
    except Exception:
        return None, _failure("parked_conflict")
    if (trusted is None or trusted["seq"] != expected["resourceVersion"]
            or trusted["digest"] != expected["policyDigest"]
            or plan_record.get("policy_digest") != expected["policyDigest"]):
        return None, _failure("stale_candidate")
    repository = promotion.repository_for(batch, plan_row["gate"])
    if service.authority is None or not str(repository).strip():
        return None, _failure("unsupported")
    try:
        observed = gitops.ref_value(repository, expected["expectedRef"])
    except Exception:
        return None, _failure("parked_conflict")
    if observed != expected["expectedObjectId"]:
        return None, _failure("stale_candidate")
    if observed != candidate.get("base"):
        if not _matches_landed(
            service, plan_row, batch, candidate, args.get("receiptId"), observed,
        ):
            return None, _failure("stale_candidate")

    receipt_id = args.get("receiptId")
    approval_only = plan_record.get("kind") == "approval-plan"
    if approval_only:
        if receipt_id is not None:
            return None, _failure("invalid_request")
    elif type(receipt_id) is not str or not receipt_id:
        return None, _failure("invalid_request")
    if receipt_id is not None:
        receipt = service.context.store.connection.execute(
            "SELECT plan_id FROM receipts WHERE id = ?", (receipt_id,),
        ).fetchone()
        if receipt is None or receipt["plan_id"] != plan_row["id"]:
            return None, _failure("invalid_request")
    return {
        "plan": plan_row, "batch": batch, "candidate": candidate,
        "trusted": trusted, "repository": repository,
    }, None


def fence(service, request):
    """Read one exact plan/receipt fence without allowing a caller target."""
    args = request.arguments
    if (set(args) - {"planId", "receiptId"} or "planId" not in args
            or request.expected or request.idempotency_key is not None
            or type(args.get("planId")) is not str or not args["planId"]
            or ("receiptId" in args and (type(args["receiptId"]) is not str or not args["receiptId"]))):
        return _failure("invalid_request")
    return current_fence(service, args["planId"], args.get("receiptId"))


def validate(service, request, *, check_fence=True, require_key=False):
    if request.method != METHOD:
        return _failure("invalid_request")
    if require_key and request.idempotency_key is None:
        return _failure("invalid_request")
    args, expected = request.arguments, request.expected
    if (set(args) - {"planId", "receiptId", "allowUnprotected", "owner", "leaseSeconds"}
            or "planId" not in args or set(expected) != _EXPECTED_KEYS):
        return _failure("invalid_request")
    if (type(args["planId"]) is not str or not args["planId"]
            or ("receiptId" in args and (type(args["receiptId"]) is not str or not args["receiptId"]))
            or ("allowUnprotected" in args and type(args["allowUnprotected"]) is not bool)
            or ("owner" in args and (type(args["owner"]) is not str or not args["owner"].strip() or len(args["owner"]) > 128))
            or ("leaseSeconds" in args and (type(args["leaseSeconds"]) is not int or not 1 <= args["leaseSeconds"] <= 86400))):
        return _failure("invalid_request")
    if (type(expected["resourceVersion"]) is not int or expected["resourceVersion"] < 1
            or not _ref(expected["expectedRef"])
            or not _object_id(expected["expectedObjectId"])
            or not _digest(expected["policyDigest"])
            or type(expected["candidateId"]) is not str or not expected["candidateId"]):
        return _failure("invalid_request")
    loaded = _plan(service, args["planId"])
    if loaded is None:
        return _failure("invalid_request")
    row, _batch = loaded
    try:
        is_approval_only = json.loads(row["record"]).get("kind") == "approval-plan"
    except (TypeError, ValueError):
        return _failure("parked_conflict")
    if is_approval_only != (args.get("receiptId") is None):
        return _failure("invalid_request")
    if not check_fence:
        # Shape and binding are still checked for an identical idempotent replay.
        return None
    _, error = _fence_state(service, request)
    return error


def _owner_fence_guard(service, expected, plan_id, receipt_id):
    """Create an internal guard; no executable object crosses the request API."""
    def guard(ctx, plan_row, candidate, target):
        if plan_row["id"] != plan_id or target != expected["expectedRef"]:
            raise batches.Failure("stale", "service-fence-stale", "the accepted promotion identity changed")
        current_plan = ctx.store.connection.execute(
            "SELECT * FROM plans WHERE id = ?", (plan_id,),
        ).fetchone()
        if (current_plan is None or current_plan["record"] != plan_row["record"]
                or current_plan["candidate"] != plan_row["candidate"]
                or current_plan["target"] != target
                or candidate.get("id") != expected["candidateId"]):
            raise batches.Failure("stale", "service-fence-stale", "the accepted plan or candidate changed")
        trusted = verifier.current_trust(ctx.store.connection, plan_row["authority"])
        if (trusted is None or trusted["seq"] != expected["resourceVersion"]
                or trusted["digest"] != expected["policyDigest"]):
            raise batches.Failure("stale", "service-fence-stale", "the accepted trusted policy version changed")
        repository = promotion.repository_for(
            batches.load_batch(ctx.store.connection, plan_row["batch"]), plan_row["gate"],
        )
        observed = gitops.ref_value(repository, target)
        if observed != expected["expectedObjectId"]:
            raise batches.Failure("stale", "service-fence-stale", "the accepted target head changed")
        if expected["expectedObjectId"] != candidate.get("base"):
            loaded = _plan(service, plan_id)
            if loaded is None or not _matches_landed(
                service, plan_row, loaded[1], candidate, receipt_id, observed,
            ):
                raise batches.Failure("stale", "service-fence-stale", "the accepted head is not this plan's recorded landing")
        if receipt_id is not None:
            receipt = ctx.store.connection.execute(
                "SELECT plan_id FROM receipts WHERE id = ?", (receipt_id,),
            ).fetchone()
            if receipt is None or receipt["plan_id"] != plan_id:
                raise batches.Failure("invalid", "invalid-receipt", "the accepted receipt no longer belongs to this plan")
    return guard


def _safe_projection(value):
    if type(value) is not dict:
        return {}
    result = {}
    names = {
        "plan_id": "planId", "receipt_id": "receiptId", "promotion_id": "promotionId",
        "proof_kind": "proofKind", "quality_checks": "qualityChecks", "target": "targetRef",
    }
    for key in ("plan_id", "receipt_id", "promotion_id", "state", "proof_kind",
                "quality_checks", "target", "gate", "repeated"):
        item = value.get(key)
        if type(item) is str and len(item) <= 512:
            result[names.get(key, key)] = item
        elif type(item) is bool:
            result[names.get(key, key)] = item
    for key in ("landed",):
        item = value.get(key)
        if type(item) is dict:
            landed = {}
            for name in ("commit", "tree"):
                child = item.get(name)
                if _object_id(child):
                    landed[name] = child
            parents = item.get("parents")
            if type(parents) is list and len(parents) <= 2 and all(_object_id(parent) for parent in parents):
                landed["parents"] = parents
            result[key] = landed
    return result


def _owner_failure(exc):
    if not isinstance(exc, batches.Failure):
        return _failure("parked_conflict")
    if exc.status == "invalid":
        code = "invalid_request"
    elif exc.status == "failed":
        code = "failed_check"
    elif exc.status == "stale":
        code = "stale_candidate"
    elif exc.status == "blocked" and exc.code in {"approval-required", "policy-denied"}:
        code = "policy_denied"
    elif exc.status == "blocked":
        code = "parked_conflict"
    elif exc.status == "pending":
        code = "parked_conflict"
    else:
        code = "parked_conflict"
    details = {"ownerStatus": exc.status, "ownerCode": exc.code}
    reference = exc.data.get("promotion_id") if type(exc.data) is dict else None
    if type(reference) is str and 0 < len(reference) <= 128:
        details["promotionId"] = reference
    receipt = exc.data.get("receipt_id") if type(exc.data) is dict else None
    if type(receipt) is str and 0 < len(receipt) <= 128:
        details["receiptId"] = receipt
    return Response(False, error=ApiError.create(code, resource_ref=reference, details=details))


def _capture_owner_result(service, plan_id, payload, *, promotion_id=None):
    try:
        artifact = capture_service_result(
            service, kind="promotion.result", resource_id=plan_id, payload=payload,
        )
    except ArtifactError as exc:
        reason = exc.code if type(exc.code) is str and len(exc.code) <= 64 else "artifact_invalid_content"
        details = {"reason": reason}
        if type(promotion_id) is str and 0 < len(promotion_id) <= 128:
            details["promotionId"] = promotion_id
        return None, Response(False, error=ApiError.create(
            "parked_conflict", resource_ref=promotion_id, details=details,
        ))
    return artifact.to_dict(), None


def _owner_failure_with_artifact(service, plan_id, exc):
    data = exc.data if type(exc.data) is dict else None
    promotion_id = data.get("promotion_id") if data is not None else None
    receipt_id = data.get("receipt_id") if data is not None else None
    payload = {
        "status": exc.status,
        "error": {"code": exc.code, "message": exc.message},
        "data": data,
    }
    artifact_ref, failure = _capture_owner_result(service, plan_id, payload, promotion_id=promotion_id)
    if failure is not None:
        return failure
    response = _owner_failure(exc)
    details = dict(response.error.details or {})
    details["resultArtifact"] = artifact_ref
    if type(receipt_id) is str and len(receipt_id) <= 128:
        details["receiptId"] = receipt_id
    return Response(False, error=ApiError.create(
        response.error.code, resource_ref=response.error.remediation.resource_ref, details=details,
    ))


def dispatch(service, request, authority_result):
    error = validate(service, request)
    if error is not None:
        return error
    state, error = _fence_state(service, request)
    if error is not None:
        return error
    operation = audit.current()
    if (operation is None or operation[0] is not service.context.store
            or operation[1].method != METHOD):
        return _failure("parked_conflict")
    args = request.arguments
    owner = operation[1].operation_id
    try:
        status, result = promotion.promote(
            service.context, args["planId"], args.get("receiptId"),
            owner=args.get("owner") or owner, seconds=args.get("leaseSeconds", 600),
            allow_unprotected=args.get("allowUnprotected", False),
            _service_fence=_owner_fence_guard(
                service, request.expected, args["planId"], args.get("receiptId"),
            ),
        )
    except batches.Failure as exc:
        return _owner_failure_with_artifact(service, args["planId"], exc)
    except audit.AuditFailure:
        raise
    except Exception:
        return _failure("parked_conflict")
    artifact_ref, failure = _capture_owner_result(
        service, args["planId"], {"status": status, "data": result},
        promotion_id=result.get("promotion_id"),
    )
    if failure is not None:
        return failure
    projection = _safe_projection(result)
    projection["status"] = status
    projection["authorityResult"] = authority_result
    projection["resultArtifact"] = artifact_ref
    if result.get("promotion_id"):
        projection["promotionJournalRef"] = result["promotion_id"]
    return Response(True, projection)
