"""Read-only, authority-bound fences for schema-1 governance CLI adapters."""

from __future__ import annotations

import json

from . import batches, gitops, provenance, service_inspection, service_promotion, verifier
from .contracts import Candidate
from .service import Response, _failure
from .service_compat_results import authority_resource_id


def _argument(request, key):
    value = request.arguments.get(key)
    if (set(request.arguments) != {key} or request.expected or request.idempotency_key is not None
            or type(value) is not str or not value):
        return None
    return value


def _owned_batch(service, batch):
    if service.authority is None:
        return None
    row = service.context.store.connection.execute(
        "SELECT * FROM batches WHERE name = ?", (batch,),
    ).fetchone()
    if row is None or row["authority"] != str(service.authority):
        return None
    return row


def _candidate(value, *, authority, target):
    if type(value) is not dict:
        raise ValueError("candidate record is not an object")
    record = Candidate(
        value["repository"], value["authority"], value["target"], value["base"],
        tuple(value["parents"]), value["tree"], value["commit"],
    )
    if record.to_dict() != value or record.authority != authority or record.target != target:
        raise ValueError("candidate record does not match the owning plan")
    return record


def _trust_fence(service, request):
    commit = _argument(request, "commitId")
    if commit is None or service.authority is None:
        return _failure("invalid_request")
    try:
        policy, _ = verifier.policy_at_commit(service.authority, commit)
        target = f"refs/heads/{policy['staging']}"
        observed = gitops.ref_value(service.authority, target)
        return Response(True, {
            "resourceId": authority_resource_id(service),
            "expectedRef": target,
            "expectedObjectId": observed,
        })
    except (batches.Failure, ValueError, OSError, gitops.GitError):
        return _failure("invalid_request")


def _batch_stage_fence(service, request, *, require_unparked):
    batch = _argument(request, "batch")
    if batch is None:
        return _failure("invalid_request")
    try:
        with service_inspection.read_snapshot(service.context.store):
            row = _owned_batch(service, batch)
            if row is None:
                return _failure("invalid_request")
            target = f"refs/heads/{row['staging']}"
            if require_unparked:
                provenance.assert_unparked(service.context.store, str(service.authority), target)
            baseline = provenance.get_active_baseline(service.context.store, str(service.authority), target)
            head = gitops.ref_value(service.authority, target)
            if type(head) is not str:
                return _failure("stale_candidate")
            return Response(True, {
                "batch": batch,
                "targetRef": target,
                "expected": {
                    "resourceVersion": baseline["version"] if baseline is not None else 0,
                    "expectedRef": target,
                    "expectedObjectId": head,
                },
            })
    except provenance.ProvenanceError as exc:
        return _failure("provenance-parked" if exc.code == "provenance-parked" else "stale_candidate")
    except (ValueError, OSError, KeyError, TypeError, gitops.GitError):
        return _failure("parked_conflict")


def _stage_fence(service, request):
    return _batch_stage_fence(service, request, require_unparked=True)


def _enqueue_fence(service, request):
    return _batch_stage_fence(service, request, require_unparked=False)


def _approval_plan_fence(service, request):
    plan_id = _argument(request, "resourceId")
    if plan_id is None or service.authority is None:
        return _failure("invalid_request")
    try:
        with service_inspection.read_snapshot(service.context.store):
            row = service.context.store.connection.execute(
                "SELECT p.id,p.gate,p.candidate,p.target,p.authority,b.authority AS batch_authority "
                "FROM plans p JOIN batches b ON b.name=p.batch WHERE p.id=?", (plan_id,),
            ).fetchone()
            if (row is None or row["authority"] != str(service.authority)
                    or row["batch_authority"] != str(service.authority)):
                return _failure("invalid_request")
            candidate_data = json.loads(row["candidate"])
            candidate = _candidate(candidate_data, authority=str(service.authority), target=row["target"])
            return Response(True, {
                "resourceId": row["id"], "planId": row["id"], "candidateId": candidate.id,
                "gate": row["gate"], "expectedRef": row["target"],
                "expectedHead": candidate.commit,
            })
    except (ValueError, OSError, KeyError, TypeError, json.JSONDecodeError):
        return _failure("parked_conflict")


def _approval_revoke_fence(service, request):
    approval_id = _argument(request, "resourceId")
    if approval_id is None or service.authority is None:
        return _failure("invalid_request")
    try:
        with service_inspection.read_snapshot(service.context.store):
            grant = service.context.store.connection.execute(
                "SELECT a.plan_id,a.candidate_id,p.gate,p.candidate,p.target,p.authority,b.authority AS batch_authority "
                "FROM approvals a JOIN plans p ON p.id=a.plan_id JOIN batches b ON b.name=p.batch "
                "WHERE a.id=?", (approval_id,),
            ).fetchone()
            if (grant is None or grant["authority"] != str(service.authority)
                    or grant["batch_authority"] != str(service.authority)):
                return _failure("invalid_request")
            candidate_data = json.loads(grant["candidate"])
            candidate = _candidate(candidate_data, authority=str(service.authority), target=grant["target"])
            if candidate.id != grant["candidate_id"]:
                return _failure("stale_candidate")
            plan = service.context.store.connection.execute(
                "SELECT * FROM plans WHERE id=?", (grant["plan_id"],),
            ).fetchone()
            batch = _owned_batch(service, plan["batch"])
            if batch is None:
                return _failure("invalid_request")
            repository = service_promotion.promotion.repository_for(batch, grant["gate"])
            head = gitops.ref_value(repository, grant["target"])
            if type(head) is not str:
                return _failure("stale_candidate")
            return Response(True, {
                "resourceId": approval_id,
                "planId": grant["plan_id"],
                "candidateId": candidate.id,
                "gate": grant["gate"],
                "expectedRef": grant["target"],
                "expectedHead": head,
            })
    except (ValueError, OSError, KeyError, TypeError, json.JSONDecodeError, gitops.GitError):
        return _failure("parked_conflict")


def dispatch(service, request):
    handlers = {
        "policy.trust.fence.get": _trust_fence,
        "candidate.stage.fence.get": _stage_fence,
        "release.enqueue.fence.get": _enqueue_fence,
        "approval.create.fence.get": _approval_plan_fence,
        "approval.revoke.fence.get": _approval_revoke_fence,
    }
    handler = handlers.get(request.method)
    return handler(service, request) if handler is not None else _failure("unsupported")
