"""Read-only, authority-bound fence projections for test-weakening operations."""

from __future__ import annotations

import json
import re
from pathlib import Path

from . import gitops, promotion
from . import weakening
from .contracts import Candidate, plan_from_dict
from .service import Response, _failure
from .refs import HEADS_PREFIX, valid_heads_ref

_COMPARISON_ID = re.compile(r"test-weakening-comparison:[0-9a-f]{64}\Z")
_CANDIDATE_ID = re.compile(r"candidate:[0-9a-f]{64}\Z")
_APPROVAL_ID = re.compile(r"test-weakening-approval:[0-9a-f]{64}\Z")
_MAX_ID = 128


def _accepted_target_ref(target):
    """Validate heads refs strictly while preserving the internal namespace rule."""
    if type(target) is not str or len(target) > 512:
        return False
    if target.startswith(HEADS_PREFIX):
        return valid_heads_ref(target)
    return target.startswith("refs/starlings/")


def fence(service, request):
    """Return only the stored mutation arguments and current expected fence.

    Resolve one exact plan for approval, or one exact approval resource for
    revocation. Authority is resolved from the trusted
    service binding and immutable stored plan linkage, never from the request.
    """
    args = request.arguments
    if request.expected or type(args) is not dict:
        return _failure("invalid_request")
    if set(args) == {"planId"}:
        plan_id = args["planId"]
        if type(plan_id) is not str or not plan_id or len(plan_id) > 256:
            return _failure("invalid_request")
        return _approval_fence(service, plan_id)
    if set(args) == {"resourceId"}:
        approval_id = args["resourceId"]
        if (type(approval_id) is not str or len(approval_id) > _MAX_ID
                or not _APPROVAL_ID.fullmatch(approval_id)):
            return _failure("invalid_request")
        return _revocation_fence(service, approval_id)
    return _failure("invalid_request")


def _linked_plan(service, comparison_id, candidate_id):
    if service.authority is None:
        return None
    connection = service.context.store.connection
    row = connection.execute(
        "SELECT p.id,p.candidate,p.candidate_id AS plan_candidate_id,p.record AS plan_record,"
        "p.target,p.authority,p.batch,p.gate,b.authority AS batch_authority,"
        "b.project AS batch_project,pc.comparison_id,"
        "c.id AS stored_comparison_id,c.candidate_id AS stored_candidate_id,"
        "c.policy_digest,c.binding_fingerprint,c.status,c.record "
        "FROM plan_weakening_comparisons pc "
        "JOIN plans p ON p.id=pc.plan_id "
        "JOIN batches b ON b.name=p.batch "
        "JOIN test_weakening_comparisons c ON c.id=pc.comparison_id "
        "WHERE pc.comparison_id=? AND p.candidate_id=? AND p.authority=? "
        "ORDER BY p.created,p.id LIMIT 1",
        (comparison_id, candidate_id, str(service.authority)),
    ).fetchone()
    return row


def _validated_comparison(row, comparison_id, candidate_id):
    try:
        record = weakening.TestWeakeningComparison.from_dict(json.loads(row["record"]))
        candidate_value = json.loads(row["candidate"])
        if type(candidate_value) is not dict or type(candidate_value.get("parents")) is not list:
            return None, None
        candidate = Candidate(
            candidate_value["repository"], candidate_value["authority"],
            candidate_value["target"], candidate_value["base"],
            tuple(candidate_value["parents"]), candidate_value["tree"],
            candidate_value["commit"],
        )
        plan_model = plan_from_dict(json.loads(row["plan_record"]))
    except (KeyError, TypeError, ValueError, json.JSONDecodeError):
        return None, None
    if (candidate_value != candidate.to_dict() or candidate.id != candidate_id
            or record.id != comparison_id or record.candidate_id != candidate_id
            or row["stored_comparison_id"] != comparison_id
            or row["stored_candidate_id"] != candidate_id
            or row["plan_candidate_id"] != candidate_id
            or row["policy_digest"] != record.policy_digest
            or row["binding_fingerprint"] != record.binding_fingerprint
            or row["status"] != record.comparison.get("status")
            or plan_model.id != row["id"] or plan_model.candidate_id != candidate_id
            or plan_model.gate != row["gate"]
            or plan_model.policy_digest != record.policy_digest
            or row["batch_authority"] != row["authority"]
            or candidate.authority != row["authority"]
            or candidate.repository != row["batch_project"]
            or candidate.target != row["target"]
            or record.base != candidate.base or record.head != candidate.commit):
        return None, None
    # Weakening comparisons are supported only for a content-addressed plan
    # that records the exact protected check-port binding used to compare it.
    if plan_model.schema not in (3, 5):
        return None, None
    port_run = plan_model.check_port_run
    if (port_run.get("candidate_id") != candidate.id
            or port_run.get("base") != candidate.base
            or port_run.get("head") != candidate.commit
            or port_run.get("binding_fingerprint") != record.binding_fingerprint):
        return None, None
    target = row["target"]
    if (record.comparison.get("status") not in {"compared", "incomplete", "unsupported"}
            or not _accepted_target_ref(target)):
        return None, None
    return record, candidate


def _approval_fence(service, plan_id):
    if service.authority is None:
        return _failure("invalid_request")
    connection = service.context.store.connection
    plan = connection.execute(
        "SELECT id,candidate,target,authority,batch,gate FROM plans WHERE id=? AND authority=?",
        (plan_id, str(service.authority)),
    ).fetchone()
    if plan is None:
        return _failure("invalid_request")
    links = connection.execute(
        "SELECT comparison_id FROM plan_weakening_comparisons WHERE plan_id=? ORDER BY comparison_id LIMIT 2",
        (plan_id,),
    ).fetchall()
    if len(links) != 1:
        return _failure("invalid_request", details={"reason": "weakening_comparison_missing" if not links else "weakening_comparison_ambiguous"})
    comparison_id = links[0]["comparison_id"]
    try:
        candidate_id = json.loads(plan["candidate"])["id"]
    except (TypeError, ValueError, KeyError, json.JSONDecodeError):
        return _failure("parked_conflict")
    if type(candidate_id) is not str or not _CANDIDATE_ID.fullmatch(candidate_id):
        return _failure("parked_conflict")
    row = _linked_plan(service, comparison_id, candidate_id)
    if row is None or row["id"] != plan_id:
        return _failure("invalid_request")
    record, candidate = _validated_comparison(row, comparison_id, candidate_id)
    if record is None:
        return _failure("parked_conflict")
    return Response(True, {
        "operation": "approve",
        "comparisonId": comparison_id,
        "candidateId": candidate_id,
        "expectedRef": row["target"],
        "expectedHead": candidate.commit,
        "comparisonStatus": record.comparison["status"],
    })


def _revocation_fence(service, approval_id):
    if service.authority is None:
        return _failure("invalid_request")
    connection = service.context.store.connection
    grant = connection.execute(
        "SELECT id,comparison_id,candidate_id,identity_kind,revoked_at,record "
        "FROM test_weakening_approvals WHERE id=?",
        (approval_id,),
    ).fetchone()
    if grant is None or grant["identity_kind"] != "trusted-principal" or grant["revoked_at"] is not None:
        return _failure("invalid_request")
    comparison_id, candidate_id = grant["comparison_id"], grant["candidate_id"]
    if (type(comparison_id) is not str or not _COMPARISON_ID.fullmatch(comparison_id)
            or type(candidate_id) is not str or not _CANDIDATE_ID.fullmatch(candidate_id)):
        return _failure("parked_conflict")
    row = _linked_plan(service, comparison_id, candidate_id)
    if row is None:
        return _failure("invalid_request")
    comparison, candidate = _validated_comparison(row, comparison_id, candidate_id)
    if comparison is None:
        return _failure("parked_conflict")
    try:
        approval = weakening.TestWeakeningApproval.from_dict(json.loads(grant["record"]))
        from . import batches
        batch = batches.load_batch(connection, row["batch"])
        repository = promotion.repository_for(batch, row["gate"])
        current_head = gitops.resolve(Path(repository), row["target"])
    except Exception:
        return _failure("parked_conflict")
    if (approval.id != approval_id or approval.comparison_id != comparison_id
            or approval.candidate_id != candidate_id or current_head is None
            or not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", current_head)):
        return _failure("parked_conflict")
    return Response(True, {
        "operation": "revoke",
        "resourceId": approval_id,
        "comparisonId": comparison_id,
        "candidateId": candidate_id,
        "expectedRef": row["target"],
        "expectedHead": current_head,
        "grantStatus": "live" if approval.expires_at > service.context.store.clock() else "expired",
    })
