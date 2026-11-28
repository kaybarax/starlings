"""Bounded public quality operations behind :mod:`starlings.service`.

This module translates typed ClientPort requests to the existing plan, runner
and verifier owners. It deliberately returns projections rather than SQLite
rows, raw receipt signatures, or state-directory paths.
"""

from __future__ import annotations

import hashlib
import json
import re

from . import audit, batches, gitops, runner, verifier
from .errors import ApiError
from .service_artifacts import ArtifactError, ArtifactRef, capture_service_result, read_service_result_page
from .service import Response, _failure


def _digest(value):
    return type(value) is str and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def _ref(value):
    return type(value) is str and value.startswith("refs/heads/") and len(value) <= 512


def _object_id(value):
    return type(value) is str and len(value) in (40, 64) and all(c in "0123456789abcdef" for c in value)


_ABSOLUTE_PATH = re.compile(r"(?<![\w])(?:[A-Za-z]:)?[/\\](?:[^\s,;:]+[/\\])*[^\s,;:]*")


def _safe_reason(value):
    return _ABSOLUTE_PATH.sub("[path]", value).replace("\n", " ").replace("\r", " ")[:256]


def run_fingerprint(row):
    """Opaque digest of immutable run identity; mutable state is excluded."""
    payload = {
        "id": row["id"], "planId": row["plan_id"], "owner": row["owner"],
        # The timestamp stays server-side and is normalized without exposing a
        # float in the request or response contract.
        "started": format(row["started"], ".17g"),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return "sha256:" + hashlib.sha256(canonical.encode("ascii")).hexdigest()


def _batch(service, batch):
    row = service.context.store.connection.execute(
        "SELECT * FROM batches WHERE name = ?", (batch,),
    ).fetchone()
    if row is None or service.authority is None or row["authority"] != str(service.authority):
        return None
    return row


def _trust_fence(service, batch_row):
    trusted = verifier.current_trust(service.context.store.connection, batch_row["authority"])
    if trusted is None or trusted["digest"] != batch_row["policy_digest"]:
        return None
    return trusted


def fence(service, request):
    """Read only inputs needed to construct an exact ``plan.create`` fence."""
    if (set(request.arguments) - {"batch", "gate", "candidateId"}
            or request.expected or type(request.arguments.get("batch")) is not str
            or type(request.arguments.get("gate")) is not str):
        return _failure("invalid_request")
    batch, gate = request.arguments["batch"], request.arguments["gate"]
    candidate_id = request.arguments.get("candidateId")
    if not batch or gate not in ("task", "staging", "release"):
        return _failure("invalid_request")
    if candidate_id is not None and (type(candidate_id) is not str or not candidate_id):
        return _failure("invalid_request")
    row = _batch(service, batch)
    if row is None:
        return _failure("invalid_request")
    trusted = _trust_fence(service, row)
    if trusted is None:
        return _failure("stale_candidate")
    policy = verifier.trusted_policy(service.context, trusted["digest"])
    try:
        if gate == "release":
            if candidate_id is not None:
                return _failure("invalid_request")
            target = f"refs/heads/{policy['release']}"
            staging = f"refs/heads/{policy['staging']}"
            observed = gitops.ref_value(service.authority, target)
            staging_head = gitops.ref_value(service.authority, staging)
            if not _object_id(observed) or not _object_id(staging_head):
                return _failure("stale_candidate")
            return Response(True, {
                "batch": batch, "gate": gate, "candidateId": None,
                "resourceVersion": trusted["seq"], "policyDigest": trusted["digest"],
                "expectedRef": target, "expectedObjectId": observed,
                "stagingRef": staging, "expectedStagingObjectId": staging_head,
            })
        if gate == "task":
            candidate, _, _ = verifier.task_candidate(service.context.store.connection, row, candidate_id)
        else:
            candidate, _, _ = verifier.staging_candidate(service.context.store.connection, row, candidate_id)
        expected = gitops.ref_value(service.authority, candidate.target)
        if not _ref(candidate.target) or not _object_id(expected):
            return _failure("stale_candidate")
        return Response(True, {
            "batch": batch, "gate": gate, "candidateId": candidate.id,
            "resourceVersion": trusted["seq"], "policyDigest": trusted["digest"],
            "expectedRef": candidate.target, "expectedObjectId": expected,
        })
    except batches.Failure as exc:
        return _owner_failure(exc)


def _owner_failure(exc):
    if isinstance(exc, batches.Failure):
        code = {
            "invalid": "invalid_request", "stale": "stale_candidate",
            "failed": "failed_check", "pending": "parked_conflict",
            "blocked": "policy_denied", "conflict": "stale_candidate",
            "parked": "parked_conflict",
        }.get(exc.status, "parked_conflict")
        details = None
        if type(exc.data) is dict:
            # Keep only known bounded public diagnostics. Owner text can contain
            # local paths and is never copied into the public error response.
            details = {key: exc.data[key] for key in (
                "run_id", "receipt_id", "plan_id", "status", "outcome",
                "check_id", "exit_code",
            ) if key in exc.data and type(exc.data[key]) in (int, bool, type(None))
                or key in exc.data and type(exc.data[key]) is str and len(exc.data[key]) <= 128}
            if details:
                details["diagnostic"] = "owner_rejected_request"
        return Response(False, error=ApiError.create(code, details=details))
    return _failure("parked_conflict")


def _expected_plan_fence(service, request, batch_row, trusted):
    args, expected = request.arguments, request.expected
    gate, candidate_id = args["gate"], args.get("candidateId")
    if gate == "release":
        if candidate_id is not None:
            return False
        policy = verifier.trusted_policy(service.context, trusted["digest"])
        target = f"refs/heads/{policy['release']}"
        staging = f"refs/heads/{policy['staging']}"
        return (
            expected["expectedRef"] == target
            and gitops.ref_value(service.authority, target) == expected["expectedObjectId"]
            and expected["stagingRef"] == staging
            and gitops.ref_value(service.authority, staging) == expected["expectedStagingObjectId"]
        )
    try:
        if gate == "task":
            candidate, _, _ = verifier.task_candidate(service.context.store.connection, batch_row, candidate_id)
        else:
            candidate, _, _ = verifier.staging_candidate(service.context.store.connection, batch_row, candidate_id)
    except batches.Failure:
        return False
    return (
        candidate.id == expected["candidateId"]
        and (candidate_id is None or candidate.id == candidate_id)
        and candidate.target == expected["expectedRef"]
        and gitops.ref_value(service.authority, candidate.target) == expected["expectedObjectId"]
    )


def validate_plan_request(service, request, *, check_fence=True, require_key=False):
    if require_key and request.idempotency_key is None:
        return _failure("invalid_request")
    args, expected = request.arguments, request.expected
    if (set(args) - {"batch", "gate", "candidateId"}
            or not {"batch", "gate"}.issubset(args)
            or set(expected) != {"resourceVersion", "expectedRef", "expectedObjectId", "policyDigest", "candidateId"}
            and set(expected) != {"resourceVersion", "expectedRef", "expectedObjectId", "policyDigest", "candidateId", "stagingRef", "expectedStagingObjectId"}):
        return _failure("invalid_request")
    batch, gate = args.get("batch"), args.get("gate")
    candidate_id = args.get("candidateId")
    if (type(batch) is not str or not batch or gate not in ("task", "staging", "release")
            or (candidate_id is not None and (type(candidate_id) is not str or not candidate_id))):
        return _failure("invalid_request")
    if type(expected.get("resourceVersion")) is not int or expected["resourceVersion"] < 1:
        return _failure("invalid_request")
    if not _ref(expected.get("expectedRef")) or not _object_id(expected.get("expectedObjectId")) or not _digest(expected.get("policyDigest")):
        return _failure("invalid_request")
    if gate == "release":
        if (candidate_id is not None or set(expected) != {"resourceVersion", "expectedRef", "expectedObjectId", "policyDigest", "candidateId", "stagingRef", "expectedStagingObjectId"}
                or not _ref(expected.get("stagingRef")) or not _object_id(expected.get("expectedStagingObjectId"))):
            return _failure("invalid_request")
    elif (set(expected) != {"resourceVersion", "expectedRef", "expectedObjectId", "policyDigest", "candidateId"}
          or type(expected.get("candidateId")) is not str or not expected["candidateId"]):
        return _failure("invalid_request")
    row = _batch(service, batch)
    if row is None:
        return _failure("invalid_request")
    if check_fence:
        trusted = _trust_fence(service, row)
        if trusted is None or trusted["seq"] != expected["resourceVersion"] or trusted["digest"] != expected["policyDigest"]:
            return _failure("stale_candidate")
        if not _expected_plan_fence(service, request, row, trusted):
            return _failure("stale_candidate")
    return None


def create_plan(service, request):
    # Dispatch follows durable acceptance, so repeat the complete mutable
    # trust/candidate/ref fence here. Exact accepted retries bypass dispatch in
    # OperationManager and still recover their original handle.
    invalid = validate_plan_request(service, request, check_fence=True)
    if invalid:
        return invalid
    args, expected = request.arguments, request.expected
    row = _batch(service, args["batch"])
    trusted = _trust_fence(service, row) if row is not None else None
    if row is None or trusted is None or not _expected_plan_fence(service, request, row, trusted):
        return _failure("stale_candidate")
    try:
        status, result = verifier.plan(service.context, args["batch"], args["gate"], args.get("candidateId"))
    except batches.Failure as exc:
        return _owner_failure(exc)
    # Release plan construction fetches and records a synthetic candidate. It
    # must still match both heads in the accepted request before exposing a
    # successful plan result.
    if args["gate"] == "release":
        parents = result.get("candidate", {}).get("parents")
        if parents != [expected["expectedObjectId"], expected["expectedStagingObjectId"]]:
            return _failure("stale_candidate")
    plan_id = result.get("plan_id")
    if type(plan_id) is not str or not plan_id:
        return _failure("parked_conflict", details={"reason": "artifact_invalid_content"})
    try:
        artifact = capture_service_result(
            service, kind="plan.result", resource_id=plan_id,
            payload={"status": status, "data": result},
        )
    except ArtifactError as exc:
        return _artifact_failure(exc)
    data = plan_projection(result)
    data["resultArtifact"] = artifact.to_dict()
    return Response(True, data)


def plan_projection(result):
    candidate = result.get("candidate") if type(result.get("candidate")) is dict else {}
    mappings = {
        "planId": "plan_id", "batch": "batch", "gate": "gate", "target": "target",
        "selection": "selection", "checks": "checks", "changed": "changed",
        "unmappedPaths": "unmapped_paths", "unmappedChecks": "unmapped_checks",
        "policyDigest": "policy_digest", "approvalOnly": "approval_only",
        "requiredApprovals": "required_approvals", "authors": "authors", "repeated": "repeated",
    }
    value = {key: result[source] for key, source in mappings.items() if source in result}
    for key in ("checks", "changed", "unmappedPaths", "unmappedChecks", "authors"):
        if type(value.get(key)) is list:
            value[key] = [item[:256] for item in value[key][:64] if type(item) is str]
    value["candidate"] = {key: candidate[key] for key in ("id", "target", "base", "commit", "tree", "parents") if key in candidate}
    return value


def get_plan(service, request):
    if (set(request.arguments) != {"resourceId"} or request.expected
            or type(request.arguments.get("resourceId")) is not str or not request.arguments["resourceId"]
            or len(request.arguments["resourceId"]) > 256):
        return _failure("invalid_request")
    row = service.context.store.connection.execute(
        "SELECT id,batch,gate,candidate,record,authority,target FROM plans WHERE id=?",
        (request.arguments["resourceId"],),
    ).fetchone()
    if row is None or service.authority is None or row["authority"] != str(service.authority):
        return _failure("invalid_request")
    try:
        candidate, record = json.loads(row["candidate"]), json.loads(row["record"])
    except (TypeError, ValueError):
        return _failure("parked_conflict")
    return Response(True, {
        "planId": row["id"], "batch": row["batch"], "gate": row["gate"], "target": row["target"],
        "candidate": {key: candidate.get(key) for key in ("id", "target", "base", "commit", "tree")},
        "policyDigest": record.get("policy_digest"),
        "checks": record.get("checks", []), "selection": record.get("selection"),
    })


def get_run(service, request):
    if (set(request.arguments) != {"resourceId"} or request.expected
            or type(request.arguments.get("resourceId")) is not str or not request.arguments["resourceId"]
            or len(request.arguments["resourceId"]) > 128):
        return _failure("invalid_request")
    row = service.context.store.connection.execute(
        "SELECT r.id,r.plan_id,r.state,r.cancel_requested,r.receipt_id,r.started,p.authority "
        "FROM runs r JOIN plans p ON p.id=r.plan_id WHERE r.id=?",
        (request.arguments["resourceId"],),
    ).fetchone()
    if row is None or service.authority is None or row["authority"] != str(service.authority):
        return _failure("invalid_request")
    full = service.context.store.connection.execute("SELECT * FROM runs WHERE id=?", (row["id"],)).fetchone()
    result = {
        "id": row["id"], "planId": row["plan_id"], "state": row["state"],
        "cancelRequested": bool(row["cancel_requested"]),
        "runFingerprint": run_fingerprint(full),
    }
    if row["receipt_id"] is not None:
        result["receiptId"] = row["receipt_id"]
    return Response(True, result)


def get_receipt(service, request):
    if (set(request.arguments) != {"resourceId"} or request.expected
            or type(request.arguments.get("resourceId")) is not str or not request.arguments["resourceId"]
            or len(request.arguments["resourceId"]) > 256):
        return _failure("invalid_request")
    row = service.context.store.connection.execute(
        "SELECT r.id,r.run_id,r.plan_id,r.authority,r.outcome,r.record,p.target "
        "FROM receipts r JOIN plans p ON p.id=r.plan_id WHERE r.id=?",
        (request.arguments["resourceId"],),
    ).fetchone()
    if row is None or service.authority is None or row["authority"] != str(service.authority):
        return _failure("invalid_request")
    try:
        receipt = json.loads(row["record"])
    except (TypeError, ValueError):
        return _failure("parked_conflict")
    return Response(True, {
        "id": row["id"], "schemaVersion": receipt.get("schema", 1),
        "runId": row["run_id"], "planId": row["plan_id"],
        "outcome": row["outcome"], "target": row["target"],
        "candidateId": receipt.get("candidate_id"), "base": receipt.get("base"),
        "commit": receipt.get("commit"), "tree": receipt.get("tree"),
        "policyDigest": receipt.get("policy_digest"),
        "evidenceDigests": receipt.get("evidence", []),
        "artifactDigests": [item[1] for item in receipt.get("artifacts", []) if type(item) is list and len(item) == 2],
        "signerFingerprint": receipt.get("verifier", {}).get("fingerprint"),
        "toolchain": json.dumps(receipt.get("toolchain", {}), sort_keys=True, separators=(",", ":")),
    })


def start_run(service, request):
    invalid = validate_run_start(service, request, check_fence=True)
    if invalid:
        return invalid
    operation = audit_operation(service)
    if operation is None:
        return _failure("parked_conflict")
    args = request.arguments
    timeout = args.get("timeout")
    from .service import execution_interrupt
    try:
        status, result = runner.run(
            service.context, args["planId"], force_fresh=args.get("forceFresh", False),
            timeout=timeout, owner=args.get("owner") or operation, interrupt=execution_interrupt(),
        )
    except batches.Failure as exc:
        interrupted = _interrupted_run_result(service, request, exc)
        if interrupted is not None:
            result, artifact = interrupted
            return Response(False, error=ApiError.create("failed_check", details={
                "status": "failed", "runId": result["run_id"], "planId": result["plan_id"],
                "outcome": "interrupted", "ownerStatus": exc.status, "ownerCode": exc.code,
                "ownerMessage": exc.message,
                "resultArtifact": artifact.to_dict(),
            }))
        if exc.status == "failed":
            details = _run_failure_details(exc)
            return Response(False, error=ApiError.create("failed_check", details=details))
        return _owner_failure(exc)
    data = _run_projection(status, result)
    resource_id = result.get("run_id") or result.get("receipt_id") or result.get("plan_id")
    if type(resource_id) is not str or not resource_id:
        return _failure("parked_conflict", details={"reason": "artifact_invalid_content"})
    try:
        artifact = capture_service_result(
            service, kind="run.result", resource_id=resource_id,
            payload={"status": status, "data": result},
        )
    except ArtifactError as exc:
        return _artifact_failure(exc)
    data["resultArtifact"] = artifact.to_dict()
    if status == "failed":
        return Response(False, error=ApiError.create("failed_check", details={
            key: data[key] for key in ("status", "runId", "receiptId", "planId", "outcome")
            if key in data and type(data[key]) in (str, int, bool, type(None))
        } | {"resultArtifact": artifact.to_dict()}))
    return Response(True, data)


def _interrupted_run_result(service, request, exc):
    """Capture only a runner-confirmed interrupted terminal run with no receipt."""
    if (exc.status != "failed" or exc.code != "interrupted" or type(exc.data) is not dict):
        return None
    owner_result = exc.data
    run_id, plan_id = owner_result.get("run_id"), owner_result.get("plan_id")
    requested_plan = request.arguments.get("planId")
    if (type(run_id) is not str or not run_id or plan_id != requested_plan
            or type(plan_id) is not str or not plan_id
            or exc.message != f"run {run_id} was interrupted; no receipt was signed"):
        return None
    row = service.context.store.connection.execute(
        "SELECT state, receipt_id FROM runs WHERE id = ? AND plan_id = ?", (run_id, plan_id),
    ).fetchone()
    if row is None or row["state"] != "interrupted" or row["receipt_id"] is not None:
        return None
    if service.context.store.connection.execute(
        "SELECT 1 FROM receipts WHERE run_id = ? LIMIT 1", (run_id,),
    ).fetchone() is not None:
        return None
    data = dict(owner_result)
    data.update({"status": "failed", "outcome": "interrupted"})
    try:
        artifact = capture_service_result(
            service, kind="run.result", resource_id=run_id,
            payload={"status": "failed", "data": data},
        )
    except ArtifactError:
        return None
    return data, artifact


def audit_operation(service):
    current = audit.current()
    if current is None or current[0] is not service.context.store:
        return None
    return current[1].operation_id


def validate_run_start(service, request, *, check_fence=True, require_key=False):
    if require_key and request.idempotency_key is None:
        return _failure("invalid_request")
    args, expected = request.arguments, request.expected
    if (set(args) - {"planId", "forceFresh", "timeout", "owner"}
            or not {"planId"}.issubset(args)
            or set(expected) != {"resourceVersion", "expectedRef", "expectedObjectId", "candidateId"}):
        return _failure("invalid_request")
    if (type(args.get("planId")) is not str or not args["planId"]
            or type(args.get("forceFresh", False)) is not bool
            or ("timeout" in args and (type(args["timeout"]) is not int or args["timeout"] < 1))
            or ("owner" in args and (type(args["owner"]) is not str or not args["owner"] or len(args["owner"]) > 128))):
        return _failure("invalid_request")
    if (type(expected.get("resourceVersion")) is not int or expected["resourceVersion"] != 1
            or not _ref(expected.get("expectedRef")) or not _object_id(expected.get("expectedObjectId"))
            or type(expected.get("candidateId")) is not str or not expected["candidateId"]):
        return _failure("invalid_request")
    row = service.context.store.connection.execute("SELECT * FROM plans WHERE id=?", (args["planId"],)).fetchone()
    if row is None or service.authority is None or row["authority"] != str(service.authority):
        return _failure("invalid_request")
    try:
        candidate = json.loads(row["candidate"])
    except (TypeError, ValueError):
        return _failure("parked_conflict")
    if check_fence and (row["target"] != expected["expectedRef"]
            or candidate.get("commit") != expected["expectedObjectId"]
            or candidate.get("id") != expected["candidateId"]):
        return _failure("stale_candidate")
    return None


def _run_failure_details(exc):
    data = exc.data if type(exc.data) is dict else {}
    return {target: data[source] for target, source in (("runId", "run_id"), ("receiptId", "receipt_id"),
            ("planId", "plan_id"), ("status", "status"), ("outcome", "outcome"))
            if source in data and type(data[source]) in (str, int, bool, type(None))}


def _run_projection(status, result):
    mappings = {
        "planId": "plan_id", "runId": "run_id", "reused": "reused", "receiptId": "receipt_id",
        "outcome": "outcome", "gate": "gate", "selection": "selection",
        "environment": "environment", "note": "note", "unreaped": "unreaped",
    }
    value = {"status": status}
    value.update({key: result[source] for key, source in mappings.items() if source in result})
    if type(value.get("note")) is str:
        value["note"] = value["note"][:512]
    if type(value.get("unreaped")) is list:
        value["unreaped"] = [item[:128] for item in value["unreaped"][:32] if type(item) is str]
    checks = result.get("checks")
    if type(checks) is list:
        value["checks"] = [
            {target: check[source] for target, source in (("check", "check"), ("status", "status"),
             ("exitCode", "exit_code"), ("evidenceId", "evidence_id")) if source in check}
            for check in checks if type(check) is dict
        ][:32]
    return value


def cancel_run(service, request):
    invalid = validate_run_cancel(service, request)
    if invalid:
        return invalid
    run_id = request.arguments["runId"]
    row = service.context.store.connection.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
    if row is None or run_fingerprint(row) != request.expected["expectedRunFingerprint"]:
        return _failure("stale_candidate")
    try:
        status, result = runner.cancel(service.context, run_id)
    except batches.Failure as exc:
        return _owner_failure(exc)
    return Response(True, {
        "runId": result["run_id"], "state": result["state"],
        "cancelRequested": result["cancel_requested"],
        "status": status, "note": "run is not running; nothing to cancel" if result.get("note") else None,
    })


def validate_run_cancel(service, request, *, check_fence=True, require_key=False):
    if require_key and request.idempotency_key is None:
        return _failure("invalid_request")
    if (set(request.arguments) != {"runId"} or set(request.expected) != {"expectedRunFingerprint"}
            or type(request.arguments.get("runId")) is not str or not request.arguments["runId"]
            or type(request.expected.get("expectedRunFingerprint")) is not str
            or not request.expected["expectedRunFingerprint"].startswith("sha256:")
            or len(request.expected["expectedRunFingerprint"]) != 71
            or not all(char in "0123456789abcdef" for char in request.expected["expectedRunFingerprint"][7:])):
        return _failure("invalid_request")
    row = service.context.store.connection.execute(
        "SELECT p.authority FROM runs r JOIN plans p ON p.id=r.plan_id WHERE r.id=?",
        (request.arguments["runId"],),
    ).fetchone()
    if row is None or service.authority is None or row["authority"] != str(service.authority):
        return _failure("invalid_request")
    if check_fence:
        full = service.context.store.connection.execute(
            "SELECT * FROM runs WHERE id=?", (request.arguments["runId"],),
        ).fetchone()
        if full is None or run_fingerprint(full) != request.expected["expectedRunFingerprint"]:
            return _failure("stale_candidate")
    return None


def check_receipt(service, request):
    if (set(request.arguments) - {"receiptId", "target"} or "receiptId" not in request.arguments
            or request.expected or type(request.arguments.get("receiptId")) is not str
            or not request.arguments["receiptId"] or len(request.arguments["receiptId"]) > 256
            or ("target" in request.arguments and (type(request.arguments["target"]) is not str
                or not request.arguments["target"] or len(request.arguments["target"]) > 512
                or any(ord(char) < 32 or ord(char) == 127 for char in request.arguments["target"])) )):
        return _failure("invalid_request")
    row = service.context.store.connection.execute(
        "SELECT authority FROM receipts WHERE id=?", (request.arguments["receiptId"],),
    ).fetchone()
    if row is None or service.authority is None or row["authority"] != str(service.authority):
        return _failure("invalid_request")
    try:
        status, data = verifier.check(service.context, request.arguments["receiptId"], request.arguments.get("target"))
    except batches.Failure as exc:
        return _owner_failure(exc)
    # This call intentionally executes verifier.check first every time. The
    # artifact freezes this invocation's result; it is never used as a cached
    # substitute for current verification.
    receipt_id = request.arguments["receiptId"]
    try:
        artifact = capture_service_result(
            service, kind="receipt.check", resource_id=receipt_id,
            payload={"status": status, "data": data},
        )
    except ArtifactError as exc:
        return _artifact_failure(exc)
    result = receipt_check_projection(data.get("status", status), data)
    result["resultArtifact"] = artifact.to_dict()
    return Response(True, result)


def _artifact_failure(exc):
    # Keep the API catalog stable; the bounded reason distinguishes capacity,
    # storage, and malformed-producer failures without exposing OS text.
    reason = exc.code if type(exc.code) is str and len(exc.code) <= 64 else "artifact_invalid_content"
    return _failure("parked_conflict", details={"reason": reason})


def read_artifact(service, request):
    """Read one immutable artifact page through the public client port."""
    args = request.arguments
    if (set(args) - {"reference", "cursor"} or "reference" not in args or request.expected
            or ("cursor" in args and type(args["cursor"]) is not str)):
        return _failure("invalid_request")
    try:
        reference = ArtifactRef.parse(args["reference"])
    except ArtifactError:
        return _failure("invalid_request")
    try:
        page = read_service_result_page(
            service, reference, resource_id=reference.resource_id, kind=reference.kind,
            cursor=args.get("cursor"),
        )
    except ArtifactError as exc:
        if exc.code == "artifact_profile_denied":
            return _failure("policy_denied")
        if exc.code in {
            "artifact_invalid_reference", "artifact_invalid_cursor", "artifact_stale_cursor",
            "artifact_not_found", "artifact_authority_mismatch",
        }:
            return _failure("invalid_request")
        return _artifact_failure(exc)
    return Response(True, page.to_dict())


def receipt_check_projection(status, data):
    mappings = {
        "receiptId": "receipt_id", "outcome": "outcome", "reasons": "reasons", "planId": "plan_id",
        "runId": "run_id", "candidateId": "candidate_id", "target": "target", "expectedTarget": "expected_target",
        "base": "base", "authorityHead": "authority_head", "policyDigest": "policy_digest",
        "trustedDigest": "trusted_digest", "consumedApprovals": "consumed_approvals", "testWeakening": "test_weakening",
    }
    result = {"status": status, "authorizes": status == "valid"}
    for key, source in mappings.items():
        if source in data:
            value = data[source]
            if source == "reasons" and type(value) is list:
                value = [_safe_reason(item) for item in value[:16] if type(item) is str]
            elif source == "consumed_approvals" and type(value) is list:
                value = [{field: (item[source_field] if type(item[source_field]) is not str else item[source_field][:128])
                          for field, source_field in (("approvalId", "approval_id"), ("by", "by"), ("live", "live"))
                          if source_field in item}
                         for item in value[:16] if type(item) is dict]
            elif source == "test_weakening" and type(value) is dict:
                value = {field: value[source_field] for field, source_field in (("status", "status"), ("comparisonId", "comparison_id"), ("candidateId", "candidate_id")) if source_field in value}
            result[key] = value
    return result

