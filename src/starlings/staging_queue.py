"""Durable stage-request snapshots stored with operation handles.

MS1-10 records work for a later readiness drain. It does not decide readiness
or authorize a drain. Queue entries are operation progress records so they
share the operation's idempotency and audit transaction without a new table.
"""

from __future__ import annotations

import hashlib
import json

from . import gitops, provenance, release_windows
from .store import LeaseHeld


MAX_SNAPSHOT_BYTES = 256 * 1024
_STAGE_ADMISSION_MINT = object()


class _StageAdmission:
    """Opaque handoff for a target lease reserved before owner dispatch."""

    __slots__ = ("_mint", "store", "lease", "authority", "target", "operation_id",
                 "principal_id", "generation", "configuration_digest", "audit_context")

    def __init__(self, mint, store, lease, authority, target, context, audit_context):
        if mint is not _STAGE_ADMISSION_MINT:
            raise TypeError("stage admission is owned by the staging queue")
        self._mint = mint
        self.store = store
        self.lease = lease
        self.authority = authority
        self.target = target
        self.operation_id = context["id"]
        self.principal_id = context["principal_id"]
        self.generation = context["mode_generation"]
        self.configuration_digest = context["mode_configuration_digest"]
        self.audit_context = audit_context


class QueueRefusal(ValueError):
    def __init__(self, code="policy_denied", details=None):
        super().__init__("the stage request cannot be queued in the current release state")
        self.code = code
        self.details = details


def _canonical(value):
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")
    if len(encoded) > MAX_SNAPSHOT_BYTES:
        raise ValueError("stage queue snapshot exceeds the supported size limit")
    copied = json.loads(encoded)
    return copied, encoded, hashlib.sha256(encoded).hexdigest()


def _baseline(store, authority, target):
    row = provenance.get_active_baseline(store, authority, target)
    return row


def validate_expected(store, authority, target, expected):
    """Use the selected provenance baseline version and exact Git CAS as fences."""
    if type(expected) is not dict or set(expected) != {"resourceVersion", "expectedRef", "expectedObjectId"}:
        return False
    version, ref, object_id = expected["resourceVersion"], expected["expectedRef"], expected["expectedObjectId"]
    if type(version) is not int or version < 0 or ref != target:
        return False
    if type(object_id) is not str or len(object_id) not in (40, 64) or any(char not in "0123456789abcdef" for char in object_id):
        return False
    try:
        baseline = _baseline(store, authority, target)
        observed = gitops.ref_value(authority, target)
    except (OSError, ValueError):
        return False
    baseline_version = baseline["version"] if baseline is not None else 0
    return version == baseline_version and observed == object_id


def _batch_row(connection, batch):
    row = connection.execute("SELECT * FROM batches WHERE name = ?", (batch,)).fetchone()
    return row


def _stage_snapshot(store, connection, *, batch, lane_ids, authority, expected,
                    active_window, operation_id, created, disposition,
                    requester=None, assignment=None):
    batch_row = _batch_row(connection, batch)
    if batch_row is None or batch_row["authority"] != authority:
        raise ValueError("stage queue batch is missing or belongs to another authority")
    target = f"refs/heads/{batch_row['staging']}"
    if expected["expectedRef"] != target:
        raise ValueError("stage queue target does not match the batch staging ref")
    names = sorted(set(lane_ids), key=lambda name: (
        (connection.execute("SELECT position FROM lanes WHERE batch = ? AND name = ?", (batch, name)).fetchone() or {"position": 2**63})["position"],
        name,
    ))
    if not names:
        raise ValueError("stage queue requires at least one lane")
    lanes = []
    members = []
    all_tasks = {
        row["name"]: dict(row) for row in connection.execute(
            "SELECT name, lane, owner, seq, state, head, review FROM tasks WHERE batch = ? ORDER BY seq, name",
            (batch,),
        ).fetchall()
    }
    for name in names:
        lane = connection.execute("SELECT * FROM lanes WHERE batch = ? AND name = ?", (batch, name)).fetchone()
        if lane is None:
            raise ValueError("stage queue names an unknown lane")
        lane_tasks = connection.execute(
            "SELECT * FROM tasks WHERE batch = ? AND lane = ? ORDER BY seq, name", (batch, name),
        ).fetchall()
        lanes.append({
            "id": name, "position": lane["position"], "tip": lane["tip"],
            "frozenTip": lane["frozen"], "stagedCandidateId": lane["staged_candidate"],
        })
        for task in lane_tasks:
            deps = connection.execute(
                "SELECT prerequisite, position, head FROM dependencies WHERE batch = ? AND task = ? ORDER BY position, prerequisite",
                (batch, task["name"]),
            ).fetchall()
            closure = set()
            stack = [dependency["prerequisite"] for dependency in deps]
            while stack:
                prerequisite = stack.pop()
                if prerequisite in closure:
                    continue
                closure.add(prerequisite)
                stack.extend(row["prerequisite"] for row in connection.execute(
                    "SELECT prerequisite FROM dependencies WHERE batch = ? AND task = ? ORDER BY position, prerequisite",
                    (batch, prerequisite),
                ).fetchall())
            members.append({
                "assignmentId": task["name"], "laneId": task["lane"], "sequence": task["seq"],
                "principalId": task["owner"], "state": task["state"], "head": task["head"],
                "reviewRef": task["review"], "dependencies": [dict(row) for row in deps],
                "dependencyClosure": [all_tasks[name] for name in sorted(closure) if name in all_tasks],
            })
    resolutions = [dict(row) for row in connection.execute(
        "SELECT lane, task, head, review, lane_parent, ref FROM resolutions WHERE batch = ? ORDER BY lane, task",
        (batch,),
    ).fetchall() if row["lane"] in names]
    stage_resolutions = [dict(row) for row in connection.execute(
        "SELECT candidate, lanes, head, review, base, ref FROM stage_resolutions WHERE batch = ? ORDER BY candidate",
        (batch,),
    ).fetchall() if set(json.loads(row["lanes"])).intersection(names)]
    baseline = _baseline(store, authority, target)
    trust = connection.execute(
        "SELECT digest, commit_sha, review, previous_digest, trusted_at FROM trusted_policies WHERE authority = ? ORDER BY seq DESC LIMIT 1",
        (authority,),
    ).fetchone()
    queue_order = {"created": created, "operationId": operation_id}
    frozen_window_inputs = release_windows.frozen_inputs(store, active_window["id"]) if active_window else None
    snapshot = {
        "schema": 1,
        "requesterPrincipalId": requester,
        "assignmentId": assignment,
        "batch": {"name": batch, "project": batch_row["project"], "authority": authority,
                  "mirror": batch_row["mirror"], "stagingRef": target, "releaseRef": f"refs/heads/{batch_row['release']}",
                  "base": batch_row["base"], "policyDigest": batch_row["policy_digest"],
                  "policy": json.loads(batch_row["policy"])},
        "selectedLanes": lanes,
        "members": members,
        "resolutions": resolutions,
        "stageResolutionRefs": stage_resolutions,
        "gate": json.loads(batch_row["policy"]).get("gates", {}).get("staging"),
        "trustedPolicy": dict(trust) if trust is not None else None,
        "target": {"ref": target, "head": expected["expectedObjectId"],
                   "observedHead": gitops.ref_value(authority, target),
                   "resourceVersion": expected["resourceVersion"],
                   "baselineRecordId": baseline["record"]["id"] if baseline else None},
        "releaseWindow": None if active_window is None else {
            "id": active_window["id"], "state": active_window["state"],
            "version": active_window["version"], "operationId": active_window["operation_id"],
            "target": active_window["target"],
        },
        "releaseWindowInputsDigest": frozen_window_inputs["digest"] if frozen_window_inputs else None,
        "disposition": disposition,
        "queueOrder": queue_order,
        "stagedBy": None,
    }
    copied, _, digest = _canonical(snapshot)
    return copied, digest


def _queued_for_authority(connection, authority):
    rows = connection.execute(
        "SELECT id, progress_json, created FROM operations WHERE method IN ('candidate.stage', 'release.enqueue') "
        "AND state = 'accepted' AND phase = 'release-window-queued' ORDER BY created, id"
    ).fetchall()
    matches = []
    for row in rows:
        progress = json.loads(row["progress_json"])
        entry = next((item for item in reversed(progress) if item.get("phase") == "release-window-queued"), None)
        queue = entry.get("stageQueue") if entry else None
        if queue and queue.get("authority") == authority:
            matches.append((row, queue))
    return matches


def backlog_for_authority(connection, authority):
    """Read-only queue guard for legacy stage owners; no caller bypass exists."""
    return _queued_for_authority(connection, authority)


def require_no_backlog(connection, authority):
    if _queued_for_authority(connection, authority):
        raise release_windows.WindowConflict("an earlier durable stage request is queued for readiness drain")


def snapshot_for_operation(store, operation_id):
    """Owner-only read seam for MS1-11; clients see only digest and safe IDs."""
    row = store.connection.execute("SELECT progress_json FROM operations WHERE id = ?", (operation_id,)).fetchone()
    if row is None:
        return None
    progress = json.loads(row["progress_json"])
    entry = next((item for item in reversed(progress) if item.get("phase") == "release-window-queued"), None)
    queue = entry.get("stageQueue") if entry else None
    if not queue or type(queue.get("snapshot")) is not dict:
        return None
    copied, _, digest = _canonical(queue["snapshot"])
    if digest != queue.get("snapshotDigest"):
        raise ValueError("stored stage queue snapshot digest does not match")
    return {"snapshot": copied, "digest": digest, "releaseWindowId": queue.get("releaseWindowId"),
            "queueOrder": queue.get("queueOrder")}


def queued_for_drain(store, authority):
    """Owner seam listing immutable queued facts in first accepted order.

    This only reads; it cannot authorize readiness, approval, or dispatch.
    """
    connection = store.connection
    entries = []
    for row, queue in _queued_for_authority(connection, authority):
        snapshot = snapshot_for_operation(store, row["id"])
        if snapshot is None:
            raise ValueError("queued operation is missing its immutable admission snapshot")
        entries.append({
            "operationId": row["id"],
            "method": connection.execute("SELECT method FROM operations WHERE id = ?", (row["id"],)).fetchone()["method"],
            **snapshot,
        })
    return sorted(entries, key=lambda item: (item["queueOrder"]["created"], item["queueOrder"]["operationId"]))


def acceptance_metadata(store, connection, request, operation_id, created,
                        authority, *, mode_generation, mode_configuration_digest,
                        queue_only=False, requester=None, assignment=None):
    """Atomically decide to queue this operation against the current window."""
    args = request.arguments
    batch = args["batch"]
    batch_row = _batch_row(connection, batch)
    if batch_row is None:
        raise ValueError("stage queue batch does not exist")
    active = release_windows.active_for_authority(store, authority)
    older = _queued_for_authority(connection, authority)
    if active is None and not older and not queue_only:
        return {"phase": "accepted", "progress": []}
    if queue_only and active is None:
        raise QueueRefusal(details={"reason": "worker_enqueue_requires_active_release_window"})
    if active is not None and active["authority"] != authority:
        raise ValueError("active release window belongs to another authority")
    disposition = "active-release-window" if active else "waiting-for-earlier-queue-drain"
    linked_window = active
    if linked_window is None and older:
        previous = older[0][1]
        old_id = previous.get("releaseWindowId")
        linked_window = release_windows.get(store, old_id) if old_id else None
    lanes = args.get("laneIds") or [args.get("laneId")]
    snapshot, snapshot_digest = _stage_snapshot(
        store, connection, batch=batch, lane_ids=lanes, authority=authority,
        expected=request.expected, active_window=active, operation_id=operation_id,
        created=created, disposition=disposition, requester=requester, assignment=assignment,
    )
    queue = {
        "authority": authority,
        "releaseWindowId": linked_window["id"] if linked_window else None,
        "activeWindowId": active["id"] if active else None,
        "queueOrder": {"created": created, "operationId": operation_id},
        "snapshot": snapshot,
        "snapshotDigest": snapshot_digest,
        "requesterPrincipalId": requester,
        "stagedBy": None,
    }
    return {
        "phase": "release-window-queued",
        "progress": [{"phase": "release-window-queued", "at": created, "stageQueue": queue}],
        "auditExpected": {
            "releaseWindowId": queue["releaseWindowId"],
            "activeWindowId": queue["activeWindowId"],
            "queueOrder": queue["queueOrder"],
            "snapshotDigest": snapshot_digest,
            "disposition": disposition,
        },
    }


def reserve_stage_lease(connection, store, *, authority, target, owner, seconds,
                        principal_id, mode_generation, mode_configuration_digest,
                        audit_context):
    """Reserve the target fence in the same tx as the operation running CAS."""
    resource = f"target:{authority}:{target}"

    def admission_check(active_connection):
        release_windows.require_write_admission(store, authority, connection=active_connection)
        if _queued_for_authority(active_connection, authority):
            raise release_windows.WindowConflict("an earlier durable stage request is queued for readiness drain")

    try:
        lease = store.acquire_in(connection, resource, owner, seconds, admission_check=admission_check)
    except release_windows.WindowConflict:
        # An open window is converted to a durable queue by the caller while
        # the transaction remains held. A backlog is likewise queued below.
        if release_windows.active_for_authority(store, authority) is not None or _queued_for_authority(connection, authority):
            return {"queue": True, "disposition": "waiting-for-earlier-queue-drain"}
        raise
    except LeaseHeld:
        return {"busy": True}
    context = {"id": owner, "principal_id": principal_id,
               "mode_generation": mode_generation,
               "mode_configuration_digest": mode_configuration_digest}
    return {"admission": _StageAdmission(_STAGE_ADMISSION_MINT, store, lease, authority, target, context, audit_context)}


def get_admitted_stage_lease(admission, *, store, authority, target, owner, audit_context):
    """Validate an opaque internal handoff against the current operation scope."""
    if not isinstance(admission, _StageAdmission) or admission._mint is not _STAGE_ADMISSION_MINT:
        return None
    active = __import__("starlings.audit", fromlist=["current"]).current()
    context = active[1] if active is not None and active[0] is store else None
    if (admission.store is not store or admission.authority != authority or admission.target != target
            or admission.operation_id != owner or admission.audit_context is not audit_context
            or context is not audit_context or audit_context.operation_id != owner
            or context.principal_id != admission.principal_id
            or context.generation != admission.generation
            or context.configuration_digest != admission.configuration_digest
            or admission.lease.get("owner") != owner
            or admission.lease.get("resource") != f"target:{authority}:{target}"):
        return None
    return admission.lease


def release_unstarted_admission(admission, *, store):
    """Release only the exact internal token when dispatch has not crossed owners."""
    if not isinstance(admission, _StageAdmission) or admission._mint is not _STAGE_ADMISSION_MINT or admission.store is not store:
        return False
    try:
        store.release(admission.lease)
        return True
    except Exception:
        # LeaseLost means another valid owner already replaced or expired it;
        # never delete a row by resource name without the token.
        return False
