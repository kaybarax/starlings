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
_RELEASE_DRAIN_MINT = object()


class _ReleaseDrainCapability:
    """Private authority to dispatch one reserved child for one queue parent."""

    __slots__ = ("_mint", "store", "parent_id", "child_id", "snapshot_digest",
                 "readiness_digest", "target", "expected_head", "resource_version", "actor", "audit_context")

    def __init__(self, mint, store, parent_id, child_id, snapshot_digest, readiness_digest, target,
                 expected_head, resource_version, actor, audit_context):
        if mint is not _RELEASE_DRAIN_MINT:
            raise TypeError("release drain capabilities are owner-created")
        self._mint, self.store = mint, store
        self.parent_id, self.child_id = parent_id, child_id
        self.snapshot_digest, self.readiness_digest = snapshot_digest, readiness_digest
        self.target = target
        self.expected_head, self.resource_version = expected_head, resource_version
        self.actor, self.audit_context = actor, audit_context


def _issue_drain_capability(store, parent_id, child_id, snapshot_digest, readiness_digest, target,
                            expected_head, resource_version, actor, audit_context):
    return _ReleaseDrainCapability(_RELEASE_DRAIN_MINT, store, parent_id, child_id,
                                   snapshot_digest, readiness_digest, target, expected_head,
                                   resource_version, actor, audit_context)


def _valid_drain_capability(capability, *, store, child_id, target=None,
                            expected_head=None, resource_version=None):
    from . import audit
    current = audit.current()
    context = current[1] if current is not None and current[0] is store else None
    return (isinstance(capability, _ReleaseDrainCapability)
            and capability._mint is _RELEASE_DRAIN_MINT and capability.store is store
            and capability.child_id == child_id and (target is None or capability.target == target)
            and (expected_head is None or capability.expected_head == expected_head)
            and (resource_version is None or capability.resource_version == resource_version)
            and (context is None or context is capability.audit_context
                 or context.method == "release.advance")
            and capability.audit_context.principal_id == capability.actor
            and (context is None or context.principal_id == capability.actor))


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
        entry = next((item for item in progress if type(item) is dict and type(item.get("stageQueue")) is dict), None)
        queue = entry.get("stageQueue") if entry else None
        if queue and queue.get("authority") == authority:
            matches.append((row, queue))
    return matches


def backlog_for_authority(connection, authority):
    """Read-only queue guard for legacy stage owners; no caller bypass exists."""
    return _queued_for_authority(connection, authority)


def require_no_backlog(connection, authority, *, drain_capability=None, store=None,
                       child_id=None, target=None, expected_head=None, resource_version=None):
    if (_queued_for_authority(connection, authority)
            and not (store is not None and child_id is not None and _valid_drain_capability(
                drain_capability, store=store, child_id=child_id, target=target,
                expected_head=expected_head, resource_version=resource_version))):
        raise release_windows.WindowConflict("an earlier durable stage request is queued for readiness drain")


def snapshot_for_operation(store, operation_id):
    """Owner-only read seam for MS1-11; clients see only digest and safe IDs."""
    row = store.connection.execute("SELECT progress_json FROM operations WHERE id = ?", (operation_id,)).fetchone()
    if row is None:
        return None
    progress = json.loads(row["progress_json"])
    entry = next((item for item in progress if type(item) is dict and type(item.get("stageQueue")) is dict), None)
    queue = entry.get("stageQueue") if entry else None
    if not queue or type(queue.get("snapshot")) is not dict:
        return None
    copied, _, digest = _canonical(queue["snapshot"])
    if digest != queue.get("snapshotDigest"):
        raise ValueError("stored stage queue snapshot digest does not match")
    return {"snapshot": copied, "digest": digest, "releaseWindowId": queue.get("releaseWindowId"),
            "queueOrder": queue.get("queueOrder")}


def drain_child_for_operation(store, operation_id):
    row = store.connection.execute("SELECT progress_json FROM operations WHERE id = ?", (operation_id,)).fetchone()
    if row is None:
        return None
    for item in json.loads(row["progress_json"]):
        value = item.get("releaseDrainChild") if type(item) is dict else None
        if type(value) is dict:
            return dict(value)
    return None


def drain_child_intent(store, parent_id, child, link):
    """Return the accepted intent only when both durable links and the request agree."""
    from .operations import snapshot_request
    from .service import Request

    if child is None or child["id"] != link.get("operationId") or child["method"] != "candidate.stage":
        return None
    parent = snapshot_for_operation(store, parent_id)
    if (parent is None or parent["digest"] != link.get("snapshotDigest")
            or parent["releaseWindowId"] != link.get("releaseWindowId")
            or type(link.get("readinessSnapshot")) is not dict
            or _canonical(link["readinessSnapshot"])[2] != link.get("readinessDigest")):
        return None
    fence = {key: link[key] for key in (
        "releaseWindowId", "snapshotDigest", "readinessDigest", "target", "expectedHead", "resourceVersion",
    )}
    if drain_child_for_operation(store, child["id"]) != {"parentId": parent_id, **fence}:
        return None
    row = store.connection.execute(
        "SELECT record FROM audit_events WHERE operation_id = ? AND event = 'intent' ORDER BY created LIMIT 1",
        (child["id"],),
    ).fetchone()
    if row is None:
        return None
    intent = json.loads(row["record"])
    expected = {"expectedRef": link["target"], "expectedObjectId": link["expectedHead"],
                "resourceVersion": link["resourceVersion"]}
    request = json.loads(child["request_json"])
    snapshot = parent["snapshot"]
    lanes = request.get("arguments", {}).get("laneIds")
    if (request.get("method") != child["method"] or request.get("expected") != expected
            or request.get("arguments", {}).get("batch") != snapshot["batch"]["name"]
            or type(lanes) is not list or sorted(lanes) != sorted(lane["id"] for lane in snapshot["selectedLanes"])):
        return None
    _, digest, encoded = snapshot_request(Request(child["method"], request["arguments"], expected, child["idempotency_key"]))
    if (encoded != child["request_json"] or digest != child["request_digest"] or intent.get("requestDigest") != digest
            or intent.get("operationId") != child["id"] or intent.get("method") != child["method"]
            or intent.get("principalId") != child["principal_id"] or intent.get("mode") != child["service_mode"]
            or intent.get("modeGeneration") != child["mode_generation"]
            or intent.get("expected") != {**expected, "stagingQueue": {"parentOperationId": parent_id, **fence}}):
        return None
    return intent


def validate_drain_capability(store, capability, child_id, expected):
    if not _valid_drain_capability(
        capability, store=store, child_id=child_id,
        target=expected.get("expectedRef"), expected_head=expected.get("expectedObjectId"),
        resource_version=expected.get("resourceVersion"),
    ):
        return False
    link = drain_child_for_operation(store, capability.parent_id)
    child = store.connection.execute("SELECT * FROM operations WHERE id = ?", (child_id,)).fetchone()
    intent = drain_child_intent(store, capability.parent_id, child, link) if link else None
    return bool(intent and intent.get("modeConfigurationDigest") == capability.audit_context.configuration_digest
                and link.get("operationId") == child_id
                and link.get("snapshotDigest") == capability.snapshot_digest
                and link.get("readinessDigest") == capability.readiness_digest
                and link.get("target") == capability.target
                and link.get("expectedHead") == capability.expected_head
                and link.get("resourceVersion") == capability.resource_version)


def validate_drain_owner(store, authority, capability):
    if not _valid_drain_capability(capability, store=store, child_id=capability.child_id):
        return False
    entry = next((item for item in queued_for_drain(store, authority)
                  if item["operationId"] == capability.parent_id), None)
    if entry is None or entry["digest"] != capability.snapshot_digest:
        return False
    current = readiness(store, authority, entry)
    return bool(current.get("ready") and current["target"] == capability.target
                and current.get("readinessDigest") == capability.readiness_digest
                and current["expectedHead"] == capability.expected_head
                and current["resourceVersion"] == capability.resource_version)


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


def first_ready_for_drain(store, authority):
    """Find the first READY parent whose child has not crossed owner dispatch."""
    for entry in queued_for_drain(store, authority):
        link = drain_child_for_operation(store, entry["operationId"])
        if link is not None:
            child = store.connection.execute(
                "SELECT state FROM operations WHERE id = ?", (link.get("operationId"),),
            ).fetchone()
            if child is None or child["state"] != "accepted":
                continue
        check = readiness(store, authority, entry)
        if check.get("ready"):
            return check
    return None


def readiness(store, authority, entry):
    """Revalidate a queued intent and return its current exact staging fence."""
    parent = store.connection.execute("SELECT * FROM operations WHERE id = ?", (entry["operationId"],)).fetchone()
    if parent is None or parent["state"] != "accepted" or parent["phase"] != "release-window-queued":
        return {"ready": False, "reason": "parent_no_longer_queued"}
    private = snapshot_for_operation(store, parent["id"])
    if private is None or private["digest"] != entry["digest"]:
        return {"ready": False, "reason": "queue_snapshot_missing_or_changed", "stale": True}
    snapshot = private["snapshot"]
    window_id = private["releaseWindowId"]
    window = release_windows.get(store, window_id) if window_id else None
    if window is None or window["state"] != "closed" or window["outcome"] not in {"success", "failure", "reconciled"}:
        return {"ready": False, "reason": "linked_release_window_not_closed"}
    active_window = release_windows.active_for_authority(store, authority)
    if active_window is not None:
        return {"ready": False, "reason": "another_release_window_is_active"}
    if window["authority"] != authority or window["target"] != snapshot["batch"]["releaseRef"]:
        return {"ready": False, "reason": "release_window_lineage_mismatch", "stale": True}
    linked = snapshot.get("releaseWindow")
    if linked is not None and (linked.get("id") != window_id or linked.get("operationId") != window["operation_id"]):
        return {"ready": False, "reason": "release_window_operation_mismatch", "stale": True}
    frozen_inputs = release_windows.frozen_inputs(store, window_id)
    if (snapshot.get("releaseWindowInputsDigest") is not None
            and (frozen_inputs is None or frozen_inputs["digest"] != snapshot["releaseWindowInputsDigest"])):
        return {"ready": False, "reason": "release_window_inputs_changed", "stale": True}
    try:
        expected_object = gitops.ref_value(authority, snapshot["target"]["ref"])
        baseline = _baseline(store, authority, snapshot["target"]["ref"])
        version = baseline["version"] if baseline else 0
        record_id = baseline["record"]["id"] if baseline else None
        if expected_object is None:
            return {"ready": False, "reason": "target_missing", "stale": True}
        batch = snapshot["batch"]["name"]
        current, _ = _stage_snapshot(
            store, store.connection, batch=batch,
            lane_ids=[lane["id"] for lane in snapshot["selectedLanes"]],
            authority=authority,
            expected={"resourceVersion": version, "expectedRef": snapshot["target"]["ref"],
                      "expectedObjectId": expected_object},
            active_window=None, operation_id=parent["id"], created=parent["created"],
            disposition=snapshot["disposition"], requester=snapshot.get("requesterPrincipalId"),
            assignment=snapshot.get("assignmentId"),
        )
    except (OSError, ValueError, KeyError, TypeError):
        return {"ready": False, "reason": "live_readiness_facts_unavailable"}
    for key in ("batch", "resolutions", "stageResolutionRefs", "gate", "trustedPolicy"):
        if current.get(key) != snapshot.get(key):
            return {"ready": False, "reason": "queued_" + key + "_changed", "stale": True}
    facts_status, facts_reason = _queued_facts_status(snapshot, current, parent["method"],
                                                      json.loads(parent["request_json"])["arguments"],
                                                      parent["principal_id"], authority)
    if facts_status == "stale":
        return {"ready": False, "reason": facts_reason, "stale": True}
    if facts_status == "unready":
        return {"ready": False, "reason": facts_reason}
    if (version, record_id) != (snapshot["target"]["resourceVersion"], snapshot["target"]["baselineRecordId"]):
        return {"ready": False, "reason": "provenance_baseline_changed", "stale": True}
    if expected_object != snapshot["target"]["head"]:
        frozen_stage_head = None
        if frozen_inputs is not None:
            frozen_stage_head = frozen_inputs["inputs"].get("refs", {}).get("authority", {}).get(
                snapshot["target"]["ref"]
            )
        if not (window["outcome"] == "success" and window["evidence"].get("phase") == "completed"
                and frozen_stage_head == expected_object):
            return {"ready": False, "reason": "target_movement_not_explained_by_release", "stale": True}
    return {"ready": True, "operationId": parent["id"], "windowId": window_id,
            "snapshot": snapshot, "snapshotDigest": private["digest"],
            "readinessSnapshot": current,
            "readinessDigest": _canonical(current)[2],
            "target": snapshot["target"]["ref"], "expectedHead": expected_object,
            "resourceVersion": version, "baselineRecordId": record_id,
            "windowVersion": window["version"]}


def _dependencies_progressed(before, after):
    if type(before) is not list or type(after) is not list or len(before) != len(after):
        return False
    for old, new in zip(before, after):
        if (old.get("prerequisite"), old.get("position")) != (new.get("prerequisite"), new.get("position")):
            return False
        if old.get("head") not in (None, "") and old.get("head") != new.get("head"):
            return False
    return True


def _dependency_closure_progressed(before, after):
    if type(before) is not list or type(after) is not list or len(before) != len(after):
        return False
    for old, new in zip(before, after):
        for key in ("name", "lane", "owner", "seq"):
            if old.get(key) != new.get(key):
                return False
        for key in ("head", "review"):
            if old.get(key) not in (None, "") and old.get(key) != new.get(key):
                return False
        old_state, new_state = old.get("state"), new.get("state")
        if old_state in {"included", "staged"} and new_state not in {old_state, "staged"}:
            return False
        if old_state not in {"included", "staged"} and new_state not in {
            "assigned", "pending", "handed-off", "parked", "included", "staged",
        }:
            return False
    return True


def _queued_facts_status(before, after, method, arguments, principal_id, authority):
    """Allow only canonical pre-freeze completion of facts that were missing."""
    old_lanes, new_lanes = before.get("selectedLanes", []), after.get("selectedLanes", [])
    if len(old_lanes) != len(new_lanes):
        return "stale", "queued_lane_membership_changed"
    batch_name = before["batch"]["name"]
    mirror = before["batch"]["mirror"]
    for old, new in zip(old_lanes, new_lanes):
        if (old["id"], old["position"], old.get("stagedCandidateId")) != (
                new["id"], new["position"], new.get("stagedCandidateId")):
            return "stale", "queued_lane_identity_changed"
        frozen_before, frozen_after = old.get("frozenTip"), new.get("frozenTip")
        if frozen_before is not None and frozen_after != frozen_before:
            return "stale", "queued_frozen_lane_tip_changed"
        if frozen_before is None:
            try:
                lane_ref = f"refs/starlings/{batch_name}/lanes/{old['id']}"
                if (new.get("frozenTip") is None or new.get("tip") != new.get("frozenTip")
                        or gitops.ref_value(mirror, lane_ref) != new.get("tip")
                        or (old.get("tip") is not None and not gitops.is_ancestor(mirror, old["tip"], new["tip"]))):
                    return "unready", "lane_not_frozen_after_canonical_assembly"
            except (OSError, ValueError, gitops.GitError):
                return "unready", "lane_not_frozen_after_canonical_assembly"
        elif new.get("tip") != frozen_before:
            return "stale", "queued_frozen_lane_tip_changed"
    old_members = {item["assignmentId"]: item for item in before.get("members", [])}
    new_members = {item["assignmentId"]: item for item in after.get("members", [])}
    if old_members.keys() != new_members.keys():
        return "stale", "queued_member_set_changed"
    for identity, old in old_members.items():
        new = new_members[identity]
        for key in ("laneId", "sequence", "principalId"):
            if old.get(key) != new.get(key):
                return "stale", "queued_member_identity_changed"
        for key in ("head", "reviewRef"):
            if old.get(key) not in (None, "") and old.get(key) != new.get(key):
                return "stale", "queued_known_member_" + key + "_changed"
        old_state, new_state = old.get("state"), new.get("state")
        if old_state in {"included", "staged"} and new_state not in {old_state, "staged"}:
            return "stale", "queued_member_state_regressed"
        if old_state not in {"included", "staged"} and new_state not in {"assigned", "pending", "handed-off", "parked", "included", "staged"}:
            return "stale", "queued_member_state_changed"
        if not _dependencies_progressed(old.get("dependencies"), new.get("dependencies")):
            return "stale", "queued_dependency_declarations_changed"
        if not _dependency_closure_progressed(old.get("dependencyClosure"), new.get("dependencyClosure")):
            return "stale", "queued_dependency_closure_changed"
    if method == "release.enqueue":
        assignment = arguments.get("assignmentId")
        target = new_members.get(assignment)
        if (target is None or target.get("laneId") != arguments.get("laneId")
                or target.get("principalId") != principal_id):
            return "stale", "queued_assignment_identity_changed"
        if target.get("head") in (None, "") or target.get("reviewRef") in (None, ""):
            return "unready", "assignment_waiting_for_reviewed_handoff"
        if target.get("state") not in {"included", "staged"}:
            return "unready", "assignment_not_included_in_lane"
        closure = {item["name"]: item for item in target.get("dependencyClosure", [])}
        for dependency in target.get("dependencies", []):
            prerequisite = closure.get(dependency["prerequisite"])
            if dependency.get("head") in (None, "") or prerequisite is None or prerequisite.get("head") != dependency["head"]:
                return "unready", "assignment_waiting_for_dependency_head"
            acceptable_states = {"included", "staged"} if prerequisite.get("lane") == target.get("laneId") else {"staged"}
            if prerequisite.get("state") not in acceptable_states:
                return "unready", "assignment_waiting_for_dependency_stage"
        try:
            task_ref = f"refs/starlings/{batch_name}/tasks/{assignment}"
            if gitops.ref_value(mirror, task_ref) != target["head"]:
                return "stale", "assignment_head_ref_changed"
            lane_tip = next(item["tip"] for item in new_lanes if item["id"] == arguments["laneId"])
            if not gitops.is_ancestor(mirror, target["head"], lane_tip):
                return "unready", "assignment_head_not_in_frozen_lane"
        except (OSError, ValueError, StopIteration, gitops.GitError):
            return "unready", "assignment_head_not_in_frozen_lane"
    return "ready", "ready"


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
                        audit_context, drain_capability=None, expected_head=None,
                        resource_version=None):
    """Reserve the target fence in the same tx as the operation running CAS."""
    resource = f"target:{authority}:{target}"

    def admission_check(active_connection):
        release_windows.require_write_admission(store, authority, connection=active_connection)
        require_no_backlog(
            active_connection, authority, drain_capability=drain_capability,
            store=store, child_id=owner, target=target, expected_head=expected_head,
            resource_version=resource_version,
        )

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
