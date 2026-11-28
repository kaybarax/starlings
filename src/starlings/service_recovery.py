"""Typed service boundary for promotion journal recovery.

This module is the service-side foundation for the legacy ``recover BATCH``
and ``recover BATCH --resolve ID --as ...`` operations.  It deliberately
keeps the existing release-window reconciliation request on its separate
``resourceType=release-window`` shape.  Owner dispatch is enabled only when
the promotion owner supplies the under-lease fence callback documented by
``owner_fence`` below.
"""

from __future__ import annotations

import hashlib
import json
import re

from . import gitops, verifier
from . import audit, batches, promotion
from .errors import ApiError
from .service_artifacts import ArtifactError, capture_service_result
from .service import Response, _failure


_BATCH_REQUIRED = {"resourceType", "batch"}
_RESOLVE_REQUIRED = _BATCH_REQUIRED | {"promotionId", "outcome"}
_OPTIONAL_MUTATION_FIELDS = {"owner", "leaseSeconds"}
_BATCH_FENCE_FIELDS = {"resourceType", "batch"}
_RESOLVE_FENCE_FIELDS = {"resourceType", "batch", "promotionId", "outcome"}
_BATCH_EXPECTED = {"resourceVersion", "policyDigest", "journalDigest", "refDigest"}
_RESOLVE_EXPECTED = _BATCH_EXPECTED | {"promotionDigest", "expectedRef", "expectedObjectId"}
_SAFE_REF = re.compile(r"refs/heads/[A-Za-z0-9._/-]{1,256}\Z")
_SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")


def _hash(value):
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(payload.encode("ascii")).hexdigest()


def _valid_digest(value):
    return type(value) is str and len(value) == 64 and all(ch in "0123456789abcdef" for ch in value)


def _batch(service, name):
    if service.authority is None:
        return None
    row = service.context.store.connection.execute(
        "SELECT * FROM batches WHERE name = ?", (name,),
    ).fetchone()
    if row is None or row["authority"] != str(service.authority):
        return None
    return row


def _owned_snapshot(service, batch_row):
    """Hash exact recovery-owned journal state and current target observations.

    The rows are consumed only inside the service and are never returned.
    Hashing a canonical, batch-scoped projection lets acceptance and owner
    lease callbacks compare the same state without exposing private SQL rows.
    """
    connection = service.context.store.connection
    batch = batch_row["name"]
    promotion_rows = [dict(row) for row in connection.execute(
        "SELECT * FROM promotions WHERE batch=? ORDER BY created,id", (batch,),
    )]
    lane_rows = [dict(row) for row in connection.execute(
        "SELECT * FROM lanes WHERE batch=? ORDER BY position,name", (batch,),
    )]
    intent_rows = [dict(row) for row in connection.execute(
        "SELECT * FROM include_intents WHERE batch=? ORDER BY created,lane", (batch,),
    )]
    task_rows = [dict(row) for row in connection.execute(
        "SELECT * FROM tasks WHERE batch=? ORDER BY lane,seq,name", (batch,),
    )]
    run_rows = [dict(row) for row in connection.execute(
        "SELECT r.* "
        "FROM runs r JOIN plans p ON p.id=r.plan_id WHERE p.batch=? ORDER BY r.started,r.id", (batch,),
    )]
    process_rows = [dict(row) for row in connection.execute(
        "SELECT rp.run_id,rp.check_id,rp.pgid,rp.job FROM run_processes rp "
        "JOIN runs r ON r.id=rp.run_id JOIN plans p ON p.id=r.plan_id "
        "WHERE p.batch=? ORDER BY rp.run_id,rp.check_id", (batch,),
    )]
    targets = {(f"refs/heads/{batch_row['staging']}", str(service.authority)),
               (f"refs/heads/{batch_row['release']}", str(service.authority))}
    for row in promotion_rows:
        if row["state"] in {"intent", "ambiguous"}:
            expected_repository = batch_row["mirror"] if row["gate"] == "task" else str(service.authority)
            if row["repository"] == expected_repository:
                targets.add((row["target"], row["repository"]))
    refs = []
    for target, repository in sorted(targets):
        if not _SAFE_REF.fullmatch(target):
            # Invalid stored refs are included as opaque data in the journal
            # digest but never interpreted or echoed to callers.
            observed = None
        else:
            try:
                observed = gitops.ref_value(repository, target)
            except Exception:
                observed = "unavailable"
        refs.append({"targetDigest": _hash(target), "observed": observed})
    snapshot = {
        "batch": dict(batch_row),
        "promotions": promotion_rows, "lanes": lane_rows, "includeIntents": intent_rows,
        "tasks": task_rows, "runs": run_rows, "processes": process_rows,
    }
    return _hash(snapshot), _hash(refs), refs


def _vector(service, batch_row):
    """Return private keyed state for causally checking owner effects.

    Lease rows are intentionally excluded: the owner must verify its exact
    acquired lease token at every effect boundary, while foreign/live lease
    handling remains with the existing lease owner. The vector includes
    batch-owned durable state and read-only target refs; it is never projected.
    """
    connection = service.context.store.connection
    batch = batch_row["name"]
    vector = {}
    current_batch = connection.execute("SELECT * FROM batches WHERE name=?", (batch,)).fetchone()
    vector[f"batch:{batch}"] = dict(current_batch) if current_batch is not None else None
    table_queries = (
        ("plan", "SELECT * FROM plans WHERE batch=? ORDER BY id", (batch,)),
        ("promotion", "SELECT * FROM promotions WHERE batch=? ORDER BY id", (batch,)),
        ("lane", "SELECT * FROM lanes WHERE batch=? ORDER BY name", (batch,)),
        ("task", "SELECT * FROM tasks WHERE batch=? ORDER BY name", (batch,)),
        ("include", "SELECT * FROM include_intents WHERE batch=? ORDER BY lane", (batch,)),
        ("candidate", "SELECT * FROM candidates WHERE batch=? ORDER BY id", (batch,)),
        ("taskCandidate", "SELECT * FROM task_candidates WHERE batch=? ORDER BY id", (batch,)),
        ("resolution", "SELECT * FROM resolutions WHERE batch=? ORDER BY lane,task", (batch,)),
        ("run", "SELECT r.* FROM runs r JOIN plans p ON p.id=r.plan_id WHERE p.batch=? ORDER BY r.id", (batch,)),
        ("process", "SELECT rp.* FROM run_processes rp JOIN runs r ON r.id=rp.run_id "
         "JOIN plans p ON p.id=r.plan_id WHERE p.batch=? ORDER BY rp.run_id,rp.check_id", (batch,)),
    )
    keys = {
        "plan": lambda row: row["id"],
        "promotion": lambda row: row["id"], "lane": lambda row: row["name"],
        "task": lambda row: row["name"], "include": lambda row: row["lane"],
        "candidate": lambda row: row["id"], "taskCandidate": lambda row: row["id"],
        "resolution": lambda row: f"{row['lane']}/{row['task']}",
        "run": lambda row: row["id"], "process": lambda row: f"{row['run_id']}/{row['check_id']}",
    }
    for kind, query, parameters in table_queries:
        for row in connection.execute(query, parameters):
            vector[f"{kind}:{keys[kind](row)}"] = dict(row)
    # Include the authority-scoped provenance records touched by recovered
    # staging promotions. These remain private; the public surface sees hashes.
    authority = str(service.authority)
    promotion_rows = [row for key, row in vector.items() if key.startswith("promotion:")]
    promotion_targets = {row["target"] for row in promotion_rows}
    promotion_candidates = {row["candidate_id"] for row in promotion_rows}
    for row in connection.execute(
        "SELECT * FROM provenance_active_baselines WHERE authority=? ORDER BY target_ref", (authority,),
    ):
        if row["target_ref"] in promotion_targets:
            vector[f"provenanceBaseline:{row['target_ref']}"] = dict(row)
    for row in connection.execute(
        "SELECT * FROM provenance_baselines WHERE authority=? ORDER BY record_id", (authority,),
    ):
        if row["target_ref"] in promotion_targets:
            vector[f"provenanceRecord:{row['record_id']}"] = dict(row)
    for row in connection.execute(
        "SELECT * FROM staged_candidate_provenance WHERE authority=? ORDER BY record_id", (authority,),
    ):
        if row["candidate_id"] in promotion_candidates:
            vector[f"provenanceCandidate:{row['record_id']}"] = dict(row)
    for kind, table, key_column in (
        ("provenancePark", "provenance_parks", "park_id"),
        ("provenanceResolution", "provenance_park_resolutions", "record_id"),
    ):
        for row in connection.execute(f"SELECT * FROM {table} WHERE authority=? ORDER BY {key_column}", (authority,)):
            if row["target_ref"] in promotion_targets:
                vector[f"{kind}:{row[key_column]}"] = dict(row)

    trusted = verifier.current_trust(connection, authority)
    vector["_trust"] = {
        "seq": trusted["seq"] if trusted else None,
        "digest": trusted["digest"] if trusted else None,
    }
    _, _, refs = _owned_snapshot(service, batch_row)
    for item in refs:
        vector[f"_ref:{item['targetDigest']}"] = item["observed"]
    return vector


class RecoveryGuard:
    """Private causal fence shared only with trusted recovery owner code.

    The owner checks the complete accepted vector before every effect. It may
    advance the vector only by supplying exact before/after rows for a closed
    recovery subject after its own transition has been confirmed.
    """

    def __init__(self, service, request):
        self.service = service
        self.request = request
        batch_row = _batch(service, request.arguments["batch"])
        if batch_row is None:
            raise ValueError("recovery batch is outside the bound authority")
        self.batch_row = batch_row
        self.expected = _vector(service, batch_row)

    def _has_owned_lease(self, lease):
        if type(lease) is not dict:
            return False
        if type(lease.get("resource")) is not str or type(lease.get("token")) is not str:
            return False
        row = self.service.context.store.connection.execute(
            "SELECT resource,owner,token,expires FROM leases WHERE resource=?", (lease["resource"],),
        ).fetchone()
        return bool(row and row["token"] == lease["token"] and row["owner"] == lease.get("owner")
                    and row["expires"] > self.service.context.store.clock())

    def before_effect(self, subject, lease):
        """Require exact full-vector equality and the exact currently-held lease."""
        if not self._has_owned_lease(lease) or not self._lease_matches_subject(subject, lease):
            return False
        current = _vector(self.service, self.batch_row)
        return current == self.expected

    def effect_succeeded(self, subject, lease, transitions):
        """Advance only exact owner-declared durable row changes.

        ``transitions`` maps private vector keys to ``{"before": row|None,
        "after": row|None}``. Every actual vector delta must be listed, each
        listed old value must match the preceding causal vector, and the new
        value must already be durable. Ref or trust changes are never allowed.
        """
        if (not self._has_owned_lease(lease) or not self._lease_matches_subject(subject, lease)
                or type(transitions) is not dict):
            return False
        current = _vector(self.service, self.batch_row)
        if not isinstance(current, dict):
            return False
        kind, subject_id = subject.get("kind"), subject.get("id")
        if type(kind) is not str or type(subject_id) is not str or not subject_id:
            return False
        allowed = self._allowed_transition_keys(kind, subject_id)
        if allowed is None or set(transitions) - allowed:
            return False
        for key, change in transitions.items():
            if type(change) is not dict or set(change) != {"before", "after"}:
                return False
            before = self.expected.get(key)
            after = current.get(key)
            if before != change["before"] or after != change["after"]:
                return False
        changed = {key for key in set(self.expected) | set(current)
                   if self.expected.get(key) != current.get(key)}
        if changed != set(transitions):
            return False
        if any(key.startswith(("_trust", "_ref:")) for key in changed):
            return False
        for key, change in transitions.items():
            if change["after"] is None:
                self.expected.pop(key, None)
            else:
                self.expected[key] = change["after"]
        return True

    def confirm_promotion(self, promotion_id, state, observed, lease):
        subject = {"kind": "promotion", "id": promotion_id}
        if (state not in {"landed", "not-applied", "ambiguous"}
                or not self._has_owned_lease(lease) or not self._lease_matches_subject(subject, lease)):
            return False
        current = _vector(self.service, self.batch_row)
        key = f"promotion:{promotion_id}"
        old, new = self.expected.get(key), current.get(key)
        if (old is None or new is None or old["state"] not in {"intent", "ambiguous"}
                or new["state"] != state or new["observed"] != observed):
            return False
        changed = {item for item in set(self.expected) | set(current)
                   if self.expected.get(item) != current.get(item)}
        allowed = self._allowed_transition_keys("promotion", promotion_id)
        if changed - allowed:
            return False
        promotion_fields = {"state", "observed", "resolution", "record_id", "record", "finished"}
        if not self._same_except(old, new, promotion_fields):
            return False
        if state != "landed":
            if changed != {key} or any(old.get(field) != new.get(field) for field in ("record_id", "record")):
                return False
            if state == "not-applied" and new.get("resolution") not in (old.get("resolution"), "operator:not-applied"):
                return False
        if state == "landed":
            if new.get("record_id") is None or new.get("record") is None or new.get("finished") is None:
                return False
            if old["gate"] == "task":
                candidate = current.get(f"taskCandidate:{old['candidate_id']}")
                task = current.get(f"task:{candidate['task']}") if candidate else None
                lane = current.get(f"lane:{candidate['lane']}") if candidate else None
                before_candidate = self.expected.get(f"taskCandidate:{old['candidate_id']}")
                before_task = self.expected.get(f"task:{candidate['task']}") if candidate else None
                before_lane = self.expected.get(f"lane:{candidate['lane']}") if candidate else None
                if (candidate is None or before_candidate is None or not self._same_except(before_candidate, candidate, {"state"})
                        or candidate["state"] != "included" or task is None or before_task is None
                        or not self._same_except(before_task, task, {"state", "reason", "park_kind", "included_commit", "included_position"})
                        or task["state"] != "included" or task["included_commit"] != old["new"]
                        or lane is None or before_lane is None
                        or not self._same_except(before_lane, lane, {"tip"}) or lane["tip"] != old["new"]):
                    return False
                if candidate.get("resolution"):
                    resolution_key = f"resolution:{candidate['lane']}/{candidate['task']}"
                    resolution = current.get(resolution_key)
                    expected_resolution = json.loads(candidate["resolution"])
                    if resolution is None or [resolution[field] for field in ("head", "review", "lane_parent", "ref")] != expected_resolution:
                        return False
            elif old["gate"] == "staging":
                candidate = current.get(f"candidate:{old['candidate_id']}")
                before_candidate = self.expected.get(f"candidate:{old['candidate_id']}")
                if (candidate is None or before_candidate is None
                        or not self._same_except(before_candidate, candidate, {"state"})
                        or candidate["state"] != "staged"):
                    return False
                for lane_name in json.loads(candidate["lanes"]):
                    lane = current.get(f"lane:{lane_name}")
                    before_lane = self.expected.get(f"lane:{lane_name}")
                    if (lane is None or before_lane is None
                            or not self._same_except(before_lane, lane, {"staged_candidate"})
                            or lane["staged_candidate"] != candidate["id"]):
                        return False
                    for task_key, task in current.items():
                        if (task_key.startswith("task:") and task.get("lane") == lane_name
                                and task.get("state") == "staged"):
                            before_task = self.expected.get(task_key)
                            if (before_task is None or before_task.get("state") != "included"
                                    or not self._same_except(before_task, task, {"state", "candidate"})
                                    or task.get("candidate") != candidate["id"]):
                                return False
                provenance_rows = [row for key, row in current.items()
                                   if key.startswith("provenanceCandidate:")
                                   and row["candidate_id"] == old["candidate_id"]]
                if (len(provenance_rows) != 1 or provenance_rows[0]["authority"] != str(self.service.authority)
                        or provenance_rows[0]["target_ref"] != old["target"]
                        or provenance_rows[0]["candidate_commit"] != old["new"]):
                    return False
        transitions = {item: {"before": self.expected.get(item), "after": current.get(item)} for item in changed}
        return self.effect_succeeded(subject, lease, transitions)

    def confirm_include(self, lane_name, task_name, old, new, action, lease):
        subject = {"kind": "lane", "id": lane_name}
        if (action not in {"finished", "dropped"}
                or not self._has_owned_lease(lease) or not self._lease_matches_subject(subject, lease)):
            return False
        current = _vector(self.service, self.batch_row)
        intent_key = f"include:{lane_name}"
        intent_before = self.expected.get(intent_key)
        if (intent_before is None or intent_before["task"] != task_name
                or intent_before["old"] != (old or "") or intent_before["new"] != new):
            return False
        if current.get(intent_key) is not None:
            return False
        task = current.get(f"task:{task_name}")
        lane = current.get(f"lane:{lane_name}")
        if action == "finished":
            before_task = self.expected.get(f"task:{task_name}")
            before_lane = self.expected.get(f"lane:{lane_name}")
            if (task is None or task["state"] != "included" or task["included_commit"] != new
                    or before_task is None or not self._same_except(
                        before_task, task, {"state", "reason", "park_kind", "included_commit", "included_position"},
                    ) or lane is None or lane["tip"] != new or before_lane is None
                    or not self._same_except(before_lane, lane, {"tip"})):
                return False
            if intent_before.get("resolution"):
                resolution = current.get(f"resolution:{lane_name}/{task_name}")
                wanted = json.loads(intent_before["resolution"])
                if resolution is None or [resolution[field] for field in ("head", "review", "lane_parent", "ref")] != wanted:
                    return False
        elif (task != self.expected.get(f"task:{task_name}") or lane != self.expected.get(f"lane:{lane_name}")):
            return False
        changed = {item for item in set(self.expected) | set(current)
                   if self.expected.get(item) != current.get(item)}
        allowed = {intent_key, f"task:{task_name}", f"lane:{lane_name}", f"resolution:{lane_name}/{task_name}"}
        if changed - allowed or intent_key not in changed:
            return False
        if action == "dropped" and changed != {intent_key}:
            return False
        transitions = {item: {"before": self.expected.get(item), "after": current.get(item)} for item in changed}
        return self.effect_succeeded(subject, lease, transitions)

    def confirm_run(self, run_id, groups_reaped, lease):
        subject = {"kind": "run", "id": run_id}
        if (groups_reaped is not True or not self._has_owned_lease(lease)
                or not self._lease_matches_subject(subject, lease)):
            return False
        current = _vector(self.service, self.batch_row)
        key = f"run:{run_id}"
        before, after = self.expected.get(key), current.get(key)
        if (before is None or after is None or before["state"] != "running"
                or after["state"] != "interrupted" or after["receipt_id"] is not None
                or after["reason"] != "runner lost; interrupted by recovery, no receipt is signed"
                or after["finished"] is None):
            return False
        changed = {item for item in set(self.expected) | set(current)
                   if self.expected.get(item) != current.get(item)}
        allowed = self._allowed_transition_keys("run", run_id)
        if changed - allowed or not changed or key not in changed:
            return False
        if any(item.startswith(f"process:{run_id}/") for item in current):
            return False
        transitions = {item: {"before": self.expected.get(item), "after": current.get(item)} for item in changed}
        return self.effect_succeeded(subject, lease, transitions)

    def _lease_matches_subject(self, subject, lease):
        if type(subject) is not dict:
            return False
        kind, subject_id = subject.get("kind"), subject.get("id")
        if type(kind) is not str or type(subject_id) is not str:
            return False
        expected_resource = None
        if kind == "promotion":
            row = self.expected.get(f"promotion:{subject_id}")
            if row is not None:
                if row["gate"] == "task":
                    expected_resource = f"lane:{self.batch_row['name']}/{row['target'].rsplit('/', 1)[-1]}"
                else:
                    expected_resource = f"target:{self.batch_row['authority']}:{row['target']}"
        elif kind == "target":
            if subject.get("gate") in {"staging", "release"}:
                expected_resource = f"target:{self.batch_row['authority']}:{subject_id}"
        elif kind == "lane":
            expected_resource = f"lane:{self.batch_row['name']}/{subject_id}"
        elif kind == "run":
            row = self.expected.get(f"run:{subject_id}")
            if row is not None:
                plan = self.service.context.store.connection.execute(
                    "SELECT plan_id FROM runs WHERE id=?", (subject_id,),
                ).fetchone()
                if plan is not None:
                    expected_resource = f"run:{plan['plan_id']}"
        return expected_resource is not None and lease.get("resource") == expected_resource

    @staticmethod
    def _same_except(before, after, allowed_fields):
        return (type(before) is dict and type(after) is dict
                and set(before) == set(after)
                and {key for key in before if before[key] != after[key]} <= allowed_fields)

    def _allowed_transition_keys(self, kind, subject_id):
        if kind == "promotion":
            keys = {f"promotion:{subject_id}"}
            row = self.expected.get(f"promotion:{subject_id}")
            if row is None:
                return None
            candidate_id = row["candidate_id"]
            if row["gate"] == "task":
                candidate = self.expected.get(f"taskCandidate:{candidate_id}")
                if candidate is not None:
                    lane = candidate["lane"]
                    task = candidate["task"]
                    keys.update({f"taskCandidate:{candidate_id}", f"lane:{lane}", f"task:{task}"})
                    if candidate.get("resolution"):
                        keys.add(f"resolution:{lane}/{task}")
            elif row["gate"] == "staging":
                candidate = self.expected.get(f"candidate:{candidate_id}")
                if candidate is not None:
                    keys.add(f"candidate:{candidate_id}")
                    keys.update(key for key, row in self.expected.items()
                                if key.startswith("provenanceCandidate:")
                                and row.get("candidate_id") == candidate_id)
                    # The owner may create one staged-provenance row as part
                    # of a confirmed staging landing.
                    current = _vector(self.service, self.batch_row)
                    keys.update(key for key, row in current.items()
                                if key.startswith("provenanceCandidate:")
                                and row.get("candidate_id") == candidate_id)
                    for lane in json.loads(candidate["lanes"]):
                        keys.add(f"lane:{lane}")
                        for task_key, task in self.expected.items():
                            if task_key.startswith("task:") and task.get("lane") == lane and task.get("state") == "included":
                                keys.add(task_key)
            for key, value in self.expected.items():
                if key.startswith("provenanceBaseline:") and key.removeprefix("provenanceBaseline:") == row["target"]:
                    keys.add(key)
                elif (key.startswith(("provenancePark:", "provenanceResolution:"))
                      and type(value) is dict and value.get("target_ref") == row["target"]):
                    keys.add(key)
            return keys
        if kind == "lane":
            keys = {f"lane:{subject_id}", f"include:{subject_id}"}
            include = self.expected.get(f"include:{subject_id}")
            if include is not None:
                keys.add(f"task:{include['task']}")
                if include.get("resolution"):
                    keys.add(f"resolution:{subject_id}/{include['task']}")
            return keys
        if kind == "run":
            return {f"run:{subject_id}"} | {
                key for key in self.expected if key.startswith(f"process:{subject_id}/")
            }
        return None


def fence(service, request):
    """Return the request fence for one owned batch or ambiguous promotion."""
    if type(request) is not dict and not hasattr(request, "arguments"):
        return _failure("invalid_request")
    args = request.arguments
    if (type(args) is dict and set(args) == {"resourceType", "windowId"}
            and args.get("resourceType") == "release-window"):
        return _window_fence(service, args["windowId"])
    if (type(args) is not dict or args.get("resourceType") not in {"promotion-batch", "promotion"}
            or not _has_exact_shape(args, _BATCH_REQUIRED if args.get("resourceType") == "promotion-batch" else _RESOLVE_REQUIRED,
                                    _BATCH_FENCE_FIELDS if args.get("resourceType") == "promotion-batch" else _RESOLVE_FENCE_FIELDS)
            or type(args.get("batch")) is not str or not _SAFE_ID.fullmatch(args["batch"])):
        return _failure("invalid_request")
    row = _batch(service, args["batch"])
    if row is None:
        return _failure("invalid_request")
    trusted = verifier.current_trust(service.context.store.connection, str(service.authority))
    if trusted is None or trusted["digest"] != row["policy_digest"]:
        return _failure("stale_candidate")
    journal_digest, ref_digest, _ = _owned_snapshot(service, row)
    result = {
        "resourceVersion": trusted["seq"], "policyDigest": trusted["digest"],
        "journalDigest": journal_digest, "refDigest": ref_digest,
    }
    if args["resourceType"] == "promotion":
        if not _SAFE_ID.fullmatch(args["promotionId"]):
            return _failure("invalid_request")
        promotion = service.context.store.connection.execute(
            "SELECT id,batch,gate,target,old,new,tree,parents,repository,state,observed,created "
            "FROM promotions WHERE id=? AND batch=?", (args["promotionId"], args["batch"]),
        ).fetchone()
        if promotion is None or promotion["state"] != "ambiguous":
            return _failure("stale_candidate")
        expected_repository = (row["mirror"] if promotion["gate"] == "task" else row["authority"])
        if promotion["repository"] != expected_repository:
            return _failure("stale_candidate")
        if args["outcome"] not in ("landed", "not-applied"):
            return _failure("invalid_request")
        if not _SAFE_REF.fullmatch(promotion["target"]):
            return _failure("stale_candidate")
        try:
            observed = gitops.ref_value(promotion["repository"], promotion["target"])
        except Exception:
            return _failure("parked_conflict")
        result.update({
            "promotionDigest": _hash(dict(promotion)), "expectedRef": promotion["target"],
            "expectedObjectId": observed,
        })
    return Response(True, result)


def _window_fence(service, window_id):
    """Return an exact, read-only release-window reconciliation observation."""
    from . import release_windows

    if (type(window_id) is not str or not _SAFE_ID.fullmatch(window_id)
            or service.authority is None):
        return _failure("invalid_request")
    connection = service.context.store.connection
    row = connection.execute(
        "SELECT * FROM release_windows WHERE id = ? AND authority = ?",
        (window_id, str(service.authority)),
    ).fetchone()
    if row is None or row["state"] not in {"open", "parked", "ambiguous"}:
        return _failure("stale_candidate")
    if (type(row["target"]) is not str or not _SAFE_REF.fullmatch(row["target"])
            or type(row["request_digest"]) is not str or not _valid_digest(row["request_digest"])
            or type(row["version"]) is not int or row["version"] < 1):
        return _failure("parked_conflict")

    binding = release_windows._window_binding(service.context.store, row)
    owner_lease = connection.execute(
        "SELECT owner,token,expires FROM leases WHERE resource = ?",
        ("release-window:" + window_id,),
    ).fetchone()
    if (binding["resource"] != "release-window:" + window_id
            or binding["requestDigest"] != row["request_digest"]
            or binding["target"] != row["target"]
            or binding["owner"] != row["operation_id"]
            or binding["authorityDigest"] != hashlib.sha256(row["authority"].encode("utf-8")).hexdigest()
            or binding["correlationId"] != row["correlation_id"]
            or type(binding.get("deadline")) not in (int, float)
            or type(binding.get("seconds")) is not int
            or not 0 < binding["seconds"] <= 86400
            or (owner_lease is not None and (
                owner_lease["owner"] != row["operation_id"]
                or hashlib.sha256(owner_lease["token"].encode("ascii")).hexdigest() != binding["tokenDigest"]
            ))):
        return _failure("parked_conflict")
    if owner_lease is not None and owner_lease["expires"] > service.context.store.clock():
        return _failure("parked_conflict")
    protected = binding.get("protectedTargets")
    target_prefix = f"target:{service.authority}:refs/heads/"
    if (type(protected) is not list or not protected or len(set(protected)) != len(protected)
            or any(type(resource) is not str or not resource.startswith(target_prefix)
                   or not _SAFE_REF.fullmatch(resource[len(f"target:{service.authority}:"):])
                   for resource in protected)):
        return _failure("parked_conflict")
    for resource in protected:
        lease = connection.execute(
            "SELECT expires FROM leases WHERE resource = ?", (resource,),
        ).fetchone()
        if lease is not None and lease["expires"] > service.context.store.clock():
            return _failure("parked_conflict")

    frozen = release_windows.frozen_inputs(service.context.store, window_id)
    if frozen is not None and frozen.get("frozen") is not True:
        return _failure("parked_conflict")
    input_digest = None if frozen is None else frozen.get("digest")
    if (frozen is not None and (not _valid_digest(input_digest)
            or hashlib.sha256(json.dumps(
                frozen["inputs"], sort_keys=True, separators=(",", ":"), allow_nan=False,
            ).encode("utf-8")).hexdigest() != input_digest)):
        return _failure("parked_conflict")
    try:
        observed = gitops.ref_value(service.authority, row["target"])
    except Exception:
        return _failure("parked_conflict")
    if (type(observed) is not str or len(observed) not in (40, 64)
            or any(ch not in "0123456789abcdef" for ch in observed)):
        return _failure("stale_candidate")
    return Response(True, {
        "windowId": window_id, "requestDigest": row["request_digest"],
        "inputDigest": input_digest, "resourceVersion": row["version"],
        "targetRef": row["target"], "observedObjectId": observed,
    })


def validate(service, request, *, require_key=False, check_fence=True):
    """Validate shape, authority ownership and current acceptance fence."""
    if type(request.arguments) is not dict or type(request.expected) is not dict:
        return _failure("invalid_request")
    args, expected = request.arguments, request.expected
    resource_type = args.get("resourceType")
    resolve = resource_type == "promotion"
    if resource_type not in {"promotion-batch", "promotion"}:
        return _failure("invalid_request")
    if ((request.method == "recovery.reconcile" and resource_type != "promotion-batch")
            or (request.method == "recovery.resolve" and resource_type != "promotion")
            or request.method not in {"recovery.reconcile", "recovery.resolve"}):
        return _failure("invalid_request")
    if not _has_exact_shape(args, _RESOLVE_REQUIRED if resolve else _BATCH_REQUIRED):
        return _failure("invalid_request")
    if set(expected) != (_RESOLVE_EXPECTED if resolve else _BATCH_EXPECTED):
        return _failure("invalid_request")
    if (type(args.get("batch")) is not str or not _SAFE_ID.fullmatch(args["batch"])
            or ("owner" in args and (type(args["owner"]) is not str or not args["owner"].strip()
                                     or len(args["owner"]) > 128))
            or ("leaseSeconds" in args and (type(args["leaseSeconds"]) is not int
                                           or not 1 <= args["leaseSeconds"] <= 86400))):
        return _failure("invalid_request")
    if require_key and (type(request.idempotency_key) is not str or not request.idempotency_key):
        return _failure("invalid_request")
    if resolve and (type(args.get("promotionId")) is not str or not _SAFE_ID.fullmatch(args["promotionId"])
                    or args.get("outcome") not in ("landed", "not-applied")):
        return _failure("invalid_request")
    if (type(expected.get("resourceVersion")) is not int or expected["resourceVersion"] < 0
            or not _valid_digest(expected.get("policyDigest"))
            or not _valid_digest(expected.get("journalDigest"))
            or not _valid_digest(expected.get("refDigest"))):
        return _failure("invalid_request")
    if resolve and (not _valid_digest(expected.get("promotionDigest"))
                    or not _SAFE_REF.fullmatch(expected.get("expectedRef", ""))
                    or (expected.get("expectedObjectId") is not None and
                        (type(expected["expectedObjectId"]) is not str or len(expected["expectedObjectId"]) not in (40, 64)
                         or any(ch not in "0123456789abcdef" for ch in expected["expectedObjectId"])) )):
        return _failure("invalid_request")
    if service.authority is None or _batch(service, args["batch"]) is None:
        return _failure("invalid_request")
    if check_fence:
        response = fence(service, request)
        if not response.ok:
            return response
        if response.data != expected:
            return _failure("stale_candidate")
    return None


def _has_exact_shape(value, required, query_shape=None):
    keys = set(value)
    if keys == required or (query_shape is not None and keys == query_shape):
        return True
    return required <= keys and keys - required <= _OPTIONAL_MUTATION_FIELDS


def owner_fence(service, request):
    """Create a private owner guard only for the exact accepted batch fence."""
    current = fence(service, request)
    if not current.ok or current.data != request.expected:
        return None
    try:
        return RecoveryGuard(service, request)
    except (KeyError, ValueError):
        return None


_FAILURE_CODES = {
    "invalid": "invalid_request", "stale": "stale_candidate", "blocked": "parked_conflict",
    "pending": "parked_conflict", "failed": "failed_check", "conflict": "stale_candidate",
    "parked": "parked_conflict",
}


def _owner_reference(service, result):
    if type(result) is not dict:
        return None
    candidate = result.get("promotion_id")
    if type(candidate) is str and len(candidate) <= 128:
        row = service.context.store.connection.execute(
            "SELECT id FROM promotions WHERE id=? AND batch=?", (candidate, result.get("batch")),
        ).fetchone()
        if row is not None:
            return candidate
    return result.get("batch") if type(result.get("batch")) is str else None


def _capture(service, batch, status, result, *, error=None):
    payload = {"status": status, "data": result}
    if error is not None:
        payload["error"] = error
    return capture_service_result(service, kind="recovery.result", resource_id=batch, payload=payload)


def _owner_failure(service, batch, exc, partial=None):
    owner_result = getattr(exc, "recovery_partial_result", None)
    data = (owner_result if type(owner_result) is dict else
            partial if type(partial) is dict and (partial.get("actions") or partial.get("skipped") or partial.get("parked")) else
            exc.data if type(exc.data) is dict else {})
    owner_error = {"status": exc.status, "code": exc.code, "message": exc.message}
    if exc.data is not None:
        owner_error["data"] = exc.data
    try:
        artifact = _capture(service, batch, exc.status, data, error=owner_error)
    except ArtifactError as artifact_error:
        reason = artifact_error.code[:64]
        return Response(False, error=ApiError.create(
            "parked_conflict", resource_ref=_owner_reference(service, data) or batch,
            details={"reason": reason, "ownerStatus": exc.status, "ownerCode": exc.code},
        ))
    code = _FAILURE_CODES.get(exc.status, "parked_conflict")
    details = {"ownerStatus": exc.status, "ownerCode": exc.code,
               "resultArtifact": artifact.to_dict(), "result": bounded_result(exc.status, data)}
    return Response(False, error=ApiError.create(
        code, resource_ref=_owner_reference(service, data) or batch, details=details,
    ))


def _unexpected_owner_failure(service, batch, exc, partial):
    data = getattr(exc, "recovery_partial_result", None)
    if type(data) is not dict:
        data = partial if type(partial) is dict else {"batch": batch, "actions": [], "skipped": [], "parked": []}
    try:
        artifact = _capture(
            service, batch, "interrupted", data,
            error={"code": "owner_recovery_interrupted", "message": "owner_recovery_did_not_complete"},
        )
    except ArtifactError as artifact_error:
        return Response(False, error=ApiError.create(
            "parked_conflict", resource_ref=_owner_reference(service, data) or batch,
            details={"reason": artifact_error.code[:64], "result": bounded_result("interrupted", data)},
        ))
    return Response(False, error=ApiError.create(
        "parked_conflict", resource_ref=_owner_reference(service, data) or batch,
        details={"reason": "owner_recovery_interrupted", "resultArtifact": artifact.to_dict(),
                 "result": bounded_result("interrupted", data)},
    ))


def dispatch(service, request, authority_result):
    """Execute batch recovery only after the durable service operation is accepted."""
    invalid = validate(service, request)
    if invalid is not None:
        return invalid
    guard = owner_fence(service, request)
    if guard is None:
        return _failure("stale_candidate", resource_ref=request.arguments["batch"])
    current = audit.current()
    if (current is None or current[0] is not service.context.store
            or current[1].method != request.method):
        return _failure("parked_conflict", resource_ref=request.arguments["batch"])
    args = request.arguments
    owner = args.get("owner") or current[1].operation_id
    owner_progress = {"status": "pending", "data": {
        "batch": args["batch"], "actions": [], "skipped": [], "parked": [],
    }}

    def remember_progress(status, result):
        owner_progress["status"] = status
        owner_progress["data"] = result

    try:
        if request.method == "recovery.resolve":
            status, result = promotion.recover(
                service.context, args["batch"], resolve=args["promotionId"],
                outcome=args["outcome"], owner=owner, seconds=args.get("leaseSeconds", 600),
                _service_fence=guard, _progress_sink=remember_progress,
            )
        else:
            status, result = promotion.recover(
                service.context, args["batch"], owner=owner, seconds=args.get("leaseSeconds", 600),
                _service_fence=guard, _progress_sink=remember_progress,
            )
    except batches.Failure as exc:
        return _owner_failure(service, args["batch"], exc, owner_progress["data"])
    except audit.AuditFailure as exc:
        try:
            exc.recovery_partial_result = owner_progress["data"]
            exc.recovery_partial_artifact = _capture(
                service, args["batch"], owner_progress["status"], owner_progress["data"],
                error={"code": "audit_failure", "message": "owner_audit_failed"},
            ).to_dict()
        except Exception:
            pass
        raise
    except Exception as exc:
        return _unexpected_owner_failure(service, args["batch"], exc, owner_progress["data"])
    try:
        artifact = _capture(service, args["batch"], status, result)
    except ArtifactError as exc:
        reason = exc.code[:64]
        return Response(False, error=ApiError.create(
            "parked_conflict", resource_ref=_owner_reference(service, result) or args["batch"],
            details={"reason": reason, "result": bounded_result(status, result)},
        ))
    return Response(True, {
        **bounded_result(status, result), "authorityResult": authority_result,
        "resultArtifact": artifact.to_dict(),
        "promotionJournalRefs": [
            item["promotionId"] for item in bounded_result(status, result).get("parked", [])
            if type(item.get("promotionId")) is str
        ],
    })


def bounded_result(status, value):
    """Project a legacy recovery result into a bounded, path-free summary."""
    result = {"status": status}
    if type(value) is not dict:
        return result
    if type(value.get("batch")) is str and len(value["batch"]) <= 128:
        result["batch"] = value["batch"]
    for kind in ("actions", "skipped", "parked"):
        items = value.get(kind)
        if type(items) is not list:
            continue
        safe_items = []
        for item in items[:64]:
            if type(item) is not dict:
                continue
            safe = {}
            for source, target in (("kind", "kind"), ("state", "state"), ("gate", "gate"),
                                   ("run_id", "runId"), ("plan_id", "planId"),
                                   ("promotion_id", "promotionId"), ("lane", "lane"),
                                   ("target", "target"), ("old", "oldObjectId"),
                                   ("new", "newObjectId"), ("observed", "observedObjectId"),
                                   ("recovered", "recovered"), ("groups_reaped", "groupsReaped"),
                                   ("run_worktree_root_removed", "runWorktreeRootRemoved"),
                                   ("mirror_pruned", "mirrorPruned")):
                candidate = item.get(source)
                if type(candidate) in (str, bool) and len(candidate) <= 512 if type(candidate) is str else type(candidate) is bool:
                    safe[target] = candidate
            if type(item.get("removed_jobs")) is list:
                safe["removedJobs"] = [value[:128] for value in item["removed_jobs"][:64]
                                       if type(value) is str and len(value) <= 128]
            if type(item.get("removed_worktrees")) is list:
                safe["removedWorktrees"] = [value.replace("\\", "/").rsplit("/", 1)[-1][:128]
                                             for value in item["removed_worktrees"][:64]
                                             if type(value) is str and len(value) <= 1024]
            if safe:
                safe_items.append(safe)
        result[kind] = safe_items
    return result
