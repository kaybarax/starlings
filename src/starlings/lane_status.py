"""Read-only status and explanation of managed lanes, their dependencies and groups.

Every function here only reads: the store (lane tables, attributions,
dependencies, groups) and the authority's refs. Nothing parks, clears,
reconciles or records anything, so a status read never changes what it
reports. A lane ref that differs from its recorded tip is reported, not
parked; the next lane write parks it (``managed_lanes.reconcile``).

Lane states, in precedence order:

- ``parked``: the lane has an open park (``lane-diverged``,
  ``external-movement``, ``refresh-conflict`` or ``refresh-review``);
- ``refreshed``: the lane has an open stage that a clean refresh re-staged on
  the refreshed tip (``refreshed_from`` names the stage it replaced);
- ``staged``: the lane has an open stage;
- ``ready``: the lane's exact current tip is ready against the current
  integration target head, with its first-ready position;
- ``eligible``: nothing holds the lane, but it has not been marked ready;
- ``integrated``: the integration target contains the lane tip;
- ``superseded``: the lane's latest readiness or stage ended for a reason
  other than staging, landing or a batch end (for example ``tip-moved``,
  ``target-moved``, ``superseded`` or ``refresh-stale``) and the lane is
  still at that record's tip (a lane that has moved on since, by a refresh
  or new work, is decided by its current reasons instead);
- ``blocked``: something holds the lane (``reasons`` says what: for example
  ``refresh-required``, ``handoff-pending``, a review reason or an
  unsatisfied prerequisite).

A ``staged`` or ``refreshed`` lane staged against an older integration
target head also reports the note ``target-moved-since-stage`` (the stage's
target head and the current one); its state is unchanged, and ``lanes
refresh`` takes the moved target in.

The reason codes are the ones ``managed_lanes.readiness_reasons``, the
review seam and the dependency seam report; nothing here invents a decision
the operations would not make.
"""

from __future__ import annotations

from . import gitops, lane_deps, managed_lanes, stage_groups
from .batches import Failure

# Readiness and stage endings that do not make a lane superseded.
_ORDINARY_READY_CLEARS = frozenset({"staged", "batch-ended"})
_ORDINARY_STAGE_ENDS = frozenset({"landed", "refreshed"})


def _ready_rows(c, lane_id):
    return c.execute("SELECT * FROM lane_ready WHERE lane_id = ? ORDER BY seq", (lane_id,)).fetchall()


def _stage_rows(c, lane_id):
    return c.execute("SELECT * FROM lane_stages WHERE lane_id = ? ORDER BY created, rowid", (lane_id,)).fetchall()


def _ready_record(row):
    return {"seq": row["seq"], "tip": row["tip"], "target_ref": row["target_ref"], "target_head": row["target_head"],
            "first_ready": row["first_ready"], "cleared": row["cleared"], "clear_reason": row["clear_reason"]}


def _stage_record(row):
    return {"stage_id": row["id"], "batch": row["batch"], "tip": row["tip"], "target_head": row["target_head"], "ready_seq": row["ready_seq"],
            "refreshed_from": row["refreshed_from"], "created": row["created"], "ended": row["ended"], "end_reason": row["end_reason"]}


def _superseded(c, lane_id):
    """The latest readiness or stage ending that superseded the lane's candidate, or None."""
    events = []
    readies = _ready_rows(c, lane_id)
    if readies:
        last = readies[-1]
        if last["cleared"] is not None and last["clear_reason"] not in _ORDINARY_READY_CLEARS:
            events.append((last["cleared"], {"record": "ready", "seq": last["seq"], "reason": last["clear_reason"], "tip": last["tip"]}))
        elif last["cleared"] is None:
            return None
    stages = _stage_rows(c, lane_id)
    if stages:
        last = stages[-1]
        if last["ended"] is not None and last["end_reason"] not in _ORDINARY_STAGE_ENDS:
            events.append((last["ended"], {"record": "stage", "stage_id": last["id"], "reason": last["end_reason"], "tip": last["tip"]}))
    if not events:
        return None
    return max(events, key=lambda item: item[0])[1]


def _first_ready_positions(c, gov, batch):
    if batch is None:
        return {}
    return {row["lane_id"]: index + 1 for index, row in enumerate(managed_lanes.ready_order(c, gov, batch))}


def _group_of(c, lane_id):
    row = c.execute(
        "SELECT g.id, g.name FROM lane_stage_groups g JOIN lane_stage_group_members m ON m.group_id = g.id "
        "WHERE m.lane_id = ? AND g.closed IS NULL", (lane_id,)).fetchone()
    return None if row is None else {"group_id": row["id"], "name": row["name"]}


def _dependency_view(ctx, gov, edges, row, target_head):
    """The lane's prerequisites and dependents with each named task's observed state."""
    c = ctx.store.connection
    names = {}

    def name(lane_id):
        if lane_id not in names:
            found = c.execute("SELECT name FROM lane_identities WHERE id = ?", (lane_id,)).fetchone()
            names[lane_id] = None if found is None else found["name"]
        return names[lane_id]

    def state(lane_id, task):
        return managed_lanes.task_state(ctx, gov, lane_id, task, target_head) or "missing"

    requires = [{"task": edge.task, "prerequisite_lane": name(edge.prerequisite_lane_id), "prerequisite_task": edge.prerequisite_task,
                 "prerequisite_state": state(edge.prerequisite_lane_id, edge.prerequisite_task),
                 "satisfied": state(edge.prerequisite_lane_id, edge.prerequisite_task) in lane_deps.SATISFIED_STATES}
                for edge in edges if edge.lane_id == row["id"]]
    required_by = [{"lane": name(edge.lane_id), "task": edge.task, "prerequisite_task": edge.prerequisite_task,
                    "dependent_state": state(edge.lane_id, edge.task)}
                   for edge in edges if edge.prerequisite_lane_id == row["id"]]
    ok, reasons = managed_lanes.prerequisites_satisfied(ctx, gov, row)
    reasons = [dict(reason) for reason in reasons]
    for reason in reasons:
        for key, label in (("laneId", "lane"), ("prerequisiteLaneId", "prerequisiteLane")):
            if reason.get(key) is not None:
                reason[label] = name(reason[key])
    return {"requires": requires, "required_by": required_by, "satisfied": ok, "reasons": reasons}


def _lane_summary(ctx, gov, row, target_head, batch, positions, edges):
    c = ctx.store.connection
    tip_row = managed_lanes.current_tip(c, row["id"])
    tip = None if tip_row is None else tip_row["tip"]
    ref = gitops.ref_value(gov.authority, managed_lanes.lane_ref(row["name"]))
    intent = c.execute("SELECT 1 FROM lane_tip_intents WHERE lane_id = ?", (row["id"],)).fetchone() is not None
    park = managed_lanes.open_park(c, row["id"])
    stage = managed_lanes.open_stage(c, row["id"])
    ready = managed_lanes.open_ready(c, row["id"])
    member = managed_lanes.batch_member(c, batch, row["id"]) if batch is not None else None
    owner = managed_lanes.current_owner(c, row["id"])
    publication = managed_lanes.last_publication(c, row["id"])
    summary = {
        "lane": row["name"], "lane_id": row["id"], "tip": tip, "tip_cause": None if tip_row is None else tip_row["cause"],
        "ref_matches": ref == tip, "write_in_flight": intent,
        "owner": None if owner is None else {"principal": owner["principal_id"], "harness": owner["harness"]},
        "in_batch": member is not None, "carried": bool(member["carried"]) if member is not None else False,
        "park": managed_lanes.park_view(park),
        "ready": None if ready is None else {**_ready_record(ready), "position": positions.get(row["id"])},
        "stage": None if stage is None else _stage_record(stage),
        "group": _group_of(c, row["id"]),
        "published": None if publication is None else {"branch": publication["branch"], "tip": publication["tip"]},
        "pending_handoffs": [item["task"] for item in managed_lanes.pending_handoffs(c, row["id"])],
        "refreshed": bool(stage is not None and stage["refreshed_from"]) or (tip_row is not None and tip_row["cause"] == "refresh"),
        "superseded": None,
        "reasons": [],
    }
    if tip is None:
        summary["state"] = "blocked"
        summary["reasons"] = [{"code": "no-tip", "explanation": "the lane has not joined a batch yet"}]
        return summary
    if not summary["ref_matches"] and not intent:
        summary["reasons"].append({"code": "lane-diverged", "ref": ref, "recorded": tip})
    if park is not None:
        summary["state"] = "parked"
        return summary
    if stage is not None:
        summary["state"] = "refreshed" if stage["refreshed_from"] else "staged"
        if stage["target_head"] != target_head:
            # Still staged, but against an older integration target head: a
            # refresh takes the moved target in (this read only reports it).
            summary["reasons"].append({"code": "target-moved-since-stage", "stage_target_head": stage["target_head"], "target_head": target_head})
        return summary
    if ready is not None and ready["tip"] == tip and ready["target_head"] == target_head:
        summary["state"] = "ready"
        return summary
    reasons = managed_lanes.readiness_reasons(ctx, gov, row, target_head)
    if any(edge.lane_id == row["id"] for edge in edges):
        ok, dependency_reasons = managed_lanes.prerequisites_satisfied(ctx, gov, row)
        if not ok:
            reasons.extend({**reason, "code": "prerequisites-unsatisfied", "dependency": reason["code"]} for reason in dependency_reasons)
    if ready is not None:
        # An open readiness against an older tip or target head: staging clears it.
        reasons.append({"code": "target-moved" if ready["tip"] == tip else "candidate-moved", "ready_tip": ready["tip"],
                        "ready_target_head": ready["target_head"]})
    summary["reasons"].extend(reasons)
    superseded = _superseded(c, row["id"])
    if ready is not None:
        superseded = {"record": "ready", "seq": ready["seq"], "reason": summary["reasons"][-1]["code"], "tip": ready["tip"]}
    if superseded is not None and superseded["tip"] != tip:
        # The lane has moved on since (a refresh or new work): that
        # supersession was dealt with, and the current reasons decide.
        superseded = None
    summary["superseded"] = superseded
    codes = [reason["code"] for reason in summary["reasons"]]
    if not codes:
        summary["state"] = "eligible"
    elif "nothing-to-stage" in codes and set(codes) <= {"nothing-to-stage", "target-moved", "candidate-moved"}:
        # The target contains the lane tip: a readiness left against an older
        # target head is history, not a superseded candidate.
        summary["state"] = "integrated"
        summary["superseded"] = None
        summary["reasons"] = [reason for reason in summary["reasons"] if reason["code"] not in ("target-moved", "candidate-moved")]
    elif superseded is not None:
        summary["state"] = "superseded"
    else:
        summary["state"] = "blocked"
    return summary


def _batch(c, gov, batch):
    if batch is not None:
        return managed_lanes.load_batch(c, gov, batch)
    return managed_lanes.open_batch_row(c, gov.authority)


def _groups(ctx, gov):
    c = ctx.store.connection
    result = []
    for row in c.execute("SELECT * FROM lane_stage_groups WHERE authority = ? AND closed IS NULL ORDER BY name", (str(gov.authority),)).fetchall():
        value = stage_groups.group(ctx.store, row["id"])
        names = [c.execute("SELECT name FROM lane_identities WHERE id = ?", (lane_id,)).fetchone()["name"] for lane_id in value["lanes"]]
        latest = stage_groups.latest_candidate(ctx.store, row["id"])
        entry = {"group_id": row["id"], "name": row["name"], "lanes": names, "candidate": None}
        if latest is not None:
            status = stage_groups.candidate_status(ctx.store, gov.authority, latest["id"])
            try:
                review = stage_groups.group_review_decision(ctx, gov.authority, latest["id"])
            except stage_groups.GroupError as exc:
                review = {"ok": False, "reasons": [{"code": exc.reason or exc.code}]}
            journal = c.execute("SELECT kind, state FROM lane_group_publications WHERE candidate_id = ? ORDER BY created, rowid", (latest["id"],)).fetchall()
            entry["candidate"] = {
                "candidate_id": latest["id"], "commit": latest["commit_id"], "target_head": latest["target_head"],
                "current": status["current"], "stale_reasons": status["reasons"],
                "review": {"ok": review["ok"], "reasons": review["reasons"]},
                "stage": next((item["state"] for item in reversed(journal) if item["kind"] == "stage"), None),
                "publish": next((item["state"] for item in reversed(journal) if item["kind"] == "publish"), None),
            }
        result.append(entry)
    return result


def _dependency_rows(ctx, gov, edges, target_head):
    c = ctx.store.connection
    rows = []
    for edge in edges:
        def name(lane_id):
            found = c.execute("SELECT name FROM lane_identities WHERE id = ?", (lane_id,)).fetchone()
            return None if found is None else found["name"]
        prerequisite = managed_lanes.task_state(ctx, gov, edge.prerequisite_lane_id, edge.prerequisite_task, target_head) or "missing"
        rows.append({"lane": name(edge.lane_id), "task": edge.task, "prerequisite_lane": name(edge.prerequisite_lane_id),
                     "prerequisite_task": edge.prerequisite_task, "prerequisite_state": prerequisite,
                     "satisfied": prerequisite in lane_deps.SATISFIED_STATES})
    return rows


def _summary_lines(result):
    lines = [f"authority {result['authority']}: integration target {result['target_ref']} at {result['target_head']}"]
    batch = result["batch"]
    lines.append("no open managed-lane batch" if batch is None else
                 f"batch {batch['batch']} pinned at {batch['pinned_head']}" + (" (ended)" if batch["ended"] else ""))
    for lane in result["lanes"]:
        detail = ""
        if lane["state"] == "ready" and lane["ready"]["position"] is not None:
            detail = f" first-ready #{lane['ready']['position']}"
        elif lane["state"] == "parked":
            detail = f" ({lane['park']['reason']})"
        elif lane["state"] in ("staged", "refreshed"):
            detail = f" as {lane['stage']['stage_id']}"
        elif lane["reasons"]:
            detail = " (" + ", ".join(reason["code"] for reason in lane["reasons"]) + ")"
        lines.append(f"lane {lane['lane']}: {lane['state']}{detail} tip {lane['tip']}")
    for edge in result["dependencies"]:
        lines.append(f"dependency {edge['lane']}/{edge['task']} needs {edge['prerequisite_lane']}/{edge['prerequisite_task']}: "
                     f"{edge['prerequisite_state']}{'' if edge['satisfied'] else ' (unsatisfied)'}")
    for group in result["groups"]:
        candidate = group["candidate"]
        state = "no candidate" if candidate is None else (
            f"candidate {candidate['candidate_id']} {'current' if candidate['current'] else 'stale'}, "
            f"review {'ok' if candidate['review']['ok'] else 'missing or invalid'}, stage {candidate['stage'] or 'none'}, publish {candidate['publish'] or 'none'}")
        lines.append(f"group {group['name']} ({', '.join(group['lanes'])}): {state}")
    return lines


def status(ctx, authority, *, batch=None):
    """Every managed lane of the authority with its state, plus first-ready order, dependencies and groups."""
    gov = managed_lanes.governing(ctx, authority)
    c = ctx.store.connection
    target_head = gitops.resolve(gov.authority, gov.target_ref)
    if target_head is None:
        raise Failure("invalid", "invalid", f"authority has no integration target {gov.target_ref}")
    b = _batch(c, gov, batch)
    batch_name = None if b is None else b["name"]
    positions = _first_ready_positions(c, gov, batch_name)
    edges = lane_deps.active_edges(ctx.store, str(gov.authority))
    lanes = [_lane_summary(ctx, gov, row, target_head, batch_name, positions, edges)
             for row in c.execute("SELECT * FROM lane_identities WHERE authority = ? ORDER BY name", (str(gov.authority),)).fetchall()]
    order = [] if batch_name is None else [
        {"lane": item["name"], "seq": item["seq"], "first_ready": item["first_ready"], "tip": item["tip"], "target_head": item["target_head"]}
        for item in managed_lanes.ready_order(c, gov, batch_name)]
    result = {
        "authority": str(gov.authority), "publication": gov.mode.publication, "target_ref": gov.target_ref, "target_head": target_head,
        "batch": None if b is None else managed_lanes.batch_view(ctx, gov, b["name"]),
        "ready_order": order, "lanes": lanes,
        "dependencies": _dependency_rows(ctx, gov, edges, target_head),
        "groups": _groups(ctx, gov),
    }
    result["summary"] = _summary_lines(result)
    return "ok", result


def _explain_lines(lane):
    name = lane["lane"]
    lines = [f"lane {name} ({lane['lane_id']}) is {lane['state']} at tip {lane['tip']}"]
    if lane["park"] is not None:
        detail = lane["park"]["detail"]
        lines.append(f"parked as {lane['park']['reason']}: {detail.get('explanation', 'see the park detail')}")
    if lane["stage"] is not None:
        stage = lane["stage"]
        lines.append(f"staged as {stage['stage_id']} against target head {stage['target_head']}"
                     + (f", re-staged by a refresh from {stage['refreshed_from']}" if stage["refreshed_from"] else ""))
    if lane["ready"] is not None:
        position = lane["ready"]["position"]
        lines.append(f"ready since {lane['ready']['first_ready']}" + (f" at first-ready position {position}" if position else ""))
    if lane["superseded"] is not None:
        item = lane["superseded"]
        lines.append(f"its last {item['record']} record was superseded ({item['reason']})")
    for reason in lane["reasons"]:
        lines.append(("noted: " if reason["code"] == "target-moved-since-stage" else "held by ") + reason["code"] + (f" ({reason['dependency']})" if "dependency" in reason else "")
                     + (f" for task {reason['task']}" if "task" in reason else ""))
    for item in lane["dependencies"]["requires"]:
        lines.append(f"task {item['task']} needs {item['prerequisite_lane']}/{item['prerequisite_task']}, which is {item['prerequisite_state']}"
                     + ("" if item["satisfied"] else " (not yet satisfied)"))
    for item in lane["dependencies"]["required_by"]:
        lines.append(f"{item['lane']}/{item['task']} needs this lane's task {item['prerequisite_task']}")
    if not lane["ref_matches"]:
        lines.append("the authority lane ref differs from the recorded tip; the next lane write parks the lane unless an in-flight write explains it")
    return lines


def explain(ctx, authority, lane, *, batch=None):
    """One lane's state with every reason, review decision, dependency and its readiness and stage history."""
    from . import review_binding

    gov = managed_lanes.governing(ctx, authority)
    c = ctx.store.connection
    row = managed_lanes.load_lane(c, gov.authority, lane)
    target_head = gitops.resolve(gov.authority, gov.target_ref)
    if target_head is None:
        raise Failure("invalid", "invalid", f"authority has no integration target {gov.target_ref}")
    b = _batch(c, gov, batch)
    batch_name = None if b is None else b["name"]
    edges = lane_deps.active_edges(ctx.store, str(gov.authority))
    summary = _lane_summary(ctx, gov, row, target_head, batch_name, _first_ready_positions(c, gov, batch_name), edges)
    summary["dependencies"] = _dependency_view(ctx, gov, edges, row, target_head)
    reviews = []
    for tip in c.execute("SELECT * FROM lane_tips WHERE lane_id = ? ORDER BY seq DESC", (row["id"],)).fetchall():
        if gitops.is_ancestor(gov.authority, tip["tip"], target_head):
            break
        subject = None
        if tip["cause"] == "assemble":
            handoff = c.execute("SELECT task, head FROM lane_handoffs WHERE id = ?", (tip["operation_id"],)).fetchone()
            subject = (handoff["task"], handoff["head"], "task")
        elif tip["cause"] == "resolve":
            subject = (managed_lanes.RESOLUTION_TASK, tip["tip"], "staging")
        elif tip["cause"] == "accept-external":
            subject = (managed_lanes.EXTERNAL_TASK, tip["tip"], "staging")
        if subject is not None:
            decision = review_binding.review_decision(ctx, row["id"], subject[0], subject[1], gate=subject[2])
            reviews.append({"task": subject[0], "head": subject[1], "gate": subject[2], "ok": decision["ok"], "reasons": decision["reasons"],
                            "authors": decision["authors"]})
    for item in managed_lanes.pending_handoffs(c, row["id"]):
        decision = review_binding.review_decision(ctx, row["id"], item["task"], item["head"])
        reviews.append({"task": item["task"], "head": item["head"], "gate": "task", "pending_handoff": True, "ok": decision["ok"],
                        "reasons": decision["reasons"], "authors": decision["authors"]})
    summary["reviews"] = reviews
    summary["history"] = {
        "tips": [{"seq": item["seq"], "tip": item["tip"], "cause": item["cause"], "batch": item["batch"]}
                 for item in c.execute("SELECT * FROM lane_tips WHERE lane_id = ? ORDER BY seq", (row["id"],))],
        "ready": [_ready_record(item) for item in _ready_rows(c, row["id"])],
        "stages": [_stage_record(item) for item in _stage_rows(c, row["id"])],
        "parks": [{"id": item["id"], "reason": item["reason"], "created": item["created"], "resolved": item["resolved"]}
                  for item in c.execute("SELECT * FROM lane_parks WHERE lane_id = ? ORDER BY created, rowid", (row["id"],))],
    }
    summary.update({"authority": str(gov.authority), "target_ref": gov.target_ref, "target_head": target_head, "batch": batch_name})
    summary["summary"] = _explain_lines(summary)
    return "ok", summary
