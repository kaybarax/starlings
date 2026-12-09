"""Managed-lane operations: durable lanes under a trusted ``[lanes]`` opt-in.

Lanes here are the durable workstreams of docs/lane-model.md, stored in the
``lane_*`` tables. A lane is identified by its lane ID; its name is unique per
authority and a harness label is only metadata on owners and assignments, so
one harness may run many lanes and a lane may move between harnesses without
losing its tip history, reviews or provenance.

Every operation requires that the authority's trusted policy opts in to
managed lanes. The batch-lane 0.2 commands in ``batches`` refuse such an
authority, so the two paths never run side by side.
"""

from __future__ import annotations

import json
from pathlib import Path
import secrets

from . import gitops, provenance
from .batches import Failure, check_name, check_text, default_owner, invalid
from .policy import lane_mode, managed_topology
from .store import LeaseHeld, LeaseLost, RequestConflict


class Governing:
    """The trusted managed-lane policy of one authority."""

    def __init__(self, authority, digest, policy):
        self.authority = authority
        self.digest = digest
        self.policy = policy
        self.mode = lane_mode(policy)
        topology = managed_topology(policy)
        # The integration target: the trunk under trunk-only, else staging.
        self.target = topology.target if topology is not None else policy["staging"]
        self.target_ref = f"refs/heads/{self.target}"


def authority_path(authority):
    path = Path(authority)
    if not path.is_absolute():
        raise invalid("--authority must be an absolute path to a local bare repository")
    if not path.is_dir():
        raise invalid(f"authority does not exist or is not a directory: {path}")
    path = path.resolve(strict=True)
    if not gitops.is_bare(path):
        raise invalid(f"authority is not a bare Git repository: {path}")
    return path


def governing(ctx, authority):
    """Return the trusted managed-lane policy, or refuse without writing."""
    from .verifier import current_trust, trusted_policy

    authority = authority_path(authority)
    trusted = current_trust(ctx.store.connection, str(authority))
    if trusted is None:
        raise Failure("blocked", "untrusted-policy", f"no trusted policy for authority {authority}; run starlings policy trust first")
    policy = trusted_policy(ctx, trusted["digest"])
    if not lane_mode(policy).managed:
        raise Failure("blocked", "not-managed-lanes", f"the trusted policy for {authority} does not opt in to managed lanes ([lanes] mode = \"managed\"); use the batch-lane commands", {"trusted_digest": trusted["digest"]})
    return Governing(authority, trusted["digest"], policy)


def _harness(value):
    if value is not None:
        check_text(value, "--harness")
    return value


def load_lane(c, authority, lane):
    """Find a lane by ID or by name within one authority; a harness label never names a lane."""
    row = c.execute("SELECT * FROM lane_identities WHERE authority = ? AND (id = ? OR name = ?)", (str(authority), lane, lane)).fetchone()
    if row is None:
        raise invalid(f"unknown managed lane {lane!r} for authority {authority}")
    return row


def current_owner(c, lane_id):
    return c.execute("SELECT * FROM lane_owners WHERE lane_id = ? ORDER BY seq DESC LIMIT 1", (lane_id,)).fetchone()


def current_tip(c, lane_id):
    return c.execute("SELECT * FROM lane_tips WHERE lane_id = ? ORDER BY seq DESC LIMIT 1", (lane_id,)).fetchone()


def active_assignments(c, lane_id):
    """Assignments of a lane that no later assignment supersedes."""
    return c.execute(
        "SELECT * FROM lane_assignments a WHERE a.lane_id = ? AND NOT EXISTS (SELECT 1 FROM lane_assignments s WHERE s.supersedes = a.id) ORDER BY a.created, a.rowid",
        (lane_id,),
    ).fetchall()


def lane_view(ctx, authority, lane):
    c = ctx.store.connection
    row = load_lane(c, authority, lane)
    owner = current_owner(c, row["id"])
    tip = current_tip(c, row["id"])
    return {
        "lane_id": row["id"],
        "name": row["name"],
        "authority": row["authority"],
        "created_by": row["created_by"],
        "owner": None if owner is None else {"principal": owner["principal_id"], "harness": owner["harness"], "seq": owner["seq"]},
        "tip": None if tip is None else tip["tip"],
        "tip_seq": None if tip is None else tip["seq"],
        "owners": [{"principal": item["principal_id"], "harness": item["harness"], "reason": item["reason"], "seq": item["seq"]}
                   for item in c.execute("SELECT * FROM lane_owners WHERE lane_id = ? ORDER BY seq", (row["id"],))],
        "assignments": [{"id": item["id"], "task": item["task"], "principal": item["principal_id"], "harness": item["harness"], "start_tip": item["start_tip"]}
                        for item in active_assignments(c, row["id"])],
    }


def create_lane(ctx, authority, name, *, owner, harness=None, created_by="coordinator"):
    """Record a new durable lane and its first owner.

    The lane ID is opaque and permanent; the harness label is stored only on
    the owner record. A repeated identical request returns the same lane.
    """
    check_name(name, "lane")
    check_text(owner, "--owner")
    check_text(created_by, "created by")
    harness = _harness(harness)
    gov = governing(ctx, authority)
    now = ctx.store.clock()
    with ctx.store.transaction() as c:
        try:
            repeated = ctx.store.request(c, "managed-lane-create", f"{gov.authority}\0{name}", {"owner": owner, "harness": harness, "created_by": created_by})
        except RequestConflict as exc:
            raise Failure("conflict", "lane-exists", f"managed lane {name!r} already exists for {gov.authority}") from exc
        if not repeated:
            lane_id = "lane_" + secrets.token_hex(16)
            c.execute("INSERT INTO lane_identities(id, authority, name, created_by, created) VALUES (?, ?, ?, ?, ?)", (lane_id, str(gov.authority), name, created_by, now))
            c.execute("INSERT INTO lane_owners(lane_id, seq, principal_id, harness, reason, recorded) VALUES (?, 1, ?, ?, 'create', ?)", (lane_id, owner, harness, now))
    return "ok", {**lane_view(ctx, gov.authority, name), "repeated": repeated}


def set_owner(ctx, authority, lane, *, owner, harness=None, reason):
    """Reassign a lane to another principal (and harness label).

    Reassignment appends to the ownership history. The lane ID, tip history,
    assignments, reviews and provenance all stay attached to the lane ID and
    are untouched.
    """
    check_text(owner, "--owner")
    check_text(reason, "--reason")
    harness = _harness(harness)
    gov = governing(ctx, authority)
    with ctx.store.transaction() as c:
        row = load_lane(c, gov.authority, lane)
        latest = current_owner(c, row["id"])
        if latest is not None and (latest["principal_id"], latest["harness"]) == (owner, harness):
            repeated = True
        else:
            repeated = False
            c.execute("INSERT INTO lane_owners(lane_id, seq, principal_id, harness, reason, recorded) VALUES (?, ?, ?, ?, ?, ?)",
                      (row["id"], (latest["seq"] if latest is not None else 0) + 1, owner, harness, reason, ctx.store.clock()))
    return "ok", {**lane_view(ctx, gov.authority, row["id"]), "repeated": repeated}


def lanes_for_harness(ctx, authority, harness):
    """The lanes a harness currently runs: a query, never a stored relation.

    A lane belongs to the answer when its current owner or one of its active
    assignments carries the harness label.
    """
    check_text(harness, "--harness")
    gov = governing(ctx, authority)
    c = ctx.store.connection
    found = []
    for row in c.execute("SELECT * FROM lane_identities WHERE authority = ? ORDER BY name", (str(gov.authority),)):
        owner = current_owner(c, row["id"])
        owned = owner is not None and owner["harness"] == harness
        assigned = [item["task"] for item in active_assignments(c, row["id"]) if item["harness"] == harness]
        if owned or assigned:
            found.append({"lane_id": row["id"], "name": row["name"], "owner": owned, "tasks": assigned})
    return "ok", {"authority": str(gov.authority), "harness": harness, "lanes": found}


# Lane tips live in the authority under a namespace no batch name can reach
# (batch names never contain "@"). The recorded lane_tips row is the truth;
# the ref is its projection and is checked against it before every write.
LANE_REF_PREFIX = "refs/starlings/@lanes/"


def lane_ref(name):
    return LANE_REF_PREFIX + name


def _now(ctx):
    return ctx.store.clock()


def lane_lease(ctx, gov, lane_id, owner, seconds):
    try:
        return ctx.store.acquire(f"managed-lane:{gov.authority}:{lane_id}", owner, seconds)
    except LeaseHeld as exc:
        raise Failure("blocked", "lease-held", str(exc)) from exc


def _release(ctx, leases):
    for lease in reversed(leases):
        try:
            ctx.store.release(lease)
        except LeaseLost:
            pass


def _check_leases(ctx, c, leases):
    for lease in leases:
        try:
            ctx.store.check(c, lease)
        except LeaseLost as exc:
            raise Failure("stale", "lease-lost", str(exc)) from exc


def open_park(c, lane_id):
    return c.execute("SELECT * FROM lane_parks WHERE lane_id = ? AND resolved IS NULL", (lane_id,)).fetchone()


def park_lane(ctx, lane_id, reason, detail, connection=None):
    """Park a lane once with a stable reason and an explanation; an open park is kept as is."""
    def write(c):
        existing = open_park(c, lane_id)
        if existing is not None:
            return existing
        park_id = "lpark_" + secrets.token_hex(16)
        c.execute("INSERT INTO lane_parks(id, lane_id, reason, detail_json, created) VALUES (?, ?, ?, ?, ?)",
                  (park_id, lane_id, reason, json.dumps(detail, sort_keys=True), _now(ctx)))
        return c.execute("SELECT * FROM lane_parks WHERE id = ?", (park_id,)).fetchone()

    if connection is not None:
        return write(connection)
    with ctx.store.transaction() as c:
        return write(c)


def park_view(row):
    if row is None:
        return None
    return {"id": row["id"], "reason": row["reason"], "detail": json.loads(row["detail_json"]), "created": row["created"]}


def clear_ready(c, lane_id, reason, now):
    c.execute("UPDATE lane_ready SET cleared = ?, clear_reason = ? WHERE lane_id = ? AND cleared IS NULL", (now, reason, lane_id))


def _append_tip(c, lane_id, old, new, cause, batch, operation_id, now):
    latest = current_tip(c, lane_id)
    recorded = latest["tip"] if latest is not None else None
    if recorded != old:
        raise Failure("stale", "lane-moved", f"lane {lane_id} records tip {recorded} but the write expected {old}; nothing was recorded")
    c.execute("INSERT INTO lane_tips(lane_id, seq, tip, previous_tip, cause, batch, operation_id, recorded) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
              (lane_id, (latest["seq"] if latest is not None else 0) + 1, new, old, cause, batch, operation_id, now))
    clear_ready(c, lane_id, "tip-moved", now)


def write_tips(ctx, gov, leases, moves, *, batch, operation_id=None):
    """Move lane tips by compare-and-swap and record them.

    ``moves`` is a list of ``(lane_row, old, new, cause)``. An intent is
    recorded per lane first; then one ``update-ref --stdin`` transaction
    moves every lane ref only if each still holds its expected old value;
    then the tips are appended and the intents removed, under the caller's
    leases. A refused ref transaction drops the intents and writes nothing.
    A crash between the ref write and the record leaves an intent that
    ``reconcile`` finishes or drops under the lane lease.
    """
    if not moves:
        return []
    zero = gitops.zero(gov.authority)
    with ctx.store.transaction() as c:
        _check_leases(ctx, c, leases)
        for row, old, new, cause in moves:
            if c.execute("SELECT 1 FROM lane_tip_intents WHERE lane_id = ?", (row["id"],)).fetchone() is not None:
                raise Failure("blocked", "write-in-flight", f"lane {row['name']!r} has an unfinished tip write; reconcile it first")
            c.execute("INSERT INTO lane_tip_intents(lane_id, old_tip, new_tip, cause, batch, operation_id, created) VALUES (?, ?, ?, ?, ?, ?, ?)",
                      (row["id"], old, new, cause, batch, operation_id, _now(ctx)))
    info = {"authority": str(gov.authority), "lanes": [row["name"] for row, *_ in moves], "batch": batch, "operation_id": operation_id}
    ctx.hook("managed-lane-before-write", info)
    ok, error = gitops.ref_transaction(gov.authority, [], [(lane_ref(row["name"]), new, old or zero) for row, old, new, _ in moves],
                                       "starlings: managed lane tip")
    if not ok:
        with ctx.store.transaction() as c:
            for row, *_ in moves:
                c.execute("DELETE FROM lane_tip_intents WHERE lane_id = ?", (row["id"],))
        observed = {row["name"]: gitops.ref_value(gov.authority, lane_ref(row["name"])) for row, *_ in moves}
        raise Failure("stale", "lane-moved", "a lane ref no longer held its expected tip; nothing was written", {"observed": observed, "error": error})
    with ctx.store.transaction() as c:
        _check_leases(ctx, c, leases)
        now = _now(ctx)
        for row, old, new, cause in moves:
            _append_tip(c, row["id"], old, new, cause, batch, operation_id, now)
            c.execute("DELETE FROM lane_tip_intents WHERE lane_id = ?", (row["id"],))
    ctx.hook("managed-lane-after-write", info)
    return [{"lane": row["name"], "old": old, "new": new, "cause": cause} for row, old, new, cause in moves]


def reconcile(ctx, gov, leases, row):
    """Finish or drop an in-flight tip write, then require the ref to match the recorded tip.

    A lane ref that differs from the record and is not explained by an intent
    was moved by something other than the authority: the lane is parked as
    ``lane-diverged`` and the caller stops.
    """
    c = ctx.store.connection
    ref = lane_ref(row["name"])
    actual = gitops.ref_value(gov.authority, ref)
    actions = []
    intent = c.execute("SELECT * FROM lane_tip_intents WHERE lane_id = ?", (row["id"],)).fetchone()
    if intent is not None:
        if actual == intent["new_tip"]:
            with ctx.store.transaction() as tx:
                _check_leases(ctx, tx, leases)
                _append_tip(tx, row["id"], intent["old_tip"], intent["new_tip"], intent["cause"], intent["batch"], intent["operation_id"], _now(ctx))
                tx.execute("DELETE FROM lane_tip_intents WHERE lane_id = ?", (row["id"],))
            actions.append({"lane": row["name"], "action": "finished", "tip": actual})
        elif actual == intent["old_tip"]:
            with ctx.store.transaction() as tx:
                _check_leases(ctx, tx, leases)
                tx.execute("DELETE FROM lane_tip_intents WHERE lane_id = ?", (row["id"],))
            actions.append({"lane": row["name"], "action": "dropped", "tip": actual})
    tip = current_tip(c, row["id"])
    recorded = tip["tip"] if tip is not None else None
    if actual != recorded:
        park = park_lane(ctx, row["id"], "lane-diverged", {
            "ref": ref, "recorded": recorded, "observed": actual,
            "explanation": "the authority lane ref differs from the recorded lane tip and no recorded write explains it",
        })
        raise Failure("blocked", "lane-diverged", f"{ref} is {actual} but the recorded lane tip is {recorded}; the lane is parked and nothing was written",
                      {"lane": row["name"], "park": park_view(park)})
    return actions


def open_batch_row(c, authority):
    return c.execute("SELECT * FROM managed_lane_batches WHERE authority = ? AND ended IS NULL", (str(authority),)).fetchone()


def load_batch(c, gov, batch):
    row = c.execute("SELECT * FROM managed_lane_batches WHERE name = ? AND authority = ?", (batch, str(gov.authority))).fetchone()
    if row is None:
        raise invalid(f"unknown managed-lane batch {batch!r} for authority {gov.authority}")
    return row


def require_open_batch(c, gov, batch):
    row = load_batch(c, gov, batch)
    if row["ended"] is not None:
        raise Failure("blocked", "batch-ended", f"managed-lane batch {batch!r} has ended")
    return row


def batch_member(c, batch, lane_id):
    return c.execute("SELECT * FROM managed_lane_batch_lanes WHERE batch = ? AND lane_id = ?", (batch, lane_id)).fetchone()


def _target_unparked(ctx, gov):
    try:
        provenance.assert_unparked(ctx.store, str(gov.authority), gov.target_ref)
    except provenance.ProvenanceError as exc:
        raise Failure("blocked", exc.code, str(exc), {"target": gov.target_ref}) from exc


def _join(ctx, gov, b, row, lease):
    """Bring one lane into batch ``b`` from the batch's pinned head."""
    c = ctx.store.connection
    member = batch_member(c, b["name"], row["id"])
    if member is not None:
        return {"lane": row["name"], "lane_id": row["id"], "tip": member["joined_tip"], "carried": bool(member["carried"]), "repeated": True}
    other = c.execute("SELECT m.batch FROM managed_lane_batch_lanes m JOIN managed_lane_batches b ON b.name = m.batch WHERE m.lane_id = ? AND b.ended IS NULL", (row["id"],)).fetchone()
    if other is not None:
        raise Failure("conflict", "lane-in-batch", f"lane {row['name']!r} already belongs to open batch {other['batch']!r}")
    reconcile(ctx, gov, [lease], row)
    pinned = b["pinned_head"]
    tip = current_tip(c, row["id"])
    old = tip["tip"] if tip is not None else None
    carried = False
    if old is None:
        write_tips(ctx, gov, [lease], [(row, None, pinned, "initialize")], batch=b["name"])
    elif old == pinned:
        pass
    elif gitops.is_ancestor(gov.authority, old, pinned):
        # Fully integrated: the lane starts again from the shared head.
        write_tips(ctx, gov, [lease], [(row, old, pinned, "refresh")], batch=b["name"])
    else:
        # Unintegrated work carries; the lane must refresh from the pinned
        # head before it can become ready.
        carried = True
    joined = current_tip(c, row["id"])["tip"]
    with ctx.store.transaction() as tx:
        _check_leases(ctx, tx, [lease])
        tx.execute("INSERT INTO managed_lane_batch_lanes(batch, lane_id, joined_tip, carried, recorded) VALUES (?, ?, ?, ?, ?)",
                   (b["name"], row["id"], joined, int(carried), _now(ctx)))
    return {"lane": row["name"], "lane_id": row["id"], "tip": joined, "carried": carried, "repeated": False}


def batch_view(ctx, gov, batch):
    c = ctx.store.connection
    b = load_batch(c, gov, batch)
    members = c.execute("SELECT m.*, i.name FROM managed_lane_batch_lanes m JOIN lane_identities i ON i.id = m.lane_id WHERE m.batch = ? ORDER BY m.recorded, i.name", (batch,)).fetchall()
    return {
        "batch": b["name"], "authority": b["authority"], "target_ref": b["target_ref"], "pinned_head": b["pinned_head"],
        "policy_digest": b["policy_digest"], "ended": b["ended"],
        "lanes": [{"lane": item["name"], "lane_id": item["lane_id"], "joined_tip": item["joined_tip"], "carried": bool(item["carried"])} for item in members],
    }


def open_batch(ctx, authority, batch, lanes, *, owner=None, seconds=600):
    """Open a rolling batch pinned to one shared head of the integration target.

    The target head is read once and recorded. Every lane joins from that
    pinned head: a new lane is initialized at it, an integrated lane moves to
    it, and a lane carrying unintegrated work keeps its tip and must refresh
    from the pinned head before it can become ready. A repeated identical
    request completes and returns the same batch.
    """
    check_name(batch, "batch")
    if type(lanes) is not list or not lanes or len(set(lanes)) != len(lanes):
        raise invalid("--lanes: expected a nonempty list of lane names without duplicates")
    owner = owner or default_owner()
    gov = governing(ctx, authority)
    c = ctx.store.connection
    rows = [load_lane(c, gov.authority, lane) for lane in lanes]
    if len({row["id"] for row in rows}) != len(rows):
        raise invalid("--lanes: each lane may be named once")
    _target_unparked(ctx, gov)
    for row in rows:
        # Refuse a diverged lane before recording the batch. A lane with an
        # in-flight write is reconciled under its lease when it joins.
        if c.execute("SELECT 1 FROM lane_tip_intents WHERE lane_id = ?", (row["id"],)).fetchone() is None:
            reconcile(ctx, gov, [], row)
    pinned = gitops.resolve(gov.authority, gov.target_ref)
    if pinned is None:
        raise invalid(f"authority has no integration target {gov.target_ref}")
    ctx.hook("managed-batch-pinned", {"batch": batch, "pinned_head": pinned, "target_ref": gov.target_ref})
    with ctx.store.transaction() as tx:
        try:
            repeated = ctx.store.request(tx, "managed-batch-open", f"{gov.authority}\0{batch}", {"lanes": sorted(row["id"] for row in rows)})
        except RequestConflict as exc:
            raise Failure("conflict", "conflict", f"managed-lane batch {batch!r} was already opened with different lanes") from exc
        if not repeated:
            if tx.execute("SELECT 1 FROM managed_lane_batches WHERE name = ?", (batch,)).fetchone() is not None:
                raise Failure("conflict", "conflict", f"batch name {batch!r} is already used")
            current = open_batch_row(tx, gov.authority)
            if current is not None:
                raise Failure("conflict", "batch-open", f"managed-lane batch {current['name']!r} is still open for {gov.authority}; end it first")
            tx.execute("INSERT INTO managed_lane_batches(name, authority, target_ref, pinned_head, policy_digest, created) VALUES (?, ?, ?, ?, ?, ?)",
                       (batch, str(gov.authority), gov.target_ref, pinned, gov.digest, _now(ctx)))
    b = require_open_batch(c, gov, batch)
    joined = []
    for row in sorted(rows, key=lambda item: item["id"]):
        lease = lane_lease(ctx, gov, row["id"], owner, seconds)
        try:
            joined.append(_join(ctx, gov, b, row, lease))
        finally:
            _release(ctx, [lease])
    order = {row["id"]: index for index, row in enumerate(rows)}
    return "ok", {**batch_view(ctx, gov, batch), "joined": sorted(joined, key=lambda item: order[item["lane_id"]]), "repeated": repeated}


def join_lane(ctx, authority, batch, lane, *, owner=None, seconds=600):
    """Add a lane to an open batch from the batch's pinned head (never from a later target head)."""
    owner = owner or default_owner()
    gov = governing(ctx, authority)
    c = ctx.store.connection
    b = require_open_batch(c, gov, batch)
    row = load_lane(c, gov.authority, lane)
    lease = lane_lease(ctx, gov, row["id"], owner, seconds)
    try:
        joined = _join(ctx, gov, b, row, lease)
    finally:
        _release(ctx, [lease])
    return "ok", {**joined, "batch": batch, "pinned_head": b["pinned_head"]}


def end_batch(ctx, authority, batch):
    """End a batch when the lifecycle rules allow it; lanes and their history carry."""
    from . import lanes as lifecycle
    from . import release_windows, staging_queue

    gov = governing(ctx, authority)
    c = ctx.store.connection
    b = load_batch(c, gov, batch)
    if b["ended"] is not None:
        return "ok", {**batch_view(ctx, gov, batch), "repeated": True}
    target_head = gitops.resolve(gov.authority, gov.target_ref)
    release_ref = gov.target_ref if managed_topology(gov.policy) is not None else f"refs/heads/{gov.policy['release']}"
    release_head = gitops.resolve(gov.authority, release_ref) or target_head
    states = []
    for member in c.execute("SELECT * FROM managed_lane_batch_lanes WHERE batch = ? ORDER BY lane_id", (batch,)).fetchall():
        tip = current_tip(c, member["lane_id"])["tip"]
        states.append(lifecycle.LaneState(
            lane_id=member["lane_id"], tip=tip,
            integrated=gitops.is_ancestor(gov.authority, tip, target_head),
            open_assignments=len(open_assignments(c, member["lane_id"])),
            parked=open_park(c, member["lane_id"]) is not None,
            stage_pending=c.execute("SELECT 1 FROM lane_stages WHERE lane_id = ? AND ended IS NULL", (member["lane_id"],)).fetchone() is not None,
        ))
    state = lifecycle.BatchState(
        mode="managed", integration_head=target_head, release_head=release_head, lanes=tuple(states),
        active_windows=int(release_windows.active_for_authority(ctx.store, str(gov.authority)) is not None),
        queued_stage_requests=len(staging_queue.backlog_for_authority(c, str(gov.authority))),
    )
    decision = lifecycle.batch_end(state)
    if not decision.ok:
        raise Failure("blocked", "batch-busy", f"managed-lane batch {batch!r} cannot end yet", {"reasons": list(decision.reasons)})
    carried = lifecycle.carry_over(state)
    with ctx.store.transaction() as tx:
        now = _now(ctx)
        tx.execute("UPDATE managed_lane_batches SET ended = ? WHERE name = ? AND ended IS NULL", (now, batch))
        for member in states:
            clear_ready(tx, member.lane_id, "batch-ended", now)
    return "ok", {**batch_view(ctx, gov, batch), "carried": list(carried), "aligned": lifecycle.aligned_boundary(state).ok, "repeated": False}


def open_assignments(c, lane_id):
    """Active assignments whose task has no handoff included in the lane yet."""
    return [row for row in active_assignments(c, lane_id) if c.execute(
        "SELECT 1 FROM lane_handoffs h JOIN lane_tips t ON t.lane_id = h.lane_id AND t.operation_id = h.id AND t.cause = 'assemble' WHERE h.assignment_id = ?",
        (row["id"],)).fetchone() is None]
