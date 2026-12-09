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

from fnmatch import fnmatchcase
import hashlib
import json
from pathlib import Path
import secrets

from . import gitops, provenance
from .batches import Failure, check_name, check_object, check_text, default_owner, invalid
from .policy import effective_targets, lane_mode, managed_topology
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


def _lane_view(ctx, authority, lane):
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
        "park": park_view(open_park(c, row["id"])),
    }


def lane_view(ctx, authority, lane):
    """Read one lane by ID or name: identity, current tip and owner, histories and any open park."""
    gov = governing(ctx, authority)
    return "ok", _lane_view(ctx, gov.authority, lane)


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
    return "ok", {**_lane_view(ctx, gov.authority, name), "repeated": repeated}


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
    return "ok", {**_lane_view(ctx, gov.authority, row["id"]), "repeated": repeated}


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
            for row, old, new, _ in moves:
                # Drop only this write's intent; a lease taker may have its own.
                c.execute("DELETE FROM lane_tip_intents WHERE lane_id = ? AND old_tip IS ? AND new_tip = ?", (row["id"], old, new))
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

    Only a caller holding the lane lease (``leases`` non-empty) may finish or
    drop a recorded intent. A caller without it never writes an intent's
    outcome: it reports the write as in flight (``blocked/write-in-flight``)
    and leaves the intent to the next lease holder. A lane ref that differs
    from the record and is not explained by an intent was moved by something
    other than the authority: the lane is parked as ``lane-diverged`` and the
    caller stops.
    """
    c = ctx.store.connection
    ref = lane_ref(row["name"])
    # Read the intent before the ref: a writer records its intent before it moves the ref.
    intent = c.execute("SELECT * FROM lane_tip_intents WHERE lane_id = ?", (row["id"],)).fetchone()
    actual = gitops.ref_value(gov.authority, ref)
    actions = []
    if intent is not None:
        if not leases:
            raise _in_flight(row, intent)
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
    if actual != recorded and not leases:
        # A leaseless reader may have read no intent just before a writer
        # recorded one and moved the ref: read the intent, then the record, again.
        again = c.execute("SELECT * FROM lane_tip_intents WHERE lane_id = ?", (row["id"],)).fetchone()
        if again is not None:
            raise _in_flight(row, again)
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


def _in_flight(row, intent):
    return Failure("blocked", "write-in-flight", f"lane {row['name']!r} has a tip write in flight; only its lane lease holder may finish or drop it",
                   {"lane": row["name"], "intent": {"old_tip": intent["old_tip"], "new_tip": intent["new_tip"], "cause": intent["cause"]}})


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
        # Refuse a diverged lane before recording the batch, without writing.
        # A lane with an in-flight write is reconciled under its lease when it joins.
        try:
            reconcile(ctx, gov, [], row)
        except Failure as exc:
            if exc.code != "write-in-flight":
                raise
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


TASK_REF_PREFIX = "refs/starlings/@tasks/"
INCOMING_REF_PREFIX = "refs/starlings/@incoming/"


def mirror_path(ctx, gov):
    """The coordinator object store shared with batch lanes for one authority."""
    return gitops.init_mirror(ctx.root / "mirrors" / (hashlib.sha256(str(gov.authority).encode("utf-8")).hexdigest() + ".git"))


def task_branch(lane, task):
    return f"starlings-lanes/{lane}/{task}"


def task_worktree(ctx, lane, task):
    return ctx.root / "worktrees" / "@lanes" / lane / task


def active_assignment(c, lane_id, task):
    rows = [row for row in active_assignments(c, lane_id) if row["task"] == task]
    return rows[-1] if rows else None


def included_handoff(c, lane_id, task):
    return c.execute(
        "SELECT h.* FROM lane_handoffs h JOIN lane_tips t ON t.lane_id = h.lane_id AND t.operation_id = h.id AND t.cause = 'assemble' WHERE h.lane_id = ? AND h.task = ?",
        (lane_id, task),
    ).fetchone()


def _assignment_view(row, worktree=None, branch=None, repeated=False):
    view = {"assignment_id": row["id"], "lane_id": row["lane_id"], "task": row["task"], "principal": row["principal_id"],
            "harness": row["harness"], "start_tip": row["start_tip"], "supersedes": row["supersedes"], "repeated": repeated}
    if worktree is not None:
        view.update({"worktree": str(worktree), "branch": branch})
    return view


def _member_lane(c, gov, b, lane):
    row = load_lane(c, gov.authority, lane)
    if batch_member(c, b["name"], row["id"]) is None:
        raise Failure("blocked", "lane-not-in-batch", f"lane {row['name']!r} has not joined batch {b['name']!r}")
    return row


def _unparked(c, row):
    park = open_park(c, row["id"])
    if park is not None:
        raise Failure("blocked", "lane-parked", f"lane {row['name']!r} is parked ({park['reason']}); nothing was written", {"park": park_view(park)})


def assign_task(ctx, authority, batch, lane, task, *, principal, harness=None, owner=None, seconds=600):
    """Assign a task to a lane, recording the exact lane tip the task starts from.

    The start tip is the lane's recorded tip, checked against the authority
    ref under the lane lease. The worker gets a worktree on its own branch at
    that tip in the coordinator object store.
    """
    check_name(task, "task")
    check_text(principal, "--principal")
    harness = _harness(harness)
    owner = owner or default_owner()
    gov = governing(ctx, authority)
    c = ctx.store.connection
    b = require_open_batch(c, gov, batch)
    row = _member_lane(c, gov, b, lane)
    worktree, branch = task_worktree(ctx, row["name"], task), task_branch(row["name"], task)
    lease = lane_lease(ctx, gov, row["id"], owner, seconds)
    try:
        existing = c.execute(
            "SELECT a.* FROM lane_assignments a JOIN lane_identities i ON i.id = a.lane_id WHERE i.authority = ? AND a.task = ? "
            "AND NOT EXISTS (SELECT 1 FROM lane_assignments s WHERE s.supersedes = a.id)", (str(gov.authority), task)).fetchone()
        repeated = existing is not None
        if repeated:
            if included_handoff(c, existing["lane_id"], task) is not None:
                # Task names are unique per authority: an included task is never reassigned.
                raise Failure("conflict", "task-included", f"task {task!r} was already included in lane {existing['lane_id']}; task names are unique per authority")
            if (existing["lane_id"], existing["principal_id"], existing["harness"]) != (row["id"], principal, harness):
                raise Failure("conflict", "claimed", f"task {task!r} is already assigned to {existing['principal_id']!r} in lane {existing['lane_id']}")
            created, start = existing, existing["start_tip"]
        else:
            _unparked(c, row)
            reconcile(ctx, gov, [lease], row)
            start = current_tip(c, row["id"])["tip"]
            assignment_id = "asg_" + secrets.token_hex(16)
            with ctx.store.transaction() as tx:
                _check_leases(ctx, tx, [lease])
                tx.execute("INSERT INTO lane_assignments(id, lane_id, task, principal_id, harness, start_tip, supersedes, created) VALUES (?, ?, ?, ?, ?, ?, NULL, ?)",
                           (assignment_id, row["id"], task, principal, harness, start, _now(ctx)))
                created = tx.execute("SELECT * FROM lane_assignments WHERE id = ?", (assignment_id,)).fetchone()
    finally:
        _release(ctx, [lease])
    # Also on a repeat, so an assignment recorded before a crash still gets its worktree.
    if not worktree.exists():
        mirror = mirror_path(ctx, gov)
        gitops.fetch(mirror, gov.authority, f"+{lane_ref(row['name'])}:refs/remotes/authority-lanes/{row['name']}")
        worktree.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        gitops.add_worktree(mirror, worktree, branch, start)
    return "ok", _assignment_view(created, worktree, branch, repeated=repeated)


def reassign_task(ctx, authority, lane, task, *, principal, harness=None, reason):
    """Move a task to another principal or harness, keeping its start tip and history.

    The new assignment supersedes exactly one earlier assignment and keeps the
    same start tip; earlier handoffs, reviews and tips stay recorded.
    """
    check_text(principal, "--principal")
    check_text(reason, "--reason")
    harness = _harness(harness)
    gov = governing(ctx, authority)
    with ctx.store.transaction() as c:
        row = load_lane(c, gov.authority, lane)
        current = active_assignment(c, row["id"], task)
        if current is None:
            raise invalid(f"task {task!r} has no active assignment in lane {row['name']!r}")
        if included_handoff(c, row["id"], task) is not None:
            raise Failure("conflict", "task-included", f"task {task!r} is already included in lane {row['name']!r}")
        if (current["principal_id"], current["harness"]) == (principal, harness):
            return "ok", _assignment_view(current, repeated=True)
        assignment_id = "asg_" + secrets.token_hex(16)
        c.execute("INSERT INTO lane_assignments(id, lane_id, task, principal_id, harness, start_tip, supersedes, created) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                  (assignment_id, row["id"], task, principal, harness, current["start_tip"], current["id"], _now(ctx)))
        created = c.execute("SELECT * FROM lane_assignments WHERE id = ?", (assignment_id,)).fetchone()
    return "ok", {**_assignment_view(created), "reason": reason}


def _handoff_assignee(ctx, context, actor, assignment):
    """The live identity of ``actor``, which must be the task's assignee (by principal or session ID)."""
    from . import principals

    if context is None:
        raise invalid("a handoff author needs the caller's authority context")
    try:
        identity = principals.actor_identity(ctx.store, context, actor)
    except principals.PrincipalError as exc:
        raise Failure("blocked", "handoff-author-refused", f"the handing-off session is not accepted: {exc}", {"reason": exc.code}) from exc
    if assignment["principal_id"] not in {identity.principal_id, identity.session_id}:
        raise Failure("blocked", "not-assignee", f"task {assignment['task']!r} is assigned to {assignment['principal_id']!r}, not to the handing-off principal; nothing was written",
                      {"assignee": assignment["principal_id"], "principal": identity.principal_id, "session": identity.session_id})
    return identity


def _record_handoff_author(ctx, context, actor, identity, row, task, head):
    """Record the handing-off worker as an author of the exact head; an earlier identical record is kept."""
    from . import principals

    try:
        principals.record_author(ctx.store, context, actor, lane_id=row["id"], task=task, head=head)
        recorded = True
    except principals.PrincipalError as exc:
        if exc.code != "idempotency_conflict":
            raise Failure("blocked", "handoff-author-refused", f"the worker could not be recorded as author of {head}: {exc}",
                          {"reason": getattr(exc, "reason", None) or exc.code, "head": head}) from exc
        recorded = False
    return {"principal": identity.principal_id, "session": identity.session_id, "harness": identity.harness, "recorded": recorded}


def handoff(ctx, authority, batch, lane, task, head, *, context=None, actor=None):
    """Hand off a task head for assembly.

    The head must descend from the exact lane tip recorded when the task was
    assigned (this replaces the 0.2 batch-base invariant). It is fetched from
    the worker's branch into the authority and pinned by a task ref.

    ``actor`` is the worker's authenticated identity (a live session
    principal, normally) and ``context`` the caller's authority context. The
    actor must be the task's assignee (its principal or session ID is the
    assignment's principal; ``not-assignee`` otherwise) and is recorded as an
    author of the exact head (``principals.record_author``, which needs the
    ``worker`` role) before anything else is written; a refused author writes
    nothing (``handoff-author-refused``). The author is never derived from
    the assignment's principal ID. Without ``actor`` no author is recorded and
    review binding refuses the head as ``authors-missing`` until one is: the
    command and client-port surfaces always pass the presented session.
    """
    check_object(head, "--head")
    gov = governing(ctx, authority)
    c = ctx.store.connection
    b = require_open_batch(c, gov, batch)
    row = _member_lane(c, gov, b, lane)
    assignment = active_assignment(c, row["id"], task)
    if assignment is None:
        raise invalid(f"task {task!r} has no active assignment in lane {row['name']!r}")
    if included_handoff(c, row["id"], task) is not None:
        raise Failure("conflict", "task-included", f"task {task!r} is already included in lane {row['name']!r}; its handoff cannot change")
    identity = _handoff_assignee(ctx, context, actor, assignment) if actor is not None else None
    existing = c.execute("SELECT * FROM lane_handoffs WHERE assignment_id = ? AND head = ?", (assignment["id"], head)).fetchone()
    if existing is not None:
        view = {**_handoff_view(existing), "repeated": True}
        if identity is not None:
            view["author"] = _record_handoff_author(ctx, context, actor, identity, row, task, head)
        return "ok", view
    if gitops.resolve(gov.authority, head) != head:
        mirror = mirror_path(ctx, gov)
        branch = task_branch(row["name"], task)
        if gitops.ref_value(mirror, "refs/heads/" + branch) is not None:
            gitops.fetch(gov.authority, mirror, f"+refs/heads/{branch}:{INCOMING_REF_PREFIX}{row['name']}/{task}")
        if gitops.resolve(gov.authority, head) != head:
            raise invalid(f"--head {head} is not a commit on the task branch {branch}")
    start = assignment["start_tip"]
    if head == start or not gitops.is_ancestor(gov.authority, start, head):
        raise Failure("invalid", "ancestry", f"--head {head} does not descend from the lane tip {start} that task {task!r} started from; nothing was written",
                      {"start_tip": start, "head": head})
    # The author is recorded before the task ref and handoff row: a refused
    # author writes nothing, and a retry after a later failure keeps it.
    author = _record_handoff_author(ctx, context, actor, identity, row, task, head) if identity is not None else None
    ref = f"{TASK_REF_PREFIX}{row['name']}/{task}"
    current = gitops.ref_value(gov.authority, ref)
    if current != head and not gitops.update_ref(gov.authority, ref, head, current or gitops.zero(gov.authority), "starlings: managed lane handoff"):
        raise Failure("stale", "stale", f"{ref} moved during the handoff; nothing was recorded")
    handoff_id = "hnd_" + secrets.token_hex(16)
    with ctx.store.transaction() as tx:
        tx.execute("INSERT INTO lane_handoffs(id, assignment_id, lane_id, task, head, start_tip, batch, recorded) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                   (handoff_id, assignment["id"], row["id"], task, head, start, b["name"], _now(ctx)))
        created = tx.execute("SELECT * FROM lane_handoffs WHERE id = ?", (handoff_id,)).fetchone()
    view = {**_handoff_view(created), "repeated": False}
    if author is not None:
        view["author"] = author
    return "ok", view


def _handoff_view(row):
    return {"handoff_id": row["id"], "assignment_id": row["assignment_id"], "lane_id": row["lane_id"], "task": row["task"],
            "head": row["head"], "start_tip": row["start_tip"], "batch": row["batch"]}


# Published lane branches (``[authority] mode = "mirror"`` with managed lanes).
LANE_BRANCH_PREFIX = "lanes/"


def lane_branch(name):
    return LANE_BRANCH_PREFIX + name


def last_publication(c, lane_id):
    return c.execute("SELECT * FROM lane_publications WHERE lane_id = ? ORDER BY seq DESC LIMIT 1", (lane_id,)).fetchone()


def _record_publication(c, lane_id, branch, tip, remote_before, now):
    last = last_publication(c, lane_id)
    c.execute("INSERT INTO lane_publications(lane_id, seq, branch, tip, remote_before, recorded) VALUES (?, ?, ?, ?, ?, ?)",
              (lane_id, (last["seq"] if last is not None else 0) + 1, branch, tip, remote_before, now))


def _require_mirror_publication(gov):
    if gov.mode.publication != "mirror":
        return False
    targets = effective_targets(gov.policy)
    clash = [target for target in targets if target == LANE_BRANCH_PREFIX.rstrip("/") or target.startswith(LANE_BRANCH_PREFIX)]
    if clash:
        raise Failure("blocked", "lane-branch-collision", f"the policy targets {', '.join(clash)} collide with the published lane branch namespace {LANE_BRANCH_PREFIX}")
    return True


def _lanes_with_tips(c, gov):
    return [row for row in c.execute("SELECT * FROM lane_identities WHERE authority = ? ORDER BY name", (str(gov.authority),)).fetchall()
            if current_tip(c, row["id"]) is not None]


def _hold_lanes(ctx, gov, rows, owner, seconds, skipped):
    held = []
    for row in sorted(rows, key=lambda item: item["id"]):
        try:
            held.append((row, lane_lease(ctx, gov, row["id"], owner, seconds)))
        except Failure as exc:
            skipped.append({"lane": row["name"], "reason": exc.code, "message": exc.message})
    return held


def publish_lanes(ctx, authority, *, owner=None, seconds=600):
    """Publish managed lane tips as upstream branches ``lanes/<name>``, through the authority only.

    Only the recorded lane tip is published, by one atomic non-forced push of
    every lane whose upstream branch still holds the value the authority last
    published there. Every publication is recorded. With a local-bare
    authority lanes are authority refs only and nothing is pushed.
    """
    from . import upstream

    owner = owner or default_owner()
    gov = governing(ctx, authority)
    if not _require_mirror_publication(gov):
        return "ok", {"publication": gov.mode.publication, "published": [], "current": [], "skipped": [],
                      "note": "managed lanes of a local-bare authority are authority refs only; nothing is published"}
    url = gov.policy["authority"]["upstream"]
    c = ctx.store.connection
    skipped, current, published, parked = [], [], [], []
    held = _hold_lanes(ctx, gov, _lanes_with_tips(c, gov), owner, seconds, skipped)
    try:
        ready = []
        for row, lease in sorted(held, key=lambda item: item[0]["name"]):
            try:
                reconcile(ctx, gov, [lease], row)
            except Failure as exc:
                skipped.append({"lane": row["name"], "reason": exc.code, "message": exc.message})
                continue
            park = open_park(c, row["id"])
            if park is not None:
                skipped.append({"lane": row["name"], "reason": "lane-parked", "park": park_view(park)})
                continue
            ready.append((row, lease))
        remote = upstream.lane_branch_heads(gov.authority, url, [lane_branch(row["name"]) for row, _ in ready])
        updates, recovered = [], []
        for row, lease in ready:
            branch = lane_branch(row["name"])
            tip = current_tip(c, row["id"])["tip"]
            last = last_publication(c, row["id"])
            expected = last["tip"] if last is not None else None
            observed = remote[branch]
            if observed == tip:
                if expected != tip:
                    # The push landed before its record: the branch holds the
                    # authority's own recorded tip.
                    recovered.append((row, branch, tip, expected))
                current.append({"lane": row["name"], "branch": branch, "tip": tip})
            elif observed == expected:
                updates.append((row, branch, tip, observed))
            else:
                parked.append(explain_lane_movement(ctx, gov, row, branch, observed, expected))
        if updates:
            ctx.hook("managed-lane-before-push", {"authority": str(gov.authority), "branches": [branch for _, branch, _, _ in updates]})
            outcome = upstream.push_lane_branches(gov.authority, url, [(branch, tip) for _, branch, tip, _ in updates])
            if outcome["status"] != 0:
                raise Failure("stale", "publish-refused", "the upstream refused the lane branch push; nothing was published or recorded",
                              {"push": outcome, "branches": [branch for _, branch, _, _ in updates]})
            # Record the value each push actually replaced, as the upstream reported it.
            replaced = outcome.get("replaced", {})
            updates = [(row, branch, tip, replaced.get(branch, before)) for row, branch, tip, before in updates]
        with ctx.store.transaction() as tx:
            now = _now(ctx)
            for row, branch, tip, before in recovered + updates:
                _record_publication(tx, row["id"], branch, tip, before, now)
        published = [{"lane": row["name"], "branch": branch, "tip": tip, "remote_before": before} for row, branch, tip, before in updates]
        for row, branch, tip, before in recovered:
            current[[item["lane"] for item in current].index(row["name"])]["recovered"] = True
    finally:
        _release(ctx, [lease for _, lease in held])
    return "ok", {"publication": "mirror", "published": published, "current": current, "skipped": skipped, "parked": parked}


def _movement(gov, expected, observed):
    """Classify how a lane branch moved from ``expected`` to ``observed`` and say why it is parked."""
    if observed is None:
        return {"kind": "deleted", "explanation": "the upstream lane branch was deleted without the authority"}
    if expected is None:
        return {"kind": "created", "explanation": "the upstream lane branch was created without the authority"}
    if gitops.is_ancestor(gov.authority, expected, observed):
        parents = list(gitops.parents_of(gov.authority, observed))
        if len(parents) > 1 and parents[0] == expected:
            return {"kind": "merge-into-lane", "merged": parents[1:],
                    "explanation": "a merge (for example a provider pull-request merge) was made into the lane branch outside the authority"}
        return {"kind": "fast-forward", "explanation": "commits were pushed to the lane branch outside the authority"}
    if gitops.is_ancestor(gov.authority, observed, expected):
        return {"kind": "rewind", "explanation": "the lane branch was moved back outside the authority"}
    return {"kind": "rewrite", "explanation": "the lane branch was rewritten outside the authority"}


def explain_lane_movement(ctx, gov, row, branch, observed, expected):
    """Park a lane whose upstream branch moved without the authority and say how it moved.

    Nothing read from the upstream becomes a lane tip; the lane stays parked
    with the explanation until it is resolved.
    """
    from . import upstream

    if observed is not None:
        upstream.fetch_lane_branches(gov.authority, gov.policy["authority"]["upstream"], [branch])
    movement = _movement(gov, expected, observed)
    park = park_lane(ctx, row["id"], "external-movement", {"branch": branch, "expected": expected, "observed": observed, **movement})
    return {"lane": row["name"], "branch": branch, "expected": expected, "observed": observed, **movement, "park": park_view(park)}


def verify_lanes(ctx, authority, *, owner=None, seconds=600):
    """Check every managed lane against what the authority recorded, parking and explaining any difference.

    Each lane is checked under its lane lease, so an in-flight write is
    finished or dropped only by a lease holder; a lane whose lease another
    operation holds is reported under ``deferred`` and checked on the next
    sync. The authority lane ref must equal the recorded tip. With mirror
    publication each upstream lane branch must hold the tip the authority
    last published there, or the authority's own current tip (a publication
    that landed before its record, recorded here under the lease). Any other
    value is movement the authority did not make: the lane is parked as
    ``external-movement`` with how it moved, including a merge into the lane
    branch such as a provider pull-request merge. Independent lanes are not
    affected. ``authority sync`` runs this after every successful sync.
    """
    from . import upstream

    owner = owner or default_owner()
    gov = governing(ctx, authority)
    c = ctx.store.connection
    verified, parked, deferred = [], [], []
    held = _hold_lanes(ctx, gov, _lanes_with_tips(c, gov), owner, seconds, deferred)
    leases = [lease for _, lease in held]
    try:
        checked = []
        for row, lease in sorted(held, key=lambda item: item[0]["name"]):
            try:
                reconcile(ctx, gov, [lease], row)
            except Failure as exc:
                if exc.code != "lane-diverged":
                    deferred.append({"lane": row["name"], "reason": exc.code, "message": exc.message})
                    continue
                parked.append({"lane": row["name"], "ref": lane_ref(row["name"]), "kind": exc.code, **exc.data["park"]["detail"], "park": exc.data["park"]})
                continue
            checked.append(row)
        if _require_mirror_publication(gov):
            remote = upstream.lane_branch_heads(gov.authority, gov.policy["authority"]["upstream"], [lane_branch(row["name"]) for row in checked])
            recovered = []
            for row in checked:
                branch = lane_branch(row["name"])
                last = last_publication(c, row["id"])
                expected = last["tip"] if last is not None else None
                tip = current_tip(c, row["id"])["tip"]
                observed = remote[branch]
                if observed == expected:
                    verified.append({"lane": row["name"], "branch": branch, "state": "published" if observed else "unpublished", "tip": observed})
                elif observed == tip:
                    recovered.append((row, branch, tip, expected))
                    verified.append({"lane": row["name"], "branch": branch, "state": "published", "tip": tip, "recovered": True})
                else:
                    parked.append(explain_lane_movement(ctx, gov, row, branch, observed, expected))
            if recovered:
                with ctx.store.transaction() as tx:
                    _check_leases(ctx, tx, leases)
                    for row, branch, tip, before in recovered:
                        _record_publication(tx, row["id"], branch, tip, before, _now(ctx))
        else:
            verified.extend({"lane": row["name"], "state": "authority"} for row in checked)
    finally:
        _release(ctx, leases)
    return "ok", {"publication": gov.mode.publication, "verified": verified, "parked": parked, "deferred": deferred}


# Review-binding reason codes as this module reports them: a missing review
# and a rejecting verdict keep their managed-lane names; the rest pass through.
_REVIEW_CODES = {"review-missing": "unreviewed", "review-rejected": "review-not-passed"}


def review_satisfied(ctx, lane_id, task, head, *, gate="task"):
    """Whether an exact lane, task and head has a valid review now: an adapter over review binding.

    Answers ``(ok, reason)`` from ``review_binding.review_decision`` under
    the policy the lane's authority trusts now, for ``gate``: the head needs
    recorded authors, no rejecting verdict and a ``pass`` recorded after every
    author by a reviewer independent of all of them at the gate's level.
    Assembled task heads are reviewed at the ``task`` gate; a refresh
    resolution (``@refresh``) and an accepted outside tip (``@external``) are
    reviewed at the ``staging`` gate. ``reason`` is the first review-binding
    reason, with ``review-missing`` reported as ``unreviewed`` and
    ``review-rejected`` as ``review-not-passed``; the others
    (``authors-missing``, ``review-stale``, ``authors-changed``,
    ``reviewer-not-independent``) keep their names.
    """
    from . import principals, review_binding

    try:
        decision = review_binding.review_decision(ctx, lane_id, task, head, gate=gate)
    except principals.PrincipalError as exc:
        return False, exc.code
    if decision["ok"]:
        return True, None
    code = decision["reasons"][0]["code"]
    return False, _REVIEW_CODES.get(code, code)


def pending_handoffs(c, lane_id):
    """The latest handoff of each active assignment whose task is not yet included, oldest first."""
    pending = []
    for assignment in active_assignments(c, lane_id):
        if included_handoff(c, lane_id, assignment["task"]) is not None:
            continue
        latest = c.execute("SELECT * FROM lane_handoffs WHERE assignment_id = ? ORDER BY recorded DESC, rowid DESC LIMIT 1", (assignment["id"],)).fetchone()
        if latest is not None:
            pending.append(latest)
    return sorted(pending, key=lambda row: (row["recorded"], row["id"]))


def _excluded(gov, old, new):
    globs = gov.policy.get("assembly", {}).get("excluded", [])
    if not globs:
        return []
    return [path for path in gitops.changed_paths(gov.authority, old, new) if any(fnmatchcase(path, pattern) for pattern in globs)]


def _identity(gov):
    chosen = gov.policy.get("identity")
    return (chosen["name"], chosen["email"]) if chosen else None


def assemble(ctx, authority, batch, lane, *, owner=None, seconds=600):
    """Include reviewed task handoffs into a lane under the lane lease.

    Each pending handoff is included in handoff order when its exact head has
    a passing review, touches no excluded path and merges cleanly with the
    lane tip: a head that descends from the tip becomes the tip, otherwise a
    merge commit of tip and head does. Every inclusion is its own
    compare-and-swap tip write recorded with the handoff as its operation, so
    a concurrent writer that moved the lane makes the write fail without
    recording anything. Skipped handoffs stay pending with a reason.
    """
    owner = owner or default_owner()
    gov = governing(ctx, authority)
    c = ctx.store.connection
    b = require_open_batch(c, gov, batch)
    row = _member_lane(c, gov, b, lane)
    lease = lane_lease(ctx, gov, row["id"], owner, seconds)
    result = {"batch": batch, "lane": row["name"], "lane_id": row["id"], "included": [], "skipped": [], "lease_taken_over": lease["taken_over"]}
    try:
        ctx.hook("managed-lane-lease", {"batch": batch, "lane": row["name"], "owner": owner})
        _unparked(c, row)
        result["recovery"] = reconcile(ctx, gov, [lease], row)
        staged = c.execute("SELECT id FROM lane_stages WHERE lane_id = ? AND ended IS NULL", (row["id"],)).fetchone()
        if staged is not None:
            raise Failure("blocked", "lane-staged", f"lane {row['name']!r} has staged candidate {staged['id']}; assemble after it lands or is refreshed", {"stage_id": staged["id"]})
        for item in pending_handoffs(c, row["id"]):
            entry = {"task": item["task"], "handoff_id": item["id"], "head": item["head"]}
            ok, reason = review_satisfied(ctx, row["id"], item["task"], item["head"])
            if not ok:
                result["skipped"].append({**entry, "reason": reason})
                continue
            excluded = _excluded(gov, item["start_tip"], item["head"])
            if excluded:
                result["skipped"].append({**entry, "reason": "excluded-path", "paths": excluded})
                continue
            tip = current_tip(c, row["id"])["tip"]
            if gitops.is_ancestor(gov.authority, tip, item["head"]):
                new = item["head"]
            else:
                tree, conflicts = gitops.merge(gov.authority, tip, item["head"])
                if conflicts:
                    result["skipped"].append({**entry, "reason": "conflict", "paths": conflicts})
                    continue
                new = gitops.commit_tree(gov.authority, tree, (tip, item["head"]), f"starlings: assemble {row['name']}/{item['task']}", _now(ctx), _identity(gov))
            write_tips(ctx, gov, [lease], [(row, tip, new, "assemble")], batch=batch, operation_id=item["id"])
            result["included"].append({**entry, "old": tip, "tip": new})
        result["tip"] = current_tip(c, row["id"])["tip"]
    finally:
        _release(ctx, [lease])
    return "ok", result


# Exact-resolution reviews of a refresh resolution are recorded under this
# task name on the resolution head.
RESOLUTION_TASK = "@refresh"


def _target_head(gov):
    head = gitops.resolve(gov.authority, gov.target_ref)
    if head is None:
        raise invalid(f"authority has no integration target {gov.target_ref}")
    return head


def _review_reasons(ctx, gov, row, target_head):
    """Review requirements of every lane tip not yet in the integration target."""
    c = ctx.store.connection
    reasons = []
    for tip in c.execute("SELECT * FROM lane_tips WHERE lane_id = ? ORDER BY seq DESC", (row["id"],)).fetchall():
        if gitops.is_ancestor(gov.authority, tip["tip"], target_head):
            break
        if tip["cause"] == "assemble":
            handoff_row = c.execute("SELECT * FROM lane_handoffs WHERE id = ?", (tip["operation_id"],)).fetchone()
            ok, reason = review_satisfied(ctx, row["id"], handoff_row["task"], handoff_row["head"])
            if not ok:
                reasons.append({"code": reason, "task": handoff_row["task"], "head": handoff_row["head"]})
        elif tip["cause"] == "resolve":
            ok, reason = review_satisfied(ctx, row["id"], RESOLUTION_TASK, tip["tip"], gate="staging")
            if not ok:
                reasons.append({"code": reason, "task": RESOLUTION_TASK, "head": tip["tip"]})
        elif tip["cause"] == "accept-external":
            ok, reason = review_satisfied(ctx, row["id"], EXTERNAL_TASK, tip["tip"], gate="staging")
            if not ok:
                reasons.append({"code": reason, "task": EXTERNAL_TASK, "head": tip["tip"]})
    return reasons


def readiness_reasons(ctx, gov, row, target_head):
    """Why the lane's current tip cannot be ready against ``target_head`` (empty when it can)."""
    c = ctx.store.connection
    reasons = []
    park = open_park(c, row["id"])
    if park is not None:
        reasons.append({"code": "lane-parked", "park": park_view(park)})
    tip = current_tip(c, row["id"])["tip"]
    if gitops.is_ancestor(gov.authority, tip, target_head):
        reasons.append({"code": "nothing-to-stage"})
    elif not gitops.is_ancestor(gov.authority, target_head, tip):
        reasons.append({"code": "refresh-required", "target_head": target_head})
    pending = pending_handoffs(c, row["id"])
    if pending:
        reasons.append({"code": "handoff-pending", "tasks": [item["task"] for item in pending]})
    reasons.extend(_review_reasons(ctx, gov, row, target_head))
    return reasons


def open_ready(c, lane_id):
    return c.execute("SELECT * FROM lane_ready WHERE lane_id = ? AND cleared IS NULL ORDER BY seq DESC LIMIT 1", (lane_id,)).fetchone()


def open_stage(c, lane_id):
    return c.execute("SELECT * FROM lane_stages WHERE lane_id = ? AND ended IS NULL", (lane_id,)).fetchone()


def _ready_view(row):
    return {"seq": row["seq"], "lane_id": row["lane_id"], "tip": row["tip"], "target_ref": row["target_ref"],
            "target_head": row["target_head"], "first_ready": row["first_ready"]}


def _stage_view(row):
    return {"stage_id": row["id"], "lane_id": row["lane_id"], "ready_seq": row["ready_seq"], "tip": row["tip"], "target_ref": row["target_ref"],
            "target_head": row["target_head"], "refreshed_from": row["refreshed_from"], "batch": row["batch"]}


def mark_ready(ctx, authority, batch, lane, *, owner=None, seconds=600):
    """Record that a lane's exact tip is ready to stage against the current target head.

    Readiness replaces the 0.2 terminal freeze: it is bound to one lane tip and
    one target head, is cleared when either moves or the lane stages, and a
    lane becomes ready again with new work. The durable sequence of the record
    is the lane's first-ready position.
    """
    owner = owner or default_owner()
    gov = governing(ctx, authority)
    c = ctx.store.connection
    b = require_open_batch(c, gov, batch)
    row = _member_lane(c, gov, b, lane)
    lease = lane_lease(ctx, gov, row["id"], owner, seconds)
    try:
        ctx.hook("managed-ready-lease", {"batch": batch, "lane": row["name"]})
        _unparked(c, row)
        reconcile(ctx, gov, [lease], row)
        staged = open_stage(c, row["id"])
        if staged is not None:
            raise Failure("blocked", "lane-staged", f"lane {row['name']!r} is already staged as {staged['id']}", {"stage": _stage_view(staged)})
        target_head = _target_head(gov)
        reasons = readiness_reasons(ctx, gov, row, target_head)
        dependencies_ok, dependency_reasons = prerequisites_satisfied(ctx, gov, row)
        if not dependencies_ok:
            reasons.extend(dependency_reasons)
        if reasons:
            raise Failure("blocked", "not-ready", f"lane {row['name']!r} is not ready to stage", {"reasons": reasons})
        tip = current_tip(c, row["id"])["tip"]
        with ctx.store.transaction() as tx:
            _check_leases(ctx, tx, [lease])
            existing = tx.execute("SELECT * FROM lane_ready WHERE lane_id = ? AND tip = ? AND target_ref = ? AND target_head = ? AND cleared IS NULL",
                                  (row["id"], tip, gov.target_ref, target_head)).fetchone()
            repeated = existing is not None
            if not repeated:
                now = _now(ctx)
                # An earlier readiness against another target head is superseded.
                clear_ready(tx, row["id"], "superseded", now)
                tx.execute("INSERT INTO lane_ready(lane_id, tip, target_ref, target_head, first_ready) VALUES (?, ?, ?, ?, ?)",
                           (row["id"], tip, gov.target_ref, target_head, now))
            ready = open_ready(tx, row["id"])
    finally:
        _release(ctx, [lease])
    return "ok", {"lane": row["name"], **_ready_view(ready), "repeated": repeated}


def ready_order(c, gov, batch):
    """Open readiness of the batch's lanes in recorded first-ready order."""
    return c.execute(
        "SELECT r.*, i.name FROM lane_ready r JOIN lane_identities i ON i.id = r.lane_id "
        "JOIN managed_lane_batch_lanes m ON m.lane_id = r.lane_id AND m.batch = ? "
        "WHERE r.cleared IS NULL AND r.target_ref = ? ORDER BY r.first_ready, r.seq",
        (batch, gov.target_ref),
    ).fetchall()


def staging_lease(ctx, gov, owner, seconds):
    """The staging lease is the integration target's lease, shared with 0.2 staging and promotion."""
    from . import release_windows

    def admit(connection):
        from . import staging_queue

        release_windows.require_write_admission(ctx.store, str(gov.authority), None, connection=connection)
        # Durable stage requests queued behind a release window drain first.
        staging_queue.require_no_backlog(connection, str(gov.authority))

    try:
        return ctx.store.acquire(f"target:{gov.authority}:{gov.target_ref}", owner, seconds, admission_check=admit)
    except LeaseHeld as exc:
        raise Failure("blocked", "lease-held", str(exc)) from exc
    except release_windows.WindowConflict as exc:
        raise Failure("blocked", "release-window-active", str(exc)) from exc


def _settle_stages(ctx, gov, target_head):
    """End open stages whose candidate the integration target now contains."""
    c = ctx.store.connection
    landed = []
    for stage_row in c.execute("SELECT * FROM lane_stages WHERE target_ref = ? AND ended IS NULL", (gov.target_ref,)).fetchall():
        if gitops.is_ancestor(gov.authority, stage_row["tip"], target_head):
            landed.append(stage_row)
    if landed:
        with ctx.store.transaction() as tx:
            for stage_row in landed:
                tx.execute("UPDATE lane_stages SET ended = ?, end_reason = 'landed' WHERE id = ? AND ended IS NULL", (_now(ctx), stage_row["id"]))
    return [stage_row["id"] for stage_row in landed]


def stage(ctx, authority, batch, *, owner=None, seconds=600):
    """Stage the first ready lane, in recorded first-ready order, under the staging lease.

    The order is the durable readiness sequence, not lane names or the order
    lanes joined, and it is resolved only while the staging lease is held. Each
    candidate in order is revalidated immediately before staging; a lane
    whose inputs went stale loses its readiness with the reason and the next
    lane is considered. At most one lane is staged per call. Staging records
    the exact lane tip and target head as the staged candidate; landing it on
    the integration target is the gated promotion path's job.
    """
    owner = owner or default_owner()
    gov = governing(ctx, authority)
    c = ctx.store.connection
    b = require_open_batch(c, gov, batch)
    lease = staging_lease(ctx, gov, owner, seconds)
    result = {"batch": batch, "target_ref": gov.target_ref, "staged": None, "skipped": [], "landed": []}
    try:
        ctx.hook("managed-stage-lease", {"batch": batch, "owner": owner})
        _target_unparked(ctx, gov)
        target_head = _target_head(gov)
        result["target_head"] = target_head
        result["landed"] = _settle_stages(ctx, gov, target_head)
        order = ready_order(c, gov, batch)
        result["order"] = [{"lane": item["name"], "seq": item["seq"], "first_ready": item["first_ready"]} for item in order]
        for ready in order:
            row = load_lane(c, gov.authority, ready["lane_id"])
            # A held lane lease does not make readiness stale: first-ready
            # order is kept, so staging stops rather than passing this lane.
            try:
                lane_hold = lane_lease(ctx, gov, row["id"], owner, seconds)
            except Failure as exc:
                raise Failure("blocked", "lease-held", f"first-ready lane {row['name']!r} is busy; nothing was staged: {exc.message}",
                              {"lane": row["name"], "seq": ready["seq"], "skipped": result["skipped"]}) from exc
            try:
                ctx.hook("managed-stage-candidate", {"batch": batch, "lane": row["name"], "seq": ready["seq"]})
                stale = revalidate(ctx, gov, b, row, ready, [lease, lane_hold])
                if stale:
                    with ctx.store.transaction() as tx:
                        _check_leases(ctx, tx, [lease, lane_hold])
                        tx.execute("UPDATE lane_ready SET cleared = ?, clear_reason = ? WHERE seq = ? AND cleared IS NULL",
                                   (_now(ctx), stale[0]["code"], ready["seq"]))
                    result["skipped"].append({"lane": row["name"], "seq": ready["seq"], "reason": stale[0]["code"], "reasons": stale})
                    continue
                stage_id = "lstage_" + secrets.token_hex(16)
                with ctx.store.transaction() as tx:
                    _check_leases(ctx, tx, [lease, lane_hold])
                    now = _now(ctx)
                    tx.execute("UPDATE lane_ready SET cleared = ?, clear_reason = 'staged' WHERE seq = ? AND cleared IS NULL", (now, ready["seq"]))
                    tx.execute("INSERT INTO lane_stages(id, batch, lane_id, ready_seq, tip, target_ref, target_head, refreshed_from, created) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?)",
                               (stage_id, batch, row["id"], ready["seq"], ready["tip"], gov.target_ref, target_head, now))
                    staged = tx.execute("SELECT * FROM lane_stages WHERE id = ?", (stage_id,)).fetchone()
                result["staged"] = {"lane": row["name"], **_stage_view(staged)}
                break
            finally:
                _release(ctx, [lane_hold])
    finally:
        _release(ctx, [lease])
    return "ok", result


def revalidate(ctx, gov, b, row, ready, leases):
    """Recheck a ready lane immediately before staging; return the stale inputs (empty when current).

    Runs under the staging lease and the lane lease, after the first-ready
    order is read, and checks each input readiness was established on:

    - readiness: the record is still open, the lane is unparked and still in
      the open batch;
    - candidate: the authority lane ref equals the recorded tip (an
      unexplained difference parks the lane) and the tip is the ready tip;
    - review: every lane tip not yet in the target still has a satisfied
      review;
    - dependencies: the prerequisite seam still answers satisfied;
    - target: the integration target head is still the ready target head.
    """
    c = ctx.store.connection
    stale = []
    current = c.execute("SELECT cleared, clear_reason FROM lane_ready WHERE seq = ?", (ready["seq"],)).fetchone()
    if current["cleared"] is not None:
        stale.append({"code": "readiness-cleared", "clear_reason": current["clear_reason"]})
    if load_batch(c, gov, b["name"])["ended"] is not None:
        stale.append({"code": "batch-ended"})
    elif batch_member(c, b["name"], row["id"]) is None:
        stale.append({"code": "lane-not-in-batch"})
    try:
        reconcile(ctx, gov, leases, row)
    except Failure as exc:
        return stale + [{"code": exc.code, **(exc.data or {})}]
    park = open_park(c, row["id"])
    if park is not None:
        stale.append({"code": "lane-parked", "park": park_view(park)})
    tip = current_tip(c, row["id"])["tip"]
    if tip != ready["tip"]:
        stale.append({"code": "candidate-moved", "ready_tip": ready["tip"], "tip": tip})
    target_head = _target_head(gov)
    for reason in _review_reasons(ctx, gov, row, ready["target_head"]):
        stale.append({**reason, "code": "review-stale", "review": reason["code"]})
    dependencies_ok, dependency_reasons = prerequisites_satisfied(ctx, gov, row)
    if not dependencies_ok:
        stale.append({"code": "prerequisites-unsatisfied", "reasons": list(dependency_reasons)})
    if target_head != ready["target_head"]:
        stale.append({"code": "target-moved", "ready_target_head": ready["target_head"], "target_head": target_head})
    return stale


def task_state(ctx, gov, lane_id, task, target_head, *, candidate_tips=None):
    """The ``lane_deps`` state of one task of a managed lane, or None when the lane has no such task.

    ``integrated`` when the task's included handoff head is in
    ``target_head``; otherwise ``parked`` while the lane has an open park;
    ``staged`` or ``ready`` when the lane's open stage or readiness covers the
    included head; ``pending`` for a task that is assigned but not yet
    included, or included but not ready. ``candidate_tips`` maps the member
    lanes of a group candidate to their tips in it: a task whose included
    head that tip contains is also ``ready``, because the group stages it.
    """
    c = ctx.store.connection
    included = included_handoff(c, lane_id, task)
    assigned = c.execute("SELECT 1 FROM lane_assignments WHERE lane_id = ? AND task = ? LIMIT 1", (lane_id, task)).fetchone()
    if included is None and assigned is None:
        return None
    if included is not None and gitops.is_ancestor(gov.authority, included["head"], target_head):
        return "integrated"
    if open_park(c, lane_id) is not None:
        return "parked"
    if included is not None:
        for record, state in ((open_stage(c, lane_id), "staged"), (open_ready(c, lane_id), "ready")):
            if record is not None and gitops.is_ancestor(gov.authority, included["head"], record["tip"]):
                return state
        tip = (candidate_tips or {}).get(lane_id)
        if tip is not None and gitops.is_ancestor(gov.authority, included["head"], tip):
            return "ready"
    return "pending"


def prerequisites_satisfied(ctx, gov, row, *, staging_with=frozenset(), candidate_tips=None):
    """Whether a lane's cross-lane prerequisites are satisfied: an adapter over ``lane_deps``.

    Reads the authority's active dependency edges, observes the state of
    every task they name (``task_state``) against the current integration
    target head and asks ``lane_deps.prerequisites_satisfied``. Returns
    ``(ok, reasons)`` with the ``lane_deps`` reason records; readiness,
    revalidation before staging and the atomic group stage call it. A group
    stage passes the other members as ``staging_with`` and every member's
    tip in the candidate as ``candidate_tips``.
    """
    from . import lane_deps

    edges = lane_deps.active_edges(ctx.store, str(gov.authority))
    if not any(edge.lane_id == row["id"] for edge in edges):
        return True, []
    target_head = _target_head(gov)
    tasks = []
    for lane_id, task in sorted({(edge.lane_id, edge.task) for edge in edges} | {(edge.prerequisite_lane_id, edge.prerequisite_task) for edge in edges}):
        state = task_state(ctx, gov, lane_id, task, target_head, candidate_tips=candidate_tips)
        if state is not None:
            tasks.append(lane_deps.TaskState(lane_id, task, state))
    decision = lane_deps.prerequisites_satisfied(edges, tuple(tasks), row["id"], staging_with=frozenset(staging_with))
    return decision.ok, list(decision.reasons)


def _refresh_plan(gov, tip, target_head):
    """How a lane tip takes in a moved integration target: current, fast-forward, clean, review or conflict."""
    if gitops.is_ancestor(gov.authority, target_head, tip):
        return {"kind": "current"}
    if gitops.is_ancestor(gov.authority, tip, target_head):
        return {"kind": "fast-forward", "new": target_head}
    tree, conflicts = gitops.merge(gov.authority, tip, target_head)
    if conflicts:
        return {"kind": "conflict", "paths": conflicts}
    bases = gitops.merge_bases(gov.authority, tip, target_head)
    if len(bases) != 1:
        # Criss-cross history: one base cannot show the lane's changes are untouched.
        return {"kind": "review", "tree": tree, "paths": [], "merge_bases": bases}
    lane_paths = set(gitops.changed_paths(gov.authority, bases[0], tip))
    target_paths = set(gitops.changed_paths(gov.authority, bases[0], target_head))
    overlap = sorted(lane_paths & target_paths)
    # Disjoint paths: the merge leaves every reviewed lane change byte-for-byte
    # as reviewed, so the refresh needs no new review.
    return {"kind": "review" if overlap else "clean", "tree": tree, "paths": overlap}


def refresh(ctx, authority, batch, lane, *, owner=None, seconds=600):
    """Refresh a lane from the updated integration target without ending the batch.

    Runs under the staging lease and then the lane lease. A target that
    already contains the lane tip fast-forwards the lane. A clean merge whose
    lane changes and target changes touch disjoint paths leaves the reviewed
    lane content unchanged, so it is written at once (cause ``refresh``) with
    no new review; a lane staged against the old target head is re-staged on
    the refreshed tip with ``refreshed_from`` naming the stage it replaces.
    A merge that conflicts, or that is clean but touches paths both sides
    changed, parks the lane (``refresh-conflict`` or ``refresh-review``) and
    ends its stage; ``resolve_refresh`` with an exactly reviewed resolution
    head clears it.
    """
    owner = owner or default_owner()
    gov = governing(ctx, authority)
    c = ctx.store.connection
    b = require_open_batch(c, gov, batch)
    row = _member_lane(c, gov, b, lane)
    target_lease = staging_lease(ctx, gov, owner, seconds)
    try:
        lease = lane_lease(ctx, gov, row["id"], owner, seconds)
    except BaseException:
        _release(ctx, [target_lease])
        raise
    leases = [target_lease, lease]
    try:
        ctx.hook("managed-refresh-lease", {"batch": batch, "lane": row["name"]})
        _target_unparked(ctx, gov)
        _unparked(c, row)
        reconcile(ctx, gov, leases, row)
        target_head = _target_head(gov)
        landed = _settle_stages(ctx, gov, target_head)
        tip = current_tip(c, row["id"])["tip"]
        plan = _refresh_plan(gov, tip, target_head)
        result = {"batch": batch, "lane": row["name"], "kind": plan["kind"], "old": tip, "target_head": target_head, "landed": landed, "restaged": None}
        staged = open_stage(c, row["id"])
        if plan["kind"] == "current":
            result["tip"] = tip
            return "ok", result
        if plan["kind"] in ("conflict", "review"):
            reason = "refresh-conflict" if plan["kind"] == "conflict" else "refresh-review"
            branch = task_branch(row["name"], f"{RESOLUTION_TASK}-{secrets.token_hex(6)}")
            detail = {"tip": tip, "target_head": target_head, "paths": plan["paths"], "resolution_branch": branch,
                      "explanation": "the target change conflicts with the lane" if plan["kind"] == "conflict"
                      else "the target changed paths the lane also changed; the merged result needs an exact-resolution review"}
            with ctx.store.transaction() as tx:
                _check_leases(ctx, tx, leases)
                if staged is not None:
                    tx.execute("UPDATE lane_stages SET ended = ?, end_reason = 'refresh-parked' WHERE id = ? AND ended IS NULL", (_now(ctx), staged["id"]))
                clear_ready(tx, row["id"], "refresh-parked", _now(ctx))
                park = park_lane(ctx, row["id"], reason, detail, connection=tx)
            result.update({"tip": tip, "paths": plan["paths"], "park": park_view(park), "ended_stage": staged["id"] if staged else None})
            resolution = json.loads(park["detail_json"])["resolution_branch"]
            result["resolution"] = _resolution_worktree(ctx, gov, row, resolution, tip, target_head)
            return "ok", result
        if plan["kind"] == "fast-forward":
            new = plan["new"]
        else:
            new = gitops.commit_tree(gov.authority, plan["tree"], (tip, target_head), f"starlings: refresh {row['name']} from {gov.target}", _now(ctx), _identity(gov))
        write_tips(ctx, gov, leases, [(row, tip, new, "refresh")], batch=batch)
        result["tip"] = new
        if staged is not None and plan["kind"] == "clean":
            # Re-staging is staging: recheck everything revalidation checks
            # that the refresh did not just establish.
            stale = _restage_reasons(ctx, gov, b, row, target_head)
            if stale:
                with ctx.store.transaction() as tx:
                    _check_leases(ctx, tx, leases)
                    tx.execute("UPDATE lane_stages SET ended = ?, end_reason = 'refresh-stale' WHERE id = ? AND ended IS NULL", (_now(ctx), staged["id"]))
                result.update({"ended_stage": staged["id"], "restage_refused": stale})
            else:
                result["restaged"] = _restage(ctx, gov, leases, staged, row, new, target_head)
        return "ok", result
    finally:
        _release(ctx, leases)


def _resolution_worktree(ctx, gov, row, branch, tip, target_head):
    """Give the resolver a worktree on the parked lane tip with the target head fetched beside it."""
    mirror = mirror_path(ctx, gov)
    worktree = ctx.root / "worktrees" / "@lanes" / row["name"] / branch.rsplit("/", 1)[1]
    if not worktree.exists():
        gitops.fetch(mirror, gov.authority, f"+{lane_ref(row['name'])}:refs/remotes/authority-lanes/{row['name']}",
                     f"+{gov.target_ref}:refs/remotes/authority-target/{gov.target}")
        worktree.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        gitops.add_worktree(mirror, worktree, branch, tip)
    return {"branch": branch, "worktree": str(worktree), "tip": tip, "target_head": target_head, "review_task": RESOLUTION_TASK}


def _restage_reasons(ctx, gov, b, row, target_head):
    """What would make re-staging a refreshed lane stale: batch, park, reviews and prerequisites."""
    c = ctx.store.connection
    stale = []
    if load_batch(c, gov, b["name"])["ended"] is not None:
        stale.append({"code": "batch-ended"})
    park = open_park(c, row["id"])
    if park is not None:
        stale.append({"code": "lane-parked", "park": park_view(park)})
    for reason in _review_reasons(ctx, gov, row, target_head):
        stale.append({**reason, "code": "review-stale", "review": reason["code"]})
    dependencies_ok, dependency_reasons = prerequisites_satisfied(ctx, gov, row)
    if not dependencies_ok:
        stale.append({"code": "prerequisites-unsatisfied", "reasons": list(dependency_reasons)})
    return stale


def _restage(ctx, gov, leases, staged, row, tip, target_head):
    """Replace a stage with one on the refreshed tip, keeping its first-ready position."""
    stage_id = "lstage_" + secrets.token_hex(16)
    with ctx.store.transaction() as tx:
        _check_leases(ctx, tx, leases)
        now = _now(ctx)
        first = tx.execute("SELECT first_ready FROM lane_ready WHERE seq = ?", (staged["ready_seq"],)).fetchone()["first_ready"]
        tx.execute("UPDATE lane_stages SET ended = ?, end_reason = 'refreshed' WHERE id = ? AND ended IS NULL", (now, staged["id"]))
        seq = tx.execute("INSERT INTO lane_ready(lane_id, tip, target_ref, target_head, first_ready, cleared, clear_reason) VALUES (?, ?, ?, ?, ?, ?, 'staged')",
                         (row["id"], tip, gov.target_ref, target_head, first, now)).lastrowid
        tx.execute("INSERT INTO lane_stages(id, batch, lane_id, ready_seq, tip, target_ref, target_head, refreshed_from, created) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                   (stage_id, staged["batch"], row["id"], seq, tip, gov.target_ref, target_head, staged["id"], now))
        return {"lane": row["name"], **_stage_view(tx.execute("SELECT * FROM lane_stages WHERE id = ?", (stage_id,)).fetchone())}


RESOLUTION_REF_PREFIX = "refs/starlings/@resolutions/"


def _refresh_park(c, row):
    park = open_park(c, row["id"])
    if park is None or park["reason"] not in ("refresh-conflict", "refresh-review"):
        raise Failure("blocked", "no-refresh-park", f"lane {row['name']!r} has no open refresh park", {"park": park_view(park)})
    return park


def _resolution_ref(row, park):
    return f"{RESOLUTION_REF_PREFIX}{row['name']}/{park['id']}"


def submit_resolution(ctx, authority, batch, lane, head, *, context, actor, owner=None, seconds=600):
    """Submit a refresh resolution head and record who resolved it.

    The head must descend from both the parked lane tip and the target head
    the park recorded. ``actor`` (a session principal or the account context,
    with the ``worker`` role) is recorded as an author of the exact head under
    the task name ``@refresh``, so the resolver can never review its own
    resolution, and the head is pinned for the park. Only a submitted head can
    resolve the park.
    """
    from . import principals

    owner = owner or default_owner()
    gov = governing(ctx, authority)
    c = ctx.store.connection
    b = require_open_batch(c, gov, batch)
    row = _member_lane(c, gov, b, lane)
    check_object(head, "--head")
    lease = lane_lease(ctx, gov, row["id"], owner, seconds)
    try:
        park = _refresh_park(c, row)
        detail = json.loads(park["detail_json"])
        if gitops.resolve(gov.authority, head) != head:
            mirror = mirror_path(ctx, gov)
            branch = detail["resolution_branch"]
            if gitops.ref_value(mirror, "refs/heads/" + branch) is not None:
                gitops.fetch(gov.authority, mirror, f"+refs/heads/{branch}:{INCOMING_REF_PREFIX}{row['name']}/{branch.rsplit('/', 1)[1]}")
            if gitops.resolve(gov.authority, head) != head:
                raise invalid(f"resolution head {head} is not a commit on the resolution branch {branch}")
        for required, label in ((detail["tip"], "the parked lane tip"), (detail["target_head"], "the target head")):
            if not gitops.is_ancestor(gov.authority, required, head):
                raise Failure("invalid", "ancestry", f"resolution head {head} does not descend from {label} {required}; nothing was written",
                              {"head": head, "required": required})
        ref = _resolution_ref(row, park)
        current = gitops.ref_value(gov.authority, ref)
        if current != head:
            try:
                principals.record_author(ctx.store, context, actor, lane_id=row["id"], task=RESOLUTION_TASK, head=head)
            except principals.PrincipalError as exc:
                raise Failure("blocked", "resolution-author-refused", f"the resolver could not be recorded as author of {head}: {exc}", {"head": head}) from exc
            if not gitops.update_ref(gov.authority, ref, head, current or gitops.zero(gov.authority), "starlings: refresh resolution"):
                raise Failure("stale", "stale", f"{ref} moved during the submission; submit again")
    finally:
        _release(ctx, [lease])
    return "ok", {"batch": batch, "lane": row["name"], "head": head, "park_id": park["id"], "review_task": RESOLUTION_TASK, "repeated": current == head}


def resolve_refresh(ctx, authority, batch, lane, head, *, owner=None, seconds=600):
    """Clear a refresh park with a submitted, exactly reviewed resolution head.

    The head must be the one ``submit_resolution`` pinned for the park (which
    checked its ancestry and recorded the resolver as its author) and carry a
    passing review of that exact head under the task name ``@refresh`` by
    someone other than its authors. The head becomes the lane tip (cause
    ``resolve``) and the park is resolved; the lane then becomes ready again
    through ``mark_ready``.
    """
    owner = owner or default_owner()
    gov = governing(ctx, authority)
    c = ctx.store.connection
    b = require_open_batch(c, gov, batch)
    row = _member_lane(c, gov, b, lane)
    check_object(head, "--head")
    lease = lane_lease(ctx, gov, row["id"], owner, seconds)
    try:
        park = _refresh_park(c, row)
        submitted = gitops.ref_value(gov.authority, _resolution_ref(row, park))
        if submitted != head:
            raise Failure("blocked", "resolution-not-submitted", f"resolution head {head} was not submitted for park {park['id']}; submit it first",
                          {"head": head, "submitted": submitted})
        detail = json.loads(park["detail_json"])
        for required in (detail["tip"], detail["target_head"]):
            if not gitops.is_ancestor(gov.authority, required, head):
                raise Failure("invalid", "ancestry", f"resolution head {head} does not descend from {required}; nothing was written", {"head": head, "required": required})
        ok, reason = review_satisfied(ctx, row["id"], RESOLUTION_TASK, head, gate="staging")
        if not ok:
            raise Failure("blocked", "resolution-unreviewed", f"resolution head {head} needs an exact passing review under {RESOLUTION_TASK!r}", {"reason": reason, "head": head})
        reconcile(ctx, gov, [lease], row)
        tip = current_tip(c, row["id"])["tip"]
        write_tips(ctx, gov, [lease], [(row, tip, head, "resolve")], batch=batch, operation_id=park["id"])
        with ctx.store.transaction() as tx:
            _check_leases(ctx, tx, [lease])
            tx.execute("UPDATE lane_parks SET resolved = ?, resolution_json = ? WHERE id = ? AND resolved IS NULL",
                       (_now(ctx), json.dumps({"action": "resolved", "head": head, "review": RESOLUTION_TASK}, sort_keys=True), park["id"]))
    finally:
        _release(ctx, [lease])
    return "ok", {"batch": batch, "lane": row["name"], "old": tip, "tip": head, "park_id": park["id"]}


# Reviews of an accepted outside tip are recorded under this task name.
EXTERNAL_TASK = "@external"
DISCARDED_REF_PREFIX = "refs/discarded/lanes/"


def resolve_lane_park(ctx, authority, lane, *, action, context, reason, owner=None, seconds=600):
    """Resolve a ``lane-diverged`` or ``external-movement`` park; always audited.

    ``discard`` follows ``recovery.resolve`` (coordinator). ``accept`` follows
    ``history.accept_out_of_band`` (``uid-0``), decided exactly as the
    authority service decides that row (``principals.park_resolution_authority``):
    only the cooperative local state owner, never a session principal, and
    never on the in-process path in enforced mode.

    ``action`` is ``discard`` or ``accept``:

    - ``discard`` keeps the recorded lane tip. A diverged authority lane ref is
      moved back to it (the outside commit is kept under
      ``refs/discarded/lanes/<lane>/<park ID>``). For an upstream lane branch
      Starlings never force-pushes: the park resolves only when the branch
      again holds the tip the authority last published there, or is absent,
      in which case the recorded tip is pushed (non-forced) and recorded.
    - ``accept`` makes the outside commit the lane tip (cause
      ``accept-external``) and, for an upstream branch, records it as the
      published value. The accepting coordinator is recorded as an author of
      that exact head under the task name ``@external``, and the lane cannot be
      ready until someone else records a passing review of it.

    The park must still describe the current state; anything that moved since
    is refused and nothing is written.
    """
    from . import audit, principals

    check_text(reason, "--reason")
    if action not in ("discard", "accept"):
        raise invalid("--action: expected discard or accept")
    owner = owner or default_owner()
    gov = governing(ctx, authority)
    c = ctx.store.connection
    row = load_lane(c, gov.authority, lane)
    park = open_park(c, row["id"])
    required, rule, allowed, result = principals.park_resolution_authority(context, action)
    record = principals._audit_context(context, "lane.park.resolve", context.principal_id, required, allowed, result)

    def audited(outcome, **fields):
        audit.append(ctx.store, record, "lane-park-resolution", laneId=row["id"], parkId=park["id"] if park else None,
                     parkReason=park["reason"] if park else None, action=action, reviewReason=reason, outcome=outcome, **fields)

    if not allowed:
        audited("denied", refusalCode="policy_denied")
        raise Failure("blocked", "policy_denied",
                      "accepting outside lane movement is an out-of-band history acceptance and needs uid 0 (the local state owner, never a session, in cooperative mode)"
                      if action == "accept" else "resolving a lane park requires the coordinator role", {"requiredRole": required, "rule": rule})
    try:
        return _resolve_lane_park(ctx, gov, row, park, action, context, reason, record, audited, owner, seconds)
    except Failure as exc:
        # Every refused attempt is audited, not only the role denial.
        audited("refused", refusalCode=exc.code)
        raise


def _resolve_lane_park(ctx, gov, row, park, action, context, reason, record, audited, owner, seconds):
    from . import audit, principals, upstream

    c = ctx.store.connection
    if park is None or park["reason"] not in ("lane-diverged", "external-movement"):
        raise Failure("blocked", "no-movement-park", f"lane {row['name']!r} has no open lane-diverged or external-movement park", {"park": park_view(park)})
    detail = json.loads(park["detail_json"])
    lease = lane_lease(ctx, gov, row["id"], owner, seconds)
    try:
        if c.execute("SELECT 1 FROM lane_tip_intents WHERE lane_id = ?", (row["id"],)).fetchone() is not None:
            raise Failure("blocked", "write-in-flight", f"lane {row['name']!r} has a tip write in flight; reconcile it first")
        recorded = current_tip(c, row["id"])["tip"]
        ref = lane_ref(row["name"])
        actual = gitops.ref_value(gov.authority, ref)
        resolution = {"action": action, "reason": reason, "by": context.principal_id}
        if park["reason"] == "lane-diverged":
            observed = detail["observed"]
            kept = f"{DISCARDED_REF_PREFIX}{row['name']}/{park['id']}"
            # A discard interrupted after its ref write: the ref is back at the
            # recorded tip and the outside commit is kept, so only the park
            # resolution and its audit remain to be written.
            restored = (action == "discard" and recorded == detail["recorded"] and actual == recorded
                        and (observed is None or gitops.ref_value(gov.authority, kept) == observed))
            if not restored and (actual != observed or recorded != detail["recorded"]):
                raise Failure("stale", "park-outdated", f"{ref} or the recorded tip changed since the park; nothing was written",
                              {"ref": actual, "recorded": recorded, "park": park_view(park)})
            if restored:
                if _discard_intent_recorded(ctx.store, park["id"]):
                    # Our own interrupted discard: its intent was audited before the ref moved.
                    resolution.update({"tip": recorded, "discarded": observed, "recovered": True})
                else:
                    # The ref holds the recorded tip again, but no discard of
                    # this park ever started: something outside put it back.
                    resolution.update({"tip": recorded, "discarded": observed, "restored": "outside"})
            elif action == "discard":
                updates = [(ref, recorded, observed or gitops.zero(gov.authority))]
                if observed is not None:
                    updates.append((kept, observed, gitops.zero(gov.authority)))
                # Journal before write: the intent is audited before the ref moves.
                audited("intent", recordedTip=recorded, observedTip=observed)
                ok, error = gitops.ref_transaction(gov.authority, [], updates, "starlings: discard outside lane movement")
                if not ok:
                    raise Failure("stale", "lane-moved", f"{ref} moved during the resolution; nothing was written", {"error": error})
                resolution.update({"tip": recorded, "discarded": observed})
            else:
                if observed is None:
                    raise Failure("blocked", "nothing-to-accept", f"{ref} was deleted; only discard restores it")
                _record_external_author(ctx, principals, context, row, observed)
                with ctx.store.transaction() as tx:
                    _check_leases(ctx, tx, [lease])
                    _append_tip(tx, row["id"], recorded, observed, "accept-external", None, park["id"], _now(ctx))
                resolution.update({"tip": observed, "review_task": EXTERNAL_TASK})
        else:
            if actual != recorded:
                raise Failure("stale", "park-outdated", f"{ref} differs from the recorded tip; reconcile the lane first", {"ref": actual, "recorded": recorded})
            url = gov.policy["authority"]["upstream"]
            branch, expected, observed = detail["branch"], detail["expected"], detail["observed"]
            remote = upstream.lane_branch_heads(gov.authority, url, [branch])[branch]
            if action == "discard":
                if remote is None:
                    # Absent again: recreate it with the recorded tip (non-forced create).
                    outcome = upstream.push_lane_branches(gov.authority, url, [(branch, recorded)])
                    if outcome["status"] != 0:
                        raise Failure("stale", "publish-refused", "the upstream refused the lane branch push; nothing was recorded", {"push": outcome})
                    with ctx.store.transaction() as tx:
                        _check_leases(ctx, tx, [lease])
                        _record_publication(tx, row["id"], branch, recorded, None, _now(ctx))
                    resolution.update({"tip": recorded, "republished": True})
                elif remote == expected or remote == recorded:
                    if remote == recorded and expected != recorded:
                        with ctx.store.transaction() as tx:
                            _check_leases(ctx, tx, [lease])
                            _record_publication(tx, row["id"], branch, recorded, expected, _now(ctx))
                    resolution.update({"tip": recorded, "restored": remote})
                else:
                    raise Failure("blocked", "upstream-still-moved",
                                  f"upstream {branch} is {remote}; Starlings never force-pushes, so restore it to {expected} (or delete it) and resolve again",
                                  {"branch": branch, "remote": remote, "expected": expected})
            else:
                if observed is None:
                    raise Failure("blocked", "nothing-to-accept", f"upstream {branch} was deleted; only discard restores it")
                if remote != observed:
                    raise Failure("stale", "park-outdated", f"upstream {branch} is now {remote}, not the parked {observed}; nothing was written",
                                  {"remote": remote, "park": park_view(park)})
                if gitops.resolve(gov.authority, observed) != observed:
                    upstream.fetch_lane_branches(gov.authority, url, [branch])
                _record_external_author(ctx, principals, context, row, observed)
                write_tips(ctx, gov, [lease], [(row, recorded, observed, "accept-external")], batch=None, operation_id=park["id"])
                with ctx.store.transaction() as tx:
                    _check_leases(ctx, tx, [lease])
                    _record_publication(tx, row["id"], branch, observed, expected, _now(ctx))
                resolution.update({"tip": observed, "review_task": EXTERNAL_TASK})
        with ctx.store.transaction() as tx:
            _check_leases(ctx, tx, [lease])
            tx.execute("UPDATE lane_parks SET resolved = ?, resolution_json = ? WHERE id = ? AND resolved IS NULL",
                       (_now(ctx), json.dumps(resolution, sort_keys=True), park["id"]))
            audit.append(ctx.store, record, "lane-park-resolution", connection=tx, laneId=row["id"], parkId=park["id"], parkReason=park["reason"],
                         action=action, recordedTip=recorded, observedTip=detail.get("observed"), reviewReason=reason, outcome="resolved")
    finally:
        _release(ctx, [lease])
    return "ok", {"lane": row["name"], "park_id": park["id"], "park_reason": park["reason"], **resolution}


def _discard_intent_recorded(store, park_id):
    """Whether a discard of ``park_id`` audited its intent (it may have moved the ref before it was interrupted)."""
    for (record,) in store.connection.execute("SELECT record FROM audit_events WHERE event = 'lane-park-resolution' ORDER BY created, rowid"):
        fields = json.loads(record)
        if fields.get("parkId") == park_id and fields.get("outcome") == "intent" and fields.get("action") == "discard":
            return True
    return False


def _record_external_author(ctx, principals, context, row, head):
    try:
        principals.record_author(ctx.store, context, context, lane_id=row["id"], task=EXTERNAL_TASK, head=head)
    except principals.PrincipalError as exc:
        if exc.code == "idempotency_conflict":
            return
        raise Failure("blocked", "accept-author-refused", f"the accepting coordinator could not be recorded as author of {head}: {exc}") from exc


# Landing a single staged lane.
#
# A staged lane lands on the integration target through a 0.2 batch prepared
# for exactly that stage, its landing batch: ``batch prepare <batch> --lanes
# <lane>`` pins the stage's target head as the batch base and the staged tip
# as the batch lane's frozen tip, and the unchanged batch machinery does the
# rest. ``stage`` writes an ungated target under the same target lease,
# release-window, park, provenance and hook guards as any batch stage; a
# gated target gets a pending candidate that only ``plan``, ``run``,
# ``check`` and ``promote`` can land. The functions below are the one
# attachment point between the two models: they bind a landing batch to its
# open lane stage and end that stage ``landed`` in the transaction that
# records the landing.


def landing_source(ctx, authority, lane, digest):
    """The open stage a landing batch for ``lane`` would land, or None when ``lane`` names no managed lane.

    Refuses unless the authority trusts the managed-lane policy being
    prepared (``digest``), the integration target is the staging branch of
    the staging and release pair, the lane has an open stage, and the stage
    is still current: the lane is unparked, its recorded tip and its
    authority ref hold the staged tip, and the target still holds the staged
    target head.
    """
    c = ctx.store.connection
    row = c.execute("SELECT * FROM lane_identities WHERE authority = ? AND (id = ? OR name = ?)",
                    (str(authority), lane, lane)).fetchone()
    if row is None:
        return None
    gov = governing(ctx, authority)
    if managed_topology(gov.policy) is not None:
        raise Failure("blocked", "trunk-promotion-required", "a managed trunk target is written only by the release promotion path; a single staged lane cannot land on it",
                      {"lane": row["name"], "target_ref": gov.target_ref})
    if digest != gov.digest:
        raise Failure("blocked", "untrusted-policy", f"a landing batch must be prepared under the trusted policy of {gov.authority}; the policy being prepared has digest {digest}, the trusted one {gov.digest}",
                      {"batch_digest": digest, "trusted_digest": gov.digest})
    staged = open_stage(c, row["id"])
    if staged is None:
        raise Failure("blocked", "not-staged", f"managed lane {row['name']!r} has no open stage; mark it ready and stage it with starlings lanes stage first", {"lane": row["name"]})
    reasons, _, _ = landing_reasons(c, gov.authority, row["name"], staged["tip"], staged["target_head"], gov.digest)
    if reasons:
        raise Failure("stale", "stale-source", "; ".join(reasons) + "; nothing was written", {"lane": row["name"], "stage": _stage_view(staged)})
    target_head = _target_head(gov)
    if target_head != staged["target_head"]:
        raise Failure("stale", "target-moved", f"{gov.target_ref} moved to {target_head} since lane {row['name']!r} was staged against {staged['target_head']}; "
                      "refresh the lane with starlings lanes refresh and land the refreshed stage",
                      {"lane": row["name"], "stage": _stage_view(staged), "target_head": target_head})
    return {"lane": row["name"], "lane_id": row["id"], "stage_id": staged["id"], "tip": staged["tip"],
            "target_head": staged["target_head"], "target_ref": gov.target_ref, "lane_ref": lane_ref(row["name"])}


def landing_reasons(c, authority, lane, tip, target_head, digest):
    """Why a landing batch can no longer land ``tip`` of ``lane`` on ``target_head`` (empty when it still can).

    Returns ``(reasons, verify, found)``: ``verify`` holds the ``(ref,
    value)`` lines the landing ref transaction must check (the authority lane
    ref at the staged tip) and ``found`` the observed sources. Callers run it
    under the integration target's lease, which a refresh of the stage needs
    too, so the stage cannot be replaced while it is held.
    """
    from .verifier import current_trust

    reasons, verify, found = [], [], {}
    trusted = current_trust(c, str(authority))
    if trusted is None or trusted["digest"] != digest:
        reasons.append(f"the trusted policy of {authority} is no longer the policy {digest} the landing batch was prepared under")
    row = c.execute("SELECT * FROM lane_identities WHERE authority = ? AND name = ?", (str(authority), lane)).fetchone()
    if row is None:
        reasons.append(f"managed lane {lane!r} is unknown to {authority}")
        return reasons, verify, found
    staged = open_stage(c, row["id"])
    found[f"stage:{lane}"] = staged["id"] if staged is not None else None
    if staged is None or staged["tip"] != tip or staged["target_head"] != target_head:
        reasons.append(f"managed lane {lane!r} has no open stage of tip {tip} against target head {target_head}")
    park = open_park(c, row["id"])
    if park is not None:
        reasons.append(f"managed lane {lane!r} is parked ({park['reason']})")
    recorded = current_tip(c, row["id"])
    if recorded is None or recorded["tip"] != tip:
        reasons.append(f"managed lane {lane!r} recorded tip is {recorded['tip'] if recorded else None}, not the staged tip {tip}")
    ref = lane_ref(lane)
    observed = gitops.ref_value(Path(authority), ref)
    found[ref] = observed
    verify.append((ref, tip))
    if observed != tip:
        reasons.append(f"{ref} in the authority is {observed}, not the staged tip {tip}")
    return reasons, verify, found


def landing_authors(ctx, b, lane, tip):
    """The author principals of the work a landing batch adds, for an approval-only gate.

    The rule is the group candidate's (``stage_groups.group_authors``): every
    commit the lane adds over the batch base must be covered by a recorded
    author or be a merge the authority made; otherwise the candidate is
    unattributed and refused.
    """
    from . import stage_groups

    row = ctx.store.connection.execute("SELECT id FROM lane_identities WHERE authority = ? AND name = ?", (b["authority"], lane)).fetchone()
    if row is None:
        raise Failure("blocked", "attribution-required", f"managed lane {lane!r} of landing batch {b['name']!r} is unknown")
    value = {"members": [{"laneId": row["id"], "tip": tip}], "target_head": b["base"]}
    authors, unattributed = stage_groups.group_authors(ctx.store, Path(b["authority"]), value)
    if unattributed or not authors:
        raise Failure("blocked", "attribution-required", f"the work managed lane {lane!r} adds over {b['base']} is not fully covered by recorded authors")
    return tuple(sorted({item["principalId"] for item in authors}))


def end_landed_stage(tx, b, lane, tip, now):
    """End the open stage a landing batch landed as ``landed``, inside the caller's landing transaction."""
    tx.execute(
        "UPDATE lane_stages SET ended = ?, end_reason = 'landed' WHERE ended IS NULL AND tip = ? AND target_head = ? "
        "AND lane_id = (SELECT id FROM lane_identities WHERE authority = ? AND name = ?)",
        (now, tip, b["base"], b["authority"], lane),
    )
