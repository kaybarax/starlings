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

from pathlib import Path
import secrets

from . import gitops
from .batches import Failure, check_name, check_text, invalid
from .policy import lane_mode, managed_topology
from .store import RequestConflict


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
