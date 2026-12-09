"""Named atomic stage groups and their combined candidates.

The staging authority (role ``staging``) names a group of two or more lanes of
one authority that must be staged together. A lane belongs to at most one open
group. A group's candidate is one combined commit built in the authority
repository from the exact current tip of every member, in member order, on top
of the exact target head: each member tip is merged in turn, and the result is
recorded as one commit whose first parent is the target head and whose other
parents are the member tips. The candidate row binds the target ref and head,
the ordered member tips and the combined commit; it is immutable and its ID is
a digest of those inputs, so rebuilding from identical inputs returns the same
candidate and any moved input makes a new one.

A group review binds the combined candidate (and so its exact target head
and member tips), the reviewer principal and every author principal of the
work the group adds. A moved target or member tip, or an author recorded
after the review, invalidates it: the candidate is rebuilt and reviewed
again.

A candidate is current only while the target head and every member tip are
unchanged and no newer candidate exists for the group; ``candidate_status``
says which input moved. Nothing here moves a ref: staging the combined
candidate is the all-or-nothing journalled step in ``group_publish``.
"""

from __future__ import annotations

import hashlib
import json
import secrets

from . import audit, gitops, principals, review_binding

STAGE_METHOD = "candidate.stage"
STAGE_AUTHORITY = "staging"
REVIEW_METHOD = "review.record"
REVIEW_AUTHORITY = "reviewer"
VERDICTS = ("pass", "fail", "request_changes")
MAX_MEMBERS = 16


class GroupError(ValueError):
    """A refused group operation; ``code`` is a stable API error code and ``reason`` a stable detail code."""

    def __init__(self, code, message, reason=None, data=None):
        super().__init__(message)
        self.code = code
        self.reason = reason
        self.data = data or {}


def _nonempty(value, limit=256):
    return type(value) is str and bool(value.strip()) and len(value) <= limit and not any(ord(c) < 32 or ord(c) == 127 for c in value)


def _digest(value):
    return "sha256:" + hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")).hexdigest()


def _audit(store, connection, context, outcome, *, allowed=True, method=STAGE_METHOD, authority=STAGE_AUTHORITY, **fields):
    record = principals.audit_context(context, method, context.principal_id, authority, allowed)
    return audit.append(store, record, "lane-stage-group", connection=connection, outcome=outcome,
                        **{key: value for key, value in fields.items() if value is not None})


def _refuse(store, context, error, *, allowed=True, **fields):
    with store.transaction() as connection:
        _audit(store, connection, context, "denied", allowed=allowed, reason=f"{error.reason or error.code}: {error}"[:512], **fields)
    raise error


def _require_staging(store, context, action, **fields):
    if STAGE_AUTHORITY not in context.roles:
        _refuse(store, context, GroupError("policy_denied", f"{action} requires the staging role"), allowed=False, **fields)


def group(store, group_id):
    """The group row with its ordered member lane IDs, or None."""
    row = store.connection.execute("SELECT * FROM lane_stage_groups WHERE id = ?", (group_id,)).fetchone()
    if row is None:
        return None
    members = [item["lane_id"] for item in store.connection.execute(
        "SELECT lane_id FROM lane_stage_group_members WHERE group_id = ? ORDER BY position", (group_id,))]
    return {**dict(row), "lanes": members}


def open_group_of(store, lane_id):
    """The ID of the open group ``lane_id`` belongs to, or None."""
    row = store.connection.execute(
        "SELECT g.id FROM lane_stage_groups g JOIN lane_stage_group_members m ON m.group_id = g.id "
        "WHERE m.lane_id = ? AND g.closed IS NULL", (lane_id,)).fetchone()
    return None if row is None else row["id"]


def create_group(store, context, *, authority, name, lanes):
    """Name an atomic stage group of ``lanes`` (ordered) under ``authority``.

    Requires the staging role. The lanes must be two to sixteen distinct lanes
    of that authority, none already in an open group. An identical request for
    an existing open group returns it; any other reuse of the name is refused.
    """
    fields = {"name": name if _nonempty(name) else None}
    _require_staging(store, context, "naming an atomic stage group", **fields)
    if not _nonempty(authority, 4096) or not _nonempty(name, 128):
        raise GroupError("invalid_request", "authority and name must be nonempty strings without control characters")
    if type(lanes) not in (list, tuple) or not 2 <= len(lanes) <= MAX_MEMBERS or len(set(lanes)) != len(lanes) or not all(_nonempty(lane) for lane in lanes):
        raise GroupError("invalid_request", f"a group names 2 to {MAX_MEMBERS} distinct lanes")
    lanes = list(lanes)
    error = None
    with store.transaction() as connection:
        existing = connection.execute("SELECT id, closed FROM lane_stage_groups WHERE authority = ? AND name = ?", (authority, name)).fetchone()
        if existing is not None:
            current = group(store, existing["id"])
            if existing["closed"] is None and current["lanes"] == lanes:
                return current
            error = GroupError("idempotency_conflict", f"group name {name!r} is already used by another group under this authority", "name-taken")
        else:
            known = {row["id"]: row["authority"] for row in connection.execute(
                f"SELECT id, authority FROM lane_identities WHERE id IN ({', '.join('?' for _ in lanes)})", lanes)}
            missing = [lane for lane in lanes if known.get(lane) != authority]
            busy = [(lane, open_group_of(store, lane)) for lane in lanes]
            busy = [(lane, other) for lane, other in busy if other is not None]
            if missing:
                error = GroupError("invalid_request", f"lanes {', '.join(missing)} are not lanes of this authority", "unknown-lane")
            elif busy:
                error = GroupError("invalid_request", f"lane {busy[0][0]} is already in open group {busy[0][1]}; a lane is in at most one open group", "lane-in-open-group")
            else:
                group_id = "grp_" + secrets.token_hex(16)
                _audit(store, connection, context, "created", groupId=group_id, name=name, lanes=lanes)
                connection.execute("INSERT INTO lane_stage_groups(id, authority, name, created_by, created, closed) VALUES (?, ?, ?, ?, ?, NULL)",
                                   (group_id, authority, name, context.principal_id, store.clock()))
                connection.executemany("INSERT INTO lane_stage_group_members(group_id, lane_id, position) VALUES (?, ?, ?)",
                                       [(group_id, lane, position) for position, lane in enumerate(lanes)])
                return group(store, group_id)
    _refuse(store, context, error, name=name, lanes=lanes)


def close_group(store, context, group_id):
    """Close an open group (staging role); its rows, candidates and reviews are kept."""
    _require_staging(store, context, "closing an atomic stage group", groupId=group_id if _nonempty(group_id) else None)
    with store.transaction() as connection:
        row = connection.execute("SELECT closed FROM lane_stage_groups WHERE id = ?", (group_id,)).fetchone()
        if row is not None and row["closed"] is None:
            _audit(store, connection, context, "closed", groupId=group_id)
            connection.execute("UPDATE lane_stage_groups SET closed = ? WHERE id = ?", (store.clock(), group_id))
            return group(store, group_id)
    _refuse(store, context, GroupError("invalid_request", "no open group has this ID", "unknown-group"), groupId=group_id)


def current_tip(store, lane_id):
    row = store.connection.execute("SELECT tip FROM lane_tips WHERE lane_id = ? ORDER BY seq DESC LIMIT 1", (lane_id,)).fetchone()
    return None if row is None else row["tip"]


def _candidate(row):
    if row is None:
        return None
    value = dict(row)
    value["members"] = json.loads(value.pop("members_json"))
    return value


def candidate(store, candidate_id):
    return _candidate(store.connection.execute("SELECT * FROM lane_group_candidates WHERE id = ?", (candidate_id,)).fetchone())


def latest_candidate(store, group_id):
    return _candidate(store.connection.execute(
        "SELECT * FROM lane_group_candidates WHERE group_id = ? ORDER BY created DESC, rowid DESC LIMIT 1", (group_id,)).fetchone())


def _member_tips(store, lanes):
    return [{"laneId": lane, "tip": current_tip(store, lane)} for lane in lanes]


def build_candidate(store, context, repository, group_id, target_ref):
    """Build (or return) the combined candidate of an open group on ``target_ref`` in ``repository``.

    Requires the staging role. ``repository`` must be the group's authority.
    Each member's current recorded tip must exist in the repository and must
    not already be contained in the target. Member tips are merged in member
    order; a conflict refuses the build as ``parked_conflict`` with reason
    ``member-conflict`` and the lane and paths named. The combined commit's
    first parent is the target head and its other parents the member tips.
    """
    fields = {"groupId": group_id if _nonempty(group_id) else None, "targetRef": target_ref if _nonempty(target_ref) else None}
    _require_staging(store, context, "building a group candidate", **fields)
    current = group(store, group_id) if _nonempty(group_id) else None
    if current is None or current["closed"] is not None:
        _refuse(store, context, GroupError("invalid_request", "no open group has this ID", "unknown-group"), **fields)
    if str(repository) != current["authority"]:
        _refuse(store, context, GroupError("invalid_request", "the repository is not this group's authority", "wrong-authority"), **fields)
    if not _nonempty(target_ref) or not target_ref.startswith("refs/heads/"):
        _refuse(store, context, GroupError("invalid_request", "the target must be a fully qualified branch ref", "invalid-target"), **fields)
    target_head = gitops.resolve(repository, target_ref)
    if target_head is None:
        _refuse(store, context, GroupError("invalid_request", f"the authority has no {target_ref}", "missing-target"), **fields)
    members = _member_tips(store, current["lanes"])
    for member in members:
        if member["tip"] is None:
            _refuse(store, context, GroupError("invalid_request", f"lane {member['laneId']} has no recorded tip", "member-without-tip"), **fields)
        if gitops.resolve(repository, member["tip"]) != member["tip"]:
            _refuse(store, context, GroupError("invalid_request", f"lane {member['laneId']} tip {member['tip']} is not a commit in the authority", "member-tip-missing"), **fields)
        if gitops.is_ancestor(repository, member["tip"], target_head):
            _refuse(store, context, GroupError("invalid_request", f"lane {member['laneId']} tip {member['tip']} is already in {target_ref}; remove it from the group", "member-integrated"), **fields)
    inputs = {"groupId": group_id, "targetRef": target_ref, "targetHead": target_head, "members": members}
    inputs_digest = _digest(inputs)
    existing = _candidate(store.connection.execute("SELECT * FROM lane_group_candidates WHERE inputs_digest = ?", (inputs_digest,)).fetchone())
    if existing is not None:
        return existing
    date = int(store.clock())
    step = target_head
    tree = None
    for member in members:
        tree, conflicts = gitops.merge(repository, step, member["tip"])
        if conflicts:
            _refuse(store, context, GroupError(
                "parked_conflict", f"lane {member['laneId']} conflicts with the earlier members on {target_ref} in {', '.join(conflicts[:8])}",
                "member-conflict", {"laneId": member["laneId"], "paths": conflicts[:64]}), **fields)
        step = gitops.commit_tree(repository, tree, (step, member["tip"]), "starlings: group merge step", date)
    message = f"starlings: stage group {current['name']}\n\n" + "\n".join(f"lane {item['laneId']} {item['tip']}" for item in members) + "\n"
    commit = gitops.commit_tree(repository, tree, (target_head, *(item["tip"] for item in members)), message, date)
    candidate_id = "gcand:" + inputs_digest.split(":", 1)[1]
    with store.transaction() as connection:
        raced = connection.execute("SELECT * FROM lane_group_candidates WHERE inputs_digest = ?", (inputs_digest,)).fetchone()
        if raced is not None:
            return _candidate(raced)
        event = _audit(store, connection, context, "built", groupId=group_id, candidateId=candidate_id, commit=commit,
                       targetRef=target_ref, targetHead=target_head, lanes=[item["laneId"] for item in members])
        connection.execute(
            "INSERT INTO lane_group_candidates(id, group_id, target_ref, target_head, members_json, inputs_digest, commit_id, tree, built_by, audit_ref, created) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (candidate_id, group_id, target_ref, target_head, json.dumps(members, sort_keys=True), inputs_digest, commit,
             tree, context.principal_id, event["id"], store.clock()),
        )
    return candidate(store, candidate_id)


def candidate_status(store, repository, candidate_id):
    """Whether a group candidate is still current, and if not which input moved.

    Reasons carry the stable codes ``unknown-candidate``, ``group-closed``,
    ``superseded`` (a newer candidate exists), ``target-moved`` and
    ``member-moved`` with the expected and observed values. A stale candidate
    must be rebuilt and its rebuilt result reviewed again.
    """
    value = candidate(store, candidate_id)
    if value is None:
        return {"current": False, "reasons": [{"code": "unknown-candidate", "candidateId": candidate_id}]}
    reasons = []
    current = group(store, value["group_id"])
    if current["closed"] is not None:
        reasons.append({"code": "group-closed", "groupId": value["group_id"]})
    latest = latest_candidate(store, value["group_id"])
    if latest["id"] != value["id"]:
        reasons.append({"code": "superseded", "candidateId": latest["id"]})
    observed = gitops.resolve(repository, value["target_ref"])
    if observed != value["target_head"]:
        reasons.append({"code": "target-moved", "targetRef": value["target_ref"], "expected": value["target_head"], "observed": observed})
    for member in value["members"]:
        tip = current_tip(store, member["laneId"])
        if tip != member["tip"]:
            reasons.append({"code": "member-moved", "laneId": member["laneId"], "expected": member["tip"], "observed": tip})
    return {"current": not reasons, "reasons": reasons, "candidate": value}


def group_authors(store, repository, value):
    """Every author principal of the work a candidate adds, per member lane.

    An author attribution on a member lane counts when its head is contained
    in the member tip and not in the target head, or when its head is not in
    the authority at all (it cannot be shown to be outside the candidate).
    Every commit a member adds (in the member tip, not in the target head)
    must be contained in an attributed head of that lane; a commit above the
    last attributed head could be by an unrecorded author, so its member is
    unattributed. The one exception is a merge the authority itself made
    (``system_merges``): it adds no authored content, so it needs no author.
    Returns ``(authors, unattributed)``: author identity records with their
    lane, task and head, and the member lanes with work not covered by a
    recorded author.
    """
    authors, unattributed = [], []
    for member in value["members"]:
        rows = store.connection.execute(
            "SELECT DISTINCT task, head, principal_id, session_id, harness FROM lane_attributions "
            "WHERE lane_id = ? AND kind = 'author' ORDER BY task, head, principal_id", (member["laneId"],)).fetchall()
        found, covering = [], []
        for row in rows:
            present = gitops.resolve(repository, row["head"]) == row["head"]
            if present and (not gitops.is_ancestor(repository, row["head"], member["tip"])
                            or gitops.is_ancestor(repository, row["head"], value["target_head"])):
                continue
            if present:
                covering.append(row["head"])
            found.append({"principalId": row["principal_id"], "sessionId": row["session_id"], "harness": row["harness"],
                          "laneId": member["laneId"], "task": row["task"], "head": row["head"]})
        outside = gitops.commits_outside(repository, member["tip"], (value["target_head"], *sorted(set(covering))))
        if not found or set(outside) - system_merges(store, repository, member["laneId"], outside):
            unattributed.append(member["laneId"])
        authors.extend(found)
    return authors, unattributed


# Lane tip causes whose merge commits the managed-lane operations build
# themselves: assembly of a reviewed task head and a refresh from the target.
SYSTEM_MERGE_CAUSES = ("assemble", "refresh")


def system_merges(store, repository, lane_id, outside):
    """The commits of ``outside`` that are merges the authority made, so they need no author.

    ``outside`` is the commits a member adds that no attributed head
    contains, in any order. A commit counts only when all of these hold: it
    is a recorded tip of the lane with cause ``assemble`` or ``refresh`` (the
    managed-lane operations wrote it); it has exactly two parents, each
    either covered (not in ``outside``) or itself such a merge; and its tree
    is exactly the clean merge of those parents, so it carries no content
    beyond what the covered parents bring. Anything else stays unattributed.
    The decision does not depend on the order of ``outside``: a merge whose
    parent is a merge accepted later is examined again until nothing changes.
    """
    if not outside:
        return set()
    placeholders = ",".join("?" for _ in outside)
    recorded = {row["tip"] for row in store.connection.execute(
        f"SELECT tip FROM lane_tips WHERE lane_id = ? AND cause IN (?, ?) AND tip IN ({placeholders})", (lane_id, *SYSTEM_MERGE_CAUSES, *outside))}
    pending, accepted = set(outside), set()
    clean = {}
    candidates = [commit for commit in outside if commit in recorded]
    changed = True
    while changed:
        changed = False
        for commit in candidates:
            if commit in accepted:
                continue
            parents = gitops.parents_of(repository, commit)
            if len(parents) != 2 or any(parent in pending and parent not in accepted for parent in parents):
                continue
            if commit not in clean:
                tree, conflicts = gitops.merge(repository, *parents)
                clean[commit] = not conflicts and tree == gitops.tree_of(repository, commit)
            if clean[commit]:
                accepted.add(commit)
                changed = True
    return accepted


def _review_audit(store, connection, context, actor, value, outcome, **fields):
    record = principals.audit_context(context, REVIEW_METHOD, actor.principal_id, REVIEW_AUTHORITY, True)
    return audit.append(store, record, "lane-group-review", connection=connection, groupId=value["group_id"],
                        candidateId=value["id"], sessionId=actor.session_id, harness=actor.harness, outcome=outcome,
                        **{key: item for key, item in fields.items() if item is not None})


def reviews(store, candidate_id):
    return [{**dict(row), "authors": json.loads(row["authors_json"])} for row in store.connection.execute(
        "SELECT * FROM lane_group_reviews WHERE candidate_id = ? ORDER BY recorded, rowid", (candidate_id,))]


def _review_policy(ctx, repository):
    try:
        return review_binding.trusted_review_policy(ctx, repository)
    except principals.PrincipalError as exc:
        raise GroupError(exc.code, str(exc), "untrusted-policy") from exc


def record_group_review(ctx, context, actor, *, repository, candidate_id, verdict):
    """Record ``actor``'s verdict on a current group candidate, bound to every author principal.

    ``actor`` is a live session principal or the account context and must
    hold the reviewer role. The candidate must be current. Every commit each
    member lane adds must be covered by a recorded author. The reviewer must
    meet the ``staging`` independence level of the policy the authority
    trusts now against every author (``review_binding.independence_refusal``);
    a refusal is audited and nothing else is written.

    The independence check runs before the insert transaction, so an author
    recorded in between is not seen here; ``group_review_decision`` compares
    the bound author set with the current one, so such a review never counts.
    """
    store = ctx.store
    if verdict not in VERDICTS:
        raise GroupError("invalid_request", f"verdict must be one of {', '.join(VERDICTS)}")
    level, humans = _review_policy(ctx, repository).requirement("staging")
    independence = level
    try:
        reviewer = principals.actor_identity(store, context, actor)
    except principals.PrincipalError as exc:
        raise GroupError(exc.code, str(exc)) from exc
    if REVIEW_AUTHORITY not in reviewer.roles:
        raise GroupError("policy_denied", "recording a group review requires the reviewer role")
    status = candidate_status(store, repository, candidate_id)
    if "candidate" not in status:
        raise GroupError("invalid_request", "unknown group candidate", "unknown-candidate")
    value = status["candidate"]
    refusal = None
    bound = []
    if not status["current"]:
        refusal = ("stale_candidate", "candidate-stale", "the group candidate is stale; rebuild it and review the rebuilt candidate", status["reasons"])
    else:
        authors, unattributed = group_authors(store, repository, value)
        bound = review_binding.bound_authors(authors)
        if unattributed:
            refusal = ("policy_denied", "unattributed-member", f"member lanes {', '.join(unattributed)} add work with no recorded author", None)
        else:
            independent = review_binding.independence_refusal(reviewer, bound, level, humans)
            if independent is not None:
                refusal = ("policy_denied", independent[0], independent[1], None)
    with store.transaction() as connection:
        if refusal is not None:
            _review_audit(store, connection, context, reviewer, value, "denied", verdict=verdict, independence=independence,
                          reason=f"{refusal[1]}: {refusal[2]}"[:512])
        elif connection.execute("SELECT 1 FROM lane_group_reviews WHERE candidate_id = ? AND principal_id = ?",
                                (candidate_id, reviewer.principal_id)).fetchone() is not None:
            refusal = ("idempotency_conflict", "already-reviewed", "this principal already reviewed this group candidate", None)
        else:
            event = _review_audit(store, connection, context, reviewer, value, "recorded", verdict=verdict, independence=independence,
                                  authors=[author["principalId"] for author in bound])
            review_id = "grev_" + secrets.token_hex(16)
            connection.execute(
                "INSERT INTO lane_group_reviews(id, candidate_id, principal_id, session_id, harness, verdict, authors_json, independence, audit_ref, recorded) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (review_id, candidate_id, reviewer.principal_id, reviewer.session_id, reviewer.harness, verdict,
                 json.dumps(bound, sort_keys=True), independence, event["id"], store.clock()),
            )
            return {**dict(connection.execute("SELECT * FROM lane_group_reviews WHERE id = ?", (review_id,)).fetchone()), "authors": bound}
    raise GroupError(refusal[0], refusal[2], refusal[1], {"reasons": refusal[3]} if refusal[3] else None)


def group_review_decision(ctx, repository, candidate_id):
    """Whether a group candidate has a valid review for staging now.

    Valid means: the candidate is current; no reviewer of it gave ``fail`` or
    ``request_changes``; and at least one ``pass`` review is bound to exactly
    the current author set by a reviewer who meets the ``staging`` level of
    the policy the authority trusts now against it. Reasons carry the
    stable codes ``candidate-stale`` (with the moved inputs),
    ``review-missing``, ``review-rejected``, ``authors-changed``,
    ``reviewer-not-independent`` and ``unattributed-member``. Any reason
    means: rebuild if stale, then review the exact current candidate again.
    """
    store = ctx.store
    level, humans = _review_policy(ctx, repository).requirement("staging")
    status = candidate_status(store, repository, candidate_id)
    if "candidate" not in status:
        return {"ok": False, "reasons": status["reasons"]}
    if not status["current"]:
        return {"ok": False, "reasons": [{"code": "candidate-stale", "inputs": status["reasons"]}]}
    authors, unattributed = group_authors(store, repository, status["candidate"])
    bound = review_binding.bound_authors(authors)
    if unattributed:
        return {"ok": False, "reasons": [{"code": "unattributed-member", "lanes": unattributed}]}
    reasons = []
    recorded = reviews(store, candidate_id)
    rejected = [row["principal_id"] for row in recorded if row["verdict"] != "pass"]
    if rejected:
        reasons.append({"code": "review-rejected", "reviewers": rejected})
    passed = [row for row in recorded if row["verdict"] == "pass"]
    current = [row for row in passed if row["authors"] == bound]
    valid = [row for row in current
             if review_binding.independence_refusal(review_binding.stored_reviewer(store, row), bound, level, humans) is None]
    if not valid and not rejected:
        stale = [row["principal_id"] for row in passed if row["authors"] != bound]
        dependent = [row["principal_id"] for row in current]
        reasons.append({"code": "authors-changed", "reviewers": stale} if stale
                       else {"code": "reviewer-not-independent", "reviewers": dependent} if dependent
                       else {"code": "review-missing"})
    return {"ok": not reasons, "reasons": reasons, "reviews": [row["id"] for row in valid], "authors": bound}
