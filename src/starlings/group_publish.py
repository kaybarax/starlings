"""All-or-nothing staging and publication of an atomic stage group.

Staging a group moves the integration target from the exact head the
combined candidate was built on to the candidate's commit in one local ``git
update-ref --stdin`` transaction, which can also verify the authority lane
refs of member lanes (``refs/starlings/@lanes/<name>``) at the member tips the
candidate was built from: the target moves only if every named lane ref still
holds its tip. Lane tips move only through the managed-lane tip writes
(``managed_lanes.write_tips``), so a group never moves one. Publishing a staged
group copies the target and every verified lane to the upstream in one atomic
push with a lease on every upstream ref: the target under its own name, each
lane as its published lane branch ``refs/heads/lanes/<name>``, so the
upstream also takes all of them or none. Each published lane branch is
recorded in the managed-lane publication records, which ``authority sync``
verifies, so a group publication is never mistaken for outside movement.

Both steps pass the same authority guards as the other writes to protected
targets. The stage holds the integration target's lease
(``target:<authority>:<ref>``, shared with ``stage``, ``promote`` and policy
trust), passes the release-window and staging-queue admission
(``batches.stage_write_admission``), refuses a parked target or one with an
ambiguous promotion, verifies an enrolled target's history before the write,
writes through the authority's protect hook, and records staged-candidate
provenance for the combined commit, so a later provenance check explains the
new head. The publication holds every target lease
(``upstream.target_leases``), takes its upstream only from the trusted
policy, and runs only when the trusted policy opts in to managed lanes with
a mirror authority. Only ``promote`` writes the release branch: a group
writes the integration target and publishes its members' own lane branches,
nothing else, and every ref only fast-forwards. Only ``promote`` advances a
gated target either: when the trusted policy's staging gate is protected (a
scope other than ``none``, or required approvals, the rule ``stage`` applies),
both steps refuse with ``gated-target`` and write nothing. A stage that closes
``applied`` also ends, as ``landed``, every open single-lane stage whose tip
the new target contains.

Both steps follow the promotion and upstream journal discipline. Intent is
committed to ``lane_group_publications`` before the write; the outcome is
recorded after it from a read-back of the refs, not from the command's exit
status alone, with the exact per-ref values and, for a push, Git's per-ref
porcelain report. A process that dies between intent and outcome leaves the
intent open, which blocks another attempt for the same candidate until
``reconcile`` reads the refs back. The read-back is decisive when every ref
holds its new value (``applied``) or every ref holds its expected old value
(``not-applied``); a push that Git rejected as a whole is ``not-applied``
whatever else moved the upstream refs. Anything else, or a remote that cannot
be read, is ``ambiguous`` and stays blocking until ``reconcile`` can decide
it or a coordinator records an operator ``resolve`` with a review.
"""

from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import re
import secrets

from . import enforcement, gitops, managed_lanes, promotion, provenance, release_windows, stage_groups, upstream
from .batches import Failure, _guard_staging_provenance, default_owner, stage_write_admission
from .contracts import Assembly, Candidate, name as contract_name
from .policy import effective_targets, gate_required, lane_mode, managed_topology
from .stage_groups import GroupError
from .store import LeaseHeld, LeaseLost
from .verifier import current_trust, trusted_policy

PUBLISH_AUTHORITY = "coordinator"
PUBLISH_METHOD = "authority.publish"
RECOVERY_METHOD = "recovery.reconcile"
_REF = re.compile(r"refs/[A-Za-z0-9._/@-]+")
_OID = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")


def _lane_name(ref):
    """The lane name of an authority lane ref (``managed_lanes.lane_ref``), or None for any other ref."""
    return ref[len(managed_lanes.LANE_REF_PREFIX):] if ref.startswith(managed_lanes.LANE_REF_PREFIX) else None


def _remote_name(ref):
    """The upstream name of a staged ref: a lane ref publishes as its lane branch, the target as itself."""
    name = _lane_name(ref)
    return ref if name is None else "refs/heads/" + managed_lanes.lane_branch(name)


def _publication(row):
    if row is None:
        return None
    value = dict(row)
    value["updates"] = json.loads(value.pop("updates_json"))
    value["outcome"] = None if value["outcome_json"] is None else json.loads(value["outcome_json"])
    del value["outcome_json"]
    return value


def publication(store, publication_id):
    return _publication(store.connection.execute("SELECT * FROM lane_group_publications WHERE id = ?", (publication_id,)).fetchone())


def publications(store, candidate_id, kind=None):
    rows = store.connection.execute(
        "SELECT * FROM lane_group_publications WHERE candidate_id = ? AND (? IS NULL OR kind = ?) ORDER BY created, rowid",
        (candidate_id, kind, kind)).fetchall()
    return [_publication(row) for row in rows]


def _audit(store, connection, context, value, outcome, *, method=stage_groups.STAGE_METHOD, authority=stage_groups.STAGE_AUTHORITY, allowed=True, **fields):
    return stage_groups._audit(store, connection, context, outcome, allowed=allowed, method=method, authority=authority,
                               groupId=value["group_id"], candidateId=value["id"], **fields)


def _refuse(store, context, value, error, **kwargs):
    with store.transaction() as connection:
        _audit(store, connection, context, value, "denied", reason=f"{error.reason or error.code}: {error}"[:512], **kwargs)
    raise error


def _kind_audit(kind):
    return {"method": PUBLISH_METHOD, "authority": PUBLISH_AUTHORITY} if kind == "publish" else {}


def _validate_updates(updates):
    seen = set()
    for update in updates:
        if (type(update) not in (tuple, list) or len(update) != 3 or type(update[0]) is not str or not _REF.fullmatch(update[0])
                or type(update[1]) is not str or not _OID.fullmatch(update[1])
                or (update[2] is not None and (type(update[2]) is not str or not _OID.fullmatch(update[2])))
                or update[0] in seen):
            raise GroupError("invalid_request", "each extra update is a distinct (ref, new, expected old or None) with full object IDs")
        seen.add(update[0])


def _read_name(item):
    """The name a journal item is read back under: its upstream name for a publication, else its ref."""
    return item.get("remote", item["ref"])


def _classify(updates, observed):
    """``applied``, ``not-applied`` or ``ambiguous`` from a read-back of every ref the write moves.

    A verified ref (new equal to old) is not evidence either way: an atomic
    transaction or push that moved its other refs verified it, and one that
    did not move them wrote nothing.
    """
    if observed is None:
        return "ambiguous"
    moving = [item for item in updates if item["new"] != item["old"]] or updates
    if all(observed.get(_read_name(item)) == item["new"] for item in moving):
        return "applied"
    if all(observed.get(_read_name(item)) == item["old"] for item in moving):
        return "not-applied"
    return "ambiguous"


def _pending_in(connection, candidate_id, kind):
    row = connection.execute(
        "SELECT id FROM lane_group_publications WHERE candidate_id = ? AND kind = ? AND state IN ('intent', 'ambiguous')",
        (candidate_id, kind)).fetchone()
    return None if row is None else row["id"]


def _pending_error(kind, pending):
    if kind == "publish":
        return GroupError("ambiguous_publication", f"an earlier publication of this candidate ({pending}) has no decisive outcome; reconcile or resolve it first",
                          "publication-pending", {"publicationId": pending})
    return GroupError("parked_conflict", f"an earlier stage of this candidate ({pending}) has no recorded outcome; reconcile it first",
                      "publication-pending", {"publicationId": pending})


def _open(store, context, value, kind, destination, updates, lease_check=None, **journal):
    """Commit the intent row, re-checking inside the same transaction that nothing else is open for this candidate.

    ``journal`` adds fields to the intent's audit event in the same
    transaction (a stage journals the review IDs and policy digest that
    authorized it, so recovery records the same provenance).
    """
    publication_id = "gpub_" + secrets.token_hex(16)
    pending = None
    with store.transaction() as connection:
        if lease_check is not None:
            lease_check(connection)
        pending = _pending_in(connection, value["id"], kind)
        if pending is None:
            _audit(store, connection, context, value, "intent", publicationId=publication_id, kind=kind, state="intent", **journal, **_kind_audit(kind))
            connection.execute(
                "INSERT INTO lane_group_publications(id, candidate_id, kind, destination, updates_json, state, outcome_json, created, updated) "
                "VALUES (?, ?, ?, ?, ?, 'intent', NULL, ?, ?)",
                (publication_id, value["id"], kind, destination, json.dumps(updates, sort_keys=True), store.clock(), store.clock()),
            )
    if pending is not None:
        _refuse(store, context, value, _pending_error(kind, pending), **_kind_audit(kind))
    return publication_id


def _close(store, context, value, publication_id, state, outcome, *, method=None, reason=None, also=None):
    with store.transaction() as connection:
        row = connection.execute("SELECT kind FROM lane_group_publications WHERE id = ?", (publication_id,)).fetchone()
        fields = _kind_audit(row["kind"])
        if method is not None:
            fields = {"method": method, "authority": PUBLISH_AUTHORITY}
        _audit(store, connection, context, value, state, publicationId=publication_id, kind=row["kind"], state=state, reason=reason, **fields)
        if also is not None:
            also(connection)
        connection.execute("UPDATE lane_group_publications SET state = ?, outcome_json = ?, updated = ? WHERE id = ?",
                           (state, json.dumps(outcome, sort_keys=True), store.clock(), publication_id))
    return publication(store, publication_id)


def _local_refs(repository, refs):
    return {ref: gitops.ref_value(repository, ref) for ref in refs}


def _governing(ctx, context, value, *, publish, audit_kwargs):
    """The trusted policy of the group's authority, refused unless it opts in to what the step needs.

    Returns ``(digest, policy)``. Both steps need managed-lane mode (``[lanes]``
    ``mode = "managed"``) with the staging and release pair topology and the
    candidate built on its integration (staging) branch; publication also
    needs a mirror authority, whose upstream it uses.
    """
    store = ctx.store
    authority = stage_groups.group(store, value["group_id"])["authority"]
    trusted = current_trust(store.connection, authority)
    if trusted is None:
        _refuse(store, context, value, GroupError("policy_denied", f"authority {authority} trusts no policy; run starlings policy trust first", "untrusted-policy"), **audit_kwargs)
    try:
        policy = trusted_policy(ctx, trusted["digest"])
    except Failure as exc:
        _refuse(store, context, value, GroupError("policy_denied", exc.message, "untrusted-policy"), **audit_kwargs)
    if not lane_mode(policy).managed:
        _refuse(store, context, value, GroupError("unsupported", "the trusted policy does not opt in to managed-lane mode; atomic stage groups are a managed-lane operation", "not-managed-lanes"), **audit_kwargs)
    if managed_topology(policy) is not None:
        _refuse(store, context, value, GroupError("unsupported", "a managed trunk target is written only by release promotion; group staging needs the staging and release pair", "trunk-only"), **audit_kwargs)
    if value["target_ref"] != f"refs/heads/{policy['staging']}":
        _refuse(store, context, value, GroupError("invalid_request", f"the candidate targets {value['target_ref']}, not the integration branch refs/heads/{policy['staging']} of the trusted policy", "not-integration-target"), **audit_kwargs)
    if publish and policy["authority"]["mode"] != "mirror":
        _refuse(store, context, value, GroupError("unsupported", 'group publication needs a trusted managed-lane policy with [authority] mode = "mirror"; a local-bare authority has no upstream', "not-mirror"), **audit_kwargs)
    return trusted["digest"], policy


def _refuse_gated_target(store, context, value, policy, audit_kwargs, *, nothing):
    """Refuse a group write or publication of an integration target the trusted policy gates.

    The rule is the batch-lane ``stage``'s: a staging gate whose scope is not
    ``none``, or that requires approvals, is a protected gate, and only
    ``promote`` advances a gated target, after a complete recheck of a passed
    receipt. A group has no plan, receipt or promotion of its own, so it
    refuses, audited once, before any journal row or write. Fails closed: a
    gate that cannot be read counts as protected.
    """
    if not gate_required(policy, "staging"):
        return
    gates = policy.get("gates") if isinstance(policy, dict) else None
    gate = gates.get("staging") if isinstance(gates, dict) else None
    gate = gate if isinstance(gate, dict) else {}
    scope, approvals = gate.get("scope", "unreadable"), gate.get("approvals", 0)
    _refuse(store, context, value, GroupError(
        "policy_denied",
        f"the trusted policy gates {value['target_ref']}: staging gate scope is {scope} with {approvals} required approval(s); "
        f"only starlings promote advances a gated target, after a complete recheck of a passed receipt; {nothing}",
        "gated-target", {"target": value["target_ref"], "scope": scope, "approvals": approvals}), **audit_kwargs)


def _both(*callbacks):
    """One ``also`` callback for ``_close`` that runs each given callback in the same transaction, or None."""
    callbacks = [callback for callback in callbacks if callback is not None]
    if not callbacks:
        return None

    def run(connection):
        for callback in callbacks:
            callback(connection)
    return run


def _landed_stage_writer(ctx, value, outcome):
    """An ``also`` callback for a group stage closing ``applied`` that ends contained single-lane stages ``landed``.

    Every open single-lane stage (``lane_stages``) of the group's authority on
    the same target whose tip the candidate commit contains is ended
    ``landed`` in the transaction that records the group stage, so status
    never shows a lane ``staged`` whose work the target already holds. The
    ended stage IDs are recorded in the outcome as ``landedStages``.
    """
    store = ctx.store
    authority = stage_groups.group(store, value["group_id"])["authority"]
    rows = store.connection.execute(
        "SELECT s.id, s.tip FROM lane_stages s JOIN managed_lane_batches b ON b.name = s.batch "
        "WHERE b.authority = ? AND s.target_ref = ? AND s.ended IS NULL ORDER BY s.created, s.rowid",
        (authority, value["target_ref"])).fetchall()
    contained = [row["id"] for row in rows if gitops.is_ancestor(Path(authority), row["tip"], value["commit_id"])]
    if not contained:
        return None

    def record(connection):
        now = store.clock()
        ended = [stage_id for stage_id in contained if connection.execute(
            "UPDATE lane_stages SET ended = ?, end_reason = 'landed' WHERE id = ? AND ended IS NULL", (now, stage_id)).rowcount]
        if ended:
            outcome["landedStages"] = ended
    return record


def _lane_names(store, value):
    names = {}
    for member in value["members"]:
        row = store.connection.execute("SELECT name FROM lane_identities WHERE id = ?", (member["laneId"],)).fetchone()
        names[member["laneId"]] = None if row is None else row["name"]
    return names


def _check_extra_updates(store, repository, value, policy, extra_updates):
    """Allow only this group's own member lane refs, each verified at its member tip in the candidate.

    The one exception to the refusal of private ``refs/starlings/`` refs is a
    member's own authority lane ref (``managed_lanes.lane_ref``). A group never
    moves it: its expected old value must be its new value, the member tip,
    so the stage verifies it in the same transaction and its publication
    pushes that tip to the member's lane branch.
    """
    gated = {f"refs/heads/{branch}" for branch in effective_targets(policy)}
    allowed = {managed_lanes.lane_ref(name): member for member in value["members"]
               for name in [_lane_names(store, value)[member["laneId"]]] if name is not None}
    for ref, new, old in extra_updates:
        if ref == value["target_ref"]:
            raise GroupError("invalid_request", "the target ref is updated by the group itself", "target-in-extra-updates")
        member = allowed.get(ref)
        if member is None and (ref in gated or ref.startswith("refs/starlings/")):
            raise GroupError("policy_denied", f"{ref} is a gated or private ref; a group writes only its target and verifies only its members' lane refs, and only promote writes the release branch", "gated-ref", {"ref": ref})
        if member is None:
            raise GroupError("policy_denied", f"{ref} is not the authority lane ref of a member of this group", "ref-not-allowed", {"ref": ref})
        if new != member["tip"]:
            raise GroupError("invalid_request", f"{ref} may only be verified at its member's tip {member['tip']} in the candidate", "lane-ref-not-member-tip", {"ref": ref})
        if old != new:
            raise GroupError("policy_denied", f"{ref} moves only through managed-lane tip writes; a group verifies it at {new} and never moves it", "lane-ref-moves", {"ref": ref})


def _member_parks(store, value):
    """Member lanes with an open managed-lane park; a parked member is never staged or published."""
    return sorted(member["laneId"] for member in value["members"] if managed_lanes.open_park(store.connection, member["laneId"]) is not None)


def _unmet_prerequisites(ctx, authority, value):
    """Members whose recorded cross-lane prerequisites the group would not satisfy, with the reasons.

    Asks the store-backed adapter, never the caller: the authority's active
    dependency edges and observed task states, the other members staging
    with each member, and every member's tip in the candidate.
    """
    try:
        gov = managed_lanes.governing(ctx, authority)
    except Failure as exc:
        raise GroupError("policy_denied", exc.message, exc.code) from exc
    tips = {member["laneId"]: member["tip"] for member in value["members"]}
    blocked = {}
    for lane_id in sorted(tips):
        row = managed_lanes.load_lane(ctx.store.connection, gov.authority, lane_id)
        ok, reasons = managed_lanes.prerequisites_satisfied(ctx, gov, row, staging_with=frozenset(tips) - {lane_id}, candidate_tips=tips)
        if not ok:
            blocked[lane_id] = reasons
    return blocked


def _provenance_records(store, value, policy, review_ids):
    """The Candidate and Assembly contract records of a group candidate, for staged-candidate provenance."""
    repository = Path(stage_groups.group(store, value["group_id"])["authority"])
    names = _lane_names(store, value)
    for lane_id, lane_name in names.items():
        try:
            contract_name(lane_name, "lane")
        except ValueError as exc:
            raise GroupError("invalid_request", f"lane {lane_id} has no name usable in staged-candidate provenance", "lane-name-unsupported") from exc
    tips = tuple(member["tip"] for member in value["members"])
    candidate = Candidate(policy["project"], str(repository), value["target_ref"], value["target_head"],
                          (value["target_head"], *tips), gitops.tree_of(repository, value["commit_id"]), value["commit_id"])
    review = "group-review:" + ",".join(review_ids)
    batch = "group-" + hashlib.sha256(value["group_id"].encode("utf-8")).hexdigest()[:16]
    lanes = tuple(names[member["laneId"]] for member in value["members"])
    entries = tuple((names[member["laneId"]], names[member["laneId"]], member["tip"], review, ()) for member in value["members"])
    assembly = Assembly(candidate.id, batch, lanes, entries, ())
    return candidate.to_dict(), assembly.to_dict()


def _stage_journal(store, publication_id):
    """The review IDs and policy digest a stage intent journalled, from its intent audit event."""
    for row in store.connection.execute(
            "SELECT record FROM audit_events WHERE event = 'lane-stage-group' ORDER BY created, rowid"):
        record = json.loads(row["record"])
        if record.get("publicationId") == publication_id and record.get("state") == "intent":
            if type(record.get("reviews")) is not list or type(record.get("policyDigest")) is not str:
                break
            return record["reviews"], record["policyDigest"]
    raise GroupError("invalid_request", f"group stage {publication_id} has no journalled review and policy; its provenance cannot be recorded", "journal-incomplete")


def _provenance_writer(ctx, value, digest, review_ids, outcome):
    """An ``also`` callback for ``_close`` that records staged-candidate provenance for a stage closing ``applied``.

    Every path that records a stage ``applied`` (the stage itself,
    ``reconcile`` and ``resolve``) uses it, with the review IDs and policy
    digest journalled at intent, so recovery leaves the same explained head
    as an uninterrupted stage.
    """
    store = ctx.store
    authority = stage_groups.group(store, value["group_id"])["authority"]
    try:
        policy = trusted_policy(ctx, digest)
    except Failure as exc:
        raise GroupError("policy_denied", exc.message, "untrusted-policy") from exc
    candidate_record, assembly_record = _provenance_records(store, value, policy, review_ids)

    def record_provenance(connection):
        record = provenance.record_staged_candidate(
            store, Path(authority), authority=authority, target_ref=value["target_ref"], base_head=value["target_head"],
            candidate_record=candidate_record, assembly_record=assembly_record, policy_digest=digest, connection=connection)
        outcome["provenance"] = record.id
    return record_provenance


def stage_group(ctx, context, candidate_id, *, extra_updates=(), owner=None, seconds=600,
                allow_unprotected=False, release_permit=None, hook=None):
    """Stage a reviewed, current group candidate in one local all-or-nothing ref transaction.

    This is the seam the staging flow calls for a group. ``ctx`` is the
    command context (store and state root) and ``context`` the caller's
    ``AuthorityContext``, which must hold the staging role. The group's
    authority must trust a managed-lane policy whose integration branch is
    the candidate's target. The candidate must be current and
    ``group_review_decision`` (under that trusted policy) must be ok. Under
    the target lease every member's recorded cross-lane prerequisites are
    revalidated from the authority's own dependency graph
    (``managed_lanes.prerequisites_satisfied``), with the other members as
    ``staging_with`` and a member task whose included head is in that
    member's tip in the candidate counted ``ready``; a member with an
    unsatisfied prerequisite is refused. ``extra_updates`` are further ``(ref, new, expected old
    or None)`` updates in the same transaction; each must be the authority
    lane ref of a member (``managed_lanes.lane_ref``) verified at that
    member's tip in the candidate (expected old equal to new), which the
    publication then pushes to the member's lane branch. A member lane with
    an open managed-lane park is refused. The write holds the target lease
    and passes the release-window, staging-queue, park and provenance checks
    and the authority's protect hook, like ``stage``. A retry of an applied
    stage with the same updates returns it; with different updates it is an
    ``idempotency_conflict``. ``hook(point, data)`` (default ``ctx.hook``) is
    called at ``group-before-write`` and ``group-after-write``. Returns the
    journal row; a failed transaction is recorded ``not-applied`` and raised
    as ``stale_candidate``.
    """
    store = ctx.store
    hook = hook or ctx.hook
    value = stage_groups.candidate(store, candidate_id)
    if value is None:
        raise GroupError("invalid_request", "unknown group candidate", "unknown-candidate")
    if stage_groups.STAGE_AUTHORITY not in context.roles:
        _refuse(store, context, value, GroupError("policy_denied", "staging a group requires the staging role"), allowed=False)
    authority = stage_groups.group(store, value["group_id"])["authority"]
    repository = Path(authority)
    target = value["target_ref"]
    digest, policy = _governing(ctx, context, value, publish=False, audit_kwargs={})
    _refuse_gated_target(store, context, value, policy, {}, nothing="nothing was written")
    extra_updates = tuple(tuple(item) for item in extra_updates)
    _validate_updates(extra_updates)
    try:
        _check_extra_updates(store, repository, value, policy, extra_updates)
    except GroupError as exc:
        _refuse(store, context, value, exc)
    updates = [{"ref": target, "new": value["commit_id"], "old": value["target_head"]}]
    updates += [{"ref": ref, "new": new, "old": old} for ref, new, old in extra_updates]
    done = [item for item in publications(store, candidate_id, "stage") if item["state"] == "applied"]
    if done:
        if done[-1]["updates"] != updates:
            _refuse(store, context, value, GroupError("idempotency_conflict", "this candidate was already staged with different ref updates", "different-updates",
                                                      {"publicationId": done[-1]["id"]}))
        return done[-1]
    pending = _pending_in(store.connection, candidate_id, "stage")
    if pending is not None:
        _refuse(store, context, value, _pending_error("stage", pending))
    parked = _member_parks(store, value)
    if parked:
        _refuse(store, context, value, GroupError("parked_conflict", f"member lanes {', '.join(parked)} are parked; resolve the park first", "member-parked", {"lanes": parked}))
    review = stage_groups.group_review_decision(ctx, repository, candidate_id)
    if not review["ok"]:
        stale = any(reason["code"] == "candidate-stale" for reason in review["reasons"])
        _refuse(store, context, value, GroupError("stale_candidate" if stale else "stale_review",
                                                  "the group candidate has no valid review for its current inputs",
                                                  "candidate-stale" if stale else "review-invalid", {"reasons": review["reasons"]}))
    review_ids = list(review["reviews"])
    # Build the provenance records now, so a candidate they cannot describe is refused before any write.
    _provenance_records(store, value, policy, review_ids)
    owner = owner or default_owner()
    try:
        lease = store.acquire(f"target:{authority}:{target}", owner, seconds,
                              admission_check=stage_write_admission(ctx, authority, target, owner, release_permit=release_permit))
    except LeaseHeld as exc:
        _refuse(store, context, value, GroupError("parked_conflict", f"{exc}; another stage, promotion or trust holds the target; retry", "lease-held"))
    except release_windows.WindowConflict as exc:
        _refuse(store, context, value, GroupError("parked_conflict", f"{target} is not writable now: {exc}", "release-window-active"))
    if release_permit is not None:
        lease["_release_permit"] = release_permit
    try:
        # Policy trust takes this lease: the policy checked above must still be the trusted one.
        current = current_trust(store.connection, authority)
        if current is None or current["digest"] != digest:
            _refuse(store, context, value, GroupError("stale_candidate", "the trusted policy changed while the stage waited for its lease; nothing was written; retry",
                                                      "policy-changed"))
        try:
            provenance.assert_unparked(store, authority, target)
            promotion.ensure_unparked(store.connection, authority, target)
            _guard_staging_provenance(ctx, repository, policy["staging"], gitops.resolve(repository, target))
            hooks = enforcement.hook_guard(store.connection, authority, allow_unprotected)
        except provenance.ProvenanceError as exc:
            _refuse(store, context, value, GroupError("parked_conflict", str(exc), exc.code))
        except Failure as exc:
            _refuse(store, context, value, GroupError("parked_conflict", exc.message, exc.code))
        blocked = _unmet_prerequisites(ctx, authority, value)
        if blocked:
            _refuse(store, context, value, GroupError("missing_dependency", f"members {', '.join(sorted(blocked))} have unsatisfied prerequisites",
                                                      "prerequisites-unsatisfied", {"lanes": blocked}))
        publication_id = _open(store, context, value, "stage", authority, updates, lambda connection: store.check(connection, lease),
                               reviews=review_ids, policyDigest=digest)
        hook("group-before-write", {"publicationId": publication_id, "updates": updates})
        with store.transaction() as connection:
            store.check(connection, lease)
        zero = gitops.zero(repository)
        # A lane ref is verified, never moved: it is a verify line of the same transaction.
        applied, detail = gitops.ref_transaction(repository, [(item["ref"], item["old"]) for item in updates if item["new"] == item["old"]],
                                                 [(item["ref"], item["new"], item["old"] or zero) for item in updates if item["new"] != item["old"]],
                                                 f"starlings: stage group candidate {candidate_id}", hooks=hooks)
        hook("group-after-write", {"publicationId": publication_id, "updates": updates})
        observed = _local_refs(repository, [item["ref"] for item in updates])
        state = _classify(updates, observed)
        outcome = {"transaction": "committed" if applied else "refused", "observed": observed}
        if not applied:
            outcome["detail"] = detail[-500:]
        also = _both(_provenance_writer(ctx, value, digest, review_ids, outcome), _landed_stage_writer(ctx, value, outcome)) if state == "applied" else None
        result = _close(store, context, value, publication_id, state, outcome, also=also)
    except LeaseLost as exc:
        raise GroupError("parked_conflict", f"{exc}; reconcile the group stage before retrying", "lease-lost") from exc
    finally:
        try:
            store.release(lease)
        except LeaseLost:
            pass
    if state != "applied":
        raise GroupError("stale_candidate" if state == "not-applied" else "ambiguous_publication",
                         f"the group stage was {state}; nothing further was written", state, {"publication": result})
    return result


def _rejected_whole(status, porcelain, updates):
    """Git reported the atomic push rejected for every ref, so it applied none of them."""
    return status not in (0, None) and all(porcelain.get(_read_name(item), {}).get("flag") == "!" for item in updates)


def _hold_lanes(ctx, authority, names, owner, seconds):
    """Take the managed-lane lease of every named lane, in lane ID order; ``(gov, rows, leases)`` keyed by lane name."""
    if not names:
        return None, {}, {}
    gov = managed_lanes.governing(ctx, authority)
    rows = {name: managed_lanes.load_lane(ctx.store.connection, gov.authority, name) for name in names}
    leases = {}
    try:
        for name in sorted(rows, key=lambda item: rows[item]["id"]):
            leases[name] = managed_lanes.lane_lease(ctx, gov, rows[name]["id"], owner, seconds)
    except Failure:
        managed_lanes._release(ctx, list(leases.values()))
        raise
    return gov, rows, leases


def _lane_publication_writer(ctx, rows, leases, updates, outcome):
    """An ``also`` callback for ``_close`` that records each published lane branch as a managed-lane publication.

    Runs under the lane leases, in the transaction that records the
    publication ``applied``, so ``authority sync`` finds the lane branch at
    the value the authority last published there.
    """
    if not rows:
        return None

    def record(connection):
        managed_lanes._check_leases(ctx, connection, list(leases.values()))
        recorded = []
        for item in updates:
            name = _lane_name(item["ref"])
            if name is None:
                continue
            row = rows[name]
            last = managed_lanes.last_publication(connection, row["id"])
            if last is None or last["tip"] != item["new"]:
                managed_lanes._record_publication(connection, row["id"], managed_lanes.lane_branch(name), item["new"], item["old"], ctx.store.clock())
                recorded.append(name)
        outcome["lanePublications"] = recorded
    return record


def _publishable_lane_tip(store, repository, row, staged_tip):
    """The lane's recorded tip if the staged tip may still be published to its lane branch, else None.

    The lane must be unparked, and the staged tip must be a tip the
    managed-lane operations recorded for this lane that the current recorded
    tip contains: a lane that advanced legitimately after the group stage
    still publishes exactly the staged tip, a fast-forward its later
    publication continues from. A lane whose record left the staged tip's
    history is not published.
    """
    connection = store.connection
    recorded = managed_lanes.current_tip(connection, row["id"])
    if managed_lanes.open_park(connection, row["id"]) is not None or recorded is None:
        return None
    if recorded["tip"] == staged_tip:
        return staged_tip
    known = connection.execute("SELECT 1 FROM lane_tips WHERE lane_id = ? AND tip = ? LIMIT 1", (row["id"], staged_tip)).fetchone()
    if known is None or not gitops.is_ancestor(repository, staged_tip, recorded["tip"]):
        return None
    return recorded["tip"]


def _published_beyond(store, repository, row, staged_tip, published, observed, recorded_tip):
    """Whether the lane branch already holds a later publication of the lane that contains the staged tip.

    True only when the upstream branch holds exactly the tip the authority
    last published there, that tip is one the managed-lane operations
    recorded for this lane, it contains the staged tip, and the lane's
    current recorded tip equals or contains it. Such a branch is verified,
    not pushed: pushing the staged tip would rewind it. A branch published
    beyond the lane's own history (for example after the lane was moved back)
    is not covered and is still refused as a non-fast-forward.
    """
    if published is None or observed != published or published == staged_tip:
        return False
    known = store.connection.execute("SELECT 1 FROM lane_tips WHERE lane_id = ? AND tip = ? LIMIT 1", (row["id"], published)).fetchone()
    return (known is not None and gitops.resolve(repository, published) == published
            and gitops.is_ancestor(repository, staged_tip, published)
            and gitops.is_ancestor(repository, published, recorded_tip))


def publish_group(ctx, context, candidate_id, *, owner=None, seconds=600, release_permit=None, hook=None):
    """Publish a locally staged group to the trusted upstream in one atomic push, all or nothing.

    Requires the coordinator role (``authority.publish``) and a trusted
    managed-lane policy with a mirror authority; the upstream is that
    policy's, never the caller's. The group must have an ``applied`` local
    stage whose new values the authority still holds, and the upstream must
    still hold that stage's expected old values (or already hold every new
    value, which is recorded as ``applied`` without a push). Every target
    lease is held across the read, the intent, the push and the read-back,
    and passes the release-window admission. Each member lane ref is
    published as its lane branch under that lane's lease: the lane must be
    unparked and its recorded tip must equal or contain the staged tip, which
    is what is pushed. A lane branch that already holds a later publication
    of the lane containing the staged tip (``publish_lanes`` ran after the
    group stage) is verified in the journal (new equal to old) and not
    pushed, and the target is published alone. Every target and lane lease is re-checked right before
    the intent and the push. Every ref must fast-forward from the upstream
    value to the staged value; the push then carries a lease on every exact
    upstream value. ``hook(point, data)`` (default ``ctx.hook``)
    is called at ``group-before-push`` and ``group-after-push``. The journal
    records Git's per-ref porcelain report and the per-ref read-back.
    """
    store = ctx.store
    hook = hook or ctx.hook
    value = stage_groups.candidate(store, candidate_id)
    if value is None:
        raise GroupError("invalid_request", "unknown group candidate", "unknown-candidate")
    audit_kwargs = _kind_audit("publish")
    if PUBLISH_AUTHORITY not in context.roles:
        _refuse(store, context, value, GroupError("policy_denied", "publishing a group requires the coordinator role"), allowed=False, **audit_kwargs)
    digest, policy = _governing(ctx, context, value, publish=True, audit_kwargs=audit_kwargs)
    _refuse_gated_target(store, context, value, policy, audit_kwargs, nothing="nothing was pushed")
    url = policy["authority"]["upstream"]
    authority = stage_groups.group(store, value["group_id"])["authority"]
    repository = Path(authority)
    staged = [item for item in publications(store, candidate_id, "stage") if item["state"] == "applied"]
    if not staged:
        _refuse(store, context, value, GroupError("invalid_request", "the group candidate has not been staged in the authority", "not-staged"), **audit_kwargs)
    done = [item for item in publications(store, candidate_id, "publish") if item["state"] == "applied"]
    if done:
        return done[-1]
    pending = _pending_in(store.connection, candidate_id, "publish")
    if pending is not None:
        _refuse(store, context, value, _pending_error("publish", pending), **audit_kwargs)
    staged_updates = staged[-1]["updates"]
    refs = [item["ref"] for item in staged_updates]
    gated = {f"refs/heads/{branch}" for branch in effective_targets(policy)} - {value["target_ref"]}
    members = {_lane_names(store, value)[member["laneId"]] for member in value["members"]}
    if any(ref in gated or (ref.startswith("refs/starlings/") and _lane_name(ref) not in members) for ref in refs):
        _refuse(store, context, value, GroupError("policy_denied", "the staged updates name a gated or private ref; nothing was pushed", "gated-ref"), **audit_kwargs)
    parked = _member_parks(store, value)
    if parked:
        _refuse(store, context, value, GroupError("parked_conflict", f"member lanes {', '.join(parked)} are parked; nothing was pushed", "member-parked", {"lanes": parked}), **audit_kwargs)
    remote_names = [_remote_name(ref) for ref in refs]
    lane_names = [name for name in (_lane_name(ref) for ref in refs) if name is not None]
    owner = owner or default_owner()
    leases_result = {}
    lane_leases = {}
    try:
        lease_context = upstream.target_leases(ctx, repository, policy, owner, seconds, leases_result, release_permit=release_permit)
        with lease_context as still_held:
            gov, lane_rows, lane_leases = _hold_lanes(ctx, authority, lane_names, owner, seconds)
            if lane_rows and not managed_lanes._require_mirror_publication(gov):
                # Lane branches are published only to a mirror upstream whose branch namespace no gated target uses.
                _refuse(store, context, value, GroupError("unsupported", "the trusted policy does not publish managed lane branches; nothing was pushed", "lane-publication-unsupported"), **audit_kwargs)
            lane_tips = {}
            for name, row in lane_rows.items():
                # Finish or drop any interrupted lane tip write, and park a lane whose ref left its record.
                managed_lanes.reconcile(ctx, gov, [lane_leases[name]], row)
                staged_tip = next(item["new"] for item in staged_updates if _lane_name(item["ref"]) == name)
                lane_tips[name] = _publishable_lane_tip(store, repository, row, staged_tip)
                if lane_tips[name] is None:
                    _refuse(store, context, value, GroupError("stale_candidate", f"lane {name!r} is parked, or its recorded tip no longer contains the staged tip; nothing was pushed",
                                                              "lane-moved", {"lane": name}), **audit_kwargs)
            current = current_trust(store.connection, authority)
            if current is None or current["digest"] != digest:
                _refuse(store, context, value, GroupError("stale_candidate", "the trusted policy changed while the publication waited for its leases; retry", "policy-changed"), **audit_kwargs)
            for branch in effective_targets(policy):
                try:
                    provenance.assert_unparked(store, authority, f"refs/heads/{branch}")
                except provenance.ProvenanceError as exc:
                    _refuse(store, context, value, GroupError("parked_conflict", str(exc), exc.code), **audit_kwargs)
            local = _local_refs(repository, refs)
            # The target must hold its staged value; a lane ref its recorded tip, which contains the staged tip.
            moved = [ref for ref, item in zip(refs, staged_updates) if local[ref] != lane_tips.get(_lane_name(ref), item["new"])]
            if moved:
                _refuse(store, context, value, GroupError("stale_candidate", f"the authority no longer holds the staged values of {', '.join(moved)}; nothing was pushed",
                                                          "authority-moved", {"refs": moved}), **audit_kwargs)
            try:
                remote = upstream.remote_refs(repository, url, remote_names)
            except Failure as exc:
                _refuse(store, context, value, GroupError("parked_conflict", f"the upstream could not be read; nothing was pushed: {exc.message}", "upstream-unreadable"), **audit_kwargs)
            # The push journal names every ref twice: the authority ref and the
            # upstream ref it publishes to. The expected upstream value of the
            # target is its staged old value; of a lane branch, the tip the
            # authority last published there (or the staged tip, already there).
            updates = []
            for item, remote_name in zip(staged_updates, remote_names):
                name = _lane_name(item["ref"])
                if name is None:
                    expected = item["old"]
                else:
                    last = managed_lanes.last_publication(store.connection, lane_rows[name]["id"])
                    published = last["tip"] if last is not None else None
                    if remote[remote_name] != item["new"] and _published_beyond(store, repository, lane_rows[name], item["new"],
                                                                                published, remote[remote_name], lane_tips[name]):
                        # The lane was already published at a later tip of its
                        # own that contains the staged tip: verify it there,
                        # never push it back, and publish the target alone.
                        updates.append({"ref": item["ref"], "remote": remote_name, "new": published, "old": published, "staged": item["new"]})
                        continue
                    expected = remote[remote_name] if remote[remote_name] == item["new"] else published
                updates.append({"ref": item["ref"], "remote": remote_name, "new": item["new"], "old": expected})
            # A verified lane branch (new equal to old) is not pushed; its
            # read-back is evidence of neither outcome (``_classify``).
            pushed = [item for item in updates if item["new"] != item["old"]]
            destination = upstream.redact(str(url))
            if all(remote[item["remote"]] == item["new"] for item in updates):
                publication_id = _open(store, context, value, "publish", destination, updates)
                outcome = {"push": None, "observed": remote, "note": "the upstream already held every staged value"}
                return _close(store, context, value, publication_id, "applied", outcome,
                              also=_lane_publication_writer(ctx, lane_rows, lane_leases, updates, outcome))
            unexpected = [item["remote"] for item in updates if remote[item["remote"]] != item["old"]]
            if unexpected:
                _refuse(store, context, value, GroupError("stale_candidate", f"the upstream moved for {', '.join(unexpected)} since the group was staged or its lanes were last published; nothing was pushed",
                                                          "upstream-moved", {"observed": remote}), **audit_kwargs)
            rewinds = [item["remote"] for item in updates if remote[item["remote"]] is not None
                       and (gitops.resolve(repository, remote[item["remote"]]) != remote[item["remote"]]
                            or not gitops.is_ancestor(repository, remote[item["remote"]], item["new"]))]
            if rewinds:
                _refuse(store, context, value, GroupError("policy_denied", f"publishing would not fast-forward {', '.join(rewinds)}; nothing was pushed", "non-fast-forward", {"refs": rewinds}), **audit_kwargs)
            def held():
                # Every target lease and every lane lease, re-checked right before the intent and the push.
                still_held()
                if lane_leases:
                    with store.transaction() as connection:
                        managed_lanes._check_leases(ctx, connection, list(lane_leases.values()))

            held()
            publication_id = _open(store, context, value, "publish", destination, updates)
            hook("group-before-push", {"publicationId": publication_id, "updates": updates})
            held()
            try:
                status, porcelain = upstream.push_atomic(repository, url, [(item["remote"], item["new"], item["old"]) for item in pushed])
            except OSError as exc:
                status, porcelain = None, {"spawn": {"flag": "!", "summary": str(exc)[:200]}}
            hook("group-after-push", {"publicationId": publication_id, "status": status})
            try:
                observed = upstream.remote_refs(repository, url, remote_names)
                read_error = None
            except Failure as exc:
                observed, read_error = None, exc.message
            state = _classify(updates, observed)
            # A verified lane branch is not in the push: Git never sends an
            # up-to-date ref, so no lease can fence it inside the upstream's
            # atomic transaction. Its read-back right after the push must
            # still show the verified value; a branch that moved meanwhile
            # makes the publication ambiguous, never applied.
            moved_verified = [item["remote"] for item in updates if item["new"] == item["old"]
                              and observed is not None and observed.get(item["remote"]) != item["new"]]
            if state == "applied" and moved_verified:
                state = "ambiguous"
            if state == "not-applied" and status == 0:
                # A push that reported success must show its values; anything else is not decisive.
                state = "ambiguous"
            elif state == "ambiguous" and _rejected_whole(status, porcelain, pushed):
                # An atomic push Git rejected for every ref applied none of them,
                # whatever else moved the upstream refs meanwhile.
                state = "not-applied"
            outcome = {"push": {"status": status, "refs": porcelain}, "observed": observed}
            if moved_verified:
                outcome["verifiedMoved"] = moved_verified
            if read_error is not None:
                outcome["readError"] = read_error[:500]
            also = _lane_publication_writer(ctx, lane_rows, lane_leases, updates, outcome) if state == "applied" else None
            result = _close(store, context, value, publication_id, state, outcome, also=also)
    except Failure as exc:
        # Lease acquisition, release-window admission, a lost lease or a parked lane.
        _refuse(store, context, value, GroupError("parked_conflict", exc.message, exc.code), **audit_kwargs)
    finally:
        managed_lanes._release(ctx, list(lane_leases.values()))
    if state != "applied":
        raise GroupError("stale_candidate" if state == "not-applied" else "ambiguous_publication",
                         f"the group publication was {state}; the journal records the exact remote outcome", state, {"publication": result})
    return result


def _read_back(ctx, context, value, row, audit_kwargs):
    """Read back every ref of a journal row: locally for a stage, from the trusted upstream for a publication."""
    store = ctx.store
    refs = [_read_name(item) for item in row["updates"]]
    repository = Path(stage_groups.group(store, value["group_id"])["authority"])
    if row["kind"] == "stage":
        if str(repository) != row["destination"]:
            _refuse(store, context, value, GroupError("invalid_request", "the group's authority is not where this group was staged", "wrong-authority"), **audit_kwargs)
        return repository, _local_refs(repository, refs), None
    _, policy = _governing(ctx, context, value, publish=True, audit_kwargs=audit_kwargs)
    url = policy["authority"]["upstream"]
    if upstream.redact(str(url)) != row["destination"]:
        _refuse(store, context, value, GroupError("invalid_request", "the trusted upstream is not where this group was published", "wrong-upstream"), **audit_kwargs)
    try:
        return repository, upstream.remote_refs(repository, url, refs), None
    except Failure as exc:
        return repository, None, exc.message


def reconcile(ctx, context, publication_id):
    """Decide an open (``intent``) or ``ambiguous`` group stage or publication from a read-back of its refs.

    Requires the coordinator role (``recovery.reconcile``). A stage is read
    back from the group's authority; a publication from the trusted policy's
    upstream. Every ref at its new value records ``applied``, every ref at its
    expected old value records ``not-applied``, and anything else leaves (or
    records) ``ambiguous``; ``resolve`` decides that with an operator review.
    """
    store = ctx.store
    value = publication(store, publication_id)
    if value is None:
        raise GroupError("invalid_request", "unknown group publication", "unknown-publication")
    group_candidate = stage_groups.candidate(store, value["candidate_id"])
    audit_kwargs = {"method": RECOVERY_METHOD, "authority": PUBLISH_AUTHORITY}
    if PUBLISH_AUTHORITY not in context.roles:
        _refuse(store, context, group_candidate, GroupError("policy_denied", "reconciling a group publication requires the coordinator role"), allowed=False, **audit_kwargs)
    if value["state"] not in ("intent", "ambiguous"):
        return value
    _, observed, read_error = _read_back(ctx, context, group_candidate, value, audit_kwargs)
    state = _classify(value["updates"], observed)
    if state == "ambiguous" and value["state"] == "ambiguous":
        return value
    outcome = dict(value["outcome"] or {})
    outcome.update({"reconciled": True, "observed": observed})
    if read_error is not None:
        outcome["readError"] = read_error[:500]
    with _applied_records(ctx, context, group_candidate, value, state, outcome, audit_kwargs) as also:
        return _close(store, context, group_candidate, publication_id, state, outcome, method=RECOVERY_METHOD, also=also)


@contextmanager
def _applied_records(ctx, context, group_candidate, row, state, outcome, audit_kwargs):
    """The ``also`` callback for a recovery that records ``row`` as ``state``, under any lane leases it needs.

    A stage recorded ``applied`` records its staged-candidate provenance; a
    publication recorded ``applied`` records its lane branches as managed-lane
    publications under their lane leases, as the publication itself would.
    """
    if state != "applied":
        yield None
        return
    if row["kind"] == "stage":
        review_ids, digest = _stage_journal(ctx.store, row["id"])
        yield _both(_provenance_writer(ctx, group_candidate, digest, review_ids, outcome), _landed_stage_writer(ctx, group_candidate, outcome))
        return
    names = [name for name in (_lane_name(item["ref"]) for item in row["updates"]) if name is not None]
    authority = stage_groups.group(ctx.store, group_candidate["group_id"])["authority"]
    try:
        _, rows, leases = _hold_lanes(ctx, authority, names, default_owner(), 600)
    except Failure as exc:
        _refuse(ctx.store, context, group_candidate, GroupError("parked_conflict", exc.message, exc.code), **audit_kwargs)
    try:
        yield _lane_publication_writer(ctx, rows, leases, row["updates"], outcome)
    finally:
        managed_lanes._release(ctx, list(leases.values()))


def resolve(ctx, context, publication_id, *, outcome, review):
    """Record an operator's decision for an ``ambiguous`` group stage or publication.

    Requires the coordinator role (``recovery.reconcile``) and a review
    reference. ``outcome`` is ``not-applied`` (the operator attests that the
    write did not take effect; the refs may have moved on since) or
    ``applied``, which is accepted only when a fresh read-back shows every ref
    at exactly its new value: content merely contained in a later value is
    not evidence that this write applied. The read-back is recorded with the
    decision, and the refusal or decision is audited. A stage resolved
    ``applied`` records its staged-candidate provenance, as the stage itself
    would have. A ``not-applied`` resolution unblocks a new attempt for the
    candidate.
    """
    store = ctx.store
    value = publication(store, publication_id)
    if value is None:
        raise GroupError("invalid_request", "unknown group publication", "unknown-publication")
    group_candidate = stage_groups.candidate(store, value["candidate_id"])
    audit_kwargs = {"method": RECOVERY_METHOD, "authority": PUBLISH_AUTHORITY}
    if PUBLISH_AUTHORITY not in context.roles:
        _refuse(store, context, group_candidate, GroupError("policy_denied", "resolving a group publication requires the coordinator role"), allowed=False, **audit_kwargs)
    if outcome not in ("applied", "not-applied") or not stage_groups._nonempty(review, 512):
        raise GroupError("invalid_request", "resolve needs outcome applied or not-applied and a review reference")
    if value["state"] != "ambiguous":
        _refuse(store, context, group_candidate, GroupError("invalid_request", f"only an ambiguous group {value['kind']} can be resolved; this one is {value['state']} (reconcile an open intent first)", "not-ambiguous"), **audit_kwargs)
    _, observed, read_error = _read_back(ctx, context, group_candidate, value, audit_kwargs)
    if outcome == "applied":
        moving = [item for item in value["updates"] if item["new"] != item["old"]] or value["updates"]
        missing = [_read_name(item) for item in moving if observed is None or observed.get(_read_name(item)) != item["new"]]
        if missing:
            _refuse(store, context, group_candidate, GroupError("invalid_request", f"the read-back does not show exactly the new values of {', '.join(missing)}; it cannot be resolved as applied", "not-applied-exactly", {"refs": missing}), **audit_kwargs)
    recorded = dict(value["outcome"] or {})
    recorded.update({"resolution": {"outcome": outcome, "review": review, "by": context.principal_id}, "observed": observed})
    if read_error is not None:
        recorded["readError"] = read_error[:500]
    with _applied_records(ctx, context, group_candidate, value, outcome, recorded, audit_kwargs) as also:
        return _close(store, context, group_candidate, publication_id, outcome, recorded, method=RECOVERY_METHOD,
                      reason=f"operator-resolution: {review}"[:512], also=also)
