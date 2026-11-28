"""Immutable trunk candidate input capture and deterministic construction."""

import hashlib
import json
from pathlib import Path

from . import gitops, release_windows, verifier
from .batches import Failure, load_batch
from .contracts import Candidate, TrunkCandidate, TrunkCandidateFailure, TrunkCandidateInputs
from .store import request_digest


def _encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def _record_digest(record):
    return record.id.partition(":")[2]


def _from_input(value):
    fields = {name: value[name] for name in TrunkCandidateInputs.__dataclass_fields__ if name not in ("kind", "schema")}
    fields["lane_tips"] = tuple(tuple(item) for item in fields["lane_tips"])
    record = TrunkCandidateInputs(**fields)
    if value.get("id") != record.id:
        raise ValueError("stored trunk candidate input ID does not match its canonical record")
    return record


def _from_candidate(value):
    fields = {name: value[name] for name in TrunkCandidate.__dataclass_fields__ if name not in ("kind", "schema")}
    record = TrunkCandidate(**fields)
    if value.get("id") != record.id:
        raise ValueError("stored trunk candidate ID does not match its canonical record")
    return record


def _from_failure(value):
    fields = {name: value[name] for name in TrunkCandidateFailure.__dataclass_fields__ if name not in ("kind", "schema")}
    fields["conflict_paths"] = tuple(fields["conflict_paths"])
    record = TrunkCandidateFailure(**fields)
    if value.get("id") != record.id:
        raise ValueError("stored trunk candidate failure ID does not match its canonical record")
    return record


def _raise_failure(record):
    raise Failure(
        "blocked", record.code,
        "trunk candidate merge conflicts with frozen lanes",
        {"conflicts": list(record.conflict_paths), "conflict_count": record.conflict_count,
         "conflict_digest": record.conflict_digest, "trunk_candidate_failure_id": record.id},
    )


def _managed_target(policy):
    from . import topology

    selected = topology.managed_topology(policy)
    if selected is None or selected.topology != "trunk-only":
        raise ValueError("trunk candidate construction requires an explicitly selected trunk topology")
    return selected.target if selected.target.startswith("refs/heads/") else "refs/heads/" + selected.target


def _assert_fences(ctx, window, target, permit):
    now = ctx.store.clock()
    operation = ctx.store.connection.execute(
        "SELECT owner, expires FROM leases WHERE resource = ?",
        (f"release-window:{window['id']}",),
    ).fetchone()
    target_lease = ctx.store.connection.execute(
        "SELECT owner, expires FROM leases WHERE resource = ?",
        (f"target:{window['authority']}:{target}",),
    ).fetchone()
    if (operation is None or target_lease is None
            or operation["owner"] != window["operation_id"]
            or target_lease["owner"] != window["operation_id"]
            or operation["expires"] <= now or target_lease["expires"] <= now):
        raise Failure("stale", "lease-lost", "trunk candidate construction requires the live release-window and exact target leases")
    if ctx.store.connection.in_transaction:
        release_windows.require_write_admission(ctx.store, window["authority"], permit, connection=ctx.store.connection)
    else:
        with ctx.store.transaction() as connection:
            release_windows.require_write_admission(ctx.store, window["authority"], permit, connection=connection)


def _load_trusted(ctx, b):
    trusted = verifier.current_trust(ctx.store.connection, b["authority"])
    if trusted is None or trusted["digest"] != b["policy_digest"]:
        raise Failure("stale", "stale-policy", "the batch no longer matches the current trusted policy")
    policy = verifier.trusted_policy(ctx, trusted["digest"])
    if policy.get("identity") is None:
        raise Failure("blocked", "untrusted-policy", "trunk candidate metadata requires an explicit trusted policy identity")
    return trusted, policy


def _closure_snapshot(connection, batch, lane_tips, base, mirror):
    """Freeze current task ownership and derive only newly contributed principals."""
    tasks = []
    contributors = []
    lane_contributors = {lane: 0 for lane, tip in lane_tips if tip != base}
    for lane, tip in lane_tips:
        rows = connection.execute(
            "SELECT t.name,t.lane,t.owner,t.head,t.review,t.state,t.included_commit,t.included_position, "
            "d.prerequisite,d.head AS declared "
            "FROM tasks t LEFT JOIN dependencies d ON d.batch=t.batch AND d.task=t.name "
            "WHERE t.batch=? AND t.lane=? ORDER BY t.seq,d.position",
            (batch, lane),
        ).fetchall()
        grouped = {}
        for row in rows:
            resolution = connection.execute(
                "SELECT 1 FROM resolutions WHERE batch=? AND lane=? AND task=?",
                (batch, lane, row["name"]),
            ).fetchone()
            item = grouped.setdefault(row["name"], {
                "task": row["name"], "lane": row["lane"], "owner": row["owner"],
                "head": row["head"], "review": row["review"], "state": row["state"],
                "included_commit": row["included_commit"], "included_position": row["included_position"],
                "has_resolution": resolution is not None, "dependencies": [],
            })
            if row["prerequisite"] is not None:
                item["dependencies"].append({"task": row["prerequisite"], "head": row["declared"]})
        for item in grouped.values():
            tasks.append(item)
            if item["state"] not in ("included", "staged"):
                continue
            commit = item["included_commit"]
            if not commit or item["head"] != commit or not gitops.is_ancestor(mirror, commit, tip):
                raise Failure("blocked", "attribution-required", f"included task {batch}/{item['task']} is not canonically bound to lane {lane}")
            if gitops.is_ancestor(mirror, commit, base):
                continue
            if not item["owner"]:
                raise Failure("blocked", "attribution-required", f"included task {batch}/{item['task']} has no canonical owner principal")
            if item["has_resolution"]:
                raise Failure("blocked", "attribution-required", f"included task {batch}/{item['task']} has a resolution without canonical resolver attribution")
            contributors.append({
                "batch": batch, "task": item["task"], "lane": lane, "head": item["head"],
                "included_commit": commit, "owner": item["owner"],
            })
            lane_contributors[lane] += 1
    if any(count == 0 for count in lane_contributors.values()):
        raise Failure("blocked", "attribution-required", "a non-trunk lane tip has no canonical included-task owner attribution")
    authors = sorted({item["owner"] for item in contributors})
    all_no_op = all(tip == base for _, tip in lane_tips)
    if not all_no_op and not authors:
        raise Failure("blocked", "attribution-required", "trunk candidate contributions have no canonical task owner principals")
    return {
        "schema": 1, "available": True, "tasks": tasks,
        "contributors": contributors, "authors": authors,
        "zero_contributor_noop": all_no_op and not contributors,
    }


def input_authors(inputs):
    """Load the exact contributor principals frozen with the lane/task closure."""
    closure = json.loads(inputs.closure_json)
    if (type(closure) is not dict or closure.get("schema") != 1 or closure.get("available") is not True
            or type(closure.get("tasks")) is not list or type(closure.get("contributors")) is not list
            or type(closure.get("authors")) is not list):
        raise ValueError("trunk candidate input has no canonical contributor closure")
    contributors = closure["contributors"]
    authors = closure["authors"]
    if any(type(item) is not dict or not item.get("owner") or not item.get("head")
           or item.get("included_commit") != item.get("head") for item in contributors):
        raise ValueError("trunk candidate contributor closure contains incomplete attribution")
    task_records = {
        (task.get("batch", inputs.batch), task.get("lane"), task.get("task"), task.get("owner"),
         task.get("head"), task.get("included_commit"), task.get("state"), task.get("has_resolution"))
        for task in closure["tasks"] if type(task) is dict
    }
    for item in contributors:
        identity = (item.get("batch"), item.get("lane"), item.get("task"), item.get("owner"),
                    item.get("head"), item.get("included_commit"), "included", False)
        staged_identity = (*identity[:-2], "staged", False)
        if identity not in task_records and staged_identity not in task_records:
            raise ValueError("trunk candidate contributor is not present in its frozen assignment closure")
    expected = sorted({item["owner"] for item in contributors})
    all_no_op = all(tip == inputs.base for _, tip in inputs.lane_tips)
    if authors != expected or len(authors) != len(set(authors)):
        raise ValueError("trunk candidate contributor principals differ from the frozen task closure")
    if closure.get("zero_contributor_noop") is not (all_no_op and not contributors):
        raise ValueError("trunk candidate zero-contributor rule is not proven by all frozen lane tips equaling the trunk base")
    if not all_no_op and not authors:
        raise ValueError("trunk candidate has contributed work but no canonical author principals")
    contributed_lanes = {item["lane"] for item in contributors}
    if any(tip != inputs.base and lane not in contributed_lanes for lane, tip in inputs.lane_tips):
        raise ValueError("trunk candidate non-base lane lacks a frozen contributor assignment")
    return tuple(authors)


def verify_construction_environment(mirror, inputs):
    """Require the exact frozen Git executable version and object format."""
    try:
        actual_version = gitops.version()
        actual_format = gitops.git(mirror, "rev-parse", "--show-object-format").stdout.strip()
    except Exception as exc:
        raise Failure("blocked", "git-environment-unavailable", "the frozen Git construction environment could not be verified") from exc
    if actual_version != inputs.git_version or actual_format != inputs.object_format:
        raise Failure("blocked", "git-environment-mismatch", "the available Git version or object format differs from frozen trunk candidate inputs")


def freeze_inputs(ctx, batch, window_id, *, release_permit=None):
    """Persist exact authority records before any candidate Git construction."""
    c = ctx.store.connection
    b = load_batch(c, batch)
    trusted, policy = _load_trusted(ctx, b)
    target = _managed_target(policy)
    window = c.execute("SELECT * FROM release_windows WHERE id = ?", (window_id,)).fetchone()
    if (window is None or window["authority"] != b["authority"] or window["target"] != target
            or window["state"] != "open"):
        raise Failure("stale", "window-mismatch", "the open release window does not match the trusted trunk target")
    _assert_fences(ctx, window, target, release_permit)
    authority = Path(b["authority"])
    mirror = Path(b["mirror"])
    authority_head = gitops.resolve(authority, target)
    mirror_head = gitops.resolve(mirror, target)
    if not authority_head or authority_head != mirror_head:
        raise Failure("stale", "head-mismatch", "the authority and coordinator mirror do not share the exact window trunk head")
    lanes = c.execute("SELECT name, tip FROM lanes WHERE batch = ? ORDER BY position", (batch,)).fetchall()
    if not lanes:
        raise Failure("blocked", "empty-selection", "a trunk candidate requires at least one selected lane")
    lane_tips = tuple((row["name"], row["tip"]) for row in lanes)
    if any(gitops.resolve(mirror, tip) != tip for _, tip in lane_tips):
        raise Failure("stale", "lane-tip-missing", "a frozen lane tip is unavailable in the coordinator object store")
    identity = policy["identity"]
    closure_value = _closure_snapshot(c, batch, lane_tips, authority_head, mirror)
    record = TrunkCandidateInputs(
        authority=b["authority"], batch=batch, repository=b["project"], topology="trunk-only", target=target, window_id=window_id,
        window_opened=window["opened"], base=authority_head, policy_digest=trusted["digest"],
        author_name=identity["name"], author_email=identity["email"], lane_tips=lane_tips,
        closure_json=_encoded(closure_value), git_version=gitops.version(), merge_algorithm="ort",
        object_format=gitops.git(mirror, "rev-parse", "--show-object-format").stdout.strip(),
    )
    encoded = _encoded(record.to_dict())
    with ctx.store.transaction() as tx:
        current_window = tx.execute("SELECT * FROM release_windows WHERE id = ?", (window_id,)).fetchone()
        if (current_window is None or current_window["version"] != window["version"]
                or current_window["state"] != "open" or current_window["opened"] != record.window_opened):
            raise Failure("stale", "window-changed", "the release window changed while candidate inputs were being frozen")
        _assert_fences(ctx, current_window, target, release_permit)
        existing = tx.execute("SELECT digest, record_json FROM trunk_candidate_inputs WHERE window_id = ?", (window_id,)).fetchone()
        if existing is not None:
            if existing["digest"] != _record_digest(record) or existing["record_json"] != encoded:
                raise Failure("stale", "input-conflict", "the release window already has different immutable trunk candidate inputs")
            return record, True
        tx.execute(
            "INSERT INTO trunk_candidate_inputs(id,digest,window_id,batch,authority,target,base,record_json,created) VALUES (?,?,?,?,?,?,?,?,?)",
            (record.id, _record_digest(record), window_id, batch, b["authority"], target, authority_head, encoded, ctx.store.clock()),
        )
    return record, False


def load_inputs(ctx, inputs_id):
    row = ctx.store.connection.execute("SELECT * FROM trunk_candidate_inputs WHERE id = ?", (inputs_id,)).fetchone()
    if row is None:
        raise Failure("invalid", "missing-inputs", "the trunk candidate input record does not exist")
    try:
        record = _from_input(json.loads(row["record_json"]))
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
        raise Failure("invalid", "invalid-inputs", f"the trunk candidate input record is invalid: {exc}") from exc
    if record.id != row["id"] or row["digest"] != _record_digest(record) or (record.window_id, record.batch, record.authority, record.target, record.base) != (row["window_id"], row["batch"], row["authority"], row["target"], row["base"]):
        raise Failure("invalid", "invalid-inputs", "the trunk candidate input database index differs from its canonical record")
    return record


def _candidate_message(inputs):
    lanes = "\n".join(f"Lane-{lane}: {tip}" for lane, tip in inputs.lane_tips)
    return f"starlings: trunk candidate {inputs.base}\n\n{lanes}\n"


def build(ctx, inputs_id, *, release_permit=None):
    """Build only from a persisted input record; never writes the trunk ref."""
    inputs = load_inputs(ctx, inputs_id)
    c = ctx.store.connection
    failure_row = c.execute("SELECT record_json FROM trunk_candidate_failures WHERE inputs_id=?", (inputs.id,)).fetchone()
    if failure_row is not None:
        try:
            _raise_failure(_from_failure(json.loads(failure_row["record_json"])))
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
            raise Failure("invalid", "invalid-candidate-failure", f"stored trunk candidate failure is invalid: {exc}") from exc
    b = c.execute("SELECT * FROM batches WHERE name = ?", (inputs.batch,)).fetchone()
    if b is None:
        raise Failure("invalid", "foreign-inputs", "the frozen trunk inputs have no local batch authority")
    if b["authority"] != inputs.authority or b["project"] != inputs.repository:
        raise Failure("invalid", "foreign-inputs", "the frozen trunk inputs belong to a different batch authority")
    window = c.execute("SELECT * FROM release_windows WHERE id = ?", (inputs.window_id,)).fetchone()
    if window is None or window["authority"] != inputs.authority or window["target"] != inputs.target or window["state"] != "open":
        raise Failure("stale", "window-mismatch", "the frozen candidate inputs no longer belong to an open matching window")
    _assert_fences(ctx, window, inputs.target, release_permit)
    trusted, policy = _load_trusted(ctx, b)
    if trusted["digest"] != inputs.policy_digest or (policy["identity"]["name"], policy["identity"]["email"]) != (inputs.author_name, inputs.author_email):
        raise Failure("stale", "policy-mismatch", "the trusted policy snapshot differs from the frozen candidate inputs")
    mirror = Path(b["mirror"])
    authority_head = gitops.resolve(Path(inputs.authority), inputs.target)
    if authority_head != inputs.base or gitops.resolve(mirror, inputs.target) != inputs.base:
        raise Failure("stale", "head-mismatch", "the exact trunk head changed after candidate inputs were frozen")
    current_lanes = tuple((row["name"], row["tip"]) for row in c.execute("SELECT name, tip FROM lanes WHERE batch = ? ORDER BY position", (b["name"],)).fetchall())
    if current_lanes != inputs.lane_tips:
        raise Failure("stale", "lane-mismatch", "the lane identity and tip list changed after candidate inputs were frozen")
    prior = c.execute("SELECT * FROM trunk_candidates WHERE inputs_id = ?", (inputs.id,)).fetchone()
    if prior is not None:
        candidate = _from_candidate(json.loads(prior["record_json"]))
        if candidate.id != prior["id"]:
            raise Failure("invalid", "invalid-candidate", "the stored trunk candidate does not match its content ID")
        return candidate, True

    verify_construction_environment(mirror, inputs)

    distinct_tips = tuple(dict.fromkeys(tip for _, tip in inputs.lane_tips if tip != inputs.base))
    ref = None
    if distinct_tips:
        current = inputs.base
        tree = gitops.tree_of(mirror, inputs.base)
        for position, tip in enumerate(distinct_tips):
            tree, conflicts = gitops.merge(mirror, current, tip)
            if conflicts:
                record = TrunkCandidateFailure(
                    inputs.id, _record_digest(inputs), inputs.window_id, inputs.authority, inputs.target, inputs.base,
                    "merge-conflict", tuple(conflicts[:64]), len(conflicts), hashlib.sha256(_encoded(conflicts).encode("ascii")).hexdigest(),
                )
                encoded_failure = _encoded(record.to_dict())
                with ctx.store.transaction() as tx:
                    current_window = tx.execute("SELECT * FROM release_windows WHERE id=?", (inputs.window_id,)).fetchone()
                    _assert_fences(ctx, current_window, inputs.target, release_permit)
                    if gitops.resolve(Path(inputs.authority), inputs.target) != inputs.base or gitops.resolve(mirror, inputs.target) != inputs.base:
                        raise Failure("stale", "head-mismatch", "the trunk head moved before the merge conflict could be recorded")
                    existing_failure = tx.execute("SELECT id,record_json FROM trunk_candidate_failures WHERE inputs_id=?", (inputs.id,)).fetchone()
                    if existing_failure is None:
                        tx.execute(
                            "INSERT INTO trunk_candidate_failures(id,inputs_id,window_id,authority,target,base,code,record_json,created) VALUES (?,?,?,?,?,?,?,?,?)",
                            (record.id, inputs.id, inputs.window_id, inputs.authority, inputs.target, inputs.base,
                             record.code, encoded_failure, ctx.store.clock()),
                        )
                    elif existing_failure["id"] != record.id or existing_failure["record_json"] != encoded_failure:
                        raise Failure("invalid", "candidate-failure-conflict", "the durable merge-conflict result differs from a retry")
                _raise_failure(record)
            if position < len(distinct_tips) - 1:
                current = gitops.commit_tree(
                    mirror, tree, (current, tip), f"starlings: trunk candidate intermediate {inputs.base} {position + 1}",
                    inputs.window_opened, (inputs.author_name, inputs.author_email),
                )
        parents = tuple(dict.fromkeys((inputs.base, *distinct_tips)))
        commit = gitops.commit_tree(mirror, tree, parents, _candidate_message(inputs), inputs.window_opened, (inputs.author_name, inputs.author_email))
        core = Candidate(inputs.repository, inputs.authority, inputs.target, inputs.base, parents, tree, commit)
        ref = f"refs/starlings/trunk-candidates/{_record_digest(inputs)}"
        if not gitops.update_ref(mirror, ref, commit, gitops.zero(mirror), "starlings: retain trunk candidate"):
            observed = gitops.ref_value(mirror, ref)
            if observed != commit:
                raise Failure("conflict", "candidate-ref-conflict", "the internal candidate ref already points at different content")
        record = TrunkCandidate(inputs.id, _record_digest(inputs), inputs.authority, inputs.repository, inputs.target, inputs.base, False, _encoded(core.to_dict()), ref, tree)
    else:
        tree = gitops.tree_of(mirror, inputs.base)
        core = Candidate(
            inputs.repository, inputs.authority, inputs.target, inputs.base,
            gitops.parents_of(mirror, inputs.base), tree, inputs.base,
        )
        record = TrunkCandidate(inputs.id, _record_digest(inputs), inputs.authority, inputs.repository, inputs.target, inputs.base, True, _encoded(core.to_dict()), None, tree)

    _assert_fences(ctx, c.execute("SELECT * FROM release_windows WHERE id = ?", (inputs.window_id,)).fetchone(), inputs.target, release_permit)
    if gitops.resolve(Path(inputs.authority), inputs.target) != inputs.base or gitops.resolve(mirror, inputs.target) != inputs.base:
        raise Failure("stale", "head-mismatch", "the trunk head moved during candidate construction")
    encoded = _encoded(record.to_dict())
    with ctx.store.transaction() as tx:
        current_window = tx.execute("SELECT * FROM release_windows WHERE id = ?", (inputs.window_id,)).fetchone()
        _assert_fences(ctx, current_window, inputs.target, release_permit)
        existing = tx.execute("SELECT id, record_json FROM trunk_candidates WHERE inputs_id = ?", (inputs.id,)).fetchone()
        if existing is not None:
            if existing["id"] != record.id or existing["record_json"] != encoded:
                raise Failure("invalid", "candidate-conflict", "candidate reconstruction differs from the immutable stored result")
            return _from_candidate(json.loads(existing["record_json"])), True
        tx.execute(
            "INSERT INTO trunk_candidates(id,inputs_id,window_id,authority,target,base,candidate_id,candidate_ref,no_op,record_json,created) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (record.id, inputs.id, inputs.window_id, inputs.authority, inputs.target, inputs.base,
             None if record.no_op else core.id, record.candidate_ref, int(record.no_op), encoded, ctx.store.clock()),
        )
    return record, False


def output_for_window(ctx, batch, *, release_permit=None):
    """Load the candidate for the exact active trunk window and frozen batch."""
    c = ctx.store.connection
    b = load_batch(c, batch)
    _, policy = _load_trusted(ctx, b)
    target = _managed_target(policy)
    window = release_windows.active(ctx.store, b["authority"], target)
    if window is None or window["state"] != "open":
        raise Failure("blocked", "release-window-required", "trunk release planning requires an open release window for the exact target")
    _assert_fences(ctx, window, target, release_permit)
    row = c.execute(
        "SELECT i.id AS input_id,i.record_json AS input_json,o.id AS output_id,o.record_json AS output_json "
        "FROM trunk_candidate_inputs i JOIN trunk_candidates o ON o.inputs_id=i.id "
        "WHERE i.window_id=? AND i.batch=?", (window["id"], batch),
    ).fetchone()
    if row is None:
        failure_row = c.execute("SELECT record_json FROM trunk_candidate_failures WHERE window_id=?", (window["id"],)).fetchone()
        if failure_row is not None:
            _raise_failure(_from_failure(json.loads(failure_row["record_json"])))
        raise Failure("blocked", "candidate-not-built", "the exact release window has no persisted trunk candidate")
    inputs = _from_input(json.loads(row["input_json"]))
    output = _from_candidate(json.loads(row["output_json"]))
    if (inputs.window_id, inputs.batch, inputs.authority, inputs.target, output.inputs_id, output.inputs_digest) != (
        window["id"], batch, b["authority"], target, inputs.id, _record_digest(inputs)
    ) or output.id != row["output_id"] or inputs.id != row["input_id"]:
        raise Failure("invalid", "invalid-candidate", "the trunk candidate is not linked to this exact authority window and input")
    mirror = Path(b["mirror"])
    if gitops.resolve(Path(inputs.authority), target) != inputs.base or gitops.resolve(mirror, target) != inputs.base:
        raise Failure("stale", "head-mismatch", "the trunk head moved after candidate construction")
    core_value = json.loads(output.candidate_json)
    core = Candidate(
        core_value["repository"], core_value["authority"], core_value["target"], core_value["base"],
        tuple(core_value["parents"]), core_value["tree"], core_value["commit"],
    )
    if core.id != core_value.get("id"):
        raise Failure("invalid", "invalid-candidate", "the trunk candidate core is malformed")
    binding = {
        "schema": 1,
        "input_id": inputs.id,
        "input_digest": _record_digest(inputs),
        "candidate_id": output.id,
        "candidate_digest": _record_digest(output),
        "window_id": inputs.window_id,
        "no_op": output.no_op,
        "authors": list(input_authors(inputs)),
    }
    return core, output.candidate_ref, {"trunk_binding": binding, "inputs": inputs, "output": output, "binding": binding}


def record_plan_binding(connection, plan_id, frozen, hashed_inputs, created):
    """Persist plan hash context without creating a candidate/plan identity cycle."""
    inputs = frozen["inputs"]
    output = frozen["output"]
    encoded = _encoded(hashed_inputs)
    row = connection.execute("SELECT record_json,digest FROM trunk_candidate_inputs WHERE id=?", (inputs.id,)).fetchone()
    candidate_row = connection.execute("SELECT record_json FROM trunk_candidates WHERE id=?", (output.id,)).fetchone()
    if row is None or candidate_row is None or row["digest"] != _record_digest(inputs):
        raise Failure("invalid", "missing-candidate-record", "the immutable trunk candidate records disappeared before plan binding")
    existing = connection.execute("SELECT * FROM trunk_candidate_plan_bindings WHERE plan_id=?", (plan_id,)).fetchone()
    values = (plan_id, inputs.id, _record_digest(inputs), output.id, _record_digest(output), encoded)
    if existing is not None:
        if tuple(existing[key] for key in ("plan_id", "input_id", "input_digest", "candidate_id", "candidate_digest", "hashed_inputs_json")) != values:
            raise Failure("invalid", "plan-binding-conflict", "the existing plan is already bound to different trunk inputs")
        return
    connection.execute(
        "INSERT INTO trunk_candidate_plan_bindings(plan_id,input_id,input_digest,candidate_id,candidate_digest,hashed_inputs_json,created) VALUES (?,?,?,?,?,?,?)",
        (*values, created),
    )


def validate_plan_binding(connection, plan_row, plan_model, candidate):
    """Verify persisted plan input/output identity; historical windows may be closed."""
    policy = json.loads(plan_row["policy"])
    from . import topology

    managed = topology.managed_topology(policy)
    row = connection.execute("SELECT * FROM trunk_candidate_plan_bindings WHERE plan_id=?", (plan_row["id"],)).fetchone()
    if managed is None:
        if row is not None:
            raise ValueError("legacy plan unexpectedly carries a trunk candidate binding")
        return None
    if plan_row["gate"] != "release" or managed.topology != "trunk-only":
        raise ValueError("managed trunk candidate binding is valid only for the release gate")
    if row is None:
        raise ValueError("managed trunk plan has no immutable candidate input binding")
    input_row = connection.execute("SELECT * FROM trunk_candidate_inputs WHERE id=?", (row["input_id"],)).fetchone()
    output_row = connection.execute("SELECT * FROM trunk_candidates WHERE id=?", (row["candidate_id"],)).fetchone()
    if input_row is None or output_row is None:
        raise ValueError("trunk plan binding references missing immutable candidate records")
    inputs = _from_input(json.loads(input_row["record_json"]))
    output = _from_candidate(json.loads(output_row["record_json"]))
    window = connection.execute("SELECT authority,target FROM release_windows WHERE id=?", (inputs.window_id,)).fetchone()
    if window is None:
        raise ValueError("trunk candidate input references a missing release window")
    if (inputs.batch, inputs.authority, inputs.target, output.inputs_id, output.inputs_digest) != (
        plan_row["batch"], plan_row["authority"], plan_row["target"], inputs.id, _record_digest(inputs)
    ) or (window["authority"], window["target"]) != (inputs.authority, inputs.target):
        raise ValueError("trunk plan input/output records belong to a different batch, authority or target")
    if inputs.policy_digest != json.loads(plan_row["record"])["policy_digest"]:
        raise ValueError("trunk candidate policy digest differs from its immutable plan")
    authors = input_authors(inputs)
    if getattr(plan_model, "authors", authors) != authors:
        raise ValueError("trunk plan authors differ from the immutable contributor binding")
    if (input_row["digest"], output_row["window_id"], output_row["authority"], output_row["target"], output_row["base"]) != (
        _record_digest(inputs), inputs.window_id, inputs.authority, inputs.target, inputs.base
    ):
        raise ValueError("trunk candidate database indexes differ from immutable records")
    if (row["input_digest"], row["candidate_digest"]) != (_record_digest(inputs), _record_digest(output)):
        raise ValueError("trunk plan binding digests do not match immutable records")
    output_core = json.loads(output.candidate_json)
    if output_core != candidate:
        raise ValueError("plan candidate differs from the immutable trunk candidate core")
    hashed_inputs = json.loads(row["hashed_inputs_json"])
    if type(hashed_inputs) is not dict:
        raise ValueError("trunk plan hashed inputs are malformed")
    if plan_model.kind == "plan":
        if request_digest(hashed_inputs) != plan_model.inputs_digest:
            raise ValueError("trunk plan inputs digest does not match its canonical hashed inputs")
        if hashed_inputs.get("trunk_binding") != {
            "schema": 1, "input_id": inputs.id, "input_digest": _record_digest(inputs),
            "candidate_id": output.id, "candidate_digest": _record_digest(output),
            "window_id": inputs.window_id, "no_op": output.no_op,
            "authors": list(authors),
        }:
            raise ValueError("plan hashed inputs do not bind the persisted trunk candidate records")
    else:
        expected = {
            "schema": 1, "input_id": inputs.id, "input_digest": _record_digest(inputs),
            "candidate_id": output.id, "candidate_digest": _record_digest(output),
            "window_id": inputs.window_id, "no_op": output.no_op,
            "authors": list(authors),
        }
        if hashed_inputs != expected or getattr(plan_model, "inputs_id", None) != inputs.id or getattr(plan_model, "inputs_digest", None) != _record_digest(inputs) or getattr(plan_model, "trunk_candidate_id", None) != output.id or getattr(plan_model, "trunk_candidate_digest", None) != _record_digest(output):
            raise ValueError("approval-only plan does not bind the persisted trunk candidate records")
    return {"inputs": inputs, "output": output, "binding": row}
