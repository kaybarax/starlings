from fnmatch import fnmatchcase
import hashlib
import json
import os
from pathlib import Path
import re
import socket

from . import gitops, provenance, release_windows
from .contracts import Assembly, Candidate
from .policy import lane_mode, managed_topology, parse
from .state import prepare as prepare_state
from .store import LeaseHeld, LeaseLost, RequestConflict, Store, request_digest

EXIT = {"ok": 0, "invalid": 2, "conflict": 3, "pending": 4, "parked": 5, "blocked": 5, "stale": 6, "failed": 7}
NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}")
OBJECT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")


class Failure(Exception):
    def __init__(self, status, code, message, data=None):
        super().__init__(message)
        self.status, self.code, self.message, self.data = status, code, message, data


def invalid(message):
    return Failure("invalid", "invalid", message)


def check_name(value, label):
    if type(value) is not str or not NAME.fullmatch(value):
        raise invalid(f"{label}: expected 1-63 lowercase letters, digits, hyphens or underscores, starting with a letter or digit")
    return value


def check_object(value, label):
    if type(value) is not str or not OBJECT.fullmatch(value):
        raise invalid(f"{label}: expected a full lowercase hexadecimal commit ID")
    return value


def check_text(value, label):
    if type(value) is not str or not value.strip() or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise invalid(f"{label}: expected a nonempty string without control characters")
    return value


def default_owner():
    return f"{socket.gethostname()}:{os.getpid()}"


def refs(batch):
    prefix = f"refs/starlings/{batch}"
    return {
        "base": f"{prefix}/base",
        "lane": lambda lane: f"{prefix}/lanes/{lane}",
        "frozen": lambda lane: f"{prefix}/frozen/{lane}",
        "task": lambda task: f"{prefix}/tasks/{task}",
        "resolution": lambda lane, task: f"{prefix}/resolutions/{lane}/{task}",
        "stage_resolution": lambda candidate: f"{prefix}/resolutions/@stage/{candidate.split(':', 1)[1]}",
        "candidate": lambda candidate: f"{prefix}/candidates/{candidate.split(':', 1)[1]}",
    }


def unique_parents(parents):
    """Keep Git's first-parent order while removing repeated object IDs."""
    return tuple(dict.fromkeys(parents))


class Context:
    def __init__(self, state_dir, directory, clock=None, hook=None, create=True):
        directory = Path(directory).resolve(strict=True)
        if not directory.is_dir():
            raise invalid("--directory must identify an existing directory")
        self.directory = directory
        if state_dir is None:
            raise invalid("--state-dir or STARLINGS_STATE_DIR is required (there is no starlings.toml with a usable project name in --directory to derive the default from)")
        if not create and not Path(state_dir).is_dir():
            raise invalid(f"state directory does not exist: {state_dir}")
        try:
            self.paths = prepare_state(directory, state_dir)
        except ValueError as exc:
            raise invalid(str(exc)) from exc
        self.root = Path(self.paths["root"])
        self.store = Store(self.paths["starlings.db"], clock)
        self.hook = hook or (lambda point, info: None)

    def close(self):
        self.store.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def load_batch(c, batch):
    row = c.execute("SELECT * FROM batches WHERE name = ?", (batch,)).fetchone()
    if row is None:
        raise invalid(f"unknown batch {batch!r}")
    return row


# Under a managed-lane policy a batch has no batch lanes of its own. It is
# either the release batch (this one lane name, the form `starlings release`
# prepares) or the landing batch of one staged managed lane.
RELEASE_FORM = ["release"]


def managed_batch_kind(c, b):
    """``release`` or ``landing`` for a batch prepared under a managed-lane policy, None for a batch-lane batch.

    Decided by the recorded prepare request, never by lane names: a release
    batch's request is exactly the release form, while a landing batch's also
    names the stage it lands (so a managed lane named ``release`` still has a
    landing batch). A batch whose request matches neither is a landing batch,
    which only its open stage can make land.
    """
    if not lane_mode(json.loads(b["policy"])).managed:
        return None
    row = c.execute("SELECT digest FROM requests WHERE scope = 'batch-prepare' AND key = ?", (b["name"],)).fetchone()
    release = request_digest({"authority": b["authority"], "lanes": RELEASE_FORM, "policy_digest": b["policy_digest"]})
    return "release" if row is not None and row["digest"] == release else "landing"


def landing_lane(c, b):
    """The one batch lane of a landing batch: the managed lane's name and its staged tip."""
    return c.execute("SELECT name, frozen FROM lanes WHERE batch = ? ORDER BY position", (b["name"],)).fetchone()


def refuse_trusted_managed_lanes(ctx, b, command, allow=()):
    """Refuse to operate a batch once its authority trusts a managed-lane policy.

    A batch records a batch-lane policy at prepare, so its gated paths already
    stop on the digest change; this also stops the ungated writes, so that a
    batch never keeps running beside a trusted opt-in to managed lanes. A
    batch prepared under the managed-lane policy itself (``managed_batch_kind``)
    passes only for the commands its kind names in ``allow``: the release
    batch for release planning, the landing batch for its stage and staging
    planning.
    """
    from .verifier import current_trust, trusted_policy

    trusted = current_trust(ctx.store.connection, b["authority"])
    if trusted is None:
        return
    policy = trusted_policy(ctx, trusted["digest"])
    if lane_mode(policy).managed:
        kind = managed_batch_kind(ctx.store.connection, b)
        if kind is not None and kind in allow:
            return
        data = {"lanes": dict(policy["lanes"]), "trusted_digest": trusted["digest"]}
        if kind == "landing":
            raise Failure("blocked", "unsupported", f"batch {b['name']!r} is the landing batch of one staged managed lane under managed-lane mode; {command} does not apply to it (only stage, staging planning, run, check and promote do)", data)
        if kind == "release":
            raise Failure("blocked", "unsupported", f"batch {b['name']!r} is a release batch under managed-lane mode; {command} does not apply to it (only release planning, run, check and promote do)", data)
        raise Failure("blocked", "unsupported", f"the trusted policy for {b['authority']} opts in to managed-lane mode, which {command} does not implement for batch {b['name']!r} in this version; trust a policy without [lanes] to continue the batch", data)


def load_lane(c, batch, lane):
    row = c.execute("SELECT * FROM lanes WHERE batch = ? AND name = ?", (batch, lane)).fetchone()
    if row is None:
        raise invalid(f"unknown lane {lane!r} in batch {batch!r}")
    return row


def load_task(c, batch, task):
    row = c.execute("SELECT * FROM tasks WHERE batch = ? AND name = ?", (batch, task)).fetchone()
    if row is None:
        raise invalid(f"unknown task {task!r} in batch {batch!r}")
    return row


def batch_summary(row, repeated):
    policy = json.loads(row["policy"])
    managed = managed_topology(policy)
    common = {"batch": row["name"], "project": row["project"], "authority": row["authority"], "mirror": row["mirror"], "base": row["base"], "base_ref": refs(row["name"])["base"], "policy_digest": row["policy_digest"], "policy_trust": "untrusted", "excluded": policy.get("assembly", {}).get("excluded", []), "repeated": repeated}
    if managed is not None:
        return {**common, "topology": managed.topology, "target": managed.target}
    return {**common, "staging": row["staging"], "release": row["release"], "release_base": row["release_base"] or None, "staging_gate": {"scope": policy["gates"]["staging"]["scope"], "mode": policy["gates"]["staging"]["mode"]}}


def _guard_trunk_provenance(ctx, authority, target, head):
    """Require recorded trunk history and no unresolved landing before refresh."""
    target_ref = f"refs/heads/{target}"
    pending = ctx.store.connection.execute(
        "SELECT id FROM promotions WHERE repository=? AND target=? AND state IN ('intent', 'ambiguous') ORDER BY created LIMIT 1",
        (str(authority), target_ref),
    ).fetchone()
    if pending is not None:
        raise Failure("blocked", "promotion-in-flight", f"{target_ref} has unresolved promotion {pending['id']}; refusing to refresh the batch mirror", {"target": target_ref, "promotion_id": pending["id"]})
    try:
        provenance.assert_unparked(ctx.store, str(authority), target_ref)
        return provenance.verify_release_history(
            ctx, Path(authority), str(authority), target_ref, head, required=True,
        )
    except provenance.ProvenanceError as exc:
        baseline = None
        try:
            baseline = provenance.get_active_baseline(ctx.store, str(authority), target_ref)
        except (ValueError, TypeError):
            baseline = provenance.active_baseline_identity(ctx.store, str(authority), target_ref)
        if provenance.active_park(ctx.store, str(authority), target_ref) is None:
            provenance.park(
                ctx.store, str(authority), target_ref,
                expected_head=exc.expected_head or (baseline["record"]["baseline_head"] if baseline and "record" in baseline else None),
                observed_head=exc.observed_head or head, baseline=baseline, reason=exc.code,
            )
        raise Failure("blocked", exc.code, f"{target_ref} is parked before a batch mirror refresh: {exc}", {"target": target_ref, "observed_head": head}) from exc
    except (ValueError, TypeError) as exc:
        baseline = None
        try:
            baseline = provenance.get_active_baseline(ctx.store, str(authority), target_ref)
        except (ValueError, TypeError):
            baseline = provenance.active_baseline_identity(ctx.store, str(authority), target_ref)
        if provenance.active_park(ctx.store, str(authority), target_ref) is None:
            provenance.park(ctx.store, str(authority), target_ref,
                            expected_head=baseline["record"]["baseline_head"] if baseline and "record" in baseline else None,
                            observed_head=head, baseline=baseline, reason="active provenance state is corrupt")
        raise Failure("blocked", "provenance-corrupt", f"{target_ref} has corrupt provenance state and is parked before a batch mirror refresh", {"target": target_ref}) from exc


def _guard_staging_provenance(ctx, authority, branch, head):
    """Check an enrolled integration head before a mirror refresh or protected write."""
    target_ref = f"refs/heads/{branch}"
    try:
        provenance.assert_unparked(ctx.store, str(authority), target_ref)
        baseline = provenance.get_active_baseline(ctx.store, str(authority), target_ref)
        if baseline is None:
            return {"status": "unsupported", "reason": "baseline-not-configured"}
        return provenance.verify_staged_history(
            ctx.store, Path(authority), str(authority), target_ref, head, required=True, ctx=ctx,
        )
    except provenance.ProvenanceError as exc:
        baseline = None
        try:
            baseline = provenance.get_active_baseline(ctx.store, str(authority), target_ref)
        except (ValueError, TypeError):
            baseline = provenance.active_baseline_identity(ctx.store, str(authority), target_ref)
        if provenance.active_park(ctx.store, str(authority), target_ref) is None:
            provenance.park(
                ctx.store, str(authority), target_ref,
                expected_head=baseline["record"]["baseline_head"] if baseline and "record" in baseline else None,
                observed_head=head, baseline=baseline, reason=exc.code,
            )
        baseline_info = None if baseline is None else {
            "record_id": baseline["record"]["id"] if "record" in baseline else baseline.get("record_id"),
            "version": baseline["version"],
        }
        raise Failure("blocked", exc.code, f"{target_ref} is parked before a mirror refresh or protected write: {exc}", {
            "target": target_ref, "observed_head": head,
            "baseline": baseline_info,
        }) from exc
    except (ValueError, TypeError) as exc:
        baseline = None
        try:
            baseline = provenance.get_active_baseline(ctx.store, str(authority), target_ref)
        except (ValueError, TypeError):
            baseline = provenance.active_baseline_identity(ctx.store, str(authority), target_ref)
        provenance.park(
            ctx.store, str(authority), target_ref,
                expected_head=baseline["record"]["baseline_head"] if baseline and "record" in baseline else None,
            observed_head=head, baseline=baseline, reason="active provenance state is corrupt",
        )
        raise Failure("blocked", "provenance-corrupt", f"{target_ref} has corrupt provenance state and is parked before a mirror refresh or protected write", {"target": target_ref}) from exc


def prepare(ctx, batch, lanes, authority, source=None):
    check_name(batch, "batch")
    if type(lanes) is not list or not lanes or len(set(lanes)) != len(lanes):
        raise invalid("--lanes: expected a nonempty comma-separated list without duplicates")
    for lane in lanes:
        check_name(lane, "lane")
    try:
        gitops.version()
    except ValueError as exc:
        raise Failure("invalid", "unsupported-git", str(exc)) from exc
    authority = Path(authority)
    if not authority.is_absolute():
        raise invalid("--authority must be an absolute path to a local bare repository")
    if not authority.is_dir():
        raise invalid(f"authority does not exist or is not a directory: {authority}")
    authority = authority.resolve(strict=True)
    if not gitops.is_bare(authority):
        raise invalid(f"authority is not a bare Git repository: {authority}")
    if source is None:
        source = (ctx.directory / "starlings.toml").read_bytes()
    policy = parse(source.decode("utf-8"))
    digest = hashlib.sha256(source).hexdigest()
    landing = None
    if lane_mode(policy).managed and lanes != RELEASE_FORM:
        # Managed lanes are durable across batches; batch lanes would silently
        # substitute the 0.2 behaviour for the opted-in mode. Only the release
        # batch and the landing batch of one staged managed lane exist here.
        if len(lanes) == 1:
            repeated = _repeated_landing(ctx, batch, lanes[0], authority, digest)
            if repeated is not None:
                return "ok", repeated
            from . import managed_lanes
            landing = managed_lanes.landing_source(ctx, authority, lanes[0], digest)
        if landing is None:
            raise Failure("blocked", "unsupported", "this policy opts in to managed-lane mode ([lanes] mode = \"managed\"), under which batch prepare has no batch lanes: it accepts only --lanes release (a release batch) or the name or ID of one managed lane with an open stage (that lane's landing batch); remove [lanes] to use batch lanes", {"lanes": dict(policy["lanes"])})
        lanes = [landing["lane"]]
    managed = managed_topology(policy)
    if managed is None:
        staging, release = policy["staging"], policy["release"]
        target = staging
    else:
        staging, release = "", managed.target
        target = managed.target
    mirror = gitops.init_mirror(ctx.root / "mirrors" / (hashlib.sha256(str(authority).encode("utf-8")).hexdigest() + ".git"))
    before = gitops.resolve(authority, f"refs/heads/{target}")
    if managed is None:
        _guard_staging_provenance(ctx, authority, staging, before)
    else:
        _guard_trunk_provenance(ctx, authority, target, before)
    gitops.fetch(mirror, authority, "+refs/heads/*:refs/remotes/authority/*")
    after = gitops.resolve(authority, f"refs/heads/{target}")
    if managed is None:
        _guard_staging_provenance(ctx, authority, staging, after)
    else:
        _guard_trunk_provenance(ctx, authority, target, after)
    if before != after:
        raise Failure("stale", "stale", f"{target!r} moved while the batch mirror refreshed; nothing was written", {"target": target, "before": before, "after": after})
    base = gitops.resolve(mirror, f"refs/remotes/authority/{target}")
    if base is None:
        raise invalid(f"authority has no configured target branch refs/heads/{target}")
    release_base = (gitops.resolve(mirror, f"refs/remotes/authority/{release}") or "") if managed is None else base
    request = {"authority": str(authority), "lanes": lanes, "policy_digest": digest}
    if landing is not None:
        if base != landing["target_head"]:
            raise Failure("stale", "target-moved", f"{target!r} is {base}, not the head {landing['target_head']} lane {landing['lane']!r} was staged against; refresh the lane and land the refreshed stage. Nothing was written", {"landing": landing, "target_head": base})
        # Bring the staged tip into the batch mirror without trusting a later lane ref value.
        scratch = f"refs/starlings/@landing/{batch}"
        gitops.fetch(mirror, authority, f"+{landing['lane_ref']}:{scratch}")
        if gitops.ref_value(mirror, scratch) != landing["tip"]:
            raise Failure("stale", "stale-source", f"{landing['lane_ref']} moved away from the staged tip {landing['tip']} while the batch mirror refreshed; nothing was written", {"landing": landing})
        request["landing"] = landing["stage_id"]
    now = int(ctx.store.clock())
    with ctx.store.transaction() as c:
        try:
            repeated = ctx.store.request(c, "batch-prepare", batch, request)
        except RequestConflict as exc:
            raise Failure("conflict", "conflict", f"batch {batch!r} already exists with different authority, lanes or policy") from exc
        if not repeated:
            c.execute("INSERT INTO batches(name, project, authority, mirror, staging, release, policy_digest, policy, base, release_base, created) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (batch, policy["project"], str(authority), str(mirror), staging, release, digest, json.dumps(policy, sort_keys=True), base, release_base, now))
            for position, lane in enumerate(lanes):
                if landing is None:
                    c.execute("INSERT INTO lanes(batch, name, position, tip) VALUES (?, ?, ?, ?)", (batch, lane, position, base))
                else:
                    # The staged lane is already assembled, reviewed and frozen by its stage.
                    c.execute("INSERT INTO lanes(batch, name, position, tip, frozen) VALUES (?, ?, ?, ?, ?)", (batch, lane, position, landing["tip"], landing["tip"]))
        row = load_batch(c, batch)
    ref = refs(batch)["base"]
    if gitops.ref_value(mirror, ref) != row["base"]:
        gitops.update_ref(mirror, ref, row["base"], gitops.ref_value(mirror, ref) or gitops.zero(mirror))
    result = {**batch_summary(row, repeated), "lanes": lanes}
    if landing is not None:
        frozen_ref = refs(batch)["frozen"](landing["lane"])
        current = gitops.ref_value(mirror, frozen_ref)
        if current != landing["tip"] and not gitops.update_ref(mirror, frozen_ref, landing["tip"], current or gitops.zero(mirror), f"starlings: landing {batch}/{landing['lane']}"):
            raise Failure("stale", "stale", f"{frozen_ref} moved concurrently")
        result["landing"] = _landing_view(landing, frozen_ref)
    return "ok", result


def _landing_view(landing, frozen_ref):
    return {"lane": landing["lane"], "lane_id": landing["lane_id"], "stage_id": landing["stage_id"], "tip": landing["tip"],
            "target_ref": landing["target_ref"], "target_head": landing["target_head"], "frozen_ref": frozen_ref}


def _repeated_landing(ctx, batch, lane, authority, digest):
    """The summary of an existing landing batch for the same lane, authority and policy, or None.

    A repeated prepare returns the recorded batch even after its stage has
    landed; any other existing batch under the name falls through to the
    ordinary idempotency check.
    """
    c = ctx.store.connection
    row = c.execute("SELECT * FROM batches WHERE name = ?", (batch,)).fetchone()
    if row is None or row["authority"] != str(authority) or row["policy_digest"] != digest or managed_batch_kind(c, row) != "landing":
        return None
    own = landing_lane(c, row)
    identity = c.execute("SELECT id, name FROM lane_identities WHERE authority = ? AND name = ?", (row["authority"], own["name"])).fetchone()
    if lane not in (own["name"], identity["id"] if identity is not None else None):
        return None
    stage = c.execute("SELECT id FROM lane_stages WHERE lane_id = ? AND tip = ? AND target_head = ? ORDER BY created DESC, rowid DESC LIMIT 1",
                      (identity["id"] if identity is not None else None, own["frozen"], row["base"])).fetchone()
    landing = {"lane": own["name"], "lane_id": identity["id"] if identity is not None else None, "stage_id": stage["id"] if stage is not None else None,
               "tip": own["frozen"], "target_ref": f"refs/heads/{row['staging']}", "target_head": row["base"]}
    return {**batch_summary(row, True), "lanes": [own["name"]], "landing": _landing_view(landing, refs(batch)["frozen"](own["name"]))}


def assign(ctx, batch, task, lane, owner, after):
    check_name(task, "task")
    check_text(owner, "--owner")
    after = list(after or [])
    for prerequisite in after:
        check_name(prerequisite, "--after")
    if len(set(after)) != len(after) or task in after:
        raise invalid("--after: prerequisites must be distinct and must not name the task itself")
    refuse_trusted_managed_lanes(ctx, load_batch(ctx.store.connection, batch), "task assign")
    with ctx.store.transaction() as c:
        b = load_batch(c, batch)
        load_lane(c, batch, lane)
        worktree = ctx.root / "worktrees" / batch / task
        branch = f"starlings/{batch}/{task}"
        try:
            repeated = ctx.store.request(c, "task-assign", f"{batch}/{task}", {"lane": lane, "owner": owner, "after": after})
        except RequestConflict as exc:
            existing = load_task(c, batch, task)
            raise Failure("conflict", "claimed", f"task {task!r} is already claimed by {existing['owner']!r} in lane {existing['lane']!r}") from exc
        if not repeated:
            for prerequisite in after:
                if c.execute("SELECT 1 FROM tasks WHERE batch = ? AND name = ?", (batch, prerequisite)).fetchone() is None:
                    raise invalid(f"--after {prerequisite!r}: prerequisites must already be assigned in this batch")
            seq = c.execute("SELECT COALESCE(MAX(seq), 0) + 1 FROM tasks WHERE batch = ?", (batch,)).fetchone()[0]
            c.execute("INSERT INTO tasks(batch, name, lane, owner, seq, worktree, branch, state) VALUES (?, ?, ?, ?, ?, ?, ?, 'assigned')", (batch, task, lane, owner, seq, str(worktree), branch))
            for position, prerequisite in enumerate(after):
                c.execute("INSERT INTO dependencies(batch, task, prerequisite, position) VALUES (?, ?, ?, ?)", (batch, task, prerequisite, position))
        row = load_task(c, batch, task)
    worktree.parent.mkdir(mode=0o700, exist_ok=True)
    gitops.add_worktree(Path(b["mirror"]), worktree, branch, b["base"])
    return "ok", {"batch": batch, "task": task, "lane": lane, "owner": owner, "after": after, "seq": row["seq"], "worktree": str(worktree), "branch": branch, "base": b["base"], "mirror": b["mirror"], "repeated": repeated}


def dependencies(c, batch, task):
    return c.execute("SELECT d.prerequisite, d.head AS declared, d.position, p.lane, p.state, p.head FROM dependencies d JOIN tasks p ON p.batch = d.batch AND p.name = d.prerequisite WHERE d.batch = ? AND d.task = ? ORDER BY d.position", (batch, task)).fetchall()


def handoff(ctx, batch, task, head, review, prerequisites):
    check_object(head, "--head")
    check_text(review, "--review")
    given = {}
    for item in prerequisites or []:
        prerequisite, _, sha = item.partition("=")
        check_name(prerequisite, "--prerequisite")
        check_object(sha, "--prerequisite")
        if prerequisite in given:
            raise invalid(f"--prerequisite {prerequisite!r} given more than once")
        given[prerequisite] = sha
    refuse_trusted_managed_lanes(ctx, load_batch(ctx.store.connection, batch), "task handoff")
    with ctx.store.transaction() as c:
        b = load_batch(c, batch)
        t = load_task(c, batch, task)
        declared = [row["prerequisite"] for row in dependencies(c, batch, task)]
    mirror = Path(b["mirror"])
    if gitops.resolve(mirror, head) != head:
        raise invalid(f"--head {head} is not a commit in the coordinator object store {mirror}")
    if not gitops.is_ancestor(mirror, b["base"], head):
        raise invalid(f"--head {head} does not descend from batch base {b['base']}")
    same = t["head"] == head and t["review"] == review and {row["prerequisite"]: row["declared"] for row in dependencies_rows(ctx, batch, task)} == {p: given.get(p) for p in declared} and set(given) <= set(declared)
    if t["state"] in ("pending", "included", "staged"):
        if same:
            return "ok", task_view(ctx, batch, task, repeated=True)
        raise Failure("conflict", "conflict", f"task {task!r} is already {t['state']}; its handoff cannot change")
    ref = refs(batch)["task"](task)
    current = gitops.ref_value(mirror, ref)
    if current != head and not gitops.update_ref(mirror, ref, head, current or gitops.zero(mirror), f"starlings: handoff {batch}/{task}"):
        raise Failure("stale", "stale", f"retained task ref {ref} moved concurrently")
    with ctx.store.transaction() as c:
        reasons = [f"prerequisite {p!r} is declared with --after but no --prerequisite {p}=<sha> was given" for p in declared if p not in given]
        reasons += [f"--prerequisite {p!r} is not declared with --after at assignment" for p in given if p not in declared]
        for row in dependencies(c, batch, task):
            if row["prerequisite"] not in given:
                continue
            if row["head"] is None:
                reasons.append(f"prerequisite {row['prerequisite']!r} has not been handed off")
            elif row["head"] != given[row["prerequisite"]]:
                reasons.append(f"prerequisite {row['prerequisite']!r} head {given[row['prerequisite']]} does not match handed-off head {row['head']}")
        state = load_task(c, batch, task)["state"]
        if state in ("pending", "included", "staged"):
            raise Failure("conflict", "conflict", f"task {task!r} became {state} concurrently")
        c.execute("UPDATE tasks SET head = ?, review = ?, state = ?, reason = ?, park_kind = ? WHERE batch = ? AND name = ?", (head, review, "parked" if reasons else "handed-off", "; ".join(reasons) or None, "handoff" if reasons else None, batch, task))
        for prerequisite in declared:
            c.execute("UPDATE dependencies SET head = ? WHERE batch = ? AND task = ? AND prerequisite = ?", (given.get(prerequisite), batch, task, prerequisite))
    return ("parked" if reasons else "ok"), task_view(ctx, batch, task, repeated=same)


def dependencies_rows(ctx, batch, task):
    return ctx.store.connection.execute("SELECT prerequisite, head AS declared FROM dependencies WHERE batch = ? AND task = ?", (batch, task)).fetchall()


def task_view(ctx, batch, task, repeated=None):
    c = ctx.store.connection
    t = load_task(c, batch, task)
    b = load_batch(c, batch)
    ref = refs(batch)["task"](task)
    retained = gitops.ref_value(Path(b["mirror"]), ref) if t["head"] else None
    result = {"batch": batch, "task": task, "lane": t["lane"], "owner": t["owner"], "seq": t["seq"], "state": t["state"], "reason": t["reason"], "park_kind": t["park_kind"], "head": t["head"], "review": t["review"], "base": b["base"], "worktree": t["worktree"], "branch": t["branch"], "after": [row["prerequisite"] for row in dependencies(c, batch, task)], "prerequisites": {row["prerequisite"]: row["declared"] for row in dependencies(c, batch, task) if row["declared"]}, "included_commit": t["included_commit"], "included_position": t["included_position"], "candidate": t["candidate"], "retained_ref": ref if t["head"] else None, "retained_sha": retained, "retained": bool(t["head"]) and retained == t["head"]}
    if repeated is not None:
        result["repeated"] = repeated
    return result


def park(ctx, lease, batch, task, kind, reason):
    with ctx.store.transaction() as c:
        ctx.store.check(c, lease)
        c.execute("UPDATE tasks SET state = 'parked', park_kind = ?, reason = ? WHERE batch = ? AND name = ?", (kind, reason, batch, task))


def lane_lease(ctx, batch, lane, owner, seconds):
    try:
        return ctx.store.acquire(f"lane:{batch}/{lane}", owner, seconds)
    except LeaseHeld as exc:
        raise Failure("blocked", "lease-held", str(exc)) from exc


def release(ctx, lease, result):
    try:
        ctx.store.release(lease)
        result["lease_released"] = True
    except LeaseLost:
        result["lease_released"] = False


def lane_tip(ctx, b, lane_row):
    mirror = Path(b["mirror"])
    ref = refs(b["name"])["lane"](lane_row["name"])
    current = gitops.ref_value(mirror, ref)
    if current != lane_row["tip"] and not (current is None and lane_row["tip"] == b["base"]):
        intent = ctx.store.connection.execute("SELECT * FROM include_intents WHERE batch = ? AND lane = ?", (b["name"], lane_row["name"])).fetchone()
        detail = f"; an include intent for task {intent['task']!r} expected {intent['old'] or 'no ref'} or {intent['new']}" if intent else "; no include intent explains the difference"
        raise Failure("stale", "lane-diverged", f"{ref} is {current} but the journal records {lane_row['tip']}{detail}; nothing was written")
    return ref, current


def finish_include(tx, batch, lane, task, commit, resolution):
    position = tx.execute("SELECT COALESCE(MAX(included_position), 0) + 1 FROM tasks WHERE batch = ? AND lane = ?", (batch, lane)).fetchone()[0]
    tx.execute("UPDATE tasks SET state = 'included', reason = NULL, park_kind = NULL, included_commit = ?, included_position = ? WHERE batch = ? AND name = ?", (commit, position, batch, task))
    tx.execute("UPDATE lanes SET tip = ? WHERE batch = ? AND name = ?", (commit, batch, lane))
    if resolution is not None:
        tx.execute("INSERT INTO resolutions(batch, lane, task, head, review, lane_parent, ref) VALUES (?, ?, ?, ?, ?, ?, ?)", (batch, lane, task, *resolution))


def reconcile_lane(ctx, lease, b, lane, strict=True, *, _service_fence=None, _action_sink=None):
    from . import promotion
    mirror = Path(b["mirror"])
    ref = refs(b["name"])["lane"](lane)
    actions = promotion.reconcile_target(
        ctx, lease, str(mirror), ref, _service_fence=_service_fence,
        _service_batch=b["name"] if _service_fence is not None else None,
        _service_authority=b["authority"] if _service_fence is not None else None,
        _action_sink=_action_sink,
    )
    intent = ctx.store.connection.execute("SELECT * FROM include_intents WHERE batch = ? AND lane = ?", (b["name"], lane)).fetchone()
    if intent is not None:
        actual = gitops.ref_value(mirror, ref) or ""
        action = {"kind": "include", "lane": lane, "task": intent["task"], "old": intent["old"] or None, "new": intent["new"], "observed": actual or None}
        if actual in (intent["new"], intent["old"]):
            promotion._recovery_before_effect(_service_fence, {"kind": "lane", "id": lane}, lease)
            with ctx.store.transaction() as tx:
                ctx.store.check(tx, lease)
                if actual == intent["new"]:
                    finish_include(tx, b["name"], lane, intent["task"], intent["new"], tuple(json.loads(intent["resolution"])) if intent["resolution"] else None)
                tx.execute("DELETE FROM include_intents WHERE batch = ? AND lane = ?", (b["name"], lane))
            if _service_fence is not None:
                outcome = "finished" if actual == intent["new"] else "dropped"
                if not _service_fence.confirm_include(lane, intent["task"], intent["old"], intent["new"], outcome, lease):
                    raise Failure("stale", "recovery-fence", "lane recovery transition could not be confirmed; recovery is parked", action)
            action["action"] = "finished" if actual == intent["new"] else "dropped"
        else:
            action["action"] = "diverged"
        actions.append(action)
        if _action_sink is not None:
            _action_sink.append(action)
    if strict:
        promotion.ensure_unparked(ctx.store.connection, str(mirror), ref)
    return actions


def identity(policy):
    chosen = policy.get("identity")
    return (chosen["name"], chosen["email"]) if chosen else None


def batch_identity(b):
    return identity(json.loads(b["policy"]))


def task_gate(b):
    gate = json.loads(b["policy"])["gates"]["task"]
    return gate["scope"] != "none" or gate.get("approvals", 0) > 0


def task_entry(c, batch, t):
    return (t["name"], t["lane"], t["head"], t["review"], tuple((row["prerequisite"], row["declared"]) for row in dependencies(c, batch, t["name"])))


def task_candidate(ctx, lease, b, t, ref, current, tip, commit, tree, parents, resolution=None):
    mirror = Path(b["mirror"])
    batch = b["name"]
    if current is None:
        if not gitops.update_ref(mirror, ref, tip, gitops.zero(mirror), f"starlings: lane {batch}/{t['lane']}"):
            raise Failure("stale", "stale", f"{ref} moved concurrently; nothing was recorded")
    c = ctx.store.connection
    candidate = Candidate(b["project"], b["authority"], ref, tip, tuple(parents), tree, commit)
    assembly = Assembly(candidate.id, batch, (t["lane"],), (task_entry(c, batch, t),), ((t["lane"], t["name"], resolution[0], resolution[1]),) if resolution else ())
    candidate_ref = refs(batch)["candidate"](candidate.id)
    retained = gitops.ref_value(mirror, candidate_ref)
    if retained != commit and not gitops.update_ref(mirror, candidate_ref, commit, retained or gitops.zero(mirror), f"starlings: task candidate {candidate.id}"):
        raise Failure("stale", "stale", f"{candidate_ref} moved concurrently")
    with ctx.store.transaction() as tx:
        ctx.store.check(tx, lease)
        tx.execute("UPDATE task_candidates SET state = 'stale' WHERE batch = ? AND task = ? AND state = 'pending' AND id != ?", (batch, t["name"], candidate.id))
        tx.execute("INSERT OR IGNORE INTO task_candidates(id, batch, lane, task, base, commit_sha, ref, state, resolution, record, assembly_id, assembly, created) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?)", (candidate.id, batch, t["lane"], t["name"], tip, commit, candidate_ref, json.dumps(resolution) if resolution else None, json.dumps(candidate.to_dict(), sort_keys=True), assembly.id, json.dumps(assembly.to_dict(), sort_keys=True), ctx.store.clock()))
        tx.execute("UPDATE task_candidates SET state = 'pending' WHERE id = ?", (candidate.id,))
        tx.execute("UPDATE tasks SET state = 'pending', reason = NULL, park_kind = NULL WHERE batch = ? AND name = ?", (batch, t["name"]))
    return {"task": t["name"], "head": t["head"], "candidate_id": candidate.id, "candidate": candidate.to_dict(), "assembly_id": assembly.id, "assembly": assembly.to_dict(), "ref": candidate_ref, "commit": commit, "base": tip, "target": ref}


def pending_task(ctx, lease, b, t, tip):
    c = ctx.store.connection
    row = c.execute("SELECT * FROM task_candidates WHERE batch = ? AND task = ? AND state = 'pending' ORDER BY created DESC", (b["name"], t["name"])).fetchone()
    if row is not None and row["base"] == tip:
        record = json.loads(row["record"])
        return {"task": t["name"], "head": t["head"], "candidate_id": row["id"], "candidate": record, "assembly_id": row["assembly_id"], "assembly": json.loads(row["assembly"]), "ref": row["ref"], "commit": row["commit_sha"], "base": row["base"], "target": record["target"], "repeated": True}
    with ctx.store.transaction() as tx:
        ctx.store.check(tx, lease)
        tx.execute("UPDATE task_candidates SET state = 'stale' WHERE batch = ? AND task = ? AND state = 'pending'", (b["name"], t["name"]))
        tx.execute("UPDATE tasks SET state = 'handed-off' WHERE batch = ? AND name = ? AND state = 'pending'", (b["name"], t["name"]))
    return None


def excluded_globs(b):
    return json.loads(b["policy"]).get("assembly", {}).get("excluded", [])


def excluded_paths(b, old, new):
    globs = excluded_globs(b)
    if not globs:
        return []
    return [path for path in gitops.changed_paths(Path(b["mirror"]), old, new) if any(fnmatchcase(path, pattern) for pattern in globs)]


def declared(c, batch, task):
    seen, stack = set(), [task]
    while stack:
        for row in c.execute("SELECT prerequisite FROM dependencies WHERE batch = ? AND task = ?", (batch, stack.pop())).fetchall():
            if row["prerequisite"] not in seen:
                seen.add(row["prerequisite"])
                stack.append(row["prerequisite"])
    return seen


def undeclared(c, b, head, allowed, contained=()):
    mirror = Path(b["mirror"])
    result = []
    for row in c.execute("SELECT name, head FROM tasks WHERE batch = ? AND head IS NOT NULL ORDER BY seq", (b["name"],)).fetchall():
        if row["name"] in allowed or row["head"] == b["base"] or not gitops.is_ancestor(mirror, row["head"], head):
            continue
        if any(gitops.is_ancestor(mirror, row["head"], other) for other in contained):
            continue
        result.append(row["name"])
    return result


def undeclared_reason(names):
    return "head contains undeclared task content from " + ", ".join(repr(name) for name in names) + "; declare them with --after or remove them"


def include(ctx, lease, b, lane, task, ref, current, commit, resolution=None):
    mirror = Path(b["mirror"])
    info = {"batch": b["name"], "lane": lane, "task": task, "old": current, "new": commit}
    with ctx.store.transaction() as c:
        ctx.store.check(c, lease)
        c.execute("INSERT INTO include_intents(batch, lane, task, old, new, resolution, created) VALUES (?, ?, ?, ?, ?, ?, ?)", (b["name"], lane, task, current or "", commit, json.dumps(resolution) if resolution is not None else None, ctx.store.clock()))
    ctx.hook("include-before-write", info)
    if not gitops.update_ref(mirror, ref, commit, current or gitops.zero(mirror), f"starlings: include {b['name']}/{task}"):
        with ctx.store.transaction() as c:
            c.execute("DELETE FROM include_intents WHERE batch = ? AND lane = ?", (b["name"], lane))
        raise Failure("stale", "stale", f"{ref} moved concurrently; nothing was recorded")
    ctx.hook("include-after-write", info)
    with ctx.store.transaction() as c:
        finish_include(c, b["name"], lane, task, commit, resolution)
        c.execute("DELETE FROM include_intents WHERE batch = ? AND lane = ?", (b["name"], lane))


def assemble(ctx, batch, lane, owner=None, seconds=600):
    owner = owner or default_owner()
    c = ctx.store.connection
    b = load_batch(c, batch)
    refuse_trusted_managed_lanes(ctx, b, "batch assemble")
    if load_lane(c, batch, lane)["frozen"]:
        raise Failure("blocked", "frozen", f"lane {lane!r} is frozen; further assembly is refused")
    lease = lane_lease(ctx, batch, lane, owner, seconds)
    result = {"batch": batch, "lane": lane, "included": [], "parked": [], "waiting": []}
    gated = task_gate(b)
    try:
        ctx.hook("lane-lease", {"batch": batch, "lane": lane})
        recovery = reconcile_lane(ctx, lease, b, lane)
        if recovery:
            result["recovery"] = recovery
        lane_row = load_lane(c, batch, lane)
        if lane_row["frozen"]:
            raise Failure("blocked", "frozen", f"lane {lane!r} is frozen; further assembly is refused")
        ref, current = lane_tip(ctx, b, lane_row)
        tip = lane_row["tip"]
        mirror = Path(b["mirror"])
        for name in [row["name"] for row in c.execute("SELECT name FROM tasks WHERE batch = ? AND lane = ? ORDER BY seq", (batch, lane))]:
            t = load_task(c, batch, name)
            if t["state"] in ("included", "staged"):
                continue
            if t["state"] == "pending":
                waiting = pending_task(ctx, lease, b, t, tip)
                if waiting is not None:
                    result["pending"] = waiting
                    break
                t = load_task(c, batch, name)
            if t["state"] == "assigned":
                result["waiting"].append(name)
                continue
            if t["state"] == "parked" and t["park_kind"] == "handoff":
                result["parked"].append({"task": name, "kind": "handoff", "reason": t["reason"]})
                continue
            reasons = []
            for row in dependencies(c, batch, name):
                if row["declared"] is None or row["head"] != row["declared"]:
                    reasons.append(f"prerequisite {row['prerequisite']!r} head no longer matches the handed-off prerequisite SHA")
                elif row["lane"] == lane and row["state"] not in ("included", "staged"):
                    reasons.append(f"prerequisite {row['prerequisite']!r} is not yet included in lane {lane!r}")
                elif row["lane"] != lane and row["state"] != "staged":
                    reasons.append(f"prerequisite {row['prerequisite']!r} in lane {row['lane']!r} is not yet staged into {b['staging']!r}")
            hidden = undeclared(c, b, t["head"], declared(c, batch, name) | {name})
            if hidden:
                reasons.append(undeclared_reason(hidden))
            if reasons:
                park(ctx, lease, batch, name, "dependency", "; ".join(reasons))
                result["parked"].append({"task": name, "kind": "dependency", "reason": "; ".join(reasons), **({"undeclared": hidden} if hidden else {})})
                continue
            hits = excluded_paths(b, b["base"], t["head"])
            if hits:
                reason = "touches excluded paths: " + ", ".join(hits)
                park(ctx, lease, batch, name, "excluded", reason)
                result["parked"].append({"task": name, "kind": "excluded", "reason": reason, "paths": hits})
                continue
            tree, conflicts = gitops.merge(mirror, tip, t["head"])
            if conflicts:
                reason = "merge conflict with lane tip in: " + ", ".join(conflicts)
                park(ctx, lease, batch, name, "conflict", reason)
                result["parked"].append({"task": name, "kind": "conflict", "reason": reason, "paths": conflicts, "lane_tip": tip})
                continue
            commit = gitops.commit_tree(mirror, tree, (tip, t["head"]), f"starlings: include {name} in {batch}/{lane}\n\nTask-Head: {t['head']}\nReview: {t['review']}\n", b["created"], batch_identity(b))
            if gated:
                result["pending"] = task_candidate(ctx, lease, b, t, ref, current, tip, commit, tree, (tip, t["head"]))
                break
            include(ctx, lease, b, lane, name, ref, current, commit)
            result["included"].append({"task": name, "head": t["head"], "commit": commit})
            tip = current = commit
        result["tip"] = tip
        result["ref"] = ref
    except LeaseLost as exc:
        raise Failure("stale", "lease-lost", str(exc)) from exc
    finally:
        release(ctx, lease, result)
    if "pending" in result:
        task_gate_policy = json.loads(b["policy"])["gates"]["task"]
        gate_note = "recorded approval authorization" if task_gate_policy["scope"] == "none" else "verification and promotion"
        result["note"] = f"task gate scope is {task_gate_policy['scope']}; task {result['pending']['task']!r} awaits {gate_note} before {result['ref']} advances"
        return "pending", result
    return ("parked" if result["parked"] else "ok"), result


def resolve(ctx, batch, lane, task, head, review, owner=None, seconds=600):
    owner = owner or default_owner()
    check_object(head, "--head")
    c = ctx.store.connection
    b = load_batch(c, batch)
    refuse_trusted_managed_lanes(ctx, b, "lane resolve")
    mirror = Path(b["mirror"])
    t = load_task(c, batch, task)
    if t["lane"] != lane:
        raise invalid(f"task {task!r} is not in lane {lane!r}")
    existing = c.execute("SELECT * FROM resolutions WHERE batch = ? AND lane = ? AND task = ?", (batch, lane, task)).fetchone()
    if existing is not None:
        if existing["head"] == head and existing["review"] == review:
            return "ok", {**task_view(ctx, batch, task, repeated=True), "resolution": dict(existing)}
        raise Failure("conflict", "conflict", f"task {task!r} already has a recorded resolution {existing['head']}")
    if t["state"] != "parked" or t["park_kind"] != "conflict":
        raise invalid(f"task {task!r} is not parked on a lane conflict")
    if load_lane(c, batch, lane)["frozen"]:
        raise Failure("blocked", "frozen", f"lane {lane!r} is frozen")
    if gitops.resolve(mirror, head) != head:
        raise invalid(f"--head {head} is not a commit in the coordinator object store {mirror}")
    if review is None:
        reason = f"merge conflict awaiting a reviewed resolution; unreviewed resolution {head} was rejected"
        with ctx.store.transaction() as tx:
            tx.execute("UPDATE tasks SET reason = ? WHERE batch = ? AND name = ?", (reason, batch, task))
        return "parked", {**task_view(ctx, batch, task), "rejected_resolution": head}
    check_text(review, "--review")
    lease = lane_lease(ctx, batch, lane, owner, seconds)
    result = {}
    try:
        recovery = reconcile_lane(ctx, lease, b, lane)
        if recovery:
            result["recovery"] = recovery
        lane_row = load_lane(c, batch, lane)
        if lane_row["frozen"]:
            raise Failure("blocked", "frozen", f"lane {lane!r} is frozen")
        ref, current = lane_tip(ctx, b, lane_row)
        tip = lane_row["tip"]
        if not gitops.is_ancestor(mirror, tip, head) or not gitops.is_ancestor(mirror, t["head"], head):
            raise invalid(f"resolution {head} must have the current lane tip {tip} and task head {t['head']} as ancestors")
        hits = excluded_paths(b, tip, head)
        if hits:
            reason = f"merge conflict awaiting a reviewed resolution; resolution {head} was refused because it touches excluded paths: " + ", ".join(hits)
            park(ctx, lease, batch, task, "conflict", reason)
            result.update(task_view(ctx, batch, task))
            result.update({"kind": "excluded", "paths": hits, "rejected_resolution": head})
            return "parked", result
        hidden = undeclared(c, b, head, declared(c, batch, task) | {task}, (tip,))
        if hidden:
            reason = f"merge conflict awaiting a reviewed resolution; resolution {head} was refused: " + undeclared_reason(hidden)
            park(ctx, lease, batch, task, "conflict", reason)
            result.update(task_view(ctx, batch, task))
            result.update({"kind": "dependency", "undeclared": hidden, "rejected_resolution": head})
            return "parked", result
        resolution_ref = refs(batch)["resolution"](lane, task)
        retained = gitops.ref_value(mirror, resolution_ref)
        if retained != head and not gitops.update_ref(mirror, resolution_ref, head, retained or gitops.zero(mirror), f"starlings: resolution {batch}/{lane}/{task}"):
            raise Failure("stale", "stale", f"{resolution_ref} moved concurrently")
        if task_gate(b):
            result["pending"] = task_candidate(ctx, lease, b, load_task(c, batch, task), ref, current, tip, head, gitops.tree_of(mirror, head), gitops.parents_of(mirror, head), (head, review, tip, resolution_ref))
            result.update(task_view(ctx, batch, task))
            return "pending", result
        include(ctx, lease, b, lane, task, ref, current, head, (head, review, tip, resolution_ref))
        result.update(task_view(ctx, batch, task))
        result["resolution"] = dict(c.execute("SELECT * FROM resolutions WHERE batch = ? AND lane = ? AND task = ?", (batch, lane, task)).fetchone())
    except LeaseLost as exc:
        raise Failure("stale", "lease-lost", str(exc)) from exc
    finally:
        release(ctx, lease, result)
    return "ok", result


def left_out(c, batch, lane):
    return [{"task": row["name"], "state": row["state"], "reason": row["reason"]} for row in c.execute("SELECT name, state, reason FROM tasks WHERE batch = ? AND lane = ? AND state NOT IN ('included', 'staged') ORDER BY seq", (batch, lane)).fetchall()]


def freeze(ctx, batch, lane, owner=None, seconds=600):
    owner = owner or default_owner()
    c = ctx.store.connection
    b = load_batch(c, batch)
    refuse_trusted_managed_lanes(ctx, b, "batch freeze")
    mirror = Path(b["mirror"])
    lane_row = load_lane(c, batch, lane)
    frozen_ref = refs(batch)["frozen"](lane)
    if lane_row["frozen"]:
        return "ok", {"batch": batch, "lane": lane, "frozen": lane_row["frozen"], "frozen_ref": frozen_ref, "left_out": left_out(c, batch, lane), "repeated": True}
    lease = lane_lease(ctx, batch, lane, owner, seconds)
    result = {"batch": batch, "lane": lane}
    try:
        recovery = reconcile_lane(ctx, lease, b, lane)
        if recovery:
            result["recovery"] = recovery
        lane_row = load_lane(c, batch, lane)
        lane_tip(ctx, b, lane_row)
        tip = lane_row["tip"]
        current = gitops.ref_value(mirror, frozen_ref)
        if current != tip and not gitops.update_ref(mirror, frozen_ref, tip, current or gitops.zero(mirror), f"starlings: freeze {batch}/{lane}"):
            raise Failure("stale", "stale", f"{frozen_ref} moved concurrently")
        with ctx.store.transaction() as tx:
            ctx.store.check(tx, lease)
            tx.execute("UPDATE lanes SET frozen = ? WHERE batch = ? AND name = ? AND frozen IS NULL", (tip, batch, lane))
        result.update({"frozen": tip, "frozen_ref": frozen_ref, "left_out": left_out(c, batch, lane), "repeated": False})
    except LeaseLost as exc:
        raise Failure("stale", "lease-lost", str(exc)) from exc
    finally:
        release(ctx, lease, result)
    return "ok", result


def entries(c, batch, lanes):
    result = []
    for lane in lanes:
        for t in c.execute("SELECT * FROM tasks WHERE batch = ? AND lane = ? AND state IN ('included', 'staged') ORDER BY included_position", (batch, lane)).fetchall():
            result.append((t["name"], lane, t["head"], t["review"], tuple((row["prerequisite"], row["declared"]) for row in dependencies(c, batch, t["name"]))))
    resolutions = tuple((row["lane"], row["task"], row["head"], row["review"]) for lane in lanes for row in c.execute("SELECT * FROM resolutions r JOIN tasks t ON t.batch = r.batch AND t.name = r.task WHERE r.batch = ? AND r.lane = ? ORDER BY t.included_position", (batch, lane)).fetchall())
    return tuple(result), resolutions


def build(mirror, old, tips, lanes, batch, date, identity=None):
    current = old
    tree = gitops.tree_of(mirror, old)
    for lane, tip in zip(lanes, tips):
        tree, conflicts = gitops.merge(mirror, current, tip)
        if conflicts:
            return None, None, {"lane": lane, "paths": conflicts}
        if len(tips) > 1 and tip != current:
            current = gitops.commit_tree(mirror, tree, unique_parents((current, tip)), f"starlings: intermediate {batch} {lane}", date, identity)
    message = f"starlings: stage {batch} lanes {', '.join(lanes)}\n\n" + "".join(f"Lane-{lane}: {tip}\n" for lane, tip in zip(lanes, tips))
    return gitops.commit_tree(mirror, tree, unique_parents((old, *tips)), message, date, identity), tree, None


def finalize(tx, batch, candidate_id, names, now):
    """Record a landed staging candidate; a landing batch also ends its managed-lane stage ``landed`` here."""
    tx.execute("UPDATE candidates SET state = 'staged' WHERE id = ?", (candidate_id,))
    for name in names:
        tx.execute("UPDATE lanes SET staged_candidate = ? WHERE batch = ? AND name = ?", (candidate_id, batch, name))
        tx.execute("UPDATE tasks SET state = 'staged', candidate = ? WHERE batch = ? AND lane = ? AND state = 'included'", (candidate_id, batch, name))
    b = load_batch(tx, batch)
    if managed_batch_kind(tx, b) == "landing":
        from . import managed_lanes
        own = landing_lane(tx, b)
        managed_lanes.end_landed_stage(tx, b, own["name"], own["frozen"], now)


def landing_sources(c, b):
    """``(reasons, verify, found)`` for a landing batch's open stage; empty for any other batch."""
    if managed_batch_kind(c, b) != "landing":
        return [], [], {}
    from . import managed_lanes
    own = landing_lane(c, b)
    return managed_lanes.landing_reasons(c, b["authority"], own["name"], own["frozen"], b["base"], b["policy_digest"])


def record_candidate_provenance(ctx, candidate_id, *, evidence_refs=(), connection=None):
    """Record a candidate only after its commit is in the target's first-parent history."""
    tx = connection or ctx.store.connection
    row = tx.execute(
        "SELECT c.*, b.authority, b.staging, b.policy_digest FROM candidates c JOIN batches b ON b.name = c.batch WHERE c.id = ?",
        (candidate_id,),
    ).fetchone()
    if row is None:
        raise ValueError("cannot record provenance for an unknown staging candidate")
    if managed_topology(json.loads(tx.execute("SELECT policy FROM batches WHERE name = ?", (row["batch"],)).fetchone()["policy"])) is not None:
        raise ValueError("trunk-only batches record release candidate provenance through the trunk promotion path")
    authority, target_ref = row["authority"], f"refs/heads/{row['staging']}"
    first_parent_history = gitops.git(Path(authority), "rev-list", "--first-parent", target_ref).stdout.splitlines()
    if row["commit_sha"] not in first_parent_history:
        raise ValueError("staging candidate is not present in the authority target's first-parent history")
    return provenance.record_staged_candidate(
        ctx.store, Path(authority), authority=authority, target_ref=target_ref,
        base_head=row["base"], candidate_record=json.loads(row["record"]),
        assembly_record=json.loads(row["assembly"]), policy_digest=row["policy_digest"],
        evidence_refs=tuple(evidence_refs), connection=connection,
    )


def candidate_entry(row):
    return {"id": row["id"], "lanes": json.loads(row["lanes"]), "base": row["base"], "commit": row["commit_sha"], "parents": json.loads(row["record"])["parents"], "tree": json.loads(row["record"])["tree"], "ref": row["ref"], "assembly_id": row["assembly_id"], "assembly": json.loads(row["assembly"]), "candidate": json.loads(row["record"])}


def apply_resolution(ctx, b, old, tips, names, resolution, review, result):
    c = ctx.store.connection
    mirror = Path(b["mirror"])
    if gitops.resolve(mirror, resolution) != resolution:
        raise invalid(f"--resolution {resolution} is not a commit in the coordinator object store {mirror}")
    missing = [name for name, tip in zip(names, tips) if not gitops.is_ancestor(mirror, tip, resolution)]
    if missing:
        raise invalid(f"--resolution {resolution} must contain the frozen tips of lanes: {', '.join(missing)}")
    if not gitops.is_ancestor(mirror, old, resolution):
        raise Failure("stale", "stale", f"{b['staging']!r} moved to {old} since the resolution was made; resolve against the current staging head", result)
    own = set()
    for tip in tips:
        own.update(gitops.changed_paths(mirror, old, tip))
    globs = excluded_globs(b)
    hits = [path for path in gitops.changed_paths(mirror, old, resolution) if path not in own and any(fnmatchcase(path, pattern) for pattern in globs)]
    if hits:
        result["paths"] = hits
        raise Failure("blocked", "excluded", "staging resolution touches excluded paths not changed by the lanes: " + ", ".join(hits) + "; nothing was written", result)
    hidden = undeclared(c, b, resolution, set(), (old, *tips))
    if hidden:
        result["undeclared"] = hidden
        raise Failure("blocked", "undeclared-dependency", "staging resolution " + undeclared_reason(hidden) + "; nothing was written", result)
    tree = gitops.tree_of(mirror, resolution)
    message = f"starlings: stage {b['name']} lanes {', '.join(names)} with reviewed resolution\n\nResolution: {resolution}\nReview: {review}\n" + "".join(f"Lane-{lane}: {tip}\n" for lane, tip in zip(names, tips))
    return gitops.commit_tree(mirror, tree, unique_parents((old, *tips)), message, b["created"], batch_identity(b)), tree


def stage_write_admission(ctx, authority, target, owner, *, release_permit=None,
                          drain_capability=None, expected_head=None):
    """The admission check every write to an integration target passes while its target lease is taken.

    It refuses a write inside an open release window (``require_write_admission``)
    and a write that would overtake a queued durable stage request
    (``staging_queue.require_no_backlog``); both raise
    ``release_windows.WindowConflict``. ``stage`` and the atomic group stage
    (``group_publish.stage_group``) use the same check.
    """
    from . import staging_queue

    def admit(connection):
        release_windows.require_write_admission(
            ctx.store, str(authority), release_permit, connection=connection,
        )
        baseline = provenance.get_active_baseline(ctx.store, str(authority), target)
        staging_queue.require_no_backlog(
            connection, str(authority), drain_capability=drain_capability,
            store=ctx.store, child_id=owner, target=target,
            expected_head=expected_head,
            resource_version=baseline["version"] if baseline else 0,
        )
    return admit


def _guard_landing(c, b, result):
    """Under the target lease, refuse a landing batch whose managed-lane stage is no longer current."""
    reasons, _, found = landing_sources(c, b)
    if reasons:
        result["sources"] = found
        raise Failure("stale", "stale-source", "; ".join(reasons) + "; nothing was written", result)


def stage(ctx, batch, lanes, owner=None, seconds=600, resolution=None, review=None,
          allow_unprotected=False, *, _release_permit=None, _admitted_lease=None,
          _expected_head=None, _drain_capability=None):
    owner = owner or default_owner()
    c = ctx.store.connection
    b = load_batch(c, batch)
    refuse_trusted_managed_lanes(ctx, b, "batch stage", allow=("landing",))
    mirror, authority = Path(b["mirror"]), Path(b["authority"])
    policy = json.loads(b["policy"])
    if managed_topology(policy) is not None:
        raise Failure("blocked", "trunk-promotion-required", "trunk-only batches do not support staging writes; the release promotion path owns the configured trunk target", {"topology": "trunk-only", "target": policy["managed"]["target"], "target_ref": f"refs/heads/{policy['managed']['target']}"})
    if type(lanes) is not list or not lanes or len(set(lanes)) != len(lanes):
        raise invalid("--lanes: expected a nonempty comma-separated list without duplicates")
    if review is not None and resolution is None:
        raise invalid("--review applies only together with --resolution")
    if resolution is not None:
        check_object(resolution, "--resolution")
        if review is None:
            raise Failure("blocked", "unreviewed-resolution", f"staging resolution {resolution} has no --review; it was rejected and nothing was written")
        check_text(review, "--review")
    rows = sorted((load_lane(c, batch, lane) for lane in lanes), key=lambda row: row["position"])
    unfrozen = [row["name"] for row in rows if not row["frozen"]]
    if unfrozen:
        raise Failure("blocked", "not-frozen", f"lanes must be frozen before staging: {', '.join(unfrozen)}")
    if b["staging"] == b["release"]:
        raise invalid("staging and release branches must differ")
    policy = json.loads(b["policy"])
    gate = policy["gates"]["staging"]
    # A none-scope gate with an approval threshold is an active protected
    # gate: prepare a pending candidate for the ordinary plan/approval/
    # promotion path, without running CI or writing the staging ref here.
    requires_gate = gate["scope"] != "none" or gate.get("approvals", 0) > 0
    target = f"refs/heads/{b['staging']}"
    from . import enforcement
    hooks = enforcement.hook_guard(c, str(authority), allow_unprotected)
    admit = stage_write_admission(
        ctx, authority, target, owner, release_permit=_release_permit,
        drain_capability=_drain_capability, expected_head=_expected_head,
    )
    try:
        if _admitted_lease is not None:
            current = __import__("starlings.audit", fromlist=["current"]).current()
            audit_context = current[1] if current is not None and current[0] is ctx.store else None
            if (_admitted_lease.get("resource") != f"target:{authority}:{target}"
                    or _admitted_lease.get("owner") != owner or audit_context is None
                    or audit_context.operation_id != owner):
                raise Failure("blocked", "lease-held", "the internal stage admission does not match this operation")
            with ctx.store.transaction() as connection:
                ctx.store.check(connection, _admitted_lease)
                admit(connection)
            lease = _admitted_lease
        else:
            lease = ctx.store.acquire(
                f"target:{authority}:{target}", owner, seconds,
                admission_check=admit,
            )
    except LeaseHeld as exc:
        raise Failure("blocked", "lease-held", str(exc)) from exc
    except release_windows.WindowConflict as exc:
        active = release_windows.active_for_authority(ctx.store, str(authority))
        raise Failure("blocked", "release-window-active", str(exc), {
            "release_window_id": active["id"] if active else None,
            "state": active["state"] if active else None,
            "assurance": "starlings-command-serialized; external-writes-detection-only",
        }) from exc
    if _release_permit is not None:
        lease["_release_permit"] = _release_permit
    result = {"batch": batch, "mode": gate["mode"], "scope": gate["scope"], "target": target, "authority": str(authority), "candidates": [], "lease_taken_over": lease["taken_over"]}
    status = "ok"
    try:
        if _expected_head is not None and gitops.resolve(authority, target) != _expected_head:
            raise Failure("stale", "stale", f"{target} moved after the request fence was accepted; nothing was written")
        ctx.hook("target-lease", {"batch": batch, "lanes": lanes})
        from . import promotion
        from .adapters import host as adapters_host
        try:
            provenance.assert_unparked(ctx.store, str(authority), target)
        except provenance.ProvenanceError as exc:
            raise Failure("blocked", exc.code, str(exc), {"target": target}) from exc
        recovery = promotion.reconcile_target(ctx, lease, str(authority), target)
        if recovery:
            result["recovery"] = recovery
        # A stage ref write can succeed before its immutable provenance row is
        # appended. Repair only the exact known prepared candidate at the
        # current head before applying the unexplained-history guard.
        observed_stage_head = gitops.resolve(authority, target)
        known_landings = c.execute(
            "SELECT * FROM candidates WHERE batch=? AND state='prepared' AND commit_sha=? ORDER BY created",
            (batch, observed_stage_head),
        ).fetchall() if observed_stage_head is not None else []
        if len(known_landings) == 1:
            landed = known_landings[0]
            record_candidate_provenance(ctx, landed["id"])
            with ctx.store.transaction() as tx:
                ctx.store.check(tx, lease)
                finalize(tx, batch, landed["id"], json.loads(landed["lanes"]), ctx.store.clock())
            entry = {**candidate_entry(landed), "state": "staged", "reconciled": True}
            entry["dispositions"] = adapters_host.record_dispositions(ctx, b, json.loads(landed["lanes"]), landed["commit_sha"])
            result["candidates"].append(entry)
        _guard_staging_provenance(ctx, authority, b["staging"], gitops.resolve(authority, target))
        promotion.ensure_unparked(c, str(authority), target)
        rows = sorted((load_lane(c, batch, lane) for lane in lanes), key=lambda row: row["position"])
        pending = [row for row in rows if not row["staged_candidate"]]
        result["already_staged"] = [{"lane": row["name"], "candidate": row["staged_candidate"]} for row in rows if row["staged_candidate"]]
        if resolution is not None and gate["mode"] == "each-lane" and (len(rows) != 1 or len(pending) != 1):
            raise invalid("in each-lane mode --resolution requires --lanes to name exactly one lane that is not yet staged")
        if resolution is not None and not pending:
            raise invalid("--resolution given but every listed lane is already staged")
        rounds = [[row] for row in pending] if gate["mode"] == "each-lane" else ([pending] if pending else [])
        for group in rounds:
            names = [row["name"] for row in group]
            tips = [row["frozen"] for row in group]
            _guard_staging_provenance(ctx, authority, b["staging"], gitops.resolve(authority, target))
            gitops.fetch(mirror, authority, "+refs/heads/*:refs/remotes/authority/*")
            old = gitops.resolve(mirror, f"refs/remotes/authority/{b['staging']}")
            if old is None:
                raise Failure("stale", "stale", f"authority no longer has {target}")
            _guard_staging_provenance(ctx, authority, b["staging"], gitops.resolve(authority, target))
            if old != gitops.resolve(authority, target):
                raise Failure("stale", "stale", f"{target} moved while the batch mirror refreshed; nothing was written")
            recorded = c.execute("SELECT * FROM candidates WHERE batch = ? AND lanes = ? AND state = 'prepared' ORDER BY created DESC", (batch, json.dumps(names))).fetchall()
            landed = next((row for row in recorded if gitops.is_ancestor(mirror, row["commit_sha"], old)), None)
            if landed is not None:
                record_candidate_provenance(ctx, landed["id"])
                with ctx.store.transaction() as tx:
                    ctx.store.check(tx, lease)
                    finalize(tx, batch, landed["id"], names, ctx.store.clock())
                entry = {**candidate_entry(landed), "state": "staged", "reconciled": True}
                entry["dispositions"] = adapters_host.record_dispositions(ctx, b, names, landed["commit_sha"])
                result["candidates"].append(entry)
                continue
            _guard_landing(c, b, result)
            already = [name for name, tip in zip(names, tips) if tip != b["base"] and gitops.is_ancestor(mirror, tip, old)]
            if already:
                raise Failure("blocked", "already-landed", f"frozen tips of lanes {', '.join(already)} are already contained in {target} without a recorded landing; nothing was written", result)
            if all(tip == b["base"] == old for tip in tips):
                result.setdefault("no_op_lanes", []).extend(names)
                continue
            commit, tree, conflict = build(mirror, old, tips, names, batch, b["created"], batch_identity(b))
            if conflict and resolution is None:
                result["conflict"] = conflict
                raise Failure("blocked", "conflict", f"lane {conflict['lane']!r} conflicts with {target} in: {', '.join(conflict['paths'])}; nothing was written. Supply a reviewed --resolution containing {target} and the frozen lane tips", result)
            if conflict:
                result["conflict"] = conflict
                commit, tree = apply_resolution(ctx, b, old, tips, names, resolution, review, result)
            elif resolution is not None:
                raise invalid(f"lanes {', '.join(names)} merge cleanly onto {target}; --resolution does not apply")
            candidate = Candidate(b["project"], str(authority), target, old, unique_parents((old, *tips)), tree, commit)
            members, resolutions = entries(c, batch, names)
            if conflict:
                resolutions = (*resolutions, ("@stage", ",".join(names), resolution, review))
            assembly = Assembly(candidate.id, batch, tuple(names), members, resolutions)
            candidate_ref = refs(batch)["candidate"](candidate.id)
            retained = gitops.ref_value(mirror, candidate_ref)
            if retained != commit and not gitops.update_ref(mirror, candidate_ref, commit, retained or gitops.zero(mirror), f"starlings: candidate {candidate.id}"):
                raise Failure("stale", "stale", f"{candidate_ref} moved concurrently")
            entry = {"id": candidate.id, "lanes": names, "base": old, "commit": commit, "parents": list(candidate.parents), "tree": tree, "ref": candidate_ref, "assembly_id": assembly.id, "assembly": assembly.to_dict(), "candidate": candidate.to_dict()}
            if conflict:
                resolution_ref = refs(batch)["stage_resolution"](candidate.id)
                kept = gitops.ref_value(mirror, resolution_ref)
                if kept != resolution and not gitops.update_ref(mirror, resolution_ref, resolution, kept or gitops.zero(mirror), f"starlings: staging resolution {candidate.id}"):
                    raise Failure("stale", "stale", f"{resolution_ref} moved concurrently")
                entry["resolution_ref"] = resolution_ref
            state = "pending" if requires_gate else "prepared"
            with ctx.store.transaction() as tx:
                ctx.store.check(tx, lease)
                tx.execute("INSERT OR IGNORE INTO candidates(id, batch, lanes, base, commit_sha, ref, state, record, assembly_id, assembly, created) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (candidate.id, batch, json.dumps(names), old, commit, candidate_ref, state, json.dumps(candidate.to_dict(), sort_keys=True), assembly.id, json.dumps(assembly.to_dict(), sort_keys=True), ctx.store.clock()))
                if conflict:
                    tx.execute("INSERT OR IGNORE INTO stage_resolutions(candidate, batch, lanes, head, review, base, ref) VALUES (?, ?, ?, ?, ?, ?, ?)", (candidate.id, batch, ",".join(names), resolution, review, old, entry["resolution_ref"]))
            if requires_gate:
                entry["state"] = "pending"
                result["candidates"].append(entry)
                result["waiting_lanes"] = [row["name"] for row in pending if row["name"] not in names]
                result["note"] = (
                    f"staging gate scope is {gate['scope']} with {gate.get('approvals', 0)} required approval(s); "
                    f"the candidate awaits {'recorded approval authorization' if gate['scope'] == 'none' else 'verification and promotion'} "
                    f"and {target} was not advanced"
                )
                status = "pending"
                break
            ctx.hook("before-write", {"batch": batch, "candidate": candidate.id, "old": old, "commit": commit})
            with ctx.store.transaction() as tx:
                ctx.store.check(tx, lease)
            _guard_landing(c, b, result)
            _guard_staging_provenance(ctx, authority, b["staging"], gitops.resolve(authority, target))
            gitops.fetch(authority, mirror, candidate_ref)
            if not gitops.update_ref(authority, target, commit, old, f"starlings: stage {candidate.id}", hooks=hooks):
                with ctx.store.transaction() as tx:
                    tx.execute("UPDATE candidates SET state = 'stale' WHERE id = ? AND state = 'prepared'", (candidate.id,))
                entry["state"] = "stale"
                result["candidates"].append(entry)
                raise Failure("stale", "stale", f"{target} moved after planning (expected {old}); nothing was written", result)
            ctx.hook("after-write", {"batch": batch, "candidate": candidate.id, "old": old, "commit": commit})
            record_candidate_provenance(ctx, candidate.id)
            with ctx.store.transaction() as tx:
                finalize(tx, batch, candidate.id, names, ctx.store.clock())
            entry["state"] = "staged"
            entry["dispositions"] = adapters_host.record_dispositions(ctx, b, names, commit)
            result["candidates"].append(entry)
        result["staging_head"] = gitops.resolve(authority, target)
    except LeaseLost as exc:
        result["lease_lost"] = str(exc)
        raise Failure("stale", "lease-lost", f"{exc}; nothing further was written", result) from exc
    finally:
        release(ctx, lease, result)
    return status, result


def status(ctx, batch):
    c = ctx.store.connection
    b = load_batch(c, batch)
    mirror, authority = Path(b["mirror"]), Path(b["authority"])
    names = refs(batch)
    lanes = []
    for row in c.execute("SELECT * FROM lanes WHERE batch = ? ORDER BY position", (batch,)).fetchall():
        lanes.append({"lane": row["name"], "position": row["position"], "tip": row["tip"], "ref": names["lane"](row["name"]), "ref_sha": gitops.ref_value(mirror, names["lane"](row["name"])), "frozen": row["frozen"], "frozen_ref": names["frozen"](row["name"]) if row["frozen"] else None, "staged_candidate": row["staged_candidate"], "left_out": left_out(c, batch, row["name"]) if row["frozen"] else None})
    tasks = [task_view(ctx, batch, row["name"]) for row in c.execute("SELECT name FROM tasks WHERE batch = ? ORDER BY seq", (batch,)).fetchall()]
    for task in tasks:
        lane = next(item for item in lanes if item["lane"] == task["lane"])
        task["reachable_from_lane"] = task["state"] in ("included", "staged") and gitops.is_ancestor(mirror, task["head"], lane["tip"])
    resolutions = [dict(row) for row in c.execute("SELECT r.* FROM resolutions r JOIN tasks t ON t.batch = r.batch AND t.name = r.task WHERE r.batch = ? ORDER BY t.seq", (batch,)).fetchall()]
    stage_resolutions = [dict(row) for row in c.execute("SELECT * FROM stage_resolutions WHERE batch = ? ORDER BY rowid", (batch,)).fetchall()]
    candidates = []
    for row in c.execute("SELECT * FROM candidates WHERE batch = ? ORDER BY created, id", (batch,)).fetchall():
        candidates.append({"id": row["id"], "state": row["state"], "lanes": json.loads(row["lanes"]), "base": row["base"], "commit": row["commit_sha"], "ref": row["ref"], "ref_sha": gitops.ref_value(mirror, row["ref"]), "candidate": json.loads(row["record"]), "assembly_id": row["assembly_id"], "assembly": json.loads(row["assembly"])})
    task_candidates = [{"id": row["id"], "state": row["state"], "lane": row["lane"], "task": row["task"], "base": row["base"], "commit": row["commit_sha"], "ref": row["ref"], "candidate": json.loads(row["record"]), "assembly_id": row["assembly_id"]} for row in c.execute("SELECT * FROM task_candidates WHERE batch = ? ORDER BY created, id", (batch,)).fetchall()]
    promotions = [{"id": row["id"], "state": row["state"], "gate": row["gate"], "plan_id": row["plan_id"], "receipt_id": row["receipt_id"], "target": row["target"], "repository": row["repository"], "old": row["old"], "new": row["new"], "observed": row["observed"], "resolution": row["resolution"], "approvals": json.loads(row["approvals"]), "record": json.loads(row["record"]) if row["record"] else None} for row in c.execute("SELECT * FROM promotions WHERE batch = ? ORDER BY created, id", (batch,)).fetchall()]
    approvals = [{"id": row["id"], "plan_id": row["plan_id"], "by": row["by_identity"], "review": row["review"], "granted_at": row["granted_at"], "expires_at": row["expires_at"], "revoked_at": row["revoked_at"], "live": row["revoked_at"] is None and row["expires_at"] > ctx.store.clock()} for row in c.execute("SELECT a.* FROM approvals a JOIN plans p ON p.id = a.plan_id WHERE p.batch = ? ORDER BY a.granted_at, a.rowid", (batch,)).fetchall()]
    intents = [dict(row) for row in c.execute("SELECT * FROM include_intents WHERE batch = ? ORDER BY lane", (batch,)).fetchall()]
    dispositions = [dict(row) for row in c.execute("SELECT * FROM dispositions WHERE batch = ? ORDER BY kind, name", (batch,)).fetchall()]
    summary = batch_summary(b, None)
    managed = managed_topology(json.loads(b["policy"]))
    if managed is not None:
        authority_heads = {managed.target: gitops.resolve(authority, f"refs/heads/{managed.target}")}
        summary["target_head"] = authority_heads[managed.target]
    else:
        authority_heads = {b["staging"]: gitops.resolve(authority, f"refs/heads/{b['staging']}"), b["release"]: gitops.resolve(authority, f"refs/heads/{b['release']}")}
    return "ok", {**summary, "lanes": lanes, "tasks": tasks, "resolutions": resolutions, "stage_resolutions": stage_resolutions, "candidates": candidates, "task_candidates": task_candidates, "promotions": promotions, "approvals": approvals, "include_intents": intents, "dispositions": dispositions, "authority_heads": authority_heads}
