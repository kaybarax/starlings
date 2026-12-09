from fnmatch import fnmatchcase
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile
import tomllib

from . import gitops, signer, topology
from .adapters import host as adapters_host
from .batches import Failure, check_object, check_text, default_owner, identity, invalid, landing_lane, load_batch, managed_batch_kind, refs, refuse_trusted_managed_lanes
from .contracts import ApprovalPlan, BoundApprovalPlan, BoundPlan, LANE_REF, Candidate, Evidence, Plan, Receipt, RetryBoundPlan, RetryPlan, plan_from_dict
from .weakening import TestWeakeningApproval, TestWeakeningAuthorization, TestWeakeningComparison
from . import check_adapter, provenance
from .policy import PolicyError, parse, validate as validate_policy, validate_port_binding
from .state import private_dir
from .store import LeaseHeld, LeaseLost, request_digest

TRUST_HISTORY = "SELECT * FROM trusted_policies WHERE authority = ? ORDER BY seq DESC"


def authority_path(value):
    path = Path(value)
    if not path.is_absolute():
        raise invalid("--authority must be an absolute path to a local bare repository")
    if not path.is_dir():
        raise invalid(f"authority does not exist or is not a directory: {path}")
    path = path.resolve(strict=True)
    if not gitops.is_bare(path):
        raise invalid(f"authority is not a bare Git repository: {path}")
    return path


def current_trust(c, authority):
    return c.execute(TRUST_HISTORY, (str(authority),)).fetchone()


def trusted_policy(ctx, digest):
    path = ctx.root / "policy" / f"{digest}.toml"
    try:
        source = path.read_bytes()
    except FileNotFoundError as exc:
        raise Failure("invalid", "untrusted-policy", f"trusted policy blob {path} is missing") from exc
    if hashlib.sha256(source).hexdigest() != digest:
        raise Failure("invalid", "untrusted-policy", f"trusted policy blob {path} does not match its digest")
    return parse(source.decode("utf-8"))


def trust_resources(ctx, authority, policy):
    c = ctx.store.connection
    branches = set(topology.effective_targets(policy))
    current = current_trust(c, authority)
    if current is not None:
        previous = trusted_policy(ctx, current["digest"])
        branches.update(topology.effective_targets(previous))
    lanes = set()
    for row in c.execute("SELECT * FROM batches WHERE authority = ?", (str(authority),)).fetchall():
        batch_policy = json.loads(row["policy"])
        validate_policy(batch_policy)
        branches.update(topology.effective_targets(batch_policy))
        if batch_policy["gates"]["task"]["scope"] != "none":
            lanes.update(f"lane:{row['name']}/{lane['name']}" for lane in c.execute("SELECT name FROM lanes WHERE batch = ?", (row["name"],)).fetchall())
    return sorted(f"target:{authority}:refs/heads/{branch}" for branch in branches) + sorted(lanes)


def policy_at_commit(authority, commit):
    """Read and validate the policy named by a commit in the bare authority."""
    authority = authority_path(authority)
    check_object(commit, "--commit")
    if gitops.resolve(authority, commit) != commit:
        raise invalid(f"--commit {commit} is not a commit in the authority {authority}")
    result = gitops.git(authority, "cat-file", "blob", f"{commit}:starlings.toml", ok=(0, 128), text=False)
    if result.returncode:
        raise invalid(f"commit {commit} has no starlings.toml in the authority")
    source = result.stdout
    try:
        policy = parse(source.decode("utf-8"))
    except (PolicyError, UnicodeError) as exc:
        raise invalid(f"starlings.toml at {commit} is invalid: {exc}") from exc
    return policy, source


def trust(ctx, authority, commit, review, supersedes=None, owner=None, seconds=600, *, _expected_fence=None):
    authority = authority_path(authority)
    check_text(review, "--review")
    if supersedes is not None and not (len(supersedes) == 64 and all(ch in "0123456789abcdef" for ch in supersedes)):
        raise invalid("--supersedes: expected a SHA-256 policy digest")
    policy, source = policy_at_commit(authority, commit)
    digest = hashlib.sha256(source).hexdigest()
    private_dir(ctx.root, "policy")
    blob = ctx.root / "policy" / f"{digest}.toml"
    if not blob.exists():
        temporary = blob.with_name(f".{digest}.{os.getpid()}.tmp")
        descriptor = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(source)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, blob)
    owner = owner or default_owner()
    leases = []
    try:
        for resource in trust_resources(ctx, authority, policy):
            leases.append(ctx.store.acquire(resource, owner, seconds))
    except LeaseHeld as exc:
        for lease in leases:
            ctx.store.release(lease)
        raise Failure("blocked", "lease-held", f"{exc}; policy trust waits for the promotion or assembly holding it; retry") from exc
    try:
        if _expected_fence is not None and not trust_fence_matches(
            authority, _expected_fence["expectedRef"], _expected_fence["expectedObjectId"],
        ):
            raise Failure("stale", "trust-fence-stale", "the observed policy trust fence moved; retry")
        return record_trust(
            ctx, authority, commit, review, supersedes, digest, blob, policy, leases,
            expected_fence=_expected_fence,
        )
    except LeaseLost as exc:
        raise Failure("stale", "lease-lost", str(exc)) from exc
    finally:
        for lease in leases:
            try:
                ctx.store.release(lease)
            except LeaseLost:
                pass


def trust_fence_matches(authority, expected_ref, expected_object_id):
    """Check an exact branch observation, where ``None`` means absent."""
    try:
        observed = gitops.ref_value(authority, expected_ref)
    except (ValueError, OSError, gitops.GitError):
        return False
    return observed == expected_object_id


def record_trust(ctx, authority, commit, review, supersedes, digest, blob, policy, leases, *, expected_fence=None):
    with ctx.store.transaction() as c:
        for lease in leases:
            ctx.store.check(c, lease)
        if expected_fence is not None and not trust_fence_matches(
            authority, expected_fence["expectedRef"], expected_fence["expectedObjectId"],
        ):
            raise Failure("stale", "trust-fence-stale", "the observed policy trust fence moved; retry")
        current = current_trust(c, authority)
        if current is not None and current["digest"] == digest and supersedes in (None, digest):
            repeated, row = True, current
        elif current is None and supersedes is not None:
            raise Failure("conflict", "trust-conflict", f"no policy is trusted yet for {authority}; the first trust takes --review only")
        elif current is not None and supersedes != current["digest"]:
            raise Failure("conflict", "trust-conflict", f"the current trusted policy for {authority} is {current['digest']}; a new trust must name it with --supersedes", {"current": current["digest"]})
        else:
            c.execute("INSERT INTO trusted_policies(authority, digest, commit_sha, review, previous_digest, trusted_at) VALUES (?, ?, ?, ?, ?, ?)", (str(authority), digest, commit, review, current["digest"] if current else None, ctx.store.clock()))
            repeated, row = False, current_trust(c, authority)
        history = [dict(item) for item in c.execute(TRUST_HISTORY, (str(authority),)).fetchall()]
    return "ok", {"authority": str(authority), "digest": digest, "commit": row["commit_sha"], "review": row["review"], "previous_digest": row["previous_digest"], "trusted_at": row["trusted_at"], "path": str(blob), "project": policy["project"], "repeated": repeated, "history": history}


def gate_target(policy, gate):
    managed = topology.managed_topology(policy)
    if managed is not None:
        return "refs/heads/" + managed.target
    return "refs/heads/" + (policy["release"] if gate == "release" else policy["staging"])


def select(policy, gate, changed):
    config = policy["gates"][gate]
    checks = list(config["checks"])
    if config["scope"] == "full":
        return "full", checks, [], []
    globs = policy.get("selection", {})
    unmapped_checks = [check for check in checks if check not in globs]
    unmapped = [path for path in changed if not any(fnmatchcase(path, pattern) for check in checks for pattern in globs.get(check, []))]
    selected = [check for check in checks if any(fnmatchcase(path, pattern) for path in changed for pattern in globs.get(check, []))]
    if unmapped or unmapped_checks or not selected:
        return "expanded", checks, unmapped, unmapped_checks
    return "affected", selected, [], []


def release_candidate(ctx, b, policy):
    mirror, authority = Path(b["mirror"]), Path(b["authority"])
    gitops.fetch(mirror, authority, "+refs/heads/*:refs/remotes/authority/*")
    staging = gitops.resolve(mirror, f"refs/remotes/authority/{policy['staging']}")
    release = gitops.resolve(mirror, f"refs/remotes/authority/{policy['release']}")
    if staging is None or release is None:
        raise invalid(f"authority must have both {policy['staging']!r} and {policy['release']!r} branches to plan a release")
    if gitops.is_ancestor(mirror, staging, release):
        raise Failure("blocked", "nothing-to-release", f"{policy['release']} already contains {policy['staging']} head {staging}; there is nothing to release", {"staging_head": staging, "release_head": release})
    tree, conflicts = gitops.merge(mirror, release, staging)
    if conflicts:
        raise Failure("blocked", "release-conflict", f"{policy['staging']} conflicts with {policy['release']} in: {', '.join(conflicts)}; resolve on {policy['staging']}, review and freeze again. Nothing was written.", {"paths": conflicts, "staging_head": staging, "release_head": release})
    message = f"starlings: release {b['name']}\n\nRelease-Base: {release}\nStaging-Head: {staging}\n"
    commit = gitops.commit_tree(mirror, tree, (release, staging), message, b["created"], identity(policy))
    candidate = Candidate(b["project"], str(authority), gate_target(policy, "release"), release, (release, staging), tree, commit)
    ref = refs(b["name"])["candidate"](candidate.id)
    retained = gitops.ref_value(mirror, ref)
    if retained != commit and not gitops.update_ref(mirror, ref, commit, retained or gitops.zero(mirror), f"starlings: release candidate {candidate.id}"):
        raise Failure("stale", "stale", f"{ref} moved concurrently")
    with ctx.store.transaction() as c:
        c.execute("INSERT OR IGNORE INTO release_candidates(id, batch, staging_head, release_head, commit_sha, tree, ref, record, created) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", (candidate.id, b["name"], staging, release, commit, tree, ref, json.dumps(candidate.to_dict(), sort_keys=True), ctx.store.clock()))
    return candidate, ref, {"staging_head": staging, "release_head": release}


def _release_candidate_for_topology(ctx, b, policy, release_permit=None):
    from . import topology, trunk_candidates

    managed = topology.managed_topology(policy)
    if managed is None:
        return release_candidate(ctx, b, policy)
    if managed.topology != "trunk-only":
        raise Failure("blocked", "unsupported", "the selected managed release topology is not supported by candidate planning")
    candidate, ref, frozen = trunk_candidates.output_for_window(ctx, b["name"], release_permit=release_permit)
    return candidate, ref, {
        "trunk_binding": frozen["trunk_binding"],
        "_trunk_frozen": frozen,
        "trunk_candidate_id": frozen["output"].id,
        "trunk_no_op": frozen["output"].no_op,
        "release_window_id": frozen["inputs"].window_id,
    }


def _public_frozen(frozen):
    return {key: value for key, value in frozen.items() if not key.startswith("_")}


def staging_candidate(c, b, candidate_id):
    if candidate_id is not None:
        row = c.execute("SELECT * FROM candidates WHERE id = ? AND batch = ?", (candidate_id, b["name"])).fetchone()
        if row is None:
            raise invalid(f"unknown staging candidate {candidate_id!r} in batch {b['name']!r}")
    else:
        row = c.execute("SELECT * FROM candidates WHERE batch = ? AND state = 'pending' ORDER BY created DESC, id LIMIT 1", (b["name"],)).fetchone()
        if row is None:
            raise invalid(f"batch {b['name']!r} has no pending staging candidate; run starlings stage with an enabled staging gate first")
    if row["state"] != "pending":
        raise Failure("blocked", "not-pending", f"staging candidate {row['id']} is {row['state']}, not pending")
    record = json.loads(row["record"])
    fields = {key: value for key, value in record.items() if key not in ("schema", "kind", "id")}
    fields["parents"] = tuple(fields["parents"])
    candidate = Candidate(**fields)
    if candidate.id != row["id"]:
        raise Failure("invalid", "invalid", f"stored candidate record does not match {row['id']}")
    return candidate, row["ref"], {}


def protect_candidate_binding(repository, candidate, trusted_policy):
    """Refuse candidates whose manifest changes the trusted check-port binding.

    The fingerprint is always derived from the validated policy blob used by
    ``plan``. The candidate manifest is read only to detect a difference; it
    never supplies the binding that is fingerprinted or executed.
    """
    result = gitops.git(repository, "show", f"{candidate.commit}:starlings.toml", ok=(0, 128), text=False)
    if result.returncode:
        raise Failure("blocked", "untrusted-policy", "candidate has no starlings.toml, so its protected check-port binding cannot be verified; restore the manifest or review and trust an authority policy, then prepare a new batch")
    try:
        candidate_policy = tomllib.loads(result.stdout.decode("utf-8"))
    except (UnicodeError, tomllib.TOMLDecodeError, RecursionError):
        raise Failure("blocked", "untrusted-policy", "candidate starlings.toml cannot be parsed to verify its protected check-port binding; review and trust an authority policy, then prepare a new batch") from None
    trusted_binding = trusted_policy.get("port")
    try:
        candidate_binding = validate_port_binding(candidate_policy)
    except PolicyError:
        raise Failure("blocked", "untrusted-policy", "candidate starlings.toml has an invalid or unsupported check-port binding or policy schema; no candidate binding was adopted. Review and trust an authority policy, then prepare a new batch") from None
    if candidate_binding != trusted_binding:
        if trusted_binding is None:
            change = "adds"
        elif candidate_binding is None:
            change = "removes"
        else:
            change = "alters"
        raise Failure("blocked", "untrusted-policy", f"candidate {change} the trusted [port] binding in starlings.toml; no candidate binding was adopted. Review the binding in an authority policy, run policy trust for that reviewed commit, then prepare a new batch")


def _canonical_port_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def compare_port_plans(base_plan, head_plan, base_description, head_description):
    """Compare validated inventories without treating missing data as zero."""
    changes = []
    incomplete = False
    base_groups = {group["id"]: group for group in base_plan["groups"]}
    head_groups = {group["id"]: group for group in head_plan["groups"]}
    for group_id in sorted(base_groups.keys() - head_groups.keys()):
        changes.append({"kind": "group_disappeared", "id": group_id, "direction": "decrease"})
    for group_id in sorted(head_groups.keys() - base_groups.keys()):
        changes.append({"kind": "group_added", "id": group_id, "direction": "addition"})

    base_catalog = {group["id"]: group for group in base_description.get("groups", [])}
    head_catalog = {group["id"]: group for group in head_description.get("groups", [])}
    for group_id in sorted(base_catalog.keys() - head_catalog.keys()):
        changes.append({"kind": "described_group_disappeared", "id": group_id, "direction": "decrease"})
    for group_id in sorted(head_catalog.keys() - base_catalog.keys()):
        changes.append({"kind": "described_group_added", "id": group_id, "direction": "addition"})
    for group_id in sorted(base_catalog.keys() & head_catalog.keys()):
        before_steps = set(base_catalog[group_id].get("steps", []))
        after_steps = set(head_catalog[group_id].get("steps", []))
        for step_id in sorted(before_steps - after_steps):
            changes.append({"kind": "described_step_disappeared", "group": group_id, "id": step_id, "direction": "decrease"})
        for step_id in sorted(after_steps - before_steps):
            changes.append({"kind": "described_step_added", "group": group_id, "id": step_id, "direction": "addition"})
    if base_description.get("port_version") != head_description.get("port_version"):
        changes.append({"kind": "port_version_changed", "from": base_description.get("port_version"), "to": head_description.get("port_version"), "direction": "metadata"})

    for group_id in sorted(base_groups.keys() & head_groups.keys()):
        before, after = base_groups[group_id], head_groups[group_id]
        if before["status"] != after["status"]:
            direction = "decrease" if (before["status"], after["status"]) == ("selected", "not_selected") else "addition"
            changes.append({"kind": "group_selection_changed", "id": group_id, "from": before["status"], "to": after["status"], "direction": direction})
        before_steps = {step["id"]: step for step in before["steps"]}
        after_steps = {step["id"]: step for step in after["steps"]}
        for step_id in sorted(before_steps.keys() - after_steps.keys()):
            changes.append({"kind": "step_disappeared", "group": group_id, "id": step_id, "direction": "decrease"})
        for step_id in sorted(after_steps.keys() - before_steps.keys()):
            changes.append({"kind": "step_added", "group": group_id, "id": step_id, "direction": "addition"})
        for step_id in sorted(before_steps.keys() & after_steps.keys()):
            left, right = before_steps[step_id]["status"], after_steps[step_id]["status"]
            if left != right:
                direction = "decrease" if (left, right) == ("selected", "not_selected") else "addition"
                changes.append({"kind": "step_selection_changed", "group": group_id, "id": step_id, "from": left, "to": right, "direction": direction})

    base_metrics = {item["id"]: item for item in base_description.get("counts", [])}
    head_metrics = {item["id"]: item for item in head_description.get("counts", [])}
    for metric_id in sorted(head_metrics.keys() - base_metrics.keys()):
        changes.append({"kind": "count_metric_added", "id": metric_id, "meaning": head_metrics[metric_id]["meaning"], "direction": "addition"})
    for metric_id in sorted(base_metrics):
        base_declarations = base_metrics[metric_id]
        head_declaration = head_metrics.get(metric_id)
        exposed_groups = [
            group_id for group_id, group in base_groups.items()
            if metric_id in group.get("counts", {})
        ]
        if not exposed_groups:
            continue
        if head_declaration is None:
            changes.append({"kind": "count_metric_exposure_lost", "id": metric_id, "base_meaning": base_declarations["meaning"], "direction": "unknown"})
            incomplete = True
            continue
        if head_declaration["meaning"] != base_declarations["meaning"]:
            changes.append({"kind": "count_metric_meaning_changed", "id": metric_id, "base_meaning": base_declarations["meaning"], "head_meaning": head_declaration["meaning"], "direction": "unknown"})
            incomplete = True
            continue
        for group_id in exposed_groups:
            base_value = base_groups[group_id]["counts"][metric_id]
            head_group = head_groups.get(group_id)
            if head_group is None:
                # The disappeared group is already an explicit possible
                # weakening; its count has no comparable head group.
                continue
            if metric_id not in head_group.get("counts", {}):
                changes.append({"kind": "count_value_exposure_lost", "group": group_id, "id": metric_id, "base_value": base_value, "direction": "unknown"})
                incomplete = True
                continue
            head_value = head_group["counts"][metric_id]
            if head_value < base_value:
                changes.append({"kind": "count_decreased", "group": group_id, "id": metric_id, "from": base_value, "to": head_value, "direction": "decrease", "meaning": base_declarations["meaning"]})
            elif head_value > base_value:
                changes.append({"kind": "count_increased", "group": group_id, "id": metric_id, "from": base_value, "to": head_value, "direction": "addition", "meaning": base_declarations["meaning"]})

    return {
        "status": "incomplete" if incomplete else "compared",
        "base_plan_fingerprint": base_plan["plan_fingerprint"],
        "head_plan_fingerprint": head_plan["plan_fingerprint"],
        "base_port_version": base_description.get("port_version"),
        "head_port_version": head_description.get("port_version"),
        "changes": changes,
    }


def _port_invocation_summary(process):
    return {
        "exit_code": process["exit_code"],
        "stdout_bytes": len(process["stdout"]),
        "stdout_sha256": hashlib.sha256(process["stdout"]).hexdigest(),
        "stdout_truncated": process["stdout_truncated"],
        "stderr_bytes": len(process["stderr"]),
        "stderr_sha256": hashlib.sha256(process["stderr"]).hexdigest(),
        "stderr_truncated": process["stderr_truncated"],
        "timed_out": process["timed_out"],
        "process_group_reaped": process["process_group_reaped"],
        "start_error": process["start_error"],
        "duration_seconds": process["duration_seconds"],
    }


def _port_failure(status, reason, **details):
    process = details.pop("process", None)
    if process is not None:
        details["invocation"] = _port_invocation_summary(process)
    return {"status": status, "reason": reason, **details}


def _run_port_invocation(ctx, argv, args, cwd, temp_root, timeout, policy, resource_checks):
    from . import runner

    leases = runner.acquire_port_process_leases(ctx, policy, resource_checks, timeout)
    if leases is None:
        return _port_failure("resource_busy", "project check-port admission is unavailable because configured CPU or exclusive resources are occupied")
    home = Path(tempfile.mkdtemp(prefix="port-home-", dir=temp_root))
    process = None
    try:
        process = runner.supervise_port(
            [*argv, *args], cwd, runner.candidate_environment(home), timeout,
            output_limit=check_adapter.MAX_BYTES,
        )
        if process["start_error"] is not None:
            return _port_failure("infrastructure_failure", f"could not start project check-port executable: {process['start_error']}", process=process)
        if not process["process_group_reaped"]:
            return _port_failure(
                "infrastructure_failure",
                "project check-port cleanup is incomplete; its disposable checkout, HOME, and admission leases were retained",
                process=process,
                cleanup_incomplete=True,
                admission_leases_retained=[lease["resource"] for lease in leases],
            )
        if process["supervisor_error"] is not None:
            return _port_failure("infrastructure_failure", f"project check-port supervision failed: {process['supervisor_error']}", process=process)
        if process["cancelled"]:
            return _port_failure("infrastructure_failure", "project check-port invocation was cancelled", process=process)
        if process["timed_out"]:
            return _port_failure("infrastructure_failure", "project check-port invocation exceeded the trusted timeout", process=process)
        if process["output_limit_reached"]:
            return _port_failure("protocol_error", f"project check-port output exceeded {check_adapter.MAX_BYTES} bytes", process=process)
        if process["stdout_truncated"]:
            return _port_failure("protocol_error", f"project check-port stdout exceeded {check_adapter.MAX_BYTES} bytes", process=process)
        return {"status": "exited", "process": process}
    finally:
        if process is not None and process["process_group_reaped"]:
            runner.release_process_leases(ctx, leases)
            shutil.rmtree(home, ignore_errors=True)


def _checked_port_response(ctx, argv, verb, args, cwd, temp_root, timeout, policy, resource_checks, binding_fingerprint, candidate_id, candidate_fingerprint, base, head, count_ids=()):
    result = _run_port_invocation(ctx, argv, [verb, *args], cwd, temp_root, timeout, policy, resource_checks)
    if result["status"] != "exited":
        return result
    process = result["process"]
    if process["exit_code"] == 3:
        return _port_failure("protocol_error", f"project check-port {verb} exited with status 3", process=process)
    if process["exit_code"] == 4:
        return _port_failure("infrastructure_failure", f"project check-port {verb} exited with status 4", process=process)
    try:
        response = check_adapter.parse_response(process["stdout"])
        expected_kind = "check-port-description" if verb == "describe" else "check-port-plan"
        if response.get("kind") != expected_kind:
            raise check_adapter.ContractError(f"kind: expected {expected_kind!r} for {verb}")
        check_adapter.validate_inventory_exit(process["exit_code"], response, count_ids)
        expected = {"candidate_fingerprint": candidate_fingerprint, "binding_fingerprint": binding_fingerprint}
        if verb == "plan":
            expected.update({"candidate_id": candidate_id, "base": base, "head": head})
        for field, value in expected.items():
            if response.get(field) != value:
                raise check_adapter.ContractError(f"{field}: response does not match caller-computed invocation context")
    except check_adapter.ContractError as exc:
        return _port_failure("protocol_error", f"project check-port {verb} response was rejected: {exc}", process=process)
    if process["exit_code"] in (3, 4):
        status = "protocol_error" if process["exit_code"] == 3 else "infrastructure_failure"
        return _port_failure(status, f"project check-port {verb} exited with status {process['exit_code']}", process=process)
    return {"status": "ok", "response": response, "process": process}


def _port_version_inventory(ctx, argv, checkout, temp_root, timeout, policy, resource_checks, candidate_id, candidate_fingerprint, binding_fingerprint, base, head, version):
    describe_args = ["--candidate-fingerprint", candidate_fingerprint, "--binding-fingerprint", binding_fingerprint]
    descriptions = []
    invocations = []
    for _ in range(2):
        outcome = _checked_port_response(ctx, argv, "describe", describe_args, checkout, temp_root, timeout, policy, resource_checks, binding_fingerprint, candidate_id, candidate_fingerprint, base, head)
        if outcome["status"] != "ok":
            outcome["reason"] = f"{version} project check-port describe failed: {outcome['reason']}"
            outcome["invocations"] = invocations
            return outcome
        if outcome["response"]["status"] == "unsupported":
            return _port_failure("unsupported", f"{version} project check-port describe is unsupported: {outcome['response']['reason']}", process=outcome["process"], invocations=invocations)
        descriptions.append(outcome["response"])
        invocations.append({"verb": "describe", **_port_invocation_summary(outcome["process"])})
    if _canonical_port_json(descriptions[0]) != _canonical_port_json(descriptions[1]):
        return _port_failure("nondeterministic", f"{version} project check-port describe changed between identical invocations", invocations=invocations)

    plan_args = [
        "--base", base,
        "--head", head,
        "--candidate-id", candidate_id,
        "--candidate-fingerprint", candidate_fingerprint,
        "--binding-fingerprint", binding_fingerprint,
    ]
    plans = []
    count_ids = [item["id"] for item in descriptions[0].get("counts", [])]
    for _ in range(2):
        outcome = _checked_port_response(ctx, argv, "plan", plan_args, checkout, temp_root, timeout, policy, resource_checks, binding_fingerprint, candidate_id, candidate_fingerprint, base, head, count_ids)
        if outcome["status"] != "ok":
            outcome["reason"] = f"{version} project check-port plan failed: {outcome['reason']}"
            outcome["invocations"] = invocations
            return outcome
        if outcome["response"]["status"] == "unsupported":
            return _port_failure("unsupported", f"{version} project check-port plan is unsupported: {outcome['response']['reason']}", process=outcome["process"], invocations=invocations)
        plans.append(outcome["response"])
        invocations.append({"verb": "plan", **_port_invocation_summary(outcome["process"])})
    if _canonical_port_json(plans[0]) != _canonical_port_json(plans[1]):
        return _port_failure("nondeterministic", f"{version} project check-port plan changed between identical invocations", invocations=invocations)
    return {"status": "ok", "description": descriptions[0], "plan": plans[0], "invocations": invocations}


def compare_candidate_port(ctx, mirror, candidate, policy, binding_fingerprint, resource_checks):
    """Run both trusted checkout versions against the same candidate context."""
    binding = policy.get("port")
    if binding is None:
        return _port_failure("unsupported", "trusted policy has an opaque check binding and no versioned [port] inventory")
    base, head = candidate["base"], candidate["commit"]
    candidate_id = candidate["id"]
    candidate_fingerprint = candidate_id.removeprefix("candidate:")
    root = Path(tempfile.mkdtemp(prefix="starlings-port-plans-"))
    mirror_copy = root / "mirror.git"
    clone = root / "clone"
    base_checkout, head_checkout = root / "base", root / "head"
    worktrees = []
    preserve_root = False
    try:
        try:
            gitops.git(None, "clone", "--quiet", "--mirror", "--no-hardlinks", "--no-local", str(mirror), str(mirror_copy))
            gitops.git(mirror_copy, "remote", "remove", "origin")
            if gitops.resolve(mirror_copy, base) != base or gitops.resolve(mirror_copy, head) != head:
                return _port_failure("unsupported", "the exact base/head commits are unavailable in the independent port clone; no substitution was attempted", base=base, head=head)
            gitops.git(mirror_copy, "update-ref", "refs/heads/starlings-port-base", base)
            gitops.git(mirror_copy, "update-ref", "refs/heads/starlings-port-head", head)
            gitops.git(None, "clone", "--quiet", "--no-hardlinks", "--no-local", "--no-checkout", str(mirror_copy), str(clone))
            gitops.git(clone, "remote", "remove", "origin")
            if gitops.resolve(clone, base) != base or gitops.resolve(clone, head) != head:
                return _port_failure("unsupported", "the exact base/head commits are unavailable in the independent port clone; no substitution was attempted", base=base, head=head)
            for checkout, commit in ((base_checkout, base), (head_checkout, head)):
                gitops.git(clone, "worktree", "add", "--quiet", "--detach", str(checkout), commit)
                worktrees.append(checkout)
        except (OSError, gitops.GitError) as exc:
            return _port_failure("infrastructure_failure", f"could not prepare the independent base/head project check-port clone: {exc}", base=base, head=head)
        timeout = policy["limits"]["timeout_seconds"]
        # Keep the clone if an invocation exits without reporting cleanup.
        preserve_root = True
        base_result = _port_version_inventory(ctx, binding["argv"], base_checkout, root, timeout, policy, resource_checks, candidate_id, candidate_fingerprint, binding_fingerprint, base, head, "base")
        preserve_root = bool(base_result.get("cleanup_incomplete"))
        if base_result["status"] != "ok":
            return {**base_result, "base": base, "head": head}
        preserve_root = True
        head_result = _port_version_inventory(ctx, binding["argv"], head_checkout, root, timeout, policy, resource_checks, candidate_id, candidate_fingerprint, binding_fingerprint, base, head, "head")
        preserve_root = bool(head_result.get("cleanup_incomplete"))
        if head_result["status"] != "ok":
            return {**head_result, "base": base, "head": head}
        comparison = compare_port_plans(base_result["plan"], head_result["plan"], base_result["description"], head_result["description"])
        comparison.update({"base": base, "head": head, "base_invocations": base_result["invocations"], "head_invocations": head_result["invocations"]})
        # The exact head plan is retained in the schema-3 Starlings Plan for
        # its later run. It is not part of the weakening summary.
        comparison["_head_plan"] = head_result["plan"]
        comparison["_count_ids"] = [item["id"] for item in head_result["description"].get("counts", [])]
        return comparison
    finally:
        if not preserve_root:
            for worktree in reversed(worktrees):
                try:
                    gitops.git(clone, "worktree", "remove", "--force", str(worktree), ok=(0, 128))
                except (OSError, gitops.GitError):
                    pass
                shutil.rmtree(worktree, ignore_errors=True)
            shutil.rmtree(root, ignore_errors=True)


def task_candidate(c, b, candidate_id):
    if candidate_id is not None:
        row = c.execute("SELECT * FROM task_candidates WHERE id = ? AND batch = ?", (candidate_id, b["name"])).fetchone()
        if row is None:
            raise invalid(f"unknown task candidate {candidate_id!r} in batch {b['name']!r}")
    else:
        row = c.execute("SELECT * FROM task_candidates WHERE batch = ? AND state = 'pending' ORDER BY created DESC, id LIMIT 1", (b["name"],)).fetchone()
        if row is None:
            raise invalid(f"batch {b['name']!r} has no pending task candidate; run starlings lane assemble with an enabled task gate first")
    if row["state"] != "pending":
        raise Failure("blocked", "not-pending", f"task candidate {row['id']} is {row['state']}, not pending")
    record = json.loads(row["record"])
    fields = {key: value for key, value in record.items() if key not in ("schema", "kind", "id")}
    fields["parents"] = tuple(fields["parents"])
    candidate = Candidate(**fields)
    if candidate.id != row["id"]:
        raise Failure("invalid", "invalid", f"stored candidate record does not match {row['id']}")
    return candidate, row["ref"], {"lane": row["lane"], "task": row["task"]}


def stored_approval_plan(row):
    """Load the exact content-addressed approval plan pinned by its row."""
    value = json.loads(row["record"])
    plan_type = BoundApprovalPlan if value.get("schema") == 2 else ApprovalPlan
    fields = {key: item for key, item in value.items() if key not in ("id", "schema", "kind")}
    fields["authors"] = tuple(fields["authors"])
    plan = plan_type(**fields)
    if plan.id != row["id"] or plan.to_dict() != value:
        raise ValueError("approval plan content ID or canonical record is invalid")
    return plan


def approval_authors(ctx, b, gate, candidate, frozen):
    """Resolve contributors only from Starlings assignments and reviewed provenance."""
    c = ctx.store.connection
    task_sources = set()
    if gate == "task":
        task_candidate_row = c.execute("SELECT assembly FROM task_candidates WHERE id=?", (candidate.id,)).fetchone()
        if task_candidate_row is None or json.loads(task_candidate_row["assembly"]).get("resolutions"):
            raise Failure("blocked", "attribution-required", "task candidate resolution has no canonical resolver principal attribution")
        row = c.execute("SELECT head FROM tasks WHERE batch=? AND name=?", (b["name"], frozen["task"])).fetchone()
        if row is None or row["head"] is None:
            raise Failure("blocked", "attribution-required", "task candidate has no canonical assigned head")
        task_sources.add((b["name"], frozen["task"], row["head"]))
    elif gate == "staging":
        row = c.execute("SELECT assembly FROM candidates WHERE id=?", (candidate.id,)).fetchone()
        if row is None:
            raise Failure("blocked", "attribution-required", "staging candidate has no canonical assembly attribution")
        if managed_batch_kind(c, b) == "landing":
            # The landing batch of one managed lane: its authors are the lane's
            # recorded author principals of the work it adds.
            from . import managed_lanes
            own = landing_lane(c, b)
            return managed_lanes.landing_authors(ctx, b, own["name"], own["frozen"])
        assembly = json.loads(row["assembly"])
        if assembly.get("resolutions"):
            raise Failure("blocked", "attribution-required", "staging candidate contains a resolution without canonical resolver principal attribution")
        task_sources.update((assembly.get("batch"), entry[0], entry[2]) for entry in assembly.get("entries", []))
    else:
        # The release candidate is based on the exact staged head recorded in its
        # second parent. All contributors must be represented by verified staged
        # candidate records and current canonical task assignments.
        repository = Path(b["authority"])
        staging = "refs/heads/" + b["staging"]
        staged_head = candidate.parents[1] if len(candidate.parents) > 1 else None
        if staged_head is None:
            raise Failure("blocked", "attribution-required", "release candidate has no recorded staging parent")
        try:
            verified = provenance.verify_staged_history(
                ctx.store, repository, b["authority"], staging, staged_head,
                required=True, ctx=ctx,
            )
        except provenance.ProvenanceError as exc:
            raise Failure("blocked", "attribution-required", f"release author attribution is unavailable: {exc}") from exc
        if verified.get("status") != "verified":
            raise Failure("blocked", "attribution-required", "release staging history is not fully verified for contributor attribution")
        # Reviewed external transitions carry no canonical author principal in
        # this model. If one contributes new content to this release, do not
        # assign that content to neighboring task owners.
        for transition in c.execute(
            "SELECT accepted_head FROM provenance_park_resolutions WHERE authority=? AND target_ref=?",
            (b["authority"], staging),
        ).fetchall():
            accepted = transition["accepted_head"]
            if (gitops.is_ancestor(repository, accepted, staged_head)
                    and not gitops.is_ancestor(repository, accepted, candidate.parents[0])):
                raise Failure("blocked", "attribution-required", "release includes reviewed external content without canonical author principal attribution")
        for row in c.execute(
            "SELECT candidate_commit, candidate_id FROM staged_candidate_provenance WHERE authority=? AND target_ref=?",
            (b["authority"], staging),
        ).fetchall():
            commit = row["candidate_commit"]
            if (gitops.is_ancestor(repository, commit, staged_head)
                    and not gitops.is_ancestor(repository, commit, candidate.parents[0])):
                try:
                    source = provenance.get_staged_candidate(ctx.store, b["authority"], staging, row["candidate_id"])
                    if source is None:
                        raise ValueError("staged source record is missing")
                    source_candidate = source["candidate"]
                    if (source_candidate["commit"] != commit
                            or gitops.parents_of(repository, commit) != tuple(source_candidate["parents"])
                            or gitops.tree_of(repository, commit) != source_candidate["tree"]):
                        raise ValueError("staged source differs from its recorded commit, parents or tree")
                except (ValueError, TypeError, KeyError, gitops.GitError) as exc:
                    raise Failure("blocked", "attribution-required", f"release staged source evidence is invalid: {exc}") from exc
                assembly = source["assembly"]
                if assembly.get("resolutions"):
                    raise Failure("blocked", "attribution-required", "release includes a staging resolution without canonical resolver principal attribution")
                task_sources.update((assembly.get("batch"), entry[0], entry[2]) for entry in assembly.get("entries", []))
    if not task_sources:
        raise Failure("blocked", "attribution-required", f"the {gate} candidate has no canonical task assignment attribution")
    authors = []
    for batch_name, task_name, head in sorted(task_sources):
        source_batch = c.execute("SELECT authority,project FROM batches WHERE name=?", (batch_name,)).fetchone()
        row = c.execute("SELECT owner,lane,head,review FROM tasks WHERE batch=? AND name=?", (batch_name, task_name)).fetchone()
        if (source_batch is None or source_batch["authority"] != b["authority"]
                or source_batch["project"] != candidate.repository
                or row is None or not row["owner"] or row["head"] != head):
            raise Failure("blocked", "attribution-required", f"canonical assignment/head for {batch_name}/{task_name} is unavailable or conflicts with staged provenance")
        authors.append(row["owner"])
    return tuple(sorted(set(authors)))


def plan(ctx, batch, gate, candidate_id=None, *, release_permit=None):
    if gate not in ("task", "staging", "release"):
        raise invalid("--gate: expected task, staging or release")
    c = ctx.store.connection
    b = load_batch(c, batch)
    trusted = current_trust(c, b["authority"])
    if trusted is None:
        raise Failure("blocked", "untrusted-policy", f"no trusted policy for authority {b['authority']}; run starlings policy trust first")
    refuse_trusted_managed_lanes(ctx, b, f"{gate} planning", allow={"staging": ("landing",), "release": ("release",)}.get(gate, ()))
    if trusted["digest"] != b["policy_digest"]:
        raise Failure("blocked", "untrusted-policy", f"batch {batch!r} recorded policy digest {b['policy_digest']} but the trusted policy for {b['authority']} is {trusted['digest']}", {"batch_digest": b["policy_digest"], "trusted_digest": trusted["digest"]})
    policy = trusted_policy(ctx, trusted["digest"])
    config = policy["gates"][gate]
    if config["scope"] == "none":
        required = config.get("approvals", 0)
        if required == 0:
            raise Failure("blocked", "gate-disabled", f"the {gate} gate has scope none in the trusted policy; nothing to plan")
        if gate == "release":
            if candidate_id is not None:
                raise invalid("--candidate applies only to the staging and task gates; release planning constructs its own candidate")
            candidate, ref, frozen = _release_candidate_for_topology(ctx, b, policy, release_permit)
        elif gate == "task":
            candidate, ref, frozen = task_candidate(c, b, candidate_id)
        else:
            candidate, ref, frozen = staging_candidate(c, b, candidate_id)
        if frozen.get("_trunk_frozen"):
            from . import trunk_candidates
            authors = trunk_candidates.input_authors(frozen["_trunk_frozen"]["inputs"])
        else:
            authors = approval_authors(ctx, b, gate, candidate, frozen)
        if frozen.get("_trunk_frozen"):
            binding = frozen["_trunk_frozen"]["binding"]
            record = BoundApprovalPlan(
                candidate.id, trusted["digest"], gate, candidate.target, candidate.base,
                candidate.commit, candidate.tree, required, authors, binding["input_id"],
                binding["input_digest"], binding["candidate_id"], binding["candidate_digest"],
            )
        else:
            record = ApprovalPlan(
                candidate.id, trusted["digest"], gate, candidate.target, candidate.base,
                candidate.commit, candidate.tree, required, authors,
            )
        with ctx.store.transaction() as tx:
            repeated = tx.execute("SELECT 1 FROM plans WHERE id=?", (record.id,)).fetchone() is not None
            if not repeated:
                tx.execute(
                    "INSERT INTO plans(id,batch,gate,candidate_id,candidate,record,policy,authority,target,changed,unmapped,created) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                    (record.id, batch, gate, candidate.id, json.dumps(candidate.to_dict(), sort_keys=True),
                     json.dumps(record.to_dict(), sort_keys=True), json.dumps(policy, sort_keys=True),
                     b["authority"], candidate.target, "[]", "{}", ctx.store.clock()),
                )
            if frozen.get("_trunk_frozen"):
                from . import trunk_candidates
                trunk_candidates.record_plan_binding(tx, record.id, frozen["_trunk_frozen"], frozen["trunk_binding"], ctx.store.clock())
        return "ok", {
            "plan_id": record.id, "plan": record.to_dict(), "batch": batch, "gate": gate,
            "candidate": candidate.to_dict(), "candidate_ref": ref, "target": candidate.target,
            "selection": "approval-only", "checks": [], "changed": [], "unmapped_paths": [],
            "unmapped_checks": [], "policy_digest": trusted["digest"],
            "approval_only": True, "required_approvals": required, "authors": list(authors),
            "repeated": repeated, **_public_frozen(frozen),
        }
    executor = config["executor"]
    if executor == "github" and gate == "task":
        raise Failure("blocked", "unsupported", "the task gate runs local execution only in v1; executor github is reserved for staging and release gates")
    if executor not in ("local", "github"):
        raise Failure("blocked", "unsupported", f"the {gate} gate uses executor {executor!r}; only local and github executors are accepted")
    if executor == "github" and "github" not in policy:
        raise Failure("blocked", "unsupported", f"the {gate} gate uses executor github but the trusted policy has no [github] table; add it, review and freeze again")
    if gate == "release":
        if candidate_id is not None:
            raise invalid("--candidate applies only to the staging and task gates; release planning constructs its own candidate")
        candidate, ref, frozen = _release_candidate_for_topology(ctx, b, policy, release_permit)
    elif gate == "task":
        candidate, ref, frozen = task_candidate(c, b, candidate_id)
    else:
        candidate, ref, frozen = staging_candidate(c, b, candidate_id)
    mirror = Path(b["mirror"])
    protect_candidate_binding(mirror, candidate, policy)
    changed = gitops.changed_paths(mirror, candidate.base, candidate.commit)
    selection, checks, unmapped, unmapped_checks = select(policy, gate, changed)
    protected_binding_fingerprint = check_adapter.binding_fingerprint(policy.get("port"))
    port_comparison = compare_candidate_port(ctx, mirror, candidate.to_dict(), policy, protected_binding_fingerprint, checks)
    if policy.get("port") is not None and port_comparison.get("status") not in ("compared", "incomplete"):
        raise Failure(
            "blocked",
            "check-port-comparison",
            "the trusted project check port could not produce a valid deterministic base/head comparison; no plan was recorded",
            {
                "candidate_id": candidate.id,
                "base": candidate.base,
                "head": candidate.commit,
                "protected_binding_fingerprint": protected_binding_fingerprint,
                "port_comparison": port_comparison,
            },
        )
    weakening_record = None
    if policy.get("port") is not None and port_comparison.get("status") in ("compared", "incomplete"):
        authors = ()
        visible_decrease = port_comparison.get("status") == "compared" and any(
            item.get("direction") == "decrease" for item in port_comparison.get("changes", [])
        )
        if visible_decrease:
            if frozen.get("_trunk_frozen"):
                from . import trunk_candidates
                authors = trunk_candidates.input_authors(frozen["_trunk_frozen"]["inputs"])
            else:
                authors = approval_authors(ctx, b, gate, candidate, frozen)
        weakening_record = TestWeakeningComparison.from_port(
            candidate.to_dict(), trusted["digest"], protected_binding_fingerprint,
            port_comparison, authors,
        )
    inputs = {"candidate": candidate.to_dict(), "policy_digest": trusted["digest"], "gate": gate, "changed": changed, "selection": selection, "checks": {check: policy["checks"][check] for check in checks}, "globs": policy.get("selection", {}), "artifacts": {check: policy.get("artifacts", {}).get(check, []) for check in checks}, "exclusive": {check: policy.get("exclusive", {}).get(check, []) for check in checks}, "limits": policy["limits"], "guest": policy.get("guest") if config["environment"] == "guest" else None, "github": policy.get("github") if executor == "github" else None}
    if frozen.get("_trunk_frozen"):
        inputs["trunk_binding"] = frozen["trunk_binding"]
    retry_contract = None
    if policy.get("retry") is not None:
        from . import retries
        retry_contract = {
            "schema": 1,
            "registry_sha256": retries.contract_digest(),
            "max_attempts": policy["retry"]["max_attempts"],
            "classes": list(policy["retry"]["classes"]),
        }
        inputs["retry_contract"] = retry_contract
    if policy.get("port") is None:
        record_args = (candidate.id, trusted["digest"], gate, tuple(checks), executor, config["environment"], selection, request_digest(inputs))
        record = RetryPlan(*record_args, retry_contract) if retry_contract is not None else Plan(*record_args)
    else:
        port_run = {
            "schema": 1,
            "adapter_schema": check_adapter.SCHEMA,
            "binding_fingerprint": protected_binding_fingerprint,
            "candidate_id": candidate.id,
            "candidate_fingerprint": candidate.id.removeprefix("candidate:"),
            "base": candidate.base,
            "head": candidate.commit,
            "head_plan": port_comparison["_head_plan"],
            "count_ids": port_comparison["_count_ids"],
        }
        record_args = (candidate.id, trusted["digest"], gate, tuple(checks), executor,
                       config["environment"], selection, request_digest(inputs), port_run)
        record = RetryBoundPlan(*record_args, retry_contract) if retry_contract is not None else BoundPlan(*record_args)
    with ctx.store.transaction() as tx:
        repeated = tx.execute("SELECT 1 FROM plans WHERE id = ?", (record.id,)).fetchone() is not None
        if not repeated:
            tx.execute("INSERT INTO plans(id, batch, gate, candidate_id, candidate, record, policy, authority, target, changed, unmapped, created) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (record.id, batch, gate, candidate.id, json.dumps(candidate.to_dict(), sort_keys=True), json.dumps(record.to_dict(), sort_keys=True), json.dumps(policy, sort_keys=True), b["authority"], candidate.target, json.dumps(changed), json.dumps({"paths": unmapped, "checks": unmapped_checks}), ctx.store.clock()))
        if weakening_record is not None:
            comparison_json = json.dumps(weakening_record.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
            existing = tx.execute("SELECT record FROM test_weakening_comparisons WHERE id=?", (weakening_record.id,)).fetchone()
            if existing is not None and existing["record"] != comparison_json:
                raise Failure("invalid", "invalid", "stored weakening comparison content does not match its content ID")
            tx.execute(
                "INSERT OR IGNORE INTO test_weakening_comparisons(id,candidate_id,policy_digest,binding_fingerprint,status,record,created) VALUES (?,?,?,?,?,?,?)",
                (weakening_record.id, weakening_record.candidate_id, weakening_record.policy_digest,
                 weakening_record.binding_fingerprint, weakening_record.comparison["status"], comparison_json, ctx.store.clock()),
            )
            bound = tx.execute("SELECT comparison_id FROM plan_weakening_comparisons WHERE plan_id=?", (record.id,)).fetchone()
            if bound is not None and bound["comparison_id"] != weakening_record.id:
                raise Failure("stale", "comparison-changed", "the deterministic comparison changed for an existing plan; plan was not rebound")
            tx.execute("INSERT OR IGNORE INTO plan_weakening_comparisons(plan_id,comparison_id) VALUES (?,?)", (record.id, weakening_record.id))
        if frozen.get("_trunk_frozen"):
            from . import trunk_candidates
            trunk_candidates.record_plan_binding(tx, record.id, frozen["_trunk_frozen"], inputs, ctx.store.clock())
    weakening_detection = "unsupported" if policy.get("port") is None else port_comparison["status"]
    public_port_comparison = {key: value for key, value in port_comparison.items() if not key.startswith("_")}
    return "ok", {"plan_id": record.id, "plan": record.to_dict(), "batch": batch, "gate": gate, "candidate": candidate.to_dict(), "candidate_ref": ref, "target": candidate.target, "selection": selection, "checks": checks, "changed": changed, "unmapped_paths": unmapped, "unmapped_checks": unmapped_checks, "policy_digest": trusted["digest"], "protected_binding_fingerprint": protected_binding_fingerprint, "weakening_detection": weakening_detection, "weakening_comparison_id": weakening_record.id if weakening_record is not None else None, "port_comparison": public_port_comparison, "repeated": repeated, **_public_frozen(frozen), **({"note": f"release candidate retained at {ref} in the coordinator mirror only; {candidate.target} in the authority was not written"} if gate == "release" else {})}


def normalize_target(value):
    if value is None:
        return None
    check_text(value, "--target")
    return value if value.startswith("refs/") else "refs/heads/" + value


def validate_stored_plan(plan_row, connection=None):
    """Load a stored plan without losing its versioned check-port context."""
    value = json.loads(plan_row["record"])
    model = stored_approval_plan(plan_row) if value.get("kind") == "approval-plan" else plan_from_dict(value)
    if model.id != plan_row["id"]:
        raise ValueError("stored plan ID differs from its canonical record")
    candidate = json.loads(plan_row["candidate"])
    policy = json.loads(plan_row["policy"])
    if model.candidate_id != candidate.get("id"):
        raise ValueError("stored plan is bound to a different immutable candidate")
    if connection is not None:
        from . import trunk_candidates
        trunk_candidates.validate_plan_binding(connection, plan_row, model, candidate)
    elif isinstance(model, BoundApprovalPlan):
        raise ValueError("bound approval-only trunk plans require persisted candidate-record validation")
    if model.schema in (3, 5):
        if policy.get("port") is None:
            raise ValueError("schema-3 plan has no trusted [port] binding")
        context = model.check_port_run
        expected = {
            "candidate_id": candidate.get("id"),
            "candidate_fingerprint": str(candidate.get("id", "")).removeprefix("candidate:"),
            "base": candidate.get("base") or candidate.get("commit"),
            "head": candidate.get("commit"),
            "binding_fingerprint": check_adapter.binding_fingerprint(policy["port"]),
        }
        if any(context.get(key) != item for key, item in expected.items()):
            raise ValueError("stored check-port context differs from the immutable candidate or trusted binding")
    elif policy.get("port") is not None:
        # An older plan has no stored head adapter plan. It must never gain
        # run linkage by regenerating candidate-controlled output at run time.
        return model, candidate, policy, False
    if model.schema in (4, 5):
        if policy.get("retry") is None or model.retry_contract.get("max_attempts") != policy["retry"].get("max_attempts") or model.retry_contract.get("classes") != policy["retry"].get("classes"):
            raise ValueError("stored retry contract differs from the immutable trusted policy")
    elif policy.get("retry") is not None:
        return model, candidate, policy, False
    return model, candidate, policy, True


def stored_weakening_comparison(connection, plan_id):
    link = connection.execute(
        "SELECT comparison_id FROM plan_weakening_comparisons WHERE plan_id=?", (plan_id,),
    ).fetchone()
    if link is None:
        return None
    row = connection.execute(
        "SELECT * FROM test_weakening_comparisons WHERE id=?", (link["comparison_id"],),
    ).fetchone()
    if row is None:
        raise Failure("invalid", "invalid", "plan references a missing weakening comparison")
    try:
        value = json.loads(row["record"])
        record = TestWeakeningComparison.from_dict(value)
    except (ValueError, TypeError, json.JSONDecodeError) as exc:
        raise Failure("invalid", "invalid", "stored weakening comparison record is malformed") from exc
    canonical = json.dumps(record.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    if (
        record.id != row["id"] or canonical != row["record"]
        or record.candidate_id != row["candidate_id"]
        or record.policy_digest != row["policy_digest"]
        or record.binding_fingerprint != row["binding_fingerprint"]
        or record.comparison["status"] != row["status"]
    ):
        raise Failure("invalid", "invalid", "stored weakening comparison fields do not match its content ID")
    return record


def live_weakening_approvals(connection, record, now):
    rows = connection.execute(
        "SELECT * FROM test_weakening_approvals WHERE comparison_id=? AND candidate_id=? "
        "AND identity_kind='trusted-principal' AND revoked_at IS NULL AND expires_at>? ORDER BY granted_at,id",
        (record.id, record.candidate_id, now),
    ).fetchall()
    eligible, principals = [], set(record.authors)
    for row in rows:
        try:
            grant = TestWeakeningApproval.from_dict(json.loads(row["record"]))
        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            raise Failure("invalid", "invalid", "stored weakening approval record is malformed") from exc
        canonical = json.dumps(grant.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
        if (
            grant.id != row["id"] or canonical != row["record"]
            or grant.comparison_id != row["comparison_id"] or grant.candidate_id != row["candidate_id"]
            or grant.principal_id != row["principal_id"] or grant.review != row["review"]
            or grant.granted_at != row["granted_at"] or grant.expires_at != row["expires_at"]
        ):
            raise Failure("invalid", "invalid", "stored weakening approval fields do not match its content ID")
        if grant.principal_id not in principals:
            eligible.append(row)
            principals.add(grant.principal_id)
    return eligible


def weakening_intent_authorization(connection, plan_row, intent_at):
    """Snapshot live grants at the protected promotion-intent boundary."""
    record = stored_weakening_comparison(connection, plan_row["id"])
    if record is None or not record.decreases:
        return None
    try:
        record.require_approvable()
    except ValueError as exc:
        raise Failure("blocked", "test-weakening-approval", str(exc)) from exc
    live = live_weakening_approvals(connection, record, int(intent_at))
    if not live:
        raise Failure("blocked", "test-weakening-approval", "the exact test decrease has no live independent approval at promotion intent")
    selected = live[:1]
    proof = TestWeakeningAuthorization(
        record.id, record.candidate_id, record.policy_digest,
        tuple(row["id"] for row in selected),
        tuple(row["principal_id"] for row in selected),
        tuple(row["review"] for row in selected), intent_at,
    )
    return proof


def verify_weakening_intent_proof(connection, promotion_row):
    """Validate immutable intent-time evidence without consulting current grant liveness."""
    plan_row = connection.execute("SELECT * FROM plans WHERE id=?", (promotion_row["plan_id"],)).fetchone()
    if plan_row is None:
        raise Failure("invalid", "invalid-promotion-proof", "promotion plan for weakening proof is missing")
    comparison = stored_weakening_comparison(connection, plan_row["id"])
    link = connection.execute(
        "SELECT authorization_id FROM promotion_test_weakening_authorizations WHERE promotion_id=?",
        (promotion_row["id"],),
    ).fetchone()
    if comparison is None or not comparison.decreases:
        if link is not None:
            raise Failure("invalid", "invalid-promotion-proof", "promotion has a weakening proof without a detected decrease")
        return None
    if not comparison.complete or not comparison.authors or link is None:
        raise Failure("invalid", "invalid-promotion-proof", "promotion is missing a complete immutable weakening intent proof")
    row = connection.execute(
        "SELECT * FROM test_weakening_authorizations WHERE id=?", (link["authorization_id"],),
    ).fetchone()
    if row is None:
        raise Failure("invalid", "invalid-promotion-proof", "promotion weakening authorization record is missing")
    try:
        proof = TestWeakeningAuthorization.from_dict(json.loads(row["record"]))
    except (ValueError, TypeError, json.JSONDecodeError) as exc:
        raise Failure("invalid", "invalid-promotion-proof", "promotion weakening authorization record is malformed") from exc
    canonical = json.dumps(proof.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    plan_record = json.loads(plan_row["record"])
    if (
        proof.id != row["id"] or canonical != row["record"]
        or proof.comparison_id != comparison.id or proof.candidate_id != comparison.candidate_id
        or proof.policy_digest != comparison.policy_digest or proof.policy_digest != row["policy_digest"]
        or proof.candidate_id != row["candidate_id"] or proof.intent_at != row["intent_at"]
        or row["created"] != proof.intent_at or row["plan_id"] != plan_row["id"]
        or plan_row["candidate_id"] != comparison.candidate_id
        or plan_record.get("policy_digest") != comparison.policy_digest
        or promotion_row["candidate_id"] != comparison.candidate_id
        or promotion_row["proof_kind"] != "ci-receipt"
        or promotion_row["receipt_id"] != promotion_row["proof_id"]
        or proof.intent_at != promotion_row["created"]
    ):
        raise Failure("invalid", "invalid-promotion-proof", "promotion weakening authorization is not bound to this intent")
    for approval_id, principal, review in zip(proof.approval_ids, proof.principals, proof.reviews):
        grant_row = connection.execute("SELECT * FROM test_weakening_approvals WHERE id=?", (approval_id,)).fetchone()
        if grant_row is None:
            raise Failure("invalid", "invalid-promotion-proof", "promotion weakening proof references a missing approval")
        try:
            grant = TestWeakeningApproval.from_dict(json.loads(grant_row["record"]))
        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            raise Failure("invalid", "invalid-promotion-proof", "promotion weakening approval record is malformed") from exc
        if (
            grant.id != approval_id or grant.comparison_id != comparison.id
            or grant.candidate_id != comparison.candidate_id or grant.principal_id != principal
            or grant.review != review or principal in comparison.authors
            or grant_row["identity_kind"] != "trusted-principal"
            or grant_row["comparison_id"] != comparison.id
            or grant_row["candidate_id"] != comparison.candidate_id
            or grant_row["principal_id"] != principal or grant_row["review"] != review
            or grant_row["granted_at"] != grant.granted_at
            or grant_row["expires_at"] != grant.expires_at
            or grant.granted_at > proof.intent_at or grant.expires_at <= proof.intent_at
            or (grant_row["revoked_at"] is not None and grant_row["revoked_at"] <= proof.intent_at)
        ):
            raise Failure("invalid", "invalid-promotion-proof", "promotion weakening approval was not eligible at intent time")
    return proof


def test_weakening_eligibility(ctx, plan_row, now=None):
    """Return fresh-use eligibility for this plan's exact comparison."""
    policy = json.loads(plan_row["policy"])
    # Legacy schema-1/opaque bindings retain ordinary check behavior, while
    # their weakening-detection result remains explicitly unsupported.
    if policy.get("port") is None:
        return True, {"status": "unsupported", "required": False, "eligible": []}
    record = stored_weakening_comparison(ctx.store.connection, plan_row["id"])
    if record is None:
        return False, {"status": "missing", "required": True, "eligible": []}
    candidate = json.loads(plan_row["candidate"])
    expected_binding = check_adapter.binding_fingerprint(policy.get("port"))
    if (
        record.candidate_id != candidate.get("id")
        or record.base != candidate.get("base")
        or record.head != candidate.get("commit")
        or record.policy_digest != json.loads(plan_row["record"])["policy_digest"]
        or record.binding_fingerprint != expected_binding
    ):
        raise Failure("invalid", "invalid", "stored weakening comparison does not match its trusted plan bindings")
    if not record.complete:
        return False, {"status": "incomplete", "comparison_id": record.id, "required": True, "eligible": []}
    if not record.decreases:
        return True, {"status": "compared", "comparison_id": record.id, "required": False, "eligible": []}
    try:
        record.require_approvable()
    except ValueError as exc:
        return False, {"status": "unattributed", "comparison_id": record.id, "required": True, "eligible": [], "reason": str(exc)}
    eligible = live_weakening_approvals(ctx.store.connection, record, ctx.store.clock() if now is None else now)
    return bool(eligible), {
        "status": "approved" if eligible else "approval-required",
        "comparison_id": record.id,
        "required": 1,
        "eligible": [row["id"] for row in eligible],
        "excluded_authors": list(record.authors),
    }


def file_digest(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def bounded_file_bytes(path, limit):
    """Read at most limit + 1 bytes from a regular, non-symlink file."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise ValueError("retained evidence is not a regular file")
        if metadata.st_size > limit:
            raise ValueError("retained evidence exceeds its size bound")
        chunks, remaining = [], limit + 1
        while remaining:
            chunk = os.read(descriptor, min(remaining, 65536))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        content = b"".join(chunks)
        if len(content) > limit:
            raise ValueError("retained evidence exceeds its size bound")
        return content
    finally:
        os.close(descriptor)


def safe_file(root, relative):
    path = Path(root) / relative
    if not relative.startswith(("logs/", "artifacts/")):
        return None
    current = Path(root)
    for part in relative.split("/"):
        current = current / part
        if current.is_symlink():
            return None
    return path if path.is_file() else None


def check_port_receipt_reasons(ctx, plan_row, receipt_model, receipt_row, plan_model, rows, retained_port_bytes):
    """Revalidate the exact inert adapter bytes bound through Evidence IDs."""
    if plan_model.schema not in (3, 5):
        return []
    context = plan_model.check_port_run
    run_id = receipt_row["run_id"]
    stdout_name = f"logs/{run_id}/check-port.stdout"
    accepted_name = f"logs/{run_id}/check-port.accepted.json"
    digests = dict(receipt_model.artifacts)
    reasons = []
    if stdout_name not in digests or accepted_name not in digests:
        return ["schema-3 plan receipt is missing its bound check-port run evidence"]
    references = []
    for item in rows:
        manifest = json.loads(item["files"])
        for name in (stdout_name, accepted_name):
            if name in manifest:
                references.append((name, item["check_id"], manifest[name]))
    expected_check = plan_model.checks[0]
    if len(references) != 2 or {(name, check_id) for name, check_id, _ in references} != {(stdout_name, expected_check), (accepted_name, expected_check)}:
        reasons.append("check-port evidence is not bound to the first planned Evidence record")
    for name, _, value in references:
        if digests.get(name) != value:
            reasons.append("check-port evidence digest differs between the receipt and Evidence manifest")
    stdout_path = safe_file(ctx.root, stdout_name)
    accepted_path = safe_file(ctx.root, accepted_name)
    if stdout_path is None or accepted_path is None:
        return reasons + ["bound check-port evidence file is missing or is a symlink"]
    stdout_bytes = retained_port_bytes.get(stdout_name)
    metadata_bytes = retained_port_bytes.get(accepted_name)
    if type(stdout_bytes) is not bytes or type(metadata_bytes) is not bytes:
        return reasons + ["bound check-port evidence exceeds its retained size bound or could not be read"]
    if hashlib.sha256(stdout_bytes).hexdigest() != digests.get(stdout_name):
        return reasons + ["bound check-port stdout differs from the receipt digest"]
    if hashlib.sha256(metadata_bytes).hexdigest() != digests.get(accepted_name):
        return reasons + ["bound check-port metadata differs from the receipt digest"]
    try:
        metadata = json.loads(metadata_bytes.decode("ascii"))
        retry_enabled = plan_model.schema == 5
        expected_keys = {"schema", "kind", "exit_code", "stdout_sha256", "failure_classes"} if retry_enabled else {"schema", "kind", "exit_code", "stdout_sha256"}
        if type(metadata) is not dict or set(metadata) != expected_keys:
            raise ValueError("accepted-run record has unknown or missing fields")
        if metadata["schema"] != (2 if retry_enabled else 1) or metadata["kind"] != "starlings-check-port-accepted-run":
            raise ValueError("accepted-run record has an unsupported schema")
        if type(metadata["exit_code"]) is not int or metadata["exit_code"] not in check_adapter.EXIT_STATUS:
            raise ValueError("accepted-run record has an invalid child exit code")
        if hashlib.sha256(stdout_bytes).hexdigest() != metadata["stdout_sha256"]:
            raise ValueError("accepted-run stdout digest does not match retained bytes")
        response = check_adapter.parse_response(stdout_bytes)
        check_adapter.validate_run_exit(metadata["exit_code"], response, context["head_plan"], context["count_ids"])
        if retry_enabled:
            from . import retries
            found_classes = retries.run_extension(response, json.loads(plan_row["policy"]).get("retry"), context["head_plan"], context["count_ids"])
            if found_classes != metadata["failure_classes"]:
                raise ValueError("accepted-run failure classes differ from the validated response extension")
        if response["status"] != "passed" and receipt_model.outcome == "passed":
            raise ValueError("non-passing check-port evidence cannot authorize a passed receipt")
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError, check_adapter.ContractError) as exc:
        reasons.append(f"bound check-port run evidence is invalid: {exc}")
    return reasons


def retry_attempt_reasons(ctx, plan_row, receipt_row, plan_model, evidence_rows, receipt_model, retained_port_bytes):
    """Revalidate signed attempt-chain artifacts against append-only Store17 rows."""
    run_id = receipt_row["run_id"]
    c = ctx.store.connection
    starts = c.execute(
        "SELECT * FROM run_attempt_starts WHERE run_id=? ORDER BY subject_id,ordinal", (run_id,),
    ).fetchall()
    outcomes = c.execute(
        "SELECT * FROM run_attempt_outcomes WHERE run_id=? ORDER BY subject_id,ordinal", (run_id,),
    ).fetchall()
    if plan_model is None or plan_model.schema not in (4, 5):
        return ["plan without retry opt-in has durable attempt records"] if starts or outcomes else []

    port_subject = "@check-port-run"
    expected_subjects = set(plan_model.checks)
    if plan_model.schema == 5:
        expected_subjects.add(port_subject)
    by_subject = {}
    for start in starts:
        by_subject.setdefault(start["subject_id"], []).append(start)
    start_keys = {(row["subject_id"], row["ordinal"]) for row in starts}
    outcome_by_key = {(row["subject_id"], row["ordinal"]): row for row in outcomes}
    unexpected = (set(by_subject) | {row["subject_id"] for row in outcomes}) - expected_subjects
    reasons = [
        f"retry-enabled plan is missing durable attempt records for {subject}"
        for subject in sorted(expected_subjects - by_subject.keys())
    ]
    reasons += [f"unexpected durable attempt records for {subject}" for subject in sorted(unexpected)]
    reasons += [
        f"attempt outcome for {subject}#{ordinal} has no start"
        for subject, ordinal in sorted(outcome_by_key.keys() - start_keys)
    ]
    if len(outcome_by_key) != len(outcomes):
        reasons.append("duplicate durable attempt outcomes")
    digests = dict(receipt_model.artifacts)
    evidence_files = {}
    evidence_by_check = {}
    for row in evidence_rows:
        evidence_by_check[row["check_id"]] = row
        for path, digest_value in json.loads(row["files"]).items():
            evidence_files[path] = (row["check_id"], digest_value)
    from . import retries

    candidate = json.loads(plan_row["candidate"])
    retry_policy = plan_model.retry_contract
    registry = retry_policy["registry_sha256"]
    chain_dir = f"logs/{run_id}/retry-attempts/"
    chain_paths = {
        subject: chain_dir + hashlib.sha256(subject.encode("utf-8")).hexdigest()[:24] + ".json"
        for subject in expected_subjects
    }
    chain_pattern = re.compile(re.escape(chain_dir) + r"[0-9a-f]{24}\.json")
    signed_chains = {path for path in digests if chain_pattern.fullmatch(path)}
    if signed_chains.difference(chain_paths.values()):
        reasons.append("receipt binds an unexpected signed attempt chain")
    for subject in sorted(expected_subjects & by_subject.keys()):
        subject_starts = by_subject[subject]
        if [item["ordinal"] for item in subject_starts] != list(range(1, len(subject_starts) + 1)):
            reasons.append(f"attempt sequence for {subject} is incomplete")
            continue
        ordered = []
        chain = "0" * 64
        for start in subject_starts:
            if hashlib.sha256(start["context_json"].encode("ascii")).hexdigest() != start["context_sha256"]:
                reasons.append(f"attempt start for {subject}#{start['ordinal']} has an invalid digest")
                continue
            outcome = outcome_by_key.get((subject, start["ordinal"]))
            if outcome is None:
                reasons.append(f"attempt {subject}#{start['ordinal']} has no final outcome")
                continue
            if hashlib.sha256(outcome["outcome_json"].encode("ascii")).hexdigest() != outcome["outcome_sha256"]:
                reasons.append(f"attempt outcome for {subject}#{start['ordinal']} has an invalid digest")
                continue
            try:
                start_record = json.loads(start["context_json"])
                outcome_record = json.loads(outcome["outcome_json"])
                if not isinstance(start_record, dict) or not isinstance(outcome_record, dict):
                    raise ValueError("start and outcome must be objects")
                if start_record.get("ordinal") != start["ordinal"] or start_record.get("subject_id") != subject:
                    raise ValueError("start context identity mismatch")
                if outcome_record.get("ordinal") != start["ordinal"] or outcome_record.get("subject_id") != subject:
                    raise ValueError("outcome identity mismatch")
                if any(start_record.get(key) != value for key, value in (
                    ("run_id", run_id), ("plan_id", plan_row["id"]),
                    ("candidate_id", plan_row["candidate_id"]),
                    ("policy_digest", plan_model.policy_digest),
                    ("candidate_commit", candidate["commit"]),
                    ("candidate_base", candidate.get("base") or candidate["commit"]),
                )):
                    raise ValueError("attempt context differs from the immutable plan or candidate")
                if subject == port_subject and start_record.get("check_port_run") != plan_model.check_port_run:
                    raise ValueError("attempt check-port context differs from the immutable bound plan")
                failure_class = outcome_record.get("failure_class")
                origin = outcome_record.get("origin")
                if failure_class is not None and failure_class not in retries.FAILURE_CLASSES:
                    raise ValueError("attempt uses an unknown failure class")
                if failure_class == "dependency_unavailable" and origin != "project_claim":
                    raise ValueError("project class has the wrong origin")
                if failure_class in ("runner_start_error", "runner_supervision_error") and origin != "caller_observed":
                    raise ValueError("caller class has the wrong origin")
                if plan_model.executor == "github":
                    if (subject == port_subject or outcome_record.get("execution_kind") != "hosted"
                            or outcome_record.get("remote_terminal") is not True
                            or outcome_record.get("cleanup_complete") is not None
                            or failure_class is not None or origin is not None):
                        raise ValueError("hosted outcome does not describe one confirmed remote terminal result")
                    evidence = evidence_by_check.get(subject)
                    if evidence is None:
                        raise ValueError("hosted attempt has no matching final evidence row")
                    metrics = json.loads(evidence["metrics"])
                    if (outcome_record.get("status") != evidence["status"]
                            or outcome_record.get("exit_code") != evidence["exit_code"]
                            or outcome_record.get("host_binding") != metrics.get("host")
                            or outcome_record.get("host_event") != metrics.get("host_event")):
                        raise ValueError("hosted terminal outcome differs from bound host evidence")
                    stdout_path = f"logs/{run_id}/{subject}.out"
                    stdout_binding = evidence_files.get(stdout_path)
                    if (stdout_binding is None or stdout_binding[0] != subject
                            or stdout_binding[1] != outcome_record.get("response_sha256")):
                        raise ValueError("hosted response digest differs from signed stdout evidence")
                elif "execution_kind" in outcome_record:
                    raise ValueError("non-hosted attempt cannot claim hosted execution")
                ordered_context = dict(start_record)
                ordered_context.pop("ordinal", None)
                if ordered and ordered[-1]["_context"] != ordered_context:
                    raise ValueError("frozen attempt context changed")
                link = hashlib.sha256((chain + start["context_sha256"] + outcome["outcome_sha256"]).encode("ascii")).hexdigest()
                ordered.append({"ordinal": start["ordinal"], "start": start_record, "start_sha256": start["context_sha256"],
                                "outcome": outcome_record, "outcome_sha256": outcome["outcome_sha256"],
                                "chain_sha256": link, "_context": ordered_context})
                chain = link
            except (ValueError, TypeError, json.JSONDecodeError) as exc:
                reasons.append(f"attempt {subject}#{start['ordinal']} is malformed: {exc}")
        if len(ordered) != len(subject_starts):
            continue
        if len(ordered) > retry_policy["max_attempts"]:
            reasons.append(f"attempt chain for {subject} exceeds the trusted retry budget")
        for prior in ordered[:-1]:
            output = prior["outcome"]
            if (output.get("status") != "infrastructure_failure"
                    or output.get("failure_class") not in retry_policy["classes"]
                    or output.get("cleanup_complete") is not True):
                reasons.append(f"attempt chain for {subject} retried a terminal or disallowed outcome")
        final = ordered[-1]["outcome"]
        if plan_model.executor != "github":
            if final.get("cleanup_complete") is not True:
                reasons.append(f"final attempt for {subject} does not confirm local cleanup")
            if subject == port_subject:
                metadata = retained_port_bytes.get(f"logs/{run_id}/check-port.accepted.json")
                if isinstance(metadata, bytes):
                    try:
                        accepted = json.loads(metadata)
                        code = accepted["exit_code"]
                        if (final.get("status") != check_adapter.EXIT_STATUS[code]
                                or final.get("exit_code") != code
                                or final.get("response_sha256") != accepted["stdout_sha256"]
                                or sorted(final["failure_classes"]) != sorted(accepted["failure_classes"].values())):
                            reasons.append("final attempt for @check-port-run differs from accepted check-port evidence")
                    except (KeyError, TypeError, ValueError, AttributeError):
                        reasons.append("final attempt for @check-port-run has malformed accepted check-port evidence")
            else:
                evidence = evidence_by_check.get(subject)
                stdout_path = f"logs/{run_id}/retry-attempts/{subject}-{ordered[-1]['ordinal']:04d}.out"
                stdout_binding = evidence_files.get(stdout_path)
                if (evidence is None or final.get("status") != evidence["status"]
                        or final.get("exit_code") != evidence["exit_code"]
                        or final.get("failure_class") is not None
                        or (stdout_binding is not None and stdout_binding[0] != subject)
                        or final.get("response_sha256") != (stdout_binding[1] if stdout_binding else None)):
                    reasons.append(f"final attempt for {subject} differs from bound check evidence")
        chain_path = chain_paths[subject]
        expected_check = plan_model.checks[0] if subject == port_subject else subject
        file_binding = evidence_files.get(chain_path)
        if file_binding is None or file_binding[0] != expected_check or digests.get(chain_path) != file_binding[1]:
            reasons.append(f"signed evidence is missing the attempt chain for {subject}")
            continue
        path = safe_file(ctx.root, chain_path)
        try:
            if path is None:
                raise ValueError("chain file is missing or a symlink")
            content = bounded_file_bytes(path, 1_048_576)
            if hashlib.sha256(content).hexdigest() != digests.get(chain_path):
                raise ValueError("chain file differs from signed digest")
            stored = json.loads(content.decode("ascii"))
            expected = {"schema": 1, "kind": "starlings-retry-attempt-chain", "registry_sha256": registry,
                        "subject_id": subject,
                        "attempts": [{key: value for key, value in item.items() if key != "_context"} for item in ordered],
                        "chain_sha256": chain}
            if stored != expected:
                raise ValueError("chain artifact differs from durable attempt rows")
        except (OSError, ValueError, UnicodeError, json.JSONDecodeError) as exc:
            reasons.append(f"signed attempt chain for {subject} is invalid: {exc}")
    return reasons


def consumed_approvals(ctx, record):
    """Approvals the run's checks were shown, read from the retained context files the receipt binds."""
    found = {}
    for path, _ in record.artifacts:
        if not (path.startswith("logs/") and path.endswith(".context.json")):
            continue
        retained = safe_file(ctx.root, path)
        if retained is None:
            continue
        try:
            shown = json.loads(retained.read_text(encoding="utf-8")).get("approvals", [])
        except (ValueError, AttributeError, UnicodeError):
            continue
        for item in shown if type(shown) is list else []:
            if type(item) is dict and type(item.get("id")) is str and type(item.get("by")) is str:
                found[item["id"]] = {"id": item["id"], "by": item["by"], "review": item.get("review")}
    return [found[key] for key in sorted(found)]


def dead_approvals(c, plan_id, consumed, now):
    """Consumed approvals with no live grant by the same identity for the same review on this plan."""
    return [item for item in consumed if c.execute("SELECT 1 FROM approvals WHERE plan_id = ? AND by_identity = ? AND review IS ? AND revoked_at IS NULL AND expires_at > ? LIMIT 1", (plan_id, item["by"], item["review"], now)).fetchone() is None]


def hosted_reasons(ctx, plan_row, plan_record, candidate, rows):
    reasons = []
    policy = json.loads(plan_row["policy"])
    config = policy.get("github")
    if not config:
        return ["the plan's policy has no [github] table for an executor-github receipt"]
    lanes = adapters_host.candidate_lanes(ctx.store.connection, plan_row)
    expected_event = adapters_host.submission_event(policy, plan_row["batch"], plan_record["gate"], lanes)
    expected = {"adapter": config.get("adapter", "fake"), "host": config.get("host", "fake.local"), "repo": candidate["repository"], "workflow": config["workflow"], "revision": config["reusable_workflow"], "head_sha": candidate["commit"]}
    bound = []
    for item in rows:
        metrics = json.loads(item["metrics"])
        host = metrics.get("host")
        if type(host) is not dict:
            reasons.append(f"evidence for {item['check_id']} has no host binding")
            continue
        for key, value in expected.items():
            if host.get(key) != value:
                reasons.append(f"evidence for {item['check_id']} binds host {key} {host.get(key)!r}, expected {value!r}")
        if host.get("event") != expected_event:
            reasons.append(f"evidence for {item['check_id']} binds submission event {host.get('event')!r}, expected {expected_event!r}")
        if type(host.get("run_id")) is not str or type(host.get("attempt")) is not int or host.get("attempt", 0) < 1:
            reasons.append(f"evidence for {item['check_id']} has no valid host run id or attempt")
        else:
            bound.append((item, host))
    try:
        adapter = adapters_host.binding(ctx, policy)
        log = adapter.event_log()
    except Failure as exc:
        log, reasons_extra = None, [f"adapter event log is unavailable: {exc.code}"]
        reasons += reasons_extra
    if log is not None:
        for item, host in bound:
            requested = next((event for event in log if event.get("type") == "workflow_run" and event.get("action") == "requested" and event.get("run_id") == host["run_id"] and event.get("attempt") == host["attempt"]), None)
            if requested is None:
                reasons.append(f"adapter event log has no matching requested workflow_run for {item['check_id']} (run {host['run_id']} attempt {host['attempt']})")
            elif any(requested.get(key) != value for key, value in (("name", item["check_id"]), ("repo", host.get("repo")), ("workflow", host.get("workflow")), ("revision", host.get("revision")), ("head_sha", host.get("head_sha")), ("event", host.get("event")))):
                reasons.append(f"adapter event log's requested workflow_run for {item['check_id']} (run {host['run_id']} attempt {host['attempt']}) does not match the bound submission")
            found = next((event for event in log if event.get("type") == "workflow_run" and event.get("action") == "completed" and event.get("run_id") == host["run_id"] and event.get("attempt") == host["attempt"] and event.get("name") == item["check_id"] and event.get("workflow") == host.get("workflow") and event.get("revision") == host.get("revision") and event.get("head_sha") == host.get("head_sha")), None)
            if found is None:
                reasons.append(f"adapter event log has no matching completed workflow_run for {item['check_id']} (run {host['run_id']} attempt {host['attempt']})")
            elif found.get("conclusion") == "success" and item["status"] not in ("passed", "missing-artifact"):
                reasons.append(f"adapter log records conclusion 'success' for {item['check_id']} but evidence status is {item['status']!r}")
            elif found.get("conclusion") in ("failure", "cancelled", "skipped", "timed_out") and item["status"] == "passed":
                reasons.append(f"adapter log records conclusion {found['conclusion']!r} for {item['check_id']} but evidence status is 'passed'")
    return reasons


def assess(ctx, receipt_id, target=None, *, historical=False):
    """Check receipt evidence. Historical callers supply their own signer and authorization proof."""
    c = ctx.store.connection
    row = c.execute("SELECT * FROM receipts WHERE id = ?", (receipt_id,)).fetchone()
    if row is None:
        raise invalid(f"unknown receipt {receipt_id!r}")
    invalid_reasons, stale_reasons = [], []
    try:
        record = Receipt.from_dict(json.loads(row["record"]))
    except (ValueError, TypeError) as exc:
        return "invalid", {"receipt_id": receipt_id, "status": "invalid", "reasons": [f"receipt record is malformed: {exc}"]}
    if record.id != receipt_id:
        invalid_reasons.append("receipt record does not match its ID")
    plan_row = c.execute("SELECT * FROM plans WHERE id = ?", (record.plan_id,)).fetchone()
    if plan_row is None or plan_row["id"] != row["plan_id"]:
        invalid_reasons.append("receipt plan is not recorded")
        return "invalid", {"receipt_id": receipt_id, "status": "invalid", "reasons": invalid_reasons}
    plan_record = json.loads(plan_row["record"])
    candidate = json.loads(plan_row["candidate"])
    try:
        plan_model, stored_candidate, stored_policy, _ = validate_stored_plan(plan_row, c)
        if stored_candidate != candidate:
            raise ValueError("plan candidate column differs from its canonical candidate")
    except (KeyError, TypeError, ValueError) as exc:
        invalid_reasons.append(f"stored plan record is malformed: {exc}")
        plan_model, stored_policy = None, {}
    legacy_configured_port = bool(stored_policy.get("port") is not None and plan_model is not None and plan_model.schema not in (3, 5))
    if legacy_configured_port:
        if historical:
            historical_note = "legacy configured-port receipt has no run-evidence linkage; check-port qualification is not asserted"
        else:
            stale_reasons.append("legacy configured-port plan predates bound run evidence; replan before using this receipt")
            historical_note = None
    else:
        historical_note = None
    current_fingerprint = None
    if not historical:
        try:
            current_fingerprint = signer.fingerprint(ctx.root)
        except signer.SignerError as exc:
            stale_reasons.append(str(exc))
        if current_fingerprint is not None and record.verifier["fingerprint"] != current_fingerprint:
            stale_reasons.append(f"receipt was signed by verifier key {record.verifier['fingerprint']}, the current signer is {current_fingerprint}")
        elif current_fingerprint is not None and not signer.verify(ctx.root, record.payload(), row["signature"]):
            invalid_reasons.append("signature does not verify against the allowed signers")
    if (record.candidate_id, record.target, record.base, record.commit, record.tree, record.policy_digest) != (candidate["id"], candidate["target"], candidate["base"], candidate["commit"], candidate["tree"], plan_record["policy_digest"]):
        invalid_reasons.append("receipt does not match its plan's candidate or policy")
    if record.environment != plan_record["environment"] or record.executor != plan_record["executor"]:
        invalid_reasons.append("receipt executor or environment differs from the plan")
    expected = normalize_target(target) or plan_row["target"]
    if record.target != expected:
        invalid_reasons.append(f"receipt target {record.target} is not the expected target {expected}")
    digests = dict(record.artifacts)
    port_payloads = {}
    if plan_model is not None and plan_model.schema in (3, 5):
        port_payloads = {
            f"logs/{row['run_id']}/check-port.stdout": check_adapter.MAX_BYTES,
            f"logs/{row['run_id']}/check-port.accepted.json": 4096,
        }
    for path, value in record.artifacts:
        found = safe_file(ctx.root, path)
        if found is None:
            invalid_reasons.append(f"retained file is missing: {path}")
        elif path in port_payloads:
            try:
                content = bounded_file_bytes(found, port_payloads[path])
                port_payloads[path] = content
                if hashlib.sha256(content).hexdigest() != value:
                    invalid_reasons.append(f"retained file was modified: {path}")
            except (OSError, ValueError) as exc:
                invalid_reasons.append(f"retained file is invalid: {path}: {exc}")
        elif file_digest(found) != value:
            invalid_reasons.append(f"retained file was modified: {path}")
    rows = c.execute("SELECT * FROM evidence WHERE run_id = ? ORDER BY position", (row["run_id"],)).fetchall()
    if [item["evidence_id"] for item in rows] != list(record.evidence) or [item["check_id"] for item in rows] != plan_record["checks"]:
        invalid_reasons.append("receipt evidence does not match the retained evidence for every planned check")
    else:
        for item in rows:
            manifest = json.loads(item["files"])
            if any(digests.get(path) != value for path, value in manifest.items()):
                invalid_reasons.append(f"evidence for {item['check_id']} lists files not bound by the receipt")
            elif Evidence(record.plan_id, item["check_id"], item["exit_code"], request_digest(manifest)).id != item["evidence_id"]:
                invalid_reasons.append(f"evidence for {item['check_id']} does not match its content ID")
        if sorted(path for item in rows for path in json.loads(item["files"])) != sorted(digests):
            invalid_reasons.append("receipt binds files that no evidence lists")
    if plan_model is not None and plan_model.schema in (3, 5):
        invalid_reasons += check_port_receipt_reasons(ctx, plan_row, record, row, plan_model, rows, port_payloads)
    invalid_reasons += retry_attempt_reasons(ctx, plan_row, row, plan_model, rows, record, port_payloads)
    if plan_record["executor"] == "github":
        invalid_reasons += hosted_reasons(ctx, plan_row, plan_record, candidate, rows)
    if historical:
        status = "invalid" if invalid_reasons else "failed" if record.outcome != "passed" else "evidence-valid"
        return status, {
            "status": status, "outcome": record.outcome,
            "reasons": invalid_reasons + ([historical_note] if historical_note else []), "authorizes": False,
        }
    consumed = consumed_approvals(ctx, record)
    dead = dead_approvals(c, record.plan_id, consumed, ctx.store.clock())
    for item in dead:
        stale_reasons.append(f"approval {item['id']} by {item['by']!r} (review {item['review']!r}), which the checks were shown, is no longer live: it was revoked or has expired")
    trusted = current_trust(c, row["authority"])
    if trusted is None or trusted["digest"] != record.policy_digest:
        stale_reasons.append(f"policy {record.policy_digest} is no longer the trusted policy for {row['authority']}" + (f" (now {trusted['digest']})" if trusted else ""))
    repository = Path(c.execute("SELECT mirror FROM batches WHERE name = ?", (plan_row["batch"],)).fetchone()["mirror"]) if LANE_REF.fullmatch(record.target) else Path(row["authority"])
    head = gitops.resolve(repository, record.target)
    if head != record.base:
        stale_reasons.append(f"{record.target} in the {'coordinator mirror' if LANE_REF.fullmatch(record.target) else 'authority'} is {head}, not the receipt base {record.base}")
    weakening_ok, weakening = test_weakening_eligibility(ctx, plan_row)
    if not weakening_ok:
        stale_reasons.append("test-weakening authorization is no longer eligible for a fresh use: " + weakening["status"])
    status = "invalid" if invalid_reasons else "failed" if record.outcome != "passed" else "stale" if stale_reasons else "valid"
    reasons = invalid_reasons + stale_reasons + (["receipt records a failed outcome"] if record.outcome != "passed" else [])
    return status, {"receipt_id": receipt_id, "status": status, "outcome": record.outcome, "reasons": reasons, "plan_id": record.plan_id, "run_id": row["run_id"], "candidate_id": record.candidate_id, "target": record.target, "expected_target": expected, "base": record.base, "authority_head": head, "policy_digest": record.policy_digest, "trusted_digest": trusted["digest"] if trusted else None, "verifier": record.verifier, "current_fingerprint": current_fingerprint, "authorizes": status == "valid", "consumed_approvals": [{**item, "live": item not in dead} for item in consumed], "test_weakening": weakening, "receipt": record.to_dict()}


def check(ctx, receipt_id, target=None):
    status, data = assess(ctx, receipt_id, target)
    return ("ok" if status == "valid" else status), data
