"""One-command release for a mirror authority.

``starlings release`` chains the commands an operator would otherwise script:
``authority sync``, ``batch prepare``, ``plan --gate release``, ``run``,
``check``, a second read of the upstream heads, ``promote`` and ``authority
publish``. It adds no authority of its own: every step is the same function the
individual command runs, with the same leases, journal and rechecks.
"""

import getpass
import hashlib
import json
import shlex
import time
from pathlib import Path

from . import audit, batches, gitops, promotion, release_windows, runner, topology, trunk_candidates, upstream, verifier
from .batches import EXIT, Failure
from .gitops import GitError
from .policy import PolicyError, parse
from .release_windows import WindowConflict

MEANING = {
    3: "CONFLICT (exit 3): Starlings already holds a different record under the same name (a batch, an approval or a trust record), or a file it needs is missing or unwritable. Nothing was landed or published. Read the message above; the same name is never reused for different inputs.",
    4: "PENDING (exit 4): a step was accepted but has not finished. Nothing was landed or published. Run the same release command again; if it then reports a held lease or an interrupted run, run `starlings recover <batch>` first.",
    5: "BLOCKED (exit 5): a precondition does not hold, and nothing was landed or published by this command. The code in brackets says which: untrusted-policy needs `starlings policy trust`; no-signer needs `starlings signer init`; approval-required needs `--approve`; release-conflict is fixed on the staging branch; staging-ahead and release-ahead are cleared with `starlings authority discard`; lease-held means another command is running; release-window-active or release-window-replay means the durable release window needs reconciliation before another attempt.",
    6: "STALE (exit 6): a branch, the trusted policy, an approval or the receipt changed while the release was running. Read the message above for what was and was not written, then run the release again.",
    7: "FAILED (exit 7): a check failed, the run was interrupted, or Git, the upstream or the state database reported an error. The release branch was not advanced by a failed check. Read the check logs named above, fix the cause on the staging branch and release again.",
}


def batch_name(release_head, staging_head):
    return f"release-{release_head[:12]}-{staging_head[:12]}"


def staging_policy(authority, staging, staging_head):
    result = gitops.git(authority, "cat-file", "blob", f"{staging_head}:starlings.toml", ok=(0, 128), text=False)
    if result.returncode:
        raise Failure("blocked", "no-policy", f"{staging} head {staging_head} has no starlings.toml; add the policy to the staging branch first")
    try:
        return result.stdout, parse(result.stdout.decode("utf-8"))
    except (PolicyError, UnicodeError) as exc:
        raise Failure("invalid", "invalid", f"starlings.toml at {staging} head {staging_head} is invalid: {exc}") from exc


def trust_command(ctx, authority, commit, trusted):
    return f"starlings policy trust --state-dir {shlex.quote(str(ctx.root))} --directory {shlex.quote(str(ctx.directory))} --authority {shlex.quote(str(authority))} --commit {commit} --review <review-reference>" + (f" --supersedes {trusted['digest']}" if trusted is not None else "")


def check_lines(run):
    lines = []
    for item in run.get("checks", []):
        code = item.get("exit_code")
        ended = f"killed by signal {-code}" if type(code) is int and code < 0 else f"exit {code}"
        lines.append(f"  {item['check']}: {item['status']} ({ended}) in {item.get('metrics', {}).get('duration_seconds')} s")
    return lines


def freeze_release_inputs(ctx, window, authority, mode, synced, plan_id):
    """Pin exact validated policy, candidate, plan, approvals and relevant refs."""
    c = ctx.store.connection
    plan_row = c.execute("SELECT * FROM plans WHERE id = ?", (plan_id,)).fetchone()
    if plan_row is None or plan_row["gate"] != "release" or plan_row["authority"] != str(authority):
        raise Failure("stale", "stale-plan", f"release plan {plan_id} is missing or does not belong to this authority")
    plan_record = json.loads(plan_row["record"])
    candidate = json.loads(plan_row["candidate"])
    trusted = verifier.current_trust(c, str(authority))
    if trusted is None or trusted["digest"] != plan_record["policy_digest"]:
        raise Failure("stale", "policy-changed", "the trusted policy changed before the release inputs could be frozen")
    policy_path = ctx.root / "policy" / f"{trusted['digest']}.toml"
    try:
        policy_source = policy_path.read_bytes()
        policy = verifier.trusted_policy(ctx, trusted["digest"])
    except (OSError, Failure) as exc:
        raise Failure("stale", "policy-changed", "the trusted policy content is unavailable while freezing release inputs") from exc
    if hashlib.sha256(policy_source).hexdigest() != trusted["digest"]:
        raise Failure("stale", "policy-changed", "the trusted policy content changed while freezing release inputs")
    batch = c.execute("SELECT staging, release FROM batches WHERE name = ?", (plan_row["batch"],)).fetchone()
    if batch is None:
        raise Failure("stale", "stale-plan", f"release plan {plan_id} has no batch")
    candidate_ref_row = c.execute("SELECT ref FROM release_candidates WHERE id = ?", (plan_row["candidate_id"],)).fetchone()
    refs = {
        "upstream": dict(synced.get("upstream_heads", {})),
        "authority": {
            f"refs/heads/{batch['release']}": gitops.resolve(authority, f"refs/heads/{batch['release']}"),
            f"refs/heads/{batch['staging']}": gitops.resolve(authority, f"refs/heads/{batch['staging']}"),
        },
        "candidate_ref": candidate_ref_row["ref"] if candidate_ref_row is not None else None,
        "target": plan_row["target"],
    }
    if synced.get("state") != "unpublished" and any(
        refs["authority"].get(f"refs/heads/{branch}") != head
        for branch, head in refs["upstream"].items()
    ):
        raise Failure("stale", "release-inputs-changed", "an authority ref moved after sync and before the release inputs could be frozen")
    approvals = []
    for row in c.execute("SELECT * FROM approvals WHERE plan_id = ? ORDER BY id", (plan_id,)).fetchall():
        approvals.append({
            "approval_id": row["id"], "candidate_id": row["candidate_id"],
            "by": row["by_identity"], "review": row["review"],
            "granted_at": row["granted_at"], "expires_at": row["expires_at"],
            "revoked_at": row["revoked_at"], "record": json.loads(row["record"]),
        })
    inputs = {
        "schema": 1, "authority": str(authority), "target": plan_row["target"],
        "mode": mode or "promote", "refs": refs,
        "policy": {"digest": trusted["digest"], "source": policy_source.decode("utf-8"), "canonical": policy},
        "candidate": candidate, "plan": {"id": plan_id, "record": plan_record, "policy": json.loads(plan_row["policy"])},
        "approvals": approvals,
    }
    return release_windows.freeze_inputs(ctx.store, window["id"], inputs)


def validate_frozen_release_inputs(ctx, window_id, phase, authority):
    """Fail closed on plan/policy/approval substitution while retaining live gates."""
    frozen = release_windows.frozen_inputs(ctx.store, window_id)
    if frozen is None:
        raise Failure("stale", "release-inputs-missing", "the active release window has no frozen input record")
    inputs = frozen["inputs"]
    encoded = json.dumps(inputs, sort_keys=True, separators=(",", ":"), allow_nan=False)
    if hashlib.sha256(encoded.encode("utf-8")).hexdigest() != frozen["digest"]:
        raise Failure("invalid", "release-inputs-corrupt", "the frozen release input digest does not match its stored content")
    plan_id = inputs["plan"]["id"]
    row = ctx.store.connection.execute("SELECT * FROM plans WHERE id = ?", (plan_id,)).fetchone()
    if row is None or json.loads(row["record"]) != inputs["plan"]["record"] or json.loads(row["candidate"]) != inputs["candidate"] or json.loads(row["policy"]) != inputs["plan"]["policy"]:
        raise Failure("stale", "release-inputs-changed", "the planned candidate, plan or policy changed after release inputs were frozen")
    batch = ctx.store.connection.execute("SELECT mirror FROM batches WHERE name = ?", (row["batch"],)).fetchone()
    candidate_ref = inputs["refs"].get("candidate_ref")
    if batch is None or candidate_ref is None or gitops.resolve(batch["mirror"], candidate_ref) != inputs["candidate"]["commit"]:
        raise Failure("stale", "release-inputs-changed", "the candidate ref changed after release inputs were frozen")
    trust = verifier.current_trust(ctx.store.connection, str(authority))
    if trust is None or trust["digest"] != inputs["policy"]["digest"] or row["record"] is None:
        raise Failure("stale", "release-inputs-changed", "the trusted policy changed after release inputs were frozen")
    try:
        policy_path = ctx.root / "policy" / f"{trust['digest']}.toml"
        policy_source = policy_path.read_bytes()
        current_policy = verifier.trusted_policy(ctx, trust["digest"])
    except (OSError, Failure) as exc:
        raise Failure("stale", "release-inputs-changed", "the trusted policy content is unavailable after release inputs were frozen") from exc
    if policy_source.decode("utf-8") != inputs["policy"]["source"] or current_policy != inputs["policy"]["canonical"]:
        raise Failure("stale", "release-inputs-changed", "the trusted policy content changed after release inputs were frozen")
    current_approvals = ctx.store.connection.execute(
        "SELECT id, candidate_id, by_identity, review, granted_at, expires_at, record FROM approvals WHERE plan_id = ? ORDER BY id",
        (plan_id,),
    ).fetchall()
    pinned_by_id = {item["approval_id"]: item for item in inputs["approvals"]}
    if {approval["id"] for approval in current_approvals} != set(pinned_by_id):
        raise Failure("stale", "release-inputs-changed", "the approval set changed after release inputs were frozen")
    for approval in current_approvals:
        pinned = pinned_by_id.get(approval["id"])
        current_record = {
            "approval_id": approval["id"], "candidate_id": approval["candidate_id"],
            "by": approval["by_identity"], "review": approval["review"],
            "granted_at": approval["granted_at"], "expires_at": approval["expires_at"],
            "record": json.loads(approval["record"]),
        }
        if pinned is None or any(pinned[key] != current_record[key] for key in current_record):
            raise Failure("stale", "release-inputs-changed", "the approval set changed after release inputs were frozen")
    refs = inputs["refs"]["authority"]
    if phase in ("run", "promote"):
        changed = {ref: gitops.resolve(authority, ref) for ref in refs}
        if changed != refs:
            raise Failure("stale", "release-inputs-changed", "an authority ref changed after release inputs were frozen", {"expected_refs": refs, "observed_refs": changed})
    elif phase == "publish":
        staging_ref = next((ref for ref in refs if ref != inputs["target"]), None)
        if staging_ref is not None and gitops.resolve(authority, staging_ref) != refs[staging_ref]:
            raise Failure("stale", "release-inputs-changed", "the staging ref changed after release inputs were frozen")


def release(ctx, authority=None, mode=None, approve=None, by=None, timeout=None, owner=None, seconds=600, allow_unprotected=False, interrupt=None, *, batch=None, _service_fence=None, _service_approval=None):
    if _service_approval is not None:
        from . import service_release
        active = audit.current()
        if (not isinstance(_service_approval, service_release._ReleaseApprovalGrant)
                or _service_fence is None or _service_approval.fence is not _service_fence
                or active is None or active[0] is not ctx.store
                or active[1].method != "release.execute"):
            raise audit.AuditFailure("service approval requires a private release-bound principal grant")
    if _service_fence is not None:
        from . import service_authority
        active = audit.current()
        if (not isinstance(_service_fence, service_authority._ServiceDispatchFence)
                or active is None or active[0] is not ctx.store
                or active[1].method != "release.execute"):
            raise audit.AuditFailure("service release fence requires the bound release.execute context")
    if mode not in (None, "dry-run", "publish"):
        raise batches.invalid("release: expected --dry-run, --publish or neither")
    if audit.current() is not None:
        return _release_impl(ctx, authority, mode, approve, by, timeout, owner, seconds, allow_unprotected, interrupt, _service_fence, _service_approval, batch)
    expected = {
        "authorityDigest": hashlib.sha256(str(authority).encode("utf-8")).hexdigest() if authority is not None else None,
        "mode": mode or "promote",
        "batch": batch,
    }
    with audit.scope(ctx.store, method="release.execute", expected=expected) as context:
        try:
            response = _release_impl(ctx, authority, mode, approve, by, timeout, owner, seconds, allow_unprotected, interrupt, _service_fence, _service_approval, batch)
        except BaseException:
            window = ctx.store.connection.execute(
                "SELECT state FROM release_windows WHERE operation_id = ?", (context.operation_id,)
            ).fetchone()
            audit.set_outcome(context, "reconciliation-required" if window and window["state"] != "closed" else "failed")
            raise
        audit.set_outcome(context, response[1].get("state", "succeeded"))
        return response


def _release_impl(ctx, authority, mode, approve, by, timeout, owner, seconds, allow_unprotected, interrupt, service_fence=None, service_approval=None, batch=None):
    result = {"mode": mode or "promote", "steps": [], "timings": {}, "summary": []}
    state = {"step": "start"}

    def step(name, function, *args, **kwargs):
        if interrupt is not None and interrupt.is_set():
            raise Failure("failed", "interrupted", f"the release was stopped by a signal before the {name} step; no further step ran")
        state["step"] = name
        begin = time.monotonic()
        try:
            outcome = function(*args, **kwargs)
        finally:
            result["timings"][name] = round(time.monotonic() - begin, 3)
        result["steps"].append(name)
        return outcome

    def say(line):
        result["summary"].append(line)

    try:
        return run_release(ctx, authority, mode, approve, by, timeout, owner, seconds, allow_unprotected, interrupt, result, state, step, say, service_fence, service_approval, batch)
    except Failure as exc:
        code = EXIT[exc.status]
        if exc.code == "interrupted":
            hint = "INTERRUPTED: the release was stopped by a signal. No receipt was signed for an unfinished run and no later step ran. " + ("The release was already promoted in the authority and waits for `starlings release --publish`. " if "promote" in result["steps"] else "Nothing was promoted or published. ") + "Run the same command again; if it reports a held lease or a running run, run `starlings recover <batch>` first."
        else:
            hint = MEANING.get(code, "")
        data = {**result, "stopped_at": state["step"], "meaning": hint, "detail": exc.data}
        raise Failure(exc.status, exc.code, f"release stopped at {state['step']} [{exc.code}]: {exc.message}" + (f"\n{hint}" if hint else ""), data) from exc
    except GitError as exc:
        data = {**result, "stopped_at": state["step"], "meaning": MEANING[7]}
        raise Failure("failed", "git", f"release stopped at {state['step']} [git]: {upstream.redact(str(exc))}\n{MEANING[7]}", data) from exc


def run_release(ctx, authority, mode, approve, by, timeout, owner, seconds, allow_unprotected, interrupt, result, state, step, say, service_fence=None, service_approval=None, batch=None):
    # Resolve the trusted integration target without refreshing it. The durable
    # window must exist before sync can update authority refs.
    authority_hint = Path(authority) if authority is not None else ctx.root / "authority.git"
    if not authority_hint.is_absolute():
        raise batches.invalid("--authority must be an absolute path to a local bare repository")
    authority_hint = authority_hint.resolve()
    trusted = verifier.current_trust(ctx.store.connection, str(authority_hint))
    policy = verifier.trusted_policy(ctx, trusted["digest"]) if trusted is not None else upstream.local_policy(ctx)
    if policy is None:
        raise batches.invalid(f"no trusted policy for {authority} and no starlings.toml in {ctx.directory}; nothing names the upstream")
    managed = topology.managed_topology(policy)
    if managed is not None:
        if managed.topology != "trunk-only":
            raise Failure("blocked", "unsupported", "the selected managed release topology is not supported")
        if batch is None:
            raise Failure("blocked", "explicit-batch-required", "managed trunk release requires an explicit existing --batch; no batch is inferred")
        if trusted is None:
            raise Failure("blocked", "untrusted-policy", f"no trusted policy for authority {authority_hint}; run starlings policy trust first")
        authority = upstream.location(ctx, authority_hint, create=False)
        _validate_trunk_batch(ctx, batch, authority, managed, trusted["digest"], policy)
        if policy["authority"]["mode"] == "mirror" and mode not in ("publish", "dry-run"):
            raise Failure("blocked", "publish-mode-required", "mirror trunk release requires explicit --publish; use --dry-run to build and check without landing")
        if policy["authority"]["mode"] == "local-bare" and mode == "publish":
            raise Failure("blocked", "publish-mode-unsupported", "local-bare trunk release has no provider phase; omit --publish")
        if service_fence is not None:
            service_heads = (upstream.heads(authority, policy) if policy["authority"]["mode"] == "mirror"
                             else {managed.target: None})
            upstream._service_fence_check(service_fence, authority, policy, service_heads)
        return _run_trunk_release(
            ctx, authority, policy, managed, batch, mode, approve, by, timeout, owner,
            seconds, allow_unprotected, interrupt, result, state, step, say,
            service_fence, service_approval,
        )
    authority = upstream.location(ctx, authority_hint, create=True)
    trusted = verifier.current_trust(ctx.store.connection, str(authority))
    if batch is not None:
        raise Failure("blocked", "batch-selection-unsupported", "an explicit --batch is supported only for managed trunk releases")
    policy = upstream.governing(ctx, authority, result=result)
    if service_fence is not None:
        upstream._service_fence_check(service_fence, authority, policy)
    release_branch, staging_branch = upstream.branches(policy)
    active_audit = audit.current()
    if active_audit is None or active_audit[0] is not ctx.store:
        raise audit.AuditFailure("release window requires the current store audit context")
    _, audit_context = active_audit
    target = f"refs/heads/{release_branch}"
    digest_input = {"authority": str(authority), "target": target, "mode": mode or "promote", "seconds": seconds}
    if service_fence is not None:
        digest_input["serviceFenceDigest"] = hashlib.sha256(json.dumps(
            service_fence.expected, sort_keys=True, separators=(",", ":"), allow_nan=False,
        ).encode("ascii")).hexdigest()
        if type(getattr(service_fence, "request_digest", None)) is str:
            digest_input["serviceRequestDigest"] = service_fence.request_digest
    request_digest = hashlib.sha256(json.dumps(
        digest_input,
        sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")).hexdigest()
    try:
        window = release_windows.begin(
            ctx.store, str(authority), target,
            operation_id=audit_context.operation_id,
            correlation_id=audit_context.correlation_id,
            request_digest=request_digest,
            seconds=seconds,
            protected_targets=(
                f"target:{authority}:refs/heads/{release_branch}",
                f"target:{authority}:refs/heads/{staging_branch}",
            ),
        )
    except WindowConflict as exc:
        held = release_windows.active(ctx.store, str(authority), target)
        raise Failure("blocked", "release-window-active", str(exc), {
            "release_window_id": held["id"] if held else None,
            "state": held["state"] if held else None,
        }) from exc
    if window.get("replayed"):
        raise Failure("blocked", "release-window-replay", f"release operation already has a durable {window['state']} window; inspect or reconcile it before retrying", {
            "release_window_id": window["id"], "state": window["state"], "version": window["version"],
        })
    result["release_window"] = {"id": window["id"]}
    permit = release_windows.issue_write_permit(ctx.store, window["id"], window["_lease"])
    with release_windows.heartbeat(ctx.store, permit):
        try:
            _, synced = step("sync", upstream.sync, ctx, authority, owner, seconds,
                             _release_permit=permit, _service_fence=service_fence)
            release_branch, staging_branch = synced["release"], synced["staging"]
            release_head, staging_head = synced["upstream_heads"][release_branch], synced["upstream_heads"][staging_branch]
            result.update({"authority": str(authority), "upstream": synced["upstream"], "release": release_branch, "staging": staging_branch, "release_head": release_head, "staging_head": staging_head})
            outcome = _run_synced_release(
                ctx, authority, mode, approve, by, timeout, owner, seconds,
                allow_unprotected, interrupt, result, step, say, synced, permit,
                policy, service_fence, service_approval,
            )
        except BaseException as exc:
            current = release_windows.get(ctx.store, window["id"])
            if current["state"] == "closed":
                raise
            phase = state.get("step", "release")
            evidence = {"phase": phase, "error_type": type(exc).__name__}
            unresolved_promotion = False
            if phase == "promote":
                unresolved_promotion = ctx.store.connection.execute(
                    "SELECT 1 FROM promotions WHERE repository = ? AND target = ? "
                    "AND state IN ('intent', 'ambiguous') LIMIT 1",
                    (str(authority), f"refs/heads/{release_branch}"),
                ).fetchone() is not None
            if phase in ("publish", "restore") or unresolved_promotion:
                release_windows.transition(
                    ctx.store, window["id"], current["version"], "ambiguous", evidence=evidence, permit=permit,
                )
            elif isinstance(exc, Failure) and exc.status == "pending":
                release_windows.transition(
                    ctx.store, window["id"], current["version"], "parked", evidence=evidence, permit=permit,
                )
            else:
                release_windows.close(
                    ctx.store, window["id"], current["version"], "failure", evidence=evidence, permit=permit,
                )
            raise
        release_windows.close(
            ctx.store, window["id"], window["version"], "success",
            evidence={"phase": "completed", "result_state": outcome[1].get("state", "success")}, permit=permit,
        )
        return outcome


def _validate_trunk_batch(ctx, name, authority, managed, digest, policy):
    """Require the caller's exact, trusted trunk batch; never choose one implicitly."""
    row = batches.load_batch(ctx.store.connection, name)
    recorded = json.loads(row["policy"])
    selected = topology.managed_topology(recorded)
    if row["authority"] != str(authority):
        raise Failure("blocked", "batch-authority-mismatch", f"batch {name!r} belongs to a different authority")
    if selected is None or selected.topology != "trunk-only" or selected.target != managed.target:
        raise Failure("blocked", "batch-topology-mismatch", f"batch {name!r} does not record this exact managed trunk target")
    if row["policy_digest"] != digest or recorded != policy:
        raise Failure("stale", "batch-policy-stale", f"batch {name!r} does not match the currently trusted trunk policy")
    if row["staging"] not in ("", None) or row["release"] not in ("", managed.target):
        raise Failure("invalid", "batch-topology-mismatch", f"batch {name!r} has inconsistent legacy branch fields for its managed trunk topology")
    if ctx.store.connection.execute("SELECT 1 FROM lanes WHERE batch=? LIMIT 1", (name,)).fetchone() is None:
        raise Failure("blocked", "empty-selection", f"batch {name!r} has no selected lanes")
    return row


def _trunk_approvals(ctx, plan_id):
    return [{
        "approval_id": row["id"], "candidate_id": row["candidate_id"],
        "by": row["by_identity"], "review": row["review"],
        "granted_at": row["granted_at"], "expires_at": row["expires_at"],
        "revoked_at": row["revoked_at"], "record": json.loads(row["record"]),
    } for row in ctx.store.connection.execute(
        "SELECT * FROM approvals WHERE plan_id=? ORDER BY id", (plan_id,),
    ).fetchall()]


def _freeze_trunk_release_inputs(ctx, window, authority, target, mode, synced, plan_id):
    c = ctx.store.connection
    row = c.execute("SELECT * FROM plans WHERE id=?", (plan_id,)).fetchone()
    if row is None or row["gate"] != "release" or row["authority"] != str(authority):
        raise Failure("stale", "stale-plan", f"release plan {plan_id} is missing or does not belong to this trunk authority")
    model, candidate, policy, _ = verifier.validate_stored_plan(row, c)
    binding = trunk_candidates.validate_plan_binding(c, row, model, candidate)
    if binding is None:
        raise Failure("invalid", "invalid-trunk-binding", "managed trunk plan has no immutable input binding")
    inputs, output = binding["inputs"], binding["output"]
    trust = verifier.current_trust(c, str(authority))
    if trust is None or trust["digest"] != inputs.policy_digest or trust["digest"] != json.loads(row["record"])["policy_digest"]:
        raise Failure("stale", "policy-changed", "the trusted policy changed before trunk release inputs could be frozen")
    source_path = ctx.root / "policy" / f"{trust['digest']}.toml"
    try:
        source = source_path.read_bytes()
    except OSError as exc:
        raise Failure("stale", "policy-changed", "the trusted policy content is unavailable while freezing trunk release inputs") from exc
    if hashlib.sha256(source).hexdigest() != trust["digest"]:
        raise Failure("stale", "policy-changed", "the trusted policy content changed while freezing trunk release inputs")
    authority_head = gitops.resolve(authority, target)
    if authority_head != inputs.base or gitops.resolve(Path(inputs.authority), target) != inputs.base:
        raise Failure("stale", "release-inputs-changed", "the trunk target changed after candidate inputs were frozen")
    authority_refs = {target: authority_head}
    inputs_record = {
        "schema": 1, "authority": str(authority), "target": target,
        "mode": mode or "promote",
        "refs": {
            "upstream": dict(synced.get("upstream_heads", {})),
            "authority": authority_refs,
            "candidate_ref": output.candidate_ref,
            "target": target,
        },
        "policy": {"digest": trust["digest"], "source": source.decode("utf-8"), "canonical": policy},
        "candidate": candidate,
        "plan": {"id": plan_id, "record": json.loads(row["record"]), "policy": json.loads(row["policy"])},
        "approvals": _trunk_approvals(ctx, plan_id),
        "trunk": {
            "window_id": inputs.window_id, "input_id": inputs.id,
            "input_digest": binding["binding"]["input_digest"],
            "candidate_id": output.id, "candidate_digest": binding["binding"]["candidate_digest"],
            "candidate_ref": output.candidate_ref, "no_op": output.no_op,
        },
    }
    return release_windows.freeze_inputs(ctx.store, window["id"], inputs_record)


def _validate_trunk_release_inputs(ctx, window_id, phase, authority, target):
    frozen = release_windows.frozen_inputs(ctx.store, window_id)
    if frozen is None:
        raise Failure("stale", "release-inputs-missing", "the active trunk window has no frozen release input record")
    values = frozen["inputs"]
    encoded = json.dumps(values, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    if hashlib.sha256(encoded.encode("utf-8")).hexdigest() != frozen["digest"]:
        raise Failure("invalid", "release-inputs-corrupt", "the frozen trunk release input digest does not match its stored content")
    if (values.get("authority"), values.get("target"), values.get("refs", {}).get("target")) != (str(authority), target, target):
        raise Failure("stale", "release-inputs-changed", "the frozen trunk release inputs name a different authority or target")
    plan_id = values.get("plan", {}).get("id")
    row = ctx.store.connection.execute("SELECT * FROM plans WHERE id=?", (plan_id,)).fetchone()
    if row is None or json.loads(row["record"]) != values["plan"].get("record") or json.loads(row["candidate"]) != values.get("candidate") or json.loads(row["policy"]) != values["plan"].get("policy"):
        raise Failure("stale", "release-inputs-changed", "the trunk candidate, plan or plan policy changed after inputs were frozen")
    model, candidate, policy, _ = verifier.validate_stored_plan(row, ctx.store.connection)
    binding = trunk_candidates.validate_plan_binding(ctx.store.connection, row, model, candidate)
    if binding is None:
        raise Failure("invalid", "invalid-trunk-binding", "the stored trunk release plan has no immutable binding")
    trunk = values.get("trunk", {})
    output, inputs = binding["output"], binding["inputs"]
    if (trunk.get("window_id"), trunk.get("input_id"), trunk.get("input_digest"), trunk.get("candidate_id"), trunk.get("candidate_digest"), trunk.get("candidate_ref"), trunk.get("no_op")) != (
        inputs.window_id, inputs.id, binding["binding"]["input_digest"], output.id,
        binding["binding"]["candidate_digest"], output.candidate_ref, output.no_op,
    ):
        raise Failure("stale", "release-inputs-changed", "the frozen trunk input/output binding changed")
    trust = verifier.current_trust(ctx.store.connection, str(authority))
    if trust is None or trust["digest"] != values.get("policy", {}).get("digest"):
        raise Failure("stale", "release-inputs-changed", "the trusted trunk policy changed after release inputs were frozen")
    try:
        policy_source = (ctx.root / "policy" / f"{trust['digest']}.toml").read_bytes()
    except OSError as exc:
        raise Failure("stale", "release-inputs-changed", "the trusted trunk policy content is unavailable") from exc
    if policy_source.decode("utf-8") != values["policy"].get("source") or policy != values["policy"].get("canonical"):
        raise Failure("stale", "release-inputs-changed", "the trusted trunk policy content changed after release inputs were frozen")
    if _trunk_approvals(ctx, plan_id) != values.get("approvals"):
        raise Failure("stale", "release-inputs-changed", "the current trunk approval records differ from the frozen release inputs")
    if phase in ("run", "promote", "dry-run"):
        refs = values["refs"]["authority"]
        observed = {ref: gitops.resolve(authority, ref) for ref in refs}
        if observed != refs:
            raise Failure("stale", "release-inputs-changed", "the trunk target moved after release inputs were frozen", {"expected_refs": refs, "observed_refs": observed})
    if phase in ("promote", "provider") and policy["authority"]["mode"] == "mirror" and values.get("mode") != "publish":
        raise Failure("blocked", "publish-mode-required", "mirror trunk promotion requires frozen release mode 'publish'")
    return values


def _run_trunk_release(ctx, authority, policy, managed, batch, mode, approve, by, timeout,
                       owner, seconds, allow_unprotected, interrupt, result, state, step,
                       say, service_fence, service_approval):
    active = audit.current()
    if active is None or active[0] is not ctx.store:
        raise audit.AuditFailure("release window requires the current store audit context")
    _, audit_context = active
    branch = managed.target
    target = f"refs/heads/{branch}"
    operation_mode = mode or "promote"
    request = {"authority": str(authority), "target": target, "mode": operation_mode,
               "batch": batch, "seconds": seconds}
    if service_fence is not None:
        request["serviceFenceDigest"] = hashlib.sha256(json.dumps(
            service_fence.expected, sort_keys=True, separators=(",", ":"), allow_nan=False,
        ).encode("ascii")).hexdigest()
        if type(getattr(service_fence, "request_digest", None)) is str:
            request["serviceRequestDigest"] = service_fence.request_digest
    request_digest = hashlib.sha256(json.dumps(request, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    try:
        window = release_windows.begin(
            ctx.store, str(authority), target, operation_id=audit_context.operation_id,
            correlation_id=audit_context.correlation_id, request_digest=request_digest,
            seconds=seconds, protected_targets=(f"target:{authority}:{target}",),
        )
    except WindowConflict as exc:
        held = release_windows.active(ctx.store, str(authority), target)
        raise Failure("blocked", "release-window-active", str(exc), {
            "release_window_id": held["id"] if held else None, "state": held["state"] if held else None,
        }) from exc
    if window.get("replayed"):
        raise Failure("blocked", "release-window-replay", f"release operation already has a durable {window['state']} window; inspect or reconcile it before retrying", {
            "release_window_id": window["id"], "state": window["state"], "version": window["version"],
        })
    result.update({"release_window": {"id": window["id"]}, "authority": str(authority),
                   "topology": "trunk-only", "target": branch, "batch": batch})
    permit = release_windows.issue_write_permit(ctx.store, window["id"], window["_lease"])
    with release_windows.heartbeat(ctx.store, permit):
        try:
            if policy["authority"]["mode"] == "mirror":
                if mode == "dry-run":
                    remote_before = upstream.heads(authority, policy)
                    local_before = gitops.resolve(authority, target)
                    if remote_before.get(branch) != local_before:
                        raise Failure("stale", "dry-run-target-stale", "dry-run will not synchronize or write a trunk target; the local target differs from the provider")
                _, synced = step("sync", upstream.sync, ctx, authority, owner, seconds,
                                 _release_permit=permit, _service_fence=service_fence)
                if synced.get("state") == "promotion-in-flight":
                    raise Failure("blocked", "promotion-in-flight", "the trunk has an unresolved provider promotion; inspect or reconcile that operation before another release", synced)
                if synced.get("state") != "synced":
                    raise Failure("blocked", "trunk-sync-incomplete", "managed trunk sync did not establish a proven single-target head", synced)
            else:
                local_head = gitops.resolve(authority, target)
                synced = {"state": "synced", "topology": "trunk-only", "target": branch,
                          "upstream_heads": {}, "authority_heads": {branch: local_head},
                          "authority": str(authority)}
            result.update({"upstream": synced.get("upstream"), "upstream_heads": synced.get("upstream_heads", {}),
                           "target_head": synced.get("authority_heads", {}).get(branch)})
            lease_result = {}
            with upstream.target_leases(ctx, authority, policy, permit.operation_id, seconds,
                                        lease_result, release_permit=permit) as still_held:
                still_held()
                head = gitops.resolve(authority, target)
                if policy["authority"]["mode"] == "mirror":
                    remote = upstream.heads(authority, policy)
                    if remote.get(branch) != synced["upstream_heads"].get(branch) or head != remote.get(branch):
                        raise Failure("stale", "upstream-moved", "the provider or local trunk moved after sync and before the release target lease was acquired")
                pending = ctx.store.connection.execute(
                    "SELECT id,state FROM promotions WHERE repository=? AND target=? AND state IN ('intent','ambiguous') ORDER BY created LIMIT 1",
                    (str(authority), target),
                ).fetchone()
                if pending is not None:
                    raise Failure("blocked", "promotion-in-flight", f"{target} has unresolved promotion {pending['id']}; no new trunk candidate may be prepared", dict(pending))
                batch_row = batches.load_batch(ctx.store.connection, batch)
                if batch_row["base"] != head:
                    raise Failure("stale", "batch-base-stale", f"explicit batch {batch!r} was prepared at {batch_row['base']}, but the current trunk is {head}; prepare a new batch against the current head")
                mirror = Path(batch_row["mirror"])
                mirror_head = gitops.resolve(mirror, target)
                if mirror_head is None:
                    if gitops.resolve(mirror, batch_row["base"]) != batch_row["base"] or not gitops.update_ref(
                        mirror, target, batch_row["base"], gitops.zero(mirror), "starlings: align frozen trunk batch mirror",
                    ):
                        raise Failure("stale", "batch-mirror-stale", "the exact batch base is unavailable in its coordinator mirror")
                elif mirror_head != head:
                    raise Failure("stale", "batch-mirror-stale", "the batch coordinator mirror no longer points at its exact frozen trunk base")
                inputs, _ = step("freeze-inputs", trunk_candidates.freeze_inputs, ctx, batch, window["id"], release_permit=permit)
                result["trunk_inputs_id"] = inputs.id
                output, _ = step("build-candidate", trunk_candidates.build, ctx, inputs.id, release_permit=permit)
                result["trunk_candidate_id"] = output.id
                try:
                    _, plan = step("plan", verifier.plan, ctx, batch, "release", release_permit=permit)
                except Failure as exc:
                    if exc.code != "untrusted-policy":
                        raise
                    command = trust_command(ctx, authority, head, verifier.current_trust(ctx.store.connection, str(authority)))
                    raise Failure(exc.status, exc.code, f"{exc.message}\nAfter independent review of starlings.toml and the files its checks run at {head}, trust it with:\n  {command}", {"trust_command": command, "commit": head}) from exc
                candidate = plan["candidate"]["commit"]
                if plan["target"] != target or plan["candidate"]["base"] != head:
                    raise Failure("stale", "trunk-plan-mismatch", "the trunk plan does not match the one frozen target and current base")
                result.update({"plan_id": plan["plan_id"], "commit": candidate, "checks": plan["checks"],
                               "trunk_candidate_id": plan.get("trunk_candidate_id"), "no_op": bool(plan.get("trunk_no_op"))})
                say(f"batch {batch}")
                say(f"trunk target {branch} {head}")
                say(f"plan {plan['plan_id']}")
                say(f"candidate {candidate}" + (" (no-op)" if plan.get("trunk_no_op") else ""))
                if plan.get("approval_only"):
                    result.update({"proof_kind": "approval-authorization", "quality_checks": "not-executed",
                                   "required_approvals": plan["required_approvals"], "authors": plan["authors"]})
                    if approve is not None:
                        raise Failure("blocked", "trusted-approval-required", "scope-none approvals must be created through the authority approval service; release --by labels are not identity proof")
                    if service_approval is not None:
                        approval = service_approval(ctx, plan, permit, owner, seconds)
                        result["approval"] = {"approval_id": approval["approval_id"], "by": approval["by"], "review": approval["review"]}
                    frozen = _freeze_trunk_release_inputs(ctx, window, authority, target, mode, synced, plan["plan_id"])
                    result["release_inputs"] = {"digest": frozen["digest"], "candidate_id": candidate, "plan_id": plan["plan_id"]}
                    _validate_trunk_release_inputs(ctx, window["id"], "dry-run" if mode == "dry-run" else "promote", authority, target)
                    eligible = ctx.store.connection.execute(
                        "SELECT DISTINCT by_identity FROM approvals WHERE plan_id=? AND candidate_id=? AND identity_kind='trusted-principal' AND revoked_at IS NULL AND expires_at>?",
                        (plan["plan_id"], plan["candidate"]["id"], ctx.store.clock()),
                    ).fetchall()
                    authors = set(plan["authors"])
                    eligible_ids = sorted({row["by_identity"] for row in eligible if row["by_identity"] not in authors})
                    result["eligible_approvals"] = len(eligible_ids)
                    if mode == "dry-run":
                        result["state"] = "ready" if len(eligible_ids) >= plan["required_approvals"] else "awaiting-approvals"
                        say(f"Approval-only trunk release: no CI checks ran; {len(eligible_ids)} of {plan['required_approvals']} independent recorded approvals are live.")
                        _close_trunk_window(ctx, window, permit, result, batch)
                        return "ok", result
                    promotion_fence = _trunk_promotion_guard(ctx, authority, target, policy, service_fence, permit, plan["plan_id"], None)
                    _, landed = step("promote", promotion.promote, ctx, plan["plan_id"], None, owner, seconds,
                                     allow_unprotected, _release_permit=permit, _service_fence=promotion_fence,
                                     _trunk_provider=policy["authority"]["mode"] == "mirror")
                else:
                    if approve is not None:
                        identity = by or (policy.get("identity") or {}).get("name") or getpass.getuser()
                        _, approval = step("approve", promotion.approve, ctx, plan["plan_id"], identity, 86400, approve)
                        result["approval"] = {"approval_id": approval["approval_id"], "by": identity, "review": approve}
                    if service_approval is not None:
                        approval = service_approval(ctx, plan, permit, owner, seconds)
                        result["approval"] = {"approval_id": approval["approval_id"], "by": approval["by"], "review": approval["review"]}
                    frozen = _freeze_trunk_release_inputs(ctx, window, authority, target, mode, synced, plan["plan_id"])
                    result["release_inputs"] = {"digest": frozen["digest"], "candidate_id": candidate, "plan_id": plan["plan_id"]}
                    _validate_trunk_release_inputs(ctx, window["id"], "run", authority, target)
                    if service_fence is not None:
                        remote_snapshot = (synced.get("upstream_heads", {}) if policy["authority"]["mode"] == "mirror"
                                           else {branch: None})
                        upstream._service_fence_check(service_fence, authority, policy, remote_snapshot)
                    status, run = step("run", runner.run, ctx, plan["plan_id"], False, timeout, owner, interrupt)
                    result.update({"run_id": run.get("run_id") or (run.get("check") or {}).get("run_id"), "receipt_id": run.get("receipt_id"),
                                   "outcome": run.get("outcome"), "reused": run.get("reused", False), "logs": run.get("logs")})
                    for line in check_lines(run):
                        say(line)
                    if status != "ok":
                        if status == "pending":
                            raise Failure("pending", "run-pending", run.get("note") or "the trunk release checks have not finished", run)
                        failed = [item["check"] for item in run.get("checks", []) if item["status"] != "passed"]
                        raise Failure("failed", "checks-failed", f"trunk release checks failed: {', '.join(failed) or 'unknown'}; receipt {run.get('receipt_id')} records the result", run)
                    say(f"receipt {run['receipt_id']} ({run['outcome']})")
                    status, checked = step("check", verifier.check, ctx, run["receipt_id"])
                    if status != "ok":
                        raise Failure(status, f"receipt-{checked['status']}", f"receipt {run['receipt_id']} is {checked['status']}: " + "; ".join(checked["reasons"]), checked)
                    _validate_trunk_release_inputs(ctx, window["id"], "dry-run" if mode == "dry-run" else "promote", authority, target)
                    if mode == "dry-run":
                        result["state"] = "verified"
                        say("Dry run: trunk checks passed; no authority or provider target was promoted.")
                        _close_trunk_window(ctx, window, permit, result, batch)
                        return "ok", result
                    ctx.hook("release-before-promote", {"batch": batch, "plan": plan["plan_id"], "receipt": run["receipt_id"]})
                    promotion_fence = _trunk_promotion_guard(ctx, authority, target, policy, service_fence, permit, plan["plan_id"], run["receipt_id"])
                    _, landed = step("promote", promotion.promote, ctx, plan["plan_id"], run["receipt_id"], owner, seconds,
                                     allow_unprotected, _release_permit=permit, _service_fence=promotion_fence,
                                     _trunk_provider=policy["authority"]["mode"] == "mirror")
                if landed.get("state") == "no-op":
                    result.update({"state": "no-op", "no_op": True, "written": False, "promotion_id": None})
                    say("No-op trunk release passed its configured gate; the trunk target was not written.")
                    _close_trunk_window(ctx, window, permit, result, batch)
                    return "ok", result
                landed_head = gitops.resolve(authority, target)
                if landed_head != candidate:
                    raise Failure("stale", "stale", f"the managed trunk target is {landed_head}, not the verified candidate {candidate}")
                if service_fence is not None and not getattr(promotion_fence, "trunk_write_notified", False):
                    service_fence.local_write_succeeded(branch, head, candidate)
                result.update({"promotion_id": landed.get("promotion_id"), "provider": landed.get("provider"),
                               "state": "published" if policy["authority"]["mode"] == "mirror" else "promoted"})
                say(f"released: trunk {branch} is {candidate}")
            outcome = ("ok", result)
        except BaseException as exc:
            current = release_windows.get(ctx.store, window["id"])
            if current["state"] == "closed":
                raise
            phase = state.get("step", "release")
            evidence = {"phase": phase, "error_type": type(exc).__name__, "batch": batch,
                        "trunk_inputs_id": result.get("trunk_inputs_id"),
                        "trunk_candidate_id": result.get("trunk_candidate_id")}
            unresolved = ctx.store.connection.execute(
                "SELECT 1 FROM promotions WHERE repository=? AND target=? AND state IN ('intent','ambiguous') LIMIT 1",
                (str(authority), target),
            ).fetchone() is not None
            if unresolved:
                release_windows.transition(ctx.store, window["id"], current["version"], "ambiguous", evidence=evidence, permit=permit)
            elif isinstance(exc, Failure) and exc.status == "pending":
                release_windows.transition(ctx.store, window["id"], current["version"], "parked", evidence=evidence, permit=permit)
            else:
                release_windows.close(ctx.store, window["id"], current["version"], "failure", evidence=evidence, permit=permit)
            raise
        _close_trunk_window(ctx, window, permit, result, batch)
        return outcome


def _close_trunk_window(ctx, window, permit, result, batch):
    current = release_windows.get(ctx.store, window["id"])
    release_windows.close(
        ctx.store, window["id"], current["version"], "success",
        evidence={"phase": "completed", "result_state": result.get("state", "success"),
                  "batch": batch, "trunk_inputs_id": result.get("trunk_inputs_id"),
                  "trunk_candidate_id": result.get("trunk_candidate_id"),
                  "no_op": bool(result.get("no_op"))}, permit=permit,
    )


def _trunk_promotion_guard(ctx, authority, target, policy, service_fence, permit, plan_id, receipt_id):
    if service_fence is None:
        return None
    state = {"notified": False}

    def guard(_ctx, plan_row, candidate, observed_target):
        if (plan_row["id"] != plan_id or plan_row["authority"] != str(authority)
                or plan_row["gate"] != "release" or observed_target != target
                or candidate.get("target") != target):
            raise Failure("stale", "service-fence", "the accepted managed trunk plan changed")
        pre_readback = gitops.resolve(authority, target)
        _validate_trunk_release_inputs(ctx, permit.window_id, "provider" if pre_readback == candidate.get("commit") else "promote", authority, target)
        active = audit.current()
        if active is None or active[0] is not ctx.store or active[1] is not permit.audit_context:
            raise Failure("stale", "service-fence", "the accepted trunk release operation is no longer current")
        try:
            with ctx.store.transaction() as tx:
                release_windows.require_write_admission(ctx.store, str(authority), permit, connection=tx)
                lease = tx.execute("SELECT owner,expires FROM leases WHERE resource=?", (f"target:{authority}:{target}",)).fetchone()
                if lease is None or lease["owner"] != permit.operation_id or lease["expires"] <= ctx.store.clock():
                    raise Failure("stale", "service-fence", "the accepted trunk target lease changed")
        except release_windows.WindowConflict as exc:
            raise Failure("stale", "service-fence", str(exc)) from exc
        trust = verifier.current_trust(ctx.store.connection, str(authority))
        if (trust is None or trust["digest"] != json.loads(plan_row["record"])["policy_digest"]
                or ("resourceVersion" in service_fence.expected and trust["seq"] != service_fence.expected["resourceVersion"])):
            raise Failure("stale", "service-fence", "the accepted trunk policy changed")
        expected_target = service_fence.expected.get("targetRef", service_fence.expected.get("releaseRef"))
        if expected_target != target:
            raise Failure("stale", "service-fence", "the accepted service target is not this exact trunk ref")
        principal = getattr(getattr(getattr(service_fence, "service", None), "authority_context", None), "principal_id", None)
        if principal is not None and active[1].principal_id != principal:
            raise Failure("stale", "service-fence", "the accepted service principal changed")
        observed = gitops.resolve(authority, target)
        expected_local = service_fence.expected.get(
            "expectedLocalTargetObjectId", service_fence.expected.get("expectedLocalReleaseObjectId"),
        )
        if observed == candidate.get("base"):
            if expected_local != candidate.get("base"):
                raise Failure("stale", "service-fence", "the accepted local trunk base changed before promotion intent")
            if service_fence is not None:
                heads = upstream.heads(authority, policy) if policy["authority"]["mode"] == "mirror" else {topology.managed_topology(policy).target: None}
                upstream._service_fence_check(service_fence, authority, policy, heads)
            return
        if observed != candidate.get("commit"):
            raise Failure("stale", "service-fence", "the managed trunk target is neither the frozen base nor this candidate")
        if expected_local not in (candidate.get("base"), candidate.get("commit")):
            raise Failure("stale", "service-fence", "the accepted service target has an unrelated local object ID")
        intent = ctx.store.connection.execute(
            "SELECT * FROM promotions WHERE plan_id=? AND repository=? AND target=? AND old=? AND new=? AND state='intent' ORDER BY created DESC LIMIT 1",
            (plan_id, str(authority), target, candidate.get("base"), candidate.get("commit")),
        ).fetchone()
        if intent is None:
            raise Failure("stale", "service-fence", "the observed trunk candidate has no exact pending promotion intent")
        if (gitops.tree_of(authority, candidate["commit"]) != candidate.get("tree")
                or tuple(gitops.parents_of(authority, candidate["commit"])) != tuple(candidate.get("parents", ()) )):
            raise Failure("stale", "service-fence", "the observed trunk write does not match the frozen candidate object")
        journals = ctx.store.connection.execute(
            "SELECT details FROM authority_journal WHERE operation='trunk-provider' AND state IN ('intent','ambiguous','complete') ORDER BY created DESC",
        ).fetchall()
        matching = None
        for row in journals:
            try:
                details = json.loads(row["details"])
                if details.get("operationId") == permit.operation_id and details.get("targetRef") == target and details.get("expectedProviderOld") == candidate["base"] and details.get("candidate") == candidate["commit"]:
                    matching = details
                    break
            except (TypeError, ValueError, json.JSONDecodeError):
                continue
        current_plan = ctx.store.connection.execute("SELECT * FROM plans WHERE id=?", (plan_id,)).fetchone()
        model, stored_candidate, _, _ = verifier.validate_stored_plan(current_plan, ctx.store.connection)
        trunk_binding = trunk_candidates.validate_plan_binding(ctx.store.connection, current_plan, model, stored_candidate)
        if trunk_binding is None:
            raise Failure("stale", "service-fence", "the pending trunk intent has no immutable candidate binding")
        expected_proof = promotion._trunk_proof_bytes(
            plan_row=current_plan, candidate=stored_candidate, inputs=trunk_binding["inputs"],
            output=trunk_binding["output"], promotion_id=intent["id"],
            operation_id=permit.operation_id, proof_kind=intent["proof_kind"], proof_id=intent["proof_id"],
        )
        if matching is not None:
            proof_hex = matching.get("proofBytes")
            if type(proof_hex) is not str:
                raise Failure("stale", "service-fence", "the provider phase has no canonical frozen proof")
            try:
                proof_bytes = bytes.fromhex(proof_hex)
                from . import trunk_proof
                proof = trunk_proof.parse_landing_proof(proof_bytes)
            except (ValueError, TypeError) as exc:
                raise Failure("stale", "service-fence", "the provider phase proof is malformed") from exc
            if (proof_bytes != expected_proof
                    or hashlib.sha256(proof_bytes).hexdigest() != matching.get("proofSha256")
                    or proof.get("operationId") != permit.operation_id or proof.get("windowId") != permit.window_id
                    or proof.get("promotionId") != intent["id"] or proof.get("planId") != plan_id
                    or proof.get("candidateId") != candidate.get("id") or proof.get("target") != target
                    or proof.get("old") != candidate.get("base") or proof.get("new") != candidate.get("commit")
                    or proof.get("inputId") != trunk_binding["inputs"].id
                    or proof.get("trunkCandidateId") != trunk_binding["output"].id):
                raise Failure("stale", "service-fence", "the provider proof is not bound to this exact release operation and candidate")
        elif policy["authority"]["mode"] != "mirror":
            raise Failure("stale", "service-fence", "a local-bare target changed outside the current release owner")
        if not state["notified"]:
            service_fence.local_write_succeeded(topology.managed_topology(policy).target, candidate["base"], candidate["commit"])
            state["notified"] = True
        current_heads = upstream.heads(authority, policy) if policy["authority"]["mode"] == "mirror" else {topology.managed_topology(policy).target: None}
        upstream._service_fence_check(service_fence, authority, policy, current_heads)
        if receipt_id is not None:
            receipt = ctx.store.connection.execute("SELECT plan_id FROM receipts WHERE id=?", (receipt_id,)).fetchone()
            if receipt is None or receipt["plan_id"] != plan_id:
                raise Failure("stale", "service-fence", "the accepted trunk receipt changed")
        guard.trunk_write_notified = state["notified"]
    guard.trunk_write_notified = state["notified"]
    return guard


def _run_synced_release(ctx, authority, mode, approve, by, timeout, owner, seconds,
                        allow_unprotected, interrupt, result, step, say, synced, permit,
                        policy=None, service_fence=None, service_approval=None):
    release_branch, staging_branch = synced["release"], synced["staging"]
    release_head, staging_head = synced["upstream_heads"][release_branch], synced["upstream_heads"][staging_branch]
    if service_fence is not None:
        upstream._service_fence_check(
            service_fence, authority, policy or upstream.governing(ctx, authority),
            (release_head, staging_head),
        )
    if synced.get("note"):
        say("note: " + synced["note"])
    say(f"upstream {release_branch} {release_head}")
    say(f"upstream {staging_branch} {staging_head}")
    if synced["state"] == "unpublished":
        promoted = synced["unpublished"]["commit"]
        result.update({"commit": promoted, "receipt_id": synced["unpublished"].get("receipt_id"), "plan_id": synced["unpublished"]["plan_id"], "proof_kind": synced["unpublished"].get("proof_kind", "ci-receipt")})
        frozen = freeze_release_inputs(ctx, result["release_window"], authority, mode, synced, result["plan_id"])
        result["release_inputs"] = {"digest": frozen["digest"], "candidate_id": frozen["inputs"]["candidate"]["id"], "plan_id": result["plan_id"]}
        proof_label = (f"receipt {synced['unpublished']['receipt_id']}" if synced["unpublished"].get("receipt_id") else f"approval authorization {synced['unpublished'].get('proof_id')}")
        say(f"unpublished promotion {promoted} ({proof_label}) is already verified against these heads")
        return finish(ctx, authority, mode, owner, seconds, result, step, say, promoted, permit, service_fence)
    if gitops.is_ancestor(authority, staging_head, release_head):
        result["state"] = "nothing-to-release"
        say(f"Nothing to release: {release_branch} already contains {staging_branch}.")
        return "ok", result
    source, policy = staging_policy(authority, staging_branch, staging_head)
    if policy["authority"]["mode"] != "mirror":
        raise Failure("blocked", "not-mirror", f'starlings.toml at {staging_branch} head {staging_head} does not use [authority] mode = "mirror"; starlings release needs an upstream')
    batch = batch_name(release_head, staging_head)
    result["batch"] = batch
    if service_fence is not None:
        upstream._service_fence_check(service_fence, authority, policy)
    step("prepare", batches.prepare, ctx, batch, ["release"], str(authority), source)
    try:
        _, plan = step("plan", verifier.plan, ctx, batch, "release")
    except Failure as exc:
        if exc.code != "untrusted-policy":
            raise
        command = trust_command(ctx, authority, staging_head, verifier.current_trust(ctx.store.connection, str(authority)))
        raise Failure(exc.status, exc.code, f"{exc.message}\nAfter independent review of starlings.toml and the files its checks run at {staging_head}, trust it with:\n  {command}", {"trust_command": command, "commit": staging_head}) from exc
    candidate = plan["candidate"]["commit"]
    if list(plan["candidate"]["parents"]) != [release_head, staging_head]:
        raise Failure("stale", "stale", f"the planned candidate does not merge the upstream {staging_branch} head into the upstream {release_branch} head; nothing was written. Start again.")
    result.update({"plan_id": plan["plan_id"], "commit": candidate, "checks": plan["checks"]})
    if service_fence is not None:
        upstream._service_fence_check(service_fence, authority, policy)
    say(f"batch {batch}")
    say(f"plan {plan['plan_id']}")
    say(f"candidate {candidate}")
    if plan.get("approval_only"):
        result.update({"proof_kind": "approval-authorization", "quality_checks": "not-executed", "required_approvals": plan["required_approvals"], "authors": plan["authors"]})
        if approve is not None:
            raise Failure("blocked", "trusted-approval-required", "scope-none approvals must be created through the authority approval service; release --by labels are not identity proof")
        if service_approval is not None:
            approval = service_approval(ctx, plan, permit, owner, seconds)
            result["approval"] = {"approval_id": approval["approval_id"], "by": approval["by"], "review": approval["review"]}
        frozen = freeze_release_inputs(ctx, result["release_window"], authority, mode, synced, plan["plan_id"])
        result["release_inputs"] = {"digest": frozen["digest"], "candidate_id": frozen["inputs"]["candidate"]["id"], "plan_id": plan["plan_id"]}
        validate_frozen_release_inputs(ctx, result["release_window"]["id"], "promote", authority)
        eligible = ctx.store.connection.execute(
            "SELECT DISTINCT by_identity FROM approvals WHERE plan_id=? AND candidate_id=? AND identity_kind='trusted-principal' AND revoked_at IS NULL AND expires_at>?",
            (plan["plan_id"], plan["candidate"]["id"], ctx.store.clock()),
        ).fetchall()
        authors = set(plan["authors"])
        eligible_ids = sorted({row["by_identity"] for row in eligible if row["by_identity"] not in authors})
        result["eligible_approvals"] = len(eligible_ids)
        result["required_approvals"] = plan["required_approvals"]
        if mode == "dry-run":
            result["state"] = "awaiting-approvals" if len(eligible_ids) < plan["required_approvals"] else "ready"
            say(f"Approval-only release: no CI checks were executed; {len(eligible_ids)} of {plan['required_approvals']} independent recorded approvals are live.")
            return "ok", result
        reread = step("reread", upstream.heads, authority, policy)
        if reread != (release_head, staging_head):
            if upstream.has_enrolled_provenance(ctx, authority):
                step("verify-upstream-movement", upstream.verify_release_window_movement, ctx, authority, owner, seconds, _release_permit=permit)
            raise Failure("stale", "upstream-moved", f"the upstream {release_branch} or {staging_branch} moved while the approval-only release was prepared. Nothing was promoted or published.")
        guard = _release_promotion_guard(ctx, authority, plan["plan_id"], None, policy, service_fence)
        _, landed = step("promote", promotion.promote, ctx, plan["plan_id"], None, owner, seconds, allow_unprotected, _release_permit=permit, _service_fence=guard)
        promoted = gitops.resolve(authority, f"refs/heads/{release_branch}")
        if promoted != candidate:
            raise Failure("stale", "stale", f"authority {release_branch} is {promoted}, not the approval-authorized candidate {candidate}")
        result["promotion_id"] = landed.get("promotion_id")
        result["approval_authorization_id"] = landed.get("approval_authorization_id")
        if service_fence is not None and promoted == candidate and landed.get("state") == "landed":
            service_fence.local_write_succeeded(release_branch, release_head, candidate)
        say(f"promoted approval-only candidate: authority {release_branch} is {promoted}")
        return finish(ctx, authority, mode, owner, seconds, result, step, say, promoted, permit, service_fence)
    if approve is not None:
        identity = by or (policy.get("identity") or {}).get("name") or getpass.getuser()
        _, approval = step("approve", promotion.approve, ctx, plan["plan_id"], identity, 86400, approve)
        result["approval"] = {"approval_id": approval["approval_id"], "by": identity, "review": approve}
        say(f"approved for this plan by {identity}: {approve}")
    if service_approval is not None and not plan.get("approval_only"):
        approval = service_approval(ctx, plan, permit, owner, seconds)
        result["approval"] = {"approval_id": approval["approval_id"], "by": approval["by"], "review": approval["review"]}
    frozen = freeze_release_inputs(ctx, result["release_window"], authority, mode, synced, plan["plan_id"])
    result["release_inputs"] = {"digest": frozen["digest"], "candidate_id": frozen["inputs"]["candidate"]["id"], "plan_id": plan["plan_id"]}
    validate_frozen_release_inputs(ctx, result["release_window"]["id"], "run", authority)
    if service_fence is not None:
        upstream._service_fence_check(service_fence, authority, policy)
    status, run = step("run", runner.run, ctx, plan["plan_id"], False, timeout, owner, interrupt)
    result.update({"run_id": run.get("run_id") or (run.get("check") or {}).get("run_id"), "receipt_id": run.get("receipt_id"), "outcome": run.get("outcome"), "reused": run.get("reused", False), "logs": run.get("logs")})
    if run.get("reused"):
        say("reused the valid passing receipt already signed for this exact plan")
    for line in check_lines(run):
        say(line)
    if status != "ok":
        if status == "pending":
            raise Failure("pending", "run-pending", run.get("note") or "the run has not finished", run)
        failed = [item["check"] for item in run.get("checks", []) if item["status"] != "passed"]
        raise Failure("failed", "checks-failed", f"checks failed: {', '.join(failed) or 'unknown'}; receipt {run.get('receipt_id')} records the failure and can never promote. Logs: {run.get('logs')}\n" + "\n".join(check_lines(run)), {"receipt_id": run.get("receipt_id"), "checks": run.get("checks")})
    say(f"receipt {run['receipt_id']} ({run['outcome']})")
    if service_fence is not None:
        upstream._service_fence_check(service_fence, authority, policy)
    status, checked = step("check", verifier.check, ctx, run["receipt_id"])
    if status != "ok":
        raise Failure(status, f"receipt-{checked['status']}", f"receipt {run['receipt_id']} is {checked['status']}: " + "; ".join(checked["reasons"]) + "; nothing was promoted", checked)
    say("receipt valid")
    if mode == "dry-run":
        result["state"] = "verified"
        say("Dry run: not promoted and not published. The same release reuses this receipt.")
        return "ok", result
    ctx.hook("release-before-promote", {"batch": batch, "plan": plan["plan_id"], "receipt": run["receipt_id"]})
    validate_frozen_release_inputs(ctx, result["release_window"]["id"], "promote", authority)
    if service_fence is not None:
        upstream._service_fence_check(service_fence, authority, policy)
    reread = step("reread", upstream.heads, authority, policy)
    if reread != (release_head, staging_head):
        if upstream.has_enrolled_provenance(ctx, authority):
            step(
                "verify-upstream-movement", upstream.verify_release_window_movement,
                ctx, authority, owner, seconds, _release_permit=permit,
            )
        raise Failure("stale", "upstream-moved", f"the upstream {release_branch} or {staging_branch} moved during the checks. Nothing was promoted or published. Run the release again for the new heads.")
    target = f"refs/heads/{release_branch}"
    guard = _release_promotion_guard(ctx, authority, plan["plan_id"], run["receipt_id"], policy, service_fence)
    _, landed = step("promote", promotion.promote, ctx, plan["plan_id"], run["receipt_id"], owner, seconds, allow_unprotected, _release_permit=permit, _service_fence=guard)
    if landed.get("repeated") and gitops.resolve(authority, target) == release_head:
        restore_guard = _release_promotion_guard(ctx, authority, plan["plan_id"], run["receipt_id"], policy, service_fence)
        step("restore", promotion.restore, ctx, plan["plan_id"], run["receipt_id"], owner, seconds, allow_unprotected, _release_permit=permit, _service_fence=restore_guard)
        say("restored the recorded landing of this verified candidate, which had been set aside")
    promoted = gitops.resolve(authority, target)
    if promoted != candidate:
        raise Failure("stale", "stale", f"authority {release_branch} is {promoted}, not the verified candidate {candidate}. Nothing was published.")
    result["promotion_id"] = landed.get("promotion_id")
    if service_fence is not None and promoted == candidate and landed.get("state") == "landed":
        service_fence.local_write_succeeded(release_branch, release_head, candidate)
    say(f"promoted: authority {release_branch} is {promoted}")
    return finish(ctx, authority, mode, owner, seconds, result, step, say, promoted, permit, service_fence)


def _release_promotion_guard(ctx, authority, plan_id, receipt_id, policy, service_fence):
    if service_fence is None:
        return None

    from . import service_promotion
    service = service_fence.service
    if service is None:
        # The current Context is deliberately not decorated with service state;
        # the accepted release callback still checks all authority values below.
        def guard(_ctx, plan_row, candidate, target):
            if (plan_row["authority"] != str(authority) or plan_row["gate"] != "release"
                    or target != service_fence.expected["releaseRef"]
                    or candidate.get("target") != service_fence.expected["releaseRef"]):
                raise Failure("stale", "service-fence", "the accepted release target changed")
            upstream._service_fence_check(service_fence, authority, policy)
        return guard
    plan_fence = service_promotion.current_fence(service, plan_id, receipt_id)
    if not plan_fence.ok:
        raise Failure("stale", "service-fence", "the planned release is not current")
    owner_expected = {key: plan_fence.data[key] for key in (
        "resourceVersion", "expectedRef", "expectedObjectId", "policyDigest", "candidateId",
    )}
    guard = service_promotion._owner_fence_guard(service, owner_expected, plan_id, receipt_id)

    def composed(_ctx, plan_row, candidate, target):
        guard(_ctx, plan_row, candidate, target)
        if (plan_row["authority"] != str(authority) or plan_row["gate"] != "release"
                or target != service_fence.expected["releaseRef"]
                or candidate.get("target") != service_fence.expected["releaseRef"]):
            raise Failure("stale", "service-fence", "the accepted release target changed")
        upstream._service_fence_check(service_fence, authority, policy)
    return composed


def finish(ctx, authority, mode, owner, seconds, result, step, say, promoted, permit, service_fence=None):
    if mode != "publish":
        result["state"] = "unpublished" if mode == "dry-run" or "promote" not in result["steps"] else "promoted"
        say(f"Not published: authority {result['release']} {promoted} waits for starlings release --publish.")
        return "ok", result
    if result.get("release_window"):
        validate_frozen_release_inputs(ctx, result["release_window"]["id"], "publish", authority)
    _, published = step("publish", upstream.publish, ctx, authority, owner, seconds,
                        _release_permit=permit, _service_fence=service_fence)
    result.update({"state": "published", "published": published["refspecs"] if published.get("published") else [], "upstream_heads": published["upstream_heads"]})
    say(f"published: upstream {' and '.join(sorted(name for name, sha in published['upstream_heads'].items() if sha == promoted))} at {promoted}")
    return "ok", result
