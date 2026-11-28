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

from . import audit, batches, gitops, promotion, release_windows, runner, upstream, verifier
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


def release(ctx, authority=None, mode=None, approve=None, by=None, timeout=None, owner=None, seconds=600, allow_unprotected=False, interrupt=None, *, _service_fence=None, _service_approval=None):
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
        return _release_impl(ctx, authority, mode, approve, by, timeout, owner, seconds, allow_unprotected, interrupt, _service_fence, _service_approval)
    expected = {
        "authorityDigest": hashlib.sha256(str(authority).encode("utf-8")).hexdigest() if authority is not None else None,
        "mode": mode or "promote",
    }
    with audit.scope(ctx.store, method="release.execute", expected=expected) as context:
        try:
            response = _release_impl(ctx, authority, mode, approve, by, timeout, owner, seconds, allow_unprotected, interrupt, _service_fence, _service_approval)
        except BaseException:
            window = ctx.store.connection.execute(
                "SELECT state FROM release_windows WHERE operation_id = ?", (context.operation_id,)
            ).fetchone()
            audit.set_outcome(context, "reconciliation-required" if window and window["state"] != "closed" else "failed")
            raise
        audit.set_outcome(context, response[1].get("state", "succeeded"))
        return response


def _release_impl(ctx, authority, mode, approve, by, timeout, owner, seconds, allow_unprotected, interrupt, service_fence=None, service_approval=None):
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
        return run_release(ctx, authority, mode, approve, by, timeout, owner, seconds, allow_unprotected, interrupt, result, state, step, say, service_fence, service_approval)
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


def run_release(ctx, authority, mode, approve, by, timeout, owner, seconds, allow_unprotected, interrupt, result, state, step, say, service_fence=None, service_approval=None):
    # Resolve the trusted integration target without refreshing it. The durable
    # window must exist before sync can update authority refs.
    authority = upstream.location(ctx, authority, create=True)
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
