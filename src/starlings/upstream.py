"""Mirror authority: follow and publish to an upstream repository.

With ``[authority] mode = "mirror"`` the local bare repository is still the
only authority: plans, receipts and promotions are made against it and
``promote`` alone lands a new release commit there. The upstream named in the
policy is a source the authority follows (``authority sync``) and a place a
landed, verified release is copied to (``authority publish``). Nothing read
from the upstream is ever treated as verified.

This module holds every Git command that can reach the network (``ls-remote``,
``fetch`` from the upstream and ``push``); ``gitops`` stays file-protocol-only.
"""

import hashlib
import json
from contextlib import contextmanager
import os
from pathlib import Path
import re
import secrets
import subprocess

from . import audit, gitops, provenance, release_windows, signer
from .batches import Failure, default_owner, invalid
from .policy import PolicyError, effective_targets, gate_required, lane_mode, managed_topology, parse, valid_branch_name
from .store import LeaseHeld, LeaseLost
from .verifier import assess, current_trust, trusted_policy

CONFIG = gitops.NO_HOOKS + ("-c", "commit.gpgSign=false", "-c", "gc.auto=0", "-c", "maintenance.auto=false", "-c", "protocol.allow=never", "-c", "protocol.file.allow=always", "-c", "protocol.https.allow=always", "-c", "protocol.ssh.allow=always")
KEPT = ("GIT_SSH", "GIT_SSH_COMMAND", "GIT_ASKPASS")
CREDENTIALS = re.compile(r"(://)[^/@\s]+@")


def redact(text):
    """Never echo credentials embedded in a remote URL."""
    return CREDENTIALS.sub(r"\1***@", text)


def environment():
    env = {key: value for key, value in os.environ.items()
           if (not key.startswith("GIT_") or key in KEPT) and key not in gitops.SECRET_ENVIRONMENT}
    env.update({"GIT_TERMINAL_PROMPT": "0", "GIT_ALLOW_PROTOCOL": "file:https:ssh", "GIT_PROTOCOL_FROM_USER": "0", "GIT_OPTIONAL_LOCKS": "0", "LC_ALL": "C"})
    return env


def run(repository, *args):
    command = args[0] if args else "other"
    refs = {value for value in args if type(value) is str and re.fullmatch(r"refs/[A-Za-z0-9._/-]+", value)}
    for value in args:
        if type(value) is str and value.startswith("+") and ":" in value:
            target = value.rsplit(":", 1)[-1]
            if re.fullmatch(r"refs/[A-Za-z0-9._/-]+", target):
                refs.add(target)
    refs = sorted(refs)
    if command in {"push", "fetch"} and audit.current() is not None:
        audit.record_git(operation=command, refs=refs, status=None)
    result = subprocess.run(["git", *CONFIG, "-C", str(repository), *args], capture_output=True, text=True, env=environment(), stdin=subprocess.DEVNULL, check=False)
    if audit.current() is not None:
        # Remote URLs and raw arguments are deliberately excluded.
        audit.record_git(operation=command, refs=refs, status=result.returncode)
    return result


def git(repository, *args):
    result = run(repository, *args)
    if result.returncode:
        raise Failure("failed", "upstream", redact(f"git {args[0]} failed with status {result.returncode}: {result.stderr.strip()}"))
    return result.stdout


def location(ctx, authority=None, create=False):
    """The bare authority: the given absolute path, or ``authority.git`` in the state directory."""
    path = Path(authority) if authority is not None else ctx.root / "authority.git"
    if not path.is_absolute():
        raise invalid("--authority must be an absolute path to a local bare repository")
    if create and not path.exists():
        gitops.git(None, "init", "--quiet", "--bare", str(path))
    if not path.is_dir():
        raise invalid(f"authority does not exist or is not a directory: {path}; run starlings authority sync to create it from the upstream")
    path = path.resolve(strict=True)
    if not gitops.is_bare(path):
        raise invalid(f"authority is not a bare Git repository: {path}")
    return path


def local_policy(ctx):
    manifest = ctx.directory / "starlings.toml"
    if not manifest.is_file():
        return None
    try:
        return parse(manifest.read_text(encoding="utf-8"))
    except (PolicyError, UnicodeError) as exc:
        raise invalid(f"{manifest} is invalid: {exc}") from exc


def governing(ctx, authority, trusted_only=False, result=None):
    """The policy that names the upstream: the trusted one, else (first use) the local manifest."""
    trusted = current_trust(ctx.store.connection, str(authority))
    if trusted is None:
        if trusted_only:
            raise Failure("blocked", "untrusted-policy", f"no trusted policy for authority {authority}; run starlings policy trust first")
        policy = local_policy(ctx)
        if policy is None:
            raise invalid(f"no trusted policy for {authority} and no starlings.toml in {ctx.directory}; nothing names the upstream")
    else:
        policy = trusted_policy(ctx, trusted["digest"])
        try:
            local = local_policy(ctx)
        except Failure:
            local = None
        if result is not None and local is not None and (
                local["authority"] != policy["authority"]
                or effective_targets(local) != effective_targets(policy)
                or managed_topology(local) != managed_topology(policy)):
            result["note"] = f"starlings.toml in {ctx.directory} names a different authority, managed topology or target refs than the trusted policy {trusted['digest']}; the trusted policy decides where the authority syncs and publishes until a new policy is trusted"
    if policy["authority"]["mode"] != "mirror":
        raise Failure("blocked", "not-mirror", 'this command needs [authority] mode = "mirror" with an upstream in the policy; a local-bare authority has no upstream')
    return policy


def branches(policy):
    if managed_topology(policy) is not None:
        raise Failure("blocked", "topology-shape", "managed trunk policy has one target; use target_branches or topology-aware heads")
    return policy["release"], policy["staging"]


def target_branches(policy):
    """Resolve configured authority targets without aliasing a managed trunk."""
    return effective_targets(policy)


def heads(authority, policy):
    """Read upstream heads, preserving the policy's physical topology shape.

    Legacy policies return the historical two-item tuple. Managed trunk
    policies return a one-entry mapping keyed by the configured target.
    """
    url = policy["authority"]["upstream"]
    topology = managed_topology(policy)
    if topology is not None:
        ref = f"refs/heads/{topology.target}"
        rows = {}
        for line in git(authority, "ls-remote", "--", url, ref).splitlines():
            sha, separator, name = line.partition("\t")
            if (not separator or name != ref
                    or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", sha)
                    or name in rows):
                raise Failure("failed", "upstream-readback", f"the upstream returned an invalid or duplicate read-back for {ref}")
            rows[name] = sha
        found = rows.get(ref)
        if not found:
            raise Failure("blocked", "upstream-missing-branch", redact(f"the upstream {url} has no branch {topology.target}; nothing was written"))
        return {topology.target: found}
    release, staging = branches(policy)
    rows = {}
    for line in git(authority, "ls-remote", "--", url, f"refs/heads/{release}", f"refs/heads/{staging}").splitlines():
        sha, _, ref = line.partition("\t")
        rows[ref] = sha
    found = rows.get(f"refs/heads/{release}"), rows.get(f"refs/heads/{staging}")
    if not all(found):
        missing = [name for name, sha in zip((release, staging), found) if not sha]
        raise Failure("blocked", "upstream-missing-branch", redact(f"the upstream {url} has no branch {' or '.join(missing)}; nothing was written"))
    return found


def fetch(authority, policy, expected):
    """Bring the upstream heads' objects in under refs/upstream/, which no release reads."""
    url = policy["authority"]["upstream"]
    topology = managed_topology(policy)
    if topology is not None:
        target = topology.target
        git(authority, "fetch", "--quiet", "--no-tags", "--no-write-fetch-head", "--no-auto-gc", "--", url, "+refs/heads/" + target + ":refs/upstream/" + target)
        fetched = gitops.resolve(authority, f"refs/upstream/{target}")
        expected_head = expected.get(target) if isinstance(expected, dict) else expected
        if fetched != expected_head:
            raise Failure("stale", "upstream-moved", "the upstream moved while it was being read; nothing was written. Start again.", {"read": expected_head, "fetched": fetched})
        return
    release, staging = branches(policy)
    git(authority, "fetch", "--quiet", "--no-tags", "--no-write-fetch-head", "--no-auto-gc", "--", url, f"+refs/heads/{release}:refs/upstream/{release}", f"+refs/heads/{staging}:refs/upstream/{staging}")
    fetched = gitops.resolve(authority, f"refs/upstream/{release}"), gitops.resolve(authority, f"refs/upstream/{staging}")
    if fetched != tuple(expected):
        raise Failure("stale", "upstream-moved", "the upstream moved while it was being read; nothing was written. Start again.", {"read": list(expected), "fetched": list(fetched)})


def remote_refs(authority, url, refs):
    """Read the exact upstream values of ``refs``; an absent ref reads as None.

    Raises ``Failure`` when the upstream cannot be read or returns an invalid
    or duplicate line, so a caller never mistakes an unreadable remote for an
    absent ref.
    """
    rows = {}
    for line in git(authority, "ls-remote", "--", url, *refs).splitlines():
        sha, separator, name = line.partition("\t")
        if not separator or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", sha) or name in rows:
            raise Failure("failed", "upstream-readback", "the upstream returned an invalid or duplicate read-back")
        rows[name] = sha
    return {ref: rows.get(ref) for ref in refs}


def push_atomic(authority, url, updates):
    """One atomic push of ``updates`` ``(remote_ref, new, expected_old)`` with an exact-value lease per ref.

    It is fast-forward only when the caller checks ancestry first, as every
    caller does.

    ``remote_ref`` is the upstream ref name and ``new`` an exact object in
    the authority; the refspec is ``<new>:<remote_ref>``, so a caller maps
    any authority ref to its upstream name (``group_publish`` publishes
    ``refs/starlings/@lanes/<name>`` as ``refs/heads/lanes/<name>``). Each
    ref carries ``--force-with-lease=<remote_ref>:<expected_old>``, the lease
    on the upstream name, and no ``+`` refspec: the push succeeds only if
    every upstream ref still holds exactly its expected value, and then it
    may move a ref to any value, including a non-fast-forward. The lease is
    the exact-value fence, not a fast-forward check: callers must check that
    each update fast-forwards from its expected value before pushing, as
    ``publish`` and ``group_publish.publish_group`` do, which makes the push
    fast-forward only. Returns ``(returncode, porcelain)``: the push status
    and the per-ref porcelain lines ``{remote_ref: {"flag": ..., "summary":
    ...}}`` Git reported. Nothing is retried. An expected old value of None
    means the ref must not exist upstream.
    """
    leases = [f"--force-with-lease={ref}:{old or ''}" for ref, _, old in updates]
    refspecs = [f"{new}:{ref}" for ref, new, _ in updates]
    result = run(authority, "push", "--atomic", "--porcelain", *leases, "--", url, *refspecs)
    porcelain = {}
    for line in result.stdout.splitlines():
        fields = line.split("\t")
        if len(fields) >= 3 and len(fields[0]) == 1 and ":" in fields[1]:
            porcelain[fields[1].rsplit(":", 1)[1]] = {"flag": fields[0], "summary": redact(fields[2])[:200]}
    return result.returncode, porcelain


def has_commit(authority, commit):
    return gitops.git(authority, "cat-file", "-e", commit + "^{commit}", ok=(0, 1, 128)).returncode == 0


# Managed lane branches. The managed-lane operations decide what to publish
# and how to explain what they read; these helpers are the only network Git
# commands they use.

def lane_branch_heads(authority, url, branches):
    """Read upstream heads for the given branch names; an absent branch maps to None."""
    if not branches:
        return {}
    wanted = {f"refs/heads/{branch}": branch for branch in branches}
    found = {branch: None for branch in branches}
    for line in git(authority, "ls-remote", "--", url, *wanted).splitlines():
        sha, separator, ref = line.partition("\t")
        if not separator or ref not in wanted or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", sha) or found[wanted[ref]] is not None:
            raise Failure("failed", "upstream-readback", "the upstream returned an invalid or duplicate read-back for a lane branch")
        found[wanted[ref]] = sha
    return found


def fetch_lane_branches(authority, url, branches):
    """Bring upstream lane branch objects in under refs/upstream/, which no lane operation reads as a tip."""
    if branches:
        git(authority, "fetch", "--quiet", "--no-tags", "--no-write-fetch-head", "--no-auto-gc", "--", url,
            *(f"+refs/heads/{branch}:refs/upstream/{branch}" for branch in branches))


def push_lane_branches(authority, url, updates):
    """Push lane tips with one atomic, non-forced push; ``updates`` is ``[(branch, commit)]``.

    Returns the porcelain outcome; a rejected push changes nothing upstream.
    """
    pushed = run(authority, "push", "--atomic", "--porcelain", "--", url, *(f"{commit}:refs/heads/{branch}" for branch, commit in updates))
    return {"status": pushed.returncode, "output": redact(pushed.stdout.strip()), "error": redact(pushed.stderr.strip()),
            "replaced": _pushed_old_values(authority, pushed.stdout) if pushed.returncode == 0 else {}}


def _pushed_old_values(authority, porcelain):
    """Map each pushed branch to the value the upstream held when the push landed (None for a new branch)."""
    replaced = {}
    for line in porcelain.splitlines():
        fields = line.split("\t")
        if len(fields) < 3 or ":refs/heads/" not in fields[1]:
            continue
        branch = fields[1].split(":refs/heads/", 1)[1]
        summary = fields[2].split(" ", 1)[0]
        if summary == "[new" or fields[2].startswith("[new branch]"):
            replaced[branch] = None
        elif ".." in summary:
            old = summary.split("..", 1)[0]
            replaced[branch] = gitops.resolve(authority, old) if re.fullmatch(r"[0-9a-f]{4,64}", old) else None
    return replaced


def ahead(authority, ours, theirs):
    return bool(ours) and ours != theirs and not gitops.is_ancestor(authority, ours, theirs)


def landed_release(ctx, authority, policy, commit, release_head, staging_head):
    """The landed promotion that made ``commit`` from exactly these upstream heads if its proof still holds.

    CI receipts must remain passing and valid. Approval-only proofs are checked
    against recorded intent and also require enough live independent grants at
    publication time.
    """
    target = f"refs/heads/{policy['release']}"
    if not has_commit(authority, commit) or list(gitops.parents_of(authority, commit)) != [release_head, staging_head]:
        return None
    rows = ctx.store.connection.execute("SELECT * FROM promotions WHERE repository = ? AND target = ? AND gate = 'release' AND state = 'landed' AND new = ? AND old = ? ORDER BY created DESC", (str(authority), target, commit, release_head)).fetchall()
    for row in rows:
        if row["proof_kind"] == "approval-authorization":
            try:
                from . import provenance
                provenance.verify_landed_release_edge(ctx, authority, str(authority), target, release_head, commit)
            except (ValueError, provenance.ProvenanceError, KeyError, TypeError):
                continue
            plan_row = ctx.store.connection.execute("SELECT record FROM plans WHERE id=?", (row["plan_id"],)).fetchone()
            if plan_row is None:
                continue
            plan_record = json.loads(plan_row["record"])
            authors = set(plan_record.get("authors", ()))
            required = plan_record.get("required_approvals", 0)
            live = ctx.store.connection.execute(
                "SELECT by_identity FROM approvals WHERE plan_id=? AND candidate_id=? AND identity_kind='trusted-principal' AND revoked_at IS NULL AND expires_at>? ORDER BY granted_at,id",
                (row["plan_id"], row["candidate_id"], ctx.store.clock()),
            ).fetchall()
            principals = {approval["by_identity"] for approval in live if approval["by_identity"] not in authors}
            head = gitops.resolve(authority, target)
            moved = [f"{target} in the authority is {head}, not the receipt base {release_head}"]
            if len(principals) >= required and head == commit:
                return row
            continue
        if row["proof_kind"] != "ci-receipt" or row["receipt_id"] is None or row["proof_id"] != row["receipt_id"]:
            continue
        from .verifier import verify_weakening_intent_proof
        try:
            verify_weakening_intent_proof(ctx.store.connection, row)
        except Failure:
            continue
        status, checked = assess(ctx, row["receipt_id"])
        if checked.get("outcome") != "passed":
            continue
        from .promotion import active_deployment_mode, gate_approvals, required_approvals
        plan_row = ctx.store.connection.execute("SELECT * FROM plans WHERE id = ?", (row["plan_id"],)).fetchone()
        required = required_approvals(plan_row)
        live = gate_approvals(ctx.store.connection, plan_row, ctx.store.clock(), active_deployment_mode(ctx.store))
        if len(live) < required:
            # Do not classify a no-longer-authorized promotion as publishable.
            # Returning None lets sync report it as ahead and lets discard set
            # it aside so the operator can run a fresh release.
            continue
        head = gitops.resolve(authority, target)
        moved = [f"{target} in the authority is {head}, not the receipt base {release_head}"]
        if (status == "valid" and head == release_head) or (status == "stale" and checked["reasons"] == moved and head == commit):
            return row
    return None


@contextmanager
def target_leases(ctx, authority, policy, owner, seconds, result, *, release_permit=None):
    owner = owner or default_owner()
    held = []
    try:
        for branch in sorted(set(target_branches(policy))):
            lease = ctx.store.acquire(
                f"target:{authority}:refs/heads/{branch}", owner, seconds,
                admission_check=lambda connection: release_windows.require_write_admission(
                    ctx.store, str(authority), release_permit, connection=connection,
                ),
            )
            if release_permit is not None:
                lease["_release_permit"] = release_permit
            held.append(lease)
    except LeaseHeld as exc:
        for lease in held:
            ctx.store.release(lease)
        raise Failure("blocked", "lease-held", f"{exc}; another promotion, trust or authority command holds it; retry") from exc
    except release_windows.WindowConflict as exc:
        for lease in held:
            ctx.store.release(lease)
        active = release_windows.active_for_authority(ctx.store, str(authority))
        raise Failure("blocked", "release-window-active", str(exc), {
            "release_window_id": active["id"] if active else None,
            "state": active["state"] if active else None,
            "assurance": "starlings-command-serialized; external-writes-detection-only",
        }) from exc

    def still_held():
        with ctx.store.transaction() as tx:
            for lease in held:
                ctx.store.check(tx, lease)
    still_held.leases = {f"refs/heads/{branch}": lease for branch, lease in zip(sorted(set(target_branches(policy))), held)}
    try:
        yield still_held
    except LeaseLost as exc:
        raise Failure("stale", "lease-lost", f"{exc}; nothing further was written", result) from exc
    finally:
        released = True
        for lease in held:
            try:
                ctx.store.release(lease)
            except LeaseLost:
                released = False
        result["lease_released"] = released


def _service_fence_check(callback, authority, policy, upstream_heads=None, result=None):
    """Re-evaluate a ClientPort fence inside the owner-held target lease."""
    if callback is None:
        return
    topology = managed_topology(policy)
    if topology is not None:
        target = topology.target
        local_heads = {target: gitops.ref_value(authority, f"refs/heads/{target}")}
        try:
            remote = upstream_heads if upstream_heads is not None else heads(authority, policy)
            callback(policy, local_heads, dict(remote), result=result)
        except Failure as exc:
            if exc.data is None and result is not None:
                exc.data = result
            raise
        return
    release, staging = branches(policy)
    local_heads = {
        release: gitops.ref_value(authority, f"refs/heads/{release}"),
        staging: gitops.ref_value(authority, f"refs/heads/{staging}"),
    }
    try:
        remote = upstream_heads if upstream_heads is not None else heads(authority, policy)
        callback(policy, local_heads, {release: remote[0], staging: remote[1]}, result=result)
    except Failure as exc:
        if exc.data is None and result is not None:
            exc.data = result
        raise


def _service_local_write_succeeded(callback, branch, old, new):
    if callback is not None:
        callback.local_write_succeeded(branch, old, new)


def move(authority, ref, new, old, message):
    if not gitops.update_ref(authority, ref, new, old or gitops.zero(authority), message):
        raise Failure("stale", "stale", f"{ref} in the authority moved concurrently (expected {old or 'no ref'}); nothing further was written")


def view(policy, authority, release_head, staging_head):
    topology = managed_topology(policy)
    if topology is not None:
        head = release_head.get(topology.target) if isinstance(release_head, dict) else release_head
        return {
            "topology": "trunk-only", "authority": str(authority),
            "upstream": redact(policy["authority"]["upstream"]),
            "target": topology.target,
            "upstream_heads": {topology.target: head},
        }
    release, staging = branches(policy)
    return {"authority": str(authority), "upstream": redact(policy["authority"]["upstream"]), "release": release, "staging": staging, "upstream_heads": {release: release_head, staging: staging_head}}


def journal(ctx, operation, state, details, journal_id=None):
    """Persist mirror-operation intent and outcome before/after external writes."""
    c = ctx.store.connection
    now = ctx.store.clock()
    if journal_id is None:
        details = dict(details)
        active = audit.current()
        if active is not None and active[0] is ctx.store:
            audit_context = active[1]
            details["operationId"] = audit_context.operation_id
            details["correlationId"] = audit_context.correlation_id
        journal_id = "authority-" + secrets.token_hex(16)
        c.execute("INSERT INTO authority_journal(id, operation, state, details, created, updated) VALUES (?, ?, ?, ?, ?, ?)", (journal_id, operation, state, json.dumps(details, sort_keys=True), now, now))
    else:
        row = c.execute("SELECT details FROM authority_journal WHERE id = ?", (journal_id,)).fetchone()
        merged = json.loads(row["details"]) if row is not None else {}
        merged.update(details)
        c.execute("UPDATE authority_journal SET state = ?, details = ?, updated = ? WHERE id = ?", (state, json.dumps(merged, sort_keys=True), now, journal_id))
    return journal_id


def pending_journals(ctx, operation, authority):
    """Return this authority's unresolved mirror intents, oldest first."""
    rows = ctx.store.connection.execute("SELECT * FROM authority_journal WHERE operation = ? AND state IN ('intent', 'ambiguous') ORDER BY created", (operation,)).fetchall()
    return [(row, json.loads(row["details"])) for row in rows if json.loads(row["details"]).get("authority") == str(authority)]


_TRUNK_PROVIDER_OPERATION = "trunk-provider"
_TRUNK_PROVIDER_PROOF_LIMIT = 16 * 1024


def _trunk_provider_authority(ctx, permit):
    """Resolve authority and policy only from a current opaque release permit."""
    if permit is None or getattr(permit, "store", None) is not ctx.store:
        raise Failure("blocked", "release-permit", "trunk provider landing requires the active release permit")
    authority = location(ctx, permit.authority)
    if str(authority) != permit.authority:
        raise Failure("blocked", "release-permit", "release permit authority is not canonical")
    trust = current_trust(ctx.store.connection, str(authority))
    if trust is None:
        raise Failure("blocked", "untrusted-policy", f"no trusted policy for authority {authority}; trunk provider landing is refused")
    policy = trusted_policy(ctx, trust["digest"])
    if policy["authority"]["mode"] != "mirror":
        raise Failure("blocked", "not-mirror", "trunk provider landing requires a trusted mirror policy")
    topology = managed_topology(policy)
    if topology is None or topology.topology != "trunk-only":
        raise Failure("blocked", "not-trunk-only", "trunk provider landing requires an explicit managed trunk-only policy")
    return authority, policy, topology


def _trunk_provider_lease_check(ctx, lease, permit, authority, ref):
    """Validate a promotion-owned lease in place; never acquire or release it."""
    resource = f"target:{authority}:{ref}"
    active = audit.current()
    context = active[1] if active is not None and active[0] is ctx.store else None
    if (type(lease) is not dict or lease.get("resource") != resource
            or lease.get("owner") != permit.operation_id
            or lease.get("_release_permit") is not permit
            or context is None or context is not permit.audit_context
            or context.operation_id != permit.operation_id):
        raise Failure("blocked", "target-lease", "the borrowed target lease is not bound to the active release operation")
    try:
        with ctx.store.transaction() as connection:
            row = connection.execute(
                "SELECT owner, token, expires FROM leases WHERE resource = ?", (resource,),
            ).fetchone()
            if (row is None or row["owner"] != lease.get("owner")
                    or row["token"] != lease.get("token")
                    or row["expires"] <= ctx.store.clock()):
                raise LeaseLost(f"lease {resource} is no longer live with its borrowed epoch and owner")
            ctx.store.check(connection, lease)
    except (LeaseLost, release_windows.WindowConflict) as exc:
        raise Failure("stale", "lease-lost", f"{exc}; provider write refused") from exc
    window = ctx.store.connection.execute(
        "SELECT authority, target, operation_id, correlation_id, state, version FROM release_windows WHERE id = ?",
        (permit.window_id,),
    ).fetchone()
    if (window is None or window["authority"] != str(authority)
            or window["target"] != ref or window["operation_id"] != permit.operation_id
            or window["correlation_id"] != permit.correlation_id
            or window["state"] != "open" or window["version"] != permit.window_version):
        raise Failure("stale", "release-window", "the bound release window is no longer open for this target")


def _trunk_provider_readback(authority, url, ref):
    """Read one exact provider ref, returning None only when it is absent."""
    result = run(authority, "ls-remote", "--", url, ref)
    if result.returncode:
        detail = redact(result.stderr.strip())[:2000]
        raise Failure("failed", "provider-readback", f"could not read provider ref {ref}: {detail or 'git ls-remote failed'}")
    observed = []
    for line in result.stdout.splitlines():
        oid, separator, name = line.partition("\t")
        if not separator or name != ref or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", oid):
            raise Failure("failed", "provider-readback", f"provider returned an invalid read-back for {ref}")
        observed.append(oid)
    if len(observed) > 1:
        raise Failure("failed", "provider-readback", f"provider returned duplicate read-backs for {ref}")
    return observed[0] if observed else None


def _first_parent_reaches(authority, old, candidate):
    """Return whether old occurs on candidate's first-parent chain."""
    seen = set()
    current = candidate
    while current and current not in seen:
        if current == old:
            return True
        seen.add(current)
        parents = gitops.parents_of(authority, current)
        current = parents[0] if parents else None
    return False


def _trunk_provider_intent(authority, ref, old, candidate, operation_id, proof):
    return {
        "authority": str(authority), "targetRef": ref,
        "expectedProviderOld": old, "candidate": candidate,
        "operationId": operation_id, "proofBytes": proof.hex(),
        "proofSha256": hashlib.sha256(proof).hexdigest(),
    }


def _trunk_provider_find_operation(ctx, operation_id):
    rows = ctx.store.connection.execute(
        "SELECT * FROM authority_journal WHERE operation = ? ORDER BY created, id",
        (_TRUNK_PROVIDER_OPERATION,),
    ).fetchall()
    matches = []
    for row in rows:
        try:
            details = json.loads(row["details"])
        except (ValueError, TypeError):
            continue
        if details.get("operationId") == operation_id:
            matches.append((row, details))
    if len(matches) > 1:
        raise Failure("stale", "provider-recovery", "multiple provider journal rows bind this release operation; manual reconciliation is required")
    return matches[0] if matches else None


def _trunk_provider_validate_journal_detail(details, authority, ref):
    """Validate one relevant append-only row before interpreting its state."""
    oid = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
    if (details.get("authority") != str(authority)
            or details.get("targetRef") != ref
            or type(details.get("operationId")) is not str
            or not details["operationId"]
            or type(details.get("expectedProviderOld")) is not str
            or not oid.fullmatch(details["expectedProviderOld"])
            or type(details.get("candidate")) is not str
            or not oid.fullmatch(details["candidate"])
            or details.get("refspec") != f"{details['candidate']}:{ref}"):
        return False
    proof_hex = details.get("proofBytes")
    proof_digest = details.get("proofSha256")
    if (type(proof_hex) is not str or not proof_hex
            or len(proof_hex) > _TRUNK_PROVIDER_PROOF_LIMIT * 2
            or not re.fullmatch(r"(?:[0-9a-f]{2})+", proof_hex)
            or type(proof_digest) is not str
            or not re.fullmatch(r"[0-9a-f]{64}", proof_digest)):
        return False
    if hashlib.sha256(bytes.fromhex(proof_hex)).hexdigest() != proof_digest:
        return False
    local_phase, provider_phase = details.get("localPhase"), details.get("providerPhase")
    if (type(local_phase) is not dict or type(provider_phase) is not dict
            or local_phase != {
                "store": str(authority), "targetRef": ref,
                "old": details["expectedProviderOld"],
                "new": details["candidate"], "confirmed": True,
            }
            or type(provider_phase.get("store")) is not str
            or not provider_phase["store"]
            or provider_phase != {
                "store": provider_phase["store"], "targetRef": ref,
                "old": details["expectedProviderOld"],
                "candidate": details["candidate"],
            }
            or details.get("providerUrl") != provider_phase["store"]):
        return False
    return True


def _trunk_provider_check_journal_scope(ctx, authority, ref, operation_id):
    """Block a fresh write past any unresolved or unclassifiable target intent."""
    rows = ctx.store.connection.execute(
        "SELECT * FROM authority_journal WHERE operation = ? ORDER BY created, id",
        (_TRUNK_PROVIDER_OPERATION,),
    ).fetchall()
    for row in rows:
        def unique_keys(pairs):
            value = {}
            for key, item in pairs:
                if key in value:
                    raise ValueError("duplicate journal detail key")
                value[key] = item
            return value
        try:
            if type(row["details"]) is not str or len(row["details"]) > 64 * 1024:
                raise ValueError("journal details exceed the supported bound")
            details = json.loads(row["details"], object_pairs_hook=unique_keys)
        except (ValueError, TypeError) as exc:
            raise Failure("blocked", "provider-journal-corrupt", "a trunk provider journal row is malformed; provider writes are parked for reconciliation") from exc
        if type(details) is not dict:
            raise Failure("blocked", "provider-journal-corrupt", "a trunk provider journal row has an unknown shape; provider writes are parked for reconciliation")
        recorded_authority = details.get("authority")
        if (type(recorded_authority) is not str or not Path(recorded_authority).is_absolute()
                or str(Path(recorded_authority)) != recorded_authority):
            raise Failure("blocked", "provider-journal-corrupt", "a trunk provider journal row has no classifiable authority; provider writes are parked for reconciliation")
        if recorded_authority != str(authority):
            continue
        recorded_ref = details.get("targetRef")
        if (type(recorded_ref) is not str or not recorded_ref.startswith("refs/heads/")):
            raise Failure("blocked", "provider-journal-corrupt", "a journal for this authority has no classifiable trunk target; provider writes are parked for reconciliation")
        recorded_branch = recorded_ref.removeprefix("refs/heads/")
        if not valid_branch_name(recorded_branch) or recorded_ref != "refs/heads/" + recorded_branch:
            raise Failure("blocked", "provider-journal-corrupt", "a journal for this authority has a malformed trunk target; provider writes are parked for reconciliation")
        if recorded_ref != ref:
            continue
        if not _trunk_provider_validate_journal_detail(details, authority, ref):
            raise Failure("blocked", "provider-journal-corrupt", "a journal for this authority and target has malformed frozen evidence; provider writes are parked for reconciliation", {"journal_id": row["id"]})
        marker_present = "dispatchVersion" in details or "dispatchState" in details
        if marker_present:
            expected_dispatch = {
                "prepared": {"prepared"},
                "dispatching": {"dispatching"},
                "ambiguous": {"dispatching"},
                "complete": {"prepared", "dispatching", "not-dispatched"},
            }.get(row["state"], set())
            if (details.get("dispatchVersion") != 1
                    or details.get("dispatchState") not in expected_dispatch):
                raise Failure("blocked", "provider-journal-unknown", "a versioned provider dispatch marker does not match its journal state; writes are parked", {"journal_id": row["id"]})
            if (details.get("dispatchState") == "not-dispatched"
                    and (row["state"] != "complete"
                         or details.get("providerState") != "landed"
                         or details.get("providerObserved") != details.get("candidate")
                         or details.get("providerReadback") != "exact-candidate")):
                raise Failure("blocked", "provider-journal-unknown", "a not-dispatched marker requires the exact completed provider candidate; writes are parked", {"journal_id": row["id"]})
        elif row["state"] in {"prepared", "dispatching"}:
            raise Failure("blocked", "provider-journal-unknown", "a provider dispatch state has no supported versioned marker; writes are parked", {"journal_id": row["id"]})
        if row["state"] in ("intent", "prepared", "dispatching", "ambiguous"):
            if details.get("operationId") == operation_id:
                # Same-operation retries are handled below by exact frozen
                # input comparison and current provider read-back.
                continue
            raise Failure("blocked", "provider-intent-pending", "an earlier provider intent for this authority and target is unresolved; reconcile it before a new operation", {"journal_id": row["id"], "state": row["state"]})
        if row["state"] == "complete":
            provider_state = details.get("providerState")
            observed = details.get("providerObserved")
            if provider_state == "landed":
                terminal = (observed == details["candidate"]
                            and details.get("providerReadback") == "exact-candidate")
            elif provider_state == "not-applied":
                terminal = (
                    details.get("providerReadback") in {
                        "pre-dispatch-target-moved", "owner-fence-refused-before-dispatch",
                    }
                    and (observed is None or type(observed) is str
                         and re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", observed) is not None)
                )
            else:
                terminal = False
            if not terminal:
                raise Failure("blocked", "provider-journal-unknown", "a provider journal terminal state is not supported by exact evidence; provider writes are parked", {"journal_id": row["id"]})
            continue
        raise Failure("blocked", "provider-journal-unknown", "a provider journal state is unknown; provider writes are parked for reconciliation", {"journal_id": row["id"], "state": row["state"]})


def land_trunk_provider(ctx, *, target_ref, old, candidate, proof,
                        release_permit, target_lease, owner_fence):
    """Journal and CAS one managed trunk ref at the mirror provider.

    This private phase is called only after the caller confirms the local
    landing. It borrows (and never renews or releases) the promotion owner's
    target lease. ``proof`` is opaque, bounded metadata; the owner fence checks
    its exact binding at both admission boundaries.

    Returns ``(state, result)`` where state is landed, not-applied, or
    ambiguous. This helper never updates a promotion or closes a window.
    """
    if not callable(owner_fence):
        raise Failure("blocked", "owner-fence-required", "trunk provider landing requires the promotion owner's live admission recheck")
    if type(proof) is not bytes or not proof or len(proof) > _TRUNK_PROVIDER_PROOF_LIMIT:
        raise Failure("invalid", "provider-proof", "provider proof metadata must be nonempty opaque bytes within the supported bound")
    if type(target_ref) is not str or not target_ref.startswith("refs/heads/"):
        raise Failure("invalid", "provider-target", "provider target must be one canonical fully qualified refs/heads target")
    branch = target_ref.removeprefix("refs/heads/")
    if not valid_branch_name(branch) or target_ref != "refs/heads/" + branch:
        raise Failure("invalid", "provider-target", "provider target must be one canonical fully qualified refs/heads target")
    authority, policy, topology = _trunk_provider_authority(ctx, release_permit)
    operation_id = release_permit.operation_id
    ref = target_ref
    if ref != f"refs/heads/{topology.target}":
        raise Failure("blocked", "provider-target", "provider target does not match the trusted managed trunk target")
    active = audit.current()
    context = active[1] if active is not None and active[0] is ctx.store else None
    if context is None or context is not release_permit.audit_context or context.operation_id != operation_id:
        raise Failure("blocked", "release-permit", "the active audit operation does not match the bound release permit")
    if (type(old) is not str or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", old)
            or type(candidate) is not str or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", candidate)):
        raise Failure("invalid", "provider-head", "provider old head and candidate must be full Git object IDs")
    url = policy["authority"]["upstream"]
    local_head = gitops.ref_value(authority, ref)
    resolved_candidate = gitops.resolve(authority, candidate)
    if resolved_candidate != candidate or local_head != candidate:
        raise Failure("stale", "local-landing-unconfirmed", "local authority target does not confirm the exact provider candidate")
    if gitops.resolve(authority, old) != old:
        raise Failure("stale", "provider-old-missing", "expected provider old head is not present in the local authority")
    if not _first_parent_reaches(authority, old, candidate):
        raise Failure("stale", "provider-non-fast-forward", "candidate is not a first-parent fast-forward from the frozen provider old head")

    frozen = _trunk_provider_intent(authority, ref, old, candidate, operation_id, proof)
    resource = f"target:{authority}:{ref}"
    if type(target_lease) is not dict or target_lease.get("resource") != resource:
        raise Failure("blocked", "target-lease", "trunk provider landing requires the promotion owner's exact target lease")
    _trunk_provider_lease_check(ctx, target_lease, release_permit, authority, ref)
    _trunk_provider_check_journal_scope(ctx, authority, ref, operation_id)
    current_remote = _trunk_provider_readback(authority, url, ref)
    if owner_fence("admission", authority=str(authority), target_ref=ref, old=old,
                   candidate=candidate, operation_id=operation_id, proof=proof,
                   provider_head=current_remote, release_permit=release_permit,
                   target_lease=target_lease) is False:
        raise Failure("blocked", "owner-fence", "promotion owner admission fence refused provider landing")
    _trunk_provider_lease_check(ctx, target_lease, release_permit, authority, ref)

    existing = _trunk_provider_find_operation(ctx, operation_id)
    if existing is not None:
        row, details = existing
        for key, value in frozen.items():
            if details.get(key) != value:
                raise Failure("conflict", "provider-intent-conflict", "release operation already has a provider intent with different frozen inputs", {"journal_id": row["id"]})
        observed = _trunk_provider_readback(authority, url, ref)
        known_no_dispatch = (
            row["state"] == "complete"
            and details.get("providerState") == "not-applied"
            and details.get("providerReadback") in {
                "pre-dispatch-target-moved", "owner-fence-refused-before-dispatch",
            }
        )
        reattached_state = (
            "landed" if observed == candidate
            else "not-applied" if observed == old and known_no_dispatch
            else "ambiguous"
        )
        result = {
            "journal_id": row["id"], "targetRef": ref, "expectedProviderOld": old,
            "candidate": candidate, "providerObserved": observed,
            "provider_state": reattached_state,
            "reattached": True, "local_store": str(authority),
            "provider_store": redact(url),
        }
        if observed == candidate and row["state"] != "complete":
            journal(ctx, _TRUNK_PROVIDER_OPERATION, "complete", {
                "providerState": "landed", "providerObserved": observed,
                "providerReadback": "exact-candidate", "reattached": True,
            }, row["id"])
        return reattached_state, result

    if current_remote != old:
        raise Failure("stale", "provider-head-moved", "provider target no longer equals the frozen expected old head", {
            "targetRef": ref, "expectedProviderOld": old, "providerObserved": current_remote,
        })

    try:
        journal_details = {
            **frozen, "providerUrl": redact(url),
            "refspec": f"{candidate}:{ref}",
            "localPhase": {"store": str(authority), "targetRef": ref,
                           "old": old, "new": candidate, "confirmed": True},
            "providerPhase": {"store": redact(url), "targetRef": ref,
                              "old": old, "candidate": candidate},
        }
        # `prepared` is a durable proof that this operation has not entered
        # the provider command. Historical `intent` rows remain unknown.
        journal_id = journal(ctx, _TRUNK_PROVIDER_OPERATION, "prepared", {
            **journal_details, "dispatchVersion": 1, "dispatchState": "prepared",
        })
    except Exception as exc:
        raise Failure("failed", "provider-journal", "provider intent could not be durably journaled; no provider push was dispatched") from exc

    result = {
        "journal_id": journal_id, "targetRef": ref,
        "expectedProviderOld": old, "candidate": candidate,
        "providerObserved": current_remote, "provider_state": "ambiguous",
        "local_store": str(authority), "provider_store": redact(url),
    }
    try:
        ctx.hook("trunk-provider-before-dispatch", {"targetRef": ref, "journal_id": journal_id})
        _trunk_provider_lease_check(ctx, target_lease, release_permit, authority, ref)
        dispatch_remote = _trunk_provider_readback(authority, url, ref)
        if dispatch_remote != old:
            journal(ctx, _TRUNK_PROVIDER_OPERATION, "complete", {
                "providerState": "not-applied", "providerObserved": dispatch_remote,
                "providerReadback": "pre-dispatch-target-moved",
            }, journal_id)
            result.update({"providerObserved": dispatch_remote, "provider_state": "not-applied"})
            return "not-applied", result
        fresh_authority, fresh_policy, fresh_topology = _trunk_provider_authority(ctx, release_permit)
        if (fresh_authority != authority or fresh_policy != policy
                or fresh_topology != topology):
            raise Failure("stale", "policy-changed", "trusted trunk provider binding changed before dispatch")
        if owner_fence("before-dispatch", authority=str(authority), target_ref=ref,
                       old=old, candidate=candidate, operation_id=operation_id,
                       proof=proof, provider_head=dispatch_remote,
                       release_permit=release_permit, target_lease=target_lease) is False:
            journal(ctx, _TRUNK_PROVIDER_OPERATION, "complete", {
                "providerState": "not-applied", "providerObserved": dispatch_remote,
                "providerReadback": "owner-fence-refused-before-dispatch",
            }, journal_id)
            result.update({"providerObserved": dispatch_remote, "provider_state": "not-applied"})
            return "not-applied", result
        _trunk_provider_lease_check(ctx, target_lease, release_permit, authority, ref)
    except (Failure, audit.AuditFailure):
        raise
    except Exception:
        # No provider command has been entered yet; the durable intent remains
        # unresolved so an owner must reconcile before any retry.
        raise
    # Persist the command-entry boundary only after every owner, lease, trust,
    # and provider-head check has passed. A `dispatching` row is never replayed
    # from the old-head observation because the command may have run.
    try:
        _trunk_provider_mark_dispatching(ctx, journal_id)
    except Exception:
        raise
    try:
        pushed = run(
            authority, "push", "--atomic", "--porcelain",
            f"--force-with-lease={ref}:{old}", "--", url,
            f"{candidate}:{ref}",
        )
        result["push"] = {
            "status": pushed.returncode,
            "detail": redact((pushed.stderr.strip() + "\n" + pushed.stdout.strip()).strip())[-2000:],
        }
    except OSError as exc:
        result["dispatch_error"] = redact(str(exc))[-1000:]
    except audit.AuditFailure as exc:
        # Git may have run before the trailing audit append failed. The exact
        # provider read-back below must resolve or park the outcome.
        result["dispatch_error"] = redact(str(exc))[-1000:]
    except Exception as exc:
        # A dispatch wrapper can lose acknowledgement after provider acceptance.
        result["dispatch_error"] = redact(str(exc))[-1000:]

    try:
        observed = _trunk_provider_readback(authority, url, ref)
    except Failure as exc:
        journal(ctx, _TRUNK_PROVIDER_OPERATION, "ambiguous", {
            "providerState": "ambiguous", "providerReadback": "unreadable",
            "confirmationError": exc.message[:1000],
        }, journal_id)
        result.update({"providerObserved": None, "provider_state": "ambiguous"})
        return "ambiguous", result

    if observed == candidate:
        journal(ctx, _TRUNK_PROVIDER_OPERATION, "complete", {
            "providerState": "landed", "providerObserved": observed,
            "providerReadback": "exact-candidate",
        }, journal_id)
        result.update({"providerObserved": observed, "provider_state": "landed"})
        return "landed", result

    # The old head alone cannot rule out apply-and-revert, so preserve the
    # unresolved intent instead of authorizing an automatic retry.
    journal(ctx, _TRUNK_PROVIDER_OPERATION, "ambiguous", {
        "providerState": "ambiguous", "providerObserved": observed,
        "providerReadback": "not-candidate; apply-revert-not-excluded" if observed == old else "unrelated-or-absent",
    }, journal_id)
    result.update({"providerObserved": observed, "provider_state": "ambiguous"})
    return "ambiguous", result


def _trunk_provider_mark_dispatching(ctx, journal_id):
    """Atomically cross the durable no-replay boundary before provider exec."""
    with ctx.store.transaction() as connection:
        row = connection.execute(
            "SELECT state,details FROM authority_journal WHERE id=? AND operation=?",
            (journal_id, _TRUNK_PROVIDER_OPERATION),
        ).fetchone()
        if row is None or row["state"] != "prepared":
            raise Failure("stale", "provider-dispatch-state", "provider dispatch requires the exact prepared journal row")
        details = json.loads(row["details"])
        if details.get("dispatchVersion") != 1 or details.get("dispatchState") != "prepared":
            raise Failure("blocked", "provider-dispatch-state", "provider dispatch marker is unknown; provider writes are parked")
        details["dispatchState"] = "dispatching"
        updated = connection.execute(
            "UPDATE authority_journal SET state='dispatching',details=?,updated=? "
            "WHERE id=? AND state='prepared'",
            (json.dumps(details, sort_keys=True), ctx.store.clock(), journal_id),
        ).rowcount
        if updated != 1:
            raise Failure("stale", "provider-dispatch-state", "provider dispatch marker changed concurrently")


def continue_prepared_trunk_provider(ctx, *, continuation_permit, target_lease, owner_fence):
    """Dispatch one exact versioned prepared row under a fresh recovery capability."""
    from . import release_windows

    if not callable(owner_fence):
        raise Failure("blocked", "owner-fence-required", "provider continuation requires promotion-owner reauthorization")
    try:
        release_windows.check_provider_continuation_permit(ctx.store, continuation_permit)
    except release_windows.WindowConflict as exc:
        raise Failure("stale", "provider-continuation-fence", str(exc)) from exc
    authority = Path(continuation_permit.authority)
    ref = continuation_permit.target
    row = ctx.store.connection.execute(
        "SELECT * FROM authority_journal WHERE id=? AND operation=?",
        (continuation_permit.journal_id, _TRUNK_PROVIDER_OPERATION),
    ).fetchone()
    if row is None or row["state"] != "prepared":
        raise Failure("stale", "provider-dispatch-state", "provider continuation requires the exact prepared row")
    try:
        details = json.loads(row["details"])
    except (ValueError, TypeError) as exc:
        raise Failure("blocked", "provider-journal-corrupt", "prepared provider journal is malformed") from exc
    if (not _trunk_provider_validate_journal_detail(details, authority, ref)
            or details.get("dispatchVersion") != 1
            or details.get("dispatchState") != "prepared"
            or details.get("operationId") != continuation_permit.original_operation_id
            or details.get("correlationId") != continuation_permit.original_correlation_id):
        raise Failure("blocked", "provider-dispatch-state", "provider journal does not prove this exact operation was not dispatched")
    old, candidate = details["expectedProviderOld"], details["candidate"]
    proof = bytes.fromhex(details["proofBytes"])
    current_trust_row = current_trust(ctx.store.connection, str(authority))
    if current_trust_row is None:
        raise Failure("stale", "provider-policy", "the provider continuation has no current trusted policy")
    policy = trusted_policy(ctx, current_trust_row["digest"])
    topology = managed_topology(policy)
    if (topology is None or policy["authority"]["mode"] != "mirror"
            or f"refs/heads/{topology.target}" != ref
            or redact(policy["authority"]["upstream"]) != details.get("providerUrl")):
        raise Failure("stale", "provider-policy", "the current trusted mirror target differs from the prepared operation")
    if gitops.ref_value(authority, ref) != candidate:
        raise Failure("stale", "local-landing-unconfirmed", "local target no longer confirms the exact frozen candidate")
    _trunk_provider_check_journal_scope(ctx, authority, ref, continuation_permit.original_operation_id)
    remote = _trunk_provider_readback(authority, policy["authority"]["upstream"], ref)
    if remote not in (old, candidate):
        raise Failure("stale", "provider-head-moved", "provider target no longer matches the prepared old head or exact candidate", {
            "targetRef": ref, "providerObserved": remote,
        })
    _trunk_provider_continuation_lease_check(ctx, continuation_permit, target_lease)
    if owner_fence("continuation-admission", authority=str(authority), target_ref=ref,
                   old=old, candidate=candidate, operation_id=continuation_permit.original_operation_id,
                   proof=proof, provider_head=remote, continuation_permit=continuation_permit,
                   target_lease=target_lease) is not True:
        raise Failure("blocked", "provider-continuation-fence", "promotion owner refused the exact prepared continuation")
    if remote == candidate:
        journal(ctx, _TRUNK_PROVIDER_OPERATION, "complete", {
            "dispatchState": "not-dispatched", "providerState": "landed",
            "providerObserved": candidate, "providerReadback": "exact-candidate",
            "continuedBy": continuation_permit.recovery_operation_id,
        }, continuation_permit.journal_id)
        return "landed", {"journal_id": continuation_permit.journal_id,
                           "targetRef": ref, "expectedProviderOld": old,
                           "candidate": candidate, "providerObserved": candidate,
                           "provider_state": "landed", "reattached": True}
    try:
        _trunk_provider_mark_continuation_dispatching(ctx, continuation_permit)
        release_windows.check_provider_continuation_permit(
            ctx.store, continuation_permit, allowed_dispatch_states=("dispatching",),
        )
        if owner_fence("continuation-dispatching", authority=str(authority), target_ref=ref,
                       old=old, candidate=candidate, operation_id=continuation_permit.original_operation_id,
                       proof=proof, provider_head=old, continuation_permit=continuation_permit,
                       target_lease=target_lease) is not True:
            raise Failure("blocked", "provider-continuation-fence", "promotion owner refused the dispatch boundary")
    except release_windows.WindowConflict as exc:
        raise Failure("stale", "provider-continuation-fence", str(exc)) from exc
    result = {"journal_id": continuation_permit.journal_id, "targetRef": ref,
              "expectedProviderOld": old, "candidate": candidate,
              "providerObserved": old, "provider_state": "ambiguous",
              "continuedBy": continuation_permit.recovery_operation_id}
    try:
        pushed = run(
            authority, "push", "--atomic", "--porcelain",
            f"--force-with-lease={ref}:{old}", "--", policy["authority"]["upstream"],
            f"{candidate}:{ref}",
        )
        result["push"] = {"status": pushed.returncode,
                          "detail": redact((pushed.stderr.strip() + "\n" + pushed.stdout.strip()).strip())[-2000:]}
    except Exception as exc:
        result["dispatch_error"] = redact(str(exc))[-1000:]
    try:
        observed = _trunk_provider_readback(authority, policy["authority"]["upstream"], ref)
    except Failure as exc:
        journal(ctx, _TRUNK_PROVIDER_OPERATION, "ambiguous", {
            "providerState": "ambiguous", "providerReadback": "unreadable",
            "confirmationError": exc.message[:1000],
            "continuedBy": continuation_permit.recovery_operation_id,
        }, continuation_permit.journal_id)
        result.update({"providerObserved": None, "provider_state": "ambiguous"})
        return "ambiguous", result
    if observed == candidate:
        journal(ctx, _TRUNK_PROVIDER_OPERATION, "complete", {
            "providerState": "landed", "providerObserved": observed,
            "providerReadback": "exact-candidate",
            "continuedBy": continuation_permit.recovery_operation_id,
        }, continuation_permit.journal_id)
        result.update({"providerObserved": observed, "provider_state": "landed"})
        return "landed", result
    journal(ctx, _TRUNK_PROVIDER_OPERATION, "ambiguous", {
        "providerState": "ambiguous", "providerObserved": observed,
        "providerReadback": "not-candidate; apply-revert-not-excluded" if observed == old else "unrelated-or-absent",
        "continuedBy": continuation_permit.recovery_operation_id,
    }, continuation_permit.journal_id)
    result.update({"providerObserved": observed, "provider_state": "ambiguous"})
    return "ambiguous", result


def _trunk_provider_mark_continuation_dispatching(ctx, permit):
    from . import release_windows

    release_windows.check_provider_continuation_permit(ctx.store, permit)
    with ctx.store.transaction() as connection:
        row = connection.execute(
            "SELECT state,details FROM authority_journal WHERE id=? AND operation=?",
            (permit.journal_id, _TRUNK_PROVIDER_OPERATION),
        ).fetchone()
        if row is None or row["state"] != "prepared":
            raise Failure("stale", "provider-dispatch-state", "provider continuation requires the exact prepared journal row")
        details = json.loads(row["details"])
        if details.get("dispatchVersion") != 1 or details.get("dispatchState") != "prepared":
            raise Failure("blocked", "provider-dispatch-state", "provider dispatch marker is unknown; provider writes are parked")
        details["dispatchState"] = "dispatching"
        details["continuedBy"] = permit.recovery_operation_id
        if connection.execute(
                "UPDATE authority_journal SET state='dispatching',details=?,updated=? "
                "WHERE id=? AND state='prepared'",
                (json.dumps(details, sort_keys=True), ctx.store.clock(), permit.journal_id),
        ).rowcount != 1:
            raise Failure("stale", "provider-dispatch-state", "provider dispatch marker changed concurrently")


def _trunk_provider_continuation_lease_check(ctx, permit, lease):
    from . import release_windows

    if lease != permit.lease:
        raise Failure("blocked", "target-lease", "provider continuation requires its issuer-bound fresh target lease")
    try:
        release_windows.check_provider_continuation_permit(ctx.store, permit)
    except release_windows.WindowConflict as exc:
        raise Failure("stale", "target-lease", str(exc)) from exc


def ensure_policy_current(ctx, authority, policy, initial_trust_digest, trusted_only=False):
    """The lease must protect the same governing policy used to start the command."""
    current = governing(ctx, authority, trusted_only=trusted_only)
    trust = current_trust(ctx.store.connection, str(authority))
    digest = trust["digest"] if trust is not None else None
    if current != policy or digest != initial_trust_digest:
        raise Failure("stale", "policy-changed", "the governing policy or trust record changed before target leases were acquired; retry using the current policy", {"expected_trust_digest": initial_trust_digest, "current_trust_digest": digest})


def _pending_publish_effect(ctx, authority, policy, ours, remote):
    """Identify the exact observed effect of one unfinished two-ref publication."""
    release, staging = branches(policy)
    commit = remote[release]
    if commit is None or remote[staging] != commit or ours[release] != commit:
        return None
    try:
        pending = pending_journals(ctx, "publish", authority)
    except (ValueError, TypeError, AttributeError):
        return None
    if len(pending) != 1:
        return None
    row, details = pending[0]
    release_ref, staging_ref = f"refs/heads/{release}", f"refs/heads/{staging}"
    try:
        parents = gitops.parents_of(authority, commit)
    except gitops.GitError:
        return None
    if len(parents) != 2:
        return None
    old_release, old_staging = parents
    if (details.get("commit") != commit or details.get("publish_staging") is not True
            or details.get("upstream") != redact(policy["authority"]["upstream"])
            or details.get("refspecs") != [f"{commit}:{release_ref}", f"{commit}:{staging_ref}"]
            or details.get("expected") != {release: old_release, staging: old_staging}
            or details.get("authority_before") != {release: commit, staging: old_staging}
            or ours[staging] not in (old_staging, commit)):
        return None
    try:
        proven_staging, landed_at = provenance.verify_landed_release_edge(
            ctx, authority, str(authority), release_ref, old_release, commit,
        )
    except (ValueError, TypeError, KeyError, OSError, Failure, gitops.GitError, signer.SignerError):
        return None
    if proven_staging != staging_ref or landed_at > row["created"]:
        return None
    return row["id"], old_staging


def verify_enrolled_heads(ctx, authority, policy, ours, upstream_heads, result, *, allow_publish_recovery=False):
    """Validate all explicitly enrolled mirror heads before any local ref update."""
    states = {}
    pending_publish = None
    release, staging = branches(policy)
    for branch in (release, staging):
        target_ref = f"refs/heads/{branch}"
        try:
            provenance.assert_unparked(ctx.store, str(authority), target_ref)
            baseline = provenance.get_active_baseline(ctx.store, str(authority), target_ref)
        except provenance.ProvenanceError as exc:
            raise Failure("blocked", exc.code, str(exc), {"target": target_ref, "park": provenance.active_park(ctx.store, str(authority), target_ref)}) from exc
        except (ValueError, TypeError) as exc:
            observed = ours.get(branch)
            baseline_identity = provenance.active_baseline_identity(ctx.store, str(authority), target_ref)
            park = provenance.park(
                ctx.store, str(authority), target_ref,
                expected_head=None, observed_head=observed, baseline=baseline_identity,
                reason="active provenance state is corrupt",
            )
            raise Failure("blocked", "provenance-corrupt", f"{target_ref} has corrupt provenance state and is parked; no protected ref was updated", {
                "park": park, "reason": str(exc),
            }) from exc
        if baseline is None:
            states[branch] = {"status": "unsupported", "reason": "baseline-not-configured"}
            continue
        verifier = provenance.verify_release_history if branch == release else provenance.verify_staged_history
        def validate(head):
            args = (ctx, authority, str(authority), target_ref, head) if branch == release else (ctx.store, authority, str(authority), target_ref, head)
            return verifier(*args, required=True, **({} if branch == release else {"ctx": ctx}))

        def reject(exc, expected, observed):
            incident = provenance.park(
                ctx.store, str(authority), target_ref,
                expected_head=expected, observed_head=observed,
                baseline=baseline, reason=exc.code,
            )
            raise Failure("blocked", exc.code, f"{target_ref} has unexplained staged-only provenance history and is parked before any ref update: {exc}", {
                "target": target_ref, "expected_head": expected,
                "observed_head": observed, "baseline": {
                    "record_id": baseline["record"]["id"], "version": baseline["version"],
                }, "park": incident,
            }) from exc

        local_head, remote_head = ours[branch], upstream_heads[branch]
        if branch == staging:
            pending_publish = _pending_publish_effect(ctx, authority, policy, ours, upstream_heads)
            if pending_publish is not None:
                # Until the journal completes, prove the prior staging head and
                # keep the observed postcondition out of verified history.
                _, prior_head = pending_publish
                local_head = remote_head = prior_head
        try:
            remote_state = validate(remote_head)
        except provenance.ProvenanceError as exc:
            reject(exc, ours.get(branch), upstream_heads.get(branch))
        try:
            local_state = validate(local_head)
        except provenance.ProvenanceError as exc:
            reject(exc, upstream_heads.get(branch), local_head)
        states[branch] = {"status": "verified", "upstream": remote_state, "authority": local_state}
    if pending_publish is not None:
        journal_id, _ = pending_publish
        if not allow_publish_recovery:
            raise Failure(
                "blocked", "publish-recovery",
                "upstream reflects a recorded publication that still needs starlings authority publish to finish",
                {"journal_id": journal_id, "upstream_heads": upstream_heads},
            )
    else:
        result["provenance"] = states
    return pending_publish is not None


def has_enrolled_provenance(ctx, authority):
    """Whether either mirror integration target has an active baseline.

    Corrupt baseline state counts as enrolled so the verification path can
    persist a park instead of silently falling back to legacy mirror behavior.
    """
    authority = location(ctx, authority)
    authority_identity = str(authority)
    policy = governing(ctx, authority, trusted_only=True)
    for branch in branches(policy):
        target_ref = f"refs/heads/{branch}"
        try:
            baseline = provenance.get_active_baseline(ctx.store, authority_identity, target_ref)
        except (ValueError, TypeError):
            return True
        if baseline is not None:
            return True
    return False


def verify_release_window_movement(ctx, authority, owner=None, seconds=600, *, _release_permit=None):
    """Verify current remote heads without refreshing authority integration refs.

    This is used after a release's frozen upstream heads move during checks.
    The mirror fetch updates only ``refs/upstream/*``; the existing staged-only
    verifier parks unexplained remote movement, while authority branch refs
    remain at the frozen release inputs.
    """
    authority = location(ctx, authority)
    result = {}
    initial_trust = current_trust(ctx.store.connection, str(authority))
    initial_trust_digest = initial_trust["digest"] if initial_trust is not None else None
    policy = governing(ctx, authority, trusted_only=True, result=result)
    lease_context = target_leases(
        ctx, authority, policy, owner, seconds, result,
        release_permit=_release_permit,
    )
    with lease_context as still_held:
        ensure_policy_current(ctx, authority, policy, initial_trust_digest, trusted_only=True)
        release, staging = branches(policy)
        remote_heads = heads(authority, policy)
        fetch(authority, policy, remote_heads)
        still_held()
        ours = {
            release: gitops.resolve(authority, f"refs/heads/{release}"),
            staging: gitops.resolve(authority, f"refs/heads/{staging}"),
        }
        verify_enrolled_heads(
            ctx, authority, policy, ours,
            {release: remote_heads[0], staging: remote_heads[1]}, result,
        )
        still_held()
    return {"remote_heads": {release: remote_heads[0], staging: remote_heads[1]},
            "authority_heads": ours, "provenance": result.get("provenance", {})}


def unresolved_failure(operation, row, details, observed):
    return Failure("stale", f"{operation}-recovery", f"{operation} journal {row['id']} is unresolved: the observed refs match neither its recorded precondition nor postcondition. Nothing further was written; inspect the journal details and refs, then resolve the mismatch before retrying.", {"journal_id": row["id"], "expected": details, "observed": observed})


def recover_sync(ctx, authority, policy, upstream_heads):
    release, staging = branches(policy)
    expected = {release: upstream_heads[0], staging: upstream_heads[1]}
    retry = {}
    for row, details in pending_journals(ctx, "sync", authority):
        branch = details.get("branch")
        if branch not in expected:
            raise unresolved_failure("sync", row, details, {"upstream_heads": expected})
        wanted = details.get("new")
        logged_heads = details.get("expected_upstream_heads")
        if logged_heads is not None and logged_heads != expected:
            raise unresolved_failure("sync", row, details, {"upstream_heads": expected})
        current = gitops.resolve(authority, f"refs/heads/{branch}")
        observed = {"branch": branch, "authority_head": current, "upstream_heads": expected}
        if current == wanted:
            journal(ctx, "sync", "complete", {"recovered": True, "observed": observed}, row["id"])
        elif current == details.get("old") and wanted == expected[branch]:
            if branch in retry:
                raise unresolved_failure("sync", row, details, {**observed, "another_retry_intent": retry[branch]})
            retry[branch] = row["id"]
        else:
            raise unresolved_failure("sync", row, details, observed)
    return retry


def recover_publish(ctx, authority, policy, release_head, staging_head, held, *, _service_fence=None, result=None):
    release, staging = branches(policy)
    observed = {release: release_head, staging: staging_head}
    retry_id = None
    recovered = False
    for row, details in pending_journals(ctx, "publish", authority):
        commit = details.get("commit")
        expected_raw = details.get("expected")
        expected = expected_raw if type(expected_raw) is dict else details.get("expected_pre")
        with_staging = details.get("publish_staging")
        post = {release: commit, staging: commit if with_staging else (expected or {}).get(staging)}
        actual = observed
        facts = {"upstream_heads": actual, "expected_pre": expected, "expected_post": post, "authority_release": held}
        if held != commit:
            raise unresolved_failure("publish", row, details, facts)
        if actual == post:
            if result is not None:
                result.update({
                    "journal_id": row["id"], "publication_state": "published",
                    "published": True, "upstream_heads": dict(actual),
                })
            if with_staging:
                auth_staging = gitops.resolve(authority, f"refs/heads/{staging}")
                before = (details.get("authority_before") or {}).get(staging, (expected or {}).get(staging))
                if auth_staging == before:
                    _service_fence_check(_service_fence, authority, policy, result=result)
                    try:
                        move(authority, f"refs/heads/{staging}", commit, auth_staging, "starlings: recover completed publish")
                    except Failure as exc:
                        if exc.data is None and result is not None:
                            exc.data = result
                        raise
                    _service_local_write_succeeded(_service_fence, staging, auth_staging, commit)
                    if result is not None:
                        result.setdefault("authority_heads", {})[staging] = gitops.ref_value(authority, f"refs/heads/{staging}")
                        result.setdefault("updated", []).append({"branch": staging, "old": auth_staging, "new": commit})
                elif auth_staging != commit:
                    raise unresolved_failure("publish", row, details, {**facts, "authority_staging": auth_staging, "authority_staging_before": before})
            for branch, sha in actual.items():
                current = gitops.ref_value(authority, f"refs/upstream/{branch}")
                if current != sha:
                    gitops.update_ref(authority, f"refs/upstream/{branch}", sha, current or gitops.zero(authority), "starlings: recover completed publish")
            journal(ctx, "publish", "complete", {"recovered": True, "observed_heads": actual}, row["id"])
            recovered = True
        elif actual == expected:
            if retry_id is not None:
                raise unresolved_failure("publish", row, details, {**facts, "another_retry_intent": retry_id})
            retry_id = row["id"]
        else:
            raise unresolved_failure("publish", row, details, facts)
    return retry_id, recovered


def recover_discard(ctx, authority, policy, upstream_heads):
    release, staging = branches(policy)
    expected = {release: upstream_heads[0], staging: upstream_heads[1]}
    retry = {}
    for row, details in pending_journals(ctx, "discard", authority):
        branch, commit = details.get("branch"), details.get("commit")
        if branch not in expected or details.get("expected_upstream_heads", expected) != expected:
            raise unresolved_failure("discard", row, details, {"upstream_heads": expected})
        ref, kept = f"refs/heads/{branch}", details.get("kept_at")
        current, retained = gitops.resolve(authority, ref), gitops.ref_value(authority, kept)
        observed = {"branch": branch, "authority_head": current, "kept_head": retained, "upstream_heads": expected}
        if current == expected[branch] and retained == commit:
            journal(ctx, "discard", "complete", {"recovered": True, "observed": observed}, row["id"])
        elif current == commit and (retained is None or retained == commit):
            if branch in retry:
                raise unresolved_failure("discard", row, details, {**observed, "another_retry_intent": retry[branch]})
            retry[branch] = row["id"]
        else:
            raise unresolved_failure("discard", row, details, observed)
    return retry


def _trunk_sync(ctx, authority, policy, initial_trust_digest, result, owner, seconds,
                *, _release_permit=None, _service_fence=None):
    """Synchronize the one managed target, accepting only recorded release edges."""
    topology = managed_topology(policy)
    target = topology.target
    ref = f"refs/heads/{target}"
    lease_context = (
        target_leases(ctx, authority, policy, owner, seconds, result)
        if _release_permit is None
        else target_leases(ctx, authority, policy, owner, seconds, result, release_permit=_release_permit)
    )
    with lease_context as still_held:
        ensure_policy_current(ctx, authority, policy, initial_trust_digest)
        try:
            provenance.assert_unparked(ctx.store, str(authority), ref)
        except provenance.ProvenanceError as exc:
            raise Failure("blocked", exc.code, str(exc), {"target": ref}) from exc

        remote_heads = heads(authority, policy)
        remote = remote_heads[target]
        _service_fence_check(_service_fence, authority, policy, remote_heads, result)
        fetch(authority, policy, remote_heads)
        still_held()

        local = gitops.ref_value(authority, ref)
        result.update(view(policy, authority, remote_heads, None))
        result["authority_heads"] = {target: local}
        result["target_head"] = {"local": local, "upstream": remote}
        sync_intents, sync_history, completed_sync_history = _trunk_sync_journal_rows(ctx, authority, ref)
        # Keep pending provider operations inspectable without letting normal
        # sync recovery reinterpret them as a completed landing.
        if local is not None and _trunk_local_phase_pending(ctx, authority, ref, local):
            result.update({"state": "promotion-in-flight", "updated": [], "in_flight": local, "provider_observed": remote})
            return "ok", result

        baseline = _trunk_sync_check_baseline(
            ctx, authority, ref, local, remote, sync_history,
            allow_bootstrap=result.get("first_use") is True,
        )
        _trunk_sync_reconcile_journal(
            ctx, authority, ref, local, remote, baseline, completed_sync_history,
            sync_intents, still_held,
        )

        from . import promotion
        lease = still_held.leases[ref]
        actions = promotion.reconcile_target(ctx, lease, str(authority), ref)
        if actions:
            result["promotion_recovery"] = actions
        promotion.ensure_unparked(ctx.store.connection, str(authority), ref)

        local = gitops.ref_value(authority, ref)
        result.update(view(policy, authority, remote_heads, None))
        result["authority_heads"] = {target: local}
        result["target_head"] = {"local": local, "upstream": remote}

        if local is None:
            old = None
        else:
            old = local

        if local == remote:
            result.update({"state": "synced", "updated": [], "in_flight": None})
            return "ok", result

        if local is not None and remote != local:
            if gitops.is_ancestor(authority, remote, local):
                raise Failure("blocked", "trunk-local-ahead", "the authority trunk is ahead of the provider without a completed provider landing; sync will not rewrite the protected target", result)
            if not gitops.is_ancestor(authority, local, remote):
                raise Failure("blocked", "trunk-history-diverged", "the authority and provider trunk histories diverged; sync will not rewrite the protected target", result)
            try:
                _verify_trunk_edge_chain(ctx, authority, ref, local, remote)
            except (ValueError, provenance.ProvenanceError, KeyError, TypeError) as exc:
                raise Failure("blocked", "trunk-provenance-unexplained", "provider trunk movement is not a recorded landed release edge; the protected target was not changed", result) from exc

        still_held()
        journal_id = journal(ctx, "sync", "intent", {
            "authority": str(authority), "topology": "trunk-only", "targetRef": ref,
            "old": old, "new": remote, "expected_upstream_heads": {target: remote},
        })
        if _service_fence is not None:
            result.setdefault("journal_ids", []).append(journal_id)
        ctx.hook("mirror-before-write", {"operation": "sync", "authority": str(authority), "branch": target, "old": old, "new": remote, "journal_id": journal_id})
        _service_fence_check(_service_fence, authority, policy, remote_heads, result)
        move(authority, ref, remote, old, "starlings: sync managed trunk from upstream")
        _service_local_write_succeeded(_service_fence, target, old, remote)
        result["authority_heads"] = {target: gitops.ref_value(authority, ref)}
        result["updated"] = [{"target": target, "old": old, "new": remote}]
        ctx.hook("mirror-after-write", {"operation": "sync", "authority": str(authority), "branch": target, "old": old, "new": remote, "journal_id": journal_id})
        journal(ctx, "sync", "complete", {
            "authority": str(authority), "topology": "trunk-only", "targetRef": ref,
            "old": old, "new": remote,
        }, journal_id)
        result.update({"state": "synced", "in_flight": None})
    return "ok", result


def _trunk_sync_journal_rows(ctx, authority, ref):
    """Audit and validate this target's sync journal rows before any fast path."""
    branch = ref.removeprefix("refs/heads/")
    rows = ctx.store.connection.execute(
        "SELECT * FROM authority_journal WHERE operation='sync' ORDER BY created, id",
    ).fetchall()

    def unique_keys(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate journal detail key")
            result[key] = value
        return result

    relevant = []
    for row in rows:
        try:
            if type(row["details"]) is not str or len(row["details"]) > 64 * 1024:
                raise ValueError("journal details exceed the supported bound")
            details = json.loads(row["details"], object_pairs_hook=unique_keys)
        except (ValueError, TypeError) as exc:
            raise Failure("blocked", "sync-journal-corrupt", "a sync journal row is malformed; managed trunk sync is parked for reconciliation") from exc
        if type(details) is not dict:
            raise Failure("blocked", "sync-journal-corrupt", "a sync journal row has an unknown shape; managed trunk sync is parked for reconciliation")
        recorded_authority = details.get("authority")
        if (type(recorded_authority) is not str or not Path(recorded_authority).is_absolute()
                or str(Path(recorded_authority)) != recorded_authority):
            raise Failure("blocked", "sync-journal-corrupt", "a sync journal row has no classifiable authority; managed trunk sync is parked for reconciliation")
        if recorded_authority != str(authority):
            continue

        recorded_ref = details.get("targetRef")
        if recorded_ref is None:
            # Legacy rows identify their physical ref with `branch`. Treat a
            # same-name row as relevant and corrupt; a different valid legacy
            # branch proves it belongs to another ref.
            recorded_branch = details.get("branch")
            if recorded_branch == branch or details.get("topology") == "trunk-only":
                raise Failure("blocked", "sync-journal-corrupt", "a sync journal for this authority lacks its canonical target ref")
            if type(recorded_branch) is str and valid_branch_name(recorded_branch):
                continue
            raise Failure("blocked", "sync-journal-corrupt", "a sync journal for this authority has no classifiable target ref")
        if (type(recorded_ref) is not str or not recorded_ref.startswith("refs/heads/")):
            raise Failure("blocked", "sync-journal-corrupt", "a sync journal for this authority has a malformed target ref")
        recorded_branch = recorded_ref.removeprefix("refs/heads/")
        if (not valid_branch_name(recorded_branch)
                or recorded_ref != "refs/heads/" + recorded_branch):
            raise Failure("blocked", "sync-journal-corrupt", "a sync journal for this authority has a malformed target ref")
        if recorded_ref != ref:
            continue

        expected_fields = {
            "authority", "topology", "targetRef", "old", "new", "expected_upstream_heads",
            "operationId", "correlationId", "recovered", "observed",
        }
        oid = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
        old, new = details.get("old"), details.get("new")
        if (set(details) - expected_fields
                or details.get("topology") != "trunk-only"
                or (old is not None and (type(old) is not str or not oid.fullmatch(old)))
                or type(new) is not str or not oid.fullmatch(new)
                or old == new
                or details.get("expected_upstream_heads") != {branch: new}
                or ("operationId" in details and type(details["operationId"]) is not str)
                or ("correlationId" in details and type(details["correlationId"]) is not str)
                or ("observed" in details and details["observed"] != {"authority": new, "upstream": new})):
            raise Failure("blocked", "sync-journal-corrupt", "a sync journal for this authority and trunk target has malformed frozen inputs", {"journal_id": row["id"]})
        if row["state"] not in ("intent", "ambiguous", "complete"):
            raise Failure("blocked", "sync-journal-unknown", "a sync journal for this authority and trunk target has an unsupported state", {"journal_id": row["id"], "state": row["state"]})
        if row["state"] == "complete" and "recovered" in details and details["recovered"] is not True:
            raise Failure("blocked", "sync-journal-corrupt", "a completed sync journal has invalid recovery evidence", {"journal_id": row["id"]})
        relevant.append((row, details))

    pending = [(row, details) for row, details in relevant if row["state"] in ("intent", "ambiguous")]
    if len(pending) > 1:
        raise Failure("blocked", "sync-intent-ambiguous", "multiple unresolved sync intents bind this trunk target; reconciliation is required", {"journal_ids": [row["id"] for row, _ in pending]})
    return pending, bool(relevant), any(row["state"] == "complete" for row, _ in relevant)


def _trunk_sync_check_baseline(ctx, authority, ref, local, remote, sync_history, *, allow_bootstrap):
    """Require enrolled trunk history even when local and provider heads agree."""
    try:
        baseline = provenance.get_active_baseline(ctx.store, str(authority), ref)
    except (ValueError, KeyError, TypeError) as exc:
        raise Failure("blocked", "trunk-baseline-corrupt", "the enrolled trunk baseline is malformed; sync is parked") from exc
    if baseline is None:
        durable_history = _trunk_has_durable_history(ctx, authority, ref)
        if local is None and (sync_history or durable_history or not allow_bootstrap):
            raise Failure("blocked", "trunk-rebootstrap", "the managed trunk target is absent outside its approved empty-authority bootstrap; sync will not adopt provider history")
        if local is not None and not (sync_history or durable_history):
            raise Failure("blocked", "trunk-baseline-unconfigured", "an existing managed trunk target has no enrolled baseline or prior sync record; sync cannot silently adopt its history")
        return None
    if local is None:
        raise Failure("blocked", "trunk-baseline-missing", "the enrolled trunk target is missing locally; sync will not silently rebootstrap from the provider")
    try:
        history = provenance.verify_release_history(
            ctx, authority, str(authority), ref, remote, required=True,
        )
    except (ValueError, provenance.ProvenanceError, KeyError, TypeError) as exc:
        raise Failure("blocked", getattr(exc, "code", "trunk-provenance-unexplained"), "the provider trunk does not have a verified history from its enrolled baseline; the protected target was not changed") from exc
    if history.get("status") != "verified":
        raise Failure("blocked", "trunk-provenance-unexplained", "the provider trunk history is not verified from its enrolled baseline; the protected target was not changed")
    return baseline


def _trunk_has_durable_history(ctx, authority, ref):
    """Check target-scoped candidate, window, promotion and provider evidence."""
    c = ctx.store.connection
    branch = ref.removeprefix("refs/heads/")
    queries = (
        ("SELECT 1 FROM promotions WHERE authority=? AND target=? LIMIT 1", (str(authority), ref)),
        ("SELECT 1 FROM release_windows WHERE authority=? AND target=? LIMIT 1", (str(authority), ref)),
        ("SELECT 1 FROM trunk_candidate_inputs WHERE authority=? AND target=? LIMIT 1", (str(authority), ref)),
    )
    for query, values in queries:
        rows = c.execute(query, values).fetchall()
        if not rows:
            continue
        return True
    for row in c.execute("SELECT details FROM authority_journal WHERE operation='trunk-provider'"):
        try:
            details = json.loads(row["details"])
        except (ValueError, TypeError) as exc:
            raise Failure("blocked", "provider-journal-corrupt", "a trunk provider journal row is malformed; rebootstrap is refused") from exc
        if type(details) is not dict:
            raise Failure("blocked", "provider-journal-corrupt", "a trunk provider journal row has an unknown shape; rebootstrap is refused")
        recorded_authority = details.get("authority")
        if (type(recorded_authority) is not str or not Path(recorded_authority).is_absolute()
                or str(Path(recorded_authority)) != recorded_authority):
            raise Failure("blocked", "provider-journal-corrupt", "a trunk provider journal row has no classifiable authority; rebootstrap is refused")
        if recorded_authority != str(authority):
            continue
        if details.get("authority") == str(authority) and details.get("targetRef") == ref:
            return True
    # A legacy sync row that used branch-only addressing is also durable
    # evidence if its physical branch matches the managed target.
    for row in c.execute("SELECT details FROM authority_journal WHERE operation='sync'"):
        try:
            details = json.loads(row["details"])
        except (ValueError, TypeError) as exc:
            raise Failure("blocked", "sync-journal-corrupt", "a sync journal row is malformed; rebootstrap is refused") from exc
        if type(details) is not dict:
            raise Failure("blocked", "sync-journal-corrupt", "a sync journal row has an unknown shape; rebootstrap is refused")
        if details.get("authority") == str(authority) and (
                details.get("targetRef") == ref or details.get("branch") == branch):
            return True
    return False


def _trunk_sync_reconcile_journal(ctx, authority, ref, local, remote, baseline,
                                  completed_history, pending, still_held):
    """Complete only a history-verified exact postcondition; otherwise park it."""
    if not pending:
        return
    row, details = pending[0]
    if row["state"] != "intent":
        raise Failure("blocked", "sync-intent-ambiguous", "an ambiguous trunk sync intent remains unresolved; inspect it before retrying", {"journal_id": row["id"]})
    old, new = details["old"], details["new"]
    if local != new or remote != new:
        raise Failure("blocked", "sync-intent-pending", "the trunk sync intent does not have an exact confirmed postcondition; no retry or new write was attempted", {"journal_id": row["id"], "authority_head": local, "provider_head": remote})
    if old is None:
        if baseline is not None or completed_history:
            raise Failure("blocked", "sync-intent-pending", "a bootstrap sync intent conflicts with prior trunk history; manual reconciliation is required", {"journal_id": row["id"]})
    else:
        try:
            _verify_trunk_edge_chain(ctx, authority, ref, old, new)
        except (ValueError, provenance.ProvenanceError, KeyError, TypeError) as exc:
            raise Failure("blocked", "sync-intent-pending", "the exact sync postcondition lacks a verified landed edge from its frozen old head", {"journal_id": row["id"]}) from exc
    still_held()
    observed = {"authority": local, "upstream": remote}
    journal(ctx, "sync", "complete", {
        "authority": str(authority), "topology": "trunk-only", "targetRef": ref,
        "old": old, "new": new, "recovered": True, "observed": observed,
    }, row["id"])


def _trunk_local_phase_pending(ctx, authority, ref, local_head):
    """Whether local head is exactly the local phase of an unresolved operation."""
    rows = ctx.store.connection.execute(
        "SELECT state, details FROM authority_journal WHERE operation = ? ORDER BY created, id",
        (_TRUNK_PROVIDER_OPERATION,),
    ).fetchall()

    def unique_keys(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate provider journal detail key")
            result[key] = value
        return result

    for row in rows:
        try:
            if type(row["details"]) is not str or len(row["details"]) > 64 * 1024:
                raise ValueError("provider journal details exceed the supported bound")
            details = json.loads(row["details"], object_pairs_hook=unique_keys)
        except (ValueError, TypeError):
            raise Failure("blocked", "provider-journal-corrupt", "a trunk provider journal row is malformed; sync is parked for reconciliation")
        if type(details) is not dict:
            raise Failure("blocked", "provider-journal-corrupt", "a trunk provider journal row has an unknown shape; sync is parked for reconciliation")
        recorded_authority = details.get("authority")
        if (type(recorded_authority) is not str or not Path(recorded_authority).is_absolute()
                or str(Path(recorded_authority)) != recorded_authority):
            raise Failure("blocked", "provider-journal-corrupt", "a trunk provider journal row has no classifiable authority; sync is parked for reconciliation")
        if recorded_authority != str(authority):
            continue
        recorded_ref = details.get("targetRef")
        if type(recorded_ref) is not str or not recorded_ref.startswith("refs/heads/"):
            raise Failure("blocked", "provider-journal-corrupt", "a trunk provider journal row for this authority has no classifiable target; sync is parked for reconciliation")
        recorded_branch = recorded_ref.removeprefix("refs/heads/")
        if not valid_branch_name(recorded_branch) or recorded_ref != f"refs/heads/{recorded_branch}":
            raise Failure("blocked", "provider-journal-corrupt", "a trunk provider journal row for this authority has a malformed target; sync is parked for reconciliation")
        if recorded_ref != ref:
            continue
        if row["state"] not in ("intent", "ambiguous"):
            if row["state"] == "complete":
                if not _trunk_provider_validate_journal_detail(details, authority, ref):
                    raise Failure("blocked", "provider-journal-corrupt", "a completed trunk provider journal row has malformed frozen evidence; sync is parked for reconciliation")
                continue
            raise Failure("blocked", "provider-journal-unknown", "a trunk provider journal row has an unsupported state; sync is parked for reconciliation")
        if not _trunk_provider_validate_journal_detail(details, authority, ref):
            raise Failure("blocked", "provider-journal-corrupt", "a trunk provider journal row has malformed frozen evidence; sync is parked for reconciliation")
        if details.get("candidate") == local_head and details.get("localPhase", {}).get("new") == local_head:
            return True
    return False


def _verify_trunk_edge_chain(ctx, authority, ref, previous, head):
    """Verify every successive first-parent landing edge across a provider refresh."""
    chain = []
    current = head
    seen = set()
    while current != previous:
        if current in seen:
            raise provenance.ProvenanceError("trunk history contains a first-parent cycle")
        seen.add(current)
        parents = gitops.parents_of(authority, current)
        if not parents:
            raise provenance.ProvenanceError("provider trunk does not descend from the local trunk by first parent")
        parent = parents[0]
        chain.append((parent, current))
        current = parent
    for old, commit in reversed(chain):
        verified_target, _ = provenance.verify_landed_release_edge(
            ctx, authority, str(authority), ref, old, commit,
        )
        if verified_target != ref:
            raise provenance.ProvenanceError("recorded landing names a different trunk target")


def sync(ctx, authority=None, owner=None, seconds=600, *, _release_permit=None, _service_fence=None):
    status, result = _sync_targets(ctx, authority, owner, seconds, _release_permit=_release_permit, _service_fence=_service_fence)
    lanes = _verify_managed_lanes(ctx, authority)
    if lanes is not None:
        result["lanes"] = lanes
    return status, result


def _verify_managed_lanes(ctx, authority):
    """After a sync, verify managed lane refs and branches when the trusted policy opts in to managed lanes."""
    path = (Path(authority) if authority is not None else ctx.root / "authority.git").resolve()
    trusted = current_trust(ctx.store.connection, str(path))
    if trusted is None or not lane_mode(trusted_policy(ctx, trusted["digest"])).managed:
        return None
    from . import managed_lanes
    try:
        return managed_lanes.verify_lanes(ctx, path)[1]
    except (Failure, gitops.GitError) as exc:
        # The targets have already moved and been journalled: a lane check
        # that cannot finish is reported, never turned into a failed sync.
        code = exc.code if isinstance(exc, Failure) else "git"
        return {"error": {"code": code, "message": redact(str(getattr(exc, "message", exc)))}, "verified": [], "parked": [], "deferred": []}


def _sync_targets(ctx, authority=None, owner=None, seconds=600, *, _release_permit=None, _service_fence=None):
    wanted = Path(authority) if authority is not None else ctx.root / "authority.git"
    result = {}
    identity = str(wanted.resolve())
    initial_trust = current_trust(ctx.store.connection, identity)
    initial_trust_digest = initial_trust["digest"] if initial_trust is not None else None
    policy = governing(ctx, wanted.resolve() if wanted.exists() else wanted, result=result)
    authority = location(ctx, authority, create=True)
    result["first_use"] = not gitops.git(authority, "for-each-ref", "--count=1", "refs/heads").stdout.strip()
    if managed_topology(policy) is not None:
        return _trunk_sync(ctx, authority, policy, initial_trust_digest, result, owner, seconds,
                           _release_permit=_release_permit, _service_fence=_service_fence)
    release, staging = branches(policy)
    lease_context = (
        target_leases(ctx, authority, policy, owner, seconds, result)
        if _release_permit is None
        else target_leases(ctx, authority, policy, owner, seconds, result, release_permit=_release_permit)
    )
    with lease_context as still_held:
        ensure_policy_current(ctx, authority, policy, initial_trust_digest)
        for branch in branches(policy):
            try:
                provenance.assert_unparked(ctx.store, str(authority), f"refs/heads/{branch}")
            except provenance.ProvenanceError as exc:
                raise Failure("blocked", exc.code, str(exc), {"target": f"refs/heads/{branch}", "park": provenance.active_park(ctx.store, str(authority), f"refs/heads/{branch}")}) from exc
        release_head, staging_head = heads(authority, policy)
        _service_fence_check(_service_fence, authority, policy, (release_head, staging_head))
        fetch(authority, policy, (release_head, staging_head))
        upstream_heads = {release: release_head, staging: staging_head}
        still_held()
        from . import promotion
        for branch in (release, staging):
            target_ref = f"refs/heads/{branch}"
            actions = promotion.reconcile_target(
                ctx, still_held.leases[target_ref], str(authority), target_ref,
            )
            if actions:
                result.setdefault("promotion_recovery", []).extend(actions)
            promotion.ensure_unparked(ctx.store.connection, str(authority), target_ref)
        retry_journals = recover_sync(ctx, authority, policy, (release_head, staging_head))
        ours_release = gitops.resolve(authority, f"refs/heads/{release}")
        ours_staging = gitops.resolve(authority, f"refs/heads/{staging}")
        authority_heads = {release: ours_release, staging: ours_staging}
        verify_enrolled_heads(ctx, authority, policy, authority_heads, upstream_heads, result)
        result.update(view(policy, authority, release_head, staging_head))
        ours_release, ours_staging = gitops.resolve(authority, f"refs/heads/{release}"), gitops.resolve(authority, f"refs/heads/{staging}")
        result["authority_heads"] = {release: ours_release, staging: ours_staging}
        if ahead(authority, ours_staging, staging_head):
            raise Failure("blocked", "staging-ahead", f"authority {staging} {ours_staging} is ahead of or apart from the upstream {staging} {staging_head}. A mirror authority never releases staging work the upstream does not have. Nothing was written. To follow the upstream again, set it aside with: starlings authority discard", result)
        if ahead(authority, ours_release, release_head):
            landed = landed_release(ctx, authority, policy, ours_release, release_head, staging_head)
            if landed is None:
                raise Failure("blocked", "release-ahead", f"authority {release} {ours_release} is ahead of or apart from the upstream {release} {release_head} and is not a recorded promotion of the current upstream heads with a valid passing receipt. Nothing was written. To follow the upstream again and release afresh, set it aside with: starlings authority discard", result)
            result.update({"state": "unpublished", "unpublished": {"commit": ours_release, "promotion_id": landed["id"], "plan_id": landed["plan_id"], "receipt_id": landed["receipt_id"], "proof_kind": landed["proof_kind"], "proof_id": landed["proof_id"]}, "updated": []})
            return "ok", result
        still_held()
        if _service_fence is not None:
            result["state"] = "syncing"
            result["updated"] = []
        updated = []
        for branch, ours, theirs in ((release, ours_release, release_head), (staging, ours_staging, staging_head)):
            if ours != theirs:
                journal_id = retry_journals.get(branch)
                journal_id = journal(ctx, "sync", "intent", {"authority": str(authority), "branch": branch, "old": ours, "new": theirs, "expected_upstream_heads": upstream_heads}, journal_id)
                if _service_fence is not None:
                    result.setdefault("journal_ids", []).append(journal_id)
                ctx.hook("mirror-before-write", {"operation": "sync", "authority": str(authority), "branch": branch, "old": ours, "new": theirs, "journal_id": journal_id})
                _service_fence_check(_service_fence, authority, policy, result=result)
                move(authority, f"refs/heads/{branch}", theirs, ours, "starlings: sync from upstream")
                _service_local_write_succeeded(_service_fence, branch, ours, theirs)
                updated.append({"branch": branch, "old": ours, "new": theirs})
                if _service_fence is not None:
                    result["authority_heads"][branch] = gitops.ref_value(authority, f"refs/heads/{branch}")
                    result["updated"] = list(updated)
                ctx.hook("mirror-after-write", {"operation": "sync", "authority": str(authority), "branch": branch, "old": ours, "new": theirs, "journal_id": journal_id})
                journal(ctx, "sync", "complete", {"authority": str(authority), "branch": branch, "old": ours, "new": theirs, "recovered": journal_id in retry_journals.values()}, journal_id)
        result.update({"state": "synced", "unpublished": None, "updated": updated, "authority_heads": {release: gitops.ref_value(authority, f"refs/heads/{release}"), staging: gitops.ref_value(authority, f"refs/heads/{staging}")}})
    return "ok", result


# Journal operation of a publication of single-lane landings on the integration (staging) branch.
LANDINGS = "publish-landings"


def _landing_candidate(ctx, authority, staging, commit, parent):
    """The staged candidate of a landing batch that made ``commit`` from ``parent`` on ``staging``, or None."""
    from .batches import managed_batch_kind

    c = ctx.store.connection
    for row in c.execute("SELECT c.id, c.batch FROM candidates c JOIN batches b ON b.name = c.batch "
                         "WHERE b.authority = ? AND b.staging = ? AND c.commit_sha = ? AND c.base = ? AND c.state = 'staged' ORDER BY c.created",
                         (str(authority), staging, commit, parent)).fetchall():
        if managed_batch_kind(c, c.execute("SELECT * FROM batches WHERE name = ?", (row["batch"],)).fetchone()) == "landing":
            return row
    return None


def landed_landing(ctx, authority, policy, commit, parent, head):
    """The landed staging promotion of a single-lane landing ``parent`` -> ``commit`` whose proof still holds, or None.

    The same proof checks as ``landed_release``. The recorded edge must
    verify as of its intent (``provenance.verify_landed_landing_edge``:
    promotion record, staged-candidate provenance, real parents and tree,
    plan and policy trusted at intent, approvals valid at intent, the
    weakening proof, and the approval authorization or the receipt evidence
    and signature). Then, now: a CI receipt must still be passing and either
    valid or stale only because the authority target has moved on to
    ``head``, with the plan's required approvals still live; an
    approval-only proof needs enough live independent approvals. In place of
    the release check that the target is still exactly that commit (landings
    stack), ``commit`` must lie on the first-parent path from ``parent`` to
    the authority ``head``, whose every other commit the caller verifies as
    a landing of the same publication.
    """
    staging = policy["staging"]
    target = f"refs/heads/{staging}"
    candidate = _landing_candidate(ctx, authority, staging, commit, parent)
    if candidate is None or commit not in _first_parent_chain(authority, parent, head):
        return None
    try:
        # The recorded evidence of this exact edge, as of the promotion intent
        # (the staging counterpart of the release edge check).
        verified = provenance.verify_landed_landing_edge(ctx, authority, str(authority), target, parent, commit)
    except (ValueError, KeyError, TypeError, provenance.ProvenanceError, gitops.GitError):
        return None
    if verified["candidate_id"] != candidate["id"]:
        return None
    c = ctx.store.connection
    rows = [verified]
    from .promotion import active_deployment_mode, gate_approvals, required_approvals
    for row in rows:
        plan_row = c.execute("SELECT * FROM plans WHERE id = ?", (row["plan_id"],)).fetchone()
        if plan_row is None:
            continue
        if row["proof_kind"] == "approval-authorization":
            plan_record = json.loads(plan_row["record"])
            authors = set(plan_record.get("authors", ()))
            live = c.execute(
                "SELECT by_identity FROM approvals WHERE plan_id=? AND candidate_id=? AND identity_kind='trusted-principal' AND revoked_at IS NULL AND expires_at>? ORDER BY granted_at,id",
                (row["plan_id"], row["candidate_id"], ctx.store.clock()),
            ).fetchall()
            if len({approval["by_identity"] for approval in live if approval["by_identity"] not in authors}) >= plan_record.get("required_approvals", 0):
                return row
            continue
        if row["proof_kind"] != "ci-receipt" or row["receipt_id"] is None or row["proof_id"] != row["receipt_id"]:
            continue
        from .verifier import verify_weakening_intent_proof
        try:
            verify_weakening_intent_proof(c, row)
        except Failure:
            continue
        status, checked = assess(ctx, row["receipt_id"])
        if checked.get("outcome") != "passed":
            continue
        if len(gate_approvals(c, plan_row, ctx.store.clock(), active_deployment_mode(ctx.store))) < required_approvals(plan_row):
            continue
        moved = [f"{target} in the authority is {head}, not the receipt base {parent}"]
        if (status == "valid" and head == parent) or (status == "stale" and checked["reasons"] == moved):
            return row
    return None


def _first_parent_chain(authority, parent, head):
    """The first-parent commits from ``parent`` (exclusive) to ``head``; empty unless ``parent`` is on that path."""
    commits = gitops.git(authority, "rev-list", "--first-parent", f"{parent}..{head}").stdout.split()
    if not commits or gitops.git(authority, "rev-parse", f"{commits[-1]}^1").stdout.strip() != parent:
        return []
    return commits


def staged_landing(ctx, authority, policy, commit, parent):
    """The ungated single-lane landing ``parent`` -> ``commit`` with recorded staged-candidate provenance, or None."""
    staging = policy["staging"]
    candidate = _landing_candidate(ctx, authority, staging, commit, parent)
    if candidate is None:
        return None
    found = ctx.store.connection.execute(
        "SELECT 1 FROM staged_candidate_provenance WHERE candidate_id = ? AND authority = ? AND target_ref = ? AND candidate_commit = ? AND base_head = ?",
        (candidate["id"], str(authority), f"refs/heads/{staging}", commit, parent)).fetchone()
    return candidate if found is not None else None


def _settle_landing_journals(ctx, authority, url, staging_ref, result):
    """Decide each interrupted landing publication from the exact upstream read-back."""
    settled = []
    for row, details in pending_journals(ctx, LANDINGS, authority):
        observed = remote_refs(authority, url, [staging_ref])[staging_ref]
        if observed == details["new"]:
            journal(ctx, LANDINGS, "complete", {"recovered": True, "observed": observed}, row["id"])
            settled.append({"journal_id": row["id"], "state": "complete"})
        elif observed == details["old"]:
            journal(ctx, LANDINGS, "failed", {"recovered": True, "observed": observed}, row["id"])
            settled.append({"journal_id": row["id"], "state": "failed"})
        else:
            journal(ctx, LANDINGS, "ambiguous", {"observed": observed}, row["id"])
            raise Failure("failed", "publish-unconfirmed", f"an interrupted publication of landings left the upstream {staging_ref} at {observed}, neither {details['old']} nor {details['new']}; inspect it before retrying", result)
    return settled


def _publish_landings(ctx, authority, policy, still_held, result, service_fence):
    """Publish the single-lane landings on a managed-lane mirror authority's integration branch upstream.

    Runs inside ``publish`` under every target lease when the authority's
    release branch has nothing to publish. Interrupted publications are
    settled first from the upstream read-back. Every first-parent commit the
    authority's staging branch adds over the upstream must be a single-lane
    landing: on a gated staging target (``policy.gate_required``) a landed
    staging promotion whose proof still checks out (``landed_landing``), on
    an ungated one a staged landing candidate with recorded provenance
    (``staged_landing``); anything else is refused and nothing is pushed.
    The push (``push_atomic``) is one atomic fast-forward of the staging
    branch with an exact-value lease on both upstream branches, journalled
    as intent before it is sent and decided by an exact read-back.
    """
    url = policy["authority"]["upstream"]
    release, staging = branches(policy)
    release_ref, staging_ref = f"refs/heads/{release}", f"refs/heads/{staging}"
    settled = _settle_landing_journals(ctx, authority, url, staging_ref, result)
    release_head, staging_head = heads(authority, policy)
    fetch(authority, policy, (release_head, staging_head))
    held = gitops.resolve(authority, release_ref)
    ours = gitops.resolve(authority, staging_ref)
    result.update(view(policy, authority, release_head, staging_head))
    result.update({"commit": ours, "recovered": settled})
    if not ahead(authority, ours, staging_head):
        _record_upstream(authority, {release: release_head, staging: staging_head})
        result.update({"published": False, "state": "up-to-date", "note": f"the upstream {staging} already contains the authority {staging} {ours}; nothing to publish"})
        return "ok", result
    if held != release_head:
        raise Failure("stale", "upstream-moved", f"the upstream {release} is {release_head}, not the authority {release} {held}; nothing was pushed", result)
    if not gitops.is_ancestor(authority, staging_head, ours):
        raise Failure("stale", "upstream-moved", f"authority {staging} {ours} is not a fast-forward of upstream {staging} {staging_head}; nothing was pushed", result)
    gated = gate_required(policy, "staging")
    commits = gitops.git(authority, "rev-list", "--first-parent", "--reverse", f"{staging_head}..{ours}").stdout.split()
    landings, refused = [], []
    parent = staging_head
    for commit in commits:
        if gated:
            row = landed_landing(ctx, authority, policy, commit, parent, ours)
            proof = None if row is None else {"commit": commit, "promotion_id": row["id"], "receipt_id": row["receipt_id"], "proof_kind": row["proof_kind"]}
        else:
            row = staged_landing(ctx, authority, policy, commit, parent)
            proof = None if row is None else {"commit": commit, "candidate_id": row["id"]}
        if proof is None:
            refused.append(commit)
        else:
            landings.append(proof)
        parent = commit
    result["landings"] = landings
    if refused:
        kind = "a landed staging promotion whose proof still checks out" if gated else "a recorded ungated single-lane landing"
        raise Failure("blocked", "unverified-landing", f"authority {staging} {ours} is ahead of the upstream with {', '.join(refused)}, which is not {kind}. Nothing was pushed.", {**result, "refused": refused})
    verify_enrolled_heads(ctx, authority, policy, {release: held, staging: ours}, {release: release_head, staging: staging_head}, result)
    still_held()
    _service_fence_check(service_fence, authority, policy, (release_head, staging_head), result=result)
    journal_id = journal(ctx, LANDINGS, "intent", {"authority": str(authority), "upstream": redact(url), "ref": staging_ref,
                                                   "old": staging_head, "new": ours, "release": release_head, "landings": landings})
    result["journal_id"] = journal_id
    if service_fence is not None:
        result["publication_state"] = "pending"
    ctx.hook("before-push", {"authority": str(authority), "commit": ours, "landings": landings})
    try:
        status, porcelain = push_atomic(authority, url, [(staging_ref, ours, staging_head), (release_ref, release_head, release_head)])
    except OSError as exc:
        journal(ctx, LANDINGS, "failed", {"spawn_error": str(exc)}, journal_id)
        raise Failure("failed", "publish-refused", f"could not start the Git push; nothing was sent: {exc}", result) from exc
    ctx.hook("after-push", {"authority": str(authority), "commit": ours, "landings": landings})
    try:
        observed = remote_refs(authority, url, [release_ref, staging_ref])
    except Failure as exc:
        journal(ctx, LANDINGS, "ambiguous", {"status": status, "confirmation_error": exc.message}, journal_id)
        raise Failure("failed", "publish-unconfirmed", f"the upstream could not be read back after publishing landings ({exc.message}); retry authority publish to reconcile", result) from exc
    result["push"] = {"status": status, "porcelain": porcelain}
    if observed == {release_ref: release_head, staging_ref: ours}:
        # The read-back is decisive, also when a lost acknowledgement made Git report failure.
        journal(ctx, LANDINGS, "complete", {"status": status, "porcelain": porcelain, "observed": observed}, journal_id)
    elif observed == {release_ref: release_head, staging_ref: staging_head}:
        journal(ctx, LANDINGS, "failed", {"status": status, "porcelain": porcelain, "observed": observed}, journal_id)
        raise Failure("stale", "publish-refused", f"the upstream refused the publication of {staging} {ours}; nothing was published", result)
    else:
        journal(ctx, LANDINGS, "ambiguous", {"status": status, "porcelain": porcelain, "observed": observed}, journal_id)
        if service_fence is not None:
            result["publication_state"] = "ambiguous"
        raise Failure("failed", "publish-unconfirmed", f"after publishing landings the upstream holds {observed}; the outcome is ambiguous. Inspect both branches before retrying", result)
    confirmed = {release: release_head, staging: ours}
    if service_fence is not None:
        service_fence.remote_write_confirmed({release: release_head, staging: staging_head}, confirmed)
        result["publication_state"] = "published"
        result["authority_heads"] = {release: held, staging: ours}
    _record_upstream(authority, confirmed)
    result.update({"published": True, "state": "published", "upstream_heads": confirmed})
    return "ok", result


def _record_upstream(authority, confirmed):
    for branch, sha in confirmed.items():
        current = gitops.ref_value(authority, f"refs/upstream/{branch}")
        if current != sha:
            gitops.update_ref(authority, f"refs/upstream/{branch}", sha, current or gitops.zero(authority), "starlings: published")


def publish(ctx, authority=None, owner=None, seconds=600, *, _release_permit=None, _service_fence=None):
    authority = location(ctx, authority)
    result = {"state": "publishing"} if _service_fence is not None else {}
    initial_trust = current_trust(ctx.store.connection, str(authority))
    initial_trust_digest = initial_trust["digest"] if initial_trust is not None else None
    policy = governing(ctx, authority, trusted_only=True, result=result)
    if managed_topology(policy) is not None:
        raise Failure("blocked", "unsupported", "standalone authority publish is unsupported for managed trunk; the release promotion owns the single provider landing phase")
    url, with_staging = policy["authority"]["upstream"], bool(policy["authority"].get("publish_staging", False))
    release, staging = branches(policy)
    lease_context = (
        target_leases(ctx, authority, policy, owner, seconds, result)
        if _release_permit is None
        else target_leases(ctx, authority, policy, owner, seconds, result, release_permit=_release_permit)
    )
    with lease_context as still_held:
        ensure_policy_current(ctx, authority, policy, initial_trust_digest, trusted_only=True)
        for branch in (release, staging):
            target_ref = f"refs/heads/{branch}"
            try:
                provenance.assert_unparked(ctx.store, str(authority), target_ref)
            except provenance.ProvenanceError as exc:
                raise Failure("blocked", exc.code, str(exc), {"target": target_ref}) from exc
        release_head, staging_head = heads(authority, policy)
        _service_fence_check(_service_fence, authority, policy, (release_head, staging_head))
        fetch(authority, policy, (release_head, staging_head))
        result.update(view(policy, authority, release_head, staging_head))
        held = gitops.resolve(authority, f"refs/heads/{release}")
        ours_staging = gitops.resolve(authority, f"refs/heads/{staging}")
        if _service_fence is not None:
            result["authority_heads"] = {release: held, staging: ours_staging}
        result["commit"] = held
        if held is None:
            raise Failure("blocked", "nothing-to-publish", f"the authority has no {release} branch; run starlings authority sync first", result)
        pending_effect = verify_enrolled_heads(
            ctx, authority, policy,
            {release: held, staging: ours_staging},
            {release: release_head, staging: staging_head}, result,
            allow_publish_recovery=True,
        )
        still_held()
        retry_journal, recovered = recover_publish(
            ctx, authority, policy, release_head, staging_head, held,
            _service_fence=_service_fence,
            result=result if _service_fence is not None else None,
        )
        if pending_effect:
            verify_enrolled_heads(
                ctx, authority, policy,
                {release: held, staging: gitops.resolve(authority, f"refs/heads/{staging}")},
                {release: release_head, staging: staging_head}, result,
            )
        if (lane_mode(policy).managed and held == release_head
                and (ahead(authority, gitops.resolve(authority, f"refs/heads/{staging}"), staging_head) or pending_journals(ctx, LANDINGS, authority))):
            # Nothing to release; the integration branch holds single-lane landings the upstream lacks.
            return _publish_landings(ctx, authority, policy, still_held, result, _service_fence)
        if held == release_head or (has_commit(authority, release_head) and gitops.is_ancestor(authority, held, release_head)):
            result.update({"published": False, "state": "up-to-date", "recovered": recovered, "note": f"the upstream {release} already contains the authority {release} {held}; nothing to publish"})
            return "ok", result
        landed = landed_release(ctx, authority, policy, held, release_head, staging_head)
        if landed is None:
            if has_commit(authority, held) and list(gitops.parents_of(authority, held)) != [release_head, staging_head]:
                raise Failure("stale", "upstream-moved", f"the upstream {release} or {staging} moved since authority {release} {held} was verified against them. Nothing was pushed; the authority holds the unpublished release. Set it aside and release the new heads: starlings authority discard", result)
            raise Failure("blocked", "unverified-release", f"authority {release} {held} is not a recorded promotion of the current upstream heads with a valid passing receipt. Nothing was pushed.", result)
        # The publish may advance release only from the exact observed upstream
        # release head. Check ancestry here, then use leases for both expected
        # upstream refs in push so even a rewind (which would otherwise make a
        # fast-forward possible) invalidates this attempt.
        if not gitops.is_ancestor(authority, release_head, held):
            raise Failure("stale", "upstream-moved", f"authority release {held} is not a fast-forward of upstream {release} {release_head}; nothing was pushed", result)
        result.update({"promotion_id": landed["id"], "plan_id": landed["plan_id"], "receipt_id": landed["receipt_id"]})
        refspecs = [f"{held}:refs/heads/{release}"] + ([f"{held}:refs/heads/{staging}"] if with_staging else [])
        result["refspecs"] = refspecs
        ctx.hook("before-push", {"authority": str(authority), "commit": held, "refspecs": refspecs})
        still_held()
        _service_fence_check(_service_fence, authority, policy, result=result)
        leases = [f"--force-with-lease=refs/heads/{release}:{release_head}", f"--force-with-lease=refs/heads/{staging}:{staging_head}"]
        authority_before = {release: gitops.resolve(authority, f"refs/heads/{release}"), staging: gitops.resolve(authority, f"refs/heads/{staging}")}
        staging_enrolled = result["provenance"][staging]["status"] == "verified"
        if with_staging and staging_enrolled and authority_before[staging] != staging_head:
            raise Failure(
                "blocked", "staging-ahead",
                f"authority {staging} is {authority_before[staging]}, but this publication requires staging parent {staging_head}; nothing was pushed",
                result,
            )
        journal_id = journal(ctx, "publish", "intent", {"authority": str(authority), "upstream": redact(url), "commit": held, "expected": {release: release_head, staging: staging_head}, "authority_before": authority_before, "refspecs": refspecs, "publish_staging": with_staging}, retry_journal)
        if _service_fence is not None:
            result["journal_id"] = journal_id
            result["publication_state"] = "pending"
        try:
            pushed = run(authority, "push", "--atomic", "--porcelain", *leases, "--", url, *refspecs)
        except OSError as exc:
            journal(ctx, "publish", "failed", {"authority": str(authority), "commit": held, "spawn_error": str(exc)}, journal_id)
            raise Failure("failed", "publish-refused", f"could not start the Git push; nothing was sent and the authority still holds the unpublished release {held}: {exc}", result) from exc

        def record_ambiguous_readback(observed):
            if _service_fence is not None:
                result["publication_state"] = "ambiguous"
                # The earlier map is the pre-push view. Surface only heads
                # actually read after this push attempt.
                if observed is None:
                    result.pop("upstream_heads", None)
                else:
                    result["upstream_heads"] = dict(zip((release, staging), observed))

        if pushed.returncode:
            detail = redact((pushed.stderr.strip() + "\n" + pushed.stdout.strip()).strip())
            try:
                now = heads(authority, policy)
            except Failure as exc:
                now = None
                read_error = exc.message
            else:
                read_error = None
            result["push"] = {"status": pushed.returncode, "detail": detail[-2000:]}
            expected = (held, held if with_staging else staging_head)
            if now == expected:
                # A lost acknowledgement can leave Git reporting failure after
                # the atomic transaction completed. The read-back is decisive.
                result["push"]["acknowledgement"] = "nonzero, but expected upstream heads are confirmed"
            elif now is None:
                journal(ctx, "publish", "ambiguous", {"authority": str(authority), "commit": held, "status": pushed.returncode, "detail": detail[-2000:], "confirmation_error": read_error}, journal_id)
                record_ambiguous_readback(now)
                raise Failure("failed", "publish-unconfirmed", f"the push reported failure and the upstream could not be read back ({read_error}); inspect both branches before retrying", result)
            elif now != (release_head, staging_head):
                journal(ctx, "publish", "ambiguous", {"authority": str(authority), "commit": held, "status": pushed.returncode, "detail": detail[-2000:], "observed_heads": list(now)}, journal_id)
                record_ambiguous_readback(now)
                raise Failure("failed", "publish-unconfirmed", f"the push reported failure and the upstream heads are now {now}; the publish outcome is ambiguous. Inspect both branches before retrying.\n{detail}", result)
            else:
                journal(ctx, "publish", "ambiguous", {"authority": str(authority), "commit": held, "status": pushed.returncode, "detail": detail[-2000:], "observed_heads": list(now), "observed_precondition": True}, journal_id)
                record_ambiguous_readback(now)
                raise Failure("failed", "publish-unconfirmed", f"the push reported failure and the upstream read-back matches the pre-push heads; this cannot rule out an intervening apply-and-revert. The authority still holds release {held}. Inspect both branches and the journal before explicitly retrying.\n{detail}", result)
        ctx.hook("after-push", {"authority": str(authority), "commit": held})
        try:
            confirmed = heads(authority, policy)
        except Failure as exc:
            journal(ctx, "publish", "ambiguous", {"authority": str(authority), "commit": held, "expected_post": [held, held if with_staging else staging_head], "confirmation_error": exc.message}, journal_id)
            record_ambiguous_readback(None)
            raise Failure("failed", "publish-unconfirmed", f"the push reported success, but the upstream heads could not be confirmed ({exc.message}); inspect both branches before retrying", result) from exc
        expected = (held, held if with_staging else staging_head)
        if confirmed != expected:
            result["confirmed"] = list(confirmed)
            journal(ctx, "publish", "ambiguous", {"authority": str(authority), "commit": held, "expected_post": list(expected), "confirmed": list(confirmed)}, journal_id)
            record_ambiguous_readback(confirmed)
            raise Failure("failed", "publish-unconfirmed", f"the push reported success but the upstream heads are {confirmed}, not {expected}", result)
        still_held()
        confirmed_remote = {release: confirmed[0], staging: confirmed[1]}
        if _service_fence is not None:
            _service_fence.remote_write_confirmed(
                {release: release_head, staging: staging_head}, confirmed_remote,
            )
        result.update({"published": True, "state": "published", "upstream_heads": confirmed_remote})
        if _service_fence is not None:
            result["publication_state"] = "published"
            result["authority_heads"] = {
                release: gitops.ref_value(authority, f"refs/heads/{release}"),
                staging: gitops.ref_value(authority, f"refs/heads/{staging}"),
            }
        _service_fence_check(_service_fence, authority, policy, result=result)
        if with_staging:
            ours_staging = gitops.resolve(authority, f"refs/heads/{staging}")
            if ours_staging != held:
                staging_before = authority_before[staging] if staging_enrolled else ours_staging
                try:
                    move(authority, f"refs/heads/{staging}", held, staging_before, "starlings: staging published with the release")
                except Failure as exc:
                    if exc.data is None:
                        exc.data = result
                    raise
                _service_local_write_succeeded(_service_fence, staging, staging_before, held)
                if _service_fence is not None:
                    result["authority_heads"][staging] = gitops.ref_value(authority, f"refs/heads/{staging}")
                    result.setdefault("updated", []).append({"branch": staging, "old": staging_before, "new": held})
        for branch, sha in zip((release, staging), confirmed):
            current = gitops.ref_value(authority, f"refs/upstream/{branch}")
            if current != sha:
                gitops.update_ref(authority, f"refs/upstream/{branch}", sha, current or gitops.zero(authority), "starlings: published")
        result.update({"published": True, "state": "published", "upstream_heads": confirmed_remote})
        if _service_fence is not None:
            result["publication_state"] = "published"
        journal(ctx, "publish", "complete", {"authority": str(authority), "commit": held, "upstream_heads": list(confirmed)}, journal_id)
    return "ok", result


def discard(ctx, authority=None, force=False, owner=None, seconds=600, *, _release_permit=None, _service_fence=None):
    authority = location(ctx, authority)
    result = {"state": "discarding", "discarded": []} if _service_fence is not None else {"discarded": []}
    initial_trust = current_trust(ctx.store.connection, str(authority))
    initial_trust_digest = initial_trust["digest"] if initial_trust is not None else None
    policy = governing(ctx, authority, result=result)
    if managed_topology(policy) is not None:
        raise Failure("blocked", "unsupported", "authority discard is unsupported for managed trunk; it cannot rewrite the protected target or invent a second ref")
    release, staging = branches(policy)
    lease_context = (
        target_leases(ctx, authority, policy, owner, seconds, result)
        if _release_permit is None
        else target_leases(ctx, authority, policy, owner, seconds, result, release_permit=_release_permit)
    )
    with lease_context as still_held:
        ensure_policy_current(ctx, authority, policy, initial_trust_digest)
        for branch in (release, staging):
            target_ref = f"refs/heads/{branch}"
            try:
                provenance.assert_unparked(ctx.store, str(authority), target_ref)
            except provenance.ProvenanceError as exc:
                raise Failure("blocked", exc.code, str(exc), {"target": target_ref}) from exc
        release_head, staging_head = heads(authority, policy)
        _service_fence_check(_service_fence, authority, policy, (release_head, staging_head))
        fetch(authority, policy, (release_head, staging_head))
        still_held()
        upstream_heads = {release: release_head, staging: staging_head}
        ours_heads = {
            release: gitops.resolve(authority, f"refs/heads/{release}"),
            staging: gitops.resolve(authority, f"refs/heads/{staging}"),
        }
        if _service_fence is not None:
            result["authority_heads"] = dict(ours_heads)
        verify_enrolled_heads(ctx, authority, policy, ours_heads, upstream_heads, result)
        retry_journals = recover_discard(ctx, authority, policy, (release_head, staging_head))
        result.update(view(policy, authority, release_head, staging_head))
        held = gitops.resolve(authority, f"refs/heads/{release}")
        if ahead(authority, held, release_head) and not force:
            landed = landed_release(ctx, authority, policy, held, release_head, staging_head)
            if landed is not None:
                result.update({"commit": held, "promotion_id": landed["id"], "receipt_id": landed["receipt_id"]})
                raise Failure("blocked", "publishable", f"authority {release} {held} is a valid, verified release of the current upstream {release} and {staging}. Nothing was discarded. Publish it with starlings authority publish; it is set aside without --force only after the upstream moves.", result)
        still_held()
        for branch, theirs in ((release, release_head), (staging, staging_head)):
            ref = f"refs/heads/{branch}"
            ours = gitops.resolve(authority, ref)
            if not ahead(authority, ours, theirs):
                continue
            kept = f"refs/discarded/{ours}"
            updates = [(ref, theirs, ours)]
            if gitops.ref_value(authority, kept) != ours:
                updates.insert(0, (kept, ours, gitops.zero(authority)))
            journal_id = journal(ctx, "discard", "intent", {"authority": str(authority), "branch": branch, "commit": ours, "kept_at": kept, "now": theirs, "expected_upstream_heads": upstream_heads}, retry_journals.get(branch))
            if _service_fence is not None:
                result.setdefault("journal_ids", []).append(journal_id)
            ctx.hook("mirror-before-write", {"operation": "discard", "authority": str(authority), "branch": branch, "old": ours, "new": theirs, "journal_id": journal_id})
            _service_fence_check(_service_fence, authority, policy, result=result)
            applied, detail = gitops.ref_transaction(authority, [], updates, "starlings: discard unpublished")
            if not applied:
                journal(ctx, "discard", "failed", {"authority": str(authority), "branch": branch, "detail": detail or "compare-and-swap failed"}, journal_id)
                raise Failure("stale", "stale", f"{ref} in the authority moved concurrently ({detail or 'compare-and-swap failed'}); nothing further was written", result)
            _service_local_write_succeeded(_service_fence, branch, ours, theirs)
            result["discarded"].append({"branch": branch, "commit": ours, "kept_at": kept, "now": theirs})
            if _service_fence is not None:
                result["authority_heads"][branch] = gitops.ref_value(authority, ref)
            ctx.hook("mirror-after-write", {"operation": "discard", "authority": str(authority), "branch": branch, "old": ours, "new": theirs, "journal_id": journal_id})
            journal(ctx, "discard", "complete", {"authority": str(authority), "branch": branch, "commit": ours, "kept_at": kept, "now": theirs}, journal_id)
        if _service_fence is not None:
            result["authority_heads"] = {release: gitops.resolve(authority, f"refs/heads/{release}"), staging: gitops.resolve(authority, f"refs/heads/{staging}")}
            result["state"] = "discarded" if result["discarded"] else "up-to-date"
    return "ok", result
