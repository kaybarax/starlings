import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import time

from . import audit, enforcement, gitops, provenance, release_windows, signer
from .adapters import host as adapters_host
from .batches import Failure, check_text, default_owner, finalize, invalid, landing_sources, load_batch, load_lane, record_candidate_provenance, refs
from .contracts import Approval, ApprovalAuthorization, ApprovalOnlyPromotion, Promotion, Receipt
from .store import LeaseHeld, LeaseLost
from .verifier import assess, consumed_approvals, current_trust, dead_approvals, stored_approval_plan, verify_weakening_intent_proof, weakening_intent_authorization

OPEN = ("intent", "ambiguous")


def target_resource(gate, b, target):
    if gate == "task":
        return f"lane:{b['name']}/{target.rsplit('/', 1)[1]}"
    return f"target:{b['authority']}:{target}"


def acquire(ctx, resource, owner, seconds, *, write_authority=None, release_permit=None):
    try:
        admission_check = None
        if write_authority is not None:
            def admission_check(connection):
                release_windows.require_write_admission(
                    ctx.store, str(write_authority), release_permit, connection=connection,
                )
        lease = ctx.store.acquire(resource, owner, seconds, admission_check=admission_check)
        if release_permit is not None:
            lease["_release_permit"] = release_permit
        return lease
    except LeaseHeld as exc:
        raise Failure("blocked", "lease-held", str(exc)) from exc
    except release_windows.WindowConflict as exc:
        active = release_windows.active_for_authority(ctx.store, str(write_authority))
        raise Failure("blocked", "release-window-active", str(exc), {
            "release_window_id": active["id"] if active else None,
            "state": active["state"] if active else None,
            "assurance": "starlings-command-serialized; external-writes-detection-only",
        }) from exc


def release(ctx, lease, result):
    try:
        ctx.store.release(lease)
        result["lease_released"] = True
    except LeaseLost:
        result["lease_released"] = False


def load_plan(c, plan_id):
    row = c.execute("SELECT * FROM plans WHERE id = ?", (plan_id,)).fetchone()
    if row is None:
        raise invalid(f"unknown plan {plan_id!r}")
    return row


def repository_for(b, gate):
    return str(Path(b["mirror"]) if gate == "task" else Path(b["authority"]))


def live_approvals(c, plan_id, now):
    return c.execute("SELECT * FROM approvals WHERE plan_id = ? AND revoked_at IS NULL AND expires_at > ? ORDER BY id", (plan_id, now)).fetchall()


def required_approvals(plan_row):
    return json.loads(plan_row["policy"])["gates"][plan_row["gate"]].get("approvals", 0)


def approval_view(row, now, repeated=None):
    result = {"approval_id": row["id"], "plan_id": row["plan_id"], "candidate_id": row["candidate_id"], "by": row["by_identity"], "review": row["review"], "granted_at": row["granted_at"], "expires_at": row["expires_at"], "revoked_at": row["revoked_at"], "live": row["revoked_at"] is None and row["expires_at"] > now, "approval": json.loads(row["record"])}
    if repeated is not None:
        result["repeated"] = repeated
    return result


def legacy_label_counts(deployment_mode, plan_row):
    """Whether a 0.2 ``approve --by`` label may count toward this plan's gate.

    Only cooperative mode restores 0.2 counting, and only for a CI-gate plan
    under a schema-1 policy outside a managed trunk. Such a label is a
    caller-supplied name recorded as ``identity_kind='legacy-label'`` and
    audited ``not_enforced_cooperative``; it is never identity proof. Enforced
    mode, approval-only plans and trunk plans require trusted principals.
    """
    if deployment_mode != "cooperative":
        return False
    try:
        record = json.loads(plan_row["record"])
        policy = json.loads(plan_row["policy"])
    except (KeyError, TypeError, ValueError):
        return False
    if type(record) is not dict or type(policy) is not dict:
        return False
    if record.get("kind") == "approval-plan" or policy.get("schema") != 1:
        return False
    return not _trunk_is_plan(plan_row)


def active_deployment_mode(store):
    """The service mode bound to the active audit operation, if any.

    Direct owner calls outside a service operation are the cooperative 0.2
    state-owner path. An enforced service always runs its owners inside an
    audit operation carrying its mode, so a store that has recorded any
    enforced operation never falls back to cooperative counting: outside an
    enforced audit context for this store, including inside a cooperative
    one, the call fails closed.
    """
    active = audit.current()
    mode = active[1].mode if active is not None and active[0] is store else None
    if mode == "enforced":
        return mode
    if audit.enforced_store(store):
        raise audit.enforced_context_required()
    return mode or "cooperative"


def gate_approvals(c, plan_row, now, deployment_mode):
    """Live approvals that count toward a CI gate's ``approvals`` threshold.

    Legacy labels count only where :func:`legacy_label_counts` allows them;
    otherwise only trusted-principal grants count. Each recorded name counts
    once, so a label equal to a principal ID cannot count twice.
    """
    labels = legacy_label_counts(deployment_mode, plan_row)
    counted, names = [], set()
    for row in live_approvals(c, plan_row["id"], now):
        if not labels and row["identity_kind"] != "trusted-principal":
            continue
        if row["by_identity"] in names:
            continue
        names.add(row["by_identity"])
        counted.append(row)
    return counted


def approve(ctx, plan_id, by, expires_in, review=None):
    check_text(by, "--by")
    if review is not None:
        check_text(review, "--review")
    if type(expires_in) is not int or not 60 <= expires_in <= 2592000:
        raise invalid("--expires-in: expected an integer number of seconds between 60 and 2592000")
    with ctx.store.transaction() as c:
        plan_row = load_plan(c, plan_id)
        if json.loads(plan_row["record"]).get("kind") == "approval-plan":
            raise Failure("blocked", "trusted-approval-required", "approval-only plans require an authenticated trusted-principal grant; legacy labels are not identity proof")
        now = ctx.store.clock()
        existing = c.execute("SELECT * FROM approvals WHERE plan_id = ? AND by_identity = ? AND identity_kind='legacy-label' AND revoked_at IS NULL AND expires_at > ?", (plan_id, by, now)).fetchone()
        if existing is not None:
            if existing["review"] != review:
                raise Failure("conflict", "approval-exists", f"{by!r} already holds live approval {existing['id']} for plan {plan_id} with review {existing['review']!r}; revoke it first")
            return "ok", {**approval_view(existing, now, True), "required": required_approvals(plan_row)}
        record = Approval(plan_id, plan_row["candidate_id"], by, review, now, now + expires_in)
        c.execute("INSERT OR IGNORE INTO approvals(id, plan_id, candidate_id, by_identity, review, granted_at, expires_at, revoked_at, record, identity_kind) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, 'legacy-label')", (record.id, plan_id, plan_row["candidate_id"], by, review, record.granted_at, record.expires_at, json.dumps(record.to_dict(), sort_keys=True)))
        row = c.execute("SELECT * FROM approvals WHERE id = ?", (record.id,)).fetchone()
        return "ok", {**approval_view(row, now, False), "required": required_approvals(plan_row)}


def approve_principal(ctx, plan_id, principal_id, expires_in, review=None, owner=None, seconds=600,
                     *, _release_permit=None, _service_fence=None):
    """Record an authenticated approval grant.

    Approval-only plans retain their author-independence rule. Service callers
    may grant a configured CI gate after the public boundary has authenticated
    the principal and recorded an approval.create authority evaluation. A
    release permit additionally controls admission while a release window is
    active; it is not itself identity proof.
    """
    check_text(principal_id, "authenticated principal")
    if review is not None:
        check_text(review, "review")
    if type(expires_in) is not int or not 60 <= expires_in <= 2592000:
        raise invalid("expires-in: expected an integer from 60 to 2592000 seconds")
    plan_row = load_plan(ctx.store.connection, plan_id)
    plan_record = json.loads(plan_row["record"])
    b = load_batch(ctx.store.connection, plan_row["batch"])
    approval_only = plan_record.get("kind") == "approval-plan"
    active = audit.current()
    trusted_approval = (
        active is not None and active[0] is ctx.store
        and active[1].principal_id == principal_id
        and any(item.get("rule") == "approval.create" and item.get("result") in {
            "authorized_role", "authorized_policy", "not_enforced_cooperative",
        } for item in active[1].authority_evaluations)
    )
    composed_release = (
        _release_permit is not None and plan_row["gate"] == "release"
        and active is not None and active[1].method == "release.execute"
    )
    if not approval_only and not (composed_release or trusted_approval):
        raise Failure("blocked", "approval-only-required", "trusted-principal grants require an authenticated approval.create authority evaluation")
    borrowed = composed_release and _trunk_is_plan(plan_row)
    if borrowed:
        if not trusted_approval:
            raise Failure("blocked", "trusted-approval-required", "managed release approval requires its authenticated approval evaluation")
        lease = _trunk_borrow_target_lease(ctx, b["authority"], plan_row["target"], _release_permit)
    else:
        lease = acquire(
            ctx, target_resource(plan_row["gate"], b, plan_row["target"]),
            owner or ("approval:" + secrets.token_hex(12)), seconds,
            write_authority=b["authority"] if _release_permit is not None else None,
            release_permit=_release_permit,
        )
    result = {}
    try:
        with ctx.store.transaction() as c:
            ctx.store.check(c, lease)
            current_plan = load_plan(c, plan_id)
            if (current_plan["record"], current_plan["candidate"], current_plan["target"]) != (
                plan_row["record"], plan_row["candidate"], plan_row["target"],
            ):
                raise Failure("stale", "candidate-changed", "the approval plan or candidate changed before the grant was recorded")
            if borrowed:
                from . import trunk_candidates, verifier

                release_windows.require_write_admission(ctx.store, b["authority"], _release_permit, connection=c)
                model, candidate, _, _ = verifier.validate_stored_plan(current_plan, c)
                binding = trunk_candidates.validate_plan_binding(c, current_plan, model, candidate)
                if binding is None or binding["inputs"].window_id != _release_permit.window_id:
                    raise Failure("stale", "release-window", "managed release approval belongs to a different window")
            plan_record = json.loads(current_plan["record"])
            current_composed_release = (
                _release_permit is not None and current_plan["gate"] == "release"
                and active is not None and active[1].method == "release.execute"
            )
            if not approval_only and not (current_composed_release or trusted_approval):
                raise Failure("blocked", "approval-only-required", "trusted-principal grants require an authenticated approval.create authority evaluation")
            if approval_only and principal_id in plan_record.get("authors", []):
                raise Failure("blocked", "self-approval", "a candidate author cannot create an eligible approval for this approval-only plan")
            _check_service_fence(
                ctx, _service_fence, current_plan,
                json.loads(current_plan["candidate"]), current_plan["target"],
                lease=lease, result=result,
            )
            now = ctx.store.clock()
            required = plan_record["required_approvals"] if approval_only else required_approvals(current_plan)
            existing = c.execute(
                "SELECT * FROM approvals WHERE plan_id=? AND by_identity=? AND identity_kind='trusted-principal' AND revoked_at IS NULL AND expires_at>?",
                (plan_id, principal_id, now),
            ).fetchone()
            if existing is not None:
                if existing["review"] != review:
                    raise Failure("conflict", "approval-exists", "this principal already holds a live approval with a different review reference")
                result.update({**approval_view(existing, now, True), "required": required, "identity_kind": "trusted-principal"})
            else:
                record = Approval(plan_id, current_plan["candidate_id"], principal_id, review, now, now + expires_in)
                c.execute(
                    "INSERT OR IGNORE INTO approvals(id,plan_id,candidate_id,by_identity,review,granted_at,expires_at,revoked_at,record,identity_kind) VALUES (?,?,?,?,?,?,?,NULL,?,'trusted-principal')",
                    (record.id, plan_id, current_plan["candidate_id"], principal_id, review, now, now + expires_in, json.dumps(record.to_dict(), sort_keys=True)),
                )
                row = c.execute("SELECT * FROM approvals WHERE id=?", (record.id,)).fetchone()
                if row["identity_kind"] != "trusted-principal":
                    raise Failure("conflict", "approval-exists", "an approval with this content ID was previously recorded through the legacy label route")
                result.update({**approval_view(row, now, False), "required": required, "identity_kind": "trusted-principal"})
            ctx.store.check(c, lease)
    except (LeaseLost, release_windows.WindowConflict) as exc:
        raise Failure("stale", "lease-lost", str(exc)) from exc
    finally:
        if not borrowed:
            release(ctx, lease, result)
    return "ok", result


def revoke(ctx, approval_id, owner=None, seconds=600, *, expected_ref=None, expected_head=None):
    owner = owner or default_owner()
    c = ctx.store.connection
    row = c.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
    if row is None:
        raise invalid(f"unknown approval {approval_id!r}")
    if row["revoked_at"] is not None:
        return "ok", approval_view(row, ctx.store.clock(), True)
    plan_row = load_plan(c, row["plan_id"])
    b = load_batch(c, plan_row["batch"])
    lease = acquire(ctx, target_resource(plan_row["gate"], b, plan_row["target"]), owner, seconds)
    result = {}
    try:
        if expected_ref is not None:
            repository = repository_for(b, plan_row["gate"])
            if expected_ref != plan_row["target"] or gitops.resolve(Path(repository), expected_ref) != expected_head:
                raise Failure("stale", "stale-candidate", "the approval target moved before revocation; refresh the expected target and retry")
        with ctx.store.transaction() as tx:
            ctx.store.check(tx, lease)
            tx.execute("UPDATE approvals SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL", (ctx.store.clock(), approval_id))
            result.update(approval_view(tx.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone(), ctx.store.clock(), False))
    except LeaseLost as exc:
        raise Failure("stale", "lease-lost", str(exc)) from exc
    finally:
        release(ctx, lease, result)
    return "ok", result


def ensure_unparked(c, repository, target):
    rows = c.execute("SELECT id FROM promotions WHERE repository = ? AND target = ? AND state = 'ambiguous' ORDER BY created", (repository, target)).fetchall()
    if rows:
        ids = [row["id"] for row in rows]
        raise Failure("blocked", "ambiguous-landing", f"{target} has ambiguous promotion outcome(s) {', '.join(ids)}; resolve with starlings recover <batch> --resolve <promotion-id> --as landed|not-applied", {"promotions": ids, "target": target})


def guard_protected_history(ctx, repository, authority, target, gate, head, *, required=False):
    """Check an explicitly enrolled protected target; persist discrepancies before writes."""
    try:
        provenance.assert_unparked(ctx.store, authority, target)
        baseline = provenance.get_active_baseline(ctx.store, authority, target)
        if baseline is None:
            if required:
                raise provenance.ProvenanceError(
                    "provenance-not-configured", f"{target} has no explicitly selected provenance baseline",
                    observed_head=head,
                )
            return {"status": "unsupported", "reason": "baseline-not-configured"}
        verifier = provenance.verify_release_history if gate == "release" else provenance.verify_staged_history
        args = (ctx, repository, authority, target, head) if gate == "release" else (ctx.store, repository, authority, target, head)
        return verifier(*args, required=True, **({} if gate == "release" else {"ctx": ctx}))
    except provenance.ProvenanceError as exc:
        baseline = None
        try:
            baseline = provenance.get_active_baseline(ctx.store, authority, target)
        except (ValueError, TypeError):
            baseline = provenance.active_baseline_identity(ctx.store, authority, target)
        if provenance.active_park(ctx.store, authority, target) is None:
            provenance.park(
                ctx.store, authority, target,
                expected_head=baseline["record"]["baseline_head"] if baseline and "record" in baseline else None,
                observed_head=head, baseline=baseline, reason=exc.code,
            )
        raise Failure("blocked", exc.code, f"{target} is parked before a protected write: {exc}", {"target": target, "observed_head": head}) from exc
    except (ValueError, TypeError) as exc:
        baseline = None
        try:
            baseline = provenance.get_active_baseline(ctx.store, authority, target)
        except (ValueError, TypeError):
            baseline = provenance.active_baseline_identity(ctx.store, authority, target)
        provenance.park(
            ctx.store, authority, target,
            expected_head=baseline["record"]["baseline_head"] if baseline and "record" in baseline else None,
            observed_head=head, baseline=baseline, reason="active provenance state is corrupt",
        )
        raise Failure("blocked", "provenance-corrupt", f"{target} has corrupt provenance state and is parked before a protected write", {"target": target}) from exc


def landed_problems(repository, target, new, tree, parents):
    problems = []
    observed = gitops.resolve(Path(repository), target)
    if observed != new:
        problems.append(f"{target} is {observed}, not the promoted commit {new}")
        return observed, problems
    if gitops.tree_of(Path(repository), new) != tree:
        problems.append(f"landed tree of {new} does not match the candidate tree {tree}")
    if list(gitops.parents_of(Path(repository), new)) != list(parents):
        problems.append(f"landed parents of {new} do not match the candidate parents")
    return observed, problems


def _trunk_provider_journal_evidence(ctx, promotion_row):
    """Classify durable provider evidence without treating local history as completion."""
    rows = ctx.store.connection.execute(
        "SELECT * FROM authority_journal WHERE operation='trunk-provider' ORDER BY created,id",
    ).fetchall()
    match = None
    for journal_row in rows:
        try:
            details = json.loads(journal_row["details"])
        except (ValueError, TypeError):
            continue
        if type(details) is not dict:
            continue
        if details.get("authority") == promotion_row["authority"] and details.get("targetRef") == promotion_row["target"]:
            if details.get("candidate") == promotion_row["new"] and details.get("expectedProviderOld") == promotion_row["old"]:
                try:
                    frozen_proof = json.loads(bytes.fromhex(details.get("proofBytes", "")))
                except (ValueError, TypeError, UnicodeDecodeError):
                    return "ambiguous"
                if type(frozen_proof) is not dict:
                    return "ambiguous"
                if frozen_proof.get("promotionId") == promotion_row["id"]:
                    if match is not None:
                        return "ambiguous"
                    match = (journal_row, details)
    if match is None:
        return "pending"
    journal_row, details = match
    if journal_row["state"] == "ambiguous":
        return "ambiguous"
    if not (journal_row["state"] == "complete" and details.get("providerState") == "landed"
            and details.get("providerObserved") == promotion_row["new"]
            and details.get("providerReadback") == "exact-candidate"):
        return "pending"
    try:
        from . import trunk_candidates, trunk_proof, upstream, verifier

        proof = bytes.fromhex(details["proofBytes"])
        payload = trunk_proof.parse_landing_proof(proof)
        plan_row = load_plan(ctx.store.connection, promotion_row["plan_id"])
        candidate = json.loads(plan_row["candidate"])
        model, stored_candidate, _, _ = verifier.validate_stored_plan(plan_row, ctx.store.connection)
        binding = trunk_candidates.validate_plan_binding(ctx.store.connection, plan_row, model, stored_candidate)
        inputs, output = binding["inputs"], binding["output"]
        upstream_url = json.loads(plan_row["policy"])["authority"]["upstream"]
        provider_store = upstream.redact(upstream_url)
        expected = {
            "authority": promotion_row["authority"], "repository": promotion_row["repository"],
            "target": promotion_row["target"], "old": promotion_row["old"], "new": promotion_row["new"],
            "tree": promotion_row["tree"], "parents": json.loads(promotion_row["parents"]),
            "promotionId": promotion_row["id"], "planId": promotion_row["plan_id"],
            "candidateId": promotion_row["candidate_id"], "inputId": inputs.id,
            "inputDigest": inputs.id.split(":", 1)[1], "trunkCandidateId": output.id,
            "trunkCandidateDigest": output.id.split(":", 1)[1],
            "policyDigest": json.loads(plan_row["record"])["policy_digest"],
            "proofKind": promotion_row["proof_kind"], "proofId": promotion_row["proof_id"],
            "windowId": inputs.window_id, "operationId": details.get("operationId"),
        }
        if any(payload.get(key) != value for key, value in expected.items()):
            return "ambiguous"
        if (details.get("proofSha256") != hashlib.sha256(proof).hexdigest()
                or details.get("refspec") != f"{promotion_row['new']}:{promotion_row['target']}"
                or details.get("providerUrl") != provider_store
                or details.get("localPhase") != {
                    "store": promotion_row["authority"], "targetRef": promotion_row["target"],
                    "old": promotion_row["old"], "new": promotion_row["new"], "confirmed": True,
                }
                or details.get("providerPhase") != {
                    "store": provider_store, "targetRef": promotion_row["target"],
                    "old": promotion_row["old"], "candidate": promotion_row["new"],
                }):
            return "ambiguous"
        if candidate.get("commit") != promotion_row["new"]:
            return "ambiguous"
    except (KeyError, TypeError, ValueError):
        return "ambiguous"
    return "landed"


def complete(ctx, tx, row, observed, resolution=None):
    landed_at = ctx.store.clock()
    verify_weakening_intent_proof(tx, row)
    if row["proof_kind"] == "approval-authorization":
        record = ApprovalOnlyPromotion(
            row["plan_id"], row["proof_id"], tuple(json.loads(row["approvals"])), row["target"],
            row["old"], row["new"], row["tree"], tuple(json.loads(row["parents"])), landed_at,
        )
    elif row["proof_kind"] == "ci-receipt":
        record = Promotion(row["plan_id"], row["receipt_id"], tuple(json.loads(row["approvals"])), row["target"], row["old"], row["new"], row["tree"], tuple(json.loads(row["parents"])), landed_at)
    else:
        raise Failure("invalid", "invalid-promotion-proof", f"promotion {row['id']} has an unsupported proof kind")
    changed = tx.execute("UPDATE promotions SET state = 'landed', observed = ?, resolution = COALESCE(?, resolution), record_id = ?, record = ?, finished = ? WHERE id = ? AND state IN ('intent', 'ambiguous')", (observed, resolution, record.id, json.dumps(record.to_dict(), sort_keys=True), landed_at, row["id"])).rowcount
    if not changed:
        return None
    batch = row["batch"]
    if row["gate"] == "staging":
        candidate = tx.execute("SELECT lanes FROM candidates WHERE id = ?", (row["candidate_id"],)).fetchone()
        receipt = tx.execute("SELECT record FROM receipts WHERE id = ?", (row["receipt_id"],)).fetchone()
        evidence_refs = tuple(json.loads(receipt["record"]).get("evidence", ())) if receipt else ()
        record_candidate_provenance(ctx, row["candidate_id"], evidence_refs=evidence_refs, connection=tx)
        finalize(tx, batch, row["candidate_id"], json.loads(candidate["lanes"]), landed_at)
    elif row["gate"] == "task":
        candidate = tx.execute("SELECT * FROM task_candidates WHERE id = ?", (row["candidate_id"],)).fetchone()
        position = tx.execute("SELECT COALESCE(MAX(included_position), 0) + 1 FROM tasks WHERE batch = ? AND lane = ?", (batch, candidate["lane"])).fetchone()[0]
        tx.execute("UPDATE tasks SET state = 'included', reason = NULL, park_kind = NULL, included_commit = ?, included_position = ? WHERE batch = ? AND name = ?", (row["new"], position, batch, candidate["task"]))
        tx.execute("UPDATE lanes SET tip = ? WHERE batch = ? AND name = ?", (row["new"], batch, candidate["lane"]))
        tx.execute("UPDATE task_candidates SET state = 'included' WHERE id = ?", (row["candidate_id"],))
        if candidate["resolution"]:
            tx.execute("INSERT OR IGNORE INTO resolutions(batch, lane, task, head, review, lane_parent, ref) VALUES (?, ?, ?, ?, ?, ?, ?)", (batch, candidate["lane"], candidate["task"], *json.loads(candidate["resolution"])))
    return record


def _trunk_policy(policy):
    from . import topology

    managed = topology.managed_topology(policy)
    return managed if managed is not None and managed.topology == "trunk-only" else None


def _trunk_is_plan(plan_row):
    return plan_row["gate"] == "release" and _trunk_policy(json.loads(plan_row["policy"])) is not None


def _trunk_current_binding(ctx, plan_row, candidate, permit, *, require_publish=False):
    """Validate the immutable plan binding and live release fences for trunk landing."""
    from . import trunk_candidates, verifier

    if permit is None or getattr(permit, "store", None) is not ctx.store:
        raise Failure("blocked", "release-permit", "trunk landing requires the current composed release permit")
    continuation = isinstance(permit, release_windows._ProviderContinuationPermit)
    if continuation:
        try:
            release_windows.check_provider_continuation_permit(ctx.store, permit)
        except release_windows.WindowConflict as exc:
            raise Failure("stale", "provider-continuation-fence", str(exc)) from exc
    try:
        model, stored_candidate, policy, _ = verifier.validate_stored_plan(plan_row, ctx.store.connection)
        binding = trunk_candidates.validate_plan_binding(ctx.store.connection, plan_row, model, stored_candidate)
    except (KeyError, TypeError, ValueError) as exc:
        raise Failure("invalid", "invalid-trunk-binding", f"the stored trunk plan binding is invalid: {exc}") from exc
    if stored_candidate != candidate:
        raise Failure("invalid", "invalid-trunk-binding", "the plan candidate column differs from its stored trunk binding")
    inputs, output = binding["inputs"], binding["output"]
    if (inputs.authority, inputs.target, inputs.policy_digest, inputs.window_id) != (
        plan_row["authority"], plan_row["target"], json.loads(plan_row["record"])["policy_digest"], permit.window_id,
    ):
        raise Failure("stale", "trunk-binding-changed", "the immutable trunk input is not bound to this authority, target, policy, and release window")
    frozen = release_windows.frozen_inputs(ctx.store, permit.window_id)
    if frozen is None:
        raise Failure("stale", "release-inputs-missing", "trunk landing requires frozen release inputs")
    values = frozen["inputs"]
    encoded = json.dumps(values, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    if (hashlib.sha256(encoded.encode("utf-8")).hexdigest() != frozen["digest"]
            or values.get("plan", {}).get("id") != plan_row["id"]
            or values.get("plan", {}).get("record") != json.loads(plan_row["record"])
            or values.get("plan", {}).get("policy") != json.loads(plan_row["policy"])
            or values.get("candidate") != candidate
            or values.get("policy", {}).get("digest") != json.loads(plan_row["record"])["policy_digest"]):
        raise Failure("stale", "release-inputs-changed", "the frozen release inputs do not bind this exact trunk plan, candidate, and trusted policy")
    live_approval_records = []
    for row in ctx.store.connection.execute("SELECT * FROM approvals WHERE plan_id=? ORDER BY id", (plan_row["id"],)).fetchall():
        live_approval_records.append({
            "approval_id": row["id"], "candidate_id": row["candidate_id"], "by": row["by_identity"],
            "review": row["review"], "granted_at": row["granted_at"], "expires_at": row["expires_at"],
            "revoked_at": row["revoked_at"], "record": json.loads(row["record"]),
        })
    if values.get("approvals") != live_approval_records:
        raise Failure("stale", "release-inputs-changed", "the current trunk approval records differ from the frozen release inputs")
    if require_publish and values.get("mode") != "publish":
        raise Failure("blocked", "publish-mode-required", "mirror trunk promotion requires frozen release mode 'publish'")
    active = audit.current()
    context = active[1] if active is not None and active[0] is ctx.store else None
    if continuation:
        if (context is None or context is not permit.audit_context or context.method != "recovery.reconcile"
                or context.operation_id != permit.recovery_operation_id
                or permit.authority != plan_row["authority"]):
            raise Failure("blocked", "provider-continuation-fence", "trunk continuation requires its current recovery audit context")
        window = ctx.store.connection.execute(
            "SELECT * FROM release_windows WHERE id=?", (permit.window_id,),
        ).fetchone()
        if (window is None or window["state"] not in {"open", "parked", "ambiguous"}
                or window["version"] != permit.window_version or window["target"] != plan_row["target"]):
            raise Failure("stale", "release-window", "the exact original release window changed")
    elif (context is None or context is not permit.audit_context or context.method != "release.execute"
          or context.operation_id != permit.operation_id or permit.authority != plan_row["authority"]):
        raise Failure("blocked", "release-permit", "trunk landing requires its current release operation audit context")
    try:
        if continuation:
            release_windows.check_provider_continuation_permit(ctx.store, permit)
        with ctx.store.transaction() as tx:
            if not continuation:
                release_windows.require_write_admission(ctx.store, str(plan_row["authority"]), permit, connection=tx)
            else:
                ctx.store.check(tx, permit.lease)
            window = tx.execute("SELECT * FROM release_windows WHERE id=?", (permit.window_id,)).fetchone()
            expected_operation_id = permit.original_operation_id if continuation else permit.operation_id
            eligible_states = {"open", "parked", "ambiguous"} if continuation else {"open"}
            if (window is None or window["state"] not in eligible_states or window["version"] != permit.window_version
                    or window["target"] != plan_row["target"] or window["operation_id"] != expected_operation_id):
                raise Failure("stale", "release-window", "the bound release window is no longer open for this exact trunk target")
            tx.execute("SELECT 1")
    except release_windows.WindowConflict as exc:
        raise Failure("stale", "release-window", str(exc)) from exc
    return inputs, output, model, policy


def _trunk_proof_bytes(*, plan_row, candidate, inputs, output, promotion_id, operation_id, proof_kind, proof_id):
    from . import trunk_proof

    return trunk_proof.encode_landing_proof(
        authority=str(plan_row["authority"]), repository=str(Path(plan_row["authority"])),
        target=plan_row["target"], old=candidate["base"], new=candidate["commit"],
        tree=candidate["tree"], parents=tuple(candidate["parents"]), window_id=inputs.window_id,
        operation_id=operation_id, promotion_id=promotion_id, plan_id=plan_row["id"],
        candidate_id=candidate["id"], input_id=inputs.id, input_digest=inputs.id.split(":", 1)[1],
        trunk_candidate_id=output.id, trunk_candidate_digest=output.id.split(":", 1)[1],
        policy_digest=json.loads(plan_row["record"])["policy_digest"], proof_kind=proof_kind, proof_id=proof_id,
    )


def _trunk_borrow_target_lease(ctx, authority, target, permit):
    resource = f"target:{authority}:{target}"
    active = audit.current()
    context = active[1] if active is not None and active[0] is ctx.store else None
    if context is None or context is not permit.audit_context:
        raise Failure("blocked", "target-lease", "trunk landing requires the release operation's active audit context")
    row = ctx.store.connection.execute(
        "SELECT owner,token,expires FROM leases WHERE resource=?", (resource,),
    ).fetchone()
    lease = {"resource": resource, "owner": permit.operation_id, "token": None,
             "expires": None, "taken_over": False, "_release_permit": permit}
    if row is None or row["owner"] != permit.operation_id or row["expires"] <= ctx.store.clock():
        raise Failure("stale", "target-lease", "trunk landing requires the live exact target lease held by the release operation")
    lease["token"], lease["expires"] = row["token"], row["expires"]
    try:
        with ctx.store.transaction() as tx:
            ctx.store.check(tx, lease)
            release_windows.require_write_admission(ctx.store, authority, permit, connection=tx)
    except (LeaseLost, release_windows.WindowConflict) as exc:
        raise Failure("stale", "target-lease", str(exc)) from exc
    return lease


def _trunk_live_approval_rows(connection, plan_row, candidate, required, authors, now):
    rows = connection.execute(
        "SELECT * FROM approvals WHERE plan_id=? AND candidate_id=? AND identity_kind='trusted-principal' "
        "AND revoked_at IS NULL AND expires_at>? ORDER BY granted_at,id",
        (plan_row["id"], candidate["id"], now),
    ).fetchall()
    eligible, principals = [], set()
    for row in rows:
        if row["by_identity"] not in authors and row["by_identity"] not in principals:
            eligible.append(row)
            principals.add(row["by_identity"])
    if len(eligible) < required:
        raise Failure("blocked", "approval-required", f"the trunk release gate requires {required} live independent approval(s); {len(eligible)} found; nothing was written")
    return eligible[:required]


def _trunk_ci_approval_rows(connection, plan_row, required, now):
    # Trunk plans never count legacy labels: only trusted-principal grants.
    unique, identities = [], set()
    for row in live_approvals(connection, plan_row["id"], now):
        if (row["identity_kind"] == "trusted-principal" and row["candidate_id"] == plan_row["candidate_id"]
                and row["by_identity"] not in identities):
            unique.append(row)
            identities.add(row["by_identity"])
    if len(unique) < required:
        raise Failure("blocked", "approval-required", f"the trunk release gate requires {required} live independent approval(s); {len(unique)} found; nothing was written")
    return unique[:required]


def _trunk_owner_fence(ctx, plan_row, expected_candidate, permit, lease, expected_proof, promotion_id,
                       proof_kind, proof_id, service_fence=None, *, phase, **facts):
    from . import upstream

    if phase not in ("admission", "before-dispatch"):
        return False
    authority = str(plan_row["authority"])
    target = plan_row["target"]
    old, new = expected_candidate["base"], expected_candidate["commit"]
    try:
        with ctx.store.transaction() as tx:
            ctx.store.check(tx, lease)
            release_windows.require_write_admission(ctx.store, authority, permit, connection=tx)
        inputs, output, _, policy = _trunk_current_binding(ctx, plan_row, expected_candidate, permit, require_publish=True)
        expected = _trunk_proof_bytes(
            plan_row=plan_row, candidate=expected_candidate, inputs=inputs, output=output,
            promotion_id=promotion_id, operation_id=permit.operation_id,
            proof_kind=proof_kind, proof_id=proof_id,
        )
        current = current_trust(ctx.store.connection, authority)
        if (current is None or current["digest"] != inputs.policy_digest
                or facts.get("authority") != authority or facts.get("target_ref") != target
                or facts.get("old") != old or facts.get("candidate") != new
                or facts.get("operation_id") != permit.operation_id
                or facts.get("release_permit") is not permit or facts.get("target_lease") != lease
                or facts.get("proof") != expected or expected_proof != expected):
            return False
        provider_head = facts.get("provider_head")
        if provider_head not in (old, new) or (phase == "before-dispatch" and provider_head != old):
            return False
        observed, problems = landed_problems(authority, target, new, expected_candidate["tree"], expected_candidate["parents"])
        if observed != new or problems:
            return False
        intent = ctx.store.connection.execute("SELECT * FROM promotions WHERE id=?", (promotion_id,)).fetchone()
        if intent is None or (intent["state"], intent["plan_id"], intent["candidate_id"],
                              intent["authority"], intent["repository"], intent["target"],
                              intent["old"], intent["new"], intent["proof_kind"], intent["proof_id"]) != (
            "intent", plan_row["id"], expected_candidate["id"], authority, authority, target,
            old, new, proof_kind, proof_id,
        ):
            return False
        if service_fence is not None:
            service_fence(ctx, plan_row, expected_candidate, target, provider_phase=phase)
        with ctx.store.transaction() as tx:
            ctx.store.check(tx, lease)
            release_windows.require_write_admission(ctx.store, authority, permit, connection=tx)
            if tx.execute("SELECT * FROM promotions WHERE id=?", (promotion_id,)).fetchone() != intent:
                return False
            if phase == "admission":
                return True

            # The provider creates its intent after admission. Re-read the
            # committed row after the dispatch hook and the dynamic service fence.
            upstream._trunk_provider_check_journal_scope(ctx, Path(authority), target, permit.operation_id)
            journal = upstream._trunk_provider_find_operation(ctx, permit.operation_id)
            if journal is None:
                return False
            row, details = journal
            provider = upstream.redact(policy["authority"]["upstream"])
            return (
                row["state"] == "prepared" and intent["created"] <= row["created"] == row["updated"] <= ctx.store.clock()
                and details.get("dispatchVersion") == 1
                and details.get("dispatchState") == "prepared"
                and details == {
                    **upstream._trunk_provider_intent(authority, target, old, new, permit.operation_id, expected),
                    "dispatchVersion": 1, "dispatchState": "prepared",
                    "correlationId": permit.audit_context.correlation_id,
                    "providerUrl": provider,
                    "refspec": f"{new}:{target}",
                    "localPhase": {"store": authority, "targetRef": target, "old": old, "new": new, "confirmed": True},
                    "providerPhase": {"store": provider, "targetRef": target, "old": old, "candidate": new},
                }
            )
    except (Failure, LeaseLost, release_windows.WindowConflict, ValueError, TypeError):
        return False


def _record_trunk_noop(ctx, plan_row, candidate, inputs, output, model, policy,
                       permit, lease, receipt, mirror, result):
    from . import topology, upstream

    authority, target = inputs.authority, inputs.target
    base = candidate["base"]
    with ctx.store.transaction() as tx:
        ctx.store.check(tx, lease)
        release_windows.require_write_admission(ctx.store, authority, permit, connection=tx)
        current = current_trust(tx, authority)
        if current is None or current["digest"] != inputs.policy_digest:
            raise Failure("stale", "policy-changed", "the no-op trunk plan's policy is no longer trusted", result)
        if gitops.resolve(Path(authority), target) != base or gitops.resolve(mirror, target) != base:
            raise Failure("stale", "head-mismatch", "the trunk target moved from the frozen no-op base", result)
        if policy["authority"]["mode"] == "mirror":
            branch = topology.managed_topology(policy).target
            if upstream.heads(Path(authority), policy) != {branch: base}:
                raise Failure("stale", "head-mismatch", "the provider target moved from the frozen no-op base", result)
        if receipt is not None:
            proof_id = receipt["id"]
            status, checked = assess(ctx, proof_id)
            result["check"] = {key: checked.get(key) for key in ("status", "outcome", "reasons", "base", "policy_digest", "trusted_digest")}
            if status != "valid":
                raise Failure("invalid" if status == "invalid" else "failed" if status == "failed" else "stale",
                              f"{status}-receipt", "the no-op trunk receipt does not pass the current gate", result)
            now = ctx.store.clock()
            selected = _trunk_ci_approval_rows(tx, plan_row, required_approvals(plan_row), now)
            consumed = consumed_approvals(ctx, Receipt.from_dict(json.loads(receipt["record"])))
            if dead_approvals(tx, plan_row["id"], consumed, now):
                raise Failure("stale", "stale-receipt", "a consumed no-op approval is no longer live", result)
            approval_ids = {row["id"] for row in selected} | {item["id"] for item in consumed}
        else:
            now = ctx.store.clock()
            required = model.required_approvals
            selected = _trunk_live_approval_rows(tx, plan_row, candidate, required, set(model.authors), now)
            approval_ids = [row["id"] for row in selected]
            authorization = ApprovalAuthorization(
                plan_row["id"], candidate["id"], target, base, candidate["commit"], inputs.policy_digest,
                required, tuple((row["id"], row["by_identity"], row["review"]) for row in selected), now,
            )
            proof_id = authorization.id
            tx.execute(
                "INSERT INTO approval_authorizations(id,plan_id,candidate_id,target,base,commit_sha,policy_digest,required,approvals,intent_at,record,created) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (proof_id, plan_row["id"], candidate["id"], target, base, candidate["commit"], inputs.policy_digest,
                 required, json.dumps(approval_ids), now, json.dumps(authorization.to_dict(), sort_keys=True), now),
            )
            result["approvals"] = {"required": required, "eligible": approval_ids}
        ctx.store.check(tx, lease)
        release_windows.require_write_admission(ctx.store, authority, permit, connection=tx)
        proof = {
            "resourceRefs": [
                f"release-window:{permit.window_id}", f"batch:{plan_row['batch']}", plan_row["id"],
                candidate["id"], inputs.id, output.id, proof_id, *sorted(approval_ids),
            ],
            "outcome": "passed",
        }
        encoded = json.dumps(proof, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")
        evidence_id = "trunk-noop:v1:" + hashlib.sha256(encoded).hexdigest()
        audit.append(ctx.store, permit.audit_context, "check-evidence", connection=tx, evidenceId=evidence_id, **proof)
    ctx.hook("release-trunk-noop-proof-recorded", {"window_id": permit.window_id, "evidence_id": evidence_id})


def _promote_trunk(ctx, plan_row, receipt_id, owner, seconds, allow_unprotected,
                   release_permit, service_fence=None, *, provider=False):
    """Land one frozen trunk candidate through local CAS and optional provider CAS."""
    from . import topology, upstream

    c = ctx.store.connection
    if release_permit is None:
        raise Failure("blocked", "release-permit", "trunk landing is available only inside the composed release operation")
    if plan_row["gate"] != "release":
        raise Failure("invalid", "trunk-gate", "managed trunk candidate can only use the release gate")
    plan_record = json.loads(plan_row["record"])
    candidate = json.loads(plan_row["candidate"])
    inputs, output, model, policy = _trunk_current_binding(ctx, plan_row, candidate, release_permit)
    managed = topology.managed_topology(policy)
    if managed is None or managed.topology != "trunk-only" or topology.managed_target_ref(policy) != plan_row["target"]:
        raise Failure("stale", "trunk-target", "the current trusted policy no longer selects this exact managed trunk target")
    repository = str(Path(load_batch(c, plan_row["batch"])["authority"]))
    mirror = Path(load_batch(c, plan_row["batch"])["mirror"])
    mode = policy["authority"]["mode"]
    if mode == "mirror" and not provider:
        raise Failure("blocked", "publish-mode-required", "mirror trunk landing requires explicit frozen publish mode")
    if mode != "mirror" and provider:
        raise Failure("blocked", "provider-mode", "provider landing is valid only for a trusted mirror authority")
    if receipt_id is not None and model.kind == "approval-plan":
        raise invalid("approval-only trunk plans do not accept a receipt ID")
    if model.kind != "approval-plan" and receipt_id is None:
        raise invalid("CI trunk promotion requires a receipt ID")
    receipt = None
    if receipt_id is not None:
        receipt = c.execute("SELECT * FROM receipts WHERE id=?", (receipt_id,)).fetchone()
        if receipt is None or receipt["plan_id"] != plan_row["id"]:
            raise invalid("receipt does not belong to this trunk release plan")
    target = plan_row["target"]
    resource = target_resource("release", load_batch(c, plan_row["batch"]), target)
    lease = _trunk_borrow_target_lease(ctx, str(plan_row["authority"]), target, release_permit)
    result = {"plan_id": plan_row["id"], "batch": plan_row["batch"], "gate": "release", "target": target,
              "repository": repository, "trunk_candidate_id": output.id, "trunk_inputs_id": inputs.id,
              "lease_borrowed": resource, "provider_mode": mode == "mirror"}
    try:
        _check_service_fence(ctx, service_fence, plan_row, candidate, target, lease=lease, result=result)
        try:
            provenance.assert_unparked(ctx.store, str(plan_row["authority"]), target)
        except provenance.ProvenanceError as exc:
            raise Failure("blocked", exc.code, str(exc), {"target": target}) from exc
        ensure_unparked(c, repository, target)
        observed_head = gitops.resolve(Path(repository), target)
        guard_protected_history(ctx, repository, str(plan_row["authority"]), target, "release", observed_head)
        if output.no_op:
            _record_trunk_noop(ctx, plan_row, candidate, inputs, output, model, policy,
                               release_permit, lease, receipt, mirror, result)
            result.update({"state": "no-op", "no_op": True, "written": False, "promotion": None})
            return "ok", result

        if receipt_id is not None:
            status, checked = assess(ctx, receipt_id)
            result["check"] = {key: checked.get(key) for key in ("status", "outcome", "reasons", "authority_head", "base", "policy_digest", "trusted_digest")}
            if status == "invalid":
                raise Failure("invalid", "invalid-receipt", "receipt is invalid: " + "; ".join(checked["reasons"]) + "; nothing was written", result)
            if status == "failed":
                raise Failure("failed", "receipt-failed", "a failed trunk receipt can never promote; nothing was written", result)
            if status != "valid":
                raise Failure("stale", "stale-receipt", "receipt is stale: " + "; ".join(checked["reasons"]) + "; nothing was written", result)
            required = required_approvals(plan_row)
            selected_live = _trunk_ci_approval_rows(c, plan_row, required, ctx.store.clock())
            approvals = [row["id"] for row in selected_live]
            consumed = consumed_approvals(ctx, Receipt.from_dict(json.loads(receipt["record"])))
            gone = dead_approvals(c, plan_row["id"], consumed, ctx.store.clock())
            if gone:
                raise Failure("stale", "stale-receipt", "a consumed approval is no longer live; nothing was written", result)
            proof_kind, proof_id = "ci-receipt", receipt_id
        else:
            required = model.required_approvals
            selected = _trunk_live_approval_rows(c, plan_row, candidate, required, set(model.authors), ctx.store.clock())
            approvals = [row["id"] for row in selected]
            proof_kind = "approval-authorization"
            intent_at = ctx.store.clock()
            auth = ApprovalAuthorization(
                plan_row["id"], candidate["id"], target, candidate["base"], candidate["commit"],
                plan_record["policy_digest"], required,
                tuple((row["id"], row["by_identity"], row["review"]) for row in selected), intent_at,
            )
            proof_id = auth.id
        current = current_trust(c, plan_row["authority"])
        if current is None or current["digest"] != plan_record["policy_digest"]:
            raise Failure("stale", "policy-changed", "the trunk plan's policy is no longer trusted; nothing was written", result)
        current_target = gitops.resolve(Path(repository), target)
        if current_target != candidate["base"] or gitops.resolve(mirror, target) != candidate["base"]:
            raise Failure("stale", "head-mismatch", "the exact trunk target moved from the frozen base; nothing was written", result)
        actual = gitops.resolve(mirror, candidate["commit"])
        if (actual != candidate["commit"] or gitops.tree_of(mirror, actual) != candidate["tree"]
                or tuple(gitops.parents_of(mirror, actual)) != tuple(candidate["parents"])
                or tuple(candidate["parents"])[0] != candidate["base"]):
            raise Failure("invalid", "candidate-mismatch", "the candidate object does not match its immutable trunk input and plan; nothing was written", result)
        existing = c.execute(
            "SELECT * FROM promotions WHERE plan_id=? AND target=? AND old=? AND new=? "
            "AND state IN ('intent','ambiguous','landed') ORDER BY created DESC LIMIT 1",
            (plan_row["id"], target, candidate["base"], candidate["commit"]),
        ).fetchone()
        if existing is not None and existing["state"] == "landed":
            return "ok", landed_view(existing, True)
        if existing is not None and existing["state"] == "ambiguous":
            raise Failure("blocked", "ambiguous-landing", f"trunk promotion {existing['id']} is parked for recovery", {"promotion_id": existing["id"]})
        promotion_id = existing["id"] if existing is not None else "promotion-" + secrets.token_hex(16)
        intent_created = intent_at if model.kind == "approval-plan" else ctx.store.clock()
        frozen = release_windows.frozen_inputs(ctx.store, release_permit.window_id)
        if mode == "mirror" and (frozen is None or frozen["inputs"].get("mode") != "publish"):
            raise Failure("blocked", "publish-mode-required", "mirror trunk promotion requires frozen release mode 'publish'")
        proof = None
        if mode == "mirror":
            proof = _trunk_proof_bytes(
                plan_row=plan_row, candidate=candidate, inputs=inputs, output=output,
                promotion_id=promotion_id, operation_id=release_permit.operation_id,
                proof_kind=proof_kind, proof_id=proof_id,
            )
        info = {"plan": plan_row["id"], "target": target, "repository": repository,
                "old": candidate["base"], "new": candidate["commit"], "promotion": promotion_id}
        if existing is None:
            with ctx.store.transaction() as tx:
                ctx.store.check(tx, lease)
                release_windows.require_write_admission(ctx.store, str(plan_row["authority"]), release_permit, connection=tx)
                current_trust_row = current_trust(tx, plan_row["authority"])
                current_plan_row = tx.execute("SELECT record,candidate,target FROM plans WHERE id=?", (plan_row["id"],)).fetchone()
                if current_trust_row is None or current_trust_row["digest"] != plan_record["policy_digest"]:
                    raise Failure("stale", "policy-changed", "the trusted trunk policy changed before promotion intent; nothing was written", result)
                if (current_plan_row is None or current_plan_row["record"] != plan_row["record"]
                        or current_plan_row["candidate"] != plan_row["candidate"]
                        or current_plan_row["target"] != target):
                    raise Failure("stale", "candidate-changed", "the immutable trunk plan changed before promotion intent; nothing was written", result)
                intent_now = ctx.store.clock()
                current_selected = (
                    _trunk_live_approval_rows(tx, plan_row, candidate, required, set(model.authors), intent_now)
                    if model.kind == "approval-plan"
                    else _trunk_ci_approval_rows(tx, plan_row, required, intent_now)
                )
                if [row["id"] for row in current_selected] != approvals:
                    raise Failure("stale", "approval-changed", "the independent live approval set changed before trunk promotion intent; nothing was written", result)
                if tx.execute("SELECT 1 FROM promotions WHERE repository=? AND target=? AND state IN ('intent','ambiguous')", (repository, target)).fetchone():
                    raise Failure("blocked", "ambiguous-landing", f"{target} has an unresolved promotion; run recovery", result)
                if model.kind == "approval-plan":
                    tx.execute(
                        "INSERT INTO approval_authorizations(id,plan_id,candidate_id,target,base,commit_sha,policy_digest,required,approvals,intent_at,record,created) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                        (auth.id, auth.plan_id, auth.candidate_id, target, candidate["base"], candidate["commit"], auth.policy_digest,
                         required, json.dumps(approvals), intent_at, json.dumps(auth.to_dict(), sort_keys=True), intent_at),
                    )
                tx.execute(
                    "INSERT INTO promotions(id,batch,gate,plan_id,receipt_id,proof_kind,proof_id,candidate_id,approvals,authority,repository,target,old,new,tree,parents,sources,state,created) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'intent',?)",
                    (promotion_id, plan_row["batch"], "release", plan_row["id"], receipt_id, proof_kind, proof_id,
                     candidate["id"], json.dumps(approvals), plan_row["authority"], repository, target,
                     candidate["base"], candidate["commit"], candidate["tree"], json.dumps(candidate["parents"]),
                     json.dumps({"trunk_input_id": inputs.id, "trunk_candidate_id": output.id}, sort_keys=True), intent_created),
                )
        result.update({"promotion_id": promotion_id, "proof_kind": proof_kind, "proof_id": proof_id})
        if existing is None:
            ctx.hook("before-write", info)
            if output.candidate_ref is None:
                raise Failure("invalid", "candidate-ref-missing", "non-no-op trunk candidate has no candidate ref")
            gitops.fetch(Path(repository), mirror, output.candidate_ref)
            with ctx.store.transaction() as tx:
                ctx.store.check(tx, lease)
                release_windows.require_write_admission(ctx.store, str(plan_row["authority"]), release_permit, connection=tx)
            applied, detail = gitops.ref_transaction(
                Path(repository), [], [(target, candidate["commit"], candidate["base"])],
                f"starlings: trunk promote {plan_row['id']} {proof_id}",
                hooks=enforcement.hook_guard(c, repository, allow_unprotected),
            )
            if not applied:
                observed = gitops.resolve(Path(repository), target)
                mark(ctx, None, promotion_id, "not-applied", observed)
                result.update({"state": "not-applied", "observed": observed})
                raise Failure("stale", "stale", f"the trunk compare-and-swap was refused ({detail or 'expected-old mismatch'}); no trunk write was applied", result)
            ctx.hook("after-write", info)
        observed, problems = landed_problems(repository, target, candidate["commit"], candidate["tree"], candidate["parents"])
        if problems:
            mark(ctx, None, promotion_id, "ambiguous", observed)
            result.update({"state": "ambiguous", "reasons": problems})
            raise Failure("failed", "ambiguous-landing", "; ".join(problems), result)
        if mode == "mirror":
            provider_state, provider_result = upstream.land_trunk_provider(
                ctx, target_ref=target, old=candidate["base"], candidate=candidate["commit"], proof=proof,
                release_permit=release_permit, target_lease=lease,
                owner_fence=lambda phase, **facts: _trunk_owner_fence(
                    ctx, plan_row, candidate, release_permit, lease, proof, promotion_id,
                    proof_kind, proof_id, service_fence, phase=phase, **facts,
                ),
            )
            result["provider"] = provider_result
            if provider_state != "landed":
                if provider_state == "ambiguous":
                    mark(ctx, lease, promotion_id, "ambiguous", observed)
                    result["state"] = "ambiguous"
                else:
                    result["state"] = "intent"
                raise Failure("failed" if provider_state == "ambiguous" else "blocked", "provider-landing-" + provider_state,
                              "local trunk CAS is confirmed but provider landing is not confirmed; promotion remains pending", result)
        with ctx.store.transaction() as tx:
            ctx.store.check(tx, lease)
            release_windows.require_write_admission(ctx.store, str(plan_row["authority"]), release_permit, connection=tx)
            row = tx.execute("SELECT * FROM promotions WHERE id=?", (promotion_id,)).fetchone()
            record = complete(ctx, tx, row, observed)
            state = tx.execute("SELECT state FROM promotions WHERE id=?", (promotion_id,)).fetchone()["state"]
        if record is None:
            raise Failure("stale", "lease-lost", "promotion was reconciled by another coordinator", {**result, "state": state})
        result.update({"state": "landed", "landed": {"commit": candidate["commit"], "tree": candidate["tree"], "parents": candidate["parents"]},
                       "promotion": record.to_dict(), "repeated": existing is not None})
        return "ok", result
    except LeaseLost as exc:
        raise Failure("stale", "lease-lost", f"{exc}; trunk promotion stopped", result) from exc


def resume_prepared_trunk_provider(ctx, continuation_permit, target_lease):
    """Resume only the proven pre-dispatch phase, retaining the original proof."""
    from . import upstream

    try:
        release_windows.check_provider_continuation_permit(ctx.store, continuation_permit)
    except release_windows.WindowConflict as exc:
        raise Failure("stale", "provider-continuation-fence", str(exc)) from exc
    frozen = release_windows.frozen_inputs(ctx.store, continuation_permit.window_id)
    if frozen is None or frozen.get("digest") != continuation_permit.input_digest:
        raise Failure("stale", "release-inputs-changed", "the original frozen release inputs changed")
    values = frozen["inputs"]
    plan_id = values.get("plan", {}).get("id")
    if type(plan_id) is not str:
        raise Failure("blocked", "provider-continuation-lineage", "frozen release inputs do not identify an exact plan")
    plan_row = load_plan(ctx.store.connection, plan_id)
    if plan_row is None:
        raise Failure("stale", "provider-continuation-lineage", "the original release plan is unavailable")
    candidate = json.loads(plan_row["candidate"])
    inputs, output, model, policy = _trunk_current_binding(
        ctx, plan_row, candidate, continuation_permit, require_publish=True,
    )
    if (policy["authority"]["mode"] != "mirror"
            or str(plan_row["authority"]) != continuation_permit.authority
            or plan_row["target"] != continuation_permit.target
            or inputs.window_id != continuation_permit.window_id
            or values.get("mode") != "publish"):
        raise Failure("stale", "provider-continuation-lineage", "the frozen plan no longer selects this exact mirror provider target")
    local_path = Path(plan_row["authority"])
    if (gitops.resolve(local_path, plan_row["target"]) != candidate["commit"]
            or gitops.resolve(local_path, candidate["commit"]) != candidate["commit"]
            or gitops.tree_of(local_path, candidate["commit"]) != candidate["tree"]
            or tuple(gitops.parents_of(local_path, candidate["commit"])) != tuple(candidate["parents"])):
        raise Failure("stale", "local-landing-unconfirmed", "the original local target no longer confirms the exact candidate")
    promotions = ctx.store.connection.execute(
        "SELECT * FROM promotions WHERE plan_id=? AND target=? ORDER BY created,id",
        (plan_id, plan_row["target"]),
    ).fetchall()
    if len(promotions) != 1:
        raise Failure("blocked", "provider-continuation-lineage", "the original plan does not have exactly one promotion intent")
    promotion_row = promotions[0]
    if (promotion_row["state"] != "intent"
        or promotion_row["id"] != _provider_promotion_id(continuation_permit, ctx)
            or promotion_row["plan_id"] != plan_row["id"]
            or promotion_row["candidate_id"] != candidate["id"]
            or promotion_row["authority"] != str(plan_row["authority"])
            or promotion_row["repository"] != str(plan_row["authority"])
            or promotion_row["target"] != plan_row["target"]
            or promotion_row["old"] != candidate["base"]
            or promotion_row["new"] != candidate["commit"]
            or promotion_row["tree"] != candidate["tree"]
            or json.loads(promotion_row["parents"]) != candidate["parents"]):
        raise Failure("blocked", "provider-continuation-lineage", "the original promotion intent differs from its frozen candidate")
    proof = _trunk_proof_bytes(
        plan_row=plan_row, candidate=candidate, inputs=inputs, output=output,
        promotion_id=promotion_row["id"], operation_id=continuation_permit.original_operation_id,
        proof_kind=promotion_row["proof_kind"], proof_id=promotion_row["proof_id"],
    )

    def validate_current_authorization():
        current = current_trust(ctx.store.connection, str(plan_row["authority"]))
        if current is None or current["digest"] != json.loads(plan_row["record"])["policy_digest"]:
            raise Failure("stale", "policy-changed", "the original policy is no longer currently trusted")
        now = ctx.store.clock()
        expected_approvals = json.loads(promotion_row["approvals"])
        if promotion_row["proof_kind"] == "ci-receipt":
            status, checked = assess(ctx, promotion_row["receipt_id"], historical=True)
            if status != "evidence-valid":
                raise Failure("stale", "stale-receipt", "the original CI receipt evidence is no longer valid", {"status": status})
            receipt_row = ctx.store.connection.execute(
                "SELECT record,signature FROM receipts WHERE id=? AND plan_id=?",
                (promotion_row["receipt_id"], plan_id),
            ).fetchone()
            if receipt_row is None:
                raise Failure("stale", "stale-receipt", "the original CI receipt is unavailable")
            receipt = Receipt.from_dict(json.loads(receipt_row["record"]))
            try:
                fingerprint = signer.fingerprint(ctx.root)
                signature_valid = (
                    receipt.verifier["fingerprint"] == fingerprint
                    and signer.verify(ctx.root, receipt.payload(), receipt_row["signature"])
                )
            except signer.SignerError:
                signature_valid = False
            if not signature_valid or receipt.outcome != "passed":
                raise Failure("stale", "stale-receipt", "the original CI receipt is not currently signed by the trusted verifier")
            consumed = consumed_approvals(ctx, receipt)
            if dead_approvals(ctx.store.connection, plan_id, consumed, now):
                raise Failure("stale", "stale-approval", "an approval consumed by the original receipt is revoked or expired")
            selected = _trunk_ci_approval_rows(ctx.store.connection, plan_row, required_approvals(plan_row), now)
            if [row["id"] for row in selected] != expected_approvals:
                raise Failure("stale", "approval-changed", "the current live approval set differs from the original promotion")
        elif promotion_row["proof_kind"] == "approval-authorization":
            auth = ctx.store.connection.execute(
                "SELECT * FROM approval_authorizations WHERE id=?", (promotion_row["proof_id"],),
            ).fetchone()
            if (auth is None or auth["plan_id"] != plan_id
                    or auth["candidate_id"] != candidate["id"]
                    or auth["target"] != plan_row["target"]
                    or auth["base"] != candidate["base"]
                    or auth["commit_sha"] != candidate["commit"]
                    or auth["policy_digest"] != json.loads(plan_row["record"])["policy_digest"]
                    or json.loads(auth["approvals"]) != expected_approvals):
                raise Failure("stale", "approval-changed", "the original approval authorization is unavailable or changed")
            live = _trunk_live_approval_rows(
                ctx.store.connection, plan_row, candidate, model.required_approvals,
                set(model.authors), now,
            )
            if [row["id"] for row in live] != expected_approvals:
                raise Failure("stale", "approval-changed", "the original independent approvals are no longer current")
        else:
            raise Failure("blocked", "provider-continuation-proof", "the original promotion proof kind is unsupported")

    def owner_fence(phase, **facts):
        try:
            allowed_states = {
                "continuation-admission": ("prepared",),
                "continuation-dispatching": ("prepared", "dispatching"),
                "continuation-complete": ("complete",),
            }.get(phase, ())
            release_windows.check_provider_continuation_permit(
                ctx.store, continuation_permit, allowed_dispatch_states=allowed_states,
            )
            if (facts.get("continuation_permit") is not continuation_permit
                    or facts.get("target_lease") != target_lease
                    or facts.get("authority") != str(plan_row["authority"])
                    or facts.get("target_ref") != plan_row["target"]
                    or facts.get("old") != candidate["base"]
                    or facts.get("candidate") != candidate["commit"]
                    or facts.get("operation_id") != continuation_permit.original_operation_id
                    or facts.get("proof") != proof):
                return False
            validate_current_authorization()
            observed, problems = landed_problems(
                str(plan_row["authority"]), plan_row["target"], candidate["commit"],
                candidate["tree"], candidate["parents"],
            )
            if observed != candidate["commit"] or problems:
                return False
            current_promotion = ctx.store.connection.execute(
                "SELECT * FROM promotions WHERE id=?", (promotion_row["id"],),
            ).fetchone()
            if current_promotion != promotion_row:
                return False
            journal_row = ctx.store.connection.execute(
                "SELECT * FROM authority_journal WHERE id=?", (continuation_permit.journal_id,),
            ).fetchone()
            expected_journal_states = {
                "continuation-admission": {"prepared"},
                "continuation-dispatching": {"dispatching"},
                "continuation-complete": {"complete"},
            }.get(phase, set())
            if journal_row is None or journal_row["state"] not in expected_journal_states:
                return False
            details = json.loads(journal_row["details"])
            provider_url = upstream.redact(policy["authority"]["upstream"])
            expected_dispatch_markers = {
                "continuation-admission": {"prepared"},
                "continuation-dispatching": {"dispatching"},
                "continuation-complete": {"dispatching", "not-dispatched"},
            }.get(phase, set())
            dispatch_state = details.get("dispatchState")
            if (details.get("operationId") != continuation_permit.original_operation_id
                    or details.get("correlationId") != continuation_permit.original_correlation_id
                    or details.get("dispatchVersion") != 1
                    or dispatch_state not in expected_dispatch_markers
                    or details.get("proofBytes") != proof.hex()
                    or details.get("proofSha256") != hashlib.sha256(proof).hexdigest()
                    or details.get("providerUrl") != provider_url
                    or details.get("refspec") != f"{candidate['commit']}:{plan_row['target']}"
                    or details.get("localPhase") != {"store": str(plan_row["authority"]), "targetRef": plan_row["target"],
                        "old": candidate["base"], "new": candidate["commit"], "confirmed": True}
                    or details.get("providerPhase") != {"store": provider_url, "targetRef": plan_row["target"],
                        "old": candidate["base"], "candidate": candidate["commit"]}):
                return False
            if (phase == "continuation-complete" and dispatch_state == "not-dispatched"
                    and (details.get("providerState") != "landed"
                         or details.get("providerObserved") != candidate["commit"]
                         or details.get("providerReadback") != "exact-candidate"
                         or details.get("continuedBy") != continuation_permit.recovery_operation_id)):
                return False
            provider_head = facts.get("provider_head")
            return provider_head in {candidate["base"], candidate["commit"]} and (
                phase == "continuation-admission"
                or phase == "continuation-dispatching" and provider_head == candidate["base"]
                or phase == "continuation-complete" and provider_head == candidate["commit"]
            )
        except (Failure, release_windows.WindowConflict, KeyError, TypeError, ValueError):
            return False

    validate_current_authorization()
    provider_state, provider_result = upstream.continue_prepared_trunk_provider(
        ctx, continuation_permit=continuation_permit, target_lease=target_lease,
        owner_fence=owner_fence,
    )
    result = {"state": provider_state, "provider": provider_result,
              "promotion_id": promotion_row["id"], "window_id": continuation_permit.window_id,
              "operation_id": continuation_permit.original_operation_id,
              "recovery_operation_id": continuation_permit.recovery_operation_id,
              "lease_epoch": target_lease.get("token")}
    if provider_state != "landed":
        raise Failure("blocked", "provider-continuation-ambiguous", "provider continuation did not establish the exact candidate; the window remains parked", result)
    ctx.hook("trunk-provider-before-promotion-complete", {
        "window_id": continuation_permit.window_id,
        "promotion_id": promotion_row["id"],
        "recovery_operation_id": continuation_permit.recovery_operation_id,
    })
    validate_current_authorization()
    provider_head = upstream._trunk_provider_readback(
        local_path, policy["authority"]["upstream"], plan_row["target"],
    )
    if provider_head != candidate["commit"] or not owner_fence(
            "continuation-complete", authority=str(plan_row["authority"]), target_ref=plan_row["target"],
            old=candidate["base"], candidate=candidate["commit"],
            operation_id=continuation_permit.original_operation_id, proof=proof,
            provider_head=provider_head, continuation_permit=continuation_permit,
            target_lease=target_lease):
        raise Failure("stale", "provider-continuation-completion-fence", "provider completion no longer satisfies the current proof and trust fence", result)
    release_windows.check_provider_continuation_permit(
        ctx.store, continuation_permit, allowed_dispatch_states=("complete",),
    )
    with ctx.store.transaction() as tx:
        ctx.store.check(tx, target_lease)
        current_window = tx.execute("SELECT * FROM release_windows WHERE id=?", (continuation_permit.window_id,)).fetchone()
        if (current_window is None or current_window["version"] != continuation_permit.window_version
                or current_window["state"] not in {"open", "parked", "ambiguous"}
                or current_window["operation_id"] != continuation_permit.original_operation_id):
            raise Failure("stale", "provider-continuation-completion-fence", "the exact release window changed before promotion completion", result)
        # Repeat the current trust, signed receipt/grant, and approval checks
        # inside the same SQLite transaction as the promotion transition.
        validate_current_authorization()
        provider_head = upstream._trunk_provider_readback(
            local_path, policy["authority"]["upstream"], plan_row["target"],
        )
        if provider_head != candidate["commit"]:
            raise Failure("stale", "provider-continuation-completion-fence", "provider no longer reads back the exact candidate", result)
        current_promotion = tx.execute("SELECT * FROM promotions WHERE id=?", (promotion_row["id"],)).fetchone()
        if current_promotion is None or current_promotion["state"] != "intent":
            raise Failure("stale", "provider-continuation-lineage", "the original promotion intent changed before completion", result)
        record = complete(ctx, tx, current_promotion, candidate["commit"])
    if record is None:
        raise Failure("stale", "provider-continuation-lineage", "the original promotion completion was already consumed", result)
    result.update({"state": "landed", "promotion": record.to_dict(), "provider": provider_result})
    return result


def _provider_promotion_id(permit, ctx):
    from . import trunk_proof

    try:
        row = ctx.store.connection.execute(
            "SELECT details FROM authority_journal WHERE id=? AND operation='trunk-provider'",
            (permit.journal_id,),
        ).fetchone()
        details = json.loads(row["details"])
        return trunk_proof.parse_landing_proof(bytes.fromhex(details["proofBytes"])).get("promotionId")
    except (KeyError, TypeError, ValueError, UnicodeDecodeError):
        return None


def mark(ctx, lease, promotion_id, state, observed, resolution=None):
    with ctx.store.transaction() as tx:
        if lease is not None:
            ctx.store.check(tx, lease)
        return tx.execute("UPDATE promotions SET state = ?, observed = ?, resolution = COALESCE(?, resolution), finished = ? WHERE id = ? AND state IN ('intent', 'ambiguous')", (state, observed, resolution, ctx.store.clock(), promotion_id)).rowcount


def _recovery_before_effect(service_fence, subject, lease):
    if service_fence is not None and not service_fence.before_effect(subject, lease):
        raise Failure("stale", "recovery-fence", "accepted recovery state changed; recovery is parked")


def _check_service_fence(ctx, fence, plan_row, candidate, target, *, lease=None,
                         promotion_id=None, result=None):
    if fence is None:
        return
    try:
        fence(ctx, plan_row, candidate, target)
    except Failure as exc:
        if promotion_id is not None:
            repository = repository_for(load_batch(ctx.store.connection, plan_row["batch"]), plan_row["gate"])
            try:
                observed = gitops.resolve(Path(repository), target)
            except Exception:
                observed = None
            mark(ctx, lease, promotion_id, "not-applied", observed)
            data = dict(exc.data) if type(exc.data) is dict else {}
            data.update({"promotion_id": promotion_id, "state": "not-applied", "observed": observed})
            exc.data = data
            if result is not None:
                result.update(data)
        raise


def _reattach_landed(ctx, plan_row, candidate, landed, owner, seconds, service_fence,
                     receipt_id, release_permit=None):
    """Return only this plan's already-landed proof after a fresh exact fence."""
    batch = load_batch(ctx.store.connection, plan_row["batch"])
    gate, target = plan_row["gate"], plan_row["target"]
    repository = repository_for(batch, gate)
    lease = acquire(
        ctx, target_resource(gate, batch, target), owner, seconds,
        write_authority=batch["authority"] if gate != "task" else None,
        release_permit=release_permit,
    )
    result = {"plan_id": plan_row["id"], "receipt_id": receipt_id,
              "promotion_id": landed["id"], "state": "landed", "target": target}
    info = {"plan": plan_row["id"], "receipt": receipt_id, "target": target,
            "repository": repository, "repeat": True}
    try:
        ctx.hook("target-lease", info)
        _check_service_fence(ctx, service_fence, plan_row, candidate, target)
        observed = gitops.resolve(Path(repository), target)
        if (landed["authority"] != batch["authority"]
                or landed["repository"] != repository or landed["target"] != target
                or landed["candidate_id"] != candidate.get("id")
                or landed["new"] != candidate.get("commit")
                or landed["observed"] != observed or observed != candidate.get("commit")):
            raise Failure("stale", "service-fence-stale",
                          "the accepted target no longer matches this promotion's exact landed journal")
        return "ok", landed_view(landed, True)
    finally:
        release(ctx, lease, result)


def reconcile_target(ctx, lease, repository, target, *, _service_fence=None, _service_batch=None,
                     _service_authority=None, _action_sink=None):
    actions = []
    if _service_batch is None:
        rows = ctx.store.connection.execute(
            "SELECT * FROM promotions WHERE repository = ? AND target = ? AND state = 'intent' ORDER BY created",
            (repository, target),
        ).fetchall()
    else:
        if _service_authority is None:
            rows = ctx.store.connection.execute(
                "SELECT * FROM promotions WHERE batch=? AND repository=? AND target=? AND state='intent' ORDER BY created",
                (_service_batch, repository, target),
            ).fetchall()
        else:
            rows = ctx.store.connection.execute(
                "SELECT * FROM promotions WHERE batch=? AND authority=? AND repository=? AND target=? AND state='intent' ORDER BY created",
                (_service_batch, _service_authority, repository, target),
            ).fetchall()
    for row in rows:
        subject = {"kind": "promotion", "id": row["id"]}
        _recovery_before_effect(_service_fence, subject, lease)
        observed, problems = landed_problems(repository, target, row["new"], row["tree"], json.loads(row["parents"]))
        action = {"kind": "promotion", "promotion_id": row["id"], "plan_id": row["plan_id"], "receipt_id": row["receipt_id"], "target": target, "old": row["old"], "new": row["new"], "observed": observed, "recovered": True}
        if observed == row["new"] and not problems:
            plan_row = ctx.store.connection.execute("SELECT policy FROM plans WHERE id=?", (row["plan_id"],)).fetchone()
            trunk_policy = _trunk_policy(json.loads(plan_row["policy"])) if plan_row is not None else None
            if trunk_policy is not None and json.loads(plan_row["policy"]).get("authority", {}).get("mode") == "mirror":
                provider_evidence = _trunk_provider_journal_evidence(ctx, row)
                if provider_evidence == "landed":
                    _recovery_before_effect(_service_fence, subject, lease)
                    with ctx.store.transaction() as tx:
                        ctx.store.check(tx, lease)
                        record = complete(ctx, tx, row, observed)
                    if _service_fence is not None:
                        if record is None or not _service_fence.confirm_promotion(row["id"], "landed", observed, lease):
                            raise Failure("stale", "recovery-fence", "provider-confirmed trunk promotion could not be recorded; recovery is parked", action)
                    action.update({"state": "landed", "provider_confirmed": True, "promotion": record.to_dict() if record else None})
                elif provider_evidence == "ambiguous":
                    _recovery_before_effect(_service_fence, subject, lease)
                    changed = mark(ctx, lease, row["id"], "ambiguous", observed)
                    if _service_fence is not None and (not changed or not _service_fence.confirm_promotion(row["id"], "ambiguous", observed, lease)):
                        raise Failure("stale", "recovery-fence", "ambiguous provider outcome could not be recorded; recovery is parked", action)
                    action.update({"state": "ambiguous", "provider_confirmed": False})
                else:
                    # Local target history is only in-flight evidence until provider confirmation.
                    action.update({"state": "provider-pending", "provider_confirmation_required": True})
                    actions.append(action)
                    if _action_sink is not None:
                        _action_sink.append(action)
                    continue
                actions.append(action)
                if _action_sink is not None:
                    _action_sink.append(action)
                continue
            _recovery_before_effect(_service_fence, subject, lease)
            with ctx.store.transaction() as tx:
                ctx.store.check(tx, lease)
                record = complete(ctx, tx, row, observed)
            if _service_fence is not None:
                if record is None or not _service_fence.confirm_promotion(row["id"], "landed", observed, lease):
                    raise Failure("stale", "recovery-fence", "promotion recovery transition could not be confirmed; recovery is parked", action)
            action.update({"state": "landed", "promotion": record.to_dict() if record else None})
            if record is not None and row["gate"] == "staging":
                action.update(disposition_view(ctx, row["batch"], row["candidate_id"], row["new"]))
        elif observed == row["old"]:
            _recovery_before_effect(_service_fence, subject, lease)
            changed = mark(ctx, lease, row["id"], "not-applied", observed)
            if _service_fence is not None and (not changed or not _service_fence.confirm_promotion(row["id"], "not-applied", observed, lease)):
                raise Failure("stale", "recovery-fence", "promotion recovery transition could not be confirmed; recovery is parked", action)
            action["state"] = "not-applied"
        else:
            _recovery_before_effect(_service_fence, subject, lease)
            changed = mark(ctx, lease, row["id"], "ambiguous", observed)
            if _service_fence is not None and (not changed or not _service_fence.confirm_promotion(row["id"], "ambiguous", observed, lease)):
                raise Failure("stale", "recovery-fence", "promotion recovery transition could not be confirmed; recovery is parked", action)
            action.update({"state": "ambiguous", "reasons": problems})
        actions.append(action)
        if _action_sink is not None:
            _action_sink.append(action)
    return actions


def disposition_view(ctx, batch, candidate_id, commit):
    try:
        c = ctx.store.connection
        b = load_batch(c, batch)
        lanes = json.loads(c.execute("SELECT lanes FROM candidates WHERE id = ?", (candidate_id,)).fetchone()["lanes"])
        return {"dispositions": adapters_host.record_dispositions(ctx, b, lanes, commit)}
    except Failure as exc:
        return {"dispositions_error": str(exc)}


def landed_view(row, repeated):
    return {"promotion_id": row["id"], "plan_id": row["plan_id"], "proof_kind": row["proof_kind"], "proof_id": row["proof_id"], "receipt_id": row["receipt_id"], "approval_authorization_id": row["proof_id"] if row["proof_kind"] == "approval-authorization" else None, "gate": row["gate"], "target": row["target"], "old": row["old"], "new": row["new"], "state": row["state"], "promotion": json.loads(row["record"]) if row["record"] else None, "repeated": repeated}


def landed_for(c, plan_id, receipt_id):
    return c.execute("SELECT * FROM promotions WHERE plan_id = ? AND receipt_id = ? AND state = 'landed' ORDER BY created LIMIT 1", (plan_id, receipt_id)).fetchone()


def sources(c, b, plan_row, candidate):
    gate = plan_row["gate"]
    mirror = Path(b["mirror"])
    reasons, verify, found = [], [], {}
    if gate == "staging":
        row = c.execute("SELECT * FROM candidates WHERE id = ?", (candidate["id"],)).fetchone()
        if row is None or row["state"] != "pending":
            reasons.append(f"staging candidate {candidate['id']} is {row['state'] if row else 'unknown'}, not pending")
            return reasons, verify, found
        for lane, tip in zip(json.loads(row["lanes"]), candidate["parents"][1:]):
            lane_row = load_lane(c, b["name"], lane)
            found[f"lane:{lane}"] = tip
            if lane_row["frozen"] != tip or gitops.ref_value(mirror, refs(b["name"])["frozen"](lane)) != tip:
                reasons.append(f"lane {lane!r} frozen tip is no longer {tip}")
            if lane_row["staged_candidate"]:
                reasons.append(f"lane {lane!r} is already staged by {lane_row['staged_candidate']}")
        # A landing batch lands one managed-lane stage: the stage must still be
        # open and current, and the lane ref is a verify line of the transaction.
        landing_reasons, landing_verify, landing_found = landing_sources(c, b)
        reasons += landing_reasons
        verify += landing_verify
        found.update(landing_found)
    elif gate == "release":
        staging = "refs/heads/" + json.loads(plan_row["policy"])["staging"]
        parent = candidate["parents"][1]
        head = gitops.resolve(Path(b["authority"]), staging)
        found[staging] = parent
        verify.append((staging, parent))
        if head != parent:
            reasons.append(f"{staging} in the authority is {head}, not the release candidate's staging parent {parent}")
    else:
        row = c.execute("SELECT * FROM task_candidates WHERE id = ?", (candidate["id"],)).fetchone()
        if row is None or row["state"] != "pending":
            reasons.append(f"task candidate {candidate['id']} is {row['state'] if row else 'unknown'}, not pending")
            return reasons, verify, found
        task = c.execute("SELECT * FROM tasks WHERE batch = ? AND name = ?", (b["name"], row["task"])).fetchone()
        head = json.loads(row["assembly"])["entries"][0][2]
        task_ref = refs(b["name"])["task"](row["task"])
        lane_ref = candidate["target"]
        found.update({lane_ref: candidate["base"], task_ref: head})
        verify.append((task_ref, head))
        if task["state"] != "pending" or task["head"] != head:
            reasons.append(f"task {row['task']!r} is {task['state']} with head {task['head']}, not pending with {head}")
        if load_lane(c, b["name"], row["lane"])["tip"] != candidate["base"] or gitops.ref_value(mirror, lane_ref) != candidate["base"]:
            reasons.append(f"{lane_ref} no longer equals the candidate base {candidate['base']}")
        if gitops.ref_value(mirror, task_ref) != head:
            reasons.append(f"{task_ref} no longer equals the reviewed head {head}")
    return reasons, verify, found


def _promote_approval_only(ctx, plan_row, owner, seconds, allow_unprotected, release_permit,
                           service_fence=None):
    """Run the standard journalled CAS using a no-CI authorization proof."""
    c = ctx.store.connection
    try:
        plan = stored_approval_plan(plan_row)
    except (ValueError, TypeError, KeyError) as exc:
        raise Failure("invalid", "invalid-approval-plan", f"approval-only promotion has an invalid plan: {exc}") from exc
    b = load_batch(c, plan_row["batch"])
    gate, target = plan_row["gate"], plan_row["target"]
    candidate = json.loads(plan_row["candidate"])
    if (plan.gate != gate or plan.target != target or plan.candidate_id != candidate.get("id")
            or (plan.target, plan.base, plan.commit, plan.tree)
            != (candidate.get("target"), candidate.get("base"), candidate.get("commit"), candidate.get("tree"))):
        raise Failure("invalid", "invalid-approval-plan", "approval plan does not bind the exact candidate")
    repository = repository_for(b, gate)
    landed = c.execute(
        "SELECT * FROM promotions WHERE plan_id=? AND proof_kind='approval-authorization' AND state='landed' ORDER BY created LIMIT 1",
        (plan_row["id"],),
    ).fetchone()
    if landed is not None:
        if service_fence is not None:
            return _reattach_landed(
                ctx, plan_row, candidate, landed, owner, seconds, service_fence, None,
                release_permit,
            )
        return "ok", landed_view(landed, True)
    hooks = enforcement.hook_guard(c, repository, allow_unprotected)
    lease = acquire(
        ctx, target_resource(gate, b, target), owner, seconds,
        write_authority=b["authority"] if gate != "task" else None,
        release_permit=release_permit,
    )
    result = {
        "plan_id": plan_row["id"], "batch": b["name"], "gate": gate, "target": target,
        "repository": repository, "proof_kind": "approval-authorization",
        "lease_taken_over": lease["taken_over"], "quality_checks": "not-executed",
    }
    info = {"plan": plan_row["id"], "target": target, "repository": repository,
            "old": candidate["base"], "new": candidate["commit"],
            "authorization": "recorded-approvals"}
    try:
        ctx.hook("target-lease", info)
        _check_service_fence(ctx, service_fence, plan_row, candidate, target)
        try:
            provenance.assert_unparked(ctx.store, str(b["authority"]), target)
        except provenance.ProvenanceError as exc:
            raise Failure("blocked", exc.code, str(exc), {"target": target}) from exc
        result["recovery"] = reconcile_target(ctx, lease, repository, target)
        ensure_unparked(c, repository, target)
        guard_protected_history(ctx, repository, str(b["authority"]), target, gate, gitops.resolve(Path(repository), target))
        if gate == "release" and provenance.get_active_baseline(ctx.store, str(b["authority"]), target) is not None:
            staging_ref = f"refs/heads/{b['staging']}"
            guard_protected_history(
                ctx, repository, str(b["authority"]), staging_ref, "staging",
                candidate["parents"][1] if len(candidate.get("parents", [])) > 1 else None,
                required=True,
            )
        required = plan.required_approvals
        authors = set(plan.authors)
        reasons, verify, found = sources(c, b, plan_row, candidate)
        result["sources"] = found
        if reasons:
            raise Failure("stale", "stale-source", "; ".join(reasons) + "; nothing was written", result)
        now = ctx.store.clock()
        eligible = []
        for row in c.execute(
            "SELECT * FROM approvals WHERE plan_id=? AND candidate_id=? AND identity_kind='trusted-principal' AND revoked_at IS NULL AND expires_at>? ORDER BY granted_at,id",
            (plan_row["id"], candidate["id"], now),
        ).fetchall():
            if row["by_identity"] not in authors and all(item["by_identity"] != row["by_identity"] for item in eligible):
                eligible.append(row)
        result["approvals"] = {
            "required": required,
            "eligible": [row["id"] for row in eligible],
            "excluded_authors": sorted(authors),
        }
        if len(eligible) < required:
            raise Failure("blocked", "approval-required", f"the {gate} approval-only gate requires {required} live independent recorded approval(s); {len(eligible)} eligible; nothing was written", result)
        selected = eligible[:required]
        approvals = [row["id"] for row in selected]
        promotion_id = "promotion-" + secrets.token_hex(16)
        old, new = candidate["base"], candidate["commit"]
        with ctx.store.transaction() as tx:
            ctx.store.check(tx, lease)
            trusted = current_trust(tx, plan_row["authority"])
            if trusted is None or trusted["digest"] != plan.policy_digest:
                raise Failure("stale", "policy-changed", "the approval plan's trusted policy changed; nothing was written", result)
            current_plan = tx.execute("SELECT record,candidate,target FROM plans WHERE id=?", (plan_row["id"],)).fetchone()
            if current_plan is None or current_plan["record"] != plan_row["record"] or current_plan["candidate"] != plan_row["candidate"] or current_plan["target"] != target:
                raise Failure("stale", "candidate-changed", "the approval plan or candidate changed; nothing was written", result)
            if gate == "release":
                window = release_windows.active_for_authority(ctx.store, str(b["authority"]))
                if window is not None and window["target"] == target:
                    frozen = release_windows.frozen_inputs(ctx.store, window["id"])
                    if frozen is not None and frozen["inputs"].get("plan", {}).get("id") == plan_row["id"]:
                        frozen_ids = {item["approval_id"] for item in frozen["inputs"].get("approvals", [])}
                        current_ids = {row["id"] for row in tx.execute("SELECT id FROM approvals WHERE plan_id=?", (plan_row["id"],)).fetchall()}
                        if current_ids != frozen_ids:
                            raise Failure("stale", "release-inputs-changed", "the approval IDs differ from the composed release's frozen set; nothing was written", result)
            intent_at = ctx.store.clock()
            selected_live = []
            for row in tx.execute(
                "SELECT * FROM approvals WHERE plan_id=? AND candidate_id=? AND identity_kind='trusted-principal' AND revoked_at IS NULL AND expires_at>? ORDER BY granted_at,id",
                (plan_row["id"], candidate["id"], intent_at),
            ).fetchall():
                if row["by_identity"] not in authors and all(item["by_identity"] != row["by_identity"] for item in selected_live):
                    selected_live.append(row)
            if len(selected_live) < required or [row["id"] for row in selected_live[:required]] != approvals:
                raise Failure("stale", "approval-changed", "the eligible approval set changed before promotion intent; nothing was written", result)
            if tx.execute("SELECT 1 FROM promotions WHERE repository=? AND target=? AND state IN ('intent','ambiguous')", (repository, target)).fetchone():
                raise Failure("blocked", "ambiguous-landing", f"{target} has an unresolved promotion; run starlings recover", result)
            authorization = ApprovalAuthorization(
                plan_row["id"], candidate["id"], target, old, new, plan.policy_digest, required,
                tuple((row["id"], row["by_identity"], row["review"]) for row in selected_live[:required]),
                intent_at,
            )
            tx.execute(
                "INSERT INTO approval_authorizations(id,plan_id,candidate_id,target,base,commit_sha,policy_digest,required,approvals,intent_at,record,created) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (authorization.id, plan_row["id"], candidate["id"], target, old, new,
                 plan.policy_digest, required, json.dumps(approvals), intent_at,
                 json.dumps(authorization.to_dict(), sort_keys=True), intent_at),
            )
            tx.execute(
                "INSERT INTO promotions(id,batch,gate,plan_id,receipt_id,proof_kind,proof_id,candidate_id,approvals,authority,repository,target,old,new,tree,parents,sources,state,created) VALUES (?,?,?,?,NULL,'approval-authorization',?,?,?,?,?,?,?,?,?,?,?,'intent',?)",
                (promotion_id, b["name"], gate, plan_row["id"], authorization.id, candidate["id"],
                 json.dumps(approvals), b["authority"], repository, target, old, new,
                 candidate["tree"], json.dumps(candidate["parents"]), json.dumps(found, sort_keys=True), intent_at),
            )
        result.update({"promotion_id": promotion_id, "approval_authorization_id": authorization.id,
                       "approval_authorization": authorization.to_dict()})
        info["promotion"] = promotion_id
        ctx.hook("before-write", info)
        if gate != "task":
            gitops.fetch(Path(repository), Path(b["mirror"]), refs(b["name"])["candidate"](candidate["id"]))
        with ctx.store.transaction() as tx:
            ctx.store.check(tx, lease)
        _check_service_fence(
            ctx, service_fence, plan_row, candidate, target, lease=lease,
            promotion_id=promotion_id, result=result,
        )
        applied, detail = gitops.ref_transaction(
            Path(repository), verify, [(target, new, old)],
            f"starlings: promote {plan_row['id']} approval-authorization {authorization.id}", hooks=hooks,
        )
        if not applied:
            observed = gitops.resolve(Path(repository), target)
            mark(ctx, None, promotion_id, "not-applied", observed)
            if gate == "staging":
                with ctx.store.transaction() as tx:
                    tx.execute("UPDATE candidates SET state='stale' WHERE id=? AND state='pending'", (candidate["id"],))
            result["state"] = "not-applied"
            raise Failure("stale", "stale", f"the ref transaction was refused ({detail or 'verify failed'}); nothing was written", result)
        ctx.hook("after-write", info)
        observed, problems = landed_problems(repository, target, new, candidate["tree"], candidate["parents"])
        if problems:
            mark(ctx, None, promotion_id, "ambiguous", observed)
            result.update({"state": "ambiguous", "reasons": problems})
            raise Failure("failed", "ambiguous-landing", "; ".join(problems), result)
        with ctx.store.transaction() as tx:
            row = tx.execute("SELECT * FROM promotions WHERE id=?", (promotion_id,)).fetchone()
            record = complete(ctx, tx, row, observed)
            final = tx.execute("SELECT state FROM promotions WHERE id=?", (promotion_id,)).fetchone()["state"]
        if record is None:
            result["state"] = final
            raise Failure("stale", "lease-lost", f"promotion {promotion_id} was reconciled as {final}; this worker did not finalize it", result)
        result.update({"state": "landed", "landed": {"commit": new, "tree": candidate["tree"], "parents": candidate["parents"]}, "promotion": record.to_dict(), "repeated": False})
        if gate == "staging":
            result.update(disposition_view(ctx, b["name"], candidate["id"], new))
        if gate == "release":
            result["note"] = f"{target} advanced under the recorded approval-only gate; no quality check was executed"
    except LeaseLost as exc:
        result["lease_lost"] = str(exc)
        raise Failure("stale", "lease-lost", f"{exc}; nothing further was written", result) from exc
    finally:
        release(ctx, lease, result)
    return "ok", result


def promote(ctx, plan_id, receipt_id, owner=None, seconds=600, allow_unprotected=False,
            *, _release_permit=None, _service_fence=None, _trunk_provider=False):
    owner = owner or default_owner()
    c = ctx.store.connection
    plan_row = load_plan(c, plan_id)
    plan_record = json.loads(plan_row["record"])
    if _trunk_is_plan(plan_row):
        return _promote_trunk(
            ctx, plan_row, receipt_id, owner, seconds, allow_unprotected,
            _release_permit, _service_fence, provider=_trunk_provider,
        )
    if plan_record.get("kind") == "approval-plan":
        if receipt_id is not None:
            raise invalid("approval-only plans do not accept a receipt ID")
        return _promote_approval_only(
            ctx, plan_row, owner, seconds, allow_unprotected, _release_permit,
            service_fence=_service_fence,
        )
    if receipt_id is None:
        raise invalid("CI promotion requires a receipt ID")
    receipt = c.execute("SELECT * FROM receipts WHERE id = ?", (receipt_id,)).fetchone()
    if receipt is None:
        raise invalid(f"unknown receipt {receipt_id!r}")
    if receipt["plan_id"] != plan_id:
        raise invalid(f"receipt {receipt_id} belongs to plan {receipt['plan_id']}, not {plan_id}")
    b = load_batch(c, plan_row["batch"])
    gate, target = plan_row["gate"], plan_row["target"]
    candidate = json.loads(plan_row["candidate"])
    repository = repository_for(b, gate)
    landed = landed_for(c, plan_id, receipt_id)
    if landed is not None:
        if _service_fence is not None:
            return _reattach_landed(
                ctx, plan_row, candidate, landed, owner, seconds, _service_fence,
                receipt_id, _release_permit,
            )
        return "ok", landed_view(landed, True)
    hooks = enforcement.hook_guard(c, repository, allow_unprotected)
    lease = acquire(
        ctx, target_resource(gate, b, target), owner, seconds,
        write_authority=b["authority"] if gate != "task" else None,
        release_permit=_release_permit,
    )
    result = {"plan_id": plan_id, "receipt_id": receipt_id, "batch": b["name"], "gate": gate, "target": target, "repository": repository, "lease_taken_over": lease["taken_over"]}
    info = {"plan": plan_id, "receipt": receipt_id, "target": target, "repository": repository, "old": candidate["base"], "new": candidate["commit"]}
    try:
        ctx.hook("target-lease", info)
        _check_service_fence(ctx, _service_fence, plan_row, candidate, target)
        try:
            provenance.assert_unparked(ctx.store, str(b["authority"]), target)
        except provenance.ProvenanceError as exc:
            raise Failure("blocked", exc.code, str(exc), {"target": target}) from exc
        result["recovery"] = reconcile_target(ctx, lease, repository, target)
        landed = landed_for(c, plan_id, receipt_id)
        if landed is not None:
            result.update(landed_view(landed, True))
            return "ok", result
        ensure_unparked(c, repository, target)
        guard_protected_history(ctx, repository, str(b["authority"]), target, gate, gitops.resolve(Path(repository), target))
        if gate == "release" and provenance.get_active_baseline(ctx.store, str(b["authority"]), target) is not None:
            staging_ref = f"refs/heads/{json.loads(plan_row['policy'])['staging']}"
            guard_protected_history(
                ctx, repository, str(b["authority"]), staging_ref, "staging",
                candidate["parents"][1] if len(candidate.get("parents", [])) > 1 else None,
                required=True,
            )
        status, checked = assess(ctx, receipt_id)
        result["check"] = {key: checked.get(key) for key in ("status", "outcome", "reasons", "authority_head", "base", "policy_digest", "trusted_digest")}
        if status == "invalid":
            raise Failure("invalid", "invalid-receipt", "receipt is invalid: " + "; ".join(checked["reasons"]) + "; nothing was written", result)
        if status == "failed":
            raise Failure("failed", "receipt-failed", f"receipt {receipt_id} records a failed outcome and can never promote; nothing was written", result)
        if status == "stale":
            raise Failure("stale", "stale-receipt", "receipt is stale: " + "; ".join(checked["reasons"]) + "; nothing was written", result)
        required = required_approvals(plan_row)
        mode = active_deployment_mode(ctx.store)
        approvals = [row["id"] for row in gate_approvals(c, plan_row, ctx.store.clock(), mode)]
        consumed = consumed_approvals(ctx, Receipt.from_dict(json.loads(receipt["record"])))
        result["approvals"] = {"required": required, "live": approvals, "consumed": [item["id"] for item in consumed]}
        if len(approvals) < required:
            raise Failure("blocked", "approval-required", f"the {gate} gate requires {required} live approval(s) for plan {plan_id}; {len(approvals)} found; nothing was written", result)
        reasons, verify, found = sources(c, b, plan_row, candidate)
        result["sources"] = found
        if reasons:
            raise Failure("stale", "stale-source", "; ".join(reasons) + "; nothing was written", result)
        promotion_id = "promotion-" + secrets.token_hex(16)
        old, new = candidate["base"], candidate["commit"]
        with ctx.store.transaction() as tx:
            ctx.store.check(tx, lease)
            trusted = current_trust(tx, plan_row["authority"])
            if trusted is None or trusted["digest"] != json.loads(plan_row["record"])["policy_digest"]:
                raise Failure("stale", "stale-receipt", "the plan's policy is no longer trusted; nothing was written", result)
            approvals = [row["id"] for row in gate_approvals(tx, plan_row, ctx.store.clock(), mode)]
            result["approvals"]["live"] = approvals
            gone = dead_approvals(tx, plan_id, consumed, ctx.store.clock())
            if gone:
                raise Failure("stale", "stale-receipt", f"approval(s) {', '.join(item['id'] for item in gone)} that the receipt's checks were shown are no longer live; nothing was written", result)
            if len(approvals) < required:
                raise Failure("blocked", "approval-required", f"the {gate} gate requires {required} live approval(s); {len(approvals)} remain; nothing was written", result)
            if tx.execute("SELECT 1 FROM promotions WHERE repository = ? AND target = ? AND state IN ('intent', 'ambiguous')", (repository, target)).fetchone():
                raise Failure("blocked", "ambiguous-landing", f"{target} has an unresolved promotion; run starlings recover", result)
            intent_at = ctx.store.clock()
            weakening_authorization = weakening_intent_authorization(tx, plan_row, intent_at)
            tx.execute("INSERT INTO promotions(id, batch, gate, plan_id, receipt_id, proof_kind, proof_id, candidate_id, approvals, authority, repository, target, old, new, tree, parents, sources, state, created) VALUES (?, ?, ?, ?, ?, 'ci-receipt', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'intent', ?)", (promotion_id, b["name"], gate, plan_id, receipt_id, receipt_id, candidate["id"], json.dumps(approvals), b["authority"], repository, target, old, new, candidate["tree"], json.dumps(candidate["parents"]), json.dumps(found, sort_keys=True), intent_at))
            if weakening_authorization is not None:
                weakening_record = json.dumps(weakening_authorization.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
                tx.execute(
                    "INSERT INTO test_weakening_authorizations(id,plan_id,comparison_id,candidate_id,policy_digest,intent_at,record,created) VALUES (?,?,?,?,?,?,?,?)",
                    (weakening_authorization.id, plan_id, weakening_authorization.comparison_id,
                     candidate["id"], plan_record["policy_digest"], intent_at, weakening_record, intent_at),
                )
                tx.execute(
                    "INSERT INTO promotion_test_weakening_authorizations(promotion_id,authorization_id) VALUES (?,?)",
                    (promotion_id, weakening_authorization.id),
                )
        result["promotion_id"] = promotion_id
        if weakening_authorization is not None:
            result["test_weakening_authorization_id"] = weakening_authorization.id
        info["promotion"] = promotion_id
        ctx.hook("before-write", info)
        if gate != "task":
            gitops.fetch(Path(repository), Path(b["mirror"]), refs(b["name"])["candidate"](candidate["id"]))
        with ctx.store.transaction() as tx:
            ctx.store.check(tx, lease)
        _check_service_fence(
            ctx, _service_fence, plan_row, candidate, target, lease=lease,
            promotion_id=promotion_id, result=result,
        )
        applied, detail = gitops.ref_transaction(Path(repository), verify, [(target, new, old)], f"starlings: promote {plan_id} {receipt_id}", hooks=hooks)
        if not applied:
            observed = gitops.resolve(Path(repository), target)
            mark(ctx, None, promotion_id, "not-applied", observed)
            if gate == "staging":
                with ctx.store.transaction() as tx:
                    tx.execute("UPDATE candidates SET state = 'stale' WHERE id = ? AND state = 'pending'", (candidate["id"],))
            result["state"] = "not-applied"
            raise Failure("stale", "stale", f"the ref transaction was refused ({detail or 'verify failed'}); nothing was written", result)
        ctx.hook("after-write", info)
        observed, problems = landed_problems(repository, target, new, candidate["tree"], candidate["parents"])
        if problems:
            mark(ctx, None, promotion_id, "ambiguous", observed)
            result.update({"state": "ambiguous", "reasons": problems})
            raise Failure("failed", "ambiguous-landing", "; ".join(problems), result)
        with ctx.store.transaction() as tx:
            row = tx.execute("SELECT * FROM promotions WHERE id = ?", (promotion_id,)).fetchone()
            record = complete(ctx, tx, row, observed)
            final = tx.execute("SELECT state FROM promotions WHERE id = ?", (promotion_id,)).fetchone()["state"]
        if record is None:
            # Another coordinator reconciled this intent between our lease check
            # and our ref transaction. If it recorded not-applied but the target
            # now holds our commit, the journal contradicts the ref: record that
            # honestly as ambiguous so the target parks for explicit resolution.
            readback = gitops.resolve(Path(repository), target)
            if final == "not-applied" and readback == new:
                with ctx.store.transaction() as tx:
                    if tx.execute("UPDATE promotions SET state = 'ambiguous', observed = ?, resolution = ?, finished = ? WHERE id = ? AND state = 'not-applied'",
                                  (readback, "target-moved-after-not-applied", ctx.store.clock(), promotion_id)).rowcount:
                        final = "ambiguous"
            result.update({"state": final, "observed": readback})
            if final == "ambiguous":
                raise Failure("failed", "ambiguous-landing", f"promotion {promotion_id} was reconciled as not-applied by another coordinator, but {target} now holds its commit {new}; the promotion is recorded ambiguous; inspect and resolve it with starlings recover --resolve", result)
            raise Failure("stale", "lease-lost", f"promotion {promotion_id} was already reconciled as {final} by another coordinator; this worker did not finalize it", result)
        result.update({"state": "landed", "landed": {"commit": new, "tree": candidate["tree"], "parents": candidate["parents"]}, "promotion": record.to_dict(), "repeated": False})
        if gate == "staging":
            result.update(disposition_view(ctx, b["name"], candidate["id"], new))
        if gate == "release":
            result["note"] = f"{target} in the authority now records the released commit {new}; deployment is out of scope and requires its own authorization"
    except LeaseLost as exc:
        result["lease_lost"] = str(exc)
        raise Failure("stale", "lease-lost", f"{exc}; nothing further was written", result) from exc
    finally:
        release(ctx, lease, result)
    return "ok", result


def restore(ctx, plan_id, receipt_id, owner=None, seconds=600, allow_unprotected=False,
            *, _release_permit=None, _service_fence=None):
    """Put a landed release back on a release ref that `authority discard` set aside.

    Only for a promotion already journalled as landed whose commit is kept at
    refs/discarded/<commit> while the target is back at the promotion's old
    value. Everything `promote` rechecks is rechecked under the target lease; the
    write is the same compare-and-swap ref transaction, and no new promotion is
    recorded because it is the recorded one.
    """
    owner = owner or default_owner()
    c = ctx.store.connection
    plan_row = load_plan(c, plan_id)
    if plan_row["gate"] != "release":
        raise invalid("only a release promotion can be restored")
    row = landed_for(c, plan_id, receipt_id)
    if row is None:
        raise invalid(f"plan {plan_id} has no landed promotion with receipt {receipt_id}")
    b = load_batch(c, plan_row["batch"])
    candidate = json.loads(plan_row["candidate"])
    repository, target, old, new = row["repository"], row["target"], row["old"], row["new"]
    hooks = enforcement.hook_guard(c, repository, allow_unprotected)
    lease = acquire(
        ctx, target_resource("release", b, target), owner, seconds,
        write_authority=b["authority"], release_permit=_release_permit,
    )
    result = {"plan_id": plan_id, "receipt_id": receipt_id, "promotion_id": row["id"], "target": target, "old": old, "new": new}
    try:
        try:
            provenance.assert_unparked(ctx.store, str(b["authority"]), target)
        except provenance.ProvenanceError as exc:
            raise Failure("blocked", exc.code, str(exc), {"target": target}) from exc
        result["recovery"] = reconcile_target(ctx, lease, repository, target)
        ensure_unparked(c, repository, target)
        guard_protected_history(ctx, repository, str(b["authority"]), target, "release", gitops.resolve(Path(repository), target))
        if gitops.resolve(Path(repository), target) == new:
            result.update({"restored": False, "repeated": True})
            return "ok", result
        if gitops.ref_value(Path(repository), f"refs/discarded/{new}") != new:
            raise Failure("blocked", "not-discarded", f"{new} is not kept at refs/discarded/{new}; only a promotion set aside by starlings authority discard is restored. Nothing was written.", result)
        status, checked = assess(ctx, receipt_id)
        result["check"] = {key: checked.get(key) for key in ("status", "outcome", "reasons", "authority_head", "base")}
        if status != "valid":
            raise Failure("invalid" if status == "invalid" else "failed" if status == "failed" else "stale", f"{status}-receipt" if status != "failed" else "receipt-failed", f"receipt {receipt_id} is {status}: " + "; ".join(checked["reasons"]) + "; nothing was written", result)
        required = required_approvals(plan_row)
        approvals = [item["id"] for item in gate_approvals(c, plan_row, ctx.store.clock(), active_deployment_mode(ctx.store))]
        if len(approvals) < required:
            raise Failure("blocked", "approval-required", f"the release gate requires {required} live approval(s) for plan {plan_id}; {len(approvals)} found; nothing was written", result)
        reasons, verify, found = sources(c, b, plan_row, candidate)
        if reasons:
            raise Failure("stale", "stale-source", "; ".join(reasons) + "; nothing was written", result)
        with ctx.store.transaction() as tx:
            ctx.store.check(tx, lease)
        # A composed service release may bind this restore to its original
        # accepted candidate and authority fence. Keep this check under the
        # same target lease and immediately before the ref transaction.
        _check_service_fence(ctx, _service_fence, plan_row, candidate, target, lease=lease,
                             result=result)
        applied, detail = gitops.ref_transaction(Path(repository), verify, [(target, new, old)], f"starlings: restore {plan_id} {receipt_id}", hooks=hooks)
        if not applied:
            raise Failure("stale", "stale", f"the ref transaction was refused ({detail or 'verify failed'}); nothing was written", result)
        observed, problems = landed_problems(repository, target, new, candidate["tree"], candidate["parents"])
        if problems:
            raise Failure("failed", "ambiguous-landing", "; ".join(problems), result)
        result.update({"restored": True, "repeated": False})
    except LeaseLost as exc:
        raise Failure("stale", "lease-lost", f"{exc}; nothing further was written", result) from exc
    finally:
        release(ctx, lease, result)
    return "ok", result


def group_alive(pgid):
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _interrupt_run_impl(ctx, run, mirror, guest, *, _service_fence=None, lease=None, _action_sink=None):
    service_path = _service_fence is not None
    action = {"kind": "run", "run_id": run["id"], "plan_id": run["plan_id"],
              "state": "running" if service_path else "interrupted", "killed_groups": [],
              "released_leases": [], "removed_worktrees": []}
    if service_path:
        action.update({"removed_jobs": [], "run_worktree_root_removed": False, "mirror_pruned": False})
    c = ctx.store.connection
    process_rows = c.execute("SELECT * FROM run_processes WHERE run_id = ?", (run["id"],)).fetchall()
    subject = {"kind": "run", "id": run["id"]}

    def report_progress():
        if _action_sink is None:
            return
        durable = c.execute("SELECT state FROM runs WHERE id=?", (run["id"],)).fetchone()
        action["state"] = durable["state"] if durable is not None else "missing"
        _action_sink(dict(action))

    def path_exists(path):
        try:
            Path(path).lstat()
            return True
        except FileNotFoundError:
            return False

    if _service_fence is not None:
        _recovery_before_effect(_service_fence, subject, lease)
        # A service recovery never kills a process it finds live and never
        # invokes a guest runtime. Those cases remain pending for an approved
        # cleanup path or a later observation of actual process death.
        if guest:
            return {**action, "state": "pending", "reason": "guest-cleanup-requires-approved-runtime"}
        if any(group_alive(row["pgid"]) for row in process_rows):
            return {**action, "state": "pending", "reason": "worker-still-live"}
    for row in process_rows:
        if guest:
            from .runner import stop_container
            stop_container(f"starlings-{run['id'].removeprefix('run-')}-{row['check_id']}")
        if service_path and group_alive(row["pgid"]):
            return {**action, "state": "pending", "reason": "worker-still-live"}
        if not service_path and group_alive(row["pgid"]):
            deadline = time.monotonic() + 10
            while group_alive(row["pgid"]) and time.monotonic() < deadline:
                try:
                    os.killpg(row["pgid"], signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
                time.sleep(0.01)
            action["killed_groups"].append(row["pgid"])
        if _service_fence is not None:
            _recovery_before_effect(_service_fence, subject, lease)
        job = Path(row["job"])
        job_existed = path_exists(job) if service_path else False
        try:
            shutil.rmtree(job, ignore_errors=True)
        except BaseException:
            if service_path and job_existed and not path_exists(job):
                action["removed_jobs"].append(row["check_id"])
                report_progress()
            raise
        if service_path and job_existed and not path_exists(job):
            action["removed_jobs"].append(row["check_id"])
            report_progress()
        if _service_fence is not None and path_exists(row["job"]):
            return {**action, "state": "pending", "reason": "job-cleanup-unconfirmed"}
    action["groups_reaped"] = not any(group_alive(row["pgid"]) for row in c.execute("SELECT pgid FROM run_processes WHERE run_id = ?", (run["id"],)).fetchall())
    if service_path and action["groups_reaped"]:
        report_progress()
    if _service_fence is not None and not action["groups_reaped"]:
        return {**action, "state": "pending", "reason": "process-cleanup-unconfirmed"}
    runs = ctx.root / "worktrees" / "runs" / run["id"]
    if runs.is_dir():
        for worktree in sorted(runs.iterdir()):
            if _service_fence is not None:
                _recovery_before_effect(_service_fence, subject, lease)
            worktree_existed = path_exists(worktree) if service_path else False
            try:
                gitops.git(mirror, "worktree", "remove", "--force", str(worktree), ok=(0, 128))
            except BaseException:
                if service_path and worktree_existed and not path_exists(worktree):
                    action["removed_worktrees"].append(str(worktree))
                    report_progress()
                raise
            if not service_path or (worktree_existed and not path_exists(worktree)):
                action["removed_worktrees"].append(str(worktree))
                if service_path:
                    report_progress()
            if _service_fence is not None and path_exists(worktree):
                return {**action, "state": "pending", "reason": "worktree-cleanup-unconfirmed"}
        if _service_fence is not None:
            _recovery_before_effect(_service_fence, subject, lease)
        try:
            shutil.rmtree(runs, ignore_errors=True)
        except BaseException:
            if service_path and not path_exists(runs):
                action["run_worktree_root_removed"] = True
                report_progress()
            raise
        if service_path and not path_exists(runs):
            action["run_worktree_root_removed"] = True
            report_progress()
        if _service_fence is not None and path_exists(runs):
            return {**action, "state": "pending", "reason": "worktree-cleanup-unconfirmed"}
    if _service_fence is not None:
        _recovery_before_effect(_service_fence, subject, lease)
    gitops.git(mirror, "worktree", "prune")
    if service_path:
        action["mirror_pruned"] = True
        report_progress()
    if _service_fence is not None:
        _recovery_before_effect(_service_fence, subject, lease)
    released_leases = []
    with ctx.store.transaction() as tx:
        released_leases = [row["resource"] for row in tx.execute(
            "SELECT resource FROM leases WHERE owner = ? ORDER BY resource", (run["id"],),
        ).fetchall()]
        tx.execute("DELETE FROM leases WHERE owner = ?", (run["id"],))
        if action["groups_reaped"]:
            tx.execute("DELETE FROM run_processes WHERE run_id = ?", (run["id"],))
        tx.execute("UPDATE runs SET state = 'interrupted', reason = ?, finished = ? WHERE id = ? AND state = 'running'", ("runner lost; interrupted by recovery, no receipt is signed", ctx.store.clock(), run["id"]))
    # SQL effects are reported only after the transaction has committed.
    if service_path:
        still_owned = {row["resource"] for row in c.execute(
            "SELECT resource FROM leases WHERE owner=?", (run["id"],),
        )}
        action["released_leases"] = [resource for resource in released_leases if resource not in still_owned]
        report_progress()
    else:
        action["released_leases"] = released_leases
    if _service_fence is not None and not _service_fence.confirm_run(run["id"], action["groups_reaped"], lease):
        raise Failure("stale", "recovery-fence", "run recovery transition could not be confirmed; recovery is parked", action)
    return action


def interrupt_run(ctx, run, mirror, guest, *, _service_fence=None, lease=None, _action_sink=None):
    """Interrupt a recovered run, retaining service-only confirmed cleanup progress."""
    if _service_fence is None:
        return _interrupt_run_impl(ctx, run, mirror, guest, lease=lease)
    latest = []

    def record(action):
        latest[:] = [action]
        if _action_sink is not None:
            _action_sink(dict(action))

    try:
        return _interrupt_run_impl(
            ctx, run, mirror, guest, _service_fence=_service_fence, lease=lease,
            _action_sink=record,
        )
    except BaseException as exc:
        if latest:
            try:
                exc.recovery_partial_action = latest[-1]
            except Exception:
                pass
        raise


def resolve_ambiguous(ctx, b, promotion_id, outcome, owner, seconds, *, _service_fence=None):
    if outcome not in ("landed", "not-applied"):
        raise invalid("--as: expected landed or not-applied")
    c = ctx.store.connection
    row = c.execute("SELECT * FROM promotions WHERE id = ? AND batch = ?", (promotion_id, b["name"])).fetchone()
    if row is None:
        raise invalid(f"unknown promotion {promotion_id!r} in batch {b['name']!r}")
    if row["state"] != "ambiguous":
        raise invalid(f"promotion {promotion_id} is {row['state']}, not ambiguous")
    plan = ctx.store.connection.execute("SELECT policy FROM plans WHERE id=?", (row["plan_id"],)).fetchone()
    if plan is not None:
        plan_policy = json.loads(plan["policy"])
        if _trunk_policy(plan_policy) is not None and plan_policy.get("authority", {}).get("mode") == "mirror":
            raise Failure("blocked", "provider-reconciliation-required", "an ambiguous mirror trunk promotion cannot be resolved from local history; inspect the provider journal and exact remote ref")
    lease = acquire(ctx, target_resource(row["gate"], b, row["target"]), owner, seconds)
    repository = Path(row["repository"])
    result = {"batch": b["name"], "promotion_id": promotion_id, "as": outcome, "target": row["target"], "old": row["old"], "new": row["new"]}
    subject = {"kind": "promotion", "id": promotion_id}
    try:
        _recovery_before_effect(_service_fence, subject, lease)
        observed = gitops.resolve(repository, row["target"])
        result["observed"] = observed
        contains = observed is not None and gitops.git(repository, "cat-file", "-e", row["new"] + "^{commit}", ok=(0, 1, 128)).returncode == 0 and gitops.is_ancestor(repository, row["new"], observed)
        if outcome == "landed":
            shape = contains and gitops.tree_of(repository, row["new"]) == row["tree"] and list(gitops.parents_of(repository, row["new"])) == json.loads(row["parents"])
            if not shape:
                raise Failure("blocked", "resolution-refused", f"{row['target']} is {observed}, which does not contain the promoted commit {row['new']}; it cannot be recorded as landed", result)
            _recovery_before_effect(_service_fence, subject, lease)
            with ctx.store.transaction() as tx:
                ctx.store.check(tx, lease)
                record = complete(ctx, tx, row, observed, "operator:landed")
            if _service_fence is not None and (record is None or not _service_fence.confirm_promotion(promotion_id, "landed", observed, lease)):
                raise Failure("stale", "recovery-fence", "promotion resolution transition could not be confirmed; recovery is parked", result)
            result.update({"state": "landed", "promotion": record.to_dict() if record else None})
        else:
            if contains:
                raise Failure("blocked", "resolution-refused", f"{row['target']} is {observed}, which contains the promoted commit {row['new']}; it cannot be recorded as not applied", result)
            _recovery_before_effect(_service_fence, subject, lease)
            changed = mark(ctx, lease, promotion_id, "not-applied", observed, "operator:not-applied")
            if _service_fence is not None and (not changed or not _service_fence.confirm_promotion(promotion_id, "not-applied", observed, lease)):
                raise Failure("stale", "recovery-fence", "promotion resolution transition could not be confirmed; recovery is parked", result)
            result["state"] = "not-applied"
    except LeaseLost as exc:
        raise Failure("stale", "lease-lost", str(exc), result) from exc
    finally:
        release(ctx, lease, result)
    return "ok", result


def recover(ctx, batch, resolve=None, outcome=None, owner=None, seconds=600, *,
            _service_fence=None, _progress_sink=None):
    from .batches import reconcile_lane
    owner = owner or default_owner()
    c = ctx.store.connection
    b = load_batch(c, batch)
    if (resolve is None) != (outcome is None):
        raise invalid("--resolve and --as must be given together")
    if resolve is not None:
        return resolve_ambiguous(ctx, b, resolve, outcome, owner, seconds, _service_fence=_service_fence)
    result = {"batch": batch, "actions": [], "skipped": [], "parked": []}

    def publish_progress():
        if _progress_sink is not None:
            status = "blocked" if result["skipped"] or result["parked"] else "pending"
            _progress_sink(status, json.loads(json.dumps(result)))

    def attach_partial(exc):
        if _service_fence is not None:
            try:
                exc.recovery_partial_result = json.loads(json.dumps(result))
            except Exception:
                pass

    def put_action(action):
        for index, current in enumerate(result["actions"]):
            if current.get("kind") == action.get("kind") and current.get("run_id") == action.get("run_id"):
                result["actions"][index] = dict(action)
                publish_progress()
                return
        result["actions"].append(dict(action))
        publish_progress()

    authority = str(Path(b["authority"]))
    targets = {(authority, f"refs/heads/{b['staging']}", "staging"), (authority, f"refs/heads/{b['release']}", "release")}
    for row in c.execute("SELECT DISTINCT repository, target, gate FROM promotions WHERE batch = ? AND state = 'intent' AND gate != 'task'", (batch,)).fetchall():
        targets.add((row["repository"], row["target"], row["gate"]))
    for repository, target, gate in sorted(targets):
        try:
            lease = ctx.store.acquire(target_resource(gate, b, target), owner, seconds)
        except LeaseHeld as exc:
            result["skipped"].append({"target": target, "reason": str(exc)})
            continue
        held = {}
        action_sink = []
        try:
            _recovery_before_effect(_service_fence, {"kind": "target", "id": target, "gate": gate}, lease)
            reconcile_target(
                ctx, lease, repository, target, _service_fence=_service_fence,
                _service_batch=b["name"] if _service_fence is not None else None,
                _service_authority=b["authority"] if _service_fence is not None else None,
                _action_sink=action_sink,
            )
            result["actions"].extend(action_sink)
            if action_sink:
                publish_progress()
        except Failure as exc:
            result["actions"].extend(action_sink)
            if exc.code != "recovery-fence":
                publish_progress()
                attach_partial(exc)
                raise
            if type(exc.data) is dict and exc.data.get("kind") == "promotion":
                result["actions"].append(exc.data)
            result["skipped"].append({"target": target, "reason": "fence-changed"})
            publish_progress()
        except BaseException as exc:
            result["actions"].extend(action_sink)
            publish_progress()
            attach_partial(exc)
            raise
        finally:
            release(ctx, lease, held)
        if action_sink:
            publish_progress()
    for lane in [row["name"] for row in c.execute("SELECT name FROM lanes WHERE batch = ? ORDER BY position", (batch,)).fetchall()]:
        try:
            lease = ctx.store.acquire(f"lane:{batch}/{lane}", owner, seconds)
        except LeaseHeld as exc:
            result["skipped"].append({"lane": lane, "reason": str(exc)})
            continue
        held = {}
        action_sink = []
        try:
            _recovery_before_effect(_service_fence, {"kind": "lane", "id": lane}, lease)
            reconcile_lane(ctx, lease, b, lane, strict=False, _service_fence=_service_fence, _action_sink=action_sink)
            result["actions"].extend(action_sink)
            if action_sink:
                publish_progress()
        except Failure as exc:
            result["actions"].extend(action_sink)
            if exc.code != "recovery-fence":
                publish_progress()
                attach_partial(exc)
                raise
            if type(exc.data) is dict and exc.data.get("kind") in {"promotion", "include"}:
                result["actions"].append(exc.data)
            result["skipped"].append({"lane": lane, "reason": "fence-changed"})
            publish_progress()
        except BaseException as exc:
            result["actions"].extend(action_sink)
            publish_progress()
            attach_partial(exc)
            raise
        finally:
            release(ctx, lease, held)
        if action_sink:
            publish_progress()
    mirror = Path(b["mirror"])
    for run in c.execute("SELECT r.*, p.record AS plan_record FROM runs r JOIN plans p ON p.id = r.plan_id WHERE p.batch = ? AND r.state = 'running' ORDER BY r.started", (batch,)).fetchall():
        try:
            lease = ctx.store.acquire(f"run:{run['plan_id']}", owner, 60)
        except LeaseHeld as exc:
            result["skipped"].append({"run_id": run["id"], "reason": str(exc)})
            continue
        held = {}
        run_progress = []

        def record_run_progress(action):
            run_progress[:] = [dict(action)]
            put_action(action)

        try:
            _recovery_before_effect(_service_fence, {"kind": "run", "id": run["id"]}, lease)
            action = interrupt_run(
                ctx, run, mirror, json.loads(run["plan_record"])["environment"] == "guest",
                _service_fence=_service_fence, lease=lease,
                _action_sink=record_run_progress if _service_fence is not None else None,
            )
            if action.get("state") == "pending":
                result["skipped"].append({"run_id": run["id"], "reason": action.get("reason", "cleanup-pending")})
            else:
                put_action(action)
        except Failure as exc:
            partial = getattr(exc, "recovery_partial_action", None)
            if type(partial) is dict:
                record_run_progress(partial)
            if exc.code != "recovery-fence":
                publish_progress()
                attach_partial(exc)
                raise
            if type(partial) is not dict and type(exc.data) is dict and exc.data.get("kind") == "run":
                # The owner's failure data is useful only when it reports a
                # completed action; recover service-mode partials use the
                # explicit cleanup sink above.
                if exc.data.get("state") == "interrupted":
                    put_action(exc.data)
            result["skipped"].append({"run_id": run["id"], "reason": "fence-changed"})
            publish_progress()
        except BaseException as exc:
            partial = getattr(exc, "recovery_partial_action", None)
            if type(partial) is dict:
                record_run_progress(partial)
            result["skipped"].append({"run_id": run["id"], "reason": "cleanup-interrupted"})
            publish_progress()
            attach_partial(exc)
            raise
        finally:
            release(ctx, lease, held)
    result["parked"] = [{"promotion_id": row["id"], "target": row["target"], "old": row["old"], "new": row["new"], "observed": row["observed"]} for row in c.execute("SELECT * FROM promotions WHERE batch = ? AND state = 'ambiguous' ORDER BY created", (batch,)).fetchall()]
    status = "blocked" if result["parked"] or result["skipped"] else "ok"
    if _progress_sink is not None:
        _progress_sink(status, json.loads(json.dumps(result)))
    return status, result
