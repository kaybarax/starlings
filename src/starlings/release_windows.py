"""Durable cooperative release-window lifecycle and command serialization.

The window freezes release inputs and serializes Starlings-owned integration
writes. An opaque in-process permit lets the release operation perform its own
expected-value, journaled writes. This is request-bound command authority only;
it is not an OS or same-process security boundary and cannot stop direct Git or
provider writes. Those remain detection-only and are parked by provenance
verification. Stage requests queue behind an active window. An abandoned window
is reconciled only through the coordinator `recovery.reconcile` service path
(`starlings recover --window`), which closes it from durable journal and ref
state or records it ambiguous; it never infers an outcome it cannot prove.
"""

from __future__ import annotations

from dataclasses import dataclass
from contextlib import contextmanager
import hashlib
import json
import secrets
import threading

from . import audit


class WindowError(RuntimeError):
    """A release-window request conflicts with durable state."""


class WindowConflict(WindowError):
    """Another release window is active, or a completion conflicts."""


class StaleWindowVersion(WindowError):
    """A caller attempted to mutate a stale release-window version."""


_PERMIT_MINT = object()
_RECONCILE_MINT = object()
_HEARTBEAT_INTERVAL_MAX = 10


@dataclass(frozen=True, slots=True)
class _ReconcilePermit:
    _mint: object
    store: object
    audit_context: object
    principal_id: str


def issue_reconcile_permit(store, principal_id):
    """Internal service capability; requires the protected coordinator audit decision."""
    event = audit.current()
    if event is None or event[0] is not store:
        raise audit.AuditFailure("window reconciliation requires the current service audit context")
    _, context = event
    if context.method != "recovery.reconcile" or context.principal_id != principal_id:
        raise audit.AuditFailure("window reconciliation requires the trusted recovery.reconcile principal")
    evaluations = [item for item in context.authority_evaluations if item.get("rule") == "recovery.reconcile"]
    if len(evaluations) != 1 or evaluations[0].get("requiredAuthority") != "coordinator" or evaluations[0].get("result") != "authorized_role":
        raise audit.AuditFailure("window reconciliation requires coordinator authority in the trusted service context")
    return _ReconcilePermit(_RECONCILE_MINT, store, context, principal_id)


_CONTINUATION_MINT = object()


@dataclass(frozen=True, slots=True)
class _ProviderContinuationPermit:
    """Private authority for one explicitly requested prepared-provider continuation."""

    _mint: object
    store: object
    window_id: str
    authority: str
    target: str
    original_operation_id: str
    original_correlation_id: str
    request_digest: str
    input_digest: str
    window_version: int
    journal_id: str
    journal_digest: str
    principal_id: str
    recovery_operation_id: str
    audit_context: object
    lease: dict


def _authorized_continuation_context(store, principal_id):
    event = audit.current()
    if event is None or event[0] is not store:
        raise audit.AuditFailure("provider continuation requires the current service audit context")
    _, context = event
    if (context.method != "recovery.reconcile" or context.principal_id != principal_id
            or context.operation_id is None):
        raise audit.AuditFailure("provider continuation requires the authenticated recovery context")
    required = {
        "recovery.reconcile": "coordinator",
        "release.execute": "staging",
    }
    for method, authority in required.items():
        evaluations = [item for item in context.authority_evaluations if item.get("rule") == method]
        if (len(evaluations) != 1
                or evaluations[0].get("requiredAuthority") != authority
                or evaluations[0].get("result") != "authorized_role"):
            raise audit.AuditFailure("provider continuation requires current recovery and protected release authorization")
    return context


def issue_provider_continuation_permit(store, *, window_id, authority, target,
                                       request_digest, input_digest, expected_version,
                                       journal_id, lease, principal_id):
    """Mint only for an exact, versioned prepared row and a fresh live target lease."""
    context = _authorized_continuation_context(store, principal_id)
    if (type(lease) is not dict or lease.get("resource") != f"target:{authority}:{target}"
            or lease.get("owner") != context.operation_id):
        raise audit.AuditFailure("provider continuation requires its newly acquired exact target lease")
    with store.transaction() as connection:
        window = connection.execute("SELECT * FROM release_windows WHERE id=?", (window_id,)).fetchone()
        if (window is None or window["authority"] != authority or window["target"] != target
                or window["version"] != expected_version
                or window["state"] not in {"open", "parked", "ambiguous"}
                or window["request_digest"] != request_digest
                or window["operation_id"] == context.operation_id):
            raise WindowConflict("provider continuation window lineage or version changed")
        binding = _window_binding(store, window)
        if (binding.get("resource") != "release-window:" + window_id
                or binding.get("owner") != window["operation_id"]
                or binding.get("requestDigest") != request_digest
                or binding.get("target") != target
                or binding.get("correlationId") != window["correlation_id"]):
            raise WindowConflict("provider continuation original lease lineage is invalid")
        current_lease = connection.execute(
            "SELECT owner,token,expires FROM leases WHERE resource=?", (lease["resource"],),
        ).fetchone()
        if (current_lease is None or current_lease["owner"] != context.operation_id
                or current_lease["token"] != lease.get("token")
                or current_lease["expires"] <= store.clock()):
            raise WindowConflict("provider continuation target lease epoch is stale")
        frozen = frozen_inputs(store, window_id)
        if frozen is None or frozen.get("digest") != input_digest:
            raise WindowConflict("provider continuation frozen input digest changed")
        row = connection.execute(
            "SELECT * FROM authority_journal WHERE id=? AND operation='trunk-provider'", (journal_id,),
        ).fetchone()
        if row is None or row["state"] != "prepared":
            raise WindowConflict("provider continuation requires its exact prepared journal row")
        try:
            details = json.loads(row["details"])
            actual_input = hashlib.sha256(row["details"].encode("utf-8")).hexdigest()
        except (TypeError, ValueError, UnicodeError) as exc:
            raise WindowConflict("provider continuation journal is malformed") from exc
        if (details.get("dispatchVersion") != 1 or details.get("dispatchState") != "prepared"
                or details.get("operationId") != window["operation_id"]
                or details.get("correlationId") != window["correlation_id"]
                or details.get("authority") != authority or details.get("targetRef") != target):
            raise WindowConflict("provider continuation journal does not bind the original release")
        return _ProviderContinuationPermit(
            _CONTINUATION_MINT, store, window_id, authority, target,
            window["operation_id"], window["correlation_id"], request_digest,
            input_digest, expected_version, journal_id, actual_input, principal_id,
            context.operation_id, context, dict(lease),
        )


def check_provider_continuation_permit(store, permit, *, allowed_dispatch_states=("prepared",)):
    """Revalidate current authorization, exact lineage, lease epoch, and dispatch state."""
    event = audit.current()
    context = event[1] if event is not None and event[0] is store else None
    if (not isinstance(permit, _ProviderContinuationPermit)
            or permit._mint is not _CONTINUATION_MINT or permit.store is not store
            or permit.audit_context is not context or context is None
            or context.operation_id != permit.recovery_operation_id
            or context.principal_id != permit.principal_id):
        raise WindowConflict("provider continuation capability is not bound to the active recovery")
    _authorized_continuation_context(store, permit.principal_id)
    with store.transaction() as connection:
        window = connection.execute("SELECT * FROM release_windows WHERE id=?", (permit.window_id,)).fetchone()
        if (window is None or window["authority"] != permit.authority
                or window["target"] != permit.target or window["version"] != permit.window_version
                or window["state"] not in {"open", "parked", "ambiguous"}
                or window["operation_id"] != permit.original_operation_id
                or window["correlation_id"] != permit.original_correlation_id
                or window["request_digest"] != permit.request_digest):
            raise WindowConflict("provider continuation window changed")
        frozen = frozen_inputs(store, permit.window_id)
        if frozen is None or frozen.get("digest") != permit.input_digest:
            raise WindowConflict("provider continuation frozen inputs changed")
        row = connection.execute(
            "SELECT state,details FROM authority_journal WHERE id=? AND operation='trunk-provider'",
            (permit.journal_id,),
        ).fetchone()
        if row is None or row["state"] not in allowed_dispatch_states:
            raise WindowConflict("provider continuation dispatch state changed")
        if hashlib.sha256(row["details"].encode("utf-8")).hexdigest() != permit.journal_digest:
            # Only the deliberate prepared->dispatching transition may change
            # the journal bytes after capability issuance.
            try:
                details = json.loads(row["details"])
            except (TypeError, ValueError):
                raise WindowConflict("provider continuation journal is malformed")
            progressed = (
                row["state"] == "dispatching"
                and "dispatching" in allowed_dispatch_states
                and details.get("dispatchState") == "dispatching"
                and details.get("continuedBy") == permit.recovery_operation_id
            ) or (
                row["state"] == "complete" and "complete" in allowed_dispatch_states
                and details.get("dispatchState") in {"dispatching", "not-dispatched"}
                and details.get("providerState") == "landed"
                and details.get("providerObserved") == details.get("candidate")
                and details.get("providerReadback") == "exact-candidate"
                and details.get("continuedBy") == permit.recovery_operation_id
            )
            if not progressed:
                raise WindowConflict("provider continuation journal lineage changed")
        lease = permit.lease
        current = connection.execute(
            "SELECT owner,token,expires FROM leases WHERE resource=?", (lease["resource"],),
        ).fetchone()
        if (current is None or current["owner"] != permit.recovery_operation_id
                or current["token"] != lease.get("token")
                or current["expires"] <= store.clock()):
            raise WindowConflict("provider continuation target lease epoch was replaced or expired")
    return context


def _check_reconcile_permit(store, permit):
    event = audit.current()
    context = event[1] if event is not None and event[0] is store else None
    if (not isinstance(permit, _ReconcilePermit) or permit._mint is not _RECONCILE_MINT
            or permit.store is not store or permit.audit_context is not context
            or context is None or context.method != "recovery.reconcile"
            or permit.principal_id != context.principal_id):
        raise WindowConflict("window reconciliation requires its protected service capability")
    evaluations = [item for item in context.authority_evaluations if item.get("rule") == "recovery.reconcile"]
    if len(evaluations) != 1 or evaluations[0].get("requiredAuthority") != "coordinator" or evaluations[0].get("result") != "authorized_role":
        raise WindowConflict("window reconciliation requires trusted coordinator authority")
    return context


def _check_abandoned_fences(connection, store, current):
    """Validate the immutable owner binding and ensure protected target substeps are idle."""
    binding = _window_binding(store, current)
    if (binding.get("resource") != "release-window:" + current["id"]
            or binding.get("owner") != current["operation_id"]
            or binding.get("requestDigest") != current["request_digest"]
            or binding.get("target") != current["target"]
            or binding.get("correlationId") != current["correlation_id"]
            or binding.get("authorityDigest") != hashlib.sha256(current["authority"].encode("utf-8")).hexdigest()
            or type(binding.get("tokenDigest")) is not str or len(binding["tokenDigest"]) != 64
            or type(binding.get("deadline")) not in (int, float)
            or type(binding.get("seconds")) is not int or not 0 < binding["seconds"] <= 86400):
        raise WindowConflict("release window has an invalid immutable operation lease binding")
    now = store.clock()
    owner_lease = connection.execute(
        "SELECT owner, token, expires FROM leases WHERE resource = ?", (binding["resource"],),
    ).fetchone()
    if owner_lease is not None:
        if (owner_lease["owner"] != binding["owner"]
                or hashlib.sha256(owner_lease["token"].encode("ascii")).hexdigest() != binding["tokenDigest"]):
            raise WindowConflict("the release operation lease was replaced; reconciliation requires manual review")
        if owner_lease["expires"] > now:
            raise WindowConflict("a live release owner cannot be reconciled")
    resources = binding.get("protectedTargets")
    if type(resources) is not list or not resources or any(type(resource) is not str for resource in resources):
        raise WindowConflict("release window has no supported protected-target lease binding; manual review is required")
    for resource in resources:
        lease = connection.execute("SELECT owner, expires FROM leases WHERE resource = ?", (resource,)).fetchone()
        if lease is not None and lease["expires"] > now:
            raise WindowConflict("a live protected target substep prevents window reconciliation")
    return binding


def mark_ambiguous(store, window_id, expected_version, *, reconciler, evidence):
    """Record an unresolved observed outcome without releasing the queue fence."""
    encoded = _json(evidence)
    context = _check_reconcile_permit(store, reconciler)
    with store.transaction() as connection:
        current = connection.execute("SELECT * FROM release_windows WHERE id = ?", (window_id,)).fetchone()
        if current is None or current["version"] != expected_version:
            raise StaleWindowVersion(f"release window {window_id} changed before reconciliation")
        if current["state"] == "closed":
            raise WindowConflict("closed release window cannot be marked ambiguous")
        _check_abandoned_fences(connection, store, current)
        claim = store.acquire_in(connection, "release-window-reconcile:" + window_id, context.operation_id, 30)
        if current["state"] == "ambiguous":
            connection.execute("DELETE FROM leases WHERE resource = ? AND token = ?", (claim["resource"], claim["token"]))
            return _row(current)
        now = store.clock()
        audit.append(store, context, "intent", expected={
            "resource": "release-window", "releaseWindowId": window_id,
            "fromState": current["state"], "state": "ambiguous",
            "resourceVersion": expected_version + 1,
        }, connection=connection)
        connection.execute(
            "UPDATE release_windows SET state = 'ambiguous', evidence_json = ?, version = version + 1, updated = ? "
            "WHERE id = ? AND version = ?",
            (encoded, now, window_id, expected_version),
        )
        connection.execute("DELETE FROM leases WHERE resource = ? AND token = ?", (claim["resource"], claim["token"]))
        return _row(connection.execute("SELECT * FROM release_windows WHERE id = ?", (window_id,)).fetchone())


@dataclass(frozen=True, slots=True)
class _ReleaseWritePermit:
    """Unforgeable-in-request-process permission for one composed release."""

    _mint: object
    store: object
    window_id: str
    authority: str
    operation_id: str
    correlation_id: str
    audit_context: object
    window_version: int
    lease: dict
    lease_seconds: int
    deadline: float

    @classmethod
    def issue(cls, mint, store, row, context, lease, seconds, deadline):
        if mint is not _PERMIT_MINT:
            raise TypeError("release write permits are issued by the release-window owner")
        return cls(mint, store, row["id"], row["authority"], row["operation_id"], row["correlation_id"], context, row["version"], lease, seconds, deadline)


def issue_write_permit(store, window_id, lease):
    """Issue an internal capability bound to the active release's server context."""
    event = audit.current()
    if event is None or event[0] is not store:
        raise audit.AuditFailure("release write permit requires the current store audit context")
    _, context = event
    if context.method != "release.execute":
        raise audit.AuditFailure("release write permit requires the internal release operation")
    row = store.connection.execute("SELECT * FROM release_windows WHERE id = ?", (window_id,)).fetchone()
    if row is None or row["state"] != "open":
        raise WindowConflict("release write permit requires an open release window")
    if context.operation_id != row["operation_id"] or context.correlation_id != row["correlation_id"]:
        raise audit.AuditFailure("release write permit context does not match the window operation")
    binding = _window_binding(store, row)
    if lease.get("resource") != binding["resource"] or lease.get("owner") != row["operation_id"]:
        raise audit.AuditFailure("release lease does not match the immutable window binding")
    now = store.clock()
    current = store.connection.execute(
        "SELECT owner, token, expires FROM leases WHERE resource = ?", (binding["resource"],),
    ).fetchone()
    if (current is None or current["owner"] != binding["owner"]
            or hashlib.sha256(current["token"].encode("ascii")).hexdigest() != binding["tokenDigest"]
            or current["token"] != lease.get("token") or current["expires"] <= now
            or binding["deadline"] <= now):
        raise WindowConflict("release operation lease is expired or does not match its immutable token digest")
    if binding["requestDigest"] != row["request_digest"] or binding["correlationId"] != row["correlation_id"]:
        raise WindowConflict("release lease binding does not match the immutable operation request")
    return _ReleaseWritePermit.issue(_PERMIT_MINT, store, row, context, lease, binding["leaseSeconds"], binding["deadline"])


def require_write_admission(store, authority, permit=None, *, connection=None):
    """Refuse competing Starlings writes while an authority release is active.

    This serializes cooperating Starlings commands. It cannot prevent direct Git
    or provider writes, which remain subject to provenance detection and parks.
    """
    c = connection or store.connection
    row = c.execute(
        "SELECT * FROM release_windows WHERE authority = ? "
        "AND state IN ('open', 'parked', 'closing', 'ambiguous') ORDER BY opened LIMIT 1",
        (authority,),
    ).fetchone()
    if row is None:
        if permit is not None:
            raise WindowConflict("the release permit's window is no longer unresolved")
        return
    event = audit.current()
    context = event[1] if event is not None and event[0] is store else None
    valid = (
        isinstance(permit, _ReleaseWritePermit)
        and permit._mint is _PERMIT_MINT
        and permit.store is store
        and permit.window_id == row["id"]
        and permit.authority == authority
        and permit.operation_id == row["operation_id"]
        and permit.correlation_id == row["correlation_id"]
        and permit.window_version == row["version"]
        and context is permit.audit_context
        and context is not None
        and context.method == "release.execute"
        and context.operation_id == permit.operation_id
        and context.correlation_id == permit.correlation_id
    )
    if not valid:
        raise WindowConflict(
            f"release window {row['id']} is {row['state']}; competing Starlings writes are serialized until it closes"
        )
    try:
        renewed = store.renew_in(c, permit.lease, permit.lease_seconds, permit.deadline)
    except Exception as exc:
        from .store import LeaseLost
        if isinstance(exc, LeaseLost):
            raise WindowConflict("release operation lease expired or was replaced; protected writes are refused") from exc
        raise
    object.__setattr__(permit, "lease", renewed)


@contextmanager
def heartbeat(store, permit):
    """Renew the exact operation lease while the composed release is active."""
    stopped = threading.Event()
    lost = threading.Event()
    lease_lock = threading.Lock()

    def run():
        from .store import Store
        heartbeat_store = Store(store.path, clock=store.clock)
        interval = max(0.01, min(permit.lease_seconds / 3, _HEARTBEAT_INTERVAL_MAX))
        try:
            while not stopped.wait(interval):
                try:
                    with lease_lock:
                        current_lease = permit.lease
                    with heartbeat_store.transaction() as connection:
                        renewed = heartbeat_store.renew_in(connection, current_lease, permit.lease_seconds, permit.deadline)
                    with lease_lock:
                        object.__setattr__(permit, "lease", renewed)
                except Exception:
                    lost.set()
                    return
        finally:
            heartbeat_store.close()

    thread = threading.Thread(target=run, name="starlings-release-lease", daemon=True)
    thread.start()
    try:
        yield lost
    finally:
        stopped.set()
        thread.join(timeout=max(0.1, min(permit.lease_seconds, 2)))


_OUTCOMES = ("success", "failure", "reconciled")
_MAX_EVIDENCE = 64 * 1024
_MAX_FROZEN_INPUTS = 256 * 1024


def _json(value, max_bytes=_MAX_EVIDENCE):
    try:
        encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ValueError("release-window evidence must be finite JSON") from exc
    if len(encoded.encode("utf-8")) > max_bytes:
        raise ValueError("release-window evidence exceeds the size limit")
    return encoded


def _row(row):
    if row is None:
        return None
    result = dict(row)
    result["evidence"] = json.loads(result.pop("evidence_json"))
    return result


def get(store, window_id):
    """Read a window by its stable ID."""
    return _row(store.connection.execute(
        "SELECT * FROM release_windows WHERE id = ?", (window_id,)
    ).fetchone())


def active(store, authority, target):
    """Return the active window for one exact authority/target pair, if any."""
    row = store.connection.execute(
        "SELECT * FROM release_windows WHERE authority = ? AND target = ? "
        "AND state IN ('open', 'parked', 'closing', 'ambiguous')",
        (authority, target),
    ).fetchone()
    return _row(row)


def active_for_authority(store, authority):
    """Return any unresolved window for an authority."""
    row = store.connection.execute(
        "SELECT * FROM release_windows WHERE authority = ? "
        "AND state IN ('open', 'parked', 'closing', 'ambiguous') ORDER BY opened LIMIT 1",
        (authority,),
    ).fetchone()
    return _row(row)


def frozen_inputs(store, window_id):
    """Return the canonical release inputs pinned to a window, if finalized."""
    row = store.connection.execute(
        "SELECT inputs_json, digest, frozen FROM release_window_inputs WHERE window_id = ?",
        (window_id,),
    ).fetchone()
    if row is None:
        return None
    return {"inputs": json.loads(row["inputs_json"]), "digest": row["digest"], "frozen": row["frozen"]}


def freeze_inputs(store, window_id, inputs):
    """Freeze exact release inputs once; identical retries return the stored pin."""
    if type(inputs) is not dict:
        raise ValueError("frozen release inputs must be a JSON object")
    encoded = _json(inputs, _MAX_FROZEN_INPUTS)
    snapshot = json.loads(encoded)
    digest = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
    event = audit.current()
    if event is None or event[0] is not store:
        raise audit.AuditFailure("release-window changes require an active audit scope")
    _, context = event
    with store.transaction() as connection:
        current = connection.execute("SELECT * FROM release_windows WHERE id = ?", (window_id,)).fetchone()
        if current is None:
            raise WindowConflict(f"release window {window_id} does not exist")
        if context.operation_id != current["operation_id"] or context.correlation_id != current["correlation_id"]:
            raise audit.AuditFailure("release-window input audit context does not match the window operation")
        if (snapshot.get("authority"), snapshot.get("target")) != (current["authority"], current["target"]):
            raise WindowConflict("frozen release inputs do not match the window authority and target")
        prior = connection.execute(
            "SELECT inputs_json, digest, frozen FROM release_window_inputs WHERE window_id = ?",
            (window_id,),
        ).fetchone()
        if prior is not None:
            if prior["inputs_json"] != encoded or prior["digest"] != digest:
                raise WindowConflict("release window already has different frozen inputs")
            return {"inputs": json.loads(prior["inputs_json"]), "digest": prior["digest"], "frozen": prior["frozen"], "replayed": True}
        if current["state"] != "open":
            raise WindowConflict(f"release window {window_id} cannot freeze inputs while {current['state']}")
        now = store.clock()
        audit.append(store, context, "intent", expected={
            "resource": "release-window-inputs", "releaseWindowId": window_id,
            "digest": digest, "resourceVersion": current["version"],
        }, connection=connection)
        connection.execute(
            "INSERT INTO release_window_inputs(window_id, inputs_json, digest, frozen) VALUES (?, ?, ?, ?)",
            (window_id, encoded, digest, now),
        )
        return {"inputs": snapshot, "digest": digest, "frozen": now, "replayed": False}


def _window_binding(store, row):
    found = store.connection.execute(
        "SELECT record FROM audit_events WHERE operation_id = ? AND event = 'intent' ORDER BY created DESC",
        (row["operation_id"],),
    ).fetchall()
    for event in found:
        try:
            expected = json.loads(event["record"]).get("expected", {})
        except (TypeError, ValueError):
            continue
        if expected.get("releaseWindowId") == row["id"] and expected.get("leaseBinding"):
            return expected["leaseBinding"]
    raise WindowConflict("release window has no supported immutable lease binding; manual review is required")


def begin(store, authority, target, *, operation_id, correlation_id, request_digest,
          protected_targets=(), seconds=600):
    """Open a window once; exact retries return the original durable record."""
    for value, name in ((authority, "authority"), (target, "target"),
                        (operation_id, "operation id"), (correlation_id, "correlation id"),
                        (request_digest, "request digest")):
        if type(value) is not str or not value.strip():
            raise ValueError(f"release-window {name} must be nonempty text")
    if type(seconds) is not int or not 0 < seconds <= 86400:
        raise ValueError("release operation timeout must be an integer between 1 and 86400 seconds")
    event = audit.current()
    if event is None or event[0] is not store:
        raise audit.AuditFailure("release-window changes require an active audit scope")
    _, context = event
    if context.operation_id != operation_id or context.correlation_id != correlation_id:
        raise audit.AuditFailure("release-window audit context does not match the operation")

    with store.transaction() as connection:
        prior = connection.execute(
            "SELECT * FROM release_windows WHERE operation_id = ?", (operation_id,)
        ).fetchone()
        if prior is not None:
            if (prior["authority"], prior["target"], prior["request_digest"]) != (authority, target, request_digest):
                raise WindowConflict("release operation id was reused with different window inputs")
            result = _row(prior)
            result["_lease"] = None
            result["replayed"] = True
            return result
        held = connection.execute(
            "SELECT id, state FROM release_windows WHERE authority = ? AND target = ? "
            "AND state IN ('open', 'parked', 'closing', 'ambiguous')",
            (authority, target),
        ).fetchone()
        if held is not None:
            raise WindowConflict(f"release window {held['id']} is still {held['state']}")
        now = store.clock()
        deadline = now + seconds
        for resource in protected_targets:
            lease = connection.execute(
                "SELECT owner, expires FROM leases WHERE resource = ?", (resource,),
            ).fetchone()
            if lease is not None and lease["expires"] > now:
                raise WindowConflict(
                    f"cannot open release window while Starlings command lease {resource} is held by {lease['owner']}"
                )
        identifier = "window_" + secrets.token_hex(16)
        resource = "release-window:" + identifier
        lease_seconds = min(seconds, 30)
        lease = store.acquire_in(connection, resource, operation_id, lease_seconds)
        binding = {
            "resource": resource,
            "owner": operation_id,
            "tokenDigest": hashlib.sha256(lease["token"].encode("ascii")).hexdigest(),
            "seconds": seconds,
            "leaseSeconds": lease_seconds,
            "deadline": deadline,
            "authorityDigest": hashlib.sha256(authority.encode("utf-8")).hexdigest(),
            "target": target,
            "requestDigest": request_digest,
            "correlationId": correlation_id,
            "protectedTargets": list(protected_targets),
        }
        evidence = _json({"phase": "release-started"})
        audit.append(store, context, "intent", expected={
            "resource": "release-window", "releaseWindowId": identifier,
            "authorityDigest": hashlib.sha256(authority.encode("utf-8")).hexdigest(),
            "target": target, "state": "open", "resourceVersion": 1,
            "requestDigest": request_digest,
            "protectedTargets": list(protected_targets),
            "leaseBinding": binding,
        }, connection=connection)
        connection.execute(
            "INSERT INTO release_windows "
            "(id, authority, target, operation_id, correlation_id, request_digest, state, outcome, "
            "evidence_json, version, opened, updated, closed) "
            "VALUES (?, ?, ?, ?, ?, ?, 'open', NULL, ?, 1, ?, ?, NULL)",
            (identifier, authority, target, operation_id, correlation_id, request_digest, evidence, now, now),
        )
        result = _row(connection.execute("SELECT * FROM release_windows WHERE id = ?", (identifier,)).fetchone())
        result["_lease"] = lease
        result["replayed"] = False
        return result


def _require_permit(connection, store, current, permit):
    event = audit.current()
    context = event[1] if event is not None and event[0] is store else None
    if (not isinstance(permit, _ReleaseWritePermit) or permit._mint is not _PERMIT_MINT
            or permit.store is not store or permit.window_id != current["id"]
            or permit.operation_id != current["operation_id"] or permit.authority != current["authority"]
            or permit.window_version != current["version"]
            or context is not permit.audit_context or context is None
            or context.method != "release.execute"):
        raise WindowConflict("release lifecycle change requires its bound live operation lease")
    try:
        store.check(connection, permit.lease)
        if store.clock() >= permit.deadline:
            raise WindowConflict("release operation deadline has elapsed")
    except Exception as exc:
        from .store import LeaseLost
        if isinstance(exc, LeaseLost):
            raise WindowConflict("release operation lease expired or was replaced") from exc
        raise


def transition(store, window_id, expected_version, state, *, evidence, permit=None):
    """Park or mark an uncertain window with an exact version fence."""
    if state not in ("parked", "ambiguous"):
        raise ValueError("release-window transition supports parked or ambiguous state")
    encoded = _json(evidence)
    event = audit.current()
    if event is None or event[0] is not store:
        raise audit.AuditFailure("release-window changes require an active audit scope")
    _, context = event
    with store.transaction() as connection:
        current = connection.execute("SELECT * FROM release_windows WHERE id = ?", (window_id,)).fetchone()
        if current is None:
            raise WindowConflict(f"release window {window_id} does not exist")
        if current["version"] != expected_version:
            raise StaleWindowVersion(f"release window {window_id} is version {current['version']}, not {expected_version}")
        _require_permit(connection, store, current, permit)
        if current["state"] not in ("open", state):
            raise WindowConflict(f"release window {window_id} cannot move from {current['state']} to {state}")
        if current["state"] == state:
            if current["evidence_json"] != encoded:
                raise WindowConflict("release window already has different state evidence")
            return _row(current)
        now = store.clock()
        audit.append(store, context, "intent", expected={
            "resource": "release-window", "releaseWindowId": window_id,
            "fromState": current["state"], "state": state,
            "resourceVersion": expected_version + 1,
        }, connection=connection)
        changed = connection.execute(
            "UPDATE release_windows SET state = ?, evidence_json = ?, version = version + 1, updated = ? "
            "WHERE id = ? AND version = ?",
            (state, encoded, now, window_id, expected_version),
        ).rowcount
        if changed != 1:
            raise StaleWindowVersion(f"release window {window_id} changed during transition")
        return _row(connection.execute("SELECT * FROM release_windows WHERE id = ?", (window_id,)).fetchone())


def close(store, window_id, expected_version, outcome, *, evidence, permit=None, reconciler=False):
    """Close only with an established terminal result; ambiguous needs reconciliation."""
    if outcome not in _OUTCOMES:
        raise ValueError(f"release-window terminal outcome must be one of {_OUTCOMES}")
    encoded = _json(evidence)
    event = audit.current()
    if event is None or event[0] is not store:
        raise audit.AuditFailure("release-window changes require an active audit scope")
    _, context = event
    with store.transaction() as connection:
        current = connection.execute("SELECT * FROM release_windows WHERE id = ?", (window_id,)).fetchone()
        if current is None:
            raise WindowConflict(f"release window {window_id} does not exist")
        if current["state"] == "closed":
            if current["outcome"] == outcome and current["evidence_json"] == encoded:
                return _row(current)
            raise WindowConflict(f"release window {window_id} already closed as {current['outcome']}")
        if current["version"] != expected_version:
            raise StaleWindowVersion(f"release window {window_id} is version {current['version']}, not {expected_version}")
        if outcome == "reconciled":
            _check_reconcile_permit(store, reconciler)
            _check_abandoned_fences(connection, store, current)
            claim = store.acquire_in(connection, "release-window-reconcile:" + window_id, context.operation_id, 30)
        else:
            _require_permit(connection, store, current, permit)
        if current["state"] in ("parked", "ambiguous") and outcome != "reconciled":
            raise WindowConflict(f"release window {window_id} must be reconciled before terminal outcome {outcome}")
        now = store.clock()
        audit.append(store, context, "intent", expected={
            "resource": "release-window", "releaseWindowId": window_id,
            "fromState": current["state"], "state": "closed", "outcome": outcome,
            "resourceVersion": expected_version + 1,
        }, connection=connection)
        changed = connection.execute(
            "UPDATE release_windows SET state = 'closed', outcome = ?, evidence_json = ?, "
            "version = version + 1, updated = ?, closed = ? WHERE id = ? AND version = ?",
            (outcome, encoded, now, now, window_id, expected_version),
        ).rowcount
        if changed != 1:
            raise StaleWindowVersion(f"release window {window_id} changed during completion")
        if outcome != "reconciled":
            connection.execute("DELETE FROM leases WHERE resource = ? AND owner = ? AND token = ?",
                               (permit.lease["resource"], permit.lease["owner"], permit.lease["token"]))
        else:
            connection.execute("DELETE FROM leases WHERE resource = ? AND token = ?",
                               (claim["resource"], claim["token"]))
        audit.append(store, context, "outcome", outcome="release-window-" + outcome, connection=connection)
        return _row(connection.execute("SELECT * FROM release_windows WHERE id = ?", (window_id,)).fetchone())
