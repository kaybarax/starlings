"""Durable cooperative release-window lifecycle.

The release window is deliberately a small lifecycle record. It does not freeze
release inputs, hold staging writes, queue requests, or replace the existing
promotion/publication journals. An unresolved effect stays active until an
operator or a later recovery path can establish its outcome.
"""

from __future__ import annotations

import hashlib
import json
import secrets

from . import audit


class WindowError(RuntimeError):
    """A release-window request conflicts with durable state."""


class WindowConflict(WindowError):
    """Another release window is active, or a completion conflicts."""


class StaleWindowVersion(WindowError):
    """A caller attempted to mutate a stale release-window version."""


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


def begin(store, authority, target, *, operation_id, correlation_id, request_digest):
    """Open a window once; exact retries return the original durable record."""
    for value, name in ((authority, "authority"), (target, "target"),
                        (operation_id, "operation id"), (correlation_id, "correlation id"),
                        (request_digest, "request digest")):
        if type(value) is not str or not value.strip():
            raise ValueError(f"release-window {name} must be nonempty text")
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
        identifier = "window_" + secrets.token_hex(16)
        evidence = _json({"phase": "release-started"})
        audit.append(store, context, "intent", expected={
            "resource": "release-window", "releaseWindowId": identifier,
            "authorityDigest": hashlib.sha256(authority.encode("utf-8")).hexdigest(),
            "target": target, "state": "open", "resourceVersion": 1,
            "requestDigest": request_digest,
        }, connection=connection)
        connection.execute(
            "INSERT INTO release_windows "
            "(id, authority, target, operation_id, correlation_id, request_digest, state, outcome, "
            "evidence_json, version, opened, updated, closed) "
            "VALUES (?, ?, ?, ?, ?, ?, 'open', NULL, ?, 1, ?, ?, NULL)",
            (identifier, authority, target, operation_id, correlation_id, request_digest, evidence, now, now),
        )
        result = _row(connection.execute("SELECT * FROM release_windows WHERE id = ?", (identifier,)).fetchone())
        result["replayed"] = False
        return result


def transition(store, window_id, expected_version, state, *, evidence):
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


def close(store, window_id, expected_version, outcome, *, evidence):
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
        audit.append(store, context, "outcome", outcome="release-window-" + outcome, connection=connection)
        return _row(connection.execute("SELECT * FROM release_windows WHERE id = ?", (window_id,)).fetchone())
