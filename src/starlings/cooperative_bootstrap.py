"""Trusted cooperative role snapshots and the narrow 0.2 owner bridge.

This module is deliberately startup-only.  It does not expose role mutation to
requests and it does not alter the protected-operation authority matrix.
"""

from __future__ import annotations

from dataclasses import dataclass
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat

from . import audit


PRINCIPAL_ID = "cooperative-local-owner"
LEGACY_BRIDGE_ROLES = frozenset({"policy_role", "coordinator", "staging"})
COOPERATIVE_ROLE_VOCABULARY = frozenset({
    "coordinator", "staging", "worker", "reviewer", "policy_role",
    "distinct_approver_role", "operator",
})


@dataclass(frozen=True)
class StartupBundle:
    """One validated immutable startup view shared by service consumers."""

    mode: object
    authority: Path | None
    principal_id: str = PRINCIPAL_ID
    roles: frozenset[str] = frozenset({"policy_role"})
    local_state_owner: bool = True
    configuration_schema: int | None = None

    def __post_init__(self):
        from .service import ModeConfiguration

        if not isinstance(self.mode, ModeConfiguration):
            raise ValueError("startup bundle requires trusted mode configuration")
        if self.principal_id != PRINCIPAL_ID or self.local_state_owner is not True:
            raise ValueError("cooperative startup identity is fixed")
        if type(self.roles) is not frozenset or not self.roles <= COOPERATIVE_ROLE_VOCABULARY:
            raise ValueError("cooperative startup roles are invalid")
        if self.mode.deployment_mode != "cooperative":
            raise ValueError("cooperative startup bundle cannot represent enforced mode")
        if self.authority is not None and not isinstance(self.authority, Path):
            raise ValueError("startup authority must be a resolved Path")
        if self.configuration_schema not in (None, 1, 2):
            raise ValueError("startup configuration schema is invalid")


def canonical_digest(record: dict) -> str:
    """Return the canonical SHA-256 digest used by service startup records."""
    encoded = json.dumps(record, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=True, allow_nan=False).encode("ascii")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def legacy_bridge_record(authority: Path) -> dict:
    """Build the deterministic role assignment for a proven legacy owner."""
    authority = Path(authority)
    identity = hashlib.sha256(str(authority).encode("utf-8")).hexdigest()[:24]
    return {
        "schema": 2,
        "authority": str(authority),
        "deploymentMode": "cooperative",
        "modeGeneration": "legacy-owner-bridge-" + identity,
        "cooperativeRoles": sorted(LEGACY_BRIDGE_ROLES),
    }


def _private_file(path: Path) -> bool:
    try:
        info = path.lstat()
    except OSError:
        return False
    return (stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink in (1, 2))


def _safe_existing_config(path: Path, expected: bytes) -> bool:
    """Only accept an already-created bridge record byte-for-byte."""
    try:
        path_info = path.lstat()
    except OSError:
        return False
    if (not stat.S_ISREG(path_info.st_mode) or path_info.st_uid != os.geteuid()
            or stat.S_IMODE(path_info.st_mode) != 0o600 or path_info.st_nlink not in (1, 2)):
        return False
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink not in (1, 2):
                return False
            chunks = []
            total = 0
            while True:
                chunk = os.read(fd, 4096)
                if not chunk:
                    break
                total += len(chunk)
                if total > 64 * 1024:
                    return False
                chunks.append(chunk)
            return b"".join(chunks) == expected
        finally:
            os.close(fd)
    except OSError:
        return False


def _acquire_bootstrap_lock(state_dir: Path):
    """Open a private stable advisory lock for mutation-side bridge retries."""
    path = state_dir / ".starlings-cooperative-bootstrap.lock"
    flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        fd = os.open(path, flags, 0o600)
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            os.close(fd)
            raise ValueError("bootstrap lock is not a private regular file")
        fcntl.flock(fd, fcntl.LOCK_EX)
        return fd
    except OSError as exc:
        raise ValueError("could not serialize cooperative startup") from exc


def _audit_record_matches(store, operation_id: str, *, generation: str,
                          digest: str, roles: list[str]) -> bool:
    rows = store.connection.execute(
        "SELECT event, record FROM audit_events WHERE operation_id=? ORDER BY created, rowid",
        (operation_id,),
    ).fetchall()
    if not rows:
        return False
    intents = []
    outcomes = []
    for row in rows:
        try:
            record = json.loads(row["record"])
        except (TypeError, json.JSONDecodeError):
            return False
        if row["event"] == "intent":
            intents.append(record)
        elif row["event"] == "outcome":
            outcomes.append(record)
        else:
            return False
    if len(intents) != 1 or len(outcomes) > 1:
        return False
    record = intents[0]
    if (record.get("method") != "role.grant" or record.get("principalId") != PRINCIPAL_ID
            or record.get("operationId") != operation_id
            or record.get("mode") != "cooperative" or record.get("modeGeneration") != generation
            or record.get("modeConfigurationDigest") != digest or record.get("event") != "intent"):
        return False
    expected = record.get("expected")
    evaluations = record.get("authorityEvaluations")
    if (type(expected) is not dict
            or set(expected) != {"bootstrap", "roles", "modeGeneration", "modeConfigurationDigest"}
            or expected.get("bootstrap") != "legacy-owner-role-grant"
            or expected.get("roles") != roles or expected.get("modeGeneration") != generation
            or expected.get("modeConfigurationDigest") != digest
            or record.get("requestDigest") != digest
            or record.get("authorityDecision") != "not_enforced_cooperative"
            or type(evaluations) is not list or len(evaluations) != 1):
        return False
    evaluation = evaluations[0]
    if (type(evaluation) is not dict
            or set(evaluation) != {
                "rule", "mode", "requiredAuthority", "result", "identitySource",
                "modeGeneration", "modeConfigurationDigest",
            }
            or evaluation.get("rule") != "role.grant" or evaluation.get("mode") != "cooperative"
            or evaluation.get("requiredAuthority") != "uid-0"
            or evaluation.get("result") != "not_enforced_cooperative"
            or evaluation.get("identitySource") != "cooperative-local-owner"
            or evaluation.get("modeGeneration") != generation
            or evaluation.get("modeConfigurationDigest") != digest
            or "peerUid" in evaluation):
        return False
    if outcomes:
        outcome = outcomes[0]
        for field in (
            "correlationId", "principalId", "operationId", "method", "mode",
            "modeGeneration", "modeConfigurationDigest",
        ):
            if outcome.get(field) != record.get(field):
                return False
        if (outcome.get("event") != "outcome" or outcome.get("outcome") != "completed"
                or outcome.get("authorityDecision") != "not_enforced_cooperative"):
            return False
    return True


def _append_bootstrap_intent(store, *, generation: str, digest: str,
                             roles: list[str], operation_id: str):
    from .audit import AuditContext

    existing = store.connection.execute(
        "SELECT 1 FROM audit_events WHERE operation_id=?", (operation_id,),
    ).fetchone()
    if existing:
        if not _audit_record_matches(store, operation_id, generation=generation,
                                     digest=digest, roles=roles):
            raise ValueError("legacy role-grant audit intent conflicts with this startup")
        return
    evaluation = {
        "rule": "role.grant", "mode": "cooperative", "requiredAuthority": "uid-0",
        "result": "not_enforced_cooperative", "identitySource": "cooperative-local-owner",
        "modeGeneration": generation, "modeConfigurationDigest": digest,
    }
    context = AuditContext(
        correlation_id="corr_" + operation_id.removeprefix("bootstrap_"),
        operation_id=operation_id,
        method="role.grant", principal_id=PRINCIPAL_ID, mode="cooperative",
        generation=generation, configuration_digest=digest,
        authority_evaluations=(evaluation,), authority_decision="not_enforced_cooperative",
    )
    audit.append(store, context, "intent", expected={
        "bootstrap": "legacy-owner-role-grant", "roles": roles,
        "modeGeneration": generation, "modeConfigurationDigest": digest,
    }, requestDigest=digest)


def _append_bootstrap_outcome(store, operation_id: str):
    row = store.connection.execute(
        "SELECT 1 FROM audit_events WHERE operation_id=? AND event='outcome'", (operation_id,),
    ).fetchone()
    if row:
        return
    from .audit import AuditContext

    # The trusted intent already fixes every field. Reconstruct its correlation
    # and config binding so the append-only outcome belongs to the same event.
    intent_row = store.connection.execute(
        "SELECT record FROM audit_events WHERE operation_id=? AND event='intent'", (operation_id,),
    ).fetchone()
    record = json.loads(intent_row["record"])
    context = AuditContext(
        correlation_id=record["correlationId"], operation_id=operation_id,
        method="role.grant", principal_id=PRINCIPAL_ID, mode="cooperative",
        generation=record["modeGeneration"],
        configuration_digest=record["modeConfigurationDigest"],
        authority_evaluations=tuple(record["authorityEvaluations"]),
        authority_decision="not_enforced_cooperative",
    )
    audit.append(store, context, "outcome", outcome="completed")


def activate_legacy_owner_bridge(*, state_dir, command, resource_id,
                                 expected_authority=None, store):
    """Persist and verify the exact positive-legacy role bridge.

    This owning helper independently revalidates the migrated/raw database,
    exact legacy proof, and authority registered for the selected resource
    while holding the activation lock. A caller-supplied path is only a
    cross-check. It must only be called by mutation-intent bootstrap.
    """
    from . import cli_service_bootstrap as bootstrap
    from .service import ModeConfiguration

    state_dir = Path(state_dir)
    bootstrap._private_state(state_dir)
    lock_fd = _acquire_bootstrap_lock(state_dir)
    try:
        database, version, ledger = bootstrap._private_state(state_dir)
        if not bootstrap._legacy_02_proven(version, ledger):
            raise ValueError("legacy cooperative role bridge requires exact 0.2 store proof")
        actual_authority = bootstrap._readonly_resource_authority(
            database, command, resource_id,
        )
        authority = bootstrap._authority_path(actual_authority)
        if expected_authority is not None and Path(expected_authority) != authority:
            raise ValueError("registered resource authority changed during startup")
        record = legacy_bridge_record(authority)
        digest = canonical_digest(record)
        generation = record["modeGeneration"]
        roles = sorted(LEGACY_BRIDGE_ROLES)
        encoded = json.dumps(record, sort_keys=True, separators=(",", ":"),
                             ensure_ascii=True, allow_nan=False).encode("ascii") + b"\n"
        config_path = state_dir / bootstrap.CONFIG_NAME
        operation_id = _bootstrap_operation_id(generation)
        if config_path.exists() or config_path.is_symlink():
            _recover_incomplete_config(config_path, encoded)
            if not _safe_existing_config(config_path, encoded):
                raise ValueError("existing startup configuration differs; refusing legacy bridge")
        _append_bootstrap_intent(store, generation=generation, digest=digest,
                                 roles=roles, operation_id=operation_id)
        if not (config_path.exists() or config_path.is_symlink()):
            _exclusive_config_create(config_path, encoded)
        if not _safe_existing_config(config_path, encoded):
            raise ValueError("legacy startup configuration did not verify")
        if not _audit_record_matches(store, operation_id, generation=generation,
                                     digest=digest, roles=roles):
            raise ValueError("legacy role-grant audit did not verify")
        _append_bootstrap_outcome(store, operation_id)
        if not _audit_record_matches(store, operation_id, generation=generation,
                                     digest=digest, roles=roles):
            raise ValueError("legacy role-grant audit completion did not verify")
        mode = ModeConfiguration.bootstrap({
            "deploymentMode": "cooperative", "modeGeneration": generation,
            "modeConfigurationDigest": digest,
        })
        return StartupBundle(mode, authority, roles=frozenset(roles), configuration_schema=2)
    finally:
        os.close(lock_fd)


def _bootstrap_operation_id(generation: str) -> str:
    return "bootstrap_" + hashlib.sha256(generation.encode("utf-8")).hexdigest()


def activate_configured_role_snapshot(*, state_dir, command, resource_id,
                                      expected_authority, store, expected_bundle):
    """Durably audit an explicit schema-2 role snapshot before client yield."""
    from . import cli_service_bootstrap as bootstrap

    state_dir = Path(state_dir)
    bootstrap._private_state(state_dir)
    lock_fd = _acquire_bootstrap_lock(state_dir)
    try:
        database, version, ledger = bootstrap._private_state(state_dir)
        actual_authority = bootstrap._readonly_resource_authority(
            database, command, resource_id, scoped_authority=expected_authority,
        )
        if actual_authority != Path(expected_authority):
            raise ValueError("registered resource authority changed during startup")
        config_path = state_dir / bootstrap.CONFIG_NAME
        if not (config_path.exists() or config_path.is_symlink()):
            raise ValueError("explicit cooperative role configuration disappeared")
        actual_bundle = bootstrap._startup_bundle(
            state_dir, version, ledger,
            allow_missing_authority=bootstrap._command_key(command) in bootstrap._FIRST_USE_COMMANDS,
        )
        if actual_bundle != expected_bundle or actual_bundle.authority != actual_authority:
            raise ValueError("cooperative role configuration changed during startup")
        record = bootstrap._read_config(config_path)
        if type(record) is not dict or record.get("schema") != 2:
            raise ValueError("role activation requires explicit schema-2 configuration")
        generation = actual_bundle.mode.generation
        digest = actual_bundle.mode.digest
        roles = sorted(actual_bundle.roles)
        operation_id = _bootstrap_operation_id(generation)
        _append_bootstrap_intent(store, generation=generation, digest=digest,
                                 roles=roles, operation_id=operation_id)
        if not _audit_record_matches(store, operation_id, generation=generation,
                                     digest=digest, roles=roles):
            raise ValueError("cooperative role-grant audit did not verify")
        _append_bootstrap_outcome(store, operation_id)
        if not _audit_record_matches(store, operation_id, generation=generation,
                                     digest=digest, roles=roles):
            raise ValueError("cooperative role-grant audit completion did not verify")
        return actual_bundle
    finally:
        os.close(lock_fd)


def _exclusive_config_create(path: Path, encoded: bytes):
    """Create via a private temp inode and atomic no-replace hard link."""
    digest = hashlib.sha256(encoded).hexdigest()[:24]
    temporary = path.with_name("." + path.name + ".legacy-" + digest + ".tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        fd = os.open(temporary, flags, 0o600)
    except FileExistsError:
        if not _safe_existing_config(temporary, encoded):
            raise ValueError("stale legacy startup temporary file differs")
    except OSError as exc:
        raise ValueError("could not create the private legacy startup record") from exc
    else:
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
                raise ValueError("legacy startup temporary file has unsafe metadata")
            with os.fdopen(fd, "wb", closefd=False) as stream:
                stream.write(encoded)
                stream.flush()
                os.fsync(fd)
        finally:
            os.close(fd)
    try:
        if path.exists() or path.is_symlink():
            _finish_linked_config(path, temporary, encoded)
        else:
            os.link(temporary, path, follow_symlinks=False)
            _finish_linked_config(path, temporary, encoded)
    except FileExistsError as exc:
        raise ValueError("startup configuration appeared during legacy bridge") from exc
    except OSError as exc:
        raise ValueError("could not atomically create the private legacy startup record") from exc
    directory_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


def _finish_linked_config(path: Path, temporary: Path, encoded: bytes):
    if not _safe_existing_config(path, encoded):
        raise ValueError("legacy startup record did not verify")
    if temporary.exists() or temporary.is_symlink():
        try:
            target_info = path.lstat()
            temp_info = temporary.lstat()
        except OSError as exc:
            raise ValueError("legacy startup link state is invalid") from exc
        if (target_info.st_dev != temp_info.st_dev or target_info.st_ino != temp_info.st_ino
                or not _safe_linked_temp(temporary, encoded)):
            raise ValueError("legacy startup temporary link does not match")
        os.unlink(temporary)
    if not _safe_existing_config(path, encoded):
        raise ValueError("legacy startup record metadata did not settle")


def _recover_incomplete_config(path: Path, encoded: bytes):
    """Finish only the exact temp-to-target hard-link crash window."""
    try:
        info = path.lstat()
    except OSError as exc:
        raise ValueError("startup configuration is unavailable") from exc
    if info.st_nlink == 1:
        return
    temporary = path.with_name(
        "." + path.name + ".legacy-" + hashlib.sha256(encoded).hexdigest()[:24] + ".tmp"
    )
    _finish_linked_config(path, temporary, encoded)


def _safe_linked_temp(path: Path, expected: bytes) -> bool:
    try:
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 2):
            return False
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            return os.read(fd, len(expected) + 1) == expected
        finally:
            os.close(fd)
    except OSError:
        return False
