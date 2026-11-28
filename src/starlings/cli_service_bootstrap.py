"""Trusted startup for the local, cooperative schema-1 CLI compatibility port.

``starlings-service.json`` is operator startup configuration under the private
state root. It is not read from a project checkout or a CLI request. Newer
enforced authorities require the future authenticated local service connector
and are deliberately rejected by this in-process factory.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import threading
from types import SimpleNamespace

from . import batches, gitops, migrations, store as store_module
from .cooperative_bootstrap import (
    COOPERATIVE_ROLE_VOCABULARY,
    PRINCIPAL_ID,
    StartupBundle,
    activate_configured_role_snapshot,
    activate_legacy_owner_bridge,
)
from .service import AuthorityContext, AuthorityService, InProcessClient, ModeConfiguration
from .store import MIGRATION_NAMES, SCHEMA_VERSION


CONFIG_NAME = "starlings-service.json"
_CONFIG_FIELDS_V1 = {"schema", "authority", "deploymentMode", "modeGeneration"}
_CONFIG_FIELDS_V2 = _CONFIG_FIELDS_V1 | {"cooperativeRoles"}
_MAX_CONFIG_BYTES = 64 * 1024


class BootstrapError(ValueError):
    """Safe local-service startup failure."""


def _fail(message="local service configuration is required or invalid"):
    raise BootstrapError(message)


def _read_json_no_duplicates(raw):
    def pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs)


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def _private_file(path):
    try:
        info = path.lstat()
    except OSError:
        return False
    return (stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1)


def _private_state_paths(state_dir):
    root = Path(state_dir)
    try:
        info = root.lstat()
    except OSError:
        _fail()
    if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077):
        _fail()
    database = root / "starlings.db"
    if not _private_file(database):
        _fail("existing private Starlings state is required; run the documented setup first")
    for name in ("mirrors", "worktrees"):
        item = root / name
        try:
            child = item.lstat()
        except OSError:
            _fail("existing private Starlings state is required; run the documented setup first")
        if (not stat.S_ISDIR(child.st_mode) or stat.S_ISLNK(child.st_mode)
                or child.st_uid != os.geteuid() or stat.S_IMODE(child.st_mode) & 0o077):
            _fail()
    return database


def _private_state(state_dir):
    """Validate existing state through the migration framework's read-only path."""
    database = _private_state_paths(state_dir)
    try:
        connection = migrations.readonly_connection(database)
        try:
            version = store_module._validate_database(connection)
            integrity = connection.execute("PRAGMA integrity_check").fetchone()
            if integrity is None or integrity[0] != "ok":
                _fail("local Starlings state failed integrity validation")
            ledger = ([(row["version"], row["name"]) for row in connection.execute(
                "SELECT version,name FROM schema_migrations ORDER BY version",
            )] if version >= 7 else [])
        finally:
            connection.close()
    except (sqlite3.Error, OSError, ValueError):
        _fail("local Starlings state schema is unsupported; refusing CLI service startup")
    return database, version, ledger


def _authority_path(path):
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts:
        _fail()
    try:
        for component in (path, *path.parents):
            info = component.lstat()
            if stat.S_ISLNK(info.st_mode):
                _fail()
        info = path.lstat()
    except OSError:
        _fail("the configured authority path is unavailable")
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or not gitops.is_bare(path):
        _fail("the configured authority must be an operator-owned local bare repository")
    return path.resolve(strict=True)


def _legacy_02_proven(version, ledger):
    # 0.2.0 shipped store schema 6. A raw, structurally validated v6 store is
    # direct positive evidence. After migration begins, the 6->7 step records
    # `create-migration-ledger`; only its exact known prefix is accepted. A
    # freshly initialized schema N has initialize-schema-N and is not legacy.
    if version == 6:
        return ledger == []
    if type(version) is not int or version < 7 or version > SCHEMA_VERSION:
        return False
    expected = [(item, "create-migration-ledger" if item == 7 else MIGRATION_NAMES[item - 1])
                for item in range(7, version + 1)]
    return ledger == expected


def _read_config(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        _fail()
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                or info.st_size > _MAX_CONFIG_BYTES):
            _fail()
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(_MAX_CONFIG_BYTES + 1)
        if len(raw) > _MAX_CONFIG_BYTES:
            _fail()
        try:
            value = _read_json_no_duplicates(raw.decode("utf-8"))
        except (UnicodeError, ValueError, json.JSONDecodeError):
            _fail()
        return value
    finally:
        os.close(fd)


def _configuration(state_dir, version, ledger):
    """Compatibility pair backed by the complete immutable startup snapshot."""
    bundle = _startup_bundle(state_dir, version, ledger)
    return bundle.mode, bundle.authority


def _startup_bundle(state_dir, version, ledger):
    path = Path(state_dir) / CONFIG_NAME
    if path.exists() or path.is_symlink():
        value = _read_config(path)
        if type(value) is not dict or type(value.get("schema")) is not int:
            _fail()
        schema = value["schema"]
        fields = _CONFIG_FIELDS_V1 if schema == 1 else _CONFIG_FIELDS_V2 if schema == 2 else None
        if fields is None or set(value) != fields:
            _fail()
        authority = value.get("authority")
        generation = value.get("modeGeneration")
        mode = value.get("deploymentMode")
        if (type(authority) is not str or not Path(authority).is_absolute()
                or type(generation) is not str or not generation.strip()
                or mode not in ("cooperative", "enforced")):
            _fail()
        # This in-process adapter has no authenticated IPC. Never downgrade an
        # explicitly enforced authority to cooperative mode.
        if mode != "cooperative":
            _fail("enforced authority requires the authenticated local service connector")
        digest = "sha256:" + hashlib.sha256(_canonical(value)).hexdigest()
        mode_configuration = ModeConfiguration.bootstrap({
            "deploymentMode": mode,
            "modeGeneration": generation,
            "modeConfigurationDigest": digest,
        })
        roles = frozenset({"policy_role"})
        if schema == 2:
            raw_roles = value.get("cooperativeRoles")
            if (type(raw_roles) is not list or any(type(role) is not str for role in raw_roles)
                    or len(raw_roles) != len(set(raw_roles))
                    or not set(raw_roles) <= COOPERATIVE_ROLE_VOCABULARY):
                _fail("cooperative role configuration is invalid")
            roles = frozenset(raw_roles)
        return StartupBundle(
            mode_configuration, _authority_path(Path(authority)), roles=roles,
            configuration_schema=schema,
        )
    if _legacy_02_proven(version, ledger):
        return StartupBundle(
            ModeConfiguration.bootstrap(None, existing_legacy_schema1=True), None,
            roles=frozenset({"policy_role"}),
        )
    _fail("local service configuration is required for this authority")


def _resource_authority_row(connection, command, resource_id):
    if command == "plan":
        row = connection.execute("SELECT authority FROM batches WHERE name=?", (resource_id,)).fetchone()
    elif command == "promote":
        row = connection.execute(
            "SELECT p.authority AS plan_authority, b.authority AS batch_authority "
            "FROM plans p JOIN batches b ON b.name=p.batch WHERE p.id=?",
            (resource_id,),
        ).fetchone()
        if (row is None or type(row["plan_authority"]) is not str
                or row["plan_authority"] != row["batch_authority"]):
            _fail("the requested plan is not registered to one local authority")
        row = {"authority": row["plan_authority"]}
    elif command == "run":
        row = connection.execute(
            "SELECT p.authority FROM plans p WHERE p.id=?", (resource_id,),
        ).fetchone()
    elif command == "recover":
        row = connection.execute("SELECT authority FROM batches WHERE name=?", (resource_id,)).fetchone()
    elif command == "cancel":
        row = connection.execute(
            "SELECT p.authority FROM runs r JOIN plans p ON p.id=r.plan_id WHERE r.id=?", (resource_id,),
        ).fetchone()
    elif command == "check":
        row = connection.execute("SELECT authority FROM receipts WHERE id=?", (resource_id,)).fetchone()
    else:
        _fail()
    if row is None or type(row["authority"]) is not str or not Path(row["authority"]).is_absolute():
        _fail("the requested resource is not registered in this local authority")
    return _authority_path(Path(row["authority"]))


def _resource_authority(context, command, resource_id):
    return _resource_authority_row(context.store.connection, command, resource_id)


def _readonly_resource_authority(database, command, resource_id):
    try:
        connection = migrations.readonly_connection(database)
        try:
            return _resource_authority_row(connection, command, resource_id)
        finally:
            connection.close()
    except sqlite3.Error:
        _fail("the requested resource is not registered in this local authority")


@contextmanager
def local_quality_client(args, command, resource_id):
    """Open one trusted local ClientPort bound to the actual stored resource."""
    state_dir = args.state_dir
    if state_dir is None:
        # The CLI's helper derives the state root from the existing policy.
        from .cli import default_state
        state_dir = default_state(args.directory)
    if state_dir is None:
        _fail("--state-dir or an existing project policy with a valid project name is required")
    state_dir = Path(state_dir).absolute()
    database, schema_version, ledger = _private_state(state_dir)
    startup = _startup_bundle(state_dir, schema_version, ledger)
    configured_authority = startup.authority
    actual_authority = _readonly_resource_authority(database, command, resource_id)
    if configured_authority is not None and configured_authority != actual_authority:
        _fail("startup authority does not match the authority bound to this stored resource")
    try:
        with batches.Context(state_dir, args.directory, create=False) as context:
            context_authority = _resource_authority(context, command, resource_id)
            if context_authority != actual_authority:
                _fail("startup authority does not match the authority bound to this stored resource")
            if command == "check":
                # Receipt evaluation is a role-free read. Its artifact/audit
                # writes are ordinary result persistence, not grant intent.
                startup = replace(startup, roles=frozenset())
            elif startup.mode.source == "legacy_compat_default":
                startup = activate_legacy_owner_bridge(
                    state_dir=state_dir, command=command, resource_id=resource_id,
                    expected_authority=actual_authority, store=context.store,
                )
            elif startup.configuration_schema == 2:
                startup = activate_configured_role_snapshot(
                    state_dir=state_dir, command=command, resource_id=resource_id,
                    expected_authority=actual_authority, store=context.store,
                    expected_bundle=startup,
                )
            # The cooperative 0.2 owner could plan, run and verify its local
            # checks. This role means only the single OS state owner in the
            # cooperative model; no distinct approver or root persona is added.
            authority_context = AuthorityContext(
                startup.mode, principal_id=PRINCIPAL_ID,
                roles=startup.roles, local_state_owner=True,
            )
            service = AuthorityService(context, authority_context, actual_authority)
            yield InProcessClient(service)
    except BootstrapError:
        raise
    except (OSError, ValueError, sqlite3.Error) as exc:
        raise BootstrapError("local service startup failed closed; inspect the authority configuration and state") from exc


class _ReadOnlyStore:
    """Minimal Store-shaped facade backed by SQLite query-only mode."""

    def __init__(self, connection):
        self.connection = connection
        self._operation_lock = threading.RLock()


def _inspection_resource_authority(connection, args):
    """Derive a legacy inspection binding only from its stored resource row."""
    kind = getattr(args, "resource_kind", None)
    if kind == "operation":
        row = connection.execute(
            "SELECT * FROM operations WHERE id = ?", (getattr(args, "handle", None),),
        ).fetchone()
        if row is None:
            _fail("the requested operation is not registered in this local state")
        from . import service_inspection
        service = SimpleNamespace(context=SimpleNamespace(store=_ReadOnlyStore(connection)))
        authority = service_inspection._request_authority(service, row)
    elif kind == "release-window":
        window_id = getattr(args, "window_id", None)
        active = getattr(args, "active", False)
        target = getattr(args, "target", None)
        if window_id is not None:
            rows = connection.execute(
                "SELECT DISTINCT authority FROM release_windows WHERE id = ?", (window_id,),
            ).fetchall()
        elif active and target is not None:
            rows = connection.execute(
                "SELECT DISTINCT authority FROM release_windows WHERE target = ? "
                "AND state IN ('open','parked','closing','ambiguous') ORDER BY authority LIMIT 2",
                (target,),
            ).fetchall()
        elif active:
            rows = connection.execute(
                "SELECT DISTINCT authority FROM release_windows "
                "WHERE state IN ('open','parked','closing','ambiguous') ORDER BY authority LIMIT 2",
            ).fetchall()
        else:
            _fail("a legacy release-window inspection needs a stored window selector")
        if len(rows) > 1:
            _fail("legacy inspection authority is ambiguous; use explicit startup configuration")
        authority = rows[0]["authority"] if rows else None
    else:
        _fail("legacy inspection requires a stored operation or release-window selector")
    if type(authority) is not str or not Path(authority).is_absolute():
        _fail("the requested inspection resource is not registered in this local state")
    return _authority_path(Path(authority))


@contextmanager
def local_inspection_client(args):
    """Open a role-free inspection client without writable state setup.

    Inspection rejects old schemas rather than invoking migration or normal
    ``batches.Context`` setup, both of which can change files on read paths.
    The service's inspection handlers use only the exposed query connection.
    """
    state_dir = args.state_dir
    if state_dir is None:
        from .cli import default_state
        state_dir = default_state(args.directory)
    if state_dir is None:
        _fail("--state-dir or an existing project policy with a valid project name is required")
    state_dir = Path(state_dir).absolute()
    database = _private_state_paths(state_dir)
    connection = None
    try:
        connection = migrations.readonly_connection(database)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA query_only = ON")
        # The first schema read establishes this transaction's WAL snapshot.
        # Keep it open through schema validation, authority binding, resource
        # lookup, and projection so concurrent commits cannot mix row versions.
        connection.execute("BEGIN")
        schema_version = store_module._validate_database(connection)
        integrity = connection.execute("PRAGMA integrity_check").fetchone()
        if integrity is None or integrity[0] != "ok":
            _fail("local Starlings state failed integrity validation")
        ledger = ([(row["version"], row["name"]) for row in connection.execute(
            "SELECT version,name FROM schema_migrations ORDER BY version",
        )] if schema_version >= 7 else [])
        if schema_version != SCHEMA_VERSION:
            _fail("read-only inspection requires the current state schema; run the documented migration first")
        startup = _startup_bundle(state_dir, schema_version, ledger)
        configured_authority = startup.authority
        if configured_authority is None:
            configured_authority = _inspection_resource_authority(connection, args)
        store = _ReadOnlyStore(connection)
        context = SimpleNamespace(store=store)
        authority_context = AuthorityContext(
            startup.mode, principal_id=PRINCIPAL_ID,
            roles=frozenset(), local_state_owner=True,
        )
        service = AuthorityService(context, authority_context, configured_authority)
        yield InProcessClient(service)
    except BootstrapError:
        raise
    except (OSError, ValueError, sqlite3.Error):
        _fail("read-only local service startup failed closed; inspect the authority configuration and state")
    finally:
        if connection is not None:
            if connection.in_transaction:
                connection.rollback()
            connection.close()
