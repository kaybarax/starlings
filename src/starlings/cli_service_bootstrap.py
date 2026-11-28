"""Trusted startup for the local, cooperative schema-1 CLI compatibility port.

``starlings-service.json`` is operator startup configuration under the private
state root. It is not read from a project checkout or a CLI request. Newer
enforced authorities require the future authenticated local service connector
and are deliberately rejected by this in-process factory.
"""

from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import threading
from types import SimpleNamespace

from . import batches, gitops, migrations, store as store_module
from .service import AuthorityContext, AuthorityService, InProcessClient, ModeConfiguration
from .store import MIGRATION_NAMES, SCHEMA_VERSION


CONFIG_NAME = "starlings-service.json"
_CONFIG_FIELDS = {"schema", "authority", "deploymentMode", "modeGeneration"}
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


def _inspection_readonly_connection(database):
    """Open without creating SQLite WAL/shm sidecars on a read path."""
    wal = Path(str(database) + "-wal")
    shm = Path(str(database) + "-shm")
    if wal.exists():
        # A live WAL database has already created its shared-memory index. If
        # that index is absent, fail closed instead of letting SQLite create it.
        if not shm.is_file() or shm.is_symlink():
            _fail("read-only inspection cannot safely open a WAL without its existing shared-memory index")
        query = "?mode=ro"
    else:
        # Immutable mode reads the checkpointed main database without opening
        # WAL/shm sidecars, including SQLite databases whose header remembers WAL.
        query = "?mode=ro&immutable=1"
    connection = sqlite3.connect(
        Path(database).resolve(strict=True).as_uri() + query,
        uri=True, timeout=30, isolation_level=None,
    )
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA busy_timeout = 30000")
    return connection


def _private_state(state_dir, *, readonly_connection_factory=migrations.readonly_connection):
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
    # Validate through the migration framework's read-only path before Context
    # can migrate or initialize the store.
    try:
        connection = readonly_connection_factory(database)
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
    path = Path(state_dir) / CONFIG_NAME
    if path.exists() or path.is_symlink():
        value = _read_config(path)
        if (type(value) is not dict or set(value) != _CONFIG_FIELDS
                or type(value.get("schema")) is not int or value["schema"] != 1):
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
        return ModeConfiguration.bootstrap({
            "deploymentMode": mode,
            "modeGeneration": generation,
            "modeConfigurationDigest": digest,
        }), _authority_path(Path(authority))
    if _legacy_02_proven(version, ledger):
        return ModeConfiguration.bootstrap(None, existing_legacy_schema1=True), None
    _fail("local service configuration is required for this authority")


def _resource_authority_row(connection, command, resource_id):
    if command == "plan":
        row = connection.execute("SELECT authority FROM batches WHERE name=?", (resource_id,)).fetchone()
    elif command == "run":
        row = connection.execute(
            "SELECT p.authority FROM plans p WHERE p.id=?", (resource_id,),
        ).fetchone()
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
    mode, configured_authority = _configuration(state_dir, schema_version, ledger)
    actual_authority = _readonly_resource_authority(database, command, resource_id)
    if configured_authority is not None and configured_authority != actual_authority:
        _fail("startup authority does not match the authority bound to this stored resource")
    try:
        with batches.Context(state_dir, args.directory, create=False) as context:
            context_authority = _resource_authority(context, command, resource_id)
            if context_authority != actual_authority:
                _fail("startup authority does not match the authority bound to this stored resource")
            # The cooperative 0.2 owner could plan, run and verify its local
            # checks. This role means only the single OS state owner in the
            # cooperative model; no distinct approver or root persona is added.
            authority_context = AuthorityContext(
                mode, principal_id="cooperative-local-owner",
                roles=frozenset({"policy_role"}), local_state_owner=True,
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


@contextmanager
def local_inspection_client(args):
    """Open an explicitly configured service client without writable state setup.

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
    database, schema_version, ledger = _private_state(
        state_dir, readonly_connection_factory=_inspection_readonly_connection,
    )
    if schema_version != SCHEMA_VERSION:
        _fail("read-only inspection requires the current state schema; run the documented migration first")
    mode, configured_authority = _configuration(state_dir, schema_version, ledger)
    if configured_authority is None:
        _fail("read-only inspection requires an explicit configured authority")
    connection = None
    try:
        connection = _inspection_readonly_connection(database)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA query_only = ON")
        store = _ReadOnlyStore(connection)
        context = SimpleNamespace(store=store)
        authority_context = AuthorityContext(
            mode, principal_id="cooperative-local-owner",
            roles=frozenset({"policy_role"}), local_state_owner=True,
        )
        service = AuthorityService(context, authority_context, configured_authority)
        yield InProcessClient(service)
    except BootstrapError:
        raise
    except (OSError, ValueError, sqlite3.Error):
        _fail("read-only local service startup failed closed; inspect the authority configuration and state")
    finally:
        if connection is not None:
            connection.close()
