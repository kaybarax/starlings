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
# The authority-scoped selector of the pre-1.1 managed-lane client port.
LANE_PORT_COMMAND = "lanes.port"
_CONFIG_FIELDS_V1 = {"schema", "authority", "deploymentMode", "modeGeneration"}
_CONFIG_FIELDS_V2 = _CONFIG_FIELDS_V1 | {"cooperativeRoles"}
_MAX_CONFIG_BYTES = 64 * 1024


class BootstrapError(ValueError):
    """Safe local-service startup failure."""


# Refusals name the missing first-use step without echoing private paths.
_SETUP_HINT = (
    "create or fix the operator startup record starlings-service.json (operator-owned, "
    "mode 0600, no symlinks) in the private state directory (operator-owned, mode 0700) "
    "as described in docs/local-service-bootstrap.md, then run `starlings signer init` "
    "if the state store does not exist yet"
)
_MISSING_RECORD = (
    "local service configuration is required: the state directory has no operator "
    "startup record starlings-service.json; " + _SETUP_HINT
)
_STORE_HINT = (
    "existing private Starlings state is required: run `starlings signer init` to create "
    "the state store in the state directory (see docs/local-service-bootstrap.md), then retry"
)


def _fail(message="local service configuration is required or invalid; " + _SETUP_HINT):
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
        record = root / CONFIG_NAME
        _fail(_STORE_HINT if record.exists() or record.is_symlink() else _MISSING_RECORD)
    for name in ("mirrors", "worktrees"):
        item = root / name
        try:
            child = item.lstat()
        except OSError:
            _fail(_STORE_HINT)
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


def _authority_endpoint(path, *, allow_missing=False):
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts:
        _fail()
    try:
        for component in path.parents:
            info = component.lstat()
            if stat.S_ISLNK(info.st_mode):
                _fail()
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode):
            _fail()
    except OSError:
        if not (allow_missing and not path.exists() and not path.is_symlink()):
            _fail("the configured authority path is unavailable")
    try:
        info = path.lstat()
    except FileNotFoundError:
        if not allow_missing:
            _fail("the configured authority path is unavailable")
        try:
            parent = path.parent.resolve(strict=True)
            parent_info = parent.lstat()
        except OSError:
            _fail("the configured authority parent is unavailable")
        if (not stat.S_ISDIR(parent_info.st_mode) or stat.S_ISLNK(parent_info.st_mode)
                or parent_info.st_uid != os.geteuid() or not os.access(parent, os.W_OK)
                or stat.S_IMODE(parent_info.st_mode) & 0o022
                or path.name in ("", ".", "..")):
            _fail("the configured authority parent is not a safe writable directory")
        return parent / path.name
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or not gitops.is_bare(path):
        _fail("the configured authority must be an operator-owned local bare repository")
    return path.resolve(strict=True)


def _authority_path(path):
    return _authority_endpoint(path)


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


def _startup_bundle(state_dir, version, ledger, *, allow_missing_authority=False):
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
            mode_configuration, _authority_endpoint(
                Path(authority), allow_missing=allow_missing_authority,
            ), roles=roles,
            configuration_schema=schema,
        )
    if _legacy_02_proven(version, ledger):
        return StartupBundle(
            ModeConfiguration.bootstrap(None, existing_legacy_schema1=True), None,
            roles=frozenset({"policy_role"}),
        )
    _fail(_MISSING_RECORD)


_AUTHORITY_SCOPED_COMMANDS = frozenset({
    "policy.trust", "authority.sync", "authority.publish", "authority.discard",
    "release.execute", "provenance.baseline.set", "history.accept_out_of_band",
    "release.advance", "authority.fence.get", LANE_PORT_COMMAND,
})
_FIRST_USE_COMMANDS = frozenset({"authority.sync", "release.execute", "authority.fence.get"})
_ROLE_FREE_EVALUATIONS = frozenset({"check", "receipt.check"})


def _default_client(context, authority_context, authority):
    return InProcessClient(AuthorityService(context, authority_context, authority))


def _command_key(command):
    aliases = {
        "plan": "quality.plan", "run": "quality.run", "cancel": "quality.cancel",
        "check": "receipt.check", "promote": "promotion.promote",
        "recover": "recovery.reconcile", "release": "release.execute",
        "recovery.window.reconcile": "recovery.reconcile",
    }
    return aliases.get(command, command)


def _one_authority(rows, message):
    authorities = set()
    for row in rows:
        value = row["authority"]
        if type(value) is not str or not Path(value).is_absolute():
            _fail(message)
        authorities.add(value)
    if len(authorities) != 1:
        _fail(message)
    return _authority_path(Path(next(iter(authorities))))


def _registered_legacy_authority(connection):
    rows = connection.execute(
        "SELECT authority FROM trusted_policies UNION SELECT authority FROM batches ORDER BY authority",
    ).fetchall()
    return _one_authority(rows, "legacy startup needs one registered local authority")


def _resource_authority_row(connection, command, resource_id, *, scoped_authority=None):
    """Resolve only closed public selectors to their stored authority."""
    selector = command
    command = _command_key(command)
    if command in _AUTHORITY_SCOPED_COMMANDS:
        if scoped_authority is not None:
            return _authority_endpoint(
                Path(scoped_authority), allow_missing=command in _FIRST_USE_COMMANDS,
            )
        return _registered_legacy_authority(connection)
    if type(resource_id) is not str or not resource_id:
        _fail("the requested resource is not registered in this local authority")

    row = None
    if selector == "recovery.window.reconcile":
        row = connection.execute(
            "SELECT authority FROM release_windows WHERE id = ?", (resource_id,),
        ).fetchone()
    elif command in {"quality.plan", "candidate.stage", "release.enqueue", "recovery.reconcile", "recovery.resolve"}:
        row = connection.execute("SELECT authority FROM batches WHERE name=?", (resource_id,)).fetchone()
    elif command in {"quality.run", "approval.create", "promotion.promote"}:
        row = connection.execute(
            "SELECT p.authority AS authority, b.authority AS batch_authority "
            "FROM plans p JOIN batches b ON b.name=p.batch WHERE p.id=?", (resource_id,),
        ).fetchone()
        if row is not None and row["authority"] != row["batch_authority"]:
            _fail("the requested plan is not registered to one local authority")
    elif command == "approval.revoke":
        row = connection.execute(
            "SELECT p.authority AS authority, b.authority AS batch_authority "
            "FROM approvals a JOIN plans p ON p.id=a.plan_id JOIN batches b ON b.name=p.batch "
            "WHERE a.id=?", (resource_id,),
        ).fetchone()
        if row is not None and row["authority"] != row["batch_authority"]:
            _fail("the requested approval is not registered to one local authority")
    elif command == "test_weakening.approve":
        row = connection.execute(
            "SELECT p.authority AS authority, b.authority AS batch_authority "
            "FROM plans p JOIN batches b ON b.name=p.batch WHERE p.id=?", (resource_id,),
        ).fetchone()
        if row is not None and row["authority"] != row["batch_authority"]:
            _fail("the requested plan is not registered to one local authority")
    elif command == "test_weakening.revoke":
        rows = connection.execute(
            "SELECT DISTINCT p.authority AS authority, b.authority AS batch_authority "
            "FROM test_weakening_approvals g "
            "JOIN plan_weakening_comparisons pc ON pc.comparison_id=g.comparison_id "
            "JOIN plans p ON p.id=pc.plan_id AND p.candidate_id=g.candidate_id "
            "JOIN batches b ON b.name=p.batch WHERE g.id=? ORDER BY p.authority", (resource_id,),
        ).fetchall()
        if not rows or len(rows) != 1 or rows[0]["authority"] != rows[0]["batch_authority"]:
            _fail("the requested weakening grant is not bound to one local authority")
        row = rows[0]
    elif command == "quality.cancel":
        row = connection.execute(
            "SELECT p.authority AS authority, b.authority AS batch_authority "
            "FROM runs r JOIN plans p ON p.id=r.plan_id JOIN batches b ON b.name=p.batch WHERE r.id=?",
            (resource_id,),
        ).fetchone()
        if row is not None and row["authority"] != row["batch_authority"]:
            _fail("the requested run is not registered to one local authority")
    elif command == "receipt.check":
        row = connection.execute(
            "SELECT r.authority AS authority, p.authority AS plan_authority, b.authority AS batch_authority "
            "FROM receipts r JOIN plans p ON p.id=r.plan_id JOIN batches b ON b.name=p.batch WHERE r.id=?",
            (resource_id,),
        ).fetchone()
        if row is not None and (row["authority"] != row["plan_authority"]
                                or row["authority"] != row["batch_authority"]):
            _fail("the requested receipt is not registered to one local authority")
    else:
        _fail("unsupported local resource selector")

    if row is None:
        _fail("the requested resource is not registered in this local authority")
    authority = row["authority"]
    if type(authority) is not str or not Path(authority).is_absolute():
        _fail("the requested resource is not registered in this local authority")
    return _authority_path(Path(authority))


def _resource_authority(context, command, resource_id, *, scoped_authority=None):
    return _resource_authority_row(
        context.store.connection, command, resource_id, scoped_authority=scoped_authority,
    )


def _readonly_resource_authority(database, command, resource_id, *, scoped_authority=None):
    try:
        connection = migrations.readonly_connection(database)
        try:
            return _resource_authority_row(
                connection, command, resource_id, scoped_authority=scoped_authority,
            )
        finally:
            connection.close()
    except sqlite3.Error:
        _fail("the requested resource is not registered in this local authority")


@contextmanager
def _readonly_connection(database):
    connection = migrations.readonly_connection(database)
    connection.row_factory = sqlite3.Row
    try:
        connection.execute("PRAGMA query_only = ON")
        connection.execute("BEGIN")
        yield connection
    finally:
        if connection.in_transaction:
            connection.rollback()
        connection.close()


def _match_optional_cli_authority(args, actual_authority, *, allow_missing):
    supplied = getattr(args, "authority", None)
    if supplied is None:
        return
    candidate = _authority_endpoint(Path(supplied), allow_missing=allow_missing)
    if candidate != actual_authority:
        _fail("--authority must match trusted startup authority")


@contextmanager
def local_resource_client(args, command, resource_id=None, *, access="mutation", client_factory=None):
    """Yield a trusted ClientPort bound to one stored resource or authority.

    Read access pins validation, binding, and projection to a query-only
    snapshot. Receipt checking remains a persisted evaluation and uses mutation
    access while retaining the service's role-free check semantics.
    ``client_factory(context, authority_context, authority)`` builds the
    client for that same trusted startup (default: the authority service's
    ``InProcessClient``; the pre-1.1 lane port passes its own).
    """
    client_factory = client_factory or _default_client
    if access not in {"read", "mutation"}:
        _fail("unsupported local resource access mode")
    command_key = _command_key(command)
    if command_key in _AUTHORITY_SCOPED_COMMANDS and resource_id is not None:
        _fail("authority-scoped commands do not accept a resource selector")
    state_dir = args.state_dir
    if state_dir is None:
        # The CLI's helper derives the state root from the existing policy.
        from .cli import default_state
        state_dir = default_state(args.directory)
    if state_dir is None:
        _fail("--state-dir or STARLINGS_STATE_DIR is required (or provide an existing project policy with a valid project name)")
    state_dir = Path(state_dir).absolute()

    if access == "read":
        database = _private_state_paths(state_dir)
        try:
            with _readonly_connection(database) as connection:
                schema_version = store_module._validate_database(connection)
                integrity = connection.execute("PRAGMA integrity_check").fetchone()
                if integrity is None or integrity[0] != "ok":
                    _fail("local Starlings state failed integrity validation")
                if schema_version != SCHEMA_VERSION:
                    _fail("read-only local service requires the current state schema")
                ledger = [(row["version"], row["name"]) for row in connection.execute(
                    "SELECT version,name FROM schema_migrations ORDER BY version",
                )]
                startup = _startup_bundle(
                    state_dir, schema_version, ledger,
                    allow_missing_authority=command_key in _FIRST_USE_COMMANDS,
                )
                if command_key in _AUTHORITY_SCOPED_COMMANDS:
                    actual_authority = startup.authority or _registered_legacy_authority(connection)
                else:
                    actual_authority = _resource_authority_row(connection, command, resource_id)
                    if startup.authority is not None and startup.authority != actual_authority:
                        _fail("startup authority does not match the authority bound to this stored resource")
                _match_optional_cli_authority(
                    args, actual_authority, allow_missing=command_key in _FIRST_USE_COMMANDS,
                )
                readonly_context = SimpleNamespace(
                    store=_ReadOnlyStore(connection), root=state_dir,
                    directory=Path(args.directory).resolve(strict=True),
                )
                authority_context = AuthorityContext(
                    startup.mode, principal_id=PRINCIPAL_ID,
                    roles=frozenset(), local_state_owner=True,
                )
                yield client_factory(readonly_context, authority_context, actual_authority)
        except BootstrapError:
            raise
        except (OSError, ValueError, sqlite3.Error) as exc:
            raise BootstrapError("read-only local service startup failed closed; inspect the authority configuration and state") from exc
        return

    database, schema_version, ledger = _private_state(state_dir)
    first_use = command_key in _FIRST_USE_COMMANDS
    startup = _startup_bundle(state_dir, schema_version, ledger, allow_missing_authority=first_use)
    configured_authority = startup.authority
    if command_key in _AUTHORITY_SCOPED_COMMANDS:
        if configured_authority is not None:
            actual_authority = configured_authority
        else:
            with _readonly_connection(database) as connection:
                actual_authority = _registered_legacy_authority(connection)
    else:
        actual_authority = _readonly_resource_authority(database, command, resource_id)
        if configured_authority is not None and configured_authority != actual_authority:
            _fail("startup authority does not match the authority bound to this stored resource")
    _match_optional_cli_authority(args, actual_authority, allow_missing=first_use)
    try:
        with batches.Context(state_dir, args.directory, create=False) as context:
            if command_key in _AUTHORITY_SCOPED_COMMANDS:
                context_authority = configured_authority or _registered_legacy_authority(context.store.connection)
            else:
                context_authority = _resource_authority(context, command, resource_id)
            if context_authority != actual_authority:
                _fail("startup authority does not match the authority bound to this stored resource")
            if command_key in _ROLE_FREE_EVALUATIONS:
                # A receipt evaluation persists its result artifact without
                # requesting bootstrap role activation.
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
            yield client_factory(context, authority_context, actual_authority)
    except BootstrapError:
        raise
    except (OSError, ValueError, sqlite3.Error) as exc:
        raise BootstrapError("local service startup failed closed; inspect the authority configuration and state") from exc


@contextmanager
def local_quality_client(args, command, resource_id):
    """Compatibility wrapper for existing quality command adapters."""
    with local_resource_client(args, command, resource_id, access="mutation") as client:
        yield client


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


@contextmanager
def local_lane_client(args, *, access="mutation"):
    """Yield the pre-1.1 managed-lane ``LaneClient`` bound to the trusted startup authority and roles.

    The same trusted startup as every other converted command: the authority
    comes from the operator startup record (or the one registered legacy
    authority), never from the request, and the account roles from its
    ``cooperativeRoles``. Read access is role-free and query-only.
    """
    from .service_lanes import LaneClient, LaneService

    def factory(context, authority_context, authority):
        return LaneClient(LaneService(context, authority_context, authority))

    with local_resource_client(args, LANE_PORT_COMMAND, None, access=access, client_factory=factory) as client:
        yield client
