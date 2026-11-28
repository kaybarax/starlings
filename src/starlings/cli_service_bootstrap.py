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

from . import batches, gitops
from .service import AuthorityContext, AuthorityService, InProcessClient, ModeConfiguration
from .store import MIGRATION_NAMES, SCHEMA_VERSION


CONFIG_NAME = "starlings-service.json"
_CONFIG_FIELDS = {"schema", "authority", "deploymentMode", "modeGeneration"}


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


def _private_state(state_dir):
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
    # This read-only opening is solely to distinguish an existing supported
    # store from a fresh/unknown directory before Context can initialize it.
    uri = database.resolve(strict=True).as_uri() + "?mode=ro"
    try:
        connection = sqlite3.connect(uri, uri=True)
        try:
            rows = connection.execute("SELECT version FROM schema_version").fetchall()
            if len(rows) != 1 or type(rows[0][0]) is not int or rows[0][0] != SCHEMA_VERSION:
                _fail("local Starlings state schema is unsupported; refusing CLI service startup")
            tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if not {"schema_migrations", "batches", "plans", "runs", "receipts"}.issubset(tables):
                _fail()
            ledger = connection.execute("SELECT version,name FROM schema_migrations ORDER BY version").fetchall()
        finally:
            connection.close()
    except (sqlite3.Error, OSError):
        _fail("local Starlings state schema is unsupported; refusing CLI service startup")
    return database, ledger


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


def _legacy_02_proven(ledger):
    # 0.2.0 shipped store schema 6. The first ledger row `7/create-migration-ledger`
    # is written only by the defined 6 -> 7 migration. Fresh schema-7+ stores
    # carry an initialize-schema-N marker instead and do not pass this test.
    expected = [(version, "create-migration-ledger" if version == 7 else MIGRATION_NAMES[version - 1])
                for version in range(7, SCHEMA_VERSION + 1)]
    return ledger == expected


def _configuration(state_dir, ledger):
    path = Path(state_dir) / CONFIG_NAME
    if path.exists() or path.is_symlink():
        if not _private_file(path):
            _fail()
        try:
            raw = path.read_bytes()
            value = _read_json_no_duplicates(raw)
        except (OSError, UnicodeError, ValueError, json.JSONDecodeError):
            _fail()
        if type(value) is not dict or set(value) != _CONFIG_FIELDS or value.get("schema") != 1:
            _fail()
        if raw != _canonical(value) + b"\n":
            _fail("local service configuration must be canonical JSON")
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
    if _legacy_02_proven(ledger):
        return ModeConfiguration.bootstrap(None, existing_legacy_schema1=True), None
    _fail("local service configuration is required for this authority")


def _resource_authority(context, command, resource_id):
    connection = context.store.connection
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
    _, ledger = _private_state(state_dir)
    mode, configured_authority = _configuration(state_dir, ledger)
    try:
        with batches.Context(state_dir, args.directory, create=False) as context:
            actual_authority = _resource_authority(context, command, resource_id)
            if configured_authority is not None and configured_authority.resolve(strict=True) != actual_authority:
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
