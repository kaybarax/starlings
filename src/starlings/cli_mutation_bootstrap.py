"""Trusted server-side startup for the local promotion/recovery CLI adapter.

Resource ownership is resolved from validated store rows through a read-only
connection before a Context is opened, then checked again against that
Context. Caller supplied identifiers select rows; they never establish
authority or identity.
"""

from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
import sqlite3

from . import batches, migrations
from .cli_service_bootstrap import (
    BootstrapError,
    _startup_bundle,
    _private_state,
    _authority_path,
)
from .cooperative_bootstrap import (
    PRINCIPAL_ID,
    activate_configured_role_snapshot,
    activate_legacy_owner_bridge,
)
from .service import AuthorityContext, AuthorityService, InProcessClient


def _resource_authority_row(connection, command, resource_id):
    if command == "promote":
        row = connection.execute(
            "SELECT p.authority AS plan_authority, b.authority AS batch_authority "
            "FROM plans p JOIN batches b ON b.name=p.batch WHERE p.id=?",
            (resource_id,),
        ).fetchone()
        if (row is None or type(row["plan_authority"]) is not str
                or row["plan_authority"] != row["batch_authority"]):
            raise BootstrapError("the requested plan is not registered to one local authority")
        authority = row["plan_authority"]
    elif command == "recover":
        row = connection.execute(
            "SELECT authority FROM batches WHERE name=?", (resource_id,),
        ).fetchone()
        if row is None or type(row["authority"]) is not str:
            raise BootstrapError("the requested batch is not registered in this local authority")
        authority = row["authority"]
    else:
        raise BootstrapError("unsupported local mutation command")
    if not Path(authority).is_absolute():
        raise BootstrapError("the requested resource is not registered in this local authority")
    return _authority_path(Path(authority))


def _readonly_resource_authority(database, command, resource_id):
    try:
        connection = migrations.readonly_connection(database)
        try:
            return _resource_authority_row(connection, command, resource_id)
        finally:
            connection.close()
    except BootstrapError:
        raise
    except sqlite3.Error as exc:
        raise BootstrapError("the requested resource is not registered in this local authority") from exc


@contextmanager
def local_mutation_client(args, command, resource_id):
    """Create a cooperative ClientPort bound to the stored resource owner."""
    state_dir = args.state_dir
    if state_dir is None:
        from .cli import default_state
        state_dir = default_state(args.directory)
    if state_dir is None:
        raise BootstrapError("--state-dir or an existing project policy with a valid project name is required")
    state_dir = Path(state_dir).absolute()
    database, schema_version, ledger = _private_state(state_dir)
    startup = _startup_bundle(state_dir, schema_version, ledger)
    configured_authority = startup.authority

    actual_authority = _readonly_resource_authority(database, command, resource_id)
    if configured_authority is not None and configured_authority != actual_authority:
        raise BootstrapError("startup authority does not match the authority bound to this stored resource")

    try:
        with batches.Context(state_dir, args.directory, create=False) as context:
            context_authority = _resource_authority_row(
                context.store.connection, command, resource_id,
            )
            if context_authority != actual_authority:
                raise BootstrapError("startup authority does not match the authority bound to this stored resource")
            if startup.mode.source == "legacy_compat_default":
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
            authority_context = AuthorityContext(
                startup.mode,
                principal_id=PRINCIPAL_ID,
                roles=startup.roles,
                local_state_owner=True,
            )
            service = AuthorityService(context, authority_context, actual_authority)
            yield InProcessClient(service)
    except BootstrapError:
        raise
    except (OSError, ValueError, sqlite3.Error) as exc:
        raise BootstrapError("local Starlings service startup failed closed; inspect the authority configuration and state") from exc
