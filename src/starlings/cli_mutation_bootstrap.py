"""Compatibility wrapper around the shared trusted resource-client factory."""

from __future__ import annotations

from .cli_service_bootstrap import BootstrapError, local_resource_client


def local_mutation_client(args, command, resource_id=None):
    """Preserve the promotion/recovery adapter API while sharing startup."""
    return local_resource_client(args, command, resource_id, access="mutation")


__all__ = ["BootstrapError", "local_mutation_client"]
