"""Versioned authority topology selector helpers.

The policy module owns validation; this module is the stable consumer boundary
for callers that need to resolve physical target refs.
"""

from .policy import ManagedTopology, effective_targets, managed_topology

__all__ = ("ManagedTopology", "effective_targets", "managed_topology")
