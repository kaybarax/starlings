"""Versioned authority topology selector helpers.

The policy module owns validation; this module is the stable consumer boundary
for callers that need to resolve physical target refs.
"""

from .policy import ManagedTopology, effective_targets, managed_topology


def managed_target_ref(policy):
    """Project a managed branch name to its single physical heads ref."""
    selected = managed_topology(policy)
    if selected is None:
        return None
    return f"refs/heads/{selected.target}"


__all__ = ("ManagedTopology", "effective_targets", "managed_target_ref", "managed_topology")
