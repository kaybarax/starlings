"""Versioned authority topology selector helpers.

The policy module owns validation; this module is the stable consumer boundary
for callers that need to resolve physical target refs.
"""

from .policy import ManagedTopology, effective_targets, managed_topology
from .refs import HEADS_PREFIX, MAX_PHYSICAL_REF_CODEPOINTS, require_heads_ref


def managed_target_ref(policy):
    """Project a managed branch name to its single physical heads ref."""
    selected = managed_topology(policy)
    if selected is None:
        return None
    target_ref = f"{HEADS_PREFIX}{selected.target}"
    return require_heads_ref(
        target_ref, field="managed.target",
        max_codepoints=MAX_PHYSICAL_REF_CODEPOINTS,
    )


__all__ = ("ManagedTopology", "effective_targets", "managed_target_ref", "managed_topology")
