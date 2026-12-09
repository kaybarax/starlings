"""Durable lane model: batch lifecycle rules under rolling lanes.

The rules here are pure: callers gather the observed state (release windows,
queued stage requests and per-lane facts) and these functions decide whether a
batch may end, what carries into the next batch and whether the state is an
aligned batch boundary. They read no store and move no ref. The contract is
documented in docs/lane-model.md.
"""

from __future__ import annotations

from dataclasses import dataclass

MODES = ("batch", "managed")


@dataclass(frozen=True)
class LaneState:
    """Observed facts about one lane at the moment a batch is evaluated.

    ``integrated`` means the lane tip is the integration target head or one of
    its ancestors, so the lane holds no work the target lacks.
    ``open_assignments`` counts assigned or handed-off tasks whose work is not
    yet in the lane tip. ``stage_pending`` means a stage request or staged
    candidate for the lane has not reached a terminal outcome.
    """

    lane_id: str
    tip: str
    integrated: bool
    open_assignments: int = 0
    parked: bool = False
    stage_pending: bool = False


@dataclass(frozen=True)
class BatchState:
    """Observed batch-level facts; ``release_head`` equals the integration head under trunk-only."""

    mode: str
    integration_head: str
    release_head: str
    lanes: tuple[LaneState, ...] = ()
    active_windows: int = 0
    queued_stage_requests: int = 0


@dataclass(frozen=True)
class Decision:
    ok: bool
    reasons: tuple[dict, ...] = ()


def _count(value):
    return type(value) is int and value >= 0


def _validate(state):
    if not isinstance(state, BatchState):
        raise ValueError("expected a BatchState")
    if state.mode not in MODES:
        raise ValueError(f"lane mode must be one of {', '.join(MODES)}")
    for name in ("integration_head", "release_head"):
        value = getattr(state, name)
        if type(value) is not str or not value:
            raise ValueError(f"{name} must be a nonempty object ID")
    if not _count(state.active_windows) or not _count(state.queued_stage_requests):
        raise ValueError("window and request counts must be nonnegative integers")
    if type(state.lanes) is not tuple:
        raise ValueError("lanes must be a tuple of LaneState")
    seen = set()
    for item in state.lanes:
        if not isinstance(item, LaneState):
            raise ValueError("lanes must be a tuple of LaneState")
        if type(item.lane_id) is not str or not item.lane_id:
            raise ValueError("lane ID must be a nonempty string")
        if item.lane_id in seen:
            raise ValueError(f"duplicate lane {item.lane_id!r}")
        seen.add(item.lane_id)
        if type(item.tip) is not str or not item.tip:
            raise ValueError("lane tip must be a nonempty object ID")
        if type(item.integrated) is not bool or type(item.parked) is not bool or type(item.stage_pending) is not bool:
            raise ValueError("integrated, parked and stage_pending must be booleans")
        if not _count(item.open_assignments):
            raise ValueError("assignment counts must be nonnegative integers")


def _end_reasons(state):
    reasons = []
    if state.active_windows:
        reasons.append({"code": "active-release-window"})
    if state.queued_stage_requests:
        reasons.append({"code": "queued-stage-request"})
    reasons.extend({"code": "lane-stage-pending", "laneId": item.lane_id} for item in state.lanes if item.stage_pending)
    return reasons


def batch_end(state: BatchState) -> Decision:
    """Whether a batch may end now.

    A batch ends only when no release window is active, no stage request is
    queued and no lane has a stage in flight. Unintegrated, parked or assigned
    lane work does not hold a batch open: in managed mode it carries into the
    next batch, and in batch mode it stays on the old batch's refs.
    """
    _validate(state)
    reasons = _end_reasons(state)
    return Decision(not reasons, tuple(reasons))


def carry_over(state: BatchState) -> tuple[dict, ...]:
    """Describe what each lane carries into the next batch.

    Managed lanes all carry: identity, tip, open assignments and parked state.
    Readiness is bound to an exact tip and target head, so it is reset and must
    be re-established against the next batch's pinned head. Batch lanes never
    carry.
    """
    if not batch_end(state).ok:
        raise ValueError("the batch cannot end yet, so nothing carries")
    if state.mode == "batch":
        return ()
    return tuple({
        "laneId": item.lane_id,
        "tip": item.tip,
        "work": "integrated" if item.integrated else "unintegrated",
        "openAssignments": item.open_assignments,
        "parked": item.parked,
        "readiness": "reset",
    } for item in state.lanes)


def aligned_boundary(state: BatchState) -> Decision:
    """Whether the state is an aligned batch boundary.

    An aligned boundary is a batch end at which every lane is fully
    integrated and quiet (no unintegrated tip, open assignment, park or
    pending stage) and the release target has caught up with the integration
    target. Every lane of the next batch then starts from the same head with
    nothing carried but identity and history.
    """
    _validate(state)
    reasons = _end_reasons(state)
    if state.release_head != state.integration_head:
        reasons.append({"code": "release-behind-integration"})
    for item in state.lanes:
        if not item.integrated:
            reasons.append({"code": "lane-unintegrated", "laneId": item.lane_id})
        if item.open_assignments:
            reasons.append({"code": "lane-open-assignments", "laneId": item.lane_id})
        if item.parked:
            reasons.append({"code": "lane-parked", "laneId": item.lane_id})
    return Decision(not reasons, tuple(reasons))


def mode_change_allowed(state: BatchState) -> Decision:
    """Switching the lane mode is allowed only at an aligned batch boundary."""
    return aligned_boundary(state)
