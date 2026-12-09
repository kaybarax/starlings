"""Cross-lane task prerequisites as a directed acyclic graph.

A dependency says that one lane's task needs another lane's task first. The
rows live in ``lane_dependencies`` (store schema 19); this module is the only
writer. Lanes are the staging unit, so the graph is checked at lane level: a
new dependency that would let any lane reach itself through prerequisites is
refused and the refusal names the cycle. Work that is truly mutual belongs in
one atomic stage group, not in a cyclic graph.

``prerequisites_satisfied`` is pure: the caller (the staging flow) gathers the
active edges and the observed state of each task candidate and asks whether a
lane may stage now. It reads no store and moves no ref, so the same answer is
reproducible from the same inputs, before staging, at revalidation and after a
refresh. Independent lanes are never held back by another lane's problem.
"""

from __future__ import annotations

from dataclasses import dataclass

from . import audit, principals

DEPENDENCY_METHOD = "assignment.create"
DEPENDENCY_AUTHORITY = "coordinator"
# Observed states of one task candidate. ``integrated``: the task's work is in
# the integration target. ``staged``: it is staged into the target and not yet
# released. ``ready``: reviewed and ready to stage. ``pending``: not yet ready.
# ``parked``: stopped until an explicit resolution (for example a refresh
# conflict). ``superseded``: replaced, with no current candidate of its own.
TASK_STATES = ("integrated", "staged", "ready", "pending", "parked", "superseded")
SATISFIED_STATES = frozenset({"integrated", "staged"})
INACTIVE_DEPENDENT_STATES = frozenset({"integrated", "superseded"})


class DependencyError(ValueError):
    """A refused dependency write; ``code`` is a stable API error code."""

    def __init__(self, code, message, reason=None):
        super().__init__(message)
        self.code = code
        self.reason = reason


@dataclass(frozen=True)
class Edge:
    """``lane_id``/``task`` needs ``prerequisite_lane_id``/``prerequisite_task`` first."""

    lane_id: str
    task: str
    prerequisite_lane_id: str
    prerequisite_task: str


@dataclass(frozen=True)
class TaskState:
    lane_id: str
    task: str
    state: str


@dataclass(frozen=True)
class Decision:
    ok: bool
    reasons: tuple[dict, ...] = ()


def _nonempty(value):
    return type(value) is str and bool(value) and len(value) <= 256 and not any(ord(c) < 32 or ord(c) == 127 for c in value)


def _validate_edges(edges):
    if type(edges) is not tuple or any(not isinstance(edge, Edge) for edge in edges):
        raise ValueError("edges must be a tuple of Edge")
    for edge in edges:
        if not all(_nonempty(value) for value in (edge.lane_id, edge.task, edge.prerequisite_lane_id, edge.prerequisite_task)):
            raise ValueError("edge fields must be nonempty strings")
        if edge.lane_id == edge.prerequisite_lane_id:
            raise ValueError("a lane never depends on itself")


def _validate_tasks(tasks):
    if type(tasks) is not tuple or any(not isinstance(item, TaskState) for item in tasks):
        raise ValueError("tasks must be a tuple of TaskState")
    seen = set()
    for item in tasks:
        if not _nonempty(item.lane_id) or not _nonempty(item.task):
            raise ValueError("task state lane and task must be nonempty strings")
        if item.state not in TASK_STATES:
            raise ValueError(f"task state must be one of {', '.join(TASK_STATES)}")
        if (item.lane_id, item.task) in seen:
            raise ValueError(f"duplicate task state for {item.lane_id}/{item.task}")
        seen.add((item.lane_id, item.task))
    return {(item.lane_id, item.task): item.state for item in tasks}


def _lane_graph(edges):
    graph = {}
    for edge in edges:
        graph.setdefault(edge.lane_id, set()).add(edge.prerequisite_lane_id)
        graph.setdefault(edge.prerequisite_lane_id, set())
    return graph


def lane_cycles(edges):
    """Return each set of lanes that reach one another through prerequisites, as sorted tuples.

    An acyclic graph returns ``()``. Components are found with Tarjan's
    algorithm, iteratively so that deep graphs do not exhaust the stack.
    """
    _validate_edges(edges)
    graph = _lane_graph(edges)
    index, low, on_stack, stack, components = {}, {}, set(), [], []
    counter = 0
    for root in sorted(graph):
        if root in index:
            continue
        work = [(root, iter(sorted(graph[root])))]
        index[root] = low[root] = counter
        counter += 1
        stack.append(root)
        on_stack.add(root)
        while work:
            node, children = work[-1]
            advanced = False
            for child in children:
                if child not in index:
                    index[child] = low[child] = counter
                    counter += 1
                    stack.append(child)
                    on_stack.add(child)
                    work.append((child, iter(sorted(graph[child]))))
                    advanced = True
                    break
                if child in on_stack:
                    low[node] = min(low[node], index[child])
            if advanced:
                continue
            work.pop()
            if work:
                parent = work[-1][0]
                low[parent] = min(low[parent], low[node])
            if low[node] == index[node]:
                component = []
                while True:
                    item = stack.pop()
                    on_stack.discard(item)
                    component.append(item)
                    if item == node:
                        break
                if len(component) > 1:
                    components.append(tuple(sorted(component)))
    return tuple(sorted(components))


def _path(graph, start, goal):
    """A shortest prerequisite path from ``start`` to ``goal``, or None."""
    previous = {start: None}
    queue = [start]
    while queue:
        node = queue.pop(0)
        if node == goal:
            path = []
            while node is not None:
                path.append(node)
                node = previous[node]
            return list(reversed(path))
        for child in sorted(graph.get(node, ())):
            if child not in previous:
                previous[child] = node
                queue.append(child)
    return None


def cycle_if_added(edges, edge):
    """The lane cycle ``edge`` would close, as a list starting and ending at its lane, or None."""
    _validate_edges(edges + (edge,))
    path = _path(_lane_graph(edges), edge.prerequisite_lane_id, edge.lane_id)
    return None if path is None else [edge.lane_id, *path]


def _reason(code, edge, message, **extra):
    return {
        "code": code, "laneId": edge.lane_id, "task": edge.task,
        "prerequisiteLaneId": edge.prerequisite_lane_id, "prerequisiteTask": edge.prerequisite_task,
        "message": message, **extra,
    }


def prerequisites_satisfied(edges, tasks, lane_id, *, staging_with=frozenset()):
    """Whether ``lane_id`` may stage now with respect to its cross-lane prerequisites.

    ``edges`` is the tuple of active ``Edge`` records (see ``active_edges``),
    ``tasks`` the tuple of observed ``TaskState`` records and ``staging_with``
    the other lanes staged in the same atomic group, if any. A prerequisite is
    satisfied when its task is ``integrated`` or ``staged``, or when its lane
    is staged in the same group and its task is ``ready``. Edges of a dependent
    task that is already integrated or superseded no longer apply. Returns a
    ``Decision`` whose reasons carry the stable codes ``dependency-cycle``,
    ``prerequisite-missing``, ``prerequisite-parked``,
    ``prerequisite-superseded``, ``prerequisite-blocked`` and
    ``prerequisite-pending`` with the lane, task and prerequisite named.
    """
    _validate_edges(edges)
    states = _validate_tasks(tasks)
    if not _nonempty(lane_id):
        raise ValueError("lane_id must be a nonempty string")
    if not isinstance(staging_with, (set, frozenset)) or any(not _nonempty(item) for item in staging_with):
        raise ValueError("staging_with must be a set of lane IDs")
    cycles = lane_cycles(edges)
    on_cycle = {lane: cycle for cycle in cycles for lane in cycle}
    reasons = []
    if lane_id in on_cycle:
        cycle = on_cycle[lane_id]
        reasons.append({
            "code": "dependency-cycle", "laneId": lane_id, "lanes": list(cycle),
            "message": f"lanes {', '.join(cycle)} depend on one another; withdraw a dependency or stage them as one atomic group",
        })
    for edge in sorted(edges, key=lambda item: (item.task, item.prerequisite_lane_id, item.prerequisite_task)):
        if edge.lane_id != lane_id or states.get((edge.lane_id, edge.task)) in INACTIVE_DEPENDENT_STATES:
            continue
        name = f"{edge.prerequisite_lane_id}/{edge.prerequisite_task}"
        state = states.get((edge.prerequisite_lane_id, edge.prerequisite_task))
        if state is None:
            reasons.append(_reason("prerequisite-missing", edge, f"prerequisite {name} has no candidate the authority knows of"))
        elif state in SATISFIED_STATES:
            continue
        elif state == "ready" and edge.prerequisite_lane_id in staging_with:
            continue
        elif state == "parked":
            reasons.append(_reason("prerequisite-parked", edge, f"prerequisite {name} is parked and must be resolved first", state=state))
        elif state == "superseded":
            reasons.append(_reason("prerequisite-superseded", edge, f"prerequisite {name} was superseded and has no current candidate; re-declare the dependency on its replacement", state=state))
        elif edge.prerequisite_lane_id in on_cycle:
            reasons.append(_reason("prerequisite-blocked", edge, f"prerequisite {name} is on a dependency cycle ({', '.join(on_cycle[edge.prerequisite_lane_id])})", state=state))
        else:
            reasons.append(_reason("prerequisite-pending", edge, f"prerequisite {name} is {state} and not yet staged or integrated", state=state))
    return Decision(not reasons, tuple(reasons))


def evaluate(edges, tasks, lanes):
    """Decide every lane in ``lanes`` independently; one lane's problem never blocks another."""
    return {lane: prerequisites_satisfied(edges, tasks, lane) for lane in lanes}


# Store-backed writes and reads.


def _edge(row):
    return Edge(row["lane_id"], row["task"], row["prerequisite_lane_id"], row["prerequisite_task"])


def active_edges(store, authority=None):
    """The active (not withdrawn) dependency edges, optionally of one authority, in a stable order."""
    rows = store.connection.execute(
        "SELECT d.* FROM lane_dependencies d JOIN lane_identities l ON l.id = d.lane_id "
        "WHERE d.withdrawn IS NULL AND (? IS NULL OR l.authority = ?) "
        "ORDER BY d.lane_id, d.task, d.prerequisite_lane_id, d.prerequisite_task",
        (authority, authority),
    ).fetchall()
    return tuple(_edge(row) for row in rows)


def _audit(store, connection, context, edge, outcome, reason=None, *, allowed=True):
    record = principals.audit_context(context, DEPENDENCY_METHOD, context.principal_id, DEPENDENCY_AUTHORITY, allowed)
    fields = {"laneId": edge.lane_id, "task": edge.task, "prerequisiteLaneId": edge.prerequisite_lane_id,
              "prerequisiteTask": edge.prerequisite_task, "outcome": outcome}
    if reason is not None:
        fields["reason"] = reason
    return audit.append(store, record, "lane-dependency", connection=connection, **fields)


def _refuse(store, context, edge, error, *, allowed=True):
    with store.transaction() as connection:
        _audit(store, connection, context, edge, "denied", f"{error.reason or error.code}: {error}"[:512], allowed=allowed)
    raise error


def add_dependency(store, context, *, lane_id, task, prerequisite_lane_id, prerequisite_task):
    """Record that ``lane_id``/``task`` needs ``prerequisite_lane_id``/``prerequisite_task`` first.

    Requires the ``coordinator`` role (dependencies are declared with
    assignments). Both lanes must exist under the same authority. A
    dependency that would close a lane cycle is refused with reason
    ``dependency-cycle`` and the cycle named; a withdrawn dependency is not
    re-declared (reason ``dependency-withdrawn``). An identical active
    dependency is returned unchanged. Every write and refusal is audited.
    """
    edge = Edge(lane_id, task, prerequisite_lane_id, prerequisite_task)
    if not all(_nonempty(value) for value in (lane_id, task, prerequisite_lane_id, prerequisite_task)):
        raise DependencyError("invalid_request", "lane, task and prerequisite must be nonempty strings without control characters")
    if DEPENDENCY_AUTHORITY not in context.roles:
        _refuse(store, context, edge, DependencyError("policy_denied", "declaring a lane dependency requires the coordinator role"), allowed=False)
    if lane_id == prerequisite_lane_id:
        _refuse(store, context, edge, DependencyError("invalid_request", "a lane never depends on itself; order tasks within a lane instead", "self-dependency"))
    error = None
    with store.transaction() as connection:
        lanes = {row["id"]: row["authority"] for row in connection.execute(
            "SELECT id, authority FROM lane_identities WHERE id IN (?, ?)", (lane_id, prerequisite_lane_id))}
        existing = connection.execute(
            "SELECT * FROM lane_dependencies WHERE lane_id = ? AND task = ? AND prerequisite_lane_id = ? AND prerequisite_task = ?",
            (lane_id, task, prerequisite_lane_id, prerequisite_task),
        ).fetchone()
        if lane_id not in lanes or prerequisite_lane_id not in lanes:
            missing = lane_id if lane_id not in lanes else prerequisite_lane_id
            error = DependencyError("invalid_request", f"unknown lane {missing!r}", "unknown-lane")
        elif lanes[lane_id] != lanes[prerequisite_lane_id]:
            error = DependencyError("invalid_request", "a dependency joins lanes of one authority only", "cross-authority")
        elif existing is not None and existing["withdrawn"] is None:
            return dict(existing)
        elif existing is not None:
            error = DependencyError("invalid_request", "this dependency was withdrawn and is not re-declared; declare it on a new task", "dependency-withdrawn")
        else:
            cycle = cycle_if_added(active_edges(store, lanes[lane_id]), edge)
            if cycle is not None:
                error = DependencyError(
                    "invalid_request",
                    f"the dependency would close the lane cycle {' -> '.join(cycle)}; stage mutually dependent lanes as one atomic group instead",
                    "dependency-cycle",
                )
            else:
                _audit(store, connection, context, edge, "recorded")
                connection.execute(
                    "INSERT INTO lane_dependencies(lane_id, task, prerequisite_lane_id, prerequisite_task, created, withdrawn) VALUES (?, ?, ?, ?, ?, NULL)",
                    (lane_id, task, prerequisite_lane_id, prerequisite_task, store.clock()),
                )
                return dict(connection.execute(
                    "SELECT * FROM lane_dependencies WHERE lane_id = ? AND task = ? AND prerequisite_lane_id = ? AND prerequisite_task = ?",
                    (lane_id, task, prerequisite_lane_id, prerequisite_task),
                ).fetchone())
    _refuse(store, context, edge, error)


def withdraw_dependency(store, context, *, lane_id, task, prerequisite_lane_id, prerequisite_task):
    """Withdraw one active dependency (coordinator); the row is kept with its withdrawal time."""
    edge = Edge(lane_id, task, prerequisite_lane_id, prerequisite_task)
    if DEPENDENCY_AUTHORITY not in context.roles:
        _refuse(store, context, edge, DependencyError("policy_denied", "withdrawing a lane dependency requires the coordinator role"), allowed=False)
    with store.transaction() as connection:
        row = connection.execute(
            "SELECT * FROM lane_dependencies WHERE lane_id = ? AND task = ? AND prerequisite_lane_id = ? AND prerequisite_task = ?",
            (lane_id, task, prerequisite_lane_id, prerequisite_task),
        ).fetchone()
        if row is not None and row["withdrawn"] is None:
            _audit(store, connection, context, edge, "withdrawn")
            connection.execute(
                "UPDATE lane_dependencies SET withdrawn = ? WHERE lane_id = ? AND task = ? AND prerequisite_lane_id = ? AND prerequisite_task = ?",
                (store.clock(), lane_id, task, prerequisite_lane_id, prerequisite_task),
            )
            return dict(connection.execute(
                "SELECT * FROM lane_dependencies WHERE lane_id = ? AND task = ? AND prerequisite_lane_id = ? AND prerequisite_task = ?",
                (lane_id, task, prerequisite_lane_id, prerequisite_task),
            ).fetchone())
    _refuse(store, context, edge, DependencyError("missing_dependency", "no active dependency matches", "unknown-dependency"))
