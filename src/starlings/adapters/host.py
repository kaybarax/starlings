"""Host adapter contract and shared helpers for executor ``github``.

Every adapter implements the same small surface:

- ``probe()`` — confirm the adapter is usable now (the fake answers
  locally; the real adapter checks the ``gh`` CLI and its
  authentication).
- ``configure(workflow, routing)`` — register the project caller
  workflow and its allowed trigger bases and sources (idempotent).
- ``submit_job(repo, name, workflow, revision, head_sha, event,
  payload, admission=...)`` — accept one planned check for an exact commit and return
  the binding fields ``adapter``, ``host``, ``repo``, ``event``,
  ``run_id``, ``attempt``, ``workflow``, ``revision``, ``head_sha``.
- ``completion(submission)`` — the latest ``workflow_run`` completion
  event for that run id and attempt, or ``None`` while it is pending.
- ``replay(kind, **fields)`` — record a synthetic host event and report
  which registered workflows it routed to.
- ``pull_request(repo, source)`` / ``close_pull_request(repo, number,
  link)`` — PR lookup and closure used for disposition recording.
- ``event_log()`` — every recorded event, in order.

The fake adapter (``adapters.fake_github``) is the qualified offline
implementation. The real adapter (``adapters.github``) submits real
workflow dispatches through the ``gh`` CLI; it is implemented but
unqualified — no passing hosted gate has been recorded, so real event
delivery, protections and runner parity remain unproven.

Managed hosted runs pass an immutable ``HostAdmission`` from the validated
runner plan separately from mutable registration and event data. The adapter
checks all three before recording a fake run or uploading a real candidate.
"""

import json
from dataclasses import dataclass
from pathlib import Path
import re
import shutil

from ..batches import Failure, invalid
from ..contracts import Candidate
from .. import topology
from ..policy import valid_branch_name

BINDING_FIELDS = ("adapter", "host", "repo", "event", "run_id", "attempt", "workflow", "revision", "head_sha")
MANAGED_ROUTE_FIELDS = ("plan_id", "candidate_id", "target_ref", "candidate_base", "head_sha", "source")


@dataclass(frozen=True)
class HostAdmission:
    """Immutable invocation mode passed from the validated runner to a host."""

    mode: str
    route: tuple[tuple[str, str], ...] = ()

    def __post_init__(self):
        if self.mode not in ("legacy", "managed") or type(self.route) is not tuple:
            raise ValueError("host admission must use a supported mode and immutable route")
        if any(type(item) is not tuple or len(item) != 2 or any(type(value) is not str for value in item) for item in self.route):
            raise ValueError("host admission route must contain immutable string pairs")
        if len({key for key, _ in self.route}) != len(self.route):
            raise ValueError("host admission route fields must be unique")
        if self.mode == "legacy" and self.route:
            raise ValueError("legacy host admission cannot carry a managed route")

    def to_dict(self):
        return {"mode": self.mode, "route": dict(self.route)}


def binding(ctx, policy):
    """Resolve the manifest's ``[github]`` table to an adapter, or ``None``."""
    config = policy.get("github")
    if config is None:
        return None
    adapter = config.get("adapter", "fake")
    if adapter == "fake":
        from .fake_github import FakeHost

        return FakeHost(ctx.root, host=config.get("host", "fake.local"))
    if adapter == "github":
        from .github import GitHubHost

        return GitHubHost(config, ctx.root)
    raise invalid(f"github.adapter {adapter!r} is not one of fake, github")


def gate_base(policy, gate):
    managed = _managed(policy)
    if managed is not None:
        if gate not in ("staging", "release"):
            raise invalid(f"unknown hosted gate {gate!r}")
        return managed.target
    return policy["release"] if gate == "release" else policy["staging"]


def routed_gates(policy):
    return [gate for gate in ("staging", "release") if policy["gates"][gate]["scope"] != "none" and policy["gates"][gate].get("executor") == "github"]


def lane_source(batch, lane):
    return f"starlings/{batch}/lanes/{lane}"


def task_source(batch, task):
    return f"starlings/{batch}/{task}"


def pr_source(batch, kind, name):
    return lane_source(batch, name) if kind == "lane" else task_source(batch, name)


def gate_sources(policy, batch, gate, lanes, candidate=None, plan=None):
    if _managed(policy) is not None:
        route = managed_candidate_route(policy, gate, candidate, plan)
        return [route["source"]]
    if gate == "release":
        return [policy["staging"]]
    return [lane_source(batch, lane) for lane in lanes]


def registration(policy, batch, lanes, candidate=None, plan=None):
    """Caller-workflow routing table: trigger bases and allowed sources."""
    branches = sorted({gate_base(policy, gate) for gate in routed_gates(policy)})
    managed = _managed(policy)
    if managed is not None and routed_gates(policy):
        gate = getattr(plan, "gate", None)
        route = managed_candidate_route(policy, gate, candidate, plan)
        if gate not in routed_gates(policy):
            raise invalid(f"managed hosted plan gate {gate!r} is not routed to GitHub")
        return {"branches": branches, "sources": [route["source"]], "managed_candidate": route}
    sources = sorted({source for gate in routed_gates(policy) for source in gate_sources(policy, batch, gate, lanes)})
    return {"branches": branches, "sources": sources}


def submission_event(policy, batch, gate, lanes, candidate=None, plan=None):
    event = {"type": "pull_request", "action": "synchronized", "base": gate_base(policy, gate), "source": gate_sources(policy, batch, gate, lanes, candidate, plan)}
    if _managed(policy) is not None:
        route = managed_candidate_route(policy, gate, candidate, plan)
        event.update(route)
    return event


def _managed(policy):
    try:
        return topology.managed_topology(policy)
    except (TypeError, ValueError) as exc:
        raise invalid(f"invalid managed topology for hosted routing: {exc}") from exc


def managed_candidate_route(policy, gate, candidate, plan):
    """Build the closed routing identity for one validated immutable plan candidate."""
    managed = _managed(policy)
    if managed is None:
        raise invalid("managed candidate routing requires an explicit managed topology")
    if candidate is None or plan is None:
        raise Failure("blocked", "unrouted", "managed hosted checks require the validated stored candidate and plan context")
    try:
        fields = {key: candidate[key] for key in ("repository", "authority", "target", "base", "parents", "tree", "commit")}
        fields["parents"] = tuple(fields["parents"])
        core = Candidate(**fields)
        candidate_id = candidate["id"]
        target_ref = "refs/heads/" + managed.target
        if candidate_id != core.id or core.target != target_ref:
            raise ValueError("candidate identity or target differs from managed policy")
        if getattr(plan, "candidate_id", None) != candidate_id or getattr(plan, "gate", None) != gate:
            raise ValueError("plan identity or gate differs from stored candidate")
        plan_id = plan.id
        source = f"starlings/candidates/{core.commit}"
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise Failure("blocked", "unrouted", f"managed hosted candidate context is invalid: {exc}") from exc
    return {
        "plan_id": plan_id,
        "candidate_id": candidate_id,
        "target_ref": target_ref,
        "candidate_base": core.base,
        "head_sha": core.commit,
        "source": source,
    }


def invocation_admission(policy, gate, candidate, plan):
    """Freeze managed/legacy intent from the validated runner inputs."""
    if _managed(policy) is None:
        return HostAdmission("legacy")
    route = managed_candidate_route(policy, gate, candidate, plan)
    return HostAdmission("managed", tuple((key, route[key]) for key in MANAGED_ROUTE_FIELDS))


def validate_submission_admission(registered, event, head_sha, payload, admission=None):
    """Validate trusted invocation mode and the exact managed route before side effects.

    A missing context retains direct legacy adapter-call compatibility only when
    neither registration nor event carries managed intent. The trusted runner
    always passes an immutable HostAdmission, so losing either registration or
    event metadata during a known managed invocation is rejected.
    """
    if type(registered) is not dict or type(event) is not dict or type(payload) is not dict:
        raise Failure("blocked", "unrouted", "host submission routing context is malformed")
    route = registered.get("managed_candidate")
    event_has_managed = any(key in event for key in MANAGED_ROUTE_FIELDS if key != "source")
    if admission is None:
        if route is not None or event_has_managed:
            raise Failure("blocked", "unrouted", "managed host submission is missing its trusted runner admission context")
        return "legacy"
    if type(admission) is not HostAdmission:
        raise Failure("blocked", "unrouted", "host submission admission context is not the immutable runner value")
    context = admission.to_dict()
    if context["mode"] == "legacy":
        if context["route"] or route is not None or event_has_managed:
            raise Failure("blocked", "unrouted", "legacy admission cannot authorize a managed host registration or event")
        return "legacy"
    if context["mode"] != "managed" or set(context["route"]) != set(MANAGED_ROUTE_FIELDS):
        raise Failure("blocked", "unrouted", "host submission admission mode or route is malformed")
    trusted_route = context["route"]
    if route is None:
        raise Failure("blocked", "unrouted", "managed host registration lost its candidate binding")
    if type(route) is not dict or set(route) != set(MANAGED_ROUTE_FIELDS):
        raise Failure("blocked", "unrouted", "managed host registration has an invalid candidate binding")
    if route != trusted_route:
        raise Failure("blocked", "unrouted", "managed host registration differs from the trusted runner admission")
    target = route.get("target_ref")
    target_branch = target.removeprefix("refs/heads/") if type(target) is str else ""
    if (re.fullmatch(r"plan:[0-9a-f]{64}", str(route.get("plan_id"))) is None
            or re.fullmatch(r"candidate:[0-9a-f]{64}", str(route.get("candidate_id"))) is None
            or re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", str(route.get("candidate_base"))) is None
            or re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", str(route.get("head_sha"))) is None
            or len(route["candidate_base"]) != len(route["head_sha"])
            or type(target) is not str or not target.startswith("refs/heads/") or not valid_branch_name(target_branch)
            or registered.get("branches") != [target_branch]
            or registered.get("sources") != [route.get("source")]):
        raise Failure("blocked", "unrouted", "managed host registration has malformed or broadened candidate routing")
    if type(event) is not dict or any(event.get(key) != route[key] for key in MANAGED_ROUTE_FIELDS):
        raise Failure("blocked", "unrouted", "managed host event differs from its registered candidate, plan, base, or target")
    if (event.get("type") != "pull_request" or event.get("action") != "synchronized"
            or event.get("base") != route["target_ref"].removeprefix("refs/heads/")):
        raise Failure("blocked", "unrouted", "managed host event base differs from the registered target")
    if event.get("source") != route["source"] or route["source"] != f"starlings/candidates/{route['head_sha']}":
        raise Failure("blocked", "unrouted", "managed host event source differs from the exact candidate commit")
    if head_sha != route["head_sha"] or payload.get("candidate_id") != route["candidate_id"] or payload.get("plan_id") != route["plan_id"]:
        raise Failure("blocked", "unrouted", "managed host submission head, candidate, or plan differs from its registration")
    return "managed"


def candidate_lanes(c, plan_row):
    row = c.execute("SELECT lanes FROM candidates WHERE id = ?", (plan_row["candidate_id"],)).fetchone()
    return json.loads(row["lanes"]) if row is not None else []


def batch_lanes(c, batch):
    return [row["name"] for row in c.execute("SELECT name FROM lanes WHERE batch = ? ORDER BY position", (batch,)).fetchall()]


def included_tasks(c, batch, lane):
    return [row["name"] for row in c.execute("SELECT name FROM tasks WHERE batch = ? AND lane = ? AND state IN ('included', 'staged') ORDER BY seq", (batch, lane)).fetchall()]


def configure(ctx, adapter, policy, batch, candidate=None, plan=None):
    """Register the caller workflow's routing on the adapter."""
    adapter.configure(policy["github"]["workflow"], registration(policy, batch, batch_lanes(ctx.store.connection, batch), candidate, plan))


def record_dispositions(ctx, b, lanes, commit):
    """Record each lane/task PR's observed disposition when staging lands.

    For every staged lane and every included task whose conventional
    source (``starlings/<batch>/lanes/<lane>`` or ``starlings/<batch>/
    <task>``) names an adapter pull request, the observed state is
    recorded in the ``dispositions`` table: ``merged`` for a natively
    merged PR, ``closed-with-link`` when the adapter closes an open PR
    with a link to the landed commit (or it was already observed closed
    with that link), and ``closed`` for any other closed PR. Returns the
    recorded rows; adapter failures are reported per entry, never
    silently.
    """
    policy = json.loads(b["policy"])
    adapter = binding(ctx, policy)
    if adapter is None:
        return []
    c = ctx.store.connection
    repo = b["project"]
    rows = []
    items = [("lane", lane) for lane in lanes]
    for lane in lanes:
        items += [("task", task) for task in included_tasks(c, b["name"], lane)]
    for kind, name in items:
        source = pr_source(b["name"], kind, name)
        entry = {"kind": kind, "name": name, "repo": repo, "source": source}
        try:
            pr = adapter.pull_request(repo, source)
            if pr is None:
                continue
            if pr["state"] == "open":
                adapter.close_pull_request(repo, pr["number"], link=commit)
                state, link = "closed-with-link", commit
            elif pr["state"] == "merged":
                state, link = "merged", pr.get("link")
            elif pr["state"] == "closed" and pr.get("link") == commit:
                state, link = "closed-with-link", commit
            else:
                state, link = "closed", pr.get("link")
            with ctx.store.transaction() as tx:
                tx.execute("INSERT OR REPLACE INTO dispositions(batch, kind, name, repo, source, pr, state, link, head, observed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (b["name"], kind, name, repo, source, pr["number"], state, link, pr.get("head"), ctx.store.clock()))
            entry.update({"pr": pr["number"], "state": state, "link": link, "head": pr.get("head")})
        except (Failure, OSError) as exc:
            entry.update({"state": "error", "error": str(exc)})
        rows.append(entry)
    return rows


def probe(root, policy):
    """Read-only doctor section describing the configured adapter."""
    config = (policy or {}).get("github")
    result = {"configured": bool(config)}
    if not config:
        return result
    adapter = config.get("adapter", "fake")
    result.update({"adapter": adapter, "host": config.get("host"), "workflow": config.get("workflow"), "reusable_workflow": config.get("reusable_workflow"), "gates": routed_gates(policy), "offline_qualified": adapter == "fake"})
    if adapter == "fake":
        path = Path(root) / "adapters" / "fake.json"
        result["store"] = str(path)
        result["store_present"] = path.is_file()
        if path.is_file():
            try:
                store = json.loads(path.read_text(encoding="utf-8"))
                result.update({"runs": len(store.get("runs", {})), "pull_requests": len(store.get("pull_requests", {})), "events": len(store.get("events", []))})
            except (OSError, ValueError) as exc:
                result["store_error"] = str(exc)
    else:
        binary = shutil.which("gh")
        result.update({"available": binary is not None, "gh": binary, "note": "the real GitHub adapter submits checks through the gh CLI; it is implemented but unqualified until a passing hosted gate is recorded"})
    return result
