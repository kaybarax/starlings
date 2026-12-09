import re
import tomllib
from dataclasses import dataclass
from collections.abc import Mapping

from .refs import valid_branch_name as _valid_branch_name

PRESETS = ("release-only", "combined-lanes-release", "each-lane-release", "every-task-lane-release")


RESOURCE = re.compile(r"[a-z0-9][a-z0-9._-]{0,62}")
IMAGE = re.compile(r"[a-z0-9][a-z0-9._/:-]*@sha256:[0-9a-f]{64}")
REUSABLE = re.compile(r"[^\s@]+@[0-9a-f]{40}")
REQUIRES = re.compile(r">=\d{1,4}\.\d{1,4}(\.\d{1,4})?")
UPSTREAM = re.compile(r"(/|file:///|https://|ssh://)\S+|([A-Za-z0-9_.-]+@)?[A-Za-z0-9][A-Za-z0-9.-]*:\S+")
VARIABLE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
WORKFLOW = re.compile(r"\.github/workflows/[a-zA-Z0-9][a-zA-Z0-9._-]*\.(yml|yaml)")


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class ManagedTopology:
    """Explicit, versioned selector for a managed authority topology."""

    schema: int
    topology: str
    target: str


@dataclass(frozen=True)
class LaneMode:
    """Explicit, versioned lane mode; ``batch`` is the unchanged 0.2 default.

    ``publication`` names where lane refs live: ``none`` for batch lanes,
    which never leave the authority's private ``refs/starlings`` namespace;
    ``authority`` for managed lanes held by a local-bare authority; and
    ``mirror`` for managed lanes that the authority also publishes upstream.
    """

    mode: str
    schema: int | None
    publication: str

    @property
    def managed(self):
        return self.mode == "managed"


def require(condition, path, message):
    if not condition:
        raise PolicyError(f"{path}: {message}")


def table(value, path, required, optional=()):
    require(type(value) is dict, path, "expected a table")
    require(not (set(value) - set(required) - set(optional)), path, f"unknown fields: {sorted(set(value) - set(required) - set(optional))}")
    require(set(required) <= set(value), path, f"required fields: {', '.join(required)}")


def text(value, path):
    require(type(value) is str and bool(value.strip()) and not any(ord(c) < 32 or ord(c) == 127 for c in value), path, "expected a nonempty string without control characters")


def choice(value, path, choices):
    require(type(value) is str and value in choices, path, f"expected one of {', '.join(choices)}")


def valid_branch_name(value):
    return _valid_branch_name(value)


def managed_topology(policy: Mapping) -> ManagedTopology | None:
    """Return the validated managed selector, or None for legacy policy bytes.

    Callers must not infer a topology from branch names or remote layout. The
    helper deliberately does not treat malformed selectors as legacy policy.
    """
    require(isinstance(policy, Mapping), "policy", "expected a table")
    if "managed" not in policy:
        return None
    require(type(policy.get("schema")) is int and policy["schema"] == 2, "managed", "the [managed] selector requires policy schema 2")
    managed = policy["managed"]
    table(managed, "managed", ("schema", "topology", "target"))
    require(type(managed["schema"]) is int and managed["schema"] == 1, "managed.schema", "only integer managed schema version 1 is supported")
    choice(managed["topology"], "managed.topology", ("trunk-only",))
    require(valid_branch_name(managed["target"]), "managed.target", "expected a valid Git branch name, for example main")
    require("staging" not in policy and "release" not in policy, "managed", "trunk-only policy must omit staging and release")
    return ManagedTopology(managed["schema"], managed["topology"], managed["target"])


def lane_mode(policy: Mapping) -> LaneMode:
    """Return the validated lane mode; absence of ``[lanes]`` is batch mode.

    The managed-lane opt-in is orthogonal to the ``[managed]`` topology
    selector: it chooses how lanes live and are published, not which targets
    exist. It is never inferred from branch names or remote layout, and a
    malformed selector is never treated as the default.
    """
    require(isinstance(policy, Mapping), "policy", "expected a table")
    if "lanes" not in policy:
        return LaneMode("batch", None, "none")
    require(type(policy.get("schema")) is int and policy["schema"] == 2, "lanes", "the [lanes] selector requires policy schema 2")
    lanes = policy["lanes"]
    require(type(lanes) is dict, "lanes", "expected a table")
    require("schema" in lanes, "lanes", "required fields: schema, mode")
    require(type(lanes.get("schema")) is int and lanes.get("schema") in (1, 2), "lanes.schema", "only integer lanes schema versions 1 and 2 are supported")
    # Schema 2 adds the optional reviewer-independence keys; schema 1 keeps
    # its exact closed shape.
    table(lanes, "lanes", ("schema", "mode"), LANE_REVIEW_KEYS if lanes["schema"] == 2 else ())
    choice(lanes["mode"], "lanes.mode", ("managed",))
    _lane_review(lanes)
    authority = policy.get("authority")
    publication = "mirror" if isinstance(authority, Mapping) and authority.get("mode") == "mirror" else "authority"
    return LaneMode(lanes["mode"], lanes["schema"], publication)


REVIEWER_INDEPENDENCE = ("session", "harness", "human")
LANE_REVIEW_GATES = ("task", "staging")
LANE_REVIEW_KEYS = ("task_reviewer", "staging_reviewer", "human_reviewers")


@dataclass(frozen=True)
class LaneReviewPolicy:
    """Reviewer independence per lane review gate (decision ST-D16).

    ``session``: a separate session (a different principal and session from
    every author) qualifies; ``harness``: the reviewer's harness label must
    differ from every author's; ``human``: the reviewer must be an account
    principal named in ``human_reviewers``. The author's own principal or
    session never qualifies under any level. Task reviews use ``task``;
    group reviews and conflict-resolution reviews use ``staging``.
    """

    task: str = "session"
    staging: str = "session"
    human_reviewers: tuple[str, ...] = ()

    def level(self, gate):
        require(gate in LANE_REVIEW_GATES, "gate", f"expected one of {', '.join(LANE_REVIEW_GATES)}")
        return getattr(self, gate)


def _lane_review(lanes):
    for gate in LANE_REVIEW_GATES:
        if f"{gate}_reviewer" in lanes:
            choice(lanes[f"{gate}_reviewer"], f"lanes.{gate}_reviewer", REVIEWER_INDEPENDENCE)
    humans = lanes.get("human_reviewers", [])
    if "human_reviewers" in lanes:
        strings(humans, "lanes.human_reviewers")
    require(bool(humans) or all(lanes.get(f"{gate}_reviewer") != "human" for gate in LANE_REVIEW_GATES), "lanes.human_reviewers",
            "a gate that requires a human reviewer needs at least one named human reviewer principal")


def lane_review_policy(policy: Mapping) -> LaneReviewPolicy:
    """The validated reviewer-independence policy; the default is ``session`` for every gate.

    Absence of ``[lanes]``, and ``[lanes]`` schema 1, give the default. Only
    ``[lanes]`` schema 2 can raise a gate to ``harness`` or ``human``.
    """
    mode = lane_mode(policy)
    if mode.schema != 2:
        return LaneReviewPolicy()
    lanes = policy["lanes"]
    return LaneReviewPolicy(lanes.get("task_reviewer", "session"), lanes.get("staging_reviewer", "session"),
                            tuple(lanes.get("human_reviewers", ())))


def effective_targets(policy: Mapping) -> tuple[str, ...]:
    """Return the configured physical targets without aliasing or deduplication."""
    managed = managed_topology(policy)
    if managed is not None:
        return (managed.target,)
    require(isinstance(policy, Mapping), "policy", "expected a table")
    return (policy["release"], policy["staging"])


def gate_required(policy: Mapping, name: str) -> bool:
    """Whether the policy's ``name`` gate is a protected gate that only ``promote`` may pass.

    A gate whose scope is not ``none``, or that requires approvals, is
    protected (the rule ``stage`` applies to the staging gate). Fails closed: a
    gate that cannot be read counts as protected.
    """
    try:
        gate = policy["gates"][name]
        scope, approvals = gate["scope"], gate.get("approvals", 0)
    except (KeyError, TypeError, AttributeError):
        return True
    if type(scope) is not str or type(approvals) is not int:
        return True
    return scope != "none" or approvals != 0


def strings(value, path, nonempty=True):
    require(type(value) is list and (bool(value) or not nonempty), path, "expected an array of strings" + (" with at least one entry" if nonempty else ""))
    for i, item in enumerate(value):
        text(item, f"{path}[{i}]")
    require(len(value) == len(set(value)), path, "duplicate entries are not allowed")


def validate_port_binding(data):
    """Validate and return the explicit port binding without checking other policy fields.

    This narrow helper also lets planning validate an untrusted candidate's
    binding interpretation without adopting or validating its other policy
    settings.
    """
    require(type(data) is dict, "policy", "expected a table")
    if "port" not in data:
        return None
    require(type(data.get("schema")) is int and data["schema"] == 2, "port", "the [port] binding requires policy schema 2")
    table(data["port"], "port", ("schema", "argv"))
    require(type(data["port"]["schema"]) is int and data["port"]["schema"] == 1, "port.schema", "only integer port binding schema version 1 is supported")
    argv = data["port"]["argv"]
    require(type(argv) is list and bool(argv), "port.argv", "expected a nonempty argv array, not a shell command")
    for i, arg in enumerate(argv):
        require(type(arg) is str and "\x00" not in arg and (i != 0 or bool(arg.strip())), f"port.argv[{i}]", "expected a string without NUL; executable must be nonempty")
    return data["port"]


def validate(data):
    is_managed = type(data) is dict and "managed" in data
    required = ("schema", "project", "fully_verified_release", "authority", "gates", "checks", "limits")
    if not is_managed:
        required += ("staging", "release")
    table(data, "policy", required, ("assembly", "selection", "artifacts", "exclusive", "guest", "github", "environment", "identity", "requires_starlings", "port", "retry", "managed", "lanes"))
    require(type(data["schema"]) is int and data["schema"] in (1, 2), "schema", "only integer schema versions 1 and 2 are supported")
    managed = managed_topology(data)
    lane_mode(data)
    require(data["schema"] != 1 or "port" not in data, "port", "the [port] binding requires policy schema 2")
    if "port" in data:
        validate_port_binding(data)
    if "retry" in data:
        require(data["schema"] == 2, "retry", "the retry contract requires policy schema 2")
        from .retries import validate_policy as validate_retry_policy
        try:
            validate_retry_policy(data["retry"])
        except ValueError as exc:
            raise PolicyError(str(exc)) from exc
        require("dependency_unavailable" not in data["retry"]["classes"] or "port" in data, "retry.classes", "dependency_unavailable requires a configured check port")
    text(data["project"], "project")
    if "requires_starlings" in data:
        wanted = data["requires_starlings"]
        require(type(wanted) is str and bool(REQUIRES.fullmatch(wanted)), "requires_starlings", 'expected a minimum version such as ">=0.2" or ">=0.2.1"')
        from . import __version__
        need, have = version_tuple(wanted[2:]), version_tuple(__version__)
        require(have >= need, "requires_starlings", f"this policy needs starlings {wanted}, but starlings {__version__} is installed; upgrade starlings")
    if managed is None:
        for key in ("staging", "release"):
            value = data[key]
            text(value, key)
            require(valid_branch_name(value), key, "expected a valid Git branch name, for example dev or main")
        require(data["staging"] != data["release"], "release", "must differ from staging")
    require(type(data["fully_verified_release"]) is bool, "fully_verified_release", "expected a boolean")
    table(data["authority"], "authority", ("mode",), ("upstream", "publish_staging"))
    choice(data["authority"]["mode"], "authority.mode", ("local-bare", "mirror"))
    if data["authority"]["mode"] == "mirror":
        require("upstream" in data["authority"], "authority.upstream", "required when authority.mode is mirror")
        upstream = data["authority"]["upstream"]
        text(upstream, "authority.upstream")
        require(bool(UPSTREAM.fullmatch(upstream)) and "::" not in upstream and ("://" not in upstream or upstream.startswith(("file:///", "https://", "ssh://"))), "authority.upstream", "expected an absolute path, a file://, https:// or ssh:// URL, or host:path, without whitespace")
        require(not re.match(r"https://[^/]*@", upstream) and not re.match(r"[a-z]+://[^/@]*:[^/@]*@", upstream), "authority.upstream", "must not embed credentials; use a credential helper or an SSH key")
        if "publish_staging" in data["authority"]:
            require(type(data["authority"]["publish_staging"]) is bool, "authority.publish_staging", "expected a boolean")
    else:
        require(set(data["authority"]) == {"mode"}, "authority", "upstream and publish_staging apply only to mode mirror")
    if lane_mode(data).managed and data["authority"]["mode"] == "mirror":
        # Managed lanes are published as upstream branches lanes/<name>; a
        # target in that namespace would be overwritten or parked by them.
        clash = [target for target in effective_targets(data) if target == "lanes" or target.startswith("lanes/")]
        require(not clash, "lanes", f"targets {', '.join(clash)} collide with the published lane branch namespace lanes/")
    if "assembly" in data:
        table(data["assembly"], "assembly", (), ("excluded",))
        if "excluded" in data["assembly"]:
            strings(data["assembly"]["excluded"], "assembly.excluded", False)
            for i, pattern in enumerate(data["assembly"]["excluded"]):
                require(not pattern.startswith("/") and pattern == pattern.strip(), f"assembly.excluded[{i}]", "expected a relative path glob without surrounding whitespace")
    checks = data["checks"]
    require(type(checks) is dict and bool(checks), "checks", "expected a nonempty table of check IDs to argv arrays")
    for name, argv in checks.items():
        require(bool(re.fullmatch(r"[a-z][a-z0-9_-]*", name)), "checks", f"invalid check ID {name!r}")
        require(type(argv) is list and bool(argv), f"checks.{name}", "expected a nonempty argv array, not a shell command")
        for i, arg in enumerate(argv):
            require(type(arg) is str and "\x00" not in arg and (i != 0 or bool(arg.strip())), f"checks.{name}[{i}]", "expected a string without NUL; executable must be nonempty")
    table(data["gates"], "gates", ("task", "staging", "release"))
    for name, gate in data["gates"].items():
        path = f"gates.{name}"
        table(gate, path, ("scope",), ("executor", "environment", "checks", "approvals", "mode", "test_weakening_authority") if name == "staging" else ("executor", "environment", "checks", "approvals", "test_weakening_authority"))
        choice(gate["scope"], path + ".scope", ("none", "affected", "full"))
        if "test_weakening_authority" in gate:
            choice(gate["test_weakening_authority"], path + ".test_weakening_authority", ("approver-role", "uid-0"))
        if "approvals" in gate:
            require(type(gate["approvals"]) is int and 0 <= gate["approvals"] <= 16, path + ".approvals", "expected an integer between 0 and 16, not a boolean")
        if name == "staging":
            choice(gate.get("mode"), path + ".mode", ("each-lane", "combined-ready"))
        for key, choices in (("executor", ("local", "github")), ("environment", ("native", "guest"))):
            if key in gate:
                choice(gate[key], path + "." + key, choices)
            elif gate["scope"] != "none":
                raise PolicyError(f"{path}.{key}: required for an enabled gate")
        if "checks" in gate:
            strings(gate["checks"], path + ".checks", gate["scope"] != "none")
            require(set(gate["checks"]) <= set(checks), path + ".checks", "every check ID must exist in [checks]")
        else:
            require(gate["scope"] == "none", path + ".checks", "an enabled gate needs at least one check")
    require(not data["fully_verified_release"] or data["gates"]["release"]["scope"] == "full", "gates.release.scope", "a fully verified release requires full coverage")
    limits = {"cpu_slots": (1, 1024), "memory_mib": (1, 2**30), "disk_mib": (1, 2**40), "max_guests": (0, 1024), "timeout_seconds": (1, 604800)}
    table(data["limits"], "limits", tuple(limits))
    for name, (low, high) in limits.items():
        value = data["limits"][name]
        require(type(value) is int and low <= value <= high, f"limits.{name}", f"expected an integer between {low} and {high}, not a boolean")
    for name, gate in data["gates"].items():
        require(not (gate["scope"] != "none" and gate.get("environment") == "guest" and data["limits"]["max_guests"] == 0), f"gates.{name}.environment", "guest gates require limits.max_guests >= 1")
    for section in ("selection", "artifacts", "exclusive"):
        if section not in data:
            continue
        require(type(data[section]) is dict, section, "expected a table of check IDs to arrays")
        for name, entries in data[section].items():
            path = f"{section}.{name}"
            require(name in checks, section, f"unknown check ID {name!r}")
            strings(entries, path)
            for i, entry in enumerate(entries):
                if section == "exclusive":
                    require(bool(RESOURCE.fullmatch(entry)), f"{path}[{i}]", "expected a resource name of lowercase letters, digits, dots, hyphens or underscores, for example port-5432")
                elif section == "artifacts":
                    require(relative(entry) and not any(c in entry for c in "*?[\\"), f"{path}[{i}]", "expected a normalized relative file path without glob characters")
                else:
                    require(not entry.startswith("/") and entry == entry.strip(), f"{path}[{i}]", "expected a relative path glob without surrounding whitespace")
    if "guest" in data:
        table(data["guest"], "guest", ("image",))
        require(type(data["guest"]["image"]) is str and bool(IMAGE.fullmatch(data["guest"]["image"])), "guest.image", "expected an image pinned by digest, name@sha256:<64 lowercase hex>")
    require("guest" in data or not any(gate["scope"] != "none" and gate.get("environment") == "guest" for gate in data["gates"].values()), "guest.image", "required when an enabled gate uses environment guest")
    if "github" in data:
        table(data["github"], "github", (), ("adapter", "host", "reusable_workflow", "workflow"))
        if "adapter" in data["github"]:
            choice(data["github"]["adapter"], "github.adapter", ("fake", "github"))
        if "host" in data["github"]:
            text(data["github"]["host"], "github.host")
        if "reusable_workflow" in data["github"]:
            require(type(data["github"]["reusable_workflow"]) is str and bool(REUSABLE.fullmatch(data["github"]["reusable_workflow"])), "github.reusable_workflow", "expected a reusable workflow reference pinned as path@<40 lowercase hex>")
        if "workflow" in data["github"]:
            require(type(data["github"]["workflow"]) is str and bool(WORKFLOW.fullmatch(data["github"]["workflow"])), "github.workflow", "expected a project caller workflow path .github/workflows/<name>.yml or .yaml")
    if "identity" in data:
        table(data["identity"], "identity", ("name", "email"))
        for key in ("name", "email"):
            text(data["identity"][key], f"identity.{key}")
            require(data["identity"][key] == data["identity"][key].strip() and not any(c in data["identity"][key] for c in "<>"), f"identity.{key}", "expected a value without angle brackets or surrounding whitespace")
    if "environment" in data:
        table(data["environment"], "environment", (), ("home", "pass"))
        if "home" in data["environment"]:
            choice(data["environment"]["home"], "environment.home", ("isolated", "operator"))
        if "pass" in data["environment"]:
            strings(data["environment"]["pass"], "environment.pass", False)
            for i, name in enumerate(data["environment"]["pass"]):
                require(bool(VARIABLE.fullmatch(name)) and not name.startswith(("GIT_", "STARLINGS_")) and name not in ("HOME", "TMPDIR", "PATH", "LANG", "LC_ALL"), f"environment.pass[{i}]", "expected an environment variable name; GIT_*, STARLINGS_* and the variables Starlings sets itself (HOME, TMPDIR, PATH, LANG, LC_ALL) cannot be passed")
    hosted = [name for name, gate in data["gates"].items() if gate["scope"] != "none" and gate.get("executor") == "github"]
    for name in hosted:
        require("github" in data, "github", "required when an enabled gate uses executor github")
        for key in ("reusable_workflow", "workflow"):
            require(key in data["github"], f"github.{key}", "required when an enabled gate uses executor github")
        require(data["gates"][name].get("environment") == "native", f"gates.{name}.environment", "github gates require environment native in v1")
        for check in data["gates"][name].get("checks", []):
            require(not any("{context}" in arg for arg in checks[check]), f"checks.{check}", "the {context} placeholder is available to local checks only; a github gate cannot use it")
    return data


def port_binding_status(data):
    """Describe port-binding availability without claiming an evaluation.

    This is policy inspection only: it never invokes a port or compares plans.
    """
    validate(data)
    if "port" not in data:
        return {"binding": "opaque", "weakening_detection": "unsupported"}
    return {"binding": "configured", "weakening_detection": "not-run", "port_schema": data["port"]["schema"]}


def version_tuple(value):
    parts = [int(part) for part in re.findall(r"\d+", value)[:3]]
    return tuple(parts + [0] * (3 - len(parts)))


def relative(path):
    return not path.startswith("/") and all(part not in ("", ".", "..") for part in path.split("/"))


def parse(source):
    try:
        return validate(tomllib.loads(source))
    except tomllib.TOMLDecodeError as exc:
        raise PolicyError(f"TOML: {exc}") from exc
    except RecursionError as exc:
        raise PolicyError("TOML: nesting exceeds the supported parser depth") from exc


def preset(name, executor="local"):
    choice(name, "preset", PRESETS)
    choice(executor, "executor", ("local", "github"))
    gates = {}
    for gate in ("task", "staging", "release"):
        enabled = gate == "release" or (gate == "staging" and name != PRESETS[0]) or (gate == "task" and name == PRESETS[3])
        gates[gate] = {"scope": "full" if enabled else "none", "executor": executor, "environment": "native", "checks": ["example"] if enabled else []}
    gates["staging"]["mode"] = "combined-ready" if name == PRESETS[1] else "each-lane"
    data = {"schema": 1, "project": "example-project", "staging": "dev", "release": "main", "fully_verified_release": True, "authority": {"mode": "local-bare"}, "gates": gates, "checks": {"example": ["python3", "-c", "raise SystemExit('Replace this synthetic example with reviewed project checks')"]}, "limits": {"cpu_slots": 2, "memory_mib": 4096, "disk_mib": 10240, "max_guests": 0, "timeout_seconds": 1800}}
    if executor == "github":
        data["github"] = {"adapter": "fake", "host": "example.invalid", "reusable_workflow": "example/workflows/reusable-check.yml@" + "0" * 40, "workflow": ".github/workflows/starlings-caller.yml"}
    return validate(data)


def render(data):
    import json
    validate(data)
    def value(item):
        return json.dumps(item, ensure_ascii=False).replace("\x7f", "\\u007f")
    branches = () if "managed" in data else ("staging", "release")
    lines = [f"{key} = {value(data[key])}" for key in ("schema", "project", *branches, "fully_verified_release", "requires_starlings") if key in data]
    for section, entries in [("authority", data["authority"]), *((("assembly", data["assembly"]),) if "assembly" in data else ()), *((f"gates.{name}", gate) for name, gate in data["gates"].items()), ("checks", data["checks"]), *((section, data[section]) for section in ("selection", "artifacts", "exclusive", "guest", "github", "environment", "identity", "port", "retry", "managed", "lanes") if section in data), ("limits", data["limits"])]:
        lines.extend(["", f"[{section}]"])
        lines.extend(f"{key} = {value(item)}" for key, item in entries.items())
    return "\n".join(lines) + "\n"
