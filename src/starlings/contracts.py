from dataclasses import asdict, dataclass
import hashlib
import json
import re
from typing import ClassVar

LANE_REF = re.compile(r"refs/starlings/[a-z0-9][a-z0-9_-]{0,62}/lanes/[a-z0-9][a-z0-9_-]{0,62}")


def nonempty(value, name):
    if type(value) is not str or not value.strip() or any(ord(c) < 32 for c in value):
        raise ValueError(f"{name}: expected a nonempty string without control characters")


def digest(value, name, sizes=(64,)):
    if type(value) is not str or len(value) not in sizes or not re.fullmatch("[0-9a-f]+", value):
        raise ValueError(f"{name}: expected a lowercase hexadecimal digest of length {sizes}")


class Record:
    schema: ClassVar[int] = 1
    kind: ClassVar[str]

    @property
    def id(self):
        body = {"schema": self.schema, "kind": self.kind, **asdict(self)}
        encoded = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        return self.kind + ":" + hashlib.sha256(encoded).hexdigest()

    def to_dict(self):
        return json.loads(json.dumps({"schema": self.schema, "kind": self.kind, "id": self.id, **asdict(self)}))


@dataclass(frozen=True)
class OperationQuery:
    """Typed read-only selector for one exact durable operation handle."""

    resource_id: str

    def __post_init__(self):
        nonempty(self.resource_id, "resource_id")

    def to_arguments(self):
        return {"resourceId": self.resource_id}


@dataclass(frozen=True)
class ReleaseWindowQuery:
    """Typed read-only selector for an exact or authority-active window."""

    window_id: str | None = None
    active: bool = False
    target: str | None = None

    def __post_init__(self):
        if type(self.active) is not bool:
            raise ValueError("active: expected a boolean")
        if self.active:
            if self.window_id is not None:
                raise ValueError("window_id: cannot be combined with active selection")
            if self.target is not None:
                if type(self.target) is not str or not self.target.startswith("refs/heads/"):
                    raise ValueError("target: expected a fully qualified branch ref")
        else:
            if self.target is not None:
                raise ValueError("target: is supported only with active selection")
            nonempty(self.window_id, "window_id")

    def method(self):
        return "release_window.active.get" if self.active else "release_window.get"

    def to_arguments(self):
        if self.active:
            return {} if self.target is None else {"target": self.target}
        return {"windowId": self.window_id}


@dataclass(frozen=True)
class ProvenanceFenceQuery:
    """Closed selector for a pathless baseline or parked-history fence read."""

    target_ref: str
    purpose: str
    park_id: str | None = None
    source_direction: str | None = None

    def __post_init__(self):
        nonempty(self.target_ref, "target_ref")
        if self.purpose not in ("baseline", "history"):
            raise ValueError("purpose: expected baseline or history")
        if self.purpose == "baseline":
            if self.park_id is not None or self.source_direction is not None:
                raise ValueError("baseline query does not accept park or source selectors")
        else:
            reference(self.park_id, "provenance-park")
            if self.source_direction not in ("local", "upstream"):
                raise ValueError("source_direction: expected local or upstream")

    def to_arguments(self):
        result = {"targetRef": self.target_ref, "purpose": self.purpose}
        if self.park_id is not None:
            result["parkId"] = self.park_id
        if self.source_direction is not None:
            result["sourceDirection"] = self.source_direction
        return result


@dataclass(frozen=True)
class RecoveryWindowFenceQuery:
    """Closed recovery selector for one exact release window."""

    window_id: str

    def __post_init__(self):
        nonempty(self.window_id, "window_id")

    def method(self):
        return "recovery.fence.get"

    def to_arguments(self):
        return {"resourceType": "release-window", "windowId": self.window_id}


def reference(value, kind):
    if type(value) is not str or not value.startswith(kind + ":"):
        raise ValueError(f"expected a {kind} content ID")
    digest(value[len(kind) + 1:], kind)


@dataclass(frozen=True)
class Candidate(Record):
    repository: str
    authority: str
    target: str
    base: str
    parents: tuple[str, ...]
    tree: str
    commit: str
    kind: ClassVar[str] = "candidate"

    def __post_init__(self):
        for name in ("repository", "authority", "target"):
            nonempty(getattr(self, name), name)
        branch = self.target.removeprefix("refs/heads/")
        if not LANE_REF.fullmatch(self.target) and (not self.target.startswith("refs/heads/") or not branch or branch.startswith(("-", "/", ".")) or branch.endswith(("/", ".")) or any(x in branch for x in ("..", "@{", "//")) or re.search(r"[\s~^:?*\[\\\x7f]", branch) or any(x.endswith(".lock") or x.startswith(".") for x in branch.split("/")) or branch == "@"):
            raise ValueError("target: expected a valid fully qualified branch ref or refs/starlings/<batch>/lanes/<lane>")
        for name in ("base", "tree", "commit"):
            digest(getattr(self, name), name, (40, 64))
        if type(self.parents) is not tuple or (not self.parents and self.commit != self.base):
            raise ValueError("parents: expected ordered Git object IDs; an existing-head no-op may have no parents")
        for parent in self.parents:
            digest(parent, "parent", (len(self.commit),))
        if len({len(self.base), len(self.tree), len(self.commit)}) != 1:
            raise ValueError("Git object ID lengths must agree")


def _canonical_json(value, name):
    if type(value) is not str:
        raise ValueError(f"{name}: expected canonical JSON text")
    try:
        parsed = json.loads(value)
        encoded = json.dumps(parsed, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    except (TypeError, ValueError, json.JSONDecodeError) as exc:
        raise ValueError(f"{name}: expected canonical JSON text") from exc
    if encoded != value:
        raise ValueError(f"{name}: JSON is not in canonical form")
    return parsed


@dataclass(frozen=True)
class TrunkCandidateInputs(Record):
    """Content-addressed inputs frozen before any candidate Git construction."""

    authority: str
    batch: str
    repository: str
    topology: str
    target: str
    window_id: str
    window_opened: float
    base: str
    policy_digest: str
    author_name: str
    author_email: str
    lane_tips: tuple[tuple[str, str], ...]
    closure_json: str
    git_version: str
    merge_algorithm: str
    object_format: str
    kind: ClassVar[str] = "trunk-candidate-inputs"

    def __post_init__(self):
        for name in ("authority", "batch", "repository", "topology", "window_id", "git_version"):
            nonempty(getattr(self, name), name)
        if self.topology != "trunk-only":
            raise ValueError("topology: expected trunk-only")
        if not self.target.startswith("refs/heads/"):
            raise ValueError("target: expected a fully qualified trunk branch ref")
        if type(self.window_opened) not in (int, float) or self.window_opened < 0:
            raise ValueError("window_opened: expected a nonnegative persisted timestamp")
        digest(self.base, "base", (40, 64))
        digest(self.policy_digest, "policy_digest")
        nonempty(self.author_name, "author_name")
        nonempty(self.author_email, "author_email")
        if type(self.lane_tips) is not tuple or any(type(item) is not tuple or len(item) != 2 for item in self.lane_tips):
            raise ValueError("lane_tips: expected an ordered tuple of (lane identity, object ID) pairs")
        names = []
        for lane, tip in self.lane_tips:
            nonempty(lane, "lane identity")
            digest(tip, "lane tip", (len(self.base),))
            names.append(lane)
        if len(names) != len(set(names)):
            raise ValueError("lane_tips: duplicate lane identities are not allowed")
        _canonical_json(self.closure_json, "closure_json")
        if self.object_format not in ("sha1", "sha256"):
            raise ValueError("object_format: expected sha1 or sha256")
        if self.merge_algorithm != "ort":
            raise ValueError("merge_algorithm: expected the supported ort strategy")
        expected = 40 if self.object_format == "sha1" else 64
        if len(self.base) != expected:
            raise ValueError("base object ID does not match object_format")


@dataclass(frozen=True)
class TrunkCandidate(Record):
    """Immutable output envelope; a no-op has no synthetic Candidate object."""

    inputs_id: str
    inputs_digest: str
    authority: str
    repository: str
    target: str
    base: str
    no_op: bool
    candidate_json: str | None
    candidate_ref: str | None
    tree: str
    kind: ClassVar[str] = "trunk-candidate"

    def __post_init__(self):
        reference(self.inputs_id, "trunk-candidate-inputs")
        digest(self.inputs_digest, "inputs_digest")
        for name in ("authority", "repository"):
            nonempty(getattr(self, name), name)
        if not self.target.startswith("refs/heads/"):
            raise ValueError("target: expected a fully qualified trunk branch ref")
        digest(self.base, "base", (40, 64))
        digest(self.tree, "tree", (len(self.base),))
        if type(self.no_op) is not bool:
            raise ValueError("no_op: expected a boolean")
        candidate_value = _canonical_json(self.candidate_json, "candidate_json")
        candidate = Candidate(
            candidate_value["repository"], candidate_value["authority"], candidate_value["target"],
            candidate_value["base"], tuple(candidate_value["parents"]), candidate_value["tree"],
            candidate_value["commit"],
        )
        if candidate.id != candidate_value.get("id"):
            raise ValueError("candidate_json: content ID does not match its canonical Candidate")
        if (candidate.repository, candidate.authority, candidate.target, candidate.base) != (
            self.repository, self.authority, self.target, self.base
        ) or candidate.tree != self.tree:
            raise ValueError("candidate_json: fields do not match the trunk output envelope")
        if self.no_op:
            if self.candidate_ref is not None or candidate.commit != self.base:
                raise ValueError("no-op outputs must reference the existing trunk object and cannot invent a ref")
        elif self.candidate_ref is None or not self.candidate_ref.startswith("refs/starlings/"):
            raise ValueError("candidate_ref: expected an internal authority-held ref")


@dataclass(frozen=True)
class TrunkCandidateFailure(Record):
    """Durable blocked result for one immutable input after an actual merge conflict."""

    inputs_id: str
    inputs_digest: str
    window_id: str
    authority: str
    target: str
    base: str
    code: str
    conflict_paths: tuple[str, ...]
    conflict_count: int
    conflict_digest: str
    kind: ClassVar[str] = "trunk-candidate-failure"

    def __post_init__(self):
        reference(self.inputs_id, "trunk-candidate-inputs")
        digest(self.inputs_digest, "inputs_digest")
        for name in ("window_id", "authority"):
            nonempty(getattr(self, name), name)
        if not self.target.startswith("refs/heads/"):
            raise ValueError("target: expected a fully qualified trunk branch ref")
        digest(self.base, "base", (40, 64))
        if self.code != "merge-conflict":
            raise ValueError("code: only the bounded merge-conflict outcome is supported")
        if type(self.conflict_paths) is not tuple or not self.conflict_paths or len(self.conflict_paths) > 64:
            raise ValueError("conflict_paths: expected 1 through 64 bounded conflicted paths")
        if type(self.conflict_count) is not int or self.conflict_count < len(self.conflict_paths):
            raise ValueError("conflict_count: expected a count covering the recorded paths")
        digest(self.conflict_digest, "conflict_digest")
        if len(set(self.conflict_paths)) != len(self.conflict_paths):
            raise ValueError("conflict_paths: duplicates are not allowed")
        for path in self.conflict_paths:
            nonempty(path, "conflict path")
            if len(path.encode("utf-8")) > 4096:
                raise ValueError("conflict path: exceeds the bounded 4096-byte limit")


@dataclass(frozen=True)
class Plan(Record):
    candidate_id: str
    policy_digest: str
    gate: str
    checks: tuple[str, ...]
    executor: str
    environment: str
    selection: str
    inputs_digest: str
    schema: ClassVar[int] = 2
    kind: ClassVar[str] = "plan"

    def __post_init__(self):
        reference(self.candidate_id, "candidate")
        digest(self.policy_digest, "policy_digest")
        digest(self.inputs_digest, "inputs_digest")
        if self.gate not in ("task", "staging", "release") or self.executor not in ("local", "github") or self.environment not in ("native", "guest") or self.selection not in ("full", "affected", "expanded"):
            raise ValueError("plan: invalid gate, executor, environment or selection")
        if type(self.checks) is not tuple or not self.checks:
            raise ValueError("checks: expected a nonempty ordered tuple")
        for check in self.checks:
            nonempty(check, "check")
        if len(set(self.checks)) != len(self.checks):
            raise ValueError("checks: duplicates are not allowed")


def _validate_retry_contract(value):
    from . import retries
    expected = {"schema", "registry_sha256", "max_attempts", "classes"}
    if type(value) is not dict or set(value) != expected or value["schema"] != 1:
        raise ValueError("retry_contract: expected the closed schema-1 registry binding")
    digest(value["registry_sha256"], "retry_contract.registry_sha256")
    if value["registry_sha256"] != retries.contract_digest():
        raise ValueError("retry_contract: registry fingerprint is not supported")
    if type(value["max_attempts"]) is not int or not 1 <= value["max_attempts"] <= retries.MAX_ATTEMPTS:
        raise ValueError("retry_contract.max_attempts: expected a bounded integer")
    if type(value["classes"]) is not list or not value["classes"] or len(set(value["classes"])) != len(value["classes"]):
        raise ValueError("retry_contract.classes: expected distinct class names")
    if set(value["classes"]) - set(retries.FAILURE_CLASSES):
        raise ValueError("retry_contract.classes: contains an unsupported class")


@dataclass(frozen=True)
class RetryPlan(Record):
    """Explicit retry semantics for an otherwise opaque schema-2 plan."""

    candidate_id: str
    policy_digest: str
    gate: str
    checks: tuple[str, ...]
    executor: str
    environment: str
    selection: str
    inputs_digest: str
    retry_contract: dict
    schema: ClassVar[int] = 4
    kind: ClassVar[str] = "plan"

    def __post_init__(self):
        Plan(self.candidate_id, self.policy_digest, self.gate, self.checks, self.executor, self.environment, self.selection, self.inputs_digest)
        _validate_retry_contract(self.retry_contract)


@dataclass(frozen=True)
class BoundPlan(Record):
    """Schema-3 plan that pins the exact validated head check-port plan.

    Schema 2 remains the content contract for existing and opaque-policy plans.
    This separate record version is used only when a trusted [port] binding is
    configured, so a run never has to regenerate the adapter plan.
    """

    candidate_id: str
    policy_digest: str
    gate: str
    checks: tuple[str, ...]
    executor: str
    environment: str
    selection: str
    inputs_digest: str
    check_port_run: dict
    schema: ClassVar[int] = 3
    kind: ClassVar[str] = "plan"

    def __post_init__(self):
        Plan(
            self.candidate_id, self.policy_digest, self.gate, self.checks,
            self.executor, self.environment, self.selection, self.inputs_digest,
        )
        value = self.check_port_run
        required = {
            "schema", "adapter_schema", "binding_fingerprint", "candidate_id",
            "candidate_fingerprint", "base", "head", "head_plan", "count_ids",
        }
        if type(value) is not dict or set(value) != required:
            raise ValueError("check_port_run: expected the closed schema-1 bound context")
        if value["schema"] != 1 or value["adapter_schema"] != 1:
            raise ValueError("check_port_run: unsupported context or adapter schema")
        reference(value["candidate_id"], "candidate")
        for field in ("binding_fingerprint", "candidate_fingerprint"):
            digest(value[field], field)
        if value["candidate_id"] != self.candidate_id or value["candidate_fingerprint"] != self.candidate_id.removeprefix("candidate:"):
            raise ValueError("check_port_run: candidate context differs from plan")
        for field in ("base", "head"):
            digest(value[field], field, (40, 64))
        if len(value["base"]) != len(value["head"]):
            raise ValueError("check_port_run: base and head object ID formats differ")
        ids = value["count_ids"]
        if type(ids) is not list or any(type(item) is not str for item in ids) or len(set(ids)) != len(ids):
            raise ValueError("check_port_run.count_ids: expected distinct IDs")
        from . import check_adapter
        try:
            check_adapter.validate_plan(value["head_plan"], ids)
        except check_adapter.ContractError as exc:
            raise ValueError(f"check_port_run.head_plan: {exc}") from exc
        head_plan = value["head_plan"]
        expected = {
            "candidate_id": value["candidate_id"],
            "candidate_fingerprint": value["candidate_fingerprint"],
            "binding_fingerprint": value["binding_fingerprint"],
            "base": value["base"],
            "head": value["head"],
        }
        if any(head_plan.get(key) != expected_value for key, expected_value in expected.items()):
            raise ValueError("check_port_run.head_plan: context differs from the bound plan")


@dataclass(frozen=True)
class RetryBoundPlan(Record):
    """Explicit retry semantics plus the immutable schema-3 port context."""

    candidate_id: str
    policy_digest: str
    gate: str
    checks: tuple[str, ...]
    executor: str
    environment: str
    selection: str
    inputs_digest: str
    check_port_run: dict
    retry_contract: dict
    schema: ClassVar[int] = 5
    kind: ClassVar[str] = "plan"

    def __post_init__(self):
        BoundPlan(
            self.candidate_id, self.policy_digest, self.gate, self.checks,
            self.executor, self.environment, self.selection, self.inputs_digest,
            self.check_port_run,
        )
        _validate_retry_contract(self.retry_contract)


def plan_from_dict(value):
    """Load a canonical schema-2 or schema-3 plan without dropping fields."""
    if type(value) is not dict or value.get("kind") != "plan":
        raise ValueError("plan: unexpected kind")
    schema = value.get("schema")
    cls = {2: Plan, 3: BoundPlan, 4: RetryPlan, 5: RetryBoundPlan}.get(schema)
    if cls is None:
        raise ValueError("plan: unsupported schema")
    fields = {key: item for key, item in value.items() if key not in ("schema", "kind", "id")}
    if "checks" in fields:
        fields["checks"] = tuple(fields["checks"])
    record = cls(**fields)
    if value.get("id") != record.id or record.to_dict() != value:
        raise ValueError("plan: content ID or canonical record does not match")
    return record


@dataclass(frozen=True)
class ApprovalPlan(Record):
    """A no-CI plan that records an explicit approval-only gate decision.

    Kept separate from PlanV2 so the latter's nonempty check and receipt
    invariants remain true, and existing CI plan IDs remain stable.
    """

    candidate_id: str
    policy_digest: str
    gate: str
    target: str
    base: str
    commit: str
    tree: str
    required_approvals: int
    authors: tuple[str, ...]
    kind: ClassVar[str] = "approval-plan"

    def _validate_approval_fields(self, *, authors_required):
        reference(self.candidate_id, "candidate")
        digest(self.policy_digest, "policy_digest")
        if self.gate not in ("task", "staging", "release"):
            raise ValueError("gate: expected task, staging or release")
        if type(self.target) is not str or not (LANE_REF.fullmatch(self.target) or self.target.startswith("refs/heads/") and len(self.target) > len("refs/heads/")):
            raise ValueError("target: expected a fully qualified target ref")
        for field in ("base", "commit", "tree"):
            digest(getattr(self, field), field, (40, 64))
        if type(self.required_approvals) is not int or not 1 <= self.required_approvals <= 16:
            raise ValueError("required_approvals: expected an integer from 1 to 16")
        if type(self.authors) is not tuple or (authors_required and not self.authors) or len(set(self.authors)) != len(self.authors):
            raise ValueError("authors: expected distinct canonical author principals")
        for author in self.authors:
            nonempty(author, "author")

    def __post_init__(self):
        self._validate_approval_fields(authors_required=True)


@dataclass(frozen=True)
class BoundApprovalPlan(ApprovalPlan):
    """Approval-only plan with explicit immutable trunk input/output bindings."""

    inputs_id: str
    inputs_digest: str
    trunk_candidate_id: str
    trunk_candidate_digest: str
    schema: ClassVar[int] = 2

    def __post_init__(self):
        self._validate_approval_fields(authors_required=False)
        reference(self.inputs_id, "trunk-candidate-inputs")
        digest(self.inputs_digest, "inputs_digest")
        reference(self.trunk_candidate_id, "trunk-candidate")
        digest(self.trunk_candidate_digest, "trunk_candidate_digest")


@dataclass(frozen=True)
class ApprovalAuthorization(Record):
    """Historical proof that eligible live recorded approvals authorized intent."""

    plan_id: str
    candidate_id: str
    target: str
    base: str
    commit: str
    policy_digest: str
    required: int
    approvals: tuple[tuple[str, str, str | None], ...]
    intent_at: float
    kind: ClassVar[str] = "approval-authorization"

    def __post_init__(self):
        reference(self.plan_id, "approval-plan")
        reference(self.candidate_id, "candidate")
        if type(self.target) is not str or not (LANE_REF.fullmatch(self.target) or self.target.startswith("refs/heads/") and len(self.target) > len("refs/heads/")):
            raise ValueError("target: expected a fully qualified target ref")
        for field in ("base", "commit"):
            digest(getattr(self, field), field, (40, 64))
        digest(self.policy_digest, "policy_digest")
        if type(self.required) is not int or not 1 <= self.required <= 16:
            raise ValueError("required: expected an integer from 1 to 16")
        if type(self.approvals) is not tuple or len(self.approvals) < self.required:
            raise ValueError("approvals: expected enough ordered approval tuples")
        ids, principals = set(), set()
        for item in self.approvals:
            if type(item) is not tuple or len(item) != 3:
                raise ValueError("approval: expected (approval_id, principal_id, review)")
            approval_id, principal, review = item
            reference(approval_id, "approval")
            nonempty(principal, "principal_id")
            if review is not None:
                nonempty(review, "review")
            if approval_id in ids or principal in principals:
                raise ValueError("approvals: IDs and principals must be distinct")
            ids.add(approval_id)
            principals.add(principal)
        moment(self.intent_at, "intent_at")


@dataclass(frozen=True)
class ApprovalOnlyPromotion(Record):
    """Promotion record whose authorization proof is not a CI receipt."""

    plan_id: str
    approval_authorization_id: str
    approvals: tuple[str, ...]
    target: str
    old: str
    new: str
    tree: str
    parents: tuple[str, ...]
    landed_at: float
    kind: ClassVar[str] = "approval-only-promotion"

    def __post_init__(self):
        reference(self.plan_id, "approval-plan")
        reference(self.approval_authorization_id, "approval-authorization")
        if type(self.approvals) is not tuple or len(set(self.approvals)) != len(self.approvals):
            raise ValueError("approvals: expected distinct approval IDs")
        for item in self.approvals:
            reference(item, "approval")
        if type(self.target) is not str or not (LANE_REF.fullmatch(self.target) or self.target.startswith("refs/heads/")):
            raise ValueError("target: expected a fully qualified ref")
        for field in ("old", "new", "tree"):
            digest(getattr(self, field), field, (40, 64))
        if type(self.parents) is not tuple or not self.parents:
            raise ValueError("parents: expected a nonempty tuple")
        for parent in self.parents:
            digest(parent, "parent", (len(self.new),))
        moment(self.landed_at, "landed_at")


@dataclass(frozen=True)
class Evidence(Record):
    plan_id: str
    check: str
    exit_code: int
    artifact_digest: str
    kind: ClassVar[str] = "evidence"

    def __post_init__(self):
        reference(self.plan_id, "plan")
        nonempty(self.check, "check")
        if type(self.exit_code) is not int or not -255 <= self.exit_code <= 255:
            raise ValueError("exit_code: expected an integer between -255 and 255")
        digest(self.artifact_digest, "artifact_digest")


@dataclass(frozen=True)
class Receipt(Record):
    candidate_id: str
    plan_id: str
    target: str
    base: str
    commit: str
    tree: str
    policy_digest: str
    outcome: str
    evidence: tuple[str, ...]
    artifacts: tuple[tuple[str, str], ...]
    verifier: dict
    executor: str
    environment: str
    toolchain: dict
    issued_at: float
    kind: ClassVar[str] = "receipt"

    def __post_init__(self):
        reference(self.candidate_id, "candidate")
        reference(self.plan_id, "plan")
        if type(self.target) is not str or not (LANE_REF.fullmatch(self.target) or (self.target.startswith("refs/heads/") and len(self.target) > len("refs/heads/"))):
            raise ValueError("target: expected a fully qualified branch ref or lane ref")
        for name in ("base", "tree", "commit"):
            digest(getattr(self, name), name, (40, 64))
        digest(self.policy_digest, "policy_digest")
        if self.outcome not in ("passed", "failed"):
            raise ValueError("outcome: expected passed or failed")
        if type(self.evidence) is not tuple or not self.evidence:
            raise ValueError("evidence: expected a nonempty ordered tuple of evidence IDs")
        for item in self.evidence:
            reference(item, "evidence")
        if type(self.artifacts) is not tuple:
            raise ValueError("artifacts: expected an ordered tuple of (path, sha256)")
        paths = []
        for item in self.artifacts:
            if type(item) is not tuple or len(item) != 2:
                raise ValueError("artifact: expected (path, sha256)")
            nonempty(item[0], "artifact path")
            if item[0].startswith("/") or any(part in ("", ".", "..") for part in item[0].split("/")):
                raise ValueError("artifact path: expected a normalized relative path")
            digest(item[1], "artifact digest")
            paths.append(item[0])
        if len(set(paths)) != len(paths):
            raise ValueError("artifacts: duplicate path")
        if type(self.verifier) is not dict or set(self.verifier) != {"version", "fingerprint"}:
            raise ValueError("verifier: expected version and fingerprint")
        for value in self.verifier.values():
            nonempty(value, "verifier")
        if self.executor not in ("local", "github") or self.environment not in ("native", "guest"):
            raise ValueError("receipt: invalid executor or environment")
        if type(self.toolchain) is not dict or set(self.toolchain) != {"python", "git", "platform", "guest_image"}:
            raise ValueError("toolchain: expected python, git, platform and guest_image")
        for key in ("python", "git", "platform"):
            nonempty(self.toolchain[key], key)
        if self.toolchain["guest_image"] is not None:
            nonempty(self.toolchain["guest_image"], "guest_image")
        if type(self.issued_at) not in (int, float) or self.issued_at < 0:
            raise ValueError("issued_at: expected a nonnegative number")

    @classmethod
    def from_dict(cls, data):
        if type(data) is not dict or data.get("kind") != cls.kind or data.get("schema") != cls.schema:
            raise ValueError("receipt: unexpected kind or schema")
        fields = {key: value for key, value in data.items() if key not in ("schema", "kind", "id")}
        fields["evidence"] = tuple(fields.get("evidence") or ())
        fields["artifacts"] = tuple(tuple(item) if type(item) is list else item for item in fields.get("artifacts") or ())
        record = cls(**fields)
        if data.get("id") != record.id:
            raise ValueError("receipt: content ID does not match the record")
        return record

    def payload(self):
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


@dataclass(frozen=True)
class Adapter(Record):
    name: str
    version: str
    capabilities: tuple[str, ...]
    kind: ClassVar[str] = "adapter"

    def __post_init__(self):
        nonempty(self.name, "name")
        nonempty(self.version, "version")
        if type(self.capabilities) is not tuple:
            raise ValueError("capabilities: expected a tuple")
        for capability in self.capabilities:
            nonempty(capability, "capability")
        if len(set(self.capabilities)) != len(self.capabilities):
            raise ValueError("capabilities: duplicates are not allowed")


def name(value, label):
    if type(value) is not str or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", value):
        raise ValueError(f"{label}: expected a lowercase name of letters, digits, hyphens and underscores")


@dataclass(frozen=True)
class Assembly(Record):
    candidate_id: str
    batch: str
    lanes: tuple[str, ...]
    entries: tuple[tuple, ...]
    resolutions: tuple[tuple, ...]
    kind: ClassVar[str] = "assembly"

    def __post_init__(self):
        reference(self.candidate_id, "candidate")
        name(self.batch, "batch")
        if type(self.lanes) is not tuple or not self.lanes or len(set(self.lanes)) != len(self.lanes):
            raise ValueError("lanes: expected a nonempty ordered tuple without duplicates")
        for lane in self.lanes:
            name(lane, "lane")
        if type(self.entries) is not tuple or type(self.resolutions) is not tuple:
            raise ValueError("entries and resolutions: expected ordered tuples")
        tasks = []
        for entry in self.entries:
            if type(entry) is not tuple or len(entry) != 5:
                raise ValueError("entry: expected (task, lane, head, review, prerequisites)")
            task, lane, head, review, prerequisites = entry
            name(task, "task")
            if lane not in self.lanes:
                raise ValueError("entry: lane is not part of this assembly")
            digest(head, "head", (40, 64))
            nonempty(review, "review")
            if type(prerequisites) is not tuple:
                raise ValueError("prerequisites: expected an ordered tuple of (task, head)")
            for prerequisite in prerequisites:
                if type(prerequisite) is not tuple or len(prerequisite) != 2:
                    raise ValueError("prerequisite: expected (task, head)")
                name(prerequisite[0], "prerequisite")
                digest(prerequisite[1], "prerequisite head", (40, 64))
            tasks.append(task)
        if len(set(tasks)) != len(tasks):
            raise ValueError("entries: duplicate task")
        for resolution in self.resolutions:
            if type(resolution) is not tuple or len(resolution) != 4:
                raise ValueError("resolution: expected (lane, task, head, review)")
            lane, task, head, review = resolution
            if lane == "@stage":
                if task != ",".join(self.lanes):
                    raise ValueError("resolution: a staging resolution must name the comma-joined assembly lanes")
            elif lane not in self.lanes or task not in tasks:
                raise ValueError("resolution: lane and task must be part of this assembly")
            digest(head, "resolution head", (40, 64))
            nonempty(review, "resolution review")


def moment(value, label):
    if type(value) not in (int, float) or value < 0:
        raise ValueError(f"{label}: expected a nonnegative number")


@dataclass(frozen=True)
class Approval(Record):
    plan_id: str
    candidate_id: str
    by: str
    review: str | None
    granted_at: float
    expires_at: float
    kind: ClassVar[str] = "approval"

    def __post_init__(self):
        if not (self.plan_id.startswith("plan:") or self.plan_id.startswith("approval-plan:")):
            raise ValueError("expected a plan or approval-plan content ID")
        digest(self.plan_id.split(":", 1)[1], "plan")
        reference(self.candidate_id, "candidate")
        nonempty(self.by, "by")
        if self.review is not None:
            nonempty(self.review, "review")
        moment(self.granted_at, "granted_at")
        moment(self.expires_at, "expires_at")
        if self.expires_at <= self.granted_at:
            raise ValueError("expires_at: must be later than granted_at")


@dataclass(frozen=True)
class Promotion(Record):
    plan_id: str
    receipt_id: str
    approvals: tuple[str, ...]
    target: str
    old: str
    new: str
    tree: str
    parents: tuple[str, ...]
    landed_at: float
    kind: ClassVar[str] = "promotion"

    def __post_init__(self):
        reference(self.plan_id, "plan")
        reference(self.receipt_id, "receipt")
        if type(self.approvals) is not tuple or len(set(self.approvals)) != len(self.approvals):
            raise ValueError("approvals: expected an ordered tuple of distinct approval IDs")
        for item in self.approvals:
            reference(item, "approval")
        if type(self.target) is not str or not (LANE_REF.fullmatch(self.target) or (self.target.startswith("refs/heads/") and len(self.target) > len("refs/heads/"))):
            raise ValueError("target: expected a fully qualified branch ref or lane ref")
        for name in ("old", "new", "tree"):
            digest(getattr(self, name), name, (40, 64))
        if type(self.parents) is not tuple or not self.parents:
            raise ValueError("parents: expected a nonempty ordered tuple of Git object IDs")
        for parent in self.parents:
            digest(parent, "parent", (len(self.new),))
        moment(self.landed_at, "landed_at")


@dataclass(frozen=True)
class TestWeakeningFenceQuery:
    """Resolve the exact stored fence for approval or grant revocation."""

    plan_id: str | None = None
    resource_id: str | None = None

    def __post_init__(self):
        if (self.plan_id is None) == (self.resource_id is None):
            raise ValueError("exactly one of plan_id or resource_id is required")
        if self.plan_id is not None:
            nonempty(self.plan_id, "plan_id")
            if len(self.plan_id) > 256:
                raise ValueError("plan_id: exceeds 256 characters")
        if self.resource_id is not None:
            reference(self.resource_id, "test-weakening-approval")

    def method(self):
        return "test_weakening.fence.get"

    def to_arguments(self):
        if self.plan_id is not None:
            return {"planId": self.plan_id}
        return {"resourceId": self.resource_id}
