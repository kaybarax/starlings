"""Content-addressed test-weakening comparisons and approval proofs.

This module deliberately keeps weakening authority separate from ordinary
gate approvals.  A record here can only authorize the exact canonical port
comparison that was reviewed.
"""

from dataclasses import asdict, dataclass
import hashlib
import json
from typing import ClassVar

from .contracts import digest, nonempty, reference


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _freeze_json(value):
    """Round-trip JSON values and reject values with non-canonical encodings."""
    try:
        encoded = _canonical(value)
        frozen = json.loads(encoded)
    except (TypeError, ValueError, RecursionError) as exc:
        raise ValueError("weakening record must contain canonical JSON values") from exc
    if _canonical(frozen) != encoded:
        raise ValueError("weakening record is not canonically encoded")
    return frozen


@dataclass(frozen=True)
class TestWeakeningComparison:
    """Immutable envelope around the deterministic output of the trusted port."""

    candidate_id: str
    base: str
    head: str
    policy_digest: str
    binding_fingerprint: str
    comparison: dict
    authors: tuple[str, ...]
    kind: ClassVar[str] = "test-weakening-comparison"
    schema: ClassVar[int] = 1

    def __post_init__(self):
        reference(self.candidate_id, "candidate")
        for field in ("base", "head"):
            digest(getattr(self, field), field, (40, 64))
        if len(self.base) != len(self.head):
            raise ValueError("comparison object ID formats must match")
        digest(self.policy_digest, "policy_digest")
        digest(self.binding_fingerprint, "binding_fingerprint")
        if type(self.comparison) is not dict:
            raise ValueError("comparison must be an object")
        if self.comparison.get("status") not in ("compared", "incomplete"):
            raise ValueError("only completed deterministic comparisons can be enveloped")
        digest(self.comparison.get("base_plan_fingerprint"), "base_plan_fingerprint")
        digest(self.comparison.get("head_plan_fingerprint"), "head_plan_fingerprint")
        if type(self.comparison.get("changes")) is not list:
            raise ValueError("comparison changes must be an array")
        for change in self.comparison["changes"]:
            if type(change) is not dict or change.get("direction") not in ("decrease", "addition", "metadata", "unknown"):
                raise ValueError("comparison contains an invalid change row")
        if type(self.authors) is not tuple or any(type(author) is not str or not author.strip() for author in self.authors):
            raise ValueError("authors must be a tuple of canonical principal IDs")
        if len(set(self.authors)) != len(self.authors):
            raise ValueError("authors must be unique")

    @property
    def id(self):
        body = {"schema": self.schema, "kind": self.kind, **asdict(self)}
        return self.kind + ":" + hashlib.sha256(_canonical(body).encode("ascii")).hexdigest()

    @property
    def decreases(self):
        return tuple(row for row in self.comparison["changes"] if row["direction"] == "decrease")

    @property
    def complete(self):
        return self.comparison["status"] == "compared"

    def require_approvable(self):
        if not self.complete:
            raise ValueError("incomplete comparisons cannot be approved")
        if not self.decreases:
            raise ValueError("comparison has no detected decrease to approve")
        return self

    def to_dict(self):
        return _freeze_json({"schema": self.schema, "kind": self.kind, "id": self.id, **asdict(self)})

    @classmethod
    def from_port(cls, candidate, policy_digest, binding_fingerprint, comparison, authors):
        """Build an envelope from the compare output, excluding invocation telemetry."""
        if type(candidate) is not dict or type(comparison) is not dict:
            raise ValueError("candidate and comparison must be objects")
        stable = {
            key: comparison[key]
            for key in (
                "status", "base_plan_fingerprint", "head_plan_fingerprint",
                "base_port_version", "head_port_version", "changes",
            )
            if key in comparison
        }
        if "status" not in stable or "changes" not in stable:
            raise ValueError("comparison output is incomplete")
        return cls(
            candidate["id"], candidate["base"], candidate["commit"], policy_digest,
            binding_fingerprint, _freeze_json(stable), tuple(authors),
        )

    @classmethod
    def from_dict(cls, value):
        if type(value) is not dict or value.get("schema") != cls.schema or value.get("kind") != cls.kind:
            raise ValueError("invalid test-weakening comparison record")
        record = cls(
            value["candidate_id"], value["base"], value["head"], value["policy_digest"],
            value["binding_fingerprint"], value["comparison"], tuple(value["authors"]),
        )
        if value.get("id") != record.id or value != record.to_dict():
            raise ValueError("test-weakening comparison content ID is invalid")
        return record


@dataclass(frozen=True)
class TestWeakeningApproval:
    """A grant against one comparison, with service-derived principal identity."""

    comparison_id: str
    candidate_id: str
    principal_id: str
    review: str | None
    granted_at: int
    expires_at: int
    kind: ClassVar[str] = "test-weakening-approval"
    schema: ClassVar[int] = 1

    def __post_init__(self):
        reference(self.comparison_id, "test-weakening-comparison")
        reference(self.candidate_id, "candidate")
        nonempty(self.principal_id, "principal_id")
        if self.review is not None:
            nonempty(self.review, "review")
        if type(self.granted_at) is not int or type(self.expires_at) is not int or self.expires_at <= self.granted_at:
            raise ValueError("approval expiry must follow its grant time")

    @property
    def id(self):
        body = {"schema": self.schema, "kind": self.kind, **asdict(self)}
        return self.kind + ":" + hashlib.sha256(_canonical(body).encode("ascii")).hexdigest()

    def to_dict(self):
        return _freeze_json({"schema": self.schema, "kind": self.kind, "id": self.id, **asdict(self)})


@dataclass(frozen=True)
class TestWeakeningAuthorization:
    """Intent-time snapshot that remains verifiable after grant revocation/expiry."""

    comparison_id: str
    candidate_id: str
    policy_digest: str
    approval_ids: tuple[str, ...]
    principals: tuple[str, ...]
    reviews: tuple[str | None, ...]
    intent_at: int
    kind: ClassVar[str] = "test-weakening-authorization"
    schema: ClassVar[int] = 1

    def __post_init__(self):
        reference(self.comparison_id, "test-weakening-comparison")
        reference(self.candidate_id, "candidate")
        digest(self.policy_digest, "policy_digest")
        if not (len(self.approval_ids) == len(self.principals) == len(self.reviews)) or not self.approval_ids:
            raise ValueError("authorization must snapshot aligned approval IDs, principals and reviews")
        if len(set(self.principals)) != len(self.principals):
            raise ValueError("authorization principals must be independent")
        for approval_id in self.approval_ids:
            reference(approval_id, "test-weakening-approval")
        for principal in self.principals:
            nonempty(principal, "principal_id")
        for review in self.reviews:
            if review is not None:
                nonempty(review, "review")
        if type(self.intent_at) is not int:
            raise ValueError("intent time must be an integer")

    @property
    def id(self):
        body = {"schema": self.schema, "kind": self.kind, **asdict(self)}
        return self.kind + ":" + hashlib.sha256(_canonical(body).encode("ascii")).hexdigest()

    def to_dict(self):
        return _freeze_json({"schema": self.schema, "kind": self.kind, "id": self.id, **asdict(self)})
