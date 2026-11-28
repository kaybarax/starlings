"""Content-addressed test-weakening comparisons and approval proofs.

This module deliberately keeps weakening authority separate from ordinary
gate approvals.  A record here can only authorize the exact canonical port
comparison that was reviewed.
"""

from dataclasses import asdict, dataclass
import hashlib
import json
import math
from typing import ClassVar

from .contracts import digest, nonempty, reference


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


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
    comparison_json: str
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
        if type(self.comparison_json) is not str:
            raise ValueError("comparison must be canonical JSON text")
        try:
            comparison = json.loads(self.comparison_json)
        except (json.JSONDecodeError, TypeError) as exc:
            raise ValueError("comparison must be canonical JSON text") from exc
        if _canonical(comparison) != self.comparison_json or type(comparison) is not dict:
            raise ValueError("comparison JSON must be a canonical object")
        if comparison.get("status") not in ("compared", "incomplete"):
            raise ValueError("only completed deterministic comparisons can be enveloped")
        digest(comparison.get("base_plan_fingerprint"), "base_plan_fingerprint")
        digest(comparison.get("head_plan_fingerprint"), "head_plan_fingerprint")
        if type(comparison.get("changes")) is not list:
            raise ValueError("comparison changes must be an array")
        for change in comparison["changes"]:
            if type(change) is not dict or change.get("direction") not in ("decrease", "addition", "metadata", "unknown"):
                raise ValueError("comparison contains an invalid change row")
        if type(self.authors) is not tuple or any(type(author) is not str or not author.strip() for author in self.authors):
            raise ValueError("authors must be a tuple of canonical principal IDs")
        if tuple(sorted(set(self.authors))) != self.authors:
            raise ValueError("authors must be sorted and unique")

    @property
    def comparison(self):
        return json.loads(self.comparison_json)

    @property
    def id(self):
        body = {
            "schema": self.schema, "kind": self.kind, "candidate_id": self.candidate_id,
            "base": self.base, "head": self.head, "policy_digest": self.policy_digest,
            "binding_fingerprint": self.binding_fingerprint, "comparison": self.comparison,
            "authors": list(self.authors),
        }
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
        if not self.authors:
            raise ValueError("decrease comparison has no canonical author attribution")
        return self

    def to_dict(self):
        return _freeze_json({
            "schema": self.schema, "kind": self.kind, "id": self.id,
            "candidate_id": self.candidate_id, "base": self.base, "head": self.head,
            "policy_digest": self.policy_digest, "binding_fingerprint": self.binding_fingerprint,
            "comparison": self.comparison, "authors": list(self.authors),
        })

    @classmethod
    def from_port(cls, candidate, policy_digest, binding_fingerprint, comparison, authors):
        """Build an envelope from the compare output, excluding invocation telemetry."""
        if type(candidate) is not dict or type(comparison) is not dict:
            raise ValueError("candidate and comparison must be objects")
        if comparison.get("base", candidate.get("base")) != candidate.get("base") or comparison.get("head", candidate.get("commit")) != candidate.get("commit"):
            raise ValueError("port comparison base/head do not match the exact candidate")
        authors = tuple(authors)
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
        stable = _freeze_json(stable)
        has_decrease = stable.get("status") == "compared" and any(
            type(row) is dict and row.get("direction") == "decrease" for row in stable.get("changes", [])
        )
        if has_decrease and (not authors or authors != tuple(sorted(set(authors)))):
            raise ValueError("decrease comparison requires nonempty sorted canonical author attribution")
        if authors and authors != tuple(sorted(set(authors))):
            raise ValueError("canonical author attribution must be sorted and unique")
        return cls(
            candidate["id"], candidate["base"], candidate["commit"], policy_digest,
            binding_fingerprint, _canonical(stable), authors,
        )

    @classmethod
    def from_dict(cls, value):
        if type(value) is not dict or type(value.get("schema")) is not int or value.get("schema") != cls.schema or value.get("kind") != cls.kind:
            raise ValueError("invalid test-weakening comparison record")
        if set(value) != {"schema", "kind", "id", "candidate_id", "base", "head", "policy_digest", "binding_fingerprint", "comparison", "authors"}:
            raise ValueError("invalid test-weakening comparison fields")
        record = cls(
            value["candidate_id"], value["base"], value["head"], value["policy_digest"],
            value["binding_fingerprint"], _canonical(value["comparison"]), tuple(value["authors"]),
        )
        if value.get("id") != record.id or _canonical(value) != _canonical(record.to_dict()):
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
        if type(self.granted_at) not in (int, float) or type(self.expires_at) not in (int, float) or not math.isfinite(self.granted_at) or not math.isfinite(self.expires_at) or self.expires_at <= self.granted_at:
            raise ValueError("approval expiry must follow its grant time")

    @property
    def id(self):
        body = {"schema": self.schema, "kind": self.kind, **asdict(self)}
        return self.kind + ":" + hashlib.sha256(_canonical(body).encode("ascii")).hexdigest()

    def to_dict(self):
        return _freeze_json({"schema": self.schema, "kind": self.kind, "id": self.id, **asdict(self)})

    @classmethod
    def from_dict(cls, value):
        expected = {"schema", "kind", "id", "comparison_id", "candidate_id", "principal_id", "review", "granted_at", "expires_at"}
        if type(value) is not dict or type(value.get("schema")) is not int or value.get("schema") != cls.schema or value.get("kind") != cls.kind or set(value) != expected:
            raise ValueError("invalid test-weakening approval record")
        record = cls(
            value["comparison_id"], value["candidate_id"], value["principal_id"],
            value["review"], value["granted_at"], value["expires_at"],
        )
        if value.get("id") != record.id or _canonical(value) != _canonical(record.to_dict()):
            raise ValueError("test-weakening approval content ID is invalid")
        return record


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
        if type(self.intent_at) not in (int, float) or not math.isfinite(self.intent_at):
            raise ValueError("intent time must be finite numeric time")

    @property
    def id(self):
        body = {"schema": self.schema, "kind": self.kind, **asdict(self)}
        return self.kind + ":" + hashlib.sha256(_canonical(body).encode("ascii")).hexdigest()

    def to_dict(self):
        return _freeze_json({"schema": self.schema, "kind": self.kind, "id": self.id, **asdict(self)})

    @classmethod
    def from_dict(cls, value):
        expected = {"schema", "kind", "id", "comparison_id", "candidate_id", "policy_digest", "approval_ids", "principals", "reviews", "intent_at"}
        if type(value) is not dict or type(value.get("schema")) is not int or value.get("schema") != cls.schema or value.get("kind") != cls.kind or set(value) != expected:
            raise ValueError("invalid test-weakening authorization record")
        record = cls(
            value["comparison_id"], value["candidate_id"], value["policy_digest"],
            tuple(value["approval_ids"]), tuple(value["principals"]), tuple(value["reviews"]), value["intent_at"],
        )
        if value.get("id") != record.id or _canonical(value) != _canonical(record.to_dict()):
            raise ValueError("test-weakening authorization content ID is invalid")
        return record


def _comparison_context(ctx, comparison_id, candidate_id):
    from . import promotion
    from .batches import Failure, load_batch

    connection = ctx.store.connection
    link = connection.execute(
        "SELECT p.* FROM plan_weakening_comparisons pc JOIN plans p ON p.id=pc.plan_id "
        "WHERE pc.comparison_id=? AND p.candidate_id=? ORDER BY p.created,p.id LIMIT 1",
        (comparison_id, candidate_id),
    ).fetchone()
    if link is None:
        raise Failure("invalid", "invalid", "no exact plan binds this candidate and weakening comparison")
    comparison_row = connection.execute("SELECT * FROM test_weakening_comparisons WHERE id=?", (comparison_id,)).fetchone()
    if comparison_row is None:
        raise Failure("invalid", "invalid", "weakening comparison was not recorded")
    try:
        comparison = TestWeakeningComparison.from_dict(json.loads(comparison_row["record"]))
    except (ValueError, TypeError, json.JSONDecodeError) as exc:
        raise Failure("invalid", "invalid", "weakening comparison record is malformed") from exc
    if comparison.id != comparison_id or comparison.candidate_id != candidate_id:
        raise Failure("invalid", "invalid", "weakening comparison does not match its recorded candidate")
    trusted = connection.execute(
        "SELECT digest FROM trusted_policies WHERE authority=? ORDER BY seq DESC LIMIT 1", (link["authority"],),
    ).fetchone()
    if trusted is None or trusted["digest"] != comparison.policy_digest:
        raise Failure("stale", "stale-policy", "weakening approval requires the comparison's policy to remain trusted")
    try:
        comparison.require_approvable()
    except ValueError as exc:
        raise Failure("blocked", "test-weakening-approval", str(exc)) from exc
    batch = load_batch(connection, link["batch"])
    repository = promotion.repository_for(batch, link["gate"])
    return connection, link, batch, repository, comparison


def _comparison_lease(ctx, plan_row, batch, owner, seconds):
    from . import promotion

    return promotion.acquire(
        ctx, promotion.target_resource(plan_row["gate"], batch, plan_row["target"]),
        owner, seconds, write_authority=batch["authority"] if plan_row["gate"] != "task" else None,
    )


def approve_test_weakening(
    ctx, comparison_id, candidate_id, principal_id, expires_in, review=None,
    owner=None, seconds=600, *, expected_ref=None, expected_head=None,
):
    """Grant exact-comparison approval under the protected target lease."""
    from . import gitops, promotion
    from .batches import Failure, default_owner, invalid
    from .verifier import stored_weakening_comparison
    from pathlib import Path

    nonempty(principal_id, "authenticated principal")
    if review is not None:
        nonempty(review, "review")
    if type(expires_in) is not int or not 60 <= expires_in <= 2592000:
        raise invalid("expires-in: expected an integer from 60 to 2592000 seconds")
    connection, plan_row, batch, repository, comparison = _comparison_context(ctx, comparison_id, candidate_id)
    if principal_id in comparison.authors:
        raise Failure("blocked", "self-approval", "a candidate author cannot approve a test decrease in their own candidate")
    if expected_ref != plan_row["target"] or expected_head != json.loads(plan_row["candidate"])["commit"]:
        raise Failure("stale", "stale-candidate", "weakening approval requires the exact candidate target and head")
    current = stored_weakening_comparison(connection, plan_row["id"])
    if current is None or current.id != comparison.id:
        raise Failure("stale", "comparison-changed", "the comparison is no longer bound to the plan")
    owner = owner or default_owner()
    lease = _comparison_lease(ctx, plan_row, batch, owner, seconds)
    result = {}
    try:
        with ctx.store.transaction() as tx:
            ctx.store.check(tx, lease)
            current_plan = tx.execute("SELECT record,candidate,target FROM plans WHERE id=?", (plan_row["id"],)).fetchone()
            if current_plan is None or (current_plan["record"], current_plan["candidate"], current_plan["target"]) != (plan_row["record"], plan_row["candidate"], plan_row["target"]):
                raise Failure("stale", "candidate-changed", "the weakening plan or candidate changed before approval")
            now = ctx.store.clock()
            existing = tx.execute(
                "SELECT * FROM test_weakening_approvals WHERE comparison_id=? AND candidate_id=? AND principal_id=? "
                "AND identity_kind='trusted-principal' AND revoked_at IS NULL AND expires_at>?",
                (comparison.id, candidate_id, principal_id, now),
            ).fetchone()
            if existing is not None:
                previous = TestWeakeningApproval.from_dict(json.loads(existing["record"]))
                if previous.review != review:
                    raise Failure("conflict", "weakening-approval-exists", "this principal already holds live approval with a different review reference")
                result.update({"approval_id": existing["id"], "comparison_id": comparison.id, "candidate_id": candidate_id, "principal_id": principal_id, "review": review, "expires_at": existing["expires_at"], "repeated": True, "approval": previous.to_dict()})
            else:
                record = TestWeakeningApproval(comparison.id, candidate_id, principal_id, review, now, now + expires_in)
                tx.execute(
                    "INSERT OR IGNORE INTO test_weakening_approvals(id,comparison_id,candidate_id,principal_id,review,identity_kind,granted_at,expires_at,revoked_at,record) VALUES (?,?,?,?,?,'trusted-principal',?,?,NULL,?)",
                    (record.id, comparison.id, candidate_id, principal_id, review, now, now + expires_in,
                     json.dumps(record.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)),
                )
                existing = tx.execute("SELECT * FROM test_weakening_approvals WHERE id=?", (record.id,)).fetchone()
                if existing is None or existing["identity_kind"] != "trusted-principal":
                    raise Failure("conflict", "weakening-approval-exists", "approval ID conflicts with a different identity record")
                result.update({"approval_id": record.id, "comparison_id": comparison.id, "candidate_id": candidate_id, "principal_id": principal_id, "review": review, "granted_at": now, "expires_at": now + expires_in, "repeated": False, "approval": record.to_dict()})
            ctx.store.check(tx, lease)
    except promotion.LeaseLost as exc:
        raise Failure("stale", "lease-lost", str(exc)) from exc
    finally:
        promotion.release(ctx, lease, result)
    return "ok", result


def revoke_test_weakening(ctx, approval_id, owner=None, seconds=600, *, expected_ref=None, expected_head=None):
    """Revoke one exact grant under the same target lease used by intent."""
    from . import gitops, promotion
    from .batches import Failure, default_owner, invalid
    from pathlib import Path

    connection = ctx.store.connection
    row = connection.execute("SELECT * FROM test_weakening_approvals WHERE id=?", (approval_id,)).fetchone()
    if row is None:
        raise invalid(f"unknown weakening approval {approval_id!r}")
    plan_link = connection.execute(
        "SELECT p.* FROM plan_weakening_comparisons pc JOIN plans p ON p.id=pc.plan_id AND p.candidate_id=? "
        "WHERE pc.comparison_id=? ORDER BY p.created,p.id LIMIT 1",
        (row["candidate_id"], row["comparison_id"]),
    ).fetchone()
    if plan_link is None:
        raise Failure("invalid", "invalid", "weakening approval has no plan fence")
    from .batches import load_batch
    batch = load_batch(connection, plan_link["batch"])
    repository = promotion.repository_for(batch, plan_link["gate"])
    if expected_ref != plan_link["target"] or gitops.resolve(Path(repository), expected_ref) != expected_head:
        raise Failure("stale", "stale-candidate", "weakening revocation target changed; provide its current exact head")
    owner = owner or default_owner()
    lease = _comparison_lease(ctx, plan_link, batch, owner, seconds)
    result = {"approval_id": approval_id, "comparison_id": row["comparison_id"], "candidate_id": row["candidate_id"]}
    try:
        with ctx.store.transaction() as tx:
            ctx.store.check(tx, lease)
            current = tx.execute("SELECT * FROM test_weakening_approvals WHERE id=?", (approval_id,)).fetchone()
            if current is None:
                raise Failure("stale", "approval-changed", "weakening approval disappeared")
            if current["revoked_at"] is None:
                now = ctx.store.clock()
                tx.execute("UPDATE test_weakening_approvals SET revoked_at=? WHERE id=? AND revoked_at IS NULL", (now, approval_id))
                result["revoked_at"] = now
            else:
                result["revoked_at"] = current["revoked_at"]
                result["repeated"] = True
            ctx.store.check(tx, lease)
    except promotion.LeaseLost as exc:
        raise Failure("stale", "lease-lost", str(exc)) from exc
    finally:
        promotion.release(ctx, lease, result)
    return "ok", result
