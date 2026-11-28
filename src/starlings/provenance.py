"""Immutable, content-addressed records for integration baselines and candidates.

These helpers are internal storage primitives. Baseline records are immutable;
the protected service operation selects one through a separately versioned
active pointer. A staged candidate records the exact target head it was built
on and proves its Git first parent against the object database before storing.
"""

from __future__ import annotations

from dataclasses import dataclass
from contextlib import nullcontext
import json
import re
from copy import deepcopy

from . import gitops
from .contracts import Assembly, Candidate, Record, digest, nonempty, reference


_BRANCH = re.compile(r"refs/heads/[A-Za-z0-9._/-]+")
_OID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")


class _FrozenDict(dict):
    """JSON mapping snapshot; deepcopy intentionally returns ordinary JSON."""

    def _immutable(self, *args, **kwargs):
        raise TypeError("provenance records are immutable")

    __setitem__ = __delitem__ = __ior__ = clear = pop = popitem = setdefault = update = _immutable

    def __deepcopy__(self, memo):
        return {deepcopy(key, memo): deepcopy(value, memo) for key, value in self.items()}


def _freeze_json(value):
    if type(value) is dict:
        return _FrozenDict({key: _freeze_json(child) for key, child in value.items()})
    if type(value) is list:
        return tuple(_freeze_json(child) for child in value)
    if value is None or type(value) in (str, int, float, bool):
        return value
    raise ValueError("provenance record fields must be JSON values")


def _plain_json(value):
    return json.loads(json.dumps(value, sort_keys=True, separators=(",", ":")))


def _canonical(record):
    value = record.to_dict() if isinstance(record, Record) else record
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _authority_ref(authority, target_ref):
    nonempty(authority, "authority")
    if (type(target_ref) is not str or not _BRANCH.fullmatch(target_ref)
            or target_ref.endswith(("/", ".")) or any(part.startswith(".") or part.endswith(".lock") for part in target_ref.removeprefix("refs/heads/").split("/"))
            or any(value in target_ref for value in ("..", "@{", "//"))
            or re.search(r"[\s~^:?*\[\\\x7f]", target_ref)
            or target_ref.removeprefix("refs/heads/") in ("", "@")):
        raise ValueError("target_ref: expected a fully qualified branch ref")


@dataclass(frozen=True)
class BaselineProvenance(Record):
    authority: str
    target_ref: str
    baseline_head: str
    kind = "baseline-provenance"

    def __post_init__(self):
        _authority_ref(self.authority, self.target_ref)
        digest(self.baseline_head, "baseline_head", (40, 64))


@dataclass(frozen=True)
class StagedCandidateProvenance(Record):
    authority: str
    target_ref: str
    base_head: str
    candidate_id: str
    candidate_commit: str
    first_parent: str
    parents: tuple[str, ...]
    candidate_record: dict
    assembly_record: dict
    policy_digest: str | None = None
    evidence_refs: tuple[str, ...] = ()
    kind = "staged-candidate-provenance"

    def __post_init__(self):
        object.__setattr__(self, "candidate_record", _freeze_json(self.candidate_record))
        object.__setattr__(self, "assembly_record", _freeze_json(self.assembly_record))
        _authority_ref(self.authority, self.target_ref)
        digest(self.base_head, "base_head", (40, 64))
        reference(self.candidate_id, "candidate")
        digest(self.candidate_commit, "candidate_commit", (40, 64))
        digest(self.first_parent, "first_parent", (40, 64))
        if self.first_parent != self.base_head:
            raise ValueError("candidate first parent must equal the recorded target base head")
        if type(self.parents) is not tuple or not self.parents or self.parents[0] != self.first_parent:
            raise ValueError("parents: first parent must be the recorded target base head")
        if any(not isinstance(parent, str) or not _OID.fullmatch(parent) for parent in self.parents):
            raise ValueError("parents: expected ordered Git object IDs")
        if not isinstance(self.candidate_record, dict) or not isinstance(self.assembly_record, dict):
            raise ValueError("candidate_record and assembly_record must be JSON objects")
        if self.policy_digest is not None:
            digest(self.policy_digest, "policy_digest")
        if type(self.evidence_refs) is not tuple:
            raise ValueError("evidence_refs: expected an ordered tuple")
        for item in self.evidence_refs:
            reference(item, "evidence")
        candidate = Candidate(
            self.candidate_record["repository"], self.candidate_record["authority"],
            self.candidate_record["target"], self.candidate_record["base"],
            tuple(self.candidate_record["parents"]), self.candidate_record["tree"],
            self.candidate_record["commit"],
        )
        if candidate.id != self.candidate_id:
            raise ValueError("candidate record content ID does not match candidate_id")
        if candidate.to_dict() != _plain_json(self.candidate_record):
            raise ValueError("candidate record is not the exact canonical Candidate model")
        if (candidate.authority, candidate.target, candidate.base, candidate.commit, candidate.parents) != (
            self.authority, self.target_ref, self.base_head, self.candidate_commit,
            self.parents,
        ):
            raise ValueError("candidate record conflicts with authority, target, base or parent bindings")
        if self.candidate_record.get("id") != self.candidate_id:
            raise ValueError("candidate record id does not match candidate_id")
        try:
            assembly = Assembly(
                self.assembly_record["candidate_id"], self.assembly_record["batch"],
                tuple(self.assembly_record["lanes"]),
                tuple((entry[0], entry[1], entry[2], entry[3], tuple(tuple(dep) for dep in entry[4]))
                      for entry in self.assembly_record["entries"]),
                tuple(tuple(item) for item in self.assembly_record["resolutions"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("assembly record is malformed") from exc
        if (self.assembly_record.get("kind") != "assembly"
                or self.assembly_record.get("id") != assembly.id
                or assembly.candidate_id != self.candidate_id
                or assembly.to_dict() != _plain_json(self.assembly_record)):
            raise ValueError("assembly record content ID or candidate binding is invalid")


def _insert_immutable(connection, table, identity, values, created):
    row = connection.execute(f"SELECT * FROM {table} WHERE {identity[0]} = ?", (identity[1],)).fetchone()
    if row is not None:
        if any(row[key] != value for key, value in values.items()):
            raise ValueError("provenance identity already exists with conflicting bindings")
        return False
    try:
        columns = tuple(values) + ("created",)
        sql = f"INSERT INTO {table} ({', '.join(columns)}) VALUES ({', '.join('?' for _ in columns)})"
        connection.execute(sql, tuple(values.values()) + (created,))
    except Exception as exc:
        raise ValueError("provenance identity conflicts with an existing record") from exc
    return True


def _transaction(store, connection):
    return store.transaction() if connection is None else nullcontext(connection)


def record_baseline(store, repository, authority, target_ref, baseline_head, *, connection=None):
    """Persist a verified baseline record; internal only, not a public operation."""
    record = BaselineProvenance(authority, target_ref, baseline_head)
    if gitops.resolve(repository, baseline_head) != baseline_head:
        raise ValueError("baseline head is not an actual commit in the authority object database")
    if gitops.ref_value(repository, target_ref) != baseline_head:
        raise ValueError("baseline head does not equal the authority target ref")
    values = {
        "record_id": record.id, "authority": authority, "target_ref": target_ref,
        "baseline_head": baseline_head, "record_json": _canonical(record),
    }
    with _transaction(store, connection) as tx:
        # The explicit unique key also rejects different content for an already
        # recorded authority/target/head identity.
        _insert_immutable(tx, "provenance_baselines", ("record_id", record.id), values, store.clock())
        existing = tx.execute(
            "SELECT record_id, record_json FROM provenance_baselines WHERE authority=? AND target_ref=? AND baseline_head=?",
            (authority, target_ref, baseline_head),
        ).fetchone()
        if existing is None or existing["record_id"] != record.id or existing["record_json"] != _canonical(record):
            raise ValueError("baseline provenance identity has conflicting content")
    return record


def record_staged_candidate(store, repository, *, authority, target_ref, base_head,
                            candidate_record, assembly_record, policy_digest=None,
                            evidence_refs=(), connection=None):
    """Persist candidate/assembly provenance after checking real Git lineage."""
    candidate = Candidate(
        candidate_record["repository"], candidate_record["authority"],
        candidate_record["target"], candidate_record["base"],
        tuple(candidate_record["parents"]), candidate_record["tree"],
        candidate_record["commit"],
    )
    record = StagedCandidateProvenance(
        authority, target_ref, base_head, candidate.id, candidate.commit,
        candidate.parents[0], candidate.parents, candidate_record, assembly_record,
        policy_digest, tuple(evidence_refs),
    )
    if gitops.resolve(repository, base_head) != base_head:
        raise ValueError("candidate target base is not an actual commit in the authority object database")
    if gitops.resolve(repository, candidate.commit) != candidate.commit:
        raise ValueError("candidate commit is not an actual commit in the authority object database")
    actual_parents = gitops.parents_of(repository, candidate.commit)
    if actual_parents != record.parents:
        raise ValueError("candidate commit parent list differs from its provenance record")
    if gitops.tree_of(repository, candidate.commit) != candidate.tree:
        raise ValueError("candidate commit tree differs from its provenance record")
    if not gitops.is_ancestor(repository, base_head, candidate.commit):
        raise ValueError("candidate is unrelated to its recorded target base")

    values = {
        "record_id": record.id,
        "candidate_id": candidate.id,
        "authority": authority,
        "target_ref": target_ref,
        "base_head": base_head,
        "candidate_commit": candidate.commit,
        "first_parent": record.first_parent,
        "parents_json": json.dumps(record.parents, separators=(",", ":")),
        "candidate_record_json": _canonical(record.candidate_record),
        "assembly_record_json": _canonical(record.assembly_record),
        "policy_digest": record.policy_digest,
        "evidence_refs_json": json.dumps(record.evidence_refs, separators=(",", ":")),
    }
    with _transaction(store, connection) as tx:
        _insert_immutable(tx, "staged_candidate_provenance", ("record_id", record.id), values, store.clock())
        existing = tx.execute(
            "SELECT * FROM staged_candidate_provenance WHERE authority=? AND target_ref=? AND candidate_id=?",
            (authority, target_ref, candidate.id),
        ).fetchone()
        if existing is None or any(existing[key] != value for key, value in values.items()):
            raise ValueError("candidate provenance identity has conflicting content")
    return record


def get_baseline(store, authority, target_ref, baseline_head):
    row = store.connection.execute(
        "SELECT record_json FROM provenance_baselines WHERE authority=? AND target_ref=? AND baseline_head=?",
        (authority, target_ref, baseline_head),
    ).fetchone()
    if row is None:
        return None
    value = json.loads(row[0])
    record = BaselineProvenance(value["authority"], value["target_ref"], value["baseline_head"])
    if value != record.to_dict() or value["id"] != record.id:
        raise ValueError("stored baseline provenance record is malformed or has a conflicting content ID")
    return value


def get_active_baseline(store, authority, target_ref):
    """Return the explicit active baseline selection, validating all bindings."""
    row = store.connection.execute(
        "SELECT active.record_id, active.version, active.updated, baseline.authority, "
        "baseline.target_ref, baseline.baseline_head, baseline.record_json "
        "FROM provenance_active_baselines AS active "
        "LEFT JOIN provenance_baselines AS baseline ON baseline.record_id = active.record_id "
        "WHERE active.authority=? AND active.target_ref=?",
        (authority, target_ref),
    ).fetchone()
    if row is None:
        return None
    if row["authority"] != authority or row["target_ref"] != target_ref:
        raise ValueError("active baseline pointer conflicts with its authority or target binding")
    value = json.loads(row["record_json"])
    record = BaselineProvenance(authority, target_ref, row["baseline_head"])
    if value != record.to_dict() or value.get("id") != row["record_id"]:
        raise ValueError("active baseline record is malformed or has a conflicting content ID")
    return {
        "record": value,
        "version": row["version"],
        "updated": row["updated"],
    }


def set_active_baseline(
    store, repository, authority, target_ref, baseline_head, *,
    expected_version, expected_record_id, connection=None,
):
    """Append the verified baseline and CAS the explicit active pointer.

    A missing pointer is version 0 with no expected record. Replacements must
    name both the exact version and record they observed. No caller may infer
    the selected baseline from historical record order.
    """
    if type(expected_version) is not int or expected_version < 0:
        raise ValueError("expected baseline version must be a nonnegative integer")
    if expected_record_id is not None:
        if (type(expected_record_id) is not str
                or not expected_record_id.startswith("baseline-provenance:")):
            raise ValueError("expected baseline record id is invalid")
        digest(expected_record_id.split(":", 1)[1], "expected baseline record id")
    if (expected_version == 0) != (expected_record_id is None):
        raise ValueError("an empty baseline selection requires version 0 and no record id")

    # The service holds the shared target lease across selection and commit.
    # Recheck the branch inside the transaction in case it moved before that
    # lease was acquired.
    BaselineProvenance(authority, target_ref, baseline_head)
    if gitops.resolve(repository, baseline_head) != baseline_head:
        raise ValueError("baseline head is not an actual commit in the authority object database")
    if gitops.ref_value(repository, target_ref) != baseline_head:
        raise ValueError("baseline head does not equal the authority target ref")

    with _transaction(store, connection) as tx:
        if gitops.ref_value(repository, target_ref) != baseline_head:
            raise ValueError("baseline head changed before active selection")
        stored = record_baseline(
            store, repository, authority, target_ref, baseline_head, connection=tx,
        )
        current = tx.execute(
            "SELECT record_id, version FROM provenance_active_baselines "
            "WHERE authority=? AND target_ref=?",
            (authority, target_ref),
        ).fetchone()
        if current is None:
            if expected_version != 0 or expected_record_id is not None:
                raise ValueError("active baseline selection changed; refresh and retry")
            now = store.clock()
            tx.execute(
                "INSERT INTO provenance_active_baselines(authority, target_ref, record_id, version, updated) "
                "VALUES (?, ?, ?, 1, ?)",
                (authority, target_ref, stored.id, now),
            )
            return {"record": stored.to_dict(), "version": 1, "updated": now, "changed": True}

        # Validate the pointer target even when a caller is about to replace it;
        # a corrupt cross-authority pointer must never be silently overwritten.
        active = tx.execute(
            "SELECT authority, target_ref FROM provenance_baselines WHERE record_id=?",
            (current["record_id"],),
        ).fetchone()
        if active is None or active["authority"] != authority or active["target_ref"] != target_ref:
            raise ValueError("active baseline pointer conflicts with its authority or target binding")
        if current["version"] != expected_version or current["record_id"] != expected_record_id:
            raise ValueError("active baseline selection changed; refresh and retry")
        if current["record_id"] == stored.id:
            selected = get_active_baseline(store, authority, target_ref)
            return {**selected, "changed": False}
        next_version = expected_version + 1
        now = store.clock()
        changed = tx.execute(
            "UPDATE provenance_active_baselines SET record_id=?, version=?, updated=? "
            "WHERE authority=? AND target_ref=? AND version=? AND record_id=?",
            (stored.id, next_version, now, authority, target_ref,
             expected_version, expected_record_id),
        ).rowcount
        if changed != 1:
            raise ValueError("active baseline selection changed; refresh and retry")
        return {
            "record": stored.to_dict(), "version": next_version,
            "updated": now, "changed": True,
        }


def get_staged_candidate(store, authority, target_ref, candidate_id):
    row = store.connection.execute(
        "SELECT * FROM staged_candidate_provenance WHERE authority=? AND target_ref=? AND candidate_id=?",
        (authority, target_ref, candidate_id),
    ).fetchone()
    if row is None:
        return None
    candidate_record = json.loads(row["candidate_record_json"])
    assembly_record = json.loads(row["assembly_record_json"])
    record = StagedCandidateProvenance(
        row["authority"], row["target_ref"], row["base_head"], row["candidate_id"],
        row["candidate_commit"], row["first_parent"], tuple(json.loads(row["parents_json"])),
        candidate_record, assembly_record, row["policy_digest"],
        tuple(json.loads(row["evidence_refs_json"])),
    )
    if record.id != row["record_id"]:
        raise ValueError("stored staged-candidate provenance has a conflicting content ID")
    return {
        "record_id": record.id,
        "candidate": record.candidate_record,
        "assembly": record.assembly_record,
        "policy_digest": record.policy_digest,
        "evidence_refs": list(record.evidence_refs),
    }
