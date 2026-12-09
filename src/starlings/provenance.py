"""Immutable, content-addressed records for integration baselines and candidates.

These helpers are internal storage primitives. Baseline records are immutable;
the protected service operation selects one through a separately versioned
active pointer. A staged candidate records the exact target head it was built
on and proves its Git first parent against the object database before storing.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from contextlib import nullcontext
from contextlib import contextmanager
from contextvars import ContextVar
import json
import hashlib
import re
import secrets
from copy import deepcopy

from . import gitops
from .contracts import Assembly, Candidate, Record, digest, nonempty, plan_from_dict, reference
from . import check_adapter
from .refs import valid_heads_ref


_OID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
_MAX_HISTORY_STEPS = 10_000
_park_validation = ContextVar("starlings_provenance_park_validation", default=None)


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
    if not valid_heads_ref(target_ref):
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
class ReviewedExternalTransition(Record):
    authority: str
    target_ref: str
    park_id: str
    expected_head: str
    observed_head: str
    baseline_record_id: str
    baseline_version: int
    predecessor_head: str
    accepted_head: str
    source_direction: str
    review_reason: str
    evidence_refs: tuple[str, ...]
    kind = "reviewed-external-transition"

    def __post_init__(self):
        _authority_ref(self.authority, self.target_ref)
        if type(self.park_id) is not str or not self.park_id.startswith("provenance-park:"):
            raise ValueError("park_id: expected an exact provenance park identifier")
        for name in ("expected_head", "observed_head", "predecessor_head", "accepted_head"):
            digest(getattr(self, name), name, (40, 64))
        if self.predecessor_head != self.expected_head or self.accepted_head != self.observed_head:
            raise ValueError("external transition must bind the exact parked pair")
        if type(self.baseline_version) is not int or self.baseline_version <= 0:
            raise ValueError("baseline_version: expected a selected baseline version")
        if type(self.baseline_record_id) is not str or not self.baseline_record_id.startswith("baseline-provenance:"):
            raise ValueError("baseline_record_id: expected a baseline provenance id")
        digest(self.baseline_record_id.split(":", 1)[1], "baseline_record_id")
        if self.source_direction not in ("upstream", "local"):
            raise ValueError("source_direction: expected upstream or local")
        nonempty(self.review_reason, "review_reason")
        if len(self.review_reason) > 1024:
            raise ValueError("review_reason: exceeds size limit")
        if type(self.evidence_refs) is not tuple or len(self.evidence_refs) > 32:
            raise ValueError("evidence_refs: expected a bounded tuple")
        for item in self.evidence_refs:
            reference(item, "evidence")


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


class ProvenanceError(ValueError):
    """A protected head cannot be established from the enrolled provenance."""

    def __init__(self, code, message, *, expected_head=None, observed_head=None, baseline=None):
        super().__init__(message)
        self.code = code
        self.expected_head = expected_head
        self.observed_head = observed_head
        self.baseline = baseline


def active_park(store, authority, target_ref):
    rows = store.connection.execute(
        "SELECT * FROM provenance_parks WHERE authority=? AND target_ref=? ORDER BY created, park_id",
        (authority, target_ref),
    ).fetchall()
    for row in rows:
        park = dict(row)
        if (type(park["park_id"]) is not str or not park["park_id"].startswith("provenance-park:")
                or (park["expected_head"] is not None and not _OID.fullmatch(park["expected_head"]))
                or (park["observed_head"] is not None and not _OID.fullmatch(park["observed_head"]))
                or type(park["baseline_version"]) is not int or park["baseline_version"] < 0
                or type(park["reason"]) is not str or not park["reason"]):
            raise ProvenanceError("provenance-corrupt", "stored provenance park is malformed")
        resolution = store.connection.execute(
            "SELECT * FROM provenance_park_resolutions WHERE park_id=?", (park["park_id"],)
        ).fetchall()
        if len(resolution) > 1:
            raise ProvenanceError("provenance-corrupt", "stored park has multiple reviewed resolutions")
        if resolution:
            _validate_park_resolution(store, park, dict(resolution[0]))
        else:
            return park
    return None


def _resolution_model(record):
    refs = json.loads(record["evidence_refs_json"])
    if type(refs) is not list:
        raise ValueError("evidence references are malformed")
    return ReviewedExternalTransition(
        record["authority"], record["target_ref"], record["park_id"],
        record["expected_head"], record["observed_head"], record["baseline_record_id"],
        record["baseline_version"], record["predecessor_head"], record["accepted_head"],
        record["source_direction"], record["review_reason"], tuple(refs),
    )


def resolution_record_document(record):
    """Return the canonical public content-ID model for a stored transition."""
    return _resolution_model(record).to_dict()


def resolution_record_id(*, authority, target_ref, park, source_direction, review_reason, evidence_refs):
    return ReviewedExternalTransition(
        authority, target_ref, park["park_id"], park["expected_head"], park["observed_head"],
        park["baseline_record_id"], park["baseline_version"], park["expected_head"],
        park["observed_head"], source_direction, review_reason, tuple(evidence_refs),
    ).id


def _validate_park_resolution(store, park, record):
    try:
        refs = json.loads(record["evidence_refs_json"])
        model = _resolution_model(record)
        if (record["record_id"] != model.id
                or (record["authority"], record["target_ref"], record["park_id"])
                != (park["authority"], park["target_ref"], park["park_id"])
                or record["expected_head"] != park["expected_head"]
                or record["observed_head"] != park["observed_head"]
                or record["baseline_record_id"] != park["baseline_record_id"]
                or record["baseline_version"] != park["baseline_version"]
                or record["predecessor_head"] != park["expected_head"]
                or record["accepted_head"] != park["observed_head"]
                or record["source_direction"] not in ("upstream", "local")
                or type(record["review_reason"]) is not str or not record["review_reason"]
                or type(refs) is not list or any(type(item) is not str for item in refs)
                or type(record["operation_id"]) is not str or not record["operation_id"]):
            raise ValueError("reviewed park resolution binding is invalid")
        for head in (record["predecessor_head"], record["accepted_head"]):
            if type(head) is not str or not _OID.fullmatch(head):
                raise ValueError("reviewed park transition contains an invalid object ID")
        operation = store.connection.execute(
            "SELECT method, principal_id, service_mode, mode_generation FROM operations WHERE id=?",
            (record["operation_id"],)
        ).fetchone()
        events = store.connection.execute(
            "SELECT correlation_id, record FROM audit_events WHERE operation_id=? AND event='provenance-park-resolution'",
            (record["operation_id"],),
        ).fetchall()
        if operation is None or operation["method"] != "history.accept_out_of_band" or len(events) != 1:
            raise ValueError("reviewed resolution has no unique durable operation and audit event")
        event = json.loads(events[0]["record"])
        if type(event) is not dict:
            raise ValueError("reviewed resolution audit event is not a JSON object")
        expected_event = {
            "method": "history.accept_out_of_band", "operationId": record["operation_id"],
            "event": "provenance-park-resolution", "targetRef": park["target_ref"],
            "parkId": park["park_id"], "resolutionRecordId": record["record_id"],
            "predecessorHead": record["predecessor_head"], "acceptedHead": record["accepted_head"],
            "sourceDirection": record["source_direction"], "reviewReason": record["review_reason"],
            "evidenceRefs": refs, "outcome": "accepted",
        }
        expected_correlation = "corr_" + record["operation_id"][3:] if record["operation_id"].startswith("op_") else None
        evaluations = event.get("authorityEvaluations")
        if (any(event.get(key) != value for key, value in expected_event.items())
                or expected_correlation is None
                or events[0]["correlation_id"] != expected_correlation
                or event.get("correlationId") != expected_correlation
                or event.get("principalId") != operation["principal_id"]
                or event.get("mode") != operation["service_mode"]
                or event.get("modeGeneration") != operation["mode_generation"]
                or type(evaluations) is not list or len(evaluations) != 1
                or type(evaluations[0]) is not dict
                or evaluations[0].get("rule") != "history.accept_out_of_band"
                or evaluations[0].get("requiredAuthority") != "uid-0"
                or evaluations[0].get("mode") != operation["service_mode"]
                or (operation["service_mode"] == "cooperative"
                    and (evaluations[0].get("result") != "not_enforced_cooperative"
                         or evaluations[0].get("identitySource") != "cooperative-local-owner"))):
            raise ValueError("reviewed resolution audit event does not match the immutable transition")
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
        raise ProvenanceError("provenance-corrupt", f"stored reviewed park resolution is malformed: {exc}") from exc
    return record


def _external_transitions(store, authority, target_ref, commit, limit):
    rows = store.connection.execute(
        "SELECT * FROM provenance_park_resolutions WHERE authority=? AND target_ref=? AND accepted_head=? "
        "ORDER BY record_id LIMIT ?",
        (authority, target_ref, commit, limit + 1),
    ).fetchall()
    if len(rows) > limit:
        raise ValueError("provenance exceeds the per-verification history bound")
    transitions = []
    for row in rows:
        record = dict(row)
        park_row = store.connection.execute(
            "SELECT * FROM provenance_parks WHERE park_id=?", (record["park_id"],),
        ).fetchone()
        if park_row is None:
            raise ProvenanceError("provenance-corrupt", "reviewed transition has no source park")
        resolution = _validate_park_resolution(store, dict(park_row), record)
        transitions.append(_HistoryEdge(resolution["predecessor_head"], resolution["record_id"]))
    return transitions


@contextmanager
def _park_predecessor_scope(store, park):
    token = _park_validation.set((store, park["authority"], park["target_ref"], park["park_id"], park["expected_head"]))
    try:
        yield
    finally:
        _park_validation.reset(token)


def validate_park_predecessor(store, repository, authority, park, *, release=False, ctx=None):
    """Privately validate only the exact expected endpoint behind one active park."""
    if (park.get("authority") != authority or park.get("expected_head") is None
            or park.get("observed_head") is None):
        raise ProvenanceError("provenance-unexplained", "park has no complete predecessor/accepted endpoint pair")
    target_ref = park["target_ref"]
    baseline = get_active_baseline(store, authority, target_ref)
    if (baseline is None or (baseline["record"]["id"], baseline["version"])
            != (park["baseline_record_id"], park["baseline_version"])):
        raise ProvenanceError("stale-candidate", "park provenance baseline changed before reviewed acceptance")
    with _park_predecessor_scope(store, park):
        if release:
            return verify_release_history(ctx, repository, authority, target_ref, park["expected_head"], required=True)
        return verify_staged_history(store, repository, authority, target_ref, park["expected_head"], required=True, ctx=ctx)


def assert_unparked(store, authority, target_ref):
    park = active_park(store, authority, target_ref)
    if park is not None:
        raise ProvenanceError(
            "provenance-parked",
            f"{target_ref} is parked for unexplained provenance history; after review, accept the exact parked history with the uid-0 history.accept_out_of_band operation (starlings provenance accept-history --target-ref {target_ref} --park-id {park['park_id']} --source-direction local|upstream --review <reason>)",
            expected_head=park["expected_head"], observed_head=park["observed_head"],
            baseline={"record_id": park["baseline_record_id"], "version": park["baseline_version"]},
        )


def park(store, authority, target_ref, *, expected_head, observed_head, baseline, reason):
    """Persist the first unresolved discrepancy for a target; only MS1-18 can resolve it."""
    _authority_ref(authority, target_ref)
    for value, label in ((expected_head, "expected_head"), (observed_head, "observed_head")):
        if value is not None and (type(value) is not str or not _OID.fullmatch(value)):
            raise ValueError(f"{label}: expected an object ID or missing ref")
    if baseline is None:
        baseline_id, baseline_version = None, 0
    elif "record" in baseline:
        baseline_id, baseline_version = baseline["record"]["id"], baseline["version"]
    else:
        baseline_id, baseline_version = baseline.get("record_id"), baseline.get("version", 0)
    nonempty(reason, "reason")
    identity = {
        "authority": authority, "target_ref": target_ref,
        "expected_head": expected_head, "observed_head": observed_head,
        "baseline_record_id": baseline_id, "baseline_version": baseline_version,
        "reason": reason,
    }
    park_id = "provenance-park:" + hashlib.sha256(
        (json.dumps(identity, sort_keys=True, separators=(",", ":")) + secrets.token_hex(16)).encode("utf-8")
    ).hexdigest()
    with store.transaction() as tx:
        existing = active_park(store, authority, target_ref)
        if existing is not None:
            return existing
        tx.execute(
            "INSERT INTO provenance_parks(park_id, authority, target_ref, expected_head, observed_head, baseline_record_id, baseline_version, reason, created) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (park_id, authority, target_ref, expected_head, observed_head, baseline_id,
             baseline_version, reason, store.clock()),
        )
        return dict(tx.execute("SELECT * FROM provenance_parks WHERE park_id=?", (park_id,)).fetchone())


def create_park_resolution(store, *, authority, target_ref, park, source_direction,
                           review_reason, evidence_refs, operation_id, connection):
    """Append the reviewed external transition and resolve exactly one park."""
    if (type(source_direction) is not str or source_direction not in ("upstream", "local")
            or type(review_reason) is not str or not review_reason.strip()
            or len(review_reason) > 1024 or any(ord(char) < 32 for char in review_reason)
            or type(evidence_refs) is not list or len(evidence_refs) > 32
            or any(type(item) is not str or not item.strip() or len(item) > 512
                   or any(ord(char) < 32 for char in item) for item in evidence_refs)
            or type(operation_id) is not str or not operation_id):
        raise ValueError("reviewed provenance resolution fields are malformed")
    if (park.get("authority") != authority or park.get("target_ref") != target_ref
            or park.get("expected_head") is None or park.get("observed_head") is None
            or not _OID.fullmatch(park["expected_head"])
            or not _OID.fullmatch(park["observed_head"])):
        raise ValueError("reviewed provenance resolution does not identify a complete active park")
    baseline = get_active_baseline(store, authority, target_ref)
    if (baseline is None or (baseline["record"]["id"], baseline["version"])
            != (park["baseline_record_id"], park["baseline_version"])):
        raise ValueError("reviewed provenance resolution baseline is stale or unavailable")
    value = {
        "authority": authority, "target_ref": target_ref, "park_id": park["park_id"],
        "expected_head": park["expected_head"], "observed_head": park["observed_head"],
        "baseline_record_id": baseline["record"]["id"], "baseline_version": baseline["version"],
        "predecessor_head": park["expected_head"], "accepted_head": park["observed_head"],
        "source_direction": source_direction, "review_reason": review_reason,
        "evidence_refs_json": json.dumps(evidence_refs, ensure_ascii=True, separators=(",", ":")),
        "operation_id": operation_id, "created": store.clock(),
    }
    value["record_id"] = _resolution_model(value).id
    _validate_park_resolution(store, park, value)
    connection.execute(
        "INSERT INTO provenance_park_resolutions(record_id, park_id, authority, target_ref, expected_head, observed_head, "
        "baseline_record_id, baseline_version, predecessor_head, accepted_head, source_direction, review_reason, "
        "evidence_refs_json, operation_id, created) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (value["record_id"], value["park_id"], value["authority"], value["target_ref"], value["expected_head"],
         value["observed_head"], value["baseline_record_id"], value["baseline_version"], value["predecessor_head"],
         value["accepted_head"], value["source_direction"], value["review_reason"], value["evidence_refs_json"],
         value["operation_id"], value["created"]),
    )
    return value


@dataclass(frozen=True)
class _HistoryEdge:
    predecessor: str
    reviewed_id: str | None = None
    staging_proof: _HistoryPath | None = None


@dataclass(frozen=True, eq=False)
class _HistoryPath:
    depth: int
    edge: _HistoryEdge | None = None
    suffix: _HistoryPath | None = None

    def reviewed_ids(self):
        pending = [self]
        visited = set()
        ids = set()
        while pending:
            path = pending.pop()
            if path in visited or path.edge is None:
                continue
            visited.add(path)
            if path.edge.reviewed_id is not None:
                ids.add(path.edge.reviewed_id)
            if path.edge.staging_proof is not None:
                pending.append(path.edge.staging_proof)
            pending.append(path.suffix)
        return sorted(ids)


class _MissingLandedReleaseEdge(ValueError):
    pass


class _NoHistoryPath(ValueError):
    pass


class _HistoryProof:
    """Transition proofs scoped to one verification call and authority."""

    def __init__(self, store, repository, authority, ctx):
        self.store = store
        self.repository = repository
        self.authority = authority
        self.ctx = ctx
        self.publications = None
        self.releases = {}
        self.paths = {}
        self.graph_edges = {}
        self.remaining = _MAX_HISTORY_STEPS

    def baseline(self, target_ref, head, required):
        permit = _park_validation.get()
        if permit is None or permit[:3] != (self.store, self.authority, target_ref) or permit[4] != head:
            assert_unparked(self.store, self.authority, target_ref)
        else:
            park = active_park(self.store, self.authority, target_ref)
            if park is None or park["park_id"] != permit[3] or park["expected_head"] != head:
                raise ProvenanceError("provenance-parked", "reviewed predecessor scope no longer matches the active park")
        baseline = get_active_baseline(self.store, self.authority, target_ref)
        if baseline is None:
            if required:
                raise ProvenanceError(
                    "provenance-not-configured",
                    f"{target_ref} has no explicitly selected provenance baseline",
                    observed_head=head,
                )
            return None
        base = baseline["record"]["baseline_head"]
        if gitops.resolve(self.repository, base) != base:
            raise ProvenanceError(
                "provenance-corrupt", "selected provenance baseline is missing from the authority object database",
                expected_head=base, observed_head=head, baseline=baseline,
            )
        if type(head) is not str or gitops.resolve(self.repository, head) != head:
            raise ProvenanceError(
                "provenance-unexplained", "observed protected head is not a commit in the authority object database",
                expected_head=base, observed_head=head, baseline=baseline,
            )
        return baseline

    def publication_predecessor(self, target_ref, commit):
        if self.ctx is None:
            return None
        if self.publications is None:
            self.publications = {}
            for row in self.store.connection.execute(
                "SELECT details, created FROM authority_journal WHERE operation='publish' AND state='complete'"
            ):
                try:
                    details = json.loads(row["details"])
                except (ValueError, TypeError):
                    continue
                if (isinstance(details, dict) and details.get("authority") == self.authority
                        and details.get("publish_staging") is True and isinstance(details.get("commit"), str)):
                    self.publications.setdefault(details["commit"], []).append((row["created"], details))
        journals = self.publications.get(commit)
        if not journals:
            return None
        parents = gitops.parents_of(self.repository, commit)
        if len(parents) != 2:
            return None
        old_release, old_staging = parents
        matches = []
        for created, details in journals:
            refspecs = details.get("refspecs")
            if (not isinstance(refspecs, list) or len(refspecs) != 2
                    or refspecs[1] != f"{commit}:{target_ref}"
                    or not isinstance(refspecs[0], str) or not refspecs[0].startswith(f"{commit}:refs/heads/")):
                continue
            release_ref = refspecs[0].split(":", 1)[1]
            _authority_ref(self.authority, release_ref)
            if release_ref == target_ref:
                continue
            release = release_ref.removeprefix("refs/heads/")
            staging = target_ref.removeprefix("refs/heads/")
            post = {release: commit, staging: commit}
            confirmed = details.get("upstream_heads") == [commit, commit]
            recovered = details.get("recovered") is True and details.get("observed_heads") == post
            if (details.get("expected") == {release: old_release, staging: old_staging}
                    and details.get("authority_before") == {release: commit, staging: old_staging}
                    and (confirmed or recovered)):
                matches.append((created, release_ref))
        if len(matches) != 1:
            return None
        created, release_ref = matches[0]
        staging_ref, finished = self.release_edge(release_ref, old_release, commit)
        if staging_ref != target_ref or finished > created:
            raise ValueError("staging publication does not match the landed release targets or timing")
        return old_staging

    def release_edge(self, target_ref, previous, commit):
        # An edge has no baseline dependency. A publication walk proves the
        # staging parent separately as its next step.
        key = (target_ref, previous, commit)
        if key not in self.releases:
            self.releases[key] = verify_landed_release_edge(
                self.ctx, self.repository, self.authority, target_ref, previous, commit,
            )
        return self.releases[key]

    def stage_predecessor(self, target_ref, commit):
        rows = self.store.connection.execute(
            "SELECT candidate_id FROM staged_candidate_provenance WHERE authority=? AND target_ref=? AND candidate_commit=?",
            (self.authority, target_ref, commit),
        ).fetchall()
        if not rows:
            return None
        if len(rows) != 1:
            raise ValueError("staging commit has multiple staged-candidate records")
        try:
            item = get_staged_candidate(self.store, self.authority, target_ref, rows[0]["candidate_id"])
            if item is None:
                raise ValueError("staged-candidate provenance record is missing")
            candidate = item["candidate"]
            if (candidate["commit"] != commit
                    or gitops.parents_of(self.repository, commit) != tuple(candidate["parents"])
                    or gitops.tree_of(self.repository, commit) != candidate["tree"]):
                raise ValueError("actual staged-candidate commit, parents or tree differ from the immutable record")
        except (ValueError, TypeError, KeyError, gitops.GitError) as exc:
            raise ProvenanceError("provenance-corrupt", f"invalid staged-candidate provenance: {exc}") from exc
        return candidate["base"]

    def _release_history_edge(self, target_ref, commit):
        parents = gitops.parents_of(self.repository, commit)
        trunk_rows = []
        pending_trunk_rows = []
        for row in self.store.connection.execute(
            "SELECT p.plan_id, p.old, p.state, plan.policy FROM promotions AS p "
            "JOIN plans AS plan ON plan.id=p.plan_id "
            "WHERE p.authority=? AND p.repository=? AND p.target=? AND p.new=? AND p.gate='release' "
            "AND p.state IN ('intent','ambiguous','landed')",
            (self.authority, str(self.repository), target_ref, commit),
        ):
            try:
                policy = json.loads(row["policy"])
                from . import topology
                managed = topology.managed_topology(policy)
            except (ValueError, TypeError, KeyError):
                continue
            if managed is not None and managed.topology == "trunk-only":
                (trunk_rows if row["state"] == "landed" else pending_trunk_rows).append(row)
        if pending_trunk_rows:
            raise ProvenanceError(
                "provenance-in-flight",
                "local trunk candidate belongs to an unresolved promotion operation; resolve it before treating this head as completed history",
                observed_head=commit,
            )
        if trunk_rows:
            if len(trunk_rows) != 1:
                raise ValueError("trunk commit has multiple landed release promotions")
            if not parents or parents[0] != trunk_rows[0]["old"]:
                raise ValueError("landed trunk promotion does not advance from the actual first parent")
            previous = parents[0]
            self.release_edge(target_ref, previous, commit)
            # A trunk candidate may have additional unique lane parents. They
            # are validated against the immutable candidate but are not trunk
            # history predecessors.
            return _HistoryEdge(previous)
        if len(parents) != 2:
            return None
        previous, staged = parents
        try:
            staging_ref, _ = self.release_edge(target_ref, previous, commit)
        except _MissingLandedReleaseEdge:
            return None
        baseline = self.baseline(staging_ref, staged, required=True)
        try:
            staging_proof = self.history_path(staging_ref, staged, baseline)
        except ProvenanceError as exc:
            if not isinstance(exc.__cause__, _NoHistoryPath):
                raise
            # This landed edge cannot prove its staging input under the
            # selected staging baseline. A reviewed release edge may still
            # independently prove this endpoint.
            return None
        return _HistoryEdge(previous, staging_proof=staging_proof)

    def _history_edges(self, target_ref, commit, release):
        reviewed = _external_transitions(self.store, self.authority, target_ref, commit, self.remaining)
        self.remaining -= len(reviewed)
        if release:
            landed = self._release_history_edge(target_ref, commit)
            return ([landed] if landed is not None else []) + reviewed
        staged = self.stage_predecessor(target_ref, commit)
        published = self.publication_predecessor(target_ref, commit)
        return [_HistoryEdge(head) for head in (staged, published) if head is not None] + reviewed

    def history_path(self, target_ref, head, baseline, *, release=False):
        record = baseline["record"]
        base = record["baseline_head"]
        key = (target_ref, record["id"], baseline["version"], release)
        paths = self.paths.setdefault(key, {base: _HistoryPath(0)})
        edges = self.graph_edges.setdefault(key, {})
        try:
            return self._find_path(target_ref, head, release, paths, edges)
        except ProvenanceError as exc:
            # Preserve diagnostics for errors in a release edge's staging proof.
            if exc.baseline is not None:
                raise
            raise ProvenanceError(
                exc.code, str(exc), expected_head=base, observed_head=head, baseline=baseline,
            ) from exc
        except Exception as exc:
            evidence = "release promotion" if release else "staging transition"
            raise ProvenanceError(
                "provenance-unexplained", f"{evidence} evidence is incomplete or inconsistent: {exc}",
                expected_head=base, observed_head=head, baseline=baseline,
            ) from exc

    def _find_path(self, target_ref, head, release, paths, edges):
        pending = deque([head])
        incoming = {head: None}
        while pending:
            commit = pending.popleft()
            if commit in paths:
                path = paths[commit]
                if path is None:
                    continue
                while commit != head:
                    child, edge = incoming[commit]
                    path = _HistoryPath(path.depth + 1, edge, path)
                    paths[child] = path
                    commit = child
                return path
            if self.remaining <= 0:
                raise ValueError("provenance exceeds the per-verification history bound")
            self.remaining -= 1
            if commit not in edges:
                edges[commit] = self._history_edges(target_ref, commit, release)
            for edge in edges[commit]:
                if edge.predecessor not in incoming:
                    incoming[edge.predecessor] = (commit, edge)
                    pending.append(edge.predecessor)
        # Only an exhausted search can prove that every visited node is a dead
        # end. A back edge alone says nothing about reachability.
        paths.update(dict.fromkeys(incoming))
        raise _NoHistoryPath("no exact transition path reaches the selected baseline")


def verify_staged_history(store, repository, authority, target_ref, head, *, required=False, ctx=None):
    """Walk the enrolled staging target's exact stage and publication transitions."""
    proof = _HistoryProof(store, repository, authority, ctx)
    baseline = proof.baseline(target_ref, head, required)
    if baseline is None:
        return {"status": "unsupported", "reason": "baseline-not-configured", "baseline": None}
    path = proof.history_path(target_ref, head, baseline)
    return {
        "status": "verified", "baseline": baseline, "head": head,
        "transitions": path.depth,
        "reviewedExternalTransitions": path.reviewed_ids(),
    }


def verify_release_history(ctx, repository, authority, target_ref, head, *, required=False):
    """Check release first-parent steps against landed evidence and staged ancestry."""
    proof = _HistoryProof(ctx.store, repository, authority, ctx)
    baseline = proof.baseline(target_ref, head, required)
    if baseline is None:
        return {"status": "unsupported", "reason": "baseline-not-configured", "baseline": None}
    path = proof.history_path(target_ref, head, baseline, release=True)
    return {
        "status": "verified", "baseline": baseline, "head": head,
        "transitions": path.depth,
        "reviewedExternalTransitions": path.reviewed_ids(),
    }


def _validate_approval_authorization(ctx, promotion_row, plan_model, candidate, policy, gate_name="release"):
    """Validate an approval-only landing against grants live at intent time."""
    from .contracts import ApprovalAuthorization

    store = ctx.store
    # The exact plan was derived from verified Starlings sources by the planner.
    # Its content ID, checked by the caller and bound by the intent below,
    # freezes the authors when current staging baselines or assignments change.
    authors = plan_model.authors
    gate = policy["gates"][gate_name]
    if ((plan_model.target, plan_model.base, plan_model.commit, plan_model.tree)
            != (candidate.target, candidate.base, candidate.commit, candidate.tree)
            or gate["scope"] != "none" or plan_model.required_approvals != gate.get("approvals", 0)):
        raise ValueError("approval-only plan record is not bound to the landed candidate and trusted gate")
    auth_row = store.connection.execute(
        "SELECT * FROM approval_authorizations WHERE id=?", (promotion_row["proof_id"],),
    ).fetchone()
    if auth_row is None:
        raise ValueError("approval authorization proof is missing")
    auth_value = json.loads(auth_row["record"])
    approvals = tuple(tuple(item) for item in auth_value["approvals"])
    authorization = ApprovalAuthorization(
        auth_value["plan_id"], auth_value["candidate_id"], auth_value["target"],
        auth_value["base"], auth_value["commit"], auth_value["policy_digest"],
        auth_value["required"], approvals, auth_value["intent_at"],
    )
    intent_at = promotion_row["created"]
    if (authorization.to_dict() != auth_value or authorization.id != auth_row["id"]
            or authorization.id != promotion_row["proof_id"]
            or authorization.plan_id != plan_model.id or authorization.candidate_id != candidate.id
            or authorization.target != candidate.target or authorization.base != candidate.base
            or authorization.commit != candidate.commit or authorization.policy_digest != plan_model.policy_digest
            or authorization.required != plan_model.required_approvals
            or authorization.intent_at != intent_at or auth_row["intent_at"] != intent_at or auth_row["created"] != intent_at
            or auth_row["plan_id"] != plan_model.id or auth_row["candidate_id"] != candidate.id
            or auth_row["target"] != candidate.target or auth_row["base"] != candidate.base
            or auth_row["commit_sha"] != candidate.commit or auth_row["policy_digest"] != plan_model.policy_digest
            or auth_row["required"] != authorization.required
            or tuple(json.loads(auth_row["approvals"])) != tuple(item[0] for item in approvals)):
        raise ValueError("approval authorization proof differs from the promotion intent")
    if tuple(json.loads(promotion_row["approvals"])) != tuple(item[0] for item in approvals):
        raise ValueError("promotion approvals differ from the immutable authorization proof")
    principals = set()
    for approval_id, principal, review in approvals:
        if principal in authors or principal in principals:
            raise ValueError("approval-only authorization includes an author or duplicate principal")
        principals.add(principal)
        grant = store.connection.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
        if (grant is None or grant["identity_kind"] != "trusted-principal"
                or grant["by_identity"] != principal or grant["review"] != review):
            raise ValueError("approval authorization differs from its recorded trusted-principal grant")
    return authorization


def _verify_trunk_provider_phase(store, authority, row, window, proof_bytes, policy):
    """Require the exact completed provider phase for a mirror trunk edge."""
    matches = []
    for journal in store.connection.execute(
        "SELECT * FROM authority_journal WHERE operation='trunk-provider' ORDER BY created, id"
    ):
        try:
            details = json.loads(journal["details"])
        except (ValueError, TypeError):
            continue
        if type(details) is dict and details.get("operationId") == window["operation_id"]:
            matches.append((journal, details))
    if len(matches) != 1:
        raise ValueError("trunk provider phase has no unique journal for the release operation")
    journal, details = matches[0]
    proof_sha = hashlib.sha256(proof_bytes).hexdigest()
    try:
        stored_proof = bytes.fromhex(details["proofBytes"])
        from .trunk_proof import parse_landing_proof
        parse_landing_proof(stored_proof)
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("trunk provider journal proof bytes are malformed") from exc
    if (journal["state"] != "complete"
            or details.get("authority") != authority
            or details.get("targetRef") != row["target"]
            or details.get("expectedProviderOld") != row["old"]
            or details.get("candidate") != row["new"]
            or details.get("operationId") != window["operation_id"]
            or details.get("proofBytes") != proof_bytes.hex()
            or stored_proof != proof_bytes
            or details.get("proofSha256") != proof_sha
            or details.get("refspec") != f"{row['new']}:{row['target']}"
            or details.get("providerState") != "landed"
            or details.get("providerObserved") != row["new"]
            or details.get("providerReadback") != "exact-candidate"):
        raise ValueError("trunk provider phase journal does not confirm this exact proof and candidate")
    local = details.get("localPhase")
    provider = details.get("providerPhase")
    from . import upstream
    expected_provider_store = upstream.redact(policy["authority"]["upstream"])
    if (local != {"store": str(authority), "targetRef": row["target"],
                  "old": row["old"], "new": row["new"], "confirmed": True}
            or type(provider) is not dict
            or provider.get("targetRef") != row["target"]
            or provider.get("old") != row["old"]
            or provider.get("candidate") != row["new"]
            or provider.get("store") != expected_provider_store
            or details.get("providerUrl") != expected_provider_store):
        raise ValueError("trunk provider phase journal lacks the exact confirmed local and provider phases")


def _verify_landed_trunk_edge(ctx, repository, authority, target_ref, previous, commit,
                              row, plan_row, policy):
    """Validate a historical trunk edge without imposing staging ancestry."""
    store = ctx.store
    from .contracts import ApprovalPlan, ApprovalOnlyPromotion, Promotion, Receipt
    from .verifier import assess, trusted_policy, validate_stored_plan
    from . import trunk_candidates, topology, trunk_proof

    selected = topology.managed_topology(policy)
    if selected is None or selected.topology != "trunk-only":
        raise ValueError("recorded release policy does not select trunk-only topology")
    managed_target = topology.managed_target_ref(policy)
    if target_ref != managed_target:
        raise ValueError("landed trunk promotion target differs from its recorded topology")

    try:
        promotion_value = json.loads(row["record"])
        parents = tuple(json.loads(row["parents"]))
        if row["proof_kind"] == "approval-authorization":
            promotion = ApprovalOnlyPromotion(
                promotion_value["plan_id"], promotion_value["approval_authorization_id"],
                tuple(promotion_value["approvals"]), promotion_value["target"],
                promotion_value["old"], promotion_value["new"], promotion_value["tree"],
                tuple(promotion_value["parents"]), promotion_value["landed_at"],
            )
        elif row["proof_kind"] == "ci-receipt":
            promotion = Promotion(
                promotion_value["plan_id"], promotion_value["receipt_id"],
                tuple(promotion_value["approvals"]), promotion_value["target"],
                promotion_value["old"], promotion_value["new"], promotion_value["tree"],
                tuple(promotion_value["parents"]), promotion_value["landed_at"],
            )
        else:
            raise ValueError("trunk promotion has an unsupported proof discriminator")
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
        raise ValueError("landed trunk promotion record is malformed") from exc
    if (row["state"] != "landed" or row["observed"] != commit
            or row["record_id"] != promotion.id or promotion.to_dict() != promotion_value
            or row["finished"] is None or promotion.landed_at != row["finished"]
            or promotion.plan_id != row["plan_id"]
            or promotion.target != target_ref or promotion.old != previous
            or promotion.new != commit or promotion.tree != row["tree"]
            or promotion.parents != parents):
        raise ValueError("landed trunk promotion record conflicts with its exact journal row")
    if previous == commit or not parents or parents[0] != previous or len(parents) != len(set(parents)):
        raise ValueError("trunk promotion must be a real first-parent advance with unique ordered parents")

    # The plan loader is the required common gate for every persisted proof
    # consumer; its DB connection is mandatory for BoundApprovalPlan schema 2.
    model, candidate_value, loaded_policy, compatible = validate_stored_plan(plan_row, store.connection)
    if not compatible:
        raise ValueError("stored trunk plan has an unsupported historical check context")
    if loaded_policy != policy:
        raise ValueError("stored trunk plan policy changed during historical validation")
    candidate = Candidate(
        candidate_value["repository"], candidate_value["authority"], candidate_value["target"],
        candidate_value["base"], tuple(candidate_value["parents"]), candidate_value["tree"],
        candidate_value["commit"],
    )
    binding = trunk_candidates.validate_plan_binding(store.connection, plan_row, model, candidate.to_dict())
    if binding is None:
        raise ValueError("trunk release plan has no immutable candidate binding")
    inputs, output = binding["inputs"], binding["output"]
    window = store.connection.execute("SELECT * FROM release_windows WHERE id=?", (inputs.window_id,)).fetchone()
    batch = store.connection.execute("SELECT * FROM batches WHERE name=?", (row["batch"],)).fetchone()
    if (window is None or batch is None
            or (window["authority"], window["target"])
            != (authority, target_ref)
            or type(window["operation_id"]) is not str or not window["operation_id"]
            or window["opened"] != inputs.window_opened):
        # TrunkCandidate's content model intentionally binds inputs through
        # inputs_id/digest; its SQL envelope carries the window identity.
        raise ValueError("trunk candidate window or batch is missing or mismatched")
    output_row = store.connection.execute("SELECT * FROM trunk_candidates WHERE id=?", (output.id,)).fetchone()
    if (output_row is None or output_row["window_id"] != inputs.window_id
            or inputs.batch != row["batch"] or inputs.authority != authority
            or inputs.repository != candidate.repository or inputs.target != target_ref
            or inputs.base != previous or inputs.policy_digest != model.policy_digest
            or batch["authority"] != authority or batch["project"] != candidate.repository
            or batch["policy_digest"] != model.policy_digest
            or row["repository"] != str(repository)
            or plan_row["authority"] != authority or plan_row["batch"] != row["batch"]
            or plan_row["target"] != target_ref or plan_row["candidate_id"] != candidate.id
            or json.loads(plan_row["candidate"]) != candidate.to_dict()
            or output.no_op or output.candidate_ref is None):
        raise ValueError("trunk promotion differs from its immutable candidate input/output binding")
    if (candidate.authority, candidate.target, candidate.base, candidate.commit,
            candidate.tree, candidate.parents) != (
            authority, target_ref, previous, commit, row["tree"], parents):
        raise ValueError("trunk candidate core differs from the promotion's authority, target, base or Git metadata")
    if row["candidate_id"] != candidate.id:
        raise ValueError("trunk promotion candidate ID differs from the canonical candidate core")
    if (gitops.parents_of(repository, commit) != parents
            or gitops.tree_of(repository, commit) != candidate.tree):
        raise ValueError("actual trunk Git parents/tree differ from the immutable candidate")
    expected_parents = [inputs.base]
    for _, tip in inputs.lane_tips:
        if tip != inputs.base and tip not in expected_parents:
            expected_parents.append(tip)
    if candidate.parents != tuple(expected_parents):
        raise ValueError("trunk candidate parent order does not match the complete frozen lane input manifest")

    plan_record = json.loads(plan_row["record"])
    if model.to_dict() != plan_record or model.id != plan_row["id"]:
        raise ValueError("trunk plan content ID or canonical record is invalid")
    gate = policy["gates"]["release"]
    if (model.gate != "release" or model.candidate_id != candidate.id
            or (plan_row["target"], candidate.base, candidate.commit, candidate.tree)
            != (candidate.target, previous, commit, row["tree"])
            or isinstance(model, ApprovalPlan) and model.required_approvals != gate.get("approvals", 0)):
        raise ValueError("trunk plan is not bound to the exact candidate and trusted release gate")
    trusted_at_intent = store.connection.execute(
        "SELECT digest FROM trusted_policies WHERE authority=? AND trusted_at<=? ORDER BY seq DESC LIMIT 1",
        (authority, row["created"]),
    ).fetchone()
    if (trusted_at_intent is None or trusted_at_intent["digest"] != model.policy_digest
            or trusted_policy(ctx, model.policy_digest) != policy):
        raise ValueError("trunk policy was not trusted at promotion intent or differs from the retained trusted policy")
    required_approvals = policy["gates"]["release"].get("approvals", 0)
    approval_ids = tuple(json.loads(row["approvals"]))
    if (promotion.approvals != approval_ids or len(set(approval_ids)) != len(approval_ids)
            or len(approval_ids) < required_approvals):
        raise ValueError("trunk promotion does not contain the required recorded approval identities")
    from .contracts import Approval
    authors = set(trunk_candidates.input_authors(inputs))
    principals = set()
    for approval_id in approval_ids:
        approval = store.connection.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
        if (approval is None or approval["plan_id"] != plan_row["id"]
                or approval["candidate_id"] != candidate.id or approval["granted_at"] > row["created"]
                or approval["identity_kind"] != "trusted-principal"
                or approval["by_identity"] in authors
                or approval["by_identity"] in principals
                or approval["expires_at"] <= row["created"]
                or (approval["revoked_at"] is not None and approval["revoked_at"] <= row["created"])):
            raise ValueError("trunk approvals must be distinct non-author principals valid at promotion intent")
        principals.add(approval["by_identity"])
        grant_value = json.loads(approval["record"])
        grant = Approval(grant_value["plan_id"], grant_value["candidate_id"], grant_value["by"],
                         grant_value["review"], grant_value["granted_at"], grant_value["expires_at"])
        if (grant.id != approval_id or grant.to_dict() != grant_value
                or (grant.plan_id, grant.candidate_id, grant.by, grant.review,
                    grant.granted_at, grant.expires_at)
                != (approval["plan_id"], approval["candidate_id"], approval["by_identity"],
                    approval["review"], approval["granted_at"], approval["expires_at"])):
            raise ValueError("trunk approval row differs from its canonical recorded grant")

    if row["proof_kind"] == "approval-authorization":
        if not isinstance(model, ApprovalPlan):
            raise ValueError("trunk approval-only promotion is not bound to an approval plan")
        if row["receipt_id"] is not None or row["proof_id"] != promotion.approval_authorization_id:
            raise ValueError("trunk approval-only proof discriminator is malformed")
        _validate_approval_authorization(ctx, row, model, candidate, policy)
        proof_id = promotion.approval_authorization_id
    else:
        if row["receipt_id"] is None or row["proof_id"] != row["receipt_id"]:
            raise ValueError("trunk CI proof discriminator is malformed")
        receipt_row = store.connection.execute("SELECT * FROM receipts WHERE id=?", (row["receipt_id"],)).fetchone()
        if (receipt_row is None or receipt_row["plan_id"] != plan_row["id"]
                or receipt_row["authority"] != authority or receipt_row["outcome"] != "passed"
                or receipt_row["issued_at"] > row["created"]):
            raise ValueError("trunk receipt is missing or bound to another plan/authority")
        receipt_value = json.loads(receipt_row["record"])
        receipt = Receipt.from_dict(receipt_value)
        if (receipt.to_dict() != receipt_value or receipt.issued_at != receipt_row["issued_at"]
                or receipt.id != row["receipt_id"] or receipt.plan_id != plan_row["id"]
                or receipt.candidate_id != candidate.id or receipt.target != target_ref
                or receipt.base != previous or receipt.commit != commit or receipt.tree != candidate.tree
                or receipt.outcome != "passed"):
            raise ValueError("trunk receipt does not record a passing result for this exact candidate")
        receipt_status, receipt_check = assess(ctx, receipt.id, target=target_ref, historical=True)
        if receipt_status != "evidence-valid" or receipt_check.get("outcome") != "passed":
            raise ValueError("trunk receipt evidence cannot be validated historically")
        from . import signer
        if not signer.verify_historical(ctx.root, receipt.payload(), receipt_row["signature"],
                                        receipt.verifier["fingerprint"]):
            raise ValueError("trunk receipt SSHSIG does not verify against its recorded verifier fingerprint")
        from .batches import Failure
        from .verifier import verify_weakening_intent_proof
        try:
            verify_weakening_intent_proof(store.connection, row)
        except Failure as exc:
            raise ValueError("trunk test-weakening authorization proof cannot be validated") from exc
        proof_id = receipt.id

    proof_bytes = trunk_proof.encode_landing_proof(
        authority=authority, repository=str(repository), target=target_ref,
        old=previous, new=commit, tree=candidate.tree, parents=parents,
        window_id=inputs.window_id, operation_id=window["operation_id"],
        promotion_id=row["id"], plan_id=plan_row["id"], candidate_id=candidate.id,
        input_id=inputs.id, input_digest=inputs.id.split(":", 1)[1],
        trunk_candidate_id=output.id, trunk_candidate_digest=output.id.split(":", 1)[1],
        policy_digest=model.policy_digest, proof_kind=row["proof_kind"], proof_id=proof_id,
    )
    if policy["authority"]["mode"] == "mirror":
        _verify_trunk_provider_phase(store, authority, row, window, proof_bytes, policy)
    return target_ref, row["finished"]


def verify_landed_release_edge(ctx, repository, authority, target_ref, previous, commit):
    """Validate evidence for one landed release as of its recorded intent."""
    store = ctx.store
    rows = store.connection.execute(
        "SELECT * FROM promotions WHERE authority=? AND repository=? AND target=? AND old=? AND new=? "
        "AND gate='release' AND state='landed'",
        (authority, str(repository), target_ref, previous, commit),
    ).fetchall()
    if not rows:
        raise _MissingLandedReleaseEdge("release transition has no unique landed release promotion")
    if len(rows) != 1:
        raise ValueError("release transition has no unique landed release promotion")
    row = rows[0]
    plan_row = store.connection.execute("SELECT * FROM plans WHERE id=?", (row["plan_id"],)).fetchone()
    if plan_row is None:
        raise ValueError("release plan is missing")
    try:
        selected = json.loads(plan_row["policy"])
        from . import topology
        managed = topology.managed_topology(selected)
    except (ValueError, TypeError, KeyError) as exc:
        raise ValueError("retained release policy topology is malformed") from exc
    if managed is not None and managed.topology == "trunk-only":
        return _verify_landed_trunk_edge(ctx, repository, authority, target_ref, previous, commit, row, plan_row, selected)
    from .contracts import Approval, ApprovalOnlyPromotion, ApprovalPlan, Promotion, Receipt
    from .verifier import assess, stored_approval_plan, trusted_policy

    parents = tuple(json.loads(row["parents"]))
    promotion_value = json.loads(row["record"])
    if row["proof_kind"] == "approval-authorization":
        promotion = ApprovalOnlyPromotion(
            promotion_value["plan_id"], promotion_value["approval_authorization_id"],
            tuple(promotion_value["approvals"]), promotion_value["target"],
            promotion_value["old"], promotion_value["new"], promotion_value["tree"],
            tuple(promotion_value["parents"]), promotion_value["landed_at"],
        )
    else:
        promotion = Promotion(
            promotion_value["plan_id"], promotion_value["receipt_id"],
            tuple(promotion_value["approvals"]), promotion_value["target"],
            promotion_value["old"], promotion_value["new"], promotion_value["tree"],
            tuple(promotion_value["parents"]), promotion_value["landed_at"],
        )
    proof_binding = (
        (promotion.plan_id, promotion.approval_authorization_id, promotion.target, promotion.old, promotion.new, promotion.tree, promotion.parents)
        == (row["plan_id"], row["proof_id"], target_ref, previous, commit, row["tree"], parents)
        if isinstance(promotion, ApprovalOnlyPromotion)
        else (promotion.plan_id, promotion.receipt_id, promotion.target, promotion.old, promotion.new, promotion.tree, promotion.parents)
        == (row["plan_id"], row["receipt_id"], target_ref, previous, commit, row["tree"], parents)
    )
    if (row["state"] != "landed" or row["observed"] != commit
            or row["record_id"] != promotion.id
            or promotion.to_dict() != promotion_value
            or not proof_binding
            or row["finished"] is None or promotion.landed_at != row["finished"]):
        raise ValueError("landed promotion record conflicts with its journal row")
    candidate_row = store.connection.execute(
        "SELECT * FROM release_candidates WHERE id=? AND commit_sha=? AND ref IS NOT NULL",
        (row["candidate_id"], commit),
    ).fetchone()
    if candidate_row is None:
        raise ValueError("release candidate record is missing")
    candidate_value = json.loads(candidate_row["record"])
    candidate = Candidate(
        candidate_value["repository"], candidate_value["authority"],
        candidate_value["target"], candidate_value["base"],
        tuple(candidate_value["parents"]), candidate_value["tree"],
        candidate_value["commit"],
    )
    if (candidate.id != row["candidate_id"] or candidate.to_dict() != candidate_value
            or (candidate.authority, candidate.target, candidate.base, candidate.commit, candidate.tree, candidate.parents)
            != (authority, target_ref, previous, commit, row["tree"], parents)
            or candidate_row["tree"] != candidate.tree
            or candidate_row["release_head"] != previous
            or (len(parents) != 2 or candidate_row["staging_head"] != parents[1])):
        raise ValueError("release candidate does not match its promotion and real parents")
    if gitops.parents_of(repository, commit) != parents or gitops.tree_of(repository, commit) != candidate.tree:
        raise ValueError("actual release Git parents/tree differ from the landed candidate")
    plan = plan_row
    if (plan is None or plan["gate"] != "release" or plan["target"] != target_ref
            or plan["candidate_id"] != candidate.id or plan["authority"] != authority
            or plan["batch"] != row["batch"] or candidate_row["batch"] != row["batch"]):
        raise ValueError("release plan is missing or bound to another candidate/target")
    if json.loads(plan["candidate"]) != candidate.to_dict():
        raise ValueError("release plan candidate differs from its immutable release candidate")
    policy = json.loads(plan["policy"])
    batch = store.connection.execute("SELECT * FROM batches WHERE name=?", (row["batch"],)).fetchone()
    if (batch is None or batch["authority"] != authority or batch["project"] != candidate.repository
            or batch["release"] != policy["release"] or batch["staging"] != policy["staging"]
            or target_ref != f"refs/heads/{policy['release']}"):
        raise ValueError("release candidate, batch and policy belong to different repositories or targets")
    trusted_at_intent = store.connection.execute(
        "SELECT digest FROM trusted_policies WHERE authority=? AND trusted_at<=? ORDER BY seq DESC LIMIT 1",
        (authority, row["created"]),
    ).fetchone()
    plan_record = json.loads(plan["record"])
    if plan_record.get("kind") == "approval-plan":
        plan_model = stored_approval_plan(plan)
    else:
        plan_model = plan_from_dict(plan_record)
    if plan_model.to_dict() != plan_record or plan_model.id != plan["id"]:
        raise ValueError("release plan content ID or canonical record is invalid")
    if (plan_model.candidate_id != candidate.id or plan_model.gate != "release"
            or plan_model.policy_digest != batch["policy_digest"]):
        raise ValueError("release plan record is not bound to its policy and candidate")
    if trusted_at_intent is None or trusted_at_intent["digest"] != plan_record.get("policy_digest"):
        raise ValueError("release policy was not the trusted policy when promotion intent was journalled")
    if trusted_policy(ctx, plan_model.policy_digest) != policy:
        raise ValueError("release plan policy differs from the retained policy trusted at intent")
    if plan_model.schema == 3 and (policy.get("port") is None or plan_model.check_port_run["binding_fingerprint"] != check_adapter.binding_fingerprint(policy["port"])):
        raise ValueError("schema-3 release plan check-port context differs from its trusted binding")
    required_approvals = policy["gates"]["release"].get("approvals", 0)
    approval_ids = tuple(json.loads(row["approvals"]))
    if promotion.approvals != approval_ids or len(set(approval_ids)) != len(approval_ids) or len(approval_ids) < required_approvals:
        raise ValueError("promotion does not contain the required recorded approval identities")
    for approval_id in approval_ids:
        approval = store.connection.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
        if (approval is None or approval["plan_id"] != plan["id"]
                or approval["candidate_id"] != candidate.id
                or approval["granted_at"] > row["created"]
                or approval["expires_at"] <= row["created"]
                or (approval["revoked_at"] is not None and approval["revoked_at"] <= row["created"])):
            raise ValueError("an approval was not valid for this candidate at promotion intent")
        grant_value = json.loads(approval["record"])
        grant = Approval(
            grant_value["plan_id"], grant_value["candidate_id"], grant_value["by"],
            grant_value["review"], grant_value["granted_at"], grant_value["expires_at"],
        )
        if (grant.id != approval_id or grant.to_dict() != grant_value
                or (grant.plan_id, grant.candidate_id, grant.by, grant.review, grant.granted_at, grant.expires_at)
                != (approval["plan_id"], approval["candidate_id"], approval["by_identity"],
                    approval["review"], approval["granted_at"], approval["expires_at"])):
            raise ValueError("approval row differs from its canonical recorded grant")
    if row["proof_kind"] == "approval-authorization":
        if not isinstance(plan_model, ApprovalPlan) or row["receipt_id"] is not None or row["proof_id"] != promotion.approval_authorization_id:
            raise ValueError("approval-only promotion proof discriminator is malformed")
        _validate_approval_authorization(ctx, row, plan_model, candidate, policy)
        return f"refs/heads/{policy['staging']}", row["finished"]
    if row["proof_kind"] != "ci-receipt" or row["receipt_id"] is None or row["proof_id"] != row["receipt_id"]:
        raise ValueError("CI promotion proof discriminator is malformed")
    receipt_row = store.connection.execute("SELECT * FROM receipts WHERE id=?", (row["receipt_id"],)).fetchone()
    if (receipt_row is None or receipt_row["plan_id"] != plan["id"]
            or receipt_row["authority"] != authority or receipt_row["outcome"] != "passed"
            or receipt_row["issued_at"] > row["created"]):
        raise ValueError("release receipt is missing or bound to another plan/authority")
    receipt_value = json.loads(receipt_row["record"])
    receipt = Receipt.from_dict(receipt_value)
    if (receipt.to_dict() != receipt_value or receipt.issued_at != receipt_row["issued_at"]
            or receipt.id != row["receipt_id"] or receipt.plan_id != plan["id"]
            or receipt.candidate_id != candidate.id or receipt.target != target_ref
            or receipt.base != previous or receipt.commit != commit or receipt.tree != candidate.tree
            or receipt.outcome != "passed"):
        raise ValueError("release receipt does not record a passing result for this exact candidate")
    from . import signer

    receipt_status, receipt_check = assess(ctx, receipt.id, target=target_ref, historical=True)
    if receipt_status != "evidence-valid" or receipt_check.get("outcome") != "passed":
        raise ValueError("release receipt evidence cannot be validated")
    from .batches import Failure
    from .verifier import verify_weakening_intent_proof

    try:
        verify_weakening_intent_proof(store.connection, row)
    except Failure as exc:
        raise ValueError("release test-weakening authorization proof cannot be validated") from exc
    if not signer.verify_historical(
        ctx.root, receipt.payload(), receipt_row["signature"],
        receipt.verifier["fingerprint"],
    ):
        raise ValueError("release receipt SSHSIG does not verify against its recorded verifier fingerprint")
    return f"refs/heads/{policy['staging']}", row["finished"]


def verify_landed_landing_edge(ctx, repository, authority, target_ref, previous, commit):
    """Validate the evidence of one landed single-lane landing ``previous`` -> ``commit`` on a staging target.

    The staging counterpart of ``verify_landed_release_edge``, as of the
    recorded promotion intent: the unique landed staging promotion and its
    canonical record, the staging candidate and its immutable staged-candidate
    provenance, the real Git parents and tree, the plan bound to that
    candidate under the policy trusted at intent, every recorded approval
    valid at intent, the test-weakening intent proof, and the proof itself:
    the approval authorization for an approval-only gate, or a passing
    receipt whose recorded evidence and signature still verify. Raises
    ``ValueError`` when anything differs. It does not decide liveness now.
    """
    store = ctx.store
    rows = store.connection.execute(
        "SELECT * FROM promotions WHERE authority=? AND repository=? AND target=? AND old=? AND new=? "
        "AND gate='staging' AND state='landed'",
        (authority, str(repository), target_ref, previous, commit),
    ).fetchall()
    if len(rows) != 1:
        raise ValueError("landing transition has no unique landed staging promotion")
    row = rows[0]
    from .contracts import Approval, ApprovalOnlyPromotion, ApprovalPlan, Promotion, Receipt
    from .verifier import assess, stored_approval_plan, trusted_policy

    parents = tuple(json.loads(row["parents"]))
    promotion_value = json.loads(row["record"])
    if row["proof_kind"] == "approval-authorization":
        promotion = ApprovalOnlyPromotion(
            promotion_value["plan_id"], promotion_value["approval_authorization_id"],
            tuple(promotion_value["approvals"]), promotion_value["target"],
            promotion_value["old"], promotion_value["new"], promotion_value["tree"],
            tuple(promotion_value["parents"]), promotion_value["landed_at"],
        )
        proof_id = promotion.approval_authorization_id
    else:
        promotion = Promotion(
            promotion_value["plan_id"], promotion_value["receipt_id"],
            tuple(promotion_value["approvals"]), promotion_value["target"],
            promotion_value["old"], promotion_value["new"], promotion_value["tree"],
            tuple(promotion_value["parents"]), promotion_value["landed_at"],
        )
        proof_id = promotion.receipt_id
    if (row["observed"] != commit or row["record_id"] != promotion.id or promotion.to_dict() != promotion_value
            or (promotion.plan_id, proof_id, promotion.target, promotion.old, promotion.new, promotion.tree, promotion.parents)
            != (row["plan_id"], row["proof_id"], target_ref, previous, commit, row["tree"], parents)
            or row["finished"] is None or promotion.landed_at != row["finished"]):
        raise ValueError("landed staging promotion record conflicts with its journal row")
    candidate_row = store.connection.execute(
        "SELECT * FROM candidates WHERE id=? AND commit_sha=? AND state='staged'", (row["candidate_id"], commit),
    ).fetchone()
    if candidate_row is None:
        raise ValueError("staging candidate record is missing")
    candidate_value = json.loads(candidate_row["record"])
    candidate = Candidate(
        candidate_value["repository"], candidate_value["authority"], candidate_value["target"],
        candidate_value["base"], tuple(candidate_value["parents"]), candidate_value["tree"], candidate_value["commit"],
    )
    if (candidate.id != row["candidate_id"] or candidate.to_dict() != candidate_value
            or (candidate.authority, candidate.target, candidate.base, candidate.commit, candidate.tree, candidate.parents)
            != (authority, target_ref, previous, commit, row["tree"], parents)
            or candidate_row["base"] != previous or candidate_row["batch"] != row["batch"]):
        raise ValueError("staging candidate does not match its promotion")
    staged = get_staged_candidate(store, authority, target_ref, candidate.id)
    if staged is None or _plain_json(staged["candidate"]) != _plain_json(candidate.to_dict()):
        raise ValueError("staging candidate has no matching staged-candidate provenance")
    if gitops.parents_of(repository, commit) != parents or gitops.tree_of(repository, commit) != candidate.tree:
        raise ValueError("actual staging Git parents/tree differ from the landed candidate")
    plan = store.connection.execute("SELECT * FROM plans WHERE id=?", (row["plan_id"],)).fetchone()
    if (plan is None or plan["gate"] != "staging" or plan["target"] != target_ref
            or plan["candidate_id"] != candidate.id or plan["authority"] != authority or plan["batch"] != row["batch"]
            or json.loads(plan["candidate"]) != candidate.to_dict()):
        raise ValueError("staging plan is missing or bound to another candidate/target")
    policy = json.loads(plan["policy"])
    batch = store.connection.execute("SELECT * FROM batches WHERE name=?", (row["batch"],)).fetchone()
    if (batch is None or batch["authority"] != authority or batch["project"] != candidate.repository
            or batch["staging"] != policy["staging"] or target_ref != f"refs/heads/{policy['staging']}"):
        raise ValueError("staging candidate, batch and policy belong to different repositories or targets")
    plan_record = json.loads(plan["record"])
    plan_model = stored_approval_plan(plan) if plan_record.get("kind") == "approval-plan" else plan_from_dict(plan_record)
    if plan_model.to_dict() != plan_record or plan_model.id != plan["id"]:
        raise ValueError("staging plan content ID or canonical record is invalid")
    if plan_model.candidate_id != candidate.id or plan_model.gate != "staging" or plan_model.policy_digest != batch["policy_digest"]:
        raise ValueError("staging plan record is not bound to its policy and candidate")
    trusted_at_intent = store.connection.execute(
        "SELECT digest FROM trusted_policies WHERE authority=? AND trusted_at<=? ORDER BY seq DESC LIMIT 1",
        (authority, row["created"]),
    ).fetchone()
    if trusted_at_intent is None or trusted_at_intent["digest"] != plan_record.get("policy_digest"):
        raise ValueError("staging policy was not the trusted policy when promotion intent was journalled")
    if trusted_policy(ctx, plan_model.policy_digest) != policy:
        raise ValueError("staging plan policy differs from the retained policy trusted at intent")
    approval_ids = tuple(json.loads(row["approvals"]))
    if (promotion.approvals != approval_ids or len(set(approval_ids)) != len(approval_ids)
            or len(approval_ids) < policy["gates"]["staging"].get("approvals", 0)):
        raise ValueError("promotion does not contain the required recorded approval identities")
    for approval_id in approval_ids:
        approval = store.connection.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
        if (approval is None or approval["plan_id"] != plan["id"] or approval["candidate_id"] != candidate.id
                or approval["granted_at"] > row["created"] or approval["expires_at"] <= row["created"]
                or (approval["revoked_at"] is not None and approval["revoked_at"] <= row["created"])):
            raise ValueError("an approval was not valid for this candidate at promotion intent")
        grant_value = json.loads(approval["record"])
        grant = Approval(grant_value["plan_id"], grant_value["candidate_id"], grant_value["by"],
                         grant_value["review"], grant_value["granted_at"], grant_value["expires_at"])
        if (grant.id != approval_id or grant.to_dict() != grant_value
                or (grant.plan_id, grant.candidate_id, grant.by, grant.review, grant.granted_at, grant.expires_at)
                != (approval["plan_id"], approval["candidate_id"], approval["by_identity"],
                    approval["review"], approval["granted_at"], approval["expires_at"])):
            raise ValueError("approval row differs from its canonical recorded grant")
    from .batches import Failure
    from .verifier import verify_weakening_intent_proof

    try:
        verify_weakening_intent_proof(store.connection, row)
    except Failure as exc:
        raise ValueError("staging test-weakening authorization proof cannot be validated") from exc
    if row["proof_kind"] == "approval-authorization":
        if not isinstance(plan_model, ApprovalPlan) or row["receipt_id"] is not None:
            raise ValueError("approval-only promotion proof discriminator is malformed")
        _validate_approval_authorization(ctx, row, plan_model, candidate, policy, "staging")
        return row
    if row["proof_kind"] != "ci-receipt" or row["receipt_id"] is None:
        raise ValueError("CI promotion proof discriminator is malformed")
    receipt_row = store.connection.execute("SELECT * FROM receipts WHERE id=?", (row["receipt_id"],)).fetchone()
    if (receipt_row is None or receipt_row["plan_id"] != plan["id"] or receipt_row["authority"] != authority
            or receipt_row["outcome"] != "passed" or receipt_row["issued_at"] > row["created"]):
        raise ValueError("staging receipt is missing or bound to another plan/authority")
    receipt_value = json.loads(receipt_row["record"])
    receipt = Receipt.from_dict(receipt_value)
    if (receipt.to_dict() != receipt_value or receipt.issued_at != receipt_row["issued_at"]
            or receipt.id != row["receipt_id"] or receipt.plan_id != plan["id"] or receipt.candidate_id != candidate.id
            or receipt.target != target_ref or receipt.base != previous or receipt.commit != commit
            or receipt.tree != candidate.tree or receipt.outcome != "passed"):
        raise ValueError("staging receipt does not record a passing result for this exact candidate")
    receipt_status, receipt_check = assess(ctx, receipt.id, target=target_ref, historical=True)
    if receipt_status != "evidence-valid" or receipt_check.get("outcome") != "passed":
        raise ValueError("staging receipt evidence cannot be validated")
    from . import signer

    if not signer.verify_historical(ctx.root, receipt.payload(), receipt_row["signature"], receipt.verifier["fingerprint"]):
        raise ValueError("staging receipt SSHSIG does not verify against its recorded verifier fingerprint")
    return row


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


def active_baseline_identity(store, authority, target_ref):
    """Read only pointer identity for fail-closed corruption parking."""
    row = store.connection.execute(
        "SELECT record_id, version FROM provenance_active_baselines WHERE authority=? AND target_ref=?",
        (authority, target_ref),
    ).fetchone()
    if row is None:
        return None
    version = row["version"] if type(row["version"]) is int and row["version"] >= 0 else 0
    return {"record_id": row["record_id"] if type(row["record_id"]) is str else None, "version": version}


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
