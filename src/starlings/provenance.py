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
import hashlib
import re
import secrets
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


class ProvenanceError(ValueError):
    """A protected head cannot be established from the enrolled provenance."""

    def __init__(self, code, message, *, expected_head=None, observed_head=None, baseline=None):
        super().__init__(message)
        self.code = code
        self.expected_head = expected_head
        self.observed_head = observed_head
        self.baseline = baseline


def active_park(store, authority, target_ref):
    row = store.connection.execute(
        "SELECT * FROM provenance_parks WHERE authority=? AND target_ref=? ORDER BY created, park_id LIMIT 1",
        (authority, target_ref),
    ).fetchone()
    if row is None:
        return None
    park = dict(row)
    if (type(park["park_id"]) is not str or not park["park_id"].startswith("provenance-park:")
            or (park["expected_head"] is not None and not _OID.fullmatch(park["expected_head"]))
            or (park["observed_head"] is not None and not _OID.fullmatch(park["observed_head"]))
            or type(park["baseline_version"]) is not int or park["baseline_version"] < 0
            or type(park["reason"]) is not str or not park["reason"]):
        raise ProvenanceError("provenance-corrupt", "stored provenance park is malformed")
    return park


def assert_unparked(store, authority, target_ref):
    park = active_park(store, authority, target_ref)
    if park is not None:
        raise ProvenanceError(
            "provenance-parked",
            f"{target_ref} is parked for unexplained provenance history; explicit reviewed recovery is not available",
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
        existing = tx.execute(
            "SELECT * FROM provenance_parks WHERE authority=? AND target_ref=? ORDER BY created, park_id LIMIT 1",
            (authority, target_ref),
        ).fetchone()
        if existing is not None:
            return dict(existing)
        tx.execute(
            "INSERT INTO provenance_parks(park_id, authority, target_ref, expected_head, observed_head, baseline_record_id, baseline_version, reason, created) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (park_id, authority, target_ref, expected_head, observed_head, baseline_id,
             baseline_version, reason, store.clock()),
        )
        return dict(tx.execute("SELECT * FROM provenance_parks WHERE park_id=?", (park_id,)).fetchone())


def _published_staging_bridge(ctx, repository, authority, target_ref, old_head, commit):
    """Prove this exact release commit was explicitly published to staging.

    A release commit's first parent is the release head, so publishing it to
    staging does not make the previous staging head part of its first-parent
    chain.  The completed publication journal is the narrowly scoped bridge.
    """
    staging = target_ref.removeprefix("refs/heads/")
    journals = ctx.store.connection.execute(
        "SELECT * FROM authority_journal WHERE operation='publish' AND state='complete' ORDER BY created"
    ).fetchall()
    matches = []
    for row in journals:
        try:
            details = json.loads(row["details"])
            expected = details.get("expected")
            before = details.get("authority_before")
            refspecs = details.get("refspecs")
            if (details.get("authority") != authority
                    or details.get("commit") != commit
                    or details.get("publish_staging") is not True
                    or not isinstance(expected, dict) or not isinstance(before, dict)
                    or not isinstance(refspecs, list)
                    or f"{commit}:{target_ref}" not in refspecs
                    or expected.get(staging) != old_head
                    or before.get(staging) != old_head):
                continue
            promotions = ctx.store.connection.execute(
                "SELECT * FROM promotions WHERE authority=? AND gate='release' AND state='landed' AND new=? ORDER BY created",
                (authority, commit),
            ).fetchall()
            for promotion in promotions:
                release = promotion["target"].removeprefix("refs/heads/")
                if (expected.get(release) != promotion["old"]
                        or before.get(release) != commit
                        or details.get("upstream_heads") != [commit, commit]
                        or f"{commit}:refs/heads/{release}" not in refspecs):
                    continue
                candidate = ctx.store.connection.execute(
                    "SELECT staging_head FROM release_candidates WHERE id=? AND commit_sha=?",
                    (promotion["candidate_id"], commit),
                ).fetchone()
                if candidate is None or candidate["staging_head"] != old_head:
                    continue
                matches.append({"journal_id": row["id"], "promotion": promotion, "staging_head": old_head})
        except (TypeError, ValueError, KeyError, json.JSONDecodeError):
            continue
    return matches[0] if len(matches) == 1 else None


def verify_staged_history(store, repository, authority, target_ref, head, *, required=False, ctx=None):
    """Check every first-parent integration transition against immutable stage records."""
    assert_unparked(store, authority, target_ref)
    baseline = get_active_baseline(store, authority, target_ref)
    if baseline is None:
        if required:
            raise ProvenanceError(
                "provenance-not-configured",
                f"{target_ref} has no explicitly selected provenance baseline",
                expected_head=None, observed_head=head,
            )
        return {"status": "unsupported", "reason": "baseline-not-configured", "baseline": None}
    baseline_head = baseline["record"]["baseline_head"]
    if gitops.resolve(repository, baseline_head) != baseline_head:
        raise ProvenanceError(
            "provenance-corrupt", "selected provenance baseline is missing from the authority object database",
            expected_head=baseline_head, observed_head=head, baseline=baseline,
        )
    if type(head) is not str or gitops.resolve(repository, head) != head:
        raise ProvenanceError(
            "provenance-unexplained", "observed protected head is not a commit in the authority object database",
            expected_head=baseline_head, observed_head=head, baseline=baseline,
        )
    history = gitops.git(repository, "rev-list", "--first-parent", head).stdout.splitlines()
    if baseline_head in history:
        baseline_index = history.index(baseline_head)
        forward = list(reversed(history[:baseline_index]))
        previous = baseline_head
    else:
        # The only allowed gap from the staged first-parent lineage is an
        # exact publish_staging journal for a release candidate whose second
        # parent is this previously enrolled staging head.
        bridge = None
        bridge_index = None
        if ctx is not None:
            for index, commit in enumerate(history):
                bridge = _published_staging_bridge(
                    ctx, repository, authority, target_ref, baseline_head, commit,
                )
                if bridge is not None:
                    bridge_index = index
                    break
        if bridge is None:
            raise ProvenanceError(
                "provenance-unexplained", "observed protected head is not rooted at the selected baseline or an exact staged publication",
                expected_head=baseline_head, observed_head=head, baseline=baseline,
            )
        promotion = bridge["promotion"]
        release_target = promotion["target"]
        if ctx is None:
            raise ProvenanceError("provenance-unexplained", "release publication history is unavailable")
        verify_release_history(
            ctx, repository, authority, release_target, history[bridge_index],
            required=True, _expected_old=promotion["old"],
        )
        forward = list(reversed(history[:bridge_index]))
        previous = history[bridge_index]
    for commit in forward:
        rows = store.connection.execute(
            "SELECT candidate_id FROM staged_candidate_provenance WHERE authority=? AND target_ref=? AND candidate_commit=?",
            (authority, target_ref, commit),
        ).fetchall()
        if not rows and ctx is not None:
            bridge = _published_staging_bridge(ctx, repository, authority, target_ref, previous, commit)
            if bridge is not None:
                try:
                    verify_release_history(ctx, repository, authority, bridge["promotion"]["target"], commit, required=True)
                except ProvenanceError:
                    raise
                except Exception as exc:
                    raise ProvenanceError(
                        "provenance-corrupt", f"published release integration history is invalid: {exc}",
                        expected_head=previous, observed_head=head, baseline=baseline,
                    ) from exc
                previous = commit
                continue
        if len(rows) != 1:
            raise ProvenanceError(
                "provenance-unexplained", "first-parent history contains a commit without one exact staged-candidate record",
                expected_head=previous, observed_head=head, baseline=baseline,
            )
        try:
            item = get_staged_candidate(store, authority, target_ref, rows[0]["candidate_id"])
        except (ValueError, TypeError, KeyError) as exc:
            raise ProvenanceError(
                "provenance-corrupt", f"staged-candidate provenance record is malformed: {exc}",
                expected_head=previous, observed_head=head, baseline=baseline,
            ) from exc
        if item is None:
            raise ProvenanceError(
                "provenance-corrupt", "staged-candidate provenance record is missing",
                expected_head=previous, observed_head=head, baseline=baseline,
            )
        candidate = item["candidate"]
        if candidate["commit"] != commit or candidate["base"] != previous or tuple(candidate["parents"])[0] != previous:
            raise ProvenanceError(
                "provenance-unexplained", "staged-candidate record does not explain the exact first-parent transition",
                expected_head=previous, observed_head=head, baseline=baseline,
            )
        if gitops.parents_of(repository, commit) != tuple(candidate["parents"]):
            raise ProvenanceError(
                "provenance-corrupt", "actual staged-candidate Git parents differ from the immutable record",
                expected_head=previous, observed_head=head, baseline=baseline,
            )
        if gitops.tree_of(repository, commit) != candidate["tree"]:
            raise ProvenanceError(
                "provenance-corrupt", "actual staged-candidate tree differs from the immutable record",
                expected_head=previous, observed_head=head, baseline=baseline,
            )
        previous = commit
    return {
        "status": "verified", "baseline": baseline,
        "head": head, "transitions": len(forward),
    }


def verify_release_history(ctx, repository, authority, target_ref, head, *, required=False, _expected_old=None):
    """Check every release first-parent step against its candidate and landed gate evidence."""
    store = ctx.store
    assert_unparked(store, authority, target_ref)
    baseline = get_active_baseline(store, authority, target_ref)
    if baseline is None:
        if _expected_old is not None:
            if type(head) is not str or gitops.resolve(repository, head) != head:
                raise ProvenanceError("provenance-unexplained", "observed release head is missing", expected_head=_expected_old, observed_head=head)
            if gitops.resolve(repository, _expected_old) != _expected_old:
                raise ProvenanceError("provenance-corrupt", "recorded release base is missing", expected_head=_expected_old, observed_head=head)
            forward, previous = [head], _expected_old
            baseline = {"record": {"id": None, "baseline_head": _expected_old}, "version": 0}
        elif required:
            raise ProvenanceError(
                "provenance-not-configured",
                f"{target_ref} has no explicitly selected provenance baseline",
                expected_head=None, observed_head=head,
            )
        else:
            return {"status": "unsupported", "reason": "baseline-not-configured", "baseline": None}
    else:
        baseline_head = baseline["record"]["baseline_head"]
        if type(head) is not str or gitops.resolve(repository, head) != head:
            raise ProvenanceError("provenance-unexplained", "observed release head is missing", expected_head=baseline_head, observed_head=head, baseline=baseline)
        history = gitops.git(repository, "rev-list", "--first-parent", head).stdout.splitlines()
        if baseline_head not in history:
            raise ProvenanceError("provenance-unexplained", "release history does not descend from the selected baseline", expected_head=baseline_head, observed_head=head, baseline=baseline)
        baseline_index = history.index(baseline_head)
        forward = list(reversed(history[:baseline_index]))
        previous = baseline_head
    for commit in forward:
        rows = store.connection.execute(
            "SELECT * FROM promotions WHERE authority=? AND repository=? AND target=? AND old=? AND new=? ORDER BY created",
            (authority, str(repository), target_ref, previous, commit),
        ).fetchall()
        if len(rows) != 1:
            raise ProvenanceError("provenance-unexplained", "release first-parent step has no unique landed promotion journal", expected_head=previous, observed_head=head, baseline=baseline)
        row = rows[0]
        try:
            from .contracts import Candidate, Plan, Promotion, Receipt

            parents = tuple(json.loads(row["parents"]))
            promotion_value = json.loads(row["record"])
            promotion = Promotion(
                promotion_value["plan_id"], promotion_value["receipt_id"],
                tuple(promotion_value["approvals"]), promotion_value["target"],
                promotion_value["old"], promotion_value["new"], promotion_value["tree"],
                tuple(promotion_value["parents"]), promotion_value["landed_at"],
            )
            if (row["state"] != "landed" or row["observed"] != commit
                    or row["record_id"] != promotion.id
                    or promotion.to_dict() != promotion_value
                    or (promotion.plan_id, promotion.receipt_id, promotion.target, promotion.old, promotion.new, promotion.tree, promotion.parents)
                    != (row["plan_id"], row["receipt_id"], target_ref, previous, commit, row["tree"], parents)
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
                    or (candidate.target, candidate.base, candidate.commit, candidate.tree, candidate.parents)
                    != (target_ref, previous, commit, row["tree"], parents)
                    or candidate_row["release_head"] != previous
                    or (len(parents) != 2 or candidate_row["staging_head"] != parents[1])):
                raise ValueError("release candidate does not match its promotion and real parents")
            if gitops.parents_of(repository, commit) != parents or gitops.tree_of(repository, commit) != candidate.tree:
                raise ValueError("actual release Git parents/tree differ from the landed candidate")
            plan = store.connection.execute("SELECT * FROM plans WHERE id=?", (row["plan_id"],)).fetchone()
            if plan is None or plan["gate"] != "release" or plan["target"] != target_ref or plan["candidate_id"] != candidate.id:
                raise ValueError("release plan is missing or bound to another candidate/target")
            if json.loads(plan["candidate"]) != candidate.to_dict():
                raise ValueError("release plan candidate differs from its immutable release candidate")
            policy = json.loads(plan["policy"])
            staged = verify_staged_history(
                store, repository, authority,
                f"refs/heads/{policy['staging']}", parents[1], required=True, ctx=ctx,
            )
            del staged
            trusted_at_intent = store.connection.execute(
                "SELECT digest FROM trusted_policies WHERE authority=? AND trusted_at<=? ORDER BY seq DESC LIMIT 1",
                (authority, row["created"]),
            ).fetchone()
            plan_record = json.loads(plan["record"])
            plan_model = Plan(
                plan_record["candidate_id"], plan_record["policy_digest"],
                plan_record["gate"], tuple(plan_record["checks"]),
                plan_record["executor"], plan_record["environment"],
                plan_record["selection"], plan_record["inputs_digest"],
            )
            if plan_model.to_dict() != plan_record or plan_model.id != plan["id"]:
                raise ValueError("release plan content ID or canonical record is invalid")
            if (plan_model.candidate_id != candidate.id or plan_model.gate != "release"
                    or plan_model.policy_digest != policy.get("policy_digest", plan_record["policy_digest"])):
                raise ValueError("release plan record is not bound to its policy and candidate")
            if trusted_at_intent is None or trusted_at_intent["digest"] != plan_record.get("policy_digest"):
                raise ValueError("release policy was not the trusted policy when promotion intent was journalled")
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
            receipt_row = store.connection.execute("SELECT * FROM receipts WHERE id=?", (row["receipt_id"],)).fetchone()
            if receipt_row is None or receipt_row["plan_id"] != plan["id"] or receipt_row["authority"] != authority:
                raise ValueError("release receipt is missing or bound to another plan/authority")
            receipt_value = json.loads(receipt_row["record"])
            receipt = Receipt.from_dict(receipt_value)
            if (receipt.id != row["receipt_id"] or receipt.plan_id != plan["id"]
                    or receipt.candidate_id != candidate.id or receipt.target != target_ref
                    or receipt.base != previous or receipt.commit != commit or receipt.tree != candidate.tree
                    or receipt.outcome != "passed"):
                raise ValueError("release receipt does not record a passing result for this exact candidate")
            from . import signer
            from .verifier import assess

            receipt_status, receipt_check = assess(ctx, receipt.id, target=target_ref)
            if receipt_status not in ("valid", "stale") or receipt_check.get("outcome") != "passed":
                raise ValueError("release receipt evidence or signature cannot be validated")
            if not signer.verify_historical(
                ctx.root, receipt.payload(), receipt_row["signature"],
                receipt.verifier["fingerprint"],
            ):
                raise ValueError("release receipt SSHSIG does not verify against its recorded verifier fingerprint")
        except ProvenanceError:
            raise
        except Exception as exc:
            raise ProvenanceError(
                "provenance-unexplained", f"release promotion evidence is incomplete or inconsistent: {exc}",
                expected_head=previous, observed_head=head, baseline=baseline,
            ) from exc
        previous = commit
    return {"status": "verified", "baseline": baseline, "head": head, "transitions": len(forward)}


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
