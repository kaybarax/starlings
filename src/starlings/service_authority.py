"""Authority mirror methods behind :mod:`starlings.service`.

The module keeps request validation and public projections separate from the
existing mirror owner. The owner invokes the supplied fence inside its target
lease and immediately before protected effects.
"""

from __future__ import annotations

import hashlib
import json
import re

from . import gitops, upstream, verifier, policy as policy_module
from .errors import ApiError
from .service_artifacts import ArtifactError
from .service import Response, _failure
from .refs import valid_heads_ref


_MUTATIONS = {"authority.sync", "authority.publish", "authority.discard"}
_FENCE_KEYS = {
    "resourceVersion", "policyDigest", "policySource", "releaseRef",
    "expectedLocalReleaseObjectId", "stagingRef", "expectedLocalStagingObjectId",
    "expectedUpstreamReleaseObjectId", "expectedUpstreamStagingObjectId", "provenanceDigest",
}
_TRUNK_FENCE_KEYS = {
    "resourceVersion", "policyDigest", "policySource", "topology", "targetRef",
    "expectedLocalTargetObjectId", "expectedUpstreamTargetObjectId", "provenanceDigest",
}


def _policy_digest(policy):
    canonical = json.dumps(policy, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


def _trusted_version(service, authority, policy):
    trusted = verifier.current_trust(service.context.store.connection, str(authority))
    if trusted is not None:
        return trusted["seq"], trusted["digest"], "trusted"
    return 0, _policy_digest(policy), "local"


def _provenance_digest(service, authority, refs):
    store = service.context.store
    connection = store.connection
    with store._operation_lock:
        placeholders = ",".join("?" for _ in refs)
        baseline = [dict(row) for row in connection.execute(
            "SELECT target_ref,record_id,version FROM provenance_active_baselines "
            f"WHERE authority=? AND target_ref IN ({placeholders}) ORDER BY target_ref",
            (str(authority), *refs),
        )]
        parks = [dict(row) for row in connection.execute(
            "SELECT park_id,target_ref,expected_head,observed_head,baseline_record_id,baseline_version,reason,created "
            f"FROM provenance_parks WHERE authority=? AND target_ref IN ({placeholders}) ORDER BY target_ref,created,park_id",
            (str(authority), *refs),
        )]
        resolutions = [dict(row) for row in connection.execute(
            "SELECT record_id,park_id,target_ref,expected_head,observed_head,baseline_record_id,baseline_version,"
            "predecessor_head,accepted_head,source_direction,review_reason,evidence_refs_json,operation_id,created "
            f"FROM provenance_park_resolutions WHERE authority=? AND target_ref IN ({placeholders}) ORDER BY target_ref,created,record_id",
            (str(authority), *refs),
        )]
    value = json.dumps({"baselines": baseline, "parks": parks, "resolutions": resolutions},
                       sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def fence(service, request):
    if (type(request.arguments) is not dict
            or set(request.arguments) not in (set(), {"trunkBatch"})
            or request.expected or request.idempotency_key is not None):
        return _failure("invalid_request")
    if service.authority is None:
        return _failure("unsupported")
    try:
        authority = service.authority
        if "trunkBatch" in request.arguments:
            return _trunk_fence(service, request.arguments["trunkBatch"])
        result = {}
        policy = upstream.governing(service.context, authority, result=result)
        release, staging = upstream.branches(policy)
        release_ref, staging_ref = f"refs/heads/{release}", f"refs/heads/{staging}"
        local_release = gitops.ref_value(authority, release_ref) if authority.exists() else None
        local_staging = gitops.ref_value(authority, staging_ref) if authority.exists() else None
        # Git may run from the state root for this read-only remote observation;
        # an absent first-use authority must not be initialized by a fence read.
        upstream_release, upstream_staging = upstream.heads(service.context.root, policy)
        version, digest, source = _trusted_version(service, authority, policy)
        provenance_digest = _provenance_digest(service, authority, (release_ref, staging_ref))
        return Response(True, {
            "resourceVersion": version,
            "policyDigest": digest,
            "policySource": source,
            "releaseRef": release_ref,
            "expectedLocalReleaseObjectId": local_release,
            "stagingRef": staging_ref,
            "expectedLocalStagingObjectId": local_staging,
            "expectedUpstreamReleaseObjectId": upstream_release,
            "expectedUpstreamStagingObjectId": upstream_staging,
            "provenanceDigest": provenance_digest,
        })
    except (upstream.Failure, OSError, ValueError):
        return _failure("parked_conflict")


def _trunk_fence(service, batch_name):
    """Resolve a one-target fence only from a registered, currently trusted batch."""
    if type(batch_name) is not str or not batch_name or len(batch_name) > 128:
        return _failure("invalid_request")
    store, authority = service.context.store, service.authority
    try:
        row = store.connection.execute(
            "SELECT authority,policy,policy_digest FROM batches WHERE name=?", (batch_name,),
        ).fetchone()
        trusted = verifier.current_trust(store.connection, str(authority))
        if (row is None or row["authority"] != str(authority) or trusted is None
                or row["policy_digest"] != trusted["digest"]):
            return _failure("policy_denied")
        policy = verifier.trusted_policy(service.context, trusted["digest"])
        stored_policy = json.loads(row["policy"])
        managed = policy_module.managed_topology(policy)
        if managed is None or stored_policy != policy:
            return _failure("policy_denied")
        target_ref = f"refs/heads/{managed.target}"
        if not valid_heads_ref(target_ref):
            return _failure("invalid_request", "managed physical branch ref exceeds the 512 Unicode code point service bound")
        local = gitops.ref_value(authority, target_ref) if authority.exists() else None
        if policy["authority"]["mode"] == "mirror":
            observations = upstream.heads(service.context.root, policy)
            upstream_head = observations.get(managed.target)
            if upstream_head is None:
                return _failure("parked_conflict")
        elif policy["authority"]["mode"] == "local-bare":
            upstream_head = None
        else:
            return _failure("policy_denied")
        if upstream_head is not None and not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", upstream_head):
            return _failure("parked_conflict")
        version, digest, source = trusted["seq"], trusted["digest"], "trusted"
        provenance_digest = _provenance_digest(service, authority, (target_ref,))
        return Response(True, {
            "resourceVersion": version,
            "policyDigest": digest,
            "policySource": source,
            "topology": "trunk-only",
            "targetRef": target_ref,
            "expectedLocalTargetObjectId": local,
            "expectedUpstreamTargetObjectId": upstream_head,
            "provenanceDigest": provenance_digest,
        })
    except (upstream.Failure, OSError, ValueError, TypeError, KeyError, json.JSONDecodeError,
            policy_module.PolicyError):
        return _failure("parked_conflict")


def validate(service, request, *, require_key=False, check_fence=True):
    if request.method not in _MUTATIONS:
        return _failure("invalid_request")
    if require_key and request.idempotency_key is None:
        return _failure("invalid_request")
    if service.authority is None:
        return _failure("unsupported")
    args, expected = request.arguments, request.expected
    allowed = {"owner", "leaseSeconds", "trunkBatch"}
    if request.method == "authority.discard":
        allowed.add("force")
    trunk = set(expected) == _TRUNK_FENCE_KEYS
    if set(args) - allowed:
        return _failure("invalid_request")
    if ("trunkBatch" in args or trunk) and request.method != "authority.sync":
        return _failure("unsupported", details={"reason": "trunk_publish_or_discard_unsupported"})
    if trunk != ("trunkBatch" in args) or set(expected) != (_TRUNK_FENCE_KEYS if trunk else _FENCE_KEYS):
        return _failure("invalid_request")
    owner = args.get("owner")
    if "owner" in args and (type(owner) is not str or not owner.strip() or len(owner) > 128):
        return _failure("invalid_request")
    seconds = args.get("leaseSeconds", 600)
    if type(seconds) is not int or not 1 <= seconds <= 86400:
        return _failure("invalid_request")
    if request.method == "authority.discard" and "force" in args and type(args["force"]) is not bool:
        return _failure("invalid_request")
    if request.method != "authority.discard" and "force" in args:
        return _failure("invalid_request")
    if trunk:
        if (type(args["trunkBatch"]) is not str or not args["trunkBatch"]
                or len(args["trunkBatch"]) > 128):
            return _failure("invalid_request")
        version = expected["resourceVersion"]
        digest, source = expected["policyDigest"], expected["policySource"]
        if (type(version) is not int or version < 0 or source != "trusted"
                or expected["topology"] != "trunk-only"
                or not _valid_hex_digest(digest)
                or not _valid_hex_digest(expected["provenanceDigest"])
                or not valid_heads_ref(expected["targetRef"])
                or not _valid_object_id(expected["expectedLocalTargetObjectId"])
                or not _valid_object_id(expected["expectedUpstreamTargetObjectId"])):
            return _failure("invalid_request")
        if check_fence:
            observed = fence(service, RequestForFence({"trunkBatch": args["trunkBatch"]}))
            if not observed.ok or observed.data != expected:
                return _failure("stale_candidate")
        return None
    version = expected["resourceVersion"]
    digest, source = expected["policyDigest"], expected["policySource"]
    if (type(version) is not int or version < 0 or type(source) is not str
            or source not in {"local", "trusted"}):
        return _failure("invalid_request")
    if (type(digest) is not str or len(digest) != 64
            or any(ch not in "0123456789abcdef" for ch in digest)):
        return _failure("invalid_request")
    for key in ("releaseRef", "stagingRef"):
        value = expected[key]
        if not valid_heads_ref(value):
            return _failure("invalid_request")
    for key in ("expectedLocalReleaseObjectId", "expectedLocalStagingObjectId",
                "expectedUpstreamReleaseObjectId", "expectedUpstreamStagingObjectId"):
        value = expected[key]
        if value is not None and (type(value) is not str or len(value) not in (40, 64)
                                  or any(ch not in "0123456789abcdef" for ch in value)):
            return _failure("invalid_request")
    provenance_digest = expected["provenanceDigest"]
    if type(provenance_digest) is not str or len(provenance_digest) != 64 or any(
        ch not in "0123456789abcdef" for ch in provenance_digest
    ):
        return _failure("invalid_request")
    if expected["expectedUpstreamReleaseObjectId"] is None or expected["expectedUpstreamStagingObjectId"] is None:
        return _failure("invalid_request")
    if check_fence:
        response = fence(service, RequestForFence())
        if not response.ok or response.data != expected:
            return _failure("stale_candidate")
    return None


class RequestForFence:
    # ``fence`` intentionally consumes only this small read-only shape; avoid
    # synthesizing a service Request (and idempotency semantics) internally.
    def __init__(self, arguments=None):
        self.arguments = arguments or {}
    expected = {}
    idempotency_key = None


def _valid_hex_digest(value):
    return type(value) is str and len(value) == 64 and all(
        char in "0123456789abcdef" for char in value
    )


def _valid_object_id(value):
    return value is None or (
        type(value) is str and len(value) in (40, 64)
        and all(char in "0123456789abcdef" for char in value)
    )


def _capture_owner(service, request, *, status, result=None, exc=None):
    """Capture the full mirror owner result/error before bounded projection."""
    from . import audit
    from .service_compat_results import (
        authority_resource_id, capture_owner_result, owner_failure,
    )
    current = audit.current()
    if current is None or current[0] is not service.context.store or current[1].method != request.method:
        return None, "artifact_operation_context_missing"
    try:
        return capture_owner_result(
            service, request.method, authority_resource_id(service),
            current[1].operation_id, status=status, result=result,
            error=owner_failure(exc) if exc is not None else None,
        ), None
    except ArtifactError as artifact_error:
        return None, artifact_error.code


def _failure_from_owner(exc, *, artifact=None):
    owner_code = getattr(exc, "code", None)
    owner_status = getattr(exc, "status", None)
    code = {
        "invalid": "invalid_request", "stale": "stale_candidate",
        "not-mirror": "policy_denied", "untrusted-policy": "policy_denied",
        "publishable": "policy_denied", "unverified-release": "policy_denied",
    }.get(owner_code, {"invalid": "invalid_request", "stale": "stale_candidate"}.get(owner_status, "parked_conflict"))
    details = None
    if type(getattr(exc, "data", None)) is dict:
        details = {key: exc.data[key] for key in ("state", "operation", "published", "force")
                   if key in exc.data and type(exc.data[key]) in (str, bool, type(None))}
        journal_id = exc.data.get("journal_id")
        if type(journal_id) is str and len(journal_id) <= 128:
            details["journalId"] = journal_id
        journal_ids = exc.data.get("journal_ids")
        if type(journal_ids) is list:
            details["journalIds"] = [item for item in journal_ids if type(item) is str and len(item) <= 128][:32]
        if owner_code == "publish-unconfirmed":
            details["publicationState"] = "ambiguous"
        projected = _bounded_result(owner_status or "failed", exc.data)
        for key in ("authorityHeads", "upstreamHeads", "updated", "discarded", "firstUse",
                    "leaseReleased", "publicationState"):
            if key in projected:
                details[key] = projected[key]
    details = details or {}
    if type(owner_status) is str:
        details["ownerStatus"] = owner_status
    if type(owner_code) is str:
        details["ownerCode"] = owner_code
    if artifact is not None:
        details["resultArtifact"] = artifact
    return Response(False, error=ApiError.create(code, details=details,
                                                  resource_ref=(details or {}).get("journalId")))


def _bounded_result(status, result):
    # Translate the owner’s legacy result into stable public values. Exclude
    # authority paths, URLs, raw push diagnostics and prose.
    safe = {"status": status}
    for source, target in (
        ("state", "state"), ("first_use", "firstUse"), ("published", "published"),
        ("recovered", "recovered"), ("promotion_id", "promotionId"),
        ("plan_id", "planId"), ("receipt_id", "receiptId"), ("commit", "commit"),
        ("lease_released", "leaseReleased"), ("publication_state", "publicationState"),
    ):
        value = result.get(source)
        if type(value) in (str, bool) or value is None and source in result:
            safe[target] = value
    if type(result.get("journal_id")) is str:
        safe["journalId"] = result["journal_id"]
    if type(result.get("journal_ids")) is list:
        safe["journalIds"] = [item for item in result["journal_ids"] if type(item) is str and len(item) <= 128][:32]
    for source, target in (("authority_heads", "authorityHeads"), ("upstream_heads", "upstreamHeads")):
        value = result.get(source)
        if type(value) is dict:
            projected = {
                branch: head for branch, head in value.items()
                if type(branch) is str and re.fullmatch(r"[A-Za-z0-9._/-]{1,256}", branch)
                and (head is None or type(head) is str and re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", head))
            }
            safe[target] = projected
    if type(result.get("updated")) is list:
        safe["updated"] = [
            {"branch": row["branch"], "oldObjectId": row.get("old"), "newObjectId": row.get("new")}
            for row in result["updated"][:32] if type(row) is dict and type(row.get("branch")) is str
        ]
    if type(result.get("discarded")) is list:
        safe["discarded"] = [
            {"branch": row["branch"], "commit": row["commit"], "keptAt": row["kept_at"], "upstreamObjectId": row["now"]}
            for row in result["discarded"][:32]
            if type(row) is dict and all(type(row.get(key)) is str for key in ("branch", "commit", "kept_at", "now"))
        ]
    unpublished = result.get("unpublished")
    if type(unpublished) is dict:
        safe["unpublished"] = {
            target: unpublished[source]
            for source, target in (("commit", "commit"), ("promotion_id", "promotionId"),
                                  ("plan_id", "planId"), ("receipt_id", "receiptId"),
                                  ("proof_kind", "proofKind"), ("proof_id", "proofId"))
            if type(unpublished.get(source)) is str
        }
    return safe


class _ServiceDispatchFence:
    """Causal expected-value fence advanced only by confirmed owner effects."""

    def __init__(self, service, expected, *, trunk_batch=None):
        self.service = service
        self.expected = dict(expected)
        self.trunk = expected.get("topology") == "trunk-only"
        if self.trunk:
            self.trunk_batch = trunk_batch
            branch = expected["targetRef"].removeprefix("refs/heads/")
            self.expected_local = {branch: expected["expectedLocalTargetObjectId"]}
            self.expected_upstream = {branch: expected["expectedUpstreamTargetObjectId"]}
            return
        self.expected_local = {
            expected["releaseRef"].removeprefix("refs/heads/"): expected["expectedLocalReleaseObjectId"],
            expected["stagingRef"].removeprefix("refs/heads/"): expected["expectedLocalStagingObjectId"],
        }
        self.expected_upstream = {
            expected["releaseRef"].removeprefix("refs/heads/"): expected["expectedUpstreamReleaseObjectId"],
            expected["stagingRef"].removeprefix("refs/heads/"): expected["expectedUpstreamStagingObjectId"],
        }

    def __call__(self, policy, local_heads, upstream_heads, *, result=None):
        authority = self.service.authority
        if self.trunk:
            managed = policy_module.managed_topology(policy)
            current = _trunk_fence(self.service, self.trunk_batch)
            branch = self.expected["targetRef"].removeprefix("refs/heads/")
            progressed_expected = dict(self.expected)
            progressed_expected["expectedLocalTargetObjectId"] = self.expected_local[branch]
            progressed_expected["expectedUpstreamTargetObjectId"] = self.expected_upstream[branch]
            matches = (
                current.ok and current.data == progressed_expected and managed is not None
                and f"refs/heads/{managed.target}" == self.expected["targetRef"]
                and local_heads == self.expected_local
                and upstream_heads == self.expected_upstream
            )
            if not matches:
                observed = {"authority_heads": dict(local_heads), "upstream_heads": dict(upstream_heads)}
                if result is not None:
                    result.update(observed)
                raise upstream.Failure("stale", "service-fence", "the accepted trunk fence changed before the next owner write", result if result is not None else observed)
            return
        release, staging = upstream.branches(policy)
        version, digest, source = _trusted_version(self.service, authority, policy)
        provenance_digest = _provenance_digest(
            self.service, authority, (f"refs/heads/{release}", f"refs/heads/{staging}"),
        )
        policy_matches = (
            version == self.expected["resourceVersion"]
            and digest == self.expected["policyDigest"]
            and source == self.expected["policySource"]
            and f"refs/heads/{release}" == self.expected["releaseRef"]
            and f"refs/heads/{staging}" == self.expected["stagingRef"]
            and provenance_digest == self.expected["provenanceDigest"]
        )
        if (not policy_matches or local_heads != self.expected_local
                or upstream_heads != self.expected_upstream):
            observed = {
                "authority_heads": dict(local_heads),
                "upstream_heads": dict(upstream_heads),
            }
            if result is not None:
                result.update(observed)
            raise upstream.Failure(
                "stale", "service-fence",
                "the accepted authority fence changed before the next owner write; completed effects are listed",
                result if result is not None else observed,
            )

    def local_write_succeeded(self, branch, old, new):
        if (branch not in self.expected_local or self.expected_local[branch] != old
                or type(new) is not str or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", new)
                or old == new):
            raise upstream.Failure(
                "stale", "service-fence",
                "an owner ref write did not match the accepted local-head progression",
            )
        self.expected_local[branch] = new

    def remote_write_confirmed(self, old_heads, new_heads):
        if old_heads != self.expected_upstream:
            raise upstream.Failure(
                "stale", "service-fence",
                "the confirmed publication did not start from the accepted upstream heads",
            )
        self.expected_upstream = dict(new_heads)


def dispatch(service, request):
    expected = request.expected
    owner = request.arguments.get("owner")
    seconds = request.arguments.get("leaseSeconds", 600)
    check = _ServiceDispatchFence(
        service, expected, trunk_batch=request.arguments.get("trunkBatch"),
    )
    try:
        function = {
            "authority.sync": upstream.sync,
            "authority.publish": upstream.publish,
            "authority.discard": upstream.discard,
        }[request.method]
        status, result = function(
            service.context, authority=service.authority, owner=owner, seconds=seconds,
            **({"force": request.arguments.get("force", False)} if request.method == "authority.discard" else {}),
            _service_fence=check,
        )
        artifact, capture_error = _capture_owner(service, request, status=status, result=result)
        if capture_error is not None:
            return _failure("parked_conflict", details={
                "ownerStatus": status, "resultCaptureError": capture_error,
            })
        data = _bounded_result(status, result)
        if artifact is not None:
            data["resultArtifact"] = artifact
        error = None if status == "ok" else ApiError.create("parked_conflict", details={
            "ownerStatus": status,
            **({"resultArtifact": artifact} if artifact is not None else {}),
        })
        return Response(status == "ok", data, error)
    except upstream.Failure as exc:
        artifact, capture_error = _capture_owner(service, request, status=exc.status, exc=exc)
        response = _failure_from_owner(exc, artifact=artifact)
        if capture_error is not None:
            return _failure(response.error.code, details={
                "ownerStatus": getattr(exc, "status", "failed"),
                "ownerCode": getattr(exc, "code", "owner-error"),
                "resultCaptureError": capture_error,
            })
        return response
    except Exception:
        # Do not turn an uncertain publish into a replay or expose exception
        # text. Durable operation state and the owner's intent journal remain.
        return _failure("parked_conflict")
