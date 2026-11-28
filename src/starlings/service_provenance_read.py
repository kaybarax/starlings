"""Pathless, bounded reads for protected provenance mutation fences.

These reads report observations only. The protected provenance owners remain
responsible for authority checks, lease acquisition, and revalidation.
"""

from __future__ import annotations

from . import gitops, provenance, service_inspection
from .service import Response, _failure


_BASELINE_ARGUMENTS = {"targetRef", "purpose"}
_HISTORY_ARGUMENTS = _BASELINE_ARGUMENTS | {"parkId", "sourceDirection"}


def fence(service, request):
    """Return the exact supported expected-vector needed by one provenance write."""
    if request.expected or type(request.arguments) is not dict:
        return _failure("invalid_request")
    args = request.arguments
    if set(args) not in (_BASELINE_ARGUMENTS, _HISTORY_ARGUMENTS):
        return _failure("invalid_request")
    target_ref, purpose = args.get("targetRef"), args.get("purpose")
    if service.authority is None or type(target_ref) is not str:
        return _failure("invalid_request")
    try:
        provenance._authority_ref(str(service.authority), target_ref)
    except (TypeError, ValueError):
        return _failure("invalid_request")
    if purpose not in ("baseline", "history"):
        return _failure("invalid_request")
    if purpose == "baseline":
        if set(args) != _BASELINE_ARGUMENTS:
            return _failure("invalid_request")
    else:
        if set(args) != _HISTORY_ARGUMENTS:
            return _failure("invalid_request")
        park_id, direction = args.get("parkId"), args.get("sourceDirection")
        if (type(park_id) is not str or not park_id.startswith("provenance-park:")
                or type(direction) is not str or direction not in ("local", "upstream")):
            return _failure("invalid_request")
        try:
            provenance.digest(park_id.split(":", 1)[1], "park id")
        except ValueError:
            return _failure("invalid_request")

    try:
        with service_inspection.read_snapshot(service.context.store):
            if purpose == "baseline":
                provenance.assert_unparked(service.context.store, str(service.authority), target_ref)
                active = provenance.get_active_baseline(
                    service.context.store, str(service.authority), target_ref,
                )
                observed = gitops.ref_value(service.authority, target_ref)
                if type(observed) is not str or not provenance._OID.fullmatch(observed):
                    return _failure("parked_conflict")
                return Response(True, {
                    "purpose": "baseline",
                    "targetRef": target_ref,
                    "expected": {
                        "resourceVersion": active["version"] if active is not None else 0,
                        "expectedRef": target_ref,
                        "expectedObjectId": observed,
                        "expectedBaselineRecordId": active["record"]["id"] if active is not None else None,
                    },
                })

            selected = service.context.store.connection.execute(
                "SELECT authority, target_ref FROM provenance_parks WHERE park_id=?", (park_id,),
            ).fetchone()
            if (selected is None or (selected["authority"], selected["target_ref"])
                    != (str(service.authority), target_ref)):
                return _failure("invalid_request")
            park = provenance.active_park(service.context.store, str(service.authority), target_ref)
            if park is None:
                return _failure("stale_candidate")
            if park["park_id"] != park_id:
                # A replaced park for this target is a stale read.
                return _failure("stale_candidate")
            if (type(park["expected_head"]) is not str or not provenance._OID.fullmatch(park["expected_head"])
                    or type(park["observed_head"]) is not str or not provenance._OID.fullmatch(park["observed_head"])):
                return _failure("parked_conflict")
            active = provenance.get_active_baseline(
                service.context.store, str(service.authority), target_ref,
            )
            if (active is None or (active["record"]["id"], active["version"])
                    != (park["baseline_record_id"], park["baseline_version"])):
                return _failure("stale_candidate")

            direction = args["sourceDirection"]
            expected_local = park["expected_head"] if direction == "upstream" else park["observed_head"]
            expected_other = park["observed_head"] if direction == "upstream" else park["expected_head"]
            policy = service._history_policy(target_ref)
            is_mirror = policy is not None and policy.get("authority", {}).get("mode") == "mirror"
            if direction == "upstream" and not is_mirror:
                return _failure("unsupported")
            local_observed = gitops.ref_value(service.authority, target_ref)
            if local_observed != expected_local:
                return _failure("stale_candidate")
            if is_mirror:
                branch = target_ref.removeprefix("refs/heads/")
                other_observed = gitops.ref_value(service.authority, f"refs/upstream/{branch}")
                if other_observed != expected_other:
                    return _failure("stale_candidate")
            for oid in (park["expected_head"], park["observed_head"]):
                if gitops.resolve(service.authority, oid) != oid:
                    return _failure("stale_candidate")
                gitops.parents_of(service.authority, oid)

            return Response(True, {
                "purpose": "history",
                "targetRef": target_ref,
                "arguments": {
                    "parkId": park["park_id"],
                    "acceptedHead": park["observed_head"],
                    "sourceDirection": direction,
                },
                "expected": {
                    "resourceVersion": active["version"],
                    "expectedRef": target_ref,
                    "expectedLocalObjectId": expected_local,
                    "expectedOtherObjectId": expected_other,
                    "expectedBaselineRecordId": active["record"]["id"],
                    "expectedParkExpectedHead": park["expected_head"],
                    "expectedParkObservedHead": park["observed_head"],
                },
            })
    except provenance.ProvenanceError as exc:
        if exc.code == "provenance-parked":
            return _failure("provenance-parked")
        if exc.code == "stale-candidate":
            return _failure("stale_candidate")
        return _failure("parked_conflict")
    except (ValueError, OSError, KeyError, TypeError, gitops.GitError):
        return _failure("parked_conflict")
