"""Canonical proof bytes shared by trunk promotion and provider journalling.

The JSON is deliberately a bounded snapshot of already-existing immutable
records. It contains no journal identity, so using it as input to the provider
journal cannot create an identity cycle.
"""

from __future__ import annotations

import json
import re


SCHEMA = 1
KIND = "trunk-landing-proof"
MAX_BYTES = 16 * 1024
_FIELDS = frozenset({
    "schema", "kind", "authority", "repository", "target", "old", "new",
    "tree", "parents", "windowId", "operationId", "promotionId", "planId",
    "candidateId", "inputId", "inputDigest", "trunkCandidateId",
    "trunkCandidateDigest", "policyDigest", "proofKind", "proofId",
})
_OID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_BRANCH_REF = re.compile(r"refs/heads/[A-Za-z0-9._/-]+\Z")


def _validate(value):
    if type(value) is not dict or set(value) != _FIELDS:
        raise ValueError("trunk proof must contain exactly the version 1 fields")
    if type(value["schema"]) is not int or value["schema"] != SCHEMA or value["kind"] != KIND:
        raise ValueError("trunk proof has an unsupported schema or kind")
    for key in ("authority", "repository", "target", "windowId", "operationId",
                "promotionId", "planId", "candidateId", "inputId",
                "trunkCandidateId", "proofId"):
        if type(value[key]) is not str or not value[key]:
            raise ValueError(f"trunk proof {key} must be a nonempty string")
    target = value["target"]
    if (not _BRANCH_REF.fullmatch(target) or target.endswith(("/", "."))
            or any(part.startswith(".") or part.endswith(".lock") for part in target.removeprefix("refs/heads/").split("/"))
            or any(token in target for token in ("..", "@{", "//"))
            or re.search(r"[\s~^:?*\[\\\x7f]", target)
            or target.removeprefix("refs/heads/") in ("", "@")):
        raise ValueError("trunk proof target must be a fully qualified branch ref")
    for key, prefix in (("candidateId", "candidate:"), ("inputId", "trunk-candidate-inputs:"),
                        ("trunkCandidateId", "trunk-candidate:")):
        value_id = value[key]
        if not value_id.startswith(prefix) or not _SHA256.fullmatch(value_id.removeprefix(prefix)):
            raise ValueError(f"trunk proof {key} is not a canonical content ID")
    if not (value["planId"].startswith("plan:") or value["planId"].startswith("approval-plan:")):
        raise ValueError("trunk proof planId is not a canonical plan ID")
    if not _SHA256.fullmatch(value["planId"].split(":", 1)[1]):
        raise ValueError("trunk proof planId digest is malformed")
    for key in ("old", "new", "tree"):
        if type(value[key]) is not str or not _OID.fullmatch(value[key]):
            raise ValueError(f"trunk proof {key} must be a full lowercase Git object ID")
    if len(value["old"]) != len(value["new"]) or len(value["old"]) != len(value["tree"]):
        raise ValueError("trunk proof Git object IDs must use one object format")
    if value["old"] == value["new"]:
        raise ValueError("trunk proof must describe a real trunk advance")
    parents = value["parents"]
    if (type(parents) is not list or not parents or parents[0] != value["old"]
            or any(type(parent) is not str for parent in parents)
            or len(parents) != len(set(parents))):
        raise ValueError("trunk proof parents must be unique, ordered, and start at old")
    if any(type(parent) is not str or not _OID.fullmatch(parent) or len(parent) != len(value["old"])
           for parent in parents):
        raise ValueError("trunk proof parents must use the bound Git object format")
    for key in ("inputDigest", "trunkCandidateDigest", "policyDigest"):
        if type(value[key]) is not str or not _SHA256.fullmatch(value[key]):
            raise ValueError(f"trunk proof {key} must be a lowercase SHA-256 digest")
    if (value["inputId"].removeprefix("trunk-candidate-inputs:") != value["inputDigest"]
            or value["trunkCandidateId"].removeprefix("trunk-candidate:") != value["trunkCandidateDigest"]):
        raise ValueError("trunk proof content IDs do not match their explicit digest fields")
    if value["proofKind"] not in ("ci-receipt", "approval-authorization"):
        raise ValueError("trunk proof has an unsupported gate proof kind")
    proof_prefix = "receipt:" if value["proofKind"] == "ci-receipt" else "approval-authorization:"
    if (not value["proofId"].startswith(proof_prefix)
            or not _SHA256.fullmatch(value["proofId"].removeprefix(proof_prefix))):
        raise ValueError("trunk proof proofId does not match its gate proof kind")
    return value


def encode_landing_proof(*, authority, repository, target, old, new, tree, parents,
                         window_id, operation_id, promotion_id, plan_id, candidate_id,
                         input_id, input_digest, trunk_candidate_id,
                         trunk_candidate_digest, policy_digest, proof_kind, proof_id):
    """Return canonical v1 JSON bytes for one already-authorized trunk landing."""
    value = {
        "schema": SCHEMA, "kind": KIND, "authority": authority,
        "repository": repository, "target": target, "old": old, "new": new,
        "tree": tree, "parents": list(parents), "windowId": window_id,
        "operationId": operation_id, "promotionId": promotion_id,
        "planId": plan_id, "candidateId": candidate_id, "inputId": input_id,
        "inputDigest": input_digest, "trunkCandidateId": trunk_candidate_id,
        "trunkCandidateDigest": trunk_candidate_digest,
        "policyDigest": policy_digest, "proofKind": proof_kind, "proofId": proof_id,
    }
    _validate(value)
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                         allow_nan=False).encode("ascii")
    if len(encoded) > MAX_BYTES:
        raise ValueError("trunk landing proof exceeds the provider journal size limit")
    return encoded


def parse_landing_proof(proof):
    """Parse exact canonical v1 bytes, rejecting alternate encodings."""
    if type(proof) is not bytes or not proof or len(proof) > MAX_BYTES:
        raise ValueError("trunk landing proof must be bounded nonempty bytes")
    try:
        value = json.loads(proof)
        _validate(value)
        canonical = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                              allow_nan=False).encode("ascii")
    except (UnicodeDecodeError, ValueError, TypeError, json.JSONDecodeError) as exc:
        raise ValueError("trunk landing proof is malformed") from exc
    if canonical != proof:
        raise ValueError("trunk landing proof bytes are not canonical")
    return value
