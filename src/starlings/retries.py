"""Closed, versioned retry semantics for infrastructure attempts."""

import hashlib
import json
from pathlib import Path

from . import check_adapter

MAX_ATTEMPTS = 4
FAILURE_CLASSES = {
    "runner_start_error": "Starlings observed that the configured process could not be started.",
    "runner_supervision_error": "Starlings observed a supervision error and positively reaped the process tree.",
    "dependency_unavailable": "The project adapter claims a required dependency was unavailable; this is not independently proven.",
}


def contract_record():
    schema_path = Path(__file__).with_name("schemas") / "retry-v1.json"
    return {
        "schema": 1,
        "kind": "starlings-retry-contract",
        "max_attempts": MAX_ATTEMPTS,
        "failure_classes": dict(sorted(FAILURE_CLASSES.items())),
        "response_extension": {"name": "starlings_retry", "schema": 1},
        "schema_sha256": hashlib.sha256(schema_path.read_bytes()).hexdigest(),
        "default_attempts": 1,
        "retry_budget": "max_attempts includes the initial attempt",
    }


def contract_digest():
    return hashlib.sha256(json.dumps(contract_record(), sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")).hexdigest()


def validate_policy(value):
    if value is None:
        return None
    if type(value) is not dict or set(value) != {"schema", "max_attempts", "classes"}:
        raise ValueError("retry: expected exactly schema, max_attempts and classes")
    if type(value["schema"]) is not int or value["schema"] != 1:
        raise ValueError("retry.schema: only integer version 1 is supported")
    attempts = value["max_attempts"]
    if type(attempts) is not int or not 1 <= attempts <= MAX_ATTEMPTS:
        raise ValueError(f"retry.max_attempts: expected an integer between 1 and {MAX_ATTEMPTS}, not a boolean")
    classes = value["classes"]
    if type(classes) is not list or not classes or any(type(item) is not str for item in classes):
        raise ValueError("retry.classes: expected a nonempty array of named failure classes")
    if len(classes) != len(set(classes)):
        raise ValueError("retry.classes: duplicate failure classes are not allowed")
    unknown = set(classes) - set(FAILURE_CLASSES)
    if unknown:
        raise ValueError(f"retry.classes: unknown failure classes: {', '.join(sorted(unknown))}")
    return {"schema": 1, "max_attempts": attempts, "classes": list(classes)}


def run_extension(value, retry_policy, plan=None, count_ids=()):
    """Validate an opt-in version-1 infrastructure claim without changing v1 core semantics."""
    extensions = value.get("extensions", {})
    if type(extensions) is not dict:
        raise check_adapter.ContractError("extensions: expected an object")
    if "starlings_retry" not in extensions:
        return {}
    extension = extensions["starlings_retry"]
    if retry_policy is None:
        raise check_adapter.ContractError("extensions.starlings_retry: retry contract was not enabled by the trusted policy")
    if type(extension) is not dict or set(extension) != {"schema", "failure_classes"}:
        raise check_adapter.ContractError("extensions.starlings_retry: expected exactly schema and failure_classes")
    if type(extension["schema"]) is not int or extension["schema"] != 1:
        raise check_adapter.ContractError("extensions.starlings_retry.schema: expected integer version 1")
    classes = extension["failure_classes"]
    if type(classes) is not dict:
        raise check_adapter.ContractError("extensions.starlings_retry.failure_classes: expected an object")
    statuses = {item["id"]: item["status"] for item in value["checks"]}
    if set(classes) != {key for key, status in statuses.items() if status == "infrastructure_failure"}:
        raise check_adapter.ContractError("extensions.starlings_retry.failure_classes: must name every and only infrastructure-failed check")
    for check_id, failure_class in classes.items():
        if type(failure_class) is not str or failure_class != "dependency_unavailable":
            raise check_adapter.ContractError(f"extensions.starlings_retry.failure_classes.{check_id}: unknown failure class")
    return dict(classes)
