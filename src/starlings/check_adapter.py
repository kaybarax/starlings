"""Version 1 project check-port wire contract and bounded conformance checks.

All values accepted here are protocol data. They are never imported or
executed, and nested evidence payloads remain ordinary JSON data.
"""

import hashlib
import json
import math
import re
from pathlib import Path

SCHEMA = 1
MAX_BYTES = 1_048_576
MAX_DEPTH = 32
MAX_NODES = 20_000
MAX_ITEMS = 2_000
MAX_STRING = 65_536
MAX_INTEGER_DIGITS = 256
_MAX_INTEGER = 10**MAX_INTEGER_DIGITS - 1
EXIT_STATUS = {0: "passed", 1: "failed", 2: "unsupported", 3: "protocol_error", 4: "infrastructure_failure"}
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,127}\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_OBJECT_ID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
_CANDIDATE = re.compile(r"candidate:[0-9a-f]{64}\Z")

# This record is a stable code-owned identity for the shipped v1 protocol. A
# protocol or validator change that can alter the meaning of an accepted
# response must update this record (normally by incrementing schema). It is
# intentionally independent of candidate inventory and candidate content.
PORT_CONTRACT = {
    "schema": 2,
    "protocol": "starlings-check-port",
    "protocol_schema": 1,
    "responses": [
        "check-port-description:1",
        "check-port-plan:1",
        "check-port-evidence:1",
    ],
    "verbs": {
        "describe": ["--candidate-fingerprint", "--binding-fingerprint"],
        "plan": ["--base", "--head", "--candidate-id", "--candidate-fingerprint", "--binding-fingerprint"],
        "run": ["--base", "--head", "--candidate-id", "--candidate-fingerprint", "--binding-fingerprint", "--plan-fingerprint"],
    },
    "limits": {
        "response_bytes": MAX_BYTES,
        "json_depth": MAX_DEPTH,
        "json_nodes": MAX_NODES,
        "object_members_and_array_items": MAX_ITEMS,
        "string_characters": MAX_STRING,
        "integer_decimal_digits": MAX_INTEGER_DIGITS,
    },
    "exit_status": {
        "describe_and_plan": {"0": "supported", "2": "unsupported", "3": "protocol_error", "4": "infrastructure_failure"},
        "run": {"0": "passed", "1": "failed", "2": "unsupported", "3": "protocol_error", "4": "infrastructure_failure"},
    },
    "invocation": {"stdin": "empty", "shell": False, "stdout": "one UTF-8 JSON object and one newline", "stderr": "diagnostics only"},
    "binding_fingerprint": {"members": ["binding", "port_contract"], "canonical_json": "sorted keys, compact separators, ensure_ascii=true, finite values"},
    "run_linkage": {
        "schema": 1,
        "starlings_plan_schema": 3,
        "context": ["candidate_id", "candidate_fingerprint", "binding_fingerprint", "base", "head", "plan_fingerprint"],
        "legacy_policy_checks_required": True,
        "evidence": "accepted response bytes and observed exit are bound through existing Evidence and signed Receipt records",
        "nested_evidence": "bounded JSON data; never executed",
    },
}


def _schema_fingerprint():
    """Hash the actual packaged response schema using contract canonical JSON."""
    source = Path(__file__).with_name("schemas") / "check-adapter-v1.json"
    schema = json.loads(source.read_text(encoding="utf-8"))
    canonical = json.dumps(schema, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def port_contract_record():
    """Return a detached copy of the versioned, code-owned v1 contract record."""
    record = json.loads(json.dumps(PORT_CONTRACT, sort_keys=True, separators=(",", ":")))
    record["schema_sha256"] = _schema_fingerprint()
    return record


def binding_fingerprint(binding, port_contract=None):
    """Fingerprint a trusted binding and the code-owned port contract.

    ``binding`` is the complete validated trusted ``[port]`` record, or None
    for an opaque legacy binding. This function never reads candidate data.
    ``port_contract`` is an internal-test override; planning always uses the
    shipped code-owned record returned by :func:`port_contract_record`.
    """
    record = {"binding": binding, "port_contract": port_contract_record() if port_contract is None else port_contract}
    payload = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


class ContractError(ValueError):
    """A check-port response is malformed or exceeds protocol limits."""


def _fail(path, message):
    raise ContractError(f"{path}: {message}")


def _json_value(value, path="$", depth=0, budget=None):
    if budget is None:
        budget = [MAX_NODES]
    budget[0] -= 1
    if budget[0] < 0:
        _fail(path, f"JSON item limit exceeded ({MAX_NODES})")
    if depth > MAX_DEPTH:
        _fail(path, f"JSON nesting limit exceeded ({MAX_DEPTH})")
    if value is None or type(value) is bool:
        return
    if type(value) is int:
        if abs(value) > _MAX_INTEGER:
            _fail(path, f"integer exceeds {MAX_INTEGER_DIGITS} decimal digits")
        return
    if type(value) is float:
        if not math.isfinite(value):
            _fail(path, "non-finite numbers are not JSON values")
        return
    if type(value) is str:
        if len(value) > MAX_STRING:
            _fail(path, f"string exceeds {MAX_STRING} characters")
        return
    if type(value) is list:
        if len(value) > MAX_ITEMS:
            _fail(path, f"array exceeds {MAX_ITEMS} items")
        for index, item in enumerate(value):
            _json_value(item, f"{path}[{index}]", depth + 1, budget)
        return
    if type(value) is dict:
        if len(value) > MAX_ITEMS:
            _fail(path, f"object exceeds {MAX_ITEMS} members")
        for key, item in value.items():
            if type(key) is not str:
                _fail(path, "object keys must be strings")
            _json_value(key, f"{path}.<key>", depth + 1, budget)
            _json_value(item, f"{path}.{key}", depth + 1, budget)
        return
    _fail(path, "value is not JSON data")


def _envelope(value, kind, required, optional):
    if type(value) is not dict:
        _fail("$", "expected an object")
    _json_value(value)
    unknown = set(value) - set(required) - set(optional)
    missing = set(required) - set(value)
    if unknown:
        _fail("$", f"unknown fields: {', '.join(sorted(unknown))}")
    if missing:
        _fail("$", f"required fields: {', '.join(sorted(missing))}")
    if type(value.get("schema")) is not int or value["schema"] != SCHEMA:
        _fail("schema", "expected integer version 1")
    if value.get("kind") != kind:
        _fail("kind", f"expected {kind!r}")
    try:
        encoded = json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise ContractError(f"$: not finite UTF-8 JSON: {exc}") from exc
    if len(encoded) > MAX_BYTES:
        _fail("$", f"encoded response exceeds {MAX_BYTES} bytes")
    return encoded


def _text(value, path):
    if type(value) is not str or not value.strip() or len(value) > MAX_STRING or any(ord(char) < 32 or ord(char) == 127 for char in value):
        _fail(path, "expected a bounded nonempty string without control characters")


def _id(value, path):
    if type(value) is not str or not _ID.fullmatch(value):
        _fail(path, "expected a stable identifier (1-128 ASCII letters, digits, '.', '_', '/', or '-')")


def _digest(value, path):
    if type(value) is not str or not _SHA256.fullmatch(value):
        _fail(path, "expected a lowercase SHA-256 hex digest")


def _candidate(value, path):
    if type(value) is not str or not _CANDIDATE.fullmatch(value):
        _fail(path, "expected a candidate:<lowercase SHA-256> content ID")


def _object_id(value, path):
    if type(value) is not str or not _OBJECT_ID.fullmatch(value):
        _fail(path, "expected a full Git object ID (40 or 64 lowercase hex characters)")


def _array(value, path, allow_empty=True):
    if type(value) is not list or (not allow_empty and not value) or len(value) > MAX_ITEMS:
        _fail(path, f"expected an array of at most {MAX_ITEMS} items")


def _unique_ids(items, path):
    seen = set()
    for index, item in enumerate(items):
        _id(item, f"{path}[{index}]")
        if item in seen:
            _fail(path, f"duplicate identifier {item!r}")
        seen.add(item)


def _counts(value, path, declarations):
    if type(value) is not dict:
        _fail(path, "expected an object keyed by declared count identifiers")
    if set(value) - declarations:
        _fail(path, f"undeclared count identifiers: {', '.join(sorted(set(value) - declarations))}")
    for key, count in value.items():
        if type(count) is not int or count < 0:
            _fail(f"{path}.{key}", "expected a nonnegative integer count")


def validate_describe(value):
    """Validate describe output; returns the original JSON-compatible object."""
    _envelope(value, "check-port-description", {"schema", "kind", "status", "candidate_fingerprint", "binding_fingerprint"}, {"port_version", "groups", "counts", "reason", "extensions"})
    _digest(value["candidate_fingerprint"], "candidate_fingerprint")
    _digest(value["binding_fingerprint"], "binding_fingerprint")
    status = value["status"]
    if status == "unsupported":
        _text(value.get("reason"), "reason")
        if any(key in value for key in ("port_version", "groups", "counts")):
            _fail("status", "unsupported descriptions may not claim inventory or capabilities")
        return value
    if status != "supported":
        _fail("status", "expected 'supported' or 'unsupported'")
    if "reason" in value:
        _fail("reason", "only unsupported descriptions include a reason")
    _text(value.get("port_version"), "port_version")
    groups = value.get("groups")
    _array(groups, "groups")
    ids = []
    for index, group in enumerate(groups):
        if type(group) is not dict or set(group) - {"id", "label", "steps"} or "id" not in group:
            _fail(f"groups[{index}]", "expected id and optional label and steps")
        _id(group["id"], f"groups[{index}].id")
        ids.append(group["id"])
        if "label" in group:
            _text(group["label"], f"groups[{index}].label")
        if "steps" in group:
            _array(group["steps"], f"groups[{index}].steps")
            _unique_ids(group["steps"], f"groups[{index}].steps")
    _unique_ids(ids, "groups")
    counts = value.get("counts", [])
    _array(counts, "counts")
    count_ids = []
    for index, declaration in enumerate(counts):
        if type(declaration) is not dict or set(declaration) != {"id", "meaning", "lower_is_weaker"}:
            _fail(f"counts[{index}]", "expected exactly id, meaning and lower_is_weaker")
        _id(declaration["id"], f"counts[{index}].id")
        count_ids.append(declaration["id"])
        _text(declaration["meaning"], f"counts[{index}].meaning")
        if declaration["lower_is_weaker"] is not True:
            _fail(f"counts[{index}].lower_is_weaker", "version 1 permits only true")
    _unique_ids(count_ids, "counts")
    return value


def plan_fingerprint(value):
    """Return the deterministic fingerprint for a plan, excluding its own field."""
    body = {key: item for key, item in value.items() if key != "plan_fingerprint"}
    payload = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def validate_plan(value, count_ids=()):
    """Validate plan output and its self-fingerprint."""
    required = {"schema", "kind", "status", "candidate_id", "candidate_fingerprint", "binding_fingerprint", "base", "head", "plan_fingerprint"}
    optional = {"groups", "reason", "extensions"}
    _envelope(value, "check-port-plan", required, optional)
    _candidate(value["candidate_id"], "candidate_id")
    if value["candidate_fingerprint"] != value["candidate_id"].split(":", 1)[1]:
        _fail("candidate_fingerprint", "must equal the digest component of candidate_id")
    for key in ("candidate_fingerprint", "binding_fingerprint", "plan_fingerprint"):
        _digest(value[key], key)
    _object_id(value["base"], "base")
    _object_id(value["head"], "head")
    if len(value["base"]) != len(value["head"]):
        _fail("head", "base and head object IDs must use the same hash length")
    status = value["status"]
    if status == "unsupported":
        _text(value.get("reason"), "reason")
        if "groups" in value:
            _fail("groups", "unsupported plans may not claim a selection inventory")
    elif status == "supported":
        if "reason" in value:
            _fail("reason", "only unsupported plans include a reason")
        groups = value.get("groups")
        _array(groups, "groups")
        group_ids = []
        allowed_counts = set(count_ids)
        for index, group in enumerate(groups):
            path = f"groups[{index}]"
            if type(group) is not dict or set(group) - {"id", "status", "steps", "counts"} or not {"id", "status", "steps"} <= set(group):
                _fail(path, "expected id, status and steps, with optional counts")
            _id(group["id"], path + ".id")
            group_ids.append(group["id"])
            if group["status"] not in ("selected", "not_selected"):
                _fail(path + ".status", "expected selected or not_selected")
            _array(group["steps"], path + ".steps")
            step_ids = []
            for step_index, step in enumerate(group["steps"]):
                step_path = f"{path}.steps[{step_index}]"
                if type(step) is not dict or set(step) != {"id", "status"}:
                    _fail(step_path, "expected exactly id and status")
                _id(step["id"], step_path + ".id")
                step_ids.append(step["id"])
                if step["status"] not in ("selected", "not_selected"):
                    _fail(step_path + ".status", "expected selected or not_selected")
                if group["status"] == "not_selected" and step["status"] == "selected":
                    _fail(step_path + ".status", "a not_selected group cannot contain a selected step")
            _unique_ids(step_ids, path + ".steps")
            if "counts" in group:
                _counts(group["counts"], path + ".counts", allowed_counts)
        _unique_ids(group_ids, "groups")
    else:
        _fail("status", "expected supported or unsupported")
    if value["plan_fingerprint"] != plan_fingerprint(value):
        _fail("plan_fingerprint", "does not match canonical plan content")
    return value


def validate_run(value, plan=None, count_ids=()):
    """Validate untrusted run evidence and its status/result consistency."""
    required = {"schema", "kind", "status", "candidate_id", "candidate_fingerprint", "binding_fingerprint", "base", "head", "plan_fingerprint", "checks"}
    optional = {"reason", "extensions"}
    _envelope(value, "check-port-evidence", required, optional)
    _candidate(value["candidate_id"], "candidate_id")
    if value["candidate_fingerprint"] != value["candidate_id"].split(":", 1)[1]:
        _fail("candidate_fingerprint", "must equal the digest component of candidate_id")
    for key in ("candidate_fingerprint", "binding_fingerprint", "plan_fingerprint"):
        _digest(value[key], key)
    _object_id(value["base"], "base")
    _object_id(value["head"], "head")
    if len(value["base"]) != len(value["head"]):
        _fail("head", "base and head object IDs must use the same hash length")
    _array(value["checks"], "checks")
    ids = []
    statuses = []
    for index, check in enumerate(value["checks"]):
        path = f"checks[{index}]"
        if type(check) is not dict or set(check) - {"id", "status", "evidence"} or not {"id", "status"} <= set(check):
            _fail(path, "expected id, status and optional evidence")
        _id(check["id"], path + ".id")
        ids.append(check["id"])
        status = check["status"]
        if status not in ("passed", "failed", "infrastructure_failure", "unsupported"):
            _fail(path + ".status", "expected passed, failed, infrastructure_failure or unsupported")
        statuses.append(status)
        if "evidence" in check:
            _json_value(check["evidence"], path + ".evidence")
    _unique_ids(ids, "checks")
    if plan is not None:
        validate_plan(plan, count_ids)
        for key in ("candidate_id", "candidate_fingerprint", "binding_fingerprint", "base", "head", "plan_fingerprint"):
            if value[key] != plan[key]:
                _fail(key, "run evidence does not match the exact supplied plan context")
        selected = {group["id"] for group in plan.get("groups", []) if group["status"] == "selected"}
        if set(ids) - selected:
            _fail("checks", "run results may name only selected plan group IDs")
        if value["status"] == "passed" and set(ids) != selected:
            _fail("checks", "passed evidence must report every selected plan group ID")
    status = value["status"]
    if status not in ("passed", "failed", "infrastructure_failure", "unsupported"):
        _fail("status", "expected passed, failed, infrastructure_failure or unsupported")
    expected = (
        "failed" if "failed" in statuses
        else "infrastructure_failure" if "infrastructure_failure" in statuses
        else "unsupported" if "unsupported" in statuses
        else value["status"] if not statuses and value["status"] in ("unsupported", "infrastructure_failure")
        else "passed"
    )
    if status != expected:
        _fail("status", f"must be {expected!r} to agree with check results")
    if status in ("passed", "failed") and not statuses:
        _fail("checks", "passed and failed evidence require at least one executed check")
    if status == "passed" and "reason" in value:
        _fail("reason", "passed evidence may not include a failure reason")
    if status != "passed":
        _text(value.get("reason"), "reason")
    return value


def validate_run_exit(exit_code, evidence, plan=None, count_ids=()):
    """Check the fixed child exit-code mapping against validated run evidence."""
    if type(exit_code) is not int or exit_code not in EXIT_STATUS:
        _fail("exit_code", "expected one of 0 (passed), 1 (failed), 2 (unsupported), 3 (protocol error), or 4 (infrastructure failure)")
    validate_run(evidence, plan, count_ids)
    status = EXIT_STATUS[exit_code]
    if status == "protocol_error":
        _fail("exit_code", "protocol errors do not have a valid evidence response")
    if evidence["status"] != status:
        _fail("exit_code", f"exit status maps to {status!r}, not evidence status {evidence['status']!r}")
    return evidence


def validate_inventory_exit(exit_code, response, count_ids=()):
    """Check describe/plan response against the fixed discovery exit mapping."""
    if type(exit_code) is not int or exit_code not in (0, 2, 3, 4):
        _fail("exit_code", "expected 0 (supported), 2 (unsupported), 3 (protocol error), or 4 (infrastructure failure)")
    if exit_code in (3, 4):
        if response is not None:
            _fail("response", "protocol and infrastructure errors do not yield accepted inventory")
        return None
    if type(response) is not dict:
        _fail("response", "supported and unsupported outcomes require a response object")
    if response.get("kind") == "check-port-description":
        validate_describe(response)
    elif response.get("kind") == "check-port-plan":
        validate_plan(response, count_ids)
    else:
        _fail("kind", "expected a description or plan response")
    status = response.get("status")
    expected = "supported" if exit_code == 0 else "unsupported"
    if status != expected:
        _fail("exit_code", f"exit status maps to {expected!r}, not response status {status!r}")
    return response


def parse_response(raw):
    """Parse a child stdout response with size, UTF-8 and strict JSON checks."""
    if type(raw) is not bytes or len(raw) > MAX_BYTES:
        _fail("stdout", f"expected at most {MAX_BYTES} bytes")

    def object_without_duplicates(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                _fail("stdout", f"duplicate object key {key!r}")
            result[key] = value
        return result

    def bounded_integer(token):
        digits = token.removeprefix("-")
        if len(digits) > MAX_INTEGER_DIGITS:
            _fail("stdout", f"integer exceeds {MAX_INTEGER_DIGITS} digits")
        try:
            return int(token)
        except ValueError as exc:
            raise ContractError(f"stdout: invalid integer: {exc}") from exc

    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=object_without_duplicates,
            parse_int=bounded_integer,
            parse_constant=lambda constant: _fail("stdout", f"non-finite token {constant!r}"),
        )
    except ContractError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise ContractError(f"stdout: invalid UTF-8 JSON: {exc}") from exc
    _json_value(value)
    return value
