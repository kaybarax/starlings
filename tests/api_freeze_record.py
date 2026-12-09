"""Freeze-record helpers for the authority API v1 contract (MS1-33).

Standard library only. ``tests/test_api_freeze.py`` imports these helpers, and
``python3 tests/api_freeze_record.py`` (with ``src`` on ``PYTHONPATH``) writes
the freeze record for the schema's current API version. It refuses to replace
a record that already exists: a frozen record is never regenerated.

The frozen surface is derived, never hand-listed:

* frozen methods are the methods the cooperative service advertises;
* frozen ``$defs`` are the closure of the shapes their requests, the handshake,
  the envelopes and their declared result bindings reach (``readOnlyMethods``
  ``responseSchema`` for reads, ``mutationResults`` ``resultSchema`` for
  mutations);
* frozen table content is the rows of the frozen mutations plus every
  non-row rule section.
"""

import hashlib
import json
from pathlib import Path
import re
import sys


ROOT = Path(__file__).resolve().parents[1]
SCHEMA_DIR = ROOT / "src" / "starlings" / "schemas"
API_SCHEMA = "authority-api-v1.json"
AUTHORITY_TABLE = "protected-operations-v1.json"
RECORD_NAME = re.compile(r"^authority-api-v(\d+)\.(\d+)-freeze\.json$")
# Record schema 1 is the 1.0 record. Schema 2 (1.1 and later) adds the lane
# port methods under ``frozen.lanePortMethods`` and the reviewed open objects.
RECORD_SCHEMA = 2
TITLES = {"1.0": "Starlings authority API freeze record (MS1 surface)",
          "1.1": "Starlings authority API freeze record (MS2 surface: managed-lane port)"}
VERSION_MARKER = "<apiVersion>"

# Envelope and handshake shapes every frozen method relies on.
ENVELOPE_DEFS = (
    "ApiErrorResponse", "ApiResponse", "HandshakeError", "HandshakeErrorResponse",
    "HandshakeRequest", "HandshakeResult",
)
# Item-name prefixes that only a new major may change: protected-operation
# rows (authority, conditional authorities, composed exceptions) and table sections.
MAJOR_ONLY_PREFIXES = ("row:", "table:")
TABLE_IDENTITY = ("$schema", "$id", "title", "schemaVersion", "status", "operations")
NOT_IN_CONTRACT = (
    "the internal runner socket between the authority service and the check runner",
    "any check-execution capability or resource report, including toolchain custody reporting",
    "the MCP adapter's own protocol and schema version",
    "in-process Request/Response objects and the cooperative 1-256 character idempotency-key superset",
)


def load_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def canonical_digest(value):
    """SHA-256 over sorted-key, compact, ASCII-escaped JSON (the contract canonical form)."""
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    return "sha256:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()


def file_digest(path):
    return "sha256:" + hashlib.sha256(Path(path).read_bytes()).hexdigest()


def version_key(text):
    major, minor = text.split(".")
    return int(major), int(minor)


def references(value, found=None):
    """Return the local ``$defs`` names referenced anywhere inside ``value``."""
    found = set() if found is None else found
    if isinstance(value, dict):
        for key, item in value.items():
            if key == "$ref":
                if not item.startswith("#/$defs/"):
                    raise ValueError(f"unexpected non-local reference {item!r}")
                found.add(item[len("#/$defs/"):])
            else:
                references(item, found)
    elif isinstance(value, list):
        for item in value:
            references(item, found)
    return found


def _version_schemas(value, found):
    if isinstance(value, dict):
        properties = value.get("properties")
        if isinstance(properties, dict) and "apiVersion" in properties:
            found.append(properties["apiVersion"])
        for item in value.values():
            _version_schemas(item, found)
    elif isinstance(value, list):
        for item in value:
            _version_schemas(item, found)
    return found


def schema_api_version(api):
    """Return the current API version: the highest minor every ``apiVersion`` property accepts.

    Each ``apiVersion`` property is a ``const`` or an ``enum`` of ``major.minor``
    strings of one major. Every property must accept the same newest version,
    and each accepts every minor from the one that introduced its shape up to
    that newest version (a shape first defined in ``1.1`` accepts ``1.1`` and
    later, never ``1.0``). The current version is the common newest one.
    """
    newest = None
    for schema in _version_schemas(api, []):
        values = {schema["const"]} if "const" in schema else set(schema["enum"])
        if not values or any(type(value) is not str or not re.fullmatch(r"\d+\.\d+", value) for value in values):
            raise ValueError(f"malformed apiVersion schema {schema!r}")
        keys = sorted(version_key(value) for value in values)
        if len({major for major, _ in keys}) != 1 or [minor for _, minor in keys] != list(range(keys[0][1], keys[-1][1] + 1)):
            raise ValueError(f"apiVersion schema {schema!r} must accept consecutive minors of one major")
        if newest is not None and keys[-1] != newest:
            raise ValueError("apiVersion properties disagree")
        newest = keys[-1]
    if newest is None:
        raise ValueError("schema declares no apiVersion")
    return f"{newest[0]}.{newest[1]}"


def normalize_versions(value):
    """Replace every ``apiVersion`` property schema with a fixed marker.

    Version identity is pinned by the record itself (``apiVersion`` and the
    pinned file digest), so a minor bump that only changes the accepted
    versions does not change any frozen item digest.
    """
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            if key == "properties" and isinstance(item, dict) and "apiVersion" in item:
                item = {**item, "apiVersion": VERSION_MARKER}
            result[key] = normalize_versions(item)
        return result
    if isinstance(value, list):
        return [normalize_versions(item) for item in value]
    return value


def request_variants(api):
    return {variant["properties"]["method"]["const"]: variant for variant in api["oneOf"]}


def read_bindings(api):
    return {entry["method"]: entry for entry in api["readOnlyMethods"]}


def mutation_bindings(api):
    return {entry["method"]: entry for entry in api.get("mutationResults", [])}


def lifecycle_bindings(api):
    """Shapes a mutation returns while accepted or not yet terminal."""
    return dict(api["operationResults"])


def response_union(api):
    data = api["$defs"]["ApiResponse"]["properties"]["result"]["properties"]["data"]
    return [member["$ref"][len("#/$defs/"):] for member in data["anyOf"]]


def lane_port(api):
    """The ``lanePort`` section (API 1.1 and later), or None."""
    return api.get("lanePort")


def port_entries(port):
    return {entry["method"]: entry for entry in port["methods"]}


def port_rules(port):
    """Every protected-operation row a lane port method follows: its ``rule`` and each conditional rule."""
    rules = set()
    for entry in port["methods"]:
        if entry.get("rule"):
            rules.add(entry["rule"])
        for condition in entry.get("conditionalAuthorities", {}).values():
            rules.add(condition["rule"])
    return sorted(rules)


def table_digest(table):
    """The digest of the whole protected-operation table (canonical JSON, as for an item)."""
    return canonical_digest(table)


# The whole-table digest of each record that predates ``authorityTableDigest``
# (record schema 1). The 1.0 table is byte-identical to the one tagged with
# the 1.0 freeze; append-only, like the record pins.
LEGACY_TABLE_DIGESTS = {
    "1.0": "sha256:0a5d819a1c2edcc963aa49ba0d863a84dfbdfbc08093edbf80542abd2dfe47bb",
}


def record_table_digest(record):
    return record.get("authorityTableDigest") or LEGACY_TABLE_DIGESTS.get(record["apiVersion"])


def port_seeds(port, polarity):
    """The ``$defs`` names the lane port section names for requests (INPUT) or results (OUTPUT)."""
    if polarity == INPUT:
        names = [port["requestSchema"], port["handshake"]["paramsSchema"]]
        names += [entry["paramsSchema"] for entry in port["methods"]]
    else:
        names = [port["responseSchema"], port["errorResponseSchema"], port["errorSchema"], port["handshake"]["resultSchema"]]
        names += [entry["resultSchema"] for entry in port["methods"]]
    return set(names)


def result_schema(api, method):
    """Return the declared success-result shape name of a method, or None."""
    reads, mutations = read_bindings(api), mutation_bindings(api)
    if method in reads:
        return reads[method].get("responseSchema")
    if method in mutations:
        return mutations[method]["resultSchema"]
    return None


def closure(api, seeds):
    seen, stack = set(), list(seeds)
    while stack:
        name = stack.pop()
        if name in seen:
            continue
        seen.add(name)
        stack.extend(references(api["$defs"][name]) - seen)
    return seen


def frozen_seeds(api, mutations, reads, lane_methods=()):
    variants, read_entries, mutation_entries = request_variants(api), read_bindings(api), mutation_bindings(api)
    seeds = set(ENVELOPE_DEFS)
    if lane_methods:
        port = lane_port(api)
        seeds |= port_seeds(port, INPUT) | port_seeds(port, OUTPUT)
    for method in ("handshake", *mutations, *reads):
        references(variants[method], seeds)
    for method in reads:
        entry = read_entries[method]
        seeds.update(entry[key] for key in ("paramsSchema", "responseSchema") if key in entry)
    for method in mutations:
        seeds.add(mutation_entries[method]["resultSchema"])
    seeds.update(lifecycle_bindings(api).values())
    return seeds


def build_record(api, table, supported_methods, error_catalog, previous=None, lane_methods=()):
    """Return the freeze record for the schema's current version, digests included.

    With ``previous`` (the latest earlier record), every earlier item whose
    digest changed is listed under ``widened`` with an empty justification
    that a reviewer must fill in; a removed earlier item, or a changed
    authority row or table section within the same major, is refused.
    """
    variants, read_entries = request_variants(api), read_bindings(api)
    reads = sorted(set(supported_methods) & set(read_entries))
    mutations = sorted(set(supported_methods) - set(read_entries))
    rows = {row["method"]: row for row in table["operations"]}
    reserved = sorted(method for method, row in rows.items() if "reserved for" in row.get("availability", ""))
    declared = sorted(set(variants) - set(supported_methods) - {"handshake"} - set(reserved))
    lane_methods = sorted(lane_methods)
    if lane_methods and sorted(port_entries(lane_port(api))) != lane_methods:
        raise ValueError("the lane port section must declare exactly the lane methods the port serves")
    frozen_defs = closure(api, frozen_seeds(api, mutations, reads, lane_methods))
    lane_rows = sorted(set(port_rules(lane_port(api))) - set(mutations)) if lane_methods else []
    missing_rows = [rule for rule in lane_rows if rule not in rows]
    if missing_rows:
        raise ValueError(f"lane port rules name no protected-operation row: {missing_rows}")
    version = schema_api_version(api)
    record = {
        "recordSchema": RECORD_SCHEMA,
        "title": TITLES.get(version, f"Starlings authority API freeze record ({version})"),
        "apiVersion": version,
        "schemaId": variants["policy.trust"]["properties"]["schemaId"]["const"],
        "apiSchema": API_SCHEMA,
        "authorityTable": AUTHORITY_TABLE,
        "authorityTableSchemaVersion": table["schemaVersion"],
        "authorityTableDigest": table_digest(table),
        "changeRule": (
            "A frozen item changes only with a new apiVersion and a new freeze record: an additive minor may only "
            "widen (new optional fields, methods, enum values or union members) and must list each widened item; "
            "any narrowing, removal, change of meaning, or change to a frozen row's authority, conditional "
            "authorities or composed exceptions needs a new major."
        ),
        "digestRule": (
            "Each item digest is sha256 over JSON with sorted keys, separators (',', ':'), ASCII escaping and no "
            "NaN, after every apiVersion property schema is replaced by the marker '<apiVersion>'; the aggregate "
            "is the same digest of the items object. The test also pins the SHA-256 of this whole file."
        ),
        "frozen": {
            "mutations": mutations,
            "reads": reads,
            "defs": sorted(frozen_defs),
            "errorCatalog": dict(error_catalog),
            "tableSections": sorted(set(table) - set(TABLE_IDENTITY)),
            "lanePortMethods": lane_methods,
            # The rows the lane port methods follow (rule and conditional rules)
            # that are not already frozen as rows of frozen authority service mutations.
            "lanePortRows": lane_rows,
        },
        "widened": {},
        # A reviewer must write why each open object stays open; no default text.
        "reviewedOpenObjects": {path: "" for path in open_objects(api, frozen_defs)},
        "outside": {
            "declaredMethods": declared,
            "reservedMethods": reserved,
            "declaredDefs": sorted(set(api["$defs"]) - frozen_defs),
            "notInContract": list(NOT_IN_CONTRACT),
        },
    }
    items = frozen_digests(api, table, record)
    record["digests"] = {"aggregate": canonical_digest(items), "items": items}
    if previous is not None:
        earlier = previous["digests"]["items"]
        missing = sorted(set(earlier) - set(items))
        if missing:
            raise ValueError(f"a later record must keep every earlier frozen item: {missing}")
        changed = sorted(name for name in earlier if earlier[name] != items[name])
        same_major = previous["apiVersion"].split(".")[0] == record["apiVersion"].split(".")[0]
        authority = [name for name in changed if name.startswith(MAJOR_ONLY_PREFIXES)]
        if same_major and authority:
            raise ValueError(f"authority rows and table sections change only in a new major: {authority}")
        # A reviewer must write why each changed item only widens; no default text.
        record["widened"] = {name: "" for name in changed}
    return record


def frozen_items(api, table, record):
    """Project the frozen subset of both documents into named items."""
    frozen = record["frozen"]
    variants, reads, mutations = request_variants(api), read_bindings(api), mutation_bindings(api)
    rows = {row["method"]: row for row in table["operations"]}
    items = {"api:$id": api["$id"], "table:$id": table["$id"], "api:operationResults": api["operationResults"]}
    for method in ("handshake", *frozen["mutations"], *frozen["reads"]):
        items[f"request:{method}"] = variants[method]
    for method in frozen["reads"]:
        items[f"readOnly:{method}"] = reads[method]
    for method in frozen["mutations"]:
        items[f"result:{method}"] = mutations[method]
        items[f"row:{method}"] = rows[method]
    for method in frozen.get("lanePortRows", ()):
        items[f"row:{method}"] = rows[method]
    for name in frozen["defs"]:
        items[f"def:{name}"] = api["$defs"][name]
    for section in frozen["tableSections"]:
        items[f"table:{section}"] = table[section]
    if frozen.get("lanePortMethods"):
        port = lane_port(api)
        entries = port_entries(port)
        items["lanePort:$section"] = {key: value for key, value in port.items() if key != "methods"}
        for method in frozen["lanePortMethods"]:
            items[f"lanePort:{method}"] = entries[method]
    return items


def frozen_digests(api, table, record):
    return {
        name: canonical_digest(normalize_versions(value))
        for name, value in sorted(frozen_items(api, table, record).items())
    }


def record_paths(schema_dir=SCHEMA_DIR):
    found = []
    for path in Path(schema_dir).iterdir():
        match = RECORD_NAME.match(path.name)
        if match:
            found.append(((int(match.group(1)), int(match.group(2))), path))
    return [path for _, path in sorted(found)]


def record_path(version, schema_dir=SCHEMA_DIR):
    return Path(schema_dir) / f"authority-api-v{version}-freeze.json"


# Snapshots of frozen versions. A later schema file replaces the earlier one in
# place (same file, same ``$id``), so the monotonicity check compares it with a
# snapshot of every item the earlier record froze, plus the whole earlier
# protected-operation table. Each snapshot item is verified against the item
# digest its record pins, so the snapshot cannot drift from what was frozen.

SNAPSHOT_DIR = ROOT / "tests" / "api_snapshots"


def snapshot_path(version, snapshot_dir=SNAPSHOT_DIR):
    return Path(snapshot_dir) / f"authority-api-v{version}-frozen.json"


def snapshot(api, table, record):
    """The frozen items of ``record`` as ``api`` and ``table`` hold them, and the whole table."""
    return {"apiVersion": record["apiVersion"], "items": frozen_items(api, table, record), "table": table}


def render_snapshot(value):
    """Deterministic text: one item per line, so a reviewer can read a diff of it."""
    lines = ["{", f'"apiVersion": {json.dumps(value["apiVersion"])},', '"items": {']
    names = sorted(value["items"])
    for index, name in enumerate(names):
        comma = "," if index < len(names) - 1 else ""
        lines.append(f"{json.dumps(name)}: {json.dumps(value['items'][name], sort_keys=True, ensure_ascii=True)}{comma}")
    lines += ["},", f'"table": {json.dumps(value["table"], sort_keys=True, ensure_ascii=True)}', "}"]
    return "\n".join(lines) + "\n"


def snapshot_mismatches(value, record):
    """Item names whose snapshot value does not hash to the digest the record pins.

    The snapshot's whole protected-operation table must also match the table
    digest the record carries (or, for a record that predates it, the pinned
    legacy digest), so rewriting the snapshot cannot pass the row checks.
    """
    items, pinned = value["items"], record["digests"]["items"]
    names = set(items) | set(pinned)
    mismatches = sorted(name for name in names if name not in items or name not in pinned
                        or canonical_digest(normalize_versions(items[name])) != pinned[name])
    expected = record_table_digest(record)
    if value.get("apiVersion") != record["apiVersion"]:
        mismatches.append("apiVersion")
    if expected is None or "table" not in value or table_digest(value["table"]) != expected:
        mismatches.append("table")
    return mismatches


# Shape monotonicity. A minor may only widen: every earlier frozen method,
# binding, error code and table rule stays, and every earlier frozen shape
# accepts at least what it accepted (a request shape) and promises at least
# what it promised (a result shape). The check is structural over the JSON
# Schema keywords this contract uses; any other keyword must stay identical.

INPUT, OUTPUT, BOTH = "request", "result", "request and result"
INPUT_ENVELOPES = ("HandshakeRequest", "HandshakeParams")
OUTPUT_ENVELOPES = ("ApiResponse", "ApiErrorResponse", "HandshakeResult", "HandshakeErrorResponse", "HandshakeError")
_MISSING = object()
_LOWER_BOUNDS = ("minLength", "minItems", "minimum", "minProperties")
_UPPER_BOUNDS = ("maxLength", "maxItems", "maximum", "maxProperties")
# Item kinds whose value must stay identical within a major: a binding names
# what a method means, and the protected-operation table is authority.
_IDENTICAL_PREFIXES = ("api:", "readOnly:", "result:", "lanePort:", "row:", "table:")


def polarities(api, mutations, reads, lane_methods=()):
    """Map each ``$defs`` name reached by the given methods to INPUT, OUTPUT or BOTH."""
    variants, read_entries, mutation_entries = request_variants(api), read_bindings(api), mutation_bindings(api)
    inputs, outputs = set(INPUT_ENVELOPES), set(OUTPUT_ENVELOPES)
    for method in ("handshake", *mutations, *reads):
        if method in variants:
            references(variants[method], inputs)
    for method in reads:
        entry = read_entries.get(method, {})
        inputs.update([entry["paramsSchema"]] if "paramsSchema" in entry else [])
        outputs.update([entry["responseSchema"]] if "responseSchema" in entry else [])
    for method in mutations:
        if method in mutation_entries:
            outputs.add(mutation_entries[method]["resultSchema"])
    outputs.update(lifecycle_bindings(api).values())
    if lane_methods:
        port = lane_port(api)
        inputs.update(port_seeds(port, INPUT))
        outputs.update(port_seeds(port, OUTPUT))
    defs = api["$defs"]
    inputs = closure(api, {name for name in inputs if name in defs})
    outputs = closure(api, {name for name in outputs if name in defs})
    return {name: BOTH if name in inputs and name in outputs else INPUT if name in inputs else OUTPUT
            for name in inputs | outputs}


def _accepted_values(schema):
    if "const" in schema:
        return [schema["const"]]
    if "enum" in schema:
        return list(schema["enum"])
    return None


def _types(value):
    return set(value) if type(value) is list else {value}


_GUARANTEE_ANNOTATIONS = ("format", "default", "contentEncoding")


def schema_violations(old, new, path, polarity):
    """Every way ``new`` narrows ``old`` for a shape of the given polarity.

    A request shape (INPUT) narrows when it accepts less: a newly required
    field, a removed property, a closed object, a removed type or value, a
    tighter bound, a new or changed pattern, or items that must now be unique.
    A result shape (OUTPUT) narrows when it promises less: a property removed
    or no longer required, a schema replaced by an unconstrained one, a type
    added (for example made nullable) or removed, ``items`` removed, a bound
    loosened or removed, a pattern removed, uniqueness dropped, or a closed
    object opened. A shape used both ways (BOTH) is held to both sets and so
    keeps its required list exactly. For every polarity: a removed enum or
    ``const`` value, a changed ``$ref`` or pattern, an open object that closes,
    a removed union member, any added ``oneOf`` member (it may overlap an
    existing one), and any change to ``format``, ``default`` or
    ``contentEncoding``. A result may still gain enum values, ``anyOf`` members
    and optional properties: the change rule lists those as widening, and a
    client picks the shape from the method binding. Only ``description``,
    ``title``, ``$comment`` and ``examples`` never matter.
    """
    if old == new:
        return []
    output = polarity in (OUTPUT, BOTH)
    loose_new = new is True or new == {}
    loose_old = old is True or old == {}
    if loose_new:
        return [] if loose_old or not output else [f"{path}: a result schema was replaced by an unconstrained one"]
    if old is False:
        return []
    if loose_old or new is False:
        return [f"{path}: an unconstrained schema became constrained"]
    violations = []
    keys = (set(old) | set(new)) - (_ANNOTATIONS - set(_GUARANTEE_ANNOTATIONS))
    if keys & {"const", "enum"}:
        before, after = _accepted_values(old), _accepted_values(new)
        if after is not None:
            lost = [value for value in (before or [None]) if before is None or not any(_equal(value, item) for item in after)]
            if before is None:
                violations.append(f"{path}: values are now limited to {after!r}")
            elif lost:
                violations.append(f"{path}: values removed: {lost!r}")
        elif before is not None and output:
            violations.append(f"{path}: a result value list was removed")
    for key in sorted(keys - {"const", "enum"}):
        before, after = old.get(key, _MISSING), new.get(key, _MISSING)
        if before == after:
            continue
        where = f"{path}.{key}"
        shown_before, shown_after = (None if before is _MISSING else before), (None if after is _MISSING else after)
        if key in _GUARANTEE_ANNOTATIONS:
            violations.append(f"{where}: changed from {shown_before!r} to {shown_after!r}")
        elif key == "$ref":
            violations.append(f"{where}: reference changed from {shown_before!r} to {shown_after!r}")
        elif key == "type":
            was = None if before is _MISSING else _types(before)
            now = None if after is _MISSING else _types(after)
            if polarity in (INPUT, BOTH) and now is not None and (was is None or was - now):
                violations.append(f"{where}: types narrowed from {shown_before!r} to {shown_after!r}")
            if output and (now is None or (was is not None and now - was)):
                violations.append(f"{where}: result types widened or removed from {shown_before!r} to {shown_after!r}")
        elif key in _LOWER_BOUNDS + _UPPER_BOUNDS:
            lower = key in _LOWER_BOUNDS
            tighter = after is not _MISSING and (before is _MISSING or (after > before if lower else after < before))
            looser = before is not _MISSING and (after is _MISSING or (after < before if lower else after > before))
            if polarity in (INPUT, BOTH) and tighter:
                violations.append(f"{where}: {'lower' if lower else 'upper'} bound tightened from {shown_before!r} to {shown_after!r}")
            if output and looser:
                violations.append(f"{where}: result {'lower' if lower else 'upper'} bound loosened from {shown_before!r} to {shown_after!r}")
        elif key == "pattern":
            if after is not _MISSING or output:
                violations.append(f"{where}: pattern changed from {shown_before!r} to {shown_after!r}")
        elif key == "uniqueItems":
            if polarity in (INPUT, BOTH) and after is True:
                violations.append(f"{where}: items must now be unique")
            if output and before is True:
                violations.append(f"{where}: result items are no longer unique")
        elif key == "required":
            was = set([] if before is _MISSING else before)
            now = set([] if after is _MISSING else after)
            if polarity in (INPUT, BOTH) and now - was:
                violations.append(f"{where}: request fields made required: {sorted(now - was)}")
            if output and was - now:
                violations.append(f"{where}: result fields no longer guaranteed: {sorted(was - now)}")
        elif key == "properties":
            was = {} if before is _MISSING else before
            now = {} if after is _MISSING else after
            for name in sorted(was):
                if name not in now:
                    violations.append(f"{where}: property {name!r} removed")
                else:
                    violations += schema_violations(was[name], now[name], f"{where}.{name}", polarity)
        elif key == "additionalProperties":
            was = True if before is _MISSING else before
            now = True if after is _MISSING else after
            if now is False and was is not False:
                violations.append(f"{where}: an open object was closed")
            elif was is False:
                if output:
                    violations.append(f"{where}: a closed result object was opened")
            else:
                violations += schema_violations(was, now, where, polarity)
        elif key in ("items", "propertyNames"):
            violations += schema_violations(True if before is _MISSING else before, True if after is _MISSING else after,
                                            where, polarity)
        elif key in ("oneOf", "anyOf"):
            if before is _MISSING or after is _MISSING or len(after) < len(before):
                violations.append(f"{where}: union members removed, or a union added or removed")
            else:
                for index, member in enumerate(before):
                    violations += schema_violations(member, after[index], f"{where}[{index}]", polarity)
                if key == "oneOf" and len(after) > len(before):
                    violations.append(f"{where}: oneOf members added; a new member may overlap an existing one (use anyOf)")
        elif key == "allOf":
            if after is not _MISSING:
                if before is _MISSING or len(after) != len(before):
                    violations.append(f"{where}: conjunction members changed")
                else:
                    for index, member in enumerate(before):
                        violations += schema_violations(member, after[index], f"{where}[{index}]", polarity)
            elif output:
                violations.append(f"{where}: result conjunction removed")
        else:
            violations.append(f"{where}: {key} changed; only the widening keywords may change in a minor")
    return violations


def _item_values(api, table, record):
    """The values ``api`` and ``table`` now hold for every item ``record`` froze (missing items omitted)."""
    values = {}
    variants, reads, mutations = request_variants(api), read_bindings(api), mutation_bindings(api)
    rows = {row["method"]: row for row in table["operations"]}
    port = lane_port(api)
    for name in record["digests"]["items"]:
        kind, _, key = name.partition(":")
        source = {
            "api": {"$id": api.get("$id"), "operationResults": api.get("operationResults")},
            "request": variants, "readOnly": reads, "result": mutations, "row": rows,
            "def": api["$defs"],
            "lanePort": {**port_entries(port), "$section": {key: value for key, value in port.items() if key != "methods"}} if port else {},
            "table": {**{section: table[section] for section in table if section != "operations"}, "$id": table.get("$id")},
        }.get(kind, {})
        if key in source and source[key] is not None:
            values[name] = source[key]
    return values


def widening_violations(previous, earlier, api, table, supported_methods, error_catalog, lane_methods=()):
    """Every way the current contract narrows the ``previous`` record's frozen surface; empty when it only widens.

    ``earlier`` is the verified snapshot of ``previous``. Checked: no frozen
    method, binding, error code or remediation removed; no protected-operation
    row or table section changed or removed, and a new row only for a method
    the earlier table did not have; every frozen shape only widens for its
    polarity; and the version moves forward within the major.
    """
    violations = []
    version = schema_api_version(api)
    if version.split(".")[0] != previous["apiVersion"].split(".")[0] or version_key(version) <= version_key(previous["apiVersion"]):
        violations.append(f"apiVersion {version} is not a later minor of {previous['apiVersion']}")
    frozen = previous["frozen"]
    variants, reads, mutations = request_variants(api), read_bindings(api), mutation_bindings(api)
    supported = set(supported_methods)
    for method in frozen["mutations"] + frozen["reads"]:
        if method not in variants:
            violations.append(f"method {method}: request removed")
        if method not in supported:
            violations.append(f"method {method}: no longer advertised in supportedMethods")
    violations += [f"method {method}: read binding removed" for method in frozen["reads"] if method not in reads]
    violations += [f"method {method}: mutation result binding removed" for method in frozen["mutations"] if method not in mutations]
    previous_ports = set(frozen.get("lanePortMethods", ()))
    violations += [f"lane port method {method}: removed" for method in sorted(previous_ports - set(lane_methods))]
    for code, action in frozen["errorCatalog"].items():
        if code not in error_catalog:
            violations.append(f"error code {code}: removed")
        elif error_catalog[code] != action:
            violations.append(f"error code {code}: remediation changed from {action!r} to {error_catalog[code]!r}")
    # The protected-operation table: authority changes only in a new major.
    before_table = earlier["table"]
    before_rows = {row["method"]: row for row in before_table["operations"]}
    after_rows = {row["method"]: row for row in table["operations"]}
    for method, row in before_rows.items():
        if method not in after_rows:
            violations.append(f"row {method}: removed")
        elif after_rows[method] != row:
            violations.append(f"row {method}: changed; authority rows change only in a new major")
    for section in sorted((set(before_table) | set(table)) - {"operations"}):
        if before_table.get(section, _MISSING) != table.get(section, _MISSING):
            violations.append(f"table {section}: changed, added or removed; table sections change only in a new major")
    # A minor may add a row only for a method it newly declares: never for a
    # method the earlier record froze, declared or reserved.
    known = (set(frozen["mutations"]) | set(frozen["reads"]) | previous_ports | {"handshake"}
             | set(previous.get("outside", {}).get("declaredMethods", ())) | set(previous.get("outside", {}).get("reservedMethods", ())))
    declared_now = set(variants) | set(port_entries(lane_port(api)) if lane_port(api) else ())
    for method in sorted(set(after_rows) - set(before_rows)):
        if method in known:
            violations.append(f"row {method}: added for a method the earlier record already froze or declared")
        elif method not in declared_now:
            violations.append(f"row {method}: added for a method the schema does not declare")
    # Frozen items.
    now = _item_values(api, table, previous)
    shapes = polarities(api, frozen["mutations"], frozen["reads"], lane_methods if previous_ports else ())
    for name, before in sorted(earlier["items"].items()):
        if name not in now:
            violations.append(f"{name}: removed")
            continue
        after = now[name]
        old, new = normalize_versions(before), normalize_versions(after)
        if name.startswith(_IDENTICAL_PREFIXES):
            if old != new:
                violations.append(f"{name}: changed; a binding, row or table rule is identical within a major")
        elif name.startswith("request:"):
            violations += schema_violations(old, new, name, INPUT)
        elif name.startswith("def:"):
            violations += schema_violations(old, new, name, shapes.get(name[len("def:"):], BOTH))
        elif old != new:
            violations.append(f"{name}: changed")
    return violations


def open_objects(api, names):
    """Paths of every object schema inside the named ``$defs`` that accepts properties it does not list.

    An open object (``additionalProperties`` absent or true) is owner detail
    outside the contract; the monotonicity check forbids closing one in a
    minor, and each must be reviewed. A typed map (``additionalProperties``
    is a schema) is not open.
    """
    found = []

    def walk(schema, path):
        if type(schema) is not dict:
            return
        kinds = _types(schema.get("type", []))
        if ("object" in kinds or "properties" in schema) and schema.get("additionalProperties", True) is True:
            found.append(path)
        for key, value in schema.items():
            if key == "properties":
                for name, member in value.items():
                    walk(member, f"{path}.{name}")
            elif key == "items":
                walk(value, f"{path}[]")
            elif key in ("additionalProperties", "propertyNames", "not"):
                walk(value, f"{path}.{key}")
            elif key in ("oneOf", "anyOf", "allOf"):
                for index, member in enumerate(value):
                    walk(member, f"{path}.{key}[{index}]")

    for name in sorted(names):
        walk(api["$defs"][name], name)
    return found


# A deliberately small JSON Schema 2020-12 validator for the keywords this
# contract uses. Any other assertion keyword fails loudly instead of passing.

_ANNOTATIONS = {"description", "title", "default", "format", "contentEncoding", "$comment", "examples"}
_TYPES = {
    "object": lambda v: type(v) is dict,
    "array": lambda v: type(v) is list,
    "string": lambda v: type(v) is str,
    "integer": lambda v: type(v) is int or (type(v) is float and v.is_integer()),
    "number": lambda v: type(v) in (int, float),
    "boolean": lambda v: type(v) is bool,
    "null": lambda v: v is None,
}


def _equal(left, right):
    return type(left) is type(right) and left == right or (
        type(left) in (int, float) and type(right) in (int, float) and type(left) is not bool
        and type(right) is not bool and left == right
    )


def validate(schema, instance, defs, path="$"):
    """Return a list of violations of ``schema`` by ``instance``."""
    if schema is True:
        return []
    if schema is False:
        return [f"{path}: no value is allowed"]
    errors = []
    for key, value in schema.items():
        if key in _ANNOTATIONS:
            continue
        if key == "$ref":
            errors += validate(defs[value[len("#/$defs/"):]], instance, defs, path)
        elif key == "type":
            names = value if type(value) is list else [value]
            if not any(_TYPES[name](instance) for name in names):
                errors.append(f"{path}: expected type {value}")
        elif key == "const":
            if not _equal(instance, value):
                errors.append(f"{path}: expected {value!r}")
        elif key == "enum":
            if not any(_equal(instance, item) for item in value):
                errors.append(f"{path}: {instance!r} is not one of {value!r}")
        elif key in ("minLength", "maxLength", "pattern"):
            if type(instance) is str:
                if key == "minLength" and len(instance) < value:
                    errors.append(f"{path}: shorter than {value}")
                if key == "maxLength" and len(instance) > value:
                    errors.append(f"{path}: longer than {value}")
                if key == "pattern" and re.search(value, instance) is None:
                    errors.append(f"{path}: does not match {value!r}")
        elif key in ("minimum", "maximum"):
            if type(instance) in (int, float) and type(instance) is not bool:
                if key == "minimum" and instance < value or key == "maximum" and instance > value:
                    errors.append(f"{path}: {instance!r} is out of range")
        elif key in ("required", "properties", "additionalProperties", "maxProperties", "minProperties",
                     "propertyNames"):
            if type(instance) is dict:
                errors += _object_keyword(schema, key, value, instance, defs, path)
        elif key in ("items", "maxItems", "minItems", "uniqueItems"):
            if type(instance) is list:
                if key == "items":
                    for index, item in enumerate(instance):
                        errors += validate(value, item, defs, f"{path}[{index}]")
                elif key == "maxItems" and len(instance) > value or key == "minItems" and len(instance) < value:
                    errors.append(f"{path}: item count out of range")
                elif key == "uniqueItems" and value:
                    canon = [json.dumps(item, sort_keys=True) for item in instance]
                    if len(set(canon)) != len(canon):
                        errors.append(f"{path}: items are not unique")
        elif key == "oneOf":
            passing = sum(not validate(member, instance, defs, path) for member in value)
            if passing != 1:
                errors.append(f"{path}: matches {passing} oneOf members, expected exactly 1")
        elif key == "anyOf":
            if all(validate(member, instance, defs, path) for member in value):
                errors.append(f"{path}: matches no anyOf member")
        elif key == "allOf":
            for member in value:
                errors += validate(member, instance, defs, path)
        elif key == "not":
            if not validate(value, instance, defs, path):
                errors.append(f"{path}: matches a forbidden schema")
        elif key == "if":
            branch = "then" if not validate(value, instance, defs, path) else "else"
            if branch in schema:
                errors += validate(schema[branch], instance, defs, path)
        elif key in ("then", "else"):
            continue
        else:
            raise ValueError(f"{path}: unsupported schema keyword {key!r}")
    return errors


def _object_keyword(schema, key, value, instance, defs, path):
    errors = []
    if key == "required":
        errors += [f"{path}: missing {name!r}" for name in value if name not in instance]
    elif key == "properties":
        for name, member in value.items():
            if name in instance:
                errors += validate(member, instance[name], defs, f"{path}.{name}")
    elif key == "additionalProperties":
        known = set(schema.get("properties", {}))
        for name, item in instance.items():
            if name not in known:
                errors += validate(value, item, defs, f"{path}.{name}") if value is not False else [
                    f"{path}: unexpected property {name!r}"
                ]
    elif key == "maxProperties":
        if len(instance) > value:
            errors.append(f"{path}: more than {value} properties")
    elif key == "minProperties":
        if len(instance) < value:
            errors.append(f"{path}: fewer than {value} properties")
    elif key == "propertyNames":
        for name in instance:
            errors += validate(value, name, defs, f"{path}.<{name}>")
    return errors


DIFF_DIR = ROOT / "docs"


def diff_path(version, diff_dir=DIFF_DIR):
    return Path(diff_dir) / f"authority-api-{version}-diff.md"


def _changes(old, new, path, out):
    """Collect ``path: old -> new`` lines for every leaf that differs between two JSON values."""
    if isinstance(old, dict) and isinstance(new, dict):
        for key in sorted(set(old) | set(new)):
            if key not in new:
                out.append(f"`{path}/{key}` removed")
            elif key not in old:
                out.append(f"`{path}/{key}` added: `{json.dumps(new[key], sort_keys=True)}`")
            else:
                _changes(old[key], new[key], f"{path}/{key}", out)
    elif old != new:
        out.append(f"`{path}`: `{json.dumps(old, sort_keys=True)}` -> `{json.dumps(new, sort_keys=True)}`")
    return out


def render_schema_diff(previous, earlier, record, later):
    """A human-readable diff between two freeze records and their verified snapshots, as Markdown.

    ``earlier`` and ``later`` are the snapshots of ``previous`` and ``record``.
    Items are compared with every ``apiVersion`` property schema replaced by the
    digest marker; the version widening itself is reported once.
    """
    old_items, new_items = earlier["items"], later["items"]
    old_version, new_version = previous["apiVersion"], record["apiVersion"]
    added = sorted(set(new_items) - set(old_items))
    removed = sorted(set(old_items) - set(new_items))
    changed = sorted(name for name in set(old_items) & set(new_items)
                     if normalize_versions(old_items[name]) != normalize_versions(new_items[name]))
    versions = sum(1 for schema in _version_schemas(later["items"], []) if schema != {"const": old_version})
    lines = [
        f"# Authority API {old_version} to {new_version}: schema diff",
        "",
        f"Generated by `tests/api_freeze_record.py` from the verified snapshots `tests/api_snapshots/authority-api-v{old_version}-frozen.json` "
        f"and `tests/api_snapshots/authority-api-v{new_version}-frozen.json`; `tests/test_api_freeze.py` checks that this file is exactly "
        "that output. The freeze records are the authority; this page is for review.",
        "",
        "## Summary",
        "",
        f"- Frozen items: {len(old_items)} in {old_version}, {len(new_items)} in {new_version}: {len(added)} added, "
        f"{len(changed)} widened, {len(removed)} removed.",
        f"- Frozen `$defs` shapes: {len(previous['frozen']['defs'])} in {old_version}, {len(record['frozen']['defs'])} in {new_version}.",
        f"- Authority service methods: {len(previous['frozen']['mutations'])} mutations and {len(previous['frozen']['reads'])} reads in "
        f"{old_version}, {len(record['frozen']['mutations'])} mutations and {len(record['frozen']['reads'])} reads in {new_version}.",
        f"- Lane port methods: {len(previous['frozen'].get('lanePortMethods', []))} in {old_version}, "
        f"{len(record['frozen'].get('lanePortMethods', []))} in {new_version}.",
        f"- Error codes: {len(previous['frozen']['errorCatalog'])} in {old_version}, {len(record['frozen']['errorCatalog'])} in {new_version}.",
        f"- Protected-operation rows and table sections: "
        f"{'unchanged' if all(old_items[name] == new_items.get(name) for name in old_items if name.startswith(MAJOR_ONLY_PREFIXES)) else 'CHANGED'}"
        f"; whole table {'unchanged' if earlier['table'] == later['table'] else 'CHANGED'}.",
        f"- `apiVersion`: {versions} frozen `apiVersion` property schemas accept {new_version} (the digest rule normalizes them).",
        "",
    ]
    port = new_items.get("lanePort:$section")
    if port is not None and "lanePort:$section" in added:
        lines += ["## Lane port methods added", "",
                  "| Method | Kind | Arguments | Result | Rule | Authority | Presentation |",
                  "| --- | --- | --- | --- | --- | --- | --- |"]
        for name in added:
            if name.startswith("lanePort:") and name != "lanePort:$section":
                entry = new_items[name]
                extra = ""
                for key, condition in sorted(entry.get("conditionalAuthorities", {}).items()):
                    extra = f" ({key} {condition['equals']}: `{condition['rule']}`, {condition['authority']})"
                lines.append(f"| `{entry['method']}` | {entry['kind']} | `{entry['paramsSchema']}` | `{entry['resultSchema']}` | "
                             f"{'-' if entry['rule'] is None else '`' + entry['rule'] + '`'}{extra} | {entry['authority']} | {entry['presentation']} |")
        lines += ["", "Section bindings: " + ", ".join(f"{key} `{value}`" for key, value in sorted(port.items())
                                                       if isinstance(value, str) and key not in ("description", "since"))
                  + f"; handshake params `{port['handshake']['paramsSchema']}`, result `{port['handshake']['resultSchema']}`.", ""]
    for title, prefix in (("Shapes added", "def:"), ("Requests added", "request:"), ("Read bindings added", "readOnly:"),
                          ("Mutation bindings added", "result:"), ("Protected-operation rows newly frozen (each unchanged in the table)", "row:"), ("Table sections added", "table:")):
        names = [name[len(prefix):] for name in added if name.startswith(prefix)]
        if names:
            lines += [f"## {title}", "", ", ".join(f"`{name}`" for name in names) + ".", ""]
    lines += ["## Widened items", ""]
    if not changed:
        lines += ["None.", ""]
    for name in changed:
        lines += [f"### `{name}`", "", f"Justification: {record['widened'].get(name, '(none recorded)')}", ""]
        lines += [f"- {line}" for line in _changes(normalize_versions(old_items[name]), normalize_versions(new_items[name]), "", [])]
        lines.append("")
    lines += ["## Removed items", "", ("None." if not removed else ", ".join(f"`{name}`" for name in removed)), ""]
    reviewed = record.get("reviewedOpenObjects", {})
    if reviewed:
        lines += ["## Reviewed open objects", "",
                  "Objects in the frozen shapes that accept undeclared keys, each with the reviewer's reason. An open object may not "
                  "close in a minor version.", "", "| Object | Reason |", "| --- | --- |"]
        lines += [f"| `{name}` | {reason} |" for name, reason in sorted(reviewed.items())]
        lines.append("")
    return "\n".join(lines)


def main(argv=None):
    """Write the freeze record for the schema's current version and its snapshot; never replace one.

    A later record is written only when the contract passes the monotonicity
    check against the previous record's verified snapshot.
    """
    from starlings import errors, service_lanes
    from starlings.service import AuthorityService

    api = load_json(SCHEMA_DIR / API_SCHEMA)
    table = load_json(SCHEMA_DIR / AUTHORITY_TABLE)
    version = schema_api_version(api)
    target = record_path(version)
    if target.exists():
        print(f"{target.name} already exists; a frozen record is never regenerated", file=sys.stderr)
        return 1
    catalog = {code: action for code, (_, action) in errors.CATALOG.items()}
    earlier = [path for path in record_paths() if version_key(load_json(path)["apiVersion"]) < version_key(version)]
    previous = load_json(earlier[-1]) if earlier else None
    supported, lanes = AuthorityService.supported_methods.fget(None), sorted(service_lanes.METHODS)
    if previous is not None:
        prior = load_json(snapshot_path(previous["apiVersion"]))
        problems = snapshot_mismatches(prior, previous) or widening_violations(previous, prior, api, table, supported, catalog, lanes)
        if problems:
            print("the contract does not only widen the previous freeze:\n" + "\n".join(problems), file=sys.stderr)
            return 1
    record = build_record(api, table, supported, catalog, previous, lanes)
    target.write_text(json.dumps(record, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    current = snapshot(api, table, record)
    snapshot_path(version).write_text(render_snapshot(current), encoding="utf-8")
    if previous is not None:
        diff_path(version).write_text(render_schema_diff(previous, prior, record, current), encoding="utf-8")
    print(f"{target.name} {file_digest(target)} aggregate {record['digests']['aggregate']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
