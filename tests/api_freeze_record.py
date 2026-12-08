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
RECORD_SCHEMA = 1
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
    """Return the one API version every ``apiVersion`` property accepts, at its highest minor.

    Each ``apiVersion`` property is a ``const`` or an ``enum`` of ``major.minor``
    strings. All of them must accept the same versions; the current version is
    the highest one.
    """
    accepted = set()
    for schema in _version_schemas(api, []):
        values = {schema["const"]} if "const" in schema else set(schema["enum"])
        if any(type(value) is not str or not re.fullmatch(r"\d+\.\d+", value) for value in values):
            raise ValueError(f"malformed apiVersion schema {schema!r}")
        if accepted and values != accepted:
            raise ValueError("apiVersion properties disagree")
        accepted = values
    if not accepted:
        raise ValueError("schema declares no apiVersion")
    return max(accepted, key=version_key)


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


def frozen_seeds(api, mutations, reads):
    variants, read_entries, mutation_entries = request_variants(api), read_bindings(api), mutation_bindings(api)
    seeds = set(ENVELOPE_DEFS)
    for method in ("handshake", *mutations, *reads):
        references(variants[method], seeds)
    for method in reads:
        entry = read_entries[method]
        seeds.update(entry[key] for key in ("paramsSchema", "responseSchema") if key in entry)
    for method in mutations:
        seeds.add(mutation_entries[method]["resultSchema"])
    seeds.update(lifecycle_bindings(api).values())
    return seeds


def build_record(api, table, supported_methods, error_catalog, previous=None):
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
    frozen_defs = closure(api, frozen_seeds(api, mutations, reads))
    record = {
        "recordSchema": RECORD_SCHEMA,
        "title": "Starlings authority API freeze record (MS1 surface)",
        "apiVersion": schema_api_version(api),
        "schemaId": variants["policy.trust"]["properties"]["schemaId"]["const"],
        "apiSchema": API_SCHEMA,
        "authorityTable": AUTHORITY_TABLE,
        "authorityTableSchemaVersion": table["schemaVersion"],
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
        },
        "widened": {},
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
    for name in frozen["defs"]:
        items[f"def:{name}"] = api["$defs"][name]
    for section in frozen["tableSections"]:
        items[f"table:{section}"] = table[section]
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


def main(argv=None):
    """Write the freeze record for the schema's current version; never replace one."""
    from starlings import errors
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
    record = build_record(api, table, AuthorityService.supported_methods.fget(None), catalog, previous)
    target.write_text(json.dumps(record, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    print(f"{target.name} {file_digest(target)} aggregate {record['digests']['aggregate']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
