"""API contract v1 freeze record for the MS1 surface (MS1-33).

The record ``src/starlings/schemas/authority-api-v<apiVersion>-freeze.json``
lists the frozen methods, ``$defs``, error catalog and protected-operation
table rows, and pins a SHA-256 digest of each frozen item. A frozen item may
change only together with a new ``apiVersion`` and a new freeze record. These
are structural checks over the shipped JSON documents, not a JSON Schema
validator.
"""

import hashlib
import importlib.resources
import json
from pathlib import Path
import re
import unittest

from starlings import errors
from starlings.service import AuthorityService


ROOT = Path(__file__).resolve().parents[1]
SCHEMA_DIR = ROOT / "src" / "starlings" / "schemas"
DOCS = ROOT / "docs"
RECORD_NAME = re.compile(r"^authority-api-v(\d+)\.(\d+)-freeze\.json$")

# Envelope and handshake shapes that every frozen method relies on.
ENVELOPE_DEFS = (
    "ApiErrorResponse", "ApiResponse", "HandshakeError", "HandshakeErrorResponse",
    "HandshakeRequest", "HandshakeResult",
)


def load_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def canonical_digest(value):
    """SHA-256 over sorted-key, compact, ASCII-escaped JSON (the contract canonical form)."""
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    return "sha256:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()


def references(value, found=None):
    """Return the local ``$defs`` names referenced anywhere inside ``value``."""
    found = set() if found is None else found
    if isinstance(value, dict):
        for key, item in value.items():
            if key == "$ref":
                if not item.startswith("#/$defs/"):
                    raise AssertionError(f"unexpected non-local reference {item!r}")
                found.add(item[len("#/$defs/"):])
            else:
                references(item, found)
    elif isinstance(value, list):
        for item in value:
            references(item, found)
    return found


def request_variants(api):
    return {variant["properties"]["method"]["const"]: variant for variant in api["oneOf"]}


def read_only_entries(api):
    return {entry["method"]: entry for entry in api["readOnlyMethods"]}


def frozen_items(api, table, record):
    """Project the frozen subset of both documents into named items."""
    frozen = record["frozen"]
    variants = request_variants(api)
    reads = read_only_entries(api)
    rows = {row["method"]: row for row in table["operations"]}
    items = {"api:$id": api["$id"], "table:$id": table["$id"]}
    for method in ("handshake", *frozen["mutations"], *frozen["reads"]):
        items[f"request:{method}"] = variants[method]
    for method in frozen["reads"]:
        items[f"readOnly:{method}"] = reads[method]
    for name in frozen["defs"]:
        items[f"def:{name}"] = api["$defs"][name]
    for method in frozen["mutations"]:
        items[f"row:{method}"] = rows[method]
    for section in frozen["tableSections"]:
        items[f"table:{section}"] = table[section]
    return items


def frozen_digests(api, table, record):
    return {name: canonical_digest(value) for name, value in sorted(frozen_items(api, table, record).items())}


def freeze_records():
    records = []
    for path in SCHEMA_DIR.iterdir():
        match = RECORD_NAME.match(path.name)
        if match:
            records.append(((int(match.group(1)), int(match.group(2))), path))
    return sorted(records)


class ApiFreezeRecordTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = load_json(SCHEMA_DIR / "authority-api-v1.json")
        cls.table = load_json(SCHEMA_DIR / "protected-operations-v1.json")
        cls.variants = request_variants(cls.api)
        cls.reads = read_only_entries(cls.api)
        cls.api_version = cls.variants["policy.trust"]["properties"]["apiVersion"]["const"]
        cls.record_path = SCHEMA_DIR / f"authority-api-v{cls.api_version}-freeze.json"
        cls.record = load_json(cls.record_path)
        cls.frozen = cls.record["frozen"]

    def test_current_api_version_has_a_freeze_record_with_matching_identity(self):
        self.assertTrue(self.record_path.is_file(), "a new apiVersion needs its own freeze record")
        self.assertEqual(self.record["recordSchema"], 1)
        self.assertEqual(self.record["apiVersion"], self.api_version)
        self.assertEqual(self.record["apiVersion"], errors.API_VERSION)
        self.assertEqual(self.record["schemaId"], errors.SCHEMA_ID)
        self.assertEqual(self.record["apiSchema"], "authority-api-v1.json")
        self.assertEqual(self.record["authorityTable"], "protected-operations-v1.json")
        self.assertEqual(self.record["authorityTableSchemaVersion"], self.table["schemaVersion"])
        for method, variant in self.variants.items():
            if method == "handshake":
                continue
            with self.subTest(method=method):
                self.assertEqual(variant["properties"]["apiVersion"]["const"], self.api_version)
                self.assertEqual(variant["properties"]["schemaId"]["const"], errors.SCHEMA_ID)

    def test_frozen_methods_are_exactly_the_advertised_cooperative_methods(self):
        mutations, reads = set(self.frozen["mutations"]), set(self.frozen["reads"])
        self.assertEqual(self.frozen["mutations"], sorted(mutations))
        self.assertEqual(self.frozen["reads"], sorted(reads))
        self.assertFalse(mutations & reads)
        supported = set(AuthorityService.supported_methods.fget(None))
        self.assertEqual(mutations | reads, supported, "advertising a method requires the next minor's freeze record")
        self.assertEqual(reads, supported & set(self.reads))
        rows = {row["method"] for row in self.table["operations"]}
        self.assertLessEqual(mutations, rows)
        self.assertLessEqual(mutations | reads, set(self.variants))

    def test_declared_and_reserved_methods_are_outside_the_frozen_surface(self):
        outside = self.record["outside"]
        frozen = set(self.frozen["mutations"]) | set(self.frozen["reads"]) | {"handshake"}
        declared = set(outside["declaredMethods"])
        reserved = set(outside["reservedMethods"])
        self.assertEqual(outside["declaredMethods"], sorted(declared))
        self.assertEqual(declared | reserved, set(self.variants) - frozen)
        self.assertFalse(declared & reserved)
        rows = {row["method"]: row for row in self.table["operations"]}
        marked = {method for method, row in rows.items() if "reserved for" in row.get("availability", "")}
        self.assertEqual(reserved, marked)
        self.assertIn("principal.session.mint", declared)

    def test_frozen_defs_are_closed_under_reference_and_partition_the_schema(self):
        frozen = set(self.frozen["defs"])
        self.assertEqual(self.frozen["defs"], sorted(frozen))
        self.assertLessEqual(set(ENVELOPE_DEFS), frozen)
        seeds = set()
        for method in ("handshake", *self.frozen["mutations"], *self.frozen["reads"]):
            references(self.variants[method], seeds)
        for method in self.frozen["reads"]:
            entry = self.reads[method]
            seeds.update(entry[key] for key in ("paramsSchema", "responseSchema") if key in entry)
        self.assertLessEqual(seeds, frozen)
        for name in frozen:
            with self.subTest(defn=name):
                self.assertLessEqual(references(self.api["$defs"][name]), frozen)
        declared = set(self.record["outside"]["declaredDefs"])
        self.assertEqual(self.record["outside"]["declaredDefs"], sorted(declared))
        self.assertFalse(frozen & declared)
        self.assertEqual(frozen | declared, set(self.api["$defs"]))

    def test_frozen_error_catalog_matches_the_schema_and_the_service(self):
        catalog = self.frozen["errorCatalog"]
        self.assertEqual(set(catalog), set(self.api["$defs"]["ApiError"]["properties"]["code"]["enum"]))
        self.assertEqual(catalog, {code: action for code, (_, action) in errors.CATALOG.items()})

    def test_frozen_table_sections_cover_every_non_row_rule(self):
        sections = set(self.frozen["tableSections"])
        identity = {"$schema", "$id", "title", "schemaVersion", "status", "operations"}
        self.assertEqual(sections, set(self.table) - identity)

    def test_frozen_items_match_their_pinned_digests(self):
        expected = self.record["digests"]["items"]
        actual = frozen_digests(self.api, self.table, self.record)
        changed = sorted(name for name in set(expected) | set(actual) if expected.get(name) != actual.get(name))
        self.assertEqual(changed, [], "frozen v1 items changed without a new apiVersion and freeze record")
        self.assertEqual(self.record["digests"]["aggregate"], canonical_digest(expected))

    def test_digest_detects_a_changed_frozen_shape(self):
        api = json.loads(json.dumps(self.api))
        api["$defs"]["ApiError"]["properties"]["code"]["enum"].append("new_code")
        changed = frozen_digests(api, self.table, self.record)
        self.assertNotEqual(changed["def:ApiError"], self.record["digests"]["items"]["def:ApiError"])
        table = json.loads(json.dumps(self.table))
        next(row for row in table["operations"] if row["method"] == "promotion.promote")["authority"] = "worker"
        self.assertNotEqual(frozen_digests(self.api, table, self.record)["row:promotion.promote"],
                            self.record["digests"]["items"]["row:promotion.promote"])

    def test_a_declared_only_change_does_not_touch_the_frozen_digests(self):
        api = json.loads(json.dumps(self.api))
        api["$defs"]["principalMint"]["description"] = "changed before its first advertisement"
        self.assertEqual(frozen_digests(api, self.table, self.record), self.record["digests"]["items"])

    def test_later_freeze_records_only_add_to_earlier_ones(self):
        records = [load_json(path) for _, path in freeze_records()]
        self.assertTrue(records)
        self.assertEqual(records[-1]["apiVersion"], self.api_version)
        for earlier, later in zip(records, records[1:]):
            for key in ("mutations", "reads", "defs", "tableSections"):
                self.assertLessEqual(set(earlier["frozen"][key]), set(later["frozen"][key]), key)
            self.assertLessEqual(earlier["frozen"]["errorCatalog"].items(), later["frozen"]["errorCatalog"].items())

    def test_record_ships_as_a_package_resource(self):
        packaged = importlib.resources.files("starlings").joinpath("schemas", self.record_path.name)
        self.assertEqual(json.loads(packaged.read_text(encoding="utf-8")), self.record)

    def test_docs_state_the_freeze_boundary(self):
        text = " ".join((DOCS / "authority-api.md").read_text(encoding="utf-8").split())
        self.assertIn("## API v1 freeze (MS1 surface)", text)
        self.assertIn(f"`{self.record_path.name}`", text)
        for phrase in ("runner socket", "toolchain custody", "check-execution", "reserved", "new major"):
            self.assertIn(phrase, text)
        self.assertNotIn("API v1 is not frozen", text)
        versioning = " ".join((DOCS / "versioning.md").read_text(encoding="utf-8").split())
        self.assertIn(f"`{self.record_path.name}`", versioning)


if __name__ == "__main__":
    unittest.main()
