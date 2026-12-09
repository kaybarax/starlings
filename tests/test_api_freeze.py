"""API contract v1 freeze record for the MS1 surface (MS1-33).

A freeze record ``src/starlings/schemas/authority-api-v<major>.<minor>-freeze.json``
lists the frozen methods, their result bindings, ``$defs``, error catalog and
protected-operation table rows, and pins a SHA-256 digest of each frozen item.
``PINNED_RECORDS`` below pins the SHA-256 of every record file; it is
append-only. ``tests/api_freeze_record.py`` derives and writes records and
holds a small JSON Schema validator for the keywords this contract uses.
"""

import importlib.resources
import json
import re
from pathlib import Path
import unittest

import api_freeze_record as freeze
from fixtures import Fixture, Mirror, policy_text
from unittest.mock import patch

import test_cli_lanes
import test_verifier as tv
from starlings import (
    audit, batches, errors, managed_lanes, promotion, release, release_windows, runner, service_lanes, signer, upstream,
    verifier,
)
from test_promotion import gated_policy
from starlings.policy import parse, render
from starlings.service import AuthorityContext, AuthorityService, ModeConfiguration, Request


DOCS = Path(__file__).resolve().parents[1] / "docs"

# Append-only: one entry per freeze record ever published. Never edit or
# remove an entry; a new API version adds a new record file and a new entry.
PINNED_RECORDS = {
    "1.0": "sha256:5c3fd9af905dde33c825b14f8e67193b2432f95bbacc59664e03f6830716a1d3",
    "1.1": "sha256:5e07507d1372252de3e0f3c354827da7787f2315513473072e209d87ef127148",
}


class ApiFreezeRecordTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = freeze.load_json(freeze.SCHEMA_DIR / freeze.API_SCHEMA)
        cls.table = freeze.load_json(freeze.SCHEMA_DIR / freeze.AUTHORITY_TABLE)
        cls.variants = freeze.request_variants(cls.api)
        cls.reads = freeze.read_bindings(cls.api)
        cls.mutations = freeze.mutation_bindings(cls.api)
        cls.api_version = freeze.schema_api_version(cls.api)
        cls.record_path = freeze.record_path(cls.api_version)
        cls.record = freeze.load_json(cls.record_path)
        cls.frozen = cls.record["frozen"]
        cls.supported = set(AuthorityService.supported_methods.fget(None))
        cls.catalog = {code: action for code, (_, action) in errors.CATALOG.items()}
        cls.lanes = sorted(service_lanes.METHODS)

    # Identity and the append-only pin (B3).

    def test_every_record_on_disk_matches_its_append_only_pin(self):
        on_disk = {freeze.load_json(path)["apiVersion"]: path for path in freeze.record_paths()}
        self.assertEqual(set(on_disk), set(PINNED_RECORDS), "every record needs a pin and every pin a record")
        self.assertIn("1.0", PINNED_RECORDS)
        for version, path in on_disk.items():
            with self.subTest(version=version):
                self.assertEqual(path.name, freeze.record_path(version).name)
                self.assertEqual(freeze.file_digest(path), PINNED_RECORDS[version])

    def test_current_api_version_has_a_record_with_matching_identity(self):
        self.assertEqual(max(PINNED_RECORDS, key=freeze.version_key), self.api_version)
        self.assertEqual(self.record["recordSchema"], freeze.RECORD_SCHEMA)
        self.assertEqual(self.record["apiVersion"], self.api_version)
        self.assertEqual(self.api_version, errors.API_VERSION)
        self.assertEqual(self.record["schemaId"], errors.SCHEMA_ID)
        self.assertEqual(self.record["apiSchema"], freeze.API_SCHEMA)
        self.assertEqual(self.record["authorityTable"], freeze.AUTHORITY_TABLE)
        self.assertEqual(self.record["authorityTableSchemaVersion"], self.table["schemaVersion"])
        for method, variant in self.variants.items():
            if method != "handshake":
                self.assertEqual(variant["properties"]["schemaId"]["const"], errors.SCHEMA_ID, method)

    def test_version_is_read_from_every_api_version_property(self):
        api = json.loads(json.dumps(self.api))
        self.assertEqual(freeze.schema_api_version(api), errors.API_VERSION)
        api["$defs"]["Capabilities"]["properties"]["apiVersion"] = {"const": "2.0"}
        with self.assertRaises(ValueError):
            freeze.schema_api_version(api)
        widened = next_minor(self.api)
        self.assertNotEqual(freeze.schema_api_version(widened), self.api_version)
        self.assertEqual(freeze.frozen_digests(widened, self.table, self.record), self.record["digests"]["items"])

    def test_the_record_is_exactly_what_the_generator_derives(self):
        paths = freeze.record_paths()
        previous = freeze.load_json(paths[paths.index(self.record_path) - 1]) if self.record_path != paths[0] else None
        derived = freeze.build_record(self.api, self.table, self.supported, self.catalog, previous, self.lanes)
        if previous is None:
            self.assertEqual(self.record, derived)
            return
        # The reviewer writes the justifications; everything else is exactly what the generator derives.
        reviewed = ("widened", "reviewedOpenObjects")
        self.assertEqual({key: value for key, value in self.record.items() if key not in reviewed},
                         {key: value for key, value in derived.items() if key not in reviewed})
        for key in reviewed:
            self.assertEqual(set(self.record[key]), set(derived[key]), key)
            for name, reason in self.record[key].items():
                self.assertTrue(reason.strip(), f"{key}: a reviewer must justify {name}")

    def test_each_later_record_ships_its_human_readable_schema_diff(self):
        records = [freeze.load_json(path) for path in freeze.record_paths()]
        for previous, record in zip(records, records[1:]):
            with self.subTest(version=record["apiVersion"]):
                expected = freeze.render_schema_diff(previous, freeze.load_json(freeze.snapshot_path(previous["apiVersion"])), record,
                                                     freeze.load_json(freeze.snapshot_path(record["apiVersion"])))
                self.assertEqual(freeze.diff_path(record["apiVersion"]).read_text(encoding="utf-8"), expected)
                self.assertIn(", 0 removed.", expected)

    def test_every_row_a_frozen_method_follows_is_frozen(self):
        items = self.record["digests"]["items"]
        rows = {row["method"]: row for row in self.table["operations"]}
        followed = set(self.frozen["mutations"])
        if self.frozen.get("lanePortMethods"):
            followed |= set(freeze.port_rules(freeze.lane_port(self.api)))
        for rule in sorted(followed):
            with self.subTest(rule=rule):
                self.assertIn(f"row:{rule}", items)
                # The whole row: authority, conditional authorities, composed exceptions and constraints.
                self.assertEqual(items[f"row:{rule}"], freeze.canonical_digest(freeze.normalize_versions(rows[rule])))
        self.assertEqual(self.record.get("authorityTableDigest", freeze.record_table_digest(self.record)), freeze.table_digest(self.table))

    def test_every_open_object_of_the_frozen_shapes_is_reviewed(self):
        if self.record["recordSchema"] < 2:
            self.skipTest("record schema 1 predates the open-object review")
        self.assertEqual(set(self.record["reviewedOpenObjects"]), set(freeze.open_objects(self.api, self.frozen["defs"])))

    def test_the_contract_only_widens_every_earlier_freeze(self):
        # Each earlier record's snapshot is checked against its pinned digests, then the
        # current contract must only widen it: the 1.0 -> 1.1 monotonicity proof.
        for path in freeze.record_paths():
            earlier = freeze.load_json(path)
            with self.subTest(version=earlier["apiVersion"]):
                prior = freeze.load_json(freeze.snapshot_path(earlier["apiVersion"]))
                self.assertEqual(freeze.snapshot_mismatches(prior, earlier), [])
                if earlier["apiVersion"] == self.api_version:
                    continue
                self.assertEqual(freeze.widening_violations(earlier, prior, self.api, self.table, self.supported, self.catalog,
                                                            self.lanes), [])

    # Frozen surface (B1).

    def test_frozen_methods_are_exactly_the_advertised_cooperative_methods(self):
        mutations, reads = set(self.frozen["mutations"]), set(self.frozen["reads"])
        self.assertFalse(mutations & reads)
        self.assertEqual(mutations | reads, self.supported, "advertising a method requires a new freeze record")
        self.assertEqual(reads, self.supported & set(self.reads))
        self.assertLessEqual(mutations, {row["method"] for row in self.table["operations"]})

    def test_every_frozen_method_has_an_explicit_result_binding(self):
        for method in self.frozen["reads"]:
            self.assertIn("responseSchema", self.reads[method], method)
        for method in self.frozen["mutations"]:
            self.assertIn(method, self.mutations, method)
        self.assertEqual(set(freeze.lifecycle_bindings(self.api)), {"accepted", "pending"})
        for method in self.frozen["reads"] + self.frozen["mutations"]:
            self.assertIn(freeze.result_schema(self.api, method), self.api["$defs"], method)

    def test_the_response_union_is_an_anyof_so_overlapping_bound_shapes_both_validate(self):
        data = self.api["$defs"]["ApiResponse"]["properties"]["result"]["properties"]["data"]
        self.assertIn("anyOf", data)
        self.assertNotIn("oneOf", data)
        # recovery.reconcile's shape is a union that includes recovery.resolve's shape,
        # so one result matches two members; the method binding says which applies.
        reconcile = self.api["$defs"]["RecoveryReconcileResult"]
        self.assertIn({"$ref": "#/$defs/RecoveryBatchResult"}, reconcile["oneOf"])

    def test_the_response_union_is_exactly_the_bound_result_shapes(self):
        bound = {freeze.result_schema(self.api, method) for method in self.supported}
        bound.update(freeze.lifecycle_bindings(self.api).values())
        self.assertEqual(set(freeze.response_union(self.api)), bound)
        # Principal is frozen since 1.1 as the lane port's session mint result; the rest stay drafts.
        for draft in ("Assignment", "Lane", "Review", "AuditRecord", "BundleExport", "Dependency",
                      "EffectivePolicy", "SessionGrant", "ResourcePage"):
            self.assertNotIn(draft, self.frozen["defs"], draft)
            self.assertIn(draft, self.record["outside"]["declaredDefs"], draft)

    def test_declared_and_reserved_methods_are_outside_the_frozen_surface(self):
        outside = self.record["outside"]
        frozen = self.supported | {"handshake"}
        declared, reserved = set(outside["declaredMethods"]), set(outside["reservedMethods"])
        self.assertEqual(declared | reserved, set(self.variants) - frozen)
        self.assertFalse(declared & reserved)
        rows = {row["method"]: row for row in self.table["operations"]}
        self.assertEqual(reserved, {m for m, row in rows.items() if "reserved for" in row.get("availability", "")})
        self.assertIn("principal.session.mint", declared)

    def test_frozen_defs_are_the_closure_of_the_bindings(self):
        frozen = set(self.frozen["defs"])
        seeds = freeze.frozen_seeds(self.api, self.frozen["mutations"], self.frozen["reads"], self.frozen.get("lanePortMethods", ()))
        self.assertEqual(frozen, freeze.closure(self.api, seeds))
        for name in frozen:
            self.assertLessEqual(freeze.references(self.api["$defs"][name]), frozen, name)
        self.assertEqual(frozen | set(self.record["outside"]["declaredDefs"]), set(self.api["$defs"]))
        self.assertFalse(frozen & set(self.record["outside"]["declaredDefs"]))

    def test_frozen_error_catalog_matches_the_schema_and_the_service(self):
        catalog = self.frozen["errorCatalog"]
        self.assertEqual(set(catalog), set(self.api["$defs"]["ApiError"]["properties"]["code"]["enum"]))
        self.assertEqual(catalog, self.catalog)

    def test_frozen_table_sections_cover_every_non_row_rule(self):
        self.assertEqual(set(self.frozen["tableSections"]), set(self.table) - set(freeze.TABLE_IDENTITY))

    # Digests (B3).

    def test_frozen_items_match_their_pinned_digests(self):
        expected = self.record["digests"]["items"]
        actual = freeze.frozen_digests(self.api, self.table, self.record)
        changed = sorted(name for name in set(expected) | set(actual) if expected.get(name) != actual.get(name))
        self.assertEqual(changed, [], "frozen items changed without a new apiVersion and freeze record")
        self.assertEqual(self.record["digests"]["aggregate"], freeze.canonical_digest(expected))

    def test_digest_detects_a_changed_frozen_shape_row_or_binding(self):
        items = self.record["digests"]["items"]
        api = json.loads(json.dumps(self.api))
        api["$defs"]["ApiError"]["properties"]["code"]["enum"].append("new_code")
        self.assertNotEqual(freeze.frozen_digests(api, self.table, self.record)["def:ApiError"], items["def:ApiError"])
        api = json.loads(json.dumps(self.api))
        api["mutationResults"][0]["resultSchema"] = "Operation"
        name = "result:" + api["mutationResults"][0]["method"]
        self.assertNotEqual(freeze.frozen_digests(api, self.table, self.record)[name], items[name])
        for field, value in (("authority", "worker"), ("conditionalAuthorities", []), ("composedExceptions", [])):
            table = json.loads(json.dumps(self.table))
            row = next(row for row in table["operations"] if row["method"] == "release.execute")
            row[field] = value
            self.assertNotEqual(freeze.frozen_digests(self.api, table, self.record)["row:release.execute"],
                                items["row:release.execute"], field)

    def test_a_declared_only_change_does_not_touch_the_frozen_digests(self):
        api = json.loads(json.dumps(self.api))
        api["$defs"]["principalMint"]["description"] = "changed before its first advertisement"
        self.assertEqual(freeze.frozen_digests(api, self.table, self.record), self.record["digests"]["items"])

    def test_later_freeze_records_keep_or_list_every_earlier_item(self):
        records = [freeze.load_json(path) for path in freeze.record_paths()]
        for earlier, later in zip(records, records[1:]):
            for key in ("mutations", "reads", "defs", "tableSections"):
                self.assertLessEqual(set(earlier["frozen"][key]), set(later["frozen"][key]), key)
            self.assertLessEqual(earlier["frozen"]["errorCatalog"].items(), later["frozen"]["errorCatalog"].items())
            for name, digest in earlier["digests"]["items"].items():
                with self.subTest(item=name, version=later["apiVersion"]):
                    self.assertIn(name, later["digests"]["items"])
                    if later["digests"]["items"][name] != digest:
                        self.assertIn(name, later["widened"], "a changed earlier item must be listed as widened")
                        self.assertTrue(later["widened"][name].strip(), "a reviewer must justify each widened item")
                    if name.startswith(freeze.MAJOR_ONLY_PREFIXES) and same_major(earlier, later):
                        self.assertEqual(later["digests"]["items"][name], digest,
                                         "authority rows and table sections change only in a new major")
        self.assertEqual(records[0]["widened"], {})

    def test_generator_refuses_an_authority_change_within_a_major(self):
        previous = json.loads(json.dumps(self.record))
        previous["apiVersion"] = "1.0"
        for name in ("row:release.execute", "table:authorities"):
            with self.subTest(item=name):
                earlier = json.loads(json.dumps(previous))
                earlier["digests"]["items"][name] = "sha256:" + "0" * 64
                with self.assertRaisesRegex(ValueError, "new major"):
                    freeze.build_record(self.api, self.table, self.supported, self.catalog, previous=earlier, lane_methods=self.lanes)

    def test_generator_leaves_widened_justification_for_the_reviewer(self):
        earlier = json.loads(json.dumps(self.record))
        earlier["digests"]["items"]["def:Plan"] = "sha256:" + "0" * 64
        record = freeze.build_record(self.api, self.table, self.supported, self.catalog, previous=earlier, lane_methods=self.lanes)
        self.assertEqual(record["widened"], {"def:Plan": ""})

    def test_record_ships_as_a_package_resource(self):
        packaged = importlib.resources.files("starlings").joinpath("schemas", self.record_path.name)
        self.assertEqual(json.loads(packaged.read_text(encoding="utf-8")), self.record)

    def test_generator_never_replaces_an_existing_record(self):
        self.assertEqual(freeze.main(), 1)

    def test_docs_state_the_freeze_boundary_and_the_guard(self):
        text = " ".join((DOCS / "authority-api.md").read_text(encoding="utf-8").split())
        self.assertIn("## API v1 freeze (MS1 surface)", text)
        self.assertIn(f"`{self.record_path.name}`", text)
        self.assertIn(f"{len(self.frozen['defs'])} of the {len(self.api['$defs'])} `$defs` shapes", text)
        self.assertIn(f"{len(self.frozen['mutations'])} mutations", text)
        self.assertIn(f"{len(self.frozen['reads'])} reads", text)
        for phrase in ("runner socket", "toolchain custody", "check-execution", "reserved", "new major",
                       "`PINNED_RECORDS`", "`widened`", "<apiVersion>", "conditional authorities",
                       "composed exceptions", "`anyOf`", "`targetRef` to `expectedRef`",
                       "`observedObjectId` to `expectedObjectId`", "`observedObjectId` is null",
                       "equality with `errors.CATALOG`", "redact", "monotonicity"):
            self.assertIn(phrase, text)
        self.assertNotIn("API v1 is not frozen", text)
        versioning = " ".join((DOCS / "versioning.md").read_text(encoding="utf-8").split())
        self.assertIn(f"`{self.record_path.name}`", versioning)


def next_minor(api):
    """A copy of ``api`` whose every apiVersion property also accepts the next minor."""
    api = json.loads(json.dumps(api))
    major, minor = freeze.version_key(freeze.schema_api_version(api))
    following = f"{major}.{minor + 1}"

    def widen(value):
        if isinstance(value, dict):
            properties = value.get("properties")
            if isinstance(properties, dict) and "apiVersion" in properties:
                schema = properties["apiVersion"]
                values = [schema["const"]] if "const" in schema else list(schema["enum"])
                properties["apiVersion"] = {"enum": values + [following]}
            for item in value.values():
                widen(item)
        elif isinstance(value, list):
            for item in value:
                widen(item)

    widen(api)
    return api


class MonotonicityTests(unittest.TestCase):
    """The shape-monotonicity checker passes only contracts that widen the 1.0 freeze, for each kind of narrowing."""

    @classmethod
    def setUpClass(cls):
        cls.previous = freeze.load_json(freeze.record_path("1.0"))
        cls.earlier = freeze.load_json(freeze.snapshot_path("1.0"))
        cls.api = next_minor(freeze.load_json(freeze.SCHEMA_DIR / freeze.API_SCHEMA))
        cls.table = freeze.load_json(freeze.SCHEMA_DIR / freeze.AUTHORITY_TABLE)
        cls.supported = set(AuthorityService.supported_methods.fget(None))
        cls.catalog = {code: action for code, (_, action) in errors.CATALOG.items()}

    def violations(self, api=None, table=None, supported=None, catalog=None):
        return freeze.widening_violations(self.previous, self.earlier, api or self.api, table or self.table,
                                          self.supported if supported is None else supported,
                                          self.catalog if catalog is None else catalog)

    def changed(self, edit, *, table=False):
        value = json.loads(json.dumps(self.table if table else self.api))
        edit(value)
        return self.violations(table=value) if table else self.violations(api=value)

    def assertRejected(self, violations, fragment):
        self.assertTrue(any(fragment in item for item in violations), (fragment, violations))

    def test_the_snapshot_is_exactly_what_the_1_0_record_froze(self):
        self.assertEqual(freeze.snapshot_mismatches(self.earlier, self.previous), [])
        self.assertEqual(self.earlier["apiVersion"], "1.0")
        frozen_rows = {name[len("row:"):] for name in self.previous["digests"]["items"] if name.startswith("row:")}
        self.assertLessEqual(frozen_rows, {row["method"] for row in self.earlier["table"]["operations"]})

    def test_an_unchanged_contract_at_the_next_minor_only_widens(self):
        self.assertEqual(self.violations(), [])

    def test_the_version_must_move_forward_within_the_major(self):
        for pinned in ("1.0", "2.1"):
            with self.subTest(version=pinned):
                api = json.loads(re.sub(r'"apiVersion": \{"(const|enum)": [^}]*\}', f'"apiVersion": {{"const": "{pinned}"}}',
                                        json.dumps(self.api)))
                self.assertEqual(freeze.schema_api_version(api), pinned)
                self.assertRejected(self.violations(api=api), "is not a later minor of 1.0")

    def test_a_removed_method_or_binding_is_rejected(self):
        self.assertRejected(self.changed(lambda api: api.__setitem__("oneOf", [
            variant for variant in api["oneOf"] if variant["properties"]["method"]["const"] != "plan.get"])),
            "method plan.get: request removed")
        self.assertRejected(self.changed(lambda api: api.__setitem__("readOnlyMethods", [
            entry for entry in api["readOnlyMethods"] if entry["method"] != "plan.get"])), "read binding removed")
        self.assertRejected(self.changed(lambda api: api.__setitem__("mutationResults", [
            entry for entry in api["mutationResults"] if entry["method"] != "policy.trust"])), "mutation result binding removed")
        self.assertRejected(self.violations(supported=self.supported - {"run.get"}), "no longer advertised")

    def test_a_changed_binding_is_rejected(self):
        def rebind(api):
            next(entry for entry in api["mutationResults"] if entry["method"] == "policy.trust")["resultSchema"] = "Operation"
        self.assertRejected(self.changed(rebind), "result:policy.trust: changed")

    def test_a_removed_error_code_or_changed_remediation_is_rejected(self):
        catalog = dict(self.catalog)
        del catalog["unsupported"]
        self.assertRejected(self.violations(catalog=catalog), "error code unsupported: removed")
        self.assertRejected(self.violations(catalog={**self.catalog, "unsupported": "try_again"}), "remediation changed")
        self.assertRejected(self.changed(lambda api: api["$defs"]["ApiError"]["properties"]["code"]["enum"].remove("unsupported")),
                            "values removed")

    def test_a_removed_enum_value_is_rejected(self):
        self.assertRejected(self.changed(lambda api: api["$defs"]["Capabilities"]["properties"]["serviceMode"]["enum"].remove("enforced")),
                            "def:Capabilities.properties.serviceMode: values removed")

    def test_a_request_field_made_required_is_rejected(self):
        self.assertRejected(self.changed(lambda api: api["$defs"]["HandshakeParams"]["required"].append("sessionToken")),
                            "request fields made required: ['sessionToken']")

    def test_a_removed_or_no_longer_guaranteed_result_field_is_rejected(self):
        self.assertRejected(self.changed(lambda api: api["$defs"]["Capabilities"]["properties"].pop("deferredFeatures")),
                            "property 'deferredFeatures' removed")
        self.assertRejected(self.changed(lambda api: api["$defs"]["Capabilities"]["required"].remove("modeSource")),
                            "result fields no longer guaranteed: ['modeSource']")

    def test_a_narrowed_shape_is_rejected(self):
        cases = (
            (lambda api: api["$defs"]["HandshakeParams"]["properties"]["sessionToken"].__setitem__("maxLength", 256), "upper bound tightened"),
            (lambda api: api["$defs"]["HandshakeParams"]["properties"]["sessionToken"].__setitem__("minLength", 64), "lower bound tightened"),
            (lambda api: api["$defs"]["HandshakeParams"]["properties"]["sessionToken"].__setitem__("type", "integer"), "types narrowed"),
            (lambda api: api["$defs"]["ApprovalResult"].__setitem__("additionalProperties", False), "an open object was closed"),
            (lambda api: api["$defs"]["HandshakeParams"]["properties"]["sessionToken"].__setitem__("pattern", "^[a-z]+$"), "pattern changed"),
            (lambda api: api["$defs"]["Capabilities"]["properties"]["capabilityIds"].__setitem__("$ref", "#/$defs/MethodId"), "reference changed"),
        )
        for edit, fragment in cases:
            with self.subTest(fragment=fragment):
                self.assertRejected(self.changed(edit), fragment)

    def test_a_changed_or_removed_row_or_table_section_is_rejected(self):
        def change_row(table):
            next(row for row in table["operations"] if row["method"] == "release.execute")["authority"] = "worker"

        def change_declared_row(table):
            next(row for row in table["operations"] if row["method"] == "principal.session.mint")["authority"] = "worker"

        cases = (
            (change_row, "row release.execute: changed"),
            (change_declared_row, "row principal.session.mint: changed"),
            (lambda table: table.__setitem__("operations", [row for row in table["operations"] if row["method"] != "task.handoff"]), "row task.handoff: removed"),
            (lambda table: table["operations"].append({"method": "lane.invented", "authority": "worker"}), "added for a method the schema does not declare"),
            (lambda table: table.__setitem__("defaultPolicy", "uid-0"), "table defaultPolicy: changed"),
            (lambda table: table.__setitem__("laneRules", {}), "table laneRules: changed, added or removed"),
        )
        for edit, fragment in cases:
            with self.subTest(fragment=fragment):
                self.assertRejected(self.changed(edit, table=True), fragment)

    def test_widening_changes_pass(self):
        def widen(api):
            api["$defs"]["HandshakeParams"]["properties"]["note"] = {"type": "string"}
            api["$defs"]["Capabilities"]["properties"]["serviceMode"]["enum"].append("hosted")
            api["$defs"]["Capabilities"]["properties"]["laneInfo"] = {"type": "string"}
            api["$defs"]["HandshakeParams"]["properties"]["sessionToken"]["maxLength"] = 1024
            api["$defs"]["HandshakeParams"]["properties"]["sessionToken"]["minLength"] = 16
            api["$defs"]["ApiResponse"]["properties"]["result"]["properties"]["data"]["anyOf"].append({"$ref": "#/$defs/Lane"})
            # A result may promise more: a tighter bound or a narrower type.
            api["$defs"]["ApiError"]["properties"]["message"]["maxLength"] = 256
            api["$defs"]["Capabilities"]["properties"]["modeConfigurationDigest"]["type"] = "string"
            api["$defs"]["ApiError"]["properties"]["message"]["description"] = "reworded"
        self.assertEqual(self.changed(widen), [])

    def test_a_weakened_result_guarantee_is_rejected(self):
        def operation(api):
            api["$defs"]["Operation"] = {}

        def loosen(api):
            api["$defs"]["ApiError"]["properties"]["message"]["maxLength"] *= 100

        def drop_type(api):
            del api["$defs"]["ApiError"]["properties"]["message"]["type"]

        def drop_items(api):
            del api["$defs"]["Capabilities"]["properties"]["capabilityIds"]["items"]

        def overlap(api):
            api["$defs"]["RecoveryReconcileResult"]["oneOf"].append({"$ref": "#/$defs/RecoveryBatchResult"})

        def result_format(api):
            api["$defs"]["ApiError"]["properties"]["message"]["format"] = "uri"

        def request_default(api):
            api["$defs"]["HandshakeParams"]["properties"]["sessionToken"]["default"] = "x" * 32

        def open_closed_result(api):
            del api["$defs"]["Capabilities"]["additionalProperties"]

        cases = (
            (operation, "def:Operation: a result schema was replaced by an unconstrained one"),
            (lambda api: api["$defs"]["ApiError"]["properties"]["message"].__setitem__("type", ["string", "null"]), "result types widened or removed"),
            (drop_type, "def:ApiError.properties.message.type: result types widened or removed"),
            (drop_items, "def:Capabilities.properties.capabilityIds.items: a result schema was replaced by an unconstrained one"),
            (loosen, "result upper bound loosened"),
            (overlap, "oneOf members added"),
            (result_format, "def:ApiError.properties.message.format: changed"),
            (request_default, "def:HandshakeParams.properties.sessionToken.default: changed"),
            (open_closed_result, "a closed result object was opened"),
        )
        for edit, fragment in cases:
            with self.subTest(fragment=fragment):
                self.assertRejected(self.changed(edit), fragment)

    def test_a_rewritten_snapshot_table_is_refused(self):
        tampered = json.loads(json.dumps(self.earlier))
        next(row for row in tampered["table"]["operations"] if row["method"] == "review.record")["authority"] = "worker"
        self.assertEqual(freeze.snapshot_mismatches(tampered, self.previous), ["table"])
        self.assertEqual(freeze.record_table_digest(self.previous), freeze.LEGACY_TABLE_DIGESTS["1.0"])
        for path in freeze.record_paths():
            record = freeze.load_json(path)
            with self.subTest(version=record["apiVersion"]):
                tampered = json.loads(json.dumps(freeze.load_json(freeze.snapshot_path(record["apiVersion"]))))
                tampered["table"]["defaultPolicy"] = "uid-0"
                self.assertIn("table", freeze.snapshot_mismatches(tampered, record))

    def test_a_new_row_for_an_already_frozen_or_declared_method_is_rejected(self):
        for method in ("run.get", "capabilities.get", "lane.get"):
            with self.subTest(method=method):
                self.assertRejected(self.changed(lambda table: table["operations"].append({"method": method, "authority": "coordinator"}), table=True),
                                    f"row {method}: added for a method the earlier record already froze or declared")
        # A method this minor newly declares may get its first row.
        api = json.loads(json.dumps(self.api))
        variant = json.loads(json.dumps(next(v for v in api["oneOf"] if v["properties"]["method"]["const"] == "plan.get")))
        variant["properties"]["method"]["const"] = "lane.newly_declared"
        api["oneOf"].append(variant)
        table = json.loads(json.dumps(self.table))
        table["operations"].append({"method": "lane.newly_declared", "authority": "coordinator"})
        self.assertEqual(self.violations(api=api, table=table), [])


class ValidatorTests(unittest.TestCase):
    def test_validator_checks_the_keywords_it_claims(self):
        defs = {"Item": {"type": "object", "additionalProperties": False, "required": ["id"],
                         "properties": {"id": {"type": "string", "minLength": 1}}}}
        schema = {"oneOf": [{"$ref": "#/$defs/Item"}, {"type": "null"}]}
        self.assertEqual(freeze.validate(schema, {"id": "a"}, defs), [])
        self.assertEqual(freeze.validate(schema, None, defs), [])
        self.assertTrue(freeze.validate(schema, {"id": ""}, defs))
        self.assertTrue(freeze.validate(schema, {"id": "a", "extra": 1}, defs))
        self.assertTrue(freeze.validate({"type": "integer"}, True, defs))
        self.assertTrue(freeze.validate({"enum": [1]}, True, defs))
        with self.assertRaises(ValueError):
            freeze.validate({"dependentRequired": {}}, {}, defs)


def same_major(earlier, later):
    return earlier["apiVersion"].split(".")[0] == later["apiVersion"].split(".")[0]


def _service_context(roles=frozenset({"staging", "policy_role", "coordinator"})):
    mode = ModeConfiguration.bootstrap({
        "deploymentMode": "cooperative", "modeGeneration": "freeze-test",
        "modeConfigurationDigest": "sha256:" + "f" * 64,
    })
    return AuthorityContext(mode, principal_id="freeze-principal", roles=roles, local_state_owner=True)


class LiveShapeChecks:
    """Validate one real service response against its frozen binding and the response envelope."""

    @classmethod
    def setUpClass(cls):
        cls.api = freeze.load_json(freeze.SCHEMA_DIR / freeze.API_SCHEMA)
        cls.defs = cls.api["$defs"]

    def setUp(self):
        self.validated = set()

    def check(self, method, response, *, shape=None):
        self.assertTrue(response.ok, (method, response.error))
        shape = shape or freeze.result_schema(self.api, method)
        self.assertEqual(freeze.validate(self.defs[shape], response.data, self.defs), [], (method, shape))
        envelope = {"jsonrpc": "2.0", "id": 1, "result": {
            "apiVersion": errors.API_VERSION, "schemaId": errors.SCHEMA_ID, "data": response.data}}
        self.assertEqual(freeze.validate(self.defs["ApiResponse"], envelope, self.defs), [], method)
        self.validated.add(method)
        return response.data


class FrozenWireShapeLiveTests(LiveShapeChecks, unittest.TestCase):
    """Run the real cooperative service and validate its results against the frozen wire shapes."""

    MINIMUM = {
        "capabilities.get", "resource.list", "operation.get", "release_window.get", "release.execute",
        "authority.sync", "authority.publish", "authority.fence.get", "approval.create.fence.get",
        "approval.revoke.fence.get", "candidate.stage.fence.get", "policy.trust.fence.get",
        "release.enqueue.fence.get",
    }

    def test_cooperative_release_and_mirror_results_match_the_frozen_shapes(self):
        mirror = Mirror()
        self.addCleanup(mirror.close)
        mirror.commit({"feature.txt": "release this\n"})
        with mirror.context() as ctx:
            upstream.sync(ctx, mirror.authority)
            verifier.trust(ctx, str(mirror.authority), mirror.head("dev", mirror.authority), "review:policy")
            signer.init(ctx.root)
        context = mirror.context()
        self.addCleanup(context.close)
        service = AuthorityService(context, _service_context(), mirror.authority)

        capabilities = self.check("capabilities.get", service.call(Request("capabilities.get")))
        self.assertEqual(capabilities["apiVersion"], "1.0")
        fence = self.check("authority.fence.get", service.call(Request("authority.fence.get")))
        self.check("authority.sync", service.submit(Request("authority.sync", {}, fence, "freeze-live-sync-0001")))

        fence = self.check("authority.fence.get", service.call(Request("authority.fence.get")))
        dry_run = Request("release.execute", {"releaseMode": "dry-run"}, fence, "freeze-live-dry-run-01")
        accepted = service.accept_operation(dry_run)
        self.check("release.execute", accepted, shape=freeze.lifecycle_bindings(self.api)["accepted"])
        operation_id = accepted.data["operation"]["id"]
        self.check("release.execute", service.get_operation(operation_id),
                   shape=freeze.lifecycle_bindings(self.api)["pending"])
        released = self.check("release.execute", service.execute_operation(operation_id))
        self.check("operation.get", service.call(Request("operation.get", {"resourceId": operation_id})))
        self.check("release_window.get", service.call(Request(
            "release_window.get", {"windowId": released["releaseWindowId"]})))
        self.check("plan.get", service.call(Request("plan.get", {"resourceId": released["planId"]})))
        self.check("run.get", service.call(Request("run.get", {"resourceId": released["runId"]})))
        self.check("receipt.get", service.call(Request("receipt.get", {"resourceId": released["receiptId"]})))
        self.check("receipt.check", service.call(Request("receipt.check", {"receiptId": released["receiptId"]})))
        self.check("artifact.read", service.call(Request("artifact.read", {"reference": released["resultArtifact"]})))
        dev = mirror.head("dev", mirror.authority)
        self.check("policy.trust.fence.get", service.call(Request("policy.trust.fence.get", {"commitId": dev})))
        for method in ("candidate.stage.fence.get", "release.enqueue.fence.get"):
            self.check(method, service.call(Request(method, {"batch": released["batch"]})))
        approval_fence = self.check("approval.create.fence.get", service.call(Request(
            "approval.create.fence.get", {"resourceId": released["planId"]})))
        approval = self.check("approval.create", service.submit(Request("approval.create", {
            "resourceId": released["planId"], "candidateId": approval_fence["candidateId"],
            "gate": approval_fence["gate"], "expiresIn": 3600, "reviewRef": "review:freeze",
        }, {"expectedRef": approval_fence["expectedRef"], "expectedHead": approval_fence["expectedHead"]},
            "freeze-live-approve-01")))
        self.check("approval.revoke.fence.get", service.call(Request(
            "approval.revoke.fence.get", {"resourceId": approval["approval_id"]})))
        lanes = self.check("resource.list", service.call(Request(
            "resource.list", {"batch": released["batch"], "resourceType": "lane"})))
        self.assertTrue(lanes["items"])

        fence = self.check("authority.fence.get", service.call(Request("authority.fence.get")))
        promoted = self.check("release.execute", service.submit(Request(
            "release.execute", {"releaseMode": "promote"}, fence, "freeze-live-promote-01")))
        self.assertEqual(promoted["state"], "promoted")
        fence = self.check("authority.fence.get", service.call(Request("authority.fence.get")))
        published = self.check("authority.publish", service.submit(Request(
            "authority.publish", {}, fence, "freeze-live-publish-01")))
        self.assertEqual(published["publicationState"], "published")
        self.assertLessEqual(self.MINIMUM, self.validated)

    def test_staged_candidate_results_match_the_frozen_shapes(self):
        policy = parse(policy_text())
        policy["gates"]["staging"]["scope"] = "full"
        fixture = Fixture(policy=render(policy))
        self.addCleanup(fixture.close)
        context = fixture.context()
        self.addCleanup(context.close)
        batches.prepare(context, "freeze-stage", ["lane-a"], fixture.authority)
        assignment = batches.assign(context, "freeze-stage", "task-a", "lane-a", "worker-A", [])[1]
        task_head = fixture.work(assignment["worktree"], {"feature.txt": "staged change\n"}, "task work")
        batches.handoff(context, "freeze-stage", "task-a", task_head, "review:task-a", [])
        batches.assemble(context, "freeze-stage", "lane-a")
        batches.freeze(context, "freeze-stage", "lane-a")
        service = AuthorityService(context, _service_context(), fixture.authority)
        fence = {"resourceVersion": 0, "expectedRef": "refs/heads/dev", "expectedObjectId": fixture.head("dev")}
        self.check("candidate.stage", service.submit(Request(
            "candidate.stage", {"batch": "freeze-stage", "laneIds": ["lane-a"]}, fence, "freeze-live-stage-01")))
        listed = self.check("resource.list", service.call(Request(
            "resource.list", {"batch": "freeze-stage", "resourceType": "candidate"})))
        self.assertTrue(listed["items"])
        with audit.scope(
            context.store, method="release.execute", operation_id="freeze-window",
            correlation_id="corr-freeze-window", principal_id="release-owner", mode="cooperative",
            generation="freeze-test", configuration_digest="sha256:" + "f" * 64,
        ) as scope:
            window = release_windows.begin(
                context.store, str(fixture.authority), "refs/heads/main", operation_id=scope.operation_id,
                correlation_id=scope.correlation_id, request_digest="e" * 64)
        active = self.check("release_window.active.get", service.call(Request("release_window.active.get", {})))
        self.assertEqual(active["id"], window["id"])
        for outside in ("assignment", "task", "release-window"):
            with self.subTest(resourceType=outside):
                refused = service.call(Request("resource.list", {"batch": "freeze-stage", "resourceType": outside}))
                self.assertFalse(refused.ok)
                self.assertEqual(refused.error.code, "unsupported")



class FrozenRecoveryShapeLiveTests(LiveShapeChecks, tv.VerifierCase):
    """Recovery results in batch and window form validate against their binding and the response union."""

    def recovery_service(self, context, authority):
        return AuthorityService(context, _service_context(frozenset({"coordinator"})), authority)

    def test_batch_reconcile_and_resolve_results_match_the_frozen_shapes(self):
        fixture = self.make(gated_policy())
        self.ready(fixture)
        tv.ok(self, fixture.call("prepare", "b1", ["ledger"], str(fixture.authority)))
        work = tv.ok(self, fixture.call("assign", "b1", "ledger-b1", "ledger", "worker-ledger", []))
        head = fixture.work(work["worktree"], {"journeys/onboarding.txt": "welcome release\n"}, "ledger-b1")
        tv.ok(self, fixture.call("handoff", "b1", "ledger-b1", head, "review:ledger-b1", []))
        tv.ok(self, fixture.call("assemble", "b1", "ledger"))
        tv.ok(self, fixture.call("freeze", "b1", "ledger"))
        tv.ok(self, fixture.call("stage", "b1", ["ledger"]))
        plan = tv.ok(self, tv.call(fixture, verifier.plan, "b1", "release"))
        run = tv.ok(self, tv.call(fixture, runner.run, plan["plan_id"]))

        def crash_before_write(point, _info):
            if point == "before-write":
                raise KeyboardInterrupt("injected pre-write interruption")

        with fixture.context(hook=crash_before_write) as owner_context:
            with self.assertRaises(KeyboardInterrupt):
                promotion.promote(owner_context, plan["plan_id"], run["receipt_id"])
        fixture.external_commit("main", "reports.txt", "report = unrelated\n")
        context = fixture.context()
        self.addCleanup(context.close)
        service = self.recovery_service(context, fixture.authority)

        batch_fence = self.check("recovery.fence.get", service.call(Request(
            "recovery.fence.get", {"resourceType": "promotion-batch", "batch": "b1"})))
        reconciled = self.check("recovery.reconcile", service.submit(Request(
            "recovery.reconcile", {"resourceType": "promotion-batch", "batch": "b1"}, batch_fence,
            "freeze-live-reconcile-01")))
        self.check("recovery.reconcile", service.submit(Request(
            "recovery.reconcile", {"resourceType": "promotion-batch", "batch": "b1"}, batch_fence,
            "freeze-live-reconcile-01")), shape="RecoveryBatchResult")
        self.assertEqual(reconciled["status"], "blocked")
        (promotion_id,), = context.store.connection.execute(
            "SELECT id FROM promotions WHERE batch = ?", ("b1",)).fetchall()
        resolve = {"resourceType": "promotion", "batch": "b1", "promotionId": promotion_id, "outcome": "not-applied"}
        resolve_fence = self.check("recovery.fence.get", service.call(Request("recovery.fence.get", resolve)))
        self.check("recovery.resolve", service.submit(Request(
            "recovery.resolve", {**resolve, "owner": "resolve-owner", "leaseSeconds": 60}, resolve_fence,
            "freeze-live-resolve-001")))
        self.assertLessEqual({"recovery.fence.get", "recovery.reconcile", "recovery.resolve"}, self.validated)

    def test_window_reconcile_result_matches_the_frozen_shapes(self):
        mirror = Mirror()
        self.addCleanup(mirror.close)
        mirror.commit({"feature.txt": "reconcile me\n"})
        with mirror.context() as ctx:
            upstream.sync(ctx, mirror.authority)
            verifier.trust(ctx, str(mirror.authority), mirror.head("dev", mirror.authority), "review:policy")
            signer.init(ctx.root)
        close = release_windows.close

        def lose_terminal_close(store, window_id, expected_version, outcome, **kwargs):
            if outcome == "success":
                raise RuntimeError("simulated crash before terminal close")
            return close(store, window_id, expected_version, outcome, **kwargs)

        with patch("starlings.release_windows.close", side_effect=lose_terminal_close):
            with mirror.context() as ctx, self.assertRaises(RuntimeError):
                release.release(ctx, None, None)
        context = mirror.context()
        self.addCleanup(context.close)
        window = release_windows.active_for_authority(context.store, str(mirror.authority))
        lease = context.store.connection.execute(
            "SELECT expires FROM leases WHERE resource = ?", ("release-window:" + window["id"],)).fetchone()
        context.store.clock = lambda: lease["expires"] + 1
        service = self.recovery_service(context, mirror.authority)
        fence = self.check("recovery.fence.get", service.call(Request(
            "recovery.fence.get", {"resourceType": "release-window", "windowId": window["id"]})))
        frozen = release_windows.frozen_inputs(context.store, window["id"])
        expected = {"resourceVersion": fence["resourceVersion"], "expectedRef": fence["targetRef"],
                    "expectedObjectId": fence["observedObjectId"]}
        # The window form is answered synchronously through call(), without an operation handle.
        self.check("recovery.reconcile", service.call(Request(
            "recovery.reconcile", {"resourceType": "release-window", "windowId": window["id"],
                                   "requestDigest": window["request_digest"], "inputDigest": frozen["digest"],
                                   "evidenceRef": "test:landed-promotion"},
            expected)))
        self.assertIsNone(release_windows.active_for_authority(context.store, str(mirror.authority)))


class LanePortShapeChecks:
    """Validate every request, result, refusal and handshake of the real lane port against the 1.1 lane port contract.

    The real ``LaneService`` runs behind the public CLI; its ``call`` and
    ``handshake`` are wrapped so each exchange is checked against its method's
    ``lanePort`` binding and the response, error and request envelopes.
    """

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.api = freeze.load_json(freeze.SCHEMA_DIR / freeze.API_SCHEMA)
        cls.defs = cls.api["$defs"]
        cls.port = freeze.lane_port(cls.api)
        cls.entries = freeze.port_entries(cls.port)

    def setUp(self):
        super().setUp()
        self.validated, self.refusals, self.refused_requests = set(), set(), 0
        real_call, real_handshake = service_lanes.LaneService.call, service_lanes.LaneService.handshake
        check = self

        def call(service, request):
            response = real_call(service, request)
            check.exchange(request, response)
            return response

        def handshake(service, session_token=None):
            response = real_handshake(service, session_token)
            check.exchange(None, response)
            return response

        for name, value in (("call", call), ("handshake", handshake)):
            patcher = patch.object(service_lanes.LaneService, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def valid(self, shape, value, label):
        value = json.loads(json.dumps(value))
        self.assertEqual(freeze.validate(self.defs[shape], value, self.defs), [], (label, shape, value))
        return value

    def request_envelope(self, request):
        return {"jsonrpc": "2.0", "id": 1, "apiVersion": service_lanes.API_VERSION, "schemaId": errors.SCHEMA_ID,
                "method": request.method, "params": {"arguments": request.arguments}}

    def exchange(self, request, response):
        if not response.ok:
            error = self.valid(self.port["errorSchema"], response.error.to_dict(), request and request.method)
            self.valid(self.port["errorResponseSchema"], {"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": error["message"], "data": {
                "apiVersion": service_lanes.API_VERSION, "schemaId": errors.SCHEMA_ID, "error": error}}}, "error envelope")
            # A request refused for any reason but its own shape (or an unknown method) was a valid request.
            if request is not None and error["apiCode"] not in ("invalid_request", "unsupported"):
                self.valid(self.port["requestSchema"], self.request_envelope(request), request.method)
                self.refused_requests += 1
            self.refusals.add((None if request is None else request.method, error["apiCode"]))
            return
        if request is None:
            identity = self.valid(self.port["handshake"]["resultSchema"], response.data, "handshake")
            self.assertEqual(identity["supportedMethods"], sorted(self.entries))
            self.validated.add("handshake")
            return
        entry = self.entries[request.method]
        self.valid(self.port["requestSchema"], self.request_envelope(request), request.method)
        data = self.valid(entry["resultSchema"], response.data, request.method)
        self.valid(self.port["responseSchema"], {"jsonrpc": "2.0", "id": 1, "result": {
            "apiVersion": service_lanes.API_VERSION, "schemaId": errors.SCHEMA_ID, "data": data}}, request.method)
        self.validated.add(request.method)


class LanePortLiveShapeTests(LanePortShapeChecks, test_cli_lanes.LaneCliCase):
    """Every 1.1 lane port method, run for real through the public CLI, matches its frozen binding."""

    def test_every_lane_port_method_matches_its_binding(self):
        token = self.sessions
        self.mint("worker-a", ["worker"])
        self.mint("worker-b", ["worker"])
        self.mint("reviewer-r", ["reviewer"])
        self.mint("staging-s", ["staging"])
        for lane in ("alpha", "beta", "gamma"):
            self.ok("lanes", "create", lane, "--owner", f"owner-{lane}")
        # A batch that ends with nothing in flight; its lanes carry into the next one.
        self.ok("lanes", "batch", "open", "b0", "--lanes", "alpha")
        self.ok("lanes", "batch", "end", "b0")
        pinned = self.ok("lanes", "batch", "open", "b1", "--lanes", "alpha,beta")["pinned_head"]
        self.ok("lanes", "batch", "join", "b1", "gamma")
        self.ok("lanes", "status")
        self.task("alpha", "ta", "worker-a", {"alpha.txt": "alpha\n"})
        self.task("beta", "tb", "worker-b", {"beta.txt": "beta\n"})
        self.task("gamma", "tg", "worker-a", {"gamma.txt": "gamma\n"})
        self.ok("lanes", "depend", "add", "beta", "tb", "--on", "alpha:ta")
        self.ok("lanes", "depend", "withdraw", "beta", "tb", "--on", "alpha:ta")
        for lane in ("alpha", "beta", "gamma"):
            self.ok("lanes", "assemble", "b1", lane, token=token["staging-s"])
        self.ok("lanes", "ready", "b1", "gamma", token=token["staging-s"])
        self.assertEqual(self.ok("lanes", "stage", "b1", token=token["staging-s"])["staged"]["lane"], "gamma")
        self.ok("lanes", "explain", "gamma")
        self.ok("lanes", "group", "create", "ab", "--lanes", "alpha,beta", token=token["staging-s"])
        candidate = self.ok("lanes", "group", "build", "ab", token=token["staging-s"])
        self.assertEqual(candidate["target_head"], pinned)
        self.ok("lanes", "group", "review", candidate["candidate_id"], "--verdict", "pass", token=token["reviewer-r"])
        self.ok("lanes", "group", "stage", candidate["candidate_id"], token=token["staging-s"])
        self.assertEqual(self.ok("lanes", "refresh", "b1", "gamma", token=token["staging-s"])["kind"], "clean")
        # A publication whose upstream read-back fails after the push is ambiguous until an operator settles it.
        real, calls = upstream.remote_refs, []

        def flaky(*args):
            calls.append(args)
            if len(calls) == 2:
                raise batches.Failure("failed", "upstream", "connection reset")
            return real(*args)

        with patch.object(upstream, "remote_refs", flaky):
            _, error = self.refused("lanes", "group", "publish", candidate["candidate_id"])
        self.assertEqual(error["data"]["apiCode"], "ambiguous_publication")
        publication = error["data"]["publication"]["id"]
        resolved = self.ok("lanes", "group", "resolve", publication, "--outcome", "applied", "--review", "review:operator")
        self.assertEqual(resolved["state"], "applied")
        self.assertEqual(self.ok("lanes", "group", "reconcile", publication)["state"], "applied")
        # Publishing again after the operator settled it reports the applied publication.
        self.assertEqual(self.ok("lanes", "group", "publish", candidate["candidate_id"])["state"], "applied")
        self.ok("lanes", "publish")
        # A conflicting target change parks gamma until a reviewed resolution clears it.
        self.fixture.commit({"gamma.txt": "target\n"})
        self.ok("authority", "sync")
        parked = self.ok("lanes", "refresh", "b1", "gamma", token=token["staging-s"])
        self.assertEqual(parked["kind"], "conflict")
        worktree = Path(parked["resolution"]["worktree"])
        test_cli_lanes.git(worktree, "merge", "--quiet", "--no-edit", "authority-target/dev", check=False)
        (worktree / "gamma.txt").write_text("gamma and target\n")
        test_cli_lanes.git(worktree, "add", "-A")
        test_cli_lanes.git(worktree, "commit", "--quiet", "--no-edit")
        head = test_cli_lanes.git(worktree, "rev-parse", "HEAD")
        self.ok("lanes", "resolution", "submit", "b1", "gamma", "--head", head, token=token["worker-a"])
        self.ok("lanes", "review", "gamma", "@refresh", "--head", head, "--verdict", "pass", token=token["reviewer-r"])
        self.ok("lanes", "resolution", "resolve", "b1", "gamma", "--head", head, token=token["staging-s"])
        # Outside movement of a lane ref parks the lane at its next write; the coordinator discards it.
        tip = self.lane(self.ok("lanes", "status"), "alpha")["tip"]
        outside = test_cli_lanes.git(self.fixture.authority, "commit-tree", test_cli_lanes.git(self.fixture.authority, "rev-parse", f"{tip}^{{tree}}"),
                                     "-p", tip, "-m", "outside")
        test_cli_lanes.git(self.fixture.authority, "update-ref", managed_lanes.lane_ref("alpha"), outside)
        self.refused("lanes", "assemble", "b1", "alpha", token=token["staging-s"])
        self.ok("lanes", "park", "resolve", "alpha", "--action", "discard", "--reason", "stray update")
        # Accepting outside movement: the cooperative local state owner presenting no session (uid-0 row).
        tip = self.lane(self.ok("lanes", "status"), "beta")["tip"]
        outside = test_cli_lanes.git(self.fixture.authority, "commit-tree", test_cli_lanes.git(self.fixture.authority, "rev-parse", f"{tip}^{{tree}}"),
                                     "-p", tip, "-m", "outside accepted")
        test_cli_lanes.git(self.fixture.authority, "update-ref", managed_lanes.lane_ref("beta"), outside)
        self.refused("lanes", "assemble", "b1", "beta", token=token["staging-s"])
        _, error = self.refused("lanes", "park", "resolve", "beta", "--action", "accept", "--reason", "x", token=token["staging-s"])
        self.assertEqual((error["data"]["apiCode"], error["data"]["rule"]), ("policy_denied", "history.accept_out_of_band"))
        accepted = self.ok("lanes", "park", "resolve", "beta", "--action", "accept", "--reason", "reviewed outside fix")
        self.assertEqual((accepted["action"], accepted["tip"]), ("accept", outside))
        self.assertEqual(self.validated, {"handshake", *self.entries})
        self.assertIn(("lane.park.resolve", "policy_denied"), self.refusals)
        self.assertGreater(self.refused_requests, 0)
        self.assertIn(("lane.group.publish", "ambiguous_publication"), self.refusals)
        self.assertIn(("lane.assemble", "parked_conflict"), self.refusals)


class LanePortLiveRefusalShapeTests(LanePortShapeChecks, test_cli_lanes.PortTests):
    """The port's role, session and shape refusals match the lane port error shape."""


class LanePortLiveTrialShapeTests(LanePortShapeChecks, test_cli_lanes.CooperativeTrialTests):
    """The cooperative three-lane trial's every exchange matches the lane port contract."""


class LanePortContractTests(unittest.TestCase):
    """The lane port section declares exactly what the real port serves, and follows the protected-operation table unchanged."""

    @classmethod
    def setUpClass(cls):
        cls.api = freeze.load_json(freeze.SCHEMA_DIR / freeze.API_SCHEMA)
        cls.table = freeze.load_json(freeze.SCHEMA_DIR / freeze.AUTHORITY_TABLE)
        cls.port = freeze.lane_port(cls.api)
        cls.entries = freeze.port_entries(cls.port)

    def test_the_section_declares_exactly_the_served_methods(self):
        self.assertEqual(sorted(self.entries), sorted(service_lanes.METHODS))
        self.assertEqual(self.api["$defs"]["LaneMethodId"]["enum"], sorted(service_lanes.METHODS))
        variants = [variant["properties"]["method"]["const"] for variant in self.api["$defs"]["LanePortRequest"]["oneOf"]]
        self.assertEqual(variants, sorted(service_lanes.METHODS))
        self.assertTrue(set(self.entries).isdisjoint(AuthorityService.supported_methods.fget(None)))
        self.assertEqual(self.port["since"], "1.1")
        self.assertEqual(service_lanes.API_VERSION, errors.API_VERSION)

    def test_each_method_binding_matches_the_port_arguments_roles_and_presentation(self):
        rows = {row["method"]: row for row in self.table["operations"]}
        for name, method in service_lanes.METHODS.items():
            with self.subTest(method=name):
                entry = self.entries[name]
                params = self.api["$defs"][entry["paramsSchema"]]
                self.assertIs(params["additionalProperties"], False)
                self.assertEqual(set(params["required"]), set(method.required))
                self.assertEqual(set(params["properties"]), set(method.required) | set(method.optional))
                self.assertIn(entry["resultSchema"], self.api["$defs"])
                self.assertEqual(entry["kind"], "read" if method.read else "mutation")
                self.assertEqual(entry["rule"], method.rule)
                if method.read:
                    self.assertEqual((entry["authority"], entry["presentation"]), ("any-client", "none"))
                    continue
                # The role the port checks is the authority of the row it follows; no row is added or changed.
                self.assertEqual(entry["authority"], method.role)
                self.assertEqual(rows[method.rule]["authority"], method.role)
                presentation = "session" if method.session else "session-or-named-human" if method.session_or_human else "optional"
                self.assertEqual(entry["presentation"], presentation)
        record = freeze.load_json(freeze.record_path(errors.API_VERSION))
        for rule in freeze.port_rules(self.port):
            self.assertIn(f"row:{rule}", record["digests"]["items"], rule)
        self.assertIn("mintableRoles", json.dumps(rows["principal.session.mint"]))
        accept = self.entries["lane.park.resolve"]["conditionalAuthorities"]["action"]
        self.assertEqual((accept["equals"], accept["rule"], accept["authority"]), ("accept", "history.accept_out_of_band", "uid-0"))
        self.assertEqual(rows["history.accept_out_of_band"]["authority"], "uid-0")

    def test_the_error_shape_maps_to_exactly_the_frozen_catalog(self):
        self.assertEqual(set(self.api["$defs"]["LaneApiErrorCode"]["enum"]), set(errors.CATALOG))
        self.assertEqual(self.api["$defs"]["LaneApiErrorCode"]["enum"], self.api["$defs"]["ApiError"]["properties"]["code"]["enum"])
        self.assertEqual(set(self.api["$defs"]["LanePortError"]["properties"]["status"]["enum"]), set(batches.EXIT) - {"ok"})

    def test_the_reserved_managed_lane_authority_mode_stays_reserved_and_unused(self):
        # Lane mode is orthogonal to the authority mode: no lane port shape reports authorityMode.
        policy = self.api["$defs"]["EffectivePolicy"]["properties"]["authorityMode"]
        self.assertIn("managed-lane", policy["enum"])
        port_defs = freeze.closure(self.api, freeze.port_seeds(self.port, freeze.INPUT) | freeze.port_seeds(self.port, freeze.OUTPUT))
        self.assertNotIn("EffectivePolicy", port_defs)
        self.assertNotIn("managed-lane", json.dumps([self.api["$defs"][name] for name in port_defs]))


if __name__ == "__main__":
    unittest.main()
