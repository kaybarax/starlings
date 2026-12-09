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

import test_verifier as tv
from starlings import (
    audit, batches, errors, promotion, release, release_windows, runner, signer, upstream, verifier,
)
from test_promotion import gated_policy
from starlings.policy import parse, render
from starlings.service import AuthorityContext, AuthorityService, ModeConfiguration, Request


DOCS = Path(__file__).resolve().parents[1] / "docs"

# Append-only: one entry per freeze record ever published. Never edit or
# remove an entry; a new API version adds a new record file and a new entry.
PINNED_RECORDS = {
    "1.0": "sha256:5c3fd9af905dde33c825b14f8e67193b2432f95bbacc59664e03f6830716a1d3",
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
        self.assertEqual(freeze.schema_api_version(api), "1.0")
        api["$defs"]["Capabilities"]["properties"]["apiVersion"] = {"const": "1.1"}
        with self.assertRaises(ValueError):
            freeze.schema_api_version(api)
        widened = json.loads(json.dumps(self.api).replace('"apiVersion": {"const": "1.0"}',
                                                          '"apiVersion": {"enum": ["1.0", "1.1"]}'))
        self.assertEqual(freeze.schema_api_version(widened), "1.1")
        self.assertEqual(freeze.frozen_digests(widened, self.table, self.record), self.record["digests"]["items"])

    def test_the_record_is_exactly_what_the_generator_derives(self):
        derived = freeze.build_record(self.api, self.table, self.supported, self.catalog)
        if self.record_path == freeze.record_paths()[0]:
            self.assertEqual(self.record, derived)
        else:
            self.assertEqual({key: value for key, value in self.record.items() if key != "widened"},
                             {key: value for key, value in derived.items() if key != "widened"})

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
        for draft in ("Principal", "Assignment", "Lane", "Review", "AuditRecord", "BundleExport", "Dependency",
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
        seeds = freeze.frozen_seeds(self.api, self.frozen["mutations"], self.frozen["reads"])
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
                    freeze.build_record(self.api, self.table, self.supported, self.catalog, previous=earlier)

    def test_generator_leaves_widened_justification_for_the_reviewer(self):
        earlier = json.loads(json.dumps(self.record))
        earlier["digests"]["items"]["def:Plan"] = "sha256:" + "0" * 64
        record = freeze.build_record(self.api, self.table, self.supported, self.catalog, previous=earlier)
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
            (lambda api: api["$defs"]["ApiError"]["properties"]["message"].__setitem__("maxLength", 256), "upper bound tightened"),
            (lambda api: api["$defs"]["HandshakeParams"]["properties"]["sessionToken"].__setitem__("minLength", 64), "lower bound tightened"),
            (lambda api: api["$defs"]["Capabilities"]["properties"]["modeConfigurationDigest"].__setitem__("type", "string"), "types narrowed"),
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
            api["$defs"]["ApiError"]["properties"]["message"]["maxLength"] = 1024
            api["$defs"]["HandshakeParams"]["properties"]["sessionToken"]["minLength"] = 16
            api["$defs"]["ApiResponse"]["properties"]["result"]["properties"]["data"]["anyOf"].append({"$ref": "#/$defs/Lane"})
        self.assertEqual(self.changed(widen), [])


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
        self.assertEqual(capabilities["apiVersion"], errors.API_VERSION)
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


if __name__ == "__main__":
    unittest.main()
