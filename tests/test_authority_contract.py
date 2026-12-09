"""Structural contract coverage; this is not a JSON Schema validator."""

import importlib.resources
import json
import re
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCHEMA_DIR = ROOT / "src" / "starlings" / "schemas"


def load_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def capabilities_fixture_conforms(api, fixture):
    """Check only the JSON Schema keywords used by the Capabilities shape."""
    schema = api["$defs"]["Capabilities"]
    if not isinstance(fixture, dict):
        return False
    if not set(schema["required"]).issubset(fixture):
        return False
    if not schema["additionalProperties"] and not set(fixture).issubset(schema["properties"]):
        return False
    for name, prop in schema["properties"].items():
        if name not in fixture:
            continue
        value = fixture[name]
        if "const" in prop and value != prop["const"]:
            return False
        if "enum" in prop and value not in prop["enum"]:
            return False
        if prop.get("type") == "array":
            if not isinstance(value, list):
                return False
            if prop.get("uniqueItems") and len(value) != len(set(value)):
                return False
            item_schema = prop.get("items", {})
            if "$ref" in item_schema:
                ref_name = item_schema["$ref"].rsplit("/", 1)[-1]
                item_enum = api["$defs"][ref_name].get("enum", [])
                if any(item not in item_enum for item in value):
                    return False
            elif item_schema.get("type") == "string" and any(
                not isinstance(item, str) or len(item) < item_schema.get("minLength", 0)
                for item in value
            ):
                return False
        elif prop.get("type") == "string" and (
            not isinstance(value, str) or len(value) < prop.get("minLength", 0)
        ):
            return False
    return True


class AuthorityContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = load_json(SCHEMA_DIR / "authority-api-v1.json")
        cls.matrix = load_json(SCHEMA_DIR / "protected-operations-v1.json")

    def test_schemas_are_shipped_as_importable_package_resources(self):
        package = importlib.resources.files("starlings").joinpath("schemas")
        for name in ("authority-api-v1.json", "protected-operations-v1.json"):
            with self.subTest(name=name):
                self.assertTrue(package.joinpath(name).is_file())
                self.assertEqual(json.loads(package.joinpath(name).read_text()), load_json(SCHEMA_DIR / name))

    def test_every_mutating_api_method_has_exactly_one_authority_row(self):
        methods = [variant["properties"]["method"]["const"] for variant in self.api["oneOf"]]
        rows = self.matrix["operations"]
        row_methods = [row["method"] for row in rows]
        self.assertEqual(len(methods), len(set(methods)))
        self.assertEqual(len(row_methods), len(set(row_methods)))
        read_methods = [item["method"] for item in self.api["readOnlyMethods"]]
        self.assertEqual(len(read_methods), len(set(read_methods)))
        self.assertFalse(set(row_methods) & set(read_methods))
        self.assertCountEqual(methods, row_methods + read_methods + ["handshake"])
        method_params = {
            method: variant["properties"]["params"]
            for method, variant in zip(methods, self.api["oneOf"])
        }
        for read in self.api["readOnlyMethods"]:
            method = read["method"]
            self.assertEqual(
                method_params[method], {"$ref": f"#/$defs/{read['paramsSchema']}"}, method,
            )
        for row in rows:
            method = row["method"]
            params = method_params[method]
            self.assertIn(row["authority"], self.matrix["authorities"], method)
            self.assertNotEqual(row["authority"], "any-client", method)
            self.assertEqual(set(params["required"]), {"idempotencyKey", "arguments", "expected"})
            self.assertIn(row["requestSchema"], self.api["$defs"])
            arguments = params["properties"]["arguments"]
            argument_refs = (
                {item["$ref"] for item in arguments["oneOf"]}
                if "oneOf" in arguments else {arguments["$ref"]}
            )
            self.assertIn(f"#/$defs/{row['requestSchema']}", argument_refs)
            self.assertTrue(row["rationale"].strip())
            if row["method"] in {"authority.sync", "release.execute"}:
                expected = params["properties"]["expected"]
                expected_refs = {item["$ref"] for item in expected["oneOf"]}
                legacy_arguments, trunk_arguments = (
                    ("authorityMirror", "trunkAuthorityMirror")
                    if row["method"] == "authority.sync"
                    else ("release_execute", "trunk_release_execute")
                )
                legacy_expected = "ExpectedAuthorityMirrorFence"
                trunk_expected = "ExpectedTrunkFence"
                pairs = [
                    (item["properties"]["arguments"]["$ref"], item["properties"]["expected"]["$ref"])
                    for item in params["oneOf"]
                ]
                self.assertEqual(pairs, [
                    (f"#/$defs/{legacy_arguments}", f"#/$defs/{legacy_expected}"),
                    (f"#/$defs/{trunk_arguments}", f"#/$defs/{trunk_expected}"),
                ])
                self.assertEqual(argument_refs, {left for left, _ in pairs})
                self.assertEqual(expected_refs, {right for _, right in pairs})
                self.assertFalse(params["additionalProperties"])
                for name in (legacy_arguments, trunk_arguments, legacy_expected, trunk_expected):
                    self.assertFalse(self.api["$defs"][name]["additionalProperties"], name)
                self.assertEqual(set(self.api["$defs"][legacy_expected]["required"]), {
                    "resourceVersion", "policyDigest", "policySource", "releaseRef",
                    "expectedLocalReleaseObjectId", "stagingRef", "expectedLocalStagingObjectId",
                    "expectedUpstreamReleaseObjectId", "expectedUpstreamStagingObjectId", "provenanceDigest",
                })
                self.assertEqual(set(self.api["$defs"][trunk_expected]["required"]), {
                    "resourceVersion", "policyDigest", "policySource", "topology", "targetRef",
                    "expectedLocalTargetObjectId", "expectedUpstreamTargetObjectId", "provenanceDigest",
                })
                continue
            if row["method"] in {"authority.publish", "authority.discard"}:
                expected = params["properties"]["expected"]
                expected_refs = {item["$ref"] for item in expected["oneOf"]}
                expected_arguments = (
                    {"#/$defs/authorityMirror", "#/$defs/trunkAuthorityMirror"}
                    if row["method"] == "authority.publish"
                    else {"#/$defs/authorityDiscard", "#/$defs/trunkAuthorityDiscard"}
                )
                self.assertEqual(argument_refs, expected_arguments)
                self.assertEqual(expected_refs, {
                    "#/$defs/ExpectedAuthorityMirrorFence", "#/$defs/ExpectedTrunkFence",
                })
                self.assertFalse(params["additionalProperties"])
                for name in (
                    *(ref.rsplit("/", 1)[1] for ref in expected_arguments),
                    "ExpectedAuthorityMirrorFence", "ExpectedTrunkFence",
                ):
                    self.assertFalse(self.api["$defs"][name]["additionalProperties"], name)
            if row["method"] in {
                "task.handoff", "review.record", "candidate.stage", "candidate.refresh",
                "release.open", "release.enqueue", "release.advance", "promotion.promote",
                "plan.create", "run.start", "approval.create", "approval.revoke", "authority.sync", "authority.publish", "release.execute",
                "policy.trust", "recovery.reconcile", "recovery.resolve", "authority.discard",
                "provenance.baseline.set", "history.accept_out_of_band", "delegation.mint",
            }:
                expected = params["properties"]["expected"]
                if row["method"] == "recovery.reconcile":
                    expected_schema = self.api["$defs"][expected["$ref"].split("/")[-1]]
                    variants = [set(self.api["$defs"][item["$ref"].split("/")[-1]]["required"])
                                for item in expected_schema["oneOf"]]
                    self.assertIn({"resourceVersion", "policyDigest", "journalDigest", "refDigest"}, variants)
                    self.assertIn({"resourceVersion", "expectedRef", "expectedObjectId"}, variants)
                    continue
                if row["method"] == "recovery.resolve":
                    required = set(self.api["$defs"][expected["$ref"].split("/")[-1]]["required"])
                    self.assertTrue({"resourceVersion", "policyDigest", "journalDigest", "refDigest",
                                     "promotionDigest", "expectedRef", "expectedObjectId"}.issubset(required))
                    continue
                if "oneOf" in expected:
                    legacy_branch = next(
                        item for item in expected["oneOf"]
                        if item["$ref"] == "#/$defs/ExpectedAuthorityMirrorFence"
                    )
                    required = set(legacy_branch.get(
                        "required", self.api["$defs"]["ExpectedAuthorityMirrorFence"]["required"]
                    ))
                else:
                    required = set(expected["required"])
                if row["method"] == "history.accept_out_of_band":
                    self.assertTrue({
                        "resourceVersion", "expectedRef", "expectedLocalObjectId",
                        "expectedOtherObjectId", "expectedBaselineRecordId",
                        "expectedParkExpectedHead", "expectedParkObservedHead",
                    }.issubset(required))
                elif row["method"] in {"authority.sync", "authority.publish", "authority.discard"}:
                    self.assertTrue({
                        "resourceVersion", "policyDigest", "policySource", "releaseRef",
                        "expectedLocalReleaseObjectId", "stagingRef", "expectedLocalStagingObjectId",
                        "expectedUpstreamReleaseObjectId", "expectedUpstreamStagingObjectId",
                        "provenanceDigest",
                    }.issubset(required))
                elif row["method"] == "release.execute":
                    self.assertEqual(required, {
                        "resourceVersion", "policyDigest", "policySource", "releaseRef",
                        "expectedLocalReleaseObjectId", "stagingRef", "expectedLocalStagingObjectId",
                        "expectedUpstreamReleaseObjectId", "expectedUpstreamStagingObjectId",
                        "provenanceDigest",
                    })
                elif row["method"] == "policy.trust":
                    self.assertEqual(required, {"expectedRef", "expectedObjectId"})
                else:
                    self.assertTrue({"resourceVersion", "expectedRef", "expectedObjectId"}.issubset(required))
                if row["method"] in {"task.handoff", "review.record", "candidate.refresh", "plan.create", "run.start", "approval.create", "approval.revoke", "promotion.promote", "delegation.mint"}:
                    self.assertIn("candidateId", required)

    def test_tier_a_protected_authority_choices_are_encoded(self):
        rows = {row["method"]: row["authority"] for row in self.matrix["operations"]}
        uid_zero = {
            "policy.trust", "signer.initialize", "signer.rotate", "authority.upgrade",
            "state.restore", "authority.import", "provenance.baseline.set",
            "history.accept_out_of_band", "authority.discard", "deputy.claim.approve",
            "authority.protection.configure", "role.grant", "authority.mode.configure",
        }
        self.assertTrue(uid_zero.issubset(rows))
        self.assertTrue(all(rows[name] == "uid-0" for name in uid_zero))
        self.assertEqual(rows["principal.session.mint"], "coordinator")
        self.assertEqual(rows["delegation.mint"], "coordinator")
        self.assertEqual(rows["delegation.revoke"], "grantor-or-uid-0")
        self.assertEqual(rows["test_weakening.approve"], "distinct_approver_role")
        self.assertEqual(rows["test_weakening.revoke"], "distinct_approver_role")
        self.assertEqual(rows["contract_break.approve"], "distinct_approver_role")
        self.assertEqual(rows["intake.garbage_collect"], "service_policy")
        self.assertEqual(rows["plan.create"], "policy_role")
        self.assertEqual(self.matrix["operations"][[row["method"] for row in self.matrix["operations"]].index("delegation.mint")]["requestSchema"], "delegationMint")
        self.assertEqual(self.matrix["operations"][[row["method"] for row in self.matrix["operations"]].index("release.execute")]["requestSchema"], "release_execute")
        self.assertEqual(self.matrix["policyMayRaiseTo"], "uid-0")
        bypass_methods = {"candidate.stage", "promotion.promote", "release.execute"}
        actual_bypass = {row["method"] for row in self.matrix["operations"] if "allowUnprotected" in row.get("conditionalAuthorities", {})}
        self.assertEqual(actual_bypass, bypass_methods)
        api_methods = {variant["properties"]["method"]["const"]: variant for variant in self.api["oneOf"] if "properties" in variant}
        for method in bypass_methods:
            params = api_methods[method]["properties"]["params"]["properties"]
            if method == "release.execute":
                self.assertIn("#/$defs/release_execute", {
                    item["$ref"] for item in params["arguments"]["oneOf"]
                })
                self.assertEqual(self.api["$defs"]["release_execute"]["properties"]["allowUnprotected"]["type"], "boolean")
            else:
                self.assertEqual(params["allowUnprotected"]["type"], "boolean")
            row = next(item for item in self.matrix["operations"] if item["method"] == method)
            self.assertEqual(row["conditionalAuthorities"]["allowUnprotected"]["authority"], "uid-0")
            self.assertEqual(row["conditionalAuthorities"]["allowUnprotected"]["scope"], "single-operation")
        methods = {v["properties"]["method"]["const"]: v for v in self.api["oneOf"]}
        plan = methods["plan.create"]["properties"]["params"]
        self.assertEqual(plan["properties"]["arguments"]["$ref"], "#/$defs/planCreate")
        self.assertEqual(plan["properties"]["expected"]["$ref"], "#/$defs/ExpectedPlanFence")
        cancel = methods["run.cancel"]["properties"]["params"]
        self.assertEqual(cancel["properties"]["arguments"]["$ref"], "#/$defs/runCancel")
        self.assertEqual(cancel["properties"]["expected"]["$ref"], "#/$defs/ExpectedRunCancelFence")
        self.assertEqual(methods["run.start"]["properties"]["params"]["properties"]["expected"]["$ref"], "#/$defs/ExpectedRunFence")
        promotion = methods["promotion.promote"]["properties"]["params"]
        self.assertEqual(promotion["properties"]["arguments"]["$ref"], "#/$defs/promotion")
        self.assertEqual(promotion["properties"]["expected"]["$ref"], "#/$defs/PromotionExpectedFence")
        self.assertEqual(set(self.api["$defs"]["promotion"]["required"]), {"planId"})
        self.assertNotIn("receiptId", self.api["$defs"]["promotion"]["required"])
        self.assertEqual(self.api["$defs"]["promotion"]["properties"]["leaseSeconds"]["maximum"], 86400)
        self.assertIn("promotion.fence.get", {item["method"] for item in self.api["readOnlyMethods"]})
        self.assertEqual(methods["plan.create"]["properties"]["params"]["properties"]["arguments"]["$ref"], "#/$defs/planCreate")
        self.assertEqual(set(self.api["$defs"]["ExpectedRunCancelFence"]["required"]), {"expectedRunFingerprint"})
        self.assertIn("evidenceRefs", self.api["$defs"]["Operation"]["properties"])
        evidence_types = {item["properties"]["type"]["const"] for item in self.api["$defs"]["EvidenceRef"]["oneOf"]}
        self.assertIn("promotion", evidence_types)
        self.assertEqual(len(evidence_types), 5)
        for operation in ("test_weakening.approve", "contract_break.approve"):
            self.assertTrue(self.matrix["distinctApproverRoles"][operation]["audited"])
            self.assertEqual(self.matrix["distinctApproverRoles"][operation]["distinctFrom"], "every_author_principal")

    def test_handoff_request_and_resource_fixtures_are_representable(self):
        handoff = next(
            variant for variant in self.api["oneOf"]
            if variant["properties"]["method"]["const"] == "task.handoff"
        )
        argument_ref = handoff["properties"]["params"]["properties"]["arguments"]["$ref"]
        argument_name = argument_ref.rsplit("/", 1)[1]
        argument_schema = self.api["$defs"][argument_name]
        fixture = {
            "taskId": "task-17", "candidateId": "candidate:sha256-abc",
            "head": "c4f11f0000000000000000000000000000000000", "reviewRequestId": "review-17", "expectedVersion": 4,
        }
        self.assertTrue(set(argument_schema["required"]).issubset(fixture))
        self.assertTrue(set(fixture).issubset(argument_schema["properties"]))
        self.assertFalse(argument_schema["additionalProperties"])
        self.assertTrue(all(isinstance(value, str) and value for value in fixture.values() if not isinstance(value, int)))
        expected = handoff["properties"]["params"]["properties"]["expected"]
        self.assertEqual(expected["$ref"], "#/$defs/ExpectedFence")
        self.assertEqual(set(expected["required"]), {"resourceVersion", "expectedRef", "expectedObjectId", "candidateId"})
        self.assertIn("resourceVersion", self.api["$defs"]["ExpectedFence"]["required"])
        self.assertTrue(re.fullmatch(self.api["$defs"]["ExpectedFence"]["properties"]["expectedObjectId"]["pattern"][1:-1], fixture["head"]))

        resources = self.api["$defs"]
        for name in (
            "EffectivePolicy", "Capabilities", "Principal", "Assignment", "Dependency",
            "Lane", "Candidate", "Review", "Operation", "Release", "Receipt", "AuditRecord",
        ):
            self.assertEqual(resources[name]["type"], "object")
            self.assertFalse(resources[name]["additionalProperties"])
            self.assertTrue(resources[name]["required"])

    def test_close_fence_and_mode_specific_uid_zero_rule_are_explicit(self):
        close = next(v for v in self.api["oneOf"] if v["properties"]["method"]["const"] == "release.close")
        expected = close["properties"]["params"]["properties"]["expected"]
        self.assertTrue({"resourceVersion", "expectedRef", "expectedObjectId"}.issubset(expected["required"]))
        rules = self.matrix["modeRules"]
        self.assertIn("kernel-authenticated peer UID 0", rules["enforced"]["uid-0"])
        self.assertIn("omit numeric UID", rules["cooperative"]["uid-0"])
        self.assertIn("capability-advertised", rules["cooperative"]["uid-0"])
        self.assertIn("unsupported", rules["cooperative"]["availability"])
        self.assertEqual(rules["cooperative"]["auditResult"], "not_enforced_cooperative")
        self.assertNotIn("uid", rules["cooperative"])
        self.assertIn("within each mode", rules["parity"])

    def test_service_mode_is_server_bound_and_not_client_selectable(self):
        methods = {v["properties"]["method"]["const"]: v for v in self.api["oneOf"]}
        for name, variant in methods.items():
            if name == "authority.mode.configure":
                continue
            self.assertNotIn("serviceMode", variant["properties"])
            self.assertNotIn("mode", variant["properties"])
            self.assertNotIn("deploymentMode", variant["properties"])
            params = variant["properties"].get("params", {}).get("properties", {})
            self.assertNotIn("serviceMode", params)
            self.assertNotIn("mode", params)
            self.assertNotIn("deploymentMode", params)
        handshake = self.api["$defs"]["HandshakeParams"]
        self.assertNotIn("serviceMode", handshake["properties"])
        self.assertNotIn("deploymentMode", handshake["properties"])
        self.assertNotIn("desiredCapabilities", handshake["properties"])
        self.assertEqual(methods["authority.mode.configure"]["properties"]["params"]["properties"]["arguments"]["$ref"], "#/$defs/modeConfiguration")
        mode_row = next(row for row in self.matrix["operations"] if row["method"] == "authority.mode.configure")
        self.assertEqual(mode_row["authority"], "uid-0")
        self.assertIn("enforced-context-only", mode_row["availability"])
        self.assertIn("legacy_compat_default", self.matrix["modeBinding"]["legacyBootstrap"]["modeSource"])
        config = self.api["$defs"]["DeploymentModeConfiguration"]
        self.assertIn("legacy_compat_default", config["properties"]["modeSource"]["enum"])
        self.assertIn("modeGeneration", self.api["$defs"]["AuthorityEvaluation"]["required"])
        self.assertIn("modeConfigurationDigest", self.api["$defs"]["AuthorityEvaluation"]["required"])
        self.assertIn("fails closed", self.matrix["modeBinding"]["enforcedStartup"])
        self.assertIn("root-owned", self.matrix["modeBinding"]["enforcedStartup"])
        self.assertIn("not tamper-resistant", self.matrix["modeBinding"]["cooperativeConfig"])
        self.assertEqual(self.matrix["modeBinding"]["requestContextIncludes"], ["deploymentMode", "modeGeneration", "modeConfigurationDigest"])
        self.assertIn("modeConfigurationDigest", self.api["$defs"]["Capabilities"]["required"])
        self.assertEqual(self.api["$defs"]["DeploymentModeConfiguration"]["allOf"][0]["then"]["properties"]["deploymentMode"]["const"], "cooperative")
        self.assertIn("configDigest", self.api["$defs"]["DeploymentModeConfiguration"]["required"])

    def test_capabilities_supported_methods_is_required_typed_and_unique(self):
        capabilities = self.api["$defs"]["Capabilities"]
        method_schema = self.api["$defs"]["MethodId"]
        declared_methods = {
            variant["properties"]["method"]["const"]
            for variant in self.api["oneOf"]
            if variant["properties"]["method"]["const"] != "handshake"
        } | {item["method"] for item in self.api["readOnlyMethods"]}
        self.assertIn("supportedMethods", capabilities["required"])
        self.assertEqual(capabilities["properties"]["supportedMethods"], {
            "type": "array",
            "items": {"$ref": "#/$defs/MethodId"},
            "uniqueItems": True,
        })
        self.assertEqual(method_schema, {"type": "string", "enum": sorted(declared_methods)})

        available_fixture = {
            "apiVersion": "1.0",
            "serviceMode": "cooperative",
            "modeGeneration": "generation-1",
            "modeSource": "bootstrap",
            "capabilityIds": ["authority.operations.v1"],
            "unsupported": [],
            "modeConfigurationDigest": "sha256:abc",
            "supportedMethods": ["capabilities.get", "resource.list"],
        }
        self.assertTrue(capabilities_fixture_conforms(self.api, available_fixture))
        missing_methods = available_fixture.copy()
        del missing_methods["supportedMethods"]
        self.assertFalse(capabilities_fixture_conforms(self.api, missing_methods))
        duplicate_methods = available_fixture | {"supportedMethods": ["resource.list", "resource.list"]}
        self.assertFalse(capabilities_fixture_conforms(self.api, duplicate_methods))
        invalid_method = available_fixture | {"supportedMethods": ["method.not.declared"]}
        self.assertFalse(capabilities_fixture_conforms(self.api, invalid_method))

        # A future declaration remains in the contract vocabulary without being advertised here.
        self.assertIn("assignment.create", method_schema["enum"])
        self.assertNotIn("assignment.create", available_fixture["supportedMethods"])

    def test_uid_zero_audit_has_distinct_mode_shapes(self):
        evaluation = self.api["$defs"]["AuthorityEvaluation"]
        self.assertTrue({"rule", "mode", "requiredAuthority", "result", "identitySource"}.issubset(evaluation["required"]))
        self.assertIn("peerUid", evaluation["properties"])
        cooperative_rule = next(rule for rule in evaluation["allOf"] if rule["if"]["properties"]["mode"]["const"] == "cooperative")
        self.assertEqual(cooperative_rule["then"]["properties"]["result"]["const"], "not_enforced_cooperative")
        self.assertIn("peerUid", cooperative_rule["then"]["not"]["required"])
        enforced_rule = next(rule for rule in evaluation["allOf"] if rule["if"]["properties"]["mode"]["const"] == "enforced")
        self.assertIn("peerUid", enforced_rule["then"]["required"])
        observed_uid = enforced_rule["then"]["properties"]["peerUid"]
        self.assertEqual(observed_uid, {"type": "integer", "minimum": 0})
        outcomes = {rule["if"]["properties"]["result"]["const"]: rule for rule in enforced_rule["then"]["allOf"]}
        allowed_uid = outcomes["authorized_enforced"]["then"]["properties"]["peerUid"]["const"]
        denied_uid = outcomes["denied_enforced"]["then"]["properties"]["peerUid"]
        denied_peer = {"mode": "enforced", "requiredAuthority": "uid-0", "result": "denied_enforced", "identitySource": "kernel-peer-uid", "peerUid": 501, "modeGeneration": "17", "modeConfigurationDigest": "sha256:cfg"}
        self.assertGreaterEqual(denied_peer["peerUid"], observed_uid["minimum"])
        self.assertEqual(denied_uid, observed_uid)
        self.assertEqual(allowed_uid, 0)
        self.assertNotEqual(denied_peer["peerUid"], allowed_uid)
        allowed_nonzero = denied_peer.copy()
        allowed_nonzero["result"] = "authorized_enforced"
        self.assertNotEqual(allowed_nonzero["peerUid"], allowed_uid)  # Fails the authorized result's schema const.
        self.assertIn("authorityEvaluations", self.api["$defs"]["AuditRecord"]["required"])

    def test_candidate_and_independent_approval_arguments_bind_exactly(self):
        defs = self.api["$defs"]
        self.assertNotIn("candidateId", defs["candidate_stage"]["required"])
        self.assertEqual(set(defs["candidate_stage"]["required"]), {"batch", "laneIds"})
        candidate_stage = next(item for item in self.api["oneOf"] if item.get("properties", {}).get("method", {}).get("const") == "candidate.stage")
        self.assertTrue({"resourceVersion", "expectedRef", "expectedObjectId"}.issubset(candidate_stage["properties"]["params"]["properties"]["expected"]["required"]))
        self.assertEqual(set(defs["release_enqueue"]["required"]), {"batch", "laneId", "assignmentId"})
        self.assertIn("candidateId", defs["candidate_refresh"]["required"])
        self.assertTrue({"principalId", "operation", "candidateId", "expectedRef", "expectedObjectId", "fenceVersion", "expiresAt"}.issubset(defs["delegationMint"]["required"]))
        approval = defs["independentApproval"]
        self.assertTrue({"candidateId", "expectedRef", "expectedHead"}.issubset(approval["required"]))
        # The server binds the approver and derives authors; the request names neither.
        self.assertFalse({"authors", "approverPrincipalId"} & set(approval["properties"]))
        self.assertEqual(set(approval["properties"]["gate"]["enum"]), {"test-weakening", "contract-break"})

    def test_handshake_and_versioned_result_envelopes_are_typed(self):
        handshake = self.api["$defs"]["HandshakeRequest"]
        self.assertEqual(handshake["properties"]["method"]["const"], "handshake")
        params = self.api["$defs"]["HandshakeParams"]
        self.assertEqual(set(params["required"]), {"apiMajor", "minorRange", "requiredCapabilities"})
        self.assertEqual(params["properties"]["minorRange"]["$ref"], "#/$defs/MinorRange")
        result = self.api["$defs"]["ApiResponse"]["properties"]["result"]
        self.assertEqual(set(result["required"]), {"apiVersion", "schemaId", "data"})
        self.assertEqual(result["properties"]["apiVersion"]["enum"], ["1.0", "1.1"])
        self.assertEqual(result["properties"]["schemaId"]["const"], "urn:starlings:authority-api:1")
        handshake_result = self.api["$defs"]["HandshakeResult"]
        self.assertIn("serviceMode", handshake_result["required"])
        self.assertIn("modeGeneration", handshake_result["required"])
        self.assertIn("modeConfigurationDigest", handshake_result["required"])
        self.assertEqual(handshake_result["properties"]["serviceMode"]["enum"], ["cooperative", "enforced"])
        self.assertEqual(self.api["$defs"]["HandshakeError"]["properties"]["code"]["enum"],
                         ["incompatible_version", "expired_authority"])

    def test_errors_have_stable_codes_and_remediation_fields(self):
        error = self.api["$defs"]["ApiError"]
        codes = set(error["properties"]["code"]["enum"])
        self.assertTrue({
            "policy_denied", "stale_candidate", "stale_review", "failed_check",
            "parked_conflict", "missing_dependency", "expired_authority",
            "ambiguous_publication", "idempotency_conflict", "unsupported",
        }.issubset(codes))
        self.assertEqual(set(error["required"]), {"code", "message", "retryable", "remediation", "apiVersion", "schemaId"})
        self.assertEqual(set(error["properties"]["remediation"]["required"]), {"action"})

    def test_result_artifact_read_is_closed_read_only_and_not_a_protected_mutation(self):
        methods = [item["method"] for item in self.api["readOnlyMethods"]]
        self.assertIn("artifact.read", methods)
        self.assertNotIn("artifact.read", [row["method"] for row in self.matrix["operations"]])
        variant = next(item for item in self.api["oneOf"]
                       if item["properties"]["method"]["const"] == "artifact.read")
        self.assertEqual(variant["properties"]["params"]["$ref"], "#/$defs/ArtifactReadQuery")
        ref = self.api["$defs"]["ArtifactRef"]
        self.assertFalse(ref["additionalProperties"])
        self.assertEqual(set(ref["required"]), {
            "schema", "profile", "kind", "resourceId", "authorityScope", "digest", "byteLength",
        })
        page = self.api["$defs"]["ArtifactPage"]
        self.assertFalse(page["additionalProperties"])
        self.assertEqual(page["properties"]["contentBase64"]["maxLength"], 43692)
        response_data = self.api["$defs"]["ApiResponse"]["properties"]["result"]["properties"]["data"]["anyOf"]
        self.assertIn({"$ref": "#/$defs/ArtifactPage"}, response_data)
        for name in ("Plan", "Run", "ReceiptCheck"):
            self.assertEqual(self.api["$defs"][name]["properties"]["resultArtifact"]["$ref"], "#/$defs/ArtifactRef")

    def test_governance_cli_fences_are_typed_read_only_methods(self):
        methods = {item["method"]: item for item in self.api["readOnlyMethods"]}
        expected = {
            "approval.create.fence.get": ("ResourceQuery", "ApprovalFenceResponse"),
            "approval.revoke.fence.get": ("ResourceQuery", "ApprovalFenceResponse"),
            "candidate.stage.fence.get": ("StageFenceQuery", "StageFenceResponse"),
            "policy.trust.fence.get": ("TrustFenceQuery", "TrustFenceResponse"),
            "release.enqueue.fence.get": ("StageFenceQuery", "StageFenceResponse"),
        }
        for method, (query, response) in expected.items():
            with self.subTest(method=method):
                self.assertEqual(methods[method]["paramsSchema"], query)
                self.assertEqual(methods[method]["responseSchema"], response)
                self.assertNotIn(method, {row["method"] for row in self.matrix["operations"]})
        trust = self.api["$defs"]["ExpectedTrustFence"]
        self.assertEqual(set(trust["required"]), {"expectedRef", "expectedObjectId"})
        self.assertEqual(trust["properties"]["expectedObjectId"]["type"], ["string", "null"])

    def test_recovery_fence_query_includes_one_exact_release_window_selector(self):
        method = next(item for item in self.api["readOnlyMethods"]
                      if item["method"] == "recovery.fence.get")
        self.assertEqual(method["paramsSchema"], "RecoveryFenceQuery")
        query = self.api["$defs"]["RecoveryFenceQuery"]
        windows = [variant for variant in query["oneOf"]
                   if variant.get("properties", {}).get("resourceType", {}).get("const") == "release-window"]
        self.assertEqual(len(windows), 1)
        self.assertFalse(windows[0]["additionalProperties"])
        self.assertEqual(set(windows[0]["required"]), {"resourceType", "windowId"})
        self.assertEqual(windows[0]["properties"]["windowId"]["pattern"],
                         "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")


if __name__ == "__main__":
    unittest.main()
