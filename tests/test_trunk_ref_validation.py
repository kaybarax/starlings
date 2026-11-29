from __future__ import annotations

import hashlib
import json
import re
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fixtures import Fixture, git, policy_text
from starlings import audit, batches, provenance, release_windows, service_authority
from starlings import service_quality, service_release, service_weakening_read, topology, trunk_proof, verifier
from starlings import service_promotion
from starlings.contracts import Candidate, TrunkCandidate, TrunkCandidateInputs
from starlings.policy import valid_branch_name
from starlings.refs import MAX_PHYSICAL_REF_CODEPOINTS, valid_heads_ref
from starlings.service import AuthorityContext, AuthorityService, ModeConfiguration, Request


def _managed_policy(target):
    return {
        "schema": 2,
        "managed": {"schema": 1, "topology": "trunk-only", "target": target},
        "authority": {"mode": "local-bare"},
    }


def _physical(raw):
    return "refs/heads/" + raw


def _proof(target):
    return trunk_proof.encode_landing_proof(
        authority="fictional-authority", repository="fixture-project", target=target,
        old="a" * 40, new="b" * 40, tree="c" * 40,
        parents=("a" * 40, "d" * 40), window_id="window-1",
        operation_id="operation-1", promotion_id="promotion-1",
        plan_id="approval-plan:" + "1" * 64, candidate_id="candidate:" + "2" * 64,
        input_id="trunk-candidate-inputs:" + "3" * 64, input_digest="3" * 64,
        trunk_candidate_id="trunk-candidate:" + "4" * 64,
        trunk_candidate_digest="4" * 64, policy_digest="5" * 64,
        proof_kind="approval-authorization", proof_id="approval-authorization:" + "6" * 64,
    )


class _FakeStore:
    def __init__(self, row):
        self._row = row
        self._operation_lock = threading.RLock()
        self.connection = self

    def execute(self, sql, _params=()):
        if "FROM batches WHERE name=?" in sql:
            return _FakeRows([self._row])
        return _FakeRows([])


class _FakeRows(list):
    def fetchone(self):
        return self[0] if self else None


class TrunkRefValidationTests(unittest.TestCase):
    def test_raw_policy_names_project_without_aliasing_and_round_trip_every_record_layer(self):
        raw_names = (
            "main", "team/release", "refs/heads/team/trunk", "release+blue",
            "equipe-été", "nested/" + "/".join(("a" * 100, "b" * 100, "c" * 60)),
        )
        for raw in raw_names:
            with self.subTest(raw=raw):
                self.assertTrue(valid_branch_name(raw))
                target = _physical(raw)
                self.assertEqual(topology.managed_target_ref(_managed_policy(raw)), target)
                self.assertTrue(valid_heads_ref(target))
                self.assertTrue(service_promotion._ref(target))
                self.assertEqual(json.loads(_proof(target))["target"], target)
                provenance._authority_ref("fictional-authority", target)

                base = "a" * 40
                tree = "c" * 40
                core = Candidate("fixture-project", "fictional-authority", target, base, (), tree, base)
                inputs = TrunkCandidateInputs(
                    authority="fictional-authority", batch="fixture-batch", repository="fixture-project",
                    topology="trunk-only", target=target, window_id="window-1", window_opened=1,
                    base=base, policy_digest="5" * 64, author_name="Fixture", author_email="fixture@example.invalid",
                    lane_tips=(("lane", base),), closure_json='{"available":false}',
                    git_version="git version 2.54.0", merge_algorithm="ort", object_format="sha1",
                )
                candidate = TrunkCandidate(
                    inputs.id, inputs.id.partition(":")[2], "fictional-authority", "fixture-project",
                    target, base, True,
                    json.dumps(core.to_dict(), sort_keys=True, separators=(",", ":")), None, tree,
                )
                self.assertEqual(inputs.target, target)
                self.assertEqual(candidate.target, target)

    def test_raw_policy_rule_stays_stricter_than_physical_git_heads_ref_rule(self):
        self.assertFalse(valid_branch_name("-bad"))
        self.assertTrue(valid_heads_ref("refs/heads/-bad"))
        self.assertTrue(service_promotion._ref("refs/heads/-bad"))
        self.assertTrue(service_quality._ref("refs/heads/-bad"))
        self.assertFalse(valid_heads_ref("refs/heads/@"))
        self.assertTrue(service_weakening_read._accepted_target_ref("refs/starlings/legacy internal marker"))
        self.assertFalse(service_weakening_read._accepted_target_ref("refs/heads/bad name"))

        legacy = {
            "resourceVersion": 1, "policyDigest": "1" * 64, "policySource": "local",
            "releaseRef": "refs/heads/-bad", "stagingRef": "refs/heads/main",
            "expectedLocalReleaseObjectId": None, "expectedLocalStagingObjectId": None,
            "expectedUpstreamReleaseObjectId": "2" * 40, "expectedUpstreamStagingObjectId": "3" * 40,
            "provenanceDigest": "4" * 64,
        }
        self.assertTrue(service_release._valid_expected(legacy))
        self.assertIsNone(service_authority.validate(
            SimpleNamespace(authority="/fictional/authority.git"),
            Request("authority.sync", {}, legacy, "legacy-ref-compatibility-key"),
            check_fence=False,
        ))

    def test_malformed_git_refs_are_rejected_by_every_ref_guard(self):
        malformed = (
            "refs/heads/", "refs/heads/bad name", "refs/heads/bad..name",
            "refs/heads/a//b", "refs/heads/.bad", "refs/heads/bad.lock",
            "refs/heads/a@{b", "refs/heads/a\\b", "refs/heads/bad\x7f",
        )
        for target in malformed:
            with self.subTest(target=target):
                self.assertFalse(valid_heads_ref(target))
                self.assertFalse(service_quality._ref(target))
                self.assertFalse(service_weakening_read._accepted_target_ref(target))
                with self.assertRaises(ValueError):
                    provenance._authority_ref("fictional-authority", target)
                with self.assertRaises(ValueError):
                    _proof(target)

    def test_transport_bound_is_total_unicode_codepoints_and_checked_before_candidate_work(self):
        # Multi-component names keep every component below common filesystem
        # filename limits while placing the complete physical ref at 513 code points.
        raw = "/".join(("a" * 100, "b" * 100, "c" * 100, "d" * 100, "e" * 98))
        target = _physical(raw)
        self.assertEqual(len(target), MAX_PHYSICAL_REF_CODEPOINTS + 1)
        self.assertTrue(valid_branch_name(raw))
        with self.assertRaisesRegex(ValueError, "512 Unicode code points"):
            topology.managed_target_ref(_managed_policy(raw))

        base = "a" * 40
        inputs = TrunkCandidateInputs(
            authority="fictional-authority", batch="fixture-batch", repository="fixture-project",
            topology="trunk-only", target=target, window_id="window-1", window_opened=1,
            base=base, policy_digest="5" * 64, author_name="Fixture", author_email="fixture@example.invalid",
            lane_tips=(("lane", base),), closure_json='{"available":false}',
            git_version="git version 2.54.0", merge_algorithm="ort", object_format="sha1",
        )
        # The legacy records preserve historical parsing; the managed projection
        # is the early boundary before release/candidate construction.
        self.assertEqual(inputs.target, target)
        self.assertFalse(service_release._valid_expected({
            "resourceVersion": 1, "policyDigest": "1" * 64, "policySource": "trusted",
            "topology": "trunk-only", "targetRef": target,
            "expectedLocalTargetObjectId": None, "expectedUpstreamTargetObjectId": None,
            "provenanceDigest": "2" * 64,
        }, trunk=True))

        digest = hashlib.sha256(json.dumps(_managed_policy(raw), sort_keys=True).encode()).hexdigest()
        policy = _managed_policy(raw)
        row = {"authority": "/fictional/authority.git", "policy": json.dumps(policy, sort_keys=True), "policy_digest": digest}
        store = _FakeStore(row)

        class FakeAuthority(str):
            def exists(self):
                return True
        service = SimpleNamespace(
            authority=FakeAuthority("/fictional/authority.git"),
            context=SimpleNamespace(store=store, root=Path("/fictional/state")),
        )
        with patch.object(service_authority.verifier, "current_trust", return_value={"seq": 1, "digest": digest}), \
                patch.object(service_authority.verifier, "trusted_policy", return_value=policy), \
                patch.object(service_authority.gitops, "ref_value") as ref_read:
            response = service_authority.fence(service, Request(
                "authority.fence.get", {"trunkBatch": "fixture-batch"},
            ))
        self.assertFalse(response.ok)
        self.assertEqual(response.error.code, "invalid_request")
        ref_read.assert_not_called()

    def test_actual_service_trunk_fence_and_release_validator_preserve_exact_target(self):
        raw = "refs/heads/team/trunk"
        target = _physical(raw)
        policy = _managed_policy(raw)
        source = json.dumps(policy, sort_keys=True)
        digest = hashlib.sha256(source.encode()).hexdigest()
        row = {"authority": "/fictional/authority.git", "policy": source, "policy_digest": digest}
        store = _FakeStore(row)
        service = SimpleNamespace(
            authority=SimpleNamespace(__str__=lambda self: "/fictional/authority.git"),
            context=SimpleNamespace(store=store, root=Path("/fictional/state")),
        )
        # Use a string subclass so authority.exists() is an explicit harmless
        # filesystem-free fixture method for this pure service-fence test.
        class FakeAuthority(str):
            def exists(self):
                return True
        service.authority = FakeAuthority("/fictional/authority.git")
        with patch.object(service_authority.verifier, "current_trust", return_value={"seq": 1, "digest": digest}), \
                patch.object(service_authority.verifier, "trusted_policy", return_value=policy), \
                patch.object(service_authority.gitops, "ref_value", return_value="a" * 40) as ref_read:
            response = service_authority.fence(service, Request("authority.fence.get", {"trunkBatch": "fixture-batch"}))
        self.assertTrue(response.ok, response.error)
        self.assertEqual(response.data["targetRef"], target)
        self.assertEqual(ref_read.call_args.args[1], target)
        self.assertTrue(service_release._valid_expected(response.data, trunk=True))

    def test_recovery_window_fence_accepts_nested_ref_over_256_suffix(self):
        raw = "nested/" + "/".join(("a" * 100, "b" * 100, "c" * 60))
        target = _physical(raw)
        fixture = Fixture(policy=policy_text())
        self.addCleanup(fixture.close)
        context = fixture.context()
        self.addCleanup(context.close)
        verifier.trust(context, str(fixture.authority), fixture.head("dev"), "review:ref-validation")
        batches.prepare(context, "batch1", ["ledger"], str(fixture.authority))
        git(fixture.authority, "update-ref", target, fixture.head("dev"))
        mode = ModeConfiguration.bootstrap({
            "deploymentMode": "cooperative", "modeGeneration": "ref-validation",
            "modeConfigurationDigest": "sha256:" + "d" * 64,
        })
        service = AuthorityService(
            context, AuthorityContext(mode, "ref-validation-coordinator", frozenset({"coordinator"})),
            fixture.authority,
        )
        operation = "long-ref-window-owner"
        with audit.scope(context.store, method="release.execute", operation_id=operation,
                         correlation_id="long-ref-window-correlation"):
            window = release_windows.begin(
                context.store, str(fixture.authority), target, operation_id=operation,
                correlation_id="long-ref-window-correlation", request_digest="e" * 64,
                protected_targets=(f"target:{fixture.authority}:{target}",),
            )
        context.store.connection.execute("UPDATE leases SET expires=0")
        response = service.call(Request("recovery.fence.get", {
            "resourceType": "release-window", "windowId": window["id"],
        }))
        self.assertTrue(response.ok, response.error)
        self.assertEqual(response.data["targetRef"], target)

    def test_schema_ref_fields_encode_physical_ref_bound_and_trunk_unions(self):
        schema = json.loads((Path(__file__).parents[1] / "src/starlings/schemas/authority-api-v1.json").read_text())
        refs = []

        def collect(value):
            if isinstance(value, dict):
                if isinstance(value.get("pattern"), str) and value["pattern"].startswith("^refs/heads/"):
                    refs.append(value)
                for child in value.values():
                    collect(child)
            elif isinstance(value, list):
                for child in value:
                    collect(child)
        collect(schema)
        self.assertGreaterEqual(len(refs), 20)
        pattern = re.compile(refs[0]["pattern"])
        self.assertTrue(all(ref["pattern"] == refs[0]["pattern"] and ref["maxLength"] == 512 for ref in refs))
        for ref in ("refs/heads/main", "refs/heads/release+blue", "refs/heads/equipe-été", "refs/heads/-bad"):
            self.assertRegex(ref, pattern)
        for ref in ("refs/heads/bad name", "refs/heads/bad..name", "refs/heads/a//b", "refs/heads/bad.lock"):
            self.assertNotRegex(ref, pattern)

        defs = schema["$defs"]
        self.assertEqual(defs["AuthorityFenceQuery"]["oneOf"][1]["required"], ["trunkBatch"])
        self.assertEqual(defs["ExpectedTrunkFence"]["required"], [
            "resourceVersion", "policyDigest", "policySource", "topology", "targetRef",
            "expectedLocalTargetObjectId", "expectedUpstreamTargetObjectId", "provenanceDigest",
        ])
        methods = {entry["properties"]["method"]["const"]: entry for entry in schema["oneOf"]}
        sync_params = methods["authority.sync"]["properties"]["params"]
        release_params = methods["release.execute"]["properties"]["params"]
        self.assertEqual(sync_params["properties"]["arguments"]["oneOf"][1]["$ref"], "#/$defs/trunkAuthorityMirror")
        self.assertEqual(
            [
                (pair["properties"]["arguments"]["$ref"], pair["properties"]["expected"]["$ref"])
                for pair in sync_params["oneOf"]
            ],
            [
                ("#/$defs/authorityMirror", "#/$defs/ExpectedAuthorityMirrorFence"),
                ("#/$defs/trunkAuthorityMirror", "#/$defs/ExpectedTrunkFence"),
            ],
        )
        self.assertEqual(
            [
                (pair["properties"]["arguments"]["$ref"], pair["properties"]["expected"]["$ref"])
                for pair in release_params["oneOf"]
            ],
            [
                ("#/$defs/release_execute", "#/$defs/ExpectedAuthorityMirrorFence"),
                ("#/$defs/trunk_release_execute", "#/$defs/ExpectedTrunkFence"),
            ],
        )


if __name__ == "__main__":
    unittest.main()
