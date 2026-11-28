"""Owner-backed result snapshot and bounded artifact-page tests."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest.mock import patch

from fixtures import Fixture
from starlings import batches, service_artifacts, signer, verifier
from starlings.policy import preset, render
from starlings.service import AuthorityContext, AuthorityService, InProcessClient, ModeConfiguration, Request
from starlings.operations import MAX_TERMINAL_BYTES
from starlings.service_artifacts import (
    MAX_ARTIFACT_BYTES,
    MAX_PAGE_BYTES,
    ArtifactError,
    ArtifactRef,
    ArtifactStore,
    _validate_managed_stat,
    capture_service_result,
    read_service_result_page,
)


def _policy(checks=None):
    policy = preset("each-lane-release")
    policy["project"] = "artifact-fixture"
    policy["checks"] = dict(checks if checks is not None else {"pass": ["python3", "-c", "pass"]})
    for gate in ("task", "staging", "release"):
        policy["gates"][gate]["checks"] = list(policy["checks"])
    policy["gates"]["staging"]["scope"] = "full"
    return render(policy)


def _service_context(principal="artifact-owner"):
    mode = ModeConfiguration.bootstrap({
        "deploymentMode": "cooperative", "modeGeneration": "artifact-test",
        "modeConfigurationDigest": "sha256:" + "b" * 64,
    })
    return AuthorityContext(mode, principal_id=principal, roles=frozenset({"policy_role"}))


def _stage(fixture):
    with fixture.context() as context:
        verifier.trust(context, str(fixture.authority), fixture.head("dev"), "review:policy")
        signer.init(context.root)
        batches.prepare(context, "b1", ["ledger"], str(fixture.authority))
        assigned = batches.assign(context, "b1", "solo", "ledger", "worker-a", [])[1]
        head = fixture.work(assigned["worktree"], {"ledger.txt": "total = 1\n"}, "change")
        batches.handoff(context, "b1", "solo", head, "review:task", [])
        batches.assemble(context, "b1", "ledger")
        batches.freeze(context, "b1", "ledger")
        batches.stage(context, "b1", ["ledger"])


class ServiceArtifactTests(unittest.TestCase):
    def make_service(self, *, checks=None):
        fixture = Fixture(policy=_policy(checks))
        self.addCleanup(fixture.close)
        _stage(fixture)
        context = fixture.context()
        self.addCleanup(context.close)
        service = AuthorityService(context, _service_context(), fixture.authority)
        return fixture, context, service, InProcessClient(service)

    def plan_request(self, client, key="artifact-plan-key-01"):
        fence = client.call(Request("quality.fence.get", {"batch": "b1", "gate": "staging"}))
        self.assertTrue(fence.ok, fence.error)
        value = fence.data
        return Request(
            "plan.create", {"batch": "b1", "gate": "staging", "candidateId": value["candidateId"]},
            {key: value[key] for key in ("resourceVersion", "expectedRef", "expectedObjectId", "policyDigest", "candidateId")},
            key,
        )

    def start_request(self, plan, *, fresh=False, key="artifact-run-key-01"):
        return Request("run.start", {"planId": plan["planId"], "forceFresh": fresh}, {
            "resourceVersion": 1, "expectedRef": plan["target"],
            "expectedObjectId": plan["candidate"]["commit"], "candidateId": plan["candidate"]["id"],
        }, key)

    def reassemble(self, service, ref, *, resource_id, kind):
        chunks, cursor = [], None
        while True:
            page = read_service_result_page(
                service, ref, resource_id=resource_id, kind=kind, cursor=cursor,
            )
            encoded = base64.b64decode(page.content_base64, validate=True)
            self.assertLessEqual(len(encoded), MAX_PAGE_BYTES)
            self.assertLessEqual(len(page.content_base64), 4 * ((MAX_PAGE_BYTES + 2) // 3))
            chunks.append(encoded)
            cursor = page.next_cursor
            if cursor is None:
                break
        content = b"".join(chunks)
        parsed_ref = ArtifactRef.parse(ref)
        self.assertEqual(len(content), parsed_ref.byte_length)
        self.assertEqual(hashlib.sha256(content).hexdigest(), parsed_ref.digest)
        return content, json.loads(content)

    def test_actual_plan_run_cached_and_fresh_check_results_are_snapshotted(self):
        fixture, context, service, client = self.make_service()
        request = self.plan_request(client)
        planned = client.submit(request)
        self.assertTrue(planned.ok, planned.error)
        plan_ref = planned.data["resultArtifact"]
        self.assertEqual(plan_ref["profile"], "legacy_cooperative")
        content, plan_envelope = self.reassemble(
            service, plan_ref, resource_id=planned.data["planId"], kind="plan.result",
        )
        self.assertEqual(plan_envelope["payload"]["data"]["plan_id"], planned.data["planId"])
        self.assertIn("plan", plan_envelope["payload"]["data"])
        self.assertIn("candidate", plan_envelope["payload"]["data"])
        self.assertIn("schema", plan_envelope["payload"]["data"]["plan"])
        self.assertIn("repository", plan_envelope["payload"]["data"]["candidate"])
        self.assertEqual(plan_envelope["payload"]["data"]["candidate"]["authority"], str(fixture.authority))
        peer_service = AuthorityService(context, _service_context("separate-authorized-principal"), fixture.authority)
        peer_page = read_service_result_page(
            peer_service, plan_ref, resource_id=planned.data["planId"], kind="plan.result",
        )
        self.assertEqual(base64.b64decode(peer_page.content_base64), content[:MAX_PAGE_BYTES])
        other_authority = AuthorityService(context, _service_context("foreign-authority"), fixture.seed)
        with self.assertRaises(ArtifactError) as cross_authority:
            read_service_result_page(
                other_authority, plan_ref, resource_id=planned.data["planId"], kind="plan.result",
            )
        self.assertEqual(cross_authority.exception.code, "artifact_authority_mismatch")
        plan_runs_before_read = context.store.connection.execute("SELECT count(*) FROM runs").fetchone()[0]
        repeated = client.submit(self.plan_request(client, "artifact-plan-key-02"))
        self.assertTrue(repeated.ok, repeated.error)
        _, repeated_envelope = self.reassemble(
            service, repeated.data["resultArtifact"], resource_id=planned.data["planId"], kind="plan.result",
        )
        self.assertTrue(repeated_envelope["payload"]["data"]["repeated"])
        self.assertEqual(repeated.data["planId"], planned.data["planId"])
        self.assertEqual(context.store.connection.execute("SELECT count(*) FROM runs").fetchone()[0], plan_runs_before_read)
        plan_terminal_bytes = context.store.connection.execute(
            "SELECT length(CAST(terminal_json AS BLOB)) FROM operations WHERE id=?",
            (planned.operation_handle["id"],),
        ).fetchone()[0]
        self.assertLess(plan_terminal_bytes, MAX_TERMINAL_BYTES)

        run_request = self.start_request(planned.data)
        fresh = client.submit(run_request)
        self.assertTrue(fresh.ok, fresh.error)
        run_ref = fresh.data["resultArtifact"]
        _, run_envelope = self.reassemble(service, run_ref, resource_id=fresh.data["runId"], kind="run.result")
        self.assertEqual(run_envelope["payload"]["data"]["receipt"]["id"], fresh.data["receiptId"])
        self.assertIn("files", run_envelope["payload"]["data"]["checks"][0])
        self.assertIn("metrics", run_envelope["payload"]["data"]["checks"][0])
        for key in ("logs", "artifacts", "receipt_path", "signature_path"):
            self.assertIn(key, run_envelope["payload"]["data"])
        self.assertIn("schema", run_envelope["payload"]["data"]["receipt"])
        self.assertIn("artifacts", run_envelope["payload"]["data"]["receipt"])

        replay = client.submit(run_request)
        self.assertEqual(replay.operation_handle["id"], fresh.operation_handle["id"])
        self.assertEqual(replay.data["resultArtifact"], run_ref)

        cached = client.submit(self.start_request(planned.data, key="artifact-run-key-02"))
        self.assertTrue(cached.data["reused"])
        _, cached_envelope = self.reassemble(
            service, cached.data["resultArtifact"], resource_id=cached.data["receiptId"], kind="run.result",
        )
        self.assertTrue(cached_envelope["payload"]["data"]["reused"])
        self.assertEqual(cached_envelope["payload"]["data"]["receipt"]["id"], fresh.data["receiptId"])

        run_terminal_bytes = context.store.connection.execute(
            "SELECT length(CAST(terminal_json AS BLOB)) FROM operations WHERE id=?",
            (fresh.operation_handle["id"],),
        ).fetchone()[0]
        self.assertLess(run_terminal_bytes, MAX_TERMINAL_BYTES)

        checked = client.call(Request("receipt.check", {"receiptId": fresh.data["receiptId"]}))
        self.assertTrue(checked.ok, checked.error)
        _, check_envelope = self.reassemble(
            service, checked.data["resultArtifact"], resource_id=fresh.data["receiptId"], kind="receipt.check",
        )
        self.assertEqual(check_envelope["payload"]["data"]["receipt"]["id"], fresh.data["receiptId"])
        fixture.external_commit("dev", "reports.txt", "advanced\n")
        stale = client.call(Request("receipt.check", {"receiptId": fresh.data["receiptId"]}))
        self.assertEqual(stale.data["status"], "stale")
        self.assertNotEqual(stale.data["resultArtifact"]["digest"], checked.data["resultArtifact"]["digest"])

        failed_fixture, _, failed_service, failed_client = self.make_service(
            checks={"broken": ["python3", "-c", "raise SystemExit(1)"]},
        )
        failed_plan = failed_client.submit(self.plan_request(failed_client, "artifact-plan-key-02"))
        self.assertTrue(failed_plan.ok, failed_plan.error)
        failed = failed_client.submit(self.start_request(failed_plan.data, key="artifact-run-key-03"))
        self.assertFalse(failed.ok)
        self.assertEqual(failed.error.code, "failed_check")
        failed_ref = failed.error.details["resultArtifact"]
        _, failed_envelope = self.reassemble(
            failed_service, failed_ref, resource_id=failed.error.details["runId"], kind="run.result",
        )
        self.assertEqual(failed_envelope["payload"]["status"], "failed")
        self.assertEqual(failed_envelope["payload"]["data"]["checks"][0]["status"], "failed")
        self.assertTrue(failed_envelope["payload"]["data"]["receipt"]["id"])

    def test_composite_large_plan4_plan5_snapshot_pages_without_truncation(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = ArtifactStore(Path(temporary) / "state.artifacts", create=True)
            authority = "sha256:" + "c" * 64
            # A fictional but schema-shaped composite includes the schema-3
            # port comparison and later retry/attempt fields without fixing a
            # Plan2/3-only allowlist in the artifact layer.
            payload = {
                "status": "ok",
                "data": {
                    "plan": {
                        "schema": 5, "kind": "Plan", "id": "plan-fixture", "checks": ["lint"],
                        "check_port_run": {
                            "schema": 1, "head_plan": {"steps": ["x" * 2400 for _ in range(18)]},
                            "count_ids": ["check-1"],
                        },
                        "retry_contract": {"max_attempts": 4, "backoff": [1, 2, 4, 8]},
                        "attempts": [{"id": f"attempt-{i}", "artifact": {"digest": "d" * 64}}
                                     for i in range(40)],
                    },
                    "port_comparison": {"base_plan": "b" * 180_000, "head_plan": "h" * 180_000,
                                         "weakening": {"comparisonId": "compare-1", "status": "changed"}},
                },
            }
            ref = store.capture(profile="legacy_cooperative", kind="plan.result",
                                resource_id="plan-fixture", authority_scope=authority, payload=payload)
            self.assertGreater(ref.byte_length, 64 * 1024)
            self.assertLessEqual(ref.byte_length, MAX_ARTIFACT_BYTES)
            pieces, cursor = [], None
            while True:
                page = store.read_page(ref, authority_scope=authority, resource_id="plan-fixture",
                                       kind="plan.result", mode="cooperative", cursor=cursor)
                self.assertLessEqual(len(page.content_base64), 4 * ((MAX_PAGE_BYTES + 2) // 3))
                pieces.append(base64.b64decode(page.content_base64, validate=True))
                cursor = page.next_cursor
                if cursor is None:
                    break
            assembled = b"".join(pieces)
            self.assertEqual(hashlib.sha256(assembled).hexdigest(), ref.digest)
            decoded = json.loads(assembled)["payload"]["data"]
            self.assertEqual(decoded, payload["data"])
            self.assertEqual(decoded["plan"]["retry_contract"]["max_attempts"], 4)
            self.assertEqual(len(decoded["plan"]["attempts"]), 40)

            with self.assertRaises(ArtifactError) as too_large:
                store.capture(profile="legacy_cooperative", kind="plan.result", resource_id="too-big",
                              authority_scope=authority, payload={"value": "x" * MAX_ARTIFACT_BYTES})
            self.assertEqual(too_large.exception.code, "artifact_too_large")

    def test_concurrent_first_producers_share_atomic_cursor_key_and_content_blob(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "state.artifacts"
            authority = "sha256:" + "9" * 64

            def capture(_):
                return ArtifactStore(root, create=True).capture(
                    profile="legacy_cooperative", kind="plan.result", resource_id="same-plan",
                    authority_scope=authority, payload={"plan": {"schema": 5, "checks": ["x"]}},
                )

            with ThreadPoolExecutor(max_workers=8) as pool:
                references = list(pool.map(capture, range(8)))
            self.assertTrue(all(reference == references[0] for reference in references))
            self.assertEqual(len(list((root / "sha256").glob("*/*"))), 1)
            key = root / ".cursor-key"
            self.assertEqual(key.stat().st_size, 32)
            self.assertEqual(key.stat().st_mode & 0o077, 0)

    def test_external_key_alias_that_disappears_after_observation_still_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "state.artifacts"
            ArtifactStore(root, create=True)
            alias = root.parent / "external-key-link"
            os.link(root / ".cursor-key", alias)

            def validate(info, *, directory):
                try:
                    _validate_managed_stat(info, directory=directory)
                except ArtifactError:
                    if not directory and info.st_nlink == 2:
                        alias.unlink()
                    raise

            with patch.object(service_artifacts, "_validate_managed_stat", side_effect=validate):
                with self.assertRaises(ArtifactError) as unsafe:
                    ArtifactStore(root, create=False)
            self.assertEqual(unsafe.exception.code, "artifact_unsafe_metadata")
            self.assertFalse(alias.exists())
            self.assertEqual((root / ".cursor-key").stat().st_nlink, 1)

    def test_second_producer_can_reuse_files_immediately_after_publication(self):
        for observe_key in (True, False):
            with self.subTest(observe_key=observe_key):
                self._assert_immediate_reuse(observe_key)

    def _assert_immediate_reuse(self, observe_key):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "state.artifacts"
            authority = "sha256:" + "9" * 64
            observed = {}
            exclusive_rename = service_artifacts._rename_without_replacement

            def capture(store):
                return store.capture(profile="legacy_cooperative", kind="plan.result",
                                     resource_id="same-plan", authority_scope=authority,
                                     payload={"value": "x" * MAX_PAGE_BYTES})

            def observe(name):
                if name == ".cursor-key":
                    if observe_key:
                        observed["key"] = ArtifactStore(root, create=True)
                elif not observe_key:
                    observed["blob"] = capture(ArtifactStore(root, create=True))

            def rename(directory_fd, source, name):
                exclusive_rename(directory_fd, source, name)
                observe(name)

            with patch.object(service_artifacts, "_rename_without_replacement", side_effect=rename):
                store = ArtifactStore(root, create=True)
                ref = capture(store)
            page = store.read_page(ref, authority_scope=authority, resource_id="same-plan",
                                   kind="plan.result", mode="cooperative")
            if observe_key:
                self.assertIsNotNone(page.next_cursor)
                self.assertEqual(observed["key"].read_page(
                    ref, authority_scope=authority, resource_id="same-plan", kind="plan.result",
                    mode="cooperative", cursor=page.next_cursor,
                ).offset, MAX_PAGE_BYTES)
            else:
                self.assertEqual(observed["blob"], ref)
            self.assertEqual((root / ".cursor-key").stat().st_nlink, 1)
            self.assertEqual((root / "sha256" / ref.digest[:2] / ref.digest).stat().st_nlink, 1)

    def test_nonfinal_symlink_ancestors_are_rejected_for_reads_and_creation(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            parent = base / "real" / "parent"
            parent.mkdir(mode=0o700, parents=True)
            (base / "alias").symlink_to(base / "real", target_is_directory=True)
            alias = base / "alias" / "parent" / "state.artifacts"
            root = parent / "state.artifacts"

            with self.assertRaises(ArtifactError) as unsafe:
                ArtifactStore(alias, create=True)
            self.assertEqual(unsafe.exception.code, "artifact_unsafe_metadata")
            self.assertFalse(root.exists())
            ArtifactStore(root, create=True)
            with self.assertRaises(ArtifactError) as unsafe:
                ArtifactStore(alias, create=False)
            self.assertEqual(unsafe.exception.code, "artifact_unsafe_metadata")

    @unittest.skipUnless(sys.platform == "darwin", "macOS system temp aliases")
    def test_only_fixed_macos_temp_aliases_are_normalized_at_root(self):
        for system_alias in (Path("/tmp"), Path("/var")):
            with self.subTest(alias=system_alias):
                base = system_alias if system_alias == Path("/tmp") else system_alias / "tmp"
                with tempfile.TemporaryDirectory(dir=base) as temporary:
                    root = Path(temporary) / "state.artifacts"
                    ArtifactStore(root, create=True)
                    canonical_root = Path("/private") / root.relative_to("/")
                    self.assertTrue(canonical_root.is_dir())
                    ArtifactStore(canonical_root, create=False)

    def test_incomplete_key_and_corrupt_blob_are_never_replaced(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "state.artifacts"

            def capture():
                return ArtifactStore(root, create=True).capture(
                    profile="legacy_cooperative", kind="plan.result", resource_id="same-plan",
                    authority_scope="sha256:" + "9" * 64, payload={"plan": {"schema": 5}},
                )

            ref = capture()
            blob = root / "sha256" / ref.digest[:2] / ref.digest
            key = root / ".cursor-key"
            key_before = key.read_bytes()
            blob_inode = blob.stat().st_ino
            corrupt_blob = blob.read_bytes().replace(b'"schema":5', b'"schema":4')
            blob.write_bytes(corrupt_blob)
            with self.assertRaises(ArtifactError) as corrupt:
                capture()
            self.assertEqual(corrupt.exception.code, "artifact_corrupt")
            self.assertEqual((blob.stat().st_ino, blob.read_bytes()), (blob_inode, corrupt_blob))
            self.assertEqual(key.read_bytes(), key_before)

            key_inode = key.stat().st_ino
            key.write_bytes(key_before[:-1])
            for create in (False, True):
                with self.assertRaises(ArtifactError) as corrupt:
                    ArtifactStore(root, create=create)
                self.assertEqual(corrupt.exception.code, "artifact_corrupt")
                self.assertEqual((key.stat().st_ino, key.read_bytes()), (key_inode, key_before[:-1]))

    def test_reference_authority_resource_digest_cursor_and_symlink_fences(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "state.artifacts"
            store = ArtifactStore(root, create=True)
            authority = "sha256:" + "d" * 64
            ref = store.capture(profile="legacy_cooperative", kind="run.result", resource_id="run-1",
                                authority_scope=authority, payload={"value": "z" * (MAX_PAGE_BYTES + 5)})
            first = store.read_page(ref, authority_scope=authority, resource_id="run-1", kind="run.result",
                                    mode="cooperative")
            for kwargs in (
                {"authority_scope": "sha256:" + "e" * 64, "resource_id": "run-1", "kind": "run.result"},
                {"authority_scope": authority, "resource_id": "run-2", "kind": "run.result"},
                {"authority_scope": authority, "resource_id": "run-1", "kind": "receipt.check"},
            ):
                with self.assertRaises(ArtifactError):
                    store.read_page(ref, mode="cooperative", **kwargs)
            tampered_cursor = first.next_cursor[:-1] + ("A" if first.next_cursor[-1] != "A" else "B")
            with self.assertRaises(ArtifactError) as bad_cursor:
                store.read_page(ref, authority_scope=authority, resource_id="run-1", kind="run.result",
                                mode="cooperative", cursor=tampered_cursor)
            self.assertIn(bad_cursor.exception.code, {"artifact_invalid_cursor", "artifact_stale_cursor"})
            changed = ref.to_dict()
            changed["digest"] = "f" * 64
            with self.assertRaises(ArtifactError):
                store.read_page(changed, authority_scope=authority, resource_id="run-1", kind="run.result",
                                mode="cooperative")
            with self.assertRaises(ArtifactError) as enforced:
                store.read_page(ref, authority_scope=authority, resource_id="run-1", kind="run.result",
                                mode="enforced")
            self.assertEqual(enforced.exception.code, "artifact_profile_denied")

            blob = root / "sha256" / ref.digest[:2] / ref.digest
            outside = Path(temporary) / "outside"
            outside.write_bytes(blob.read_bytes())
            blob.unlink()
            blob.symlink_to(outside)
            with self.assertRaises(ArtifactError):
                store.read_page(ref, authority_scope=authority, resource_id="run-1", kind="run.result",
                                mode="cooperative")

    def test_private_owner_mode_and_single_link_metadata_are_required(self):
        authority = "sha256:" + "8" * 64

        def new_store(path):
            store = ArtifactStore(path, create=True)
            ref = store.capture(profile="legacy_cooperative", kind="run.result", resource_id="run-meta",
                                authority_scope=authority, payload={"value": "metadata"})
            return store, ref

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "blob-mode.artifacts"
            store, ref = new_store(root)
            blob = root / "sha256" / ref.digest[:2] / ref.digest
            blob.chmod(0o644)
            with self.assertRaises(ArtifactError):
                ArtifactStore(root, create=False).read_page(
                    ref, authority_scope=authority, resource_id="run-meta", kind="run.result", mode="cooperative",
                )
            self.assertEqual(stat.S_IMODE(blob.stat().st_mode), 0o644)

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "blob-link.artifacts"
            _, ref = new_store(root)
            blob = root / "sha256" / ref.digest[:2] / ref.digest
            os.link(blob, Path(temporary) / "blob-alias")
            with self.assertRaises(ArtifactError):
                ArtifactStore(root, create=False).read_page(
                    ref, authority_scope=authority, resource_id="run-meta", kind="run.result", mode="cooperative",
                )

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "key-mode.artifacts"
            _, ref = new_store(root)
            (root / ".cursor-key").chmod(0o644)
            with self.assertRaises(ArtifactError):
                ArtifactStore(root, create=False)
            self.assertEqual(stat.S_IMODE((root / ".cursor-key").stat().st_mode), 0o644)

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "key-link.artifacts"
            _, ref = new_store(root)
            os.link(root / ".cursor-key", Path(temporary) / "key-alias")
            with self.assertRaises(ArtifactError):
                ArtifactStore(root, create=False)

        for directory_name in ("state-root", "root", "sha256", "shard"):
            with self.subTest(directory=directory_name), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary) / "unsafe-dir.artifacts"
                _, ref = new_store(root)
                directory = {
                    "state-root": root.parent,
                    "root": root,
                    "sha256": root / "sha256",
                    "shard": root / "sha256" / ref.digest[:2],
                }[directory_name]
                directory.chmod(0o755)
                with self.assertRaises(ArtifactError):
                    ArtifactStore(root, create=False).read_page(
                        ref, authority_scope=authority, resource_id="run-meta", kind="run.result",
                        mode="cooperative",
                    )
                self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o755)

    def test_synthetic_owner_mismatch_metadata_is_rejected(self):
        fake_stat = SimpleNamespace(st_uid=os.geteuid() + 1)
        with self.assertRaises(ArtifactError) as mismatch:
            _validate_managed_stat(fake_stat, directory=False)
        self.assertEqual(mismatch.exception.code, "artifact_unsafe_metadata")

    def test_enforced_profile_rejection_precedes_storage_access(self):
        mode = SimpleNamespace(deployment_mode="enforced", generation="g", digest="sha256:" + "f" * 64)
        fake = SimpleNamespace(
            authority=Path("/not/consulted"),
            authority_context=SimpleNamespace(mode=mode, principal_id="worker"),
            context=SimpleNamespace(store=SimpleNamespace(path="/no/such/state.db")),
        )
        with self.assertRaises(ArtifactError) as denied:
            capture_service_result(fake, kind="plan.result", resource_id="p1", payload={})
        self.assertEqual(denied.exception.code, "artifact_profile_denied")
        ref = ArtifactRef(1, "legacy_cooperative", "plan.result", "p1", "sha256:" + "1" * 64,
                          "2" * 64, 1)
        with self.assertRaises(ArtifactError) as denied_read:
            read_service_result_page(fake, ref, resource_id="p1", kind="plan.result")
        self.assertEqual(denied_read.exception.code, "artifact_profile_denied")


if __name__ == "__main__":
    unittest.main()
