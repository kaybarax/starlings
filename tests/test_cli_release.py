"""Owner-backed integration coverage for the public release adapter seam."""

from __future__ import annotations

from argparse import Namespace
import json
import unittest
from unittest.mock import patch

from fixtures import Mirror
from starlings import batches, cli_release, signer, upstream, verifier
from starlings.service import AuthorityContext, AuthorityService, InProcessClient, ModeConfiguration


def service_context(principal="release-adapter-fixture"):
    mode = ModeConfiguration.bootstrap({
        "deploymentMode": "cooperative", "modeGeneration": "cli-release-fixture",
        "modeConfigurationDigest": "sha256:" + "a" * 64,
    })
    return AuthorityContext(
        mode, principal_id=principal, roles=frozenset({"staging", "policy_role"}),
        local_state_owner=True,
    )


def arguments(**values):
    defaults = {
        "dry_run": True, "publish": False, "lease_seconds": 67,
        "allow_unprotected": False, "timeout": 15, "approve": None,
        "owner": "release-cli-trace",
    }
    defaults.update(values)
    return Namespace(**defaults)


class ReleaseAdapterClientTests(unittest.TestCase):
    def make(self, *, checks=None, files=None):
        mirror = Mirror(checks=checks)
        self.addCleanup(mirror.close)
        mirror.commit(files or {"feature.txt": "release this\n"})
        with mirror.context() as context:
            upstream.sync(context, mirror.authority)
            verifier.trust(
                context, str(mirror.authority), mirror.head("dev", mirror.authority),
                "review:policy",
            )
            signer.init(context.root)
        context = mirror.context()
        self.addCleanup(context.close)
        service = AuthorityService(context, service_context(), mirror.authority)
        return mirror, context, service, InProcessClient(service)

    def test_real_clientport_dry_run_reads_full_result_and_keeps_trace_label_non_authoritative(self):
        mirror, context, service, client = self.make()
        status, result = cli_release.execute(client, arguments())
        self.assertEqual(status, "ok")
        self.assertEqual(result["state"], "verified")
        self.assertIn("check", result["steps"])
        self.assertEqual(mirror.head("main", mirror.authority), mirror.head("main"))
        self.assertEqual(context.store.connection.execute("SELECT count(*) FROM promotions").fetchone()[0], 0)
        operation = context.store.connection.execute(
            "SELECT id,request_json FROM operations WHERE method='release.execute'",
        ).fetchone()
        request = json.loads(operation["request_json"])
        self.assertEqual(request["arguments"]["ownerLabel"], "release-cli-trace")
        self.assertEqual(request["expected"], cli_release._plain(request["expected"]))
        window = context.store.connection.execute(
            "SELECT id FROM release_windows WHERE operation_id=?", (operation["id"],),
        ).fetchone()
        intents = [json.loads(row["record"]) for row in context.store.connection.execute(
            "SELECT record FROM audit_events WHERE operation_id=? AND event='intent'", (operation["id"],),
        )]
        binding = next(
            item["expected"]["leaseBinding"] for item in intents
            if item.get("expected", {}).get("releaseWindowId") == window["id"]
        )
        self.assertEqual(binding["owner"], operation["id"])
        self.assertNotEqual(operation["id"], request["arguments"]["ownerLabel"])
        self.assertEqual(service.authority_context.principal_id, "release-adapter-fixture")

    def test_real_clientport_failure_restores_original_owner_error_from_artifact(self):
        _mirror, context, _service, client = self.make(
            checks={"unit": ["python3", "-c", "raise SystemExit(9)"]},
        )
        with self.assertRaises(batches.Failure) as caught:
            cli_release.execute(client, arguments(dry_run=False))
        self.assertEqual(caught.exception.status, "failed")
        self.assertEqual(caught.exception.code, "checks-failed")
        self.assertIn("release stopped at run [checks-failed]", caught.exception.message)
        self.assertIsInstance(caught.exception.data, dict)
        self.assertEqual(caught.exception.data["stopped_at"], "run")
        self.assertEqual(context.store.connection.execute("SELECT count(*) FROM promotions").fetchone()[0], 0)

    def test_large_release_owner_failure_is_reassembled_from_multiple_authenticated_pages(self):
        _mirror, _context, _service, client = self.make()

        class RecordingClient:
            def __init__(self, delegate):
                self.delegate = delegate
                self.artifact_pages = 0
                self.artifact_bytes = None

            def call(self, request):
                if request.method == "artifact.read":
                    self.artifact_pages += 1
                return self.delegate.call(request)

            def submit(self, request, *, interrupt=None):
                response = self.delegate.submit(request, interrupt=interrupt)
                if response.data and response.data.get("resultArtifact"):
                    self.artifact_bytes = response.data["resultArtifact"]["byteLength"]
                elif response.error and response.error.details:
                    reference = response.error.details.get("resultArtifact")
                    if reference:
                        self.artifact_bytes = reference["byteLength"]
                return response

        recording = RecordingClient(client)
        partial = {"summary": "x" * 50_000, "confirmed": ["sync", "plan"]}
        failure = batches.Failure("blocked", "owner_fixture", "owner's exact message", partial)
        with patch("starlings.service_release.release.release", side_effect=failure):
            with self.assertRaises(batches.Failure) as caught:
                cli_release.execute(recording, arguments())
        self.assertEqual(caught.exception.status, "blocked")
        self.assertEqual(caught.exception.code, "owner_fixture")
        self.assertEqual(caught.exception.message, "owner's exact message")
        self.assertEqual(caught.exception.data, partial)
        self.assertGreater(recording.artifact_bytes, 32 * 1024)
        self.assertGreater(recording.artifact_pages, 1)

    def test_fence_drift_between_read_and_submit_remains_stale(self):
        mirror, context, service, client = self.make()

        class MoveBeforeSubmit:
            def call(self, request):
                return client.call(request)

            def submit(self, request, *, interrupt=None):
                mirror.commit({"outside.txt": "move accepted authority fence\n"}, branch="dev")
                return client.submit(request, interrupt=interrupt)

        with self.assertRaises(batches.Failure) as caught:
            cli_release.execute(MoveBeforeSubmit(), arguments())
        self.assertEqual(caught.exception.status, "stale")
        self.assertEqual(caught.exception.code, "stale_candidate")
        self.assertEqual(context.store.connection.execute("SELECT count(*) FROM release_windows").fetchone()[0], 0)
        self.assertEqual(service.authority_context.principal_id, "release-adapter-fixture")

    def test_request_options_are_forwarded_without_client_identity_fields(self):
        _mirror, _context, _service, client = self.make()
        cli_release.execute(client, arguments(
            dry_run=False, publish=True, timeout=7, lease_seconds=91,
            approve="review:release", allow_unprotected=True, owner="trace-91",
        ))
        operation = _context.store.connection.execute(
            "SELECT request_json FROM operations WHERE method='release.execute'",
        ).fetchone()
        request = json.loads(operation["request_json"])
        self.assertEqual(request["arguments"], {
            "releaseMode": "publish", "leaseSeconds": 91, "allowUnprotected": True,
            "timeoutSeconds": 7, "approvalReview": "review:release", "ownerLabel": "trace-91",
        })
        forbidden = {"principalId", "principal", "actor", "roles", "uid", "by"}
        self.assertFalse(forbidden.intersection(request["arguments"]))


if __name__ == "__main__":
    unittest.main()
