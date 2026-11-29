"""Typed CLI request-shape tests for explicit managed trunk selection."""

from __future__ import annotations

import unittest
from contextlib import contextmanager
from unittest.mock import patch

from starlings import batches, cli_authority, cli_release, operations
from starlings.cli import parser
from starlings.service import Request, Response


TRUNK_FENCE = {
    "resourceVersion": 3,
    "policyDigest": "a" * 64,
    "policySource": "trusted",
    "topology": "trunk-only",
    "targetRef": "refs/heads/main",
    "expectedLocalTargetObjectId": "b" * 40,
    "expectedUpstreamTargetObjectId": None,
    "provenanceDigest": "c" * 64,
}


class WaitingClient:
    def __init__(self, fence):
        self.fence = fence
        self.calls = []
        self.submitted = None

    def call(self, request):
        self.calls.append(request)
        return Response(True, self.fence)

    def submit(self, request, *, interrupt=None):
        self.submitted = request
        return Response(True, {"status": "accepted"}, operation_handle={
            "id": "op_trunk_cli_test", "method": "release.execute",
            "idempotencyKey": request.idempotency_key, "state": "accepted",
        })


class TrunkReleaseCliTests(unittest.TestCase):
    def test_batch_flag_selects_exact_fence_and_binds_release_request(self):
        args = parser().parse_args(["release", "--batch", "trunk-batch", "--dry-run"])
        client = WaitingClient(TRUNK_FENCE)
        status, data = cli_release.execute(client, args)
        self.assertEqual(status, "pending")
        self.assertIn("operation_handle", data)
        self.assertEqual(client.calls, [Request("authority.fence.get", {"trunkBatch": "trunk-batch"})])
        self.assertEqual(client.submitted.method, "release.execute")
        self.assertEqual(client.submitted.arguments["trunkBatch"], "trunk-batch")
        self.assertEqual(client.submitted.expected, TRUNK_FENCE)

    def test_batch_selector_rejects_legacy_fence_before_submit(self):
        args = parser().parse_args(["release", "--batch", "legacy-batch", "--dry-run"])
        legacy = {"resourceVersion": 0, "releaseRef": "refs/heads/main"}
        client = WaitingClient(legacy)
        with self.assertRaises(batches.Failure) as caught:
            cli_release.execute(client, args)
        self.assertEqual(caught.exception.code, "trunk-batch-required")
        self.assertIsNone(client.submitted)

    def test_legacy_cli_request_still_uses_empty_fence_selector_and_omits_batch(self):
        args = parser().parse_args(["release", "--dry-run"])
        legacy = {
            "resourceVersion": 1, "policyDigest": "a" * 64, "policySource": "trusted",
            "releaseRef": "refs/heads/main", "expectedLocalReleaseObjectId": "b" * 40,
            "stagingRef": "refs/heads/dev", "expectedLocalStagingObjectId": "d" * 40,
            "expectedUpstreamReleaseObjectId": "b" * 40, "expectedUpstreamStagingObjectId": "d" * 40,
            "provenanceDigest": "c" * 64,
        }
        client = WaitingClient(legacy)
        status, _ = cli_release.execute(client, args)
        self.assertEqual(status, "pending")
        self.assertEqual(client.calls, [Request("authority.fence.get", {})])
        self.assertNotIn("trunkBatch", client.submitted.arguments)

    def test_pending_or_ambiguous_provider_result_cannot_be_projected_as_success(self):
        for result in (
                {"state": "pending"}, {"state": "ambiguous"},
                {"state": "published", "provider": {"provider_state": "ambiguous"}},
                {"state": "published", "provider": {"provider_state": "not-applied"}},
        ):
            with self.subTest(result=result), self.assertRaises(batches.Failure) as caught:
                cli_release._reject_unconfirmed_trunk_success(result)
            self.assertEqual(caught.exception.status, "parked")


class TrunkAuthorityCliTests(unittest.TestCase):
    def test_authority_sync_batch_binds_fence_and_operation_request(self):
        args = parser().parse_args(["authority", "sync", "--batch", "trunk-batch"])

        class Client:
            def __init__(self):
                self.calls = []
                self.submitted = None

            def call(self, request):
                self.calls.append(request)
                return Response(True, TRUNK_FENCE)

            def submit(self, request, *, interrupt=None):
                self.submitted = request
                handle = {
                    "id": "op_trunk_authority_sync", "method": "authority.sync",
                    "idempotencyKey": request.idempotency_key,
                    "requestDigest": operations.snapshot_request(request)[1],
                    "state": "accepted",
                }
                return Response(True, handle, operation_handle=handle)

        client = Client()

        @contextmanager
        def client_factory(_args, _method):
            yield client

        with patch("starlings.cli_service_bootstrap.local_resource_client", client_factory):
            status, data = cli_authority.authority(args)
        self.assertEqual(status, "pending")
        self.assertIn("operation_handle", data)
        self.assertEqual(client.calls, [Request("authority.fence.get", {"trunkBatch": "trunk-batch"})])
        self.assertEqual(client.submitted.method, "authority.sync")
        self.assertEqual(client.submitted.arguments["trunkBatch"], "trunk-batch")
        self.assertEqual(client.submitted.expected, TRUNK_FENCE)


if __name__ == "__main__":
    unittest.main()
