"""Public CLI subprocess coverage for authority and provenance ClientPort routes."""

from __future__ import annotations

import json
import base64
import hashlib
import io
import os
from pathlib import Path
import subprocess
import sys
import shutil
import tempfile
import unittest
from unittest.mock import patch

from fixtures import Fixture, Mirror, environment, git
from starlings import batches, verifier
from starlings.policy import parse, render
from starlings import provenance


def _service_config(state, authority, roles=("coordinator", "policy_role", "staging")):
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    config = {
        "schema": 2,
        "authority": str(authority),
        "deploymentMode": "cooperative",
        "modeGeneration": "cli-authority-test-v1",
        "cooperativeRoles": list(roles),
    }
    path = state / "starlings-service.json"
    path.write_text(json.dumps(config, sort_keys=True, separators=(",", ":")) + "\n")
    path.chmod(0o600)


class CliAuthorityTests(unittest.TestCase):
    def cli(self, fixture, *arguments, env_overrides=None):
        env = environment()
        for key in ("STARLINGS_TEST_GUEST_IMAGE", "STARLINGS_TEST_GUEST_ROOT", "STARLINGS_DENYLIST"):
            env.pop(key, None)
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
        env.update(env_overrides or {})
        command = [sys.executable, "-m", "starlings", "--json", *arguments,
                   "--state-dir", str(fixture.state), "--directory", str(fixture.project)]
        result = subprocess.run(command, cwd=Path(__file__).resolve().parents[1], env=env,
                                capture_output=True, text=True, check=False)
        self.assertEqual(result.stderr, "", result.stderr)
        return result.returncode, json.loads(result.stdout)

    def land_mirror_release(self, mirror):
        from starlings import promotion, runner, signer, upstream, verifier

        mirror.commit({"feature.txt": "reviewed staging change\n"})
        with mirror.context() as context:
            self.assertEqual(upstream.sync(context)[0], "ok")
            self.assertEqual(verifier.trust(
                context, str(mirror.authority), mirror.head("dev", mirror.authority),
                "review:mirror-policy",
            )[0], "ok")
            signer.init(context.root)
            batches.prepare(context, "cli-release", ["release"], str(mirror.authority))
            plan = verifier.plan(context, "cli-release", "release")[1]
            run = runner.run(context, plan["plan_id"])[1]
            landed = promotion.promote(context, plan["plan_id"], run["receipt_id"])
            self.assertEqual(landed[0], "ok", landed[1])
            return plan["candidate"]["commit"]

    def test_public_baseline_selection_uses_exact_service_fence_and_honest_cooperative_audit(self):
        fixture = Fixture()
        self.addCleanup(fixture.close)
        with fixture.context():
            pass
        _service_config(fixture.state, fixture.authority)

        code, output = self.cli(
            fixture, "provenance", "baseline", "--target-ref", "refs/heads/dev",
            "--reason", "review:baseline-anchor",
        )

        self.assertEqual(code, 0, output)
        self.assertTrue(output["ok"])
        self.assertEqual(output["data"]["version"], 1)
        self.assertEqual(output["data"]["authorityResult"], "not_enforced_cooperative")
        with fixture.context() as context:
            active = provenance.get_active_baseline(
                context.store, str(fixture.authority), "refs/heads/dev",
            )
        self.assertEqual(active["record"]["baseline_head"], fixture.head("dev"))
        with fixture.context() as context:
            events = [json.loads(row[0]) for row in context.store.connection.execute(
                "SELECT record FROM audit_events WHERE event='provenance-baseline'",
            )]
        self.assertEqual(len(events), 1)
        evaluation = events[0]["authorityEvaluations"][0]
        self.assertEqual(evaluation["result"], "not_enforced_cooperative")
        self.assertNotIn("uid", events[0])
        self.assertNotEqual(events[0]["principalId"], "uid-0")

    def test_public_baseline_refuses_a_head_that_moves_after_its_service_fence(self):
        fixture = Fixture()
        self.addCleanup(fixture.close)
        with fixture.context():
            pass
        _service_config(fixture.state, fixture.authority)
        original = fixture.head("dev")
        alternate = git(
            fixture.authority, "commit-tree", original + "^{tree}", "-p", original,
            "-m", "ordinary host race fixture",
        )
        wrapper_dir = fixture.root / "git-wrapper"
        wrapper_dir.mkdir()
        wrapper = wrapper_dir / "git"
        wrapper.write_text(
            "#!/bin/sh\n"
            "has_target=0\n"
            "for arg in \"$@\"; do [ \"$arg\" = refs/heads/dev ] && has_target=1; done\n"
            "\"$STARLINGS_TEST_REAL_GIT\" \"$@\"\n"
            "status=$?\n"
            "[ $status -eq 0 ] || exit $status\n"
            "if [ $has_target -eq 1 ] && [ ! -e \"$STARLINGS_TEST_RACE_MARKER\" ]; then\n"
            "  : > \"$STARLINGS_TEST_RACE_MARKER\"\n"
            "  \"$STARLINGS_TEST_REAL_GIT\" --git-dir=\"$STARLINGS_TEST_AUTHORITY\" update-ref refs/heads/dev \"$STARLINGS_TEST_ALTERNATE\" \"$STARLINGS_TEST_ORIGINAL\"\n"
            "fi\n"
            "exit 0\n",
        )
        wrapper.chmod(0o700)
        env = {
            "PATH": str(wrapper_dir) + os.pathsep + os.environ.get("PATH", ""),
            "STARLINGS_TEST_REAL_GIT": shutil.which("git"),
            "STARLINGS_TEST_AUTHORITY": str(fixture.authority),
            "STARLINGS_TEST_RACE_MARKER": str(fixture.root / "race-applied"),
            "STARLINGS_TEST_ALTERNATE": alternate,
            "STARLINGS_TEST_ORIGINAL": original,
        }

        code, output = self.cli(
            fixture, "provenance", "baseline", "--target-ref", "refs/heads/dev",
            "--reason", "review:stale-fence-fixture", env_overrides=env,
        )

        self.assertEqual(code, 6, output)
        self.assertEqual(output["status"], "stale")
        self.assertEqual(fixture.head("dev"), alternate)
        with fixture.context() as context:
            self.assertEqual(context.store.connection.execute(
                "SELECT COUNT(*) FROM provenance_baselines",
            ).fetchone()[0], 0)
            self.assertEqual(context.store.connection.execute(
                "SELECT COUNT(*) FROM operations WHERE method='provenance.baseline.set'",
            ).fetchone()[0], 0)

    def test_queued_authority_handle_stays_pending_and_wrong_request_key_cannot_complete(self):
        from starlings import cli_authority, operations
        from starlings.cli import parser
        from starlings.service import Response

        fixture = Mirror()
        self.addCleanup(fixture.close)
        with fixture.context():
            pass
        _service_config(fixture.state, fixture.authority)
        args = parser().parse_args([
            "authority", "sync", "--state-dir", str(fixture.state),
            "--directory", str(fixture.project),
        ])

        def queued(_client, request):
            handle = {
                "id": "op_queued_fixture", "method": request.method,
                "idempotencyKey": request.idempotency_key,
                "requestDigest": operations.snapshot_request(request)[1],
                "state": "queued", "terminalOutcome": None,
            }
            return Response(True, handle, operation_handle=handle)

        with patch("starlings.cli_authority._submit", side_effect=queued):
            status, result = cli_authority.authority(args)
        self.assertEqual(status, "pending")
        self.assertEqual(result["operation_handle"]["state"], "queued")
        with fixture.context() as context:
            self.assertEqual(context.store.connection.execute(
                "SELECT COUNT(*) FROM operations WHERE method='authority.sync'",
            ).fetchone()[0], 0)

        def wrong_key(_client, request):
            handle = {
                "id": "op_wrong_key_fixture", "method": request.method,
                "idempotencyKey": "another-request-key",
                "requestDigest": operations.snapshot_request(request)[1],
                "state": "succeeded", "terminalOutcome": {"ok": True, "data": {}},
            }
            return Response(True, {}, operation_handle=handle)

        with patch("starlings.cli_authority._submit", side_effect=wrong_key):
            with self.assertRaisesRegex(batches.Failure, "outcome could not be verified"):
                cli_authority.authority(args)

    def test_terminal_authority_handle_must_match_canonical_request_digest(self):
        from starlings import cli_authority, operations
        from starlings.service import Request, Response

        request = Request("authority.sync", {"leaseSeconds": 90}, {"resourceVersion": 3}, "authority-key")
        _, request_digest, _ = operations.snapshot_request(request)
        reference = {"fixture": "result-artifact"}
        terminal_data = {"resultArtifact": reference}
        payload = {
            "schema": "starlings.owner-result.v1",
            "method": request.method,
            "operationId": "op_authority_digest_fixture",
            "status": "ok",
            "data": {"fixture": "restored"},
            "error": None,
        }
        client = object()
        response_data = dict(terminal_data)

        def response_for(digest):
            handle = {
                "id": payload["operationId"],
                "method": request.method,
                "idempotencyKey": request.idempotency_key,
                "requestDigest": digest,
                "state": "succeeded",
                "terminalOutcome": {"ok": True, "data": terminal_data},
            }
            return Response(True, response_data, operation_handle=handle)

        artifact_reads = []

        def read_result(_client, _reference, _request, _handle):
            artifact_reads.append(True)
            return payload

        with patch("starlings.cli_authority._read_owner_result", side_effect=read_result):
            with self.assertRaisesRegex(batches.Failure, "could not be verified") as failure:
                cli_authority._authority_complete(client, response_for("0" * 64), request)
        self.assertEqual(failure.exception.code, "operation_handle_invalid")
        self.assertEqual(artifact_reads, [])

        with patch("starlings.cli_authority._read_owner_result", side_effect=read_result):
            status, result = cli_authority._authority_complete(
                client, response_for(request_digest), request,
            )
        self.assertEqual(status, "ok")
        self.assertEqual(result, payload["data"])
        self.assertEqual(len(artifact_reads), 1)

    def test_prior_authority_result_artifact_cannot_complete_a_new_operation(self):
        from starlings import cli_authority, operations
        from starlings.cli import parser
        from starlings.service import Response

        mirror = Mirror()
        self.addCleanup(mirror.close)
        with mirror.context():
            pass
        _service_config(mirror.state, mirror.authority)
        code, previous = self.cli(mirror, "authority", "sync")
        self.assertEqual(code, 0, previous)
        with mirror.context() as context:
            terminal = json.loads(context.store.connection.execute(
                "SELECT terminal_json FROM operations WHERE method='authority.sync' ORDER BY created DESC LIMIT 1",
            ).fetchone()[0])
        prior_data = terminal["data"]
        prior_reference = prior_data["resultArtifact"]
        args = parser().parse_args([
            "authority", "sync", "--state-dir", str(mirror.state),
            "--directory", str(mirror.project),
        ])

        def prior_artifact(_client, request):
            handle = {
                "id": "op_new_authority_request", "method": request.method,
                "idempotencyKey": request.idempotency_key,
                "requestDigest": operations.snapshot_request(request)[1],
                "state": "succeeded",
                "terminalOutcome": {"ok": True, "data": prior_data},
            }
            self.assertEqual(prior_data["resultArtifact"], prior_reference)
            return Response(True, prior_data, operation_handle=handle)

        with patch("starlings.cli_authority._submit", side_effect=prior_artifact):
            with self.assertRaisesRegex(batches.Failure, "could not be verified") as failure:
                cli_authority.authority(args)
        self.assertEqual(failure.exception.code, "owner_result_unavailable")

    def test_public_mirror_sync_initializes_only_after_accepted_owner_and_restores_full_result(self):
        mirror = Mirror()
        self.addCleanup(mirror.close)
        with mirror.context():
            pass
        _service_config(mirror.state, mirror.authority)
        self.assertFalse(mirror.authority.exists())

        code, output = self.cli(mirror, "authority", "sync", "--owner", "fixture-lease", "--lease-seconds", "90")

        self.assertEqual(code, 0, output)
        self.assertTrue(output["ok"])
        self.assertTrue(mirror.authority.exists())
        data = output["data"]
        self.assertTrue(data["first_use"])
        self.assertEqual(data["authority_heads"]["dev"], mirror.head("dev", mirror.authority))
        with mirror.context() as context:
            row = context.store.connection.execute(
                "SELECT method,request_json,principal_id FROM operations ORDER BY created DESC LIMIT 1",
            ).fetchone()
            request = json.loads(row["request_json"])
            self.assertEqual(row["method"], "authority.sync")
            self.assertEqual(request["arguments"], {"leaseSeconds": 90, "owner": "fixture-lease"})
            self.assertEqual(row["principal_id"], "cooperative-local-owner")

    def test_public_publish_preserves_the_full_legacy_owner_result(self):
        mirror = Mirror()
        self.addCleanup(mirror.close)
        expected_release = self.land_mirror_release(mirror)
        _service_config(mirror.state, mirror.authority)

        code, output = self.cli(mirror, "authority", "publish", "--owner", "publish-lease", "--lease-seconds", "120")

        self.assertEqual(code, 0, output)
        result = output["data"]
        self.assertTrue(result["published"])
        self.assertEqual(result["state"], "published")
        self.assertEqual(result["commit"], expected_release)
        self.assertEqual(mirror.head("main"), expected_release)
        self.assertEqual(mirror.head("dev"), expected_release)
        with mirror.context() as context:
            request = json.loads(context.store.connection.execute(
                "SELECT request_json FROM operations WHERE method='authority.publish' ORDER BY created DESC LIMIT 1",
            ).fetchone()[0])
        self.assertEqual(request["arguments"], {"leaseSeconds": 120, "owner": "publish-lease"})

    def test_public_discard_forwards_force_and_restores_its_full_owner_result(self):
        mirror = Mirror()
        self.addCleanup(mirror.close)
        promoted = self.land_mirror_release(mirror)
        _service_config(mirror.state, mirror.authority)

        code, output = self.cli(
            mirror, "authority", "discard", "--force", "--owner", "discard-lease",
            "--lease-seconds", "75",
        )

        self.assertEqual(code, 0, output)
        self.assertEqual([item["commit"] for item in output["data"]["discarded"]], [promoted])
        self.assertEqual(mirror.head("main", mirror.authority), mirror.head("main"))
        self.assertEqual(mirror.head("dev", mirror.authority), mirror.head("dev"))
        self.assertEqual(git(mirror.authority, "rev-parse", f"refs/discarded/{promoted}"), promoted)
        with mirror.context() as context:
            request = json.loads(context.store.connection.execute(
                "SELECT request_json FROM operations WHERE method='authority.discard' ORDER BY created DESC LIMIT 1",
            ).fetchone()[0])
        self.assertEqual(request["arguments"], {
            "force": True, "leaseSeconds": 75, "owner": "discard-lease",
        })

    def test_public_publish_keeps_ambiguous_readback_parked_without_replaying(self):
        mirror = Mirror()
        self.addCleanup(mirror.close)
        self.land_mirror_release(mirror)
        _service_config(mirror.state, mirror.authority)
        real_git = shutil.which("git")
        alternate = mirror.root / "alternate"
        git(mirror.root, "clone", "--quiet", "--branch", "main", str(mirror.upstream), str(alternate))
        (alternate / "alternate.txt").write_text("divergent upstream update\n")
        git(alternate, "add", "alternate.txt")
        git(alternate, "commit", "--quiet", "-m", "divergent upstream update")
        divergent = git(alternate, "rev-parse", "HEAD")
        git(mirror.upstream, "fetch", str(alternate), f"{divergent}:refs/heads/alternate-holder")
        wrapper_dir = mirror.root / "git-wrapper"
        wrapper_dir.mkdir()
        wrapper = wrapper_dir / "git"
        wrapper.write_text(
            "#!/bin/sh\n"
            "has_push=0\n"
            "for arg in \"$@\"; do [ \"$arg\" = push ] && has_push=1; done\n"
            "\"$STARLINGS_TEST_REAL_GIT\" \"$@\"\n"
            "status=$?\n"
            "[ $status -eq 0 ] || exit $status\n"
            "if [ $has_push -eq 1 ]; then\n"
            "  \"$STARLINGS_TEST_REAL_GIT\" --git-dir=\"$STARLINGS_TEST_UPSTREAM\" update-ref refs/heads/main \"$STARLINGS_TEST_DIVERGENT\"\n"
            "  \"$STARLINGS_TEST_REAL_GIT\" --git-dir=\"$STARLINGS_TEST_UPSTREAM\" update-ref refs/heads/dev \"$STARLINGS_TEST_DIVERGENT\"\n"
            "  exit 1\n"
            "fi\n"
            "exit 0\n",
        )
        wrapper.chmod(0o700)
        environment = {
            "PATH": str(wrapper_dir) + os.pathsep + os.environ.get("PATH", ""),
            "STARLINGS_TEST_REAL_GIT": real_git,
            "STARLINGS_TEST_UPSTREAM": str(mirror.upstream),
            "STARLINGS_TEST_DIVERGENT": divergent,
        }

        code, output = self.cli(mirror, "authority", "publish", env_overrides=environment)

        self.assertEqual(code, 7, output)
        self.assertFalse(output["ok"])
        self.assertEqual(output["status"], "failed")
        self.assertEqual(output["error"]["code"], "publish-unconfirmed", output)
        self.assertEqual(output["error"]["data"]["publication_state"], "ambiguous")
        with mirror.context() as context:
            operations = context.store.connection.execute(
                "SELECT COUNT(*) FROM operations WHERE method='authority.publish'",
            ).fetchone()[0]
            row = context.store.connection.execute(
                "SELECT state,terminal_json FROM operations WHERE method='authority.publish'",
            ).fetchone()
        self.assertEqual(operations, 1)
        self.assertEqual(row["state"], "failed")
        self.assertIn("ambiguous", row["terminal_json"])

    def test_public_reviewed_out_of_band_acceptance_uses_park_projection(self):
        mirror = Mirror()
        self.addCleanup(mirror.close)
        with mirror.context():
            pass
        _service_config(mirror.state, mirror.authority)
        code, sync = self.cli(mirror, "authority", "sync")
        self.assertEqual(code, 0, sync)
        base = mirror.head("dev", mirror.authority)
        code, baseline = self.cli(
            mirror, "provenance", "baseline", "--target-ref", "refs/heads/dev",
            "--reason", "review:initial-mirror-baseline",
        )
        self.assertEqual(code, 0, baseline)
        endpoint = mirror.commit({"reviewed.txt": "external change\n"}, branch="dev")
        code, parked = self.cli(mirror, "authority", "sync")
        self.assertNotEqual(code, 0, parked)
        with mirror.context() as context:
            park = provenance.active_park(context.store, str(mirror.authority), "refs/heads/dev")
        self.assertEqual((park["expected_head"], park["observed_head"]), (base, endpoint))

        code, accepted = self.cli(
            mirror, "provenance", "accept-history", "--target-ref", "refs/heads/dev",
            "--park-id", park["park_id"], "--source-direction", "upstream",
            "--review", "review:external-merge", "--evidence-ref", "evidence:" + "a" * 64,
        )

        self.assertEqual(code, 0, accepted)
        self.assertEqual(accepted["data"]["record"]["evidence_refs"], ["evidence:" + "a" * 64])
        with mirror.context() as context:
            self.assertIsNone(provenance.active_park(context.store, str(mirror.authority), "refs/heads/dev"))
            record = context.store.connection.execute(
                "SELECT source_direction,review_reason,evidence_refs_json FROM provenance_park_resolutions",
            ).fetchone()
            self.assertEqual(record["source_direction"], "upstream")
            self.assertEqual(record["review_reason"], "review:external-merge")
            self.assertEqual(json.loads(record["evidence_refs_json"]), ["evidence:" + "a" * 64])

    def test_public_weakening_self_author_is_refused_without_forging_another_principal(self):
        from test_port_plans import port_source
        from test_service_weakening_read import BASE_GROUPS, WEAK_GROUPS
        from test_verifier import standard_policy

        policy = parse(standard_policy())
        policy["schema"] = 2
        policy["port"] = {"schema": 1, "argv": ["python3", "checks/port.py"]}
        fixture = Fixture(
            policy=render(policy), files={"checks/port.py": port_source(BASE_GROUPS)},
        )
        self.addCleanup(fixture.close)
        with fixture.context() as context:
            self.assertEqual(verifier.trust(
                context, str(fixture.authority), fixture.head("dev"), "review:self-author-fixture",
            )[0], "ok")
            batches.prepare(context, "weakening", ["ledger"], str(fixture.authority))
            assigned = batches.assign(
                context, "weakening", "solo", "ledger", "cooperative-local-owner", [],
            )[1]
            worktree = Path(assigned["worktree"])
            (worktree / "checks" / "port.py").write_text(port_source(WEAK_GROUPS))
            git(worktree, "add", "checks/port.py")
            git(worktree, "commit", "--quiet", "-m", "remove one checked group")
            head = git(worktree, "rev-parse", "HEAD")
            batches.handoff(context, "weakening", "solo", head, "review:self-author-change", [])
            batches.assemble(context, "weakening", "ledger")
            batches.freeze(context, "weakening", "ledger")
            batches.stage(context, "weakening", ["ledger"])
            status, planned = verifier.plan(context, "weakening", "staging")
            self.assertEqual(status, "ok", planned)
            plan_id = planned["plan_id"]
            connection = context.store.connection
            comparison = verifier.stored_weakening_comparison(connection, plan_id)
            self.assertIsNotNone(comparison)
            self.assertIn("cooperative-local-owner", comparison.authors)

        _service_config(
            fixture.state, fixture.authority,
            roles=("coordinator", "policy_role", "staging", "distinct_approver_role"),
        )
        before = None
        with fixture.context() as context:
            before = context.store.connection.execute(
                "SELECT COUNT(*) FROM test_weakening_approvals",
            ).fetchone()[0]

        code, output = self.cli(
            fixture, "test-weakening", "approve", plan_id,
            "--review", "review:self-author-refusal",
        )

        self.assertEqual(code, 5, output)
        self.assertFalse(output["ok"])
        self.assertEqual(output["error"]["code"], "policy_denied")
        with fixture.context() as context:
            after = context.store.connection.execute(
                "SELECT COUNT(*) FROM test_weakening_approvals",
            ).fetchone()[0]
            operation = context.store.connection.execute(
                "SELECT principal_id,method FROM operations ORDER BY created DESC LIMIT 1",
            ).fetchone()
        self.assertEqual(after, before)
        self.assertEqual(operation["principal_id"], "cooperative-local-owner")
        self.assertEqual(operation["method"], "test_weakening.approve")


class AuthorityCliArtifactCoherenceTests(unittest.TestCase):
    """Protocol-fake ClientPort cases through the real CLI parser and dispatcher."""

    def run_fake(self, *, response_ok, owner_status=None, owner_code=None,
                 artifact_status="ok", artifact_error_status=None,
                 artifact_error_code="fixture-owner-error"):
        from contextlib import contextmanager
        from starlings.cli import main
        from starlings.errors import ApiError
        from starlings.operations import snapshot_request
        from starlings.service import Response

        class FakePort:
            def __init__(self):
                self.payload = None
                self.reference = None

            def call(self, request):
                if request.method == "authority.fence.get":
                    return Response(True, {
                        "resourceVersion": 0, "policyDigest": "a" * 64,
                        "policySource": "local", "releaseRef": "refs/heads/main",
                        "expectedLocalReleaseObjectId": None,
                        "stagingRef": "refs/heads/dev", "expectedLocalStagingObjectId": None,
                        "expectedUpstreamReleaseObjectId": "b" * 40,
                        "expectedUpstreamStagingObjectId": "c" * 40,
                        "provenanceDigest": "d" * 64,
                    })
                if request.method != "artifact.read" or request.arguments.get("reference") != self.reference:
                    return Response(False, error=ApiError.create("invalid_request"))
                content = json.dumps(
                    {"schema": 1, "profile": "legacy_cooperative",
                     "kind": "authority.sync.result", "resourceId": self.reference["resourceId"],
                     "authorityScope": self.reference["authorityScope"], "payload": self.payload},
                    sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                ).encode("ascii")
                if hashlib.sha256(content).hexdigest() != self.reference["digest"]:
                    return Response(False, error=ApiError.create("invalid_request"))
                return Response(True, {"reference": self.reference, "offset": 0,
                                       "contentBase64": base64.b64encode(content).decode("ascii"),
                                       "nextCursor": None})

            def submit(self, request, *, interrupt=None):
                operation_id = "op_protocol_fake_001"
                self.payload = {
                    "schema": "starlings.owner-result.v1", "method": request.method,
                    "operationId": operation_id, "status": artifact_status,
                    "data": {"state": "fixture"}, "error": None,
                }
                if artifact_error_status is not None:
                    self.payload["error"] = {
                        "status": artifact_error_status, "code": artifact_error_code,
                        "message": "fixture owner error",
                    }
                envelope = {
                    "schema": 1, "profile": "legacy_cooperative",
                    "kind": "authority.sync.result",
                    "resourceId": "authority-" + "e" * 64,
                    "authorityScope": "sha256:" + "f" * 64,
                    "payload": self.payload,
                }
                encoded = json.dumps(envelope, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
                self.reference = {
                    key: envelope[key] for key in (
                        "schema", "profile", "kind", "resourceId", "authorityScope",
                    )
                }
                self.reference.update({"digest": hashlib.sha256(encoded).hexdigest(), "byteLength": len(encoded)})
                if response_ok:
                    data = {"status": "ok", "state": "fixture", "resultArtifact": self.reference}
                    handle = {
                        "id": operation_id, "method": request.method,
                        "idempotencyKey": request.idempotency_key,
                        "requestDigest": snapshot_request(request)[1], "state": "succeeded",
                        "terminalOutcome": {"ok": True, "data": data},
                    }
                    return Response(True, data, operation_handle=handle)
                details = {"ownerStatus": owner_status, "ownerCode": owner_code,
                           "resultArtifact": self.reference}
                error = ApiError.create("stale_candidate", details=details)
                handle = {
                    "id": operation_id, "method": request.method,
                    "idempotencyKey": request.idempotency_key,
                    "requestDigest": snapshot_request(request)[1], "state": "failed",
                    "terminalOutcome": {"ok": False, "error": error.to_dict()},
                }
                return Response(False, error=error, operation_handle=handle)

        client = FakePort()

        @contextmanager
        def trusted_factory(*_args, **_kwargs):
            yield client

        with tempfile.TemporaryDirectory(prefix="starlings-cli-protocol-fake-") as root:
            stdout, stderr = io.StringIO(), io.StringIO()
            with patch("starlings.cli_service_bootstrap.local_resource_client", trusted_factory), \
                    patch("sys.stdout", stdout), patch("sys.stderr", stderr):
                code = main(["--json", "authority", "sync", "--state-dir", root, "--directory", root])
            return code, json.loads(stdout.getvalue()), stderr.getvalue()

    def test_success_terminal_requires_owner_status_ok(self):
        code, output, stderr = self.run_fake(
            response_ok=True, artifact_status="stale",
        )
        self.assertEqual(stderr, "")
        self.assertEqual((code, output.get("status"), output.get("error", {}).get("code")),
                         (5, "parked", "owner_result_unavailable"), output)

    def test_failed_terminal_rejects_owner_error_that_claims_ok(self):
        code, output, stderr = self.run_fake(
            response_ok=False, owner_status="stale", owner_code="service-fence",
            artifact_status="ok", artifact_error_status="ok",
        )
        self.assertEqual(stderr, "")
        self.assertEqual((code, output.get("status"), output.get("error", {}).get("code")),
                         (5, "parked", "owner_result_unavailable"), output)

    def test_coherent_failed_owner_result_preserves_stale_exit(self):
        code, output, stderr = self.run_fake(
            response_ok=False, owner_status="stale", owner_code="service-fence",
            artifact_status="stale", artifact_error_status="stale",
            artifact_error_code="service-fence",
        )
        self.assertEqual(stderr, "")
        self.assertEqual(code, 6, output)
        self.assertEqual(output["status"], "stale")
        self.assertEqual(output["error"]["code"], "service-fence")

    def test_failed_terminal_requires_owner_code_to_match_artifact_error(self):
        code, output, stderr = self.run_fake(
            response_ok=False, owner_status="stale", owner_code="service-fence",
            artifact_status="stale", artifact_error_status="stale",
            artifact_error_code="different-code",
        )
        self.assertEqual(stderr, "")
        self.assertEqual((code, output.get("status"), output.get("error", {}).get("code")),
                         (5, "parked", "owner_result_unavailable"), output)


if __name__ == "__main__":
    unittest.main()
