"""Owner-backed integration coverage for the public release adapter seam."""

from __future__ import annotations

from argparse import Namespace
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unittest
from unittest.mock import patch

from fixtures import Mirror, environment, git
from starlings import batches, cli_release, signer, upstream, verifier
from starlings.service import AuthorityContext, AuthorityService, InProcessClient, ModeConfiguration, Request, Response


def service_context(principal="release-adapter-fixture"):
    mode = ModeConfiguration.bootstrap({
        "deploymentMode": "cooperative", "modeGeneration": "cli-release-fixture",
        "modeConfigurationDigest": "sha256:" + "a" * 64,
    })
    return AuthorityContext(
        mode, principal_id=principal, roles=frozenset({"staging", "policy_role", "coordinator"}),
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


class ReleaseAdapterIdentityTests(unittest.TestCase):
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

    def test_prior_release_artifact_without_this_invocation_handle_is_rejected(self):
        _mirror, context, service, client = self.make()

        class SavingClient:
            def __init__(self, delegate):
                self.delegate = delegate
                self.saved = None

            def call(self, request):
                return self.delegate.call(request)

            def submit(self, request, *, interrupt=None):
                self.saved = self.delegate.submit(request, interrupt=interrupt)
                return self.saved

        saving = SavingClient(client)
        self.assertEqual(cli_release.execute(saving, arguments())[0], "ok")
        prior = saving.saved
        self.assertEqual(prior.operation_handle["state"], "succeeded")

        class MissingHandleClient:
            def call(self, request):
                return client.call(request)

            def submit(self, request, *, interrupt=None):
                return Response(prior.ok, prior.data, prior.error, None)

        with self.assertRaises(batches.Failure) as caught:
            cli_release.execute(MissingHandleClient(), arguments())
        self.assertEqual(caught.exception.status, "parked")
        self.assertEqual(caught.exception.code, "operation_handle_invalid")
        self.assertEqual(context.store.connection.execute(
            "SELECT count(*) FROM operations WHERE method='release.execute'",
        ).fetchone()[0], 1)

    def test_prior_release_artifact_with_mismatched_terminal_handle_is_rejected(self):
        _mirror, context, _service, client = self.make()
        prior = client.submit(Request(
            "release.execute",
            {"releaseMode": "dry-run", "leaseSeconds": 67, "allowUnprotected": False,
             "timeoutSeconds": 15, "ownerLabel": "release-cli-trace"},
            client.call(Request("authority.fence.get", {})).data,
            "cli-release-prior-artifact-test",
        ))
        self.assertTrue(prior.ok, prior.error)
        mismatched = dict(prior.operation_handle)
        mismatched["method"] = "authority.publish"

        class MismatchedHandleClient:
            def call(self, request):
                return client.call(request)

            def submit(self, request, *, interrupt=None):
                return Response(prior.ok, prior.data, prior.error, mismatched)

        with self.assertRaises(batches.Failure) as caught:
            cli_release.execute(MismatchedHandleClient(), arguments())
        self.assertEqual(caught.exception.status, "parked")
        self.assertEqual(caught.exception.code, "operation_handle_invalid")
        self.assertEqual(context.store.connection.execute(
            "SELECT count(*) FROM operations WHERE method='release.execute'",
        ).fetchone()[0], 1)

    def test_owner_failure_requires_terminal_failed_handle_bound_to_its_artifact(self):
        _mirror, _context, _service, client = self.make()
        request = Request(
            "release.execute",
            {"releaseMode": "dry-run", "leaseSeconds": 67, "allowUnprotected": False,
             "timeoutSeconds": 15, "ownerLabel": "release-cli-trace"},
            client.call(Request("authority.fence.get", {})).data,
            "cli-release-terminal-failure-artifact",
        )
        with patch(
                "starlings.service_release.release.release",
                side_effect=batches.Failure("blocked", "owner_fixture", "owner failure", {"partial": True})):
            original = client.submit(request)
        self.assertFalse(original.ok)
        # A typed failure must never be reconstructed from a running, missing,
        # or differently bound terminal operation handle.
        variants = [
            None,
            {},
            {**dict(original.operation_handle), "state": "running", "terminalOutcome": None},
            {**dict(original.operation_handle), "id": "another-operation"},
            {**dict(original.operation_handle), "method": "authority.publish"},
        ]

        for handle in variants:
            with self.subTest(handle=handle):
                class AlteredClient:
                    def call(self, request):
                        return client.call(request)

                    def submit(self, request, *, interrupt=None):
                        selected = dict(handle) if type(handle) is dict else handle
                        if selected is not None and selected.get("id") != "another-operation":
                            selected["idempotencyKey"] = request.idempotency_key
                        return Response(original.ok, original.data, original.error, selected)

                with self.assertRaises(batches.Failure) as caught:
                    cli_release.execute(AlteredClient(), arguments())
                self.assertEqual(caught.exception.status, "parked")

    def test_payload_owner_error_status_must_match_payload_status(self):
        payload = {
            "status": "failed",
            "error": {"code": "failed_check"},
            "ownerError": {
                "status": "blocked", "code": "owner-code",
                "message": "owner message", "data": {"partial": True},
            },
        }
        with self.assertRaises(batches.Failure) as caught:
            cli_release._typed_owner_failure(payload)
        self.assertEqual(caught.exception.code, "artifact_invalid_content")

    def test_accepted_operation_remains_pending_without_synthesizing_a_result(self):
        _mirror, context, _service, client = self.make()

        class AcceptOnlyClient:
            def call(self, request):
                return client.call(request)

            def submit(self, request, *, interrupt=None):
                accepted = client.accept_operation(request)
                handle = accepted.data["operation"]
                return Response(True, handle, operation_handle=handle)

        status, data = cli_release.execute(AcceptOnlyClient(), arguments())
        self.assertEqual(status, "pending")
        self.assertEqual(data["operation_handle"]["method"], "release.execute")
        self.assertEqual(data["operation_handle"]["state"], "accepted")
        self.assertIsNone(data["operation_handle"]["terminalOutcome"])
        self.assertEqual(context.store.connection.execute(
            "SELECT count(*) FROM release_windows",
        ).fetchone()[0], 0)

    def test_unknown_owner_outcome_retains_parked_operation_handle(self):
        _mirror, context, _service, client = self.make()
        from starlings import audit
        with patch(
                "starlings.service_release.release.release",
                side_effect=audit.AuditFailure("fixture owner outcome is uncertain")):
            with self.assertRaises(batches.Failure) as caught:
                cli_release.execute(client, arguments())
        self.assertEqual(caught.exception.status, "parked")
        self.assertEqual(caught.exception.code, "parked_conflict")
        self.assertEqual(caught.exception.data["operationHandle"]["state"], "parked")
        self.assertTrue(caught.exception.data["operationHandle"]["reconciliationRequired"])
        self.assertEqual(context.store.connection.execute(
            "SELECT state FROM operations WHERE method='release.execute'",
        ).fetchone()["state"], "parked")


class PublicReleaseCliTests(unittest.TestCase):
    def make(self, *, approvals=0, checks=None, roles=None, initialize=True):
        mirror = Mirror(approvals=approvals, checks=checks)
        self.addCleanup(mirror.close)
        if initialize:
            mirror.commit({"feature.txt": "release this\n"})
            with mirror.context() as context:
                upstream.sync(context, mirror.authority)
                verifier.trust(
                    context, str(mirror.authority), mirror.head("dev", mirror.authority),
                    "review:policy",
                )
                signer.init(context.root)
        else:
            mirror.commit({"feature.txt": "first-use release candidate\n"})
            with mirror.context():
                pass
        config = {
            "schema": 2,
            "authority": str(mirror.authority),
            "deploymentMode": "cooperative",
            "modeGeneration": "public-release-test",
            "cooperativeRoles": roles or ["policy_role", "staging"],
        }
        path = mirror.state / "starlings-service.json"
        path.write_text(json.dumps(config, sort_keys=True, separators=(",", ":")) + "\n")
        path.chmod(0o600)
        return mirror

    def cli(self, mirror, *arguments, extra_env=None):
        env = environment()
        env.pop("STARLINGS_TEST_GUEST_IMAGE", None)
        env.pop("STARLINGS_TEST_GUEST_ROOT", None)
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
        if extra_env:
            env.update(extra_env)
        command = [
            sys.executable, "-m", "starlings", "release", *arguments,
            "--authority", str(mirror.authority),
            "--state-dir", str(mirror.state),
            "--directory", str(mirror.project),
            "--json",
        ]
        result = subprocess.run(
            command, cwd=Path(__file__).resolve().parents[1], env=env,
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.stderr, "", result.stderr)
        return result.returncode, json.loads(result.stdout)

    @staticmethod
    def operation(mirror):
        with mirror.context() as context:
            row = context.store.connection.execute(
                "SELECT id,principal_id,request_json,state,terminal_json FROM operations "
                "WHERE method='release.execute' ORDER BY created DESC LIMIT 1",
            ).fetchone()
        return row

    def test_public_cli_first_use_syncs_missing_authority_then_reports_untrusted_policy(self):
        mirror = self.make(initialize=False)
        self.assertFalse(mirror.authority.exists())
        code, result = self.cli(mirror, "--dry-run")
        self.assertEqual(code, batches.EXIT["blocked"], result)
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["error"]["code"], "untrusted-policy")
        self.assertTrue(mirror.authority.exists())
        self.assertEqual(mirror.head("dev", mirror.authority), mirror.head("dev"))
        self.assertEqual(self.operation(mirror)["state"], "failed")
        with mirror.context() as context:
            self.assertEqual(context.store.connection.execute("SELECT count(*) FROM promotions").fetchone()[0], 0)

    def test_public_cli_dry_run_verifies_without_landing_or_bypass(self):
        mirror = self.make()
        before_release = mirror.head("main", mirror.authority)
        before_staging = mirror.head("dev", mirror.authority)
        code, result = self.cli(
            mirror, "--dry-run", "--timeout", "9",
            "--owner", "dry-run-trace", "--lease-seconds", "73",
        )
        self.assertEqual(code, batches.EXIT["ok"], result)
        self.assertEqual(result["data"]["state"], "verified")
        self.assertEqual(mirror.head("main", mirror.authority), before_release)
        self.assertEqual(mirror.head("dev", mirror.authority), before_staging)
        operation = self.operation(mirror)
        request = json.loads(operation["request_json"])
        self.assertFalse(request["arguments"]["allowUnprotected"])
        self.assertEqual(request["arguments"]["releaseMode"], "dry-run")
        self.assertEqual(request["arguments"]["timeoutSeconds"], 9)
        self.assertEqual(request["arguments"]["leaseSeconds"], 73)
        self.assertEqual(request["arguments"]["ownerLabel"], "dry-run-trace")
        with mirror.context() as context:
            self.assertEqual(context.store.connection.execute("SELECT count(*) FROM promotions").fetchone()[0], 0)

    def test_public_cli_publishes_approved_release_with_staging_and_coordinator_roles_and_all_flags(self):
        mirror = self.make(approvals=1, roles=["coordinator", "policy_role", "staging"])
        code, result = self.cli(
            mirror, "--publish", "--approve", "review:release",
            "--by", "caller-label-is-not-principal", "--timeout", "12",
            "--owner", "release-trace-label", "--lease-seconds", "77",
        )
        self.assertEqual(code, batches.EXIT["ok"], result)
        self.assertTrue(result["ok"])
        self.assertEqual(result["data"]["state"], "published")
        operation = self.operation(mirror)
        self.assertEqual(operation["state"], "succeeded")
        request = json.loads(operation["request_json"])
        self.assertEqual(operation["principal_id"], "cooperative-local-owner")
        self.assertEqual(request["arguments"], {
            "releaseMode": "publish", "leaseSeconds": 77, "allowUnprotected": False,
            "timeoutSeconds": 12, "approvalReview": "review:release",
            "ownerLabel": "release-trace-label",
        })
        with mirror.context() as context:
            approval = context.store.connection.execute(
                "SELECT by_identity,identity_kind,review FROM approvals",
            ).fetchone()
            self.assertEqual(
                (approval["by_identity"], approval["identity_kind"], approval["review"]),
                ("cooperative-local-owner", "trusted-principal", "review:release"),
            )
            self.assertEqual(context.store.connection.execute(
                "SELECT count(*) FROM promotions WHERE state='landed'",
            ).fetchone()[0], 1)
        self.assertEqual(mirror.head("main", mirror.authority), mirror.head("main"))
        self.assertEqual(mirror.head("dev", mirror.authority), mirror.head("dev"))

    def test_public_cli_role_denial_is_stable_and_does_not_open_a_release_window(self):
        mirror = self.make(roles=["policy_role"])
        code, result = self.cli(mirror, "--dry-run")
        self.assertEqual(code, batches.EXIT["blocked"], result)
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["error"]["code"], "policy_denied")
        self.assertIn("`starlings release --dry-run` needs the `staging` role", result["error"]["message"])
        self.assertEqual(self.operation(mirror), None)
        with mirror.context() as context:
            self.assertEqual(context.store.connection.execute("SELECT count(*) FROM release_windows").fetchone()[0], 0)
            self.assertEqual(context.store.connection.execute("SELECT count(*) FROM promotions").fetchone()[0], 0)

    def test_public_cli_staging_only_publish_is_refused_before_a_release_window(self):
        mirror = self.make(roles=["policy_role", "staging"])
        upstream_main = mirror.head("main")
        with mirror.context() as context:
            journal_before = context.store.connection.execute("SELECT count(*) FROM authority_journal").fetchone()[0]
        code, result = self.cli(mirror, "--publish")
        self.assertEqual(code, batches.EXIT["blocked"], result)
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["error"]["code"], "policy_denied")
        message = result["error"]["message"]
        self.assertIn("release stopped at authorization [policy_denied]", message)
        self.assertIn("`starlings release --publish` needs the `staging` and `coordinator` roles", message)
        self.assertIn("grants no `coordinator` role", message)
        self.assertIn("BLOCKED (exit 5)", message)
        self.assertEqual(result["error"]["data"]["missing_roles"], ["coordinator"])
        self.assertEqual(self.operation(mirror), None)
        self.assertEqual(mirror.head("main"), upstream_main)
        with mirror.context() as context:
            self.assertEqual(context.store.connection.execute("SELECT count(*) FROM release_windows").fetchone()[0], 0)
            self.assertEqual(context.store.connection.execute("SELECT count(*) FROM promotions").fetchone()[0], 0)
            self.assertEqual(context.store.connection.execute("SELECT count(*) FROM authority_journal").fetchone()[0], journal_before)

    def test_public_cli_failed_check_preserves_owner_status_and_no_promotion(self):
        mirror = self.make(checks={"unit": ["python3", "-c", "raise SystemExit(9)"]}, roles=["coordinator", "policy_role", "staging"])
        code, result = self.cli(mirror, "--publish")
        self.assertEqual(code, batches.EXIT["failed"], result)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["error"]["code"], "checks-failed")
        self.assertIn("release stopped at run [checks-failed]", result["error"]["message"])
        self.assertEqual(result["error"]["data"]["stopped_at"], "run")
        with mirror.context() as context:
            self.assertEqual(context.store.connection.execute("SELECT count(*) FROM promotions").fetchone()[0], 0)
            window = context.store.connection.execute("SELECT state,outcome FROM release_windows").fetchone()
            self.assertEqual((window["state"], window["outcome"]), ("closed", "failure"))

    def test_public_cli_stale_fence_is_not_refreshed(self):
        mirror = self.make()
        clone = mirror.root / "race-clone"
        git(mirror.root, "clone", "--quiet", "--branch", "dev", str(mirror.upstream), str(clone))
        (clone / "race.txt").write_text("advance after frozen fence\n")
        git(clone, "add", "race.txt")
        git(clone, "commit", "--quiet", "-m", "prepare external race")
        race_head = git(clone, "rev-parse", "HEAD")
        git(clone, "push", "--quiet", str(mirror.upstream), f"{race_head}:refs/test/release-race")
        wrapper_dir = mirror.root / "git-wrapper"
        wrapper_dir.mkdir()
        trigger = mirror.root / "git-wrapper-trigger"
        wrapper = wrapper_dir / "git"
        wrapper.write_text(
            "#!/bin/sh\n"
            "\"$STARLINGS_TEST_REAL_GIT\" \"$@\"\n"
            "status=$?\n"
            "case \" $* \" in\n"
            "  *\" ls-remote \"*)\n"
            "    if [ ! -e \"$STARLINGS_TEST_TRIGGER\" ]; then\n"
            "      : > \"$STARLINGS_TEST_TRIGGER\"\n"
            "      \"$STARLINGS_TEST_REAL_GIT\" --git-dir=\"$STARLINGS_TEST_UPSTREAM\" update-ref refs/heads/dev \"$STARLINGS_TEST_RACE_HEAD\"\n"
            "    fi\n"
            "    ;;\n"
            "esac\n"
            "exit $status\n",
            encoding="utf-8",
        )
        wrapper.chmod(0o700)
        env = {
            "PATH": str(wrapper_dir) + os.pathsep + os.environ.get("PATH", os.defpath),
            "STARLINGS_TEST_REAL_GIT": shutil.which("git"),
            "STARLINGS_TEST_UPSTREAM": str(mirror.upstream),
            "STARLINGS_TEST_RACE_HEAD": race_head,
            "STARLINGS_TEST_TRIGGER": str(trigger),
        }
        code, result = self.cli(mirror, "--dry-run", extra_env=env)
        self.assertEqual(code, batches.EXIT["stale"], result)
        self.assertEqual(result["status"], "stale")
        self.assertEqual(result["error"]["code"], "stale_candidate")
        self.assertEqual(self.operation(mirror), None)
        self.assertEqual(mirror.head("dev"), race_head)
        with mirror.context() as context:
            self.assertEqual(context.store.connection.execute("SELECT count(*) FROM release_windows").fetchone()[0], 0)

    def test_public_cli_ambiguous_push_retains_durable_window_and_owner_truth(self):
        mirror = self.make(roles=["coordinator", "policy_role", "staging"])
        clone = mirror.root / "race-clone"
        git(mirror.root, "clone", "--quiet", "--branch", "dev", str(mirror.upstream), str(clone))
        (clone / "race.txt").write_text("conflicting upstream after push\n")
        git(clone, "add", "race.txt")
        git(clone, "commit", "--quiet", "-m", "prepare post-push race")
        race_head = git(clone, "rev-parse", "HEAD")
        git(clone, "push", "--quiet", str(mirror.upstream), f"{race_head}:refs/test/release-race")
        wrapper_dir = mirror.root / "git-wrapper"
        wrapper_dir.mkdir()
        trigger = mirror.root / "git-push-trigger"
        push_log = mirror.root / "git-pushes.log"
        wrapper = wrapper_dir / "git"
        wrapper.write_text(
            "#!/bin/sh\n"
            "\"$STARLINGS_TEST_REAL_GIT\" \"$@\"\n"
            "status=$?\n"
            "case \" $* \" in\n"
            "  *\" push \"*)\n"
            "    printf 'push\\n' >> \"$STARLINGS_TEST_PUSH_LOG\"\n"
            "    if [ ! -e \"$STARLINGS_TEST_TRIGGER\" ]; then\n"
            "      : > \"$STARLINGS_TEST_TRIGGER\"\n"
            "      \"$STARLINGS_TEST_REAL_GIT\" --git-dir=\"$STARLINGS_TEST_UPSTREAM\" update-ref refs/heads/dev \"$STARLINGS_TEST_RACE_HEAD\"\n"
            "    fi\n"
            "    ;;\n"
            "esac\n"
            "exit $status\n",
            encoding="utf-8",
        )
        wrapper.chmod(0o700)
        env = {
            "PATH": str(wrapper_dir) + os.pathsep + os.environ.get("PATH", os.defpath),
            "STARLINGS_TEST_REAL_GIT": shutil.which("git"),
            "STARLINGS_TEST_UPSTREAM": str(mirror.upstream),
            "STARLINGS_TEST_RACE_HEAD": race_head,
            "STARLINGS_TEST_TRIGGER": str(trigger),
            "STARLINGS_TEST_PUSH_LOG": str(push_log),
        }
        code, result = self.cli(mirror, "--publish", extra_env=env)
        self.assertEqual(code, batches.EXIT["parked"], result)
        self.assertEqual(result["status"], "parked")
        handle = result["error"]["data"]["operationHandle"]
        self.assertEqual(handle["method"], "release.execute")
        self.assertEqual(handle["state"], "parked")
        self.assertTrue(handle["reconciliationRequired"])
        self.assertEqual(mirror.head("dev"), race_head)
        operation = self.operation(mirror)
        self.assertEqual(operation["state"], "parked")
        with mirror.context() as context:
            window = context.store.connection.execute("SELECT state FROM release_windows").fetchone()
            self.assertNotEqual(window["state"], "closed")
        retry_code, retry = self.cli(mirror, "--publish", extra_env=env)
        self.assertNotEqual(retry_code, batches.EXIT["ok"], retry)
        self.assertEqual(push_log.read_text(encoding="utf-8").splitlines(), ["push"])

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
