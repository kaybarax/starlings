"""Public recovery qualification for a provably pre-dispatch trunk phase."""

from __future__ import annotations

import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import unittest
from unittest.mock import patch

from fixtures import git
from starlings import provenance, signer
from starlings.cli import parser
from starlings import cli_queue_window
from starlings.service import AuthorityContext, AuthorityService, ModeConfiguration, Request, Response
import test_trunk_candidates
from test_verifier import wait_for


SRC = str(Path(__file__).resolve().parents[1] / "src")
PREPARED_CHILD = r"""
import pathlib, sys
from starlings import batches
from starlings.service import AuthorityContext, AuthorityService, ModeConfiguration, Request
state, project, marker, fifo = sys.argv[1:]
def hook(point, _facts):
    if point == "trunk-provider-before-dispatch":
        pathlib.Path(marker).write_text("ready")
        open(fifo).read()
with batches.Context(state, project, hook=hook) as ctx:
    local = ctx.store.connection.execute("SELECT authority FROM batches WHERE name='trunk-batch'").fetchone()[0]
    mode = ModeConfiguration.bootstrap({"deploymentMode":"cooperative", "modeGeneration":"prepared-resume-child", "modeConfigurationDigest":"sha256:" + "e" * 64})
    auth = AuthorityContext(mode, principal_id="prepared-resume-principal", roles=frozenset({"staging", "policy_role", "coordinator"}), local_state_owner=True)
    service = AuthorityService(ctx, auth, local)
    fence = service.call(Request("authority.fence.get", {"trunkBatch":"trunk-batch"}))
    assert fence.ok, fence.error
    service.submit(Request("release.execute", {"releaseMode":"publish", "trunkBatch":"trunk-batch"}, fence.data, "prepared-resume-child-release-001"))
"""


def _launch_child(script, *args):
    env = {**os.environ, "PYTHONPATH": SRC, "GIT_CONFIG_GLOBAL": "/dev/null",
           "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0"}
    return subprocess.Popen(
        [sys.executable, "-c", script, *map(str, args)], env=env,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
    )


def _kill_child(case, process):
    os.killpg(process.pid, signal.SIGKILL)
    stdout, stderr = process.communicate(timeout=30)
    case.assertEqual(process.returncode, -signal.SIGKILL, (stdout, stderr))


class TrunkPreparedResumeTests(unittest.TestCase):
    def setUp(self):
        self.fixture = test_trunk_candidates.TrunkCandidateFlowTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.ctx = self.fixture._context((('lane-a', self.fixture.tip_a),))
        self.addCleanup(self.ctx.close)
        self.local = self.ctx.root / "authority.git"
        git(self.ctx.root, "clone", "--quiet", "--mirror", str(self.fixture.mirror.upstream), str(self.local))
        with self.ctx.store.transaction() as tx:
            tx.execute("UPDATE batches SET authority=? WHERE name='trunk-batch'", (str(self.local),))
            tx.execute("UPDATE trusted_policies SET authority=? WHERE authority=?", (str(self.local), str(self.fixture.mirror.upstream)))
        provenance.set_active_baseline(
            self.ctx.store, self.local, str(self.local), "refs/heads/main", self.fixture.base,
            expected_version=0, expected_record_id=None,
        )
        signer.init(self.ctx.root)

    def _service(self, context, *, roles=("staging", "policy_role", "coordinator")):
        mode = ModeConfiguration.bootstrap({
            "deploymentMode": "cooperative", "modeGeneration": "prepared-resume-test",
            "modeConfigurationDigest": "sha256:" + "f" * 64,
        })
        auth = AuthorityContext(mode, principal_id="prepared-resume-principal",
                               roles=frozenset(roles), local_state_owner=True)
        return AuthorityService(context, auth, self.local)

    def _recover(self, service, window, *, continue_provider=True, input_digest=None):
        return service.call(self._recovery_request(
            service, window, continue_provider=continue_provider, input_digest=input_digest,
        ))

    def _recovery_request(self, service, window, *, continue_provider=True, input_digest=None):
        fence = service.call(Request("recovery.fence.get", {
            "resourceType": "release-window", "windowId": window["id"],
        }))
        self.assertTrue(fence.ok, fence.error)
        args = {
            "resourceType": "release-window", "windowId": window["id"],
            "requestDigest": fence.data["requestDigest"],
            "inputDigest": input_digest if input_digest is not None else fence.data["inputDigest"],
            "evidenceRef": "test:prepared-resume",
        }
        if continue_provider:
            args["continueProvider"] = True
        return Request("recovery.reconcile", args, {
            "resourceVersion": fence.data["resourceVersion"],
            "expectedRef": fence.data["targetRef"],
            "expectedObjectId": fence.data["observedObjectId"],
        })

    def _interrupt_in_process(self):
        service = self._service(self.ctx)
        fence = service.call(Request("authority.fence.get", {"trunkBatch": "trunk-batch"}))
        self.assertTrue(fence.ok, fence.error)

        def stop_before_dispatch(point, _facts):
            if point == "trunk-provider-before-dispatch":
                raise RuntimeError("fixture stopped before provider command entry")

        self.ctx.hook = stop_before_dispatch
        response = service.submit(Request(
            "release.execute", {"releaseMode": "publish", "trunkBatch": "trunk-batch"},
            fence.data, "prepared-resume-in-process-release-001",
        ))
        self.assertFalse(response.ok)
        with self.ctx.store.transaction() as tx:
            tx.execute("UPDATE leases SET expires=0")
        window = self.ctx.store.connection.execute("SELECT * FROM release_windows").fetchone()
        journal = self.ctx.store.connection.execute(
            "SELECT * FROM authority_journal WHERE operation='trunk-provider'",
        ).fetchone()
        self.assertEqual((journal["state"], json.loads(journal["details"])["dispatchState"]), ("prepared", "prepared"))
        return service, window, journal

    def test_separate_process_prepared_restart_continues_once_and_reconciles_repeat(self):
        marker, fifo = self.ctx.root / "provider-prepared.marker", self.ctx.root / "provider-prepared.fifo"
        os.mkfifo(fifo)
        child = _launch_child(PREPARED_CHILD, self.ctx.root, self.ctx.directory, marker, fifo)
        try:
            wait_for(lambda: marker.exists() or child.poll() is not None)
            self.assertTrue(marker.exists(), child.stderr.read() if child.poll() is not None else "child missed provider barrier")
            _kill_child(self, child)
        finally:
            if child.poll() is None:
                _kill_child(self, child)

        with self.ctx.store.transaction() as tx:
            tx.execute("UPDATE leases SET expires=0")
        window = self.ctx.store.connection.execute("SELECT * FROM release_windows").fetchone()
        journal = self.ctx.store.connection.execute(
            "SELECT * FROM authority_journal WHERE operation='trunk-provider'",
        ).fetchone()
        details = json.loads(journal["details"])
        self.assertEqual(journal["state"], "prepared")
        self.assertEqual((details["dispatchVersion"], details["dispatchState"]), (1, "prepared"))
        self.assertEqual(git(self.local, "rev-parse", "refs/heads/main"), details["candidate"])
        self.assertEqual(git(self.fixture.mirror.upstream, "rev-parse", "refs/heads/main"), details["expectedProviderOld"])

        service = self._service(self.ctx)
        pushes = []
        import starlings.upstream as upstream
        real_run = upstream.run

        def counted_run(repository, *args):
            if args and args[0] == "push":
                pushes.append(args)
            return real_run(repository, *args)

        with patch("starlings.upstream.run", side_effect=counted_run):
            continued = self._recover(service, window)
        self.assertTrue(continued.ok, continued.error)
        self.assertEqual(continued.data["outcome"], "provider-continued")
        self.assertEqual(len(pushes), 1)
        self.assertEqual(git(self.fixture.mirror.upstream, "rev-parse", "refs/heads/main"), details["candidate"])
        self.assertEqual(self.ctx.store.connection.execute("SELECT state FROM promotions").fetchone()[0], "landed")
        self.assertEqual(self.ctx.store.connection.execute("SELECT state FROM release_windows").fetchone()[0], "open")

        again = self._recover(service, window)
        self.assertTrue(again.ok, again.error)
        self.assertEqual(again.data["outcome"], "reconciled")
        self.assertEqual(len(pushes), 1)
        self.assertEqual(self.ctx.store.connection.execute("SELECT state FROM release_windows").fetchone()[0], "closed")

    def test_missing_release_authority_and_input_mismatch_never_dispatch(self):
        service, window, journal = self._interrupt_in_process()
        provider_old = json.loads(journal["details"])["expectedProviderOld"]
        denied = self._recover(self._service(self.ctx, roles=("coordinator",)), window)
        self.assertFalse(denied.ok)
        self.assertEqual(denied.error.code, "policy_denied")
        self.assertEqual(git(self.fixture.mirror.upstream, "rev-parse", "refs/heads/main"), provider_old)
        mismatch = self._recover(service, window, input_digest="0" * 64)
        self.assertFalse(mismatch.ok)
        self.assertEqual(mismatch.error.code, "stale_candidate")
        current = self.ctx.store.connection.execute(
            "SELECT state,details FROM authority_journal WHERE id=?", (journal["id"],),
        ).fetchone()
        self.assertEqual(current["state"], "prepared")
        self.assertEqual(json.loads(current["details"])["dispatchState"], "prepared")
        self.assertEqual(git(self.fixture.mirror.upstream, "rev-parse", "refs/heads/main"), provider_old)

    def test_continuation_audit_names_the_composed_publish_authority(self):
        service, window, _journal = self._interrupt_in_process()
        mismatch = self._recover(service, window, input_digest="0" * 64)
        self.assertFalse(mismatch.ok)
        intents = [json.loads(row["record"]) for row in self.ctx.store.connection.execute(
            "SELECT record FROM audit_events WHERE event='intent' AND operation_id LIKE 'reconcile_%' "
            "ORDER BY created,id").fetchall()]
        self.assertTrue(intents)
        rules = {item["rule"]: item for item in intents[-1]["authorityEvaluations"]}
        self.assertEqual(rules["authority.publish"]["requiredAuthority"], "coordinator")
        self.assertEqual(rules["authority.publish"]["result"], "authorized_role")
        self.assertIn("release.execute", rules)

    def test_dispatching_marker_and_legacy_intent_cannot_be_continued(self):
        service, window, journal = self._interrupt_in_process()
        provider_old = json.loads(journal["details"])["expectedProviderOld"]
        for state, marker in (("dispatching", "dispatching"), ("intent", None)):
            details = json.loads(journal["details"])
            if marker is None:
                details.pop("dispatchVersion", None)
                details.pop("dispatchState", None)
            else:
                details["dispatchState"] = marker
            with self.ctx.store.transaction() as tx:
                tx.execute("UPDATE authority_journal SET state=?,details=? WHERE id=?",
                           (state, json.dumps(details, sort_keys=True), journal["id"]))
            response = self._recover(service, window)
            self.assertFalse(response.ok)
            self.assertEqual(git(self.fixture.mirror.upstream, "rev-parse", "refs/heads/main"), provider_old)
            with self.ctx.store.transaction() as tx:
                tx.execute("UPDATE authority_journal SET state='prepared',details=? WHERE id=?",
                           (journal["details"], journal["id"]))

    def test_trust_change_after_provider_readback_keeps_completion_parked_without_repush(self):
        service, window, journal = self._interrupt_in_process()
        candidate = json.loads(journal["details"])["candidate"]
        changed = []

        def rotate_trust_before_completion(point, _facts):
            if point == "trunk-provider-before-promotion-complete" and not changed:
                with self.ctx.store.transaction() as tx:
                    tx.execute("UPDATE trusted_policies SET digest=? WHERE authority=?",
                               ("0" * 64, str(self.local)))
                changed.append(True)

        self.ctx.hook = rotate_trust_before_completion
        import starlings.upstream as upstream
        pushes = []
        real_run = upstream.run

        def counted_run(repository, *args):
            if args and args[0] == "push":
                pushes.append(args)
            return real_run(repository, *args)

        with patch("starlings.upstream.run", side_effect=counted_run):
            response = self._recover(service, window)
        self.assertTrue(changed)
        self.assertFalse(response.ok)
        self.assertEqual(len(pushes), 1)
        self.assertEqual(git(self.fixture.mirror.upstream, "rev-parse", "refs/heads/main"), candidate)
        self.assertEqual(self.ctx.store.connection.execute("SELECT state FROM promotions").fetchone()[0], "intent")
        provider = self.ctx.store.connection.execute(
            "SELECT state,details FROM authority_journal WHERE id=?", (journal["id"],),
        ).fetchone()
        self.assertEqual(provider["state"], "complete")
        self.assertEqual(json.loads(provider["details"])["providerReadback"], "exact-candidate")

    def test_default_recovery_remains_observation_only_before_explicit_continuation(self):
        service, window, journal = self._interrupt_in_process()
        provider_old = json.loads(journal["details"])["expectedProviderOld"]
        import starlings.upstream as upstream
        pushes = []
        real_run = upstream.run

        def counted_run(repository, *args):
            if args and args[0] == "push":
                pushes.append(args)
            return real_run(repository, *args)

        with patch("starlings.upstream.run", side_effect=counted_run):
            observed = self._recover(service, window, continue_provider=False)
            self.assertTrue(observed.ok, observed.error)
            self.assertEqual(observed.data["outcome"], "ambiguous")
            self.assertEqual(pushes, [])
            self.assertEqual(git(self.fixture.mirror.upstream, "rev-parse", "refs/heads/main"), provider_old)
            continued = self._recover(service, window)
        self.assertTrue(continued.ok, continued.error)
        self.assertEqual(continued.data["outcome"], "provider-continued")
        self.assertEqual(len(pushes), 1)

    def test_current_trust_mismatch_stays_prepared_without_provider_dispatch(self):
        service, window, journal = self._interrupt_in_process()
        provider_old = json.loads(journal["details"])["expectedProviderOld"]
        with self.ctx.store.transaction() as tx:
            tx.execute("UPDATE trusted_policies SET digest=? WHERE authority=?", ("0" * 64, str(self.local)))
        response = self._recover(service, window)
        self.assertFalse(response.ok)
        self.assertEqual(git(self.fixture.mirror.upstream, "rev-parse", "refs/heads/main"), provider_old)
        current = self.ctx.store.connection.execute(
            "SELECT state,details FROM authority_journal WHERE id=?", (journal["id"],),
        ).fetchone()
        self.assertEqual(current["state"], "prepared")
        self.assertEqual(json.loads(current["details"])["dispatchState"], "prepared")

    def test_replaced_target_lease_and_moved_provider_head_do_not_dispatch(self):
        service, window, journal = self._interrupt_in_process()
        details = json.loads(journal["details"])
        old, candidate = details["expectedProviderOld"], details["candidate"]
        target_resource = f"target:{self.local}:refs/heads/main"
        request = self._recovery_request(service, window)
        replacement = self.ctx.store.acquire(target_resource, "other-recovery-owner", 60)
        blocked = service.call(request)
        self.assertFalse(blocked.ok)
        self.ctx.store.release(replacement)
        alternate = git(self.fixture.mirror.upstream, "commit-tree", f"{old}^{{tree}}", "-p", old, "-m", "external provider move")
        git(self.fixture.mirror.upstream, "update-ref", "refs/heads/main", alternate, old)
        moved = self._recover(service, window)
        self.assertFalse(moved.ok)
        self.assertEqual(git(self.fixture.mirror.upstream, "rev-parse", "refs/heads/main"), alternate)
        self.assertNotEqual(alternate, candidate)
        current = self.ctx.store.connection.execute(
            "SELECT state,details FROM authority_journal WHERE id=?", (journal["id"],),
        ).fetchone()
        self.assertEqual(current["state"], "prepared")
        self.assertEqual(json.loads(current["details"])["dispatchState"], "prepared")

    def test_exact_provider_candidate_reattaches_without_dispatch_and_completes(self):
        service, window, journal = self._interrupt_in_process()
        details = json.loads(journal["details"])
        old, candidate = details["expectedProviderOld"], details["candidate"]
        provider = self.fixture.mirror.upstream

        # Model another actor landing the exact frozen candidate while this
        # operation's durable journal still proves our own push never began.
        git(provider, "fetch", str(self.local), candidate)
        git(provider, "update-ref", "refs/heads/main", candidate, old)
        pushes = []
        import starlings.upstream as upstream
        real_run = upstream.run

        def counted_run(repository, *args):
            if args and args[0] == "push":
                pushes.append(args)
            return real_run(repository, *args)

        with patch("starlings.upstream.run", side_effect=counted_run):
            continued = self._recover(service, window)
        self.assertTrue(continued.ok, continued.error)
        self.assertEqual(continued.data["outcome"], "provider-continued")
        self.assertEqual(pushes, [])
        self.assertEqual(self.ctx.store.connection.execute("SELECT state FROM promotions").fetchone()[0], "landed")
        completed = self.ctx.store.connection.execute(
            "SELECT state,details FROM authority_journal WHERE id=?", (journal["id"],),
        ).fetchone()
        self.assertEqual(completed["state"], "complete")
        completed_details = json.loads(completed["details"])
        self.assertEqual(completed_details["dispatchState"], "not-dispatched")
        self.assertEqual(completed_details["providerReadback"], "exact-candidate")
        upstream._trunk_provider_check_journal_scope(
            self.ctx, self.local, "refs/heads/main", "later-trunk-operation",
        )
        again = self._recover(service, window)
        self.assertTrue(again.ok, again.error)
        self.assertEqual(again.data["outcome"], "reconciled")
        self.assertEqual(pushes, [])
        self.assertEqual(self.ctx.store.connection.execute("SELECT state FROM release_windows").fetchone()[0], "closed")


class TrunkPreparedResumeCliTests(unittest.TestCase):
    def test_continue_option_is_explicit_and_only_added_to_window_request(self):
        args = parser().parse_args(["recover", "--window", "window-1", "--evidence-ref", "test:resume", "--continue-provider"])
        observation = {
            "windowId": "window-1", "requestDigest": "a" * 64,
            "inputDigest": "b" * 64, "resourceVersion": 2,
            "targetRef": "refs/heads/main", "observedObjectId": "c" * 40,
        }

        class Client:
            def __init__(self):
                self.requests = []

            def call(self, request):
                self.requests.append(request)
                if request.method == "recovery.fence.get":
                    return Response(True, observation)
                return Response(True, {"windowId": "window-1", "state": "open", "outcome": "provider-continued"})

        client = Client()

        from contextlib import contextmanager

        @contextmanager
        def resource_client(*_args):
            yield client

        with patch("starlings.cli_queue_window.local_resource_client", resource_client):
            status, result = cli_queue_window.recover_window(args)
        self.assertEqual(status, "pending")
        self.assertEqual(result["outcome"], "provider-continued")
        request = client.requests[-1]
        self.assertEqual(request.method, "recovery.reconcile")
        self.assertTrue(request.arguments["continueProvider"])


if __name__ == "__main__":
    unittest.main()
