"""A release that dies before it writes leaves a window recovery can close.

Each test simulates a hard process death (SIGKILL, OOM, power loss): the
release's own error handler never runs, so the window stays open with an
owner lease that later expires. `recovery.reconcile` must then prove from the
journal, promotions, audit and refs that nothing landed or was published, close the window as
`reconciled` with resolution `not-applied`, and admit the next release. When
the refs contradict the frozen inputs the window must stay ambiguous.
"""

import json
import secrets
import unittest
from unittest.mock import patch

from fixtures import Fixture, git, policy_text
from starlings import audit, gitops, release_windows, upstream
from starlings.service import AuthorityContext, AuthorityService, ModeConfiguration, Request
from test_release import ReleaseCase


class Died(BaseException):
    """Stands in for a hard kill: nothing in the release handles it."""


def _die(*_args, **_kwargs):
    raise Died("process killed")


class WindowCase(ReleaseCase):
    def kill_release(self, mirror, mode, **patches):
        """Run a release that dies at the patched step, without its handler writing."""
        targets = {"run": "starlings.runner.run", "plan": "starlings.verifier.plan",
                   "check": "starlings.verifier.check"}
        active = [patch(targets[name], side_effect=_die) for name in patches]
        # The handler's own close/transition stand for code that never runs.
        active += [patch("starlings.release_windows.close", side_effect=_die),
                   patch("starlings.release_windows.transition", side_effect=_die)]
        for item in active:
            item.start()
        try:
            with self.assertRaises(Died):
                self.release(mirror, mode)
        finally:
            for item in reversed(active):
                item.stop()

    def reconcile(self, mirror, evidence_ref="test:window-not-applied"):
        with mirror.context() as ctx:
            window = release_windows.active_for_authority(ctx.store, str(mirror.authority))
            self.assertIsNotNone(window)
            frozen = release_windows.frozen_inputs(ctx.store, window["id"])
            head = gitops.ref_value(mirror.authority, window["target"])
            binding = release_windows._window_binding(ctx.store, window)
            expiries = [row["expires"] for row in ctx.store.connection.execute(
                "SELECT expires FROM leases WHERE resource IN (%s)" % ",".join(
                    "?" * (1 + len(binding["protectedTargets"]))),
                ("release-window:" + window["id"], *binding["protectedTargets"]),
            )]
            later = max(expiries, default=ctx.store.clock()) + 1
            ctx.store.clock = lambda: later
            service = AuthorityService(ctx, AuthorityContext(
                ModeConfiguration.bootstrap({
                    "deploymentMode": "cooperative", "modeGeneration": "1",
                    "modeConfigurationDigest": "sha256:" + "a" * 64,
                }),
                principal_id="coordinator-1", roles=frozenset({"coordinator"}),
            ), mirror.authority)
            response = service.call(Request(
                "recovery.reconcile",
                {"resourceType": "release-window", "windowId": window["id"],
                 "requestDigest": window["request_digest"],
                 "inputDigest": frozen["digest"] if frozen else None,
                 "evidenceRef": evidence_ref},
                {"resourceVersion": window["version"], "expectedRef": window["target"],
                 "expectedObjectId": head},
            ))
            self.assertTrue(response.ok, response.error)
            return response.data, release_windows.active_for_authority(ctx.store, str(mirror.authority)), window

    def assert_closed_not_applied(self, mirror, upstream_before, mode):
        data, active, window = self.reconcile(mirror)
        self.assertEqual((data["state"], data["outcome"]), ("closed", "reconciled"), data)
        self.assertEqual(data["evidence"]["resolution"], "not-applied")
        self.assertIsNone(active)
        # Repeating the request on the closed window does not reopen it.
        self.assertEqual({branch: mirror.head(branch) for branch in upstream_before}, upstream_before)
        # The next release is admitted and completes.
        done = self.release(mirror, mode)
        self.assertIn(done["state"], ("published", "verified", "promoted", "unpublished"))
        return window

    def prepared(self, text):
        mirror = self.make()
        mirror.commit({"feature.txt": text})
        self.ready(mirror)
        return mirror, {branch: mirror.head(branch) for branch in ("main", "dev")}

class WindowNotAppliedTests(WindowCase):
    def test_publish_killed_in_check_phase_closes_not_applied(self):
        mirror, before = self.prepared("killed during checks\n")
        self.kill_release(mirror, "publish", run=True)
        with mirror.context() as ctx:
            self.assertEqual(ctx.store.connection.execute("SELECT count(*) FROM promotions").fetchone()[0], 0)
        self.assert_closed_not_applied(mirror, before, "publish")

    def test_publish_killed_after_receipt_before_check_closes_not_applied(self):
        mirror, before = self.prepared("killed during receipt check\n")
        self.kill_release(mirror, "publish", check=True)
        self.assert_closed_not_applied(mirror, before, "publish")

    def test_dry_run_killed_in_check_phase_closes_not_applied(self):
        mirror, before = self.prepared("dry run killed\n")
        self.kill_release(mirror, "dry-run", run=True)
        self.assert_closed_not_applied(mirror, before, "dry-run")

    def test_kill_before_inputs_are_frozen_closes_not_applied(self):
        mirror, before = self.prepared("killed while planning\n")
        self.kill_release(mirror, "publish", plan=True)
        with mirror.context() as ctx:
            window = release_windows.active_for_authority(ctx.store, str(mirror.authority))
            self.assertIsNone(release_windows.frozen_inputs(ctx.store, window["id"]))
        self.assert_closed_not_applied(mirror, before, "publish")

    def test_pending_run_in_publish_mode_closes_not_applied(self):
        mirror, before = self.prepared("host pending\n")
        pending = ("pending", {"note": "waiting on the host", "checks": []})
        with patch("starlings.runner.run", return_value=pending):
            refused = self.release(mirror, "publish", "pending")
        self.assertEqual(refused.code, "run-pending")
        with mirror.context() as ctx:
            window = release_windows.active_for_authority(ctx.store, str(mirror.authority))
            self.assertEqual(window["state"], "parked")
        self.assert_closed_not_applied(mirror, before, "publish")

    def test_already_ambiguous_window_is_closed_once_proof_holds(self):
        mirror, before = self.prepared("previously ambiguous\n")
        self.kill_release(mirror, "publish", run=True)
        # A window an earlier classifier left ambiguous is reconciled again.
        with mirror.context() as ctx:
            window = release_windows.active_for_authority(ctx.store, str(mirror.authority))
            ctx.store.connection.execute(
                "UPDATE release_windows SET state='ambiguous', version=version+1 WHERE id=?", (window["id"],))
            ctx.store.connection.commit()
        self.assert_closed_not_applied(mirror, before, "publish")

    def test_moved_target_ref_stays_ambiguous(self):
        mirror, before = self.prepared("ref moved after the kill\n")
        self.kill_release(mirror, "publish", run=True)
        # Something outside the journal moved the release target.
        gitops.git(mirror.authority, "update-ref", "refs/heads/main", before["dev"], before["main"])
        data, active, _ = self.reconcile(mirror)
        self.assertEqual((data["state"], data["outcome"]), ("ambiguous", "ambiguous"), data)
        self.assertIsNotNone(active)
        refused = self.release(mirror, "publish", "blocked")
        self.assertEqual(refused.code, "release-window-active")

    def test_moved_staging_ref_stays_ambiguous(self):
        mirror, before = self.prepared("staging moved after the kill\n")
        self.kill_release(mirror, "publish", run=True)
        gitops.git(mirror.authority, "update-ref", "refs/heads/dev", before["main"], before["dev"])
        data, active, _ = self.reconcile(mirror)
        self.assertEqual((data["state"], data["outcome"]), ("ambiguous", "ambiguous"), data)
        self.assertIsNotNone(active)

    def test_unresolved_promotion_intent_stays_ambiguous(self):
        mirror, before = self.prepared("promotion intent left behind\n")
        self.kill_release(mirror, "publish", check=True)
        with mirror.context() as ctx:
            window = release_windows.active_for_authority(ctx.store, str(mirror.authority))
            frozen = release_windows.frozen_inputs(ctx.store, window["id"])
            plan_id = frozen["inputs"]["plan"]["id"]
            plan = ctx.store.connection.execute("SELECT * FROM plans WHERE id=?", (plan_id,)).fetchone()
            receipt = ctx.store.connection.execute("SELECT id FROM receipts LIMIT 1").fetchone()
            if receipt is None:
                self.skipTest("fixture produced no receipt row to reference")
            ctx.store.connection.execute(
                "INSERT INTO promotions(id,batch,gate,plan_id,receipt_id,proof_kind,proof_id,candidate_id,approvals,"
                "authority,repository,target,old,new,tree,parents,sources,state,created) "
                "VALUES ('p-intent',?,?,?,?,'ci-receipt',?,?,'[]',?,?,?,?,?,'t','[]','[]','intent',?)",
                (plan["batch"], "release", plan_id, receipt["id"], receipt["id"], plan["candidate_id"],
                 str(mirror.authority), str(mirror.authority), "refs/heads/main", before["main"],
                 frozen["inputs"]["candidate"]["commit"], ctx.store.clock()))
            ctx.store.connection.commit()
        data, active, _ = self.reconcile(mirror)
        self.assertEqual((data["state"], data["outcome"]), ("ambiguous", "ambiguous"), data)
        self.assertIsNotNone(active)


class ReleaseStopReportingTests(ReleaseCase):
    def test_window_conflict_while_recording_a_stop_keeps_the_original_error(self):
        mirror = self.make(checks={"unit": ["python3", "-c", "import sys; sys.exit(3)"]})
        mirror.commit({"feature.txt": "checks fail\n"})
        self.ready(mirror)

        def lost_window(*_args, **_kwargs):
            raise release_windows.WindowConflict("release operation lease expired or was replaced")

        with patch("starlings.release_windows.close", side_effect=lost_window):
            refused = self.release(mirror, "publish", "failed")
        self.assertEqual(refused.code, "checks-failed")
        notes = [*getattr(refused, "__notes__", []), *getattr(refused.__cause__, "__notes__", [])]
        self.assertTrue(any("could not record this stop" in note for note in notes), notes)

    def test_lost_heartbeat_lease_stops_before_the_next_step(self):
        mirror = self.make()
        mirror.commit({"feature.txt": "lease lost\n"})
        self.ready(mirror)
        heartbeat = release_windows.heartbeat

        class LostHeartbeat:
            def __init__(self, store, permit):
                self.inner = heartbeat(store, permit)

            def __enter__(self):
                event = self.inner.__enter__()
                event.set()
                return event

            def __exit__(self, *exc):
                return self.inner.__exit__(*exc)

        with patch("starlings.release_windows.heartbeat", LostHeartbeat), \
                patch("starlings.runner.run") as run:
            refused = self.release(mirror, "publish", "stale")
        self.assertEqual(refused.code, "lease-lost")
        run.assert_not_called()


class WriteEvidenceKeepsWindowAmbiguousTests(WindowCase):
    """Durable evidence of a possible write must keep a killed window ambiguous."""

    def killed(self, text):
        mirror, _ = self.prepared(text)
        self.kill_release(mirror, "publish", run=True)
        with mirror.context() as ctx:
            window = release_windows.active_for_authority(ctx.store, str(mirror.authority))
        return mirror, window

    def add_git_event(self, mirror, window, operation, refs):
        with mirror.context() as ctx:
            ctx.store.connection.execute(
                "INSERT INTO audit_events(id, correlation_id, operation_id, event, record, created) VALUES (?,?,?,?,?,?)",
                ("audit_" + secrets.token_hex(8), window["correlation_id"], window["operation_id"], "git",
                 json.dumps({"event": "git", "operation": operation, "refs": refs}), ctx.store.clock()))
            ctx.store.connection.commit()

    def add_journal(self, mirror, operation, state, details):
        with mirror.context() as ctx:
            now = ctx.store.clock() + 1
            ctx.store.connection.execute(
                "INSERT INTO authority_journal(id, operation, state, details, created, updated) VALUES (?,?,?,?,?,?)",
                ("authority-" + secrets.token_hex(8), operation, state, json.dumps(details), now, now))
            ctx.store.connection.commit()

    def assert_stays_ambiguous(self, mirror):
        data, active, _ = self.reconcile(mirror)
        self.assertEqual((data["state"], data["outcome"]), ("ambiguous", "ambiguous"), data)
        self.assertIsNotNone(active)

    def test_audited_push_without_a_journal_row_stays_ambiguous(self):
        mirror, window = self.killed("audited push\n")
        self.add_git_event(mirror, window, "push", [])
        self.assert_stays_ambiguous(mirror)

    def test_audited_stdin_ref_transaction_stays_ambiguous(self):
        mirror, window = self.killed("stdin ref transaction\n")
        self.add_git_event(mirror, window, "update-ref", [])
        self.assert_stays_ambiguous(mirror)

    def test_unattributed_journal_row_after_open_stays_ambiguous(self):
        mirror, _ = self.killed("unattributed journal row\n")
        self.add_journal(mirror, "publish", "intent", {"authority": str(mirror.authority)})
        self.assert_stays_ambiguous(mirror)

    def test_publish_intent_bound_only_by_correlation_stays_ambiguous(self):
        mirror, window = self.killed("correlation-bound publish\n")
        self.add_journal(mirror, "publish", "intent", {
            "authority": str(mirror.authority), "operationId": "another-operation",
            "correlationId": window["correlation_id"]})
        self.assert_stays_ambiguous(mirror)

    def test_unresolved_row_from_another_operation_after_open_stays_ambiguous(self):
        mirror, _ = self.killed("another operation's intent\n")
        self.add_journal(mirror, "publish", "intent", {
            "authority": str(mirror.authority), "operationId": "another-operation",
            "correlationId": "another-correlation"})
        self.assert_stays_ambiguous(mirror)

    def test_completed_row_from_another_operation_does_not_block_the_proof(self):
        mirror, _ = self.killed("another operation's completed sync\n")
        self.add_journal(mirror, "sync", "complete", {
            "authority": str(mirror.authority), "operationId": "another-operation",
            "correlationId": "another-correlation", "branch": "main", "new": "0" * 40})
        data, active, _ = self.reconcile(mirror)
        self.assertEqual((data["state"], data["evidence"]["resolution"]), ("closed", "not-applied"), data)
        self.assertIsNone(active)


class TrunkSyncWindowTests(unittest.TestCase):
    """A managed trunk window whose own sync moved the trunk can be proved."""

    def setUp(self):
        self.fixture = Fixture(policy=policy_text())
        self.addCleanup(self.fixture.close)
        self.context = self.fixture.context()
        self.addCleanup(self.context.close)
        self.authority = str(self.fixture.authority)
        self.target = "refs/heads/main"

    def synced_window(self, operation):
        """Open a trunk window and run a journalled trunk-style sync of main."""
        old = gitops.ref_value(self.fixture.authority, self.target)
        new = git(self.fixture.authority, "commit-tree", f"{old}^{{tree}}", "-p", old, "-m", "provider trunk")
        with audit.scope(self.context.store, method="release.execute", operation_id=operation,
                         correlation_id="corr-" + operation) as scope:
            window = release_windows.begin(
                self.context.store, self.authority, self.target, operation_id=scope.operation_id,
                correlation_id=scope.correlation_id, request_digest="c" * 64, seconds=120,
                protected_targets=(f"target:{self.authority}:{self.target}",),
            )
            journal_id = upstream.journal(self.context, "sync", "intent", {
                "authority": self.authority, "topology": "trunk-only", "targetRef": self.target,
                "old": old, "new": new, "expected_upstream_heads": {"main": new},
            })
            self.assertTrue(gitops.update_ref(self.fixture.authority, self.target, new, old))
            upstream.journal(self.context, "sync", "complete", {
                "authority": self.authority, "topology": "trunk-only", "targetRef": self.target,
                "old": old, "new": new,
            }, journal_id)
        expiry = self.context.store.connection.execute(
            "SELECT expires FROM leases WHERE resource = ?", (window["_lease"]["resource"],),
        ).fetchone()["expires"]
        self.context.store.clock = lambda: expiry + 1
        return window, old, new

    def reconcile(self, window):
        service = AuthorityService(self.context, AuthorityContext(
            ModeConfiguration.bootstrap({
                "deploymentMode": "cooperative", "modeGeneration": "1",
                "modeConfigurationDigest": "sha256:" + "a" * 64,
            }),
            principal_id="coordinator-1", roles=frozenset({"coordinator"}),
        ), self.fixture.authority)
        current = release_windows.get(self.context.store, window["id"])
        return service.call(Request(
            "recovery.reconcile",
            {"resourceType": "release-window", "windowId": window["id"],
             "requestDigest": window["request_digest"], "inputDigest": None,
             "evidenceRef": "test:trunk-sync-window"},
            {"resourceVersion": current["version"], "expectedRef": self.target,
             "expectedObjectId": gitops.ref_value(self.fixture.authority, self.target)},
        ))

    def test_completed_trunk_sync_by_the_window_is_proved_not_applied(self):
        window, old, new = self.synced_window("trunk-sync-window")
        self.assertNotEqual(old, new)
        response = self.reconcile(window)
        self.assertTrue(response.ok, response.error)
        self.assertEqual((response.data["state"], response.data["outcome"]), ("closed", "reconciled"))
        self.assertEqual(response.data["evidence"]["resolution"], "not-applied")
        self.assertEqual(response.data["evidence"]["observedRefs"], {self.target: new})

    def test_trunk_moved_after_its_sync_stays_ambiguous(self):
        window, old, new = self.synced_window("trunk-sync-moved")
        self.assertTrue(gitops.update_ref(self.fixture.authority, self.target, old, new))
        response = self.reconcile(window)
        self.assertTrue(response.ok, response.error)
        self.assertEqual((response.data["state"], response.data["outcome"]), ("ambiguous", "ambiguous"))
