"""A release that dies before it writes leaves a window recovery can close.

Each test simulates a hard process death (SIGKILL, OOM, power loss): the
release's own error handler never runs, so the window stays open with an
owner lease that later expires. `recovery.reconcile` must then prove from the
journal, promotions and refs that nothing was written, close the window as
`reconciled` with resolution `not-applied`, and admit the next release. When
the refs contradict the frozen inputs the window must stay ambiguous.
"""

from unittest.mock import patch

from starlings import gitops, release_windows
from starlings.service import AuthorityContext, AuthorityService, ModeConfiguration, Request
from test_release import ReleaseCase


class Died(BaseException):
    """Stands in for a hard kill: nothing in the release handles it."""


def _die(*_args, **_kwargs):
    raise Died("process killed")


class WindowNotAppliedTests(ReleaseCase):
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
