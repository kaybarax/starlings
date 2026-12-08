"""Cross-surface fault regression tests for MS1-32."""

import os
import json
from pathlib import Path
import signal
import subprocess
import sys
import tempfile

from fixtures import Fixture, git, policy_text
from starlings import audit, batches, gitops, promotion, release as release_flow, release_windows, staging_queue
from starlings.service import AuthorityContext, AuthorityService, InProcessClient, ModeConfiguration, Request
from test_release import ReleaseCase
from test_service_quality import policy_text as quality_policy, service_context as quality_service_context
from test_verifier import wait_for


STAGE_DRAIN_WORKER = '''import json, pathlib, sys
from starlings import batches
from starlings.service import AuthorityContext, AuthorityService, InProcessClient, ModeConfiguration
from starlings.service import Request
state, project, authority, operation_id, ready, fifo = sys.argv[1:]
def hook(point, info):
    if point == "before-write":
        pathlib.Path(ready).write_text(point)
        open(fifo).read()
mode = ModeConfiguration.bootstrap({"deploymentMode":"cooperative", "modeGeneration":"ms1-32-contention", "modeConfigurationDigest":"sha256:" + "e" * 64})
with batches.Context(state, project, hook=hook) as ctx:
    client = InProcessClient(AuthorityService(ctx, AuthorityContext(mode, principal_id="stage-coordinator", roles=frozenset({"staging"})), authority))
    response = client.execute_operation(operation_id)
    print(json.dumps({"ok": response.ok, "error": str(response.error), "handle": response.operation_handle}, default=str), flush=True)
'''


RUN_OPERATION_WORKER = '''import json, pathlib, sys
from starlings import batches
from starlings.service import AuthorityService, InProcessClient
from test_service_quality import service_context
state, project, authority, operation_id, marker = sys.argv[1:]
def hook(point, info):
    if point == "process-started":
        pathlib.Path(marker).write_text(json.dumps(info, sort_keys=True))
with batches.Context(state, project, hook=hook) as ctx:
    client = InProcessClient(AuthorityService(ctx, service_context(), authority))
    response = client.execute_operation(operation_id)
    print(json.dumps({"ok": response.ok, "error": str(response.error), "handle": response.operation_handle}, default=str), flush=True)
'''


def cooperative_mode():
    return ModeConfiguration.bootstrap({
        "deploymentMode": "cooperative",
        "modeGeneration": "ms1-32-contention",
        "modeConfigurationDigest": "sha256:" + "e" * 64,
    })


class MS132ContentionFaultTests(ReleaseCase):
    def test_public_stage_request_during_release_is_queued_without_moving_staging(self):
        mirror = self.make()
        mirror.commit({"feature.txt": "release and stage contend\n"})
        self.ready(mirror)
        dev = mirror.head("dev", mirror.authority)
        with mirror.context() as ctx:
            batches.prepare(ctx, "contention-batch", ["ledger"], str(mirror.authority))
            batches.freeze(ctx, "contention-batch", "ledger")

        client = None
        context_for_hook = None
        result = {}

        def contend(point, _info):
            if point != "release-before-promote":
                return
            result["window"] = release_windows.active_for_authority(
                context_for_hook.store, str(mirror.authority),
            )
            request = Request(
                "candidate.stage",
                {"batch": "contention-batch", "laneIds": ["ledger"]},
                {"resourceVersion": 0, "expectedRef": "refs/heads/dev", "expectedObjectId": dev},
                "ms1-32-contention-stage-001",
            )
            result["accepted"] = client.accept_operation(request)

        with mirror.context(hook=contend) as release_context:
            context_for_hook = release_context
            client = InProcessClient(AuthorityService(
                release_context,
                AuthorityContext(
                    cooperative_mode(), principal_id="stage-coordinator",
                    roles=frozenset({"staging"}),
                ),
                mirror.authority,
            ))
            status, outcome = release_flow.release(release_context)
        self.assertEqual(status, "ok")
        self.assertEqual(outcome["state"], "promoted")
        self.assertIn("window", result)
        self.assertIsNotNone(result["window"])
        accepted = result["accepted"]
        self.assertTrue(accepted.ok, accepted.error)
        handle = accepted.data["operation"]
        self.assertEqual((handle["state"], handle["phase"]), ("accepted", "release-window-queued"))
        self.assertEqual(mirror.head("dev", mirror.authority), dev)
        self.assertEqual(mirror.head("dev"), git(mirror.upstream, "rev-parse", "refs/heads/dev"))

        stage_context = mirror.context()
        self.addCleanup(stage_context.close)
        client = InProcessClient(AuthorityService(
            stage_context,
            AuthorityContext(
                cooperative_mode(), principal_id="stage-coordinator",
                roles=frozenset({"staging"}),
            ),
            mirror.authority,
        ))
        attached = client.get_operation(handle["id"])
        durable = stage_context.store.connection.execute(
            "SELECT state, phase FROM operations WHERE id = ?", (handle["id"],),
        ).fetchone()
        final_window = release_windows.active_for_authority(stage_context.store, str(mirror.authority))
        self.assertTrue(
            attached.ok,
            f"queued stage could not be truthfully reattached after release: "
            f"initial_handle={{id:{handle['id']},state:{handle['state']},phase:{handle['phase']}}}; "
            f"durable_state={tuple(durable) if durable else None}; "
            f"error={attached.error!r}; returned_handle={attached.operation_handle!r}; "
            f"release_window={final_window!r}; "
            f"staging_ref_before={dev}; staging_ref_after={mirror.head('dev', mirror.authority)}",
        )
        self.assertEqual(attached.data["id"], handle["id"])
        self.assertEqual(attached.data["phase"], "release-window-queued")
        self.assertIsNone(release_windows.active_for_authority(
            stage_context.store, str(mirror.authority),
        ))

    def test_cli_midpublish_sigkill_stays_ambiguous_until_public_reconcile(self):
        mirror = self.make()
        mirror.commit({"feature.txt": "publish interruption fixture\n"})
        self.ready(mirror)
        service_record = mirror.state / "starlings-service.json"
        service_record.write_text(json.dumps({
            "schema": 2,
            "authority": str(mirror.authority.resolve()),
            "deploymentMode": "cooperative",
            "modeGeneration": "midpublish-sigkill-fixture-v1",
            "cooperativeRoles": ["coordinator", "policy_role", "staging"],
        }, sort_keys=True, separators=(",", ":")) + "\n")
        service_record.chmod(0o600)
        upstream_before = {branch: mirror.head(branch) for branch in ("main", "dev")}
        marker, fifo = mirror.root / "pre-receive-entered", mirror.root / "pre-receive.fifo"
        os.mkfifo(fifo)
        hook = mirror.upstream / "hooks" / "pre-receive"
        hook.write_text(
            "#!/usr/bin/env python3\n"
            "import pathlib\n"
            f"pathlib.Path({str(marker)!r}).write_text('entered')\n"
            f"open({str(fifo)!r}).read()\n"
        )
        hook.chmod(0o755)
        home = mirror.root / "cli-home"
        home.mkdir()
        env = {key: value for key, value in os.environ.items()
               if not key.startswith(("GIT_", "STARLINGS_"))}
        env.update({
            "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
            "STARLINGS_STATE_DIR": str(mirror.state),
            "HOME": str(home),
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
        })
        process = subprocess.Popen(
            [sys.executable, "-B", "-m", "starlings", "--json", "release", "--publish"],
            cwd=mirror.project, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            start_new_session=True,
        )
        try:
            wait_for(lambda: marker.exists() or process.poll() is not None)
            if process.poll() is not None:
                stdout, stderr = process.communicate(timeout=30)
                self.fail(f"CLI exited before local bare remote pre-receive barrier: {process.returncode}; {stdout!r}; {stderr!r}")
            os.killpg(process.pid, signal.SIGKILL)
            stdout, stderr = process.communicate(timeout=30)
            self.assertEqual(process.returncode, -signal.SIGKILL, (stdout, stderr))
        finally:
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.communicate(timeout=30)

        local_release = mirror.head("main", mirror.authority)
        self.assertNotEqual(local_release, upstream_before["main"])
        self.assertEqual({branch: mirror.head(branch) for branch in ("main", "dev")}, upstream_before)
        retry = subprocess.run(
            [sys.executable, "-B", "-m", "starlings", "--json", "release", "--publish"],
            cwd=mirror.project, env=env, capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertEqual(retry.returncode, 5, retry.stdout + retry.stderr)
        self.assertEqual(json.loads(retry.stdout)["error"]["code"], "release-window-active")
        self.assertEqual({branch: mirror.head(branch) for branch in ("main", "dev")}, upstream_before)

        with mirror.context() as inspect:
            window = release_windows.active_for_authority(inspect.store, str(mirror.authority))
            self.assertIsNotNone(window)
            frozen = release_windows.frozen_inputs(inspect.store, window["id"])
            publish = inspect.store.connection.execute(
                "SELECT id, state FROM authority_journal WHERE operation = 'publish' ORDER BY created DESC LIMIT 1",
            ).fetchone()
            self.assertIsNotNone(publish)
            self.assertEqual(publish["state"], "intent")
            lease = inspect.store.connection.execute(
                "SELECT expires FROM leases WHERE resource = ?", ("release-window:" + window["id"],),
            ).fetchone()
            binding = release_windows._window_binding(inspect.store, window)
            bound_target_leases = {}
            for resource in binding["protectedTargets"]:
                row = inspect.store.connection.execute(
                    "SELECT expires FROM leases WHERE resource = ?", (resource,),
                ).fetchone()
                bound_target_leases[resource] = row["expires"] if row else None
            reconcile_after = max([lease["expires"], *(
                value for value in bound_target_leases.values() if value is not None
            )]) + 1
            self.assertGreater(reconcile_after, lease["expires"])
            self.assertTrue(all(
                value is None or reconcile_after > value for value in bound_target_leases.values()
            ))
            version = window["version"]
            target = window["target"]
            request_digest = window["request_digest"]
            input_digest = frozen["digest"]
            expected_head = gitops.ref_value(mirror.authority, target)
            receipts_before = inspect.store.connection.execute("SELECT count(*) FROM receipts").fetchone()[0]

        reconcile_context = mirror.context(clock=lambda: reconcile_after)
        self.addCleanup(reconcile_context.close)
        reconcile_service = AuthorityService(
            reconcile_context,
            AuthorityContext(
                ModeConfiguration.bootstrap({
                    "deploymentMode": "cooperative", "modeGeneration": "1",
                    "modeConfigurationDigest": "sha256:" + "a" * 64,
                }),
                principal_id="midpublish-coordinator", roles=frozenset({"coordinator"}),
            ),
            mirror.authority,
        )
        reconciliation_exceptions = []
        reconcile_window = reconcile_service._reconcile_window_from_observed_state

        def capture_reconcile_exception(*args, **kwargs):
            try:
                return reconcile_window(*args, **kwargs)
            except Exception as error:
                reconciliation_exceptions.append(f"{type(error).__name__}: {error}")
                raise

        reconcile_service._reconcile_window_from_observed_state = capture_reconcile_exception
        reconcile_client = InProcessClient(reconcile_service)
        reconciled = reconcile_client.call(Request(
            "recovery.reconcile",
            {"resourceType": "release-window", "windowId": window["id"],
             "requestDigest": request_digest, "inputDigest": input_digest,
             "evidenceRef": "test:cli-midpublish-pre-receive-kill"},
            {"resourceVersion": version, "expectedRef": target, "expectedObjectId": expected_head},
        ))
        reconciliation_audits = [dict(row) for row in reconcile_context.store.connection.execute(
            "SELECT event, operation_id, record FROM audit_events WHERE operation_id LIKE 'reconcile_%' ORDER BY created",
        )]
        self.assertTrue(
            reconciled.ok,
            f"reconcile={reconciled.error!r}; window="
            f"{release_windows.active_for_authority(reconcile_context.store, str(mirror.authority))!r}; "
            f"journal={dict(reconcile_context.store.connection.execute('SELECT id,state,details FROM authority_journal WHERE id=?', (publish['id'],)).fetchone())!r}; "
            f"protected_targets={binding['protectedTargets']!r}; protected_lease_expiries={bound_target_leases!r}; "
            f"reconcile_clock={reconcile_after}; swallowed_inner_exception={reconciliation_exceptions!r}; "
            f"reconciliation_audits={reconciliation_audits!r}",
        )
        self.assertEqual((reconciled.data["state"], reconciled.data["outcome"]), ("ambiguous", "ambiguous"))
        self.assertEqual(reconciled.data["windowId"], window["id"])
        self.assertEqual({branch: mirror.head(branch) for branch in ("main", "dev")}, upstream_before)
        self.assertEqual(reconcile_context.store.connection.execute("SELECT count(*) FROM receipts").fetchone()[0], receipts_before)
        self.assertEqual(reconcile_context.store.connection.execute(
            "SELECT state FROM authority_journal WHERE id = ?", (publish["id"],),
        ).fetchone()[0], "intent")

        # A dispatched push is genuinely ambiguous: repeating the request gives
        # the same answer and the next release stays refused.
        ambiguous = release_windows.get(reconcile_context.store, window["id"])
        again = reconcile_client.call(Request(
            "recovery.reconcile",
            {"resourceType": "release-window", "windowId": window["id"],
             "requestDigest": request_digest, "inputDigest": input_digest,
             "evidenceRef": "test:cli-midpublish-repeat"},
            {"resourceVersion": ambiguous["version"], "expectedRef": target, "expectedObjectId": expected_head},
        ))
        self.assertTrue(again.ok, again.error)
        self.assertEqual((again.data["state"], again.data["outcome"]), ("ambiguous", "ambiguous"))

        # Documented operator procedure (docs/release-runbook.md): complete the
        # journalled publication so the upstream shows its exact postcondition,
        # then reconcile. Recovery closes the window only from that observation.
        with mirror.context() as inspect:
            journalled = json.loads(inspect.store.connection.execute(
                "SELECT details FROM authority_journal WHERE id = ?", (publish["id"],),
            ).fetchone()[0])
        hook.unlink()
        git(mirror.authority, "push", "--quiet", "--atomic", str(mirror.upstream), *journalled["refspecs"])
        if journalled["publish_staging"]:
            git(mirror.authority, "update-ref", "refs/heads/dev", local_release, upstream_before["dev"])
        closed = reconcile_client.call(Request(
            "recovery.reconcile",
            {"resourceType": "release-window", "windowId": window["id"],
             "requestDigest": request_digest, "inputDigest": input_digest,
             "evidenceRef": "test:cli-midpublish-operator-completed-push"},
            {"resourceVersion": ambiguous["version"], "expectedRef": target, "expectedObjectId": expected_head},
        ))
        self.assertTrue(closed.ok, closed.error)
        self.assertEqual((closed.data["state"], closed.data["outcome"]), ("closed", "reconciled"))
        self.assertEqual(closed.data["evidence"]["resolution"], "published")
        self.assertIsNone(release_windows.active_for_authority(reconcile_context.store, str(mirror.authority)))
        reconcile_context.close()
        # The killed process's target leases expire on the same (injected)
        # clock; the next release is then admitted and finds nothing to do.
        with mirror.context(clock=lambda: reconcile_after) as next_context:
            status, admitted = release_flow.release(next_context, None, "publish")
        self.assertEqual(status, "ok", admitted)
        self.assertIn(admitted["state"], ("nothing-to-release", "published"))
        self.assertEqual(mirror.head("main"), local_release)


class CheckPhaseSigkillTests(ReleaseCase):
    def test_cli_sigkill_during_checks_is_reconciled_not_applied_and_next_release_admitted(self):
        marker = Path(tempfile.mkdtemp()) / "check-started"
        self.addCleanup(lambda: marker.unlink(missing_ok=True))
        # The first run blocks (and is killed); a later run passes at once.
        block = ["python3", "-c",
                 f"import pathlib, sys, time; p = pathlib.Path({str(marker)!r}); "
                 "sys.exit(0) if p.exists() else (p.write_text('1'), time.sleep(300))"]
        mirror = self.make(checks={"unit": block})
        mirror.commit({"feature.txt": "killed during the check phase\n"})
        self.ready(mirror)
        service_record = mirror.state / "starlings-service.json"
        service_record.write_text(json.dumps({
            "schema": 2, "authority": str(mirror.authority.resolve()),
            "deploymentMode": "cooperative", "modeGeneration": "check-phase-sigkill-fixture-v1",
            "cooperativeRoles": ["coordinator", "policy_role", "staging"],
        }, sort_keys=True, separators=(",", ":")) + "\n")
        service_record.chmod(0o600)
        upstream_before = {branch: mirror.head(branch) for branch in ("main", "dev")}
        authority_before = {branch: mirror.head(branch, mirror.authority) for branch in ("main", "dev")}
        home = mirror.root / "cli-home"
        home.mkdir()
        env = {key: value for key, value in os.environ.items() if not key.startswith(("GIT_", "STARLINGS_"))}
        env.update({
            "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
            "STARLINGS_STATE_DIR": str(mirror.state), "HOME": str(home),
            "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0",
        })
        process = subprocess.Popen(
            [sys.executable, "-B", "-m", "starlings", "--json", "release", "--publish"],
            cwd=mirror.project, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            start_new_session=True,
        )
        try:
            wait_for(lambda: marker.exists() or process.poll() is not None)
            if process.poll() is not None:
                stdout, stderr = process.communicate(timeout=30)
                self.fail(f"CLI exited before the check barrier: {process.returncode}; {stdout!r}; {stderr!r}")
            os.killpg(process.pid, signal.SIGKILL)
            process.communicate(timeout=30)
        finally:
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.communicate(timeout=30)
        # The check runner puts checks in their own process group; end it too.
        subprocess.run(["pkill", "-KILL", "-f", str(marker)], check=False)

        with mirror.context() as inspect:
            window = release_windows.active_for_authority(inspect.store, str(mirror.authority))
            self.assertIsNotNone(window)
            frozen = release_windows.frozen_inputs(inspect.store, window["id"])
            self.assertEqual(frozen["inputs"]["mode"], "publish")
            self.assertEqual(inspect.store.connection.execute("SELECT count(*) FROM promotions").fetchone()[0], 0)
            batch_name = inspect.store.connection.execute(
                "SELECT batch FROM plans WHERE id = ?", (frozen["inputs"]["plan"]["id"],)).fetchone()["batch"]
            binding = release_windows._window_binding(inspect.store, window)
            expiries = [row["expires"] for row in inspect.store.connection.execute(
                "SELECT expires FROM leases").fetchall()]
            later = max(expiries) + 1
        self.assertEqual({branch: mirror.head(branch, mirror.authority) for branch in ("main", "dev")}, authority_before)

        reconcile_context = mirror.context(clock=lambda: later)
        self.addCleanup(reconcile_context.close)
        client = InProcessClient(AuthorityService(
            reconcile_context,
            AuthorityContext(
                ModeConfiguration.bootstrap({
                    "deploymentMode": "cooperative", "modeGeneration": "1",
                    "modeConfigurationDigest": "sha256:" + "a" * 64,
                }),
                principal_id="check-phase-coordinator", roles=frozenset({"coordinator"}),
            ),
            mirror.authority,
        ))
        reconciled = client.call(Request(
            "recovery.reconcile",
            {"resourceType": "release-window", "windowId": window["id"],
             "requestDigest": window["request_digest"], "inputDigest": frozen["digest"],
             "evidenceRef": "test:cli-check-phase-sigkill"},
            {"resourceVersion": window["version"], "expectedRef": window["target"],
             "expectedObjectId": authority_before["main"]},
        ))
        self.assertTrue(reconciled.ok, reconciled.error)
        self.assertEqual((reconciled.data["state"], reconciled.data["outcome"]), ("closed", "reconciled"))
        self.assertEqual(reconciled.data["evidence"]["resolution"], "not-applied")
        self.assertEqual(set(reconciled.data["evidence"]["observedRefs"]), {"refs/heads/main", "refs/heads/dev"})
        self.assertEqual(len(binding["protectedTargets"]), 2)
        reconcile_context.close()
        self.assertEqual({branch: mirror.head(branch) for branch in ("main", "dev")}, upstream_before)

        # The killed run is recovered as interrupted (never signed), then the
        # next release is admitted on the same clock and publishes.
        with mirror.context(clock=lambda: later) as next_context:
            status, recovered = promotion.recover(next_context, batch_name)
            self.assertEqual(status, "ok", recovered)
            status, released = release_flow.release(next_context, None, "publish")
        self.assertEqual(status, "ok", released)
        self.assertEqual(released["state"], "published")


class MS132ClientProcessFaultTests(ReleaseCase):
    def test_sigkill_during_clientport_stage_drain_keeps_link_and_never_reexecutes(self):
        fixture = Fixture(policy=policy_text())
        self.addCleanup(fixture.close)
        context = fixture.context()
        self.addCleanup(context.close)
        batches.prepare(context, "ms1-32-kill", ["lane-a"], str(fixture.authority))
        assignment = batches.assign(context, "ms1-32-kill", "task-a", "lane-a", "worker-a", [])[1]
        worktree = Path(assignment["worktree"])
        (worktree / "feature.txt").write_text("stage this change\n")
        git(worktree, "add", "feature.txt")
        git(worktree, "commit", "--quiet", "-m", "stage fixture change")
        handoff_head = git(worktree, "rev-parse", "HEAD")
        batches.handoff(context, "ms1-32-kill", "task-a", handoff_head, "review:ms1-32", [])
        batches.assemble(context, "ms1-32-kill", "lane-a")
        batches.freeze(context, "ms1-32-kill", "lane-a")
        target = "refs/heads/dev"
        before = fixture.head("dev")
        window_context = {
            "operation_id": "ms1-32-kill-window", "correlation_id": "corr-ms1-32-kill-window",
            "principal_id": "release-owner", "mode": "cooperative", "generation": "queue-test",
            "configuration_digest": "sha256:" + "c" * 64,
        }
        with audit.scope(context.store, method="release.execute", **window_context) as audit_context:
            window = release_windows.begin(
                context.store, str(fixture.authority), "refs/heads/main",
                operation_id=audit_context.operation_id, correlation_id=audit_context.correlation_id,
                request_digest="f" * 64,
            )
        client = InProcessClient(AuthorityService(
            context, AuthorityContext(cooperative_mode(), principal_id="stage-coordinator", roles=frozenset({"staging"})),
            fixture.authority,
        ))
        staged_request = Request(
            "candidate.stage", {"batch": "ms1-32-kill", "laneIds": ["lane-a"]},
            {"resourceVersion": 0, "expectedRef": target, "expectedObjectId": before},
            "ms1-32-client-stage-kill-001",
        )
        queued = client.accept_operation(staged_request)
        self.assertTrue(queued.ok, queued.error)
        stage_id = queued.data["operation"]["id"]
        with audit.scope(context.store, method="release.execute", **window_context):
            permit = release_windows.issue_write_permit(context.store, window["id"], window["_lease"])
            release_windows.close(
                context.store, window["id"], window["version"], "success",
                evidence={"phase": "completed", "result_state": "success"}, permit=permit,
            )
        advance = client.accept_operation(Request(
            "release.advance",
            {"windowId": window["id"], "operationId": stage_id,
             "expectedRef": target, "expectedHead": before, "expectedVersion": 0},
            {"resourceVersion": 0, "expectedRef": target, "expectedObjectId": before},
            "ms1-32-client-release-advance-001",
        ))
        self.assertTrue(advance.ok, advance.error)
        parent_id = advance.data["operation"]["id"]
        marker, fifo = Path(fixture.root) / "stage-before-write", Path(fixture.root) / "stage-before-write.fifo"
        os.mkfifo(fifo)
        env = {key: value for key, value in os.environ.items()
               if key not in ("STARLINGS_TEST_GUEST_IMAGE", "STARLINGS_TEST_GUEST_ROOT")}
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
        process = subprocess.Popen(
            [sys.executable, "-c", STAGE_DRAIN_WORKER,
             str(fixture.state), str(fixture.project), str(fixture.authority), parent_id, str(marker), str(fifo)],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
        )
        try:
            wait_for(lambda: marker.exists() or process.poll() is not None)
            if process.poll() is not None:
                stdout, stderr = process.communicate(timeout=30)
                self.fail(f"stage drain worker exited before the real kill barrier: {process.returncode}; {stdout!r}; {stderr!r}")
            process.kill()
            process.communicate(timeout=30)
            self.assertEqual(process.returncode, -9)
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate(timeout=30)

        reopened = fixture.context()
        self.addCleanup(reopened.close)
        recovered = InProcessClient(AuthorityService(
            reopened, AuthorityContext(cooperative_mode(), principal_id="stage-coordinator", roles=frozenset({"staging"})),
            fixture.authority,
        ))
        parent = recovered.get_operation(parent_id)
        child_link = staging_queue.drain_child_for_operation(reopened.store, stage_id)
        self.assertIsNotNone(child_link)
        child_id = child_link["operationId"]
        child = reopened.store.connection.execute(
            "SELECT state, phase FROM operations WHERE id = ?", (child_id,),
        ).fetchone()
        candidate_states = [row[0] for row in reopened.store.connection.execute(
            "SELECT state FROM candidates WHERE batch = ?", ("ms1-32-kill",),
        )]
        self.assertEqual(fixture.head("dev"), before)
        self.assertEqual(candidate_states, ["prepared"])
        self.assertEqual(reopened.store.connection.execute("SELECT count(*) FROM receipts").fetchone()[0], 0)
        self.assertEqual(reopened.store.connection.execute("SELECT count(*) FROM promotions").fetchone()[0], 0)
        self.assertTrue(parent.ok, parent.error)
        self.assertNotEqual(parent.data["state"], "succeeded")
        self.assertNotEqual(tuple(child), ("succeeded", "terminal"))
        retry = recovered.execute_operation(parent_id)
        self.assertTrue(retry.ok, retry.error)
        self.assertEqual(retry.operation_handle["state"], "running")
        self.assertTrue(retry.operation_handle["reconciliationRequired"])
        self.assertEqual(retry.operation_handle["id"], parent_id)
        self.assertEqual(tuple(reopened.store.connection.execute(
            "SELECT state, phase FROM operations WHERE id = ?", (child_id,),
        ).fetchone()), ("running", "owner-dispatch"))
        self.assertEqual(fixture.head("dev"), before)
        self.assertEqual([row[0] for row in reopened.store.connection.execute(
            "SELECT state FROM candidates WHERE batch = ?", ("ms1-32-kill",),
        )], ["prepared"])

    def test_clientport_run_cancel_stops_blocked_check_without_passing_or_replaying(self):
        with tempfile.TemporaryDirectory(prefix="starlings-ms1-32-cancel-") as scratch:
            gate = Path(scratch) / "quota-gate.fifo"
            check_started = Path(scratch) / "check-started"
            process_started = Path(scratch) / "process-started.json"
            os.mkfifo(gate)
            check = ["python3", "-c", f"import pathlib; pathlib.Path({str(check_started)!r}).touch(); open({str(gate)!r}).read()"]
            fixture = Fixture(policy=quality_policy({"blocked": check}), parent=scratch)
            self.addCleanup(fixture.close)
            with fixture.context() as ctx:
                from starlings import batches, signer, verifier
                verifier.trust(ctx, str(fixture.authority), fixture.head("dev"), "review:policy")
                signer.init(ctx.root)
                batches.prepare(ctx, "b1", ["ledger"], str(fixture.authority))
                assignment = batches.assign(ctx, "b1", "solo", "ledger", "worker-a", [])[1]
                handoff = fixture.work(assignment["worktree"], {"ledger.txt": "total = 1\n"}, "change")
                batches.handoff(ctx, "b1", "solo", handoff, "review:task", [])
                batches.assemble(ctx, "b1", "ledger")
                batches.freeze(ctx, "b1", "ledger")
                batches.stage(ctx, "b1", ["ledger"])

            context = fixture.context()
            self.addCleanup(context.close)
            owner = InProcessClient(AuthorityService(context, quality_service_context(), fixture.authority))
            plan_args = {"batch": "b1", "gate": "staging"}
            fence = owner.call(Request("quality.fence.get", plan_args))
            self.assertTrue(fence.ok, fence.error)
            plan_request = Request(
                "plan.create", dict(plan_args, candidateId=fence.data["candidateId"]),
                {key: fence.data[key] for key in (
                    "resourceVersion", "expectedRef", "expectedObjectId", "policyDigest", "candidateId",
                )},
                "ms1-32-cancel-plan-001",
            )
            planned = owner.submit(plan_request)
            self.assertTrue(planned.ok, planned.error)
            plan = planned.data
            run_request = Request(
                "run.start", {"planId": plan["planId"], "forceFresh": False},
                {"resourceVersion": 1, "expectedRef": plan["target"],
                 "expectedObjectId": plan["candidate"]["commit"], "candidateId": plan["candidate"]["id"]},
                "ms1-32-cancel-run-001",
            )
            accepted = owner.accept_operation(run_request)
            self.assertTrue(accepted.ok, accepted.error)
            operation_id = accepted.data["operation"]["id"]
            env = {key: value for key, value in os.environ.items()
                   if key not in ("STARLINGS_TEST_GUEST_IMAGE", "STARLINGS_TEST_GUEST_ROOT")}
            env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src") + os.pathsep + str(Path(__file__).resolve().parent)
            process = subprocess.Popen(
                [sys.executable, "-c", RUN_OPERATION_WORKER,
                 str(fixture.state), str(fixture.project), str(fixture.authority), operation_id, str(process_started)],
                env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
            )
            try:
                wait_for(lambda: check_started.exists() or process.poll() is not None)
                if process.poll() is not None:
                    stdout, stderr = process.communicate(timeout=30)
                    self.fail(f"ClientPort run exited before the quota barrier: {process.returncode}; {stdout!r}; {stderr!r}")
                self.assertTrue(process_started.exists())
                run_id = json.loads(process_started.read_text())["run"]

                cancel_context = fixture.context()
                self.addCleanup(cancel_context.close)
                cancel_client = InProcessClient(AuthorityService(
                    cancel_context, quality_service_context(principal_id="cancel-owner"), fixture.authority,
                ))
                observed_run = cancel_client.call(Request("run.get", {"resourceId": run_id}))
                self.assertTrue(observed_run.ok, observed_run.error)
                canceled = cancel_client.submit(Request(
                    "run.cancel", {"runId": run_id},
                    {"expectedRunFingerprint": observed_run.data["runFingerprint"]},
                    "ms1-32-cancel-active-001",
                ))
                self.assertTrue(canceled.ok, canceled.error)
                stdout, stderr = process.communicate(timeout=30)
                self.assertEqual(process.returncode, 0, stderr.decode("utf-8", "replace"))
                worker_response = json.loads(stdout.splitlines()[-1])
                self.assertFalse(worker_response["ok"])
            finally:
                if process_started.exists():
                    try:
                        child_pid = int(json.loads(process_started.read_text())["pid"])
                        os.killpg(child_pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                if process.poll() is None:
                    process.kill()
                process.communicate(timeout=30)

            reopened = fixture.context()
            self.addCleanup(reopened.close)
            recovered = InProcessClient(AuthorityService(reopened, quality_service_context(), fixture.authority))
            exact_retry = recovered.submit(run_request)
            self.assertFalse(exact_retry.ok)
            self.assertEqual(exact_retry.error.code, "failed_check")
            self.assertEqual(exact_retry.operation_handle["id"], operation_id)
            self.assertEqual(exact_retry.operation_handle["state"], "failed")
            runs = reopened.store.connection.execute("SELECT state, receipt_id FROM runs WHERE plan_id = ?", (plan["planId"],)).fetchall()
            self.assertEqual(len(runs), 1)
            self.assertIn(runs[0]["state"], ("failed", "interrupted", "cancelled"))
            if runs[0]["receipt_id"] is not None:
                checked = recovered.call(Request("receipt.check", {"receiptId": runs[0]["receipt_id"]}))
                self.assertTrue(checked.ok, checked.error)
                self.assertEqual(checked.data["status"], "failed")
                self.assertFalse(checked.data["authorizes"])
            self.assertEqual(reopened.store.connection.execute("SELECT count(*) FROM promotions").fetchone()[0], 0)
