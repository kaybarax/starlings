"""Public CLI trunk workflows against disposable local bare authorities.

This file deliberately stays narrow.  Process-death recovery barriers live in
the external qualification driver because they need an owned OS process.
"""

from __future__ import annotations

import json
import os
from contextlib import closing
from pathlib import Path
import subprocess
import time
import unittest

from fixtures import git
import test_trunk_release as release_helpers


ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = Path(os.environ.get(
    "STARLINGS_PUBLIC_QUALIFICATION_EVIDENCE",
    "/tmp/starlings-public-qualification",
))


class TrunkPublicCliQualification(unittest.TestCase):
    """Exercise the installed command surface and inspect persisted artifacts."""

    def make_fixture(self, *, no_op: bool, local_bare: bool, approvals: int = 0,
                     scope: str = "full"):
        owner = release_helpers.TrunkReleaseCompositionTests()
        owner.setUp()
        self.addCleanup(owner.doCleanups)
        context, authority = owner.prepare(
            no_op=no_op, local_bare=local_bare, approvals=approvals, scope=scope,
        )
        project = owner.fixture.mirror.project
        upstream = owner.fixture.mirror.upstream
        initial = git(authority, "rev-parse", "refs/heads/main")
        config = {
            "schema": 2,
            "authority": str(authority),
            "deploymentMode": "cooperative",
            "modeGeneration": "ms1-public-qualification",
            "cooperativeRoles": ["policy_role", "staging", "coordinator"],
        }
        config_path = context.root / "starlings-service.json"
        config_path.write_text(json.dumps(config, sort_keys=True, separators=(",", ":")) + "\n")
        config_path.chmod(0o600)
        context.close()
        return owner, authority, upstream, project, context.root, initial

    def cli(self, tag: str, authority: Path, project: Path, state: Path, *args: str,
            subcommand: str = "release"):
        safe_bin = Path(os.environ["STARLINGS_QUALIFICATION_BIN"])
        env = {
            "HOME": os.environ["STARLINGS_QUALIFICATION_HOME"],
            "PATH": f"{safe_bin}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "PYTHONPATH": str(ROOT / "src"),
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
            "LC_ALL": "C",
            "STARLINGS_DENYLIST": os.environ.get("STARLINGS_DENYLIST", ""),
        }
        for name in ("STARLINGS_TEST_GUEST_IMAGE", "STARLINGS_TEST_GUEST_ROOT", "STARLINGS_STATE_DIR",
                     "GIT_SSH", "GIT_SSH_COMMAND", "GIT_ASKPASS", "SSH_AUTH_SOCK", "PYTHONHOME", "PYTHONPATH"):
            # PYTHONPATH is restored below to the checkout's source tree.
            env.pop(name, None)
        env["PYTHONPATH"] = str(ROOT / "src")
        command = [str(safe_bin / "python3"), "-m", "starlings", "--json", subcommand]
        if subcommand == "release":
            command.extend(["--batch", "trunk-batch"])
        command.extend([
            "--state-dir", str(state), "--directory", str(project), *args,
        ])
        if subcommand == "release":
            command.extend(["--authority", str(authority)])
        process = subprocess.Popen(command, cwd=ROOT, env=env, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, text=True)
        stdout, stderr = process.communicate(timeout=300)
        record = {
            "class": "public-cli",
            "command": command,
            "pid": process.pid,
            "exit": process.returncode,
            "stdout": stdout,
            "stderr": stderr,
        }
        EVIDENCE.mkdir(parents=True, exist_ok=True)
        (EVIDENCE / f"{tag}.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
        self.assertEqual(stderr, "", stderr)
        return process.returncode, json.loads(stdout)

    def operation(self, state: Path):
        import sqlite3
        connection = sqlite3.connect(state / "starlings.db")
        connection.row_factory = sqlite3.Row
        try:
            row = connection.execute(
                "SELECT id,principal_id,request_json,state,terminal_json FROM operations "
                "WHERE method='release.execute' ORDER BY created DESC LIMIT 1",
            ).fetchone()
            return dict(row) if row is not None else None
        finally:
            connection.close()

    def process_death_case(self, tag: str, *, after_proof: bool, approval_only: bool = False):
        _owner, authority, _upstream, project, state, initial = self.make_fixture(
            no_op=True, local_bare=True, approvals=1 if approval_only else 0,
            scope="none" if approval_only else "full",
        )
        marker = state / (tag + ".barrier.json")
        release_barrier = state / (tag + ".continue")
        barrier = "release-trunk-noop-proof-recorded" if after_proof else "run-started"
        worker = r'''
import json, sys, time
from pathlib import Path
from starlings import audit, batches
from starlings.service import AuthorityContext, AuthorityService, ModeConfiguration, Request
state, project, authority, marker, release_barrier = map(Path, sys.argv[1:6])
barrier = sys.argv[6]
request_arguments = json.loads(sys.argv[7])
with batches.Context(state, project, create=False) as context:
    mode = ModeConfiguration.bootstrap({
        "deploymentMode": "cooperative", "modeGeneration": "ms1-process-qualification",
        "modeConfigurationDigest": "sha256:" + "a" * 64,
    })
    service = AuthorityService(context, AuthorityContext(
        mode, principal_id="cooperative-local-owner",
        roles=frozenset({"staging", "policy_role", "coordinator"}), local_state_owner=True,
    ), authority)
    fence = service.call(Request("authority.fence.get", {"trunkBatch": "trunk-batch"}))
    if not fence.ok:
        raise SystemExit("fence rejected: " + str(fence.error))
    def hook(point, facts):
        if point != barrier:
            return
        window_id = facts.get("window_id")
        if window_id is None:
            active = audit.current()
            window = context.store.connection.execute(
                "SELECT id FROM release_windows WHERE operation_id=?",
                (active[1].operation_id,),
            ).fetchone()
            window_id = window["id"]
        window = context.store.connection.execute(
            "SELECT operation_id FROM release_windows WHERE id=?", (window_id,),
        ).fetchone()
        row = context.store.connection.execute(
            "SELECT id FROM audit_events WHERE operation_id=? AND event='check-evidence' "
            "AND record LIKE '%trunk-noop:v1:%' ORDER BY created DESC LIMIT 1",
            (window["operation_id"],),
        ).fetchone()
        Path(marker).write_text(json.dumps({
            "windowId": window_id, "operationId": window["operation_id"],
            "evidenceId": row["id"] if row else None,
            "point": point, "proofPresent": row is not None,
            "target": context.store.connection.execute(
                "SELECT target FROM release_windows WHERE id=?", (window_id,),
            ).fetchone()["target"],
        }, sort_keys=True) + "\n")
        while not Path(release_barrier).exists():
            time.sleep(0.01)
    context.hook = hook
    response = service.submit(Request(
        "release.execute", request_arguments,
        fence.data, "qualification-child-operation-" + barrier,
    ))
    diagnostic = {
        "operations": [dict(row) for row in context.store.connection.execute(
            "SELECT id,method,state,request_digest FROM operations ORDER BY created",
        ).fetchall()],
        "windows": [dict(row) for row in context.store.connection.execute(
            "SELECT id,state,outcome,operation_id FROM release_windows ORDER BY opened",
        ).fetchall()],
    }
    print(json.dumps({"ok": response.ok, "data": response.data, "diagnostic": diagnostic,
                      "error": str(response.error) if response.error else None}, sort_keys=True))
'''
        safe_bin = Path(os.environ["STARLINGS_QUALIFICATION_BIN"])
        child_env = {
            "HOME": os.environ["STARLINGS_QUALIFICATION_HOME"],
            "PATH": f"{safe_bin}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "PYTHONPATH": f"{ROOT / 'src'}:{ROOT / 'tests'}",
            "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C",
        }
        command = [str(safe_bin / "python3"), "-c", worker,
                   str(state), str(project), str(authority), str(marker), str(release_barrier), barrier,
                   json.dumps({"releaseMode": "promote", "trunkBatch": "trunk-batch",
                               "leaseSeconds": 600,
                               **({"approvalReview": "review:approval-only-qualification"}
                                  if approval_only else {})})]
        child = subprocess.Popen(command, cwd=ROOT, env=child_env, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, text=True)
        deadline = time.monotonic() + 30
        while not marker.exists() and child.poll() is None and time.monotonic() < deadline:
            time.sleep(0.01)
        if not marker.exists():
            child.kill()
            stdout, stderr = child.communicate(timeout=10)
            self.fail(f"child failed before barrier; pid={child.pid}; stdout={stdout}; stderr={stderr}")
        barrier_facts = json.loads(marker.read_text())
        child.kill()
        stdout, stderr = child.communicate(timeout=10)
        self.assertEqual(child.returncode, -9, (child.pid, stdout, stderr))
        self.assertEqual(barrier_facts["proofPresent"], after_proof)
        (EVIDENCE / f"{tag}-child.json").write_text(json.dumps({
            "class": "service-client-api barrier; recovery is public CLI",
            "command": command, "pid": child.pid, "exit": child.returncode,
            "stdout": stdout, "stderr": stderr, "barrier": barrier_facts,
        }, indent=2, sort_keys=True) + "\n")

        # Expire only leases to model owner death deterministically; no owner
        # result/window outcome rows are seeded or edited.
        import sqlite3
        connection = sqlite3.connect(state / "starlings.db")
        try:
            window = connection.execute(
                "SELECT target FROM release_windows WHERE id=?", (barrier_facts["windowId"],),
            ).fetchone()
            connection.execute(
                "UPDATE leases SET expires=0 WHERE resource IN (?, ?)",
                ("release-window:" + barrier_facts["windowId"],
                 f"target:{authority}:{window[0]}"),
            )
            connection.commit()
        finally:
            connection.close()
        evidence_ref = barrier_facts["evidenceId"] if after_proof else "qualification-missing-proof"
        code, recovered = self.cli(
            tag + "-recovery", authority, project, state,
            "--window", barrier_facts["windowId"], "--evidence-ref", evidence_ref,
            subcommand="recover",
        )
        self.assertEqual(code, 0, recovered)
        with closing(sqlite3.connect(state / "starlings.db")) as connection:
            current = connection.execute(
                "SELECT state,outcome FROM release_windows WHERE id=?",
                (barrier_facts["windowId"],),
            ).fetchone()
            operation = connection.execute(
                "SELECT state FROM operations WHERE id=?", (barrier_facts["operationId"],),
            ).fetchone()
            promotions = connection.execute("SELECT count(*) FROM promotions").fetchone()[0]
        if after_proof:
            self.assertEqual(recovered["data"]["outcome"], "reconciled", recovered)
            self.assertEqual(recovered["data"]["evidence"]["resolution"], "landed", recovered)
            self.assertEqual(current, ("closed", "reconciled"))
            self.assertNotEqual(operation[0], "succeeded")
            self.assertEqual(promotions, 0)
            if approval_only:
                self.assertEqual(
                    recovered["data"]["evidence"]["gateProof"]["kind"],
                    "approval-authorization",
                )
        else:
            # Without the gate proof the no-op release is never reported as
            # landed; it landed and published nothing, so the window closes as not-applied.
            self.assertEqual(recovered["data"]["outcome"], "reconciled", recovered)
            self.assertEqual(recovered["data"]["evidence"]["resolution"], "not-applied", recovered)
            self.assertNotIn("gateProof", recovered["data"]["evidence"])
            self.assertNotIn("noOp", recovered["data"]["evidence"])
            self.assertEqual(current, ("closed", "reconciled"))
            self.assertNotEqual(operation[0], "succeeded")
            self.assertEqual(promotions, 0)
        self.assertEqual(git(authority, "rev-parse", "refs/heads/main"), initial)
        (EVIDENCE / f"{tag}-result.json").write_text(json.dumps({
            "class": "public CLI recovery after real child SIGKILL",
            "barrier": barrier_facts, "recovery": recovered, "exit": code,
            "targetRef": "refs/heads/main", "targetBefore": initial,
            "targetAfter": git(authority, "rev-parse", "refs/heads/main"),
            "window": current, "operationState": operation[0],
            "promotionCount": promotions,
        }, indent=2, sort_keys=True) + "\n")

    def test_separate_child_death_recovers_real_noop_proof_and_missing_proof(self):
        self.process_death_case("child-ci-proof", after_proof=True)
        self.process_death_case("child-approval-only-proof", after_proof=True, approval_only=True)
        self.process_death_case("child-missing-proof", after_proof=False)

    def provider_process_death_case(self, tag: str, *, stage: str):
        _owner, authority, upstream, project, state, local_before = self.make_fixture(
            no_op=False, local_bare=False,
        )
        provider_before = git(upstream, "rev-parse", "refs/heads/main")
        write_count = state / (tag + ".provider-writes")
        hook = upstream / "hooks" / "pre-receive"
        hook.write_text(f"#!/bin/sh\nprintf x >> '{write_count}'\ncat >/dev/null\n")
        hook.chmod(0o700)
        marker = state / (tag + ".barrier.json")
        release_barrier = state / (tag + ".continue")
        barrier = {
            "local-only": "trunk-provider-before-dispatch",
            "unknown-after-push": "after-provider-push",
            "completed": "after-provider-complete-before-window-close",
        }[stage]
        worker = r'''
import json, sys, time
from pathlib import Path
from starlings import audit, batches, promotion as promotion_module, upstream as upstream_module
from starlings.service import AuthorityContext, AuthorityService, ModeConfiguration, Request
state, project, authority, marker, release_barrier = map(Path, sys.argv[1:6])
barrier = sys.argv[6]
def wait_at(point, facts):
    active = audit.current()
    window = context.store.connection.execute(
        "SELECT id FROM release_windows WHERE operation_id=?",
        (active[1].operation_id,),
    ).fetchone()
    Path(marker).write_text(json.dumps({
        "windowId": window["id"], "operationId": active[1].operation_id,
        "facts": facts, "point": point,
    }, sort_keys=True) + "\n")
    while not Path(release_barrier).exists():
        time.sleep(0.01)
with batches.Context(state, project, create=False) as context:
    mode = ModeConfiguration.bootstrap({
        "deploymentMode": "cooperative", "modeGeneration": "ms1-provider-process-qualification",
        "modeConfigurationDigest": "sha256:" + "d" * 64,
    })
    service = AuthorityService(context, AuthorityContext(
        mode, principal_id="cooperative-local-owner",
        roles=frozenset({"staging", "policy_role", "coordinator"}), local_state_owner=True,
    ), authority)
    fence = service.call(Request("authority.fence.get", {"trunkBatch": "trunk-batch"}))
    if not fence.ok:
        raise SystemExit("fence rejected: " + str(fence.error))
    if barrier == "trunk-provider-before-dispatch":
        def context_hook(point, facts):
            if point == barrier:
                wait_at(point, facts)
        context.hook = context_hook
    elif barrier == "after-provider-complete-before-window-close":
        original_promote = promotion_module.promote
        def intercepted_promote(*args, **kwargs):
            result = original_promote(*args, **kwargs)
            wait_at(barrier, {"promotionResult": result[1] if isinstance(result, tuple) else None})
            return result
        promotion_module.promote = intercepted_promote
    else:
        original_run = upstream_module.run
        def intercepted_run(authority_path, *args, **kwargs):
            result = original_run(authority_path, *args, **kwargs)
            if args and args[0] == "push":
                wait_at(barrier, {"gitCommand": "push", "returncode": result.returncode})
            return result
        upstream_module.run = intercepted_run
    response = service.submit(Request(
        "release.execute", {"releaseMode": "publish", "trunkBatch": "trunk-batch",
                             "leaseSeconds": 600},
        fence.data, "qualification-provider-child-" + barrier,
    ))
    print(json.dumps({"ok": response.ok, "error": str(response.error) if response.error else None}))
'''
        safe_bin = Path(os.environ["STARLINGS_QUALIFICATION_BIN"])
        child_env = {
            "HOME": os.environ["STARLINGS_QUALIFICATION_HOME"],
            "PATH": f"{safe_bin}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "PYTHONPATH": f"{ROOT / 'src'}:{ROOT / 'tests'}",
            "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C",
        }
        command = [str(safe_bin / "python3"), "-c", worker,
                   str(state), str(project), str(authority), str(marker), str(release_barrier), barrier]
        child = subprocess.Popen(command, cwd=ROOT, env=child_env, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, text=True)
        deadline = time.monotonic() + 90
        while not marker.exists() and child.poll() is None and time.monotonic() < deadline:
            time.sleep(0.01)
        if not marker.exists():
            child.kill()
            stdout, stderr = child.communicate(timeout=10)
            self.fail(f"provider child failed before barrier; pid={child.pid}; stdout={stdout}; stderr={stderr}")
        barrier_facts = json.loads(marker.read_text())
        child.kill()
        stdout, stderr = child.communicate(timeout=10)
        self.assertEqual(child.returncode, -9, (child.pid, stdout, stderr))
        (EVIDENCE / f"{tag}-child.json").write_text(json.dumps({
            "class": "service-client API barrier; actual local bare push; recovery is public CLI",
            "command": command, "pid": child.pid, "exit": child.returncode,
            "stdout": stdout, "stderr": stderr, "barrier": barrier_facts,
            "providerHeadBefore": provider_before,
            "localTargetBefore": local_before,
            "localTargetAtBarrier": git(authority, "rev-parse", "refs/heads/main"),
            "providerHeadAtBarrier": git(upstream, "rev-parse", "refs/heads/main"),
            "providerWriteCountAtBarrier": write_count.read_text() if write_count.exists() else "",
        }, indent=2, sort_keys=True) + "\n")

        import sqlite3
        connection = sqlite3.connect(state / "starlings.db")
        try:
            window_target = connection.execute(
                "SELECT target FROM release_windows WHERE id=?", (barrier_facts["windowId"],),
            ).fetchone()[0]
            connection.execute(
                "UPDATE leases SET expires=0 WHERE resource IN (?, ?)",
                ("release-window:" + barrier_facts["windowId"],
                 f"target:{authority}:{window_target}"),
            )
            connection.commit()
        finally:
            connection.close()
        evidence_ref = "qualification-provider-outcome"
        code, recovered = self.cli(
            tag + "-recovery", authority, project, state,
            "--window", barrier_facts["windowId"], "--evidence-ref", evidence_ref,
            subcommand="recover",
        )
        completed = stage == "completed"
        provider_applied = stage in {"unknown-after-push", "completed"}
        expected_code = 0 if completed else 5
        self.assertEqual(code, expected_code, recovered)
        restart = None
        if not completed:
            restart_code, restart = self.cli(
                tag + "-release-restart", authority, project, state,
                "--publish", subcommand="release",
            )
            self.assertNotEqual(restart_code, 0, restart)
        provider_after = git(upstream, "rev-parse", "refs/heads/main")
        local_after = git(authority, "rev-parse", "refs/heads/main")
        writes_after = write_count.read_text() if write_count.exists() else ""
        with closing(sqlite3.connect(state / "starlings.db")) as connection:
            window_state = connection.execute(
                "SELECT state,outcome FROM release_windows WHERE id=?",
                (barrier_facts["windowId"],),
            ).fetchone()
            promotions = connection.execute(
                "SELECT state,new FROM promotions ORDER BY created",
            ).fetchall()
            journals = connection.execute(
                "SELECT state,details FROM authority_journal WHERE operation='trunk-provider' ORDER BY created",
            ).fetchall()
        if completed:
            self.assertEqual(recovered["data"]["outcome"], "reconciled", recovered)
            self.assertEqual(
                recovered["data"]["evidence"]["basis"],
                "same-operation-trunk-promotion-and-provider-proof",
            )
            self.assertEqual(window_state, ("closed", "reconciled"))
            self.assertNotEqual(provider_after, provider_before)
            self.assertEqual(writes_after, "x")
            self.assertEqual(len(promotions), 1)
            self.assertEqual(promotions[0][0], "landed")
            self.assertEqual(provider_after, promotions[0][1])
            self.assertEqual(local_after, promotions[0][1])
            self.assertEqual(journals[0][0], "complete")
        elif stage == "unknown-after-push":
            self.assertEqual(recovered["data"]["outcome"], "ambiguous", recovered)
            self.assertEqual(window_state, ("ambiguous", None))
            self.assertNotEqual(provider_after, provider_before)
            self.assertEqual(writes_after, "x")
            self.assertEqual(len(promotions), 1)
            self.assertIn(promotions[0][0], {"intent", "ambiguous"})
            self.assertNotEqual(local_after, local_before)
            self.assertEqual(journals[0][0], "dispatching")
            details = json.loads(journals[0][1])
            self.assertEqual((details["dispatchVersion"], details["dispatchState"]), (1, "dispatching"))
        elif stage == "local-only":
            self.assertEqual(recovered["data"]["outcome"], "ambiguous", recovered)
            self.assertEqual(recovered["status"], "parked")
            self.assertEqual(provider_after, provider_before)
            self.assertEqual(writes_after, "")
            self.assertEqual(len(promotions), 1)
            self.assertEqual(promotions[0][0], "intent")
            self.assertNotEqual(local_after, local_before)
            self.assertEqual(journals[0][0], "prepared")
            prepared = json.loads(journals[0][1])
            self.assertEqual((prepared["dispatchVersion"], prepared["dispatchState"]), (1, "prepared"))

            continue_code, continued = self.cli(
                tag + "-continue-provider", authority, project, state,
                "--window", barrier_facts["windowId"], "--evidence-ref", evidence_ref,
                "--continue-provider", subcommand="recover",
            )
            self.assertEqual(continue_code, 4, continued)
            self.assertEqual(continued["status"], "pending")
            self.assertEqual(continued["data"]["outcome"], "provider-continued")
            self.assertEqual(git(upstream, "rev-parse", "refs/heads/main"), promotions[0][1])
            self.assertEqual(write_count.read_text(), "x")
            with closing(sqlite3.connect(state / "starlings.db")) as connection:
                self.assertEqual(connection.execute("SELECT state FROM promotions").fetchone()[0], "landed")
                self.assertEqual(connection.execute(
                    "SELECT state FROM release_windows WHERE id=?", (barrier_facts["windowId"],),
                ).fetchone()[0], "ambiguous")

            final_code, final_recovery = self.cli(
                tag + "-continued-recovery", authority, project, state,
                "--window", barrier_facts["windowId"], "--evidence-ref", evidence_ref,
                subcommand="recover",
            )
            self.assertEqual(final_code, 0, final_recovery)
            self.assertEqual(final_recovery["data"]["outcome"], "reconciled")
            self.assertEqual(write_count.read_text(), "x")
            with closing(sqlite3.connect(state / "starlings.db")) as connection:
                window_state = connection.execute(
                    "SELECT state,outcome FROM release_windows WHERE id=?", (barrier_facts["windowId"],),
                ).fetchone()
                promotions = connection.execute("SELECT state,new FROM promotions ORDER BY created").fetchall()
                journals = connection.execute(
                    "SELECT state,details FROM authority_journal WHERE operation='trunk-provider' ORDER BY created",
                ).fetchall()
            self.assertEqual(window_state, ("closed", "reconciled"))
            self.assertEqual(promotions[0][0], "landed")
            self.assertEqual(journals[0][0], "complete")
            provider_after = git(upstream, "rev-parse", "refs/heads/main")
            local_after = git(authority, "rev-parse", "refs/heads/main")
            writes_after = write_count.read_text()
        self.assertEqual(writes_after, "x" if provider_applied or stage == "local-only" else "")
        self.assertEqual(len(journals), 1)
        (EVIDENCE / f"{tag}-result.json").write_text(json.dumps({
            "class": "recovery through public CLI against fictional local bare provider",
            "recovery": recovered, "exit": code, "restart": restart,
            "continuation": continued if stage == "local-only" else None,
            "finalRecovery": final_recovery if stage == "local-only" else None,
            "window": window_state,
            "localTargetBefore": local_before, "localTargetAfter": local_after,
            "providerHeadBefore": provider_before, "providerHeadAfter": provider_after,
            "providerWriteCount": writes_after, "promotion": [list(row) for row in promotions],
            "providerJournal": [list(row) for row in journals],
        }, indent=2, sort_keys=True) + "\n")

    def test_separate_child_death_reconciles_published_provider_and_parks_local_only(self):
        self.provider_process_death_case("child-provider-local-only", stage="local-only")
        self.provider_process_death_case("child-provider-unknown-after-push", stage="unknown-after-push")
        self.provider_process_death_case("child-provider-complete-before-window-close", stage="completed")

    def test_public_cli_local_bare_noop_runs_ci_and_preserves_exact_target(self):
        _owner, authority, _upstream, project, state, initial = self.make_fixture(
            no_op=True, local_bare=True,
        )
        code, result = self.cli("cli-local-bare-noop", authority, project, state)
        self.assertEqual(code, 0, result)
        self.assertTrue(result["ok"], result)
        data = result["data"]
        self.assertEqual((data["state"], data["topology"], data["target"]),
                         ("no-op", "trunk-only", "main"))
        self.assertTrue(data["no_op"])
        self.assertFalse(data["written"])
        self.assertEqual(data["commit"], initial)
        self.assertTrue(data["trunk_inputs_id"])
        self.assertTrue(data["trunk_candidate_id"])
        self.assertIn("release_window", data)
        self.assertEqual(git(authority, "rev-parse", "refs/heads/main"), initial)
        operation = self.operation(state)
        self.assertEqual(operation["state"], "succeeded")
        request = json.loads(operation["request_json"])
        self.assertEqual(request["arguments"]["trunkBatch"], "trunk-batch")
        self.assertEqual(request["arguments"]["releaseMode"], "promote")
        import sqlite3
        connection = sqlite3.connect(state / "starlings.db")
        try:
            self.assertEqual(connection.execute("SELECT count(*) FROM promotions").fetchone()[0], 0)
            self.assertEqual(connection.execute(
                "SELECT count(*) FROM audit_events WHERE operation_id=? AND event='check-evidence' "
                "AND record LIKE '%trunk-noop:v1:%'",
                (operation["id"],),
            ).fetchone()[0], 1)
        finally:
            connection.close()
        (EVIDENCE / "cli-local-bare-noop-result.json").write_text(json.dumps({
            "class": "public CLI, local-bare, trunk-only no-op with signed CI receipt",
            "operation": operation, "request": request, "state": data["state"],
            "targetRef": "refs/heads/main", "targetBefore": initial,
            "targetAfter": git(authority, "rev-parse", "refs/heads/main"),
            "trunkInputsId": data["trunk_inputs_id"],
            "trunkCandidateId": data["trunk_candidate_id"],
            "releaseWindow": data["release_window"], "promotionCount": 0,
        }, indent=2, sort_keys=True) + "\n")

    def test_public_cli_mirror_publish_uses_check_and_real_approval_gate(self):
        _owner, authority, upstream, project, state, initial = self.make_fixture(
            no_op=False, local_bare=False, approvals=1,
        )
        provider_before = git(upstream, "rev-parse", "refs/heads/main")
        code, result = self.cli(
            "cli-mirror-publish", authority, project, state,
            "--publish", "--approve", "review:qualification",
        )
        self.assertEqual(code, 0, result)
        self.assertTrue(result["ok"], result)
        data = result["data"]
        self.assertEqual((data["state"], data["topology"], data["target"]),
                         ("published", "trunk-only", "main"))
        self.assertNotEqual(data["commit"], initial)
        self.assertNotEqual(data["commit"], provider_before)
        self.assertEqual(git(authority, "rev-parse", "refs/heads/main"), data["commit"])
        self.assertEqual(git(upstream, "rev-parse", "refs/heads/main"), data["commit"])
        operation = self.operation(state)
        self.assertEqual((operation["state"], operation["principal_id"]),
                         ("succeeded", "cooperative-local-owner"))
        request = json.loads(operation["request_json"])
        self.assertEqual(request["arguments"]["trunkBatch"], "trunk-batch")
        self.assertEqual(request["arguments"]["releaseMode"], "publish")
        self.assertEqual(request["arguments"]["approvalReview"], "review:qualification")
        self.assertTrue(data["release_window"]["id"])
        import sqlite3
        connection = sqlite3.connect(state / "starlings.db")
        try:
            self.assertEqual(connection.execute(
                "SELECT count(*) FROM promotions WHERE state='landed'",
            ).fetchone()[0], 1)
            self.assertEqual(connection.execute(
                "SELECT count(*) FROM authority_journal WHERE operation='trunk-provider' AND state='complete'",
            ).fetchone()[0], 1)
            self.assertEqual(connection.execute("SELECT count(*) FROM approvals").fetchone()[0], 1)
        finally:
            connection.close()
        (EVIDENCE / "cli-mirror-publish-result.json").write_text(json.dumps({
            "class": "public CLI, mirror, one-target publish with signed CI and approval gates",
            "operation": operation, "request": request, "state": data["state"],
            "targetRef": "refs/heads/main", "localTargetBefore": initial,
            "localTargetAfter": git(authority, "rev-parse", "refs/heads/main"),
            "providerTargetBefore": provider_before,
            "providerTargetAfter": git(upstream, "rev-parse", "refs/heads/main"),
            "trunkInputsId": data["trunk_inputs_id"],
            "trunkCandidateId": data["trunk_candidate_id"],
            "releaseWindow": data["release_window"], "providerWrites": 1,
        }, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    unittest.main()
