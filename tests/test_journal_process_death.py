"""Abrupt process-death qualification for mirror-operation journals.

These tests use real child processes, SQLite state, Git ref transactions, and
disposable local bare repositories. FIFO barriers make the death points
deterministic; they do not model host power loss or filesystem failure.
"""

import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

from fixtures import Mirror, git
import test_verifier as tv
from starlings import batches, promotion, runner, signer, upstream, verifier

SRC = str(Path(__file__).resolve().parents[1] / "src")

LOCAL_WORKER = r"""
import pathlib, sys
from starlings import batches, upstream
state, project, operation, boundary, branch, marker, fifo = sys.argv[1:]
def hook(point, info):
    if point == boundary and info.get("operation") == operation and info.get("branch") == branch:
        pathlib.Path(marker).write_text(__import__("json").dumps(info, sort_keys=True))
        open(fifo).read()
with batches.Context(state, project, hook=hook) as ctx:
    getattr(upstream, operation)(ctx)
"""

PUBLISH_WORKER = r"""
import sys
from starlings import batches, upstream
state, project = sys.argv[1:]
with batches.Context(state, project) as ctx:
    upstream.publish(ctx)
"""

REMOTE_HOOK = """#!/usr/bin/env python3
import pathlib, sys
pathlib.Path({marker!r}).write_text("remote-hook-entered")
open({fifo!r}).read()
"""


def invoke(mirror, function, *args, clock=None):
    with mirror.context(clock=clock) as ctx:
        try:
            return function(ctx, *args)
        except batches.Failure as exc:
            return exc.status, exc


def checked(case, mirror, function, *args, expected="ok", clock=None):
    return tv.ok(case, invoke(mirror, function, *args, clock=clock), expected)


def prepare_publishable(case, mirror):
    mirror.commit({"change.txt": "release candidate\n"})
    checked(case, mirror, upstream.sync)
    checked(case, mirror, verifier.trust, str(mirror.authority), mirror.head("dev"), "review:crash-test")
    with mirror.context() as ctx:
        signer.init(ctx.root)
    checked(case, mirror, batches.prepare, "crash-release", ["release"], str(mirror.authority))
    plan = checked(case, mirror, verifier.plan, "crash-release", "release")
    receipt = checked(case, mirror, runner.run, plan["plan_id"])
    checked(case, mirror, promotion.promote, plan["plan_id"], receipt["receipt_id"])
    return plan["candidate"]["commit"]


def launch_worker(script, *args):
    env = {**os.environ, "PYTHONPATH": SRC, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0"}
    return subprocess.Popen(
        [sys.executable, "-c", script, *map(str, args)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )


def kill_worker_group(case, process):
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    stdout, stderr = process.communicate(timeout=30)
    case.assertEqual(process.returncode, -signal.SIGKILL, (stdout, stderr))

    def group_gone():
        result = subprocess.run(
            ["ps", "-axo", "pid=,pgid=,uid=,stat="],
            capture_output=True,
            text=True,
            check=True,
        )
        for line in result.stdout.splitlines():
            fields = line.split(None, 3)
            if len(fields) == 4 and fields[1] == str(process.pid) and fields[2] == str(os.getuid()):
                return False
        return True

    tv.wait_for(group_gone)


class JournalProcessDeathTests(unittest.TestCase):
    def setUp(self):
        self.mirror = Mirror()
        self.addCleanup(self.mirror.close)

    def barrier_kill(self, operation, boundary, branch="dev"):
        marker = self.mirror.root / f"{operation}-{boundary}.marker"
        fifo = self.mirror.root / f"{operation}-{boundary}.fifo"
        os.mkfifo(fifo)
        process = launch_worker(
            LOCAL_WORKER,
            self.mirror.state,
            self.mirror.project,
            operation,
            boundary,
            branch,
            marker,
            fifo,
        )
        try:
            tv.wait_for(lambda: marker.exists() or process.poll() is not None)
            self.assertTrue(marker.exists(), process.stderr.read() if process.poll() is not None else "worker missed barrier")
            kill_worker_group(self, process)
        finally:
            if process.poll() is None:
                kill_worker_group(self, process)
        return json.loads(marker.read_text())

    def journal_rows(self, operation):
        with self.mirror.context() as ctx:
            return ctx.store.connection.execute(
                "SELECT id, state, details FROM authority_journal WHERE operation = ? ORDER BY created",
                (operation,),
            ).fetchall()

    def test_sync_sigkill_before_and_after_local_ref_write_reuses_intent(self):
        checked(self, self.mirror, upstream.sync)
        new = self.mirror.commit({"remote.txt": "new upstream tip\n"})
        old_local = self.mirror.head("dev", self.mirror.authority)
        before = self.barrier_kill("sync", "mirror-before-write")
        self.assertEqual((before["old"], before["new"]), (old_local, new))
        self.assertEqual(self.mirror.head("dev", self.mirror.authority), old_local)
        first_id = self.journal_rows("sync")[-1]["id"]
        self.assertEqual(self.journal_rows("sync")[-1]["state"], "intent")
        checked(self, self.mirror, upstream.sync, clock=lambda: time.time() + 700)
        rows = self.journal_rows("sync")
        self.assertEqual(rows[-1]["id"], first_id)
        self.assertEqual(rows[-1]["state"], "complete")
        self.assertEqual(self.mirror.head("dev", self.mirror.authority), new)

        next_tip = self.mirror.commit({"remote.txt": "next upstream tip\n"})
        old_local = self.mirror.head("dev", self.mirror.authority)
        after = self.barrier_kill("sync", "mirror-after-write")
        self.assertEqual((after["old"], after["new"]), (old_local, next_tip))
        self.assertEqual(self.mirror.head("dev", self.mirror.authority), next_tip)
        second_id = self.journal_rows("sync")[-1]["id"]
        self.assertEqual(self.journal_rows("sync")[-1]["state"], "intent")
        checked(self, self.mirror, upstream.sync, clock=lambda: time.time() + 700)
        rows = self.journal_rows("sync")
        self.assertEqual(rows[-1]["id"], second_id)
        self.assertEqual(rows[-1]["state"], "complete")

    def test_discard_sigkill_before_and_after_atomic_local_write_reuses_intent(self):
        checked(self, self.mirror, upstream.sync)
        old_local = self.mirror.head("dev", self.mirror.authority)
        stray = git(self.mirror.authority, "commit-tree", f"{old_local}^{{tree}}", "-p", old_local, "-m", "local stray")
        upstream.gitops.update_ref(self.mirror.authority, "refs/heads/dev", stray, old_local, "test stray")
        before = self.barrier_kill("discard", "mirror-before-write")
        self.assertEqual((before["old"], before["new"]), (stray, old_local))
        self.assertEqual(self.mirror.head("dev", self.mirror.authority), stray)
        first_id = self.journal_rows("discard")[-1]["id"]
        self.assertEqual(self.journal_rows("discard")[-1]["state"], "intent")
        checked(self, self.mirror, upstream.discard, clock=lambda: time.time() + 700)
        rows = self.journal_rows("discard")
        self.assertEqual(rows[-1]["id"], first_id)
        self.assertEqual(rows[-1]["state"], "complete")
        self.assertEqual(self.mirror.head("dev", self.mirror.authority), old_local)
        self.assertEqual(git(self.mirror.authority, "rev-parse", f"refs/discarded/{stray}"), stray)

        second_stray = git(self.mirror.authority, "commit-tree", f"{old_local}^{{tree}}", "-p", old_local, "-m", "second local stray")
        upstream.gitops.update_ref(self.mirror.authority, "refs/heads/dev", second_stray, old_local, "test stray")
        after = self.barrier_kill("discard", "mirror-after-write")
        self.assertEqual((after["old"], after["new"]), (second_stray, old_local))
        self.assertEqual(self.mirror.head("dev", self.mirror.authority), old_local)
        second_id = self.journal_rows("discard")[-1]["id"]
        self.assertEqual(self.journal_rows("discard")[-1]["state"], "intent")
        checked(self, self.mirror, upstream.discard, clock=lambda: time.time() + 700)
        rows = self.journal_rows("discard")
        self.assertEqual(rows[-1]["id"], second_id)
        self.assertEqual(rows[-1]["state"], "complete")

    def publish_death(self, hook_name):
        commit = prepare_publishable(self, self.mirror)
        marker = self.mirror.root / f"{hook_name}.marker"
        fifo = self.mirror.root / f"{hook_name}.fifo"
        os.mkfifo(fifo)
        hook = self.mirror.upstream / "hooks" / hook_name
        hook.write_text(REMOTE_HOOK.format(marker=str(marker), fifo=str(fifo)))
        hook.chmod(0o700)
        pre = (self.mirror.head("main"), self.mirror.head("dev"))
        process = launch_worker(PUBLISH_WORKER, self.mirror.state, self.mirror.project)
        try:
            tv.wait_for(lambda: marker.exists() or process.poll() is not None)
            self.assertTrue(marker.exists(), process.stderr.read() if process.poll() is not None else "Git push missed server hook")
            kill_worker_group(self, process)
        finally:
            if process.poll() is None:
                kill_worker_group(self, process)
            hook.unlink(missing_ok=True)
        row = self.journal_rows("publish")[-1]
        self.assertEqual(row["state"], "intent")
        return commit, pre, row["id"]

    def test_real_push_killed_in_pre_receive_stays_pre_and_can_retry_same_intent(self):
        commit, pre, journal_id = self.publish_death("pre-receive")
        self.assertEqual((self.mirror.head("main"), self.mirror.head("dev")), pre)
        checked(self, self.mirror, upstream.publish, clock=lambda: time.time() + 700)
        self.assertEqual((self.mirror.head("main"), self.mirror.head("dev")), (commit, commit))
        rows = self.journal_rows("publish")
        self.assertEqual(rows[-1]["id"], journal_id)
        self.assertEqual(rows[-1]["state"], "complete")

    def test_real_push_restart_refuses_a_third_remote_state_without_replaying(self):
        commit, pre, journal_id = self.publish_death("pre-receive")
        third = self.mirror.commit({"other.txt": "independent movement\n"}, branch="dev")
        self.assertEqual((self.mirror.head("main"), self.mirror.head("dev")), (pre[0], third))
        refused = checked(self, self.mirror, upstream.publish, expected="stale", clock=lambda: time.time() + 700)
        self.assertEqual(refused.code, "publish-recovery")
        self.assertEqual((self.mirror.head("main"), self.mirror.head("dev")), (pre[0], third))
        rows = self.journal_rows("publish")
        self.assertEqual(rows[-1]["id"], journal_id)
        self.assertEqual(rows[-1]["state"], "intent")
        self.assertNotEqual((self.mirror.head("main"), self.mirror.head("dev")), (commit, commit))

    def test_real_push_killed_after_remote_success_reconciles_exact_postcondition(self):
        commit, pre, journal_id = self.publish_death("post-receive")
        self.assertNotEqual(pre[0], commit)
        # The post-receive barrier is entered only after receive-pack commits
        # its ref transaction, while the Git client is still awaiting response.
        self.assertEqual((self.mirror.head("main"), self.mirror.head("dev")), (commit, commit))
        checked(self, self.mirror, upstream.publish, clock=lambda: time.time() + 700)
        rows = self.journal_rows("publish")
        self.assertEqual(rows[-1]["id"], journal_id)
        self.assertEqual(rows[-1]["state"], "complete")

    def test_apply_then_revert_with_lost_ack_stays_ambiguous_until_explicit_retry(self):
        commit = prepare_publishable(self, self.mirror)
        pre = (self.mirror.head("main"), self.mirror.head("dev"))
        actual_run = upstream.run

        def apply_revert_then_lose_ack(authority, *args):
            result = actual_run(authority, *args)
            if args and args[0] == "push" and result.returncode == 0:
                git(self.mirror.upstream, "update-ref", "refs/heads/main", pre[0], commit)
                git(self.mirror.upstream, "update-ref", "refs/heads/dev", pre[1], commit)
                return subprocess.CompletedProcess(["git", "push"], 1, "", "connection closed after remote transaction")
            return result

        with patch.object(upstream, "run", side_effect=apply_revert_then_lose_ack):
            refused = checked(self, self.mirror, upstream.publish, expected="failed")
        self.assertEqual((self.mirror.head("main"), self.mirror.head("dev")), pre)
        self.assertEqual(refused.code, "publish-unconfirmed")
        self.assertIn("cannot rule out", refused.message)
        self.assertNotIn("neither branch was updated", refused.message)
        journal_id = self.journal_rows("publish")[-1]["id"]
        self.assertEqual(self.journal_rows("publish")[-1]["state"], "ambiguous")

        retried = checked(self, self.mirror, upstream.publish)
        self.assertTrue(retried["published"])
        self.assertEqual((self.mirror.head("main"), self.mirror.head("dev")), (commit, commit))
        rows = self.journal_rows("publish")
        self.assertEqual(rows[-1]["id"], journal_id)
        self.assertEqual(rows[-1]["state"], "complete")
