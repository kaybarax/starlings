import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fixtures import git
from starlings import audit, batches, release_windows, upstream
from starlings.policy import preset, render
from starlings.verifier import current_trust


class TrunkProviderTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="starlings-trunk-provider-")
        self.root = Path(self.temporary.name).resolve()
        self.provider = self.root / "provider.git"
        self.state = self.root / "state"
        self.authority = self.state / "authority.git"
        self.project = self.root / "project"
        self.seed = self.root / "seed"
        self.project.mkdir()
        self.seed.mkdir()
        self.state.mkdir()
        os.chmod(self.state, 0o700)
        git(self.root, "init", "--quiet", "--bare", "--initial-branch=main", str(self.provider))
        self.policy_source = self._managed_policy()
        (self.seed / "starlings.toml").write_text(self.policy_source)
        (self.seed / "base.txt").write_text("base\n")
        git(self.seed, "init", "--quiet", "--initial-branch=main")
        git(self.seed, "add", ".")
        git(self.seed, "commit", "--quiet", "-m", "trunk base")
        self.old = git(self.seed, "rev-parse", "HEAD")
        git(self.seed, "push", "--quiet", str(self.provider), "HEAD:refs/heads/main")
        git(self.state, "init", "--quiet", "--bare", "--initial-branch=main", str(self.authority))
        git(self.seed, "push", "--quiet", str(self.authority), "HEAD:refs/heads/main")
        self.project.mkdir(exist_ok=True)
        (self.project / "starlings.toml").write_text(self.policy_source)
        self.operation_id = "op_trunk_provider_test"
        self.window_id = None
        self.lease = None
        self.context = batches.Context(self.state, self.project)
        self.operation_scope = None
        blob = self.context.root / "policy"
        blob.mkdir(mode=0o700)
        self.digest = hashlib.sha256(self.policy_source.encode()).hexdigest()
        (blob / f"{self.digest}.toml").write_text(self.policy_source)
        self.context.store.connection.execute(
            "INSERT INTO trusted_policies(authority,digest,commit_sha,review,previous_digest,trusted_at) VALUES (?,?,?,?,?,?)",
            (str(self.authority), self.digest, self.old, "fixture:trusted-policy", None, self.context.store.clock()),
        )
        self.assertIsNotNone(current_trust(self.context.store.connection, str(self.authority)))

    def tearDown(self):
        if self.operation_scope is not None:
            self.operation_scope.close()
        self.context.close()
        self.temporary.cleanup()

    def _managed_policy(self):
        policy = preset("release-only")
        policy["schema"] = 2
        policy.pop("release")
        policy.pop("staging")
        policy["managed"] = {"schema": 1, "topology": "trunk-only", "target": "main"}
        policy["project"] = "provider-fixture"
        policy["authority"] = {"mode": "mirror", "upstream": str(self.provider)}
        return render(policy)

    def _commit(self, message, parent=None, extra_parent=None, path="change.txt", root=False):
        content = git(self.authority, "rev-parse", f"{parent or self.old}^{{tree}}")
        # Build an actual commit object in the authority's object database.
        args = ["-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
                "-C", str(self.authority), "commit-tree", content]
        if not root:
            args += ["-p", parent or self.old]
        if extra_parent:
            args += ["-p", extra_parent]
        args += ["-m", message]
        commit = subprocess.run(["git", *args], capture_output=True, text=True, check=True).stdout.strip()
        return commit

    def _local_land(self, candidate):
        git(self.authority, "update-ref", "refs/heads/main", candidate, self.old)

    def _operation(self, *, before_dispatch=None):
        owner = {}
        with audit.scope(self.context.store, method="release.execute", operation_id=self.operation_id,
                         correlation_id=("corr_" + self.operation_id[3:] if self.operation_id.startswith("op_") else "corr_trunk_provider_test")) as audit_context:
            row = release_windows.begin(
                self.context.store, str(self.authority), "refs/heads/main",
                operation_id=audit_context.operation_id, correlation_id=audit_context.correlation_id,
                request_digest="sha256:test-provider-window", protected_targets=[
                    f"target:{self.authority}:refs/heads/main",
                ], seconds=120,
            )
            self.window_id = row["id"]
            permit = release_windows.issue_write_permit(self.context.store, row["id"], row["_lease"])
            self.lease = self.context.store.acquire(
                f"target:{self.authority}:refs/heads/main", audit_context.operation_id, 120,
                admission_check=lambda connection: release_windows.require_write_admission(
                    self.context.store, str(self.authority), permit, connection=connection,
                ),
            )
            self.lease["_release_permit"] = permit
            owner.update({"permit": permit, "audit": audit_context})
            def fence(phase, **facts):
                self.assertIs(facts["release_permit"], permit)
                self.assertIs(facts["target_lease"], self.lease)
                self.assertEqual(facts["operation_id"], audit_context.operation_id)
                self.assertEqual(facts["proof"], b"candidate-binding-v1")
                if before_dispatch is not None and phase == "before-dispatch":
                    return before_dispatch(permit, facts)
                return True
            owner["fence"] = fence
            yield_owner = owner
            try:
                yield yield_owner
            finally:
                # The provider helper borrows this handle; test teardown owns
                # explicit cleanup after the scoped operation returns.
                pass

    def _begin_operation(self, **kwargs):
        self.operation_scope = self._operation(**kwargs)
        return next(self.operation_scope)

    def _finish_operation(self, outcome="failure"):
        row = self.context.store.connection.execute(
            "SELECT version FROM release_windows WHERE id=?", (self.window_id,),
        ).fetchone()
        permit = self.lease["_release_permit"]
        release_windows.close(
            self.context.store, self.window_id, row["version"], outcome,
            evidence={"phase": "test-operation-finished"}, permit=permit,
        )
        self.operation_scope.close()
        self.operation_scope = None
        self.context.store.release(self.lease)
        self.lease = None

    def _candidate(self, message="candidate", parent=None, extra_parent=None):
        commit = self._commit(message, parent, extra_parent)
        if parent is None and extra_parent is None:
            self._local_land(commit)
        else:
            git(self.authority, "update-ref", "refs/heads/main", commit, self.old)
        return commit

    def _call(self, owner, old, candidate, *, target_ref="refs/heads/main"):
        return upstream.land_trunk_provider(
            self.context, target_ref=target_ref, old=old, candidate=candidate,
            proof=b"candidate-binding-v1", release_permit=owner["permit"],
            target_lease=self.lease, owner_fence=owner["fence"],
        )

    def _push_counter(self, original):
        seen = []
        def wrapped(repository, *args):
            if args and args[0] == "push":
                seen.append(args)
            return original(repository, *args)
        return seen, wrapped

    def test_success_is_one_atomic_ref_push_and_journal_separates_stores(self):
        candidate = self._candidate()
        git(self.provider, "update-ref", "refs/heads/untouched", self.old)
        owner = self._begin_operation()
        original = upstream.run
        pushes, wrapped = self._push_counter(original)
        with patch.object(upstream, "run", side_effect=wrapped):
            state, result = self._call(owner, self.old, candidate)
        self.assertEqual(state, "landed")
        self.assertEqual(git(self.provider, "rev-parse", "refs/heads/main"), candidate)
        self.assertEqual(git(self.provider, "rev-parse", "refs/heads/untouched"), self.old)
        self.assertEqual(len(pushes), 1)
        self.assertIn("--atomic", pushes[0])
        self.assertIn(f"--force-with-lease=refs/heads/main:{self.old}", pushes[0])
        self.assertEqual(pushes[0][-1], f"{candidate}:refs/heads/main")
        row = self.context.store.connection.execute(
            "SELECT state,details FROM authority_journal WHERE operation='trunk-provider'",
        ).fetchone()
        details = json.loads(row["details"])
        self.assertEqual(row["state"], "complete")
        self.assertEqual(details["providerState"], "landed")
        self.assertEqual(details["localPhase"]["store"], str(self.authority))
        self.assertEqual(details["providerPhase"]["store"], str(self.provider))
        self.assertEqual(result["providerObserved"], candidate)
        stored_lease = self.context.store.connection.execute(
            "SELECT owner,token FROM leases WHERE resource=?", (self.lease["resource"],),
        ).fetchone()
        self.assertEqual((stored_lease["owner"], stored_lease["token"]), (self.lease["owner"], self.lease["token"]))

    def test_exact_provider_old_head_is_required(self):
        candidate = self._candidate()
        moved = self._commit("provider moved")
        git(self.authority, "push", "--quiet", str(self.provider), f"{moved}:refs/heads/main")
        owner = self._begin_operation()
        with self.assertRaises(batches.Failure) as raised:
            self._call(owner, self.old, candidate)
        self.assertEqual(raised.exception.code, "provider-head-moved")
        self.assertEqual(self.context.store.connection.execute("SELECT COUNT(*) FROM authority_journal").fetchone()[0], 0)

    def test_non_first_parent_candidate_is_refused(self):
        unrelated = self._commit("unrelated", root=True)
        candidate = self._commit("merge with old only as second parent", parent=unrelated, extra_parent=self.old)
        git(self.authority, "update-ref", "refs/heads/main", candidate, self.old)
        owner = self._begin_operation()
        with self.assertRaises(batches.Failure) as raised:
            self._call(owner, self.old, candidate)
        self.assertEqual(raised.exception.code, "provider-non-fast-forward")
        self.assertEqual(git(self.provider, "rev-parse", "refs/heads/main"), self.old)

    def test_lease_expiry_at_dispatch_boundary_prevents_push(self):
        candidate = self._candidate()
        def expire(_permit, _facts):
            self.context.store.connection.execute(
                "UPDATE leases SET expires=? WHERE resource=?", (self.context.store.clock() - 1, self.lease["resource"]),
            )
            return True
        owner = self._begin_operation(before_dispatch=expire)
        original = upstream.run
        pushes, wrapped = self._push_counter(original)
        with patch.object(upstream, "run", side_effect=wrapped):
            with self.assertRaises(batches.Failure):
                self._call(owner, self.old, candidate)
        self.assertEqual(pushes, [])
        self.assertEqual(git(self.provider, "rev-parse", "refs/heads/main"), self.old)

    def test_closed_window_at_dispatch_boundary_prevents_push(self):
        candidate = self._candidate()
        def close_window(_permit, _facts):
            self.context.store.connection.execute(
                "UPDATE release_windows SET state='parked', evidence_json='{}', version=version+1 WHERE id=?",
                (self.window_id,),
            )
            return True
        owner = self._begin_operation(before_dispatch=close_window)
        original = upstream.run
        pushes, wrapped = self._push_counter(original)
        with patch.object(upstream, "run", side_effect=wrapped):
            with self.assertRaises(batches.Failure):
                self._call(owner, self.old, candidate)
        self.assertEqual(pushes, [])
        self.assertEqual(git(self.provider, "rev-parse", "refs/heads/main"), self.old)

    def test_fence_refusal_immediately_before_dispatch_prevents_push(self):
        candidate = self._candidate()
        owner = self._begin_operation(before_dispatch=lambda _permit, _facts: False)
        original = upstream.run
        pushes, wrapped = self._push_counter(original)
        with patch.object(upstream, "run", side_effect=wrapped):
            state, _ = self._call(owner, self.old, candidate)
            repeated, result = self._call(owner, self.old, candidate)
        self.assertEqual(state, "not-applied")
        self.assertEqual(repeated, "not-applied")
        self.assertTrue(result["reattached"])
        self.assertEqual(pushes, [])
        self.assertEqual(git(self.provider, "rev-parse", "refs/heads/main"), self.old)

    def test_journal_failure_fails_closed_before_push(self):
        candidate = self._candidate()
        owner = self._begin_operation()
        original = upstream.run
        pushes, wrapped = self._push_counter(original)
        with patch.object(upstream, "run", side_effect=wrapped), patch.object(upstream, "journal", side_effect=RuntimeError("audit store offline")):
            with self.assertRaises(batches.Failure) as raised:
                self._call(owner, self.old, candidate)
        self.assertEqual(raised.exception.code, "provider-journal")
        self.assertEqual(pushes, [])
        self.assertEqual(git(self.provider, "rev-parse", "refs/heads/main"), self.old)

    def test_audit_failure_before_push_dispatches_no_git_push(self):
        candidate = self._candidate()
        owner = self._begin_operation()
        original_audit, original_subprocess = audit.record_git, subprocess.run
        audit_failed = False
        pushes = []
        def fail_first_audit(**fields):
            nonlocal audit_failed
            if fields.get("operation") == "push" and not audit_failed:
                audit_failed = True
                raise audit.AuditFailure("audit unavailable")
            return original_audit(**fields)
        def track_git_push(*args, **kwargs):
            command = args[0] if args else []
            if isinstance(command, (list, tuple)) and "push" in command:
                pushes.append(command)
            return original_subprocess(*args, **kwargs)
        with patch.object(audit, "record_git", side_effect=fail_first_audit), patch.object(subprocess, "run", side_effect=track_git_push):
            state, _ = self._call(owner, self.old, candidate)
        self.assertEqual(state, "ambiguous")
        self.assertTrue(audit_failed)
        self.assertEqual(pushes, [])
        self.assertEqual(git(self.provider, "rev-parse", "refs/heads/main"), self.old)

    def test_lost_push_ack_is_confirmed_by_exact_candidate_readback(self):
        candidate = self._candidate()
        owner = self._begin_operation()
        original = upstream.run
        pushes, wrapped = self._push_counter(original)
        def lost_ack(repository, *args):
            result = wrapped(repository, *args)
            if args and args[0] == "push":
                return subprocess.CompletedProcess(["git", "push"], 1, "", "connection closed after update")
            return result
        with patch.object(upstream, "run", side_effect=lost_ack):
            state, result = self._call(owner, self.old, candidate)
        self.assertEqual(state, "landed")
        self.assertEqual(len(pushes), 1)
        self.assertEqual(result["providerObserved"], candidate)

    def test_apply_revert_readback_is_ambiguous_and_never_replayed(self):
        candidate = self._candidate()
        owner = self._begin_operation()
        original = upstream.run
        pushes, wrapped = self._push_counter(original)
        def apply_then_revert(repository, *args):
            result = wrapped(repository, *args)
            if args and args[0] == "push":
                git(self.provider, "update-ref", "refs/heads/main", self.old, candidate)
            return result
        with patch.object(upstream, "run", side_effect=apply_then_revert):
            state, _ = self._call(owner, self.old, candidate)
        self.assertEqual(state, "ambiguous")
        self.assertEqual(self.context.store.connection.execute("SELECT state FROM authority_journal WHERE operation='trunk-provider'").fetchone()[0], "ambiguous")
        replay, result = self._call(owner, self.old, candidate)
        self.assertEqual(replay, "ambiguous")
        self.assertTrue(result["reattached"])
        self.assertEqual(len(pushes), 1)

    def test_unreadable_readback_is_ambiguous_and_never_replayed(self):
        candidate = self._candidate()
        owner = self._begin_operation()
        original_run, original_read = upstream.run, upstream._trunk_provider_readback
        pushes, wrapped = self._push_counter(original_run)
        read_count = 0
        def unreadable_after_push(authority, url, ref):
            nonlocal read_count
            read_count += 1
            if read_count >= 3:
                raise batches.Failure("failed", "provider-readback", "offline")
            return original_read(authority, url, ref)
        with patch.object(upstream, "run", side_effect=wrapped), patch.object(upstream, "_trunk_provider_readback", side_effect=unreadable_after_push):
            state, result = self._call(owner, self.old, candidate)
        self.assertEqual(state, "ambiguous")
        self.assertIsNone(result["providerObserved"])
        with patch.object(upstream, "run", side_effect=wrapped):
            replay, _ = self._call(owner, self.old, candidate)
        self.assertEqual(replay, "landed")
        self.assertEqual(len(pushes), 1)

    def test_repeated_successful_intent_reattaches_without_second_push(self):
        candidate = self._candidate()
        owner = self._begin_operation()
        original = upstream.run
        pushes, wrapped = self._push_counter(original)
        with patch.object(upstream, "run", side_effect=wrapped):
            state, first = self._call(owner, self.old, candidate)
            repeated, second = self._call(owner, self.old, candidate)
        self.assertEqual((state, repeated), ("landed", "landed"))
        self.assertEqual(first["journal_id"], second["journal_id"])
        self.assertTrue(second["reattached"])
        self.assertEqual(len(pushes), 1)

    def test_same_operation_changed_frozen_inputs_conflict(self):
        first_candidate = self._candidate("candidate one")
        owner = self._begin_operation()
        original = upstream.run
        pushes, wrapped = self._push_counter(original)
        with patch.object(upstream, "run", side_effect=wrapped):
            self._call(owner, self.old, first_candidate)
            second_candidate = self._commit("candidate two", parent=first_candidate)
            git(self.authority, "update-ref", "refs/heads/main", second_candidate, first_candidate)
            with self.assertRaises(batches.Failure) as raised:
                self._call(owner, self.old, second_candidate)
        self.assertEqual(raised.exception.code, "provider-intent-conflict")
        self.assertEqual(len(pushes), 1)

    def test_unresolved_prior_operation_blocks_new_write_same_target(self):
        candidate1 = self._candidate("first candidate")
        owner1 = self._begin_operation()
        original = upstream.journal
        pushes, wrapped = self._push_counter(upstream.run)
        def fail_completion(ctx, operation, state, details, journal_id=None):
            if operation == "trunk-provider" and state == "complete":
                raise RuntimeError("injected completion journal failure")
            return original(ctx, operation, state, details, journal_id)
        with patch.object(upstream, "run", side_effect=wrapped), patch.object(upstream, "journal", side_effect=fail_completion):
            with self.assertRaisesRegex(RuntimeError, "injected completion journal failure"):
                self._call(owner1, self.old, candidate1)
        pending = self.context.store.connection.execute(
            "SELECT id,state,details FROM authority_journal WHERE operation='trunk-provider'",
        ).fetchone()
        self.assertEqual(pending["state"], "dispatching")
        details = json.loads(pending["details"])
        self.assertEqual((details["dispatchVersion"], details["dispatchState"]), (1, "dispatching"))
        self.assertEqual(git(self.provider, "rev-parse", "refs/heads/main"), candidate1)
        self._finish_operation()

        candidate2 = self._commit("second candidate", parent=candidate1)
        git(self.authority, "update-ref", "refs/heads/main", candidate2, candidate1)
        self.operation_id = "op_trunk_provider_second"
        owner2 = self._begin_operation()
        with patch.object(upstream, "run", side_effect=wrapped):
            with self.assertRaises(batches.Failure) as raised:
                self._call(owner2, candidate1, candidate2)
        self.assertEqual(raised.exception.code, "provider-intent-pending")
        self.assertEqual(git(self.provider, "rev-parse", "refs/heads/main"), candidate1)
        self.assertEqual(len(pushes), 1)
        self.assertEqual(self.context.store.connection.execute(
            "SELECT state FROM authority_journal WHERE id=?", (pending["id"],),
        ).fetchone()[0], "dispatching")

    def test_ambiguous_prior_operation_blocks_new_write_same_target(self):
        candidate1 = self._candidate("ambiguous first candidate")
        owner1 = self._begin_operation()
        original = upstream.run
        pushes, wrapped = self._push_counter(original)
        def apply_then_revert(authority, *args):
            result = wrapped(authority, *args)
            if args and args[0] == "push":
                git(self.provider, "update-ref", "refs/heads/main", self.old, candidate1)
            return result
        with patch.object(upstream, "run", side_effect=apply_then_revert):
            state, _ = self._call(owner1, self.old, candidate1)
        self.assertEqual(state, "ambiguous")
        prior = self.context.store.connection.execute(
            "SELECT id,state FROM authority_journal WHERE operation='trunk-provider'",
        ).fetchone()
        self.assertEqual(prior["state"], "ambiguous")
        self._finish_operation()

        candidate2 = self._commit("candidate after ambiguous history", parent=candidate1)
        git(self.authority, "update-ref", "refs/heads/main", candidate2, candidate1)
        self.operation_id = "op_trunk_provider_after_ambiguous"
        owner2 = self._begin_operation()
        with patch.object(upstream, "run", side_effect=wrapped):
            with self.assertRaises(batches.Failure) as raised:
                self._call(owner2, self.old, candidate2)
        self.assertEqual(raised.exception.code, "provider-intent-pending")
        self.assertEqual(git(self.provider, "rev-parse", "refs/heads/main"), self.old)
        self.assertEqual(len(pushes), 1)
        self.assertEqual(self.context.store.connection.execute(
            "SELECT state FROM authority_journal WHERE id=?", (prior["id"],),
        ).fetchone()[0], "ambiguous")

    def test_malformed_relevant_journal_row_blocks_provider_write(self):
        candidate = self._candidate()
        self.context.store.connection.execute(
            "INSERT INTO authority_journal(id,operation,state,details,created,updated) VALUES (?,?,?,?,?,?)",
            ("malformed-provider-intent", "trunk-provider", "intent",
             json.dumps({"authority": str(self.authority), "targetRef": "refs/heads/main", "operationId": "prior-op"}),
             self.context.store.clock(), self.context.store.clock()),
        )
        owner = self._begin_operation()
        original = upstream.run
        pushes, wrapped = self._push_counter(original)
        with patch.object(upstream, "run", side_effect=wrapped):
            with self.assertRaises(batches.Failure) as raised:
                self._call(owner, self.old, candidate)
        self.assertEqual(raised.exception.code, "provider-journal-corrupt")
        self.assertEqual(pushes, [])
        self.assertEqual(git(self.provider, "rev-parse", "refs/heads/main"), self.old)

    def test_unknown_relevant_journal_state_blocks_provider_write(self):
        first = self._candidate("first complete candidate")
        owner1 = self._begin_operation()
        self._call(owner1, self.old, first)
        self._finish_operation("success")
        self.context.store.connection.execute(
            "UPDATE authority_journal SET state='future-state' WHERE operation='trunk-provider'",
        )
        second = self._commit("second candidate", parent=first)
        git(self.authority, "update-ref", "refs/heads/main", second, first)
        self.operation_id = "op_trunk_provider_after_unknown"
        owner2 = self._begin_operation()
        original = upstream.run
        pushes, wrapped = self._push_counter(original)
        with patch.object(upstream, "run", side_effect=wrapped):
            with self.assertRaises(batches.Failure) as raised:
                self._call(owner2, first, second)
        self.assertEqual(raised.exception.code, "provider-journal-unknown")
        self.assertEqual(pushes, [])
        self.assertEqual(git(self.provider, "rev-parse", "refs/heads/main"), first)

    def test_completed_prior_operation_does_not_block_next_trunk_write(self):
        first = self._candidate("first complete candidate")
        owner1 = self._begin_operation()
        pushes, wrapped = self._push_counter(upstream.run)
        with patch.object(upstream, "run", side_effect=wrapped):
            state1, _ = self._call(owner1, self.old, first)
        self.assertEqual(state1, "landed")
        self._finish_operation("success")
        second = self._commit("second candidate", parent=first)
        git(self.authority, "update-ref", "refs/heads/main", second, first)
        self.operation_id = "op_trunk_provider_after_complete"
        owner2 = self._begin_operation()
        with patch.object(upstream, "run", side_effect=wrapped):
            state2, _ = self._call(owner2, first, second)
        self.assertEqual(state2, "landed")
        self.assertEqual(git(self.provider, "rev-parse", "refs/heads/main"), second)
        self.assertEqual(len(pushes), 2)

    def test_known_not_applied_prior_operation_does_not_block_next_write(self):
        candidate = self._candidate("retry in new operation")
        owner1 = self._begin_operation(before_dispatch=lambda _permit, _facts: False)
        state1, _ = self._call(owner1, self.old, candidate)
        self.assertEqual(state1, "not-applied")
        self._finish_operation("failure")
        self.operation_id = "op_trunk_provider_after_not_applied"
        owner2 = self._begin_operation()
        state2, _ = self._call(owner2, self.old, candidate)
        self.assertEqual(state2, "landed")
        self.assertEqual(git(self.provider, "rev-parse", "refs/heads/main"), candidate)

    def test_target_alias_and_wrong_managed_target_are_refused(self):
        candidate = self._candidate()
        owner = self._begin_operation()
        for target in ("main", "refs/heads/other"):
            with self.subTest(target=target), self.assertRaises(batches.Failure):
                self._call(owner, self.old, candidate, target_ref=target)


if __name__ == "__main__":
    unittest.main()
