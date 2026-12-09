"""Public CLI for managed lanes over the API 1.1 lane client port: roles, sessions, status, explain and a cooperative trial."""

import copy
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import shutil
import unittest
from unittest import mock

from fixtures import Mirror, git
from starlings import batches, managed_lanes, service, service_lanes
from starlings.cli import main
from starlings.policy import preset
from starlings.service import Request

MANAGED = {"schema": 2, "lanes": {"schema": 1, "mode": "managed"}}
ACCOUNT_ROLES = ("coordinator", "staging", "worker", "reviewer", "policy_role")


def service_config(state, authority, roles=ACCOUNT_ROLES):
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = state / "starlings-service.json"
    path.write_text(json.dumps({"schema": 2, "authority": str(authority), "deploymentMode": "cooperative",
                                "modeGeneration": "cli-lanes-test-v1", "cooperativeRoles": list(roles)},
                               sort_keys=True, separators=(",", ":")) + "\n")
    path.chmod(0o600)


def commit(worktree, files, message):
    for name, content in files.items():
        target = Path(worktree) / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)
    git(worktree, "add", "-A")
    git(worktree, "commit", "--quiet", "-m", message)
    return git(worktree, "rev-parse", "HEAD")


class LaneCliCase(unittest.TestCase):
    """A disposable mirror authority, synced and trusted through the public CLI only."""

    roles = ACCOUNT_ROLES
    policy = MANAGED

    def setUp(self):
        self.fixture = Mirror(extra=copy.deepcopy(self.policy))
        self.addCleanup(self.fixture.close)
        with self.fixture.context():
            pass
        service_config(self.fixture.state, self.fixture.authority, self.roles)
        self.ok("authority", "sync")
        self.ok("policy", "trust", "--authority", str(self.fixture.authority), "--commit", self.fixture.head("dev", self.fixture.upstream),
                "--review", "review:lanes")
        self.sessions = {}

    def cli(self, *argv, token=None, env=None):
        stdout, stderr = StringIO(), StringIO()
        environment = {key: value for key, value in os.environ.items() if key != service_lanes_env()}
        if token is not None:
            environment[service_lanes_env()] = token
        environment.update(env or {})
        with mock.patch.dict(os.environ, environment, clear=True), redirect_stdout(stdout), redirect_stderr(stderr):
            code = main(["--json", *argv, "--state-dir", str(self.fixture.state), "--directory", str(self.fixture.project)])
        self.assertEqual(stderr.getvalue(), "")
        return code, json.loads(stdout.getvalue())

    def ok(self, *argv, token=None, env=None):
        code, payload = self.cli(*argv, token=token, env=env)
        self.assertEqual((code, payload["ok"]), (0, True), payload)
        return payload["data"]

    def refused(self, *argv, token=None, env=None):
        code, payload = self.cli(*argv, token=token, env=env)
        self.assertFalse(payload["ok"], payload)
        self.assertNotEqual(code, 0)
        return payload["status"], payload["error"]

    def mint(self, session_id, roles):
        data = self.ok("session", "mint", session_id, "--roles", ",".join(roles), "--expires-in", "3600")
        self.sessions[session_id] = data["sessionToken"]
        return data["principal"]["id"]

    def lane_ids(self):
        return {lane["lane"]: lane["lane_id"] for lane in self.ok("lanes", "status")["lanes"]}

    def lane(self, status, name):
        return next(lane for lane in status["lanes"] if lane["lane"] == name)

    def open(self, *names):
        for name in names:
            self.ok("lanes", "create", name, "--owner", f"owner-{name}")
        return self.ok("lanes", "batch", "open", "b1", "--lanes", ",".join(names))["pinned_head"]

    def task(self, lane, task, worker, files, reviewer="reviewer-r"):
        """Assign, work, hand off under the worker's session and review under the reviewer's; return the head."""
        assigned = self.ok("lanes", "assign", "b1", lane, task, "--principal", worker)
        head = commit(assigned["worktree"], files, f"{lane} {task}")
        handed = self.ok("lanes", "handoff", "b1", lane, task, "--head", head, token=self.sessions[worker])
        self.assertEqual((handed["author"]["session"], handed["caller"]["session"]), (worker, worker))
        if reviewer is not None:
            self.ok("lanes", "review", lane, task, "--head", head, "--verdict", "pass", token=self.sessions[reviewer])
        return head


def service_lanes_env():
    from starlings import cli_lanes
    return cli_lanes.SESSION_ENV


class PortTests(LaneCliCase):
    def test_lane_methods_stay_outside_the_frozen_api(self):
        self.assertTrue(set(service_lanes.METHODS).isdisjoint(service.AuthorityService.supported_methods.fget(None)))
        self.assertEqual(service_lanes.API_VERSION, "1.1")
        # The authority service itself refuses them and never advertises them.
        from starlings.service import AuthorityContext, InProcessClient, ModeConfiguration

        mode = ModeConfiguration("cooperative", "gen-1", "sha256:" + "a" * 64, "trusted_startup_configuration")
        with self.fixture.context() as ctx:
            authority_service = service.AuthorityService(ctx, AuthorityContext(mode, principal_id="p", roles=frozenset(ACCOUNT_ROLES)), self.fixture.authority)
            client = InProcessClient(authority_service)
            for method in ("lane.status", "lane.task.handoff", "principal.session.mint"):
                with self.subTest(method=method):
                    response = client.call(Request(method, {}))
                    self.assertFalse(response.ok)
                    self.assertEqual(response.error.code, "unsupported")
            advertised = authority_service.capabilities()["supportedMethods"]
        self.assertFalse([name for name in advertised if name.startswith(("lane.", "principal.session."))])

    def test_handoff_and_resolution_need_a_presented_worker_session(self):
        self.open("alpha")
        worker = self.mint("worker-a", ["worker"])
        assigned = self.ok("lanes", "assign", "b1", "alpha", "t1", "--principal", worker)
        head = commit(assigned["worktree"], {"alpha.txt": "1\n"}, "alpha")
        # The account holds the worker role, but it is never recorded as an author.
        status, error = self.refused("lanes", "handoff", "b1", "alpha", "t1", "--head", head)
        self.assertEqual((status, error["code"]), ("blocked", "session-required"))
        status, error = self.refused("lanes", "resolution", "submit", "b1", "alpha", "--head", head)
        self.assertEqual(error["code"], "session-required")
        # An unknown token is refused and never falls back to the account.
        status, error = self.refused("lanes", "handoff", "b1", "alpha", "t1", "--head", head, token="0" * 43)
        self.assertEqual((status, error["code"]), ("conflict", "expired_authority"))
        # A session that is not the assignee is refused, writing nothing.
        self.mint("worker-b", ["worker"])
        status, error = self.refused("lanes", "handoff", "b1", "alpha", "t1", "--head", head, token=self.sessions["worker-b"])
        self.assertEqual((status, error["code"]), ("blocked", "not-assignee"))
        self.assertEqual(self.ok("lanes", "explain", "alpha")["pending_handoffs"], [])
        handed = self.ok("lanes", "handoff", "b1", "alpha", "t1", "--head", head, token=self.sessions["worker-a"])
        self.assertEqual((handed["author"]["principal"], handed["author"]["recorded"]), (worker, True))

    def test_a_session_file_presents_the_token_and_must_be_private(self):
        self.open("alpha")
        worker = self.mint("worker-a", ["worker"])
        assigned = self.ok("lanes", "assign", "b1", "alpha", "t1", "--principal", worker)
        head = commit(assigned["worktree"], {"alpha.txt": "1\n"}, "alpha")
        path = self.fixture.root / "worker-a.token"
        path.write_text(self.sessions["worker-a"] + "\n")
        path.chmod(0o644)
        status, error = self.refused("lanes", "handoff", "b1", "alpha", "t1", "--head", head, "--session-file", str(path))
        self.assertEqual((status, error["code"]), ("invalid", "invalid"))
        path.chmod(0o600)
        status, error = self.refused("lanes", "handoff", "b1", "alpha", "t1", "--head", head, "--session-file", str(path), token=self.sessions["worker-a"])
        self.assertIn("not both", error["message"])
        handed = self.ok("lanes", "handoff", "b1", "alpha", "t1", "--head", head, "--session-file", str(path))
        self.assertEqual(handed["caller"]["session"], "worker-a")

    def test_mint_writes_the_token_once_to_a_new_private_file(self):
        path = self.fixture.root / "minted.token"
        data = self.ok("session", "mint", "worker-a", "--roles", "worker", "--expires-in", "600", "--token-file", str(path))
        self.assertNotIn("sessionToken", data)
        self.assertEqual((data["tokenFile"], oct(path.stat().st_mode & 0o777)), (str(path), "0o600"))
        self.assertGreater(len(path.read_text().strip()), 32)
        status, error = self.refused("session", "mint", "worker-b", "--roles", "worker", "--expires-in", "600", "--token-file", str(path))
        self.assertEqual(error["code"], "conflict")

    def test_a_bad_token_file_is_refused_before_anything_is_minted(self):
        existing = self.fixture.root / "existing.token"
        existing.write_text("")
        shared = self.fixture.root / "shared"
        shared.mkdir(mode=0o755)
        shared.chmod(0o755)
        for path, code in ((existing, "conflict"), (Path("relative.token"), "invalid"), (shared / "w.token", "invalid"),
                           (self.fixture.root / "missing" / "w.token", "invalid")):
            with self.subTest(path=str(path)):
                status, error = self.refused("session", "mint", "worker-b", "--roles", "worker", "--expires-in", "600", "--token-file", str(path))
                self.assertEqual(error["code"], code)
        self.assertFalse((shared / "w.token").exists())
        with self.fixture.context() as ctx:
            self.assertEqual(ctx.store.connection.execute("SELECT count(*) FROM session_principals").fetchone()[0], 0)
        # The session ID was never burned: the same mint now discloses its token.
        good = self.fixture.root / "worker-b.token"
        data = self.ok("session", "mint", "worker-b", "--roles", "worker", "--expires-in", "600", "--token-file", str(good))
        self.assertEqual(data["tokenFile"], str(good))
        self.assertGreater(len(good.read_text().strip()), 32)
        # A refused mint removes the file it prepared.
        refused = self.fixture.root / "refused.token"
        self.refused("session", "mint", "worker-c", "--roles", "coordinator", "--expires-in", "600", "--token-file", str(refused))
        self.assertFalse(refused.exists())

    def test_an_empty_session_token_is_refused_never_the_account(self):
        status, error = self.refused("lanes", "create", "alpha", "--owner", "x", token="")
        self.assertEqual((status, error["code"]), ("invalid", "invalid"))
        self.assertIn("empty", error["message"])
        empty = self.fixture.root / "empty.token"
        empty.write_text("\n")
        empty.chmod(0o600)
        status, error = self.refused("lanes", "create", "alpha", "--owner", "x", "--session-file", str(empty))
        self.assertEqual((status, error["code"]), ("invalid", "invalid"))
        self.assertEqual(self.ok("lanes", "status")["lanes"], [])

    def test_the_session_token_never_reaches_a_git_child(self):
        self.open("alpha")
        worker = self.mint("worker-a", ["worker"])
        assigned = self.ok("lanes", "assign", "b1", "alpha", "t1", "--principal", worker)
        head = commit(assigned["worktree"], {"alpha.txt": "1\n"}, "alpha")
        real = shutil.which("git")
        wrapper = self.fixture.root / "bin"
        wrapper.mkdir()
        log = self.fixture.root / "git-env.log"
        script = wrapper / "git"
        script.write_text(f"#!/bin/sh\nif [ -n \"${{{service_lanes_env()}+set}}\" ]; then echo leaked >> {log}; else echo clean >> {log}; fi\nexec {real} \"$@\"\n")
        script.chmod(0o700)
        handed = self.ok("lanes", "handoff", "b1", "alpha", "t1", "--head", head, token=self.sessions["worker-a"],
                         env={"PATH": f"{wrapper}{os.pathsep}{os.environ.get('PATH', '')}"})
        self.assertEqual(handed["caller"]["session"], "worker-a")
        calls = log.read_text().split()
        self.assertTrue(calls)
        self.assertEqual(set(calls), {"clean"})
        # Defence in depth: the Git and upstream child environments drop it even when it is set.
        from starlings import gitops, upstream
        with mock.patch.dict(os.environ, {service_lanes_env(): "secret"}):
            self.assertNotIn(service_lanes_env(), gitops.environment())
            self.assertNotIn(service_lanes_env(), upstream.environment())

    def test_an_in_process_caller_keeps_its_session_variable(self):
        # The command reads the token from a copy; the caller's environment is unchanged.
        self.mint("worker-a", ["worker"])
        environment = {key: value for key, value in os.environ.items() if key != service_lanes_env()}
        environment[service_lanes_env()] = self.sessions["worker-a"]
        for argv in (("lanes", "create", "alpha", "--owner", "x"), ("lanes", "status")):
            with self.subTest(argv=argv), mock.patch.dict(os.environ, environment, clear=True), \
                    redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                main(["--json", *argv, "--state-dir", str(self.fixture.state), "--directory", str(self.fixture.project)])
                self.assertEqual(os.environ.get(service_lanes_env()), self.sessions["worker-a"])

    def test_no_probe_or_check_child_inherits_the_session_variable(self):
        from starlings import cli as cli_module, runner

        seen = []

        def run(argv, **kwargs):
            seen.append((argv[1], kwargs.get("env")))
            return mock.Mock(returncode=0, stdout="ok", stderr="")

        with mock.patch.dict(os.environ, {service_lanes_env(): "secret-token-value", "KEPT": "1"}), \
                mock.patch("shutil.which", return_value="/bin/true"), mock.patch("subprocess.run", side_effect=run):
            runner.docker("info")
            cli_module.colima_probe()
            check_env = runner.candidate_environment(Path("/job"), {"pass": [service_lanes_env(), "KEPT"]})
        self.assertEqual([name for name, _ in seen], ["info", "status"])
        for _, env in seen:
            self.assertIsNotNone(env)
            self.assertNotIn(service_lanes_env(), env)
            self.assertEqual(env["KEPT"], "1")
        self.assertNotIn(service_lanes_env(), check_env)
        self.assertEqual(check_env["KEPT"], "1")

    def test_a_lane_that_is_not_ready_is_not_reported_as_parked(self):
        self.open("alpha")
        status, error = self.refused("lanes", "ready", "b1", "alpha")
        self.assertEqual((status, error["code"], error["data"]["apiCode"]), ("blocked", "not-ready", "invalid_request"))
        self.assertEqual(error["data"]["reasons"][0]["code"], "nothing-to-stage")

    def test_a_lane_held_by_a_moved_target_is_a_stale_candidate(self):
        self.mint("worker-a", ["worker"])
        self.mint("reviewer-r", ["reviewer"])
        self.open("alpha")
        self.task("alpha", "ta", "worker-a", {"alpha.txt": "1\n"})
        self.ok("lanes", "assemble", "b1", "alpha")
        self.fixture.commit({"shared.txt": "moved\n"})
        self.ok("authority", "sync")
        status, error = self.refused("lanes", "ready", "b1", "alpha")
        self.assertEqual([reason["code"] for reason in error["data"]["reasons"]], ["refresh-required"])
        self.assertEqual((status, error["code"], error["data"]["apiCode"]), ("blocked", "not-ready", "stale_candidate"))

    def test_not_ready_holds_map_to_the_closest_frozen_error_code(self):
        def code(*reasons):
            return service_lanes._api_code("blocked", "not-ready", {"reasons": [{"code": reason} for reason in reasons]})

        cases = (
            (("review-stale",), "stale_review"),
            (("authors-changed", "review-stale"), "stale_review"),
            (("refresh-required",), "stale_candidate"),
            (("target-moved",), "stale_candidate"),
            (("candidate-moved", "refresh-required"), "stale_candidate"),
            (("prerequisites-unsatisfied",), "missing_dependency"),
            (("prerequisite-pending", "dependency-cycle"), "missing_dependency"),
            (("lane-parked",), "parked_conflict"),
            (("nothing-to-stage",), "invalid_request"),
            (("handoff-pending",), "invalid_request"),
            (("review-missing",), "invalid_request"),
            (("review-stale", "refresh-required"), "invalid_request"),
            (("prerequisites-unsatisfied", "handoff-pending"), "invalid_request"),
            ((), "invalid_request"),
        )
        for reasons, expected in cases:
            with self.subTest(reasons=reasons):
                self.assertEqual(code(*reasons), expected)

    def test_token_file_help_names_the_directory_rule(self):
        from starlings import cli_lanes
        import argparse

        parser = argparse.ArgumentParser()
        cli_lanes.add_parsers(parser.add_subparsers(dest="command"), argparse.ArgumentParser)
        session = next(action for action in parser._subparsers._group_actions[0].choices["session"]._actions
                       if isinstance(action, argparse._SubParsersAction))
        text = " ".join(session.choices["mint"].format_help().split())
        self.assertIn("directory must be owned by you with mode 0700", text)

    def test_every_mutation_needs_its_role_and_is_audited(self):
        self.open("alpha")
        self.mint("worker-a", ["worker"])
        token = self.sessions["worker-a"]
        cases = [
            (("lanes", "create", "beta", "--owner", "x"), "coordinator"),
            (("lanes", "batch", "end", "b1"), "coordinator"),
            (("lanes", "assign", "b1", "alpha", "t9", "--principal", "x"), "coordinator"),
            (("lanes", "review", "alpha", "ta", "--head", "a" * 40, "--verdict", "pass"), "reviewer"),
            (("lanes", "assemble", "b1", "alpha"), "staging"),
            (("lanes", "ready", "b1", "alpha"), "staging"),
            (("lanes", "stage", "b1"), "staging"),
            (("lanes", "refresh", "b1", "alpha"), "staging"),
            (("lanes", "resolution", "resolve", "b1", "alpha", "--head", "a" * 40), "staging"),
            (("lanes", "depend", "add", "alpha", "t1", "--on", "alpha:t0"), "coordinator"),
            (("lanes", "group", "create", "g", "--lanes", "alpha,alpha"), "staging"),
            (("lanes", "group", "build", "g"), "staging"),
            (("lanes", "group", "review", "gcand_x", "--verdict", "pass"), "reviewer"),
            (("lanes", "group", "stage", "gcand_x"), "staging"),
            (("lanes", "group", "publish", "gcand_x"), "coordinator"),
            (("lanes", "group", "reconcile", "gpub_x"), "coordinator"),
            (("lanes", "group", "resolve", "gpub_x", "--outcome", "applied", "--review", "review:x"), "coordinator"),
            (("lanes", "publish"), "coordinator"),
            (("lanes", "park", "resolve", "alpha", "--action", "discard", "--reason", "x"), "coordinator"),
            (("session", "mint", "other", "--roles", "worker", "--expires-in", "60"), "coordinator"),
        ]
        def denials():
            with self.fixture.context() as ctx:
                return ctx.store.connection.execute(
                    "SELECT json_extract(record, '$.method') FROM audit_events WHERE event = 'outcome' "
                    "AND json_extract(record, '$.outcome') = 'denied:policy_denied' ORDER BY rowid").fetchall()

        for argv, role in cases:
            with self.subTest(argv=argv):
                before = len(denials())
                status, error = self.refused(*argv, token=token)
                self.assertEqual((status, error["code"], error["data"]["requiredRole"]), ("blocked", "policy_denied", role))
                # Exactly one audited denial per refused call.
                self.assertEqual(len(denials()), before + 1)

    def test_the_port_refuses_identity_fields_and_unknown_methods(self):
        with self.fixture.context() as ctx:
            from starlings.cli_service_bootstrap import local_lane_client  # noqa: F401
            from starlings.service import AuthorityContext, ModeConfiguration

            mode = ModeConfiguration("cooperative", "gen-1", "sha256:" + "a" * 64, "trusted_startup_configuration")
            port = service_lanes.LaneClient(service_lanes.LaneService(ctx, AuthorityContext(mode, principal_id="p", roles=frozenset({"coordinator"})), self.fixture.authority))
            self.assertEqual(port.call(Request("lane.create", {"name": "x", "owner": "y", "principalId": "forged"})).error.code, "invalid")
            self.assertEqual(port.call(Request("lane.nope", {})).error.code, "unsupported")
            self.assertEqual(port.handshake().error.code, "handshake-order")
            refused = service_lanes.LaneClient(service_lanes.LaneService(ctx, AuthorityContext(mode, principal_id="p", roles=frozenset({"coordinator"})), self.fixture.authority))
            self.assertEqual(refused.handshake("0" * 43).error.code, "expired_authority")
            # A refused handshake never falls back to the account context.
            self.assertEqual(refused.call(Request("lane.status", {})).error.code, "expired_authority")


class ReviewerIdentityTests(LaneCliCase):
    def prepare(self):
        self.open("alpha")
        worker = self.mint("worker-a", ["worker"])
        assigned = self.ok("lanes", "assign", "b1", "alpha", "ta", "--principal", worker)
        head = commit(assigned["worktree"], {"alpha.txt": "1\n"}, "alpha")
        self.ok("lanes", "handoff", "b1", "alpha", "ta", "--head", head, token=self.sessions["worker-a"])
        return head

    def test_a_review_without_a_session_is_refused_unless_the_account_is_a_named_human(self):
        head = self.prepare()
        status, error = self.refused("lanes", "review", "alpha", "ta", "--head", head, "--verdict", "pass")
        self.assertEqual((status, error["code"], error["data"]["apiCode"]), ("blocked", "session-required", "policy_denied"))
        status, error = self.refused("lanes", "group", "review", "gcand_none", "--verdict", "pass")
        self.assertEqual(error["code"], "session-required")
        self.assertEqual(self.ok("lanes", "explain", "alpha")["reviews"][0]["ok"], False)


class HumanReviewerTests(ReviewerIdentityTests):
    policy = {"schema": 2, "lanes": {"schema": 2, "mode": "managed", "human_reviewers": ["cooperative-local-owner"]}}

    def test_a_review_without_a_session_is_refused_unless_the_account_is_a_named_human(self):
        head = self.prepare()
        review = self.ok("lanes", "review", "alpha", "ta", "--head", head, "--verdict", "pass")
        self.assertEqual((review["reviewer"]["principal"], review["reviewer"]["session"]), ("cooperative-local-owner", None))
        self.assertEqual(self.ok("lanes", "explain", "alpha")["reviews"][0]["ok"], True)


class StatusTests(LaneCliCase):
    def setUp(self):
        super().setUp()
        self.pinned = self.open("alpha", "beta", "gamma")
        self.mint("worker-a", ["worker"])
        self.mint("worker-b", ["worker"])
        self.mint("reviewer-r", ["reviewer"])

    def assemble(self, lane):
        return self.ok("lanes", "assemble", "b1", lane)

    def test_status_reports_blocked_ready_staged_and_dependency_state(self):
        status = self.ok("lanes", "status")
        self.assertEqual([(lane["lane"], lane["state"]) for lane in status["lanes"]], [("alpha", "integrated"), ("beta", "integrated"), ("gamma", "integrated")])
        self.assertEqual((status["batch"]["batch"], status["target_head"]), ("b1", self.pinned))
        # A handoff awaiting review blocks its lane.
        head = self.task("alpha", "ta", "worker-a", {"alpha.txt": "1\n"}, reviewer=None)
        lane = self.lane(self.ok("lanes", "status"), "alpha")
        self.assertEqual((lane["state"], lane["pending_handoffs"]), ("blocked", ["ta"]))
        explained = self.ok("lanes", "explain", "alpha")
        self.assertEqual([(item["task"], item["head"], item["ok"]) for item in explained["reviews"]], [("ta", head, False)])
        self.ok("lanes", "review", "alpha", "ta", "--head", head, "--verdict", "pass", token=self.sessions["reviewer-r"])
        self.assemble("alpha")
        self.assertEqual(self.lane(self.ok("lanes", "status"), "alpha")["state"], "eligible")
        # A dependency on a task that is not yet staged blocks readiness.
        self.task("beta", "tb", "worker-b", {"beta.txt": "1\n"})
        self.assemble("beta")
        self.ok("lanes", "depend", "add", "beta", "tb", "--on", "alpha:ta")
        status = self.ok("lanes", "status")
        beta = self.lane(status, "beta")
        self.assertEqual((beta["state"], [reason["code"] for reason in beta["reasons"]]), ("blocked", ["prerequisites-unsatisfied"]))
        self.assertEqual(status["dependencies"], [{"lane": "beta", "task": "tb", "prerequisite_lane": "alpha", "prerequisite_task": "ta",
                                                   "prerequisite_state": "pending", "satisfied": False}])
        refused_status, error = self.refused("lanes", "ready", "b1", "beta")
        self.assertEqual((refused_status, error["code"]), ("blocked", "not-ready"))
        explained = self.ok("lanes", "explain", "beta")
        self.assertEqual(explained["dependencies"]["requires"][0]["prerequisite_state"], "pending")
        self.assertEqual(explained["dependencies"]["reasons"][0]["prerequisiteLane"], "alpha")
        self.assertIn("task tb needs alpha/ta, which is pending (not yet satisfied)", explained["summary"])
        # Ready, then staged: the prerequisite is satisfied and beta becomes eligible.
        self.ok("lanes", "ready", "b1", "alpha")
        alpha = self.lane(self.ok("lanes", "status"), "alpha")
        self.assertEqual((alpha["state"], alpha["ready"]["position"]), ("ready", 1))
        staged = self.ok("lanes", "stage", "b1")["staged"]
        status = self.ok("lanes", "status")
        self.assertEqual((self.lane(status, "alpha")["state"], self.lane(status, "alpha")["stage"]["stage_id"]), ("staged", staged["stage_id"]))
        self.assertEqual((self.lane(status, "beta")["state"], status["dependencies"][0]["prerequisite_state"]), ("eligible", "staged"))
        self.ok("lanes", "depend", "withdraw", "beta", "tb", "--on", "alpha:ta")
        self.assertEqual(self.ok("lanes", "status")["dependencies"], [])

    def test_status_reports_superseded_refreshed_and_parked_lanes(self):
        self.task("alpha", "ta", "worker-a", {"alpha.txt": "1\n"})
        self.assemble("alpha")
        self.task("beta", "tb", "worker-b", {"beta.txt": "1\n"})
        self.assemble("beta")
        self.ok("lanes", "ready", "b1", "alpha")
        self.ok("lanes", "ready", "b1", "beta")
        self.assertEqual([item["lane"] for item in self.ok("lanes", "status")["ready_order"]], ["alpha", "beta"])
        staged = self.ok("lanes", "stage", "b1")["staged"]
        # The target moves: the staged lane refreshes in place and the ready lane is superseded at staging.
        self.fixture.commit({"shared.txt": "moved\n"})
        self.ok("authority", "sync")
        status = self.ok("lanes", "status")
        beta = self.lane(status, "beta")
        self.assertEqual((beta["state"], beta["superseded"]["reason"]), ("superseded", "target-moved"))
        refreshed = self.ok("lanes", "refresh", "b1", "alpha")
        self.assertEqual((refreshed["kind"], refreshed["restaged"]["refreshed_from"]), ("clean", staged["stage_id"]))
        alpha = self.lane(self.ok("lanes", "status"), "alpha")
        self.assertEqual((alpha["state"], alpha["refreshed"]), ("refreshed", True))
        self.assertIn("re-staged by a refresh from " + staged["stage_id"], " ".join(self.ok("lanes", "explain", "alpha")["summary"]))
        # A stage call clears beta's stale readiness with its reason; status still says superseded until it refreshes.
        result = self.ok("lanes", "stage", "b1")
        self.assertEqual([item["reason"] for item in result["skipped"]], ["target-moved"])
        beta = self.lane(self.ok("lanes", "status"), "beta")
        self.assertEqual((beta["state"], beta["superseded"]), ("superseded", {"record": "ready", "seq": beta["superseded"]["seq"], "reason": "target-moved", "tip": beta["tip"]}))
        self.ok("lanes", "refresh", "b1", "beta")
        self.assertEqual(self.lane(self.ok("lanes", "status"), "beta")["state"], "eligible")
        # New work on the refreshed lane: the old supersession is history, the lane is blocked on its handoff.
        self.task("beta", "tb2", "worker-b", {"beta.txt": "2\n"}, reviewer=None)
        beta = self.lane(self.ok("lanes", "status"), "beta")
        self.assertEqual((beta["state"], [reason["code"] for reason in beta["reasons"]], beta["superseded"]), ("blocked", ["handoff-pending"], None))
        # Outside movement of a lane ref is reported by status, never parked by it; the next lane write parks it.
        gamma_tip = self.lane(self.ok("lanes", "status"), "gamma")["tip"]
        outside = git(self.fixture.authority, "commit-tree", git(self.fixture.authority, "rev-parse", f"{gamma_tip}^{{tree}}"), "-p", gamma_tip, "-m", "outside")
        git(self.fixture.authority, "update-ref", managed_lanes.lane_ref("gamma"), outside)
        gamma = self.lane(self.ok("lanes", "status"), "gamma")
        self.assertEqual((gamma["state"], gamma["ref_matches"], gamma["park"]), ("blocked", False, None))
        self.assertIn("lane-diverged", [reason["code"] for reason in gamma["reasons"]])
        status_code, error = self.refused("lanes", "assemble", "b1", "gamma")
        self.assertEqual(error["code"], "lane-diverged")
        gamma = self.lane(self.ok("lanes", "status"), "gamma")
        self.assertEqual((gamma["state"], gamma["park"]["reason"]), ("parked", "lane-diverged"))
        self.assertIn("parked as lane-diverged", self.ok("lanes", "explain", "gamma")["summary"][1])
        # Accepting the outside commit is an out-of-band history acceptance: a session never may.
        self.mint("coordinating-session", ["staging", "worker", "reviewer"])
        status_code, error = self.refused("lanes", "park", "resolve", "gamma", "--action", "accept", "--reason", "x",
                                          token=self.sessions["coordinating-session"])
        self.assertEqual((error["code"], error["data"]["requiredRole"], error["data"]["rule"]), ("policy_denied", "uid-0", "history.accept_out_of_band"))
        resolved = self.ok("lanes", "park", "resolve", "gamma", "--action", "discard", "--reason", "stray manual update")
        self.assertEqual(resolved["action"], "discard")
        gamma = self.lane(self.ok("lanes", "status"), "gamma")
        self.assertEqual((gamma["park"], gamma["ref_matches"]), (None, True))

    def test_status_and_explain_write_nothing(self):
        self.task("alpha", "ta", "worker-a", {"alpha.txt": "1\n"})
        with self.fixture.context() as ctx:
            before = ctx.store.connection.execute("SELECT (SELECT count(*) FROM audit_events), (SELECT count(*) FROM lane_parks)").fetchone()
        self.ok("lanes", "status")
        self.ok("lanes", "explain", "alpha")
        with self.fixture.context() as ctx:
            after = ctx.store.connection.execute("SELECT (SELECT count(*) FROM audit_events), (SELECT count(*) FROM lane_parks)").fetchone()
        self.assertEqual(tuple(before), tuple(after))
        status, error = self.refused("lanes", "explain", "nope")
        self.assertEqual(status, "invalid")


class RefreshResolutionTests(LaneCliCase):
    def test_a_conflicting_refresh_is_resolved_through_the_cli_with_an_independent_review(self):
        self.open("alpha")
        self.mint("worker-a", ["worker"])
        self.mint("resolver", ["worker", "reviewer"])
        self.mint("reviewer-r", ["reviewer"])
        tip = self.task("alpha", "ta", "worker-a", {"shared.txt": "lane\n"})
        self.ok("lanes", "assemble", "b1", "alpha")
        self.ok("lanes", "ready", "b1", "alpha")
        self.ok("lanes", "stage", "b1")
        self.fixture.commit({"shared.txt": "target\n"})
        self.ok("authority", "sync")
        parked = self.ok("lanes", "refresh", "b1", "alpha")
        self.assertEqual((parked["kind"], parked["park"]["reason"]), ("conflict", "refresh-conflict"))
        self.assertEqual(self.lane(self.ok("lanes", "status"), "alpha")["state"], "parked")
        worktree = Path(parked["resolution"]["worktree"])
        git(worktree, "merge", "--quiet", "--no-edit", "authority-target/dev", check=False)
        (worktree / "shared.txt").write_text("lane and target\n")
        git(worktree, "add", "-A")
        git(worktree, "commit", "--quiet", "--no-edit")
        head = git(worktree, "rev-parse", "HEAD")
        self.assertIn(tip, git(worktree, "rev-list", "--parents", "-n", "1", head))
        submitted = self.ok("lanes", "resolution", "submit", "b1", "alpha", "--head", head, token=self.sessions["resolver"])
        self.assertEqual(submitted["head"], head)
        # The resolver cannot review its own resolution.
        status, error = self.refused("lanes", "review", "alpha", "@refresh", "--head", head, "--verdict", "pass", token=self.sessions["resolver"])
        self.assertEqual((status, error["code"]), ("blocked", "self-review"))
        status, error = self.refused("lanes", "resolution", "resolve", "b1", "alpha", "--head", head)
        self.assertEqual(status, "blocked")
        review = self.ok("lanes", "review", "alpha", "@refresh", "--head", head, "--verdict", "pass", token=self.sessions["reviewer-r"])
        self.assertEqual(review["gate"], "staging")
        resolved = self.ok("lanes", "resolution", "resolve", "b1", "alpha", "--head", head)
        self.assertEqual(resolved["tip"], head)
        self.assertEqual(self.lane(self.ok("lanes", "status"), "alpha")["park"], None)


class CooperativeTrialTests(LaneCliCase):
    """Three lanes, public CLI only: rolling refresh, first-ready order, a dependency, an atomic group and denied self-review."""

    def test_cooperative_three_lane_trial(self):
        pinned = self.open("alpha", "beta", "gamma")
        # The alpha worker also holds the reviewer role, so a group self-review is possible to attempt.
        workers = {"alpha": self.mint("worker-alpha", ["worker", "reviewer"]), "beta": self.mint("worker-beta", ["worker"])}
        # The gamma worker also holds the reviewer role, so a self-review is possible to attempt.
        workers["gamma"] = self.mint("worker-gamma", ["worker", "reviewer"])
        self.mint("reviewer-r", ["reviewer"])
        self.mint("staging-s", ["staging"])
        heads = {
            "alpha": self.task("alpha", "ta", "worker-alpha", {"alpha.txt": "alpha 1\n"}),
            "beta": self.task("beta", "tb", "worker-beta", {"beta.txt": "beta 1\n"}),
            "gamma": self.task("gamma", "tg", "worker-gamma", {"gamma.txt": "gamma 1\n"}, reviewer=None),
        }
        # Denied self-review: the author of gamma/t1 cannot review it, even holding the reviewer role.
        status, error = self.refused("lanes", "review", "gamma", "tg", "--head", heads["gamma"], "--verdict", "pass", token=self.sessions["worker-gamma"])
        self.assertEqual((status, error["code"], error["data"]["apiCode"]), ("blocked", "self-review", "policy_denied"))
        self.ok("lanes", "review", "gamma", "tg", "--head", heads["gamma"], "--verdict", "pass", token=self.sessions["reviewer-r"])
        # A dependency: beta/t1 needs alpha/t1 first.
        self.ok("lanes", "depend", "add", "beta", "tb", "--on", "alpha:ta")
        for lane in ("alpha", "beta", "gamma"):
            self.ok("lanes", "assemble", "b1", lane, token=self.sessions["staging-s"])
        status, error = self.refused("lanes", "ready", "b1", "beta", token=self.sessions["staging-s"])
        # Held only by its prerequisite: a missing dependency, not a park.
        self.assertEqual((error["code"], error["data"]["apiCode"]), ("not-ready", "missing_dependency"))
        # First-ready order: gamma becomes ready before alpha, and is staged first.
        self.ok("lanes", "ready", "b1", "gamma", token=self.sessions["staging-s"])
        self.ok("lanes", "ready", "b1", "alpha", token=self.sessions["staging-s"])
        status = self.ok("lanes", "status")
        self.assertEqual([item["lane"] for item in status["ready_order"]], ["gamma", "alpha"])
        self.assertEqual((self.lane(status, "beta")["state"], self.lane(status, "beta")["reasons"][0]["code"]), ("blocked", "prerequisites-unsatisfied"))
        staged = self.ok("lanes", "stage", "b1", token=self.sessions["staging-s"])["staged"]
        self.assertEqual((staged["lane"], staged["target_head"]), ("gamma", pinned))
        # An atomic group stages alpha and beta together; beta's prerequisite is met inside the group.
        group = self.ok("lanes", "group", "create", "ab", "--lanes", "alpha,beta", token=self.sessions["staging-s"])
        candidate = self.ok("lanes", "group", "build", "ab", token=self.sessions["staging-s"])
        self.assertEqual(([item["lane"] for item in candidate["members"]], candidate["target_head"]), (["alpha", "beta"], pinned))
        # Denied group self-review: an author of a member lane, holding the reviewer role, cannot review the candidate.
        status, error = self.refused("lanes", "group", "review", candidate["candidate_id"], "--verdict", "pass", token=self.sessions["worker-alpha"])
        self.assertEqual((status, error["code"], error["data"]["apiCode"]), ("blocked", "self-review", "policy_denied"))
        self.ok("lanes", "group", "review", candidate["candidate_id"], "--verdict", "pass", token=self.sessions["reviewer-r"])
        applied = self.ok("lanes", "group", "stage", candidate["candidate_id"], token=self.sessions["staging-s"])
        self.assertEqual(applied["state"], "applied")
        target = git(self.fixture.authority, "rev-parse", "refs/heads/dev")
        self.assertEqual(target, candidate["commit"])
        status = self.ok("lanes", "status")
        self.assertEqual([(lane["lane"], lane["state"]) for lane in status["lanes"]], [("alpha", "integrated"), ("beta", "integrated"), ("gamma", "staged")])
        self.assertEqual(self.lane(status, "gamma")["reasons"],
                         [{"code": "target-moved-since-stage", "stage_target_head": pinned, "target_head": target}])
        self.assertEqual(status["groups"][0]["name"], group["name"])
        self.assertEqual(status["groups"][0]["candidate"]["stage"], "applied")
        self.assertTrue(status["dependencies"][0]["satisfied"])
        # Rolling refresh: the moved target is taken into the staged lane without ending the batch.
        refreshed = self.ok("lanes", "refresh", "b1", "gamma", token=self.sessions["staging-s"])
        self.assertEqual((refreshed["kind"], refreshed["target_head"]), ("clean", target))
        status = self.ok("lanes", "status")
        self.assertEqual((self.lane(status, "gamma")["state"], self.lane(status, "gamma")["stage"]["target_head"]), ("refreshed", target))
        self.assertEqual(self.lane(status, "gamma")["reasons"], [])
        self.assertIsNone(status["batch"]["ended"])
        # Publication through the authority only.
        published = self.ok("lanes", "group", "publish", candidate["candidate_id"])
        self.assertEqual(published["state"], "applied")
        self.assertEqual(self.fixture.head("dev", self.fixture.upstream), target)
        lanes = self.ok("lanes", "publish")
        self.assertEqual(self.fixture.head(managed_lanes.lane_branch("gamma"), self.fixture.upstream), refreshed["tip"])
        self.assertTrue(lanes)

    def test_a_lane_staged_singly_and_then_in_a_group_reads_integrated(self):
        self.open("alpha", "beta")
        self.mint("worker-alpha", ["worker"])
        self.mint("worker-beta", ["worker"])
        self.mint("reviewer-r", ["reviewer"])
        self.mint("staging-s", ["staging"])
        self.task("alpha", "ta", "worker-alpha", {"alpha.txt": "alpha 1\n"})
        self.task("beta", "tb", "worker-beta", {"beta.txt": "beta 1\n"})
        for lane in ("alpha", "beta"):
            self.ok("lanes", "assemble", "b1", lane, token=self.sessions["staging-s"])
            self.ok("lanes", "ready", "b1", lane, token=self.sessions["staging-s"])
        staged = self.ok("lanes", "stage", "b1", token=self.sessions["staging-s"])["staged"]
        self.assertEqual(staged["lane"], "alpha")
        self.ok("lanes", "group", "create", "ab", "--lanes", "alpha,beta", token=self.sessions["staging-s"])
        candidate = self.ok("lanes", "group", "build", "ab", token=self.sessions["staging-s"])
        self.ok("lanes", "group", "review", candidate["candidate_id"], "--verdict", "pass", token=self.sessions["reviewer-r"])
        applied = self.ok("lanes", "group", "stage", candidate["candidate_id"], token=self.sessions["staging-s"])
        self.assertEqual(applied["state"], "applied")
        # The single stage of alpha ended landed with the group stage, not at the next refresh.
        status = self.ok("lanes", "status")
        self.assertEqual([(lane["lane"], lane["state"]) for lane in status["lanes"]], [("alpha", "integrated"), ("beta", "integrated")])
        self.assertEqual(self.lane(status, "alpha")["reasons"], self.lane(status, "beta")["reasons"])
        with self.fixture.context() as ctx:
            ended = ctx.store.connection.execute("SELECT end_reason FROM lane_stages WHERE id = ?", (staged["stage_id"],)).fetchone()[0]
        self.assertEqual(ended, "landed")


def gated_staging(**gate):
    """The managed-lane opt-in with a protected staging gate (the release gate as the mirror fixture sets it)."""
    gates = preset("release-only")["gates"]
    gates["release"]["checks"] = ["unit"]
    gates["staging"].update(gate)
    return {**copy.deepcopy(MANAGED), "gates": gates}


class GatedTrialTests(LaneCliCase):
    """The cooperative trial under a CI-gated staging branch: only promote advances it, so no group writes or publishes it."""

    policy = gated_staging(scope="full", checks=["unit"])

    def gated_refusal(self, *argv, token=None):
        code, payload = self.cli(*argv, token=token)
        self.assertFalse(payload["ok"], payload)
        self.assertEqual((code, payload["status"], payload["error"]["code"], payload["error"]["data"]["apiCode"]),
                         (batches.EXIT["blocked"], "blocked", "gated-target", "policy_denied"), payload)
        return payload["error"]

    def heads(self):
        return (git(self.fixture.authority, "rev-parse", "refs/heads/dev"), self.fixture.head("dev", self.fixture.upstream))

    def test_cooperative_trial_with_a_gated_staging_branch(self):
        pinned = self.open("alpha", "beta", "gamma")
        before = self.heads()
        self.assertEqual(before, (pinned, pinned))
        for lane in ("alpha", "beta", "gamma"):
            self.mint(f"worker-{lane}", ["worker"])
        self.mint("reviewer-r", ["reviewer"])
        self.mint("staging-s", ["staging"])
        self.task("alpha", "ta", "worker-alpha", {"alpha.txt": "alpha 1\n"})
        self.task("beta", "tb", "worker-beta", {"beta.txt": "beta 1\n"})
        self.task("gamma", "tg", "worker-gamma", {"gamma.txt": "gamma 1\n"})
        self.ok("lanes", "depend", "add", "beta", "tb", "--on", "alpha:ta")
        for lane in ("alpha", "beta", "gamma"):
            self.ok("lanes", "assemble", "b1", lane, token=self.sessions["staging-s"])
        for lane in ("gamma", "alpha"):
            self.ok("lanes", "ready", "b1", lane, token=self.sessions["staging-s"])
        # A single-lane stage only records the staged candidate; it never writes the target.
        staged = self.ok("lanes", "stage", "b1", token=self.sessions["staging-s"])["staged"]
        self.assertEqual(staged["lane"], "gamma")
        self.assertEqual(self.heads(), before)
        self.ok("lanes", "group", "create", "ab", "--lanes", "alpha,beta", token=self.sessions["staging-s"])
        candidate = self.ok("lanes", "group", "build", "ab", token=self.sessions["staging-s"])
        self.ok("lanes", "group", "review", candidate["candidate_id"], "--verdict", "pass", token=self.sessions["reviewer-r"])
        error = self.gated_refusal("lanes", "group", "stage", candidate["candidate_id"], token=self.sessions["staging-s"])
        self.assertEqual((error["data"]["target"], error["data"]["scope"]), ("refs/heads/dev", "full"))
        self.assertIn("only starlings promote advances a gated target", error["message"])
        self.gated_refusal("lanes", "group", "publish", candidate["candidate_id"])
        self.assertEqual(self.heads(), before)
        # Refresh and lane publication still run, and touch only lane refs and lane branches.
        self.assertEqual(self.ok("lanes", "refresh", "b1", "gamma", token=self.sessions["staging-s"])["kind"], "current")
        self.assertTrue(self.ok("lanes", "publish"))
        self.assertEqual(self.heads(), before)
        status = self.ok("lanes", "status")
        self.assertEqual(status["groups"][0]["candidate"]["stage"], None)
        self.assertEqual(self.lane(status, "gamma")["state"], "staged")
        with self.fixture.context() as ctx:
            counts = [ctx.store.connection.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
                      for table in ("plans", "receipts", "promotions", "lane_group_publications")]
            denials = [json.loads(row["record"]) for row in ctx.store.connection.execute(
                "SELECT record FROM audit_events WHERE event = 'lane-stage-group'")]
        self.assertEqual(counts, [0, 0, 0, 0])
        self.assertEqual(len([event for event in denials if event.get("reason", "").startswith("gated-target:")]), 2)


class ApprovalGatedTrialTests(GatedTrialTests):
    """A none-scope staging gate that requires an approval is a protected gate too."""

    policy = gated_staging(scope="none", approvals=1)

    def test_cooperative_trial_with_a_gated_staging_branch(self):
        self.open("alpha", "beta")
        self.mint("worker-alpha", ["worker"])
        self.mint("worker-beta", ["worker"])
        self.mint("reviewer-r", ["reviewer"])
        self.mint("staging-s", ["staging"])
        self.task("alpha", "ta", "worker-alpha", {"alpha.txt": "alpha 1\n"})
        self.task("beta", "tb", "worker-beta", {"beta.txt": "beta 1\n"})
        for lane in ("alpha", "beta"):
            self.ok("lanes", "assemble", "b1", lane, token=self.sessions["staging-s"])
        before = self.heads()
        self.ok("lanes", "group", "create", "ab", "--lanes", "alpha,beta", token=self.sessions["staging-s"])
        candidate = self.ok("lanes", "group", "build", "ab", token=self.sessions["staging-s"])
        self.ok("lanes", "group", "review", candidate["candidate_id"], "--verdict", "pass", token=self.sessions["reviewer-r"])
        error = self.gated_refusal("lanes", "group", "stage", candidate["candidate_id"], token=self.sessions["staging-s"])
        self.assertEqual((error["data"]["scope"], error["data"]["approvals"]), ("none", 1))
        self.gated_refusal("lanes", "group", "publish", candidate["candidate_id"])
        self.assertEqual(self.heads(), before)



class LandingReleaseTrialTests(LaneCliCase):
    """Public CLI only: lanes feed staging (an atomic group, then one lane through its landing batch), reach the upstream and release to main."""

    gated = False

    def land_gamma(self, authority):
        """Land the staged lane gamma through its landing batch; on a gated target through plan, run, check and promote."""
        if not self.gated:
            return self.ok("stage", "land-gamma", "--lanes", "gamma")["candidates"][0]["commit"]
        code, payload = self.cli("stage", "land-gamma", "--lanes", "gamma")
        self.assertEqual((code, payload["status"]), (4, "pending"), payload)
        staged = payload["data"]
        self.assertEqual(staged["candidates"][0]["state"], "pending")
        self.assertEqual(git(self.fixture.authority, "rev-parse", "refs/heads/dev"), staged["candidates"][0]["base"])
        plan = self.ok("plan", "land-gamma", "--gate", "staging")
        run = self.ok("run", plan["plan_id"])
        self.assertEqual(self.ok("check", run["receipt_id"])["status"], "valid")
        self.assertEqual(self.ok("promote", plan["plan_id"], "--receipt", run["receipt_id"])["state"], "landed")
        return plan["candidate"]["commit"]

    def test_lanes_feed_staging_and_release_to_main(self):
        self.trial()

    def trial(self):
        self.open("alpha", "beta", "gamma")
        for lane in ("alpha", "beta", "gamma"):
            self.mint(f"worker-{lane}", ["worker"])
        self.mint("reviewer-r", ["reviewer"])
        self.mint("staging-s", ["staging"])
        for lane in ("alpha", "beta", "gamma"):
            self.task(lane, f"t-{lane}", f"worker-{lane}", {f"{lane}.txt": f"{lane} 1\n"})
            self.ok("lanes", "assemble", "b1", lane, token=self.sessions["staging-s"])
        self.ok("signer", "init")
        authority = str(self.fixture.authority)
        # One lane lands alone through its landing batch.
        self.ok("lanes", "ready", "b1", "gamma", token=self.sessions["staging-s"])
        staged = self.ok("lanes", "stage", "b1", token=self.sessions["staging-s"])["staged"]
        prepared = self.ok("batch", "prepare", "land-gamma", "--lanes", "gamma", "--authority", authority)
        self.assertEqual(prepared["landing"]["stage_id"], staged["stage_id"])
        landed = self.land_gamma(authority)
        self.assertEqual(git(self.fixture.authority, "rev-parse", "refs/heads/dev"), landed)
        self.assertEqual(self.lane(self.ok("lanes", "status"), "gamma")["state"], "integrated")
        # Until it is published, the one-command release refuses an authority ahead of the upstream.
        status_name, error = self.refused("release")
        self.assertEqual((status_name, error["code"]), ("blocked", "staging-ahead"))
        # authority publish carries the landing to the upstream staging branch, and nothing else.
        main = self.fixture.head("main", self.fixture.upstream)
        published = self.ok("authority", "publish")
        self.assertEqual((published["state"], [item["commit"] for item in published["landings"]]), ("published", [landed]))
        self.assertEqual(self.fixture.head("dev", self.fixture.upstream), landed)
        self.assertEqual(self.fixture.head("main", self.fixture.upstream), main)
        self.assertEqual(self.ok("authority", "publish")["state"], "up-to-date")
        # The other lanes land together as a group, published upstream through the authority.
        self.ok("lanes", "refresh", "b1", "alpha", token=self.sessions["staging-s"])
        self.ok("lanes", "refresh", "b1", "beta", token=self.sessions["staging-s"])
        self.ok("lanes", "group", "create", "ab", "--lanes", "alpha,beta", token=self.sessions["staging-s"])
        candidate = self.ok("lanes", "group", "build", "ab", token=self.sessions["staging-s"])
        self.assertEqual(candidate["target_head"], landed)
        self.ok("lanes", "group", "review", candidate["candidate_id"], "--verdict", "pass", token=self.sessions["reviewer-r"])
        if self.gated:
            # A group stage never writes a gated integration target; only promote does.
            status_name, error = self.refused("lanes", "group", "stage", candidate["candidate_id"], token=self.sessions["staging-s"])
            self.assertEqual(git(self.fixture.authority, "rev-parse", "refs/heads/dev"), landed)
            self.assertEqual((status_name, error["code"], error["data"]["apiCode"]), ("blocked", "gated-target", "policy_denied"))
            return
        self.assertEqual(self.ok("lanes", "group", "stage", candidate["candidate_id"], token=self.sessions["staging-s"])["state"], "applied")
        self.assertEqual(self.ok("lanes", "group", "publish", candidate["candidate_id"])["state"], "applied")
        self.assertEqual(self.fixture.head("dev", self.fixture.upstream), candidate["commit"])
        self.release_published(main, candidate["commit"])

    def release_published(self, main, staging):
        """One command releases staging to main under [lanes]: sync, prepare, plan, run, check, promote and publish."""
        self.ok("release", "--publish")
        release_head = self.fixture.head("main", self.fixture.upstream)
        self.assertNotEqual(release_head, main)
        self.assertEqual(git(self.fixture.authority, "rev-parse", "refs/heads/main"), release_head)
        self.assertEqual(git(self.fixture.authority, "rev-list", "--parents", "-n", "1", release_head).split()[1:], [main, staging])
        status = self.ok("lanes", "status")
        self.assertEqual(self.lane(status, "gamma")["state"], "integrated")
        if not self.gated:
            self.assertEqual([(lane["lane"], lane["state"]) for lane in status["lanes"]],
                             [("alpha", "integrated"), ("beta", "integrated"), ("gamma", "integrated")])


def gated_staging_policy():
    from starlings.policy import preset
    gates = copy.deepcopy(preset("release-only")["gates"])
    gates["staging"].update({"scope": "full", "executor": "local", "environment": "native", "checks": ["unit"], "approvals": 0})
    gates["release"].update({"checks": ["unit"], "approvals": 0})
    return {**copy.deepcopy(MANAGED), "gates": gates}


class GatedLandingReleaseTrialTests(LandingReleaseTrialTests):
    """The same trial with a gated integration target: the landing goes through plan, run, check and promote before it is published."""

    gated = True
    policy = gated_staging_policy()
    test_lanes_feed_staging_and_release_to_main = None

    def test_a_published_gated_landing_releases_to_main(self):
        self.trial()
        main = git(self.fixture.authority, "rev-parse", "refs/heads/main")
        self.release_published(main, git(self.fixture.authority, "rev-parse", "refs/heads/dev"))


if __name__ == "__main__":
    unittest.main()
