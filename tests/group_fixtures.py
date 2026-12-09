"""Disposable bare authorities, lanes and principals for stage group and review binding tests."""

from datetime import datetime, timezone
import os
from pathlib import Path
import tempfile

from fixtures import git
from starlings import batches, managed_lanes, principals, verifier
from starlings.policy import preset, render
from starlings.service import AuthorityContext, ModeConfiguration

NOW = 1_800_000_000.0
DIGEST = "sha256:" + "a" * 64
ALL_ROLES = frozenset({"coordinator", "worker", "reviewer", "staging"})


def context(roles=ALL_ROLES, principal_id="cooperative-local-owner"):
    mode = ModeConfiguration("cooperative", "gen-1", DIGEST, "trusted_startup_configuration")
    return AuthorityContext(mode, principal_id=principal_id, roles=frozenset(roles))


def iso(value):
    return datetime.fromtimestamp(value, timezone.utc).isoformat().replace("+00:00", "Z")


class Clock:
    def __init__(self, value=NOW):
        self.value = value

    def __call__(self):
        return self.value


def managed_policy(lanes=None, authority=None, staging_gate=None):
    """A managed-lane policy with the ``dev``/``main`` pair; ``lanes`` adds ``[lanes]`` schema-2 keys.

    The staging gate is ungated (``scope = "none"``, no approvals) unless
    ``staging_gate`` gives keys to set on it, for example ``{"scope": "full"}``.
    """
    data = preset("each-lane-release")
    data["project"] = "group-fixture"
    data["gates"]["staging"].update({"scope": "none", "checks": []})
    data["gates"]["staging"].update(staging_gate or {})
    data["schema"] = 2
    data["lanes"] = {"schema": 2, "mode": "managed", **(lanes or {})}
    if authority is not None:
        data["authority"] = authority
    return render(data)


class Authority:
    """A bare authority with a ``dev`` target, a work clone, a state directory and a trusted managed-lane policy.

    ``ctx`` is the command context (store plus state root, where trusted
    policy blobs live). The constructor trusts ``managed_policy(lanes)``
    unless ``trust`` is False.
    """

    def __init__(self, lanes=None, trust=True):
        self.temporary = tempfile.TemporaryDirectory(prefix="starlings-groups-")
        self.root = Path(self.temporary.name).resolve()
        os.chmod(self.root, 0o700)
        self.repository = self.root / "authority.git"
        git(self.root, "init", "--quiet", "--bare", "--initial-branch=dev", str(self.repository))
        self.work = self.root / "work"
        git(self.root, "init", "--quiet", "--initial-branch=dev", str(self.work))
        for name, text in (("ledger.txt", "total = 0\n"), ("reports.txt", "report = empty\n"), ("shared.txt", "alpha\nbeta\ngamma\n")):
            (self.work / name).write_text(text)
        git(self.work, "add", ".")
        git(self.work, "commit", "--quiet", "-m", "seed")
        git(self.work, "push", "--quiet", str(self.repository), "dev:refs/heads/dev")
        self.clock = Clock()
        self.project = self.root / "project"
        self.project.mkdir()
        self.ctx = batches.Context(self.root / "state", self.project, clock=self.clock)
        self.store = self.ctx.store
        self.context = context()
        self.trusted = None
        self.policies = 0
        if trust:
            self.trust(lanes)

    def close(self):
        self.ctx.close()
        self.temporary.cleanup()

    def trust(self, lanes=None, authority=None, text=None, staging_gate=None):
        """Commit a policy on a private ref of the authority and trust it, superseding the current one."""
        self.policies += 1
        git(self.work, "fetch", "--quiet", str(self.repository), "+refs/heads/dev:refs/remotes/authority/dev")
        git(self.work, "checkout", "--quiet", "-B", f"policy-{self.policies}", "refs/remotes/authority/dev")
        (self.work / "starlings.toml").write_text(text if text is not None else managed_policy(lanes, authority, staging_gate))
        git(self.work, "add", "starlings.toml")
        git(self.work, "commit", "--quiet", "-m", "policy")
        git(self.work, "push", "--quiet", "--force", str(self.repository), f"policy-{self.policies}:refs/starlings/policy/{self.policies}")
        commit = git(self.work, "rev-parse", "HEAD")
        status, result = verifier.trust(self.ctx, str(self.repository), commit, f"review:policy-{self.policies}",
                                        self.trusted["digest"] if self.trusted else None)
        assert status == "ok", result
        self.trusted = result
        return result

    def head(self, ref="refs/heads/dev"):
        return git(self.repository, "rev-parse", ref)

    def commit(self, branch, files, message, base="dev", author="fixture"):
        """Commit ``files`` on ``branch`` (created from ``base``) and push it to the authority."""
        if git(self.work, "rev-parse", "--verify", "--quiet", "refs/heads/" + branch, check=False):
            git(self.work, "checkout", "--quiet", branch)
        else:
            git(self.work, "fetch", "--quiet", str(self.repository), f"+refs/heads/{base}:refs/remotes/authority/{base}")
            git(self.work, "checkout", "--quiet", "-b", branch, f"refs/remotes/authority/{base}")
        for name, text in files.items():
            (self.work / name).write_text(text)
        git(self.work, "add", ".")
        git(self.work, "-c", f"user.name={author}", "-c", f"user.email={author}@example.invalid", "commit", "--quiet", "-m", message)
        git(self.work, "push", "--quiet", "--force", str(self.repository), f"{branch}:refs/starlings/work/{branch}")
        return git(self.work, "rev-parse", "HEAD")

    def advance_target(self, files, message="target moves"):
        git(self.work, "fetch", "--quiet", str(self.repository), "+refs/heads/dev:refs/remotes/authority/dev")
        git(self.work, "checkout", "--quiet", "-B", "target-work", "refs/remotes/authority/dev")
        for name, text in files.items():
            (self.work / name).write_text(text)
        git(self.work, "add", ".")
        git(self.work, "commit", "--quiet", "-m", message)
        git(self.work, "push", "--quiet", str(self.repository), "target-work:refs/heads/dev")
        return self.head()

    def lane(self, lane_id, tip):
        """Record a lane named ``lane_id`` at ``tip``, with its authority lane ref as the managed-lane operations keep it."""
        with self.store.transaction() as c:
            c.execute("INSERT INTO lane_identities VALUES (?, ?, ?, 'coordinator', 1)", (lane_id, str(self.repository), lane_id))
            c.execute("INSERT INTO lane_tips VALUES (?, 1, ?, NULL, 'initialize', 'b1', NULL, 1)", (lane_id, tip))
        git(self.repository, "update-ref", managed_lanes.lane_ref(lane_id), tip)

    def move_lane(self, lane_id, tip, cause="assemble"):
        with self.store.transaction() as c:
            seq, previous = c.execute("SELECT seq, tip FROM lane_tips WHERE lane_id = ? ORDER BY seq DESC LIMIT 1", (lane_id,)).fetchone()
            c.execute("INSERT INTO lane_tips VALUES (?, ?, ?, ?, ?, 'b1', NULL, ?)", (lane_id, seq + 1, tip, previous, cause, self.clock()))
        git(self.repository, "update-ref", managed_lanes.lane_ref(lane_id), tip)

    def include_task(self, lane_id, task, head):
        """Record ``task`` of ``lane_id`` as included at ``head``: an assignment, its handoff and the assemble tip write that took it in."""
        with self.store.transaction() as c:
            c.execute("INSERT OR IGNORE INTO managed_lane_batches VALUES ('b-fixture', ?, 'refs/heads/dev', ?, 'fixture', 1, 1)",
                      (str(self.repository), head))
            assignment, handoff = f"asg-{lane_id}-{task}", f"hnd-{lane_id}-{task}"
            start = c.execute("SELECT tip FROM lane_tips WHERE lane_id = ? ORDER BY seq LIMIT 1", (lane_id,)).fetchone()[0]
            c.execute("INSERT INTO lane_assignments VALUES (?, ?, ?, 'fixture-worker', NULL, ?, NULL, 1)", (assignment, lane_id, task, start))
            c.execute("INSERT INTO lane_handoffs VALUES (?, ?, ?, ?, ?, ?, 'b-fixture', 1)", (handoff, assignment, lane_id, task, head, start))
            seq, previous = c.execute("SELECT seq, tip FROM lane_tips WHERE lane_id = ? ORDER BY seq DESC LIMIT 1", (lane_id,)).fetchone()
            c.execute("INSERT INTO lane_tips VALUES (?, ?, ?, ?, 'assemble', 'b-fixture', ?, ?)", (lane_id, seq + 1, head, previous, handoff, self.clock()))

    def session(self, session_id, roles=("worker",), harness="harness-a"):
        grant = principals.mint_session(self.store, self.context, session_id=session_id, roles=list(roles),
                                        expires_at=iso(self.clock() + 3600), harness=harness)
        return principals.resolve_session(self.store, self.context, grant["sessionToken"])

    def author(self, actor, lane_id, task, head):
        return principals.record_author(self.store, self.context, actor, lane_id=lane_id, task=task, head=head)
