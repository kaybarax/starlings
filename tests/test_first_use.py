"""Public-CLI regression: the README first-use order works on a fresh state root.

The steps are read from README.md, in README order, and run as separate
`python -m starlings` processes in a disposable home directory. If the README
order stops working on a fresh state root, these tests fail.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
README = ROOT / "README.md"
SRC = ROOT / "src"
SH_BLOCK = re.compile(r"```sh\n(.*?)```", re.S)


def readme_section(text, heading):
    match = re.search(r"^(#{2,3}) " + re.escape(heading) + r"\s*$", text, re.M)
    if match is None:
        raise AssertionError(f"README has no heading {heading!r}")
    level = len(match.group(1))
    following = re.search(r"^#{2,%d} " % level, text[match.end():], re.M)
    return text[match.end():match.end() + following.start()] if following else text[match.end():]


def first_use_steps(section):
    """Return the README setup block as ordered shell chunks and `starlings` steps.

    Consecutive non-`starlings` lines (mkdir/chmod, the `cat >` heredoc that
    writes the startup record, `chmod 600`) form one shell chunk that the test
    executes verbatim, with placeholders filled, so every setup line matters.
    """
    blocks = [block for block in SH_BLOCK.findall(section) if "starlings-service.json" in block]
    if len(blocks) != 1:
        raise AssertionError("expected exactly one README setup block that writes starlings-service.json")
    steps, chunk = [], []
    for raw in blocks[0].splitlines():
        line = raw.strip()
        tokens = shlex.split(line, comments=True) if line and not line.startswith(("#", "{")) else []
        if tokens and tokens[0] == "starlings":
            if chunk:
                steps.append(("shell", "\n".join(chunk) + "\n"))
                chunk = []
            steps.append(("cli", tokens[1:]))
        elif line:
            chunk.append(raw)
    if chunk:
        steps.append(("shell", "\n".join(chunk) + "\n"))
    return steps


def substitute(value, values):
    for placeholder, replacement in values.items():
        value = value.replace(placeholder, replacement)
    if re.search(r"<[a-z-]+>", value):
        raise AssertionError(f"unknown README placeholder in {value!r}")
    return value


class _PublicCLICase(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="starlings-first-use-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.home = self.root / "home"
        self.home.mkdir()
        self.env = {
            key: value for key, value in os.environ.items()
            if not key.startswith(("STARLINGS_", "GIT_")) and key not in {"HOME", "PYTHONPATH"}
        }
        self.env.update({
            "HOME": str(self.home), "PYTHONPATH": str(SRC), "LC_ALL": "C",
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_AUTHOR_NAME": "fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
            "GIT_COMMITTER_NAME": "fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
        })

    def git(self, *args, cwd=None):
        return subprocess.run(
            ["git", *args], cwd=cwd, env=self.env, capture_output=True, text=True, check=True,
        ).stdout.strip()

    def starlings(self, argv, cwd, env=None):
        proc = subprocess.run(
            [sys.executable, "-B", "-m", "starlings", "--json", *argv], cwd=cwd,
            env=env or self.env, capture_output=True, text=True, timeout=600, check=False,
        )
        try:
            envelope = json.loads(proc.stdout)
        except ValueError:
            self.fail(f"starlings {' '.join(argv)} printed no JSON envelope: {proc.stdout}{proc.stderr}")
        return proc.returncode, envelope

    def example_project(self, *, mirror_upstream=None):
        project = self.root / "project"
        code, _ = self.starlings(["examples", "init", str(project), "--preset", "release-only"], self.root)
        self.assertEqual(code, 0)
        if mirror_upstream is not None:
            manifest = project / "starlings.toml"
            text = manifest.read_text(encoding="utf-8")
            self.assertIn('mode = "local-bare"', text)
            manifest.write_text(text.replace(
                'mode = "local-bare"', f'mode = "mirror"\nupstream = "{mirror_upstream}"',
            ), encoding="utf-8")
        self.git("init", "-q", "-b", "dev", ".", cwd=project)
        self.git("add", "-A", cwd=project)
        self.git("commit", "-q", "-m", "Add starlings policy", cwd=project)
        return project

    def run_steps(self, steps, project, values, expected, env=None):
        state = Path(values["<state>"])
        values = {key: value for key, value in values.items() if key != "<state>"}
        outcomes = []
        for kind, payload in steps:
            if kind == "shell":
                # Run the README's own setup lines under an ordinary umask, so a
                # missing `chmod 700` or `chmod 600` leaves unsafe modes behind.
                proc = subprocess.run(
                    ["/bin/bash", "-c", "set -e\numask 022\n" + substitute(payload, values)],
                    cwd=project, env=env or self.env, capture_output=True, text=True, check=False,
                )
                self.assertEqual(proc.returncode, 0, f"README setup lines failed: {proc.stderr}")
                outcomes.append(("shell", proc.returncode, None))
                continue
            argv = [substitute(token, values) for token in payload]
            code, envelope = self.starlings(argv, project, env)
            key = " ".join(token for token in payload[:2] if not token.startswith("<"))
            want = expected.get(key, 0)
            self.assertEqual(code, want, f"README step `starlings {' '.join(payload)}` exited {code}: {envelope}")
            outcomes.append((key, code, envelope))
        record = state / "starlings-service.json"
        self.assertEqual(state.stat().st_mode & 0o777, 0o700, "README must leave the state directory mode 0700")
        self.assertEqual(record.stat().st_mode & 0o777, 0o600, "README must leave the startup record mode 0600")
        json.loads(record.read_text(encoding="utf-8"))
        return outcomes

    def assert_setup_lines(self, steps, state_placeholder):
        """The README writes the record with its modes before the first command."""
        self.assertEqual(steps[0][0], "shell", "the startup record must be written before any command")
        setup = steps[0][1]
        expected = [
            f"mkdir -p {state_placeholder}", f"chmod 700 {state_placeholder}",
            f"cat > {state_placeholder}/starlings-service.json", '"deploymentMode":"cooperative"',
            f"chmod 600 {state_placeholder}/starlings-service.json",
        ]
        positions = [setup.find(item) for item in expected]
        self.assertNotIn(-1, positions, f"README setup lines are missing one of {expected}")
        self.assertEqual(positions, sorted(positions), "README setup lines are out of order")


class FirstUseTests(_PublicCLICase):
    def test_plug_it_into_a_project_order_on_fresh_default_state(self):
        steps = first_use_steps(readme_section(README.read_text(encoding="utf-8"), "Plug it into a project"))
        commands = [" ".join(argv[:2]) for kind, argv in steps if kind == "cli"]
        self.assert_setup_lines(steps, "<state-dir>")
        self.assertIn("signer init", commands)
        self.assertIn("release --publish", commands)

        upstream = self.root / "upstream.git"
        project = self.example_project(mirror_upstream=upstream)
        self.git("init", "-q", "--bare", str(upstream))
        self.git("push", "-q", str(upstream), "HEAD:refs/heads/dev", "HEAD:refs/heads/main", cwd=project)
        (project / "release-note.txt").write_text("first release\n", encoding="utf-8")
        self.git("add", "-A", cwd=project)
        self.git("commit", "-q", "-m", "Change to release", cwd=project)
        self.git("push", "-q", str(upstream), "HEAD:refs/heads/dev", cwd=project)
        staging = self.git("rev-parse", "HEAD", cwd=project)

        # No STARLINGS_STATE_DIR: the README's default per-project state root.
        state = self.home / ".local" / "state" / "starlings" / "projects" / "starlings-example"
        self.assertFalse(state.exists())
        values = {
            "<state>": str(state), "<state-dir>": str(state),
            "<authority-path>": str(state / "authority.git"),
            "<staging-sha>": staging, "<review-ref>": "review:first-use",
        }
        outcomes = self.run_steps(
            steps, project, values, {"release --dry-run": 5},
        )
        dry_run = next(envelope for key, _, envelope in outcomes if key == "release --dry-run")
        self.assertEqual(dry_run["error"]["code"], "untrusted-policy", dry_run)
        published = outcomes[-1]
        self.assertEqual(published[0], "release --publish")
        self.assertEqual(published[2]["data"]["state"], "published", published[2])
        self.assertEqual(self.git("rev-parse", "refs/heads/main", cwd=upstream),
                         self.git("rev-parse", "refs/heads/main", cwd=state / "authority.git"))

    def test_usage_steps_one_and_two_order_on_fresh_state(self):
        usage = readme_section(README.read_text(encoding="utf-8"), "Usage")
        steps = first_use_steps(usage)
        commands = [" ".join(argv[:2]) for kind, argv in steps if kind == "cli"]
        self.assert_setup_lines(steps, "<private-state-dir>")
        self.assertLess(commands.index("signer init"), commands.index("policy trust"))

        project = self.example_project()
        authority = self.root / "authority.git"
        self.git("init", "-q", "--bare", str(authority))
        self.git("push", "-q", str(authority), "HEAD:refs/heads/dev", "HEAD:refs/heads/main", cwd=project)
        state = self.root / "private-state"
        env = {**self.env, "STARLINGS_STATE_DIR": str(state)}
        values = {
            "<state>": str(state), "<private-state-dir>": str(state),
            "<authority-path>": str(authority),
            "<policy-sha>": self.git("rev-parse", "HEAD", cwd=project), "<review-ref>": "review:first-use",
        }
        outcomes = self.run_steps(steps, project, values, {}, env=env)
        trusted = next(envelope for key, _, envelope in outcomes if key == "policy trust")
        self.assertTrue(trusted["ok"], trusted)


class FirstUseRefusalTests(_PublicCLICase):
    """The refusals before setup name the missing step instead of a bare failure."""

    def test_refusals_name_the_startup_record_doc_and_store_command(self):
        project = self.example_project()
        authority = self.root / "authority.git"
        self.git("init", "-q", "--bare", str(authority))
        self.git("push", "-q", str(authority), "HEAD:refs/heads/dev", "HEAD:refs/heads/main", cwd=project)
        state = self.root / "private-state"
        env = {**self.env, "STARLINGS_STATE_DIR": str(state)}
        commit = self.git("rev-parse", "HEAD", cwd=project)
        trust = ["policy", "trust", "--authority", str(authority), "--commit", commit, "--review", "review:x"]
        release = ["release", "--dry-run"]

        for argv, code_name in ((release, "invalid"), (trust, "service_configuration")):
            with self.subTest(step="no startup record", command=argv[0]):
                code, envelope = self.starlings(argv, project, env)
                self.assertEqual((code, envelope["error"]["code"]), (2, code_name))
                message = envelope["error"]["message"]
                self.assertIn("local service configuration is required", message)
                self.assertIn("starlings-service.json", message)
                self.assertIn("docs/local-service-bootstrap.md", message)
                self.assertIn("starlings signer init", message)
                self.assertNotIn(str(self.root), message)

        state.mkdir(mode=0o700)
        for argv, code_name in ((release, "invalid"), (trust, "service_configuration")):
            with self.subTest(step="empty state directory", command=argv[0]):
                code, envelope = self.starlings(argv, project, env)
                self.assertEqual((code, envelope["error"]["code"]), (2, code_name))
                message = envelope["error"]["message"]
                self.assertIn("has no operator startup record starlings-service.json", message)
                self.assertIn("docs/local-service-bootstrap.md", message)
                self.assertIn("starlings signer init", message)
                self.assertNotIn(str(self.root), message)

        record = state / "starlings-service.json"
        record.write_text(json.dumps({
            "authority": str(authority), "cooperativeRoles": ["coordinator", "policy_role", "staging"],
            "deploymentMode": "cooperative", "modeGeneration": "first-use-v1", "schema": 2,
        }), encoding="utf-8")
        record.chmod(0o600)
        for argv, code_name in ((release, "invalid"), (trust, "service_configuration")):
            with self.subTest(step="no state store", command=argv[0]):
                code, envelope = self.starlings(argv, project, env)
                self.assertEqual((code, envelope["error"]["code"]), (2, code_name))
                message = envelope["error"]["message"]
                self.assertIn("existing private Starlings state is required", message)
                self.assertIn("starlings signer init", message)
                self.assertNotIn(str(self.root), message)

        record.unlink()
        code, _ = self.starlings(["signer", "init"], project, env)
        self.assertEqual(code, 0)
        with self.subTest(step="store but no startup record"):
            code, envelope = self.starlings(trust, project, env)
            self.assertEqual((code, envelope["error"]["code"]), (2, "service_configuration"))
            message = envelope["error"]["message"]
            self.assertIn("starlings-service.json", message)
            self.assertIn("docs/local-service-bootstrap.md", message)

        record.write_text(json.dumps({
            "authority": str(authority), "cooperativeRoles": ["coordinator", "policy_role", "staging"],
            "deploymentMode": "cooperative", "modeGeneration": "first-use-v1", "schema": 2,
        }), encoding="utf-8")
        record.chmod(0o644)
        with self.subTest(step="unsafe record mode"):
            code, envelope = self.starlings(trust, project, env)
            self.assertEqual((code, envelope["error"]["code"]), (2, "service_configuration"))
            message = envelope["error"]["message"]
            self.assertIn("create or fix the operator startup record starlings-service.json", message)
            self.assertIn("mode 0600", message)


if __name__ == "__main__":
    unittest.main()
