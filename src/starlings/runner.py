import base64
import hashlib
import json
import os
from pathlib import Path
import platform
import resource
import secrets
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import time

from . import __version__, audit, gitops, signer, check_adapter
from .batches import Failure, default_owner, invalid
from .contracts import Evidence, Receipt
from .state import private_dir
from .store import LeaseHeld, LeaseLost, request_digest
from . import retries
from .verifier import assess, current_trust, file_digest, safe_file, test_weakening_eligibility, validate_stored_plan

GRACE = 2.0
POLL = 0.05
REAP = 10.0


def group_alive(pgid):
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def signal_group(pgid, number):
    try:
        os.killpg(pgid, number)
    except (ProcessLookupError, PermissionError):
        pass


def reap_group(process, grace, deadline=None):
    pgid = process.pid
    if process.poll() is None or group_alive(pgid):
        signal_group(pgid, signal.SIGTERM)
        stop_deadline = min(time.monotonic() + grace, deadline) if deadline is not None else time.monotonic() + grace
        while time.monotonic() < stop_deadline and (process.poll() is None or group_alive(pgid)):
            time.sleep(0.01)
        if process.poll() is None or group_alive(pgid):
            signal_group(pgid, signal.SIGKILL)
    reap_deadline = min(time.monotonic() + REAP, deadline) if deadline is not None else time.monotonic() + REAP
    try:
        process.wait(timeout=max(0, reap_deadline - time.monotonic()))
    except subprocess.TimeoutExpired:
        return False
    while group_alive(pgid) and time.monotonic() < reap_deadline:
        signal_group(pgid, signal.SIGKILL)
        time.sleep(0.01)
    return not group_alive(pgid)


def supervise_port(argv, cwd, env, timeout, output_limit=1_048_576, grace=GRACE, interrupt=None, cancel_check=None, on_start=None, attempt_deadline=None):
    """Run a cooperative project-port process with bounded output and reaping.

    Pipes are drained with nonblocking selector I/O so an over-producing child
    cannot block on a full pipe. Only the first ``output_limit`` bytes from
    each stream are retained. Cancellation, timeout and output overflow all
    enter the same bounded process-group cleanup path.
    """
    captured = {"stdout": bytearray(), "stderr": bytearray()}
    truncated = {"stdout": False, "stderr": False}
    eof = {"stdout": False, "stderr": False}
    started = time.monotonic()
    deadline = started + max(0, timeout)
    process = selector = None
    timed_out = cancelled = output_limit_reached = reaped = False
    start_error = supervisor_error = None

    def drain_ready(events):
        nonlocal output_limit_reached
        for key, _ in events:
            stream, name = key.fileobj, key.data
            try:
                chunk = os.read(stream.fileno(), 65_536)
            except BlockingIOError:
                continue
            if not chunk:
                selector.unregister(stream)
                stream.close()
                eof[name] = True
                continue
            remaining = output_limit - len(captured[name])
            if remaining > 0:
                captured[name].extend(chunk[:remaining])
            if len(chunk) > remaining:
                truncated[name] = True
                output_limit_reached = True

    try:
        process = subprocess.Popen(
            argv,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
            start_new_session=True,
            close_fds=True,
        )
        if on_start is not None:
            on_start(process)
        selector = selectors.DefaultSelector()
        for stream, name in ((process.stdout, "stdout"), (process.stderr, "stderr")):
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, selectors.EVENT_READ, name)
        while process.poll() is None:
            if (interrupt is not None and interrupt.is_set()) or (cancel_check is not None and cancel_check()):
                cancelled = True
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            drain_ready(selector.select(min(POLL, remaining)))
            if output_limit_reached:
                break
    except KeyboardInterrupt:
        cancelled = True
    except OSError as exc:
        if process is None:
            start_error = str(exc)
        else:
            supervisor_error = str(exc)
    except Exception as exc:
        supervisor_error = str(exc)
    finally:
        if process is not None:
            try:
                reaped = reap_group(process, grace, attempt_deadline)
                # Drain available bytes without waiting for an escaped descendant.
                if selector is not None:
                    drain_deadline = time.monotonic() + 0.25
                    while selector.get_map() and time.monotonic() < drain_deadline:
                        events = selector.select(0.02)
                        if not events:
                            break
                        drain_ready(events)
            except KeyboardInterrupt:
                cancelled = True
            except Exception as exc:
                supervisor_error = str(exc)
            finally:
                try:
                    if selector is not None:
                        selector.close()
                except (Exception, KeyboardInterrupt) as exc:
                    supervisor_error = str(exc)
                for stream in (process.stdout, process.stderr):
                    try:
                        stream.close()
                    except (Exception, KeyboardInterrupt) as exc:
                        supervisor_error = str(exc)
    return {
        "exit_code": None if process is None else process.returncode,
        "stdout": bytes(captured["stdout"]),
        "stderr": bytes(captured["stderr"]),
        "stdout_truncated": truncated["stdout"],
        "stderr_truncated": truncated["stderr"],
        "timed_out": timed_out,
        "cancelled": cancelled,
        "output_limit_reached": output_limit_reached,
        "process_group_reaped": start_error is not None or (reaped and all(eof.values())),
        "start_error": start_error,
        "supervisor_error": supervisor_error,
        "duration_seconds": round(time.monotonic() - started, 3),
    }


def docker_binary():
    return shutil.which("docker")


def docker(*args, timeout=60):
    binary = docker_binary()
    if binary is None:
        raise FileNotFoundError("docker")
    return subprocess.run([binary, *args], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=timeout, check=False,
                          env=gitops.without_secrets())


def guest_status(image):
    if docker_binary() is None:
        return False, "docker CLI was not found on PATH"
    try:
        info = docker("info", "--format", "{{.ServerVersion}}", timeout=30)
        if info.returncode:
            return False, "docker daemon is not reachable: " + (info.stderr.strip() or info.stdout.strip())
        found = docker("image", "inspect", "--format", "{{.Id}}", image)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"docker is not usable: {exc}"
    if found.returncode:
        return False, f"pinned guest image {image} is not present locally; pull it explicitly (runs use --pull never)"
    return True, info.stdout.strip()


def container_gone(name):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            listed = docker("ps", "-a", "-q", "--filter", f"name=^/{name}$")
        except (OSError, subprocess.TimeoutExpired):
            return False
        if listed.returncode == 0 and not listed.stdout.strip():
            return True
        time.sleep(0.05)
    return False


def stop_container(name):
    try:
        docker("kill", name)
    except (OSError, subprocess.TimeoutExpired):
        pass
    return container_gone(name)


def candidate_environment(job, settings=None):
    settings = settings or {}
    env = {"PATH": os.environ.get("PATH", os.defpath), "HOME": str(job), "TMPDIR": str(job)}
    if settings.get("home") == "operator":
        env["HOME"] = os.environ.get("HOME") or str(Path.home())
    for key in ("LANG", "LC_ALL"):
        env[key] = os.environ.get(key, "C")
    for name in settings.get("pass", []):
        # A policy pass list never forwards a bearer secret of the calling command.
        if name in os.environ and name not in gitops.SECRET_ENVIRONMENT:
            env[name] = os.environ[name]
    return env


def expand(argv, values):
    result = []
    for arg in argv:
        for key, value in values.items():
            arg = arg.replace("{" + key + "}", value)
        result.append(arg)
    return result


def create_private(path):
    return os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)


def process_resource_groups(policy, checks, guest=False):
    """Build existing runner resource groups for one or more check IDs.

    A combined port analysis reserves one CPU slot and the union of the
    selected checks' existing exclusive resources.
    """
    groups = [[f"slot:cpu:{index}" for index in range(policy["limits"]["cpu_slots"])]]
    if guest:
        groups.append([f"slot:guest:{index}" for index in range(policy["limits"]["max_guests"])])
    exclusive = sorted({name for check in checks for name in policy.get("exclusive", {}).get(check, [])})
    groups.extend([[f"slot:exclusive:{name}"] for name in exclusive])
    return groups


def acquire_port_process_leases(ctx, policy, checks, timeout, owner=None):
    """Try once for caller-mode CPU and selected-check exclusive resources."""
    owner = owner or "port-" + secrets.token_hex(16)
    seconds = min(86400, timeout + int(GRACE) + 300)
    return ctx.store.acquire_set(process_resource_groups(policy, checks), owner, seconds)


def release_process_leases(ctx, leases):
    """Release known process leases; report lost leases without hiding them."""
    released = True
    for lease in leases:
        try:
            ctx.store.release(lease)
        except LeaseLost:
            released = False
    return released


def bounded_diagnostic(value, limit=4096):
    """Return at most ``limit`` UTF-8 bytes of caller diagnostic text."""
    if not isinstance(value, str):
        value = str(value)
    # Encoding produces valid UTF-8, so only a partial trailing character can be dropped.
    return value.encode("utf-8", "replace")[:limit].decode("utf-8", "ignore")


def disk_usage(root):
    total = 0
    for directory, _, files in os.walk(root):
        for name in files:
            try:
                total += os.lstat(os.path.join(directory, name)).st_size
            except OSError:
                pass
    return total


def peak_rss():
    value = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    return value if sys.platform == "darwin" else value * 1024


def collect(ctx, run_id, check, worktree, required):
    files, missing = {}, []
    for relative in required:
        source = worktree / relative
        current = worktree
        unsafe = False
        for part in relative.split("/"):
            current = current / part
            unsafe = unsafe or current.is_symlink()
        if unsafe or not source.is_file():
            missing.append(relative)
            continue
        parts = relative.split("/")
        directory = private_dir(ctx.root, "artifacts", run_id, check, *parts[:-1])
        target = directory / parts[-1]
        with open(source, "rb") as reader, os.fdopen(create_private(target), "wb") as writer:
            shutil.copyfileobj(reader, writer)
        files[f"artifacts/{run_id}/{check}/{relative}"] = None
    return files, missing


class Run:
    def __init__(self, ctx, plan_row, run_id, owner, timeout, grace, interrupt, run_lease=None, admission=None):
        self.ctx, self.plan_row, self.run_id, self.owner = ctx, plan_row, run_id, owner
        self.record = json.loads(plan_row["record"])
        self.policy = json.loads(plan_row["policy"])
        self.candidate = json.loads(plan_row["candidate"])
        self.limits = self.policy["limits"]
        self.timeout, self.grace, self.interrupt = timeout, grace, interrupt
        self.guest = self.record["environment"] == "guest"
        self.mirror = Path(ctx.store.connection.execute("SELECT mirror FROM batches WHERE name = ?", (plan_row["batch"],)).fetchone()["mirror"])
        self.last_poll = 0.0
        self.cancel_reason = None
        self.port_artifacts = None
        self.port_unreaped = False
        self.retry_policy = self.policy.get("retry")
        self.retry_contract = (
            self.record.get("retry_contract")
            if self.retry_policy is not None else None
        )
        self.run_lease = run_lease
        self.host_admission = admission
        self.active_leases = None
        self.process_lease_lost = False

    def live_lease(self, lease):
        if lease is None or lease.get("expires", 0) <= self.ctx.store.clock():
            return False
        row = self.ctx.store.connection.execute(
            "SELECT owner,token,expires FROM leases WHERE resource=?", (lease["resource"],),
        ).fetchone()
        return row is not None and row["owner"] == lease["owner"] and row["token"] == lease["token"] and row["expires"] > self.ctx.store.clock()

    def retry_fences_live(self):
        if self.retry_policy is None:
            return True
        return self.live_lease(self.run_lease) and not self.process_lease_lost and all(self.live_lease(lease) for lease in (self.active_leases or []))

    def fenced_deadline(self, deadline, leases=()):
        """Cap one subject's monotonic budget at its original live lease fences."""
        now = time.monotonic()
        wall_now = self.ctx.store.clock()
        active = [self.run_lease, *(leases or self.active_leases or [])]
        for lease in active:
            if lease is not None:
                remaining = max(0.0, lease.get("expires", 0) - wall_now)
                deadline = min(deadline, now + remaining)
        return deadline

    def attempt_context(self, subject, ordinal):
        value = {
            "schema": 1, "kind": "starlings-run-attempt-start",
            "run_id": self.run_id, "plan_id": self.record["id"],
            "candidate_id": self.record["candidate_id"],
            "candidate_fingerprint": self.record["candidate_id"].removeprefix("candidate:"),
            "policy_digest": self.record["policy_digest"],
            "subject_id": subject, "ordinal": ordinal,
            "candidate_commit": self.candidate["commit"],
            "candidate_base": self.candidate.get("base") or self.candidate["commit"],
        }
        if subject == "@check-port-run":
            value["check_port_run"] = self.record["check_port_run"]
        return value

    def begin_attempt(self, subject, ordinal):
        if not self.retry_fences_live():
            raise Failure("stale", "attempt-fence", "run or process-slot lease is no longer live")
        context = self.attempt_context(subject, ordinal)
        payload = json.dumps(context, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        previous = self.ctx.store.connection.execute(
            "SELECT ordinal FROM run_attempt_starts WHERE run_id=? AND subject_id=? ORDER BY ordinal",
            (self.run_id, subject),
        ).fetchall()
        if [row["ordinal"] for row in previous] != list(range(1, ordinal)):
            raise Failure("invalid", "attempt-chain", "attempt sequence is incomplete; uncertain attempts are never replayed")
        if ordinal > 1:
            prior = self.ctx.store.connection.execute(
                "SELECT outcome_json FROM run_attempt_outcomes WHERE run_id=? AND subject_id=? AND ordinal=?",
                (self.run_id, subject, ordinal - 1),
            ).fetchone()
            if prior is None:
                raise Failure("invalid", "attempt-chain", "prior attempt has no finalized outcome; it is never replayed")
            outcome = json.loads(prior["outcome_json"])
            if (outcome.get("status") != "infrastructure_failure"
                    or outcome.get("failure_class") not in self.retry_policy.get("classes", [])
                    or outcome.get("cleanup_complete") is not True
                    or not self.retry_fences_live()):
                raise Failure("stale", "attempt-fence", "prior attempt is terminal, unreaped or outside its live run/slot lease")
        with self.ctx.store.transaction() as tx:
            tx.execute(
                "INSERT INTO run_attempt_starts(run_id,subject_id,ordinal,context_json,context_sha256,started) VALUES (?,?,?,?,?,?)",
                (self.run_id, subject, ordinal, payload, hashlib.sha256(payload.encode("ascii")).hexdigest(), self.ctx.store.clock()),
            )
        return context

    def finish_attempt(self, subject, ordinal, start, outcome):
        record = {
            "schema": 1, "kind": "starlings-run-attempt-outcome",
            "run_id": self.run_id, "subject_id": subject, "ordinal": ordinal,
            **outcome,
        }
        payload = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        with self.ctx.store.transaction() as tx:
            tx.execute(
                "INSERT INTO run_attempt_outcomes(run_id,subject_id,ordinal,outcome_json,outcome_sha256,finished) VALUES (?,?,?,?,?,?)",
                (self.run_id, subject, ordinal, payload, hashlib.sha256(payload.encode("ascii")).hexdigest(), self.ctx.store.clock()),
            )
        return record

    def finalize_attempt_chain(self, subject):
        rows = self.ctx.store.connection.execute(
            "SELECT s.*,o.outcome_json,o.outcome_sha256 FROM run_attempt_starts s LEFT JOIN run_attempt_outcomes o USING(run_id,subject_id,ordinal) WHERE s.run_id=? AND s.subject_id=? ORDER BY s.ordinal",
            (self.run_id, subject),
        ).fetchall()
        if not rows or any(row["outcome_json"] is None for row in rows):
            raise Failure("failed", "attempt-chain", "attempt chain is incomplete; no result can be signed")
        attempts = []
        previous = "0" * 64
        for row in rows:
            start_sha = row["context_sha256"]
            expected_start = hashlib.sha256(row["context_json"].encode("ascii")).hexdigest()
            if start_sha != expected_start or hashlib.sha256(row["outcome_json"].encode("ascii")).hexdigest() != row["outcome_sha256"]:
                raise Failure("invalid", "attempt-chain", "durable attempt record digest mismatch")
            link = hashlib.sha256((previous + start_sha + row["outcome_sha256"]).encode("ascii")).hexdigest()
            attempts.append({"ordinal": row["ordinal"], "start": json.loads(row["context_json"]), "start_sha256": start_sha,
                             "outcome": json.loads(row["outcome_json"]), "outcome_sha256": row["outcome_sha256"], "chain_sha256": link})
            previous = link
        path_key = hashlib.sha256(subject.encode("utf-8")).hexdigest()[:24]
        relative = f"logs/{self.run_id}/retry-attempts/{path_key}.json"
        destination = private_dir(self.ctx.root, "logs", self.run_id, "retry-attempts") / f"{path_key}.json"
        payload = {"schema": 1, "kind": "starlings-retry-attempt-chain", "registry_sha256": retries.contract_digest(),
                   "subject_id": subject, "attempts": attempts, "chain_sha256": previous}
        with os.fdopen(create_private(destination), "w", encoding="ascii") as stream:
            stream.write(json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n")
        return relative

    def cancelled(self):
        if self.cancel_reason:
            return True
        if self.interrupt is not None and self.interrupt.is_set():
            self.cancel_reason = "interrupted"
            return True
        now = time.monotonic()
        if now - self.last_poll >= POLL:
            self.last_poll = now
            row = self.ctx.store.connection.execute("SELECT cancel_requested FROM runs WHERE id = ?", (self.run_id,)).fetchone()
            if row["cancel_requested"]:
                self.cancel_reason = "cancelled"
        return bool(self.cancel_reason)

    def groups(self, check):
        return process_resource_groups(self.policy, [check], self.guest)

    def admit(self, check, deadline=None):
        seconds = min(86400, self.timeout + int(self.grace) + 300)
        waited = False
        while True:
            if deadline is not None and time.monotonic() >= deadline:
                self.cancel_reason = "timeout"
                return None, waited
            leases = self.ctx.store.acquire_set(self.groups(check), self.run_id, seconds)
            if leases is not None:
                self.ctx.hook("admitted", {"run": self.run_id, "check": check, "resources": [lease["resource"] for lease in leases]})
                return leases, waited
            if not waited:
                waited = True
                self.ctx.hook("admission-wait", {"run": self.run_id, "check": check})
            if self.cancelled():
                return None, waited
            time.sleep(POLL)

    def release(self, leases):
        return release_process_leases(self.ctx, leases)

    def bind_port_artifacts(self, manifest):
        """Add authority-created accepted port bytes to the next Evidence ID."""
        if self.port_artifacts is None:
            return manifest
        for relative in self.port_artifacts:
            path = safe_file(self.ctx.root, relative)
            if path is None:
                raise Failure("failed", "check-port-evidence", "accepted check-port evidence disappeared or became a symlink before receipt issue")
            manifest[relative] = file_digest(path)
        self.port_artifacts = None
        return manifest

    def execute_port(self):
        retry = self.retry_policy
        if retry is None:
            return self.execute_port_attempt()
        max_attempts = retry["max_attempts"] if retry else 1
        deadline = self.fenced_deadline(time.monotonic() + self.timeout)
        self.port_retry_deadline = deadline
        final = None
        for ordinal in range(1, max_attempts + 1):
            deadline = min(deadline, self.port_retry_deadline)
            if ordinal > 1 and (time.monotonic() >= deadline or not self.retry_fences_live()):
                break
            start = self.begin_attempt("@check-port-run", ordinal)
            final = self.execute_port_attempt(ordinal, deadline)
            failure_class = final.get("failure_class")
            retry_classes = final.get("failure_classes") or ([failure_class] if failure_class else [])
            diagnostics = bounded_diagnostic(final.get("diagnostics", ""))
            self.finish_attempt("@check-port-run", ordinal, start, {
                "status": final["status"], "failure_class": failure_class,
                "failure_classes": retry_classes,
                "origin": "project_claim" if failure_class == "dependency_unavailable" else "caller_observed" if failure_class else None,
                "exit_code": final.get("exit_code"), "response_sha256": final.get("response_sha256"),
                "diagnostics": diagnostics,
                "diagnostics_sha256": hashlib.sha256(diagnostics.encode("utf-8", "replace")).hexdigest(),
                "cleanup_complete": final.get("cleanup_complete") is True,
            })
            retryable = bool(retry) and final["status"] == "infrastructure_failure" and bool(retry_classes) and set(retry_classes) <= set(retry["classes"])
            if not retryable or ordinal == max_attempts:
                break
            if self.cancelled():
                break
        chain = self.finalize_attempt_chain("@check-port-run")
        self.port_artifacts = self.port_artifacts or {}
        self.port_artifacts[chain] = None
        final["attempt_chain"] = chain
        return final

    def execute_port_attempt(self, ordinal=None, attempt_deadline=None):
        """Execute and validate the exact stored head-plan check-port run."""
        context = self.record["check_port_run"]
        head_plan = context["head_plan"]
        args = [
            "run", "--base", context["base"], "--head", context["head"],
            "--candidate-id", context["candidate_id"],
            "--candidate-fingerprint", context["candidate_fingerprint"],
            "--binding-fingerprint", context["binding_fingerprint"],
            "--plan-fingerprint", head_plan["plan_fingerprint"],
        ]
        worktree = private_dir(self.ctx.root, "worktrees", "runs", self.run_id) / ("port-" + secrets.token_hex(8))
        job = Path(tempfile.mkdtemp(prefix="starlings-port-job-"))
        log_dir = private_dir(self.ctx.root, "logs", self.run_id)
        stem = "check-port" if ordinal is None else f"retry-attempts/check-port-{ordinal:04d}"
        if ordinal is not None:
            (log_dir / "retry-attempts").mkdir(mode=0o700, exist_ok=True)
        stdout_path, stderr_path = log_dir / f"{stem}.stdout", log_dir / f"{stem}.stderr"
        metadata_path = log_dir / "check-port.accepted.json"
        name = f"starlings-{self.run_id.removeprefix('run-')}-check-port"
        leases = None
        process = None
        reaped = True
        worktree_added = False
        process_key = "@check-port-run"
        try:
            try:
                gitops.git(self.mirror, "worktree", "add", "--quiet", "--detach", str(worktree), context["head"])
                worktree_added = True
            except (OSError, gitops.GitError) as exc:
                return {"status": "infrastructure_failure", "failure_class": "runner_start_error", "reason": f"could not prepare the exact check-port head checkout: {exc}", "diagnostics": str(exc), "cleanup_complete": True}
            groups = process_resource_groups(self.policy, self.record["checks"], self.guest)
            seconds = min(86400, self.timeout + int(self.grace) + 300)
            waited = False
            while leases is None:
                if attempt_deadline is not None and time.monotonic() >= attempt_deadline:
                    return {"status": "infrastructure_failure", "reason": "check-port retry budget expired during admission", "diagnostics": "", "cleanup_complete": True}
                leases = self.ctx.store.acquire_set(groups, self.run_id, seconds)
                if leases is not None:
                    self.process_lease_lost = False
                    self.active_leases = leases
                    if attempt_deadline is not None:
                        self.port_retry_deadline = min(self.port_retry_deadline, self.fenced_deadline(attempt_deadline, leases))
                        attempt_deadline = self.port_retry_deadline
                    self.ctx.hook("admitted", {"run": self.run_id, "check": process_key, "resources": [lease["resource"] for lease in leases]})
                    break
                if not waited:
                    waited = True
                    self.ctx.hook("admission-wait", {"run": self.run_id, "check": process_key})
                if self.cancelled():
                    return {"status": "cancelled", "reason": self.cancel_reason, "cleanup_complete": True}
                time.sleep(POLL)
            argv = [*self.policy["port"]["argv"], *args]
            if self.guest:
                if "," in str(worktree):
                    return {"status": "guest-unavailable", "reason": "check-port checkout path cannot be bind-mounted", "cleanup_complete": True}
                memory = max(6, self.limits["memory_mib"] // max(1, self.limits["max_guests"]))
                argv = [
                    docker_binary() or "docker", "run", "--rm", "--pull", "never",
                    "--network", "none", "--cpus", "1", "--memory", f"{memory}m",
                    "--mount", f"type=bind,source={worktree},target=/work", "-w", "/work",
                    "--name", name, self.policy["guest"]["image"], *argv,
                ]
                env = {key: value for key, value in os.environ.items() if not key.startswith(("GIT_", "STARLINGS_"))}
            else:
                env = candidate_environment(job, self.policy.get("environment") or {})
            def started(child):
                self.record_process(process_key, child, job, worktree)
                self.ctx.hook("process-started", {"run": self.run_id, "check": process_key, "pid": child.pid, "worktree": str(worktree)})
            remaining = self.timeout if attempt_deadline is None else max(0, attempt_deadline - time.monotonic())
            cleanup_reserve = 0 if attempt_deadline is None else min(self.grace + REAP, remaining * 0.25)
            process_timeout = max(0, remaining - cleanup_reserve)
            if process_timeout <= 0:
                return {"status": "infrastructure_failure", "reason": "check-port retry budget expired before process start", "diagnostics": "", "cleanup_complete": True}
            process = supervise_port(
                argv, worktree, env, process_timeout, output_limit=check_adapter.MAX_BYTES,
                grace=self.grace, interrupt=self.interrupt, cancel_check=self.cancelled,
                on_start=started, attempt_deadline=attempt_deadline,
            )
            reaped = process["process_group_reaped"]
            if self.guest:
                if process["timed_out"] or process["cancelled"] or process["exit_code"] is None:
                    removed = stop_container(name)
                else:
                    removed = container_gone(name)
                reaped = reaped and removed
            if not reaped:
                self.port_unreaped = True
                return {"status": "unreaped", "reason": "check-port process group cleanup could not be confirmed", "diagnostics": process["stderr"].decode("utf-8", "replace"), "cleanup_complete": False}
            with self.ctx.store.transaction() as c:
                c.execute("DELETE FROM run_processes WHERE run_id = ? AND check_id = ?", (self.run_id, process_key))
            if process["cancelled"]:
                self.cancelled()
                return {"status": "cancelled", "reason": self.cancel_reason or "cancelled", "cleanup_complete": True}
            for path, content in ((stdout_path, process["stdout"]), (stderr_path, process["stderr"])):
                with os.fdopen(create_private(path), "wb") as stream:
                    stream.write(content)
            if self.retry_policy:
                self.port_artifacts = self.port_artifacts or {}
                self.port_artifacts[f"logs/{self.run_id}/{stem}.stdout"] = None
                self.port_artifacts[f"logs/{self.run_id}/{stem}.stderr"] = None
            if process["timed_out"]:
                return {"status": "infrastructure_failure", "reason": "check-port run timed out", "response_sha256": hashlib.sha256(process["stdout"]).hexdigest(), "diagnostics": process["stderr"].decode("utf-8", "replace"), "cleanup_complete": True}
            if process["start_error"] is not None:
                return {"status": "infrastructure_failure", "failure_class": "runner_start_error", "reason": process["start_error"], "response_sha256": hashlib.sha256(process["stdout"]).hexdigest(), "diagnostics": process["stderr"].decode("utf-8", "replace"), "cleanup_complete": True}
            if process["supervisor_error"] is not None or process["exit_code"] is None:
                return {"status": "infrastructure_failure", "failure_class": "runner_supervision_error", "reason": process["supervisor_error"] or "check-port process did not exit", "response_sha256": hashlib.sha256(process["stdout"]).hexdigest(), "diagnostics": process["stderr"].decode("utf-8", "replace"), "cleanup_complete": True}
            if process["output_limit_reached"]:
                return {"status": "protocol_error", "reason": "check-port stdout or stderr exceeded the 1 MiB stream bound", "response_sha256": hashlib.sha256(process["stdout"]).hexdigest(), "cleanup_complete": True}
            if process["exit_code"] == 3:
                return {"status": "protocol_error", "reason": "check-port run exited with protocol-error status 3", "response_sha256": hashlib.sha256(process["stdout"]).hexdigest(), "cleanup_complete": True}
            try:
                evidence = check_adapter.parse_response(process["stdout"])
                check_adapter.validate_run_exit(process["exit_code"], evidence, head_plan, context["count_ids"])
            except check_adapter.ContractError as exc:
                return {"status": "protocol_error", "reason": f"check-port run response was rejected: {exc}", "diagnostics": process["stderr"].decode("utf-8", "replace"), "cleanup_complete": True}
            retry_classes = retries.run_extension(evidence, self.retry_policy, head_plan, context["count_ids"]) if self.retry_policy else {}
            response_sha = hashlib.sha256(process["stdout"]).hexdigest()
            should_retry = bool(self.retry_policy) and evidence["status"] == "infrastructure_failure" and bool(retry_classes) and set(retry_classes.values()) <= set(self.retry_policy["classes"]) and ordinal < self.retry_policy["max_attempts"]
            if should_retry:
                return {"status": evidence["status"], "reason": evidence.get("reason"), "response_sha256": response_sha,
                        "failure_class": next(iter(retry_classes.values()), None), "failure_classes": list(retry_classes.values()),
                        "diagnostics": process["stderr"].decode("utf-8", "replace"), "exit_code": process["exit_code"], "checks": len(evidence["checks"]), "cleanup_complete": True}
            if self.retry_policy:
                for path, content in ((log_dir / "check-port.stdout", process["stdout"]), (log_dir / "check-port.stderr", process["stderr"])):
                    with os.fdopen(create_private(path), "wb") as stream:
                        stream.write(content)
                self.port_artifacts = self.port_artifacts or {}
                self.port_artifacts[f"logs/{self.run_id}/{stem}.stdout"] = None
                self.port_artifacts[f"logs/{self.run_id}/{stem}.stderr"] = None
            metadata = {
                "schema": 2 if self.retry_policy else 1,
                "kind": "starlings-check-port-accepted-run",
                "exit_code": process["exit_code"],
                "stdout_sha256": response_sha,
            }
            if self.retry_policy:
                metadata["failure_classes"] = retry_classes
            with os.fdopen(create_private(metadata_path), "w", encoding="ascii") as stream:
                stream.write(json.dumps(metadata, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n")
            self.port_artifacts = {
                f"logs/{self.run_id}/check-port.stdout": None,
                f"logs/{self.run_id}/check-port.accepted.json": None,
            } | (self.port_artifacts or {})
            return {"status": evidence["status"], "reason": evidence.get("reason"), "stdout_sha256": response_sha,
                    "response_sha256": response_sha, "failure_class": next(iter(retry_classes.values()), None), "failure_classes": list(retry_classes.values()),
                    "diagnostics": process["stderr"].decode("utf-8", "replace"), "exit_code": process["exit_code"], "checks": len(evidence["checks"]), "cleanup_complete": True}
        finally:
            if process is not None and reaped:
                with self.ctx.store.transaction() as c:
                    c.execute("DELETE FROM run_processes WHERE run_id = ? AND check_id = ?", (self.run_id, process_key))
            if leases is not None and reaped:
                if not self.release(leases):
                    self.process_lease_lost = True
            if leases is not None:
                self.active_leases = None
            if worktree_added and reaped:
                try:
                    gitops.git(self.mirror, "worktree", "remove", "--force", str(worktree), ok=(0, 128))
                except (OSError, gitops.GitError):
                    pass
                shutil.rmtree(worktree, ignore_errors=True)
            if reaped:
                shutil.rmtree(job, ignore_errors=True)

    def values(self):
        return {"base": self.candidate.get("base") or self.candidate["commit"], "head": self.candidate["commit"]}

    def context(self, check):
        c = self.ctx.store.connection
        plan_id = self.record["id"]
        rows = c.execute("SELECT * FROM approvals WHERE plan_id = ? AND revoked_at IS NULL AND expires_at > ? ORDER BY id", (plan_id, self.ctx.store.clock())).fetchall()
        approvals = [{"id": row["id"], "by": row["by_identity"], "review": row["review"], "granted_at": row["granted_at"], "expires_at": row["expires_at"]} for row in rows]
        candidate = {key: self.candidate.get(key) for key in ("id", "commit", "tree", "parents", "target")}
        return {"schema": 1, "kind": "check-context", "plan_id": plan_id, "run_id": self.run_id, "check": check, "gate": self.record["gate"], "batch": self.plan_row["batch"], **self.values(), "candidate": candidate, "approvals": approvals}

    def execute(self, check, position, attempt=None, finalize=True, attempt_deadline=None):
        template = list(self.policy["checks"][check])
        worktree = private_dir(self.ctx.root, "worktrees", "runs", self.run_id) / (check if attempt is None else f"{check}-attempt-{attempt:04d}")
        gitops.git(self.mirror, "worktree", "add", "--quiet", "--detach", str(worktree), self.candidate["commit"])
        job = Path(tempfile.mkdtemp(prefix="starlings-job-"))
        logs = private_dir(self.ctx.root, "logs", self.run_id)
        if attempt is None:
            out_path, err_path = logs / f"{check}.out", logs / f"{check}.err"
        else:
            attempt_logs = private_dir(self.ctx.root, "logs", self.run_id, "retry-attempts")
            out_path, err_path = attempt_logs / f"{check}-{attempt:04d}.out", attempt_logs / f"{check}-{attempt:04d}.err"
        values = self.values()
        context_path = None
        if any("{context}" in arg for arg in template):
            context_path = logs / (f"{check}.context.json" if attempt is None else f"retry-attempts/{check}-{attempt:04d}.context.json")
            content = json.dumps(self.context(check), sort_keys=True, indent=2) + "\n"
            for target in (context_path, *(() if self.guest else (job / "starlings-context.json",))):
                with os.fdopen(create_private(target), "w", encoding="utf-8") as stream:
                    stream.write(content)
            values["context"] = "/starlings/context.json" if self.guest else str(job / "starlings-context.json")
        argv = expand(template, values)
        name = f"starlings-{self.run_id.removeprefix('run-')}-{check}"
        metrics = {"environment": self.record["environment"], "timeout_seconds": self.timeout, "memory_mib_budget": self.limits["memory_mib"], "disk_mib_budget": self.limits["disk_mib"], "memory_enforced": False, "disk_enforced": False}
        if self.guest:
            if "," in str(worktree):
                raise Failure("failed", "guest-unavailable", f"checkout path {worktree} cannot be bind-mounted")
            memory = max(6, self.limits["memory_mib"] // max(1, self.limits["max_guests"]))
            mounts = ["--mount", f"type=bind,source={worktree},target=/work"]
            if context_path is not None:
                mounts += ["--mount", f"type=bind,source={context_path},target=/starlings/context.json,readonly"]
            argv = [docker_binary() or "docker", "run", "--rm", "--pull", "never", "--network", "none", "--cpus", "1", "--memory", f"{memory}m", *mounts, "-w", "/work", "--name", name, self.policy["guest"]["image"], *argv]
            metrics.update({"container": name, "guest_memory_mib": memory, "memory_enforced": True})
            env = dict(os.environ)
            for key in [key for key in env if key.startswith(("GIT_", "STARLINGS_"))]:
                env.pop(key)
        else:
            settings = self.policy.get("environment") or {}
            env = candidate_environment(job, settings)
            metrics.update({"home": settings.get("home", "isolated"), "env_passed": [name for name in settings.get("pass", []) if name in env], "env_missing": [name for name in settings.get("pass", []) if name not in env]})
        status, code, reaped = "passed", 0, True
        failure_class = None
        started = time.monotonic()
        cleanup_reserve = 0 if attempt_deadline is None else min(self.grace + REAP, max(0, attempt_deadline - started) * 0.25)
        exec_deadline = attempt_deadline - cleanup_reserve if attempt_deadline is not None else started + self.timeout
        if attempt_deadline is not None and exec_deadline <= started:
            shutil.rmtree(job, ignore_errors=True)
            gitops.git(self.mirror, "worktree", "remove", "--force", str(worktree), ok=(0, 128))
            return {"check": check, "status": "infrastructure_failure", "exit_code": -1,
                    "files": {}, "metrics": {"timeout_seconds": self.timeout}, "failure_class": None}, True
        with os.fdopen(create_private(out_path), "wb") as out, os.fdopen(create_private(err_path), "wb") as err:
            try:
                process = subprocess.Popen(argv, cwd=worktree, env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=err, start_new_session=True, close_fds=True)
            except OSError as exc:
                err.write(f"starlings: could not start {argv[0]!r}: {exc}\n".encode("utf-8"))
                process = None
                status, code = "runner_start_error", 127
                failure_class = "runner_start_error"
            if process is not None:
                self.record_process(check, process, job, worktree)
                self.ctx.hook("process-started", {"run": self.run_id, "check": check, "pid": process.pid, "worktree": str(worktree)})
                stop, supervision_error = None, None
                try:
                    while True:
                        try:
                            code = process.wait(timeout=POLL)
                            break
                        except subprocess.TimeoutExpired:
                            pass
                        if time.monotonic() >= exec_deadline:
                            stop = "timeout"
                        elif self.cancelled():
                            stop = self.cancel_reason
                        if stop:
                            break
                except OSError as exc:
                    supervision_error = str(exc)
                if self.guest and (stop or process.poll() is None):
                    metrics["container_removed"] = stop_container(name)
                reaped = reap_group(process, self.grace, attempt_deadline)
                if self.guest:
                    metrics.setdefault("container_removed", container_gone(name))
                    reaped = reaped and metrics["container_removed"]
                code = process.returncode if process.returncode is not None else -9
                if not reaped:
                    status = "unreaped"
                elif supervision_error is not None:
                    status, failure_class = "runner_supervision_error", "runner_supervision_error"
                    err.write(f"starlings: process supervision failed: {supervision_error}\n".encode("utf-8", "replace"))
                elif stop == "timeout":
                    status = "timeout"
                elif stop:
                    status = "cancelled"
                elif code != 0:
                    status = "failed"
                if self.guest and code == 125 and status == "failed":
                    err.flush()
                    if "bind source path does not exist" in err_path.read_text(errors="replace"):
                        status = "guest-unavailable"
        if not reaped:
            status = "unreaped"
        metrics.update({"duration_seconds": round(time.monotonic() - started, 3), "peak_child_rss_bytes_high_water": peak_rss(), "checkout_disk_bytes": disk_usage(worktree), "process_group_reaped": reaped})
        files = {
            str(out_path.relative_to(self.ctx.root)): None,
            str(err_path.relative_to(self.ctx.root)): None,
        }
        if context_path is not None:
            files[str(context_path.relative_to(self.ctx.root))] = None
        missing = []
        if status not in ("cancelled", "guest-unavailable"):
            artifact_check = check if attempt is None else f"{check}-attempt-{attempt:04d}"
            artifacts, missing = collect(self.ctx, self.run_id, artifact_check, worktree, self.policy.get("artifacts", {}).get(check, []))
            files.update(artifacts)
            if missing and status == "passed":
                status = "missing-artifact"
        manifest = {path: file_digest(self.ctx.root / path) for path in sorted(files)}
        manifest = self.bind_port_artifacts(manifest)
        evidence = Evidence(self.record["id"], check, max(-255, min(255, code)), request_digest(manifest))
        metrics["missing_artifacts"] = missing
        removal = gitops.git(self.mirror, "worktree", "remove", "--force", str(worktree), ok=(0, 128))
        metrics["worktree_removed"] = removal.returncode == 0
        shutil.rmtree(job, ignore_errors=True)
        metrics["failure_class"] = failure_class
        if finalize:
            self.record_evidence(check, position, evidence, status, manifest, metrics, reaped)
        return {"check": check, "status": status, "exit_code": evidence.exit_code, "evidence_id": evidence.id, "files": manifest, "metrics": metrics, "failure_class": failure_class}, reaped

    def execute_with_retries(self, check, position, deadline=None):
        retry = self.retry_policy
        if retry is None:
            return self.execute(check, position)
        max_attempts = retry["max_attempts"] if retry else 1
        deadline = self.fenced_deadline(deadline or time.monotonic() + self.timeout)
        all_files = {}
        final = None
        reaped = True
        for ordinal in range(1, max_attempts + 1):
            if ordinal > 1 and (time.monotonic() >= deadline or not self.retry_fences_live()):
                break
            start = self.begin_attempt(check, ordinal)
            deadline = self.fenced_deadline(deadline)
            final, reaped = self.execute(check, position, ordinal, finalize=False, attempt_deadline=deadline)
            files = final.get("files", {})
            all_files.update(files)
            failure_class = final.get("failure_class")
            stdout_path = f"logs/{self.run_id}/retry-attempts/{check}-{ordinal:04d}.out"
            stderr_path = f"logs/{self.run_id}/retry-attempts/{check}-{ordinal:04d}.err"
            diagnostics = ""
            diagnostic_file = safe_file(self.ctx.root, stderr_path)
            if diagnostic_file is not None:
                with diagnostic_file.open("rb") as stream:
                    diagnostics = bounded_diagnostic(stream.read(4096).decode("utf-8", "replace"))
            self.finish_attempt(check, ordinal, start, {
                "status": "infrastructure_failure" if failure_class else final["status"], "failure_class": failure_class,
                "origin": "caller_observed" if failure_class else None,
                "exit_code": final.get("exit_code"),
                "response_sha256": files.get(stdout_path),
                "diagnostics": diagnostics,
                "diagnostics_sha256": hashlib.sha256(diagnostics.encode("utf-8")).hexdigest(),
                "cleanup_complete": reaped,
            })
            if final.get("failure_class") not in retry["classes"] or not reaped or ordinal == max_attempts:
                break
            if self.cancelled():
                break
        chain = self.finalize_attempt_chain(check)
        all_files[chain] = file_digest(self.ctx.root / chain)
        manifest = all_files
        evidence = Evidence(self.record["id"], check, final["exit_code"], request_digest(manifest))
        final.update({"files": manifest, "evidence_id": evidence.id})
        self.record_evidence(check, position, evidence, final["status"], manifest, final.get("metrics", {}), reaped)
        return final, reaped

    def collect_hosted(self, check, artifacts):
        files = {}
        for relative, encoded in sorted(artifacts.items()):
            parts = relative.split("/")
            if relative.startswith("/") or ".." in parts or not all(parts):
                continue
            directory = private_dir(self.ctx.root, "artifacts", self.run_id, check, *parts[:-1])
            target = directory / parts[-1]
            with os.fdopen(create_private(target), "wb") as writer:
                writer.write(base64.b64decode(encoded))
            files[f"artifacts/{self.run_id}/{check}/{relative}"] = None
        return files

    def execute_hosted(self, check, position, binding, event):
        if self.host_admission is None:
            raise Failure("blocked", "unrouted", "hosted execution is missing its validated runner admission context")
        config = self.policy["github"]
        required = list(self.policy.get("artifacts", {}).get(check, []))
        attempt_start = self.begin_attempt(check, 1) if self.retry_policy is not None else None
        submission = binding.submit_job(
            self.candidate["repository"], check, config["workflow"], config["reusable_workflow"],
            self.candidate["commit"], event,
            {"argv": expand(self.policy["checks"][check], self.values()), "artifacts": required,
             "timeout": self.timeout, "objects": str(self.mirror), "run_id": self.run_id,
             "plan_id": self.plan_row["id"], "candidate_id": self.candidate["id"]},
            admission=self.host_admission,
        )
        metrics = {"environment": "native", "executor": "github", "timeout_seconds": self.timeout, "hosted": True, "host": submission}
        self.ctx.hook("host-submitted", {"run": self.run_id, "check": check, "host_run": submission["run_id"], "attempt": submission["attempt"]})
        deadline, completion = time.monotonic() + self.timeout, None
        while time.monotonic() < deadline and not self.cancelled():
            completion = binding.completion(submission)
            if completion is not None:
                break
            time.sleep(POLL)
        if completion is None:
            if not self.cancelled():
                metrics["pending_for_seconds"] = round(self.timeout, 3)
                return {"check": check, "status": "host-pending", "submission": submission, "metrics": metrics}, True
            data, code, status = {}, -15, "cancelled"
        else:
            data = completion.get("result") or {}
            code = int(data.get("exit_code") or 0)
            if completion.get("head_sha") != submission["head_sha"]:
                status, code = "stale", -1
            else:
                status = {"success": "passed", "failure": "failed", "timed_out": "timeout"}.get(data.get("conclusion"), "failed")
        logs = private_dir(self.ctx.root, "logs", self.run_id)
        out_path, err_path = logs / f"{check}.out", logs / f"{check}.err"
        with os.fdopen(create_private(out_path), "w", encoding="utf-8") as out:
            out.write(data.get("stdout") or "")
        with os.fdopen(create_private(err_path), "w", encoding="utf-8") as err:
            err.write(data.get("stderr") or "")
        files = {f"logs/{self.run_id}/{check}.out": None, f"logs/{self.run_id}/{check}.err": None}
        missing = []
        if status != "cancelled":
            files.update(self.collect_hosted(check, data.get("artifacts") or {}))
            missing = sorted(set(required) - {path.removeprefix(f"artifacts/{self.run_id}/{check}/") for path in files if path.startswith("artifacts/")})
            if missing and status == "passed":
                status = "missing-artifact"
        manifest = {path: file_digest(self.ctx.root / path) for path in sorted(files)}
        manifest = self.bind_port_artifacts(manifest)
        host_event = {key: completion[key] for key in ("seq", "run_id", "attempt", "head_sha", "conclusion") if completion and key in completion}
        evidence_exit_code = max(-255, min(255, code))
        if attempt_start is not None and completion is not None:
            stdout = (data.get("stdout") or "").encode("utf-8", "replace")
            diagnostics = bounded_diagnostic(data.get("stderr") or "")
            self.finish_attempt(check, 1, attempt_start, {
                "status": status, "failure_class": None, "origin": None,
                "execution_kind": "hosted", "remote_terminal": True,
                "exit_code": evidence_exit_code,
                "response_sha256": hashlib.sha256(stdout).hexdigest(),
                "diagnostics": diagnostics,
                "diagnostics_sha256": hashlib.sha256(diagnostics.encode("utf-8")).hexdigest(),
                "cleanup_complete": None,
                "host_binding": submission, "host_event": host_event,
            })
            chain_path = self.finalize_attempt_chain(check)
            files[chain_path] = None
            manifest = {path: file_digest(self.ctx.root / path) for path in sorted(files)}
        evidence = Evidence(self.record["id"], check, evidence_exit_code, request_digest(manifest))
        metrics.update({"duration_seconds": data.get("duration_seconds"), "conclusion": data.get("conclusion"), "missing_artifacts": missing, "host_event": host_event})
        self.record_evidence(check, position, evidence, status, manifest, metrics, True)
        return {"check": check, "status": status, "exit_code": evidence.exit_code, "evidence_id": evidence.id, "files": manifest, "metrics": metrics}, True

    def record_process(self, check, process, job, worktree):
        with self.ctx.store.transaction() as c:
            c.execute("INSERT OR REPLACE INTO run_processes(run_id, check_id, pgid, job, worktree) VALUES (?, ?, ?, ?, ?)", (self.run_id, check, process.pid, str(job), str(worktree)))

    def record_evidence(self, check, position, evidence, status, manifest, metrics, reaped):
        with self.ctx.store.transaction() as c:
            active = audit.current()
            if active is not None:
                _, audit_context = active
                audit.append(self.ctx.store, audit_context, "check-evidence", connection=c,
                             resourceRefs=[f"run:{self.run_id}/check:{check}"],
                             evidenceId=evidence.id, outcome=status)
            if reaped:
                c.execute("DELETE FROM run_processes WHERE run_id = ? AND check_id = ?", (self.run_id, check))
            c.execute("INSERT INTO evidence(run_id, check_id, position, evidence_id, status, exit_code, record, files, metrics) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", (self.run_id, check, position, evidence.id, status, evidence.exit_code, json.dumps(evidence.to_dict(), sort_keys=True), json.dumps(manifest, sort_keys=True), json.dumps(metrics, sort_keys=True)))


def toolchain(image):
    return {"python": platform.python_version(), "git": gitops.version(), "platform": f"{platform.system()}-{platform.machine()}", "guest_image": image}


def finish(ctx, run_id, state, reason=None, receipt_id=None):
    with ctx.store.transaction() as c:
        c.execute("UPDATE runs SET state = ?, reason = ?, receipt_id = ?, finished = ? WHERE id = ?", (state, reason, receipt_id, ctx.store.clock(), run_id))


def run(ctx, plan_id, force_fresh=False, timeout=None, owner=None, interrupt=None, grace=GRACE):
    owner = owner or default_owner()
    c = ctx.store.connection
    plan_row = c.execute("SELECT * FROM plans WHERE id = ?", (plan_id,)).fetchone()
    if plan_row is None:
        raise invalid(f"unknown plan {plan_id!r}")
    record, policy = json.loads(plan_row["record"]), json.loads(plan_row["policy"])
    if record.get("kind") == "approval-plan":
        raise Failure("blocked", "no-ci-plan", "this plan authorizes through recorded approvals only and has no CI checks or quality receipt")
    try:
        plan_model, candidate_record, policy, context_valid = validate_stored_plan(plan_row, c)
    except (KeyError, TypeError, ValueError) as exc:
        raise Failure("invalid", "invalid", f"stored plan record is invalid: {exc}") from exc
    if policy.get("port") is not None and plan_model.schema not in (3, 5):
        raise Failure("stale", "stale-plan", f"plan {plan_id} predates bound check-port run evidence; replan before running")
    if policy.get("port") is not None and not context_valid:
        raise Failure("invalid", "invalid", "stored check-port run context is not bound to the trusted candidate and policy")
    limit = policy["limits"]["timeout_seconds"]
    if timeout is not None and (type(timeout) is not int or not 1 <= timeout <= limit):
        raise invalid(f"--timeout may only lower the trusted limit: expected 1..{limit}")
    timeout = timeout or limit
    trusted = current_trust(c, plan_row["authority"])
    if trusted is None or trusted["digest"] != record["policy_digest"]:
        raise Failure("stale", "stale-plan", f"plan {plan_id} was made under policy {record['policy_digest']}, which is no longer the trusted policy; plan again")
    if policy.get("port") is not None and record.get("executor") == "github":
        raise Failure(
            "blocked", "unsupported",
            "the configured check-port run has no hosted-executor transport in version 1; hosted policy checks remain required and will not be substituted with local execution",
            {"plan_id": plan_id, "executor": "github", "check_port_run": "unsupported"},
        )
    weakening_ok, weakening = test_weakening_eligibility(ctx, plan_row)
    if not weakening_ok:
        if weakening["status"] == "incomplete":
            message = "the configured check-port comparison is incomplete; visible decreases cannot authorize a passing run"
        elif weakening["status"] == "unattributed":
            message = "canonical author attribution is unavailable for the detected test decrease; no weakening approval can authorize it"
        else:
            message = "the exact detected test decrease needs one live independent test-weakening approval before checks can run"
        raise Failure("blocked", "test-weakening-approval", message, {"plan_id": plan_id, "test_weakening": weakening})
    if not signer.present(ctx.root):
        raise Failure("blocked", "no-signer", "no verifier signer in the state directory; run starlings signer init before running")
    try:
        port_count = 1 if record.get("schema") in (3, 5) else 0
        lease = ctx.store.acquire(f"run:{plan_id}", owner, min(86400, timeout * (len(record["checks"]) + port_count) + 900))
    except LeaseHeld as exc:
        raise Failure("blocked", "lease-held", f"plan {plan_id} is already running: {exc}") from exc
    try:
        if not force_fresh:
            for row in c.execute("SELECT id FROM receipts WHERE plan_id = ? AND outcome = 'passed' ORDER BY issued_at DESC", (plan_id,)).fetchall():
                status, checked = assess(ctx, row["id"])
                if status == "valid":
                    return "ok", {"plan_id": plan_id, "reused": True, "receipt_id": row["id"], "outcome": "passed", "check": checked, "receipt": checked["receipt"]}
        image = policy["guest"]["image"] if record["environment"] == "guest" else None
        guest_version = None
        if image is not None:
            ready, detail = guest_status(image)
            if not ready:
                raise Failure("failed", "guest-unavailable", f"guest environment is unavailable: {detail}; there is no fallback to native execution", {"plan_id": plan_id, "image": image})
            guest_version = detail
        hosted = record["executor"] == "github"
        binding = event = admission = None
        if hosted:
            from .adapters import host as adapters_host
            binding = adapters_host.binding(ctx, policy)
            if binding is None or not policy.get("github"):
                raise Failure("invalid", "invalid", f"plan {plan_id} names executor github but the trusted policy has no [github] table")
            if record["environment"] != "native":
                raise Failure("invalid", "invalid", f"plan {plan_id} names a github gate with environment {record['environment']!r}; github gates require environment native")
            binding.probe()
            admission = adapters_host.invocation_admission(policy, record["gate"], candidate_record, plan_model)
            adapters_host.configure(ctx, binding, policy, plan_row["batch"], candidate_record, plan_model)
            event = adapters_host.submission_event(policy, plan_row["batch"], record["gate"], adapters_host.candidate_lanes(c, plan_row), candidate_record, plan_model)
        run_id = "run-" + secrets.token_hex(16)
        with ctx.store.transaction() as tx:
            tx.execute("INSERT INTO runs(id, plan_id, owner, state, started) VALUES (?, ?, ?, 'running', ?)", (run_id, plan_id, owner, ctx.store.clock()))
        ctx.hook("run-started", {"run": run_id, "plan": plan_id})
        job = Run(ctx, plan_row, run_id, owner, timeout, grace, interrupt, lease, admission)
        results, leaked = [], []
        result = {"plan_id": plan_id, "run_id": run_id, "reused": False, "gate": record["gate"], "selection": record["selection"], "environment": record["environment"], "checks": results, "logs": str(ctx.root / "logs" / run_id), "artifacts": str(ctx.root / "artifacts" / run_id), "admission": "wait", "guest_docker_version": guest_version}
        try:
            port_result = job.execute_port() if record.get("schema") in (3, 5) else None
            if port_result is not None:
                result["check_port"] = {key: value for key, value in port_result.items() if key != "response"}
                if port_result["status"] == "unreaped":
                    leaked.append("@check-port-run")
            # A port child that could not be confirmed dead may still be
            # mutating the checkout.  Do not start trusted policy checks
            # against that same worktree; the run will fail without a receipt.
            for position, check in enumerate(record["checks"]):
                if job.port_unreaped:
                    break
                if job.cancelled():
                    break
                subject_deadline = job.fenced_deadline(time.monotonic() + timeout) if job.retry_policy is not None else None
                leases, waited = job.admit(check, subject_deadline)
                if leases is None:
                    break
                job.active_leases = leases
                if job.retry_policy is not None:
                    subject_deadline = job.fenced_deadline(subject_deadline, leases)
                reaped = False
                try:
                    outcome, reaped = job.execute_hosted(check, position, binding, event) if hosted else job.execute_with_retries(check, position, subject_deadline)
                    outcome["admission_waited"] = waited
                    results.append(outcome)
                finally:
                    job.active_leases = None
                    if reaped:
                        if not job.release(leases):
                            job.process_lease_lost = True
                    else:
                        leaked.append(check)
                if outcome["status"] in ("cancelled", "guest-unavailable", "host-pending"):
                    break
        except BaseException:
            finish(ctx, run_id, "failed", "runner error")
            raise
        result["unreaped"] = leaked
        if hosted:
            result["adapter"] = binding.adapter_record()
        if any(item["status"] == "host-pending" for item in results):
            result["note"] = "the host accepted the job but delivered no completion event within the bounded poll; run stays 'running' — 'starlings recover' marks it interrupted and a rerun resubmits the job"
            return "pending", result
        if job.cancel_reason:
            finish(ctx, run_id, job.cancel_reason, f"run {job.cancel_reason}; no receipt is signed")
            raise Failure("failed", job.cancel_reason, f"run {run_id} was {job.cancel_reason}; no receipt was signed", result)
        if any(item["status"] == "guest-unavailable" for item in results):
            finish(ctx, run_id, "failed", "guest-unavailable")
            raise Failure("failed", "guest-unavailable", "the checkout was not visible inside the guest (is the state directory on a path shared with the docker VM?); no receipt was signed", result)
        if leaked:
            finish(ctx, run_id, "failed", "process group not reaped")
            raise Failure("failed", "unreaped", f"process groups for {', '.join(leaked)} could not be confirmed empty; their slot leases are left to expire and no receipt was signed", result)
        if port_result is not None and port_result["status"] == "protocol_error":
            finish(ctx, run_id, "failed", "check-port protocol error")
            raise Failure("failed", "check-port-protocol", f"{port_result['reason']}; no receipt was signed", result)
        if port_result is not None and port_result["status"] in ("infrastructure_failure", "guest-unavailable"):
            finish(ctx, run_id, "failed", "check-port infrastructure failure")
            raise Failure("failed", "check-port-infrastructure", f"{port_result['reason']}; no receipt was signed", result)
        infra = [item for item in results if item.get("failure_class")]
        if infra:
            finish(ctx, run_id, "failed", "runner infrastructure failure")
            raise Failure("failed", "runner-infrastructure", f"check {infra[0]['check']} ended with caller-observed infrastructure failure {infra[0]['failure_class']}; no receipt was signed", result)
        if job.retry_policy is not None and not job.retry_fences_live():
            finish(ctx, run_id, "failed", "retry run or process-slot lease expired")
            raise Failure("stale", "attempt-fence", "the original run or process-slot lease expired before receipt issue; no receipt was signed", result)
        candidate = candidate_record
        outcome = "passed" if all(item["status"] == "passed" for item in results) and (port_result is None or port_result["status"] == "passed") else "failed"
        receipt = Receipt(candidate["id"], plan_id, candidate["target"], candidate["base"], candidate["commit"], candidate["tree"], record["policy_digest"], outcome, tuple(item["evidence_id"] for item in results), tuple((path, value) for item in results for path, value in item["files"].items()), {"version": __version__, "fingerprint": signer.fingerprint(ctx.root)}, record["executor"], record["environment"], toolchain(image), ctx.store.clock())
        signature = signer.sign(ctx.root, receipt.payload())
        directory = private_dir(ctx.root, "evidence", run_id)
        for name, content in (("receipt.json", receipt.payload().decode("ascii") + "\n"), ("receipt.json.sig", signature)):
            with os.fdopen(create_private(directory / name), "w", encoding="ascii") as stream:
                stream.write(content)
        try:
            with ctx.store.transaction() as tx:
                if job.retry_policy is not None and not job.live_lease(lease):
                    raise Failure("stale", "attempt-fence", "the original run lease expired before receipt issue")
                weakening_ok, weakening = test_weakening_eligibility(ctx, plan_row, ctx.store.clock())
                if not weakening_ok:
                    raise Failure("blocked", "test-weakening-approval", "the test-weakening approval expired or was revoked before receipt issue", {"plan_id": plan_id, "test_weakening": weakening})
                tx.execute("INSERT INTO receipts(id, run_id, plan_id, authority, outcome, record, signature, issued_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (receipt.id, run_id, plan_id, plan_row["authority"], outcome, receipt.payload().decode("ascii"), signature, receipt.issued_at))
        except Failure as exc:
            shutil.rmtree(directory, ignore_errors=True)
            finish(ctx, run_id, "failed", exc.code)
            raise
        finish(ctx, run_id, "completed", None, receipt.id)
        result.update({"receipt_id": receipt.id, "outcome": outcome, "receipt": receipt.to_dict(), "receipt_path": str(directory / "receipt.json"), "signature_path": str(directory / "receipt.json.sig")})
        return ("ok" if outcome == "passed" else "failed"), result
    finally:
        try:
            ctx.store.release(lease)
        except LeaseLost:
            pass


def cancel(ctx, run_id):
    with ctx.store.transaction() as c:
        row = c.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
        if row is None:
            raise invalid(f"unknown run {run_id!r}")
        if row["state"] != "running":
            return "ok", {"run_id": run_id, "state": row["state"], "cancel_requested": bool(row["cancel_requested"]), "note": "run is not running; nothing to cancel"}
        c.execute("UPDATE runs SET cancel_requested = 1 WHERE id = ?", (run_id,))
    return "ok", {"run_id": run_id, "state": "running", "cancel_requested": True}


def install_signals(event):
    import threading
    if threading.current_thread() is not threading.main_thread():
        return lambda: None
    previous = {number: signal.getsignal(number) for number in (signal.SIGINT, signal.SIGTERM)}
    for number in previous:
        signal.signal(number, lambda *_: event.set())
    def restore():
        for number, handler in previous.items():
            signal.signal(number, handler)
    return restore
