"""Public CLI adapter for managed lanes and session principals over the API 1.1 lane client port.

``starlings lanes ...`` and ``starlings session mint`` build one typed
request per invocation and send it through ``service_lanes.LaneClient``,
which the trusted startup in ``cli_service_bootstrap`` binds to the
configured authority and account roles. This module has no Store access and
makes no decision of its own.

A session principal is presented once per invocation, before the call, the
way the API handshake presents ``sessionToken`` for a connection: from
``--session-file`` (a private file holding the token) or the
``STARLINGS_SESSION_TOKEN`` environment variable, never from a command-line
argument. A presented token that is not accepted refuses the command; it
never falls back to the account. Reads (``status``, ``explain``) are
role-free and present no session.
"""

from __future__ import annotations

import os
from pathlib import Path
import stat

from . import batches
from .service import Request

SESSION_ENV = "STARLINGS_SESSION_TOKEN"
_MAX_TOKEN_BYTES = 512


def _list(value):
    return [item for item in value.split(",")]


def _prerequisite(value):
    lane, separator, task = value.partition(":")
    if not separator or not lane or not task:
        raise ValueError("--on: expected LANE:TASK")
    return lane, task


def add_parsers(commands, parser_class):
    """Register ``lanes`` and ``session``; return the subparsers that take ``--state-dir``/``--directory``."""
    session = commands.add_parser("session", help="mint cooperative session principals (API 1.1 lane client port)").add_subparsers(
        dest="action", required=True, parser_class=parser_class)
    mint = session.add_parser("mint", help="mint a session principal with a subset of the caller's roles; the token is disclosed once")
    mint.add_argument("session_id", help="caller-chosen session ID; an identical retry returns the principal without a token")
    mint.add_argument("--roles", required=True, type=_list, help="comma-separated session roles (worker, reviewer, staging, policy_role, operator)")
    mint.add_argument("--expires-in", required=True, type=int, help="seconds until the session expires (at most 86400)")
    mint.add_argument("--harness", help="harness label recorded with the session; never an identity")
    mint.add_argument("--token-file", type=Path, help="write the token to this new absolute path (mode 0600, never replaced) instead of printing it; "
                      "its directory must be owned by you with mode 0700 (no group or other access)")

    lanes = commands.add_parser("lanes", help="managed lanes, dependencies, atomic groups and their status (API 1.1 lane client port)").add_subparsers(
        dest="action", required=True, parser_class=parser_class)
    status = lanes.add_parser("status", help="every managed lane with its state, first-ready order, dependencies and groups; read-only")
    status.add_argument("--batch", help="batch whose membership and first-ready order to show (default: the open batch)")
    explain = lanes.add_parser("explain", help="why one lane is in its state: reasons, reviews, dependencies and history; read-only")
    explain.add_argument("lane", help="lane name or ID")
    explain.add_argument("--batch", help="batch for membership and first-ready order (default: the open batch)")
    create = lanes.add_parser("create", help="record a durable managed lane and its first owner")
    create.add_argument("name")
    create.add_argument("--owner", required=True, help="owner principal ID")
    create.add_argument("--harness", help="harness label of the owner")
    batch = lanes.add_parser("batch", help="open, join or end a rolling managed-lane batch").add_subparsers(dest="batch_action", required=True, parser_class=parser_class)
    batch_open = batch.add_parser("open", help="pin the integration target head and bring the named lanes in from it")
    batch_open.add_argument("batch")
    batch_open.add_argument("--lanes", required=True, type=_list, help="comma-separated lane names")
    batch_join = batch.add_parser("join", help="add a lane to the open batch from its pinned head")
    batch_join.add_argument("batch")
    batch_join.add_argument("lane")
    batch_end = batch.add_parser("end", help="end a batch when nothing is in flight; lanes and their history carry")
    batch_end.add_argument("batch")
    assign = lanes.add_parser("assign", help="assign a task to a lane, recording the exact lane tip it starts from")
    assign.add_argument("batch")
    assign.add_argument("lane")
    assign.add_argument("task")
    assign.add_argument("--principal", required=True, help="assignee: the worker's session principal ID or session ID")
    assign.add_argument("--harness")
    handoff = lanes.add_parser("handoff", help="hand off a task head; the presented worker session is recorded as its author")
    handoff.add_argument("batch")
    handoff.add_argument("lane")
    handoff.add_argument("task")
    handoff.add_argument("--head", required=True)
    review = lanes.add_parser("review", help="record a review of an exact lane task head (@refresh and @external at the staging gate)")
    review.add_argument("lane")
    review.add_argument("task")
    review.add_argument("--head", required=True)
    review.add_argument("--verdict", required=True, choices=("pass", "fail", "request_changes"))
    assemble = lanes.add_parser("assemble", help="include reviewed handoffs into the lane under its lane lease")
    ready = lanes.add_parser("ready", help="mark the lane's exact tip ready against the current target head (first-ready order)")
    refresh = lanes.add_parser("refresh", help="take the moved integration target into the lane without ending the batch")
    for command in (assemble, ready, refresh):
        command.add_argument("batch")
        command.add_argument("lane")
    stage = lanes.add_parser("stage", help="stage the first ready lane in first-ready order under the staging lease")
    stage.add_argument("batch")
    resolution = lanes.add_parser("resolution", help="submit or resolve a refresh resolution").add_subparsers(dest="resolution_action", required=True, parser_class=parser_class)
    submit = resolution.add_parser("submit", help="submit a resolution head; the presented worker session is recorded as its author")
    resolve = resolution.add_parser("resolve", help="clear a refresh park with a submitted, independently reviewed resolution head")
    for command in (submit, resolve):
        command.add_argument("batch")
        command.add_argument("lane")
        command.add_argument("--head", required=True)
    depend = lanes.add_parser("depend", help="declare or withdraw a cross-lane task prerequisite").add_subparsers(dest="depend_action", required=True, parser_class=parser_class)
    depend_add = depend.add_parser("add", help="LANE/TASK needs the prerequisite task first (cycles are refused)")
    depend_withdraw = depend.add_parser("withdraw", help="withdraw one active prerequisite; the record is kept")
    for command in (depend_add, depend_withdraw):
        command.add_argument("lane")
        command.add_argument("task")
        command.add_argument("--on", required=True, type=_prerequisite, metavar="LANE:TASK", help="the prerequisite lane and task")
    group = lanes.add_parser("group", help="atomic stage groups: create, build, review, stage and publish").add_subparsers(dest="group_action", required=True, parser_class=parser_class)
    group_create = group.add_parser("create", help="name an atomic stage group of two to sixteen lanes")
    group_create.add_argument("name")
    group_create.add_argument("--lanes", required=True, type=_list, help="comma-separated member lanes, in merge order")
    group_build = group.add_parser("build", help="build the combined candidate from the exact member tips and target head")
    group_build.add_argument("group", help="group name or ID")
    group_review = group.add_parser("review", help="review one exact group candidate, bound to every author principal")
    group_review.add_argument("candidate")
    group_review.add_argument("--verdict", required=True, choices=("pass", "fail", "request_changes"))
    group_stage = group.add_parser("stage", help="stage a reviewed, current candidate all or nothing, verifying every member lane ref")
    group_stage.add_argument("candidate")
    group_publish = group.add_parser("publish", help="publish a staged candidate to the trusted upstream in one atomic push")
    group_publish.add_argument("candidate")
    group_reconcile = group.add_parser("reconcile", help="decide an open or ambiguous group stage or publication from a read-back of the refs it moves (coordinator)")
    group_reconcile.add_argument("publication", help="publication ID (the journal entry a stage or publish reported)")
    group_resolve = group.add_parser("resolve", help="record an operator decision for an ambiguous group stage or publication (coordinator)")
    group_resolve.add_argument("publication", help="publication ID")
    group_resolve.add_argument("--outcome", required=True, choices=("applied", "not-applied"),
                               help="applied only when a fresh read-back shows every moved ref at exactly its new value")
    group_resolve.add_argument("--review", required=True, help="review reference for the decision, recorded with it")
    publish = lanes.add_parser("publish", help="publish every managed lane tip as its upstream lanes/<name> branch (mirror only)")
    park = lanes.add_parser("park", help="resolve a lane-diverged or external-movement park").add_subparsers(dest="park_action", required=True, parser_class=parser_class)
    park_resolve = park.add_parser("resolve", help="discard the outside movement or accept it as the lane tip (coordinator)")
    park_resolve.add_argument("lane")
    park_resolve.add_argument("--action", dest="park_choice", required=True, choices=("discard", "accept"))
    park_resolve.add_argument("--reason", required=True, help="review reason, recorded in the audit log")
    leased = (batch_open, batch_join, assign, assemble, ready, refresh, stage, submit, resolve, group_stage, group_publish, publish, park_resolve)
    for command in leased:
        command.add_argument("--owner", help="lease owner label (default host:pid)")
        command.add_argument("--lease-seconds", type=int, default=600)
    sessioned = (create, batch_open, batch_join, batch_end, assign, handoff, review, assemble, ready, refresh, stage, submit, resolve,
                 depend_add, depend_withdraw, group_create, group_build, group_review, group_stage, group_publish, group_reconcile, group_resolve,
                 publish, park_resolve)
    for command in sessioned:
        command.add_argument("--session-file", type=Path, help=f"private file holding the session token to present (or {SESSION_ENV})")
    return (mint, status, explain, *sessioned)


def _request(args):
    """The lane port method, its arguments and whether it is a read."""
    lease = {}
    if getattr(args, "lease_seconds", None) is not None:
        lease["leaseSeconds"] = args.lease_seconds
    if getattr(args, "owner", None) is not None and args.action != "create":
        lease["owner"] = args.owner
    if args.command == "session":
        arguments = {"sessionId": args.session_id, "roles": args.roles, "expiresInSeconds": args.expires_in}
        if args.harness is not None:
            arguments["harness"] = args.harness
        return "principal.session.mint", arguments, False
    action = args.action
    optional = {key: value for key, value in (("harness", getattr(args, "harness", None)), ("batch", getattr(args, "batch", None))) if value is not None}
    if action == "status":
        return "lane.status", optional, True
    if action == "explain":
        return "lane.explain", {"lane": args.lane, **optional}, True
    if action == "create":
        return "lane.create", {"name": args.name, "owner": args.owner, **({"harness": args.harness} if args.harness else {})}, False
    if action == "batch":
        if args.batch_action == "open":
            return "lane.batch.open", {"batch": args.batch, "lanes": args.lanes, **lease}, False
        if args.batch_action == "join":
            return "lane.batch.join", {"batch": args.batch, "lane": args.lane, **lease}, False
        return "lane.batch.end", {"batch": args.batch}, False
    if action == "assign":
        return "lane.task.assign", {"batch": args.batch, "lane": args.lane, "task": args.task, "principal": args.principal, **optional, **lease}, False
    if action == "handoff":
        return "lane.task.handoff", {"batch": args.batch, "lane": args.lane, "task": args.task, "head": args.head}, False
    if action == "review":
        return "lane.review.record", {"lane": args.lane, "task": args.task, "head": args.head, "verdict": args.verdict}, False
    if action in ("assemble", "ready", "refresh"):
        return f"lane.{action}", {"batch": args.batch, "lane": args.lane, **lease}, False
    if action == "stage":
        return "lane.stage", {"batch": args.batch, **lease}, False
    if action == "resolution":
        return f"lane.resolution.{args.resolution_action}", {"batch": args.batch, "lane": args.lane, "head": args.head, **lease}, False
    if action == "depend":
        lane, task = args.on
        return f"lane.dependency.{args.depend_action}", {"lane": args.lane, "task": args.task, "prerequisiteLane": lane, "prerequisiteTask": task}, False
    if action == "group":
        name = args.group_action
        if name == "create":
            return "lane.group.create", {"name": args.name, "lanes": args.lanes}, False
        if name == "build":
            return "lane.group.build", {"group": args.group}, False
        if name == "review":
            return "lane.group.review", {"candidateId": args.candidate, "verdict": args.verdict}, False
        if name == "reconcile":
            return "lane.group.reconcile", {"publicationId": args.publication}, False
        if name == "resolve":
            return "lane.group.resolve", {"publicationId": args.publication, "outcome": args.outcome, "review": args.review}, False
        return f"lane.group.{name}", {"candidateId": args.candidate, **lease}, False
    if action == "publish":
        return "lane.publish", lease, False
    return "lane.park.resolve", {"lane": args.lane, "action": args.park_choice, "reason": args.reason, **lease}, False


def _read_private(path):
    """Read a session token from a private regular file the caller owns (mode 0600 or stricter, no symlink)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise batches.invalid(f"--session-file cannot be opened: {exc.strerror}") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
            raise batches.invalid("--session-file must be a regular file owned by you and readable by you alone (mode 0600)")
        raw = os.read(fd, _MAX_TOKEN_BYTES + 1)
    finally:
        os.close(fd)
    if len(raw) > _MAX_TOKEN_BYTES:
        raise batches.invalid("--session-file is too large to hold a session token")
    return raw.decode("ascii", "replace").strip()


def session_token(args, environment=None):
    """The presented session token, or None for the account context.

    A set but empty ``STARLINGS_SESSION_TOKEN`` or an empty session file is a
    refusal, never "no session": a token variable that expanded to nothing
    must not run the command with every account role. The variable is read
    from ``environment`` (a copy of the process environment by default) and
    the process environment is never changed, so an in-process caller of
    ``main`` keeps its variables. No child process inherits the token: Git
    and upstream commands, the signer and the GitHub adapter build their own
    environments without it, the docker and colima probes pass
    ``gitops.without_secrets()``, and a policy ``pass`` list never forwards
    it to a check (``gitops.SECRET_ENVIRONMENT``).
    """
    path = getattr(args, "session_file", None)
    env = dict(os.environ if environment is None else environment).pop(SESSION_ENV, None)
    if path is not None and env is not None:
        raise batches.invalid(f"present one session: --session-file or {SESSION_ENV}, not both")
    token = _read_private(path) if path is not None else env
    if token is not None and not token.strip():
        source = "--session-file" if path is not None else SESSION_ENV
        raise batches.invalid(f"{source} is empty; present a session token, or unset it to act as the configured account")
    return token


def _prepare_token_file(path):
    """Create the token file exclusively before the mint, so a refused path never costs a minted token.

    The path must be absolute, must not exist, and its parent directory must
    be owned by you and closed to group and others. Returns the open
    descriptor; the caller writes the token or removes the empty file.
    """
    path = Path(path)
    if not path.is_absolute():
        raise batches.invalid("--token-file must be an absolute path")
    try:
        parent = os.stat(path.parent)
    except OSError as exc:
        raise batches.invalid(f"--token-file directory cannot be used: {exc.strerror}") from None
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid() or stat.S_IMODE(parent.st_mode) & 0o077:
        raise batches.invalid("--token-file must be in a directory owned by you and closed to group and others (mode 0700)")
    try:
        return os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        raise batches.Failure("conflict", "conflict", f"{path} already exists; a token file is never replaced and nothing was minted") from None
    except OSError as exc:
        raise batches.invalid(f"--token-file cannot be created: {exc.strerror}") from None


def _write_token(fd, path, token):
    with os.fdopen(fd, "w", encoding="ascii") as stream:
        stream.write(token + "\n")
        stream.flush()
        os.fsync(stream.fileno())
    return str(path)


def _discard_token_file(fd, path):
    os.close(fd)
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


def _failure(error):
    """The owner's refusal as a CLI failure; its data names the API error code the refusal maps to."""
    data = dict(error.data) if type(error.data) is dict else ({} if error.data is None else {"detail": error.data})
    data["apiCode"] = error.api_code
    failure = batches.Failure(error.status if error.status in batches.EXIT else "invalid", error.code, error.message, data)
    failure.owner_data_present = True
    return failure


def perform(args):
    from .cli_service_bootstrap import BootstrapError, local_lane_client

    method, arguments, read = _request(args)
    # Read the token from a copy of the environment: the process environment
    # is never changed, and every child environment drops the token.
    token = None if read else session_token(args, dict(os.environ))
    token_path = getattr(args, "token_file", None) if method == "principal.session.mint" else None
    token_fd = _prepare_token_file(token_path) if token_path is not None else None
    try:
        try:
            with local_lane_client(args, access="read" if read else "mutation") as client:
                caller = None
                if not read:
                    handshake = client.handshake(token)
                    if not handshake.ok:
                        raise _failure(handshake.error)
                    caller = {"principal": handshake.data["principalId"], "session": handshake.data["sessionId"]}
                response = client.call(Request(method, arguments))
        except BootstrapError as exc:
            raise batches.Failure("invalid", "service_configuration", str(exc)) from None
        if not response.ok:
            raise _failure(response.error)
    except BaseException:
        if token_fd is not None:
            _discard_token_file(token_fd, token_path)
        raise
    data = dict(response.data)
    status = data.pop("status")
    if token_fd is not None:
        if "sessionToken" in data:
            data["tokenFile"] = _write_token(token_fd, token_path, data.pop("sessionToken"))
        else:
            # An identical retry discloses no token: leave no empty file behind.
            _discard_token_file(token_fd, token_path)
            data["tokenFile"] = None
    if caller is not None:
        data["caller"] = caller
    return status, data
