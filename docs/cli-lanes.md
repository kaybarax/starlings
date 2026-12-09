# Managed lanes from the command line

`starlings lanes ...` and `starlings session mint` drive the managed-lane
operations described in [lane-model.md](lane-model.md) through the public
CLI. Each command builds one typed request and sends it through the
**pre-1.1** in-process lane client port (`service_lanes.LaneClient`); the
command adapter (`cli_lanes.py`) has no store access and makes no decision of
its own. Status: provisional. These methods are not part of authority API
1.0, are absent from its frozen `supportedMethods` and schemas, and their
request, result and error shapes may change when the API 1.1 minor version
defines them.

## Startup, identity and roles

The commands use the same trusted startup as the other converted commands:
`starlings-service.json` (schema 2, mode 0600) in the state directory names
the authority and the account roles (`cooperativeRoles`). The authority comes
from that record, never from the request.

A worker, reviewer or stager acts as a **session principal**. A coordinator
mints one with `starlings session mint`; its token is disclosed once. A
command presents a token once, before its call, as the API handshake
presents `sessionToken`:

- `--session-file PATH`: a regular file you own with mode 0600 holding the
  token; or
- the `STARLINGS_SESSION_TOKEN` environment variable.

Never both, and never as a command-line argument. A set but empty
variable, or an empty session file, is refused (`invalid`); it never means
"no session". A presented token the store does not accept (unknown,
expired, revoked, another mode or generation) refuses the command as
`conflict/expired_authority`; it never falls back to the account. The
variable is removed from the command's environment as soon as it is read,
and the Git and upstream child environments drop it as well, so no `git`,
ssh or credential-helper child inherits the token. Without a token the command runs as the account
with its configured roles. `status` and `explain` are role-free reads and
present no session.

Each mutation needs one role, checked by the port before the owner runs and
audited (intent and outcome, with the evaluation) whether allowed or denied.
The owners keep every guard of their own (trusted managed-lane policy,
leases, parks, review binding, reviewer independence, dependencies).

| Command | Port method | Role (protected-operation row) |
| --- | --- | --- |
| `session mint` | `principal.session.mint` | coordinator (`principal.session.mint`) |
| `lanes create`, `lanes batch open/join/end`, `lanes assign` | `lane.create`, `lane.batch.*`, `lane.task.assign` | coordinator (`assignment.create`) |
| `lanes depend add/withdraw` | `lane.dependency.*` | coordinator (`assignment.create`) |
| `lanes handoff`, `lanes resolution submit` | `lane.task.handoff`, `lane.resolution.submit` | worker (`task.handoff`), **session required** |
| `lanes review`, `lanes group review` | `lane.review.record`, `lane.group.review` | reviewer (`review.record`), **session required** unless the account is a named human reviewer |
| `lanes assemble` | `lane.assemble` | staging (`lane.assemble`) |
| `lanes ready` | `lane.ready` | staging (`lane.freeze`) |
| `lanes stage`, `lanes group create/build/stage` | `lane.stage`, `lane.group.*` | staging (`candidate.stage`) |
| `lanes refresh` | `lane.refresh` | staging (`candidate.refresh`) |
| `lanes resolution resolve` | `lane.resolution.resolve` | staging (`lane.resolve`) |
| `lanes publish`, `lanes group publish` | `lane.publish`, `lane.group.publish` | coordinator (`authority.publish`) |
| `lanes park resolve --action discard` | `lane.park.resolve` | coordinator (`recovery.resolve`) |
| `lanes park resolve --action accept` | `lane.park.resolve` | uid 0 (`history.accept_out_of_band`): the cooperative local state owner without a session; refused in enforced mode |
| `lanes status`, `lanes explain` | `lane.status`, `lane.explain` | none (read-only) |

Accepting outside lane movement is an out-of-band history acceptance, so it
follows `history.accept_out_of_band` exactly as `starlings provenance
accept-history` does (one shared decision): the account context of the
cooperative local state owner, presenting no session. A session principal
is refused whatever roles it holds. In enforced mode uid 0 is proven only by
the authenticated connector, which this port does not provide, so accept is
refused there; discard is unchanged.

Lane creation, batch opening, joining and ending have no row of their own in
the protected-operation table; they follow `assignment.create`
(coordinator), the conservative choice.

A handoff or resolution submission records the presented worker session as
the author of the exact head. A handoff is refused unless that session (by
principal ID or session ID) is the task's assignee (`not-assignee`), and the
account context is never recorded as an author (`session-required`). Review
of a task head uses the `task` gate; review of `@refresh` and `@external`
uses the `staging` gate. A reviewer who authored the head is refused
(`self-review`), for a lane head and for a group candidate alike.

Reviews and authorship need a session principal. The account issues every
session and holds every configured role, so a review recorded as the
account would be an unattributed review: `lanes review` and `lanes group
review` without a session are refused (`session-required`), unless the
account principal is named in the trusted policy's `lanes.human_reviewers`
(policy `[lanes]` schema 2), in which case the account is that named human
reviewer. The only author recorded as the account is the uid-0 operator who
accepts outside lane movement (as `@external`), which then needs an
independent review before the lane can be ready.

## Output and errors

Output follows the CLI's `--json` envelope (`{"schema": 1, "ok", "status",
"data"}` or `"error"`), and exit statuses come from `batches.EXIT`. Mutations
add `caller` (`principal`, `session`) to their data. A refusal carries the
owner's status, stable code and message; its `data` keeps the owner's data
and adds `apiCode`, the API error code the refusal maps to (for example
`policy_denied` for `self-review`).

## Commands

Every command takes `--state-dir` and `--directory`; leased commands take
`--owner` (lease owner label) and `--lease-seconds`; mutations take
`--session-file`.

```text
starlings session mint worker-a --roles worker --expires-in 3600 --token-file /abs/worker-a.token
starlings lanes create ledger --owner coordinator-1
starlings lanes batch open b1 --lanes ledger,reports
starlings lanes batch join b1 docs
starlings lanes batch end b1
starlings lanes assign b1 ledger t1 --principal worker-a
starlings lanes handoff b1 ledger t1 --head <sha> --session-file /abs/worker-a.token
starlings lanes review ledger t1 --head <sha> --verdict pass --session-file /abs/reviewer.token
starlings lanes assemble b1 ledger
starlings lanes ready b1 ledger
starlings lanes stage b1
starlings lanes refresh b1 ledger
starlings lanes resolution submit b1 ledger --head <sha> --session-file /abs/worker-a.token
starlings lanes resolution resolve b1 ledger --head <sha>
starlings lanes depend add reports t2 --on ledger:t1
starlings lanes depend withdraw reports t2 --on ledger:t1
starlings lanes group create ledger-reports --lanes ledger,reports
starlings lanes group build ledger-reports
starlings lanes group review <candidate ID> --verdict pass --session-file /abs/reviewer.token
starlings lanes group stage <candidate ID>
starlings lanes group publish <candidate ID>
starlings lanes publish
starlings lanes park resolve ledger --action discard --reason "stray manual update"
starlings lanes status
starlings lanes explain ledger
```

`session mint --token-file` writes the token to a new private file (never
replaced) instead of printing it. Use it whenever output is kept (agent
transcripts, trial evidence): without it the token is printed once, in the
JSON output too. The file is validated and created exclusively before the
mint (an absolute path that does not exist, in a directory you own with no
group or other access), so a refused path never costs a minted token or a
session ID; a refused mint removes the empty file. `group stage` always verifies every member
lane ref at its tip in the candidate in the same ref transaction, so the
target moves only while each member lane still holds that tip, and the
publication then pushes those lane branches.

## Status and explain

`lanes status` lists every managed lane of the authority with one state, in
this precedence: `parked` (open park), `refreshed` (open stage re-staged by a
clean refresh), `staged`, `ready` (with its first-ready position),
`eligible` (nothing holds it), `integrated` (the target contains its tip),
`superseded` (its latest readiness or stage ended for a reason other than
staging, landing or a batch end, such as `target-moved`, and the lane is
still at that record's tip; a lane that has moved on since, by a refresh or
new work, is decided by its current reasons) and `blocked` (with
`reasons`: for example `handoff-pending`, `unreviewed`, `refresh-required`,
`prerequisites-unsatisfied`, `lane-diverged`). It also reports the open
batch, the first-ready order, every active dependency with the observed
state of its prerequisite task, and every open stage group with its latest
candidate (current or stale, review decision, stage and publish outcome).

`lanes explain LANE` adds the lane's dependencies in both directions with
reasons, the review decision of every unintegrated tip and pending handoff,
the park detail and the history of tips, readiness, stages and parks, plus a
plain-language `summary`.

Both only read. A lane ref that differs from the recorded tip is reported
(`ref_matches: false`, reason `lane-diverged`) but not parked; the next lane
write parks it.

## Not yet covered

Landing a single-lane stage through plan, run, check and `promote` is open
(see "Open: landing" in [lane-model.md](lane-model.md)). Atomic group
stages write the integration target themselves.
