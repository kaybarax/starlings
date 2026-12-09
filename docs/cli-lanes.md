# Managed lanes from the command line

`starlings lanes ...` and `starlings session mint` drive the managed-lane
operations described in [lane-model.md](lane-model.md) through the public
CLI. Each command builds one typed request and sends it through the
in-process lane client port of **authority API 1.1**
(`service_lanes.LaneClient`); the command adapter (`cli_lanes.py`) has no
store access and makes no decision of its own. API 1.1 defines and freezes
the port as its own section of the contract (`lanePort` in
`authority-api-v1.json`, record `authority-api-v1.1-freeze.json`): each
method's arguments, result and error shape, its protected-operation row and
how its caller is presented. The lane methods are not authority service
methods and are absent from its `supportedMethods`; the port's handshake
reports them in its own `supportedMethods`. See "API 1.1: the managed-lane
port" in [authority-api.md](authority-api.md).

## Startup, identity and roles

The commands use the same trusted startup as the other converted commands:
`starlings-service.json` (schema 2, mode 0600) in the state directory names
the authority and the account roles (`cooperativeRoles`). The authority comes
from that record, never from the request.

The startup record must grant the account every role its commands and the
sessions it mints need. Minting refuses roles the account does not hold, so
for a worker and a reviewer session the account needs `worker` and
`reviewer` besides `coordinator`, the policy role and `staging`; for example
`"cooperativeRoles": ["coordinator", "policy_role", "staging", "worker",
"reviewer"]`. A missing role refuses the mint (`blocked/policy_denied`).

A worker, reviewer or stager acts as a **session principal**. A coordinator
mints one with `starlings session mint`; its token is disclosed once. A
command presents a token once, before its call, as the API handshake
presents `sessionToken`:

- `--session-file PATH`: a regular file you own with mode 0600 holding the
  token, in a directory you own with mode 0700 (no group or other access);
  or
- the `STARLINGS_SESSION_TOKEN` environment variable.

Never both, and never as a command-line argument. A set but empty
variable, or an empty session file, is refused (`invalid`); it never means
"no session". A presented token the store does not accept (unknown,
expired, revoked, another mode or generation) refuses the command as
`conflict/expired_authority`; it never falls back to the account. The
command reads the variable from a copy of its environment and never changes
the process environment, so an in-process caller keeps its own variable. No
child process inherits it: the Git and upstream child environments drop it,
the docker and colima probes run without it, and a policy `pass` list never
forwards it to a check. Without a token the command runs as the account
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
| `lanes group reconcile` | `lane.group.reconcile` | coordinator (`recovery.reconcile`) |
| `lanes group resolve` | `lane.group.resolve` | coordinator (`recovery.resolve`) |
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
`policy_denied` for `self-review`). `apiCode` is always one of the frozen
API error codes; clients branch on it. A lane that is not ready (`not-ready`)
maps its holds to the closest code when they are all of one class:
`stale_review` (a stale or withdrawn review), `stale_candidate` (a moved
target or candidate, `refresh-required`), `missing_dependency` (unmet
dependencies or prerequisites) or `parked_conflict` (an open park). Mixed or
other holds, such as `nothing-to-stage` or `handoff-pending`, map to
`invalid_request`.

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
starlings lanes group reconcile <publication ID>
starlings lanes group resolve <publication ID> --outcome applied --review review:operator-check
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

Only `promote` advances a gated target. When the trusted policy's staging
gate is protected (a `scope` other than `none`, or `approvals` above 0, the
rule batch-lane `stage` uses), `lanes group stage` and `lanes group publish`
refuse with status `blocked`, code `gated-target` and `apiCode`
`policy_denied` (exit 5), audited once, and write or push nothing; a gate
that cannot be read counts as protected. `lanes stage`, `lanes refresh` and
`lanes publish` never write the integration target, so they run unchanged
under a gated policy. A group stage that applies also ends, as landed, any
open single-lane stage whose tip the new target contains.

A group publication whose outcome cannot be proven (for example a verified
lane branch moved upstream during the atomic push, or the read-back failed)
is recorded `ambiguous` and refused as `pending/ambiguous_publication` with
its publication ID. The coordinator settles it with `lanes group reconcile`,
which classifies it from the refs that would move (a verified lane branch
that moved is reported in the outcome and parked by the next lane
verification, not counted against the target), or with `lanes group resolve
--outcome applied|not-applied --review REF`, which records a reviewed
operator outcome once. Publishing again then returns the settled
publication.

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
write parks it. A staged or refreshed lane whose stage was made against an
older integration target head keeps its state and adds the note
`target-moved-since-stage` (with the stage's and the current target head);
`lanes refresh` takes the moved target in.

## Landing and releasing

A single-lane stage lands through the lane's landing batch with the existing
commands: `starlings batch prepare <batch> --lanes <lane> --authority <path>`,
then `starlings stage <batch> --lanes <lane>`, and on a gated target `plan
--gate staging`, `run`, `check` and `promote`. Atomic group stages write the
integration target themselves. A release batch (`--lanes release`) and
`starlings release` release the integration target to the release branch.
See "Landing a single lane" in [lane-model.md](lane-model.md).

On a mirror authority, `starlings authority publish` publishes single-lane
landings on the integration branch upstream when the release branch has
nothing to publish; see "Publishing single-lane landings" in
[lane-model.md](lane-model.md).
