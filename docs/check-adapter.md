# Project check-adapter contract, version 1

This document defines the Starlings project check-port child protocol. The
version here is independent of policy schema 1. A project supplies the port
through its protected binding; Starlings treats every byte emitted by the port
as untrusted data. The port may report a lie, so a structurally valid response
is evidence from the project adapter, not proof that a test actually ran.

The adapter owns the inventory and semantics of its quality checks. Starlings
does not scan source or test files, prescribe a test framework, or need a code
change when project checks are added, removed, or made conditional.

## Invocation

Starlings invokes the declared executable and fixed argv prefix directly, with
no shell, appending exactly one verb and its documented flags:

```text
<port argv...> describe --candidate-fingerprint SHA256 --binding-fingerprint SHA256
<port argv...> plan --base OBJECT_ID --head OBJECT_ID --candidate-id candidate:SHA256 \
  --candidate-fingerprint SHA256 --binding-fingerprint SHA256
<port argv...> run --base OBJECT_ID --head OBJECT_ID --candidate-id candidate:SHA256 \
  --candidate-fingerprint SHA256 --binding-fingerprint SHA256 --plan-fingerprint SHA256
```

Each invocation receives no stdin. Base/head are full Git object IDs of equal
length (40 or 64 lowercase hex digits). Fingerprints are 64 lowercase
hexadecimal characters. The candidate ID is the exact Starlings content ID.
The caller fixes the executable, argv prefix, working tree, environment,
timeout, and resource boundary; version 1 does not grant the child access to
Starlings state or signing material.

The child writes one UTF-8 JSON object and one newline to stdout. No banners,
progress, or other bytes may appear there. Diagnostics may go to stderr; stderr
is not protocol data. The response is at most 1 MiB. Unknown top-level or
record keys are errors, except arbitrary bounded JSON under `extensions` and
per-check `evidence`. JSON strings may contain escaped newlines and other
ordinary string characters; protocol identifiers, labels and reasons have
their own character rules. Arrays preserve project-defined order and IDs are
unique within their containing array. All JSON values must be finite; nesting
is at most 32 levels, there are at most 20,000 JSON nodes, 2,000 members/items
per object/array, strings are at most 65,536 characters, and integer literals
are limited to 256 decimal digits. The conformance validator enforces these
limits before accepting values.

The candidate fingerprint is the SHA-256 digest component of the exact
`candidate:<digest>` content ID, whose digest covers Starlings' canonical
candidate record. The binding fingerprint is SHA-256 of a two-member JSON
object with keys `binding` (the complete protected binding record) and
`port_contract` (the complete versioned port-contract record). Canonical JSON
uses sorted object keys, compact separators, `ensure_ascii=true`, and no
non-finite numbers. The port treats that caller-supplied digest as opaque. The caller must compare the
echoed candidate ID, candidate fingerprint,
binding fingerprint, base, head, and plan fingerprint against its invocation
context. Echoing a digest does not authenticate the port or its output. A
configured schema-2 `[port]` plan stores the validated head plan and its exact
candidate, binding, base and head context in a Starlings plan record schema 3.
At run time Starlings supplies that stored plan fingerprint and validates the
complete response against the stored context; it does not regenerate a plan
from candidate output.

The code-owned `port_contract` record has its own schema version, independent
of the version-1 adapter response schema. It records protocol and response
schema identifiers, verb argument lists, the applicable JSON and response
limits, invocation rules, exit meanings, the schema-3 run-linkage rule, and
the binding-fingerprint canonicalization rule. It also includes
`schema_sha256`, the SHA-256 digest of the shipped
`starlings/schemas/check-adapter-v1.json` after parsing and canonicalizing that
schema with sorted keys, compact separators and `ensure_ascii=true`. This
means a response-schema edit changes the protected binding fingerprint; a
validator-only semantic change must also update the versioned contract record.
The record is code-owned and never read from a candidate or port response. For
an opaque schema-1 binding or schema-2 policy without `[port]`, `binding` is
`null` and weakening detection remains `unsupported`.

Planning computes the protected fingerprint from the validated trusted policy
blob and this code-owned contract record. It checks the candidate's
`starlings.toml` only to detect whether its `[port]` binding is missing,
altered, or added relative to the trusted policy. Such a candidate is refused
with an explanation and a reviewed policy-trust path; its binding is never
adopted for fingerprinting. After reviewing and trusting a changed authority
policy, prepare a new batch against that policy. The raw policy SHA-256 remains the policy and
receipt identity. Planning reports `protected_binding_fingerprint` separately
from the candidate ID; it does not alter the existing schema-2 plan record or
its input digest. Ordinary source,
test-inventory and port-implementation content changes do not alter this
fingerprint. Existing project-defined assembly exclusions continue to govern
task assembly independently.

For `describe` and `plan`, exit 0 means a valid `supported` response; exit 2
means a valid `unsupported` response. Exit 3 is a protocol error and exit 4 an
infrastructure failure; neither yields accepted inventory. Other exits are
protocol errors. The caller validates response shape and checks that exit 0/2
matches the response status.

## `describe`

Supported response:

```json
{
  "schema": 1,
  "kind": "check-port-description",
  "status": "supported",
  "candidate_fingerprint": "<64 lowercase hex>",
  "binding_fingerprint": "<64 lowercase hex>",
  "port_version": "1.0",
  "groups": [{"id": "unit", "label": "Unit tests", "steps": ["fast", "all"]}],
  "counts": [{"id": "tests", "meaning": "discovered test cases", "lower_is_weaker": true}]
}
```

Each group requires a stable `id`; `label` and `steps` are optional. Step IDs
are strings. Count declarations are optional and each requires a unique `id`, a
plain-language `meaning`, and `lower_is_weaker: true`. A plan may report only
count IDs declared here. Counts are informational comparison dimensions, not a
claim of completeness. Projects that cannot describe count semantics omit
them.

An adapter that cannot provide a trustworthy inventory returns the same
candidate and binding fingerprints with `status: "unsupported"` and a
`reason`.
It must not return invented or partial inventory as complete. `extensions`
may contain bounded project metadata and has no Starlings-defined meaning.

## `plan`

The caller invokes `plan` for the same exact base/head pair against each
trusted candidate port. Repeating an invocation for the same checkout,
context, and base/head pair with a deterministic port must produce identical
canonical plan content and `plan_fingerprint`. The base-port and head-port
plans may differ by design. Output order is significant for groups and steps.
Object member order is not significant.

A supported result uses the `check-port-plan` kind and contains the invocation
linkage plus `groups`. Each group is `{ "id": ..., "status": "selected" |
"not_selected", "steps": [...] }`, with optional `counts`. Each step has an
`id` and the same selection status. Starlings compares group/step IDs and
selection statuses between base and head. A disappeared ID, selected becoming
not-selected, or a lower declared count is a possible weakening; an increase
or newly added check is allowed. A conditionally inapplicable group/step is
reported as `not_selected`, never omitted merely to make a count look smaller.
Step IDs are scoped to their containing group. A run result ID names a group,
never a step; this lets projects reuse step names across groups without an
invented composite ID. A `not_selected` group cannot contain a selected step.
If the plan has no selected groups, the caller decides the no-check outcome;
the port must not report a synthetic passing check.

If the adapter cannot produce an inventory suitable for comparison, it emits
`status: "unsupported"` and a `reason`, without `groups`. Unsupported is not a
pass and cannot be used as evidence that checks are complete. The legacy
schema-1 opaque `[checks]` argv binding has no port inventory and therefore
remains weakening-detection `unsupported`; Starlings never converts that status
to passed or manufactures a `test-weakening` result. Policy schema 2 may
declare an explicit version-1 port binding with `[port] schema = 1` and an
`argv` array (see [policy.md](policy.md)). Planning invokes `describe` and
`plan` for the exact base/head pair under both trusted checkout versions. It
reports the comparison additively and does not change static `[checks]`
selection. Schema-2 policies without `[port]` retain
the opaque binding behavior and unsupported status. Policy inspection reports
the declared states (`unsupported` for opaque bindings; `not-run` for a
configured binding) without invoking the port.

## Cooperative base/head comparison

For a trusted schema-2 `[port]`, Starlings runs the trusted argv prefix from
independent detached checkouts of the candidate's exact base and head commits.
It first copies the coordinator mirror into a disposable clone with its own
object database, removes that clone's origin, and never uses a protected
authority worktree as an execution directory. Both versions receive identical
caller-computed candidate context and the same base/head pair. Each child gets
an isolated temporary `HOME`, no stdin, a trusted timeout, bounded stdout and
stderr capture, and its own process group. Each invocation acquires one
existing CPU slot and exclusive-resource leases for the statically selected
checks through the normal lease store. If that resource set is busy, planning
fails before starting the child. Starlings attempts bounded group cleanup and
requires both reaping and stream EOF before accepting a comparison. It releases
leases only after cleanup is confirmed; uncertain cleanup leaves the leases to
expire under the existing bound. This is cooperative caller execution, not an
OS security boundary or a claim of hard CPU or memory enforcement.
MS3 moves port execution to the check user.

Each checkout's `describe` and `plan` responses are repeated in the same
context. A changed repeated response, missing exact checkout, timeout, process
start/reap failure, protocol error, or unsupported inventory leaves the
comparison unavailable; Starlings never substitutes head code for base. Opaque
bindings remain `unsupported` and do not execute. The result is additive plan
response metadata; Plan v2 storage, static check selection, `run`, and receipt
semantics are unchanged. Invocation summaries retain the numeric exit status,
bounded stdout/stderr byte counts and digests, truncation flags, duration, and
reaping result without presenting child diagnostics as trusted evidence.

If a configured port is unsupported, malformed, unavailable, timed out,
nondeterministic, or cannot be fully reaped, planning returns a structured
`check-port-comparison` failure and does not record a new Plan. Opaque bindings
keep legacy plan behavior with `weakening_detection: "unsupported"` and do not
execute a port. A valid but incomplete metric comparison may be recorded as
`weakening_detection: "incomplete"`; a complete comparison is reported as
`"compared"`. Neither value is a quality pass, and detected decreases do not
create or satisfy the later MS1-25 approval.

The comparison reports disappeared groups or steps, both directions of
selection changes, and count decreases only when a value is exposed on both
sides under a base-declared count ID with the same meaning. Added groups,
steps, selected outcomes, metrics, and increased counts are reported as
additions. A removed or changed baseline count declaration/value is explicit
unknown data and makes the comparison `incomplete`; Starlings never converts
missing counts to zero or lets the head port redefine baseline meaning. These
observations do not themselves create an approval or a passing quality result.

## Detected decreases and independent approval

For a configured schema-2 port, planning stores the deterministic comparison
as an immutable content-addressed record bound to the exact candidate, base,
head, trusted policy digest, protected binding fingerprint, and base/head plan
fingerprints. A complete comparison with a detected decrease requires one
independent trusted service approval for that exact candidate and comparison
before a fresh run can start, reuse a cached receipt, promote, or publish. The
approver is resolved from trusted service context; request fields cannot name
an approver or supply candidate authors. A known canonical author cannot
approve their own candidate's decrease. Incomplete comparisons and decreases
without complete author attribution remain blocked. Opaque schema-1 and
schema-2-without-port projects keep ordinary legacy checks usable while
weakening detection remains `unsupported`; an approval cannot turn unsupported
or incomplete inventory into a pass.

Approvals can be time-limited or revoked. Fresh run admission, receipt reuse,
promotion, and new publication each require current eligibility. At the
promotion intent boundary, Starlings records an immutable proof of the live
approval and its trusted principal. That proof preserves the validity of an
already-authorized landing if the approval expires or is revoked later; it does
not authorize a new publication. The optional gate policy setting
`test_weakening_authority = "uid-0"` raises the required authority to UID 0
without waiving approver independence or author exclusion.

This gate covers decreases detected by the deterministic inventory returned by
the configured project port. The port runs from the base and head checkouts,
so its reports are project-declared inventory; the gate does not prove that
tests actually ran, that the inventory lists every test, or that malicious
candidate code cannot misreport it. Review changes to the check port as part
of candidate review. This limitation does not change the treatment of a
reported, complete decrease.

The `plan_fingerprint` is SHA-256 of the UTF-8 canonical JSON encoding of the
whole plan object with the `plan_fingerprint` member omitted: recursively
sorted object keys, compact separators, `ensure_ascii=false`, no NaN or
infinity. Array order is retained. The emitted plan includes the fingerprint
field; the validator recomputes it.

## `run` and evidence

`run` executes the selected project checks according to the plan. Its
`check-port-evidence` response contains the invocation linkage and a `checks`
array. Each executed item has a unique `id`, status `passed`, `failed`,
`infrastructure_failure`, or `unsupported`, and may carry arbitrary bounded
JSON in `evidence`. Evidence is data: Starlings never imports it, evaluates it,
or executes paths/commands named by it. A passed or failed run needs at least
one executed check. An unsupported or infrastructure failure before any check
can start uses an empty `checks` array and a `reason`; it must not invent a
per-check result. A run cannot turn an empty selection into a successful
check; the adapter must report unsupported or the caller must decide the
appropriate no-check outcome.

For a configured `[port]`, a Starlings plan record schema 3 pins the complete
validated head `check-port-plan`, the declared count IDs and the protected
binding fingerprint. `runner.run` executes both the configured port's `run`
verb and every selected trusted policy `[checks]` argv. A port response cannot
replace or erase a policy check. The run passes only when all policy checks
and the exact bound port run pass. No-check plans remain approval-only and do
not synthesize port success.

The port runs in the plan's declared environment. Native runs use the existing
bounded process-group supervisor. Guest runs use the configured pinned image,
no network, `--pull never`, and the same bounded supervisor and cleanup rules.
A configured check-port run with the GitHub executor is currently unsupported
because version 1 has no hosted run transport; Starlings fails closed and
never runs it locally as a substitute for hosted checks.

After a response passes strict parsing and exact-context validation, Starlings
creates private accepted-response and observed-exit records outside the
candidate checkout. The retained stdout bytes and exit record are included in
an existing planned check's evidence manifest before its content ID is
finalized. The signed receipt therefore covers both files through the ordinary
Evidence chain. Receipt checking, historical evidence checking, and receipt
reuse reparse those bytes and validate the bound context again. Nested
`evidence` remains arbitrary bounded JSON data; Starlings never treats command
or path-looking strings as instructions.

Old configured-port schema-2 Starlings plans do not carry a stored head plan
and cannot claim run linkage. Fresh runs reject them as stale and require
replanning. Historical verification reports their recorded evidence without
asserting that a check-port run was linked.

Each `checks[].id` must name a selected group from the exact supplied plan.
Passed evidence includes one result for every selected group. A failed run may
contain only the groups that actually ran before the failure; an adapter must
not fabricate results for groups that did not execute. Run and plan must carry
identical candidate ID and fingerprint, binding fingerprint, base, head, and
plan fingerprint. Runtime validates this linkage and applies the
detected-decrease approval gate before fresh execution and receipt reuse.

The process exit status is fixed:

| Exit | Meaning | Required response behavior |
| ---: | --- | --- |
| 0 | Checks passed | Valid evidence with `status: "passed"` and all items passed |
| 1 | Project check failure | Valid evidence with `status: "failed"` and at least one failed item |
| 2 | Capability/inventory unsupported | Valid evidence with `status: "unsupported"` and a reason |
| 3 | Invalid invocation or protocol violation | No evidence is accepted; Starlings reports a protocol error |
| 4 | Adapter infrastructure failure | Valid evidence with `status: "infrastructure_failure"` and a reason |

When results are mixed, test failure takes precedence over infrastructure
failure, which takes precedence over unsupported. This prevents an adapter
infrastructure retry policy from turning a result that already contains a
failed test into a retryable infrastructure-only outcome; individual entries
preserve all results. Empty results are valid only for unsupported or
infrastructure failure. If per-check results disagree with top-level status,
the response is invalid.
Signals, timeout, inability to start the child, malformed stdout, nonzero
statuses outside this table, and protocol validation failures are caller-side
infrastructure/protocol failures; they never become passed evidence. This
mapping is separate from Starlings CLI statuses in `batches.EXIT`.

## Explicit retry extension

The core `check-adapter-v1.json` schema and `PORT_CONTRACT` v2 fingerprint are frozen for compatibility. Under a trusted schema-2 policy with an explicit `[retry]` table only, a schema-1 `run` response may include the closed `extensions.starlings_retry` object validated against the separately shipped `retry-v1.json` contract. Its per-check `failure_classes` map may claim only the named project class `dependency_unavailable`; this is a candidate/project assertion, not independent proof that a dependency failed. Caller-observed start and supervision failures are derived by Starlings and cannot be claimed by a response.

Only an `infrastructure_failure` response with no failed test entries and exact candidate, binding, base/head and plan linkage can be considered for retry. Mixed test failure keeps failed status. Exit 4 retains its original adapter-infrastructure meaning and requires a valid matching response; ordinary completed opaque test commands returning any nonzero code, including 4, remain test failures. Unsupported, malformed, stale, canceled, timed out or unconfirmed cleanup outcomes are never retried. Retry policy controls the allowlist and maximum total attempts; absent `[retry]` preserves one-attempt behavior. Each opt-in attempt is durably recorded and included in a signed ordered chain before receipt finalization.

With the hosted GitHub executor, an explicit retry policy records a single pre-submission start and a chain only after a matching terminal host completion is confirmed. It does not resubmit remote jobs automatically; a pending result or ambiguous submission leaves the start without a final outcome and produces no receipt. A terminal hosted outcome records the host binding and completion event, and the verifier checks them against the matching Evidence row. Hosted completion is not represented as local process cleanup.

## Scope and trust

The contract defines bytes and deterministic comparison behavior, not a
security boundary. In cooperative mode the caller and adapter may share an OS
identity. Runtime compares trusted base/head plans and binds the result to the
exact candidate, binding and plan. A matching fingerprint or adapter echo does
not prove the port's behavior or authenticity; the port may misreport the
inventory, as described above.

The version 1 JSON Schema is packaged as `starlings/schemas/check-adapter-v1.json`.
The Python conformance validators additionally enforce finite JSON, duplicate
key rejection, and bounded nesting/item/string/byte limits.
