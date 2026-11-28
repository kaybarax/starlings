# Service result artifact contract (provisional)

The cooperative service may freeze a domain result at the owner boundary as an
immutable content-addressed artifact. A reference contains `schema`, `profile`,
`kind`, `resourceId`, `authorityScope`, `digest`, and `byteLength`. The digest
is SHA-256 over the exact canonical ASCII JSON envelope, which includes all
reference identity fields and the complete payload. Reassembly must verify the
declared byte length and digest before interpreting the payload.

## Profile and contents

The initial profile is named `legacy_cooperative`. It preserves path-bearing
historical cooperative CLI result data, including the local authority identity
and run log, artifact, receipt, and signature paths where the owner returned
them. That name makes the compatibility boundary explicit. Enforced mode must
deny this profile before opening artifact storage. A later pathless public
profile requires a separately versioned contract and documented replacements;
these artifacts do not establish pathless parity.

Snapshots contain public structured owner results (including complete Plan,
Candidate, Receipt, check evidence, comparisons, retry contract and attempt
records when present). They do not contain raw database rows, signer keys,
signature bytes, or internal service configuration. Receipt checks are always
fresh owner evaluations; a check artifact records one completed invocation and
is never used as a cache for later checks.

## Bounds and reads

An artifact is at most 32 MiB. A larger owner result fails explicitly with a
bounded `parked_conflict` response whose `details.reason` is
`artifact_too_large`; producer data is never silently truncated. Pages contain
at most 32 KiB of raw canonical bytes (at most 43,692 bytes in the base64
`contentBase64` field), so page responses fit below the 64 KiB terminal
operation limit with their metadata. Terminal results carry only the small
typed reference.

Each read checks the caller's trusted authority scope, exact kind and resource
identity, profile and mode, the complete reference digest/length, and a
dedicated HMAC cursor bound to those fields and its byte offset. Reads verify
the entire artifact digest on every page. Memory use is bounded by the 32 MiB
artifact plus its parsed JSON representation; the full-hash-per-page check
trades extra local I/O for simple per-page integrity. Files are content
addressed and create-only. The state root, artifact root, algorithm directory,
and digest shard must be owned by the current service user and private to that
user. Blob and cursor-key files must be private regular files owned by that
user with one hard link. The helper checks metadata on opened descriptors and
managed parent directories before and after reads. Reads never chmod, chown, or
repair existing state. Traversal starts at the filesystem root and opens each
directory component relative to its parent descriptor without following
symlinks. On macOS the conventional leading `/tmp` and `/var` spellings are
mapped to `/private/tmp` and `/private/var` before traversal. No other configured
path component is resolved through an alias. The private owner and mode checks
apply starting with the directory that contains the state database.

The cursor key is created only by a producer, stored separately from receipt
signing material with mode `0600`, and never created by a read. Producers
publish complete files with atomic exclusive rename on macOS and Linux.
Concurrent producers validate and reuse the existing key or verified digest.
An existing destination is never replaced and the published file has one link
throughout publication. Unsupported filesystems fail closed.
Artifacts are retained indefinitely: there is no safe deletion rule until
operation-reference retention and garbage collection are specified. Producers
may therefore consume additional local disk over time; the per-artifact bound
does not claim a cumulative storage cap. A process stop during atomic creation
can leave an unreferenced temporary file; no automatic cleanup currently runs.

The authority scope is an opaque digest of trusted authority identity and
deployment mode/generation and profile. It deliberately does not include the
logical principal, so separately authorized principals in one authority can
read the same immutable result. Service authorization and resource ownership
must still be established on every exposed read; the opaque reference and
cursor alone grant no access.

`artifact.read` is registered as a synchronous read-only `ClientPort` method,
advertised by `authority.result_artifacts.v1`, and is not a protected or
durable mutation. Its closed request contains the
complete `reference` and an optional opaque `cursor`; the response contains the
same reference, a byte `offset`, `contentBase64`, and a nullable `nextCursor`.
The cursor is omitted on the first page. Reassemble decoded page bytes in
offset order, then verify the reference's exact byte length and SHA-256 digest
before parsing the canonical envelope. A cursor can be replayed for the same
reference and authority, but cannot be transferred to another reference or
authority.

Malformed references/cursors, unknown profiles, missing artifacts, and
resources outside the current authority return `invalid_request` without
distinguishing those cases. An enforced authority refuses the legacy profile
with `policy_denied` before artifact storage is opened. Storage and integrity
failures use `parked_conflict` with a bounded reason. These
reads do not create plans or runs. `receipt.check` still invokes the verifier
on every call and only then captures that invocation's immutable result.

The result reference is included on owner-produced plan creation, run start
(including cached and failed outcomes), receipt-check results, protected
promotion outcomes, and general batch recovery outcomes (kind `recovery.result`,
resource ID equal to the batch name). Promotion snapshots use `kind=promotion.result` and the stored plan ID as
`resourceId`; every page rechecks that the plan belongs to the service's bound
authority. Recovery snapshots use `kind=recovery.result` and the actual batch
name as `resourceId`; every page rechecks that the batch belongs to the bound
authority. Successful and failed owner results are captured
before the durable operation terminal is written. The bounded terminal keeps
the immutable reference and the small status/journal summary; it does not
silently truncate full legacy output. If capture exceeds the artifact limit or
storage is unavailable after an owner effect, the operation reports a bounded
parked conflict and retains any known promotion journal ID.

Durable operation replay returns the original terminal response and artifact
reference; it does not rerun the owner or create another snapshot. No thin CLI
is routed through the method in this milestone, so this contract and its
fixture tests do not claim routed CLI compatibility or complete the
MS1-30/API-33 gates.
