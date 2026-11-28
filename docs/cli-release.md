# ClientPort release command

`starlings release` submits one fenced `release.execute` operation through the
configured local ClientPort. It reads the mirror authority fence once, then the
service owns the existing sync, prepare, plan, run, check, promotion and
optional publication flow inside its durable release window.

The existing `--dry-run`, `--publish`, `--approve`, `--timeout`,
`--allow-unprotected`, `--lease-seconds`, and `--owner` options remain
available. `--owner` is stored as an optional bounded trace label; the durable
operation ID remains the actual release and target lease owner. `--by` remains
accepted for command-line compatibility, but cannot select the approval
principal: approval uses the principal bound by trusted service startup.

The CLI reassembles the authority-scoped `release.result` artifact through
ClientPort pages and verifies its reference, offsets, byte length, SHA-256 and
typed envelope before returning the historical schema-1 release result. A
known owner failure carries its original status, code, message and optional
data in the immutable artifact. The service terminal error stays bounded and
sanitized; unknown owner exceptions remain parked for reconciliation.

Before reading a terminal artifact, the adapter also requires the matching
durable release.execute operation handle for the submitted idempotency key.
The terminal handle, artifact reference and payload must identify the same
operation, and the owner failure status must match the artifact status. A
missing or inconsistent handle leaves the outcome parked instead of
substituting an earlier result from the same authority.

The adapter does not open the Store, call release owners, or fall back to a
direct-owner path when trusted startup or the ClientPort method is unavailable.
