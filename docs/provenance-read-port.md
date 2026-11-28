# Provenance mutation fence read

`provenance.fence.get` is a read-only, authority-bound service method for
constructing the expected values used by `provenance.baseline.set` and
`history.accept_out_of_band`. The request supplies a target ref and a closed
purpose selector. History reads also select the exact park ID and source
direction. The authority is always the service's trusted startup binding.

A baseline response contains only the target ref and the four expected values
required by the existing baseline validator: resource version, expected ref,
observed object ID, and active baseline record ID (or version zero and null
when no baseline is selected). An unresolved park blocks baseline fence reads.

A history response contains the park ID, observed accepted head, selected
source direction, and the seven expected values required by the existing
history validator. It is returned only when the selected park and baseline
still match and the current local ref, and for upstream selection the retained
`refs/upstream/<branch>` ref, match that park's endpoints. The caller still
provides review prose and evidence references.

All SQLite reads use `service_inspection.read_snapshot`, preserving an outer
transaction or owning a deferred read transaction. Git refs are sampled while
that database snapshot is open, but SQLite and Git do not share an atomic
snapshot. The response is an observation, not an authorization grant. The
existing protected mutation rechecks all fences under its target lease and
applies the unchanged authority matrix. This method does not fetch, mutate
refs, initialize a baseline, create or resolve parks, acquire a lease, append
audit, issue a receipt, run checks, or change configuration.
