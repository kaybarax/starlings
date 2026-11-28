# Test-weakening fence read

`test_weakening.fence.get` is a read-only, authority-bound projection for assembling existing `test_weakening.approve` and `test_weakening.revoke` requests.

Approval discovery takes `{ "planId": "..." }`, the same plan handle available from `plan.get`. The owner resolves the plan's single immutable weakening-comparison link and returns the exact `candidateId`, `comparisonId`, `expectedRef`, and `expectedHead` fields for the existing approval request. If the plan has no comparison or more than one link, the read fails closed.

Revocation discovery takes `{ "resourceId": "test-weakening-approval:..." }`. The owner resolves the grant's stored comparison and candidate, verifies the grant content ID and authority-bound plan linkage, then returns the fields for the existing revoke request. Its `expectedHead` is observed from the current ref in the gate's existing repository resolution. It may therefore differ from approval's candidate commit. The owner mutation revalidates this observation under its target lease.

The response exposes only operation, exact IDs, target ref, object ID, and bounded comparison or grant status. It does not return authors, review content, principal IDs, policy data, local paths, or raw comparison/grant records. The projection reuses the service's read snapshot helper, respects an existing caller transaction, and performs no grant, audit, lease, Git ref, or policy changes. It is observational and does not grant approval or authorize revocation; mutation policy, distinct-approver/self-author checks, and cooperative UID-0 reporting remain in the existing owner path.
