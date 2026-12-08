# Threat model and security claims

This document defines the claims Starlings may make in each operating mode. A design statement is not evidence that a control works: enforced-mode claims remain conditional until the corresponding T1–T9 proof cases pass on the release candidate. The claims matrix in this document must be updated with those evidence references before any release describes the boundary as proven.

## Assets and actors

Protected assets are policy trust records, authority state and journal, protected Git refs, receipt signing material, provider credentials, approvals, and candidate source supplied to checks. Relevant actors are the operator, coordinator, worker and reviewer processes, candidate-controlled build and check code, the Starlings service, provider, and operating-system administrator.

Starlings treats candidate code and its declared checks as untrusted input. A check result is evidence that the configured process returned a result under the recorded conditions. It is not independent proof that the check itself was honest or that the candidate is correct.

## Cooperative mode

Cooperative mode is the local 0.2-style model. Starlings runs as the invoking user and clients open local state directly. Local Git hooks can reject accidental or unjournaled writes when installed and intact, but a process with the same user identity can access or modify the state, signer, repository, executable, or hooks available to that user.

**Claim:** Starlings provides workflow coordination, recorded policy decisions, signed receipts, and local guardrails against mistakes and ordinary races, subject to the configured policy and installed controls.

An open release window serializes Starlings-owned integration commands through the shared state lease/admission path. This does not prevent another same-user process from writing Git refs directly or changing the provider; mirror-mode external movement is detected and parked at sync when provenance is enrolled.

As in 0.2, a schema-1 CI gate's `approvals` count can be met in cooperative mode by distinct `approve --by` labels. A label is a caller-supplied name, stored as a `legacy-label` approval and audited `not_enforced_cooperative`; `approvals = N` then shows that N differently labelled approvals were recorded, not that N distinct people or principals approved. Approval-only plans, managed trunk plans, schema-2 policies and enforced mode count only trusted principals; label approvals recorded in cooperative mode do not count once the authority runs in enforced mode.

**Do not claim:** separation of agents from credentials or state; resistance to a same-user malicious process; enforced reviewer independence or distinct approvers behind cooperative approval labels; protection of the signing key from candidate checks; or provider-side prevention. Treat cooperative mode as weaker than enforced mode.

## Enforced mode on one Mac

The planned boundary uses a service account for authority state, refs, signer and provider credentials; a local socket with peer-uid authorization; a separate unprivileged check account; a pinned, root-owned read-only service and check toolchain; and a candidate clone/bundle flow. The check process receives candidate content and bounded inputs, not authority secrets. These are design requirements, not present-tense capabilities until implemented and proven.

After T1–T9 pass, Starlings may claim that ordinary agent processes running as the agent account cannot directly read or write service-owned secrets, state or protected refs through normal filesystem access, and that the service mediates the protected operations listed by policy. Each claim must cite the specific passed proof and configuration assumptions. A missing or changed proof/control downgrades the claim.

The boundary has these limits:

- It protects against agent processes, not root or the administrator who can use root. The administrator can replace service code, permissions, socket policy, credentials and evidence.
- On a shared agent uid, the operating system authenticates the account, not an individual agent. Worker, reviewer and coordinator principals, their distinctness and reviewer independence are recorded and policy-checked, but depend on honest principal minting by the launcher. They are not enforced against a misbehaving coordinator. Scoped operation tokens are bearer capabilities on that uid.
- Every process on a mapped client uid holds all the roles the uid-to-role map gives that uid ([socket-authorization.md](socket-authorization.md)). With the example map, which gives the shared client uid `coordinator`, `policy_role` and `staging`, any agent process on that uid can call every operation those roles allow, including plan, run, approve, promote and publish. Only `uid-0` table rows, gates that policy raises to `uid-0`, and the service-owned state and secrets separate agents from the operator. To require a human decision for a gate, raise that gate to `uid-0`.
- Sandboxing and secret separation do not establish verdict honesty. Malicious candidate checks can return a false pass. The port's deterministic base/head plan comparison can detect defined decreases; it cannot prove every property of arbitrary check code.
- An agent-writable check toolchain reduces verdict integrity because it can alter executed tooling. It does not by itself grant access to service secrets. The current design instead requires a root-owned, read-only pinned toolchain; any deviation must be reported and weakens verdict claims.
- "Root-owned" here means owned by root and not writable by any other user or group, including `admin`, along the whole path. An executable inside an admin-writable location such as `/Applications`, for example the Git that the macOS `/usr/bin/git` shim resolves to, does not qualify. While agents run under the human's administrator account, such a location is agent-writable. The reported-deviation allowance above applies only to the check toolchain: the check user may use system Git only as a reported weakening of verdict trust. For the authority service's own tools there is no exception, because an agent-writable service executable would defeat the enforced claims above, not only verdict integrity. The service therefore runs Git pinned inside its root-owned prefix (MS3-47).
- Agents may still act through a human's signed-in browser, desktop or other same-user sessions. This boundary does not secure those sessions.
- Candidate code may send candidate source over a network if its execution environment permits network access. A clone or bundle workflow does not by itself prevent exfiltration.
- Agents or candidate processes can exhaust available CPU, memory, disk or other shared resources. Resource limits and cleanup reduce impact only where tested; this design makes no denial-of-service prevention claim.
- A free private provider plan that lacks effective branch rulesets provides detection only. Staged-only provenance checks can identify and park unexplained remote history at sync/release; they do not prevent an out-of-band provider write. Provider prevention may be claimed only for a verified, effective ruleset configuration and authorized bypass identity.

Hooks remain defense in depth and fast feedback. They are not the security boundary: a user who can edit, remove or bypass a hook can defeat it. The authority service and operating-system permissions provide the intended boundary in enforced mode.

## Later hardening

Later work may move agents to separate non-admin operating-system accounts, execute checks in disposable per-check virtual machines, add human-presence approval, improve signing-key custody, use short-lived provider credentials, or enable provider rulesets. These are separate controls and must not be described as current protections. Each added claim requires its own threat analysis and passing evidence. Separate agent uids can strengthen principal separation; disposable VMs can strengthen host-file isolation; neither protects against root or proves that a check's verdict is correct. Provider prevention still depends on provider configuration and plan capability.

## Claims and evidence matrix

| Claim | Mode | Minimum evidence before claiming |
|---|---|---|
| Local policy, receipt and promotion workflow records its decisions and checks receipts | Cooperative | Passing release-candidate tests and current qualification evidence |
| Same-user agents cannot directly access service secrets or protected state | Enforced one-Mac | T1, including filesystem, process, log and lane-read-path probes |
| Only authorized service operations advance protected refs (on a shared client uid, every process on that uid holds its mapped roles and is authorized for their operations) | Enforced one-Mac | T3 and T4, plus current service configuration and hook-integrity checks |
| Candidate checks receive no authority secrets | Enforced one-Mac | T2, including canary checks and process/environment inspection |
| Reviewer identity is distinct from author identity | Enforced one-Mac | No strong claim: launcher records and policy checks it, but shared-uid principal minting remains cooperative |
| Remote writes are prevented | Enforced one-Mac | Only with provider ruleset evidence proving the effective rule and bypass actor; otherwise detection-only |
| Agents cannot exhaust host resources | Any current mode | No such claim; resource exhaustion is a non-claim |
| Checks report an honest verdict | Any current mode | No such claim; isolation protects secrets, not verdict integrity |

A release must replace evidence labels above with immutable run identifiers or report paths and the exact candidate commit. Passing evidence on one configuration does not automatically qualify another installation.
