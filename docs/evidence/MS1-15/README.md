# MS1-15 provenance records

This evidence covers durable baseline and staged-candidate provenance records
for first-parent integration history. Baselines are internal immutable records;
this work does not advertise a baseline-setting service, CLI, or MCP capability.
Each staged-candidate record stores the exact authority and target ref, the
candidate's exact target base, ordered Git parents, canonical Candidate and
Assembly records, the batch policy digest, and evidence IDs when a verified
staging promotion supplies them. The `base_head` on a candidate record is the
head that candidate was built on; it does not replace or advance an authorized
baseline record.

Candidates receive staged provenance only after their commit appears in the
authority target's first-parent history. An ungated stage writes the record
after its compare-and-swap ref update. A gated stage writes it only while
finalizing a verified landed promotion, in the same database transaction. A
retry repairs the record after a lost acknowledgement. Pending candidates have
no staged provenance record.

## Verification

The focused test logs and numeric process exit codes are stored beside this
file. They were run with the operator denylist loaded from outside the
checkout.

| Check | Result | Log |
| --- | --- | --- |
| Provenance models, persistence, lineage, reopen, immutability, conflict and recovery | 9 tests passed, exit 0 | [provenance-tests.log](provenance-tests.log), [provenance-tests.exit](provenance-tests.exit) |
| Verified gated stage promotion and continuation | 1 test passed, exit 0 | [gated-stage-promotion.log](gated-stage-promotion.log), [gated-stage-promotion.exit](gated-stage-promotion.exit) |
| Combined staging and reviewed stage-resolution regressions | 3 tests passed, exit 0 | [stage-regressions.log](stage-regressions.log), [stage-regressions.exit](stage-regressions.exit) |
| Schema 10 to 11 migration and migration regressions | 18 tests passed, exit 0 | [store-migrations.log](store-migrations.log), [store-migrations.exit](store-migrations.exit) |
| Operator private-term guard | 14 tests passed, exit 0 | [operator-guard.log](operator-guard.log), [operator-guard.exit](operator-guard.exit) |
| Ruff | passed, exit 0 | [ruff.log](ruff.log), [ruff.exit](ruff.exit) |

## Snapshot persistence follow-up

A focused race regression mutates the caller-owned Candidate and Assembly
objects, plus the caller's evidence list, during the Git verification calls.
The persisted JSON and content ID remain tied to the deep-frozen validated
record. Ordinary in-place dictionary union (`|=`) is also rejected by the
immutable record view.

| Check | Result | Log |
| --- | --- | --- |
| Updated provenance suite including the mutation-during-verification regression | 10 tests passed, exit 0 | [followup-provenance.log](followup-provenance.log), [followup-provenance.exit](followup-provenance.exit) |
| Gated stage promotion | 1 test passed, exit 0 | [followup-gated-stage-promotion.log](followup-gated-stage-promotion.log), [followup-gated-stage-promotion.exit](followup-gated-stage-promotion.exit) |
| Operator private-term guard | 14 tests passed, exit 0 | [followup-operator-guard.log](followup-operator-guard.log), [followup-operator-guard.exit](followup-operator-guard.exit) |
| Ruff | passed, exit 0 | [followup-ruff.log](followup-ruff.log), [followup-ruff.exit](followup-ruff.exit) |
