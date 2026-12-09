from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import re
import secrets
import sqlite3
import threading
import time

from . import migrations

SCHEMA_VERSION = 22
TASKS = """CREATE TABLE IF NOT EXISTS {name}(
    batch TEXT NOT NULL, name TEXT NOT NULL, lane TEXT NOT NULL, owner TEXT NOT NULL, seq INTEGER NOT NULL,
    worktree TEXT NOT NULL, branch TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('assigned', 'handed-off', 'parked', 'pending', 'included', 'staged')),
    head TEXT, review TEXT, reason TEXT, park_kind TEXT, included_commit TEXT, included_position INTEGER, candidate TEXT,
    PRIMARY KEY(batch, name), UNIQUE(batch, seq), FOREIGN KEY(batch, lane) REFERENCES lanes(batch, name))"""
SCHEMA = """
CREATE TABLE IF NOT EXISTS schema_version(version INTEGER PRIMARY KEY);
CREATE TABLE IF NOT EXISTS requests(scope TEXT NOT NULL, key TEXT NOT NULL, digest TEXT NOT NULL, PRIMARY KEY(scope, key));
CREATE TABLE IF NOT EXISTS leases(resource TEXT PRIMARY KEY, owner TEXT NOT NULL, token TEXT NOT NULL, acquired REAL NOT NULL, expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS batches(
    name TEXT PRIMARY KEY, project TEXT NOT NULL, authority TEXT NOT NULL, mirror TEXT NOT NULL,
    staging TEXT NOT NULL, release TEXT NOT NULL, policy_digest TEXT NOT NULL, policy TEXT NOT NULL,
    base TEXT NOT NULL, release_base TEXT NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS lanes(
    batch TEXT NOT NULL REFERENCES batches(name), name TEXT NOT NULL, position INTEGER NOT NULL,
    tip TEXT NOT NULL, frozen TEXT, staged_candidate TEXT, PRIMARY KEY(batch, name), UNIQUE(batch, position));
{tasks};
CREATE TABLE IF NOT EXISTS dependencies(
    batch TEXT NOT NULL, task TEXT NOT NULL, prerequisite TEXT NOT NULL, position INTEGER NOT NULL, head TEXT,
    PRIMARY KEY(batch, task, prerequisite),
    FOREIGN KEY(batch, task) REFERENCES tasks(batch, name), FOREIGN KEY(batch, prerequisite) REFERENCES tasks(batch, name));
CREATE TABLE IF NOT EXISTS resolutions(
    batch TEXT NOT NULL, lane TEXT NOT NULL, task TEXT NOT NULL, head TEXT NOT NULL, review TEXT NOT NULL, lane_parent TEXT NOT NULL, ref TEXT NOT NULL,
    PRIMARY KEY(batch, lane, task), FOREIGN KEY(batch, task) REFERENCES tasks(batch, name), FOREIGN KEY(batch, lane) REFERENCES lanes(batch, name));
CREATE TABLE IF NOT EXISTS candidates(
    id TEXT PRIMARY KEY, batch TEXT NOT NULL REFERENCES batches(name), lanes TEXT NOT NULL, base TEXT NOT NULL,
    commit_sha TEXT NOT NULL, ref TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('prepared', 'pending', 'staged', 'stale')),
    record TEXT NOT NULL, assembly_id TEXT NOT NULL, assembly TEXT NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS stage_resolutions(
    candidate TEXT PRIMARY KEY REFERENCES candidates(id), batch TEXT NOT NULL REFERENCES batches(name), lanes TEXT NOT NULL,
    head TEXT NOT NULL, review TEXT NOT NULL, base TEXT NOT NULL, ref TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS trusted_policies(
    seq INTEGER PRIMARY KEY AUTOINCREMENT, authority TEXT NOT NULL, digest TEXT NOT NULL, commit_sha TEXT NOT NULL,
    review TEXT NOT NULL, previous_digest TEXT, trusted_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS release_candidates(
    id TEXT PRIMARY KEY, batch TEXT NOT NULL REFERENCES batches(name), staging_head TEXT NOT NULL, release_head TEXT NOT NULL,
    commit_sha TEXT NOT NULL, tree TEXT NOT NULL, ref TEXT NOT NULL, record TEXT NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS plans(
    id TEXT PRIMARY KEY, batch TEXT NOT NULL REFERENCES batches(name), gate TEXT NOT NULL, candidate_id TEXT NOT NULL,
    candidate TEXT NOT NULL, record TEXT NOT NULL, policy TEXT NOT NULL, authority TEXT NOT NULL, target TEXT NOT NULL,
    changed TEXT NOT NULL, unmapped TEXT NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS runs(
    id TEXT PRIMARY KEY, plan_id TEXT NOT NULL REFERENCES plans(id), owner TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('running', 'completed', 'cancelled', 'interrupted', 'failed')),
    cancel_requested INTEGER NOT NULL DEFAULT 0, reason TEXT, receipt_id TEXT, started REAL NOT NULL, finished REAL);
CREATE TABLE IF NOT EXISTS evidence(
    run_id TEXT NOT NULL REFERENCES runs(id), check_id TEXT NOT NULL, position INTEGER NOT NULL, evidence_id TEXT NOT NULL,
    status TEXT NOT NULL, exit_code INTEGER NOT NULL, record TEXT NOT NULL, files TEXT NOT NULL, metrics TEXT NOT NULL,
    PRIMARY KEY(run_id, check_id));
CREATE TABLE IF NOT EXISTS receipts(
    id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id), plan_id TEXT NOT NULL REFERENCES plans(id),
    authority TEXT NOT NULL, outcome TEXT NOT NULL, record TEXT NOT NULL, signature TEXT NOT NULL, issued_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS run_processes(
    run_id TEXT NOT NULL REFERENCES runs(id), check_id TEXT NOT NULL, pgid INTEGER NOT NULL, job TEXT NOT NULL, worktree TEXT NOT NULL,
    PRIMARY KEY(run_id, check_id));
CREATE TABLE IF NOT EXISTS task_candidates(
    id TEXT PRIMARY KEY, batch TEXT NOT NULL REFERENCES batches(name), lane TEXT NOT NULL, task TEXT NOT NULL, base TEXT NOT NULL,
    commit_sha TEXT NOT NULL, ref TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('pending', 'included', 'stale')),
    resolution TEXT, record TEXT NOT NULL, assembly_id TEXT NOT NULL, assembly TEXT NOT NULL, created REAL NOT NULL,
    FOREIGN KEY(batch, task) REFERENCES tasks(batch, name));
CREATE TABLE IF NOT EXISTS approvals(
    id TEXT PRIMARY KEY, plan_id TEXT NOT NULL REFERENCES plans(id), candidate_id TEXT NOT NULL, by_identity TEXT NOT NULL,
    review TEXT, granted_at REAL NOT NULL, expires_at REAL NOT NULL, revoked_at REAL, record TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS promotions(
    id TEXT PRIMARY KEY, batch TEXT NOT NULL REFERENCES batches(name), gate TEXT NOT NULL, plan_id TEXT NOT NULL REFERENCES plans(id),
    receipt_id TEXT NOT NULL REFERENCES receipts(id), candidate_id TEXT NOT NULL, approvals TEXT NOT NULL, authority TEXT NOT NULL,
    repository TEXT NOT NULL, target TEXT NOT NULL, old TEXT NOT NULL, new TEXT NOT NULL, tree TEXT NOT NULL, parents TEXT NOT NULL,
    sources TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('intent', 'landed', 'not-applied', 'ambiguous')),
    observed TEXT, resolution TEXT, record_id TEXT, record TEXT, created REAL NOT NULL, finished REAL);
CREATE TABLE IF NOT EXISTS include_intents(
    batch TEXT NOT NULL, lane TEXT NOT NULL, task TEXT NOT NULL, old TEXT NOT NULL, new TEXT NOT NULL, resolution TEXT, created REAL NOT NULL,
    PRIMARY KEY(batch, lane), FOREIGN KEY(batch, task) REFERENCES tasks(batch, name));
CREATE TABLE IF NOT EXISTS diagnostic_runs(
    id TEXT PRIMARY KEY, batch TEXT NOT NULL REFERENCES batches(name), plan_id TEXT NOT NULL REFERENCES plans(id),
    receipt_id TEXT NOT NULL, gate TEXT NOT NULL, position INTEGER NOT NULL,
    basis TEXT NOT NULL, commit_sha TEXT, ref TEXT, conflict TEXT,
    checks TEXT NOT NULL, results TEXT NOT NULL, processes TEXT NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS authorities(
    authority TEXT PRIMARY KEY, hook_sha256 TEXT NOT NULL, protected_refs TEXT NOT NULL, installed_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS dispositions(
    batch TEXT NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL, repo TEXT NOT NULL, source TEXT NOT NULL,
    pr INTEGER, state TEXT NOT NULL, link TEXT, head TEXT, observed_at REAL NOT NULL,
    PRIMARY KEY(batch, kind, name));
CREATE TABLE IF NOT EXISTS authority_journal(
    id TEXT PRIMARY KEY, operation TEXT NOT NULL, state TEXT NOT NULL, details TEXT NOT NULL,
    created REAL NOT NULL, updated REAL NOT NULL);
""".format(tasks=TASKS.format(name="tasks"))
# Keep this literal snapshot as the source of truth for validating historical
# schema-6/7 databases. New schema objects belong in SCHEMA, not this snapshot.
SCHEMA_V7 = SCHEMA
SCHEMA_V8 = SCHEMA_V7 + """
CREATE TABLE IF NOT EXISTS operations(
    id TEXT PRIMARY KEY, method TEXT NOT NULL, principal_id TEXT NOT NULL,
    service_mode TEXT NOT NULL CHECK(service_mode IN ('cooperative', 'enforced')),
    mode_generation TEXT NOT NULL, request_digest TEXT NOT NULL, request_json TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('accepted', 'running', 'parked', 'succeeded', 'failed')),
    phase TEXT NOT NULL, progress_json TEXT NOT NULL, terminal_json TEXT, evidence_json TEXT NOT NULL,
    created REAL NOT NULL, updated REAL NOT NULL, version INTEGER NOT NULL CHECK(version > 0));
"""
SCHEMA = SCHEMA_V8.replace(
    "created REAL NOT NULL, updated REAL NOT NULL, version INTEGER NOT NULL CHECK(version > 0));",
    "created REAL NOT NULL, updated REAL NOT NULL, version INTEGER NOT NULL CHECK(version > 0), idempotency_key TEXT);",
)
SCHEMA_V9 = SCHEMA
SCHEMA += """
CREATE TABLE IF NOT EXISTS audit_events(
    id TEXT PRIMARY KEY, correlation_id TEXT NOT NULL, operation_id TEXT NOT NULL,
    event TEXT NOT NULL, record TEXT NOT NULL, created REAL NOT NULL);
CREATE TRIGGER audit_events_no_update BEFORE UPDATE ON audit_events BEGIN SELECT RAISE(ABORT, 'audit events are append-only'); END;
CREATE TRIGGER audit_events_no_delete BEFORE DELETE ON audit_events BEGIN SELECT RAISE(ABORT, 'audit events are append-only'); END;
"""
SCHEMA_V10 = SCHEMA
SCHEMA += """
CREATE TABLE IF NOT EXISTS release_windows(
    id TEXT PRIMARY KEY, authority TEXT NOT NULL, target TEXT NOT NULL,
    operation_id TEXT NOT NULL UNIQUE, correlation_id TEXT NOT NULL, request_digest TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('open', 'parked', 'closing', 'closed', 'ambiguous')),
    outcome TEXT CHECK(outcome IN ('success', 'failure', 'reconciled')),
    evidence_json TEXT NOT NULL, version INTEGER NOT NULL CHECK(version > 0),
    opened REAL NOT NULL, updated REAL NOT NULL, closed REAL,
    CHECK((state = 'closed' AND outcome IS NOT NULL AND closed IS NOT NULL) OR
          (state != 'closed' AND outcome IS NULL AND closed IS NULL)));
CREATE UNIQUE INDEX release_windows_one_active_authority_target
ON release_windows(authority, target)
WHERE state IN ('open', 'parked', 'closing', 'ambiguous');
CREATE TABLE IF NOT EXISTS provenance_baselines(
    record_id TEXT PRIMARY KEY, authority TEXT NOT NULL, target_ref TEXT NOT NULL,
    baseline_head TEXT NOT NULL, record_json TEXT NOT NULL, created REAL NOT NULL,
    UNIQUE(authority, target_ref, baseline_head));
CREATE TABLE IF NOT EXISTS staged_candidate_provenance(
    record_id TEXT PRIMARY KEY, candidate_id TEXT NOT NULL, authority TEXT NOT NULL,
    target_ref TEXT NOT NULL, base_head TEXT NOT NULL, candidate_commit TEXT NOT NULL,
    first_parent TEXT NOT NULL, parents_json TEXT NOT NULL, candidate_record_json TEXT NOT NULL,
    assembly_record_json TEXT NOT NULL, policy_digest TEXT, evidence_refs_json TEXT NOT NULL,
    created REAL NOT NULL, UNIQUE(authority, target_ref, candidate_id));
CREATE TRIGGER provenance_baselines_no_update BEFORE UPDATE ON provenance_baselines BEGIN SELECT RAISE(ABORT, 'provenance records are immutable'); END;
CREATE TRIGGER provenance_baselines_no_delete BEFORE DELETE ON provenance_baselines BEGIN SELECT RAISE(ABORT, 'provenance records are immutable'); END;
CREATE TRIGGER staged_candidate_provenance_no_update BEFORE UPDATE ON staged_candidate_provenance BEGIN SELECT RAISE(ABORT, 'provenance records are immutable'); END;
CREATE TRIGGER staged_candidate_provenance_no_delete BEFORE DELETE ON staged_candidate_provenance BEGIN SELECT RAISE(ABORT, 'provenance records are immutable'); END;
"""
SCHEMA_V11 = SCHEMA
SCHEMA += """
CREATE TABLE IF NOT EXISTS release_window_inputs(
    window_id TEXT PRIMARY KEY REFERENCES release_windows(id), inputs_json TEXT NOT NULL,
    digest TEXT NOT NULL, frozen REAL NOT NULL);
CREATE TABLE IF NOT EXISTS provenance_active_baselines(
    authority TEXT NOT NULL, target_ref TEXT NOT NULL,
    record_id TEXT NOT NULL REFERENCES provenance_baselines(record_id),
    version INTEGER NOT NULL CHECK(version > 0), updated REAL NOT NULL,
    PRIMARY KEY(authority, target_ref));
CREATE TRIGGER release_window_inputs_no_update BEFORE UPDATE ON release_window_inputs BEGIN SELECT RAISE(ABORT, 'release-window inputs are immutable'); END;
CREATE TRIGGER release_window_inputs_no_delete BEFORE DELETE ON release_window_inputs BEGIN SELECT RAISE(ABORT, 'release-window inputs are immutable'); END;
"""
SCHEMA_V12 = SCHEMA
SCHEMA += """
CREATE TABLE IF NOT EXISTS provenance_parks(
    park_id TEXT PRIMARY KEY, authority TEXT NOT NULL, target_ref TEXT NOT NULL,
    expected_head TEXT, observed_head TEXT, baseline_record_id TEXT,
    baseline_version INTEGER NOT NULL CHECK(baseline_version >= 0),
    reason TEXT NOT NULL, created REAL NOT NULL);
CREATE INDEX provenance_parks_target ON provenance_parks(authority, target_ref, created);
CREATE TRIGGER provenance_parks_no_update BEFORE UPDATE ON provenance_parks BEGIN SELECT RAISE(ABORT, 'provenance parks are immutable'); END;
CREATE TRIGGER provenance_parks_no_delete BEFORE DELETE ON provenance_parks BEGIN SELECT RAISE(ABORT, 'provenance parks are immutable'); END;
"""
SCHEMA_V13 = SCHEMA
SCHEMA += """
CREATE TABLE IF NOT EXISTS provenance_park_resolutions(
    record_id TEXT PRIMARY KEY, park_id TEXT NOT NULL UNIQUE REFERENCES provenance_parks(park_id),
    authority TEXT NOT NULL, target_ref TEXT NOT NULL,
    expected_head TEXT NOT NULL, observed_head TEXT NOT NULL,
    baseline_record_id TEXT NOT NULL, baseline_version INTEGER NOT NULL CHECK(baseline_version > 0),
    predecessor_head TEXT NOT NULL, accepted_head TEXT NOT NULL,
    source_direction TEXT NOT NULL CHECK(source_direction IN ('upstream', 'local')),
    review_reason TEXT NOT NULL, evidence_refs_json TEXT NOT NULL,
    operation_id TEXT NOT NULL, created REAL NOT NULL);
CREATE INDEX provenance_park_resolutions_target ON provenance_park_resolutions(authority, target_ref, created);
CREATE TRIGGER provenance_park_resolutions_no_update BEFORE UPDATE ON provenance_park_resolutions BEGIN SELECT RAISE(ABORT, 'provenance park resolutions are immutable'); END;
CREATE TRIGGER provenance_park_resolutions_no_delete BEFORE DELETE ON provenance_park_resolutions BEGIN SELECT RAISE(ABORT, 'provenance park resolutions are immutable'); END;
"""
SCHEMA_V14 = SCHEMA
SCHEMA = SCHEMA.replace(
    "CREATE TABLE IF NOT EXISTS approvals(\n    id TEXT PRIMARY KEY, plan_id TEXT NOT NULL REFERENCES plans(id), candidate_id TEXT NOT NULL, by_identity TEXT NOT NULL,\n    review TEXT, granted_at REAL NOT NULL, expires_at REAL NOT NULL, revoked_at REAL, record TEXT NOT NULL);",
    "CREATE TABLE IF NOT EXISTS approvals(\n    id TEXT PRIMARY KEY, plan_id TEXT NOT NULL REFERENCES plans(id), candidate_id TEXT NOT NULL, by_identity TEXT NOT NULL,\n    review TEXT, granted_at REAL NOT NULL, expires_at REAL NOT NULL, revoked_at REAL, record TEXT NOT NULL,\n    identity_kind TEXT NOT NULL DEFAULT 'legacy-label');",
).replace(
    "receipt_id TEXT NOT NULL REFERENCES receipts(id), candidate_id TEXT NOT NULL, approvals TEXT NOT NULL, authority TEXT NOT NULL,",
    "receipt_id TEXT REFERENCES receipts(id), proof_kind TEXT NOT NULL DEFAULT 'ci-receipt', proof_id TEXT,\n    candidate_id TEXT NOT NULL, approvals TEXT NOT NULL, authority TEXT NOT NULL,",
)
SCHEMA += """
CREATE TABLE IF NOT EXISTS approval_authorizations(
    id TEXT PRIMARY KEY, plan_id TEXT NOT NULL REFERENCES plans(id), candidate_id TEXT NOT NULL,
    target TEXT NOT NULL, base TEXT NOT NULL, commit_sha TEXT NOT NULL, policy_digest TEXT NOT NULL,
    required INTEGER NOT NULL CHECK(required > 0), approvals TEXT NOT NULL, intent_at REAL NOT NULL,
    record TEXT NOT NULL, created REAL NOT NULL);
CREATE TRIGGER approval_authorizations_no_update BEFORE UPDATE ON approval_authorizations BEGIN SELECT RAISE(ABORT, 'approval authorizations are immutable'); END;
CREATE TRIGGER approval_authorizations_no_delete BEFORE DELETE ON approval_authorizations BEGIN SELECT RAISE(ABORT, 'approval authorizations are immutable'); END;
"""
SCHEMA_V15 = SCHEMA
SCHEMA += """
CREATE TABLE IF NOT EXISTS test_weakening_comparisons(
    id TEXT PRIMARY KEY, candidate_id TEXT NOT NULL, policy_digest TEXT NOT NULL,
    binding_fingerprint TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('compared', 'incomplete')),
    record TEXT NOT NULL, created REAL NOT NULL);
CREATE TRIGGER test_weakening_comparisons_no_update BEFORE UPDATE ON test_weakening_comparisons BEGIN SELECT RAISE(ABORT, 'weakening comparisons are immutable'); END;
CREATE TRIGGER test_weakening_comparisons_no_delete BEFORE DELETE ON test_weakening_comparisons BEGIN SELECT RAISE(ABORT, 'weakening comparisons are immutable'); END;
CREATE TABLE IF NOT EXISTS plan_weakening_comparisons(
    plan_id TEXT PRIMARY KEY REFERENCES plans(id), comparison_id TEXT NOT NULL REFERENCES test_weakening_comparisons(id));
CREATE TRIGGER plan_weakening_comparisons_no_update BEFORE UPDATE ON plan_weakening_comparisons BEGIN SELECT RAISE(ABORT, 'plan comparison bindings are immutable'); END;
CREATE TRIGGER plan_weakening_comparisons_no_delete BEFORE DELETE ON plan_weakening_comparisons BEGIN SELECT RAISE(ABORT, 'plan comparison bindings are immutable'); END;
CREATE TABLE IF NOT EXISTS test_weakening_approvals(
    id TEXT PRIMARY KEY, comparison_id TEXT NOT NULL REFERENCES test_weakening_comparisons(id), candidate_id TEXT NOT NULL,
    principal_id TEXT NOT NULL, review TEXT, identity_kind TEXT NOT NULL CHECK(identity_kind IN ('trusted-principal', 'legacy-label')),
    granted_at REAL NOT NULL, expires_at REAL NOT NULL, revoked_at REAL, record TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS test_weakening_authorizations(
    id TEXT PRIMARY KEY, plan_id TEXT NOT NULL REFERENCES plans(id), comparison_id TEXT NOT NULL REFERENCES test_weakening_comparisons(id),
    candidate_id TEXT NOT NULL, policy_digest TEXT NOT NULL, intent_at REAL NOT NULL, record TEXT NOT NULL, created REAL NOT NULL);
CREATE TRIGGER test_weakening_authorizations_no_update BEFORE UPDATE ON test_weakening_authorizations BEGIN SELECT RAISE(ABORT, 'weakening authorizations are immutable'); END;
CREATE TRIGGER test_weakening_authorizations_no_delete BEFORE DELETE ON test_weakening_authorizations BEGIN SELECT RAISE(ABORT, 'weakening authorizations are immutable'); END;
CREATE TABLE IF NOT EXISTS promotion_test_weakening_authorizations(
    promotion_id TEXT PRIMARY KEY REFERENCES promotions(id), authorization_id TEXT NOT NULL REFERENCES test_weakening_authorizations(id));
CREATE TRIGGER promotion_test_weakening_authorizations_no_update BEFORE UPDATE ON promotion_test_weakening_authorizations BEGIN SELECT RAISE(ABORT, 'promotion weakening proofs are immutable'); END;
CREATE TRIGGER promotion_test_weakening_authorizations_no_delete BEFORE DELETE ON promotion_test_weakening_authorizations BEGIN SELECT RAISE(ABORT, 'promotion weakening proofs are immutable'); END;
"""
SCHEMA_V16 = SCHEMA
SCHEMA += """
CREATE TABLE IF NOT EXISTS run_attempt_starts(
    run_id TEXT NOT NULL REFERENCES runs(id), subject_id TEXT NOT NULL, ordinal INTEGER NOT NULL CHECK(ordinal > 0),
    context_json TEXT NOT NULL, context_sha256 TEXT NOT NULL, started REAL NOT NULL,
    PRIMARY KEY(run_id, subject_id, ordinal));
CREATE TABLE IF NOT EXISTS run_attempt_outcomes(
    run_id TEXT NOT NULL, subject_id TEXT NOT NULL, ordinal INTEGER NOT NULL,
    outcome_json TEXT NOT NULL, outcome_sha256 TEXT NOT NULL, finished REAL NOT NULL,
    PRIMARY KEY(run_id, subject_id, ordinal),
    FOREIGN KEY(run_id, subject_id, ordinal) REFERENCES run_attempt_starts(run_id, subject_id, ordinal));
CREATE TRIGGER run_attempt_starts_no_update BEFORE UPDATE ON run_attempt_starts BEGIN SELECT RAISE(ABORT, 'attempt starts are immutable'); END;
CREATE TRIGGER run_attempt_starts_no_delete BEFORE DELETE ON run_attempt_starts BEGIN SELECT RAISE(ABORT, 'attempt starts are immutable'); END;
CREATE TRIGGER run_attempt_outcomes_no_update BEFORE UPDATE ON run_attempt_outcomes BEGIN SELECT RAISE(ABORT, 'attempt outcomes are immutable'); END;
CREATE TRIGGER run_attempt_outcomes_no_delete BEFORE DELETE ON run_attempt_outcomes BEGIN SELECT RAISE(ABORT, 'attempt outcomes are immutable'); END;
"""
SCHEMA_V17 = SCHEMA
SCHEMA += """
CREATE TABLE IF NOT EXISTS trunk_candidate_inputs(
    id TEXT PRIMARY KEY, digest TEXT NOT NULL UNIQUE, window_id TEXT NOT NULL UNIQUE REFERENCES release_windows(id),
    batch TEXT NOT NULL REFERENCES batches(name),
    authority TEXT NOT NULL, target TEXT NOT NULL, base TEXT NOT NULL, record_json TEXT NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS trunk_candidates(
    id TEXT PRIMARY KEY, inputs_id TEXT NOT NULL UNIQUE REFERENCES trunk_candidate_inputs(id),
    window_id TEXT NOT NULL REFERENCES release_windows(id), authority TEXT NOT NULL, target TEXT NOT NULL,
    base TEXT NOT NULL, candidate_id TEXT, candidate_ref TEXT, no_op INTEGER NOT NULL CHECK(no_op IN (0, 1)),
    record_json TEXT NOT NULL, created REAL NOT NULL,
    CHECK((no_op = 1 AND candidate_id IS NULL AND candidate_ref IS NULL) OR
          (no_op = 0 AND candidate_id IS NOT NULL AND candidate_ref IS NOT NULL)));
CREATE INDEX trunk_candidates_target ON trunk_candidates(authority, target, base, created);
CREATE TRIGGER trunk_candidate_inputs_no_update BEFORE UPDATE ON trunk_candidate_inputs BEGIN SELECT RAISE(ABORT, 'trunk candidate inputs are immutable'); END;
CREATE TRIGGER trunk_candidate_inputs_no_delete BEFORE DELETE ON trunk_candidate_inputs BEGIN SELECT RAISE(ABORT, 'trunk candidate inputs are immutable'); END;
CREATE TRIGGER trunk_candidates_no_update BEFORE UPDATE ON trunk_candidates BEGIN SELECT RAISE(ABORT, 'trunk candidates are immutable'); END;
CREATE TRIGGER trunk_candidates_no_delete BEFORE DELETE ON trunk_candidates BEGIN SELECT RAISE(ABORT, 'trunk candidates are immutable'); END;
CREATE TABLE IF NOT EXISTS trunk_candidate_plan_bindings(
    plan_id TEXT PRIMARY KEY REFERENCES plans(id), input_id TEXT NOT NULL REFERENCES trunk_candidate_inputs(id),
    input_digest TEXT NOT NULL, candidate_id TEXT NOT NULL REFERENCES trunk_candidates(id),
    candidate_digest TEXT NOT NULL, hashed_inputs_json TEXT NOT NULL, created REAL NOT NULL);
CREATE TRIGGER trunk_candidate_plan_bindings_no_update BEFORE UPDATE ON trunk_candidate_plan_bindings BEGIN SELECT RAISE(ABORT, 'trunk candidate plan bindings are immutable'); END;
CREATE TRIGGER trunk_candidate_plan_bindings_no_delete BEFORE DELETE ON trunk_candidate_plan_bindings BEGIN SELECT RAISE(ABORT, 'trunk candidate plan bindings are immutable'); END;
CREATE TABLE IF NOT EXISTS trunk_candidate_failures(
    id TEXT PRIMARY KEY, inputs_id TEXT NOT NULL UNIQUE REFERENCES trunk_candidate_inputs(id),
    window_id TEXT NOT NULL REFERENCES release_windows(id), authority TEXT NOT NULL, target TEXT NOT NULL,
    base TEXT NOT NULL, code TEXT NOT NULL CHECK(code='merge-conflict'), record_json TEXT NOT NULL, created REAL NOT NULL);
CREATE TRIGGER trunk_candidate_failures_no_update BEFORE UPDATE ON trunk_candidate_failures BEGIN SELECT RAISE(ABORT, 'trunk candidate failures are immutable'); END;
CREATE TRIGGER trunk_candidate_failures_no_delete BEFORE DELETE ON trunk_candidate_failures BEGIN SELECT RAISE(ABORT, 'trunk candidate failures are immutable'); END;
"""
SCHEMA_V18 = SCHEMA
# Durable managed-lane tables. They are additive and unrelated to the
# batch-scoped 0.2 ``lanes`` table, which keeps its shape and meaning.
SCHEMA += """
CREATE TABLE IF NOT EXISTS lane_identities(
    id TEXT PRIMARY KEY, authority TEXT NOT NULL, name TEXT NOT NULL, created_by TEXT NOT NULL, created REAL NOT NULL,
    UNIQUE(authority, name));
CREATE TABLE IF NOT EXISTS lane_tips(
    lane_id TEXT NOT NULL REFERENCES lane_identities(id), seq INTEGER NOT NULL CHECK(seq > 0),
    tip TEXT NOT NULL, previous_tip TEXT,
    cause TEXT NOT NULL CHECK(cause IN ('initialize', 'assemble', 'resolve', 'refresh', 'accept-external')),
    batch TEXT, operation_id TEXT, recorded REAL NOT NULL,
    PRIMARY KEY(lane_id, seq), CHECK((seq = 1) = (previous_tip IS NULL)));
CREATE TABLE IF NOT EXISTS lane_owners(
    lane_id TEXT NOT NULL REFERENCES lane_identities(id), seq INTEGER NOT NULL CHECK(seq > 0),
    principal_id TEXT NOT NULL, harness TEXT, reason TEXT NOT NULL, recorded REAL NOT NULL,
    PRIMARY KEY(lane_id, seq));
CREATE TABLE IF NOT EXISTS lane_assignments(
    id TEXT PRIMARY KEY, lane_id TEXT NOT NULL REFERENCES lane_identities(id), task TEXT NOT NULL,
    principal_id TEXT NOT NULL, harness TEXT, start_tip TEXT NOT NULL,
    supersedes TEXT UNIQUE REFERENCES lane_assignments(id), created REAL NOT NULL,
    CHECK(supersedes IS NULL OR supersedes <> id));
CREATE TABLE IF NOT EXISTS lane_dependencies(
    lane_id TEXT NOT NULL REFERENCES lane_identities(id), task TEXT NOT NULL,
    prerequisite_lane_id TEXT NOT NULL REFERENCES lane_identities(id), prerequisite_task TEXT NOT NULL,
    created REAL NOT NULL, withdrawn REAL,
    PRIMARY KEY(lane_id, task, prerequisite_lane_id, prerequisite_task), CHECK(lane_id <> prerequisite_lane_id));
CREATE TABLE IF NOT EXISTS lane_stage_groups(
    id TEXT PRIMARY KEY, authority TEXT NOT NULL, name TEXT NOT NULL, created_by TEXT NOT NULL,
    created REAL NOT NULL, closed REAL, UNIQUE(authority, name));
CREATE TABLE IF NOT EXISTS lane_stage_group_members(
    group_id TEXT NOT NULL REFERENCES lane_stage_groups(id), lane_id TEXT NOT NULL REFERENCES lane_identities(id),
    position INTEGER NOT NULL CHECK(position >= 0), PRIMARY KEY(group_id, lane_id), UNIQUE(group_id, position));
CREATE TABLE IF NOT EXISTS lane_ready(
    seq INTEGER PRIMARY KEY AUTOINCREMENT, lane_id TEXT NOT NULL REFERENCES lane_identities(id),
    tip TEXT NOT NULL, target_ref TEXT NOT NULL, target_head TEXT NOT NULL,
    first_ready REAL NOT NULL, cleared REAL, clear_reason TEXT,
    CHECK((cleared IS NULL) = (clear_reason IS NULL)));
CREATE UNIQUE INDEX lane_ready_open ON lane_ready(lane_id, tip, target_ref, target_head) WHERE cleared IS NULL;
CREATE TRIGGER lane_identities_no_update BEFORE UPDATE ON lane_identities BEGIN SELECT RAISE(ABORT, 'lane identities are immutable'); END;
CREATE TRIGGER lane_identities_no_delete BEFORE DELETE ON lane_identities BEGIN SELECT RAISE(ABORT, 'lane identities are immutable'); END;
CREATE TRIGGER lane_tips_no_update BEFORE UPDATE ON lane_tips BEGIN SELECT RAISE(ABORT, 'lane tip history is append-only'); END;
CREATE TRIGGER lane_tips_no_delete BEFORE DELETE ON lane_tips BEGIN SELECT RAISE(ABORT, 'lane tip history is append-only'); END;
CREATE TRIGGER lane_owners_no_update BEFORE UPDATE ON lane_owners BEGIN SELECT RAISE(ABORT, 'lane ownership history is append-only'); END;
CREATE TRIGGER lane_owners_no_delete BEFORE DELETE ON lane_owners BEGIN SELECT RAISE(ABORT, 'lane ownership history is append-only'); END;
CREATE TRIGGER lane_assignments_no_update BEFORE UPDATE ON lane_assignments BEGIN SELECT RAISE(ABORT, 'lane assignments are append-only'); END;
CREATE TRIGGER lane_assignments_no_delete BEFORE DELETE ON lane_assignments BEGIN SELECT RAISE(ABORT, 'lane assignments are append-only'); END;
CREATE TRIGGER lane_dependencies_no_delete BEFORE DELETE ON lane_dependencies BEGIN SELECT RAISE(ABORT, 'lane dependencies are withdrawn, not deleted'); END;
CREATE TRIGGER lane_dependencies_withdraw_only BEFORE UPDATE ON lane_dependencies
    WHEN OLD.withdrawn IS NOT NULL OR NEW.withdrawn IS NULL OR NEW.lane_id IS NOT OLD.lane_id OR NEW.task IS NOT OLD.task
        OR NEW.prerequisite_lane_id IS NOT OLD.prerequisite_lane_id OR NEW.prerequisite_task IS NOT OLD.prerequisite_task
        OR NEW.created IS NOT OLD.created
    BEGIN SELECT RAISE(ABORT, 'a lane dependency can only be withdrawn once'); END;
CREATE TRIGGER lane_stage_groups_no_delete BEFORE DELETE ON lane_stage_groups BEGIN SELECT RAISE(ABORT, 'lane stage groups are closed, not deleted'); END;
CREATE TRIGGER lane_stage_groups_close_only BEFORE UPDATE ON lane_stage_groups
    WHEN OLD.closed IS NOT NULL OR NEW.closed IS NULL OR NEW.id IS NOT OLD.id OR NEW.authority IS NOT OLD.authority
        OR NEW.name IS NOT OLD.name OR NEW.created_by IS NOT OLD.created_by OR NEW.created IS NOT OLD.created
    BEGIN SELECT RAISE(ABORT, 'a lane stage group can only be closed once'); END;
CREATE TRIGGER lane_stage_group_members_no_update BEFORE UPDATE ON lane_stage_group_members BEGIN SELECT RAISE(ABORT, 'lane stage group members are immutable'); END;
CREATE TRIGGER lane_stage_group_members_no_delete BEFORE DELETE ON lane_stage_group_members BEGIN SELECT RAISE(ABORT, 'lane stage group members are immutable'); END;
CREATE TRIGGER lane_ready_no_delete BEFORE DELETE ON lane_ready BEGIN SELECT RAISE(ABORT, 'lane readiness is cleared, not deleted'); END;
CREATE TRIGGER lane_ready_clear_only BEFORE UPDATE ON lane_ready
    WHEN OLD.cleared IS NOT NULL OR NEW.cleared IS NULL OR NEW.seq IS NOT OLD.seq OR NEW.lane_id IS NOT OLD.lane_id
        OR NEW.tip IS NOT OLD.tip OR NEW.target_ref IS NOT OLD.target_ref OR NEW.target_head IS NOT OLD.target_head
        OR NEW.first_ready IS NOT OLD.first_ready
    BEGIN SELECT RAISE(ABORT, 'lane readiness can only be cleared once'); END;
"""
SCHEMA_V19 = SCHEMA
# Cooperative session principals and lane authorship/review identity. Only a
# digest of a session token is stored; revocation is not part of this schema.
SCHEMA += """
CREATE TABLE IF NOT EXISTS session_principals(
    id TEXT PRIMARY KEY, session_id TEXT NOT NULL UNIQUE, token_digest TEXT NOT NULL UNIQUE,
    issuer TEXT NOT NULL, roles_json TEXT NOT NULL, harness TEXT,
    mode TEXT NOT NULL CHECK(mode IN ('cooperative', 'enforced')), mode_generation TEXT NOT NULL, peer_uid INTEGER,
    created REAL NOT NULL, expires REAL NOT NULL, audit_ref TEXT NOT NULL,
    CHECK(expires > created AND expires - created <= 86400), CHECK((mode = 'cooperative') = (peer_uid IS NULL)));
CREATE TABLE IF NOT EXISTS lane_attributions(
    id TEXT PRIMARY KEY, lane_id TEXT NOT NULL REFERENCES lane_identities(id), task TEXT NOT NULL, head TEXT NOT NULL,
    kind TEXT NOT NULL CHECK(kind IN ('author', 'reviewer')), principal_id TEXT NOT NULL, session_id TEXT, harness TEXT,
    verdict TEXT, audit_ref TEXT NOT NULL, recorded REAL NOT NULL,
    UNIQUE(lane_id, task, head, kind, principal_id),
    CHECK((kind = 'author' AND verdict IS NULL) OR (kind = 'reviewer' AND coalesce(verdict, '') IN ('pass', 'fail', 'request_changes'))));
CREATE TRIGGER session_principals_no_update BEFORE UPDATE ON session_principals BEGIN SELECT RAISE(ABORT, 'session principals are immutable'); END;
CREATE TRIGGER session_principals_no_delete BEFORE DELETE ON session_principals BEGIN SELECT RAISE(ABORT, 'session principals are immutable'); END;
CREATE TRIGGER lane_attributions_no_update BEFORE UPDATE ON lane_attributions BEGIN SELECT RAISE(ABORT, 'lane attributions are immutable'); END;
CREATE TRIGGER lane_attributions_no_delete BEFORE DELETE ON lane_attributions BEGIN SELECT RAISE(ABORT, 'lane attributions are immutable'); END;
"""
SCHEMA_V20 = SCHEMA
# Managed-lane operations: rolling batches pinned to one shared head, lane tip
# write intents, task handoffs, lane parks, staged lane candidates and lane
# branch publications. Lane tips themselves stay in the append-only lane_tips.
SCHEMA += """
CREATE TABLE IF NOT EXISTS managed_lane_batches(
    name TEXT PRIMARY KEY, authority TEXT NOT NULL, target_ref TEXT NOT NULL, pinned_head TEXT NOT NULL,
    policy_digest TEXT NOT NULL, created REAL NOT NULL, ended REAL);
CREATE UNIQUE INDEX managed_lane_batches_open ON managed_lane_batches(authority) WHERE ended IS NULL;
CREATE TABLE IF NOT EXISTS managed_lane_batch_lanes(
    batch TEXT NOT NULL REFERENCES managed_lane_batches(name), lane_id TEXT NOT NULL REFERENCES lane_identities(id),
    joined_tip TEXT NOT NULL, carried INTEGER NOT NULL CHECK(carried IN (0, 1)), recorded REAL NOT NULL,
    PRIMARY KEY(batch, lane_id));
CREATE TABLE IF NOT EXISTS lane_tip_intents(
    lane_id TEXT PRIMARY KEY REFERENCES lane_identities(id), old_tip TEXT, new_tip TEXT NOT NULL,
    cause TEXT NOT NULL CHECK(cause IN ('initialize', 'assemble', 'resolve', 'refresh', 'accept-external')),
    batch TEXT, operation_id TEXT, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS lane_handoffs(
    id TEXT PRIMARY KEY, assignment_id TEXT NOT NULL REFERENCES lane_assignments(id),
    lane_id TEXT NOT NULL REFERENCES lane_identities(id), task TEXT NOT NULL, head TEXT NOT NULL, start_tip TEXT NOT NULL,
    batch TEXT NOT NULL REFERENCES managed_lane_batches(name), recorded REAL NOT NULL, UNIQUE(assignment_id, head));
CREATE TABLE IF NOT EXISTS lane_parks(
    id TEXT PRIMARY KEY, lane_id TEXT NOT NULL REFERENCES lane_identities(id),
    reason TEXT NOT NULL CHECK(reason IN ('lane-diverged', 'external-movement', 'refresh-conflict', 'refresh-review')),
    detail_json TEXT NOT NULL, created REAL NOT NULL, resolved REAL, resolution_json TEXT,
    CHECK((resolved IS NULL) = (resolution_json IS NULL)));
CREATE UNIQUE INDEX lane_parks_open ON lane_parks(lane_id) WHERE resolved IS NULL;
CREATE TABLE IF NOT EXISTS lane_stages(
    id TEXT PRIMARY KEY, batch TEXT NOT NULL REFERENCES managed_lane_batches(name),
    lane_id TEXT NOT NULL REFERENCES lane_identities(id), ready_seq INTEGER NOT NULL UNIQUE REFERENCES lane_ready(seq),
    tip TEXT NOT NULL, target_ref TEXT NOT NULL, target_head TEXT NOT NULL,
    refreshed_from TEXT UNIQUE REFERENCES lane_stages(id), created REAL NOT NULL, ended REAL, end_reason TEXT,
    CHECK((ended IS NULL) = (end_reason IS NULL)), CHECK(refreshed_from IS NULL OR refreshed_from <> id));
CREATE UNIQUE INDEX lane_stages_open ON lane_stages(lane_id) WHERE ended IS NULL;
CREATE TABLE IF NOT EXISTS lane_publications(
    lane_id TEXT NOT NULL REFERENCES lane_identities(id), seq INTEGER NOT NULL CHECK(seq > 0),
    branch TEXT NOT NULL, tip TEXT NOT NULL, remote_before TEXT, recorded REAL NOT NULL,
    PRIMARY KEY(lane_id, seq));
CREATE TRIGGER managed_lane_batches_no_delete BEFORE DELETE ON managed_lane_batches BEGIN SELECT RAISE(ABORT, 'managed lane batches are ended, not deleted'); END;
CREATE TRIGGER managed_lane_batches_end_only BEFORE UPDATE ON managed_lane_batches
    WHEN OLD.ended IS NOT NULL OR NEW.ended IS NULL OR NEW.name IS NOT OLD.name OR NEW.authority IS NOT OLD.authority
        OR NEW.target_ref IS NOT OLD.target_ref OR NEW.pinned_head IS NOT OLD.pinned_head
        OR NEW.policy_digest IS NOT OLD.policy_digest OR NEW.created IS NOT OLD.created
    BEGIN SELECT RAISE(ABORT, 'a managed lane batch can only be ended once'); END;
CREATE TRIGGER managed_lane_batch_lanes_no_update BEFORE UPDATE ON managed_lane_batch_lanes BEGIN SELECT RAISE(ABORT, 'managed lane batch membership is immutable'); END;
CREATE TRIGGER managed_lane_batch_lanes_no_delete BEFORE DELETE ON managed_lane_batch_lanes BEGIN SELECT RAISE(ABORT, 'managed lane batch membership is immutable'); END;
CREATE TRIGGER lane_handoffs_no_update BEFORE UPDATE ON lane_handoffs BEGIN SELECT RAISE(ABORT, 'lane handoffs are immutable'); END;
CREATE TRIGGER lane_handoffs_no_delete BEFORE DELETE ON lane_handoffs BEGIN SELECT RAISE(ABORT, 'lane handoffs are immutable'); END;
CREATE TRIGGER lane_parks_no_delete BEFORE DELETE ON lane_parks BEGIN SELECT RAISE(ABORT, 'lane parks are resolved, not deleted'); END;
CREATE TRIGGER lane_parks_resolve_only BEFORE UPDATE ON lane_parks
    WHEN OLD.resolved IS NOT NULL OR NEW.resolved IS NULL OR NEW.id IS NOT OLD.id OR NEW.lane_id IS NOT OLD.lane_id
        OR NEW.reason IS NOT OLD.reason OR NEW.detail_json IS NOT OLD.detail_json OR NEW.created IS NOT OLD.created
    BEGIN SELECT RAISE(ABORT, 'a lane park can only be resolved once'); END;
CREATE TRIGGER lane_stages_no_delete BEFORE DELETE ON lane_stages BEGIN SELECT RAISE(ABORT, 'lane stages are ended, not deleted'); END;
CREATE TRIGGER lane_stages_end_only BEFORE UPDATE ON lane_stages
    WHEN OLD.ended IS NOT NULL OR NEW.ended IS NULL OR NEW.id IS NOT OLD.id OR NEW.batch IS NOT OLD.batch
        OR NEW.lane_id IS NOT OLD.lane_id OR NEW.ready_seq IS NOT OLD.ready_seq OR NEW.tip IS NOT OLD.tip
        OR NEW.target_ref IS NOT OLD.target_ref OR NEW.target_head IS NOT OLD.target_head
        OR NEW.refreshed_from IS NOT OLD.refreshed_from OR NEW.created IS NOT OLD.created
    BEGIN SELECT RAISE(ABORT, 'a lane stage can only be ended once'); END;
CREATE TRIGGER lane_publications_no_update BEFORE UPDATE ON lane_publications BEGIN SELECT RAISE(ABORT, 'lane publications are append-only'); END;
CREATE TRIGGER lane_publications_no_delete BEFORE DELETE ON lane_publications BEGIN SELECT RAISE(ABORT, 'lane publications are append-only'); END;
"""
SCHEMA_V21 = SCHEMA
# Atomic stage group candidates, their reviews, and the journal of their
# all-or-nothing local stage and remote publication.
SCHEMA += """
CREATE TABLE IF NOT EXISTS lane_group_candidates(
    id TEXT PRIMARY KEY, group_id TEXT NOT NULL REFERENCES lane_stage_groups(id),
    target_ref TEXT NOT NULL, target_head TEXT NOT NULL, members_json TEXT NOT NULL,
    inputs_digest TEXT NOT NULL UNIQUE, commit_id TEXT NOT NULL, tree TEXT NOT NULL,
    built_by TEXT NOT NULL, audit_ref TEXT NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS lane_group_reviews(
    id TEXT PRIMARY KEY, candidate_id TEXT NOT NULL REFERENCES lane_group_candidates(id),
    principal_id TEXT NOT NULL, session_id TEXT, harness TEXT,
    verdict TEXT NOT NULL CHECK(verdict IN ('pass', 'fail', 'request_changes')),
    authors_json TEXT NOT NULL, independence TEXT NOT NULL CHECK(independence IN ('session', 'harness', 'human')),
    audit_ref TEXT NOT NULL, recorded REAL NOT NULL, UNIQUE(candidate_id, principal_id));
CREATE TABLE IF NOT EXISTS lane_group_publications(
    id TEXT PRIMARY KEY, candidate_id TEXT NOT NULL REFERENCES lane_group_candidates(id),
    kind TEXT NOT NULL CHECK(kind IN ('stage', 'publish')), destination TEXT NOT NULL, updates_json TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('intent', 'applied', 'not-applied', 'ambiguous')), outcome_json TEXT,
    created REAL NOT NULL, updated REAL NOT NULL, CHECK((state = 'intent') = (outcome_json IS NULL)));
CREATE UNIQUE INDEX lane_group_publications_open ON lane_group_publications(candidate_id, kind) WHERE state IN ('intent', 'ambiguous');
CREATE TRIGGER lane_group_candidates_no_update BEFORE UPDATE ON lane_group_candidates BEGIN SELECT RAISE(ABORT, 'lane group candidates are immutable'); END;
CREATE TRIGGER lane_group_candidates_no_delete BEFORE DELETE ON lane_group_candidates BEGIN SELECT RAISE(ABORT, 'lane group candidates are immutable'); END;
CREATE TRIGGER lane_group_reviews_no_update BEFORE UPDATE ON lane_group_reviews BEGIN SELECT RAISE(ABORT, 'lane group reviews are immutable'); END;
CREATE TRIGGER lane_group_reviews_no_delete BEFORE DELETE ON lane_group_reviews BEGIN SELECT RAISE(ABORT, 'lane group reviews are immutable'); END;
CREATE TRIGGER lane_group_publications_no_delete BEFORE DELETE ON lane_group_publications BEGIN SELECT RAISE(ABORT, 'lane group publications are journalled, not deleted'); END;
CREATE TRIGGER lane_group_publications_resolve_only BEFORE UPDATE ON lane_group_publications
    WHEN NOT ((OLD.state = 'intent' AND NEW.state IN ('applied', 'not-applied', 'ambiguous'))
              OR (OLD.state = 'ambiguous' AND NEW.state IN ('applied', 'not-applied')))
        OR NEW.id IS NOT OLD.id OR NEW.candidate_id IS NOT OLD.candidate_id OR NEW.kind IS NOT OLD.kind
        OR NEW.destination IS NOT OLD.destination OR NEW.updates_json IS NOT OLD.updates_json OR NEW.created IS NOT OLD.created
    BEGIN SELECT RAISE(ABORT, 'a lane group publication moves from intent to one recorded outcome'); END;
"""
SCHEMA_TABLES = set(re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)\(", SCHEMA))
SCHEMA_TABLES_V7 = set(re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)\(", SCHEMA_V7))
SCHEMA_TABLES_V9 = set(re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)\(", SCHEMA_V9))
SCHEMA_TABLES_V10 = set(re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)\(", SCHEMA_V10))
SCHEMA_TABLES_V11 = set(re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)\(", SCHEMA_V11))
SCHEMA_TABLES_V12 = set(re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)\(", SCHEMA_V12))
SCHEMA_TABLES_V13 = set(re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)\(", SCHEMA_V13))
SCHEMA_TABLES_V14 = set(re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)\(", SCHEMA_V14))
SCHEMA_TABLES_V15 = set(re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)\(", SCHEMA_V15))
SCHEMA_TABLES_V16 = set(re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)\(", SCHEMA_V16))
SCHEMA_TABLES_V17 = set(re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)\(", SCHEMA_V17))
SCHEMA_TABLES_V18 = set(re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)\(", SCHEMA_V18))
SCHEMA_TABLES_V19 = set(re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)\(", SCHEMA_V19))
SCHEMA_TABLES_V20 = set(re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)\(", SCHEMA_V20))
SCHEMA_TABLES_V21 = set(re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)\(", SCHEMA_V21))
MIGRATION_NAMES = {
    1: "advance-schema-1-to-2",
    2: "rebuild-task-state-constraint",
    3: "advance-schema-3-to-4",
    4: "advance-schema-4-to-5",
    5: "complete-schema-6-tables",
    6: "create-migration-ledger",
    7: "create-durable-operations",
    8: "add-operation-idempotency-keys",
    9: "add-audit-events",
    10: "add-release-windows-and-provenance",
    11: "freeze-release-window-inputs",
    12: "park-unexplained-provenance-heads",
    13: "add-reviewed-provenance-park-resolutions",
    14: "add-approval-only-authorization-proofs",
    15: "add-test-weakening-authorization",
    16: "record-immutable-run-attempts",
    17: "record-trunk-candidate-inputs-and-outputs",
    18: "add-durable-lane-tables",
    19: "add-session-principals-and-lane-attribution",
    20: "add-managed-lane-batches-handoffs-parks-and-stages",
    21: "add-lane-group-candidates-reviews-and-publications",
}
INITIAL_SCHEMA_NAME = "initialize-schema-22"


class LeaseHeld(RuntimeError):
    pass


class LeaseLost(RuntimeError):
    pass


class RequestConflict(RuntimeError):
    pass


def _tables(connection):
    return {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}


def _schema_statements(script):
    statement = ""
    for line in script.splitlines():
        statement += line + "\n"
        if sqlite3.complete_statement(statement):
            if statement.strip():
                yield statement
            statement = ""
    if statement.strip():
        raise ValueError("incomplete schema statement")


def _read_schema_version(connection, allow_new=False):
    tables = _tables(connection)
    if "schema_version" not in tables:
        if allow_new and not tables:
            return None
        raise ValueError("state database has no schema version metadata")
    columns = connection.execute("PRAGMA table_info(schema_version)").fetchall()
    if len(columns) != 1 or columns[0]["name"] != "version" or columns[0]["type"].upper() != "INTEGER" or columns[0]["pk"] != 1:
        raise ValueError("state database schema version metadata is malformed")
    rows = connection.execute("SELECT version, typeof(version) AS value_type FROM schema_version").fetchall()
    if len(rows) != 1 or rows[0]["value_type"] != "integer":
        raise ValueError("state database must contain exactly one integer schema version")
    version = rows[0]["version"]
    if version < 1 or version > SCHEMA_VERSION:
        raise ValueError(f"unsupported state database schema version {version}")
    return version


def _create_schema(connection):
    for statement in _schema_statements(SCHEMA):
        connection.execute(statement)
    connection.execute(
        "CREATE UNIQUE INDEX operations_idempotency_key_unique "
        "ON operations(idempotency_key) WHERE idempotency_key IS NOT NULL"
    )


def _create_schema_v7(connection):
    """Apply the immutable schema-7-era additive definitions in old steps."""
    for statement in _schema_statements(SCHEMA_V7):
        connection.execute(statement)


def _normalize_table_sql(statement):
    literals = []

    def protect_literal(match):
        literals.append(match.group(0))
        return f"\x00literal{len(literals) - 1}\x00"

    statement = re.sub(r"'(?:''|[^'])*'", protect_literal, statement)
    statement = re.sub(r"\[([^]]+)\]", r"\1", statement)
    statement = re.sub(r"\s+", " ", statement.replace('"', "").replace("`", "")).strip().lower()
    for index, literal in enumerate(literals):
        statement = statement.replace(f"\x00literal{index}\x00", literal)
    return statement


def _expected_current_tables(version):
    connection = sqlite3.connect(":memory:")
    try:
        source = SCHEMA_V7 if version <= 7 else SCHEMA_V8 if version == 8 else SCHEMA_V9 if version == 9 else SCHEMA_V10 if version == 10 else SCHEMA_V11 if version == 11 else SCHEMA_V12 if version == 12 else SCHEMA_V13 if version == 13 else SCHEMA_V14 if version == 14 else SCHEMA_V15 if version == 15 else SCHEMA_V16 if version == 16 else SCHEMA_V17 if version == 17 else SCHEMA_V18 if version == 18 else SCHEMA_V19 if version == 19 else SCHEMA_V20 if version == 20 else SCHEMA_V21 if version == 21 else SCHEMA
        for statement in _schema_statements(source):
            connection.execute(statement)
        if version >= 7:
            connection.execute("CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, name TEXT NOT NULL)")
        return {
            row[0]: _normalize_table_sql(row[1])
            for row in connection.execute("SELECT name, sql FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
        }
    finally:
        connection.close()


def _schema_triggers(*prefixes):
    """Normalized trigger definitions with the given name prefixes, read from the DDL itself."""
    return {
        re.match(r"CREATE TRIGGER (\w+) ", statement.strip()).group(1): _normalize_table_sql(statement.strip().rstrip(";"))
        for statement in _schema_statements(SCHEMA)
        if statement.strip().startswith(tuple("CREATE TRIGGER " + prefix for prefix in prefixes))
    }


_SCHEMA19_TRIGGER_PREFIXES = ("lane_identities_", "lane_tips_", "lane_owners_", "lane_assignments_", "lane_dependencies_",
                              "lane_stage_groups_", "lane_stage_group_members_", "lane_ready_")
_SCHEMA20_TRIGGER_PREFIXES = ("session_principals_", "lane_attributions_")
_SCHEMA21_TRIGGER_PREFIXES = ("managed_lane_batches_", "managed_lane_batch_lanes_", "lane_handoffs_", "lane_parks_",
                              "lane_stages_", "lane_publications_")
_SCHEMA21_INDEXES = ("managed_lane_batches_open", "lane_parks_open", "lane_stages_open")
_SCHEMA22_TRIGGER_PREFIXES = ("lane_group_candidates_", "lane_group_reviews_", "lane_group_publications_")
_SCHEMA22_INDEXES = ("lane_group_publications_open",)


def _validate_current_table_shape(connection, version):
    expected = _expected_current_tables(version)
    actual = {
        row[0]: _normalize_table_sql(row[1])
        for row in connection.execute("SELECT name, sql FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
    }
    if actual.keys() != expected.keys():
        missing = expected.keys() - actual.keys()
        extra = actual.keys() - expected.keys()
        detail = []
        if missing:
            detail.append("missing " + ", ".join(sorted(missing)))
        if extra:
            detail.append("unexpected " + ", ".join(sorted(extra)))
        raise ValueError("state database table set is malformed: " + "; ".join(detail))
    for name, expected_sql in expected.items():
        if actual[name] != expected_sql:
            raise ValueError(f"state database table definition is malformed: {name}")
    extras = connection.execute("SELECT type, name, sql FROM sqlite_master WHERE type IN ('view', 'trigger')").fetchall()
    if version < 10 and extras:
        raise ValueError("state database contains unsupported views or triggers")
    allowed_triggers = {
        "audit_events_no_update": "create trigger audit_events_no_update before update on audit_events begin select raise(abort, 'audit events are append-only'); end",
        "audit_events_no_delete": "create trigger audit_events_no_delete before delete on audit_events begin select raise(abort, 'audit events are append-only'); end",
    }
    if version >= 11:
        allowed_triggers.update({
            "provenance_baselines_no_update": "create trigger provenance_baselines_no_update before update on provenance_baselines begin select raise(abort, 'provenance records are immutable'); end",
            "provenance_baselines_no_delete": "create trigger provenance_baselines_no_delete before delete on provenance_baselines begin select raise(abort, 'provenance records are immutable'); end",
            "staged_candidate_provenance_no_update": "create trigger staged_candidate_provenance_no_update before update on staged_candidate_provenance begin select raise(abort, 'provenance records are immutable'); end",
            "staged_candidate_provenance_no_delete": "create trigger staged_candidate_provenance_no_delete before delete on staged_candidate_provenance begin select raise(abort, 'provenance records are immutable'); end",
        })
    if version >= 12:
        allowed_triggers.update({
            "release_window_inputs_no_update": "create trigger release_window_inputs_no_update before update on release_window_inputs begin select raise(abort, 'release-window inputs are immutable'); end",
            "release_window_inputs_no_delete": "create trigger release_window_inputs_no_delete before delete on release_window_inputs begin select raise(abort, 'release-window inputs are immutable'); end",
        })
    if version >= 13:
        allowed_triggers.update({
            "provenance_parks_no_update": "create trigger provenance_parks_no_update before update on provenance_parks begin select raise(abort, 'provenance parks are immutable'); end",
            "provenance_parks_no_delete": "create trigger provenance_parks_no_delete before delete on provenance_parks begin select raise(abort, 'provenance parks are immutable'); end",
        })
    if version >= 14:
        allowed_triggers.update({
            "provenance_park_resolutions_no_update": "create trigger provenance_park_resolutions_no_update before update on provenance_park_resolutions begin select raise(abort, 'provenance park resolutions are immutable'); end",
            "provenance_park_resolutions_no_delete": "create trigger provenance_park_resolutions_no_delete before delete on provenance_park_resolutions begin select raise(abort, 'provenance park resolutions are immutable'); end",
        })
    if version >= 15:
        allowed_triggers.update({
            "approval_authorizations_no_update": "create trigger approval_authorizations_no_update before update on approval_authorizations begin select raise(abort, 'approval authorizations are immutable'); end",
            "approval_authorizations_no_delete": "create trigger approval_authorizations_no_delete before delete on approval_authorizations begin select raise(abort, 'approval authorizations are immutable'); end",
        })
    if version >= 16:
        allowed_triggers.update({
            "test_weakening_comparisons_no_update": "create trigger test_weakening_comparisons_no_update before update on test_weakening_comparisons begin select raise(abort, 'weakening comparisons are immutable'); end",
            "test_weakening_comparisons_no_delete": "create trigger test_weakening_comparisons_no_delete before delete on test_weakening_comparisons begin select raise(abort, 'weakening comparisons are immutable'); end",
            "plan_weakening_comparisons_no_update": "create trigger plan_weakening_comparisons_no_update before update on plan_weakening_comparisons begin select raise(abort, 'plan comparison bindings are immutable'); end",
            "plan_weakening_comparisons_no_delete": "create trigger plan_weakening_comparisons_no_delete before delete on plan_weakening_comparisons begin select raise(abort, 'plan comparison bindings are immutable'); end",
            "test_weakening_authorizations_no_update": "create trigger test_weakening_authorizations_no_update before update on test_weakening_authorizations begin select raise(abort, 'weakening authorizations are immutable'); end",
            "test_weakening_authorizations_no_delete": "create trigger test_weakening_authorizations_no_delete before delete on test_weakening_authorizations begin select raise(abort, 'weakening authorizations are immutable'); end",
            "promotion_test_weakening_authorizations_no_update": "create trigger promotion_test_weakening_authorizations_no_update before update on promotion_test_weakening_authorizations begin select raise(abort, 'promotion weakening proofs are immutable'); end",
            "promotion_test_weakening_authorizations_no_delete": "create trigger promotion_test_weakening_authorizations_no_delete before delete on promotion_test_weakening_authorizations begin select raise(abort, 'promotion weakening proofs are immutable'); end",
        })
    if version >= 17:
        allowed_triggers.update({
            "run_attempt_starts_no_update": "create trigger run_attempt_starts_no_update before update on run_attempt_starts begin select raise(abort, 'attempt starts are immutable'); end",
            "run_attempt_starts_no_delete": "create trigger run_attempt_starts_no_delete before delete on run_attempt_starts begin select raise(abort, 'attempt starts are immutable'); end",
            "run_attempt_outcomes_no_update": "create trigger run_attempt_outcomes_no_update before update on run_attempt_outcomes begin select raise(abort, 'attempt outcomes are immutable'); end",
            "run_attempt_outcomes_no_delete": "create trigger run_attempt_outcomes_no_delete before delete on run_attempt_outcomes begin select raise(abort, 'attempt outcomes are immutable'); end",
        })
    if version >= 18:
        allowed_triggers.update({
            "trunk_candidate_inputs_no_update": "create trigger trunk_candidate_inputs_no_update before update on trunk_candidate_inputs begin select raise(abort, 'trunk candidate inputs are immutable'); end",
            "trunk_candidate_inputs_no_delete": "create trigger trunk_candidate_inputs_no_delete before delete on trunk_candidate_inputs begin select raise(abort, 'trunk candidate inputs are immutable'); end",
            "trunk_candidates_no_update": "create trigger trunk_candidates_no_update before update on trunk_candidates begin select raise(abort, 'trunk candidates are immutable'); end",
            "trunk_candidates_no_delete": "create trigger trunk_candidates_no_delete before delete on trunk_candidates begin select raise(abort, 'trunk candidates are immutable'); end",
            "trunk_candidate_plan_bindings_no_update": "create trigger trunk_candidate_plan_bindings_no_update before update on trunk_candidate_plan_bindings begin select raise(abort, 'trunk candidate plan bindings are immutable'); end",
            "trunk_candidate_plan_bindings_no_delete": "create trigger trunk_candidate_plan_bindings_no_delete before delete on trunk_candidate_plan_bindings begin select raise(abort, 'trunk candidate plan bindings are immutable'); end",
            "trunk_candidate_failures_no_update": "create trigger trunk_candidate_failures_no_update before update on trunk_candidate_failures begin select raise(abort, 'trunk candidate failures are immutable'); end",
            "trunk_candidate_failures_no_delete": "create trigger trunk_candidate_failures_no_delete before delete on trunk_candidate_failures begin select raise(abort, 'trunk candidate failures are immutable'); end",
        })
    if version >= 19:
        allowed_triggers.update(_schema_triggers(*_SCHEMA19_TRIGGER_PREFIXES))
    if version >= 20:
        allowed_triggers.update(_schema_triggers(*_SCHEMA20_TRIGGER_PREFIXES))
    if version >= 21:
        allowed_triggers.update(_schema_triggers(*_SCHEMA21_TRIGGER_PREFIXES))
    if version >= 22:
        allowed_triggers.update(_schema_triggers(*_SCHEMA22_TRIGGER_PREFIXES))
    if version >= 10 and (any(item["type"] != "trigger" or item["name"] not in allowed_triggers or _normalize_table_sql(item["sql"]) != allowed_triggers[item["name"]] for item in extras) or {item["name"] for item in extras} != set(allowed_triggers)):
        raise ValueError("state database contains unsupported views or triggers")


def _migration_step(connection, version, migration_start=None):
    """Apply exactly one ordered schema transition inside the caller's transaction."""
    if version == 2:
        connection.execute(TASKS.format(name="tasks_v3"))
        connection.execute("INSERT INTO tasks_v3 SELECT * FROM tasks")
        connection.execute("DROP TABLE tasks")
        connection.execute("ALTER TABLE tasks_v3 RENAME TO tasks")
    elif version == 5:
        # Earlier schemas grew by additive tables. CREATE IF NOT EXISTS preserves all
        # records while bringing supported legacy stores to the schema-6 shape.
        connection.execute(TASKS.format(name="tasks_v3"))
        connection.execute("INSERT INTO tasks_v3 SELECT * FROM tasks")
        connection.execute("DROP TABLE tasks")
        connection.execute("ALTER TABLE tasks_v3 RENAME TO tasks")
        _create_schema_v7(connection)
    elif version == 6:
        connection.execute("CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, name TEXT NOT NULL)")
        start = version if migration_start is None else migration_start
        connection.executemany(
            "INSERT INTO schema_migrations(version, name) VALUES (?, ?)",
            [(target, MIGRATION_NAMES[target - 1]) for target in range(start + 1, version + 2)],
        )
    elif version == 7:
        operation_ddl = next(
            statement for statement in SCHEMA_V8.split(";")
            if statement.strip().startswith("CREATE TABLE IF NOT EXISTS operations")
        )
        connection.execute(operation_ddl)
        connection.execute(
            "INSERT INTO schema_migrations(version, name) VALUES (8, ?)",
            (MIGRATION_NAMES[7],),
        )
    elif version == 8:
        connection.execute("ALTER TABLE operations ADD COLUMN idempotency_key TEXT")
        connection.execute(
            "CREATE UNIQUE INDEX operations_idempotency_key_unique "
            "ON operations(idempotency_key) WHERE idempotency_key IS NOT NULL"
        )
        connection.execute(
            "INSERT INTO schema_migrations(version, name) VALUES (9, ?)",
            (MIGRATION_NAMES[8],),
        )
    elif version == 9:
        for statement in _schema_statements(SCHEMA):
            if statement.strip().startswith(("CREATE TABLE IF NOT EXISTS audit_events", "CREATE TRIGGER audit_events_")):
                connection.execute(statement)
        connection.execute("INSERT INTO schema_migrations(version, name) VALUES (10, ?)", (MIGRATION_NAMES[9],))
    elif version == 10:
        for statement in _schema_statements(SCHEMA):
            if statement.strip().startswith((
                "CREATE TABLE IF NOT EXISTS release_windows",
                "CREATE UNIQUE INDEX release_windows_one_active_authority_target",
                "CREATE TABLE IF NOT EXISTS provenance_baselines",
                "CREATE TABLE IF NOT EXISTS staged_candidate_provenance",
                "CREATE TRIGGER provenance_baselines_",
                "CREATE TRIGGER staged_candidate_provenance_",
            )):
                connection.execute(statement)
        connection.execute("INSERT INTO schema_migrations(version, name) VALUES (11, ?)", (MIGRATION_NAMES[10],))
    elif version == 11:
        for statement in _schema_statements(SCHEMA):
            if statement.strip().startswith((
                "CREATE TABLE IF NOT EXISTS release_window_inputs",
                "CREATE TABLE IF NOT EXISTS provenance_active_baselines",
                "CREATE TRIGGER release_window_inputs_",
            )):
                connection.execute(statement)
        connection.execute("INSERT INTO schema_migrations(version, name) VALUES (12, ?)", (MIGRATION_NAMES[11],))
    elif version == 12:
        for statement in _schema_statements(SCHEMA):
            if statement.strip().startswith((
                "CREATE TABLE IF NOT EXISTS provenance_parks",
                "CREATE INDEX provenance_parks_target",
                "CREATE TRIGGER provenance_parks_",
            )):
                connection.execute(statement)
        connection.execute("INSERT INTO schema_migrations(version, name) VALUES (13, ?)", (MIGRATION_NAMES[12],))
    elif version == 13:
        for statement in _schema_statements(SCHEMA):
            if statement.strip().startswith((
                "CREATE TABLE IF NOT EXISTS provenance_park_resolutions",
                "CREATE INDEX provenance_park_resolutions_target",
                "CREATE TRIGGER provenance_park_resolutions_",
            )):
                connection.execute(statement)
        connection.execute("INSERT INTO schema_migrations(version, name) VALUES (14, ?)", (MIGRATION_NAMES[13],))
    elif version == 14:
        # Rebuild promotions so the proof relation is explicit and a CI receipt
        # is nullable only for the new, separately typed approval authorization.
        # Existing promotions retain their receipt IDs and become ci-receipt rows.
        promotion_sql = next(
            statement for statement in _schema_statements(SCHEMA)
            if statement.strip().startswith("CREATE TABLE IF NOT EXISTS promotions")
        ).replace("CREATE TABLE IF NOT EXISTS promotions", "CREATE TABLE promotions_v15", 1)
        connection.execute(promotion_sql)
        connection.execute(
            "INSERT INTO promotions_v15(id,batch,gate,plan_id,receipt_id,proof_kind,proof_id,candidate_id,approvals,authority,repository,target,old,new,tree,parents,sources,state,observed,resolution,record_id,record,created,finished) "
            "SELECT id,batch,gate,plan_id,receipt_id,'ci-receipt',receipt_id,candidate_id,approvals,authority,repository,target,old,new,tree,parents,sources,state,observed,resolution,record_id,record,created,finished FROM promotions"
        )
        connection.execute("DROP TABLE promotions")
        connection.execute("ALTER TABLE promotions_v15 RENAME TO promotions")
        connection.execute("ALTER TABLE approvals ADD COLUMN identity_kind TEXT NOT NULL DEFAULT 'legacy-label'")
        for statement in _schema_statements(SCHEMA):
            if statement.strip().startswith((
                "CREATE TABLE IF NOT EXISTS approval_authorizations",
                "CREATE TRIGGER approval_authorizations_",
            )):
                connection.execute(statement)
        connection.execute("INSERT INTO schema_migrations(version, name) VALUES (15, ?)", (MIGRATION_NAMES[14],))
    elif version == 15:
        for statement in _schema_statements(SCHEMA):
            if statement.strip().startswith((
                "CREATE TABLE IF NOT EXISTS test_weakening_comparisons",
                "CREATE TRIGGER test_weakening_comparisons_",
                "CREATE TABLE IF NOT EXISTS plan_weakening_comparisons",
                "CREATE TRIGGER plan_weakening_comparisons_",
                "CREATE TABLE IF NOT EXISTS test_weakening_approvals",
                "CREATE TABLE IF NOT EXISTS test_weakening_authorizations",
                "CREATE TRIGGER test_weakening_authorizations_",
                "CREATE TABLE IF NOT EXISTS promotion_test_weakening_authorizations",
                "CREATE TRIGGER promotion_test_weakening_authorizations_",
            )):
                connection.execute(statement)
        connection.execute("INSERT INTO schema_migrations(version, name) VALUES (16, ?)", (MIGRATION_NAMES[15],))
    elif version == 16:
        for statement in _schema_statements(SCHEMA):
            if statement.strip().startswith((
                "CREATE TABLE IF NOT EXISTS run_attempt_starts",
                "CREATE TABLE IF NOT EXISTS run_attempt_outcomes",
                "CREATE TRIGGER run_attempt_",
            )):
                connection.execute(statement)
        connection.execute("INSERT INTO schema_migrations(version, name) VALUES (17, ?)", (MIGRATION_NAMES[16],))
    elif version == 17:
        for statement in _schema_statements(SCHEMA):
            if statement.strip().startswith((
                "CREATE TABLE IF NOT EXISTS trunk_candidate_inputs",
                "CREATE TABLE IF NOT EXISTS trunk_candidates",
                "CREATE TABLE IF NOT EXISTS trunk_candidate_plan_bindings",
                "CREATE TABLE IF NOT EXISTS trunk_candidate_failures",
                "CREATE INDEX trunk_candidates_target",
                "CREATE TRIGGER trunk_candidate_",
                "CREATE TRIGGER trunk_candidates_",
                "CREATE TRIGGER trunk_candidate_plan_bindings_",
                "CREATE TRIGGER trunk_candidate_failures_",
            )):
                connection.execute(statement)
        connection.execute("INSERT INTO schema_migrations(version, name) VALUES (18, ?)", (MIGRATION_NAMES[17],))
    elif version == 18:
        for statement in _schema_statements(SCHEMA):
            if statement.strip().startswith(tuple(f"CREATE TABLE IF NOT EXISTS {name}(" for name in SCHEMA_TABLES_V19 - SCHEMA_TABLES_V18)
                                            + tuple("CREATE TRIGGER " + prefix for prefix in _SCHEMA19_TRIGGER_PREFIXES)
                                            + ("CREATE UNIQUE INDEX lane_ready_open ",)):
                connection.execute(statement)
        connection.execute("INSERT INTO schema_migrations(version, name) VALUES (19, ?)", (MIGRATION_NAMES[18],))
    elif version == 19:
        for statement in _schema_statements(SCHEMA):
            if statement.strip().startswith(tuple(f"CREATE TABLE IF NOT EXISTS {name}(" for name in SCHEMA_TABLES_V20 - SCHEMA_TABLES_V19)
                                            + tuple("CREATE TRIGGER " + prefix for prefix in _SCHEMA20_TRIGGER_PREFIXES)):
                connection.execute(statement)
        connection.execute("INSERT INTO schema_migrations(version, name) VALUES (20, ?)", (MIGRATION_NAMES[19],))
    elif version == 20:
        for statement in _schema_statements(SCHEMA):
            if statement.strip().startswith(tuple(f"CREATE TABLE IF NOT EXISTS {name}(" for name in SCHEMA_TABLES_V21 - SCHEMA_TABLES_V20)
                                            + tuple("CREATE TRIGGER " + prefix for prefix in _SCHEMA21_TRIGGER_PREFIXES)
                                            + tuple(f"CREATE UNIQUE INDEX {name} " for name in _SCHEMA21_INDEXES)):
                connection.execute(statement)
        connection.execute("INSERT INTO schema_migrations(version, name) VALUES (21, ?)", (MIGRATION_NAMES[20],))
    elif version == 21:
        for statement in _schema_statements(SCHEMA):
            if statement.strip().startswith(tuple(f"CREATE TABLE IF NOT EXISTS {name}(" for name in SCHEMA_TABLES - SCHEMA_TABLES_V21)
                                            + tuple("CREATE TRIGGER " + prefix for prefix in _SCHEMA22_TRIGGER_PREFIXES)
                                            + tuple(f"CREATE UNIQUE INDEX {name} " for name in _SCHEMA22_INDEXES)):
                connection.execute(statement)
        connection.execute("INSERT INTO schema_migrations(version, name) VALUES (22, ?)", (MIGRATION_NAMES[21],))
    violations = connection.execute("PRAGMA foreign_key_check").fetchall()
    if violations:
        raise ValueError(f"state database migration from schema {version} found foreign key violations")
    connection.execute("UPDATE schema_version SET version = ?", (version + 1,))
    value = connection.execute("SELECT version FROM schema_version").fetchone()[0]
    if value != version + 1:
        raise ValueError("state database migration version postcondition failed")


def _validate_database(connection, allow_new=False):
    version = _read_schema_version(connection, allow_new=allow_new)
    if version is not None:
        tables = _tables(connection)
        required = {"schema_version", "requests", "leases", "batches", "lanes", "tasks", "dependencies", "resolutions", "candidates", "stage_resolutions"}
        if version >= 2:
            required.update({"trusted_policies", "release_candidates", "plans", "runs", "evidence", "receipts"})
        if version >= 6:
            required.update(SCHEMA_TABLES if version >= 22 else SCHEMA_TABLES_V21 if version == 21 else SCHEMA_TABLES_V20 if version == 20 else SCHEMA_TABLES_V19 if version == 19 else SCHEMA_TABLES_V18 if version == 18 else SCHEMA_TABLES_V17 if version == 17 else SCHEMA_TABLES_V16 if version == 16 else SCHEMA_TABLES_V15 if version == 15 else SCHEMA_TABLES_V14 if version == 14 else SCHEMA_TABLES_V13 if version == 13 else SCHEMA_TABLES_V12 if version == 12 else SCHEMA_TABLES_V11 if version == 11 else SCHEMA_TABLES_V10 if version == 10 else SCHEMA_TABLES_V9 if version == 9 else SCHEMA_TABLES_V7)
        if version >= 7:
            required.add("schema_migrations")
        if version >= 8:
            required.add("operations")
        if version >= 10:
            required.add("audit_events")
        if version >= 11:
            required.update({"release_windows", "provenance_baselines", "staged_candidate_provenance"})
        if version >= 12:
            required.add("release_window_inputs")
        if version >= 13:
            required.add("provenance_parks")
        if version >= 14:
            required.add("provenance_park_resolutions")
        if version >= 15:
            required.add("approval_authorizations")
        if version >= 16:
            required.update({"test_weakening_comparisons", "plan_weakening_comparisons", "test_weakening_approvals", "test_weakening_authorizations", "promotion_test_weakening_authorizations"})
        missing = required - tables
        if missing:
            raise ValueError(f"state database schema {version} is missing required tables: {', '.join(sorted(missing))}")
        if version >= 6:
            _validate_current_table_shape(connection, version)
        if version >= 9:
            index = connection.execute(
                "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'operations_idempotency_key_unique'"
            ).fetchone()
            expected_index = _normalize_table_sql(
                "CREATE UNIQUE INDEX operations_idempotency_key_unique "
                "ON operations(idempotency_key) WHERE idempotency_key IS NOT NULL"
            )
            if index is None or _normalize_table_sql(index["sql"]) != expected_index:
                raise ValueError("state database idempotency key index is missing or malformed")
        if version >= 11:
            index = connection.execute(
                "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'release_windows_one_active_authority_target'"
            ).fetchone()
            expected_index = _normalize_table_sql(
                "CREATE UNIQUE INDEX release_windows_one_active_authority_target "
                "ON release_windows(authority, target) "
                "WHERE state IN ('open', 'parked', 'closing', 'ambiguous')"
            )
            if index is None or _normalize_table_sql(index["sql"]) != expected_index:
                raise ValueError("state database active release-window index is missing or malformed")
        if version >= 13:
            index = connection.execute(
                "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'provenance_parks_target'"
            ).fetchone()
            expected_index = _normalize_table_sql(
                "CREATE INDEX provenance_parks_target ON provenance_parks(authority, target_ref, created)"
            )
            if index is None or _normalize_table_sql(index["sql"]) != expected_index:
                raise ValueError("state database provenance park target index is missing or malformed")
        if version >= 14:
            index = connection.execute(
                "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'provenance_park_resolutions_target'"
            ).fetchone()
            expected_index = _normalize_table_sql(
                "CREATE INDEX provenance_park_resolutions_target ON provenance_park_resolutions(authority, target_ref, created)"
            )
            if index is None or _normalize_table_sql(index["sql"]) != expected_index:
                raise ValueError("state database reviewed provenance resolution index is missing or malformed")
        if version >= 19:
            index = connection.execute(
                "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'lane_ready_open'"
            ).fetchone()
            expected_index = _normalize_table_sql(next(
                statement.strip().rstrip(";") for statement in _schema_statements(SCHEMA)
                if statement.strip().startswith("CREATE UNIQUE INDEX lane_ready_open ")
            ))
            if index is None or _normalize_table_sql(index["sql"]) != expected_index:
                raise ValueError("state database lane readiness index is missing or malformed")
        if version >= 21:
            for name in _SCHEMA21_INDEXES:
                index = connection.execute("SELECT sql FROM sqlite_master WHERE type = 'index' AND name = ?", (name,)).fetchone()
                expected_index = _normalize_table_sql(next(
                    statement.strip().rstrip(";") for statement in _schema_statements(SCHEMA)
                    if statement.strip().startswith(f"CREATE UNIQUE INDEX {name} ")
                ))
                if index is None or _normalize_table_sql(index["sql"]) != expected_index:
                    raise ValueError(f"state database managed-lane index {name} is missing or malformed")
        if version >= 22:
            for name in _SCHEMA22_INDEXES:
                index = connection.execute("SELECT sql FROM sqlite_master WHERE type = 'index' AND name = ?", (name,)).fetchone()
                expected_index = _normalize_table_sql(next(
                    statement.strip().rstrip(";") for statement in _schema_statements(SCHEMA)
                    if statement.strip().startswith(f"CREATE UNIQUE INDEX {name} ")
                ))
                if index is None or _normalize_table_sql(index["sql"]) != expected_index:
                    raise ValueError(f"state database lane group index {name} is missing or malformed")
        violations = connection.execute("PRAGMA foreign_key_check").fetchall()
        if violations:
            raise ValueError("state database has foreign key violations")
        if version >= 7:
            columns = connection.execute("PRAGMA table_info(schema_migrations)").fetchall()
            if (len(columns) != 2 or columns[0]["name"] != "version" or columns[0]["type"].upper() != "INTEGER" or columns[0]["pk"] != 1
                    or columns[1]["name"] != "name" or columns[1]["type"].upper() != "TEXT" or columns[1]["notnull"] != 1):
                raise ValueError("state database migration ledger is malformed")
            entries = connection.execute("SELECT version, name FROM schema_migrations ORDER BY version").fetchall()
            versions = [entry["version"] for entry in entries]
            if not entries:
                raise ValueError("state database migration ledger is empty")
            initialized_directly = versions == [version] and entries[0]["name"] == f"initialize-schema-{version}"
            legacy_schema7_init = (
                versions == list(range(7, version + 1))
                and entries[0]["version"] == 7
                and entries[0]["name"] == "initialize-schema-7"
            )
            legacy_schema8_init = (
                versions == list(range(8, version + 1))
                and entries[0]["version"] == 8
                and entries[0]["name"] == "initialize-schema-8"
            )
            legacy_schema9_init = (
                versions == list(range(9, version + 1))
                and entries[0]["version"] == 9
                and entries[0]["name"] == "initialize-schema-9"
            )
            legacy_schema10_init = (
                versions == list(range(10, version + 1))
                and entries[0]["version"] == 10
                and entries[0]["name"] == "initialize-schema-10"
            )
            legacy_schema11_init = (
                versions == list(range(11, version + 1))
                and entries[0]["version"] == 11
                and entries[0]["name"] == "initialize-schema-11"
            )
            legacy_schema12_init = (
                versions == list(range(12, version + 1))
                and entries[0]["version"] == 12
                and entries[0]["name"] == "initialize-schema-12"
            )
            legacy_schema13_init = (
                versions == list(range(13, version + 1))
                and entries[0]["version"] == 13
                and entries[0]["name"] == "initialize-schema-13"
            )
            legacy_schema14_init = (
                versions == list(range(14, version + 1))
                and entries[0]["version"] == 14
                and entries[0]["name"] == "initialize-schema-14"
            )
            legacy_schema15_init = (
                versions == list(range(15, version + 1))
                and entries[0]["version"] == 15
                and entries[0]["name"] == "initialize-schema-15"
            )
            legacy_schema16_init = (
                versions == list(range(16, version + 1))
                and entries[0]["version"] == 16
                and entries[0]["name"] == "initialize-schema-16"
            )
            legacy_schema17_init = (
                versions == list(range(17, version + 1))
                and entries[0]["version"] == 17
                and entries[0]["name"] == "initialize-schema-17"
            )
            legacy_schema18_init = (
                versions == list(range(18, version + 1))
                and entries[0]["version"] == 18
                and entries[0]["name"] == "initialize-schema-18"
            )
            legacy_schema20_init = (
                versions == list(range(20, version + 1))
                and entries[0]["version"] == 20
                and entries[0]["name"] == "initialize-schema-20"
            )
            legacy_schema21_init = (
                versions == list(range(21, version + 1))
                and entries[0]["version"] == 21
                and entries[0]["name"] == "initialize-schema-21"
            )
            legacy_schema19_init = (
                versions == list(range(19, version + 1))
                and entries[0]["version"] == 19
                and entries[0]["name"] == "initialize-schema-19"
            )
            if not initialized_directly and not legacy_schema21_init and not legacy_schema20_init and not legacy_schema19_init and not legacy_schema18_init and not legacy_schema7_init and not legacy_schema8_init and not legacy_schema9_init and not legacy_schema10_init and not legacy_schema11_init and not legacy_schema12_init and not legacy_schema13_init and not legacy_schema14_init and not legacy_schema15_init and not legacy_schema16_init and not legacy_schema17_init and versions != list(range(versions[0], version + 1)):
                raise ValueError("state database migration ledger is incomplete")
            if any(
                entry["name"] != (
                    f"initialize-schema-{version}" if initialized_directly
                    else "initialize-schema-7" if legacy_schema7_init and entry["version"] == 7
                    else "initialize-schema-8" if legacy_schema8_init and entry["version"] == 8
                    else "initialize-schema-9" if legacy_schema9_init and entry["version"] == 9
                    else "initialize-schema-10" if legacy_schema10_init and entry["version"] == 10
                    else "initialize-schema-11" if legacy_schema11_init and entry["version"] == 11
                    else "initialize-schema-12" if legacy_schema12_init and entry["version"] == 12
                    else "initialize-schema-13" if legacy_schema13_init and entry["version"] == 13
                    else "initialize-schema-14" if legacy_schema14_init and entry["version"] == 14
                    else "initialize-schema-15" if legacy_schema15_init and entry["version"] == 15
                    else "initialize-schema-16" if legacy_schema16_init and entry["version"] == 16
                    else "initialize-schema-17" if legacy_schema17_init and entry["version"] == 17
                    else "initialize-schema-18" if legacy_schema18_init and entry["version"] == 18
                    else "initialize-schema-19" if legacy_schema19_init and entry["version"] == 19
                    else "initialize-schema-20" if legacy_schema20_init and entry["version"] == 20
                    else "initialize-schema-21" if legacy_schema21_init and entry["version"] == 21
                    else MIGRATION_NAMES.get(entry["version"] - 1)
                )
                for entry in entries
            ):
                raise ValueError("state database migration ledger contains an unknown step")
    return version


def migration_preview(path):
    """Read-only deterministic report of the supported migration path."""
    source = migrations.readonly_connection(path)
    try:
        version = _validate_database(source)
        input_digest = migrations.logical_digest(source)
        if version == SCHEMA_VERSION:
            return {"from_version": version, "to_version": version, "steps": [], "input_digest": input_digest, "output_digest": input_digest}
        memory = sqlite3.connect(":memory:", isolation_level=None)
        memory.row_factory = sqlite3.Row
        try:
            source.backup(memory)
            while version < SCHEMA_VERSION:
                memory.execute("BEGIN IMMEDIATE")
                try:
                    _migration_step(memory, version, migration_start=_read_schema_version(source))
                    memory.execute("COMMIT")
                except BaseException:
                    memory.execute("ROLLBACK")
                    raise
                version += 1
            _validate_database(memory)
            integrity = memory.execute("PRAGMA integrity_check").fetchone()
            if integrity is None or integrity[0] != "ok":
                raise ValueError("migrated state database failed integrity check")
            return {
                "from_version": _read_schema_version(source),
                "to_version": SCHEMA_VERSION,
                "steps": list(range(_read_schema_version(source), SCHEMA_VERSION)),
                "input_digest": input_digest,
                "output_digest": migrations.logical_digest(memory),
            }
        finally:
            memory.close()
    finally:
        source.close()


def request_digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")).hexdigest()


class Store:
    def __init__(self, path, clock=None, _migration_hook=None):
        self.clock = clock or time.time
        self._operation_lock = threading.RLock()
        self.path = str(path)
        database = str(path)
        self.connection = sqlite3.connect(database, timeout=30, isolation_level=None)
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA busy_timeout = 30000")
        self.connection.execute("PRAGMA foreign_keys = OFF")
        # Validate before journal-mode changes, DDL, or other persistent setup.
        try:
            probe = migrations.readonly_connection(database)
        except (sqlite3.OperationalError, FileNotFoundError):
            # A newly-created zero-byte file (or a missing path) is initialized below.
            if Path(database).exists() and Path(database).stat().st_size:
                self.connection.close()
                raise ValueError("state database is not a valid SQLite database") from None
            probe = None
        try:
            version = _validate_database(probe, allow_new=True) if probe is not None else None
            if version is not None and version < SCHEMA_VERSION:
                # The write reservation prevents another process changing the source
                # between the online backup and migration. Backup reads through a
                # separate connection so it never copies an uncommitted transaction.
                self.connection.execute("BEGIN IMMEDIATE")
                try:
                    current = _read_schema_version(self.connection)
                    if current != version:
                        raise ValueError("state database schema changed during migration setup")
                    digest = migrations.logical_digest(probe)
                    migrations.online_backup(probe, database, version, digest)
                    while version < SCHEMA_VERSION:
                        self.connection.execute("SAVEPOINT schema_step")
                        try:
                            _migration_step(self.connection, version, migration_start=_validate_database(probe))
                            if _migration_hook is not None:
                                _migration_hook("after-step", {"from_version": version, "to_version": version + 1})
                            self.connection.execute("RELEASE schema_step")
                        except BaseException:
                            self.connection.execute("ROLLBACK TO schema_step")
                            self.connection.execute("RELEASE schema_step")
                            raise
                        version += 1
                    _validate_database(self.connection)
                    integrity = self.connection.execute("PRAGMA integrity_check").fetchone()
                    if integrity is None or integrity[0] != "ok":
                        raise ValueError("migrated state database failed integrity check")
                    self.connection.execute("COMMIT")
                except BaseException:
                    self.connection.execute("ROLLBACK")
                    raise
            elif version is None:
                with self.transaction() as c:
                    _create_schema(c)
                    c.execute("CREATE TABLE IF NOT EXISTS schema_migrations(version INTEGER PRIMARY KEY, name TEXT NOT NULL)")
                    c.execute("INSERT INTO schema_migrations(version, name) VALUES (?, ?)", (SCHEMA_VERSION, INITIAL_SCHEMA_NAME))
                    c.execute("INSERT INTO schema_version(version) VALUES (?)", (SCHEMA_VERSION,))
            if _validate_database(self.connection) != SCHEMA_VERSION:
                raise ValueError("state database migration did not reach the current schema")
            integrity = self.connection.execute("PRAGMA integrity_check").fetchone()
            if integrity is None or integrity[0] != "ok":
                raise ValueError("state database failed integrity check")
            self.connection.execute("PRAGMA journal_mode = WAL")
            self.connection.execute("PRAGMA foreign_keys = ON")
            if self.connection.execute("PRAGMA foreign_key_check").fetchall():
                raise ValueError("state database has foreign key violations")
        except BaseException:
            self.connection.close()
            raise
        finally:
            if probe is not None:
                probe.close()

    def close(self):
        self.connection.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    @contextmanager
    def transaction(self):
        c = self.connection
        with self._operation_lock:
            c.execute("BEGIN IMMEDIATE")
            try:
                yield c
            except BaseException:
                c.execute("ROLLBACK")
                raise
            else:
                c.execute("COMMIT")

    def request(self, c, scope, key, value):
        digest = request_digest(value)
        row = c.execute("SELECT digest FROM requests WHERE scope = ? AND key = ?", (scope, key)).fetchone()
        if row is None:
            c.execute("INSERT INTO requests(scope, key, digest) VALUES (?, ?, ?)", (scope, key, digest))
            return False
        if row["digest"] != digest:
            raise RequestConflict(f"{scope} {key} was already recorded with different arguments")
        return True

    def acquire(self, resource, owner, seconds, *, admission_check=None):
        if not 0 < seconds <= 86400:
            raise ValueError("lease seconds must be between 1 and 86400")
        with self.transaction() as c:
            return self.acquire_in(c, resource, owner, seconds, admission_check=admission_check)

    def acquire_in(self, connection, resource, owner, seconds, *, admission_check=None):
        """Acquire a lease inside the caller's already-open Store transaction.

        The same collision, expiry, and admission checks as ``acquire`` apply;
        callers cannot select their own token or replace a live lease.
        """
        if connection is not self.connection or not connection.in_transaction:
            raise ValueError("transaction-scoped lease acquisition requires this Store's active transaction")
        if not 0 < seconds <= 86400:
            raise ValueError("lease seconds must be between 1 and 86400")
        now = self.clock()
        if admission_check is not None:
            admission_check(connection)
        row = connection.execute("SELECT owner, expires FROM leases WHERE resource = ?", (resource,)).fetchone()
        if row is not None and row["expires"] > now:
            raise LeaseHeld(f"lease {resource} is held by {row['owner']} until {row['expires']}")
        token = secrets.token_hex(16)
        connection.execute(
            "INSERT OR REPLACE INTO leases(resource, owner, token, acquired, expires) VALUES (?, ?, ?, ?, ?)",
            (resource, owner, token, now, now + seconds),
        )
        return {"resource": resource, "owner": owner, "token": token, "expires": now + seconds, "taken_over": row is not None}

    def check(self, c, lease):
        row = c.execute("SELECT owner, token, expires FROM leases WHERE resource = ?", (lease["resource"],)).fetchone()
        if (row is None or row["owner"] != lease["owner"] or row["token"] != lease["token"]
                or row["expires"] <= self.clock()):
            raise LeaseLost(f"lease {lease['resource']} is no longer owned by {lease['owner']}")
        permit = lease.get("_release_permit")
        if permit is not None:
            from . import release_windows
            if c.in_transaction:
                release_windows.require_write_admission(self, permit.authority, permit, connection=c)
            else:
                with self.transaction() as connection:
                    release_windows.require_write_admission(self, permit.authority, permit, connection=connection)

    def renew_in(self, connection, lease, seconds, deadline):
        """Renew an exact, live lease without passing its immutable deadline."""
        if connection is not self.connection or not connection.in_transaction:
            raise ValueError("transaction-scoped lease renewal requires this Store's active transaction")
        if type(seconds) is not int or not 0 < seconds <= 86400:
            raise ValueError("lease seconds must be between 1 and 86400")
        now = self.clock()
        if type(deadline) not in (int, float) or deadline <= now:
            raise LeaseLost(f"lease {lease['resource']} reached its operation deadline")
        row = connection.execute(
            "SELECT owner, token, expires FROM leases WHERE resource = ?", (lease["resource"],),
        ).fetchone()
        if (row is None or row["owner"] != lease["owner"] or row["token"] != lease["token"]
                or row["expires"] <= now):
            raise LeaseLost(f"lease {lease['resource']} is no longer owned by {lease['owner']}")
        expires = min(now + seconds, deadline)
        connection.execute(
            "UPDATE leases SET expires = ? WHERE resource = ? AND owner = ? AND token = ? AND expires > ?",
            (expires, lease["resource"], lease["owner"], lease["token"], now),
        )
        return {**lease, "expires": expires}

    def release(self, lease):
        with self.transaction() as c:
            deleted = c.execute("DELETE FROM leases WHERE resource = ? AND token = ?", (lease["resource"], lease["token"])).rowcount
        if not deleted:
            raise LeaseLost(f"lease {lease['resource']} is no longer owned by {lease['owner']}; release refused")

    def acquire_set(self, groups, owner, seconds):
        if not 0 < seconds <= 86400:
            raise ValueError("lease seconds must be between 1 and 86400")
        with self.transaction() as c:
            now = self.clock()
            chosen = []
            for group in groups:
                for resource in group:
                    row = c.execute("SELECT expires FROM leases WHERE resource = ?", (resource,)).fetchone()
                    if row is None or row["expires"] <= now:
                        chosen.append(resource)
                        break
                else:
                    return None
            leases = []
            for resource in chosen:
                token = secrets.token_hex(16)
                c.execute("INSERT OR REPLACE INTO leases(resource, owner, token, acquired, expires) VALUES (?, ?, ?, ?, ?)", (resource, owner, token, now, now + seconds))
                leases.append({"resource": resource, "owner": owner, "token": token, "expires": now + seconds, "taken_over": False})
            return leases
