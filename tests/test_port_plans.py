import json
import os
import signal
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from starlings import batches, check_adapter, promotion, provenance, runner, upstream, verifier
from starlings.batches import Failure
from starlings.service import AuthorityContext, AuthorityService, ModeConfiguration, Request

from fixtures import git
from test_verifier import VerifierCase, call, ok


def plan(groups):
    value = {
        "schema": 1,
        "kind": "check-port-plan",
        "status": "supported",
        "candidate_id": "candidate:" + "a" * 64,
        "candidate_fingerprint": "a" * 64,
        "binding_fingerprint": "b" * 64,
        "base": "1" * 40,
        "head": "2" * 40,
        "groups": groups,
    }
    value["plan_fingerprint"] = check_adapter.plan_fingerprint(value)
    return value


def description(counts=(), port_version="1"):
    return {
        "schema": 1,
        "kind": "check-port-description",
        "status": "supported",
        "candidate_fingerprint": "a" * 64,
        "binding_fingerprint": "b" * 64,
        "port_version": port_version,
        "groups": [],
        "counts": list(counts),
    }


def port_source(groups, counts=(), behavior="normal"):
    return f'''#!/usr/bin/env python3
import hashlib, json, pathlib, sys, time
import subprocess
args = sys.argv[1:]
verb = args[0]
def option(name): return args[args.index(name) + 1]
candidate_fp = option("--candidate-fingerprint")
binding_fp = option("--binding-fingerprint")
counts = {counts!r}
groups = {groups!r}
behavior = {behavior!r}
if behavior == "timeout": time.sleep(10)
if behavior == "no_remote" and subprocess.check_output(["git", "remote"], text=True).strip(): raise SystemExit(3)
if verb == "describe":
    if behavior == "unsupported":
        print(json.dumps({{"schema":1,"kind":"check-port-description","status":"unsupported","candidate_fingerprint":candidate_fp,"binding_fingerprint":binding_fp,"reason":"inventory unavailable"}}))
        raise SystemExit(2)
    out = {{"schema":1,"kind":"check-port-description","status":"supported","candidate_fingerprint":candidate_fp,"binding_fingerprint":binding_fp,"port_version":"1","groups":[],"counts":counts}}
elif verb == "plan":
    out = {{"schema":1,"kind":"check-port-plan","status":"supported","candidate_id":option("--candidate-id"),"candidate_fingerprint":candidate_fp,"binding_fingerprint":binding_fp,"base":option("--base"),"head":option("--head"),"groups":groups}}
    if behavior == "nondeterministic":
        counter = pathlib.Path(".port-counter")
        value = int(counter.read_text()) + 1 if counter.exists() else 1
        counter.write_text(str(value))
        out["extensions"] = {{"sequence": value}}
    out["plan_fingerprint"] = hashlib.sha256(json.dumps(out,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()).hexdigest()
elif verb == "run":
    selected = [{{"id": group["id"], "status": "passed", "evidence": {{"source": "fixture", "path": "../../ordinary-data"}}}} for group in groups if group["status"] == "selected"]
    out = {{"schema":1,"kind":"check-port-evidence","status":"passed","candidate_id":option("--candidate-id"),"candidate_fingerprint":candidate_fp,"binding_fingerprint":binding_fp,"base":option("--base"),"head":option("--head"),"plan_fingerprint":option("--plan-fingerprint"),"checks":selected}}
else: raise SystemExit(3)
print(json.dumps(out,separators=(",",":")))
'''


def project_inventory_port_source():
    """Inventory real case files in each detached base/head project checkout."""
    return '''#!/usr/bin/env python3
import hashlib, json, pathlib, sys
args = sys.argv[1:]
verb = args[0]
def option(name): return args[args.index(name) + 1]
candidate_fp = option("--candidate-fingerprint")
binding_fp = option("--binding-fingerprint")
cases = sorted(pathlib.Path("tests/cases").glob("*.case"))
case_ids = [path.stem for path in cases]
counts = [{"id":"cases", "meaning":"discovered project check cases", "lower_is_weaker":True}]
if verb == "describe":
    out = {"schema":1,"kind":"check-port-description","status":"supported",
           "candidate_fingerprint":candidate_fp,"binding_fingerprint":binding_fp,
           "port_version":"fixture-1","groups":[{"id":"unit","steps":case_ids}],"counts":counts}
elif verb == "plan":
    steps = []
    for path in cases:
        state = path.read_text().strip()
        steps.append({"id":path.stem,"status":"selected" if state == "enabled" else "not_selected"})
    out = {"schema":1,"kind":"check-port-plan","status":"supported",
           "candidate_id":option("--candidate-id"),"candidate_fingerprint":candidate_fp,
           "binding_fingerprint":binding_fp,"base":option("--base"),"head":option("--head"),
           "groups":[{"id":"unit","status":"selected","steps":steps,"counts":{"cases":len(cases)}}]}
    out["plan_fingerprint"] = hashlib.sha256(json.dumps(out,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()).hexdigest()
elif verb == "run":
    out = {"schema":1,"kind":"check-port-evidence","status":"passed",
           "candidate_id":option("--candidate-id"),"candidate_fingerprint":candidate_fp,
           "binding_fingerprint":binding_fp,"base":option("--base"),"head":option("--head"),
           "plan_fingerprint":option("--plan-fingerprint"),"checks":[{"id":"unit","status":"passed"}]}
else:
    raise SystemExit(3)
print(json.dumps(out,separators=(",",":")))
'''


class PortPlanDiffTests(unittest.TestCase):
    def test_reports_removed_groups_steps_selection_and_count_decreases(self):
        declared = [{"id": "tests", "meaning": "discovered tests", "lower_is_weaker": True}]
        before = plan([
            {"id": "unit", "status": "selected", "steps": [{"id": "fast", "status": "selected"}, {"id": "slow", "status": "not_selected"}], "counts": {"tests": 10}},
            {"id": "integration", "status": "selected", "steps": []},
        ])
        after = plan([
            {"id": "unit", "status": "not_selected", "steps": [{"id": "fast", "status": "not_selected"}], "counts": {"tests": 7}},
            {"id": "smoke", "status": "selected", "steps": [{"id": "new", "status": "selected"}]},
        ])
        result = verifier.compare_port_plans(before, after, description(declared), description(declared))
        findings = {(item["kind"], item.get("id")) for item in result["changes"]}
        self.assertEqual(result["status"], "compared")
        self.assertTrue({
            ("group_disappeared", "integration"),
            ("group_added", "smoke"),
            ("group_selection_changed", "unit"),
            ("step_disappeared", "slow"),
            ("step_selection_changed", "fast"),
            ("count_decreased", "tests"),
        } <= findings)

    def test_additions_and_increases_are_not_decreases(self):
        declared = [{"id": "tests", "meaning": "discovered tests", "lower_is_weaker": True}]
        before = plan([{ "id": "unit", "status": "not_selected", "steps": [], "counts": {"tests": 2}}])
        after = plan([
            {"id": "unit", "status": "selected", "steps": [{"id": "new", "status": "selected"}], "counts": {"tests": 3}},
            {"id": "extra", "status": "selected", "steps": []},
        ])
        result = verifier.compare_port_plans(before, after, description(declared), description(declared))
        self.assertEqual(result["status"], "compared")
        self.assertTrue(all(change["direction"] != "decrease" for change in result["changes"]))
        self.assertIn("group_added", {change["kind"] for change in result["changes"]})
        self.assertIn("count_increased", {change["kind"] for change in result["changes"]})

    def test_missing_or_changed_count_semantics_are_unknown_not_zero(self):
        base_declaration = description([{"id": "tests", "meaning": "discovered tests", "lower_is_weaker": True}])
        before = plan([{ "id": "unit", "status": "selected", "steps": [], "counts": {"tests": 12}}])
        after = plan([{ "id": "unit", "status": "selected", "steps": []}])
        lost = verifier.compare_port_plans(before, after, base_declaration, description())
        self.assertEqual(lost["status"], "incomplete")
        finding = next(change for change in lost["changes"] if change["kind"] == "count_metric_exposure_lost")
        self.assertEqual(finding["direction"], "unknown")
        changed = verifier.compare_port_plans(
            before,
            plan([{ "id": "unit", "status": "selected", "steps": [], "counts": {"tests": 10}}]),
            base_declaration,
            description([{"id": "tests", "meaning": "assertion statements", "lower_is_weaker": True}]),
        )
        self.assertEqual(changed["status"], "incomplete")
        self.assertIn("count_metric_meaning_changed", {change["kind"] for change in changed["changes"]})


class PortPlanIntegrationTests(VerifierCase):
    def port_policy(self, timeout=5, task_scope="none"):
        from test_verifier import parse, render, standard_policy
        policy_data = parse(standard_policy()) | {"schema": 2}
        policy_data["port"] = {"schema": 1, "argv": ["python3", "checks/port.py"]}
        policy_data["limits"]["timeout_seconds"] = timeout
        if task_scope != "none":
            policy_data["gates"]["task"].update({"scope": task_scope, "checks": ["journey"]})
        return render(policy_data)

    def inventory_fixture(self, *, task_scope="none"):
        from test_verifier import parse, render
        policy_data = parse(self.port_policy(task_scope=task_scope))
        # These new inventory-only fixtures exercise the port independently of
        # the standard journey artifact contract retained by existing tests.
        policy_data["checks"]["journey"] = ["python3", "-c", "pass"]
        policy_data["artifacts"] = {}
        files = {
            "checks/port.py": project_inventory_port_source(),
            "tests/cases/one.case": "enabled\n",
            "tests/cases/optional.case": "disabled\n",
        }
        fixture = self.make(render(policy_data), files=files)
        self.ready(fixture)
        return fixture

    def approve_weakening(self, fixture, plan_result, review_ref="review:ordinary-removal"):
        with fixture.context() as ctx:
            mode = ModeConfiguration.bootstrap({
                "deploymentMode": "cooperative", "modeGeneration": "1",
                "modeConfigurationDigest": "sha256:" + "a" * 64,
            })
            service = AuthorityService(
                ctx, AuthorityContext(mode, "independent-reviewer", frozenset({"distinct_approver_role"})),
                fixture.authority,
            )
            return service.call(Request(
                "test_weakening.approve",
                {"candidateId": plan_result["candidate"]["id"], "comparisonId": plan_result["weakening_comparison_id"], "reviewRef": review_ref},
                {"expectedRef": plan_result["target"], "expectedHead": plan_result["candidate"]["commit"]},
                "ordinary-change-weakening-approval",
            ))

    def test_actual_project_check_addition_and_conditional_selection_are_ordinary(self):
        fixture = self.inventory_fixture()
        self.stage(fixture, {"tests/cases/two.case": "enabled\n"})
        added = self.plan(fixture)
        additions = [item for item in added["port_comparison"]["changes"] if item["direction"] == "addition"]
        self.assertTrue(additions)
        self.assertEqual(added["weakening_detection"], "compared")
        self.assertEqual(self.run_plan(fixture, added["plan_id"])["outcome"], "passed")

        fixture = self.inventory_fixture()
        self.stage(fixture, {"tests/cases/optional.case": "enabled\n"})
        conditional = self.plan(fixture)
        self.assertIn("step_selection_changed", {item["kind"] for item in conditional["port_comparison"]["changes"]})
        self.assertNotIn("decrease", {item["direction"] for item in conditional["port_comparison"]["changes"]})
        self.assertEqual(self.run_plan(fixture, conditional["plan_id"])["outcome"], "passed")

    def test_actual_project_check_removal_requires_independent_weakening_approval(self):
        fixture = self.inventory_fixture()
        ok(self, fixture.call("prepare", "b1", ["ledger"], str(fixture.authority)))
        task = ok(self, fixture.call("assign", "b1", "solo", "ledger", "worker-a", []))
        # The lane worktree is a real project checkout; remove one discovered case before its handoff.
        case_path = Path(task["worktree"]) / "tests/cases/one.case"
        case_path.unlink()
        git(task["worktree"], "add", "-A")
        git(task["worktree"], "commit", "--quiet", "-m", "remove ordinary check")
        head = git(task["worktree"], "rev-parse", "HEAD")
        ok(self, fixture.call("handoff", "b1", "solo", head, "review:remove-case", []))
        # Rebuild the staged candidate from the modified task head.
        ok(self, fixture.call("assemble", "b1", "ledger"))
        ok(self, fixture.call("freeze", "b1", "ledger"))
        ok(self, fixture.call("stage", "b1", ["ledger"]), "pending")
        planned = self.plan(fixture)
        self.assertIn("step_disappeared", {item["kind"] for item in planned["port_comparison"]["changes"]})
        blocked = self.run_plan(fixture, planned["plan_id"], expected="blocked")
        self.assertEqual(blocked.code, "test-weakening-approval")
        approved = self.approve_weakening(fixture, planned)
        self.assertTrue(approved.ok, approved.error)
        self.assertEqual(approved.data["principal_id"], "independent-reviewer")
        self.assertEqual(self.run_plan(fixture, planned["plan_id"])["outcome"], "passed")

    def test_candidate_binding_change_is_refused_without_retrust(self):
        fixture = self.inventory_fixture()
        with fixture.context() as ctx:
            before = ctx.store.connection.execute("SELECT digest FROM trusted_policies WHERE authority=?", (str(fixture.authority),)).fetchone()["digest"]
        self.stage(fixture, {"starlings.toml": fixture.project.joinpath("starlings.toml").read_text().replace('"checks/port.py"', '"checks/other-port.py"')})
        status, failure = call(fixture, verifier.plan, "b1", "staging")
        self.assertEqual(status, "blocked")
        self.assertEqual(failure.code, "untrusted-policy")
        self.assertIn("trusted [port] binding", failure.message)
        with fixture.context() as ctx:
            after = ctx.store.connection.execute("SELECT digest FROM trusted_policies WHERE authority=?", (str(fixture.authority),)).fetchone()["digest"]
        self.assertEqual(after, before)

    def test_assigned_task_candidate_may_change_a_test_file_and_run_its_gate(self):
        fixture = self.inventory_fixture(task_scope="full")
        ok(self, fixture.call("prepare", "b1", ["ledger"], str(fixture.authority)))
        work = ok(self, fixture.call("assign", "b1", "test-update", "ledger", "worker-test-update", []))
        head = fixture.work(work["worktree"], {"tests/cases/two.case": "enabled\n"}, "add scoped project test")
        ok(self, fixture.call("handoff", "b1", "test-update", head, "review:test-update", []))
        pending = ok(self, fixture.call("assemble", "b1", "ledger"), "pending")["pending"]
        planned = ok(self, call(fixture, verifier.plan, "b1", "task", candidate_id=pending["candidate_id"]))
        self.assertIn("tests/cases/two.case", planned["changed"])
        self.assertEqual(planned["checks"], ["journey"])
        self.assertTrue(any(item["direction"] == "addition" for item in planned["port_comparison"]["changes"]))
        self.assertEqual(self.run_plan(fixture, planned["plan_id"])["outcome"], "passed")

    def test_assigned_task_test_change_does_not_authorize_undeclared_task_content(self):
        fixture = self.inventory_fixture(task_scope="full")
        ok(self, fixture.call("prepare", "b1", ["ledger"], str(fixture.authority)))
        unrelated = ok(self, fixture.call("assign", "b1", "unrelated", "ledger", "worker-unrelated", []))
        test_task = ok(self, fixture.call("assign", "b1", "test-update", "ledger", "worker-test-update", []))
        unrelated_head = fixture.work(unrelated["worktree"], {"shared.txt": "unrelated content\n"}, "unrelated task change")
        ok(self, fixture.call("handoff", "b1", "unrelated", unrelated_head, "review:unrelated", []))
        fixture.work(test_task["worktree"], {"tests/cases/two.case": "enabled\n"}, "add scoped project test")
        git(test_task["worktree"], "merge", "--quiet", "--no-edit", unrelated_head)
        mixed_head = git(test_task["worktree"], "rev-parse", "HEAD")
        ok(self, fixture.call("handoff", "b1", "test-update", mixed_head, "review:mixed-task", []))
        first = ok(self, fixture.call("assemble", "b1", "ledger"), "pending")["pending"]
        first_plan = ok(self, call(fixture, verifier.plan, "b1", "task", candidate_id=first["candidate_id"]))
        first_run = self.run_plan(fixture, first_plan["plan_id"])
        ok(self, call(fixture, promotion.promote, first_plan["plan_id"], first_run["receipt_id"]))
        status, result = call(fixture, batches.assemble, "b1", "ledger")
        self.assertIn(status, ("pending", "parked"))
        parked = {item["task"]: item for item in result["parked"]}
        self.assertIn("test-update", parked, result)
        self.assertEqual(parked["test-update"]["kind"], "dependency")
        self.assertIn("'unrelated'", parked["test-update"]["reason"])

    def assert_no_plan_record(self, fixture):
        with fixture.context() as ctx:
            count = ctx.store.connection.execute("SELECT count(*) FROM plans").fetchone()[0]
        self.assertEqual(count, 0)

    def test_plan_runs_base_and_head_ports_with_identical_context_and_reports_diff(self):
        base_groups = [{"id": "unit", "status": "selected", "steps": [{"id": "all", "status": "selected"}]}]
        head_groups = [{"id": "unit", "status": "selected", "steps": [{"id": "all", "status": "not_selected"}]}]
        fixture = self.make(self.port_policy(), files={"checks/port.py": port_source(base_groups)})
        self.ready(fixture)
        self.stage(fixture, {"checks/port.py": port_source(head_groups)}, batch="b1")
        result = ok(self, call(fixture, verifier.plan, "b1", "staging"))
        comparison = result["port_comparison"]
        self.assertEqual(comparison["status"], "compared")
        self.assertEqual(result["weakening_detection"], "compared")
        self.assertEqual(comparison["base"], result["candidate"]["base"])
        self.assertEqual(comparison["head"], result["candidate"]["commit"])
        self.assertIn("step_selection_changed", {change["kind"] for change in comparison["changes"]})
        self.assertEqual(len(result["protected_binding_fingerprint"]), 64)
        self.assertNotEqual(result["protected_binding_fingerprint"], result["candidate"]["id"].removeprefix("candidate:"))
        # Configured port plans pin the exact validated head inventory in v3.
        self.assertEqual(result["plan_id"], result["plan"]["id"])
        self.assertEqual(result["plan"]["schema"], 3)
        self.assertEqual(result["plan"]["check_port_run"]["head_plan"]["plan_fingerprint"], comparison["head_plan_fingerprint"])
        self.assertEqual(self.slot_leases(fixture), [])

    def test_detected_decrease_blocks_run_until_trusted_independent_service_approval(self):
        from test_verifier import parse, render

        base_groups = [{"id": "unit", "status": "selected", "steps": [{"id": "all", "status": "selected"}]}]
        head_groups = [{"id": "unit", "status": "selected", "steps": [{"id": "all", "status": "not_selected"}]}]
        policy = parse(self.port_policy())
        policy["gates"]["staging"].update({"scope": "full", "checks": ["ledger"]})
        fixture = self.make(render(policy), files={"checks/port.py": port_source(base_groups)})
        self.ready(fixture)
        self.stage(fixture, {"checks/port.py": port_source(head_groups)}, batch="b1")
        plan_result = self.plan(fixture)
        with fixture.context() as ctx:
            linked = ctx.store.connection.execute(
                "SELECT comparison_id FROM plan_weakening_comparisons WHERE plan_id=?", (plan_result["plan_id"],),
            ).fetchone()
            self.assertIsNotNone(linked)
            record = ctx.store.connection.execute(
                "SELECT record FROM test_weakening_comparisons WHERE id=?", (linked["comparison_id"],),
            ).fetchone()
            self.assertIsNotNone(record)
            self.assertEqual(ctx.store.connection.execute(
                "SELECT json_extract(record,'$.authors[0]') FROM test_weakening_comparisons WHERE id=?", (linked["comparison_id"],),
            ).fetchone()[0], "worker-a")
        blocked = self.run_plan(fixture, plan_result["plan_id"], expected="blocked")
        self.assertEqual(blocked.code, "test-weakening-approval")
        with fixture.context() as ctx:
            mode = ModeConfiguration.bootstrap({
                "deploymentMode": "cooperative", "modeGeneration": "1",
                "modeConfigurationDigest": "sha256:" + "a" * 64,
            })
            actor = AuthorityContext(mode, "reviewer-independent", frozenset({"distinct_approver_role"}))
            service = AuthorityService(ctx, actor, fixture.authority)
            approval = service.call(Request(
                "test_weakening.approve",
                {"candidateId": plan_result["candidate"]["id"], "comparisonId": linked["comparison_id"], "reviewRef": "review:weakening"},
                {"expectedRef": plan_result["target"], "expectedHead": plan_result["candidate"]["commit"]},
                "weakening-approve-key-1",
            ))
            self.assertTrue(approval.ok, approval.error)
            self.assertEqual(approval.data["principal_id"], "reviewer-independent")
            self.assertEqual(approval.data["authorityResult"], "authorized_cooperative")
        passed = self.run_plan(fixture, plan_result["plan_id"])
        self.assertEqual(passed["outcome"], "passed")
        promoted = ok(self, call(fixture, promotion.promote, plan_result["plan_id"], passed["receipt_id"]))
        self.assertIn("test_weakening_authorization_id", promoted)
        with fixture.context() as ctx:
            promotion_row = ctx.store.connection.execute("SELECT * FROM promotions WHERE id=?", (promoted["promotion_id"],)).fetchone()
            proof = verifier.verify_weakening_intent_proof(ctx.store.connection, promotion_row)
            self.assertEqual(proof.approval_ids, (approval.data["approval_id"],))
            bound_plan = ctx.store.connection.execute("SELECT * FROM plans WHERE id=?", (plan_result["plan_id"],)).fetchone()
            ctx.store.connection.execute(
                "INSERT INTO plans(id,batch,gate,candidate_id,candidate,record,policy,authority,target,changed,unmapped,created) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                ("plan:" + "0" * 64, bound_plan["batch"], "task", bound_plan["candidate_id"],
                 bound_plan["candidate"], bound_plan["record"], bound_plan["policy"], bound_plan["authority"],
                 "refs/heads/unrelated", bound_plan["changed"], bound_plan["unmapped"], bound_plan["created"] - 1),
            )
        with fixture.context() as ctx:
            mode = ModeConfiguration.bootstrap({
                "deploymentMode": "cooperative", "modeGeneration": "1",
                "modeConfigurationDigest": "sha256:" + "a" * 64,
            })
            service = AuthorityService(
                ctx, AuthorityContext(mode, "reviewer-independent", frozenset({"distinct_approver_role"})),
                fixture.authority,
            )
            revoked = service.call(Request(
                "test_weakening.revoke",
                {"candidateId": plan_result["candidate"]["id"], "comparisonId": linked["comparison_id"], "resourceId": approval.data["approval_id"]},
                {"expectedRef": plan_result["target"], "expectedHead": plan_result["candidate"]["commit"]},
                "weakening-revoke-key-1",
            ))
            self.assertTrue(revoked.ok, revoked.error)
        stale = self.check(fixture, passed["receipt_id"], expected="stale")
        self.assertIn("test-weakening authorization is no longer eligible", stale["reasons"][-1])
        historical = ok(self, call(fixture, promotion.promote, plan_result["plan_id"], passed["receipt_id"]))
        self.assertTrue(historical["repeated"])

    def test_expired_weakening_grant_blocks_passed_receipt_reuse(self):
        from test_verifier import parse, render

        now = [1700000000.0]
        base_groups = [{"id": "unit", "status": "selected", "steps": [{"id": "all", "status": "selected"}]}]
        head_groups = [{"id": "unit", "status": "selected", "steps": [{"id": "all", "status": "not_selected"}]}]
        policy = parse(self.port_policy())
        policy["gates"]["staging"].update({"scope": "full", "checks": ["ledger"]})
        fixture = self.make(render(policy), files={"checks/port.py": port_source(base_groups)})
        fixture.clock = lambda: now[0]
        self.ready(fixture)
        self.stage(fixture, {"checks/port.py": port_source(head_groups)}, batch="b1")
        plan_result = self.plan(fixture)
        with fixture.context() as ctx:
            comparison_id = ctx.store.connection.execute(
                "SELECT comparison_id FROM plan_weakening_comparisons WHERE plan_id=?", (plan_result["plan_id"],),
            ).fetchone()["comparison_id"]
            mode = ModeConfiguration.bootstrap({
                "deploymentMode": "cooperative", "modeGeneration": "1",
                "modeConfigurationDigest": "sha256:" + "a" * 64,
            })
            service = AuthorityService(
                ctx, AuthorityContext(mode, "temporary-reviewer", frozenset({"distinct_approver_role"})),
                fixture.authority,
            )
            approved = service.call(Request(
                "test_weakening.approve",
                {"candidateId": plan_result["candidate"]["id"], "comparisonId": comparison_id, "expiresIn": 60},
                {"expectedRef": plan_result["target"], "expectedHead": plan_result["candidate"]["commit"]},
                "weakening-expiring-key-1",
            ))
            self.assertTrue(approved.ok, approved.error)
        passed = self.run_plan(fixture, plan_result["plan_id"])
        self.assertEqual(passed["outcome"], "passed")
        now[0] = 1700000059.0
        reused = self.run_plan(fixture, plan_result["plan_id"])
        self.assertTrue(reused["reused"])
        now[0] = 1700000061.0
        blocked = self.run_plan(fixture, plan_result["plan_id"], expected="blocked")
        self.assertEqual(blocked.code, "test-weakening-approval")
        stale = self.check(fixture, passed["receipt_id"], expected="stale")
        self.assertTrue(any("test-weakening authorization" in reason for reason in stale["reasons"]))
        promotion_status, promotion_result = call(fixture, promotion.promote, plan_result["plan_id"], passed["receipt_id"])
        self.assertIn(promotion_status, ("blocked", "stale"))
        with fixture.context() as ctx:
            self.assertEqual(ctx.store.connection.execute("SELECT count(*) FROM promotions WHERE plan_id=?", (plan_result["plan_id"],)).fetchone()[0], 0)

    def test_uid0_policy_raise_denies_unqualified_context_and_labels_cooperative_owner(self):
        from test_verifier import parse, render

        base_groups = [{"id": "unit", "status": "selected", "steps": [{"id": "all", "status": "selected"}]}]
        head_groups = [{"id": "unit", "status": "selected", "steps": [{"id": "all", "status": "not_selected"}]}]
        policy = parse(self.port_policy())
        policy["gates"]["staging"].update({"scope": "full", "checks": ["ledger"], "test_weakening_authority": "uid-0"})
        fixture = self.make(render(policy), files={"checks/port.py": port_source(base_groups)})
        self.ready(fixture)
        self.stage(fixture, {"checks/port.py": port_source(head_groups)}, batch="b1")
        planned = self.plan(fixture)
        with fixture.context() as ctx:
            comparison_id = ctx.store.connection.execute(
                "SELECT comparison_id FROM plan_weakening_comparisons WHERE plan_id=?", (planned["plan_id"],),
            ).fetchone()["comparison_id"]
            mode = ModeConfiguration.bootstrap({
                "deploymentMode": "cooperative", "modeGeneration": "1",
                "modeConfigurationDigest": "sha256:" + "a" * 64,
            })
            denied_service = AuthorityService(
                ctx, AuthorityContext(mode, "reviewer-root-required", frozenset({"distinct_approver_role"}), local_state_owner=False),
                fixture.authority,
            )
            denied = denied_service.call(Request(
                "test_weakening.approve",
                {"candidateId": planned["candidate"]["id"], "comparisonId": comparison_id},
                {"expectedRef": planned["target"], "expectedHead": planned["candidate"]["commit"]},
                "weakening-uid0-denied-1",
            ))
            self.assertFalse(denied.ok)
            self.assertEqual(denied.error.code, "policy_denied")
            owner_service = AuthorityService(ctx, AuthorityContext(mode, "cooperative-owner"), fixture.authority)
            allowed = owner_service.call(Request(
                "test_weakening.approve",
                {"candidateId": planned["candidate"]["id"], "comparisonId": comparison_id},
                {"expectedRef": planned["target"], "expectedHead": planned["candidate"]["commit"]},
                "weakening-uid0-cooperative-1",
            ))
            self.assertTrue(allowed.ok, allowed.error)
            self.assertEqual(allowed.data["authorityResult"], "not_enforced_cooperative")

    def test_revoked_grant_keeps_landed_intent_proof_but_blocks_new_publication(self):
        from test_verifier import parse, render

        base_groups = [{"id": "unit", "status": "selected", "steps": [{"id": "all", "status": "selected"}]}]
        head_groups = [{"id": "unit", "status": "selected", "steps": [{"id": "all", "status": "not_selected"}]}]
        policy = parse(self.port_policy())
        policy["gates"]["staging"].update({"scope": "full", "checks": ["ledger"]})
        policy["gates"]["release"].update({"scope": "full", "checks": ["ledger"]})
        fixture = self.make(render(policy), files={"checks/port.py": port_source(base_groups)})
        self.ready(fixture)
        with fixture.context() as ctx:
            mode = ModeConfiguration.bootstrap({
                "deploymentMode": "cooperative", "modeGeneration": "1",
                "modeConfigurationDigest": "sha256:" + "a" * 64,
            })
            baseline_service = AuthorityService(ctx, AuthorityContext(mode), fixture.authority)
            baseline = baseline_service.call(Request(
                "provenance.baseline.set",
                {"targetRef": "refs/heads/dev", "reason": "approved initial anchor"},
                {"resourceVersion": 0, "expectedRef": "refs/heads/dev", "expectedObjectId": fixture.head("dev"), "expectedBaselineRecordId": None},
                "weakening-release-baseline-1",
            ))
            self.assertTrue(baseline.ok, baseline.error)
        self.stage(fixture, {"checks/port.py": port_source(head_groups)}, batch="b1")
        staging = self.plan(fixture, gate="staging")
        with fixture.context() as ctx:
            staging_comparison = ctx.store.connection.execute(
                "SELECT comparison_id FROM plan_weakening_comparisons WHERE plan_id=?", (staging["plan_id"],),
            ).fetchone()["comparison_id"]
            mode = ModeConfiguration.bootstrap({
                "deploymentMode": "cooperative", "modeGeneration": "1",
                "modeConfigurationDigest": "sha256:" + "a" * 64,
            })
            staging_service = AuthorityService(
                ctx, AuthorityContext(mode, "staging-reviewer", frozenset({"distinct_approver_role"})),
                fixture.authority,
            )
            staging_approved = staging_service.call(Request(
                "test_weakening.approve",
                {"candidateId": staging["candidate"]["id"], "comparisonId": staging_comparison},
                {"expectedRef": staging["target"], "expectedHead": staging["candidate"]["commit"]},
                "weakening-staging-release-setup-1",
            ))
            self.assertTrue(staging_approved.ok, staging_approved.error)
        staging_receipt = self.run_plan(fixture, staging["plan_id"])
        ok(self, call(fixture, promotion.promote, staging["plan_id"], staging_receipt["receipt_id"]))
        planned = self.plan(fixture, gate="release")
        with fixture.context() as ctx:
            comparison_id = ctx.store.connection.execute(
                "SELECT comparison_id FROM plan_weakening_comparisons WHERE plan_id=?", (planned["plan_id"],),
            ).fetchone()["comparison_id"]
            mode = ModeConfiguration.bootstrap({
                "deploymentMode": "cooperative", "modeGeneration": "1",
                "modeConfigurationDigest": "sha256:" + "a" * 64,
            })
            service = AuthorityService(
                ctx, AuthorityContext(mode, "release-reviewer", frozenset({"distinct_approver_role"})),
                fixture.authority,
            )
            approved = service.call(Request(
                "test_weakening.approve",
                {"candidateId": planned["candidate"]["id"], "comparisonId": comparison_id},
                {"expectedRef": planned["target"], "expectedHead": planned["candidate"]["commit"]},
                "weakening-release-approve-1",
            ))
            self.assertTrue(approved.ok, approved.error)
        passed = self.run_plan(fixture, planned["plan_id"])
        intent_reached, allow_write, promotion_outcome = threading.Event(), threading.Event(), {}
        def pause_after_intent(point, info):
            if point == "before-write":
                intent_reached.set()
                if not allow_write.wait(30):
                    raise AssertionError("promotion write barrier was not released")
        worker = threading.Thread(target=lambda: promotion_outcome.update(
            value=call(fixture, promotion.promote, planned["plan_id"], passed["receipt_id"], hook=pause_after_intent),
        ))
        worker.start()
        self.assertTrue(intent_reached.wait(30))
        candidate = planned["candidate"]
        with fixture.context() as ctx:
            policy_record = json.loads(ctx.store.connection.execute("SELECT policy FROM plans WHERE id=?", (planned["plan_id"],)).fetchone()["policy"])
            staging_head = candidate["parents"][1]
            mode = ModeConfiguration.bootstrap({
                "deploymentMode": "cooperative", "modeGeneration": "1",
                "modeConfigurationDigest": "sha256:" + "a" * 64,
            })
            service = AuthorityService(
                ctx, AuthorityContext(mode, "release-reviewer", frozenset({"distinct_approver_role"})),
                fixture.authority,
            )
            raced_revoke = service.call(Request(
                "test_weakening.revoke",
                {"candidateId": candidate["id"], "comparisonId": comparison_id, "resourceId": approved.data["approval_id"]},
                {"expectedRef": planned["target"], "expectedHead": candidate["commit"]},
                "weakening-release-race-revoke-1",
            ))
            self.assertFalse(raced_revoke.ok)
            grant = ctx.store.connection.execute("SELECT revoked_at FROM test_weakening_approvals WHERE id=?", (approved.data["approval_id"],)).fetchone()
            self.assertIsNone(grant["revoked_at"])
        allow_write.set()
        worker.join(30)
        self.assertFalse(worker.is_alive())
        promoted = ok(self, promotion_outcome["value"])
        with fixture.context() as ctx:
            policy_record = json.loads(ctx.store.connection.execute("SELECT policy FROM plans WHERE id=?", (planned["plan_id"],)).fetchone()["policy"])
            candidate = planned["candidate"]
            staging_head = candidate["parents"][1]
            publishable = upstream.landed_release(ctx, fixture.authority, policy_record, candidate["commit"], candidate["base"], staging_head)
            self.assertIsNotNone(publishable)
            promotion_row = ctx.store.connection.execute("SELECT * FROM promotions WHERE id=?", (promoted["promotion_id"],)).fetchone()
            self.assertIsNotNone(verifier.verify_weakening_intent_proof(ctx.store.connection, promotion_row))
            mode = ModeConfiguration.bootstrap({
                "deploymentMode": "cooperative", "modeGeneration": "1",
                "modeConfigurationDigest": "sha256:" + "a" * 64,
            })
            service = AuthorityService(
                ctx, AuthorityContext(mode, "release-reviewer", frozenset({"distinct_approver_role"})),
                fixture.authority,
            )
            revoked = service.call(Request(
                "test_weakening.revoke",
                {"candidateId": candidate["id"], "comparisonId": comparison_id, "resourceId": approved.data["approval_id"]},
                {"expectedRef": planned["target"], "expectedHead": candidate["commit"]},
                "weakening-release-revoke-2",
            ))
            self.assertTrue(revoked.ok, revoked.error)
            self.assertIsNone(upstream.landed_release(ctx, fixture.authority, policy_record, candidate["commit"], candidate["base"], staging_head))
        repeated = ok(self, call(fixture, promotion.promote, planned["plan_id"], passed["receipt_id"]))
        self.assertTrue(repeated["repeated"])
        with fixture.context() as ctx:
            promotion_row = ctx.store.connection.execute(
                "SELECT * FROM promotions WHERE id=?", (promoted["promotion_id"],),
            ).fetchone()
            created = promotion_row["created"]
            grant = ctx.store.connection.execute(
                "SELECT revoked_at FROM test_weakening_approvals WHERE id=?", (approved.data["approval_id"],),
            ).fetchone()
            self.assertGreater(grant["revoked_at"], 0)
            later_intent = max(created, grant["revoked_at"]) + 1
            ctx.store.connection.execute(
                "UPDATE promotions SET created=? WHERE id=?", (later_intent, promoted["promotion_id"]),
            )
            tampered_intent = ctx.store.connection.execute(
                "SELECT * FROM promotions WHERE id=?", (promoted["promotion_id"],),
            ).fetchone()
            with self.assertRaisesRegex(Failure, "not bound to this intent"):
                verifier.verify_weakening_intent_proof(ctx.store.connection, tampered_intent)
            with self.assertRaisesRegex(ValueError, "test-weakening authorization proof"):
                provenance.verify_landed_release_edge(
                    ctx, fixture.authority, str(fixture.authority), planned["target"],
                    planned["candidate"]["base"], planned["candidate"]["commit"],
                )
            ctx.store.connection.execute(
                "UPDATE promotions SET created=? WHERE id=?", (created, promoted["promotion_id"]),
            )
            ctx.store.connection.execute("DROP TRIGGER promotion_test_weakening_authorizations_no_delete")
            ctx.store.connection.execute(
                "DELETE FROM promotion_test_weakening_authorizations WHERE promotion_id=?",
                (promoted["promotion_id"],),
            )
            with self.assertRaisesRegex(ValueError, "test-weakening authorization proof"):
                provenance.verify_landed_release_edge(
                    ctx, fixture.authority, str(fixture.authority), planned["target"],
                    planned["candidate"]["base"], planned["candidate"]["commit"],
                )

    def test_plan_compares_exposed_count_from_independent_checkouts(self):
        counts = [{"id": "test_cases", "meaning": "discovered test cases", "lower_is_weaker": True}]
        base_groups = [{"id": "unit", "status": "selected", "steps": [], "counts": {"test_cases": 12}}]
        head_groups = [{"id": "unit", "status": "selected", "steps": [], "counts": {"test_cases": 8}}]
        fixture = self.make(self.port_policy(), files={"checks/port.py": port_source(base_groups, counts)})
        self.ready(fixture)
        self.stage(fixture, {"checks/port.py": port_source(head_groups, counts)})
        result = self.plan(fixture)
        comparison = result["port_comparison"]
        self.assertEqual(comparison["status"], "compared")
        self.assertEqual(result["weakening_detection"], "compared")
        decrease, = [change for change in comparison["changes"] if change["kind"] == "count_decreased"]
        self.assertEqual((decrease["from"], decrease["to"], decrease["meaning"]), (12, 8, "discovered test cases"))

    def test_incomplete_count_semantics_are_recorded_without_quality_pass(self):
        base_counts = [{"id": "tests", "meaning": "discovered test cases", "lower_is_weaker": True}]
        head_counts = [{"id": "tests", "meaning": "assertion statements", "lower_is_weaker": True}]
        base_groups = [{"id": "unit", "status": "selected", "steps": [], "counts": {"tests": 12}}]
        head_groups = [{"id": "unit", "status": "selected", "steps": [], "counts": {"tests": 8}}]
        fixture = self.make(self.port_policy(), files={"checks/port.py": port_source(base_groups, base_counts)})
        self.ready(fixture)
        self.stage(fixture, {"checks/port.py": port_source(head_groups, head_counts)})
        result = self.plan(fixture)
        self.assertEqual(result["port_comparison"]["status"], "incomplete")
        self.assertEqual(result["weakening_detection"], "incomplete")
        self.assertIn("count_metric_meaning_changed", {change["kind"] for change in result["port_comparison"]["changes"]})

    def test_port_processes_have_no_remote_to_protected_mirror(self):
        groups = [{"id": "unit", "status": "selected", "steps": []}]
        fixture = self.make(self.port_policy(), files={"checks/port.py": port_source(groups, behavior="no_remote")})
        self.ready(fixture)
        self.stage(fixture, {"ledger.txt": "total = 1\n"})
        result = self.plan(fixture)
        self.assertEqual(result["port_comparison"]["status"], "compared")

    def test_port_admission_refuses_occupied_cpu_or_exclusive_resources_without_spawning(self):
        groups = [{"id": "unit", "status": "selected", "steps": []}]
        for held_resources in (("slot:cpu:0", "slot:cpu:1"), ("slot:exclusive:port-5432",)):
            with self.subTest(held=held_resources):
                fixture = self.make(self.port_policy(), files={"checks/port.py": port_source(groups)})
                self.ready(fixture)
                self.stage(fixture, {"ledger.txt": "total = 1\n"})
                with fixture.context() as ctx:
                    for resource in held_resources:
                        ctx.store.acquire(resource, "held-by-test", 3600)
                with patch.object(runner, "supervise_port") as supervise:
                    failure = self.plan(fixture, expected="blocked")
                self.assertEqual(failure.code, "check-port-comparison")
                self.assertEqual(failure.data["port_comparison"]["status"], "resource_busy")
                supervise.assert_not_called()
                self.assert_no_plan_record(fixture)

    def test_opaque_binding_is_unsupported_without_execution(self):
        from test_verifier import parse, render, standard_policy
        policy = parse(standard_policy()) | {"schema": 2}
        fixture = self.make(render(policy))
        self.ready(fixture)
        self.stage(fixture, {"checks/port.py": "raise RuntimeError('must not run')\n"})
        result = ok(self, call(fixture, verifier.plan, "b1", "staging"))
        self.assertEqual(result["port_comparison"]["status"], "unsupported")
        self.assertEqual(result["weakening_detection"], "unsupported")

    def test_nondeterministic_plan_blocks_comparison_and_cleans_clone(self):
        groups = [{"id": "unit", "status": "selected", "steps": []}]
        source = port_source(groups, behavior="nondeterministic")
        fixture = self.make(self.port_policy(), files={"checks/port.py": source})
        self.ready(fixture)
        self.stage(fixture, {"ledger.txt": "total = 1\n"})
        created = []
        original = tempfile.mkdtemp

        def record_tmp(*args, **kwargs):
            path = original(*args, **kwargs)
            if kwargs.get("prefix") == "starlings-port-plans-":
                created.append(path)
            return path

        with patch("starlings.verifier.tempfile.mkdtemp", side_effect=record_tmp):
            failure = self.plan(fixture, expected="blocked")
        self.assertEqual(failure.code, "check-port-comparison")
        self.assertEqual(failure.data["port_comparison"]["status"], "nondeterministic")
        self.assert_no_plan_record(fixture)
        self.assertTrue(created)
        self.assertTrue(all(not Path(path).exists() for path in created))

    def test_protocol_failure_is_not_passed(self):
        fixture = self.make(self.port_policy(), files={"checks/port.py": "raise SystemExit(3)\n"})
        self.ready(fixture)
        self.stage(fixture, {"ledger.txt": "total = 1\n"})
        failure = self.plan(fixture, expected="blocked")
        self.assertEqual(failure.code, "check-port-comparison")
        self.assertEqual(failure.data["port_comparison"]["status"], "protocol_error")
        self.assert_no_plan_record(fixture)

    def test_configured_unsupported_port_is_not_a_pass(self):
        groups = [{"id": "unit", "status": "selected", "steps": []}]
        fixture = self.make(self.port_policy(), files={"checks/port.py": port_source(groups, behavior="unsupported")})
        self.ready(fixture)
        self.stage(fixture, {"ledger.txt": "total = 1\n"})
        failure = self.plan(fixture, expected="blocked")
        self.assertEqual(failure.code, "check-port-comparison")
        self.assertEqual(failure.data["port_comparison"]["status"], "unsupported")
        self.assertIn("inventory unavailable", failure.data["port_comparison"]["reason"])
        self.assert_no_plan_record(fixture)

    def test_missing_base_adapter_does_not_fall_back_to_head(self):
        fixture = self.make(self.port_policy())
        self.ready(fixture)
        self.stage(fixture, {"checks/port.py": port_source([{ "id": "unit", "status": "selected", "steps": []}])})
        failure = self.plan(fixture, expected="blocked")
        comparison = failure.data["port_comparison"]
        self.assertEqual(failure.code, "check-port-comparison")
        self.assertEqual(comparison["status"], "protocol_error")
        self.assertIn("base project check-port describe failed", comparison["reason"])
        self.assertNotIn("head_plan_fingerprint", comparison)
        self.assert_no_plan_record(fixture)

    def test_adapter_exit_four_is_infrastructure_failure(self):
        fixture = self.make(self.port_policy(), files={"checks/port.py": "raise SystemExit(4)\n"})
        self.ready(fixture)
        self.stage(fixture, {"ledger.txt": "total = 1\n"})
        failure = self.plan(fixture, expected="blocked")
        comparison = failure.data["port_comparison"]
        self.assertEqual(failure.code, "check-port-comparison")
        self.assertEqual(comparison["status"], "infrastructure_failure")
        self.assertEqual(comparison["invocation"]["exit_code"], 4)
        self.assert_no_plan_record(fixture)

    def test_selector_failure_retains_disposable_checkout_and_home(self):
        fixture = self.make(self.port_policy(), files={"checks/port.py": "pass\n"})
        self.ready(fixture)
        self.stage(fixture, {"ledger.txt": "total = 1\n"})
        with (
            patch.object(runner.selectors, "DefaultSelector", side_effect=OSError("selector failed")),
            patch.object(tempfile, "tempdir", str(fixture.root)),
        ):
            failure = self.plan(fixture, expected="blocked")
        comparison = failure.data["port_comparison"]
        self.assertEqual(comparison["status"], "infrastructure_failure")
        self.assertEqual(failure.code, "check-port-comparison")
        self.assertTrue(comparison["cleanup_incomplete"])
        self.assertEqual(set(comparison["admission_leases_retained"]), {"slot:cpu:0", "slot:exclusive:port-5432"})
        self.assertFalse(comparison["invocation"]["process_group_reaped"])
        root, = fixture.root.glob("starlings-port-plans-*")
        self.assertTrue((root / "base" / "checks" / "port.py").is_file())
        self.assertTrue(any(path.is_dir() for path in root.glob("port-home-*")))
        with fixture.context() as ctx:
            retained = ctx.store.connection.execute("SELECT resource, owner FROM leases WHERE resource LIKE 'slot:%' ORDER BY resource").fetchall()
        self.assertEqual({row["resource"] for row in retained}, set(comparison["admission_leases_retained"]))
        self.assertTrue(all(row["owner"].startswith("port-") for row in retained))
        self.assert_no_plan_record(fixture)

    def test_timeout_reaps_port_process_group_and_cleans_clone(self):
        groups = [{"id": "unit", "status": "selected", "steps": []}]
        fixture = self.make(self.port_policy(timeout=1), files={"checks/port.py": port_source(groups, behavior="timeout")})
        self.ready(fixture)
        self.stage(fixture, {"ledger.txt": "total = 1\n"})
        created = []
        original = tempfile.mkdtemp

        def record_tmp(*args, **kwargs):
            path = original(*args, **kwargs)
            if kwargs.get("prefix") == "starlings-port-plans-":
                created.append(path)
            return path

        with patch("starlings.verifier.tempfile.mkdtemp", side_effect=record_tmp):
            failure = self.plan(fixture, expected="blocked")
        comparison = failure.data["port_comparison"]
        self.assertEqual(comparison["status"], "infrastructure_failure")
        self.assertEqual(failure.code, "check-port-comparison")
        self.assertTrue(comparison["invocation"]["timed_out"])
        self.assertTrue(comparison["invocation"]["process_group_reaped"])
        self.assertTrue(all(not Path(path).exists() for path in created))
        self.assert_no_plan_record(fixture)


class PortSupervisorTests(unittest.TestCase):
    def test_reap_wait_timeout_reports_unknown_exit(self):
        child = Mock(pid=123, returncode=None)
        child.poll.return_value = None
        child.wait.side_effect = subprocess.TimeoutExpired("port", runner.REAP)
        selector = Mock()
        selector.get_map.return_value = {}
        with (
            patch.object(runner.subprocess, "Popen", return_value=child),
            patch.object(runner, "group_alive", return_value=True),
            patch.object(runner.selectors, "DefaultSelector", return_value=selector),
            patch.object(runner.os, "set_blocking"),
            patch.object(runner, "signal_group") as signal_group,
        ):
            result = runner.supervise_port(["port"], ".", {}, 0, grace=0)
        timeout = child.wait.call_args.kwargs["timeout"]
        self.assertGreater(timeout, 0)
        self.assertLessEqual(timeout, runner.REAP)
        signal_group.assert_called_with(child.pid, signal.SIGKILL)
        self.assertIsNone(result["exit_code"])
        self.assertTrue(result["timed_out"])
        self.assertFalse(result["process_group_reaped"])
        child.stdout.close.assert_called_once()
        child.stderr.close.assert_called_once()

    def test_selector_faults_report_unproven_cleanup_and_close_both_pipes(self):
        for stage, error in (
            ("creation", OSError("selector failed")),
            ("registration", OSError("register failed")),
            ("registration", KeyboardInterrupt()),
        ):
            with self.subTest(stage=stage, error=type(error)):
                child = Mock(pid=123, returncode=-signal.SIGTERM)
                selector = Mock()
                selector.get_map.return_value = {}
                with (
                    patch.object(runner.subprocess, "Popen", return_value=child),
                    patch.object(runner, "reap_group", return_value=True) as reap,
                    patch.object(runner.os, "set_blocking"),
                    patch.object(runner.selectors, "DefaultSelector", return_value=selector) as factory,
                ):
                    if stage == "creation":
                        factory.side_effect = error
                    else:
                        selector.register.side_effect = error
                    result = runner.supervise_port(["port"], ".", {}, 1, grace=0)
                reap.assert_called_once_with(child, 0, None)
                self.assertFalse(result["process_group_reaped"])
                self.assertEqual(result["exit_code"], -signal.SIGTERM)
                self.assertEqual(result["cancelled"], isinstance(error, KeyboardInterrupt))
                if isinstance(error, OSError):
                    self.assertEqual(result["supervisor_error"], str(error))
                if stage == "registration":
                    selector.close.assert_called_once()
                child.stdout.close.assert_called_once()
                child.stderr.close.assert_called_once()

    def test_terminal_exit_preserves_status_and_output(self):
        with tempfile.TemporaryDirectory() as root:
            result = runner.supervise_port(
                ["python3", "-c", "import sys; print('out'); print('err', file=sys.stderr); sys.exit(7)"],
                root, {"PATH": os.defpath}, 5,
            )
        self.assertEqual(result["exit_code"], 7)
        self.assertEqual(result["stdout"], b"out\n")
        self.assertEqual(result["stderr"], b"err\n")
        self.assertTrue(result["process_group_reaped"])

    def test_stdout_overflow_terminates_child_early_and_reaps_group(self):
        with tempfile.TemporaryDirectory() as root:
            started = time.monotonic()
            result = runner.supervise_port(
                ["python3", "-c", "import sys; sys.stdout.write('x' * 2000000); sys.stdout.flush()"], root,
                {"PATH": os.defpath, "HOME": root, "TMPDIR": root}, 5,
                output_limit=100,
            )
        self.assertLess(time.monotonic() - started, 3)
        self.assertEqual(len(result["stdout"]), 100)
        self.assertTrue(result["stdout_truncated"])
        self.assertTrue(result["output_limit_reached"])
        self.assertTrue(result["process_group_reaped"])

    def test_cancellation_midwait_reaps_the_process_group(self):
        with tempfile.TemporaryDirectory() as root:
            cancelled = threading.Event()
            timer = threading.Timer(0.1, cancelled.set)
            timer.start()
            result = runner.supervise_port(
                ["python3", "-c", "import time; time.sleep(30)"], root,
                {"PATH": os.defpath, "HOME": root, "TMPDIR": root}, 10,
                interrupt=cancelled,
            )
            timer.join()
        self.assertTrue(result["cancelled"])
        self.assertTrue(result["process_group_reaped"])

    def test_descendant_holding_pipe_cannot_hang_cleanup(self):
        with tempfile.TemporaryDirectory() as root:
            started = time.monotonic()
            result = runner.supervise_port(
                ["python3", "-c", "import subprocess,sys; subprocess.Popen([sys.executable,'-c','import time; time.sleep(30)']); print('parent done')"],
                root,
                {"PATH": os.defpath, "HOME": root, "TMPDIR": root}, 5,
            )
        self.assertLess(time.monotonic() - started, 3)
        self.assertTrue(result["process_group_reaped"])

    def test_escaped_pipe_holder_returns_unreaped_without_hanging(self):
        with tempfile.TemporaryDirectory() as root:
            pid_file = Path(root) / "escaped.pid"
            source = "import pathlib,subprocess,sys; p=subprocess.Popen([sys.executable,'-c','import time; time.sleep(30)'],start_new_session=True); pathlib.Path(sys.argv[1]).write_text(str(p.pid))"
            started = time.monotonic()
            result = runner.supervise_port(
                ["python3", "-c", source, str(pid_file)], root,
                {"PATH": os.defpath, "HOME": root, "TMPDIR": root}, 5,
            )
            pid = int(pid_file.read_text())
            try:
                self.assertLess(time.monotonic() - started, 3)
                self.assertFalse(result["process_group_reaped"])
            finally:
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass


if __name__ == "__main__":
    unittest.main()
