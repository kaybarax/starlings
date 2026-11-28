import json
import unittest
from pathlib import Path

from fixtures import Fixture
from starlings import check_adapter, runner, signer, verifier
from starlings.batches import Failure
from starlings.contracts import Plan
from test_verifier import FILES, call, ok, standard_policy


def port_source(behavior="normal"):
    return f'''#!/usr/bin/env python3
import hashlib, json, sys
args = sys.argv[1:]
verb = args[0]
def option(name): return args[args.index(name) + 1]
candidate_id = option("--candidate-id") if "--candidate-id" in args else None
candidate_fp = option("--candidate-fingerprint")
binding_fp = option("--binding-fingerprint")
base = option("--base") if "--base" in args else None
head = option("--head") if "--head" in args else None
behavior = {behavior!r}
if verb == "describe":
    value = {{"schema":1,"kind":"check-port-description","status":"supported","candidate_fingerprint":candidate_fp,"binding_fingerprint":binding_fp,"port_version":"1","groups":[],"counts":[]}}
elif verb == "plan":
    value = {{"schema":1,"kind":"check-port-plan","status":"supported","candidate_id":candidate_id,"candidate_fingerprint":candidate_fp,"binding_fingerprint":binding_fp,"base":base,"head":head,"groups":[{{"id":"unit","status":"selected","steps":[]}}]}}
    value["plan_fingerprint"] = hashlib.sha256(json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()).hexdigest()
elif verb == "run":
    if behavior == "stdout-overflow":
        sys.stdout.write("x" * 1100000); sys.stdout.flush(); raise SystemExit(0)
    if behavior == "stderr-overflow":
        sys.stderr.write("x" * 1100000); sys.stderr.flush()
    value = {{"schema":1,"kind":"check-port-evidence","status":"passed","candidate_id":candidate_id,"candidate_fingerprint":candidate_fp,"binding_fingerprint":binding_fp,"base":base,"head":head,"plan_fingerprint":option("--plan-fingerprint"),"checks":[{{"id":"unit","status":"passed","evidence":{{"command":"touch /tmp/starlings-port-evidence-must-stay-data","path":"../../private/key"}}}}]}}
    if behavior == "missing-group": value["checks"] = []
    if behavior == "unknown-field": value["surprise"] = True
    if behavior == "unknown-check-field": value["checks"][0]["surprise"] = True
    if behavior == "status-mismatch": value["checks"][0]["status"] = "failed"
    if behavior == "nested-oversize": value["checks"][0]["evidence"]["nested"] = "x" * 65537
    if behavior == "mismatch-candidate": value.update(candidate_id="candidate:" + "0" * 64, candidate_fingerprint="0" * 64)
    if behavior == "mismatch-binding": value["binding_fingerprint"] = "0" * 64
    if behavior == "mismatch-base": value["base"] = "0" * len(base)
    if behavior == "mismatch-head": value["head"] = "1" * len(head)
    if behavior == "mismatch-plan": value["plan_fingerprint"] = "2" * 64
else:
    raise SystemExit(3)
print(json.dumps(value,separators=(",",":")))
if verb == "run" and behavior == "exit-mismatch": raise SystemExit(1)
'''


class PortRunBindingTests(unittest.TestCase):
    def make_policy(self, behavior="normal", executor="local", environment="native"):
        from starlings.policy import parse, render

        policy = parse(standard_policy(scope="full"))
        policy["schema"] = 2
        policy["port"] = {"schema": 1, "argv": ["python3", "checks/port.py"]}
        policy["gates"]["staging"]["executor"] = executor
        policy["gates"]["staging"]["environment"] = environment
        policy["limits"]["timeout_seconds"] = 8
        if executor == "github":
            policy["github"] = {
                "adapter": "fake", "host": "example.invalid",
                "reusable_workflow": "example/workflows/reusable-check.yml@" + "0" * 40,
                "workflow": ".github/workflows/starlings-caller.yml",
            }
        self.behavior = behavior
        return render(policy)

    def setUp(self):
        self.create_fixture()

    def create_fixture(self, behavior="normal", executor="local", environment="native"):
        self.fixture = Fixture(
            policy=self.make_policy(behavior, executor, environment),
            files=FILES | {"checks/port.py": port_source(behavior)},
        )
        self.addCleanup(self.fixture.close)

    def ready(self):
        ok(self, call(self.fixture, verifier.trust, str(self.fixture.authority), self.fixture.head("dev"), "review:policy"))
        with self.fixture.context() as ctx:
            signer.init(ctx.root)

    def stage(self, files=None):
        ok(self, self.fixture.call("prepare", "b1", ["ledger"], str(self.fixture.authority)))
        work = ok(self, self.fixture.call("assign", "b1", "solo", "ledger", "worker-a", []))
        head = self.fixture.work(work["worktree"], files or {"journeys/onboarding.txt": "welcome, changed\n"}, "candidate change")
        ok(self, self.fixture.call("handoff", "b1", "solo", head, "review:solo", []))
        ok(self, self.fixture.call("assemble", "b1", "ledger"))
        ok(self, self.fixture.call("freeze", "b1", "ledger"))
        staged = ok(self, self.fixture.call("stage", "b1", ["ledger"]), "pending")
        return staged["candidates"][0]["id"]

    def plan(self):
        return ok(self, call(self.fixture, verifier.plan, "b1", "staging"))

    def test_bound_plan_run_and_receipt_revalidate_authority_saved_inert_evidence(self):
        self.ready()
        self.stage()
        planned = self.plan()
        record = planned["plan"]
        self.assertEqual(record["schema"], 3)
        bound = record["check_port_run"]
        self.assertEqual(bound["candidate_id"], planned["candidate"]["id"])
        self.assertEqual(bound["base"], planned["candidate"]["base"])
        self.assertEqual(bound["head"], planned["candidate"]["commit"])
        self.assertEqual(bound["head_plan"]["plan_fingerprint"], planned["port_comparison"]["head_plan_fingerprint"])
        ran = ok(self, call(self.fixture, runner.run, planned["plan_id"]))
        self.assertEqual(ran["check_port"]["status"], "passed")
        self.assertEqual(ran["outcome"], "passed")
        self.assertEqual(self.run_receipt_status(ran["receipt_id"]), "valid")
        response = Path(ran["logs"]) / "check-port.stdout"
        self.assertTrue(response.is_file())
        self.assertIn(b"touch /tmp/starlings-port-evidence-must-stay-data", response.read_bytes())
        self.assertFalse(Path("/tmp/starlings-port-evidence-must-stay-data").exists())
        response.write_bytes(b"{}\n")
        self.assertEqual(self.run_receipt_status(ran["receipt_id"]), "invalid")
        replayed = ok(self, call(self.fixture, runner.run, planned["plan_id"]))
        self.assertFalse(replayed["reused"])
        self.assertNotEqual(replayed["receipt_id"], ran["receipt_id"])

    def run_receipt_status(self, receipt_id):
        with self.fixture.context() as ctx:
            return verifier.assess(ctx, receipt_id)[0]

    def test_port_failure_does_not_erase_trusted_policy_check_failure(self):
        self.ready()
        self.stage({"tests/journey_check.py": "raise SystemExit(1)\n"})
        planned = self.plan()
        ran = ok(self, call(self.fixture, runner.run, planned["plan_id"]), expected="failed")
        self.assertEqual(ran["check_port"]["status"], "passed")
        self.assertEqual(ran["outcome"], "failed")

    def test_schema2_configured_plan_cannot_reuse_or_claim_bound_run(self):
        self.ready()
        self.stage()
        planned = self.plan()
        with self.fixture.context() as ctx:
            old_record = Plan(
                planned["candidate"]["id"], planned["policy_digest"], "staging",
                tuple(planned["checks"]), "local", "native", planned["selection"],
                "f" * 64,
            )
            row = ctx.store.connection.execute("SELECT * FROM plans WHERE id=?", (planned["plan_id"],)).fetchone()
            ctx.store.connection.execute(
                "INSERT INTO plans(id,batch,gate,candidate_id,candidate,record,policy,authority,target,changed,unmapped,created) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (old_record.id, row["batch"], row["gate"], row["candidate_id"], row["candidate"], json.dumps(old_record.to_dict()), row["policy"], row["authority"], row["target"], row["changed"], row["unmapped"], row["created"]),
            )
            old_plan_id = old_record.id
        status, failure = call(self.fixture, runner.run, old_plan_id)
        self.assertEqual(status, "stale")
        self.assertIsInstance(failure, Failure)
        self.assertIn("predates bound check-port", failure.message)

    def test_legacy_configured_port_historical_assessment_keeps_evidence_integrity(self):
        from starlings.policy import parse

        self.fixture = Fixture(policy=standard_policy(scope="full"), files=FILES)
        self.addCleanup(self.fixture.close)
        self.ready()
        self.stage()
        planned = ok(self, call(self.fixture, verifier.plan, "b1", "staging"))
        self.assertEqual(planned["plan"]["schema"], 2)
        ran = ok(self, call(self.fixture, runner.run, planned["plan_id"]))

        # Model a retained pre-MS1-27 configured-port policy snapshot while
        # keeping the production-issued, valid schema-2 plan and signed receipt.
        with self.fixture.context() as ctx:
            policy = parse(standard_policy(scope="full"))
            policy["schema"] = 2
            policy["port"] = {"schema": 1, "argv": ["python3", "checks/port.py"]}
            ctx.store.connection.execute(
                "UPDATE plans SET policy=? WHERE id=?",
                (json.dumps(policy, sort_keys=True), planned["plan_id"]),
            )
            status, historical = verifier.assess(ctx, ran["receipt_id"], historical=True)
            self.assertEqual(status, "evidence-valid")
            self.assertFalse(historical["authorizes"])
            self.assertTrue(any("no run-evidence linkage" in reason for reason in historical["reasons"]))

            evidence_file = next(iter(ran["receipt"]["artifacts"]))[0]
            retained = Path(ctx.root) / evidence_file
            original = retained.read_bytes()
            retained.write_bytes(original + b"tampered")
            status, corrupt = verifier.assess(ctx, ran["receipt_id"], historical=True)
            self.assertEqual(status, "invalid")
            self.assertTrue(any("modified" in reason for reason in corrupt["reasons"]))
            retained.write_bytes(original)

            receipt_row = ctx.store.connection.execute(
                "SELECT record FROM receipts WHERE id=?", (ran["receipt_id"],)
            ).fetchone()
            damaged = json.loads(receipt_row["record"])
            damaged["outcome"] = "failed"
            ctx.store.connection.execute(
                "UPDATE receipts SET record=? WHERE id=?",
                (json.dumps(damaged, sort_keys=True), ran["receipt_id"]),
            )
            status, corrupt_receipt = verifier.assess(ctx, ran["receipt_id"], historical=True)
            self.assertEqual(status, "invalid")
            self.assertTrue(any("content ID does not match" in reason for reason in corrupt_receipt["reasons"]))

    def test_retained_check_port_files_over_their_bounds_are_rejected(self):
        self.ready()
        self.stage()
        planned = self.plan()
        ran = ok(self, call(self.fixture, runner.run, planned["plan_id"]))
        logs = Path(ran["logs"])
        for name, limit in (
            ("check-port.stdout", check_adapter.MAX_BYTES),
            ("check-port.accepted.json", 4096),
        ):
            with self.subTest(name=name):
                path = logs / name
                with path.open("wb") as stream:
                    stream.truncate(limit + 1)
                status, invalid = call(self.fixture, verifier.check, ran["receipt_id"])
                self.assertEqual(status, "invalid")
                self.assertTrue(any("size bound" in reason for reason in invalid["reasons"]))

    def test_configured_hosted_run_fails_closed_without_local_substitution(self):
        self.create_fixture(executor="github")
        self.ready()
        self.stage()
        planned = self.plan()
        status, failure = call(self.fixture, runner.run, planned["plan_id"])
        self.assertEqual(status, "blocked")
        self.assertIsInstance(failure, Failure)
        self.assertIn("no hosted-executor transport", failure.message)

    def test_malformed_and_oversized_production_run_outputs_never_issue_receipts(self):
        for behavior in (
            "missing-group", "unknown-field", "unknown-check-field", "status-mismatch",
            "exit-mismatch", "nested-oversize", "stdout-overflow", "stderr-overflow",
            "mismatch-candidate", "mismatch-binding", "mismatch-base", "mismatch-head", "mismatch-plan",
        ):
            with self.subTest(behavior=behavior):
                self.create_fixture(behavior)
                self.ready()
                candidate = self.stage()
                planned = self.plan()
                self.assertEqual(planned["candidate"]["id"], candidate)
                status, failure = call(self.fixture, runner.run, planned["plan_id"])
                self.assertEqual(status, "failed")
                self.assertIsInstance(failure, Failure)
                self.assertEqual(failure.code, "check-port-protocol")
                with self.fixture.context() as ctx:
                    count = ctx.store.connection.execute("SELECT count(*) FROM receipts WHERE plan_id=?", (planned["plan_id"],)).fetchone()[0]
                self.assertEqual(count, 0)


class PortRunProtocolTests(unittest.TestCase):
    def test_run_context_rejects_each_exact_binding_mismatch(self):
        from test_check_adapter_protocol import plan as adapter_plan, run_evidence

        exact_plan = adapter_plan()
        value = run_evidence()
        value["plan_fingerprint"] = exact_plan["plan_fingerprint"]
        value["checks"][0]["id"] = "unit"
        for field, replacement in (
            ("candidate_id", "candidate:" + "e" * 64),
            ("candidate_fingerprint", "e" * 64),
            ("binding_fingerprint", "e" * 64),
            ("base", "e" * 40),
            ("head", "f" * 40),
            ("plan_fingerprint", "f" * 64),
        ):
            mismatched = json.loads(json.dumps(value))
            mismatched[field] = replacement
            with self.subTest(field=field), self.assertRaises(check_adapter.ContractError):
                check_adapter.validate_run_exit(0, mismatched, exact_plan)

    def test_encoded_nested_and_unknown_evidence_limits_remain_strict(self):
        from test_check_adapter_protocol import plan as adapter_plan, run_evidence

        exact_plan = adapter_plan()
        for mutation in (
            lambda value: value.update(surprise=True),
            lambda value: value["checks"][0].update(surprise=True),
            lambda value: value["checks"][0]["evidence"].update({"nested": "x" * (check_adapter.MAX_STRING + 1)}),
        ):
            value = run_evidence()
            value["plan_fingerprint"] = exact_plan["plan_fingerprint"]
            value["checks"][0]["id"] = "unit"
            mutation(value)
            with self.assertRaises(check_adapter.ContractError):
                check_adapter.validate_run_exit(0, value, exact_plan)
        oversized = b" " * (check_adapter.MAX_BYTES + 1)
        with self.assertRaises(check_adapter.ContractError):
            check_adapter.parse_response(oversized)
