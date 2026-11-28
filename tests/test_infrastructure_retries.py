import hashlib
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from fixtures import Fixture
from starlings import runner, signer, verifier
from starlings.policy import parse, render
from test_port_run_binding import port_source
from test_verifier import FILES, call, ok, standard_policy


class InfrastructureRetryTests(unittest.TestCase):
    def make_fixture(self, retry, port_behavior=None):
        policy = parse(standard_policy(scope="full"))
        policy["schema"] = 2
        policy["retry"] = retry
        files = dict(FILES)
        if port_behavior is not None:
            policy["port"] = {"schema": 1, "argv": ["python3", "checks/port.py"]}
            files["checks/port.py"] = port_source(port_behavior)
        fixture = Fixture(policy=render(policy), files=files)
        self.addCleanup(fixture.close)
        return fixture

    def ready(self, fixture):
        ok(self, call(fixture, verifier.trust, str(fixture.authority), fixture.head("dev"), "review:policy"))
        with fixture.context() as ctx:
            signer.init(ctx.root)

    def stage(self, fixture):
        ok(self, fixture.call("prepare", "b1", ["ledger"], str(fixture.authority)))
        work = ok(self, fixture.call("assign", "b1", "solo", "ledger", "worker-a", []))
        head = fixture.work(work["worktree"], {"journeys/onboarding.txt": "welcome, changed\n"}, "candidate change")
        ok(self, fixture.call("handoff", "b1", "solo", head, "review:solo", []))
        ok(self, fixture.call("assemble", "b1", "ledger"))
        ok(self, fixture.call("freeze", "b1", "ledger"))
        staged = ok(self, fixture.call("stage", "b1", ["ledger"]), "pending")
        return staged["candidates"][0]["id"]

    def attempt_rows(self, fixture, run_id, subject="unit"):
        with fixture.context() as ctx:
            return [tuple(row) for row in ctx.store.connection.execute(
                "SELECT s.ordinal,o.outcome_json FROM run_attempt_starts s JOIN run_attempt_outcomes o USING(run_id,subject_id,ordinal) WHERE s.run_id=? AND s.subject_id=? ORDER BY s.ordinal",
                (run_id, subject),
            )]

    def attempt_contexts(self, fixture, run_id, subject):
        with fixture.context() as ctx:
            return [json.loads(row[0]) for row in ctx.store.connection.execute(
                "SELECT context_json FROM run_attempt_starts WHERE run_id=? AND subject_id=? ORDER BY ordinal",
                (run_id, subject),
            )]

    def test_bounded_diagnostic_preserves_only_complete_utf8_within_byte_limit(self):
        prefix = "a" * 4095
        self.assertEqual(runner.bounded_diagnostic(prefix + "\u20ac"), prefix)
        self.assertEqual(runner.bounded_diagnostic(prefix + "\u20ac", limit=4098), prefix + "\u20ac")
        self.assertEqual(runner.bounded_diagnostic("\ud800", limit=1), "?")

    def test_local_receipt_requires_exact_durable_attempt_coverage(self):
        fixture = self.make_fixture({"schema": 1, "max_attempts": 2, "classes": ["runner_start_error"]})
        self.ready(fixture)
        self.stage(fixture)
        plan = ok(self, call(fixture, verifier.plan, "b1", "staging"))
        self.assertEqual(plan["plan"]["checks"], ["journey", "ledger"])
        run = ok(self, call(fixture, runner.run, plan["plan_id"]))
        with fixture.context() as ctx:
            db = ctx.store.connection
            status, detail = verifier.assess(ctx, run["receipt_id"])
            self.assertEqual(status, "valid", detail)
            # Simulate corruption of this disposable database.
            db.execute("PRAGMA foreign_keys=OFF")
            db.execute("DROP TRIGGER run_attempt_starts_no_delete")
            db.execute("DROP TRIGGER run_attempt_outcomes_no_delete")
            for statements, reason in (
                (
                    ("DELETE FROM run_attempt_outcomes WHERE run_id=? AND subject_id='journey'",
                     "DELETE FROM run_attempt_starts WHERE run_id=? AND subject_id='journey'"),
                    "missing durable attempt records for journey",
                ),
                (
                    ("DELETE FROM run_attempt_outcomes WHERE run_id=? AND subject_id='journey'",),
                    "attempt journey#1 has no final outcome",
                ),
                (
                    ("DELETE FROM run_attempt_starts WHERE run_id=? AND subject_id='journey'",),
                    "attempt outcome for journey#1 has no start",
                ),
                (
                    ("INSERT INTO run_attempt_starts SELECT run_id,'unplanned',ordinal,context_json,"
                     "context_sha256,started FROM run_attempt_starts WHERE run_id=? AND subject_id='journey'",),
                    "unexpected durable attempt records for unplanned",
                ),
                (
                    ("UPDATE evidence SET status='failed' WHERE run_id=? AND check_id='journey'",),
                    "final attempt for journey differs from bound check evidence",
                ),
                (
                    ("INSERT INTO run_attempt_outcomes SELECT run_id,subject_id,ordinal+1,outcome_json,"
                     "outcome_sha256,finished FROM run_attempt_outcomes WHERE run_id=? AND subject_id='journey'",),
                    "attempt outcome for journey#2 has no start",
                ),
            ):
                with self.subTest(reason=reason):
                    db.execute("SAVEPOINT corruption")
                    try:
                        for statement in statements:
                            db.execute(statement, (run["run_id"],))
                        status, detail = verifier.assess(ctx, run["receipt_id"])
                        self.assertEqual(status, "invalid", detail)
                        self.assertTrue(any(reason in item for item in detail["reasons"]), detail)
                    finally:
                        db.execute("ROLLBACK TO corruption")
                        db.execute("RELEASE corruption")

    def test_bound_receipt_requires_durable_port_attempt_chain(self):
        fixture = self.make_fixture({"schema": 1, "max_attempts": 2, "classes": ["runner_start_error"]}, "normal")
        self.ready(fixture)
        self.stage(fixture)
        plan = ok(self, call(fixture, verifier.plan, "b1", "staging"))
        self.assertEqual(plan["plan"]["schema"], 5)
        run = ok(self, call(fixture, runner.run, plan["plan_id"]))
        with fixture.context() as ctx:
            status, detail = verifier.assess(ctx, run["receipt_id"])
            self.assertEqual(status, "valid", detail)
            db = ctx.store.connection
            run_id = run["run_id"]
            db.execute("SAVEPOINT wrong_carrier")
            port_chain = hashlib.sha256(b"@check-port-run").hexdigest()[:24]
            chain_path = f"logs/{run_id}/retry-attempts/{port_chain}.json"
            files = {
                row["check_id"]: json.loads(row["files"])
                for row in db.execute("SELECT check_id,files FROM evidence WHERE run_id=?", (run_id,))
            }
            files["ledger"][chain_path] = files["journey"].pop(chain_path)
            for check, manifest in files.items():
                db.execute("UPDATE evidence SET files=? WHERE run_id=? AND check_id=?", (json.dumps(manifest), run_id, check))
            status, detail = verifier.assess(ctx, run["receipt_id"])
            self.assertEqual(status, "invalid", detail)
            self.assertIn("signed evidence is missing the attempt chain for @check-port-run", detail["reasons"])
            db.execute("ROLLBACK TO wrong_carrier")
            db.execute("RELEASE wrong_carrier")
            for table in ("run_attempt_outcomes", "run_attempt_starts"):
                ctx.store.connection.execute(f"DROP TRIGGER {table}_no_delete")
                ctx.store.connection.execute(
                    f"DELETE FROM {table} WHERE run_id=? AND subject_id='@check-port-run'", (run["run_id"],),
                )
            status, detail = verifier.assess(ctx, run["receipt_id"])
            self.assertEqual(status, "invalid", detail)
            self.assertIn("retry-enabled plan is missing durable attempt records for @check-port-run", detail["reasons"])

    def test_retry_plan_record_still_requires_at_least_one_check(self):
        from starlings.contracts import plan_from_dict

        for port in (None, "normal"):
            with self.subTest(port=port):
                fixture = self.make_fixture({"schema": 1, "max_attempts": 2, "classes": ["runner_start_error"]}, port)
                self.ready(fixture)
                self.stage(fixture)
                planned = ok(self, call(fixture, verifier.plan, "b1", "staging"))
                record = dict(planned["plan"], checks=[])
                with self.assertRaisesRegex(ValueError, "checks: expected a nonempty ordered tuple"):
                    plan_from_dict(record)

    def test_actual_project_claimed_flake_retries_on_same_bound_plan_and_signs_chain(self):
        with tempfile.TemporaryDirectory(prefix="starlings-flake-") as temporary:
            marker = str(Path(temporary) / "first-run")
            source = port_source("flaky-infrastructure")
            source = source.replace("behavior = 'flaky-infrastructure'", f"behavior = 'flaky-infrastructure'\nmarker = {marker!r}")
            source = source.replace("if verb == \"run\":", "if verb == \"run\":\n    from pathlib import Path\n    if not Path(marker).exists():\n        Path(marker).touch()\n        value = {\"schema\":1,\"kind\":\"check-port-evidence\",\"status\":\"infrastructure_failure\",\"candidate_id\":candidate_id,\"candidate_fingerprint\":candidate_fp,\"binding_fingerprint\":binding_fp,\"base\":base,\"head\":head,\"plan_fingerprint\":option(\"--plan-fingerprint\"),\"reason\":\"dependency temporarily unavailable\",\"checks\":[{\"id\":\"unit\",\"status\":\"infrastructure_failure\"}],\"extensions\":{\"starlings_retry\":{\"schema\":1,\"failure_classes\":{\"unit\":\"dependency_unavailable\"}}}}\n        print(json.dumps(value,separators=(\",\",\":\"))); raise SystemExit(4)")
            policy = parse(standard_policy(scope="full"))
            policy["schema"] = 2
            policy["port"] = {"schema": 1, "argv": ["python3", "checks/port.py"]}
            policy["retry"] = {"schema": 1, "max_attempts": 2, "classes": ["dependency_unavailable"]}
            fixture = Fixture(policy=render(policy), files=FILES | {"checks/port.py": source})
            self.addCleanup(fixture.close)
            self.ready(fixture)
            self.stage(fixture)
            planned = ok(self, call(fixture, verifier.plan, "b1", "staging"))
            self.assertEqual(planned["plan"]["schema"], 5)
            result = ok(self, call(fixture, runner.run, planned["plan_id"]))
            self.assertEqual(result["check_port"]["status"], "passed")
            self.assertEqual(result["outcome"], "passed")
            attempts = [json.loads(row[1]) for row in self.attempt_rows(fixture, result["run_id"], "@check-port-run")]
            self.assertEqual([attempt["status"] for attempt in attempts], ["infrastructure_failure", "passed"])
            contexts = self.attempt_contexts(fixture, result["run_id"], "@check-port-run")
            self.assertEqual(len(contexts), 2)
            for context in contexts:
                self.assertEqual(context["plan_id"], planned["plan_id"])
                self.assertEqual(context["candidate_id"], planned["candidate"]["id"])
                self.assertEqual(context["check_port_run"], planned["plan"]["check_port_run"])
            with fixture.context() as ctx:
                status, detail = verifier.assess(ctx, result["receipt_id"])
                self.assertEqual(status, "valid", detail)
            chain_path = next(path for path, _ in result["receipt"]["artifacts"] if "/retry-attempts/" in path and path.endswith(".json"))
            chain_file = fixture.state / chain_path
            chain_file.write_text("{}\n")
            with fixture.context() as ctx:
                status, detail = verifier.assess(ctx, result["receipt_id"])
                self.assertEqual(status, "invalid")
                self.assertTrue(any("attempt chain" in reason for reason in detail["reasons"]))
            status, refreshed = call(fixture, runner.run, planned["plan_id"])
            self.assertEqual(status, "ok")
            self.assertFalse(refreshed["reused"])

    def test_transient_runner_start_failure_retries_but_completed_exit_four_fails(self):
        policy = parse(standard_policy(scope="full"))
        policy["schema"] = 2
        policy["retry"] = {"schema": 1, "max_attempts": 2, "classes": ["runner_start_error"]}
        fixture = Fixture(policy=render(policy), files=FILES)
        self.addCleanup(fixture.close)
        self.ready(fixture)
        self.stage(fixture)
        plan = ok(self, call(fixture, verifier.plan, "b1", "staging"))
        real_popen = runner.subprocess.Popen
        failed = set()

        def transient(argv, *args, **kwargs):
            executable = str(argv[0])
            if executable == "python3" and "tests/journey_check.py" in argv and "journey" not in failed:
                failed.add("journey")
                raise FileNotFoundError("simulated transient spawn failure")
            return real_popen(argv, *args, **kwargs)

        with patch("starlings.runner.subprocess.Popen", side_effect=transient):
            result = ok(self, call(fixture, runner.run, plan["plan_id"]))
        start_records = [json.loads(row[1]) for row in self.attempt_rows(fixture, result["run_id"], "journey")]
        self.assertEqual([record["status"] for record in start_records], ["infrastructure_failure", "passed"])
        self.assertEqual(start_records[0]["failure_class"], "runner_start_error")
        self.assertEqual(start_records[0]["origin"], "caller_observed")
        contexts = self.attempt_contexts(fixture, result["run_id"], "journey")
        self.assertEqual(len(contexts), 2)
        first_context, second_context = (dict(value) for value in contexts)
        first_context.pop("ordinal")
        second_context.pop("ordinal")
        self.assertEqual(first_context, second_context)
        with fixture.context() as ctx:
            status, detail = verifier.assess(ctx, result["receipt_id"])
            self.assertEqual(status, "valid", detail)

    def test_runner_supervision_error_retries_only_after_process_tree_is_reaped(self):
        policy = parse(standard_policy(scope="full"))
        policy["schema"] = 2
        policy["retry"] = {"schema": 1, "max_attempts": 2, "classes": ["runner_supervision_error"]}
        fixture = Fixture(policy=render(policy), files=FILES)
        self.addCleanup(fixture.close)
        self.ready(fixture)
        self.stage(fixture)
        plan = ok(self, call(fixture, verifier.plan, "b1", "staging"))
        real_wait = runner.subprocess.Popen.wait
        failed = False

        def transient_wait(process, *args, **kwargs):
            nonlocal failed
            command = getattr(process, "args", ())
            if "tests/journey_check.py" in command and not failed:
                failed = True
                raise OSError("simulated wait supervision failure")
            return real_wait(process, *args, **kwargs)

        with patch("starlings.runner.subprocess.Popen.wait", new=transient_wait):
            result = ok(self, call(fixture, runner.run, plan["plan_id"]))
        attempts = [json.loads(row[1]) for row in self.attempt_rows(fixture, result["run_id"], "journey")]
        self.assertEqual([record["failure_class"] for record in attempts], ["runner_supervision_error", None])
        self.assertEqual([record["cleanup_complete"] for record in attempts], [True, True])

    def test_completed_nonzero_exit_four_remains_test_failure_without_retry(self):
        policy = parse(standard_policy(scope="full"))
        policy["schema"] = 2
        policy["checks"]["journey"] = ["python3", "-c", "raise SystemExit(4)"]
        policy["retry"] = {"schema": 1, "max_attempts": 4, "classes": ["runner_start_error"]}
        fixture = Fixture(policy=render(policy), files=FILES)
        self.addCleanup(fixture.close)
        self.ready(fixture)
        self.stage(fixture)
        plan = ok(self, call(fixture, verifier.plan, "b1", "staging"))
        status, result = call(fixture, runner.run, plan["plan_id"])
        self.assertEqual(status, "failed")
        self.assertEqual(len(self.attempt_rows(fixture, result["run_id"], "journey")), 1)
        self.assertEqual(result["checks"][0]["status"], "failed")

    def test_disallowed_class_is_terminal_and_approved_budget_exhaustion_is_retained(self):
        source = port_source("normal")
        branch = 'elif verb == "run":\n'
        replacement = '''elif verb == "run":
    value = {"schema":1,"kind":"check-port-evidence","status":"infrastructure_failure","candidate_id":candidate_id,"candidate_fingerprint":candidate_fp,"binding_fingerprint":binding_fp,"base":base,"head":head,"plan_fingerprint":option("--plan-fingerprint"),"reason":"dependency unavailable","checks":[{"id":"unit","status":"infrastructure_failure"}],"extensions":{"starlings_retry":{"schema":1,"failure_classes":{"unit":"dependency_unavailable"}}}}
    print(json.dumps(value,separators=(",",":"))); raise SystemExit(4)
'''
        self.assertIn(branch, source)
        source = source.replace(branch, replacement)
        for allowed, maximum, expected_attempts in ((["runner_start_error"], 4, 1), (["dependency_unavailable"], 2, 2)):
            with self.subTest(allowed=allowed, maximum=maximum):
                policy = parse(standard_policy(scope="full"))
                policy["schema"] = 2
                policy["port"] = {"schema": 1, "argv": ["python3", "checks/port.py"]}
                policy["retry"] = {"schema": 1, "max_attempts": maximum, "classes": allowed}
                fixture = Fixture(policy=render(policy), files=FILES | {"checks/port.py": source})
                self.addCleanup(fixture.close)
                self.ready(fixture)
                self.stage(fixture)
                planned = ok(self, call(fixture, verifier.plan, "b1", "staging"))
                status, failure = call(fixture, runner.run, planned["plan_id"])
                self.assertEqual(status, "failed")
                result = failure.data
                records = [json.loads(row[1]) for row in self.attempt_rows(fixture, result["run_id"], "@check-port-run")]
                self.assertEqual(len(records), expected_attempts)
                self.assertTrue(all(record["status"] == "infrastructure_failure" for record in records))
                with fixture.context() as ctx:
                    receipt = ctx.store.connection.execute("SELECT 1 FROM receipts WHERE run_id=?", (result["run_id"],)).fetchone()
                    self.assertIsNone(receipt)

    def test_retry_policy_rejects_unknown_duplicate_unbounded_and_malformed_values(self):
        from starlings.policy import PolicyError, validate

        base = parse(standard_policy())
        base["schema"] = 2
        for record in (
            {"schema": 1, "max_attempts": 2, "classes": ["unknown"]},
            {"schema": 1, "max_attempts": 2, "classes": ["runner_start_error", "runner_start_error"]},
            {"schema": 1, "max_attempts": 5, "classes": ["runner_start_error"]},
            {"schema": 1, "max_attempts": True, "classes": ["runner_start_error"]},
            {"schema": 1, "max_attempts": 2, "classes": ["runner_start_error"], "extra": 1},
        ):
            with self.subTest(record=record):
                value = dict(base, retry=record)
                with self.assertRaises(PolicyError):
                    validate(value)

    def test_mixed_project_test_failure_and_infrastructure_stays_failed_without_retry(self):
        source = port_source("mixed")
        source = source.replace(
            'value["plan_fingerprint"] = hashlib.sha256',
            'value["groups"].append({"id":"other","status":"selected","steps":[]})\n    value["plan_fingerprint"] = hashlib.sha256',
        )
        source = source.replace(
            'print(json.dumps(value,separators=(",",":")))\nif verb == "run" and behavior == "exit-mismatch":',
            'if verb == "run" and behavior == "mixed":\n    value.update(status="failed",reason="one test failed")\n    value["checks"] = [{"id":"unit","status":"failed"},{"id":"other","status":"infrastructure_failure"}]\n    value["extensions"] = {"starlings_retry":{"schema":1,"failure_classes":{"other":"dependency_unavailable"}}}\nprint(json.dumps(value,separators=(",",":")))\nif verb == "run" and behavior == "mixed": raise SystemExit(1)\nif verb == "run" and behavior == "exit-mismatch":',
        )
        policy = parse(standard_policy(scope="full"))
        policy["schema"] = 2
        policy["port"] = {"schema": 1, "argv": ["python3", "checks/port.py"]}
        policy["retry"] = {"schema": 1, "max_attempts": 4, "classes": ["dependency_unavailable"]}
        fixture = Fixture(policy=render(policy), files=FILES | {"checks/port.py": source})
        self.addCleanup(fixture.close)
        self.ready(fixture)
        self.stage(fixture)
        plan = ok(self, call(fixture, verifier.plan, "b1", "staging"))
        status, result = call(fixture, runner.run, plan["plan_id"])
        self.assertEqual(status, "failed")
        self.assertEqual(result["check_port"]["status"], "failed")
        records = [json.loads(row[1]) for row in self.attempt_rows(fixture, result["run_id"], "@check-port-run")]
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["status"], "failed")
        self.assertEqual(records[0]["failure_class"], "dependency_unavailable")
        self.assertEqual(result["outcome"], "failed")
        with fixture.context() as ctx:
            checked, detail = verifier.assess(ctx, result["receipt_id"])
            self.assertEqual(checked, "failed", detail)
            self.assertFalse(detail["authorizes"])


    def test_unreaped_process_tree_is_recorded_terminal_and_never_retried_or_signed(self):
        policy = parse(standard_policy(scope="full"))
        policy["schema"] = 2
        policy["retry"] = {"schema": 1, "max_attempts": 4, "classes": ["runner_supervision_error"]}
        fixture = Fixture(policy=render(policy), files=FILES)
        self.addCleanup(fixture.close)
        self.ready(fixture)
        self.stage(fixture)
        plan = ok(self, call(fixture, verifier.plan, "b1", "staging"))
        with patch("starlings.runner.reap_group", return_value=False):
            status, failure = call(fixture, runner.run, plan["plan_id"])
        self.assertEqual(status, "failed")
        result = failure.data
        rows = self.attempt_rows(fixture, result["run_id"], "journey")
        self.assertEqual(len(rows), 1)
        outcome = json.loads(rows[0][1])
        self.assertEqual(outcome["status"], "unreaped")
        self.assertIs(outcome["cleanup_complete"], False)
        with fixture.context() as ctx:
            receipt = ctx.store.connection.execute("SELECT 1 FROM receipts WHERE run_id=?", (result["run_id"],)).fetchone()
            self.assertIsNone(receipt)

    def test_missing_prior_outcome_blocks_next_attempt_before_second_process_start(self):
        policy = parse(standard_policy(scope="full"))
        policy["schema"] = 2
        policy["retry"] = {"schema": 1, "max_attempts": 2, "classes": ["runner_start_error"]}
        fixture = Fixture(policy=render(policy), files=FILES)
        self.addCleanup(fixture.close)
        self.ready(fixture)
        self.stage(fixture)
        plan = ok(self, call(fixture, verifier.plan, "b1", "staging"))
        real_popen = runner.subprocess.Popen
        real_finish = runner.Run.finish_attempt
        spawn_count = 0

        def first_start_fails(argv, *args, **kwargs):
            nonlocal spawn_count
            if "tests/journey_check.py" in argv:
                spawn_count += 1
                if spawn_count == 1:
                    raise FileNotFoundError("simulated initial spawn failure")
            return real_popen(argv, *args, **kwargs)

        def lose_outcome(self, subject, ordinal, start, outcome):
            if subject == "journey" and ordinal == 1:
                return None
            return real_finish(self, subject, ordinal, start, outcome)

        with patch("starlings.runner.subprocess.Popen", side_effect=first_start_fails), patch.object(runner.Run, "finish_attempt", lose_outcome):
            status, failure = call(fixture, runner.run, plan["plan_id"])
        self.assertEqual(status, "invalid")
        self.assertIn("prior attempt has no finalized outcome", failure.message)
        self.assertEqual(spawn_count, 1)
        with fixture.context() as ctx:
            starts = ctx.store.connection.execute("SELECT ordinal FROM run_attempt_starts WHERE subject_id='journey'").fetchall()
            outcomes = ctx.store.connection.execute("SELECT ordinal FROM run_attempt_outcomes WHERE subject_id='journey'").fetchall()
            self.assertEqual([row["ordinal"] for row in starts], [1])
            self.assertEqual(outcomes, [])

    def test_one_subject_retry_budget_is_shared_instead_of_refreshed(self):
        with tempfile.TemporaryDirectory(prefix="starlings-time-budget-") as temporary:
            marker = str(Path(temporary) / "first-run")
            source = port_source("normal")
            injection = f'''elif verb == "run":
    import time
    from pathlib import Path
    if not Path({marker!r}).exists():
        time.sleep(1.1)
        Path({marker!r}).touch()
        value = {{"schema":1,"kind":"check-port-evidence","status":"infrastructure_failure","candidate_id":candidate_id,"candidate_fingerprint":candidate_fp,"binding_fingerprint":binding_fp,"base":base,"head":head,"plan_fingerprint":option("--plan-fingerprint"),"reason":"dependency temporarily unavailable","checks":[{{"id":"unit","status":"infrastructure_failure"}}],"extensions":{{"starlings_retry":{{"schema":1,"failure_classes":{{"unit":"dependency_unavailable"}}}}}}}}
        print(json.dumps(value,separators=(",",":"))); raise SystemExit(4)
    time.sleep(1.1)
'''
            source = source.replace('elif verb == "run":\n', injection)
            policy = parse(standard_policy(scope="full"))
            policy["schema"] = 2
            policy["port"] = {"schema": 1, "argv": ["python3", "checks/port.py"]}
            policy["retry"] = {"schema": 1, "max_attempts": 2, "classes": ["dependency_unavailable"]}
            fixture = Fixture(policy=render(policy), files=FILES | {"checks/port.py": source})
            self.addCleanup(fixture.close)
            self.ready(fixture)
            self.stage(fixture)
            plan = ok(self, call(fixture, verifier.plan, "b1", "staging"))
            started = time.monotonic()
            status, failure = call(fixture, runner.run, plan["plan_id"], timeout=2)
            elapsed = time.monotonic() - started
            self.assertEqual(status, "failed")
            attempts = [json.loads(row[1]) for row in self.attempt_rows(fixture, failure.data["run_id"], "@check-port-run")]
            self.assertEqual(len(attempts), 2)
            self.assertEqual(attempts[0]["status"], "infrastructure_failure")
            self.assertEqual(attempts[0]["failure_class"], "dependency_unavailable")
            self.assertEqual(attempts[1]["status"], "infrastructure_failure")
            self.assertIsNone(attempts[1]["failure_class"])
            self.assertIn("check-port run timed out", failure.data["check_port"]["reason"])
            self.assertLess(elapsed, 2.7)

    def test_default_plan2_and_plan3_keep_single_attempt_and_ignore_legacy_extension(self):
        for with_port in (False, True):
            with self.subTest(with_port=with_port):
                policy = parse(standard_policy(scope="full"))
                if with_port:
                    policy["schema"] = 2
                    policy["port"] = {"schema": 1, "argv": ["python3", "checks/port.py"]}
                    source = port_source("normal").replace(
                        'print(json.dumps(value,separators=(",",":")))',
                        'if verb == "run": value["extensions"] = {"starlings_retry":{"schema":1,"failure_classes":{"unit":"dependency_unavailable"}}}\nprint(json.dumps(value,separators=(",",":")))',
                    )
                    files = FILES | {"checks/port.py": source}
                else:
                    files = FILES
                fixture = Fixture(policy=render(policy), files=files)
                self.addCleanup(fixture.close)
                self.ready(fixture)
                self.stage(fixture)
                planned = ok(self, call(fixture, verifier.plan, "b1", "staging"))
                self.assertEqual(planned["plan"]["schema"], 3 if with_port else 2)
                result = ok(self, call(fixture, runner.run, planned["plan_id"]))
                self.assertEqual(result["outcome"], "passed")
                with fixture.context() as ctx:
                    self.assertEqual(ctx.store.connection.execute("SELECT count(*) FROM run_attempt_starts WHERE run_id=?", (result["run_id"],)).fetchone()[0], 0)
                self.assertFalse(any("retry-attempts/" in path for path, _ in result["receipt"]["artifacts"]))
