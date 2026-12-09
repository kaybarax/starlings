"""Cross-lane prerequisites: a lane-level DAG, cycle refusal and explained staging decisions."""

import json
import os
from pathlib import Path
import tempfile
import unittest

from starlings import lane_deps
from starlings.lane_deps import DependencyError, Edge, TaskState, prerequisites_satisfied
from starlings.service import AuthorityContext, ModeConfiguration
from starlings.store import Store

NOW = 1_800_000_000.0
DIGEST = "sha256:" + "a" * 64
AUTHORITY = "/authority.git"


def context(roles=frozenset({"coordinator", "staging"}), principal_id="cooperative-local-owner"):
    mode = ModeConfiguration("cooperative", "gen-1", DIGEST, "trusted_startup_configuration")
    return AuthorityContext(mode, principal_id=principal_id, roles=frozenset(roles))


def codes(decision):
    return [reason["code"] for reason in decision.reasons]


class PureDependencyTests(unittest.TestCase):
    EDGES = (
        Edge("api", "t-api", "schema", "t-schema"),
        Edge("ui", "t-ui", "api", "t-api"),
    )

    def test_satisfied_prerequisites_allow_staging_and_unsatisfied_ones_are_explained(self):
        tasks = (TaskState("schema", "t-schema", "integrated"), TaskState("api", "t-api", "ready"), TaskState("ui", "t-ui", "ready"))
        self.assertTrue(prerequisites_satisfied(self.EDGES, tasks, "api").ok)
        self.assertTrue(prerequisites_satisfied(self.EDGES, tasks, "schema").ok)
        ui = prerequisites_satisfied(self.EDGES, tasks, "ui")
        self.assertFalse(ui.ok)
        [reason] = ui.reasons
        self.assertEqual((reason["code"], reason["prerequisiteLaneId"], reason["prerequisiteTask"], reason["state"]),
                         ("prerequisite-pending", "api", "t-api", "ready"))
        self.assertIn("api/t-api", reason["message"])
        staged = (TaskState("schema", "t-schema", "integrated"), TaskState("api", "t-api", "staged"), TaskState("ui", "t-ui", "ready"))
        self.assertTrue(prerequisites_satisfied(self.EDGES, staged, "ui").ok)

    def test_missing_parked_and_superseded_prerequisites_block_only_their_dependents(self):
        edges = self.EDGES + (Edge("docs", "t-docs", "schema", "t-schema"),)
        for state, code in (("parked", "prerequisite-parked"), ("superseded", "prerequisite-superseded"), (None, "prerequisite-missing")):
            with self.subTest(state=state):
                tasks = [TaskState("schema", "t-schema", "integrated"), TaskState("ui", "t-ui", "ready"),
                         TaskState("docs", "t-docs", "ready"), TaskState("solo", "t-solo", "ready")]
                if state is not None:
                    tasks.append(TaskState("api", "t-api", state))
                decisions = lane_deps.evaluate(edges, tuple(tasks), ("ui", "docs", "solo", "schema"))
                self.assertEqual(codes(decisions["ui"]), [code])
                # Independent lanes, and lanes whose own prerequisites hold, continue.
                self.assertTrue(decisions["docs"].ok)
                self.assertTrue(decisions["solo"].ok)
                self.assertTrue(decisions["schema"].ok)

    def test_cycles_are_detected_named_and_only_hold_their_own_lanes_and_dependents(self):
        edges = (
            Edge("a", "t-a", "b", "t-b"), Edge("b", "t-b2", "c", "t-c"), Edge("c", "t-c2", "a", "t-a0"),
            Edge("d", "t-d", "a", "t-a"), Edge("e", "t-e", "f", "t-f"),
        )
        self.assertEqual(lane_deps.lane_cycles(edges), (("a", "b", "c"),))
        tasks = tuple(TaskState(lane, task, "ready") for lane, task in (
            ("a", "t-a"), ("a", "t-a0"), ("b", "t-b"), ("b", "t-b2"), ("c", "t-c"), ("c", "t-c2"),
            ("d", "t-d"), ("e", "t-e"), ("f", "t-f")))
        tasks = tuple(item if item.lane_id != "f" else TaskState("f", "t-f", "integrated") for item in tasks)
        decision = prerequisites_satisfied(edges, tasks, "a")
        self.assertEqual(codes(decision), ["dependency-cycle", "prerequisite-blocked"])
        self.assertEqual(decision.reasons[0]["lanes"], ["a", "b", "c"])
        self.assertEqual(codes(prerequisites_satisfied(edges, tasks, "d")), ["prerequisite-blocked"])
        self.assertTrue(prerequisites_satisfied(edges, tasks, "e").ok)
        self.assertEqual(lane_deps.lane_cycles(self.EDGES), ())

    def test_cycle_if_added_reports_the_path_it_would_close(self):
        self.assertEqual(lane_deps.cycle_if_added(self.EDGES, Edge("schema", "t-s2", "ui", "t-ui")), ["schema", "ui", "api", "schema"])
        self.assertIsNone(lane_deps.cycle_if_added(self.EDGES, Edge("ui", "t-ui2", "schema", "t-schema")))

    def test_group_members_satisfy_each_other_only_when_ready(self):
        tasks = (TaskState("schema", "t-schema", "integrated"), TaskState("api", "t-api", "ready"), TaskState("ui", "t-ui", "ready"))
        self.assertTrue(prerequisites_satisfied(self.EDGES, tasks, "ui", staging_with=frozenset({"api"})).ok)
        pending = (TaskState("schema", "t-schema", "integrated"), TaskState("api", "t-api", "pending"), TaskState("ui", "t-ui", "ready"))
        self.assertEqual(codes(prerequisites_satisfied(self.EDGES, pending, "ui", staging_with=frozenset({"api"}))), ["prerequisite-pending"])

    def test_integrated_or_superseded_dependents_no_longer_wait(self):
        for state in ("integrated", "superseded"):
            tasks = (TaskState("api", "t-api", "pending"), TaskState("ui", "t-ui", state))
            self.assertTrue(prerequisites_satisfied(self.EDGES, tasks, "ui").ok)

    def test_refresh_of_either_side_is_re_evaluated_from_the_new_states(self):
        # The prerequisite lane refreshes and its task conflicts: it parks and
        # the dependent waits; after an exact-resolution review it is ready, and
        # once staged the dependent may stage.
        before = (TaskState("api", "t-api", "staged"), TaskState("ui", "t-ui", "ready"))
        self.assertTrue(prerequisites_satisfied(self.EDGES[1:], before, "ui").ok)
        parked = (TaskState("api", "t-api", "parked"), TaskState("ui", "t-ui", "ready"))
        self.assertEqual(codes(prerequisites_satisfied(self.EDGES[1:], parked, "ui")), ["prerequisite-parked"])
        resolved = (TaskState("api", "t-api", "ready"), TaskState("ui", "t-ui", "ready"))
        self.assertEqual(codes(prerequisites_satisfied(self.EDGES[1:], resolved, "ui")), ["prerequisite-pending"])
        restaged = (TaskState("api", "t-api", "staged"), TaskState("ui", "t-ui", "ready"))
        self.assertTrue(prerequisites_satisfied(self.EDGES[1:], restaged, "ui").ok)
        # The dependent lane refreshes onto a target that now contains the
        # prerequisite: the same edge is now satisfied by integration.
        integrated = (TaskState("api", "t-api", "integrated"), TaskState("ui", "t-ui", "ready"))
        self.assertTrue(prerequisites_satisfied(self.EDGES[1:], integrated, "ui").ok)

    def test_inputs_are_validated(self):
        with self.assertRaises(ValueError):
            prerequisites_satisfied([self.EDGES[0]], (), "api")
        with self.assertRaises(ValueError):
            prerequisites_satisfied(self.EDGES, (TaskState("api", "t-api", "merged"),), "api")
        with self.assertRaises(ValueError):
            prerequisites_satisfied(self.EDGES, (TaskState("api", "t-api", "ready"), TaskState("api", "t-api", "pending")), "api")
        with self.assertRaises(ValueError):
            prerequisites_satisfied((Edge("a", "t", "a", "u"),), (), "a")


class StoredDependencyTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        os.chmod(root, 0o700)
        self.store = Store(root / "starlings.db", lambda: NOW)
        self.addCleanup(self.store.close)
        with self.store.transaction() as c:
            for lane in ("schema", "api", "ui", "solo"):
                c.execute("INSERT INTO lane_identities VALUES (?, ?, ?, 'coordinator', 1)", (lane, AUTHORITY, lane))
                c.execute("INSERT INTO lane_tips VALUES (?, 1, ?, NULL, 'initialize', 'b1', NULL, 1)", (lane, "tip-" + lane))
            c.execute("INSERT INTO lane_identities VALUES ('elsewhere', '/other.git', 'elsewhere', 'coordinator', 1)")

    def add(self, lane, task, prerequisite_lane, prerequisite_task, ctx=None):
        return lane_deps.add_dependency(self.store, ctx or context(), lane_id=lane, task=task,
                                        prerequisite_lane_id=prerequisite_lane, prerequisite_task=prerequisite_task)

    def events(self):
        return [json.loads(row["record"]) for row in self.store.connection.execute(
            "SELECT record FROM audit_events WHERE event = 'lane-dependency' ORDER BY created, rowid")]

    def test_dependencies_are_recorded_audited_and_idempotent(self):
        row = self.add("api", "t-api", "schema", "t-schema")
        self.assertIsNone(row["withdrawn"])
        self.assertEqual(self.add("api", "t-api", "schema", "t-schema"), row)
        self.assertEqual(lane_deps.active_edges(self.store), (Edge("api", "t-api", "schema", "t-schema"),))
        [event] = self.events()
        self.assertEqual((event["outcome"], event["laneId"], event["prerequisiteLaneId"], event["method"]),
                         ("recorded", "api", "schema", "assignment.create"))

    def test_a_cycle_is_refused_with_its_path_and_audited(self):
        self.add("api", "t-api", "schema", "t-schema")
        self.add("ui", "t-ui", "api", "t-api")
        with self.assertRaises(DependencyError) as caught:
            self.add("schema", "t-schema-2", "ui", "t-ui")
        self.assertEqual((caught.exception.code, caught.exception.reason), ("invalid_request", "dependency-cycle"))
        self.assertIn("schema -> ui -> api -> schema", str(caught.exception))
        self.assertEqual(len(lane_deps.active_edges(self.store)), 2)
        self.assertEqual(self.events()[-1]["outcome"], "denied")
        self.assertTrue(self.events()[-1]["reason"].startswith("dependency-cycle"))
        self.assertEqual(lane_deps.lane_cycles(lane_deps.active_edges(self.store)), ())

    def test_only_a_coordinator_declares_and_lanes_must_exist_under_one_authority(self):
        with self.assertRaises(DependencyError) as caught:
            self.add("api", "t-api", "schema", "t-schema", ctx=context(roles={"worker"}))
        self.assertEqual(caught.exception.code, "policy_denied")
        self.assertEqual(self.events()[-1]["authorityDecision"], "denied_role")
        for lane, prerequisite, reason in (("api", "missing", "unknown-lane"), ("api", "elsewhere", "cross-authority"), ("api", "api", "self-dependency")):
            with self.subTest(prerequisite=prerequisite):
                with self.assertRaises(DependencyError) as caught:
                    self.add(lane, "t", prerequisite, "t2")
                self.assertEqual(caught.exception.reason, reason)
        self.assertEqual(lane_deps.active_edges(self.store), ())

    def test_withdrawal_keeps_the_row_and_frees_the_cycle_but_never_redeclares(self):
        self.add("api", "t-api", "schema", "t-schema")
        withdrawn = lane_deps.withdraw_dependency(self.store, context(), lane_id="api", task="t-api",
                                                  prerequisite_lane_id="schema", prerequisite_task="t-schema")
        self.assertEqual(withdrawn["withdrawn"], NOW)
        self.assertEqual(lane_deps.active_edges(self.store), ())
        self.add("schema", "t-schema-2", "api", "t-api")
        with self.assertRaises(DependencyError) as caught:
            self.add("api", "t-api", "schema", "t-schema")
        self.assertEqual(caught.exception.reason, "dependency-withdrawn")
        with self.assertRaises(DependencyError) as caught:
            lane_deps.withdraw_dependency(self.store, context(), lane_id="api", task="t-api",
                                          prerequisite_lane_id="schema", prerequisite_task="t-schema")
        self.assertEqual(caught.exception.code, "missing_dependency")
        self.assertEqual(self.store.connection.execute("SELECT count(*) FROM lane_dependencies").fetchone()[0], 2)

    def test_lane_refresh_keeps_the_graph_and_decisions_follow_task_states(self):
        self.add("ui", "t-ui", "api", "t-api")
        edges = lane_deps.active_edges(self.store)
        with self.store.transaction() as c:
            c.execute("INSERT INTO lane_tips VALUES ('api', 2, 'tip-api-2', 'tip-api', 'refresh', 'b2', 'op-1', 2)")
            c.execute("INSERT INTO lane_tips VALUES ('ui', 2, 'tip-ui-2', 'tip-ui', 'refresh', 'b2', 'op-2', 2)")
        self.assertEqual(lane_deps.active_edges(self.store), edges)
        parked = (TaskState("api", "t-api", "parked"), TaskState("ui", "t-ui", "ready"), TaskState("solo", "t-solo", "ready"))
        decisions = lane_deps.evaluate(lane_deps.active_edges(self.store, AUTHORITY), parked, ("ui", "solo"))
        self.assertEqual(codes(decisions["ui"]), ["prerequisite-parked"])
        self.assertTrue(decisions["solo"].ok)
        self.assertEqual(lane_deps.active_edges(self.store, "/other.git"), ())


if __name__ == "__main__":
    unittest.main()
