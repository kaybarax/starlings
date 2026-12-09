"""Policy tests for the versioned managed-lane opt-in and the default lane mode."""

import copy
import unittest

from fixtures import Fixture, policy_text
from starlings import batches, verifier
from starlings.policy import (
    LaneMode, PolicyError, effective_targets, gate_required, lane_mode, managed_topology, parse, preset, render, validate,
)

MIRROR = {"mode": "mirror", "upstream": "file:///tmp/upstream.git"}


def managed_lanes(data, authority=None):
    data = copy.deepcopy(data)
    data["schema"] = 2
    data["lanes"] = {"schema": 1, "mode": "managed"}
    if authority is not None:
        data["authority"] = authority
    return data


def trunk(data):
    data = copy.deepcopy(data)
    data.pop("staging")
    data.pop("release")
    data["schema"] = 2
    data["managed"] = {"schema": 1, "topology": "trunk-only", "target": "main"}
    return data


class DefaultLaneModeTests(unittest.TestCase):
    def test_schema1_and_schema2_without_lanes_keep_batch_lanes(self):
        schema_one = preset("release-only")
        schema_two = dict(copy.deepcopy(schema_one), schema=2)
        for data in (schema_one, schema_two, dict(copy.deepcopy(schema_one), authority=MIRROR), trunk(schema_one)):
            with self.subTest(schema=data["schema"], authority=data["authority"]["mode"], managed="managed" in data):
                parsed = parse(render(data))
                self.assertEqual(parsed, data)
                self.assertNotIn("lanes", parsed)
                mode = lane_mode(parsed)
                self.assertIsInstance(mode, LaneMode)
                self.assertEqual(mode, LaneMode("batch", None, "none"))
                self.assertFalse(mode.managed)

    def test_default_mirror_policy_is_unchanged_by_the_lane_mode_reader(self):
        data = dict(preset("each-lane-release"), authority=MIRROR)
        before = render(data)
        self.assertEqual(lane_mode(data).mode, "batch")
        self.assertEqual(render(data), before)
        self.assertEqual(effective_targets(data), ("main", "dev"))
        self.assertIsNone(managed_topology(data))


class ManagedLaneModeTests(unittest.TestCase):
    def test_managed_lanes_are_an_explicit_schema2_opt_in_and_roundtrip(self):
        base = preset("each-lane-release")
        cases = (
            (managed_lanes(base), "authority"),
            (managed_lanes(base, MIRROR), "mirror"),
            (managed_lanes(trunk(base)), "authority"),
            (managed_lanes(trunk(base), MIRROR), "mirror"),
        )
        for data, publication in cases:
            with self.subTest(authority=data["authority"]["mode"], managed="managed" in data):
                text = render(data)
                self.assertIn('[lanes]\nschema = 1\nmode = "managed"\n', text)
                parsed = parse(text)
                self.assertEqual(parsed, data)
                mode = lane_mode(parsed)
                self.assertEqual(mode, LaneMode("managed", 1, publication))
                self.assertTrue(mode.managed)

    def test_managed_lanes_do_not_change_topology_or_targets(self):
        base = preset("each-lane-release")
        self.assertEqual(effective_targets(managed_lanes(base, MIRROR)), ("main", "dev"))
        self.assertIsNone(managed_topology(managed_lanes(base)))
        self.assertEqual(effective_targets(managed_lanes(trunk(base))), ("main",))
        self.assertEqual(managed_topology(managed_lanes(trunk(base))).target, "main")

    def test_malformed_or_unversioned_lane_selectors_fail_closed(self):
        base = managed_lanes(preset("each-lane-release"))
        cases = [
            ({"schema": 1}, "required fields"),
            ({"mode": "managed"}, "required fields"),
            ({"schema": 1, "mode": "managed", "publish": True}, "unknown fields"),
            ({"schema": 3, "mode": "managed"}, "only integer lanes schema versions 1 and 2"),
            ({"schema": True, "mode": "managed"}, "only integer lanes schema versions 1 and 2"),
            ({"schema": "1", "mode": "managed"}, "only integer lanes schema versions 1 and 2"),
            ({"schema": 1, "mode": "batch"}, "expected one of managed"),
            ({"schema": 1, "mode": "mirror"}, "expected one of managed"),
            ({"schema": 1, "mode": ""}, "expected one of managed"),
            ("managed", "expected a table"),
            ([], "expected a table"),
        ]
        for value, message in cases:
            with self.subTest(value=value):
                data = copy.deepcopy(base)
                data["lanes"] = value
                with self.assertRaisesRegex(PolicyError, message):
                    validate(data)

    def test_lane_selector_requires_policy_schema2(self):
        data = managed_lanes(preset("each-lane-release"))
        data["schema"] = 1
        with self.assertRaisesRegex(PolicyError, r"lanes: the \[lanes\] selector requires policy schema 2"):
            validate(data)

    def test_managed_lane_mode_is_never_inferred(self):
        # Neither lane-like branch names nor an upstream select managed lanes.
        data = dict(preset("each-lane-release"), schema=2, authority=MIRROR, staging="lanes/dev")
        self.assertEqual(lane_mode(validate(data)).mode, "batch")


class ManagedLaneBatchRefusalTests(unittest.TestCase):
    def test_batch_prepare_refuses_managed_lane_policy_without_writing(self):
        policy = managed_lanes(preset("each-lane-release"))
        policy["project"] = "fixture-project"
        fixture = Fixture(policy=render(policy))
        self.addCleanup(fixture.close)
        status, failure = fixture.call("prepare", "b1", ["ledger"], str(fixture.authority))
        # The same status as the other unsupported-topology refusals.
        self.assertEqual(status, "blocked")
        self.assertEqual(batches.EXIT[status], 5)
        self.assertEqual(failure.code, "unsupported")
        self.assertIn("managed-lane mode", str(failure))
        self.assertEqual(failure.data, {"lanes": {"schema": 1, "mode": "managed"}})
        with fixture.context() as ctx:
            self.assertEqual(ctx.store.connection.execute("SELECT count(*) FROM batches").fetchone()[0], 0)

    def test_an_existing_batch_stops_once_a_managed_lane_policy_is_trusted(self):
        source = policy_text()
        fixture = Fixture(policy=source)
        self.addCleanup(fixture.close)
        with fixture.context() as ctx:
            first = verifier.trust(ctx, str(fixture.authority), fixture.head("dev"), "review:policy")[1]
        self.assertEqual(fixture.call("prepare", "b1", ["ledger"], str(fixture.authority))[0], "ok")
        work = fixture.call("assign", "b1", "solo", "ledger", "worker-a", [])[1]
        head = fixture.work(work["worktree"], {"ledger.txt": "entry = 1\n"}, "solo change")
        self.assertEqual(fixture.call("handoff", "b1", "solo", head, "review:solo", [])[0], "ok")
        opted = managed_lanes(parse(source))
        commit = fixture.external_commit("dev", "starlings.toml", render(opted))
        with fixture.context() as ctx:
            trusted = verifier.trust(ctx, str(fixture.authority), commit, "review:lanes", first["digest"])[1]
        for name, args in (("assemble", ("b1", "ledger")), ("freeze", ("b1", "ledger")), ("stage", ("b1", ["ledger"]))):
            with self.subTest(command=name):
                status, failure = fixture.call(name, *args)
                self.assertEqual((status, failure.code), ("blocked", "unsupported"))
                self.assertIn("managed-lane mode", str(failure))
                self.assertEqual(failure.data["trusted_digest"], trusted["digest"])
        with fixture.context() as ctx:
            with self.assertRaises(batches.Failure) as raised:
                verifier.plan(ctx, "b1", "release")
            self.assertEqual((raised.exception.status, raised.exception.code), ("blocked", "unsupported"))
            lane = ctx.store.connection.execute("SELECT frozen FROM lanes WHERE batch = 'b1' AND name = 'ledger'").fetchone()
            self.assertFalse(lane["frozen"])

    def test_assign_handoff_and_resolve_refuse_a_batch_once_managed_lanes_are_trusted(self):
        source = policy_text()
        fixture = Fixture(policy=source)
        self.addCleanup(fixture.close)
        with fixture.context() as ctx:
            first = verifier.trust(ctx, str(fixture.authority), fixture.head("dev"), "review:policy")[1]
        self.assertEqual(fixture.call("prepare", "b1", ["ledger"], str(fixture.authority))[0], "ok")
        work = fixture.call("assign", "b1", "solo", "ledger", "worker-a", [])[1]
        head = fixture.work(work["worktree"], {"ledger.txt": "entry = 1\n"}, "solo change")
        opted = managed_lanes(parse(source))
        commit = fixture.external_commit("dev", "starlings.toml", render(opted))
        with fixture.context() as ctx:
            trusted = verifier.trust(ctx, str(fixture.authority), commit, "review:lanes", first["digest"])[1]
            before = {table: ctx.store.connection.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
                      for table in ("tasks", "resolutions", "requests")}
        calls = (
            ("assign", ("b1", "second", "ledger", "worker-b", [])),
            ("handoff", ("b1", "solo", head, "review:solo", [])),
            ("resolve", ("b1", "ledger", "solo", head, "review:resolution")),
        )
        for name, args in calls:
            with self.subTest(command=name):
                status, failure = fixture.call(name, *args)
                self.assertEqual((status, failure.code), ("blocked", "unsupported"))
                self.assertIn("managed-lane mode", str(failure))
                self.assertEqual(failure.data["trusted_digest"], trusted["digest"])
        with fixture.context() as ctx:
            after = {table: ctx.store.connection.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
                     for table in ("tasks", "resolutions", "requests")}
            self.assertEqual(after, before)
            task = ctx.store.connection.execute("SELECT state, head FROM tasks WHERE batch = 'b1' AND name = 'solo'").fetchone()
            self.assertEqual((task["state"], task["head"]), ("assigned", None))

    def test_batch_prepare_still_accepts_the_default_lane_mode(self):
        fixture = Fixture()
        self.addCleanup(fixture.close)
        status, data = fixture.call("prepare", "b1", ["ledger"], str(fixture.authority))
        self.assertEqual(status, "ok")
        self.assertEqual(data["lanes"], ["ledger"])


class GateRequiredTests(unittest.TestCase):
    """The staging-gate rule of the batch-lane stage, failing closed on a gate that cannot be read."""

    def test_a_scope_or_an_approval_makes_a_gate_protected(self):
        policy = preset("release-only")
        self.assertFalse(gate_required(policy, "staging"))
        self.assertTrue(gate_required(policy, "release"))
        policy["gates"]["staging"]["approvals"] = 1
        self.assertTrue(gate_required(policy, "staging"))
        self.assertTrue(gate_required(preset("each-lane-release"), "staging"))

    def test_an_unreadable_gate_counts_as_protected(self):
        for policy in ({}, {"gates": None}, {"gates": {}}, {"gates": {"staging": {}}}, {"gates": {"staging": {"scope": None}}},
                       {"gates": {"staging": {"scope": "none", "approvals": "0"}}}, {"gates": {"staging": {"scope": "none", "approvals": -1}}}, None):
            with self.subTest(policy=policy):
                self.assertTrue(gate_required(policy, "staging"))


if __name__ == "__main__":
    unittest.main()
