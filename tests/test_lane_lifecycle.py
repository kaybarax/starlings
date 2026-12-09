"""Batch lifecycle under rolling lanes: batch end, carry-over and aligned boundaries."""

import unittest

from starlings.lanes import BatchState, LaneState, aligned_boundary, batch_end, carry_over, mode_change_allowed

HEAD = "a" * 40
OLD = "b" * 40
RELEASE = "c" * 40


def lane(lane_id, **overrides):
    values = {"lane_id": lane_id, "tip": HEAD, "integrated": True}
    values.update(overrides)
    return LaneState(**values)


def state(mode="managed", lanes=(), **overrides):
    values = {"mode": mode, "integration_head": HEAD, "release_head": HEAD, "lanes": tuple(lanes)}
    values.update(overrides)
    return BatchState(**values)


def codes(decision):
    return [(reason["code"], reason.get("laneId")) for reason in decision.reasons]


class BatchEndTests(unittest.TestCase):
    def test_quiet_batch_ends_in_both_modes(self):
        for mode in ("batch", "managed"):
            with self.subTest(mode=mode):
                decision = batch_end(state(mode, [lane("ledger"), lane("reports")]))
                self.assertTrue(decision.ok)
                self.assertEqual(decision.reasons, ())

    def test_active_window_queued_request_or_pending_stage_holds_the_batch_open(self):
        decision = batch_end(state(
            lanes=[lane("ledger", stage_pending=True), lane("reports")],
            active_windows=1, queued_stage_requests=2,
        ))
        self.assertFalse(decision.ok)
        self.assertEqual(codes(decision), [
            ("active-release-window", None), ("queued-stage-request", None), ("lane-stage-pending", "ledger"),
        ])

    def test_unintegrated_parked_and_assigned_work_does_not_hold_a_managed_batch_open(self):
        lanes = [
            lane("ledger", tip=OLD, integrated=False),
            lane("reports", parked=True),
            lane("search", open_assignments=3),
        ]
        self.assertTrue(batch_end(state("managed", lanes)).ok)
        self.assertTrue(batch_end(state("batch", lanes)).ok)


class CarryOverTests(unittest.TestCase):
    def test_every_managed_lane_carries_with_its_work_and_readiness_resets(self):
        lanes = [
            lane("ledger"),
            lane("reports", tip=OLD, integrated=False, open_assignments=2),
            lane("search", parked=True),
        ]
        carried = carry_over(state("managed", lanes))
        self.assertEqual([item["laneId"] for item in carried], ["ledger", "reports", "search"])
        self.assertEqual(carried[0], {
            "laneId": "ledger", "tip": HEAD, "work": "integrated", "openAssignments": 0,
            "parked": False, "readiness": "reset",
        })
        self.assertEqual(carried[1]["work"], "unintegrated")
        self.assertEqual(carried[1]["tip"], OLD)
        self.assertEqual(carried[1]["openAssignments"], 2)
        self.assertTrue(carried[2]["parked"])
        self.assertTrue(all(item["readiness"] == "reset" for item in carried))

    def test_batch_lanes_never_carry(self):
        lanes = [lane("ledger", tip=OLD, integrated=False, open_assignments=1)]
        self.assertEqual(carry_over(state("batch", lanes)), ())

    def test_carry_over_is_refused_while_the_batch_cannot_end(self):
        with self.assertRaisesRegex(ValueError, "batch cannot end"):
            carry_over(state("managed", [lane("ledger")], active_windows=1))


class AlignedBoundaryTests(unittest.TestCase):
    def test_fully_integrated_quiet_state_is_aligned(self):
        for mode in ("batch", "managed"):
            with self.subTest(mode=mode):
                decision = aligned_boundary(state(mode, [lane("ledger"), lane("reports")]))
                self.assertTrue(decision.ok)
                self.assertTrue(mode_change_allowed(state(mode, [lane("ledger")])).ok)

    def test_no_lanes_is_aligned_when_targets_agree(self):
        self.assertTrue(aligned_boundary(state("managed", [])).ok)

    def test_each_kind_of_outstanding_work_breaks_alignment(self):
        decision = aligned_boundary(state(
            "managed",
            [
                lane("ledger", tip=OLD, integrated=False),
                lane("reports", open_assignments=1),
                lane("search", parked=True),
                lane("index", stage_pending=True),
            ],
            release_head=RELEASE, queued_stage_requests=1,
        ))
        self.assertFalse(decision.ok)
        self.assertEqual(codes(decision), [
            ("queued-stage-request", None),
            ("lane-stage-pending", "index"),
            ("release-behind-integration", None),
            ("lane-unintegrated", "ledger"),
            ("lane-open-assignments", "reports"),
            ("lane-parked", "search"),
        ])
        self.assertFalse(mode_change_allowed(state("managed", [lane("ledger", parked=True)])).ok)

    def test_trunk_only_aligns_on_one_head(self):
        # Under trunk-only the integration and release target are the same ref.
        self.assertTrue(aligned_boundary(state("managed", [lane("ledger")], release_head=HEAD)).ok)

    def test_an_ended_batch_is_not_necessarily_aligned(self):
        lanes_state = state("managed", [lane("ledger", tip=OLD, integrated=False)])
        self.assertTrue(batch_end(lanes_state).ok)
        self.assertFalse(aligned_boundary(lanes_state).ok)


class InputValidationTests(unittest.TestCase):
    def test_invalid_inputs_are_refused(self):
        with self.assertRaisesRegex(ValueError, "mode"):
            batch_end(state("mirror"))
        with self.assertRaisesRegex(ValueError, "duplicate lane"):
            batch_end(state(lanes=[lane("ledger"), lane("ledger")]))
        with self.assertRaisesRegex(ValueError, "counts"):
            batch_end(state(active_windows=-1))
        with self.assertRaisesRegex(ValueError, "counts"):
            batch_end(state(lanes=[lane("ledger", open_assignments=True)]))
        with self.assertRaisesRegex(ValueError, "lane ID"):
            batch_end(state(lanes=[lane("")]))
        with self.assertRaisesRegex(ValueError, "integrated"):
            batch_end(state(lanes=[lane("ledger", integrated=1)]))


if __name__ == "__main__":
    unittest.main()
