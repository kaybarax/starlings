import unittest

from starlings.weakening import TestWeakeningApproval, TestWeakeningAuthorization, TestWeakeningComparison


class TestWeakeningRecords(unittest.TestCase):
    def setUp(self):
        self.candidate = {
            "id": "candidate:" + "a" * 64,
            "base": "1" * 40,
            "commit": "2" * 40,
        }
        self.comparison = {
            "status": "compared",
            "base_plan_fingerprint": "3" * 64,
            "head_plan_fingerprint": "4" * 64,
            "base_port_version": "1",
            "head_port_version": "1",
            "changes": [{"kind": "step_disappeared", "group": "unit", "id": "test_a", "direction": "decrease"}],
            "base_invocations": [{"duration_seconds": 0.5}],
            "head_invocations": [{"duration_seconds": 0.7}],
        }

    def test_comparison_id_binds_candidate_policy_binding_plans_and_decreases(self):
        first = TestWeakeningComparison.from_port(self.candidate, "5" * 64, "6" * 64, self.comparison, ("alice",))
        repeated = TestWeakeningComparison.from_port(self.candidate, "5" * 64, "6" * 64, self.comparison, ("alice",))
        self.assertEqual(first.id, repeated.id)
        self.assertEqual(len(first.decreases), 1)
        self.assertTrue(first.complete)
        self.assertEqual(TestWeakeningComparison.from_dict(first.to_dict()), first)
        for keyword, value in (
            ("base", "7" * 40),
            ("head", "8" * 40),
            ("policy_digest", "9" * 64),
            ("binding_fingerprint", "a" * 64),
            ("authors", ("bob",)),
        ):
            fields = {
                "candidate_id": first.candidate_id,
                "base": first.base,
                "head": first.head,
                "policy_digest": first.policy_digest,
                "binding_fingerprint": first.binding_fingerprint,
                "comparison": first.comparison,
                "authors": first.authors,
            }
            fields[keyword] = value
            self.assertNotEqual(first.id, TestWeakeningComparison(**fields).id)
        tampered = first.to_dict()
        tampered["comparison"]["changes"][0]["id"] = "test_b"
        with self.assertRaisesRegex(ValueError, "content ID"):
            TestWeakeningComparison.from_dict(tampered)

    def test_incomplete_comparison_is_not_complete_or_empty(self):
        comparison = {**self.comparison, "status": "incomplete", "changes": [
            {"kind": "count_value_exposure_lost", "group": "unit", "id": "cases", "direction": "unknown"},
        ]}
        record = TestWeakeningComparison.from_port(self.candidate, "5" * 64, "6" * 64, comparison, ("alice",))
        self.assertFalse(record.complete)
        self.assertEqual(record.decreases, ())
        with self.assertRaisesRegex(ValueError, "incomplete"):
            record.require_approvable()

    def test_approval_and_intent_authorization_are_distinct_typed_proofs(self):
        comparison = TestWeakeningComparison.from_port(self.candidate, "5" * 64, "6" * 64, self.comparison, ("alice",))
        grant = TestWeakeningApproval(comparison.id, self.candidate["id"], "reviewer", "review-1", 100, 200)
        authorization = TestWeakeningAuthorization(
            comparison.id, self.candidate["id"], "5" * 64,
            (grant.id,), (grant.principal_id,), (grant.review,), 150,
        )
        self.assertNotEqual(grant.kind, authorization.kind)
        self.assertEqual(authorization.approval_ids, (grant.id,))
        with self.assertRaisesRegex(ValueError, "independent"):
            TestWeakeningAuthorization(
                comparison.id, self.candidate["id"], "5" * 64,
                (grant.id, grant.id), ("reviewer", "reviewer"), ("review-1", "review-2"), 150,
            )


if __name__ == "__main__":
    unittest.main()
