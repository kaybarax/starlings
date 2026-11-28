"""Managed trunk target names always project to one physical Git ref."""

import hashlib
import json
import unittest
from unittest.mock import patch

from fixtures import git
from starlings import audit, gitops, provenance, release_windows, topology, trunk_candidates, verifier

class TrunkTargetIdentityTests(unittest.TestCase):
    def test_qualified_looking_branch_name_resolves_to_its_doubled_physical_ref(self):
        from test_trunk_candidates import TrunkCandidateFlowTests

        fixture = TrunkCandidateFlowTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        branch_name = "refs/heads/team/trunk"
        target_ref = "refs/heads/refs/heads/team/trunk"
        git(fixture.mirror.seed, "checkout", "--quiet", "main")
        git(fixture.mirror.seed, "branch", branch_name)
        git(fixture.mirror.seed, "push", "--quiet", str(fixture.mirror.upstream), f"{target_ref}:{target_ref}")

        from starlings.policy import render

        def render_nested_target(policy):
            policy["managed"]["target"] = branch_name
            return render(policy)

        with patch("test_trunk_candidates.render", side_effect=render_nested_target):
            ctx = fixture._context((("lane-a", fixture.tip_a),))
        self.addCleanup(ctx.close)
        with audit.scope(ctx.store, method="release.execute", operation_id="identity-op", correlation_id="identity-corr"):
            policy = json.loads(ctx.store.connection.execute(
                "SELECT policy FROM batches WHERE name='trunk-batch'",
            ).fetchone()[0])
            self.assertEqual(topology.managed_target_ref(policy), target_ref)
            self.assertNotEqual(topology.managed_target_ref(policy), "refs/heads/team/trunk")
            with self.assertRaisesRegex(ValueError, "differs from its recorded topology"):
                provenance._verify_landed_trunk_edge(
                    ctx, fixture.mirror.upstream, str(fixture.mirror.upstream),
                    "refs/heads/team/trunk", fixture.base, fixture.base,
                    {}, {}, policy,
                )
            resource = f"target:{fixture.mirror.upstream}:{target_ref}"
            window = release_windows.begin(
                ctx.store, str(fixture.mirror.upstream), target_ref,
                operation_id="identity-op", correlation_id="identity-corr",
                request_digest=hashlib.sha256(b"identity-op").hexdigest(),
                protected_targets=(resource,), seconds=600,
            )
            target_lease = ctx.store.acquire(resource, "identity-op", 600)
            self.addCleanup(lambda: ctx.store.release(target_lease))
            permit = release_windows.issue_write_permit(ctx.store, window["id"], window["_lease"])

            inputs, replayed = trunk_candidates.freeze_inputs(ctx, "trunk-batch", window["id"], release_permit=permit)
            self.assertFalse(replayed)
            self.assertEqual(inputs.target, target_ref)
            self.assertEqual(inputs.base, fixture.base)
            output, built_again = trunk_candidates.build(ctx, inputs.id, release_permit=permit)
            self.assertFalse(built_again)
            self.assertEqual(output.inputs_id, inputs.id)
            self.assertEqual(output.target, target_ref)
            core, _, frozen = trunk_candidates.output_for_window(ctx, "trunk-batch", release_permit=permit)
            self.assertEqual(core.target, target_ref)
            self.assertEqual(frozen["inputs"].id, inputs.id)
            self.assertEqual(frozen["output"].id, output.id)
            _, planned = verifier.plan(ctx, "trunk-batch", "release", release_permit=permit)
            plan_row = ctx.store.connection.execute(
                "SELECT * FROM plans WHERE id=?", (planned["plan_id"],),
            ).fetchone()
            self.assertEqual(plan_row["target"], target_ref)
            binding = ctx.store.connection.execute(
                "SELECT input_id,candidate_id FROM trunk_candidate_plan_bindings WHERE plan_id=?",
                (planned["plan_id"],),
            ).fetchone()
            self.assertEqual(tuple(binding), (inputs.id, output.id))
            self.assertEqual(gitops.resolve(fixture.mirror.upstream, target_ref), fixture.base)
