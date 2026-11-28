import json
import unittest

import test_enforcement as te
import test_promotion as tp
import test_verifier as tv
from starlings import batches, enforcement, provenance, verifier
from starlings.policy import parse, render


def trunk_policy(source=None, target="main"):
    policy = parse(source or tp.gated_policy())
    policy["schema"] = 2
    policy.pop("staging")
    policy.pop("release")
    policy["managed"] = {"schema": 1, "topology": "trunk-only", "target": target}
    return render(policy)


class TrunkTrustResourceTests(tv.VerifierCase):
    def managed_commit(self, fixture, target="main"):
        return fixture.external_commit("dev", "starlings.toml", trunk_policy(target=target))

    def test_first_managed_trust_and_gate_target_use_only_configured_target(self):
        fixture = self.make(tp.gated_policy())
        commit = self.managed_commit(fixture, "release/preview")
        result = self.trust(fixture, commit=commit)
        with fixture.context() as ctx:
            policy = verifier.trusted_policy(ctx, result["digest"])
            resources = verifier.trust_resources(ctx, fixture.authority, policy)
        self.assertEqual(resources, [f"target:{fixture.authority}:refs/heads/release/preview"])
        policy = parse(trunk_policy(target="release/preview"))
        self.assertEqual(verifier.gate_target(policy, "release"), "refs/heads/release/preview")
        self.assertEqual(verifier.gate_target(policy, "staging"), "refs/heads/release/preview")

    def test_topology_transition_fences_current_and_in_flight_batch_targets(self):
        fixture = self.make(tp.gated_policy())
        legacy_commit = fixture.head("dev")
        first = self.trust(fixture, commit=legacy_commit)
        managed_source = trunk_policy(target="main").encode()
        with fixture.context() as ctx:
            head = fixture.head("main")
            provenance.set_active_baseline(
                ctx.store, fixture.authority, str(fixture.authority), "refs/heads/main", head,
                expected_version=0, expected_record_id=None,
            )
            batches.prepare(ctx, "trunk-flight", ["api"], fixture.authority, managed_source)
        managed_commit = fixture.external_commit("dev", "starlings.toml", managed_source.decode())
        with fixture.context() as ctx:
            resources = verifier.trust_resources(
                ctx, fixture.authority, verifier.policy_at_commit(fixture.authority, managed_commit)[0],
            )
        self.assertEqual(
            resources,
            [
                f"target:{fixture.authority}:refs/heads/dev",
                f"target:{fixture.authority}:refs/heads/main",
            ],
        )
        self.assertFalse(any(resource.endswith(":refs/heads/") for resource in resources))

        managed_trust = self.trust(fixture, first["digest"], managed_commit)
        with fixture.context() as ctx:
            reverse = verifier.trust_resources(ctx, fixture.authority, parse(tp.gated_policy()))
        self.assertEqual(resources, reverse)
        with fixture.context() as ctx:
            self.assertEqual(managed_trust["digest"], verifier.current_trust(ctx.store.connection, str(fixture.authority))["digest"])

    def test_real_managed_target_lease_blocks_trust(self):
        fixture = self.make(tp.gated_policy())
        with fixture.context() as ctx:
            blocker = ctx.store.acquire(f"target:{fixture.authority}:refs/heads/main", "promotion-owner", 600)
        commit = self.managed_commit(fixture, "main")
        outcome = tv.call(fixture, verifier.trust, str(fixture.authority), commit, "review:managed")
        self.assertEqual((outcome[0], outcome[1].code), ("blocked", "lease-held"))
        with fixture.context() as ctx:
            ctx.store.release(blocker)


class TrunkEnforcementTests(te.EnforcementCase):
    def test_managed_trust_protects_exact_target_and_hook_checks_update_delete(self):
        fixture = self.make(trunk_policy(target="release/preview"))
        tv.ok(self, tv.call(fixture, verifier.trust, str(fixture.authority), fixture.head("dev"), "review:managed"))
        protected = self.protect(fixture)
        exact = ["refs/heads/release/preview"]
        self.assertEqual(protected["protected_refs"], exact)
        row = self.rows(fixture, "SELECT protected_refs FROM authorities")[0]
        self.assertEqual(json.loads(row["protected_refs"]), exact)
        probe = enforcement.probe(fixture.state, fixture.authority)
        self.assertEqual(probe["protected_refs"], exact)
        head = fixture.head("dev")
        for new in (fixture.head("main"), "0" * len(head)):
            denied = self.intent(fixture, exact[0], head, new)
            self.assertEqual((denied.status, denied.code), ("blocked", "ref-update-refused"))
        landed = fixture.head("main")
        with fixture.context() as ctx:
            ctx.store.connection.execute("PRAGMA foreign_keys=OFF")
            with ctx.store.transaction() as tx:
                tx.execute(
                    "INSERT INTO promotions(id,batch,gate,plan_id,receipt_id,candidate_id,approvals,authority,repository,target,old,new,tree,parents,sources,state,created) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        "promotion:managed-hook", "managed-batch", "release", "plan:" + "a" * 64,
                        "receipt:" + "b" * 64, "candidate:" + "c" * 64, "[]", str(fixture.authority),
                        str(fixture.authority), exact[0], head, landed, "d" * 40, json.dumps([head, landed]),
                        "[]", "intent", 1700000000,
                    ),
                )
            ctx.store.connection.execute("PRAGMA foreign_keys=ON")
        allowed = self.intent(fixture, exact[0], head, landed)
        self.assertEqual(allowed["intent"], "promotion:managed-hook")

    def test_batch_fallback_ignores_empty_managed_staging_sentinel(self):
        fixture = self.make(trunk_policy(target="main"))
        with fixture.context() as ctx:
            head = fixture.head("main")
            provenance.set_active_baseline(
                ctx.store, fixture.authority, str(fixture.authority), "refs/heads/main", head,
                expected_version=0, expected_record_id=None,
            )
            batches.prepare(ctx, "trunk-batch", ["api"], fixture.authority)
        protected = self.protect(fixture)
        self.assertEqual(protected["protected_refs"], ["refs/heads/main"])
        self.assertNotIn("refs/heads/", protected["protected_refs"])
        self.assertFalse(any(ref.endswith("/refs/heads/") for ref in protected["protected_refs"]))
        self.assertEqual(enforcement.probe(fixture.state, fixture.authority)["protected_refs"], ["refs/heads/main"])


if __name__ == "__main__":
    unittest.main()
