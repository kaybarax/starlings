import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fixtures import Mirror
from starlings import audit, runner, signer, trunk_candidates, verifier
from starlings.adapters import host, templates
from starlings.adapters.fake_github import FakeHost
from starlings.adapters.github import GitHubHost
from starlings.batches import Failure
from starlings.contracts import Candidate
from starlings.policy import parse, preset, render


WORKFLOW = ".github/workflows/starlings-caller.yml"


def policy(target="release/preview", hosted=True):
    value = preset("each-lane-release")
    value["schema"] = 2
    value.pop("staging")
    value.pop("release")
    value["managed"] = {"schema": 1, "topology": "trunk-only", "target": target}
    value["github"] = {
        "adapter": "fake", "host": "fake.test", "workflow": WORKFLOW,
        "reusable_workflow": "example/check.yml@" + "a" * 40,
    }
    for gate in ("staging", "release"):
        value["gates"][gate]["scope"] = "full" if hosted and gate == "release" else "none"
        value["gates"][gate]["checks"] = ["check"] if value["gates"][gate]["scope"] != "none" else []
        if value["gates"][gate]["scope"] != "none":
            value["gates"][gate].update({"executor": "github", "environment": "native"})
    if not hosted:
        value["fully_verified_release"] = False
    value["checks"] = {"check": ["true"]}
    return parse(render(value))


def context(target="refs/heads/release/preview"):
    candidate = Candidate("repo", "authority", target, "1" * 40, ("1" * 40,), "2" * 40, "3" * 40).to_dict()
    candidate["id"] = Candidate(
        candidate["repository"], candidate["authority"], candidate["target"], candidate["base"],
        tuple(candidate["parents"]), candidate["tree"], candidate["commit"],
    ).id
    plan = SimpleNamespace(id="plan:" + "4" * 64, candidate_id=candidate["id"], gate="release")
    return candidate, plan


class ManagedHostRoutingTests(unittest.TestCase):
    def test_managed_routes_one_target_and_exact_candidate_source(self):
        candidate, plan = context()
        value = policy()
        route = host.registration(value, "b1", ["api"], candidate, plan)
        self.assertEqual(route, {
            "branches": ["release/preview"],
            "sources": ["starlings/candidates/" + "3" * 40],
            "managed_candidate": {
                "plan_id": plan.id,
                "candidate_id": candidate["id"],
                "target_ref": "refs/heads/release/preview",
                "candidate_base": "1" * 40,
                "head_sha": "3" * 40,
                "source": "starlings/candidates/" + "3" * 40,
            },
        })
        event = host.submission_event(value, "b1", "release", ["api"], candidate, plan)
        self.assertEqual(event["base"], "release/preview")
        self.assertEqual(event["source"], "starlings/candidates/" + "3" * 40)
        self.assertEqual(event["target_ref"], candidate["target"])

    def test_managed_routing_preserves_policy_valid_plus_and_unicode_targets(self):
        for branch in ("release+blue/preview", "发布/预览"):
            with self.subTest(branch=branch):
                candidate, plan = context("refs/heads/" + branch)
                route = host.registration(policy(target=branch), "b1", ["api"], candidate, plan)
                self.assertEqual(route["branches"], [branch])
                self.assertEqual(route["managed_candidate"]["target_ref"], "refs/heads/" + branch)

    def test_missing_or_inconsistent_candidate_context_fails_closed(self):
        value = policy()
        candidate, plan = context()
        with self.assertRaises(Failure):
            host.registration(value, "b1", ["api"])
        wrong_target = dict(candidate, target="refs/heads/main")
        with self.assertRaises(Failure):
            host.registration(value, "b1", ["api"], wrong_target, plan)

    def test_fake_host_rejects_forged_source_target_head_and_plan_before_recording(self):
        candidate, plan = context()
        value = policy()
        route = host.registration(value, "b1", ["api"], candidate, plan)
        event = host.submission_event(value, "b1", "release", ["api"], candidate, plan)
        admission = host.invocation_admission(value, "release", candidate, plan)
        with tempfile.TemporaryDirectory() as temporary:
            fake = FakeHost(Path(temporary))
            fake.configure(WORKFLOW, route)
            payload = {"candidate_id": candidate["id"], "plan_id": plan.id, "argv": ["true"]}
            with self.assertRaises(Failure):
                fake.submit_job("repo", "check", WORKFLOW, "check.yml@" + "a" * 40, candidate["commit"], event, payload)
            with self.assertRaises(Failure):
                fake.submit_job("repo", "check", WORKFLOW, "check.yml@" + "a" * 40, candidate["commit"], event, payload, admission=host.HostAdmission("legacy"))
            fake.submit_job("repo", "check", WORKFLOW, "check.yml@" + "a" * 40, candidate["commit"], event, payload, admission=admission)
            self.assertEqual(len(fake.store["runs"]), 1)
            same_candidate_new_plan = SimpleNamespace(id="plan:" + "5" * 64, candidate_id=candidate["id"], gate="release")
            stale_admission = host.invocation_admission(value, "release", candidate, same_candidate_new_plan)
            with self.assertRaises(Failure):
                fake.submit_job("repo", "check", WORKFLOW, "check.yml@" + "a" * 40, candidate["commit"], event, payload, admission=stale_admission)
            self.assertEqual(len(fake.store["runs"]), 1)
            mutations = [
                (dict(event, source="starlings/candidates/" + "5" * 40), candidate["commit"], payload),
                (dict(event, target_ref="refs/heads/main"), candidate["commit"], payload),
                (dict(event, base="main"), candidate["commit"], payload),
                (event, "5" * 40, payload),
                (event, candidate["commit"], {**payload, "plan_id": "plan:" + "5" * 64}),
                (event, candidate["commit"], {**payload, "candidate_id": "candidate:" + "5" * 64}),
                ({key: value for key, value in event.items() if key != "plan_id"}, candidate["commit"], payload),
            ]
            for forged, head, body in mutations:
                with self.subTest(event=forged, head=head):
                    with self.assertRaises(Failure):
                        fake.submit_job("repo", "check", WORKFLOW, "check.yml@" + "a" * 40, head, forged, body, admission=admission)
                    self.assertEqual(len(fake.store["runs"]), 1)

    def test_real_adapter_rejects_lost_managed_route_before_candidate_upload(self):
        candidate, plan = context()
        value = policy()
        route = host.registration(value, "b1", ["api"], candidate, plan)
        event = host.submission_event(value, "b1", "release", ["api"], candidate, plan)
        admission = host.invocation_admission(value, "release", candidate, plan)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            objects = root / "objects"
            objects.mkdir()
            state = root / "state"
            state.mkdir()
            real = GitHubHost({"host": "github.test", "workflow": WORKFLOW}, state)
            real.configure(WORKFLOW, route)
            real.configure(WORKFLOW, {"branches": route["branches"], "sources": route["sources"]})
            stripped_event = {key: value for key, value in event.items() if key not in host.MANAGED_ROUTE_FIELDS}
            stripped_event["source"] = [event["source"]]
            payload = {"objects": str(objects), "candidate_id": candidate["id"], "plan_id": plan.id}
            with patch.object(real, "_ensure_candidate_ref") as upload:
                with self.assertRaises(Failure):
                    real.submit_job("repo", "check", WORKFLOW, "check.yml@" + "a" * 40,
                                    candidate["commit"], stripped_event, payload, admission=admission)
            upload.assert_not_called()

    def test_templates_fall_back_to_only_managed_target_without_hosted_gates(self):
        rendered = templates.render(policy(target="release/preview", hosted=False))
        caller = rendered[WORKFLOW]
        self.assertIn("branches: [release/preview]", caller)
        self.assertNotIn("main", caller)

    def test_legacy_registration_keeps_original_shape(self):
        legacy = preset("each-lane-release")
        legacy["gates"]["release"].update({"executor": "github", "environment": "native"})
        route = host.registration(legacy, "b1", ["api"])
        self.assertEqual(route, {"branches": ["main"], "sources": ["dev"]})

    def test_runner_submits_one_validated_managed_candidate_to_fake_host(self):
        from test_trunk_candidates import TrunkCandidateFlowTests

        mirror = Mirror()
        self.addCleanup(mirror.close)
        base_policy = parse(mirror.policy)
        base_policy["identity"] = {"name": "Fixture Starlings", "email": "starlings@example.invalid"}
        base_policy["fully_verified_release"] = False
        base_policy["checks"] = {"check": ["python3", "-c", "print('ok')"]}
        base_policy["gates"]["release"].update({"checks": ["check"], "executor": "github", "environment": "native"})
        base_policy["github"] = {
            "adapter": "fake", "host": "fake.test", "workflow": WORKFLOW,
            "reusable_workflow": "example/check.yml@" + "a" * 40,
        }
        mirror.policy = render(base_policy)
        mirror.project.joinpath("starlings.toml").write_text(mirror.policy)

        helpers = SimpleNamespace(mirror=mirror, base=mirror.head("main"), addCleanup=self.addCleanup)
        ctx = TrunkCandidateFlowTests._context(helpers, (("lane-a", mirror.head("main")),))
        self.addCleanup(ctx.close)
        signer.init(ctx.root)
        with audit.scope(ctx.store, method="release.execute", operation_id="trunk-release-op", correlation_id="trunk-release-corr"):
            window, permit, _ = TrunkCandidateFlowTests._window(helpers, ctx)
            inputs, _ = trunk_candidates.freeze_inputs(ctx, "trunk-batch", window["id"], release_permit=permit)
            trunk_candidates.build(ctx, inputs.id, release_permit=permit)
            status, planned = verifier.plan(ctx, "trunk-batch", "release", release_permit=permit)
            self.assertEqual(status, "ok")
            status, result = runner.run(ctx, planned["plan_id"])

        self.assertEqual(status, "ok")
        self.assertEqual(result["outcome"], "passed")
        self.assertEqual(result["receipt"]["target"], "refs/heads/main")
        host_store = json.loads((ctx.root / "adapters" / "fake.json").read_text())
        route = host_store["workflows"][WORKFLOW]
        self.assertEqual(route["branches"], ["main"])
        self.assertEqual(route["sources"], ["starlings/candidates/" + result["receipt"]["commit"]])
        self.assertEqual(route["managed_candidate"]["candidate_id"], result["receipt"]["candidate_id"])
        self.assertEqual(route["managed_candidate"]["plan_id"], planned["plan_id"])
        self.assertEqual(route["managed_candidate"]["target_ref"], "refs/heads/main")

    def test_runner_rejects_registration_and_event_loss_before_fake_recording(self):
        from test_trunk_candidates import TrunkCandidateFlowTests

        mirror = Mirror()
        self.addCleanup(mirror.close)
        base_policy = parse(mirror.policy)
        base_policy["identity"] = {"name": "Fixture Starlings", "email": "starlings@example.invalid"}
        base_policy["fully_verified_release"] = False
        base_policy["checks"] = {"check": ["python3", "-c", "print('ok')"]}
        base_policy["gates"]["release"].update({"checks": ["check"], "executor": "github", "environment": "native"})
        base_policy["github"] = {
            "adapter": "fake", "host": "fake.test", "workflow": WORKFLOW,
            "reusable_workflow": "example/check.yml@" + "a" * 40,
        }
        mirror.policy = render(base_policy)
        mirror.project.joinpath("starlings.toml").write_text(mirror.policy)

        helpers = SimpleNamespace(mirror=mirror, base=mirror.head("main"), addCleanup=self.addCleanup)
        ctx = TrunkCandidateFlowTests._context(helpers, (("lane-a", mirror.head("main")),))
        self.addCleanup(ctx.close)
        signer.init(ctx.root)
        created_hosts = []
        original_submit = FakeHost.submit_job

        def strip_route(adapter, repo, name, workflow, revision, head_sha, event, payload, **kwargs):
            source = event["source"]
            existing = adapter.store["workflows"][workflow]
            adapter.configure(workflow, {"branches": list(existing["branches"]), "sources": [source]})
            stripped_event = {key: value for key, value in event.items() if key not in host.MANAGED_ROUTE_FIELDS}
            stripped_event["source"] = [source]
            created_hosts.append(adapter)
            return original_submit(adapter, repo, name, workflow, revision, head_sha, stripped_event, payload, **kwargs)

        with audit.scope(ctx.store, method="release.execute", operation_id="trunk-release-op", correlation_id="trunk-release-corr"):
            window, permit, _ = TrunkCandidateFlowTests._window(helpers, ctx)
            inputs, _ = trunk_candidates.freeze_inputs(ctx, "trunk-batch", window["id"], release_permit=permit)
            trunk_candidates.build(ctx, inputs.id, release_permit=permit)
            _, planned = verifier.plan(ctx, "trunk-batch", "release", release_permit=permit)
            with patch.object(FakeHost, "submit_job", strip_route):
                caught = None
                result = None
                try:
                    result = runner.run(ctx, planned["plan_id"])
                except Failure as exc:
                    caught = exc

        if caught is None:
            self.fail(f"stripped managed route was accepted and signed by fake host: {result}")
        self.assertEqual(caught.code, "unrouted")
        self.assertEqual(len(created_hosts), 1)
        observed = FakeHost(ctx.root)
        self.assertEqual(observed.store["runs"], {})
        self.assertEqual(observed.store["workflows"][WORKFLOW]["sources"], ["starlings/candidates/" + planned["candidate"]["commit"]])


if __name__ == "__main__":
    unittest.main()
