"""Cross-surface fault regression tests for MS1-32."""

from starlings import batches, release as release_flow, release_windows
from starlings.service import AuthorityContext, AuthorityService, InProcessClient, ModeConfiguration, Request
from test_release import ReleaseCase
from fixtures import git


def cooperative_mode():
    return ModeConfiguration.bootstrap({
        "deploymentMode": "cooperative",
        "modeGeneration": "ms1-32-contention",
        "modeConfigurationDigest": "sha256:" + "e" * 64,
    })


class MS132ContentionFaultTests(ReleaseCase):
    def test_public_stage_request_during_release_is_queued_without_moving_staging(self):
        mirror = self.make()
        mirror.commit({"feature.txt": "release and stage contend\n"})
        self.ready(mirror)
        dev = mirror.head("dev", mirror.authority)
        with mirror.context() as ctx:
            batches.prepare(ctx, "contention-batch", ["ledger"], str(mirror.authority))
            batches.freeze(ctx, "contention-batch", "ledger")

        client = None
        context_for_hook = None
        result = {}

        def contend(point, _info):
            if point != "release-before-promote":
                return
            result["window"] = release_windows.active_for_authority(
                context_for_hook.store, str(mirror.authority),
            )
            request = Request(
                "candidate.stage",
                {"batch": "contention-batch", "laneIds": ["ledger"]},
                {"resourceVersion": 0, "expectedRef": "refs/heads/dev", "expectedObjectId": dev},
                "ms1-32-contention-stage-001",
            )
            result["accepted"] = client.accept_operation(request)

        with mirror.context(hook=contend) as release_context:
            context_for_hook = release_context
            client = InProcessClient(AuthorityService(
                release_context,
                AuthorityContext(
                    cooperative_mode(), principal_id="stage-coordinator",
                    roles=frozenset({"staging"}),
                ),
                mirror.authority,
            ))
            status, outcome = release_flow.release(release_context)
        self.assertEqual(status, "ok")
        self.assertEqual(outcome["state"], "promoted")
        self.assertIn("window", result)
        self.assertIsNotNone(result["window"])
        accepted = result["accepted"]
        self.assertTrue(accepted.ok, accepted.error)
        handle = accepted.data["operation"]
        self.assertEqual((handle["state"], handle["phase"]), ("accepted", "release-window-queued"))
        self.assertEqual(mirror.head("dev", mirror.authority), dev)
        self.assertEqual(mirror.head("dev"), git(mirror.upstream, "rev-parse", "refs/heads/dev"))

        stage_context = mirror.context()
        self.addCleanup(stage_context.close)
        client = InProcessClient(AuthorityService(
            stage_context,
            AuthorityContext(
                cooperative_mode(), principal_id="stage-coordinator",
                roles=frozenset({"staging"}),
            ),
            mirror.authority,
        ))
        attached = client.get_operation(handle["id"])
        durable = stage_context.store.connection.execute(
            "SELECT state, phase FROM operations WHERE id = ?", (handle["id"],),
        ).fetchone()
        final_window = release_windows.active_for_authority(stage_context.store, str(mirror.authority))
        self.assertTrue(
            attached.ok,
            f"queued stage could not be truthfully reattached after release: "
            f"initial_handle={{id:{handle['id']},state:{handle['state']},phase:{handle['phase']}}}; "
            f"durable_state={tuple(durable) if durable else None}; "
            f"error={attached.error!r}; returned_handle={attached.operation_handle!r}; "
            f"release_window={final_window!r}; "
            f"staging_ref_before={dev}; staging_ref_after={mirror.head('dev', mirror.authority)}",
        )
        self.assertEqual(attached.data["id"], handle["id"])
        self.assertEqual(attached.data["phase"], "release-window-queued")
        self.assertIsNone(release_windows.active_for_authority(
            stage_context.store, str(mirror.authority),
        ))
