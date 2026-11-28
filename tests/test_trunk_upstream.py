import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from fixtures import git
from starlings import batches, gitops, upstream
from starlings.policy import preset, render, parse


def _policy(upstream_path, target="production/trunk"):
    data = preset("release-only")
    data.pop("staging")
    data.pop("release")
    data["schema"] = 2
    data["managed"] = {"schema": 1, "topology": "trunk-only", "target": target}
    data["authority"] = {"mode": "mirror", "upstream": str(upstream_path)}
    return render(data)


class TrunkUpstreamTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="starlings-trunk-upstream-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.upstream = self.root / "upstream.git"
        self.seed = self.root / "seed"
        git(self.root, "init", "--quiet", "--bare", str(self.upstream))
        git(self.root, "init", "--quiet", "--initial-branch=main", str(self.seed))
        (self.seed / "seed.txt").write_text("trunk\n", encoding="utf-8")
        git(self.seed, "add", ".")
        git(self.seed, "commit", "--quiet", "-m", "initial trunk")
        self.target = "production/trunk"
        self._push_seed(self.target)
        self.project = self.root / "project"
        self.project.mkdir()
        (self.project / "starlings.toml").write_text(_policy(self.upstream, self.target), encoding="utf-8")
        self.authority = self.root / "authority.git"
        self.state = self.root / "state"

    def _push_seed(self, target, old=None):
        local_ref = "refs/heads/main"
        head = git(self.seed, "rev-parse", "HEAD")
        if old is None:
            git(self.seed, "push", "--quiet", str(self.upstream), f"{local_ref}:refs/heads/{target}")
        else:
            git(self.seed, "push", "--quiet", str(self.upstream), f"{local_ref}:refs/heads/{target}")
        return head

    def _context(self):
        return batches.Context(self.state, self.project)

    def _sync(self, *, expected="ok"):
        with self._context() as ctx:
            try:
                result = upstream.sync(ctx, str(self.authority))
            except batches.Failure as exc:
                result = (exc.status, exc)
        if isinstance(result, tuple):
            self.assertEqual(result[0], expected, result[1])
            return result[1]
        self.assertEqual(result[0], expected)
        return result[1]

    def _advance_upstream(self, content="moved\n"):
        (self.seed / "seed.txt").write_text(content, encoding="utf-8")
        git(self.seed, "add", "seed.txt")
        git(self.seed, "commit", "--quiet", "-m", "external trunk movement")
        return self._push_seed(self.target)

    def test_heads_fetch_and_sync_use_one_configured_ref(self):
        result = self._sync()
        local = gitops.ref_value(self.authority, f"refs/heads/{self.target}")
        self.assertEqual(upstream.heads(self.authority, parse((self.project / "starlings.toml").read_text())), {self.target: local})
        self.assertEqual(result["topology"], "trunk-only")
        self.assertEqual(result["target"], self.target)
        self.assertEqual(result["upstream_heads"], {self.target: local})
        self.assertEqual(result["authority_heads"], {self.target: local})
        self.assertNotIn("staging", result)
        self.assertNotIn("release", result)
        with self.assertRaises(batches.Failure) as raised:
            upstream.branches(parse((self.project / "starlings.toml").read_text()))
        self.assertEqual(raised.exception.code, "topology-shape")
        refs = gitops.git(self.authority, "for-each-ref", "--format=%(refname)", "refs/heads").stdout.splitlines()
        self.assertEqual(refs, [f"refs/heads/{self.target}"])
        upstream_refs = gitops.git(self.authority, "for-each-ref", "--format=%(refname)", "refs/upstream").stdout.splitlines()
        self.assertEqual(upstream_refs, [f"refs/upstream/{self.target}"])

    def test_unexplained_remote_movement_is_refused_without_target_write(self):
        self._sync()
        before = gitops.ref_value(self.authority, f"refs/heads/{self.target}")
        moved = self._advance_upstream()
        refused = self._sync(expected="blocked")
        self.assertEqual(refused.code, "trunk-provenance-unexplained")
        self.assertEqual(gitops.ref_value(self.authority, f"refs/heads/{self.target}"), before)
        self.assertNotEqual(moved, before)

    def test_recorded_landed_edge_is_the_only_remote_refresh_seam(self):
        self._sync()
        before = gitops.ref_value(self.authority, f"refs/heads/{self.target}")
        moved = self._advance_upstream()
        with patch("starlings.provenance.verify_landed_release_edge", return_value=(f"refs/heads/{self.target}", 123)) as verify:
            result = self._sync()
        verify.assert_called_once_with(
            unittest.mock.ANY, self.authority, str(self.authority),
            f"refs/heads/{self.target}", before, moved,
        )
        self.assertEqual(gitops.ref_value(self.authority, f"refs/heads/{self.target}"), moved)
        self.assertEqual(result["updated"], [{"target": self.target, "old": before, "new": moved}])

    def _test_pending_local_provider_phase_is_read_only_in_flight_evidence(self, state):
        self._sync()
        ref = f"refs/heads/{self.target}"
        old = gitops.ref_value(self.authority, ref)
        candidate = gitops.git(self.authority, "commit-tree", f"{old}^{{tree}}", "-p", old, "-m", "local landing").stdout.strip()
        self.assertTrue(gitops.update_ref(self.authority, ref, candidate, old, "fixture pending landing"))
        proof = b"fictional provider proof"
        url = str(self.upstream)
        with self._context() as ctx:
            upstream.journal(ctx, "trunk-provider", state, {
                "authority": str(self.authority), "targetRef": ref,
                "expectedProviderOld": old, "candidate": candidate,
                "operationId": "fixture-operation", "proofBytes": proof.hex(),
                "proofSha256": hashlib.sha256(proof).hexdigest(),
                "providerUrl": url, "refspec": f"{candidate}:{ref}",
                "localPhase": {"store": str(self.authority), "targetRef": ref, "old": old, "new": candidate, "confirmed": True},
                "providerPhase": {"store": url, "targetRef": ref, "old": old, "candidate": candidate},
            })
        result = self._sync()
        self.assertEqual(result["state"], "promotion-in-flight")
        self.assertEqual(result["in_flight"], candidate)
        self.assertEqual(gitops.ref_value(self.authority, ref), candidate)

    def test_pending_local_provider_intent_is_read_only_in_flight_evidence(self):
        self._test_pending_local_provider_phase_is_read_only_in_flight_evidence("intent")

    def test_ambiguous_local_provider_intent_is_read_only_in_flight_evidence(self):
        self._test_pending_local_provider_phase_is_read_only_in_flight_evidence("ambiguous")

    def test_publish_and_discard_do_not_rewrite_managed_trunk(self):
        self._sync()
        before = gitops.ref_value(self.authority, f"refs/heads/{self.target}")
        policy = parse((self.project / "starlings.toml").read_text())
        with self._context() as ctx, patch.object(upstream, "governing", return_value=policy):
            for operation in (upstream.publish, upstream.discard):
                with self.subTest(operation=operation.__name__), self.assertRaises(batches.Failure) as raised:
                    operation(ctx, str(self.authority))
                self.assertEqual(raised.exception.code, "unsupported")
        self.assertEqual(gitops.ref_value(self.authority, f"refs/heads/{self.target}"), before)
        refs = gitops.git(self.authority, "for-each-ref", "--format=%(refname)", "refs/heads").stdout.splitlines()
        self.assertEqual(refs, [f"refs/heads/{self.target}"])


if __name__ == "__main__":
    unittest.main()
