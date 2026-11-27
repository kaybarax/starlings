"""Regression coverage for the tracked-content and publication guard."""
from pathlib import Path
import subprocess
import tempfile
import unittest

from starlings.publication_guard import (
    ALWAYS_ON,
    check_ordinary,
    check_publication,
    load_denylist,
    scan_tracked_files,
)

ROOT = Path(__file__).resolve().parent.parent


class PrivateTermsTests(unittest.TestCase):
    def test_no_private_terms_in_tracked_files(self):
        result = check_ordinary(root=ROOT)
        self.assertTrue(result.ok, "tracked content failed the always-on guard")

    def test_denylist_loaded_and_clean_in_current_checkout(self):
        result = check_ordinary(root=ROOT)
        if not result.denylist_loaded:
            self.skipTest("operator denylist is absent; ordinary test mode permits this")
        self.assertTrue(result.ok, "tracked content failed the operator denylist")

    def test_ordinary_mode_keeps_absent_denylist_optional(self):
        with tempfile.TemporaryDirectory() as temp:
            absent = Path(temp) / "missing.txt"
            self.assertIsNone(load_denylist(absent, publication=False))

    def test_publication_mode_fails_closed_without_denylist(self):
        with tempfile.TemporaryDirectory() as temp:
            absent = Path(temp) / "missing.txt"
            with self.assertRaises(FileNotFoundError):
                check_publication(denylist=absent, root=ROOT)

    def test_publication_scans_each_external_surface_and_accepts_neutral_text(self):
        token = "fixture-" + "private-marker"
        with tempfile.TemporaryDirectory() as temp:
            denylist = Path(temp) / "denylist.txt"
            denylist.write_text(token + "\n", encoding="utf-8")
            surfaces = {
                "branch name": {"branch_names": ["feature/" + token]},
                "commit message": {"commit_messages": ["Update " + token]},
                "tag annotation": {"tag_annotations": ["Release " + token]},
                "PR title": {"pr_titles": ["Publish " + token]},
                "PR body": {"pr_bodies": ["Details " + token]},
                "release note": {"release_notes": ["Notes " + token]},
            }
            for expected_label, kwargs in surfaces.items():
                with self.subTest(surface=expected_label):
                    result = check_publication(denylist=denylist, root=ROOT, **kwargs)
                    self.assertFalse(result.ok)
                    self.assertTrue(any(expected_label in hit for hit in result.violations))
                    self.assertTrue(all(token not in hit for hit in result.violations))

            case_variant = check_publication(
                denylist=denylist,
                root=ROOT,
                branch_names=["feature/" + token.upper()],
            )
            self.assertFalse(case_variant.ok)
            self.assertTrue(any("branch name" in hit for hit in case_variant.violations))

            valid = check_publication(
                denylist=denylist,
                root=ROOT,
                branch_names=["feature/review-ready"],
                commit_messages=["Add deterministic fixture"],
                tag_annotations=["Release 0.3.0"],
                pr_titles=["Prepare release"],
                pr_bodies=["All checks completed."],
                release_notes=["Bug fixes and improvements."],
            )
            self.assertTrue(valid.ok, valid.violations)

    def test_publication_scans_tracked_files(self):
        token = "fixture-" + "tracked-marker"
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            fixture = root / "tracked.txt"
            fixture.write_text("contains " + token, encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "tracked.txt"], check=True)
            denylist = root.parent / (root.name + "-denylist.txt")
            try:
                denylist.write_text(token + "\n", encoding="utf-8")
                result = check_publication(denylist=denylist, root=root)
                self.assertFalse(result.ok)
                self.assertTrue(any("tracked.txt" in hit for hit in result.violations))
                self.assertTrue(all(token not in hit for hit in result.violations))
            finally:
                denylist.unlink(missing_ok=True)

    def test_denylist_scans_guard_and_test_files_and_filenames(self):
        token = "fixture-" + "private-marker"
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            module = root / "publication_guard.py"
            test = root / "tests" / (token + ".py")
            test.parent.mkdir()
            module.write_text("guard fixture " + token, encoding="utf-8")
            test.write_text("test fixture", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "."], check=True)
            hits = scan_tracked_files(
                ALWAYS_ON,
                operator_terms=[(token.encode("utf-8"), "denylist term")],
                root=root,
            )
            self.assertTrue(any("publication_guard.py" in hit for hit in hits))
            self.assertTrue(any(token in hit for hit in hits))
            self.assertTrue(any("filename" in hit for hit in hits))

    def test_always_on_patterns_are_applied_to_publication_text(self):
        with tempfile.TemporaryDirectory() as temp:
            denylist = Path(temp) / "denylist.txt"
            denylist.write_text("safe-placeholder\n", encoding="utf-8")
            for pattern, description in ALWAYS_ON:
                sample = pattern.pattern if hasattr(pattern, "pattern") else pattern
                # Supply a byte sequence that is guaranteed to match without
                # spelling sensitive markers in this test module.
                if hasattr(pattern, "search"):
                    candidate = sample.replace(b".*", b"SAFE").decode("ascii")
                else:
                    candidate = sample.decode("ascii")
                result = check_publication(
                    denylist=denylist,
                    root=ROOT,
                    branch_names=[candidate],
                )
                self.assertFalse(result.ok, description)
                self.assertTrue(any("branch name" in hit for hit in result.violations))


if __name__ == "__main__":
    unittest.main()
