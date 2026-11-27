"""Private-term scanning for tracked content and publication metadata.

The operator denylist is deliberately kept outside the repository. Publication
checks require it; ordinary test scans retain the historical optional behavior.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import re
import stat
import subprocess
from typing import Iterable, Mapping

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DENYLIST = Path("~/.local/state/starlings/denylist.txt").expanduser()

# Split detector literals so the guard can scan its own source with no
# whole-file exemption.
ALWAYS_ON: tuple[tuple[bytes | re.Pattern[bytes], str], ...] = (
    (b"/" + b"Users/", "absolute home path"),
    (b"/" + b"home/", "absolute home path"),
    (
        re.compile(bytes.fromhex("424547494e20") + rb".*" + bytes.fromhex("50524956415445204b4559")),
        "private-key block",
    ),
    (b"agent-" + b"coordination", "workspace marker"),
)


@dataclass(frozen=True)
class GuardResult:
    violations: tuple[str, ...]
    denylist_loaded: bool

    @property
    def ok(self) -> bool:
        return not self.violations


def denylist_path(environ: Mapping[str, str] | None = None) -> Path:
    env = os.environ if environ is None else environ
    configured = env.get("STARLINGS_DENYLIST")
    return Path(configured).expanduser() if configured else DEFAULT_DENYLIST


def load_denylist(path: Path | None = None, *, publication: bool = False) -> list[bytes] | None:
    """Return configured terms, None when optional and absent, or fail closed."""
    selected = path if path is not None else denylist_path()
    if not selected.is_file():
        if publication:
            raise FileNotFoundError(f"publication guard requires denylist file: {selected}")
        return None
    terms: list[bytes] = []
    for line in selected.read_text(encoding="utf-8").splitlines():
        term = line.strip()
        if term and not term.startswith("#"):
            terms.append(term.encode("utf-8"))
    return terms


def tracked_files(root: Path = ROOT) -> list[Path]:
    result = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z"],
        capture_output=True,
        check=False,
    )
    if result.returncode:
        raise RuntimeError("could not enumerate tracked files for publication guard")
    return [root / name.decode("utf-8", errors="surrogateescape") for name in result.stdout.split(b"\0") if name]


def _find_hits(label: str, payload: bytes, terms: Iterable[tuple[bytes | re.Pattern[bytes], str]]) -> list[str]:
    hits: list[str] = []
    # Terms are UTF-8 strings. Unicode casefold handles expansions such as
    # sharp-s while invalid bytes in binary files are ignored for text checks.
    folded = payload.decode("utf-8", errors="ignore").casefold()
    for needle, description in terms:
        if hasattr(needle, "search"):
            found = needle.search(payload)
        else:
            found = needle.decode("utf-8").casefold() in folded
        if found:
            hits.append(f"{label}: {description}")
    return hits


def scan_tracked_files(
    always_terms: Iterable[tuple[bytes | re.Pattern[bytes], str]],
    *,
    operator_terms: Iterable[tuple[bytes | re.Pattern[bytes], str]] = (),
    root: Path = ROOT,
) -> list[str]:
    hits: list[str] = []
    always_terms = tuple(always_terms)
    operator_terms = tuple(operator_terms)
    for index, path in enumerate(tracked_files(root), start=1):
        safe_id = f"tracked file #{index}"
        try:
            entry_stat = path.lstat()
        except FileNotFoundError:
            raise RuntimeError(f"{safe_id} is missing during publication guard")
        except OSError as exc:
            raise RuntimeError(f"could not inspect {safe_id}") from exc
        file_terms = (*always_terms, *operator_terms)
        relative_path = path.relative_to(root).as_posix()
        hits.extend(_find_hits(f"{safe_id} path", os.fsencode(relative_path), file_terms))
        if path.is_symlink():
            try:
                content = os.fsencode(os.readlink(path))
            except OSError as exc:
                raise RuntimeError(f"could not read link text for {safe_id}") from exc
            hits.extend(_find_hits(safe_id, content, file_terms))
            continue
        if not path.is_file() or not stat.S_ISREG(entry_stat.st_mode):
            continue  # Git submodules and other non-file entries have no text payload.
        try:
            content = path.read_bytes()
        except OSError as exc:
            raise RuntimeError(f"could not read {safe_id}") from exc
        hits.extend(_find_hits(safe_id, content, file_terms))
    return hits


def publication_surfaces(
    *,
    branch_names: Iterable[str] = (),
    commit_messages: Iterable[str] = (),
    tag_annotations: Iterable[str] = (),
    pr_titles: Iterable[str] = (),
    pr_bodies: Iterable[str] = (),
    release_notes: Iterable[str] = (),
) -> dict[str, tuple[str, ...]]:
    """Normalize caller-supplied, offline publication inputs by surface."""
    return {
        "branch name": tuple(branch_names),
        "commit message": tuple(commit_messages),
        "tag annotation": tuple(tag_annotations),
        "PR title": tuple(pr_titles),
        "PR body": tuple(pr_bodies),
        "release note": tuple(release_notes),
    }


def check_publication(
    *,
    denylist: Path | None = None,
    root: Path = ROOT,
    branch_names: Iterable[str] = (),
    commit_messages: Iterable[str] = (),
    tag_annotations: Iterable[str] = (),
    pr_titles: Iterable[str] = (),
    pr_bodies: Iterable[str] = (),
    release_notes: Iterable[str] = (),
) -> GuardResult:
    """Scan repository content and every publication text surface.

    No network access or provider-specific API is used; callers pass the exact
    refs and publication text prepared for review. Branch names use the same
    project-neutral denylist and always-on patterns as all other surfaces.
    """
    private_terms = load_denylist(denylist, publication=True) or []
    deny_terms = tuple((term, "denylist term") for term in private_terms)
    hits = scan_tracked_files(ALWAYS_ON, operator_terms=deny_terms, root=root)
    surfaces = publication_surfaces(
        branch_names=branch_names,
        commit_messages=commit_messages,
        tag_annotations=tag_annotations,
        pr_titles=pr_titles,
        pr_bodies=pr_bodies,
        release_notes=release_notes,
    )
    publication_terms = (*ALWAYS_ON, *deny_terms)
    for label, values in surfaces.items():
        for index, value in enumerate(values, start=1):
            hits.extend(_find_hits(f"{label} #{index}", value.encode("utf-8"), publication_terms))
    return GuardResult(tuple(hits), denylist_loaded=True)


def check_ordinary(*, denylist: Path | None = None, root: Path = ROOT) -> GuardResult:
    """Tracked-file test scan; an absent denylist remains an ordinary skip."""
    private_terms = load_denylist(denylist, publication=False)
    deny_terms = tuple((term, "denylist term") for term in private_terms or ())
    return GuardResult(
        tuple(scan_tracked_files(ALWAYS_ON, operator_terms=deny_terms, root=root)),
        private_terms is not None,
    )
