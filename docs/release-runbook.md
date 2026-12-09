# Release runbook

Install, validate and recovery steps for a starlings wheel. Version `0.2.0` adds mirror-authority release and publish commands. Hosted (`github` executor) checks are implemented but unqualified — no passing hosted gate has been recorded.

## Required tools

- Python 3.11 or later; the wheel has no third-party runtime dependencies.
- Git 2.38 or later (`git --version`; `merge-tree --write-tree` is required).
- OpenSSH `ssh-keygen` with `-Y` signing support (receipts).
- Optional: docker on a VM whose mounts cover the checkout path (guest checks), `gh` (the unqualified live GitHub adapter), `uv` (offline wheel builds).

## Build, verify and install

Build offline from the source checkout, record the digest, and install into a fresh venv outside any checkout:

```sh
uv build --offline --wheel --out-dir <wheel-dir>
shasum -a 256 <wheel-dir>/starlings-0.2.0-py3-none-any.whl   # record this digest
python3 -m venv <venv-dir>
<venv-dir>/bin/python -m pip install <wheel-dir>/starlings-0.2.0-py3-none-any.whl
<venv-dir>/bin/starlings --version
```

Verify a wheel before installing it by comparing `shasum -a 256` output (or `sha256sum` on Linux) against the digest recorded at build time. There is no published checksum; the build is the reference.

## First-time setup

Choose a private state directory outside the checkout — starlings validates ownership and permissions (0700 directories, 0600 files) and `doctor` inspects without creating:

```sh
export STARLINGS_STATE_DIR=<private-state-dir>   # or pass --state-dir to every command
```

Create a project (`starlings examples init <project-dir> --preset <name>` for a working fixture, or write `starlings.toml` by hand and `starlings policy validate --directory <project-dir>`), commit it, create a bare authority repository and push the staging and release branches. Then write the operator startup record, create the state store and signer, and trust the policy, in this order:

```sh
mkdir -p <private-state-dir> && chmod 700 <private-state-dir>
cat > <private-state-dir>/starlings-service.json <<'EOF'
{"authority":"<authority-path>","cooperativeRoles":["coordinator","policy_role","staging"],"deploymentMode":"cooperative","modeGeneration":"local-v1","schema":2}
EOF
chmod 600 <private-state-dir>/starlings-service.json
starlings signer init
starlings policy trust --authority <authority-path> --commit <policy-sha> --review <review-ref>
starlings authority protect --authority <authority-path>   # optional hook enforcement
starlings doctor --authority <authority-path>
```

Starlings never writes the startup record itself; [local-service-bootstrap.md](local-service-bootstrap.md#operator-startup-record) describes its fields. Without it, commands that use the local service refuse with a message naming `starlings-service.json`, and until `signer init` has created the state store they refuse with a message naming `starlings signer init`. A mirror authority uses `<private-state-dir>/authority.git` by default, which the first `starlings release --dry-run` creates from the upstream. `signer init` creates the state store and an unencrypted ed25519 key under the state directory; the key's only protection is the directory's permissions. The full batch walkthrough is the [README quick start](../README.md#quick-start); the per-command semantics are in [operations.md](operations.md).

## Validating the install

```sh
starlings demo --directory <empty-dir>
```

`demo` drives the whole release-only flow end to end in a disposable directory — authority, policy trust, signer, batch, lane, run, receipt check and promote — and prints a short summary. It needs no edits and works offline.

## Recovery

- `starlings recover <batch>` reconciles every target and lane journal, finishes or drops interrupted promotions, marks lost runs `interrupted` (never signed) and releases their slots.
- `starlings authority sync`, `publish` and `discard` reconcile their mirror journal under the staging and release target leases on retry. A matching recorded postcondition is marked complete; a matching precondition may be safely retried after the command rechecks the governing policy and trust, upstream heads, and (for publishable promotions) receipt and approvals. If neither matches, the command stops with the journal ID and expected/observed refs; inspect `authority_journal` and compare the local authority with both upstream heads before any manual resolution.
- If a landing cannot be resolved from the observed ref, the target parks as `ambiguous-landing`; inspect, then resolve explicitly with `starlings recover <batch> --resolve <promotion-id> --as landed|not-applied`.
- Leases expire: an expired lease can be taken over, and the previous owner's later write is refused. Recovery skips work whose lease is still live.
- Crash leftovers are inspectable: `.starlings-*` init tempfiles, run worktrees and job directories under the state root, and guest containers named `starlings-<run>-<check>`.

### Clearing a stuck release window

A `release` that is killed (SIGKILL, SIGHUP, out of memory, power loss) or that parks on a pending run leaves its durable release window open, and every later `release`, `stage`, sync, promote and publish on that authority is refused with `release-window-active` or `release-window-replay` until the window is reconciled. This is the one supported way to clear it:

1. Find the window: `starlings --json inspect release-window --active`.
2. Wait until the dead release's leases have expired (the window lease and its staging and release target leases; at most the release's `--lease-seconds`, default 600). Recovery refuses a live owner.
3. Reconcile it with the coordinator role: `starlings recover --window WINDOW_ID --evidence-ref REF`, where `REF` names your own record of the incident. You do not choose the outcome; Starlings derives it:
   - **not-applied** (window closed, `reconciled`): the journal, promotions, audit and refs prove the release landed and published nothing; its only possible write was its own completed sync, which fast-forwards to heads the upstream already had. Every journal row of the release is a completed sync (a staging or release branch, or the managed trunk), no other journal row for the authority dated after the window opened is unattributed or unresolved, it dispatched no push and no ref transaction, no promotion on the staging or release target is `intent` or `ambiguous`, no promotion of its plan landed during the window, and both protected refs equal the values frozen with the release inputs (or, if it never froze them, the values its own completed sync wrote, or it recorded no write to them at all). This covers a release killed during sync, prepare, plan or checks, a killed dry run, and a pending run.
   - **landed** or **published** (window closed, `reconciled`): the journal and the observed local and upstream refs prove that outcome.
   - **ambiguous** (window still held): anything else. Run the same command again after following the matching step below; the classification is repeated from fresh observations each time.
4. Run the next `release`.

When the window stays ambiguous:

- **An unresolved promotion** (`ambiguous-landing` on the target): run `starlings recover <batch>`, and if it parks, `starlings recover <batch> --resolve <promotion-id> --as landed|not-applied` after inspecting the ref. Then repeat step 3.
- **A publication that was dispatched but not confirmed** (a `publish` journal row in `intent` or `ambiguous`): Starlings cannot prove that a dispatched push did not land, so it never records "not published". Complete the journalled publication instead: push exactly the journal row's `refspecs` to the upstream in one atomic push (`git push --atomic <upstream> <refspec>...`), and when the policy sets `publish_staging`, set the authority staging branch to the same commit with `git update-ref refs/heads/<staging> <commit> <old>`. Then repeat step 3; it closes as `published` once the upstream shows the journalled postcondition.
- **A prepared managed-trunk provider phase**: `starlings recover --window WINDOW_ID --evidence-ref REF --continue-provider`.

No supported path exists in this version for any other ambiguous window: protected refs that moved away from their frozen values outside the journal, a replaced window lease binding, or a hook-protected authority on which the publication step above cannot set the staging branch. Leave the window in place (it fails closed) and escalate; do not edit the state database by hand. An audited, coordinator-gated operator resolution for such windows is planned for authority API 1.1.

## Supported profiles

| Profile | Status |
|---|---|
| Native: macOS (arm64), Python 3.14, Git ≥2.38 | Full suite and all four presets qualified; the recorded profile is in [qualification.md](qualification.md). |
| Guest: Colima VM (vz, virtiofs), pinned `name@sha256:` image | Parity passed on one recorded profile; other docker hosts and images are unqualified. |
| Hosted: `adapter = "github"` via `gh` | Implemented, unqualified — dispatch, routing, binding and dispositions rehearsed; a passing hosted gate could not be exercised during rehearsal. |
| Other platforms, Pythons and docker setups | Not qualified. |

## Reproducing the fixtures

```sh
starlings examples init <project-dir> --preset <name> --with-qualification
PYTHONPATH=src python3 -m starlings.qualification run --root <evidence-root> --preset all
PYTHONPATH=src python3 -m starlings.qualification bench --root <evidence-root>
PYTHONPATH=src python3 -m unittest discover -s tests        # source checkout; includes the private-terms scan
```

`tests/test_no_private_terms.py` scans every tracked file for private markers and extends from `$STARLINGS_DENYLIST` or `~/.local/state/starlings/denylist.txt` — the denylist stays outside the checkout and is never committed.

## Release evidence

[qualification.md](qualification.md) is the evidence index: the qualification driver writes `evidence/index.json` + `index.md` per preset (gate counts, per-check metrics, calls, traceability) and `bench.json` + `bench.md` for benchmarks; the test suite is 125 tests on the recorded profile; supported profiles and qualification limitations are listed there. Evidence is generated under a caller-chosen root outside the checkout — nothing lands in the repository.

For commit IDs in the checked-in milestone records, see the [historical evidence commit references](evidence/commit-references.md).
