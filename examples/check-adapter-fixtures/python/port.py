#!/usr/bin/env python3
"""Small stdlib-only check port for a fictional Python project."""

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TESTS = ROOT / "tests"
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,127}\Z")
HEX = re.compile(r"[0-9a-f]{64}\Z")
OBJECT = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
EVIDENCE_LIMIT = 4096


class PortArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(3, f"{self.prog}: {message}\n")


def emit(value):
    sys.stdout.write(json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":")) + "\n")


def test_files():
    return sorted(TESTS.glob("test_*.py"), key=lambda path: path.name)


def test_case_count(files):
    import importlib.util
    import unittest

    suite = unittest.TestSuite()
    loader = unittest.TestLoader()
    for index, path in enumerate(files):
        spec = importlib.util.spec_from_file_location(f"fixture_test_{index}", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        suite.addTests(loader.loadTestsFromModule(module))
    return suite.countTestCases()


def context(args):
    candidate_id = getattr(args, "candidate_id", None)
    candidate_fp = args.candidate_fingerprint
    binding_fp = args.binding_fingerprint
    if not HEX.fullmatch(candidate_fp) or not HEX.fullmatch(binding_fp):
        raise ValueError("fingerprints must be lowercase SHA-256 digests")
    if candidate_id is not None and candidate_id != f"candidate:{candidate_fp}":
        raise ValueError("candidate ID must match candidate fingerprint")
    for name in ("base", "head"):
        value = getattr(args, name, None)
        if value is not None and not OBJECT.fullmatch(value):
            raise ValueError(f"{name} must be a full lowercase Git object ID")
    if getattr(args, "base", None) and len(args.base) != len(args.head):
        raise ValueError("base and head must have equal object ID lengths")
    return candidate_fp, binding_fp


def plan_fingerprint(value):
    body = {key: item for key, item in value.items() if key != "plan_fingerprint"}
    encoded = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def run_checks():
    files = test_files()
    if not files:
        return 2, "No Python test files were discovered", None
    completed = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"],
        cwd=ROOT,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    return completed.returncode, None, completed


def main(argv=None):
    parser = PortArgumentParser(prog="python-check-port")
    subparsers = parser.add_subparsers(dest="verb", required=True)
    describe = subparsers.add_parser("describe")
    describe.add_argument("--candidate-fingerprint", required=True)
    describe.add_argument("--binding-fingerprint", required=True)
    for verb in ("plan", "run"):
        command = subparsers.add_parser(verb)
        command.add_argument("--base", required=True)
        command.add_argument("--head", required=True)
        command.add_argument("--candidate-id", required=True)
        command.add_argument("--candidate-fingerprint", required=True)
        command.add_argument("--binding-fingerprint", required=True)
        if verb == "run":
            command.add_argument("--plan-fingerprint", required=True)
    args = parser.parse_args(argv)
    try:
        candidate_fp, binding_fp = context(args)
        files = test_files()
        if args.verb == "describe":
            if not files:
                emit({"schema": 1, "kind": "check-port-description", "status": "unsupported", "candidate_fingerprint": candidate_fp, "binding_fingerprint": binding_fp, "reason": "No Python test files were discovered"})
                return 2
            emit({
                "schema": 1,
                "kind": "check-port-description",
                "status": "supported",
                "candidate_fingerprint": candidate_fp,
                "binding_fingerprint": binding_fp,
                "port_version": "1.0",
                "groups": [{"id": "unit", "label": "Python unit tests", "steps": [path.stem for path in files]}],
                "counts": [{"id": "tests", "meaning": "discovered unittest cases", "lower_is_weaker": True}],
            })
            return 0
        if args.verb == "plan":
            if not files:
                response = {"schema": 1, "kind": "check-port-plan", "status": "unsupported", "candidate_id": args.candidate_id, "candidate_fingerprint": candidate_fp, "binding_fingerprint": binding_fp, "base": args.base, "head": args.head, "reason": "No Python test files were discovered"}
                response["plan_fingerprint"] = plan_fingerprint(response)
                emit(response)
                return 2
            response = {
                "schema": 1,
                "kind": "check-port-plan",
                "status": "supported",
                "candidate_id": args.candidate_id,
                "candidate_fingerprint": candidate_fp,
                "binding_fingerprint": binding_fp,
                "base": args.base,
                "head": args.head,
                "groups": [{"id": "unit", "status": "selected", "steps": [{"id": path.stem, "status": "selected"} for path in files], "counts": {"tests": test_case_count(files)}}],
            }
            response["plan_fingerprint"] = plan_fingerprint(response)
            emit(response)
            return 0
        if not HEX.fullmatch(args.plan_fingerprint):
            raise ValueError("plan fingerprint must be a lowercase SHA-256 digest")
        if not files:
            emit({"schema": 1, "kind": "check-port-evidence", "status": "unsupported", "candidate_id": args.candidate_id, "candidate_fingerprint": candidate_fp, "binding_fingerprint": binding_fp, "base": args.base, "head": args.head, "plan_fingerprint": args.plan_fingerprint, "checks": [], "reason": "No Python test files were discovered"})
            return 2
        code, reason, completed = run_checks()
        if completed is None:
            emit({"schema": 1, "kind": "check-port-evidence", "status": "unsupported", "candidate_id": args.candidate_id, "candidate_fingerprint": candidate_fp, "binding_fingerprint": binding_fp, "base": args.base, "head": args.head, "plan_fingerprint": args.plan_fingerprint, "checks": [], "reason": reason})
            return 2
        status = "passed" if code == 0 else "failed"
        out = completed.stdout[:EVIDENCE_LIMIT].decode("utf-8", "replace")
        err = completed.stderr[:EVIDENCE_LIMIT].decode("utf-8", "replace")
        if out:
            print(out, end="", file=sys.stderr)
        if err:
            print(err, end="", file=sys.stderr)
        evidence = {"exit_code": code, "stdout": out, "stderr": err, "truncated": len(completed.stdout) > EVIDENCE_LIMIT or len(completed.stderr) > EVIDENCE_LIMIT}
        emit({"schema": 1, "kind": "check-port-evidence", "status": status, "candidate_id": args.candidate_id, "candidate_fingerprint": candidate_fp, "binding_fingerprint": binding_fp, "base": args.base, "head": args.head, "plan_fingerprint": args.plan_fingerprint, "checks": [{"id": "unit", "status": status, "evidence": evidence}], **({"reason": f"unittest exited with status {code}"} if status != "passed" else {})})
        return 0 if status == "passed" else 1
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
