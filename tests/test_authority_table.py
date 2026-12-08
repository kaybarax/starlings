"""MS0-22: the machine-readable protected-operation authority table.

The table is ``src/starlings/schemas/protected-operations-v1.json`` (ST-D27).
These tests check that every API mutation the service layer implements has a
row, that each row names a declared authority and a reason, and that the
recorded assignments match the confirmed Tier A table.
"""

import importlib.resources
import json
from pathlib import Path
import unittest

from fixtures import Fixture, policy_text
from starlings.service import (
    AuthorityContext,
    AuthorityService,
    ModeConfiguration,
)


ROOT = Path(__file__).resolve().parents[1]
SCHEMA_DIR = ROOT / "src" / "starlings" / "schemas"

# The closed role vocabulary shared with the cooperative startup record
# (docs/local-service-bootstrap.md) plus the non-grantable authority levels.
ROLE_VOCABULARY = frozenset({
    "coordinator", "staging", "worker", "reviewer",
    "policy_role", "distinct_approver_role", "operator",
})
NON_GRANTABLE_AUTHORITIES = frozenset({"uid-0", "grantor-or-uid-0", "service_policy", "any-client"})
AUTHORITY_VOCABULARY = ROLE_VOCABULARY | NON_GRANTABLE_AUTHORITIES

# ST-D27: the confirmed Tier A assignments.
UID_ZERO_METHODS = {
    "policy.trust",
    "signer.initialize",
    "signer.rotate",
    "role.grant",
    "authority.upgrade",
    "state.restore",
    "authority.import",
    "provenance.baseline.set",
    "history.accept_out_of_band",
    "authority.discard",
    "deputy.claim.approve",
    "authority.mode.configure",
    "authority.protection.configure",
}
DISTINCT_APPROVER_METHODS = {"test_weakening.approve", "contract_break.approve"}


def load_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def cooperative_context(**kwargs):
    mode = ModeConfiguration.bootstrap(
        {
            "deploymentMode": "cooperative",
            "modeGeneration": "1",
            "modeConfigurationDigest": "sha256:" + "a" * 64,
        }
    )
    return AuthorityContext(mode, **kwargs)


class AuthorityTableTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = load_json(SCHEMA_DIR / "authority-api-v1.json")
        cls.matrix = load_json(SCHEMA_DIR / "protected-operations-v1.json")
        cls.rows = {row["method"]: row for row in cls.matrix["operations"]}

    def _implemented_mutations(self):
        """Return the service layer's implemented mutation method ids."""
        fixture = Fixture(policy=policy_text())
        self.addCleanup(fixture.close)
        context = fixture.context()
        self.addCleanup(context.close)
        service = AuthorityService(context, cooperative_context(), fixture.authority)
        supported = set(service.supported_methods)
        read_only = {item["method"] for item in self.api["readOnlyMethods"]} | {"handshake"}
        return supported - read_only

    def test_every_implemented_service_mutation_has_a_table_row(self):
        mutations = self._implemented_mutations()
        self.assertTrue(mutations, "expected a nonempty implemented mutation surface")
        for method in sorted(mutations):
            with self.subTest(method=method):
                row = self.rows.get(method)
                self.assertIsNotNone(row, f"implemented mutation {method} is missing from the authority table")
                self.assertIn(row["authority"], AUTHORITY_VOCABULARY)
                self.assertTrue(row["rationale"].strip())
                self.assertIn(row["requestSchema"], self.api["$defs"])

    def test_no_implemented_read_only_method_has_a_table_row(self):
        fixture = Fixture(policy=policy_text())
        self.addCleanup(fixture.close)
        context = fixture.context()
        self.addCleanup(context.close)
        service = AuthorityService(context, cooperative_context(), fixture.authority)
        supported = set(service.supported_methods)
        read_only = {item["method"] for item in self.api["readOnlyMethods"]} | {"handshake"}
        for method in sorted(supported & read_only):
            with self.subTest(method=method):
                self.assertNotIn(method, self.rows)

    def test_authorities_vocabulary_is_closed_and_complete(self):
        declared = set(self.matrix["authorities"])
        self.assertEqual(declared, AUTHORITY_VOCABULARY)
        used = {row["authority"] for row in self.matrix["operations"]}
        used.update(
            rule["authority"]
            for row in self.matrix["operations"]
            for rule in row.get("conditionalAuthorities", {}).values()
        )
        # Authenticated read-only methods use any-client without a mutation row.
        if self.api["readOnlyMethods"]:
            used.add("any-client")
        self.assertEqual(used, declared, "every declared authority must be used and vice versa")
        for name, entry in self.matrix["authorities"].items():
            with self.subTest(authority=name):
                self.assertTrue(entry["holder"].strip())
                self.assertTrue(entry["satisfaction"].strip())
                self.assertIs(type(entry["grantable"]), bool)
        for name in NON_GRANTABLE_AUTHORITIES:
            with self.subTest(authority=name):
                self.assertFalse(self.matrix["authorities"][name]["grantable"])
        for name in ROLE_VOCABULARY:
            with self.subTest(authority=name):
                self.assertTrue(self.matrix["authorities"][name]["grantable"])

    def test_authority_evaluation_uses_the_declared_vocabulary(self):
        required_authority = self.api["$defs"]["AuthorityEvaluation"]["properties"]["requiredAuthority"]
        self.assertCountEqual(required_authority["enum"], self.matrix["authorities"].keys())

    def test_tier_a_st_d27_uid_zero_assignments(self):
        uid_zero_rows = {
            row["method"] for row in self.matrix["operations"] if row["authority"] == "uid-0"
        }
        self.assertTrue(UID_ZERO_METHODS.issubset(uid_zero_rows))

    def test_tier_a_st_d27_role_assignments(self):
        self.assertEqual(self.rows["principal.session.mint"]["authority"], "coordinator")
        self.assertEqual(self.rows["delegation.mint"]["authority"], "coordinator")
        self.assertEqual(self.rows["delegation.revoke"]["authority"], "grantor-or-uid-0")
        self.assertEqual(self.rows["intake.garbage_collect"]["authority"], "service_policy")
        for method in DISTINCT_APPROVER_METHODS:
            with self.subTest(method=method):
                self.assertEqual(self.rows[method]["authority"], "distinct_approver_role")

    def test_distinct_approver_rules_match_their_rows(self):
        rules = self.matrix["distinctApproverRoles"]
        self.assertEqual(set(rules), DISTINCT_APPROVER_METHODS)
        for method, rule in rules.items():
            with self.subTest(method=method):
                self.assertEqual(rule["distinctFrom"], "every_author_principal")
                self.assertIs(rule["audited"], True)

    def test_conditional_allow_unprotected_bypass_is_uid_0_scoped(self):
        for method in ("candidate.stage", "promotion.promote", "release.execute"):
            with self.subTest(method=method):
                rule = self.rows[method]["conditionalAuthorities"]["allowUnprotected"]
                self.assertEqual(rule["authority"], "uid-0")
                self.assertEqual(rule["scope"], "single-operation")
                self.assertIs(rule["audited"], True)

    def test_policy_role_rows_need_the_literal_policy_role(self):
        fixture = Fixture(policy=policy_text())
        self.addCleanup(fixture.close)
        context = fixture.context()
        self.addCleanup(context.close)
        others = AuthorityService(
            context, cooperative_context(roles=ROLE_VOCABULARY - {"policy_role"}, local_state_owner=False),
            fixture.authority,
        )
        literal = AuthorityService(
            context, cooperative_context(roles=frozenset({"policy_role"}), local_state_owner=False),
            fixture.authority,
        )
        for method in sorted(m for m, row in self.rows.items() if row["authority"] == "policy_role"):
            with self.subTest(method=method):
                self.assertEqual(others._authorize(method)[1].code, "policy_denied")
                self.assertEqual(literal._authorize(method), ("authorized_cooperative", None))

    def test_table_is_shipped_as_an_importable_package_resource(self):
        package = importlib.resources.files("starlings").joinpath("schemas")
        resource = package.joinpath("protected-operations-v1.json")
        self.assertTrue(resource.is_file())
        self.assertEqual(json.loads(resource.read_text()), self.matrix)


if __name__ == "__main__":
    unittest.main()
