"""Pre-freeze wire-contract repairs required before the MS1-33 API v1 freeze.

These tests pin the review items that change the provisional wire
shape (N1, N6, T1, T2, T6, T8). They are structural checks over the shipped
JSON documents, not a JSON Schema validator.
"""

import json
from pathlib import Path
import re
import unittest

from starlings import operations
from starlings.service import AuthorityService, Request
from starlings.cooperative_bootstrap import COOPERATIVE_ROLE_VOCABULARY


ROOT = Path(__file__).resolve().parents[1]
SCHEMA_DIR = ROOT / "src" / "starlings" / "schemas"
DOCS = ROOT / "docs"

RESERVED_TO_ROLE_GRANT = frozenset({"coordinator", "distinct_approver_role"})


def load_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def collapse(text):
    return " ".join(text.split())


class PreFreezeContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = load_json(SCHEMA_DIR / "authority-api-v1.json")
        cls.defs = cls.api["$defs"]
        cls.matrix = load_json(SCHEMA_DIR / "protected-operations-v1.json")
        cls.rows = {row["method"]: row for row in cls.matrix["operations"]}
        cls.variants = {v["properties"]["method"]["const"]: v for v in cls.api["oneOf"]}

    # N1: closed role vocabulary, subset rule and session presentation.

    def test_role_vocabulary_is_one_closed_enum_shared_with_table_and_bootstrap(self):
        role = self.defs["Role"]
        self.assertEqual(role["type"], "string")
        self.assertEqual(role["enum"], sorted(role["enum"]))
        self.assertEqual(set(role["enum"]), set(COOPERATIVE_ROLE_VOCABULARY))
        grantable = {name for name, entry in self.matrix["authorities"].items() if entry["grantable"]}
        self.assertEqual(set(role["enum"]), grantable)

    def test_socket_map_doc_lists_the_same_role_vocabulary(self):
        text = collapse((DOCS / "socket-authorization.md").read_text(encoding="utf-8"))
        match = re.search(r"closed role vocabulary shared with the cooperative startup record: (.*?)\.", text)
        self.assertIsNotNone(match)
        listed = set(re.findall(r"`([a-z_]+)`", match.group(1)))
        self.assertEqual(listed, set(self.defs["Role"]["enum"]))

    def test_coordinator_holder_says_it_is_not_mintable(self):
        holder = self.matrix["authorities"]["coordinator"]["holder"]
        self.assertIn("role.grant", holder)
        self.assertIn("cannot mint", holder)

    def test_principal_and_admin_roles_use_the_closed_vocabulary(self):
        self.assertEqual(self.defs["Principal"]["properties"]["roles"]["items"], {"$ref": "#/$defs/Role"})
        self.assertEqual(self.defs["admin"]["properties"]["role"], {"$ref": "#/$defs/Role"})

    def test_session_mint_roles_are_closed_and_exclude_role_grant_reserved_roles(self):
        mint = self.defs["principalMint"]
        self.assertFalse(mint["additionalProperties"])
        roles = mint["properties"]["roles"]
        self.assertEqual(roles["items"], {"$ref": "#/$defs/SessionRole"})
        self.assertIs(roles["uniqueItems"], True)
        self.assertEqual(roles["minItems"], 1)
        session_roles = set(self.defs["SessionRole"]["enum"])
        self.assertEqual(roles["maxItems"], len(session_roles))
        self.assertEqual(session_roles, set(self.defs["Role"]["enum"]) - RESERVED_TO_ROLE_GRANT)
        self.assertFalse(session_roles & RESERVED_TO_ROLE_GRANT)

    def test_session_mint_row_records_subset_rule_and_role_grant_reservation(self):
        row = self.rows["principal.session.mint"]
        self.assertEqual(row["authority"], "coordinator")
        constraints = row["constraints"]
        self.assertEqual(set(constraints["mintableRoles"]), set(self.defs["SessionRole"]["enum"]))
        self.assertEqual(set(constraints["reservedToRoleGrant"]), RESERVED_TO_ROLE_GRANT)
        self.assertEqual(constraints["mintedRoles"], "subset_of_authenticated_caller_roles")
        self.assertEqual(constraints["presentation"], "handshake.sessionToken")
        self.assertEqual(constraints["boundTo"], "minting_peer_uid")
        self.assertEqual(self.rows["role.grant"]["authority"], "uid-0")

    def test_session_lifetime_generation_and_disclosure_rules_are_explicit(self):
        constraints = self.rows["principal.session.mint"]["constraints"]
        self.assertIs(constraints["generationBound"], True)
        self.assertEqual(constraints["maxLifetimeSeconds"], 86400)
        self.assertEqual(constraints["tokenDisclosure"], "mint_response_only")
        rule = constraints["rule"]
        for phrase in ("never written to the operation handle, terminal result, audit record or result artifact",
                       "returns the operation without the token", "expired_authority",
                       "configuration generation", "additive minor version"):
            self.assertIn(phrase, rule)
        api = collapse((DOCS / "authority-api.md").read_text(encoding="utf-8"))
        socket = collapse((DOCS / "socket-authorization.md").read_text(encoding="utf-8"))
        description = self.defs["HandshakeParams"]["properties"]["sessionToken"]["description"]
        for text in (api, socket, description):
            self.assertNotIn("revoked token", text)
            self.assertNotIn("expired or revoked session", text)
        self.assertNotIn("revocation and requires", socket)
        self.assertIn("at most 24 hours after the mint", api)
        self.assertIn("lost the acknowledgement mints a new session", api)

    def test_session_principal_is_presented_once_in_the_handshake(self):
        params = self.defs["HandshakeParams"]
        self.assertNotIn("sessionToken", params["required"])
        token = params["properties"]["sessionToken"]
        self.assertEqual(token["type"], "string")
        self.assertGreaterEqual(token["minLength"], 32)
        self.assertLessEqual(token["maxLength"], 512)
        self.assertEqual(token["pattern"], "^[A-Za-z0-9_-]+$")
        result = self.defs["HandshakeResult"]
        for name in ("principalId", "sessionId"):
            self.assertIn(name, result["properties"])
            self.assertNotIn(name, result["required"])
        self.assertIn("expired_authority", self.defs["HandshakeError"]["properties"]["code"]["enum"])
        self.assertIn("incompatible_version", self.defs["HandshakeError"]["properties"]["code"]["enum"])
        # No per-request field can claim or switch the session principal.
        for method, variant in self.variants.items():
            params_schema = variant["properties"].get("params", {})
            self.assertNotIn("sessionToken", params_schema.get("properties", {}), method)

    def test_session_mint_returns_a_one_time_grant(self):
        grant = self.defs["SessionGrant"]
        self.assertFalse(grant["additionalProperties"])
        self.assertEqual(set(grant["required"]), {"principal", "sessionToken"})
        self.assertEqual(grant["properties"]["principal"], {"$ref": "#/$defs/Principal"})
        self.assertEqual(grant["properties"]["sessionToken"]["pattern"], "^[A-Za-z0-9_-]+$")
        # No frozen v1.0 method returns a grant yet, so the draft shape stays out of the
        # frozen response union until the minor that first advertises session minting.
        data = self.defs["ApiResponse"]["properties"]["result"]["properties"]["data"]["anyOf"]
        self.assertNotIn({"$ref": "#/$defs/SessionGrant"}, data)

    # T1: approver and authors are bound by the server, never the request.

    def test_independent_approvals_take_no_caller_supplied_identity(self):
        for name in ("independentApproval", "admin"):
            with self.subTest(schema=name):
                schema = self.defs[name]
                self.assertNotIn("approverPrincipalId", schema["properties"])
                self.assertNotIn("authors", schema["properties"])
                self.assertFalse(schema["additionalProperties"])
        approval = self.defs["independentApproval"]
        self.assertEqual(set(approval["required"]), {
            "targetId", "reason", "candidateId", "expectedRef", "expectedHead",
        })
        self.assertNotIn("authors", self.defs["testWeakeningApproval"]["properties"])

    # T2: one wire bound, and the in-process range is a documented superset.

    def test_wire_idempotency_key_bounds_match_every_mutation_envelope(self):
        low, high = operations.WIRE_IDEMPOTENCY_KEY_MIN_LENGTH, operations.WIRE_IDEMPOTENCY_KEY_MAX_LENGTH
        self.assertEqual((low, high), (16, 128))
        checked = 0
        for method in self.rows:
            key = self.variants[method]["properties"]["params"]["properties"]["idempotencyKey"]
            self.assertEqual((key["minLength"], key["maxLength"]), (low, high), method)
            checked += 1
        self.assertEqual(checked, len(self.rows))
        self.assertLessEqual(1, low)
        self.assertGreaterEqual(operations.MAX_IDEMPOTENCY_KEY_LENGTH, high)

    def test_wire_idempotency_key_check_rejects_in_process_only_keys(self):
        valid = operations.wire_idempotency_key_valid
        self.assertTrue(valid("k" * 16))
        self.assertTrue(valid("k" * 128))
        for key in ("", "k" * 15, "k" * 129, "k" * 256, None, 16, b"k" * 16):
            with self.subTest(key=key):
                self.assertFalse(valid(key))

    # N6: policy_role is one literal grantable role.

    def test_policy_role_is_the_literal_role_and_policy_only_raises_to_uid_0(self):
        entry = self.matrix["authorities"]["policy_role"]
        self.assertTrue(entry["grantable"])
        self.assertIn("literal", entry["satisfaction"])
        self.assertNotIn("resolved per the effective gate", entry["satisfaction"])
        self.assertNotIn("selects", entry["holder"])
        self.assertEqual(self.matrix["policyMayRaiseTo"], "uid-0")
        self.assertIn("never names a different role", entry["note"])

    # T6: reserved later-milestone methods are defined and marked reserved.

    def test_reserved_methods_are_marked_and_defined(self):
        text = collapse((DOCS / "authority-api.md").read_text(encoding="utf-8"))
        for method, milestone in (("deputy.claim.approve", "MS5-04"), ("intake.garbage_collect", "MS3-25")):
            with self.subTest(method=method):
                availability = self.rows[method]["availability"]
                self.assertTrue(availability.startswith("reserved"), availability)
                self.assertIn(milestone, availability)
                self.assertIn(f"`{method}`", text)

    # Composed publish needs coordinator; the window-bound sync does not.

    def test_release_publish_composes_the_coordinator_authority(self):
        row = self.rows["release.execute"]
        self.assertEqual(row["authority"], "staging")
        rule = row["conditionalAuthorities"]["releaseMode=publish"]
        self.assertEqual(rule["authority"], "coordinator")
        self.assertEqual(rule["composition"], "in_addition_to_row_authority")
        self.assertEqual(rule["composedMethod"], "authority.publish")
        self.assertEqual(rule["checked"], "before_acceptance")
        self.assertEqual(self.rows["authority.publish"]["authority"], rule["authority"])
        exception = row["composedExceptions"]["authority.sync"]
        self.assertIn("release window", exception)
        self.assertIn("staging", exception)
        text = collapse((DOCS / "authority-api.md").read_text(encoding="utf-8"))
        self.assertIn("`releaseMode: \"publish\"`", text)
        self.assertNotIn("Still open before the freeze", text)

    def test_service_composed_authorities_follow_the_table(self):
        rows = self.matrix["operations"]
        composed = {
            (row["method"], key): rule["authority"]
            for row in rows for key, rule in row.get("conditionalAuthorities", {}).items()
            if rule.get("composition") == "in_addition_to_row_authority"
        }
        self.assertEqual(composed, {("release.execute", "releaseMode=publish"): "coordinator"})
        self.assertEqual(self.rows["release.execute"]["conditionalAuthorities"]["releaseMode=publish"]["when"],
                         {"argument": "releaseMode", "equals": "publish"})
        for mode in ("dry-run", "promote", "publish"):
            request = Request("release.execute", {"releaseMode": mode})
            expected = ("coordinator",) if mode == "publish" else ()
            self.assertEqual(AuthorityService._composed_authorities("release.execute", request), expected, mode)
        self.assertEqual(AuthorityService._composed_authorities("release.execute", Request("release.execute")), ())

    def test_shipped_contract_text_uses_neutral_wording(self):
        shipped = [
            (SCHEMA_DIR / "protected-operations-v1.json").read_text(encoding="utf-8"),
            (SCHEMA_DIR / "authority-api-v1.json").read_text(encoding="utf-8"),
            (DOCS / "authority-api.md").read_text(encoding="utf-8"),
            (DOCS / "socket-authorization.md").read_text(encoding="utf-8"),
        ]
        for text in shipped:
            for marker in ("plan " + "rule", "option " + "B", "MS0-" + "X2"):
                self.assertNotIn(marker, text)

    def test_tracked_docs_tests_and_source_use_neutral_wording(self):
        # Internal review-round, plan-change and option labels stay out of
        # tracked text. The patterns are assembled so this file does not match.
        patterns = [re.compile(source) for source in (
            r"\bMS[0-9]-" + r"X[0-9]+\b", r"\bPC-" + r"[0-9]{3}\b",
            r"\boption " + r"[A-D]\b", r"\bplan " + r"rule\b", r"\bTrack " + r"[A-Z]\b",
        )]
        roots = [DOCS, ROOT / "tests", ROOT / "src"]
        hits = []
        for root in roots:
            for path in sorted(root.rglob("*")):
                if path.suffix not in {".md", ".py", ".json", ".toml", ".txt", ".yml", ".yaml"} or not path.is_file():
                    continue
                text = path.read_text(encoding="utf-8", errors="replace")
                for pattern in patterns:
                    for match in pattern.finditer(text):
                        hits.append(f"{path.relative_to(ROOT)}: {match.group(0)}")
        self.assertEqual(hits, [])

    # T8: the uid-to-role map is root-owned startup configuration under role.grant.

    def test_uid_map_change_names_role_grant_and_no_api_mutation(self):
        text = collapse((DOCS / "socket-authorization.md").read_text(encoding="utf-8"))
        self.assertNotIn("`authority.protection.configure`/`authority.mode.configure` rows", text)
        self.assertIn("`role.grant`", text)
        self.assertIn("no API request carries or changes the map", text)
        self.assertIn("uid-to-role map", self.rows["role.grant"]["rationale"])


class DesignDocumentConsistencyTests(unittest.TestCase):
    """Documentation items from the design review that the freeze record relies on."""

    @staticmethod
    def doc(name):
        return collapse((DOCS / name).read_text(encoding="utf-8"))

    def test_threat_model_says_every_process_on_a_shared_uid_holds_its_mapped_roles(self):
        text = self.doc("threat-model.md")
        self.assertIn("Every process on a mapped client uid holds all the roles", text)
        self.assertIn("raise that gate to `uid-0`", text)
        self.assertIn("every process on that uid holds its mapped roles", text)

    def test_versioning_lists_the_managed_selector_as_policy_schema_2(self):
        text = self.doc("versioning.md")
        self.assertIn("the closed `[managed]` topology selector and the closed `[lanes]` selector for managed-lane mode", text)
        self.assertIn("| Managed topology selector |", text)
        self.assertIn('`topology = "trunk-only"`', text)
        self.assertIn("| Managed-lane mode |", text)
        self.assertIn('`[lanes]` schema 1 with `mode = "managed"`', text)

    def test_architecture_authority_mode_matches_the_policy_vocabulary(self):
        from starlings import policy
        text = self.doc("authority-architecture.md")
        self.assertNotIn("`managed-lane`)", text)
        self.assertIn("project policy `authority.mode` (`mirror` or `local-bare`)", text)
        for mode in ("mirror", "local-bare"):
            self.assertIn(f"`{mode}`", text)
        data = json.loads(json.dumps(policy.preset(policy.PRESETS[0])))
        data["authority"] = {"mode": "managed-lane"}
        with self.assertRaisesRegex(policy.PolicyError, "authority.mode"):
            policy.validate(data)

    def test_architecture_names_the_current_store_schema(self):
        from starlings import store
        text = self.doc("authority-architecture.md")
        self.assertNotIn("schema-10 tables", text)
        self.assertIn(f"schema-{store.SCHEMA_VERSION} tables", text)

    def test_trunk_out_of_band_acceptance_carries_the_cooperative_qualifier(self):
        text = self.doc("trunk-workflow.md")
        self.assertNotIn("explicit uid-0 acceptance", text)
        self.assertNotIn("explicit uid-0 out-of-band-history operation", text)
        qualifier = "record-only `not_enforced_cooperative` in cooperative mode"
        locations = {
            "staged-only provenance": "- **Staged-only provenance:**",
            "parked remote advance": "If the remote trunk moves independently",
        }
        paragraphs = (DOCS / "trunk-workflow.md").read_text(encoding="utf-8").splitlines()
        for name, start in locations.items():
            with self.subTest(location=name):
                matches = [line for line in paragraphs if line.startswith(start)]
                self.assertEqual(len(matches), 1)
                paragraph = matches[0]
                self.assertIn("`history.accept_out_of_band` operation", paragraph)
                self.assertIn(qualifier, paragraph)


if __name__ == "__main__":
    unittest.main()
