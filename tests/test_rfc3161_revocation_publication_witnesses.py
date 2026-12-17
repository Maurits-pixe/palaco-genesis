"""PALACO v3.2 publication witness quorum and split-view regressions."""
import hashlib
import importlib.util
import unittest
from datetime import timedelta
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "publication_witness_v32", ROOT / "tools/rfc3161_revocation_publication_witnesses.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
fixture_spec = importlib.util.spec_from_file_location(
    "history_v31_fixture", ROOT / "tests/test_rfc3161_revocation_history_checkpoints.py")
fixture = importlib.util.module_from_spec(fixture_spec)
fixture_spec.loader.exec_module(fixture)


class PublicationWitnessTests(unittest.TestCase):
    def setUp(self):
        self.f = fixture.RevocationHistoryCheckpointTests(
            "test_three_snapshot_history_verified_but_always_hold")
        self.f.setUp()
        self.private = [Ed25519PrivateKey.generate() for _ in range(2)]
        self.keys = {
            name: p.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
            for name, p in zip(("archive-one", "archive-two"), self.private)}
        self.organizations = {"archive-one": "institution-one",
                              "archive-two": "institution-two"}
        self.inputs = self.prepare(self.f.args)

    def prepare(self, history_inputs):
        verified = mod.history.verify_revocation_history_checkpoints(**history_inputs)
        self.assertTrue(verified["revocation_history_valid"], verified["reason"])
        statement = mod.history.succession._canonical(mod._statement(verified))
        signatures = [
            {"witness_id": wid, "signature_hex": private.sign(mod.DOMAIN + statement).hex()}
            for wid, private in zip(("archive-one", "archive-two"), self.private)]
        return {
            "history_inputs": history_inputs,
            "raw_publication_statement": statement,
            "expected_publication_sha256": hashlib.sha256(mod.DOMAIN + statement).hexdigest(),
            "witness_signatures": signatures,
            "trusted_witness_keys": self.keys,
            "witness_organizations": self.organizations,
            "revoked_witnesses": set()
        }

    def check(self, **kw):
        args = dict(self.inputs)
        args.update(kw)
        return mod.verify_independent_publication_witnesses(**args)

    def test_independent_signed_history_is_valid_but_remains_hold(self):
        out = self.check()
        self.assertTrue(out["publication_witnesses_valid"], out["reason"])
        self.assertEqual(out["witness_organization_count"], 2)
        self.assertFalse(out["authorization_granted"])
        self.assertFalse(out["historical_signing_time_proven"])
        self.assertFalse(out["rfc3161_validated"])
        self.assertEqual(out["release_gate"], "HOLD")

    def test_untrusted_or_changed_publication_pin_denied(self):
        self.assertEqual(self.check(expected_publication_sha256="")["reason"],
                         "invalid-or-unanchored-publication-policy")
        self.assertEqual(self.check(expected_publication_sha256="f" * 64)["reason"],
                         "independent-publication-pin-mismatch")

    def test_modified_history_or_terminal_anchor_denied(self):
        history_inputs = dict(self.f.args)
        history_inputs["expected_terminal_checkpoint_sha256"] = "f" * 64
        self.assertIn("historical-checkpoint-independent-terminal-checkpoint-mismatch",
                      self.check(history_inputs=history_inputs)["reason"])

    def test_duplicate_witness_or_reused_key_denied(self):
        entries = [dict(x) for x in self.inputs["witness_signatures"]]
        entries[1] = dict(entries[0])
        self.assertEqual(self.check(witness_signatures=entries)["reason"],
                         "duplicate-or-revoked-publication-witness")
        reused_keys = dict(self.keys)
        reused_keys["archive-two"] = self.keys["archive-one"]
        self.assertEqual(self.check(trusted_witness_keys=reused_keys)["reason"],
                         "duplicate-publication-signing-key")

    def test_revoked_witness_or_single_organization_denied(self):
        self.assertEqual(self.check(revoked_witnesses={"archive-one"})["reason"],
                         "duplicate-or-revoked-publication-witness")
        same = {"archive-one": "single", "archive-two": "single"}
        self.assertEqual(self.check(witness_organizations=same)["reason"],
                         "insufficient-independent-publication-organizations")

    def test_tampered_signature_or_modified_statement_denied(self):
        entries = [dict(x) for x in self.inputs["witness_signatures"]]
        entries[1]["signature_hex"] = "0" * 128
        self.assertEqual(self.check(witness_signatures=entries)["reason"],
                         "invalid-publication-witness-signature")
        raw = self.inputs["raw_publication_statement"] + b" "
        self.assertEqual(self.check(raw_publication_statement=raw)["reason"],
                         "noncanonical-publication-statement")

    def test_two_independently_witnessed_conflicting_heads_quarantined(self):
        changed = dict(self.f.third)
        crl = fixture.fixture.make_crl(
            self.f.f.f.f.root_name, self.f.f.f.f.root_key, 22,
            fixture.T - timedelta(hours=10), more_revoked=True)
        changed["signed_crl_der"] = crl
        changed["expected_crl_sha256"] = hashlib.sha256(crl).hexdigest()
        other = self.f.snapshots[:2] + [self.f.snapshot(changed, self.f.f.new_ocsp)]
        anchors = [self.f.anchors[0], self.f.transition(other[1], other[2])]
        right = self.prepare(self.f.pins(other, anchors))
        out = mod.inspect_witnessed_publication_split_view(self.inputs, right)
        self.assertTrue(out["split_view_detected"], out["reason"])
        self.assertFalse(out["authorization_granted"])
        self.assertEqual(out["state"], "quarantined")

    def test_longer_history_or_same_head_not_split_view(self):
        self.assertEqual(mod.inspect_witnessed_publication_split_view(
            self.inputs, self.inputs)["reason"], "no-conflicting-publication-heads")
        short = self.prepare(self.f.pins(self.f.snapshots[:2], self.f.anchors[:1]))
        self.assertEqual(mod.inspect_witnessed_publication_split_view(
            short, self.inputs)["reason"], "distinct-revisions-not-a-publication-split")

    def test_missing_receipts_and_unrecognized_witness_denied(self):
        self.assertEqual(self.check(witness_signatures=[])["reason"],
                         "invalid-or-unanchored-publication-policy")
        entry = [dict(x) for x in self.inputs["witness_signatures"]]
        entry[0]["witness_id"] = "unknown-witness"
        self.assertEqual(self.check(witness_signatures=entry)["reason"],
                         "missing-authenticated-witness-identity")


if __name__ == "__main__":
    unittest.main()
