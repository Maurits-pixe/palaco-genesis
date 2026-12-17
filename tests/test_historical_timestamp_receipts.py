"""PALACO v2.4 timestamp authority receipts: evidence-only security regressions."""
import hashlib
import importlib.util
import unittest
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "timestamp_receipt_v24", ROOT / "tools/historical_timestamp_receipts.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
fixture_spec = importlib.util.spec_from_file_location(
    "observation_fixture_v23", ROOT / "tests/test_historical_fork_observation_evidence.py")
fixture = importlib.util.module_from_spec(fixture_spec)
fixture_spec.loader.exec_module(fixture)


class HistoricalTimestampReceiptTests(unittest.TestCase):
    def setUp(self):
        self.f = fixture.HistoricalObservationTests(
            "test_dual_observers_validate_but_never_prove_signature_creation_time")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        f = self.f
        self.inputs = dict(
            historical_inputs=f.inputs, observation_raw=f.raw,
            expected_observation_sha256=f.pin,
            independent_cutoff_unix=f.cutoff,
            observer_signatures=f.sigs, observer_public_keys=f.keys,
            observer_organizations=f.orgs, revoked_observers=set())
        self.privates = [Ed25519PrivateKey.generate() for _ in range(2)]
        self.keys = {
            name: p.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
            for name, p in zip(("tsa-one", "tsa-two"), self.privates)}
        self.orgs = {"tsa-one": "agency-one", "tsa-two": "agency-two"}
        self.intervals = {"tsa-one": [1780000000, 1810000000],
                          "tsa-two": [1780000000, 1810000000]}
        self.cutoff = f.cutoff
        self.receipts = []
        self.pins = []
        for n, (name, private) in enumerate(zip(("tsa-one", "tsa-two"), self.privates), 1):
            receipt = {"schema_version": "2.4.0", "observation_sha256": f.pin,
                       "authority_id": name, "issued_at_unix": f.time + n,
                       "nonce_sha256": format(n, "064x")}
            sig = private.sign(mod.DOMAIN + mod.registry._canonical(receipt)).hex()
            raw = mod.registry._canonical({"receipt": receipt, "signature_hex": sig})
            self.receipts.append(raw)
            self.pins.append(hashlib.sha256(mod.DOMAIN + raw).hexdigest())

    def check(self, **overrides):
        args = {
            "observation_inputs": self.inputs, "raw_receipts": self.receipts,
            "independently_pinned_receipt_sha256s": self.pins,
            "authority_keys": self.keys,
            "authority_organizations": self.orgs,
            "authority_validity_intervals": self.intervals,
            "revoked_authorities": set(),
            "independent_cutoff_unix": self.cutoff}
        args.update(overrides)
        return mod.verify_timestamped_historical_observation(**args)

    def test_two_independent_receipts_never_prove_creation_time(self):
        result = self.check()
        self.assertTrue(result["timestamp_receipts_valid"])
        self.assertFalse(result["historical_signing_time_proven"])
        self.assertFalse(result["rfc3161_validated"])
        self.assertFalse(result["authorization_granted"])
        self.assertEqual(result["release_gate"], "HOLD")

    def test_missing_and_changed_independent_receipt_pin_denied(self):
        self.assertEqual(self.check(
            independently_pinned_receipt_sha256s=["", self.pins[1]])["reason"],
            "invalid-independent-timestamp-receipt-pins")
        self.assertEqual(self.check(
            independently_pinned_receipt_sha256s=["f" * 64, self.pins[1]])["reason"],
            "independent-timestamp-receipt-pin-mismatch")

    def test_revoked_authority_and_same_organization_denied(self):
        self.assertEqual(self.check(revoked_authorities={"tsa-one"})["reason"],
                         "duplicate-revoked-or-replayed-timestamp-authority")
        self.assertEqual(self.check(authority_organizations={
            "tsa-one": "same", "tsa-two": "same"})["reason"],
            "insufficient-independent-timestamp-organizations")

    def test_duplicate_key_cannot_supply_two_independent_receipts(self):
        self.assertEqual(self.check(authority_keys={
            "tsa-one": self.keys["tsa-one"], "tsa-two": self.keys["tsa-one"]})["reason"],
            "duplicate-timestamp-authority-public-key")

    def test_outside_trusted_interval_and_wrong_cutoff_denied(self):
        self.assertEqual(self.check(authority_validity_intervals={
            "tsa-one": [1, 100], "tsa-two": self.intervals["tsa-two"]})["reason"],
            "missing-or-invalid-timestamp-authority-trust")
        self.assertEqual(self.check(independent_cutoff_unix=self.cutoff - 1)["reason"],
                         "independent-timestamp-cutoff-mismatch")

    def test_altered_signature_and_observation_denied(self):
        changed = bytearray(self.receipts[0])
        pos = changed.find(b'"signature_hex":"')
        self.assertGreaterEqual(pos, 0)
        index = pos + len(b'"signature_hex":"')
        changed[index] = ord("0") if changed[index] != ord("0") else ord("1")
        bad = bytes(changed)
        pins = [hashlib.sha256(mod.DOMAIN + bad).hexdigest(), self.pins[1]]
        self.assertEqual(self.check(raw_receipts=[bad, self.receipts[1]],
                                    independently_pinned_receipt_sha256s=pins)["reason"],
                         "invalid-timestamp-authority-signature")
        modified = dict(self.inputs)
        modified["expected_observation_sha256"] = "f" * 64
        self.assertEqual(self.check(observation_inputs=modified)["reason"],
                         "historical-observation-independent-observation-pin-mismatch")

    def test_noncanonical_and_oversized_receipts_denied(self):
        self.assertEqual(self.check(raw_receipts=[self.receipts[0] + b" ", self.receipts[1]])["reason"],
                         "noncanonical-timestamp-receipt")
        self.assertEqual(self.check(raw_receipts=[b"x" * 4097, self.receipts[1]])["reason"],
                         "invalid-independent-timestamp-receipt-pins")

    def test_replayed_nonce_denied(self):
        # Reconstruct an otherwise valid second signed receipt with the same nonce.
        entry = mod.json.loads(self.receipts[1])
        entry["receipt"]["nonce_sha256"] = "1".zfill(64)
        entry["signature_hex"] = self.privates[1].sign(
            mod.DOMAIN + mod.registry._canonical(entry["receipt"])).hex()
        raw = mod.registry._canonical(entry)
        self.assertEqual(self.check(raw_receipts=[self.receipts[0], raw],
                                    independently_pinned_receipt_sha256s=[
                                        self.pins[0], hashlib.sha256(mod.DOMAIN + raw).hexdigest()])["reason"],
                         "duplicate-revoked-or-replayed-timestamp-authority")


if __name__ == "__main__":
    unittest.main()
