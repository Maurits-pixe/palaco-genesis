"""PALACO v3.0 revocation snapshot succession regression scenarios."""
import hashlib
import importlib.util
import unittest
from datetime import timedelta
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "revocation_succession_v30", ROOT / "tools/rfc3161_revocation_succession.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
fixture_spec = importlib.util.spec_from_file_location(
    "ocsp_fixture_v29", ROOT / "tests/test_rfc3161_ocsp_crl_crosscheck.py")
fixture = importlib.util.module_from_spec(fixture_spec)
fixture_spec.loader.exec_module(fixture)


def make_crl(ca_subject, ca_key, number, this_update, revoke=True,
             revocation_date=None, more_revoked=False):
    builder = (x509.CertificateRevocationListBuilder().issuer_name(ca_subject)
               .last_update(this_update).next_update(fixture.fixture.T + timedelta(days=6))
               .add_extension(x509.CRLNumber(number), critical=False))
    if revoke:
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder().serial_number(888)
            .revocation_date(revocation_date or fixture.fixture.T - timedelta(days=5))
            .build())
    if more_revoked:
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder().serial_number(889)
            .revocation_date(fixture.fixture.T - timedelta(days=1)).build())
    return builder.sign(ca_key, hashes.SHA256()).public_bytes(
        serialization.Encoding.DER)


class RevocationSuccessionTests(unittest.TestCase):
    def setUp(self):
        self.f = fixture.IssuerOcspCrosscheckTests(
            "test_signed_issuer_good_ocsp_and_crl_stay_hold")
        self.f.setUp()
        self.previous = dict(self.f.inputs)
        self.proposed = dict(self.f.inputs)
        self.previous["signed_crl_der"] = make_crl(
            self.f.f.root_name, self.f.f.root_key, 20,
            fixture.fixture.T - timedelta(days=2))
        self.proposed["signed_crl_der"] = make_crl(
            self.f.f.root_name, self.f.f.root_key, 21,
            fixture.fixture.T - timedelta(days=1), more_revoked=True)
        for obj in (self.previous, self.proposed):
            obj["expected_crl_sha256"] = hashlib.sha256(obj["signed_crl_der"]).hexdigest()
        self.proposed["externally_pinned_evaluation_unix"] = int(
            (fixture.fixture.T + timedelta(hours=1)).timestamp())
        self.old_ocsp = self.f.ocsp
        self.new_ocsp = self.f.generate()
        self.old_pin = hashlib.sha256(self.old_ocsp).hexdigest()
        self.new_pin = hashlib.sha256(self.new_ocsp).hexdigest()
        self.anchor = self.calculate_anchor()

    def calculate_anchor(self):
        old = x509.load_der_x509_crl(self.previous["signed_crl_der"])
        new = x509.load_der_x509_crl(self.proposed["signed_crl_der"])
        statement = {
            "schema_version": "3.0.0",
            "root_sha256": self.previous["expected_trust_root_sha256"],
            "tsa_sha256": self.previous["expected_tsa_certificate_sha256"],
            "previous_crl_sha256": self.previous["expected_crl_sha256"],
            "proposed_crl_sha256": self.proposed["expected_crl_sha256"],
            "previous_ocsp_sha256": self.old_pin,
            "proposed_ocsp_sha256": self.new_pin,
            "previous_crl_number": mod._number(old),
            "proposed_crl_number": mod._number(new),
            "previous_evaluation_unix": self.previous["externally_pinned_evaluation_unix"],
            "proposed_evaluation_unix": self.proposed["externally_pinned_evaluation_unix"],
        }
        return hashlib.sha256(mod.DOMAIN + mod._canonical(statement)).hexdigest()

    def check(self, **kw):
        args = {
            "previous_gate_inputs": self.previous,
            "previous_ocsp_der": self.old_ocsp,
            "previous_ocsp_sha256": self.old_pin,
            "proposed_gate_inputs": self.proposed,
            "proposed_ocsp_der": self.new_ocsp,
            "proposed_ocsp_sha256": self.new_pin,
            "expected_transition_anchor_sha256": self.anchor}
        args.update(kw)
        return mod.verify_pinned_revocation_succession(**args)

    def revise(self, old=False, **kw):
        target = self.previous if old else self.proposed
        crl = make_crl(self.f.f.root_name, self.f.f.root_key,
                       kw.get("number", 20 if old else 21),
                       kw.get("updated", fixture.fixture.T - timedelta(
                           days=2 if old else 1)),
                       revoke=kw.get("revoke", True),
                       revocation_date=kw.get("revocation_date"),
                       more_revoked=kw.get("more_revoked", False))
        target["signed_crl_der"] = crl
        target["expected_crl_sha256"] = hashlib.sha256(crl).hexdigest()
        self.anchor = self.calculate_anchor()

    def test_strict_successor_retains_revocations_with_hold(self):
        result = self.check()
        self.assertTrue(result["revocation_succession_valid"])
        self.assertEqual(result["preserved_revocations"], 1)
        self.assertFalse(result["rfc3161_validated"])
        self.assertFalse(result["authorization_granted"])
        self.assertEqual(result["release_gate"], "HOLD")

    def test_crl_number_rollback_and_replay_denied(self):
        self.revise(number=20, updated=fixture.fixture.T - timedelta(days=1))
        self.assertEqual(self.check()["reason"], "crl-number-rollback-or-replay")

    def test_crl_time_rollback_denied(self):
        self.revise(number=22, updated=fixture.fixture.T - timedelta(days=3))
        self.assertEqual(self.check()["reason"], "crl-thisupdate-rollback-or-replay")

    def test_deleted_historical_revocation_denied(self):
        self.revise(revoke=False)
        self.assertEqual(self.check()["reason"], "historical-revocations-removed")

    def test_rewritten_revocation_date_denied(self):
        self.revise(revocation_date=fixture.fixture.T - timedelta(days=4))
        self.assertEqual(self.check()["reason"], "historical-revocation-date-rewritten")

    def test_untrusted_anchor_denied(self):
        self.assertEqual(self.check(expected_transition_anchor_sha256="f" * 64)["reason"],
                         "revocation-transition-external-anchor-mismatch")

    def test_snapshot_identity_and_evaluation_rollback_denied(self):
        changed = dict(self.proposed)
        changed["expected_trust_root_sha256"] = "f" * 64
        self.assertEqual(self.check(proposed_gate_inputs=changed)["reason"],
                         "revocation-root-or-tsa-identity-changed")
        changed = dict(self.proposed)
        changed["externally_pinned_evaluation_unix"] = self.previous[
            "externally_pinned_evaluation_unix"]
        self.assertEqual(self.check(proposed_gate_inputs=changed)["reason"],
                         "revocation-evaluation-time-rollback")

    def test_prior_ocsp_tamper_and_new_revoked_ocsp_denied(self):
        self.assertFalse(self.check(previous_ocsp_sha256="f" * 64)[
            "revocation_succession_valid"])
        revoked = self.f.generate(status=mod.ocsp.ocsp.OCSPCertStatus.REVOKED)
        self.assertIn("proposed-snapshot-", self.check(
            proposed_ocsp_der=revoked,
            proposed_ocsp_sha256=hashlib.sha256(revoked).hexdigest())["reason"])


if __name__ == "__main__":
    unittest.main()
