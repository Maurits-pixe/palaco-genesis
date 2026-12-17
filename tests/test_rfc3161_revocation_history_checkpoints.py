"""PALACO v3.1 full revocation history checkpoints and fork regressions."""
import hashlib
import importlib.util
import unittest
from datetime import timedelta
from pathlib import Path
from cryptography import x509

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "revocation_history_v31", ROOT / "tools/rfc3161_revocation_history_checkpoints.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
fixture_spec = importlib.util.spec_from_file_location(
    "revocation_fixture_v30", ROOT / "tests/test_rfc3161_revocation_succession.py")
fixture = importlib.util.module_from_spec(fixture_spec)
fixture_spec.loader.exec_module(fixture)
T = fixture.fixture.fixture.T


class RevocationHistoryCheckpointTests(unittest.TestCase):
    def setUp(self):
        self.f = fixture.RevocationSuccessionTests(
            "test_strict_successor_retains_revocations_with_hold")
        self.f.setUp()
        self.snapshots = [
            self.snapshot(self.f.previous, self.f.old_ocsp),
            self.snapshot(self.f.proposed, self.f.new_ocsp)
        ]
        self.third = dict(self.f.proposed)
        self.third["signed_crl_der"] = fixture.make_crl(
            self.f.f.f.root_name, self.f.f.f.root_key, 22,
            T - timedelta(hours=12), more_revoked=True)
        self.third["expected_crl_sha256"] = hashlib.sha256(
            self.third["signed_crl_der"]).hexdigest()
        self.third["externally_pinned_evaluation_unix"] = int(
            (T + timedelta(hours=2)).timestamp())
        self.snapshots.append(self.snapshot(self.third, self.f.new_ocsp))
        self.anchors = [
            self.transition(self.snapshots[0], self.snapshots[1]),
            self.transition(self.snapshots[1], self.snapshots[2])]
        self.args = self.pins(self.snapshots, self.anchors)

    @staticmethod
    def snapshot(gate, raw_ocsp):
        return {"gate_inputs": dict(gate),
                "ocsp_der": raw_ocsp,
                "ocsp_sha256": hashlib.sha256(raw_ocsp).hexdigest()}

    @staticmethod
    def transition(a, b):
        old = a["gate_inputs"]
        new = b["gate_inputs"]
        old_crl = x509.load_der_x509_crl(old["signed_crl_der"])
        new_crl = x509.load_der_x509_crl(new["signed_crl_der"])
        statement = {
            "schema_version": "3.0.0",
            "root_sha256": old["expected_trust_root_sha256"],
            "tsa_sha256": old["expected_tsa_certificate_sha256"],
            "previous_crl_sha256": old["expected_crl_sha256"],
            "proposed_crl_sha256": new["expected_crl_sha256"],
            "previous_ocsp_sha256": a["ocsp_sha256"],
            "proposed_ocsp_sha256": b["ocsp_sha256"],
            "previous_crl_number": fixture.mod._number(old_crl),
            "proposed_crl_number": fixture.mod._number(new_crl),
            "previous_evaluation_unix": old["externally_pinned_evaluation_unix"],
            "proposed_evaluation_unix": new["externally_pinned_evaluation_unix"]
        }
        return hashlib.sha256(fixture.mod.DOMAIN + fixture.mod._canonical(
            statement)).hexdigest()

    @staticmethod
    def pins(snapshots, anchors):
        genesis = mod._checkpoint(snapshots[0], "0" * 64, 0, "0" * 64)
        head = genesis
        for i in range(1, len(snapshots)):
            head = mod._checkpoint(snapshots[i], head, i, anchors[i - 1])
        return {"snapshots": snapshots, "transition_anchors": anchors,
                "expected_genesis_checkpoint_sha256": genesis,
                "expected_terminal_checkpoint_sha256": head}

    def check(self, **kw):
        args = dict(self.args)
        args.update(kw)
        return mod.verify_revocation_history_checkpoints(**args)

    def test_three_snapshot_history_verified_but_always_hold(self):
        out = self.check()
        self.assertTrue(out["revocation_history_valid"], out["reason"])
        self.assertEqual(out["snapshot_count"], 3)
        self.assertEqual(out["terminal_crl_number"], 22)
        self.assertFalse(out["rfc3161_validated"])
        self.assertFalse(out["authorization_granted"])
        self.assertEqual(out["release_gate"], "HOLD")

    def test_missing_middle_snapshot_denied(self):
        snaps = [self.snapshots[0], self.snapshots[2]]
        self.assertEqual(self.check(snapshots=snaps,
                                    transition_anchors=[self.transition(*snaps)])["reason"],
                         "missing-or-duplicated-crl-revision")

    def test_duplicated_snapshot_denied(self):
        snaps = [self.snapshots[0], self.snapshots[1], self.snapshots[1]]
        self.assertEqual(self.check(snapshots=snaps)["reason"],
                         "missing-or-duplicated-crl-revision")

    def test_changed_intermediate_transition_pin_denied(self):
        self.assertIn("revocation-transition-external-anchor-mismatch",
                      self.check(transition_anchors=[
                          self.anchors[0], "f" * 64])["reason"])

    def test_terminal_rollback_or_forgery_denied(self):
        self.assertEqual(self.check(
            expected_terminal_checkpoint_sha256="f" * 64)["reason"],
            "independent-terminal-checkpoint-mismatch")

    def test_genesis_substitution_denied(self):
        self.assertEqual(self.check(
            expected_genesis_checkpoint_sha256="f" * 64)["reason"],
            "independent-genesis-checkpoint-mismatch")

    def test_changed_historical_revocation_denied(self):
        changed = [dict(x) for x in self.snapshots]
        mid = dict(changed[1])
        mid["gate_inputs"] = dict(mid["gate_inputs"])
        altered = fixture.make_crl(self.f.f.f.root_name, self.f.f.f.root_key, 21,
                                   T - timedelta(days=1), revoke=False)
        mid["gate_inputs"]["signed_crl_der"] = altered
        mid["gate_inputs"]["expected_crl_sha256"] = hashlib.sha256(altered).hexdigest()
        changed[1] = mid
        self.assertFalse(self.check(snapshots=changed)["revocation_history_valid"])

    def test_two_valid_conflicting_heads_quarantined(self):
        different = dict(self.third)
        crl = fixture.make_crl(self.f.f.f.root_name, self.f.f.f.root_key, 22,
                               T - timedelta(hours=10), more_revoked=True)
        different["signed_crl_der"] = crl
        different["expected_crl_sha256"] = hashlib.sha256(crl).hexdigest()
        other = self.snapshots[:2] + [self.snapshot(different, self.f.new_ocsp)]
        other_anchors = [self.anchors[0], self.transition(other[1], other[2])]
        right = self.pins(other, other_anchors)
        left = self.check()
        self.assertTrue(left["revocation_history_valid"], left["reason"])
        self.assertTrue(mod.verify_revocation_history_checkpoints(**right)[
            "revocation_history_valid"])
        result = mod.inspect_revocation_split_view(self.args, right)
        self.assertTrue(result["split_view_detected"])
        self.assertFalse(result["authorization_granted"])
        self.assertEqual(result["state"], "quarantined")

    def test_fake_split_view_or_malformed_history_denied(self):
        self.assertEqual(mod.inspect_revocation_split_view(self.args, self.args)["reason"],
                         "no-independent-split-view-presented")
        shorter = self.pins(self.snapshots[:2], self.anchors[:1])
        self.assertEqual(mod.inspect_revocation_split_view(shorter, self.args)["reason"],
                         "competing-histories-at-different-revisions")
        self.assertEqual(self.check(snapshots=[self.snapshots[0]])["reason"],
                         "invalid-or-unanchored-revocation-history")
        self.assertEqual(self.check(initial_sequence=True)["reason"],
                         "invalid-or-unanchored-revocation-history")


if __name__ == "__main__":
    unittest.main()
