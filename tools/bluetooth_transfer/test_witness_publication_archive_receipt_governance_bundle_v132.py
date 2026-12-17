"""v13.2 historical governance public-key rotation and portable custody tests."""
from io import BytesIO
import json
import unittest
import zipfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_historic_snapshots_v131 import (
    PortableHistoricalSnapshotTests,
)
from witness_publication_archive_receipt_governance_bundle_v132 import (
    genesis_bytes, sign_transition, verify_timeline, create_bundle, verify_bundle,
)
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from verify_scm_ci_incident import EvidenceRejected

NONCE = "e" * 64


class PortableGovernanceTimelineTests(unittest.TestCase):
    def setUp(self):
        fx = PortableHistoricalSnapshotTests(
            methodName="test_valid_history_reconstruction")
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        self.fx = fx
        self.key_a = Ed25519PrivateKey.generate()
        self.key_b = Ed25519PrivateKey.generate()
        self.key_c = Ed25519PrivateKey.generate()
        self.key_d = Ed25519PrivateKey.generate()
        self.genesis = {public_id(k.public_key()): k.public_key()
                        for k in (self.key_a, self.key_b, self.key_c)}
        self.retired = public_id(self.key_c.public_key())
        self.added_id = public_id(self.key_d.public_key())
        self.transition = sign_transition(
            1, ZERO, 2, self.genesis, set(),
            {self.added_id: self.key_d.public_key()}, [self.retired],
            self.key_a, self.key_d)
        self.transitions = [self.transition]
        self.head = digest(self.transition)
        self.signers = (Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate())
        self.roster = {public_id(k.public_key()): k.public_key()
                       for k in self.signers}
        self.inner_args = dict(
            independently_pinned_v130_digest=digest(fx.fx.raw),
            independently_pinned_snapshot_digests=fx.snapshot_pins,
            original_source_descriptors=fx.sources,
            nonce="d" * 64,
            independently_trusted_v131_custodians=fx.keys,
            v130_verification_args=fx.inner_args,
        )
        self.raw = self.sign()

    def sign(self, **changes):
        args = dict(
            v131=self.fx.raw, trusted_genesis=self.genesis,
            transitions=self.transitions, nonce=NONCE, custodians=self.signers)
        args.update(changes)
        return create_bundle(**args)

    def verify(self, raw=None, **changes):
        blob = self.raw if raw is None else raw
        args = dict(
            independently_pinned_v132_digest=digest(blob),
            independently_pinned_v131_digest=digest(self.fx.raw),
            independently_trusted_genesis=self.genesis,
            independently_pinned_genesis_digest=digest(genesis_bytes(self.genesis)),
            independently_pinned_transition_head=self.head,
            independently_pinned_transition_count=1,
            independently_trusted_custodians=self.roster,
            nonce=NONCE, inner_v131_verification_args=self.inner_args,
            checkpoint_sequence=2,
        )
        args.update(changes)
        return verify_bundle(blob, **args)

    def repack(self, changes=None, remove=()):
        with zipfile.ZipFile(BytesIO(self.raw)) as source:
            files = {name: source.read(name) for name in source.namelist()}
        for name in remove:
            files.pop(name)
        files.update(changes or {})
        output = BytesIO()
        with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as target:
            for name in sorted(files):
                target.writestr(name, files[name])
        return output.getvalue()

    def test_verified_portable_governance(self):
        result = self.verify()
        self.assertEqual(result["status"], "VERIFIED_PINNED_PORTABLE_GOVERNANCE_TIMELINE")
        self.assertEqual(result["history_count"], 1)
        self.assertEqual(result["authorization"], "DENY")
        self.assertIn(self.added_id, result["active_keys_at_sequence"])
        self.assertNotIn(self.retired, result["active_keys_at_sequence"])

    def test_historical_key_remains_valid_before_revocation(self):
        earlier = self.verify(checkpoint_sequence=1)
        self.assertIn(self.retired, earlier["active_keys_at_sequence"])
        self.assertNotIn(self.added_id, earlier["active_keys_at_sequence"])

    def test_deterministic_zip(self):
        self.assertEqual(self.sign(), self.raw)

    def test_wrong_governance_root_denied(self):
        roots = dict(self.genesis)
        roots.pop(self.retired)
        other = Ed25519PrivateKey.generate().public_key()
        roots[public_id(other)] = other
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_trusted_genesis=roots)

    def test_wrong_genesis_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_pinned_genesis_digest=ZERO)

    def test_wrong_governance_head_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_pinned_transition_head=ZERO)

    def test_wrong_governance_count_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_pinned_transition_count=0)

    def test_untrusted_outer_custodian_denied(self):
        other = Ed25519PrivateKey.generate().public_key()
        changed = dict(self.roster)
        changed.pop(next(iter(changed)))
        changed[public_id(other)] = other
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_trusted_custodians=changed)

    def test_repeated_outer_signer_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.sign(custodians=(self.signers[0], self.signers[0]))

    def test_wrong_outer_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_pinned_v132_digest=ZERO)

    def test_wrong_inner_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(independently_pinned_v131_digest=ZERO)

    def test_wrong_nonce_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(nonce="a" * 64)

    def test_missing_transition_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=self.repack(remove=["governance/000001.json"]))

    def test_mutated_transition_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=self.repack({"governance/000001.json": b"{}"}))

    def test_mutated_genesis_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=self.repack({"genesis-v132.json": b"{}"}))

    def test_mutated_inner_archive_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=self.repack({"bundle-v131.zip": b"not a zip"}))

    def test_extra_governance_entry_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(raw=self.repack({"governance/000002.json": self.transition}))

    def test_forged_old_governor_signature_denied(self):
        changed = json.loads(self.transition)
        changed["old_signature"] = "AA=="
        bad = serialize(changed)
        with self.assertRaises(EvidenceRejected):
            verify_timeline([bad], self.genesis,
                            digest(genesis_bytes(self.genesis)), digest(bad), 1, 2)

    def test_forged_new_governor_signature_denied(self):
        changed = json.loads(self.transition)
        changed["new_signature"] = "AA=="
        bad = serialize(changed)
        with self.assertRaises(EvidenceRejected):
            verify_timeline([bad], self.genesis,
                            digest(genesis_bytes(self.genesis)), digest(bad), 1, 2)

    def test_key_resurrection_denied(self):
        active = {i: k for i, k in self.genesis.items() if i != self.retired}
        active[self.added_id] = self.key_d.public_key()
        with self.assertRaises(EvidenceRejected):
            sign_transition(2, self.head, 3, active, {self.retired},
                            {self.retired: self.key_c.public_key()},
                            [public_id(self.key_b.public_key())], self.key_a, self.key_c)

    def test_unauthorized_prior_signer_denied(self):
        outsider = Ed25519PrivateKey.generate()
        with self.assertRaises(EvidenceRejected):
            sign_transition(1, ZERO, 2, self.genesis, set(),
                            {self.added_id: self.key_d.public_key()},
                            [self.retired], outsider, self.key_d)

    def test_unapproved_successor_signer_denied(self):
        outsider = Ed25519PrivateKey.generate()
        with self.assertRaises(EvidenceRejected):
            sign_transition(1, ZERO, 2, self.genesis, set(),
                            {self.added_id: self.key_d.public_key()},
                            [self.retired], self.key_a, outsider)

    def test_transition_reordering_denied(self):
        with self.assertRaises(EvidenceRejected):
            verify_timeline([self.transition, self.transition], self.genesis,
                            digest(genesis_bytes(self.genesis)), self.head, 2, 2)

    def test_injected_inner_pin_override_denied(self):
        changed = dict(self.inner_args)
        changed["independently_pinned_v131_digest"] = digest(self.fx.raw)
        with self.assertRaises(EvidenceRejected):
            self.verify(inner_v131_verification_args=changed)

    def test_injected_raw_override_denied(self):
        changed = dict(self.inner_args)
        changed["raw"] = self.fx.raw
        with self.assertRaises(EvidenceRejected):
            self.verify(inner_v131_verification_args=changed)


if __name__ == "__main__":
    unittest.main()
