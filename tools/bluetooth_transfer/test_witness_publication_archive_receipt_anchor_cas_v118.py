"""v11.8 deny-only independently reviewed external anchor readback regressions."""
import json
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_witness_publication_archive_receipt_anchor_review_v117 import DenyOnlyAnchorReviewTests
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_archive_receipt_anchor_cas_v118 import (
    create_intent, verify_intent, create_observation, verify_observation,
)

NONCE = "e" * 64


class SignedAnchorCasReadbackTests(unittest.TestCase):
    def setUp(self):
        fx = DenyOnlyAnchorReviewTests(methodName="test_in_sync_still_denied")
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        self.fx = fx
        fx.fx.write()
        self.review = fx.sign()
        self.review_pin = digest(self.review)
        self.signers = [Ed25519PrivateKey.generate() for _ in range(2)]
        self.keys = {public_id(k.public_key()): k.public_key()
                     for k in self.signers}
        self.intent = create_intent(self.review, self.review_pin,
                                    NONCE, *self.signers)
        self.intent_pin = digest(self.intent)
        self.observer = Ed25519PrivateKey.generate()
        self.doc = json.loads(self.review)
        self.observation = self.observe()

    def observe(self, head=None, registry=None, cycles=None, observer=None):
        return create_observation(
            self.intent, self.review, self.review_pin, self.keys, self.intent_pin,
            NONCE, self.doc["candidate_head"] if head is None else head,
            self.doc["next_registry"] if registry is None else registry,
            self.doc["next_cycles"] if cycles is None else cycles,
            self.observer if observer is None else observer)

    def verify(self, observation=None, head=None, registry=None, cycles=None,
               nonce=NONCE, keys=None, observer=None, pin=None,
               intent_pin=None, review_pin=None):
        raw = self.observation if observation is None else observation
        return verify_observation(
            raw, self.intent, self.review,
            self.review_pin if review_pin is None else review_pin,
            self.keys if keys is None else keys,
            self.intent_pin if intent_pin is None else intent_pin,
            digest(raw) if pin is None else pin,
            nonce, self.observer.public_key() if observer is None else observer,
            self.doc["candidate_head"] if head is None else head,
            self.doc["next_registry"] if registry is None else registry,
            self.doc["next_cycles"] if cycles is None else cycles)

    def test_signed_observation_is_deny_only(self):
        result = self.verify()
        self.assertEqual(result["status"], "VERIFIED_SIGNED_READBACK_CLAIM_ONLY")
        self.assertEqual(result["authorization"], "DENY")

    def test_two_reviewer_signatures(self):
        self.assertEqual(len(json.loads(self.intent)["signatures"]), 2)

    def test_duplicate_reviewer_denied(self):
        with self.assertRaises(EvidenceRejected):
            create_intent(self.review, self.review_pin, NONCE,
                          self.signers[0], self.signers[0])

    def test_same_length_old_anchor_readback_denied(self):
        raw = self.observe(head=self.doc["prior_head"],
                           registry=self.doc["prior_registry"],
                           cycles=self.doc["prior_cycles"])
        with self.assertRaises(EvidenceRejected):
            self.verify(observation=raw, head=self.doc["prior_head"],
                        registry=self.doc["prior_registry"],
                        cycles=self.doc["prior_cycles"])

    def test_changed_readback_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(head=ZERO)

    def test_wrong_observer_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(observer=Ed25519PrivateKey.generate().public_key())

    def test_unsigned_reviewers_denied(self):
        unknown = Ed25519PrivateKey.generate().public_key()
        changed = dict(self.keys)
        changed.pop(next(iter(changed)))
        changed[public_id(unknown)] = unknown
        with self.assertRaises(EvidenceRejected):
            self.verify(keys=changed)

    def test_replay_nonce_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(nonce="f" * 64)

    def test_stale_review_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(review_pin=ZERO)

    def test_stale_intent_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(intent_pin=ZERO)

    def test_stale_observation_pin_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(pin=ZERO)

    def test_invalid_observer_signature_denied(self):
        doc = json.loads(self.observation)
        doc["signature"] = "AA=="
        changed = serialize(doc)
        with self.assertRaises(EvidenceRejected):
            self.verify(observation=changed)

    def test_noncanonical_observation_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(observation=self.observation + b" ")

    def test_in_sync_not_eligible_for_recovery_intent(self):
        original = self.fx.fx.fx.old_head
        # The review source must describe exactly one pending append.
        fixture = DenyOnlyAnchorReviewTests(methodName="test_in_sync_still_denied")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        review = fixture.sign()
        with self.assertRaises(EvidenceRejected):
            create_intent(review, digest(review), NONCE, *self.signers)

    def test_modified_review_fields_denied(self):
        changed = json.loads(self.review)
        changed["next_cycles"] += 1
        raw = serialize(changed)
        with self.assertRaises(EvidenceRejected):
            create_intent(raw, digest(raw), NONCE, *self.signers)

    def test_missing_reviewer_signature_denied(self):
        doc = json.loads(self.intent)
        doc["signatures"].pop(next(iter(doc["signatures"])))
        changed = serialize(doc)
        with self.assertRaises(EvidenceRejected):
            verify_intent(changed, self.review, self.review_pin, self.keys,
                          digest(changed), NONCE)


if __name__ == "__main__":
    unittest.main()
