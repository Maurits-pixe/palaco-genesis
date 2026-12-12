"""v17.2 real signed rotations and v17.1 SQLite bridge regressions."""
import json
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import witness_publication_archive_receipt_attestation_governor_succession_v172 as succession
import witness_publication_archive_receipt_attestation_endpoint_succession_v170 as endpoint
import test_witness_publication_archive_receipt_attestation_endpoint_registry_v171 as fixtures
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import digest
from verify_scm_ci_incident import EvidenceRejected


class GovernorSuccessionTests(unittest.TestCase):
    def setUp(self):
        f = fixtures.DurableRegistryTests(methodName="test_commit_and_reopen")
        f.setUp()
        self.addCleanup(f.doCleanups)
        f.store()
        self.f = f
        self.old = f.f.keys
        self.new = (self.old[1], Ed25519PrivateKey.generate())
        self.base_pin = digest(f.after)
        self.bridge = succession.bridge_digest(f.f.registry_id, self.base_pin, 1, f.f.head)
        self.rotation = self.sign()
        self.head = digest(self.rotation)

    def sign(self, **changes):
        args = dict(registry_id=self.f.f.registry_id, generation=2,
                    previous_digest=self.bridge, old_keys=self.old, new_keys=self.new,
                    nonce="a"*64)
        args.update(changes)
        return succession.sign_rotation(**args)

    def config(self, **changes):
        f = self.f
        args = dict(path=f.path, registry=f.config, checkpoint=f.after,
                    checkpoint_pin=self.base_pin, witnesses=f.witnesses,
                    extension=(self.rotation,), independent_generation=2,
                    independent_head=self.head)
        args.update(changes)
        return args

    def inspect(self, **changes):
        return succession.inspect(**self.config(**changes))

    def test_real_bridge_and_rotation(self):
        result = self.inspect()
        self.assertEqual(result["active_governor_ids"],
                         sorted(public_id(k.public_key()) for k in self.new))
        self.assertEqual(result["retired_governor_ids"], [public_id(self.old[0].public_key())])
        self.assertEqual(result["issuer"], self.f.f.new)
        self.assertEqual(result["authorization"], "DENY")

    def test_bridge_only(self):
        result = self.inspect(extension=(), independent_generation=1, independent_head=self.bridge)
        self.assertEqual(result["retired_governor_ids"], [])

    def test_wrong_base_pin(self):
        with self.assertRaises(EvidenceRejected):
            self.inspect(checkpoint_pin="9"*64)

    def test_rollback(self):
        with self.assertRaises(EvidenceRejected):
            self.inspect(extension=())

    def test_wrong_head(self):
        with self.assertRaises(EvidenceRejected):
            self.inspect(independent_head=self.bridge)

    def test_missing_old_quorum(self):
        doc = json.loads(self.rotation)
        doc["signatures"].pop(public_id(self.old[0].public_key()))
        raw = serialize(doc)
        with self.assertRaises(EvidenceRejected):
            self.inspect(extension=(raw,), independent_head=digest(raw))

    def test_missing_new_quorum(self):
        doc = json.loads(self.rotation)
        doc["signatures"].pop(public_id(self.new[1].public_key()))
        raw = serialize(doc)
        with self.assertRaises(EvidenceRejected):
            self.inspect(extension=(raw,), independent_head=digest(raw))

    def test_duplicate_governor(self):
        with self.assertRaises(EvidenceRejected):
            self.sign(new_keys=(self.new[1], self.new[1]))

    def test_noop_rotation(self):
        with self.assertRaises(EvidenceRejected):
            self.sign(new_keys=self.old)

    def test_retired_governor_cannot_return(self):
        raw = self.sign(generation=3, previous_digest=self.head, old_keys=self.new,
                        new_keys=self.old, nonce="b"*64)
        with self.assertRaises(EvidenceRejected):
            self.inspect(extension=(self.rotation, raw), independent_generation=3,
                         independent_head=digest(raw))

    def test_checkpoint_witness_cannot_be_governor(self):
        raw = self.sign(new_keys=(self.old[1], self.f.keys[0]))
        with self.assertRaises(EvidenceRejected):
            self.inspect(extension=(raw,), independent_head=digest(raw))

    def endpoint_event(self, keys, **changes):
        f = self.f.f
        args = dict(registry_id=f.registry_id, generation=3, previous_digest=self.head,
                    role="observer", old=f.second, new=dict(f.second, cert_pin="9"*64,
                    spki_pin="b"*64), nonce="c"*64, keys=keys)
        args.update(changes)
        return endpoint.sign_transition(**args)

    def test_new_quorum_signs_endpoint(self):
        raw = self.endpoint_event(self.new)
        result = self.inspect(extension=(self.rotation, raw), independent_generation=3,
                              independent_head=digest(raw))
        self.assertEqual(result["observer"]["spki_pin"], "b"*64)

    def test_old_quorum_cannot_sign_endpoint(self):
        raw = self.endpoint_event(self.old)
        with self.assertRaises(EvidenceRejected):
            self.inspect(extension=(self.rotation, raw), independent_generation=3,
                         independent_head=digest(raw))

    def test_base_retired_tls_pin_cannot_return(self):
        raw = self.endpoint_event(self.new, new=dict(self.f.f.second,
                    cert_pin="9"*64, spki_pin=self.f.f.first["spki_pin"]))
        with self.assertRaises(EvidenceRejected):
            self.inspect(extension=(self.rotation, raw), independent_generation=3,
                         independent_head=digest(raw))

    def test_base_nonce_cannot_recur(self):
        raw = self.sign(nonce="8"*64)
        with self.assertRaises(EvidenceRejected):
            self.inspect(extension=(raw,), independent_head=digest(raw))

    def test_forged_signature_denied(self):
        doc = json.loads(self.rotation)
        doc["signatures"][next(iter(doc["signatures"]))] = "AA=="
        raw = serialize(doc)
        with self.assertRaises(EvidenceRejected):
            self.inspect(extension=(raw,), independent_head=digest(raw))

    def test_read_only(self):
        before = self.f.path.read_bytes()
        self.inspect()
        self.assertEqual(self.f.path.read_bytes(), before)

    def test_transport_gate(self):
        with patch.object(endpoint, "transport_readback", return_value={"authorization":"DENY"}) as call:
            succession.readback(succession=self.config(), request={"service_id":self.f.f.registry_id})
            self.assertEqual(call.call_args.kwargs["first"], self.f.f.new)

    def test_endpoint_override_denied(self):
        with self.assertRaises(EvidenceRejected):
            succession.readback(succession=self.config(), request={"first":self.f.f.first})
