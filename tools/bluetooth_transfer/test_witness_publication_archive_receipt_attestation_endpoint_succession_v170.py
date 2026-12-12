"""v17.0 signed endpoint succession and rollback regressions."""
import json
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import witness_publication_archive_receipt_attestation_endpoint_succession_v170 as succession
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import digest
from verify_scm_ci_incident import EvidenceRejected


class EndpointSuccessionTests(unittest.TestCase):
    def setUp(self):
        self.keys = tuple(Ed25519PrivateKey.generate() for _ in range(2))
        self.roster = {public_id(k.public_key()): k.public_key() for k in self.keys}
        self.registry_id = "1"*64
        self.first = dict(host="issuer.test", port=443, cert_pin="2"*64, spki_pin="3"*64)
        self.second = dict(host="observer.test", port=443, cert_pin="4"*64, spki_pin="5"*64)
        self.genesis = digest(succession.genesis_bytes(
            self.registry_id, self.first, self.second, self.roster))
        self.new = dict(self.first, cert_pin="6"*64, spki_pin="7"*64)
        self.event = self.sign()
        self.head = digest(self.event)

    def sign(self, **changes):
        args = dict(registry_id=self.registry_id, generation=1,
                    previous_digest=self.genesis, role="issuer", old=self.first,
                    new=self.new, nonce="8"*64, keys=self.keys)
        args.update(changes)
        return succession.sign_transition(**args)

    def config(self, **changes):
        args = dict(registry_id=self.registry_id, first=self.first, second=self.second,
                    governors=self.roster, genesis_pin=self.genesis, history=(self.event,),
                    independent_generation=1, independent_head=self.head)
        args.update(changes)
        return args

    def inspect(self, **changes):
        return succession.inspect(**self.config(**changes))

    def test_signed_rotation(self):
        result = self.inspect()
        self.assertEqual(result["issuer"], self.new)
        self.assertEqual(result["observer"], self.second)
        self.assertEqual(result["retired_spki_pins"], [self.first["spki_pin"]])
        self.assertEqual(result["authorization"], "DENY")

    def test_genesis_only(self):
        self.assertEqual(self.inspect(history=(), independent_generation=0,
                                      independent_head=self.genesis)["issuer"], self.first)

    def test_rollback_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.inspect(history=())

    def test_wrong_head_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.inspect(independent_head=self.genesis)

    def test_wrong_genesis_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.inspect(first=dict(self.first, cert_pin="9"*64))

    def test_forged_signature_denied(self):
        doc = json.loads(self.event)
        doc["signatures"][next(iter(doc["signatures"]))] = "AA=="
        raw = serialize(doc)
        with self.assertRaises(EvidenceRejected):
            self.inspect(history=(raw,), independent_head=digest(raw))

    def test_duplicate_governor_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.sign(keys=(self.keys[0],)*2)

    def test_same_spki_certificate_renewal(self):
        renewed = dict(self.new, spki_pin=self.first["spki_pin"])
        raw = self.sign(new=renewed)
        result = self.inspect(history=(raw,), independent_head=digest(raw))
        self.assertEqual(result["retired_spki_pins"], [])
        self.assertEqual(result["retired_cert_pins"], [self.first["cert_pin"]])

    def test_retired_spki_denied(self):
        raw = self.sign(generation=2, previous_digest=self.head, old=self.new,
                        new=dict(self.new, cert_pin="9"*64, spki_pin=self.first["spki_pin"]),
                        nonce="a"*64)
        with self.assertRaises(EvidenceRejected):
            self.inspect(history=(self.event, raw), independent_generation=2,
                         independent_head=digest(raw))

    def test_retired_certificate_denied(self):
        raw = self.sign(generation=2, previous_digest=self.head, old=self.new,
                        new=dict(self.new, cert_pin=self.first["cert_pin"]), nonce="a"*64)
        with self.assertRaises(EvidenceRejected):
            self.inspect(history=(self.event, raw), independent_generation=2,
                         independent_head=digest(raw))

    def test_cross_role_key_reuse_denied(self):
        raw = self.sign(new=dict(self.new, spki_pin=self.second["spki_pin"]))
        with self.assertRaises(EvidenceRejected):
            self.inspect(history=(raw,), independent_head=digest(raw))

    def test_endpoint_migration_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.sign(new=dict(self.new, host="other.test"))

    def test_wrong_predecessor_denied(self):
        raw = self.sign(previous_digest="9"*64)
        with self.assertRaises(EvidenceRejected):
            self.inspect(history=(raw,), independent_head=digest(raw))

    def test_repeated_nonce_denied(self):
        raw = self.sign(generation=2, previous_digest=self.head, old=self.new,
                        new=dict(self.new, cert_pin="9"*64))
        with self.assertRaises(EvidenceRejected):
            self.inspect(history=(self.event, raw), independent_generation=2,
                         independent_head=digest(raw))

    def test_verified_second_generation(self):
        new = dict(self.second, cert_pin="9"*64, spki_pin="a"*64)
        raw = self.sign(generation=2, previous_digest=self.head, role="observer",
                        old=self.second, new=new, nonce="b"*64)
        result = self.inspect(history=(self.event, raw), independent_generation=2,
                              independent_head=digest(raw))
        self.assertEqual(result["observer"], new)
        self.assertEqual(result["issuer"], self.new)

    def test_transport_uses_verified_endpoints(self):
        with patch.object(succession, "transport_readback", return_value={"authorization":"DENY"}) as call:
            succession.readback(registry=self.config(), request={"service_id":self.registry_id})
            self.assertEqual(call.call_args.kwargs["first"], self.new)
            self.assertEqual(call.call_args.kwargs["second"], self.second)

    def test_transport_override_denied(self):
        with patch.object(succession, "transport_readback") as call:
            with self.assertRaises(EvidenceRejected):
                succession.readback(registry=self.config(), request={"first":self.first})
            call.assert_not_called()

    def test_transport_wrong_service_denied(self):
        with patch.object(succession, "transport_readback") as call:
            with self.assertRaises(EvidenceRejected):
                succession.readback(registry=self.config(), request={"service_id":"9"*64})
            call.assert_not_called()
