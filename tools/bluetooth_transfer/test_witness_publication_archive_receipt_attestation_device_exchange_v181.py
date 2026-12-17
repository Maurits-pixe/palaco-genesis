"""v18.1 genuine offline key exchange and encrypted transfer regressions."""
import json
import tempfile
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
import witness_publication_archive_receipt_attestation_device_exchange_v181 as exchange
import test_witness_publication_archive_receipt_attestation_recovery_bundle_v179 as fixtures
from witness_handoff_lineage_v79 import digest
from witness_continuity_v63 import serialize
from verify_scm_ci_incident import EvidenceRejected


class DeviceExchangeTests(unittest.TestCase):
    def setUp(self):
        f = fixtures.PortableTests(methodName="test_real_offline_roundtrip")
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f
        self.raw = f.create()
        self.args = dict(f.args,bundle_pin=digest(self.raw))
        self.sender_key = Ed25519PrivateKey.generate()
        self.receiver_key = Ed25519PrivateKey.generate()
        self.sender = self.sender_key.public_key()
        self.receiver = self.receiver_key.public_key()
        self.offer,self.a = exchange.offer(self.args,self.sender_key,self.receiver)
        self.answer,self.b = exchange.answer(self.args,self.offer,self.sender,self.receiver_key)

    def finish_sender(self,**changes):
        args = dict(args=self.args,offer_raw=self.offer,answer_raw=self.answer,
                    ephemeral=self.a,sender_key=self.sender_key,receiver=self.receiver)
        args.update(changes)
        return exchange.finish_sender(**args)

    def finish_receiver(self,raw,**changes):
        args = dict(args=self.args,offer_raw=self.offer,answer_raw=self.answer,
                    finish_raw=raw,ephemeral=self.b,sender=self.sender,receiver_key=self.receiver_key)
        args.update(changes)
        return exchange.finish_receiver(**args)

    def test_equal_secret_and_distinct_roles(self):
        final,a = self.finish_sender()
        b = self.finish_receiver(final)
        self.assertEqual(a.secret,b.secret)
        self.assertEqual(a.transcript,b.transcript)
        self.assertNotEqual(a.role,b.role)
        self.assertNotIn(a.secret.hex(),repr(a))

    def test_wrong_trusted_sender(self):
        with self.assertRaises(EvidenceRejected):
            exchange.answer(self.args,self.offer,Ed25519PrivateKey.generate().public_key(),self.receiver_key)

    def test_wrong_trusted_receiver(self):
        with self.assertRaises(EvidenceRejected):
            self.finish_sender(receiver=Ed25519PrivateKey.generate().public_key())

    def test_same_device_denied(self):
        with self.assertRaises(EvidenceRejected):
            exchange.offer(self.args,self.sender_key,self.sender)

    def test_evidence_key_reuse_denied(self):
        with self.assertRaises(EvidenceRejected):
            exchange.offer(self.args,self.f.export_keys[0],self.receiver)

    def test_modified_offer_denied(self):
        doc = json.loads(self.offer)
        doc["ephemeral"] = "1"*64
        with self.assertRaises(EvidenceRejected):
            exchange.answer(self.args,serialize(doc),self.sender,self.receiver_key)

    def test_low_order_peer_denied(self):
        doc = json.loads(self.offer)
        doc.pop("signatures")
        doc["ephemeral"] = "0"*64
        raw = exchange.bundle._signed(doc,(self.sender_key,))
        with self.assertRaises(EvidenceRejected):
            exchange.answer(self.args,raw,self.sender,self.receiver_key)

    def test_wrong_context_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.finish_sender(args=dict(self.args,bundle_pin="1"*64))

    def test_sender_ephemeral_substitution_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.finish_sender(ephemeral=X25519PrivateKey.generate())

    def test_receiver_confirmation_denied_even_if_signed(self):
        doc = json.loads(self.answer)
        doc.pop("signatures")
        doc["confirmation"] = "0"*64
        raw = exchange.bundle._signed(doc,(self.receiver_key,))
        with self.assertRaises(EvidenceRejected):
            self.finish_sender(answer_raw=raw)

    def test_sender_confirmation_denied_even_if_signed(self):
        final,_ = self.finish_sender()
        doc = json.loads(final)
        doc.pop("signatures")
        doc["confirmation"] = "0"*64
        with self.assertRaises(EvidenceRejected):
            self.finish_receiver(exchange.bundle._signed(doc,(self.sender_key,)))

    def test_old_answer_denied_for_new_offer(self):
        offer,eph = exchange.offer(self.args,self.sender_key,self.receiver)
        with self.assertRaises(EvidenceRejected):
            self.finish_sender(offer_raw=offer,ephemeral=eph)

    def test_old_finish_denied_for_new_answer(self):
        final,_ = self.finish_sender()
        answer,eph = exchange.answer(self.args,self.offer,self.sender,self.receiver_key)
        with self.assertRaises(EvidenceRejected):
            self.finish_receiver(final,answer_raw=answer,ephemeral=eph)

    def context(self):
        final,a = self.finish_sender()
        b = self.finish_receiver(final)
        header,frames,binding = exchange.create_transfer(self.raw,self.args,self.f.export_keys,
                                                          a,self.sender_key,self.receiver,4096)
        return dict(session=b,args=self.args,sender=self.sender,receiver=self.receiver,
                    header=header,header_pin=digest(header),binding=binding),frames

    def test_full_real_encrypted_transfer(self):
        context,frames = self.context()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"receive.sqlite"
            exchange.initialize(path,context)
            for i in reversed(range(len(frames))):
                exchange.accept(path,context,i,frames[i])
            self.assertEqual(exchange.progress(path,context)["missing"],())
            result = exchange.finalize(path,context,self.f.receive_keys,"c"*64)
            self.assertEqual(exchange.inspect_receipt(path,context,result["receipt_digest"],"c"*64)
                             ["authorization"],"DENY")

    def test_header_binding_tamper_denied(self):
        context,_ = self.context()
        doc = json.loads(context["binding"])
        doc["transcript"] = "1"*64
        context["binding"] = serialize(doc)
        with self.assertRaises(EvidenceRejected):
            exchange._receiver(context)

    def test_other_session_binding_denied(self):
        context,_ = self.context()
        self.answer,self.b = exchange.answer(self.args,self.offer,self.sender,self.receiver_key)
        final,_ = self.finish_sender()
        context["session"] = self.finish_receiver(final)
        with self.assertRaises(EvidenceRejected):
            exchange._receiver(context)

    def test_sender_session_cannot_receive(self):
        context,_ = self.context()
        _,a = self.finish_sender()
        context["session"] = a
        with self.assertRaises(EvidenceRejected):
            exchange._receiver(context)
