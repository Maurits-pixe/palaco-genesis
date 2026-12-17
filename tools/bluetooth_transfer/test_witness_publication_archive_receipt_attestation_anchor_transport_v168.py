"""v16.8 signed readback and HTTPS transport boundary regressions."""
import base64
import datetime
import json
import ssl
import unittest
from email.message import Message
from unittest.mock import MagicMock, patch
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import NameOID
import witness_publication_archive_receipt_attestation_anchor_transport_v168 as transport
import witness_publication_archive_receipt_attestation_anchor_cas_v167 as cas
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import ZERO, digest
from verify_scm_ci_incident import EvidenceRejected


class SignedReadbackTests(unittest.TestCase):
    def setUp(self):
        self.issuer = Ed25519PrivateKey.generate()
        self.observer = Ed25519PrivateKey.generate()
        self.args = dict(service_id="1"*64, ledger_id="2"*64, challenge="3"*64,
                         expected_head="4"*64, expected_count=1, prior_head=ZERO,
                         prior_count=0, previous_receipt=ZERO, intent_pin="5"*64,
                         intent_nonce="6"*64, issuer=self.issuer.public_key(),
                         observer=self.observer.public_key(), forbidden_ids=set())
        a = self.args
        body = dict(version=cas.VERSION, service_id=a["service_id"],
                    ledger_id=a["ledger_id"], prior_head=ZERO, prior_count=0,
                    next_head=a["expected_head"], next_count=1,
                    intent_digest=a["intent_pin"], intent_nonce=a["intent_nonce"],
                    previous_receipt=ZERO, issuer_id=public_id(a["issuer"]),
                    decision="HOLD", authorization="DENY")
        self.receipt = serialize({**body, "signature": base64.b64encode(
            self.issuer.sign(serialize(body))).decode("ascii")})
        self.observation = transport.sign_observation(
            a["service_id"], a["ledger_id"], a["challenge"], a["expected_head"],
            1, digest(self.receipt), self.observer)

    def verify(self, **changes):
        args = dict(self.args, observation=self.observation, receipt=self.receipt)
        args.update(changes)
        return transport.verify_readback(**args)

    def test_exact_signed_readback(self):
        self.assertEqual(self.verify()["authorization"], "DENY")

    def test_stale_challenge(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(challenge="7"*64)

    def test_wrong_expected_head(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(expected_head="7"*64)

    def test_wrong_intent(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(intent_pin=ZERO)

    def test_wrong_previous_receipt(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(previous_receipt="7"*64)

    def test_wrong_ledger(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(ledger_id="7"*64)

    def test_observer_role_reuse(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(forbidden_ids={public_id(self.args["observer"])})

    def test_issuer_as_observer(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(observer=self.args["issuer"])

    def test_mutated_observation_signature(self):
        doc = json.loads(self.observation)
        doc["signature"] = "AA=="
        with self.assertRaises(EvidenceRejected):
            self.verify(observation=serialize(doc))

    def test_mutated_receipt(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(receipt=self.receipt + b" ")

    def test_boolean_count(self):
        with self.assertRaises(EvidenceRejected):
            self.verify(expected_count=True)


class HTTPSBoundaryTests(unittest.TestCase):
    def setUp(self):
        key = Ed25519PrivateKey.generate()
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.test")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(1)
                .not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=1)).sign(key, None))
        self.der = cert.public_bytes(Encoding.DER)
        self.cert_pin = digest(self.der)
        self.spki = digest(key.public_key().public_bytes(
            Encoding.DER, PublicFormat.SubjectPublicKeyInfo))
        self.con = MagicMock()
        self.con.sock.getpeercert.return_value = self.der
        self.response = self.con.getresponse.return_value
        self.response.status = 200
        self.response.headers = Message()
        self.response.headers["Content-Type"] = "application/json"
        self.response.headers["Content-Length"] = "2"
        self.response.read1.return_value = b"{}"
        mock = patch.object(transport.http.client, "HTTPSConnection", return_value=self.con)
        self.factory = mock.start()
        self.addCleanup(mock.stop)

    def get(self, **changes):
        args = dict(host="example.test", port=443, cert_pin=self.cert_pin,
                    spki_pin=self.spki, path="/v1/anchor/receipt")
        args.update(changes)
        return transport._get(**args)

    def test_verified_tls_configuration(self):
        self.assertEqual(self.get(), b"{}")
        context = self.factory.call_args.kwargs["context"]
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.con.request.assert_called_once()
        self.con.close.assert_called_once()

    def test_wrong_cert_pin_no_request(self):
        with self.assertRaises(EvidenceRejected):
            self.get(cert_pin=ZERO)
        self.con.request.assert_not_called()

    def test_wrong_spki_no_request(self):
        with self.assertRaises(EvidenceRejected):
            self.get(spki_pin=ZERO)
        self.con.request.assert_not_called()

    def test_redirect_denied(self):
        self.response.status = 302
        with self.assertRaises(EvidenceRejected):
            self.get()
        self.con.request.assert_called_once()

    def test_oversized_content_denied(self):
        self.response.headers.replace_header("Content-Length", "9999")
        with self.assertRaises(EvidenceRejected):
            self.get()
        self.response.read1.assert_not_called()

    def test_duplicate_length_denied(self):
        self.response.headers["Content-Length"] = "2"
        with self.assertRaises(EvidenceRejected):
            self.get()

    def test_chunked_encoding_denied(self):
        self.response.headers["Transfer-Encoding"] = "chunked"
        with self.assertRaises(EvidenceRejected):
            self.get()

    def test_truncated_body_denied(self):
        self.response.read1.return_value = b""
        with self.assertRaises(EvidenceRejected):
            self.get()

    def test_timeout_no_retry(self):
        self.con.request.side_effect = TimeoutError()
        with self.assertRaises(EvidenceRejected):
            self.get()
        self.con.request.assert_called_once()

    def test_wrong_content_type(self):
        self.response.headers.replace_header("Content-Type", "text/html")
        with self.assertRaises(EvidenceRejected):
            self.get()
