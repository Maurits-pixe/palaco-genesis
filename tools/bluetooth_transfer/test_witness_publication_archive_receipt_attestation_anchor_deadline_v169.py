"""Real loopback TLS endpoints plus supervised deadline regressions."""
import datetime
import ipaddress
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from unittest.mock import patch
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding, PublicFormat, PrivateFormat, NoEncryption,
)
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
import witness_publication_archive_receipt_attestation_anchor_deadline_v169 as deadline
import witness_publication_archive_receipt_attestation_anchor_transport_v168 as transport
import test_witness_publication_archive_receipt_attestation_anchor_transport_v168 as fixtures
from witness_handoff_lineage_v79 import ZERO, digest
from verify_scm_ci_incident import EvidenceRejected


class LoopbackTLSTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.now = datetime.datetime.now(datetime.timezone.utc)
        self.ca_key = Ed25519PrivateKey.generate()
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "PALACO CI CA")])
        self.ca = (self.builder(ca_name, ca_name, self.ca_key)
                   .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                   .add_extension(x509.KeyUsage(False, False, False, False, False,
                                                True, True, False, False), critical=True)
                   .sign(self.ca_key, None))
        ca_file = self.root / "ca.pem"
        ca_file.write_bytes(self.ca.public_bytes(Encoding.PEM))
        env = patch.dict(os.environ, {"SSL_CERT_FILE": str(ca_file)})
        env.start()
        self.addCleanup(env.stop)
        f = fixtures.SignedReadbackTests(methodName="test_exact_signed_readback")
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f
        self.first = self.server("localhost", lambda _: f.receipt)
        def observe(query):
            a = f.args
            return transport.sign_observation(
                a["service_id"], a["ledger_id"], query["challenge"][0],
                a["expected_head"], 1, digest(f.receipt), f.observer)
        self.second = self.server("127.0.0.1", observe)

    def builder(self, subject, issuer, key):
        return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(self.now - datetime.timedelta(days=1))
                .not_valid_after(self.now + datetime.timedelta(days=1)))

    def server(self, host, produce, *, delay=0, status=200):
        key = Ed25519PrivateKey.generate()
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
        san = (x509.IPAddress(ipaddress.ip_address(host)) if host == "127.0.0.1"
               else x509.DNSName(host))
        cert = (self.builder(subject, self.ca.subject, key)
                .add_extension(x509.SubjectAlternativeName([san]), critical=False)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                .sign(self.ca_key, None))
        prefix = str(x509.random_serial_number())
        certfile, keyfile = self.root / (prefix + ".crt"), self.root / (prefix + ".key")
        certfile.write_bytes(cert.public_bytes(Encoding.PEM))
        keyfile.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass
            def do_GET(self):
                time.sleep(delay)
                raw = produce(parse_qs(urlsplit(self.path).query))
                try:
                    self.send_response(status)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                except OSError:
                    pass
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(certfile, keyfile)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        def stop():
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)
        self.addCleanup(stop)
        return dict(host=host, port=server.server_port,
                    cert_pin=digest(cert.public_bytes(Encoding.DER)),
                    spki_pin=digest(key.public_key().public_bytes(
                        Encoding.DER, PublicFormat.SubjectPublicKeyInfo)))

    def fetch(self, **changes):
        a = self.f.args
        args = dict(first=self.first, second=self.second, service_id=a["service_id"],
                    ledger_id=a["ledger_id"], challenge=a["challenge"],
                    intent_pin=a["intent_pin"], timeout=8)
        args.update(changes)
        return deadline.fetch_pair(**args)

    def test_real_two_tls_servers_signed_readback(self):
        receipt, observation = self.fetch()
        result = transport.verify_readback(observation, receipt, **self.f.args)
        self.assertEqual(result["authorization"], "DENY")
        self.assertEqual(receipt, self.f.receipt)

    def test_real_wrong_certificate_pin(self):
        with self.assertRaises(EvidenceRejected):
            self.fetch(first=dict(self.first, cert_pin=ZERO))

    def test_real_wrong_spki_pin(self):
        with self.assertRaises(EvidenceRejected):
            self.fetch(second=dict(self.second, spki_pin=ZERO))

    def test_real_hostname_mismatch(self):
        with self.assertRaises(EvidenceRejected):
            self.fetch(first=dict(self.first, host="127.0.0.1"),
                       second=dict(self.second, host="localhost"))

    def test_real_untrusted_ca(self):
        with patch.dict(os.environ, {"SSL_CERT_FILE": str(self.root / "absent.pem")}):
            with self.assertRaises(EvidenceRejected):
                self.fetch()

    def test_real_redirect_rejected(self):
        endpoint = self.server("localhost", lambda _: b"{}", status=302)
        with self.assertRaises(EvidenceRejected):
            self.fetch(first=endpoint)

    def test_real_slow_second_endpoint_deadline(self):
        endpoint = self.server("127.0.0.1", lambda _: b"{}", delay=6)
        start = time.monotonic()
        with self.assertRaises(EvidenceRejected):
            self.fetch(second=endpoint, timeout=2)
        self.assertLess(time.monotonic() - start, 5)


class SupervisorTests(unittest.TestCase):
    def test_deadline_kills_and_does_not_retry(self):
        endpoint = dict(host="first.test", port=443, cert_pin="1"*64, spki_pin="2"*64)
        other = dict(host="second.test", port=443, cert_pin="3"*64, spki_pin="4"*64)
        with patch.object(deadline.subprocess, "run",
                          side_effect=subprocess.TimeoutExpired("worker", 1)) as run:
            with self.assertRaises(EvidenceRejected):
                deadline.fetch_pair(endpoint, other, "5"*64, "6"*64, "7"*64, "8"*64, 1)
            run.assert_called_once()

    def test_endpoint_key_reuse_denied_before_worker(self):
        endpoint = dict(host="first.test", port=443, cert_pin="1"*64, spki_pin="2"*64)
        with patch.object(deadline.subprocess, "run") as run:
            with self.assertRaises(EvidenceRejected):
                deadline.fetch_pair(endpoint, dict(endpoint, host="second.test"),
                                    "5"*64, "6"*64, "7"*64, "8"*64)
            run.assert_not_called()
