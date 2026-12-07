"""PALACO v4.5 governed archive policy and pinned-IP egress regression tests."""
import hashlib
import importlib.util
import socket
import unittest
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, ROOT / file)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


mod = load("archive_egress_v45", "tools/rfc3161_remote_archive_egress_assurance.py")
fixture = load("archive_remote_fixture_v44", "tests/test_rfc3161_remote_archive_retrieval.py")


def public(private):
    return private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


class IndependentArchiveEgressAssuranceTests(unittest.TestCase):
    def setUp(self):
        self.f = fixture.RemoteArchiveRetrievalTests(
            "test_two_independent_responses_valid_but_stay_hold")
        self.f.setUp()
        self.private = [Ed25519PrivateKey.generate() for _ in range(2)]
        self.governors = {"network-governor-a": public(self.private[0]),
                          "network-governor-b": public(self.private[1])}
        self.gov_orgs = {"network-governor-a": "network-council-a",
                         "network-governor-b": "network-council-b"}
        self.approved = {"remote-a": ["8.8.8.8"],
                         "remote-b": ["1.1.1.1"]}
        self.policy = self.make_policy()
        self.trust = self.make_trust(self.policy)
        self.remote_inputs = {
            "custody_inputs": self.f.f.args,
            "archive_endpoints": dict(self.f.endpoints),
            "trusted_archive_keys": dict(self.f.keys),
            "archive_organizations": dict(self.f.orgs),
            "revoked_archives": set(),
            "expected_spki_pins": dict(self.f.spki),
            "externally_authenticated_now_unix": self.f.now,
            "request_nonce_sha256": self.f.nonce
        }
        self.ip_calls = []

    def make_policy(self):
        return {"schema_version": "4.5.0",
                "archive_endpoints": dict(self.f.endpoints),
                "archive_signing_keys": dict(self.f.keys),
                "archive_organizations": dict(self.f.orgs),
                "archive_tls_spki_sha256": dict(self.f.spki),
                "archive_ip_allowlists": {
                    aid: list(addrs) for aid, addrs in self.approved.items()},
                "revoked_archives": []}

    def make_trust(self, policy):
        raw = mod.registry._canonical(policy)
        signatures = [
            {"governor_id": aid, "signature_hex": private.sign(mod.DOMAIN + raw).hex()}
            for aid, private in zip(
                ("network-governor-a", "network-governor-b"), self.private)]
        return {"raw_trust_policy": raw,
                "expected_trust_policy_sha256":
                    hashlib.sha256(mod.DOMAIN + raw).hexdigest(),
                "governance_signatures": signatures,
                "governance_keys": dict(self.governors),
                "governance_organizations": dict(self.gov_orgs),
                "revoked_governors": set()}

    def resolver(self, host, port, **kwargs):
        self.ip_calls.append((host, port))
        ip = "8.8.8.8" if host == "archive-a.example.org" else "1.1.1.1"
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP,
                 "", (ip, port))]

    def transport(self, endpoint, spki, ip):
        self.assertIn(spki, self.f.spki.values())
        self.assertIn(ip, ("8.8.8.8", "1.1.1.1"))
        return self.f.responses[endpoint]

    def check(self, **kw):
        args = {"remote_inputs": self.remote_inputs,
                "trust_inputs": self.trust,
                "resolver": self.resolver,
                "test_transport": self.transport}
        args.update(kw)
        return mod.verify_governed_archive_egress_and_freshness(**args)

    def test_signed_governed_roster_and_two_pinned_archives_hold(self):
        result = self.check()
        self.assertTrue(result["remote_archive_egress_trust_valid"], result["reason"])
        self.assertEqual(result["archive_count"], 2)
        self.assertEqual(len(self.ip_calls), 2)
        self.assertFalse(result["historical_signing_time_proven"])
        self.assertFalse(result["rfc3161_validated"])
        self.assertFalse(result["authorization_granted"])
        self.assertEqual(result["release_gate"], "HOLD")

    def test_private_loopback_linklocal_multicast_and_reserved_ips_denied(self):
        for address in ("127.0.0.1", "10.0.0.2", "169.254.2.1",
                        "192.168.1.10", "::1", "fe80::1",
                        "fc00::1", "224.0.0.1", "0.0.0.0",
                        "2001:db8::1"):
            with self.assertRaises(ValueError):
                mod._public_address(address)

    def test_dns_rebinding_and_mixed_private_answers_denied(self):
        def rebinding(host, port, **kw):
            return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP,
                     "", ("8.8.8.8", port)),
                    (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP,
                     "", ("127.0.0.1", port))]
        self.assertIn("ValueError", self.check(resolver=rebinding)["reason"])
        def changed(host, port, **kw):
            return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP,
                     "", ("9.9.9.9", port))]
        self.assertIn("ValueError", self.check(resolver=changed)["reason"])

    def test_malformed_dns_and_noncanonical_addresses_denied(self):
        with self.assertRaises(ValueError):
            mod._public_address("008.008.008.008")
        with self.assertRaises(ValueError):
            mod._resolve_pinned_address("archive-a.example.org", ["8.8.8.8"],
                                        resolver=lambda *a, **k: [])
        with self.assertRaises(ValueError):
            mod._resolve_pinned_address("archive-a.example.org", ["8.8.8.8"],
                                        resolver=lambda *a, **k: [
                                            (socket.AF_UNIX, socket.SOCK_STREAM, 0,
                                             "", ("8.8.8.8", 443))])

    def test_wrong_trust_policy_pin_and_forged_governance_denied(self):
        trust = dict(self.trust)
        trust["expected_trust_policy_sha256"] = "f" * 64
        self.assertIn("independent-trust-policy-", self.check(trust_inputs=trust)["reason"])
        trust = dict(self.trust)
        sigs = [dict(x) for x in trust["governance_signatures"]]
        sigs[0]["signature_hex"] = "0" * 128
        trust["governance_signatures"] = sigs
        self.assertIn("independent-trust-policy-", self.check(trust_inputs=trust)["reason"])

    def test_revoked_duplicate_or_colluding_governance_denied(self):
        trust = dict(self.trust)
        trust["revoked_governors"] = {"network-governor-a"}
        self.assertFalse(self.check(trust_inputs=trust)["remote_archive_egress_trust_valid"])
        trust = dict(self.trust)
        trust["governance_signatures"] = [dict(trust["governance_signatures"][0])] * 2
        self.assertFalse(self.check(trust_inputs=trust)["remote_archive_egress_trust_valid"])
        trust = dict(self.trust)
        trust["governance_organizations"] = {
            "network-governor-a": "same", "network-governor-b": "same"}
        self.assertFalse(self.check(trust_inputs=trust)["remote_archive_egress_trust_valid"])

    def test_endpoint_key_or_spki_policy_substitution_denied(self):
        for field in ("archive_endpoints", "trusted_archive_keys", "expected_spki_pins"):
            values = dict(self.remote_inputs)
            changed = dict(values[field])
            first = sorted(changed)[0]
            changed[first] = ("f" * 64 if field != "archive_endpoints"
                              else "https://different.example.org/v4.4/receipt.json")
            values[field] = changed
            self.assertEqual(self.check(remote_inputs=values)["reason"],
                             "unapproved-archive-network-trust-substitution")

    def test_private_ip_in_signed_policy_rejected_and_revocation_rollback(self):
        policy = self.make_policy()
        policy["archive_ip_allowlists"]["remote-a"] = ["127.0.0.1"]
        trust = self.make_trust(policy)
        self.assertIn("independent-trust-policy-", self.check(trust_inputs=trust)["reason"])
        policy = self.make_policy()
        policy["revoked_archives"] = ["remote-a"]
        trust = self.make_trust(policy)
        self.assertEqual(self.check(trust_inputs=trust)["reason"],
                         "unapproved-archive-revocation-substitution")

    def test_freshness_corruption_and_missing_remote_fail_closed(self):
        self.f.responses = self.f.make_responses(request_nonce_sha256="f" * 64)
        self.assertIn("archive-egress-or-freshness-", self.check()["reason"])
        self.f.responses = self.f.make_responses()
        self.f.responses.pop(self.f.endpoints["remote-b"])
        self.assertIn("archive-egress-or-freshness-", self.check()["reason"])


if __name__ == "__main__":
    unittest.main()
