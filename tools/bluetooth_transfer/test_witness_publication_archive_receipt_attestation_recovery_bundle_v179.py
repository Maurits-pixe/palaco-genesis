"""v17.9 genuine portable recovery evidence and receipt tests."""
import io
import unittest
import zipfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import witness_publication_archive_receipt_attestation_recovery_bundle_v179 as bundle
import test_witness_publication_archive_receipt_attestation_recovery_ledger_v178 as fixtures
from witness_continuity_v63 import public_id
from witness_handoff_lineage_v79 import digest, ZERO
from verify_scm_ci_incident import EvidenceRejected


class PortableTests(unittest.TestCase):
    def setUp(self):
        f = fixtures.RecoveryLedgerTests(methodName="test_real_registration")
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f
        result = f.append()
        a = f.original["archive"]
        self.trust = dict(source={k:a["source"][k] for k in bundle.SOURCE_FIELDS},
                          auditors=a["auditors"], custodians=a["custodians"])
        self.export_keys = tuple(Ed25519PrivateKey.generate() for _ in range(2))
        self.receive_keys = tuple(Ed25519PrivateKey.generate() for _ in range(2))
        self.args = dict(trust=self.trust, reviewers=f.f.roster, witnesses=f.roster,
                         exporters=self.roster(self.export_keys), recipients=self.roster(self.receive_keys),
                         head=result["head"], count=1, nonce="a"*64)

    @staticmethod
    def roster(keys):
        return {public_id(k.public_key()):k.public_key() for k in keys}

    def create(self, **changes):
        args = dict(self.args, path=self.f.path, originals=(self.f.original,), keys=self.export_keys)
        args.update(changes)
        return bundle.create(**args)

    def verify_args(self, raw, **changes):
        args = dict(self.args, raw=raw, bundle_pin=digest(raw))
        args.update(changes)
        return args

    def rewrite(self, raw, change):
        output = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(raw)) as old, zipfile.ZipFile(output, "w") as new:
            for info in old.infolist():
                name, data = change(info.filename, old.read(info))
                new.writestr(name, data)
        return output.getvalue()

    def test_real_offline_roundtrip(self):
        raw = self.create()
        verified = bundle.verify(**self.verify_args(raw))
        self.assertTrue(verified["quarantine"])
        self.assertEqual(verified["authorization"], "DENY")

    def test_independent_receipt(self):
        args = self.verify_args(self.create())
        receipt = bundle.receive(args, self.receive_keys, "b"*64)
        self.assertEqual(bundle.verify_receipt(receipt,digest(receipt),args,"b"*64)["authorization"],"DENY")

    def test_originals_no_longer_needed(self):
        raw = self.create()
        self.f.path.unlink()
        self.assertEqual(bundle.verify(**self.verify_args(raw))["count"],1)

    def test_wrong_bundle_pin(self):
        raw = self.create()
        with self.assertRaises(EvidenceRejected):
            bundle.verify(**self.verify_args(raw,bundle_pin=ZERO))

    def test_wrong_head(self):
        raw = self.create()
        with self.assertRaises(EvidenceRejected):
            bundle.verify(**self.verify_args(raw,head="9"*64))

    def test_tampered_snapshot(self):
        raw = self.rewrite(self.create(), lambda n,d:(n,d+b"x" if n=="1/local.sqlite" else d))
        with self.assertRaises(EvidenceRejected):
            bundle.verify(**self.verify_args(raw))

    def test_path_traversal(self):
        raw = self.rewrite(self.create(), lambda n,d:("../local.sqlite" if n=="1/local.sqlite" else n,d))
        with self.assertRaises(EvidenceRejected):
            bundle.verify(**self.verify_args(raw))

    def test_wrong_recipient(self):
        raw = self.create()
        keys = tuple(Ed25519PrivateKey.generate() for _ in range(2))
        with self.assertRaises(EvidenceRejected):
            bundle.verify(**self.verify_args(raw,recipients=self.roster(keys)))

    def test_role_overlap(self):
        with self.assertRaises(EvidenceRejected):
            self.create(recipients=self.args["exporters"])

    def test_receipt_nonce(self):
        args = self.verify_args(self.create())
        receipt = bundle.receive(args,self.receive_keys,"b"*64)
        with self.assertRaises(EvidenceRejected):
            bundle.verify_receipt(receipt,digest(receipt),args,"c"*64)

    def test_receipt_wrong_keys(self):
        with self.assertRaises(EvidenceRejected):
            bundle.receive(self.verify_args(self.create()),self.export_keys,"b"*64)

    def test_truncated_archive(self):
        raw = self.create()[:-20]
        with self.assertRaises(EvidenceRejected):
            bundle.verify(**self.verify_args(raw))
