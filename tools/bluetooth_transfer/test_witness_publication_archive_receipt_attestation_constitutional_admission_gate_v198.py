"""v19.8 genuine admission conflict and publication gate regressions."""
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import witness_publication_archive_receipt_attestation_constitutional_admission_gate_v198 as gate
import test_witness_publication_archive_receipt_attestation_constitutional_admission_publication_v197 as fixtures
from witness_continuity_v63 import public_id
from witness_handoff_lineage_v79 import ZERO
from verify_scm_ci_incident import EvidenceRejected


class GateTests(unittest.TestCase):
    def setUp(self):
        f = fixtures.AdmissionPublicationTests(methodName="test_real_admission_reservation_publication")
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f
        self.local = f.f.path
        # Restore the genuine signed ADMIT prefix, before its reservation.
        with sqlite3.connect(self.local) as con:
            con.execute("DELETE FROM admitted_headers")
            con.execute("DELETE FROM admission_events WHERE sequence=2")
        self.before = self.local.read_bytes()
        self.admitted = f.f.a
        self.receipt = f.publish(self.admitted)
        self.source = f.args(self.admitted,self.receipt)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)/"conflicts.sqlite"
        gate.initialize(self.path)
        self.keys = tuple(Ed25519PrivateKey.generate() for _ in range(2))
        self.roster = {public_id(k.public_key()):k.public_key() for k in self.keys}

    def reserve(self,**changes):
        a = dict(path=self.path,source=self.source,auditors=self.roster,
                 conflict_head=ZERO,conflict_count=0,keys=self.f.f.keys,
                 header=self.f.f.f.t["header"],header_pin=self.f.f.f.t["header_pin"],
                 args=self.f.f.f.args,recipient_key=self.f.f.f.key)
        a.update(changes)
        return gate.reserve(**a)

    def append(self,prior=None,**changes):
        a = dict(path=self.path,source=self.source,auditors=self.roster,keys=self.keys,
                 prior_head=ZERO if prior is None else prior["head"],
                 prior_count=0 if prior is None else prior["count"],nonce="a"*64)
        a.update(changes)
        return gate.append(**a)

    def verify(self,prior=None,**changes):
        a = dict(path=self.path,source=self.source,auditors=self.roster,
                 head=ZERO if prior is None else prior["head"],
                 count=0 if prior is None else prior["count"])
        a.update(changes)
        return gate.inspect(**a)

    def ahead(self):
        p = self.reserve()
        r = self.f.publish(p,self.receipt)
        self.local.write_bytes(self.before)
        self.source.update(receipt_head=r["receipt_head"],receipt_count=r["receipt_count"])
        return p,r

    def test_real_guarded_reservation(self):
        p = self.reserve()
        self.assertEqual(p["count"],2)
        self.assertEqual(p["authorization"],"DENY")
        self.assertEqual(self.f.verify(p,self.receipt)["status"],"LOCAL_ADMISSION_AWAITS_PUBLICATION")

    def test_unpublished_local_event_denied(self):
        p = self.reserve()
        with self.assertRaisesRegex(EvidenceRejected,"complete matching"):
            self.reserve(source=dict(self.source,head=p["head"],count=p["count"]))

    def test_publication_ahead_archived(self):
        self.ahead()
        with self.assertRaisesRegex(EvidenceRejected,"complete matching"):
            self.reserve()
        result = self.append()
        self.assertEqual(result["classification"],"QUARANTINE_ADMISSION_PUBLICATION_AHEAD")
        self.verify(result)

    def test_real_signed_fork_archived(self):
        self.ahead()
        p = self.f.f.event(self.admitted,"REVOKE")
        self.source.update(head=p["head"],count=p["count"])
        result = self.append()
        self.assertEqual(result["classification"],"QUARANTINE_CONFLICTING_ADMISSION_HISTORIES")
        self.verify(result)

    def test_recorded_conflict_blocks_after_restoration(self):
        p = self.reserve()
        original = self.local.read_bytes()
        r = self.f.publish(p,self.receipt)
        self.local.write_bytes(self.before)
        self.source.update(receipt_head=r["receipt_head"],receipt_count=r["receipt_count"])
        incident = self.append()
        self.local.write_bytes(original)
        self.source.update(head=p["head"],count=p["count"])
        with self.assertRaisesRegex(EvidenceRejected,"recorded admission conflict"):
            self.reserve(conflict_head=incident["head"],conflict_count=incident["count"])
        self.verify(incident)

    def test_matching_history_not_an_incident(self):
        with self.assertRaises(EvidenceRejected):
            self.append()

    def test_stale_incident_pin_denied(self):
        self.ahead()
        self.append()
        with self.assertRaises(EvidenceRejected):
            self.verify()

    def test_duplicate_incident_denied(self):
        self.ahead()
        a = self.append()
        with self.assertRaises(EvidenceRejected):
            self.append(a,nonce="b"*64)

    def test_tampered_chain_denied(self):
        self.ahead()
        a = self.append()
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE admission_conflicts SET published_chain=?", (b"x",))
        with self.assertRaises(EvidenceRejected):
            self.verify(a)

    def test_deleted_incident_denied(self):
        self.ahead()
        a = self.append()
        with sqlite3.connect(self.path) as con:
            con.execute("DELETE FROM admission_conflicts")
        with self.assertRaises(EvidenceRejected):
            self.verify(a)

    def test_revoked_recipient_denied_even_when_published(self):
        p = self.f.f.event(self.admitted,"REVOKE")
        r = self.f.publish(p,self.receipt)
        with self.assertRaises(EvidenceRejected):
            self.reserve(source=self.f.args(p,r))

    def test_role_overlap_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.reserve(auditors=self.f.roster)

    def test_alias_denied(self):
        with self.assertRaises(EvidenceRejected):
            self.reserve(path=self.local)

    def test_archive_atomic_rollback(self):
        self.ahead()
        real = gate._replay
        def fail(*args):
            if args[-1]==1:
                raise EvidenceRejected("injected post-insert failure")
            return real(*args)
        with patch.object(gate,"_replay",side_effect=fail):
            with self.assertRaises(EvidenceRejected):
                self.append()
        self.assertEqual(self.verify()["count"],0)

    def test_concurrent_reservations_one_wins(self):
        def run():
            try:
                self.reserve()
                return True
            except EvidenceRejected:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(lambda _:run(),range(2))),[False,True])

    def test_archive_inspection_read_only(self):
        self.ahead()
        a = self.append()
        before = self.path.read_bytes()
        self.verify(a)
        self.assertEqual(self.path.read_bytes(),before)
