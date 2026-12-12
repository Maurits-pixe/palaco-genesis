"""v17.3 SQLite migration and mixed registry regressions."""
import json
import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
import witness_publication_archive_receipt_attestation_mixed_registry_v173 as store
import witness_publication_archive_receipt_attestation_endpoint_registry_v171 as durable
import test_witness_publication_archive_receipt_attestation_governor_succession_v172 as fixtures
from witness_continuity_v63 import serialize
from witness_handoff_lineage_v79 import digest, ZERO
from verify_scm_ci_incident import EvidenceRejected


class MixedRegistryTests(unittest.TestCase):
    def setUp(self):
        f = fixtures.GovernorSuccessionTests(methodName="test_real_bridge_and_rotation")
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f
        self.args = dict(path=f.f.path, registry=f.f.config, base_checkpoint=f.f.after,
                         base_pin=f.base_pin, witnesses=f.f.witnesses)

    def freeze(self):
        return store.freeze(**self.args)

    def checkpoint(self, extension, generation, head):
        return store.sign_checkpoint(**self.args, extension=extension, generation=generation,
                                     head=head, keys=self.f.f.keys)

    def prepare(self):
        self.freeze()
        self.before = self.checkpoint((), 1, self.f.bridge)
        self.after = self.checkpoint((self.f.rotation,), 2, self.f.head)

    def append(self, **changes):
        args = dict(self.args, prior_checkpoint=self.before, prior_pin=digest(self.before),
                    next_checkpoint=self.after, next_pin=digest(self.after),
                    event=self.f.rotation, event_pin=self.f.head)
        args.update(changes)
        return store.append(**args)

    def inspect(self, checkpoint):
        return store.inspect(**self.args, checkpoint=checkpoint, pin=digest(checkpoint))

    def test_freeze_and_commit(self):
        self.prepare()
        result = self.append()
        self.assertEqual(self.inspect(self.after)["head"], self.f.head)
        self.assertEqual(result["authorization"], "DENY")

    def test_legacy_writer_denied_after_freeze(self):
        self.freeze()
        with self.assertRaises(EvidenceRejected):
            self.f.f.store()
        with self.assertRaises(EvidenceRejected):
            self.f.f.inspect(self.f.f.after)

    def test_valid_legacy_successor_denied_after_freeze(self):
        f = self.f.f.f
        raw = f.sign(generation=2, previous_digest=f.head, role="observer",
                     old=f.second, new=dict(f.second, cert_pin="9"*64, spki_pin="b"*64),
                     nonce="c"*64)
        head = digest(raw)
        next_cp = durable.sign_checkpoint(self.f.f.config, (f.event, raw), 2,
                                          head, self.f.f.keys)
        self.freeze()
        with self.assertRaises(EvidenceRejected):
            self.f.f.store(prior_checkpoint=self.f.f.after, prior_pin=self.f.base_pin,
                           next_checkpoint=next_cp, next_pin=digest(next_cp),
                           event=raw, event_pin=head)

    def test_freeze_failure_rolls_back_schema(self):
        with patch.object(store, "_frozen", side_effect=EvidenceRejected("injected")):
            with self.assertRaises(EvidenceRejected):
                self.freeze()
        self.assertEqual(self.f.f.inspect(self.f.f.after)["generation"], 1)

    def test_duplicate_freeze_denied(self):
        self.freeze()
        with self.assertRaises(EvidenceRejected):
            self.freeze()

    def test_stale_checkpoint_denied(self):
        self.prepare()
        self.append()
        with self.assertRaises(EvidenceRejected):
            self.inspect(self.before)

    def test_wrong_event_pin_denied(self):
        self.prepare()
        with self.assertRaises(EvidenceRejected):
            self.append(event_pin=ZERO)
        self.assertEqual(self.inspect(self.before)["generation"], 1)

    def test_forged_checkpoint_denied(self):
        self.prepare()
        doc = json.loads(self.after)
        doc["signatures"][next(iter(doc["signatures"]))] = "AA=="
        raw = serialize(doc)
        with self.assertRaises(EvidenceRejected):
            self.append(next_checkpoint=raw, next_pin=digest(raw))

    def test_post_insert_failure_rolls_back(self):
        self.prepare()
        real = store._replay
        def fail(con, config, approved, pin, witnesses, checkpoint):
            if checkpoint["generation"] == 2:
                raise EvidenceRejected("injected")
            return real(con, config, approved, pin, witnesses, checkpoint)
        with patch.object(store, "_replay", side_effect=fail):
            with self.assertRaises(EvidenceRejected):
                self.append()
        self.assertEqual(self.inspect(self.before)["generation"], 1)

    def test_competing_writers_only_one_commits(self):
        self.prepare()
        def write():
            try:
                self.append()
                return True
            except EvidenceRejected:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(lambda _: write(), range(2))), [False, True])
        self.assertEqual(self.inspect(self.after)["generation"], 2)

    def test_base_tamper_denied(self):
        self.prepare()
        with sqlite3.connect(self.args["path"]) as con:
            con.execute("DELETE FROM endpoint_events")
        with self.assertRaises(EvidenceRejected):
            self.inspect(self.before)

    def test_freeze_marker_tamper_denied(self):
        self.prepare()
        with sqlite3.connect(self.args["path"]) as con:
            con.execute("UPDATE mixed_freeze SET bridge_digest=?", (ZERO,))
        with self.assertRaises(EvidenceRejected):
            self.inspect(self.before)

    def test_mixed_index_tamper_denied(self):
        self.prepare()
        self.append()
        with sqlite3.connect(self.args["path"]) as con:
            con.execute("UPDATE mixed_events SET nonce=?", (ZERO,))
        with self.assertRaises(EvidenceRejected):
            self.inspect(self.after)

    def test_read_only(self):
        self.prepare()
        before = self.args["path"].read_bytes()
        self.inspect(self.before)
        self.assertEqual(self.args["path"].read_bytes(), before)

    def test_new_governors_sign_next_endpoint(self):
        self.prepare()
        self.append()
        raw = self.f.endpoint_event(self.f.new)
        head = digest(raw)
        cp = self.checkpoint((self.f.rotation, raw), 3, head)
        self.append(prior_checkpoint=self.after, prior_pin=digest(self.after),
                    next_checkpoint=cp, next_pin=digest(cp), event=raw, event_pin=head)
        self.assertEqual(self.inspect(cp)["observer"]["spki_pin"], "b"*64)

    def test_retired_governor_rejected_in_candidate(self):
        self.prepare()
        self.append()
        raw = self.f.sign(generation=3, previous_digest=self.f.head, old_keys=self.f.new,
                          new_keys=self.f.old, nonce="b"*64)
        with self.assertRaises(EvidenceRejected):
            self.checkpoint((self.f.rotation, raw), 3, digest(raw))
