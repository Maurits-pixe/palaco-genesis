"""v17.1 real SQLite, signed checkpoint and atomic registration regressions."""
import json
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import witness_publication_archive_receipt_attestation_endpoint_registry_v171 as registry
import test_witness_publication_archive_receipt_attestation_endpoint_succession_v170 as fixtures
from witness_continuity_v63 import public_id, serialize
from witness_handoff_lineage_v79 import digest, ZERO
from verify_scm_ci_incident import EvidenceRejected


class DurableRegistryTests(unittest.TestCase):
    def setUp(self):
        f = fixtures.EndpointSuccessionTests(methodName="test_signed_rotation")
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f = f
        self.config = {k:v for k,v in f.config().items()
                       if k not in ("history", "independent_generation", "independent_head")}
        self.keys = tuple(Ed25519PrivateKey.generate() for _ in range(2))
        self.witnesses = {public_id(k.public_key()): k.public_key() for k in self.keys}
        self.before = registry.sign_checkpoint(self.config, (), 0, f.genesis, self.keys)
        self.after = registry.sign_checkpoint(self.config, (f.event,), 1, f.head, self.keys)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "endpoint.sqlite"
        registry.initialize(self.path)

    def store(self, **changes):
        args = dict(path=self.path, registry=self.config, prior_checkpoint=self.before,
                    prior_pin=digest(self.before), next_checkpoint=self.after,
                    next_pin=digest(self.after), witnesses=self.witnesses,
                    event=self.f.event, event_pin=self.f.head)
        args.update(changes)
        return registry.append(**args)

    def inspect(self, checkpoint=None, pin=None):
        raw = self.before if checkpoint is None else checkpoint
        return registry.inspect(self.path, self.config, raw,
                                digest(raw) if pin is None else pin, self.witnesses)

    def test_commit_and_reopen(self):
        saved = self.store()
        result = self.inspect(self.after)
        self.assertEqual(result["head"], self.f.head)
        self.assertEqual(saved["checkpoint_digest"], digest(self.after))
        self.assertEqual(result["retired_spki_pins"], [self.f.first["spki_pin"]])
        self.assertEqual(result["authorization"], "DENY")

    def test_empty_genesis(self):
        self.assertEqual(self.inspect()["generation"], 0)

    def test_stale_checkpoint_denied(self):
        self.store()
        with self.assertRaises(EvidenceRejected):
            self.inspect()

    def test_wrong_checkpoint_pin(self):
        with self.assertRaises(EvidenceRejected):
            self.inspect(pin=ZERO)

    def test_wrong_event_pin(self):
        with self.assertRaises(EvidenceRejected):
            self.store(event_pin=ZERO)
        self.assertEqual(self.inspect()["generation"], 0)

    def test_forged_checkpoint(self):
        doc = json.loads(self.after)
        doc["signatures"][next(iter(doc["signatures"]))] = "AA=="
        raw = serialize(doc)
        with self.assertRaises(EvidenceRejected):
            self.store(next_checkpoint=raw, next_pin=digest(raw))

    def test_governor_witness_overlap(self):
        with self.assertRaises(EvidenceRejected):
            registry.sign_checkpoint(self.config, (), 0, self.f.genesis,
                                     (self.f.keys[0], self.keys[0]))

    def test_duplicate_witness(self):
        with self.assertRaises(EvidenceRejected):
            registry.sign_checkpoint(self.config, (), 0, self.f.genesis, (self.keys[0],)*2)

    def test_boolean_generation(self):
        with self.assertRaises(EvidenceRejected):
            registry.sign_checkpoint(self.config, (), False, self.f.genesis, self.keys)

    def test_duplicate_append_denied(self):
        self.store()
        with self.assertRaises(EvidenceRejected):
            self.store()

    def test_conflicting_writers_one_commit(self):
        def write():
            try:
                self.store()
                return True
            except EvidenceRejected:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(lambda _: write(), range(2))), [False, True])
        self.assertEqual(self.inspect(self.after)["generation"], 1)

    def test_post_insert_failure_rolls_back(self):
        real = registry._replay
        def fail_second(con, config, checkpoint):
            if checkpoint["generation"]:
                raise EvidenceRejected("injected post-insert failure")
            return real(con, config, checkpoint)
        with patch.object(registry, "_replay", side_effect=fail_second):
            with self.assertRaises(EvidenceRejected):
                self.store()
        self.assertEqual(self.inspect()["generation"], 0)

    def test_changed_index_denied(self):
        self.store()
        with sqlite3.connect(self.path) as con:
            con.execute("UPDATE endpoint_events SET nonce=?", (ZERO,))
        with self.assertRaises(EvidenceRejected):
            self.inspect(self.after)

    def test_deleted_history_denied(self):
        self.store()
        with sqlite3.connect(self.path) as con:
            con.execute("DELETE FROM endpoint_events")
        with self.assertRaises(EvidenceRejected):
            self.inspect(self.after)

    def test_trigger_denied(self):
        with sqlite3.connect(self.path) as con:
            con.execute("CREATE TRIGGER sqliteXunexpected AFTER INSERT ON endpoint_events "
                        "BEGIN DELETE FROM endpoint_events; END")
        with self.assertRaises(EvidenceRejected):
            self.store()

    def test_read_only(self):
        self.store()
        before = self.path.read_bytes()
        self.inspect(self.after)
        self.assertEqual(self.path.read_bytes(), before)

    def test_second_generation_retirement(self):
        self.store()
        f = self.f
        new = dict(f.second, cert_pin="9"*64, spki_pin="a"*64)
        event = f.sign(generation=2, previous_digest=f.head, role="observer",
                       old=f.second, new=new, nonce="b"*64)
        head = digest(event)
        checkpoint = registry.sign_checkpoint(self.config, (f.event, event), 2,
                                              head, self.keys)
        self.store(prior_checkpoint=self.after, prior_pin=digest(self.after),
                   next_checkpoint=checkpoint, next_pin=digest(checkpoint),
                   event=event, event_pin=head)
        result = self.inspect(checkpoint)
        self.assertEqual(result["observer"], new)
        self.assertEqual(len(result["retired_spki_pins"]), 2)

    def test_transport_gate_uses_durable_verified_config(self):
        self.store()
        with patch.object(registry, "transport_readback", return_value={"authorization":"DENY"}) as call:
            registry.readback(self.path, self.config, self.after, digest(self.after),
                              self.witnesses, {"service_id":self.f.registry_id})
            self.assertEqual(call.call_args.kwargs["first"], self.f.new)

    def test_transport_stale_checkpoint_denied(self):
        self.store()
        with patch.object(registry, "transport_readback") as call:
            with self.assertRaises(EvidenceRejected):
                registry.readback(self.path, self.config, self.before, digest(self.before),
                                  self.witnesses, {"service_id":self.f.registry_id})
            call.assert_not_called()
