import copy
import unittest
from cryptography.exceptions import InvalidSignature
from pathlib import Path
import importlib.util
spec=importlib.util.spec_from_file_location("scale_v101",Path(__file__).resolve().parents[1]/"tools/constitutional_synthetic_scale_probe.py")
mod=importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class ScaleTests(unittest.TestCase):
    def setUp(self):
        self.events=list(mod.generate(17))

    def test_exact_partial_tree(self):
        out=mod.verify(self.events,17)
        self.assertEqual(out['tree_widths'],[2,1])
        self.assertEqual(out['verified_signatures'],34)
        self.assertFalse(out['full_synthetic_namespace'])
        self.assertFalse(out['authorization_granted'])

    def test_deterministic_root(self):
        self.assertEqual(mod.verify(self.events,17),mod.verify(mod.generate(17),17))

    def test_duplicate_address(self):
        self.events[16]=self.events[0]
        with self.assertRaises(ValueError):
            mod.verify(self.events,17)

    def test_wrong_shard(self):
        self.events[16]['claim']['shard']=1
        with self.assertRaises(ValueError):
            mod.verify(self.events,17)

    def test_invalid_signature(self):
        self.events[0]['signatures'][0]='00'*64
        with self.assertRaises(InvalidSignature):
            mod.verify(self.events,17)

    def test_repeated_signature(self):
        self.events[0]['signatures'][1]=self.events[0]['signatures'][0]
        with self.assertRaises(InvalidSignature):
            mod.verify(self.events,17)

    def test_missing_and_excess(self):
        for events in (self.events[:-1],self.events+[self.events[0]]):
            with self.assertRaises(ValueError):
                mod.verify(events,17)

    def test_denial_binding(self):
        self.events[0]['claim']['authorization_granted']=True
        with self.assertRaises(ValueError):
            mod.verify(self.events,17)


if __name__=='__main__':
    unittest.main()
