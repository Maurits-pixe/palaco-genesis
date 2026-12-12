"""Partition a unittest module into deterministic shards, no skipped tests."""
import sys
import unittest

def flatten(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from flatten(item)
        else:
            yield item

if __name__ == "__main__":
    index, total = map(int, sys.argv[1:3])
    if not 0 <= index < total:
        raise SystemExit("invalid shard")
    loader = unittest.TestLoader()
    tests = sorted(flatten(loader.loadTestsFromNames(sys.argv[3:])), key=lambda t: t.id())
    if loader.errors or not tests:
        raise SystemExit(str(loader.errors) or "empty test suite")
    selected = tests[index::total]
    if not selected:
        raise SystemExit("empty shard")
    print(f"Shard {index}/{total}: {len(selected)} of {len(tests)} tests", flush=True)
    result = unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(selected))
    raise SystemExit(not result.wasSuccessful())
