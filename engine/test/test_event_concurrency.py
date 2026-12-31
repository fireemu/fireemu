"""Concurrency metadata consumed by the native background dispatcher."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools" / "runner-python"))
try:
    from firebase_functions.private.manifest import ManifestEndpoint
except ModuleNotFoundError as error:
    if error.name != "firebase_functions":
        raise
    ManifestEndpoint = None
else:
    from fireemu_runner.manifest import Unserved, describe_endpoint


CASES = [
    (None, "+1.5e+1", None, 80), (None, ".5", None, 1), (None, None, None, 80), (None, "gcf_gen1", None, 1),
    (None, None, 256, 80), (1, None, 256, 1), (6, 1, 256, 6),
    (0, None, 256, 80), (1001, None, 256, 80), (1000, 1, 256, 1000),
    (None, 1, 256, 80), (None, 2, 256, 80), (None, "gcf_gen1", 2047, 1),
    (None, 0.5, 256, 1), (None, "gcf_gen1", 256, 1), (None, "gcf_gen1", 2048, 80),
]


@unittest.skipIf(ManifestEndpoint is None, "requires firebase-functions")
class EventConcurrency(unittest.TestCase):
    def describe(self, limit, cpu, memory=256):
        endpoint = ManifestEndpoint(entryPoint="work", platform="gcfv2", concurrency=limit,
                                    maxInstances=3, cpu=cpu, availableMemoryMb=memory, httpsTrigger={})
        return describe_endpoint("work", endpoint)

    def test_event_limits(self):
        for limit, cpu, memory, want in CASES:
            with self.subTest(limit=limit, cpu=cpu, memory=memory):
                entry = self.describe(limit, cpu, memory)
                self.assertEqual(entry["platformOptions"]["maxInstances"], 3)
                self.assertEqual(entry["eventConcurrency"], want)
                if cpu is not None:
                    self.assertEqual(entry["platformOptions"]["cpu"], str(cpu))
                self.assertEqual(entry.get("configuredConcurrency"), limit if limit in (1, 6, 1000) else None)

    def test_invalid_cpu(self):
        for cpu in (True, False, [], 10**400, "invalid", " 1", "1\n", "1_0", "１", "NaN", float("inf"), "-inf", -1, 0):
            for limit in (None, 1, 2):
                with self.subTest(cpu=cpu, limit=limit), self.assertRaises(Unserved):
                    self.describe(limit, cpu)

    def test_fractional_cpu(self):
        for cpu in (0.5, "gcf_gen1"):
            self.assertEqual(self.describe(1, cpu)["eventConcurrency"], 1)
            with self.subTest(cpu=cpu), self.assertRaises(Unserved):
                self.describe(2, cpu)


if __name__ == "__main__":
    unittest.main()
