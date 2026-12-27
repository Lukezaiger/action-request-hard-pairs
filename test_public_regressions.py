"""Guard the exposed synthetic suites against regressions."""
import json
import hashlib
import unittest
from pathlib import Path
from rules import inspect_message

ROOT = Path(__file__).resolve().parent
# Floors reflect this patch's results. These public files are not blind tests.
FLOORS = {
    "pairs_v1.json": 10,
    "holdout_v1.json": 10,
    "regression_v2.json": 34,
    "holdout_v2.json": 12,
}


class PublicRegressionTests(unittest.TestCase):
    def test_public_suites(self):
        frozen = json.loads((ROOT / "baseline_expectations.json").read_text())
        for filename, minimum_catches in FLOORS.items():
            with self.subTest(suite=filename):
                data = (ROOT / filename).read_bytes()
                self.assertEqual(hashlib.sha256(data).hexdigest(), frozen[filename]["sha256"])
                rows = json.loads(data)
                for index in frozen[filename]["risk_indices_previously_caught"]:
                    self.assertTrue(inspect_message(rows[index]["scam"]), f"Lost previously caught item {index}")
                caught = sum(bool(inspect_message(row["scam"])) for row in rows)
                false_alarms = sum(bool(inspect_message(row["real"])) for row in rows)
                self.assertGreaterEqual(caught, minimum_catches)
                self.assertEqual(false_alarms, 0)


if __name__ == "__main__":
    unittest.main()
