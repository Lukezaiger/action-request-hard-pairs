"""Check prewritten Phase 1 fictional suites and their integrity."""
import hashlib
import json
from pathlib import Path
import unittest
from rules import inspect_message

ROOT = Path(__file__).resolve().parent

class Phase1Tests(unittest.TestCase):
    def test_frozen_phase1_examples(self):
        hashes = json.loads((ROOT / "phase1_fixture_hashes.json").read_text())
        self.assertEqual(set(hashes), {"phase1_dev.json", "phase1_holdout.json",
                                       "phase1_round2_dev.json", "phase1_round2_holdout.json"})
        for filename, expected in hashes.items():
            with self.subTest(suite=filename):
                data = (ROOT / filename).read_bytes()
                self.assertEqual(hashlib.sha256(data).hexdigest(), expected)
                rows = json.loads(data)
                self.assertEqual(len({row["id"] for row in rows}), len(rows))
                for row in rows:
                    self.assertTrue(inspect_message(row["scam"]), row["id"])
                    self.assertFalse(inspect_message(row["real"]), row["id"])
