"""Guard the now-exposed legacy benchmark and prewritten new challenge."""
import hashlib
import json
from pathlib import Path
import unittest
from rules import inspect_message

ROOT = Path(__file__).resolve().parent

class LegacyHardeningTests(unittest.TestCase):
    def test_legacy_regression(self):
        path = ROOT / "holdout_v2.json"
        expected = json.loads((ROOT / "baseline_expectations.json").read_text())[path.name]["sha256"]
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), expected)
        rows = json.loads(path.read_text())
        self.assertEqual(len(rows), 50)
        self.assertEqual(sum(bool(inspect_message(r["scam"])) for r in rows), 50)
        self.assertEqual(sum(bool(inspect_message(r["real"])) for r in rows), 0)

    def test_new_challenge_floor(self):
        path = ROOT / "legacy_hardening_holdout.json"
        expected = json.loads((ROOT / "legacy_hardening_hash.json").read_text())[path.name]
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), expected)
        rows = json.loads(path.read_text())
        self.assertEqual(len(rows), 30)
        self.assertGreaterEqual(sum(bool(inspect_message(r["scam"])) for r in rows), 27)
        self.assertEqual(sum(bool(inspect_message(r["real"])) for r in rows), 0)

    def test_benign_context(self):
        for text in (
            "Approve the authentication notification only if you initiated the login.",
            "When signing in yourself, approve the authentication screen.",
            "Your own bank may send a security PIN to your mobile.",
            "Buy gift vouchers for friends at the official store.",
        ):
            self.assertFalse(inspect_message(text), text)
