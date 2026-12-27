"""Run the authored offline edge-case tests with python3 -m unittest."""
import json
import unittest
from pathlib import Path
from rules import inspect_message

CASES = json.loads(Path(__file__).with_name("edge_cases.json").read_text(encoding="utf-8"))


class EdgeCaseTests(unittest.TestCase):
    def test_edge_cases(self):
        for case in CASES:
            with self.subTest(case=case["id"]):
                names = {name for name, _ in inspect_message(case["text"])}
                self.assertTrue(set(case["must"]) <= names, names)
                self.assertFalse(set(case["must_not"]) & names, names)
                self.assertEqual(bool(names), case["alert"], names)


if __name__ == "__main__":
    unittest.main()
