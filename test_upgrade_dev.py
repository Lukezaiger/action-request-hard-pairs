"""New authored development cases; not independent evidence of accuracy."""
import json
import unittest
from pathlib import Path
from rules import inspect_message

class UpgradeDevelopmentTests(unittest.TestCase):
    def test_development_cases(self):
        for case in json.loads(Path(__file__).with_name("upgrade_dev_cases.json").read_text()):
            with self.subTest(case=case["id"]):
                names = {name for name,_ in inspect_message(case["text"])}
                self.assertLessEqual(set(case["must"]), names)
                self.assertFalse(set(case["must_not"]) & names)
                self.assertEqual(bool(names), case["alert"])

if __name__ == "__main__":
    unittest.main()
