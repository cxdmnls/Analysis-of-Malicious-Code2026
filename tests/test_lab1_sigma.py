"""Compile and exercise the four Lab1 Sigma rules with synthetic events."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from app.config import Settings
from app.core.rule_manager import RuleManager
from app.engines.sigma_engine import SigmaBehaviorEngine


FIXTURES = Path(__file__).with_name("fixtures") / "lab1_sigma"
CASES = {
    "lab01-01-positive": "7b64c8de-7f7a-4d2a-9c8c-4b6bb8d1a101",
    "lab01-01-negative": None,
    "lab01-02-positive": "7b64c8de-7f7a-4d2a-9c8c-4b6bb8d1a102",
    "lab01-02-negative": None,
    "lab01-03-positive": "2c8e0f94-17a8-4c7a-8e3e-5c3a0b8f2f51",
    "lab01-03-negative": None,
    "lab01-04-positive": "7b64c8de-7f7a-4d2a-9c8c-4b6bb8d1a104",
    "lab01-04-negative": None,
}


class Lab1SigmaTest(unittest.TestCase):
    def test_lab1_fixtures(self):
        with TemporaryDirectory() as directory:
            manager = RuleManager(Settings().rules)
            manager.cache = Path(directory)
            packs, compilation = manager.prepare(["custom"], ["sigma"])
            self.assertEqual(compilation["custom.sigma"]["errors"], {})
            engine = SigmaBehaviorEngine(packs["sigma"])
            for fixture, expected_id in CASES.items():
                with self.subTest(fixture=fixture):
                    path = FIXTURES / f"{fixture}.jsonl"
                    original = json.loads(path.read_text(encoding="utf-8"))
                    self.assertEqual(original["source"], "synthetic")
                    self.assertNotIn("SourceFile", original)
                    self.assertNotIn("SourceLine", original)
                    result = engine.scan(path, max_bytes=64 * 1024)
                    self.assertEqual(result["events"], 1)
                    self.assertEqual(result["applicable_groups"], ["custom"])
                    self.assertEqual(result["query_errors"], {})
                    expected = [(expected_id, 0, original)] if expected_id else []
                    actual = [(hit["rule"], hit["event_index"], hit["event"])
                              for hit in result["hits"]]
                    self.assertEqual(actual, expected)
