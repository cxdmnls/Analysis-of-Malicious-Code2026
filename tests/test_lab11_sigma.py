"""Compile Lab 11 rules and exercise the course Sigma engine with synthetic events."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from app.config import Settings
from app.core.rule_manager import RuleManager
from app.engines.sigma_engine import SigmaBehaviorEngine


FIXTURES = Path(__file__).with_name("fixtures") / "lab11_sigma"
CASES = {
    "lab11-01-positive": "81a865a3-5f46-4a8a-89e1-399309d710ba",
    "lab11-01-negative": None,
    "lab11-01-failed-write": None,
    "lab11-02-positive": "88691407-e358-4228-a86c-1e3693999010",
    "lab11-02-negative": None,
    "lab11-02-failed-write": None,
    "lab11-03-positive": "4c08de3e-960d-4d7c-874b-84e09d96468e",
    "lab11-03-negative": None,
    "lab11-03-different-parent": None,
}


class Lab11SigmaTest(unittest.TestCase):
    def test_lab11_fixtures(self):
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
                    result = engine.scan(path, max_bytes=64 * 1024)
                    self.assertEqual(result["events"], 1)
                    self.assertEqual(result["applicable_groups"], ["custom"])
                    self.assertEqual(result["query_errors"], {})
                    expected = [(expected_id, 0, original)] if expected_id else []
                    actual = [(hit["rule"], hit["event_index"], hit["event"]) for hit in result["hits"]]
                    self.assertEqual(actual, expected)
