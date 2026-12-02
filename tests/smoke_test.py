"""Run with python -m unittest discover -s tests -p smoke_test.py."""

from dataclasses import replace
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic, sleep
import unittest

from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app

EVENT = {
    "Channel": "Microsoft-Windows-Sysmon/Operational",
    "EventID": 1,
    "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
    "CommandLine": "powershell -EncodedCommand TEST",
}
MARKER = b"test fixture: EICAR-STANDARD-ANTIVIRUS-TEST-FILE"


class SmokeTest(unittest.TestCase):
    def test_scan_and_evaluate(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            settings = replace(Settings(), data=root / "data", samples=root / "samples", logs=root / "logs")
            settings.samples.mkdir()
            settings.logs.mkdir()
            (settings.samples / "hit.txt").write_bytes(MARKER)
            (settings.samples / "clean.txt").write_text("Hello, course project", encoding="utf-8")
            (settings.logs / "process.jsonl").write_text(json.dumps(EVENT) + "\n", encoding="utf-8")
            with TestClient(create_app(settings)) as client:
                self.assertEqual(client.get("/").status_code, 200)
                response = client.post("/api/tasks/batch", json={"items": [
                    {"sample_id": "paired", "file": "hit.txt", "log": "process.jsonl", "label": "malicious"},
                    {"sample_id": "clean", "file": "clean.txt", "label": "benign"},
                    {"sample_id": "false-negative", "file": "clean.txt", "label": "malicious"},
                    {"sample_id": "false-positive", "file": "hit.txt", "label": "benign"},
                ]})
                result = self.finished(client, response)
                paired = result["results"][0]
                self.assertTrue(paired["detected"])
                self.assertEqual(paired["static"]["hits"][0]["strings"][0]["offset"], MARKER.index(b"EICAR"))
                self.assertEqual(paired["behavior"]["hits"][0]["event"], EVENT)
                self.assertIn("attack.t1059.001", paired["behavior"]["hits"][0]["tags"])
                metrics = result["metrics"]
                self.assertEqual([metrics[k] for k in ("tp", "tn", "fp", "fn")], [1, 1, 1, 1])
                self.assertEqual(metrics["accuracy"], .5)
                self.assertEqual(metrics["tpr"], .5)
                self.assertEqual(metrics["fpr"], .5)
                endpoint = f"/api/tasks/{result['id']}/report"
                self.assertEqual(client.get(endpoint).json()["metrics"], metrics)
                self.assertIn("fpr,0.5", client.get(endpoint, params={"format": "csv"}).text)

                result = self.finished(client, client.post("/api/tasks/upload",
                    files={"log": ("missing-source.json", b'[{"EventID":1}]')}, data={"label": "benign"}))
                self.assertIsNone(result["results"][0]["detected"])
                self.assertEqual(result["metrics"]["exclusions"], {"incomplete": 1})
                result = self.finished(client, client.post("/api/tasks/directory", json={"label": "benign"}))
                self.assertEqual(result["total"], 2)
                self.assertEqual(result["metrics"]["fp"], 1)
                self.assertEqual(client.post("/api/tasks/directory", json={"directory": "../"}).status_code, 422)

            with TestClient(create_app(settings)) as client:
                self.assertEqual(client.get(f"/api/tasks/{result['id']}").json()["metrics"]["tn"], 1)

    def finished(self, client, response):
        self.assertEqual(response.status_code, 202, response.text)
        task = response.json()["id"]
        deadline = monotonic() + 20
        while monotonic() < deadline:
            result = client.get(f"/api/tasks/{task}").json()
            if result["state"] not in {"queued", "running"}:
                self.assertEqual(result["state"], "completed", result["error"])
                return result
            sleep(.05)
        self.fail(f"Task did not complete: {task}")
