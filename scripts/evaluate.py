"""Submit a labeled manifest and download the task's evaluation reports."""

import argparse
import json
from pathlib import Path
from time import monotonic, sleep

import httpx


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--url", default="http://127.0.0.1:8000")
    parser.add_argument("--output", type=Path, default=Path("data/reports"))
    parser.add_argument("--wait-seconds", type=int, default=900)
    args = parser.parse_args()
    payload = json.loads(args.manifest.read_text(encoding="utf-8-sig"))
    with httpx.Client(base_url=args.url) as client:
        response = client.post("/api/tasks/batch", json=payload)
        response.raise_for_status()
        task = response.json()["id"]
        deadline = monotonic() + args.wait_seconds
        while True:
            response = client.get(f"/api/tasks/{task}")
            response.raise_for_status()
            result = response.json()
            print(f"{task} {result['state']} {result['completed']}/{result['total']}", flush=True)
            if result["state"] == "completed":
                break
            if result["state"] in {"failed", "interrupted"}:
                raise SystemExit(result["error"] or result["state"])
            if monotonic() >= deadline:
                raise SystemExit(f"Wait expired. Task ID: {task}")
            sleep(1)
        args.output.mkdir(parents=True, exist_ok=True)
        for extension in ("json", "csv"):
            response = client.get(f"/api/tasks/{task}/report", params={"format": extension})
            response.raise_for_status()
            target = args.output / f"{task}.{extension}"
            target.write_bytes(response.content)
            print(target)
        print(json.dumps(result["metrics"], ensure_ascii=False))


if __name__ == "__main__":
    main()
