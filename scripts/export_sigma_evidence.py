"""Scan a local behavior log and export each custom Sigma hit as JSON evidence."""

import argparse
import json
from pathlib import Path
import sys
from tempfile import NamedTemporaryFile, TemporaryDirectory


# The script is invoked by path from the course repository root.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.config import Settings
from app.core.rule_manager import RuleManager
from app.engines.sigma_engine import SigmaBehaviorEngine


EVIDENCE_FIELDS = (
    "TimeOfDay", "ProcessName", "PID", "Operation", "Path", "TargetObject",
    "Image", "CommandLine", "Details", "Detail", "Result",
)


def summarize(hit):
    event = hit["event"]
    return {
        "rule_id": hit["rule"],
        "rule_title": hit["title"],
        "rule_file": hit["source"],
        "event_index": hit["event_index"],
        "event_source": event.get("source"),
        "source_file": event.get("SourceFile"),
        "source_line": event.get("SourceLine"),
        "source_reference": event.get("SourceReference"),
        "fields": {field: event[field] for field in EVIDENCE_FIELDS if field in event},
        "event": event,
    }


def scan(source):
    settings = Settings()
    with TemporaryDirectory() as directory:
        manager = RuleManager(settings.rules)
        manager.cache = Path(directory)
        packs, compilation = manager.prepare(["custom"], ["sigma"])
        load_errors = compilation["custom.sigma"]["errors"]
        result = SigmaBehaviorEngine(packs["sigma"]).scan(source, settings.max_bytes)

    errors = result["query_errors"]
    applicable = bool(result["applicable_groups"])
    if load_errors or errors or not applicable:
        status = "inconclusive"
    else:
        status = "hit" if result["hits"] else "no_hit"
    return {
        "input_file": source.name,
        "status": status,
        "events_scanned": result["events"],
        "applicable_groups": result["applicable_groups"],
        "rule_load_errors": load_errors,
        "query_errors": errors,
        "hits": [summarize(hit) for hit in result["hits"]],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    parser.add_argument("evidence", type=Path)
    args = parser.parse_args()
    if args.log.suffix.lower() not in {".evtx", ".json", ".jsonl"}:
        parser.error("The log must be EVTX, JSON, or JSONL")
    if args.log.resolve() == args.evidence.resolve():
        parser.error("Input and output paths must be different")
    temporary = None
    try:
        report = scan(args.log)
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="\n", dir=args.evidence.parent, delete=False
        ) as stream:
            temporary = Path(stream.name)
            json.dump(report, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
        temporary.replace(args.evidence)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    print(f"{report['status']}: {len(report['hits'])} hit(s), {report['events_scanned']} event(s)")
    return 2 if report["status"] == "inconclusive" else 0


if __name__ == "__main__":
    raise SystemExit(main())
