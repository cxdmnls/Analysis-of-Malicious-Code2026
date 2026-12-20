"""Convert an English-header Procmon CSV into Windows Sigma JSONL."""

import argparse
import csv
import json
from pathlib import Path
import re
from tempfile import NamedTemporaryFile


REQUIRED_COLUMNS = {"Time of Day", "Process Name", "PID", "Operation", "Path", "Result", "Detail"}
COMMAND_LINE = re.compile(
    r"(?:^|,\s*)Command\s*line:\s*(.*?)(?=,\s*(?:Current directory|Environment|PID|Parent PID):|$)",
    re.IGNORECASE | re.DOTALL,
)


def events(stream, source_name):
    reader = csv.reader(stream, strict=True)
    columns = next(reader, [])
    missing = REQUIRED_COLUMNS.difference(columns)
    if missing:
        raise ValueError(f"Missing CSV columns: {', '.join(sorted(missing))}")
    if len(set(columns)) != len(columns):
        raise ValueError("Duplicate CSV column names")

    while True:
        first_line = reader.line_num + 1
        values = next(reader, None)
        if values is None:
            break
        if not values:
            continue
        if len(values) != len(columns):
            raise ValueError(f"Malformed CSV row starting at line {first_line}")
        row = dict(zip(columns, values))
        operation = row["Operation"]
        if operation not in {"RegSetValue", "Process Create"}:
            continue
        path = row["Path"]
        detail = row["Detail"]
        event = {
            "logsource": {
                "product": "windows",
                "category": "registry_set" if operation == "RegSetValue" else "process_creation",
            },
            "source": "procmon_csv",
            "SourceFile": source_name,
            "SourceLine": first_line,
            "TimeOfDay": row["Time of Day"],
            "ProcessName": row["Process Name"],
            "PID": row["PID"],
            "Operation": operation,
            "Path": path,
            "Result": row["Result"],
            "Detail": detail,
        }
        if operation == "RegSetValue" and path:
            event["TargetObject"] = path
            event["Details"] = detail
        if operation == "Process Create":
            if path:
                event["Image"] = path
            match = COMMAND_LINE.search(detail)
            if match:
                event["CommandLine"] = match.group(1)
        yield event


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv_path", type=Path)
    parser.add_argument("jsonl_path", type=Path)
    parser.add_argument("--encoding", default="utf-8-sig", help="input encoding, e.g. utf-16 or cp936")
    args = parser.parse_args()
    if args.csv_path.resolve() == args.jsonl_path.resolve():
        parser.error("Input and output paths must be different")
    converted = 0
    temporary = None
    try:
        with args.csv_path.open(encoding=args.encoding, newline="") as source:
            with NamedTemporaryFile(
                mode="w", encoding="utf-8", newline="\n", dir=args.jsonl_path.parent, delete=False
            ) as destination:
                temporary = Path(destination.name)
                for event in events(source, args.csv_path.name):
                    destination.write(json.dumps(event, ensure_ascii=False) + "\n")
                    converted += 1
        temporary.replace(args.jsonl_path)
    except (OSError, ValueError, LookupError, csv.Error) as error:
        parser.error(str(error))
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    print(f"Converted {converted} event(s)")


if __name__ == "__main__":
    main()
