"""In-memory SQLite event matching adapted from Zircolite's logs-table flow."""

from collections import defaultdict
from contextlib import closing
import json
from pathlib import Path
import sqlite3
from time import monotonic
from xml.etree import ElementTree

from Evtx.Evtx import Evtx
import re2

from app.schemas import BehaviorHit

WINDOWS_CATEGORIES = {
    "process_creation": {"1", "4688"},
    "file_access": {"11", "4663"},
    "process_access": {"10"},
    "process_tampering": {"25"},
    "registry_set": {"13", "4657"},
    "registry_event": {"12", "14", "4656", "4657"},
    "network_connection": {"3"},
    "dns_query": {"22"},
}
WINDOWS_IDS = {
    "1": ("sysmon", "microsoft-windows-sysmon/operational"),
    "3": ("sysmon", "microsoft-windows-sysmon/operational"),
    "10": ("sysmon", "microsoft-windows-sysmon/operational"),
    "11": ("sysmon", "microsoft-windows-sysmon/operational"),
    "12": ("sysmon", "microsoft-windows-sysmon/operational"),
    "13": ("sysmon", "microsoft-windows-sysmon/operational"),
    "14": ("sysmon", "microsoft-windows-sysmon/operational"),
    "25": ("sysmon", "microsoft-windows-sysmon/operational"),
    "22": ("sysmon", "microsoft-windows-sysmon/operational"),
    "4688": ("security", "security"),
    "4657": ("security", "security"),
}


def xml_event(text):
    root = ElementTree.fromstring(text)
    for node in root.iter():
        node.tag = node.tag.rsplit("}", 1)[-1]
    system = root.find("System")
    record = {node.tag: node.text or dict(node.attrib) for node in system} if system is not None else {}
    details = {node.attrib.get("Name", f"Data{i}"): node.text for i, node in enumerate(root.findall("./EventData/Data"))}
    return {"System": record, "EventData": details, "xml": text}


def read_events(path, max_bytes):
    if path.stat().st_size > max_bytes:
        raise ValueError("Log exceeds MAX_INPUT_MB")
    if path.suffix.lower() == ".evtx":
        with Evtx(str(path)) as log:
            return [xml_event(record.xml()) for record in log.records()]
    with path.open(encoding="utf-8-sig") as stream:
        if path.suffix.lower() == ".jsonl":
            return [json.loads(line) for line in stream if line.strip()]
        raw = json.load(stream)
        if isinstance(raw, dict):
            return raw.get("events", [raw])
        return raw


def normalize(event):
    record = event.get("Event", event)
    if not isinstance(record, dict):
        return event
    fields = {}
    for key in ("System", "EventData", "event_data", "winlog"):
        if isinstance(record.get(key), dict):
            fields.update(record[key])
    if isinstance(fields.get("event_data"), dict):
        fields.update(fields["event_data"])
    fields.update(record)
    if "EventID" not in fields and "event_id" in fields:
        fields["EventID"] = fields["event_id"]
    if "Channel" not in fields and "channel" in fields:
        fields["Channel"] = fields["channel"]
    return {key.lower(): value for key, value in fields.items()}


def is_applicable(fields, logsource):
    explicit = fields.get("logsource")
    if isinstance(explicit, dict):
        return all(explicit.get(key) == value for key, value in logsource.items())
    event_id = str(fields.get("eventid", ""))
    service, channel = WINDOWS_IDS.get(event_id, ("", ""))
    if not service or str(fields.get("channel", "")).lower() != channel:
        return False
    return (logsource.get("product", "windows") == "windows"
            and logsource.get("service", service) == service
            and event_id in WINDOWS_CATEGORIES.get(logsource.get("category"), WINDOWS_IDS))


def identifier(field):
    return '"' + field.replace('"', '""') + '"'


def scalar(value):
    if isinstance(value, (list, dict)):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, int) and not -(2**63) <= value < 2**63:
        return str(value)
    return value


class SigmaBehaviorEngine:
    def __init__(self, rules):
        self.rules = rules

    def scan(self, source: Path | list, max_bytes: int):
        events = read_events(source, max_bytes) if isinstance(source, Path) else source
        if not isinstance(events, list) or any(not isinstance(event, dict) for event in events):
            raise ValueError("Logs must contain JSON event objects")
        if len(events) > 100_000:
            raise ValueError("At most 100000 events per log")
        normalized = [normalize(event) for event in events]
        partitions = defaultdict(list)
        for rule_source, rule in self.rules:
            partitions[tuple(sorted(rule["logsource"].items()))].append((rule_source, rule))
        hits, failures, applicable_groups = {}, {}, set()
        for logsource, rules in partitions.items():
            rows = [(index, fields) for index, fields in enumerate(normalized) if is_applicable(fields, dict(logsource))]
            if not rows:
                continue
            columns = sorted({field.lower() for _, rule in rules for field in rule["required_fields"]})
            index_column = "_scan_event_index"
            while index_column in columns:
                index_column += "_"
            with closing(sqlite3.connect(":memory:")) as db:
                db.create_function("regexp", 2, lambda pattern, value: bool(
                    value is not None and re2.search(pattern, str(value))), deterministic=True)
                definitions = [identifier(index_column) + " INTEGER PRIMARY KEY"]
                definitions.extend(identifier(field) + " COLLATE NOCASE" for field in columns)
                db.execute(f"CREATE TABLE logs ({', '.join(definitions)})")
                placeholders = ", ".join("?" for _ in definitions)
                db.executemany(f"INSERT INTO logs VALUES ({placeholders})",
                               ((index, *(scalar(fields.get(column)) for column in columns)) for index, fields in rows))
                db.execute("PRAGMA query_only = ON")
                for rule_source, rule in rules:
                    key = (rule_source.name, rule["id"] or rule["title"])
                    try:
                        deadline = monotonic() + 3
                        db.set_progress_handler(lambda: monotonic() > deadline, 10_000)
                        for (index,) in db.execute(f"SELECT {identifier(index_column)} FROM ({rule['rule'][0]})"):
                            hits[key + (index,)] = BehaviorHit(
                                rule=key[1], title=rule["title"], group=rule_source.group,
                                source=rule_source.name, tags=rule["tags"],
                                event_index=index, event=events[index],
                            ).model_dump()
                        applicable_groups.add(rule_source.group)
                    except sqlite3.Error as error:
                        failures[":".join(key)] = str(error)
        return {"events": len(events), "hits": list(hits.values()),
                "applicable_groups": sorted(applicable_groups), "query_errors": failures}
