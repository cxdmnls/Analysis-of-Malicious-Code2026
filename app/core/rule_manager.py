from contextlib import closing
from dataclasses import dataclass
from hashlib import sha256
from importlib.metadata import version
import json
from pathlib import Path
import re
import sqlite3
from tempfile import NamedTemporaryFile

import yara
from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection
from sigma.rule import SigmaRule

from app.engines.yara_engine import EXTERNALS

PUBLIC_PATHS = {
    "yara": ("yara-rules/malware", "yara-rules/maldocs", "yara-rules/webshells"),
    "sigma": ("sigmahq/rules/windows/process_creation", "sigmahq/rules/windows/process_access",
              "sigmahq/rules/windows/process_tampering", "sigmahq/rules/windows/file",
              "sigmahq/rules/windows/registry/registry_set",
              "sigmahq/rules/windows/registry/registry_event", "sigmahq/rules/windows/network_connection",
              "sigmahq/rules/windows/dns_query"),
}
SUFFIXES = {"yara": {".yar", ".yara"}, "sigma": {".yml", ".yaml"}}


@dataclass(frozen=True)
class RuleSource:
    group: str
    name: str
    path: Path


class RuleManager:
    def __init__(self, root):
        self.root = root
        self.cache = root / "compiled"
        self.cache.mkdir(parents=True, exist_ok=True)

    def sources(self, group, kind):
        if group == "custom":
            roots = [self.root / group / kind]
        else:
            base = self.root / group / kind
            roots = [base / path for path in PUBLIC_PATHS[kind]]
        for root in roots:
            for path in sorted(root.rglob("*")):
                if path.is_file() and path.suffix.lower() in SUFFIXES[kind]:
                    yield RuleSource(group, path.relative_to(self.root).as_posix(), path)

    def compile_yara(self, raw):
        key = sha256(yara.YARA_VERSION.encode() + b"\0" + raw).hexdigest()
        target = self.cache / f"{key}.yarc"
        try:
            with target.open("rb") as stream:
                return yara.load(file=stream)
        except (FileNotFoundError, yara.Error):
            pass
        compiled = yara.compile(source=raw.decode("utf-8-sig"), externals=EXTERNALS, includes=False)
        temporary = None
        try:
            with NamedTemporaryFile(dir=self.cache, delete=False) as stream:
                temporary = Path(stream.name)
                compiled.save(file=stream)
            temporary.replace(target)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
        return compiled

    @staticmethod
    def convert_sigma(raw):
        collection = SigmaCollection.from_yaml(raw.decode("utf-8-sig"))
        if not collection.rules or not all(isinstance(rule, SigmaRule) for rule in collection.rules):
            raise ValueError("Only event-based Sigma rules are supported")
        converted = json.loads(sqliteBackend().convert(collection, "zircolite"))
        if not converted:
            raise ValueError("No SQLite event query generated")
        return converted

    def prepare(self, groups, kinds):
        packs = {"yara": [], "sigma": []}
        report = {}
        cache_version = ":".join(version(name) for name in ("pysigma", "pysigma-backend-sqlite"))
        with closing(sqlite3.connect(self.cache / "sigma.sqlite", timeout=30)) as cache, cache:
            cache.execute("CREATE TABLE IF NOT EXISTS queries (key TEXT PRIMARY KEY, payload TEXT)")
            for group in dict.fromkeys(groups):
                for kind in kinds:
                    summary = {"loaded": 0, "files": [], "errors": {}}
                    report[f"{group}.{kind}"] = summary
                    for source in self.sources(group, kind):
                        try:
                            raw = source.path.read_bytes()
                            digest = sha256(raw).hexdigest()
                            file_record = {"path": source.name, "sha256": digest}
                            if kind == "yara":
                                if source.path.name == "MALW_AZORULT.yar":
                                    # Upstream's optional cuckoo module is unavailable in yara-python.
                                    # Keep the signature's string and constant branch portable.
                                    raw = raw.replace(b'import "cuckoo"', b'')
                                    raw = re.sub(rb'(?m)^(\s*condition:\s*).+$',
                                                 rb'\1$mz at 0 and all of ($string*) and ($constant1 or $constant2)', raw)
                                if group == "public" and source.path.name != "000_common_rules.yar":
                                    if re.search(rb"\b(?:is__elf|is__Mirai_gen7)\b", raw):
                                        common = source.path.parent / "000_common_rules.yar"
                                        dependency = common.read_bytes()
                                        file_record["dependency_sha256"] = sha256(dependency).hexdigest()
                                        # The common pack is also scanned independently. Suppress
                                        # duplicate hits when it is included as a dependency.
                                        raw = re.sub(rb"(?m)^rule ", b"private rule ", dependency) + b"\n" + raw
                                compiled = self.compile_yara(raw)
                                packs[kind].append((source, compiled))
                            else:
                                key = f"{cache_version}:{digest}"
                                row = cache.execute("SELECT payload FROM queries WHERE key=?", (key,)).fetchone()
                                if row:
                                    compiled = json.loads(row[0])
                                else:
                                    try:
                                        compiled = {"rules": self.convert_sigma(raw)}
                                    except Exception as error:
                                        compiled = {"error": str(error)}
                                    cache.execute("INSERT OR REPLACE INTO queries VALUES (?, ?)", (key, json.dumps(compiled)))
                                if "error" in compiled:
                                    raise ValueError(compiled["error"])
                                packs[kind].extend((source, rule) for rule in compiled["rules"])
                            summary["loaded"] += 1
                            summary["files"].append(file_record)
                        except Exception as error:
                            summary["errors"][source.name] = str(error)
        return packs, report
