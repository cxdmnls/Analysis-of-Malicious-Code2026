"""File-only YARA scan adapted from Loki's external-variable and match flow."""

from hashlib import md5, sha256
from pathlib import Path

import pefile
import yara

from app.schemas import StaticHit
from app.engines.file_type import identify_file

EXTERNALS = dict.fromkeys(("filename", "filepath", "extension", "filetype", "md5", "owner"), "")
SUSPICIOUS_IMPORTS = {
    "createremotethread", "writeprocessmemory", "virtualallocex",
    "ntunmapviewofsection", "setthreadcontext", "virtualprotect",
}


def pe_features(data):
    try:
        pe = pefile.PE(data=data, fast_load=True)
    except pefile.PEFormatError:
        return None
    try:
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        imports = []
        for dll in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
            for entry in dll.imports:
                if entry.name and entry.name.decode("ascii", errors="replace").lower() in SUSPICIOUS_IMPORTS:
                    imports.append({"dll": dll.dll.decode("ascii", errors="replace"),
                                    "api": entry.name.decode("ascii", errors="replace")})
        return {
            "sections": [{"name": s.Name.rstrip(b"\0").decode("ascii", errors="replace"),
                          "entropy": round(s.get_entropy(), 4)} for s in pe.sections],
            "suspicious_imports": imports,
        }
    finally:
        pe.close()


class YaraStaticEngine:
    def __init__(self, rules):
        self.rules = rules

    def scan(self, path: Path, name: str, max_bytes: int):
        with path.open("rb") as stream:
            data = stream.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError("File exceeds MAX_INPUT_MB")
        digest = md5(data, usedforsecurity=False).hexdigest()
        file_type = identify_file(data, name)
        features = pe_features(data) if file_type.name == "PE executable" else None
        externals = dict(EXTERNALS, filename=Path(name).name, filepath=name,
                         extension=Path(name).suffix.lower(), owner="dummy",
                         filetype=file_type.name, md5=digest)
        hits = []
        for source, compiled in self.rules:
            for hit in compiled.match(data=data, externals=externals, timeout=5):
                strings = []
                for match in hit.strings:
                    for instance in match.instances[:32]:
                        start = max(0, instance.offset - 16)
                        end = min(len(data), instance.offset + min(instance.matched_length, 64) + 16)
                        strings.append({"identifier": match.identifier, "offset": instance.offset,
                                        "length": instance.matched_length, "context_offset": start,
                                        "context_hex": data[start:end].hex(" ")})
                hits.append(StaticHit(rule=hit.rule, group=source.group, source=source.name,
                                      tags=hit.tags, meta=hit.meta, strings=strings).model_dump())
        groups = {source.group for source, _ in self.rules}
        custom_hits = sum(hit["group"] == "custom" for hit in hits)
        public_hits = sum(hit["group"] == "public" for hit in hits)
        score = (55 if custom_hits else 0) + (45 if public_hits else 0)
        signals = []
        if custom_hits:
            signals.append({"name": f"自编 YARA 规则命中（{custom_hits} 条）", "points": 55})
        if public_hits:
            signals.append({"name": f"公开 YARA 规则命中（{public_hits} 条）", "points": 45})
        if features:
            entropies = [section["entropy"] for section in features["sections"]]
            high_entropy = sum(value >= 7.2 for value in entropies)
            if high_entropy >= 2:
                score = min(100, score + 15)
                signals.append({"name": "多个 PE 节区熵值偏高", "points": 15})
            if len(features["suspicious_imports"]) >= 2:
                score = min(100, score + 15)
                signals.append({"name": "多个进程注入相关导入", "points": 15})
        verdict = "malicious" if score >= 70 else "suspicious" if score >= 25 else "clean"
        return {"sha256": sha256(data).hexdigest(), "md5": digest, "file_type": file_type.as_dict(),
                "pe": features, "hits": hits, "score": score, "verdict": verdict,
                "score_signals": signals, "rule_groups_loaded": sorted(groups)}
