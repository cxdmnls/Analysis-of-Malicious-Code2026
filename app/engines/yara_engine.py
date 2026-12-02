"""File-only YARA scan adapted from Loki's external-variable and match flow."""

from hashlib import md5, sha256
from pathlib import Path

import pefile
import yara

from app.schemas import StaticHit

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
        features = pe_features(data) if data.startswith(b"MZ") else None
        externals = dict(EXTERNALS, filename=Path(name).name, filepath=name,
                         extension=Path(name).suffix.lower(), owner="dummy",
                         filetype="EXE" if features is not None else "UNKNOWN", md5=digest)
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
        return {"sha256": sha256(data).hexdigest(), "md5": digest, "pe": features, "hits": hits}
