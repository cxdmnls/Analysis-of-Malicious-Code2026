from dataclasses import dataclass, field
from os import getenv
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[1]
load_dotenv(ROOT / ".env")


@dataclass(frozen=True)
class Settings:
    data: Path = field(default_factory=lambda: (ROOT / getenv("DATA_DIR", "data")).resolve())
    samples: Path = field(default_factory=lambda: (ROOT / getenv("SAMPLE_ROOT", "samples")).resolve())
    logs: Path = field(default_factory=lambda: (ROOT / getenv("LOG_ROOT", "logs")).resolve())
    rules: Path = ROOT / "rules"
    max_bytes: int = field(default_factory=lambda: int(getenv("MAX_INPUT_MB", "64")) * 1024**2)
    port: int = field(default_factory=lambda: int(getenv("APP_PORT", "8000")))
