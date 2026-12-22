"""Fetch the same public rule snapshots for every team member."""

from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1] / "rules" / "public"
SOURCES = (
    ("yara/yara-rules", "https://github.com/Yara-Rules/rules.git", "0f93570194a80d2f2032869055808b0ddcdfb360",
     ("malware", "maldocs", "webshells")),
    ("sigma/sigmahq", "https://github.com/SigmaHQ/sigma.git", "f76bd016a2a63de3c87ac88324b4a875ae137435",
     ("rules/windows/process_creation", "rules/windows/process_access", "rules/windows/process_tampering",
      "rules/windows/file", "rules/windows/registry/registry_set",
      "rules/windows/registry/registry_event", "rules/windows/network_connection", "rules/windows/dns_query")),
)


def git(path, *args):
    return subprocess.run(["git", "-C", str(path), *args], check=True, text=True,
                          stdout=subprocess.PIPE, encoding="utf-8").stdout.strip()


def sync():
    for name, url, revision, paths in SOURCES:
        target = ROOT / name
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists() and not (target / ".git").is_dir():
            if any(target.rglob("*")):
                print(f"{name}: bundled snapshot already present ({revision})")
                continue
        if target.exists():
            if not (target / ".git").is_dir() or git(target, "remote", "get-url", "origin") != url:
                raise SystemExit(f"Unexpected public rules checkout: {target}")
            current = git(target, "rev-parse", "HEAD")
            if git(target, "status", "--porcelain", "--", *(paths if current == revision else ())):
                raise SystemExit(f"Public rule inputs have local edits: {target}")
            if current != revision:
                git(target, "fetch", "--depth", "1", "origin", revision)
                git(target, "checkout", "--detach", revision)
        else:
            with TemporaryDirectory(dir=target.parent) as directory:
                staged = Path(directory) / "rules"
                staged.mkdir()
                git(staged, "init", "--quiet")
                git(staged, "remote", "add", "origin", url)
                git(staged, "fetch", "--depth", "1", "origin", revision)
                git(staged, "sparse-checkout", "set", *paths)
                git(staged, "checkout", "--detach", revision)
                staged.rename(target)
        print(f"{name}: {revision}")


if __name__ == "__main__":
    sync()
