"""Fail CI if sensitive local files are tracked. Never print file contents."""
from __future__ import annotations
import subprocess
import sys
from pathlib import PurePosixPath

SENSITIVE_DIRS = {"secrets", ".secrets", "private", "client-data", "data", ".ssh", ".aws"}
SENSITIVE_SUFFIXES = {".pem", ".key", ".p12", ".pfx", ".sqlite", ".sqlite3"}
SENSITIVE_NAMES = {".env", ".envrc", "id_rsa", "id_ed25519", "credentials.json", "service-account.json"}
ALLOWED_ENV_FILES = {".env.example"}


def blocked_path(value: str) -> bool:
    path = PurePosixPath(value.replace("\\", "/"))
    parts = path.parts
    if not parts:
        return False
    name = path.name.lower()
    if value in ALLOWED_ENV_FILES:
        return False
    if any(part.lower() in SENSITIVE_DIRS for part in parts[:-1]):
        return True
    if name == ".env" or name.startswith(".env.") or name in SENSITIVE_NAMES:
        return True
    if path.suffix.lower() in SENSITIVE_SUFFIXES:
        return True
    if value in {".claude/settings.local.json", "CLAUDE.local.md", ".codex/auth.json", ".codex/history.jsonl"}:
        return True
    return False


def main() -> int:
    try:
        completed = subprocess.run(
            ["git", "ls-files", "-z"], capture_output=True, check=True
        )
    except (OSError, subprocess.CalledProcessError):
        print("FAIL: Cannot inspect tracked files. Run inside a Git repository.", file=sys.stderr)
        return 2
    paths = [p.decode("utf-8", "surrogateescape") for p in completed.stdout.split(b"\0") if p]
    sensitive = [p for p in paths if blocked_path(p)]
    if sensitive:
        for name in sensitive:
            print("FAIL: sensitive tracked path: " + name, file=sys.stderr)
        return 1
    print("PASS: no prohibited tracked secret/client-data paths")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
