"""Deterministic tests for AI-development confidentiality guardrails."""
import json
import subprocess
import sys
import tomllib
from pathlib import Path
from scripts.check_sensitive_paths import blocked_path

ROOT = Path(__file__).resolve().parents[1]


def test_sensitive_path_classifier():
    for value in (".env", ".env.production", "nested/.env", "secrets/client.txt",
                  "client-data/records.csv", "private/customer.csv", "id_rsa",
                  "keys/prod.pem", ".codex/auth.json", "data/project.sqlite"):
        assert blocked_path(value), value
    for value in (".env.example", "secureops/config.py", ".claude/settings.json",
                  "tests/test_security.py", "docs/AI-DATA-SECURITY.md"):
        assert not blocked_path(value), value


def test_ai_tool_configs_are_restrictive():
    claude = json.loads((ROOT / ".claude/settings.json").read_text())
    deny = claude["permissions"]["deny"]
    assert "Read(.env*)" in deny and "Read(**/.env*)" in deny
    assert claude["permissions"]["defaultMode"] == "default"
    codex = tomllib.loads((ROOT / ".codex/config.toml").read_text())
    assert codex["sandbox_mode"] == "read-only"
    assert codex["approval_policy"] == "on-request"
    assert codex["shell_environment_policy"]["inherit"] == "none"


def test_repository_rules_and_workflow_are_present():
    files = [".pre-commit-config.yaml", ".github/workflows/ai-security.yml",
             ".github/pull_request_template.md", ".github/dependabot.yml",
             "AGENTS.md", "CLAUDE.md", "docs/AI-DATA-SECURITY.md"]
    assert all((ROOT / file).is_file() for file in files)
    policy = (ROOT / ".github/workflows/ai-security.yml").read_text()
    assert "contents: read" in policy
    assert "persist-credentials: false" in policy
    assert "id-token: write" not in policy


def test_sensitive_paths_not_committed():
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts/check_sensitive_paths.py")],
        cwd=ROOT, capture_output=True, text=True
    )
    assert result.returncode == 0, result.stderr
