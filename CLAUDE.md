# Claude Code — SecureOps AI

Follow AGENTS.md and docs/AI-DATA-SECURITY.md.

Use read-only planning first; request explicit approval for file modifications. Read only the minimal files needed for the current engineering task. Never access .env*, data/, client-data/, secrets/, SSH keys, private token stores, or unrelated repositories. Shared .claude/settings.json contains deny rules, but shell execution can undermine tool-level file rules: use an isolated workspace with no production data mounted.

Do not ask for real customer records, credentials, or production logs. Use synthetic data and sanitized traces. Stop before push, merge, dependency installation, or deployment: a qualified human must review.
