# SecureOps AI

Security-focused LLM knowledge assistant with tenant-scoped retrieval (SQLite FTS5), bounded function-calling, explicit user memory, and an optional read-only MCP sidecar.

**Status:** MVP / reference application. This is not a production security certification. The application can work in retrieval-only mode without a model provider key.

## Kali Linux quick start

Requirements: Python 3.11+ with SQLite FTS5.

1. git clone https://github.com/AhmadibOfficial/SecureOps-AI.git
2. cd SecureOps-AI
3. python3 -m venv .venv
4. source .venv/bin/activate
5. python -m pip install -e '.[test,mcp]'
6. python scripts/bootstrap_dev.py
7. set -a; source .env; set +a
8. python -m pytest tests/ -q
9. python -m uvicorn secureops.api:app --reload --host 127.0.0.1 --port 8000

Open http://127.0.0.1:8000 and use your freshly generated development API key. Do not share or commit the key.

Set OPENAI_API_KEY in the private .env file to enable live model-driven tool calling. Without it, the app exposes source excerpts in retrieval-only mode. Do not upload confidential organizational documents until provider-retention and security requirements have been reviewed.

## Frameworks

- Python 3.11+, FastAPI, Pydantic, SQLite FTS5, pytest
- OpenAI Python SDK Responses API (opt-in)
- MCP Python SDK (optional local sidecar)
- HTML/CSS/JavaScript browser dashboard

## Trust boundaries

All tenant and user scopes are derived from authenticated API keys, not from model arguments. Documents and tool results are untrusted data. The agent's read-only tool names are fixed; write-action tools are not provided. Memory is explicitly saved by users and expires after 30 days. Model and MCP integrations need live acceptance tests before production.

See SECURITY.md for residual risks. MIT license.
