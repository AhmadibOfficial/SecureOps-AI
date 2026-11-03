# SecureOps AI

**A security-first LLM application with bounded tool calling, scoped document retrieval (RAG), explicit personal memory, and an optional read-only MCP integration.**

> Status: **pre-production engineering build**. The API, browser UI, SQLite-backed retrieval, and automated security checks are implemented. Live OpenAI inference requires a valid API key and network connection. MCP integration uses the optional MCP Python SDK v2 dependency and is not required for the core application. This is **not** a production security certification.

![SecureOps AI](docs/preview.png)

## What it does

| Capability | Implementation | Security boundary |
|---|---|---|
| Question answering | OpenAI Python SDK **Responses API**; explicit function-calling loop | At most four agent turns and five attempted tool calls, no write-action tools |
| RAG | Plain-text ingest → normalized 900-char chunks → SQLite FTS5 BM25 retrieval → cited excerpts | `tenant_id` enforced on both chunks and documents before results return |
| Memory | SQLite preferences with 30-day expiry and explicit create/delete | Tenant **and** user scoped; never automatically inferred from documents |
| MCP | Official **MCP Python SDK v2**, local Streamable HTTP guidance server | Fixed name/argument allowlist, `127.0.0.1` only, no tenant information sent |
| API | **FastAPI**, **Pydantic**, API-key authorization | Role-based access; identity derived from the authenticated key |
| Browser | Accessible HTML/CSS/vanilla JS dashboard | No local-storage key, CSP, untrusted content inserted as `textContent` |
| Validation | **pytest** and GitHub Actions | Cross-tenant, auth, agent, input, memory, tool-denial tests |

### Architecture

```mermaid
flowchart TD
  U[Browser] -->|X-API-Key| A[FastAPI authentication and RBAC]
  A --> C{Agent mode?}
  C -->|No provider key| R[Retrieval-only]
  C -->|Provider configured| L[Bounded Responses API agent]
  R --> Q[Scoped retrieval]
  L -->|approved function calls| T[Tool dispatcher]
  T --> Q
  T --> M[User-scoped memory]
  T -->|optional, fixed tool| MCP[Loopback MCP server]
  Q --> D[(Tenant-filtered SQLite FTS5)]
  M --> D
  A --> AUD[(Metadata-only audit)]
```

## Quick start (Linux, macOS, or Kali)

Requires Python **3.11+**. SQLite must include FTS5 support (the default on most standard Python builds).

```bash
unzip secureops-ai.zip
cd secureops-ai
python3 -m venv .venv
source .venv/bin/activate
pip install -e '.[test,mcp]'
python scripts/bootstrap_dev.py
set -a
source .env
set +a
pytest -q
uvicorn secureops.api:app --reload --host 127.0.0.1 --port 8000
```

Open **http://127.0.0.1:8000**, enter the token printed by `bootstrap_dev.py`, and connect. Keep the token private. The token is bound to the `demo-org` tenant and `owner` account as an administrator. You can now add the contents of `examples/incident_response.txt` using the **Knowledge Base** tab and ask about your incident workflow.

No provider key? The UI works in **retrieval-only mode** and shows searchable excerpts, not LLM-generated answers. This deliberately avoids pretending a model has been called.

### Enable real LLM tool-calling

Edit `.env` and set a real `OPENAI_API_KEY` for an account with API billing access. The default model is `gpt-4.1-mini` but can be changed via `OPENAI_MODEL` to a compatible Responses API model.

```bash
set -a; source .env; set +a
uvicorn secureops.api:app --reload --host 127.0.0.1 --port 8000
```

This activates the function-calling agent. The application sends the question and retrieved snippets to the model provider. **Do not ingest sensitive organizational data until privacy, authorization, provider retention, and compliance requirements have been reviewed.**

### Enable MCP (two local terminals)

Terminal 1:

```bash
source .venv/bin/activate
python -m secureops.mcp_server
```

Terminal 2, add `MCP_URL=http://127.0.0.1:8765/mcp` to `.env`, reload the environment, and start the API. MCP mode is available to the model only when an OpenAI key is also configured. The approved tool, `security_guidance`, accepts only one of: `prompt_injection`, `rag`, `mcp`, or `memory`. MCP guidance is generic, contains no tenant documents, and cannot issue write operations.

### API usage

```bash
export KEY='THE_TOKEN_PRINTED_BY_BOOTSTRAP'

curl -s http://127.0.0.1:8000/api/v1/me -H "X-API-Key: $KEY"

curl -s -X POST http://127.0.0.1:8000/api/v1/documents \
  -H "X-API-Key: $KEY" -H 'Content-Type: application/json' \
  -d '{"title":"Incident Playbook","text":"Critical security incidents require initial triage, escalation, artifact preservation, and a documented incident timeline."}'

curl -s -X POST http://127.0.0.1:8000/api/v1/chat \
  -H "X-API-Key: $KEY" -H 'Content-Type: application/json' \
  -d '{"question":"How should we triage security incidents?"}'

curl -s -X PUT http://127.0.0.1:8000/api/v1/memory/answer_style \
  -H "X-API-Key: $KEY" -H 'Content-Type: application/json' \
  -d '{"value":"I prefer short, actionable responses with sources."}'
```

The complete API reference appears at **http://127.0.0.1:8000/api/docs**. If a user is configured as `reader`, they can chat and manage their own memory but cannot ingest documents or read admin audit records.

### Configure multiple accounts or tenants

`APP_API_KEYS_JSON` is a JSON mapping from **high-entropy random API keys** to server-owned principals. An example structure:

```json
{
  "REPLACE_WITH_A_32_BYTE_RANDOM_SECRET": {
    "tenant_id": "acme",
    "user_id": "alice",
    "role": "admin"
  },
  "REPLACE_WITH_A_DIFFERENT_32_BYTE_RANDOM_SECRET": {
    "tenant_id": "acme",
    "user_id": "bob",
    "role": "reader"
  }
}
```

Do **not** use those placeholder strings as credentials. Generate real keys with `python -c 'import secrets; print(secrets.token_urlsafe(32))'` and load config through secret environment variables. `APP_API_KEYS_JSON` is mandatory to access authenticated routes; production mode rejects an empty key map. For a production-grade identity system, integrate OIDC/JWT, secrets rotation, and externally managed authorization.

## Threat model and limitations

See [SECURITY.md](SECURITY.md) and [architecture / scope](docs/architecture.md).

- Document text and model outputs are **untrusted**; source content cannot become a system instruction or authorize tools through application code. This does **not** mean all prompt injections are prevented.
- SQLite FTS5 is a **lexical** retriever, not a semantic embedding index. For future semantic RAG, add an embedding model and tenant-filtered vector database, plus retrieval quality evaluations.
- Memory is stored in **plaintext SQLite** with 30-day expiry enforcement at read time. Do not put secrets in it; add encryption and backup/retention controls before real-world sensitive use.
- API keys are supplied via an environment secret and compared using digests; this is a reference login mechanism, not full identity management.
- The in-process rate limiter is per app process; deploy Redis-based quotas before running multiple workers.
- Default file-based SQLite persistence requires an encrypted, backed-up persistent disk when deployed.
- The MCP service is bound to loopback only and not authenticated for exposure beyond the host. **Never open its port to the public internet** without production auth and network controls.
- No PDF ingestion, file uploads, live browser, email, shell, web search, automated writes, multi-region infrastructure, or compliance certification in this first milestone.
- LLM citation adherence is prompted; the app returns retrieved sources independently and does not prove that every generated statement is grounded.

## Tests

```bash
pytest -q
python -m compileall -q secureops
```

Tests are deterministic, run without network access or paid API keys, and use mocked model outputs. The optional MCP integration test runs only with the MCP SDK installed. Live model/MCP behavior should also be tested in an authorized staging environment.

## Interview-ready contribution description

> "I designed and built SecureOps AI, a security-focused LLM application using Python, FastAPI, OpenAI's Responses API, and the MCP Python SDK. I implemented a bounded function-calling loop with explicitly allowlisted read-only tools, tenant-scoped document ingestion and full-text RAG retrieval with citation metadata, user-isolated memory with expiration and deletion, and role-based API authorization. I also authored automated tests for cross-tenant access, denied tool execution, input validation, and agent-tool orchestration. I kept the application usable offline in a retrieval-only mode and documented its remaining production risks."

Be precise during interviews: **local deterministic tests validate the implementation; live OpenAI/MCP integration and deployed production security are separate verification steps.**

## References

- [OpenAI Responses function calling](https://developers.openai.com/api/docs/guides/function-calling)
- [MCP Python SDK](https://py.sdk.modelcontextprotocol.io/)
- [OWASP Top 10 for LLM Applications (2025)](https://genai.owasp.org/llm-top-10/)

## License

MIT. See [LICENSE](LICENSE).


## SEC-002 acceptance (monochrome interface)

The dashboard uses a strictly black-and-white palette. SEC-002 adds fail-closed model response handling, precise MCP tool allowlists, strict model-tool argument validation, and adversarial regression tests. See [SEC-002 gate documentation](docs/SEC-002.md). Live model and sidecar verification are opt-in only and must be run by the workspace owner with credentials **never shared** in chat or committed. Deployment remains **NO-GO** pending verified live integration, CI, and production review.

## AI-assisted engineering confidentiality

Changes from Codex, Claude Code, and other AI coding tools are governed by [the AI data security standard](docs/AI-DATA-SECURITY.md). Follow [AGENTS.md](AGENTS.md), use an isolated workspace with synthetic fixtures, install the pinned pre-commit hooks, and require a human review. The additional AI security CI workflow scans committed secrets, runs Bandit and pip-audit, and executes automated tests. These controls do not prove provider zero-data-retention or authorize production deployment.
