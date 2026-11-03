# SecureOps AI — Security policy

**Release posture:** Pre-production engineering; production deployment is blocked pending explicit security acceptance.

## Security model

The X-API-Key is mapped server-side to a tenant ID, user ID, and role. API clients and the LLM cannot override the mapping. Document ingestion requires the admin role. Queries apply the tenant ID to both the document and chunk rows. Memory storage and reads are restricted to the authenticated tenant and user.

The agent accepts only three explicitly defined read-only tools: search_knowledge, recall_memory, and optional mcp_security_guidance. No shell, filesystem writes, emails, web browsing, purchases, or privileged action tools are registered. Tool execution is bounded to 4 model rounds and 5 attempted calls.

The local MCP server returns generic guidance only. It does not accept document text or credentials. Do not bind the MCP server to a publicly reachable interface.

Browser output from the model and retrieved documents is assigned using textContent instead of unsafe HTML rendering. A Content Security Policy is sent by the API.

Audit events record action metadata, not the original user prompts.

## Residual risks and required hardening

- Prompt injection remains possible; system instructions and tool allowlists reduce agency but do not guarantee model correctness.
- The BM25/FTS5 pipeline is lexical retrieval, not embeddings or semantic search.
- SQLite memory and documents are stored in plaintext; never upload secrets or sensitive organizational information without encryption, privacy review, and backups.
- The in-memory rate limiter is process-local; use distributed quotas before multi-worker deployment.
- Static API keys are a reference authentication method; add OIDC, secret rotation, recovery, and complete authorization governance before production.
- Add dependency pinning, SBOM, audit scanning, signed builds, image scanning, backup restore tests, and CI branch protection.
- Test live OpenAI API calls, MCP sidecar behavior, failure/retry handling, and hostile retrieved documents separately from deterministic unit tests.
- Model-generated citations are not cryptographically validated.
- Never commit .env or generated keys. Use platform secret stores.
- Do not expose a local development server or MCP port to the internet.

For responsible disclosure, report exploitable findings through a private GitHub Security Advisory rather than public issues.

## AI-assisted development

All contributions made with Codex, Claude Code, or similar coding assistants must follow [AI Data Security and Confidentiality Standard](docs/AI-DATA-SECURITY.md). Neither Git ignore rules nor prompt instructions alone protect credentials from a process that can read the host filesystem. Isolated runtimes, provider contract review, human merge approval, and separately enforced branch rules are required.
