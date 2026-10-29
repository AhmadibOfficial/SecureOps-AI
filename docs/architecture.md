# Architecture

Browser -> FastAPI X-API-Key authorization -> scoped principal (tenant/user/role).

Authenticated routes:
- POST /api/v1/documents: admin-only text ingestion into SQLite chunks plus FTS5 index.
- GET /api/v1/documents: list tenant-scoped document metadata.
- POST /api/v1/chat: retrieve tenant-filtered excerpts, then optionally invoke OpenAI Responses API with an allowlisted function-calling loop.
- GET/PUT/DELETE /api/v1/memory: explicit user-specific preferences with 30-day read-time expiry.
- GET /api/v1/audit: admin-only tenant audit metadata.

Read-only agent tools: search_knowledge, recall_memory, and optionally mcp_security_guidance.

MCP: local HTTP endpoint, bound to 127.0.0.1:8765, fixed generic security guidance topics. No tenant material is passed to MCP.

No OpenAI key: returns real BM25 retrieved source excerpts and clearly labels retrieval-only mode. No simulated LLM answers.

Production gaps: central identity, tenant quotas, encryption at rest, semantic embeddings, citation validation, RAG benchmarks, model/eval tests, MCP authentication when remote, signed SBOM, incident response, disaster recovery.
