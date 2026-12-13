"""Authenticated HTTP interface. Request identity never comes from JSON payloads."""
import time
from collections import defaultdict, deque
from pathlib import Path
from threading import Lock
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from .agent import Agent
from .auth import resolve_key
from .config import Principal, Settings, load_settings
from .db import Database


class DocumentIn(BaseModel):
    title: str = Field(min_length=1, max_length=150)
    text: str = Field(min_length=10, max_length=20000)


class QueryIn(BaseModel):
    question: str = Field(min_length=2, max_length=1500)


class MemoryIn(BaseModel):
    value: str = Field(min_length=1, max_length=300)


class RateLimiter:
    """Single-process best-effort limiter; replace with shared limiter for production."""
    def __init__(self, max_requests: int = 40, window: int = 60):
        self.max_requests = max_requests
        self.window = window
        self.records = defaultdict(deque)
        self.lock = Lock()

    def check(self, key: tuple):
        with self.lock:
            now = time.monotonic()
            q = self.records[key]
            while q and now - q[0] > self.window:
                q.popleft()
            if len(q) >= self.max_requests:
                raise HTTPException(429, "Rate limit reached; try again soon")
            q.append(now)


def create_app(settings: Settings | None = None, agent: Agent | None = None) -> FastAPI:
    settings = settings or load_settings()
    db = Database(settings.db_path)
    agent = agent or Agent(db, settings)
    limiter = RateLimiter()
    app = FastAPI(title="SecureOps AI", version="0.1.0", docs_url="/api/docs", redoc_url=None)
    app.state.db = db
    app.state.agent = agent

    @app.middleware("http")
    async def limit_body(request: Request, call_next):
        header = request.headers.get("content-length")
        if header:
            try:
                if int(header) > 50000:
                    return __import__("fastapi").responses.JSONResponse({"detail": "Payload too large"}, status_code=413)
            except ValueError:
                return __import__("fastapi").responses.JSONResponse({"detail": "Invalid Content-Length"}, status_code=400)
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
        return response

    def current_principal(x_api_key: str | None = Header(default=None)) -> Principal:
        principal = resolve_key(settings, x_api_key)
        limiter.check((principal.tenant_id, principal.user_id))
        return principal

    def admin(principal: Principal = Depends(current_principal)) -> Principal:
        if principal.role != "admin":
            raise HTTPException(status_code=403, detail="Admin permission required")
        return principal

    @app.get("/api/v1/health")
    def health():
        return {"status": "ok", "llm_configured": bool(agent.client),
                "mcp_configured": bool(settings.mcp_url)}

    @app.get("/api/v1/me")
    def me(principal: Principal = Depends(current_principal)):
        return {"tenant_id": principal.tenant_id, "user_id": principal.user_id, "role": principal.role,
                "llm_configured": bool(agent.client), "mcp_configured": bool(settings.mcp_url)}

    @app.post("/api/v1/documents", status_code=201)
    def add_document(payload: DocumentIn, principal: Principal = Depends(admin)):
        doc_id, chunks = db.ingest(principal.tenant_id, payload.title, payload.text)
        db.audit(principal.tenant_id, principal.user_id, "document.ingest", "ok")
        return {"document_id": doc_id, "chunks": chunks}

    @app.get("/api/v1/documents")
    def list_documents(principal: Principal = Depends(current_principal)):
        return {"documents": db.documents(principal.tenant_id)}

    @app.delete("/api/v1/documents/{document_id}")
    def delete_document(document_id: str, principal: Principal = Depends(admin)):
        # Do not disclose ownership of another tenant's documents.
        if not db.delete_document(principal.tenant_id, document_id):
            raise HTTPException(404, "Document not found")
        db.audit(principal.tenant_id, principal.user_id, "document.delete", "ok")
        return {"deleted": True}

    @app.post("/api/v1/chat")
    async def chat(payload: QueryIn, principal: Principal = Depends(current_principal)):
        try:
            result = await agent.answer(principal, payload.question)
            db.audit(principal.tenant_id, principal.user_id, "agent.answer", "ok")
            return result
        except Exception:
            db.audit(principal.tenant_id, principal.user_id, "agent.answer", "error")
            raise HTTPException(status_code=502, detail="Agent unavailable; consult server logs") from None

    @app.get("/api/v1/memory")
    def get_memory(principal: Principal = Depends(current_principal)):
        return {"entries": db.memories(principal.tenant_id, principal.user_id)}

    @app.put("/api/v1/memory/{key}")
    def put_memory(key: str, payload: MemoryIn, principal: Principal = Depends(current_principal)):
        if not (1 <= len(key) <= 40) or not all(c.isalnum() or c in "_-" for c in key):
            raise HTTPException(422, "Invalid memory key")
        try:
            db.remember(principal.tenant_id, principal.user_id, key, payload.value)
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from None
        db.audit(principal.tenant_id, principal.user_id, "memory.save", "ok")
        return {"saved": True, "expires_in_days": 30}

    @app.delete("/api/v1/memory/{key}")
    def del_memory(key: str, principal: Principal = Depends(current_principal)):
        deleted = db.forget(principal.tenant_id, principal.user_id, key)
        db.audit(principal.tenant_id, principal.user_id, "memory.delete", "ok")
        return {"deleted": deleted}

    @app.get("/api/v1/audit")
    def get_audit(principal: Principal = Depends(admin)):
        return {"events": db.audit_events(principal.tenant_id)}

    assets = Path(__file__).resolve().parent / "static"
    app.mount("/static", StaticFiles(directory=assets), name="static")

    @app.get("/", include_in_schema=False)
    def homepage():
        return FileResponse(assets / "index.html")

    return app


app = create_app()
