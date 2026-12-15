"""Authenticated HTTP interface. Request identity never comes from JSON payloads."""
import time
from collections import defaultdict, deque
from pathlib import Path
import re
from typing import Literal
from threading import Lock
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from .agent import Agent
from .auth import resolve_key
from .identity import OIDCVerifier, IdentityRejected
from .browser_oidc import (
    OIDCBrowserFlow, FederationRejected, FLOW_COOKIE, FLOW_COOKIE_PATH
)
from .limiting import RedisQuotaLimiter
from .config import Principal, Settings, load_settings
from .db import Database

SESSION_COOKIE = "__Host-secureops_session"


class DocumentIn(BaseModel):
    title: str = Field(min_length=1, max_length=150)
    text: str = Field(min_length=10, max_length=20000)


class QueryIn(BaseModel):
    question: str = Field(min_length=2, max_length=1500)


class MemoryIn(BaseModel):
    value: str = Field(min_length=1, max_length=300)


class MembershipIn(BaseModel):
    role: Literal["admin", "reader"]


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


def create_app(settings: Settings | None = None, agent: Agent | None = None,
               quota_limiter=None, oidc_code_exchanger=None) -> FastAPI:
    settings = settings or load_settings()
    db = Database(settings.db_path)
    agent = agent or Agent(db, settings)
    if settings.environment != "development":
        limiter = quota_limiter if quota_limiter is not None else RedisQuotaLimiter.from_url(settings.redis_url)
        if not isinstance(limiter, RedisQuotaLimiter):
            raise ValueError("Non-development environments require a shared quota backend")
    else:
        limiter = quota_limiter if quota_limiter is not None else RateLimiter()
    oidc_verifier = OIDCVerifier(settings) if settings.oidc_issuer else None
    browser_flow = (OIDCBrowserFlow(settings, oidc_verifier, exchanger=oidc_code_exchanger)
                    if settings.oidc_authorization_endpoint and oidc_verifier else None)
    if settings.environment != "development" and oidc_verifier is None:
        raise ValueError("Production requires verified OIDC authentication")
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

    def current_principal(
        request: Request,
        x_api_key: str | None = Header(default=None),
        authorization: str | None = Header(default=None),
    ) -> Principal:
        # Centralized unauthenticated throttle prevents invalid-token floods.
        if settings.environment != "development":
            limiter.check(("preauth", request.client.host if request.client else "unknown"))
        if authorization is not None:
            if x_api_key is not None or oidc_verifier is None:
                raise HTTPException(401, "Invalid authentication method")
            if not authorization.startswith("Bearer "):
                raise HTTPException(401, "Bearer token required")
            try:
                identity = oidc_verifier.verify(authorization[7:])
            except IdentityRejected:
                raise HTTPException(401, "Invalid bearer token") from None
            if db.oidc_token_revoked(identity.issuer, identity.token_id):
                raise HTTPException(401, "Bearer token revoked")
            principal = db.verified_membership(identity.subject)
            if principal is None:
                raise HTTPException(403, "Organization access denied")
        elif x_api_key is not None:
            if settings.environment != "development":
                raise HTTPException(401, "Legacy authentication disabled")
            principal = resolve_key(settings, x_api_key)
        else:
            if oidc_verifier is None:
                raise HTTPException(401, "Authentication required")
            cookie = request.cookies.get(SESSION_COOKIE)
            record = db.lookup_browser_session(cookie)
            if record is None or record["issuer"] != oidc_verifier.issuer:
                raise HTTPException(401, "Invalid or expired session")
            if db.oidc_token_revoked(record["issuer"], record["token_jti"]):
                raise HTTPException(401, "Session identity revoked")
            principal = db.verified_membership(record["subject"])
            if principal is None:
                raise HTTPException(403, "Organization access denied")
            if request.method.upper() not in ("GET", "HEAD", "OPTIONS"):
                csrf = request.headers.get("x-csrf-token")
                if not db.valid_browser_csrf(record["csrf_hash"], csrf):
                    raise HTTPException(403, "Session CSRF verification failed")
                origin = request.headers.get("origin")
                expected = str(request.base_url).rstrip("/")
                if origin is not None and origin != expected:
                    raise HTTPException(403, "Untrusted request origin")
        limiter.check((principal.tenant_id, principal.user_id))
        return principal

    def admin(principal: Principal = Depends(current_principal)) -> Principal:
        if principal.role != "admin":
            raise HTTPException(status_code=403, detail="Admin permission required")
        return principal

    @app.get("/api/v1/auth/oidc/start")
    def start_oidc_browser_login(request: Request):
        if browser_flow is None:
            raise HTTPException(503, "Federated browser sign-in not configured")
        try:
            browser_flow.check_request(request)
        except FederationRejected:
            raise HTTPException(400, "Untrusted browser origin") from None
        limiter.check(("oidc-start", request.client.host if request.client else "unknown"))
        login = browser_flow.begin(db)
        response = RedirectResponse(login.authorization_url, status_code=302)
        response.set_cookie(FLOW_COOKIE, login.state, max_age=300,
                            secure=True, httponly=True, samesite="lax",
                            path=FLOW_COOKIE_PATH)
        return response

    @app.get("/api/v1/auth/oidc/callback")
    async def finish_oidc_browser_login(request: Request, state: str, code: str):
        if browser_flow is None:
            raise HTTPException(503, "Federated browser sign-in not configured")
        try:
            browser_flow.check_request(request)
            limiter.check(("oidc-callback", request.client.host if request.client else "unknown"))
            principal, cookie, csrf = await browser_flow.complete(
                db, state, code, request.cookies.get(FLOW_COOKIE)
            )
        except FederationRejected:
            raise HTTPException(401, "Browser sign-in failed") from None
        response = JSONResponse({"authenticated": True, "csrf_token": csrf,
                                 "expires_in_seconds": 900})
        response.delete_cookie(FLOW_COOKIE, path=FLOW_COOKIE_PATH,
                               secure=True, httponly=True, samesite="lax")
        response.set_cookie(SESSION_COOKIE, cookie, max_age=900, secure=True,
                            httponly=True, samesite="strict", path="/")
        db.audit(principal.tenant_id, principal.user_id, "oidc.browser_signin", "ok")
        return response

    @app.post("/api/v1/auth/session")
    def start_browser_session(
        request: Request, authorization: str | None = Header(default=None),
        principal: Principal = Depends(current_principal),
    ):
        # Exchange a verified bearer for a fresh 15-minute server-side session.
        # Browser PKCE/OIDC redirect orchestration is a separate engineering gate.
        if oidc_verifier is None or not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(401, "Verified bearer required")
        try:
            identity = oidc_verifier.verify(authorization[7:])
        except IdentityRejected:
            raise HTTPException(401, "Invalid bearer token") from None
        if db.oidc_token_revoked(identity.issuer, identity.token_id):
            raise HTTPException(401, "Bearer token revoked")
        # Session subject is re-authorized on each subsequent request.
        cookie, csrf = db.issue_browser_session(
            identity.issuer, identity.token_id, identity.subject, identity.expires_at
        )
        response = JSONResponse({"created": True, "csrf_token": csrf, "expires_in_seconds": 900})
        response.set_cookie(
            key=SESSION_COOKIE, value=cookie, max_age=900,
            secure=True, httponly=True, samesite="strict", path="/",
        )
        db.audit(principal.tenant_id, principal.user_id, "session.create", "ok")
        return response

    @app.post("/api/v1/auth/logout")
    def logout_browser_session(
        request: Request, principal: Principal = Depends(current_principal),
    ):
        cookie = request.cookies.get(SESSION_COOKIE)
        if cookie is None:
            raise HTTPException(400, "Browser session required")
        if not db.revoke_browser_session(cookie):
            raise HTTPException(401, "Session expired")
        db.audit(principal.tenant_id, principal.user_id, "session.logout", "ok")
        response = JSONResponse({"logged_out": True})
        response.delete_cookie(
            SESSION_COOKIE, path="/", secure=True, httponly=True, samesite="strict"
        )
        return response

    @app.get("/api/v1/health")
    def health():
        return {"status": "ok", "llm_configured": bool(agent.client),
                "mcp_configured": bool(settings.mcp_url)}

    @app.get("/api/v1/me")
    def me(principal: Principal = Depends(current_principal)):
        return {"tenant_id": principal.tenant_id, "user_id": principal.user_id, "role": principal.role,
                "llm_configured": bool(agent.client), "mcp_configured": bool(settings.mcp_url)}

    @app.get("/api/v1/organization/members")
    def list_org_members(principal: Principal = Depends(admin)):
        return {"members": db.memberships(principal.tenant_id)}

    @app.put("/api/v1/organization/members/{subject}")
    def set_org_member(subject: str, payload: MembershipIn, principal: Principal = Depends(admin)):
        if not re.fullmatch(r"[A-Za-z0-9._:@|+-]{1,128}", subject):
            raise HTTPException(422, "Invalid identity subject")
        db.upsert_membership(principal.tenant_id, subject, payload.role)
        db.audit(principal.tenant_id, principal.user_id, "membership.upsert", "ok")
        return {"saved": True}

    @app.delete("/api/v1/organization/members/{subject}")
    def remove_org_member(subject: str, principal: Principal = Depends(admin)):
        if subject == principal.user_id:
            raise HTTPException(409, "Self-revocation requires independent administrator")
        removed = db.revoke_membership(principal.tenant_id, subject)
        db.audit(principal.tenant_id, principal.user_id, "membership.revoke", "ok" if removed else "not_found")
        return {"revoked": removed}

    @app.post("/api/v1/auth/revoke-current")
    def revoke_current(
        authorization: str | None = Header(default=None),
        principal: Principal = Depends(current_principal),
    ):
        if oidc_verifier is None or not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(400, "Only verified bearer tokens can be revoked here")
        try:
            identity = oidc_verifier.verify(authorization[7:])
        except IdentityRejected:
            raise HTTPException(401, "Invalid bearer token") from None
        db.revoke_oidc_token(identity.issuer, identity.token_id, identity.expires_at)
        db.audit(principal.tenant_id, principal.user_id, "auth.revoke", "ok")
        return {"revoked": True}

    @app.post("/api/v1/documents", status_code=201)
    def add_document(payload: DocumentIn, principal: Principal = Depends(admin)):
        doc_id, chunks = db.ingest(principal.tenant_id, payload.title, payload.text)
        db.audit(principal.tenant_id, principal.user_id, "document.ingest", "ok")
        return {"document_id": doc_id, "chunks": chunks}

    @app.get("/api/v1/documents")
    def list_documents(principal: Principal = Depends(current_principal)):
        return {"documents": db.documents(principal.tenant_id, principal.user_id, principal.role)}

    @app.put("/api/v1/documents/{document_id}/visibility/{visibility}")
    def change_document_visibility(
        document_id: str, visibility: Literal["tenant", "restricted"],
        principal: Principal = Depends(admin),
    ):
        if not db.set_document_visibility(principal.tenant_id, document_id, visibility):
            raise HTTPException(404, "Document not found")
        db.audit(principal.tenant_id, principal.user_id, "document.visibility", "ok")
        return {"visibility": visibility}

    @app.put("/api/v1/documents/{document_id}/grants/{subject}")
    def add_document_grant(
        document_id: str, subject: str, principal: Principal = Depends(admin),
    ):
        if not re.fullmatch(r"[A-Za-z0-9._:@|+-]{1,128}", subject):
            raise HTTPException(422, "Invalid identity subject")
        try:
            found = db.grant_document_read(principal.tenant_id, document_id, subject)
        except ValueError:
            raise HTTPException(409, "Active organization membership required") from None
        if not found:
            raise HTTPException(404, "Document not found")
        db.audit(principal.tenant_id, principal.user_id, "document.grant_read", "ok")
        return {"granted": True}

    @app.delete("/api/v1/documents/{document_id}/grants/{subject}")
    def remove_document_grant(
        document_id: str, subject: str, principal: Principal = Depends(admin),
    ):
        removed = db.revoke_document_read(principal.tenant_id, document_id, subject)
        db.audit(principal.tenant_id, principal.user_id, "document.revoke_read", "ok")
        return {"revoked": removed}

    @app.put("/api/v1/documents/{document_id}")
    def update_document(
        document_id: str, payload: DocumentIn,
        principal: Principal = Depends(current_principal),
    ):
        updated = db.update_document(
            principal.tenant_id, document_id, payload.title, payload.text,
            principal.user_id, principal.role,
        )
        if updated is None:
            raise HTTPException(404 if principal.role == "admin" else 403,
                                "Document unavailable")
        db.audit(principal.tenant_id, principal.user_id, "document.update", "ok")
        return {"updated": True, "chunks": updated}

    @app.put("/api/v1/documents/{document_id}/actions/{permission}/{subject}")
    def grant_document_action(
        document_id: str, permission: Literal["write", "delete"], subject: str,
        principal: Principal = Depends(admin),
    ):
        if not re.fullmatch(r"[A-Za-z0-9._:@|+-]{1,128}", subject):
            raise HTTPException(422, "Invalid identity subject")
        try:
            found = db.grant_document_action(principal.tenant_id, document_id, subject, permission)
        except ValueError:
            raise HTTPException(409, "Active organization membership required") from None
        if not found:
            raise HTTPException(404, "Document not found")
        db.audit(principal.tenant_id, principal.user_id, "document.action_grant", "ok")
        return {"granted": True}

    @app.delete("/api/v1/documents/{document_id}/actions/{permission}/{subject}")
    def revoke_document_action(
        document_id: str, permission: Literal["write", "delete"], subject: str,
        principal: Principal = Depends(admin),
    ):
        revoked = db.revoke_document_action(principal.tenant_id, document_id, subject, permission)
        db.audit(principal.tenant_id, principal.user_id, "document.action_revoke", "ok")
        return {"revoked": revoked}

    @app.delete("/api/v1/documents/{document_id}")
    def delete_document(document_id: str, principal: Principal = Depends(current_principal)):
        if not db.delete_document(
            principal.tenant_id, document_id, principal.user_id, principal.role
        ):
            raise HTTPException(404 if principal.role == "admin" else 403,
                                "Document unavailable")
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
