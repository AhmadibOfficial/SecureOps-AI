"""SQLite persistence with tenant isolation implemented in every query."""
import re
import hashlib
import hmac
import secrets
import sqlite3
import time
import uuid
from contextlib import contextmanager
from pathlib import Path


class Database:
    def __init__(self, path: str):
        self.path = path
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with self.connection() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS documents (
                    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL,
                    title TEXT NOT NULL, created_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS chunks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, doc_id TEXT NOT NULL REFERENCES documents(id),
                    tenant_id TEXT NOT NULL, content TEXT NOT NULL
                );
                CREATE VIRTUAL TABLE IF NOT EXISTS chunks_fts USING fts5(content);
                CREATE TABLE IF NOT EXISTS memories (
                    tenant_id TEXT NOT NULL, user_id TEXT NOT NULL, key TEXT NOT NULL,
                    value TEXT NOT NULL, expires_at INTEGER NOT NULL,
                    PRIMARY KEY (tenant_id, user_id, key)
                );
                CREATE TABLE IF NOT EXISTS audit (
                    id TEXT PRIMARY KEY, at INTEGER NOT NULL, tenant_id TEXT NOT NULL,
                    user_id TEXT NOT NULL, action TEXT NOT NULL, outcome TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS organization_memberships (
                    tenant_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    role TEXT NOT NULL CHECK (role IN ('admin', 'reader')),
                    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
                    updated_at INTEGER NOT NULL,
                    PRIMARY KEY (tenant_id, user_id)
                );
                CREATE INDEX IF NOT EXISTS idx_membership_subject ON organization_memberships(user_id, active);
                CREATE TABLE IF NOT EXISTS revoked_oidc_tokens (
                    digest TEXT PRIMARY KEY, expires_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS browser_sessions (
                    session_hash TEXT PRIMARY KEY,
                    csrf_hash TEXT NOT NULL,
                    issuer TEXT NOT NULL,
                    token_jti TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    expires_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_browser_sessions_exp
                    ON browser_sessions(expires_at);
                CREATE TABLE IF NOT EXISTS oidc_login_states (
                    state_digest TEXT PRIMARY KEY,
                    expires_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_oidc_login_states_exp
                    ON oidc_login_states(expires_at);
                CREATE TABLE IF NOT EXISTS document_visibility (
                    doc_id TEXT PRIMARY KEY REFERENCES documents(id) ON DELETE CASCADE,
                    tenant_id TEXT NOT NULL,
                    visibility TEXT NOT NULL CHECK (visibility IN ('tenant', 'restricted'))
                );
                CREATE TABLE IF NOT EXISTS document_read_grants (
                    doc_id TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
                    tenant_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    PRIMARY KEY (doc_id, user_id)
                );
                CREATE TABLE IF NOT EXISTS document_action_grants (
                    doc_id TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
                    tenant_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    permission TEXT NOT NULL CHECK(permission IN ('write','delete')),
                    PRIMARY KEY (doc_id, user_id, permission)
                );
                CREATE INDEX IF NOT EXISTS idx_document_action_grants ON
                    document_action_grants(tenant_id,user_id,doc_id,permission);
                CREATE INDEX IF NOT EXISTS idx_document_read_grants
                    ON document_read_grants(tenant_id,user_id,doc_id);
                CREATE INDEX IF NOT EXISTS idx_docs_tenant ON documents(tenant_id);
                CREATE INDEX IF NOT EXISTS idx_chunks_tenant ON chunks(tenant_id);
            """)

    @contextmanager
    def connection(self):
        con = sqlite3.connect(self.path, timeout=5)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA foreign_keys=ON")
        con.execute("PRAGMA busy_timeout=5000")
        try:
            yield con
            con.commit()
        except Exception:
            con.rollback()
            raise
        finally:
            con.close()

    @staticmethod
    def chunk_text(text: str, size: int = 900, overlap: int = 100) -> list[str]:
        text = " ".join(text.split())
        if not text:
            return []
        result = []
        start = 0
        while start < len(text):
            end = min(len(text), start + size)
            if end < len(text):
                space = text.rfind(" ", start + size // 2, end)
                if space > start:
                    end = space
            result.append(text[start:end].strip())
            if end == len(text):
                break
            start = max(start + 1, end - overlap)
        return result

    def ingest(self, tenant: str, title: str, body: str) -> tuple[str, int]:
        chunks = self.chunk_text(body)
        if not chunks:
            raise ValueError("No content")
        doc_id = str(uuid.uuid4())
        with self.connection() as con:
            con.execute("INSERT INTO documents VALUES (?,?,?,?)", (doc_id, tenant, title, int(time.time())))
            for content in chunks:
                cursor = con.execute(
                    "INSERT INTO chunks (doc_id,tenant_id,content) VALUES (?,?,?)",
                    (doc_id, tenant, content),
                )
                con.execute("INSERT INTO chunks_fts(rowid,content) VALUES (?,?)", (cursor.lastrowid, content))
        return doc_id, len(chunks)

    def search(self, tenant: str, query: str, limit: int = 4,
               user_id: str = "", role: str = "reader") -> list[dict]:
        """Tenant and document visibility checks occur inside the retrieval SQL."""
        terms = re.findall(r"[\w]{2,}", query.lower(), flags=re.UNICODE)[:12]
        if not terms:
            return []
        expression = " OR ".join('"' + t.replace('"', '') + '"' for t in terms)
        with self.connection() as con:
            rows = con.execute("""
                SELECT d.id AS document_id, d.title, c.content, c.id AS chunk_id
                FROM chunks_fts f
                JOIN chunks c ON c.id = f.rowid
                JOIN documents d ON d.id = c.doc_id
                LEFT JOIN document_visibility v ON v.doc_id = d.id AND v.tenant_id = d.tenant_id
                WHERE chunks_fts MATCH ? AND c.tenant_id = ? AND d.tenant_id = ?
                  AND (? = 'admin' OR COALESCE(v.visibility, 'tenant') = 'tenant'
                    OR EXISTS (SELECT 1 FROM document_read_grants g
                               WHERE g.doc_id = d.id AND g.tenant_id = d.tenant_id
                                 AND g.user_id = ?)
                    OR EXISTS (SELECT 1 FROM document_action_grants ag
                               JOIN organization_memberships m
                                 ON m.tenant_id=ag.tenant_id AND m.user_id=ag.user_id AND m.active=1
                               WHERE ag.doc_id=d.id AND ag.tenant_id=d.tenant_id
                                 AND ag.user_id=?))
                ORDER BY bm25(chunks_fts)
                LIMIT ?
            """, (expression, tenant, tenant, role, user_id, user_id,
                  min(5, max(1, limit)))).fetchall()
        return [dict(row) for row in rows]

    @staticmethod
    def _can_mutate_document(con, tenant: str, document_id: str, user: str,
                             role: str, permission: str) -> bool:
        if role == "admin":
            return True
        if role != "reader" or not user:
            return False
        return con.execute("""
            SELECT 1 FROM document_action_grants g
            JOIN organization_memberships m
              ON m.tenant_id=g.tenant_id AND m.user_id=g.user_id AND m.active=1
            WHERE g.doc_id=? AND g.tenant_id=? AND g.user_id=? AND g.permission=?
        """, (document_id, tenant, user, permission)).fetchone() is not None

    def delete_document(self, tenant: str, document_id: str,
                        user_id: str = "", role: str = "admin") -> bool:
        """Atomically authorize and remove tenant-owned document plus FTS rows."""
        with self.connection() as con:
            owned = con.execute(
                "SELECT 1 FROM documents WHERE id=? AND tenant_id=?",
                (document_id, tenant),
            ).fetchone()
            if owned is None or not self._can_mutate_document(
                con, tenant, document_id, user_id, role, "delete"
            ):
                return False
            chunk_ids = [row["id"] for row in con.execute(
                "SELECT id FROM chunks WHERE doc_id=? AND tenant_id=?",
                (document_id, tenant),
            ).fetchall()]
            con.executemany(
                "DELETE FROM chunks_fts WHERE rowid=?",
                ((chunk_id,) for chunk_id in chunk_ids),
            )
            con.execute(
                "DELETE FROM chunks WHERE doc_id=? AND tenant_id=?",
                (document_id, tenant),
            )
            removed = con.execute(
                "DELETE FROM documents WHERE id=? AND tenant_id=?",
                (document_id, tenant),
            )
            return removed.rowcount == 1

    def documents(self, tenant: str, user_id: str = "", role: str = "reader") -> list[dict]:
        with self.connection() as con:
            return [dict(row) for row in con.execute("""
                SELECT d.id,d.title,d.created_at FROM documents d
                LEFT JOIN document_visibility v ON v.doc_id=d.id AND v.tenant_id=d.tenant_id
                WHERE d.tenant_id=?
                  AND (?='admin' OR COALESCE(v.visibility,'tenant')='tenant'
                    OR EXISTS (SELECT 1 FROM document_read_grants g
                               WHERE g.doc_id=d.id AND g.tenant_id=d.tenant_id
                                 AND g.user_id=?)
                    OR EXISTS (SELECT 1 FROM document_action_grants ag
                               JOIN organization_memberships m
                                 ON m.tenant_id=ag.tenant_id AND m.user_id=ag.user_id AND m.active=1
                               WHERE ag.doc_id=d.id AND ag.tenant_id=d.tenant_id
                                 AND ag.user_id=?))
                ORDER BY d.created_at DESC LIMIT 50
            """, (tenant,role,user_id,user_id))]

    def remember(self, tenant: str, user: str, key: str, value: str) -> None:
        with self.connection() as con:
            existing = con.execute(
                "SELECT count(*) AS c FROM memories WHERE tenant_id=? AND user_id=? AND expires_at>?",
                (tenant, user, int(time.time())),
            ).fetchone()["c"]
            already = con.execute(
                "SELECT 1 FROM memories WHERE tenant_id=? AND user_id=? AND key=?",
                (tenant, user, key),
            ).fetchone()
            if existing >= 20 and not already:
                raise ValueError("Memory limit reached (20)")
            con.execute("""
                INSERT INTO memories VALUES (?,?,?,?,?)
                ON CONFLICT(tenant_id,user_id,key) DO UPDATE SET
                value=excluded.value, expires_at=excluded.expires_at
            """, (tenant, user, key, value, int(time.time()) + 30 * 86400))

    def memories(self, tenant: str, user: str, key: str | None = None) -> list[dict]:
        statement = "SELECT key,value,expires_at FROM memories WHERE tenant_id=? AND user_id=? AND expires_at>?"
        args = [tenant, user, int(time.time())]
        if key is not None:
            statement += " AND key=?"
            args.append(key)
        statement += " ORDER BY key LIMIT 20"
        with self.connection() as con:
            return [dict(row) for row in con.execute(statement, args)]

    def forget(self, tenant: str, user: str, key: str) -> bool:
        with self.connection() as con:
            cursor = con.execute("DELETE FROM memories WHERE tenant_id=? AND user_id=? AND key=?", (tenant, user, key))
            return cursor.rowcount > 0

    def audit(self, tenant: str, user: str, action: str, outcome: str) -> None:
        with self.connection() as con:
            con.execute("INSERT INTO audit VALUES (?,?,?,?,?,?)", (
                str(uuid.uuid4()), int(time.time()), tenant, user, action, outcome
            ))

    def audit_events(self, tenant: str, limit: int = 30) -> list[dict]:
        with self.connection() as con:
            return [dict(row) for row in con.execute(
                "SELECT at,user_id,action,outcome FROM audit WHERE tenant_id=? ORDER BY rowid DESC LIMIT ?",
                (tenant, min(100, limit)),
            )]


    def upsert_membership(self, tenant: str, user: str, role: str) -> None:
        """Only callers already authorized as organization admin may write here."""
        if role not in {"admin", "reader"}:
            raise ValueError("Invalid organization role")
        with self.connection() as con:
            con.execute("""
                INSERT INTO organization_memberships VALUES (?,?,?,?,?)
                ON CONFLICT(tenant_id,user_id) DO UPDATE SET
                  role=excluded.role, active=1, updated_at=excluded.updated_at
            """, (tenant, user, role, 1, int(time.time())))

    def revoke_membership(self, tenant: str, user: str) -> bool:
        with self.connection() as con:
            row = con.execute("""
                UPDATE organization_memberships SET active=0, updated_at=?
                WHERE tenant_id=? AND user_id=? AND active=1
            """, (int(time.time()), tenant, user))
            if row.rowcount:
                con.execute("""DELETE FROM document_read_grants
                               WHERE tenant_id=? AND user_id=?""", (tenant, user))
                con.execute("""DELETE FROM document_action_grants
                               WHERE tenant_id=? AND user_id=?""", (tenant, user))
            return row.rowcount == 1

    def memberships(self, tenant: str) -> list[dict]:
        with self.connection() as con:
            return [dict(r) for r in con.execute("""
                SELECT user_id,role,active,updated_at FROM organization_memberships
                WHERE tenant_id=? ORDER BY user_id LIMIT 100
            """, (tenant,))]

    def verified_membership(self, subject: str):
        """An identity with zero or multiple active organizations is denied.

        An explicit provider-independent org selection flow can be added later.
        The token cannot choose which tenant to enter.
        """
        from .config import Principal
        with self.connection() as con:
            matches = con.execute("""
                SELECT tenant_id,user_id,role FROM organization_memberships
                WHERE user_id=? AND active=1 LIMIT 2
            """, (subject,)).fetchall()
        if len(matches) != 1:
            return None
        r = matches[0]
        return Principal(r["tenant_id"], r["user_id"], r["role"])

    @staticmethod
    def _revocation_digest(issuer: str, token_id: str) -> str:
        return hashlib.sha256((issuer + "\0" + token_id).encode("utf-8")).hexdigest()

    def revoke_oidc_token(self, issuer: str, token_id: str, expires_at: int) -> None:
        with self.connection() as con:
            con.execute("INSERT OR REPLACE INTO revoked_oidc_tokens VALUES (?,?)",
                        (self._revocation_digest(issuer, token_id), expires_at))

    def oidc_token_revoked(self, issuer: str, token_id: str) -> bool:
        with self.connection() as con:
            row = con.execute("""SELECT 1 FROM revoked_oidc_tokens
                                 WHERE digest=? AND expires_at>?""",
                              (self._revocation_digest(issuer, token_id), int(time.time()))).fetchone()
        return row is not None


    def set_document_visibility(self, tenant: str, doc_id: str, visibility: str) -> bool:
        if visibility not in ("tenant", "restricted"):
            raise ValueError("Invalid document visibility")
        with self.connection() as con:
            owned = con.execute("SELECT 1 FROM documents WHERE id=? AND tenant_id=?",
                                (doc_id, tenant)).fetchone()
            if owned is None:
                return False
            con.execute("""INSERT INTO document_visibility VALUES (?,?,?)
                           ON CONFLICT(doc_id) DO UPDATE SET
                           visibility=excluded.visibility, tenant_id=excluded.tenant_id""",
                        (doc_id, tenant, visibility))
            return True

    def grant_document_read(self, tenant: str, doc_id: str, subject: str) -> bool:
        """Only an active member of the same tenant can receive a document grant."""
        with self.connection() as con:
            owned = con.execute("SELECT 1 FROM documents WHERE id=? AND tenant_id=?",
                                (doc_id, tenant)).fetchone()
            if owned is None:
                return False
            member = con.execute("""SELECT 1 FROM organization_memberships
                                    WHERE tenant_id=? AND user_id=? AND active=1""",
                                 (tenant, subject)).fetchone()
            if member is None:
                raise ValueError("An active organization membership is required")
            con.execute("""INSERT OR IGNORE INTO document_read_grants VALUES (?,?,?)""",
                        (doc_id, tenant, subject))
            return True

    def revoke_document_read(self, tenant: str, doc_id: str, subject: str) -> bool:
        with self.connection() as con:
            row = con.execute("""DELETE FROM document_read_grants
                                 WHERE doc_id=? AND tenant_id=? AND user_id=?""",
                              (doc_id, tenant, subject))
            return row.rowcount == 1

    def grant_document_action(self, tenant: str, doc_id: str, subject: str,
                              permission: str) -> bool:
        if permission not in ("write", "delete"):
            raise ValueError("Unknown document permission")
        with self.connection() as con:
            owned = con.execute("SELECT 1 FROM documents WHERE id=? AND tenant_id=?",
                                (doc_id, tenant)).fetchone()
            if owned is None:
                return False
            member = con.execute("""SELECT 1 FROM organization_memberships
                                    WHERE tenant_id=? AND user_id=? AND active=1""",
                                 (tenant, subject)).fetchone()
            if member is None:
                raise ValueError("An active organization membership is required")
            con.execute("""INSERT OR IGNORE INTO document_action_grants VALUES (?,?,?,?)""",
                        (doc_id, tenant, subject, permission))
            return True

    def revoke_document_action(self, tenant: str, doc_id: str, subject: str,
                               permission: str) -> bool:
        if permission not in ("write", "delete"):
            raise ValueError("Unknown document permission")
        with self.connection() as con:
            removed = con.execute("""DELETE FROM document_action_grants WHERE
                                     doc_id=? AND tenant_id=? AND user_id=? AND permission=?""",
                                  (doc_id, tenant, subject, permission))
            return removed.rowcount == 1

    def update_document(self, tenant: str, doc_id: str, title: str, body: str,
                        user_id: str, role: str) -> int | None:
        """Check authorization and update title, chunks and FTS in one transaction."""
        chunks = self.chunk_text(body)
        if not chunks:
            raise ValueError("Document content cannot be empty")
        with self.connection() as con:
            owned = con.execute("SELECT 1 FROM documents WHERE id=? AND tenant_id=?",
                                (doc_id, tenant)).fetchone()
            if owned is None or not self._can_mutate_document(
                con, tenant, doc_id, user_id, role, "write"
            ):
                return None
            for row in con.execute("SELECT id FROM chunks WHERE doc_id=? AND tenant_id=?",
                                   (doc_id, tenant)).fetchall():
                con.execute("DELETE FROM chunks_fts WHERE rowid=?", (row["id"],))
            con.execute("DELETE FROM chunks WHERE doc_id=? AND tenant_id=?", (doc_id, tenant))
            con.execute("UPDATE documents SET title=? WHERE id=? AND tenant_id=?",
                        (title, doc_id, tenant))
            for content in chunks:
                cursor = con.execute("INSERT INTO chunks (doc_id,tenant_id,content) VALUES (?,?,?)",
                                     (doc_id, tenant, content))
                con.execute("INSERT INTO chunks_fts(rowid,content) VALUES (?,?)",
                            (cursor.lastrowid, content))
            return len(chunks)

    def issue_browser_session(self, issuer: str, jti: str, subject: str,
                              token_expiry: int) -> tuple[str, str]:
        """Issue fresh, independent high-entropy cookie and CSRF bearer values."""
        now = int(time.time())
        expiry = min(now + 900, token_expiry)
        if expiry <= now:
            raise ValueError("Identity has expired")
        cookie = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(32)
        with self.connection() as con:
            con.execute("DELETE FROM browser_sessions WHERE expires_at<=?", (now,))
            con.execute("""INSERT INTO browser_sessions VALUES (?,?,?,?,?,?)""", (
                hashlib.sha256(cookie.encode()).hexdigest(),
                hashlib.sha256(csrf.encode()).hexdigest(),
                issuer, jti, subject, expiry,
            ))
        return cookie, csrf

    def lookup_browser_session(self, cookie: str) -> dict | None:
        if not isinstance(cookie, str) or not 24 <= len(cookie) <= 256:
            return None
        digest = hashlib.sha256(cookie.encode()).hexdigest()
        with self.connection() as con:
            found = con.execute("""SELECT csrf_hash,issuer,token_jti,subject,expires_at
                                   FROM browser_sessions
                                   WHERE session_hash=? AND expires_at>?""",
                                (digest, int(time.time()))).fetchone()
        return dict(found) if found is not None else None

    @staticmethod
    def valid_browser_csrf(stored_digest: str, supplied_token: str | None) -> bool:
        if not supplied_token or not 24 <= len(supplied_token) <= 256:
            return False
        proposed = hashlib.sha256(supplied_token.encode()).hexdigest()
        return hmac.compare_digest(stored_digest, proposed)

    def revoke_browser_session(self, cookie: str) -> bool:
        if not isinstance(cookie, str) or not 24 <= len(cookie) <= 256:
            return False
        digest = hashlib.sha256(cookie.encode()).hexdigest()
        with self.connection() as con:
            row = con.execute("DELETE FROM browser_sessions WHERE session_hash=?", (digest,))
            return row.rowcount == 1


    def issue_oidc_login_state(self, state: str) -> None:
        """Persist only the digest and expiry of a short-lived browser state."""
        if not isinstance(state, str) or not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", state):
            raise ValueError("Invalid browser login state")
        digest = hashlib.sha256(state.encode("ascii")).hexdigest()
        now = int(time.time())
        with self.connection() as con:
            con.execute("DELETE FROM oidc_login_states WHERE expires_at<=?", (now,))
            con.execute("INSERT INTO oidc_login_states VALUES (?,?)",
                        (digest, now + 300))

    def consume_oidc_login_state(self, state: str) -> bool:
        """One-time state consumption, including across simultaneous workers."""
        if not isinstance(state, str) or not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", state):
            return False
        digest = hashlib.sha256(state.encode("ascii")).hexdigest()
        with self.connection() as con:
            row = con.execute(
                "DELETE FROM oidc_login_states WHERE state_digest=? AND expires_at>?",
                (digest, int(time.time())),
            )
            return row.rowcount == 1
