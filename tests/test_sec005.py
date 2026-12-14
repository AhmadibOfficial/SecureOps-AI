"""SEC-005: synthetic OIDC and organization authorization adversarial tests."""
import base64
import json
import time
from uuid import uuid4

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from secureops.api import create_app
from secureops.limiting import RedisQuotaLimiter
from secureops.config import Principal, Settings
from secureops.identity import OIDCVerifier, IdentityRejected


class SyntheticRedis:
    """Synthetic shared state for deterministic tests, not a live Redis instance."""
    def __init__(self):
        self.counts = {}
        self.keys_seen = []

    def eval(self, script, keys, key, ttl_ms):
        assert keys == 1 and "PEXPIRE" in script and ttl_ms > 0
        self.keys_seen.append(key)
        self.counts[key] = self.counts.get(key, 0) + 1
        return self.counts[key]


ISSUER = "https://identity.example.test/"
AUDIENCE = "secureops-api"


def _b64int(value):
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


@pytest.fixture
def identity_env(tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = key.public_key().public_numbers()
    jwks = {"keys": [{"kty": "RSA", "kid": "unit-test-key", "alg": "RS256",
                      "use": "sig", "n": _b64int(pub.n), "e": _b64int(pub.e)}]}
    settings = Settings(
        db_path=str(tmp_path / "identity.sqlite"),
        auth_keys={"development-key-which-is-not-a-production-secret": Principal("alpha","local_admin","admin")},
        oidc_issuer=ISSUER, oidc_audience=AUDIENCE,
        oidc_jwks_json=json.dumps(jwks),
    )
    app = create_app(settings)
    def sign(sub="alice", **changes):
        now = int(time.time())
        claims = {"iss": ISSUER, "aud": AUDIENCE, "sub": sub, "jti": str(uuid4()),
                  "iat": now, "nbf": now - 1, "exp": now + 300}
        claims.update(changes)
        return jwt.encode(claims, key, algorithm="RS256", headers={"kid": "unit-test-key"})
    return app, sign, settings, key


def _auth(token):
    return {"Authorization": "Bearer " + token}


def test_valid_identity_uses_database_membership_not_claims(identity_env):
    app, sign, _, _ = identity_env
    app.state.db.upsert_membership("alpha", "alice", "reader")
    with TestClient(app) as client:
        response = client.get("/api/v1/me", headers=_auth(sign(role="admin", tenant_id="beta")))
        assert response.status_code == 200
        assert response.json()["tenant_id"] == "alpha"
        assert response.json()["role"] == "reader"
        assert client.post("/api/v1/documents", headers=_auth(sign(role="admin")),
                           json={"title":"SOP", "text":"Only administrators may publish this document."}).status_code == 403


def test_no_membership_is_denied(identity_env):
    app, sign, _, _ = identity_env
    with TestClient(app) as client:
        assert client.get("/api/v1/me", headers=_auth(sign())).status_code == 403


@pytest.mark.parametrize("changes", [
    {"iss": "https://attacker.example.test/"},
    {"aud": "unrelated-api"},
    {"exp": 1},
    {"nbf": int(time.time()) + 4000},
    {"iat": int(time.time()) + 4000},
    {"sub": ""},
    {"jti": ""},
    {"exp": int(time.time()) + 10000},
])
def test_invalid_claims_rejected(identity_env, changes):
    app, sign, _, _ = identity_env
    app.state.db.upsert_membership("alpha", "alice", "reader")
    with TestClient(app) as client:
        assert client.get("/api/v1/me", headers=_auth(sign(**changes))).status_code == 401


def test_unknown_key_and_untrusted_key_url_rejected(identity_env):
    app, sign, _, key = identity_env
    app.state.db.upsert_membership("alpha", "alice", "reader")
    now = int(time.time())
    claim = {"iss": ISSUER, "aud": AUDIENCE, "sub": "alice", "jti": str(uuid4()),
             "iat": now, "nbf": now, "exp": now+120}
    unknown = jwt.encode(claim, key, algorithm="RS256", headers={"kid": "untrusted"})
    remote = jwt.encode(claim, key, algorithm="RS256",
                        headers={"kid": "unit-test-key", "jku": "http://evil.example.test/jwks"})
    with TestClient(app) as client:
        assert client.get("/api/v1/me", headers=_auth(unknown)).status_code == 401
        assert client.get("/api/v1/me", headers=_auth(remote)).status_code == 401


def test_tampered_and_unsigned_token_rejected(identity_env):
    app, sign, _, _ = identity_env
    app.state.db.upsert_membership("alpha", "alice", "reader")
    t = sign()
    parts = t.split(".")
    tampered = parts[0] + "." + parts[1] + ".invalid-signature"
    now = int(time.time())
    unsigned = jwt.encode({"sub":"alice","iss":ISSUER,"aud":AUDIENCE,
                           "iat":now,"nbf":now,"exp":now+60,"jti":str(uuid4())},
                          key="", algorithm="none", headers={"kid":"unit-test-key"})
    with TestClient(app) as client:
        assert client.get("/api/v1/me", headers=_auth(tampered)).status_code == 401
        assert client.get("/api/v1/me", headers=_auth(unsigned)).status_code == 401


def test_revoke_token_and_membership(identity_env):
    app, sign, _, _ = identity_env
    app.state.db.upsert_membership("alpha", "alice", "reader")
    t = sign()
    with TestClient(app) as client:
        assert client.get("/api/v1/me", headers=_auth(t)).status_code == 200
        assert client.post("/api/v1/auth/revoke-current", headers=_auth(t)).status_code == 200
        assert client.get("/api/v1/me", headers=_auth(t)).status_code == 401
        second = sign()
        assert client.get("/api/v1/me", headers=_auth(second)).status_code == 200
        app.state.db.revoke_membership("alpha", "alice")
        assert client.get("/api/v1/me", headers=_auth(second)).status_code == 403


def test_multiple_active_memberships_deny_until_org_binding(identity_env):
    app, sign, _, _ = identity_env
    app.state.db.upsert_membership("alpha","alice","reader")
    app.state.db.upsert_membership("beta","alice","admin")
    with TestClient(app) as client:
        assert client.get("/api/v1/me", headers=_auth(sign())).status_code == 403


def test_admin_membership_management_is_tenant_bound(identity_env):
    app, sign, _, _ = identity_env
    app.state.db.upsert_membership("alpha","alice","admin")
    app.state.db.upsert_membership("beta","bob","admin")
    with TestClient(app) as client:
        reader = client.put("/api/v1/organization/members/charlie", headers=_auth(sign("bob")),
                            json={"role":"reader"})
        assert reader.status_code == 200
        assert app.state.db.verified_membership("charlie").tenant_id == "beta"
        alice = client.put("/api/v1/organization/members/charlie", headers=_auth(sign("alice")),
                           json={"role":"reader"})
        assert alice.status_code == 200
        # Ambiguous membership cannot accidentally choose either organization.
        assert app.state.db.verified_membership("charlie") is None
        assert client.delete("/api/v1/organization/members/alice",
                             headers=_auth(sign("alice"))).status_code == 409


def test_production_does_not_allow_legacy_api_keys(identity_env):
    _, sign, settings, _ = identity_env
    prod = Settings(db_path=settings.db_path, auth_keys=settings.auth_keys,
                    environment="production", oidc_issuer=settings.oidc_issuer,
                    oidc_audience=settings.oidc_audience,
                    oidc_jwks_json=settings.oidc_jwks_json)
    app = create_app(prod, quota_limiter=RedisQuotaLimiter(SyntheticRedis()))
    app.state.db.upsert_membership("alpha","alice","reader")
    with TestClient(app) as client:
        assert client.get("/api/v1/me", headers={
            "X-API-Key":"development-key-which-is-not-a-production-secret"
        }).status_code == 401
        assert client.get("/api/v1/me", headers=_auth(sign())).status_code == 200


def test_restricted_document_is_invisible_to_ungranted_member(identity_env):
    app, sign, _, _ = identity_env
    app.state.db.upsert_membership("alpha", "alice", "reader")
    app.state.db.upsert_membership("alpha", "bob", "reader")
    doc_id, _ = app.state.db.ingest("alpha", "Restricted report", "sentinel-cobalt confidential incident details")
    admin_key = "development-key-which-is-not-a-production-secret"
    with TestClient(app) as client:
        before = client.get("/api/v1/documents", headers=_auth(sign("alice")))
        assert any(d["id"] == doc_id for d in before.json()["documents"])
        hide = client.put(f"/api/v1/documents/{doc_id}/visibility/restricted",
                          headers={"X-API-Key": admin_key})
        assert hide.status_code == 200
        for user in ("alice", "bob"):
            assert not any(d["id"] == doc_id for d in client.get(
                "/api/v1/documents", headers=_auth(sign(user))).json()["documents"])
            result = client.post("/api/v1/chat", headers=_auth(sign(user)),
                                 json={"question": "sentinel cobalt confidential incident"})
            assert result.status_code == 200
            assert result.json()["sources"] == []
        assert client.put(f"/api/v1/documents/{doc_id}/grants/alice",
                          headers={"X-API-Key": admin_key}).status_code == 200
        allowed = client.post("/api/v1/chat", headers=_auth(sign("alice")),
                              json={"question": "sentinel cobalt confidential incident"})
        assert allowed.json()["sources"]
        denied = client.post("/api/v1/chat", headers=_auth(sign("bob")),
                             json={"question": "sentinel cobalt confidential incident"})
        assert denied.json()["sources"] == []


def test_grant_cannot_cross_tenants_and_revoke_removes_access(identity_env):
    app, sign, _, _ = identity_env
    app.state.db.upsert_membership("alpha", "alice", "admin")
    app.state.db.upsert_membership("alpha", "reader-one", "reader")
    app.state.db.upsert_membership("beta", "bob", "admin")
    foreign_id, _ = app.state.db.ingest("beta", "Other tenant", "Cross tenant information sentinel")
    own_id, _ = app.state.db.ingest("alpha", "Within tenant", "Distinctive restricted report")
    app.state.db.set_document_visibility("alpha", own_id, "restricted")
    with TestClient(app) as client:
        admin = _auth(sign("alice"))
        assert client.put(f"/api/v1/documents/{foreign_id}/visibility/restricted",
                          headers=admin).status_code == 404
        assert client.put(f"/api/v1/documents/{foreign_id}/grants/reader-one",
                          headers=admin).status_code == 404
        assert client.put(f"/api/v1/documents/{own_id}/grants/outsider",
                          headers=admin).status_code == 409
        assert client.put(f"/api/v1/documents/{own_id}/grants/reader-one",
                          headers=admin).status_code == 200
        assert app.state.db.search("alpha", "Distinctive restricted report",
                                   user_id="reader-one")
        assert client.delete("/api/v1/organization/members/reader-one",
                             headers=admin).status_code == 200
        assert app.state.db.search("alpha", "Distinctive restricted report",
                                   user_id="reader-one") == []
        assert client.get("/api/v1/me", headers=_auth(sign("reader-one"))).status_code == 403


def test_staging_does_not_fall_back_to_static_keys(identity_env):
    _, sign, settings, _ = identity_env
    stage = Settings(db_path=settings.db_path, auth_keys=settings.auth_keys,
                     environment="staging", oidc_issuer=settings.oidc_issuer,
                     oidc_audience=settings.oidc_audience,
                     oidc_jwks_json=settings.oidc_jwks_json)
    app = create_app(stage, quota_limiter=RedisQuotaLimiter(SyntheticRedis()))
    app.state.db.upsert_membership("alpha", "alice", "reader")
    with TestClient(app) as client:
        assert client.get("/api/v1/me", headers={
            "X-API-Key": "development-key-which-is-not-a-production-secret"
        }).status_code == 401
        assert client.get("/api/v1/me", headers=_auth(sign())).status_code == 200


def test_scoped_write_grant_updates_fts_and_can_be_revoked(identity_env):
    app, sign, _, _ = identity_env
    db = app.state.db
    db.upsert_membership("alpha", "alice", "admin")
    db.upsert_membership("alpha", "bob", "reader")
    doc_id, _ = db.ingest("alpha", "Sensitive policy", "obsoletephoenixalpha incident description")
    db.set_document_visibility("alpha", doc_id, "restricted")
    editor = {"Authorization": "Bearer " + sign("bob")}
    owner = {"Authorization": "Bearer " + sign("alice")}
    update_url = f"/api/v1/documents/{doc_id}"
    with TestClient(app) as client:
        assert client.put(update_url, headers=editor, json={
            "title": "New", "text": "newphoenixbeta controlled procedure"
        }).status_code == 403
        assert client.put(f"/api/v1/documents/{doc_id}/actions/write/bob",
                          headers=owner).status_code == 200
        updated = client.put(update_url, headers=editor, json={
            "title": "Updated policy", "text": "newphoenixbeta controlled procedure"
        })
        assert updated.status_code == 200
        assert updated.json()["updated"] is True
        assert db.search("alpha", "obsoletephoenixalpha", user_id="bob") == []
        assert db.search("alpha", "newphoenixbeta", user_id="bob")
        assert client.delete(f"/api/v1/documents/{doc_id}", headers=editor).status_code == 403
        assert client.delete(f"/api/v1/documents/{doc_id}/actions/write/bob",
                             headers=owner).status_code == 200
        assert client.put(update_url, headers=editor, json={
            "title": "Unauthorized", "text": "must never write"
        }).status_code == 403
        assert db.search("alpha", "newphoenixbeta", user_id="bob") == []


def test_delete_grant_is_separate_and_cross_tenant_safe(identity_env):
    app, sign, _, _ = identity_env
    db = app.state.db
    db.upsert_membership("alpha", "alice", "admin")
    db.upsert_membership("alpha", "bob", "reader")
    db.upsert_membership("beta", "carol", "admin")
    owner = {"Authorization": "Bearer " + sign("alice")}
    reader = {"Authorization": "Bearer " + sign("bob")}
    doc_id, _ = db.ingest("alpha", "Confidential", "deletegrantphaser secure document content")
    foreign, _ = db.ingest("beta", "Other", "deletegrantphaser separate tenant")
    with TestClient(app) as client:
        assert client.put(f"/api/v1/documents/{foreign}/actions/delete/bob",
                          headers=owner).status_code == 404
        assert client.put(f"/api/v1/documents/{doc_id}/actions/delete/carol",
                          headers=owner).status_code == 409
        assert client.delete(f"/api/v1/documents/{doc_id}", headers=reader).status_code == 403
        assert client.put(f"/api/v1/documents/{doc_id}/actions/delete/bob",
                          headers=owner).status_code == 200
        assert client.delete(f"/api/v1/documents/{doc_id}", headers=reader).status_code == 200
        assert db.search("alpha", "deletegrantphaser") == []
        assert db.search("beta", "deletegrantphaser")


def test_membership_revocation_clears_action_permissions(identity_env):
    app, sign, _, _ = identity_env
    db = app.state.db
    db.upsert_membership("alpha", "alice", "admin")
    db.upsert_membership("alpha", "bob", "reader")
    doc_id, _ = db.ingest("alpha", "Internal", "grantrevocationcheck private description")
    assert db.grant_document_action("alpha", doc_id, "bob", "write")
    db.revoke_membership("alpha", "bob")
    assert db.update_document("alpha", doc_id, "Changed", "must not happen",
                              "bob", "reader") is None
    with TestClient(app) as client:
        assert client.put(f"/api/v1/documents/{doc_id}", headers={
            "Authorization": "Bearer " + sign("bob")
        }, json={"title":"Changed", "text":"must not happen"}).status_code == 403


def test_staged_operator_approved_jwks_rotation(identity_env):
    app, sign, settings, _ = identity_env
    verifier = OIDCVerifier(settings)
    first = sign()
    assert verifier.verify(first).subject == "alice"

    new_private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = new_private.public_key().public_numbers()
    second_key = {"kty": "RSA", "kid": "new-rotation-key", "alg": "RS256",
                  "use": "sig", "n": _b64int(public.n), "e": _b64int(public.e)}
    second = jwt.encode({
        "iss": ISSUER, "aud": AUDIENCE, "sub": "alice", "jti": str(uuid4()),
        "iat": int(time.time()), "nbf": int(time.time()),
        "exp": int(time.time()) + 180,
    }, new_private, algorithm="RS256", headers={"kid":"new-rotation-key"})
    old_public = json.loads(settings.oidc_jwks_json)["keys"][0]
    verifier.replace_trusted_jwks(json.dumps({"keys": [old_public, second_key]}))
    assert verifier.verify(first).subject == "alice"
    assert verifier.verify(second).subject == "alice"

    # Invalid replacements are rejected BEFORE modifying the active trust set.
    with pytest.raises(ValueError):
        verifier.replace_trusted_jwks(json.dumps({"keys": [dict(second_key, d="private-key")]}))
    assert verifier.verify(second).subject == "alice"
    verifier.replace_trusted_jwks(json.dumps({"keys": [second_key]}))
    with pytest.raises(IdentityRejected):
        verifier.verify(first)
    assert verifier.verify(second).subject == "alice"


def test_operator_approved_jwks_is_bounded(identity_env):
    _, _, settings, _ = identity_env
    verifier = OIDCVerifier(settings)
    with pytest.raises(ValueError):
        verifier.replace_trusted_jwks(" " * 20001)
    assert verifier.keys


def test_browser_session_cookie_csrf_logout_and_revocation(identity_env):
    app, sign, _, _ = identity_env
    app.state.db.upsert_membership("alpha", "alice", "reader")
    with TestClient(app, base_url="https://testserver") as client:
        bearer = _auth(sign())
        created = client.post("/api/v1/auth/session", headers=bearer)
        assert created.status_code == 200
        csrf = created.json()["csrf_token"]
        assert csrf
        header = created.headers["set-cookie"].lower()
        assert "__host-secureops_session=" in header
        assert "secure" in header and "httponly" in header
        assert "samesite=strict" in header and "path=/" in header
        assert client.get("/api/v1/me").status_code == 200
        assert client.put("/api/v1/memory/style",
                          json={"value": "Short answers"}).status_code == 403
        assert client.put("/api/v1/memory/style",
                          headers={"X-CSRF-Token": "different"},
                          json={"value": "Short answers"}).status_code == 403
        assert client.put("/api/v1/memory/style",
                          headers={"X-CSRF-Token": csrf,
                                   "Origin": "https://untrusted.example.test"},
                          json={"value": "Short answers"}).status_code == 403
        okay = client.put("/api/v1/memory/style",
                          headers={"X-CSRF-Token": csrf,
                                   "Origin": "https://testserver"},
                          json={"value": "Short answers"})
        assert okay.status_code == 200
        assert client.post("/api/v1/auth/logout",
                           headers={"X-CSRF-Token": csrf}).status_code == 200
        assert client.get("/api/v1/me").status_code == 401


def test_browser_session_denied_after_membership_revoked(identity_env):
    app, sign, _, _ = identity_env
    app.state.db.upsert_membership("alpha", "alice", "reader")
    with TestClient(app, base_url="https://testserver") as client:
        assert client.post("/api/v1/auth/session", headers=_auth(sign())).status_code == 200
        assert client.get("/api/v1/me").status_code == 200
        app.state.db.revoke_membership("alpha", "alice")
        assert client.get("/api/v1/me").status_code == 403


def test_browser_session_does_not_accept_legacy_dev_key(identity_env):
    app, _, _, _ = identity_env
    with TestClient(app, base_url="https://testserver") as client:
        resp = client.post("/api/v1/auth/session", headers={
            "X-API-Key": "development-key-which-is-not-a-production-secret"
        })
        assert resp.status_code == 401


def test_shared_redis_quota_is_atomic_across_worker_adapters():
    from fastapi import HTTPException
    store = SyntheticRedis()
    worker_a = RedisQuotaLimiter(store, max_requests=2, window=30)
    worker_b = RedisQuotaLimiter(store, max_requests=2, window=30)
    worker_a.check(("alpha", "person-one"))
    worker_b.check(("alpha", "person-one"))
    with pytest.raises(HTTPException) as blocked:
        worker_a.check(("alpha", "person-one"))
    assert blocked.value.status_code == 429
    worker_b.check(("beta", "person-one"))
    assert all("person-one" not in key and "alpha" not in key for key in store.keys_seen)


def test_shared_quota_fails_closed_when_backend_unavailable():
    from fastapi import HTTPException
    class Down:
        def eval(self, *_):
            raise OSError("synthetic service down")
    limiter = RedisQuotaLimiter(Down(), max_requests=1)
    with pytest.raises(HTTPException) as failure:
        limiter.check(("alpha", "person"))
    assert failure.value.status_code == 503
    assert "synthetic" not in str(failure.value.detail)


def test_staging_requires_shared_quota_backend(identity_env):
    _, _, settings, _ = identity_env
    stage = Settings(db_path=settings.db_path, auth_keys=settings.auth_keys,
                     environment="staging", oidc_issuer=settings.oidc_issuer,
                     oidc_audience=settings.oidc_audience,
                     oidc_jwks_json=settings.oidc_jwks_json)
    with pytest.raises(ValueError):
        create_app(stage)


def test_shared_quota_url_requires_tls_without_unsafe_options():
    for value in ("redis://localhost:6379/0",
                  "rediss://cache.example.test:6380/0?ssl_cert_reqs=none",
                  "rediss://cache.example.test/0",
                  "rediss://cache.example.test:6380/0#fragment"):
        with pytest.raises(ValueError):
            RedisQuotaLimiter.from_url(value)
