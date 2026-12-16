"""Synthetic OIDC browser federation: PKCE, replay, nonce and session boundaries."""
from dataclasses import replace
import base64
import hashlib
import json
import time
from urllib.parse import parse_qs, urlsplit

import jwt
import pytest
from fastapi.testclient import TestClient

from secureops.api import create_app
from secureops.browser_oidc import OIDCBrowserFlow
from secureops.identity import OIDCVerifier
from .test_sec005 import identity_env

CLIENT_ID = "secureops-browser"
CALLBACK = "https://app.example.test/api/v1/auth/oidc/callback"
SECRET = "synthetic-browser-flow-secret-" + "x" * 55


def configured(identity_env, *, token_changes=None, omit_id_nbf=False):
    original_app, sign, original_settings, key = identity_env
    opts = replace(
        original_settings,
        oidc_authorization_endpoint="https://identity.example.test/authorize",
        oidc_token_endpoint="https://identity.example.test/token",
        oidc_client_id=CLIENT_ID,
        oidc_callback_uri=CALLBACK,
        oidc_browser_flow_secret=SECRET,
    )
    expected = {}
    attempts = []

    def exchange(code, verifier):
        attempts.append((code, verifier))
        assert code == "synthetic-authorization-code"
        params = expected["params"]
        assert hashlib.sha256(verifier.encode()).digest() == base64.urlsafe_b64decode(
            params["code_challenge"][0] + "=" * (-len(params["code_challenge"][0]) % 4))
        now = int(time.time())
        claims = {
            "iss": original_settings.oidc_issuer,
            "aud": CLIENT_ID,
            "sub": "alice", "iat": now, "nbf": now - 1,
            "exp": now + 240,
            "nonce": params["nonce"][0],
        }
        claims.update(token_changes or {})
        if omit_id_nbf:
            claims.pop("nbf", None)
        id_token = jwt.encode(claims, key, algorithm="RS256",
                              headers={"kid": "unit-test-key"})
        return {"token_type": "Bearer", "access_token": sign("alice"),
                "id_token": id_token}

    app = create_app(opts, oidc_code_exchanger=exchange)
    app.state.db.upsert_membership("alpha", "alice", "reader")
    return app, expected, attempts


def begin(client, context):
    response = client.get("/api/v1/auth/oidc/start", follow_redirects=False)
    assert response.status_code == 302
    location = urlsplit(response.headers["location"])
    assert location.hostname == "identity.example.test"
    params = parse_qs(location.query)
    assert params["code_challenge_method"] == ["S256"]
    assert params["response_type"] == ["code"]
    assert params["scope"] == ["openid"]
    assert params["redirect_uri"] == [CALLBACK]
    assert "nonce" in params
    context["params"] = params
    return params["state"][0]


def callback(client, state):
    return client.get("/api/v1/auth/oidc/callback", params={
        "state": state, "code": "synthetic-authorization-code"
    })


def test_pkce_nonce_state_cookie_login_session_csrf_and_logout(identity_env):
    app, context, attempts = configured(identity_env)
    with TestClient(app, base_url="https://app.example.test") as client:
        state = begin(client, context)
        flow_cookie = client.cookies.get("__Host-secureops_oidc_flow")
        assert flow_cookie == state
        complete = callback(client, state)
        assert complete.status_code == 200
        csrf = complete.json()["csrf_token"]
        assert "secure" in complete.headers["set-cookie"].lower()
        assert "httponly" in complete.headers["set-cookie"].lower()
        assert len(attempts) == 1
        assert client.get("/api/v1/me").json()["user_id"] == "alice"
        assert callback(client, state).status_code == 401
        assert client.put("/api/v1/memory/style",
                          json={"value": "Short reports"}).status_code == 403
        assert client.put("/api/v1/memory/style",
                          headers={"X-CSRF-Token": csrf,
                                   "Origin": "https://wrong.example.test"},
                          json={"value": "Short reports"}).status_code == 403
        assert client.put("/api/v1/memory/style",
                          headers={"X-CSRF-Token": csrf, "Origin": "https://app.example.test"},
                          json={"value": "Short reports"}).status_code == 200
        assert client.post("/api/v1/auth/logout",
                           headers={"X-CSRF-Token": csrf}).status_code == 200
        assert client.get("/api/v1/me").status_code == 401


def test_callback_without_bounded_state_cookie_does_not_exchange(identity_env):
    app, context, attempts = configured(identity_env)
    with TestClient(app, base_url="https://app.example.test") as client:
        state = begin(client, context)
        client.cookies.clear()
        assert callback(client, state).status_code == 401
        assert attempts == []


@pytest.mark.parametrize("bad_id_claim", [
    {"nonce": "attacker-chosen-nonce"},
    {"aud": "unrelated-client"},
    {"sub": "intruder"},
    {"exp": 1},
])
def test_bad_identity_claims_never_issue_session(identity_env, bad_id_claim):
    app, context, attempts = configured(identity_env, token_changes=bad_id_claim)
    with TestClient(app, base_url="https://app.example.test") as client:
        state = begin(client, context)
        denied = callback(client, state)
        assert denied.status_code == 401
        assert client.get("/api/v1/me").status_code == 401
        assert len(attempts) == 1
        assert callback(client, state).status_code == 401
        assert len(attempts) == 1


def test_unapproved_callback_host_rejected_before_transaction(identity_env):
    app, context, attempts = configured(identity_env)
    with TestClient(app, base_url="https://different.example.test") as client:
        assert client.get("/api/v1/auth/oidc/start",
                          follow_redirects=False).status_code == 400
    assert attempts == []


def test_unsafe_browser_federation_configuration_rejected(identity_env):
    _, _, settings, _ = identity_env
    for changes in (
        {"oidc_authorization_endpoint": "http://identity.example.test/authorize"},
        {"oidc_token_endpoint": "https://evil.example.test/token"},
        {"oidc_callback_uri": "https://app.example.test/redirect"},
        {"oidc_authorization_endpoint": "https://identity.example.test/authorize?go=evil"},
    ):
        fields = {
            "oidc_authorization_endpoint": "https://identity.example.test/authorize",
            "oidc_token_endpoint": "https://identity.example.test/token",
            "oidc_client_id": CLIENT_ID, "oidc_callback_uri": CALLBACK,
            "oidc_browser_flow_secret": SECRET,
        }
        fields.update(changes)
        with pytest.raises(ValueError):
            OIDCBrowserFlow(replace(settings, **fields), OIDCVerifier(settings))


def test_login_state_consumed_once_in_shared_database(identity_env):
    app, _, _ = configured(identity_env)
    db = app.state.db
    state = "s" * 45
    db.issue_oidc_login_state(state)
    assert db.consume_oidc_login_state(state)
    assert not db.consume_oidc_login_state(state)


def test_unicode_state_is_rejected_without_server_exception(identity_env):
    app, context, attempts = configured(identity_env)
    with TestClient(app, base_url="https://app.example.test") as client:
        begin(client, context)
        response = callback(client, "ä" * 44)
        assert response.status_code == 401
        assert attempts == []


def test_oidc_id_token_accepts_missing_optional_nbf(identity_env):
    app, context, attempts = configured(identity_env, omit_id_nbf=True)
    with TestClient(app, base_url="https://app.example.test") as client:
        state = begin(client, context)
        callback_result = callback(client, state)
        assert callback_result.status_code == 200
        assert client.get("/api/v1/me").json()["user_id"] == "alice"
        assert len(attempts) == 1


def test_oidc_id_token_rejects_future_not_before(identity_env):
    app, context, attempts = configured(identity_env,
        token_changes={"nbf": int(time.time()) + 900})
    with TestClient(app, base_url="https://app.example.test") as client:
        state = begin(client, context)
        assert callback(client, state).status_code == 401
        assert client.get("/api/v1/me").status_code == 401
        assert len(attempts) == 1
