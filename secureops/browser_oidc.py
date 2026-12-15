"""Opt-in OIDC authorization-code + PKCE S256 with bound state and nonce.

The provider endpoints and HTTPS callback are operator-configured. No URL,
tenant identity, permission or redirect target is accepted from user input.
"""
from __future__ import annotations
import asyncio
import base64
from dataclasses import dataclass
import hashlib
import hmac
import json
import re
import secrets
import ssl
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import (
    HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener,
)

import jwt
from jwt.exceptions import InvalidTokenError

from .identity import OIDCVerifier, IdentityRejected


FLOW_COOKIE = "__Host-secureops_oidc_flow"
FLOW_COOKIE_PATH = "/"
CALLBACK_PATH = "/api/v1/auth/oidc/callback"


class FederationRejected(ValueError):
    """Generic provider / response rejection. No user-supplied token content."""


@dataclass(frozen=True)
class BrowserLogin:
    state: str
    authorization_url: str


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class OIDCBrowserFlow:
    """Browser login is disabled unless all trusted settings are provided."""

    def __init__(self, settings, verifier: OIDCVerifier, exchanger=None):
        self.verifier = verifier
        self.issuer = settings.oidc_issuer
        self.authorization_endpoint = settings.oidc_authorization_endpoint
        self.token_endpoint = settings.oidc_token_endpoint
        self.client_id = settings.oidc_client_id
        self.callback_uri = settings.oidc_callback_uri
        secret = settings.oidc_browser_flow_secret
        if (not isinstance(secret, str) or len(secret) < 43
                or len(secret) > 512 or secret.startswith("REPLACE_")):
            raise ValueError("A high-entropy OIDC browser flow secret is required")
        self._secret = secret.encode("utf-8")
        if (not isinstance(self.client_id, str)
                or not re.fullmatch(r"[A-Za-z0-9._:@+-]{1,200}", self.client_id)):
            raise ValueError("Invalid approved OIDC client identifier")
        issuer_host = urlsplit(self.issuer).hostname
        for endpoint in (self.authorization_endpoint, self.token_endpoint):
            parts = urlsplit(endpoint)
            if (parts.scheme != "https" or parts.hostname != issuer_host
                    or parts.username or parts.password or parts.fragment
                    or parts.query or parts.port not in (None, 443)):
                raise ValueError("OIDC endpoint must be pinned HTTPS on trusted issuer host")
        target = urlsplit(self.callback_uri)
        if (target.scheme != "https" or not target.hostname
                or target.username or target.password or target.query
                or target.fragment or target.path != CALLBACK_PATH
                or target.port not in (None, 443)):
            raise ValueError("Browser callback must be a fixed HTTPS URI")
        self.callback_host = target.netloc
        self.exchange = exchanger or self._exchange_https

    def check_request(self, request) -> None:
        if (request.url.scheme != "https"
                or request.headers.get("host") != self.callback_host):
            raise FederationRejected("Untrusted browser origin")

    def _derive(self, label: str, state: str) -> str:
        return _b64(hmac.new(self._secret,
                            (label + ":" + state).encode("ascii"),
                            hashlib.sha256).digest())

    def begin(self, db) -> BrowserLogin:
        state = secrets.token_urlsafe(32)
        verifier = self._derive("pkce", state)
        challenge = _b64(hashlib.sha256(verifier.encode("ascii")).digest())
        nonce = self._derive("nonce", state)
        db.issue_oidc_login_state(state)
        url = self.authorization_endpoint + "?" + urlencode({
            "response_type": "code",
            "client_id": self.client_id,
            "redirect_uri": self.callback_uri,
            "scope": "openid",
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        })
        return BrowserLogin(state=state, authorization_url=url)

    def _exchange_https(self, code: str, verifier: str) -> dict:
        body = urlencode({
            "grant_type": "authorization_code",
            "code": code,
            "code_verifier": verifier,
            "redirect_uri": self.callback_uri,
            "client_id": self.client_id,
        }).encode("utf-8")
        request = Request(
            self.token_endpoint, data=body, method="POST",
            headers={"Content-Type": "application/x-www-form-urlencoded",
                     "Accept": "application/json"},
        )
        # No environment proxy, redirects, or arbitrary token-supplied endpoints.
        opener = build_opener(ProxyHandler({}), HTTPSHandler(context=ssl.create_default_context()),
                              _NoRedirect())
        try:
            with opener.open(request, timeout=5) as response:
                if response.status != 200:
                    raise FederationRejected("Identity token exchange failed")
                if "application/json" not in response.headers.get("Content-Type", ""):
                    raise FederationRejected("Unexpected identity response type")
                contents = response.read(16385)
                if len(contents) > 16384:
                    raise FederationRejected("Identity token response too large")
            result = json.loads(contents)
            if not isinstance(result, dict):
                raise FederationRejected("Invalid identity response")
            return result
        except (HTTPError, URLError, TimeoutError, OSError, ValueError) as exc:
            raise FederationRejected("Identity token exchange failed") from None

    def verify_id_token(self, raw: str, nonce: str) -> str:
        if not isinstance(raw, str) or not 32 <= len(raw) <= 8192:
            raise FederationRejected("Invalid ID token")
        try:
            header = jwt.get_unverified_header(raw)
            if (not isinstance(header, dict)
                    or set(header) - {"kid", "alg", "typ"}
                    or header.get("alg") != "RS256"
                    or header.get("typ", "JWT") != "JWT"
                    or header.get("kid") not in self.verifier.keys):
                raise FederationRejected("Untrusted ID token header")
            claims = jwt.decode(
                raw, self.verifier.keys[header["kid"]],
                algorithms=["RS256"], issuer=self.issuer,
                audience=self.client_id, leeway=30,
                options={"require": ["iss", "aud", "sub", "iat", "exp", "nonce"]},
            )
            if claims["aud"] != self.client_id:
                raise FederationRejected("Untrusted ID token audience")
            if not isinstance(claims["nonce"], str) or not hmac.compare_digest(
                claims["nonce"], nonce
            ):
                raise FederationRejected("OIDC nonce mismatch")
            if (not isinstance(claims["sub"], str)
                    or not re.fullmatch(r"[A-Za-z0-9._:@|+-]{1,128}", claims["sub"])):
                raise FederationRejected("Invalid ID token subject")
            if (type(claims["iat"]) is not int
                    or type(claims["exp"]) is not int
                    or not 0 < claims["exp"] - claims["iat"] <= 600):
                raise FederationRejected("Invalid ID token lifetime")
            if ("nbf" in claims
                    and (type(claims["nbf"]) is not int
                         or claims["nbf"] > claims["exp"])):
                raise FederationRejected("Invalid ID token not-before claim")
            return claims["sub"]
        except (InvalidTokenError, ValueError, TypeError, KeyError, OverflowError):
            raise FederationRejected("Invalid ID token") from None

    async def complete(self, db, state: str, code: str, cookie: str):
        if (not isinstance(state, str)
                or re.fullmatch(r"[A-Za-z0-9_-]{32,128}", state) is None
                or not isinstance(cookie, str)
                or re.fullmatch(r"[A-Za-z0-9_-]{32,128}", cookie) is None
                or not hmac.compare_digest(state, cookie)
                or not isinstance(code, str) or not 8 <= len(code) <= 4096):
            raise FederationRejected("Invalid browser sign-in transaction")
        if not db.consume_oidc_login_state(state):
            raise FederationRejected("Expired or reused browser sign-in")
        verifier = self._derive("pkce", state)
        nonce = self._derive("nonce", state)
        try:
            payload = await asyncio.to_thread(self.exchange, code, verifier)
        except Exception:
            raise FederationRejected("Identity token exchange unavailable") from None
        if not isinstance(payload, dict) or payload.get("token_type") != "Bearer":
            raise FederationRejected("Invalid identity exchange response")
        access = payload.get("access_token")
        identity_token = payload.get("id_token")
        try:
            identity = self.verifier.verify(access)
        except IdentityRejected:
            raise FederationRejected("Identity verification failed") from None
        identity_sub = self.verify_id_token(identity_token, nonce)
        if not hmac.compare_digest(identity_sub, identity.subject):
            raise FederationRejected("Identity subject mismatch")
        if db.oidc_token_revoked(identity.issuer, identity.token_id):
            raise FederationRejected("Identity revoked")
        principal = db.verified_membership(identity.subject)
        if principal is None:
            raise FederationRejected("Organization access denied")
        session_cookie, csrf = db.issue_browser_session(
            identity.issuer, identity.token_id, identity.subject, identity.expires_at
        )
        return principal, session_cookie, csrf
