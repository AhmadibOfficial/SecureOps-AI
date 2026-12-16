"""SEC-005: verified OIDC identity; organization authority is held by the database.

No runtime JWKS URL is ever read from token headers. Public signing keys are
explicitly provisioned into OIDC_JWKS_JSON, avoiding token-controlled key fetches.
Production federation, provider JWKS refresh and browser sessions require separate review.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import re
from urllib.parse import urlsplit

import jwt
from jwt.exceptions import InvalidTokenError

from .config import Settings


class IdentityRejected(ValueError):
    """Fail-closed authentication failure; never contain raw token material."""


@dataclass(frozen=True)
class VerifiedIdentity:
    subject: str
    issuer: str
    token_id: str
    expires_at: int


class OIDCVerifier:
    """Validate RSA-signed access tokens against locally approved public JWKS.

    The JWKS document is supplied by a trusted operator, not discovered from
    unverified token claims. Live JWKS refresh is deliberately not implemented.
    """

    def __init__(self, settings: Settings):
        issuer = settings.oidc_issuer
        audience = settings.oidc_audience
        parts = urlsplit(issuer)
        if (parts.scheme != "https" or not parts.hostname or parts.username
                or parts.password or parts.query or parts.fragment
                or not audience or len(audience) > 256):
            raise ValueError("OIDC issuer must be HTTPS and audience must be configured")
        self.keys = self._approved_public_keys(settings.oidc_jwks_json)
        self.issuer = issuer
        self.audience = audience

    @staticmethod
    def _approved_public_keys(jwks_json: str):
        from types import MappingProxyType

        if not isinstance(jwks_json, str) or len(jwks_json) > 20000:
            raise ValueError("OIDC public signing keys exceed size limit")
        try:
            document = json.loads(jwks_json)
        except (TypeError, ValueError) as exc:
            raise ValueError("OIDC public signing keys not configured") from exc
        keys = document.get("keys") if isinstance(document, dict) else None
        if not isinstance(keys, list) or not 1 <= len(keys) <= 10:
            raise ValueError("OIDC JWKS must contain 1-10 public RSA keys")
        approved = {}
        for key in keys:
            if not isinstance(key, dict) or not {"kty", "kid", "n", "e"} <= key.keys():
                raise ValueError("Invalid OIDC signing key")
            if (key["kty"] != "RSA" or key.get("alg", "RS256") != "RS256"
                    or key.get("use", "sig") != "sig"
                    or set(key).intersection({"d", "p", "q", "dp", "dq", "qi", "oth", "k"})):
                raise ValueError("OIDC signing keys must be public RS256 keys")
            kid = key["kid"]
            if not isinstance(kid, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", kid):
                raise ValueError("Invalid OIDC signing key identifier")
            if kid in approved:
                raise ValueError("Duplicate OIDC signing key identifier")
            try:
                public_key = jwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(key))
            except (ValueError, TypeError) as exc:
                raise ValueError("Invalid RSA public signing key") from exc
            if public_key.key_size < 2048:
                raise ValueError("OIDC RSA signing keys must be at least 2048 bits")
            approved[kid] = public_key
        return MappingProxyType(approved)

    def replace_trusted_jwks(self, operator_approved_jwks_json: str) -> None:
        """Atomically replace approved public keys after out-of-band verification.

        New key set is fully validated before replacing the old set. Unknown
        token-supplied key IDs never trigger network access or dynamic refresh.
        """
        approved = self._approved_public_keys(operator_approved_jwks_json)
        self.keys = approved

    def verify(self, token: str) -> VerifiedIdentity:
        if not isinstance(token, str) or not 32 <= len(token) <= 8192:
            raise IdentityRejected("Invalid bearer token")
        try:
            header = jwt.get_unverified_header(token)
            if not isinstance(header, dict) or set(header) - {"alg", "kid", "typ"}:
                raise IdentityRejected("Unsupported token header")
            if header.get("alg") != "RS256" or header.get("typ", "JWT") not in ("JWT", "at+jwt"):
                raise IdentityRejected("Unsupported token algorithm")
            kid = header.get("kid")
            if not isinstance(kid, str) or kid not in self.keys:
                raise IdentityRejected("Unknown signing key")
            data = jwt.decode(
                token, self.keys[kid], algorithms=["RS256"],
                issuer=self.issuer, audience=self.audience,
                leeway=30,
                options={"require": ["iss", "aud", "sub", "exp", "iat", "jti"]},
            )
            if data.get("aud") != self.audience:
                raise IdentityRejected("Unexpected audience shape")
            sub, jti = data.get("sub"), data.get("jti")
            if (not isinstance(sub, str)
                    or not re.fullmatch(r"[A-Za-z0-9._:@|+-]{1,128}", sub)):
                raise IdentityRejected("Invalid subject")
            if (not isinstance(jti, str)
                    or not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", jti)):
                raise IdentityRejected("Invalid token identifier")
            issued_at, expires_at = data["iat"], data["exp"]
            if (type(issued_at) is not int or type(expires_at) is not int
                    or not 0 < expires_at - issued_at <= 3600):
                raise IdentityRejected("Invalid token lifetime")
            # The JWT 'nbf' claim is optional. If supplied it is signature-
            # validated by PyJWT and must be a numeric time before expiry.
            if "nbf" in data and (type(data["nbf"]) is not int
                                  or data["nbf"] > expires_at):
                raise IdentityRejected("Invalid token not-before claim")
            return VerifiedIdentity(sub, self.issuer, jti, expires_at)
        except (InvalidTokenError, ValueError, TypeError, KeyError, OverflowError) as exc:
            raise IdentityRejected("Invalid bearer token") from None
