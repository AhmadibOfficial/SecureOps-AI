"""Offline, fail-closed Keycloak OIDC metadata contract validation.

No HTTP calls and no credentials; accepts only independently retrieved
public OpenID Provider metadata for an operator-approved realm. Checking a
metadata file does not authorize an identity provider or create a session.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import re
from urllib.parse import urlsplit


@dataclass(frozen=True)
class KeycloakEndpointContract:
    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str


def validate_keycloak_metadata(
    metadata: dict, expected_issuer: str,
) -> KeycloakEndpointContract:
    """Ensure a realm's public metadata matches our pinned endpoint contract."""
    parsed = urlsplit(expected_issuer)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username
            or parsed.password or parsed.query or parsed.fragment
            or parsed.port not in (None, 443)
            or re.fullmatch(r"/realms/[A-Za-z0-9_-]{1,64}", parsed.path) is None):
        raise ValueError("Unapproved Keycloak realm issuer")
    if not isinstance(metadata, dict) or metadata.get("issuer") != expected_issuer:
        raise ValueError("OIDC issuer mismatch")
    prefix = expected_issuer + "/protocol/openid-connect"
    expected = {
        "authorization_endpoint": prefix + "/auth",
        "token_endpoint": prefix + "/token",
        "jwks_uri": prefix + "/certs",
    }
    for field, url in expected.items():
        if metadata.get(field) != url:
            raise ValueError("OIDC endpoint mismatch")
    required_capabilities = {
        "response_types_supported": "code",
        "code_challenge_methods_supported": "S256",
        "id_token_signing_alg_values_supported": "RS256",
    }
    for field, required in required_capabilities.items():
        values = metadata.get(field)
        if (not isinstance(values, list) or required not in values
                or any(not isinstance(value, str) for value in values)):
            raise ValueError("Provider metadata missing required capability")
    grant_types = metadata.get("grant_types_supported")
    if (grant_types is not None
            and (not isinstance(grant_types, list)
                 or "authorization_code" not in grant_types)):
        raise ValueError("Provider does not advertise authorization-code grant")
    return KeycloakEndpointContract(
        issuer=expected_issuer,
        authorization_endpoint=expected["authorization_endpoint"],
        token_endpoint=expected["token_endpoint"],
        jwks_uri=expected["jwks_uri"],
    )


def read_public_metadata(path: str) -> dict:
    """Read a bounded JSON metadata snapshot from an explicit operator path."""
    with open(path, "rb") as handle:
        payload = handle.read(65537)
    if len(payload) > 65536:
        raise ValueError("Public provider metadata exceeds permitted size")
    document = json.loads(payload)
    if not isinstance(document, dict):
        raise ValueError("Invalid provider metadata document")
    return document
