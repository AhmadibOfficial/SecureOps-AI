"""Operator-approved Keycloak metadata contract and token interoperability tests."""
from dataclasses import replace
import json
import time

import jwt
import pytest
from fastapi.testclient import TestClient

from secureops.provider_contract import (
    validate_keycloak_metadata, read_public_metadata
)
from .test_sec005 import identity_env


ISSUER = "https://id.example.test/realms/secureops-staging"
PREFIX = ISSUER + "/protocol/openid-connect"


@pytest.fixture
def metadata():
    return {
        "issuer": ISSUER,
        "authorization_endpoint": PREFIX + "/auth",
        "token_endpoint": PREFIX + "/token",
        "jwks_uri": PREFIX + "/certs",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code"],
        "code_challenge_methods_supported": ["S256"],
        "id_token_signing_alg_values_supported": ["RS256"],
    }


def test_expected_keycloak_endpoint_profile(metadata):
    contract = validate_keycloak_metadata(metadata, ISSUER)
    assert contract.issuer == ISSUER
    assert contract.token_endpoint.endswith("/protocol/openid-connect/token")
    assert contract.jwks_uri.endswith("/protocol/openid-connect/certs")


@pytest.mark.parametrize("field,value", [
    ("issuer", "https://id.attacker.test/realms/secureops-staging"),
    ("authorization_endpoint", "https://id.attacker.test/authorize"),
    ("token_endpoint", "https://id.example.test/other/token"),
    ("jwks_uri", "https://id.example.test/evilkeys"),
    ("response_types_supported", ["token"]),
    ("code_challenge_methods_supported", ["plain"]),
    ("id_token_signing_alg_values_supported", ["none"]),
    ("grant_types_supported", ["client_credentials"]),
])
def test_modified_metadata_is_rejected(metadata, field, value):
    metadata[field] = value
    with pytest.raises(ValueError):
        validate_keycloak_metadata(metadata, ISSUER)


@pytest.mark.parametrize("issuer", [
    "http://id.example.test/realms/secureops-staging",
    "https://id.example.test/realms/secureops-staging?next=bad",
    "https://id.example.test/realms/secureops-staging/../other",
    "https://user:pass@id.example.test/realms/secureops-staging",
    "https://id.example.test:8443/realms/secureops-staging",
])
def test_unapproved_issuer_forms_denied(metadata, issuer):
    with pytest.raises(ValueError):
        validate_keycloak_metadata(metadata, issuer)


def test_metadata_is_bounded_and_never_fetched(metadata, tmp_path):
    snapshot = tmp_path / "public-provider-metadata.json"
    snapshot.write_text(json.dumps(metadata), encoding="utf-8")
    assert read_public_metadata(str(snapshot))["issuer"] == ISSUER
    snapshot.write_bytes(b" " * 65537)
    with pytest.raises(ValueError):
        read_public_metadata(str(snapshot))


def test_access_token_without_optional_nbf_can_be_verified(identity_env):
    app, sign, _, key = identity_env
    app.state.db.upsert_membership("alpha", "alice", "reader")
    token = sign("alice")
    claims = jwt.decode(token, options={"verify_signature": False})
    assert claims.pop("nbf", None) is not None
    new_token = jwt.encode(claims, key, algorithm="RS256",
                           headers={"kid": "unit-test-key"})
    with TestClient(app) as client:
        response = client.get("/api/v1/me",
                              headers={"Authorization": "Bearer " + new_token})
        assert response.status_code == 200
        assert response.json()["tenant_id"] == "alpha"


def test_invalid_future_nbf_remains_rejected(identity_env):
    app, sign, _, _ = identity_env
    app.state.db.upsert_membership("alpha", "alice", "reader")
    token = sign("alice", nbf=int(time.time()) + 600)
    with TestClient(app) as client:
        assert client.get("/api/v1/me",
                          headers={"Authorization": "Bearer " + token}).status_code == 401
