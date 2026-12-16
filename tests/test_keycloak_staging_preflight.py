"""Keycloak staging contract assurance using entirely synthetic public keys."""
import json
import sys

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from secureops.provider_contract import read_public_jwks, validate_public_jwks
from scripts.sec005_keycloak_metadata_preflight import main
from .test_key_rotation import jwk

ISSUER = "https://id.example.test/realms/secureops-staging"
PREFIX = ISSUER + "/protocol/openid-connect"


def public_metadata():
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


def public_keys():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return {"keys": [jwk(key, "synthetic-public-key")]}


def test_public_jwks_validate_and_not_return_key_material(tmp_path):
    manifest = tmp_path / "public-jwks.json"
    manifest.write_text(json.dumps(public_keys()), encoding="utf-8")
    assert validate_public_jwks(read_public_jwks(str(manifest))) == (
        "synthetic-public-key",
    )


def test_private_jwk_components_are_denied():
    manifest = public_keys()
    manifest["keys"][0]["d"] = "synthetic-private-field-for-rejection"
    with pytest.raises(ValueError):
        validate_public_jwks(json.dumps(manifest))


def test_duplicate_signing_key_ids_are_denied():
    manifest = public_keys()
    manifest["keys"].append(dict(manifest["keys"][0]))
    with pytest.raises(ValueError):
        validate_public_jwks(json.dumps(manifest))


@pytest.mark.parametrize("mutate", [
    lambda key: key.update(alg="HS256"),
    lambda key: key.update(kty="oct"),
    lambda key: key.update(use="enc"),
])
def test_unapproved_key_attributes_are_denied(mutate):
    manifest = public_keys()
    mutate(manifest["keys"][0])
    with pytest.raises(ValueError):
        validate_public_jwks(json.dumps(manifest))


def test_oversized_and_non_utf8_public_manifest_denied(tmp_path):
    manifest = tmp_path / "public-jwks.json"
    manifest.write_bytes(b"x" * 20001)
    with pytest.raises(ValueError):
        read_public_jwks(str(manifest))
    manifest.write_bytes(b"\xff")
    with pytest.raises(UnicodeError):
        read_public_jwks(str(manifest))


def test_approved_staging_cli_sanitizes_output(tmp_path, monkeypatch, capsys):
    discovery = tmp_path / "public-discovery.json"
    keys = tmp_path / "public-jwks.json"
    discovery.write_text(json.dumps(public_metadata()), encoding="utf-8")
    keys.write_text(json.dumps(public_keys()), encoding="utf-8")
    monkeypatch.setattr(sys, "argv", [
        "sec005-keycloak-preflight", "--metadata-file", str(discovery),
        "--jwks-file", str(keys), "--issuer", ISSUER,
    ])
    assert main() == 0
    text = capsys.readouterr().out
    assert "PASS" in text
    assert "live federation" in text
    assert "synthetic-public-key" not in text
    assert ISSUER not in text


def test_untrusted_metadata_fails_before_key_acceptance(tmp_path, monkeypatch, capsys):
    discovery = tmp_path / "public-discovery.json"
    keys = tmp_path / "public-jwks.json"
    metadata = public_metadata()
    metadata["jwks_uri"] = "https://attacker.example.test/jwks"
    discovery.write_text(json.dumps(metadata), encoding="utf-8")
    keys.write_text(json.dumps(public_keys()), encoding="utf-8")
    monkeypatch.setattr(sys, "argv", [
        "sec005-keycloak-preflight", "--metadata-file", str(discovery),
        "--jwks-file", str(keys), "--issuer", ISSUER,
    ])
    assert main() == 1
    output = capsys.readouterr().out
    assert "FAIL" in output
    assert ISSUER not in output
    assert "synthetic-public-key" not in output
