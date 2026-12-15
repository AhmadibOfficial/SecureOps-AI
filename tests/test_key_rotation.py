"""Synthetic old/new signing-key overlap, retirement, and rollback cases."""
import base64
import json
import time
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from secureops.config import Settings
from secureops.identity import OIDCVerifier, IdentityRejected
from secureops.rotation import ControlledKeyRotation


def jwk(key, kid):
    numbers = key.public_key().public_numbers()
    def b64(number):
        raw = number.to_bytes((number.bit_length() + 7) // 8, "big")
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")
    return {"kty": "RSA", "alg": "RS256", "use": "sig", "kid": kid,
            "n": b64(numbers.n), "e": b64(numbers.e)}


def token(key, kid):
    now = int(time.time())
    return jwt.encode({
        "iss": "https://identity.example.test/", "aud": "secureops-api",
        "sub": "alice", "jti": "rotation-case", "iat": now,
        "nbf": now - 1, "exp": now + 180,
    }, key, algorithm="RS256", headers={"kid": kid})


def test_planned_overlap_then_explicit_retirement():
    old = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    new = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    initial = json.dumps({"keys": [jwk(old, "old")]}, sort_keys=True)
    overlap = json.dumps({"keys": [jwk(old, "old"), jwk(new, "new")]}, sort_keys=True)
    retirement = json.dumps({"keys": [jwk(new, "new")]}, sort_keys=True)
    verifier = OIDCVerifier(Settings(
        db_path="unused", auth_keys={}, oidc_issuer="https://identity.example.test/",
        oidc_audience="secureops-api", oidc_jwks_json=initial))
    controller = ControlledKeyRotation(verifier, initial)
    old_token, new_token = token(old, "old"), token(new, "new")
    verifier.verify(old_token)
    with pytest.raises(IdentityRejected):
        verifier.verify(new_token)
    with pytest.raises(ValueError):
        controller.apply_approved_revision(
            overlap, expected_generation=1, next_generation=2,
            approved_sha256="0" * 64)
    assert controller.snapshot().generation == 1
    controller.apply_approved_revision(
        overlap, expected_generation=1, next_generation=2,
        approved_sha256=controller.fingerprint(overlap))
    verifier.verify(old_token)
    verifier.verify(new_token)
    with pytest.raises(ValueError):
        controller.apply_approved_revision(
            retirement, expected_generation=2, next_generation=3,
            approved_sha256=controller.fingerprint(retirement))
    with pytest.raises(ValueError):
        controller.apply_approved_revision(
            retirement, expected_generation=1, next_generation=2,
            approved_sha256=controller.fingerprint(retirement),
            allow_retirement=True)
    controller.apply_approved_revision(
        retirement, expected_generation=2, next_generation=3,
        approved_sha256=controller.fingerprint(retirement),
        allow_retirement=True)
    verifier.verify(new_token)
    with pytest.raises(IdentityRejected):
        verifier.verify(old_token)


def test_invalid_bundle_preserves_existing_keys():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    initial = json.dumps({"keys": [jwk(key, "current")]})
    verifier = OIDCVerifier(Settings(
        db_path="unused", auth_keys={}, oidc_issuer="https://identity.example.test/",
        oidc_audience="secureops-api", oidc_jwks_json=initial))
    controller = ControlledKeyRotation(verifier, initial)
    malformed = json.dumps({"keys": [{"kty": "oct", "kid": "other", "k": "secret"}]})
    with pytest.raises(ValueError):
        controller.apply_approved_revision(
            malformed, expected_generation=1, next_generation=2,
            approved_sha256=controller.fingerprint(malformed))
    assert controller.snapshot().key_ids == ("current",)
    verifier.verify(token(key, "current"))


def test_same_kid_must_not_switch_public_key_material():
    original = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    replacement = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    initial = json.dumps({"keys": [jwk(original, "unchanged-id")]})
    colliding = json.dumps({"keys": [jwk(replacement, "unchanged-id")]})
    verifier = OIDCVerifier(Settings(
        db_path="unused", auth_keys={}, oidc_issuer="https://identity.example.test/",
        oidc_audience="secureops-api", oidc_jwks_json=initial))
    controller = ControlledKeyRotation(verifier, initial)
    with pytest.raises(ValueError):
        controller.apply_approved_revision(
            colliding, expected_generation=1, next_generation=2,
            approved_sha256=controller.fingerprint(colliding),
            allow_retirement=True)
    assert controller.snapshot().generation == 1
    verifier.verify(token(original, "unchanged-id"))


def test_initial_controller_refuses_same_kid_with_different_key():
    key_a = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key_b = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    initial = json.dumps({"keys": [jwk(key_a, "same-id")]})
    conflicting = json.dumps({"keys": [jwk(key_b, "same-id")]})
    verifier = OIDCVerifier(Settings(
        db_path="unused", auth_keys={}, oidc_issuer="https://identity.example.test/",
        oidc_audience="secureops-api", oidc_jwks_json=initial))
    with pytest.raises(ValueError):
        ControlledKeyRotation(verifier, conflicting)
    verifier.verify(token(key_a, "same-id"))
