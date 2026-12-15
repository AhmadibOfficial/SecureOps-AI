"""Operator-approved, fail-closed signing-key revision management.

No HTTP mutation endpoint and no token-derived network discovery.
"""
from dataclasses import dataclass
import hashlib
import hmac
from threading import RLock

from .identity import OIDCVerifier


@dataclass(frozen=True)
class KeyRevision:
    generation: int
    fingerprint: str
    key_ids: tuple[str, ...]


class ControlledKeyRotation:
    """Compare-and-swap public key rotation within a single application process."""

    def __init__(self, verifier: OIDCVerifier, initial_jwks_json: str, generation: int = 1):
        if type(generation) is not int or generation < 1:
            raise ValueError("Invalid initial signing-key generation")
        original_keys = verifier._approved_public_keys(initial_jwks_json)
        if (set(original_keys) != set(verifier.keys)
                or any(original_keys[kid].public_numbers()
                       != verifier.keys[kid].public_numbers()
                       for kid in original_keys)):
            raise ValueError("Signing-key material does not match verifier")
        self.verifier = verifier
        self._generation = generation
        self._fingerprint = self.fingerprint(initial_jwks_json)
        self._lock = RLock()

    @staticmethod
    def fingerprint(jwks_json: str) -> str:
        if not isinstance(jwks_json, str) or len(jwks_json) > 20000:
            raise ValueError("Invalid signing-key manifest")
        return hashlib.sha256(jwks_json.encode("utf-8")).hexdigest()

    def snapshot(self) -> KeyRevision:
        with self._lock:
            return KeyRevision(
                generation=self._generation,
                fingerprint=self._fingerprint,
                key_ids=tuple(sorted(self.verifier.keys)),
            )

    def apply_approved_revision(
        self, jwks_json: str, *, expected_generation: int,
        next_generation: int, approved_sha256: str,
        allow_retirement: bool = False,
    ) -> KeyRevision:
        """An operator must verify the manifest digest out of band first."""
        if (type(expected_generation) is not int
                or type(next_generation) is not int
                or next_generation != expected_generation + 1):
            raise ValueError("Non-sequential signing-key revision")
        if not isinstance(approved_sha256, str) or len(approved_sha256) != 64:
            raise ValueError("Invalid approved signing-key fingerprint")
        digest = self.fingerprint(jwks_json)
        if not hmac.compare_digest(digest, approved_sha256.lower()):
            raise ValueError("Signing-key manifest fingerprint mismatch")
        approved_keys = self.verifier._approved_public_keys(jwks_json)
        with self._lock:
            if self._generation != expected_generation:
                raise ValueError("Signing-key revision conflict")
            current = set(self.verifier.keys)
            incoming = set(approved_keys)
            for kid in current.intersection(incoming):
                if (self.verifier.keys[kid].public_numbers()
                        != approved_keys[kid].public_numbers()):
                    raise ValueError("Signing-key identifier cannot be reused for new key material")
            if not allow_retirement and not current.issubset(incoming):
                raise ValueError("Signing-key removal requires retirement approval")
            if digest == self._fingerprint:
                raise ValueError("Signing-key revision contains no change")
            self.verifier.keys = approved_keys
            self._generation = next_generation
            self._fingerprint = digest
            return KeyRevision(next_generation, digest, tuple(sorted(incoming)))
