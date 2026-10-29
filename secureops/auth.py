"""Constant-time API key lookup; never accept tenant/user from request body."""
import hashlib
import hmac
from fastapi import HTTPException, status
from .config import Principal, Settings


def resolve_key(settings: Settings, supplied: str | None) -> Principal:
    if not supplied:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing X-API-Key")
    supplied_digest = hashlib.sha256(supplied.encode()).digest()
    found = None
    for secret, principal in settings.auth_keys.items():
        if hmac.compare_digest(supplied_digest, hashlib.sha256(secret.encode()).digest()):
            found = principal
    if found is None:
        raise HTTPException(status_code=401, detail="Invalid API key")
    return found
