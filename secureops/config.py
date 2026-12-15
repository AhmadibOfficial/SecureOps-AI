"""Fail-closed configuration: no default valid API key."""
from dataclasses import dataclass, field
import ipaddress
import json
import os
from urllib.parse import urlsplit


@dataclass(frozen=True)
class Principal:
    tenant_id: str
    user_id: str
    role: str


@dataclass(frozen=True)
class Settings:
    db_path: str
    auth_keys: dict[str, Principal]
    openai_key: str = field(default="", repr=False)
    model: str = "gpt-4.1-mini"
    mcp_url: str = ""
    environment: str = "development"
    oidc_issuer: str = ""
    oidc_audience: str = ""
    oidc_jwks_json: str = ""
    redis_url: str = field(default="", repr=False)
    oidc_authorization_endpoint: str = ""
    oidc_token_endpoint: str = ""
    oidc_client_id: str = ""
    oidc_callback_uri: str = ""
    oidc_browser_flow_secret: str = field(default="", repr=False)


def validate_mcp_url(url: str) -> None:
    if not url:
        return
    parsed = urlsplit(url)
    if parsed.scheme != "http" or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("MCP must be a local HTTP endpoint without credentials or query parameters")
    host = parsed.hostname
    if not host:
        raise ValueError("Invalid MCP host")
    if host != "localhost":
        try:
            if not ipaddress.ip_address(host).is_loopback:
                raise ValueError("MCP endpoint must be loopback only")
        except ValueError as exc:
            raise ValueError("MCP endpoint must be loopback only") from exc
    if parsed.path != "/mcp" or parsed.port != 8765:
        raise ValueError("MCP endpoint must use the approved loopback port 8765 and /mcp path")


def load_settings() -> Settings:
    raw = os.getenv("APP_API_KEYS_JSON", "{}")
    payload = json.loads(raw)
    if not isinstance(payload, dict):
        raise ValueError("APP_API_KEYS_JSON must be an object")
    keys = {}
    for token, entry in payload.items():
        if not isinstance(token, str) or len(token) < 24 or token == "REPLACE_WITH_RANDOM_TOKEN":
            raise ValueError("API keys must be random secrets of at least 24 characters")
        if not isinstance(entry, dict) or set(entry) != {"tenant_id", "user_id", "role"}:
            raise ValueError("Each principal needs tenant_id, user_id, role")
        if entry["role"] not in {"admin", "reader"}:
            raise ValueError("Only admin or reader roles are supported")
        for field in ("tenant_id", "user_id"):
            val = entry[field]
            if not isinstance(val, str) or not (1 <= len(val) <= 64) or not all(c.isalnum() or c in "_-" for c in val):
                raise ValueError(f"Invalid {field}")
        keys[token] = Principal(**entry)
    mcp = os.getenv("MCP_URL", "").strip()
    validate_mcp_url(mcp)
    environment = os.getenv("APP_ENV", "development")
    if environment not in {"development", "staging", "production"}:
        raise ValueError("Unknown deployment environment")
    oidc_issuer = os.getenv("OIDC_ISSUER", "").strip()
    oidc_audience = os.getenv("OIDC_AUDIENCE", "").strip()
    oidc_jwks_json = os.getenv("OIDC_JWKS_JSON", "").strip()
    if environment != "development" and not (oidc_issuer and oidc_audience and oidc_jwks_json):
        raise ValueError("Production requires verified OIDC provider settings")
    if any((oidc_issuer, oidc_audience, oidc_jwks_json)) and not all((oidc_issuer, oidc_audience, oidc_jwks_json)):
        raise ValueError("Incomplete OIDC provider configuration")
    flow_values = (
        os.getenv("OIDC_AUTHORIZATION_ENDPOINT", "").strip(),
        os.getenv("OIDC_TOKEN_ENDPOINT", "").strip(),
        os.getenv("OIDC_CLIENT_ID", "").strip(),
        os.getenv("OIDC_CALLBACK_URI", "").strip(),
        os.getenv("OIDC_BROWSER_FLOW_SECRET", "").strip(),
    )
    if any(flow_values) and not all(flow_values):
        raise ValueError("Incomplete OIDC browser federation configuration")
    if all(flow_values) and not all((oidc_issuer, oidc_audience, oidc_jwks_json)):
        raise ValueError("Browser federation requires OIDC verifier configuration")
    redis_url = os.getenv("REDIS_URL", "").strip()
    if environment != "development" and not redis_url:
        raise ValueError("Non-development environments require centralized quotas")
    return Settings(
        db_path=os.getenv("APP_DB_PATH", "./data/secureops.db"),
        auth_keys=keys,
        openai_key=os.getenv("OPENAI_API_KEY", "").strip(),
        model=os.getenv("OPENAI_MODEL", "gpt-4.1-mini"),
        mcp_url=mcp,
        environment=environment,
        oidc_issuer=oidc_issuer,
        oidc_audience=oidc_audience,
        oidc_jwks_json=oidc_jwks_json,
        redis_url=redis_url,
        oidc_authorization_endpoint=flow_values[0],
        oidc_token_endpoint=flow_values[1],
        oidc_client_id=flow_values[2],
        oidc_callback_uri=flow_values[3],
        oidc_browser_flow_secret=flow_values[4],
    )
