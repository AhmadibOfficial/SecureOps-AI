"""Generate a local development admin key; never overwrite existing .env."""
from pathlib import Path
import json
import os
import secrets


def main():
    target = Path(".env")
    if target.exists():
        raise SystemExit("Refusing to overwrite existing .env")
    token = secrets.token_urlsafe(32)
    entries = {token: {"tenant_id": "demo-org", "user_id": "owner", "role": "admin"}}
    contents = (
        f"APP_API_KEYS_JSON='{json.dumps(entries)}'\n"
        "APP_ENV=development\n"
        "APP_DB_PATH=./data/secureops.db\n"
        "OPENAI_API_KEY=\n"
        "OPENAI_MODEL=gpt-4.1-mini\n"
        "MCP_URL=\n"
    )
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(contents)
    print("Local credentials created in .env (mode 0600).")
    print("Your development X-API-Key:", token)
    print("Keep it private. Never commit or share it.")


if __name__ == "__main__":
    main()
