import secrets
import pytest
from fastapi.testclient import TestClient
from secureops.api import create_app
from secureops.config import Principal, Settings


@pytest.fixture
def ctx(tmp_path):
    admin_key = "admin_" + secrets.token_urlsafe(32)
    reader_key = "reader_" + secrets.token_urlsafe(32)
    other_key = "other_" + secrets.token_urlsafe(32)
    settings = Settings(
        db_path=str(tmp_path / "test.db"),
        auth_keys={
            admin_key: Principal("alpha", "owner", "admin"),
            reader_key: Principal("alpha", "reader", "reader"),
            other_key: Principal("beta", "outsider", "admin"),
        },
    )
    client = TestClient(create_app(settings))
    with client:
        yield client, admin_key, reader_key, other_key


def headers(token):
    return {"X-API-Key": token}
