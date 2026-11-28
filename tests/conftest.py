import base64
import os
import secrets
import tempfile

_TMP = tempfile.mkdtemp(prefix="unicrypt-test-")
os.environ.update({
    "APP_ENV": "testing",
    "DATABASE_URL": f"sqlite:///{_TMP}/test.db",
    "UPLOAD_DIR": f"{_TMP}/uploads",
    "SECRET_KEY": secrets.token_urlsafe(48),
    "MESSAGE_MASTER_KEY": base64.b64encode(secrets.token_bytes(32)).decode(),
    "SEED_DEMO_DATA": "false",
    "AUTO_CREATE_TABLES": "true",
    "PROFESSOR_INVITE_CODE": "",
})

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app import authentication  # noqa: E402
from app.database import Base, engine  # noqa: E402
from app.main import app  # noqa: E402

PASSWORD = "Str0ngPass1"


@pytest.fixture()
def client():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    authentication.login_limiter._fails.clear()
    with TestClient(app) as c:
        yield c


@pytest.fixture()
def make_user(client):
    """Return a function that registers a user and returns (TestClient logged in, user dict)."""
    clients = []

    def _make(username, role="student", department="Computer Science"):
        c = TestClient(app)
        r = c.post("/api/auth/register", json={
            "username": username, "password": PASSWORD, "role": role,
            "full_name": username.title(), "department": department})
        assert r.status_code == 201, r.text
        clients.append(c)
        return c, r.json()

    yield _make
    for c in clients:
        c.close()


@pytest.fixture()
def pair(make_user):
    """A student and a professor with a conversation between them."""
    s, su = make_user("alice", "student")
    p, pu = make_user("drbob", "professor")
    r = s.post("/api/conversations", json={"user_id": pu["id"]})
    assert r.status_code == 201, r.text
    return {"s": s, "p": p, "su": su, "pu": pu, "cid": r.json()["id"]}
