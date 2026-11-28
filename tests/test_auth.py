from app.authentication import hash_password, verify_password
from app.database import SessionLocal
from app.models import User
from tests.conftest import PASSWORD


def test_password_hashing_uses_argon2id_and_verifies():
    h = hash_password("Secret123")
    assert h.startswith("$argon2id$") and "Secret123" not in h
    assert verify_password(h, "Secret123")
    assert not verify_password(h, "secret123")
    assert not verify_password("not-a-hash", "x")


def test_register_login_logout_me(client):
    r = client.post("/api/auth/register", json={"username": "Sara", "password": PASSWORD, "role": "student",
                                                 "full_name": "Sara A", "department": "Cyber Security"})
    assert r.status_code == 201 and r.json()["username"] == "sara"
    with SessionLocal() as db:
        u = db.query(User).filter_by(username="sara").one()
        assert u.password_hash.startswith("$argon2id$") and PASSWORD not in u.password_hash
    assert client.get("/api/auth/me").json()["role"] == "student"
    assert client.post("/api/auth/logout").status_code == 200
    assert client.get("/api/auth/me").status_code == 401
    assert client.post("/api/auth/login", json={"username": "SARA", "password": PASSWORD}).status_code == 200
    assert client.get("/api/auth/me").status_code == 200


def test_register_validation_and_duplicates(client):
    base = {"username": "bob_1", "password": PASSWORD, "role": "student", "full_name": "Bob B", "department": "Law"}
    assert client.post("/api/auth/register", json={**base, "password": "short1"}).status_code == 422
    assert client.post("/api/auth/register", json={**base, "password": "onlyletters"}).status_code == 422
    assert client.post("/api/auth/register", json={**base, "username": "a b"}).status_code == 422
    assert client.post("/api/auth/register", json={**base, "role": "admin"}).status_code == 422
    assert client.post("/api/auth/register", json={**base, "department": "Nope"}).status_code == 422
    assert client.post("/api/auth/register", json=base).status_code == 201
    assert client.post("/api/auth/register", json=base).status_code == 409


def test_wrong_password_and_rate_limit(client, make_user):
    make_user("carol")
    for _ in range(5):
        assert client.post("/api/auth/login", json={"username": "carol", "password": "Wrong1234"}).status_code == 401
    assert client.post("/api/auth/login", json={"username": "carol", "password": PASSWORD}).status_code == 429


def test_private_routes_require_login_and_roles(client, make_user):
    assert client.get("/api/users").status_code == 401
    assert client.get("/api/conversations").status_code == 401
    assert client.get("/dashboard", follow_redirects=False).status_code == 303
    s, _ = make_user("stu1", "student")
    assert s.get("/api/voice/saved").status_code == 403  # professors only
    assert s.get("/dashboard").status_code == 200


def test_user_search_and_role_rules(make_user):
    s, su = make_user("stu1", "student")
    p, pu = make_user("prof1", "professor", "Cyber Security")
    assert [u["id"] for u in s.get("/api/users?role=professor&q=cyber").json()] == [pu["id"]]
    assert all(u["role"] == "student" for u in p.get("/api/users?role=professor").json())  # professors see students only
    assert s.get(f"/api/users/{pu['id']}").json()["username"] == "prof1"
    assert "password_hash" not in s.get(f"/api/users/{pu['id']}").text
