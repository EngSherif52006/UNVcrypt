import base64
import os

from app.database import SessionLocal
from app.models import Message


def _e2e_payload(cid):
    return {"conversation_id": cid, "mode": "e2e",
            "ciphertext": base64.b64encode(os.urandom(20)).decode(),
            "nonce": base64.b64encode(os.urandom(12)).decode(),
            "tag": base64.b64encode(os.urandom(16)).decode()}


def test_conversation_rules(make_user):
    s1, u1 = make_user("stu1", "student")
    s2, u2 = make_user("stu2", "student")
    p1, up1 = make_user("prof1", "professor")
    p2, up2 = make_user("prof2", "professor")
    a = s1.post("/api/conversations", json={"user_id": up1["id"]}).json()
    assert s1.post("/api/conversations", json={"user_id": up1["id"]}).json()["id"] == a["id"]  # no duplicates
    assert p1.post("/api/conversations", json={"user_id": u1["id"]}).json()["id"] == a["id"]
    assert s1.post("/api/conversations", json={"user_id": u2["id"]}).status_code == 201  # student-student
    assert p1.post("/api/conversations", json={"user_id": up2["id"]}).status_code == 400  # professor-professor
    assert s1.post("/api/conversations", json={"user_id": u1["id"]}).status_code == 400
    assert s1.post("/api/conversations", json={"user_id": 9999}).status_code == 404


def test_server_mode_message_is_stored_encrypted(pair):
    r = pair["s"].post("/api/messages", json={"conversation_id": pair["cid"], "mode": "server", "content": "Hello professor"})
    assert r.status_code == 201
    assert r.json()["content"] == "Hello professor"
    with SessionLocal() as db:
        m = db.query(Message).one()
        assert "Hello professor" not in m.encrypted_content
        assert m.algorithm == "AES-256-GCM-SERVER" and m.nonce and m.authentication_tag
    history = pair["p"].get(f"/api/messages/{pair['cid']}").json()["items"]
    assert [i["content"] for i in history] == ["Hello professor"] and history[0]["integrity_ok"] is True


def test_nonce_is_unique_per_message(pair):
    for _ in range(3):
        pair["s"].post("/api/messages", json={"conversation_id": pair["cid"], "content": "same text"})
    with SessionLocal() as db:
        rows = db.query(Message).all()
        assert len({m.nonce for m in rows}) == 3 and len({m.encrypted_content for m in rows}) == 3


def test_tampered_database_row_is_rejected(pair):
    pair["s"].post("/api/messages", json={"conversation_id": pair["cid"], "content": "original"})
    with SessionLocal() as db:
        m = db.query(Message).one()
        raw = bytearray(base64.b64decode(m.encrypted_content)); raw[0] ^= 1
        m.encrypted_content = base64.b64encode(bytes(raw)).decode()
        db.commit()
    item = pair["p"].get(f"/api/messages/{pair['cid']}").json()["items"][0]
    assert item["integrity_ok"] is False and item["content"] is None


def test_e2e_message_server_stores_opaque_blob(pair):
    payload = _e2e_payload(pair["cid"])
    item = pair["s"].post("/api/messages", json=payload).json()
    assert item["e2e"] is True and "content" not in item
    assert item["stored_ciphertext"] == payload["ciphertext"] and item["tag"] == payload["tag"]


def test_e2e_payload_validation(pair):
    bad = _e2e_payload(pair["cid"])
    assert pair["s"].post("/api/messages", json={**bad, "nonce": base64.b64encode(b"short").decode()}).status_code == 422
    assert pair["s"].post("/api/messages", json={**bad, "tag": "***"}).status_code == 422
    assert pair["s"].post("/api/messages", json={"conversation_id": pair["cid"], "mode": "e2e"}).status_code == 422
    assert pair["s"].post("/api/messages", json={"conversation_id": pair["cid"], "content": "   "}).status_code == 422


def test_unauthorized_conversation_access(pair, make_user):
    outsider, _ = make_user("eve", "student")
    cid = pair["cid"]
    assert outsider.get(f"/api/messages/{cid}").status_code == 403
    assert outsider.post("/api/messages", json={"conversation_id": cid, "content": "hi"}).status_code == 403
    assert outsider.post(f"/api/messages/{cid}/read").status_code == 403
    assert outsider.get("/api/conversations").json() == []
    assert pair["s"].get("/api/messages/9999").status_code == 404


def test_read_receipts_and_unread_counts(pair):
    pair["s"].post("/api/messages", json={"conversation_id": pair["cid"], "content": "ping"})
    assert pair["p"].get("/api/conversations").json()[0]["unread"] == 1
    assert pair["p"].post(f"/api/messages/{pair['cid']}/read").json()["message_ids"]
    assert pair["p"].get("/api/conversations").json()[0]["unread"] == 0
    assert pair["s"].get(f"/api/messages/{pair['cid']}").json()["items"][0]["status"] == "read"


def test_professor_can_pause_new_messages(pair):
    assert pair["p"].patch("/api/users/me", json={"accepts_messages": False}).status_code == 200
    r = pair["s"].post("/api/messages", json={"conversation_id": pair["cid"], "content": "hello?"})
    assert r.status_code == 403
    assert pair["p"].post("/api/messages", json={"conversation_id": pair["cid"], "content": "I can still reply"}).status_code == 201


def test_key_directory_never_accepts_private_keys(pair):
    jwk = {"kty": "EC", "crv": "P-256", "x": "a" * 43, "y": "b" * 43}
    body = {"public_key": jwk, "encrypted_private_key": base64.b64encode(os.urandom(100)).decode(),
            "kdf_salt": base64.b64encode(os.urandom(16)).decode(), "kdf_iterations": 310000,
            "wrap_nonce": base64.b64encode(os.urandom(12)).decode()}
    assert pair["s"].put("/api/keys/me", json={**body, "public_key": {**jwk, "d": "x" * 43}}).status_code == 422
    assert pair["s"].put("/api/keys/me", json=body).status_code == 200
    assert pair["s"].put("/api/keys/me", json=body).status_code == 409
    pub = pair["p"].get(f"/api/keys/{pair['su']['id']}").json()
    assert "encrypted_private_key" not in pub and pub["public_key"]["x"] == jwk["x"]
    assert pair["p"].get(f"/api/keys/{pair['pu']['id']}").status_code == 404
