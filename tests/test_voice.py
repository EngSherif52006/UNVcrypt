import base64
import os

from app.config import settings
from app.database import SessionLocal
from app.models import SavedVoice, VoiceMessage

WEBM = b"\x1a\x45\xdf\xa3" + b"fake-opus-audio-payload" * 20


def _upload(c, cid, **extra):
    data = {"conversation_id": str(cid), "mode": "server", "mime_type": "audio/webm;codecs=opus", **extra}
    return c.post("/api/voice/upload", data=data, files={"file": ("v.webm", WEBM, "audio/webm")})


def test_voice_is_encrypted_on_disk_and_decrypted_for_participants(pair, make_user):
    r = _upload(pair["s"], pair["cid"])
    assert r.status_code == 201
    vid = r.json()["id"]
    with SessionLocal() as db:
        v = db.get(VoiceMessage, vid)
        blob = (settings.upload_dir / "voice" / v.encrypted_file_path).read_bytes()
        assert b"fake-opus-audio-payload" not in blob and v.nonce
    got = pair["p"].get(f"/api/voice/{vid}")
    assert got.status_code == 200 and got.content == WEBM and got.headers["x-voice-mode"] == "server"
    outsider, _ = make_user("eve", "student")
    assert outsider.get(f"/api/voice/{vid}").status_code == 403
    assert pair["p"].get("/api/voice/99999").status_code == 404
    kinds = [i["kind"] for i in pair["p"].get(f"/api/messages/{pair['cid']}").json()["items"]]
    assert kinds == ["voice"]


def test_voice_integrity_failure_is_detected(pair):
    vid = _upload(pair["s"], pair["cid"]).json()["id"]
    with SessionLocal() as db:
        v = db.get(VoiceMessage, vid)
        path = settings.upload_dir / "voice" / v.encrypted_file_path
        raw = bytearray(path.read_bytes()); raw[5] ^= 1; path.write_bytes(bytes(raw))
    assert pair["p"].get(f"/api/voice/{vid}").status_code == 409


def test_voice_upload_validation(pair):
    c, cid = pair["s"], pair["cid"]
    assert c.post("/api/voice/upload", data={"conversation_id": str(cid), "mode": "server", "mime_type": "audio/webm"},
                  files={"file": ("x.webm", b"<html>not audio</html>", "audio/webm")}).status_code == 415
    assert c.post("/api/voice/upload", data={"conversation_id": str(cid), "mode": "server", "mime_type": "text/html"},
                  files={"file": ("x.webm", WEBM, "audio/webm")}).status_code == 415
    assert c.post("/api/voice/upload", data={"conversation_id": str(cid), "mode": "e2e", "mime_type": "audio/webm"},
                  files={"file": ("x", os.urandom(50), "application/octet-stream")}).status_code == 400  # no nonce


def test_e2e_voice_blob_is_stored_unchanged(pair):
    blob, nonce = os.urandom(300), base64.b64encode(os.urandom(12)).decode()
    r = pair["s"].post("/api/voice/upload", data={"conversation_id": str(pair["cid"]), "mode": "e2e", "nonce": nonce, "mime_type": "audio/webm"},
                       files={"file": ("v.enc", blob, "application/octet-stream")})
    assert r.status_code == 201 and r.json()["e2e"] is True
    got = pair["p"].get(f"/api/voice/{r.json()['id']}")
    assert got.content == blob and got.headers["x-voice-nonce"] == nonce and got.headers["x-voice-mode"] == "e2e"


def test_professor_voice_profile_requires_consent_and_can_delete(pair):
    p = pair["p"]
    files = {"file": ("v.webm", WEBM, "audio/webm")}
    assert p.post("/api/voice/saved", data={"title": "Welcome", "consent": "false", "mime_type": "audio/webm"}, files=files).status_code == 400
    r = p.post("/api/voice/saved", data={"title": "Welcome", "consent": "true", "mime_type": "audio/webm"}, files=files)
    assert r.status_code == 201 and r.json()["source"] == "real_recording"
    sid = r.json()["id"]
    assert p.get(f"/api/voice/saved/{sid}/audio").content == WEBM
    assert pair["s"].get("/api/voice/saved").status_code == 403
    sent = p.post(f"/api/voice/saved/{sid}/send", json={"conversation_id": pair["cid"]})
    assert sent.status_code == 201
    assert pair["s"].get(f"/api/voice/{sent.json()['id']}").content == WEBM
    assert p.delete(f"/api/voice/saved/{sid}").status_code == 200
    with SessionLocal() as db:
        assert db.query(SavedVoice).count() == 0
    assert p.get(f"/api/voice/saved/{sid}/audio").status_code == 404


def test_encryption_lab_api(pair):
    c = pair["s"]
    r = c.post("/api/encryption/encrypt", json={"algorithm": "caesar", "plaintext": "abc", "key": "3"})
    assert r.json()["ciphertext"] == "def"
    assert c.post("/api/encryption/decrypt", json={"algorithm": "caesar", "ciphertext": "def", "key": "3"}).json()["plaintext"] == "abc"
    assert c.post("/api/encryption/encrypt", json={"algorithm": "caesar", "plaintext": "abc", "key": "x"}).status_code == 400
    assert c.post("/api/encryption/decrypt", json={"algorithm": "aes", "ciphertext": "AAAA", "key": "k"}).status_code == 400
    assert len(c.post("/api/encryption/compare", json={"repeats": 2}).json()) == 7
    assert len(c.get("/api/encryption/algorithms").json()) == 7


def test_health_and_pages(client):
    assert client.get("/health").json() == {"status": "ok", "database": True}
    for path in ("/", "/login", "/register", "/security"):
        assert client.get(path).status_code == 200
    h = client.get("/").headers
    assert "default-src 'self'" in h["content-security-policy"] and h["x-content-type-options"] == "nosniff"
