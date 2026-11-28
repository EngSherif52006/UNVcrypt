"""Voice messages: recorded in the browser (MediaRecorder), stored encrypted with AES-GCM.

* mode=server: the server encrypts the audio (key from MESSAGE_MASTER_KEY) and decrypts it
  for authorised participants.
* mode=e2e: the browser already encrypted the audio; the server stores the opaque blob
  (ciphertext || tag) and returns it unchanged for the recipient's browser to decrypt.
Professor voice profile: recordings are saved only with explicit consent and can be deleted.
"""
import base64
import uuid
from pathlib import Path

from fastapi import APIRouter, Depends, File, Form, HTTPException, Response, UploadFile
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel
from sqlalchemy.orm import Session

from .. import chat, secure_store
from ..authentication import get_current_user, require_role
from ..config import settings
from ..database import get_db
from ..models import SavedVoice, User, VoiceMessage, iso
from ..schemas import b64

router = APIRouter(prefix="/api/voice", tags=["voice"])
ALLOWED_MIME = {"audio/webm", "audio/ogg", "audio/mp4", "audio/mpeg", "audio/wav", "audio/x-wav", "video/webm"}
VOICE_DIR = lambda: settings.upload_dir / "voice"  # noqa: E731


def looks_like_audio(d: bytes) -> bool:
    return (d[:4] == b"\x1a\x45\xdf\xa3" or d[:4] == b"OggS" or d[4:8] == b"ftyp"
            or (d[:4] == b"RIFF" and d[8:12] == b"WAVE") or d[:3] == b"ID3" or d[:2] in (b"\xff\xfb", b"\xff\xf3", b"\xff\xf2"))


def _mime(value: str) -> str:
    base = (value or "audio/webm").split(";")[0].strip().lower()
    if base not in ALLOWED_MIME:
        raise HTTPException(status_code=415, detail="Unsupported audio type")
    return base


async def _read_upload(file: UploadFile) -> bytes:
    data = await file.read(settings.max_voice_bytes + 1)
    if len(data) > settings.max_voice_bytes:
        raise HTTPException(status_code=413, detail="Voice file is too large")
    if not data:
        raise HTTPException(status_code=400, detail="Empty file")
    return data


def _store_voice(db: Session, me: User, conversation_id: int, data: bytes, mode: str, nonce_b64: str | None, mime: str):
    conv = chat.get_conversation(db, conversation_id, me)
    chat.ensure_can_send(db, me, conv)
    if mode == "server":
        ct, nonce, tag = secure_store.seal("voice", data, chat.voice_aad(conv.id, me.id))
        blob, nonce_s, algo = ct + tag, chat.b64e(nonce), chat.ALGO_SERVER
    else:
        if not nonce_b64 or len(data) < secure_store.TAG_LEN + 1:
            raise HTTPException(status_code=400, detail="nonce and encrypted data are required for e2e voice")
        b64(nonce_b64, 12, "nonce")
        blob, nonce_s, algo = data, nonce_b64, chat.ALGO_E2E
    name = f"{uuid.uuid4().hex}.enc"
    (VOICE_DIR() / name).write_bytes(blob)
    v = VoiceMessage(conversation_id=conv.id, sender_id=me.id, encrypted_file_path=name, nonce=nonce_s,
                     algorithm=algo, mime_type=mime, size=len(blob))
    db.add(v)
    db.commit()
    db.refresh(v)
    info = {"conversation_id": conv.id, "recipient_id": conv.other_id(me.id), "sender_name": me.full_name or me.username}
    return info, chat.voice_to_dict(v)


@router.post("/upload", status_code=201)
async def upload_voice(
    conversation_id: int = Form(...), mode: str = Form("server"), nonce: str | None = Form(None),
    mime_type: str = Form("audio/webm"), file: UploadFile = File(...),
    me: User = Depends(get_current_user), db: Session = Depends(get_db),
):
    if mode not in ("server", "e2e"):
        raise HTTPException(status_code=400, detail="Invalid mode")
    mime = _mime(mime_type)
    data = await _read_upload(file)
    if mode == "server" and not looks_like_audio(data):
        raise HTTPException(status_code=415, detail="File does not look like audio")
    info, item = await run_in_threadpool(_store_voice, db, me, conversation_id, data, mode, nonce, mime)
    await chat.push_item(info, item, me.id)
    return item


@router.get("/inbox")
def inbox(me: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return chat.voice_inbox(db, me)


# ---------------------------------------------------------------- professor voice profile
class SendSaved(BaseModel):
    conversation_id: int


def _saved_aad(professor_id: int) -> bytes:
    return f"saved:{professor_id}".encode()


def _saved_dict(s: SavedVoice) -> dict:
    return {"id": s.id, "title": s.title, "size": s.size, "mime_type": s.mime_type,
            "consent_given": s.consent_given, "source": s.source, "created_at": iso(s.created_at)}


def _own_saved(db: Session, me: User, saved_id: int) -> SavedVoice:
    s = db.get(SavedVoice, saved_id)
    if s is None or s.professor_id != me.id:
        raise HTTPException(status_code=404, detail="Saved voice not found")
    return s


def _read_saved(s: SavedVoice) -> bytes:
    blob = (VOICE_DIR() / s.encrypted_file_path).read_bytes()
    try:
        return secure_store.unseal("voice", blob[:-16], base64.b64decode(s.nonce), blob[-16:], _saved_aad(s.professor_id))
    except secure_store.IntegrityError:
        raise HTTPException(status_code=409, detail="Voice file failed its integrity check")


@router.post("/saved", status_code=201)
async def save_voice(
    title: str = Form(..., min_length=1, max_length=100), consent: bool = Form(False),
    mime_type: str = Form("audio/webm"), file: UploadFile = File(...),
    me: User = Depends(require_role("professor")), db: Session = Depends(get_db),
):
    if not consent:
        raise HTTPException(status_code=400, detail="Explicit consent is required before your voice recording is saved")
    mime = _mime(mime_type)
    data = await _read_upload(file)
    if not looks_like_audio(data):
        raise HTTPException(status_code=415, detail="File does not look like audio")
    ct, nonce, tag = secure_store.seal("voice", data, _saved_aad(me.id))
    name = f"{uuid.uuid4().hex}.enc"
    (VOICE_DIR() / name).write_bytes(ct + tag)
    s = SavedVoice(professor_id=me.id, title=title.strip(), encrypted_file_path=name, nonce=chat.b64e(nonce),
                   mime_type=mime, size=len(data), consent_given=True, source="real_recording")
    db.add(s)
    db.commit()
    return _saved_dict(s)


@router.get("/saved")
def list_saved(me: User = Depends(require_role("professor")), db: Session = Depends(get_db)):
    rows = db.query(SavedVoice).filter(SavedVoice.professor_id == me.id).order_by(SavedVoice.created_at.desc()).all()
    return [_saved_dict(s) for s in rows]


@router.get("/saved/{saved_id}/audio")
def saved_audio(saved_id: int, me: User = Depends(require_role("professor")), db: Session = Depends(get_db)):
    s = _own_saved(db, me, saved_id)
    return Response(_read_saved(s), media_type=s.mime_type, headers={"Cache-Control": "private, no-store"})


@router.delete("/saved/{saved_id}")
def delete_saved(saved_id: int, me: User = Depends(require_role("professor")), db: Session = Depends(get_db)):
    s = _own_saved(db, me, saved_id)
    (VOICE_DIR() / s.encrypted_file_path).unlink(missing_ok=True)
    db.delete(s)
    db.commit()
    return {"ok": True}


@router.post("/saved/{saved_id}/send", status_code=201)
async def send_saved(saved_id: int, payload: SendSaved, me: User = Depends(require_role("professor")), db: Session = Depends(get_db)):
    s = _own_saved(db, me, saved_id)
    if not s.consent_given:
        raise HTTPException(status_code=403, detail="No consent recorded for this recording")
    data = await run_in_threadpool(_read_saved, s)
    info, item = await run_in_threadpool(_store_voice, db, me, payload.conversation_id, data, "server", None, s.mime_type)
    await chat.push_item(info, item, me.id)
    return item


# ---------------------------------------------------------------- playback (keep last: /{id})
@router.get("/{voice_id}")
def get_voice(voice_id: int, me: User = Depends(get_current_user), db: Session = Depends(get_db)):
    v = db.get(VoiceMessage, voice_id)
    if v is None:
        raise HTTPException(status_code=404, detail="Voice message not found")
    chat.get_conversation(db, v.conversation_id, me)  # 403 for non-participants
    path: Path = VOICE_DIR() / v.encrypted_file_path
    if not path.exists():
        raise HTTPException(status_code=404, detail="Voice file missing")
    blob = path.read_bytes()
    headers = {"Cache-Control": "private, no-store", "X-Voice-Mode": "e2e" if v.algorithm == chat.ALGO_E2E else "server"}
    if v.algorithm == chat.ALGO_E2E:
        headers.update({"X-Voice-Nonce": v.nonce, "X-Voice-Mime": v.mime_type})
        return Response(blob, media_type="application/octet-stream", headers=headers)
    try:
        audio = secure_store.unseal("voice", blob[:-16], base64.b64decode(v.nonce), blob[-16:],
                                    chat.voice_aad(v.conversation_id, v.sender_id))
    except secure_store.IntegrityError:
        raise HTTPException(status_code=409, detail="Voice file failed its integrity check")
    return Response(audio, media_type=v.mime_type, headers=headers)
