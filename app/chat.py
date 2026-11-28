"""Chat service layer + the real-time WebSocket endpoint.

Two secure-chat modes are stored in the same table (``messages.algorithm``):

* AES-256-GCM-SERVER: the server encrypts with a master key from the environment
  (encryption at rest, TLS in transit). The server CAN read these messages.
* AES-256-GCM-E2E: the browser encrypts with a key derived by ECDH between the two users.
  The server only ever stores ciphertext, nonce and tag and CANNOT read them.
"""
from __future__ import annotations

import base64
import json
import logging
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from urllib.parse import urlparse

from fastapi import APIRouter, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.concurrency import run_in_threadpool
from pydantic import ValidationError
from sqlalchemy import or_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import secure_store
from .config import settings
from .database import session_scope
from .models import Conversation, Message, User, VoiceMessage, iso, utcnow
from .schemas import MessageIn
from .websocket_manager import manager

log = logging.getLogger("unicrypt.chat")
router = APIRouter()

ALGO_SERVER = "AES-256-GCM-SERVER"
ALGO_E2E = "AES-256-GCM-E2E"


def b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def msg_aad(conversation_id: int, sender_id: int) -> bytes:
    return f"msg:{conversation_id}:{sender_id}".encode()


def voice_aad(conversation_id: int, sender_id: int) -> bytes:
    return f"voice:{conversation_id}:{sender_id}".encode()


# ----------------------------------------------------------------- conversations
def get_conversation(db: Session, conversation_id: int, user: User) -> Conversation:
    conv = db.get(Conversation, conversation_id)
    if conv is None:
        raise HTTPException(status_code=404, detail="Conversation not found")
    if user.id not in conv.participant_ids():
        raise HTTPException(status_code=403, detail="You are not part of this conversation")
    return conv


def get_or_create_conversation(db: Session, user: User, other_id: int) -> Conversation:
    other = db.get(User, other_id)
    if other is None:
        raise HTTPException(status_code=404, detail="User not found")
    if other.id == user.id:
        raise HTTPException(status_code=400, detail="You cannot chat with yourself")
    if user.role == "professor" and other.role == "professor":
        raise HTTPException(status_code=400, detail="Chats are between students and professors, or between students")
    if other.role == "professor" and not other.accepts_messages:
        raise HTTPException(status_code=403, detail="This professor is not accepting messages right now")
    if user.role == "student" and other.role == "student":
        a, b = sorted((user.id, other.id))
    elif user.role == "student":
        a, b = user.id, other.id
    else:
        a, b = other.id, user.id
    conv = db.query(Conversation).filter_by(student_id=a, professor_id=b).first()
    if conv is None:
        conv = Conversation(student_id=a, professor_id=b)
        db.add(conv)
        try:
            db.commit()
        except IntegrityError:  # created concurrently
            db.rollback()
            conv = db.query(Conversation).filter_by(student_id=a, professor_id=b).first()
    return conv


def ensure_can_send(db: Session, user: User, conv: Conversation) -> None:
    other = db.get(User, conv.other_id(user.id))
    if other is None:
        raise HTTPException(status_code=404, detail="User not found")
    if other.role == "professor" and not other.accepts_messages:
        raise HTTPException(status_code=403, detail="This professor is not accepting messages right now")


# --------------------------------------------------------------------- serializers
def message_to_dict(m: Message) -> dict:
    d = {
        "kind": "text", "id": m.id, "conversation_id": m.conversation_id, "sender_id": m.sender_id,
        "algorithm": m.algorithm, "created_at": iso(m.created_at), "status": m.status,
        "stored_ciphertext": m.encrypted_content, "nonce": m.nonce, "tag": m.authentication_tag,
    }
    if m.algorithm == ALGO_SERVER:
        try:
            d["content"] = secure_store.unseal(
                "message", base64.b64decode(m.encrypted_content), base64.b64decode(m.nonce),
                base64.b64decode(m.authentication_tag), msg_aad(m.conversation_id, m.sender_id),
            ).decode("utf-8")
            d["integrity_ok"] = True
        except Exception:  # noqa: BLE001 - tampered or corrupted row
            d["content"], d["integrity_ok"] = None, False
    else:
        d["e2e"] = True
    return d


def voice_to_dict(v: VoiceMessage) -> dict:
    return {
        "kind": "voice", "id": v.id, "conversation_id": v.conversation_id, "sender_id": v.sender_id,
        "algorithm": v.algorithm, "mime_type": v.mime_type, "size": v.size, "status": v.status,
        "created_at": iso(v.created_at), "url": f"/api/voice/{v.id}", "e2e": v.algorithm == ALGO_E2E,
    }


def _naive(dt: datetime) -> datetime:
    return dt.astimezone(timezone.utc).replace(tzinfo=None) if dt.tzinfo else dt


def get_timeline(db: Session, conv: Conversation, limit: int = 200) -> list[dict]:
    limit = max(1, min(limit, 500))
    msgs = (db.query(Message).filter(Message.conversation_id == conv.id)
            .order_by(Message.created_at.desc(), Message.id.desc()).limit(limit).all())
    voices = (db.query(VoiceMessage).filter(VoiceMessage.conversation_id == conv.id)
              .order_by(VoiceMessage.created_at.desc(), VoiceMessage.id.desc()).limit(limit).all())
    rows = [(_naive(m.created_at), 0, m.id, message_to_dict(m)) for m in msgs]
    rows += [(_naive(v.created_at), 1, v.id, voice_to_dict(v)) for v in voices]
    rows.sort(key=lambda r: r[:3])
    return [r[3] for r in rows[-limit:]]


def conversation_summary(db: Session, conv: Conversation, user: User) -> dict:
    other = db.get(User, conv.other_id(user.id))
    unread = (
        db.query(Message).filter(Message.conversation_id == conv.id, Message.sender_id != user.id, Message.status != "read").count()
        + db.query(VoiceMessage).filter(VoiceMessage.conversation_id == conv.id, VoiceMessage.sender_id != user.id, VoiceMessage.status != "read").count()
    )
    last_m = db.query(Message).filter(Message.conversation_id == conv.id).order_by(Message.created_at.desc(), Message.id.desc()).first()
    last_v = db.query(VoiceMessage).filter(VoiceMessage.conversation_id == conv.id).order_by(VoiceMessage.created_at.desc(), VoiceMessage.id.desc()).first()
    last = None
    if last_m and (not last_v or _naive(last_m.created_at) >= _naive(last_v.created_at)):
        d = message_to_dict(last_m)
        last = {"kind": "text", "e2e": bool(d.get("e2e")), "preview": (d.get("content") or "")[:60] or None,
                "sender_id": last_m.sender_id, "created_at": d["created_at"]}
    elif last_v:
        last = {"kind": "voice", "e2e": last_v.algorithm == ALGO_E2E, "preview": None,
                "sender_id": last_v.sender_id, "created_at": iso(last_v.created_at)}
    return {
        "id": conv.id, "created_at": iso(conv.created_at),
        "other": other.to_public(online=manager.is_online(other.id)),
        "unread": unread, "last": last,
    }


def list_conversations(db: Session, user: User) -> list[dict]:
    convs = db.query(Conversation).filter(or_(Conversation.student_id == user.id, Conversation.professor_id == user.id)).all()
    out = [conversation_summary(db, c, user) for c in convs]
    out.sort(key=lambda s: (s["last"] or {}).get("created_at") or s["created_at"], reverse=True)
    return out


def voice_inbox(db: Session, user: User) -> list[dict]:
    convs = db.query(Conversation).filter(or_(Conversation.student_id == user.id, Conversation.professor_id == user.id)).all()
    ids = {c.id: c for c in convs}
    if not ids:
        return []
    voices = (db.query(VoiceMessage).filter(VoiceMessage.conversation_id.in_(ids))
              .order_by(VoiceMessage.created_at.desc()).limit(100).all())
    result = []
    for v in voices:
        d = voice_to_dict(v)
        other = db.get(User, ids[v.conversation_id].other_id(user.id))
        d["other"] = {"id": other.id, "full_name": other.full_name or other.username}
        result.append(d)
    return result


# --------------------------------------------------------------------- creating items
def create_text_message(db: Session, user: User, payload: MessageIn) -> tuple[dict, dict]:
    conv = get_conversation(db, payload.conversation_id, user)
    ensure_can_send(db, user, conv)
    if payload.mode == "server":
        ct, nonce, tag = secure_store.seal("message", payload.content.encode("utf-8"), msg_aad(conv.id, user.id))
        enc, n, t, algo = b64e(ct), b64e(nonce), b64e(tag), ALGO_SERVER
    else:
        enc, n, t, algo = payload.ciphertext, payload.nonce, payload.tag, ALGO_E2E
    m = Message(conversation_id=conv.id, sender_id=user.id, encrypted_content=enc, nonce=n,
                authentication_tag=t, algorithm=algo)
    db.add(m)
    db.commit()
    db.refresh(m)
    info = {"conversation_id": conv.id, "recipient_id": conv.other_id(user.id), "sender_name": user.full_name or user.username}
    return info, message_to_dict(m)


def set_status(db: Session, kind: str, item_id: int, status: str) -> None:
    model = VoiceMessage if kind == "voice" else Message
    row = db.get(model, item_id)
    if row is not None and row.status != "read":
        row.status = status
        db.commit()


def mark_read(db: Session, user: User, conversation_id: int) -> dict:
    conv = get_conversation(db, conversation_id, user)
    result = {"conversation_id": conv.id, "other_id": conv.other_id(user.id), "message_ids": [], "voice_ids": []}
    for model, key in ((Message, "message_ids"), (VoiceMessage, "voice_ids")):
        rows = db.query(model).filter(model.conversation_id == conv.id, model.sender_id != user.id, model.status != "read").all()
        for r in rows:
            r.status = "read"
            result[key].append(r.id)
    db.commit()
    return result


def mark_delivered_for_user(db: Session, user_id: int) -> list[tuple[int, dict]]:
    """Called when a user connects: everything addressed to them becomes 'delivered'."""
    notices: list[tuple[int, dict]] = []
    convs = db.query(Conversation).filter(or_(Conversation.student_id == user_id, Conversation.professor_id == user_id)).all()
    for conv in convs:
        payload = {"type": "status", "conversation_id": conv.id, "status": "delivered", "message_ids": [], "voice_ids": []}
        for model, key in ((Message, "message_ids"), (VoiceMessage, "voice_ids")):
            rows = db.query(model).filter(model.conversation_id == conv.id, model.sender_id != user_id, model.status == "sent").all()
            for r in rows:
                r.status = "delivered"
                payload[key].append(r.id)
        if payload["message_ids"] or payload["voice_ids"]:
            notices.append((conv.other_id(user_id), payload))
    db.commit()
    return notices


def _partner_ids(user_id: int) -> set[int]:
    with session_scope() as db:
        convs = db.query(Conversation).filter(or_(Conversation.student_id == user_id, Conversation.professor_id == user_id)).all()
        return {c.other_id(user_id) for c in convs}


def _touch_last_seen(user_id: int) -> None:
    with session_scope() as db:
        user = db.get(User, user_id)
        if user:
            user.last_seen = utcnow()


# --------------------------------------------------------------------- push (async)
async def push_item(info: dict, item: dict, sender_id: int, temp_id: str | None = None) -> None:
    recipient = info["recipient_id"]
    if manager.is_online(recipient):
        await run_in_threadpool(_set_status_new, item["kind"], item["id"], "delivered")
        item["status"] = "delivered"
    await manager.send_to_user(recipient, {"type": "item", "item": item, "sender_name": info["sender_name"]})
    await manager.send_to_user(sender_id, {"type": "ack", "item": item, "temp_id": temp_id})


def _set_status_new(kind: str, item_id: int, status: str) -> None:
    with session_scope() as db:
        set_status(db, kind, item_id, status)


async def broadcast_presence(user_id: int, online: bool) -> None:
    for pid in await run_in_threadpool(_partner_ids, user_id):
        await manager.send_to_user(pid, {"type": "presence", "user_id": user_id, "online": online})


# --------------------------------------------------------------------- WebSocket
_send_log: dict[int, deque] = defaultdict(deque)


def _rate_ok(user_id: int, limit: int = 20, window: float = 10.0) -> bool:
    q, now = _send_log[user_id], time.monotonic()
    while q and q[0] < now - window:
        q.popleft()
    if len(q) >= limit:
        return False
    q.append(now)
    return True


def origin_allowed(ws: WebSocket) -> bool:
    origin = ws.headers.get("origin")
    if origin is None:  # not a browser (browsers always send Origin on WebSocket handshakes)
        return True
    origin = origin.rstrip("/")
    if settings.allowed_origins:
        return origin in settings.allowed_origins
    return urlparse(origin).netloc == ws.headers.get("host")


def _load_user(user_id: int) -> dict | None:
    with session_scope() as db:
        u = db.get(User, user_id)
        return {"id": u.id} if u else None


def _create_text(user_id: int, payload: MessageIn):
    with session_scope() as db:
        return create_text_message(db, db.get(User, user_id), payload)


def _mark_read(user_id: int, conversation_id: int) -> dict:
    with session_scope() as db:
        return mark_read(db, db.get(User, user_id), conversation_id)


def _check_participant(user_id: int, conversation_id: int) -> int:
    with session_scope() as db:
        return get_conversation(db, conversation_id, db.get(User, user_id)).other_id(user_id)


async def _handle(user_id: int, ws: WebSocket, data: dict) -> None:
    kind = data.get("type")
    if kind == "ping":
        await ws.send_json({"type": "pong"})
    elif kind == "send":
        if not _rate_ok(user_id):
            raise HTTPException(status_code=429, detail="You are sending messages too fast")
        payload = MessageIn.model_validate({k: v for k, v in data.items() if k != "type"})
        info, item = await run_in_threadpool(_create_text, user_id, payload)
        await push_item(info, item, user_id, payload.temp_id)
    elif kind == "read":
        result = await run_in_threadpool(_mark_read, user_id, int(data.get("conversation_id", 0)))
        if result["message_ids"] or result["voice_ids"]:
            await manager.send_to_user(result["other_id"], {
                "type": "status", "conversation_id": result["conversation_id"], "status": "read",
                "message_ids": result["message_ids"], "voice_ids": result["voice_ids"]})
    elif kind == "typing":
        cid = int(data.get("conversation_id", 0))
        other = await run_in_threadpool(_check_participant, user_id, cid)
        await manager.send_to_user(other, {"type": "typing", "conversation_id": cid, "user_id": user_id})
    else:
        raise HTTPException(status_code=400, detail="Unknown event type")


@router.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    uid = websocket.session.get("uid") if "session" in websocket.scope else None
    user = await run_in_threadpool(_load_user, uid) if uid else None
    if user is None or not origin_allowed(websocket):
        await websocket.close(code=1008)
        return
    user_id = user["id"]
    first = await manager.connect(websocket, user_id)
    try:
        for sender_id, payload in await run_in_threadpool(_delivered_notices, user_id):
            await manager.send_to_user(sender_id, payload)
        if first:
            await broadcast_presence(user_id, True)
        partners = await run_in_threadpool(_partner_ids, user_id)
        await websocket.send_json({"type": "ready", "user_id": user_id, "online": manager.online_among(partners)})
        while True:
            raw = await websocket.receive_text()
            if len(raw) > 65536:
                await websocket.send_json({"type": "error", "detail": "Message too large"})
                continue
            try:
                data = json.loads(raw)
                if not isinstance(data, dict):
                    raise ValueError
            except ValueError:
                await websocket.send_json({"type": "error", "detail": "Invalid JSON"})
                continue
            try:
                await _handle(user_id, websocket, data)
            except WebSocketDisconnect:
                raise
            except HTTPException as exc:
                await websocket.send_json({"type": "error", "detail": exc.detail, "temp_id": data.get("temp_id")})
            except ValidationError as exc:
                msg = exc.errors()[0].get("msg", "Invalid message") if exc.errors() else "Invalid message"
                await websocket.send_json({"type": "error", "detail": msg, "temp_id": data.get("temp_id")})
            except (TypeError, ValueError):
                await websocket.send_json({"type": "error", "detail": "Invalid request", "temp_id": data.get("temp_id")})
    except WebSocketDisconnect:
        pass
    except Exception:  # noqa: BLE001
        log.exception("WebSocket error")
    finally:
        if manager.disconnect(websocket, user_id):
            await run_in_threadpool(_touch_last_seen, user_id)
            await broadcast_presence(user_id, False)


def _delivered_notices(user_id: int):
    with session_scope() as db:
        return mark_delivered_for_user(db, user_id)
