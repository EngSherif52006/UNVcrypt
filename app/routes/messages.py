from fastapi import APIRouter, Depends
from fastapi.concurrency import run_in_threadpool
from sqlalchemy.orm import Session

from .. import chat
from ..authentication import get_current_user
from ..database import get_db
from ..models import User
from ..schemas import MessageIn
from ..websocket_manager import manager

router = APIRouter(prefix="/api/messages", tags=["messages"])


@router.post("", status_code=201)
async def post_message(payload: MessageIn, me: User = Depends(get_current_user), db: Session = Depends(get_db)):
    info, item = await run_in_threadpool(chat.create_text_message, db, me, payload)
    await chat.push_item(info, item, me.id, payload.temp_id)
    return item


@router.post("/{conversation_id}/read")
async def read_messages(conversation_id: int, me: User = Depends(get_current_user), db: Session = Depends(get_db)):
    result = await run_in_threadpool(chat.mark_read, db, me, conversation_id)
    if result["message_ids"] or result["voice_ids"]:
        await manager.send_to_user(result["other_id"], {
            "type": "status", "conversation_id": conversation_id, "status": "read",
            "message_ids": result["message_ids"], "voice_ids": result["voice_ids"]})
    return {"message_ids": result["message_ids"], "voice_ids": result["voice_ids"]}


@router.get("/{conversation_id}")
def get_messages(conversation_id: int, limit: int = 200, me: User = Depends(get_current_user), db: Session = Depends(get_db)):
    conv = chat.get_conversation(db, conversation_id, me)
    return {"conversation": chat.conversation_summary(db, conv, me), "items": chat.get_timeline(db, conv, limit)}
