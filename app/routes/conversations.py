from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from .. import chat
from ..authentication import get_current_user
from ..database import get_db
from ..models import User
from ..schemas import ConversationCreate

router = APIRouter(prefix="/api/conversations", tags=["conversations"])


@router.get("")
def list_conversations(me: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return chat.list_conversations(db, me)


@router.post("", status_code=201)
def create_conversation(payload: ConversationCreate, me: User = Depends(get_current_user), db: Session = Depends(get_db)):
    conv = chat.get_or_create_conversation(db, me, payload.user_id)
    return chat.conversation_summary(db, conv, me)
