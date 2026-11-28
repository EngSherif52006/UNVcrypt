import uuid

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from sqlalchemy import or_
from sqlalchemy.orm import Session

from ..authentication import get_current_user
from ..config import DEPARTMENTS, settings
from ..database import get_db
from ..models import User
from ..schemas import ProfileUpdate
from ..websocket_manager import manager

router = APIRouter(prefix="/api", tags=["users"])

_IMAGE_SIGNATURES = {
    b"\x89PNG\r\n\x1a\n": "png",
    b"\xff\xd8\xff": "jpg",
    b"RIFF": "webp",
}


def _image_ext(data: bytes) -> str | None:
    for sig, ext in _IMAGE_SIGNATURES.items():
        if data.startswith(sig):
            if ext == "webp" and data[8:12] != b"WEBP":
                return None
            return ext
    return None


@router.get("/departments")
def departments():
    return DEPARTMENTS


@router.get("/users")
def search_users(
    q: str = "",
    role: str | None = None,
    department: str | None = None,
    limit: int = 30,
    me: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(User).filter(User.id != me.id)
    if me.role == "professor":
        role = "student"  # professors search students only
    if role in ("student", "professor"):
        query = query.filter(User.role == role)
    if department:
        query = query.filter(User.department == department)
    q = q.strip()[:64]
    if q:
        query = query.filter(
            or_(
                User.username.icontains(q, autoescape=True),
                User.full_name.icontains(q, autoescape=True),
                User.department.icontains(q, autoescape=True),
            )
        )
    users = query.order_by(User.full_name).limit(max(1, min(limit, 100))).all()
    return [u.to_public(online=manager.is_online(u.id)) for u in users]


@router.patch("/users/me")
def update_profile(payload: ProfileUpdate, me: User = Depends(get_current_user), db: Session = Depends(get_db)):
    data = payload.model_dump(exclude_unset=True)
    if "accepts_messages" in data and data["accepts_messages"] is not None and me.role != "professor":
        data.pop("accepts_messages")  # communication preferences are for professors
    for field, value in data.items():
        if value is not None or field == "bio":
            setattr(me, field, value)
    db.commit()
    return me.to_public(online=True)


@router.post("/users/me/avatar")
async def upload_avatar(file: UploadFile = File(...), me: User = Depends(get_current_user), db: Session = Depends(get_db)):
    data = await file.read(settings.max_avatar_bytes + 1)
    if len(data) > settings.max_avatar_bytes:
        raise HTTPException(status_code=413, detail="Image is too large")
    ext = _image_ext(data)
    if ext is None:
        raise HTTPException(status_code=415, detail="Only PNG, JPEG or WebP images are allowed")
    name = f"{uuid.uuid4().hex}.{ext}"
    (settings.upload_dir / "avatars" / name).write_bytes(data)
    old = me.profile_image
    me.profile_image = name
    db.commit()
    if old:
        (settings.upload_dir / "avatars" / old).unlink(missing_ok=True)
    return me.to_public(online=True)


@router.get("/users/{user_id}")
def get_user(user_id: int, me: User = Depends(get_current_user), db: Session = Depends(get_db)):
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    return user.to_public(online=manager.is_online(user.id))
