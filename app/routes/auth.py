from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

import secrets as _secrets

from ..authentication import (
    burn_verification_time, get_current_user, hash_password, login_limiter, login_user,
    verify_password,
)
from ..config import settings
from ..database import get_db
from ..models import User
from ..schemas import LoginIn, RegisterIn
from ..websocket_manager import manager

router = APIRouter(prefix="/api/auth", tags=["auth"])


@router.post("/register", status_code=201)
def register(payload: RegisterIn, request: Request, db: Session = Depends(get_db)):
    if payload.role == "professor" and settings.professor_invite_code:
        if not _secrets.compare_digest(payload.invite_code or "", settings.professor_invite_code):
            raise HTTPException(status_code=403, detail="Invalid professor invitation code")
    user = User(
        username=payload.username,
        password_hash=hash_password(payload.password),
        role=payload.role,
        full_name=payload.full_name,
        department=payload.department,
    )
    db.add(user)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Username already taken")
    login_user(request, user)
    return user.to_public(online=False)


@router.post("/login")
def login(payload: LoginIn, request: Request, db: Session = Depends(get_db)):
    username = payload.username.strip().lower()
    ip = request.client.host if request.client else "?"
    keys = (f"u:{username}", f"ip:{ip}")
    if any(login_limiter.blocked(k) for k in keys):
        raise HTTPException(status_code=429, detail="Too many failed attempts. Try again later.")
    user = db.query(User).filter(User.username == username).first()
    if user is None:
        burn_verification_time(payload.password)
    if user is None or not verify_password(user.password_hash, payload.password):
        for k in keys:
            login_limiter.fail(k)
        raise HTTPException(status_code=401, detail="Invalid username or password")
    login_limiter.reset(keys[0])
    login_user(request, user)
    return user.to_public(online=manager.is_online(user.id))


@router.post("/logout")
def logout(request: Request):
    request.session.clear()
    return {"ok": True}


@router.get("/me")
def me(user: User = Depends(get_current_user)):
    return user.to_public(online=manager.is_online(user.id))
