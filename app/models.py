"""Database schema.

Conversations: ``student_id`` is always a student. ``professor_id`` holds the *other*
participant: a professor, or a second student for student-to-student chats (the column
names follow the project specification).
"""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (
    Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:  # SQLite drops tzinfo
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(32), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(16))  # student | professor
    department: Mapped[str | None] = mapped_column(String(100), nullable=True)
    profile_image: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    full_name: Mapped[str] = mapped_column(String(100), default="")
    bio: Mapped[str | None] = mapped_column(String(500), nullable=True)
    accepts_messages: Mapped[bool] = mapped_column(Boolean, default=True)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    def to_public(self, online: bool = False) -> dict:
        return {
            "id": self.id,
            "username": self.username,
            "full_name": self.full_name or self.username,
            "role": self.role,
            "department": self.department,
            "bio": self.bio,
            "profile_image": f"/media/avatars/{self.profile_image}" if self.profile_image else None,
            "accepts_messages": self.accepts_messages,
            "online": online,
            "last_seen": iso(self.last_seen),
            "created_at": iso(self.created_at),
        }


class Conversation(Base):
    __tablename__ = "conversations"
    __table_args__ = (UniqueConstraint("student_id", "professor_id", name="uq_conversation_pair"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    student_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    professor_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    student: Mapped[User] = relationship(foreign_keys=[student_id])
    professor: Mapped[User] = relationship(foreign_keys=[professor_id])

    def participant_ids(self) -> tuple[int, int]:
        return self.student_id, self.professor_id

    def other_id(self, user_id: int) -> int:
        return self.professor_id if user_id == self.student_id else self.student_id


class Message(Base):
    __tablename__ = "messages"

    id: Mapped[int] = mapped_column(primary_key=True)
    conversation_id: Mapped[int] = mapped_column(ForeignKey("conversations.id", ondelete="CASCADE"), index=True)
    sender_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    encrypted_content: Mapped[str] = mapped_column(Text)  # base64 ciphertext (never plaintext)
    nonce: Mapped[str] = mapped_column(String(32))  # base64, 12 bytes
    authentication_tag: Mapped[str] = mapped_column(String(32))  # base64, 16 bytes
    algorithm: Mapped[str] = mapped_column(String(32))  # AES-256-GCM-SERVER | AES-256-GCM-E2E
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    status: Mapped[str] = mapped_column(String(12), default="sent")  # sent | delivered | read


class VoiceMessage(Base):
    __tablename__ = "voice_messages"

    id: Mapped[int] = mapped_column(primary_key=True)
    conversation_id: Mapped[int] = mapped_column(ForeignKey("conversations.id", ondelete="CASCADE"), index=True)
    sender_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    encrypted_file_path: Mapped[str] = mapped_column(String(255))
    nonce: Mapped[str] = mapped_column(String(32))  # base64, 12 bytes (tag is appended to the file)
    algorithm: Mapped[str] = mapped_column(String(32), default="AES-256-GCM-SERVER")
    mime_type: Mapped[str] = mapped_column(String(64), default="audio/webm")
    size: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(String(12), default="sent")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class EncryptionKey(Base):
    """Public key + password-wrapped private key. The server cannot unwrap the private key."""

    __tablename__ = "encryption_keys"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), unique=True)
    public_key: Mapped[str] = mapped_column(Text)  # JWK (JSON), EC P-256
    encrypted_private_key: Mapped[str] = mapped_column(Text)  # base64 AES-GCM(ciphertext||tag)
    kdf_salt: Mapped[str] = mapped_column(String(64))
    kdf_iterations: Mapped[int] = mapped_column(Integer)
    wrap_nonce: Mapped[str] = mapped_column(String(32))
    fingerprint: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class SavedVoice(Base):
    """Professor voice profile: reusable recordings saved only with explicit consent."""

    __tablename__ = "saved_voices"

    id: Mapped[int] = mapped_column(primary_key=True)
    professor_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    title: Mapped[str] = mapped_column(String(100))
    encrypted_file_path: Mapped[str] = mapped_column(String(255))
    nonce: Mapped[str] = mapped_column(String(32))
    mime_type: Mapped[str] = mapped_column(String(64), default="audio/webm")
    size: Mapped[int] = mapped_column(Integer, default=0)
    consent_given: Mapped[bool] = mapped_column(Boolean, default=False)
    source: Mapped[str] = mapped_column(String(16), default="real_recording")  # real_recording | ai_generated
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
