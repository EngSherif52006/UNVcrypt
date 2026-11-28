from __future__ import annotations

import base64
import binascii
import re
from typing import Literal

from pydantic import BaseModel, Field, field_validator, model_validator

from .config import DEPARTMENTS

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.]{3,32}$")


def b64(value: str, expected_len: int | None = None, name: str = "value") -> bytes:
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"{name} must be valid Base64") from exc
    if expected_len is not None and len(raw) != expected_len:
        raise ValueError(f"{name} must be {expected_len} bytes")
    if not raw:
        raise ValueError(f"{name} must not be empty")
    return raw


class RegisterIn(BaseModel):
    username: str
    password: str = Field(min_length=8, max_length=128)
    role: Literal["student", "professor"]
    full_name: str = Field(min_length=2, max_length=100)
    department: str = Field(min_length=2, max_length=100)
    invite_code: str | None = Field(default=None, max_length=128)

    @field_validator("username")
    @classmethod
    def _username(cls, v: str) -> str:
        v = v.strip().lower()
        if not USERNAME_RE.match(v):
            raise ValueError("Username must be 3-32 characters: letters, digits, _ or .")
        return v

    @field_validator("password")
    @classmethod
    def _password(cls, v: str) -> str:
        if not re.search(r"[A-Za-z]", v) or not re.search(r"\d", v):
            raise ValueError("Password must contain at least one letter and one digit")
        return v

    @field_validator("full_name")
    @classmethod
    def _name(cls, v: str) -> str:
        return " ".join(v.split())

    @field_validator("department")
    @classmethod
    def _dept(cls, v: str) -> str:
        if v not in DEPARTMENTS:
            raise ValueError("Unknown department")
        return v


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class ProfileUpdate(BaseModel):
    full_name: str | None = Field(default=None, min_length=2, max_length=100)
    department: str | None = None
    bio: str | None = Field(default=None, max_length=500)
    accepts_messages: bool | None = None

    @field_validator("department")
    @classmethod
    def _dept(cls, v):
        if v is not None and v not in DEPARTMENTS:
            raise ValueError("Unknown department")
        return v


class ConversationCreate(BaseModel):
    user_id: int


class MessageIn(BaseModel):
    """Text message. mode=server: send plaintext (server seals it). mode=e2e: the browser
    already encrypted it; send ciphertext, nonce and tag (all Base64)."""

    conversation_id: int
    mode: Literal["server", "e2e"] = "server"
    content: str | None = Field(default=None, max_length=4000)
    ciphertext: str | None = Field(default=None, max_length=16000)
    nonce: str | None = Field(default=None, max_length=32)
    tag: str | None = Field(default=None, max_length=32)
    temp_id: str | None = Field(default=None, max_length=64)

    @model_validator(mode="after")
    def _check(self):
        if self.mode == "server":
            if not self.content or not self.content.strip():
                raise ValueError("Message content is required")
        else:
            if not (self.ciphertext and self.nonce and self.tag):
                raise ValueError("ciphertext, nonce and tag are required for e2e messages")
            b64(self.ciphertext, name="ciphertext")
            b64(self.nonce, 12, "nonce")
            b64(self.tag, 16, "tag")
        return self


class KeyIn(BaseModel):
    public_key: dict
    encrypted_private_key: str = Field(max_length=4000)
    kdf_salt: str = Field(max_length=64)
    kdf_iterations: int = Field(ge=100_000, le=5_000_000)
    wrap_nonce: str = Field(max_length=32)
    replace: bool = False

    @field_validator("public_key")
    @classmethod
    def _jwk(cls, v: dict) -> dict:
        if "d" in v:
            raise ValueError("Never upload a private key")
        if v.get("kty") != "EC" or v.get("crv") != "P-256":
            raise ValueError("Public key must be an EC P-256 JWK")
        for f in ("x", "y"):
            if not isinstance(v.get(f), str) or not (20 <= len(v[f]) <= 100):
                raise ValueError("Invalid public key coordinates")
        return {"kty": "EC", "crv": "P-256", "x": v["x"], "y": v["y"]}

    @model_validator(mode="after")
    def _formats(self):
        b64(self.encrypted_private_key, name="encrypted_private_key")
        b64(self.kdf_salt, 16, "kdf_salt")
        b64(self.wrap_nonce, 12, "wrap_nonce")
        return self


class EncryptIn(BaseModel):
    algorithm: str = Field(max_length=20)
    plaintext: str = Field(max_length=5000)
    key: str = Field(max_length=200)


class DecryptIn(BaseModel):
    algorithm: str = Field(max_length=20)
    ciphertext: str = Field(max_length=20000)
    key: str = Field(max_length=200)


class CompareIn(BaseModel):
    plaintext: str = Field(default="ATTACKATDAWN", min_length=1, max_length=1000)
    repeats: int = Field(default=10, ge=1, le=50)
