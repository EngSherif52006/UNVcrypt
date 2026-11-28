"""Server-side AES-256-GCM used for data at rest (server-mode messages and voice files).

The master key comes from the MESSAGE_MASTER_KEY environment variable. It is never stored
in the database. Sub-keys are derived per purpose with HKDF so that a message key is never
reused for voice files, etc. Every call uses a fresh random 96-bit nonce.
"""
from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .config import settings

TAG_LEN = 16
NONCE_LEN = 12


class IntegrityError(Exception):
    """Authentication tag verification failed (data modified, corrupted or wrong key)."""


def _subkey(purpose: str) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(), length=32, salt=None, info=f"unicrypt:{purpose}".encode()
    ).derive(settings.message_master_key)


def seal(purpose: str, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes, bytes]:
    """Return (ciphertext, nonce, tag)."""
    nonce = os.urandom(NONCE_LEN)
    out = AESGCM(_subkey(purpose)).encrypt(nonce, plaintext, aad)
    return out[:-TAG_LEN], nonce, out[-TAG_LEN:]


def unseal(purpose: str, ciphertext: bytes, nonce: bytes, tag: bytes, aad: bytes) -> bytes:
    try:
        return AESGCM(_subkey(purpose)).decrypt(nonce, ciphertext + tag, aad)
    except InvalidTag as exc:
        raise IntegrityError("authentication tag mismatch") from exc
