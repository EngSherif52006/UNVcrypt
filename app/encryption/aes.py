"""AES-256-GCM for the Encryption Lab.

The passphrase is stretched with scrypt (random 16-byte salt) into a 256-bit key. Every
encryption uses a fresh random 96-bit nonce. GCM authenticates the data: decryption fails
if the key is wrong or a single bit of the ciphertext was changed.
Output: base64(salt[16] || nonce[12] || ciphertext || tag[16]).
"""
import base64
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .base import EncryptionError

INFO = {
    "name": "AES-256-GCM",
    "type": "modern",
    "security": "strong",
    "key_hint": {"en": "A strong passphrase (the real key is derived with scrypt)", "ar": "كلمة سر قوية (المفتاح الحقيقي بيتولد بـ scrypt)"},
    "default_key": "unicrypt-demo-passphrase",
    "explanation": {
        "en": "AES is the modern standard block cipher. GCM mode adds an authentication tag, so any modification is detected. A unique random nonce is used for every message.",
        "ar": "AES هو معيار التشفير الحديث. نمط GCM بيضيف authentication tag فأي تعديل بيتكشف. وبنستخدم nonce عشوائي مختلف لكل رسالة.",
    },
    "limitations": {
        "en": "Very strong when the key is secret and the nonce is never reused with the same key. Security depends on passphrase strength and safe key sharing.",
        "ar": "قوي جدًا بشرط إن المفتاح يفضل سري وإن الـ nonce ميتكررش مع نفس المفتاح. والأمان بيعتمد على قوة كلمة السر وطريقة مشاركة المفتاح.",
    },
}

SALT_LEN, NONCE_LEN, TAG_LEN = 16, 12, 16


def _derive(passphrase: str, salt: bytes) -> bytes:
    if not str(passphrase):
        raise EncryptionError("AES key must not be empty.")
    return Scrypt(salt=salt, length=32, n=2 ** 14, r=8, p=1).derive(str(passphrase).encode("utf-8"))


def encrypt(plaintext: str, key) -> str:
    salt, nonce = os.urandom(SALT_LEN), os.urandom(NONCE_LEN)
    ct_tag = AESGCM(_derive(key, salt)).encrypt(nonce, plaintext.encode("utf-8"), None)
    return base64.b64encode(salt + nonce + ct_tag).decode()


def _split(ciphertext: str):
    try:
        raw = base64.b64decode(ciphertext.strip(), validate=True)
    except Exception as exc:  # noqa: BLE001
        raise EncryptionError("Ciphertext is not valid Base64.") from exc
    if len(raw) < SALT_LEN + NONCE_LEN + TAG_LEN:
        raise EncryptionError("Ciphertext is too short.")
    return raw[:SALT_LEN], raw[SALT_LEN:SALT_LEN + NONCE_LEN], raw[SALT_LEN + NONCE_LEN:]


def decrypt(ciphertext: str, key) -> str:
    salt, nonce, ct_tag = _split(ciphertext)
    try:
        return AESGCM(_derive(key, salt)).decrypt(nonce, ct_tag, None).decode("utf-8")
    except InvalidTag as exc:
        raise EncryptionError(
            "Authentication failed: wrong key, or the ciphertext was modified."
        ) from exc


def details(ciphertext: str) -> dict:
    salt, nonce, ct_tag = _split(ciphertext)
    return {
        "salt_hex": salt.hex(),
        "nonce_hex": nonce.hex(),
        "ciphertext_hex": ct_tag[:-TAG_LEN].hex(),
        "tag_hex": ct_tag[-TAG_LEN:].hex(),
    }
