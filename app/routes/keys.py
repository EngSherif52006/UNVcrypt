"""Public-key directory for Secure Chat (E2E mode).

The server stores each user's public key and a private key that is already encrypted in
the browser with a key derived from the user's secure-chat passphrase. The server cannot
decrypt it.
"""
import hashlib
import json

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..authentication import get_current_user
from ..database import get_db
from ..models import EncryptionKey, User
from ..schemas import KeyIn

router = APIRouter(prefix="/api/keys", tags=["keys"])


def fingerprint(jwk: dict) -> str:
    canonical = json.dumps(
        {"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"], "y": jwk["y"]},
        sort_keys=True, separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode()).hexdigest()


@router.put("/me")
def put_my_key(payload: KeyIn, me: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rec = db.query(EncryptionKey).filter(EncryptionKey.user_id == me.id).first()
    if rec and not payload.replace:
        raise HTTPException(status_code=409, detail="Keys already exist. Replacing them makes old secure messages unreadable.")
    if rec is None:
        rec = EncryptionKey(user_id=me.id)
        db.add(rec)
    rec.public_key = json.dumps(payload.public_key)
    rec.encrypted_private_key = payload.encrypted_private_key
    rec.kdf_salt = payload.kdf_salt
    rec.kdf_iterations = payload.kdf_iterations
    rec.wrap_nonce = payload.wrap_nonce
    rec.fingerprint = fingerprint(payload.public_key)
    db.commit()
    return {"fingerprint": rec.fingerprint}


@router.get("/me")
def get_my_key(me: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rec = db.query(EncryptionKey).filter(EncryptionKey.user_id == me.id).first()
    if rec is None:
        raise HTTPException(status_code=404, detail="No keys yet")
    return {
        "public_key": json.loads(rec.public_key),
        "encrypted_private_key": rec.encrypted_private_key,
        "kdf_salt": rec.kdf_salt,
        "kdf_iterations": rec.kdf_iterations,
        "wrap_nonce": rec.wrap_nonce,
        "fingerprint": rec.fingerprint,
    }


@router.get("/{user_id}")
def get_public_key(user_id: int, me: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rec = db.query(EncryptionKey).filter(EncryptionKey.user_id == user_id).first()
    if rec is None:
        raise HTTPException(status_code=404, detail="This user has not set up secure chat keys yet")
    return {"user_id": user_id, "public_key": json.loads(rec.public_key), "fingerprint": rec.fingerprint}
