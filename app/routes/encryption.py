from fastapi import APIRouter, Depends, HTTPException

from .. import encryption as enc
from ..authentication import get_current_user
from ..models import User
from ..schemas import CompareIn, DecryptIn, EncryptIn

router = APIRouter(prefix="/api/encryption", tags=["encryption lab"])


@router.get("/algorithms")
def algorithms(me: User = Depends(get_current_user)):
    return enc.list_algorithms()


@router.post("/encrypt")
def encrypt(payload: EncryptIn, me: User = Depends(get_current_user)):
    try:
        return enc.run_encrypt(payload.algorithm, payload.plaintext, payload.key)
    except enc.EncryptionError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/decrypt")
def decrypt(payload: DecryptIn, me: User = Depends(get_current_user)):
    try:
        return enc.run_decrypt(payload.algorithm, payload.ciphertext, payload.key)
    except enc.EncryptionError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/compare")
def compare(payload: CompareIn, me: User = Depends(get_current_user)):
    try:
        return enc.compare(payload.plaintext, payload.repeats)
    except enc.EncryptionError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
