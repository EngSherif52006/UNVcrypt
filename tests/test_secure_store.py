import pytest

from app import secure_store


def test_seal_unseal_roundtrip_and_unique_nonce():
    ct, nonce, tag = secure_store.seal("message", b"hello", b"aad")
    assert ct != b"hello"
    assert secure_store.unseal("message", ct, nonce, tag, b"aad") == b"hello"
    assert secure_store.seal("message", b"hello", b"aad")[1] != nonce


def test_tamper_wrong_aad_and_wrong_purpose_are_rejected():
    ct, nonce, tag = secure_store.seal("message", b"hello", b"aad")
    with pytest.raises(secure_store.IntegrityError):
        secure_store.unseal("message", bytes([ct[0] ^ 1]) + ct[1:], nonce, tag, b"aad")
    with pytest.raises(secure_store.IntegrityError):
        secure_store.unseal("message", ct, nonce, tag, b"other-aad")
    with pytest.raises(secure_store.IntegrityError):
        secure_store.unseal("voice", ct, nonce, tag, b"aad")
