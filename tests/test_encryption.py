import base64

import pytest

from app.encryption import ALGORITHMS, aes, caesar, compare, des, hill, playfair, rail_fence, run_decrypt, run_encrypt, vigenere
from app.encryption.base import EncryptionError

H = bytes.fromhex


def test_caesar_known_answer():
    assert caesar.encrypt("Hello, World!", 3) == "Khoor, Zruog!"
    assert caesar.decrypt("Khoor, Zruog!", 3) == "Hello, World!"


def test_vigenere_known_answer():
    assert vigenere.encrypt("ATTACKATDAWN", "LEMON") == "LXFOPVEFRNHR"
    assert vigenere.decrypt("LXFOPVEFRNHR", "LEMON") == "ATTACKATDAWN"


def test_playfair_known_answer():
    assert playfair.encrypt("Hide the gold in the tree stump", "PLAYFAIR EXAMPLE") == "BMODZBXDNABEKUDMUIXMMOUVIF"


def test_hill_known_answer_and_inverse():
    assert hill.encrypt("ACT", "GYBNQKURP") == "POH"
    assert hill.decrypt("POH", "GYBNQKURP") == "ACT"
    assert hill.decrypt(hill.encrypt("HELP", "HILL"), "HILL") == "HELP"


def test_rail_fence_known_answer():
    assert rail_fence.encrypt("WEAREDISCOVEREDFLEEATONCE", 3) == "WECRLTEERDSOEEFEAOCAIVDEN"
    assert rail_fence.decrypt("WECRLTEERDSOEEFEAOCAIVDEN", 3) == "WEAREDISCOVEREDFLEEATONCE"


def test_des_fips_vectors():
    assert des.des_encrypt_block(H("0123456789ABCDEF"), H("133457799BBCDFF1")) == H("85E813540F0AB405")
    assert des.des_encrypt_block(H("8787878787878787"), H("0E329232EA6D0D73")) == bytes(8)
    assert des.des_decrypt_block(H("85E813540F0AB405"), H("133457799BBCDFF1")) == H("0123456789ABCDEF")


@pytest.mark.parametrize("name", list(ALGORITHMS))
def test_roundtrip_every_algorithm(name):
    mod = ALGORITHMS[name]
    key = mod.INFO["default_key"]
    text = "Hello World attack"
    back = mod.decrypt(mod.encrypt(text, key), key)
    if name in ("hill", "playfair"):  # letters only; padding / filler X letters are added
        assert back.replace("X", "") == "HELLOWORLDATTACK"
    else:
        assert back == text


@pytest.mark.parametrize("text", ["", "a", "12345678", "مرحبا بالعالم " * 5])
def test_des_cbc_roundtrip_unicode_and_padding(text):
    assert des.decrypt(des.encrypt(text, "k1"), "k1") == text


def test_des_wrong_key_does_not_return_plaintext():
    ct = des.encrypt("secret message", "k1")
    try:
        assert des.decrypt(ct, "k2") != "secret message"
    except EncryptionError:
        pass


@pytest.mark.parametrize("mod,key", [
    (caesar, "abc"), (vigenere, ""), (vigenere, "AB1"), (hill, "ABCDE"), (hill, "AAAA"),
    (rail_fence, "1"), (rail_fence, "x"), (playfair, "123"), (des, ""), (aes, ""),
])
def test_invalid_keys_are_rejected(mod, key):
    with pytest.raises(EncryptionError):
        mod.encrypt("hi", key)


def test_aes_gcm_detects_tampering_and_wrong_key():
    ct = aes.encrypt("top secret", "pw")
    assert aes.decrypt(ct, "pw") == "top secret"
    raw = bytearray(base64.b64decode(ct))
    raw[-1] ^= 1  # flip a bit in the tag
    with pytest.raises(EncryptionError, match="Authentication failed"):
        aes.decrypt(base64.b64encode(raw).decode(), "pw")
    raw = bytearray(base64.b64decode(ct))
    raw[30] ^= 1  # flip a bit in the ciphertext body
    with pytest.raises(EncryptionError):
        aes.decrypt(base64.b64encode(raw).decode(), "pw")
    with pytest.raises(EncryptionError):
        aes.decrypt(ct, "wrong")


def test_aes_nonce_is_unique_per_message():
    assert aes.encrypt("x", "pw") != aes.encrypt("x", "pw")


def test_registry_timing_and_compare():
    r = run_encrypt("caesar", "abc", "3")
    assert r["ciphertext"] == "def" and r["time_ms"] >= 0
    assert run_decrypt("caesar", "def", "3")["plaintext"] == "abc"
    rows = compare(repeats=2)
    assert {x["algorithm"] for x in rows} == set(ALGORITHMS)
    assert all(x["encrypt_ms"] >= 0 and x["ciphertext_bytes"] > 0 for x in rows)
    with pytest.raises(EncryptionError):
        run_encrypt("rot13", "a", "1")
