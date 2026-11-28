"""DES (educational). Uses PyCryptodome when installed, otherwise a built-in pure-Python core.

Mode: CBC with a random IV and PKCS#7 padding. Output: base64(IV || ciphertext).
DES has a 56-bit key and is obsolete: it can be brute-forced. Never use it for real data.
"""
import base64
import hashlib
import os

from .base import EncryptionError

try:  # pragma: no cover - depends on environment
    from Crypto.Cipher import DES as _CryptoDES
except Exception:  # noqa: BLE001
    _CryptoDES = None

INFO = {
    "name": "DES",
    "type": "modern",
    "security": "obsolete",
    "key_hint": {
        "en": "Any passphrase, or 16 hex digits for a raw 64-bit key",
        "ar": "أي كلمة سر، أو 16 رقم hex لمفتاح خام 64 بت",
    },
    "default_key": "unicrypt",
    "explanation": {
        "en": "A block cipher that encrypts 64-bit blocks through 16 Feistel rounds using a 56-bit key. Here it runs in CBC mode with a random IV.",
        "ar": "تشفير كتل بيشفّر 64 بت في كل مرة عبر 16 جولة Feistel بمفتاح 56 بت. هنا شغال بنمط CBC مع IV عشوائي.",
    },
    "limitations": {
        "en": "The 56-bit key is brute-forced in hours with modern hardware, so DES is obsolete. There is no authentication, so tampering is not detected reliably.",
        "ar": "مفتاح 56 بت بيتكسر بالتجربة في ساعات بالعتاد الحديث، فـ DES قديم ومنتهي. ومفيش authentication فالتعديل مش بيتكشف بشكل مضمون.",
    },
}

# ---- pure-Python DES core (FIPS 46-3 tables) -------------------------------------------
IP = [58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,62,54,46,38,30,22,14,6,64,56,48,40,32,24,16,8,
      57,49,41,33,25,17,9,1,59,51,43,35,27,19,11,3,61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7]
FP = [40,8,48,16,56,24,64,32,39,7,47,15,55,23,63,31,38,6,46,14,54,22,62,30,37,5,45,13,53,21,61,29,
      36,4,44,12,52,20,60,28,35,3,43,11,51,19,59,27,34,2,42,10,50,18,58,26,33,1,41,9,49,17,57,25]
E = [32,1,2,3,4,5,4,5,6,7,8,9,8,9,10,11,12,13,12,13,14,15,16,17,
     16,17,18,19,20,21,20,21,22,23,24,25,24,25,26,27,28,29,28,29,30,31,32,1]
P = [16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,2,8,24,14,32,27,3,9,19,13,30,6,22,11,4,25]
PC1 = [57,49,41,33,25,17,9,1,58,50,42,34,26,18,10,2,59,51,43,35,27,19,11,3,60,52,44,36,
       63,55,47,39,31,23,15,7,62,54,46,38,30,22,14,6,61,53,45,37,29,21,13,5,28,20,12,4]
PC2 = [14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,26,8,16,7,27,20,13,2,
       41,52,31,37,47,55,30,40,51,45,33,48,44,49,39,56,34,53,46,42,50,36,29,32]
SHIFTS = [1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1]
SBOX = [
 [14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7,0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8,
  4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0,15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13],
 [15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10,3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5,
  0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15,13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9],
 [10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8,13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1,
  13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7,1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12],
 [7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15,13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9,
  10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4,3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14],
 [2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9,14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6,
  4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14,11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3],
 [12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11,10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8,
  9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6,4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13],
 [4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1,13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6,
  1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2,6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12],
 [13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7,1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2,
  7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8,2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11],
]


def _perm(bits, table):
    return [bits[i - 1] for i in table]


def _to_bits(data: bytes):
    return [(b >> (7 - i)) & 1 for b in data for i in range(8)]


def _to_bytes(bits) -> bytes:
    return bytes(sum(bit << (7 - j) for j, bit in enumerate(bits[i:i + 8])) for i in range(0, len(bits), 8))


def _subkeys(key8: bytes):
    k = _perm(_to_bits(key8), PC1)
    c, d = k[:28], k[28:]
    keys = []
    for s in SHIFTS:
        c, d = c[s:] + c[:s], d[s:] + d[:s]
        keys.append(_perm(c + d, PC2))
    return keys


def _block(block8: bytes, subkeys) -> bytes:
    bits = _perm(_to_bits(block8), IP)
    left, right = bits[:32], bits[32:]
    for k in subkeys:
        x = [a ^ b for a, b in zip(_perm(right, E), k)]
        out = []
        for i in range(8):
            ch = x[i * 6:(i + 1) * 6]
            row = (ch[0] << 1) | ch[5]
            col = (ch[1] << 3) | (ch[2] << 2) | (ch[3] << 1) | ch[4]
            v = SBOX[i][row * 16 + col]
            out += [(v >> 3) & 1, (v >> 2) & 1, (v >> 1) & 1, v & 1]
        f = _perm(out, P)
        left, right = right, [a ^ b for a, b in zip(left, f)]
    return _to_bytes(_perm(right + left, FP))


def des_encrypt_block(block8: bytes, key8: bytes) -> bytes:
    return _block(block8, _subkeys(key8))


def des_decrypt_block(block8: bytes, key8: bytes) -> bytes:
    return _block(block8, _subkeys(key8)[::-1])


# ---- CBC + padding --------------------------------------------------------------------
def _derive_key(key) -> bytes:
    s = str(key).strip()
    if not s:
        raise EncryptionError("DES key must not be empty.")
    if len(s) == 16:
        try:
            return bytes.fromhex(s)
        except ValueError:
            pass
    return hashlib.sha256(s.encode()).digest()[:8]


def _cbc(data: bytes, key8: bytes, iv: bytes, encrypt: bool) -> bytes:
    if _CryptoDES is not None:  # pragma: no cover
        cipher = _CryptoDES.new(key8, _CryptoDES.MODE_CBC, iv)
        return cipher.encrypt(data) if encrypt else cipher.decrypt(data)
    sk = _subkeys(key8)
    sk = sk if encrypt else sk[::-1]
    out, prev = [], iv
    for i in range(0, len(data), 8):
        blk = data[i:i + 8]
        if encrypt:
            blk = bytes(a ^ b for a, b in zip(blk, prev))
            res = _block(blk, sk)
            prev = res
        else:
            res = bytes(a ^ b for a, b in zip(_block(blk, sk), prev))
            prev = blk
        out.append(res)
    return b"".join(out)


def encrypt(plaintext: str, key) -> str:
    key8 = _derive_key(key)
    data = plaintext.encode("utf-8")
    pad = 8 - len(data) % 8
    data += bytes([pad]) * pad
    iv = os.urandom(8)
    return base64.b64encode(iv + _cbc(data, key8, iv, True)).decode()


def decrypt(ciphertext: str, key) -> str:
    key8 = _derive_key(key)
    try:
        raw = base64.b64decode(ciphertext.strip(), validate=True)
    except Exception as exc:  # noqa: BLE001
        raise EncryptionError("Ciphertext is not valid Base64.") from exc
    if len(raw) < 16 or len(raw) % 8:
        raise EncryptionError("Ciphertext has an invalid length for DES.")
    plain = _cbc(raw[8:], key8, raw[:8], False)
    pad = plain[-1]
    if not 1 <= pad <= 8 or plain[-pad:] != bytes([pad]) * pad:
        raise EncryptionError("Wrong key or corrupted ciphertext (bad padding).")
    try:
        return plain[:-pad].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise EncryptionError("Wrong key or corrupted ciphertext.") from exc
