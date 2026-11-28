from math import gcd

from .base import EncryptionError, letters_only

INFO = {
    "name": "Hill Cipher",
    "type": "classical",
    "security": "weak",
    "key_hint": {
        "en": "4 letters (2x2 matrix, e.g. HILL) or 9 letters (3x3 matrix, e.g. GYBNQKURP)",
        "ar": "4 حروف (مصفوفة 2x2 مثل HILL) أو 9 حروف (مصفوفة 3x3 مثل GYBNQKURP)",
    },
    "default_key": "GYBNQKURP",
    "explanation": {
        "en": "The key letters form a square matrix. Blocks of plaintext letters (A=0..Z=25) are multiplied by the matrix modulo 26. Decryption uses the inverse matrix.",
        "ar": "حروف المفتاح بتكوّن مصفوفة مربعة. كل مجموعة حروف من النص (A=0 .. Z=25) بتتضرب في المصفوفة ومعاها modulo 26. وفك التشفير بيستخدم معكوس المصفوفة.",
    },
    "limitations": {
        "en": "Fully linear, so a known-plaintext attack recovers the key with simple linear algebra. Spaces and case are lost and X padding is added.",
        "ar": "خطي بالكامل، فهجوم النص المعلوم بيطلّع المفتاح بجبر خطي بسيط. والمسافات وحالة الحروف بتضيع وبيتضاف حشو X.",
    },
}


def _minor(m, i, j):
    return [row[:j] + row[j + 1:] for k, row in enumerate(m) if k != i]


def _det(m) -> int:
    if len(m) == 1:
        return m[0][0]
    return sum((-1) ** j * m[0][j] * _det(_minor(m, 0, j)) for j in range(len(m)))


def _matrix(key) -> list[list[int]]:
    k = str(key).strip().upper()
    if not k.isalpha() or not k.isascii() or len(k) not in (4, 9):
        raise EncryptionError("Hill key must be exactly 4 or 9 letters (2x2 or 3x3 matrix).")
    n = 2 if len(k) == 4 else 3
    vals = [ord(c) - 65 for c in k]
    m = [vals[i * n:(i + 1) * n] for i in range(n)]
    if gcd(_det(m) % 26, 26) != 1:
        raise EncryptionError("Hill key matrix is not invertible modulo 26. Choose another key.")
    return m


def _inverse(m):
    n = len(m)
    inv_det = pow(_det(m) % 26, -1, 26)
    cof = [[(-1) ** (i + j) * _det(_minor(m, i, j)) for j in range(n)] for i in range(n)]
    return [[(inv_det * cof[j][i]) % 26 for j in range(n)] for i in range(n)]  # adjugate = cof^T


def _apply(text: str, m, pad: bool) -> str:
    n = len(m)
    letters = letters_only(text)
    if pad and len(letters) % n:
        letters += "X" * (n - len(letters) % n)
    if len(letters) % n:
        raise EncryptionError(f"Hill ciphertext length must be a multiple of {n}.")
    nums = [ord(c) - 65 for c in letters]
    out = []
    for i in range(0, len(nums), n):
        block = nums[i:i + n]
        out.extend((sum(m[r][c] * block[c] for c in range(n))) % 26 for r in range(n))
    return "".join(chr(v + 65) for v in out)


def encrypt(plaintext: str, key) -> str:
    return _apply(plaintext, _matrix(key), pad=True)


def decrypt(ciphertext: str, key) -> str:
    return _apply(ciphertext, _inverse(_matrix(key)), pad=False)
