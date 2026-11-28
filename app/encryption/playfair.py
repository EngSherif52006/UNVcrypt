from .base import EncryptionError, letters_only

INFO = {
    "name": "Playfair Cipher",
    "type": "classical",
    "security": "weak",
    "key_hint": {"en": "A keyword, e.g. MONARCHY", "ar": "كلمة مفتاحية مثل MONARCHY"},
    "default_key": "MONARCHY",
    "explanation": {
        "en": "A 5x5 square is built from the keyword (I and J share a cell). The text is split into letter pairs and each pair is replaced using the same row, same column or rectangle rule.",
        "ar": "بنبني مربع 5x5 من الكلمة المفتاحية (I و J في نفس الخانة). النص بيتقسم لأزواج حروف وكل زوج بيتبدل بقاعدة نفس الصف أو نفس العمود أو المستطيل.",
    },
    "limitations": {
        "en": "Spaces, case and punctuation are lost, J becomes I, and filler X letters are added. Digraph frequency analysis breaks it.",
        "ar": "المسافات وحالة الحروف والعلامات بتضيع، و J بتبقى I، وبتتضاف X للحشو. وتحليل تكرار الأزواج بيكسره.",
    },
}

_LETTERS = "ABCDEFGHIKLMNOPQRSTUVWXYZ"  # no J


def _square(key) -> list[str]:
    k = letters_only(str(key)).replace("J", "I")
    if not k:
        raise EncryptionError("Playfair key must contain letters.")
    seen: list[str] = []
    for c in k + _LETTERS:
        if c not in seen:
            seen.append(c)
    return seen


def _prepare(text: str) -> list[str]:
    letters = letters_only(text).replace("J", "I")
    pairs, i = [], 0
    while i < len(letters):
        a = letters[i]
        b = letters[i + 1] if i + 1 < len(letters) else None
        if b is None or a == b:
            pairs.append(a + "X")
            i += 1
        else:
            pairs.append(a + b)
            i += 2
    return pairs


def _transform(pairs: list[str], key, step: int) -> str:
    sq = _square(key)
    pos = {c: divmod(i, 5) for i, c in enumerate(sq)}
    out = []
    for p in pairs:
        (r1, c1), (r2, c2) = pos[p[0]], pos[p[1]]
        if r1 == r2:
            out.append(sq[r1 * 5 + (c1 + step) % 5] + sq[r2 * 5 + (c2 + step) % 5])
        elif c1 == c2:
            out.append(sq[((r1 + step) % 5) * 5 + c1] + sq[((r2 + step) % 5) * 5 + c2])
        else:
            out.append(sq[r1 * 5 + c2] + sq[r2 * 5 + c1])
    return "".join(out)


def encrypt(plaintext: str, key) -> str:
    return _transform(_prepare(plaintext), key, 1)


def decrypt(ciphertext: str, key) -> str:
    letters = letters_only(ciphertext).replace("J", "I")
    if len(letters) % 2:
        raise EncryptionError("Playfair ciphertext must have an even number of letters.")
    pairs = [letters[i:i + 2] for i in range(0, len(letters), 2)]
    if any(p[0] == p[1] for p in pairs):
        raise EncryptionError("Invalid Playfair ciphertext (identical letters in a pair).")
    return _transform(pairs, key, -1)
