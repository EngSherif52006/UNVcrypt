from .base import EncryptionError

INFO = {
    "name": "Rail Fence Cipher",
    "type": "classical",
    "security": "weak",
    "key_hint": {"en": "Number of rails (2 or more), e.g. 3", "ar": "عدد القضبان (2 أو أكتر) مثل 3"},
    "default_key": "3",
    "explanation": {
        "en": "The text is written in a zig-zag across several rails (rows) and then read row by row. It rearranges letters instead of replacing them (a transposition cipher).",
        "ar": "النص بيتكتب بشكل زجزاج على عدة قضبان (صفوف) وبعدين بيتقرا صف صف. بيعيد ترتيب الحروف بدل ما يستبدلها (تشفير بالنقل).",
    },
    "limitations": {
        "en": "Only a handful of useful keys and letter frequencies stay the same, so it is trivial to break by trying every rail count.",
        "ar": "عدد المفاتيح المفيدة قليل وتكرار الحروف زي ما هو، فبيتكسر بسهولة بتجربة كل عدد قضبان.",
    },
}


def _rails(key) -> int:
    try:
        r = int(str(key).strip())
    except ValueError as exc:
        raise EncryptionError("Rail Fence key must be an integer.") from exc
    if not 2 <= r <= 100:
        raise EncryptionError("Rail Fence key must be between 2 and 100.")
    return r


def _pattern(n: int, rails: int) -> list[int]:
    cycle = list(range(rails)) + list(range(rails - 2, 0, -1))
    return [cycle[i % len(cycle)] for i in range(n)]


def encrypt(plaintext: str, key) -> str:
    rails = _rails(key)
    pat = _pattern(len(plaintext), rails)
    return "".join(c for rail in range(rails) for c, p in zip(plaintext, pat) if p == rail)


def decrypt(ciphertext: str, key) -> str:
    rails = _rails(key)
    pat = _pattern(len(ciphertext), rails)
    order = sorted(range(len(ciphertext)), key=lambda i: (pat[i], i))
    out = [""] * len(ciphertext)
    for pos, idx in enumerate(order):
        out[idx] = ciphertext[pos]
    return "".join(out)
