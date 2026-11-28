from .base import EncryptionError

INFO = {
    "name": "Vigenère Cipher",
    "type": "classical",
    "security": "weak",
    "key_hint": {"en": "A word made of letters, e.g. LEMON", "ar": "كلمة حروف بس مثل LEMON"},
    "default_key": "LEMON",
    "explanation": {
        "en": "A repeating keyword decides a different Caesar shift for each letter. With key LEMON the shifts are L, E, M, O, N, L, E, ...",
        "ar": "كلمة المفتاح بتتكرر وكل حرف فيها بيحدد إزاحة قيصر مختلفة لكل حرف في الرسالة.",
    },
    "limitations": {
        "en": "Broken by Kasiski examination and index of coincidence once the key length is found. Short keys repeat patterns.",
        "ar": "بيتكسر بطريقة Kasiski ومؤشر التطابق بعد معرفة طول المفتاح. والمفاتيح القصيرة بتكرر الأنماط.",
    },
}


def _shifts(key) -> list[int]:
    k = str(key).strip().upper()
    if not k or not k.isalpha() or not k.isascii():
        raise EncryptionError("Vigenère key must contain letters A-Z only.")
    return [ord(c) - 65 for c in k]


def _run(text: str, key, sign: int) -> str:
    shifts = _shifts(key)
    out, i = [], 0
    for ch in text:
        if "A" <= ch <= "Z":
            base = 65
        elif "a" <= ch <= "z":
            base = 97
        else:
            out.append(ch)
            continue
        out.append(chr((ord(ch) - base + sign * shifts[i % len(shifts)]) % 26 + base))
        i += 1
    return "".join(out)


def encrypt(plaintext: str, key) -> str:
    return _run(plaintext, key, 1)


def decrypt(ciphertext: str, key) -> str:
    return _run(ciphertext, key, -1)
