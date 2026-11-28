from .base import EncryptionError

INFO = {
    "name": "Caesar Cipher",
    "type": "classical",
    "security": "broken",
    "key_hint": {"en": "An integer shift, e.g. 3", "ar": "رقم صحيح للإزاحة مثل 3"},
    "default_key": "3",
    "explanation": {
        "en": "Every letter is shifted forward by a fixed number of places in the alphabet. With a shift of 3, A becomes D and B becomes E.",
        "ar": "كل حرف بيتحرك لقدام بعدد ثابت من الأماكن في الأبجدية. لو الإزاحة 3 يبقى A تبقى D و B تبقى E.",
    },
    "limitations": {
        "en": "Only 25 possible keys, so it is broken instantly by brute force. Letter frequencies are unchanged. Never use it for real secrets.",
        "ar": "فيه 25 مفتاح بس، فبيتكسر فورًا بالتجربة. وتكرار الحروف مبيتغيرش. متستخدمهوش لأي أسرار حقيقية.",
    },
}


def _key(key) -> int:
    try:
        return int(str(key).strip())
    except ValueError as exc:
        raise EncryptionError("Caesar key must be an integer.") from exc


def _shift(text: str, k: int) -> str:
    out = []
    for ch in text:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 + k) % 26 + 97))
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - 65 + k) % 26 + 65))
        else:
            out.append(ch)
    return "".join(out)


def encrypt(plaintext: str, key) -> str:
    return _shift(plaintext, _key(key))


def decrypt(ciphertext: str, key) -> str:
    return _shift(ciphertext, -_key(key))
