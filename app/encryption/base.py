import string

ALPHABET = string.ascii_uppercase


class EncryptionError(ValueError):
    """Raised for invalid keys, malformed ciphertext or failed authentication."""


def letters_only(text: str) -> str:
    return "".join(c for c in text.upper() if "A" <= c <= "Z")
