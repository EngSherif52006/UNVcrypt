"""Encryption registry: one module per algorithm, one common interface."""
import time

from . import aes, caesar, des, hill, playfair, rail_fence, vigenere
from .base import EncryptionError

ALGORITHMS = {
    "caesar": caesar,
    "hill": hill,
    "vigenere": vigenere,
    "playfair": playfair,
    "rail_fence": rail_fence,
    "des": des,
    "aes": aes,
}

MAX_PLAINTEXT = 5000
SECURITY_LABELS = {
    "broken": "Broken (trivial to attack)",
    "weak": "Weak (vulnerable to cryptanalysis)",
    "obsolete": "Obsolete (56-bit key)",
    "strong": "Strong (modern standard)",
}


def get(name: str):
    try:
        return ALGORITHMS[name]
    except KeyError as exc:
        raise EncryptionError(f"Unknown algorithm '{name}'.") from exc


def list_algorithms() -> list[dict]:
    return [{"id": k, **m.INFO, "security_label": SECURITY_LABELS[m.INFO["security"]]} for k, m in ALGORITHMS.items()]


def _check_text(text: str) -> None:
    if len(text) > MAX_PLAINTEXT:
        raise EncryptionError(f"Text is too long (max {MAX_PLAINTEXT} characters).")


def _timed(fn, *args):
    t0 = time.perf_counter_ns()
    result = fn(*args)
    return result, (time.perf_counter_ns() - t0) / 1e6


def run_encrypt(name: str, plaintext: str, key: str) -> dict:
    mod = get(name)
    _check_text(plaintext)
    ct, ms = _timed(mod.encrypt, plaintext, key)
    out = {
        "algorithm": name,
        "ciphertext": ct,
        "time_ms": round(ms, 4),
        "ciphertext_bytes": len(ct.encode("utf-8")),
    }
    if hasattr(mod, "details"):
        out["details"] = mod.details(ct)
    return out


def run_decrypt(name: str, ciphertext: str, key: str) -> dict:
    mod = get(name)
    _check_text(ciphertext)
    pt, ms = _timed(mod.decrypt, ciphertext, key)
    return {"algorithm": name, "plaintext": pt, "time_ms": round(ms, 4)}


DEFAULT_SAMPLE = "ATTACKATDAWN"


def compare(plaintext: str = DEFAULT_SAMPLE, repeats: int = 10) -> list[dict]:
    """Benchmark every algorithm with its default key; times are averaged over `repeats`."""
    _check_text(plaintext)
    repeats = max(1, min(int(repeats), 50))
    rows = []
    for name, mod in ALGORITHMS.items():
        key = mod.INFO["default_key"]
        enc_total = dec_total = 0.0
        ct = ""
        for _ in range(repeats):
            ct, e = _timed(mod.encrypt, plaintext, key)
            recovered, d = _timed(mod.decrypt, ct, key)
            enc_total += e
            dec_total += d
        rows.append({
            "algorithm": name,
            "name": mod.INFO["name"],
            "type": mod.INFO["type"],
            "security": mod.INFO["security"],
            "security_label": SECURITY_LABELS[mod.INFO["security"]],
            "encrypt_ms": round(enc_total / repeats, 4),
            "decrypt_ms": round(dec_total / repeats, 4),
            "ciphertext_bytes": len(ct.encode("utf-8")),
            "recovered_exactly": recovered == plaintext,
        })
    return rows
