"""AES-256-GCM encryption with a password-derived key.

File layout: MAGIC(4) | salt(16) | nonce(12) | ciphertext + tag(16)
Encrypted payload: name length(2) | original file name | file bytes
"""
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC = b"SFV1"
ITERATIONS = 600_000
HEADER = len(MAGIC) + 16 + 12


class DecryptError(Exception):
    pass


def _key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(hashes.SHA256(), 32, salt, ITERATIONS)
    return kdf.derive(password.encode("utf-8"))


def encrypt(data: bytes, filename: str, password: str) -> bytes:
    salt, nonce = os.urandom(16), os.urandom(12)
    header = MAGIC + salt + nonce
    name = filename.encode("utf-8")
    payload = len(name).to_bytes(2, "big") + name + data
    return header + AESGCM(_key(password, salt)).encrypt(nonce, payload, header)


def decrypt(blob: bytes, password: str) -> tuple[bytes, str]:
    if len(blob) < HEADER + 16 or not blob.startswith(MAGIC):
        raise DecryptError("This is not a SecureVault file, or its header is damaged.")
    header = blob[:HEADER]
    salt, nonce = header[4:20], header[20:]
    try:
        payload = AESGCM(_key(password, salt)).decrypt(nonce, blob[HEADER:], header)
    except InvalidTag:
        raise DecryptError("Wrong password, or the file has been modified.") from None
    end = 2 + int.from_bytes(payload[:2], "big")
    return payload[end:], payload[2:end].decode("utf-8")
