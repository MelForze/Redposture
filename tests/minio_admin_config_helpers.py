"""Controlled encrypted API fixtures; independent upstream vectors are separate."""

from __future__ import annotations

import hashlib

SECRET = "owned-minio-admin-key!42"


def encrypted(plaintext: bytes, *, secret: str = SECRET, algorithm: int = 2) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

    salt, nonce = bytes(range(32)), bytes(range(8))
    if algorithm == 2:
        key = hashlib.pbkdf2_hmac("sha256", secret.encode(), salt, 8192, 32)
    else:
        from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

        key = Argon2id(salt=salt, length=32, iterations=1, lanes=4, memory_cost=65536).derive(secret.encode())
    aead = ChaCha20Poly1305(key) if algorithm == 1 else AESGCM(key)
    seed = aead.encrypt(nonce + bytes(4), b"", b"")
    chunks = [plaintext[i : i + 16384] for i in range(0, len(plaintext), 16384)] or [b""]
    encoded = [salt, bytes([algorithm]), nonce]
    for index, chunk in enumerate(chunks, 1):
        aad = (b"\x80" if index == len(chunks) else b"\0") + seed
        encoded.append(aead.encrypt(nonce + index.to_bytes(4, "little"), chunk, aad))
    return b"".join(encoded)
