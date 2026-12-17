"""AES-256-GCM wrapper.

The nonce is generated inside :meth:`encrypt` and returned alongside the
ciphertext (which includes the GCM tag, as produced by ``cryptography``).
Associated data is used to bind ciphertext to its format/header.
"""

from __future__ import annotations

import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from config import AES_GCM_NONCE_LEN, KEY_LENGTH


class CryptoEngine:
    """Small, strict AES-GCM wrapper for a 32-byte key."""

    def __init__(self, key: bytes):
        if not isinstance(key, (bytes, bytearray)) or len(key) != KEY_LENGTH:
            raise ValueError(f"Key must be {KEY_LENGTH} bytes.")
        self._aead = AESGCM(bytes(key))

    def encrypt(
        self,
        plaintext: bytes,
        *,
        aad: bytes = b"",
        nonce: bytes | None = None,
    ) -> tuple[bytes, bytes]:
        """Return ``(nonce, ciphertext_with_tag)``."""
        if not isinstance(plaintext, (bytes, bytearray)):
            raise TypeError("plaintext must be bytes")
        if nonce is None:
            nonce = secrets.token_bytes(AES_GCM_NONCE_LEN)
        if len(nonce) != AES_GCM_NONCE_LEN:
            raise ValueError(f"nonce must be {AES_GCM_NONCE_LEN} bytes")
        ciphertext = self._aead.encrypt(nonce, bytes(plaintext), aad)
        return nonce, ciphertext

    def decrypt(self, nonce: bytes, ciphertext_with_tag: bytes, *, aad: bytes = b"") -> bytes:
        """Decrypt and authenticate; raises ``InvalidTag`` on any failure."""
        if len(nonce) != AES_GCM_NONCE_LEN:
            raise ValueError(f"nonce must be {AES_GCM_NONCE_LEN} bytes")
        return self._aead.decrypt(nonce, ciphertext_with_tag, aad)


__all__ = ["CryptoEngine", "InvalidTag"]
