"""Encrypts terminal device keys in the database (AES-256-GCM).

The server must know a device key to check a terminal's signature, so it cannot be hashed. Instead it is
encrypted with a key derived (HKDF) from the same master key that protects fingerprint templates.
A stolen copy of the database is therefore useless without backend/secrets/template.key.
Keys saved in plain text by older versions are encrypted automatically when the server starts.
"""
import base64
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import models
import template_crypto

PREFIX = "enc:v1:"
_subkey = None


class KeyVaultError(Exception):
    pass


def _key() -> bytes:
    global _subkey
    if _subkey is None:
        _subkey = HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                       info=b"biopay-device-key-v1").derive(template_crypto._load_key())
    return _subkey


def is_sealed(stored: str) -> bool:
    return bool(stored) and stored.startswith(PREFIX)


def seal(plain: str, terminal_id: int) -> str:
    nonce = os.urandom(12)
    ct = AESGCM(_key()).encrypt(nonce, plain.encode(), f"terminal:{terminal_id}".encode())
    return PREFIX + base64.b64encode(nonce + ct).decode()


def reveal(stored: str, terminal_id: int) -> str:
    """Returns the plain device key. Keys that are still plain text (old data) are returned as they are."""
    if not is_sealed(stored):
        return stored
    try:
        raw = base64.b64decode(stored[len(PREFIX):])
        return AESGCM(_key()).decrypt(raw[:12], raw[12:], f"terminal:{terminal_id}".encode()).decode()
    except (InvalidTag, ValueError):
        raise KeyVaultError("Device key could not be decrypted (wrong master key or damaged data)")


def migrate_plain_device_keys(db) -> int:
    """Encrypts every device key that is still stored as plain text. Returns how many were changed."""
    changed = 0
    for terminal in db.query(models.Terminal).all():
        if not is_sealed(terminal.device_key):
            terminal.device_key = seal(terminal.device_key, terminal.id)
            changed += 1
    if changed:
        db.commit()
    return changed


def counts(db) -> dict:
    keys = [t.device_key for t in db.query(models.Terminal).all()]
    sealed = sum(1 for k in keys if is_sealed(k))
    return {"encrypted": sealed, "plain": len(keys) - sealed}