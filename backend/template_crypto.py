"""Fingerprint template protection for BIOPAY.

Two layers:
1. AT REST   Templates are stored in the database encrypted with AES-256-GCM. The 256-bit master key comes from the
             BIOPAY_TEMPLATE_KEY environment variable (base64) or, if that is not set, from backend/secrets/template.key
             (created automatically on first use, never commit it). The user id and finger number are bound to each
             ciphertext as associated data, so a template copied to another user fails authentication.
2. IN TRANSIT When a terminal downloads templates (/sync/templates) each one is decrypted and re-encrypted with AES-256-GCM
             under a key derived (HKDF-SHA256) from THAT terminal's device key. Another terminal cannot read it.

A template is never returned in plain text by any API, and never written to logs.
"""
import base64
import binascii
import os
import secrets
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ENV_VAR = "BIOPAY_TEMPLATE_KEY"
KEY_FILE = Path(__file__).resolve().parent / "secrets" / "template.key"
VERSION = b"\x01"                      # format version of the stored blob: VERSION | nonce(12) | ciphertext | tag(16)
NONCE_BYTES = 12
TAG_BYTES = 16
MIN_TEMPLATE_BYTES, MAX_TEMPLATE_BYTES = 16, 4096     # an R307 character file is 512 bytes
WRAP_SALT = b"biopay-template-v1"

_key = None
_key_source = None


class TemplateCryptoError(Exception):
    pass


# ---------- master key ----------
def _load_key() -> bytes:
    global _key, _key_source
    if _key is not None:
        return _key
    env = os.getenv(ENV_VAR)
    if env:
        try:
            raw = base64.b64decode(env, validate=True)
        except (binascii.Error, ValueError):
            raise TemplateCryptoError(f"{ENV_VAR} is not valid base64")
        if len(raw) != 32:
            raise TemplateCryptoError(f"{ENV_VAR} must decode to exactly 32 bytes")
        _key, _key_source = raw, "environment variable"
        return _key
    if not KEY_FILE.exists():
        KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
        try:
            with open(KEY_FILE, "xb") as f:                 # "x" = never overwrite an existing key
                f.write(secrets.token_bytes(32))
            try:
                os.chmod(KEY_FILE, 0o600)
            except OSError:
                pass                                        # not supported on every Windows setup
        except FileExistsError:
            pass
    raw = KEY_FILE.read_bytes()
    if len(raw) != 32:
        raise TemplateCryptoError("backend/secrets/template.key must contain exactly 32 bytes")
    _key, _key_source = raw, "key file (backend/secrets/template.key)"
    return _key


def key_source() -> str:
    _load_key()
    return _key_source


# ---------- input handling ----------
def decode_template_b64(value: str) -> bytes:
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise TemplateCryptoError("Template is not valid base64")
    if not MIN_TEMPLATE_BYTES <= len(raw) <= MAX_TEMPLATE_BYTES:
        raise TemplateCryptoError(f"Template must be {MIN_TEMPLATE_BYTES} to {MAX_TEMPLATE_BYTES} bytes")
    return raw


# ---------- at rest ----------
def _aad(user_id: int, finger_no: int) -> bytes:
    return f"user:{user_id}|finger:{finger_no}".encode()


def encrypt_template(plain: bytes, user_id: int, finger_no: int) -> bytes:
    if not MIN_TEMPLATE_BYTES <= len(plain) <= MAX_TEMPLATE_BYTES:
        raise TemplateCryptoError(f"Template must be {MIN_TEMPLATE_BYTES} to {MAX_TEMPLATE_BYTES} bytes")
    nonce = os.urandom(NONCE_BYTES)
    return VERSION + nonce + AESGCM(_load_key()).encrypt(nonce, plain, _aad(user_id, finger_no))


def decrypt_template(blob: bytes, user_id: int, finger_no: int) -> bytes:
    if not blob or blob[:1] != VERSION or len(blob) < 1 + NONCE_BYTES + TAG_BYTES:
        raise TemplateCryptoError("Stored template has an unknown format")
    nonce, body = blob[1:1 + NONCE_BYTES], blob[1 + NONCE_BYTES:]
    try:
        return AESGCM(_load_key()).decrypt(nonce, body, _aad(user_id, finger_no))
    except InvalidTag:
        raise TemplateCryptoError("Template failed authentication (wrong key or tampered data)")


# ---------- in transit (per terminal) ----------
def _terminal_key(device_key: str, terminal_id: int) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=WRAP_SALT,
                info=f"terminal:{terminal_id}".encode()).derive(device_key.encode())


def wrap_for_terminal(plain: bytes, device_key: str, terminal_id: int, sensor_slot: int, nonce: bytes = None) -> str:
    """base64( nonce(12) | ciphertext | tag(16) ). A fixed nonce is only for test vectors, never in production."""
    nonce = nonce or os.urandom(NONCE_BYTES)
    aad = f"{terminal_id}|{sensor_slot}".encode()
    return base64.b64encode(nonce + AESGCM(_terminal_key(device_key, terminal_id)).encrypt(nonce, plain, aad)).decode()


def unwrap_from_terminal(wrapped_b64: str, device_key: str, terminal_id: int, sensor_slot: int) -> bytes:
    """What the firmware does. Kept here as the reference implementation and for tests."""
    raw = base64.b64decode(wrapped_b64)
    aad = f"{terminal_id}|{sensor_slot}".encode()
    try:
        return AESGCM(_terminal_key(device_key, terminal_id)).decrypt(raw[:NONCE_BYTES], raw[NONCE_BYTES:], aad)
    except InvalidTag:
        raise TemplateCryptoError("Wrapped template failed authentication")


WRAP_DESCRIPTION = {
    "alg": "AES-256-GCM", "kdf": "HKDF-SHA256", "salt": WRAP_SALT.decode(), "info": "terminal:<terminal_id>",
    "ikm": "terminal device_key (UTF-8 bytes)", "aad": "<terminal_id>|<sensor_slot>",
    "format": "base64( nonce(12) | ciphertext | tag(16) )",
}
