import hashlib
import hmac
import os
from datetime import datetime, timedelta

from fastapi import HTTPException
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
import time
import models

TIMESTAMP_TOLERANCE_SECONDS = 120   # terminal clock server tho entha difference okay
NONCE_KEEP_MINUTES = 10             # pata nonces ni ee time tarvata delete chestham


# ---------- PIN hashing ----------
def hash_pin(pin: str) -> str:
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", pin.encode(), salt, 100_000)
    return salt.hex() + ":" + dk.hex()


def verify_pin(pin: str, stored: str) -> bool:
    try:
        salt_hex, hash_hex = stored.split(":")
    except ValueError:
        return False
    dk = hashlib.pbkdf2_hmac("sha256", pin.encode(), bytes.fromhex(salt_hex), 100_000)
    return hmac.compare_digest(dk.hex(), hash_hex)


# ---------- Terminal request signing ----------
def build_message(terminal_id, timestamp, nonce, sensor_slot, amount, pin) -> str:
    return f"{terminal_id}|{timestamp}|{nonce}|{sensor_slot}|{amount}|{pin or ''}"


def compute_signature(device_key: str, message: str) -> str:
    return hmac.new(device_key.encode(), message.encode(), hashlib.sha256).hexdigest()


def verify_terminal_request(db: Session, *, terminal_id, timestamp, nonce,
                            signature, sensor_slot, amount, pin):
    """Valid aithe silent ga return avthundi. Lekapothe 401 error."""
    terminal = (db.query(models.Terminal)
                .filter(models.Terminal.id == terminal_id).first())
    if not terminal:
        raise HTTPException(status_code=401, detail={
            "code": "TERMINAL_INVALID", "reason": "Unknown terminal"})

    # 1. Signature check (mundu idi, endukante invalid requests nonce table ni fill cheyyakoodadu)
    message = build_message(terminal_id, timestamp, nonce, sensor_slot, amount, pin)
    expected = compute_signature(terminal.device_key, message)
    if not hmac.compare_digest(expected, signature.lower()):
        raise HTTPException(status_code=401, detail={
            "code": "BAD_SIGNATURE", "reason": "Signature does not match"})

    # 2. Timestamp freshness
    now = int(time.time())
    if abs(now - timestamp) > TIMESTAMP_TOLERANCE_SECONDS:
        raise HTTPException(status_code=401, detail={
            "code": "TIMESTAMP_EXPIRED",
            "reason": "Request too old or terminal clock is wrong"})

    # 3. Nonce (replay attack stop)
    cutoff = datetime.utcnow() - timedelta(minutes=NONCE_KEEP_MINUTES)
    db.query(models.UsedNonce).filter(models.UsedNonce.created_at < cutoff).delete()
    db.add(models.UsedNonce(terminal_id=terminal_id, nonce=nonce))
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=401, detail={
            "code": "REPLAY_DETECTED", "reason": "This request was already used"})