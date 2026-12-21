import hashlib
import hmac
import os
import time
from datetime import datetime, timedelta

from fastapi import HTTPException
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

import key_vault
import models

TIMESTAMP_TOLERANCE_SECONDS = 120   # how far a terminal clock may differ from the server
NONCE_KEEP_MINUTES = 10             # old nonces are deleted after this time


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


# ---------- Message formats (terminal and server must build the same text) ----------
def build_message(terminal_id, timestamp, nonce, sensor_slot, amount, pin) -> str:
    """Online payment."""
    return f"{terminal_id}|{timestamp}|{nonce}|{sensor_slot}|{amount}|{pin or ''}"


def sync_templates_message(terminal_id, timestamp, nonce) -> str:
    return f"{terminal_id}|{timestamp}|{nonce}|SYNC_TEMPLATES"


def batch_digest(entries) -> str:
    """SHA-256 of the offline transactions, in the order the terminal sent them."""
    canonical = ";".join(f"{e.client_txn_id}:{e.sensor_slot}:{e.amount}:{e.offline_at}" for e in entries)
    return hashlib.sha256(canonical.encode()).hexdigest()


def offline_batch_message(terminal_id, timestamp, nonce, entries) -> str:
    return f"{terminal_id}|{timestamp}|{nonce}|OFFLINE_BATCH|{len(entries)}|{batch_digest(entries)}"

def liveness_message(terminal_id, timestamp, nonce, image_sha256) -> str:
    return f"{terminal_id}|{timestamp}|{nonce}|LIVENESS|{image_sha256}"

def compute_signature(device_key: str, message: str) -> str:
    return hmac.new(device_key.encode(), message.encode(), hashlib.sha256).hexdigest()


# ---------- Verification ----------
def _verify_message(db: Session, terminal_id, timestamp, nonce, signature, message):
    terminal = db.query(models.Terminal).filter(models.Terminal.id == terminal_id).first()
    if not terminal or terminal.status != "active":
        raise HTTPException(status_code=401, detail={
            "code": "TERMINAL_INVALID", "reason": "Unknown or inactive terminal"})

    # 1. Signature first, so forged requests never fill the nonce table
    try:
        device_key = key_vault.reveal(terminal.device_key, terminal.id)
    except key_vault.KeyVaultError:
        raise HTTPException(status_code=500, detail={
            "code": "KEY_VAULT_ERROR", "reason": "Server cannot read the terminal key"})
    expected = compute_signature(device_key, message)
    if not hmac.compare_digest(expected, signature.lower()):
        raise HTTPException(status_code=401, detail={
            "code": "BAD_SIGNATURE", "reason": "Signature does not match"})

    # 2. Timestamp freshness
    if abs(int(time.time()) - timestamp) > TIMESTAMP_TOLERANCE_SECONDS:
        raise HTTPException(status_code=401, detail={
            "code": "TIMESTAMP_EXPIRED",
            "reason": "Request too old or terminal clock is wrong"})

    # 3. Nonce (replay protection)
    cutoff = datetime.utcnow() - timedelta(minutes=NONCE_KEEP_MINUTES)
    db.query(models.UsedNonce).filter(models.UsedNonce.created_at < cutoff).delete()
    db.add(models.UsedNonce(terminal_id=terminal_id, nonce=nonce))
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=401, detail={
            "code": "REPLAY_DETECTED", "reason": "This request was already used"})
    return terminal


def verify_terminal_request(db: Session, *, terminal_id, timestamp, nonce,
                            signature, sensor_slot, amount, pin):
    message = build_message(terminal_id, timestamp, nonce, sensor_slot, amount, pin)
    return _verify_message(db, terminal_id, timestamp, nonce, signature, message)


def verify_sync_templates(db: Session, *, terminal_id, timestamp, nonce, signature):
    message = sync_templates_message(terminal_id, timestamp, nonce)
    return _verify_message(db, terminal_id, timestamp, nonce, signature, message)


def verify_offline_batch(db: Session, *, terminal_id, timestamp, nonce, signature, entries):
    message = offline_batch_message(terminal_id, timestamp, nonce, entries)
    return _verify_message(db, terminal_id, timestamp, nonce, signature, message)


def verify_liveness(db: Session, *, terminal_id, timestamp, nonce, signature, image_sha256):
    message = liveness_message(terminal_id, timestamp, nonce, image_sha256)
    return _verify_message(db, terminal_id, timestamp, nonce, signature, message)