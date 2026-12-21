"""Admin login for BIOPAY: password hashing, sessions, lockout and audit log.

Sessions are random tokens. Only the SHA-256 of a token is stored, so a stolen database cannot be used to log in.
A token travels in an HttpOnly, SameSite=Strict cookie (browser) or in an "Authorization: Bearer" header (scripts).
"""
import hashlib
import hmac
import re
import secrets
import time
from datetime import datetime, timedelta
from typing import Optional

from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

import models
from database import get_db

COOKIE_NAME = "biopay_admin"
SESSION_HOURS = 8
PBKDF2_ROUNDS = 200_000
MAX_FAILS = 5                 # wrong passwords allowed ...
LOCK_SECONDS = 300            # ... within this many seconds before the username is locked
MIN_PASSWORD = 8
_failures = {}                # username -> list of timestamps (kept in memory, reset on restart)


# ---------- passwords ----------
def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ROUNDS)
    return f"pbkdf2_sha256${PBKDF2_ROUNDS}${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _, rounds, salt_hex, hash_hex = stored.split("$")
        dk = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), int(rounds))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(dk.hex(), hash_hex)


_DUMMY_HASH = hash_password("dummy-password-for-timing")     # used when the username does not exist


def create_or_update_admin(db: Session, username: str, password: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,30}", username or ""):
        raise ValueError("Username must be 3 to 30 letters, digits, dot, dash or underscore")
    if len(password) < MIN_PASSWORD:
        raise ValueError(f"Password must be at least {MIN_PASSWORD} characters")
    if password.lower() == username.lower():
        raise ValueError("Password must not be the same as the username")
    admin = db.query(models.AdminUser).filter(models.AdminUser.username == username).first()
    if admin:
        admin.password_hash = hash_password(password)
        db.query(models.AdminSession).filter(models.AdminSession.admin_id == admin.id).delete()   # log out everywhere
        db.commit()
        return "updated"
    db.add(models.AdminUser(username=username, password_hash=hash_password(password)))
    db.commit()
    return "created"


# ---------- login, sessions ----------
def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _recent_failures(username: str):
    now = time.time()
    _failures[username] = [t for t in _failures.get(username, []) if now - t < LOCK_SECONDS]
    return _failures[username]


def login(db: Session, username: str, password: str):
    key = (username or "").lower()
    if len(_recent_failures(key)) >= MAX_FAILS:
        raise HTTPException(status_code=429, detail={
            "code": "LOGIN_LOCKED", "reason": "Too many wrong passwords. Try again in a few minutes."})
    admin = db.query(models.AdminUser).filter(models.AdminUser.username == username).first()
    ok = verify_password(password, admin.password_hash if admin else _DUMMY_HASH)   # same work for unknown users
    if not admin or not ok:
        _failures[key].append(time.time())
        raise HTTPException(status_code=401, detail={
            "code": "INVALID_LOGIN", "reason": "Wrong username or password"})
    _failures.pop(key, None)
    db.query(models.AdminSession).filter(models.AdminSession.expires_at < datetime.utcnow()).delete()
    token = secrets.token_urlsafe(32)
    db.add(models.AdminSession(admin_id=admin.id, token_hash=_hash_token(token),
                               expires_at=datetime.utcnow() + timedelta(hours=SESSION_HOURS)))
    db.commit()
    return token, admin


def logout(db: Session, token: Optional[str]):
    if token:
        db.query(models.AdminSession).filter(models.AdminSession.token_hash == _hash_token(token)).delete()
        db.commit()


def token_from_request(request: Request) -> Optional[str]:
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        return header[7:].strip()
    return request.cookies.get(COOKIE_NAME)


def require_admin(request: Request, db: Session = Depends(get_db)) -> models.AdminUser:
    """FastAPI dependency: every admin endpoint uses it."""
    token = token_from_request(request)
    session = None
    if token:
        session = (db.query(models.AdminSession)
                   .filter(models.AdminSession.token_hash == _hash_token(token)).first())
    if not session or session.expires_at < datetime.utcnow():
        raise HTTPException(status_code=401, detail={
            "code": "ADMIN_AUTH_REQUIRED", "reason": "Admin login required"})
    return db.query(models.AdminUser).filter(models.AdminUser.id == session.admin_id).first()


# ---------- audit ----------
def audit(db: Session, admin: models.AdminUser, action: str, detail: str = ""):
    db.add(models.AuditLog(admin_username=admin.username, action=action, detail=detail))
    db.commit()