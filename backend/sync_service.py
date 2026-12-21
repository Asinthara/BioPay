"""Offline mode: template/limit sync for terminals and settlement of offline payments."""
import time
from datetime import datetime, timedelta

from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

import fraud
import key_vault
import models
import template_crypto
from payment_service import _add_transaction

MAX_OFFLINE_AGE_SECONDS = 7 * 24 * 3600   # offline payments older than 7 days are rejected
MAX_FUTURE_SKEW_SECONDS = 120


def _day_bounds(moment: datetime):
    start = moment.replace(hour=0, minute=0, second=0, microsecond=0)
    return start, start + timedelta(days=1)


def _spent_on_day(db: Session, user_id: int, moment: datetime) -> int:
    start, end = _day_bounds(moment)
    return (db.query(func.coalesce(func.sum(models.Transaction.amount), 0))
            .filter(models.Transaction.user_id == user_id,
                    models.Transaction.status == "success",
                    models.Transaction.created_at >= start,
                    models.Transaction.created_at < end).scalar())


def _wrapped_template(tpl: models.FingerprintTemplate, terminal: models.Terminal):
    """The stored template, re-encrypted so that only this terminal can read it (None if no template is stored)."""
    if not tpl.template_data:
        return None
    try:
        plain = template_crypto.decrypt_template(tpl.template_data, tpl.user_id, tpl.finger_no)
        device_key = key_vault.reveal(terminal.device_key, terminal.id)
        return template_crypto.wrap_for_terminal(plain, device_key, terminal.id, tpl.sensor_slot)
    except (template_crypto.TemplateCryptoError, key_vault.KeyVaultError):
        return None                       # unreadable (wrong master key?); the terminal simply gets no template


def sync_templates(db: Session, terminal: models.Terminal) -> dict:
    """What a terminal needs to accept offline payments safely.

    The offline reserve of each customer is split between the active terminals, so honest
    terminals can never promise more money than the customer has reserved (no double spending).
    """
    active = max(1, db.query(models.Terminal).filter(models.Terminal.status == "active").count())
    users = []
    for tpl in db.query(models.FingerprintTemplate).all():
        user, account = tpl.user, tpl.user.account
        if not account:
            continue
        reserve = max(0, min(account.hold_amount, account.offline_limit))
        users.append({
            "sensor_slot": tpl.sensor_slot,
            "user_id": user.id,
            "status": user.status,
            "offline_per_txn_limit": account.offline_limit,
            "offline_allowance": reserve // active,
            "daily_remaining": max(0, account.daily_limit - _spent_on_day(db, user.id, datetime.utcnow())),
            "template": _wrapped_template(tpl, terminal),
        })
    terminal.last_sync = datetime.utcnow()
    db.commit()
    return {"terminal_id": terminal.id, "server_time": int(time.time()),
            "active_terminals": active, "template_wrap": template_crypto.WRAP_DESCRIPTION, "users": users}


def _record(db, terminal, entry, *, user_id, status, code=None, reason=None, created_at):
    """Writes the transaction and the idempotency record in one commit."""
    txn = _add_transaction(db, user_id=user_id, merchant_id=terminal.merchant_id,
                           terminal_id=terminal.id, amount=entry.amount,
                           status="success" if status == "settled" else "failed",
                           reason=reason, mode="offline", created_at=created_at)
    db.flush()
    db.add(models.OfflineSync(terminal_id=terminal.id, client_txn_id=entry.client_txn_id,
                              transaction_id=txn.id, status=status, reason=reason))
    try:
        db.commit()
    except IntegrityError:        # the same client_txn_id arrived twice at the same moment
        db.rollback()
        return {"client_txn_id": entry.client_txn_id, "status": "duplicate"}
    out = {"client_txn_id": entry.client_txn_id, "status": status, "txn_id": txn.id}
    if code:
        out["code"] = code
        out["reason"] = reason
    return out


def _settle_one(db: Session, terminal: models.Terminal, entry, now: float) -> dict:
    offline_at = entry.offline_at
    if offline_at > now + MAX_FUTURE_SKEW_SECONDS:
        return _record(db, terminal, entry, user_id=None, status="declined", code="FUTURE_TIMESTAMP",
                       reason="Offline timestamp is in the future", created_at=datetime.utcnow())
    if now - offline_at > MAX_OFFLINE_AGE_SECONDS:
        return _record(db, terminal, entry, user_id=None, status="declined", code="STALE",
                       reason="Offline payment is too old to settle", created_at=datetime.utcnow())
    when = datetime.utcfromtimestamp(offline_at)

    tpl = (db.query(models.FingerprintTemplate)
           .filter(models.FingerprintTemplate.sensor_slot == entry.sensor_slot).first())
    if not tpl or not tpl.user.account:
        return _record(db, terminal, entry, user_id=None, status="declined", code="NO_MATCH",
                       reason="Fingerprint slot is not registered", created_at=when)
    user, account, merchant = tpl.user, tpl.user.account, terminal.merchant

    def decline(code, reason, alert_rule=None, severity="medium"):
        if alert_rule:
            fraud.log_alert(db, rule=alert_rule, severity=severity, action="declined",
                            user_id=user.id, terminal_id=terminal.id, details=reason)
        return _record(db, terminal, entry, user_id=user.id, status="declined",
                       code=code, reason=reason, created_at=when)

    if entry.amount > account.offline_limit:
        return decline("OFFLINE_LIMIT", f"Above the offline limit of Rs.{account.offline_limit}",
                       "OFFLINE_RULE_VIOLATION")
    if _spent_on_day(db, user.id, when) + entry.amount > account.daily_limit:
        return decline("DAILY_LIMIT", f"Daily limit Rs.{account.daily_limit} exceeded",
                       "OFFLINE_RULE_VIOLATION")
    if entry.amount > account.balance:
        return decline("INSUFFICIENT", f"Insufficient funds (balance Rs.{account.balance})",
                       "OFFLINE_OVERSPEND", "high")

    account.balance -= entry.amount
    merchant.balance += entry.amount
    account.hold_amount = min(account.offline_limit, account.balance)   # refill the reserve
    return _record(db, terminal, entry, user_id=user.id, status="settled", created_at=when)


def settle_offline_batch(db: Session, terminal: models.Terminal, entries) -> dict:
    results, now = [], time.time()
    for entry in sorted(entries, key=lambda e: e.offline_at):
        seen = (db.query(models.OfflineSync)
                .filter(models.OfflineSync.terminal_id == terminal.id,
                        models.OfflineSync.client_txn_id == entry.client_txn_id).first())
        if seen:
            results.append({"client_txn_id": entry.client_txn_id, "status": "duplicate",
                            "original_status": seen.status})
            continue
        results.append(_settle_one(db, terminal, entry, now))
    terminal.last_sync = datetime.utcnow()
    db.commit()
    count = lambda s: sum(1 for r in results if r["status"] == s)
    return {"terminal_id": terminal.id, "received": len(entries), "settled": count("settled"),
            "declined": count("declined"), "duplicate": count("duplicate"), "results": results}
