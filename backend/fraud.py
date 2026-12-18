"""Fraud rules for BIOPAY. Thresholds are constants so they are easy to tune and to explain in the viva."""
from datetime import datetime, timedelta

from sqlalchemy import func
from sqlalchemy.orm import Session

import models

# Rule 1: too many payments in a short time -> decline
VELOCITY_MAX = 5
VELOCITY_WINDOW_MIN = 5

# Rule 2: paying at too many different shops in a short time -> decline
MULTI_SHOP_MAX = 2
MULTI_SHOP_WINDOW_MIN = 10

# Rule 3: amount unusually high for this customer -> ask for PIN (step-up)
UNUSUAL_MIN_HISTORY = 3
UNUSUAL_FACTOR = 3
UNUSUAL_MIN_AMOUNT = 200

# Rule 4: many unrecognised fingerprints at one terminal -> alert
NOMATCH_MAX = 5
NOMATCH_WINDOW_MIN = 5
NOMATCH_REASON = "Fingerprint not recognized"


def log_alert(db: Session, *, rule, severity, action, details, user_id=None, terminal_id=None):
    """Adds a fraud log row. The caller commits."""
    db.add(models.FraudLog(rule=rule, severity=severity, action=action, details=details,
                           user_id=user_id, terminal_id=terminal_id))


def _since(minutes: int) -> datetime:
    return datetime.utcnow() - timedelta(minutes=minutes)


def velocity_exceeded(db: Session, user_id: int) -> bool:
    n = (db.query(func.count(models.Transaction.id))
         .filter(models.Transaction.user_id == user_id,
                 models.Transaction.status == "success",
                 models.Transaction.created_at >= _since(VELOCITY_WINDOW_MIN)).scalar())
    return n >= VELOCITY_MAX


def multi_shop_exceeded(db: Session, user_id: int, merchant_id: int) -> bool:
    rows = (db.query(models.Transaction.merchant_id)
            .filter(models.Transaction.user_id == user_id,
                    models.Transaction.status == "success",
                    models.Transaction.created_at >= _since(MULTI_SHOP_WINDOW_MIN))
            .distinct().all())
    shops = {r[0] for r in rows}
    return merchant_id not in shops and len(shops) >= MULTI_SHOP_MAX


def is_unusual_amount(db: Session, user_id: int, amount: int) -> bool:
    rows = (db.query(models.Transaction.amount)
            .filter(models.Transaction.user_id == user_id, models.Transaction.status == "success")
            .order_by(models.Transaction.id.desc()).limit(20).all())
    amounts = [r[0] for r in rows]
    if len(amounts) < UNUSUAL_MIN_HISTORY:
        return False
    average = sum(amounts) / len(amounts)
    return amount > max(UNUSUAL_MIN_AMOUNT, UNUSUAL_FACTOR * average)


def check_nomatch_burst(db: Session, terminal_id: int):
    """Called after an unrecognised fingerprint was logged. Raises one alert per window."""
    n = (db.query(func.count(models.Transaction.id))
         .filter(models.Transaction.terminal_id == terminal_id,
                 models.Transaction.status == "failed",
                 models.Transaction.reason == NOMATCH_REASON,
                 models.Transaction.created_at >= _since(NOMATCH_WINDOW_MIN)).scalar())
    if n < NOMATCH_MAX:
        return
    already = (db.query(models.FraudLog.id)
               .filter(models.FraudLog.rule == "NOMATCH_BURST",
                       models.FraudLog.terminal_id == terminal_id,
                       models.FraudLog.created_at >= _since(NOMATCH_WINDOW_MIN)).first())
    if already:
        return
    log_alert(db, rule="NOMATCH_BURST", severity="high", action="alert", terminal_id=terminal_id,
              details=f"{n} unrecognised fingerprints at terminal {terminal_id} in {NOMATCH_WINDOW_MIN} minutes")
    db.commit()