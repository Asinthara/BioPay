import hashlib
from datetime import datetime

from sqlalchemy import func
from sqlalchemy.orm import Session

import fraud
import liveness_service as liveness
import models
from security import verify_pin

MAX_PIN_ATTEMPTS = 3


def _add_transaction(db: Session, *, user_id, merchant_id, terminal_id, amount, status,
                     reason=None, mode="online", created_at=None):
    last = db.query(models.Transaction).order_by(models.Transaction.id.desc()).first()
    prev_hash = last.hash if last and last.hash else "GENESIS"
    now = created_at or datetime.utcnow()
    raw = f"{prev_hash}|{user_id}|{merchant_id}|{terminal_id}|{amount}|{mode}|{status}|{now.isoformat()}"
    txn = models.Transaction(
        user_id=user_id, merchant_id=merchant_id, terminal_id=terminal_id,
        amount=amount, mode=mode, status=status, reason=reason,
        created_at=now, prev_hash=prev_hash,
        hash=hashlib.sha256(raw.encode()).hexdigest(),
    )
    db.add(txn)
    return txn


def process_payment(db: Session, terminal_id: int, sensor_slot: int,
                    amount: int, pin: str | None = None) -> dict:
    # 1. Terminal check
    terminal = (db.query(models.Terminal)
                .filter(models.Terminal.id == terminal_id,
                        models.Terminal.status == "active").first())
    if not terminal or terminal.merchant.status != "active":
        return {"status": "failed", "code": "TERMINAL_INVALID",
                "reason": "Unknown or inactive terminal"}
    merchant = terminal.merchant

    def fail(reason, code, user_id=None):
        _add_transaction(db, user_id=user_id, merchant_id=merchant.id,
                         terminal_id=terminal.id, amount=amount,
                         status="failed", reason=reason)
        db.commit()
        return {"status": "failed", "code": code, "reason": reason}

    # 2. Identify the user from the fingerprint slot
    template = (db.query(models.FingerprintTemplate)
                .filter(models.FingerprintTemplate.sensor_slot == sensor_slot).first())
    if not template:
        result = fail(fraud.NOMATCH_REASON, "NO_MATCH")
        fraud.check_nomatch_burst(db, terminal.id)      # Fraud rule 4
        return result
    user = template.user
    account = user.account

    # 3. Account status
    if user.status != "active":
        return fail("Account blocked", "USER_BLOCKED", user.id)
    if not account:
        return fail("No bank account linked", "NO_ACCOUNT", user.id)

        # 3b. Liveness (anti-spoofing): a live check must have passed at this terminal just before
    live_pass = None
    live_mode = liveness.get_mode()
    if live_mode != "off":
        live_state, live_pass = liveness.pass_status(db, terminal.id)
        if live_state != "passed":
            if live_mode == "enforce":
                if live_state == "failed":
                    return fail("Live finger not confirmed", "LIVENESS_FAILED", user.id)
                return fail("Fingerprint liveness check required", "LIVENESS_MISSING", user.id)
            if live_state == "missing":          # monitor mode: allow the payment, but raise an alert
                fraud.log_alert(db, rule="LIVENESS_MISSING", severity="low", action="alert",
                                user_id=user.id, terminal_id=terminal.id,
                                details="Payment without a liveness check")
                db.commit()
            live_pass = None
    # 4. Fraud rule 1: velocity
    if fraud.velocity_exceeded(db, user.id):
        fraud.log_alert(db, rule="VELOCITY", severity="high", action="declined",
                        user_id=user.id, terminal_id=terminal.id,
                        details=f"More than {fraud.VELOCITY_MAX} payments in {fraud.VELOCITY_WINDOW_MIN} minutes")
        return fail("Too many payments in a short time", "FRAUD_VELOCITY", user.id)

    # 5. Fraud rule 2: too many different shops
    if fraud.multi_shop_exceeded(db, user.id, merchant.id):
        fraud.log_alert(db, rule="MULTI_SHOP", severity="high", action="declined",
                        user_id=user.id, terminal_id=terminal.id,
                        details=f"Payments at more than {fraud.MULTI_SHOP_MAX} different shops "
                                f"in {fraud.MULTI_SHOP_WINDOW_MIN} minutes")
        return fail("Payments at too many different shops in a short time", "FRAUD_MULTI_SHOP", user.id)

    # 6. PIN rule: large amount OR fraud rule 3 (unusual amount -> step-up PIN)
    over_limit = amount > account.per_txn_limit
    unusual = fraud.is_unusual_amount(db, user.id, amount)
    if over_limit or unusual:
        if not pin:
            if unusual and not over_limit:
                fraud.log_alert(db, rule="UNUSUAL_AMOUNT", severity="medium", action="step_up",
                                user_id=user.id, terminal_id=terminal.id,
                                details=f"Rs.{amount} is unusually high for this customer")
                db.commit()
                reason = "Unusual amount for this customer. PIN required."
            else:
                reason = f"PIN needed above Rs.{account.per_txn_limit}"
            return {"status": "pin_required", "code": "PIN_REQUIRED", "reason": reason}
        if not user.pin_hash or not verify_pin(pin, user.pin_hash):
            user.failed_attempts += 1
            if user.failed_attempts >= MAX_PIN_ATTEMPTS:
                user.status = "blocked"
                return fail("Wrong PIN. Account blocked", "USER_BLOCKED", user.id)
            left = MAX_PIN_ATTEMPTS - user.failed_attempts
            return fail(f"Wrong PIN. {left} attempts left", "WRONG_PIN", user.id)

    # 7. Daily limit (UTC day, fine for a prototype)
    today_start = datetime.utcnow().replace(hour=0, minute=0, second=0, microsecond=0)
    spent_today = (db.query(func.coalesce(func.sum(models.Transaction.amount), 0))
                   .filter(models.Transaction.user_id == user.id,
                           models.Transaction.status == "success",
                           models.Transaction.created_at >= today_start).scalar())
    if spent_today + amount > account.daily_limit:
        return fail(f"Daily limit Rs.{account.daily_limit} exceeded", "DAILY_LIMIT", user.id)

    # 8. Balance check (the offline reserve is not available for online payments)
    available = account.balance - account.hold_amount
    if amount > available:
        return fail(f"Insufficient balance (available Rs.{available})", "INSUFFICIENT", user.id)

    # 9. Atomic debit + credit + log
    try:
        account.balance -= amount
        user.failed_attempts = 0
        if live_pass is not None:
            live_pass.used = True               # one live check approves one payment
        merchant.balance += amount
        user.failed_attempts = 0
        txn = _add_transaction(db, user_id=user.id, merchant_id=merchant.id,
                               terminal_id=terminal.id, amount=amount, status="success")
        db.commit()
    except Exception:
        db.rollback()
        raise

    return {"status": "success", "txn_id": txn.id, "user": user.name,
            "merchant": merchant.shop_name, "amount": amount,
            "new_balance": account.balance}