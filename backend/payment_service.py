import hashlib
from datetime import datetime
from sqlalchemy import func
from sqlalchemy.orm import Session
import models
from security import verify_pin

MAX_PIN_ATTEMPTS = 3


def _add_transaction(db: Session, *, user_id, merchant_id, terminal_id,
                     amount, status, reason=None, mode="online"):
    last = db.query(models.Transaction).order_by(models.Transaction.id.desc()).first()
    prev_hash = last.hash if last and last.hash else "GENESIS"
    now = datetime.utcnow()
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

    # 2. Fingerprint slot nunchi user ni gurtinchadam
    template = (db.query(models.FingerprintTemplate)
                .filter(models.FingerprintTemplate.sensor_slot == sensor_slot).first())
    if not template:
        return fail("Fingerprint not recognized", "NO_MATCH")
    user = template.user
    account = user.account

    # 3. User blocked / account check
    if user.status != "active":
        return fail("Account blocked", "USER_BLOCKED", user.id)
    if not account:
        return fail("No bank account linked", "NO_ACCOUNT", user.id)

    # 4. PIN rule (peddha amounts ki)
    if amount > account.per_txn_limit:
        if not pin:
            return {"status": "pin_required", "code": "PIN_REQUIRED",
                    "reason": f"PIN needed above Rs.{account.per_txn_limit}"}
        if not user.pin_hash or not verify_pin(pin, user.pin_hash):
            user.failed_attempts += 1
            if user.failed_attempts >= MAX_PIN_ATTEMPTS:
                user.status = "blocked"
                return fail("Wrong PIN. Account blocked", "USER_BLOCKED", user.id)
            left = MAX_PIN_ATTEMPTS - user.failed_attempts
            return fail(f"Wrong PIN. {left} attempts left", "WRONG_PIN", user.id)

    # 5. Daily limit (UTC day, prototype ki saripothundi)
    today_start = datetime.utcnow().replace(hour=0, minute=0, second=0, microsecond=0)
    spent_today = (db.query(func.coalesce(func.sum(models.Transaction.amount), 0))
                   .filter(models.Transaction.user_id == user.id,
                           models.Transaction.status == "success",
                           models.Transaction.created_at >= today_start).scalar())
    if spent_today + amount > account.daily_limit:
        return fail(f"Daily limit Rs.{account.daily_limit} exceeded", "DAILY_LIMIT", user.id)

    # 6. Balance check (offline hold amount vaadakunda)
    available = account.balance - account.hold_amount
    if amount > available:
        return fail(f"Insufficient balance (available Rs.{available})", "INSUFFICIENT", user.id)

    # 7. Atomic debit + credit + log
    try:
        account.balance -= amount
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