import secrets
from fastapi import HTTPException
from sqlalchemy.orm import Session
import models
from security import hash_pin

MAX_SLOTS = 100   # R307 module capacity batti marchandi (demo ki 100 saripothundi)


def _next_free_slot(db: Session) -> int:
    used = {row[0] for row in db.query(models.FingerprintTemplate.sensor_slot).all()}
    for s in range(1, MAX_SLOTS + 1):
        if s not in used:
            return s
    raise HTTPException(status_code=409, detail="Sensor memory full")


def enroll_user(db: Session, req) -> dict:
    dup = (db.query(models.User)
           .filter(models.User.name == req.name,
                   models.User.aadhaar_ref == req.aadhaar_last4).first())
    if dup:
        raise HTTPException(status_code=409, detail="User already enrolled")

    if req.initial_balance < req.offline_limit:
        raise HTTPException(
            status_code=400,
            detail=f"Initial balance must be at least the offline limit "
                   f"(Rs.{req.offline_limit}), because that amount is held for offline payments")

    if req.sensor_slot is not None:
        if not 1 <= req.sensor_slot <= MAX_SLOTS:
            raise HTTPException(status_code=400, detail=f"Slot must be 1-{MAX_SLOTS}")
        taken = (db.query(models.FingerprintTemplate)
                 .filter(models.FingerprintTemplate.sensor_slot == req.sensor_slot).first())
        if taken:
            raise HTTPException(status_code=409, detail="Sensor slot already used")
        slot = req.sensor_slot
    else:
        slot = _next_free_slot(db)

    user = models.User(name=req.name, aadhaar_ref=req.aadhaar_last4,
                       phone=req.phone, pin_hash=hash_pin(req.pin))
    db.add(user)
    db.flush()
    db.add(models.BankAccount(
        user_id=user.id, balance=req.initial_balance,
        per_txn_limit=req.per_txn_limit, daily_limit=req.daily_limit,
        offline_limit=req.offline_limit, hold_amount=req.offline_limit))
    db.add(models.FingerprintTemplate(user_id=user.id, finger_no=1, sensor_slot=slot))
    db.commit()

    return {"status": "enrolled", "user_id": user.id, "name": user.name,
            "sensor_slot": slot, "balance": req.initial_balance,
            "per_txn_limit": req.per_txn_limit, "daily_limit": req.daily_limit,
            "offline_limit": req.offline_limit,
            "next_step": f"Scan the finger into sensor slot {slot}"}


def create_merchant(db: Session, req) -> dict:
    merchant = models.Merchant(shop_name=req.shop_name)
    db.add(merchant)
    db.flush()
    device_key = secrets.token_hex(16)
    terminal = models.Terminal(merchant_id=merchant.id, device_key=device_key,
                               location=req.location or req.shop_name)
    db.add(terminal)
    db.commit()
    return {"status": "created", "merchant_id": merchant.id,
            "terminal_id": terminal.id, "device_key": device_key,
            "note": "Keep device_key secret. It will sign the terminal's requests (security step)."}