from pathlib import Path

from fastapi import FastAPI, Depends, HTTPException
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session
from database import Base, engine, get_db
from schemas import PaymentRequest, EnrollRequest, MerchantRequest, TopupRequest
from payment_service import process_payment
from enroll_service import enroll_user, create_merchant
from security import verify_terminal_request
import models

Base.metadata.create_all(bind=engine)

app = FastAPI(title="BIOPAY")


def _get_user_or_404(db: Session, user_id: int):
    user = db.query(models.User).filter(models.User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    return user


@app.get("/")
def home():
    return {"message": "BIOPAY server running", "web_app": "/app/"}


# ---------- Users ----------
@app.post("/users/enroll")
def enroll(req: EnrollRequest, db: Session = Depends(get_db)):
    return enroll_user(db, req)


@app.get("/users")
def list_users(db: Session = Depends(get_db)):
    users = db.query(models.User).all()
    return [
        {"id": u.id, "name": u.name, "status": u.status,
         "balance": u.account.balance if u.account else None,
         "sensor_slots": [t.sensor_slot for t in u.templates]}
        for u in users
    ]


@app.get("/users/{user_id}/balance")
def get_balance(user_id: int, db: Session = Depends(get_db)):
    user = _get_user_or_404(db, user_id)
    return {"user": user.name, "balance": user.account.balance}


@app.post("/users/{user_id}/topup")
def topup(user_id: int, req: TopupRequest, db: Session = Depends(get_db)):
    user = _get_user_or_404(db, user_id)
    if not user.account:
        raise HTTPException(status_code=400, detail="No bank account linked")
    user.account.balance += req.amount
    db.commit()
    return {"user": user.name, "new_balance": user.account.balance}


@app.post("/users/{user_id}/unblock")
def unblock(user_id: int, db: Session = Depends(get_db)):
    user = _get_user_or_404(db, user_id)
    user.status = "active"
    user.failed_attempts = 0
    db.commit()
    return {"user": user.name, "status": user.status}


# ---------- Merchants ----------
@app.post("/merchants")
def add_merchant(req: MerchantRequest, db: Session = Depends(get_db)):
    return create_merchant(db, req)


@app.get("/merchants")
def list_merchants(db: Session = Depends(get_db)):
    merchants = db.query(models.Merchant).all()
    return [
        {"id": m.id, "shop_name": m.shop_name, "balance": m.balance,
         "terminals": [t.id for t in m.terminals]}
        for m in merchants
    ]


# ---------- Payments ----------
@app.post("/payment")
def payment(req: PaymentRequest, db: Session = Depends(get_db)):
    verify_terminal_request(
        db, terminal_id=req.terminal_id, timestamp=req.timestamp,
        nonce=req.nonce, signature=req.signature,
        sensor_slot=req.sensor_slot, amount=req.amount, pin=req.pin)
    return process_payment(db, req.terminal_id, req.sensor_slot, req.amount, req.pin)


@app.get("/transactions")
def list_transactions(db: Session = Depends(get_db)):
    txns = db.query(models.Transaction).order_by(models.Transaction.id.desc()).limit(50).all()
    user_names = {u.id: u.name for u in db.query(models.User).all()}
    shop_names = {m.id: m.shop_name for m in db.query(models.Merchant).all()}
    return [
        {"id": t.id, "user_id": t.user_id, "user": user_names.get(t.user_id),
         "merchant_id": t.merchant_id, "shop": shop_names.get(t.merchant_id),
         "terminal_id": t.terminal_id, "amount": t.amount, "status": t.status,
         "reason": t.reason, "time": t.created_at, "hash": (t.hash or "")[:12]}
        for t in txns
    ]


# ---------- Web pages (frontend folder) ----------
FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
if FRONTEND_DIR.exists():
    app.mount("/app", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="app")
