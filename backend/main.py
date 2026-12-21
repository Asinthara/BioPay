import base64
import hashlib
from pathlib import Path

from fastapi import FastAPI, Depends, HTTPException
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session
from database import Base, engine, get_db
from schemas import (PaymentRequest, EnrollRequest, MerchantRequest, TopupRequest,
                     SyncAuth, OfflineBatchRequest, LivenessRequest, LivenessModeRequest,
                     TemplateUploadRequest)
from payment_service import process_payment
from enroll_service import enroll_user, create_merchant, store_template, _decode_template
from security import (verify_terminal_request, verify_sync_templates, verify_offline_batch,
                      verify_liveness)
from sync_service import sync_templates, settle_offline_batch
import liveness_service as liveness
import template_crypto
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


@app.post("/users/{user_id}/template")
def upload_template(user_id: int, req: TemplateUploadRequest, db: Session = Depends(get_db)):
    """Stores (or replaces) the fingerprint template of an enrolled finger. It is encrypted before it is saved."""
    user = _get_user_or_404(db, user_id)
    plain = _decode_template(req.template_b64)
    store_template(db, user.id, req.finger_no, plain)
    db.commit()
    return {"user": user.name, "finger_no": req.finger_no, "stored": True, "bytes": len(plain)}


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
         "reason": t.reason, "mode": t.mode, "time": t.created_at, "hash": (t.hash or "")[:12]}
        for t in txns
    ]


# ---------- Offline sync (terminal <-> server) ----------
@app.post("/sync/templates")
def sync_templates_endpoint(req: SyncAuth, db: Session = Depends(get_db)):
    terminal = verify_sync_templates(db, terminal_id=req.terminal_id, timestamp=req.timestamp,
                                     nonce=req.nonce, signature=req.signature)
    return sync_templates(db, terminal)


@app.post("/sync/offline")
def sync_offline_endpoint(req: OfflineBatchRequest, db: Session = Depends(get_db)):
    terminal = verify_offline_batch(db, terminal_id=req.terminal_id, timestamp=req.timestamp,
                                    nonce=req.nonce, signature=req.signature,
                                    entries=req.transactions)
    return settle_offline_batch(db, terminal, req.transactions)


# ---------- Liveness (anti-spoofing) ----------
@app.get("/liveness/status")
def liveness_status():
    return liveness.status()


@app.post("/liveness/mode")
def liveness_set_mode(req: LivenessModeRequest):
    if req.mode == "enforce" and not liveness.status()["model_loaded"]:
        raise HTTPException(status_code=409, detail={
            "code": "NO_MODEL", "reason": "Cannot enforce liveness: no model is loaded"})
    liveness.set_mode(req.mode)
    return liveness.status()


@app.post("/liveness/check")
def liveness_check(req: LivenessRequest, db: Session = Depends(get_db)):
    try:
        image = base64.b64decode(req.image_b64, validate=True)
    except Exception:
        raise HTTPException(status_code=400, detail={"code": "BAD_IMAGE", "reason": "Image is not valid base64"})
    if len(image) > liveness.MAX_IMAGE_BYTES:
        raise HTTPException(status_code=413, detail={"code": "IMAGE_TOO_LARGE", "reason": "Image is too large"})
    terminal = verify_liveness(db, terminal_id=req.terminal_id, timestamp=req.timestamp, nonce=req.nonce,
                               signature=req.signature, image_sha256=hashlib.sha256(image).hexdigest())
    try:
        score = liveness.score_image(image)
    except liveness.LivenessUnavailable as e:
        raise HTTPException(status_code=503, detail={"code": "LIVENESS_UNAVAILABLE", "reason": str(e)})
    except ValueError as e:
        raise HTTPException(status_code=400, detail={"code": "BAD_IMAGE", "reason": str(e)})
    row = liveness.record_check(db, terminal.id, score)
    return {"live": row.passed, "score": round(score, 3), "threshold": liveness.get_threshold(),
            "valid_for_seconds": liveness.PASS_SECONDS}


# ---------- Data protection status ----------
@app.get("/security/status")
def security_status(db: Session = Depends(get_db)):
    try:
        source, ok = template_crypto.key_source(), True
    except template_crypto.TemplateCryptoError as e:
        source, ok = str(e), False
    stored = db.query(models.FingerprintTemplate).filter(models.FingerprintTemplate.template_data.isnot(None)).count()
    total = db.query(models.FingerprintTemplate).count()
    return {"template_encryption": {"algorithm": "AES-256-GCM", "key_loaded": ok, "key_source": source,
                                    "templates_stored": stored, "fingers_enrolled": total},
            "pin_storage": "PBKDF2-HMAC-SHA256 salted hash",
            "device_key_storage": "plain text in the database (prototype)",
            "transport": "HTTP on the local network (use TLS in production)"}


# ---------- Admin: terminals and fraud alerts ----------
@app.get("/terminals")
def list_terminals(db: Session = Depends(get_db)):
    return [
        {"id": t.id, "shop": t.merchant.shop_name, "location": t.location,
         "status": t.status, "last_sync": t.last_sync}
        for t in db.query(models.Terminal).all()
    ]


@app.get("/fraud/alerts")
def fraud_alerts(db: Session = Depends(get_db)):
    rows = db.query(models.FraudLog).order_by(models.FraudLog.id.desc()).limit(50).all()
    names = {u.id: u.name for u in db.query(models.User).all()}
    return [
        {"id": f.id, "time": f.created_at, "rule": f.rule, "severity": f.severity,
         "action": f.action, "details": f.details, "terminal_id": f.terminal_id,
         "user": names.get(f.user_id)}
        for f in rows
    ]


# ---------- Web pages (frontend folder) ----------
FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
if FRONTEND_DIR.exists():
    app.mount("/app", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="app")
