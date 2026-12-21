from datetime import datetime
from sqlalchemy import Column, Integer, String, ForeignKey, DateTime, LargeBinary, UniqueConstraint, Float, Boolean
from sqlalchemy.orm import relationship
from database import Base


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    name = Column(String, nullable=False)
    aadhaar_ref = Column(String)              # last 4 digits only (masked)
    phone = Column(String, nullable=True)
    pin_hash = Column(String, nullable=True)  # PIN ni hash chesi store chestham
    status = Column(String, default="active")  # active / blocked
    failed_attempts = Column(Integer, default=0)
    created_at = Column(DateTime, default=datetime.utcnow)

    account = relationship("BankAccount", back_populates="user", uselist=False)
    templates = relationship("FingerprintTemplate", back_populates="user")


class BankAccount(Base):
    __tablename__ = "bank_accounts"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), unique=True)
    bank_name = Column(String, default="DemoBank")
    balance = Column(Integer, default=0)          # rupees
    per_txn_limit = Column(Integer, default=500)  # PIN lekunda max per payment
    daily_limit = Column(Integer, default=1000)
    offline_limit = Column(Integer, default=500)  # offline mode max
    hold_amount = Column(Integer, default=0)      # offline kosam reserve

    user = relationship("User", back_populates="account")


class FingerprintTemplate(Base):
    __tablename__ = "fingerprint_templates"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"))
    finger_no = Column(Integer, default=1)        # 1, 2, 3 (okaru multiple vellu)
    sensor_slot = Column(Integer, unique=True)    # R307 lo slot number
    template_data = Column(LargeBinary, nullable=True)  # later: encrypted template
    created_at = Column(DateTime, default=datetime.utcnow)

    user = relationship("User", back_populates="templates")


class Merchant(Base):
    __tablename__ = "merchants"
    id = Column(Integer, primary_key=True)
    shop_name = Column(String, nullable=False)
    balance = Column(Integer, default=0)
    status = Column(String, default="active")

    terminals = relationship("Terminal", back_populates="merchant")


class Terminal(Base):
    __tablename__ = "terminals"
    id = Column(Integer, primary_key=True)
    merchant_id = Column(Integer, ForeignKey("merchants.id"))
    device_key = Column(String, nullable=False)   # signature kosam (later)
    location = Column(String, nullable=True)
    last_sync = Column(DateTime, nullable=True)
    status = Column(String, default="active")

    merchant = relationship("Merchant", back_populates="terminals")


class Transaction(Base):
    __tablename__ = "transactions"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    merchant_id = Column(Integer, ForeignKey("merchants.id"))
    terminal_id = Column(Integer, ForeignKey("terminals.id"))
    amount = Column(Integer, nullable=False)
    mode = Column(String, default="online")       # online / offline
    status = Column(String, default="success")    # success / failed
    reason = Column(String, nullable=True)        # fail aithe karanam
    created_at = Column(DateTime, default=datetime.utcnow)
    prev_hash = Column(String, nullable=True)     # later: tamper detection
    hash = Column(String, nullable=True)


    

class UsedNonce(Base):
    __tablename__ = "used_nonces"
    id = Column(Integer, primary_key=True)
    terminal_id = Column(Integer, ForeignKey("terminals.id"), index=True)
    nonce = Column(String, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)

    __table_args__ = (UniqueConstraint("terminal_id", "nonce", name="uq_terminal_nonce"),)




class FraudLog(Base):
    __tablename__ = "fraud_logs"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    terminal_id = Column(Integer, ForeignKey("terminals.id"), nullable=True)
    rule = Column(String, nullable=False)       # VELOCITY, MULTI_SHOP, UNUSUAL_AMOUNT, ...
    severity = Column(String, default="medium")  # low / medium / high
    action = Column(String, default="alert")     # alert / declined / step_up
    details = Column(String, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)


class OfflineSync(Base):
    __tablename__ = "offline_syncs"
    id = Column(Integer, primary_key=True)
    terminal_id = Column(Integer, ForeignKey("terminals.id"), index=True)
    client_txn_id = Column(String, nullable=False)   # id created by the terminal
    transaction_id = Column(Integer, ForeignKey("transactions.id"), nullable=True)
    status = Column(String, nullable=False)          # settled / declined
    reason = Column(String, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    __table_args__ = (UniqueConstraint("terminal_id", "client_txn_id", name="uq_terminal_client_txn"),)




class LivenessPass(Base):
    __tablename__ = "liveness_passes"
    id = Column(Integer, primary_key=True)
    terminal_id = Column(Integer, ForeignKey("terminals.id"), index=True)
    score = Column(Float, nullable=False)          # probability that the finger is live (0 to 1)
    passed = Column(Boolean, default=False)
    used = Column(Boolean, default=False)          # a pass can approve only one payment
    expires_at = Column(DateTime, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)



class AdminUser(Base):
    __tablename__ = "admin_users"
    id = Column(Integer, primary_key=True)
    username = Column(String, unique=True, nullable=False)
    password_hash = Column(String, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)


class AdminSession(Base):
    __tablename__ = "admin_sessions"
    id = Column(Integer, primary_key=True)
    admin_id = Column(Integer, ForeignKey("admin_users.id"), index=True)
    token_hash = Column(String, unique=True, nullable=False)    # only the SHA-256 of the token is stored
    expires_at = Column(DateTime, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id = Column(Integer, primary_key=True)
    admin_username = Column(String, nullable=False)
    action = Column(String, nullable=False)
    detail = Column(String, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)