from typing import List, Literal, Optional
from pydantic import BaseModel, Field

class PaymentRequest(BaseModel):
    terminal_id: int
    sensor_slot: int
    amount: int = Field(gt=0, le=100000)
    pin: Optional[str] = None
    timestamp: int
    nonce: str = Field(min_length=8, max_length=64)
    signature: str = Field(min_length=64, max_length=64)

class EnrollRequest(BaseModel):
    name: str = Field(min_length=2, max_length=60)
    aadhaar_last4: str = Field(pattern=r"^\d{4}$")
    phone: Optional[str] = None
    pin: str = Field(pattern=r"^\d{4,6}$")
    initial_balance: int = Field(ge=0, le=100000)
    per_txn_limit: int = Field(default=500, ge=0, le=10000)
    daily_limit: int = Field(default=1000, ge=0, le=50000)
    offline_limit: int = Field(default=500, ge=0, le=5000)
    sensor_slot: Optional[int] = None
    template_b64: Optional[str] = Field(default=None, max_length=8000)   # fingerprint template from the sensor

class MerchantRequest(BaseModel):
    shop_name: str = Field(min_length=2, max_length=80)
    location: Optional[str] = None

class TopupRequest(BaseModel):
    amount: int = Field(gt=0, le=100000)


class SyncAuth(BaseModel):
    terminal_id: int
    timestamp: int
    nonce: str = Field(min_length=8, max_length=64)
    signature: str = Field(min_length=64, max_length=64)


class OfflineTxn(BaseModel):
    client_txn_id: str = Field(min_length=8, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")
    sensor_slot: int
    amount: int = Field(gt=0, le=5000)
    offline_at: int                         # unix seconds, from the terminal RTC


class OfflineBatchRequest(SyncAuth):
    transactions: List[OfflineTxn] = Field(min_length=1, max_length=200)


class LivenessRequest(SyncAuth):
    image_b64: str = Field(min_length=100, max_length=400_000)   # fingerprint image, base64


class LivenessModeRequest(BaseModel):
    mode: Literal["off", "monitor", "enforce"]


class TemplateUploadRequest(BaseModel):
    template_b64: str = Field(min_length=20, max_length=8000)
    finger_no: int = Field(default=1, ge=1, le=10)


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=60)
    password: str = Field(min_length=1, max_length=200)