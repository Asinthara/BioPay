from typing import Optional
from pydantic import BaseModel, Field

class PaymentRequest(BaseModel):
    terminal_id: int
    sensor_slot: int                       # R307 chepthe slot number
    amount: int = Field(gt=0, le=100000)   # rupees
    pin: Optional[str] = None
    timestamp: int                         # unix seconds (UTC)
    nonce: str = Field(min_length=8, max_length=64)
    signature: str = Field(min_length=64, max_length=64)   # HMAC-SHA256 hex



class EnrollRequest(BaseModel):
    name: str = Field(min_length=2, max_length=60)
    aadhaar_last4: str = Field(pattern=r"^\d{4}$")
    phone: Optional[str] = None
    pin: str = Field(pattern=r"^\d{4,6}$")
    initial_balance: int = Field(ge=0, le=100000)
    per_txn_limit: int = Field(default=500, ge=0, le=10000)
    daily_limit: int = Field(default=1000, ge=0, le=50000)
    offline_limit: int = Field(default=500, ge=0, le=5000)
    sensor_slot: Optional[int] = None      # ivvakapothe server auto-assign chestundi


class MerchantRequest(BaseModel):
    shop_name: str = Field(min_length=2, max_length=80)
    location: Optional[str] = None


class TopupRequest(BaseModel):
    amount: int = Field(gt=0, le=100000)