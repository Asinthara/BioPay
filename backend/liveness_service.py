"""Fingerprint liveness (anti-spoofing) for BIOPAY.

The CNN is trained separately (liveness/train_liveness.py) and exported to ONNX.
This module loads it, scores fingerprint images and keeps short-lived "liveness passes" per terminal.

Modes (changed from the Admin Console or with the BIOPAY_LIVENESS environment variable):
  off      liveness is ignored (default)
  monitor  payments without a live pass go through, but an alert is logged
  enforce  payments without a live pass are declined
"""
import io
import json
import os
from datetime import datetime, timedelta
from pathlib import Path

from sqlalchemy.orm import Session

import fraud
import models

MODEL_PATH = Path(__file__).resolve().parent / "models" / "liveness.onnx"
CONFIG_PATH = MODEL_PATH.with_name("liveness.json")
IMG_SIZE = 128                 # must match train_liveness.py
PASS_SECONDS = 30              # a successful check is valid for this long and for one payment only
MAX_IMAGE_BYTES = 300_000
MAX_IMAGE_PIXELS = 4_000_000
MODES = ("off", "monitor", "enforce")

_mode = os.getenv("BIOPAY_LIVENESS", "off").lower()
if _mode not in MODES:
    _mode = "off"
_session = None
_input_name = None
_threshold = 0.5
_error = None


class LivenessUnavailable(Exception):
    pass


# ---------- mode and status ----------
def get_mode() -> str:
    return _mode


def set_mode(mode: str) -> str:
    global _mode
    if mode not in MODES:
        raise ValueError("mode must be one of " + ", ".join(MODES))
    _mode = mode
    return _mode


def get_threshold() -> float:
    return _threshold


def _ensure_loaded() -> bool:
    """Loads the ONNX model on first use. Returns False when it is not available."""
    global _session, _input_name, _threshold, _error
    if _session is not None:
        return True
    if not MODEL_PATH.exists():
        _error = "Model file not found: backend/models/liveness.onnx"
        return False
    try:
        import onnxruntime as ort
        _session = ort.InferenceSession(str(MODEL_PATH), providers=["CPUExecutionProvider"])
        _input_name = _session.get_inputs()[0].name
        if CONFIG_PATH.exists():
            _threshold = float(json.loads(CONFIG_PATH.read_text()).get("threshold", 0.5))
        _error = None
        return True
    except Exception as e:                       # missing onnxruntime, corrupt model, ...
        _session = None
        _error = f"Could not load the model: {e}"
        return False


def status() -> dict:
    loaded = _ensure_loaded()
    return {"mode": _mode, "model_loaded": loaded, "threshold": _threshold,
            "pass_seconds": PASS_SECONDS, "error": None if loaded else _error}


# ---------- scoring ----------
def preprocess(image_bytes: bytes):
    from PIL import Image
    import numpy as np
    try:
        img = Image.open(io.BytesIO(image_bytes))
        if img.size[0] * img.size[1] > MAX_IMAGE_PIXELS:
            raise ValueError("Image is too large")
        img = img.convert("L").resize((IMG_SIZE, IMG_SIZE), Image.BILINEAR)
    except ValueError:
        raise
    except Exception:
        raise ValueError("Not a valid image file")
    arr = np.asarray(img, dtype=np.float32) / 255.0
    arr = (arr - 0.5) / 0.5                     # same normalisation as training
    return arr[None, None, :, :]


def score_image(image_bytes: bytes) -> float:
    """Returns the probability (0 to 1) that the image comes from a live finger."""
    if not _ensure_loaded():
        raise LivenessUnavailable(_error or "Liveness model is not available")
    import numpy as np
    x = preprocess(image_bytes)
    out = np.asarray(_session.run(None, {_input_name: x})[0], dtype=np.float64).reshape(-1)
    if out.size == 2:                           # logits [fake, live]
        e = np.exp(out - out.max())
        return float(e[1] / e.sum())
    if out.size == 1:                           # single logit
        return float(1.0 / (1.0 + np.exp(-out[0])))
    raise LivenessUnavailable("Unexpected model output shape")


# ---------- passes (one live check approves one payment) ----------
def record_check(db: Session, terminal_id: int, score: float) -> models.LivenessPass:
    passed = score >= _threshold
    row = models.LivenessPass(terminal_id=terminal_id, score=score, passed=passed,
                              expires_at=datetime.utcnow() + timedelta(seconds=PASS_SECONDS))
    db.add(row)
    if not passed:
        fraud.log_alert(db, rule="SPOOF_SUSPECTED", severity="high", action="declined", terminal_id=terminal_id,
                        details=f"Liveness score {score:.2f} is below the threshold {_threshold:.2f}")
    db.commit()
    return row


def pass_status(db: Session, terminal_id: int):
    """Looks only at the NEWEST check of this terminal, so an old pass can never be reused.
    Returns ("passed" | "failed" | "missing", pass_row_or_None)."""
    row = (db.query(models.LivenessPass).filter(models.LivenessPass.terminal_id == terminal_id)
           .order_by(models.LivenessPass.id.desc()).first())
    if not row or row.used or row.expires_at < datetime.utcnow():
        return "missing", None
    return ("passed" if row.passed else "failed"), row