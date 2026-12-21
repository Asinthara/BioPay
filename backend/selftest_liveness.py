"""Tests liveness detection against the RUNNING server.
Needs a model in backend/models/ (use make_dummy_model.py for a plumbing test) and:  pip install pillow
Start with a fresh database:  Remove-Item biopay.db ; python seed.py ; uvicorn main:app --reload
Then:                          python selftest_liveness.py
"""
import base64
import hashlib
import hmac
import io
import json
import secrets
import time
import urllib.error
import urllib.request

from testauth import admin_headers

from PIL import Image

BASE = "http://127.0.0.1:8000"
K1, K2 = "demo-key-1", "demo-key-2"
failed = 0


def call(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method, headers={"Content-Type": "application/json",**admin_headers()})
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def sign(key, msg):
    return hmac.new(key.encode(), msg.encode(), hashlib.sha256).hexdigest()


def png(gray):
    buf = io.BytesIO()
    Image.new("L", (128, 128), gray).save(buf, "PNG")
    return buf.getvalue()


def live_check(image, key=K1, tid=1, tamper=None):
    ts, n = int(time.time()), secrets.token_hex(8)
    sig = sign(key, f"{tid}|{ts}|{n}|LIVENESS|{hashlib.sha256(image).hexdigest()}")
    body = {"terminal_id": tid, "timestamp": ts, "nonce": n, "signature": sig,
            "image_b64": base64.b64encode(tamper or image).decode()}
    return call("POST", "/liveness/check", body), body


def pay(slot, amount, pin=None, tid=1, key=K1):
    ts, n = int(time.time()), secrets.token_hex(8)
    body = {"terminal_id": tid, "sensor_slot": slot, "amount": amount, "timestamp": ts, "nonce": n,
            "signature": sign(key, f"{tid}|{ts}|{n}|{slot}|{amount}|{pin or ''}")}
    if pin:
        body["pin"] = pin
    return call("POST", "/payment", body)[1]


def check(name, cond, extra=""):
    global failed
    if not cond:
        failed += 1
    print(("PASS  " if cond else "FAIL  ") + name + (f"   ({extra})" if extra != "" else ""))


LIVE, FAKE = png(200), png(40)      # with the dummy model: bright = live, dark = fake

print("\n--- LIVENESS ---")
st = call("GET", "/liveness/status")[1]
check("Model is loaded", st["model_loaded"], st.get("error") or f"threshold {st['threshold']}")

(code, d), _ = live_check(LIVE)
check("Live image is accepted", code == 200 and d["live"] is True, d)
(code, d), _ = live_check(FAKE)
check("Fake image is rejected", code == 200 and d["live"] is False, d)

call("POST", "/liveness/mode", {"mode": "off"})
check("Mode off: payment works without a check", pay(1, 10)["status"] == "success")

call("POST", "/liveness/mode", {"mode": "enforce"})
r = pay(2, 10, tid=2, key=K2)          # terminal 2 has had no liveness check at all
check("Enforce: payment without any live check is declined", r.get("code") == "LIVENESS_MISSING", r.get("code"))
live_check(LIVE)
r = pay(1, 10)
check("Enforce: payment after a live check is approved", r.get("status") == "success", r.get("status"))
r = pay(1, 10)
check("Enforce: the same live check cannot approve a second payment", r.get("code") == "LIVENESS_MISSING", r.get("code"))
live_check(FAKE)
r = pay(1, 10)
check("Enforce: payment after a FAKE check is declined", r.get("code") == "LIVENESS_FAILED", r.get("code"))
live_check(LIVE); live_check(FAKE)
check("Enforce: only the newest check counts (live then fake = declined)", pay(1, 10).get("code") == "LIVENESS_FAILED")

live_check(LIVE)
r = pay(1, 800)
check("Enforce: large payment asks for PIN and keeps the live pass", r.get("status") == "pin_required", r.get("status"))
r = pay(1, 800, "1111")
check("Enforce: PIN step succeeds with the same live pass", r.get("status") == "success", r.get("status") or r)

print("\n--- SECURITY OF THE CHECK ENDPOINT ---")
(code, d), body = live_check(LIVE)
code2, d2 = call("POST", "/liveness/check", body)
check("Replayed liveness request is rejected", code2 == 401 and d2["detail"]["code"] == "REPLAY_DETECTED", d2)
(code, d), _ = live_check(LIVE, tamper=FAKE)      # image swapped after signing
check("Swapped image is rejected (signature covers the image)", code == 401 and d["detail"]["code"] == "BAD_SIGNATURE", d)
(code, d), _ = live_check(LIVE, key="wrong-key")
check("Wrong device key is rejected", code == 401)
(code, d), _ = live_check(b"this is not an image at all" * 10)
check("Non-image data returns a clear error", code == 400 and d["detail"]["code"] == "BAD_IMAGE", d)

print("\n--- MONITOR MODE ---")
call("POST", "/liveness/mode", {"mode": "monitor"})
r = pay(2, 10, tid=2, key=K2)          # terminal 2 again: no live pass
check("Monitor: payment without a check still goes through", r.get("status") == "success", r.get("status"))
rules = [a["rule"] for a in call("GET", "/fraud/alerts")[1]]
check("Monitor: LIVENESS_MISSING alert is logged", "LIVENESS_MISSING" in rules)
check("Spoof attempts raised SPOOF_SUSPECTED alerts", "SPOOF_SUSPECTED" in rules, rules.count("SPOOF_SUSPECTED"))

call("POST", "/liveness/mode", {"mode": "off"})
print("\nALL CHECKS PASSED" if failed == 0 else f"\n{failed} CHECK(S) FAILED")