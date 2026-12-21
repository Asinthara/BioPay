"""Tests admin login and device key encryption against the RUNNING server.
Start with a fresh database:   Remove-Item biopay.db ; python seed.py ; python create_admin.py admin ; uvicorn main:app --reload
Set the admin login first:     $env:BIOPAY_ADMIN_USER="admin" ; $env:BIOPAY_ADMIN_PASSWORD="your password"
Then:                          python selftest_admin.py        (run it from the backend folder)
"""
import base64
import hashlib
import hmac
import http.cookiejar
import json
import os
import secrets
import sqlite3
import time
import urllib.error
import urllib.request

import key_vault

BASE = "http://127.0.0.1:8000"
USER = os.getenv("BIOPAY_ADMIN_USER") or input("Admin username: ")
PASSWORD = os.getenv("BIOPAY_ADMIN_PASSWORD") or __import__("getpass").getpass("Admin password: ")
failed = 0


def call(method, path, body=None, headers=None, opener=None):
    data = json.dumps(body).encode() if body is not None else None
    h = {"Content-Type": "application/json", **(headers or {})}
    req = urllib.request.Request(BASE + path, data=data, method=method, headers=h)
    try:
        with (opener.open(req) if opener else urllib.request.urlopen(req)) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def code_of(resp):
    d = resp[1].get("detail")
    return d.get("code") if isinstance(d, dict) else None


def check(name, cond, extra=""):
    global failed
    if not cond:
        failed += 1
    print(("PASS  " if cond else "FAIL  ") + name + (f"   ({extra})" if extra != "" else ""))


def sign(key, msg):
    return hmac.new(key.encode(), msg.encode(), hashlib.sha256).hexdigest()


print("\n--- ADMIN ENDPOINTS NEED A LOGIN ---")
for method, path, body in [("GET", "/users", None), ("GET", "/merchants", None), ("GET", "/transactions", None),
                           ("GET", "/fraud/alerts", None), ("GET", "/terminals", None), ("GET", "/security/status", None),
                           ("GET", "/liveness/status", None), ("GET", "/audit", None), ("GET", "/admin/me", None),
                           ("POST", "/users/1/topup", {"amount": 100}), ("POST", "/users/1/unblock", {}),
                           ("POST", "/merchants", {"shop_name": "Sneaky Shop"}),
                           ("POST", "/liveness/mode", {"mode": "off"})]:
    r = call(method, path, body)
    check(f"{method} {path} without login is refused", r[0] == 401 and code_of(r) == "ADMIN_AUTH_REQUIRED", r[0])
check("A made-up token is refused", call("GET", "/users", headers={"Authorization": "Bearer not-a-real-token"})[0] == 401)

print("\n--- TERMINAL ENDPOINTS STAY OPEN (signed instead) ---")
ts, n = int(time.time()), secrets.token_hex(8)
r = call("POST", "/payment", {"terminal_id": 1, "sensor_slot": 3, "amount": 10, "timestamp": ts, "nonce": n,
                              "signature": sign("demo-key-1", f"1|{ts}|{n}|3|10|")})
check("A signed payment works without an admin login", r[0] == 200 and r[1].get("status") == "success", r[1].get("status"))
ts, n = int(time.time()), secrets.token_hex(8)
r = call("POST", "/sync/templates", {"terminal_id": 1, "timestamp": ts, "nonce": n, "signature": sign("demo-key-1", f"1|{ts}|{n}|SYNC_TEMPLATES")})
check("Template sync works without an admin login", r[0] == 200)

print("\n--- LOGIN ---")
r = call("POST", "/admin/login", {"username": USER, "password": "wrong-password"})
check("Wrong password is refused", r[0] == 401 and code_of(r) == "INVALID_LOGIN")
r2 = call("POST", "/admin/login", {"username": "no-such-user", "password": "whatever123"})
check("Unknown user gets the same message (no user enumeration)", r2[0] == 401 and r2[1] == r[1], r2[1]["detail"]["reason"])

jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
code, d = call("POST", "/admin/login", {"username": USER, "password": PASSWORD}, opener=opener)
check("Correct password logs in", code == 200 and d["username"] == USER and len(d["token"]) > 30)
token = d["token"]
cookie = [c for c in jar if c.name == "biopay_admin"]
check("Browser session cookie is set", len(cookie) == 1 and cookie[0].value == token)
raw_cookie = urllib.request.urlopen(urllib.request.Request(BASE + "/admin/login", method="POST", data=json.dumps({"username": USER, "password": PASSWORD}).encode(), headers={"Content-Type": "application/json"})).headers.get("set-cookie", "")
check("Cookie is HttpOnly and SameSite=Strict", "HttpOnly" in raw_cookie and "samesite=strict" in raw_cookie.lower(), raw_cookie.split(";")[0][:30] + "...")
check("Cookie alone is enough (browser style)", call("GET", "/admin/me", opener=opener)[0] == 200)
check("Bearer header is enough (script style)", call("GET", "/admin/me", headers={"Authorization": "Bearer " + token})[1].get("username") == USER)
H = {"Authorization": "Bearer " + token}

print("\n--- ADMIN ACTIONS AND AUDIT LOG ---")
users = call("GET", "/users", headers=H)[1]
check("Admin can list customers", isinstance(users, list) and len(users) >= 3, len(users))
uid = users[0]["id"]
code, d = call("POST", f"/users/{uid}/topup", {"amount": 123}, headers=H)
check("Admin can top up", code == 200)
call("POST", f"/users/{uid}/unblock", {}, headers=H)
shop = call("POST", "/merchants", {"shop_name": "Audit Shop"}, headers=H)[1]
audit = call("GET", "/audit", headers=H)[1]
actions = [a["action"] for a in audit]
check("Audit log records top-up, unblock and new shop", {"topup", "unblock", "new shop"} <= set(actions), actions[:5])
check("Audit log names the admin and the amount", any(a["admin"] == USER and "+Rs.123" in (a["detail"] or "") for a in audit))

print("\n--- DEVICE KEYS ARE ENCRYPTED ---")
conn = sqlite3.connect("biopay.db")
rows = conn.execute("select id, device_key from terminals").fetchall()
check("Every device key in the database is ciphertext", all(k.startswith("enc:v1:") for _, k in rows), f"{len(rows)} terminals")
check("Demo keys are not visible in the database file", not any("demo-key" in k for _, k in rows))
check("New shop key is stored encrypted and was shown once",
      len(shop["device_key"]) == 32 and not any(shop["device_key"] in k for _, k in rows))
stored = dict(rows)[shop["terminal_id"]]
check("Vault decrypts the new shop key back", key_vault.reveal(stored, shop["terminal_id"]) == shop["device_key"])
try:
    key_vault.reveal(stored, shop["terminal_id"] + 1); moved_ok = False
except key_vault.KeyVaultError:
    moved_ok = True
check("Ciphertext is bound to its terminal id", moved_ok)
ts, n = int(time.time()), secrets.token_hex(8)
r = call("POST", "/payment", {"terminal_id": shop["terminal_id"], "sensor_slot": 3, "amount": 10, "timestamp": ts, "nonce": n,
                              "signature": sign(shop["device_key"], f"{shop['terminal_id']}|{ts}|{n}|3|10|")})
check("Signatures still verify with the encrypted key", r[0] == 200 and r[1].get("status") in ("success", "failed"), r[1].get("code") or r[1].get("status"))
st = call("GET", "/security/status", headers=H)[1]
check("Status reports all keys encrypted", st["device_keys"]["plain"] == 0 and st["device_key_storage"] == "AES-256-GCM encrypted", st["device_keys"])

print("\n--- LOGOUT AND LOCKOUT ---")
code, _ = call("POST", "/admin/logout", {}, headers=H)
check("Logout works", code == 200)
check("The old token no longer works", call("GET", "/admin/me", headers=H)[0] == 401)
for _ in range(5):
    call("POST", "/admin/login", {"username": "lock-test", "password": "wrong-password-1"})
r = call("POST", "/admin/login", {"username": "lock-test", "password": "wrong-password-1"})
check("Five wrong passwords lock the username (HTTP 429)", r[0] == 429 and code_of(r) == "LOGIN_LOCKED", r[0])
check("The real admin is not affected by another user's lockout", call("POST", "/admin/login", {"username": USER, "password": PASSWORD})[0] == 200)

print("\nALL CHECKS PASSED" if failed == 0 else f"\n{failed} CHECK(S) FAILED")