"""Tests fingerprint template encryption against the RUNNING server.
Run it from the backend folder (it also reads biopay.db and imports template_crypto).
Start with a fresh database:  Remove-Item biopay.db ; python seed.py ; uvicorn main:app --reload
Then:                          python selftest_templates.py        (needs: pip install cryptography)
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
import urllib.error
import urllib.request

from testauth import admin_headers

import template_crypto as tc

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


def sync(tid, key):
    ts, n = int(time.time()), secrets.token_hex(8)
    body = {"terminal_id": tid, "timestamp": ts, "nonce": n, "signature": sign(key, f"{tid}|{ts}|{n}|SYNC_TEMPLATES")}
    return call("POST", "/sync/templates", body)[1]


def check(name, cond, extra=""):
    global failed
    if not cond:
        failed += 1
    print(("PASS  " if cond else "FAIL  ") + name + (f"   ({extra})" if extra != "" else ""))


def raises(fn, *args):
    try:
        fn(*args)
        return False
    except tc.TemplateCryptoError:
        return True


run = secrets.token_hex(2)
MARKER = b"BIOPAY-PLAINTEXT-MARKER"
PLAIN = (MARKER * 30)[:512]                       # a recognisable 512 byte "template"

print("\n--- TEMPLATE ENCRYPTION ---")
st = call("GET", "/security/status")[1]["template_encryption"]
check("Encryption key is loaded", st["key_loaded"] and st["algorithm"] == "AES-256-GCM", st["key_source"])

code, d = call("POST", "/users/enroll", {"name": "Tmpl " + run, "aadhaar_last4": "7777", "pin": "5555", "initial_balance": 2000,
                                          "template_b64": base64.b64encode(PLAIN).decode()})
check("Enrollment with a template succeeds", code == 200 and d["template_stored"] is True, d.get("name"))
uid, slot = d["user_id"], d["sensor_slot"]

blob = sqlite3.connect("biopay.db").execute("select template_data from fingerprint_templates where user_id=?", (uid,)).fetchone()[0]
check("Database holds ciphertext, not the template", blob is not None and PLAIN not in blob and MARKER not in blob)
check("Stored blob has the expected layout (1 + 12 + 512 + 16 bytes)", len(blob) == 1 + 12 + 512 + 16 and blob[:1] == b"\x01", len(blob))
check("Server key decrypts it back to the original", tc.decrypt_template(blob, uid, 1) == PLAIN)
check("Copying the blob to another user fails (bound to user id)", raises(tc.decrypt_template, blob, uid + 1, 1))
tampered = blob[:-1] + bytes([blob[-1] ^ 1])
check("A single flipped bit is detected", raises(tc.decrypt_template, tampered, uid, 1))

print("\n--- PER-TERMINAL WRAPPING ---")
s1, s2 = sync(1, K1), sync(2, K2)
u1 = [u for u in s1["users"] if u["sensor_slot"] == slot][0]
u2 = [u for u in s2["users"] if u["sensor_slot"] == slot][0]
check("Users without a template get null", [u for u in s1["users"] if u["sensor_slot"] == 1][0]["template"] is None)
check("Terminal 1 can unwrap its copy", u1["template"] and tc.unwrap_from_terminal(u1["template"], K1, 1, slot) == PLAIN)
check("Terminal 2 can unwrap its copy", tc.unwrap_from_terminal(u2["template"], K2, 2, slot) == PLAIN)
check("The two copies are different ciphertexts", u1["template"] != u2["template"])
check("Terminal 2 cannot read terminal 1's copy", raises(tc.unwrap_from_terminal, u1["template"], K2, 1, slot))
check("A copy cannot be moved to another slot", raises(tc.unwrap_from_terminal, u1["template"], K1, 1, slot + 1))
check("Response describes the wrapping format", s1["template_wrap"]["alg"] == "AES-256-GCM")

print("\n--- REPLACE AND VALIDATE ---")
NEW = bytes(range(256)) * 2
code, d = call("POST", f"/users/{uid}/template", {"template_b64": base64.b64encode(NEW).decode()})
check("Template can be replaced (re-enrolment)", code == 200 and d["bytes"] == 512, d)
u1 = [u for u in sync(1, K1)["users"] if u["sensor_slot"] == slot][0]
check("Terminals receive the new template", tc.unwrap_from_terminal(u1["template"], K1, 1, slot) == NEW)
code, d = call("POST", f"/users/{uid}/template", {"template_b64": "!!!this is not base64!!!!"})
check("Invalid base64 is rejected", code == 400 and d["detail"]["code"] == "BAD_TEMPLATE", d)
code, d = call("POST", f"/users/{uid}/template", {"template_b64": base64.b64encode(b"x" * 15).decode()})
check("Too small a template is rejected", code == 400 and d["detail"]["code"] == "BAD_TEMPLATE", d)
code, d = call("POST", f"/users/{uid}/template", {"template_b64": base64.b64encode(PLAIN).decode(), "finger_no": 5})
check("Unknown finger number returns 404", code == 404, d)
code, d = call("POST", "/users/99999/template", {"template_b64": base64.b64encode(PLAIN).decode()})
check("Unknown user returns 404", code == 404)
st = call("GET", "/security/status")[1]["template_encryption"]
check("Status counts stored templates", st["templates_stored"] >= 1 and st["fingers_enrolled"] >= 4, st)

print("\nALL CHECKS PASSED" if failed == 0 else f"\n{failed} CHECK(S) FAILED")
