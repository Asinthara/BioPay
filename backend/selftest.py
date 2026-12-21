"""Runs the fraud-rule and offline-sync scenarios against the RUNNING server.
Start with a fresh database:  Remove-Item biopay.db ; python seed.py ; uvicorn main:app --reload
Then in a second terminal:    python selftest.py
"""
import hashlib
import hmac
import json
import secrets
import time
import urllib.error
import urllib.request

from testauth import admin_headers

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


def pay(tid, key, slot, amount, pin=None):
    ts, n = int(time.time()), secrets.token_hex(8)
    body = {"terminal_id": tid, "sensor_slot": slot, "amount": amount, "timestamp": ts, "nonce": n,
            "signature": sign(key, f"{tid}|{ts}|{n}|{slot}|{amount}|{pin or ''}")}
    if pin:
        body["pin"] = pin
    return call("POST", "/payment", body)[1]


def templates(tid, key):
    ts, n = int(time.time()), secrets.token_hex(8)
    return {"terminal_id": tid, "timestamp": ts, "nonce": n, "signature": sign(key, f"{tid}|{ts}|{n}|SYNC_TEMPLATES")}


def batch(tid, key, txs):
    """txs: list of (client_txn_id, slot, amount, seconds_ago)"""
    entries = [{"client_txn_id": i, "sensor_slot": s, "amount": a, "offline_at": int(time.time()) - ago} for i, s, a, ago in txs]
    canonical = ";".join(f"{e['client_txn_id']}:{e['sensor_slot']}:{e['amount']}:{e['offline_at']}" for e in entries)
    ts, n = int(time.time()), secrets.token_hex(8)
    msg = f"{tid}|{ts}|{n}|OFFLINE_BATCH|{len(entries)}|{hashlib.sha256(canonical.encode()).hexdigest()}"
    return {"terminal_id": tid, "timestamp": ts, "nonce": n, "signature": sign(key, msg), "transactions": entries}


def check(name, cond, extra=""):
    global failed
    if not cond:
        failed += 1
    print(("PASS  " if cond else "FAIL  ") + name + (f"   ({extra})" if extra != "" else ""))


run = secrets.token_hex(3)   # makes offline transaction ids unique on every run

print("\n--- FRAUD RULES ---")
res = [pay(1, K1, 1, 10)["status"] for _ in range(5)]
check("Rule 1 velocity: 5 small payments are fine", res == ["success"] * 5)
r = pay(1, K1, 1, 10)
check("Rule 1 velocity: 6th payment in 5 minutes is declined", r.get("code") == "FRAUD_VELOCITY", r.get("code"))

for _ in range(3):
    pay(1, K1, 2, 20)
r = pay(1, K1, 2, 300)
check("Rule 3 unusual amount: PIN asked even though below the limit", r.get("status") == "pin_required", r.get("reason"))
check("Rule 3 unusual amount: approved with the correct PIN", pay(1, K1, 2, 300, "2222").get("status") == "success")

shop = call("POST", "/merchants", {"shop_name": "Selftest Shop " + run})[1]
check("Rule 2 multi-shop: shop 1 ok", pay(1, K1, 3, 10).get("status") == "success")
check("Rule 2 multi-shop: shop 2 ok", pay(2, K2, 3, 10).get("status") == "success")
r = pay(shop["terminal_id"], shop["device_key"], 3, 10)
check("Rule 2 multi-shop: third shop in 10 minutes is declined", r.get("code") == "FRAUD_MULTI_SHOP", r.get("code"))

for _ in range(5):
    pay(2, K2, 99, 50)
rules = [a["rule"] for a in call("GET", "/fraud/alerts")[1]]
check("Rule 4 repeated unknown fingerprints: one alert", rules.count("NOMATCH_BURST") == 1, rules.count("NOMATCH_BURST"))
check("Fraud log holds all rule types", {"VELOCITY", "UNUSUAL_AMOUNT", "MULTI_SHOP", "NOMATCH_BURST"} <= set(rules), sorted(set(rules)))

print("\n--- OFFLINE SYNC ---")
code, d = call("POST", "/sync/templates", templates(1, K1))
check("Terminal downloads offline rules", code == 200 and len(d["users"]) >= 3, f"{len(d['users'])} users")
one = [u for u in d["users"] if u["sensor_slot"] == 1][0]
check("Reserve of Rs.500 is split between active terminals", one["offline_allowance"] == 500 // d["active_terminals"],
      f"{d['active_terminals']} terminals -> Rs.{one['offline_allowance']} each")
check("Wrong device key is rejected", call("POST", "/sync/templates", templates(1, "bad-key"))[0] == 401)

before = {u["name"]: u["balance"] for u in call("GET", "/users")[1]}
b = batch(1, K1, [(f"a{run}0001", 1, 200, 30), (f"a{run}0002", 2, 100, 60)])
code, d = call("POST", "/sync/offline", b)
check("Offline batch: both payments settle", code == 200 and d["settled"] == 2, d.get("settled"))
after = {u["name"]: u["balance"] for u in call("GET", "/users")[1]}
check("Offline batch: customer balances reduced", after["Ravi"] == before["Ravi"] - 200 and after["Sita"] == before["Sita"] - 100)
code, d = call("POST", "/sync/offline", batch(1, K1, [(f"a{run}0001", 1, 200, 30), (f"a{run}0002", 2, 100, 60)]))
check("Idempotency: same payments sent again are duplicates", d["duplicate"] == 2 and d["settled"] == 0)
again = {u["name"]: u["balance"] for u in call("GET", "/users")[1]}
check("Idempotency: no double debit", again == after)

code, d = call("POST", "/sync/offline", batch(1, K1, [(f"b{run}0001", 3, 600, 10), (f"b{run}0002", 99, 50, 10), (f"b{run}0003", 1, 100, 700000)]))
codes = {x["client_txn_id"]: x.get("code") for x in d["results"]}
check("Declined: above the offline limit", codes[f"b{run}0001"] == "OFFLINE_LIMIT")
check("Declined: unknown fingerprint slot", codes[f"b{run}0002"] == "NO_MATCH")
check("Declined: payment older than 7 days", codes[f"b{run}0003"] == "STALE")

bad = batch(1, K1, [(f"c{run}0001", 1, 100, 10)])
bad["transactions"][0]["amount"] = 900
check("Tampered batch is rejected", call("POST", "/sync/offline", bad)[1]["detail"]["code"] == "BAD_SIGNATURE")
same = batch(1, K1, [(f"c{run}0002", 1, 100, 10)])
call("POST", "/sync/offline", same)
check("Replayed batch is rejected", call("POST", "/sync/offline", same)[1]["detail"]["code"] == "REPLAY_DETECTED")

print("\nALL CHECKS PASSED" if failed == 0 else f"\n{failed} CHECK(S) FAILED")