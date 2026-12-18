"""Test helper: builds signed JSON for /sync/templates and /sync/offline (same logic the firmware will use)."""
import argparse
import hashlib
import hmac
import json
import secrets
import time


def sign(key, message):
    return hmac.new(key.encode(), message.encode(), hashlib.sha256).hexdigest()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("mode", choices=["templates", "batch"])
    p.add_argument("--terminal", type=int, required=True)
    p.add_argument("--key", required=True, help="terminal device_key")
    p.add_argument("--tx", action="append", default=[],
                   help="slot,amount,seconds_ago[,id]   (use several --tx for several payments)")
    a = p.parse_args()

    ts, nonce = int(time.time()), secrets.token_hex(8)
    if a.mode == "templates":
        body = {"terminal_id": a.terminal, "timestamp": ts, "nonce": nonce,
                "signature": sign(a.key, f"{a.terminal}|{ts}|{nonce}|SYNC_TEMPLATES")}
        print(json.dumps(body))
        return

    txs = []
    for item in a.tx:
        parts = item.split(",")
        slot, amount, ago = int(parts[0]), int(parts[1]), int(parts[2])
        tid = parts[3] if len(parts) > 3 else "off" + secrets.token_hex(6)
        txs.append({"client_txn_id": tid, "sensor_slot": slot, "amount": amount, "offline_at": int(time.time()) - ago})
    canonical = ";".join(f"{t['client_txn_id']}:{t['sensor_slot']}:{t['amount']}:{t['offline_at']}" for t in txs)
    digest = hashlib.sha256(canonical.encode()).hexdigest()
    msg = f"{a.terminal}|{ts}|{nonce}|OFFLINE_BATCH|{len(txs)}|{digest}"
    print(json.dumps({"terminal_id": a.terminal, "timestamp": ts, "nonce": nonce,
                      "signature": sign(a.key, msg), "transactions": txs}))


if __name__ == "__main__":
    main()