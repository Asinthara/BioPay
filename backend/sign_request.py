import argparse
import hashlib
import hmac
import json
import secrets
import time


def sign(key, terminal_id, timestamp, nonce, slot, amount, pin):
    msg = f"{terminal_id}|{timestamp}|{nonce}|{slot}|{amount}|{pin or ''}"
    return hmac.new(key.encode(), msg.encode(), hashlib.sha256).hexdigest()


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--terminal", type=int, required=True)
    p.add_argument("--slot", type=int, required=True)
    p.add_argument("--amount", type=int, required=True)
    p.add_argument("--pin", default="")
    p.add_argument("--key", required=True, help="terminal device_key")
    p.add_argument("--age", type=int, default=0, help="timestamp ni entha seconds pata cheyyali (test kosam)")
    a = p.parse_args()

    ts = int(time.time()) - a.age
    nonce = secrets.token_hex(8)
    body = {"terminal_id": a.terminal, "sensor_slot": a.slot, "amount": a.amount,
            "timestamp": ts, "nonce": nonce,
            "signature": sign(a.key, a.terminal, ts, nonce, a.slot, a.amount, a.pin)}
    if a.pin:
        body["pin"] = a.pin
    print(json.dumps(body))