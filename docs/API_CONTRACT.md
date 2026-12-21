# BIOPAY API Contract: Terminal and Server

**Version 1.0, 20 December 2026**
**Audience:** firmware developer (ESP32 + R307 fingerprint sensor + OLED + keypad + RTC)
**Server:** FastAPI backend of the BIOPAY project

This document is the agreement between the shop terminal and the server. If the terminal follows it exactly, payments, offline mode, liveness checks and template downloads will work with the server. Every format and every test vector below was produced by the real server code and checked by the project's automated tests.

The **Terminal Simulator** page (`frontend/terminal.html`) is a working reference. It implements the same signing, the same offline rules and the same liveness call in JavaScript.

---

## 1. Overview

```
 Customer finger                                   Local network
      |                                                  |
 +----------+  UART   +-----------+   HTTP + JSON   +-----------+    +----------+
 |  R307    |-------->|   ESP32   |---------------->|  FastAPI  |--->|  SQLite  |
 | sensor   |         | terminal  |<----------------|  server   |    |  / MySQL |
 +----------+         +-----------+                 +-----------+    +----------+
                       OLED, keypad,                 fraud rules,
                       LEDs, buzzer, RTC             limits, ledger
```

| Endpoint | Purpose | Signed by terminal |
|---|---|---|
| `POST /payment` | Online payment | Yes |
| `POST /liveness/check` | Check that the finger is real, before a payment | Yes |
| `POST /sync/templates` | Download offline rules and fingerprint templates | Yes |
| `POST /sync/offline` | Upload payments accepted while offline | Yes |
| `POST /users/enroll`, `POST /users/{id}/template` | Enrollment (kiosk or admin side) | Admin login (Bearer token) |

---

## 2. Conventions

| Item | Rule |
|---|---|
| Base URL | `http://<server-ip>:8000` on the local network |
| Body format | JSON, header `Content-Type: application/json` |
| Time | Unix seconds in UTC. Use the DS3231 RTC and set it from NTP whenever Wi-Fi is up |
| Allowed clock error | 120 seconds between terminal and server |
| Money | Whole rupees, integers |
| Signature | HMAC-SHA256, output as 64 lowercase hex characters |
| Binary data | Standard base64 with padding (RFC 4648), not the URL-safe variant |
| Nonce | 8 to 64 characters. Use 16 hex characters from 8 random bytes (`esp_random`). Never reuse a nonce. The server remembers nonces for 10 minutes |
| Text encoding | UTF-8 |

**Provisioning.** `terminal_id` and `device_key` are created on the Enrollment page ("Onboard a shop"). Store them in NVS flash. Never print the key to the serial log and never send it over the network. For the demo database, terminal 1 uses `demo-key-1` and terminal 2 uses `demo-key-2`.

---

## 3. Request signing

The signature is `HMAC-SHA256(key = device_key as UTF-8 bytes, message = the text below as UTF-8)`. Fields are joined with `|`.

| Request | Message to sign |
|---|---|
| `/payment` | `terminal_id\|timestamp\|nonce\|sensor_slot\|amount\|pin` |
| `/liveness/check` | `terminal_id\|timestamp\|nonce\|LIVENESS\|sha256_hex_of_image_bytes` |
| `/sync/templates` | `terminal_id\|timestamp\|nonce\|SYNC_TEMPLATES` |
| `/sync/offline` | `terminal_id\|timestamp\|nonce\|OFFLINE_BATCH\|count\|sha256_hex_of_canonical_list` |

Details:

- For `/payment`, `pin` is empty when no PIN is sent. The last `|` stays, so the message ends with `|`.
- For `/liveness/check`, the hash is SHA-256 of the **raw image bytes** (before base64), as 64 lowercase hex characters.
- For `/sync/offline`, the canonical list is `client_txn_id:sensor_slot:amount:offline_at` for each payment, joined with `;`, **in the order the payments appear in the request**. `count` is the number of payments.

The server checks, in this order: terminal exists and is active, signature, timestamp, nonce. Every failure returns **HTTP 401** with `detail.code`:

| `detail.code` | Meaning | What the terminal should do |
|---|---|---|
| `TERMINAL_INVALID` | Unknown or inactive terminal | Show "Terminal not authorised". Do not retry |
| `BAD_SIGNATURE` | Signature does not match | Check the device key and the message format. Do not retry the same request |
| `TIMESTAMP_EXPIRED` | Clock is more than 120 s off | Correct the RTC from NTP, then retry with a new nonce |
| `REPLAY_DETECTED` | Nonce already used | Build a new request with a new nonce |

---

## 4. Endpoints

### 4.1 `POST /payment`

Request:

```json
{
  "terminal_id": 1,
  "sensor_slot": 1,
  "amount": 150,
  "pin": "1111",
  "timestamp": 1700000000,
  "nonce": "abcdef1234567890",
  "signature": "<64 hex characters>"
}
```

| Field | Rule |
|---|---|
| `sensor_slot` | Slot number returned by the R307 after a successful search. A slot that is not registered on the server returns `NO_MATCH` |
| `amount` | 1 to 100000 |
| `pin` | Send only after the server answered `pin_required`. Leave the field out otherwise |

Response, HTTP 200, field `status`:

| `status` | Fields | Terminal action |
|---|---|---|
| `success` | `txn_id`, `user`, `merchant`, `amount`, `new_balance` | Green LED, short high beep, show amount and balance |
| `pin_required` | `code` = `PIN_REQUIRED`, `reason` | Ask for the PIN on the keypad, then send the request again with `pin` and a **new** nonce, timestamp and signature |
| `failed` | `code`, `reason` | Red LED, long low beep, show `reason` |

`failed` codes:

| `code` | Meaning |
|---|---|
| `NO_MATCH` | Fingerprint slot is not registered |
| `USER_BLOCKED` | Account blocked (three wrong PINs or admin action) |
| `NO_ACCOUNT` | No bank account linked |
| `WRONG_PIN` | PIN is wrong. `reason` says how many attempts are left. Let the user try again |
| `LIVENESS_MISSING` | Liveness mode is `enforce` and no live check was done. Run `/liveness/check` first |
| `LIVENESS_FAILED` | The newest liveness check said the finger is fake |
| `FRAUD_VELOCITY` | Too many payments by this customer in 5 minutes |
| `FRAUD_MULTI_SHOP` | Payments at too many different shops in 10 minutes |
| `DAILY_LIMIT` | The customer's daily limit would be exceeded |
| `INSUFFICIENT` | Not enough balance |
| `TERMINAL_INVALID` | Terminal inactive |

Notes:

- A PIN is requested when the amount is above the customer's no-PIN limit, **or** when the amount is unusually high for that customer. The terminal does not decide this. It only reacts to `pin_required`.
- After three wrong PINs the account is blocked.
- The liveness pass is **not** used up by a `pin_required` answer. The second request (with the PIN) uses it.

Validation errors (wrong field type, missing field, amount out of range) return **HTTP 422** with `detail` as a list of `{loc, msg, type}`.

### 4.2 `POST /liveness/check`

Call this after the sensor has captured the image and **before** `/payment`. Send the fingerprint image the R307 produced.

Request:

```json
{
  "terminal_id": 1,
  "timestamp": 1700000000,
  "nonce": "abcdef1234567890",
  "signature": "<64 hex characters>",
  "image_b64": "<base64 of the image file bytes>"
}
```

Image rules:

| Rule | Value |
|---|---|
| Format | Any common image file: **BMP**, PNG or JPEG. An 8-bit grayscale BMP is the simplest to produce on the ESP32 |
| Size | At most 300,000 bytes of raw data (`image_b64` between 100 and 400,000 characters) and at most 4,000,000 pixels. A real fingerprint image is far larger than the minimum |
| Content | The R307 image is 256 x 288 pixels. If the module sends 4-bit pixels, expand each to 8 bits (`value * 17`) before writing the BMP |

Response, HTTP 200:

```json
{ "live": true, "score": 0.97, "threshold": 0.5, "valid_for_seconds": 30 }
```

Rules:

- If `live` is `false`, show "Fake finger", red LED, long beep, and **do not send the payment**.
- A successful check is valid for **30 seconds**, for **one payment**, at **this terminal**. Only the newest check counts. A live check followed by a fake check means the finger is treated as fake.
- Always send the check, whatever the server mode. The server mode (`off`, `monitor`, `enforce`) is set by the admin. In `off` mode the check is optional, in `enforce` mode a payment without a live check is declined.

Errors:

| HTTP | `detail.code` | Meaning |
|---|---|---|
| 400 | `BAD_IMAGE` | Not valid base64, or not a readable image |
| 413 | `IMAGE_TOO_LARGE` | More than 300,000 bytes |
| 503 | `LIVENESS_UNAVAILABLE` | The server has no liveness model loaded. Show "Liveness unavailable" |
| 401 | see section 3 | Signature problems |

Liveness is not available while offline (the model runs on the server). Offline payments rely on small limits instead.

### 4.3 `POST /sync/templates`

Call this when the terminal starts, whenever it comes back online, and about every 15 minutes while online. It returns the rules needed for offline payments and the fingerprint templates for the sensor.

Request:

```json
{ "terminal_id": 1, "timestamp": 1700000000, "nonce": "abcdef1234567890", "signature": "<64 hex characters>" }
```

Response, HTTP 200:

```json
{
  "terminal_id": 1,
  "server_time": 1700000012,
  "active_terminals": 2,
  "template_wrap": { "alg": "AES-256-GCM", "kdf": "HKDF-SHA256", "salt": "biopay-template-v1",
                     "info": "terminal:<terminal_id>", "ikm": "terminal device_key (UTF-8 bytes)",
                     "aad": "<terminal_id>|<sensor_slot>", "format": "base64( nonce(12) | ciphertext | tag(16) )" },
  "users": [
    {
      "sensor_slot": 1,
      "user_id": 1,
      "status": "active",
      "offline_per_txn_limit": 500,
      "offline_allowance": 250,
      "daily_remaining": 1000,
      "template": "<wrapped template, or null>"
    }
  ]
}
```

| Field | Meaning |
|---|---|
| `server_time` | Use it to correct the RTC when the difference is large |
| `active_terminals` | Number of active terminals. A customer's offline reserve is divided between them |
| `status` | `active` or `blocked`. Never accept offline payments for a blocked customer |
| `offline_per_txn_limit` | Largest single offline payment, in rupees |
| `offline_allowance` | Total the terminal may accept offline from this customer until the next sync |
| `daily_remaining` | What is left of the customer's daily limit today |
| `template` | The fingerprint template, encrypted for this terminal only (see 4.3.1). `null` means the server holds no template for this finger |

Save the whole response in flash. It is the terminal's offline rule book.

#### 4.3.1 Decrypting a template

1. `raw = base64_decode(template)`. The first 12 bytes are the nonce, the rest is ciphertext followed by a 16-byte GCM tag.
2. Derive the key with HKDF-SHA256 (RFC 5869): `ikm` = `device_key` as UTF-8 bytes, `salt` = the ASCII text `biopay-template-v1`, `info` = the ASCII text `terminal:` followed by the terminal id (for terminal 1: `terminal:1`), output length 32 bytes. With mbedTLS use `mbedtls_hkdf`.
3. Decrypt with AES-256-GCM. The **additional authenticated data** is the ASCII text `terminal_id|sensor_slot` (for terminal 1, slot 1: `1|1`). With mbedTLS use `mbedtls_gcm_auth_decrypt`.
4. If authentication fails, discard the template. Do not load it into the sensor.
5. Load the plain template into the R307 and store it in `sensor_slot` (R307 commands in section 7).

Never log a template or write it to flash in plain form outside the sensor. A test vector is in section 8.

### 4.4 `POST /sync/offline`

Upload the queue of payments accepted while offline.

Request:

```json
{
  "terminal_id": 1,
  "timestamp": 1700000000,
  "nonce": "abcdef1234567890",
  "signature": "<64 hex characters>",
  "transactions": [
    { "client_txn_id": "off000000000001", "sensor_slot": 1, "amount": 200, "offline_at": 1699999940 },
    { "client_txn_id": "off000000000002", "sensor_slot": 2, "amount": 100, "offline_at": 1699999970 }
  ]
}
```

| Field | Rule |
|---|---|
| `transactions` | 1 to 200 payments per request. Send more requests for a longer queue |
| `client_txn_id` | Unique per payment, 8 to 64 characters from `A-Z a-z 0-9 _ -`. Create it when the payment is accepted, for example `off` plus 12 random hex characters. It is the key that prevents double settlement |
| `sensor_slot` | Slot of the matched finger |
| `amount` | 1 to 5000 |
| `offline_at` | RTC time when the payment was accepted, Unix seconds |

Response, HTTP 200:

```json
{
  "terminal_id": 1,
  "received": 2,
  "settled": 2,
  "declined": 0,
  "duplicate": 0,
  "results": [
    { "client_txn_id": "off000000000001", "status": "settled", "txn_id": 41 },
    { "client_txn_id": "off000000000002", "status": "declined", "txn_id": 42, "code": "INSUFFICIENT", "reason": "Insufficient funds (balance Rs.50)" }
  ]
}
```

Per payment `status`:

| `status` | Meaning |
|---|---|
| `settled` | Money moved from the customer to the shop |
| `declined` | Not settled. `code` and `reason` say why (below) |
| `duplicate` | This `client_txn_id` was already processed. `original_status` tells the earlier result. Nothing was changed |

Decline codes: `FUTURE_TIMESTAMP` (`offline_at` is more than 120 s in the future), `STALE` (older than 7 days), `NO_MATCH`, `OFFLINE_LIMIT`, `DAILY_LIMIT`, `INSUFFICIENT`.

Rules for the terminal:

- Results are listed in order of `offline_at`, **not** in the order sent. Match them by `client_txn_id`.
- After an HTTP 200 response, the server has processed **every** payment of the request. Delete them all from the queue. Show the shopkeeper any `declined` ones, because those were goods handed over without payment.
- After a network error, a timeout or any non-200 answer, **keep the queue** and try again later. Resending the same payments is always safe: duplicates change nothing. Use a new nonce, timestamp and signature on each attempt.
- If the answer is `TIMESTAMP_EXPIRED`, fix the RTC first.

### 4.5 Enrollment (kiosk or admin side)

These two endpoints need an **admin login**. Log in once with `POST /admin/login` (body `{"username": "...", "password": "..."}`). The answer contains a `token`. Send it in every request as the header `Authorization: Bearer <token>`. A session lasts 8 hours. After five wrong passwords the username is locked for five minutes. Create a separate account for each kiosk on the server with `python create_admin.py kiosk`.

`POST /users/enroll`

```json
{
  "name": "Anil Kumar", "aadhaar_last4": "4321", "pin": "4444",
  "initial_balance": 2000, "per_txn_limit": 500, "daily_limit": 1000, "offline_limit": 500,
  "template_b64": "<optional: template read from the R307, base64>"
}
```

The response contains `sensor_slot`, the slot number to use on the sensor, and `template_stored` (true when a template was sent). `template_b64` must decode to 16 to 4096 bytes. An R307 character file is 512 bytes.

`POST /users/{user_id}/template`

```json
{ "template_b64": "<base64>", "finger_no": 1 }
```

Stores or replaces the template of an enrolled finger. Use it for re-enrollment. The server encrypts the template before saving it.

---

## 5. Firmware flows

### 5.1 Online payment

1. Shopkeeper types the amount on the keypad. The OLED shows it.
2. Customer places a finger. The OLED shows the scanning animation or text. A real read takes about one second.
3. The R307 captures the image and searches its slots. No match: show "Fingerprint not recognised". Match: you have `sensor_slot`.
4. Send the image to `/liveness/check`. Fake: stop and show "Fake finger".
5. Send `/payment` with `sensor_slot` and `amount`.
6. `pin_required`: read the PIN on the keypad, send `/payment` again with `pin` and a new nonce. `WRONG_PIN`: let the customer enter it again.
7. Show the result with the LED and buzzer.

### 5.2 Offline payment (no network)

Use the rules saved from the last `/sync/templates`. The terminal decides locally:

```
rule   = rules.users[sensor_slot]
if rule missing                              -> decline "not registered for offline use"
if rule.status != "active"                   -> decline "account blocked"
if amount > rule.offline_per_txn_limit       -> decline "above the offline limit"
queued = sum of queued amounts for this sensor_slot
if queued + amount > rule.offline_allowance  -> decline "offline allowance used up"
if queued + amount > rule.daily_remaining    -> decline "daily limit would be exceeded"
otherwise accept:
    add { client_txn_id, sensor_slot, amount, offline_at = RTC time } to the queue
    save the queue to flash immediately (a power cut must not lose a payment)
    show "Approved (offline)"
```

No PIN is asked offline. Offline mode has no liveness check, which is why the limits are small. Recommended extra rule: refuse offline payments when the saved rules are older than 24 hours.

Why the allowance exists: each customer's offline reserve is split between the active terminals. If every terminal respects `offline_allowance`, the customer can never promise more money than the reserve, so no offline payment is lost (no double spending).

### 5.3 Back online

1. Upload the queue with `/sync/offline`.
2. On HTTP 200, clear the queue and display any declined payments.
3. Call `/sync/templates` to get fresh rules, because the allowance starts again after settlement.

### 5.4 Enrollment at a kiosk

1. The operator creates the customer on the Enrollment page. The server returns `sensor_slot`.
2. Capture the finger on the R307 (two images combined into one model) and store it in `sensor_slot`.
3. Read the template back from the sensor and send it with `POST /users/{id}/template`.
4. Every terminal receives it, encrypted for that terminal, on its next `/sync/templates`.

---

## 6. What the terminal shows

| Situation | Display | LED | Buzzer |
|---|---|---|---|
| Waiting for amount | "Enter amount" | off | none |
| Scanning | "Scanning fingerprint" | off | none |
| `success` | "Approved" and balance | green | short, high |
| Offline accepted | "Approved (offline)" | green | short, high |
| `pin_required` | "Enter PIN" | off | none |
| `failed` or declined | the `reason` text | red | long, low |
| Fake finger | "Fake finger" | red | long, low |
| HTTP 401 | the `detail.reason` text | red | long, low |
| No network (online mode) | "No connection" and offer offline mode | red | long, low |

The server never shows a customer a fraud alert. A declined payment shows only its normal reason. Fraud alerts are for the admin.

---

## 7. R307 notes

These notes are a guide. Confirm every detail against the datasheet of your own module, because boards differ.

| Item | Typical value |
|---|---|
| Interface | UART TTL, 57600 baud, 8N1 (ESP32 `Serial2`: RX = GPIO16, TX = GPIO17) |
| Image | 256 x 288 pixels, 500 dpi, 4 bits per pixel when uploaded (about 36 KB) |
| Template | Character file of 512 bytes |
| Library | The Adafruit Fingerprint Sensor library supports capture, enroll, search, and template upload and download |
| Capacity | Hundreds of templates, depending on the module |

Commands you will need, by their datasheet names: capture image (`GenImg`), convert to characters (`GenChar`), combine into a model (`RegModel`), store (`Store`), search (`Search`), upload and download a character file (`UpChar`, `DownChar`), upload an image (`UpImage`). Image upload over UART takes a few seconds.

---

## 8. Test vectors

Use these to prove that the firmware signs exactly like the server. All use `device_key = demo-key-1`, `terminal_id = 1`, `timestamp = 1700000000`, `nonce = abcdef1234567890`.

**8.1 Payment without PIN** (`sensor_slot` 1, `amount` 150)
```
message   = 1|1700000000|abcdef1234567890|1|150|
signature = 765656c0b49c712cebcbdef031a5ebc012f29f831c3ce9972bea53439a36a347
```

**8.2 Payment with PIN** (`sensor_slot` 2, `amount` 800, `pin` 2222)
```
message   = 1|1700000000|abcdef1234567890|2|800|2222
signature = be86f822fc2fd0cbd2afd79483f1e44d6c783d5e8d007fccaeed57b174b726df
```

**8.3 Sync templates**
```
message   = 1|1700000000|abcdef1234567890|SYNC_TEMPLATES
signature = 2ddbc5301ff45f9d6b907f4f6c5b0e0ae6a79d87f77b75ba62a55ef41fa17d90
```

**8.4 Offline batch** (two payments, as in section 4.4)
```
canonical list = off000000000001:1:200:1699999940;off000000000002:2:100:1699999970
sha256(list)   = b7216f514d58f600e64d2a7cf2e35ee58f8d2972744de8ee336e136c471633cb
message        = 1|1700000000|abcdef1234567890|OFFLINE_BATCH|2|b7216f514d58f600e64d2a7cf2e35ee58f8d2972744de8ee336e136c471633cb
signature      = 65ac27bf4de0e18b8b682a0816f909dc01f71731e0e8611bb18ca1c80e75caf2
```

**8.5 Liveness check** (the "image" is the 23 ASCII bytes `BIOPAY-TEST-IMAGE-BYTES`. This vector is only for checking the signature. The real endpoint needs an actual image of at least 100 base64 characters)
```
image_b64      = QklPUEFZLVRFU1QtSU1BR0UtQllURVM=
sha256(image)  = 3201a7870bb02f66c4229d2666e1e799beac59123ecbc4b22d2210d2b1e5e913
message        = 1|1700000000|abcdef1234567890|LIVENESS|3201a7870bb02f66c4229d2666e1e799beac59123ecbc4b22d2210d2b1e5e913
signature      = ddfa67d19ec0ebffeb7844d21cc162885cf7fc422225c32783a8d16d3ed6acb2
```

**8.6 Template decryption** (`terminal_id` 1, `sensor_slot` 1, key `demo-key-1`)
```
HKDF-SHA256: salt = "biopay-template-v1", info = "terminal:1", length = 32
derived key  = c58eaefc876b0be42faa8daa9d63f293d435fdb916b723d4244d3284daa60cb3
nonce        = 000102030405060708090a0b
AAD          = "1|1"
plaintext    = 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
ciphertext+tag (hex) = 7c200061762b4a7715bc906a21a08092b1676c9394f42f7d02327d64bcd3f171b664358138eedf44419ddef2e153ad44
template value in the response (base64 of nonce + ciphertext + tag):
AAECAwQFBgcICQoLfCAAYXYrSncVvJBqIaCAkrFnbJOU9C99AjJ9ZLzT8XG2ZDWBOO7fREGd3vLhU61E
```
In production the server uses a fresh random nonce for every template, so real values differ. Decrypting the value above must return the 32 plaintext bytes.

---

## 9. Security notes and known limitations

What is protected:

- Every terminal request is signed, fresh (timestamp) and single use (nonce). Tampering, replay and forged terminals are rejected.
- A fake finger is rejected by the liveness model when liveness mode is `enforce`.
- Templates are encrypted on the server (AES-256-GCM) and are re-encrypted for each terminal in transit.
- PINs are stored as salted PBKDF2 hashes.
- Every transaction is hash-chained to the previous one.

Limitations to remember (and to state honestly in the report):

1. The prototype uses **plain HTTP** on a local network. The PIN travels inside the signed request but is not encrypted. A real deployment needs TLS.
2. Enrollment, top-up, unblock and other admin endpoints need an admin login (HTTP 401 with code ADMIN_AUTH_REQUIRED without one). Terminal endpoints use signatures instead.
3. Terminal device keys are stored encrypted (AES-256-GCM). The server master key file backend/secrets/template.key protects both the templates and the device keys. Back it up and keep it out of GitHub.
4. The liveness model's accuracy depends on its training data. Public datasets come from other sensors than the R307, so results on the R307 must be measured and reported, not assumed.
5. Offline mode has no liveness check and relies on small limits. It assumes the terminal firmware enforces the allowance honestly. A modified terminal that ignores it is caught at settlement (the payment is declined and an alert is raised), but the shopkeeper bears that loss.
6. Fraud thresholds (velocity, number of shops, unusual amount) are constants in `fraud.py`, chosen for demonstration.

---

## 10. Acceptance checklist for the firmware

- [ ] Signs the test vectors 8.1 to 8.5 exactly.
- [ ] Decrypts the template vector 8.6.
- [ ] Online payment succeeds and shows the balance.
- [ ] A payment above the no-PIN limit asks for a PIN and succeeds with the right PIN.
- [ ] A wrong PIN shows the attempts left. Three wrong PINs block the account.
- [ ] An unknown finger shows "not recognised".
- [ ] A fake finger (liveness `live: false`) is stopped before the payment request.
- [ ] A forged signature, an old timestamp and a reused nonce are each rejected (test with the simulator's server).
- [ ] With the network off, small payments are accepted and queued. Payments above the limit or allowance are declined.
- [ ] The queue survives a power cut.
- [ ] After reconnecting, the queue is uploaded, cleared and declined payments are shown.
- [ ] Resending the same queue changes no balance.
- [ ] The RTC is corrected from NTP and from `server_time`.

Server-side tests that prove the server half of this contract: `selftest.py` (fraud and offline), `selftest_liveness.py`, `selftest_templates.py`.
