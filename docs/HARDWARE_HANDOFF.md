# BIOPAY Hardware Handoff

**Date:** December 2026
**For:** the person building the terminal hardware and firmware (ESP32 + R307 fingerprint sensor)
**Written by:** the software owner of the project

This document gives you everything needed to start the hardware work. The exact rules between terminal and server are in `docs/API_CONTRACT.md`. Read that file right after this one.

---

## 0. If you use an AI assistant, paste this first

```
You are helping me build the firmware and hardware for BIOPAY, a final-year project: a phoneless,
QR-less fingerprint payment terminal. The terminal is an ESP32 DevKit V1 with an R307 optical
fingerprint sensor, a 0.96" SSD1306 OLED, a 4x4 keypad, a DS3231 RTC, two LEDs and a buzzer.
It talks to a FastAPI server over HTTP on a local network.

Rules for you:
1. The server is finished. Do NOT change the API. The contract is in API_CONTRACT.md (pasted below).
   If you think the contract must change, list the change for me, and I will take it to the software owner.
2. Pin numbers, wiring and R307 details in the handoff were written WITHOUT testing on real hardware.
   Treat them as a draft and check them against the datasheets.
3. Ask me for serial monitor output, wiring photos and exact error text before guessing.
4. Work in small steps. After each step tell me how to test it.
5. All firmware lives in the firmware/ folder of the repository.

Below are HARDWARE_HANDOFF.md and API_CONTRACT.md.
```

---

## 1. What BIOPAY is

A customer pays at a shop with a fingerprint, without a phone, QR code or card.

1. **Enrollment (once, at a counter):** the customer's fingerprint is stored in the sensor, their bank account (simulated) is linked, a PIN is set and spending limits are chosen.
2. **Payment:** the shopkeeper types the amount on the keypad. The customer touches the sensor. The terminal finds which finger it is (a **slot number**), checks that the finger is real, and asks the server to move the money.
3. **Small payments need only the finger.** Larger or unusual payments also need the PIN.
4. **Offline mode:** when the network is down, the terminal accepts small payments using rules it downloaded earlier, keeps them in a queue, and the server settles them later.

The bank, Aadhaar and money movement are **simulated** on the server. The real work of this project is the terminal, the security and the offline logic.

---

## 2. Status

| Part | Owner | Status |
|---|---|---|
| Server: payments, limits, PIN, fraud rules | Software owner | Done, tested |
| Server: signed requests (HMAC, nonce, timestamp) | Software owner | Done, tested |
| Server: offline sync, liveness check, template encryption, admin login | Software owner | Done, tested |
| Web pages (Terminal Simulator, Enrollment, Admin Console) | Software owner | Done, tested |
| Liveness model | Software owner | **Dummy model only.** The real model needs a dataset that does not exist yet |
| **Terminal hardware and firmware** | **You** | **Not started** |

All server self-tests pass on the software owner's machine. The Terminal Simulator page shows exactly how a terminal should behave.

---

## 3. Repository map

```
biopay/
  backend/        FastAPI server (Python)
  frontend/       web pages; terminal.html is the reference for terminal behaviour
  docs/           API_CONTRACT.md, this file
  firmware/       YOUR work goes here
  liveness/       training script for the liveness model (software owner)
```

Useful backend files for you:

| File | Why it matters |
|---|---|
| `backend/security.py` | The exact message formats that are signed |
| `backend/sync_service.py` | How offline rules and offline settlement work |
| `backend/template_crypto.py` | How a template is encrypted for your terminal |
| `backend/sign_request.py`, `backend/sign_sync.py` | Print correctly signed requests, to compare with your firmware |
| `frontend/terminal.html` | The terminal logic written in JavaScript: scan flow, PIN flow, offline rules, sync |

---

## 4. Run the server on a laptop

First time (Windows, in the `backend` folder):

```
python -m venv venv
venv\Scripts\activate
pip install fastapi uvicorn sqlalchemy pydantic cryptography onnxruntime pillow numpy onnx
python seed.py
python create_admin.py admin
python make_dummy_model.py
```

Start it so the ESP32 can reach it from the network:

```
uvicorn main:app --host 0.0.0.0 --port 8000
```

Notes:

- Find the laptop's address with `ipconfig` (IPv4 address). The firmware uses `http://<that address>:8000`.
- The ESP32 and the laptop must be on the **same network** (a phone hotspot or a router works. Internet is not needed).
- Windows may block incoming connections. Allow port 8000 once, in an administrator PowerShell:
  `New-NetFirewallRule -DisplayName "BIOPAY 8000" -Direction Inbound -LocalPort 8000 -Protocol TCP -Action Allow`
- The server uses the laptop's clock. Keep the laptop time correct.
- Test from a browser: `http://<laptop-ip>:8000/` returns `{"message": "BIOPAY server running", ...}`.
- Web pages: `http://127.0.0.1:8000/app/` on the laptop itself (the Terminal Simulator signs requests in the browser and only works on `localhost`).
- Admin pages and the `/docs` page need a login. Create accounts with `python create_admin.py <name>`. Make a separate account for an enrollment kiosk, for example `python create_admin.py kiosk`.
- The server uses plain HTTP, no TLS. Use `HTTPClient` over plain HTTP on the ESP32.

### Demo data created by `seed.py`

| Customer | Slot | PIN | Balance |
|---|---|---|---|
| Ravi | 1 | 1111 | Rs. 5000 |
| Sita | 2 | 2222 | Rs. 3000 |
| Kiran | 3 | 3333 | Rs. 800 |

| Terminal | Shop | Device key |
|---|---|---|
| 1 | Ravi Tea Stall | `demo-key-1` |
| 2 | Sri Kirana Store | `demo-key-2` |

Limits for every demo customer: no-PIN limit Rs. 500 per payment, daily limit Rs. 1000, offline reserve Rs. 500. To see the demo with real fingers, enroll three real fingers into R307 slots 1, 2 and 3.

New shops and their device keys are created on the Enrollment page. A device key is shown once, so copy it then.

---

## 5. Hardware

### 5.1 Parts (one terminal)

ESP32 DevKit V1, R307 optical fingerprint module (UART), 0.96 inch SSD1306 I2C OLED, 4x4 membrane keypad, DS3231 RTC with CR2032 cell, active 5V buzzer, red and green LEDs with two 220 ohm resistors, 830-point breadboard, jumper wires, Micro-USB data cable, 5V phone charger, small box.

### 5.2 Pin plan (DRAFT, untested)

The GPIO numbers are the same on 30-pin and 38-pin DevKit V1 boards. Match them to the printed labels on your board.

| Device | Device pin | ESP32 pin | Note |
|---|---|---|---|
| R307 | VCC | VIN (5V) | Module takes 3.6 to 6V. Check your datasheet |
| R307 | GND | GND | |
| R307 | TX | GPIO16 (RX2) | Sensor TX goes to ESP32 RX. If nothing is found, swap the two wires |
| R307 | RX | GPIO17 (TX2) | |
| OLED | VCC, GND | 3V3, GND | |
| OLED | SCL, SDA | GPIO22, GPIO21 | I2C, shared with RTC. Address 0x3C |
| DS3231 | VCC, GND | 3V3, GND | |
| DS3231 | SCL, SDA | GPIO22, GPIO21 | Address 0x68 |
| Keypad | R1, R2, R3, R4 | GPIO13, 14, 27, 26 | Verify the pin order with a test sketch |
| Keypad | C1, C2, C3, C4 | GPIO25, 33, 32, 4 | |
| Green LED | anode via 220 ohm | GPIO18 | Cathode to GND |
| Red LED | anode via 220 ohm | GPIO19 | Cathode to GND |
| Buzzer | + | GPIO23 | - to GND. If it is weak, drive it with a transistor |

Avoid GPIO 0, 2, 12, 15 (boot pins) and 6 to 11 (flash). Never feed 5V into a GPIO pin. All grounds must be common. Disconnect USB before changing wires.

### 5.3 Bring-up order (test each part alone before combining)

1. ESP32 alone: upload a blink sketch.
2. OLED and RTC: run an I2C scanner. Expect `0x3C` and `0x68`.
3. R307: find the sensor, enroll a finger, match it. Serial 57600 baud.
4. LEDs and buzzer: simple on/off test.
5. Keypad: print each key pressed. Fix the row and column order if keys are wrong.
6. Everything together.

---

## 6. Firmware work plan

Do the milestones in order. Each has a way to prove it works.

| # | Milestone | Proof it works |
|---|---|---|
| M0 | Parts bring-up (section 5.3) | Each part passes its own test |
| M1 | Wi-Fi, NTP time, set the RTC | Prints correct UTC Unix time. `GET /` on the server works |
| M2 | Crypto: SHA-256 and HMAC-SHA256 (mbedTLS) | **Your signatures equal test vectors 8.1 to 8.5** in `API_CONTRACT.md` |
| M3 | Online payment: amount, finger search, `POST /payment`, PIN step, LED, buzzer, OLED | Matches the "Online payment" items in the contract checklist (section 10) |
| M4 | Enroll fingers into slots 1, 2, 3 | Demo customers pay with their real fingers |
| M5 | Liveness: capture image, convert to BMP, send to `/liveness/check` | Server answers 200 with `live` and `score` (the model is a dummy, see section 8) |
| M6 | Offline mode: rules, persistent queue, local decisions, `/sync/offline` | Every offline item of the checklist passes, including a power cut |
| M7 | Template download: decrypt with HKDF and AES-GCM, load into the sensor | **Vector 8.6** decrypts correctly |
| M8 | Hardening and a second terminal | Demo runs repeatedly without a reset |

Practical notes:

- **Slot numbering:** the server counts slots from 1. Check whether your R307 library counts from 0 or 1 and keep the numbers identical on both sides.
- **Liveness image size:** the R307 image is about 36 KB (4 bits per pixel). A full 8-bit BMP is about 75 KB, and base64 makes it about 100 KB. This may not fit comfortably in ESP32 memory. The server resizes every image to 128 x 128 itself, so the firmware may **downscale the image (for example to 128 x 144) before sending**. Use the same capture and downscale path later when the team collects the training images, so training and use match. Compute the SHA-256 of the bytes you actually send.
- **Image upload time:** uploading an image over UART takes seconds at 57600 baud. Estimated, not measured.
- **Offline queue:** keep it in flash (NVS or LittleFS) and write each entry immediately.
- **Device key and terminal id:** keep them in NVS. Never print the key.
- **Nonce:** 8 random bytes from `esp_random`, as 16 hex characters. Never reuse.

---

## 7. Test without guessing

1. **Compare a signature.** Print the message string your firmware signs and its signature. Then compute the expected one on the laptop:
   `python -c "import hmac,hashlib;print(hmac.new(b'demo-key-1', b'<paste the message>', hashlib.sha256).hexdigest())"`
2. **Watch the server log.** The terminal where `uvicorn` runs shows `200 OK` or `401 Unauthorized` for every request. A 401 body names the reason (`BAD_SIGNATURE`, `TIMESTAMP_EXPIRED`, `REPLAY_DETECTED`).
3. **Compare with the simulator.** Do the same payment on the Terminal Simulator page and check that the firmware reacts the same way.
4. **Check the result on the Admin Console.** Transactions, fraud alerts, terminal "last sync" and the audit log are shown live.
5. **Server self-tests** (software owner's machine) prove the server half of the contract: `selftest.py`, `selftest_liveness.py`, `selftest_templates.py`, `selftest_admin.py`.

---

## 8. Known risks and unverified assumptions

Be honest with the team about these.

1. **All wiring and pin assignments, and all R307 details in this document and in the contract, were written without testing on real hardware.** Verify against the datasheets.
2. **The liveness model is a dummy.** It calls bright images "live" and dark images "fake". It proves the plumbing only. The real model needs a real dataset, which does not exist yet. Do not present liveness accuracy until real results exist. Liveness mode is `off` by default and the admin switches it.
3. **Offline mode has no liveness check.** Safety comes from small limits and from each terminal obeying its allowance. A modified terminal is caught only at settlement.
4. **Plain HTTP.** The PIN is signed but not encrypted on the network.
5. **ESP32 memory** may be tight for the liveness image (see section 6).
6. **Server address changes** when the laptop joins another network. Make the address a setting that is easy to change.
7. **R307 capacity** may differ from the server's limit of 100 slots (`MAX_SLOTS` in `enroll_service.py`). Check your module.
8. **Template transfer** (`UpChar` and `DownChar`) and image upload (`UpImage`) are the least certain parts. Test them early.

---

## 9. Open decisions for the team

- Firmware framework: Arduino core (with PlatformIO or Arduino IDE) or ESP-IDF.
- Where enrollment happens (a bench setup, or a kiosk with its own ESP32).
- How often a terminal refreshes its rules (the contract suggests about every 15 minutes while online).
- Whether to refuse offline payments when the saved rules are older than 24 hours (recommended).
- Whether to build a second terminal for the demo.

---

## 10. Working agreements

- Put firmware in `firmware/`. Use your own branch. Run `git pull` before you start and `git push` when you finish.
- Do not edit `backend/` or `frontend/`. Send the software owner a list of the changes you need.
- When you ask anyone (or an AI) for help, include: the exact error text, the serial monitor output, a photo of the wiring, and which milestone you are on.
- Never commit real passwords, device keys of real shops, fingerprint images or templates. The demo keys in this file are fine.