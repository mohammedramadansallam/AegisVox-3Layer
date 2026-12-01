# AegisVox-3L — Project Walkthrough for Discussion

> Ready-to-send script explaining how the whole system works — from the moment a laptop opens the page until the MITM steals the voice.

---

## 1) Big picture

The project simulates an **encrypted voice call** between two laptops (A and B) on the same network, and places a third laptop (M) in the middle as a Man-in-the-Middle attacking the traffic — while showing at the same time **why encryption protects** and **how attacks either fail or succeed under specific conditions**.

Three roles:

| Role | Function |
|---|---|
| **Sender (A)** | Records voice → encrypts it → sends it. Never knows someone is in the middle. |
| **Receiver (B)** | Waits for the connection → verifies → decrypts → plays the audio. |
| **MITM (M)** | Works invisibly: discovers B on its own, impersonates it on the network, relays all traffic — while recording everything and attacking it. |

---

## 2) Architecture

```
Browser (Next.js :3000/3001)
      │  WebSocket  (/ws — actions ↑ / events ↓)
      ▼
FastAPI backend (:8000)  ── reuses the aegisvox Python package ──►
      │
      ├── TCP :12347  →  AegisVox protocol (peer handshake + voice frames)
      └── UDP :12348  →  discovery announcements (who is on the network)
```

- **The frontend is just a control panel** — no crypto or networking happens there. All the work (RSA/AES/HMAC, the TCP relay, the scans, the Wi-Fi attack) runs in the Python backend.
- Each laptop runs its **own local backend + frontend** — there is no central server. The laptops talk to each other directly over TCP.
- The browser sends `{"action": ...}` over the WebSocket and the backend streams events back (logs, frames, alerts, audio) — which is why everything appears live.

---

## 3) Encryption layers (the core security part)

Every voice message passes through 3 layers:

1. **RSA-2048 handshake**: each device has a permanent RSA identity key (generated once, stored in `keys/`). When the two connect over TCP, they exchange public keys + nonces; the 256-bit session secret is sent RSA-OAEP-encrypted and RSA-PSS-signed. Session keys are then derived with **HKDF**.
2. **AES-256-CBC**: audio is split into 32 KB chunks, each with a **random IV** — the same plaintext never produces the same ciphertext twice.
3. **HMAC-SHA256 + sequence number**: every record carries a MAC covering the ciphertext + seq — any bit flip is detected instantly, and any retransmission (replay) is rejected because the seq is stale.

> Result: even if someone captures every packet, all they see is random-looking ciphertext with ~8 bits/byte entropy — indistinguishable from noise.

**Fingerprint**: each device displays a fingerprint of its key (hash of the public key). This is the weapon against MITM — if someone swaps the key, the fingerprint differs.

---

## 4) The MITM — how it gets "in the middle" without anyone knowing

This is the key part of the demo. In a real attack the attacker does **ARP spoofing** so packets reach them while they think they're the receiver. We produce the same effect at the application layer:

### LAN Discovery (`aegisvox/discovery.py`)

- Every device periodically **announces** itself on UDP broadcast (port 12348): `{name, role, ip, port, fingerprint}`
- Any device can send a **probe** ("who is here?") and everyone replies immediately
- The **sender** clicks "Find devices" → sees "Laptop B" → picks it → connects. **It never types an IP** — it just picks a name the network announced.

### Impersonation (spoofing)

- The MITM **never announces itself** — it runs in stealth mode.
- As soon as it hears the receiver's announcement (its name + IP), it starts answering discovery probes **as the receiver, with the exact same name** — except the `ip` it sends is its own address (where the sender must dial), while `shown` (what the sender displays) is the receiver's real IP.
- To always win: it announces **faster** (every 0.35 s instead of 1 s) → the freshest announcement per name is always the MITM's.
- Result: the sender picks "Laptop B" → actually connects to the MITM → and the MITM forwards everything to the real receiver.

### The relay (`aegisvox/mitm.py`)

The MITM opens one TCP connection to the sender and another to the receiver, forwarding frames in both directions — while **recording every frame** (type, size, entropy, direction) into a live table.

### Two attack modes:

| Mode | Description |
|---|---|
| **Eavesdrop & attack** | Forwards ciphertext untouched (sender and receiver do their end-to-end handshake normally) + can launch **active attacks**: tamper (flip bits), drop (delete a record), replay (re-send an old record), inject (send a forged record). All of them are **detected** — HMAC and the sequence number protect against them. |
| **Key substitution** | The MITM runs a **separate RSA handshake** with each side using its own key — so it can decrypt and re-encrypt everything. It **only succeeds if the victims skip fingerprint verification** — with pinning, the handshake is aborted and the attack fails. This shows that fingerprint verification is the real difference between a successful intercept and a detected one. |

---

## 5) The Wi-Fi attack (how the hacker got on the network in the first place)

For the MITM to work it must be **on the same network**. That's step ③ on the MITM page:

1. **Scan Wi-Fi networks** — `netsh wlan show networks` lists every visible network with auth type and signal.
2. Pick a WPA2 network → hit **⚔ Crack**.
3. `aegisvox/wpa_online.py` runs a **real attack**: for each password in `passwords.txt` it writes a temporary WLAN profile with that passphrase and runs `netsh wlan connect` — **the real association IS the test**. If it connects with our profile → the password is genuinely correct.
4. Slow (~10 s per word) because it's real — and every attempt briefly drops the Wi-Fi.
5. On success → the laptop **stays on the cracked network** — the attacker is in. On failure → it reconnects to the previous network.

There's a fallback (`wifi_audit.py`) that runs the simulated crack off-Windows — with real WPA2 maths (PBKDF2 → PTK → MIC) on a generated handshake.

> Honesty note for the presentation: the handshake in the fallback is simulated because Windows has no monitor mode — but the cracking maths itself is genuinely real.

---

## 6) Passive cryptanalysis (proof the encryption works)

From the **Passive attacks** tab in the MITM console you can run:

- **Statistical attack**: compares the entropy of plaintext voice (audio/WAV) vs the captured ciphertext — both come out ~8 bits/byte → no difference → **attack failed**.
- **Listen to the capture**: plays the stolen bytes as if they were audio → outputs **white noise** — because ciphertext isn't speech.
- **Brute-force (AES key)**: measures keys/second → a 256-bit key ≈ astronomical years → **infeasible**.

This is the part that convinces the audience the encryption genuinely protects — not just claims.

---

## 7) UI flow (demo steps)

**Order matters** (for the attack to work):

1. **Receiver (B)**: opens → picks Role → "Start listening" → starts announcing on the network.
2. **MITM (M)**: picks Role → waits a couple of seconds → **auto-detects B** (name + IP appear in card ②) → picks attack mode → "Start intercepting".
3. **Sender (A)**: picks Role → "Find devices" → sees "Laptop B" → picks it → Connect → handshake happens (with the MITM in the middle) → Secure channel → sends a voice message.
4. The MITM console starts showing: live traffic table, entropy, attacks, stolen audio (in keysub mode).

If the sender connects **before** the MITM learns about B → the connection goes direct with no interception — this is intentional and realistic.

---

## 8) Docker

```
docker compose up -d --build
├── backend   → python:3.12  | :8000 API + :12347 AegisVox
└── frontend  → node:20      | :3001 → Next.js
```

- Every laptop runs the same compose — no central server.
- `keys/` is a volume mount → identities stay on the machine (private keys are never inside the image).
- The laptops discover each other over plain LAN (UDP discovery + TCP 12347).

---

## 9) Points to make in the discussion (strengths)

- **Defense in depth**: RSA for key exchange + AES for confidentiality + HMAC for integrity + sequence numbers for anti-replay — each layer covers the others' weaknesses.
- **The MITM isn't magic**: even if it hides its position, it **can't read the content** — ciphertext is end-to-end. But in key-substitution mode against victims that skip fingerprint checks → it can read everything. This proves **fingerprint verification is the real defensive line**.
- **Active attacks all get detected**: tamper/drop/replay/inject — protection isn't just encryption, it's authentication.
- **The Wi-Fi attack is real**: not a simulation — the laptop genuinely tries to join the network. But it's slow and exposes itself (every attempt drops Wi-Fi).
- **Honest limits**: the offline-mode handshake capture is simulated (no monitor mode on Windows); the spoofing is at the application layer, not real ARP spoofing — same visible effect for the demo without admin rights.

---

## 10) If asked "what's real vs simulated?"

| Part | Real | Simulated |
|---|---|---|
| Encryption | RSA-2048, AES-256-CBC, HMAC-SHA256, HKDF — all real crypto | — |
| Network | Real TCP sockets between 3 devices | — |
| MITM position | UDP discovery + impersonation (not real ARP spoof — same effect) | — |
| Wi-Fi crack | **Real Wi-Fi associations** via netsh for every password | fallback only on non-Windows |
| WPA2 maths | Real PBKDF2/PTK/MIC | the handshake itself is generated |
| Cryptanalysis | Real entropy/chi-square/brute-force on actual ciphertext | — |

---

*Last updated: after converting the project to the web edition + Docker.*
