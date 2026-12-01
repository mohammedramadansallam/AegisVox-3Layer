# AegisVox-3L — CS401 Course Project

Encrypted voice messages between laptops using **three cryptographic algorithms in sequential layers**,
plus a third laptop that attacks the traffic as a **Man-in-the-Middle (passive + active cryptanalysis)**.

| Layer | Algorithm | Purpose |
|---|---|---|
| 1 | **RSA-2048** (OAEP-SHA256 + PSS-SHA256 signature) | Key transport of a fresh 256-bit session secret + peer authentication |
| 2 | **AES-256-CBC** (random IV per record, PKCS#7) | Confidentiality of each voice chunk |
| 3 | **HMAC-SHA256** (Encrypt-then-MAC) + sequence number | Integrity, authenticity, replay protection |

## 1. Setup (each laptop)

1. Copy the whole `AegisVox-3L` folder to the laptop (delete the `keys` folder in the copy, so each laptop makes its own keys).
2. Open the folder in VS Code, open `run_demo.py`, and press ▷ once. This installs the libraries; close the windows it opens.
3. Put all 3 laptops on the same network (a phone hotspot is the most reliable).

## 2. Run on 3 laptops

Open **`AegisVox.py`** on every laptop, press ▷, and follow the screens (Next → Next):

| Order | Laptop | Choose role | What you type |
|---|---|---|---|
| 1 | B | **Receiver** | Nothing. Press *Start listening* and read your IP from the screen |
| 2 | M | **Man-in-the-Middle** | The receiver's IP, then *Start intercepting* |
| 3 | A | **Sender** | The MITM's IP (or the receiver's IP for a direct test), then *Connect securely* |

The first time, Windows Firewall asks about Python on B and M. Choose **Allow**.

The right-hand **AUTOMATIC** panel shows everything the app does by itself, so you don't need to do any of it:
RSA keys, key exchange, signature check, AES/HMAC key derivation, per-chunk encryption and integrity,
replay protection, auto-saving received audio, and counters of blocked attacks. The technical log is under *Show*.

### MITM console tabs
* **Live traffic**: every frame, its sequence number and entropy (≈ 8.0 = random).
* **Passive attacks**: statistical attack with a chart, listening to the capture (noise), brute-force estimate, and exporting evidence.
* **Active attacks**: Tamper / Drop / Replay / Inject, in either direction. The victim detects and rejects each one.
* **Stolen audio**: filled only in *Key substitution* mode when the victims skip fingerprint verification.
  If the victims paste each other's fingerprint on the Connect screen, the attack is refused.

## 3. Practise on one PC
Run `run_demo.py`. It opens Receiver, MITM and Sender windows wired to each other.
Press: Receiver *Start listening*, then MITM *Start intercepting*, then Sender *Connect securely*.

## Run with Docker (alternative)

Requires **Docker Desktop**. The app runs inside the container and you use it **in your browser** at
**http://localhost:6080** (noVNC), so no Python install is needed on the laptop.

| Laptop | Double-click | It asks |
|---|---|---|
| B | `start-receiver.bat` | nothing |
| M | `start-mitm.bat` | the receiver's IP |
| A | `start-sender.bat` | the IP to connect to (MITM or receiver) |

Each script finds the laptop's real IP, builds and starts the container, and opens the browser.
`stop.bat` stops everything. Practise on one PC with `start-demo-one-pc.bat`, which opens 3 browser tabs on ports 6081, 6082 and 6083.

Command-line equivalents: `docker compose up -d --build receiver` (or `mitm`, `sender`),
`docker compose --profile demo up -d --build`, and `docker compose run --rm tests`.

Docker limits:
* There's no microphone or speaker inside a container. Put voice WAV files in the **`voices`** folder (they show up in
  *Choose WAV file…*) or use *60 s test voice*. Received messages are saved to **`received/`** and attacker output to
  **`mitm_output/`** on your computer, so play them from there.
* Docker Desktop publishes port 12347. If Windows Firewall asks about Docker, choose **Allow** (Private networks).


## Wi-Fi access and device discovery (MITM laptop)

Two extra tools on the MITM, matching a real attack chain:

* **Scan the Wi-Fi for devices** (MITM → Setup): lists every device on the shared network by IP. The receiver is the only one that *listens* on the AegisVox port, so it is flagged automatically and filled into *Destination IP*; the sender is the other device that then connects to the MITM. This answers "how does the attacker tell the sender from the receiver".
* **Wi-Fi access tab** (MITM → console): a WPA2-PSK brute-force **audit of your own hotspot**. It is offline maths (PBKDF2-HMAC-SHA1 → PTK → MIC); it builds the handshake from a password you type (no traffic is captured), then runs a dictionary attack and times it. A weak password (e.g. `iphone123`) is cracked instantly; a long random one is not. Use it only on a network you own.

Command line: `python -m aegisvox.netscan` and `python -m aegisvox.wifi_audit "MyHotspot" "iphone123"`.

## 4. Tests

```
python -m pytest -v            (or run_tests.bat, which also writes test_results.xml)
```

**Unit tests** (`tests/test_unit.py`, 13 cases)

| ID | Case | Expected |
|---|---|---|
| UT-01 | AES-256-CBC encrypt/decrypt for sizes 0 B … 100 KB | Plaintext recovered |
| UT-02 | Same plaintext encrypted twice | Different ciphertext (random IV) |
| UT-03 | Decrypt with wrong AES key | Plaintext not recovered |
| UT-04 | HMAC after a 1-bit flip / wrong key | Verification fails |
| UT-05 | RSA-OAEP key transport + RSA-PSS signature, wrong key/data | Secret recovered only by owner; bad signature rejected |
| UT-06 | HKDF direction keys | 4 independent keys, bound to nonces |
| UT-07 | Secure channel, both directions | Round trip OK |
| UT-08 | Tampered record | `IntegrityError` |
| UT-09 | Replayed record | `ReplayError` |
| UT-10 | Chunking/reassembly + framing, one chunk dropped | Reassembled; drop detected |
| UT-11 | Ciphertext statistics | Entropy > 7.99, uniform χ², no repeated blocks |
| UT-12 | Fingerprint format/normalization | Matches regardless of case/separators |
| UT-13 | Brute force on 12-bit reduced key | Key found; 256-bit estimate > 10^50 years |
| UT-14 | WPA2 handshake crack (own hotspot) | Weak password cracked, strong one resists |
| UT-15 | WPA2 PMK matches the IEEE 802.11i test vector | Standard PBKDF2 output |
| UT-16 | Network host parsing and role guess | Listening host flagged as receiver |

**Integration tests** (`tests/test_integration.py`, 8 cases, real TCP sockets, 60-second voice)

| ID | Scenario | Expected |
|---|---|---|
| IT-01 | A→B and B→A, 1-minute voice, direct | Byte-identical audio, no alerts |
| IT-02 | Both send at the same time (full duplex) | Both received |
| IT-03 | Passive MITM relay | Audio delivered; MITM sees no plaintext/WAV header; entropy ≈ 8 |
| IT-04 | Active tamper | HMAC alert; message rejected |
| IT-05 | Active replay | Replay alert |
| IT-06 | Active drop + forged injection | Missing-chunk alert + HMAC alert |
| IT-07 | Key substitution, fingerprints **not** checked | Attack succeeds; MITM recovers audio |
| IT-08 | Key substitution, fingerprints **pinned** | Handshake aborted; MITM detected |

## 5. Project structure

```
AegisVox.py                    the app: one file for all 3 roles (wizard UI)
run_demo.py                    installs libraries + opens all 3 roles on one PC
aegisvox/crypto_layers.py      RSA / AES / HMAC layers, HKDF, SecureChannel
aegisvox/protocol.py           framing, authenticated handshake, voice chunking
aegisvox/peer.py               full-duplex secure peer (network logic)
aegisvox/mitm.py               MITM relay + active attacks + key substitution
aegisvox/analysis.py           entropy, chi-square, pattern, brute-force, charts
aegisvox/audio.py              record / load / play WAV
aegisvox/ui_kit.py             dark theme widgets
tests/                         unit + integration tests
```

## Notes
* Keys are created automatically on first run in `keys/` (one RSA key pair per laptop). Don't share the `.pem` file; share only the **fingerprint**.
* For the course demo, A is pointed at M's IP. A real attacker would redirect traffic with ARP/DNS spoofing, which isn't included on purpose.
* If the microphone isn't available, recording is disabled; use **Load WAV** (for example a phone recording saved as WAV) or `python tools/make_test_voice.py`.
