# AegisVox-3L — Web edition (Next.js + FastAPI)

A modern web interface for AegisVox-3L. The **Next.js** app is only the control
panel; all the real work — RSA/AES/HMAC, the TCP peer and MITM relay, the
Wi-Fi/network scans and the WPA2 brute force — runs in the **Python (FastAPI)**
backend, reusing the exact same `aegisvox` package as the desktop app. The browser
talks to the backend over a WebSocket, so every log line, security alert and
captured frame streams live.

```
Browser (Next.js, :3000)  ──WebSocket──►  Python backend (FastAPI, :8000)
                                                 │
                                                 ▼  raw TCP :12347
                                      the other laptops (peer / relay)
```

Each laptop runs its **own** backend + web UI; the laptops talk to each other over
the AegisVox TCP port (12347), exactly like the desktop app.

## Requirements (each laptop)
- **Python 3.10+**
- **Node.js 18+** (nodejs.org) — needed for the Next.js UI

## Setup (once per laptop)
Double-click **`web/setup-web.bat`**. It installs the Python packages, then
`npm install` + `npm run build` for the frontend (the first build takes a few minutes).

## Run
Double-click **`web/start-web.bat`**. It starts the backend and the web UI and opens
`http://localhost:3000`. Keep the two black windows open; close them to stop.

Then, on the three laptops, pick a role in the browser and follow the steps:

| Laptop | Role | What to do |
|---|---|---|
| B | **Receiver** | Continue → Start listening. Read your IP on screen. |
| M | **Man-in-the-Middle** | Scan devices / Wi-Fi, brute-force your hotspot, enter the receiver IP, Start intercepting. |
| A | **Sender** | Enter the MITM's IP (or the receiver's for a direct test), Connect, Start talking, send a voice message. |

The MITM console streams the live traffic, runs the passive/active attacks, and (in
key-substitution mode) collects stolen audio — all in the browser.

## Notes
- **Audio** is recorded and played in the browser (the mic needs an https origin or
  localhost, which is why the UI is opened as `http://localhost:3000`). "Send 60 s test
  voice" needs no mic.
- The desktop app (`AegisVox.py`) still works and needs no Node.js; the web edition is
  an alternative, more modern front end over the same engine.
- Backend host override (if the UI and backend are on different machines): set
  `localStorage.aegis_backend = "IP:8000"` in the browser console.
