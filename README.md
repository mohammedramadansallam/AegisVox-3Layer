<div align="center">

# AegisVox-3L

**Layered secure voice communication · CS401 Security Engineering**

A browser-based academic laboratory for authenticated key establishment, encrypted voice records, and integrity validation.

![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square&logo=python) ![FastAPI](https://img.shields.io/badge/FastAPI-Backend-009688?style=flat-square&logo=fastapi) ![Next.js](https://img.shields.io/badge/Next.js-Web-111827?style=flat-square&logo=nextdotjs) ![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?style=flat-square&logo=docker)

</div>

> Academic security laboratory, not a production-secure messaging product. Use only in an authorized, isolated test environment. Never reuse lab keys or credentials.

## Overview

AegisVox connects peer applications through a Python protocol engine and exposes browser-based audio recording, transmission, live status and security validation. The controlled lab relay demonstrates how the protocol responds when traffic is altered or integrity checks fail.

## Architecture

![Project architecture](docs/figures/architecture.png)

```mermaid
flowchart LR
    U[Sender browser] -->|HTTP and WebSocket| API[FastAPI backend]
    API --> P[AegisVox protocol engine]
    P -->|Encrypted TCP records| R[Receiver protocol engine]
    R --> B[FastAPI backend]
    B -->|WebSocket events| V[Receiver browser]
    P -. Controlled lab observation .-> L[Isolated relay and analysis]
    L -.-> R
```

The Next.js frontend is the control and visualization layer; Python handles cryptography, record framing, peer transport and protocol events. Each participant runs its own backend.

## Cryptographic design

| Stage | Mechanism | Purpose |
|---|---|---|
| Key establishment | RSA-2048 OAEP-SHA256 + PSS-SHA256 | Session key transport and authentication evidence |
| Confidentiality | AES-256-CBC with random per-record IV | Voice record encryption |
| Integrity | HMAC-SHA256, encrypt-then-MAC, sequence numbers | Detect altered and replayed records |
| Key separation | HKDF-derived directional keys | Separate encryption and authentication material |

Peer authentication depends on correct fingerprint verification. The project illustrates why encryption alone is insufficient.

## Visual walkthrough

| Role selection | Secure session interface |
|:---:|:---:|
| ![Role selection screenshot](docs/figures/ui_role.png) | ![Secure session screenshot](docs/figures/ui_secure.png) |

*Figures and screenshots sourced from the project's existing documentation.*

## Run locally

This repository currently contains the **web edition**. Use a dedicated lab machine or private test environment.

```bash
docker compose up -d --build
```

| Service | Local endpoint |
|---|---|
| Next.js interface | http://localhost:3001 |
| FastAPI / WebSocket backend | http://localhost:8000 |

Stop with `docker compose down`. For native Windows development, run the existing `web/setup-web.bat` and `web/start-web.bat` scripts; consult the [web edition documentation](web/README.md) for prerequisites. Do not expose lab services publicly.

## Validation

```bash
python -m pip install -r requirements.txt
python -m pytest -v
```

The unit and integration suites cover cryptographic round trips, record authentication, replay handling, chunk reassembly and peer communication. No fresh runtime result is asserted; run the suite against this revision.

## Repository structure

| Path | Responsibility |
|---|---|
| `aegisvox/crypto_layers.py` | Cryptographic layers and session keys |
| `aegisvox/protocol.py` | Record framing and authenticated handshake |
| `aegisvox/peer.py` | Peer communication |
| `aegisvox/analysis.py` | Educational analysis and metrics |
| `web/backend/` | FastAPI service and streamed events |
| `web/frontend/` | Next.js interface |
| `tests/` | Unit and integration verification |
| `docs/` | Academic paper, diagrams and presentation |

## Further reading

- [Web edition README](web/README.md)
- [Academic paper](docs/AegisVox-3L_IEEE.pdf)
- [Project figures](docs/figures)
- [Test suite](tests)

**Academic team project** · [Mohammed Ramadan's portfolio](https://mramadan-one.vercel.app/)
