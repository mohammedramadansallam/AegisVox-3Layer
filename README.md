# 🛡️ AegisVox-3L
**3-Layer Hybrid Cryptographic System for Real-Time Full-Duplex Voice Streaming & MITM Cryptanalysis**

![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python)
![Security](https://img.shields.io/badge/Cryptography-RSA%20%7C%20AES%20%7C%20DES-red)
![Network](https://img.shields.io/badge/Network-TCP%2FUDP%20Sockets-green)
![Course](https://img.shields.io/badge/MSA%20University-CS%20401%20Computer%20Security-orange)

**AegisVox-3L** is a real-time, full-duplex secure voice communication system built in Python. It secures live audio streams over network sockets using a **3-layer sequential cryptographic pipeline (RSA + AES + DES)** and includes an integrated **Man-in-the-Middle (MITM)** testbed to evaluate system resilience against Passive and Active cryptanalysis attacks.

---

## 🔐 3-Layer Cryptographic Architecture

To balance high-speed real-time audio streaming with robust key security, the system implements a hybrid multi-layered pipeline:

1. **Layer 1 — Key Exchange & Authentication (`RSA`):**
   - Asymmetric encryption used during the initial handshake to securely exchange and protect the symmetric session keys (`AES` & `DES` keys and Initialization Vectors) over an untrusted network.
2. **Layer 2 — Primary Stream Encryption (`AES`):**
   - Advanced Encryption Standard (128/256-bit) applied to raw captured audio chunks to provide modern, high-throughput confidentiality.
3. **Layer 3 — Cascaded Secondary Encryption (`DES`):**
   - Data Encryption Standard applied sequentially over the AES ciphertext to fulfill multi-layer defense-in-depth cascading before socket transmission.

```text
[Raw Audio] ──► [AES Encryption] ──► [DES Encryption] ──► (Socket Stream) ──► [DES Decryption] ──► [AES Decryption] ──► [Audio Playback]
                      ▲                    ▲                                          ▲                    ▲
                      └──────────┬─────────┘                                          └──────────┬─────────┘
                     [RSA Secure Key Handshake] ──────────────────────────────────────────────────┘
