"""
Man-in-the-Middle laptop: a TCP relay placed between source and destination.

The source laptop connects to the MITM's IP instead of the destination's IP
(in a real attack this redirection is done with ARP/DNS spoofing; for the
course demo the relay is configured explicitly). The MITM can then:

Passive hacking (eavesdropping)
  * capture every frame in both directions, store the ciphertext
  * run statistical / pattern / brute-force cryptanalysis on it
  * try to listen to the captured bytes

Active hacking
  * tamper  - flip bits in the next RECORD           -> HMAC detects it
  * drop    - silently delete the next RECORD         -> missing chunk detected
  * replay  - re-send an old captured RECORD          -> sequence check rejects it
  * inject  - send a forged random RECORD             -> HMAC rejects it
  * key substitution - run its own RSA handshake with each side and decrypt /
    re-encrypt everything. Succeeds ONLY if the victims do not verify the
    peer fingerprint; with fingerprint pinning the handshake is aborted.
"""
from __future__ import annotations

import os
import socket
import threading
import time
from dataclasses import dataclass, field

from . import crypto_layers as cl
from . import protocol as p

A2B, B2A = "A->B", "B->A"


@dataclass
class CapturedFrame:
    t: float
    direction: str
    ftype: int
    body: bytes
    action: str = "forwarded"

    @property
    def type_name(self) -> str:
        return p.FRAME_NAMES.get(self.ftype, str(self.ftype))


@dataclass
class MitmProxy:
    listen_port: int
    target_host: str
    target_port: int = p.DEFAULT_PORT
    on_event: callable = field(default=lambda kind, payload: None)
    key_substitution: bool = False
    identity: cl.Identity | None = None
    spoof_name: str = "Laptop-A"

    def __post_init__(self):
        self.captured: list[CapturedFrame] = []
        self.stolen_voice: list[p.VoiceMessage] = []
        self._pending = {A2B: [], B2A: []}
        self._locks = {A2B: threading.Lock(), B2A: threading.Lock()}
        self._socks: dict[str, socket.socket] = {}
        self._srv = None
        self._stop = False
        self.ready = threading.Event()
        self.sessions = {}

    # ------------------------------------------------------------ utils
    def _log(self, text, level="info"):
        self.on_event("log", (text, level))

    def queue_attack(self, direction: str, action: str):
        """action: tamper | drop  (applied to the next RECORD in that direction)."""
        self._pending[direction].append(action)
        self._log(f"[ACTIVE] '{action}' armed for next record {direction}", "alert")

    def last_record(self, direction: str) -> CapturedFrame | None:
        for f in reversed(self.captured):
            if f.direction == direction and f.ftype == p.RECORD:
                return f
        return None

    def _dst(self, direction):
        return self._socks["B"] if direction == A2B else self._socks["A"]

    def _send(self, direction, ftype, body):
        with self._locks[direction]:
            p.send_frame(self._dst(direction), ftype, body)

    def replay_last(self, direction: str) -> bool:
        f = self.last_record(direction)
        if not f:
            self._log("[ACTIVE] nothing captured yet to replay", "alert")
            return False
        self._send(direction, p.RECORD, f.body)
        self._record(direction, p.RECORD, f.body, "REPLAYED")
        self._log(f"[ACTIVE] replayed old record seq={cl.parse_record(f.body).seq} {direction}", "alert")
        return True

    def inject_forged(self, direction: str) -> None:
        last = self.last_record(direction)
        seq = cl.parse_record(last.body).seq + 1000 if last else 1000
        forged = cl.HEADER.pack(seq, int(time.time() * 1000)) + os.urandom(16 + 1024) + os.urandom(32)
        self._send(direction, p.RECORD, forged)
        self._record(direction, p.RECORD, forged, "INJECTED")
        self._log(f"[ACTIVE] injected forged record seq={seq} {direction}", "alert")

    def _record(self, direction, ftype, body, action="forwarded"):
        f = CapturedFrame(time.time(), direction, ftype, body, action)
        self.captured.append(f)
        self.on_event("frame", f)

    # ------------------------------------------------------------ run
    def serve_once(self):
        """Wait for the source, connect to the destination and relay until closed."""
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("0.0.0.0", self.listen_port))
        srv.listen(1)
        self._srv = srv
        self.ready.set()
        self._log(f"MITM listening on 0.0.0.0:{self.listen_port}, forwarding to "
                  f"{self.target_host}:{self.target_port}")
        try:
            a, addr = srv.accept()
        finally:
            srv.close()
            self._srv = None
        self._log(f"Victim A connected from {addr[0]}:{addr[1]}")
        try:
            b = socket.create_connection((self.target_host, self.target_port), timeout=10)
        except OSError as exc:
            a.close()
            self._log(f"cannot reach destination: {exc}", "alert")
            raise
        b.settimeout(None)
        self._socks = {"A": a, "B": b}
        self._log("Connected to victim B - relaying traffic", "ok")
        self.on_event("relaying", None)

        if self.key_substitution:
            try:
                self._substitute_keys()
            except Exception as exc:
                self._log(f"[KEY SUBSTITUTION FAILED] {exc}", "alert")
                self.on_event("attack_failed", str(exc))
                self.close()
                return
            targets = [(a, A2B, self._relay_decrypt), (b, B2A, self._relay_decrypt)]
        else:
            targets = [(a, A2B, self._relay_raw), (b, B2A, self._relay_raw)]

        threads = [threading.Thread(target=fn, args=(s, d), daemon=True) for s, d, fn in targets]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.close()
        self.on_event("closed", None)

    def _relay_raw(self, src: socket.socket, direction: str):
        try:
            while True:
                ftype, body = p.recv_frame(src)
                action = "forwarded"
                if ftype == p.RECORD and self._pending[direction]:
                    act = self._pending[direction].pop(0)
                    if act == "drop":
                        self._record(direction, ftype, body, "DROPPED")
                        self._log(f"[ACTIVE] dropped record seq={cl.parse_record(body).seq} {direction}", "alert")
                        continue
                    if act == "tamper":
                        b = bytearray(body)
                        pos = cl.HEADER.size + cl.IV_LEN + min(40, len(b) - cl.HEADER.size - cl.IV_LEN - cl.TAG_LEN - 1)
                        b[pos] ^= 0xFF
                        body = bytes(b)
                        action = "TAMPERED"
                        self._log(f"[ACTIVE] flipped ciphertext byte {pos} of record "
                                  f"seq={cl.parse_record(body).seq} {direction}", "alert")
                self._send(direction, ftype, body)
                self._record(direction, ftype, body, action)
                if ftype == p.BYE:
                    break
        except (p.ConnectionClosed, OSError):
            pass
        finally:
            self.close()

    # ------------------------------------------------------------ key substitution
    def _substitute_keys(self):
        ident = self.identity or cl.Identity.generate()
        a, b = self._socks["A"], self._socks["B"]
        self._log("[KEY SUBSTITUTION] handshaking with B using MITM's own RSA key...", "alert")
        sb = p.handshake_initiator(b, ident, self.spoof_name, None,
                                   log=lambda t: self._log("  B: " + t, "crypto"))
        self._log("[KEY SUBSTITUTION] handshaking with A pretending to be "
                  f"'{sb.peer_name}'...", "alert")
        sa = p.handshake_responder(a, ident, sb.peer_name, None,
                                   log=lambda t: self._log("  A: " + t, "crypto"))
        self.sessions = {"A": sa, "B": sb}
        self._assemblers = {A2B: p.VoiceAssembler(), B2A: p.VoiceAssembler()}
        self._log("[KEY SUBSTITUTION] SUCCESS - victims did not verify fingerprints. "
                  "MITM can now read and modify all audio.", "alert")
        self.on_event("attack_succeeded", None)

    def _relay_decrypt(self, src: socket.socket, direction: str):
        s_in = self.sessions["A" if direction == A2B else "B"]
        s_out = self.sessions["B" if direction == A2B else "A"]
        try:
            while True:
                ftype, body = p.recv_frame(src)
                if ftype == p.RECORD:
                    plain = s_in.channel.open(body)
                    self._record(direction, ftype, body, "DECRYPTED+RE-ENCRYPTED")
                    try:
                        msg = self._assemblers[direction].feed(plain)
                    except Exception:
                        msg = None
                    if msg:
                        self.stolen_voice.append(msg)
                        self._log(f"[KEY SUBSTITUTION] stole voice message #{msg.msg_id} "
                                  f"({len(msg.wav_bytes):,} bytes) {direction}", "alert")
                        self.on_event("stolen_voice", (direction, msg))
                    with self._locks[direction]:
                        p.send_frame(self._dst(direction), p.RECORD, s_out.channel.seal(plain))
                else:
                    self._send(direction, ftype, body)
                    self._record(direction, ftype, body)
                    if ftype == p.BYE:
                        break
        except (p.ConnectionClosed, OSError, cl.SecurityError):
            pass
        finally:
            self.close()

    def close(self):
        if self._srv:
            try:
                self._srv.close()
            except OSError:
                pass
        for s in list(self._socks.values()):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                s.close()
            except OSError:
                pass
