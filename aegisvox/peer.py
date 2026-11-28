"""
Full-duplex secure peer (used by both the source and destination laptops).

One TCP connection carries traffic in both directions: a background thread
receives records while the GUI thread can send voice messages at any time.
All results are reported through a single `on_event(kind, payload)` callback:

    ("log",          (text, level))       level: info | crypto | ok | alert
    ("connected",    Session)
    ("voice",        VoiceMessage)
    ("text",         str)
    ("alert",        str)                 detected attack / verification error
    ("progress",     (sent, total))
    ("disconnected", str)
"""
from __future__ import annotations

import itertools
import socket
import threading
import time

from . import crypto_layers as cl
from . import protocol as p


class SecurePeer:
    def __init__(self, identity: cl.Identity, name: str, on_event=None,
                 trusted_fingerprint: str | None = None):
        self.identity = identity
        self.name = name
        self.on_event = on_event or (lambda kind, payload: None)
        self.trusted_fingerprint = (trusted_fingerprint or "").strip() or None
        self.sock: socket.socket | None = None
        self.server_sock: socket.socket | None = None
        self.session: p.Session | None = None
        self._send_lock = threading.Lock()
        self._msg_ids = itertools.count(int(time.time()) % 100000)
        self._assembler = p.VoiceAssembler()
        self._closing = False
        self.stats = {"records_ok": 0, "integrity": 0, "replay": 0, "incomplete": 0}

    # ------------------------------------------------------------ helpers
    def _log(self, text: str, level: str = "info"):
        self.on_event("log", (text, level))

    def _alert(self, text: str):
        self._log("SECURITY ALERT: " + text, "alert")
        self.on_event("alert", text)

    @property
    def connected(self) -> bool:
        return self.session is not None and self.sock is not None

    # ------------------------------------------------------------ connect
    def listen(self, port: int = p.DEFAULT_PORT, host: str = "0.0.0.0", timeout: float | None = None):
        """Block until one peer connects, then run the responder handshake."""
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((host, port))
        srv.listen(1)
        srv.settimeout(timeout)
        self.server_sock = srv
        self._log(f"Listening on {host}:{port} ...")
        try:
            conn, addr = srv.accept()
        finally:
            srv.close()
            self.server_sock = None
        conn.settimeout(None)
        self._log(f"TCP connection from {addr[0]}:{addr[1]}")
        self._start(conn, initiator=False)

    def connect(self, host: str, port: int = p.DEFAULT_PORT, timeout: float = 10):
        conn = socket.create_connection((host, port), timeout=timeout)
        conn.settimeout(None)
        self._log(f"TCP connected to {host}:{port}")
        self._start(conn, initiator=True)

    def _start(self, conn: socket.socket, initiator: bool):
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.sock = conn
        hs = p.handshake_initiator if initiator else p.handshake_responder
        try:
            self.session = hs(conn, self.identity, self.name, self.trusted_fingerprint,
                              log=lambda t: self._log(t, "crypto"))
        except Exception as exc:
            if isinstance(exc, cl.SecurityError):
                self._alert(f"handshake aborted: {exc}")
            else:
                self._log(f"handshake failed: {exc}", "alert")
            self._close_socket()
            raise
        s = self.session
        if not self.trusted_fingerprint:
            self._log(f"WARNING: peer fingerprint {s.peer_fingerprint} NOT verified. "
                      "Compare it by voice/phone with the other laptop, or pin it.", "alert")
        else:
            self._log("Peer fingerprint matches the trusted value.", "ok")
        self._log(f"Secure session with '{s.peer_name}' established ({s.role}).", "ok")
        self.on_event("connected", s)
        threading.Thread(target=self._recv_loop, daemon=True, name="recv").start()

    # ------------------------------------------------------------ send
    def _send_plain(self, plaintext: bytes):
        with self._send_lock:
            record = self.session.channel.seal(plaintext)
            p.send_frame(self.sock, p.RECORD, record)
            return self.session.channel.last_info

    def send_text(self, text: str):
        self._send_plain(p.encode_msg(p.MSG_TEXT, 0, 0, 0, text.encode()))
        self._log(f"Text sent: {text}")

    def send_voice(self, wav_bytes: bytes, meta: dict | None = None) -> int:
        if not self.connected:
            raise RuntimeError("not connected")
        msg_id = next(self._msg_ids)
        meta = dict(meta or {}, sender=self.name)
        parts = p.split_voice(msg_id, wav_bytes, meta)
        self._log(f"Sending voice message #{msg_id}: {len(wav_bytes):,} bytes in "
                  f"{len(parts) - 2} encrypted chunks", "info")
        for i, part in enumerate(parts):
            info = self._send_plain(part)
            if i in (1, len(parts) - 2) or i % 20 == 0:
                self._log(f"  record seq={info.seq} IV={info.iv.hex()[:16]}... "
                          f"AES-CT={info.ciphertext[:8].hex()}... ({len(info.ciphertext)} B) "
                          f"HMAC={info.tag.hex()[:16]}...", "crypto")
            self.on_event("progress", (i + 1, len(parts)))
        self._log(f"Voice message #{msg_id} sent.", "ok")
        return msg_id

    # ------------------------------------------------------------ receive
    def _recv_loop(self):
        reason = "connection closed"
        try:
            while True:
                ftype, body = p.recv_frame(self.sock)
                if ftype == p.BYE:
                    reason = "peer disconnected"
                    break
                if ftype == p.ALERT:
                    self._alert("peer reported: " + body.decode(errors="replace"))
                    continue
                if ftype != p.RECORD:
                    self._alert(f"unexpected {p.FRAME_NAMES.get(ftype, ftype)} frame after handshake")
                    continue
                self._handle_record(body)
        except p.ConnectionClosed:
            pass
        except OSError as exc:
            if not self._closing:
                reason = f"socket error: {exc}"
        except Exception as exc:  # protocol errors
            reason = f"error: {exc}"
        finally:
            self._close_socket()
            self.on_event("disconnected", reason)

    def _handle_record(self, record: bytes):
        ch = self.session.channel
        try:
            plaintext = ch.open(record)
        except cl.IntegrityError as exc:
            self.stats["integrity"] += 1
            self._alert(f"record rejected - {exc}")
            return
        except cl.ReplayError as exc:
            self.stats["replay"] += 1
            self._alert(f"record rejected - {exc}")
            return
        self.stats["records_ok"] += 1
        info = ch.last_info
        kind = p.decode_msg(plaintext)[0]
        if kind == p.MSG_TEXT:
            text = p.decode_msg(plaintext)[4].decode(errors="replace")
            self._log(f"Text from {self.session.peer_name}: {text}")
            self.on_event("text", text)
            return
        if kind == p.MSG_META:
            self._log(f"Incoming voice message (record seq={info.seq}) - HMAC OK, decrypting...", "crypto")
        try:
            msg = self._assembler.feed(plaintext)
        except p.IncompleteMessageError as exc:
            self.stats["incomplete"] += 1
            self._alert(str(exc))
            return
        if msg:
            self._log(f"Voice message #{msg.msg_id} received: {len(msg.wav_bytes):,} bytes, "
                      "all chunks authenticated, SHA-256 verified.", "ok")
            self.on_event("voice", msg)

    # ------------------------------------------------------------ close
    def _close_socket(self):
        s, self.sock = self.sock, None
        if s:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            s.close()

    def close(self):
        self._closing = True
        if self.server_sock:
            try:
                self.server_sock.close()
            except OSError:
                pass
        if self.sock:
            try:
                with self._send_lock:
                    p.send_frame(self.sock, p.BYE, b"")
            except OSError:
                pass
        self._close_socket()
        self.session = None
