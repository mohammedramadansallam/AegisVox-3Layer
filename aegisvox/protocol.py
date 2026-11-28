"""
Wire protocol: framing, authenticated RSA handshake and voice-message codec.

Frame on the TCP stream:   length(4, big endian) | type(1) | body(length)

Handshake (initiator = the laptop that connects, responder = the one that listens)

    I -> R  HELLO     {name, RSA public key, nonce_I}
    R -> I  HELLO     {name, RSA public key, nonce_R}
            (each side may compare the peer fingerprint with a pinned value)
    I -> R  KEYX      RSA-OAEP(pub_R, secret) + RSA-PSS signature of I
    R -> I  FINISHED  HMAC(r2i_mac_key, "R" || transcript hash)
    I -> R  FINISHED  HMAC(i2r_mac_key, "I" || transcript hash)

After that every frame is a RECORD sealed by SecureChannel (AES + HMAC).
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import struct
from dataclasses import dataclass

from . import crypto_layers as cl

PROTOCOL_VERSION = 1
DEFAULT_PORT = 12347
MAX_FRAME = 8 * 1024 * 1024
FRAME_HDR = struct.Struct("!IB")

# frame types
HELLO, KEYX, FINISHED, RECORD, ALERT, BYE = 1, 2, 3, 4, 5, 6
FRAME_NAMES = {HELLO: "HELLO", KEYX: "KEYX", FINISHED: "FINISHED",
               RECORD: "RECORD", ALERT: "ALERT", BYE: "BYE"}

# inner message kinds (plaintext inside a RECORD)
MSG_META, MSG_CHUNK, MSG_END, MSG_TEXT = 1, 2, 3, 4
MSG_HDR = struct.Struct("!BIII")   # kind, msg_id, index, total
CHUNK_SIZE = 32 * 1024


class ProtocolError(Exception):
    pass


class ConnectionClosed(Exception):
    pass


class IncompleteMessageError(cl.SecurityError):
    """Voice message ended with missing/rejected chunks (drop or tamper attack)."""


# --------------------------------------------------------------------------
# Framing
# --------------------------------------------------------------------------
def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionClosed("peer closed the connection")
        buf += chunk
    return bytes(buf)


def encode_frame(ftype: int, body: bytes) -> bytes:
    return FRAME_HDR.pack(len(body), ftype) + body


def send_frame(sock: socket.socket, ftype: int, body: bytes) -> None:
    sock.sendall(encode_frame(ftype, body))


def recv_frame(sock: socket.socket) -> tuple[int, bytes]:
    length, ftype = FRAME_HDR.unpack(recv_exact(sock, FRAME_HDR.size))
    if length > MAX_FRAME:
        raise ProtocolError(f"frame too large ({length} bytes)")
    return ftype, recv_exact(sock, length)


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode()


def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode())


def _json(body: bytes) -> dict:
    try:
        return json.loads(body.decode())
    except Exception as exc:
        raise ProtocolError("invalid JSON frame") from exc


def _expect(sock, wanted: int) -> bytes:
    ftype, body = recv_frame(sock)
    if ftype == ALERT:
        raise cl.AuthenticationError("peer aborted handshake: " + _json(body).get("reason", "?"))
    if ftype != wanted:
        raise ProtocolError(f"expected {FRAME_NAMES[wanted]}, got {FRAME_NAMES.get(ftype, ftype)}")
    return body


def send_alert(sock, reason: str) -> None:
    try:
        send_frame(sock, ALERT, json.dumps({"reason": reason}).encode())
    except OSError:
        pass


# --------------------------------------------------------------------------
# Handshake
# --------------------------------------------------------------------------
@dataclass
class Session:
    channel: cl.SecureChannel
    role: str                 # "initiator" | "responder"
    my_name: str
    peer_name: str
    peer_fingerprint: str
    peer_public_pem: bytes


def _hello_body(identity: cl.Identity, name: str, nonce: bytes) -> bytes:
    return json.dumps({"v": PROTOCOL_VERSION, "name": name,
                       "pub": identity.public_pem().decode(),
                       "nonce": b64e(nonce)}).encode()


def _check_pin(sock, peer_fp: str, pinned: str | None):
    if pinned and cl.normalize_fingerprint(pinned) != cl.normalize_fingerprint(peer_fp):
        send_alert(sock, "fingerprint mismatch")
        raise cl.AuthenticationError(
            f"peer fingerprint {peer_fp} does not match trusted {pinned} - possible MITM!")


def _keyx_signed_data(enc_secret: bytes, n_i: bytes, n_r: bytes, resp_pub_pem: bytes) -> bytes:
    return b"CS401-KEYX" + enc_secret + n_i + n_r + hashlib.sha256(resp_pub_pem).digest()


def handshake_initiator(sock: socket.socket, identity: cl.Identity, name: str,
                        trusted_fingerprint: str | None = None, log=lambda *_: None) -> Session:
    n_i = os.urandom(16)
    hello_i = _hello_body(identity, name, n_i)
    send_frame(sock, HELLO, hello_i)
    log("-> HELLO sent (RSA-2048 public key + nonce)")

    hello_r = _expect(sock, HELLO)
    h = _json(hello_r)
    peer_pem = h["pub"].encode()
    peer_pub = cl.load_public_pem(peer_pem)
    peer_fp = cl.fingerprint(peer_pem)
    n_r = b64d(h["nonce"])
    log(f"<- HELLO from '{h['name']}', fingerprint {peer_fp}")
    _check_pin(sock, peer_fp, trusted_fingerprint)

    # Layer 1: RSA-OAEP key transport + RSA-PSS signature
    secret = os.urandom(32)
    enc_secret = cl.rsa_encrypt_key(peer_pub, secret)
    sig = identity.sign(_keyx_signed_data(enc_secret, n_i, n_r, peer_pem))
    keyx = json.dumps({"secret": b64e(enc_secret), "sig": b64e(sig)}).encode()
    send_frame(sock, KEYX, keyx)
    log("-> KEYX sent: 256-bit session secret encrypted with RSA-OAEP, signed with RSA-PSS")

    i2r, r2i = cl.derive_session_keys(secret, n_i, n_r)
    transcript = hashlib.sha256(hello_i + hello_r + keyx).digest()

    fin_r = _expect(sock, FINISHED)
    if not cl.hmac_verify(r2i.mac_key, b"R" + transcript, fin_r):
        send_alert(sock, "bad FINISHED")
        raise cl.AuthenticationError("responder FINISHED invalid - handshake tampered")
    send_frame(sock, FINISHED, cl.hmac_tag(i2r.mac_key, b"I" + transcript))
    log("<-> FINISHED verified: both sides hold identical AES-256 / HMAC keys")
    return Session(cl.SecureChannel(i2r, r2i), "initiator", name, h["name"], peer_fp, peer_pem)


def handshake_responder(sock: socket.socket, identity: cl.Identity, name: str,
                        trusted_fingerprint: str | None = None, log=lambda *_: None) -> Session:
    hello_i = _expect(sock, HELLO)
    h = _json(hello_i)
    peer_pem = h["pub"].encode()
    peer_pub = cl.load_public_pem(peer_pem)
    peer_fp = cl.fingerprint(peer_pem)
    n_i = b64d(h["nonce"])
    log(f"<- HELLO from '{h['name']}', fingerprint {peer_fp}")
    _check_pin(sock, peer_fp, trusted_fingerprint)

    n_r = os.urandom(16)
    hello_r = _hello_body(identity, name, n_r)
    send_frame(sock, HELLO, hello_r)
    log("-> HELLO sent (RSA-2048 public key + nonce)")

    keyx = _expect(sock, KEYX)
    k = _json(keyx)
    enc_secret, sig = b64d(k["secret"]), b64d(k["sig"])
    try:
        cl.rsa_verify(peer_pub, sig, _keyx_signed_data(enc_secret, n_i, n_r, identity.public_pem()))
    except cl.AuthenticationError:
        send_alert(sock, "bad KEYX signature")
        raise
    try:
        secret = identity.decrypt_key(enc_secret)
    except Exception as exc:
        send_alert(sock, "cannot decrypt KEYX")
        raise cl.AuthenticationError("RSA-OAEP decryption of session secret failed") from exc
    log("<- KEYX: RSA-PSS signature valid, session secret decrypted with RSA private key")

    i2r, r2i = cl.derive_session_keys(secret, n_i, n_r)
    transcript = hashlib.sha256(hello_i + hello_r + keyx).digest()
    send_frame(sock, FINISHED, cl.hmac_tag(r2i.mac_key, b"R" + transcript))
    fin_i = _expect(sock, FINISHED)
    if not cl.hmac_verify(i2r.mac_key, b"I" + transcript, fin_i):
        send_alert(sock, "bad FINISHED")
        raise cl.AuthenticationError("initiator FINISHED invalid - handshake tampered")
    log("<-> FINISHED verified: both sides hold identical AES-256 / HMAC keys")
    return Session(cl.SecureChannel(r2i, i2r), "responder", name, h["name"], peer_fp, peer_pem)


# --------------------------------------------------------------------------
# Voice message codec (inside encrypted records)
# --------------------------------------------------------------------------
def encode_msg(kind: int, msg_id: int, index: int, total: int, data: bytes) -> bytes:
    return MSG_HDR.pack(kind, msg_id, index, total) + data


def decode_msg(plaintext: bytes) -> tuple[int, int, int, int, bytes]:
    if len(plaintext) < MSG_HDR.size:
        raise ProtocolError("inner message too short")
    kind, msg_id, index, total = MSG_HDR.unpack(plaintext[:MSG_HDR.size])
    return kind, msg_id, index, total, plaintext[MSG_HDR.size:]


def split_voice(msg_id: int, wav_bytes: bytes, meta: dict, chunk_size: int = CHUNK_SIZE) -> list[bytes]:
    """Turn one WAV file into the list of inner plaintext messages to send."""
    chunks = [wav_bytes[i:i + chunk_size] for i in range(0, len(wav_bytes), chunk_size)] or [b""]
    total = len(chunks)
    meta = dict(meta, size=len(wav_bytes), sha256=hashlib.sha256(wav_bytes).hexdigest())
    out = [encode_msg(MSG_META, msg_id, 0, total, json.dumps(meta).encode())]
    out += [encode_msg(MSG_CHUNK, msg_id, i, total, c) for i, c in enumerate(chunks)]
    out.append(encode_msg(MSG_END, msg_id, total, total, hashlib.sha256(wav_bytes).digest()))
    return out


@dataclass
class VoiceMessage:
    msg_id: int
    meta: dict
    wav_bytes: bytes


class VoiceAssembler:
    """Re-assembles chunks; reports missing chunks as a security problem."""

    def __init__(self):
        self.pending: dict[int, dict] = {}
        self.orphans: set[int] = set()

    def feed(self, plaintext: bytes) -> VoiceMessage | None:
        kind, msg_id, index, total, data = decode_msg(plaintext)
        if kind == MSG_META:
            self.pending[msg_id] = {"meta": json.loads(data.decode()), "total": total, "chunks": {}}
            return None
        st = self.pending.get(msg_id)
        if st is None:
            if msg_id in self.orphans:          # already reported once
                if kind == MSG_END:
                    self.orphans.discard(msg_id)
                return None
            self.orphans.add(msg_id)
            raise IncompleteMessageError(
                f"voice message #{msg_id} rejected: header record missing (dropped/forged)")
        if kind == MSG_CHUNK:
            if index >= st["total"]:
                raise ProtocolError("chunk index out of range")
            st["chunks"][index] = data
            return None
        if kind == MSG_END:
            del self.pending[msg_id]
            missing = [i for i in range(st["total"]) if i not in st["chunks"]]
            if missing:
                raise IncompleteMessageError(
                    f"voice message #{msg_id} rejected: {len(missing)} of {st['total']} chunks "
                    f"missing/invalid (first: {missing[:5]})")
            wav = b"".join(st["chunks"][i] for i in range(st["total"]))
            if hashlib.sha256(wav).digest() != data:
                raise IncompleteMessageError(f"voice message #{msg_id} rejected: SHA-256 mismatch")
            return VoiceMessage(msg_id, st["meta"], wav)
        raise ProtocolError(f"unknown message kind {kind}")
