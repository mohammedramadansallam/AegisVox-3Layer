"""
Three sequential cryptographic layers used by AegisVox-3L.

    Layer 1  RSA-2048  (OAEP-SHA256 key transport + PSS-SHA256 signatures)
             -> securely delivers a fresh 256-bit session secret and
                authenticates the peer that sent it.
    Layer 2  AES-256-CBC (PKCS#7 padding, fresh random IV per record)
             -> confidentiality of every voice chunk.
    Layer 3  HMAC-SHA256 (Encrypt-then-MAC over header || IV || ciphertext)
             -> integrity + authenticity of every record; together with a
                strictly increasing sequence number it also stops replays.

Session keys for both directions are derived from the session secret with
HKDF-SHA256, so A->B and B->A traffic use independent AES and HMAC keys.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import struct
import time
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

RSA_BITS = 2048
AES_KEY_LEN = 32          # AES-256
MAC_KEY_LEN = 32          # HMAC-SHA256
IV_LEN = 16
TAG_LEN = 32
# record header: sequence number (8 bytes) + sender timestamp in ms (8 bytes)
HEADER = struct.Struct("!QQ")


class SecurityError(Exception):
    """Base class for every detected attack / verification failure."""


class IntegrityError(SecurityError):
    """HMAC check failed: record was modified or forged."""


class ReplayError(SecurityError):
    """Record re-used an old (or out-of-order) sequence number."""


class AuthenticationError(SecurityError):
    """Peer identity could not be verified (bad signature / fingerprint)."""


# --------------------------------------------------------------------------
# Layer 1: RSA identity keys
# --------------------------------------------------------------------------
class Identity:
    """Long-term RSA-2048 key pair of one laptop."""

    def __init__(self, private_key: rsa.RSAPrivateKey):
        self.private_key = private_key
        self.public_key = private_key.public_key()

    @classmethod
    def generate(cls) -> "Identity":
        return cls(rsa.generate_private_key(public_exponent=65537, key_size=RSA_BITS))

    @classmethod
    def load_or_create(cls, path: str | Path) -> "Identity":
        path = Path(path)
        if path.exists():
            key = serialization.load_pem_private_key(path.read_bytes(), password=None)
            return cls(key)
        ident = cls.generate()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(
            ident.private_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        return ident

    def public_pem(self) -> bytes:
        return public_key_to_pem(self.public_key)

    def fingerprint(self) -> str:
        return fingerprint(self.public_pem())

    def sign(self, data: bytes) -> bytes:
        return self.private_key.sign(
            data,
            asym_padding.PSS(mgf=asym_padding.MGF1(hashes.SHA256()),
                             salt_length=asym_padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )

    def decrypt_key(self, ciphertext: bytes) -> bytes:
        return self.private_key.decrypt(
            ciphertext,
            asym_padding.OAEP(mgf=asym_padding.MGF1(hashes.SHA256()),
                              algorithm=hashes.SHA256(), label=None),
        )


def public_key_to_pem(pub: rsa.RSAPublicKey) -> bytes:
    return pub.public_bytes(serialization.Encoding.PEM,
                            serialization.PublicFormat.SubjectPublicKeyInfo)


def load_public_pem(pem: bytes) -> rsa.RSAPublicKey:
    key = serialization.load_pem_public_key(pem)
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < RSA_BITS:
        raise AuthenticationError("peer public key is not RSA-2048 or stronger")
    return key


def fingerprint(public_pem: bytes) -> str:
    """Short human-comparable SHA-256 fingerprint, e.g. '3F9A-11C2-...'."""
    digest = hashlib.sha256(public_pem).hexdigest().upper()[:24]
    return "-".join(digest[i:i + 4] for i in range(0, 24, 4))


def normalize_fingerprint(fp: str) -> str:
    return "".join(ch for ch in fp.upper() if ch in "0123456789ABCDEF")


def rsa_encrypt_key(peer_pub: rsa.RSAPublicKey, secret: bytes) -> bytes:
    return peer_pub.encrypt(
        secret,
        asym_padding.OAEP(mgf=asym_padding.MGF1(hashes.SHA256()),
                          algorithm=hashes.SHA256(), label=None),
    )


def rsa_verify(peer_pub: rsa.RSAPublicKey, signature: bytes, data: bytes) -> None:
    try:
        peer_pub.verify(
            signature, data,
            asym_padding.PSS(mgf=asym_padding.MGF1(hashes.SHA256()),
                             salt_length=asym_padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
    except Exception as exc:  # cryptography raises InvalidSignature
        raise AuthenticationError("RSA signature verification failed") from exc


# --------------------------------------------------------------------------
# Layer 2: AES-256-CBC
# --------------------------------------------------------------------------
def aes_encrypt(key: bytes, plaintext: bytes, iv: bytes | None = None) -> tuple[bytes, bytes]:
    iv = iv or os.urandom(IV_LEN)
    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return iv, enc.update(padded) + enc.finalize()


def aes_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    padded = dec.update(ciphertext) + dec.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


# --------------------------------------------------------------------------
# Layer 3: HMAC-SHA256
# --------------------------------------------------------------------------
def hmac_tag(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def hmac_verify(key: bytes, data: bytes, tag: bytes) -> bool:
    return hmac.compare_digest(hmac_tag(key, data), tag)


# --------------------------------------------------------------------------
# Key derivation + per-direction channel
# --------------------------------------------------------------------------
@dataclass
class DirectionKeys:
    enc_key: bytes
    mac_key: bytes


def derive_session_keys(secret: bytes, nonce_initiator: bytes, nonce_responder: bytes):
    """Return (initiator->responder keys, responder->initiator keys)."""
    material = HKDF(
        algorithm=hashes.SHA256(),
        length=2 * (AES_KEY_LEN + MAC_KEY_LEN),
        salt=nonce_initiator + nonce_responder,
        info=b"AegisVox-3L-v1 session keys",
    ).derive(secret)
    k = AES_KEY_LEN
    m = MAC_KEY_LEN
    i2r = DirectionKeys(material[0:k], material[k:k + m])
    r2i = DirectionKeys(material[k + m:2 * k + m], material[2 * k + m:])
    return i2r, r2i


@dataclass
class RecordInfo:
    """Details of one sealed / opened record (shown in the GUI log)."""
    seq: int
    timestamp_ms: int
    iv: bytes
    ciphertext: bytes
    tag: bytes
    plaintext_len: int = 0


@dataclass
class SecureChannel:
    """Applies AES layer + HMAC layer to records, with replay protection.

    Record layout on the wire:
        seq(8) | timestamp_ms(8) | IV(16) | AES-256-CBC ciphertext | HMAC(32)
    The HMAC covers everything before it (Encrypt-then-MAC).
    """
    send_keys: DirectionKeys
    recv_keys: DirectionKeys
    max_clock_skew_ms: int | None = None   # optional freshness window
    send_seq: int = 0
    last_recv_seq: int = -1
    last_info: RecordInfo | None = field(default=None, repr=False)

    def seal(self, plaintext: bytes) -> bytes:
        header = HEADER.pack(self.send_seq, int(time.time() * 1000))
        iv, ct = aes_encrypt(self.send_keys.enc_key, plaintext)
        body = header + iv + ct
        tag = hmac_tag(self.send_keys.mac_key, body)
        self.last_info = RecordInfo(self.send_seq, HEADER.unpack(header)[1], iv, ct, tag, len(plaintext))
        self.send_seq += 1
        return body + tag

    def open(self, record: bytes) -> bytes:
        min_len = HEADER.size + IV_LEN + 16 + TAG_LEN
        if len(record) < min_len or (len(record) - HEADER.size - IV_LEN - TAG_LEN) % 16:
            raise IntegrityError("malformed record length")
        body, tag = record[:-TAG_LEN], record[-TAG_LEN:]
        # Layer 3 first: never decrypt unauthenticated data.
        if not hmac_verify(self.recv_keys.mac_key, body, tag):
            raise IntegrityError("HMAC-SHA256 mismatch - record modified or forged")
        seq, ts = HEADER.unpack(body[:HEADER.size])
        if seq <= self.last_recv_seq:
            raise ReplayError(f"sequence {seq} already seen (last={self.last_recv_seq}) - replay")
        if self.max_clock_skew_ms is not None:
            if abs(int(time.time() * 1000) - ts) > self.max_clock_skew_ms:
                raise ReplayError("record timestamp outside freshness window")
        iv = body[HEADER.size:HEADER.size + IV_LEN]
        ct = body[HEADER.size + IV_LEN:]
        try:
            plaintext = aes_decrypt(self.recv_keys.enc_key, iv, ct)
        except ValueError as exc:  # bad padding - cannot happen after valid MAC
            raise IntegrityError("AES padding error") from exc
        self.last_recv_seq = seq
        self.last_info = RecordInfo(seq, ts, iv, ct, tag, len(plaintext))
        return plaintext


def parse_record(record: bytes) -> RecordInfo:
    """Split a record into its fields WITHOUT keys (what an eavesdropper sees)."""
    seq, ts = HEADER.unpack(record[:HEADER.size])
    iv = record[HEADER.size:HEADER.size + IV_LEN]
    ct = record[HEADER.size + IV_LEN:-TAG_LEN]
    return RecordInfo(seq, ts, iv, ct, record[-TAG_LEN:])
