"""Unit tests - each layer and building block in isolation (UT-01 ... UT-12)."""
import os
import socket

import pytest

from aegisvox import analysis, audio
from aegisvox import crypto_layers as cl
from aegisvox import protocol as p


@pytest.fixture(scope="module")
def ids():
    return cl.Identity.generate(), cl.Identity.generate()


def make_channel_pair():
    i2r, r2i = cl.derive_session_keys(os.urandom(32), os.urandom(16), os.urandom(16))
    return cl.SecureChannel(i2r, r2i), cl.SecureChannel(r2i, i2r)


# ---- Layer 2: AES -----------------------------------------------------------
def test_ut01_aes_roundtrip_various_sizes():
    key = os.urandom(32)
    for size in (0, 1, 15, 16, 17, 32 * 1024, 100_003):
        data = os.urandom(size)
        iv, ct = cl.aes_encrypt(key, data)
        assert len(ct) % 16 == 0 and ct != data
        assert cl.aes_decrypt(key, iv, ct) == data


def test_ut02_aes_random_iv_gives_different_ciphertext():
    key, data = os.urandom(32), b"same voice chunk" * 100
    assert cl.aes_encrypt(key, data)[1] != cl.aes_encrypt(key, data)[1]


def test_ut03_aes_wrong_key_does_not_recover_plaintext():
    data = b"secret voice" * 50
    iv, ct = cl.aes_encrypt(os.urandom(32), data)
    try:
        out = cl.aes_decrypt(os.urandom(32), iv, ct)
    except ValueError:
        out = None  # padding error is the usual outcome
    assert out != data


# ---- Layer 3: HMAC ----------------------------------------------------------
def test_ut04_hmac_detects_single_bit_flip():
    key, data = os.urandom(32), os.urandom(4096)
    tag = cl.hmac_tag(key, data)
    assert cl.hmac_verify(key, data, tag)
    flipped = bytearray(data)
    flipped[1234] ^= 0x01
    assert not cl.hmac_verify(key, bytes(flipped), tag)
    assert not cl.hmac_verify(os.urandom(32), data, tag)


# ---- Layer 1: RSA -----------------------------------------------------------
def test_ut05_rsa_key_transport_and_signature(ids):
    alice, bob = ids
    secret = os.urandom(32)
    enc = cl.rsa_encrypt_key(bob.public_key, secret)
    assert bob.decrypt_key(enc) == secret
    with pytest.raises(Exception):
        alice.decrypt_key(enc)                      # wrong private key
    sig = alice.sign(b"handshake data")
    cl.rsa_verify(alice.public_key, sig, b"handshake data")
    with pytest.raises(cl.AuthenticationError):
        cl.rsa_verify(alice.public_key, sig, b"handshake dat4")
    with pytest.raises(cl.AuthenticationError):
        cl.rsa_verify(bob.public_key, sig, b"handshake data")


def test_ut06_key_derivation_directions_independent():
    s, n1, n2 = os.urandom(32), os.urandom(16), os.urandom(16)
    i2r, r2i = cl.derive_session_keys(s, n1, n2)
    assert len({i2r.enc_key, i2r.mac_key, r2i.enc_key, r2i.mac_key}) == 4
    assert cl.derive_session_keys(s, n1, n2)[0] == i2r          # deterministic
    assert cl.derive_session_keys(s, n2, n1)[0] != i2r          # nonce-bound


# ---- SecureChannel (all three layers together) -----------------------------
def test_ut07_channel_roundtrip_both_directions():
    a, b = make_channel_pair()
    for i in range(5):
        assert b.open(a.seal(b"A to B %d" % i)) == b"A to B %d" % i
        assert a.open(b.seal(b"B to A %d" % i)) == b"B to A %d" % i


def test_ut08_channel_rejects_tampered_record():
    a, b = make_channel_pair()
    rec = bytearray(a.seal(b"x" * 500))
    rec[40] ^= 0x80
    with pytest.raises(cl.IntegrityError):
        b.open(bytes(rec))


def test_ut09_channel_rejects_replay():
    a, b = make_channel_pair()
    r0, r1 = a.seal(b"first"), a.seal(b"second")
    b.open(r0)
    b.open(r1)
    with pytest.raises(cl.ReplayError):
        b.open(r0)


def test_ut10_framing_and_voice_chunking():
    wav = audio.synth_voice(5)
    parts = p.split_voice(7, wav, {"name": "t"}, chunk_size=10_000)
    asm = p.VoiceAssembler()
    results = [asm.feed(x) for x in parts]
    assert results[-1].wav_bytes == wav and all(r is None for r in results[:-1])
    # dropping one chunk must be detected
    asm2 = p.VoiceAssembler()
    with pytest.raises(p.IncompleteMessageError):
        for x in parts[:3] + parts[4:]:
            asm2.feed(x)
    # frame encode/decode over a socket pair
    s1, s2 = socket.socketpair()
    p.send_frame(s1, p.RECORD, b"hello")
    assert p.recv_frame(s2) == (p.RECORD, b"hello")
    s1.close(); s2.close()


def test_ut11_ciphertext_statistics_look_random():
    wav = audio.synth_voice(10)
    a, _ = make_channel_pair()
    ct = b"".join(cl.parse_record(a.seal(wav[i:i + 32768])).ciphertext for i in range(0, len(wav), 32768))
    plain_stats, ct_stats = analysis.analyse(wav), analysis.analyse(ct)
    assert ct_stats["entropy"] > 7.99 > plain_stats["entropy"]
    assert ct_stats["p_value"] > 0.001            # consistent with uniform
    assert ct_stats["repeated_16B_blocks"] == 0
    assert plain_stats["p_value"] < 0.001          # plaintext is clearly non-uniform


def test_ut12_fingerprint_pinning_normalization(ids):
    alice, _ = ids
    fp = alice.fingerprint()
    assert len(fp.split("-")) == 6
    assert cl.normalize_fingerprint(fp.lower().replace("-", " ")) == cl.normalize_fingerprint(fp)


def test_ut13_brute_force_reduced_keyspace():
    a, _ = make_channel_pair()
    rec = a.seal(b"voice")
    r = analysis.brute_force_demo(rec, a.send_keys.mac_key, unknown_bits=12)
    assert r["found"] and r["years_for_aes256"] > 1e50
