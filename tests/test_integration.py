"""Integration tests - real TCP sockets, real handshake, 1-minute voice messages,
with and without the MITM relay in between (IT-01 ... IT-08)."""
import queue
import socket
import threading
import time

import pytest

from aegisvox import analysis, audio
from aegisvox import crypto_layers as cl
from aegisvox import protocol as p
from aegisvox.mitm import A2B, B2A, MitmProxy
from aegisvox.peer import SecurePeer

VOICE_60S = audio.synth_voice(60)


@pytest.fixture(scope="module")
def ids():
    return {"A": cl.Identity.generate(), "B": cl.Identity.generate(), "M": cl.Identity.generate()}


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class Collector:
    def __init__(self):
        self.q = queue.Queue()
        self.events = []

    def __call__(self, kind, payload):
        self.events.append((kind, payload))
        self.q.put((kind, payload))

    def wait(self, kind, timeout=20):
        end = time.time() + timeout
        while time.time() < end:
            try:
                k, pl = self.q.get(timeout=0.2)
            except queue.Empty:
                continue
            if k == kind:
                return pl
        raise AssertionError(f"timeout waiting for '{kind}'")

    def count(self, kind):
        return sum(1 for k, _ in self.events if k == kind)


def start_pair(ids, via_mitm=None, pin_a=None, pin_b=None, mitm_kw=None):
    """Start B listening, optional MITM, then A connecting. Returns (A, B, evA, evB, mitm, evM)."""
    pb = free_port()
    ev_a, ev_b, ev_m = Collector(), Collector(), Collector()
    b = SecurePeer(ids["B"], "Laptop-B", ev_b, trusted_fingerprint=pin_b)
    a = SecurePeer(ids["A"], "Laptop-A", ev_a, trusted_fingerprint=pin_a)
    tb = threading.Thread(target=lambda: _safe(b.listen, pb, "127.0.0.1", 20), daemon=True)
    tb.start()
    time.sleep(0.2)
    mitm = None
    target = pb
    if via_mitm:
        pm = free_port()
        mitm = MitmProxy(pm, "127.0.0.1", pb, ev_m, **(mitm_kw or {}))
        threading.Thread(target=lambda: _safe(mitm.serve_once), daemon=True).start()
        mitm.ready.wait(5)
        target = pm
    _safe(a.connect, "127.0.0.1", target)
    tb.join(20)
    return a, b, ev_a, ev_b, mitm, ev_m


def _safe(fn, *args):
    try:
        fn(*args)
    except Exception:
        pass


def test_it01_direct_one_minute_voice_both_directions(ids):
    a, b, ev_a, ev_b, _, _ = start_pair(ids)
    assert a.connected and b.connected
    a.send_voice(VOICE_60S, {"duration": 60})
    assert ev_b.wait("voice").wav_bytes == VOICE_60S
    reply = audio.synth_voice(60, seed=2)
    b.send_voice(reply)
    assert ev_a.wait("voice").wav_bytes == reply
    assert ev_a.count("alert") == ev_b.count("alert") == 0
    a.close(); b.close()


def test_it02_simultaneous_full_duplex(ids):
    a, b, ev_a, ev_b, _, _ = start_pair(ids)
    va, vb = audio.synth_voice(30, seed=3), audio.synth_voice(30, seed=4)
    t = threading.Thread(target=a.send_voice, args=(va,))
    t.start()
    b.send_voice(vb)
    t.join()
    assert ev_b.wait("voice").wav_bytes == va
    assert ev_a.wait("voice").wav_bytes == vb
    a.close(); b.close()


def test_it03_passive_mitm_sees_only_ciphertext(ids):
    a, b, ev_a, ev_b, mitm, _ = start_pair(ids, via_mitm=True)
    a.send_voice(VOICE_60S)
    assert ev_b.wait("voice").wav_bytes == VOICE_60S     # communication unaffected
    records = [f.body for f in mitm.captured if f.ftype == p.RECORD]
    assert len(records) > 50
    blob = b"".join(cl.parse_record(r).ciphertext for r in records)
    assert VOICE_60S[44:2044] not in blob                 # no plaintext audio leaks
    assert b"RIFF" not in blob and b"WAVE" not in blob
    assert analysis.shannon_entropy(blob) > 7.99
    a.close(); b.close()


def test_it04_active_tamper_detected(ids):
    a, b, ev_a, ev_b, mitm, _ = start_pair(ids, via_mitm=True)
    a.send_text("warm-up")              # consume one record
    ev_b.wait("text")
    mitm.queue_attack(A2B, "tamper")
    a.send_voice(audio.synth_voice(10))
    assert "HMAC" in ev_b.wait("alert")
    assert ev_b.count("voice") == 0
    assert b.stats["integrity"] >= 1
    a.close(); b.close()


def test_it05_active_replay_rejected(ids):
    a, b, ev_a, ev_b, mitm, _ = start_pair(ids, via_mitm=True)
    a.send_text("pay 100 EGP")
    ev_b.wait("text")
    time.sleep(0.2)
    assert mitm.replay_last(A2B)
    assert "replay" in ev_b.wait("alert")
    assert b.stats["replay"] == 1
    a.close(); b.close()


def test_it06_active_drop_and_inject_detected(ids):
    a, b, ev_a, ev_b, mitm, _ = start_pair(ids, via_mitm=True)
    a.send_text("warm-up")
    ev_b.wait("text")
    mitm.queue_attack(A2B, "drop")      # drops META record of next message
    a.send_voice(audio.synth_voice(5))
    assert "missing" in ev_b.wait("alert")
    mitm.inject_forged(B2A)
    assert "HMAC" in ev_a.wait("alert")
    assert ev_b.count("voice") == 0
    a.close(); b.close()


def test_it07_key_substitution_succeeds_without_fingerprint_check(ids):
    a, b, ev_a, ev_b, mitm, ev_m = start_pair(
        ids, via_mitm=True, mitm_kw={"key_substitution": True, "identity": ids["M"]})
    assert a.connected and b.connected
    assert a.session.peer_fingerprint == ids["M"].fingerprint()   # A talks to MITM!
    a.send_voice(VOICE_60S)
    assert ev_b.wait("voice").wav_bytes == VOICE_60S
    stolen = ev_m.wait("stolen_voice")[1]
    assert stolen.wav_bytes == VOICE_60S                          # attacker has the audio
    a.close(); b.close()


def test_it08_key_substitution_blocked_by_fingerprint_pinning(ids):
    a, b, ev_a, ev_b, mitm, ev_m = start_pair(
        ids, via_mitm=True, pin_a=ids["B"].fingerprint(), pin_b=ids["A"].fingerprint(),
        mitm_kw={"key_substitution": True, "identity": ids["M"]})
    assert not a.connected and not b.connected
    assert "fingerprint" in ev_m.wait("attack_failed") or ev_b.count("alert") >= 1
    alerts = [pl for k, pl in ev_a.events + ev_b.events if k == "alert"]
    assert any("MITM" in x or "fingerprint" in x for x in alerts)
