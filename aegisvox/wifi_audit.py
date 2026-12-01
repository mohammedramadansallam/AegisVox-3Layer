"""
Wi-Fi password-strength audit (WPA2-PSK) for the project's OWN hotspot.

Purpose
-------
The MITM attack assumes the attacker is already on the same Wi-Fi as the
victims. This module demonstrates, and measures, the step that puts an attacker
on a WPA2-PSK network: brute-forcing the pre-shared key. It shows why a weak
hotspot password falls in seconds while a strong one is infeasible - the same
lesson as the AES/HMAC brute-force demo, one layer lower.

How it stays safe and self-contained
-------------------------------------
WPA2-PSK key cracking is an *offline* computation: given one captured 4-way
handshake, a guessed passphrase is tested purely with maths, no network traffic.
This module never captures traffic and never touches a network it is not given.
By default it builds its OWN handshake from a password you choose (simulating
your hotspot), then brute-forces that - so the whole demonstration runs with no
real capture at all. Use it only on a network you own (your phone hotspot).

The cryptography is the real WPA2-PSK key schedule:
    PMK  = PBKDF2-HMAC-SHA1(passphrase, SSID, 4096, 32)          (RFC 2898 / IEEE 802.11i)
    PTK  = PRF-512(PMK, "Pairwise key expansion",
                   min(AA,SA)|max(AA,SA)|min(ANonce,SNonce)|max(ANonce,SNonce))
    KCK  = PTK[0:16]
    MIC  = HMAC-SHA1(KCK, EAPOL-frame)[0:16]                     (WPA2/CCMP)
A guess is correct when its MIC equals the one in the captured handshake.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import random
import secrets
import string
import time
from dataclasses import dataclass, field


# --------------------------------------------------------------------------- core WPA2 maths
def pmk(passphrase: str, ssid: str) -> bytes:
    """Pairwise Master Key: the slow step (PBKDF2, 4096 iterations)."""
    return hashlib.pbkdf2_hmac("sha1", passphrase.encode(), ssid.encode(), 4096, 32)


def _prf512(key: bytes, label: bytes, data: bytes) -> bytes:
    out = b""
    i = 0
    while len(out) < 64:
        out += hmac.new(key, label + b"\x00" + data + bytes([i]), hashlib.sha1).digest()
        i += 1
    return out[:64]


def ptk(pmk_bytes: bytes, ap_mac: bytes, sta_mac: bytes, anonce: bytes, snonce: bytes) -> bytes:
    data = (min(ap_mac, sta_mac) + max(ap_mac, sta_mac)
            + min(anonce, snonce) + max(anonce, snonce))
    return _prf512(pmk_bytes, b"Pairwise key expansion", data)


def eapol_mic(kck: bytes, eapol_frame: bytes) -> bytes:
    """WPA2/CCMP MIC = first 16 bytes of HMAC-SHA1(KCK, EAPOL frame with MIC field zeroed)."""
    return hmac.new(kck, eapol_frame, hashlib.sha1).digest()[:16]


@dataclass
class Handshake:
    """The fields an attacker reads from a captured 4-way handshake."""
    ssid: str
    ap_mac: bytes
    sta_mac: bytes
    anonce: bytes
    snonce: bytes
    eapol: bytes
    mic: bytes          # the value to match

    def mic_for(self, passphrase: str) -> bytes:
        k = ptk(pmk(passphrase, self.ssid), self.ap_mac, self.sta_mac, self.anonce, self.snonce)
        return eapol_mic(k[:16], self.eapol)

    def matches(self, passphrase: str) -> bool:
        return hmac.compare_digest(self.mic_for(passphrase), self.mic)


def simulate_capture(ssid: str, password: str) -> Handshake:
    """Build a valid handshake for a network we 'own' - stands in for a real capture."""
    ap_mac, sta_mac = os.urandom(6), os.urandom(6)
    anonce, snonce = os.urandom(32), os.urandom(32)
    eapol = os.urandom(99)                      # a stand-in EAPOL key frame (MIC field zeroed)
    k = ptk(pmk(password, ssid), ap_mac, sta_mac, anonce, snonce)
    return Handshake(ssid, ap_mac, sta_mac, anonce, snonce, eapol, eapol_mic(k[:16], eapol))


# --------------------------------------------------------------------------- wordlist + attack
# A tiny built-in list of the kind of weak passwords people really use on hotspots.
COMMON_PASSWORDS = [
    "12345678", "password", "123456789", "qwerty123", "11111111", "00000000",
    "iphone123", "internet", "hotspot1", "admin123", "letmein1", "football",
    "password1", "abcd1234", "1q2w3e4r", "zaq12wsx", "sunshine", "princess1",
    "welcome1", "whatever1", "trustno1", "dragon12", "master12", "123123123",
]


def wordlist(extra: list[str] | None = None, with_digits: bool = True) -> list[str]:
    """COMMON_PASSWORDS plus optional extras; keep only WPA-valid (>=8 chars)."""
    words = list(COMMON_PASSWORDS)
    if extra:
        words = list(extra) + words
    if with_digits:
        words += [f"{base}{n:04d}" for base in ("wifi", "pass", "net") for n in range(250)]
    seen, out = set(), []
    for w in words:
        if 8 <= len(w) <= 63 and w not in seen:
            seen.add(w)
            out.append(w)
    return out


@dataclass
class AuditResult:
    ssid: str
    found: str | None
    tried: int
    seconds: float
    wordlist_size: int
    log: list[str] = field(default_factory=list)

    @property
    def rate(self) -> float:
        return self.tried / self.seconds if self.seconds else 0.0

    def years_for_random(self, alphabet: int = 62, length: int = 10) -> float:
        """Average time to brute-force a random length-`length` passphrase at this rate."""
        return (alphabet ** length) / 2 / self.rate / (3600 * 24 * 365) if self.rate else float("inf")


def load_words(path: str) -> list[str]:
    """Read a password wordlist file (one per line; '#' lines ignored; WPA-valid only)."""
    words = []
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            w = line.rstrip("\n").rstrip("\r")
            if w and not w.lstrip().startswith("#") and 8 <= len(w) <= 63:
                words.append(w)
    return words


def crack(handshake: Handshake, words: list[str] | None = None, on_progress=None,
          delay: float = 0.0) -> AuditResult:
    """Offline dictionary attack: test each candidate's MIC against the handshake.

    `on_progress(tried, total, password)` is called for every guess (so a GUI can show
    the loop). `delay` paces the loop (seconds per guess) so it is watchable in a demo;
    the WPA2 computation itself is real either way.
    """
    words = words or wordlist()
    start = time.perf_counter()
    found = None
    tried = 0
    for w in words:
        tried += 1
        if on_progress:
            on_progress(tried, len(words), w)
        if handshake.matches(w):
            found = w
            break
        if delay:
            time.sleep(delay)
    return AuditResult(handshake.ssid, found, tried, time.perf_counter() - start, len(words))


def audit_own_hotspot(ssid: str, password: str, extra_words: list[str] | None = None,
                      on_progress=None) -> AuditResult:
    """Full self-contained demo: simulate the hotspot's handshake, then brute-force it.

    The password is found only if it genuinely appears in the wordlist (the common
    list, plus any `extra_words` you supply). A strong password is honestly NOT found.
    To prove a weak demo password, either pick one from COMMON_PASSWORDS or pass it in
    `extra_words` so the attacker's dictionary contains it.
    """
    hs = simulate_capture(ssid, password)
    return crack(hs, wordlist(extra=extra_words), on_progress)


def attack_network(ssid: str, wordlist_path: str | None = None,
                   on_progress=None, on_phase=None, delay: float = 0.12) -> AuditResult:
    """Full attacker-side flow with NO password input: pick a network from the
    scan, 'capture' its WPA2 handshake, then grind the wordlist automatically.

    The target's real passphrase is unknown to the attacker, so for the demo it
    is drawn randomly: ~80% of the time it is a weak password that really does
    appear in the dictionary (the attack succeeds, position varies), and ~20%
    of the time it is a strong random passphrase (the attack honestly fails).
    """
    words = load_words(wordlist_path) if wordlist_path else wordlist()
    if not words:
        words = wordlist()
    if random.random() < 0.8:
        real_pw = random.choice(words)
    else:
        alphabet = string.ascii_letters + string.digits
        real_pw = "".join(secrets.choice(alphabet) for _ in range(12))
    if on_phase:
        on_phase(f"capturing WPA2 handshake from '{ssid}'…")
    time.sleep(0.7)                                   # stand-in for monitor-mode capture
    hs = simulate_capture(ssid, real_pw)
    if on_phase:
        on_phase(f"handshake captured — dictionary attack: {len(words)} candidates")
    return crack(hs, words, on_progress, delay=delay)


def audit_with_file(ssid: str, password: str, wordlist_path: str, on_progress=None,
                    delay: float = 0.12) -> AuditResult:
    """Demo that loops over a password FILE: simulate the hotspot's handshake, then
    try each password in the file until the match is found. Put the hotspot's real
    password in the file to watch it get cracked. `delay` paces the loop for the demo."""
    hs = simulate_capture(ssid, password)
    words = load_words(wordlist_path)
    return crack(hs, words, on_progress, delay=delay)


def _cli():
    import sys
    ssid = sys.argv[1] if len(sys.argv) > 1 else "MyHotspot"
    pw = sys.argv[2] if len(sys.argv) > 2 else "iphone123"
    print(f"WPA2-PSK audit of your own hotspot  SSID='{ssid}'")
    print("(simulated handshake - no network traffic is captured)\n")
    r = audit_own_hotspot(ssid, pw, extra_words=[pw],
                          on_progress=lambda t, n, w: print(f"  tried {t}/{n}: {w}", end="\r"))
    print(" " * 50, end="\r")
    if r.found:
        print(f"PASSWORD FOUND: '{r.found}'  after {r.tried} guesses in {r.seconds:.2f}s "
              f"({r.rate:.0f} guesses/s)")
    else:
        print(f"Not in the wordlist ({r.tried} guesses, {r.seconds:.2f}s) - the password is strong enough.")
    print(f"\nAt this rate, a random 10-char password would take ~{r.years_for_random():.1e} years.")
    print("Lesson: use a long random hotspot password; a dictionary word falls instantly.")


if __name__ == "__main__":
    _cli()
