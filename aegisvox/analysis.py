"""
Cryptanalysis helpers used by the MITM laptop.

Passive attacks on captured ciphertext:
  * Shannon entropy          (plaintext audio ~ 4-6 bits/byte, AES output ~ 8)
  * Byte-frequency histogram + chi-square uniformity test (statistical attack)
  * Repeated-block search    (pattern attack: ECB-style leaks; CBC + random IV -> none)
  * "Play the ciphertext"    (interpret intercepted bytes as PCM -> pure noise)
  * Brute-force key search   (demo on a reduced key space + extrapolation to 2^256)
"""
from __future__ import annotations

import math
import os
import time
from collections import Counter

import numpy as np

from . import crypto_layers as cl


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
    p = counts[counts > 0] / len(data)
    return float(-(p * np.log2(p)).sum())


def byte_histogram(data: bytes) -> np.ndarray:
    return np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)


def chi_square_uniform(data: bytes) -> tuple[float, float]:
    """Chi-square statistic vs. uniform bytes and an approximate p-value (255 dof)."""
    counts = byte_histogram(data).astype(float)
    expected = len(data) / 256.0
    chi2 = float(((counts - expected) ** 2 / expected).sum())
    # Wilson-Hilferty normal approximation for the chi-square tail
    k = 255
    z = ((chi2 / k) ** (1 / 3) - (1 - 2 / (9 * k))) / math.sqrt(2 / (9 * k))
    p_value = 0.5 * math.erfc(z / math.sqrt(2))
    return chi2, p_value


def repeated_blocks(data: bytes, block: int = 16) -> int:
    blocks = [data[i:i + block] for i in range(0, len(data) - block + 1, block)]
    return sum(c - 1 for c in Counter(blocks).values() if c > 1)


def analyse(data: bytes) -> dict:
    chi2, pv = chi_square_uniform(data)
    return {"bytes": len(data), "entropy": round(shannon_entropy(data), 4),
            "chi2": round(chi2, 1), "p_value": round(pv, 4),
            "repeated_16B_blocks": repeated_blocks(data)}


def ciphertext_as_audio(data: bytes) -> bytes:
    """What the attacker hears if he plays the intercepted bytes as 16 kHz PCM."""
    from .audio import samples_to_wav
    n = len(data) // 2 * 2
    return samples_to_wav(np.frombuffer(data[:n], dtype=np.int16))


def brute_force_demo(record: bytes, true_mac_key: bytes, unknown_bits: int = 18,
                     progress=None) -> dict:
    """Brute-force the HMAC key of a captured record when only `unknown_bits`
    of it are unknown (the rest is "leaked"). Measures the real key-test rate
    and extrapolates the time needed for the real 256-bit key space.
    """
    body, tag = record[:-cl.TAG_LEN], record[-cl.TAG_LEN:]
    unknown_bits = max(1, min(unknown_bits, 24))
    space = 1 << unknown_bits
    secret_part = int.from_bytes(true_mac_key[-3:], "big") & (space - 1)
    base = int.from_bytes(true_mac_key, "big") >> unknown_bits << unknown_bits
    start = time.perf_counter()
    found = None
    tried = 0
    for guess in range(space):
        tried += 1
        key = (base | guess).to_bytes(32, "big")
        if cl.hmac_verify(key, body, tag):
            found = guess
            break
        if progress and guess % 20000 == 0:
            progress(guess, space)
    elapsed = max(time.perf_counter() - start, 1e-9)
    rate = tried / elapsed
    years_256 = (2 ** 255) / rate / (3600 * 24 * 365)  # average case
    return {"unknown_bits": unknown_bits, "keys_tried": tried, "seconds": round(elapsed, 3),
            "keys_per_second": int(rate), "found": found == secret_part,
            "years_for_aes256": years_256}


def save_analysis_chart(plain: bytes, cipher: bytes, path: str) -> str:
    """Side-by-side byte histograms of plaintext audio vs captured ciphertext."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    fig, axes = plt.subplots(1, 2, figsize=(11, 4), sharey=False)
    for ax, data, title, color in [
        (axes[0], plain, "Plaintext voice (WAV) bytes", "#2a6f97"),
        (axes[1], cipher, "Intercepted ciphertext bytes", "#c1121f"),
    ]:
        if data:
            ax.bar(range(256), byte_histogram(data), width=1.0, color=color)
        ax.set_title(f"{title}\nentropy = {shannon_entropy(data):.3f} bits/byte")
        ax.set_xlabel("byte value")
        ax.set_xlim(0, 255)
    axes[0].set_ylabel("count")
    fig.suptitle("Statistical attack: frequency analysis (AES-256-CBC output is uniform)")
    fig.tight_layout()
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    fig.savefig(path, dpi=120)
    plt.close(fig)
    return path
