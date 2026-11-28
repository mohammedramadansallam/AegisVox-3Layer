"""
Voice recording / loading / playback helpers.

Recording and playback use `sounddevice` (PortAudio). If it is missing,
WAV files can still be loaded, and playback falls back to `winsound` on
Windows. Voice messages are 16-bit mono PCM WAV (16 kHz -> ~1.9 MB/minute).
"""
from __future__ import annotations

import io
import os
import sys
import tempfile
import wave

import numpy as np

SAMPLE_RATE = 16000
CHANNELS = 1
MAX_SECONDS = 90

try:
    if os.environ.get("AEGIS_NO_AUDIO") == "1":   # e.g. inside Docker: no sound card
        raise ImportError("audio disabled")
    import sounddevice as sd  # type: ignore
    HAVE_SD = True
except Exception:  # PortAudio missing or package not installed
    sd = None
    HAVE_SD = False


def samples_to_wav(samples: np.ndarray, rate: int = SAMPLE_RATE, channels: int = CHANNELS) -> bytes:
    samples = np.asarray(samples)
    if samples.dtype != np.int16:
        samples = np.clip(samples, -1.0, 1.0)
        samples = (samples * 32767).astype(np.int16)
    buf = io.BytesIO()
    with wave.open(buf, "wb") as w:
        w.setnchannels(channels)
        w.setsampwidth(2)
        w.setframerate(rate)
        w.writeframes(samples.tobytes())
    return buf.getvalue()


def wav_info(wav_bytes: bytes) -> dict:
    """Validate a WAV file and return its properties."""
    with wave.open(io.BytesIO(wav_bytes), "rb") as w:
        frames = w.getnframes()
        rate = w.getframerate()
        return {"channels": w.getnchannels(), "sampwidth": w.getsampwidth(),
                "rate": rate, "frames": frames,
                "duration": round(frames / float(rate), 2) if rate else 0.0}


def wav_to_samples(wav_bytes: bytes) -> tuple[np.ndarray, int, int]:
    with wave.open(io.BytesIO(wav_bytes), "rb") as w:
        if w.getsampwidth() != 2:
            raise ValueError("only 16-bit PCM WAV is supported")
        data = np.frombuffer(w.readframes(w.getnframes()), dtype=np.int16)
        return data, w.getframerate(), w.getnchannels()


def load_wav(path: str) -> bytes:
    with open(path, "rb") as f:
        data = f.read()
    wav_info(data)  # raises if not a valid WAV
    return data


def save_wav(path: str, wav_bytes: bytes) -> str:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "wb") as f:
        f.write(wav_bytes)
    return path


def synth_voice(seconds: float = 60.0, rate: int = SAMPLE_RATE, seed: int = 1) -> bytes:
    """Speech-like test signal (formant tones with syllable envelope) for demos/tests."""
    rng = np.random.default_rng(seed)
    t = np.arange(int(seconds * rate)) / rate
    f0 = 120 + 30 * np.sin(2 * np.pi * 0.3 * t)
    phase = 2 * np.pi * np.cumsum(f0) / rate
    sig = sum(a * np.sin(k * phase) for k, a in [(1, .6), (2, .3), (3, .2), (5, .1), (7, .05)])
    syllables = (np.sin(2 * np.pi * 3.2 * t) > -0.2).astype(float)
    sig = sig * syllables * (0.6 + 0.4 * np.sin(2 * np.pi * 0.11 * t))
    sig += rng.normal(0, 0.01, t.size)
    return samples_to_wav(sig / np.max(np.abs(sig)) * 0.8, rate)


class Recorder:
    """Start/stop microphone recorder (needs sounddevice)."""

    def __init__(self, rate: int = SAMPLE_RATE):
        if not HAVE_SD:
            raise RuntimeError("Microphone recording needs the 'sounddevice' package "
                               "(pip install sounddevice). You can still load a WAV file.")
        self.rate = rate
        self._frames: list[np.ndarray] = []
        self._stream = None

    def start(self):
        self._frames = []

        def cb(indata, frames, time_info, status):
            self._frames.append(indata.copy())
            if self.seconds >= MAX_SECONDS:
                raise sd.CallbackStop()

        self._stream = sd.InputStream(samplerate=self.rate, channels=CHANNELS, dtype="int16", callback=cb)
        self._stream.start()

    @property
    def seconds(self) -> float:
        return sum(len(f) for f in self._frames) / float(self.rate)

    def stop(self) -> bytes:
        if self._stream:
            self._stream.stop()
            self._stream.close()
            self._stream = None
        data = np.concatenate(self._frames) if self._frames else np.zeros(0, np.int16)
        return samples_to_wav(data.reshape(-1), self.rate)


def play(wav_bytes: bytes):
    """Play WAV bytes (non-blocking)."""
    if HAVE_SD:
        data, rate, ch = wav_to_samples(wav_bytes)
        if ch > 1:
            data = data.reshape(-1, ch)
        sd.stop()
        sd.play(data, rate)
        return
    if sys.platform.startswith("win"):
        import winsound
        fd, path = tempfile.mkstemp(suffix=".wav")
        with os.fdopen(fd, "wb") as f:
            f.write(wav_bytes)
        winsound.PlaySound(path, winsound.SND_FILENAME | winsound.SND_ASYNC)
        return
    if os.environ.get("AEGIS_DOCKER") == "1":
        raise RuntimeError("Docker has no speakers. The audio is saved as a WAV file in the project "
                           "folder on your computer (received/ or mitm_output/) - play it from there.")
    raise RuntimeError("No audio output available (install sounddevice).")


def stop_playback():
    if HAVE_SD:
        sd.stop()
    elif sys.platform.startswith("win"):
        import winsound
        winsound.PlaySound(None, 0)
