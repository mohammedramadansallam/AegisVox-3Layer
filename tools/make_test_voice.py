"""Create a 60-second speech-like test WAV (for demos without a microphone)."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from aegisvox import audio

out = sys.argv[1] if len(sys.argv) > 1 else "test_voice_60s.wav"
audio.save_wav(out, audio.synth_voice(60))
print("written", out)
