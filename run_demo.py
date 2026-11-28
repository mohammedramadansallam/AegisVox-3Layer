"""Practice on ONE computer: installs the requirements (if missing) and opens
three AegisVox-3L windows - Receiver (port 12347), MITM (12348 -> 12347)
and Sender (connects to 12348). Press the VS Code "Run" button on this file.

On the real 3-laptop network you don't need this file: just run AegisVox.py
on each laptop and choose its role."""
import importlib.util
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
os.chdir(HERE)

missing = [m for m in ("cryptography", "numpy", "sounddevice", "matplotlib", "pytest")
           if importlib.util.find_spec(m) is None]
if missing:
    print("Installing:", ", ".join(missing))
    subprocess.check_call([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"])

py, app = sys.executable, "AegisVox.py"
procs = [
    subprocess.Popen([py, app, "--role", "receiver", "--name", "Laptop B", "--profile", "B", "--port", "12347"]),
    subprocess.Popen([py, app, "--role", "mitm", "--name", "Laptop M", "--profile", "M", "--listen-port", "12348",
                      "--target", "127.0.0.1", "--target-port", "12347"]),
    subprocess.Popen([py, app, "--role", "sender", "--name", "Laptop A", "--profile", "A",
                      "--host", "127.0.0.1", "--port", "12348"]),
]
print("3 windows opened. Order: Receiver 'Start listening' -> MITM 'Start intercepting' -> Sender 'Connect securely'")
for proc in procs:
    proc.wait()
