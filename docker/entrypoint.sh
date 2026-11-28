#!/bin/sh
# Start a virtual screen, share it in the browser (noVNC), then run AegisVox-3L.
# "tests" as first argument runs the test suite instead.
set -e

if [ "$1" = "tests" ]; then
    exec python -m pytest -v
fi

SCREEN="${AEGIS_SCREEN:-1280x800x24}"
rm -f /tmp/.X1-lock
Xvfb :1 -screen 0 "$SCREEN" -nolisten tcp >/dev/null 2>&1 &
sleep 1
x11vnc -display :1 -forever -shared -nopw -quiet -rfbport 5900 >/dev/null 2>&1 &
websockify --web /usr/share/novnc 6080 localhost:5900 >/dev/null 2>&1 &

echo "=============================================================="
echo " AegisVox-3L  role: ${AEGIS_ROLE:-choose on screen}"
echo " Open in your browser:  http://localhost:${AEGIS_WEB_PORT:-6080}"
echo " This laptop's IP:      ${AEGIS_HOST_IP:-not set (see README)}"
echo "=============================================================="

# Re-open the app if its window is closed, so the container keeps working.
while true; do
    python AegisVox.py || true
    echo "AegisVox closed - restarting in 2 s"
    sleep 2
done
