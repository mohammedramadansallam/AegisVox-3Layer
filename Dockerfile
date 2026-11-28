# AegisVox-3L in Docker
# The Tkinter app runs on a virtual display (Xvfb) and is shown in your
# browser through noVNC:  http://localhost:6080
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DISPLAY=:1 \
    AEGIS_DOCKER=1 \
    AEGIS_NO_AUDIO=1 \
    MPLBACKEND=Agg

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      tk libtk8.6 xvfb x11vnc novnc python3-websockify \
      fonts-dejavu-core fonts-noto-core procps \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements-docker.txt .
RUN pip install --no-cache-dir -r requirements-docker.txt

COPY aegisvox ./aegisvox
COPY tests ./tests
COPY tools ./tools
COPY AegisVox.py pytest.ini docker/entrypoint.sh docker/index.html ./
RUN sed -i 's/\r$//' entrypoint.sh && chmod +x entrypoint.sh \
 && cp index.html /usr/share/novnc/index.html \
 && mkdir -p keys received mitm_output voices recordings

# 12347 = AegisVox protocol, 6080 = noVNC (browser view)
EXPOSE 12347 6080
ENTRYPOINT ["./entrypoint.sh"]
