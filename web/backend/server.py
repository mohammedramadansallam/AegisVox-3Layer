"""
AegisVox-3L web backend (FastAPI + WebSocket).

The Next.js frontend is only the control panel; all the real work - RSA/AES/HMAC,
the TCP peer and MITM relay, the Wi-Fi/network scans and the WPA2 brute force -
runs here in Python, reusing the exact same `aegisvox` package as the desktop app.

One WebSocket connection = one role (sender / receiver / mitm). The browser sends
{"action": ...} messages; the server streams {"event": ..., "payload": ...} back,
including every log line, security alert and captured frame, live.
"""
from __future__ import annotations

import asyncio
import base64
import os
import sys
import threading
from dataclasses import asdict

import secrets

from fastapi import FastAPI, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

from aegisvox import analysis, audio, discovery, netscan  # noqa: E402
from aegisvox import crypto_layers as cl  # noqa: E402
from aegisvox import protocol as p  # noqa: E402
from aegisvox import wifi_audit, wpa_online  # noqa: E402
from aegisvox.mitm import A2B, B2A, MitmProxy  # noqa: E402
from aegisvox.peer import SecurePeer  # noqa: E402

APP_DIR = ROOT
app = FastAPI(title="AegisVox-3L API")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


# audio is served over HTTP (not stuffed into WebSocket frames): store bytes, hand out an id
AUDIO_STORE: dict[str, bytes] = {}

# live state of the last Wi-Fi attack, so a browser that lost its WebSocket
# while the laptop's Wi-Fi was roaming can catch up via "wifi_status"
WIFI_ATTACK = {"running": False, "done": False}
WIFI_EVENTS: list[dict] = []


def store_audio(wav: bytes) -> str:
    aid = secrets.token_urlsafe(9)
    AUDIO_STORE[aid] = wav
    if len(AUDIO_STORE) > 200:                      # keep memory bounded
        AUDIO_STORE.pop(next(iter(AUDIO_STORE)))
    return aid


def jsonable(kind: str, payload):
    """Turn an on_event payload into something JSON-serialisable for the browser."""
    if kind == "connected":
        s = payload
        return {"peer_name": s.peer_name, "peer_fingerprint": s.peer_fingerprint, "role": s.role}
    if kind == "voice":
        m = payload
        return {"msg_id": m.msg_id, "meta": m.meta, "audio_id": store_audio(m.wav_bytes), "size": len(m.wav_bytes)}
    if kind == "stolen_voice":
        direction, m = payload
        return {"direction": direction, "msg_id": m.msg_id, "audio_id": store_audio(m.wav_bytes),
                "size": len(m.wav_bytes)}
    if kind == "frame":
        f = payload
        seq = cl.parse_record(f.body).seq if f.ftype == p.RECORD and len(f.body) > 64 else None
        return {"t": f.t, "direction": f.direction, "type": f.type_name, "size": len(f.body),
                "seq": seq, "entropy": round(analysis.shannon_entropy(f.body), 3) if f.body else 0.0,
                "action": f.action}
    if kind == "log":
        text, level = payload
        return {"text": text, "level": level}
    if kind == "progress":
        return {"sent": payload[0], "total": payload[1]}
    return payload


class Controller:
    """One role instance (peer or mitm) bound to one WebSocket."""

    def __init__(self, ws: WebSocket, loop: asyncio.AbstractEventLoop):
        self.ws = ws
        self.loop = loop
        self.queue: asyncio.Queue = asyncio.Queue()
        self.identity: cl.Identity | None = None
        self.peer: SecurePeer | None = None
        self.proxy: MitmProxy | None = None
        self.role = None
        self.profile = "web"
        self.ann: discovery.Announcer | None = None
        self.victim: dict | None = None

    # on_event callback (runs in worker threads) -> push to the asyncio loop
    def emit(self, kind, payload):
        try:
            data = jsonable(kind, payload)
        except Exception as exc:  # never let a bad payload kill the thread
            data = {"text": f"serialise error for {kind}: {exc}", "level": "alert"}
            kind = "log"
        self.loop.call_soon_threadsafe(self.queue.put_nowait, {"event": kind, "payload": data})

    def send_now(self, event, payload=None):
        self.queue.put_nowait({"event": event, "payload": payload})

    def send_bg(self, event, payload=None):
        """send_now from a non-event-loop thread (e.g. the discovery listener)."""
        self.loop.call_soon_threadsafe(self.queue.put_nowait,
                                       {"event": event, "payload": payload})

    # ------------------------------------------------------------------ actions
    async def handle(self, msg: dict):
        action = msg.get("action")
        fn = getattr(self, "do_" + action, None) if action else None
        if fn is None:
            self.send_now("log", {"text": f"unknown action {action}", "level": "alert"})
            return
        await fn(msg)

    def _identity(self, profile):
        self.profile = profile or "web"
        path = os.path.join(APP_DIR, "keys", f"{self.profile}_identity.pem")
        self.identity = cl.Identity.load_or_create(path)
        return self.identity

    async def do_set_role(self, msg):
        self.role = msg.get("role")
        ident = self._identity(msg.get("profile", self.role))
        if self.ann:
            self.ann.stop()
            self.ann = None
        self.victim = None
        name = msg.get("name", "")
        self.ann = discovery.Announcer(
            name=name, role=self.role or "", ip=netscan.local_ip(),
            port=int(msg.get("port", p.DEFAULT_PORT)),
            fingerprint=ident.fingerprint(),
            stealth=(self.role == "mitm"),
            spoof=self._spoof_payload, on_peer=self._on_peer)
        self.ann.start()
        self.send_now("ready", {"role": self.role, "fingerprint": ident.fingerprint(),
                                "ip": netscan.local_ip(), "name": name})

    # ---- LAN discovery (application-layer MITM positioning) ----
    def _spoof_payload(self):
        """What the MITM announces: it answers AS the receiver, but 'ip' is its
        own address (where the sender must dial) while 'shown' is the victim's
        real IP (what the sender is allowed to see)."""
        v = self.victim
        if self.role != "mitm" or not v:
            return None
        return {"name": v["name"], "role": "receiver", "ip": netscan.local_ip(),
                "port": v.get("port") or p.DEFAULT_PORT, "fp": v.get("fp", ""),
                "shown": v["ip"]}

    def _on_peer(self, ann: dict):
        """A foreign device announced itself. The MITM learns the receiver's
        name/IP here - silently, exactly like passive reconnaissance."""
        if self.role != "mitm" or ann.get("role") != "receiver":
            return
        ip = ann.get("ip", "")
        if not ip or (self.ann and ip == self.ann.ip):
            return
        new = {"name": ann.get("name", ""), "ip": ip,
               "port": ann.get("port") or p.DEFAULT_PORT, "fp": ann.get("fp", "")}
        if self.victim != new:
            self.victim = new
            self.send_bg("peer_seen", dict(new))
        if self.proxy and not self.proxy._socks:      # not relaying yet: retarget
            self.proxy.target_host = new["ip"]
            self.proxy.target_port = new["port"]

    # ---- peer ----
    async def do_listen(self, msg):
        name = msg.get("name") or "Receiver"
        self.peer = SecurePeer(self.identity, name, self.emit, msg.get("pin", ""))
        port = int(msg.get("port", p.DEFAULT_PORT))
        if self.ann:
            self.ann.port = port
            self.ann.name = name
        threading.Thread(target=self._safe, args=(self.peer.listen, port), daemon=True).start()

    async def do_connect(self, msg):
        name = msg.get("name") or "Sender"
        self.peer = SecurePeer(self.identity, name, self.emit, msg.get("pin", ""))
        host = msg.get("host", "")
        port = int(msg.get("port", p.DEFAULT_PORT))
        threading.Thread(target=self._safe_connect, args=(host, port), daemon=True).start()

    def _safe_connect(self, host, port):
        try:
            self.peer.connect(host, port)
        except Exception as exc:
            self.emit("failed", str(exc))

    def _safe(self, fn, *a):
        try:
            fn(*a)
        except Exception as exc:
            self.emit("failed", str(exc))

    async def do_send_test_voice(self, msg):
        secs = int(msg.get("seconds", 60))
        wav = audio.synth_voice(secs)
        self._send_voice(wav, {"name": f"Test voice {secs}s"})

    async def do_send_voice(self, msg):
        aid = msg.get("audio_id", "")
        wav = AUDIO_STORE.get(aid)
        if not wav:
            self.send_now("log", {"text": "uploaded audio not found", "level": "alert"})
            return
        self._send_voice(wav, {"name": msg.get("name", "voice message")})

    def _send_voice(self, wav, meta):
        if not (self.peer and self.peer.connected):
            self.send_now("log", {"text": "not connected", "level": "alert"})
            return
        threading.Thread(target=self._safe, args=(self.peer.send_voice, wav, meta), daemon=True).start()

    async def do_disconnect(self, msg):
        if self.peer:
            self.peer.close()

    # ---- mitm ----
    async def do_discover(self, msg):
        def run():
            peers = self.ann.discover(1.6) if self.ann else []
            self.send_now("discover_result", {"devices": peers})
        threading.Thread(target=run, daemon=True).start()

    async def do_mitm_start(self, msg):
        host = msg.get("target", "") or (self.victim or {}).get("ip", "")
        lport = int(msg.get("listen_port", p.DEFAULT_PORT))
        tport = int(msg.get("target_port", p.DEFAULT_PORT))
        keysub = msg.get("mode") == "keysub"
        self.proxy = MitmProxy(lport, host, tport, self.emit, key_substitution=keysub,
                               identity=self._identity("mitm"), spoof_name=msg.get("spoof", "Laptop A"))
        threading.Thread(target=self._safe, args=(self.proxy.serve_once,), daemon=True).start()

    async def do_mitm_stop(self, msg):
        if self.proxy:
            self.proxy.close()

    async def do_scan_devices(self, msg):
        port = int(msg.get("port", p.DEFAULT_PORT))

        def run():
            res = netscan.scan(port)
            hosts = [{"ip": h.ip, "mac": h.mac, "listening": h.listens_aegis,
                      "is_self": h.is_self, "role": h.role_guess} for h in res.hosts]
            recv = res.receivers[0].ip if res.receivers else None
            self.send_now("scan_devices", {"subnet": res.subnet, "my_ip": res.my_ip,
                                           "hosts": hosts, "receiver": recv})
        threading.Thread(target=run, daemon=True).start()

    async def do_scan_wifi(self, msg):
        def run():
            nets, note = netscan.wifi_networks()
            data = [{"ssid": n.ssid, "auth": n.auth, "signal": n.signal, "crackable": n.crackable}
                    for n in sorted(nets, key=lambda n: -n.signal)]
            self.send_now("scan_wifi", {"networks": data, "note": note})
        threading.Thread(target=run, daemon=True).start()

    async def do_wifi_bruteforce(self, msg):
        """The attacker picks a network from the scan; the system tries every
        wordlist password as a REAL association to that SSID - no password
        input anywhere. Falls back to the simulated crack off-Windows."""
        ssid = msg.get("ssid", "")
        auth = msg.get("auth", "WPA2-Personal")
        path = msg.get("wordlist") or os.path.join(APP_DIR, "passwords.txt")

        def run():
            global WIFI_ATTACK, WIFI_EVENTS
            if WIFI_ATTACK["running"]:
                self.send_now("wifi_result", {"error": "an attack is already running"})
                return
            if not os.path.exists(path):
                self.send_now("wifi_result", {"error": "wordlist file not found"})
                return
            words = wifi_audit.load_words(path) or wifi_audit.wordlist()

            def ev(kind, payload):
                WIFI_EVENTS.append({"event": kind, "payload": payload})
                del WIFI_EVENTS[:-500]
                self.send_now(kind, payload)

            WIFI_EVENTS.clear()
            WIFI_ATTACK.update(running=True, done=False)
            try:
                try:
                    res = wpa_online.online_attack(
                        ssid, words, auth=auth,
                        on_progress=lambda t, n, w: ev("wifi_try", {"tried": t, "total": n, "word": w}),
                        on_phase=lambda t: ev("wifi_phase", {"text": t}))
                except Exception as exc:
                    ev("wifi_phase", {"text": f"live attack unavailable ({exc}) — simulated crack instead"})
                    res = wifi_audit.attack_network(
                        ssid, path,
                        on_progress=lambda t, n, w: ev("wifi_try", {"tried": t, "total": n, "word": w}),
                        on_phase=lambda t: ev("wifi_phase", {"text": t}),
                        delay=0.12)
                ev("wifi_result", {"ssid": ssid, "found": res.found, "tried": res.tried,
                                   "seconds": round(res.seconds, 2), "size": res.wordlist_size})
            except Exception as exc:
                ev("wifi_result", {"error": str(exc)})
            finally:
                WIFI_ATTACK.update(running=False, done=True)
        threading.Thread(target=run, daemon=True).start()

    async def do_wifi_status(self, msg):
        self.send_now("wifi_status", {"running": WIFI_ATTACK["running"],
                                      "done": WIFI_ATTACK["done"],
                                      "events": list(WIFI_EVENTS[-300:])})

    async def do_arm_attack(self, msg):
        if self.proxy:
            self.proxy.queue_attack(msg.get("direction", A2B), msg.get("kind", "tamper"))

    async def do_replay(self, msg):
        if self.proxy:
            self.proxy.replay_last(msg.get("direction", A2B))

    async def do_inject(self, msg):
        if self.proxy:
            self.proxy.inject_forged(msg.get("direction", A2B))

    def _records(self):
        seen, out = set(), []
        for f in (self.proxy.captured if self.proxy else []):
            if f.ftype == p.RECORD and f.action not in ("REPLAYED", "INJECTED") and f.body not in seen:
                seen.add(f.body)
                out.append(f.body)
        return out

    async def do_analyse(self, msg):
        recs = [r for r in self._records() if len(r) > 64]
        if not recs:
            self.send_now("passive_result", {"kind": "analyse", "error": "no ciphertext captured yet"})
            return
        blob = b"".join(cl.parse_record(r).ciphertext for r in recs)
        ref = audio.synth_voice(20)
        self.send_now("passive_result", {"kind": "analyse",
                                         "plain": analysis.analyse(ref), "cipher": analysis.analyse(blob)})

    async def do_brute(self, msg):
        def run():
            ch = cl.SecureChannel(cl.DirectionKeys(os.urandom(32), os.urandom(32)),
                                  cl.DirectionKeys(os.urandom(32), os.urandom(32)))
            res = analysis.brute_force_demo(ch.seal(os.urandom(1024)), ch.send_keys.mac_key, 18)
            self.send_now("passive_result", {"kind": "brute", "keys_per_second": res["keys_per_second"],
                                             "years": res["years_for_aes256"], "found": res["found"]})
        threading.Thread(target=run, daemon=True).start()

    async def do_listen_cipher(self, msg):
        recs = [r for r in self._records() if len(r) > 64]
        if not recs:
            self.send_now("passive_result", {"kind": "listen", "error": "no ciphertext captured yet"})
            return
        blob = b"".join(cl.parse_record(r).ciphertext for r in recs)
        wav = analysis.ciphertext_as_audio(blob)
        self.send_now("passive_result", {"kind": "listen", "audio_id": store_audio(wav)})

    def close(self):
        if self.peer:
            self.peer.close()
        if self.proxy:
            self.proxy.close()
        if self.ann:
            self.ann.stop()
            self.ann = None


@app.get("/api/health")
def health():
    return {"ok": True, "ip": netscan.local_ip()}


@app.get("/api/audio/{aid}")
def get_audio(aid: str):
    wav = AUDIO_STORE.get(aid)
    if wav is None:
        return Response(status_code=404)
    return Response(content=wav, media_type="audio/wav")


@app.post("/api/upload")
async def upload_audio(request: Request):
    """Browser uploads a recorded/selected audio file; returns an id to send_voice with."""
    data = await request.body()
    if not data or len(data) > 32 * 1024 * 1024:
        return Response(status_code=400)
    return {"audio_id": store_audio(data)}


@app.get("/api/test_voice")
def test_voice(seconds: int = 60):
    """Generate a speech-like test WAV and return its id (for the 'Test voice' button)."""
    secs = max(1, min(int(seconds), 90))
    return {"audio_id": store_audio(audio.synth_voice(secs)), "seconds": secs}


@app.websocket("/ws")
async def ws_endpoint(ws: WebSocket):
    await ws.accept()
    loop = asyncio.get_running_loop()
    ctrl = Controller(ws, loop)

    async def sender():
        while True:
            item = await ctrl.queue.get()
            await ws.send_json(item)

    send_task = asyncio.create_task(sender())
    try:
        while True:
            msg = await ws.receive_json()
            await ctrl.handle(msg)
    except WebSocketDisconnect:
        pass
    except Exception as exc:
        try:
            await ws.send_json({"event": "log", "payload": {"text": f"server error: {exc}", "level": "alert"}})
        except Exception:
            pass
    finally:
        send_task.cancel()
        ctrl.close()


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
