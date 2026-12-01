"""
LAN presence announcements for AegisVox-3L.

Every laptop running the app announces itself on the local network over UDP
broadcast and answers "who is here?" probes. This is the application-layer
stand-in for the ARP spoof a real man-in-the-middle would use: the sender
asks the network for the receiver and connects to whatever answers - it never
types an IP, and a stealth MITM can answer *as* the receiver, so the sender
connects to the attacker while believing it reached Laptop B.

Protocol (UDP port 12348, JSON datagrams):
    probe     -> {"proto": "aegisvox/1", "kind": "probe"}
    announce  -> {"proto": "aegisvox/1", "kind": "announce", "name", "role",
                  "ip" (address to dial), "port", "fp",
                  "shown" (optional IP to display instead of "ip"),
                  "ts", "seq"}

Only ordinary UDP broadcast is used - no special privileges, no packet
injection. In a real attack the redirection happens below Layer 3 (ARP/DNS
spoofing); here it happens at the discovery layer, which produces the same
visible effect for the demo: the sender never learns the attacker's address.
"""
from __future__ import annotations

import ipaddress
import json
import socket
import threading
import time

DISC_PORT = 12348
PROTO = "aegisvox/1"


def _broadcast_addrs(my_ip: str) -> list[str]:
    addrs = ["255.255.255.255"]
    try:
        addrs.append(str(ipaddress.ip_network(f"{my_ip}/24", strict=False).broadcast_address))
    except ValueError:
        pass
    return addrs


class Announcer:
    """Broadcasts this device's presence and tracks the devices around it.

    role      : "sender" | "receiver" | "mitm" (what we claim to be)
    stealth   : if True we never announce ourselves - we only speak when `spoof`
                returns a payload (used by the MITM to impersonate the receiver)
    spoof     : callable() -> announce-fields dict | None, evaluated every tick
    on_peer   : callable(announce_dict) for every *foreign* announce received
    """

    def __init__(self, name: str, role: str, ip: str, port: int = 0,
                 fingerprint: str = "", stealth: bool = False,
                 spoof=None, on_peer=None, interval: float = 1.0):
        self.name = name
        self.role = role
        self.ip = ip
        self.port = port
        self.fingerprint = fingerprint
        self.stealth = stealth
        self.spoof = spoof
        self.on_peer = on_peer
        # a spoofing MITM talks faster than real devices so its (fresher)
        # announcement always wins the sender's "latest per name" merge
        self.interval = 0.35 if stealth else interval
        self.peers: dict[str, dict] = {}
        self._seq = 0
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._bcast = _broadcast_addrs(ip)
        self._tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self._tx.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        except OSError:
            pass
        self._threads: list[threading.Thread] = []

    # ------------------------------------------------------------- payload
    def _payload(self) -> dict | None:
        if self.spoof:
            sp = self.spoof()
            if sp:
                return dict(sp)
        if self.stealth:
            return None
        return {"name": self.name, "role": self.role, "ip": self.ip,
                "port": self.port, "fp": self.fingerprint}

    def _send_base(self, base: dict):
        self._seq += 1
        msg = {"proto": PROTO, "kind": "announce",
               "ts": int(time.time() * 1000), "seq": self._seq, **base}
        data = json.dumps(msg).encode()
        for addr in self._bcast:
            try:
                self._tx.sendto(data, (addr, DISC_PORT))
            except OSError:
                pass

    def _announce_once(self):
        base = self._payload()
        if base is not None:
            self._send_base(base)

    # ------------------------------------------------------------- loops
    def _announce_loop(self):
        while not self._stop.is_set():
            self._announce_once()
            self._stop.wait(self.interval)

    def _listen_loop(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("0.0.0.0", DISC_PORT))
        except OSError:
            sock.close()
            return
        sock.settimeout(0.4)
        while not self._stop.is_set():
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                msg = json.loads(data.decode())
            except (ValueError, UnicodeDecodeError):
                continue
            if msg.get("proto") != PROTO:
                continue
            kind = msg.get("kind")
            if kind == "probe":
                base = self._payload()
                if base is not None:
                    for _ in range(3):                    # burst replies so we win races
                        self._send_base(base)
                        time.sleep(0.05)
            elif kind == "announce":
                if addr[0] == self.ip:                     # our own broadcast coming back
                    continue
                rec = dict(msg)
                rec["src"] = addr[0]
                with self._lock:
                    old = self.peers.get(rec.get("name") or "")
                    if old is None or rec.get("ts", 0) >= old.get("ts", 0):
                        self.peers[rec.get("name") or ""] = rec
                if self.on_peer:
                    try:
                        self.on_peer(rec)
                    except Exception:
                        pass
        sock.close()

    # ------------------------------------------------------------- api
    def start(self):
        for target in (self._announce_loop, self._listen_loop):
            t = threading.Thread(target=target, daemon=True)
            t.start()
            self._threads.append(t)

    def stop(self):
        self._stop.set()
        try:
            self._tx.close()
        except OSError:
            pass

    def discover(self, window: float = 1.6) -> list[dict]:
        """Ask the network who is here and return the freshest announcement per name."""
        probe = json.dumps({"proto": PROTO, "kind": "probe",
                            "ts": int(time.time() * 1000)}).encode()
        for _ in range(2):
            for addr in self._bcast:
                try:
                    self._tx.sendto(probe, (addr, DISC_PORT))
                except OSError:
                    pass
            time.sleep(0.1)
        deadline = time.time() + window
        while time.time() < deadline:
            time.sleep(0.05)
        now = int(time.time() * 1000)
        with self._lock:
            out = [dict(p) for p in self.peers.values() if now - p.get("ts", 0) < 8000]
        out.sort(key=lambda p: (p.get("role") != "receiver", p.get("name") or ""))
        return out
