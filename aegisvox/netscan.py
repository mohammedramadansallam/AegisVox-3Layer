"""
Local-network discovery for the MITM laptop.

On the shared Wi-Fi (a phone hotspot in the demo), the attacker first wants to
see which devices are on the network and, among them, which one is the
AegisVox receiver. The receiver is the only endpoint that *listens* on the
AegisVox port, so a short TCP connect-scan finds it; the sender only makes an
outbound connection and keeps no port open, so it is told apart by elimination.

Everything here is ordinary, unprivileged networking (the ARP cache the OS
already keeps, and TCP connect attempts). It only looks at the local subnet the
machine is already joined to - the user's own hotspot in this project.
"""
from __future__ import annotations

import concurrent.futures
import ipaddress
import re
import socket
import subprocess
import sys
from dataclasses import dataclass, field

from . import protocol as p


def local_ip() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def local_subnet(prefix: int = 24) -> ipaddress.IPv4Network:
    """The /24 the machine sits on, e.g. 192.168.137.0/24 for a Windows hotspot."""
    return ipaddress.ip_network(f"{local_ip()}/{prefix}", strict=False)


def arp_table() -> dict[str, str]:
    """IP -> MAC from the OS ARP cache (no special privileges needed)."""
    try:
        out = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=8).stdout
    except (OSError, subprocess.SubprocessError):
        return {}
    table = {}
    ip_re = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})")
    mac_re = re.compile(r"([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}")
    for line in out.splitlines():
        ip = ip_re.search(line)
        mac = mac_re.search(line)
        if ip and mac:
            table[ip.group(1)] = mac.group(0).replace("-", ":").lower()
    return table


def port_open(host: str, port: int, timeout: float = 0.4) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


@dataclass
class Host:
    ip: str
    mac: str = ""
    listens_aegis: bool = False
    is_self: bool = False

    @property
    def active(self) -> bool:
        """Discovered hosts are live on the network (answered a probe or in the ARP cache)."""
        return True

    @property
    def role_guess(self) -> str:
        if self.is_self:
            return "this laptop (the MITM)"
        if self.listens_aegis:
            return "Receiver  ← DESTINATION (listening on the AegisVox port)"
        return "active device  ← possible SENDER (connects out, no open port)"


@dataclass
class ScanResult:
    subnet: str
    my_ip: str
    port: int
    hosts: list[Host] = field(default_factory=list)

    @property
    def receivers(self) -> list[Host]:
        return [h for h in self.hosts if h.listens_aegis and not h.is_self]


def scan(port: int = p.DEFAULT_PORT, prefix: int = 24, max_hosts: int = 254,
         on_progress=None) -> ScanResult:
    """Discover live hosts on the local subnet and flag which one listens on `port`."""
    me = local_ip()
    net = local_subnet(prefix)
    arp = arp_table()
    candidates = [str(ip) for ip in net.hosts()][:max_hosts]
    # Seed with ARP entries + the AP/gateway so even quiet hosts show up.
    known = set(arp) | {me}
    result = ScanResult(str(net), me, port)

    def probe(ip: str) -> Host | None:
        listens = port_open(ip, port)
        if ip == me:
            return Host(ip, arp.get(ip, ""), listens, True)
        if listens or ip in known:
            return Host(ip, arp.get(ip, ""), listens, False)
        return None

    done = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:
        for h in ex.map(probe, candidates):
            done += 1
            if on_progress and done % 16 == 0:
                on_progress(done, len(candidates))
            if h:
                result.hosts.append(h)
    result.hosts.sort(key=lambda h: (not h.listens_aegis, h.is_self, list(map(int, h.ip.split(".")))))
    return result


@dataclass
class WifiNetwork:
    ssid: str
    auth: str = ""
    signal: int = 0            # percent
    bssid: str = ""

    @property
    def crackable(self) -> bool:
        """WPA/WPA2-PSK uses a pre-shared key a dictionary attack can target; open/enterprise don't."""
        a = self.auth.lower()
        return "wpa2-personal" in a or "wpa-personal" in a or "wpa2-psk" in a


def _sample_networks() -> list[WifiNetwork]:
    return [WifiNetwork("MyHotspot", "WPA2-Personal", 92),
            WifiNetwork("Phone_AP", "WPA2-Personal", 74),
            WifiNetwork("CoffeeShop_Free", "Open", 55),
            WifiNetwork("Office_5G", "WPA3-Personal", 48)]


def wifi_networks() -> tuple[list[WifiNetwork], str]:
    """Visible Wi-Fi networks (read-only reconnaissance, like the OS Wi-Fi menu).

    Returns (networks, note). `note` is empty when the list is a REAL scan; otherwise
    it explains why a sample is shown (no Wi-Fi adapter, Wi-Fi off, or not on Windows).
    Uses `netsh wlan show networks` on Windows.
    """
    if sys.platform.startswith("win"):
        out = ""
        try:
            out = subprocess.run(["netsh", "wlan", "show", "networks", "mode=bssid"],
                                 capture_output=True, text=True, timeout=12).stdout
        except (OSError, subprocess.SubprocessError):
            out = ""
        nets = _parse_netsh(out)
        if nets:
            return nets, ""                      # real scan
        if "no wireless interface" in out.lower():
            return _sample_networks(), "No Wi-Fi adapter found - showing a SAMPLE list."
        return _sample_networks(), ("No networks visible - turn Wi-Fi ON (and enable Windows "
                                    "Location so SSIDs are listed), then scan again. Showing a SAMPLE.")
    return _sample_networks(), "Sample networks (a real Wi-Fi scan runs on Windows)."


def _parse_netsh(out: str) -> list[WifiNetwork]:
    nets: list[WifiNetwork] = []
    cur: WifiNetwork | None = None
    for line in out.splitlines():
        line = line.strip()
        m = re.match(r"SSID\s+\d+\s*:\s*(.*)", line)
        if m:
            cur = WifiNetwork(m.group(1).strip() or "(hidden)")
            nets.append(cur)
            continue
        if cur is None:
            continue
        if line.lower().startswith("authentication"):
            cur.auth = line.split(":", 1)[1].strip()
        elif line.lower().startswith("signal"):
            try:
                cur.signal = int(line.split(":", 1)[1].strip().rstrip("%"))
            except ValueError:
                pass
        elif line.lower().startswith("bssid") and not cur.bssid:
            cur.bssid = line.split(":", 1)[1].strip()
    return nets


def _cli():
    if len(sys.argv) > 1 and sys.argv[1] == "wifi":
        nets, note = wifi_networks()
        print("Visible Wi-Fi networks:" + (f"  [{note}]" if note else "") + "\n")
        print(f"{'SSID':<28}{'Security':<18}{'Signal':<8}")
        print("-" * 54)
        for n in sorted(nets, key=lambda n: -n.signal):
            print(f"{n.ssid:<28}{n.auth or '-':<18}{str(n.signal) + '%':<8}")
        print("\nPick YOUR OWN hotspot, then audit it with:  python -m aegisvox.wifi_audit \"<SSID>\" \"<password>\"")
        return
    port = int(sys.argv[1]) if len(sys.argv) > 1 else p.DEFAULT_PORT
    print(f"Scanning local network for AegisVox devices (port {port}) ...")
    r = scan(port, on_progress=lambda d, t: print(f"  {d}/{t}", end="\r"))
    print(f"\nSubnet {r.subnet}   this laptop {r.my_ip}\n")
    print(f"{'IP address':<16}{'MAC':<20}{'Role'}")
    print("-" * 56)
    for h in r.hosts:
        print(f"{h.ip:<16}{h.mac or '-':<20}{h.role_guess}")
    rec = r.receivers
    print()
    if rec:
        print("Receiver found at:", ", ".join(h.ip for h in rec))
        print("-> set this as the MITM 'Destination IP'. The sender is whichever other")
        print("   device then connects to the MITM.")
    else:
        print("No listening receiver found yet. Start the Receiver (Listen) first,")
        print("then scan again.")


if __name__ == "__main__":
    _cli()
