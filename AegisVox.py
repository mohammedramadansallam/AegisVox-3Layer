"""
AegisVox-3L - secure voice messaging with 3 cryptographic layers
(RSA-2048  ->  AES-256-CBC  ->  HMAC-SHA256)

Run this SAME file on every laptop and choose its role on the first screen:
    Sender (Laptop A)  |  Receiver (Laptop B)  |  Man-in-the-Middle (Laptop M)

Optional arguments (used by run_demo.py to test all roles on one PC):
    --role sender|receiver|mitm  --name NAME  --profile P
    --host IP --port N           (sender: where to connect / receiver: listen port)
    --target IP --target-port N  (mitm: receiver address)   --listen-port N (mitm)
"""
from __future__ import annotations

import argparse
import os
import queue
import socket
import subprocess
import sys
import threading
import time
import tkinter as tk
from datetime import datetime
from tkinter import filedialog, messagebox, ttk

from aegisvox import analysis, audio
from aegisvox import crypto_layers as cl
from aegisvox import protocol as p
from aegisvox import ui_kit as ui
from aegisvox.mitm import A2B, B2A, MitmProxy
from aegisvox.peer import SecurePeer

APP_NAME = "AegisVox-3L"
APP_DIR = os.path.dirname(os.path.abspath(__file__))
IN_DOCKER = os.environ.get("AEGIS_DOCKER") == "1"

ROLES = {
    "sender": ("A", "Sender", "Laptop A", "Records a voice message, encrypts it and sends it. Can also receive replies."),
    "receiver": ("B", "Receiver", "Laptop B", "Waits for the sender, verifies and decrypts messages. Can also reply."),
    "mitm": ("M", "Man-in-the-Middle", "Laptop M", "Sits between A and B to eavesdrop and attack the traffic (cryptanalysis)."),
}
PEER_STEPS = ["Role", "Connect", "Secure channel", "Talk"]
MITM_STEPS = ["Role", "Setup", "Intercept"]


def local_ip() -> str:
    if os.environ.get("AEGIS_HOST_IP"):          # set by Docker: the laptop's real IP
        return os.environ["AEGIS_HOST_IP"]
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def open_path(path: str):
    if not os.path.splitext(path)[1]:      # a folder: make sure it exists
        os.makedirs(path, exist_ok=True)
    if IN_DOCKER:
        messagebox.showinfo(APP_NAME, "Saved inside the project folder on your computer:\n"
                            + os.path.relpath(path, APP_DIR))
        return
    try:
        if sys.platform.startswith("win"):
            os.startfile(path)  # type: ignore[attr-defined]
        elif sys.platform == "darwin":
            subprocess.Popen(["open", path])
        else:
            subprocess.Popen(["xdg-open", path])
    except OSError:
        messagebox.showinfo(APP_NAME, f"Saved to:\n{path}")


class AegisApp:
    def __init__(self, root: tk.Tk, args):
        self.root = root
        self.args = args
        self.events: queue.Queue = queue.Queue()
        self.role = args.role or "sender"
        self.profile = args.profile or "device"
        self.identity = cl.Identity.load_or_create(os.path.join(APP_DIR, "keys", f"{self.profile}_identity.pem"))
        self.my_ip = local_ip()
        # peer state
        self.peer: SecurePeer | None = None
        self.recorder = None
        self.rec_start = 0.0
        self.outgoing: bytes | None = None
        self.outgoing_label = ""
        self.inbox: dict[str, bytes] = {}
        # mitm state
        self.proxy: MitmProxy | None = None
        self.stolen: dict[str, bytes] = {}
        self.mitm_stats = {"frames": 0, "records": 0, "bytes": 0, "ent_sum": 0.0, "attacks": 0}

        root.title(f"{APP_NAME}  ·  Secure Voice Messaging")
        root.configure(bg=ui.BG)
        root.geometry("1280x800+0+0" if IN_DOCKER else "1280x800")
        root.minsize(1120, 720)
        ui.setup_ttk(root)

        self.name_var = tk.StringVar(value=args.name or ROLES[self.role][2])
        self.host_var = tk.StringVar(value=args.host or "")
        self.port_var = tk.StringVar(value=str(args.port))
        self.pin_var = tk.StringVar()
        self.target_var = tk.StringVar(value=args.target or "")
        self.tport_var = tk.StringVar(value=str(args.target_port))
        self.lport_var = tk.StringVar(value=str(args.listen_port))
        self.attack_mode = tk.StringVar(value="relay")
        self.direction = tk.StringVar(value=A2B)

        self._build_shell()
        self.show_role_page()
        root.after(100, self._poll)
        root.protocol("WM_DELETE_WINDOW", self._on_close)

    # =================================================================== shell
    def _build_shell(self):
        hdr = tk.Frame(self.root, bg=ui.PANEL, height=72)
        hdr.pack(fill="x")
        hdr.pack_propagate(False)
        logo = tk.Canvas(hdr, width=46, height=48, bg=ui.PANEL, highlightthickness=0)
        logo.pack(side="left", padx=(18, 8), pady=12)
        ui.draw_logo(logo, 3, 3)
        tfr = tk.Frame(hdr, bg=ui.PANEL)
        tfr.pack(side="left", pady=12)
        title = tk.Frame(tfr, bg=ui.PANEL)
        title.pack(anchor="w")
        ui.label(title, "Aegis", 17, ui.TEXT, "bold").pack(side="left")
        ui.label(title, "Vox", 17, ui.ACCENT, "bold").pack(side="left")
        ui.label(title, "-3L", 17, ui.GOLD, "bold").pack(side="left")
        ui.label(tfr, "Three-layer encrypted voice  ·  RSA-2048  →  AES-256  →  HMAC-SHA256", 9, ui.MUTED).pack(anchor="w")
        self.status_pill = tk.Label(hdr, text="●  Not connected", bg=ui.CARD, fg=ui.MUTED,
                                    font=ui.f(9, "bold"), padx=14, pady=6)
        self.status_pill.pack(side="right", padx=18)
        self.role_badge = tk.Label(hdr, text="", bg=ui.PANEL, fg=ui.GOLD, font=ui.f(9, "bold"), padx=10)
        self.role_badge.pack(side="right")

        self.stepbar = tk.Frame(self.root, bg=ui.PANEL)
        self.stepbar.pack(fill="x")
        tk.Frame(self.root, bg=ui.BORDER, height=1).pack(fill="x")

        body = tk.Frame(self.root, bg=ui.BG)
        body.pack(fill="both", expand=True)
        self.sidebar = tk.Frame(body, bg=ui.PANEL, width=360)
        self.sidebar.pack(side="right", fill="y")
        self.sidebar.pack_propagate(False)
        tk.Frame(body, bg=ui.BORDER, width=1).pack(side="right", fill="y")

        main = tk.Frame(body, bg=ui.BG)
        main.pack(side="left", fill="both", expand=True)
        self.page = tk.Frame(main, bg=ui.BG)
        self.page.pack(fill="both", expand=True, padx=28, pady=(22, 0))
        nav = tk.Frame(main, bg=ui.BG)
        nav.pack(fill="x", padx=28, pady=16)
        self.back_btn = ui.Button(nav, "←  Back", self._back, kind="ghost")
        self.back_btn.pack(side="left")
        self.next_btn = ui.Button(nav, "Continue  →", self._next, kind="primary", size=11, padx=26, pady=10)
        self.next_btn.pack(side="right")
        self.nav_hint = ui.label(nav, "", 9, ui.MUTED)
        self.nav_hint.pack(side="right", padx=14)
        self._next_action = None
        self._back_action = None

    def _set_steps(self, steps, idx):
        for w in self.stepbar.winfo_children():
            w.destroy()
        st = ui.Stepper(self.stepbar, steps)
        st.pack(side="left", padx=24, pady=10)
        st.set(idx)

    def _clear_page(self):
        for w in self.page.winfo_children():
            w.destroy()

    def _nav(self, next_text=None, next_action=None, back_action=None, kind="primary", hint=""):
        self._next_action, self._back_action = next_action, back_action
        if next_text:
            self.next_btn.pack(side="right")
            kinds = ui.Button.KINDS[kind]
            self.next_btn.bg, self.next_btn.fg, self.next_btn.hover = kinds
            self.next_btn.set_text(next_text)
            self.next_btn.set_enabled(True)
        else:
            self.next_btn.pack_forget()
        if back_action:
            self.back_btn.pack(side="left")
        else:
            self.back_btn.pack_forget()
        self.nav_hint.configure(text=hint)

    def _next(self):
        if self._next_action:
            self._next_action()

    def _back(self):
        if self._back_action:
            self._back_action()

    def _pill(self, text, color):
        self.status_pill.configure(text="●  " + text, fg=color)

    def _log(self, text, level="info"):
        if hasattr(self, "logbox") and self.logbox.winfo_exists():
            self.logbox.add(f"{datetime.now():%H:%M:%S}  {text}", level)

    # =================================================================== sidebar
    def _build_sidebar(self):
        for w in self.sidebar.winfo_children():
            w.destroy()
        self.auto = ui.AutoPanel(self.sidebar)
        self.auto.pack(fill="x")
        fp = self.identity.fingerprint()
        if self.role == "mitm":
            self.auto.add("identity", "Attacker RSA key ready", f"fingerprint {fp}", "ok")
            self.auto.add("listen", "Relay listener", "waiting for setup")
            self.auto.add("victimA", "Victim A (sender) captured", "not yet")
            self.auto.add("victimB", "Victim B (receiver) reached", "not yet")
            self.auto.add("capture", "Packet capture", "records every frame in both directions")
            self.auto.add("autosave", "Auto-save evidence", os.path.join("mitm_output"), "ok")
            self.auto.section("LIVE CAPTURE")
            self.counter_fr = tk.Frame(self.auto.rows_fr, bg=ui.PANEL)
            self.counter_fr.pack(fill="x", pady=(4, 0))
            self.counters = {}
            for k, t in [("frames", "Frames"), ("records", "Encrypted records"),
                         ("bytes", "Bytes captured"), ("entropy", "Avg. entropy (bits/byte)"),
                         ("attacks", "Attacks launched")]:
                self._counter_row(k, t)
        else:
            self.auto.add("identity", "RSA-2048 identity key", f"fingerprint {fp}", "ok")
            self.auto.add("network", "TCP connection", "starts when you press Connect / Listen")
            self.auto.add("keyx", "Session key exchange (RSA-OAEP)", "fresh 256-bit secret per session")
            self.auto.add("auth", "Peer signature check (RSA-PSS)", "proves who sent the key")
            self.auto.add("keys", "AES-256 + HMAC keys (HKDF-SHA256)", "separate keys for each direction")
            self.auto.add("aes", "AES-256-CBC on every chunk", "random IV for every 32 KB chunk")
            self.auto.add("hmac", "HMAC-SHA256 on every chunk", "drops modified / forged data")
            self.auto.add("replay", "Replay protection", "sequence numbers + SHA-256 of full message")
            self.auto.add("save", "Auto-save received audio", os.path.join("received", self.profile))
            self.auto.section("THREATS BLOCKED")
            self.counter_fr = tk.Frame(self.auto.rows_fr, bg=ui.PANEL)
            self.counter_fr.pack(fill="x", pady=(4, 0))
            self.counters = {}
            for k, t in [("records_ok", "Authentic records"), ("integrity", "Tampered / forged"),
                         ("replay", "Replayed"), ("incomplete", "Rejected messages")]:
                self._counter_row(k, t)
        logbar = tk.Frame(self.sidebar, bg=ui.PANEL)
        logbar.pack(fill="x", padx=16, pady=(14, 4))
        ui.label(logbar, "TECHNICAL LOG", 8, ui.MUTED, "bold").pack(side="left")
        self.log_toggle = ui.Button(logbar, "Show", self._toggle_log, kind="ghost", size=8, padx=6, pady=2)
        self.log_toggle.pack(side="right")
        self.logbox = ui.LogBox(self.sidebar, height=10)
        self._log_visible = False
        self._log(f"{APP_NAME} started as {ROLES[self.role][1]}. Key file: keys/{self.profile}_identity.pem")
        self._log(f"My IP address: {self.my_ip}")

    def _counter_row(self, key, title):
        row = tk.Frame(self.counter_fr, bg=ui.PANEL)
        row.pack(fill="x", pady=1)
        ui.label(row, title, 9, ui.MUTED).pack(side="left", padx=(28, 0))
        v = ui.label(row, "0", 9, ui.TEXT, "bold")
        v.pack(side="right", padx=8)
        self.counters[key] = v

    def _toggle_log(self):
        self._log_visible = not self._log_visible
        if self._log_visible:
            self.logbox.pack(fill="both", expand=True, padx=12, pady=(0, 12))
            self.log_toggle.set_text("Hide")
        else:
            self.logbox.pack_forget()
            self.log_toggle.set_text("Show")

    def _update_counters(self):
        if self.role == "mitm":
            s = self.mitm_stats
            vals = {"frames": s["frames"], "records": s["records"], "bytes": f"{s['bytes']:,}",
                    "entropy": f"{s['ent_sum'] / s['records']:.3f}" if s["records"] else "-",
                    "attacks": s["attacks"]}
            for k, v in vals.items():
                self.counters[k].configure(text=str(v), fg=ui.DANGER if (k == "attacks" and s["attacks"]) else ui.TEXT)
        elif self.peer:
            for k, lbl in self.counters.items():
                v = self.peer.stats.get(k, 0)
                lbl.configure(text=str(v), fg=(ui.OK if k == "records_ok" else ui.DANGER) if v else ui.TEXT)

    # =================================================================== page 1: role
    def show_role_page(self):
        self._clear_page()
        self._set_steps(PEER_STEPS if self.role != "mitm" else MITM_STEPS, 0)
        self.role_badge.configure(text="")
        for w in self.sidebar.winfo_children():
            w.destroy()
        intro = tk.Frame(self.sidebar, bg=ui.PANEL)
        intro.pack(fill="both", padx=18, pady=18)
        ui.label(intro, "⚙  HOW IT WORKS", 10, ui.GOLD, "bold").pack(anchor="w")
        for t in ["Run AegisVox-3L on each of the 3 laptops.",
                  "Choose a different role on each one.",
                  "Receiver starts first, then the MITM, then the Sender.",
                  "Everything cryptographic - keys, encryption, integrity checks - "
                  "happens automatically and is shown in this panel."]:
            ui.label(intro, "•  " + t, 9, ui.MUTED, wraplength=320).pack(anchor="w", pady=3)

        ui.label(self.page, "Choose this laptop's role", 20, ui.TEXT, "bold").pack(anchor="w")
        ui.label(self.page, "Use one role per laptop. You can change it later by going back.", 10, ui.MUTED).pack(anchor="w", pady=(4, 18))
        cards = tk.Frame(self.page, bg=ui.BG)
        cards.pack(fill="x")
        self.role_cards = {}
        for i, (key, (letter, title, laptop, desc)) in enumerate(ROLES.items()):
            c = tk.Frame(cards, bg=ui.CARD, highlightthickness=2, highlightbackground=ui.BORDER, cursor="hand2")
            c.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 12, 0))
            cards.columnconfigure(i, weight=1, uniform="r")
            inner = tk.Frame(c, bg=ui.CARD)
            inner.pack(fill="both", expand=True, padx=18, pady=18)
            col = ui.DANGER if key == "mitm" else ui.ACCENT
            cv = tk.Canvas(inner, width=56, height=56, bg=ui.CARD, highlightthickness=0)
            cv.pack(anchor="w")
            cv.create_oval(3, 3, 53, 53, outline=col, width=2)
            cv.create_text(28, 28, text=letter, fill=col, font=ui.f(20, "bold"))
            ui.label(inner, title, 14, ui.TEXT, "bold").pack(anchor="w", pady=(12, 0))
            ui.label(inner, laptop, 9, col, "bold").pack(anchor="w")
            ui.label(inner, desc, 9, ui.MUTED, wraplength=230).pack(anchor="w", pady=(8, 0))
            for w in (c, inner, cv, *inner.winfo_children()):
                w.bind("<Button-1>", lambda e, k=key: self._pick_role(k))
            self.role_cards[key] = c
        nf = ui.Card(self.page, "Device name", "Shown to the other laptop during the secure handshake.")
        nf.pack(fill="x", pady=(18, 0))
        ui.entry(nf.body, self.name_var, 32).pack(anchor="w", ipady=4)
        self._pick_role(self.role, rename=False)
        self._nav("Continue  →", self._role_continue, None)

    def _pick_role(self, key, rename=True):
        old = self.role
        self.role = key
        for k, c in self.role_cards.items():
            c.configure(highlightbackground=(ui.DANGER if k == "mitm" else ui.ACCENT) if k == key else ui.BORDER)
        if rename and self.name_var.get() in (ROLES[old][2], ""):
            self.name_var.set(ROLES[key][2])
        self._set_steps(PEER_STEPS if key != "mitm" else MITM_STEPS, 0)

    def _role_continue(self):
        letter, title, laptop, _ = ROLES[self.role]
        self.role_badge.configure(text=f"{title.upper()}  ·  {self.name_var.get()}",
                                  fg=ui.DANGER if self.role == "mitm" else ui.GOLD)
        self._build_sidebar()
        if self.role == "mitm":
            self.show_mitm_setup()
        else:
            self.show_connect_page()

    # =================================================================== page 2: connect
    def show_connect_page(self):
        self._clear_page()
        self._set_steps(PEER_STEPS, 1)
        if self.role == "receiver":
            ui.label(self.page, "Get ready to receive", 20, ui.TEXT, "bold").pack(anchor="w")
            ui.label(self.page, "Give your IP address to the sender - or to the MITM laptop if you are demonstrating an attack.",
                     10, ui.MUTED).pack(anchor="w", pady=(4, 18))
            c = ui.Card(self.page, "Your address on the network")
            c.pack(fill="x")
            row = tk.Frame(c.body, bg=ui.CARD)
            row.pack(fill="x", pady=(6, 0))
            ui.label(row, self.my_ip, 30, ui.ACCENT, "bold").pack(side="left")
            ui.Button(row, "Copy", lambda: self._copy(self.my_ip), kind="secondary", size=9).pack(side="left", padx=16)
            pr = tk.Frame(c.body, bg=ui.CARD)
            pr.pack(anchor="w", pady=(12, 0))
            ui.label(pr, "Port", 9, ui.MUTED).pack(side="left")
            ui.entry(pr, self.port_var, 7).pack(side="left", padx=8, ipady=2)
            ui.label(pr, "(keep 12347 on all laptops)", 9, ui.MUTED).pack(side="left")
            next_text, hint = "Start listening  →", "Press this before the sender connects"
        else:
            ui.label(self.page, "Connect to the receiver", 20, ui.TEXT, "bold").pack(anchor="w")
            ui.label(self.page, "Type the receiver's IP. To demonstrate an attack, type the MITM laptop's IP instead.",
                     10, ui.MUTED).pack(anchor="w", pady=(4, 18))
            c = ui.Card(self.page, "Receiver address")
            c.pack(fill="x")
            row = tk.Frame(c.body, bg=ui.CARD)
            row.pack(anchor="w", pady=(8, 0))
            ui.label(row, "IP address", 9, ui.MUTED).grid(row=0, column=0, sticky="w")
            ui.label(row, "Port", 9, ui.MUTED).grid(row=0, column=1, sticky="w", padx=(12, 0))
            e = ui.entry(row, self.host_var, 22, mono=True)
            e.grid(row=1, column=0, ipady=6)
            ui.entry(row, self.port_var, 7, mono=True).grid(row=1, column=1, padx=(12, 0), ipady=6)
            e.focus_set()
            ui.label(c.body, f"This laptop: {self.my_ip}", 9, ui.MUTED).pack(anchor="w", pady=(10, 0))
            next_text, hint = "Connect securely  →", ""
        v = ui.Card(self.page, "Verify the other laptop  (optional, recommended)",
                    "Paste the fingerprint shown on the other laptop's screen. If an attacker swaps the keys, "
                    "the connection is refused instead of being silently intercepted.")
        v.pack(fill="x", pady=(14, 0))
        ui.entry(v.body, self.pin_var, 40, mono=True).pack(anchor="w", ipady=4)
        mine = tk.Frame(v.body, bg=ui.CARD)
        mine.pack(anchor="w", pady=(10, 0))
        ui.label(mine, "This laptop's fingerprint:  ", 9, ui.MUTED).pack(side="left")
        ui.label(mine, self.identity.fingerprint(), 10, ui.GOLD, "bold").pack(side="left")
        ui.Button(mine, "Copy", lambda: self._copy(self.identity.fingerprint()), kind="ghost", size=8,
                  padx=8, pady=2).pack(side="left", padx=8)
        self._nav(next_text, self._start_connection, self.show_role_page, hint=hint)

    def _copy(self, text):
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self._pill("Copied to clipboard", ui.ACCENT)
        self.root.after(1500, self._refresh_pill)

    def _refresh_pill(self):
        if self.role == "mitm":
            return
        if self.peer and self.peer.connected:
            self._pill(f"Secure · {self.peer.session.peer_name}", ui.OK)
        else:
            self._pill("Not connected", ui.MUTED)

    def _start_connection(self):
        try:
            port = int(self.port_var.get())
        except ValueError:
            messagebox.showerror(APP_NAME, "Port must be a number (default 12347).")
            return
        host = self.host_var.get().strip()
        if self.role == "sender" and not host:
            messagebox.showerror(APP_NAME, "Type the receiver (or MITM) IP address first.")
            return
        for k in ("network", "keyx", "auth", "keys", "aes", "hmac", "replay", "save"):
            self.auto.set(k, "pending")
        self.peer = SecurePeer(self.identity, self.name_var.get().strip() or ROLES[self.role][2],
                               self._emit, self.pin_var.get())
        self.show_secure_page(waiting=True)
        if self.role == "receiver":
            self.auto.set("network", "working", f"listening on port {port}")
            self._pill(f"Listening on {self.my_ip}:{port}", ui.WARN)
            target = lambda: self.peer.listen(port)
        else:
            self.auto.set("network", "working", f"connecting to {host}:{port}")
            self._pill(f"Connecting to {host}…", ui.WARN)
            target = lambda: self.peer.connect(host, port)

        def run():
            try:
                target()
            except Exception as exc:
                self.events.put(("failed", str(exc)))
        threading.Thread(target=run, daemon=True).start()

    # =================================================================== page 3: secure channel
    def show_secure_page(self, waiting=False):
        self._clear_page()
        self._set_steps(PEER_STEPS, 2)
        self.sec_title = ui.label(self.page, "Waiting for the sender…" if self.role == "receiver"
                                  else "Connecting…", 20, ui.TEXT, "bold")
        self.sec_title.pack(anchor="w")
        self.sec_sub = ui.autowrap(ui.label(self.page, "The secure handshake runs automatically as soon as "
                                            "the two laptops meet.", 10, ui.MUTED))
        self.sec_sub.pack(fill="x", pady=(4, 18))
        c = ui.Card(self.page, "Secure handshake")
        c.pack(fill="x")
        self.hs_rows = {}
        for key, title, desc in [
            ("tcp", "Laptops connected", "TCP connection on the local network"),
            ("hello", "Public keys exchanged", "each side sends its RSA-2048 public key + random nonce"),
            ("keyx", "Session secret delivered", "256-bit secret encrypted with RSA-OAEP and signed with RSA-PSS"),
            ("fin", "Keys confirmed", "both sides derived identical AES-256 + HMAC keys (HKDF)")]:
            r = tk.Frame(c.body, bg=ui.CARD)
            r.pack(fill="x", pady=5)
            ic = tk.Label(r, text="○", bg=ui.CARD, fg=ui.MUTED, font=ui.f(14, "bold"), width=2)
            ic.pack(side="left")
            tf = tk.Frame(r, bg=ui.CARD)
            tf.pack(side="left")
            ui.label(tf, title, 11, ui.TEXT, "bold").pack(anchor="w")
            ui.label(tf, desc, 9, ui.MUTED).pack(anchor="w")
            self.hs_rows[key] = ic
        self.peer_card = ui.Card(self.page, "Other laptop")
        self.peer_card.pack(fill="x", pady=(14, 0))
        self.peer_info = ui.label(self.peer_card.body, "—", 11, ui.MUTED)
        self.peer_info.pack(anchor="w")
        self.peer_fp = ui.label(self.peer_card.body, "", 15, ui.GOLD, "bold")
        self.peer_fp.pack(anchor="w", pady=(6, 0))
        self.peer_verify = ui.autowrap(ui.label(self.peer_card.body, "", 9, ui.MUTED))
        self.peer_verify.pack(fill="x", pady=(6, 0))
        self._nav("Start talking  →", self.show_talk_page, self._cancel_connection)
        self.next_btn.set_enabled(False)

    def _hs(self, key, ok=True):
        if hasattr(self, "hs_rows") and key in self.hs_rows and self.hs_rows[key].winfo_exists():
            self.hs_rows[key].configure(text="✓" if ok else "✕", fg=ui.OK if ok else ui.DANGER)

    def _cancel_connection(self):
        if self.peer:
            self.peer.close()
        self._pill("Not connected", ui.MUTED)
        self.show_connect_page()

    # =================================================================== page 4: talk
    def show_talk_page(self):
        self._clear_page()
        self._set_steps(PEER_STEPS, 3)
        s = self.peer.session if self.peer else None
        top = tk.Frame(self.page, bg=ui.BG)
        top.pack(fill="x")
        ui.label(top, "Voice messages", 20, ui.TEXT, "bold").pack(side="left")
        if s:
            ui.label(top, f"   with  {s.peer_name}", 13, ui.ACCENT, "bold").pack(side="left", pady=(6, 0))
        ui.label(self.page, "Messages are encrypted automatically. Both laptops can send and receive.",
                 10, ui.MUTED).pack(anchor="w", pady=(4, 16))
        grid = tk.Frame(self.page, bg=ui.BG)
        grid.pack(fill="both", expand=True)
        grid.columnconfigure(0, weight=5, uniform="g")
        grid.columnconfigure(1, weight=6, uniform="g")
        grid.rowconfigure(0, weight=1)

        # ---- send card
        sc = ui.Card(grid, "1 · Prepare a message", "Record from the microphone (about one minute) or choose a WAV file.")
        sc.grid(row=0, column=0, sticky="nsew", padx=(0, 12))
        rec_row = tk.Frame(sc.body, bg=ui.CARD)
        rec_row.pack(fill="x", pady=(4, 8))
        self.rec_canvas = tk.Canvas(rec_row, width=92, height=92, bg=ui.CARD, highlightthickness=0, cursor="hand2")
        self.rec_canvas.pack(side="left")
        self.rec_canvas.bind("<Button-1>", lambda e: self._toggle_record())
        self._draw_rec(False)
        rr = tk.Frame(rec_row, bg=ui.CARD)
        rr.pack(side="left", padx=16)
        self.rec_time = ui.label(rr, "00:00", 26, ui.TEXT, "bold")
        self.rec_time.pack(anchor="w")
        no_mic = "Docker: put WAV files in the 'voices' folder" if IN_DOCKER else "No microphone - use a WAV file"
        self.rec_hint = ui.label(rr, "Tap to record" if audio.HAVE_SD else no_mic,
                                 9, ui.MUTED)
        self.rec_hint.pack(anchor="w")
        alt = tk.Frame(sc.body, bg=ui.CARD)
        alt.pack(fill="x")
        ui.Button(alt, "Choose WAV file…", self._load_wav, kind="secondary", size=9).pack(side="left")
        ui.Button(alt, "60 s test voice", self._test_voice, kind="secondary", size=9).pack(side="left", padx=8)
        self.msg_info = ui.autowrap(ui.label(sc.body, "No message selected yet", 9, ui.MUTED))
        self.msg_info.pack(fill="x", pady=(14, 6))
        act = tk.Frame(sc.body, bg=ui.CARD)
        act.pack(fill="x", pady=(4, 0))
        ui.Button(act, "▶  Listen", self._preview, kind="secondary", size=9).pack(side="left")
        self.send_btn = ui.Button(act, "Encrypt & Send  ➜", self._send, kind="gold", size=11, padx=22, pady=9)
        self.send_btn.pack(side="right")
        self.send_btn.set_enabled(bool(self.outgoing))
        self.progress = ttk.Progressbar(sc.body, mode="determinate", style="Aegis.Horizontal.TProgressbar")
        self.progress.pack(fill="x", pady=(14, 0))
        self.send_state = ui.autowrap(ui.label(sc.body, "", 9, ui.MUTED))
        self.send_state.pack(fill="x", pady=(4, 0))

        # ---- inbox card
        ic = ui.Card(grid, "2 · Received messages", "Only messages that pass every security check appear here.")
        ic.grid(row=0, column=1, sticky="nsew")
        cols = ("time", "from", "length", "check")
        self.tree = ttk.Treeview(ic.body, columns=cols, show="headings", height=8)
        for col, w, t in zip(cols, (80, 120, 70, 170), ("Time", "From", "Length", "Security")):
            self.tree.heading(col, text=t)
            self.tree.column(col, width=w, anchor="w")
        self.tree.pack(fill="both", expand=True)
        self.tree.bind("<Double-1>", lambda e: self._play_selected())
        for iid, (vals, wav) in getattr(self, "_inbox_rows", {}).items():
            new = self.tree.insert("", 0, values=vals)
            self.inbox[new] = wav
        ib = tk.Frame(ic.body, bg=ui.CARD)
        ib.pack(fill="x", pady=(10, 0))
        ui.Button(ib, "▶  Play", self._play_selected, kind="primary", size=9).pack(side="left")
        ui.Button(ib, "■  Stop", audio.stop_playback, kind="secondary", size=9).pack(side="left", padx=8)
        ui.Button(ib, "Open folder", lambda: open_path(os.path.join(APP_DIR, "received", self.profile)),
                  kind="ghost", size=9).pack(side="right")
        self._nav("Disconnect", self._disconnect, None, kind="danger")

    def _draw_rec(self, recording: bool):
        c = self.rec_canvas
        c.delete("all")
        col = ui.DANGER if recording else ui.ACCENT
        c.create_oval(4, 4, 88, 88, outline=col, width=3)
        if recording:
            c.create_rectangle(32, 32, 60, 60, fill=ui.DANGER, outline="")
        else:
            c.create_oval(24, 24, 68, 68, fill=col if audio.HAVE_SD else ui.BORDER, outline="")

    # =================================================================== peer actions
    def _set_outgoing(self, wav: bytes, label: str):
        info = audio.wav_info(wav)
        self.outgoing, self.outgoing_label = wav, label
        self.msg_info.configure(text=f"✓  {label}  ·  {info['duration']:.1f} s  ·  {len(wav) / 1048576:.2f} MB",
                                fg=ui.TEXT)
        self.send_btn.set_enabled(bool(self.peer and self.peer.connected))

    def _toggle_record(self):
        if not audio.HAVE_SD:
            messagebox.showinfo(APP_NAME, "Microphone recording needs the 'sounddevice' package. "
                                          "You can use 'Choose WAV file' instead.")
            return
        if self.recorder is None:
            try:
                self.recorder = audio.Recorder()
                self.recorder.start()
            except Exception as exc:
                self.recorder = None
                messagebox.showerror(APP_NAME, f"Cannot open the microphone:\n{exc}")
                return
            self.rec_start = time.time()
            self._draw_rec(True)
            self.rec_hint.configure(text="Recording… tap to stop", fg=ui.DANGER)
        else:
            wav = self.recorder.stop()
            self.recorder = None
            self._draw_rec(False)
            self.rec_hint.configure(text="Tap to record again", fg=ui.MUTED)
            path = audio.save_wav(os.path.join(APP_DIR, "recordings",
                                               f"{self.profile}_{datetime.now():%Y%m%d_%H%M%S}.wav"), wav)
            self._log(f"Recording saved: {path}")
            self._set_outgoing(wav, f"Recording {datetime.now():%H:%M}")

    def _load_wav(self):
        voices = os.path.join(APP_DIR, "voices")
        path = filedialog.askopenfilename(title="Choose a voice message",
                                          initialdir=voices if os.path.isdir(voices) else APP_DIR,
                                          filetypes=[("WAV audio", "*.wav"), ("All files", "*.*")])
        if path:
            try:
                self._set_outgoing(audio.load_wav(path), os.path.basename(path))
            except Exception as exc:
                messagebox.showerror(APP_NAME, f"This file can't be used (16-bit WAV needed):\n{exc}")

    def _test_voice(self):
        self._set_outgoing(audio.synth_voice(60, seed=int(time.time()) % 1000), "Test voice")

    def _preview(self):
        if self.outgoing:
            self._play(self.outgoing)

    def _play(self, wav):
        try:
            audio.play(wav)
        except Exception as exc:
            messagebox.showerror(APP_NAME, str(exc))

    def _send(self):
        if not (self.peer and self.peer.connected and self.outgoing):
            return
        self.send_btn.set_enabled(False)
        self.send_state.configure(text="Encrypting and sending…", fg=ui.WARN)
        info = audio.wav_info(self.outgoing)
        wav, meta = self.outgoing, {"name": self.outgoing_label, "duration": info["duration"]}

        def run():
            try:
                self.peer.send_voice(wav, meta)
                self.events.put(("sent", True))
            except Exception as exc:
                self.events.put(("log", (f"Send failed: {exc}", "alert")))
                self.events.put(("sent", False))
        threading.Thread(target=run, daemon=True).start()

    def _add_inbox(self, msg: p.VoiceMessage):
        sender = msg.meta.get("sender", "?")
        try:
            dur = f"{audio.wav_info(msg.wav_bytes)['duration']:.0f} s"
        except Exception:
            dur = "?"
        audio.save_wav(os.path.join(APP_DIR, "received", self.profile,
                                    f"{datetime.now():%Y%m%d_%H%M%S}_from_{sender}.wav"), msg.wav_bytes)
        vals = (f"{datetime.now():%H:%M:%S}", sender, dur, "✓ verified · decrypted")
        self._inbox_rows = getattr(self, "_inbox_rows", {})
        self._inbox_rows[len(self._inbox_rows)] = (vals, msg.wav_bytes)
        if hasattr(self, "tree") and self.tree.winfo_exists():
            iid = self.tree.insert("", 0, values=vals)
            self.inbox[iid] = msg.wav_bytes
            self.tree.selection_set(iid)
        self.auto.set("save", "ok", f"last: from {sender} at {datetime.now():%H:%M:%S}")

    def _play_selected(self):
        sel = self.tree.selection()
        if sel and sel[0] in self.inbox:
            self._play(self.inbox[sel[0]])

    def _disconnect(self):
        if self.peer:
            self.peer.close()
        self._pill("Not connected", ui.MUTED)
        self.show_connect_page()

    # =================================================================== MITM pages
    def show_mitm_setup(self):
        self._clear_page()
        self._set_steps(MITM_STEPS, 1)
        ui.label(self.page, "Position yourself in the middle", 20, ui.TEXT, "bold").pack(anchor="w")
        ui.label(self.page, "The sender connects to YOU; you forward everything to the receiver.",
                 10, ui.MUTED).pack(anchor="w", pady=(4, 16))
        top = tk.Frame(self.page, bg=ui.BG)
        top.pack(fill="x")
        top.columnconfigure(0, weight=1, uniform="t")
        top.columnconfigure(1, weight=1, uniform="t")
        a = ui.Card(top, "① Give this IP to the sender")
        a.grid(row=0, column=0, sticky="nsew", padx=(0, 12))
        r = tk.Frame(a.body, bg=ui.CARD)
        r.pack(anchor="w", pady=(6, 0))
        ui.label(r, self.my_ip, 24, ui.DANGER, "bold").pack(side="left")
        ui.Button(r, "Copy", lambda: self._copy(self.my_ip), kind="secondary", size=9).pack(side="left", padx=12)
        pr = tk.Frame(a.body, bg=ui.CARD)
        pr.pack(anchor="w", pady=(10, 0))
        ui.label(pr, "Listen port", 9, ui.MUTED).pack(side="left")
        ui.entry(pr, self.lport_var, 7, mono=True).pack(side="left", padx=8, ipady=2)
        b = ui.Card(top, "② Receiver address")
        b.grid(row=0, column=1, sticky="nsew")
        rr = tk.Frame(b.body, bg=ui.CARD)
        rr.pack(anchor="w", pady=(6, 0))
        ui.entry(rr, self.target_var, 20, mono=True).pack(side="left", ipady=6)
        ui.label(rr, ":", 12, ui.MUTED).pack(side="left", padx=4)
        ui.entry(rr, self.tport_var, 7, mono=True).pack(side="left", ipady=6)
        ui.label(b.body, "IP shown on the receiver's screen", 9, ui.MUTED).pack(anchor="w", pady=(8, 0))

        ui.label(self.page, "③ Attack mode", 12, ui.TEXT, "bold").pack(anchor="w", pady=(18, 8))
        modes = tk.Frame(self.page, bg=ui.BG)
        modes.pack(fill="x")
        self.mode_cards = {}
        for i, (key, title, desc) in enumerate([
            ("relay", "Eavesdrop & attack traffic",
             "Passive: capture + cryptanalysis (statistics, brute force, listening).\n"
             "Active: tamper, drop, replay or inject encrypted records."),
            ("keysub", "Key substitution (impersonation)",
             "Replace both public keys with the attacker's key to decrypt everything.\n"
             "Works only if the victims do NOT verify fingerprints.")]):
            c = tk.Frame(modes, bg=ui.CARD, highlightthickness=2, highlightbackground=ui.BORDER, cursor="hand2")
            c.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 12, 0))
            modes.columnconfigure(i, weight=1, uniform="m")
            inner = tk.Frame(c, bg=ui.CARD)
            inner.pack(fill="both", expand=True, padx=16, pady=14)
            ui.label(inner, title, 12, ui.TEXT, "bold").pack(anchor="w")
            ui.label(inner, desc, 9, ui.MUTED, wraplength=380).pack(anchor="w", pady=(6, 0))
            for w in (c, inner, *inner.winfo_children()):
                w.bind("<Button-1>", lambda e, k=key: self._pick_mode(k))
            self.mode_cards[key] = c
        self._pick_mode(self.attack_mode.get())
        self._nav("Start intercepting  →", self._start_mitm, self.show_role_page)

    def _pick_mode(self, key):
        self.attack_mode.set(key)
        for k, c in self.mode_cards.items():
            c.configure(highlightbackground=ui.DANGER if k == key else ui.BORDER)

    def _start_mitm(self):
        try:
            lport, tport = int(self.lport_var.get()), int(self.tport_var.get())
        except ValueError:
            messagebox.showerror(APP_NAME, "Ports must be numbers.")
            return
        host = self.target_var.get().strip()
        if not host:
            messagebox.showerror(APP_NAME, "Type the receiver's IP address.")
            return
        self.mitm_stats = {"frames": 0, "records": 0, "bytes": 0, "ent_sum": 0.0, "attacks": 0}
        self.proxy = MitmProxy(lport, host, tport, self._emit,
                               key_substitution=self.attack_mode.get() == "keysub",
                               identity=self.identity, spoof_name="Laptop A")
        self.auto.set("listen", "working", f"listening on {self.my_ip}:{lport}")
        self.auto.set("victimA", "pending", "waiting for the sender to connect")
        self.auto.set("victimB", "pending", f"will forward to {host}:{tport}")
        self._pill(f"Waiting for victim on :{lport}", ui.WARN)
        self.show_mitm_console()

        def run():
            try:
                self.proxy.serve_once()
            except Exception as exc:
                self.events.put(("log", (f"MITM error: {exc}", "alert")))
                self.events.put(("closed", str(exc)))
        threading.Thread(target=run, daemon=True).start()

    def show_mitm_console(self):
        self._clear_page()
        self._set_steps(MITM_STEPS, 2)
        top = tk.Frame(self.page, bg=ui.BG)
        top.pack(fill="x")
        ui.label(top, "Interception console", 20, ui.TEXT, "bold").pack(side="left")
        mode = "Key substitution" if self.attack_mode.get() == "keysub" else "Eavesdrop & attack"
        ui.label(top, f"   {mode}", 12, ui.DANGER, "bold").pack(side="left", pady=(6, 0))
        self.mitm_state = ui.autowrap(ui.label(self.page, "Waiting for the sender to connect to this laptop…",
                                               10, ui.WARN))
        self.mitm_state.pack(fill="x", pady=(4, 12))
        nb = ttk.Notebook(self.page)
        nb.pack(fill="both", expand=True)
        self.mitm_nb = nb

        # --- traffic tab
        t1 = tk.Frame(nb, bg=ui.CARD)
        nb.add(t1, text="Live traffic")
        cols = ("n", "time", "dir", "type", "size", "seq", "entropy", "action")
        fr = tk.Frame(t1, bg=ui.CARD)
        fr.pack(fill="both", expand=True, padx=12, pady=12)
        self.traffic = ttk.Treeview(fr, columns=cols, show="headings")
        for col, w in zip(cols, (45, 75, 55, 85, 70, 55, 70, 170)):
            self.traffic.heading(col, text=col.upper())
            self.traffic.column(col, width=w, anchor="w")
        self.traffic.tag_configure("attack", foreground=ui.DANGER)
        self.traffic.tag_configure("hs", foreground=ui.GOLD)
        sb = ttk.Scrollbar(fr, orient="vertical", command=self.traffic.yview)
        self.traffic.configure(yscrollcommand=sb.set)
        self.traffic.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

        # --- passive tab
        t2 = tk.Frame(nb, bg=ui.BG)
        nb.add(t2, text="Passive attacks")
        pa = tk.Frame(t2, bg=ui.BG)
        pa.pack(fill="x", pady=12)
        for i, (title, desc, fn) in enumerate([
            ("Statistical attack", "Entropy, χ² test, repeated blocks + histogram chart", self._analyse),
            ("Listen to the capture", "Play the intercepted ciphertext as audio", self._listen_cipher),
            ("Brute-force attack", "Measure key-search speed, extrapolate to 256-bit", self._brute),
            ("Export evidence", "Save capture as CSV + raw bytes", self._export)]):
            c = ui.Card(pa, title, desc, pad=12)
            c.grid(row=i // 2, column=i % 2, sticky="nsew", padx=(0, 10), pady=(0, 10))
            pa.columnconfigure(i % 2, weight=1, uniform="p")
            ui.Button(c.body, "Run", fn, kind="primary", size=9).pack(anchor="e")
        self.passive_out = tk.Text(t2, height=9, bg="#070d19", fg=ui.TEXT, font=(ui.MONO, 9), relief="flat",
                                   wrap="word", padx=10, pady=8, highlightthickness=0)
        self.passive_out.pack(fill="both", expand=True)
        self.passive_out.tag_configure("ok", foreground=ui.OK)
        self.passive_out.tag_configure("h", foreground=ui.ACCENT)
        self._pout("Results of passive attacks appear here.\n", "h")

        # --- active tab
        t3 = tk.Frame(nb, bg=ui.BG)
        nb.add(t3, text="Active attacks")
        dr = tk.Frame(t3, bg=ui.BG)
        dr.pack(fill="x", pady=(12, 8))
        ui.label(dr, "Target direction:", 10, ui.MUTED).pack(side="left")
        self.dir_btns = {}
        for d, t in [(A2B, "Sender → Receiver"), (B2A, "Receiver → Sender")]:
            b = ui.Button(dr, t, lambda d=d: self._pick_dir(d), kind="secondary", size=9, padx=12, pady=5)
            b.pack(side="left", padx=(8, 0))
            self.dir_btns[d] = b
        self._pick_dir(self.direction.get())
        aa = tk.Frame(t3, bg=ui.BG)
        aa.pack(fill="x")
        for i, (title, desc, fn) in enumerate([
            ("Tamper", "Flip bits inside the next encrypted record", lambda: self._arm("tamper")),
            ("Drop", "Silently delete the next record", lambda: self._arm("drop")),
            ("Replay", "Re-send an old captured record", self._replay),
            ("Inject", "Send a forged record with a fake MAC", self._inject)]):
            c = ui.Card(aa, title, desc, pad=12)
            c.grid(row=i // 2, column=i % 2, sticky="nsew", padx=(0, 10), pady=(0, 10))
            aa.columnconfigure(i % 2, weight=1, uniform="a")
            ui.Button(c.body, "Launch", fn, kind="danger", size=9).pack(anchor="e")
        ui.label(t3, "Expected result: the victim detects every attack (HMAC / sequence / missing chunk) "
                     "and rejects the message.", 9, ui.MUTED, wraplength=700).pack(anchor="w", pady=(4, 0))

        # --- stolen tab
        t4 = tk.Frame(nb, bg=ui.CARD)
        nb.add(t4, text="Stolen audio")
        sf = tk.Frame(t4, bg=ui.CARD)
        sf.pack(fill="both", expand=True, padx=14, pady=14)
        ui.label(sf, "Only filled in key-substitution mode when the victims skip fingerprint verification.",
                 9, ui.MUTED).pack(anchor="w")
        self.stolen_list = tk.Listbox(sf, bg=ui.PANEL, fg=ui.TEXT, selectbackground=ui.DANGER_DK, relief="flat",
                                      font=ui.f(10), highlightthickness=0, height=8)
        self.stolen_list.pack(fill="both", expand=True, pady=10)
        sb2 = tk.Frame(sf, bg=ui.CARD)
        sb2.pack(fill="x")
        ui.Button(sb2, "▶  Play", self._play_stolen, kind="danger", size=9).pack(side="left")
        ui.Button(sb2, "■  Stop", audio.stop_playback, kind="secondary", size=9).pack(side="left", padx=8)
        self._nav("Stop", self._stop_mitm, None, kind="danger")

    def _pout(self, text, tag=None):
        self.passive_out.insert("end", text, tag)
        self.passive_out.see("end")

    def _pick_dir(self, d):
        self.direction.set(d)
        for k, b in self.dir_btns.items():
            b.bg = ui.DANGER if k == d else ui.CARD_HI
            b.fg = "#2a0707" if k == d else ui.TEXT
            b.configure(bg=b.bg, fg=b.fg)

    def _connected_proxy(self):
        if not self.proxy or not self.proxy._socks:
            messagebox.showinfo(APP_NAME, "No victims connected yet.")
            return False
        if self.proxy.key_substitution:
            messagebox.showinfo(APP_NAME, "Record attacks are used in 'Eavesdrop & attack' mode.")
            return False
        return True

    def _count_attack(self):
        self.mitm_stats["attacks"] += 1
        self._update_counters()

    def _arm(self, action):
        if self._connected_proxy():
            self.proxy.queue_attack(self.direction.get(), action)
            self._count_attack()
            self.mitm_state.configure(text=f"'{action}' armed - it hits the next record "
                                           f"{'Sender → Receiver' if self.direction.get() == A2B else 'Receiver → Sender'}",
                                      fg=ui.DANGER)

    def _replay(self):
        if self._connected_proxy() and self.proxy.replay_last(self.direction.get()):
            self._count_attack()

    def _inject(self):
        if self._connected_proxy():
            self.proxy.inject_forged(self.direction.get())
            self._count_attack()

    def _records(self):
        if not self.proxy:
            return []
        seen, out = set(), []
        for fr in self.proxy.captured:
            if fr.ftype == p.RECORD and fr.action not in ("REPLAYED", "INJECTED") and fr.body not in seen:
                seen.add(fr.body)
                out.append(fr.body)
        return out

    def _cipher_blob(self):
        recs = [r for r in self._records() if len(r) > 64]
        if not recs:
            messagebox.showinfo(APP_NAME, "Capture some encrypted traffic first (send a voice message).")
            return None
        return b"".join(cl.parse_record(r).ciphertext for r in recs)

    def _analyse(self):
        blob = self._cipher_blob()
        if blob is None:
            return
        ref = audio.synth_voice(30)
        a, b = analysis.analyse(ref), analysis.analyse(blob)
        self._pout("\n■ STATISTICAL ATTACK\n", "h")
        self._pout(f"  normal voice : entropy {a['entropy']:.3f} bits/byte · χ² p-value {a['p_value']}\n")
        self._pout(f"  captured data: entropy {b['entropy']:.3f} bits/byte · χ² p-value {b['p_value']} · "
                   f"repeated blocks {b['repeated_16B_blocks']}\n")
        self._pout("  → attack FAILED: the ciphertext looks like pure random noise.\n", "ok")
        out = analysis.save_analysis_chart(ref, blob, os.path.join(APP_DIR, "mitm_output", "frequency_analysis.png"))
        self._pout(f"  chart saved: {out}\n")
        try:
            open_path(out)
        except Exception:
            pass

    def _listen_cipher(self):
        blob = self._cipher_blob()
        if blob is None:
            return
        wav = analysis.ciphertext_as_audio(blob)
        path = audio.save_wav(os.path.join(APP_DIR, "mitm_output", "captured_as_audio.wav"), wav)
        self._pout("\n■ LISTENING ATTACK\n", "h")
        self._pout(f"  playing the captured bytes as sound - only white noise. Saved: {path}\n", "ok")
        self._play(wav)

    def _brute(self):
        recs = self._records()
        size = len(recs[-1]) if recs else 1024
        self._pout("\n■ BRUTE-FORCE ATTACK  (simulation: all but 18 key bits leaked)\n", "h")

        def run():
            ch = cl.SecureChannel(cl.DirectionKeys(os.urandom(32), os.urandom(32)),
                                  cl.DirectionKeys(os.urandom(32), os.urandom(32)))
            res = analysis.brute_force_demo(ch.seal(os.urandom(max(16, size - 72))), ch.send_keys.mac_key, 18)
            self.events.put(("pout", (f"  tried {res['keys_tried']:,} keys in {res['seconds']} s "
                                      f"({res['keys_per_second']:,} keys/s) - key found: {res['found']}\n", None)))
            self.events.put(("pout", (f"  real 256-bit key: ≈ {res['years_for_aes256']:.1e} years → infeasible\n", "ok")))
        threading.Thread(target=run, daemon=True).start()

    def _export(self):
        if not self.proxy or not self.proxy.captured:
            messagebox.showinfo(APP_NAME, "Nothing captured yet.")
            return
        import csv
        d = os.path.join(APP_DIR, "mitm_output")
        os.makedirs(d, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        cpath, bpath = os.path.join(d, f"capture_{stamp}.csv"), os.path.join(d, f"capture_{stamp}.bin")
        with open(cpath, "w", newline="") as fc, open(bpath, "wb") as fb:
            w = csv.writer(fc)
            w.writerow(["n", "time", "direction", "type", "size", "entropy", "action", "first_32_bytes_hex"])
            for i, fr in enumerate(self.proxy.captured, 1):
                w.writerow([i, datetime.fromtimestamp(fr.t).isoformat(), fr.direction, fr.type_name, len(fr.body),
                            round(analysis.shannon_entropy(fr.body), 4), fr.action, fr.body[:32].hex()])
                fb.write(p.encode_frame(fr.ftype, fr.body))
        self._pout(f"\n■ EVIDENCE EXPORTED\n  {cpath}\n", "ok")

    def _play_stolen(self):
        sel = self.stolen_list.curselection()
        if sel:
            self._play(self.stolen[self.stolen_list.get(sel[0])])

    def _stop_mitm(self):
        if self.proxy:
            self.proxy.close()
        self._pill("Stopped", ui.MUTED)
        self.show_mitm_setup()

    # =================================================================== events
    def _emit(self, kind, payload):
        self.events.put((kind, payload))

    def _poll(self):
        try:
            for _ in range(400):
                kind, payload = self.events.get_nowait()
                try:
                    self._handle(kind, payload)
                except tk.TclError:
                    pass
        except queue.Empty:
            pass
        if self.recorder and hasattr(self, "rec_time") and self.rec_time.winfo_exists():
            secs = int(time.time() - self.rec_start)
            self.rec_time.configure(text=f"{secs // 60:02d}:{secs % 60:02d}")
            if secs >= audio.MAX_SECONDS:
                self._toggle_record()
        self.root.after(100, self._poll)

    def _handle(self, kind, payload):
        if kind == "log":
            text, level = payload
            self._log(text, level)
            if self.role != "mitm":
                self._handshake_progress(text)
            else:
                self._mitm_progress(text)
        elif kind == "pout":
            self._pout(*payload)
        elif kind == "frame":
            self._add_frame(payload)
        # ---------------- peer events
        elif kind == "connected":
            s: p.Session = payload
            for k in ("tcp", "hello", "keyx", "fin"):
                self._hs(k)
            for k, d in [("network", f"connected ({s.role})"), ("keyx", "session secret delivered"),
                         ("auth", "signature valid"), ("keys", "AES-256 + HMAC keys ready")]:
                self.auto.set(k, "ok", d)
            for k in ("aes", "hmac", "replay"):
                self.auto.set(k, "active")
            self.auto.set("save", "active")
            self._pill(f"Secure · {s.peer_name}", ui.OK)
            if hasattr(self, "sec_title") and self.sec_title.winfo_exists():
                self.sec_title.configure(text="Secure channel established", fg=ui.OK)
                self.sec_sub.configure(text="All keys were exchanged automatically. You can start talking.")
                self.peer_info.configure(text=f"{s.peer_name}", fg=ui.TEXT)
                self.peer_fp.configure(text=s.peer_fingerprint)
                if self.peer.trusted_fingerprint:
                    self.peer_verify.configure(text="✓ Fingerprint matches the one you entered - no attacker can be in the middle.",
                                               fg=ui.OK)
                else:
                    self.peer_verify.configure(
                        text="! Not verified. Compare this fingerprint with the one on the other laptop's screen. "
                             "If they differ, someone is in the middle.", fg=ui.WARN)
                self.next_btn.set_enabled(True)
        elif kind == "voice":
            self._add_inbox(payload)
        elif kind == "alert":
            self._pill("Attack detected!", ui.DANGER)
            self.root.bell()
            if "fingerprint" in payload or "handshake" in payload:
                self.auto.set("auth", "fail", payload[:90])
            else:
                key = "replay" if "replay" in payload else "hmac"
                self.auto.set(key, "warn", "blocked: " + payload[:80])
            if hasattr(self, "send_state") and self.send_state.winfo_exists():
                self.send_state.configure(text="⚠  " + payload[:110], fg=ui.DANGER)
        elif kind == "progress":
            sent, total = payload
            if hasattr(self, "progress") and self.progress.winfo_exists():
                self.progress.configure(maximum=total, value=sent)
        elif kind == "sent":
            if hasattr(self, "send_btn") and self.send_btn.winfo_exists():
                self.send_btn.set_enabled(True)
                self.send_state.configure(text="✓  Sent - encrypted in 32 KB chunks, each with its own IV and HMAC"
                                          if payload else "Sending failed", fg=ui.OK if payload else ui.DANGER)
        elif kind == "disconnected":
            self._log(f"Disconnected: {payload}", "alert")
            self._pill("Disconnected", ui.MUTED)
            self.auto.set("network", "fail", payload)
            for k in ("aes", "hmac", "replay"):
                self.auto.set(k, "pending")
            if hasattr(self, "send_btn") and self.send_btn.winfo_exists():
                self.send_btn.set_enabled(False)
                self.send_state.configure(text="Connection closed - press Disconnect and connect again.", fg=ui.WARN)
        elif kind == "failed":
            self._log(f"Connection failed: {payload}", "alert")
            self._pill("Connection failed", ui.DANGER)
            self.auto.set("network", "fail", payload[:90])
            if hasattr(self, "sec_title") and self.sec_title.winfo_exists():
                self.sec_title.configure(text="Could not connect", fg=ui.DANGER)
                self.sec_sub.configure(text=f"{payload}\nCheck the IP address, that both laptops are on the same network, "
                                            "and that Windows Firewall allows Python. Then press Back and try again.")
                self._hs("tcp", False) if "fingerprint" not in payload else self._hs("hello", False)
        # ---------------- mitm events
        elif kind == "relaying":
            self.auto.set("victimA", "ok", "sender connected to this laptop")
            self.auto.set("victimB", "ok", "connected to the receiver")
            self.auto.set("capture", "active")
            self._pill("Intercepting", ui.DANGER)
            if hasattr(self, "mitm_state") and self.mitm_state.winfo_exists():
                self.mitm_state.configure(text="Victims connected - all traffic now passes through this laptop.",
                                          fg=ui.DANGER)
        elif kind == "attack_succeeded":
            self._pill("Keys substituted", ui.DANGER)
            self.mitm_state.configure(text="Key substitution succeeded - the victims did not verify fingerprints. "
                                           "Voice messages will appear in 'Stolen audio'.", fg=ui.DANGER)
        elif kind == "attack_failed":
            self._pill("Attack blocked", ui.OK)
            self.mitm_state.configure(text=f"Key substitution BLOCKED by the victim: {payload}", fg=ui.OK)
        elif kind == "stolen_voice":
            direction, msg = payload
            label = f"{datetime.now():%H:%M:%S}   {'A → B' if direction == A2B else 'B → A'}   " \
                    f"{len(msg.wav_bytes) / 1048576:.2f} MB"
            self.stolen[label] = msg.wav_bytes
            self.stolen_list.insert("end", label)
            audio.save_wav(os.path.join(APP_DIR, "mitm_output", f"stolen_{msg.msg_id}.wav"), msg.wav_bytes)
        elif kind == "closed":
            self.auto.set("capture", "pending", "connection closed")
            self._pill("Connection closed", ui.MUTED)
            if hasattr(self, "mitm_state") and self.mitm_state.winfo_exists():
                self.mitm_state.configure(text="Connection closed. Press Stop to start again.", fg=ui.WARN)
        if kind in ("voice", "alert", "log", "frame"):
            self._update_counters()

    def _handshake_progress(self, text):
        if "TCP" in text:
            self._hs("tcp")
            self.auto.set("network", "ok", text.split("TCP ")[-1][:60])
        if "HELLO from" in text:
            self._hs("hello")
            self.auto.set("auth", "working", "checking peer identity")
        if "KEYX" in text:
            self._hs("keyx")
            self.auto.set("keyx", "ok", "RSA-OAEP 2048 / SHA-256")
        if "FINISHED verified" in text:
            self._hs("fin")
            self.auto.set("keys", "ok")

    def _mitm_progress(self, text):
        if "MITM listening" in text:
            self.auto.set("listen", "active")
        elif "Victim A connected" in text:
            self.auto.set("victimA", "ok", text.split("from ")[-1])

    def _add_frame(self, fr):
        s = self.mitm_stats
        s["frames"] += 1
        s["bytes"] += len(fr.body)
        ent = analysis.shannon_entropy(fr.body) if fr.body else 0
        seq = ""
        if fr.ftype == p.RECORD and len(fr.body) > 64:
            s["records"] += 1
            s["ent_sum"] += ent
            seq = cl.parse_record(fr.body).seq
        if not (hasattr(self, "traffic") and self.traffic.winfo_exists()):
            return
        tag = "attack" if fr.action != "forwarded" and not fr.action.startswith("DECRYPTED") else (
            "hs" if fr.ftype in (p.HELLO, p.KEYX, p.FINISHED) else "")
        d = "A → B" if fr.direction == A2B else "B → A"
        self.traffic.insert("", "end", values=(s["frames"], datetime.fromtimestamp(fr.t).strftime("%H:%M:%S"),
                                               d, fr.type_name, len(fr.body), seq, f"{ent:.3f}", fr.action),
                            tags=(tag,) if tag else ())
        if s["frames"] % 8 == 0 or tag:
            self.traffic.yview_moveto(1.0)

    def _on_close(self):
        try:
            if self.recorder:
                self.recorder.stop()
            if self.peer:
                self.peer.close()
            if self.proxy:
                self.proxy.close()
        finally:
            self.root.destroy()


def main():
    ap = argparse.ArgumentParser(description="AegisVox-3L secure voice messaging")
    env = os.environ.get
    ap.add_argument("--role", choices=list(ROLES), default=env("AEGIS_ROLE") or None)
    ap.add_argument("--name", default=env("AEGIS_NAME") or None)
    ap.add_argument("--profile", default=env("AEGIS_PROFILE") or None,
                    help="separate keys/inbox (to run several roles on one PC)")
    ap.add_argument("--host", default=env("AEGIS_CONNECT", ""), help="sender: receiver or MITM IP")
    ap.add_argument("--port", type=int, default=int(env("AEGIS_PORT", p.DEFAULT_PORT)))
    ap.add_argument("--target", default=env("AEGIS_TARGET", ""), help="mitm: receiver IP")
    ap.add_argument("--target-port", type=int, default=int(env("AEGIS_TARGET_PORT", p.DEFAULT_PORT)))
    ap.add_argument("--listen-port", type=int, default=int(env("AEGIS_LISTEN_PORT", p.DEFAULT_PORT)))
    args = ap.parse_args()
    root = tk.Tk()
    AegisApp(root, args)
    root.mainloop()


if __name__ == "__main__":
    main()
