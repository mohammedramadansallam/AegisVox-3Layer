"""Small dark-theme widget kit for AegisVox-3L (pure Tkinter, no extra packages)."""
from __future__ import annotations

import sys
import tkinter as tk
from tkinter import ttk

# ---------------------------------------------------------------- palette
BG = "#0a1120"        # window
PANEL = "#0f192d"     # side panel / header
CARD = "#142039"      # cards
CARD_HI = "#1a2a4a"   # hovered card
BORDER = "#22355a"
TEXT = "#e8eef8"
MUTED = "#8b9bb7"
ACCENT = "#22d3ee"    # cyan
ACCENT_DK = "#0e7490"
GOLD = "#f5b942"      # aegis gold
OK = "#34d399"
WARN = "#fbbf24"
DANGER = "#f87171"
DANGER_DK = "#7f1d1d"

FONT = "Segoe UI" if sys.platform.startswith("win") else "DejaVu Sans"
MONO = "Consolas" if sys.platform.startswith("win") else "DejaVu Sans Mono"


def f(size=10, weight="normal"):
    return (FONT, size, weight)


def setup_ttk(root: tk.Tk):
    st = ttk.Style(root)
    try:
        st.theme_use("clam")
    except tk.TclError:
        pass
    st.configure("Treeview", background=CARD, fieldbackground=CARD, foreground=TEXT,
                 rowheight=24, borderwidth=0, font=f(9))
    st.configure("Treeview.Heading", background=PANEL, foreground=MUTED, relief="flat",
                 font=f(9, "bold"), borderwidth=0)
    st.map("Treeview", background=[("selected", ACCENT_DK)], foreground=[("selected", "white")])
    st.map("Treeview.Heading", background=[("active", CARD_HI)])
    st.configure("Vertical.TScrollbar", background=CARD, troughcolor=PANEL, bordercolor=PANEL,
                 arrowcolor=MUTED, gripcount=0)
    st.configure("Aegis.Horizontal.TProgressbar", troughcolor=PANEL, background=ACCENT,
                 bordercolor=PANEL, lightcolor=ACCENT, darkcolor=ACCENT)
    st.configure("TNotebook", background=BG, borderwidth=0, tabmargins=(0, 0, 0, 0))
    st.configure("TNotebook.Tab", background=PANEL, foreground=MUTED, padding=(16, 8),
                 font=f(10, "bold"), borderwidth=0)
    st.map("TNotebook.Tab", background=[("selected", CARD)], foreground=[("selected", ACCENT)])


class Button(tk.Label):
    """Flat button with hover + disabled state."""
    KINDS = {
        "primary": (ACCENT, "#06202a", "#67e8f9"),
        "secondary": (CARD_HI, TEXT, BORDER),
        "danger": (DANGER, "#2a0707", "#fca5a5"),
        "gold": (GOLD, "#2a1d03", "#fcd34d"),
        "ghost": (BG, MUTED, CARD),
    }

    def __init__(self, parent, text, command=None, kind="primary", size=10, padx=18, pady=8, width=None):
        self.bg, self.fg, self.hover = self.KINDS[kind]
        super().__init__(parent, text=text, bg=self.bg, fg=self.fg, font=f(size, "bold"),
                         padx=padx, pady=pady, cursor="hand2", width=width or 0)
        self.command = command
        self.enabled = True
        self.bind("<Enter>", lambda e: self.enabled and self.configure(bg=self.hover))
        self.bind("<Leave>", lambda e: self.enabled and self.configure(bg=self.bg))
        self.bind("<Button-1>", self._click)

    def _click(self, _e):
        if self.enabled and self.command:
            self.command()

    def set_enabled(self, on: bool):
        self.enabled = on
        self.configure(bg=self.bg if on else BORDER, fg=self.fg if on else MUTED,
                       cursor="hand2" if on else "arrow")

    def set_text(self, text):
        self.configure(text=text)


class Card(tk.Frame):
    def __init__(self, parent, title: str | None = None, subtitle: str | None = None, pad=16, **kw):
        super().__init__(parent, bg=CARD, highlightbackground=BORDER, highlightthickness=1, **kw)
        self.body = tk.Frame(self, bg=CARD)
        self.body.pack(fill="both", expand=True, padx=pad, pady=pad)
        if title:
            tk.Label(self.body, text=title, bg=CARD, fg=TEXT, font=f(12, "bold"), anchor="w").pack(fill="x")
        if subtitle:
            sub = tk.Label(self.body, text=subtitle, bg=CARD, fg=MUTED, font=f(9), anchor="w",
                           justify="left", wraplength=560)
            sub.pack(fill="x", pady=(2, 10))
            autowrap(sub)


def autowrap(lbl: tk.Label):
    """Let a label (packed with fill='x') wrap to its current width."""
    lbl.bind("<Configure>", lambda e: lbl.configure(wraplength=max(e.width - 6, 80)))
    return lbl


def label(parent, text, size=10, color=TEXT, weight="normal", bg=None, **kw):
    return tk.Label(parent, text=text, bg=bg or parent["bg"], fg=color, font=f(size, weight),
                    anchor=kw.pop("anchor", "w"), justify=kw.pop("justify", "left"), **kw)


def entry(parent, var, width=24, mono=False):
    e = tk.Entry(parent, textvariable=var, width=width, bg=PANEL, fg=TEXT, insertbackground=ACCENT,
                 relief="flat", font=(MONO, 11) if mono else f(11),
                 highlightthickness=1, highlightbackground=BORDER, highlightcolor=ACCENT)
    return e


def draw_logo(canvas: tk.Canvas, x=4, y=2, s=1.0):
    """Shield with sound waves - the AegisVox mark."""
    pts = [x + 20 * s, y, x + 40 * s, y + 7 * s, x + 38 * s, y + 26 * s,
           x + 20 * s, y + 42 * s, x + 2 * s, y + 26 * s, x, y + 7 * s]
    canvas.create_polygon(pts, fill=CARD, outline=GOLD, width=2)
    cx, cy = x + 20 * s, y + 20 * s
    for i, h in enumerate((6, 12, 18, 12, 6)):
        xx = cx + (i - 2) * 6 * s
        canvas.create_line(xx, cy - h * s / 2, xx, cy + h * s / 2, fill=ACCENT, width=3, capstyle="round")


class Stepper(tk.Frame):
    def __init__(self, parent, steps: list[str]):
        super().__init__(parent, bg=PANEL)
        self.items = []
        for i, name in enumerate(steps):
            fr = tk.Frame(self, bg=PANEL)
            fr.pack(side="left", padx=(0, 6))
            dot = tk.Label(fr, text=str(i + 1), bg=BORDER, fg=MUTED, font=f(9, "bold"), width=2)
            dot.pack(side="left")
            lbl = tk.Label(fr, text=name, bg=PANEL, fg=MUTED, font=f(9, "bold"), padx=6)
            lbl.pack(side="left")
            if i < len(steps) - 1:
                tk.Label(self, text="───", bg=PANEL, fg=BORDER, font=f(9)).pack(side="left", padx=(0, 6))
            self.items.append((dot, lbl))

    def set(self, idx: int):
        for i, (dot, lbl) in enumerate(self.items):
            if i < idx:
                dot.configure(bg=OK, fg="#052e1c", text="✓")
                lbl.configure(fg=TEXT)
            elif i == idx:
                dot.configure(bg=ACCENT, fg="#06202a", text=str(i + 1))
                lbl.configure(fg=ACCENT)
            else:
                dot.configure(bg=BORDER, fg=MUTED, text=str(i + 1))
                lbl.configure(fg=MUTED)


STATE_STYLE = {
    "pending": ("○", MUTED),
    "working": ("◔", WARN),
    "ok": ("✓", OK),
    "active": ("●", ACCENT),
    "fail": ("✕", DANGER),
    "warn": ("!", WARN),
}


class AutoPanel(tk.Frame):
    """Right-hand 'Automatic - nothing to do' panel with live status rows."""

    def __init__(self, parent, title="AUTOMATIC", subtitle="Handled by AegisVox - no action needed"):
        super().__init__(parent, bg=PANEL)
        head = tk.Frame(self, bg=PANEL)
        head.pack(fill="x", padx=16, pady=(14, 4))
        label(head, "⚙  " + title, 10, GOLD, "bold").pack(anchor="w")
        label(head, subtitle, 9, MUTED).pack(anchor="w")
        self.rows_fr = tk.Frame(self, bg=PANEL)
        self.rows_fr.pack(fill="x", padx=12, pady=(6, 0))
        self.rows = {}

    def add(self, key, title, detail="", state="pending"):
        fr = tk.Frame(self.rows_fr, bg=PANEL)
        fr.pack(fill="x", pady=3)
        icon = tk.Label(fr, bg=PANEL, font=f(11, "bold"), width=2)
        icon.pack(side="left", anchor="n")
        txt = tk.Frame(fr, bg=PANEL)
        txt.pack(side="left", fill="x", expand=True)
        t = label(txt, title, 9, TEXT, "bold")
        t.pack(anchor="w")
        d = label(txt, detail, 8, MUTED, wraplength=290)
        d.pack(anchor="w")
        self.rows[key] = (icon, d)
        self.set(key, state, detail)

    def set(self, key, state, detail=None):
        icon, d = self.rows[key]
        sym, col = STATE_STYLE[state]
        icon.configure(text=sym, fg=col)
        if detail is not None:
            d.configure(text=detail)

    def section(self, text):
        label(self.rows_fr, text, 8, MUTED, "bold").pack(anchor="w", pady=(10, 0))


class LogBox(tk.Frame):
    def __init__(self, parent, height=8):
        super().__init__(parent, bg=PANEL)
        self.text = tk.Text(self, height=height, bg="#070d19", fg=MUTED, font=(MONO, 8), relief="flat",
                            wrap="word", highlightthickness=0, padx=8, pady=6)
        sb = ttk.Scrollbar(self, orient="vertical", command=self.text.yview)
        self.text.configure(yscrollcommand=sb.set, state="disabled")
        self.text.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        for k, c in {"info": MUTED, "crypto": "#7dd3fc", "ok": OK, "alert": DANGER}.items():
            self.text.tag_configure(k, foreground=c)

    def add(self, line, level="info"):
        self.text.configure(state="normal")
        self.text.insert("end", line + "\n", level)
        self.text.see("end")
        self.text.configure(state="disabled")

    def clear(self):
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        self.text.configure(state="disabled")
