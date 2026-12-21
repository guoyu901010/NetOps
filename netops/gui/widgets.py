"""Reusable tkinter widgets, palette constants and small GUI helpers for NetOps.

Extracted verbatim from :mod:`netops.gui.app` so the application shell and the
page mixins can share them without circular imports.  ``netops.gui.app``
re-exports every public name here for backwards compatibility.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import tkinter as tk
from tkinter import ttk

from ..config import WORKSPACE
from .presenters import fmt_conf as _fmt_conf


BG = "#0d1117"
PANEL = "#161b22"
CARD = "#1b222c"
SOFT = "#21262d"
BORDER = "#30363d"
FG = "#e6edf3"
MUTED = "#8b949e"
ACCENT = "#238636"
ACCENT_HOVER = "#2ea043"
DANGER = "#da3633"
WARN = "#9e6a03"
INFO = "#1f6feb"
INFO_HOVER = "#388bfd"

FONT = ("Microsoft YaHei UI", 10)
FONT_B = ("Microsoft YaHei UI", 10, "bold")
FONT_H = ("Microsoft YaHei UI", 13, "bold")
FONT_T = ("Microsoft YaHei UI", 20, "bold")
FONT_BIG = ("Microsoft YaHei UI", 15, "bold")
FONT_MONO = ("Consolas", 9)


def _incident_files(inc_dir: Path) -> list[Path]:
    """Incident JSON files (skip status sidecars like ``<id>.meta.json``)."""
    if not inc_dir.exists():
        return []
    return [p for p in inc_dir.glob("*.json") if not p.name.endswith(".meta.json")]


def _enable_dpi_awareness() -> bool:
    """Best-effort DPI awareness for crisp text on scaled Windows displays.

    Must be called before the Tk root is created. Never raises.
    """
    try:
        import ctypes
    except Exception:
        return False
    try:
        windll = ctypes.windll
    except Exception:
        return False
    try:
        shcore = getattr(windll, "shcore", None)
        if shcore is not None:
            try:
                shcore.SetProcessDpiAwareness(1)
                return True
            except Exception:
                pass
    except Exception:
        pass
    try:
        user32 = getattr(windll, "user32", None)
        if user32 is not None:
            try:
                user32.SetProcessDPIAware()
                return True
            except Exception:
                pass
    except Exception:
        pass
    return False


def _app_icon_path() -> Path:
    """Locate netops.ico: bundled resources when frozen, else packaging/."""
    if getattr(sys, "frozen", False):
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            bundled = Path(meipass) / "netops" / "netops.ico"
            if bundled.exists():
                return bundled
    return WORKSPACE / "packaging" / "netops.ico"


# --------------------------------------------------------------------------
# small helpers
# --------------------------------------------------------------------------

def _btn(parent, text, cmd, kind="primary", width=None, **kw):
    colors = {
        "primary": (ACCENT, ACCENT_HOVER, "#ffffff"),
        "info": (INFO, INFO_HOVER, "#ffffff"),
        "ghost": (SOFT, "#30363d", FG),
        "danger": (DANGER, "#f85149", "#ffffff"),
    }
    bg, hover, fg = colors.get(kind, colors["primary"])
    b = tk.Button(parent, text=text, command=cmd, bg=bg, fg=fg, activebackground=hover,
                  activeforeground=fg, relief="flat", bd=0, font=FONT_B, cursor="hand2",
                  padx=16, pady=8, highlightthickness=0, **kw)
    if width:
        b.configure(width=width)
    b.bind("<Enter>", lambda _e: b.configure(bg=hover) if b["state"] != "disabled" else None)
    b.bind("<Leave>", lambda _e: b.configure(bg=bg) if b["state"] != "disabled" else None)
    return b


def _entry(parent, var, width=60):
    return tk.Entry(parent, textvariable=var, bg=CARD, fg=FG, insertbackground=FG, relief="flat",
                    bd=0, highlightthickness=1, highlightbackground=BORDER, highlightcolor=INFO,
                    font=FONT, width=width)


def _check(parent, text, var):
    return tk.Checkbutton(parent, text=text, variable=var, bg=BG, fg=FG, selectcolor=CARD,
                          activebackground=BG, activeforeground=FG, highlightthickness=0,
                          font=FONT, cursor="hand2")


def _text_editor(parent, height=4, font=FONT, wrap="none", bg=PANEL):
    """Dark Text widget with a vertical scrollbar, packed into ``parent``."""
    wrap_frame = tk.Frame(parent, bg=parent.cget("bg"))
    wrap_frame.pack(fill="x", padx=16, pady=(4, 8))
    txt = tk.Text(wrap_frame, height=height, bg=bg, fg=FG, insertbackground=FG, font=font, bd=0,
                  wrap=wrap, highlightthickness=1, highlightbackground=BORDER, highlightcolor=INFO,
                  padx=8, pady=6)
    vsb = ttk.Scrollbar(wrap_frame, orient="vertical", command=txt.yview)
    txt.configure(yscrollcommand=vsb.set)
    txt.pack(side="left", fill="both", expand=True)
    vsb.pack(side="right", fill="y")
    return txt


# --------------------------------------------------------------------------
# scrollable frame
# --------------------------------------------------------------------------

class ScrollFrame(tk.Frame):
    """Scrollable container whose mouse-wheel handler works over ANY child
    widget (labels, cards, tables) while the pointer is inside it."""

    def __init__(self, parent, bg=BG):
        super().__init__(parent, bg=bg)
        self.canvas = tk.Canvas(self, bg=bg, highlightthickness=0)
        self.vsb = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview)
        self.inner = tk.Frame(self.canvas, bg=bg)
        self.win = self.canvas.create_window((0, 0), window=self.inner, anchor="nw")
        self.canvas.configure(yscrollcommand=self.vsb.set)
        self.canvas.pack(side="left", fill="both", expand=True)
        self.vsb.pack(side="right", fill="y")
        self.inner.bind("<Configure>", lambda _e: self._update_scrollregion())
        self.canvas.bind("<Configure>", lambda e: self.canvas.itemconfigure(self.win, width=e.width))
        # One global (per-widget) wheel binding; route to the ScrollFrame under the pointer.
        try:
            self.bind_all("<MouseWheel>", self._on_wheel, add="+")
        except Exception:
            pass

    def _update_scrollregion(self):
        self.canvas.configure(scrollregion=self.canvas.bbox("all"))

    def scroll_to_top(self):
        try:
            self.canvas.yview_moveto(0.0)
        except Exception:
            pass

    def _is_mine(self, widget) -> bool:
        w = widget
        while w is not None:
            if w is self:
                return True
            w = getattr(w, "master", None)
        return False

    def _on_wheel(self, event):
        try:
            if not self.winfo_ismapped():
                return None
            under = self.winfo_containing(event.x_root, event.y_root)
        except Exception:
            return None
        if under is None or not self._is_mine(under):
            return None
        # Let widgets that manage their own scrolling (e.g. Text with more content) handle the wheel.
        if isinstance(under, tk.Text):
            try:
                top, bottom = under.yview()
                if not (top <= 0.0 and bottom >= 1.0):
                    return None
            except Exception:
                pass
        try:
            bbox = self.canvas.bbox("all")
            if not bbox or (bbox[3] - bbox[1]) <= self.canvas.winfo_height():
                return None
        except Exception:
            pass
        step = int(-1 * (event.delta / 120))
        if step == 0:
            step = -1 if event.delta > 0 else 1
        self.canvas.yview_scroll(step * 2, "units")
        return "break"


# --------------------------------------------------------------------------
# decision card
# --------------------------------------------------------------------------

class DecisionCard(tk.Frame):
    def __init__(self, parent, title="诊断结果"):
        super().__init__(parent, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        self.banner = tk.Frame(self, bg=SOFT)
        self.banner.pack(fill="x")
        self.lbl_title = tk.Label(self.banner, text=title, font=FONT_BIG, bg=SOFT, fg=FG,
                                  anchor="w", padx=18, pady=12)
        self.lbl_title.pack(side="left")
        self.lbl_conf = tk.Label(self.banner, text="", font=FONT_B, bg=SOFT, fg=FG, padx=18)
        self.lbl_conf.pack(side="right")

        body = tk.Frame(self, bg=CARD)
        body.pack(fill="both", expand=True, padx=18, pady=14)
        tk.Label(body, text="判断依据", font=FONT_B, bg=CARD, fg=MUTED, anchor="w").pack(fill="x")
        self.txt = tk.Text(body, height=4, bg=CARD, fg=FG, font=FONT, bd=0, highlightthickness=0,
                           wrap="word", insertbackground=FG, padx=0, pady=2)
        self.txt.pack(fill="x", pady=(4, 10))
        tk.Label(body, text="处理建议", font=FONT_B, bg=CARD, fg=MUTED, anchor="w").pack(fill="x")
        self.adv_txt = tk.Text(body, height=4, bg=CARD, fg=FG, font=FONT, bd=0, highlightthickness=0,
                               wrap="word", insertbackground=FG, padx=0, pady=2)
        self.adv_txt.pack(fill="x", pady=(4, 10))
        self.lbl_action = tk.Label(body, text="", font=FONT_B, bg=CARD, fg=FG, anchor="w",
                                   justify="left", wraplength=820)
        self.lbl_action.pack(fill="x", pady=(2, 2))
        self.lbl_params = tk.Label(body, text="", font=FONT, bg=CARD, fg=MUTED, anchor="w",
                                   justify="left", wraplength=820)
        self.lbl_params.pack(fill="x", pady=(0, 2))
        self.lbl_rollback = tk.Label(body, text="", font=FONT, bg=CARD, fg=MUTED, anchor="w",
                                     justify="left", wraplength=820)
        self.lbl_rollback.pack(fill="x", pady=(0, 2))
        self.exec_row = tk.Frame(body, bg=CARD)
        self.exec_btn = _btn(self.exec_row, "✔ 确认执行此动作", self._clicked_execute, kind="info")
        self.exec_btn.pack(side="left")
        self.exec_hint = tk.Label(self.exec_row, text="", font=FONT, bg=CARD, fg=MUTED, anchor="w")
        self.exec_hint.pack(side="left", padx=10)
        self.on_execute = None
        self._decision: dict | None = None
        self._incident_id: str | None = None
        self.clear("等待诊断…")

    def clear(self, text="等待诊断…"):
        self.banner.configure(bg=SOFT)
        self.lbl_title.configure(text=text, bg=SOFT, fg=MUTED)
        self.lbl_conf.configure(text="", bg=SOFT, fg=MUTED)
        self.txt.configure(state="normal")
        self.txt.delete("1.0", "end")
        self.txt.configure(state="disabled")
        self.adv_txt.configure(state="normal", height=3)
        self.adv_txt.delete("1.0", "end")
        self.adv_txt.configure(state="disabled")
        self.lbl_action.configure(text="")
        self.lbl_params.configure(text="")
        self.lbl_rollback.configure(text="")
        try:
            self.exec_row.pack_forget()
        except Exception:
            pass

    def _refresh_exec_row(self, d: dict, incident_id: str | None):
        """Show the explicit-confirm execute button only for allowlisted local actions."""
        self._decision = d
        self._incident_id = incident_id
        supported: tuple = ()
        try:
            from ..exec.executor import SUPPORTED_ACTIONS
            supported = tuple(SUPPORTED_ACTIONS)
        except Exception:
            supported = ()
        action = d.get("action")
        if action in supported and incident_id and callable(self.on_execute):
            self.exec_btn.configure(text=f"✔ 确认执行此动作（{action}）")
            self.exec_hint.configure(text="会先备份，执行后自动验证，失败自动回滚")
            self.exec_row.pack(fill="x", pady=(8, 0))
        else:
            self.exec_row.pack_forget()

    def _clicked_execute(self):
        if callable(self.on_execute) and self._decision is not None:
            self.on_execute(dict(self._decision), self._incident_id)

    def show(self, d: dict, incident_id: str | None = None):
        self._decision = d
        self._incident_id = incident_id
        diag = d.get("diagnosis", "未知")
        healthy = diag == "正常"
        escalate = d.get("action") == "ESCALATE"
        color = ACCENT if healthy else (WARN if escalate else DANGER)
        title = "网络正常，未发现问题" if healthy else f"发现问题：{diag}"
        self.banner.configure(bg=color)
        self.lbl_title.configure(text=title, bg=color, fg="#ffffff")
        self.lbl_conf.configure(text=_fmt_conf(d.get("confidence", "")), bg=color, fg="#ffffff")

        self.txt.configure(state="normal")
        self.txt.delete("1.0", "end")
        for e in d.get("evidence") or []:
            self.txt.insert("end", f"•  {e}\n")
        self.txt.configure(state="disabled")

        advice = d.get("advice") or []
        self.adv_txt.configure(state="normal", height=max(1, min(8, len(advice) or 1)))
        self.adv_txt.delete("1.0", "end")
        for i, a in enumerate(advice, 1):
            self.adv_txt.insert("end", f"{i}.  {a}\n")
        self.adv_txt.configure(state="disabled")

        action = d.get("action")
        if healthy and not action:
            self.lbl_action.configure(text="建议动作：无需处理", fg=ACCENT)
            self.lbl_params.configure(text="")
            self.lbl_rollback.configure(text="")
            self._refresh_exec_row(d, incident_id)
            return
        if action == "ESCALATE":
            missing = (d.get("action_params") or {}).get("missing") or []
            self.lbl_action.configure(text="建议动作：ESCALATE（无法给出具体修复动作，需要补充信息）", fg=WARN)
            self.lbl_params.configure(text=("缺少：" + "；".join(missing)) if missing else "")
            self.lbl_rollback.configure(text=f"回滚方式：{d.get('rollback_plan', '')}")
            self._refresh_exec_row(d, incident_id)
            return
        self.lbl_action.configure(text=f"建议动作：{action}（需你确认后由人工执行，本程序不会自动修改）", fg=FG)
        params = d.get("action_params") or {}
        self.lbl_params.configure(text=("动作参数：" + self._fmt_params(params)) if params else "")
        self.lbl_rollback.configure(text=f"回滚方式：{d.get('rollback_plan', '')}")
        self._refresh_exec_row(d, incident_id)

    @staticmethod
    def _fmt_params(params: dict) -> str:
        flows = params.get("flows")
        if isinstance(flows, list) and len(params) == 1:
            head = "；".join(flows[:3])
            more = f" …共 {len(flows)} 条" if len(flows) > 3 else ""
            return f"涉及连接：{head}{more}"
        return json.dumps(params, ensure_ascii=False)
