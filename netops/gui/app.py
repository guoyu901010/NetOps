"""NetOps 可视化客户端（tkinter，只读诊断）。

所有诊断复用 netops 内核（采集/决策/审计），本界面不执行任何系统变更。

The tkinter application shell lives here: :class:`App` keeps the window chrome,
navigation, message/background helpers, onboarding/tray glue and incident
recording, while the individual pages are supplied by page mixins in
``netops.gui.pages_*`` and the reusable widgets/constants live in
``netops.gui.widgets``.  All legacy names are re-exported from this module so
existing imports and ``mock.patch("netops.gui.app...")`` targets keep working.
"""
from __future__ import annotations

import inspect  # noqa: F401  (legacy facade re-exports; see test_gui_split)
import json
import os  # noqa: F401
import queue
import shutil  # noqa: F401
import sys  # noqa: F401
import threading
import time
import traceback
from pathlib import Path

import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk  # noqa: F401

from .. import __version__
from ..audit import append_audit, new_incident_id, now_iso, write_incident
from ..config import PACKAGE_DIR, WORKSPACE, load_config, resolve_path  # noqa: F401
from . import presenters  # noqa: F401
from .presenters import CONF_ZH, SEV_ZH, fmt_conf as _fmt_conf  # noqa: F401
from .widgets import (  # noqa: F401  (re-exported for backwards compatibility)
    ACCENT, ACCENT_HOVER, BG, BORDER, CARD, DANGER, FG, FONT, FONT_B, FONT_BIG,
    FONT_H, FONT_MONO, FONT_T, INFO, INFO_HOVER, MUTED, PANEL, SOFT, WARN,
    DecisionCard, ScrollFrame, _app_icon_path, _btn, _check, _enable_dpi_awareness,
    _entry, _incident_files, _text_editor,
)
from .pages_home import HomeMixin
from .pages_endpoint import EndpointMixin
from .pages_device import DeviceMixin
from .pages_pcap import PcapMixin
from .pages_history import HistoryMixin
from .pages_settings import SettingsMixin


class App(HomeMixin, EndpointMixin, DeviceMixin, PcapMixin, HistoryMixin, SettingsMixin):
    def __init__(self, root: tk.Tk):
        self.root = root
        self.cfg = load_config()
        self._busy = False
        self._home_done = False
        self.silent_errors = False
        self.last_error = None
        self._pages: dict[str, tk.Frame] = {}
        self._nav: dict[str, tk.Button] = {}
        self._raw_json: dict = {}

        # device page (single + batch)
        self._dev_paths: list[str] = []
        self._dev_display = ""
        self._dev_batch_items: list[dict] = []

        # pcap page
        self._pcap_convs: list[dict] = []
        self._conv_window: tk.Toplevel | None = None
        self._capture_stop: threading.Event | None = None
        self._countdown_left = 0
        self._ifaces_loaded = False

        # history page
        self._hist_files: dict[str, str] = {}
        self._hist_ids: dict[str, str] = {}
        self._hist_meta: dict[str, dict] = {}
        self._hist_meta_broken = False
        self._last_report: str | None = None
        self._last_bundle: str | None = None

        # delivery / onboarding / tray
        self._onboarding_win: tk.Toplevel | None = None
        self._npcap_help_win: tk.Toplevel | None = None
        self._npcap_help_txt: tk.Text | None = None
        self._npcap_help_info: dict | None = None
        self._tray = None
        self._tray_queue: queue.Queue = queue.Queue()
        self._current_page = "home"
        self._tray_hint_visible = False

        # scheduled check
        self._auto_in_progress = False
        self._auto_ready = False
        self._auto_adjusting = False
        self._auto_next_after_id = None
        self._auto_last: tuple[str, str] | None = None
        gui_cfg = self.cfg.get("gui") or {}
        try:
            auto_minutes = int(gui_cfg.get("auto_check_minutes") or 0)
        except Exception:
            auto_minutes = 0
        self._auto_cfg_minutes = auto_minutes if auto_minutes > 0 else 0
        self._auto_cfg_popup = bool(gui_cfg.get("auto_check_popup", True))
        self._cfg_write_error: str | None = None

        root.title(f"NetOps 网络诊断助手 v{__version__}（只读）")
        root.geometry("1240x840")
        root.minsize(1060, 700)
        root.configure(bg=BG)
        self._setup_style()

        self.sidebar = tk.Frame(root, bg=PANEL, width=212)
        self.sidebar.pack(side="left", fill="y")
        self.sidebar.pack_propagate(False)

        self.main = tk.Frame(root, bg=BG)
        self.main.pack(side="left", fill="both", expand=True)

        self._build_sidebar()

        self.container = tk.Frame(self.main, bg=BG)
        self.container.pack(side="top", fill="both", expand=True)

        self._build_home()
        self._build_endpoint()
        self._build_device()
        self._build_pcap()
        self._build_history()
        self._build_settings()
        for card in (self.home_card, self.ep_card, self.dev_card, self.pcap_card):
            try:
                card.on_execute = self._confirm_execute
            except Exception:
                pass

        # bottom status bar
        bar = tk.Frame(self.main, bg=PANEL, height=38)
        bar.pack(side="bottom", fill="x")
        self.status_lbl = tk.Label(bar, text="就绪 · 只读模式，不会修改任何系统设置", bg=PANEL, fg=MUTED,
                                   font=FONT, anchor="w", padx=14)
        self.status_lbl.pack(side="left", fill="x", expand=True)
        self.progress = ttk.Progressbar(bar, mode="indeterminate", length=160)
        self.progress.pack(side="right", padx=14, pady=10)

        self.show_page("home")
        self._refresh_settings()
        self._auto_ready = True
        self._schedule_auto_check()

    # ---------------- styling ----------------
    def _setup_style(self):
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("Treeview", background=CARD, foreground=FG, fieldbackground=CARD,
                        bordercolor=BORDER, rowheight=30, font=FONT)
        style.configure("Treeview.Heading", background=SOFT, foreground=MUTED, relief="flat",
                        font=FONT_B, padding=6)
        style.map("Treeview", background=[("selected", "#264f78")], foreground=[("selected", "#ffffff")])
        style.configure("TCombobox", fieldbackground=CARD, background=SOFT, foreground=FG,
                        arrowcolor=FG, bordercolor=BORDER)
        style.configure("Horizontal.TProgressbar", troughcolor=SOFT, background=INFO, bordercolor=BORDER)

    # ---------------- sidebar ----------------
    def _build_sidebar(self):
        title = tk.Frame(self.sidebar, bg=PANEL)
        title.pack(fill="x", padx=16, pady=(20, 6))
        tk.Label(title, text="NetOps", font=FONT_T, bg=PANEL, fg=FG).pack(anchor="w")
        tk.Label(title, text="网络故障诊断助手", font=FONT, bg=PANEL, fg=MUTED).pack(anchor="w")

        items = [
            ("home", "◉  一键体检"),
            ("endpoint", "▣  本机网络"),
            ("device", "⇄  交换机 / 路由器"),
            ("pcap", "◈  抓包分析"),
            ("history", "◷  历史记录"),
            ("settings", "⚙  设置"),
        ]
        nav = tk.Frame(self.sidebar, bg=PANEL)
        nav.pack(fill="x", pady=(18, 0))
        for key, label in items:
            b = tk.Button(nav, text=label, anchor="w", font=FONT, bg=PANEL, fg=FG,
                          activebackground=CARD, activeforeground=FG, relief="flat", bd=0,
                          padx=18, pady=11, cursor="hand2", highlightthickness=0,
                          command=lambda k=key: self.show_page(k))
            b.pack(fill="x")
            self._nav[key] = b

        foot = tk.Frame(self.sidebar, bg=PANEL)
        foot.pack(side="bottom", fill="x", padx=16, pady=16)
        tk.Label(foot, text=f"v{__version__} · 只读模式", font=("Microsoft YaHei UI", 9), bg=PANEL, fg=MUTED).pack(anchor="w")
        tk.Label(foot, text="不会自动修改网络配置", font=("Microsoft YaHei UI", 9), bg=PANEL, fg=MUTED).pack(anchor="w")
        # Only shown once the system tray icon is actually running (see main()).
        self.lbl_tray_hint = tk.Label(foot, text="关闭窗口将最小化到托盘，右键托盘图标可退出",
                                      font=("Microsoft YaHei UI", 9), bg=PANEL, fg=MUTED,
                                      wraplength=176, justify="left")

    def _show_tray_hint(self) -> None:
        """Reveal the sidebar tray hint (called by main() after the tray starts)."""
        lbl = getattr(self, "lbl_tray_hint", None)
        if lbl is None or self._tray_hint_visible:
            return
        try:
            lbl.pack(anchor="w", pady=(8, 0))
            self._tray_hint_visible = True
        except Exception:
            pass

    def show_page(self, key: str):
        self._current_page = key
        for k, b in self._nav.items():
            b.configure(bg=CARD if k == key else PANEL, fg="#ffffff" if k == key else FG,
                        font=FONT_B if k == key else FONT)
        for k, p in self._pages.items():
            if k == key:
                p.pack(fill="both", expand=True)
            else:
                p.pack_forget()
        if key == "history":
            self.refresh_history()
        if key == "settings":
            self._refresh_settings()
        if key == "pcap" and not self._ifaces_loaded:
            self._refresh_ifaces()

    def _new_page(self, key: str, title: str, subtitle: str) -> tk.Frame:
        page = tk.Frame(self.container, bg=BG)
        head = tk.Frame(page, bg=BG)
        head.pack(fill="x", padx=26, pady=(22, 8))
        tk.Label(head, text=title, font=FONT_T, bg=BG, fg=FG).pack(anchor="w")
        tk.Label(head, text=subtitle, font=FONT, bg=BG, fg=MUTED, wraplength=940,
                 justify="left").pack(anchor="w", pady=(4, 0))
        self._pages[key] = page
        return page

    # ---------------- message helpers (respect silent_errors in tests) ----------------
    def _msg_info(self, title: str, msg: str):
        if getattr(self, "silent_errors", False):
            return
        messagebox.showinfo(title, msg, parent=self.root)

    def _msg_warn(self, title: str, msg: str):
        if getattr(self, "silent_errors", False):
            return
        messagebox.showwarning(title, msg, parent=self.root)

    def _msg_error(self, title: str, msg: str):
        self.last_error = (msg, "")
        if getattr(self, "silent_errors", False):
            return
        messagebox.showerror(title, msg, parent=self.root)

    # ---------------- background runner ----------------
    def _run_bg(self, label: str, fn, on_done, on_error=None):
        if self._busy:
            messagebox.showinfo("请稍候", "已有任务正在运行，请等待完成。", parent=self.root)
            return
        self._busy = True
        self.status_lbl.configure(text=f"正在执行：{label} …")
        self.progress.start(12)
        q: queue.Queue = queue.Queue()

        def worker():
            try:
                q.put(("ok", fn()))
            except Exception as exc:  # noqa: BLE001
                q.put(("err", (exc, traceback.format_exc())))

        threading.Thread(target=worker, daemon=True).start()

        def poll():
            try:
                kind, payload = q.get_nowait()
            except queue.Empty:
                self.root.after(100, poll)
                return
            self._busy = False
            self.progress.stop()
            self.progress.configure(value=0)
            self.status_lbl.configure(text="就绪 · 只读模式，不会修改任何系统设置")
            auto = self._auto_in_progress
            self._auto_in_progress = False
            if kind == "ok":
                on_done(payload)
                return
            exc, tb = payload
            self.last_error = (str(exc), tb)
            try:
                err_log = self._logs_dir() / "gui-errors.log"
                err_log.parent.mkdir(parents=True, exist_ok=True)
                with err_log.open("a", encoding="utf-8") as f:
                    f.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {label}: {type(exc).__name__}: {exc}\n{tb}\n")
            except Exception:
                pass
            if on_error is not None:
                try:
                    on_error(exc, tb)
                except Exception:
                    pass
            if not getattr(self, "silent_errors", False) and not auto:
                messagebox.showerror("执行失败", f"{type(exc).__name__}: {exc}\n\n{tb[-800:]}", parent=self.root)

        self.root.after(100, poll)

    # ---------------- core helpers ----------------
    def _table_path(self) -> Path:
        return resolve_path(self.cfg["paths"]["action_codes"])

    def _logs_dir(self) -> Path:
        return resolve_path(self.cfg["paths"]["logs_dir"])

    def _config_path(self) -> Path:
        return WORKSPACE / "netops" / "config.json"

    def _write_cfg(self) -> bool:
        """Persist the full (merged) cfg structure to WORKSPACE/netops/config.json."""
        path = self._config_path()
        data = {k: v for k, v in self.cfg.items() if not str(k).startswith("_")}
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
            self._cfg_write_error = None
            return True
        except Exception as exc:  # noqa: BLE001
            self._cfg_write_error = f"{type(exc).__name__}: {exc}"
            return False

    # ---------------- onboarding / tray (delivery experience) ----------------
    def mark_onboarding_done(self) -> bool:
        """Persist gui.onboarding_done=True (a write failure is non-fatal)."""
        gui = self.cfg.get("gui")
        if not isinstance(gui, dict):
            gui = {}
            self.cfg["gui"] = gui
        gui["onboarding_done"] = True
        try:
            return bool(self._write_cfg())
        except Exception as exc:  # noqa: BLE001
            self._cfg_write_error = f"{type(exc).__name__}: {exc}"
            return False

    def show_onboarding(self, modal: bool = False):
        """Open (or reuse) the first-run wizard; returns the Toplevel or None."""
        win = getattr(self, "_onboarding_win", None)
        try:
            if win is not None and win.winfo_exists():
                win.deiconify()
                win.lift()
                try:
                    win.focus_set()
                except Exception:
                    pass
                return win
        except Exception:
            pass
        try:
            from .onboarding import OnboardingWizard
            win = OnboardingWizard(self, modal=modal)
        except Exception as exc:  # noqa: BLE001
            self._onboarding_win = None
            self.last_error = (str(exc), traceback.format_exc())
            try:
                self._msg_error("无法打开首次使用向导", f"{type(exc).__name__}: {exc}")
            except Exception:
                pass
            return None
        self._onboarding_win = win
        return win

    def maybe_show_onboarding(self, modal: bool = True):
        """Auto-show the wizard on first launch unless gui.onboarding_done is set."""
        gui = self.cfg.get("gui") if isinstance(self.cfg, dict) else None
        if isinstance(gui, dict) and gui.get("onboarding_done"):
            return None
        return self.show_onboarding(modal=modal)

    def _open_onboarding_from_settings(self):
        return self.show_onboarding(modal=False)

    def _refresh_env_summary(self) -> None:
        if not hasattr(self, "lbl_env_summary"):
            return
        try:
            from .onboarding import env_summary_text, safe_delivery_checks
            text = env_summary_text(safe_delivery_checks(self.cfg))
        except Exception as exc:  # noqa: BLE001
            text = f"环境检查暂不可用：{type(exc).__name__}: {exc}"
        try:
            self.lbl_env_summary.configure(text=text)
        except Exception:
            pass

    # ---------------- window close / tray (thread-safe callbacks) -------------
    def _on_close(self) -> None:
        """WM_DELETE_WINDOW: hide to tray while it is running, otherwise exit."""
        tray = getattr(self, "_tray", None)
        try:
            tray_active = bool(getattr(tray, "active", False))
        except Exception:
            tray_active = False
        if tray_active:
            try:
                self.root.withdraw()
            except Exception:
                pass
            try:
                if tray is not None and hasattr(tray, "notify"):
                    tray.notify("NetOps 仍在后台运行", "左键双击托盘图标可恢复主界面；右键托盘图标可退出程序。")
            except Exception:
                pass
            return
        self._exit_ui()

    def _restore_from_tray(self) -> None:
        """Tray "打开主界面" callback. Safe to call from the tray thread."""
        if threading.current_thread() is not threading.main_thread():
            try:
                self._tray_queue.put_nowait("show")
            except Exception:
                pass
            return
        self._restore_ui()

    def _restore_ui(self) -> None:
        root = self.root
        try:
            root.deiconify()
        except Exception:
            pass
        try:
            if str(root.state()) in ("iconic", "withdrawn"):
                root.state("normal")
        except Exception:
            pass
        try:
            root.lift()
        except Exception:
            pass
        try:
            root.focus_force()
        except Exception:
            pass
        try:
            self.show_page(getattr(self, "_current_page", "home") or "home")
        except Exception:
            pass

    def _exit_from_tray(self) -> None:
        """Tray "退出 NetOps" / settings 退出 callback. Safe off the Tk thread."""
        if threading.current_thread() is not threading.main_thread():
            try:
                self._tray_queue.put_nowait("exit")
            except Exception:
                pass
            return
        self._exit_ui()

    def _exit_ui(self) -> None:
        tray = getattr(self, "_tray", None)
        self._tray = None
        if tray is not None:
            try:
                tray.stop()
            except Exception:
                pass
        self._auto_ready = False
        try:
            self._schedule_auto_check()
        except Exception:
            pass
        try:
            self.root.destroy()
        except Exception:
            pass

    def _poll_tray_events(self) -> None:
        """Drain tray-originated commands on the Tk main thread."""
        if getattr(self, "_tray", None) is None:
            return
        try:
            while True:
                cmd = self._tray_queue.get_nowait()
                if cmd == "show":
                    self._restore_ui()
                elif cmd == "exit":
                    self._exit_ui()
                    return
        except queue.Empty:
            pass
        except Exception:
            pass
        try:
            self.root.after(120, self._poll_tray_events)
        except Exception:
            pass

    def _record(self, bundle: dict, decision: dict, trigger: str) -> tuple[str, str]:
        inc_id = new_incident_id()
        incident = {
            "schema": "netops.incident.v1", "id": inc_id, "ts": now_iso(), "trigger": trigger,
            "mode": "gui-readonly", "mutations": [], "evidence": bundle, "decision": decision,
            "extra": {},
        }
        inc_file = write_incident(self._logs_dir(), incident)
        append_audit(self._logs_dir(), {
            "ts": incident["ts"], "incident_id": inc_id, "trigger": trigger,
            "diagnosis": decision["diagnosis"], "confidence": decision["confidence"],
            "action": decision["action"], "requires_approval": decision["requires_approval"],
        })
        return inc_id, str(inc_file)

    def _confirm_execute(self, decision: dict, incident_id: str | None):
        """Explicit-confirm execution of allowlisted local actions (Phase 2)."""
        if not incident_id:
            return
        action = decision.get("action")
        params = decision.get("action_params") or {}
        msg = (f"即将执行动作：{action}\n诊断：{decision.get('diagnosis')}\n\n"
               f"动作参数：{json.dumps(params, ensure_ascii=False)}\n"
               f"回滚方式：{decision.get('rollback_plan', '')}\n\n"
               "程序会先备份、执行后自动验证，失败自动回滚。是否确认执行？")
        if not messagebox.askyesno("确认执行", msg, parent=self.root):
            return

        def work():
            from ..exec.executor import apply_decision
            logs = self._logs_dir()
            res = apply_decision(decision, confirm=True, cfg=self.cfg, logs_dir=logs)
            try:
                inc_file = logs / "incidents" / f"{incident_id}.json"
                if inc_file.exists():
                    inc = json.loads(inc_file.read_text(encoding="utf-8"))
                    inc["execution"] = res
                    try:  # lazy import: older deployments may lack the retest module
                        from ..retest import append_execution_event
                        append_execution_event(inc, "apply", res)
                    except Exception:
                        pass
                    inc_file.write_text(json.dumps(inc, ensure_ascii=False, indent=2), encoding="utf-8")
            except Exception:
                pass
            try:
                append_audit(logs, {
                    "ts": now_iso(), "incident_id": incident_id, "trigger": "gui-apply",
                    "diagnosis": decision.get("diagnosis"), "action": action,
                    "execution_status": res.get("status"), "requires_approval": False,
                })
            except Exception:
                pass
            return res

        def done(res: dict):
            verification = res.get("verification")
            detail = (f"状态：{res.get('status')}\n{res.get('detail', '')}\n"
                      f"备份文件：{res.get('backup_file') or '无'}\n"
                      f"验证结果：{json.dumps(verification, ensure_ascii=False) if verification else '无'}")
            if not getattr(self, "silent_errors", False):
                messagebox.showinfo("执行结果", detail, parent=self.root)
            self.status_lbl.configure(text=f"执行完成：{action} → {res.get('status')}")
            try:
                self.refresh_history()
            except Exception:
                pass

        self._run_bg(f"执行动作 {action}", work, done)


def main():
    _enable_dpi_awareness()
    root = tk.Tk()
    app = App(root)
    icon = _app_icon_path()
    try:
        if icon.exists():
            root.iconbitmap(str(icon))
    except Exception:
        pass
    # Optional Windows system tray (pywin32). Never required: without it closing
    # the window simply exits. Headless tests never call main().
    try:
        from .tray import TrayIcon, tray_supported
        if tray_supported():
            tray = TrayIcon(on_show=app._restore_from_tray, on_exit=app._exit_from_tray,
                            icon_path=str(icon) if icon.exists() else None)
            if tray.start():
                app._tray = tray
                app._show_tray_hint()
                root.after(120, app._poll_tray_events)
    except Exception:
        app._tray = None
    try:
        root.protocol("WM_DELETE_WINDOW", app._on_close)
    except Exception:
        pass
    try:
        root.after(300, app.maybe_show_onboarding)
    except Exception:
        pass
    root.mainloop()


if __name__ == "__main__":
    main()
