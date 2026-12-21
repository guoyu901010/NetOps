"""HOME page mixin for the NetOps tkinter app (one-click check + auto check)."""
from __future__ import annotations

import time

import tkinter as tk
from tkinter import filedialog, messagebox

from ..config import WORKSPACE
from .widgets import (
    BG, BORDER, CARD, FG, FONT, FONT_H, INFO, MUTED, SOFT,
    DecisionCard, ScrollFrame, _btn, _check, _entry,
)


class HomeMixin:
    """One-click diagnosis, scheduled auto check, and the home page widgets."""

    # ============================================================
    # HOME
    # ============================================================
    def _build_home(self):
        page = self._new_page("home", "一键体检", "勾选要检查的内容，点击开始。全程只读，不会修改任何网络设置。")

        box = tk.Frame(page, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        box.pack(fill="x", padx=26, pady=(4, 12))

        self.var_home_ep = tk.BooleanVar(value=True)
        self.var_home_dev = tk.BooleanVar(value=False)
        self.var_home_dev_path = tk.StringVar(value=str(WORKSPACE / "device_running_config.txt"))
        self.var_home_pcap = tk.BooleanVar(value=False)
        self.var_home_pcap_path = tk.StringVar(value="")

        r1 = tk.Frame(box, bg=CARD)
        r1.pack(fill="x", padx=16, pady=(14, 6))
        _check(r1, "本机网络（网卡 / 网关 / DNS / 代理 / 连通性）", self.var_home_ep).pack(side="left")

        r2 = tk.Frame(box, bg=CARD)
        r2.pack(fill="x", padx=16, pady=6)
        _check(r2, "交换机/路由器配置", self.var_home_dev).pack(side="left")
        _entry(r2, self.var_home_dev_path).pack(side="left", fill="x", expand=True, padx=(10, 8))
        _btn(r2, "浏览…", lambda: self._browse_file(self.var_home_dev_path, [("配置文件", "*.txt *.cfg *.conf *.log"), ("所有文件", "*.*")]), kind="ghost").pack(side="left")

        r3 = tk.Frame(box, bg=CARD)
        r3.pack(fill="x", padx=16, pady=(6, 8))
        _check(r3, "抓包文件", self.var_home_pcap).pack(side="left")
        _entry(r3, self.var_home_pcap_path).pack(side="left", fill="x", expand=True, padx=(10, 8))
        _btn(r3, "浏览…", lambda: self._browse_file(self.var_home_pcap_path, [("抓包文件", "*.pcap *.pcapng"), ("所有文件", "*.*")]), kind="ghost").pack(side="left")

        # scheduled check row
        r4 = tk.Frame(box, bg=CARD)
        r4.pack(fill="x", padx=16, pady=(0, 14))
        self.var_auto_enabled = tk.BooleanVar(value=self._auto_cfg_minutes > 0)
        self.var_auto_minutes = tk.IntVar(value=self._auto_cfg_minutes if self._auto_cfg_minutes > 0 else 30)
        self.var_auto_popup = tk.BooleanVar(value=self._auto_cfg_popup)
        _check(r4, "定时体检", self.var_auto_enabled).pack(side="left")
        tk.Label(r4, text="每", font=FONT, bg=CARD, fg=FG).pack(side="left", padx=(12, 4))
        self.spin_auto_minutes = tk.Spinbox(
            r4, from_=5, to=1440, textvariable=self.var_auto_minutes, width=6, bg=CARD, fg=FG,
            insertbackground=FG, buttonbackground=SOFT, relief="flat", highlightthickness=1,
            highlightbackground=BORDER, highlightcolor=INFO, font=FONT, justify="center",
            command=self._on_auto_settings_changed)
        self.spin_auto_minutes.pack(side="left")
        tk.Label(r4, text="分钟", font=FONT, bg=CARD, fg=FG).pack(side="left", padx=(4, 14))
        _check(r4, "发现异常时弹窗提醒", self.var_auto_popup).pack(side="left")
        self.lbl_auto_status = tk.Label(r4, text="", font=FONT, bg=CARD, fg=MUTED, anchor="w")
        self.lbl_auto_status.pack(side="left", padx=(14, 0))
        self.spin_auto_minutes.bind("<FocusOut>", self._on_auto_settings_changed)
        self.spin_auto_minutes.bind("<Return>", self._on_auto_settings_changed)
        self.var_auto_enabled.trace_add("write", self._on_auto_settings_changed)
        self.var_auto_popup.trace_add("write", self._on_auto_settings_changed)

        act = tk.Frame(page, bg=BG)
        act.pack(fill="x", padx=26, pady=(0, 10))
        self.home_btn = _btn(act, "开始体检", self.start_diagnose)
        self.home_btn.configure(font=FONT_H, padx=26, pady=10)
        self.home_btn.pack(side="left")
        self.home_meta = tk.Label(act, text="", font=FONT, bg=BG, fg=MUTED, anchor="w")
        self.home_meta.pack(side="left", padx=16)

        scroll = ScrollFrame(page)
        scroll.pack(fill="both", expand=True, padx=26, pady=(0, 16))
        self.home_card = DecisionCard(scroll.inner)
        self.home_card.pack(fill="x", pady=(0, 8))

    def _browse_file(self, var: tk.StringVar, types):
        p = filedialog.askopenfilename(parent=self.root, filetypes=types)
        if p:
            var.set(p)

    # ---------------- scheduled check ----------------
    def _auto_minutes(self) -> int:
        try:
            raw = int(self.var_auto_minutes.get())
        except Exception:
            raw = 30
        return max(5, min(1440, raw))

    def _auto_popup_on(self) -> bool:
        try:
            return bool(self.var_auto_popup.get())
        except Exception:
            return True

    def _on_auto_settings_changed(self, *_args):
        """Persist gui settings + reschedule (called from checkbox/spinbox bindings)."""
        if not self._auto_ready or self._auto_adjusting:
            return
        enabled = bool(self.var_auto_enabled.get())
        try:
            raw = int(self.var_auto_minutes.get())
        except Exception:
            raw = 30
        minutes = max(5, min(1440, raw))
        if raw != minutes:
            self._auto_adjusting = True
            try:
                self.var_auto_minutes.set(minutes)
            finally:
                self._auto_adjusting = False
        self.cfg.setdefault("gui", {})
        self.cfg["gui"]["auto_check_minutes"] = minutes if enabled else 0
        self.cfg["gui"]["auto_check_popup"] = bool(self.var_auto_popup.get())
        if not self._write_cfg():
            self.status_lbl.configure(text=f"定时体检设置保存失败：{self._cfg_write_error}")
        self._schedule_auto_check()

    def _refresh_auto_label(self, next_hm: str | None = None):
        if not hasattr(self, "lbl_auto_status"):
            return
        try:
            enabled = bool(self.var_auto_enabled.get())
        except Exception:
            enabled = False
        if not enabled:
            self.lbl_auto_status.configure(text="")
            return
        parts = []
        if self._auto_last:
            parts.append(f"上次自动体检：{self._auto_last[0]} 结论：{self._auto_last[1]}")
        else:
            parts.append("上次自动体检：尚未执行")
        if next_hm:
            parts.append(f"下次：{next_hm}")
        self.lbl_auto_status.configure(text="；".join(parts))

    def _schedule_auto_check(self):
        if self._auto_next_after_id is not None:
            try:
                self.root.after_cancel(self._auto_next_after_id)
            except Exception:
                pass
            self._auto_next_after_id = None
        if not self._auto_ready:
            return
        try:
            enabled = bool(self.var_auto_enabled.get())
        except Exception:
            enabled = False
        if not enabled:
            self._refresh_auto_label(None)
            return
        minutes = self._auto_minutes()
        next_ts = time.time() + minutes * 60
        self._auto_next_after_id = self.root.after(minutes * 60_000, self._auto_check_tick)
        self._refresh_auto_label(time.strftime("%H:%M", time.localtime(next_ts)))

    def _auto_check_tick(self):
        self._auto_next_after_id = None
        try:
            enabled = bool(self.var_auto_enabled.get())
        except Exception:
            enabled = False
        if not enabled:
            return
        if self._busy:
            # a task is already running: skip this round and wait for the next interval
            self._schedule_auto_check()
            return
        self._run_auto_check()

    def _run_auto_check(self):
        opts = self._home_options()
        if not (opts["do_ep"] or opts["do_dev"] or opts["do_pcap"]):
            self._schedule_auto_check()
            return
        self._auto_in_progress = True
        self._start_diagnosis(opts, trigger="gui-auto", on_done=self._on_auto_done, label="定时体检")

    def _on_auto_done(self, res: dict):
        self._auto_in_progress = False
        decision = res.get("decision") or {}
        diag = str(decision.get("diagnosis", "未知"))
        self._auto_last = (time.strftime("%H:%M"), diag)
        self._schedule_auto_check()
        if diag != "正常" and self._auto_popup_on() and not getattr(self, "silent_errors", False):
            try:
                self.root.bell()
            except Exception:
                pass
            advice = decision.get("advice") or []
            first = advice[0] if advice else ""
            messagebox.showwarning("定时体检发现异常", f"诊断结论：{diag}\n{first}", parent=self.root)

    def _on_auto_error(self, exc: Exception, _tb: str):
        self._auto_in_progress = False
        self._auto_last = (time.strftime("%H:%M"), f"执行失败（{type(exc).__name__}）")
        self._schedule_auto_check()

    # ---------------- one-click diagnosis ----------------
    def _home_options(self) -> dict:
        do_ep = bool(self.var_home_ep.get())
        dev_path = self.var_home_dev_path.get().strip()
        do_dev = bool(self.var_home_dev.get()) and bool(dev_path)
        pcap_path = self.var_home_pcap_path.get().strip()
        do_pcap = bool(self.var_home_pcap.get()) and bool(pcap_path)
        return {"do_ep": do_ep, "do_dev": do_dev, "dev_path": dev_path,
                "do_pcap": do_pcap, "pcap_path": pcap_path}

    def _start_diagnosis(self, opts: dict, *, trigger: str, on_done, label: str = "一键体检"):
        def work():
            try:
                from ..cli import _endpoint_failure_evidence
            except Exception:
                def _endpoint_failure_evidence(exc):
                    return {"schema": "netops.evidence.v2", "errors": [{"section": "endpoint.collect", "error": str(exc)}],
                            "link": {"adapters": []}, "network": {"default_routes": [], "gateway": {},
                                                                   "dns": {"servers": {}, "queries": {}}},
                            "proxy": {"wininet": {"enable": 0}, "ports": []}, "app": {"tcp": [], "https": []}}
            from ..collect import device as dv
            from ..collect import endpoint as ep
            from ..decide.engine import decide
            from ..pcap.analyzer import analyze_pcap

            cfg = self.cfg
            bundle: dict = {}
            extra: dict = {}
            if opts["do_ep"]:
                try:
                    bundle["endpoint"] = ep.collect(cfg)
                except Exception as exc:
                    bundle["endpoint"] = _endpoint_failure_evidence(exc)
            if opts["do_dev"]:
                try:
                    bundle["device"] = dv.collect_from_file(opts["dev_path"])
                except Exception as exc:
                    extra["device_error"] = str(exc)
            if opts["do_pcap"]:
                bundle["pcap"] = analyze_pcap(opts["pcap_path"])
            decision = decide(bundle, table_path=self._table_path())
            inc_id, inc_file = self._record(bundle, decision, trigger)
            return {"decision": decision, "incident_id": inc_id, "incident_file": inc_file, "extra": extra}

        def done(res):
            self._home_done = True
            self.home_card.show(res["decision"], res.get("incident_id"))
            self.home_meta.configure(text=f"记录 {res['incident_id']} · 已保存到「历史记录」")
            on_done(res)

        self._run_bg(label, work, done,
                     on_error=self._on_auto_error if trigger == "gui-auto" else None)

    def start_diagnose(self):
        opts = self._home_options()
        if not (opts["do_ep"] or opts["do_dev"] or opts["do_pcap"]):
            messagebox.showinfo("提示", "请至少勾选一项要检查的内容。", parent=self.root)
            return
        self._start_diagnosis(opts, trigger="gui-home", on_done=lambda _res: None, label="一键体检")

