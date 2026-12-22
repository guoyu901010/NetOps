"""PCAP page mixin for the NetOps tkinter app (offline analysis + live capture)."""
from __future__ import annotations

import math
import threading
import time
import traceback
from pathlib import Path

import tkinter as tk
from tkinter import messagebox, ttk

from ..config import DEFAULTS as CONFIG_DEFAULTS
from . import presenters
from .widgets import (
    BG, BORDER, CARD, FG, FONT, FONT_B, FONT_BIG, FONT_H, FONT_MONO, INFO, MUTED,
    DecisionCard, ScrollFrame, _btn, _entry,
)


class PcapMixin:
    """pcap/pcapng analysis, live capture, Npcap guidance and conversation detail."""

    # ============================================================
    # PCAP
    # ============================================================
    def _build_pcap(self):
        page = self._new_page("pcap", "抓包分析", "分析已有 pcap/pcapng 抓包文件，或选择网卡实时抓包后自动分析。")

        # offline analysis
        box = tk.Frame(page, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        box.pack(fill="x", padx=26, pady=(4, 10))
        self.var_pcap_file = tk.StringVar(value="")
        self.var_pcap_target = tk.StringVar(value="")
        pcap_cfg = self.cfg.get("pcap") if isinstance(getattr(self, "cfg", None), dict) else None
        pcap_cfg = pcap_cfg if isinstance(pcap_cfg, dict) else {}
        pcap_defaults = CONFIG_DEFAULTS["pcap"]
        self.var_pcap_dns_slow_ms = tk.StringVar(
            value=str(pcap_cfg.get("dns_slow_ms", pcap_defaults["dns_slow_ms"])))
        self.var_pcap_tcp_slow_ms = tk.StringVar(
            value=str(pcap_cfg.get("tcp_slow_ms", pcap_defaults["tcp_slow_ms"])))
        self.var_pcap_raw_auto_min_bytes = tk.StringVar(
            value=str(pcap_cfg.get("raw_auto_min_bytes", pcap_defaults["raw_auto_min_bytes"])))
        r1 = tk.Frame(box, bg=CARD)
        r1.pack(fill="x", padx=16, pady=(14, 6))
        tk.Label(r1, text="抓包文件：", font=FONT, bg=CARD, fg=FG).pack(side="left")
        _entry(r1, self.var_pcap_file).pack(side="left", fill="x", expand=True, padx=(6, 8))
        _btn(r1, "浏览…", lambda: self._browse_file(self.var_pcap_file, [("抓包文件", "*.pcap *.pcapng"), ("所有文件", "*.*")]), kind="ghost").pack(side="left", padx=(0, 8))
        r2 = tk.Frame(box, bg=CARD)
        r2.pack(fill="x", padx=16, pady=(0, 8))
        tk.Label(r2, text="目标过滤（可留空）：", font=FONT, bg=CARD, fg=FG).pack(side="left")
        _entry(r2, self.var_pcap_target, width=30).pack(side="left", padx=(6, 6))
        tk.Label(r2, text="例如 1.2.3.4 或 1.2.3.4:443", font=FONT, bg=CARD, fg=MUTED).pack(side="left", padx=(0, 12))
        _btn(r2, "开始分析", self.run_pcap_file, kind="info").pack(side="left")
        rt = tk.Frame(box, bg=CARD)
        rt.pack(fill="x", padx=16, pady=(0, 4))
        tk.Label(rt, text="DNS 慢查询阈值(ms)：", font=FONT, bg=CARD, fg=FG).pack(side="left")
        _entry(rt, self.var_pcap_dns_slow_ms, width=7).pack(side="left", padx=(4, 10))
        tk.Label(rt, text="TCP 建连慢阈值(ms)：", font=FONT, bg=CARD, fg=FG).pack(side="left")
        _entry(rt, self.var_pcap_tcp_slow_ms, width=7).pack(side="left", padx=(4, 10))
        tk.Label(rt, text="raw 快速路径最小字节：", font=FONT, bg=CARD, fg=FG).pack(side="left")
        _entry(rt, self.var_pcap_raw_auto_min_bytes, width=10).pack(side="left", padx=(4, 10))
        tk.Label(box, text="阈值仅本次运行生效（默认取 config.json 的 pcap 段 / 内置默认值，不写回配置文件）。",
                 font=("Microsoft YaHei UI", 9), bg=CARD, fg=MUTED, anchor="w").pack(fill="x", padx=16, pady=(0, 14))

        # live capture
        box2 = tk.Frame(page, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        box2.pack(fill="x", padx=26, pady=(0, 10))
        self.var_iface = tk.StringVar(value="")
        self.var_bpf = tk.StringVar(value="")
        self.var_duration = tk.StringVar(value="8")
        r3 = tk.Frame(box2, bg=CARD)
        r3.pack(fill="x", padx=16, pady=14)
        tk.Label(r3, text="实时抓包  网卡：", font=FONT, bg=CARD, fg=FG).pack(side="left")
        self.iface_box = ttk.Combobox(r3, textvariable=self.var_iface, state="readonly", width=22, font=FONT)
        self.iface_box.pack(side="left", padx=(6, 10))
        tk.Label(r3, text="过滤条件：", font=FONT, bg=CARD, fg=FG).pack(side="left")
        _entry(r3, self.var_bpf, width=24).pack(side="left", padx=(6, 10))
        tk.Label(r3, text="时长(秒)：", font=FONT, bg=CARD, fg=FG).pack(side="left")
        tk.Entry(r3, textvariable=self.var_duration, width=5, bg=CARD, fg=FG, insertbackground=FG,
                 relief="flat", highlightthickness=1, highlightbackground=BORDER, font=FONT).pack(side="left", padx=(6, 10))
        self.capture_btn = _btn(r3, "开始抓包并分析", self.run_capture, kind="info")
        self.capture_btn.pack(side="left")
        self.stop_capture_btn = _btn(r3, "停止抓包", self.stop_capture, kind="danger")
        self.stop_capture_btn.configure(state="disabled")
        self.stop_capture_btn.pack(side="left", padx=(8, 0))
        _btn(r3, "刷新网卡", self._refresh_ifaces, kind="ghost").pack(side="left", padx=8)
        hint_row = tk.Frame(box2, bg=CARD)
        hint_row.pack(fill="x", padx=16, pady=(0, 10))
        tk.Label(hint_row, text="提示：抓包期间请刷新网页或访问目标服务以产生流量；分析特定服务器时建议在「目标过滤」填入 IP/端口，可减少无关告警。过滤条件使用 BPF 语法（如 tcp port 443、host 1.2.3.4）。",
                 font=("Microsoft YaHei UI", 9), bg=CARD, fg=MUTED, anchor="w", justify="left",
                 wraplength=690).pack(side="left", fill="x", expand=True)
        self.btn_npcap_help = _btn(hint_row, "Npcap 安装指引", self._show_npcap_help, kind="ghost")
        self.btn_npcap_help.pack(side="right", padx=(12, 0))

        # --- everything below the controls lives in ONE scroll area so the
        # mouse wheel works anywhere and long texts are never clipped ---
        self.pcap_scroll = ScrollFrame(page)
        self.pcap_scroll.pack(fill="both", expand=True, padx=26, pady=(0, 16))
        inner = self.pcap_scroll.inner

        tiles = tk.Frame(inner, bg=BG)
        tiles.pack(fill="x", pady=(0, 8))
        self.pcap_tiles = {}
        for key, label in (("packets", "数据包"), ("duration", "时长"), ("convs", "会话"),
                           ("dns", "DNS 查询/响应"), ("experts", "异常发现")):
            t = tk.Frame(tiles, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
            t.pack(side="left", padx=(0, 10), ipadx=10, ipady=6)
            v = tk.Label(t, text="-", font=FONT_BIG, bg=CARD, fg=FG)
            v.pack()
            tk.Label(t, text=label, font=("Microsoft YaHei UI", 9), bg=CARD, fg=MUTED).pack()
            self.pcap_tiles[key] = v

        # 质量指标：DNS 响应耗时 / TCP 建连 RTT / 慢流 Top（旧证据缺字段时显示占位）
        self.pcap_metrics_wrap = tk.Frame(inner, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        self.pcap_metrics_title = tk.Label(self.pcap_metrics_wrap, text="质量指标", font=FONT_B, bg=CARD,
                                           fg=FG, anchor="w")
        self.pcap_metrics_title.pack(fill="x", padx=12, pady=(8, 2))
        self.pcap_metrics_lbl = tk.Label(self.pcap_metrics_wrap, text="—", font=FONT, bg=CARD, fg=FG,
                                         anchor="w", justify="left", wraplength=900)
        self.pcap_metrics_lbl.pack(fill="x", padx=12, pady=(0, 8))
        self.pcap_metrics_wrap.pack(fill="x", pady=(0, 8))

        # 异常发现：wrapped cards (full summary text, no column clipping)
        self.pcap_experts_wrap = tk.Frame(inner, bg=BG)
        self.pcap_experts_title = tk.Label(self.pcap_experts_wrap, text="异常发现", font=FONT_B, bg=BG,
                                           fg=MUTED, anchor="w")
        self.pcap_experts_title.pack(fill="x", pady=(0, 4))
        self.pcap_experts_box = tk.Frame(self.pcap_experts_wrap, bg=BG)
        self.pcap_experts_box.pack(fill="x")
        self.pcap_experts_wrap.pack(fill="x", pady=(0, 8))

        # 会话列表：clickable wrapped rows
        self.pcap_conv_wrap = tk.Frame(inner, bg=BG)
        self.pcap_conv_title = tk.Label(self.pcap_conv_wrap, text="会话列表", font=FONT_B, bg=BG,
                                        fg=MUTED, anchor="w")
        self.pcap_conv_title.pack(fill="x", pady=(0, 4))
        self.pcap_conv_box = tk.Frame(self.pcap_conv_wrap, bg=BG)
        self.pcap_conv_box.pack(fill="x")
        tk.Label(self.pcap_conv_wrap, text="提示：点击任意会话行可查看该会话的端点、DNS 记录、相关异常、帧列表（前 100 帧）与 TCP 流重组摘要；点击上方异常卡片可跳转到对应会话（汇总类异常会提示流信息）。",
                 font=("Microsoft YaHei UI", 9), bg=BG, fg=MUTED, anchor="w").pack(fill="x", pady=(2, 0))
        self.pcap_conv_wrap.pack(fill="x", pady=(0, 8))

        self.pcap_card = DecisionCard(inner)
        self.pcap_card.pack(fill="x")
        self.pcap_expert_items: list[dict] = []
        self.pcap_conv_items: list[dict] = []

    def _refresh_ifaces(self):
        self._ifaces_loaded = True
        try:
            from ..capture.live import list_interfaces
            names = [i.get("name") for i in list_interfaces() if i.get("name")]
        except Exception:
            names = []
        self.iface_box.configure(values=names)
        if names and not self.var_iface.get():
            preferred = next((n for n in names if n == "WLAN"), None) or names[0]
            self.var_iface.set(preferred)

    # ---------------- Npcap guidance window ----------------
    def _show_npcap_help(self):
        """Non-blocking Npcap installation guidance (reuses the open window)."""
        from .onboarding import safe_detect_npcap, safe_npcap_guidance

        win = getattr(self, "_npcap_help_win", None)
        if win is not None:
            try:
                if win.winfo_exists():
                    self._refresh_npcap_help()
                    win.deiconify()
                    win.lift()
                    return win
            except Exception:
                pass
            self._npcap_help_win = None
            self._npcap_help_txt = None

        try:
            win = tk.Toplevel(self.root)
        except Exception as exc:  # noqa: BLE001
            self.last_error = (str(exc), traceback.format_exc())
            self._msg_error("无法打开 Npcap 安装指引", f"{type(exc).__name__}: {exc}")
            return None
        self._npcap_help_win = win
        win.title("Npcap 安装指引")
        win.geometry("720x560")
        win.minsize(560, 420)
        win.configure(bg=BG)
        win.protocol("WM_DELETE_WINDOW", lambda w=win: self._close_npcap_help(w))

        head = tk.Frame(win, bg=BG)
        head.pack(fill="x", padx=18, pady=(14, 6))
        tk.Label(head, text="Npcap 安装指引", font=FONT_H, bg=BG, fg=FG, anchor="w").pack(anchor="w")
        tk.Label(head, text="Npcap 仅用于实时抓包；未安装不影响一键体检、配置分析、SSH/SNMP 采集与离线 pcap 分析。",
                 font=FONT, bg=BG, fg=MUTED, anchor="w", justify="left", wraplength=660).pack(anchor="w", pady=(2, 0))

        body = tk.Frame(win, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        body.pack(fill="both", expand=True, padx=18, pady=(4, 10))
        txt = tk.Text(body, bg=CARD, fg=FG, font=FONT, wrap="word", bd=0, highlightthickness=0,
                      padx=12, pady=10, insertbackground=FG)
        vsb = ttk.Scrollbar(body, orient="vertical", command=txt.yview)
        txt.configure(yscrollcommand=vsb.set)
        txt.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        info = safe_detect_npcap()
        self._npcap_help_info = info if isinstance(info, dict) else {}
        txt.insert("1.0", safe_npcap_guidance(self._npcap_help_info))
        txt.configure(state="disabled")
        self._npcap_help_txt = txt

        foot = tk.Frame(win, bg=BG)
        foot.pack(fill="x", padx=18, pady=(0, 14))
        self._npcap_help_lbl_status = tk.Label(foot, text="", font=FONT, bg=BG, fg=MUTED, anchor="w")
        self._npcap_help_lbl_status.pack(side="left", fill="x", expand=True)
        self._npcap_help_btn_close = _btn(foot, "关闭", lambda: self._close_npcap_help(win), kind="ghost")
        self._npcap_help_btn_close.pack(side="right")
        self._npcap_help_btn_download = _btn(foot, "打开下载页", self._download_npcap_from_help, kind="info")
        self._npcap_help_btn_download.pack(side="right", padx=(0, 6))
        self._npcap_help_btn_recheck = _btn(foot, "重新检测", self._refresh_npcap_help, kind="ghost")
        self._npcap_help_btn_recheck.pack(side="right", padx=(0, 6))
        self._update_npcap_help_status(self._npcap_help_info)
        return win

    def _update_npcap_help_status(self, info) -> None:
        lbl = getattr(self, "_npcap_help_lbl_status", None)
        if lbl is None:
            return
        try:
            info = info if isinstance(info, dict) else {}
            if info.get("installed"):
                ver = info.get("version")
                text = "当前状态：已安装 Npcap" + (f"（版本 {ver}）" if ver else "")
                lbl.configure(text=text, fg="#3fb950")
            else:
                lbl.configure(text="当前状态：未检测到 Npcap", fg="#d29922")
        except Exception:
            pass

    def _refresh_npcap_help(self):
        """Re-detect Npcap and refresh the guidance window contents."""
        from .onboarding import safe_detect_npcap, safe_npcap_guidance
        info = safe_detect_npcap()
        self._npcap_help_info = info if isinstance(info, dict) else {}
        try:
            txt = getattr(self, "_npcap_help_txt", None)
            if txt is not None and txt.winfo_exists():
                txt.configure(state="normal")
                txt.delete("1.0", "end")
                txt.insert("1.0", safe_npcap_guidance(self._npcap_help_info))
                txt.configure(state="disabled")
        except Exception:
            pass
        self._update_npcap_help_status(self._npcap_help_info)
        return self._npcap_help_info

    def _download_npcap_from_help(self):
        from .onboarding import safe_open_npcap_download
        try:
            ok = bool(safe_open_npcap_download())
        except Exception:
            ok = False
        try:
            lbl = getattr(self, "_npcap_help_lbl_status", None)
            if lbl is not None:
                if ok:
                    lbl.configure(text="已请求打开默认浏览器：https://npcap.com/#download", fg="#3fb950")
                else:
                    lbl.configure(text="无法自动打开浏览器，请手动访问：https://npcap.com/#download", fg="#d29922")
        except Exception:
            pass
        return ok

    def _close_npcap_help(self, win=None) -> None:
        target = win if win is not None else getattr(self, "_npcap_help_win", None)
        if target is not None:
            try:
                if target.winfo_exists():
                    target.destroy()
            except Exception:
                pass
        if target is None or getattr(self, "_npcap_help_win", None) is target:
            self._npcap_help_win = None
            self._npcap_help_txt = None
            self._npcap_help_info = None
            for attr in ("_npcap_help_lbl_status", "_npcap_help_btn_download", "_npcap_help_btn_recheck", "_npcap_help_btn_close"):
                try:
                    delattr(self, attr)
                except Exception:
                    pass

    def _pcap_done(self, ev: dict, decision: dict, note: str = "", incident_id: str | None = None):
        self._raw_json["pcap"] = ev
        self._pcap_convs = list(ev.get("conversations") or [])
        for key, val in presenters.pcap_tile_values(ev).items():
            lbl = self.pcap_tiles.get(key)
            if lbl is None:
                continue
            if val.get("color"):
                lbl.configure(text=val["text"], fg=val["color"])
            else:
                lbl.configure(text=val["text"], fg=FG)
        try:
            metrics_text = presenters.pcap_metrics_text(ev)
        except Exception:
            metrics_text = ""
        self.pcap_metrics_lbl.configure(text=metrics_text or "—")
        self._render_pcap_experts(ev)
        self._render_pcap_convs(ev)
        self.pcap_card.show(decision, incident_id)
        if note:
            self.status_lbl.configure(text=note)
        try:
            self.pcap_scroll.scroll_to_top()
            self.root.after(50, self.pcap_scroll._update_scrollregion)
        except Exception:
            pass

    def _render_pcap_experts(self, ev: dict):
        """专家发现 rendered as wrapped cards (full text, no column clipping)."""
        for w in self.pcap_experts_box.winfo_children():
            w.destroy()
        self.pcap_expert_items = []
        experts = ev.get("experts") or []
        colors = {"error": "#f85149", "warning": "#d29922", "note": "#8b949e"}
        self.pcap_experts_title.configure(text=f"异常发现（{len(experts)}）" if experts else "异常发现（无）")
        if not experts:
            card = tk.Frame(self.pcap_experts_box, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
            card.pack(fill="x")
            tk.Label(card, text="✔ 未发现异常特征", font=FONT_B, bg=CARD, fg="#3fb950",
                     anchor="w", padx=12, pady=8).pack(fill="x")
            return
        for i, e in enumerate(experts[:200]):
            sev = str(e.get("severity") or "note")
            sev_zh = presenters.SEV_ZH.get(sev, sev)
            code = str(e.get("code") or "")
            summary = str(e.get("summary") or "")
            flow = str(e.get("flow") or "")
            anchor = presenters.pcap_expert_anchor(e)
            conv_index = presenters.pcap_expert_click_target(ev, e)
            self.pcap_expert_items.append({"severity": sev_zh, "tag": sev, "code": code,
                                           "summary": summary, "flow": flow,
                                           "frame": e.get("frame"), "ts": e.get("ts"),
                                           "anchor": anchor, "conv_index": conv_index})
            color = colors.get(sev, FG)
            card = tk.Frame(self.pcap_experts_box, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
            card.pack(fill="x", pady=(0, 4))
            tk.Label(card, text=sev_zh, font=FONT_B, bg=CARD, fg=color, anchor="nw", width=4,
                     padx=8, pady=7).pack(side="left", anchor="nw")
            body = tk.Frame(card, bg=CARD)
            body.pack(side="left", fill="x", expand=True, padx=(0, 10), pady=(6, 6))
            tk.Label(body, text=code, font=FONT_MONO, bg=CARD, fg=MUTED, anchor="w").pack(fill="x")
            if anchor:
                tk.Label(body, text=anchor, font=("Microsoft YaHei UI", 9), bg=CARD, fg=MUTED,
                         anchor="w").pack(fill="x", pady=(1, 0))
            tk.Label(body, text=summary, font=FONT, bg=CARD, fg=FG, anchor="w", justify="left",
                     wraplength=700).pack(fill="x", pady=(2, 0))
            if flow:
                tk.Label(body, text="流：" + flow, font=FONT, bg=CARD, fg=MUTED, anchor="w",
                         justify="left", wraplength=700).pack(fill="x", pady=(1, 0))
            self._bind_pcap_expert_click(card, i, clickable=conv_index is not None)

    def _bind_pcap_expert_click(self, widget, index: int, clickable: bool = False):
        """Bind a left click on an expert card and every child widget to the handler."""
        try:
            widget.bind("<Button-1>", lambda _e, i=index: self._on_pcap_expert_click(i))
        except Exception:
            pass
        if clickable:
            try:
                widget.configure(cursor="hand2")
            except Exception:
                pass
        for child in widget.winfo_children():
            self._bind_pcap_expert_click(child, index, clickable)

    def _render_pcap_convs(self, ev: dict):
        """Top conversations as clickable wrapped rows (full endpoints visible)."""
        for w in self.pcap_conv_box.winfo_children():
            w.destroy()
        self.pcap_conv_items = []
        convs = ev.get("conversations") or []
        rows = presenters.pcap_conv_rows(ev, limit=10)
        self.pcap_conv_title.configure(
            text=f"会话列表（共 {len(convs)} 条，显示前 {len(rows)} 条）" if convs else "会话列表（无）")
        if not rows:
            card = tk.Frame(self.pcap_conv_box, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
            card.pack(fill="x")
            tk.Label(card, text="（没有捕获到会话）", font=FONT, bg=CARD, fg=MUTED,
                     anchor="w", padx=12, pady=8).pack(fill="x")
            return
        for idx, vals in enumerate(rows):
            proto, a, b, pkts, nbytes = vals
            self.pcap_conv_items.append({"proto": str(proto), "a": str(a), "b": str(b),
                                         "packets": pkts, "bytes": nbytes})
            row = tk.Frame(self.pcap_conv_box, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
            row.pack(fill="x", pady=(0, 4))
            top = tk.Frame(row, bg=CARD)
            top.pack(fill="x", padx=10, pady=(6, 0))
            lbl_proto = tk.Label(top, text=str(proto).upper(), font=FONT_B, bg=CARD, fg=INFO,
                                 width=5, anchor="w")
            lbl_proto.pack(side="left")
            lbl_cnt = tk.Label(top, text=f"{pkts} 包 · {nbytes} 字节", font=FONT, bg=CARD, fg=MUTED,
                               anchor="e")
            lbl_cnt.pack(side="right")
            lbl_ep = tk.Label(row, text=f"{a}  ⇄  {b}", font=FONT, bg=CARD, fg=FG, anchor="w",
                              justify="left", wraplength=740)
            lbl_ep.pack(fill="x", padx=10, pady=(2, 6))
            for w in (row, top, lbl_proto, lbl_cnt, lbl_ep):
                w.bind("<Button-1>", lambda _e, i=idx: self._show_conv_detail(i))
                try:
                    w.configure(cursor="hand2")
                except Exception:
                    pass

    # ---------------- conversation drill-down ----------------
    def _on_pcap_expert_click(self, index: int):
        """Expert-card click: highlight the matching conversation and open its detail."""
        if not isinstance(index, int) or isinstance(index, bool) or index < 0 or index >= len(self.pcap_expert_items):
            return None
        item = self.pcap_expert_items[index] or {}
        conv_index = item.get("conv_index")
        if conv_index is None:
            self._msg_info("定位", "该异常为汇总类发现，没有唯一对应的会话；请查看卡片中的流信息。")
            return None
        try:
            conv_index = int(conv_index)
        except (TypeError, ValueError):
            self._msg_info("定位", "该异常为汇总类发现，没有唯一对应的会话；请查看卡片中的流信息。")
            return None
        cards = self.pcap_conv_box.winfo_children()
        if 0 <= conv_index < len(cards):
            card = cards[conv_index]
            try:
                card.configure(highlightbackground="#58a6ff")
            except Exception:
                pass

            def _restore_conv_highlight(c=card):
                try:
                    if c.winfo_exists():
                        c.configure(highlightbackground=BORDER)
                except Exception:
                    pass

            try:
                self.root.after(1500, _restore_conv_highlight)
            except Exception:
                pass
        return self._show_conv_detail(conv_index)

    def _show_conv_detail(self, idx: int):
        convs = self._pcap_convs or ((self._raw_json.get("pcap") or {}).get("conversations") or [])
        if idx < 0 or idx >= len(convs):
            return None
        ev = self._raw_json.get("pcap") or {}
        conv = convs[idx]
        text = presenters.conv_detail_text(ev, conv)
        win = tk.Toplevel(self.root)
        self._conv_window = win
        eps = conv.get("endpoints") or []
        head_ep = eps[0] if eps else ""
        win.title(f"会话详情 · {conv.get('proto', '')} {head_ep}".strip())
        win.geometry("880x600")
        win.configure(bg=BG)
        tk.Label(win, text=f"会话详情 · {conv.get('proto', '')}  {' <-> '.join(str(e) for e in eps[:2])}",
                 font=FONT_H, bg=BG, fg=FG, anchor="w").pack(fill="x", padx=14, pady=(12, 6))
        wrap = tk.Frame(win, bg=BG)
        wrap.pack(fill="both", expand=True, padx=14, pady=(0, 12))
        txt = tk.Text(wrap, bg=CARD, fg=FG, font=FONT_MONO, bd=0, wrap="word", padx=12, pady=10,
                      insertbackground=FG, highlightthickness=1, highlightbackground=BORDER)
        vsb = ttk.Scrollbar(wrap, orient="vertical", command=txt.yview)
        txt.configure(yscrollcommand=vsb.set)
        txt.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        txt.insert("1.0", text)
        txt.configure(state="disabled")
        win.bind("<Escape>", lambda _e: win.destroy())
        return win

    def run_pcap_file(self):
        thresholds = self._pcap_threshold_options()
        if thresholds is None:
            return
        path = self.var_pcap_file.get().strip()
        if not path or not Path(path).exists():
            messagebox.showinfo("提示", "请选择存在的抓包文件（.pcap / .pcapng）。", parent=self.root)
            return
        target = self.var_pcap_target.get().strip() or None

        def work():
            from ..decide.engine import decide
            from ..pcap.analyzer import analyze_pcap
            ev = analyze_pcap(path, target=target, **thresholds)
            decision = decide(ev, table_path=self._table_path())
            inc_id, _ = self._record({"pcap": ev}, decision, "gui-pcap-file")
            return {"ev": ev, "decision": decision, "incident_id": inc_id}

        def done(res):
            self._pcap_done(res["ev"], res["decision"], note=f"分析完成 · 记录 {res['incident_id']}",
                            incident_id=res.get("incident_id"))

        self._run_bg("抓包文件分析", work, done)

    def _pcap_threshold_options(self):
        """Read and validate the pcap tuning inputs on the Tk main thread.

        Returns the ``dns_slow_ms`` / ``tcp_slow_ms`` / ``raw_auto_min_bytes``
        keyword arguments for ``analyze_pcap``, or ``None`` after reporting
        invalid input so callers abort before starting a capture/analysis.
        """
        fields = (
            ("var_pcap_dns_slow_ms", "dns_slow_ms", "DNS 慢查询阈值(ms)", False),
            ("var_pcap_tcp_slow_ms", "tcp_slow_ms", "TCP 建连慢阈值(ms)", False),
            ("var_pcap_raw_auto_min_bytes", "raw_auto_min_bytes", "raw 快速路径最小字节", True),
        )
        options: dict[str, int | float] = {}
        for var_name, key, label, whole in fields:
            try:
                raw = str(getattr(self, var_name).get()).strip()
            except (AttributeError, tk.TclError):
                raw = ""
            value: int | float | None = None
            try:
                if not raw:
                    raise ValueError
                if whole:
                    num = float(raw)
                    if math.isfinite(num) and num > 0 and num.is_integer():
                        value = int(num)
                else:
                    try:
                        value = int(raw, 10)
                    except ValueError:
                        num = float(raw)
                        if math.isfinite(num) and num > 0:
                            value = num
                    else:
                        if value <= 0:
                            value = None
            except (TypeError, ValueError, OverflowError):
                value = None
            if value is None:
                msg = (f"{label}无效（当前：{raw or '空'}）：请填写大于 0 的"
                       f"{'整数' if whole else '数字'}。")
                self.last_error = (msg, "")
                if not getattr(self, "silent_errors", False):
                    messagebox.showinfo("提示", msg, parent=self.root)
                return None
            options[key] = value
        return options

    def _finish_capture_ui(self):
        self._capture_stop = None
        try:
            self.stop_capture_btn.configure(state="disabled")
        except Exception:
            pass

    def stop_capture(self):
        ev = self._capture_stop
        if ev is not None and not ev.is_set():
            ev.set()
            self.status_lbl.configure(text="正在停止抓包，等待已抓到的数据包写入…")
            try:
                self.stop_capture_btn.configure(state="disabled")
            except Exception:
                pass

    def run_capture(self):
        thresholds = self._pcap_threshold_options()
        if thresholds is None:
            return
        try:
            duration = max(1, min(60, int(self.var_duration.get())))
        except ValueError:
            messagebox.showinfo("提示", "时长请填写 1-60 的整数秒。", parent=self.root)
            return
        iface = self.var_iface.get() or None
        bpf = self.var_bpf.get().strip()

        try:
            from ..capture import live
            ok, filter_err = live.validate_filter(bpf, iface=iface)
        except Exception:
            ok, filter_err = True, ""
        if not ok:
            msg = (f"过滤条件（BPF）无法解析：\n{filter_err}\n\n"
                   "请检查语法后重试，例如：tcp port 443、host 1.2.3.4、udp port 53。")
            self.last_error = (f"过滤条件无效：{filter_err}", "")
            if not getattr(self, "silent_errors", False):
                messagebox.showinfo("过滤条件无效", msg, parent=self.root)
            return
        if self._busy:
            messagebox.showinfo("请稍候", "已有任务正在运行，请等待完成。", parent=self.root)
            return

        stop_event = threading.Event()
        self._capture_stop = stop_event
        self.stop_capture_btn.configure(state="normal")

        def work():
            from ..capture import live
            from ..decide.engine import decide
            from ..pcap.analyzer import analyze_pcap
            out = str(self._logs_dir() / "pcap" / f"gui-{time.strftime('%Y%m%d-%H%M%S')}.pcapng")
            cap = live.capture(iface=iface, bpf=bpf, count=20000, timeout=duration, snaplen=256,
                               out_path=out, stop_event=stop_event)
            if not cap.get("ok"):
                err = cap.get("error")
                if err == "needs_admin":
                    raise RuntimeError("抓包需要管理员权限。请右键以管理员身份运行本程序后再试。")
                if err == "driver_unavailable":
                    raise RuntimeError("实时抓包需要 Npcap 驱动。请先安装 Npcap（https://npcap.com，免费），"
                                       "安装后重开本程序；其它功能（配置分析、离线抓包分析、体检）不受影响。")
                if err == "scapy_unavailable":
                    raise RuntimeError(f"抓包组件不可用：{cap.get('detail', '')}")
                raise RuntimeError(f"抓包失败：{err} {cap.get('detail', '')}")
            if int(cap.get("packets") or 0) == 0:
                if cap.get("stopped"):
                    raise RuntimeError(
                        f"抓包已停止，但在 {duration} 秒内没有抓到任何数据包：请确认网卡选择正确（当前：{iface or '默认'}）、"
                        "过滤条件不要过严，并在抓包期间访问网络（如刷新网页）后重试。"
                    )
                raise RuntimeError(
                    f"{duration} 秒内没有抓到任何数据包：请确认网卡选择正确（当前：{iface or '默认'}）、"
                    "过滤条件不要过严，并在抓包期间访问网络（如刷新网页）后重试。"
                )
            ev = analyze_pcap(cap["out"], target=None, **thresholds)
            decision = decide(ev, table_path=self._table_path())
            inc_id, _ = self._record({"pcap": ev, "capture": cap}, decision, "gui-capture")
            return {"ev": ev, "decision": decision, "incident_id": inc_id, "cap": cap}

        def done(res):
            self._finish_capture_ui()
            cap = res["cap"]
            if cap.get("stopped"):
                note = f"抓包已停止：{cap.get('packets')} 个包 → {cap.get('out')}"
            else:
                note = f"抓包完成：{cap.get('packets')} 个包 → {cap.get('out')}"
            self.var_pcap_file.set(cap.get("out", ""))
            self._pcap_done(res["ev"], res["decision"], note=note, incident_id=res.get("incident_id"))

        def on_error(_exc, _tb):
            self._finish_capture_ui()

        self._countdown_left = duration

        def tick():
            if (self._busy and self._countdown_left > 0 and self._capture_stop is not None
                    and not self._capture_stop.is_set()):
                self.status_lbl.configure(
                    text=f"正在抓包：网卡 {iface or '默认'}，剩余约 {self._countdown_left} 秒（请保持网络访问以产生流量）…")
                self._countdown_left -= 1
                self.root.after(1000, tick)

        self.root.after(300, tick)
        self._run_bg(f"实时抓包（{duration} 秒）", work, done, on_error=on_error)
