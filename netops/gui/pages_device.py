"""DEVICE page mixin for the NetOps tkinter app (switch/router config analysis)."""
from __future__ import annotations

import inspect
import math
import queue
import threading
from pathlib import Path

import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from ..config import WORKSPACE, resolve_path
from . import presenters
from .widgets import (
    BG, BORDER, CARD, FG, FONT, FONT_B, MUTED,
    DecisionCard, ScrollFrame, _btn, _entry,
)


class DeviceMixin:
    """Offline/online device configuration analysis (single + batch)."""

    # ============================================================
    # DEVICE
    # ============================================================
    def _build_device(self):
        page = self._new_page("device", "交换机 / 路由器配置", "选择设备导出的配置文件（自动识别厂家）。支持：华为 VRP、H3C Comware、思科 IOS/IOS-XE、锐捷 RGOS、中兴 ZXROS、Juniper Junos(set)；检查端口、VLAN/Trunk、STP 与三层路由配置，并做合规检查（Telnet / SNMP 明文团体名 / HTTP 明文管理 / 明文口令 / 口令策略 / 默认管理 VLAN / Trunk 放通范围 / BPDU 防护）。可一次选择多个文件批量分析；规划基线可选单个文件或目录（目录内多份基线按设备名自动匹配）。")
        box = tk.Frame(page, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        box.pack(fill="x", padx=26, pady=(4, 10))
        self.var_dev_path = tk.StringVar(value=str(WORKSPACE / "device_running_config.txt"))
        self.var_dev_intent = tk.StringVar(value="")
        r = tk.Frame(box, bg=CARD)
        r.pack(fill="x", padx=16, pady=(14, 6))
        tk.Label(r, text="配置文件：", font=FONT, bg=CARD, fg=FG).pack(side="left")
        _entry(r, self.var_dev_path).pack(side="left", fill="x", expand=True, padx=(6, 8))
        _btn(r, "浏览…", self._browse_dev_files, kind="ghost").pack(side="left", padx=(0, 8))
        _btn(r, "分析配置", self.run_device_check).pack(side="left")

        r2 = tk.Frame(box, bg=CARD)
        r2.pack(fill="x", padx=16, pady=(0, 8))
        tk.Label(r2, text="规划基线（可选，文件或目录）：", font=FONT, bg=CARD, fg=FG).pack(side="left")
        _entry(r2, self.var_dev_intent).pack(side="left", fill="x", expand=True, padx=(6, 8))
        _btn(r2, "浏览…", lambda: self._browse_file(self.var_dev_intent, [("基线/规划配置", "*.txt *.cfg *.conf *.json *.yaml *.yml"), ("所有文件", "*.*")]), kind="ghost").pack(side="left", padx=(0, 8))
        _btn(r2, "基线目录…", self._browse_dev_intent_dir, kind="ghost").pack(side="left", padx=(0, 8))
        _btn(r2, "清空", lambda: self.var_dev_intent.set(""), kind="ghost").pack(side="left")

        r3 = tk.Frame(box, bg=CARD)
        r3.pack(fill="x", padx=16, pady=(0, 4))
        tk.Label(r3, text="在线采集（读取 inventory.json，只读 SSH/SNMP，并发采集全部设备）：",
                 font=FONT, bg=CARD, fg=MUTED).pack(side="left")
        self.online_btn = _btn(r3, "在线采集全部设备", self._run_online_batch, kind="info")
        self.online_btn.pack(side="left", padx=(8, 0))
        self.online_cancel_btn = _btn(r3, "取消", self._cancel_online_batch, kind="ghost")
        self.online_cancel_btn.configure(state="disabled")
        self.online_cancel_btn.pack(side="left", padx=(6, 0))
        self.inventory_btn = _btn(r3, "设备清单…", self._open_inventory_dialog, kind="ghost")
        self.inventory_btn.pack(side="left", padx=(8, 0))
        r3b = tk.Frame(box, bg=CARD)
        r3b.pack(fill="x", padx=16, pady=(0, 8))
        tk.Label(r3b, text="整批硬超时（秒）：", font=FONT, bg=CARD, fg=MUTED).pack(side="left")
        self.var_online_hard_timeout = tk.StringVar(value="")
        self.online_hard_timeout_entry = _entry(r3b, self.var_online_hard_timeout, width=7)
        self.online_hard_timeout_entry.pack(side="left", padx=(4, 12))
        tk.Label(r3b, text="整批采集的总时长上限（秒，可填小数）；留空或 0 表示不限",
                 font=("Microsoft YaHei UI", 9), bg=CARD, fg=MUTED).pack(side="left")
        r3c = tk.Frame(box, bg=CARD)
        r3c.pack(fill="x", padx=16, pady=(0, 8))
        tk.Label(r3c, text="单设备超时（秒）：", font=FONT, bg=CARD, fg=MUTED).pack(side="left")
        self.var_online_device_timeout = tk.StringVar(value="")
        self.online_device_timeout_entry = _entry(r3c, self.var_online_device_timeout, width=7)
        self.online_device_timeout_entry.pack(side="left", padx=(4, 12))
        tk.Label(r3c, text="单台设备从提交起算的时长上限（秒，可填小数）；留空或 0 表示不限",
                 font=("Microsoft YaHei UI", 9), bg=CARD, fg=MUTED).pack(side="left")
        r4 = tk.Frame(box, bg=CARD)
        r4.pack(fill="x", padx=16, pady=(0, 14))
        tk.Label(r4, text="并发：", font=FONT, bg=CARD, fg=MUTED).pack(side="left")
        self.var_online_workers = tk.StringVar(value="4")
        self.online_workers_spin = ttk.Spinbox(
            r4, from_=1, to=16, increment=1, width=4, textvariable=self.var_online_workers,
            font=FONT, justify="center")
        self.online_workers_spin.pack(side="left", padx=(4, 14))
        tk.Label(r4, text="在线采集进度：", font=FONT, bg=CARD, fg=MUTED).pack(side="left")
        self.online_progress_lbl = tk.Label(r4, text="已处理 0/0", font=FONT, bg=CARD, fg=MUTED)
        self.online_progress_lbl.pack(side="left", padx=(4, 0))
        self.online_progressbar = ttk.Progressbar(r4, mode="determinate", length=220, maximum=1)
        self.online_progressbar.pack(side="left", padx=(8, 0))
        # Online-batch run state (only touched from the Tk main thread; the
        # worker thread reports progress through _online_progress_q).
        self._online_cancel_event: threading.Event | None = None
        self._online_progress_q: queue.Queue = queue.Queue()
        self._online_batch_active = False
        self._online_run_id = 0

        self.dev_summary = tk.Label(page, text="", font=FONT, bg=BG, fg=MUTED, anchor="w", justify="left")
        self.dev_summary.pack(fill="x", padx=26, pady=(0, 4))

        # --- batch results (shown instead of the single-device detail area) ---
        self.dev_batch_wrap = tk.Frame(page, bg=BG)
        self.dev_batch_info = tk.Label(self.dev_batch_wrap, text="", font=FONT, bg=BG, fg=MUTED,
                                       anchor="w", justify="left")
        self.dev_batch_info.pack(fill="x", pady=(0, 6))
        self.dev_batch_tree = ttk.Treeview(self.dev_batch_wrap,
                                           columns=("file", "device", "vendor", "diag", "conf", "action"),
                                           show="headings", height=6)
        for c, t, w in (("file", "文件", 200), ("device", "设备", 150), ("vendor", "厂家", 130),
                        ("diag", "诊断", 200), ("conf", "可信度", 90), ("action", "动作码", 150)):
            self.dev_batch_tree.heading(c, text=t, anchor="w")
            self.dev_batch_tree.column(c, width=w, anchor="w")
        self.dev_batch_tree.tag_configure("ok", foreground="#3fb950")
        self.dev_batch_tree.tag_configure("bad", foreground="#f85149")
        self.dev_batch_tree.tag_configure("warn", foreground="#d29922")
        self.dev_batch_tree.pack(fill="x")
        self.dev_batch_tree.bind("<<TreeviewSelect>>", self._on_dev_batch_select)
        self.dev_batch_detail = tk.Label(self.dev_batch_wrap, text="", font=FONT, bg=CARD, fg=FG,
                                         anchor="w", justify="left", wraplength=900, padx=12, pady=8)
        self.dev_batch_detail.pack(fill="x", pady=(8, 0))

        # --- single-device detail: everything lives in ONE scroll area so the
        # mouse wheel works anywhere on the page and long texts are never cut ---
        self.dev_scroll = ScrollFrame(page)
        self.dev_scroll.pack(fill="both", expand=True, padx=26, pady=(0, 16))
        inner = self.dev_scroll.inner

        self.dev_verdict = tk.Label(inner, text="", font=FONT_B, bg=BG, fg=FG, anchor="w", justify="left",
                                    wraplength=900)
        self.dev_verdict.pack(fill="x", pady=(0, 6))

        self.dev_overview_wrap = tk.Frame(inner, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        tk.Label(self.dev_overview_wrap, text="配置概况", font=FONT_B, bg=CARD, fg=MUTED,
                 anchor="w").pack(fill="x", padx=14, pady=(8, 2))
        self.dev_overview_grid = tk.Frame(self.dev_overview_wrap, bg=CARD)
        self.dev_overview_grid.pack(fill="x", padx=14, pady=(0, 8))
        self.dev_overview_wrap.pack(fill="x", pady=(0, 8))

        cols = ("item", "status", "detail")
        self.dev_tree_wrap = tk.Frame(inner, bg=BG)
        self.dev_tree_wrap.pack(fill="x", pady=(0, 8))
        self.dev_tree = ttk.Treeview(self.dev_tree_wrap, columns=cols, show="headings", height=5)
        for c, t, w in (("item", "检查项", 170), ("status", "状态", 90), ("detail", "说明", 760)):
            self.dev_tree.heading(c, text=t, anchor="w")
            self.dev_tree.column(c, width=w, anchor="w")
        self.dev_tree.tag_configure("ok", foreground="#3fb950")
        self.dev_tree.tag_configure("bad", foreground="#f85149")
        self.dev_tree.tag_configure("warn", foreground="#d29922")
        self.dev_tree.pack(fill="x")

        # 发现的问题：card-style wrapped list (full text, no clipping)
        self.dev_problems_wrap = tk.Frame(inner, bg=BG)
        self.dev_problems_title = tk.Label(self.dev_problems_wrap, text="发现的问题", font=FONT_B, bg=BG,
                                           fg=MUTED, anchor="w")
        self.dev_problems_title.pack(fill="x", pady=(0, 4))
        self.dev_problems_box = tk.Frame(self.dev_problems_wrap, bg=BG)
        self.dev_problems_box.pack(fill="x")
        self.dev_problems_wrap.pack(fill="x", pady=(0, 8))
        self.dev_problem_items: list[dict] = []

        # 合规检查（安全基线）：card-style wrapped list (full text, no clipping)
        self.dev_compliance_wrap = tk.Frame(inner, bg=BG)
        self.dev_compliance_title = tk.Label(self.dev_compliance_wrap, text="合规检查", font=FONT_B, bg=BG,
                                             fg=MUTED, anchor="w")
        self.dev_compliance_title.pack(fill="x", pady=(0, 4))
        self.dev_compliance_box = tk.Frame(self.dev_compliance_wrap, bg=BG)
        self.dev_compliance_box.pack(fill="x")
        self.dev_compliance_wrap.pack(fill="x", pady=(0, 8))
        self.dev_compliance_items: list[dict] = []

        self.dev_card = DecisionCard(inner)
        self.dev_card.pack(fill="x")

    # ---------------- device helpers ----------------
    def _browse_dev_files(self):
        paths = filedialog.askopenfilenames(
            parent=self.root,
            filetypes=[("配置文件", "*.txt *.cfg *.conf *.log"), ("所有文件", "*.*")])
        if not paths:
            return
        paths = list(paths)
        self._dev_paths = paths
        if len(paths) == 1:
            self._dev_display = paths[0]
            self.var_dev_path.set(paths[0])
        else:
            self._dev_display = f"{paths[0]} 等 {len(paths)} 个文件"
            self.var_dev_path.set(self._dev_display)

    def _browse_dev_intent_dir(self):
        """Pick a directory of baseline files (matched per device by device name)."""
        d = filedialog.askdirectory(title="选择规划基线目录（按设备名自动匹配）")
        if d:
            self.var_dev_intent.set(d)

    def _selected_dev_paths(self) -> list[str]:
        raw = self.var_dev_path.get().strip()
        if not raw:
            return []
        if self._dev_paths and raw == self._dev_display:
            return list(self._dev_paths)
        if ";" in raw:
            parts = [p.strip() for p in raw.split(";") if p.strip()]
            if len(parts) > 1:
                return parts
        return [raw]

    def _show_device_batch_mode(self):
        for w in (self.dev_summary, self.dev_scroll):
            if w.winfo_manager():
                w.pack_forget()
        if not self.dev_batch_wrap.winfo_manager():
            self.dev_batch_wrap.pack(fill="x", padx=26, pady=(0, 10))

    def _show_device_detail_mode(self):
        if self.dev_batch_wrap.winfo_manager():
            self.dev_batch_wrap.pack_forget()
        if not self.dev_summary.winfo_manager():
            self.dev_summary.pack(fill="x", padx=26, pady=(0, 4))
        if not self.dev_scroll.winfo_manager():
            self.dev_scroll.pack(fill="both", expand=True, padx=26, pady=(0, 16))

    def _render_device_overview(self, ev: dict):
        for w in self.dev_overview_grid.winfo_children():
            w.destroy()
        rows = presenters.device_overview_rows(ev)
        for idx, (label, value) in enumerate(rows):
            r, c = divmod(idx, 2)
            tk.Label(self.dev_overview_grid, text=str(label) + "：", font=FONT_B, bg=CARD, fg=MUTED,
                     anchor="nw").grid(row=r, column=c * 2, sticky="nw", padx=(0, 4), pady=2)
            tk.Label(self.dev_overview_grid, text=str(value), font=FONT, bg=CARD, fg=FG,
                     anchor="nw", justify="left", wraplength=350).grid(
                row=r, column=c * 2 + 1, sticky="nw", padx=(0, 18), pady=2)
        self.dev_overview_grid.grid_columnconfigure(1, weight=1)
        self.dev_overview_grid.grid_columnconfigure(3, weight=1)

    def _render_device_problems(self, prows: list):
        """Render problem rows as wrapped cards (full text, no truncation)."""
        for w in self.dev_problems_box.winfo_children():
            w.destroy()
        self.dev_problem_items = []
        colors = {"bad": "#f85149", "warn": "#d29922", "note": "#8b949e", "ok": "#3fb950"}
        for sev, item, detail, tag in prows:
            self.dev_problem_items.append({"severity": sev, "item": item, "detail": detail, "tag": tag})
            color = colors.get(tag, FG)
            card = tk.Frame(self.dev_problems_box, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
            card.pack(fill="x", pady=(0, 6))
            tk.Label(card, text=sev, font=FONT_B, bg=CARD, fg=color, anchor="nw", width=5,
                     padx=8, pady=8).pack(side="left", anchor="nw")
            body = tk.Frame(card, bg=CARD)
            body.pack(side="left", fill="x", expand=True, padx=(0, 10), pady=8)
            tk.Label(body, text=item, font=FONT_B, bg=CARD, fg=FG if tag != "ok" else color,
                     anchor="w", justify="left").pack(fill="x")
            tk.Label(body, text=detail, font=FONT, bg=CARD, fg=FG, anchor="w", justify="left",
                     wraplength=720).pack(fill="x", pady=(2, 0))

    def _render_device_compliance(self, rows: list):
        """Render compliance rows as wrapped cards (full detail/advice/commands, no clipping)."""
        for w in self.dev_compliance_box.winfo_children():
            w.destroy()
        self.dev_compliance_items = []
        colors = {"bad": "#f85149", "warn": "#d29922", "note": "#8b949e", "ok": "#3fb950"}
        for sev, title, detail, tag in rows:
            self.dev_compliance_items.append({"severity": sev, "title": title, "detail": detail, "tag": tag})
            color = colors.get(tag, FG)
            card = tk.Frame(self.dev_compliance_box, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
            card.pack(fill="x", pady=(0, 6))
            tk.Label(card, text=sev, font=FONT_B, bg=CARD, fg=color, anchor="nw", width=5,
                     padx=8, pady=8).pack(side="left", anchor="nw")
            body = tk.Frame(card, bg=CARD)
            body.pack(side="left", fill="x", expand=True, padx=(0, 10), pady=8)
            tk.Label(body, text=title, font=FONT_B, bg=CARD, fg=FG if tag != "ok" else color,
                     anchor="w", justify="left").pack(fill="x")
            tk.Label(body, text=detail, font=FONT, bg=CARD, fg=FG, anchor="w", justify="left",
                     wraplength=720).pack(fill="x", pady=(2, 0))
        risk_cnt = sum(1 for it in self.dev_compliance_items if it.get("tag") != "ok")
        if risk_cnt:
            self.dev_compliance_title.configure(text=f"合规检查（{risk_cnt} 项风险）")
        else:
            self.dev_compliance_title.configure(text="合规检查（未发现明显风险）")

    def run_device_check(self):
        paths = self._selected_dev_paths()
        if not paths:
            messagebox.showinfo("提示", "请选择存在的配置文件。", parent=self.root)
            return
        if not any(Path(p).exists() for p in paths):
            messagebox.showinfo("提示", f"请选择存在的配置文件：{paths[0]}", parent=self.root)
            return
        intent = self.var_dev_intent.get().strip()
        if intent and not Path(intent).exists():
            messagebox.showinfo("提示", f"请选择存在的规划基线文件/目录，或点击「清空」：{intent}", parent=self.root)
            return
        if len(paths) > 1:
            # 批量模式：个别缺失/损坏文件由 analyze_device_files 记为该条目的 error，不影响其它文件；
            # 规划基线目录会对每个配置文件按设备名自动匹配基线。
            self._run_device_batch(paths, intent)
            return
        path = paths[0]
        if not Path(path).exists():
            messagebox.showinfo("提示", f"请选择存在的配置文件：{path}", parent=self.root)
            return
        self._run_device_single(path, intent)

    def _run_device_single(self, path: str, intent: str = ""):
        def work():
            from ..collect import device as dv
            from ..decide.engine import decide
            try:
                accepts_intent = "intent_file" in inspect.signature(dv.collect_from_file).parameters
            except (TypeError, ValueError):
                accepts_intent = False
            if intent and accepts_intent:
                ev = dv.collect_from_file(path, intent_file=intent)
            else:
                ev = dv.collect_from_file(path)
            decision = decide(ev, table_path=self._table_path())
            inc_id, _ = self._record({"device": ev}, decision, "gui-device")
            return {"ev": ev, "decision": decision, "incident_id": inc_id, "intent": intent}

        def done(res):
            ev, decision = res["ev"], res["decision"]
            self._raw_json["device"] = ev
            self._dev_last = (ev, decision)
            self._show_device_detail_mode()
            self.dev_summary.configure(text=presenters.device_summary_text(ev))
            verdict = presenters.device_verdict_text(ev, decision)
            worst = presenters.device_worst_severity(ev, decision)
            self.dev_verdict.configure(text=verdict,
                                       fg={"bad": "#f85149", "warn": "#d29922", "ok": "#3fb950"}.get(worst, FG))
            self._render_device_overview(ev)
            for row in self.dev_tree.get_children():
                self.dev_tree.delete(row)
            for item, status, detail, tag in presenters.device_check_rows(ev):
                self.dev_tree.insert("", "end", values=(item, status, detail), tags=(tag,))
            prows = presenters.device_problem_rows(ev, decision)
            self._render_device_problems(prows)
            self.dev_problems_title.configure(
                text="发现的问题（未发现问题）" if prows and prows[0][3] == "ok" else f"发现的问题（{len(prows)}）")
            crows = presenters.device_compliance_rows(ev)
            self._render_device_compliance(crows)
            self.dev_card.show(decision, res.get("incident_id"))
            self.dev_scroll.scroll_to_top()
            self.root.after(50, self.dev_scroll._update_scrollregion)

        self._run_bg("交换机配置分析", work, done)

    def _run_device_batch(self, paths: list[str], intent: str = ""):
        def work():
            try:
                from ..collect.batch import analyze_device_files
            except Exception as exc:  # noqa: BLE001
                raise RuntimeError(f"批量分析功能暂不可用（缺少 netops.collect.batch）：{exc}") from exc
            # 规划基线（文件或目录）会对每个配置文件自动选择/比对；无基线时保持原批量诊断。
            return analyze_device_files(paths, table_path=self._table_path(),
                                        intent_dir=(intent or None))

        def done(res):
            items = list(res.get("items") or [])
            summary = res.get("summary") or {}
            total = summary.get("total", len(items))
            healthy = summary.get("healthy", 0)
            faults = summary.get("faults", max(0, total - healthy))
            err_items = sum(1 for it in items if isinstance(it.get("problems"), list)
                            and any(p.get("severity") == "error" for p in it["problems"] if isinstance(p, dict)))
            info_text = (f"批量分析：共 {total} 个文件，正常 {healthy}，异常 {faults}（含错误级问题 {err_items} 个）。"
                         "点击任意一行查看该设备的配置总结与问题清单。")
            self._populate_device_batch(res, info_text)

        self._run_bg(f"批量分析（{len(paths)} 个文件）", work, done)

    def _populate_device_batch(self, res: dict, info_text: str = "") -> list[dict]:
        """Render a batch result (offline or online) into the shared device batch table."""
        items = list(res.get("items") or [])
        self._raw_json["device_batch"] = res
        self._dev_batch_items = items
        self._show_device_batch_mode()
        for row in self.dev_batch_tree.get_children():
            self.dev_batch_tree.delete(row)
        for idx, item in enumerate(items):
            self.dev_batch_tree.insert("", "end", iid=str(idx),
                                       values=presenters.batch_row_values(item),
                                       tags=(presenters.batch_row_tag(item),))
        self.dev_batch_info.configure(text=info_text)
        self.dev_batch_detail.configure(text="")
        self.dev_card.clear("请选择上方列表中的一行查看详情…")
        if items:
            self.dev_batch_tree.selection_set("0")
            self.dev_batch_tree.focus("0")
            self.dev_batch_tree.update_idletasks()
            self._on_dev_batch_select()
        return items

    def _inventory_path(self) -> Path:
        """Resolve the configured inventory file (netops/inventory.json by default)."""
        paths = self.cfg.get("paths") if isinstance(self.cfg, dict) else None
        rel = paths.get("inventory") if isinstance(paths, dict) else None
        return resolve_path(rel or "netops/inventory.json")

    def _open_inventory_dialog(self):
        """Open the device inventory editor dialog (lazy import avoids an import cycle)."""
        from .inventory_dialog import open_inventory_dialog
        return open_inventory_dialog(self)

    def _online_workers_value(self) -> int:
        """Read the concurrency spinbox, clamped to 1..16 (default 4 on bad input)."""
        try:
            value = int(str(self.var_online_workers.get()).strip())
        except (tk.TclError, TypeError, ValueError):
            value = 4
        return max(1, min(16, value))

    def _online_hard_timeout_value(self) -> float | None:
        """Parse the batch hard-timeout input: blank/0 -> None, positive seconds -> float.

        Raises ``ValueError`` with a user-facing message for negative, non-numeric
        or non-finite input so the caller can report it and not start a batch.
        """
        try:
            raw = str(self.var_online_hard_timeout.get()).strip()
        except (AttributeError, tk.TclError):
            raw = ""
        if not raw:
            return None
        try:
            value = float(raw)
        except (TypeError, ValueError):
            value = float("nan")
        if not math.isfinite(value) or value < 0:
            raise ValueError(
                f"整批硬超时（秒）无效（当前：{raw}）：请填写大于 0 的秒数，留空或 0 表示不限。")
        return None if value == 0 else float(value)

    def _online_device_timeout_value(self) -> float | None:
        """Parse the per-device timeout input: blank/0 -> None, positive seconds -> float."""
        try:
            raw = str(self.var_online_device_timeout.get()).strip()
        except (AttributeError, tk.TclError):
            raw = ""
        if not raw:
            return None
        try:
            value = float(raw)
        except (TypeError, ValueError):
            value = float("nan")
        if not math.isfinite(value) or value < 0:
            raise ValueError(
                f"单设备超时（秒）无效（当前：{raw}）：请填写大于 0 的秒数，留空或 0 表示不限。")
        return None if value == 0 else float(value)

    def _set_online_controls(self, running: bool) -> None:
        """Enable/disable the online-batch buttons, workers spinbox and timeout input."""
        try:
            self.online_btn.configure(state="disabled" if running else "normal")
            self.online_cancel_btn.configure(state="normal" if running else "disabled")
            self.online_workers_spin.configure(state="disabled" if running else "normal")
            self.online_hard_timeout_entry.configure(state="disabled" if running else "normal")
            self.online_device_timeout_entry.configure(state="disabled" if running else "normal")
        except tk.TclError:
            pass

    def _cancel_online_batch(self):
        """Ask the running online batch to stop (thread-safe event), never block the UI."""
        event = getattr(self, "_online_cancel_event", None)
        if event is None or not getattr(self, "_online_batch_active", False):
            return
        event.set()
        try:
            self.online_cancel_btn.configure(state="disabled")
            current = str(self.online_progress_lbl.cget("text"))
            if "取消" not in current:
                self.online_progress_lbl.configure(text=f"{current}（正在取消…）")
        except tk.TclError:
            pass

    def _poll_online_progress(self, run_id: int | None = None):
        """Tk main-thread poller: drain worker progress events into the label/progressbar."""
        if run_id is None:
            run_id = getattr(self, "_online_run_id", 0)
        if (not getattr(self, "_online_batch_active", False)
                or run_id != getattr(self, "_online_run_id", 0)):
            return
        latest = None
        try:
            while True:
                done, total, _item = self._online_progress_q.get_nowait()
                latest = (done, total)
        except queue.Empty:
            pass
        except Exception:  # noqa: BLE001 - never let a bad progress entry break the UI
            latest = None
        if latest is not None:
            done, total = latest
            try:
                self.online_progress_lbl.configure(text=f"已处理 {done}/{total}")
                self.online_progressbar.configure(maximum=max(1, int(total)), value=int(done))
            except (tk.TclError, ValueError):
                pass
        try:
            self.root.after(100, lambda: self._poll_online_progress(run_id))
        except tk.TclError:
            pass

    def _run_online_batch(self):
        """Collect every device in inventory.json (read-only SSH/SNMP, concurrent) and show it in the batch table.

        Workers come from the 1..16 spinbox (default 4); progress is reported
        through a queue polled on the Tk main thread; the 取消 button sets the
        cancel event so ``analyze_inventory`` returns promptly with the remaining
        devices marked cancelled.
        """
        try:
            hard_timeout_s = self._online_hard_timeout_value()
            device_timeout_s = self._online_device_timeout_value()
        except ValueError as exc:
            msg = str(exc)
            self.last_error = (msg, "")
            messagebox.showinfo("提示", msg, parent=self.root)
            return
        inv = self._inventory_path()
        if not inv.exists():
            messagebox.showinfo(
                "提示",
                f"未找到设备清单：{inv}\n请复制 netops/inventory.example.json 为 inventory.json 并填写设备。",
                parent=self.root)
            return
        if getattr(self, "_busy", False):
            messagebox.showinfo("请稍候", "已有任务正在运行，请等待完成。", parent=self.root)
            return
        cfg = self.cfg
        workers = self._online_workers_value()
        try:
            self.var_online_workers.set(str(workers))
        except tk.TclError:
            pass
        cancel_event = threading.Event()
        progress_q: queue.Queue = queue.Queue()
        self._online_cancel_event = cancel_event
        self._online_progress_q = progress_q
        self._online_run_id = int(getattr(self, "_online_run_id", 0)) + 1
        run_id = self._online_run_id
        self._online_batch_active = True
        self._set_online_controls(True)
        try:
            self.online_progress_lbl.configure(text="已处理 0/0")
            self.online_progressbar.configure(maximum=1, value=0)
        except tk.TclError:
            pass

        def on_progress(done, total, _item):
            # Runs on the worker thread: only enqueue, never touch Tk here.
            try:
                progress_q.put_nowait((done, total, _item))
            except Exception:  # noqa: BLE001
                pass

        def work():
            try:
                from ..collect.online_batch import analyze_inventory
            except Exception as exc:  # noqa: BLE001
                raise RuntimeError(f"在线批量采集功能暂不可用（缺少 netops.collect.online_batch）：{exc}") from exc
            return analyze_inventory(cfg, workers=workers, hard_timeout_s=hard_timeout_s,
                                     per_device_timeout_s=device_timeout_s,
                                     cancel_event=cancel_event, progress_cb=on_progress)

        def cleanup():
            self._online_batch_active = False
            self._online_cancel_event = None
            self._set_online_controls(False)

        def done(res):
            cleanup()
            if not isinstance(res, dict):
                res = {}
            items = list(res.get("items") or [])
            summary = res.get("summary") or {}
            total = summary.get("total", len(items))
            ok = summary.get("ok")
            if ok is None:
                ok = sum(1 for it in items if isinstance(it, dict)
                         and not it.get("error") and it.get("ok") is not False)
            failed = summary.get("failed")
            if failed is None:
                failed = max(0, int(total) - int(ok))
            healthy = summary.get("healthy")
            if healthy is None:
                healthy = sum(1 for it in items if isinstance(it, dict) and it.get("diagnosis") == "正常")
            faults = summary.get("faults")
            if faults is None:
                faults = max(0, int(total) - int(healthy))
            cancelled = res.get("cancelled")
            if cancelled is None:
                cancelled = sum(1 for it in items if isinstance(it, dict) and it.get("cancelled"))
            timed_out = res.get("timed_out")
            if timed_out is None:
                timed_out = sum(1 for it in items if isinstance(it, dict) and it.get("timed_out"))
            per_dev_timeout = res.get("per_device_timed_out")
            if per_dev_timeout is None:
                per_dev_timeout = sum(1 for it in items if isinstance(it, dict)
                                      and it.get("timed_out") and it.get("timeout_scope") == "per_device")
            hard_timeout = res.get("hard_timed_out")
            if hard_timeout is None:
                hard_timeout = max(0, int(timed_out) - int(per_dev_timeout))
            info_text = f"在线采集：共 {total} 台，成功 {ok}，失败 {failed}，正常 {healthy}，异常 {faults}。"
            if cancelled:
                info_text += f"已取消 {cancelled} 台（未完成的设备未采集）。"
            if timed_out:
                if per_dev_timeout:
                    info_text += (f"超时 {timed_out} 台（硬超时 {hard_timeout}、单设备超时 {per_dev_timeout}；"
                                  "未在时限内完成）。")
                else:
                    info_text += f"批次硬超时 {timed_out} 台（未在时限内完成）。"
            if items:
                info_text += "点击任意一行查看该设备的配置总结、问题与合规检查。"
            else:
                info_text += "未获取到设备，请检查 inventory.json 中的设备配置。"
            final_text = f"已处理 {total}/{total}"
            if cancelled:
                final_text += f"（已取消 {cancelled}）"
            if timed_out:
                if per_dev_timeout:
                    final_text += f"（超时 {timed_out}）"
                else:
                    final_text += f"（硬超时 {timed_out}）"
            try:
                self.online_progress_lbl.configure(text=final_text)
                self.online_progressbar.configure(maximum=max(1, int(total)), value=int(total))
            except (tk.TclError, ValueError):
                pass
            self._populate_device_batch(res, info_text)

        def failed(_exc, _tb):
            cleanup()
            try:
                self.online_progress_lbl.configure(text="在线采集失败")
            except tk.TclError:
                pass

        self.root.after(100, lambda: self._poll_online_progress(run_id))
        self._run_bg("在线采集全部设备", work, done, on_error=failed)

    def _on_dev_batch_select(self, _event=None):
        sel = self.dev_batch_tree.selection()
        if not sel:
            return
        try:
            idx = int(sel[0])
        except ValueError:
            return
        if idx < 0 or idx >= len(self._dev_batch_items):
            return
        item = self._dev_batch_items[idx]
        self.dev_card.show(presenters.batch_item_decision(item))
        self.dev_batch_detail.configure(text=presenters.batch_item_summary_text(item) or "（无配置总结信息）")

    @staticmethod
    def _allow_contains(allow, vlan):
        from ..device.huawei_vrp import allow_contains
        return allow_contains(allow, vlan)
