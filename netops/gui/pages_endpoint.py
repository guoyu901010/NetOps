"""ENDPOINT page mixin for the NetOps tkinter app (local machine network check)."""
from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from . import presenters
from .widgets import BG, DecisionCard, ScrollFrame, _btn


class EndpointMixin:
    """Local endpoint check page (adapters/gateway/DNS/proxy/connectivity)."""

    # ============================================================
    # ENDPOINT
    # ============================================================
    def _build_endpoint(self):
        page = self._new_page("endpoint", "本机网络", "检查这台电脑的网卡、网关、DNS、系统代理和外网连通性。")
        bar = tk.Frame(page, bg=BG)
        bar.pack(fill="x", padx=26, pady=(4, 10))
        _btn(bar, "开始检查", self.run_endpoint_check).pack(side="left")
        _btn(bar, "查看原始数据", lambda: self._show_raw("endpoint"), kind="ghost").pack(side="left", padx=10)

        cols = ("item", "status", "detail")
        wrap = tk.Frame(page, bg=BG)
        wrap.pack(fill="x", padx=26, pady=(0, 10))
        self.ep_tree = ttk.Treeview(wrap, columns=cols, show="headings", height=7)
        for c, t, w in (("item", "检查项", 150), ("status", "状态", 90), ("detail", "说明", 720)):
            self.ep_tree.heading(c, text=t, anchor="w")
            self.ep_tree.column(c, width=w, anchor="w")
        self.ep_tree.tag_configure("ok", foreground="#3fb950")
        self.ep_tree.tag_configure("bad", foreground="#f85149")
        self.ep_tree.tag_configure("warn", foreground="#d29922")
        self.ep_tree.pack(fill="x")

        scroll = ScrollFrame(page)
        scroll.pack(fill="both", expand=True, padx=26, pady=(0, 16))
        self.ep_card = DecisionCard(scroll.inner)
        self.ep_card.pack(fill="x")

    def run_endpoint_check(self):
        def work():
            from ..collect import endpoint as ep
            from ..decide.engine import decide
            ev = ep.collect(self.cfg)
            decision = decide(ev, table_path=self._table_path())
            inc_id, inc_file = self._record({"endpoint": ev}, decision, "gui-endpoint")
            return {"ev": ev, "decision": decision, "incident_id": inc_id}

        def done(res):
            self._raw_json["endpoint"] = res["ev"]
            for row in self.ep_tree.get_children():
                self.ep_tree.delete(row)
            for item, status, detail, tag in self._endpoint_rows(res["ev"]):
                self.ep_tree.insert("", "end", values=(item, status, detail), tags=(tag,))
            self.ep_card.show(res["decision"], res.get("incident_id"))

        self._run_bg("本机网络检查", work, done)

    @staticmethod
    def _endpoint_rows(ev: dict):
        return presenters.endpoint_rows(ev)

