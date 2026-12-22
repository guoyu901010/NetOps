"""HISTORY page mixin for the NetOps tkinter app (incidents, reports, closure)."""
from __future__ import annotations

import json
import os
from pathlib import Path

import tkinter as tk
from tkinter import messagebox, simpledialog, ttk

from ..audit import append_audit, now_iso
from . import presenters
from .presenters import CONF_ZH
from .widgets import (
    BG, BORDER, CARD, FG, FONT, MUTED, _btn, _check, _incident_files,
)


class HistoryMixin:
    """Incident history: status/notes, reports, retest, rollback, bundle, copy."""

    # ============================================================
    # HISTORY
    # ============================================================
    def _build_history(self):
        page = self._new_page("history", "历史记录", "每次体检/检查的结果都会保存在这里，可点击查看详情、标记处理状态、添加备注、导出 HTML 报告、一键复测、撤销上次执行、导出诊断包或复制摘要。")
        bar = tk.Frame(page, bg=BG)
        bar.pack(fill="x", padx=26, pady=(4, 6))
        _btn(bar, "刷新", self.refresh_history).pack(side="left")
        _btn(bar, "打开记录文件夹", self._open_logs_dir, kind="ghost").pack(side="left", padx=10)
        _btn(bar, "导出报告(HTML)", self._export_hist_report, kind="ghost").pack(side="left")
        _btn(bar, "打开报告文件夹", self._open_reports_dir, kind="ghost").pack(side="left", padx=10)

        bar2 = tk.Frame(page, bg=BG)
        bar2.pack(fill="x", padx=26, pady=(0, 10))
        tk.Label(bar2, text="状态：", font=FONT, bg=BG, fg=MUTED).pack(side="left", padx=(0, 6))
        _btn(bar2, "标记已处理", lambda: self._set_hist_status("done"), kind="info").pack(side="left")
        _btn(bar2, "标记已忽略", lambda: self._set_hist_status("ignored"), kind="ghost").pack(side="left", padx=8)
        _btn(bar2, "重置未处理", lambda: self._set_hist_status("open"), kind="ghost").pack(side="left")
        _btn(bar2, "添加备注", self._add_hist_note, kind="ghost").pack(side="left", padx=8)

        bar3 = tk.Frame(page, bg=BG)
        bar3.pack(fill="x", padx=26, pady=(0, 10))
        tk.Label(bar3, text="修复闭环：", font=FONT, bg=BG, fg=MUTED).pack(side="left", padx=(0, 6))
        _btn(bar3, "一键复测", self._retest_hist, kind="info").pack(side="left")
        _btn(bar3, "撤销上次执行", self._rollback_hist, kind="ghost").pack(side="left", padx=8)
        _btn(bar3, "导出诊断包(ZIP)", self._export_hist_bundle, kind="ghost").pack(side="left")
        _btn(bar3, "复制摘要", self._copy_hist_summary, kind="ghost").pack(side="left", padx=8)

        trend_bar = tk.Frame(page, bg=BG)
        trend_bar.pack(fill="x", padx=26, pady=(0, 6))
        tk.Label(trend_bar, text="趋势窗口：", font=FONT, bg=BG, fg=MUTED).pack(side="left", padx=(0, 6))
        self.var_hist_trend_days = tk.StringVar(value="7")
        self.hist_trend_days_cb = ttk.Combobox(
            trend_bar, textvariable=self.var_hist_trend_days,
            values=("7", "14", "30", "90"), width=5, state="readonly")
        self.hist_trend_days_cb.pack(side="left", padx=(0, 12))
        self.var_hist_trend_exclude_retests = tk.BooleanVar(value=False)
        self.hist_trend_exclude_chk = _check(trend_bar, "不含复测", self.var_hist_trend_exclude_retests)
        self.hist_trend_exclude_chk.pack(side="left")
        self.hist_trend_lbl = tk.Label(page, text="巡检趋势：—", font=FONT, bg=BG, fg=MUTED,
                                       anchor="w", justify="left", wraplength=1000)
        self.hist_trend_lbl.pack(fill="x", padx=26, pady=(0, 8))
        self.var_hist_trend_days.trace_add("write", lambda *_: self._refresh_trend_label())
        self.var_hist_trend_exclude_retests.trace_add("write", lambda *_: self._refresh_trend_label())

        cols = ("time", "diag", "conf", "action", "status")
        self.hist_tree = ttk.Treeview(page, columns=cols, show="headings", height=9)
        for c, t, w in (("time", "时间", 170), ("diag", "诊断结论", 240), ("conf", "可信度", 90),
                        ("action", "建议动作", 190), ("status", "状态", 90)):
            self.hist_tree.heading(c, text=t, anchor="w")
            self.hist_tree.column(c, width=w, anchor="w")
        self.hist_tree.tag_configure("done", foreground="#3fb950")
        self.hist_tree.tag_configure("ignored", foreground="#8b949e")
        self.hist_tree.pack(fill="x", padx=26, pady=(0, 10))
        self.hist_tree.bind("<<TreeviewSelect>>", self._on_history_select)

        self.hist_detail = tk.Text(page, height=18, bg=CARD, fg=FG, font=FONT, bd=0, relief="flat",
                                   wrap="word", padx=14, pady=12, highlightbackground=BORDER,
                                   highlightthickness=1, insertbackground=FG)
        self.hist_detail.pack(fill="both", expand=True, padx=26, pady=(0, 16))
        self.hist_detail.configure(state="disabled")
        self._hist_files: dict[str, str] = {}
        self._hist_ids: dict[str, str] = {}
        self._hist_meta: dict[str, dict] = {}

    def _open_logs_dir(self):
        d = self._logs_dir() / "incidents"
        d.mkdir(parents=True, exist_ok=True)
        try:
            os.startfile(str(d))
        except Exception as exc:
            messagebox.showerror("无法打开", str(exc), parent=self.root)

    # ---------------- history helpers ----------------
    def _history_module(self):
        try:
            from .. import history as hist
            return hist
        except Exception:
            return None

    def _load_hist_metas(self, logs: Path) -> dict[str, dict]:
        hist = self._history_module()
        out: dict[str, dict] = {}
        if hist is None:
            self._hist_meta_broken = True
            return out
        try:
            raw = hist.list_metas(logs)
        except Exception:
            self._hist_meta_broken = True
            return out
        self._hist_meta_broken = False
        if isinstance(raw, dict):
            for k, v in raw.items():
                if isinstance(v, dict):
                    m = dict(v)
                    m.setdefault("id", str(k))
                    out[str(m.get("id") or k)] = m
                elif isinstance(v, str):
                    out[str(k)] = {"id": str(k), "status": v}
        elif isinstance(raw, (list, tuple)):
            for m in raw:
                if isinstance(m, dict):
                    key = m.get("id") or m.get("incident_id")
                    if key:
                        mm = dict(m)
                        mm.setdefault("id", str(key))
                        out[str(key)] = mm
        return out

    def refresh_history(self):
        prev_file = None
        sel = self.hist_tree.selection()
        if sel:
            prev_file = self._hist_files.get(sel[0])
        self._hist_files.clear()
        self._hist_ids.clear()
        self._hist_meta.clear()
        logs = self._logs_dir()

        # best-effort local housekeeping (no network, fast)
        try:
            from .. import audit as audit_mod
            rotate = getattr(audit_mod, "rotate_logs", None)
            if rotate is not None:
                rotate(logs)
        except Exception:
            pass

        hist = self._history_module()
        metas = self._load_hist_metas(logs)
        for row in self.hist_tree.get_children():
            self.hist_tree.delete(row)
        inc_dir = logs / "incidents"
        files = sorted(_incident_files(inc_dir), key=lambda p: p.stat().st_mtime, reverse=True)
        selected = None
        for f in files[:200]:
            try:
                inc = json.loads(f.read_text(encoding="utf-8"))
            except Exception:
                continue
            dec = inc.get("decision") or {}
            ts = str(inc.get("ts") or "")[:19].replace("T", " ")
            inc_id = str(inc.get("id") or f.stem)
            meta = metas.get(inc_id)
            if meta is None and self._hist_meta_broken and hist is not None:
                try:
                    m = hist.get_meta(logs, inc_id)
                    if isinstance(m, dict):
                        meta = dict(m)
                except Exception:
                    meta = None
            meta = meta or {}
            status = meta.get("status") or "open"
            iid = self.hist_tree.insert("", "end", values=(
                ts, dec.get("diagnosis", "?"), CONF_ZH.get(dec.get("confidence"), ""),
                dec.get("action") or "无需处理", presenters.status_zh(status)), tags=(status,))
            self._hist_files[iid] = str(f)
            self._hist_ids[iid] = inc_id
            self._hist_meta[iid] = meta
            if prev_file and str(f) == prev_file:
                selected = iid
        self._refresh_trend_label(logs)
        if selected:
            self.hist_tree.selection_set(selected)
            self.hist_tree.focus(selected)
            self._on_history_select()

    def _refresh_trend_label(self, logs: Path | None = None):
        """Update the one-line inspection trend label on the history page (best-effort)."""
        logs = logs if logs is not None else self._logs_dir()
        text = "巡检趋势：—"
        try:
            from ..trend import DEFAULT_DAYS, MAX_DAYS, MIN_DAYS, build_trend, trend_summary_text
            days_var = getattr(self, "var_hist_trend_days", None)
            raw_days = days_var.get() if days_var is not None else DEFAULT_DAYS
            try:
                days = int(str(raw_days).strip())
            except (TypeError, ValueError, OverflowError):
                days = DEFAULT_DAYS
            days = max(MIN_DAYS, min(MAX_DAYS, days))
            exclude_var = getattr(self, "var_hist_trend_exclude_retests", None)
            exclude_retests = bool(exclude_var.get()) if exclude_var is not None else False
            trend = build_trend(logs, days=days, exclude_retests=exclude_retests)
            summary = str(trend_summary_text(trend) or "").strip()
            if summary:
                text = "巡检趋势：" + summary
        except Exception:
            text = "巡检趋势：—"
        lbl = getattr(self, "hist_trend_lbl", None)
        if lbl is not None:
            try:
                lbl.configure(text=text)
            except Exception:
                pass

    def _selected_history(self):
        sel = self.hist_tree.selection()
        if not sel:
            self._msg_info("提示", "请先在列表中选择一条记录。")
            return None
        iid = sel[0]
        f = self._hist_files.get(iid)
        if not f:
            return None
        inc_id = self._hist_ids.get(iid)
        if not inc_id:
            try:
                inc_id = str(json.loads(Path(f).read_text(encoding="utf-8")).get("id") or Path(f).stem)
            except Exception:
                inc_id = Path(f).stem
        return iid, f, inc_id

    def _set_hist_status(self, status: str):
        sel = self._selected_history()
        if not sel:
            return
        _iid, _f, inc_id = sel
        hist = self._history_module()
        if hist is None or not hasattr(hist, "set_status"):
            self._msg_info("提示", "状态管理模块（netops.history）暂不可用，无法修改状态。")
            return
        try:
            try:
                hist.set_status(self._logs_dir(), inc_id, status)
            except TypeError:
                hist.set_status(self._logs_dir(), inc_id, status, None)
        except Exception as exc:  # noqa: BLE001
            self._msg_error("操作失败", f"{type(exc).__name__}: {exc}")
            return
        self.refresh_history()
        self.status_lbl.configure(text=f"已将记录 {inc_id} 标记为{ presenters.status_zh(status) }")

    def _add_hist_note(self):
        sel = self._selected_history()
        if not sel:
            return
        iid, _f, inc_id = sel
        hist = self._history_module()
        if hist is None or not hasattr(hist, "set_status"):
            self._msg_info("提示", "备注功能需要 netops.history 模块，当前不可用。")
            return
        cur = self._hist_meta.get(iid) or {}
        cur_status = cur.get("status") or "open"
        cur_note = cur.get("note") or ""
        note = simpledialog.askstring("添加备注", f"为记录 {inc_id} 填写备注：",
                                      initialvalue=cur_note, parent=self.root)
        if note is None:
            return
        try:
            hist.set_status(self._logs_dir(), inc_id, cur_status, note=note)
        except Exception as exc:  # noqa: BLE001
            self._msg_error("备注保存失败", f"{type(exc).__name__}: {exc}")
            return
        self.refresh_history()
        self.status_lbl.configure(text=f"已保存记录 {inc_id} 的备注")

    def _export_hist_report(self):
        sel = self._selected_history()
        if not sel:
            return
        _iid, f, _inc_id = sel
        try:
            inc = json.loads(Path(f).read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            self._msg_error("导出失败", f"读取记录失败：{exc}")
            return
        export = None
        try:
            from .. import audit as audit_mod
            export = getattr(audit_mod, "export_report", None)
        except Exception:
            export = None
        if export is None:
            self._msg_info("提示", "报告导出功能暂不可用（缺少 netops.audit.export_report）。")
            return
        try:
            out = export(inc, self._logs_dir())
        except Exception as exc:  # noqa: BLE001
            self._msg_error("导出失败", f"{type(exc).__name__}: {exc}")
            return
        self._last_report = str(out)
        self.status_lbl.configure(text=f"报告已导出：{out}")
        self._msg_info("已导出", f"HTML 报告已生成：\n{out}")

    # ---------------- closure actions (retest / rollback / bundle / copy) ----------------
    def _retest_hist(self):
        """Re-collect evidence for the selected incident and diagnose again."""
        sel = self._selected_history()
        if not sel:
            return
        _iid, f, inc_id = sel
        try:
            inc = json.loads(Path(f).read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            self._msg_error("复测失败", f"读取记录失败：{exc}")
            return
        confirm_msg = (f"将根据原记录 {inc_id} 的采集来源重新采集证据并重新诊断，"
                       "生成一条新的复测记录（原记录保留，并追加复测结果）。\n\n是否继续？")
        if not messagebox.askyesno("确认复测", confirm_msg, parent=self.root):
            return
        cfg = self.cfg
        logs = self._logs_dir()

        def work():
            from ..retest import retest_incident
            return retest_incident(inc, f, cfg, logs)

        def done(res: dict):
            if not isinstance(res, dict):
                res = {}
            comparison = res.get("comparison") if isinstance(res.get("comparison"), dict) else {}
            if res.get("ok"):
                summary = comparison.get("summary") or comparison.get("label") or res.get("new_incident_id") or ""
                self.status_lbl.configure(text=f"复测完成：{summary}")
            else:
                self.status_lbl.configure(text=f"复测未完成：{res.get('error') or res.get('detail') or ''}")
            self._msg_info("复测结果", presenters.retest_result_text(res))
            try:
                self.refresh_history()
            except Exception:
                pass

        self._run_bg(f"复测 {inc_id}", work, done)

    def _rollback_hist(self):
        """Restore the last whitelisted action's backup for the selected incident."""
        sel = self._selected_history()
        if not sel:
            return
        _iid, f, inc_id = sel
        try:
            inc = json.loads(Path(f).read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            self._msg_error("撤销失败", f"读取记录失败：{exc}")
            return
        try:
            from ..retest import latest_backup_file
        except Exception as exc:  # noqa: BLE001
            self._msg_info("提示", f"撤销功能暂不可用（{type(exc).__name__}: {exc}）。")
            return
        backup = latest_backup_file(inc)
        if not backup:
            self._msg_info("提示", "该记录没有可撤销的执行备份（未执行过白名单动作或已无备份）。")
            return
        if not Path(backup).exists():
            self._msg_warn("无法撤销", f"备份文件不存在：\n{backup}\n可能已被移动或删除，无法自动撤销。")
            return
        confirm_msg = f"将使用上次执行的备份恢复系统设置：\n{backup}\n\n是否确认撤销？"
        if not messagebox.askyesno("确认撤销", confirm_msg, parent=self.root):
            return
        logs = self._logs_dir()

        def work():
            from ..exec.executor import rollback
            from ..retest import append_execution_event
            rb = rollback(backup)
            rb = dict(rb) if isinstance(rb, dict) else {}
            event = dict(rb, action=rb.get("action") or "ROLLBACK")
            try:
                inc2 = json.loads(Path(f).read_text(encoding="utf-8"))
            except Exception:
                inc2 = inc
            append_execution_event(inc2, "rollback", event)
            Path(f).write_text(json.dumps(inc2, ensure_ascii=False, indent=2), encoding="utf-8")
            try:
                append_audit(logs, {
                    "ts": now_iso(), "incident_id": inc_id, "trigger": "gui-rollback",
                    "diagnosis": (inc2.get("decision") or {}).get("diagnosis"),
                    "action": event.get("action") or "ROLLBACK",
                    "execution_status": rb.get("status"),
                    "detail": rb.get("detail") or "",
                    "requires_approval": False,
                })
            except Exception:
                pass
            return rb

        def done(rb: dict):
            rb = rb if isinstance(rb, dict) else {}
            status = rb.get("status") or ("rolled_back" if rb.get("ok") else "failed")
            detail = rb.get("detail") or ""
            if rb.get("ok"):
                self.status_lbl.configure(text=f"已撤销 {inc_id} 的上次执行：{status}")
                self._msg_info("撤销结果", f"状态：{status}\n{detail}".strip())
            else:
                self.status_lbl.configure(text=f"撤销失败：{inc_id} → {status}")
                self._msg_error("撤销失败", f"状态：{status}\n{detail}".strip())
            try:
                self.refresh_history()
            except Exception:
                pass

        self._run_bg(f"撤销执行 {inc_id}", work, done)

    def _export_hist_bundle(self):
        """Export the selected incident (plus linked evidence/attachments) as a ZIP bundle."""
        sel = self._selected_history()
        if not sel:
            return
        _iid, f, inc_id = sel
        try:
            inc = json.loads(Path(f).read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            self._msg_error("导出失败", f"读取记录失败：{exc}")
            return
        logs = self._logs_dir()

        def work():
            from ..bundle import export_bundle
            return export_bundle(inc, logs)

        def done(out):
            self._last_bundle = str(out)
            self.status_lbl.configure(text=f"诊断包已导出：{out}")
            self._msg_info("已导出诊断包", f"诊断包（ZIP）已生成：\n{out}")

        self._run_bg(f"导出诊断包 {inc_id}", work, done)

    def _copy_hist_summary(self):
        """Copy a concise plain-text summary of the selected incident to the clipboard."""
        sel = self._selected_history()
        if not sel:
            return
        _iid, f, _inc_id = sel
        try:
            inc = json.loads(Path(f).read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            self._msg_error("复制失败", f"读取记录失败：{exc}")
            return
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(presenters.incident_summary_text(inc))
            self.root.update()
        except Exception as exc:  # noqa: BLE001
            self._msg_error("复制失败", f"无法写入剪贴板：{exc}")
            return
        self.status_lbl.configure(text="已复制诊断摘要到剪贴板")

    def _open_reports_dir(self):
        logs = self._logs_dir()
        cand = logs / "reports"
        d = cand if cand.exists() else logs
        try:
            d.mkdir(parents=True, exist_ok=True)
            os.startfile(str(d))
        except Exception as exc:  # noqa: BLE001
            self._msg_error("无法打开", str(exc))

    def _on_history_select(self, _event=None):
        sel = self.hist_tree.selection()
        if not sel:
            return
        iid = sel[0]
        f = self._hist_files.get(iid)
        if not f:
            return
        try:
            inc = json.loads(Path(f).read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            self._set_hist_text(f"读取失败：{exc}")
            return
        meta = self._hist_meta.get(iid) or {}
        status_label = presenters.status_zh(meta.get("status"))
        note = str(meta.get("note") or "")
        self._set_hist_text(presenters.incident_detail_text(inc, f, status_label, note))

    def _set_hist_text(self, text: str):
        self.hist_detail.configure(state="normal")
        self.hist_detail.delete("1.0", "end")
        self.hist_detail.insert("1.0", text)
        self.hist_detail.configure(state="disabled")

