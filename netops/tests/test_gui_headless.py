"""Headless GUI tests: build the tkinter App on a withdrawn root and pump events.

One App instance (withdrawn root) is shared across the tests to keep the suite
fast; every test resets the mutable state and points the logs/config paths at
a fresh temporary directory. No visible window is created, no system-mutating
action is executed. If Tk cannot be initialised on this host the class is skipped.
"""
from __future__ import annotations

import copy
import datetime
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from netops.config import WORKSPACE

ROOT = Path(__file__).resolve().parents[2]
FIX = Path(__file__).resolve().parent / "fixtures"


class GuiHeadlessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            import tkinter as tk

            root = tk.Tk()
            root.withdraw()
        except Exception as exc:  # noqa: BLE001
            raise unittest.SkipTest(f"Tk 不可用：{exc}")
        from netops.gui.app import App

        cls.root = root
        cls.app = App(root)
        cls.app.silent_errors = True
        cls._base_cfg = copy.deepcopy(cls.app.cfg)
        cls.root.update()

    @classmethod
    def tearDownClass(cls):
        try:
            cls.app._auto_ready = False
            cls.app._schedule_auto_check()
            cls.root.destroy()
        except Exception:
            pass

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.tmpdir = Path(self.tmp.name)
        app = self.app
        # stop pending timers and block config writes while resetting variables
        app._auto_ready = False
        app._schedule_auto_check()
        app.cfg = copy.deepcopy(self._base_cfg)
        app.cfg["paths"]["logs_dir"] = str(self.tmpdir / "logs")
        app.silent_errors = True
        # delivery experience state (onboarding / Npcap help / tray) must not leak
        for attr in ("_onboarding_win", "_npcap_help_win"):
            stale = getattr(app, attr, None)
            if stale is not None:
                try:
                    if stale.winfo_exists():
                        stale.destroy()
                except Exception:
                    pass
                setattr(app, attr, None)
        app._npcap_help_txt = None
        app._npcap_help_info = None
        app._tray = None
        app._current_page = "home"
        try:
            while True:
                app._tray_queue.get_nowait()
        except Exception:
            pass
        try:
            app.lbl_tray_hint.pack_forget()
        except Exception:
            pass
        app._tray_hint_visible = False
        gui_cfg = app.cfg.get("gui")
        if isinstance(gui_cfg, dict):
            gui_cfg.pop("onboarding_done", None)
        app._busy = False
        app._home_done = False
        app.last_error = None
        app._raw_json.clear()
        app._dev_paths = []
        app._dev_display = ""
        app._dev_batch_items = []
        # online-batch controls/state must not leak between tests
        app.var_online_workers.set("4")
        app.var_online_hard_timeout.set("")
        app.var_online_device_timeout.set("")
        app._online_batch_active = False
        app._online_cancel_event = None
        try:
            while True:
                app._online_progress_q.get_nowait()
        except Exception:
            pass
        app.online_btn.configure(state="normal")
        app.online_cancel_btn.configure(state="disabled")
        app.online_workers_spin.configure(state="normal")
        app.online_hard_timeout_entry.configure(state="normal")
        app.online_device_timeout_entry.configure(state="normal")
        app.online_progress_lbl.configure(text="已处理 0/0")
        app.online_progressbar.configure(maximum=1, value=0)
        app._pcap_convs = []
        app._capture_stop = None
        app._auto_last = None
        app._auto_in_progress = False
        app._hist_files.clear()
        app._hist_ids.clear()
        app._hist_meta.clear()
        app._last_report = None
        app._last_bundle = None
        app.var_auto_enabled.set(False)
        app.var_auto_minutes.set(30)
        app.var_auto_popup.set(True)
        app.var_hist_trend_days.set("7")
        app.var_hist_trend_exclude_retests.set(False)
        app.var_home_ep.set(True)
        app.var_home_dev.set(False)
        app.var_home_dev_path.set(str(WORKSPACE / "device_running_config.txt"))
        app.var_home_pcap.set(False)
        app.var_home_pcap_path.set("")
        app.var_dev_path.set(str(WORKSPACE / "device_running_config.txt"))
        app.var_dev_intent.set("")
        app.var_pcap_file.set("")
        app.var_pcap_target.set("")
        pcap_base = self._base_cfg.get("pcap") or {}
        app.var_pcap_dns_slow_ms.set(str(pcap_base.get("dns_slow_ms", 500)))
        app.var_pcap_tcp_slow_ms.set(str(pcap_base.get("tcp_slow_ms", 1000)))
        app.var_pcap_raw_auto_min_bytes.set(str(pcap_base.get("raw_auto_min_bytes", 524288)))
        app.stop_capture_btn.configure(state="disabled")
        app._auto_ready = True
        app._schedule_auto_check()
        self.root.update()

    def tearDown(self):
        # never leave background work or pending timers behind
        for attr in ("_onboarding_win", "_npcap_help_win"):
            stale = getattr(self.app, attr, None)
            if stale is not None:
                try:
                    if stale.winfo_exists():
                        stale.destroy()
                except Exception:
                    pass
                try:
                    setattr(self.app, attr, None)
                except Exception:
                    pass
        self.app._tray = None
        deadline = time.time() + 10
        while self.app._busy and time.time() < deadline:
            try:
                self.root.update()
            except Exception:
                break
            time.sleep(0.02)
        try:
            self.app._auto_ready = False
            self.app._schedule_auto_check()
            self.root.update()
        except Exception:
            pass
        self.tmp.cleanup()

    # ---------------- helpers ----------------
    def _pump(self, timeout=30.0, until=None):
        deadline = time.time() + timeout
        while time.time() < deadline:
            self.root.update()
            done = (not self.app._busy) if until is None else bool(until())
            if done:
                break
            time.sleep(0.02)
        for _ in range(8):
            self.root.update()
            time.sleep(0.01)

    def _card_text(self, card) -> str:
        return " ".join([
            str(card.lbl_title.cget("text")),
            str(card.txt.get("1.0", "end")),
            str(card.adv_txt.get("1.0", "end")),
            str(card.lbl_action.cget("text")),
            str(card.lbl_params.cget("text")),
            str(card.lbl_rollback.cget("text")),
        ])

    def _write_history_incident(self, inc_id="20261220-010000-001", **extra):
        logs = Path(self.app.cfg["paths"]["logs_dir"])
        inc_dir = logs / "incidents"
        inc_dir.mkdir(parents=True, exist_ok=True)
        inc = {
            "schema": "netops.incident.v1", "id": inc_id,
            "ts": "2026-12-20T11:00:00+08:00", "trigger": "gui-home", "mode": "gui-readonly",
            "mutations": [], "evidence": {"endpoint": {}},
            "decision": {"diagnosis": "代理配置漂移", "confidence": "high",
                         "evidence": ["系统代理启用但端口无人监听"], "advice": ["关闭系统代理"],
                         "action": "ACT_PROXY_FIX", "action_params": {}, "rollback_plan": "用备份恢复系统代理",
                         "requires_approval": True},
            "extra": {},
        }
        inc.update(extra)
        path = inc_dir / f"{inc_id}.json"
        path.write_text(json.dumps(inc, ensure_ascii=False), encoding="utf-8")
        return path, inc

    def _select_history_row(self, inc_id=None):
        self.app.show_page("history")
        self.root.update()
        rows = self.app.hist_tree.get_children()
        self.assertTrue(rows, "history tree has no rows")
        row = rows[0]
        if inc_id is not None:
            row = next((r for r in rows if self.app._hist_ids.get(r) == inc_id), None)
            self.assertIsNotNone(row, f"history row for {inc_id} not found")
        self.app.hist_tree.selection_set(row)
        self.root.update()
        return row

    def _audit_records(self):
        log = Path(self.app.cfg["paths"]["logs_dir"]) / "audit.jsonl"
        if not log.exists():
            return []
        return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line.strip()]

    # ---------------- pages + pure helpers ----------------
    def test_pages_exist_and_navigate(self):
        for key in ("home", "endpoint", "device", "pcap", "history", "settings"):
            self.assertIn(key, self.app._pages)
            self.app.show_page(key)
            self.root.update()
            self.assertTrue(self.app._pages[key].winfo_manager(), f"page {key} not shown")
        self.assertIn("设置", self.app._nav["settings"].cget("text"))
        self.assertNotIn("说明", self.app._nav["settings"].cget("text"))

    def test_endpoint_rows_helper(self):
        ev = json.loads((FIX / "endpoint_healthy.json").read_text(encoding="utf-8"))
        rows = self.app._endpoint_rows(ev)
        self.assertGreaterEqual(len(rows), 5)
        self.assertTrue(all(len(r) == 4 for r in rows))
        self.assertTrue(any(r[1] == "正常" for r in rows))
        from netops.gui import presenters

        self.assertEqual(rows, presenters.endpoint_rows(ev))
        bad = json.loads((FIX / "endpoint_dns_fail.json").read_text(encoding="utf-8"))
        bad_rows = presenters.endpoint_rows(bad)
        self.assertTrue(any(r[1] == "异常" for r in bad_rows))

    def test_decision_card_show_healthy_and_fault(self):
        healthy = {"diagnosis": "正常", "confidence": "high", "evidence": ["链路正常"], "advice": [],
                   "action": None}
        self.app.home_card.show(healthy)
        self.root.update()
        self.assertIn("正常", self.app.home_card.lbl_title.cget("text"))
        fault = {
            "diagnosis": "STP 配置风险", "confidence": "medium",
            "evidence": ["device: 1 个物理口 stp disable: GigabitEthernet1/0/2"],
            "advice": ["开启 STP"], "action": "ESCALATE",
            "action_params": {"missing": ["动作码表"]}, "rollback_plan": "人工回滚",
        }
        self.app.home_card.show(fault)
        self.root.update()
        self.assertIn("STP", self.app.home_card.lbl_title.cget("text"))
        self.assertIn("ESCALATE", self.app.home_card.lbl_action.cget("text"))
        self.assertIn("动作码表", self.app.home_card.lbl_params.cget("text"))

    # ---------------- device page ----------------
    def test_device_page_single_file(self):
        cfg = FIX / "vendor_configs" / "h3c_switch.txt"
        self.app.show_page("device")
        self.root.update()
        self.app.var_dev_path.set(str(cfg))
        self.app.var_dev_intent.set("")
        with mock.patch("netops.gui.app.messagebox.showinfo"), \
                mock.patch("netops.gui.app.messagebox.showerror"):
            self.app.run_device_check()
        self._pump(30.0)
        self.assertFalse(self.app._busy)
        rows = self.app.dev_tree.get_children()
        self.assertGreaterEqual(len(rows), 4)
        summary = self.app.dev_summary.cget("text")
        self.assertIn("H3C", summary)
        self.assertIn("接口数", summary)
        self.assertTrue(self.app.dev_scroll.winfo_manager())
        self.assertTrue(self.app.dev_tree_wrap.winfo_manager())
        self.assertFalse(self.app.dev_batch_wrap.winfo_manager())
        card_text = self._card_text(self.app.dev_card)
        self.assertIn("STP", card_text)
        self.assertIn("STP 配置风险", self.app.dev_card.lbl_title.cget("text"))
        # compliance section is rendered in the same detail scroll area
        self.assertTrue(self.app.dev_compliance_wrap.winfo_manager())
        self.assertGreaterEqual(len(self.app.dev_compliance_items), 1)
        self.assertIn("合规检查（", self.app.dev_compliance_title.cget("text"))
        self.assertTrue(any("Trunk" in it["title"] for it in self.app.dev_compliance_items))
        inc_dir = Path(self.app.cfg["paths"]["logs_dir"]) / "incidents"
        self.assertTrue(list(inc_dir.glob("*.json")))
        # no sidecar meta files yet -> still shows 未处理 in history
        self.app.show_page("history")
        self.root.update()
        hist_rows = self.app.hist_tree.get_children()
        self.assertEqual(len(hist_rows), 1)
        self.assertEqual(self.app.hist_tree.item(hist_rows[0], "values")[4], "未处理")

    def test_device_intent_passed_to_collector(self):
        from netops.collect import device as dv

        cfg = FIX / "vendor_configs" / "h3c_switch.txt"
        intent = self.tmpdir / "baseline.txt"
        intent.write_text(cfg.read_text(encoding="utf-8"), encoding="utf-8")
        seen: dict = {}
        real = dv.collect_from_file

        def fake_collect(path, intent_file=None):
            seen["intent"] = intent_file
            return real(path)

        self.app.show_page("device")
        self.app.var_dev_path.set(str(cfg))
        self.app.var_dev_intent.set(str(intent))
        with mock.patch.object(dv, "collect_from_file", new=fake_collect), \
                mock.patch("netops.gui.app.messagebox.showinfo"):
            self.app.run_device_check()
            self._pump(30.0)
        self.assertFalse(self.app._busy)
        self.assertEqual(seen.get("intent"), str(intent))

    def test_device_batch_mode(self):
        try:
            from netops.collect import batch as _batch  # noqa: F401
        except Exception:
            self.skipTest("netops.collect.batch 尚未提供")
        cfg1 = FIX / "vendor_configs" / "h3c_switch.txt"
        cfg2 = FIX / "vendor_configs" / "cisco_switch.txt"
        missing = self.tmpdir / "missing_config.txt"
        self.app.show_page("device")
        self.root.update()
        self.app._dev_paths = [str(cfg1), str(cfg2), str(missing)]
        self.app._dev_display = f"{cfg1} 等 3 个文件"
        self.app.var_dev_path.set(self.app._dev_display)
        with mock.patch("netops.gui.app.messagebox.showinfo"), \
                mock.patch("netops.gui.app.messagebox.showerror"):
            self.app.run_device_check()
        self._pump(30.0)
        self.assertFalse(self.app._busy)
        rows = self.app.dev_batch_tree.get_children()
        self.assertEqual(len(rows), 3)
        by_name = {self.app.dev_batch_tree.item(r, "values")[0]: r for r in rows}
        self.assertIn("h3c_switch.txt", by_name)
        self.assertIn("cisco_switch.txt", by_name)
        h3c_vals = self.app.dev_batch_tree.item(by_name["h3c_switch.txt"], "values")
        self.assertEqual(h3c_vals[3], "STP 配置风险")
        self.assertEqual(h3c_vals[5], "ACT_STP_ENABLE")
        cisco_vals = self.app.dev_batch_tree.item(by_name["cisco_switch.txt"], "values")
        self.assertEqual(cisco_vals[3], "VLAN/Trunk 配置不一致")
        miss_vals = self.app.dev_batch_tree.item(by_name["missing_config.txt"], "values")
        self.assertEqual(miss_vals[3], "分析失败")
        self.assertEqual(self.app.dev_batch_tree.item(by_name["missing_config.txt"], "tags"), ("bad",))
        self.assertTrue(self.app.dev_batch_wrap.winfo_manager())
        self.assertFalse(self.app.dev_scroll.winfo_manager())
        self.assertIn("批量分析", self.app.dev_batch_info.cget("text"))
        # selecting a row shows that item's decision card and summary (incl. compliance)
        self.app.dev_batch_tree.selection_set(by_name["h3c_switch.txt"])
        self.root.update()
        self.app._on_dev_batch_select()
        self.assertIn("STP", self.app.dev_card.lbl_title.cget("text"))
        batch_detail = self.app.dev_batch_detail.cget("text")
        self.assertIn("发现的问题（1）：", batch_detail)
        self.assertIn("合规检查（2 项）：", batch_detail)
        self.assertIn("Trunk 放通 VLAN 范围过大", batch_detail)
        self.assertIn("未发现 BPDU 防护/边缘端口配置", batch_detail)
        # single-file analysis switches back to the detail layout
        self.app.var_dev_path.set(str(cfg1))
        self.app.var_dev_intent.set("")
        with mock.patch("netops.gui.app.messagebox.showinfo"):
            self.app.run_device_check()
        self._pump(30.0)
        self.assertFalse(self.app._busy)
        self.assertTrue(self.app.dev_scroll.winfo_manager())
        self.assertTrue(self.app.dev_tree_wrap.winfo_manager())
        self.assertFalse(self.app.dev_batch_wrap.winfo_manager())
        self.assertGreaterEqual(len(self.app.dev_tree.get_children()), 4)

    def test_device_batch_forwards_baseline_dir(self):
        from netops.collect import batch as batch_mod

        cfg1 = FIX / "vendor_configs" / "h3c_switch.txt"
        cfg2 = FIX / "vendor_configs" / "cisco_switch.txt"
        base = self.tmpdir / "batch_baselines"
        base.mkdir()
        h3c_text = cfg1.read_text(encoding="utf-8")
        (base / "h3c_base.txt").write_text(
            h3c_text.replace(" port trunk pvid vlan 10", " port trunk pvid vlan 20", 1), encoding="utf-8")
        (base / "cisco_base.txt").write_text(cfg2.read_text(encoding="utf-8"), encoding="utf-8")
        self.app.show_page("device")
        self.root.update()
        self.app._dev_paths = [str(cfg1), str(cfg2)]
        self.app._dev_display = f"{cfg1} 等 2 个文件"
        self.app.var_dev_path.set(self.app._dev_display)
        self.app.var_dev_intent.set(str(base))
        seen = {}
        real = batch_mod.analyze_device_files

        def spy(paths, table_path=None, intent_files=None, intent_dir=None):
            seen["intent_dir"] = intent_dir
            return real(paths, table_path=table_path, intent_files=intent_files, intent_dir=intent_dir)

        with mock.patch.object(batch_mod, "analyze_device_files", new=spy), \
                mock.patch("netops.gui.app.messagebox.showinfo"), \
                mock.patch("netops.gui.app.messagebox.showerror"):
            self.app.run_device_check()
            self._pump(30.0)
        self.assertFalse(self.app._busy)
        self.assertEqual(seen.get("intent_dir"), str(base))
        rows = self.app.dev_batch_tree.get_children()
        self.assertEqual(len(rows), 2)
        by_name = {self.app.dev_batch_tree.item(r, "values")[0]: r for r in rows}
        h3c_vals = self.app.dev_batch_tree.item(by_name["h3c_switch.txt"], "values")
        self.assertEqual(h3c_vals[3], "配置漂移")

    # ---------------- online inventory batch (device page) ----------------
    def test_device_online_batch_missing_inventory(self):
        self.app.show_page("device")
        self.root.update()
        btns = self._find_widgets_by_text(self.app._pages["device"], "在线采集全部设备")
        self.assertTrue(btns, "device page should expose the online-collect button")
        for row in self.app.dev_batch_tree.get_children():
            self.app.dev_batch_tree.delete(row)
        missing = self.tmpdir / "no_such_inventory.json"
        self.app.cfg["paths"]["inventory"] = str(missing)
        with mock.patch("netops.gui.app.messagebox.showinfo") as showinfo, \
                mock.patch.object(self.app, "_run_bg") as run_bg:
            btns[0].invoke()
            self.root.update()
        self.assertFalse(self.app._busy)
        run_bg.assert_not_called()
        showinfo.assert_called_once()
        args = showinfo.call_args[0]
        self.assertEqual(args[0], "提示")
        self.assertIn("未找到设备清单", args[1])
        self.assertIn(str(missing), args[1])
        self.assertIn("inventory.example.json", args[1])
        self.assertEqual(self.app._dev_batch_items, [])
        self.assertEqual(self.app.dev_batch_tree.get_children(), ())

    def test_device_online_batch_mocked_results(self):
        try:
            import netops.collect.online_batch  # noqa: F401
        except Exception:
            self.skipTest("netops.collect.online_batch 尚未提供")
        from netops.gui import presenters

        inv = self.tmpdir / "inventory.json"
        inv.write_text(json.dumps({"devices": [
            {"name": "SW-OK", "vendor": "huawei_vrp", "host": "192.0.2.10"},
            {"name": "SW-BAD", "vendor": "generic", "host": "192.0.2.11"},
        ]}, ensure_ascii=False), encoding="utf-8")
        self.app.cfg["paths"]["inventory"] = str(inv)
        res = {
            "schema": "netops.online-batch.v1",
            "summary": {"total": 2, "ok": 1, "failed": 1, "healthy": 1, "faults": 1,
                        "by_diagnosis": {"正常": 1, "采集失败": 1}},
            "items": [
                {"file": "SW-OK", "name": "SW-OK", "host": "192.0.2.10", "device": "SW-OK",
                 "vendor": "huawei_vrp", "vendor_label": "华为 VRP", "ok": True,
                 "collector": "ssh", "diagnosis": "正常", "confidence": "high",
                 "action": None, "advice": [], "summary": "未发现明显配置问题",
                 "problems": [], "compliance": [], "overview": {},
                 "decision": {"diagnosis": "正常", "confidence": "high",
                              "evidence": ["检查通过"], "advice": [], "action": None,
                              "action_params": {}, "rollback_plan": "",
                              "requires_approval": False}},
                {"file": "SW-BAD", "name": "SW-BAD", "host": "192.0.2.11",
                 "device": "SW-BAD", "vendor": "generic", "vendor_label": "通用设备",
                 "ok": False, "collector": "ssh", "error": "TimeoutError: SSH 连接超时",
                 "diagnosis": "采集失败", "confidence": "", "action": None,
                 "advice": [], "summary": "采集失败：TimeoutError: SSH 连接超时",
                 "problems": [{"severity": "error", "item": "采集失败",
                               "detail": "TimeoutError: SSH 连接超时"}],
                 "compliance": [], "overview": {}, "decision": None, "evidence": None},
            ],
        }
        seen = {}

        def fake_analyze(cfg, inventory_path=None, *, workers=4, timeout_s=None, **kw):
            seen["cfg"] = cfg
            seen["inventory_path"] = inventory_path
            seen["workers"] = workers
            return res

        self.app.show_page("device")
        self.root.update()
        with mock.patch("netops.collect.online_batch.analyze_inventory", side_effect=fake_analyze), \
                mock.patch("netops.gui.app.messagebox.showinfo"), \
                mock.patch("netops.gui.app.messagebox.showerror"):
            self.app._run_online_batch()
            self._pump(30.0)
        self.assertFalse(self.app._busy)
        self.assertIs(seen.get("cfg"), self.app.cfg)
        self.assertEqual(seen.get("workers"), 4)
        self.assertIsNone(seen.get("inventory_path"))
        self.assertEqual(len(self.app._dev_batch_items), 2)
        self.assertIs(self.app._raw_json.get("device_batch"), res)
        rows = self.app.dev_batch_tree.get_children()
        self.assertEqual(rows, ("0", "1"))
        for i, item in enumerate(res["items"]):
            self.assertEqual(tuple(self.app.dev_batch_tree.item(str(i), "values")),
                             presenters.batch_row_values(item))
            self.assertEqual(self.app.dev_batch_tree.item(str(i), "tags"),
                             (presenters.batch_row_tag(item),))
        info = self.app.dev_batch_info.cget("text")
        for part in ("在线采集", "共 2 台", "成功 1", "失败 1", "正常 1", "异常 1"):
            self.assertIn(part, info)
        self.assertIn("点击任意一行", info)
        self.assertTrue(self.app.dev_batch_wrap.winfo_manager())
        self.assertFalse(self.app.dev_scroll.winfo_manager())
        # the first row is selected automatically and rendered in the shared detail area
        self.assertEqual(self.app.dev_batch_tree.selection(), ("0",))
        self.assertIn("网络正常", self.app.dev_card.lbl_title.cget("text"))
        self.assertIn("未发现明显配置问题", self.app.dev_batch_detail.cget("text"))
        # selecting the failed device shows its failure detail and decision card
        self.app.dev_batch_tree.selection_set("1")
        self.root.update()
        self.app._on_dev_batch_select()
        self.assertIn("采集失败", self.app.dev_card.lbl_title.cget("text"))
        detail = self.app.dev_batch_detail.cget("text")
        self.assertIn("采集失败", detail)
        self.assertIn("TimeoutError", detail)

    def test_device_online_batch_empty_results(self):
        try:
            import netops.collect.online_batch  # noqa: F401
        except Exception:
            self.skipTest("netops.collect.online_batch 尚未提供")
        inv = self.tmpdir / "inventory.json"
        inv.write_text(json.dumps({"devices": []}), encoding="utf-8")
        self.app.cfg["paths"]["inventory"] = str(inv)
        res = {"schema": "netops.online-batch.v1", "items": [],
               "summary": {"total": 0, "ok": 0, "failed": 0, "healthy": 0,
                           "faults": 0, "by_diagnosis": {}}}
        self.app.show_page("device")
        self.root.update()
        with mock.patch("netops.collect.online_batch.analyze_inventory", return_value=res), \
                mock.patch("netops.gui.app.messagebox.showinfo"), \
                mock.patch("netops.gui.app.messagebox.showerror"):
            self.app._run_online_batch()
            self._pump(30.0)
        self.assertFalse(self.app._busy)
        self.assertEqual(self.app._dev_batch_items, [])
        self.assertEqual(self.app.dev_batch_tree.get_children(), ())
        info = self.app.dev_batch_info.cget("text")
        self.assertIn("在线采集", info)
        self.assertIn("共 0 台", info)
        self.assertIn("未获取到设备", info)
        self.assertTrue(self.app.dev_batch_wrap.winfo_manager())
        self.assertEqual(self.app.dev_batch_tree.selection(), ())
        self.assertIn("请选择上方列表", self.app.dev_card.lbl_title.cget("text"))
        self.assertEqual(self.app.dev_batch_detail.cget("text"), "")


    def test_device_online_batch_controls_defaults_and_workers(self):
        inv = self.tmpdir / "inventory.json"
        inv.write_text(json.dumps({"devices": [{"name": "SW-A", "host": "192.0.2.1"}]}),
                       encoding="utf-8")
        self.app.cfg["paths"]["inventory"] = str(inv)
        self.app.show_page("device")
        self.root.update()
        spin = self.app.online_workers_spin
        self.assertEqual(float(spin.cget("from")), 1.0)
        self.assertEqual(float(spin.cget("to")), 16.0)
        self.assertEqual(self.app.var_online_workers.get(), "4")
        self.assertEqual(self.app._online_workers_value(), 4)
        self.assertEqual(str(self.app.online_cancel_btn.cget("state")), "disabled")
        self.assertEqual(str(self.app.online_btn.cget("state")), "normal")
        self.assertEqual(self.app.online_progress_lbl.cget("text"), "已处理 0/0")
        for raw, expected in (("1", 1), ("16", 16), ("0", 1), ("99", 16), ("-5", 1),
                              ("abc", 4), ("", 4)):
            with self.subTest(raw=raw):
                self.app.var_online_workers.set(raw)
                self.assertEqual(self.app._online_workers_value(), expected)
        self.app.var_online_workers.set("7")
        seen = {}

        def fake_analyze(cfg, inventory_path=None, *, workers=4, timeout_s=None, **kw):
            seen["workers"] = workers
            seen["kw"] = dict(kw)
            return {"schema": "netops.online-batch.v1",
                    "summary": {"total": 1, "ok": 1, "failed": 0, "healthy": 1,
                                "faults": 0, "by_diagnosis": {"正常": 1}},
                    "items": []}

        with mock.patch("netops.collect.online_batch.analyze_inventory", side_effect=fake_analyze), \
                mock.patch("netops.gui.app.messagebox.showinfo"), \
                mock.patch("netops.gui.app.messagebox.showerror"):
            self.app._run_online_batch()
            self._pump(15.0)
        self.assertFalse(self.app._busy)
        self.assertEqual(seen.get("workers"), 7)
        self.assertIn("cancel_event", seen.get("kw", {}))
        self.assertTrue(callable(seen.get("kw", {}).get("progress_cb")))
        self.assertEqual(self.app.online_progress_lbl.cget("text"), "已处理 1/1")
        self.assertEqual(str(self.app.online_btn.cget("state")), "normal")
        self.assertEqual(str(self.app.online_cancel_btn.cget("state")), "disabled")

    def test_device_online_batch_progress_updates_and_controls_during_run(self):
        inv = self.tmpdir / "inventory.json"
        inv.write_text(json.dumps({"devices": [
            {"name": "SW-A", "host": "192.0.2.1", "user": "ro"},
            {"name": "SW-B", "host": "192.0.2.2", "user": "ro"},
            {"name": "SW-C", "host": "192.0.2.3", "user": "ro"},
        ]}), encoding="utf-8")
        self.app.cfg["paths"]["inventory"] = str(inv)
        self.app.var_online_workers.set("1")
        ok_ev = json.loads((FIX / "device_healthy.json").read_text(encoding="utf-8"))
        gate = threading.Event()
        started = threading.Event()

        def fake_collect(dev, cfg):
            if dev["name"] == "SW-B":
                started.set()
                gate.wait(20)
            return json.loads(json.dumps(ok_ev))

        self.app.show_page("device")
        self.root.update()
        with mock.patch("netops.collect.online_batch.collect_online", side_effect=fake_collect), \
                mock.patch("netops.gui.app.messagebox.showinfo"), \
                mock.patch("netops.gui.app.messagebox.showerror"):
            try:
                self.app._run_online_batch()
                self._pump(10.0, until=lambda: self.app.online_progress_lbl.cget("text") == "已处理 1/3")
                self.assertTrue(started.wait(5))
                self.assertTrue(self.app._busy)
                self.assertEqual(str(self.app.online_btn.cget("state")), "disabled")
                self.assertEqual(str(self.app.online_cancel_btn.cget("state")), "normal")
                self.assertEqual(str(self.app.online_workers_spin.cget("state")), "disabled")
                self.assertEqual(self.app.online_progress_lbl.cget("text"), "已处理 1/3")
                self.assertEqual(float(self.app.online_progressbar.cget("value")), 1.0)
                gate.set()
                self._pump(15.0)
            finally:
                gate.set()
        self.assertFalse(self.app._busy)
        self.assertEqual(self.app.online_progress_lbl.cget("text"), "已处理 3/3")
        self.assertEqual(float(self.app.online_progressbar.cget("value")), 3.0)
        self.assertEqual(str(self.app.online_btn.cget("state")), "normal")
        self.assertEqual(str(self.app.online_cancel_btn.cget("state")), "disabled")
        self.assertEqual(str(self.app.online_workers_spin.cget("state")), "normal")
        self.assertEqual(len(self.app._dev_batch_items), 3)
        info = self.app.dev_batch_info.cget("text")
        self.assertIn("共 3 台", info)
        self.assertIn("成功 3", info)
        self.assertNotIn("已取消", info)

    def test_device_online_batch_cancel_button_stops_waiting(self):
        inv = self.tmpdir / "inventory.json"
        inv.write_text(json.dumps({"devices": [
            {"name": "SW-A", "host": "192.0.2.1", "user": "ro"},
            {"name": "SW-B", "host": "192.0.2.2", "user": "ro"},
            {"name": "SW-C", "host": "192.0.2.3", "user": "ro"},
        ]}), encoding="utf-8")
        self.app.cfg["paths"]["inventory"] = str(inv)
        self.app.var_online_workers.set("1")
        ok_ev = json.loads((FIX / "device_healthy.json").read_text(encoding="utf-8"))
        started = threading.Event()
        release = threading.Event()

        def fake_collect(dev, cfg):
            if dev["name"] == "SW-B":
                started.set()
                release.wait(30)
            return json.loads(json.dumps(ok_ev))

        self.app.show_page("device")
        self.root.update()
        t0 = time.monotonic()
        try:
            with mock.patch("netops.collect.online_batch.collect_online", side_effect=fake_collect), \
                    mock.patch("netops.gui.app.messagebox.showinfo"), \
                    mock.patch("netops.gui.app.messagebox.showerror"):
                self.app._run_online_batch()
                self._pump(10.0, until=lambda: self.app.online_progress_lbl.cget("text") == "已处理 1/3")
                self.assertTrue(started.wait(5))
                event = self.app._online_cancel_event
                self.assertIsNotNone(event)
                self.assertFalse(event.is_set())
                self.assertTrue(self.app._online_batch_active)
                self.app.online_cancel_btn.invoke()
                self.assertTrue(event.is_set())
                self.assertEqual(str(self.app.online_cancel_btn.cget("state")), "disabled")
                self._pump(10.0)
        finally:
            release.set()
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 8.0, "取消 must not wait for the hung collector")
        self.assertFalse(self.app._busy)
        self.assertIsNone(self.app._online_cancel_event)
        self.assertFalse(self.app._online_batch_active)
        items = self.app._dev_batch_items
        self.assertEqual([it["name"] for it in items], ["SW-A", "SW-B", "SW-C"])
        self.assertEqual([it["ok"] for it in items], [True, False, False])
        self.assertEqual([bool(it.get("cancelled")) for it in items], [False, True, True])
        info = self.app.dev_batch_info.cget("text")
        for part in ("共 3 台", "成功 1", "失败 2", "已取消 2 台"):
            self.assertIn(part, info)
        progress_text = str(self.app.online_progress_lbl.cget("text"))
        self.assertIn("已处理 3/3", progress_text)
        self.assertIn("已取消 2", progress_text)
        self.assertEqual(str(self.app.online_btn.cget("state")), "normal")
        self.assertEqual(str(self.app.online_cancel_btn.cget("state")), "disabled")
        self.assertEqual(str(self.app.online_workers_spin.cget("state")), "normal")
        self.assertEqual(str(self.app.online_hard_timeout_entry.cget("state")), "normal")
        self.assertEqual(self.app.dev_batch_tree.get_children(), ("0", "1", "2"))
        self.assertEqual(self.app.dev_batch_tree.item("0", "values")[3], "正常")
        self.assertEqual(self.app.dev_batch_tree.item("1", "values")[3], "已取消")
        self.assertEqual(self.app.dev_batch_tree.item("1", "tags"), ("warn",))
        self.assertEqual(self.app.dev_batch_tree.item("2", "tags"), ("warn",))
        self.app.dev_batch_tree.selection_set("1")
        self.root.update()
        self.app._on_dev_batch_select()
        self.assertIn("已取消", self.app.dev_card.lbl_title.cget("text"))
        self.assertNotIn("分析失败", self.app.dev_card.lbl_title.cget("text"))
        self.assertIn("采集未完成", self.app.dev_batch_detail.cget("text"))

    def test_device_online_batch_cancel_without_active_run_is_noop(self):
        self.app._online_cancel_event = None
        self.app._online_batch_active = False
        self.app._cancel_online_batch()
        self.root.update()
        self.assertEqual(str(self.app.online_cancel_btn.cget("state")), "disabled")
        self.assertEqual(self.app.online_progress_lbl.cget("text"), "已处理 0/0")

    def test_device_online_hard_timeout_input_validation_and_forwarding(self):
        inv = self.tmpdir / "inventory.json"
        inv.write_text(json.dumps({"devices": [{"name": "SW-A", "host": "192.0.2.1"}]}),
                       encoding="utf-8")
        self.app.cfg["paths"]["inventory"] = str(inv)
        self.app.show_page("device")
        self.root.update()
        page = self.app._pages["device"]
        self.assertTrue(self._find_widgets_by_text(page, "整批硬超时（秒）："))
        self.assertEqual(self.app.var_online_hard_timeout.get(), "")
        self.assertIsNone(self.app._online_hard_timeout_value())
        self.assertEqual(str(self.app.online_hard_timeout_entry.cget("state")), "normal")
        for raw, expected in (("", None), ("0", None), (" 0 ", None), ("0.0", None),
                              ("5", 5.0), ("0.5", 0.5), ("12.5", 12.5), (" 7 ", 7.0)):
            with self.subTest(raw=raw):
                self.app.var_online_hard_timeout.set(raw)
                self.assertEqual(self.app._online_hard_timeout_value(), expected)
        for raw in ("-1", "-0.5", "abc", "5s", "nan", "inf", "-inf"):
            with self.subTest(raw=raw):
                self.app.var_online_hard_timeout.set(raw)
                with self.assertRaises(ValueError) as cm:
                    self.app._online_hard_timeout_value()
                self.assertIn("硬超时", str(cm.exception))
        # invalid input is reported and never starts a batch
        for raw in ("-1", "abc", "nan"):
            with self.subTest(raw=raw):
                self.app.var_online_hard_timeout.set(raw)
                self.app.last_error = None
                with mock.patch("netops.collect.online_batch.analyze_inventory") as analyze, \
                        mock.patch("netops.gui.app.messagebox.showinfo") as info, \
                        mock.patch.object(self.app, "_run_bg") as run_bg:
                    self.app._run_online_batch()
                    self.root.update()
                analyze.assert_not_called()
                run_bg.assert_not_called()
                info.assert_called_once()
                self.assertEqual(info.call_args[0][0], "提示")
                self.assertIn("硬超时", info.call_args[0][1])
                self.assertFalse(self.app._busy)
                self.assertFalse(self.app._online_batch_active)
                self.assertIn("硬超时", self.app.last_error[0])
        # blank -> hard_timeout_s=None; decimal -> float forwarded; input disabled while running
        res = {"schema": "netops.online-batch.v1",
               "summary": {"total": 1, "ok": 1, "failed": 0, "healthy": 1,
                           "faults": 0, "by_diagnosis": {"正常": 1}},
               "items": []}
        seen = {}
        started = threading.Event()
        release = threading.Event()

        def fake_analyze(cfg, inventory_path=None, *, workers=4, timeout_s=None, **kw):
            seen["cfg"] = cfg
            seen["workers"] = workers
            seen["kw"] = dict(kw)
            started.set()
            release.wait(15)
            return res

        try:
            with mock.patch("netops.collect.online_batch.analyze_inventory", side_effect=fake_analyze), \
                    mock.patch("netops.gui.app.messagebox.showinfo"), \
                    mock.patch("netops.gui.app.messagebox.showerror"):
                self.app.var_online_hard_timeout.set("")
                self.app._run_online_batch()
                self.assertTrue(started.wait(5))
                self.assertEqual(str(self.app.online_hard_timeout_entry.cget("state")), "disabled")
                self.assertEqual(str(self.app.online_workers_spin.cget("state")), "disabled")
                self.assertEqual(str(self.app.online_btn.cget("state")), "disabled")
                self.assertEqual(str(self.app.online_cancel_btn.cget("state")), "normal")
                release.set()
                self._pump(15.0)
                self.assertFalse(self.app._busy)
                self.assertIs(seen.get("cfg"), self.app.cfg)
                self.assertEqual(seen.get("workers"), 4)
                self.assertIn("hard_timeout_s", seen.get("kw", {}))
                self.assertIsNone(seen["kw"].get("hard_timeout_s"))
                self.assertIn("cancel_event", seen["kw"])
                self.assertTrue(callable(seen["kw"].get("progress_cb")))
                self.assertEqual(str(self.app.online_hard_timeout_entry.cget("state")), "normal")
                self.assertEqual(str(self.app.online_workers_spin.cget("state")), "normal")
                self.assertEqual(str(self.app.online_btn.cget("state")), "normal")
                self.assertEqual(str(self.app.online_cancel_btn.cget("state")), "disabled")
                # decimal seconds -> float passed through
                started.clear()
                release.clear()
                seen.clear()
                self.app.var_online_hard_timeout.set("2.5")
                self.app._run_online_batch()
                self.assertTrue(started.wait(5))
                self.assertEqual(str(self.app.online_hard_timeout_entry.cget("state")), "disabled")
                release.set()
                self._pump(15.0)
                self.assertFalse(self.app._busy)
                self.assertEqual(seen["kw"].get("hard_timeout_s"), 2.5)
                self.assertEqual(str(self.app.online_hard_timeout_entry.cget("state")), "normal")
                self.assertEqual(self.app.var_online_hard_timeout.get(), "2.5")
        finally:
            release.set()

    def test_device_online_per_device_timeout_input_and_forwarding(self):
        inv = self.tmpdir / "inventory.json"
        inv.write_text(json.dumps({"devices": [{"name": "SW-A", "host": "192.0.2.1"}]}), encoding="utf-8")
        self.app.cfg["paths"]["inventory"] = str(inv)
        self.app.show_page("device")
        self.root.update()
        page = self.app._pages["device"]
        self.assertTrue(self._find_widgets_by_text(page, "单设备超时（秒）："))
        self.assertEqual(self.app.var_online_device_timeout.get(), "")
        self.assertIsNone(self.app._online_device_timeout_value())
        for raw, expected in (("", None), ("0", None), (" 0 ", None), ("0.0", None),
                              ("5", 5.0), ("0.5", 0.5), (" 7 ", 7.0)):
            with self.subTest(raw=raw):
                self.app.var_online_device_timeout.set(raw)
                self.assertEqual(self.app._online_device_timeout_value(), expected)
        for raw in ("-1", "abc", "5s", "nan", "inf"):
            with self.subTest(raw=raw):
                self.app.var_online_device_timeout.set(raw)
                with self.assertRaises(ValueError) as cm:
                    self.app._online_device_timeout_value()
                self.assertIn("单设备超时", str(cm.exception))
        # per-device timeout forwarded; control disabled while running
        res = {"schema": "netops.online-batch.v1",
               "summary": {"total": 1, "ok": 0, "failed": 1, "healthy": 0,
                           "faults": 0, "by_diagnosis": {"采集失败": 1}},
               "items": []}
        seen = {}
        started = threading.Event()
        release = threading.Event()

        def fake_analyze(cfg, inventory_path=None, *, workers=4, timeout_s=None, **kw):
            seen["kw"] = dict(kw)
            started.set()
            release.wait(15)
            return res

        try:
            with mock.patch("netops.collect.online_batch.analyze_inventory", side_effect=fake_analyze), \
                    mock.patch("netops.gui.app.messagebox.showinfo"), \
                    mock.patch("netops.gui.app.messagebox.showerror"):
                self.app.var_online_device_timeout.set("0.8")
                self.app._run_online_batch()
                self.assertTrue(started.wait(5))
                self.assertEqual(str(self.app.online_device_timeout_entry.cget("state")), "disabled")
                release.set()
                self._pump(15.0)
                self.assertFalse(self.app._busy)
                self.assertEqual(seen["kw"].get("per_device_timeout_s"), 0.8)
                self.assertEqual(str(self.app.online_device_timeout_entry.cget("state")), "normal")
                self.assertEqual(self.app.var_online_device_timeout.get(), "0.8")
        finally:
            release.set()
        # presenter labels distinguish per-device timeouts from batch hard timeouts
        from netops.gui import presenters
        item = {"file": "a.txt", "device": "SW-A", "timed_out": True, "timeout_scope": "per_device",
                "cancelled": False, "ok": False, "error": "单设备超时"}
        self.assertEqual(presenters.batch_row_values(item)[3], "单设备超时")
        self.assertEqual(presenters.batch_item_decision(item)["diagnosis"], "单设备超时")
        self.assertIn("单设备超时", presenters.batch_item_summary_text(item))

    def test_settings_check_update_button_and_handlers(self):
        self.app.show_page("settings")
        self.root.update()
        page = self.app._pages["settings"]
        self.assertTrue(hasattr(self.app, "btn_check_update"))
        self.assertTrue(self._find_widgets_by_text(page, "软件更新"))
        self.assertTrue(self._find_widgets_by_text(page, "检查更新…"))
        fake = {"current": "0.3.0", "latest": "0.4.0", "update_available": True,
                "release": {"html_url": "https://example.invalid/release"}}
        # Cancel: nothing is opened or launched.
        with mock.patch("netops.update.check_update", return_value=fake), \
                mock.patch("netops.gui.pages_settings.messagebox.askyesnocancel", return_value=None) as ask, \
                mock.patch("netops.gui.pages_settings.webbrowser.open") as open_url, \
                mock.patch("netops.update.prepare_installer") as prep:
            self.app._check_update()
            self._pump(15.0)
        ask.assert_called_once()
        self.assertIn("0.4.0", ask.call_args[0][1])
        open_url.assert_not_called()
        prep.assert_not_called()
        # "No" opens the Release page in the browser.
        with mock.patch("netops.update.check_update", return_value=fake), \
                mock.patch("netops.gui.pages_settings.messagebox.askyesnocancel", return_value=False), \
                mock.patch("netops.gui.pages_settings.webbrowser.open") as open_url:
            self.app._check_update()
            self._pump(15.0)
        open_url.assert_called_once_with("https://example.invalid/release")
        # "Yes": prepare_installer -> launch_installer -> info dialog (never silent).
        art = {"path": "C:/tmp/NetOps-Setup.exe", "sha256": "ab" * 32, "size": 10,
               "name": "NetOps-Setup.exe"}
        with mock.patch("netops.update.check_update", return_value=fake), \
                mock.patch("netops.gui.pages_settings.messagebox.askyesnocancel", return_value=True), \
                mock.patch("netops.update.prepare_installer", return_value=art) as prep, \
                mock.patch("netops.update.launch_installer", return_value=4242) as launch, \
                mock.patch("netops.gui.pages_settings.messagebox.showinfo") as info:
            self.app._check_update()
            self._pump(20.0)
        prep.assert_called_once()
        launch.assert_called_once_with("C:/tmp/NetOps-Setup.exe")
        self.assertTrue(info.called)
        self.assertIn("4242", info.call_args[0][1])
        self.assertIn("已启动", info.call_args[0][1])
        # no update: info only, no installer.
        with mock.patch("netops.update.check_update",
                        return_value={"current": "0.4.0", "latest": "0.4.0",
                                      "update_available": False, "release": {}}), \
                mock.patch("netops.gui.pages_settings.messagebox.showinfo") as info, \
                mock.patch("netops.update.prepare_installer") as prep:
            self.app._check_update()
            self._pump(15.0)
        info.assert_called_once()
        self.assertIn("最新", info.call_args[0][1])
        prep.assert_not_called()
    def test_device_online_batch_hard_timeout_marks_timed_out_rows(self):
        inv = self.tmpdir / "inventory.json"
        inv.write_text(json.dumps({"devices": [
            {"name": "SW-A", "host": "192.0.2.1", "user": "ro"},
            {"name": "SW-B", "host": "192.0.2.2", "user": "ro"},
        ]}), encoding="utf-8")
        self.app.cfg["paths"]["inventory"] = str(inv)
        self.app.var_online_workers.set("1")
        self.app.var_online_hard_timeout.set("0.5")
        ok_ev = json.loads((FIX / "device_healthy.json").read_text(encoding="utf-8"))
        started = threading.Event()
        release = threading.Event()

        def fake_collect(dev, cfg):
            if dev["name"] == "SW-B":
                started.set()
                release.wait(30)
            return json.loads(json.dumps(ok_ev))

        self.app.show_page("device")
        self.root.update()
        t0 = time.monotonic()
        try:
            with mock.patch("netops.collect.online_batch.collect_online", side_effect=fake_collect), \
                    mock.patch("netops.gui.app.messagebox.showinfo"), \
                    mock.patch("netops.gui.app.messagebox.showerror"):
                self.app._run_online_batch()
                self._pump(12.0)
        finally:
            release.set()
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 8.0, "整批硬超时不应等待卡住的采集线程")
        self.assertFalse(self.app._busy)
        self.assertFalse(self.app._online_batch_active)
        items = self.app._dev_batch_items
        self.assertEqual([it["name"] for it in items], ["SW-A", "SW-B"])
        self.assertEqual([it["ok"] for it in items], [True, False])
        self.assertEqual([bool(it.get("timed_out")) for it in items], [False, True])
        self.assertEqual([bool(it.get("cancelled")) for it in items], [False, False])
        self.assertEqual(self.app.dev_batch_tree.item("0", "values")[3], "正常")
        self.assertEqual(self.app.dev_batch_tree.item("1", "values")[3], "硬超时")
        self.assertEqual(self.app.dev_batch_tree.item("1", "tags"), ("warn",))
        info = self.app.dev_batch_info.cget("text")
        for part in ("共 2 台", "成功 1", "失败 1", "硬超时 1 台"):
            self.assertIn(part, info)
        progress_text = str(self.app.online_progress_lbl.cget("text"))
        self.assertIn("已处理 2/2", progress_text)
        self.assertIn("硬超时 1", progress_text)
        self.app.dev_batch_tree.selection_set("1")
        self.root.update()
        self.app._on_dev_batch_select()
        title = self.app.dev_card.lbl_title.cget("text")
        self.assertIn("硬超时", title)
        self.assertNotIn("分析失败", title)
        detail = self.app.dev_batch_detail.cget("text")
        self.assertIn("采集未完成", detail)
        self.assertIn("硬超时", detail)
        self.assertIn("BatchTimeoutError", detail)
        self.assertNotIn("分析失败", detail)
        self.assertEqual(str(self.app.online_hard_timeout_entry.cget("state")), "normal")

    # ---------------- compliance (device page + batch summary) ----------------
    def _find_widgets_by_text(self, widget, text):
        out = []
        for child in widget.winfo_children():
            try:
                if child.winfo_class() in ("Button", "Label") and str(child.cget("text")) == text:
                    out.append(child)
            except Exception:
                pass
            out.extend(self._find_widgets_by_text(child, text))
        return out

    def test_device_compliance_rows_synthetic_real_and_h3c(self):
        from netops.collect import device as dv
        from netops.gui import presenters

        # synthetic evidence: Telnet enabled -> error row with bad tag, advice + vendor commands
        ev = {"meta": {"vendor": "huawei_vrp", "device": "SW-Test"}, "interfaces": {},
              "security": {"telnet_lines": ["telnet server enable"]}}
        rows = presenters.device_compliance_rows(ev)
        telnet = next((r for r in rows if "Telnet" in r[1]), None)
        self.assertIsNotNone(telnet)
        self.assertEqual(len(telnet), 4)
        self.assertEqual(telnet[0], "错误")
        self.assertEqual(telnet[3], "bad")
        self.assertIn("telnet server enable", telnet[2])
        self.assertIn("建议：", telnet[2])
        self.assertIn("undo telnet server enable", telnet[2])

        # real Huawei fixture: collect_from_file attaches the parsed security section,
        # and the presenter surfaces Telnet + plain HTTP + weak password policy + over-wide trunk
        real = WORKSPACE / "device_running_config.txt"
        real_ev = dv.collect_from_file(real)
        self.assertIn("security", real_ev, "collect_from_file 应在证据中附带 security 段")
        self.assertIn("telnet server enable", real_ev["security"].get("telnet_lines") or [])
        rrows = presenters.device_compliance_rows(real_ev)
        self.assertGreaterEqual(len(rrows), 4)
        titles = [r[1] for r in rrows]
        joined = "\n".join(titles)
        for needle in ("Telnet", "HTTP", "口令策略", "Trunk"):
            self.assertIn(needle, joined)
        for sev, _title, detail, tag in rrows:
            self.assertIn(sev, ("错误", "警告", "提示"))
            self.assertIn(tag, ("bad", "warn", "note"))
            self.assertIn("建议：", detail)
        telnet_row = next(r for r in rrows if "Telnet" in r[1])
        self.assertEqual((telnet_row[0], telnet_row[3]), ("错误", "bad"))
        http_row = next(r for r in rrows if "HTTP" in r[1])
        self.assertEqual((http_row[0], http_row[3]), ("警告", "warn"))
        # irreversible-cipher passwords in the real sample must NOT be flagged as plaintext
        self.assertFalse(any("可逆" in t or "明文/可逆" in t for t in titles))
        # commands rendered as text only, never executed
        self.assertIn("不会自动下发", telnet_row[2])

        # h3c fixture: interface-based findings only (trunk allow all / no BPDU guard) still rows
        h3c = dv.collect_from_file(FIX / "vendor_configs" / "h3c_switch.txt")
        hrows = presenters.device_compliance_rows(h3c)
        self.assertTrue(hrows)
        self.assertTrue(all(len(r) == 4 for r in hrows))
        self.assertTrue(all(r[3] in ("bad", "warn", "note") for r in hrows))
        self.assertTrue(any("Trunk" in r[1] for r in hrows))

        # clean evidence -> single green ok row
        clean = presenters.device_compliance_rows({"meta": {"vendor": "huawei_vrp"}, "interfaces": {}})
        self.assertEqual(len(clean), 1)
        self.assertEqual(clean[0][0], "正常")
        self.assertEqual(clean[0][3], "ok")
        self.assertIn("未发现", clean[0][1])
        self.assertIn("Trunk", clean[0][2])
        # malformed / unknown vendors never raise
        self.assertIsInstance(presenters.device_compliance_rows({}), list)
        self.assertIsInstance(presenters.device_compliance_rows(None), list)

    def test_render_device_compliance_cards(self):
        from netops.collect import device as dv
        from netops.gui import presenters

        ev = dv.collect_from_file(FIX / "vendor_configs" / "h3c_switch.txt")
        rows = presenters.device_compliance_rows(ev)
        self.assertGreaterEqual(len(rows), 1)
        self.app.show_page("device")
        self.root.update()
        self.app._render_device_compliance(rows)
        self.root.update()
        items = self.app.dev_compliance_items
        self.assertEqual(len(items), len(rows))
        cards = self.app.dev_compliance_box.winfo_children()
        self.assertEqual(len(cards), len(rows))
        for it in items:
            self.assertEqual(set(it), {"severity", "title", "detail", "tag"})
            self.assertIn(it["tag"], ("bad", "warn", "note", "ok"))
        title = self.app.dev_compliance_title.cget("text")
        self.assertEqual(title, f"合规检查（{len(rows)} 项风险）")
        # every card shows severity label + title + full detail (wrapped, not truncated)
        texts = []
        for card in cards:
            for w in card.winfo_children():
                if w.winfo_class() == "Label":
                    texts.append(str(w.cget("text")))
                for sub in w.winfo_children():
                    if sub.winfo_class() == "Label":
                        texts.append(str(sub.cget("text")))
        for it in items:
            self.assertTrue(any(it["severity"] == t for t in texts))
            self.assertTrue(any(it["title"] in t for t in texts))
            self.assertTrue(any(it["detail"] in t for t in texts))

        # re-render replaces old cards; a clean device shows one green row + clean title
        clean_rows = presenters.device_compliance_rows({"meta": {"vendor": "huawei_vrp"}, "interfaces": {}})
        self.app._render_device_compliance(clean_rows)
        self.root.update()
        self.assertEqual(len(self.app.dev_compliance_box.winfo_children()), 1)
        self.assertEqual(len(self.app.dev_compliance_items), 1)
        self.assertEqual(self.app.dev_compliance_items[0]["tag"], "ok")
        self.assertIn("未发现明显合规风险", self.app.dev_compliance_items[0]["title"])
        self.assertEqual(self.app.dev_compliance_title.cget("text"), "合规检查（未发现明显风险）")
        # the section lives inside the single-device ScrollFrame, right after 发现的问题
        self.assertTrue(self.app.dev_scroll._is_mine(self.app.dev_compliance_wrap))
        self.assertIs(self.app.dev_compliance_wrap.master, self.app.dev_scroll.inner)
        slaves = self.app.dev_scroll.inner.pack_slaves()
        self.assertLess(slaves.index(self.app.dev_problems_wrap), slaves.index(self.app.dev_compliance_wrap))
        self.assertLess(slaves.index(self.app.dev_compliance_wrap), slaves.index(self.app.dev_card))

    def test_device_page_real_config_shows_compliance_cards(self):
        """Full GUI flow on the real Huawei sample: collect -> compliance rows -> cards."""
        self.app.show_page("device")
        self.root.update()
        self.app.var_dev_path.set(str(WORKSPACE / "device_running_config.txt"))
        self.app.var_dev_intent.set("")
        with mock.patch("netops.gui.app.messagebox.showinfo"), \
                mock.patch("netops.gui.app.messagebox.showerror"):
            self.app.run_device_check()
        self._pump(30.0)
        self.assertFalse(self.app._busy)
        self.assertIsNone(self.app.last_error)
        # existing sections still render alongside the new compliance section
        self.assertTrue(self.app.dev_scroll.winfo_manager())
        self.assertTrue(self.app.dev_compliance_wrap.winfo_manager())
        self.assertGreaterEqual(len(self.app.dev_problem_items), 1)
        items = self.app.dev_compliance_items
        self.assertGreaterEqual(len(items), 4)
        titles = " ".join(it["title"] for it in items)
        for needle in ("Telnet", "HTTP", "口令策略", "Trunk"):
            self.assertIn(needle, titles)
        self.assertEqual(len(self.app.dev_compliance_box.winfo_children()), len(items))
        self.assertEqual(self.app.dev_compliance_title.cget("text"),
                         f"合规检查（{len(items)} 项风险）")
        telnet = next(it for it in items if "Telnet" in it["title"])
        self.assertEqual((telnet["severity"], telnet["tag"]), ("错误", "bad"))
        self.assertIn("undo telnet server enable", telnet["detail"])
        self.assertIn("不会自动下发", telnet["detail"])
        # the rendered Telnet card carries the full detail text (wrapped label, not truncated)
        card_texts = []
        for card in self.app.dev_compliance_box.winfo_children():
            for w in card.winfo_children():
                if w.winfo_class() == "Label":
                    card_texts.append(str(w.cget("text")))
                for sub in w.winfo_children():
                    if sub.winfo_class() == "Label":
                        card_texts.append(str(sub.cget("text")))
        self.assertTrue(any("undo telnet server enable" in t for t in card_texts))

    def test_device_baseline_directory_picker(self):
        self.app.show_page("device")
        self.root.update()
        base = self.tmpdir / "baselines"
        base.mkdir()
        # the 基线目录… button exists on the device page and sets var_dev_intent
        btns = self._find_widgets_by_text(self.app._pages["device"], "基线目录…")
        self.assertTrue(btns, "基线目录… button not found")
        self.app.var_dev_intent.set("")
        with mock.patch("netops.gui.app.filedialog.askdirectory", return_value=str(base)) as ask:
            btns[0].invoke()
        ask.assert_called_once_with(title="选择规划基线目录（按设备名自动匹配）")
        self.assertEqual(self.app.var_dev_intent.get(), str(base))
        # existing 浏览… and 清空 buttons are kept
        self.assertTrue(self._find_widgets_by_text(self.app._pages["device"], "浏览…"))
        self.assertTrue(self._find_widgets_by_text(self.app._pages["device"], "清空"))
        # cancelling the dialog keeps the previous value
        self.app.var_dev_intent.set("C:/keep-me")
        with mock.patch("netops.gui.app.filedialog.askdirectory", return_value=""):
            self.app._browse_dev_intent_dir()
        self.assertEqual(self.app.var_dev_intent.get(), "C:/keep-me")
        # a directory baseline passes run_device_check's existence guard and reaches the collector
        from netops.collect import device as dv
        seen = {}
        real = dv.collect_from_file

        def fake_collect(path, intent_file=None):
            seen["intent"] = intent_file
            return real(path)

        cfg = FIX / "vendor_configs" / "h3c_switch.txt"
        self.app.var_dev_path.set(str(cfg))
        self.app.var_dev_intent.set(str(base))
        with mock.patch.object(dv, "collect_from_file", new=fake_collect), \
                mock.patch("netops.gui.app.messagebox.showinfo") as info:
            self.app.run_device_check()
            self._pump(30.0)
        self.assertFalse(self.app._busy)
        info.assert_not_called()
        self.assertEqual(seen.get("intent"), str(base))

    def test_batch_item_summary_text_compliance_section(self):
        from netops.gui import presenters

        base = {"summary": "配置总结：某交换机",
                "problems": [{"severity": "warning", "item": "STP 配置", "detail": "1 个端口关闭 STP"}]}
        # key absent -> byte-for-byte legacy output (no 合规检查 section)
        legacy = presenters.batch_item_summary_text(base)
        self.assertIn("发现的问题（1）：", legacy)
        self.assertNotIn("合规检查", legacy)
        # non-empty compliance list appended after the problems section
        item = dict(base, compliance=[
            {"id": "telnet", "severity": "error", "title": "Telnet 明文管理启用",
             "detail": "1 行：telnet server enable"},
            {"id": "trunk_overpermit", "severity": "warning", "title": "Trunk 放通 VLAN 范围过大",
             "detail": "2 个 Trunk 口"},
            {"id": "stp_guard", "severity": "note", "title": "未发现 BPDU 防护/边缘端口配置",
             "detail": "3 个接入端口"},
        ])
        lines = presenters.batch_item_summary_text(item).splitlines()
        self.assertIn("发现的问题（1）：", lines)
        self.assertIn("合规检查（3 项）：", lines)
        self.assertIn("  【错误】Telnet 明文管理启用：1 行：telnet server enable", lines)
        self.assertIn("  【警告】Trunk 放通 VLAN 范围过大：2 个 Trunk 口", lines)
        self.assertIn("  【提示】未发现 BPDU 防护/边缘端口配置：3 个接入端口", lines)
        self.assertEqual(lines[-4], "合规检查（3 项）：")
        self.assertLess(lines.index("发现的问题（1）："), lines.index("合规检查（3 项）："))
        # empty compliance list -> explicit clean line
        empty = presenters.batch_item_summary_text({"summary": "S", "compliance": []})
        self.assertEqual(empty.splitlines(), ["配置总结：S", "合规检查：未发现明显合规风险。"])
        self.assertNotIn("合规检查", presenters.batch_item_summary_text({"summary": "S"}))
        # error-only item (no summary/problems) still gets its compliance section
        err = presenters.batch_item_summary_text({"error": "boom", "compliance": []})
        self.assertIn("分析失败：boom", err)
        self.assertIn("合规检查：未发现明显合规风险。", err)
        self.assertEqual(presenters.batch_item_summary_text("not-a-dict"), "")

    def test_batch_cancelled_and_timed_out_row_states(self):
        from netops.gui import presenters

        cancelled = {
            "file": "C:/inventory/SW-C", "device": "SW-C", "vendor_label": "华为 VRP", "ok": False,
            "error": "BatchCancelledError: 用户已取消，设备未完成采集",
            "diagnosis": "采集失败", "confidence": "", "action": None, "advice": [],
            "summary": "采集失败：BatchCancelledError: 用户已取消，设备未完成采集",
            "problems": [{"severity": "error", "item": "采集失败",
                          "detail": "BatchCancelledError: 用户已取消，设备未完成采集"}],
            "compliance": [], "overview": {}, "decision": None, "evidence": None,
            "cancelled": True,
        }
        timed_out = dict(
            cancelled, file="C:/inventory/SW-T", device="SW-T", cancelled=False, timed_out=True,
            error="BatchTimeoutError: 批次硬超时（0.5 秒），设备未在时限内完成采集",
            summary="采集失败：BatchTimeoutError: 批次硬超时（0.5 秒），设备未在时限内完成采集")
        failed = {"file": "C:/inventory/SW-E", "device": "SW-E", "vendor_label": "通用设备",
                  "error": "TimeoutError: SSH 连接超时", "diagnosis": "采集失败",
                  "summary": "采集失败：TimeoutError: SSH 连接超时", "problems": [],
                  "compliance": [], "decision": None}
        # 4th column: cancelled / timed_out precede the error -> 分析失败 fallback
        self.assertEqual(presenters.batch_row_values(cancelled)[3], "已取消")
        self.assertEqual(presenters.batch_row_values(timed_out)[3], "硬超时")
        self.assertEqual(presenters.batch_row_values(failed)[3], "分析失败")
        self.assertEqual(presenters.batch_row_values(cancelled)[:3], ("SW-C", "SW-C", "华为 VRP"))
        # row tags: warn for cancelled/timed_out, bad for ordinary errors
        self.assertEqual(presenters.batch_row_tag(cancelled), "warn")
        self.assertEqual(presenters.batch_row_tag(timed_out), "warn")
        self.assertEqual(presenters.batch_row_tag(failed), "bad")
        # decision card: diagnosis is the state, the error stays as evidence
        dec_c = presenters.batch_item_decision(cancelled)
        self.assertEqual(dec_c["diagnosis"], "已取消")
        self.assertTrue(any("BatchCancelledError" in str(e) for e in dec_c["evidence"]))
        self.assertTrue(any("采集未完成" in str(e) for e in dec_c["evidence"]))
        dec_t = presenters.batch_item_decision(timed_out)
        self.assertEqual(dec_t["diagnosis"], "硬超时")
        self.assertTrue(any("BatchTimeoutError" in str(e) for e in dec_t["evidence"]))
        dec_f = presenters.batch_item_decision(failed)
        self.assertEqual(dec_f["diagnosis"], "采集失败")
        self.assertIn("分析失败：TimeoutError: SSH 连接超时", dec_f["evidence"])
        # the state still wins when an old decision dict is attached (without mutating it)
        with_decision = dict(cancelled, decision={"diagnosis": "采集失败", "confidence": "",
                                                  "evidence": ["old"], "advice": []})
        dec_cd = presenters.batch_item_decision(with_decision)
        self.assertEqual(dec_cd["diagnosis"], "已取消")
        self.assertEqual(dec_cd["evidence"][0], dec_c["evidence"][0])
        self.assertEqual(with_decision["decision"]["diagnosis"], "采集失败")
        # summary text: "采集未完成：..." instead of a misleading 分析失败 / clean compliance
        text_c = presenters.batch_item_summary_text(cancelled)
        self.assertIn("采集未完成", text_c)
        self.assertIn("已取消", text_c)
        self.assertIn("BatchCancelledError", text_c)
        self.assertNotIn("分析失败", text_c)
        self.assertNotIn("合规检查", text_c)
        text_t = presenters.batch_item_summary_text(timed_out)
        self.assertIn("采集未完成", text_t)
        self.assertIn("硬超时", text_t)
        self.assertIn("BatchTimeoutError", text_t)
        self.assertNotIn("分析失败", text_t)
        self.assertEqual(presenters.batch_item_summary_text({"error": "x", "cancelled": True}),
                         "采集未完成：已取消（x）")
        self.assertEqual(presenters.batch_item_summary_text({"error": "y", "timed_out": True}),
                         "采集未完成：硬超时（y）")
        # ordinary error items keep the legacy wording
        self.assertIn("分析失败：TimeoutError: SSH 连接超时",
                      presenters.batch_item_summary_text(failed))

    # ---------------- history page ----------------
    def test_history_status_detail_note_and_export(self):
        logs = Path(self.app.cfg["paths"]["logs_dir"])
        inc_dir = logs / "incidents"
        inc_dir.mkdir(parents=True, exist_ok=True)
        inc = {
            "schema": "netops.incident.v1", "id": "20261220-000001-001",
            "ts": "2026-12-20T10:00:00+08:00", "trigger": "gui-home", "mode": "gui-readonly",
            "mutations": [], "evidence": {"endpoint": {}},
            "decision": {"diagnosis": "DNS 解析失败", "confidence": "high",
                         "evidence": ["example.com 解析失败"], "advice": ["检查 DNS 设置"],
                         "action": "ESCALATE", "action_params": {"missing": ["动作码表"]},
                         "rollback_plan": "", "requires_approval": True},
            "extra": {},
        }
        (inc_dir / "20261220-000001-001.json").write_text(
            json.dumps(inc, ensure_ascii=False), encoding="utf-8")
        self.app.show_page("history")
        self.root.update()
        rows = self.app.hist_tree.get_children()
        self.assertEqual(len(rows), 1)
        vals = self.app.hist_tree.item(rows[0], "values")
        self.assertIn("DNS 解析失败", vals[1])
        self.assertEqual(vals[4], "未处理")
        self.app.hist_tree.selection_set(rows[0])
        self.root.update()
        detail = self.app.hist_detail.get("1.0", "end")
        self.assertIn("状态：未处理", detail)
        self.assertIn("备注：", detail)

        # HTML report export (netops.audit.export_report)
        try:
            from netops.audit import export_report  # noqa: F401
            have_export = True
        except Exception:
            have_export = False
        if have_export:
            self.app._export_hist_report()
            report = Path(self.app._last_report or "")
            self.assertTrue(report.exists(), report)
            self.assertEqual(report.parent.name, "reports")
            self.assertIn("DNS 解析失败", report.read_text(encoding="utf-8"))
            self.assertIn("报告已导出", self.app.status_lbl.cget("text"))
        else:
            self.app._export_hist_report()  # safe fallback: no exception
            self.assertIsNone(self.app._last_report)

        try:
            from netops import history as _hist  # noqa: F401
        except Exception:
            return  # netops.history 尚未提供：只验证展示与降级
        self.app._set_hist_status("done")
        self.root.update()
        rows = self.app.hist_tree.get_children()
        self.assertEqual(len(rows), 1, "meta sidecar files must not appear as incidents")
        self.assertEqual(self.app.hist_tree.item(rows[0], "values")[4], "已处理")
        self.assertEqual(self.app.hist_tree.selection(), rows)
        self.assertIn("状态：已处理", self.app.hist_detail.get("1.0", "end"))
        # note via dialog (patched)
        with mock.patch("netops.gui.app.simpledialog.askstring", return_value="已联系运营商"):
            self.app._add_hist_note()
        self.root.update()
        detail = self.app.hist_detail.get("1.0", "end")
        self.assertIn("已联系运营商", detail)
        self.assertIn("状态：已处理", detail)
        # ignored
        self.app._set_hist_status("ignored")
        self.assertEqual(self.app.hist_tree.item(self.app.hist_tree.get_children()[0], "values")[4], "已忽略")
        # back to open
        self.app._set_hist_status("open")
        self.assertEqual(self.app.hist_tree.item(self.app.hist_tree.get_children()[0], "values")[4], "未处理")

    def test_history_fallback_without_history_module(self):
        logs = Path(self.app.cfg["paths"]["logs_dir"])
        inc_dir = logs / "incidents"
        inc_dir.mkdir(parents=True, exist_ok=True)
        inc = {"schema": "netops.incident.v1", "id": "20261220-000002-001",
               "ts": "2026-12-20T10:05:00+08:00", "trigger": "gui-home", "mode": "gui-readonly",
               "mutations": [], "evidence": {},
               "decision": {"diagnosis": "正常", "confidence": "high", "evidence": [],
                            "advice": [], "action": None, "requires_approval": False},
               "extra": {}}
        (inc_dir / "20261220-000002-001.json").write_text(json.dumps(inc, ensure_ascii=False), encoding="utf-8")
        with mock.patch.object(self.app, "_history_module", lambda: None):
            self.app.refresh_history()
            self.root.update()
            rows = self.app.hist_tree.get_children()
            self.assertEqual(len(rows), 1)
            self.assertEqual(self.app.hist_tree.item(rows[0], "values")[4], "未处理")
            self.app.hist_tree.selection_set(rows[0])
            self.root.update()
            self.app._set_hist_status("done")  # friendly message, no exception
            self.assertEqual(self.app.hist_tree.item(rows[0], "values")[4], "未处理")

    def test_history_trend_label(self):
        try:
            from netops import trend as _trend  # noqa: F401
        except Exception:
            self.skipTest("netops.trend 尚未提供")
        self.app.show_page("history")
        self.root.update()
        empty_text = self.app.hist_trend_lbl.cget("text")
        self.assertIn("巡检趋势", empty_text)
        self.assertIn("暂无巡检记录", empty_text)

        now = datetime.datetime.now().astimezone()
        ts = now.isoformat(timespec="seconds")
        for inc_id, diag in (("20261220-990001-001", "正常"),
                             ("20261220-990002-001", "正常"),
                             ("20261220-990003-001", "DNS 解析失败")):
            self._write_history_incident(
                inc_id=inc_id, ts=ts,
                decision={"diagnosis": diag, "confidence": "high", "evidence": ["检查"],
                          "advice": [], "action": None, "action_params": {},
                          "rollback_plan": "", "requires_approval": False})
        self.app.refresh_history()
        self.root.update()
        text = self.app.hist_trend_lbl.cget("text")
        self.assertTrue(text.startswith("巡检趋势："), text)
        self.assertIn("近 7 天巡检 3 条", text)
        self.assertIn("正常 2、异常 1", text)
        self.assertIn("DNS 解析失败 1", text)
        self.assertIn("上期无基线", text)
        self.assertEqual(len(self.app.hist_tree.get_children()), 3)

        # a broken/missing trend module must not break the rest of the history page
        with mock.patch("netops.trend.build_trend", side_effect=RuntimeError("boom")):
            self.app.refresh_history()
            self.root.update()
        self.assertEqual(self.app.hist_trend_lbl.cget("text"), "巡检趋势：—")
        self.assertEqual(len(self.app.hist_tree.get_children()), 3)

    def test_history_trend_controls_days_and_exclude_retests(self):
        try:
            from netops import trend as trend_mod
        except Exception:
            self.skipTest("netops.trend 尚未提供")
        self.app.show_page("history")
        self.root.update()
        self.assertEqual(self.app.var_hist_trend_days.get(), "7")
        self.assertFalse(bool(self.app.var_hist_trend_exclude_retests.get()))
        self.assertEqual(tuple(str(v) for v in self.app.hist_trend_days_cb.cget("values")),
                         ("7", "14", "30", "90"))
        self.assertIn("暂无巡检记录", self.app.hist_trend_lbl.cget("text"))

        now = datetime.datetime.now().astimezone()
        ts = now.isoformat(timespec="seconds")
        for inc_id, diag, trigger in (
            ("20261220-991101-001", "正常", "gui-home"),
            ("20261220-991102-001", "DNS 解析失败", "retest"),
        ):
            self._write_history_incident(
                inc_id=inc_id, ts=ts, trigger=trigger,
                decision={"diagnosis": diag, "confidence": "high", "evidence": ["检查"],
                          "advice": [], "action": None, "action_params": {},
                          "rollback_plan": "", "requires_approval": False})
        with mock.patch("netops.trend.build_trend", wraps=trend_mod.build_trend) as build_spy:
            self.app.refresh_history()
            self.root.update()
        self.assertTrue(build_spy.called)
        kwargs = build_spy.call_args.kwargs
        self.assertEqual(kwargs.get("days"), 7)
        self.assertIs(kwargs.get("exclude_retests"), False)
        text7 = self.app.hist_trend_lbl.cget("text")
        self.assertIn("近 7 天巡检 2 条", text7)
        self.assertNotIn("不含复测", text7)

        self.app.var_hist_trend_days.set("14")
        self.root.update()
        text14 = self.app.hist_trend_lbl.cget("text")
        self.assertIn("近 14 天巡检 2 条", text14)
        self.assertNotIn("不含复测", text14)

        with mock.patch("netops.trend.build_trend", wraps=trend_mod.build_trend) as build_spy:
            self.app.var_hist_trend_exclude_retests.set(True)
            self.root.update()
        self.assertTrue(build_spy.called)
        kwargs = build_spy.call_args.kwargs
        self.assertEqual(kwargs.get("days"), 14)
        self.assertIs(kwargs.get("exclude_retests"), True)
        text_excluded = self.app.hist_trend_lbl.cget("text")
        self.assertTrue(text_excluded.startswith("巡检趋势："), text_excluded)
        self.assertIn("近 14 天巡检 1 条（不含复测）", text_excluded)
        self.assertIn("正常 1、异常 0", text_excluded)
        self.assertNotIn("DNS 解析失败", text_excluded)

        # Changing the window while excluding retests refreshes immediately.
        self.app.var_hist_trend_days.set("7")
        self.root.update()
        self.assertIn("近 7 天巡检 1 条（不含复测）", self.app.hist_trend_lbl.cget("text"))

        # Invalid values fall back to 7; out-of-range values clamp to 1..90.
        self.app.var_hist_trend_days.set("not-a-number")
        self.root.update()
        self.assertIn("近 7 天巡检 1 条（不含复测）", self.app.hist_trend_lbl.cget("text"))
        self.app.var_hist_trend_days.set("999")
        self.root.update()
        self.assertIn("近 90 天巡检 1 条（不含复测）", self.app.hist_trend_lbl.cget("text"))
        self.app.var_hist_trend_days.set("0")
        self.root.update()
        self.assertIn("近 1 天巡检 1 条（不含复测）", self.app.hist_trend_lbl.cget("text"))

    # ---------------- settings page ----------------
    def test_settings_table_editor_save_validate(self):
        self.app.show_page("settings")
        self.root.update()
        self.assertTrue(self.app.txt_table.get("1.0", "end").strip())
        tmp_table = self.tmpdir / "action_codes.json"
        with mock.patch.object(self.app, "_table_path", lambda: tmp_table):
            self.app.txt_table.delete("1.0", "end")
            self.app.txt_table.insert("1.0", "{not json")
            self.app._save_action_table()
            self.assertFalse(tmp_table.exists())
            good = {"codes": {"T1": {"category": "DNS 解析失败", "action": "FIX_DNS"}}}
            self.app.txt_table.delete("1.0", "end")
            self.app.txt_table.insert("1.0", json.dumps(good, ensure_ascii=False))
            self.app._save_action_table()
            self.assertTrue(tmp_table.exists())
            self.assertEqual(json.loads(tmp_table.read_text(encoding="utf-8")), good)
            self.assertFalse((self.tmpdir / "action_codes.json.bak").exists())
            # structurally invalid -> rejected, file unchanged
            self.app.txt_table.delete("1.0", "end")
            self.app.txt_table.insert("1.0", json.dumps({"version": 1}))
            self.app._save_action_table()
            self.assertEqual(json.loads(tmp_table.read_text(encoding="utf-8")), good)
            # second valid save backs up the previous file
            self.app.txt_table.delete("1.0", "end")
            self.app.txt_table.insert("1.0", json.dumps(good, ensure_ascii=False, indent=2))
            self.app._save_action_table()
            self.assertTrue((self.tmpdir / "action_codes.json.bak").exists())
            self.assertEqual(json.loads((self.tmpdir / "action_codes.json.bak").read_text(encoding="utf-8")), good)
            self.assertIn("已加载", self.app.lbl_table_status.cget("text"))
            # reload button restores from disk
            self.app.txt_table.delete("1.0", "end")
            self.app.txt_table.insert("1.0", "changed")
            self.app._load_table_editor()
            self.assertEqual(json.loads(self.app.txt_table.get("1.0", "end-1c")), good)

    def test_settings_probe_targets_save(self):
        self.app.show_page("settings")
        self.root.update()
        self.assertIn("www.baidu.com", self.app.txt_probe_dns.get("1.0", "end"))
        self.assertIn(":443", self.app.txt_probe_tcp.get("1.0", "end"))
        self.assertIn("https://", self.app.txt_probe_https.get("1.0", "end"))
        cfg_file = self.tmpdir / "config.json"
        with mock.patch.object(self.app, "_config_path", lambda: cfg_file):
            self.app.txt_probe_dns.delete("1.0", "end")
            self.app.txt_probe_dns.insert("1.0", "a.com\nb.com")
            self.app.txt_probe_tcp.delete("1.0", "end")
            self.app.txt_probe_tcp.insert("1.0", "badline")
            self.app.txt_probe_https.delete("1.0", "end")
            self.app.txt_probe_https.insert("1.0", "https://a.com")
            self.app._save_probe_settings()
            self.assertFalse(cfg_file.exists())  # invalid TCP target -> nothing written
            self.app.txt_probe_tcp.delete("1.0", "end")
            self.app.txt_probe_tcp.insert("1.0", "1.1.1.1:443\n2.2.2.2:53")
            self.app._save_probe_settings()
            self.assertTrue(cfg_file.exists())
            data = json.loads(cfg_file.read_text(encoding="utf-8"))
            self.assertEqual(data["probe"]["dns_domains"], ["a.com", "b.com"])
            self.assertEqual(data["probe"]["tcp_targets"],
                             [{"host": "1.1.1.1", "port": 443}, {"host": "2.2.2.2", "port": 53}])
            self.assertEqual(data["probe"]["https_urls"], ["https://a.com"])
            for key in ("proxy", "device", "capture", "paths"):
                self.assertIn(key, data)
            self.assertEqual(self.app.cfg["probe"]["dns_domains"], ["a.com", "b.com"])
            self.assertIn("a.com", self.app.txt_probe_dns.get("1.0", "end"))

    # ---------------- pcap page ----------------
    def test_pcap_tiles_and_conversation_drilldown(self):
        import tkinter as tk

        ev = {
            "meta": {"packets": 10, "duration_s": 1.5},
            "conversations": [
                {"proto": "tcp", "endpoints": ["10.0.0.5:443", "10.0.0.9:51000"], "packets": 8,
                 "bytes": 900, "first": 1.0, "last": 2.5, "duration_s": 1.5},
                {"proto": "udp", "endpoints": ["10.0.0.9:5353", "224.0.0.251:5353"], "packets": 2,
                 "bytes": 100, "first": 1.0, "last": 1.2, "duration_s": 0.2},
            ],
            "dns": {"query_count": 1, "response_count": 1, "records": [
                {"frame": 3, "kind": "query", "client": "10.0.0.9:51000", "server": "10.0.0.5:53",
                 "qname": "example.com.", "qtype": 1},
                {"frame": 4, "kind": "query", "client": "10.0.0.7:5353", "server": "8.8.8.8:53",
                 "qname": "other.com.", "qtype": 1},
            ]},
            "experts": [
                {"severity": "error", "code": "tcp_reset", "frame": 7, "ts": 1_700_000_000.0,
                 "summary": "连接被重置",
                 "flow": "10.0.0.9:51000 -> 10.0.0.5:443"},
                {"severity": "note", "code": "unrelated", "frame": 9, "summary": "无关发现",
                 "flow": "1.1.1.1:1 -> 2.2.2.2:2"},
            ],
        }
        self.app.show_page("pcap")
        self.root.update()
        self.app._pcap_done(ev, {"diagnosis": "正常", "confidence": "high", "evidence": [],
                                 "advice": [], "action": None})
        self.root.update()
        self.assertEqual(self.app.pcap_tiles["packets"].cget("text"), "10")
        self.assertEqual(self.app.pcap_tiles["convs"].cget("text"), "2")
        self.assertEqual(len(self.app.pcap_conv_items), 2)
        self.assertEqual(len(self.app.pcap_conv_box.winfo_children()), 2)
        self.assertTrue(self.app.pcap_conv_box.winfo_children()[0].bind("<Button-1>"))
        self.assertEqual(len(self.app.pcap_expert_items), 2)
        self.assertTrue(any("连接被重置" in e["summary"] for e in self.app.pcap_expert_items))
        expected_ts = datetime.datetime.fromtimestamp(1_700_000_000.0).strftime("%Y-%m-%d %H:%M:%S.000")
        anchor_line = f"帧 #7 · 时间 {expected_ts}"
        self.assertEqual(self.app.pcap_expert_items[0]["anchor"], anchor_line)
        self.assertEqual(self.app.pcap_expert_items[1]["anchor"], "帧 #9")
        label_texts = []

        def collect_labels(w):
            for child in w.winfo_children():
                if isinstance(child, tk.Label):
                    label_texts.append(str(child.cget("text")))
                collect_labels(child)

        collect_labels(self.app.pcap_experts_box)
        self.assertIn(anchor_line, label_texts)
        self.assertIn("帧 #9", label_texts)
        win = self.app._show_conv_detail(0)
        self.assertIsNotNone(win)
        win.update()
        texts = []

        def collect(w):
            for child in w.winfo_children():
                if isinstance(child, tk.Text):
                    texts.append(child.get("1.0", "end"))
                collect(child)

        collect(win)
        content = "\n".join(texts)
        self.assertIn("10.0.0.5:443", content)
        self.assertIn("10.0.0.9:51000", content)
        self.assertIn("example.com.", content)
        self.assertNotIn("other.com.", content)
        self.assertIn("tcp_reset", content)
        self.assertIn(anchor_line, content)
        self.assertNotIn("无关发现", content)
        win.destroy()
        self.app._conv_window = None

    def test_pcap_metrics_and_expert_click_targets_gui(self):
        import tkinter as tk
        from netops.gui import presenters

        ev = {
            "meta": {"packets": 12, "duration_s": 2.5},
            "dns": {"query_count": 2, "response_count": 2,
                    "records": [{"frame": 2, "kind": "query", "client": "10.0.0.9:51000",
                                 "server": "10.0.0.5:53", "qname": "example.com.", "qtype": 1}],
                    "latency_ms": {"samples": 5, "avg_ms": 35.5, "p95_ms": 80.0,
                                   "max_ms": 120.5, "slow_count": 2, "slow_threshold_ms": 50}},
            "tcp": {
                "connect_rtt_ms": {"samples": 4, "avg_ms": 20.0, "p95_ms": 900.0,
                                   "max_ms": 1300.0, "slow_count": 1, "slow_threshold_ms": 1000},
                "slow_flows": [
                    {"proto": "tcp", "endpoints": ["10.0.0.5:443", "10.0.0.9:51000"],
                     "packets": 9, "bytes": 1200, "duration_s": 8.5, "throughput_kbps": 1.2,
                     "first": 1.0, "last": 9.5},
                ],
            },
            "conversations": [
                {"proto": "tcp", "endpoints": ["10.0.0.5:443", "10.0.0.9:51000"], "packets": 8,
                 "bytes": 900, "first": 1.0, "last": 2.5, "duration_s": 1.5},
                {"proto": "udp", "endpoints": ["10.0.0.5:53", "10.0.0.9:51000"], "packets": 2,
                 "bytes": 100, "first": 1.0, "last": 1.2, "duration_s": 0.2},
            ],
            "experts": [
                {"severity": "error", "code": "tcp_reset", "frame": 7, "ts": 1_700_000_000.0,
                 "summary": "连接被重置", "flow": "10.0.0.9:51000 -> 10.0.0.5:443"},
                {"severity": "warning", "code": "tcp_retrans", "frame": 8, "ts": 1_700_000_001.0,
                 "summary": "TCP 重传 3 次", "flow": ""},
                {"severity": "note", "code": "arp_other", "frame": 9, "summary": "无关发现",
                 "flow": "9.9.9.9 -> 8.8.8.8"},
            ],
        }
        decision = {"diagnosis": "正常", "confidence": "high", "evidence": [], "advice": [],
                    "action": None}
        self.app.show_page("pcap")
        self.root.update()
        self.app._pcap_done(ev, decision)
        self.root.update()

        # 质量指标 card lives between tiles and experts and shows the pure-helper text
        self.assertEqual(self.app.pcap_metrics_wrap.winfo_manager(), "pack")
        self.assertEqual(self.app.pcap_metrics_title.cget("text"), "质量指标")
        metrics_text = self.app.pcap_metrics_lbl.cget("text")
        self.assertEqual(metrics_text, presenters.pcap_metrics_text(ev))
        self.assertIn("DNS 响应耗时：平均 35.5 ms · P95 80.0 ms · 最大 120.5 ms · 样本 5（≥50ms 2 条）", metrics_text)
        self.assertIn("TCP 建连 RTT：平均 20.0 ms", metrics_text)
        self.assertIn("慢流 Top：tcp 10.0.0.5:443 ⇄ 10.0.0.9:51000 · 8.50s · 1.2 kbps", metrics_text)
        self.assertGreater(int(self.app.pcap_metrics_lbl.cget("wraplength")), 0)
        inner_children = self.app.pcap_scroll.inner.winfo_children()
        self.assertLess(inner_children.index(self.app.pcap_metrics_wrap),
                        inner_children.index(self.app.pcap_experts_wrap))
        self.assertLess(inner_children.index(self.app.pcap_experts_wrap),
                        inner_children.index(self.app.pcap_conv_wrap))
        # hint label mentions both expert-card jumps and conversation-row drill-down
        hints = []

        def collect_hints(w):
            for child in w.winfo_children():
                if isinstance(child, tk.Label):
                    hints.append(str(child.cget("text")))
                collect_hints(child)

        collect_hints(self.app.pcap_conv_wrap)
        self.assertTrue(any("异常卡片" in h and "对应会话" in h for h in hints))
        self.assertTrue(any("会话行" in h for h in hints))

        # expert items keep the old fields and gain the matched conversation index
        self.assertEqual([e["conv_index"] for e in self.app.pcap_expert_items], [0, None, None])
        expected_ts = datetime.datetime.fromtimestamp(1_700_000_000.0).strftime("%Y-%m-%d %H:%M:%S.000")
        self.assertEqual(self.app.pcap_expert_items[0]["anchor"], f"帧 #7 · 时间 {expected_ts}")
        self.assertEqual(self.app.pcap_expert_items[0]["frame"], 7)
        self.assertEqual(self.app.pcap_expert_items[0]["ts"], 1_700_000_000.0)

        # click bound on the card and every nested child; hand cursor only for matched experts
        cards = self.app.pcap_experts_box.winfo_children()
        self.assertEqual(len(cards), 3)

        def collect(widgets):
            out = [widgets]
            for c in widgets.winfo_children():
                out.extend(collect(c))
            return out

        matched_widgets = collect(cards[0])
        self.assertTrue(all(w.bind("<Button-1>") for w in matched_widgets))
        self.assertTrue(all(str(w.cget("cursor")) == "hand2" for w in matched_widgets))
        summary_widgets = collect(cards[1])
        self.assertTrue(all(w.bind("<Button-1>") for w in summary_widgets))
        self.assertTrue(all(str(w.cget("cursor")) != "hand2" for w in summary_widgets))

        # clicking a matched expert highlights its conversation card and opens the detail window
        self.app._conv_window = None
        with mock.patch.object(self.app, "_msg_info") as info:
            win = self.app._on_pcap_expert_click(0)
        self.assertIsNotNone(win)
        self.assertIs(self.app._conv_window, win)
        self.assertIs(getattr(self.app, "_conv_window", None), win)
        info.assert_not_called()
        conv_card = self.app.pcap_conv_box.winfo_children()[0]
        self.assertEqual(str(conv_card.cget("highlightbackground")).lower(), "#58a6ff")
        content = []

        def collect_texts(w):
            if isinstance(w, tk.Text):
                content.append(w.get("1.0", "end"))
            for c in w.winfo_children():
                collect_texts(c)

        collect_texts(win)
        detail = "\n".join(content)
        self.assertIn("10.0.0.5:443", detail)
        self.assertIn("tcp_reset", detail)
        # highlight is reset after ~1.5s
        deadline = time.time() + 4.0
        while time.time() < deadline:
            self.root.update()
            if str(conv_card.cget("highlightbackground")).lower() == "#30363d":
                break
            time.sleep(0.05)
        self.assertEqual(str(conv_card.cget("highlightbackground")).lower(), "#30363d")
        win.destroy()
        self.app._conv_window = None

        # summary / unmatched experts show the info hint and do not open a window
        for idx in (1, 2):
            with mock.patch.object(self.app, "_msg_info") as info:
                self.assertIsNone(self.app._on_pcap_expert_click(idx))
            info.assert_called_once()
            self.assertEqual(info.call_args[0][0], "定位")
            self.assertIn("汇总类发现", info.call_args[0][1])
            self.assertIsNone(self.app._conv_window)
        # invalid indices are ignored
        with mock.patch.object(self.app, "_msg_info") as info:
            self.assertIsNone(self.app._on_pcap_expert_click(-1))
            self.assertIsNone(self.app._on_pcap_expert_click(99))
        info.assert_not_called()

    def test_pcap_metrics_label_fallback_and_legacy(self):
        from netops.gui import presenters

        decision = {"diagnosis": "正常", "confidence": "high", "evidence": [], "advice": [],
                    "action": None}
        self.app.show_page("pcap")
        self.root.update()
        legacy = {"meta": {"packets": 1, "duration_s": 0.1}, "conversations": [], "experts": []}
        self.app._pcap_done(legacy, decision)
        self.root.update()
        text = self.app.pcap_metrics_lbl.cget("text")
        self.assertEqual(text, presenters.pcap_metrics_text(legacy))
        self.assertEqual(text.count("旧证据无此指标"), 3)
        with mock.patch.object(presenters, "pcap_metrics_text", return_value=""):
            self.app._pcap_done(legacy, decision)
        self.assertEqual(self.app.pcap_metrics_lbl.cget("text"), "—")
        with mock.patch.object(presenters, "pcap_metrics_text", side_effect=RuntimeError("boom")):
            self.app._pcap_done(legacy, decision)
        self.assertEqual(self.app.pcap_metrics_lbl.cget("text"), "—")

    def test_pcap_stop_button_and_invalid_filter(self):
        self.assertEqual(str(self.app.stop_capture_btn.cget("state")), "disabled")
        self.assertFalse(self.app._capture_stop)
        # invalid filter is rejected before any capture starts
        self.app.show_page("pcap")
        self.root.update()
        self.app.var_duration.set("3")
        self.app.var_bpf.set("this is not a filter ???")
        with mock.patch("netops.capture.live.validate_filter", return_value=(False, "syntax error")) as vf:
            self.app.run_capture()
        self.assertTrue(vf.called)
        self.assertEqual(str(self.app.stop_capture_btn.cget("state")), "disabled")
        self.assertFalse(self.app._busy)
        self.assertIsNone(self.app._capture_stop)
        self.assertIn("过滤条件", self.app.last_error[0])
        self.app.var_bpf.set("")

    def test_pcap_threshold_inputs_defaults_and_validation(self):
        self.app.show_page("pcap")
        self.root.update()
        pcap_cfg = self._base_cfg.get("pcap") or {}
        self.assertEqual(self.app.var_pcap_dns_slow_ms.get(), str(pcap_cfg.get("dns_slow_ms", 500)))
        self.assertEqual(self.app.var_pcap_tcp_slow_ms.get(), str(pcap_cfg.get("tcp_slow_ms", 1000)))
        self.assertEqual(self.app.var_pcap_raw_auto_min_bytes.get(),
                         str(pcap_cfg.get("raw_auto_min_bytes", 524288)))
        page = self.app._pages["pcap"]
        for text in ("DNS 慢查询阈值(ms)：", "TCP 建连慢阈值(ms)：", "raw 快速路径最小字节："):
            self.assertTrue(self._find_widgets_by_text(page, text), f"missing label {text}")

        def collect(w):
            out = [w]
            for child in w.winfo_children():
                out.extend(collect(child))
            return out

        entries = {str(w.cget("textvariable")) for w in collect(page) if w.winfo_class() == "Entry"}
        for var in (self.app.var_pcap_dns_slow_ms, self.app.var_pcap_tcp_slow_ms,
                    self.app.var_pcap_raw_auto_min_bytes):
            self.assertIn(str(var), entries)
        # all three inputs are read as analyze_pcap keyword arguments
        self.app.var_pcap_dns_slow_ms.set("250")
        self.app.var_pcap_tcp_slow_ms.set("750.5")
        self.app.var_pcap_raw_auto_min_bytes.set("1024")
        self.assertEqual(self.app._pcap_threshold_options(),
                         {"dns_slow_ms": 250, "tcp_slow_ms": 750.5, "raw_auto_min_bytes": 1024})
        # integer-valued floats are normalised/accepted for the byte threshold
        self.app.var_pcap_dns_slow_ms.set("300.0")
        self.app.var_pcap_raw_auto_min_bytes.set("2048.0")
        self.assertEqual(self.app._pcap_threshold_options(),
                         {"dns_slow_ms": 300.0, "tcp_slow_ms": 750.5, "raw_auto_min_bytes": 2048})
        # invalid input -> None with a message about the offending field
        invalid = (
            ("var_pcap_dns_slow_ms", "abc", "DNS 慢查询阈值"),
            ("var_pcap_dns_slow_ms", "", "DNS 慢查询阈值"),
            ("var_pcap_dns_slow_ms", "0", "DNS 慢查询阈值"),
            ("var_pcap_dns_slow_ms", "nan", "DNS 慢查询阈值"),
            ("var_pcap_tcp_slow_ms", "-5", "TCP 建连慢阈值"),
            ("var_pcap_tcp_slow_ms", "inf", "TCP 建连慢阈值"),
            ("var_pcap_raw_auto_min_bytes", "1.5", "raw 快速路径最小字节"),
            ("var_pcap_raw_auto_min_bytes", "0", "raw 快速路径最小字节"),
        )

        def reset():
            self.app.var_pcap_dns_slow_ms.set(str(pcap_cfg.get("dns_slow_ms", 500)))
            self.app.var_pcap_tcp_slow_ms.set(str(pcap_cfg.get("tcp_slow_ms", 1000)))
            self.app.var_pcap_raw_auto_min_bytes.set(str(pcap_cfg.get("raw_auto_min_bytes", 524288)))

        for var, raw, label in invalid:
            with self.subTest(var=var, raw=raw):
                reset()
                getattr(self.app, var).set(raw)
                self.app.silent_errors = False
                self.app.last_error = None
                with mock.patch("netops.gui.app.messagebox.showinfo") as info:
                    self.assertIsNone(self.app._pcap_threshold_options())
                info.assert_called_once()
                self.assertEqual(info.call_args[0][0], "提示")
                self.assertIn(label, info.call_args[0][1])
                self.assertIn(label, self.app.last_error[0])
        # silent_errors suppresses the dialog only; validation still fails
        reset()
        self.app.var_pcap_dns_slow_ms.set("oops")
        self.app.silent_errors = True
        with mock.patch("netops.gui.app.messagebox.showinfo") as info:
            self.assertIsNone(self.app._pcap_threshold_options())
        info.assert_not_called()
        reset()

    def test_pcap_thresholds_forwarded_to_analyze_pcap(self):
        ev = {"meta": {"packets": 1, "duration_s": 0.1}, "conversations": [], "experts": []}
        decision = {"diagnosis": "正常", "confidence": "high", "evidence": [], "advice": [],
                    "action": None}
        self.app.show_page("pcap")
        self.root.update()
        self.app.var_pcap_dns_slow_ms.set("250")
        self.app.var_pcap_tcp_slow_ms.set("750.5")
        self.app.var_pcap_raw_auto_min_bytes.set("1024")
        seen = {}

        def fake_analyze(path, target=None, **kw):
            seen["path"] = path
            seen["target"] = target
            seen["kw"] = kw
            return ev

        # offline pcap file analysis
        pcap = self.tmpdir / "sample.pcap"
        pcap.write_bytes(b"")
        self.app.var_pcap_file.set(str(pcap))
        self.app.var_pcap_target.set("1.2.3.4")
        with mock.patch("netops.pcap.analyzer.analyze_pcap", side_effect=fake_analyze), \
                mock.patch("netops.decide.engine.decide", return_value=decision), \
                mock.patch.object(self.app, "_record", return_value=("inc-pcap", "x.json")):
            self.app.run_pcap_file()
            self._pump(20.0)
        self.assertFalse(self.app._busy)
        self.assertEqual(seen, {"path": str(pcap), "target": "1.2.3.4",
                                "kw": {"dns_slow_ms": 250, "tcp_slow_ms": 750.5,
                                       "raw_auto_min_bytes": 1024}})
        # live capture path passes the same thresholds to analyze_pcap
        seen.clear()
        self.app.var_pcap_target.set("")
        cap_out = str(self.tmpdir / "cap.pcapng")

        def fake_capture(**kw):
            return {"ok": True, "packets": 1, "out": cap_out, "stopped": False}

        with mock.patch("netops.capture.live.validate_filter", return_value=(True, "")), \
                mock.patch("netops.capture.live.capture", side_effect=fake_capture), \
                mock.patch("netops.pcap.analyzer.analyze_pcap", side_effect=fake_analyze), \
                mock.patch("netops.decide.engine.decide", return_value=decision), \
                mock.patch.object(self.app, "_record", return_value=("inc-cap", "x.json")):
            self.app.run_capture()
            self._pump(20.0)
        self.assertFalse(self.app._busy)
        self.assertEqual(seen, {"path": cap_out, "target": None,
                                "kw": {"dns_slow_ms": 250, "tcp_slow_ms": 750.5,
                                       "raw_auto_min_bytes": 1024}})
        self.assertEqual(self.app.var_pcap_file.get(), cap_out)
        self.assertIsNone(self.app._capture_stop)

    def test_pcap_threshold_invalid_input_aborts_without_analyzing(self):
        pcap_cfg = self._base_cfg.get("pcap") or {}
        pcap = self.tmpdir / "sample.pcap"
        pcap.write_bytes(b"")
        self.app.show_page("pcap")
        self.root.update()
        self.app.var_pcap_file.set(str(pcap))
        self.app.var_pcap_target.set("")

        def reset():
            self.app.var_pcap_dns_slow_ms.set(str(pcap_cfg.get("dns_slow_ms", 500)))
            self.app.var_pcap_tcp_slow_ms.set(str(pcap_cfg.get("tcp_slow_ms", 1000)))
            self.app.var_pcap_raw_auto_min_bytes.set(str(pcap_cfg.get("raw_auto_min_bytes", 524288)))

        cases = (
            ("var_pcap_dns_slow_ms", "abc", "DNS 慢查询阈值"),
            ("var_pcap_tcp_slow_ms", "-1", "TCP 建连慢阈值"),
            ("var_pcap_raw_auto_min_bytes", "1.5", "raw 快速路径最小字节"),
            ("var_pcap_dns_slow_ms", "0", "DNS 慢查询阈值"),
            ("var_pcap_tcp_slow_ms", "inf", "TCP 建连慢阈值"),
            ("var_pcap_raw_auto_min_bytes", "", "raw 快速路径最小字节"),
        )
        for var, raw, label in cases:
            with self.subTest(var=var, raw=raw):
                reset()
                getattr(self.app, var).set(raw)
                self.app.silent_errors = False
                with mock.patch("netops.pcap.analyzer.analyze_pcap") as analyze, \
                        mock.patch("netops.gui.app.messagebox.showinfo") as info, \
                        mock.patch.object(self.app, "_run_bg") as run_bg:
                    self.app.run_pcap_file()
                    self.root.update()
                analyze.assert_not_called()
                run_bg.assert_not_called()
                info.assert_called_once()
                self.assertEqual(info.call_args[0][0], "提示")
                self.assertIn(label, info.call_args[0][1])
                self.assertFalse(self.app._busy)
                self.assertIn(label, self.app.last_error[0])
        # the capture path also aborts before touching the capture backend
        reset()
        self.app.var_duration.set("3")
        self.app.var_pcap_raw_auto_min_bytes.set("0")
        self.app.silent_errors = False
        with mock.patch("netops.capture.live.validate_filter") as validate, \
                mock.patch("netops.capture.live.capture") as capture, \
                mock.patch("netops.gui.app.messagebox.showinfo") as info, \
                mock.patch.object(self.app, "_run_bg") as run_bg:
            self.app.run_capture()
            self.root.update()
        info.assert_called_once()
        self.assertIn("raw 快速路径最小字节", info.call_args[0][1])
        capture.assert_not_called()
        run_bg.assert_not_called()
        validate.assert_not_called()
        self.assertIsNone(self.app._capture_stop)
        self.assertFalse(self.app._busy)

    # ---------------- scheduled check ----------------
    def test_auto_check_config_persist_and_schedule(self):
        cfg_file = self.tmpdir / "config.json"
        with mock.patch.object(self.app, "_config_path", lambda: cfg_file):
            self.assertIsNone(self.app._auto_next_after_id)
            self.app.var_auto_enabled.set(True)
            self.app.var_auto_minutes.set(15)
            self.app._on_auto_settings_changed()
            data = json.loads(cfg_file.read_text(encoding="utf-8"))
            self.assertEqual(data["gui"]["auto_check_minutes"], 15)
            self.assertTrue(data["gui"]["auto_check_popup"])
            self.assertIsNotNone(self.app._auto_next_after_id)
            self.assertIn("下次：", self.app.lbl_auto_status.cget("text"))
            self.app.var_auto_popup.set(False)
            self.app._on_auto_settings_changed()
            data = json.loads(cfg_file.read_text(encoding="utf-8"))
            self.assertFalse(data["gui"]["auto_check_popup"])
            self.app.var_auto_enabled.set(False)
            self.app._on_auto_settings_changed()
            data = json.loads(cfg_file.read_text(encoding="utf-8"))
            self.assertEqual(data["gui"]["auto_check_minutes"], 0)
            self.assertIsNone(self.app._auto_next_after_id)
            for key in ("probe", "paths", "capture"):
                self.assertIn(key, data)
            # out-of-range minutes are clamped to 5..1440
            self.app.var_auto_enabled.set(True)
            self.app.var_auto_minutes.set(1)
            self.app._on_auto_settings_changed()
            self.assertEqual(int(self.app.var_auto_minutes.get()), 5)
            self.app.var_auto_minutes.set(99999)
            self.app._on_auto_settings_changed()
            self.assertEqual(int(self.app.var_auto_minutes.get()), 1440)
            self.app.var_auto_enabled.set(False)
            self.app._on_auto_settings_changed()

    def test_auto_check_tick_and_popup(self):
        cfg_file = self.tmpdir / "config.json"
        calls = []

        def fake_start(opts, **kw):
            calls.append((opts, kw))

        # _config_path is patched for the whole test: toggling the checkboxes
        # persists gui settings and must never touch the real config.json.
        with mock.patch.object(self.app, "_config_path", lambda: cfg_file):
            with mock.patch.object(self.app, "_start_diagnosis", side_effect=fake_start):
                self.app.var_auto_enabled.set(True)
                self.app.var_auto_minutes.set(5)
                self.app._on_auto_settings_changed()

                # busy at tick time -> skip this round, reschedule, no diagnosis
                self.app._busy = True
                self.app._auto_check_tick()
                self.assertEqual(calls, [])
                self.assertIsNotNone(self.app._auto_next_after_id)

                # idle -> run with the gui-auto trigger
                self.app._busy = False
                self.app._auto_check_tick()
                self.assertEqual(len(calls), 1)
                self.assertEqual(calls[0][1].get("trigger"), "gui-auto")
                self.assertEqual(calls[0][1].get("label"), "定时体检")

                # nothing selected -> skip silently and reschedule
                calls.clear()
                self.app.var_home_ep.set(False)
                self.app.var_home_dev.set(False)
                self.app.var_home_pcap.set(False)
                self.app._run_auto_check()
                self.assertEqual(calls, [])
                self.assertIsNotNone(self.app._auto_next_after_id)

            # abnormal result + popup enabled -> warning box
            self.app.silent_errors = False
            with mock.patch("netops.gui.app.messagebox.showwarning") as warn:
                self.app._on_auto_done({"decision": {"diagnosis": "DNS 解析失败",
                                                     "advice": ["检查 DNS 设置"]},
                                        "incident_id": "x"})
            self.assertTrue(warn.called)
            self.assertIn("DNS 解析失败", warn.call_args[0][1])
            self.assertIn("检查 DNS 设置", warn.call_args[0][1])
            label = self.app.lbl_auto_status.cget("text")
            self.assertIn("上次自动体检：", label)
            self.assertIn("结论：DNS 解析失败", label)
            self.assertIn("下次：", label)
            self.assertIsNotNone(self.app._auto_next_after_id)

            # normal result -> no popup
            with mock.patch("netops.gui.app.messagebox.showwarning") as warn:
                self.app._on_auto_done({"decision": {"diagnosis": "正常", "advice": []}})
            self.assertFalse(warn.called)
            self.assertIn("结论：正常", self.app.lbl_auto_status.cget("text"))

            # popup disabled -> no popup even on fault
            self.app.var_auto_popup.set(False)
            with mock.patch("netops.gui.app.messagebox.showwarning") as warn:
                self.app._on_auto_done({"decision": {"diagnosis": "DNS 解析失败", "advice": ["x"]}})
            self.assertFalse(warn.called)
            self.assertFalse(json.loads(cfg_file.read_text(encoding="utf-8"))["gui"]["auto_check_popup"])

    def test_auto_settings_loaded_on_start(self):
        import tkinter as tk
        from netops.config import load_config as real_load

        merged = real_load()
        merged["gui"] = {"auto_check_minutes": 10, "auto_check_popup": False}
        root2 = tk.Tk()
        root2.withdraw()
        try:
            from netops.gui.app import App

            with mock.patch("netops.gui.app.load_config", return_value=merged):
                app2 = App(root2)
            app2.silent_errors = True
            self.assertTrue(app2.var_auto_enabled.get())
            self.assertEqual(int(app2.var_auto_minutes.get()), 10)
            self.assertFalse(app2.var_auto_popup.get())
            self.assertIsNotNone(app2._auto_next_after_id)
            self.assertIn("下次：", app2.lbl_auto_status.cget("text"))
            app2._auto_ready = False
            app2._schedule_auto_check()
        finally:
            root2.destroy()

    # ---------------- presenters ----------------
    def test_presenters_pure_helpers(self):
        from netops.gui import presenters

        vals, err = presenters.parse_probe_settings("a.com, b.com\nc.com", "1.1.1.1:443\n[::1]:80", "https://x")
        self.assertIsNone(err)
        self.assertEqual(vals["dns_domains"], ["a.com", "b.com", "c.com"])
        self.assertEqual(vals["tcp_targets"], [{"host": "1.1.1.1", "port": 443}, {"host": "[::1]", "port": 80}])
        self.assertEqual(vals["https_urls"], ["https://x"])
        bad, err = presenters.parse_probe_settings("a.com", "1.1.1.1", "https://x")
        self.assertIsNotNone(err)
        self.assertEqual(bad, {})
        bad, err = presenters.parse_probe_settings("a.com", "1.1.1.1:70000", "https://x")
        self.assertIsNotNone(err)
        bad, err = presenters.parse_probe_settings("a.com", "1.1.1.1:443", "x.com")
        self.assertIsNotNone(err)
        self.assertEqual(presenters.format_probe_settings({"dns_domains": ["a.com"],
                                                           "tcp_targets": [{"host": "h", "port": 1}],
                                                           "https_urls": ["https://a"]}),
                         ("a.com", "h:1", "https://a"))
        self.assertEqual(presenters.status_zh("open"), "未处理")
        self.assertEqual(presenters.status_zh("done"), "已处理")
        self.assertEqual(presenters.status_zh("ignored"), "已忽略")
        self.assertEqual(presenters.status_zh(None), "未处理")
        item = {"file": "C:/tmp/sw1.txt", "device": "SW1", "vendor_label": "H3C",
                "diagnosis": "正常", "confidence": "high", "action": None}
        self.assertEqual(presenters.batch_row_values(item),
                         ("sw1.txt", "SW1", "H3C", "正常", "可信度 高", "无需处理"))
        self.assertEqual(presenters.batch_row_tag(item), "ok")
        err_item = {"file": "x.txt", "error": "boom"}
        self.assertEqual(presenters.batch_row_tag(err_item), "bad")
        self.assertIn("分析失败", presenters.batch_row_values(err_item)[3])
        dec = presenters.batch_item_decision({"diagnosis": "STP 配置风险", "confidence": "low",
                                              "advice": ["a"], "action": "ESCALATE"})
        self.assertEqual(dec["diagnosis"], "STP 配置风险")
        self.assertEqual(dec["advice"], ["a"])
        # incident detail includes status + note
        text = presenters.incident_detail_text(
            {"id": "x", "ts": "t", "trigger": "gui", "decision": {"diagnosis": "正常", "confidence": "high"}},
            "f.json", "已处理", "备注内容")
        self.assertIn("状态：已处理", text)
        self.assertIn("备注：备注内容", text)
        # pcap expert anchor helper: frame + timestamp, omitting genuinely missing parts
        ts = 1_700_000_000.0
        ts_text = datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S.000")
        self.assertEqual(presenters.pcap_expert_anchor({"frame": 12, "ts": ts}),
                         f"帧 #12 · 时间 {ts_text}")
        self.assertEqual(presenters.pcap_expert_anchor({"frame": 12, "ts": 0.0}), "帧 #12")
        self.assertEqual(presenters.pcap_expert_anchor({"frame": 0, "ts": ts}), f"时间 {ts_text}")
        self.assertEqual(presenters.pcap_expert_anchor({"frame": 0, "ts": 0.0}), "")
        self.assertEqual(presenters.pcap_expert_anchor({}), "")
        # conversation drill-down expert lines include the anchor timestamp when available
        ev_p = {"dns": {"records": []}, "experts": [
            {"severity": "warning", "code": "tcp_retrans", "frame": 5, "ts": ts,
             "summary": "TCP 重传 3 次", "flow": "10.0.0.9:50000 -> 10.0.0.5:443"},
        ]}
        conv_p = {"proto": "tcp", "endpoints": ["10.0.0.9:50000", "10.0.0.5:443"],
                  "packets": 3, "bytes": 300, "first": 1.0, "last": 2.0}
        self.assertIn(f"帧 #5 · 时间 {ts_text}", presenters.conv_detail_text(ev_p, conv_p))

    # ---------------- pcap quality metrics / expert -> conversation (presenters) ----------------
    def test_pcap_metrics_presenters(self):
        from netops.gui import presenters

        ev = {
            "dns": {"latency_ms": {"samples": 4, "avg_ms": 12.34, "p95_ms": 50.0,
                                   "max_ms": 80.5, "slow_count": 1, "slow_threshold_ms": 200}},
            "tcp": {
                "connect_rtt_ms": {"samples": 3, "avg_ms": 15.0, "p95_ms": 300.0,
                                   "max_ms": 1500.0, "slow_count": 2, "slow_threshold_ms": 1000},
                "slow_flows": [
                    {"proto": "tcp", "endpoints": ["10.0.0.5:443", "10.0.0.9:51000"],
                     "duration_s": 12.345, "throughput_kbps": 12.34},
                    {"proto": "tcp", "endpoints": ["10.0.0.5:80", "10.0.0.9:51001"],
                     "duration_s": 3.0, "throughput_kbps": 5.5},
                    {"proto": "udp", "endpoints": ["10.0.0.5:53", "10.0.0.9:51002"],
                     "duration_s": 1.0, "throughput_kbps": 1.0},
                    {"proto": "tcp", "endpoints": ["10.0.0.5:81", "10.0.0.9:51003"],
                     "duration_s": 9.0, "throughput_kbps": 9.0},
                ],
            },
        }
        rows = presenters.pcap_metrics_rows(ev)
        self.assertEqual([r[0] for r in rows], ["DNS 响应耗时", "TCP 建连 RTT", "慢流 Top"])
        self.assertEqual(rows[0][1], "平均 12.3 ms · P95 50.0 ms · 最大 80.5 ms · 样本 4（≥200ms 1 条）")
        self.assertEqual(rows[1][1], "平均 15.0 ms · P95 300.0 ms · 最大 1500.0 ms · 样本 3（≥1000ms 2 条）")
        self.assertIn("tcp 10.0.0.5:443 ⇄ 10.0.0.9:51000 · 12.35s · 12.3 kbps", rows[2][1])
        self.assertIn("tcp 10.0.0.5:80 ⇄ 10.0.0.9:51001 · 3.00s · 5.5 kbps", rows[2][1])
        self.assertIn("udp 10.0.0.5:53 ⇄ 10.0.0.9:51002 · 1.00s · 1.0 kbps", rows[2][1])
        self.assertNotIn("51003", rows[2][1])  # only the top 3 slow flows
        text = presenters.pcap_metrics_text(ev)
        self.assertEqual(text.splitlines(), [f"{a}：{b}" for a, b in rows])
        # slow_count 0 -> no threshold suffix
        no_slow = {"dns": {"latency_ms": {"samples": 2, "avg_ms": 1.0, "p95_ms": 2.0,
                                          "max_ms": 3.0, "slow_count": 0, "slow_threshold_ms": 200}}}
        self.assertEqual(presenters.pcap_metrics_rows(no_slow)[0][1],
                         "平均 1.0 ms · P95 2.0 ms · 最大 3.0 ms · 样本 2")
        # metrics present but zero samples -> explicit empty texts; [] slow flows -> no slow flow
        empty = presenters.pcap_metrics_rows({
            "dns": {"latency_ms": {"samples": 0}},
            "tcp": {"connect_rtt_ms": {"samples": 0}, "slow_flows": []},
        })
        self.assertEqual(empty[0][1], "无 DNS 响应样本")
        self.assertEqual(empty[1][1], "无 TCP 建连样本")
        self.assertEqual(empty[2][1], "无明显慢流")
        # legacy evidence (keys entirely missing) -> explanatory placeholder, never zeros
        legacy = presenters.pcap_metrics_rows({"dns": {"query_count": 1}, "tcp": {}})
        self.assertEqual([v for _, v in legacy], ["—（旧证据无此指标）"] * 3)
        self.assertEqual(presenters.pcap_metrics_rows({}), [
            ("DNS 响应耗时", "—（旧证据无此指标）"),
            ("TCP 建连 RTT", "—（旧证据无此指标）"),
            ("慢流 Top", "—（旧证据无此指标）"),
        ])
        self.assertEqual(presenters.pcap_metrics_text({}).count("旧证据无此指标"), 3)
        # tolerant of malformed / partial values
        weird = presenters.pcap_metrics_rows({"dns": {"latency_ms": "oops"},
                                             "tcp": {"connect_rtt_ms": None, "slow_flows": "x"}})
        self.assertEqual([v for _, v in weird], ["—（旧证据无此指标）"] * 3)
        weird2 = presenters.pcap_metrics_rows({
            "dns": {"latency_ms": {"samples": 1, "avg_ms": None, "p95_ms": "x"}},
            "tcp": {"slow_flows": [None, 42]},
        })
        self.assertIn("平均 0.0 ms", weird2[0][1])
        self.assertEqual(weird2[2][1], "无明显慢流")

    def test_pcap_expert_click_target_presenter(self):
        from netops.gui import presenters

        target = presenters.pcap_expert_click_target
        ev = {"conversations": [
            {"proto": "tcp", "endpoints": ["10.0.0.5:443", "10.0.0.9:51000"]},
            {"proto": "udp", "endpoints": ["10.0.0.5:53", "10.0.0.9:51000"]},
            {"proto": "tcp", "endpoints": ["[2001:db8::1]:50000", "[2001:db8::2]:443"]},
        ]}
        # exact endpoint substring, both '->' and '<->' flows
        self.assertEqual(target(ev, {"flow": "10.0.0.9:51000 -> 10.0.0.5:443"}), 0)
        self.assertEqual(target(ev, {"flow": "10.0.0.5:443 <-> 10.0.0.9:51000"}), 0)
        # two conversations share the client endpoint -> the one matching both wins
        self.assertEqual(target(ev, {"flow": "10.0.0.9:51000 -> 10.0.0.5:53"}), 1)
        # bare IPs without ports match via endpoint IP tokens
        ip_ev = {"conversations": [
            {"proto": "tcp", "endpoints": ["1.1.1.1:443", "2.2.2.2:50000"]},
            {"proto": "tcp", "endpoints": ["3.3.3.3:443", "4.4.4.4:50000"]},
        ]}
        self.assertEqual(target(ip_ev, {"flow": "1.1.1.1 -> 2.2.2.2"}), 0)
        self.assertEqual(target(ip_ev, {"flow": "4.4.4.4 <-> 3.3.3.3"}), 1)
        # prefix IPs must not match ('1.1.1.1' is not '1.1.1.10')
        prefix_ev = {"conversations": [{"proto": "tcp", "endpoints": ["1.1.1.1:80", "2.2.2.2:80"]}]}
        self.assertIsNone(target(prefix_ev, {"flow": "1.1.1.10 -> 9.9.9.9"}))
        # IPv6: bracketed endpoints, bare IPv6 flows, and compressed/expanded forms
        v6 = {"conversations": [
            {"proto": "tcp", "endpoints": ["[2001:db8::1]:50000", "[2001:db8::2]:443"]},
            {"proto": "tcp", "endpoints": ["2001:db8::10", "2001:db8::20"]},
        ]}
        self.assertEqual(target(v6, {"flow": "[2001:db8::1]:50000 <-> [2001:db8::2]:443"}), 0)
        self.assertEqual(target(v6, {"flow": "2001:db8::1 -> 2001:db8::2"}), 0)
        self.assertEqual(target(v6, {"flow": "2001:0db8::1 -> 2001:db8::2"}), 0)
        self.assertEqual(target(v6, {"flow": "2001:db8::10 -> 2001:db8::20"}), 1)
        self.assertIsNone(target(
            {"conversations": [{"proto": "tcp", "endpoints": ["2001:db8::1", "2001:db8::2"]}]},
            {"flow": "2001:db8::10 -> 2001:db8::20"}))
        # analyzer-style bare 'addr:port' endpoints still match bracketed IPv6 flow text
        v6_bare = {"conversations": [{"proto": "tcp", "endpoints": ["2001:db8::1:50000", "2001:db8::2:443"]}]}
        self.assertEqual(target(v6_bare, {"flow": "[2001:db8::1]:50000 <-> [2001:db8::2]:443"}), 0)
        self.assertEqual(target(v6_bare, {"flow": "2001:db8::1:50000 -> 2001:db8::2:443"}), 0)
        # empty / missing flow, mismatches, empty conversation lists
        self.assertIsNone(target(ev, {"flow": ""}))
        self.assertIsNone(target(ev, {}))
        self.assertIsNone(target(ev, {"flow": "   "}))
        self.assertIsNone(target(ev, {"flow": "9.9.9.9 -> 8.8.8.8"}))
        self.assertIsNone(target({"conversations": []}, {"flow": "10.0.0.9:51000 -> 10.0.0.5:443"}))
        self.assertIsNone(target({}, {"flow": "10.0.0.9:51000 -> 10.0.0.5:443"}))
        self.assertIsNone(target(ev, None))

    # ---------------- closure (retest / rollback / bundle / copy) presenters ----------------
    def test_presenters_execution_timeline_and_summary(self):
        from netops.gui import presenters

        # legacy fallback: a single incident['execution'] behaves like one apply event
        legacy = {"id": "legacy", "ts": "2026-12-20T10:00:00+08:00",
                  "execution": {"action": "ACT_PROXY_FIX", "status": "applied",
                                "detail": "已关闭系统代理", "backup_file": "C:/logs/backups/b.json",
                                "finished_ts": "2026-12-20T10:01:00+08:00"}}
        events = presenters.execution_events(legacy)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["kind"], "apply")
        self.assertEqual(events[0]["ts"], "2026-12-20T10:01:00+08:00")
        legacy_lines = presenters.execution_timeline_lines(legacy)
        self.assertEqual(len(legacy_lines), 2)
        self.assertIn("  [2026-12-20T10:01:00+08:00] 执行 ACT_PROXY_FIX → 已执行：已关闭系统代理", legacy_lines[0])
        self.assertIn("备份", legacy_lines[1])
        self.assertIn("b.json", legacy_lines[1])
        self.assertEqual(presenters.execution_events({}), [])
        self.assertEqual(presenters.execution_timeline_lines({"execution": None}), [])

        # multiple events stay in stored order, and execution_log wins over legacy execution
        multi = {
            "id": "multi",
            "execution": {"action": "LEGACY_ONLY", "status": "applied", "detail": "legacy"},
            "execution_log": [
                {"kind": "apply", "ts": "t1", "result": {"action": "ACT_PROXY_FIX", "status": "applied",
                                                         "detail": "已执行步骤", "backup_file": "bk.json"}},
                {"kind": "apply", "ts": "t2", "result": {"action": "ACT_DNS_REPAIR", "status": "refused", "detail": "未确认"}},
                {"kind": "apply", "ts": "t3", "result": {"action": "ACT_DNS_REPAIR", "status": "dry_run", "detail": "预演"}},
                {"kind": "apply", "ts": "t4", "result": {"action": "ACT_NOOP", "status": "not_supported", "detail": "不支持"}},
                {"kind": "apply", "ts": "t5", "result": {"action": "ACT_PROXY_FIX", "status": "failed", "detail": "失败原因"}},
                {"kind": "rollback", "ts": "t6", "result": {"action": "ROLLBACK", "status": "rolled_back", "detail": "已恢复代理"}},
                {"kind": "rollback", "ts": "t7", "result": {"action": "ROLLBACK", "status": "failed", "detail": "恢复失败"}},
            ],
        }
        events = presenters.execution_events(multi)
        self.assertEqual([e["ts"] for e in events], ["t1", "t2", "t3", "t4", "t5", "t6", "t7"])
        lines = presenters.execution_timeline_lines(multi)
        joined = "\n".join(lines)
        self.assertNotIn("LEGACY_ONLY", joined)
        self.assertIn("  [t1] 执行 ACT_PROXY_FIX → 已执行：已执行步骤", lines[0])
        self.assertIn("已拒绝", joined)
        self.assertIn("演练", joined)
        self.assertIn("不支持", joined)
        self.assertIn("失败", joined)
        rollback_line = next(line for line in lines if "回滚 ROLLBACK" in line)
        self.assertIn("[t6] 回滚 ROLLBACK → 已回滚：已恢复代理", rollback_line)
        self.assertTrue(any("备份" in line and "bk.json" in line for line in lines))
        self.assertLess(lines.index(lines[0]), lines.index(rollback_line))

        # retest lines: origin pointer + retest log entries
        inc = {"id": "new-1", "retest_of": "old-1", "retests": [
            {"ts": "2026-12-20T11:05:00+08:00", "incident_id": "new-2", "status": "recovered",
             "label": "已恢复", "old_diagnosis": "DNS 解析失败", "new_diagnosis": "正常"},
            {"ts": "2026-12-20T11:06:00+08:00", "incident_id": "new-3", "status": "unchanged",
             "label": "结论未变", "old_diagnosis": "代理配置漂移", "new_diagnosis": "代理配置漂移"},
        ]}
        rlines = presenters.retest_lines(inc)
        self.assertTrue(any("old-1" in line for line in rlines))
        self.assertTrue(any("[2026-12-20T11:05:00+08:00] 已恢复（DNS 解析失败 → 正常） 新记录：new-2" in line
                            for line in rlines))
        self.assertTrue(any("结论未变（代理配置漂移 → 代理配置漂移） 新记录：new-3" in line for line in rlines))
        self.assertEqual(presenters.retest_lines({}), [])

        # incident detail shows both sections before the record file, keeping old fields
        detail_inc = dict(legacy)
        detail_inc.update({"retest_of": "old-1", "retests": inc["retests"],
                           "decision": {"diagnosis": "代理配置漂移", "confidence": "high",
                                        "evidence": ["依据"], "advice": ["建议"], "action": "ACT_PROXY_FIX",
                                        "action_params": {}, "rollback_plan": "回滚", "requires_approval": True}})
        text = presenters.incident_detail_text(detail_inc, "f.json", "已处理", "备注")
        self.assertIn("状态：已处理", text)
        self.assertIn("记录编号：legacy", text)
        self.assertIn("执行时间线：", text)
        self.assertIn("复测记录：", text)
        self.assertIn("已恢复（DNS 解析失败 → 正常）", text)
        self.assertLess(text.index("执行时间线："), text.index("记录文件："))
        self.assertLess(text.index("复测记录："), text.index("记录文件："))
        self.assertLess(text.index("执行时间线："), text.index("复测记录："))

        # clipboard summary: ids, diagnosis+confidence, action, evidence/advice capped at 5, execution status
        many = {"id": "sum-1", "ts": "2026-12-20T12:00:00+08:00",
                "decision": {"diagnosis": "DNS 解析失败", "confidence": "high",
                             "evidence": [f"依据{i}" for i in range(1, 8)],
                             "advice": [f"建议{i}" for i in range(1, 8)],
                             "action": "ACT_DNS_REPAIR"},
                "execution_log": [{"kind": "rollback", "ts": "t", "result": {
                    "action": "ROLLBACK", "status": "rolled_back", "detail": "已恢复"}}]}
        summary = presenters.incident_summary_text(many)
        self.assertIn("记录编号：sum-1", summary)
        self.assertIn("时间：2026-12-20T12:00:00+08:00", summary)
        self.assertIn("诊断结论：DNS 解析失败（可信度 高）", summary)
        self.assertIn("建议动作：ACT_DNS_REPAIR", summary)
        self.assertIn("依据1", summary)
        self.assertIn("依据5", summary)
        self.assertNotIn("依据6", summary)
        self.assertIn("建议5", summary)
        self.assertNotIn("建议6", summary)
        self.assertIn("…共 7 条", summary)
        self.assertIn("执行状态：已回滚", summary)
        self.assertIn("回滚 ROLLBACK", summary)
        self.assertNotIn("执行状态", presenters.incident_summary_text({"id": "x", "decision": {}}))

        # retest result text: summary, ids, per-source labels, notes; tolerant of missing keys
        res = {"ok": True, "old_incident_id": "old-9", "new_incident_id": "new-9",
               "new_incident_file": "C:/logs/incidents/new-9.json",
               "comparison": {"status": "recovered", "label": "已恢复",
                              "summary": "已恢复：DNS 解析失败 → 正常"},
               "sources": {"endpoint": "refreshed", "device": "reused", "pcap": "error"},
               "notes": ["设备沿用上次证据"]}
        rtext = presenters.retest_result_text(res)
        self.assertIn("已恢复：DNS 解析失败 → 正常", rtext)
        self.assertIn("old-9", rtext)
        self.assertIn("new-9", rtext)
        self.assertIn("端点：已重新采集", rtext)
        self.assertIn("设备：沿用上次", rtext)
        self.assertIn("抓包：失败", rtext)
        self.assertIn("设备沿用上次证据", rtext)
        self.assertIsInstance(presenters.retest_result_text({}), str)
        self.assertIsInstance(presenters.retest_result_text(None), str)
        fail_text = presenters.retest_result_text({"ok": False, "error": "boom"})
        self.assertIn("复测失败", fail_text)
        self.assertIn("boom", fail_text)

    # ---------------- closure GUI handlers ----------------
    def test_history_retest_handler(self):
        try:
            import netops.retest  # noqa: F401
        except Exception as exc:  # noqa: BLE001
            self.skipTest(f"netops.retest 尚未提供：{exc}")
        inc_file, _inc = self._write_history_incident(inc_id="20261220-020000-001")
        self._select_history_row()
        fake_res = {
            "ok": True, "old_incident_id": "20261220-020000-001", "new_incident_id": "new-1",
            "new_incident_file": str(self.tmpdir / "logs" / "incidents" / "new-1.json"),
            "comparison": {"status": "recovered", "label": "已恢复",
                           "summary": "已恢复：代理配置漂移 → 正常"},
            "sources": {"endpoint": "refreshed"}, "notes": ["端点已重新采集"],
        }
        seen: dict = {}

        def fake_retest(incident, incident_file, cfg, logs_dir=None, **kw):
            seen.update(incident=incident, file=incident_file, cfg=cfg, logs=logs_dir)
            return fake_res

        with mock.patch("netops.gui.app.messagebox.askyesno", return_value=True) as ask, \
                mock.patch("netops.retest.retest_incident", side_effect=fake_retest), \
                mock.patch.object(self.app, "_msg_info") as info:
            self.app._retest_hist()
            self._pump(15.0)
        self.assertFalse(self.app._busy)
        self.assertTrue(ask.called)
        self.assertEqual(seen["file"], str(inc_file))
        self.assertEqual(seen["incident"]["id"], "20261220-020000-001")
        self.assertEqual(Path(seen["logs"]), self.app._logs_dir())
        self.assertEqual(seen["cfg"]["paths"]["logs_dir"], self.app.cfg["paths"]["logs_dir"])
        self.assertTrue(info.called)
        self.assertIn("已恢复：代理配置漂移 → 正常", info.call_args[0][1])
        self.assertIn("端点：已重新采集", info.call_args[0][1])
        self.assertIn("复测完成", self.app.status_lbl.cget("text"))
        # declining the confirm never starts the worker
        seen.clear()
        with mock.patch("netops.gui.app.messagebox.askyesno", return_value=False), \
                mock.patch("netops.retest.retest_incident", side_effect=fake_retest):
            self.app._retest_hist()
        self.assertEqual(seen, {})
        self.assertFalse(self.app._busy)

    def test_history_retest_handler_end_to_end_device(self):
        """Real retest_incident on a device-only fixture (file parse, no network)."""
        try:
            from netops.retest import retest_incident  # noqa: F401
        except Exception as exc:  # noqa: BLE001
            self.skipTest(f"netops.retest 尚未提供：{exc}")
        from netops.collect.device import collect_from_file
        from netops.config import resolve_path
        from netops.decide.engine import decide

        cfg_path = FIX / "vendor_configs" / "h3c_switch.txt"
        ev = collect_from_file(str(cfg_path))
        decision = decide({"device": ev}, table_path=resolve_path(self.app.cfg["paths"]["action_codes"]))
        inc_file, _inc = self._write_history_incident(
            inc_id="20261220-022000-001", evidence={"device": ev}, decision=decision)
        self._select_history_row()
        with mock.patch("netops.gui.app.messagebox.askyesno", return_value=True), \
                mock.patch.object(self.app, "_msg_info") as info:
            self.app._retest_hist()
            self._pump(25.0)
        self.assertFalse(self.app._busy)
        updated = json.loads(inc_file.read_text(encoding="utf-8"))
        self.assertEqual(len(updated.get("retests") or []), 1)
        retest = updated["retests"][0]
        new_id = retest["incident_id"]
        self.assertNotEqual(new_id, "20261220-022000-001")
        self.assertEqual(retest["label"], "结论未变")
        new_file = Path(self.app.cfg["paths"]["logs_dir"]) / "incidents" / f"{new_id}.json"
        self.assertTrue(new_file.exists())
        new_inc = json.loads(new_file.read_text(encoding="utf-8"))
        self.assertEqual(new_inc.get("retest_of"), "20261220-022000-001")
        self.assertEqual(new_inc.get("trigger"), "retest")
        self.assertEqual(new_inc.get("retest_sources"), {"device": "refreshed"})
        records = self._audit_records()
        self.assertTrue(any(r.get("trigger") == "retest" and r.get("retest_of") == "20261220-022000-001"
                            for r in records))
        self.assertTrue(info.called)
        self.assertIn("结论未变", info.call_args[0][1])
        self.assertIn("设备：已重新采集", info.call_args[0][1])
        self.assertIn("复测完成", self.app.status_lbl.cget("text"))
        self.assertEqual(len(self.app.hist_tree.get_children()), 2)
        detail = self.app.hist_detail.get("1.0", "end")
        self.assertIn("复测记录：", detail)
        self.assertIn(new_id, detail)

    def test_history_rollback_handler(self):
        try:
            import netops.retest  # noqa: F401
        except Exception as exc:  # noqa: BLE001
            self.skipTest(f"netops.retest 尚未提供：{exc}")
        logs = Path(self.app.cfg["paths"]["logs_dir"])
        backup = logs / "backups" / "20261220-100000-ACT_PROXY_FIX.json"
        backup.parent.mkdir(parents=True, exist_ok=True)
        backup.write_text(json.dumps({"kind": "proxy_backup"}), encoding="utf-8")
        inc_file, _inc = self._write_history_incident(
            inc_id="20261220-020100-001",
            execution={"action": "ACT_PROXY_FIX", "status": "applied", "detail": "已关闭系统代理",
                       "backup_file": str(backup), "finished_ts": "2026-12-20T11:01:00+08:00"},
            execution_log=[{"kind": "apply", "ts": "2026-12-20T11:01:00+08:00", "result": {
                "action": "ACT_PROXY_FIX", "status": "applied", "detail": "已关闭系统代理",
                "backup_file": str(backup), "finished_ts": "2026-12-20T11:01:00+08:00"}}])
        self._select_history_row()
        rb = {"ok": True, "status": "rolled_back", "detail": "已从备份恢复系统代理设置"}
        with mock.patch("netops.gui.app.messagebox.askyesno", return_value=True) as ask, \
                mock.patch("netops.exec.executor.rollback", return_value=rb) as rb_mock, \
                mock.patch.object(self.app, "_msg_info") as info:
            self.app._rollback_hist()
            self._pump(15.0)
        self.assertFalse(self.app._busy)
        self.assertTrue(ask.called)
        self.assertEqual(rb_mock.call_count, 1)
        self.assertEqual(str(rb_mock.call_args[0][0]), str(backup))
        updated = json.loads(inc_file.read_text(encoding="utf-8"))
        self.assertEqual(len(updated["execution_log"]), 2)
        entry = updated["execution_log"][-1]
        self.assertEqual(entry["kind"], "rollback")
        self.assertEqual(entry["result"]["status"], "rolled_back")
        self.assertEqual(entry["result"]["action"], "ROLLBACK")
        self.assertTrue(entry["ts"])
        records = self._audit_records()
        self.assertEqual(len(records), 1)
        self.assertEqual(records[-1]["trigger"], "gui-rollback")
        self.assertEqual(records[-1]["incident_id"], "20261220-020100-001")
        self.assertEqual(records[-1]["execution_status"], "rolled_back")
        self.assertTrue(info.called)
        self.assertIn("已从备份恢复系统代理设置", info.call_args[0][1])
        self.assertIn("撤销", self.app.status_lbl.cget("text"))
        # refreshed history detail now includes the apply + rollback timeline
        detail = self.app.hist_detail.get("1.0", "end")
        self.assertIn("执行时间线：", detail)
        self.assertIn("执行 ACT_PROXY_FIX", detail)
        self.assertIn("回滚 ROLLBACK", detail)
        self.assertIn("已回滚", detail)

    def test_history_rollback_guards(self):
        try:
            import netops.retest  # noqa: F401
        except Exception as exc:  # noqa: BLE001
            self.skipTest(f"netops.retest 尚未提供：{exc}")
        # (1) no execution -> no backup
        self._write_history_incident(inc_id="20261220-021000-001")
        self._select_history_row("20261220-021000-001")
        with mock.patch("netops.gui.app.messagebox.askyesno") as ask, \
                mock.patch("netops.exec.executor.rollback") as rb_mock, \
                mock.patch.object(self.app, "_msg_info") as info:
            self.app._rollback_hist()
        self.assertFalse(ask.called)
        self.assertFalse(rb_mock.called)
        self.assertTrue(info.called)
        self.assertIn("没有可撤销", info.call_args[0][1])
        self.assertFalse(self.app._busy)

        # (2) backup path recorded but the file is gone -> warn, no rollback
        missing = self.tmpdir / "logs" / "backups" / "gone.json"
        self._write_history_incident(
            inc_id="20261220-021000-002",
            execution_log=[{"kind": "apply", "ts": "t1", "result": {
                "action": "ACT_PROXY_FIX", "status": "applied", "detail": "d",
                "backup_file": str(missing)}}])
        self._select_history_row("20261220-021000-002")
        with mock.patch("netops.gui.app.messagebox.askyesno") as ask, \
                mock.patch("netops.exec.executor.rollback") as rb_mock, \
                mock.patch.object(self.app, "_msg_warn") as warn:
            self.app._rollback_hist()
        self.assertFalse(ask.called)
        self.assertFalse(rb_mock.called)
        self.assertTrue(warn.called)
        self.assertIn("不存在", warn.call_args[0][1])

        # (3) cancel confirmation -> nothing called or written
        backup = self.tmpdir / "logs" / "backups" / "keep.json"
        backup.parent.mkdir(parents=True, exist_ok=True)
        backup.write_text("{}", encoding="utf-8")
        inc_file, _ = self._write_history_incident(
            inc_id="20261220-021000-003",
            execution_log=[{"kind": "apply", "ts": "t1", "result": {
                "action": "ACT_PROXY_FIX", "status": "applied", "detail": "d",
                "backup_file": str(backup)}}])
        self._select_history_row("20261220-021000-003")
        with mock.patch("netops.gui.app.messagebox.askyesno", return_value=False) as ask, \
                mock.patch("netops.exec.executor.rollback") as rb_mock:
            self.app._rollback_hist()
        self.assertTrue(ask.called)
        self.assertFalse(rb_mock.called)
        self.assertEqual(len(json.loads(inc_file.read_text(encoding="utf-8"))["execution_log"]), 1)
        self.assertEqual(self._audit_records(), [])

    def test_history_rollback_failure_still_records_event(self):
        try:
            import netops.retest  # noqa: F401
        except Exception as exc:  # noqa: BLE001
            self.skipTest(f"netops.retest 尚未提供：{exc}")
        backup = self.tmpdir / "logs" / "backups" / "bk.json"
        backup.parent.mkdir(parents=True, exist_ok=True)
        backup.write_text("{}", encoding="utf-8")
        inc_file, _ = self._write_history_incident(
            inc_id="20261220-021100-001",
            execution_log=[{"kind": "apply", "ts": "t1", "result": {
                "action": "ACT_PROXY_FIX", "status": "applied", "detail": "d",
                "backup_file": str(backup)}}])
        self._select_history_row("20261220-021100-001")
        rb = {"ok": False, "status": "failed", "detail": "回滚失败: boom"}
        with mock.patch("netops.gui.app.messagebox.askyesno", return_value=True), \
                mock.patch("netops.exec.executor.rollback", return_value=rb), \
                mock.patch.object(self.app, "_msg_error") as err:
            self.app._rollback_hist()
            self._pump(15.0)
        self.assertFalse(self.app._busy)
        self.assertTrue(err.called)
        self.assertIn("boom", err.call_args[0][1])
        updated = json.loads(inc_file.read_text(encoding="utf-8"))
        self.assertEqual(len(updated["execution_log"]), 2)
        self.assertEqual(updated["execution_log"][-1]["kind"], "rollback")
        self.assertEqual(updated["execution_log"][-1]["result"]["status"], "failed")
        records = self._audit_records()
        self.assertEqual(records[-1]["trigger"], "gui-rollback")
        self.assertEqual(records[-1]["execution_status"], "failed")
        self.assertIn("撤销失败", self.app.status_lbl.cget("text"))

    def test_history_export_bundle_handler(self):
        try:
            import netops.bundle  # noqa: F401
        except Exception as exc:  # noqa: BLE001
            self.skipTest(f"netops.bundle 尚未提供：{exc}")
        _inc_file, _inc = self._write_history_incident(inc_id="20261220-020200-001")
        self._select_history_row()
        out = self.tmpdir / "logs" / "bundles" / "NetOps-test-bundle.zip"
        with mock.patch("netops.bundle.export_bundle", return_value=out) as exp, \
                mock.patch.object(self.app, "_msg_info") as info:
            self.app._export_hist_bundle()
            self._pump(15.0)
        self.assertFalse(self.app._busy)
        self.assertEqual(exp.call_count, 1)
        args = exp.call_args[0]
        self.assertEqual(args[0]["id"], "20261220-020200-001")
        self.assertEqual(Path(args[1]), self.app._logs_dir())
        self.assertEqual(self.app._last_bundle, str(out))
        self.assertIn("诊断包已导出", self.app.status_lbl.cget("text"))
        self.assertIn(str(out), self.app.status_lbl.cget("text"))
        self.assertTrue(info.called)
        self.assertIn(str(out), info.call_args[0][1])

    def test_history_copy_summary_handler(self):
        from netops.gui import presenters

        _inc_file, inc = self._write_history_incident(inc_id="20261220-020300-001")
        self._select_history_row()
        expected = presenters.incident_summary_text(inc)
        with mock.patch.object(self.root, "clipboard_clear") as clear, \
                mock.patch.object(self.root, "clipboard_append") as append, \
                mock.patch.object(self.root, "update") as update:
            self.app._copy_hist_summary()
        self.assertTrue(clear.called)
        self.assertTrue(append.called)
        self.assertEqual(append.call_args[0][0], expected)
        self.assertIn("20261220-020300-001", append.call_args[0][0])
        self.assertIn("代理配置漂移", append.call_args[0][0])
        self.assertTrue(update.called)
        self.assertEqual(self.app.status_lbl.cget("text"), "已复制诊断摘要到剪贴板")

    def test_history_closure_handlers_require_selection(self):
        self.app.show_page("history")
        self.root.update()
        if self.app.hist_tree.selection():
            self.app.hist_tree.selection_remove(*self.app.hist_tree.selection())
        with mock.patch.object(self.app, "_msg_info") as info, \
                mock.patch("netops.gui.app.messagebox.askyesno") as ask:
            for name in ("_retest_hist", "_rollback_hist", "_export_hist_bundle", "_copy_hist_summary"):
                getattr(self.app, name)()
        self.assertFalse(self.app._busy)
        self.assertFalse(ask.called)
        self.assertEqual(info.call_count, 4)
        self.assertIn("请先在列表中选择一条记录", info.call_args[0][1])

    def test_confirm_execute_appends_timeline(self):
        try:
            import netops.retest  # noqa: F401
        except Exception as exc:  # noqa: BLE001
            self.skipTest(f"netops.retest 尚未提供：{exc}")
        inc_file, inc = self._write_history_incident(inc_id="20261220-020400-001")
        self._select_history_row()
        res = {"schema": "netops.exec.result.v1", "ok": True, "action": "ACT_PROXY_FIX",
               "status": "applied", "detail": "已关闭系统代理", "backup_file": None,
               "verification": {"ok": True}, "started_ts": "2026-12-20T12:00:00+08:00",
               "finished_ts": "2026-12-20T12:00:01+08:00", "rollback": ""}
        with mock.patch("netops.gui.app.messagebox.askyesno", return_value=True), \
                mock.patch("netops.exec.executor.apply_decision", return_value=res):
            self.app._confirm_execute(inc["decision"], "20261220-020400-001")
            self._pump(15.0)
        self.assertFalse(self.app._busy)
        updated = json.loads(inc_file.read_text(encoding="utf-8"))
        self.assertEqual(updated["execution"]["status"], "applied")
        self.assertEqual(len(updated["execution_log"]), 1)
        self.assertEqual(updated["execution_log"][0]["kind"], "apply")
        self.assertEqual(updated["execution_log"][0]["result"]["action"], "ACT_PROXY_FIX")
        records = self._audit_records()
        self.assertEqual(records[-1]["trigger"], "gui-apply")
        detail = self.app.hist_detail.get("1.0", "end")
        self.assertIn("执行时间线：", detail)
        self.assertIn("执行 ACT_PROXY_FIX", detail)


    # ---------------- delivery experience: onboarding / Npcap guidance / tray ----------------
    def _widget_tree_text(self, widget) -> str:
        parts: list[str] = []
        try:
            if widget.winfo_class() == "Text":
                parts.append(str(widget.get("1.0", "end")))
            else:
                txt = widget.cget("text")
                if txt:
                    parts.append(str(txt))
        except Exception:
            pass
        for child in widget.winfo_children():
            parts.append(self._widget_tree_text(child))
        return " ".join(p for p in parts if p)

    def _cleanup_wizard(self):
        win = getattr(self.app, "_onboarding_win", None)
        if win is not None:
            with mock.patch.object(self.app, "_write_cfg", return_value=True):
                try:
                    if win.winfo_exists():
                        win._finish(mark=True)
                except Exception:
                    try:
                        win.destroy()
                    except Exception:
                        pass
            self.app._onboarding_win = None
        self.root.update()

    def test_onboarding_wizard_opens_non_modal_with_checks(self):
        import tkinter as tk
        from netops.gui import onboarding

        win = self.app.show_onboarding()  # default modal=False
        self.root.update()
        self.assertIsInstance(win, tk.Toplevel)
        self.assertIs(self.app._onboarding_win, win)
        self.assertFalse(win.modal)
        self.assertEqual(win.title(), onboarding.WIZARD_TITLE)
        self.assertIn("欢迎使用 NetOps 网络诊断助手", self._widget_tree_text(win))
        # non-modal: no grab set (headless tests never block)
        self.assertIsNone(win.grab_current())
        # environment rows: colored [ok]/[warn]/[info], includes Npcap and logs dir
        labels = list(win._check_labels)
        self.assertGreaterEqual(len(labels), 3)
        texts = [str(lbl.cget("text")) for lbl in labels]
        self.assertTrue(any("Npcap" in t for t in texts), texts)
        self.assertTrue(any("日志目录" in t for t in texts), texts)
        self.assertTrue(all(t.startswith(("[ok]", "[warn]", "[info]")) for t in texts), texts)
        self.assertTrue(win.checks)
        ids = {c.get("id") for c in win.checks}
        self.assertIn("npcap", ids)
        self.assertIn("logs", ids)
        self.assertIn("Npcap", str(win.lbl_npcap.cget("text")))
        self.assertIsInstance(win.npcap_info, dict)
        self.assertIn("installed", win.npcap_info)
        self.assertEqual(len(win.checks_frame.winfo_children()), len(labels))
        # footer buttons all exist
        self.assertEqual(win.btn_npcap_download.cget("text"), "打开 Npcap 下载页")
        self.assertEqual(win.btn_recheck.cget("text"), "重新检测")
        self.assertEqual(win.btn_done.cget("text"), "完成")
        self.assertEqual(win.btn_skip.cget("text"), "跳过")
        # 完成 marks done, writes config (patched), destroys the wizard
        with mock.patch.object(self.app, "_write_cfg", return_value=True) as write:
            win.btn_done.invoke()
            self.root.update()
        write.assert_called_once()
        self.assertTrue(self.app.cfg["gui"]["onboarding_done"])
        self.assertIsNone(self.app._onboarding_win)
        self.assertFalse(win.winfo_exists())
        # reopening creates a fresh wizard and reuses it while still open
        win2 = self.app.show_onboarding(modal=False)
        self.root.update()
        self.assertIsNot(win2, win)
        self.assertIs(self.app.show_onboarding(modal=False), win2)
        self.assertIsNone(win2.grab_current())
        self._cleanup_wizard()

    def test_onboarding_recheck_updates_npcap_and_checks(self):
        try:
            import netops.delivery  # noqa: F401
            has_delivery = True
        except Exception:
            has_delivery = False
        win = self.app.show_onboarding()
        self.root.update()
        fake_info = {
            "installed": True, "paths": ["C:/Windows/System32/wpcap.dll"],
            "packet_dll": True, "version": "9.9.9", "source": "wpcap",
            "message": "已安装 Npcap（版本 9.9.9）",
        }
        fake_checks = [
            {"id": "npcap", "label": "Npcap 抓包驱动", "status": "ok", "detail": "已安装 Npcap（版本 9.9.9）"},
            {"id": "logs", "label": "日志目录", "status": "warn", "detail": "日志目录不可写：X"},
        ]
        if has_delivery:
            patchers = [mock.patch("netops.delivery.detect_npcap", return_value=fake_info),
                        mock.patch("netops.delivery.delivery_checks", return_value=fake_checks)]
        else:
            patchers = [mock.patch("netops.gui.onboarding.safe_detect_npcap", return_value=fake_info),
                        mock.patch("netops.gui.onboarding.safe_delivery_checks", return_value=fake_checks)]
        for p in patchers:
            p.start()
        try:
            win.btn_recheck.invoke()
            self.root.update()
        finally:
            for p in patchers:
                p.stop()
        self.assertEqual(win.npcap_info.get("installed"), True)
        self.assertEqual(win.npcap_info.get("version"), "9.9.9")
        np_text = str(win.lbl_npcap.cget("text"))
        self.assertIn("已安装", np_text)
        self.assertIn("9.9.9", np_text)
        self.assertEqual(win.checks, fake_checks)
        self.assertEqual(win.lbl_checks_summary.cget("text"), "共 2 项：[ok] 1 · [warn] 1 · [info] 0")
        texts = [str(lbl.cget("text")) for lbl in win._check_labels]
        self.assertEqual(texts, ["[ok] Npcap 抓包驱动：已安装 Npcap（版本 9.9.9）",
                                 "[warn] 日志目录：日志目录不可写：X"])
        self.assertEqual(str(win._check_labels[1].cget("fg")), "#d29922")
        # 打开 Npcap 下载页 calls the (lazy) delivery helper and reports the result
        with mock.patch("netops.gui.onboarding.safe_open_npcap_download", return_value=True) as opener:
            win.btn_npcap_download.invoke()
            self.root.update()
        opener.assert_called_once()
        self.assertIn("https://npcap.com", str(win.lbl_npcap_hint.cget("text")))
        with mock.patch("netops.gui.onboarding.safe_open_npcap_download", return_value=False):
            win.btn_npcap_download.invoke()
            self.root.update()
        self.assertIn("手动访问", str(win.lbl_npcap_hint.cget("text")))
        self._cleanup_wizard()

    def test_onboarding_skip_start_and_write_failure(self):
        # 跳过 marks done (so the wizard does not pop up next launch), then closes
        win = self.app.show_onboarding()
        self.root.update()
        with mock.patch.object(self.app, "_write_cfg", return_value=True) as write:
            win.btn_skip.invoke()
            self.root.update()
        write.assert_called_once()
        self.assertTrue(self.app.cfg["gui"]["onboarding_done"])
        self.assertFalse(win.winfo_exists())
        self.assertIsNone(self.app._onboarding_win)
        self.assertIn("跳过", self.app.status_lbl.cget("text"))
        # config write failure is ignored: still marked done in memory and closed
        self.app.cfg["gui"].pop("onboarding_done", None)
        win = self.app.show_onboarding()
        self.root.update()
        with mock.patch.object(self.app, "_write_cfg", return_value=False) as write:
            win.btn_done.invoke()
            self.root.update()
        write.assert_called_once()
        self.assertTrue(self.app.cfg["gui"]["onboarding_done"])
        self.assertIsNone(self.app._onboarding_win)
        self.assertFalse(win.winfo_exists())
        # 开始体检 marks done, closes and navigates home
        self.app.cfg["gui"].pop("onboarding_done", None)
        win = self.app.show_onboarding()
        self.root.update()
        with mock.patch.object(self.app, "_write_cfg", return_value=True) as write, \
                mock.patch.object(self.app, "show_page", wraps=self.app.show_page) as show_page:
            win.btn_start.invoke()
            self.root.update()
        write.assert_called_once()
        show_page.assert_called_once_with("home")
        self.assertEqual(self.app._current_page, "home")
        self.assertTrue(self.app.cfg["gui"]["onboarding_done"])
        self.assertIsNone(self.app._onboarding_win)
        self.assertFalse(win.winfo_exists())

    def test_onboarding_manual_modal_and_maybe_show(self):
        # 查看使用说明 opens packaging/使用说明.txt via os.startfile
        win = self.app.show_onboarding()
        self.root.update()
        with mock.patch("netops.gui.onboarding.os.startfile") as startfile:
            path = win._open_manual()
        self.assertIsNotNone(path)
        self.assertEqual(path.name, "使用说明.txt")
        self.assertTrue(path.is_file())
        startfile.assert_called_once_with(str(path))
        with mock.patch("netops.gui.onboarding.manual_path", return_value=None), \
                mock.patch.object(self.app, "_msg_info") as info:
            self.assertIsNone(win._open_manual())
        self.assertTrue(info.called)
        # closing via the window X (mark=False) does NOT mark onboarding done
        win._finish(mark=False)
        self.root.update()
        self.assertFalse(self.app.cfg.get("gui", {}).get("onboarding_done"))
        self.assertIsNone(self.app._onboarding_win)
        self.assertFalse(win.winfo_exists())

        # maybe_show_onboarding auto-opens modally only before completion
        self.app.cfg.setdefault("gui", {}).pop("onboarding_done", None)
        with mock.patch.object(self.app, "show_onboarding", return_value="SENTINEL") as show:
            self.assertEqual(self.app.maybe_show_onboarding(), "SENTINEL")
        show.assert_called_once_with(modal=True)
        self.app.cfg["gui"]["onboarding_done"] = True
        with mock.patch.object(self.app, "show_onboarding") as show:
            self.assertIsNone(self.app.maybe_show_onboarding())
        self.assertFalse(show.called)

        # modal=True is honoured (and still closes/releases cleanly)
        win = self.app.show_onboarding(modal=True)
        self.root.update()
        try:
            self.assertTrue(win.modal)
            self.assertIs(self.app._onboarding_win, win)
        finally:
            self._cleanup_wizard()

    def test_settings_onboarding_button_and_env_summary(self):
        import tkinter as tk

        self.app.show_page("settings")
        self.root.update()
        summary = str(self.app.lbl_env_summary.cget("text"))
        self.assertTrue(summary.strip())
        self.assertIn("Npcap", summary)
        self.assertIn("日志目录", summary)
        self.assertNotIn("暂无环境检查结果", summary)
        btn = self.app.btn_settings_onboarding
        self.assertEqual(btn.cget("text"), "重新打开首次使用向导")
        btn.invoke()
        self.root.update()
        win = self.app._onboarding_win
        self.assertIsNotNone(win)
        self.assertIsInstance(win, tk.Toplevel)
        self.assertTrue(win.winfo_exists())
        self.assertEqual(win.title(), "NetOps 首次使用向导")
        self.assertIsNone(win.grab_current())
        self.assertFalse(win.modal)
        # the environment card summary refreshes when settings are revisited
        fake_checks = [{"id": "npcap", "label": "Npcap 抓包驱动", "status": "warn",
                        "detail": "未安装 Npcap：实时抓包不可用"}]
        with mock.patch("netops.gui.onboarding.safe_delivery_checks", return_value=fake_checks) as checks:
            self.app._refresh_settings()
            self.root.update()
        self.assertTrue(checks.called)
        summary2 = str(self.app.lbl_env_summary.cget("text"))
        self.assertIn("Npcap 抓包驱动", summary2)
        self.assertIn("[warn]", summary2)
        self._cleanup_wizard()

    def test_tray_hint_close_restore_and_exit(self):
        from threading import Thread

        class FakeTray:
            def __init__(self, active=True):
                self.active = active
                self.notified = []
                self.stopped = 0

            def notify(self, title, text):
                self.notified.append((title, text))
                return True

            def stop(self):
                self.stopped += 1

        # sidebar hint is hidden until the tray is running; _show_tray_hint reveals it once
        hint = self.app.lbl_tray_hint
        self.assertEqual(hint.winfo_manager(), "")
        self.assertIn("托盘", str(hint.cget("text")))
        self.app._show_tray_hint()
        self.root.update()
        self.assertEqual(hint.winfo_manager(), "pack")
        self.assertTrue(self.app._tray_hint_visible)
        self.app._show_tray_hint()  # idempotent
        self.assertEqual(hint.winfo_manager(), "pack")
        hint.pack_forget()
        self.app._tray_hint_visible = False

        # closing with an active tray hides to tray (no exit) and shows a balloon
        fake = FakeTray(True)
        self.app._tray = fake
        with mock.patch.object(self.root, "withdraw") as withdraw, \
                mock.patch.object(self.app, "_exit_ui") as exit_ui:
            self.app._on_close()
        withdraw.assert_called_once()
        self.assertFalse(exit_ui.called)
        self.assertEqual(len(fake.notified), 1)
        self.assertIn("后台", fake.notified[0][0])
        # without a running tray, closing exits
        self.app._tray = None
        with mock.patch.object(self.app, "_exit_ui") as exit_ui:
            self.app._on_close()
        exit_ui.assert_called_once()
        # an inactive tray object is ignored too
        self.app._tray = FakeTray(False)
        with mock.patch.object(self.app, "_exit_ui") as exit_ui:
            self.app._on_close()
        exit_ui.assert_called_once()
        self.app._tray = None

        # _restore_from_tray brings back the current page and focuses the window
        self.app._current_page = "device"
        with mock.patch.object(self.root, "deiconify") as deiconify, \
                mock.patch.object(self.root, "state", return_value="withdrawn") as state, \
                mock.patch.object(self.root, "lift") as lift, \
                mock.patch.object(self.root, "focus_force") as focus, \
                mock.patch.object(self.app, "show_page") as show_page:
            self.app._restore_from_tray()
        deiconify.assert_called_once()
        state.assert_any_call("normal")
        lift.assert_called_once()
        focus.assert_called_once()
        show_page.assert_called_once_with("device")
        self.app._current_page = "home"

        # off-main-thread callbacks only enqueue; the Tk thread drains the queue
        self.app._tray = fake
        for fn in (self.app._restore_from_tray, self.app._exit_from_tray):
            th = Thread(target=fn)
            th.start()
            th.join(timeout=5)
        pending = []
        try:
            while True:
                pending.append(self.app._tray_queue.get_nowait())
        except Exception:
            pass
        self.assertEqual(pending, ["show", "exit"])
        with mock.patch.object(self.app, "_restore_ui") as restore_ui, \
                mock.patch.object(self.app, "_exit_ui") as exit_ui, \
                mock.patch.object(self.root, "after"):
            self.app._tray_queue.put_nowait("show")
            self.app._poll_tray_events()
            restore_ui.assert_called_once()
            self.assertFalse(exit_ui.called)
            self.app._tray_queue.put_nowait("exit")
            self.app._poll_tray_events()
            exit_ui.assert_called_once()
        self.app._tray = None

        # _exit_from_tray stops the tray, disables timers and destroys the root
        fake2 = FakeTray(True)
        self.app._tray = fake2
        with mock.patch.object(self.root, "destroy") as destroy:
            self.app._exit_from_tray()
        self.assertEqual(fake2.stopped, 1)
        self.assertIsNone(self.app._tray)
        self.assertFalse(self.app._auto_ready)
        self.assertIsNone(self.app._auto_next_after_id)
        destroy.assert_called_once()

    def test_tray_module_import_and_failure_paths(self):
        from netops.gui import tray

        # module import + capability probe never creates an icon or raises
        self.assertIsInstance(tray.tray_supported(), bool)
        calls = []
        icon = Path(__file__).resolve().parents[2] / "packaging" / "netops.ico"
        t = tray.TrayIcon(on_show=lambda: calls.append("show"),
                          on_exit=lambda: calls.append("exit"),
                          tooltip="T" * 200, icon_path=str(icon))
        self.assertTrue(callable(t._on_show))
        self.assertFalse(t.active)
        self.assertFalse(t.is_running())
        self.assertLessEqual(len(t.tooltip), 127)
        self.assertEqual(t.icon_path, str(icon))
        t.stop()  # idempotent when never started
        t.stop()
        self.assertFalse(t.notify("title", "text"))
        t._fire("show")
        t._fire("exit")
        self.assertEqual(calls, ["show", "exit"])

        cb = {"on_show": lambda: calls.append("dict-show"), "on_exit": lambda: calls.append("dict-exit")}
        t2 = tray.TrayIcon(callbacks=cb)
        t2._fire("show")
        t2._fire("exit")
        self.assertEqual(calls[-2:], ["dict-show", "dict-exit"])
        self.assertIs(t2._on_show, cb["on_show"])

        class ObjCallbacks:
            def on_show(self):
                calls.append("obj-show")

            def on_exit(self):
                calls.append("obj-exit")

        t3 = tray.TrayIcon(callbacks=ObjCallbacks())
        t3._fire("show")
        self.assertEqual(calls[-1], "obj-show")

        def boom():
            raise RuntimeError("callback boom")

        t4 = tray.TrayIcon(on_show=boom)
        t4._fire("show")  # swallowed and recorded
        self.assertIn("RuntimeError", str(t4.last_error))
        self.assertFalse(t4.active)

        # start() fails softly when pywin32 is unavailable (no thread, no icon)
        t5 = tray.TrayIcon()
        with mock.patch.object(tray, "_load_win32", side_effect=ImportError("no pywin32")):
            self.assertFalse(t5.start())
        self.assertIsNone(t5._thread)
        self.assertFalse(t5.active)
        self.assertIn("ImportError", str(t5.last_error))
        with mock.patch.object(tray, "_load_win32", side_effect=ImportError("no pywin32")):
            self.assertFalse(tray.tray_supported())

    def test_dpi_awareness_and_icon_path_helpers(self):
        from netops.gui import app as app_mod

        # source layout: packaging/netops.ico
        icon = app_mod._app_icon_path()
        self.assertEqual(icon, Path(app_mod.WORKSPACE) / "packaging" / "netops.ico")
        self.assertTrue(icon.is_file())

        # frozen layout: <sys._MEIPASS>/netops/netops.ico when present
        with tempfile.TemporaryDirectory() as tmp:
            bundled = Path(tmp) / "netops" / "netops.ico"
            bundled.parent.mkdir(parents=True)
            bundled.write_bytes(b"ico")
            with mock.patch.object(app_mod.sys, "frozen", True, create=True), \
                    mock.patch.object(app_mod.sys, "_MEIPASS", tmp, create=True):
                self.assertEqual(app_mod._app_icon_path(), bundled)
        # frozen without the bundled icon falls back to the source path
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(app_mod.sys, "frozen", True, create=True), \
                    mock.patch.object(app_mod.sys, "_MEIPASS", tmp, create=True):
                self.assertEqual(app_mod._app_icon_path(), Path(app_mod.WORKSPACE) / "packaging" / "netops.ico")

        # DPI: prefer shcore.SetProcessDpiAwareness(1); fall back to user32; never raise
        class FakeShcore:
            def __init__(self, fail=False):
                self.fail = fail
                self.calls = []

            def SetProcessDpiAwareness(self, value):
                self.calls.append(value)
                if self.fail:
                    raise OSError("shcore unavailable")
                return 0

        class FakeUser32:
            def __init__(self, fail=False):
                self.fail = fail
                self.calls = 0

            def SetProcessDPIAware(self):
                self.calls += 1
                if self.fail:
                    raise OSError("user32 unavailable")
                return 1

        class FakeWindll:
            def __init__(self, shcore, user32):
                self.shcore = shcore
                self.user32 = user32

        shcore, user32 = FakeShcore(), FakeUser32()
        with mock.patch("ctypes.windll", FakeWindll(shcore, user32), create=True):
            self.assertTrue(app_mod._enable_dpi_awareness())
        self.assertEqual(shcore.calls, [1])
        self.assertEqual(user32.calls, 0)

        shcore, user32 = FakeShcore(fail=True), FakeUser32()
        with mock.patch("ctypes.windll", FakeWindll(shcore, user32), create=True):
            self.assertTrue(app_mod._enable_dpi_awareness())
        self.assertEqual(shcore.calls, [1])
        self.assertEqual(user32.calls, 1)

        shcore, user32 = FakeShcore(fail=True), FakeUser32(fail=True)
        with mock.patch("ctypes.windll", FakeWindll(shcore, user32), create=True):
            self.assertFalse(app_mod._enable_dpi_awareness())

    def test_npcap_help_window_and_pcap_button(self):
        self.assertEqual(self.app.btn_npcap_help.cget("text"), "Npcap 安装指引")
        try:
            import netops.delivery  # noqa: F401
            has_delivery = True
        except Exception:
            has_delivery = False
        info = {"installed": False, "paths": [], "packet_dll": False, "version": None,
                "source": "none", "message": "未安装 Npcap：实时抓包不可用；离线分析/设备采集不受影响"}
        if has_delivery:
            patchers = [mock.patch("netops.delivery.detect_npcap", return_value=info)]
        else:
            patchers = [mock.patch("netops.gui.onboarding.safe_detect_npcap", return_value=info)]
        for p in patchers:
            p.start()
        try:
            win = self.app._show_npcap_help()
            self.root.update()
        finally:
            for p in patchers:
                p.stop()
        self.assertIsNotNone(win)
        self.assertIs(self.app._npcap_help_win, win)
        self.assertEqual(win.title(), "Npcap 安装指引")
        self.assertIsNone(win.grab_current())  # non-blocking, no grab
        text = self.app._npcap_help_txt.get("1.0", "end")
        self.assertIn("Npcap", text)
        self.assertIn("https://npcap.com", text)
        self.assertIn("未检测到", str(self.app._npcap_help_lbl_status.cget("text")))
        # reuse the already-open guidance window
        self.assertIs(self.app._show_npcap_help(), win)
        # 打开下载页 -> delivery.open_npcap_download()
        opener_target = ("netops.delivery.open_npcap_download" if has_delivery
                         else "netops.gui.onboarding.safe_open_npcap_download")
        with mock.patch(opener_target, return_value=True) as opener:
            self.app._npcap_help_btn_download.invoke()
            self.root.update()
        opener.assert_called_once()
        self.assertIn("npcap.com", str(self.app._npcap_help_lbl_status.cget("text")))
        with mock.patch(opener_target, return_value=False):
            self.app._npcap_help_btn_download.invoke()
            self.root.update()
        self.assertIn("手动访问", str(self.app._npcap_help_lbl_status.cget("text")))
        # 重新检测 refreshes guidance text and status
        with mock.patch("netops.gui.onboarding.safe_detect_npcap", return_value={**info, "installed": True}), \
                mock.patch("netops.gui.onboarding.safe_npcap_guidance",
                           return_value="Npcap 已安装（测试指引）") as guidance:
            self.app._npcap_help_btn_recheck.invoke()
            self.root.update()
        self.assertTrue(guidance.called)
        self.assertIn("Npcap 已安装（测试指引）", self.app._npcap_help_txt.get("1.0", "end"))
        self.assertIn("已安装", str(self.app._npcap_help_lbl_status.cget("text")))
        # closing clears references and destroys the Toplevel
        self.app._close_npcap_help(win)
        self.root.update()
        self.assertIsNone(self.app._npcap_help_win)
        self.assertIsNone(self.app._npcap_help_txt)
        self.assertFalse(win.winfo_exists())


if __name__ == "__main__":
    unittest.main()
