import json
import os
import tempfile
import unittest
from pathlib import Path

from netops.audit import export_report, report_html, rotate_logs
from netops.history import get_meta, list_metas, set_status


def sample_incident() -> dict:
    return {
        "schema": "netops.incident.v1",
        "id": "20261220-120000-001",
        "ts": "2026-12-20T12:00:00+08:00",
        "trigger": "cli",
        "mode": "readonly",
        "mutations": [],
        "evidence": {
            "endpoint": {
                "meta": {"host": "PC-1"},
                "link": {"adapters": [{"name": "WLAN", "status": "Up", "is_wireless": True, "speed": "866 Mbps"}]},
                "network": {
                    "dns": {
                        "queries": {"example.com": {"ok": False, "ips": []}},
                        "servers": {"WLAN": ["192.168.3.1"]},
                    }
                },
                "proxy": {
                    "wininet": {"enable": 1, "server": "127.0.0.1:7890"},
                    "env": {"HTTP_PROXY": "http://127.0.0.1:7890"},
                    "ports": [{"port": 7890, "listen": False}],
                },
                "app": {
                    "proxy_url_used": "http://127.0.0.1:7890",
                    "https": [{"url": "https://example.com", "ok": False}],
                    "tcp": [],
                },
            },
            "device": {
                "meta": {"device": "SW01", "vendor_label": "华为 VRP", "version": "V200R019", "source": "file:x"},
                "interfaces": {"G0/1": {}, "G0/2": {}},
                "vlans": [1, 10, 20],
                "stp": {"disabled_ports": ["G0/1"]},
                "errors": [],
            },
            "pcap": {
                "meta": {"packets": 39, "duration_s": 3.02},
                "conversations": [{"proto": "tcp"}, {"proto": "tcp"}],
                "experts": [{"severity": "error", "code": "tcp_rst", "summary": "TCP RST 重置连接", "flow": "a -> b"}],
            },
            "capture": {"interface": "WLAN", "filter": None, "packets": 39, "out": "x.pcapng"},
        },
        "decision": {
            "diagnosis": "代理配置漂移",
            "confidence": "high",
            "evidence": ["endpoint: 系统代理开启 127.0.0.1:7890", "device: 1 个物理口 stp disable: G0/1"],
            "advice": ["关闭失效的系统代理", "清理代理环境变量"],
            "action": "ACT_PROXY_FIX",
            "action_params": {"proxy_server": "127.0.0.1:7890"},
            "rollback_plan": "恢复操作前的系统代理设置与代理环境变量备份",
            "requires_approval": True,
        },
        "execution": {
            "schema": "netops.execution.v1",
            "ok": True,
            "action": "ACT_PROXY_FIX",
            "status": "applied",
            "detail": "已关闭系统代理",
            "backup_file": "backups/x.json",
            "verification": {"ok": True},
            "started_ts": "t0",
            "finished_ts": "t1",
            "rollback": "可还原",
        },
        "extra": {},
    }


class RotateLogsTests(unittest.TestCase):
    def _make_incidents(self, logs: Path, count: int) -> None:
        inc_dir = logs / "incidents"
        inc_dir.mkdir(parents=True, exist_ok=True)
        base = 1_700_000_000
        for i in range(count):
            f = inc_dir / f"20261220-00000{i}-000.json"
            f.write_text(json.dumps({"id": f.stem}), encoding="utf-8")
            os.utime(f, (base + i, base + i))
            meta = inc_dir / f"{f.stem}.meta.json"
            meta.write_text(json.dumps({"status": "open", "note": "", "updated": None}), encoding="utf-8")
            os.utime(meta, (base + i, base + i))

    def test_rotate_keeps_newest_and_removes_meta(self):
        with tempfile.TemporaryDirectory() as td:
            logs = Path(td)
            self._make_incidents(logs, 4)
            res = rotate_logs(logs, max_incidents=2, max_audit_lines=100)
            self.assertEqual(res["removed_incidents"], 2)
            inc_dir = logs / "incidents"
            names = sorted(p.name for p in inc_dir.glob("*.json") if not p.name.endswith(".meta.json"))
            self.assertEqual(names, ["20261220-000002-000.json", "20261220-000003-000.json"])
            self.assertTrue((inc_dir / "20261220-000002-000.meta.json").exists())
            self.assertTrue((inc_dir / "20261220-000003-000.meta.json").exists())
            self.assertFalse((inc_dir / "20261220-000000-000.meta.json").exists())
            self.assertFalse((inc_dir / "20261220-000001-000.meta.json").exists())

    def test_rotate_trims_audit_lines(self):
        with tempfile.TemporaryDirectory() as td:
            logs = Path(td)
            log = logs / "audit.jsonl"
            log.write_text("".join(f'{{"n": {i}}}\n' for i in range(10)), encoding="utf-8")
            res = rotate_logs(logs, max_incidents=10, max_audit_lines=4)
            self.assertIs(res["audit_trimmed"], True)
            self.assertEqual(res["audit_kept"], 4)
            lines = log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(lines, [f'{{"n": {i}}}' for i in range(6, 10)])
            # 未超阈值时不裁剪
            res2 = rotate_logs(logs, max_incidents=10, max_audit_lines=100)
            self.assertIs(res2["audit_trimmed"], False)
            self.assertEqual(res2["audit_kept"], 4)
            self.assertEqual(len(log.read_text(encoding="utf-8").splitlines()), 4)


class ReportTests(unittest.TestCase):
    def test_report_contains_sections_and_data(self):
        h = report_html(sample_incident())
        self.assertTrue(h.startswith("<!DOCTYPE html>"))
        self.assertIn('<meta charset="utf-8">', h)
        self.assertIn("NetOps 诊断报告", h)
        self.assertIn("本报告由 NetOps 只读诊断生成", h)
        # 基本信息
        self.assertIn("20261220-120000-001", h)
        self.assertIn("cli", h)
        self.assertIn("readonly", h)
        # 结论 + 可信度 + 依据 + 建议 + 动作
        self.assertIn("代理配置漂移", h)
        self.assertIn("high", h)
        self.assertIn("endpoint: 系统代理开启 127.0.0.1:7890", h)
        self.assertIn("关闭失效的系统代理", h)
        self.assertIn("ACT_PROXY_FIX", h)
        self.assertIn("proxy_server", h)
        self.assertIn("恢复操作前的系统代理设置与代理环境变量备份", h)
        self.assertIn("需人工确认", h)
        # 证据摘要
        self.assertIn("WLAN", h)
        self.assertIn("192.168.3.1", h)
        self.assertIn("华为 VRP", h)
        self.assertIn("V200R019", h)
        self.assertIn("接口数", h)
        self.assertIn("VLAN 数", h)
        self.assertIn("SW01", h)
        self.assertIn("tcp_rst", h)
        self.assertIn("TCP RST 重置连接", h)
        self.assertIn("x.pcapng", h)
        # 执行结果
        self.assertIn("执行结果", h)
        self.assertIn("已关闭系统代理", h)

    def test_report_timeline_from_execution_log(self):
        inc = sample_incident()
        inc["execution_log"] = [
            {
                "kind": "apply",
                "ts": "2026-12-20T11:00:00+08:00",
                "result": {
                    "ok": True,
                    "action": "ACT_PROXY_FIX",
                    "status": "applied",
                    "detail": "首次执行关闭代理",
                    "backup_file": "backups/a.json",
                },
            },
            {
                "kind": "rollback",
                "ts": "2026-12-20T12:00:00+08:00",
                "result": {
                    "ok": True,
                    "action": "ROLLBACK",
                    "status": "rolled_back",
                    "detail": "回滚恢复代理",
                    "backup_file": "backups/b.json",
                },
            },
        ]
        h = report_html(inc)
        self.assertIn("执行时间线", h)
        self.assertIn("执行结果", h)  # 原有执行结果区块保留
        self.assertIn("事件类型", h)
        self.assertIn("执行", h)
        self.assertIn("回滚", h)
        self.assertIn("2026-12-20T11:00:00+08:00", h)
        self.assertIn("2026-12-20T12:00:00+08:00", h)
        self.assertIn("ACT_PROXY_FIX", h)
        self.assertIn("ROLLBACK", h)
        self.assertIn("applied", h)
        self.assertIn("rolled_back", h)
        self.assertIn("首次执行关闭代理", h)
        self.assertIn("回滚恢复代理", h)
        self.assertIn("backups/a.json", h)
        self.assertIn("backups/b.json", h)
        self.assertLess(h.index("首次执行关闭代理"), h.index("回滚恢复代理"))

    def test_report_timeline_falls_back_to_single_execution(self):
        inc = sample_incident()  # 无 execution_log，只有旧字段 execution
        self.assertNotIn("execution_log", inc)
        h = report_html(inc)
        self.assertIn("执行时间线", h)
        self.assertIn("backups/x.json", h)
        self.assertIn("已关闭系统代理", h)
        self.assertIn("事件序号", h)
        self.assertIn("#1", h)

    def test_report_omits_timeline_without_execution(self):
        inc = sample_incident()
        del inc["execution"]
        h = report_html(inc)
        self.assertNotIn("执行时间线", h)
        self.assertNotIn("执行结果", h)

    def test_report_retests_section_and_retest_origin(self):
        inc = sample_incident()
        self.assertNotIn("复测记录", report_html(inc))
        self.assertNotIn("复测来源", report_html(inc))
        inc["retests"] = [
            {
                "ts": "2026-12-20T13:00:00+08:00",
                "incident_id": "20261220-130000-002",
                "status": "recovered",
                "label": "已恢复",
                "old_diagnosis": "DNS 解析失败",
                "new_diagnosis": "正常",
                "sources": {"endpoint": "refreshed"},
            },
            {
                "ts": "2026-12-20T14:00:00+08:00",
                "incident_id": "20261220-140000-003",
                "status": "unchanged",
                "label": "结论未变",
                "old_diagnosis": "正常",
                "new_diagnosis": "正常",
                "sources": {"device": "reused", "pcap": "error"},
            },
        ]
        h = report_html(inc)
        self.assertIn("复测记录", h)
        self.assertIn("20261220-130000-002", h)
        self.assertIn("20261220-140000-003", h)
        self.assertIn("已恢复", h)
        self.assertIn("结论未变", h)
        self.assertIn("DNS 解析失败", h)
        self.assertIn("endpoint: refreshed", h)
        self.assertIn("device: reused", h)
        self.assertIn("pcap: error", h)
        self.assertNotIn("复测来源", h)

        origin = sample_incident()
        origin["retest_of"] = "20261220-120000-001"
        origin["retest_sources"] = {"endpoint": "refreshed", "pcap": "reused"}
        origin["extra"] = {"notes": ["抓包文件不可用，已复用旧抓包证据"]}
        h2 = report_html(origin)
        self.assertIn("复测来源", h2)
        self.assertIn("20261220-120000-001", h2)
        self.assertIn("endpoint: refreshed", h2)
        self.assertIn("pcap: reused", h2)
        self.assertIn("抓包文件不可用，已复用旧抓包证据", h2)
        self.assertNotIn("复测记录", h2)

    def test_report_escapes_timeline_and_retest_fields(self):
        inc = sample_incident()
        inc["execution_log"] = [{
            "kind": "apply",
            "ts": "<script>alert(10)</script>",
            "result": {
                "ok": True,
                "action": "<b>act</b>",
                "status": "<i>st</i>",
                "detail": "<img src=x onerror=alert(11)>",
                "backup_file": "<svg onload=alert(12)>",
            },
        }]
        inc["retests"] = [{
            "ts": "<script>alert(13)</script>",
            "incident_id": "<b>rid</b>",
            "status": "recovered",
            "label": "<i>lbl</i>",
            "old_diagnosis": "<script>alert(14)</script>",
            "new_diagnosis": "<img src=x onerror=alert(15)>",
            "sources": {"endpoint": "<svg onload=alert(16)>"},
        }]
        inc["retest_of"] = "<script>alert(17)</script>"
        inc["retest_sources"] = {"pcap": "<iframe src=alert(18)>"}
        inc["extra"] = {"notes": ["<script>alert(19)</script>"]}
        h = report_html(inc)
        for raw in (
            "<script>alert(10)</script>", "<img src=x onerror=alert(11)>",
            "<svg onload=alert(12)>", "<script>alert(13)</script>",
            "<b>rid</b>", "<i>lbl</i>", "<script>alert(14)</script>",
            "<img src=x onerror=alert(15)>", "<svg onload=alert(16)>",
            "<script>alert(17)</script>", "<iframe src=alert(18)>",
            "<script>alert(19)</script>", "<b>act</b>", "<i>st</i>",
        ):
            self.assertNotIn(raw, h, raw)
        for escaped in (
            "&lt;script&gt;alert(10)&lt;/script&gt;",
            "&lt;img src=x onerror=alert(11)&gt;",
            "&lt;svg onload=alert(12)&gt;",
            "&lt;script&gt;alert(13)&lt;/script&gt;",
            "&lt;b&gt;rid&lt;/b&gt;", "&lt;i&gt;lbl&lt;/i&gt;",
            "&lt;script&gt;alert(14)&lt;/script&gt;",
            "&lt;img src=x onerror=alert(15)&gt;",
            "&lt;svg onload=alert(16)&gt;",
            "&lt;script&gt;alert(17)&lt;/script&gt;",
            "&lt;iframe src=alert(18)&gt;",
            "&lt;script&gt;alert(19)&lt;/script&gt;",
            "&lt;b&gt;act&lt;/b&gt;", "&lt;i&gt;st&lt;/i&gt;",
        ):
            self.assertIn(escaped, h, escaped)

    def test_report_escapes_html_from_incident(self):
        inc = sample_incident()
        inc["decision"]["evidence"] = ["<script>alert(1)</script>"]
        inc["decision"]["advice"] = ["<img src=x onerror=alert(2)>"]
        inc["decision"]["action_params"] = {"x": "<b>bold</b>"}
        inc["decision"]["diagnosis"] = "<script>alert(3)</script>"
        inc["evidence"]["device"]["meta"]["device"] = "<svg onload=alert(4)>"
        h = report_html(inc)
        self.assertNotIn("<script>alert(1)</script>", h)
        self.assertNotIn("<script>alert(3)</script>", h)
        self.assertNotIn("<img src=x onerror=alert(2)>", h)
        self.assertNotIn("<b>bold</b>", h)
        self.assertNotIn("<svg onload=alert(4)>", h)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", h)
        self.assertIn("&lt;script&gt;alert(3)&lt;/script&gt;", h)
        self.assertIn("&lt;img src=x onerror=alert(2)&gt;", h)
        self.assertIn("&lt;b&gt;bold&lt;/b&gt;", h)
        self.assertIn("&lt;svg onload=alert(4)&gt;", h)

    def test_report_handles_empty_incident(self):
        h = report_html({})
        self.assertIn("NetOps 诊断报告", h)
        self.assertIn("未知", h)

    def test_export_report_creates_file_and_never_overwrites(self):
        inc = sample_incident()
        with tempfile.TemporaryDirectory() as td:
            logs = Path(td)
            p1 = export_report(inc, logs)
            self.assertEqual(p1, logs / "reports" / "20261220-120000-001.html")
            self.assertTrue(p1.exists())
            text = p1.read_text(encoding="utf-8")
            self.assertIn("代理配置漂移", text)
            self.assertIn("关闭失效的系统代理", text)
            self.assertIn("本报告由 NetOps 只读诊断生成", text)
            p2 = export_report(inc, logs)
            self.assertEqual(p2, logs / "reports" / "20261220-120000-001-1.html")
            self.assertTrue(p2.exists())
            self.assertEqual(p1.read_text(encoding="utf-8"), text)


class HistoryTests(unittest.TestCase):
    def test_defaults_when_missing(self):
        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(get_meta(td, "inc-1"), {"status": "open", "note": "", "updated": None})
            self.assertEqual(list_metas(td), {})

    def test_roundtrip_and_note_preservation(self):
        with tempfile.TemporaryDirectory() as td:
            meta = set_status(td, "inc-1", "done", note="已更换网线")
            self.assertEqual(meta["status"], "done")
            self.assertEqual(meta["note"], "已更换网线")
            self.assertTrue(meta["updated"])
            self.assertEqual(get_meta(td, "inc-1"), meta)
            # note=None 时保留原备注
            meta2 = set_status(td, "inc-1", "ignored")
            self.assertEqual(meta2["status"], "ignored")
            self.assertEqual(meta2["note"], "已更换网线")
            self.assertEqual(get_meta(td, "inc-1"), meta2)
            # 可显式更新备注
            meta3 = set_status(td, "inc-1", "open", note="重新打开")
            self.assertEqual(meta3["note"], "重新打开")
            path = Path(td) / "incidents" / "inc-1.meta.json"
            self.assertTrue(path.exists())
            self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["status"], "open")

    def test_list_metas(self):
        with tempfile.TemporaryDirectory() as td:
            set_status(td, "inc-1", "done", note="a")
            set_status(td, "inc-2", "ignored")
            metas = list_metas(td)
            self.assertEqual(sorted(metas), ["inc-1", "inc-2"])
            self.assertEqual(metas["inc-1"]["status"], "done")
            self.assertEqual(metas["inc-1"]["id"], "inc-1")
            self.assertEqual(metas["inc-2"]["status"], "ignored")
            self.assertEqual(metas["inc-2"]["id"], "inc-2")

    def test_invalid_status_raises(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ValueError):
                set_status(td, "inc-1", "closed")
            with self.assertRaises(ValueError):
                set_status(td, "inc-1", "")


if __name__ == "__main__":
    unittest.main()
