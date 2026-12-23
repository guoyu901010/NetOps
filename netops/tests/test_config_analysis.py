import tempfile
import unittest
from pathlib import Path

from netops.audit import report_html
from netops.collect import batch as batch_mod
from netops.collect import device as dv
from netops.decide.engine import decide
from netops.device import analysis
from netops.gui import presenters

ROOT = Path(__file__).resolve().parents[2]
FIX = Path(__file__).resolve().parent / "fixtures"
VC = FIX / "vendor_configs"
TABLE = ROOT / "netops" / "action_codes.json"


def _ev(name: str) -> dict:
    return dv.collect_from_file(VC / name)


class ConfigAnalysisTests(unittest.TestCase):
    def test_overview_real_huawei(self):
        ev = dv.collect_from_file(ROOT / "device_running_config.txt")
        rows = dict(analysis.config_overview(ev))
        for key in ("设备 / 厂家", "VLAN", "接口构成", "端口角色", "STP", "路由"):
            self.assertIn(key, rows)
        self.assertIn("NetOps-Lab-SW01", rows["设备 / 厂家"])
        self.assertIn("3004", rows["VLAN"])
        self.assertIn("共 207 个", rows["接口构成"])
        self.assertIn("Trunk", rows["端口角色"])
        self.assertIn("关闭 STP", rows["STP"])

    def test_problems_cisco_switch_trunk_mismatch(self):
        probs = analysis.config_problems(_ev("cisco_switch.txt"))
        trunk = next((p for p in probs if p["item"] == "Trunk 配置"), None)
        self.assertIsNotNone(trunk)
        self.assertEqual(trunk["severity"], "error")
        self.assertIn("GigabitEthernet1/0/3", trunk["detail"])

    def test_problems_stp_and_clean(self):
        h3c = analysis.config_problems(_ev("h3c_switch.txt"))
        self.assertTrue(any(p["item"] == "STP 配置" and p["severity"] == "warning" for p in h3c))
        clean = analysis.config_problems(_ev("ruijie_switch.txt"))
        self.assertEqual(clean, [])
        summary = analysis.config_summary(_ev("ruijie_switch.txt"), {"diagnosis": "正常"})
        self.assertIn("未发现配置问题", summary)
        self.assertIn("正常", summary)

    def test_rgos114_globally_disabled_stp_is_reported(self):
        ev = _ev("ruijie_rgos114_switch.txt")
        self.assertEqual(ev["stp"]["mode"], "disabled")
        self.assertEqual(dict(analysis.config_overview(ev))["STP"], "STP 全局关闭")
        probs = analysis.config_problems(ev)
        stp = next((p for p in probs if p["item"] == "STP 配置"), None)
        self.assertIsNotNone(stp)
        self.assertEqual(stp["severity"], "warning")
        self.assertIn("no spanning-tree", stp["detail"])
        self.assertEqual(decide(ev, table_path=TABLE)["diagnosis"], "STP 配置风险")
        checks = {row[0]: row for row in presenters.device_check_rows(ev)}
        self.assertEqual(checks["STP 配置"][1], "警告")
        self.assertIn("全局关闭 STP", checks["STP 配置"][2])

    def test_problems_router_missing_route(self):
        probs = analysis.config_problems(_ev("cisco_router_no_default.txt"))
        self.assertTrue(any(p["item"] == "路由配置" and p["severity"] == "error" for p in probs))

    def test_drift_problem_and_overview_baseline(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "base.txt"
            text = (VC / "h3c_switch.txt").read_text(encoding="utf-8")
            base.write_text(text.replace("port trunk pvid vlan 10", "port trunk pvid vlan 20"), encoding="utf-8")
            ev = dv.collect_from_file(VC / "h3c_switch.txt", intent_file=base)
            probs = analysis.config_problems(ev)
            drift = next((p for p in probs if p["item"] == "配置漂移"), None)
            self.assertIsNotNone(drift)
            self.assertEqual(drift["severity"], "error")
            self.assertIn("pvid", drift["detail"])
            rows = dict(analysis.config_overview(ev))
            self.assertIn("规划基线", rows)
            self.assertIn("差异", rows["规划基线"])
            self.assertIn("配置漂移", analysis.config_summary(ev))

    def test_summary_counts(self):
        ev = _ev("cisco_switch.txt")
        d = decide(ev, table_path=TABLE)
        s = analysis.config_summary(ev, d)
        self.assertIn("配置总结", s)
        self.assertIn("发现", s)
        self.assertIn("Trunk 配置", s)
        self.assertIn("VLAN/Trunk 配置不一致", s)

    def test_presenters(self):
        ev = _ev("h3c_switch.txt")
        prow = presenters.device_problem_rows(ev)
        self.assertTrue(prow and prow[0][0] == "警告" and prow[0][3] == "warn")
        healthy_rows = presenters.device_problem_rows(_ev("ruijie_switch.txt"))
        self.assertEqual(healthy_rows[0][0], "正常")
        self.assertIn("配置总结", presenters.device_verdict_text(ev))
        self.assertEqual(presenters.device_worst_severity(ev), "warn")
        self.assertEqual(presenters.device_worst_severity(_ev("cisco_switch.txt")), "bad")
        ov = presenters.device_overview_rows(ev)
        self.assertTrue(any("VLAN" in r[0] for r in ov))

    def test_batch_items_include_summary_and_problems(self):
        res = batch_mod.analyze_device_files(
            [VC / "h3c_switch.txt", VC / "cisco_switch.txt", VC / "no_such.txt"], table_path=TABLE)
        by = {Path(i["file"]).name: i for i in res["items"]}
        self.assertIn("配置总结", by["cisco_switch.txt"]["summary"])
        self.assertTrue(any(p["item"] == "Trunk 配置" for p in by["cisco_switch.txt"]["problems"]))
        self.assertTrue(any(p["item"] == "STP 配置" for p in by["h3c_switch.txt"]["problems"]))
        self.assertIn("overview", by["h3c_switch.txt"])
        self.assertTrue(by["no_such.txt"].get("problems"))
        text = presenters.batch_item_summary_text(by["cisco_switch.txt"])
        self.assertIn("发现的问题", text)
        self.assertIn("Trunk 配置", text)

    def test_report_html_includes_overview_and_problems(self):
        ev = dv.collect_from_file(VC / "cisco_switch.txt")
        d = decide(ev, table_path=TABLE)
        html = report_html({
            "id": "x", "ts": "2026-12-20T14:00:00+08:00", "trigger": "test", "mode": "test",
            "evidence": {"device": ev}, "decision": d,
        })
        self.assertIn("概况·VLAN", html)
        self.assertIn("问题·错误", html)
        self.assertIn("Trunk 配置", html)


if __name__ == "__main__":
    unittest.main()
