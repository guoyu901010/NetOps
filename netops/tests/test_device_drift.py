import tempfile
import unittest
from pathlib import Path

from netops.collect import device as dv
from netops.decide.engine import decide
from netops.device import analysis

PACKAGE = Path(__file__).resolve().parents[1]
VC = Path(__file__).resolve().parent / "fixtures" / "vendor_configs"
NO_TABLE = Path(__file__).resolve().parent / "fixtures" / "does_not_exist.json"


class IntentCollectionTests(unittest.TestCase):
    def test_collect_from_file_without_intent_keeps_compat(self):
        ev = dv.collect_from_file(VC / "h3c_switch.txt")
        self.assertNotIn("intent", ev)
        self.assertEqual(ev["meta"]["device"], "H3C-SW01")

    def test_collect_from_file_attaches_intent(self):
        with tempfile.TemporaryDirectory() as td:
            intent = Path(td) / "baseline.txt"
            intent.write_text((VC / "h3c_switch.txt").read_text(encoding="utf-8"), encoding="utf-8")
            ev = dv.collect_from_file(VC / "h3c_switch.txt", intent_file=intent)
        self.assertIn("intent", ev)
        self.assertEqual(ev["intent"]["source"], f"file:{intent}")
        self.assertIn("sysname H3C-SW01", ev["intent"]["config"])


class DriftRuleTests(unittest.TestCase):
    def test_matching_baseline_is_healthy(self):
        ev = dv.collect_from_file(VC / "ruijie_switch.txt", intent_file=VC / "ruijie_switch.txt")
        d = decide(ev, table_path=PACKAGE / "action_codes.json")
        self.assertEqual(d["diagnosis"], "正常")
        self.assertEqual(d["confidence"], "high")
        self.assertTrue(any("与基线配置对比一致" in e for e in d["evidence"]))

    def test_pvid_allow_pass_stp_drift(self):
        text = (VC / "h3c_switch.txt").read_text(encoding="utf-8")
        intent_text = text.replace(
            " port trunk permit vlan 10 20\n port trunk pvid vlan 10\n",
            " port trunk permit vlan 10\n port trunk pvid vlan 20\n",
        ).replace(
            " port access vlan 10\n stp disable\n",
            " port access vlan 10\n",
        )
        self.assertNotEqual(text, intent_text)
        with tempfile.TemporaryDirectory() as td:
            intent = Path(td) / "intent.txt"
            intent.write_text(intent_text, encoding="utf-8")
            ev = dv.collect_from_file(VC / "h3c_switch.txt", intent_file=intent)
        d = decide(ev, table_path=PACKAGE / "action_codes.json")
        self.assertEqual(d["diagnosis"], "配置漂移")
        self.assertEqual(d["confidence"], "high")
        self.assertEqual(d["action"], "ACT_CONFIG_DRIFT")
        diffs = d["action_params"]["diffs"]
        self.assertIn("GigabitEthernet1/0/1: pvid 期望 20 / 实际 10", diffs)
        self.assertIn("GigabitEthernet1/0/1: allow-pass 期望 10 / 实际 10,20", diffs)
        self.assertIn("GigabitEthernet1/0/2: stp 期望 未配置 / 实际 disabled", diffs)
        self.assertEqual(d["action_params"]["device"], "H3C-SW01")
        self.assertEqual(set(d["action_params"]["interfaces"]),
                         {"GigabitEthernet1/0/1", "GigabitEthernet1/0/2"})
        self.assertTrue(any("3 处差异" in e for e in d["evidence"]))
        self.assertEqual(d["action_params"]["diffs"], diffs)

    def test_link_type_drift(self):
        text = (VC / "cisco_iosxe.txt").read_text(encoding="utf-8")
        intent_text = text.replace(" switchport mode trunk\n", " switchport mode access\n")
        with tempfile.TemporaryDirectory() as td:
            intent = Path(td) / "intent.txt"
            intent.write_text(intent_text, encoding="utf-8")
            ev = dv.collect_from_file(VC / "cisco_iosxe.txt", intent_file=intent)
        d = decide(ev, table_path=NO_TABLE)
        self.assertEqual(d["diagnosis"], "配置漂移")
        self.assertIn("GigabitEthernet0/1: link-type 期望 access / 实际 trunk", " ".join(d["evidence"]))
        self.assertEqual(d["action"], "ESCALATE")  # no table passed

    def test_matching_baseline_continues_to_normal_rules(self):
        ev = dv.collect_from_file(VC / "h3c_switch.txt", intent_file=VC / "h3c_switch.txt")
        d = decide(ev, table_path=NO_TABLE)
        self.assertEqual(d["diagnosis"], "STP 配置风险")
        self.assertTrue(any("与基线配置对比一致" in e for e in d["evidence"]))

    def test_single_sided_interfaces_are_reported(self):
        # Baseline only mentions GE1/0/1 (allow-pass differs); every other actual
        # interface is actual-only and must be reported rather than ignored.
        intent_text = (
            "#\n"
            " sysname H3C-SW01\n"
            "#\n"
            "interface GigabitEthernet1/0/1\n"
            " port link-type trunk\n"
            " port trunk permit vlan 10\n"
            " port trunk pvid vlan 10\n"
            "#\n"
        )
        with tempfile.TemporaryDirectory() as td:
            intent = Path(td) / "intent.txt"
            intent.write_text(intent_text, encoding="utf-8")
            ev = dv.collect_from_file(VC / "h3c_switch.txt", intent_file=intent)
        diffs = analysis.intent_diffs(ev)
        self.assertIn("GigabitEthernet1/0/1: allow-pass 期望 ['10'] / 实际 ['10', '20']", diffs)
        for name in ("Vlan-interface10", "Vlan-interface20",
                     "GigabitEthernet1/0/2", "GigabitEthernet1/0/3"):
            self.assertIn(f"{name}: 基线中不存在（仅现网配置）", diffs)
        self.assertEqual(len(diffs), 5)
        self.assertFalse(any("仅基线有" in d for d in diffs))
        d = decide(ev, table_path=PACKAGE / "action_codes.json")
        self.assertEqual(d["diagnosis"], "配置漂移")
        evidence = " ".join(d["evidence"])
        self.assertIn("GigabitEthernet1/0/1: allow-pass 期望 10 / 实际 10,20", evidence)
        self.assertIn("Vlan-interface10: 基线中不存在（仅现网配置）", evidence)
        self.assertIn("GigabitEthernet1/0/2: 基线中不存在（仅现网配置）", evidence)
        self.assertEqual(d["action_params"]["diffs"], [
            "GigabitEthernet1/0/1: allow-pass 期望 10 / 实际 10,20",
            "GigabitEthernet1/0/2: 基线中不存在（仅现网配置）",
            "GigabitEthernet1/0/3: 基线中不存在（仅现网配置）",
            "Vlan-interface10: 基线中不存在（仅现网配置）",
            "Vlan-interface20: 基线中不存在（仅现网配置）",
        ])
        self.assertEqual(set(d["action_params"]["interfaces"]),
                         {"GigabitEthernet1/0/1", "GigabitEthernet1/0/2",
                          "GigabitEthernet1/0/3", "Vlan-interface10", "Vlan-interface20"})

    def test_actual_only_interface_triggers_drift_when_common_interfaces_match(self):
        # Common interfaces all match; only an actual-only interface differs.
        text = (VC / "h3c_switch.txt").read_text(encoding="utf-8")
        block = ("interface GigabitEthernet1/0/3\n"
                 " port link-type trunk\n"
                 " port trunk permit vlan all\n"
                 "#\n")
        intent_text = text.replace(block, "")
        self.assertNotEqual(text, intent_text)
        with tempfile.TemporaryDirectory() as td:
            intent = Path(td) / "intent.txt"
            intent.write_text(intent_text, encoding="utf-8")
            ev = dv.collect_from_file(VC / "h3c_switch.txt", intent_file=intent)
        expected = ["GigabitEthernet1/0/3: 基线中不存在（仅现网配置）"]
        diffs = analysis.intent_diffs(ev)
        self.assertEqual(diffs, expected)
        d = decide(ev, table_path=PACKAGE / "action_codes.json")
        self.assertEqual(d["diagnosis"], "配置漂移")  # 仅单侧接口也由规则判定漂移
        self.assertEqual(d["confidence"], "high")
        self.assertEqual(d["action"], "ACT_CONFIG_DRIFT")
        self.assertIn("1 处差异", " ".join(d["evidence"]))
        self.assertIn(expected[0], d["evidence"])
        self.assertFalse(any("与基线配置对比一致" in e for e in d["evidence"]))
        self.assertEqual(d["action_params"]["interfaces"], ["GigabitEthernet1/0/3"])
        self.assertEqual(d["action_params"]["diffs"], expected)
        drift = next(p for p in analysis.config_problems(ev) if p["item"] == "配置漂移")
        self.assertIn(expected[0], drift["detail"])
        self.assertIn("发现 1 处差异", dict(analysis.config_overview(ev))["规划基线"])

    def test_baseline_only_interface_triggers_drift_using_baseline_spelling(self):
        # Common interfaces all match; only a baseline-only interface differs.
        # It is reported under the baseline's own (abbreviated) spelling.
        text = (VC / "h3c_switch.txt").read_text(encoding="utf-8")
        intent_text = text + ("interface GE1/0/9\n"
                              " port link-type access\n"
                              " port access vlan 10\n"
                              "#\n")
        with tempfile.TemporaryDirectory() as td:
            intent = Path(td) / "intent.txt"
            intent.write_text(intent_text, encoding="utf-8")
            ev = dv.collect_from_file(VC / "h3c_switch.txt", intent_file=intent)
        expected = ["GE1/0/9: 现网中不存在（仅基线有）"]
        diffs = analysis.intent_diffs(ev)
        self.assertEqual(diffs, expected)
        d = decide(ev, table_path=PACKAGE / "action_codes.json")
        self.assertEqual(d["diagnosis"], "配置漂移")  # 仅单侧接口也由规则判定漂移
        self.assertEqual(d["confidence"], "high")
        self.assertEqual(d["action"], "ACT_CONFIG_DRIFT")
        self.assertIn("1 处差异", " ".join(d["evidence"]))
        self.assertIn(expected[0], d["evidence"])
        self.assertFalse(any("与基线配置对比一致" in e for e in d["evidence"]))
        self.assertEqual(d["action_params"]["interfaces"], ["GE1/0/9"])
        self.assertEqual(d["action_params"]["diffs"], expected)
        drift = next(p for p in analysis.config_problems(ev) if p["item"] == "配置漂移")
        self.assertIn(expected[0], drift["detail"])
        self.assertIn("发现 1 处差异", dict(analysis.config_overview(ev))["规划基线"])

    def test_expanded_vlan_sets_compare_equal(self):
        # Baseline spells out 10,20 explicitly; actual uses the same list in another form
        intent_text = (
            "version 5.20\n"
            "sysname H3C-V5-SW01\n"
            "interface Vlan-interface10\n"
            " ip address 192.168.10.1 255.255.255.0\n"
            "#\n"
            "interface GigabitEthernet1/0/1\n"
            " port link-type trunk\n"
            " port trunk permit vlan 10 20\n"
            " port trunk pvid vlan 10\n"
            "#\n"
            "interface GigabitEthernet1/0/2\n"
            " port link-type trunk\n"
            " port trunk permit vlan 10 20\n"
            " port trunk pvid vlan 20\n"
            " stp disable\n"
            "#\n"
        )
        with tempfile.TemporaryDirectory() as td:
            intent = Path(td) / "intent.txt"
            intent.write_text(intent_text, encoding="utf-8")
            ev = dv.collect_from_file(VC / "h3c_v5.txt", intent_file=intent)
        d = decide(ev, table_path=NO_TABLE)
        self.assertNotEqual(d["diagnosis"], "配置漂移")
        self.assertTrue(any("与基线配置对比一致（比对 3 个接口）" in e for e in d["evidence"]))


if __name__ == "__main__":
    unittest.main()
