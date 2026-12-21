import tempfile
import unittest
from pathlib import Path

from netops.collect import device as dv
from netops.decide.engine import decide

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

    def test_only_common_interfaces_are_compared(self):
        # Baseline only mentions GE1/0/1; its allow-pass differs, other ports ignored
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
        d = decide(ev, table_path=NO_TABLE)
        self.assertEqual(d["diagnosis"], "配置漂移")
        self.assertIn("GigabitEthernet1/0/1: allow-pass 期望 10 / 实际 10,20", " ".join(d["evidence"]))
        self.assertNotIn("GigabitEthernet1/0/2", " ".join(d["evidence"]))

    def test_expanded_vlan_sets_compare_equal(self):
        # Baseline spells out 10,20 explicitly; actual uses the same list in another form
        intent_text = (
            "version 5.20\n"
            "sysname H3C-V5-SW01\n"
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
        self.assertTrue(any("与基线配置对比一致" in e for e in d["evidence"]))


if __name__ == "__main__":
    unittest.main()
