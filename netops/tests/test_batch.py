import tempfile
import unittest
from pathlib import Path

from netops.collect.batch import analyze_device_files

PACKAGE = Path(__file__).resolve().parents[1]
VC = Path(__file__).resolve().parent / "fixtures" / "vendor_configs"
TABLE = PACKAGE / "action_codes.json"


class BatchTests(unittest.TestCase):
    def test_batch_counts_and_error_capture(self):
        missing = VC / "does_not_exist.txt"
        paths = [VC / "cisco_router.txt", VC / "cisco_switch.txt", missing]
        res = analyze_device_files(paths, table_path=TABLE)
        self.assertEqual(res["schema"], "netops.batch.v1")
        self.assertEqual(len(res["items"]), 3)
        summary = res["summary"]
        self.assertEqual(summary["total"], 3)
        self.assertEqual(summary["healthy"], 1)
        self.assertEqual(summary["faults"], 2)
        self.assertEqual(summary["by_diagnosis"]["正常"], 1)
        self.assertEqual(summary["by_diagnosis"]["VLAN/Trunk 配置不一致"], 1)
        self.assertEqual(summary["by_diagnosis"]["分析失败"], 1)

        healthy = res["items"][0]
        self.assertEqual(healthy["file"], str(VC / "cisco_router.txt"))
        self.assertEqual(healthy["device"], "R-EDGE-01")
        self.assertEqual(healthy["vendor"], "cisco_ios")
        self.assertEqual(healthy["vendor_label"], "思科 IOS/IOS-XE")
        self.assertEqual(healthy["diagnosis"], "正常")
        self.assertEqual(healthy["confidence"], "high")
        self.assertTrue(healthy["action"])
        self.assertNotEqual(healthy["action"], "ESCALATE")
        self.assertIsInstance(healthy["advice"], list)
        self.assertEqual(healthy["decision"]["diagnosis"], "正常")

        mismatch = res["items"][1]
        self.assertEqual(mismatch["diagnosis"], "VLAN/Trunk 配置不一致")
        self.assertEqual(mismatch["confidence"], "high")
        self.assertNotEqual(mismatch["action"], "ESCALATE")
        self.assertIn("GigabitEthernet1/0/3", " ".join(mismatch["decision"]["evidence"]))

        failed = res["items"][2]
        self.assertEqual(failed["file"], str(missing))
        self.assertIn("error", failed)
        self.assertTrue(failed["error"])
        self.assertNotIn("diagnosis", failed)

    def test_default_table_path_uses_config(self):
        res = analyze_device_files([VC / "zte_router.txt", VC / "cisco_router_no_default.txt"])
        self.assertEqual(res["summary"]["total"], 2)
        self.assertEqual(res["summary"]["healthy"], 1)
        self.assertEqual(res["summary"]["faults"], 1)
        item = res["items"][1]
        self.assertEqual(item["diagnosis"], "路由配置缺失")
        self.assertEqual(item["action"], "ACT_ROUTE_CONFIG_CHECK")

    def test_intent_files_mapping_detects_drift(self):
        actual = VC / "h3c_switch.txt"
        text = actual.read_text(encoding="utf-8")
        intent_text = text.replace(" port trunk pvid vlan 10\n", " port trunk pvid vlan 20\n", 1)
        with tempfile.TemporaryDirectory() as td:
            intent = Path(td) / "baseline.txt"
            intent.write_text(intent_text, encoding="utf-8")
            res = analyze_device_files(
                [actual, VC / "cisco_router.txt"],
                table_path=TABLE,
                intent_files={str(actual): str(intent)},
            )
        first = res["items"][0]
        self.assertEqual(first["diagnosis"], "配置漂移")
        self.assertEqual(first["action"], "ACT_CONFIG_DRIFT")
        self.assertIn("GigabitEthernet1/0/1: pvid 期望 20 / 实际 10",
                      first["decision"]["action_params"]["diffs"])
        second = res["items"][1]
        self.assertEqual(second["diagnosis"], "正常")
        self.assertEqual(res["summary"]["by_diagnosis"]["配置漂移"], 1)

    def test_empty_input(self):
        res = analyze_device_files([])
        self.assertEqual(res["schema"], "netops.batch.v1")
        self.assertEqual(res["items"], [])
        self.assertEqual(res["summary"], {
            "total": 0, "healthy": 0, "faults": 0, "by_diagnosis": {},
        })


if __name__ == "__main__":
    unittest.main()
