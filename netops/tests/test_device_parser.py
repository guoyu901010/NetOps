import unittest
from pathlib import Path

from netops.device import huawei_vrp

WORKSPACE = Path(__file__).resolve().parents[2]
REAL_CONFIG = WORKSPACE / "device_running_config.txt"


class HuaweiVrpParserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = REAL_CONFIG.read_text(encoding="utf-8", errors="replace")
        cls.parsed = huawei_vrp.parse_running_config(cls.text)

    def test_device_and_version(self):
        self.assertEqual(self.parsed["device"], "YunCunChu-SW01")
        self.assertEqual(self.parsed["version"], "V200R019C00SPC500")

    def test_vlans(self):
        for v in (10, 20, 1023, 3004):
            self.assertIn(v, self.parsed["vlans"])
        self.assertIn(2, self.parsed["vlans"])
        self.assertNotIn(11, self.parsed["vlans"])

    def test_trunk_and_subinterfaces(self):
        ifaces = self.parsed["interfaces"]
        self.assertGreater(len(ifaces), 150)
        p0 = ifaces["XGigabitEthernet1/0/0"]
        self.assertEqual(p0["link_type"], "trunk")
        self.assertEqual(p0["pvid"], 10)
        self.assertTrue(huawei_vrp.allow_contains(p0["allow_pass"], 10))
        self.assertTrue(huawei_vrp.allow_contains(p0["allow_pass"], 3004))
        self.assertEqual(p0["stp"], "disabled")
        self.assertIn("XGigabitEthernet1/0/0", self.parsed["stp"]["disabled_ports"])

        et = ifaces["Eth-Trunk125"]
        self.assertEqual(et["kind"], "eth-trunk")
        self.assertEqual(et["link_type"], "access")
        self.assertEqual(et["pvid"], 3004)

        sub = ifaces["XGigabitEthernet1/0/24.2"]
        self.assertEqual(sub["kind"], "subinterface")
        self.assertEqual(sub["parent"], "XGigabitEthernet1/0/24")
        self.assertEqual(sub["vlan_id"], 2)
        self.assertEqual(sub["ip"]["address"], "172.16.12.1")

    def test_vlanif(self):
        vlanif = self.parsed["interfaces"]["Vlanif10"]
        self.assertEqual(vlanif["kind"], "vlanif")
        self.assertEqual(vlanif["ip"]["address"], "192.168.11.1")

    def test_allow_contains_ranges(self):
        self.assertTrue(huawei_vrp.allow_contains(["10-3004"], 20))
        self.assertFalse(huawei_vrp.allow_contains(["10-3004"], 9))
        self.assertTrue(huawei_vrp.allow_contains(["10", "3004"], 3004))
        self.assertFalse(huawei_vrp.allow_contains([], 10))

    def test_interface_brief_parser(self):
        text = (
            "Interface                   PHY   Protocol  InUti OutUti   inErrors  outErrors\n"
            "XGigabitEthernet1/0/0       down  down      0%    0%        0         0\n"
            "XGigabitEthernet1/0/1       up    up        0.01% 0.01%     5         2\n"
            "XGigabitEthernet1/0/2       *down *down     0%    0%        0         0\n"
        )
        rows = huawei_vrp.parse_interface_brief(text)
        self.assertEqual(len(rows), 3)
        by = {r["name"]: r for r in rows}
        self.assertEqual(by["XGigabitEthernet1/0/0"]["phy"], "down")
        self.assertEqual(by["XGigabitEthernet1/0/1"]["in_errors"], 5)
        self.assertEqual(by["XGigabitEthernet1/0/1"]["out_errors"], 2)
        self.assertEqual(by["XGigabitEthernet1/0/2"]["phy"], "*down")

    def test_interface_detail_parser(self):
        text = (
            "Input: 1234 packets, 5678 bytes\n"
            "  100 input errors, 12 CRC, 0 frame, 0 overrun, 0 ignored\n"
            "Output: 99 packets\n"
            "  3 output errors, 1 drops\n"
        )
        d = huawei_vrp.parse_interface_detail(text)
        self.assertEqual(d["input_errors"], 100)
        self.assertEqual(d["crc"], 12)
        self.assertEqual(d["output_errors"], 3)
        self.assertEqual(d["drops"], 1)


if __name__ == "__main__":
    unittest.main()
