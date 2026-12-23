import json
import unittest
from pathlib import Path

from netops.collect import device as dv
from netops.decide import table as table_mod
from netops.decide.advice import ADVICE
from netops.decide.engine import decide
from netops.device import h3c_comware, cisco_ios, detect, huawei_vrp

PACKAGE = Path(__file__).resolve().parents[1]
FIX = Path(__file__).resolve().parent / "fixtures"
VC = FIX / "vendor_configs"
NO_TABLE = FIX / "does_not_exist.json"
REAL_HUAWEI = PACKAGE.parent / "device_running_config.txt"


def _ev(name: str) -> dict:
    return dv.collect_from_file(VC / name)


class DetectionTests(unittest.TestCase):
    def test_vendor_detection(self):
        expected = {
            "h3c_switch.txt": "h3c_comware",
            "cisco_switch.txt": "cisco_ios",
            "cisco_router.txt": "cisco_ios",
            "cisco_router_no_default.txt": "cisco_ios",
            "ruijie_switch.txt": "ruijie_rgos",
            "juniper_router.txt": "juniper_junos",
            "zte_switch.txt": "zte_zxros",
            "zte_router.txt": "zte_zxros",
            "zte_router_no_default.txt": "zte_zxros",
            "h3c_v5.txt": "h3c_comware",
            "cisco_iosxe.txt": "cisco_ios",
            "juniper_brace.txt": "juniper_junos",
        }
        for name, vendor in expected.items():
            with self.subTest(name=name):
                text = (VC / name).read_text(encoding="utf-8")
                self.assertEqual(detect.detect_vendor(text), vendor)
        if REAL_HUAWEI.exists():
            self.assertEqual(detect.detect_vendor(REAL_HUAWEI.read_text(encoding="utf-8", errors="replace")),
                             "huawei_vrp")


class H3cTests(unittest.TestCase):
    def test_parse_and_rule(self):
        ev = _ev("h3c_switch.txt")
        self.assertEqual(ev["meta"]["vendor"], "h3c_comware")
        self.assertEqual(ev["meta"]["device"], "H3C-SW01")
        self.assertTrue(ev["meta"]["version"].startswith("7.1.070"))
        self.assertEqual(ev["vlans"], [10, 20])
        i1 = ev["interfaces"]["GigabitEthernet1/0/1"]
        self.assertEqual(i1["link_type"], "trunk")
        self.assertEqual(i1["pvid"], 10)
        self.assertEqual(i1["allow_pass"], ["10", "20"])
        i2 = ev["interfaces"]["GigabitEthernet1/0/2"]
        self.assertEqual(i2["link_type"], "access")
        self.assertEqual(i2["pvid"], 10)
        self.assertEqual(i2["stp"], "disabled")
        self.assertIn("GigabitEthernet1/0/2", ev["stp"]["disabled_ports"])
        self.assertEqual(ev["interfaces"]["Vlan-interface10"]["ip"]["address"], "192.168.10.1")
        d = decide(ev, table_path=NO_TABLE)
        self.assertEqual(d["diagnosis"], "STP 配置风险")
        self.assertEqual(d["confidence"], "medium")

    def test_brief_parser(self):
        rows = h3c_comware.parse_interface_brief(
            "Interface            Link Speed   Duplex Type PVID Description\n"
            "GE1/0/1              UP   1G(a)   F(a)   T    10\n"
            "GE1/0/2              DOWN auto    A      A    1\n"
        )
        by = {r["name"]: r for r in rows}
        self.assertEqual(by["GigabitEthernet1/0/1"]["phy"], "up")
        self.assertEqual(by["GigabitEthernet1/0/2"]["phy"], "down")


class CiscoTests(unittest.TestCase):
    def test_switch_parse_and_trunk_mismatch(self):
        ev = _ev("cisco_switch.txt")
        self.assertEqual(ev["meta"]["vendor"], "cisco_ios")
        self.assertEqual(ev["meta"]["device"], "SW-CORE-01")
        self.assertEqual(ev["vlans"], [10, 20])
        gi1 = ev["interfaces"]["GigabitEthernet1/0/1"]
        self.assertEqual(gi1["link_type"], "trunk")
        self.assertEqual(gi1["pvid"], 10)
        self.assertEqual(gi1["allow_pass"], ["10", "20", "30-32"])
        self.assertEqual(ev["interfaces"]["GigabitEthernet1/0/2"]["pvid"], 20)
        self.assertEqual(ev["interfaces"]["Vlan10"]["ip"]["address"], "192.168.10.1")
        self.assertTrue(ev["routing"]["has_default_route"])
        d = decide(ev, table_path=NO_TABLE)
        self.assertEqual(d["diagnosis"], "VLAN/Trunk 配置不一致")
        self.assertEqual(d["confidence"], "high")
        self.assertIn("GigabitEthernet1/0/3", " ".join(d["evidence"]))

    def test_router_with_default_route_is_healthy(self):
        ev = _ev("cisco_router.txt")
        self.assertEqual(ev["meta"]["vendor"], "cisco_ios")
        self.assertEqual(ev["meta"]["device"], "R-EDGE-01")
        self.assertEqual(ev["interfaces"]["GigabitEthernet0/0"]["ip"]["address"], "203.0.113.2")
        self.assertFalse(ev["interfaces"]["GigabitEthernet0/0"]["shutdown"])
        self.assertTrue(ev["routing"]["has_default_route"])
        self.assertIn("0.0.0.0/0 via 203.0.113.1", ev["routing"]["default_routes"])
        self.assertIn("ospf 1", ev["routing"]["dynamic_protocols"])
        d = decide(ev, table_path=NO_TABLE)
        self.assertEqual(d["diagnosis"], "正常")
        self.assertEqual(d["confidence"], "high")

    def test_router_missing_default_route(self):
        ev = _ev("cisco_router_no_default.txt")
        self.assertEqual(ev["meta"]["vendor"], "cisco_ios")
        self.assertEqual(ev["meta"]["device"], "R-BRANCH-01")
        self.assertEqual(len(ev["routing"]["default_routes"]), 0)
        d = decide(ev, table_path=NO_TABLE)
        self.assertEqual(d["diagnosis"], "路由配置缺失")
        self.assertEqual(d["confidence"], "medium")
        self.assertEqual(d["action"], "ESCALATE")  # no table passed

    def test_router_missing_default_route_maps_to_action(self):
        ev = _ev("cisco_router_no_default.txt")
        d = decide(ev, table_path=PACKAGE / "action_codes.json")
        self.assertEqual(d["action"], "ACT_ROUTE_CONFIG_CHECK")
        self.assertTrue(d["advice"])
        self.assertIn("device", d["action_params"])

    def test_brief_parser(self):
        rows = cisco_ios.parse_interface_brief(
            "Interface              IP-Address      OK? Method Status                Protocol\n"
            "GigabitEthernet0/0     203.0.113.2     YES NVRAM  up                    up\n"
            "GigabitEthernet0/1     unassigned      YES unset  administratively down down\n"
        )
        by = {r["name"]: r for r in rows}
        self.assertEqual(by["GigabitEthernet0/0"]["phy"], "up")
        self.assertEqual(by["GigabitEthernet0/1"]["phy"], "down")
        self.assertEqual(by["GigabitEthernet0/1"]["protocol"], "down")


class RuijieTests(unittest.TestCase):
    def test_parse_and_rule(self):
        ev = _ev("ruijie_switch.txt")
        self.assertEqual(ev["meta"]["vendor"], "ruijie_rgos")
        self.assertEqual(ev["meta"]["device"], "RG-SW01")
        self.assertEqual(ev["interfaces"]["GigabitEthernet0/1"]["link_type"], "trunk")
        self.assertEqual(ev["interfaces"]["GigabitEthernet0/1"]["allow_pass"], ["10", "20"])
        self.assertEqual(ev["interfaces"]["GigabitEthernet0/2"]["pvid"], 10)
        d = decide(ev, table_path=NO_TABLE)
        self.assertEqual(d["diagnosis"], "正常")

    def test_rgos114_real_grammar(self):
        """RGOS 11.4 compact VLAN range, implicit access and default-all trunk."""
        ev = _ev("ruijie_rgos114_switch.txt")
        self.assertEqual(ev["meta"]["vendor"], "ruijie_rgos")
        self.assertEqual(ev["meta"]["device"], "RG-SW-RGOS114")
        self.assertEqual(ev["meta"]["version"], "S5700V2L_RGOS 11.4(1)B73")
        self.assertEqual(ev["vlans"], [1, 2, 10, 20, 21, 222, 4000, 4093, 4094])
        self.assertEqual(ev["vlan_details"], {})
        # A bare "switchport mode trunk" allows all VLANs on RGOS/Cisco.
        trunk = ev["interfaces"]["GigabitEthernet0/1"]
        self.assertEqual(trunk["link_type"], "trunk")
        self.assertEqual(trunk["allow_pass"], ["all"])
        self.assertEqual(ev["interfaces"]["TenGigabitEthernet0/49"]["allow_pass"], ["all"])
        # Explicit allow lists still win over the default-all fallback.
        self.assertEqual(ev["interfaces"]["GigabitEthernet0/3"]["allow_pass"], ["10", "20"])
        # RGOS omits the default mode line for access ports.
        access = ev["interfaces"]["GigabitEthernet0/2"]
        self.assertEqual(access["link_type"], "access")
        self.assertEqual(access["pvid"], 10)
        # RGOS prints a single global "no spanning-tree" line.
        self.assertEqual(ev["stp"], {"mode": "disabled", "disabled_ports": []})
        self.assertEqual(decide(ev, table_path=NO_TABLE)["diagnosis"], "STP 配置风险")

    def test_rgos114_interface_brief(self):
        rows = cisco_ios.parse_interface_brief(
            "Interface                                IP-Address(Pri)      IP-Address(Sec)      "
            "Status                 Protocol\n"
            "VLAN 2                                   198.51.100.2/30      no address           "
            "up                     up\n"
            "VLAN 222                                 198.51.100.6/28      no address           "
            "up                     down\n"
            "Mgmt 0                                   no address           no address           "
            "down                   down\n"
        )
        self.assertEqual([r["name"] for r in rows], ["VLAN2", "VLAN222", "Mgmt0"])
        self.assertEqual([r["phy"] for r in rows], ["up", "up", "down"])
        self.assertEqual([r["protocol"] for r in rows], ["up", "down", "down"])
        self.assertTrue(all(r["in_errors"] is None and r["out_errors"] is None for r in rows))


class JuniperTests(unittest.TestCase):
    def test_parse_and_rule(self):
        ev = _ev("juniper_router.txt")
        self.assertEqual(ev["meta"]["vendor"], "juniper_junos")
        self.assertEqual(ev["meta"]["device"], "R-JN-01")
        self.assertEqual(ev["interfaces"]["ge-0/0/0.0"]["ip"]["address"], "203.0.113.2")
        self.assertEqual(ev["interfaces"]["ge-0/0/0.0"]["ip"]["mask"], "255.255.255.252")
        self.assertTrue(ev["routing"]["has_default_route"])
        self.assertIn("0.0.0.0/0 via 203.0.113.1", ev["routing"]["default_routes"])
        d = decide(ev, table_path=NO_TABLE)
        self.assertEqual(d["diagnosis"], "正常")


class H3cV5Tests(unittest.TestCase):
    def test_comware_v5_parse_and_rule(self):
        ev = _ev("h3c_v5.txt")
        self.assertEqual(ev["meta"]["vendor"], "h3c_comware")
        self.assertEqual(ev["meta"]["device"], "H3C-V5-SW01")
        self.assertTrue(ev["meta"]["version"].startswith("5.20"))
        self.assertEqual(ev["vlans"], [10, 20])
        g1 = ev["interfaces"]["GigabitEthernet1/0/1"]
        self.assertEqual(g1["link_type"], "trunk")
        self.assertEqual(g1["pvid"], 10)
        self.assertEqual(g1["allow_pass"], ["10", "20"])
        g2 = ev["interfaces"]["GigabitEthernet1/0/2"]
        self.assertEqual(g2["pvid"], 20)
        self.assertEqual(g2["stp"], "disabled")
        self.assertIn("GigabitEthernet1/0/2", ev["stp"]["disabled_ports"])
        d = decide(ev, table_path=PACKAGE / "action_codes.json")
        self.assertEqual(d["diagnosis"], "STP 配置风险")
        self.assertEqual(d["confidence"], "medium")


class CiscoIosXeTests(unittest.TestCase):
    def test_iosxe_parse_and_rule(self):
        ev = _ev("cisco_iosxe.txt")
        self.assertEqual(ev["meta"]["vendor"], "cisco_ios")
        self.assertEqual(ev["meta"]["vendor_label"], "思科 IOS/IOS-XE")
        self.assertEqual(ev["meta"]["device"], "XE-SW01")
        self.assertEqual(ev["meta"]["version"], "16.9")
        self.assertEqual(ev["vlans"], [10, 20, 30])
        gi1 = ev["interfaces"]["GigabitEthernet0/1"]
        self.assertEqual(gi1["link_type"], "trunk")
        # switchport trunk allowed vlan 10,20 + "add 30"
        self.assertEqual(gi1["allow_pass"], ["10", "20", "30"])
        gi2 = ev["interfaces"]["GigabitEthernet0/2"]
        self.assertIsNone(gi2["link_type"])
        self.assertEqual(gi2["ip"], {"address": "10.1.1.1", "mask": "255.255.255.252"})
        self.assertFalse(gi2["shutdown"])
        self.assertTrue(ev["routing"]["has_default_route"])
        self.assertIn("0.0.0.0/0 via 10.1.1.2", ev["routing"]["default_routes"])
        d = decide(ev, table_path=NO_TABLE)
        self.assertEqual(d["diagnosis"], "正常")
        self.assertEqual(d["confidence"], "high")


class JuniperBraceTests(unittest.TestCase):
    def test_brace_config_parse_and_rule(self):
        ev = _ev("juniper_brace.txt")
        self.assertEqual(ev["meta"]["vendor"], "juniper_junos")
        self.assertEqual(ev["meta"]["device"], "R-JN-BRACE")
        self.assertEqual(ev["interfaces"]["ge-0/0/0.0"]["ip"]["address"], "10.0.0.1")
        self.assertEqual(ev["interfaces"]["ge-0/0/0.0"]["ip"]["mask"], "255.255.255.252")
        self.assertEqual(ev["interfaces"]["ge-0/0/1.0"]["ip"]["address"], "192.168.60.1")
        self.assertTrue(ev["routing"]["has_default_route"])
        self.assertIn("0.0.0.0/0 via 10.0.0.2", ev["routing"]["default_routes"])
        self.assertIn("ospf", ev["routing"]["dynamic_protocols"])
        d = decide(ev, table_path=NO_TABLE)
        self.assertEqual(d["diagnosis"], "正常")
        self.assertEqual(d["confidence"], "high")

    def test_brace_to_set_conversion(self):
        from netops.device import juniper_junos
        text = (
            "system {\n  hostname R1;\n}\n"
            "interfaces {\n  ge-0/0/0 {\n    unit 0 {\n"
            "      family inet { address 10.0.0.1/30; }\n"
            "    }\n  }\n}\n"
            "routing-options {\n  static {\n    route 0.0.0.0/0 next-hop 10.0.0.2;\n  }\n}\n"
            "protocols {\n  ospf { area 0.0.0.0 { interface ge-0/0/0.0; } }\n}\n"
        )
        lines = juniper_junos._brace_to_set(text).splitlines()
        self.assertIn("set system hostname R1", lines)
        self.assertIn("set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/30", lines)
        self.assertIn("set routing-options static route 0.0.0.0/0 next-hop 10.0.0.2", lines)
        self.assertIn("set protocols ospf area 0.0.0.0 interface ge-0/0/0.0", lines)


class ZteTests(unittest.TestCase):
    def test_switch_parse_and_trunk_mismatch(self):
        ev = _ev("zte_switch.txt")
        self.assertEqual(ev["meta"]["vendor"], "zte_zxros")
        self.assertEqual(ev["meta"]["vendor_label"], "中兴 ZXROS")
        self.assertEqual(ev["meta"]["device"], "ZXR10-SW01")
        self.assertEqual(ev["meta"]["version"], "V3.00.20")
        self.assertEqual(ev["vlans"], [10, 20])
        g1 = ev["interfaces"]["gei_1/1"]
        self.assertEqual(g1["link_type"], "trunk")
        self.assertEqual(g1["pvid"], 10)
        self.assertEqual(g1["allow_pass"], ["10", "20", "30"])
        g2 = ev["interfaces"]["gei_1/2"]
        self.assertEqual(g2["link_type"], "access")
        self.assertEqual(g2["pvid"], 20)
        self.assertEqual(ev["interfaces"]["vlan10"]["ip"]["address"], "192.168.10.1")
        d = decide(ev, table_path=NO_TABLE)
        self.assertEqual(d["diagnosis"], "VLAN/Trunk 配置不一致")
        self.assertIn("gei_1/3", " ".join(d["evidence"]))

    def test_router_with_default_route(self):
        ev = _ev("zte_router.txt")
        self.assertEqual(ev["meta"]["vendor"], "zte_zxros")
        self.assertEqual(ev["meta"]["device"], "ZXR10-R01")
        self.assertEqual(ev["interfaces"]["gei_0/0/0"]["ip"]["address"], "203.0.113.2")
        self.assertTrue(ev["routing"]["has_default_route"])
        self.assertIn("0.0.0.0/0 via 203.0.113.1", ev["routing"]["default_routes"])
        self.assertIn("ospf 1", ev["routing"]["dynamic_protocols"])
        d = decide(ev, table_path=NO_TABLE)
        self.assertEqual(d["diagnosis"], "正常")
        self.assertEqual(d["confidence"], "high")

    def test_router_missing_default_route(self):
        ev = _ev("zte_router_no_default.txt")
        d = decide(ev, table_path=PACKAGE / "action_codes.json")
        self.assertEqual(d["diagnosis"], "路由配置缺失")
        self.assertEqual(d["confidence"], "medium")
        self.assertEqual(d["action"], "ACT_ROUTE_CONFIG_CHECK")

    def test_brief_parser(self):
        from netops.device import zte_zxros
        rows = zte_zxros.parse_interface_brief(
            "Interface     IP-Address     Admin  Phy  Protocol\n"
            "gei_1/1       192.168.10.1   up     up   up\n"
            "gei_1/2       192.168.20.1   up     down down\n"
        )
        by = {r["name"]: r for r in rows}
        self.assertEqual(by["gei_1/1"]["phy"], "up")
        self.assertEqual(by["gei_1/1"]["protocol"], "up")
        self.assertEqual(by["gei_1/2"]["phy"], "down")
        self.assertEqual(by["gei_1/2"]["protocol"], "down")


class CoverageTests(unittest.TestCase):
    def test_every_known_category_has_advice_and_action_code(self):
        schema = json.loads((PACKAGE / "schema" / "decision.v1.json").read_text(encoding="utf-8"))
        cats = schema["properties"]["diagnosis"]["enum"]
        table, err = table_mod.load_table(PACKAGE / "action_codes.json")
        self.assertIsNone(err)
        for c in cats:
            with self.subTest(category=c):
                self.assertIn(c, ADVICE)
                if c != "未知":
                    code, _entry = table_mod.lookup(table, c)
                    self.assertIsNotNone(code, f"action code missing for category: {c}")

    def test_huawei_parser_exposes_routing(self):
        if not REAL_HUAWEI.exists():
            self.skipTest("real huawei config not present")
        text = REAL_HUAWEI.read_text(encoding="utf-8", errors="replace")
        parsed = huawei_vrp.parse_running_config(text)
        self.assertIn("routing", parsed)
        self.assertIn("has_default_route", parsed["routing"])


if __name__ == "__main__":
    unittest.main()
