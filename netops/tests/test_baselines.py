"""Tests for netops.device.names and netops.device.baselines."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from netops.device import baselines, names

FIX = Path(__file__).resolve().parent / "fixtures"
VC = FIX / "vendor_configs"
CISCO_ROUTER = VC / "cisco_router.txt"
CISCO_SWITCH = VC / "cisco_switch.txt"
H3C_SWITCH = VC / "h3c_switch.txt"
JUNIPER = VC / "juniper_router.txt"


def _fixture_text(name: str) -> str:
    return (VC / name).read_text(encoding="utf-8")


def _write(path: Path, text: str, encoding: str = "utf-8") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode(encoding))
    return path


def _cisco(hostname: str) -> str:
    return (
        "!\nversion 15.2\n!\n"
        f"hostname {hostname}\n!\n"
        "interface GigabitEthernet0/0/1\n switchport\n!\n"
    )


def _huawei(hostname: str) -> str:
    return (
        f"sysname {hostname}\n#\n"
        "interface GigabitEthernet0/0/1\n port link-type access\n#\n"
        "ip route-static 0.0.0.0 0.0.0.0 10.0.0.1\n"
    )


def _juniper(hostname: str) -> str:
    return (
        f"set system hostname {hostname}\n"
        "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24\n"
    )


class CanonicalIfnameTests(unittest.TestCase):
    def test_gigabit_aliases(self):
        for raw in (
            "GigabitEthernet1/0/1",
            "GigabitEthernet 1/0/1",
            "GE1/0/1",
            "Gi1/0/1",
            "gigabitethernet1/0/1",
            "  GigabitEthernet   1/0/1  ",
        ):
            with self.subTest(raw=raw):
                self.assertEqual(names.canonical_ifname(raw), "ge1/0/1")

    def test_xgigabit_aliases(self):
        for raw in (
            "XGigabitEthernet1/0/0",
            "TenGigabitEthernet1/0/0",
            "10GE1/0/0",
            "Te1/0/0",
            "XGE1/0/0",
        ):
            with self.subTest(raw=raw):
                self.assertEqual(names.canonical_ifname(raw), "xge1/0/0")

    def test_fastethernet_aliases(self):
        for raw in ("FastEthernet0/1", "Fa0/1", "FE0/1", "fastethernet 0/1"):
            with self.subTest(raw=raw):
                self.assertEqual(names.canonical_ifname(raw), "fe0/1")

    def test_ethernet_aliases(self):
        for raw in ("Ethernet0/0/0", "Eth0/0/0", "ethernet 0/0/0", "ETH0/0/0"):
            with self.subTest(raw=raw):
                self.assertEqual(names.canonical_ifname(raw), "eth0/0/0")

    def test_aggregation_aliases(self):
        for raw in (
            "Eth-Trunk1",
            "Eth-Trunk 1",
            "Bridge-Aggregation1",
            "bridge-aggregation 1",
            "Port-channel1",
            "po1",
        ):
            with self.subTest(raw=raw):
                self.assertEqual(names.canonical_ifname(raw), "agg1")

    def test_vlan_aliases(self):
        for raw in (
            "Vlanif10",
            "Vlan-interface10",
            "Vlan-interface 10",
            "Vlan10",
            "vlan10",
        ):
            with self.subTest(raw=raw):
                self.assertEqual(names.canonical_ifname(raw), "vlanif10")

    def test_loopback_aliases(self):
        for raw in ("LoopBack0", "Loopback0", "loopback 0"):
            with self.subTest(raw=raw):
                self.assertEqual(names.canonical_ifname(raw), "loopback0")

    def test_subinterface_suffix_and_numbers_preserved(self):
        cases = {
            "GigabitEthernet1/0/1.100": "ge1/0/1.100",
            "Gi1/0/1.100": "ge1/0/1.100",
            "TenGigabitEthernet0/0/0.10": "xge0/0/0.10",
            "Eth-Trunk1.200": "agg1.200",
            "Vlan-interface10.5": "vlanif10.5",
            "Vlan10.5": "vlanif10.5",
            "LoopBack0.1": "loopback0.1",
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(names.canonical_ifname(raw), expected)

    def test_juniper_hyphenated_names_do_not_collide(self):
        self.assertEqual(names.canonical_ifname("ge-0/0/0"), "ge-0/0/0")
        self.assertEqual(names.canonical_ifname("GE-0/0/0"), "ge-0/0/0")
        self.assertEqual(names.canonical_ifname("GE0/0/0"), "ge0/0/0")
        self.assertNotEqual(names.canonical_ifname("ge-0/0/0"), names.canonical_ifname("GE0/0/0"))
        self.assertEqual(names.canonical_ifname("xe-0/0/0"), "xe-0/0/0")
        self.assertEqual(names.canonical_ifname("ae0"), "ae0")

    def test_unknown_names_only_lowercased_and_whitespace_removed(self):
        cases = {
            "  Management 0 ": "management0",
            "Mgmt1": "mgmt1",
            "Port 1": "port1",
            "Test0": "test0",
            "Get1": "get1",
            "Local0": "local0",
            "GigabitEthernet": "ge",
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(names.canonical_ifname(raw), expected)

    def test_empty_and_none(self):
        for raw in ("", "   ", "\t\n", None):
            with self.subTest(raw=raw):
                self.assertEqual(names.canonical_ifname(raw), "")


class CanonicalInterfaceMapTests(unittest.TestCase):
    def test_maps_canonical_to_actual_first_wins(self):
        interfaces = {
            "GigabitEthernet1/0/1": {"link_type": "trunk"},
            "GE1/0/1": {"link_type": "access"},
            "GigabitEthernet 1/0/2": {"link_type": "access"},
            "Gi1/0/2": {},
            "Vlan-interface10": {"ip": {"address": "192.168.10.1"}},
            "Vlanif10": {},
            "Eth-Trunk1": {},
            "Bridge-Aggregation1": {},
        }
        self.assertEqual(
            names.canonical_interface_map(interfaces),
            {
                "ge1/0/1": "GigabitEthernet1/0/1",
                "ge1/0/2": "GigabitEthernet 1/0/2",
                "vlanif10": "Vlan-interface10",
                "agg1": "Eth-Trunk1",
            },
        )

    def test_subinterfaces_are_distinct_entries(self):
        interfaces = {
            "GigabitEthernet1/0/1": {},
            "GigabitEthernet1/0/1.100": {},
            "GE1/0/1.100": {},
        }
        self.assertEqual(
            names.canonical_interface_map(interfaces),
            {"ge1/0/1": "GigabitEthernet1/0/1", "ge1/0/1.100": "GigabitEthernet1/0/1.100"},
        )

    def test_skips_non_dict_entries_and_bad_inputs(self):
        self.assertEqual(
            names.canonical_interface_map(
                {"GE1/0/1": "junk", "GE1/0/2": {"a": 1}, "GE1/0/3": None}
            ),
            {"ge1/0/2": "GE1/0/2"},
        )
        self.assertEqual(names.canonical_interface_map(None), {})
        self.assertEqual(names.canonical_interface_map(["GE1/0/1"]), {})
        self.assertEqual(names.canonical_interface_map({}), {})


class DiscoverBaselinesTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def test_directory_direct_children_filtered_and_sorted(self):
        d = self.root / "baselines"
        for name in ("b.txt", "a.cfg", "c.conf", "d.log", "e.TXT", "f.md", "g.json"):
            _write(d / name, "x")
        _write(d / "sub" / "nested.txt", "x")
        (d / "nested_dir.txt").mkdir()
        found = baselines.discover_baselines(d)
        self.assertTrue(all(isinstance(p, Path) for p in found))
        self.assertEqual(
            [p.name for p in found],
            ["a.cfg", "b.txt", "c.conf", "d.log", "e.TXT"],
        )
        self.assertTrue(all(p.parent == d for p in found))

    def test_explicit_files_kept_regardless_of_extension(self):
        a = _write(self.root / "saved.bin", "x")
        b = _write(self.root / "noext", "x")
        c = _write(self.root / "cfg.txt", "x")
        self.assertEqual(baselines.discover_baselines([a, b, c]), [a, b, c])

    def test_single_str_and_pathlike_accepted(self):
        a = _write(self.root / "one.cfg", "x")
        self.assertEqual(baselines.discover_baselines(str(a)), [a])
        self.assertEqual(baselines.discover_baselines(a), [a])

    def test_dedupe_by_resolved_path(self):
        a = _write(self.root / "only.txt", "x")
        self.assertEqual(baselines.discover_baselines([a, a, str(a)]), [a])
        # directory contributes the same file as the explicit path
        self.assertEqual(baselines.discover_baselines([self.root, a]), [a])
        self.assertEqual(baselines.discover_baselines([a, self.root]), [a])

    def test_dedupe_with_fixture_directory(self):
        expected = sorted(VC.glob("*.txt"))
        found = baselines.discover_baselines([VC, CISCO_ROUTER, str(H3C_SWITCH)])
        self.assertEqual(found, expected)

    def test_missing_paths_ignored(self):
        a = _write(self.root / "ok.txt", "x")
        self.assertEqual(
            baselines.discover_baselines([self.root / "nope.txt", self.root / "nope_dir", a]),
            [a],
        )
        self.assertEqual(baselines.discover_baselines(self.root / "nope.txt"), [])

    def test_mixed_iterable_order_and_generator(self):
        d = self.root / "d"
        b = _write(d / "b.txt", "x")
        a = _write(d / "a.txt", "x")
        z = _write(self.root / "z.bin", "x")
        gen = (item for item in [z, d, self.root / "missing.cfg", b])
        self.assertEqual(baselines.discover_baselines(gen), [z, a, b])

    def test_none_empty_and_set_inputs(self):
        self.assertEqual(baselines.discover_baselines(None), [])
        self.assertEqual(baselines.discover_baselines([]), [])
        self.assertEqual(baselines.discover_baselines(""), [])
        a = _write(self.root / "a.txt", "x")
        b = _write(self.root / "b.txt", "x")
        self.assertEqual(baselines.discover_baselines({b, a}), [a, b])


class LoadBaselineTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def test_loads_utf8_fixture(self):
        res = baselines.load_baseline(CISCO_ROUTER)
        self.assertEqual(set(res.keys()), {"path", "device", "vendor", "text"})
        self.assertEqual(res["path"], str(CISCO_ROUTER))
        self.assertEqual(res["device"], "R-EDGE-01")
        self.assertEqual(res["vendor"], "cisco_ios")
        self.assertEqual(res["text"], _fixture_text("cisco_router.txt"))

    def test_loads_all_fixture_devices(self):
        expected = {
            "cisco_router.txt": ("R-EDGE-01", "cisco_ios"),
            "h3c_switch.txt": ("H3C-SW01", "h3c_comware"),
            "juniper_router.txt": ("R-JN-01", "juniper_junos"),
            "zte_router.txt": ("ZXR10-R01", "zte_zxros"),
            "ruijie_switch.txt": ("RG-SW01", "ruijie_rgos"),
            "h3c_v5.txt": ("H3C-V5-SW01", "h3c_comware"),
        }
        for name, (device, vendor) in expected.items():
            with self.subTest(name=name):
                res = baselines.load_baseline(VC / name)
                self.assertEqual(res["device"], device)
                self.assertEqual(res["vendor"], vendor)

    def test_loads_utf8_bom(self):
        p = _write(self.root / "bom.cfg", _cisco("BOM-SW"), encoding="utf-8-sig")
        res = baselines.load_baseline(p)
        self.assertFalse(res["text"].startswith("\ufeff"))
        self.assertEqual(res["device"], "BOM-SW")
        self.assertEqual(res["vendor"], "cisco_ios")

    def test_loads_gb18030(self):
        text = (
            "sysname 核心交换机A\n#\n"
            "interface GigabitEthernet0/0/1\n port link-type access\n#\n"
            "ip route-static 0.0.0.0 0.0.0.0 10.0.0.1\n"
        )
        p = _write(self.root / "gb.cfg", text, encoding="gb18030")
        res = baselines.load_baseline(p)
        self.assertEqual(res["text"], text)
        self.assertEqual(res["device"], "核心交换机A")
        self.assertEqual(res["vendor"], "huawei_vrp")

    def test_invalid_bytes_fall_back_to_replacement_char(self):
        raw = (
            b"hostname OK-SW\n!\n# \xff\xff legacy\n"
            b"interface GigabitEthernet0/0/1\n switchport\n!\n"
        )
        p = self.root / "bad.cfg"
        p.write_bytes(raw)
        res = baselines.load_baseline(p)
        self.assertIn("\ufffd", res["text"])
        self.assertIn("hostname OK-SW", res["text"])
        self.assertEqual(res["device"], "OK-SW")
        self.assertEqual(res["vendor"], "cisco_ios")

    def test_missing_file_returns_empty_result(self):
        missing = self.root / "missing.cfg"
        res = baselines.load_baseline(missing)
        self.assertEqual(
            res,
            {"path": str(missing), "device": None, "vendor": None, "text": ""},
        )

    def test_directory_path_tolerated(self):
        res = baselines.load_baseline(self.root)
        self.assertEqual(res["text"], "")
        self.assertIsNone(res["device"])
        self.assertIsNone(res["vendor"])
        self.assertEqual(res["path"], str(self.root))

    def test_empty_file_tolerated(self):
        p = _write(self.root / "empty.txt", "")
        res = baselines.load_baseline(p)
        self.assertEqual(res["text"], "")
        self.assertIsNone(res["device"])

    def test_parse_failure_keeps_text_and_returns_none_fields(self):
        with mock.patch.object(
            baselines.registry, "parse_config", side_effect=ValueError("boom")
        ):
            res = baselines.load_baseline(CISCO_ROUTER)
        self.assertEqual(res["text"], _fixture_text("cisco_router.txt"))
        self.assertIsNone(res["device"])
        self.assertIsNone(res["vendor"])

    def test_non_dict_parse_result_tolerated(self):
        with mock.patch.object(baselines.registry, "parse_config", return_value=None):
            res = baselines.load_baseline(CISCO_ROUTER)
        self.assertEqual(res["text"], _fixture_text("cisco_router.txt"))
        self.assertIsNone(res["device"])
        self.assertIsNone(res["vendor"])


class SelectBaselineTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def test_every_fixture_selects_itself_from_directory(self):
        fixtures = sorted(VC.glob("*.txt"))
        self.assertEqual(len(fixtures), 12)
        for p in fixtures:
            with self.subTest(name=p.name):
                chosen, info = baselines.select_baseline(
                    p.read_text(encoding="utf-8"), VC
                )
                self.assertIsNotNone(chosen)
                self.assertEqual(chosen["path"], str(p))
                self.assertEqual(info["matched_by"], "device")
                self.assertEqual(info["candidates"], len(fixtures))
                self.assertNotIn("ambiguous", info)
                self.assertNotEqual(info["reason"], "")

    def test_exact_match_info_fields(self):
        actual = _fixture_text("cisco_router.txt")
        chosen, info = baselines.select_baseline(actual, VC)
        self.assertEqual(chosen["device"], "R-EDGE-01")
        self.assertEqual(chosen["vendor"], "cisco_ios")
        self.assertEqual(chosen["path"], str(CISCO_ROUTER))
        self.assertEqual(
            set(info.keys()),
            {"candidates", "paths", "matched_by", "reason", "actual_device", "actual_vendor"},
        )
        self.assertEqual(info["candidates"], 12)
        self.assertEqual(info["paths"], [str(p) for p in sorted(VC.glob("*.txt"))])
        self.assertEqual(info["matched_by"], "device")
        self.assertEqual(info["actual_device"], "R-EDGE-01")
        self.assertEqual(info["actual_vendor"], "cisco_ios")

    def test_exact_device_match_is_case_insensitive_and_trimmed(self):
        d = self.root / "mixed"
        candidate = _write(d / "a_lower.txt", _cisco("r-edge-01"))
        _write(d / "b_other.txt", _cisco("OTHER-SW"))
        chosen, info = baselines.select_baseline(_cisco("  R-EDGE-01  "), d)
        self.assertIsNotNone(chosen)
        self.assertEqual(chosen["path"], str(candidate))
        self.assertEqual(info["matched_by"], "device")
        self.assertEqual(info["candidates"], 2)

    def test_ambiguous_same_name_picks_sorted_first(self):
        d = self.root / "dup"
        a = _write(d / "a_same.txt", _cisco("DUP-SW"))
        b = _write(d / "b_same.txt", _cisco("DUP-SW"))
        _write(d / "z_other.txt", _cisco("OTHER-SW"))
        chosen, info = baselines.select_baseline(_cisco("DUP-SW"), d)
        self.assertIsNotNone(chosen)
        self.assertEqual(chosen["path"], str(a))
        self.assertNotEqual(chosen["path"], str(b))
        self.assertEqual(info["matched_by"], "device-first")
        self.assertTrue(info["ambiguous"])
        self.assertEqual(info["candidates"], 3)
        self.assertEqual(info["actual_device"], "DUP-SW")
        self.assertIn(str(a), info["reason"])

    def test_ambiguous_prefers_same_vendor(self):
        d = self.root / "vendors"
        _write(d / "a_huawei.txt", _huawei("X-SW"))
        cisco = _write(d / "b_cisco.txt", _cisco("X-SW"))
        _write(d / "c_h3c.txt", _h3c("X-SW"))
        chosen, info = baselines.select_baseline(_cisco("X-SW"), d)
        self.assertIsNotNone(chosen)
        self.assertEqual(chosen["path"], str(cisco))
        self.assertEqual(chosen["vendor"], "cisco_ios")
        self.assertEqual(info["matched_by"], "device-first")
        self.assertTrue(info["ambiguous"])
        self.assertEqual(info["candidates"], 3)
        self.assertIn("同厂家", info["reason"])

    def test_ambiguous_without_same_vendor_uses_sorted_first(self):
        d = self.root / "no_same_vendor"
        a = _write(d / "a_huawei.txt", _huawei("X-SW"))
        _write(d / "b_cisco.txt", _cisco("X-SW"))
        chosen, info = baselines.select_baseline(_juniper("X-SW"), d)
        self.assertIsNotNone(chosen)
        self.assertEqual(chosen["path"], str(a))
        self.assertEqual(info["matched_by"], "device-first")
        self.assertTrue(info["ambiguous"])
        self.assertEqual(info["actual_vendor"], "juniper_junos")

    def test_single_fallback_when_device_differs(self):
        chosen, info = baselines.select_baseline(
            _fixture_text("h3c_switch.txt"), CISCO_ROUTER
        )
        self.assertIsNotNone(chosen)
        self.assertEqual(chosen["path"], str(CISCO_ROUTER))
        self.assertEqual(chosen["device"], "R-EDGE-01")
        self.assertEqual(info["matched_by"], "single")
        self.assertEqual(info["candidates"], 1)
        self.assertEqual(info["paths"], [str(CISCO_ROUTER)])
        self.assertEqual(info["actual_device"], "H3C-SW01")
        self.assertEqual(info["actual_vendor"], "h3c_comware")
        self.assertNotIn("ambiguous", info)

    def test_single_fallback_with_single_str_input(self):
        chosen, info = baselines.select_baseline(
            _fixture_text("h3c_switch.txt"), str(CISCO_ROUTER)
        )
        self.assertIsNotNone(chosen)
        self.assertEqual(chosen["path"], str(CISCO_ROUTER))
        self.assertEqual(info["matched_by"], "single")

    def test_vendor_fallback_unique_same_vendor(self):
        chosen, info = baselines.select_baseline(
            _cisco("NEW-CISCO"), [CISCO_SWITCH, H3C_SWITCH]
        )
        self.assertIsNotNone(chosen)
        self.assertEqual(chosen["path"], str(CISCO_SWITCH))
        self.assertEqual(chosen["vendor"], "cisco_ios")
        self.assertEqual(info["matched_by"], "vendor")
        self.assertEqual(info["candidates"], 2)
        self.assertEqual(info["actual_device"], "NEW-CISCO")
        self.assertEqual(info["actual_vendor"], "cisco_ios")
        self.assertIn("cisco_ios", info["reason"])

    def test_vendor_fallback_requires_unique_same_vendor(self):
        chosen, info = baselines.select_baseline(
            _cisco("NEW-CISCO"), [CISCO_ROUTER, CISCO_SWITCH]
        )
        self.assertIsNone(chosen)
        self.assertIsNone(info["matched_by"])
        self.assertEqual(info["candidates"], 2)
        self.assertEqual(
            info["reason"], "未找到与设备 NEW-CISCO 匹配的基线（候选 2 份）"
        )

    def test_no_match_reason_with_two_vendors(self):
        chosen, info = baselines.select_baseline(
            _juniper("NEW-JN"), [CISCO_ROUTER, H3C_SWITCH]
        )
        self.assertIsNone(chosen)
        self.assertIsNone(info["matched_by"])
        self.assertEqual(info["candidates"], 2)
        self.assertEqual(info["paths"], [str(CISCO_ROUTER), str(H3C_SWITCH)])
        self.assertEqual(info["actual_device"], "NEW-JN")
        self.assertEqual(info["actual_vendor"], "juniper_junos")
        self.assertEqual(
            info["reason"], "未找到与设备 NEW-JN 匹配的基线（候选 2 份）"
        )

    def test_no_candidates(self):
        empty = self.root / "empty"
        empty.mkdir()
        actual = _fixture_text("h3c_switch.txt")
        for inputs in ([], None, str(self.root / "missing"), empty):
            with self.subTest(inputs=inputs):
                chosen, info = baselines.select_baseline(actual, inputs)
                self.assertIsNone(chosen)
                self.assertIsNone(info["matched_by"])
                self.assertEqual(info["candidates"], 0)
                self.assertEqual(info["paths"], [])
                self.assertEqual(info["reason"], "未找到候选基线文件")
                self.assertEqual(info["actual_device"], "H3C-SW01")
                self.assertEqual(info["actual_vendor"], "h3c_comware")

    def test_actual_parse_failure_tolerated(self):
        original = baselines.registry.parse_config

        def fake(text, source="inline", vendor=None):
            if source == "actual":
                raise RuntimeError("bad actual config")
            return original(text, source, vendor)

        with mock.patch.object(baselines.registry, "parse_config", side_effect=fake):
            chosen, info = baselines.select_baseline("not a config", [CISCO_ROUTER, H3C_SWITCH])
        self.assertIsNone(chosen)
        self.assertIsNone(info["matched_by"])
        self.assertIsNone(info["actual_device"])
        self.assertIsNone(info["actual_vendor"])
        self.assertEqual(info["candidates"], 2)
        self.assertEqual(
            info["reason"], "未找到与设备 未知设备 匹配的基线（候选 2 份）"
        )

    def test_non_string_actual_text_tolerated(self):
        chosen, info = baselines.select_baseline(None, [CISCO_ROUTER])
        self.assertIsNotNone(chosen)
        self.assertEqual(chosen["path"], str(CISCO_ROUTER))
        self.assertEqual(info["matched_by"], "single")
        self.assertIsNone(info["actual_device"])

    def test_dedupe_inputs_before_selection(self):
        chosen, info = baselines.select_baseline(
            _fixture_text("h3c_switch.txt"), [str(CISCO_ROUTER), CISCO_ROUTER]
        )
        self.assertIsNotNone(chosen)
        self.assertEqual(info["candidates"], 1)
        self.assertEqual(info["matched_by"], "single")
        chosen, info = baselines.select_baseline(
            _fixture_text("cisco_router.txt"), [VC, CISCO_ROUTER]
        )
        self.assertIsNotNone(chosen)
        self.assertEqual(chosen["path"], str(CISCO_ROUTER))
        self.assertEqual(info["matched_by"], "device")
        self.assertEqual(info["candidates"], len(list(VC.glob("*.txt"))))


def _h3c(hostname: str) -> str:
    return (
        "#\nsysname " + hostname + "\n#\n"
        "vlan 10\n#\n"
        "interface Vlan-interface10\n ip address 192.168.10.1 255.255.255.0\n#\n"
        "interface GigabitEthernet1/0/1\n port link-type access\n port access vlan 10\n#\n"
    )


if __name__ == "__main__":
    unittest.main()

