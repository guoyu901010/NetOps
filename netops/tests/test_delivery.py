"""Tests for netops.delivery: environment checks + Npcap detection / guidance.

No real network; every writable-path test uses a temporary directory. The real
``C:\\Windows\\wpcap.dll`` is never consulted (a fake ``system_root`` is used
everywhere), and ``netops.config.WORKSPACE`` is redirected to the per-test temp dir.
"""
from __future__ import annotations

import datetime
import json
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

import netops
from netops import config as netops_config
from netops import delivery
from netops.delivery import (
    DL_URL,
    LICENSE_NOTE,
    SCHEMA,
    checks_text,
    delivery_checks,
    detect_npcap,
    environment_report,
    is_admin,
    is_frozen,
    npcap_guidance,
    open_npcap_download,
)


class ConstantsTests(unittest.TestCase):
    def test_download_url_schema_and_license_note(self):
        self.assertEqual(DL_URL, "https://npcap.com/#download")
        self.assertEqual(SCHEMA, "netops.delivery.v1")
        self.assertIn("Nmap Software LLC", LICENSE_NOTE)
        self.assertIn("OEM", LICENSE_NOTE)
        self.assertIn("不随包附带", LICENSE_NOTE)
        self.assertEqual(delivery.NPCAP_LICENSE_NOTE, LICENSE_NOTE)
        self.assertIn("未随包分发（再分发需 OEM 许可）", delivery.NPCAP_UNBUNDLED_NOTE)


class DeliveryTestCase(unittest.TestCase):
    """Per-test temp dirs + fake Windows root + redirected config.WORKSPACE."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="netops-delivery-test-")
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.windows = self.tmp / "Windows"
        (self.windows / "System32").mkdir(parents=True)
        (self.windows / "SysWOW64").mkdir(parents=True)
        self.logs = self.tmp / "logs"
        self.inventory = self.tmp / "inventory.json"
        self.config_file = self.tmp / "netops" / "config.json"
        self.cfg = {
            "paths": {
                "logs_dir": str(self.logs),
                "inventory": str(self.inventory),
            }
        }
        # Never let config.json / default inventory resolve to the real workspace.
        workspace_patch = mock.patch.object(netops_config, "WORKSPACE", self.tmp)
        workspace_patch.start()
        self.addCleanup(workspace_patch.stop)

    def install_wpcap(self, subdir="System32"):
        path = self.windows / subdir / "wpcap.dll"
        path.write_bytes(b"fake wpcap")
        return path

    def resolved(self, path: Path) -> str:
        return str(path.resolve())

    def by_id(self, checks):
        return {c["id"]: c for c in checks}


class DetectNpcapTests(DeliveryTestCase):
    def test_missing_npcap_returns_contract_shape(self):
        info = detect_npcap(self.windows)
        self.assertEqual(
            set(info),
            {"installed", "paths", "packet_dll", "version", "source", "download_url", "license_note", "message"},
        )
        self.assertFalse(info["installed"])
        self.assertEqual(info["paths"], [])
        self.assertFalse(info["packet_dll"])
        self.assertIsNone(info["version"])
        self.assertEqual(info["source"], "none")
        self.assertEqual(info["download_url"], DL_URL)
        self.assertEqual(info["license_note"], LICENSE_NOTE)
        self.assertEqual(info["message"], "未安装 Npcap：实时抓包不可用；离线分析/设备采集不受影响")

    def test_wpcap_in_system32_is_installed(self):
        expected = self.install_wpcap("System32")
        info = detect_npcap(self.windows)
        self.assertTrue(info["installed"])
        self.assertEqual(info["paths"], [self.resolved(expected)])
        self.assertEqual(info["source"], "wpcap")
        self.assertFalse(info["packet_dll"])
        self.assertIsNone(info["version"])  # fake bytes are not a versioned PE file
        self.assertTrue(info["message"].startswith("已安装 Npcap"))

    def test_wpcap_in_syswow64_is_installed(self):
        expected = self.install_wpcap("SysWOW64")
        info = detect_npcap(self.windows)
        self.assertTrue(info["installed"])
        self.assertEqual(info["paths"], [self.resolved(expected)])

    def test_both_architectures_and_packet_dll_detected(self):
        sys32 = self.install_wpcap("System32")
        wow = self.install_wpcap("SysWOW64")
        (self.windows / "System32" / "Packet.dll").write_bytes(b"fake packet")
        info = detect_npcap(self.windows)
        self.assertTrue(info["installed"])
        self.assertTrue(info["packet_dll"])
        self.assertEqual(info["paths"], [self.resolved(sys32), self.resolved(wow)])

    def test_extra_dirs_add_wpcap_and_packet(self):
        extra = self.tmp / "npcap-extra"
        extra.mkdir()
        wpcap = extra / "wpcap.dll"
        wpcap.write_bytes(b"fake")
        (extra / "Packet.dll").write_bytes(b"fake")
        info = detect_npcap(self.windows, extra_dirs=[str(extra)])
        self.assertTrue(info["installed"])
        self.assertEqual(info["paths"], [self.resolved(wpcap)])
        self.assertTrue(info["packet_dll"])

    def test_extra_dirs_accepts_single_path_string(self):
        extra = self.tmp / "single-extra"
        extra.mkdir()
        wpcap = extra / "wpcap.dll"
        wpcap.write_bytes(b"fake")
        info = detect_npcap(self.windows, extra_dirs=str(extra))
        self.assertEqual(info["paths"], [self.resolved(wpcap)])

    def test_duplicate_extra_dir_is_deduplicated(self):
        self.install_wpcap("System32")
        info = detect_npcap(self.windows, extra_dirs=[str(self.windows / "System32")])
        self.assertEqual(len(info["paths"]), 1)

    def test_packet_dll_alone_is_not_installed(self):
        (self.windows / "System32" / "Packet.dll").write_bytes(b"fake")
        info = detect_npcap(self.windows)
        self.assertFalse(info["installed"])
        self.assertTrue(info["packet_dll"])
        self.assertEqual(info["paths"], [])
        self.assertEqual(info["source"], "none")

    def test_default_system_root_reads_environment(self):
        expected = self.install_wpcap("System32")
        with mock.patch.dict(os.environ, {"SystemRoot": str(self.windows)}):
            info = detect_npcap()
        self.assertTrue(info["installed"])
        self.assertEqual(info["paths"], [self.resolved(expected)])

    def test_missing_or_bogus_extra_dirs_are_tolerated(self):
        info = detect_npcap(self.windows, extra_dirs=[str(self.tmp / "nope"), None, 123])
        self.assertFalse(info["installed"])
        self.assertEqual(info["paths"], [])

    def test_version_probe_is_used_when_available(self):
        self.install_wpcap("System32")
        with mock.patch.object(delivery, "_probe_version", return_value="1.80.0.0") as probe:
            info = detect_npcap(self.windows)
        self.assertEqual(info["version"], "1.80.0.0")
        self.assertIn("1.80.0.0", info["message"])
        self.assertTrue(info["message"].startswith("已安装 Npcap"))
        probe.assert_called_once()

    def test_version_probe_failure_is_swallowed(self):
        self.install_wpcap("System32")
        with mock.patch.object(delivery, "_probe_version", side_effect=RuntimeError("boom")):
            info = detect_npcap(self.windows)
        self.assertTrue(info["installed"])
        self.assertIsNone(info["version"])
        self.assertEqual(info["message"], "已安装 Npcap（wpcap.dll 已就绪）")

    def test_ctypes_version_probe_on_bogus_file_returns_none(self):
        path = self.install_wpcap("System32")
        self.assertIsNone(delivery._file_version_ctypes(str(path)))


class GuidanceTests(DeliveryTestCase):
    def test_guidance_uninstalled_lists_required_parts(self):
        text = npcap_guidance(detect_npcap(self.windows))
        self.assertGreaterEqual(len(text.splitlines()), 6)
        for needle in (
            "当前状态：未安装 Npcap",
            DL_URL,
            "官方下载",
            "运行安装程序",
            "按提示",
            "重启程序",
            "刷新网卡",
            "重新检测",
            "离线 pcap 分析",
            "SSH/SNMP 采集",
            "配置分析",
            "端点体检",
            "功能影响",
            "安装 Npcap 通常需要管理员权限，勾选 WinPcap API 兼容模式可兼容旧工具",
            "Nmap Software LLC",
            "OEM",
            "未随包",
            "未随包分发（再分发需 OEM 许可）",
            "不随包附带 Npcap",
        ):
            with self.subTest(needle=needle):
                self.assertIn(needle, text)

    def test_guidance_installed_reports_status(self):
        self.install_wpcap("System32")
        text = npcap_guidance(detect_npcap(self.windows))
        self.assertIn("当前状态：已安装 Npcap", text)
        self.assertIn(DL_URL, text)
        self.assertIn("OEM", text)
        self.assertIn("未随包", text)
        self.assertIn("刷新网卡", text)
        self.assertNotIn("当前状态：未安装", text)

    def test_guidance_without_info_calls_detection(self):
        info = detect_npcap(self.windows)
        with mock.patch.object(delivery, "detect_npcap", return_value=info) as detect:
            text = npcap_guidance()
        detect.assert_called_once_with()
        self.assertIn("当前状态：未安装 Npcap", text)


class ActionHelpersTests(DeliveryTestCase):
    def test_open_npcap_download_opens_official_url(self):
        with mock.patch.object(delivery.webbrowser, "open", return_value=True) as opened:
            self.assertTrue(open_npcap_download())
        opened.assert_called_once_with(DL_URL)

    def test_open_npcap_download_exception_returns_false(self):
        with mock.patch.object(delivery.webbrowser, "open", side_effect=RuntimeError("no browser")):
            self.assertFalse(open_npcap_download())

    def test_open_npcap_download_falsy_return_is_false(self):
        for value in (False, None):
            with self.subTest(value=value), mock.patch.object(delivery.webbrowser, "open", return_value=value):
                self.assertFalse(open_npcap_download())

    def test_is_admin_uses_shell32_without_raising(self):
        fake_admin = types.SimpleNamespace(
            windll=types.SimpleNamespace(shell32=types.SimpleNamespace(IsUserAnAdmin=lambda: 1))
        )
        with mock.patch.object(delivery, "ctypes", fake_admin):
            self.assertTrue(is_admin())
        fake_non_admin = types.SimpleNamespace(
            windll=types.SimpleNamespace(shell32=types.SimpleNamespace(IsUserAnAdmin=lambda: 0))
        )
        with mock.patch.object(delivery, "ctypes", fake_non_admin):
            self.assertFalse(is_admin())

    def test_is_admin_failure_returns_false(self):
        with mock.patch.object(delivery, "ctypes", types.SimpleNamespace()):
            self.assertFalse(is_admin())
        boom = types.SimpleNamespace(
            windll=types.SimpleNamespace(
                shell32=types.SimpleNamespace(IsUserAnAdmin=mock.Mock(side_effect=OSError("denied")))
            )
        )
        with mock.patch.object(delivery, "ctypes", boom):
            self.assertFalse(is_admin())
        with mock.patch.object(delivery.os, "name", "posix"):
            self.assertFalse(is_admin())

    def test_is_frozen_variants(self):
        for value in (True, "1", 1):
            with self.subTest(value=value), mock.patch.object(sys, "frozen", value, create=True):
                self.assertTrue(is_frozen())
        for value in (False, "0", 0, None):
            with self.subTest(value=value), mock.patch.object(sys, "frozen", value, create=True):
                self.assertFalse(is_frozen())


class DeliveryChecksTests(DeliveryTestCase):
    def test_checks_contract_ids_shape_and_labels(self):
        with mock.patch.object(delivery.importlib.util, "find_spec", return_value=object()):
            checks = delivery_checks(self.cfg, system_root=self.windows, admin=False)
        self.assertEqual(
            [c["id"] for c in checks],
            ["runtime", "npcap", "logs", "config", "inventory", "scapy", "admin"],
        )
        for check in checks:
            with self.subTest(check=check["id"]):
                self.assertEqual(set(check), {"id", "label", "status", "detail"})
                self.assertIn(check["status"], ("ok", "warn", "info"))
                self.assertIsInstance(check["label"], str)
                self.assertTrue(check["label"])
                self.assertIsInstance(check["detail"], str)
                self.assertTrue(check["detail"])
        by_id = self.by_id(checks)
        self.assertEqual(by_id["runtime"]["label"], "运行方式")
        self.assertEqual(by_id["npcap"]["status"], "warn")
        self.assertEqual(by_id["scapy"]["status"], "ok")
        self.assertEqual(by_id["admin"]["status"], "info")
        self.assertEqual(by_id["logs"]["status"], "ok")
        self.assertEqual(by_id["config"]["status"], "info")
        self.assertEqual(by_id["inventory"]["status"], "info")

    def test_npcap_check_warn_when_uninstalled(self):
        checks = self.by_id(delivery_checks(self.cfg, system_root=self.windows, admin=False))
        self.assertEqual(checks["npcap"]["status"], "warn")
        self.assertEqual(checks["npcap"]["detail"], "未安装 Npcap：实时抓包不可用；离线分析/设备采集不受影响")

    def test_npcap_check_ok_when_installed(self):
        self.install_wpcap("System32")
        checks = self.by_id(delivery_checks(self.cfg, system_root=self.windows, admin=False))
        self.assertEqual(checks["npcap"]["status"], "ok")
        self.assertTrue(checks["npcap"]["detail"].startswith("已安装 Npcap"))

    def test_logs_check_creates_directory_and_removes_temp_file(self):
        self.assertFalse(self.logs.exists())
        checks = self.by_id(delivery_checks(self.cfg, system_root=self.windows, admin=False))
        self.assertEqual(checks["logs"]["status"], "ok")
        self.assertEqual(checks["logs"]["detail"], f"日志目录可写：{self.logs}")
        self.assertTrue(self.logs.is_dir())
        self.assertEqual(list(self.logs.iterdir()), [])

    def test_logs_check_warns_when_path_is_a_file(self):
        self.logs.write_bytes(b"not a directory")
        checks = self.by_id(delivery_checks(self.cfg, system_root=self.windows, admin=False))
        self.assertEqual(checks["logs"]["status"], "warn")
        self.assertIn("日志目录不可写", checks["logs"]["detail"])
        self.assertIn(str(self.logs), checks["logs"]["detail"])

    def test_config_check_toggles_with_file_presence(self):
        checks = self.by_id(delivery_checks(self.cfg, system_root=self.windows, admin=False))
        self.assertEqual(checks["config"]["status"], "info")
        self.assertEqual(checks["config"]["detail"], "尚未生成配置（将使用默认值）")
        self.config_file.parent.mkdir(parents=True, exist_ok=True)
        self.config_file.write_text("{}", encoding="utf-8")
        checks = self.by_id(delivery_checks(self.cfg, system_root=self.windows, admin=False))
        self.assertEqual(checks["config"]["status"], "info")
        self.assertEqual(checks["config"]["detail"], f"已保存配置：{self.config_file}")

    def test_inventory_check_toggles_with_file_presence(self):
        checks = self.by_id(delivery_checks(self.cfg, system_root=self.windows, admin=False))
        self.assertEqual(checks["inventory"]["status"], "info")
        self.assertEqual(checks["inventory"]["detail"], "未配置设备清单（可选；可复制 inventory.example.json）")
        self.inventory.write_text("{}", encoding="utf-8")
        checks = self.by_id(delivery_checks(self.cfg, system_root=self.windows, admin=False))
        self.assertEqual(checks["inventory"]["status"], "ok")
        self.assertEqual(checks["inventory"]["detail"], f"设备清单：{self.inventory}")

    def test_default_cfg_paths_resolve_under_workspace(self):
        checks = self.by_id(delivery_checks(None, system_root=self.windows, admin=False))
        default_logs = self.tmp / "netops" / "logs"
        self.assertEqual(checks["logs"]["status"], "ok")
        self.assertEqual(checks["logs"]["detail"], f"日志目录可写：{default_logs}")
        self.assertTrue(default_logs.is_dir())
        self.assertEqual(list(default_logs.iterdir()), [])
        self.assertEqual(checks["inventory"]["status"], "info")
        self.assertEqual(checks["inventory"]["detail"], "未配置设备清单（可选；可复制 inventory.example.json）")

    def test_cfg_without_paths_uses_defaults(self):
        checks = self.by_id(delivery_checks({}, system_root=self.windows, admin=False))
        self.assertIn("netops", checks["logs"]["detail"])
        self.assertTrue((self.tmp / "netops" / "logs").is_dir())

    def test_admin_override_true_and_false(self):
        with mock.patch.object(delivery, "is_admin", side_effect=AssertionError("override should win")):
            yes = self.by_id(delivery_checks(self.cfg, system_root=self.windows, admin=True))["admin"]
            no = self.by_id(delivery_checks(self.cfg, system_root=self.windows, admin=False))["admin"]
        self.assertEqual(yes["status"], "info")
        self.assertIn("管理员权限", yes["detail"])
        self.assertEqual(no["status"], "info")
        self.assertEqual(no["detail"], "非管理员：多数功能可用；Npcap 安装可能需要管理员权限")

    def test_admin_falls_back_to_is_admin(self):
        with mock.patch.object(delivery, "is_admin", return_value=True) as mocked:
            checks = self.by_id(delivery_checks(self.cfg, system_root=self.windows))["admin"]
        mocked.assert_called_once_with()
        self.assertIn("管理员权限", checks["detail"])
        with mock.patch.object(delivery, "is_admin", return_value=False):
            checks = self.by_id(delivery_checks(self.cfg, system_root=self.windows))["admin"]
        self.assertTrue(checks["detail"].startswith("非管理员"))

    def test_scapy_check_present_missing_and_error(self):
        with mock.patch.object(delivery.importlib.util, "find_spec", return_value=object()) as fs:
            ok = self.by_id(delivery_checks(self.cfg, system_root=self.windows, admin=False))["scapy"]
        fs.assert_called_with("scapy")
        self.assertEqual((ok["status"], ok["detail"]), ("ok", "scapy 可用（离线 pcap 分析）"))
        with mock.patch.object(delivery.importlib.util, "find_spec", return_value=None):
            missing = self.by_id(delivery_checks(self.cfg, system_root=self.windows, admin=False))["scapy"]
        self.assertEqual((missing["status"], missing["detail"]), ("warn", "scapy 不可用（离线抓包分析受限）"))
        with mock.patch.object(delivery.importlib.util, "find_spec", side_effect=ModuleNotFoundError("scapy")):
            broken = self.by_id(delivery_checks(self.cfg, system_root=self.windows, admin=False))["scapy"]
        self.assertEqual(broken["status"], "warn")

    def test_runtime_check_frozen_and_source(self):
        with mock.patch.object(sys, "frozen", True, create=True):
            frozen = self.by_id(delivery_checks(self.cfg, system_root=self.windows, admin=False))["runtime"]
        self.assertEqual(frozen["status"], "ok")
        self.assertIn("打包版", frozen["detail"])
        with mock.patch.object(sys, "frozen", False, create=True):
            source = self.by_id(delivery_checks(self.cfg, system_root=self.windows, admin=False))["runtime"]
        self.assertEqual(source["status"], "info")
        self.assertIn("源码", source["detail"])
        self.assertIn(sys.version.split()[0], source["detail"])


class ChecksTextTests(unittest.TestCase):
    def test_checks_text_uses_symbols_and_fullwidth_colon(self):
        checks = [
            {"id": "a", "label": "甲", "status": "ok", "detail": "好"},
            {"id": "b", "label": "乙", "status": "warn", "detail": "注意"},
            {"id": "c", "label": "丙", "status": "info", "detail": "提示"},
        ]
        expected = "  [✓] 甲：好\n  [!] 乙：注意\n  [i] 丙：提示"
        self.assertEqual(checks_text(checks), expected)
        self.assertEqual(checks_text(checks), checks_text(checks))

    def test_checks_text_empty_and_unknown_status(self):
        self.assertEqual(checks_text([]), "")
        self.assertEqual(checks_text(None), "")
        text = checks_text([{"id": "x", "label": "X", "status": "weird", "detail": "d"}])
        self.assertEqual(text, "  [?] X：d")


class EnvironmentReportTests(DeliveryTestCase):
    NOW = datetime.datetime(2026, 12, 20, 12, 30, 0)

    def test_report_shape_serializable_and_embedded(self):
        self.install_wpcap("System32")
        with mock.patch.object(sys, "frozen", False, create=True), mock.patch.object(
            delivery.importlib.util, "find_spec", return_value=object()
        ):
            report = environment_report(self.cfg, system_root=self.windows, admin=True, now=self.NOW)
        self.assertEqual(report["schema"], SCHEMA)
        self.assertEqual(report["schema"], "netops.delivery.v1")
        self.assertEqual(
            set(report),
            {"schema", "generated", "version", "frozen", "python", "npcap", "checks", "text"},
        )
        self.assertEqual(report["generated"], self.NOW.isoformat(timespec="seconds"))
        self.assertEqual(report["version"], netops.__version__)
        self.assertFalse(report["frozen"])
        self.assertEqual(report["python"], sys.version.split()[0])
        self.assertEqual(report["npcap"], detect_npcap(self.windows))
        self.assertTrue(report["npcap"]["installed"])
        self.assertEqual(report["checks"], delivery_checks(self.cfg, system_root=self.windows, admin=True))
        self.assertEqual(report["text"], checks_text(report["checks"]))
        by_id = self.by_id(report["checks"])
        self.assertEqual(by_id["npcap"]["status"], "ok")
        self.assertIn("已安装 Npcap", report["text"])
        self.assertEqual(json.loads(json.dumps(report, ensure_ascii=False)), report)

    def test_report_frozen_flag_uses_is_frozen(self):
        with mock.patch.object(sys, "frozen", True, create=True), mock.patch.object(
            delivery.importlib.util, "find_spec", return_value=object()
        ):
            report = environment_report(
                self.cfg,
                system_root=self.windows,
                admin=False,
                now=datetime.datetime(2026, 12, 20, 8, 0, 0, tzinfo=datetime.timezone.utc),
            )
        self.assertTrue(report["frozen"])
        self.assertEqual(report["generated"], "2026-12-20T08:00:00+00:00")
        self.assertIn("打包版", self.by_id(report["checks"])["runtime"]["detail"])

    def test_report_default_now_is_timezone_aware_iso(self):
        before = datetime.datetime.now().astimezone().replace(microsecond=0)
        with mock.patch.object(delivery.importlib.util, "find_spec", return_value=object()):
            report = environment_report(self.cfg, system_root=self.windows, admin=False)
        after = datetime.datetime.now().astimezone().replace(microsecond=0) + datetime.timedelta(seconds=1)
        generated = datetime.datetime.fromisoformat(report["generated"])
        self.assertIsNotNone(generated.tzinfo)
        self.assertGreaterEqual(generated, before)
        self.assertLessEqual(generated, after)


if __name__ == "__main__":
    unittest.main()
