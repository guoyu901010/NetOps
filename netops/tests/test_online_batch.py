"""Tests for netops.collect.online_batch: inventory, concurrency, dispatch.

No real network / SSH / SNMP is used: collectors are injected or patched.
"""
from __future__ import annotations

import copy
import json
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from unittest import mock

from netops.collect import online_batch as ob
from netops.collect.online_batch import (
    SCHEMA,
    analyze_inventory,
    collect_online_many,
    load_inventory,
)

PACKAGE = Path(__file__).resolve().parents[1]
TABLE = PACKAGE / "action_codes.json"
VC = Path(__file__).resolve().parent / "fixtures" / "vendor_configs"


def _cfg(inventory: str | Path) -> dict:
    inv = Path(inventory)
    return {
        "device": {"ssh_timeout_s": 12},
        "paths": {
            "action_codes": str(TABLE),
            "inventory": str(inv),
            "logs_dir": str(inv.parent / "logs"),
        },
    }


def _write_json(path: Path, obj: object) -> Path:
    path.write_text(json.dumps(obj, ensure_ascii=False), encoding="utf-8")
    return path


def _dev_evidence(*, device: str = "SW1", host: str = "192.0.2.10",
                  vendor: str = "huawei_vrp", vendor_label: str = "华为 VRP",
                  port_down: bool = False, collector: str | None = None,
                  **extra: object) -> dict:
    """Minimal device-evidence.v1 accepted by the real decide/analysis code."""
    meta = {
        "device": device,
        "version": "V200R019",
        "vendor": vendor,
        "vendor_label": vendor_label,
        "source": f"ssh:ro@{host}:22",
        "mode": "online",
        "ts": "2026-12-20T12:00:00+08:00",
        "mutated": False,
        "commands": [],
    }
    if collector:
        meta["collector"] = collector
    ev = {
        "schema": "netops.device-evidence.v1",
        "meta": meta,
        "vlans": [10],
        "vlan_details": {},
        "interfaces": {
            "GigabitEthernet0/0/1": {
                "name": "GigabitEthernet0/0/1",
                "kind": "physical",
                "link_type": "trunk" if port_down else "access",
                "pvid": 10,
                "allow_pass": [],
                "stp": None,
                "shutdown": False,
                "ip": None,
            }
        },
        "interface_brief": [
            {
                "name": "GigabitEthernet0/0/1",
                "phy": "down" if port_down else "up",
                "protocol": "down" if port_down else "up",
                "in_errors": 0,
                "out_errors": 0,
            }
        ],
        "stp": {"mode": "stp", "disabled_ports": []},
        "routing": {
            "default_routes": [],
            "static_routes": [],
            "dynamic_protocols": [],
            "has_default_route": False,
        },
        "security": {"bpdu_guard": True},
        "errors": [],
    }
    ev.update(extra)
    return ev


class _TmpCase(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name)
        self.cfg = _cfg(self.tmp / "inventory.json")

    def _devs(self, n: int = 2, **extra: object) -> list[dict]:
        return [
            dict({"name": f"D{i + 1}", "host": f"192.0.2.{i + 1}", "user": "ro"}, **extra)
            for i in range(n)
        ]


class LoadInventoryTests(_TmpCase):
    def test_devices_wrapper_normalizes_name_and_host(self):
        raw = {"devices": [
            {"name": "SW1", "host": "192.0.2.1", "port": 22, "user": "ro", "vendor": "huawei_vrp"},
            {"host": "192.0.2.2"},
            {"host": 12345},
            {"name": "   ", "host": ""},
        ]}
        path = _write_json(self.tmp / "inventory.json", raw)
        devs = load_inventory(None, path)
        self.assertEqual(len(devs), 4)
        self.assertEqual(devs[0], raw["devices"][0])
        self.assertEqual(devs[1]["name"], "192.0.2.2")
        self.assertEqual(devs[2]["name"], "12345")
        self.assertEqual(devs[2]["host"], "12345")
        self.assertIsInstance(devs[2]["host"], str)
        self.assertEqual(devs[3]["name"], "device-4")
        self.assertEqual(devs[3]["host"], "")
        self.assertTrue(all(isinstance(d["host"], str) for d in devs))

    def test_single_device_object(self):
        payload = {"name": "R1", "host": "198.51.100.1", "user": "ro"}
        path = _write_json(self.tmp / "single.json", payload)
        devs = load_inventory(inventory_path=path)
        self.assertEqual(devs, [payload])

    def test_single_device_object_gets_name_fallback(self):
        path = _write_json(self.tmp / "single2.json", {"host": "198.51.100.2"})
        devs = load_inventory(None, path)
        self.assertEqual(len(devs), 1)
        self.assertEqual(devs[0]["name"], "198.51.100.2")

    def test_top_level_list_is_accepted(self):
        path = _write_json(self.tmp / "list.json", [
            {"host": "10.0.0.1"},
            {"name": "X", "host": "10.0.0.2", "user": "ro"},
        ])
        devs = load_inventory(None, path)
        self.assertEqual([d["name"] for d in devs], ["10.0.0.1", "X"])

    def test_default_path_from_cfg(self):
        path = _write_json(self.tmp / "inv-from-cfg.json",
                           {"devices": [{"name": "C1", "host": "192.0.2.9"}]})
        devs = load_inventory({"paths": {"inventory": str(path)}})
        self.assertEqual([d["name"] for d in devs], ["C1"])

    def test_explicit_path_overrides_cfg(self):
        cfg_path = _write_json(self.tmp / "a.json",
                               {"devices": [{"name": "FROM-CFG", "host": "10.0.0.1"}]})
        explicit = _write_json(self.tmp / "b.json",
                               {"devices": [{"name": "FROM-ARG", "host": "10.0.0.2"}]})
        devs = load_inventory({"paths": {"inventory": str(cfg_path)}}, explicit)
        self.assertEqual([d["name"] for d in devs], ["FROM-ARG"])

    def test_default_path_without_cfg_is_netops_inventory_json(self):
        path = _write_json(self.tmp / "default-inv.json",
                           {"devices": [{"name": "D", "host": "10.0.0.3"}]})
        real_resolve = ob.resolve_path

        def fake_resolve(rel):
            if str(rel) == "netops/inventory.json":
                return path
            return real_resolve(rel)

        with mock.patch.object(ob, "resolve_path", side_effect=fake_resolve) as rp:
            devs = load_inventory()
        self.assertEqual([d["name"] for d in devs], ["D"])
        rp.assert_any_call("netops/inventory.json")

    def test_missing_file_raises_file_not_found_with_chinese_message(self):
        missing = self.tmp / "no-such-inventory.json"
        with self.assertRaises(FileNotFoundError) as cm:
            load_inventory(None, missing)
        msg = str(cm.exception)
        self.assertIn("设备清单", msg)
        self.assertIn("未找到", msg)
        self.assertIn(str(missing), msg)

    def test_empty_file_raises_value_error(self):
        path = self.tmp / "empty.json"
        path.write_text("   \n", encoding="utf-8")
        with self.assertRaises(ValueError) as cm:
            load_inventory(None, path)
        self.assertIn("为空", str(cm.exception))

    def test_empty_devices_list_raises_value_error(self):
        path = _write_json(self.tmp / "empty-list.json", {"devices": []})
        with self.assertRaises(ValueError) as cm:
            load_inventory(None, path)
        self.assertIn("为空", str(cm.exception))

    def test_empty_single_dict_and_comment_only_raise(self):
        for i, payload in enumerate([{}, {"_comment": "only a comment"}]):
            with self.subTest(payload=payload):
                path = _write_json(self.tmp / f"empty-single-{i}.json", payload)
                with self.assertRaises(ValueError) as cm:
                    load_inventory(None, path)
                self.assertIn("为空", str(cm.exception))

    def test_invalid_json_raises_value_error(self):
        path = self.tmp / "bad.json"
        path.write_text("{not valid json", encoding="utf-8")
        with self.assertRaises(ValueError) as cm:
            load_inventory(None, path)
        self.assertIn("JSON", str(cm.exception))

    def test_invalid_shapes_raise_value_error(self):
        payloads = [
            '"text"',
            "42",
            '{"devices": "not-a-list"}',
            '{"devices": [1, 2]}',
            '[{"host": "ok"}, "oops"]',
        ]
        for i, raw in enumerate(payloads):
            with self.subTest(raw=raw):
                path = self.tmp / f"bad-shape-{i}.json"
                path.write_text(raw, encoding="utf-8")
                with self.assertRaises(ValueError) as cm:
                    load_inventory(None, path)
                self.assertIn("设备清单", str(cm.exception))

    def test_returns_independent_copies(self):
        path = _write_json(self.tmp / "copies.json",
                           {"devices": [{"name": "SW1", "host": "192.0.2.1"}]})
        first = load_inventory(None, path)
        first[0]["name"] = "MUTATED"
        first[0]["extra"] = {"nested": 1}
        second = load_inventory(None, path)
        self.assertEqual(second[0], {"name": "SW1", "host": "192.0.2.1"})


class CollectOnlineManyTests(_TmpCase):
    def test_empty_devices_returns_empty_summary(self):
        collect_fn = mock.Mock(side_effect=AssertionError("collect_fn must not run"))
        decide_fn = mock.Mock(side_effect=AssertionError("decide_fn must not run"))
        with mock.patch.object(ob, "ThreadPoolExecutor") as ex:
            res = collect_online_many([], self.cfg, collect_fn=collect_fn, decide_fn=decide_fn)
        ex.assert_not_called()
        collect_fn.assert_not_called()
        decide_fn.assert_not_called()
        self.assertEqual(res["schema"], SCHEMA)
        self.assertEqual(res["schema"], "netops.online-batch.v1")
        self.assertEqual(res["inventory"], "")
        self.assertEqual(res["items"], [])
        self.assertEqual(res["summary"], {
            "total": 0, "ok": 0, "failed": 0, "healthy": 0, "faults": 0, "by_diagnosis": {},
        })
        self.assertIsNotNone(datetime.fromisoformat(res["ts"]).tzinfo)

    def test_ts_comes_from_audit_now_iso(self):
        with mock.patch("netops.audit.now_iso", return_value="2026-12-20T20:00:00+08:00"):
            res = collect_online_many([], self.cfg)
        self.assertEqual(res["ts"], "2026-12-20T20:00:00+08:00")

    def test_healthy_success_item_fields_end_to_end(self):
        ev = _dev_evidence(device="SW1", host="192.0.2.10",
                           vendor="huawei_vrp", vendor_label="华为 VRP")
        dev = {"name": "SW1", "host": "192.0.2.10", "port": 22, "user": "ro",
               "vendor": "huawei_vrp"}
        res = collect_online_many([dev], self.cfg, collect_fn=lambda d, c: ev)
        self.assertEqual(res["summary"], {
            "total": 1, "ok": 1, "failed": 0, "healthy": 1, "faults": 0,
            "by_diagnosis": {"正常": 1},
        })
        item = res["items"][0]
        self.assertEqual(set(item), {
            "file", "name", "host", "port", "ok", "collector", "device", "vendor",
            "vendor_label", "diagnosis", "confidence", "action", "advice", "summary",
            "problems", "compliance", "overview", "decision", "evidence",
        })
        self.assertEqual(item["file"], "SW1")
        self.assertEqual(item["name"], "SW1")
        self.assertEqual(item["host"], "192.0.2.10")
        self.assertEqual(item["port"], 22)
        self.assertIs(item["ok"], True)
        self.assertEqual(item["collector"], "ssh")
        self.assertEqual(item["device"], "SW1")
        self.assertEqual(item["vendor"], "huawei_vrp")
        self.assertEqual(item["vendor_label"], "华为 VRP")
        self.assertEqual(item["diagnosis"], "正常")
        self.assertEqual(item["confidence"], "high")
        self.assertEqual(item["action"], "ACT_NOOP")
        self.assertIsInstance(item["advice"], list)
        self.assertIn("SW1", item["summary"])
        self.assertIn("综合诊断结论：正常。", item["summary"])
        self.assertEqual(item["problems"], [])
        self.assertEqual(item["compliance"], [])
        self.assertIsInstance(item["overview"], dict)
        self.assertIn("设备 / 厂家", item["overview"])
        self.assertIn("SW1", item["overview"]["设备 / 厂家"])
        self.assertEqual(item["decision"]["diagnosis"], "正常")
        self.assertEqual(item["decision"]["action"], "ACT_NOOP")
        self.assertIs(item["evidence"], ev)

    def test_port_down_item_end_to_end(self):
        ev = _dev_evidence(device="SW2", host="192.0.2.11", port_down=True,
                           vendor="h3c_comware", vendor_label="H3C Comware")
        dev = {"name": "SW2", "host": "192.0.2.11", "user": "ro", "vendor": "h3c_comware"}
        res = collect_online_many([dev], self.cfg, collect_fn=lambda d, c: ev)
        item = res["items"][0]
        self.assertTrue(item["ok"])
        self.assertEqual(item["diagnosis"], "设备端口 Down")
        self.assertEqual(item["confidence"], "high")
        self.assertEqual(item["action"], "ACT_PORT_RECOVER")
        self.assertIn("设备端口 Down", item["summary"])
        self.assertIn("设备端口 Down", [p["item"] for p in item["problems"]])
        self.assertEqual(item["compliance"], [])
        self.assertEqual(res["summary"], {
            "total": 1, "ok": 1, "failed": 0, "healthy": 0, "faults": 1,
            "by_diagnosis": {"设备端口 Down": 1},
        })

    def test_real_fixture_file_with_default_decide(self):
        from netops.collect.device import collect_from_file
        dev = {"name": "R-EDGE-01", "host": "192.0.2.30", "port": 22, "user": "ro",
               "vendor": "cisco_ios"}
        res = collect_online_many(
            [dev], self.cfg,
            collect_fn=lambda d, c: collect_from_file(VC / "cisco_router.txt"),
        )
        self.assertEqual(res["summary"]["ok"], 1)
        item = res["items"][0]
        self.assertTrue(item["ok"])
        self.assertEqual(item["device"], "R-EDGE-01")
        self.assertEqual(item["vendor"], "cisco_ios")
        self.assertEqual(item["vendor_label"], "思科 IOS/IOS-XE")
        self.assertEqual(item["diagnosis"], "正常")
        self.assertEqual(item["action"], "ACT_NOOP")
        self.assertIn("R-EDGE-01", item["summary"])
        self.assertIsInstance(item["overview"], dict)
        self.assertIn("设备 / 厂家", item["overview"])
        self.assertEqual(item["decision"]["diagnosis"], "正常")
        self.assertEqual(item["evidence"]["schema"], "netops.device-evidence.v1")

    def test_failure_item_fields_and_isolation(self):
        def collect(dev, cfg):
            if dev["name"] == "BAD":
                raise RuntimeError("连接超时")
            return _dev_evidence(device=dev["name"], host=dev["host"])

        devices = [
            {"name": "OK1", "host": "192.0.2.1", "user": "ro"},
            {"name": "BAD", "host": "192.0.2.2", "user": "ro", "vendor": "h3c_comware"},
            {"name": "OK2", "host": "192.0.2.3", "user": "ro"},
        ]
        res = collect_online_many(devices, self.cfg, workers=2, collect_fn=collect)
        self.assertEqual([it["name"] for it in res["items"]], ["OK1", "BAD", "OK2"])
        self.assertEqual([it["ok"] for it in res["items"]], [True, False, True])
        bad = res["items"][1]
        self.assertEqual(set(bad), {
            "file", "name", "host", "device", "vendor", "vendor_label", "ok", "error",
            "diagnosis", "confidence", "action", "advice", "summary", "problems",
            "compliance", "overview", "decision", "evidence",
        })
        self.assertEqual(bad["error"], "RuntimeError: 连接超时")
        self.assertEqual(bad["file"], "BAD")
        self.assertEqual(bad["name"], "BAD")
        self.assertEqual(bad["host"], "192.0.2.2")
        self.assertEqual(bad["device"], "BAD")
        self.assertEqual(bad["vendor"], "h3c_comware")
        self.assertEqual(bad["vendor_label"], "h3c_comware")
        self.assertIs(bad["ok"], False)
        self.assertEqual(bad["diagnosis"], "采集失败")
        self.assertEqual(bad["confidence"], "")
        self.assertIsNone(bad["action"])
        self.assertEqual(bad["advice"], [])
        self.assertEqual(bad["summary"], "采集失败：RuntimeError: 连接超时")
        self.assertEqual(bad["problems"], [
            {"severity": "error", "item": "采集失败", "detail": "RuntimeError: 连接超时"},
        ])
        self.assertEqual(bad["compliance"], [])
        self.assertEqual(bad["overview"], {})
        self.assertIsNone(bad["decision"])
        self.assertIsNone(bad["evidence"])
        self.assertEqual(res["summary"], {
            "total": 3, "ok": 2, "failed": 1, "healthy": 2, "faults": 1,
            "by_diagnosis": {"正常": 2, "采集失败": 1},
        })

    def test_failure_from_decide_fn_is_isolated(self):
        def bad_decide(ev, table_path=None):
            raise ValueError("决策炸了")

        res = collect_online_many(
            self._devs(1), self.cfg,
            collect_fn=lambda d, c: _dev_evidence(device=d["name"], host=d["host"]),
            decide_fn=bad_decide,
        )
        item = res["items"][0]
        self.assertFalse(item["ok"])
        self.assertEqual(item["error"], "ValueError: 决策炸了")
        self.assertEqual(item["diagnosis"], "采集失败")
        self.assertEqual(item["summary"], "采集失败：ValueError: 决策炸了")
        self.assertEqual(res["summary"]["failed"], 1)

    def test_non_dict_evidence_becomes_failure_item(self):
        res = collect_online_many(
            self._devs(1), self.cfg,
            collect_fn=lambda d, c: None,
        )
        item = res["items"][0]
        self.assertFalse(item["ok"])
        self.assertEqual(item["diagnosis"], "采集失败")
        self.assertIn("AttributeError", item["error"])
        self.assertIsNone(item["evidence"])

    def test_order_preserved_with_out_of_order_completion(self):
        b_done = threading.Event()
        completed: list[str] = []
        lock = threading.Lock()

        def collect(dev, cfg):
            if dev["name"] in ("A", "C"):
                self.assertTrue(b_done.wait(5), "B should complete first under concurrency")
                if dev["name"] == "C":
                    time.sleep(0.02)
            with lock:
                completed.append(dev["name"])
            if dev["name"] == "B":
                b_done.set()
            return _dev_evidence(device=dev["name"], host=dev["host"])

        devices = [
            {"name": "A", "host": "192.0.2.1", "user": "ro"},
            {"name": "B", "host": "192.0.2.2", "user": "ro"},
            {"name": "C", "host": "192.0.2.3", "user": "ro"},
        ]
        res = collect_online_many(devices, self.cfg, workers=3, collect_fn=collect)
        self.assertEqual([it["name"] for it in res["items"]], ["A", "B", "C"])
        self.assertEqual(completed[0], "B")
        self.assertEqual(set(completed[1:]), {"A", "C"})
        self.assertTrue(all(it["ok"] for it in res["items"]))

    def test_concurrency_max_active_is_bounded_by_workers(self):
        lock = threading.Lock()
        state = {"active": 0, "max": 0}

        def collect(dev, cfg):
            with lock:
                state["active"] += 1
                state["max"] = max(state["max"], state["active"])
            time.sleep(0.08)
            with lock:
                state["active"] -= 1
            return _dev_evidence(device=dev["name"], host=dev["host"])

        devices = [{"name": f"D{i}", "host": f"192.0.2.{i + 1}", "user": "ro"}
                   for i in range(8)]
        res = collect_online_many(devices, self.cfg, workers=3, collect_fn=collect)
        self.assertGreater(state["max"], 1)
        self.assertLessEqual(state["max"], 3)
        self.assertEqual(len(res["items"]), 8)
        self.assertTrue(all(it["ok"] for it in res["items"]))

    def test_worker_count_is_clamped(self):
        real_executor = ThreadPoolExecutor

        def run(workers, ndev):
            captured = {}

            def recording_executor(*args, **kwargs):
                captured["max_workers"] = kwargs.get("max_workers", args[0] if args else None)
                return real_executor(*args, **kwargs)

            devices = self._devs(ndev)
            with mock.patch.object(ob, "ThreadPoolExecutor", side_effect=recording_executor):
                res = collect_online_many(
                    devices, self.cfg, workers=workers,
                    collect_fn=lambda d, c: _dev_evidence(device=d["name"], host=d["host"]),
                )
            self.assertEqual(len(res["items"]), ndev)
            return captured.get("max_workers")

        cases = [(3, 5, 3), (8, 2, 2), (1, 4, 1), (0, 2, 1), (-5, 2, 1), (4, 1, 1), ("bad", 2, 1)]
        for workers, ndev, expected in cases:
            with self.subTest(workers=workers, ndev=ndev):
                self.assertEqual(run(workers, ndev), expected)

    def test_timeout_override_is_visible_in_each_task_cfg_copy(self):
        seen: list[tuple[str, int, dict]] = []
        lock = threading.Lock()

        def collect(dev, cfg):
            with lock:
                seen.append((dev["name"], id(cfg), copy.deepcopy(cfg)))
            # Mutating the local copy must not leak into other tasks or the caller.
            cfg["device"]["ssh_timeout_s"] = 777
            cfg["device"]["mutated_by"] = dev["name"]
            return _dev_evidence(device=dev["name"], host=dev["host"])

        cfg = _cfg(self.tmp / "inventory.json")
        cfg["device"]["custom_flag"] = True
        before = copy.deepcopy(cfg)
        res = collect_online_many(self._devs(2), cfg, workers=2, timeout_s=2.5,
                                  collect_fn=collect)
        self.assertTrue(all(it["ok"] for it in res["items"]))
        self.assertEqual(len(seen), 2)
        self.assertEqual(len({sid for _, sid, _ in seen}), 2)
        for _name, _sid, snapshot in seen:
            self.assertEqual(snapshot["device"]["ssh_timeout_s"], 2.5)
            self.assertEqual(snapshot["device"]["snmp_timeout"], 2.5)
            self.assertTrue(snapshot["device"]["custom_flag"])
            self.assertEqual(snapshot["paths"], before["paths"])
        self.assertEqual(cfg, before)
        self.assertEqual(cfg["device"]["ssh_timeout_s"], 12)
        self.assertNotIn("snmp_timeout", cfg["device"])

    def test_timeout_zero_applies_and_none_keeps_cfg_copy(self):
        seen: list[tuple[int, dict]] = []
        lock = threading.Lock()

        def collect(dev, cfg):
            with lock:
                seen.append((id(cfg), copy.deepcopy(cfg)))
            return _dev_evidence(device=dev["name"], host=dev["host"])

        cfg = _cfg(self.tmp / "inventory.json")
        cfg["device"]["snmp_timeout"] = 3
        collect_online_many(self._devs(1), cfg, collect_fn=collect)
        self.assertEqual(len(seen), 1)
        self.assertNotEqual(seen[0][0], id(cfg))
        self.assertEqual(seen[0][1], cfg)
        self.assertEqual(seen[0][1]["device"]["snmp_timeout"], 3)
        collect_online_many(self._devs(1), cfg, timeout_s=0, collect_fn=collect)
        self.assertEqual(seen[1][1]["device"]["ssh_timeout_s"], 0)
        self.assertEqual(seen[1][1]["device"]["snmp_timeout"], 0)
        self.assertEqual(cfg["device"]["ssh_timeout_s"], 12)
        self.assertEqual(cfg["device"]["snmp_timeout"], 3)

    def test_dispatcher_selects_snmp_or_ssh(self):
        snmp_calls: list[str] = []
        ssh_calls: list[str] = []
        lock = threading.Lock()

        def fake_snmp(dev, cfg):
            with lock:
                snmp_calls.append(dev["name"])
            return _dev_evidence(device=dev["name"], host=dev["host"], collector="snmp")

        def fake_ssh(dev, cfg):
            with lock:
                ssh_calls.append(dev["name"])
            return _dev_evidence(device=dev["name"], host=dev["host"])

        devices = [
            {"name": "snmp-proto", "host": "192.0.2.1", "protocol": "snmp"},
            {"name": "snmp-collector", "host": "192.0.2.2", "collector": "SNMPv2C"},
            {"name": "snmp-v1", "host": "192.0.2.3", "protocol": "snmpv1"},
            {"name": "snmp-community", "host": "192.0.2.4", "snmp_community": "public"},
            {"name": "ssh-user", "host": "192.0.2.5", "user": "ro", "snmp_community": "public"},
            {"name": "ssh-plain", "host": "192.0.2.6"},
            {"name": "ssh-explicit", "host": "192.0.2.7", "protocol": "ssh", "snmp_community": "public"},
            {"name": "snmp-explicit-wins", "host": "192.0.2.8", "protocol": "snmp", "user": "ro"},
        ]
        with mock.patch.object(ob, "collect_snmp", side_effect=fake_snmp), \
                mock.patch.object(ob, "collect_online", side_effect=fake_ssh):
            res = collect_online_many(devices, self.cfg, workers=4)
        snmp_expected = {"snmp-proto", "snmp-collector", "snmp-v1",
                         "snmp-community", "snmp-explicit-wins"}
        ssh_expected = {"ssh-user", "ssh-plain", "ssh-explicit"}
        self.assertEqual(set(snmp_calls), snmp_expected)
        self.assertEqual(set(ssh_calls), ssh_expected)
        self.assertEqual(len(snmp_calls) + len(ssh_calls), len(devices))
        by_name = {it["name"]: it for it in res["items"]}
        self.assertEqual(set(by_name), snmp_expected | ssh_expected)
        for name in snmp_expected:
            self.assertEqual(by_name[name]["collector"], "snmp")
        for name in ssh_expected:
            self.assertEqual(by_name[name]["collector"], "ssh")
        self.assertTrue(all(it["ok"] for it in res["items"]))
        self.assertEqual(by_name["snmp-proto"]["port"], 161)
        self.assertEqual(by_name["ssh-plain"]["port"], 22)
        self.assertEqual(res["summary"]["by_diagnosis"], {"正常": 8})

    def test_lazy_ssh_import_resolves_at_call_time(self):
        with mock.patch("netops.collect.device.collect_online",
                        return_value=_dev_evidence(device="SW1")) as patched:
            res = collect_online_many(self._devs(1), self.cfg)
        patched.assert_called_once()
        args, kwargs = patched.call_args
        self.assertEqual(args[0]["name"], "D1")
        self.assertIsInstance(args[1], dict)
        self.assertEqual(kwargs, {})
        self.assertEqual(res["items"][0]["diagnosis"], "正常")
        self.assertEqual(res["items"][0]["collector"], "ssh")

    def test_lazy_snmp_import_resolves_at_call_time(self):
        try:
            import importlib
            snmp_mod = importlib.import_module("netops.collect.snmp")
            getattr(snmp_mod, "collect_snmp")
        except Exception as exc:  # teammate may still be writing netops/collect/snmp.py
            self.skipTest(f"netops.collect.snmp not importable yet: {exc}")
        with mock.patch.object(snmp_mod, "collect_snmp",
                               return_value=_dev_evidence(device="SNMP-SW", collector="snmp")) as patched:
            res = collect_online_many(
                [{"name": "SNMP-SW", "host": "192.0.2.20", "snmp_community": "public"}],
                self.cfg,
            )
        patched.assert_called_once()
        item = res["items"][0]
        self.assertTrue(item["ok"])
        self.assertEqual(item["collector"], "snmp")
        self.assertEqual(item["port"], 161)
        self.assertEqual(item["device"], "SNMP-SW")

    def test_custom_collect_fn_bypasses_dispatcher(self):
        with mock.patch.object(ob, "collect_snmp", side_effect=AssertionError("no snmp")), \
                mock.patch.object(ob, "collect_online", side_effect=AssertionError("no ssh")):
            res = collect_online_many(
                [{"name": "A", "host": "192.0.2.1", "protocol": "snmp"}], self.cfg,
                collect_fn=lambda d, c: _dev_evidence(device="A"),
            )
        item = res["items"][0]
        self.assertTrue(item["ok"])
        self.assertEqual(item["diagnosis"], "正常")
        # The hint still labels the collector (snmp -> default port 161).
        self.assertEqual(item["collector"], "snmp")
        self.assertEqual(item["port"], 161)

    def test_collector_label_follows_evidence_meta_collector(self):
        res = collect_online_many(
            [{"name": "S", "host": "192.0.2.1", "user": "ro"}], self.cfg,
            collect_fn=lambda d, c: _dev_evidence(device="S", host="h", collector="snmp"),
        )
        item = res["items"][0]
        self.assertEqual(item["collector"], "snmp")
        self.assertEqual(item["port"], 161)

    def test_port_defaults_and_overrides(self):
        devices = [
            {"name": "ssh-port", "host": "192.0.2.1", "user": "ro", "port": 2222},
            {"name": "ssh-default", "host": "192.0.2.2", "user": "ro"},
            {"name": "ssh-string-port", "host": "192.0.2.3", "user": "ro", "port": "2223"},
            {"name": "snmp-port", "host": "192.0.2.4", "protocol": "snmp", "snmp_port": 1161},
            {"name": "snmp-default", "host": "192.0.2.5", "snmp_community": "public"},
            {"name": "snmp-string-port", "host": "192.0.2.6", "protocol": "snmp", "snmp_port": "1162"},
            {"name": "snmp-port-fallback", "host": "192.0.2.7", "protocol": "snmp", "port": 1163},
        ]
        calls: list[str] = []
        lock = threading.Lock()

        def fake(dev, cfg):
            with lock:
                calls.append(dev["name"])
            return _dev_evidence(device=dev["name"], host=dev["host"])

        with mock.patch.object(ob, "collect_snmp", side_effect=fake), \
                mock.patch.object(ob, "collect_online", side_effect=fake):
            res = collect_online_many(devices, self.cfg, workers=4)
        by_name = {it["name"]: it for it in res["items"]}
        self.assertEqual(by_name["ssh-port"]["port"], 2222)
        self.assertEqual(by_name["ssh-default"]["port"], 22)
        self.assertEqual(by_name["ssh-string-port"]["port"], 2223)
        self.assertEqual(by_name["snmp-port"]["port"], 1161)
        self.assertEqual(by_name["snmp-default"]["port"], 161)
        self.assertEqual(by_name["snmp-string-port"]["port"], 1162)
        self.assertEqual(by_name["snmp-port-fallback"]["port"], 1163)
        self.assertEqual(by_name["snmp-default"]["collector"], "snmp")
        self.assertEqual(by_name["ssh-default"]["collector"], "ssh")
        self.assertTrue(all(it["ok"] for it in res["items"]))

    def test_decide_fn_spy_receives_table_path(self):
        from netops.decide import engine as engine_mod
        calls: list[object] = []
        lock = threading.Lock()

        def spy(evidence, table_path=None):
            with lock:
                calls.append(table_path)
            return engine_mod.decide(evidence, table_path=table_path)

        res = collect_online_many(
            self._devs(2), self.cfg,
            collect_fn=lambda d, c: _dev_evidence(device=d["name"], host=d["host"]),
            decide_fn=spy,
        )
        self.assertEqual(len(calls), 2)
        self.assertTrue(all(Path(tp) == TABLE for tp in calls))
        self.assertTrue(all(it["ok"] for it in res["items"]))
        calls.clear()
        res = collect_online_many(
            self._devs(1), self.cfg,
            collect_fn=lambda d, c: _dev_evidence(device=d["name"], host=d["host"]),
            decide_fn=spy, table_path="custom-table.json",
        )
        self.assertEqual(calls, ["custom-table.json"])
        self.assertTrue(res["items"][0]["ok"])

    def test_devices_input_is_not_mutated(self):
        devices = [
            {"host": "192.0.2.1"},
            {"name": "", "host": ""},
            {"name": "NAMED", "host": "192.0.2.3", "user": "ro"},
        ]
        before = copy.deepcopy(devices)
        seen: list[dict] = []

        def collect(dev, cfg):
            seen.append(dict(dev))
            dev["host"] = "MUTATED"
            dev["name"] = "MUTATED"
            return _dev_evidence(device="META-DEV", host="h")

        res = collect_online_many(devices, self.cfg, collect_fn=collect)
        self.assertEqual(devices, before)
        self.assertEqual([d["name"] for d in seen], ["192.0.2.1", "device-2", "NAMED"])
        self.assertEqual(seen[0]["host"], "192.0.2.1")
        items = res["items"]
        self.assertEqual([it["name"] for it in items], ["192.0.2.1", "device-2", "NAMED"])
        self.assertEqual(items[0]["file"], "192.0.2.1")
        self.assertEqual(items[0]["host"], "192.0.2.1")
        self.assertEqual(items[1]["file"], "device-2")
        self.assertEqual(items[1]["host"], "")
        self.assertEqual(items[0]["device"], "META-DEV")
        self.assertEqual(items[2]["device"], "META-DEV")

    def test_non_dict_device_entry_becomes_failure_item(self):
        res = collect_online_many(
            [{"name": "OK", "host": "192.0.2.1", "user": "ro"}, "garbage"], self.cfg,
            collect_fn=lambda d, c: _dev_evidence(device=d["name"], host=d["host"]),
        )
        items = res["items"]
        self.assertTrue(items[0]["ok"])
        self.assertFalse(items[1]["ok"])
        self.assertEqual(items[1]["name"], "device-2")
        self.assertEqual(items[1]["host"], "")
        self.assertEqual(items[1]["file"], "device-2")
        self.assertEqual(items[1]["device"], "device-2")
        self.assertIn("必须是对象", items[1]["error"])
        self.assertEqual(items[1]["diagnosis"], "采集失败")
        self.assertEqual(res["summary"], {
            "total": 2, "ok": 1, "failed": 1, "healthy": 1, "faults": 1,
            "by_diagnosis": {"正常": 1, "采集失败": 1},
        })

    def test_missing_cfg_paths_falls_back_to_default_action_table(self):
        for cfg in ({}, {"paths": {}}):
            with self.subTest(cfg=cfg):
                res = collect_online_many(
                    [{"name": "SW1", "host": "192.0.2.1", "user": "ro"}], cfg,
                    collect_fn=lambda d, c: _dev_evidence(device="SW1"),
                )
                item = res["items"][0]
                self.assertTrue(item["ok"])
                self.assertEqual(item["diagnosis"], "正常")
                self.assertEqual(item["action"], "ACT_NOOP")


class AnalyzeInventoryTests(_TmpCase):
    def test_analyze_inventory_end_to_end(self):
        inv = _write_json(self.tmp / "inventory.json", {"devices": [
            {"name": "SW1", "host": "192.0.2.1", "user": "ro", "vendor": "huawei_vrp"},
            {"name": "SW2", "host": "192.0.2.2", "user": "ro", "vendor": "h3c_comware"},
        ]})
        cfg = _cfg(inv)
        before = copy.deepcopy(cfg)
        seen_timeouts: list[tuple[float, float]] = []
        lock = threading.Lock()

        def collect(dev, c):
            with lock:
                seen_timeouts.append((c["device"]["ssh_timeout_s"], c["device"]["snmp_timeout"]))
            return _dev_evidence(device=dev["name"], host=dev["host"],
                                 port_down=(dev["name"] == "SW2"),
                                 vendor=dev.get("vendor"), vendor_label=dev.get("vendor"))

        res = analyze_inventory(cfg, workers=2, timeout_s=4.0, collect_fn=collect)
        self.assertEqual(res["schema"], SCHEMA)
        self.assertEqual(res["inventory"], str(inv))
        self.assertEqual([it["name"] for it in res["items"]], ["SW1", "SW2"])
        self.assertEqual(res["summary"], {
            "total": 2, "ok": 2, "failed": 0, "healthy": 1, "faults": 1,
            "by_diagnosis": {"正常": 1, "设备端口 Down": 1},
        })
        self.assertEqual(sorted(seen_timeouts), [(4.0, 4.0), (4.0, 4.0)])
        self.assertEqual(cfg, before)
        self.assertFalse((self.tmp / "logs").exists())
        self.assertEqual(sorted(p.name for p in self.tmp.iterdir()), ["inventory.json"])

    def test_explicit_path_overrides_cfg(self):
        inv = _write_json(self.tmp / "actual.json", {"devices": [
            {"name": "A", "host": "192.0.2.1", "user": "ro"},
        ]})
        cfg = _cfg(self.tmp / "missing-default.json")
        res = analyze_inventory(
            cfg, inv,
            collect_fn=lambda d, c: _dev_evidence(device=d["name"], host=d["host"]),
        )
        self.assertEqual(res["inventory"], str(inv))
        self.assertEqual([it["name"] for it in res["items"]], ["A"])
        self.assertEqual(res["summary"]["ok"], 1)

    def test_missing_inventory_raises_file_not_found(self):
        missing = self.tmp / "nope.json"
        with self.assertRaises(FileNotFoundError) as cm:
            analyze_inventory(_cfg(missing), collect_fn=lambda d, c: _dev_evidence())
        self.assertIn("设备清单", str(cm.exception))

    def test_invalid_inventory_raises_value_error(self):
        path = self.tmp / "bad.json"
        path.write_text("{broken", encoding="utf-8")
        with self.assertRaises(ValueError):
            analyze_inventory(_cfg(path), collect_fn=lambda d, c: _dev_evidence())

    def test_empty_inventory_raises_value_error(self):
        path = _write_json(self.tmp / "empty.json", {"devices": []})
        with self.assertRaises(ValueError) as cm:
            analyze_inventory(_cfg(path), collect_fn=lambda d, c: _dev_evidence())
        self.assertIn("为空", str(cm.exception))

    def test_does_not_write_incidents_or_audit(self):
        inv = _write_json(self.tmp / "inventory.json", {"devices": [
            {"name": "SW1", "host": "192.0.2.1", "user": "ro"},
        ]})
        before = {p.relative_to(self.tmp) for p in self.tmp.rglob("*")}
        res = analyze_inventory(
            _cfg(inv), collect_fn=lambda d, c: _dev_evidence(device=d["name"], host=d["host"]),
        )
        after = {p.relative_to(self.tmp) for p in self.tmp.rglob("*")}
        self.assertEqual(before, after)
        self.assertEqual(res["summary"]["ok"], 1)
        self.assertFalse((self.tmp / "logs").exists())


class HardTimeoutTests(_TmpCase):
    """True batch wall-clock bound: hung collectors must not block the caller."""

    def test_hard_timeout_marks_unfinished_devices_and_returns_promptly(self):
        release = threading.Event()

        def collect(dev, cfg):
            if dev["name"] == "FAST":
                return _dev_evidence(device="FAST", host=dev["host"])
            release.wait(30)
            return _dev_evidence(device=dev["name"], host=dev["host"])

        devices = [
            {"name": "HANG1", "host": "192.0.2.1", "user": "ro"},
            {"name": "FAST", "host": "192.0.2.2", "user": "ro"},
            {"name": "HANG2", "host": "192.0.2.3", "user": "ro"},
        ]
        events: list[tuple] = []
        t0 = time.monotonic()
        try:
            res = collect_online_many(
                devices, self.cfg, workers=2, hard_timeout_s=0.5,
                progress_cb=lambda d, t, i: events.append((d, t, i)),
                collect_fn=collect,
            )
        finally:
            release.set()
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 5.0, "hard timeout must not wait for hung collectors")
        self.assertEqual([it["name"] for it in res["items"]], ["HANG1", "FAST", "HANG2"])
        self.assertEqual([it["ok"] for it in res["items"]], [False, True, False])
        self.assertEqual([bool(it.get("timed_out")) for it in res["items"]],
                         [True, False, True])
        self.assertEqual(res["hard_timeout_s"], 0.5)
        self.assertEqual(res["timed_out"], 2)
        self.assertEqual(res["cancelled"], 0)
        hang = res["items"][0]
        self.assertEqual(hang["diagnosis"], "采集失败")
        self.assertIn("BatchTimeoutError", hang["error"])
        self.assertIn("批次硬超时", hang["error"])
        self.assertIn("0.5", hang["error"])
        self.assertEqual(hang["summary"], f"采集失败：{hang['error']}")
        self.assertEqual(hang["problems"], [{
            "severity": "error", "item": "采集失败", "detail": hang["error"],
        }])
        self.assertEqual(hang["file"], "HANG1")
        self.assertEqual(hang["host"], "192.0.2.1")
        self.assertNotIn("cancelled", hang)
        self.assertIsNone(hang["decision"])
        self.assertIsNone(hang["evidence"])
        self.assertEqual(res["summary"], {
            "total": 3, "ok": 1, "failed": 2, "healthy": 1, "faults": 2,
            "by_diagnosis": {"采集失败": 2, "正常": 1},
        })
        # progress: leading (0,total,None) + one event per device, last done == total
        self.assertEqual(len(events), 4)
        self.assertEqual(events[0], (0, 3, None))
        self.assertEqual([e[0] for e in events[1:]], [1, 2, 3])
        self.assertTrue(all(e[1] == 3 for e in events))
        self.assertEqual({id(e[2]) for e in events[1:]}, {id(it) for it in res["items"]})

    def test_all_hung_devices_time_out_in_input_order(self):
        release = threading.Event()
        calls: list[str] = []
        lock = threading.Lock()

        def collect(dev, cfg):
            with lock:
                calls.append(dev["name"])
            release.wait(30)
            return _dev_evidence(device=dev["name"], host=dev["host"])

        t0 = time.monotonic()
        try:
            res = collect_online_many(self._devs(4), self.cfg, workers=2,
                                      hard_timeout_s=0.25, collect_fn=collect)
        finally:
            release.set()
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 4.0)
        self.assertEqual([it["name"] for it in res["items"]], ["D1", "D2", "D3", "D4"])
        self.assertTrue(all(it["ok"] is False for it in res["items"]))
        self.assertTrue(all(it.get("timed_out") is True for it in res["items"]))
        self.assertEqual(res["timed_out"], 4)
        self.assertEqual(res["summary"]["ok"], 0)
        self.assertEqual(res["summary"]["failed"], 4)
        self.assertEqual(res["summary"]["by_diagnosis"], {"采集失败": 4})
        self.assertLessEqual(len(calls), 2, "at most one collection per worker may start")

    def test_invalid_hard_timeout_raises_value_error(self):
        must_not_run = mock.Mock(side_effect=AssertionError("collector must not run"))
        for bad in (0, -1, -0.5, "abc", float("nan"), float("inf")):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError) as cm:
                    collect_online_many(self._devs(1), self.cfg, hard_timeout_s=bad,
                                        collect_fn=must_not_run)
                self.assertIn("hard_timeout_s", str(cm.exception))
        must_not_run.assert_not_called()
        inv = _write_json(self.tmp / "inventory.json",
                          {"devices": [{"name": "A", "host": "192.0.2.1"}]})
        with self.assertRaises(ValueError):
            analyze_inventory(_cfg(inv), hard_timeout_s=0,
                              collect_fn=lambda d, c: _dev_evidence())

    def test_hard_timeout_does_not_change_soft_timeout_semantics(self):
        seen: list[float] = []

        def collect(dev, cfg):
            seen.append(cfg["device"]["ssh_timeout_s"])
            return _dev_evidence(device=dev["name"], host=dev["host"])

        res = collect_online_many(self._devs(1), self.cfg, timeout_s=1.25,
                                  hard_timeout_s=5.0, collect_fn=collect)
        self.assertEqual(seen, [1.25])
        self.assertEqual(res["hard_timeout_s"], 5.0)
        self.assertEqual(res["timed_out"], 0)
        self.assertTrue(res["items"][0]["ok"])


class CancellationProgressTests(_TmpCase):
    """cancel_event / cancel_cb, cancelled placeholders and progress callbacks."""

    def test_cancel_event_set_before_start_skips_collectors(self):
        cancel = threading.Event()
        cancel.set()
        calls: list[str] = []
        events: list[tuple] = []

        def collect(dev, cfg):
            calls.append(dev["name"])
            return _dev_evidence(device=dev["name"], host=dev["host"])

        res = collect_online_many(
            self._devs(3), self.cfg, workers=2, cancel_event=cancel,
            progress_cb=lambda d, t, i: events.append((d, t, i)),
            collect_fn=collect,
        )
        self.assertEqual(calls, [])
        self.assertEqual([it["name"] for it in res["items"]], ["D1", "D2", "D3"])
        self.assertTrue(all(it["ok"] is False for it in res["items"]))
        self.assertTrue(all(it.get("cancelled") is True for it in res["items"]))
        self.assertTrue(all("timed_out" not in it for it in res["items"]))
        self.assertEqual([it["diagnosis"] for it in res["items"]], ["采集失败"] * 3)
        for item in res["items"]:
            self.assertIn("BatchCancelledError", item["error"])
            self.assertIn("已取消", item["error"])
            self.assertTrue(item["summary"].startswith("采集失败："))
            self.assertIsNone(item["evidence"])
        self.assertEqual(res["cancelled"], 3)
        self.assertEqual(res["timed_out"], 0)
        self.assertIsNone(res["hard_timeout_s"])
        self.assertEqual(res["summary"], {
            "total": 3, "ok": 0, "failed": 3, "healthy": 0, "faults": 3,
            "by_diagnosis": {"采集失败": 3},
        })
        self.assertEqual(len(events), 4)
        self.assertEqual(events[0], (0, 3, None))
        self.assertEqual([e[0] for e in events[1:]], [1, 2, 3])
        self.assertEqual({id(e[2]) for e in events[1:]}, {id(it) for it in res["items"]})

    def test_cancel_from_progress_callback_marks_rest_cancelled(self):
        cancel = threading.Event()
        calls: list[str] = []

        def collect(dev, cfg):
            calls.append(dev["name"])
            if dev["name"] != "D1":
                # Slow enough that the scheduler has already handled D1 and the
                # cancellation callback before this device could finish.
                time.sleep(0.15)
            return _dev_evidence(device=dev["name"], host=dev["host"])

        def progress(done, total, item):
            if done == 1:
                cancel.set()

        res = collect_online_many(self._devs(4), self.cfg, workers=1,
                                  cancel_event=cancel, progress_cb=progress,
                                  collect_fn=collect)
        # D1 finished before the cancel; at most D2 (already handed to the single
        # worker) may have started, and it is still reported as cancelled.
        self.assertEqual(calls[0], "D1")
        self.assertLessEqual(set(calls), {"D1", "D2"})
        self.assertEqual([it["name"] for it in res["items"]], ["D1", "D2", "D3", "D4"])
        self.assertEqual([it["ok"] for it in res["items"]], [True, False, False, False])
        self.assertEqual([bool(it.get("cancelled")) for it in res["items"]],
                         [False, True, True, True])
        self.assertEqual(res["cancelled"], 3)
        self.assertEqual(res["timed_out"], 0)
        self.assertEqual(res["summary"], {
            "total": 4, "ok": 1, "failed": 3, "healthy": 1, "faults": 3,
            "by_diagnosis": {"正常": 1, "采集失败": 3},
        })

    def test_cancel_event_from_another_thread_stops_waiting_for_hung_task(self):
        release = threading.Event()
        entered = threading.Event()
        cancel = threading.Event()
        calls: list[str] = []

        def collect(dev, cfg):
            calls.append(dev["name"])
            entered.set()
            release.wait(30)
            return _dev_evidence(device=dev["name"], host=dev["host"])

        def press_cancel():
            if entered.wait(5):
                time.sleep(0.05)
                cancel.set()

        threading.Thread(target=press_cancel, daemon=True).start()
        t0 = time.monotonic()
        try:
            res = collect_online_many(self._devs(3), self.cfg, workers=1,
                                      cancel_event=cancel, collect_fn=collect)
        finally:
            release.set()
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 4.0, "cancel must return without waiting for hung collectors")
        self.assertEqual(calls, ["D1"])
        self.assertEqual([it["name"] for it in res["items"]], ["D1", "D2", "D3"])
        self.assertTrue(all(it["ok"] is False for it in res["items"]))
        self.assertTrue(all(it.get("cancelled") is True for it in res["items"]))
        self.assertEqual(res["cancelled"], 3)
        self.assertEqual(res["timed_out"], 0)
        self.assertEqual(res["summary"]["failed"], 3)
        self.assertEqual(res["summary"]["by_diagnosis"], {"采集失败": 3})

    def test_cancel_callback_is_checked_after_each_device(self):
        flag = threading.Event()
        completed: list[str] = []

        def collect(dev, cfg):
            completed.append(dev["name"])
            time.sleep(0.12)  # let the scheduler enter wait() before the flag flips
            flag.set()
            return _dev_evidence(device=dev["name"], host=dev["host"])

        res = collect_online_many(self._devs(3), self.cfg, workers=1,
                                  cancel_cb=flag.is_set, collect_fn=collect)
        self.assertEqual(completed, ["D1"])
        self.assertEqual([it["ok"] for it in res["items"]], [True, False, False])
        self.assertEqual([bool(it.get("cancelled")) for it in res["items"]],
                         [False, True, True])
        self.assertEqual(res["cancelled"], 2)
        self.assertEqual(res["summary"]["ok"], 1)
        self.assertEqual(res["summary"]["failed"], 2)

    def test_callable_cancel_event_is_supported(self):
        calls: list[str] = []
        res = collect_online_many(
            self._devs(2), self.cfg, cancel_event=lambda: True,
            collect_fn=lambda d, c: calls.append(d["name"]) or _dev_evidence(),
        )
        self.assertEqual(calls, [])
        self.assertEqual(res["cancelled"], 2)
        self.assertTrue(all(it.get("cancelled") is True for it in res["items"]))

    def test_progress_callback_events_cover_every_device(self):
        events: list[tuple] = []
        res = collect_online_many(
            self._devs(3), self.cfg, workers=3,
            progress_cb=lambda d, t, i: events.append((d, t, i)),
            collect_fn=lambda d, c: _dev_evidence(device=d["name"], host=d["host"]),
        )
        self.assertEqual(len(events), 4)
        self.assertEqual(events[0], (0, 3, None))
        self.assertEqual([e[0] for e in events[1:]], [1, 2, 3])
        self.assertTrue(all(e[1] == 3 for e in events))
        self.assertTrue(all(e[2] is not None for e in events[1:]))
        self.assertEqual({id(e[2]) for e in events[1:]}, {id(it) for it in res["items"]})

    def test_progress_callback_exception_does_not_break_batch(self):
        def bad_progress(done, total, item):
            raise RuntimeError("ui boom")

        res = collect_online_many(
            self._devs(2), self.cfg, workers=2, progress_cb=bad_progress,
            collect_fn=lambda d, c: _dev_evidence(device=d["name"], host=d["host"]),
        )
        self.assertTrue(all(it["ok"] for it in res["items"]))
        self.assertEqual(res["summary"]["ok"], 2)

    def test_analyze_inventory_passes_hard_timeout_cancel_and_progress(self):
        inv = _write_json(self.tmp / "inventory.json", {"devices": [
            {"name": "HANG", "host": "192.0.2.1", "user": "ro"},
        ]})
        release = threading.Event()
        events: list[tuple] = []
        cancel = threading.Event()
        t0 = time.monotonic()
        try:
            res = analyze_inventory(
                _cfg(inv), hard_timeout_s=0.3, workers=1, cancel_event=cancel,
                progress_cb=lambda d, t, i: events.append((d, t, i)),
                collect_fn=lambda d, c: release.wait(30) or _dev_evidence(),
            )
        finally:
            release.set()
        self.assertLess(time.monotonic() - t0, 4.0)
        self.assertEqual(res["inventory"], str(inv))
        self.assertEqual(res["hard_timeout_s"], 0.3)
        self.assertEqual(res["timed_out"], 1)
        self.assertEqual(res["summary"]["failed"], 1)
        self.assertEqual(events[0], (0, 1, None))
        self.assertEqual(events[-1][0], 1)
        self.assertEqual(events[-1][2]["name"], "HANG")



if __name__ == "__main__":
    unittest.main()
