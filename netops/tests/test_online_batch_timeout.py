# -*- coding: utf-8 -*-
"""Tests for the per-device wall-clock budget in online batch collection."""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from netops import cli
from netops.collect.online_batch import (
    BatchTimeoutError,
    DeviceTimeoutError,
    analyze_inventory,
    collect_online_many,
)

PACKAGE = Path(__file__).resolve().parents[1]
TABLE = PACKAGE / "action_codes.json"
FIXTURES = Path(__file__).resolve().parent / "fixtures"
_HEALTHY_EV = json.loads((FIXTURES / "device_healthy.json").read_text(encoding="utf-8"))


def _healthy_ev(device="SW1"):
    ev = json.loads(json.dumps(_HEALTHY_EV))
    meta = ev.setdefault("meta", {})
    meta["device"] = device
    return ev


def _cfg(inventory):
    inv = Path(inventory)
    return {
        "device": {"ssh_timeout_s": 12},
        "paths": {
            "action_codes": str(TABLE),
            "inventory": str(inv),
            "logs_dir": str(inv.parent / "logs"),
        },
    }


class _TmpCase(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name)
        self.cfg = _cfg(self.tmp / "inventory.json")

    def _devs(self, *names):
        return [{"name": name, "host": f"192.0.2.{i + 1}", "user": "ro"}
                for i, name in enumerate(names)]

    def _write_inventory(self, devices):
        path = self.tmp / "inventory.json"
        path.write_text(json.dumps({"devices": devices}, ensure_ascii=False), encoding="utf-8")
        return path


class PerDeviceTimeoutTests(_TmpCase):
    def test_slow_device_times_out_while_fast_devices_succeed(self):
        release = threading.Event()
        calls = []
        lock = threading.Lock()

        def collect(dev, cfg):
            with lock:
                calls.append(dev["name"])
            if dev["name"] == "HANG":
                release.wait(30)
                return _healthy_ev(dev["name"])
            if dev["name"] == "SLOW":
                time.sleep(0.05)
            return _healthy_ev(dev["name"])

        events = []
        devices = self._devs("FAST", "HANG", "SLOW")
        t0 = time.monotonic()
        try:
            res = collect_online_many(
                devices, self.cfg, workers=3, per_device_timeout_s=0.3,
                progress_cb=lambda d, t, i: events.append((d, t, i)),
                collect_fn=collect,
            )
        finally:
            release.set()
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 4.0, "per-device timeout must return without waiting for hung collectors")
        self.assertEqual([it["name"] for it in res["items"]], ["FAST", "HANG", "SLOW"])
        self.assertEqual([it["ok"] for it in res["items"]], [True, False, True])
        self.assertEqual([bool(it.get("timed_out")) for it in res["items"]],
                         [False, True, False])
        self.assertEqual(res["items"][0].get("timeout_scope"), None)
        self.assertEqual(res["items"][2].get("timeout_scope"), None)
        self.assertEqual(res["per_device_timeout_s"], 0.3)
        self.assertIsNone(res["hard_timeout_s"])
        self.assertEqual(res["timed_out"], 1)
        self.assertEqual(res["per_device_timed_out"], 1)
        self.assertEqual(res["hard_timed_out"], 0)
        self.assertEqual(res["cancelled"], 0)
        hang = res["items"][1]
        self.assertEqual(hang["timeout_scope"], "per_device")
        self.assertNotIn("cancelled", hang)
        self.assertEqual(hang["diagnosis"], "采集失败")
        self.assertIn("DeviceTimeoutError", hang["error"])
        self.assertIn("单设备超时", hang["error"])
        self.assertIn("per-device timeout", hang["error"])
        self.assertIn("0.3", hang["error"])
        self.assertEqual(hang["summary"], "采集失败：" + hang["error"])
        self.assertIsNone(hang["decision"])
        self.assertIsNone(hang["evidence"])
        self.assertEqual(res["summary"], {
            "total": 3, "ok": 2, "failed": 1, "healthy": 2, "faults": 1,
            "by_diagnosis": {"正常": 2, "采集失败": 1},
        })
        self.assertEqual(len(events), 4)
        self.assertEqual(events[0], (0, 3, None))
        self.assertEqual([e[0] for e in events[1:]], [1, 2, 3])
        self.assertTrue(all(e[1] == 3 for e in events))
        self.assertEqual({id(e[2]) for e in events[1:]}, {id(it) for it in res["items"]})
        self.assertEqual(calls[0], "FAST")

    def test_all_hung_devices_time_out_in_input_order_even_when_queued(self):
        release = threading.Event()
        calls = []
        lock = threading.Lock()

        def collect(dev, cfg):
            with lock:
                calls.append(dev["name"])
            release.wait(30)
            return _healthy_ev(dev["name"])

        t0 = time.monotonic()
        try:
            res = collect_online_many(
                self._devs("D1", "D2", "D3", "D4"), self.cfg, workers=2,
                per_device_timeout_s=0.25, collect_fn=collect,
            )
        finally:
            release.set()
        self.assertLess(time.monotonic() - t0, 4.0)
        self.assertEqual([it["name"] for it in res["items"]], ["D1", "D2", "D3", "D4"])
        self.assertTrue(all(it["ok"] is False for it in res["items"]))
        self.assertTrue(all(it.get("timed_out") is True for it in res["items"]))
        self.assertTrue(all(it.get("timeout_scope") == "per_device" for it in res["items"]))
        self.assertEqual(res["timed_out"], 4)
        self.assertEqual(res["per_device_timed_out"], 4)
        self.assertEqual(res["hard_timed_out"], 0)
        self.assertEqual(res["summary"]["failed"], 4)
        self.assertEqual(res["summary"]["by_diagnosis"], {"采集失败": 4})
        self.assertLessEqual(len(calls), 2, "at most one collection per worker may start")
        for item in res["items"]:
            self.assertIn("单设备超时", item["error"])
            self.assertNotIn("批次硬超时", item["error"])

    def test_per_device_budget_wins_when_it_is_earlier_than_hard_timeout(self):
        release = threading.Event()

        def collect(dev, cfg):
            release.wait(30)
            return _healthy_ev(dev["name"])

        t0 = time.monotonic()
        try:
            res = collect_online_many(
                self._devs("H1", "H2"), self.cfg, workers=2,
                per_device_timeout_s=0.2, hard_timeout_s=1.0, collect_fn=collect,
            )
        finally:
            release.set()
        self.assertLess(time.monotonic() - t0, 4.0)
        self.assertEqual(res["timed_out"], 2)
        self.assertEqual(res["per_device_timed_out"], 2)
        self.assertEqual(res["hard_timed_out"], 0)
        self.assertEqual(res["hard_timeout_s"], 1.0)
        self.assertEqual(res["per_device_timeout_s"], 0.2)
        for item in res["items"]:
            self.assertEqual(item["timeout_scope"], "per_device")
            self.assertIn("单设备超时", item["error"])
            self.assertNotIn("批次硬超时", item["error"])

    def test_hard_timeout_wins_when_it_is_earlier_than_per_device_timeout(self):
        release = threading.Event()

        def collect(dev, cfg):
            release.wait(30)
            return _healthy_ev(dev["name"])

        t0 = time.monotonic()
        try:
            res = collect_online_many(
                self._devs("H1", "H2"), self.cfg, workers=2,
                per_device_timeout_s=2.0, hard_timeout_s=0.25, collect_fn=collect,
            )
        finally:
            release.set()
        self.assertLess(time.monotonic() - t0, 4.0)
        self.assertEqual(res["timed_out"], 2)
        self.assertEqual(res["hard_timed_out"], 2)
        self.assertEqual(res["per_device_timed_out"], 0)
        for item in res["items"]:
            self.assertEqual(item["timeout_scope"], "batch")
            self.assertIn("BatchTimeoutError", item["error"])
            self.assertIn("批次硬超时", item["error"])
            self.assertNotIn("单设备超时", item["error"])
        self.assertTrue(issubclass(DeviceTimeoutError, BatchTimeoutError))

    def test_mixed_fast_slow_and_hung_with_both_budgets(self):
        release = threading.Event()

        def collect(dev, cfg):
            if dev["name"] == "HANG":
                release.wait(30)
            elif dev["name"] == "SLOW":
                time.sleep(0.05)
            return _healthy_ev(dev["name"])

        try:
            res = collect_online_many(
                self._devs("FAST", "SLOW", "HANG"), self.cfg, workers=3,
                per_device_timeout_s=0.3, hard_timeout_s=2.0, collect_fn=collect,
            )
        finally:
            release.set()
        self.assertEqual([it["ok"] for it in res["items"]], [True, True, False])
        self.assertEqual([bool(it.get("timed_out")) for it in res["items"]],
                         [False, False, True])
        self.assertEqual(res["items"][2]["timeout_scope"], "per_device")
        self.assertEqual(res["timed_out"], 1)
        self.assertEqual(res["per_device_timed_out"], 1)
        self.assertEqual(res["hard_timed_out"], 0)
        self.assertEqual(res["summary"]["ok"], 2)
        self.assertEqual(res["summary"]["failed"], 1)

    def test_soft_timeout_override_and_result_fields_are_unchanged(self):
        seen = []

        def collect(dev, cfg):
            seen.append(cfg["device"]["ssh_timeout_s"])
            return _healthy_ev(dev["name"])

        res = collect_online_many(
            self._devs("D1"), self.cfg, timeout_s=1.25, per_device_timeout_s=5.0,
            collect_fn=collect,
        )
        self.assertEqual(seen, [1.25])
        self.assertEqual(res["per_device_timeout_s"], 5.0)
        self.assertEqual(res["timed_out"], 0)
        self.assertEqual(res["per_device_timed_out"], 0)
        self.assertEqual(res["hard_timed_out"], 0)
        self.assertTrue(res["items"][0]["ok"])
        self.assertNotIn("timeout_scope", res["items"][0])

        empty = collect_online_many([], self.cfg, collect_fn=collect)
        self.assertIsNone(empty["per_device_timeout_s"])
        self.assertEqual(empty["per_device_timed_out"], 0)
        self.assertEqual(empty["hard_timed_out"], 0)
        self.assertEqual(empty["timed_out"], 0)

    def test_invalid_per_device_timeout_raises_value_error(self):
        must_not_run = mock.Mock(side_effect=AssertionError("collector must not run"))
        for bad in (0, -1, -0.5, "abc", float("nan"), float("inf")):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError) as cm:
                    collect_online_many(self._devs(1), self.cfg,
                                        per_device_timeout_s=bad,
                                        collect_fn=must_not_run)
                self.assertIn("per_device_timeout_s", str(cm.exception))
        must_not_run.assert_not_called()
        inv = self._write_inventory(self._devs("A"))
        with self.assertRaises(ValueError) as cm:
            analyze_inventory(_cfg(inv), per_device_timeout_s=0,
                              collect_fn=must_not_run)
        self.assertIn("per_device_timeout_s", str(cm.exception))
        must_not_run.assert_not_called()

    def test_analyze_inventory_passes_per_device_timeout(self):
        inv = self._write_inventory([
            {"name": "FAST", "host": "192.0.2.1", "user": "ro"},
            {"name": "HANG", "host": "192.0.2.2", "user": "ro"},
        ])
        release = threading.Event()
        events = []

        def collect(dev, cfg):
            if dev["name"] == "HANG":
                release.wait(30)
            return _healthy_ev(dev["name"])

        t0 = time.monotonic()
        try:
            res = analyze_inventory(
                _cfg(inv), workers=2, per_device_timeout_s=0.25,
                progress_cb=lambda d, t, i: events.append((d, t, i)),
                collect_fn=collect,
            )
        finally:
            release.set()
        self.assertLess(time.monotonic() - t0, 4.0)
        self.assertEqual(res["inventory"], str(inv))
        self.assertEqual(res["per_device_timeout_s"], 0.25)
        self.assertEqual(res["timed_out"], 1)
        self.assertEqual(res["per_device_timed_out"], 1)
        self.assertEqual(res["hard_timed_out"], 0)
        self.assertEqual(res["items"][0]["ok"], True)
        self.assertEqual(res["items"][1]["ok"], False)
        self.assertEqual(res["items"][1]["timeout_scope"], "per_device")
        self.assertIn("单设备超时", res["items"][1]["error"])
        self.assertEqual(events[0], (0, 2, None))
        self.assertEqual(events[-1][0], 2)
        self.assertEqual(events[-1][2]["name"], "HANG")


class OnlineBatchCliDeviceTimeoutTests(_TmpCase):
    def setUp(self):
        super().setUp()
        self.logs = self.tmp / "logs"
        self.cfg_file = self.tmp / "cfg.json"
        self.cfg_file.write_text(json.dumps({"paths": {
            "logs_dir": str(self.logs),
            "action_codes": str(TABLE),
            "inventory": str(self.tmp / "inventory.json"),
        }}), encoding="utf-8")

    def _run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(["--config", str(self.cfg_file), *argv])
        return rc, out.getvalue(), err.getvalue()

    def test_parser_accepts_device_timeout_and_alias(self):
        parser = cli.build_parser()
        self.assertEqual(parser.parse_args(["online-batch", "--device-timeout", "0.5"]).device_timeout, 0.5)
        self.assertEqual(parser.parse_args(["online-batch", "--per-device-timeout", "1.5"]).device_timeout, 1.5)
        self.assertIsNone(parser.parse_args(["online-batch"]).device_timeout)
        subparsers = next(
            action for action in parser._actions
            if isinstance(action, argparse._SubParsersAction))
        help_text = subparsers.choices["online-batch"].format_help()
        self.assertIn("--device-timeout", help_text)
        self.assertIn("--per-device-timeout", help_text)

    def test_cli_online_batch_device_timeout_marks_only_hung_device(self):
        self._write_inventory([
            {"name": "SW-OK", "host": "192.0.2.10", "user": "ro"},
            {"name": "SW-HANG", "host": "192.0.2.11", "user": "ro"},
        ])
        release = threading.Event()

        def hang_collect(dev, cfg):
            if dev["name"] == "SW-HANG":
                release.wait(30)
                raise AssertionError("collector should have been abandoned")
            return _healthy_ev(dev["name"])

        t0 = time.monotonic()
        try:
            with mock.patch("netops.collect.online_batch.collect_online", side_effect=hang_collect):
                rc, out, err = self._run_cli(
                    "online-batch", "--workers", "2", "--device-timeout", "0.3")
        finally:
            release.set()
        self.assertLess(time.monotonic() - t0, 4.0)
        self.assertEqual(rc, 1, err)
        res = json.loads(out)
        self.assertEqual(res["per_device_timeout_s"], 0.3)
        self.assertEqual(res["timed_out"], 1)
        self.assertEqual(res["per_device_timed_out"], 1)
        self.assertEqual(res["hard_timed_out"], 0)
        self.assertEqual([it["name"] for it in res["items"]], ["SW-OK", "SW-HANG"])
        self.assertEqual([it["ok"] for it in res["items"]], [True, False])
        self.assertEqual(res["items"][1]["timeout_scope"], "per_device")
        self.assertIn("单设备超时", res["items"][1]["error"])
        self.assertIn("单设备超时", err)
        self.assertIn("0.3", err)
        self.assertNotIn("批次硬超时", err)
        self.assertNotIn("Traceback", err)

    def test_cli_both_timeouts_earlier_batch_budget_wins(self):
        self._write_inventory([{"name": "SW-HANG", "host": "192.0.2.10", "user": "ro"}])
        release = threading.Event()

        def hang_collect(dev, cfg):
            release.wait(30)
            raise AssertionError("collector should have been abandoned")

        try:
            with mock.patch("netops.collect.online_batch.collect_online", side_effect=hang_collect):
                rc, out, err = self._run_cli(
                    "online-batch", "--workers", "1", "--hard-timeout", "0.2",
                    "--device-timeout", "3")
        finally:
            release.set()
        self.assertEqual(rc, 1, err)
        res = json.loads(out)
        self.assertEqual(res["hard_timed_out"], 1)
        self.assertEqual(res["per_device_timed_out"], 0)
        self.assertEqual(res["items"][0]["timeout_scope"], "batch")
        self.assertIn("硬超时", err)
        self.assertIn("批次硬超时", res["items"][0]["error"])

    def test_cli_invalid_device_timeout_errors_cleanly(self):
        self._write_inventory([{"name": "SW1", "host": "192.0.2.10", "user": "ro"}])
        for bad in ("0", "-1", "nan"):
            with self.subTest(bad=bad):
                rc, out, err = self._run_cli("online-batch", "--device-timeout", bad)
                self.assertEqual(rc, 1)
                self.assertEqual(out, "")
                self.assertIn("error:", err)
                self.assertIn("per_device_timeout_s", err)
                self.assertNotIn("Traceback", err)


if __name__ == "__main__":
    unittest.main()
