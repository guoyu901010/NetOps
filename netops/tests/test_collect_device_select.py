# -*- coding: utf-8 -*-
"""Tests for `collect --device-index/--device-name` inventory device selection."""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from netops import cli

PACKAGE = Path(__file__).resolve().parents[1]
TABLE = PACKAGE / "action_codes.json"


class CollectDeviceSelectTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name)
        self.logs = self.tmp / "logs"
        self.inv = self.tmp / "inventory.json"
        self.cfg_file = self.tmp / "cfg.json"
        self.cfg_file.write_text(json.dumps({"paths": {
            "logs_dir": str(self.logs),
            "action_codes": str(TABLE),
            "inventory": str(self.inv),
        }}), encoding="utf-8")
        self.calls = []
        self._write_inventory([
            {"name": "SW1", "host": "192.0.2.10", "user": "ro"},
            {"name": "SW2", "host": "192.0.2.20", "user": "ro", "protocol": "snmp"},
            {"name": "SW3", "host": "192.0.2.30", "user": "ro"},
        ])

    def _write_inventory(self, devices):
        self.inv.write_text(json.dumps({"devices": devices}, ensure_ascii=False),
                            encoding="utf-8")

    def _ssh(self, dev, cfg):
        self.calls.append(("ssh", dev["name"], dev["host"]))
        return {"kind": "ssh", "device": dev["name"], "host": dev["host"]}

    def _snmp(self, dev, cfg):
        self.calls.append(("snmp", dev["name"], dev["host"]))
        return {"kind": "snmp", "device": dev["name"], "host": dev["host"]}

    def _run(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(["--config", str(self.cfg_file), *argv])
        return rc, out.getvalue(), err.getvalue()

    def _run_exit(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as ctx:
                cli.main(["--config", str(self.cfg_file), *argv])
        return ctx.exception.code, out.getvalue(), err.getvalue()

    def _patch(self):
        return (mock.patch("netops.collect.device.collect_online", side_effect=self._ssh),
                mock.patch("netops.collect.snmp.collect_snmp", side_effect=self._snmp))

    def test_default_still_selects_first_device_via_ssh(self):
        ssh_patch, snmp_patch = self._patch()
        with ssh_patch, snmp_patch:
            rc, out, err = self._run("collect", "--device")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.calls, [("ssh", "SW1", "192.0.2.10")])
        bundle = json.loads(out)
        self.assertEqual(bundle["device"]["device"], "SW1")
        self.assertNotIn("device_error", bundle)

    def test_default_snmp_selects_first_device(self):
        ssh_patch, snmp_patch = self._patch()
        with ssh_patch, snmp_patch:
            rc, out, err = self._run("collect", "--device", "--snmp")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.calls, [("snmp", "SW1", "192.0.2.10")])
        self.assertEqual(json.loads(out)["device"]["kind"], "snmp")

    def test_device_index_selects_by_one_based_position(self):
        self._write_inventory([
            {"name": "A", "host": "192.0.2.1"},
            {"name": "B", "host": "192.0.2.2"},
            {"name": "C", "host": "192.0.2.3"},
        ])
        ssh_patch, snmp_patch = self._patch()
        with ssh_patch, snmp_patch:
            rc, out, err = self._run("collect", "--device", "--device-index", "2")
            self.assertEqual(rc, 0, err)
            self.assertEqual(json.loads(out)["device"]["device"], "B")
            rc, out, err = self._run("collect", "--device", "--device-index", "3")
            self.assertEqual(rc, 0, err)
            self.assertEqual(json.loads(out)["device"]["device"], "C")
        self.assertEqual(self.calls, [("ssh", "B", "192.0.2.2"), ("ssh", "C", "192.0.2.3")])

    def test_device_index_applies_to_snmp(self):
        ssh_patch, snmp_patch = self._patch()
        with ssh_patch, snmp_patch:
            rc, out, err = self._run("collect", "--device", "--snmp", "--device-index", "2")
            self.assertEqual(rc, 0, err)
            self.assertEqual(json.loads(out)["device"]["device"], "SW2")
            rc, out, err = self._run("collect", "--device", "--snmp", "--device-index", "3")
            self.assertEqual(rc, 0, err)
            self.assertEqual(json.loads(out)["device"]["device"], "SW3")
        self.assertEqual(self.calls, [("snmp", "SW2", "192.0.2.20"), ("snmp", "SW3", "192.0.2.30")])

    def test_device_name_matches_exact_name_or_host(self):
        ssh_patch, snmp_patch = self._patch()
        with ssh_patch, snmp_patch:
            rc, out, err = self._run("collect", "--device", "--device-name", "SW2")
            self.assertEqual(rc, 0, err)
            self.assertEqual(json.loads(out)["device"]["device"], "SW2")
            rc, out, err = self._run("collect", "--device", "--device-name", "192.0.2.30")
            self.assertEqual(rc, 0, err)
            self.assertEqual(json.loads(out)["device"]["device"], "SW3")
            rc, out, err = self._run("collect", "--device", "--snmp",
                                     "--device-name", "192.0.2.20")
            self.assertEqual(rc, 0, err)
            self.assertEqual(json.loads(out)["device"]["device"], "SW2")
        self.assertEqual(self.calls, [
            ("ssh", "SW2", "192.0.2.20"),
            ("ssh", "SW3", "192.0.2.30"),
            ("snmp", "SW2", "192.0.2.20"),
        ])

    def test_device_name_not_found_errors_without_collecting(self):
        ssh_patch, snmp_patch = self._patch()
        with ssh_patch, snmp_patch:
            for name in ("NOPE", "SW", "sw1", "192.0.2.99"):
                with self.subTest(name=name):
                    rc, out, err = self._run("collect", "--device", "--device-name", name)
                    self.assertEqual(rc, 1)
                    self.assertEqual(out, "")
                    self.assertIn("error:", err)
                    self.assertIn("未找到设备", err)
                    self.assertIn("--device-name", err)
                    self.assertNotIn("Traceback", err)
        self.assertEqual(self.calls, [])

    def test_device_index_out_of_range_errors_without_collecting(self):
        ssh_patch, snmp_patch = self._patch()
        with ssh_patch, snmp_patch:
            for index in ("4", "99"):
                with self.subTest(index=index):
                    rc, out, err = self._run("collect", "--device",
                                              "--device-index", index)
                    self.assertEqual(rc, 1)
                    self.assertEqual(out, "")
                    self.assertIn("--device-index", err)
                    self.assertIn("超出范围", err)
                    self.assertIn("3", err)
                    self.assertNotIn("Traceback", err)
        self.assertEqual(self.calls, [])

    def test_non_positive_or_non_integer_index_is_argparse_error(self):
        for bad in ("0", "-1", "abc"):
            with self.subTest(bad=bad):
                code, out, err = self._run_exit("collect", "--device", "--device-index", bad)
                self.assertEqual(code, 2)
                self.assertIn("--device-index", err)
                self.assertNotIn("Traceback", err)
        self.assertEqual(self.calls, [])

    def test_index_and_name_together_are_rejected(self):
        code, out, err = self._run_exit(
            "collect", "--device", "--device-index", "1", "--device-name", "SW1")
        self.assertEqual(code, 2)
        self.assertIn("--device-index", err)
        self.assertIn("--device-name", err)
        self.assertIn("not allowed with argument", err)
        self.assertEqual(self.calls, [])
        # Defensive check for direct handler/helper calls bypassing argparse.
        with self.assertRaises(ValueError) as cm:
            cli._select_inventory_device(
                [{"name": "A", "host": "h"}], index=1, name="A")
        self.assertIn("不能同时", str(cm.exception))

    def test_single_device_and_top_level_list_inventory_shapes(self):
        ssh_patch, snmp_patch = self._patch()
        with ssh_patch, snmp_patch:
            self.inv.write_text(json.dumps({"name": "ONLY", "host": "192.0.2.50"}),
                                encoding="utf-8")
            rc, out, err = self._run("collect", "--device")
            self.assertEqual(rc, 0, err)
            self.assertEqual(json.loads(out)["device"]["device"], "ONLY")
            self.inv.write_text(json.dumps([
                {"name": "L1", "host": "192.0.2.61"},
                {"name": "L2", "host": "192.0.2.62"},
            ]), encoding="utf-8")
            rc, out, err = self._run("collect", "--device", "--device-index", "2")
            self.assertEqual(rc, 0, err)
            self.assertEqual(json.loads(out)["device"]["device"], "L2")
            rc, out, err = self._run("collect", "--device", "--device-name", "L1")
            self.assertEqual(rc, 0, err)
            self.assertEqual(json.loads(out)["device"]["device"], "L1")
        self.assertEqual([c[1] for c in self.calls], ["ONLY", "L2", "L1"])

    def test_selection_also_applies_when_device_flag_is_implicit(self):
        with mock.patch("netops.collect.endpoint.collect", return_value={"ok": True}), \
                mock.patch("netops.collect.device.collect_online", side_effect=self._ssh), \
                mock.patch("netops.collect.snmp.collect_snmp", side_effect=self._snmp):
            rc, out, err = self._run("collect", "--device-index", "2")
            self.assertEqual(rc, 0, err)
            bundle = json.loads(out)
            self.assertEqual(bundle["device"]["device"], "SW2")
            rc, out, err = self._run("collect", "--all", "--device-name", "SW3")
            self.assertEqual(rc, 0, err)
            self.assertEqual(json.loads(out)["device"]["device"], "SW3")
        self.assertEqual([c[1] for c in self.calls], ["SW2", "SW3"])

    def test_help_documents_selection_and_selected_snmp_device(self):
        parser = cli.build_parser()
        subparsers = next(
            action for action in parser._actions
            if isinstance(action, argparse._SubParsersAction))
        help_text = subparsers.choices["collect"].format_help()
        self.assertIn("--device-index", help_text)
        self.assertIn("--device-name", help_text)
        self.assertIn("selected inventory device via SNMP", help_text)
        self.assertNotIn("first inventory device", help_text)
        args = parser.parse_args(["collect", "--device-index", "2"])
        self.assertEqual(args.device_index, 2)
        self.assertIsNone(args.device_name)
        args = parser.parse_args(["collect", "--device-name", "SW1"])
        self.assertEqual(args.device_name, "SW1")
        self.assertIsNone(args.device_index)

    def test_missing_inventory_error_unchanged(self):
        self.inv.unlink()
        ssh_patch, snmp_patch = self._patch()
        with ssh_patch, snmp_patch:
            rc, out, err = self._run("collect", "--device", "--device-index", "1")
        self.assertEqual(rc, 1)
        bundle = json.loads(out)
        self.assertIn("device_error", bundle)
        self.assertIn("设备清单不存在", bundle["device_error"])
        self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
