# -*- coding: utf-8 -*-
"""Tests for SNMP override flags on collect/online-batch (CLI + apply path)."""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from netops import cli
from netops.collect.online_batch import _collector_hint, analyze_inventory

PACKAGE = Path(__file__).resolve().parents[1]
TABLE = PACKAGE / "action_codes.json"
FIXTURES = Path(__file__).resolve().parent / "fixtures"
_HEALTHY_EV = json.loads((FIXTURES / "device_healthy.json").read_text(encoding="utf-8"))


class SnmpCliFlagTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name)
        self.logs = self.tmp / "logs"
        self.inv = self.tmp / "inventory.json"
        self.inv.write_text(json.dumps({"devices": [
            {"name": "SW1", "host": "192.0.2.10", "user": "ro"},
            {"name": "SW2", "host": "192.0.2.20", "protocol": "snmp", "snmp_community": "c0mm"},
        ]}), encoding="utf-8")
        self.cfg_file = self.tmp / "cfg.json"
        self.cfg_file.write_text(json.dumps({"paths": {
            "logs_dir": str(self.logs),
            "action_codes": str(TABLE),
            "inventory": str(self.inv),
        }}), encoding="utf-8")

    def _run(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(["--config", str(self.cfg_file), *argv])
        return rc, out.getvalue(), err.getvalue()

    def test_collect_snmp_flags_are_merged_into_selected_device(self):
        seen = {}

        def fake_snmp(dev, cfg):
            seen.update(dev)
            return {"kind": "snmp", "device": dev.get("name")}

        argv = ["collect", "--device", "--snmp", "--device-index", "2",
                "--snmp-version", "3", "--snmp-port", "1161", "--snmp-timeout", "1.5",
                "--snmp-retries", "0", "--snmp-bulk-size", "8",
                "--snmp-v3-user", "alice", "--snmp-v3-auth-protocol", "sha256",
                "--snmp-v3-auth-password", "authpass", "--snmp-v3-priv-protocol", "aes128",
                "--snmp-v3-priv-password", "privpass", "--snmp-v3-context", "ctx"]
        with mock.patch("netops.collect.snmp.collect_snmp", side_effect=fake_snmp):
            rc, out, err = self._run(*argv)
        self.assertEqual(rc, 0, err)
        self.assertEqual(seen.get("name"), "SW2")
        self.assertEqual(seen.get("snmp_version"), "3")
        self.assertEqual(seen.get("snmp_port"), 1161)
        self.assertEqual(seen.get("snmp_timeout"), 1.5)
        self.assertEqual(seen.get("snmp_retries"), 0)
        self.assertEqual(seen.get("snmp_bulk_size"), 8)
        self.assertEqual(seen.get("snmp_v3_user"), "alice")
        self.assertEqual(seen.get("snmp_v3_auth_protocol"), "sha256")
        self.assertEqual(seen.get("snmp_v3_auth_password"), "authpass")
        self.assertEqual(seen.get("snmp_v3_priv_protocol"), "aes128")
        self.assertEqual(seen.get("snmp_v3_priv_password"), "privpass")
        self.assertEqual(seen.get("snmp_v3_context"), "ctx")
        self.assertEqual(seen.get("snmp_community"), "c0mm")
        self.assertEqual(json.loads(out)["device"]["kind"], "snmp")

    def test_collect_without_snmp_flags_keeps_device_unchanged(self):
        seen = {}

        def fake_snmp(dev, cfg):
            seen.update(dev)
            return {"kind": "snmp"}

        with mock.patch("netops.collect.snmp.collect_snmp", side_effect=fake_snmp):
            rc, _out, err = self._run("collect", "--device", "--snmp")
        self.assertEqual(rc, 0, err)
        self.assertNotIn("snmp_version", seen)
        self.assertNotIn("snmp_v3_user", seen)

    def test_online_batch_forwards_snmp_overrides(self):
        captured = {}

        def fake_analyze(*args, **kwargs):
            captured.update(kwargs)
            return {"summary": {"failed": 0}, "timed_out": 0, "cancelled": 0,
                    "items": [], "hard_timed_out": 0, "per_device_timed_out": 0}

        with mock.patch("netops.collect.online_batch.analyze_inventory", side_effect=fake_analyze):
            rc, _out, err = self._run("online-batch", "--workers", "1",
                                      "--snmp-version", "3", "--snmp-v3-user", "bob",
                                      "--snmp-bulk-size", "4")
        self.assertEqual(rc, 0, err)
        ov = captured.get("snmp_overrides")
        self.assertEqual(ov, {"snmp_version": "3", "snmp_bulk_size": 4, "snmp_v3_user": "bob"})

    def test_analyze_inventory_merges_overrides_over_inventory_fields(self):
        self.inv.write_text(json.dumps({"devices": [
            {"name": "SW1", "host": "192.0.2.10", "user": "ro", "snmp_version": "2c",
             "snmp_bulk_size": 16},
        ]}), encoding="utf-8")
        seen = []

        def collect(dev, cfg):
            seen.append(dict(dev))
            ev = json.loads(json.dumps(_HEALTHY_EV))
            ev.setdefault("meta", {})["device"] = dev["name"]
            return ev

        res = analyze_inventory(
            {"paths": {"action_codes": str(TABLE), "logs_dir": str(self.logs),
                       "inventory": str(self.inv)}},
            workers=1,
            snmp_overrides={"snmp_version": "3", "snmp_bulk_size": 8, "snmp_v3_user": "bob"},
            collect_fn=collect,
        )
        self.assertEqual(res["items"][0]["ok"], True)
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0].get("snmp_version"), "3")
        self.assertEqual(seen[0].get("snmp_bulk_size"), 8)
        self.assertEqual(seen[0].get("snmp_v3_user"), "bob")
        self.assertEqual(seen[0].get("user"), "ro")


class SnmpV3CollectorHintTests(unittest.TestCase):
    def test_v3_entries_route_to_snmp_without_a_community(self):
        self.assertEqual(_collector_hint({"host": "192.0.2.1", "snmp_version": "3", "user": "bob"}), "snmp")
        self.assertEqual(_collector_hint({"host": "192.0.2.1", "protocol": "snmpv3"}), "snmp")
        self.assertEqual(_collector_hint({"host": "192.0.2.1", "snmp_v3_user": "bob"}), "snmp")
        self.assertEqual(_collector_hint({"host": "192.0.2.1", "user": "ro"}), "ssh")
        self.assertEqual(_collector_hint({"host": "192.0.2.1", "protocol": "ssh", "snmp_version": "3"}), "ssh")


if __name__ == "__main__":

    unittest.main()
