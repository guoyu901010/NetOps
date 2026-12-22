# -*- coding: utf-8 -*-
"""CLI tests for `netops netstat` (read-only connection / throughput snapshot)."""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from netops import cli


def _snap(ts=1700000000.0, *, stats=True):
    procs = [
        {"pid": 100, "process": "chrome.exe", "connections": 5, "establish": 4, "listen": 0},
        {"pid": 200, "process": "NetOps.exe", "connections": 1, "establish": 1, "listen": 0},
    ]
    if stats:
        procs[0].update({"bytes_in": 1000, "bytes_out": 500})
        procs[1].update({"bytes_in": 10, "bytes_out": 20})
    return {
        "ts": ts,
        "connections": [
            {"proto": "tcp", "local": "127.0.0.1:50000", "remote": "127.0.0.1:443",
             "state": "ESTABLISHED", "pid": 100, "process": "chrome.exe"},
            {"proto": "tcp6", "local": "[::1]:50001", "remote": "[::1]:8765",
             "state": "ESTABLISHED", "pid": 200, "process": "NetOps.exe"},
        ],
        "processes": procs,
        "system": {"bytes_in": 5000, "bytes_out": 4000, "time": ts} if stats else None,
        "stats_available": stats,
        "warnings": ["sample warning"] if not stats else [],
    }


class NetstatCliTests(unittest.TestCase):
    def _args(self, *argv):
        return cli.build_parser().parse_args(["netstat", *argv])

    def _run(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.cmd_netstat(self._args(*argv), {})
        return rc, out.getvalue(), err.getvalue()

    def test_single_snapshot_human_output(self):
        snap = _snap()
        with mock.patch("netops.netusage.snapshot", return_value=snap) as take:
            rc, out, err = self._run()
        self.assertEqual(rc, 0, err)
        take.assert_called_once_with(top=10)
        self.assertIn("TCP 连接快照", out)
        self.assertIn("2 条连接", out)
        self.assertIn("chrome.exe", out)
        self.assertIn("NetOps.exe", out)
        self.assertIn("系统累计", out)
        self.assertIn("--watch", out)
        self.assertNotIn("连接列表", out)

    def test_single_snapshot_json_and_out_file(self):
        snap = _snap()
        td = tempfile.TemporaryDirectory(); self.addCleanup(td.cleanup)
        outfile = Path(td.name) / "sub" / "net.json"
        with mock.patch("netops.netusage.snapshot", return_value=snap):
            rc, out, err = self._run("--json", "--out", str(outfile))
        self.assertEqual(rc, 0, err)
        payload = json.loads(out)
        self.assertEqual(payload["schema"], "netops.netstat.v1")
        self.assertEqual(payload["snapshot"]["processes"][0]["process"], "chrome.exe")
        on_disk = json.loads(outfile.read_text(encoding="utf-8"))
        self.assertEqual(on_disk["snapshot"]["connections"][0]["pid"], 100)

    def test_connections_flag_lists_connections(self):
        snap = _snap()
        with mock.patch("netops.netusage.snapshot", return_value=snap):
            rc, out, err = self._run("--connections")
        self.assertEqual(rc, 0, err)
        self.assertIn("连接列表", out)
        self.assertIn("127.0.0.1:50000 -> 127.0.0.1:443", out)
        self.assertIn("[::1]:50001 -> [::1]:8765", out)
        self.assertIn("pid=200 NetOps.exe", out)

    def test_watch_mode_prints_rates_and_calls_sleep(self):
        snaps = [_snap(100.0), _snap(102.0), _snap(105.0)]
        rates = {"elapsed": 5.0, "in_bps": 2048.0, "out_bps": 512.0,
                 "processes": [{"pid": 100, "process": "chrome.exe", "in_bps": 1024.0, "out_bps": 256.0}]}
        with mock.patch("netops.netusage.snapshot", side_effect=snaps) as take, \
                mock.patch("netops.netusage.sample_rates", return_value=rates) as sr, \
                mock.patch("time.sleep") as sleep:
            rc, out, err = self._run("--watch", "2", "--count", "2")
        self.assertEqual(rc, 0, err)
        self.assertEqual(take.call_count, 3)  # baseline + 2 samples
        self.assertEqual(sr.call_count, 2)
        self.assertEqual(sleep.call_count, 2)
        self.assertIn("系统吞吐（5.0s）", out)
        self.assertIn("2.0 KiB/s", out)
        self.assertIn("512 B/s", out)
        self.assertIn("1.0 KiB/s", out)

    def test_watch_json_records_samples_with_rates(self):
        snaps = [_snap(100.0), _snap(102.0)]
        rates = {"elapsed": 2.0, "in_bps": 100.0, "out_bps": 50.0, "processes": None}
        with mock.patch("netops.netusage.snapshot", side_effect=snaps), \
                mock.patch("netops.netusage.sample_rates", return_value=rates), \
                mock.patch("time.sleep"):
            rc, out, err = self._run("--watch", "1", "--count", "1", "--json")
        self.assertEqual(rc, 0, err)
        payload = json.loads(out)
        self.assertEqual(payload["schema"], "netops.netstat.v1")
        self.assertEqual(len(payload["samples"]), 1)
        self.assertEqual(payload["samples"][0]["rates"]["in_bps"], 100.0)

    def test_watch_without_per_process_stats_prints_note(self):
        snaps = [_snap(100.0, stats=False), _snap(102.0, stats=False)]
        rates = {"elapsed": 2.0, "in_bps": None, "out_bps": None, "processes": None}
        with mock.patch("netops.netusage.snapshot", side_effect=snaps), \
                mock.patch("netops.netusage.sample_rates", return_value=rates), \
                mock.patch("time.sleep"):
            rc, out, err = self._run("--watch", "1", "--count", "1")
        self.assertEqual(rc, 0, err)
        self.assertIn("系统吞吐：不可用", out)
        self.assertIn("GetPerTcpConnectionEStats", out)

    def test_invalid_watch_and_count_are_rejected(self):
        rc, _out, err = self._run("--watch", "0")
        self.assertEqual(rc, 2)
        self.assertIn("--watch", err)
        rc2, _out2, err2 = self._run("--watch", "1", "--count", "-1")
        self.assertEqual(rc2, 2)
        self.assertIn("--count", err2)

    def test_keyboard_interrupt_in_watch_is_clean(self):
        with mock.patch("netops.netusage.snapshot", return_value=_snap()), \
                mock.patch("time.sleep", side_effect=KeyboardInterrupt):
            rc, _out, err = self._run("--watch", "1", "--count", "0")
        self.assertEqual(rc, 0)
        self.assertIn("已停止采样", err)

    def test_parser_defaults_and_help(self):
        args = self._args()
        self.assertEqual(args.func, cli.cmd_netstat)
        self.assertEqual(args.top, 10)
        self.assertIsNone(args.interval)
        self.assertFalse(args.json)
        args2 = self._args("--top", "5", "--watch", "2", "--count", "0", "--connections")
        self.assertEqual((args2.top, args2.interval, args2.count, args2.connections), (5, 2.0, 0, True))


if __name__ == "__main__":
    unittest.main()
