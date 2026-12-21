import contextlib
import io
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock

from netops import cli

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).resolve().parent / "fixtures"
ACTION_CODES = Path(__file__).resolve().parents[1] / "action_codes.json"


class OpsCliIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.root = Path(self.td.name)
        self.logs = self.root / "logs"
        self.logs.mkdir()
        self.inv = self.root / "inventory.json"
        self.cfg_file = self.root / "cfg.json"
        self.cfg_file.write_text(json.dumps({"paths": {
            "logs_dir": str(self.logs),
            "action_codes": str(ACTION_CODES),
            "inventory": str(self.inv),
        }}, ensure_ascii=False), encoding="utf-8")

    def _run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(["--config", str(self.cfg_file), *argv])
        return rc, out.getvalue().strip(), err.getvalue().strip()

    def _write_inventory(self, devices):
        self.inv.write_text(json.dumps({"devices": devices}, ensure_ascii=False), encoding="utf-8")
        return self.inv

    def test_online_batch_cli_concurrent_ssh_mix_and_timeout_override(self):
        self._write_inventory([
            {"name": "SW-OK", "vendor": "huawei_vrp", "host": "192.0.2.10", "user": "ro", "key": "k"},
            {"name": "SW-FAIL", "vendor": "huawei_vrp", "host": "192.0.2.20", "user": "ro", "key": "k"},
        ])
        ok_ev = json.loads((FIXTURES / "device_port_down.json").read_text(encoding="utf-8"))
        calls = []

        def fake_collect(dev, cfg):
            calls.append((dev["name"], cfg["device"]["ssh_timeout_s"]))
            if dev["host"] == "192.0.2.20":
                raise TimeoutError("ssh timeout")
            return json.loads(json.dumps(ok_ev))

        out_file = self.root / "online-out.json"
        with mock.patch("netops.collect.online_batch.collect_online", side_effect=fake_collect):
            rc, out, err = self._run_cli("online-batch", "--workers", "2", "--timeout", "1.5", "--out", str(out_file))
        self.assertEqual(rc, 1, err)
        res = json.loads(out)
        self.assertEqual(res["schema"], "netops.online-batch.v1")
        self.assertEqual(res["inventory"], str(self.inv))
        self.assertEqual([it["name"] for it in res["items"]], ["SW-OK", "SW-FAIL"])
        self.assertTrue(res["items"][0]["ok"])
        self.assertEqual(res["items"][0]["diagnosis"], "设备端口 Down")
        self.assertIn("evidence", res["items"][0])
        self.assertEqual(res["items"][0]["collector"], "ssh")
        self.assertFalse(res["items"][1]["ok"])
        self.assertEqual(res["items"][1]["diagnosis"], "采集失败")
        self.assertIn("TimeoutError", res["items"][1]["error"])
        self.assertEqual(res["summary"]["total"], 2)
        self.assertEqual(res["summary"]["ok"], 1)
        self.assertEqual(res["summary"]["failed"], 1)
        self.assertEqual(res["summary"]["healthy"], 0)
        self.assertEqual(res["summary"]["faults"], 2)
        self.assertIn("采集失败", res["summary"]["by_diagnosis"])
        self.assertEqual(sorted(calls), [("SW-FAIL", 1.5), ("SW-OK", 1.5)])
        self.assertEqual(json.loads(out_file.read_text(encoding="utf-8"))["schema"], res["schema"])
        # online batch is read-only: no incidents / audit files written
        self.assertFalse((self.logs / "incidents").exists())
        self.assertFalse((self.logs / "audit.jsonl").exists())

    def test_online_batch_cli_all_ok_returns_zero(self):
        self._write_inventory([{"name": "SW1", "host": "192.0.2.10", "user": "ro"}])
        ok_ev = json.loads((FIXTURES / "device_healthy.json").read_text(encoding="utf-8"))
        with mock.patch("netops.collect.online_batch.collect_online", return_value=ok_ev):
            rc, out, err = self._run_cli("online-batch", "--workers", "1")
        self.assertEqual(rc, 0, err)
        res = json.loads(out)
        self.assertEqual(res["summary"]["healthy"], 1)
        self.assertEqual(res["items"][0]["diagnosis"], "正常")
        self.assertTrue(res["items"][0]["summary"])
        self.assertIsInstance(res["items"][0]["compliance"], list)

    def test_online_batch_cli_missing_or_empty_inventory_errors(self):
        rc, out, err = self._run_cli("online-batch")
        self.assertEqual(rc, 1)
        self.assertIn("error:", err)
        self.assertIn("设备清单", err)
        self._write_inventory([])
        rc, out, err = self._run_cli("online-batch")
        self.assertEqual(rc, 1)
        self.assertIn("error:", err)
        self.assertTrue(err.lower().startswith("error:"))

    def test_collect_snmp_cli_uses_snmp_collector_and_never_stores_community(self):
        self._write_inventory([{
            "name": "SNMP-SW", "vendor": "huawei_vrp", "host": "192.0.2.50",
            "protocol": "snmp", "snmp_community": "super-secret-community", "snmp_port": 161,
        }])
        ev = json.loads((FIXTURES / "device_port_down.json").read_text(encoding="utf-8"))
        ev["meta"]["source"] = "snmp:192.0.2.50"
        out_file = self.root / "snmp-out.json"
        with mock.patch("netops.collect.snmp.collect_snmp", return_value=ev) as fake_snmp, \
                mock.patch("netops.collect.device.collect_online", side_effect=AssertionError("ssh should not be used")):
            rc, out, err = self._run_cli("collect", "--device", "--snmp", "--out", str(out_file))
        self.assertEqual(rc, 0, err)
        self.assertEqual(fake_snmp.call_count, 1)
        dev_arg = fake_snmp.call_args[0][0]
        self.assertEqual(dev_arg["host"], "192.0.2.50")
        self.assertEqual(dev_arg["protocol"], "snmp")
        bundle = json.loads(out)
        self.assertEqual(bundle["device"]["meta"]["source"], "snmp:192.0.2.50")
        self.assertNotIn("super-secret-community", out)
        self.assertNotIn("super-secret-community", out_file.read_text(encoding="utf-8"))

    def test_collect_inventory_path_override(self):
        other = self.root / "other-inventory.json"
        other.write_text(json.dumps({"devices": [{"name": "X", "host": "192.0.2.99"}]}), encoding="utf-8")
        self._write_inventory([{"name": "Y", "host": "192.0.2.98", "protocol": "snmp"}])
        ev = json.loads((FIXTURES / "device_healthy.json").read_text(encoding="utf-8"))
        ev["meta"]["source"] = "snmp:192.0.2.99"
        with mock.patch("netops.collect.snmp.collect_snmp", return_value=ev):
            rc, out, err = self._run_cli("collect", "--device", "--snmp", "--inventory", str(other))
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out)["device"]["meta"]["source"], "snmp:192.0.2.99")

    def test_trend_cli_builds_7_day_windows_and_summary(self):
        inc_dir = self.logs / "incidents"
        inc_dir.mkdir(parents=True)
        today = datetime.now().astimezone().replace(hour=12, minute=0, second=0, microsecond=0)

        def write_inc(name, ts, diag):
            (inc_dir / f"{name}.json").write_text(json.dumps({
                "schema": "netops.incident.v1", "id": name, "ts": ts.isoformat(),
                "trigger": "cli", "decision": {"diagnosis": diag},
            }, ensure_ascii=False), encoding="utf-8")

        write_inc("a", today, "正常")
        write_inc("b", today, "DNS 解析失败")
        write_inc("c", today - timedelta(days=8), "正常")
        out_file = self.root / "trend-out.json"
        rc, out, err = self._run_cli("trend", "--days", "7", "--out", str(out_file))
        self.assertEqual(rc, 0, err)
        res = json.loads(out)
        self.assertEqual(res["schema"], "netops.trend.v1")
        self.assertEqual(res["days"], 7)
        self.assertEqual(len(res["per_day"]), 7)
        self.assertEqual(res["current"], {"total": 2, "normal": 1, "abnormal": 1})
        self.assertEqual(res["previous"], {"total": 1, "normal": 1, "abnormal": 0})
        self.assertEqual(res["trend"], "up")
        self.assertEqual(res["delta_abnormal"], 1)
        self.assertIn("近 7 天巡检 2 条", res["summary_text"])
        self.assertIn("DNS 解析失败", res["summary_text"])
        self.assertEqual(json.loads(out_file.read_text(encoding="utf-8"))["schema"], "netops.trend.v1")

    def test_doctor_cli_reports_environment_and_npcap_guidance(self):
        from netops.delivery import detect_npcap
        empty_root = self.root / "empty-winroot"
        empty_root.mkdir()
        info = detect_npcap(system_root=empty_root)
        self.assertFalse(info["installed"])
        with mock.patch("netops.delivery.detect_npcap", side_effect=lambda *a, **k: info):
            rc, out, err = self._run_cli("doctor")
        self.assertEqual(rc, 0, err)
        res = json.loads(out)
        self.assertEqual(res["schema"], "netops.delivery.v1")
        self.assertIn("version", res)
        self.assertIn("checks", res)
        ids = [c["id"] for c in res["checks"]]
        for expected in ("runtime", "npcap", "logs", "config", "inventory", "scapy", "admin"):
            self.assertIn(expected, ids)
        self.assertFalse(res["npcap"]["installed"])
        self.assertIn("OEM", res["npcap_guidance"])
        self.assertIn("npcap.com", res["npcap_guidance"])
        self.assertIn("text", res)
        out_file = self.root / "doctor.json"
        with mock.patch("netops.delivery.detect_npcap", side_effect=lambda *a, **k: info):
            rc2, _, _ = self._run_cli("doctor", "--out", str(out_file))
        self.assertEqual(rc2, 0)
        self.assertEqual(json.loads(out_file.read_text(encoding="utf-8"))["schema"], "netops.delivery.v1")

    def test_trend_cli_empty_logs(self):
        rc, out, err = self._run_cli("trend")
        self.assertEqual(rc, 0, err)
        res = json.loads(out)
        self.assertEqual(res["total"], 0)
        self.assertEqual(res["trend"], "unknown")
        self.assertEqual(res["summary_text"], "近 7 天暂无巡检记录。")

    def test_online_batch_cli_hard_timeout_marks_unfinished_and_exits_1(self):
        self._write_inventory([
            {"name": "SW-HANG-1", "host": "192.0.2.10", "user": "ro"},
            {"name": "SW-HANG-2", "host": "192.0.2.11", "user": "ro"},
        ])
        release = threading.Event()

        def hang_collect(dev, cfg):
            release.wait(30)
            raise AssertionError("collector should have been abandoned by the hard timeout")

        out_file = self.root / "online-hard-timeout.json"
        t0 = time.monotonic()
        try:
            with mock.patch("netops.collect.online_batch.collect_online", side_effect=hang_collect):
                rc, out, err = self._run_cli(
                    "online-batch", "--workers", "2", "--hard-timeout", "0.35",
                    "--out", str(out_file))
        finally:
            release.set()
        elapsed = time.monotonic() - t0
        self.assertEqual(rc, 1, err)
        self.assertLess(elapsed, 4.0, "hard timeout must return without waiting for hung collectors")
        res = json.loads(out)
        self.assertEqual(res["schema"], "netops.online-batch.v1")
        self.assertEqual(res["hard_timeout_s"], 0.35)
        self.assertEqual(res["timed_out"], 2)
        self.assertEqual(res["cancelled"], 0)
        self.assertEqual([it["name"] for it in res["items"]], ["SW-HANG-1", "SW-HANG-2"])
        for item in res["items"]:
            self.assertIs(item["ok"], False)
            self.assertIs(item["timed_out"], True)
            self.assertEqual(item["diagnosis"], "采集失败")
            self.assertIn("BatchTimeoutError", item["error"])
            self.assertIn("批次硬超时", item["error"])
        self.assertEqual(res["summary"]["failed"], 2)
        self.assertEqual(res["summary"]["ok"], 0)
        self.assertIn("硬超时", err)
        self.assertEqual(json.loads(out_file.read_text(encoding="utf-8"))["timed_out"], 2)

    def test_online_batch_cli_batch_timeout_alias_and_invalid_values(self):
        parser = cli.build_parser()
        self.assertEqual(parser.parse_args(["online-batch", "--batch-timeout", "2.5"]).hard_timeout, 2.5)
        self.assertEqual(parser.parse_args(["online-batch", "--hard-timeout", "3"]).hard_timeout, 3.0)
        self.assertIsNone(parser.parse_args(["online-batch"]).hard_timeout)

        self._write_inventory([{"name": "SW1", "host": "192.0.2.10", "user": "ro"}])
        ok_ev = json.loads((FIXTURES / "device_healthy.json").read_text(encoding="utf-8"))
        with mock.patch("netops.collect.online_batch.collect_online", return_value=ok_ev):
            rc, out, err = self._run_cli("online-batch", "--batch-timeout", "10", "--workers", "1")
        self.assertEqual(rc, 0, err)
        res = json.loads(out)
        self.assertEqual(res["hard_timeout_s"], 10.0)
        self.assertEqual(res["timed_out"], 0)
        self.assertEqual(res["cancelled"], 0)
        self.assertEqual(res["summary"]["ok"], 1)

        for bad in ("0", "-1", "nan"):
            with self.subTest(bad=bad):
                rc, out, err = self._run_cli("online-batch", "--hard-timeout", bad)
                self.assertEqual(rc, 1)
                self.assertEqual(out, "")
                self.assertIn("error:", err)
                self.assertIn("hard_timeout_s", err)
                self.assertNotIn("Traceback", err)

    def test_online_batch_cli_ctrl_c_prints_partial_results_and_exits_1(self):
        self._write_inventory([
            {"name": "SW-OK", "host": "192.0.2.10", "user": "ro"},
            {"name": "SW-HANG", "host": "192.0.2.11", "user": "ro"},
            {"name": "SW-QUEUED", "host": "192.0.2.12", "user": "ro"},
        ])
        ok_ev = json.loads((FIXTURES / "device_healthy.json").read_text(encoding="utf-8"))
        entered = threading.Event()
        release = threading.Event()
        calls: list[str] = []
        lock = threading.Lock()

        def collect(dev, cfg):
            with lock:
                calls.append(dev["name"])
            if dev["name"] == "SW-OK":
                return json.loads(json.dumps(ok_ev))
            entered.set()
            release.wait(30)
            return json.loads(json.dumps(ok_ev))

        previous_sigint = signal.getsignal(signal.SIGINT)
        captured: dict = {}
        real_signal = signal.signal

        def spy_signal(signum, handler):
            if signum == signal.SIGINT and callable(handler):
                captured["handler"] = handler
            return real_signal(signum, handler)

        def press_ctrl_c():
            if entered.wait(5):
                time.sleep(0.05)
                handler = captured.get("handler")
                if handler is not None:
                    handler(signal.SIGINT, None)

        threading.Thread(target=press_ctrl_c, daemon=True).start()
        out_file = self.root / "online-cancel-out.json"
        t0 = time.monotonic()
        try:
            with mock.patch("netops.collect.online_batch.collect_online", side_effect=collect), \
                    mock.patch("netops.cli.signal.signal", side_effect=spy_signal):
                rc, out, err = self._run_cli(
                    "online-batch", "--workers", "1", "--out", str(out_file))
        finally:
            release.set()
        elapsed = time.monotonic() - t0
        self.assertEqual(rc, 1, err)
        self.assertLess(elapsed, 4.0, "Ctrl+C must not wait for the hung collector")
        res = json.loads(out)
        self.assertEqual([it["name"] for it in res["items"]], ["SW-OK", "SW-HANG", "SW-QUEUED"])
        self.assertEqual([it["ok"] for it in res["items"]], [True, False, False])
        self.assertEqual([bool(it.get("cancelled")) for it in res["items"]], [False, True, True])
        self.assertEqual(res["cancelled"], 2)
        self.assertEqual(res["timed_out"], 0)
        self.assertEqual(calls[:2], ["SW-OK", "SW-HANG"])
        self.assertNotIn("SW-QUEUED", calls)
        for item in res["items"][1:]:
            self.assertEqual(item["diagnosis"], "采集失败")
            self.assertIn("BatchCancelledError", item["error"])
            self.assertIn("已取消", item["error"])
        self.assertIn("已取消", err)
        self.assertEqual(json.loads(out_file.read_text(encoding="utf-8"))["cancelled"], 2)
        # The original SIGINT handler is restored after the command.
        self.assertIs(signal.getsignal(signal.SIGINT), previous_sigint)

    def test_online_batch_cli_hard_timeout_subprocess_exits_promptly(self):
        self._write_inventory([{"name": "SW-HANG", "host": "192.0.2.10", "user": "ro"}])
        script = "\n".join([
            "import sys, time",
            "from unittest import mock",
            "import netops.cli as cli",
            "from netops.collect import online_batch as ob",
            "def hang(dev, cfg):",
            "    time.sleep(120)",
            "with mock.patch.object(ob, 'collect_online', side_effect=hang):",
            "    sys.exit(cli.main(['--config', " + repr(str(self.cfg_file))
            + ", 'online-batch', '--hard-timeout', '0.4', '--workers', '1']))",
        ])
        env = dict(os.environ)
        env["PYTHONIOENCODING"] = "utf-8"
        t0 = time.monotonic()
        proc = subprocess.run(
            [sys.executable, "-c", script], cwd=str(ROOT), capture_output=True,
            text=True, encoding="utf-8", errors="replace", timeout=25, env=env)
        elapsed = time.monotonic() - t0
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertLess(elapsed, 12.0, "a hard-timed-out batch must let the process exit promptly")
        res = json.loads(proc.stdout)
        self.assertEqual(res["timed_out"], 1)
        self.assertIs(res["items"][0]["ok"], False)
        self.assertIs(res["items"][0]["timed_out"], True)
        self.assertEqual(res["items"][0]["diagnosis"], "采集失败")
        self.assertIn("BatchTimeoutError", res["items"][0]["error"])
        self.assertIn("硬超时", proc.stderr)


if __name__ == "__main__":
    unittest.main()
