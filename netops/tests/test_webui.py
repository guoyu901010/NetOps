# -*- coding: utf-8 -*-
"""Tests for netops.webui: read-only local console, JSON APIs and CLI web."""
from __future__ import annotations

import contextlib
import datetime as dt
import http.client
import io
import json
import re
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from netops import __version__, cli
from netops import webui
from netops.trend import build_trend


def _today_iso(hour=12):
    return dt.datetime.now().astimezone().replace(
        hour=hour, minute=0, second=0, microsecond=0).isoformat()


class _WebCase(unittest.TestCase):
    days = 7

    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name)
        self.logs = self.tmp / "logs"
        self.inc_dir = self.logs / "incidents"
        self.inc_dir.mkdir(parents=True)
        self._servers = []

    def tearDown(self):
        for server, thread in reversed(self._servers):
            try:
                server.shutdown()
            except Exception:
                pass
            try:
                server.server_close()
            except Exception:
                pass
            thread.join(5)

    def _start_server(self, days=None):
        server, port = webui.make_server(
            self.logs, host="127.0.0.1", port=0,
            days=self.days if days is None else days,
        )
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        thread.start()
        self._servers.append((server, thread))
        return server, port

    def _request(self, path, method="GET", body=None, server_port=None, headers=None):
        port = server_port if server_port is not None else self.port
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            raw = resp.read()
            lower_headers = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, lower_headers, raw
        finally:
            conn.close()

    def _write_incident(self, inc_id, *, ts=None, diagnosis="正常", confidence="高",
                        trigger="cli", status=None, decision=True, evidence=None,
                        extra=None):
        incident = {
            "schema": "netops.incident.v1",
            "id": inc_id,
            "ts": ts or _today_iso(),
            "trigger": trigger,
            "evidence": evidence if evidence is not None else {"secret": "EVIDENCE_SECRET"},
        }
        if decision:
            incident["decision"] = {"diagnosis": diagnosis, "confidence": confidence,
                                   "action": None}
        if extra:
            incident.update(extra)
        (self.inc_dir / (inc_id + ".json")).write_text(
            json.dumps(incident, ensure_ascii=False), encoding="utf-8")
        if status is not None:
            (self.inc_dir / (inc_id + ".meta.json")).write_text(
                json.dumps({"status": status, "note": "", "updated": None}), encoding="utf-8")
        return incident


class WebApiTests(_WebCase):
    def setUp(self):
        super().setUp()
        self.server, self.port = self._start_server()

    def test_healthz_returns_ok_and_version(self):
        status, headers, raw = self._request("/healthz")
        self.assertEqual(status, 200)
        self.assertIn("application/json", headers["content-type"])
        self.assertEqual(json.loads(raw.decode("utf-8")),
                         {"ok": True, "version": __version__})

    def test_landing_page_is_self_contained_and_escapes_dynamic_text(self):
        self._write_incident(
            "inc-xss", diagnosis='<script>alert("x")</script>',
            confidence="<i>高</i>", trigger="<b>cli</b>", status="done",
            evidence={"secret": "EVIDENCE_SECRET_DO_NOT_RENDER"},
        )
        status, headers, raw = self._request("/")
        self.assertEqual(status, 200)
        self.assertIn("text/html", headers["content-type"])
        page = raw.decode("utf-8")
        self.assertIn("NetOps 只读控制台", page)
        self.assertIn(__version__, page)
        self.assertIn("incidents 共", page)
        self.assertIn("近 7 天", page)
        for heading in ("时间", "诊断", "可信度", "Trigger", "状态"):
            self.assertIn("<th>" + heading + "</th>", page)
        self.assertIn("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;", page)
        self.assertNotIn('<script>alert("x")</script>', page)
        self.assertIn("&lt;i&gt;高&lt;/i&gt;", page)
        self.assertIn("&lt;b&gt;cli&lt;/b&gt;", page)
        self.assertNotIn("<script", page.lower())
        self.assertNotIn("<link", page.lower())
        self.assertIn("已处理 (done)", page)
        self.assertNotIn("EVIDENCE_SECRET_DO_NOT_RENDER", page)
        self.assertIn("/api/trend?days=7", page)
        self.assertIn("/api/incidents?limit=50", page)
        self.assertIn("/api/netstat?top=10", page)

    def test_api_netstat_returns_snapshot_and_forwards_top(self):
        fake = {
            "ts": 1700000000.0,
            "connections": [],
            "processes": [],
            "system": {"bytes_in": 10, "bytes_out": 20, "time": 1700000000.0},
            "stats_available": False,
            "warnings": ["demo"],
        }
        with mock.patch("netops.webui.netstat_snapshot", return_value=fake) as snap:
            status, headers, raw = self._request("/api/netstat?top=3")
        self.assertEqual(status, 200)
        self.assertIn("application/json", headers["content-type"])
        self.assertEqual(headers.get("cache-control"), "no-store")
        self.assertEqual(json.loads(raw.decode("utf-8")), fake)
        snap.assert_called_once_with(top=3)

        with mock.patch("netops.webui.netstat_snapshot", return_value=fake) as snap:
            status, _, _ = self._request("/api/netstat")
        self.assertEqual(status, 200)
        snap.assert_called_once_with(top=10)

        with mock.patch("netops.webui.netstat_snapshot", return_value=fake) as snap:
            status, _, _ = self._request("/api/netstat?top=abc")
        self.assertEqual(status, 200)
        snap.assert_called_once_with(top=10)

    def test_api_netstat_head_and_method_handling_and_error(self):
        fake = {"ts": 1.0, "connections": [], "processes": [], "system": None,
                "stats_available": False, "warnings": []}
        with mock.patch("netops.webui.netstat_snapshot", return_value=fake):
            get_status, get_headers, get_raw = self._request("/api/netstat?top=5")
            head_status, head_headers, head_raw = self._request("/api/netstat?top=5", method="HEAD")
        self.assertEqual(get_status, 200)
        self.assertEqual(head_status, 200)
        self.assertEqual(head_raw, b"")
        self.assertEqual(head_headers["content-length"], str(len(get_raw)))
        self.assertEqual(head_headers["content-type"], get_headers["content-type"])
        status, headers, raw = self._request("/api/netstat", method="POST", body=b"{}")
        self.assertEqual(status, 405)
        self.assertIn("GET", headers.get("allow", ""))
        self.assertEqual(json.loads(raw.decode("utf-8")), {"ok": False, "error": "method not allowed"})
        with mock.patch("netops.webui.netstat_snapshot", side_effect=RuntimeError("SECRET_BOOM")):
            status, headers, raw = self._request("/api/netstat")
        self.assertEqual(status, 500)
        self.assertIn("application/json", headers["content-type"])
        self.assertEqual(json.loads(raw.decode("utf-8")), {"ok": False, "error": "internal error"})
        self.assertNotIn(b"SECRET_BOOM", raw)

    def test_api_netstat_real_snapshot_is_read_only_json(self):
        status, headers, raw = self._request("/api/netstat?top=2")
        self.assertEqual(status, 200)
        self.assertIn("application/json", headers["content-type"])
        data = json.loads(raw.decode("utf-8"))
        self.assertEqual(set(data), {"ts", "connections", "processes", "system", "stats_available", "warnings"})
        self.assertIsInstance(data["ts"], float)
        self.assertIsInstance(data["connections"], list)
        self.assertIsInstance(data["processes"], list)
        self.assertLessEqual(len(data["processes"]), 2)
        self.assertIsInstance(data["stats_available"], bool)
        self.assertIsInstance(data["warnings"], list)
        self.assertTrue(data["system"] is None or set(data["system"]) == {"bytes_in", "bytes_out", "time"})
        for process in data["processes"]:
            self.assertEqual(set(process), {"pid", "process", "connections", "establish", "listen"}
                             | ({"bytes_in", "bytes_out"} if data["stats_available"] else set()))

    def test_landing_page_empty_logs_dir(self):
        empty = self.tmp / "empty-logs"
        empty.mkdir()
        page = webui.render_index(empty, days=3)
        self.assertIn("暂无巡检记录", page)
        self.assertIn("近 3 天", page)
        self.assertIn("incidents 共", page)

    def test_api_trend_matches_build_trend_and_respects_query(self):
        self._write_incident("a", diagnosis="正常", trigger="cli")
        self._write_incident("b", diagnosis="DNS 解析失败", trigger="cli")
        self._write_incident("c", diagnosis="正常", trigger="retest")
        old = (dt.datetime.now().astimezone() - dt.timedelta(days=8)).replace(
            hour=12, minute=0, second=0, microsecond=0).isoformat()
        self._write_incident("d", ts=old, diagnosis="正常", trigger="cli")

        status, headers, raw = self._request("/api/trend?days=7")
        self.assertEqual(status, 200)
        self.assertIn("application/json", headers["content-type"])
        data = json.loads(raw.decode("utf-8"))
        expected = build_trend(self.logs, days=7, exclude_retests=False)
        self.assertEqual(data["schema"], "netops.trend.v1")
        self.assertEqual(data["days"], 7)
        self.assertIs(data["exclude_retests"], False)
        self.assertEqual(data["current"], {"total": 3, "normal": 2, "abnormal": 1})
        self.assertEqual(data["previous"], {"total": 1, "normal": 1, "abnormal": 0})
        self.assertEqual({k: v for k, v in data.items() if k != "generated"},
                         {k: v for k, v in expected.items() if k != "generated"})

        status, _, raw = self._request("/api/trend?days=7&exclude_retests=1")
        self.assertEqual(status, 200)
        filtered = json.loads(raw.decode("utf-8"))
        self.assertIs(filtered["exclude_retests"], True)
        self.assertEqual(filtered["current"], {"total": 2, "normal": 1, "abnormal": 1})
        self.assertEqual(filtered["days"], 7)

        status, _, raw = self._request("/api/trend?days=3")
        self.assertEqual(status, 200)
        three = json.loads(raw.decode("utf-8"))
        self.assertEqual(three["days"], 3)
        self.assertEqual(len(three["per_day"]), 3)

        status, _, raw = self._request("/api/trend?days=abc")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw.decode("utf-8"))["days"], 7)

    def test_api_incidents_returns_recent_summaries_without_evidence(self):
        now = dt.datetime.now().astimezone().replace(hour=12, minute=0, second=0, microsecond=0)
        old_ts = (now - dt.timedelta(hours=2)).isoformat()
        new_ts = now.isoformat()
        self._write_incident("old", ts=old_ts, diagnosis="旧诊断", confidence="低",
                             trigger="cli", evidence={"secret": "SECRET_OLD_EVIDENCE"})
        self._write_incident("new", ts=new_ts, diagnosis="新诊断", confidence="高",
                             trigger="cli", status="done",
                             evidence={"secret": "SECRET_NEW_EVIDENCE"})
        status, headers, raw = self._request("/api/incidents?limit=50")
        self.assertEqual(status, 200)
        self.assertIn("application/json", headers["content-type"])
        records = json.loads(raw.decode("utf-8"))
        self.assertIsInstance(records, list)
        self.assertEqual([r["id"] for r in records], ["new", "old"])
        self.assertEqual(set(records[0]),
                         {"id", "ts", "diagnosis", "confidence", "trigger", "status"})
        self.assertEqual(records[0]["diagnosis"], "新诊断")
        self.assertEqual(records[0]["confidence"], "高")
        self.assertEqual(records[0]["trigger"], "cli")
        self.assertEqual(records[0]["status"], "done")
        self.assertEqual(records[1]["status"], "open")
        self.assertNotIn("evidence", records[0])
        body = raw.decode("utf-8")
        self.assertNotIn("SECRET_NEW_EVIDENCE", body)
        self.assertNotIn("SECRET_OLD_EVIDENCE", body)

        status, _, raw = self._request("/api/incidents?limit=1")
        self.assertEqual(status, 200)
        limited = json.loads(raw.decode("utf-8"))
        self.assertEqual([r["id"] for r in limited], ["new"])
        status, _, raw = self._request("/api/incidents?limit=0")
        self.assertEqual(json.loads(raw.decode("utf-8")), [])
        status, _, raw = self._request("/api/incidents?limit=abc")
        self.assertEqual(status, 200)
        self.assertEqual(len(json.loads(raw.decode("utf-8"))), 2)

    def test_incident_without_decision_gets_safe_defaults(self):
        self._write_incident("nodecision", decision=False, trigger="manual",
                             extra={"status": "ignored"})
        _, _, raw = self._request("/api/incidents")
        records = json.loads(raw.decode("utf-8"))
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["diagnosis"], "未知")
        self.assertEqual(records[0]["confidence"], "")
        self.assertEqual(records[0]["trigger"], "manual")
        self.assertEqual(records[0]["status"], "ignored")

    def test_unknown_paths_are_404_and_never_read_files(self):
        for path in ("/nope", "/netops/cli.py", "/incidents/x.json",
                     "/api", "/api/trend/extra", "/%2e%2e/netops/cli.py"):
            with self.subTest(path=path):
                status, headers, raw = self._request(path)
                self.assertEqual(status, 404)
                self.assertIn("application/json", headers["content-type"])
                self.assertEqual(json.loads(raw.decode("utf-8")),
                                 {"ok": False, "error": "not found"})
        # Send a literal ../ path without client-side normalisation.
        status, _, raw = self._request("/../netops/cli.py")
        self.assertEqual(status, 404)
        self.assertNotIn(b"def build_parser", raw)

    def test_non_get_methods_are_405_with_allow_header(self):
        for method in ("POST", "PUT", "PATCH", "DELETE", "OPTIONS"):
            with self.subTest(method=method):
                status, headers, raw = self._request("/", method=method, body=b"x")
                self.assertEqual(status, 405)
                self.assertIn("GET", headers.get("allow", ""))
                self.assertIn("HEAD", headers.get("allow", ""))
                self.assertEqual(json.loads(raw.decode("utf-8")),
                                 {"ok": False, "error": "method not allowed"})
        status, headers, _ = self._request("/api/incidents", method="POST", body=b"{}")
        self.assertEqual(status, 405)

    def test_head_returns_headers_without_body(self):
        get_status, get_headers, get_raw = self._request("/healthz")
        status, headers, raw = self._request("/healthz", method="HEAD")
        self.assertEqual(status, 200)
        self.assertEqual(raw, b"")
        self.assertEqual(headers["content-length"], str(len(get_raw)))
        self.assertEqual(headers["content-type"], get_headers["content-type"])
        status, _, raw = self._request("/", method="HEAD")
        self.assertEqual(status, 200)
        self.assertEqual(raw, b"")
        status, _, raw = self._request("/nope", method="HEAD")
        self.assertEqual(status, 404)
        self.assertEqual(raw, b"")

    def test_server_reports_actual_port_and_binds_loopback(self):
        self.assertGreater(self.port, 0)
        self.assertEqual(self.server.server_address[0], "127.0.0.1")
        self.assertEqual(self.port, self.server.server_address[1])
        self.assertEqual(self.server.days, 7)

    def test_server_days_parameter_controls_page_and_default_trend(self):
        _server, port = self._start_server(days=2)
        status, _, raw = self._request("/", server_port=port)
        self.assertEqual(status, 200)
        self.assertIn("近 2 天", raw.decode("utf-8"))
        status, _, raw = self._request("/api/trend", server_port=port)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw.decode("utf-8"))["days"], 2)

    def test_make_server_validates_host_and_port(self):
        with self.assertRaises(ValueError):
            webui.make_server(self.logs, host="", port=0)
        with self.assertRaises(ValueError):
            webui.make_server(self.logs, port=-1)
        with self.assertRaises(ValueError):
            webui.make_server(self.logs, port=70000)
        with self.assertRaises(ValueError):
            webui.make_server(self.logs, port="abc")  # type: ignore[arg-type]


class WebCliTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name)
        self.logs = self.tmp / "logs"
        self.logs.mkdir()
        self.cfg = self.tmp / "cfg.json"
        self.cfg.write_text(json.dumps({"paths": {
            "logs_dir": str(self.logs),
            "action_codes": str(Path(__file__).resolve().parents[1] / "action_codes.json"),
            "inventory": str(self.tmp / "inventory.json"),
        }}), encoding="utf-8")

    def _run(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(["--config", str(self.cfg), *argv])
        return rc, out.getvalue(), err.getvalue()

    def test_cli_web_forwards_options_to_serve_web(self):
        with mock.patch("netops.webui.serve_web", return_value=0) as serve:
            rc, out, err = self._run("web", "--host", "0.0.0.0", "--port", "0", "--days", "3")
        self.assertEqual(rc, 0, err)
        serve.assert_called_once_with(logs_dir=self.logs, host="0.0.0.0", port=0, days=3)

    def test_cli_web_prints_listening_url_with_ephemeral_port(self):
        with mock.patch("netops.webui.ThreadingHTTPServer.serve_forever", return_value=None):
            rc, out, err = self._run("web", "--port", "0")
        self.assertEqual(rc, 0, err)
        match = re.search(r"http://127\.0\.0\.1:(\d+)/", out)
        self.assertIsNotNone(match, out)
        port = int(match.group(1))
        self.assertGreater(port, 0)
        self.assertNotEqual(port, 8765)
        self.assertIn("只读", out)
        self.assertNotIn("Traceback", err)

    def test_cli_web_ctrl_c_exits_zero(self):
        with mock.patch("netops.webui.ThreadingHTTPServer.serve_forever",
                        side_effect=KeyboardInterrupt):
            rc, out, err = self._run("web", "--port", "0")
        self.assertEqual(rc, 0, err)
        self.assertIn("http://127.0.0.1:", out)
        self.assertNotIn("Traceback", err)

    def test_cli_web_bind_error_is_reported_without_traceback(self):
        with mock.patch("netops.webui.make_server",
                        side_effect=OSError("address already in use")):
            rc, out, err = self._run("web")
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        self.assertIn("error:", err)
        self.assertIn("address already in use", err)
        self.assertNotIn("Traceback", err)
        with mock.patch("netops.webui.ThreadingHTTPServer.serve_forever", return_value=None):
            rc, out, err = self._run("web", "--port", "-1")
        self.assertEqual(rc, 1)
        self.assertIn("error:", err)
        self.assertNotIn("Traceback", err)

    def test_serve_web_keyboard_interrupt_returns_zero(self):
        out = io.StringIO()
        with mock.patch("netops.webui.ThreadingHTTPServer.serve_forever",
                        side_effect=KeyboardInterrupt), \
                contextlib.redirect_stdout(out):
            rc = webui.serve_web(self.logs, port=0)
        self.assertEqual(rc, 0)
        self.assertRegex(out.getvalue(), r"http://127\.0\.0\.1:\d+/")


if __name__ == "__main__":
    unittest.main()
