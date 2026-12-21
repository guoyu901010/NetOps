"""Tests for netops.bundle: one-click diagnostic bundle export."""
from __future__ import annotations

import copy
import datetime
import hashlib
import json
import re
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from netops import __version__
from netops.audit import append_audit, write_incident
from netops.bundle import (
    MAX_ATTACHMENT_BYTES,
    SCHEMA,
    _is_safe_arcname,
    _safe_basename,
    _safe_name,
    _sha256,
    export_bundle,
)

MAIN_ID = "20261220-120000-001"
RETEST_ID = "20261220-121000-002"
PARENT_ID = "20261220-110000-000"
UNRELATED_ID = "20261220-090000-999"
ZIP_NAME_RE = re.compile(r"^NetOps-[0-9A-Za-z._-]+-bundle-[0-9]{8}-[0-9]{6}(?:-[0-9]+)?[.]zip$")


def _make_fixture(root: Path) -> dict:
    """Create a small synthetic logs dir plus main/retest/parent incidents."""
    logs = root / "logs"
    inc_dir = logs / "incidents"
    pcap_dir = logs / "pcap"
    backup_dir = logs / "backups"
    for d in (inc_dir, pcap_dir, backup_dir):
        d.mkdir(parents=True, exist_ok=True)

    pcap_bytes = b"\xd4\xc3\xb2\xa1" + bytes(range(64))
    pcap = pcap_dir / "capture-demo.pcap"
    pcap.write_bytes(pcap_bytes)

    backup_data = {
        "kind": "proxy_backup",
        "action": "ACT_PROXY_FIX",
        "wininet": {"enable": 1, "server": "127.0.0.1:7890"},
        "env": {"HTTP_PROXY": "http://127.0.0.1:7890"},
    }
    backup = backup_dir / "20261220-120500-123-ACT_PROXY_FIX.json"
    backup.write_text(json.dumps(backup_data, ensure_ascii=False), encoding="utf-8")

    parent = {
        "schema": "netops.incident.v1",
        "id": PARENT_ID,
        "ts": "2026-12-20T11:00:00+08:00",
        "trigger": "cli",
        "mode": "read-only",
        "mutations": [],
        "evidence": {"endpoint": {"meta": {"host": "PC-OLD"}}},
        "decision": {
            "diagnosis": "DNS 解析失败",
            "confidence": "medium",
            "evidence": ["endpoint: DNS 查询失败"],
            "advice": ["检查 DNS 服务器"],
            "action": "ACT_DNS_REPAIR",
            "action_params": {},
            "rollback_plan": "清缓存无需回滚",
            "requires_approval": True,
        },
    }
    retest = {
        "schema": "netops.incident.v1",
        "id": RETEST_ID,
        "ts": "2026-12-20T12:10:00+08:00",
        "trigger": "retest",
        "mode": "retest-readonly",
        "mutations": [],
        "evidence": {"endpoint": {"meta": {"host": "PC-TEST"}, "errors": []}},
        "decision": {
            "diagnosis": "正常",
            "confidence": "high",
            "evidence": ["endpoint: 复测正常"],
            "advice": ["无需处理"],
            "action": None,
            "action_params": {},
            "rollback_plan": "无",
            "requires_approval": False,
        },
        "retest_of": MAIN_ID,
    }
    main = {
        "schema": "netops.incident.v1",
        "id": MAIN_ID,
        "ts": "2026-12-20T12:00:00+08:00",
        "trigger": "cli",
        "mode": "read-only",
        "mutations": [],
        "evidence": {
            "endpoint": {
                "schema": "netops.evidence.v2",
                "meta": {"host": "PC-TEST"},
                "link": {"adapters": [{"name": "WLAN", "status": "Up", "is_wireless": True}]},
                "network": {
                    "dns": {
                        "queries": {"example.com": {"ok": False}},
                        "servers": {"WLAN": ["192.168.3.1"]},
                    }
                },
                "proxy": {
                    "wininet": {"enable": 1, "server": "127.0.0.1:7890"},
                    "env": {"HTTP_PROXY": "http://127.0.0.1:7890"},
                    "ports": [],
                },
                "app": {"proxy_url_used": "http://127.0.0.1:7890", "https": [], "tcp": []},
            },
            "device": {
                "meta": {"device": "SW-TEST", "vendor_label": "华为 VRP", "version": "V200R019"},
                "interfaces": {"G0/1": {}},
                "vlans": [1, 10],
                "stp": {"disabled_ports": []},
                "errors": [],
            },
            "pcap": {
                "meta": {"packets": 12, "duration_s": 1.2, "file": str(pcap), "target": None},
                "conversations": [{"proto": "tcp"}],
                "experts": [{"severity": "error", "code": "tcp_rst", "summary": "TCP RST"}],
            },
            "capture": {"interface": "WLAN", "filter": "tcp", "packets": 12, "out": str(pcap)},
            "notes": ["自定义证据", {"k": "v"}],
            "scalar_note": "这个不是 dict/list，不应单独打包",
        },
        "decision": {
            "diagnosis": "代理配置漂移",
            "confidence": "high",
            "evidence": ["endpoint: 系统代理开启 127.0.0.1:7890", "device: 测试依据"],
            "advice": ["关闭失效的系统代理", "清理代理环境变量"],
            "action": "ACT_PROXY_FIX",
            "action_params": {"proxy_server": "127.0.0.1:7890"},
            "rollback_plan": "恢复执行前的代理设置备份",
            "requires_approval": True,
        },
        "execution": {
            "schema": "netops.execution.v1",
            "ok": True,
            "action": "ACT_PROXY_FIX",
            "status": "applied",
            "detail": "已关闭系统代理",
            "backup_file": str(backup),
            "verification": {"ok": True},
            "started_ts": "t0",
            "finished_ts": "t1",
            "rollback": "可还原",
        },
        "execution_log": [
            {
                "kind": "apply",
                "ts": "2026-12-20T12:05:00+08:00",
                "result": {
                    "ok": True,
                    "action": "ACT_PROXY_FIX",
                    "status": "applied",
                    "backup_file": "backups/" + backup.name,
                },
            },
            {
                "kind": "apply",
                "ts": "2026-12-20T12:06:00+08:00",
                "result": {
                    "ok": True,
                    "action": "ACT_PROXY_FIX",
                    "status": "applied",
                    "backup_file": str(backup),
                },
            },
        ],
        "retests": [
            {
                "ts": "2026-12-20T12:10:00+08:00",
                "incident_id": RETEST_ID,
                "status": "recovered",
                "label": "已恢复",
                "old_diagnosis": "代理配置漂移",
                "new_diagnosis": "正常",
                "sources": {"endpoint": "refreshed"},
            }
        ],
        "retest_of": PARENT_ID,
        "extra": {},
    }

    write_incident(logs, parent)
    write_incident(logs, retest)
    write_incident(logs, main)

    append_audit(logs, {"ts": "2026-12-20T12:00:01+08:00", "incident_id": MAIN_ID, "trigger": "cli", "diagnosis": "代理配置漂移"})
    append_audit(logs, {"ts": "2026-12-20T12:05:01+08:00", "incident_id": MAIN_ID, "trigger": "cli-apply", "execution_status": "applied"})
    append_audit(logs, {"ts": "2026-12-20T12:10:01+08:00", "incident_id": RETEST_ID, "trigger": "retest", "retest_of": MAIN_ID})
    append_audit(logs, {"ts": "2026-12-20T11:00:01+08:00", "incident_id": PARENT_ID, "trigger": "cli"})
    append_audit(logs, {"ts": "2026-12-20T09:00:01+08:00", "incident_id": UNRELATED_ID, "trigger": "cli"})
    with (logs / "audit.jsonl").open("a", encoding="utf-8") as fh:
        fh.write("{broken json line\n")
        fh.write("\n")
        fh.write(json.dumps({"ts": "x", "incident_id": None}) + "\n")

    return {
        "logs": logs,
        "incident": main,
        "retest": retest,
        "parent": parent,
        "pcap": pcap,
        "pcap_bytes": pcap_bytes,
        "backup": backup,
        "backup_data": backup_data,
    }


class BundleExportTests(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.root = Path(self._td.name)
        self.fx = _make_fixture(self.root)
        self.logs = self.fx["logs"]
        self.incident = self.fx["incident"]
        self.zip_path = export_bundle(self.incident, self.logs)
        self.assertTrue(self.zip_path.is_file())
        with zipfile.ZipFile(self.zip_path) as zf:
            self.assertIsNone(zf.testzip())
            self.names = zf.namelist()
            self.contents = {name: zf.read(name) for name in self.names}
        self.manifest = json.loads(self.contents["manifest.json"].decode("utf-8"))

    def test_zip_created_under_logs_bundles(self):
        self.assertEqual(self.zip_path.parent, self.logs / "bundles")
        self.assertRegex(self.zip_path.name, ZIP_NAME_RE)
        self.assertIn(f"NetOps-{MAIN_ID}-bundle-", self.zip_path.name)
        self.assertEqual(self.zip_path.suffix, ".zip")

    def test_zip_contents_and_arcname_safety(self):
        expected = {
            "manifest.json",
            "incident.json",
            "report.html",
            "README.txt",
            "audit/audit.jsonl",
            "evidence/endpoint.json",
            "evidence/device.json",
            "evidence/pcap.json",
            "evidence/capture.json",
            "evidence/notes.json",
            "attachments/pcap/capture-demo.pcap",
            f"backups/{self.fx['backup'].name}",
            f"related/{RETEST_ID}.json",
            f"related/{RETEST_ID}.html",
            f"related/{PARENT_ID}.json",
            f"related/{PARENT_ID}.html",
        }
        self.assertEqual(set(self.names), expected)
        self.assertEqual(len(self.names), len(set(self.names)))
        self.assertNotIn("evidence/scalar_note.json", self.names)
        for name in self.names:
            self.assertTrue(_is_safe_arcname(name), name)
            self.assertNotIn("..", name.split("/"))
            self.assertFalse(name.startswith("/"))

    def test_manifest_required_fields(self):
        self.assertEqual(self.manifest["schema"], SCHEMA)
        self.assertEqual(self.manifest["incident_id"], MAIN_ID)
        self.assertEqual(self.manifest["diagnosis"], "代理配置漂移")
        self.assertEqual(self.manifest["action"], "ACT_PROXY_FIX")
        self.assertEqual(self.manifest["app_version"], __version__)
        for key in ("schema", "created", "incident_id", "diagnosis", "action", "app_version", "files", "skipped"):
            self.assertIn(key, self.manifest)
        created = datetime.datetime.fromisoformat(self.manifest["created"])
        self.assertIsNotNone(created.tzinfo)
        self.assertIsInstance(self.manifest["files"], list)
        self.assertIsInstance(self.manifest["skipped"], list)
        self.assertEqual(self.manifest["skipped"], [])

    def test_manifest_files_and_hashes_match_zip(self):
        listed = {}
        for entry in self.manifest["files"]:
            self.assertEqual(set(entry), {"path", "size", "sha256"})
            self.assertNotIn(entry["path"], listed)
            self.assertIn(entry["path"], self.contents)
            raw = self.contents[entry["path"]]
            self.assertEqual(entry["size"], len(raw))
            self.assertEqual(entry["sha256"], hashlib.sha256(raw).hexdigest())
            listed[entry["path"]] = entry
        self.assertNotIn("manifest.json", listed)
        self.assertEqual(set(self.names) - {"manifest.json"}, set(listed))
        for required in ("incident.json", "report.html", "README.txt", "evidence/endpoint.json", "audit/audit.jsonl"):
            self.assertIn(required, listed)

    def test_incident_json_is_full_incident(self):
        loaded = json.loads(self.contents["incident.json"].decode("utf-8"))
        self.assertEqual(loaded, self.incident)
        self.assertIn(b"\n", self.contents["incident.json"])  # pretty printed
        self.assertIn("代理配置漂移".encode("utf-8"), self.contents["incident.json"])

    def test_report_html_rendered(self):
        html = self.contents["report.html"].decode("utf-8")
        self.assertIn("<!DOCTYPE html>", html)
        self.assertIn("NetOps 诊断报告", html)
        self.assertIn("代理配置漂移", html)
        self.assertIn(MAIN_ID, html)

    def test_evidence_files_written(self):
        endpoint = json.loads(self.contents["evidence/endpoint.json"].decode("utf-8"))
        self.assertEqual(endpoint, self.incident["evidence"]["endpoint"])
        device = json.loads(self.contents["evidence/device.json"].decode("utf-8"))
        self.assertEqual(device["meta"]["device"], "SW-TEST")
        pcap_ev = json.loads(self.contents["evidence/pcap.json"].decode("utf-8"))
        self.assertEqual(pcap_ev["meta"]["packets"], 12)
        notes = json.loads(self.contents["evidence/notes.json"].decode("utf-8"))
        self.assertEqual(notes, ["自定义证据", {"k": "v"}])

    def test_audit_only_contains_matching_ids(self):
        text = self.contents["audit/audit.jsonl"].decode("utf-8")
        lines = [line for line in text.splitlines() if line.strip()]
        self.assertEqual(len(lines), 4)
        records = [json.loads(line) for line in lines]
        ids = [rec["incident_id"] for rec in records]
        self.assertEqual(set(ids), {MAIN_ID, RETEST_ID, PARENT_ID})
        self.assertNotIn(UNRELATED_ID, text)
        self.assertNotIn("broken json", text)
        self.assertTrue(text.endswith("\n"))
        triggers = [rec.get("trigger") for rec in records]
        self.assertIn("cli-apply", triggers)
        self.assertIn("retest", triggers)

    def test_pcap_attachment_copied(self):
        name = "attachments/pcap/capture-demo.pcap"
        self.assertEqual(self.contents[name], self.fx["pcap_bytes"])

    def test_backup_copied_once_even_if_referenced_twice(self):
        backup_names = [n for n in self.names if n.startswith("backups/")]
        self.assertEqual(backup_names, [f"backups/{self.fx['backup'].name}"])
        loaded = json.loads(self.contents[backup_names[0]].decode("utf-8"))
        self.assertEqual(loaded, self.fx["backup_data"])

    def test_related_retest_and_parent_included(self):
        retest = json.loads(self.contents[f"related/{RETEST_ID}.json"].decode("utf-8"))
        self.assertEqual(retest["id"], RETEST_ID)
        self.assertEqual(retest["decision"]["diagnosis"], "正常")
        retest_html = self.contents[f"related/{RETEST_ID}.html"].decode("utf-8")
        self.assertIn("<!DOCTYPE html>", retest_html)
        self.assertIn("复测正常", retest_html)
        parent = json.loads(self.contents[f"related/{PARENT_ID}.json"].decode("utf-8"))
        self.assertEqual(parent["id"], PARENT_ID)
        parent_html = self.contents[f"related/{PARENT_ID}.html"].decode("utf-8")
        self.assertIn("DNS 解析失败", parent_html)

    def test_readme_mentions_diagnosis_advice_and_files(self):
        readme = self.contents["README.txt"].decode("utf-8")
        self.assertIn("NetOps 诊断包", readme)
        self.assertIn(MAIN_ID, readme)
        self.assertIn("代理配置漂移", readme)
        self.assertIn("ACT_PROXY_FIX", readme)
        self.assertIn("关闭失效的系统代理", readme)
        self.assertIn("PC-TEST", readme)
        self.assertIn("SW-TEST", readme)
        self.assertIn("report.html", readme)
        self.assertIn("manifest.json", readme)
        self.assertIn(f"related/{RETEST_ID}.json", readme)
        self.assertIn(f"backups/{self.fx['backup'].name}", readme)
        self.assertIn("发送给同事", readme)


class BundleRobustnessTests(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.root = Path(self._td.name)
        self.fx = _make_fixture(self.root)
        self.logs = self.fx["logs"]
        self.incident = self.fx["incident"]

    def test_second_export_does_not_overwrite_first(self):
        with mock.patch("netops.bundle._now_stamp", return_value="20261220-120000"):
            p1 = export_bundle(self.incident, self.logs)
            p2 = export_bundle(self.incident, self.logs)
            p3 = export_bundle(self.incident, self.logs)
        self.assertEqual(p1.name, f"NetOps-{MAIN_ID}-bundle-20261220-120000.zip")
        self.assertEqual(p2.name, f"NetOps-{MAIN_ID}-bundle-20261220-120000-1.zip")
        self.assertEqual(p3.name, f"NetOps-{MAIN_ID}-bundle-20261220-120000-2.zip")
        self.assertEqual(len({p1, p2, p3}), 3)
        for p in (p1, p2, p3):
            self.assertTrue(p.is_file())
            with zipfile.ZipFile(p) as zf:
                self.assertIsNone(zf.testzip())
                self.assertIn("manifest.json", zf.namelist())
        # first archive was not modified by the later exports
        with zipfile.ZipFile(p1) as zf:
            self.assertEqual(json.loads(zf.read("incident.json").decode("utf-8")), self.incident)

    def test_existing_archive_with_same_stamp_is_not_overwritten(self):
        bundles = self.logs / "bundles"
        bundles.mkdir(parents=True, exist_ok=True)
        existing = bundles / f"NetOps-{MAIN_ID}-bundle-20261220-120000.zip"
        existing.write_bytes(b"not a zip, pre-existing")
        with mock.patch("netops.bundle._now_stamp", return_value="20261220-120000"):
            p = export_bundle(self.incident, self.logs)
        self.assertEqual(p.name, existing.name[:-4] + "-1.zip")
        self.assertEqual(existing.read_bytes(), b"not a zip, pre-existing")
        with zipfile.ZipFile(p) as zf:
            self.assertIsNone(zf.testzip())

    def test_custom_out_dir_created_recursively(self):
        out = self.root / "nested" / "deep" / "out"
        p = export_bundle(self.incident, self.logs, out_dir=out)
        self.assertEqual(p.parent, out)
        self.assertTrue(p.is_file())
        self.assertFalse((self.logs / "bundles").exists())

    def test_unsafe_incident_id_sanitized(self):
        inc = copy.deepcopy(self.incident)
        inc["id"] = "../../evil id/<script>alert(1)</script>"
        inc["evidence"]["../weird key"] = {"x": 1}
        inc["evidence"]["a/b"] = {"which": "slash"}
        inc["evidence"]["a_b"] = {"which": "underscore"}
        inc["retests"].append({"incident_id": "../../secret"})
        p = export_bundle(inc, self.logs)
        self.assertEqual(p.parent, self.logs / "bundles")
        self.assertRegex(p.name, ZIP_NAME_RE)
        self.assertNotIn("..", p.name)
        self.assertNotIn("/", p.name)
        self.assertNotIn("\\", p.name)
        self.assertIn("evil_id__script_alert_1___script", p.name)
        with zipfile.ZipFile(p) as zf:
            self.assertIsNone(zf.testzip())
            names = zf.namelist()
            manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
            readme = zf.read("README.txt").decode("utf-8")
        for name in names:
            self.assertTrue(_is_safe_arcname(name), name)
            self.assertNotIn("..", name.split("/"))
        self.assertIn("evidence/weird_key.json", names)
        self.assertIn("evidence/a_b.json", names)
        self.assertIn("evidence/a_b-1.json", names)
        self.assertIn("a_b-1.json", json.dumps(manifest["files"]))
        # unsafe linked retest id must never be read from outside logs/incidents
        self.assertFalse(any("secret" in n for n in names))
        self.assertTrue(any("secret" in item["path"] and "非法" in item["reason"] for item in manifest["skipped"]))
        self.assertIn("evil id", readme)

    def test_missing_optional_files_are_skipped_not_fatal(self):
        empty_logs = self.root / "bare-logs"
        empty_logs.mkdir()
        inc = {
            "id": "20261220-130000-001",
            "ts": "2026-12-20T13:00:00+08:00",
            "trigger": "cli",
            "evidence": {"pcap": {"meta": {"packets": 0, "file": str(self.root / "no-such-dir" / "gone.pcap")}}},
            "decision": {
                "diagnosis": "DNS 解析失败",
                "confidence": "low",
                "evidence": ["endpoint: DNS 查询失败"],
                "advice": ["检查 DNS 配置"],
                "action": "ACT_DNS_REPAIR",
                "action_params": {},
                "rollback_plan": "无",
                "requires_approval": True,
            },
            "execution": {"backup_file": str(self.root / "no-such-backups" / "gone.json")},
            "retests": [{"incident_id": "missing-retest"}],
            "retest_of": "missing-parent",
        }
        p = export_bundle(inc, empty_logs)
        self.assertEqual(p.parent, empty_logs / "bundles")
        with zipfile.ZipFile(p) as zf:
            self.assertIsNone(zf.testzip())
            names = zf.namelist()
            manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
            readme = zf.read("README.txt").decode("utf-8")
        self.assertIn("incident.json", names)
        self.assertIn("report.html", names)
        self.assertIn("README.txt", names)
        self.assertIn("manifest.json", names)
        self.assertFalse(any(n.startswith(("attachments/", "backups/", "related/", "audit/")) for n in names))
        skipped_paths = {item["path"]: item["reason"] for item in manifest["skipped"]}
        self.assertIn("audit/audit.jsonl", skipped_paths)
        self.assertIn("attachments/pcap/gone.pcap", skipped_paths)
        self.assertIn("backups/gone.json", skipped_paths)
        self.assertIn("related/missing-retest.json", skipped_paths)
        self.assertIn("related/missing-parent.json", skipped_paths)
        for reason in skipped_paths.values():
            self.assertTrue(reason)
        self.assertIn("DNS 解析失败", readme)
        self.assertIn("未打包的可选内容", readme)
        for item in manifest["skipped"]:
            self.assertIn(item["path"], readme)

    def test_minimal_incident_without_id_or_fields(self):
        logs = self.root / "minimal-logs"
        logs.mkdir()
        p = export_bundle({}, logs)
        self.assertRegex(p.name, r"^NetOps-incident-bundle-[0-9]{8}-[0-9]{6}[.]zip$")
        with zipfile.ZipFile(p) as zf:
            self.assertIsNone(zf.testzip())
            manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
            readme = zf.read("README.txt").decode("utf-8")
            self.assertIn("report.html", zf.namelist())
        self.assertEqual(manifest["schema"], SCHEMA)
        self.assertIsNone(manifest["incident_id"])
        self.assertEqual(manifest["diagnosis"], "未知")
        self.assertIsNone(manifest["action"])
        self.assertIn("未知", readme)

    def test_report_html_failure_degrades_gracefully(self):
        with mock.patch("netops.audit.report_html", side_effect=RuntimeError("report boom")):
            p = export_bundle(self.incident, self.logs)
        with zipfile.ZipFile(p) as zf:
            self.assertIsNone(zf.testzip())
            names = zf.namelist()
            manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        self.assertNotIn("report.html", names)
        self.assertNotIn(f"related/{RETEST_ID}.html", names)
        self.assertIn(f"related/{RETEST_ID}.json", names)
        skipped = {item["path"]: item["reason"] for item in manifest["skipped"]}
        self.assertIn("report.html", skipped)
        self.assertIn("report boom", skipped["report.html"])
        self.assertIn(f"related/{RETEST_ID}.html", skipped)
        self.assertIn(f"related/{PARENT_ID}.html", skipped)

    def test_large_pcap_attachment_is_skipped(self):
        with mock.patch("netops.bundle.MAX_ATTACHMENT_BYTES", 16):
            self.assertGreater(len(self.fx["pcap_bytes"]), 16)
            p = export_bundle(self.incident, self.logs)
        with zipfile.ZipFile(p) as zf:
            self.assertIsNone(zf.testzip())
            names = zf.namelist()
            manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        self.assertFalse(any(n.startswith("attachments/") for n in names))
        items = [item for item in manifest["skipped"] if item["path"] == "attachments/pcap/capture-demo.pcap"]
        self.assertEqual(len(items), 1)
        self.assertIn("过大", items[0]["reason"])
        self.assertIn("16", items[0]["reason"])
        self.assertIn("上限", items[0]["reason"])
        self.assertEqual(MAX_ATTACHMENT_BYTES, 200 * 1024 * 1024)

    def test_relative_pcap_path_resolved_against_logs_dir(self):
        inc = copy.deepcopy(self.incident)
        inc["evidence"]["pcap"]["meta"]["file"] = "pcap/capture-demo.pcap"
        p = export_bundle(inc, self.logs)
        with zipfile.ZipFile(p) as zf:
            self.assertIn("attachments/pcap/capture-demo.pcap", zf.namelist())
            self.assertEqual(zf.read("attachments/pcap/capture-demo.pcap"), self.fx["pcap_bytes"])

    def test_corrupt_related_incident_is_skipped(self):
        bad_id = "bad-linked-001"
        (self.logs / "incidents" / f"{bad_id}.json").write_text("{not valid json", encoding="utf-8")
        inc = copy.deepcopy(self.incident)
        inc["retests"].append({"incident_id": bad_id})
        p = export_bundle(inc, self.logs)
        with zipfile.ZipFile(p) as zf:
            self.assertIsNone(zf.testzip())
            names = zf.namelist()
            manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        self.assertNotIn(f"related/{bad_id}.json", names)
        self.assertTrue(any(item["path"] == f"related/{bad_id}.json" and "解析" in item["reason"] for item in manifest["skipped"]))

    def test_failed_zip_write_leaves_no_partial_archive(self):
        with mock.patch.object(zipfile.ZipFile, "writestr", side_effect=RuntimeError("disk full")):
            with self.assertRaises(RuntimeError):
                export_bundle(self.incident, self.logs)
        bundles = self.logs / "bundles"
        self.assertEqual(list(bundles.glob("*.zip")) if bundles.exists() else [], [])

    def test_unicode_attachment_basename_preserved_and_safe(self):
        raw = self.root / "抓包 样本 (1).pcap"
        raw.write_bytes(b"pcap-data-for-unicode-name")
        inc = copy.deepcopy(self.incident)
        inc["evidence"]["pcap"]["meta"]["file"] = str(raw)
        p = export_bundle(inc, self.logs)
        with zipfile.ZipFile(p) as zf:
            self.assertIsNone(zf.testzip())
            names = zf.namelist()
            arc = "attachments/pcap/抓包 样本 (1).pcap"
            self.assertIn(arc, names)
            self.assertEqual(zf.read(arc), b"pcap-data-for-unicode-name")
            for name in names:
                self.assertTrue(_is_safe_arcname(name), name)
                self.assertNotIn("..", name)
                self.assertFalse(name.startswith("/"))


class BundleHelperTests(unittest.TestCase):
    def test_safe_name(self):
        self.assertEqual(_safe_name("../evil/path"), "evil_path")
        self.assertEqual(_safe_name("a b:c"), "a_b_c")
        self.assertEqual(_safe_name(".."), "item")
        self.assertEqual(_safe_name(""), "item")
        self.assertEqual(_safe_name(None, "incident"), "incident")
        self.assertEqual(_safe_name("20261220-120000-001"), "20261220-120000-001")
        self.assertEqual(_safe_name("CON"), "CON")
        self.assertTrue(_safe_name("x" * 200, max_len=80))
        self.assertLessEqual(len(_safe_name("x" * 200, max_len=80)), 80)
        for raw in ("../x", "/abs/path", "C:\\temp\\a b", "a\x00b", "<script>"):
            safe = _safe_name(raw)
            self.assertRegex(safe, r"^[0-9A-Za-z._-]+$")
            self.assertNotIn("/", safe)
            self.assertNotIn("..", safe)

    def test_is_safe_arcname(self):
        self.assertTrue(_is_safe_arcname("evidence/endpoint.json"))
        self.assertTrue(_is_safe_arcname("README.txt"))
        self.assertFalse(_is_safe_arcname(""))
        self.assertFalse(_is_safe_arcname("../secret.json"))
        self.assertFalse(_is_safe_arcname("evidence/../../secret.json"))
        self.assertFalse(_is_safe_arcname("/etc/passwd"))
        self.assertFalse(_is_safe_arcname("a\\b.json"))
        self.assertFalse(_is_safe_arcname("C:\\temp\\x.json"))
        self.assertFalse(_is_safe_arcname("evidence//x.json"))
        self.assertFalse(_is_safe_arcname("evidence/./x.json"))

    def test_safe_basename(self):
        self.assertEqual(_safe_basename("C:\\logs\\pcap\\抓包 样本 (1).pcap"), "抓包 样本 (1).pcap")
        self.assertEqual(_safe_basename("../../evil.pcap"), "evil.pcap")
        self.assertEqual(_safe_basename(".."), "file")
        self.assertEqual(_safe_basename(""), "file")
        self.assertEqual(_safe_basename("a..b.pcap"), "a.b.pcap")
        self.assertEqual(_safe_basename("weird:name?.pcap"), "weird_name_.pcap")
        self.assertEqual(_safe_basename(" .hidden.pcap"), "hidden.pcap")
        for raw in ("../x.pcap", "/abs/y.pcap", "C:\\z\\w.pcap", ".hidden.pcap", "a\x00b.pcap"):
            name = _safe_basename(raw)
            self.assertTrue(_is_safe_arcname("attachments/pcap/" + name), (raw, name))
            self.assertNotIn("..", name)

    def test_sha256(self):
        self.assertEqual(_sha256(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        self.assertEqual(_sha256(b""), hashlib.sha256(b"").hexdigest())


if __name__ == "__main__":
    unittest.main()
