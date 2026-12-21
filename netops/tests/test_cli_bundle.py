import contextlib
import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from netops import cli

ACTION_CODES = Path(__file__).resolve().parents[1] / "action_codes.json"


class CliBundleTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.root = Path(self.td.name)
        self.logs = self.root / "logs"
        self.logs.mkdir()
        self.cfg_file = self.root / "cfg.json"
        self.cfg_file.write_text(json.dumps({
            "paths": {
                "logs_dir": str(self.logs),
                "action_codes": str(ACTION_CODES),
                "inventory": str(self.root / "inventory.json"),
            }
        }, ensure_ascii=False), encoding="utf-8")
        self.pcap = self.logs / "pcap" / "demo.pcap"
        self.pcap.parent.mkdir(parents=True, exist_ok=True)
        self.pcap.write_bytes(b"pcap-demo-bytes")
        self.inc_id = "20261220-180000-001"
        inc = {
            "schema": "netops.incident.v1",
            "id": self.inc_id,
            "ts": "2026-12-20T18:00:00+08:00",
            "trigger": "cli",
            "mode": "read-only",
            "mutations": [],
            "evidence": {
                "endpoint": {"schema": "netops.evidence.v2", "meta": {"mutated": False},
                             "errors": [{"section": "probe", "error": "demo"}]},
                "pcap": {"schema": "netops.pcap-evidence.v1",
                         "meta": {"file": str(self.pcap), "packets": 1, "bytes": 15},
                         "experts": []},
            },
            "decision": {
                "diagnosis": "DNS 解析失败", "confidence": "high",
                "evidence": ["demo evidence"], "advice": ["flush dns"],
                "action": "ACT_DNS_REPAIR", "action_params": {},
                "rollback_plan": "清缓存无需回滚", "requires_approval": True,
            },
            "extra": {},
        }
        self.inc_file = self.logs / "incidents" / f"{self.inc_id}.json"
        self.inc_file.parent.mkdir(parents=True, exist_ok=True)
        self.inc_file.write_text(json.dumps(inc, ensure_ascii=False, indent=2), encoding="utf-8")
        self.audit = self.logs / "audit.jsonl"
        self.audit.write_text(
            json.dumps({"ts": "2026-12-20T18:00:00+08:00", "incident_id": self.inc_id, "trigger": "cli"}) + "\n"
            + json.dumps({"ts": "2026-12-20T18:01:00+08:00", "incident_id": "other", "trigger": "cli"}) + "\n",
            encoding="utf-8",
        )
        self.routes = Path(__file__).resolve().parents[2] / "netops" / "logs"

    def _run_cli(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cli.main(["--config", str(self.cfg_file), *argv])
        text = out.getvalue().strip()
        return rc, (json.loads(text) if text else None)

    def test_bundle_command_exports_zip_and_prints_json(self):
        rc, out = self._run_cli("bundle", self.inc_id)
        self.assertEqual(rc, 0)
        self.assertEqual(out["incident_id"], self.inc_id)
        bundle = Path(out["bundle"])
        self.assertTrue(bundle.is_file())
        self.assertEqual(bundle.parent, self.logs / "bundles")
        self.assertEqual(out["size"], bundle.stat().st_size)
        with zipfile.ZipFile(bundle) as zf:
            self.assertIsNone(zf.testzip())
            names = set(zf.namelist())
            self.assertIn("manifest.json", names)
            self.assertIn("incident.json", names)
            self.assertIn("report.html", names)
            self.assertIn("evidence/endpoint.json", names)
            self.assertIn("evidence/pcap.json", names)
            self.assertIn("attachments/pcap/demo.pcap", names)
            self.assertIn("audit/audit.jsonl", names)
            self.assertIn("README.txt", names)
            audit_text = zf.read("audit/audit.jsonl").decode("utf-8")
            self.assertIn(self.inc_id, audit_text)
            self.assertNotIn("other", audit_text)
            manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
            self.assertEqual(manifest["schema"], "netops.bundle.v1")
            self.assertEqual(manifest["incident_id"], self.inc_id)

    def test_bundle_command_respects_out_dir(self):
        out_dir = self.root / "custom-out"
        rc, out = self._run_cli("bundle", self.inc_id, "--out-dir", str(out_dir))
        self.assertEqual(rc, 0)
        self.assertEqual(Path(out["bundle"]).parent, out_dir)
        self.assertTrue(Path(out["bundle"]).is_file())

    def test_bundle_unknown_incident_returns_error(self):
        # _load_incident raises FileNotFoundError -> main prints error to stderr and returns 1
        err = io.StringIO()
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(["--config", str(self.cfg_file), "bundle", "no-such-incident"])
        self.assertEqual(rc, 1)
        self.assertIn("not found", err.getvalue())

    def test_parser_lists_closure_commands(self):
        help_text = cli.build_parser().format_help()
        for cmd in ("retest", "rollback", "bundle"):
            self.assertIn(cmd, help_text)


if __name__ == "__main__":
    unittest.main()