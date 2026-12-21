import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from netops import cli
from netops.audit import report_html
from netops.collect import batch as batch_mod
from netops.collect import device as dv
from netops.decide.engine import decide
from netops.device import analysis, names

ROOT = Path(__file__).resolve().parents[2]
VC = Path(__file__).resolve().parent / "fixtures" / "vendor_configs"
TABLE = ROOT / "netops" / "action_codes.json"
REAL = ROOT / "device_running_config.txt"
NO_TABLE = Path(__file__).resolve().parent / "fixtures" / "does_not_exist.json"


class ComplianceIntegrationTests(unittest.TestCase):
    def test_real_huawei_security_and_compliance_surfaces(self):
        ev = dv.collect_from_file(REAL)
        sec = ev.get("security") or {}
        self.assertTrue(sec.get("telnet_lines"))
        self.assertTrue(sec.get("http_plain_lines"))
        self.assertTrue(sec.get("weak_password_policy_lines"))
        self.assertEqual(sec.get("plaintext_password_lines"), [])  # irreversible-cipher is strong
        findings = analysis.config_compliance(ev)
        ids = {f["id"] for f in findings}
        self.assertTrue({"telnet", "http_plain", "weak_password_policy",
                         "trunk_overpermit", "stp_guard"} <= ids, ids)
        telnet = next(f for f in findings if f["id"] == "telnet")
        self.assertTrue(telnet["commands"])
        rows = dict(analysis.config_overview(ev))
        self.assertIn("合规检查", rows)
        self.assertIn("风险", rows["合规检查"])
        self.assertIn("合规检查", analysis.config_summary(ev))
        d = decide(ev, table_path=TABLE)
        html = report_html({"id": "x", "ts": "t", "trigger": "test", "mode": "test",
                            "evidence": {"device": ev}, "decision": d})
        self.assertIn("合规·错误", html)
        self.assertIn("Telnet 明文管理启用", html)
        self.assertIn("以上" if False else "建议命令", html)

    def test_h3c_fixture_has_interface_compliance_and_batch_item(self):
        res = batch_mod.analyze_device_files([VC / "h3c_switch.txt"], table_path=TABLE)
        item = res["items"][0]
        self.assertIn("compliance", item)
        ids = {f["id"] for f in item["compliance"]}
        self.assertIn("trunk_overpermit", ids)
        self.assertIn("stp_guard", ids)
        self.assertIn("合规检查", item["overview"])
        self.assertIn("发现 2 项风险", item["overview"]["合规检查"])
        self.assertIn("合规检查", item["summary"])

    def test_old_evidence_without_security_only_runs_interface_checks(self):
        old = {
            "schema": "netops.device-evidence.v1",
            "meta": {"device": "OLD-SW", "vendor": "huawei_vrp"},
            "interfaces": {
                "GigabitEthernet0/0/1": {"name": "GigabitEthernet0/0/1", "kind": "physical",
                                        "link_type": "trunk", "pvid": 10, "allow_pass": ["all"]},
                "GigabitEthernet0/0/2": {"name": "GigabitEthernet0/0/2", "kind": "physical",
                                        "link_type": "access", "pvid": 10, "allow_pass": []},
            },
            "stp": {"mode": None, "disabled_ports": []},
        }
        findings = analysis.config_compliance(old)
        ids = {f["id"] for f in findings}
        self.assertEqual(ids, {"trunk_overpermit", "stp_guard"})
        self.assertNotIn("telnet", ids)  # absence of security section never invents text findings
        self.assertIn("风险", dict(analysis.config_overview(old))["合规检查"])
        empty_old = {"meta": {"vendor": "huawei_vrp"}, "interfaces": {}}
        self.assertIn("旧证据未含安全项", dict(analysis.config_overview(empty_old))["合规检查"])

    def test_interface_name_normalization_detects_renamed_drift(self):
        text = (VC / "h3c_switch.txt").read_text(encoding="utf-8")
        base_text = text.replace("interface GigabitEthernet1/0/1", "interface GE1/0/1")
        base_text = base_text.replace(" port trunk pvid vlan 10", " port trunk pvid vlan 20", 1)
        self.assertNotEqual(text, base_text)
        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "base.txt"
            base.write_text(base_text, encoding="utf-8")
            ev = dv.collect_from_file(VC / "h3c_switch.txt", intent_file=base)
        diffs = analysis.intent_diffs(ev)
        self.assertTrue(diffs)
        self.assertTrue(any(d.startswith("GigabitEthernet1/0/1:") and "pvid" in d for d in diffs), diffs)
        d = decide(ev, table_path=TABLE)
        self.assertEqual(d["diagnosis"], "配置漂移")
        self.assertTrue(any("pvid 期望 20 / 实际 10" in e for e in d["evidence"]))
        # same canonical name => drift rule, not 'only common interfaces' skip
        self.assertIn("GigabitEthernet1/0/1", d["action_params"].get("interfaces", []))

    def test_names_canonical_examples(self):
        for raw in ("GigabitEthernet1/0/1", "GigabitEthernet 1/0/1", "GE1/0/1", "Gi1/0/1"):
            self.assertEqual(names.canonical_ifname(raw), "ge1/0/1")
        self.assertEqual(names.canonical_ifname("ge-0/0/0"), "ge-0/0/0")
        self.assertEqual(names.canonical_ifname("Eth-Trunk1"), "agg1")

    def test_multi_baseline_auto_select_by_device_name(self):
        actual_h3c = (VC / "h3c_switch.txt").read_text(encoding="utf-8")
        h3c_base = actual_h3c.replace(" port trunk pvid vlan 10", " port trunk pvid vlan 20", 1)
        cisco_text = (VC / "cisco_switch.txt").read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td) / "baselines"
            bdir.mkdir()
            (bdir / "h3c_base.txt").write_text(h3c_base, encoding="utf-8")
            (bdir / "cisco_base.txt").write_text(cisco_text, encoding="utf-8")
            # single config auto-selects matching baseline by device name
            ev = dv.collect_from_file(VC / "h3c_switch.txt", intent_file=bdir)
            self.assertTrue(ev["intent"].get("auto"))
            self.assertEqual(ev["intent"]["matched_by"], "device")
            self.assertTrue(ev["intent"]["source"].endswith("h3c_base.txt"))
            d = decide(ev, table_path=NO_TABLE)
            self.assertEqual(d["diagnosis"], "配置漂移")
            self.assertIn("自动匹配", dict(analysis.config_overview(ev))["规划基线"])
            # batch: per-file auto-selection from baseline directory
            res = batch_mod.analyze_device_files(
                [VC / "h3c_switch.txt", VC / "cisco_switch.txt"],
                table_path=TABLE, intent_dir=bdir)
            by = {Path(i["file"]).name: i for i in res["items"]}
            self.assertEqual(by["h3c_switch.txt"]["diagnosis"], "配置漂移")
            self.assertTrue(by["h3c_switch.txt"]["intent_source"].endswith("h3c_base.txt"))
            self.assertTrue(by["cisco_switch.txt"]["intent_source"].endswith("cisco_base.txt"))
            self.assertNotEqual(by["cisco_switch.txt"]["diagnosis"], "配置漂移")

    def test_multi_baseline_no_match_records_error_and_skips_drift(self):
        text = (VC / "h3c_switch.txt").read_text(encoding="utf-8").replace("H3C-SW01", "OTHER-SW")
        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td) / "baselines"
            bdir.mkdir()
            h3c_text = (VC / "h3c_switch.txt").read_text(encoding="utf-8")
            (bdir / "h3c_base.txt").write_text(h3c_text.replace("pvid vlan 10", "pvid vlan 20"),
                                                encoding="utf-8")
            (bdir / "h3c_base2.txt").write_text(h3c_text.replace("H3C-SW01", "H3C-SW02"),
                                                 encoding="utf-8")
            actual = Path(td) / "other.txt"
            actual.write_text(text, encoding="utf-8")
            ev = dv.collect_from_file(actual, intent_file=bdir)
            self.assertNotIn("intent", ev)
            self.assertTrue(any(e.get("section") == "intent" for e in ev.get("errors", [])))
            self.assertNotIn("规划基线", dict(analysis.config_overview(ev)))
            d = decide(ev, table_path=NO_TABLE)
            self.assertNotEqual(d["diagnosis"], "配置漂移")

    def test_cli_collect_intent_dir(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bdir = root / "baselines"
            bdir.mkdir()
            h3c_base = (VC / "h3c_switch.txt").read_text(encoding="utf-8").replace(
                " port trunk pvid vlan 10", " port trunk pvid vlan 20", 1)
            (bdir / "h3c_base.txt").write_text(h3c_base, encoding="utf-8")
            cfg = root / "cfg.json"
            cfg.write_text(json.dumps({"paths": {"logs_dir": str(root / "logs"),
                                             "action_codes": str(TABLE),
                                             "inventory": str(root / "inv.json")}}), encoding="utf-8")
            out = root / "bundle.json"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(["--config", str(cfg), "collect", "--device",
                               "--config-file", str(VC / "h3c_switch.txt"),
                               "--intent-dir", str(bdir), "--out", str(out)])
            self.assertEqual(rc, 0)
            bundle = json.loads(out.read_text(encoding="utf-8"))
            dev = bundle["device"]
            self.assertTrue(dev["intent"].get("auto"))
            self.assertTrue(dev["intent"]["source"].endswith("h3c_base.txt"))
            self.assertIn("security", dev)


if __name__ == "__main__":
    unittest.main()