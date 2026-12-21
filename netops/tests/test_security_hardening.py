"""Security hardening tests: sample anonymization, export redaction, SSH host keys."""
from __future__ import annotations

import copy
import ipaddress
import json
import re
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from netops import config as config_mod
from netops.audit import export_report, report_html
from netops.bundle import REDACTED, export_bundle, redact_secrets, redact_text
from netops.collect import device as dv
from netops.device import analysis, huawei_vrp
from netops.gui import presenters

ROOT = Path(__file__).resolve().parents[2]
REAL = ROOT / "device_running_config.txt"
OLD_NAME = "YunCun" + "Chu"


def _ipv4s(text: str) -> list[str]:
    return re.findall(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])", text)


class SampleAnonymizationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = REAL.read_text(encoding="utf-8")
        cls.parsed = huawei_vrp.parse_running_config(cls.text)

    def test_no_old_identifiers_or_rfc1918(self):
        self.assertNotIn(OLD_NAME, self.text)
        self.assertNotIn("ZX-0", self.text)
        self.assertNotIn("NeiWng", self.text)
        self.assertEqual(
            re.findall(r"(?<![\d.])(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)\d+", self.text),
            [],
        )
        self.assertIn("sysname NetOps-Lab-SW01", self.text)
        self.assertTrue(self.text.rstrip().endswith("<NetOps-Lab-SW01>"))
        self.assertIn("<REDACTED_DEVICE_HASH>", self.text)
        self.assertIn("irreversible-cipher", self.text)

    def test_all_addresses_come_from_documentation_or_benchmark_ranges(self):
        docs = [ipaddress.ip_network(n) for n in (
            "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "198.18.0.0/15")]
        seen = set()
        for ip in _ipv4s(self.text):
            if ip.startswith("255."):
                continue
            seen.add(ip)
            addr = ipaddress.ip_address(ip)
            self.assertTrue(any(addr in net for net in docs), ip)
        self.assertEqual(len(seen), 108)

    def test_representative_mapping_preserves_subnet_relations(self):
        self.assertEqual(self.parsed["device"], "NetOps-Lab-SW01")
        ifaces = self.parsed["interfaces"]
        self.assertEqual(ifaces["Vlanif10"]["ip"]["address"], "192.0.2.1")
        self.assertEqual(ifaces["Vlanif10"]["ip"]["mask"], "255.255.255.0")
        self.assertEqual(ifaces["Vlanif20"]["ip"]["address"], "198.51.100.1")
        self.assertEqual(ifaces["Vlanif1023"]["ip"]["address"], "198.18.13.1")
        self.assertEqual(ifaces["Vlanif1023"]["ip"]["mask"], "255.255.255.252")
        self.assertEqual(ifaces["Vlanif3004"]["ip"]["address"], "203.0.113.1")
        # 172.16.X.Y -> 198.18.(X-12).Y keeps every /30 block and host offset.
        self.assertEqual(ifaces["XGigabitEthernet1/0/24.2"]["ip"]["address"], "198.18.0.1")
        self.assertEqual(ifaces["XGigabitEthernet1/0/29.2"]["ip"]["address"], "198.18.5.1")
        self.assertEqual(ifaces["XGigabitEthernet1/0/30"]["ip"]["address"], "198.18.7.9")
        self.assertEqual(ifaces["XGigabitEthernet1/0/36.9"]["ip"]["address"], "198.18.12.29")
        self.assertEqual(len(ifaces), 207)

    def test_l3_subnets_are_unique_and_non_overlapping(self):
        networks = []
        for info in self.parsed["interfaces"].values():
            ip = info.get("ip")
            if isinstance(ip, dict) and ip.get("address") and ip.get("mask"):
                iface = ipaddress.ip_interface(f"{ip['address']}/{ip['mask']}")
                networks.append(iface.network)
        self.assertEqual(len(networks), len(set(networks)))
        self.assertEqual(sum(1 for n in networks if n.prefixlen == 30), 105)
        self.assertEqual(sum(1 for n in networks if n.prefixlen == 24), 3)

    def test_examples_use_anonymized_name_and_explicit_community(self):
        inv = json.loads((ROOT / "netops" / "inventory.example.json").read_text(encoding="utf-8"))
        names = [d.get("name") for d in inv["devices"]]
        self.assertIn("NetOps-Lab-SW01", names)
        self.assertNotIn(OLD_NAME + "-SW01", json.dumps(inv, ensure_ascii=False))
        snmp = next(d for d in inv["devices"] if d.get("protocol") == "snmp")
        self.assertTrue(snmp.get("snmp_community"))
        self.assertNotEqual(snmp.get("snmp_community"), "public")
        for rel in ("netops/inventory.example.json", "netops/config.example.json"):
            self.assertNotIn(OLD_NAME, (ROOT / rel).read_text(encoding="utf-8"))

    def test_old_device_name_absent_from_netops_tree(self):
        hits = []
        for p in (ROOT / "netops").rglob("*"):
            if not p.is_file() or p.suffix not in (".py", ".json", ".txt", ".md"):
                continue
            if "logs" in p.parts or "__pycache__" in p.parts:
                continue
            try:
                if OLD_NAME in p.read_text(encoding="utf-8", errors="ignore"):
                    hits.append(str(p.relative_to(ROOT)))
            except OSError:
                continue
        self.assertEqual(hits, [])

    def test_config_defaults_and_example_agree_on_host_key_keys(self):
        defaults = config_mod.DEFAULTS["device"]
        self.assertEqual(defaults["ssh_known_hosts"], "netops/known_hosts")
        self.assertEqual(defaults["ssh_host_key_checking"], "accept-new")
        example = json.loads((ROOT / "netops" / "config.example.json").read_text(encoding="utf-8"))
        for key in ("ssh_timeout_s", "ssh_known_hosts", "ssh_host_key_checking"):
            self.assertEqual(example["device"][key], defaults[key], key)


class RedactionHelperTests(unittest.TestCase):
    MASKED = [
        ("local-user admin password simple S3cretAlpha", "S3cretAlpha"),
        ("local-user ops password cipher S3cretBravo", "S3cretBravo"),
        ("local-user admin password simple pass word with spaces", "pass word with spaces"),
        ("local-user admin password irreversible-cipher <REDACTED_DEVICE_HASH>", "S3cretRomeo"),
        ("password simple S3cretCharlie", "S3cretCharlie"),
        ("password cipher S3cretDelta", "S3cretDelta"),
        ("set authentication password simple S3cretEcho", "S3cretEcho"),
        ("username admin password 0 S3cretGolf", "S3cretGolf"),
        ("username guest password S3cretHotel", "S3cretHotel"),
        ("username ruijie password 7 S3cretIndia", "S3cretIndia"),
        ('username spaced password 0 "S3cret Quebec"', "S3cret Quebec"),
        ("enable password 0 S3cretKilo", "S3cretKilo"),
        ("password 0 S3cretMike", "S3cretMike"),
        ("username bob secret 0 S3cretNovember", "S3cretNovember"),
        ("username dave secret 5 S3cretSierra", "S3cretSierra"),
        ("enable secret 5 S3cretVictor", "S3cretVictor"),
        ("set system root-authentication plain-text-password-value S3cretPapa", "S3cretPapa"),
        ("set system root-authentication encrypted-password S3cretWhiskey", "S3cretWhiskey"),
        ("snmp-agent community read cipher S3cretXray", "S3cretXray"),
        ("snmp-agent community write S3cretYankee", "S3cretYankee"),
        ("snmp-server community S3cretZulu RO", "S3cretZulu"),
        ("set snmp community S3cretOne", "S3cretOne"),
        ("snmp community S3cretTwo", "S3cretTwo"),
        ("snmp-server user admin grp1 v3 auth sha S3cretAuth", "S3cretAuth"),
        ("snmp-server user admin grp1 v3 auth sha S3cretA3 priv aes 128 S3cretP3", "S3cretA3"),
        ("snmp-agent usm-user v3 admin group ag1 authentication-mode sha cipher S3cretUsm", "S3cretUsm"),
        ("snmp-agent usm-user v3 admin group ag1 privacy-mode aes128 cipher S3cretPriv", "S3cretPriv"),
        ("snmp-server host 192.0.2.10 version 2c S3cretHost RO", "S3cretHost"),
        ("radius-server shared-key cipher S3cretRadius", "S3cretRadius"),
        ("ntp-service authentication-keyid 1 authentication-mode md5 cipher S3cretNtp", "S3cretNtp"),
    ]

    def test_password_and_snmp_secrets_are_masked(self):
        for line, secret in self.MASKED:
            with self.subTest(line=line):
                out = redact_text(line)
                self.assertNotIn(secret, out)
                self.assertIn(REDACTED, out)

    def test_masked_output_keeps_useful_structure(self):
        self.assertEqual(redact_text("snmp-server community public RO"),
                         "snmp-server community <REDACTED> RO")
        self.assertEqual(redact_text("snmp-agent community read cipher public123"),
                         "snmp-agent community read cipher <REDACTED>")
        self.assertEqual(redact_text("username admin password 0 hunter2"),
                         "username admin password 0 <REDACTED>")
        self.assertEqual(redact_text("local-user admin password simple TopSecret"),
                         "local-user admin password simple <REDACTED>")

    def test_non_secret_lines_are_unchanged(self):
        for line in (
            "password expire 0",
            "password history record number 0",
            "password-control aging 0",
            "authentication-mode password",
            "telnet server enable",
            "ssh server cipher aes256_ctr aes128_ctr",
            "snmp-agent sys-info version v3",
            "snmp-agent usm-user v3 admin group ag1",
            "interface GigabitEthernet0/0/1",
            " port trunk allow-pass vlan 10 to 3004",
        ):
            with self.subTest(line=line):
                self.assertEqual(redact_text(line), line)

    def test_url_credentials_key_values_and_pem(self):
        out = redact_text("http://proxyuser:ProxyPassSentinel@proxy.example:8080/path")
        self.assertNotIn("ProxyPassSentinel", out)
        self.assertIn("proxyuser:<REDACTED>@proxy.example:8080", out)
        out = redact_text("password=KeyValueSentinel token: TokenSentinel")
        self.assertNotIn("KeyValueSentinel", out)
        self.assertNotIn("TokenSentinel", out)
        pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nPemSecretSentinel\n-----END OPENSSH PRIVATE KEY-----"
        out = redact_text(pem)
        self.assertNotIn("PemSecretSentinel", out)
        self.assertIn("<REDACTED>", out)
        self.assertEqual(redact_text("ssh:netops@192.0.2.10:22"), "ssh:netops@192.0.2.10:22")

    def test_redact_secrets_handles_nested_data_without_mutating_input(self):
        data = {
            "evidence": {
                "device": {
                    "security": {
                        "telnet_lines": ["telnet server enable"],
                        "snmp_community_lines": ["snmp-server community CommSentinel RO"],
                        "snmp_v3_lines": ["snmp-server user u g v3 auth sha V3Sentinel"],
                        "plaintext_password_lines": ["username u password ***"],
                    },
                    "intent": {"config": "sysname X\nlocal-user admin password simple IntentSentinel\n"},
                },
                "notes": ["token=NoteTokenSentinel", {"password": "NotePwSentinel", "k": "v"}],
                "endpoint": {"proxy": {"env": {"HTTP_PROXY": "http://u:ProxyPwSentinel@h:1"}}},
            },
            "decision": {"evidence": ["device: snmp-server community DecisionSentinel RO"],
                         "action_params": {"snmp_community": "ActionCommSentinel", "safe": "keep"}},
            "extra": {"password": "ExtraPwSentinel"},
        }
        snapshot = copy.deepcopy(data)
        red = redact_secrets(data)
        self.assertEqual(data, snapshot)
        blob = json.dumps(red, ensure_ascii=False)
        for sentinel in ("CommSentinel", "V3Sentinel", "IntentSentinel", "NoteTokenSentinel",
                         "NotePwSentinel", "ProxyPwSentinel", "DecisionSentinel",
                         "ActionCommSentinel", "ExtraPwSentinel"):
            self.assertNotIn(sentinel, blob, sentinel)
        self.assertIn("telnet server enable", blob)
        self.assertEqual(red["decision"]["action_params"]["safe"], "keep")
        self.assertEqual(red["evidence"]["notes"][1]["k"], "v")
        self.assertEqual(redact_secrets(red), red)

    def test_benign_fixture_values_are_unchanged(self):
        data = {
            "id": "20261220-120000-001",
            "evidence": {"endpoint": {"meta": {"host": "PC-TEST"},
                                     "proxy": {"env": {"HTTP_PROXY": "http://127.0.0.1:7890"}}},
                         "notes": ["自定义证据", {"k": "v"}]},
            "decision": {"diagnosis": "代理配置漂移", "action": "ACT_PROXY_FIX",
                         "action_params": {"proxy_server": "127.0.0.1:7890"},
                         "evidence": ["endpoint: 系统代理开启 127.0.0.1:7890"]},
        }
        self.assertEqual(redact_secrets(data), data)


class BundleRedactionTests(unittest.TestCase):
    MAIN_ID = "20261221-200000-001"
    RETEST_ID = "20261221-201000-002"

    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.root = Path(self._td.name)
        self.logs = self.root / "logs"
        for d in ("incidents", "pcap", "backups"):
            (self.logs / d).mkdir(parents=True, exist_ok=True)
        self.pcap = self.logs / "pcap" / "secret-demo.pcap"
        self.pcap_bytes = b"PCAP-HEADER\nSNMP_COMM_PCAP_SENTINEL\n"
        self.pcap.write_bytes(self.pcap_bytes)
        self.backup = self.logs / "backups" / "backup-demo.json"
        self.backup.write_text(json.dumps({
            "kind": "proxy_backup",
            "wininet": {"enable": 1, "server": "127.0.0.1:7890"},
            "env": {"HTTP_PROXY": "http://proxyuser:PROXY_PASS_SENTINEL@proxy.example:8080"},
            "password": "BACKUP_PW_SENTINEL",
        }, ensure_ascii=False), encoding="utf-8")
        self.related = {
            "schema": "netops.incident.v1", "id": self.RETEST_ID,
            "ts": "2026-12-21T20:10:00+08:00", "trigger": "retest", "mode": "retest-readonly",
            "evidence": {"device": {
                "meta": {"device": "SEC-SW"},
                "security": {"snmp_community_lines": ["snmp-server community RELATED_COMM_SENTINEL RO"]},
                "intent": {"config": "sysname SEC-SW\nlocal-user admin password simple RELATED_PW_SENTINEL\n"},
            }},
            "decision": {"diagnosis": "正常", "confidence": "high", "evidence": ["device: 复测正常"],
                         "advice": ["无需处理"], "action": None, "action_params": {},
                         "rollback_plan": "无", "requires_approval": False},
            "retest_of": self.MAIN_ID,
        }
        (self.logs / "incidents" / f"{self.RETEST_ID}.json").write_text(
            json.dumps(self.related, ensure_ascii=False), encoding="utf-8")
        self.incident = {
            "schema": "netops.incident.v1", "id": self.MAIN_ID,
            "ts": "2026-12-21T20:00:00+08:00", "trigger": "cli", "mode": "read-only",
            "evidence": {
                "device": {
                    "meta": {"device": "SEC-SW", "vendor_label": "华为 VRP", "version": "V200R019"},
                    "interfaces": {"GigabitEthernet0/0/1": {"kind": "physical", "link_type": "access"}},
                    "vlans": [10],
                    "stp": {"disabled_ports": []},
                    "security": {
                        "telnet_lines": ["telnet server enable"],
                        "snmp_community_lines": [
                            "snmp-agent community read cipher SNMP_COMM_SENTINEL",
                            "snmp-server community SNMP_COMM_CISCO_SENTINEL RO",
                        ],
                        "snmp_v3_lines": [
                            "snmp-server user admin grp1 v3 auth sha SNMP_AUTH_SENTINEL priv aes 128 SNMP_PRIV_SENTINEL"
                        ],
                        "plaintext_password_lines": [
                            "local-user admin password simple PW_LINE_SENTINEL"
                        ],
                    },
                    "intent": {"config": (
                        "sysname SEC-SW\n"
                        "local-user admin password simple INTENT_PW_SENTINEL\n"
                        "snmp-agent community read cipher INTENT_COMM_SENTINEL\n"
                        "snmp-server community INTENT_COMM_CISCO_SENTINEL RO\n"
                        "interface GigabitEthernet0/0/1\n"
                        " port link-type access\n"
                    )},
                },
                "notes": ["note token=NOTE_TOKEN_SENTINEL", {"password": "NOTE_PW_SENTINEL", "k": "v"}],
                "pcap": {"meta": {"packets": 3, "file": str(self.pcap)}, "experts": []},
            },
            "decision": {
                "diagnosis": "SNMP 风险", "confidence": "high",
                "evidence": ["device: snmp-server community DECISION_COMM_SENTINEL RO"],
                "advice": ["snmp-agent community read cipher ADVICE_COMM_SENTINEL"],
                "action": "ESCALATE",
                "action_params": {"snmp_community": "ACTION_COMM_SENTINEL", "safe": "keep-me"},
                "rollback_plan": "无", "requires_approval": True,
            },
            "execution": {
                "ok": True, "action": "ACT_PROXY_FIX", "status": "applied",
                "backup_file": str(self.backup), "detail": "token=EXEC_DETAIL_TOKEN_SENTINEL",
                "verification": {"ok": True},
            },
            "extra": {"password": "EXTRA_PW_SENTINEL", "note": "password=EXTRA_NOTE_PW_SENTINEL"},
            "retests": [{"ts": "2026-12-21T20:10:00+08:00", "incident_id": self.RETEST_ID,
                         "status": "recovered", "label": "已恢复",
                         "old_diagnosis": "SNMP 风险", "new_diagnosis": "正常"}],
        }
        (self.logs / "incidents" / f"{self.MAIN_ID}.json").write_text(
            json.dumps(self.incident, ensure_ascii=False), encoding="utf-8")
        (self.logs / "audit.jsonl").write_text("\n".join([
            json.dumps({"ts": "t1", "incident_id": self.MAIN_ID, "trigger": "cli",
                        "detail": "password=AUDIT_PW_SENTINEL", "secret": "AUDIT_SECRET_SENTINEL"}),
            json.dumps({"ts": "t2", "incident_id": self.RETEST_ID, "trigger": "retest"}),
            json.dumps({"ts": "t3", "incident_id": "other", "trigger": "cli"}),
        ]) + "\n", encoding="utf-8")
        self.sentinels = [
            "SNMP_COMM_SENTINEL", "SNMP_COMM_CISCO_SENTINEL", "SNMP_AUTH_SENTINEL",
            "SNMP_PRIV_SENTINEL", "PW_LINE_SENTINEL", "INTENT_PW_SENTINEL",
            "INTENT_COMM_SENTINEL", "INTENT_COMM_CISCO_SENTINEL", "NOTE_TOKEN_SENTINEL",
            "NOTE_PW_SENTINEL", "DECISION_COMM_SENTINEL", "ADVICE_COMM_SENTINEL",
            "ACTION_COMM_SENTINEL", "EXEC_DETAIL_TOKEN_SENTINEL", "EXTRA_PW_SENTINEL",
            "EXTRA_NOTE_PW_SENTINEL", "PROXY_PASS_SENTINEL", "BACKUP_PW_SENTINEL",
            "RELATED_COMM_SENTINEL", "RELATED_PW_SENTINEL", "AUDIT_PW_SENTINEL",
            "AUDIT_SECRET_SENTINEL",
        ]

    def _export(self):
        snapshot = copy.deepcopy(self.incident)
        path = export_bundle(self.incident, self.logs)
        self.assertEqual(self.incident, snapshot, "caller incident must not be mutated")
        self.assertEqual(
            json.loads((self.logs / "incidents" / f"{self.MAIN_ID}.json").read_text(encoding="utf-8")),
            snapshot, "local incident file must stay raw for diagnosis")
        with zipfile.ZipFile(path) as zf:
            self.assertIsNone(zf.testzip())
            contents = {name: zf.read(name) for name in zf.namelist()}
        return contents

    def test_no_sentinel_secret_leaks_into_bundle_text_members(self):
        contents = self._export()
        text_names = [n for n in contents if not n.startswith("attachments/pcap/")]
        self.assertIn("attachments/pcap/secret-demo.pcap", contents)
        for name in text_names:
            text = contents[name].decode("utf-8", errors="replace")
            for sentinel in self.sentinels:
                self.assertNotIn(sentinel, text, f"{sentinel} leaked in {name}")
        # Raw pcap bytes are copied unchanged (documented residual risk).
        self.assertEqual(contents["attachments/pcap/secret-demo.pcap"], self.pcap_bytes)
        self.assertIn(b"SNMP_COMM_PCAP_SENTINEL", contents["attachments/pcap/secret-demo.pcap"])

    def test_bundle_keeps_redacted_evidence_structure(self):
        contents = self._export()
        device = json.loads(contents["evidence/device.json"].decode("utf-8"))
        sec = device["security"]
        self.assertEqual(sec["telnet_lines"], ["telnet server enable"])
        self.assertEqual(sec["snmp_community_lines"], [
            "snmp-agent community read cipher <REDACTED>",
            "snmp-server community <REDACTED> RO",
        ])
        self.assertIn("auth sha <REDACTED>", sec["snmp_v3_lines"][0])
        self.assertIn("priv aes 128 <REDACTED>", sec["snmp_v3_lines"][0])
        self.assertIn("local-user admin password simple <REDACTED>", sec["plaintext_password_lines"][0])
        cfg = device["intent"]["config"]
        self.assertIn("sysname SEC-SW", cfg)
        self.assertIn("interface GigabitEthernet0/0/1", cfg)
        self.assertIn("local-user admin password simple <REDACTED>", cfg)
        self.assertIn("snmp-agent community read cipher <REDACTED>", cfg)
        self.assertIn("snmp-server community <REDACTED> RO", cfg)
        inc = json.loads(contents["incident.json"].decode("utf-8"))
        self.assertEqual(inc["decision"]["action_params"]["safe"], "keep-me")
        self.assertEqual(inc["decision"]["diagnosis"], "SNMP 风险")
        self.assertEqual(inc["extra"]["note"], "password=<REDACTED>")
        backup = json.loads(contents["backups/backup-demo.json"].decode("utf-8"))
        self.assertEqual(backup["wininet"]["server"], "127.0.0.1:7890")
        self.assertIn("proxyuser:<REDACTED>@", backup["env"]["HTTP_PROXY"])
        self.assertEqual(backup["password"], "<REDACTED>")
        related = json.loads(contents[f"related/{self.RETEST_ID}.json"].decode("utf-8"))
        self.assertEqual(related["decision"]["diagnosis"], "正常")
        self.assertIn("<REDACTED>", contents[f"related/{self.RETEST_ID}.json"].decode("utf-8"))
        self.assertNotIn("RELATED_", contents[f"related/{self.RETEST_ID}.html"].decode("utf-8"))
        report = contents["report.html"].decode("utf-8")
        self.assertIn("SNMP 风险", report)
        self.assertIn("&lt;REDACTED&gt;", report)
        readme = contents["README.txt"].decode("utf-8")
        self.assertIn("脱敏说明", readme)
        self.assertIn("<REDACTED>", readme)
        self.assertIn("抓包附件", readme)
        audit_lines = [json.loads(x) for x in contents["audit/audit.jsonl"].decode("utf-8").splitlines() if x.strip()]
        self.assertEqual({r["incident_id"] for r in audit_lines}, {self.MAIN_ID, self.RETEST_ID})
        self.assertEqual(audit_lines[0]["detail"], "password=<REDACTED>")
        self.assertEqual(audit_lines[0]["secret"], "<REDACTED>")

    def test_manifest_records_redaction_and_matches_hashes(self):
        contents = self._export()
        manifest = json.loads(contents["manifest.json"].decode("utf-8"))
        red = manifest["redaction"]
        self.assertEqual(red["schema"], "netops.redaction.v1")
        self.assertTrue(red["applied"])
        self.assertGreater(red["replacements"], 0)
        self.assertEqual(red["replacement_token"], REDACTED)
        self.assertFalse(red["pcap_attachment_redacted"])
        listed = {entry["path"]: entry for entry in manifest["files"]}
        for name, data in contents.items():
            if name == "manifest.json":
                continue
            self.assertIn(name, listed)
            self.assertEqual(listed[name]["size"], len(data))


class StandaloneReportRedactionTests(unittest.TestCase):
    def _incident(self):
        return {
            "id": "20261221-210000-001", "ts": "2026-12-21T21:00:00+08:00",
            "trigger": "test", "mode": "test",
            "evidence": {"device": {
                "meta": {"device": "LEGACY-SW", "vendor": "huawei_vrp", "vendor_label": "华为 VRP"},
                "interfaces": {"GigabitEthernet0/0/1": {"kind": "physical", "link_type": "access"}},
                "vlans": [10], "stp": {"disabled_ports": []},
                "security": {"snmp_community_lines": ["snmp-server community REPORT_COMM_SENTINEL RO"],
                             "snmp_v3_lines": ["snmp-server user u g v3 auth sha REPORT_AUTH_SENTINEL"]},
                "intent": {"config": "sysname LEGACY-SW\nlocal-user admin password simple REPORT_PW_SENTINEL\n"},
            }},
            "decision": {"diagnosis": "SNMP 风险", "confidence": "high",
                         "evidence": ["device: snmp-server community REPORT_DEC_SENTINEL RO"],
                         "advice": ["snmp-agent community read cipher REPORT_ADV_SENTINEL"],
                         "action": "ESCALATE", "action_params": {"password": "REPORT_PARAM_SENTINEL"},
                         "rollback_plan": "无", "requires_approval": True},
        }

    def test_report_html_redacts_legacy_incident(self):
        inc = self._incident()
        snapshot = copy.deepcopy(inc)
        html = report_html(inc)
        self.assertEqual(inc, snapshot)
        for sentinel in ("REPORT_COMM_SENTINEL", "REPORT_AUTH_SENTINEL", "REPORT_PW_SENTINEL",
                         "REPORT_DEC_SENTINEL", "REPORT_ADV_SENTINEL", "REPORT_PARAM_SENTINEL"):
            self.assertNotIn(sentinel, html)
        self.assertIn("&lt;REDACTED&gt;", html)
        self.assertIn("SNMP 风险", html)

    def test_export_report_writes_redacted_html(self):
        with tempfile.TemporaryDirectory() as td:
            path = export_report(self._incident(), Path(td))
            text = path.read_text(encoding="utf-8")
        for sentinel in ("REPORT_COMM_SENTINEL", "REPORT_PW_SENTINEL", "REPORT_DEC_SENTINEL"):
            self.assertNotIn(sentinel, text)
        self.assertIn("&lt;REDACTED&gt;", text)


class PresenterRedactionTests(unittest.TestCase):
    def test_device_compliance_rows_hide_legacy_raw_community(self):
        ev = {
            "meta": {"vendor": "huawei_vrp"}, "interfaces": {},
            "security": {
                "snmp_community_lines": ["snmp-agent community read cipher GUI_COMM_SENTINEL"],
                "snmp_v3_lines": ["snmp-server user u g v3 auth sha GUI_AUTH_SENTINEL"],
                "plaintext_password_lines": ["local-user admin password simple GUI_PW_SENTINEL"],
            },
        }
        rows = presenters.device_compliance_rows(ev)
        blob = json.dumps(rows, ensure_ascii=False)
        for sentinel in ("GUI_COMM_SENTINEL", "GUI_AUTH_SENTINEL", "GUI_PW_SENTINEL"):
            self.assertNotIn(sentinel, blob)
        self.assertIn("<REDACTED>", blob)

    def test_incident_summary_and_detail_redact(self):
        inc = {
            "id": "i1", "ts": "t", "trigger": "cli",
            "decision": {"diagnosis": "d", "confidence": "high",
                         "evidence": ["device: password=SUMMARY_PW_SENTINEL"],
                         "advice": ["token=SUMMARY_TOKEN_SENTINEL"],
                         "action": "ESCALATE", "action_params": {"password": "DETAIL_PW_SENTINEL"},
                         "rollback_plan": "无"},
        }
        blob = presenters.incident_summary_text(inc) + presenters.incident_detail_text(inc, "p")
        for sentinel in ("SUMMARY_PW_SENTINEL", "SUMMARY_TOKEN_SENTINEL", "DETAIL_PW_SENTINEL"):
            self.assertNotIn(sentinel, blob)
        self.assertIn("<REDACTED>", blob)

    def test_batch_item_summary_hides_raw_compliance(self):
        item = {
            "summary": "配置总结：token=BATCH_TOKEN_SENTINEL",
            "problems": [{"severity": "warning", "item": "X", "detail": "password=BATCH_PW_SENTINEL"}],
            "compliance": [{"severity": "warning", "title": "SNMP",
                            "detail": "发现 snmp-server community BATCH_COMM_SENTINEL RO"}],
        }
        text = presenters.batch_item_summary_text(item)
        for sentinel in ("BATCH_TOKEN_SENTINEL", "BATCH_PW_SENTINEL", "BATCH_COMM_SENTINEL"):
            self.assertNotIn(sentinel, text)


class EvidenceBoundaryRedactionTests(unittest.TestCase):
    CONFIG = "\n".join([
        "sysname SEC-LAB-SW01",
        "#",
        "telnet server enable",
        "#",
        "snmp-agent community read cipher EVIDENCE_COMM_SENTINEL",
        "snmp-agent community write EVIDENCE_WRITE_SENTINEL",
        "#",
        "aaa",
        " local-user admin password simple EVIDENCE_PW_SENTINEL",
        "#",
        "interface GigabitEthernet0/0/1",
        " port link-type access",
        " port default vlan 10",
        "#",
        "return",
    ]) + "\n"

    def test_collect_from_file_masks_security_lines_in_evidence(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "sec.cfg"
            p.write_text(self.CONFIG, encoding="utf-8")
            ev = dv.collect_from_file(p)
        blob = json.dumps(ev, ensure_ascii=False)
        for sentinel in ("EVIDENCE_COMM_SENTINEL", "EVIDENCE_WRITE_SENTINEL", "EVIDENCE_PW_SENTINEL"):
            self.assertNotIn(sentinel, blob)
        sec = ev["security"]
        self.assertEqual(sec["telnet_lines"], ["telnet server enable"])
        self.assertEqual(sec["snmp_community_lines"], [
            "snmp-agent community read cipher <REDACTED>",
            "snmp-agent community write <REDACTED>",
        ])
        self.assertTrue(sec["plaintext_password_lines"])
        self.assertIn("<REDACTED>", sec["plaintext_password_lines"][0])
        findings = analysis.config_compliance(ev)
        ids = {f["id"] for f in findings}
        self.assertIn("snmp_community", ids)
        self.assertIn("plaintext_password", ids)
        fblob = json.dumps(findings, ensure_ascii=False)
        self.assertNotIn("EVIDENCE_", fblob)

    def test_collect_from_file_masks_intent_baseline_config(self):
        baseline = "\n".join([
            "sysname SEC-LAB-SW01",
            "local-user admin password simple BASELINE_PW_SENTINEL",
            "snmp-agent community read cipher BASELINE_COMM_SENTINEL",
            "interface GigabitEthernet0/0/1",
            " port link-type access",
            " port default vlan 10",
        ]) + "\n"
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "sec.cfg"
            b = Path(td) / "baseline.cfg"
            p.write_text(self.CONFIG, encoding="utf-8")
            b.write_text(baseline, encoding="utf-8")
            ev = dv.collect_from_file(p, intent_file=b)
            blob = json.dumps(ev, ensure_ascii=False)
            self.assertNotIn("BASELINE_PW_SENTINEL", blob)
            self.assertNotIn("BASELINE_COMM_SENTINEL", blob)
            cfg = ev["intent"]["config"]
            self.assertIn("sysname SEC-LAB-SW01", cfg)
            self.assertIn("local-user admin password simple <REDACTED>", cfg)
            self.assertIn("snmp-agent community read cipher <REDACTED>", cfg)
            self.assertIn("interface GigabitEthernet0/0/1", cfg)
            self.assertIsInstance(analysis.intent_diffs(ev), list)

    def test_collect_online_masks_security_lines_in_evidence(self):
        combined = (
            "<HUAWEI>display version\n"
            "VRP (R) software, Version 5.170 (S5720 V200R019C00SPC500)\n"
            "<HUAWEI>display interface brief\n"
            "Interface                   PHY   Protocol  InUti OutUti   inErrors  outErrors\n"
            "XGigabitEthernet1/0/1       up    up        0.01% 0.01%     0         0\n"
            "<HUAWEI>display current-configuration\n"
            "sysname SEC-ONLINE\n"
            "snmp-agent community read cipher ONLINE_COMM_SENTINEL\n"
            "snmp-server user admin grp v3 auth sha ONLINE_AUTH_SENTINEL\n"
            "local-user admin password simple ONLINE_PW_SENTINEL\n"
            "interface GigabitEthernet0/0/1\n"
            " port link-type access\n"
            " port default vlan 10\n"
        )
        with tempfile.TemporaryDirectory() as td:
            cfg = {"device": {"ssh_timeout_s": 5, "ssh_known_hosts": str(Path(td) / "known_hosts")}}
            with mock.patch("netops.collect.device._ssh_exe", return_value="ssh"), \
                 mock.patch("netops.collect.device.subprocess.run",
                            return_value=SimpleNamespace(returncode=0, stdout=combined, stderr="")):
                ev = dv.collect_online({"name": "SEC-ONLINE", "host": "192.0.2.10", "user": "ro"}, cfg=cfg)
        blob = json.dumps(ev, ensure_ascii=False)
        for sentinel in ("ONLINE_COMM_SENTINEL", "ONLINE_AUTH_SENTINEL", "ONLINE_PW_SENTINEL"):
            self.assertNotIn(sentinel, blob)
        self.assertEqual(ev["security"]["snmp_community_lines"],
                         ["snmp-agent community read cipher <REDACTED>"])
        self.assertIn("auth sha <REDACTED>", ev["security"]["snmp_v3_lines"][0])


class SshHostKeyTests(unittest.TestCase):
    DEV = {"name": "", "host": "192.0.2.10", "user": "netops", "port": 22}

    def _joined(self, args):
        return "\n".join(args)

    def test_default_uses_persistent_known_hosts_and_keeps_batchmode(self):
        args = dv._ssh_base_args("ssh", dict(self.DEV), 5)
        joined = self._joined(args)
        self.assertIn("BatchMode=yes", args)
        self.assertIn("StrictHostKeyChecking=accept-new", args)
        self.assertNotIn("UserKnownHostsFile=NUL", joined)
        mode, path = dv._host_key_settings(None, None)
        self.assertEqual(mode, "accept-new")
        self.assertEqual(path, ROOT / "netops" / "known_hosts")
        self.assertIn(f"UserKnownHostsFile={dv._ssh_known_hosts_arg(path)}", args)
        self.assertTrue(path.parent.is_dir())
        self.assertFalse(path.exists(), "building SSH args must not create a known_hosts file")

    def test_config_and_per_device_overrides(self):
        with tempfile.TemporaryDirectory() as td:
            p1 = Path(td) / "cfg-known_hosts"
            p2 = Path(td) / "dev-known_hosts"
            cfg = {"device": {"ssh_known_hosts": str(p1), "ssh_host_key_checking": "strict"}}
            args = dv._ssh_base_args("ssh", dict(self.DEV), 5, cfg)
            self.assertIn("StrictHostKeyChecking=yes", args)
            self.assertIn(f"UserKnownHostsFile={dv._ssh_known_hosts_arg(p1)}", args)
            self.assertIn(str(p1).replace("\\", "/"), self._joined(args))
            dev = dict(self.DEV, ssh_known_hosts=str(p2), ssh_host_key_checking="off")
            args = dv._ssh_base_args("ssh", dev, 5, cfg)
            self.assertIn("StrictHostKeyChecking=no", args)
            self.assertIn(f"UserKnownHostsFile={dv._ssh_known_hosts_arg(p2)}", args)

    def test_mode_aliases_and_unknown_fallback(self):
        self.assertEqual(dv._host_key_mode("accept-new"), "accept-new")
        self.assertEqual(dv._host_key_mode("strict"), "yes")
        self.assertEqual(dv._host_key_mode("yes"), "yes")
        self.assertEqual(dv._host_key_mode("off"), "no")
        self.assertEqual(dv._host_key_mode("no"), "no")
        self.assertEqual(dv._host_key_mode("nonsense"), "accept-new")
        self.assertEqual(dv._host_key_mode(None), "accept-new")
        mode, _path = dv._host_key_settings({"device": {"ssh_host_key_checking": "nonsense"}}, None)
        self.assertEqual(mode, "accept-new")
        mode, _path = dv._host_key_settings({"ssh_host_key_checking": "strict"}, None)
        self.assertEqual(mode, "yes")

    def test_tilde_path_expands_to_user_profile(self):
        _mode, path = dv._host_key_settings({"device": {"ssh_known_hosts": "~/.ssh/known_hosts"}}, None)
        self.assertEqual(path, Path("~/.ssh/known_hosts").expanduser())
        self.assertTrue(path.is_absolute())

    def test_known_hosts_path_with_spaces_is_quoted(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "known hosts dir" / "my known_hosts"
            arg = dv._ssh_known_hosts_arg(path)
            self.assertTrue(arg.startswith('"') and arg.endswith('"'))
            self.assertNotIn("\\", arg)
            args = dv._ssh_base_args("ssh", dict(self.DEV), 5,
                                     {"device": {"ssh_known_hosts": str(path)}})
            self.assertIn(f"UserKnownHostsFile={arg}", args)
            self.assertTrue(path.parent.is_dir())

    def test_prepare_known_hosts_creates_parent_directory(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "nested" / "deeper" / "known_hosts"
            dv._prepare_known_hosts(path)
            self.assertTrue(path.parent.is_dir())
            self.assertFalse(path.exists())

    def test_collect_online_passes_host_key_options_to_all_sessions(self):
        with tempfile.TemporaryDirectory() as td:
            kh = Path(td) / "known_hosts"
            cfg = {"device": {"ssh_timeout_s": 5, "ssh_known_hosts": str(kh),
                              "ssh_host_key_checking": "strict"}}
            ok_out = (
                "<HUAWEI>display version\n"
                "VRP (R) software, Version 5.170 (S5720 V200R019C00SPC500)\n"
                "<HUAWEI>display interface brief\n"
                "Interface                   PHY   Protocol  InUti OutUti   inErrors  outErrors\n"
                "XGigabitEthernet1/0/1       up    up        0.01% 0.01%     0         0\n"
                "<HUAWEI>display current-configuration\n"
                "sysname SW-HK\n"
                "interface GigabitEthernet0/0/1\n"
                " port link-type access\n"
            )
            with mock.patch("netops.collect.device._ssh_exe", return_value="ssh"), \
                 mock.patch("netops.collect.device.subprocess.run",
                            return_value=SimpleNamespace(returncode=0, stdout=ok_out, stderr="")) as run:
                dv.collect_online(dict(self.DEV), cfg=cfg)
            args = run.call_args.args[0]
            self.assertIn("StrictHostKeyChecking=yes", args)
            self.assertIn(f"UserKnownHostsFile={dv._ssh_known_hosts_arg(kh)}", args)
            self.assertIn("BatchMode=yes", args)

            calls = []

            def fake_run(args, **kwargs):
                calls.append(args)
                last = args[-1]
                if last == "display current-configuration":
                    return SimpleNamespace(returncode=0, stdout="sysname SW-FB\ninterface Gi0/1\n", stderr="")
                if last == "display version":
                    return SimpleNamespace(returncode=0, stdout="Version 5.170 (V200R019C00SPC500)\n", stderr="")
                if last == "display interface brief":
                    return SimpleNamespace(returncode=0, stdout="", stderr="")
                return SimpleNamespace(returncode=255, stdout="", stderr="combined failed")

            with mock.patch("netops.collect.device._ssh_exe", return_value="ssh"), \
                 mock.patch("netops.collect.device.subprocess.run", side_effect=fake_run):
                ev = dv.collect_online(dict(self.DEV), cfg=cfg)
            self.assertEqual(len(calls), 4)
            for args in calls:
                self.assertIn("StrictHostKeyChecking=yes", args)
                self.assertIn(f"UserKnownHostsFile={dv._ssh_known_hosts_arg(kh)}", args)
                self.assertIn("BatchMode=yes", args)
            self.assertEqual(ev["meta"]["device"], "SW-FB")


if __name__ == "__main__":
    unittest.main()
