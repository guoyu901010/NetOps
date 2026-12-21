"""Tests for netops.device.compliance (pure security/compliance checks)."""
import json
import unittest
from pathlib import Path

from netops.device import registry
from netops.device.compliance import (
    compliance_detail_text,
    compliance_findings,
    compliance_summary,
    parse_security,
)

PACKAGE = Path(__file__).resolve().parents[1]
WORKSPACE = PACKAGE.parent
REAL_HUAWEI = WORKSPACE / "device_running_config.txt"

SECURITY_KEYS = {
    "telnet_lines",
    "snmp_community_lines",
    "snmp_v3_lines",
    "http_plain_lines",
    "https_lines",
    "plaintext_password_lines",
    "weak_password_policy_lines",
    "bpdu_guard",
}

FINDING_KEYS = {"id", "severity", "title", "detail", "advice", "commands"}


def _sec(**overrides):
    sec = parse_security("")
    sec.update(overrides)
    return sec


def _ev(vendor="huawei_vrp", security=None, interfaces=None):
    ev = {"meta": {"vendor": vendor}, "interfaces": interfaces or {}}
    if security is not None:
        ev["security"] = security
    return ev


def _by_id(findings):
    return {f["id"]: f for f in findings}


def _real_text():
    return REAL_HUAWEI.read_text(encoding="utf-8", errors="replace")


def _real_ev():
    text = _real_text()
    parsed = registry.parse_config(text)
    return {
        "meta": {"vendor": parsed.get("vendor")},
        "interfaces": parsed.get("interfaces", {}),
        "security": parse_security(text),
    }


class ParseRealConfigTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        text = _real_text()
        cls.sec = parse_security(text)
        cls.ev = _real_ev()
        cls.findings = compliance_findings(cls.ev)

    def test_real_telnet_detected(self):
        self.assertGreater(len(self.sec["telnet_lines"]), 0)
        self.assertEqual(self.sec["telnet_lines"], ["telnet server enable"])

    def test_real_http_plain_includes_local_user(self):
        self.assertIn("local-user admin service-type terminal http",
                      self.sec["http_plain_lines"])
        self.assertEqual(self.sec["http_plain_lines"],
                         ["local-user admin service-type terminal http"])
        self.assertEqual(self.sec["https_lines"], [])

    def test_real_weak_password_policy(self):
        weak = self.sec["weak_password_policy_lines"]
        self.assertIn("password history record number 0", weak)
        self.assertIn("password expire 0", weak)
        self.assertEqual(len(weak), 2)

    def test_real_plaintext_password_empty_irreversible_not_flagged(self):
        self.assertEqual(self.sec["plaintext_password_lines"], [])
        self.assertNotIn("$1c$", json.dumps(self.sec, ensure_ascii=False))

    def test_real_snmp_empty_and_no_bpdu_guard(self):
        self.assertEqual(self.sec["snmp_community_lines"], [])
        self.assertEqual(self.sec["snmp_v3_lines"], [])
        self.assertFalse(self.sec["bpdu_guard"])

    def test_real_findings_ids_titles_severities(self):
        ids = [f["id"] for f in self.findings]
        self.assertEqual(ids, ["telnet", "http_plain", "weak_password_policy",
                               "trunk_overpermit", "stp_guard"])
        by = _by_id(self.findings)
        self.assertEqual(by["telnet"]["severity"], "error")
        self.assertEqual(by["telnet"]["title"], "Telnet 明文管理启用")
        self.assertEqual(by["http_plain"]["severity"], "warning")
        self.assertEqual(by["http_plain"]["title"], "HTTP 明文管理入口")
        self.assertEqual(by["weak_password_policy"]["severity"], "warning")
        self.assertEqual(by["weak_password_policy"]["title"], "口令策略过弱")
        self.assertEqual(by["trunk_overpermit"]["severity"], "warning")
        self.assertEqual(by["trunk_overpermit"]["title"], "Trunk 放通 VLAN 范围过大")
        self.assertEqual(by["stp_guard"]["severity"], "note")
        self.assertEqual(by["stp_guard"]["title"], "未发现 BPDU 防护/边缘端口配置")
        self.assertNotIn("plaintext_password", ids)
        self.assertNotIn("management_vlan", ids)
        self.assertNotIn("snmp_community", ids)

    def test_real_findings_all_fields(self):
        for f in self.findings:
            with self.subTest(fid=f.get("id")):
                self.assertEqual(set(f.keys()), FINDING_KEYS)
                self.assertIn(f["severity"], ("error", "warning", "note"))
                self.assertTrue(f["detail"])
                self.assertTrue(f["advice"])
                self.assertIsInstance(f["commands"], list)
                self.assertTrue(all(isinstance(c, str) and c for c in f["commands"]))

    def test_real_trunk_detail_counts_and_ports(self):
        trunk = _by_id(self.findings)["trunk_overpermit"]
        self.assertIn("24", trunk["detail"])
        self.assertIn("XGigabitEthernet1/0/0", trunk["detail"])
        self.assertIn("2995", trunk["detail"])

    def test_real_summary(self):
        self.assertEqual(
            compliance_summary(self.ev),
            "合规检查：发现 5 项风险（错误 1、警告 3、提示 1）："
            "Telnet 明文管理启用、HTTP 明文管理入口、口令策略过弱、"
            "Trunk 放通 VLAN 范围过大、未发现 BPDU 防护/边缘端口配置。",
        )

    def test_real_findings_do_not_leak_secret(self):
        blob = json.dumps(self.findings, ensure_ascii=False)
        self.assertNotIn("$1c$", blob)
        self.assertNotIn("irreversible-cipher $1c$", blob)


class ParseSecurityTelnetTests(unittest.TestCase):
    def test_telnet_enable_forms(self):
        positives = [
            "telnet server enable",
            "ip telnet server enable",
            "telnet enable",
            "TELNET SERVER ENABLE",
            "transport input telnet",
            "transport input telnet ssh",
            "transport input all",
            "protocol inbound telnet",
            "protocol inbound all",
            " transport input telnet ",
            "set system services telnet",
        ]
        for line in positives:
            with self.subTest(line=line):
                sec = parse_security(line)
                self.assertEqual(sec["telnet_lines"], [line.strip()])
        sec = parse_security("\n".join(positives))
        self.assertEqual(len(sec["telnet_lines"]), len(positives))

    def test_telnet_non_matches(self):
        negatives = [
            "transport input ssh",
            "protocol inbound ssh",
            "no telnet server enable",
            "undo telnet server enable",
            "description telnet server enable allowed? no",
            "ssh server enable",
            "protocol inbound ssh",
            "transport output telnet",
        ]
        for line in negatives:
            with self.subTest(line=line):
                self.assertEqual(parse_security(line)["telnet_lines"], [])

    def test_comments_and_blanks_skipped(self):
        text = "# telnet server enable\n\n   \n# transport input all\n"
        self.assertEqual(parse_security(text)["telnet_lines"], [])


class ParseSecuritySnmpTests(unittest.TestCase):
    COMMUNITY = [
        "snmp-agent community read cipher public123",
        "snmp-agent community write public123",
        "snmp-server community public RO",
        "snmp-server community private RW",
        "set snmp community public",
        "snmp community public",
        "SNMP-AGENT COMMUNITY read public",
    ]
    V3 = [
        "snmp-agent usm-user v3 admin group ag1",
        "snmp-agent sys-info version v3",
        "snmp-agent group v3 grp1 privacy",
        "snmp-server group v3 grp1 priv",
        "snmp-server user admin grp1 v3 auth sha secret",
        "snmp-server host 192.0.2.10 version 3 auth priv",
        "set snmp v3 usm-user admin",
        "set snmp community public",  # community, NOT v3 (checked separately below)
    ]

    def test_community_lines(self):
        for line in self.COMMUNITY:
            with self.subTest(line=line):
                sec = parse_security(line)
                self.assertEqual(sec["snmp_community_lines"], [line])
                self.assertEqual(sec["snmp_v3_lines"], [])

    def test_v3_lines(self):
        for line in self.V3[:-1]:
            with self.subTest(line=line):
                sec = parse_security(line)
                self.assertEqual(sec["snmp_v3_lines"], [line])
                self.assertEqual(sec["snmp_community_lines"], [])

    def test_v3_and_community_together(self):
        text = "snmp-server community public RO\nsnmp-server user admin grp v3 auth sha x\n"
        sec = parse_security(text)
        self.assertEqual(sec["snmp_community_lines"], ["snmp-server community public RO"])
        self.assertEqual(sec["snmp_v3_lines"], ["snmp-server user admin grp v3 auth sha x"])

    def test_snmp_unrelated_lines_ignored(self):
        for line in ("snmp-server enable traps", "snmp-agent trap enable", "snmp-agent sys-info contact ops"):
            with self.subTest(line=line):
                sec = parse_security(line)
                self.assertEqual(sec["snmp_community_lines"], [])
                self.assertEqual(sec["snmp_v3_lines"], [])


class ParseSecurityHttpTests(unittest.TestCase):
    def test_http_plain_and_https_split(self):
        plain = [
            "http server enable",
            "ip http server",
            "ip http enable",
            "local-user admin service-type terminal http",
            "set system services web-management http",
        ]
        https = [
            "http secure-server enable",
            "ip http secure-server",
            "ip https enable",
            "ssl server-policy policy1",
            "set system services web-management https",
        ]
        sec = parse_security("\n".join(plain + https))
        self.assertEqual(sec["http_plain_lines"], plain)
        self.assertEqual(sec["https_lines"], https)
        for line in sec["http_plain_lines"]:
            self.assertNotIn("secure-server", line)
            self.assertNotIn("https", line)

    def test_secure_server_not_counted_as_plain_http(self):
        for line in ("http secure-server enable", "ip http secure-server",
                     "ip https enable", "ssl server-policy p", "http server ssl"):
            with self.subTest(line=line):
                sec = parse_security(line)
                self.assertEqual(sec["http_plain_lines"], [])

    def test_disabled_http_not_counted(self):
        for line in ("no ip http server", "undo http server enable",
                     "undo ip http enable", "local-user admin service-type terminal ssh"):
            with self.subTest(line=line):
                sec = parse_security(line)
                self.assertEqual(sec["http_plain_lines"], [])


class ParseSecurityPasswordTests(unittest.TestCase):
    MASKED = [
        ("local-user admin password simple S3cretAlpha",
         "local-user admin password simple ***", "S3cretAlpha"),
        ("local-user ops password cipher S3cretBravo",
         "local-user ops password cipher ***", "S3cretBravo"),
        ("local-user admin password simple pass word with spaces",
         "local-user admin password simple ***", "pass word with spaces"),
        ("password simple S3cretCharlie", "password simple ***", "S3cretCharlie"),
        ("password cipher S3cretDelta", "password cipher ***", "S3cretDelta"),
        ("set authentication password simple S3cretEcho",
         "set authentication password simple ***", "S3cretEcho"),
        ("set authentication password cipher S3cretFoxtrot",
         "set authentication password cipher ***", "S3cretFoxtrot"),
        ("username admin password 0 S3cretGolf", "username admin password ***", "S3cretGolf"),
        ("username guest password S3cretHotel", "username guest password ***", "S3cretHotel"),
        ("username ruijie password 7 S3cretIndia", "username ruijie password ***", "S3cretIndia"),
        ('username spaced password 0 "S3cret Quebec"', "username spaced password ***", "S3cret Quebec"),
        ("enable password S3cretJuliet", "enable password ***", "S3cretJuliet"),
        ("enable password 0 S3cretKilo", "enable password ***", "S3cretKilo"),
        ("password S3cretLima", "password ***", "S3cretLima"),
        ("password 0 S3cretMike", "password ***", "S3cretMike"),
        ("username bob secret 0 S3cretNovember", "username bob secret 0 ***", "S3cretNovember"),
        ("enable secret 0 S3cretOscar", "enable secret 0 ***", "S3cretOscar"),
        ("set system root-authentication plain-text-password-value S3cretPapa",
         "set system root-authentication plain-text-password-value ***", "S3cretPapa"),
        ("USERNAME Eve PASSWORD S3cretUniform", "username Eve password ***", "S3cretUniform"),
    ]

    UNFLAGGED = [
        "local-user admin password irreversible-cipher <REDACTED_DEVICE_HASH>",
        "username dave secret 5 S3cretSierra",
        "username eva secret 9 S3cretTango",
        "enable secret 5 S3cretVictor",
        "password expire 0",
        "password history record number 0",
        "password-control aging 0",
        "authentication-mode password",
        "local-user admin privilege level 15",
        "set system root-authentication encrypted-password S3cretWhiskey",
        "snmp-agent community read cipher S3cretXray",
    ]

    def test_password_lines_are_masked(self):
        for line, expected, secret in self.MASKED:
            with self.subTest(line=line):
                sec = parse_security(line)
                self.assertEqual(sec["plaintext_password_lines"], [expected])
                self.assertNotIn(secret, json.dumps(sec, ensure_ascii=False))

    def test_combined_password_lines(self):
        text = "\n".join(item[0] for item in self.MASKED)
        sec = parse_security(text)
        self.assertEqual(sec["plaintext_password_lines"],
                         [item[1] for item in self.MASKED])
        blob = json.dumps(sec, ensure_ascii=False)
        for _line, _expected, secret in self.MASKED:
            self.assertNotIn(secret, blob)

    def test_strong_and_unrelated_password_lines_not_flagged(self):
        for line in self.UNFLAGGED:
            with self.subTest(line=line):
                sec = parse_security(line)
                self.assertEqual(sec["plaintext_password_lines"], [])

    def test_masking_never_echoes_password_value(self):
        for secret in ("hunter2", "P@ssw0rd!", "pass word", "plain-text-password"):
            with self.subTest(secret=secret):
                sec = parse_security("username u password 0 " + secret)
                self.assertEqual(sec["plaintext_password_lines"], ["username u password ***"])
                self.assertNotIn(secret, json.dumps(sec, ensure_ascii=False))


class ParseSecurityPolicyTests(unittest.TestCase):
    def test_weak_policy_variants(self):
        weak = [
            "password history record number 0",
            "password expire 0",
            "password expire never",
            "password history record number never",
            "password expire days 0",
            "PASSWORD EXPIRE 0",
        ]
        for line in weak:
            with self.subTest(line=line):
                self.assertEqual(parse_security(line)["weak_password_policy_lines"],
                                 [line])
        sec = parse_security("\n".join(weak))
        self.assertEqual(len(sec["weak_password_policy_lines"]), len(weak))

    def test_non_weak_policy_not_flagged(self):
        for line in ("password expire 90", "password expire days 90",
                     "password history record number 5", "password expire 30"):
            with self.subTest(line=line):
                self.assertEqual(parse_security(line)["weak_password_policy_lines"], [])


class ParseSecurityBpduTests(unittest.TestCase):
    POSITIVE = [
        "stp bpdu-protection",
        "STP BPDU-PROTECTION",
        "spanning-tree portfast bpduguard default",
        "spanning-tree portfast",
        "bpduguard default",
        "bpdu-filter",
        "stp edged-port enable",
        "set protocols rstp bpdu-block-on-edge",
    ]
    NEGATIVE = [
        "stp enable",
        "stp mode rstp",
        "interface GigabitEthernet1/0/1",
        "stp disable",
        "# stp bpdu-protection",
    ]

    def test_bpdu_guard_positive(self):
        for line in self.POSITIVE:
            with self.subTest(line=line):
                self.assertTrue(parse_security(line)["bpdu_guard"])

    def test_bpdu_guard_negative(self):
        for line in self.NEGATIVE:
            with self.subTest(line=line):
                self.assertFalse(parse_security(line)["bpdu_guard"])


class ParseSecurityGeneralTests(unittest.TestCase):
    def test_none_and_non_str_return_defaults(self):
        expected = {
            "telnet_lines": [],
            "snmp_community_lines": [],
            "snmp_v3_lines": [],
            "http_plain_lines": [],
            "https_lines": [],
            "plaintext_password_lines": [],
            "weak_password_policy_lines": [],
            "bpdu_guard": False,
        }
        for bad in (None, 123, [], {}, b"telnet server enable"):
            with self.subTest(bad=bad):
                out = parse_security(bad)
                self.assertEqual(out, expected)

    def test_keys_and_fresh_defaults(self):
        sec = parse_security("")
        self.assertEqual(set(sec.keys()), SECURITY_KEYS)
        sec["telnet_lines"].append("x")
        self.assertEqual(parse_security("")["telnet_lines"], [])

    def test_whitespace_and_comments(self):
        text = "   \n# telnet server enable\n   telnet server enable   \n# bpdu-protection\n"
        sec = parse_security(text)
        self.assertEqual(sec["telnet_lines"], ["telnet server enable"])
        self.assertFalse(sec["bpdu_guard"])


class TelnetFindingTests(unittest.TestCase):
    SEC = {"telnet_lines": ["telnet server enable", "transport input telnet"]}

    def test_finding_detail_and_severity(self):
        f = _by_id(compliance_findings(_ev("huawei_vrp", _sec(**self.SEC))))["telnet"]
        self.assertEqual(f["id"], "telnet")
        self.assertEqual(f["severity"], "error")
        self.assertEqual(f["title"], "Telnet 明文管理启用")
        self.assertIn("2", f["detail"])
        self.assertIn("telnet server enable", f["detail"])
        self.assertIn("SSH", f["advice"])

    def test_commands_per_vendor(self):
        expected = {
            "huawei_vrp": ["system-view", "undo telnet server enable",
                           "user-interface vty 0 4", "protocol inbound ssh", "quit", "quit"],
            "h3c_comware": ["system-view", "undo telnet server enable",
                            "user-interface vty 0 4", "protocol inbound ssh", "quit", "quit"],
            "cisco_ios": ["configure terminal", "line vty 0 4",
                          "transport input ssh", "exit", "end"],
            "ruijie_rgos": ["configure terminal", "line vty 0 4",
                            "transport input ssh", "exit", "end"],
            "juniper_junos": ["delete system services telnet", "set system services ssh"],
            "zte_zxros": [],
            "generic": [],
        }
        for vendor, cmds in expected.items():
            with self.subTest(vendor=vendor):
                f = _by_id(compliance_findings(_ev(vendor, _sec(**self.SEC))))["telnet"]
                self.assertEqual(f["commands"], cmds)

    def test_no_finding_without_telnet_lines(self):
        self.assertNotIn("telnet", _by_id(compliance_findings(_ev("huawei_vrp", _sec()))))


class SnmpCommunityFindingTests(unittest.TestCase):
    SEC = {"snmp_community_lines": ["snmp-server community public RO"],
           "snmp_v3_lines": []}

    def test_basic_finding(self):
        f = _by_id(compliance_findings(_ev("cisco_ios", _sec(**self.SEC))))["snmp_community"]
        self.assertEqual(f["severity"], "warning")
        self.assertEqual(f["title"], "SNMP v1/v2c 明文团体名")
        self.assertIn("snmp-server community public RO", f["detail"])
        self.assertIn("1", f["detail"])
        self.assertNotIn("v3", f["detail"].lower())

    def test_mentions_v3_when_present(self):
        sec = _sec(snmp_community_lines=self.SEC["snmp_community_lines"],
                   snmp_v3_lines=["snmp-server group v3 grp priv"])
        f = _by_id(compliance_findings(_ev("cisco_ios", sec)))["snmp_community"]
        self.assertIn("v3", f["detail"].lower())

    def test_commands_per_vendor(self):
        expected = {
            "huawei_vrp": ["undo snmp-agent community read <团体名>",
                           "undo snmp-agent community write <团体名>",
                           "snmp-agent sys-info version v3"],
            "h3c_comware": ["undo snmp-agent community read <团体名>",
                            "undo snmp-agent community write <团体名>",
                            "snmp-agent sys-info version v3"],
            "cisco_ios": ["no snmp-server community <团体名>"],
            "ruijie_rgos": ["no snmp-server community <团体名>"],
            "juniper_junos": ["delete snmp community <团体名>"],
            "zte_zxros": [],
            "generic": [],
        }
        for vendor, cmds in expected.items():
            with self.subTest(vendor=vendor):
                f = _by_id(compliance_findings(_ev(vendor, _sec(**self.SEC))))["snmp_community"]
                self.assertEqual(f["commands"], cmds)


class HttpPlainFindingTests(unittest.TestCase):
    SEC = {"http_plain_lines": ["http server enable"]}

    def test_basic_finding(self):
        f = _by_id(compliance_findings(_ev("huawei_vrp", _sec(**self.SEC))))["http_plain"]
        self.assertEqual(f["severity"], "warning")
        self.assertEqual(f["title"], "HTTP 明文管理入口")
        self.assertIn("http server enable", f["detail"])
        self.assertIn("1", f["detail"])

    def test_commands_per_vendor(self):
        expected = {
            "huawei_vrp": ["undo http server enable", "http secure-server enable"],
            "h3c_comware": ["undo ip http enable", "ip https enable"],
            "cisco_ios": ["no ip http server", "ip http secure-server"],
            "ruijie_rgos": ["no ip http server", "ip http secure-server"],
            "juniper_junos": ["delete system services web-management http"],
            "zte_zxros": [],
            "generic": [],
        }
        for vendor, cmds in expected.items():
            with self.subTest(vendor=vendor):
                f = _by_id(compliance_findings(_ev(vendor, _sec(**self.SEC))))["http_plain"]
                self.assertEqual(f["commands"], cmds)


class PlaintextPasswordFindingTests(unittest.TestCase):
    def _sec_with_secret(self):
        return parse_security("local-user admin password simple TopSecretPW\n"
                              "username bob password 0 AnotherSecret")

    def test_finding_uses_masked_lines_and_never_leaks(self):
        fa = compliance_findings(_ev("huawei_vrp", self._sec_with_secret()))
        f = _by_id(fa)["plaintext_password"]
        self.assertEqual(f["severity"], "error")
        self.assertEqual(f["title"], "口令以明文/可逆方式保存")
        self.assertIn("2", f["detail"])
        self.assertIn("local-user admin password simple ***", f["detail"])
        blob = json.dumps(fa, ensure_ascii=False)
        self.assertNotIn("TopSecretPW", blob)
        self.assertNotIn("AnotherSecret", blob)

    def test_commands_per_vendor(self):
        expected = {
            "huawei_vrp": ["local-user <用户名> password irreversible-cipher <REDACTED_DEVICE_HASH>"],
            "h3c_comware": ["local-user <用户名> password irreversible-cipher <REDACTED_DEVICE_HASH>"],
            "cisco_ios": ["username <用户名> secret <新口令>", "enable secret <新口令>"],
            "ruijie_rgos": ["username <用户名> secret <新口令>", "enable secret <新口令>"],
            "juniper_junos": [],
            "zte_zxros": [],
            "generic": [],
        }
        for vendor, cmds in expected.items():
            with self.subTest(vendor=vendor):
                f = _by_id(compliance_findings(_ev(vendor, self._sec_with_secret())))[
                    "plaintext_password"]
                self.assertEqual(f["commands"], cmds)


class WeakPasswordPolicyFindingTests(unittest.TestCase):
    def _sec_weak(self):
        return parse_security("password history record number 0\npassword expire 0\n")

    def test_basic_finding(self):
        f = _by_id(compliance_findings(_ev("huawei_vrp", self._sec_weak())))[
            "weak_password_policy"]
        self.assertEqual(f["severity"], "warning")
        self.assertEqual(f["title"], "口令策略过弱")
        self.assertIn("2", f["detail"])
        self.assertIn("password history record number 0", f["detail"])

    def test_commands_only_for_huawei_h3c(self):
        huawei_cmds = ["local-aaa-user password policy administrator",
                       "password expire <天数, 如 90>",
                       "password history record number <次数, 如 5>"]
        for vendor, cmds in (("huawei_vrp", huawei_cmds), ("h3c_comware", huawei_cmds),
                             ("cisco_ios", []), ("ruijie_rgos", []),
                             ("juniper_junos", []), ("zte_zxros", []),
                             ("generic", [])):
            with self.subTest(vendor=vendor):
                f = _by_id(compliance_findings(_ev(vendor, self._sec_weak())))[
                    "weak_password_policy"]
                self.assertEqual(f["commands"], cmds)


VLAN1_TEMPLATE = ["vlan <管理VLAN>", "interface <管理接口>",
                  "ip address <管理地址> <掩码>", "interface <默认VLAN1接口>", "shutdown"]


def _vlan1_iface(name="Vlanif1", kind="vlanif", ip=True):
    info = {"name": name, "kind": kind}
    if ip:
        info["ip"] = {"address": "192.168.1.1", "mask": "255.255.255.0"}
    return {name: info}


def _access(name="GigabitEthernet1/0/1"):
    return {name: {"name": name, "kind": "physical", "link_type": "access"}}


def _trunk(name="GigabitEthernet1/0/1", allow=None, kind="physical", link_type="trunk"):
    return {name: {"name": name, "kind": kind, "link_type": link_type,
                   "allow_pass": list(allow if allow is not None else ["all"])}}


class ManagementVlanFindingTests(unittest.TestCase):
    def test_huawei_vlanif1_flagged(self):
        fs = compliance_findings(_ev("huawei_vrp", _sec(), _vlan1_iface()))
        f = _by_id(fs)["management_vlan"]
        self.assertEqual(f["severity"], "warning")
        self.assertEqual(f["title"], "管理地址位于默认 VLAN 1")
        self.assertIn("Vlanif1", f["detail"])
        self.assertIn("192.168.1.1", f["detail"])
        self.assertEqual(f["commands"], VLAN1_TEMPLATE)
        self.assertIn("示例", f["advice"])

    def test_name_variants_flagged(self):
        cases = [
            ("h3c_comware", "Vlan-interface1", "vlanif"),
            ("cisco_ios", "Vlan 1", "vlanif"),
            ("cisco_ios", "Vlan1", "physical"),
            ("ruijie_rgos", "VLAN 1", "physical"),
            ("huawei_vrp", "Vlanif 1", "vlanif"),
        ]
        for vendor, name, kind in cases:
            with self.subTest(name=name):
                fs = compliance_findings(_ev(vendor, _sec(), _vlan1_iface(name, kind)))
                self.assertIn("management_vlan", _by_id(fs))

    def test_commands_per_vendor(self):
        for vendor in ("huawei_vrp", "h3c_comware", "cisco_ios", "ruijie_rgos"):
            with self.subTest(vendor=vendor):
                f = _by_id(compliance_findings(_ev(vendor, _sec(), _vlan1_iface())))[
                    "management_vlan"]
                self.assertEqual(f["commands"], VLAN1_TEMPLATE)
        for vendor in ("juniper_junos", "zte_zxros", "generic"):
            with self.subTest(vendor=vendor):
                f = _by_id(compliance_findings(_ev(vendor, _sec(), _vlan1_iface())))[
                    "management_vlan"]
                self.assertEqual(f["commands"], [])

    def test_non_vlan1_and_non_l3_not_flagged(self):
        interfaces = {
            "Vlanif10": {"kind": "vlanif", "ip": {"address": "10.0.0.1", "mask": "255.255.255.0"}},
            "Vlan10": {"kind": "vlanif"},
            "Vlan1": {"kind": "physical", "link_type": "access"},
            "LoopBack1": {"kind": "loopback", "ip": {"address": "1.1.1.1", "mask": "255.255.255.255"}},
        }
        self.assertNotIn("management_vlan",
                         _by_id(compliance_findings(_ev("huawei_vrp", _sec(), interfaces))))

    def test_env_vendor_without_meta(self):
        ev = {"vendor": "cisco_ios", "interfaces": _vlan1_iface()}
        f = _by_id(compliance_findings(ev))["management_vlan"]
        self.assertEqual(f["commands"], VLAN1_TEMPLATE)


class TrunkOverpermitFindingTests(unittest.TestCase):
    def test_all_and_large_ranges_flagged(self):
        interfaces = {}
        interfaces.update(_trunk("T-all", ["all"]))
        interfaces.update(_trunk("T-3004", ["10-3004"]))
        interfaces.update(_trunk("T-128", ["1-128"]))
        interfaces.update(_trunk("T-127", ["1-127"]))
        interfaces.update(_trunk("T-small", ["10", "20-30"]))
        interfaces.update(_trunk("T-access", ["all"], link_type="access"))
        interfaces.update(_trunk("T-vlanif", ["all"], kind="vlanif"))
        interfaces.update(_trunk("T-eth", ["all"], kind="eth-trunk"))
        fs = compliance_findings(_ev("huawei_vrp", _sec(), interfaces))
        f = _by_id(fs)["trunk_overpermit"]
        self.assertEqual(f["severity"], "warning")
        self.assertEqual(f["title"], "Trunk 放通 VLAN 范围过大")
        for name in ("T-all", "T-3004", "T-128", "T-eth"):
            self.assertIn(name, f["detail"])
        for name in ("T-127", "T-small", "T-access", "T-vlanif"):
            self.assertNotIn(name, f["detail"])
        self.assertIn("4094 个 VLAN", f["detail"])
        self.assertIn("2995 个 VLAN", f["detail"])
        self.assertIn("128 个 VLAN", f["detail"])
        self.assertIn("4", f["detail"])

    def test_detail_lists_up_to_five_ports(self):
        interfaces = {}
        for letter in "ABCDEFG":
            interfaces.update(_trunk("Port-" + letter, ["1-128"]))
        f = _by_id(compliance_findings(_ev("huawei_vrp", _sec(), interfaces)))[
            "trunk_overpermit"]
        self.assertIn("7", f["detail"])
        for letter in "ABCDE":
            self.assertIn("Port-" + letter, f["detail"])
        self.assertNotIn("Port-F", f["detail"])
        self.assertNotIn("Port-G", f["detail"])
        self.assertIn("前 5", f["detail"])

    def test_commands_capped_at_three_ports(self):
        interfaces = {}
        for letter in "ABCD":
            interfaces.update(_trunk("Port-" + letter, ["1-128"]))
        f = _by_id(compliance_findings(_ev("huawei_vrp", _sec(), interfaces)))[
            "trunk_overpermit"]
        self.assertEqual(f["commands"], [
            "interface Port-A", "port trunk allow-pass vlan <精确VLAN列表>",
            "interface Port-B", "port trunk allow-pass vlan <精确VLAN列表>",
            "interface Port-C", "port trunk allow-pass vlan <精确VLAN列表>",
        ])
        self.assertNotIn("Port-D", " ".join(f["commands"]))

    def test_commands_per_vendor(self):
        interfaces = _trunk("GigabitEthernet1/0/1", ["all"])
        expected = {
            "huawei_vrp": ["interface GigabitEthernet1/0/1",
                           "port trunk allow-pass vlan <精确VLAN列表>"],
            "h3c_comware": ["interface GigabitEthernet1/0/1",
                            "port trunk permit vlan <精确VLAN列表>"],
            "cisco_ios": ["interface GigabitEthernet1/0/1",
                          "switchport trunk allowed vlan <精确VLAN列表>"],
            "ruijie_rgos": ["interface GigabitEthernet1/0/1",
                            "switchport trunk allowed vlan <精确VLAN列表>"],
            "juniper_junos": [],
            "zte_zxros": [],
            "generic": [],
        }
        for vendor, cmds in expected.items():
            with self.subTest(vendor=vendor):
                f = _by_id(compliance_findings(_ev(vendor, _sec(), interfaces)))[
                    "trunk_overpermit"]
                self.assertEqual(f["commands"], cmds)

    def test_allow_pass_as_string_or_uppercase_all(self):
        interfaces = {
            "T-str": {"kind": "physical", "link_type": "trunk", "allow_pass": "all"},
            "T-upper": {"kind": "physical", "link_type": "trunk", "allow_pass": ["ALL"]},
        }
        f = _by_id(compliance_findings(_ev("huawei_vrp", _sec(), interfaces)))[
            "trunk_overpermit"]
        self.assertIn("T-str", f["detail"])
        self.assertIn("T-upper", f["detail"])

    def test_absurd_range_flagged_without_hanging(self):
        interfaces = _trunk("T-huge", ["1-999999999"])
        fs = compliance_findings(_ev("huawei_vrp", _sec(), interfaces))
        f = _by_id(fs)["trunk_overpermit"]
        self.assertIn("T-huge", f["detail"])

    def test_no_trunk_means_no_finding(self):
        interfaces = _trunk("T-small", ["10", "20-30"])
        self.assertEqual(compliance_findings(_ev("huawei_vrp", _sec(), interfaces)), [])


class StpGuardFindingTests(unittest.TestCase):
    def test_access_port_without_guard_is_note(self):
        fs = compliance_findings(_ev("huawei_vrp", _sec(), _access("GigabitEthernet1/0/5")))
        f = _by_id(fs)["stp_guard"]
        self.assertEqual(f["severity"], "note")
        self.assertEqual(f["title"], "未发现 BPDU 防护/边缘端口配置")
        self.assertIn("GigabitEthernet1/0/5", f["detail"])
        self.assertIn("1", f["detail"])
        self.assertEqual(f["commands"], ["stp bpdu-protection", "interface <接入端口>",
                                         "stp edged-port enable"])

    def test_commands_per_vendor(self):
        expected = {
            "huawei_vrp": ["stp bpdu-protection", "interface <接入端口>",
                           "stp edged-port enable"],
            "h3c_comware": ["stp bpdu-protection", "interface <接入端口>",
                            "stp edged-port enable"],
            "cisco_ios": ["spanning-tree portfast default",
                          "spanning-tree portfast bpduguard default"],
            "ruijie_rgos": ["spanning-tree portfast default",
                            "spanning-tree portfast bpduguard default"],
            "juniper_junos": ["set protocols rstp bpdu-block-on-edge"],
            "zte_zxros": [],
            "generic": [],
        }
        for vendor, cmds in expected.items():
            with self.subTest(vendor=vendor):
                f = _by_id(compliance_findings(_ev(vendor, _sec(), _access())))[
                    "stp_guard"]
                self.assertEqual(f["commands"], cmds)

    def test_bpdu_guard_suppresses_finding(self):
        sec = parse_security("stp bpdu-protection")
        self.assertTrue(sec["bpdu_guard"])
        self.assertEqual(compliance_findings(_ev("huawei_vrp", sec, _access())), [])
        sec2 = _sec(bpdu_guard=True)
        self.assertEqual(compliance_findings(_ev("huawei_vrp", sec2, _access())), [])

    def test_no_access_ports_no_finding(self):
        interfaces = _trunk("T1", ["10", "20"])
        self.assertEqual(compliance_findings(_ev("huawei_vrp", _sec(), interfaces)), [])

    def test_eth_trunk_access_counts_but_vlanif_does_not(self):
        interfaces = {}
        interfaces.update(_trunk("Eth-Trunk1", ["10"], kind="eth-trunk", link_type="access"))
        interfaces["Vlanif1"] = {"name": "Vlanif1", "kind": "vlanif",
                                 "link_type": "access"}
        fs = compliance_findings(_ev("huawei_vrp", _sec(), interfaces))
        f = _by_id(fs)["stp_guard"]
        self.assertIn("Eth-Trunk1", f["detail"])
        self.assertNotIn("Vlanif1", f["detail"])


class OldEvidenceTests(unittest.TestCase):
    def _interfaces(self):
        interfaces = {}
        interfaces.update(_vlan1_iface())
        interfaces.update(_trunk("T1", ["all"]))
        interfaces.update(_access("A1"))
        return interfaces

    def test_no_security_runs_only_interface_checks(self):
        ev = {"meta": {"vendor": "huawei_vrp"}, "interfaces": self._interfaces()}
        fs = compliance_findings(ev)
        self.assertEqual([f["id"] for f in fs],
                         ["management_vlan", "trunk_overpermit", "stp_guard"])

    def test_security_none_or_empty_same_as_old_evidence(self):
        for value in (None, {}):
            with self.subTest(security=value):
                ev = {"meta": {"vendor": "huawei_vrp"}, "security": value,
                      "interfaces": self._interfaces()}
                self.assertEqual([f["id"] for f in compliance_findings(ev)],
                                 ["management_vlan", "trunk_overpermit", "stp_guard"])

    def test_security_section_enables_security_checks(self):
        ev = {"meta": {"vendor": "huawei_vrp"},
              "security": parse_security("telnet server enable"),
              "interfaces": self._interfaces()}
        self.assertEqual([f["id"] for f in compliance_findings(ev)],
                         ["telnet", "management_vlan", "trunk_overpermit", "stp_guard"])

    def test_findings_order_all_eight(self):
        text = "\n".join([
            "telnet server enable",
            "snmp-agent community read cipher public",
            "http server enable",
            "local-user admin password simple Secret1",
            "password expire 0",
        ])
        interfaces = {}
        interfaces.update(_vlan1_iface())
        interfaces.update(_trunk("T1", ["all"]))
        interfaces.update(_access("A1"))
        fs = compliance_findings(_ev("huawei_vrp", parse_security(text), interfaces))
        self.assertEqual([f["id"] for f in fs], [
            "telnet", "snmp_community", "http_plain", "plaintext_password",
            "weak_password_policy", "management_vlan", "trunk_overpermit", "stp_guard",
        ])
        self.assertEqual([f["severity"] for f in fs],
                         ["error", "warning", "warning", "error", "warning",
                          "warning", "warning", "note"])

    def test_findings_do_not_mutate_input(self):
        ev = _real_ev()
        before = json.dumps(ev, sort_keys=True, ensure_ascii=False)
        compliance_findings(ev)
        compliance_summary(ev)
        after = json.dumps(ev, sort_keys=True, ensure_ascii=False)
        self.assertEqual(before, after)


class CleanCaseTests(unittest.TestCase):
    def test_clean_evidence_no_findings(self):
        sec = parse_security(
            "stp bpdu-protection\n"
            "username admin secret 5 $1$abc$hash\n"
            "password expire 90\n"
            "password history record number 5\n"
            "ip http secure-server\n"
            "snmp-agent sys-info version v3\n"
        )
        self.assertTrue(sec["bpdu_guard"])
        self.assertEqual(sec["plaintext_password_lines"], [])
        self.assertEqual(sec["weak_password_policy_lines"], [])
        interfaces = {}
        interfaces.update(_access("GigabitEthernet1/0/1"))
        interfaces.update(_trunk("GigabitEthernet1/0/2", ["10", "20"]))
        ev = _ev("huawei_vrp", sec, interfaces)
        self.assertEqual(compliance_findings(ev), [])
        self.assertEqual(compliance_summary(ev), "合规检查：未发现明显合规风险。")


class SummaryTests(unittest.TestCase):
    def test_summary_empty_inputs(self):
        for ev in (None, {}, {"interfaces": None}, {"meta": None}):
            with self.subTest(ev=ev):
                self.assertEqual(compliance_summary(ev), "合规检查：未发现明显合规风险。")

    def test_summary_two_findings(self):
        sec = parse_security("telnet server enable\nhttp server enable")
        ev = _ev("huawei_vrp", sec)
        self.assertEqual(
            compliance_summary(ev),
            "合规检查：发现 2 项风险（错误 1、警告 1、提示 0）："
            "Telnet 明文管理启用、HTTP 明文管理入口。",
        )

    def test_summary_counts_all_severities(self):
        sec = parse_security(
            "telnet server enable\nsnmp-agent community read cipher public\n")
        ev = _ev("huawei_vrp", sec, _access("A1"))
        self.assertEqual(
            compliance_summary(ev),
            "合规检查：发现 3 项风险（错误 1、警告 1、提示 1）："
            "Telnet 明文管理启用、SNMP v1/v2c 明文团体名、未发现 BPDU 防护/边缘端口配置。",
        )


class DetailTextTests(unittest.TestCase):
    def test_detail_with_commands_exact(self):
        f = {"detail": "D", "advice": "A", "commands": ["cmd1", "cmd2"]}
        expected = ("D\n建议：A\n"
                    "建议命令（仅文本，人工核对后在设备上执行；本程序不会自动下发）：\n"
                    "  cmd1\n  cmd2")
        self.assertEqual(compliance_detail_text(f), expected)

    def test_detail_without_commands(self):
        for f in ({"detail": "D", "advice": "A"},
                  {"detail": "D", "advice": "A", "commands": []},
                  {"detail": "D", "advice": "A", "commands": None},
                  {"detail": "D", "advice": "A", "commands": "not-a-list"}):
            with self.subTest(f=f):
                self.assertEqual(compliance_detail_text(f), "D\n建议：A")

    def test_detail_tolerates_missing_keys_and_non_dict(self):
        self.assertEqual(compliance_detail_text({}), "\n建议：")
        self.assertEqual(compliance_detail_text({"detail": "only"}), "only\n建议：")
        self.assertEqual(compliance_detail_text({"advice": "only advice"}), "\n建议：only advice")
        for bad in (None, "x", [], 42):
            with self.subTest(bad=bad):
                self.assertIsInstance(compliance_detail_text(bad), str)

    def test_detail_from_finding(self):
        fs = compliance_findings(_ev("huawei_vrp", parse_security("telnet server enable")))
        text = compliance_detail_text(fs[0])
        self.assertIn("建议命令（仅文本，人工核对后在设备上执行；本程序不会自动下发）：", text)
        self.assertIn("\n  system-view\n", text)
        self.assertTrue(text.startswith(fs[0]["detail"] + "\n建议："))

    def test_detail_from_finding_without_commands(self):
        fs = compliance_findings(_ev("zte_zxros", parse_security("telnet server enable")))
        text = compliance_detail_text(fs[0])
        self.assertNotIn("建议命令", text)
        self.assertTrue(text.startswith(fs[0]["detail"] + "\n建议："))


class MalformedInputTests(unittest.TestCase):
    def test_findings_never_raise_on_bad_containers(self):
        cases = [
            None, "", [], 42, object(), (), set(),
            {}, {"interfaces": None}, {"interfaces": []}, {"interfaces": "bad"},
            {"interfaces": {"X": None}}, {"interfaces": {"X": 5}},
            {"meta": None, "interfaces": {"Vlanif1": {"kind": "vlanif"}}},
            {"meta": [], "security": []},
            {"security": "oops"}, {"security": None, "interfaces": "oops"},
            {"meta": {"vendor": 123}, "interfaces": {"Vlanif1": {"kind": "vlanif"}}},
            {"meta": {"vendor": None}, "security": {"telnet_lines": None,
                                                     "bpdu_guard": "yes"}},
            {"security": {"telnet_lines": "telnet server enable"}},
            {"security": {"telnet_lines": [None, 5, "x"]}},
            {"interfaces": {"T": {"kind": "physical", "link_type": "trunk",
                                  "allow_pass": [None, 5, "x-y", "1-2-3"]}}},
            {"interfaces": {"T": {"kind": "physical", "link_type": "trunk",
                                  "allow_pass": 5}}},
            {"interfaces": {"T": {"kind": "physical", "link_type": "trunk",
                                  "allow_pass": {"bad": 1}}}},
            {"interfaces": {"Vlanif1": {"kind": "vlanif", "ip": 123}}},
            {"interfaces": {"Vlanif1": {"kind": "vlanif",
                                         "ip": {"address": None, "mask": None}}}},
            {"interfaces": {1: {"kind": "physical", "link_type": "access"}}},
        ]
        for i, ev in enumerate(cases):
            with self.subTest(i=i):
                out = compliance_findings(ev)
                self.assertIsInstance(out, list)
                for f in out:
                    self.assertEqual(set(f.keys()), FINDING_KEYS)
                    self.assertIsInstance(f["commands"], list)
                self.assertIsInstance(compliance_summary(ev), str)

    def test_malformed_security_types_do_not_raise(self):
        cases = [
            {"security": {"telnet_lines": 5, "snmp_community_lines": {},
                          "http_plain_lines": False, "plaintext_password_lines": 1,
                          "weak_password_policy_lines": None, "bpdu_guard": 1}},
            {"security": {"telnet_lines": [{"x": 1}]}},
            {"security": {}},
        ]
        for ev in cases:
            with self.subTest(ev=ev):
                self.assertIsInstance(compliance_findings(ev), list)

    def test_parse_security_never_raises_on_weird_text(self):
        for text in ("\x00\x01", "\r\n\r\n", "a" * 10000, "telnet server enable\r\n",
                     "\ufefftelnet server enable"):
            with self.subTest(n=len(text) if isinstance(text, str) else text):
                out = parse_security(text)
                self.assertEqual(set(out.keys()), SECURITY_KEYS)

    def test_absurd_allow_range_is_bounded(self):
        ev = {"interfaces": {"T": {"kind": "physical", "link_type": "trunk",
                                   "allow_pass": ["1-999999999"]}}}
        fs = compliance_findings(ev)
        self.assertEqual([f["id"] for f in fs], ["trunk_overpermit"])
