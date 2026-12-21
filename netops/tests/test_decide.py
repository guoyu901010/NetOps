import json
import tempfile
import unittest
from pathlib import Path

from netops.decide.engine import decide

FIX = Path(__file__).resolve().parent / "fixtures"
NO_TABLE = FIX / "does_not_exist.json"


def load(name: str) -> dict:
    return json.loads((FIX / f"{name}.json").read_text(encoding="utf-8"))


class EndpointDecisionTests(unittest.TestCase):
    CASES = [
        ("endpoint_healthy", "正常", "high", None),
        ("endpoint_dns_fail", "DNS 解析失败", "high", "ESCALATE"),
        ("endpoint_proxy_drift", "代理配置漂移", "high", "ESCALATE"),
        ("endpoint_link_flap", "单接口链路抖动", "medium", "ESCALATE"),
        ("endpoint_route_blackhole", "路由不可达", "high", "ESCALATE"),
        ("endpoint_upstream_down", "上游不可达", "high", "ESCALATE"),
        ("endpoint_malformed", "未知", "low", "ESCALATE"),
    ]

    def test_cases_without_table(self):
        for name, diag, conf, action in self.CASES:
            with self.subTest(name=name):
                d = decide(load(name), table_path=NO_TABLE)
                self.assertEqual(d["diagnosis"], diag)
                self.assertEqual(d["confidence"], conf)
                self.assertEqual(d["action"], action)
                self.assertIs(d["requires_approval"], True)
                self.assertTrue(d["evidence"])
                if action == "ESCALATE":
                    self.assertTrue(any("动作码表" in m for m in d["action_params"]["missing"]))

    def test_table_maps_dns_failure(self):
        d = decide(load("endpoint_dns_fail"), table_path=FIX / "table_map.json")
        self.assertEqual(d["action"], "T_DNS_FIX")
        self.assertEqual(d["rollback_plan"], "restore dns config")
        self.assertEqual(d["action_params"]["mode"], "test")
        self.assertIn("domains", d["action_params"])

    def test_table_maps_proxy_drift(self):
        d = decide(load("endpoint_proxy_drift"), table_path=FIX / "table_map.json")
        self.assertEqual(d["action"], "T_PROXY_FIX")
        self.assertEqual(d["rollback_plan"], "restore proxy config")

    def test_table_missing_category_escalates(self):
        d = decide(load("endpoint_route_blackhole"), table_path=FIX / "table_map.json")
        self.assertEqual(d["action"], "ESCALATE")
        self.assertIn("路由不可达", " ".join(d["action_params"]["missing"]))

    def test_partial_table_escalates(self):
        d = decide(load("endpoint_proxy_drift"), table_path=FIX / "table_partial.json")
        self.assertEqual(d["action"], "ESCALATE")
        self.assertIn("代理配置漂移", " ".join(d["action_params"]["missing"]))

    def test_healthy_with_table_has_no_action(self):
        d = decide(load("endpoint_healthy"), table_path=FIX / "table_map.json")
        self.assertEqual(d["diagnosis"], "正常")
        self.assertIsNone(d["action"])

    def test_advice_present_for_all_cases(self):
        for name, diag, _, _ in self.CASES:
            with self.subTest(name=name):
                d = decide(load(name), table_path=NO_TABLE)
                self.assertTrue(d.get("advice"), name)
                self.assertTrue(all(isinstance(x, str) and x for x in d["advice"]))

    def test_table_advice_override(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "t.json"
            p.write_text(json.dumps({
                "version": 1,
                "codes": {"X": {"category": "DNS 解析失败", "advice": ["自定义建议A"],
                                "rollback": "r", "requires_approval": True}},
            }, ensure_ascii=False), encoding="utf-8")
            d = decide(load("endpoint_dns_fail"), table_path=p)
            self.assertEqual(d["advice"], ["自定义建议A"])


class DeviceDecisionTests(unittest.TestCase):
    CASES = [
        ("device_healthy", "正常", "high"),
        ("device_port_down", "设备端口 Down", "high"),
        ("device_vlan_mismatch", "VLAN/Trunk 配置不一致", "high"),
        ("device_trunk_missing", "VLAN/Trunk 配置不一致", "high"),
        ("device_stp_risk", "STP 配置风险", "medium"),
        ("device_mgmt_unreachable", "设备管理面不可达", "high"),
        ("device_malformed", "未知", "low"),
    ]

    def test_cases(self):
        for name, diag, conf in self.CASES:
            with self.subTest(name=name):
                d = decide(load(name), table_path=NO_TABLE)
                self.assertEqual(d["diagnosis"], diag)
                self.assertEqual(d["confidence"], conf)
                if diag != "正常":
                    self.assertEqual(d["action"], "ESCALATE")


class ConflictTests(unittest.TestCase):
    def test_conflicting_layers_downgrade_confidence(self):
        pcap = {
            "schema": "netops.pcap-evidence.v1",
            "meta": {"file": "mem", "ts": "2026-12-19T21:00:00+08:00", "packets": 50, "bytes": 1,
                     "duration_s": 1.0, "mutated": False},
            "protocols": {"tcp": 10},
            "conversations": [],
            "dns": {"rcodes": {}, "timeouts": 0},
            "tcp": {"syn_no_reply": [{"flow": "a:1 -> b:443", "syn_count": 3, "frame": 1}],
                    "rst": [], "retrans": 0, "dup_ack": 0, "zero_window": 0},
            "tls": {"handshake_failures": []},
            "icmp": {}, "arp": {},
            "experts": [{"severity": "error", "code": "tcp_syn_no_reply", "summary": "x"}],
        }
        d = decide({"endpoint": load("endpoint_route_blackhole"), "pcap": pcap}, table_path=NO_TABLE)
        self.assertEqual(d["diagnosis"], "路由不可达")
        self.assertEqual(d["confidence"], "medium")
        self.assertTrue(any(e.startswith("conflict:") for e in d["evidence"]))


if __name__ == "__main__":
    unittest.main()
