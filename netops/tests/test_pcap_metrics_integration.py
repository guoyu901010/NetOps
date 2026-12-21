import tempfile
import unittest
from pathlib import Path

from netops.audit import report_html
from netops.decide.engine import decide
from netops.pcap import analyzer

try:
    from scapy.all import DNS, DNSQR, DNSRR, Ether, IP, Raw, TCP, UDP, wrpcap
    HAVE_SCAPY = True
except Exception:  # pragma: no cover
    HAVE_SCAPY = False

BASE = 1_700_000_000.0
TABLE = Path(__file__).resolve().parents[1] / "action_codes.json"


@unittest.skipUnless(HAVE_SCAPY, "scapy required for pcap fixtures")
class PcapLatencyIntegrationTests(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.dir = Path(self._td.name)

    def tearDown(self):
        self._td.cleanup()

    def _write(self, name, pkts, times):
        for p, t in zip(pkts, times):
            p.time = BASE + t
        p = self.dir / name
        wrpcap(str(p), pkts)
        return p

    @staticmethod
    def _pad(n, start=0.02):
        return [Ether() / IP(src="10.9.9.1", dst="10.9.9.2") / UDP(sport=40000 + i, dport=5000)
                / Raw(b"pad") for i in range(n)]

    def test_slow_dns_latency_flows_into_evidence_and_decision(self):
        q = (Ether() / IP(src="192.168.3.19", dst="192.168.3.1") / UDP(sport=53100, dport=53)
             / DNS(id=1, qr=0, rd=1, qd=DNSQR(qname="example.com")))
        r = (Ether() / IP(src="192.168.3.1", dst="192.168.3.19") / UDP(sport=53, dport=53100)
             / DNS(id=1, qr=1, aa=1, rd=1, ra=1, rcode=0, qd=DNSQR(qname="example.com"),
                   an=DNSRR(rrname="example.com", type="A", ttl=60, rdata="93.184.216.34")))
        pads = self._pad(9)
        pkts = [q] + pads + [r]
        times = [0.0] + [0.02 + i * 0.01 for i in range(9)] + [0.62]
        p = self._write("slow_dns.pcap", pkts, times)
        ev = analyzer.analyze_pcap(str(p))
        lat = ev["dns"]["latency_ms"]
        self.assertEqual(lat["samples"], 1)
        self.assertAlmostEqual(lat["avg_ms"], 620.0, places=1)
        self.assertEqual(lat["slow_count"], 1)
        self.assertEqual(lat["slow_threshold_ms"], 500)
        slow = ev["dns"]["slow_queries"]
        self.assertEqual(len(slow), 1)
        self.assertEqual(slow[0]["qname"], "example.com.")
        self.assertAlmostEqual(slow[0]["latency_ms"], 620.0, places=1)
        resp = [rec for rec in ev["dns"]["records"] if rec["kind"] == "response"]
        self.assertEqual(resp[0]["latency_ms"], 620.0)
        self.assertEqual(resp[0]["query_frame"], 1)
        expert = next(e for e in ev["experts"] if e["code"] == "dns_slow")
        self.assertEqual(expert["severity"], "warning")
        self.assertEqual(expert["frame"], resp[0]["frame"])
        self.assertTrue(expert["ts"] > 0)
        self.assertIn("example.com", expert["summary"])
        d = decide(ev, table_path=TABLE)
        self.assertEqual(d["diagnosis"], "正常")
        self.assertIn("耗时指标", " ".join(d["evidence"]))
        self.assertIn("DNS 平均 620.0ms", " ".join(d["evidence"]))
        html = report_html({"id": "x", "ts": "t", "trigger": "t", "mode": "t",
                            "evidence": {"pcap": ev}, "decision": d})
        self.assertIn("DNS 响应耗时", html)
        self.assertIn("620.0 ms", html)
        self.assertIn("慢流 Top", html)

    def test_slow_tcp_connect_rtt_flows_into_evidence_and_decision(self):
        s = Ether() / IP(src="192.168.3.19", dst="93.184.216.34") / TCP(sport=50000, dport=443, flags="S", seq=1000)
        sa = Ether() / IP(src="93.184.216.34", dst="192.168.3.19") / TCP(sport=443, dport=50000, flags="SA", seq=5000, ack=1001)
        a = Ether() / IP(src="192.168.3.19", dst="93.184.216.34") / TCP(sport=50000, dport=443, flags="A", seq=1001, ack=5001)
        pads = self._pad(8)
        pkts = [s, sa, a] + pads
        times = [0.0, 1.25, 1.26] + [1.3 + i * 0.01 for i in range(8)]
        p = self._write("slow_tcp.pcap", pkts, times)
        ev = analyzer.analyze_pcap(str(p))
        rtt = ev["tcp"]["connect_rtt_ms"]
        self.assertEqual(rtt["samples"], 1)
        self.assertAlmostEqual(rtt["max_ms"], 1250.0, places=1)
        self.assertEqual(rtt["slow_count"], 1)
        self.assertEqual(rtt["slow_threshold_ms"], 1000)
        sc = ev["tcp"]["slow_connects"]
        self.assertEqual(len(sc), 1)
        self.assertAlmostEqual(sc[0]["rtt_ms"], 1250.0, places=1)
        self.assertEqual(sc[0]["syn_frame"], 1)
        self.assertEqual(sc[0]["synack_frame"], 2)
        expert = next(e for e in ev["experts"] if e["code"] == "tcp_slow_connect")
        self.assertEqual(expert["frame"], 2)
        self.assertEqual(expert["severity"], "warning")
        self.assertEqual(ev["tcp"]["slow_flows"][0]["proto"], "tcp")
        self.assertIn("throughput_kbps", ev["tcp"]["slow_flows"][0])
        d = decide(ev, table_path=TABLE)
        self.assertEqual(d["diagnosis"], "正常")
        self.assertIn("TCP 建连 RTT 平均 1250.0ms", " ".join(d["evidence"]))
        html = report_html({"id": "x2", "ts": "t", "trigger": "t", "mode": "t",
                            "evidence": {"pcap": ev}, "decision": d})
        self.assertIn("TCP 建连 RTT", html)
        self.assertIn("1250.0 ms", html)

    def test_configured_thresholds_flow_through_evidence_decision_and_report(self):
        # One slow DNS resolution (620 ms) and one slow TCP handshake (1250 ms).
        q = (Ether() / IP(src="192.168.3.19", dst="192.168.3.1") / UDP(sport=53100, dport=53)
             / DNS(id=1, qr=0, rd=1, qd=DNSQR(qname="slow.example.com")))
        r = (Ether() / IP(src="192.168.3.1", dst="192.168.3.19") / UDP(sport=53, dport=53100)
             / DNS(id=1, qr=1, aa=1, rd=1, ra=1, rcode=0, qd=DNSQR(qname="slow.example.com"),
                   an=DNSRR(rrname="slow.example.com", type="A", ttl=60, rdata="93.184.216.34")))
        s = (Ether() / IP(src="192.168.3.19", dst="93.184.216.34")
             / TCP(sport=50000, dport=443, flags="S", seq=1000))
        sa = (Ether() / IP(src="93.184.216.34", dst="192.168.3.19")
              / TCP(sport=443, dport=50000, flags="SA", seq=5000, ack=1001))
        a = (Ether() / IP(src="192.168.3.19", dst="93.184.216.34")
             / TCP(sport=50000, dport=443, flags="A", seq=1001, ack=5001))
        pads = self._pad(7)
        pkts = [q] + pads[:5] + [r, s] + pads[5:] + [sa, a]
        times = ([0.0] + [0.05 + i * 0.01 for i in range(5)] + [0.62, 0.70]
                 + [0.75, 0.76] + [1.95, 1.96])
        p = self._write("cfg_slow_both.pcap", pkts, times)

        # Defaults (500 ms / 1000 ms) are unchanged.
        ev = analyzer.analyze_pcap(str(p))
        self.assertEqual(ev["dns"]["latency_ms"]["slow_threshold_ms"], 500)
        self.assertEqual(ev["dns"]["latency_ms"]["slow_count"], 1)
        self.assertEqual(ev["tcp"]["connect_rtt_ms"]["slow_threshold_ms"], 1000)
        self.assertEqual(ev["tcp"]["connect_rtt_ms"]["slow_count"], 1)
        self.assertEqual([x["code"] for x in ev["experts"]], ["dns_slow", "tcp_slow_connect"])
        d = decide(ev, table_path=TABLE)
        self.assertEqual(d["diagnosis"], "正常")
        self.assertIn("DNS 平均 620.0ms", " ".join(d["evidence"]))
        self.assertIn("TCP 建连 RTT 平均 1250.0ms", " ".join(d["evidence"]))
        html = report_html({"id": "cfg0", "ts": "t", "trigger": "t", "mode": "t",
                            "evidence": {"pcap": ev}, "decision": d})
        self.assertIn("（≥500ms 1 条）", html)
        self.assertIn("（≥1000ms 1 条）", html)

        # Custom thresholds appear in evidence, expert summaries, decision evidence and HTML.
        ev2 = analyzer.analyze_pcap(str(p), dns_slow_ms=600, tcp_slow_ms=1200)
        self.assertEqual(ev2["dns"]["latency_ms"]["slow_threshold_ms"], 600)
        self.assertEqual(ev2["tcp"]["connect_rtt_ms"]["slow_threshold_ms"], 1200)
        self.assertEqual([x["code"] for x in ev2["experts"]], ["dns_slow", "tcp_slow_connect"])
        by_code = {x["code"]: x for x in ev2["experts"]}
        self.assertIn("620 ms（共 1 条 ≥600ms）", by_code["dns_slow"]["summary"])
        self.assertIn("1250 ms（共 1 条 ≥1200ms）", by_code["tcp_slow_connect"]["summary"])
        d2 = decide(ev2, table_path=TABLE)
        self.assertEqual(d2["diagnosis"], "正常")
        self.assertIn("DNS 平均 620.0ms", " ".join(d2["evidence"]))
        self.assertIn("TCP 建连 RTT 平均 1250.0ms", " ".join(d2["evidence"]))
        html2 = report_html({"id": "cfg1", "ts": "t", "trigger": "t", "mode": "t",
                             "evidence": {"pcap": ev2}, "decision": d2})
        self.assertIn("（≥600ms 1 条）", html2)
        self.assertIn("（≥1200ms 1 条）", html2)
        self.assertNotIn("（≥500ms", html2)
        self.assertNotIn("（≥1000ms", html2)
        # Raw engine honours the same configured thresholds (full DNS/TCP/expert parity).
        ev_raw = analyzer.analyze_pcap(str(p), engine="raw", dns_slow_ms=600, tcp_slow_ms=1200)
        self.assertEqual(ev_raw["meta"]["engine"], "raw")
        self.assertEqual(ev_raw["dns"], ev2["dns"])
        self.assertEqual(ev_raw["tcp"], ev2["tcp"])
        self.assertEqual(ev_raw["experts"], ev2["experts"])

        # Raising both thresholds above the measured values removes the slow experts
        # (both captures stay healthy) and the report omits the slow-count suffix.
        ev3 = analyzer.analyze_pcap(str(p), dns_slow_ms=700, tcp_slow_ms=1300)
        self.assertEqual(ev3["dns"]["latency_ms"]["slow_threshold_ms"], 700)
        self.assertEqual(ev3["tcp"]["connect_rtt_ms"]["slow_threshold_ms"], 1300)
        self.assertEqual(ev3["dns"]["latency_ms"]["slow_count"], 0)
        self.assertEqual(ev3["tcp"]["connect_rtt_ms"]["slow_count"], 0)
        self.assertEqual(ev3["dns"]["slow_queries"], [])
        self.assertEqual(ev3["tcp"]["slow_connects"], [])
        self.assertEqual(ev3["experts"], [])
        d3 = decide(ev3, table_path=TABLE)
        self.assertEqual(d3["diagnosis"], "正常")
        self.assertIn("耗时指标", " ".join(d3["evidence"]))
        html3 = report_html({"id": "cfg2", "ts": "t", "trigger": "t", "mode": "t",
                             "evidence": {"pcap": ev3}, "decision": d3})
        self.assertIn("DNS 响应耗时", html3)
        self.assertIn("TCP 建连 RTT", html3)
        self.assertNotIn("（≥700ms", html3)
        self.assertNotIn("（≥1300ms", html3)
        self.assertNotIn("（≥500ms", html3)

    def test_old_pcap_evidence_without_metrics_still_renders_report(self):
        ev = {"schema": "netops.pcap-evidence.v1",
              "meta": {"packets": 10, "duration_s": 1.0},
              "protocols": {"tcp": 10}, "conversations": [],
              "dns": {"query_count": 0, "response_count": 0, "rcodes": {}, "timeouts": 0},
              "tcp": {"syn_no_reply": [], "rst": [], "retrans": 0, "retrans_rate": 0.0,
                      "dup_ack": 0, "zero_window": 0, "handshake_failures": []},
              "tls": {"client_hellos": 0, "server_hellos": 0, "sni": [], "alerts": [],
                      "handshake_failures": []},
              "icmp": {"by_type_code": {}, "unreachable": []},
              "arp": {"requests": 0, "replies": 0, "unanswered": [], "ip_mac_conflicts": []},
              "experts": []}
        d = decide(ev, table_path=TABLE)
        html = report_html({"id": "x3", "ts": "t", "trigger": "t", "mode": "t",
                            "evidence": {"pcap": ev}, "decision": d})
        self.assertIn("抓包证据", html)
        self.assertNotIn("DNS 响应耗时", html)


if __name__ == "__main__":
    unittest.main()
