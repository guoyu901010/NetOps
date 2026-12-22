import hashlib
import os
import tempfile
import unittest
from pathlib import Path

from netops.decide.engine import decide
from netops.pcap import analyzer
from netops.tests.test_pcap_raw import (
    HAVE_CRYPTO as HAVE_CRYPTO_FIXTURES,
    _certificate_record,
    _keylog_text,
    _make_x509,
    _tls12_app_record,
    _tls12_key_block,
)

try:
    from scapy.all import (ARP, DNS, DNSQR, DNSRR, Ether, ICMP, IP, IPv6, IPv6ExtHdrHopByHop,
                           Raw, TCP, UDP, wrpcap)
    HAVE_SCAPY = True
except Exception:  # pragma: no cover
    HAVE_SCAPY = False

BASE_TS = 1_700_000_000.0
# Optional real capture for structural/parity smoke; never hard-code a machine path.
# Set NETOPS_REAL_SAMPLE to a pcap/pcapng path to run the test locally.
_REAL_ENV = os.environ.get("NETOPS_REAL_SAMPLE", "").strip()
REAL_SAMPLE = (Path(_REAL_ENV) if _REAL_ENV else
               Path(__file__).resolve().parents[2] / "netops" / "logs" / "pcap" / "real-sample.pcapng")


def _stamp(pkts):
    for i, p in enumerate(pkts):
        p.time = BASE_TS + i * 0.01
    return pkts


def _pad(n):
    return [Ether() / IP(src="10.9.9.1", dst="10.9.9.2") / UDP(sport=40000 + i, dport=5000) / Raw(b"pad")
            for i in range(n)]


def _dns_pair(rcode=0, qname="example.com", answer="93.184.216.34", sport=53100, id=1):
    q = (Ether() / IP(src="192.168.3.19", dst="192.168.3.1") / UDP(sport=sport, dport=53)
         / DNS(id=id, qr=0, rd=1, qd=DNSQR(qname=qname)))
    resp = DNS(id=id, qr=1, aa=1, rd=1, ra=1, rcode=rcode, qd=DNSQR(qname=qname))
    if rcode == 0 and answer:
        resp = (DNS(id=id, qr=1, aa=1, rd=1, ra=1, rcode=0, qd=DNSQR(qname=qname),
                    an=DNSRR(rrname=qname, type="A", ttl=60, rdata=answer)))
    r = (Ether() / IP(src="192.168.3.1", dst="192.168.3.19") / UDP(sport=53, dport=sport) / resp)
    return [q, r]


def _handshake(src="192.168.3.19", dst="93.184.216.34", sport=50000, dport=443, seq=1000, ack=5000):
    s = Ether() / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="S", seq=seq)
    sa = Ether() / IP(src=dst, dst=src) / TCP(sport=dport, dport=sport, flags="SA", seq=ack, ack=seq + 1)
    a = Ether() / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="A", seq=seq + 1, ack=ack + 1)
    return [s, sa, a]


def _client_hello(sni="example.com"):
    body = b"\x03\x03" + b"\x00" * 32
    body += b"\x00"
    body += b"\x00\x02\x13\x01"
    body += b"\x01\x00"
    name = sni.encode()
    sni_entry = b"\x00" + len(name).to_bytes(2, "big") + name
    sni_list = len(sni_entry).to_bytes(2, "big") + sni_entry
    ext = (0).to_bytes(2, "big") + len(sni_list).to_bytes(2, "big") + sni_list
    body += len(ext).to_bytes(2, "big") + ext
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs


def _ipv6_dns_pair(qname="ipv6.example.com", answers=("2001:db8::1234", "2001:db8::5678"),
                   client="2001:db8::19", server="2001:db8::53", sport=53100, id=7):
    """DNS AAAA query + response over IPv6 (two AAAA records in the answer)."""
    # Explicit L2 addresses: Ether() without src/dst asks scapy for conf.iface.mac,
    # which fails on Windows runners whose default interface is a missing
    # 'Microsoft Loopback Adapter' (hosted CI error, 2026-12-21).
    q = (Ether(src="00:11:22:33:44:55", dst="00:11:22:33:44:66") / IPv6(src=client, dst=server)
         / UDP(sport=sport, dport=53)
         / DNS(id=id, qr=0, rd=1, qd=DNSQR(qname=qname, qtype="AAAA")))
    an = [DNSRR(rrname=qname, type="AAAA", ttl=60, rdata=addr) for addr in answers]
    resp = DNS(id=id, qr=1, aa=1, rd=1, ra=1, rcode=0,
               qd=DNSQR(qname=qname, qtype="AAAA"), an=an)
    r = (Ether(src="00:11:22:33:44:66", dst="00:11:22:33:44:55")
         / IPv6(src=server, dst=client) / UDP(sport=53, dport=sport) / resp)
    return [q, r]


def _dns_query(qname, id, sport=53100, src="192.168.3.19", dst="192.168.3.1"):
    return (Ether() / IP(src=src, dst=dst) / UDP(sport=sport, dport=53)
            / DNS(id=id, qr=0, rd=1, qd=DNSQR(qname=qname)))


def _arp_reply(mac, ip="192.168.3.1"):
    return (Ether(src=mac, dst="ff:ff:ff:ff:ff:ff")
            / ARP(op=2, hwsrc=mac, psrc=ip, hwdst="ff:ff:ff:ff:ff:ff", pdst="192.168.3.19"))


def _expert(ev, code):
    return next(e for e in ev["experts"] if e["code"] == code)


def _tls_alert_bytes(level=2, description=40):
    return b"\x15\x03\x01" + (2).to_bytes(2, "big") + bytes([level, description])


def _server_hello_bytes():
    return b"\x16\x03\x03\x00\x40" + bytes([2]) + b"\x00" * 40


def _dns_pair_timed(qname, ident, sport, rcode=0, answer="93.184.216.34"):
    """DNS A query + response pair (same 5-tuple shape as ``_dns_pair``)."""
    q = _dns_query(qname, ident, sport)
    if rcode == 0 and answer:
        resp = DNS(id=ident, qr=1, aa=1, rd=1, ra=1, rcode=0, qd=DNSQR(qname=qname),
                   an=DNSRR(rrname=qname, type="A", ttl=60, rdata=answer))
    else:
        resp = DNS(id=ident, qr=1, aa=1, rd=1, ra=1, rcode=rcode, qd=DNSQR(qname=qname))
    r = (Ether() / IP(src="192.168.3.1", dst="192.168.3.19") / UDP(sport=53, dport=sport) / resp)
    return q, r


def _client_hello_packet(sport=50000, dport=443):
    return (Ether() / IP(src="192.168.3.19", dst="93.184.216.34")
            / TCP(sport=sport, dport=dport, flags="PA", seq=1001, ack=5001) / Raw(_client_hello()))


def _alert_packet(level=2, description=40, sport=443, dport=50000):
    return (Ether() / IP(src="93.184.216.34", dst="192.168.3.19")
            / TCP(sport=sport, dport=dport, flags="PA", seq=5001, ack=1)
            / Raw(_tls_alert_bytes(level, description)))


def _rst_packet(sport=443, dport=50000):
    return (Ether() / IP(src="93.184.216.34", dst="192.168.3.19")
            / TCP(sport=sport, dport=dport, flags="RA", seq=5001, ack=1100))


def _tcp_data(src="192.168.3.19", dst="93.184.216.34", sport=50000, dport=443,
              seq=1001, ack=5001, flags="PA", payload=b""):
    """Ethernet/IPv4/TCP segment for stream-reassembly fixtures."""
    pkt = (Ether() / IP(src=src, dst=dst)
           / TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack, window=8192))
    return pkt / Raw(payload) if payload else pkt


def _client_hello_full(sni="example.com", versions=(0x0304, 0x0303),
                       suites=(0x1301, 0x1302, 0x1303), random_bytes=None):
    """TLS ClientHello record with optional supported_versions extension.

    versions=None omits extension 43 (legacy 0x0303 is then the only version).
    """
    body = (b"\x03\x03"
            + (bytes(random_bytes) if random_bytes is not None else b"\x00" * 32)
            + b"\x00")
    cs = b"".join(int(s).to_bytes(2, "big") for s in suites)
    body += len(cs).to_bytes(2, "big") + cs
    body += b"\x01\x00"
    exts = b""
    if sni is not None:
        name = sni.encode()
        sni_entry = b"\x00" + len(name).to_bytes(2, "big") + name
        sni_list = len(sni_entry).to_bytes(2, "big") + sni_entry
        exts += (0).to_bytes(2, "big") + len(sni_list).to_bytes(2, "big") + sni_list
    if versions is not None:
        vdata = b"".join(int(v).to_bytes(2, "big") for v in versions)
        vext = bytes([len(vdata)]) + vdata
        exts += (43).to_bytes(2, "big") + len(vext).to_bytes(2, "big") + vext
    body += len(exts).to_bytes(2, "big") + exts
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs


def _server_hello_full(suite=0x1302, selected_version=0x0304, legacy_version=0x0303,
                       random_bytes=None):
    """TLS ServerHello record with optional supported_versions selection."""
    body = (int(legacy_version).to_bytes(2, "big")
            + (bytes(random_bytes) if random_bytes is not None else b"\x11" * 32)
            + b"\x00")
    body += int(suite).to_bytes(2, "big") + b"\x00"
    exts = b""
    if selected_version is not None:
        exts += (43).to_bytes(2, "big") + (2).to_bytes(2, "big") + int(selected_version).to_bytes(2, "big")
    body += len(exts).to_bytes(2, "big") + exts
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + len(hs).to_bytes(2, "big") + hs


def _expert_tuples(ev, code=None):
    return [(e["code"], e["severity"], e["frame"], e["ts"], e["summary"], e["flow"])
            for e in ev["experts"] if code is None or e["code"] == code]


@unittest.skipUnless(HAVE_SCAPY, "scapy required for pcap fixtures")
class PcapAnalyzerTests(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.dir = Path(self._td.name)

    def tearDown(self):
        self._td.cleanup()

    def _write(self, name, pkts):
        p = self.dir / name
        wrpcap(str(p), _stamp(pkts))
        return p

    def _write_timed(self, name, pkts, times):
        p = self.dir / name
        for pkt, t in zip(pkts, times):
            pkt.time = float(t)
        wrpcap(str(p), pkts)
        return p

    def test_dns_servfail(self):
        p = self._write("dns_servfail.pcap", _dns_pair(rcode=2) + _handshake() + _pad(6))
        ev = analyzer.analyze_pcap(p)
        self.assertEqual(ev["meta"]["engine"], "scapy")
        self.assertEqual(ev["dns"]["rcodes"].get("SERVFAIL"), 1)
        self.assertTrue(any(x["code"] == "dns_servfail" for x in ev["experts"]))
        d = decide(ev, table_path=self.dir / "none.json")
        self.assertEqual(d["diagnosis"], "DNS 解析失败")
        self.assertEqual(d["confidence"], "high")

    def test_syn_no_reply(self):
        syns = [Ether() / IP(src="192.168.3.19", dst="203.0.113.10")
                / TCP(sport=50001 + i, dport=443, flags="S", seq=1000) for i in range(3)]
        p = self._write("syn_no_reply.pcap", syns + _pad(8))
        ev = analyzer.analyze_pcap(p)
        self.assertGreaterEqual(len(ev["tcp"]["syn_no_reply"]), 3)
        d = decide(ev, table_path=self.dir / "none.json")
        self.assertEqual(d["diagnosis"], "TCP 握手无响应")
        self.assertEqual(d["confidence"], "high")

    def test_tls_handshake_failure(self):
        hs = _handshake()
        ch = (Ether() / IP(src="192.168.3.19", dst="93.184.216.34")
              / TCP(sport=50000, dport=443, flags="PA", seq=1001, ack=5001) / Raw(_client_hello()))
        rst = (Ether() / IP(src="93.184.216.34", dst="192.168.3.19")
               / TCP(sport=443, dport=50000, flags="RA", seq=5001, ack=1001 + len(_client_hello())))
        p = self._write("tls_rst.pcap", hs + [ch, rst] + _pad(5))
        ev = analyzer.analyze_pcap(p)
        self.assertTrue(ev["tls"]["handshake_failures"])
        self.assertIn("example.com", ev["tls"]["sni"])
        d = decide(ev, table_path=self.dir / "none.json")
        self.assertEqual(d["diagnosis"], "TLS 握手失败")
        self.assertEqual(d["confidence"], "high")

    def test_arp_no_reply(self):
        reqs = [Ether(src="00:11:22:33:44:55") / ARP(op=1, hwsrc="00:11:22:33:44:55", psrc="192.168.3.19",
                                                       hwdst="00:00:00:00:00:00", pdst="192.168.3.1")
                for _ in range(12)]
        p = self._write("arp_no_reply.pcap", reqs)
        ev = analyzer.analyze_pcap(p)
        self.assertTrue(ev["arp"]["unanswered"])
        d = decide(ev, table_path=self.dir / "none.json")
        self.assertEqual(d["diagnosis"], "二层网关不可达")
        self.assertEqual(d["confidence"], "high")

    def test_retrans_loss(self):
        hs = _handshake()
        data = [Ether() / IP(src="192.168.3.19", dst="93.184.216.34")
                / TCP(sport=50000, dport=443, flags="PA", seq=1001, ack=5001) / Raw(b"x" * 100)
                for _ in range(7)]
        p = self._write("retrans.pcap", hs + data)
        ev = analyzer.analyze_pcap(p)
        self.assertGreaterEqual(ev["tcp"]["retrans"], 3)
        self.assertGreaterEqual(ev["tcp"]["retrans_rate"], 0.05)
        d = decide(ev, table_path=self.dir / "none.json")
        self.assertEqual(d["diagnosis"], "链路质量差（丢包/重传）")
        self.assertEqual(d["confidence"], "medium")

    def test_healthy(self):
        p = self._write("healthy.pcap", _dns_pair(rcode=0) + _handshake() + _pad(6))
        ev = analyzer.analyze_pcap(p)
        self.assertEqual(ev["dns"]["rcodes"].get("NOERROR"), 1)
        d = decide(ev, table_path=self.dir / "none.json")
        self.assertEqual(d["diagnosis"], "正常")
        self.assertEqual(d["confidence"], "high")
        self.assertIsNone(d["action"])

    def test_fallback_reader(self):
        p = self._write("dns_fb.pcap", _dns_pair(rcode=2) + _handshake() + _pad(6))
        ev = analyzer._analyze_fallback(str(p), None, None)
        self.assertEqual(ev["schema"], "netops.pcap-evidence.v1")
        self.assertEqual(ev["meta"]["engine"], "fallback")
        self.assertEqual(ev["dns"]["rcodes"].get("SERVFAIL"), 1)
        self.assertTrue(ev["tcp"]["syn_no_reply"] == [])

    def test_tls_midstream_not_flagged(self):
        # ClientHello seen without SYN / ServerHello -> capture boundary artifact, not a fault
        ch = (Ether() / IP(src="192.168.3.19", dst="93.184.216.34")
              / TCP(sport=50000, dport=443, flags="PA", seq=1001, ack=5001) / Raw(_client_hello()))
        p = self._write("tls_mid.pcap", [ch] + _pad(11))
        ev = analyzer.analyze_pcap(p)
        self.assertEqual(ev["tls"]["handshake_failures"], [])
        d = decide(ev, table_path=self.dir / "none.json")
        self.assertEqual(d["diagnosis"], "正常")

    def test_single_rst_not_flagged_without_target(self):
        hs = _handshake(sport=50010)
        rst = (Ether() / IP(src="93.184.216.34", dst="192.168.3.19")
               / TCP(sport=443, dport=50010, flags="RA", seq=5001, ack=1001))
        p = self._write("one_rst.pcap", hs + [rst] + _pad(8))
        ev = analyzer.analyze_pcap(p)
        self.assertEqual(len(ev["tcp"]["rst"]), 1)
        d = decide(ev, table_path=self.dir / "none.json")
        self.assertEqual(d["diagnosis"], "正常")
        # with a target filter on that host, the same RST is reported
        ev2 = analyzer.analyze_pcap(p, target="93.184.216.34:443")
        d2 = decide(ev2, table_path=self.dir / "none.json")
        self.assertEqual(d2["diagnosis"], "连接被重置")

    def test_mdns_not_counted_as_dns_failure(self):
        mdns = [Ether() / IP(src="192.168.1.10", dst="224.0.0.251") / UDP(sport=5353, dport=5353)
                / DNS(id=0, qr=0, qd=DNSQR(qname="_airplay._tcp.local", qtype="PTR")) for _ in range(4)]
        p = self._write("mdns.pcap", _dns_pair(rcode=0) + _handshake() + mdns + _pad(4))
        ev = analyzer.analyze_pcap(p)
        self.assertEqual(ev["dns"]["timeouts"], 0)
        self.assertGreaterEqual(ev["protocols"].get("mdns", 0), 4)
        d = decide(ev, table_path=self.dir / "none.json")
        self.assertEqual(d["diagnosis"], "正常")
        self.assertEqual(d["confidence"], "high")

    def test_arp_noise_does_not_mask_syn_failure(self):
        arp_reply = Ether() / ARP(op=2, hwsrc="aa:bb:cc:dd:ee:ff", psrc="192.168.3.1",
                                  hwdst="00:11:22:33:44:55", pdst="192.168.3.19")
        noise = [Ether() / ARP(op=1, hwsrc="00:11:22:33:44:55", psrc="192.168.3.19",
                               hwdst="00:00:00:00:00:00", pdst="192.168.3.77") for _ in range(6)]
        syns = [Ether() / IP(src="192.168.3.19", dst="203.0.113.10")
                / TCP(sport=50001 + i, dport=18080, flags="S", seq=1000) for i in range(3)]
        p = self._write("arp_noise.pcap", [arp_reply] + noise + syns + _pad(3))
        ev = analyzer.analyze_pcap(p)
        self.assertTrue(ev["arp"]["unanswered"])
        d = decide(ev, table_path=self.dir / "none.json")
        self.assertEqual(d["diagnosis"], "TCP 握手无响应")
        self.assertEqual(d["confidence"], "high")
        self.assertIn("203.0.113.10:18080", d["evidence"][0])

    # ---------------- expert anchors (real frame + timestamp, no placeholders) ----------------

    def test_resolve_target_ipv6_and_ipv4_forms(self):
        r = analyzer._resolve_target
        self.assertEqual(r("[2001:db8::1]:443"), ("2001:db8::1", 443))
        self.assertEqual(r("[2001:0DB8:0000:0000:0000:0000:0000:0001]:443"), ("2001:db8::1", 443))
        self.assertEqual(r("[::1]:8080"), ("::1", 8080))
        self.assertEqual(r("[2001:db8::53]"), ("2001:db8::53", None))
        self.assertEqual(r("2001:db8::1"), ("2001:db8::1", None))
        self.assertEqual(r("2001:0DB8::1"), ("2001:db8::1", None))
        self.assertEqual(r("93.184.216.34:443"), ("93.184.216.34", 443))
        self.assertEqual(r("93.184.216.34"), ("93.184.216.34", None))
        self.assertEqual(r(None), (None, None))
        self.assertEqual(r(""), (None, None))

    def test_expert_anchor_syn_no_reply(self):
        syn = (Ether() / IP(src="192.168.3.19", dst="203.0.113.10")
               / TCP(sport=50001, dport=443, flags="S", seq=1000))
        p = self._write("anchor_syn.pcap", _pad(2) + [syn.copy(), syn.copy()] + _pad(3))
        ev = analyzer.analyze_pcap(p)
        e = _expert(ev, "tcp_syn_no_reply")
        self.assertEqual(e["frame"], 3)  # first SYN lands on frame 3
        self.assertAlmostEqual(e["ts"], BASE_TS + 0.02, places=4)
        item = ev["tcp"]["syn_no_reply"][0]
        self.assertEqual((item["frame"], item["syn_count"]), (3, 2))
        self.assertAlmostEqual(item["ts"], BASE_TS + 0.02, places=4)

    def test_expert_anchor_tls_handshake_failure(self):
        ch = (Ether() / IP(src="192.168.3.19", dst="93.184.216.34")
              / TCP(sport=50000, dport=443, flags="PA", seq=1001, ack=5001) / Raw(_client_hello()))
        p = self._write("anchor_tls.pcap", _pad(1) + _handshake() + [ch] + _pad(4))
        ev = analyzer.analyze_pcap(p)
        e = _expert(ev, "tls_handshake_failure")
        self.assertEqual(e["frame"], 5)  # first ClientHello
        self.assertAlmostEqual(e["ts"], BASE_TS + 0.04, places=4)
        hf = ev["tls"]["handshake_failures"][0]
        self.assertEqual(hf["frame"], 5)
        self.assertAlmostEqual(hf["ts"], BASE_TS + 0.04, places=4)

    def test_expert_anchor_dns_timeout_uses_earliest_pending_query(self):
        q1 = _dns_query("ok.example.com", 21)
        r1 = (Ether() / IP(src="192.168.3.1", dst="192.168.3.19") / UDP(sport=53, dport=53100)
              / DNS(id=21, qr=1, aa=1, rd=1, ra=1, rcode=0, qd=DNSQR(qname="ok.example.com"),
                    an=DNSRR(rrname="ok.example.com", type="A", ttl=60, rdata="192.168.3.1")))
        q2 = _dns_query("slow.example.com", 22, sport=53101)
        # q2 is retransmitted with the same id/qname: the anchor must stay on the first one.
        pkts = _pad(1) + [q1, r1] + _pad(1) + [q2, q2.copy()] + _pad(2)
        p = self._write("anchor_dns_timeout.pcap", pkts)
        ev = analyzer.analyze_pcap(p)
        self.assertEqual(ev["dns"]["timeouts"], 1)  # the answered query is not pending
        e = _expert(ev, "dns_timeout")
        self.assertEqual(e["frame"], 5)  # earliest pending query, not its retransmission (frame 6)
        self.assertAlmostEqual(e["ts"], BASE_TS + 0.04, places=4)

    def test_expert_anchor_tcp_retrans(self):
        data = [Ether() / IP(src="192.168.3.19", dst="93.184.216.34")
                / TCP(sport=50000, dport=443, flags="PA", seq=1001, ack=5001) / Raw(b"x" * 100)
                for _ in range(7)]
        p = self._write("anchor_retrans.pcap", _pad(1) + _handshake() + data + _pad(1))
        ev = analyzer.analyze_pcap(p)
        self.assertEqual(ev["tcp"]["retrans"], 6)
        e = _expert(ev, "tcp_retrans")
        self.assertEqual(e["frame"], 6)  # second copy of the data segment = first retransmission
        self.assertAlmostEqual(e["ts"], BASE_TS + 0.05, places=4)

    def test_expert_anchor_tcp_dup_ack(self):
        dup = [Ether() / IP(src="192.168.3.19", dst="93.184.216.34")
               / TCP(sport=50000, dport=443, flags="A", seq=1001, ack=5001) for _ in range(4)]
        p = self._write("anchor_dup_ack.pcap", _pad(1) + _handshake() + dup + _pad(2))
        ev = analyzer.analyze_pcap(p)
        self.assertEqual(ev["tcp"]["dup_ack"], 4)
        e = _expert(ev, "tcp_dup_ack")
        self.assertEqual(e["frame"], 5)  # first repeated ACK (handshake's final ACK is frame 4)
        self.assertAlmostEqual(e["ts"], BASE_TS + 0.04, places=4)

    def test_expert_anchor_tcp_zero_window(self):
        zw = [Ether() / IP(src="192.168.3.19", dst="93.184.216.34")
              / TCP(sport=50000, dport=443, flags="A", seq=1001, ack=5001, window=0) for _ in range(2)]
        p = self._write("anchor_zero_window.pcap", _pad(1) + _handshake() + zw + _pad(2))
        ev = analyzer.analyze_pcap(p)
        self.assertEqual(ev["tcp"]["zero_window"], 2)
        self.assertEqual([e["code"] for e in ev["experts"]], ["tcp_zero_window"])
        e = _expert(ev, "tcp_zero_window")
        self.assertEqual(e["frame"], 5)
        self.assertAlmostEqual(e["ts"], BASE_TS + 0.04, places=4)

    def test_expert_anchor_arp_no_reply_and_conflict(self):
        req = (Ether(src="00:11:22:33:44:55", dst="ff:ff:ff:ff:ff:ff")
               / ARP(op=1, hwsrc="00:11:22:33:44:55", psrc="192.168.3.19",
                     hwdst="00:00:00:00:00:00", pdst="192.168.3.1"))
        p = self._write("anchor_arp_no_reply.pcap", _pad(2) + [req.copy() for _ in range(12)] + _pad(1))
        ev = analyzer.analyze_pcap(p)
        e = _expert(ev, "arp_no_reply")
        self.assertEqual(e["frame"], 3)  # first unanswered request
        self.assertAlmostEqual(e["ts"], BASE_TS + 0.02, places=4)
        u = ev["arp"]["unanswered"][0]
        self.assertEqual((u["frame"], u["ts"]), (3, round(BASE_TS + 0.02, 6)))

        a = _arp_reply("aa:aa:aa:aa:aa:aa")
        b = _arp_reply("bb:bb:bb:bb:bb:bb")
        p2 = self._write("anchor_arp_conflict.pcap", _pad(1) + [a] + _pad(1) + [b.copy(), b.copy()] + _pad(3))
        ev2 = analyzer.analyze_pcap(p2)
        self.assertEqual(ev2["arp"]["ip_mac_conflicts"],
                         [{"ip": "192.168.3.1", "macs": ["aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb"]}])
        e2 = _expert(ev2, "arp_ip_mac_conflict")
        self.assertEqual(e2["frame"], 4)  # first appearance of the second (conflicting) MAC
        self.assertAlmostEqual(e2["ts"], BASE_TS + 0.03, places=4)

    def test_all_scapy_experts_have_real_anchor(self):
        # A capture that triggers DNS, TLS, TCP and ARP experts together.
        syns = [Ether() / IP(src="192.168.3.19", dst="203.0.113.10")
                / TCP(sport=50001 + i, dport=443, flags="S", seq=1000) for i in range(3)]
        arp_req = (Ether(src="00:11:22:33:44:55", dst="ff:ff:ff:ff:ff:ff")
                   / ARP(op=1, hwsrc="00:11:22:33:44:55", psrc="192.168.3.19",
                         hwdst="00:00:00:00:00:00", pdst="192.168.3.77"))
        pkts = _dns_pair(rcode=2) + _handshake() + syns + [arp_req.copy() for _ in range(5)] + _pad(2)
        ev = analyzer.analyze_pcap(self._write("anchors_all.pcap", pkts))
        codes = {e["code"] for e in ev["experts"]}
        self.assertTrue({"dns_servfail", "tcp_syn_no_reply", "arp_no_reply"} <= codes)
        for e in ev["experts"]:
            self.assertGreater(e["frame"], 0, e)
            self.assertGreater(e["ts"], 0, e)

    def test_ipv6_dns_aaaa_answers_and_target_matching(self):
        p = self._write("dns_aaaa.pcap", _ipv6_dns_pair())
        ev = analyzer.analyze_pcap(p)
        self.assertEqual(ev["meta"]["engine"], "scapy")
        self.assertGreaterEqual(ev["protocols"].get("ipv6", 0), 2)
        self.assertEqual(ev["dns"]["query_count"], 1)
        self.assertEqual(ev["dns"]["response_count"], 1)
        recs = ev["dns"]["records"]
        query = next(r for r in recs if r["kind"] == "query")
        response = next(r for r in recs if r["kind"] == "response")
        self.assertEqual(query["qtype"], 28)
        self.assertEqual(response["qtype"], 28)
        self.assertEqual(response["rcode"], "NOERROR")
        self.assertEqual(response["answers"], ["AAAA:2001:db8::1234", "AAAA:2001:db8::5678"])
        self.assertEqual((query["frame"], response["frame"]), (1, 2))

        # bare IPv6 literal target
        ev_lit = analyzer.analyze_pcap(p, target="2001:db8::53")
        self.assertEqual(ev_lit["meta"]["target_ip"], "2001:db8::53")
        self.assertTrue(any(c["proto"] == "udp" and "2001:db8::53:53" in c["endpoints"]
                            for c in ev_lit["conversations"]))
        # [ipv6]:port target, including expanded spelling
        for target in ("[2001:db8::53]:53", "[2001:0DB8:0000:0000:0000:0000:0000:0053]:53"):
            ev_t = analyzer.analyze_pcap(p, target=target)
            self.assertEqual(ev_t["meta"]["target_ip"], "2001:db8::53")
            self.assertEqual(ev_t["meta"]["target"], target)
            self.assertTrue(any(c["proto"] == "udp" for c in ev_t["conversations"]))
        # non-matching IPv6 target / port filters the conversation out
        self.assertEqual(analyzer.analyze_pcap(p, target="[2001:db8::99]:53")["conversations"], [])
        self.assertEqual(analyzer.analyze_pcap(p, target="[2001:db8::53]:5353")["conversations"], [])

    def test_dns_mixed_a_and_aaaa_answers(self):
        qname = "dual.example.com"
        q = _dns_query(qname, 31)
        r = (Ether() / IP(src="192.168.3.1", dst="192.168.3.19") / UDP(sport=53, dport=53100)
             / DNS(id=31, qr=1, aa=1, rd=1, ra=1, rcode=0, qd=DNSQR(qname=qname),
                   an=[DNSRR(rrname=qname, type="A", ttl=60, rdata="93.184.216.34"),
                       DNSRR(rrname=qname, type="AAAA", ttl=60, rdata="2001:db8::1234")]))
        ev = analyzer.analyze_pcap(self._write("dns_mixed.pcap", [q, r]))
        resp = next(x for x in ev["dns"]["records"] if x["kind"] == "response")
        self.assertEqual(resp["answers"], ["93.184.216.34", "AAAA:2001:db8::1234"])

    def test_fallback_expert_timestamps(self):
        syns = [Ether() / IP(src="192.168.3.19", dst="203.0.113.10")
                / TCP(sport=50001 + i, dport=443, flags="S", seq=1000) for i in range(3)]
        p = self._write("fb_syn.pcap", _pad(2) + syns + _pad(6))
        ev = analyzer._analyze_fallback(str(p), None, None)
        exps = [e for e in ev["experts"] if e["code"] == "tcp_syn_no_reply"]
        self.assertEqual(len(exps), 3)
        for i, e in enumerate(exps):
            self.assertEqual(e["frame"], 3 + i)
            self.assertAlmostEqual(e["ts"], BASE_TS + (2 + i) * 0.01, places=4)
        self.assertTrue(all(x.get("ts", 0) > 0 for x in ev["tcp"]["syn_no_reply"]))
        # fallback DNS response expert timestamp is the real response timestamp too
        p2 = self._write("fb_dns.pcap", _dns_pair(rcode=2) + _handshake() + _pad(6))
        ev2 = analyzer._analyze_fallback(str(p2), None, None)
        e = _expert(ev2, "dns_servfail")
        self.assertEqual(e["frame"], 2)
        self.assertAlmostEqual(e["ts"], BASE_TS + 0.01, places=4)

    # ---------------- deep metrics: DNS latency, TCP connect RTT, slow flows, TLS reasons ----------------

    def test_latency_stats_helper(self):
        stats = analyzer._latency_stats
        self.assertEqual(stats([]), {"samples": 0, "avg_ms": 0.0, "p95_ms": 0.0, "max_ms": 0.0})
        self.assertEqual(stats([10.0]),
                         {"samples": 1, "avg_ms": 10.0, "p95_ms": 10.0, "max_ms": 10.0})
        # 10..100: P95 nearest-rank = ceil(0.95*10)=10th value
        self.assertEqual(stats([float(x) for x in range(10, 101, 10)]),
                         {"samples": 10, "avg_ms": 55.0, "p95_ms": 100.0, "max_ms": 100.0})
        # 1..20: P95 nearest-rank = ceil(19)=19th value
        self.assertEqual(stats([float(x) for x in range(1, 21)]),
                         {"samples": 20, "avg_ms": 10.5, "p95_ms": 19.0, "max_ms": 20.0})
        self.assertEqual(stats([1.0, 2.0, 2.0]),
                         {"samples": 3, "avg_ms": 1.67, "p95_ms": 2.0, "max_ms": 2.0})

    def test_dns_latency_metrics_and_slow_queries(self):
        specs = [
            ("fast.example.com", 41, 53101, BASE_TS, BASE_TS + 0.02),
            ("slow1.example.com", 42, 53102, BASE_TS + 0.03, BASE_TS + 0.68),
            ("slow2.example.com", 43, 53103, BASE_TS + 0.70, BASE_TS + 1.60),
            ("ok2.example.com", 44, 53104, BASE_TS + 1.61, BASE_TS + 1.65),
        ]
        pkts, times = [], []
        for qname, ident, sport, qt, rt in specs:
            q, r = _dns_pair_timed(qname, ident, sport)
            pkts += [q, r]
            times += [qt, rt]
        pkts += _pad(2)
        times += [BASE_TS + 2.0, BASE_TS + 2.01]
        ev = analyzer.analyze_pcap(self._write_timed("dns_latency.pcap", pkts, times))
        dns = ev["dns"]
        self.assertEqual(dns["latency_ms"], {"samples": 4, "avg_ms": 402.5, "p95_ms": 900.0,
                                             "max_ms": 900.0, "slow_count": 2,
                                             "slow_threshold_ms": 500})
        self.assertEqual(dns["slow_queries"], [
            {"qname": "slow2.example.com.", "qtype": 1, "latency_ms": 900.0,
             "rcode": "NOERROR", "frame": 6, "query_frame": 5,
             "client": "192.168.3.19:53103", "server": "192.168.3.1:53",
             "ts": round(BASE_TS + 1.60, 6)},
            {"qname": "slow1.example.com.", "qtype": 1, "latency_ms": 650.0,
             "rcode": "NOERROR", "frame": 4, "query_frame": 3,
             "client": "192.168.3.19:53102", "server": "192.168.3.1:53",
             "ts": round(BASE_TS + 0.68, 6)},
        ])
        responses = {r["qname"]: r for r in dns["records"] if r["kind"] == "response"}
        names = ["fast.example.com.", "slow1.example.com.", "slow2.example.com.", "ok2.example.com."]
        self.assertEqual([responses[n]["latency_ms"] for n in names], [20.0, 650.0, 900.0, 40.0])
        self.assertEqual([responses[n]["query_frame"] for n in names], [1, 3, 5, 7])
        e = _expert(ev, "dns_slow")
        self.assertEqual(e["severity"], "warning")
        self.assertEqual(e["frame"], 6)
        self.assertAlmostEqual(e["ts"], BASE_TS + 1.60, places=4)
        self.assertEqual(e["flow"], "192.168.3.19:53103 -> 192.168.3.1:53")
        self.assertEqual(e["summary"], "DNS 响应慢：slow2.example.com. 900 ms（共 2 条 ≥500ms）")
        # a warning-only slow finding must not turn a healthy capture into a failure
        d = decide(ev, table_path=self.dir / "none.json")
        self.assertEqual(d["diagnosis"], "正常")
        self.assertEqual(d["confidence"], "high")

    def test_dns_slow_anchor_is_slowest_and_threshold_boundary(self):
        specs = [
            ("almost.example.com", 51, 53111, BASE_TS, BASE_TS + 0.499),
            ("border.example.com", 52, 53112, BASE_TS + 0.50, BASE_TS + 1.00),
            ("worst.example.com", 53, 53113, BASE_TS + 1.001, BASE_TS + 1.701),
        ]
        pkts, times = [], []
        for qname, ident, sport, qt, rt in specs:
            q, r = _dns_pair_timed(qname, ident, sport)
            pkts += [q, r]
            times += [qt, rt]
        p = self._write_timed("dns_slow_anchor.pcap", pkts, times)
        ev = analyzer.analyze_pcap(p)
        self.assertEqual(ev["dns"]["latency_ms"], {"samples": 3, "avg_ms": 566.33,
                                                   "p95_ms": 700.0, "max_ms": 700.0,
                                                   "slow_count": 2, "slow_threshold_ms": 500})
        self.assertEqual([(x["qname"], x["latency_ms"], x["frame"], x["query_frame"])
                          for x in ev["dns"]["slow_queries"]],
                         [("worst.example.com.", 700.0, 6, 5),
                          ("border.example.com.", 500.0, 4, 3)])
        e = _expert(ev, "dns_slow")
        self.assertEqual(e["frame"], 6)  # slowest response, not the earliest slow one
        self.assertAlmostEqual(e["ts"], BASE_TS + 1.701, places=4)
        self.assertEqual(e["flow"], "192.168.3.19:53113 -> 192.168.3.1:53")
        self.assertIn("worst.example.com.", e["summary"])
        self.assertIn("700", e["summary"])
        self.assertIn("2 条", e["summary"])
        # fallback parity for the same timing/threshold behaviour
        ef = analyzer._analyze_fallback(str(p), None, None)
        self.assertEqual(ef["dns"]["latency_ms"], ev["dns"]["latency_ms"])
        self.assertEqual(ef["dns"]["slow_queries"], ev["dns"]["slow_queries"])
        self.assertEqual(_expert_tuples(ef), _expert_tuples(ev))

    def test_dns_retransmitted_query_latency_uses_earliest_query(self):
        q, r = _dns_pair_timed("retx.example.com", 61, 53121)
        pkts = [q, q.copy(), r]
        times = [BASE_TS, BASE_TS + 0.10, BASE_TS + 0.65]
        p = self._write_timed("dns_retx.pcap", pkts, times)
        ev = analyzer.analyze_pcap(p)
        self.assertEqual(ev["dns"]["timeouts"], 0)
        self.assertEqual(ev["dns"]["query_count"], 2)
        self.assertEqual(ev["dns"]["latency_ms"]["samples"], 1)
        self.assertEqual(ev["dns"]["slow_queries"], [
            {"qname": "retx.example.com.", "qtype": 1, "latency_ms": 650.0, "rcode": "NOERROR",
             "frame": 3, "query_frame": 1, "client": "192.168.3.19:53121",
             "server": "192.168.3.1:53", "ts": round(BASE_TS + 0.65, 6)}])
        resp = next(x for x in ev["dns"]["records"] if x["kind"] == "response")
        self.assertEqual((resp["latency_ms"], resp["query_frame"]), (650.0, 1))
        ef = analyzer._analyze_fallback(str(p), None, None)
        self.assertEqual(ef["dns"]["timeouts"], 0)
        self.assertEqual(ef["dns"]["latency_ms"], ev["dns"]["latency_ms"])
        self.assertEqual(ef["dns"]["slow_queries"], ev["dns"]["slow_queries"])
        self.assertEqual(_expert_tuples(ef), _expert_tuples(ev))

    def test_dns_response_without_matching_query_has_no_latency(self):
        _q, r = _dns_pair_timed("orphan.example.com", 71, 53131)
        p = self._write_timed("dns_orphan.pcap", [r], [BASE_TS])
        ev = analyzer.analyze_pcap(p)
        resp = next(x for x in ev["dns"]["records"] if x["kind"] == "response")
        self.assertIsNone(resp["latency_ms"])
        self.assertIsNone(resp["query_frame"])
        self.assertEqual(ev["dns"]["latency_ms"], {"samples": 0, "avg_ms": 0.0, "p95_ms": 0.0,
                                                   "max_ms": 0.0, "slow_count": 0,
                                                   "slow_threshold_ms": 500})
        self.assertEqual(ev["dns"]["slow_queries"], [])
        self.assertFalse(any(e["code"] == "dns_slow" for e in ev["experts"]))
        ef = analyzer._analyze_fallback(str(p), None, None)
        self.assertEqual(ef["dns"]["records"], ev["dns"]["records"])
        self.assertEqual(ef["dns"]["latency_ms"], ev["dns"]["latency_ms"])
        self.assertEqual(ef["dns"]["slow_queries"], [])

    def test_tcp_connect_rtt_metrics_and_slow_connect_anchor(self):
        pkts = (_handshake(sport=50001) + _handshake(sport=50002) + _handshake(sport=50003)
                + _pad(1))
        times = [
            BASE_TS, BASE_TS + 0.01, BASE_TS + 0.02,              # flow A: 10 ms
            BASE_TS + 1.00, BASE_TS + 2.20, BASE_TS + 2.21,       # flow B: 1200 ms (slow)
            BASE_TS + 2.22, BASE_TS + 2.245, BASE_TS + 2.246,     # flow C: 25 ms
            BASE_TS + 2.30,                                        # pad
        ]
        p = self._write_timed("tcp_rtt.pcap", pkts, times)
        ev = analyzer.analyze_pcap(p)
        expected_rtt = {"samples": 3, "avg_ms": 411.67, "p95_ms": 1200.0, "max_ms": 1200.0,
                        "slow_count": 1, "slow_threshold_ms": 1000}
        self.assertEqual(ev["tcp"]["connect_rtt_ms"], expected_rtt)
        expected_slow = [{
            "flow": "192.168.3.19:50002 -> 93.184.216.34:443", "rtt_ms": 1200.0,
            "syn_frame": 4, "synack_frame": 5, "ts": round(BASE_TS + 2.20, 6),
            "client": "192.168.3.19:50002", "server": "93.184.216.34:443",
        }]
        self.assertEqual(ev["tcp"]["slow_connects"], expected_slow)
        self.assertEqual([e["code"] for e in ev["experts"]], ["tcp_slow_connect"])
        e = _expert(ev, "tcp_slow_connect")
        self.assertEqual(e["severity"], "warning")
        self.assertEqual(e["frame"], 5)  # anchor = SYN-ACK of the slow flow
        self.assertAlmostEqual(e["ts"], BASE_TS + 2.20, places=4)
        self.assertEqual(e["flow"], "192.168.3.19:50002 -> 93.184.216.34:443")
        self.assertEqual(e["summary"],
                         "TCP 建连 RTT 偏高：192.168.3.19:50002 -> 93.184.216.34:443 1200 ms（共 1 条 ≥1000ms）")
        d = decide(ev, table_path=self.dir / "none.json")
        self.assertEqual(d["diagnosis"], "正常")
        self.assertEqual(d["confidence"], "high")
        # fallback parity
        ef = analyzer._analyze_fallback(str(p), None, None)
        self.assertEqual(ef["tcp"]["connect_rtt_ms"], expected_rtt)
        self.assertEqual(ef["tcp"]["slow_connects"], expected_slow)
        self.assertEqual(_expert_tuples(ef), _expert_tuples(ev))

    def test_slow_flows_computed_from_all_conversations_before_top50(self):
        def slow_pkt():
            return (Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=1111, dport=2222)
                    / Raw(b"x" * 100))

        pkts = [slow_pkt()]
        times = [BASE_TS]
        for i in range(55):
            for j in range(8):
                pkts.append(Ether() / IP(src="10.1.0.1", dst="10.1.0.2")
                            / UDP(sport=3000 + i, dport=5000 + i) / Raw(b"y" * 10))
                times.append(BASE_TS + 0.1 + i * 0.07 + j * 0.01)
        pkts.append(slow_pkt())
        times.append(BASE_TS + 10.0)
        p = self._write_timed("slow_flows_many.pcap", pkts, times)
        ev = analyzer.analyze_pcap(p)
        self.assertEqual(len(ev["conversations"]), 50)
        self.assertTrue(all(c["packets"] == 8 for c in ev["conversations"]))
        self.assertFalse(any("10.0.0.1:1111" in c["endpoints"] for c in ev["conversations"]))
        slow = ev["tcp"]["slow_flows"]
        self.assertEqual(len(slow), 10)
        self.assertEqual(slow[0], {
            "proto": "udp", "endpoints": ["10.0.0.1:1111", "10.0.0.2:2222"],
            "packets": 2, "bytes": 284, "duration_s": 10.0, "throughput_kbps": 0.227,
            "first": round(BASE_TS, 6), "last": round(BASE_TS + 10.0, 6),
        })
        # 8 packets of 52 bytes = 416 bytes over 70 ms -> 47.543 kbps
        self.assertEqual(slow[1], {
            "proto": "udp", "endpoints": ["10.1.0.1:3000", "10.1.0.2:5000"],
            "packets": 8, "bytes": 416, "duration_s": 0.07, "throughput_kbps": 47.543,
            "first": round(BASE_TS + 0.1, 6), "last": round(BASE_TS + 0.17, 6),
        })
        self.assertEqual([c["duration_s"] for c in slow], [10.0] + [0.07] * 9)
        # conversations also carry duration_s + throughput_kbps
        top = ev["conversations"][0]
        self.assertEqual((top["duration_s"], top["throughput_kbps"]), (0.07, 47.543))
        self.assertEqual(top["throughput_kbps"],
                         round(top["bytes"] * 8 / 1000 / top["duration_s"], 3))
        # fallback parity for slow flows
        ef = analyzer._analyze_fallback(str(p), None, None)
        self.assertEqual(ef["tcp"]["slow_flows"], slow)

    def test_slow_flows_tie_break_by_bytes_and_zero_duration(self):
        def flow(src, dst, sport, dport, nbytes, n=2):
            return [Ether() / IP(src=src, dst=dst) / UDP(sport=sport, dport=dport) / Raw(b"z" * nbytes)
                    for _ in range(n)]

        x = flow("10.5.0.1", "10.5.0.2", 6001, 7001, 200)
        y = flow("10.6.0.1", "10.6.0.2", 6002, 7002, 100)
        z = flow("10.7.0.1", "10.7.0.2", 6003, 7003, 300, n=3)
        pkts = [x[0], y[0], z[0], z[1], z[2], x[1], y[1]]
        times = [BASE_TS, BASE_TS, BASE_TS + 0.5, BASE_TS + 0.5, BASE_TS + 0.5,
                 BASE_TS + 2.0, BASE_TS + 2.0]
        p = self._write_timed("slow_flows_tie.pcap", pkts, times)
        ev = analyzer.analyze_pcap(p)
        slow = ev["tcp"]["slow_flows"]
        self.assertEqual([s["endpoints"][0] for s in slow],
                         ["10.5.0.1:6001", "10.6.0.1:6002", "10.7.0.1:6003"])
        self.assertEqual([(s["duration_s"], s["bytes"], s["throughput_kbps"]) for s in slow],
                         [(2.0, 484, 1.936), (2.0, 284, 1.136), (0.0, 1026, 0.0)])
        # same duration -> larger bytes first; zero-duration flow reports 0.0 kbps
        self.assertEqual(slow[2]["first"], slow[2]["last"])
        ef = analyzer._analyze_fallback(str(p), None, None)
        self.assertEqual(ef["tcp"]["slow_flows"], slow)

    # ---------------- configurable slow thresholds (dns_slow_ms / tcp_slow_ms) ----------------

    def test_configurable_dns_slow_threshold_scapy_raw_and_fallback(self):
        specs = [
            ("fast.example.com", 101, 53301, BASE_TS, BASE_TS + 0.02),
            ("mid.example.com", 102, 53302, BASE_TS + 0.10, BASE_TS + 0.75),    # 650 ms
            ("slow.example.com", 103, 53303, BASE_TS + 0.80, BASE_TS + 1.70),   # 900 ms
        ]
        pkts, times = [], []
        for qname, ident, sport, qt, rt in specs:
            q, r = _dns_pair_timed(qname, ident, sport)
            pkts += [q, r]
            times += [qt, rt]
        pkts += _pad(4)
        times += [BASE_TS + 1.80 + i * 0.01 for i in range(4)]
        p = self._write_timed("cfg_dns_slow.pcap", pkts, times)
        normal = decide(analyzer.analyze_pcap(p), table_path=self.dir / "none.json")
        self.assertEqual((normal["diagnosis"], normal["confidence"]), ("正常", "high"))

        # Custom 10 ms: all three responses are slow; threshold echoed everywhere.
        ev = analyzer.analyze_pcap(p, dns_slow_ms=10)
        self.assertEqual(ev["meta"]["engine"], "scapy")
        self.assertEqual(ev["dns"]["latency_ms"], {
            "samples": 3, "avg_ms": 523.33, "p95_ms": 900.0, "max_ms": 900.0,
            "slow_count": 3, "slow_threshold_ms": 10})
        self.assertEqual([(x["qname"], x["latency_ms"], x["frame"], x["query_frame"])
                          for x in ev["dns"]["slow_queries"]],
                         [("slow.example.com.", 900.0, 6, 5),
                          ("mid.example.com.", 650.0, 4, 3),
                          ("fast.example.com.", 20.0, 2, 1)])
        e = _expert(ev, "dns_slow")
        self.assertEqual((e["frame"], e["flow"]),
                         (6, "192.168.3.19:53303 -> 192.168.3.1:53"))
        self.assertEqual(e["summary"], "DNS 响应慢：slow.example.com. 900 ms（共 3 条 ≥10ms）")
        # Raw engine and fallback entry point honour the same kwarg with full parity.
        ev_raw = analyzer.analyze_pcap(p, engine="raw", dns_slow_ms=10)
        self.assertEqual(ev_raw["meta"]["engine"], "raw")
        self.assertEqual(ev_raw["dns"], ev["dns"])
        self.assertEqual(_expert_tuples(ev_raw), _expert_tuples(ev))
        ef = analyzer._analyze_fallback(str(p), None, None, dns_slow_ms=10)
        self.assertEqual(ef["meta"]["engine"], "fallback")
        self.assertEqual(ef["dns"], ev["dns"])
        self.assertEqual(_expert_tuples(ef), _expert_tuples(ev))
        ev_scapy_direct = analyzer._analyze_scapy(str(p), None, None, dns_slow_ms=10)
        self.assertEqual(ev_scapy_direct["dns"], ev["dns"])
        self.assertEqual(_expert_tuples(ev_scapy_direct), _expert_tuples(ev))
        d = decide(ev, table_path=self.dir / "none.json")
        self.assertEqual((d["diagnosis"], d["confidence"]), ("正常", "high"))
        self.assertIn("耗时指标", " ".join(d["evidence"]))

        # Boundary: latency == threshold is slow (>=); just above excludes it.
        ev_eq = analyzer.analyze_pcap(p, dns_slow_ms=650.0)
        self.assertEqual(ev_eq["dns"]["latency_ms"]["slow_threshold_ms"], 650.0)
        self.assertEqual([x["latency_ms"] for x in ev_eq["dns"]["slow_queries"]], [900.0, 650.0])
        self.assertEqual(_expert(ev_eq, "dns_slow")["summary"],
                         "DNS 响应慢：slow.example.com. 900 ms（共 2 条 ≥650ms）")
        ev_above = analyzer.analyze_pcap(p, dns_slow_ms=650.01)
        self.assertEqual(ev_above["dns"]["latency_ms"]["slow_threshold_ms"], 650.01)
        self.assertEqual([x["latency_ms"] for x in ev_above["dns"]["slow_queries"]], [900.0])
        self.assertEqual(_expert(ev_above, "dns_slow")["summary"],
                         "DNS 响应慢：slow.example.com. 900 ms（共 1 条 ≥650.01ms）")

        # A high threshold disables the slow expert without changing the verdict.
        ev_hi = analyzer.analyze_pcap(p, dns_slow_ms=5000)
        self.assertEqual(ev_hi["dns"]["slow_queries"], [])
        self.assertEqual(ev_hi["dns"]["latency_ms"]["slow_count"], 0)
        self.assertEqual(ev_hi["dns"]["latency_ms"]["slow_threshold_ms"], 5000)
        self.assertFalse(any(x["code"] == "dns_slow" for x in ev_hi["experts"]))
        self.assertEqual(decide(ev_hi, table_path=self.dir / "none.json")["diagnosis"], "正常")
        # Both kwargs can be passed together; the TCP threshold is independent.
        ev_both = analyzer.analyze_pcap(p, dns_slow_ms=10, tcp_slow_ms=7)
        self.assertEqual(ev_both["dns"], ev["dns"])
        self.assertEqual(ev_both["tcp"]["connect_rtt_ms"]["slow_threshold_ms"], 7)
        ef_both = analyzer._analyze_fallback(str(p), None, None, dns_slow_ms=10, tcp_slow_ms=7)
        self.assertEqual(ef_both["dns"], ev["dns"])
        self.assertEqual(ef_both["tcp"]["connect_rtt_ms"]["slow_threshold_ms"], 7)

    def test_configurable_tcp_slow_threshold_scapy_raw_and_fallback(self):
        pkts = (_handshake(sport=50101) + _handshake(sport=50102) + _handshake(sport=50103)
                + _pad(3))
        times = [
            BASE_TS, BASE_TS + 0.01, BASE_TS + 0.011,              # 10 ms
            BASE_TS + 0.10, BASE_TS + 1.30, BASE_TS + 1.301,       # 1200 ms
            BASE_TS + 1.40, BASE_TS + 1.70, BASE_TS + 1.701,       # 300 ms
            BASE_TS + 1.80, BASE_TS + 1.81, BASE_TS + 1.82,        # pads
        ]
        p = self._write_timed("cfg_tcp_slow.pcap", pkts, times)
        ev_default = analyzer.analyze_pcap(p)
        self.assertEqual(ev_default["tcp"]["connect_rtt_ms"]["slow_threshold_ms"], 1000)
        self.assertEqual([x["rtt_ms"] for x in ev_default["tcp"]["slow_connects"]], [1200.0])

        # Custom 250 ms: the 300 ms handshake joins the slow list; anchor stays slowest.
        ev = analyzer.analyze_pcap(p, tcp_slow_ms=250)
        self.assertEqual(ev["meta"]["engine"], "scapy")
        self.assertEqual(ev["tcp"]["connect_rtt_ms"], {
            "samples": 3, "avg_ms": 503.33, "p95_ms": 1200.0, "max_ms": 1200.0,
            "slow_count": 2, "slow_threshold_ms": 250})
        self.assertEqual([(x["rtt_ms"], x["syn_frame"], x["synack_frame"], x["ts"])
                          for x in ev["tcp"]["slow_connects"]],
                         [(1200.0, 4, 5, round(BASE_TS + 1.30, 6)),
                          (300.0, 7, 8, round(BASE_TS + 1.70, 6))])
        e = _expert(ev, "tcp_slow_connect")
        self.assertEqual((e["frame"], e["flow"]),
                         (5, "192.168.3.19:50102 -> 93.184.216.34:443"))
        self.assertEqual(e["summary"],
                         "TCP 建连 RTT 偏高：192.168.3.19:50102 -> 93.184.216.34:443 1200 ms（共 2 条 ≥250ms）")
        ev_raw = analyzer.analyze_pcap(p, engine="raw", tcp_slow_ms=250)
        self.assertEqual(ev_raw["meta"]["engine"], "raw")
        self.assertEqual(ev_raw["tcp"], ev["tcp"])
        self.assertEqual(_expert_tuples(ev_raw), _expert_tuples(ev))
        ef = analyzer._analyze_fallback(str(p), None, None, tcp_slow_ms=250)
        self.assertEqual(ef["meta"]["engine"], "fallback")
        self.assertEqual(ef["tcp"], ev["tcp"])
        self.assertEqual(_expert_tuples(ef), _expert_tuples(ev))
        ev_scapy_direct = analyzer._analyze_scapy(str(p), None, None, tcp_slow_ms=250)
        self.assertEqual(ev_scapy_direct["tcp"], ev["tcp"])
        self.assertEqual(_expert_tuples(ev_scapy_direct), _expert_tuples(ev))
        d = decide(ev, table_path=self.dir / "none.json")
        self.assertEqual((d["diagnosis"], d["confidence"]), ("正常", "high"))

        # Boundary: RTT == threshold counts as slow (>=); just above excludes it.
        ev_eq = analyzer.analyze_pcap(p, tcp_slow_ms=300.0)
        self.assertEqual(ev_eq["tcp"]["connect_rtt_ms"]["slow_threshold_ms"], 300.0)
        self.assertEqual([x["rtt_ms"] for x in ev_eq["tcp"]["slow_connects"]], [1200.0, 300.0])
        self.assertEqual(_expert(ev_eq, "tcp_slow_connect")["summary"],
                         "TCP 建连 RTT 偏高：192.168.3.19:50102 -> 93.184.216.34:443 1200 ms（共 2 条 ≥300ms）")
        ev_above = analyzer.analyze_pcap(p, tcp_slow_ms=300.01)
        self.assertEqual(ev_above["tcp"]["connect_rtt_ms"]["slow_threshold_ms"], 300.01)
        self.assertEqual([x["rtt_ms"] for x in ev_above["tcp"]["slow_connects"]], [1200.0])
        self.assertEqual(_expert(ev_above, "tcp_slow_connect")["summary"],
                         "TCP 建连 RTT 偏高：192.168.3.19:50102 -> 93.184.216.34:443 1200 ms（共 1 条 ≥300.01ms）")

        # A high threshold removes both the slow list and the warning expert.
        ev_hi = analyzer.analyze_pcap(p, tcp_slow_ms=5000)
        self.assertEqual(ev_hi["tcp"]["slow_connects"], [])
        self.assertEqual(ev_hi["tcp"]["connect_rtt_ms"]["slow_count"], 0)
        self.assertEqual(ev_hi["tcp"]["connect_rtt_ms"]["slow_threshold_ms"], 5000)
        self.assertFalse(any(x["code"] == "tcp_slow_connect" for x in ev_hi["experts"]))
        self.assertEqual(decide(ev_hi, table_path=self.dir / "none.json")["diagnosis"], "正常")
        # A custom DNS threshold never leaks into the TCP threshold (and vice versa).
        ev_mix = analyzer.analyze_pcap(p, dns_slow_ms=123, tcp_slow_ms=250)
        self.assertEqual(ev_mix["dns"]["latency_ms"]["slow_threshold_ms"], 123)
        self.assertEqual(ev_mix["tcp"], ev["tcp"])

    def test_tls_alert_names_mapping(self):
        self.assertEqual(analyzer.TLS_ALERT_NAMES, {
            0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac",
            40: "handshake_failure", 42: "bad_certificate", 43: "unsupported_certificate",
            44: "certificate_revoked", 45: "certificate_expired", 46: "certificate_unknown",
            47: "illegal_parameter", 48: "unknown_ca", 50: "decode_error",
            51: "decrypt_error", 70: "protocol_version", 80: "internal_error",
            90: "user_canceled", 109: "missing_extension", 112: "unrecognized_name",
            116: "certificate_required", 120: "no_application_protocol",
        })
        self.assertEqual(analyzer._tls_alert_name(999), "999")
        self.assertEqual(analyzer._tls_alert_name(None), "unknown")

    def test_tls_failure_reason_tcp_reset(self):
        pkts = _handshake() + [_client_hello_packet(), _rst_packet()] + _pad(5)
        p = self._write("tls_reset_reason.pcap", pkts)
        ev = analyzer.analyze_pcap(p)
        hf = ev["tls"]["handshake_failures"]
        self.assertEqual(len(hf), 1)
        self.assertEqual(hf[0], {
            "flow": "192.168.3.19:50000 <-> 93.184.216.34:443", "sni": "example.com",
            "frame": 4, "ts": round(BASE_TS + 0.03, 6),
            "reason": "tcp_reset", "reason_label": "ClientHello 后连接被 TCP RST 重置",
        })
        self.assertNotIn("alert_name", hf[0])
        self.assertNotIn("alert_code", hf[0])
        e = _expert(ev, "tls_handshake_failure")
        self.assertEqual(e["frame"], 4)
        self.assertAlmostEqual(e["ts"], BASE_TS + 0.03, places=4)
        self.assertEqual(e["summary"], "TLS 握手失败：ClientHello 后连接被 TCP RST 重置 (SNI=example.com)")
        self.assertEqual(e["flow"], "192.168.3.19:50000 <-> 93.184.216.34:443")
        d = decide(ev, table_path=self.dir / "none.json")
        self.assertEqual(d["diagnosis"], "TLS 握手失败")
        self.assertEqual(d["confidence"], "high")
        # fallback parity
        ef = analyzer._analyze_fallback(str(p), None, None)
        self.assertEqual(ef["tls"]["handshake_failures"], hf)
        self.assertEqual(_expert_tuples(ef), _expert_tuples(ev))

    def test_tls_failure_reason_alert_records_and_fields(self):
        pkts = _handshake() + [_client_hello_packet(), _alert_packet(2, 40)] + _pad(5)
        p = self._write("tls_alert_reason.pcap", pkts)
        ev = analyzer.analyze_pcap(p)
        self.assertEqual(ev["tls"]["alerts"], [{
            "frame": 5, "ts": round(BASE_TS + 0.04, 6),
            "flow": "93.184.216.34:443 -> 192.168.3.19:50000",
            "level": 2, "description": 40, "description_name": "handshake_failure",
        }])
        hf = ev["tls"]["handshake_failures"]
        self.assertEqual(len(hf), 1)
        self.assertEqual(hf[0], {
            "flow": "192.168.3.19:50000 <-> 93.184.216.34:443", "sni": "example.com",
            "frame": 4, "ts": round(BASE_TS + 0.03, 6),
            "reason": "alert", "reason_label": "TLS alert：handshake_failure (40)",
            "alert_name": "handshake_failure", "alert_code": 40,
        })
        alert_expert = _expert(ev, "tls_alert")
        self.assertEqual(alert_expert["severity"], "error")
        self.assertEqual(alert_expert["frame"], 5)
        self.assertAlmostEqual(alert_expert["ts"], BASE_TS + 0.04, places=4)
        self.assertEqual(alert_expert["flow"], "93.184.216.34:443 -> 192.168.3.19:50000")
        self.assertEqual(alert_expert["summary"], "TLS alert：handshake_failure (40)")
        hf_expert = _expert(ev, "tls_handshake_failure")
        self.assertEqual(hf_expert["frame"], 4)  # anchor stays first ClientHello
        self.assertEqual(hf_expert["summary"],
                         "TLS 握手失败：TLS alert：handshake_failure (40) (SNI=example.com)")
        d = decide(ev, table_path=self.dir / "none.json")
        self.assertEqual(d["diagnosis"], "TLS 握手失败")
        self.assertEqual(d["confidence"], "high")
        # fallback parity
        ef = analyzer._analyze_fallback(str(p), None, None)
        self.assertEqual(ef["tls"], ev["tls"])
        self.assertEqual(_expert_tuples(ef), _expert_tuples(ev))

    def test_tls_failure_alert_priority_and_unknown_code(self):
        # alert + RST: alert wins the reason; both experts keep their own anchors
        pkts = _handshake() + [_client_hello_packet(), _alert_packet(2, 40), _rst_packet()] + _pad(4)
        p = self._write("tls_alert_then_rst.pcap", pkts)
        ev = analyzer.analyze_pcap(p)
        hf = ev["tls"]["handshake_failures"][0]
        self.assertEqual(hf["reason"], "alert")
        self.assertEqual(hf["reason_label"], "TLS alert：handshake_failure (40)")
        self.assertEqual((hf["frame"], hf["ts"]), (4, round(BASE_TS + 0.03, 6)))
        self.assertEqual(_expert(ev, "tls_alert")["frame"], 5)
        self.assertEqual(_expert(ev, "tcp_rst")["frame"], 6)
        self.assertEqual(_expert(ev, "tls_handshake_failure")["frame"], 4)
        self.assertEqual(len(ev["tcp"]["rst"]), 1)
        d = decide(ev, table_path=self.dir / "none.json")
        self.assertEqual(d["diagnosis"], "TLS 握手失败")
        ef = analyzer._analyze_fallback(str(p), None, None)
        self.assertEqual(ef["tls"], ev["tls"])
        self.assertEqual(_expert_tuples(ef), _expert_tuples(ev))

        # unknown alert description -> str(code)
        pkts2 = _handshake() + [_client_hello_packet(), _alert_packet(2, 255)] + _pad(5)
        p2 = self._write("tls_alert_unknown.pcap", pkts2)
        ev2 = analyzer.analyze_pcap(p2)
        self.assertEqual(ev2["tls"]["alerts"], [{
            "frame": 5, "ts": round(BASE_TS + 0.04, 6),
            "flow": "93.184.216.34:443 -> 192.168.3.19:50000",
            "level": 2, "description": 255, "description_name": "255",
        }])
        hf2 = ev2["tls"]["handshake_failures"][0]
        self.assertEqual(hf2["reason"], "alert")
        self.assertEqual(hf2["reason_label"], "TLS alert：255 (255)")
        self.assertEqual((hf2["alert_name"], hf2["alert_code"]), ("255", 255))
        self.assertEqual(_expert(ev2, "tls_alert")["summary"], "TLS alert：255 (255)")
        self.assertEqual(_expert(ev2, "tls_handshake_failure")["summary"],
                         "TLS 握手失败：TLS alert：255 (255) (SNI=example.com)")
        ef2 = analyzer._analyze_fallback(str(p2), None, None)
        self.assertEqual(ef2["tls"], ev2["tls"])
        self.assertEqual(_expert_tuples(ef2), _expert_tuples(ev2))

    def test_tls_failure_reason_no_server_hello(self):
        pkts = _handshake() + [_client_hello_packet()] + _pad(6)
        p = self._write("tls_no_server_hello.pcap", pkts)
        ev = analyzer.analyze_pcap(p)
        self.assertEqual(ev["tls"]["handshake_failures"], [{
            "flow": "192.168.3.19:50000 <-> 93.184.216.34:443", "sni": "example.com",
            "frame": 4, "ts": round(BASE_TS + 0.03, 6),
            "reason": "client_hello_no_server_hello",
            "reason_label": "ClientHello 后无 ServerHello",
        }])
        self.assertNotIn("alert_name", ev["tls"]["handshake_failures"][0])
        e = _expert(ev, "tls_handshake_failure")
        self.assertEqual(e["frame"], 4)
        self.assertEqual(e["summary"], "TLS 握手失败：ClientHello 后无 ServerHello (SNI=example.com)")
        d = decide(ev, table_path=self.dir / "none.json")
        self.assertEqual(d["diagnosis"], "TLS 握手失败")
        self.assertEqual(d["confidence"], "high")
        ef = analyzer._analyze_fallback(str(p), None, None)
        self.assertEqual(ef["tls"], ev["tls"])
        self.assertEqual(_expert_tuples(ef), _expert_tuples(ev))

    def test_tls_server_hello_seen_is_not_handshake_failure(self):
        sh = (Ether() / IP(src="93.184.216.34", dst="192.168.3.19")
              / TCP(sport=443, dport=50000, flags="PA", seq=5001, ack=1100)
              / Raw(_server_hello_bytes()))
        pkts = _handshake() + [_client_hello_packet(), sh] + _pad(5)
        p = self._write("tls_server_hello.pcap", pkts)
        ev = analyzer.analyze_pcap(p)
        self.assertEqual(ev["tls"]["client_hellos"], 1)
        self.assertEqual(ev["tls"]["server_hellos"], 1)
        self.assertEqual(ev["tls"]["handshake_failures"], [])
        self.assertFalse(any(e["code"].startswith("tls_") for e in ev["experts"]))
        ef = analyzer._analyze_fallback(str(p), None, None)
        self.assertEqual(ef["tls"], ev["tls"])
        self.assertEqual(_expert_tuples(ef), _expert_tuples(ev))
        d = decide(ev, table_path=self.dir / "none.json")
        self.assertEqual(d["diagnosis"], "正常")
        self.assertEqual(d["confidence"], "high")


    # ---------------- fallback parity: IPv6 DNS, TLS reasons, metrics, malformed/empty ----------------

    def test_fallback_ipv6_dns_aaaa_latency_and_expert_parity(self):
        pkts = _ipv6_dns_pair()
        p = self._write_timed("fb_ipv6_aaaa_slow.pcap", pkts, [BASE_TS, BASE_TS + 0.75])
        ev = analyzer.analyze_pcap(p)
        ef = analyzer._analyze_fallback(str(p), None, None)
        self.assertEqual(ef["meta"]["engine"], "fallback")
        self.assertEqual(ef["protocols"].get("ipv6"), 2)
        self.assertEqual(ef["protocols"].get("udp"), 2)
        self.assertEqual(ef["protocols"].get("dns"), 2)
        self.assertNotIn("ipv4", ef["protocols"])
        dns = ef["dns"]
        self.assertEqual((dns["query_count"], dns["response_count"], dns["rcodes"], dns["timeouts"]),
                         (1, 1, {"NOERROR": 1}, 0))
        qrec, rrec = dns["records"]
        self.assertEqual((qrec["kind"], qrec["frame"], qrec["qname"], qrec["qtype"]),
                         ("query", 1, "ipv6.example.com.", 28))
        self.assertEqual((rrec["kind"], rrec["frame"], rrec["qname"], rrec["qtype"], rrec["rcode"]),
                         ("response", 2, "ipv6.example.com.", 28, "NOERROR"))
        self.assertEqual(rrec["answers"], ["AAAA:2001:db8::1234", "AAAA:2001:db8::5678"])
        self.assertEqual((rrec["latency_ms"], rrec["query_frame"]), (750.0, 1))
        self.assertEqual(dns["latency_ms"], {"samples": 1, "avg_ms": 750.0, "p95_ms": 750.0,
                                             "max_ms": 750.0, "slow_count": 1,
                                             "slow_threshold_ms": 500})
        expected_slow = [{
            "qname": "ipv6.example.com.", "qtype": 28, "latency_ms": 750.0, "rcode": "NOERROR",
            "frame": 2, "query_frame": 1, "client": "2001:db8::19:53100",
            "server": "2001:db8::53:53", "ts": round(BASE_TS + 0.75, 6)}]
        self.assertEqual(dns["slow_queries"], expected_slow)
        self.assertEqual(_expert(ef, "dns_slow"), {
            "severity": "warning", "code": "dns_slow", "frame": 2,
            "ts": round(BASE_TS + 0.75, 6),
            "summary": "DNS 响应慢：ipv6.example.com. 750 ms（共 1 条 ≥500ms）",
            "flow": "2001:db8::19:53100 -> 2001:db8::53:53"})
        # full parity with the scapy path for DNS + experts
        self.assertEqual(ef["dns"], ev["dns"])
        self.assertEqual(ef["experts"], ev["experts"])
        # fallback target filtering uses canonical IPv6 forms
        ev_t = analyzer._analyze_fallback(str(p), "[2001:db8::53]:53", None)
        self.assertTrue(any(c["proto"] == "udp" for c in ev_t["conversations"]))
        self.assertEqual(ev_t["dns"]["slow_queries"], expected_slow)
        self.assertEqual(analyzer._analyze_fallback(str(p), "2001:db8::99", None)["conversations"], [])

    def test_fallback_ipv6_extension_header_aaaa_dns(self):
        q = (Ether(src="00:11:22:33:44:55", dst="00:11:22:33:44:66")
             / IPv6(src="2001:db8::19", dst="2001:db8::53") / IPv6ExtHdrHopByHop()
             / UDP(sport=53100, dport=53)
             / DNS(id=8, qr=0, rd=1, qd=DNSQR(qname="ext.example.com", qtype="AAAA")))
        an = [DNSRR(rrname="ext.example.com", type="AAAA", ttl=60, rdata="2001:db8::abcd")]
        r = (Ether(src="00:11:22:33:44:66", dst="00:11:22:33:44:55")
             / IPv6(src="2001:db8::53", dst="2001:db8::19") / IPv6ExtHdrHopByHop()
             / UDP(sport=53, dport=53100)
             / DNS(id=8, qr=1, qd=DNSQR(qname="ext.example.com", qtype="AAAA"), an=an))
        p = self._write_timed("fb_v6_ext.pcap", [q, r], [BASE_TS, BASE_TS + 0.7])
        ef = analyzer._analyze_fallback(str(p), None, None)
        self.assertEqual((ef["protocols"].get("ipv6"), ef["protocols"].get("udp"),
                          ef["protocols"].get("dns")), (2, 2, 2))
        self.assertNotIn("other", ef["protocols"])
        resp = ef["dns"]["records"][1]
        self.assertEqual((resp["qname"], resp["qtype"], resp["answers"]),
                         ("ext.example.com.", 28, ["AAAA:2001:db8::abcd"]))
        self.assertEqual((resp["latency_ms"], resp["query_frame"]), (700.0, 1))
        self.assertEqual(ef["dns"]["latency_ms"], {"samples": 1, "avg_ms": 700.0, "p95_ms": 700.0,
                                                   "max_ms": 700.0, "slow_count": 1,
                                                   "slow_threshold_ms": 500})
        e = _expert(ef, "dns_slow")
        self.assertEqual((e["frame"], e["flow"], e["summary"]),
                         (2, "2001:db8::19:53100 -> 2001:db8::53:53",
                          "DNS 响应慢：ext.example.com. 700 ms（共 1 条 ≥500ms）"))
        ev = analyzer.analyze_pcap(p)
        self.assertEqual(ef["dns"], ev["dns"])
        self.assertEqual(ef["experts"], ev["experts"])

    def test_fallback_dns_mixed_a_aaaa_cname_compression(self):
        q = _dns_query("dual.example.com", 81, sport=53141)
        r = (Ether() / IP(src="192.168.3.1", dst="192.168.3.19") / UDP(sport=53, dport=53141)
             / DNS(id=81, qr=1, aa=1, rd=1, ra=1, rcode=0, qd=DNSQR(qname="dual.example.com"),
                   an=[DNSRR(rrname="dual.example.com", type="CNAME", ttl=60, rdata="alias.example.com"),
                       DNSRR(rrname="alias.example.com", type="A", ttl=60, rdata="93.184.216.34"),
                       DNSRR(rrname="alias.example.com", type="AAAA", ttl=60, rdata="2001:db8::1234")]))
        p = self._write_timed("fb_dns_mixed.pcap", [q, r], [BASE_TS, BASE_TS + 0.05])
        ev = analyzer.analyze_pcap(p)
        ef = analyzer._analyze_fallback(str(p), None, None)
        self.assertEqual(ef["dns"]["records"][0]["qname"], "dual.example.com.")
        resp = ef["dns"]["records"][1]
        self.assertEqual(resp["qname"], "dual.example.com.")
        self.assertEqual(resp["answers"],
                         ["CNAME:alias.example.com.", "93.184.216.34", "AAAA:2001:db8::1234"])
        self.assertEqual((resp["latency_ms"], resp["query_frame"]), (50.0, 1))
        self.assertEqual((resp["qtype"], resp["rcode"]), (1, "NOERROR"))
        # scapy path now decodes CNAME bytes the same way and compresses names
        self.assertEqual(ef["dns"], ev["dns"])

    def test_fallback_tls_failure_reasons_and_experts_parity(self):
        def run(name, pkts):
            p = self._write(name, pkts)
            ev = analyzer.analyze_pcap(p)
            ef = analyzer._analyze_fallback(str(p), None, None)
            self.assertEqual(ef["meta"]["engine"], "fallback")
            self.assertEqual(ef["tls"], ev["tls"])
            self.assertEqual(_expert_tuples(ef), _expert_tuples(ev))
            d = decide(ev, table_path=self.dir / "none.json")
            df = decide(ef, table_path=self.dir / "none.json")
            self.assertEqual((df["diagnosis"], df["confidence"]), (d["diagnosis"], d["confidence"]))
            return ef

        # 1) no ServerHello, no RST/alert -> client_hello_no_server_hello
        ef = run("fb_tls_no_sh.pcap", _handshake() + [_client_hello_packet()] + _pad(6))
        self.assertEqual([x["reason"] for x in ef["tls"]["handshake_failures"]],
                         ["client_hello_no_server_hello"])
        self.assertEqual(ef["tls"]["handshake_failures"][0]["reason_label"],
                         "ClientHello 后无 ServerHello")
        self.assertEqual((ef["tls"]["client_hellos"], ef["tls"]["server_hellos"]), (1, 0))
        self.assertEqual(ef["tls"]["sni"], ["example.com"])
        self.assertEqual(_expert(ef, "tls_handshake_failure")["frame"], 4)
        self.assertEqual(_expert(ef, "tls_handshake_failure")["summary"],
                         "TLS 握手失败：ClientHello 后无 ServerHello (SNI=example.com)")
        self.assertEqual(decide(ef, table_path=self.dir / "none.json")["diagnosis"], "TLS 握手失败")

        # 2) RST after ClientHello -> tcp_reset
        ef = run("fb_tls_rst.pcap", _handshake() + [_client_hello_packet(), _rst_packet()] + _pad(5))
        self.assertEqual(ef["tls"]["handshake_failures"][0]["reason"], "tcp_reset")
        self.assertEqual(ef["tls"]["handshake_failures"][0]["reason_label"],
                         "ClientHello 后连接被 TCP RST 重置")
        self.assertEqual(len(ef["tcp"]["rst"]), 1)
        self.assertEqual(ef["tcp"]["rst"][0]["frame"], 5)
        self.assertEqual(_expert(ef, "tcp_rst")["frame"], 5)
        self.assertEqual(_expert(ef, "tls_handshake_failure")["frame"], 4)

        # 3) alert -> alert fields + reason; anchor remains the ClientHello
        ef = run("fb_tls_alert.pcap", _handshake() + [_client_hello_packet(), _alert_packet(2, 40)] + _pad(5))
        self.assertEqual(ef["tls"]["alerts"], [{
            "frame": 5, "ts": round(BASE_TS + 0.04, 6),
            "flow": "93.184.216.34:443 -> 192.168.3.19:50000",
            "level": 2, "description": 40, "description_name": "handshake_failure"}])
        hf0 = ef["tls"]["handshake_failures"][0]
        self.assertEqual((hf0["reason"], hf0["reason_label"], hf0["alert_name"], hf0["alert_code"]),
                         ("alert", "TLS alert：handshake_failure (40)", "handshake_failure", 40))
        self.assertEqual(_expert(ef, "tls_alert")["frame"], 5)
        self.assertEqual(_expert(ef, "tls_alert")["summary"], "TLS alert：handshake_failure (40)")
        self.assertEqual(_expert(ef, "tls_handshake_failure")["frame"], 4)
        self.assertEqual(_expert(ef, "tls_handshake_failure")["summary"],
                         "TLS 握手失败：TLS alert：handshake_failure (40) (SNI=example.com)")

        # 4) alert + RST -> alert wins the reason; both experts keep anchors
        ef = run("fb_tls_alert_rst.pcap",
                 _handshake() + [_client_hello_packet(), _alert_packet(2, 40), _rst_packet()] + _pad(4))
        self.assertEqual(ef["tls"]["handshake_failures"][0]["reason"], "alert")
        self.assertEqual(_expert(ef, "tls_alert")["frame"], 5)
        self.assertEqual(_expert(ef, "tcp_rst")["frame"], 6)
        self.assertEqual(_expert(ef, "tls_handshake_failure")["frame"], 4)

        # 5) ClientHello without an observed SYN -> capture-boundary artifact, not a failure
        ef = run("fb_tls_midstream.pcap", [_client_hello_packet()] + _pad(9))
        self.assertEqual(ef["tls"]["handshake_failures"], [])
        self.assertEqual(ef["tls"]["client_hellos"], 1)
        self.assertEqual(ef["experts"], [])
        self.assertEqual(decide(ef, table_path=self.dir / "none.json")["diagnosis"], "正常")

    def test_fallback_malformed_frames_tolerated(self):
        bad = [
            Ether() / Raw(b"\x86\xdd" + b"\x00" * 10),  # truncated IPv6
            Ether() / IP(src="10.1.1.1", dst="10.1.1.2") / UDP(sport=53, dport=53100)
            / Raw(b"\x12\x34\x81\x80"),  # short DNS header
            Ether() / IP(src="10.1.1.1", dst="10.1.1.2") / UDP(sport=53, dport=53100)
            / Raw(b"\x00\x01\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00\x01\x02"),  # truncated question
            Ether() / IP(src="10.1.1.2", dst="10.1.1.1") / TCP(sport=4444, dport=5555, flags="PA")
            / Raw(b"\x15\x03\x01"),  # ultra-short alert record
            Ether() / IP(src="10.1.1.2", dst="10.1.1.1") / TCP(sport=4444, dport=5555, flags="PA")
            / Raw(b"\x15\x03\x01\x00\x02\x02\xff"),  # unknown alert code 255
            Ether() / IP(src="10.1.1.2", dst="10.1.1.1") / TCP(sport=4444, dport=5555, flags="PA")
            / Raw(b"\x16\x03\x01\x00\x05\x01\x00"),  # truncated ClientHello
            Ether() / Raw(b"\x08\x00" + b"\x00" * 5),  # short ethernet payload
        ]
        p = self._write_timed("fb_malformed.pcap", bad,
                              [BASE_TS + i * 0.01 for i in range(len(bad))])
        ev = analyzer.analyze_pcap(p)
        ef = analyzer._analyze_fallback(str(p), None, None)
        self.assertEqual(ev["meta"]["packets"], len(bad))
        self.assertEqual(ef["meta"]["packets"], len(bad))
        self.assertEqual(ef["dns"]["records"], [])
        self.assertEqual(ef["dns"]["latency_ms"]["samples"], 0)
        self.assertEqual(ef["tls"]["alerts"], [
            {"frame": 4, "ts": round(BASE_TS + 0.03, 6), "flow": "10.1.1.2:4444 -> 10.1.1.1:5555",
             "level": None, "description": None, "description_name": "unknown"},
            {"frame": 5, "ts": round(BASE_TS + 0.04, 6), "flow": "10.1.1.2:4444 -> 10.1.1.1:5555",
             "level": 2, "description": 255, "description_name": "255"},
        ])
        self.assertEqual(ef["tls"]["handshake_failures"], [])
        self.assertEqual([(e["code"], e["frame"], e["ts"], e["summary"]) for e in ef["experts"]], [
            ("tls_alert", 4, round(BASE_TS + 0.03, 6), "TLS alert 记录"),
            ("tls_alert", 5, round(BASE_TS + 0.04, 6), "TLS alert：255 (255)"),
        ])
        # scapy path tolerates the same garbage and agrees on alerts/experts
        self.assertEqual(ev["tls"]["alerts"], ef["tls"]["alerts"])
        self.assertEqual(_expert_tuples(ev), _expert_tuples(ef))

    def test_fallback_empty_capture_tolerated(self):
        p = self._write_timed("fb_empty.pcap", [], [])
        for ev in (analyzer.analyze_pcap(p), analyzer._analyze_fallback(str(p), None, None)):
            self.assertEqual(ev["meta"]["packets"], 0)
            self.assertEqual(ev["conversations"], [])
            self.assertEqual(ev["experts"], [])
            self.assertEqual(ev["dns"]["records"], [])
            self.assertEqual(ev["dns"]["slow_queries"], [])
            self.assertEqual(ev["dns"]["latency_ms"], {"samples": 0, "avg_ms": 0.0, "p95_ms": 0.0,
                                                       "max_ms": 0.0, "slow_count": 0,
                                                       "slow_threshold_ms": 500})
            self.assertEqual(ev["tcp"]["connect_rtt_ms"], {"samples": 0, "avg_ms": 0.0,
                                                           "p95_ms": 0.0, "max_ms": 0.0,
                                                           "slow_count": 0,
                                                           "slow_threshold_ms": 1000})
            self.assertEqual(ev["tcp"]["slow_connects"], [])
            self.assertEqual(ev["tcp"]["slow_flows"], [])


    def test_slow_queries_and_slow_connects_capped_at_top20(self):
        # 22 slow DNS resolutions (1000..1210 ms) -> top 20 kept, slow_count counts all
        qpkts, rpkts = [], []
        for i in range(22):
            q, r = _dns_pair_timed(f"q{i}.example.com", 100 + i, 54000 + i)
            qpkts.append(q)
            rpkts.append(r)
        pkts = qpkts + rpkts
        times = [BASE_TS + i * 0.01 for i in range(22)] + [BASE_TS + 1.0 + i * 0.02 for i in range(22)]
        p = self._write_timed("dns_many_slow.pcap", pkts, times)
        ev = analyzer.analyze_pcap(p)
        dns = ev["dns"]
        self.assertEqual(dns["latency_ms"], {"samples": 22, "avg_ms": 1105.0, "p95_ms": 1200.0,
                                             "max_ms": 1210.0, "slow_count": 22,
                                             "slow_threshold_ms": 500})
        self.assertEqual(len(dns["slow_queries"]), 20)
        self.assertEqual(dns["slow_queries"][0], {
            "qname": "q21.example.com.", "qtype": 1, "latency_ms": 1210.0, "rcode": "NOERROR",
            "frame": 44, "query_frame": 22, "client": "192.168.3.19:54021",
            "server": "192.168.3.1:53", "ts": round(BASE_TS + 1.42, 6)})
        self.assertEqual(dns["slow_queries"][-1], {
            "qname": "q2.example.com.", "qtype": 1, "latency_ms": 1020.0, "rcode": "NOERROR",
            "frame": 25, "query_frame": 3, "client": "192.168.3.19:54002",
            "server": "192.168.3.1:53", "ts": round(BASE_TS + 1.04, 6)})
        e = _expert(ev, "dns_slow")
        self.assertEqual((e["frame"], e["ts"], e["flow"]), (
            44, round(BASE_TS + 1.42, 6), "192.168.3.19:54021 -> 192.168.3.1:53"))
        self.assertEqual(e["summary"], "DNS 响应慢：q21.example.com. 1210 ms（共 22 条 ≥500ms）")
        ef = analyzer._analyze_fallback(str(p), None, None)
        self.assertEqual(ef["dns"]["latency_ms"], dns["latency_ms"])
        self.assertEqual(ef["dns"]["slow_queries"], dns["slow_queries"])
        self.assertEqual(_expert_tuples(ef), _expert_tuples(ev))

        # 22 slow TCP handshakes (1000..1189 ms) -> top 20 kept, slow_count counts all
        syns = [Ether() / IP(src="192.168.3.19", dst="93.184.216.34")
                / TCP(sport=55000 + i, dport=443, flags="S", seq=1000) for i in range(22)]
        sas = [Ether() / IP(src="93.184.216.34", dst="192.168.3.19")
               / TCP(sport=443, dport=55000 + i, flags="SA", seq=5000, ack=1001) for i in range(22)]
        times2 = ([BASE_TS + i * 0.001 for i in range(22)]
                  + [BASE_TS + 1.0 + i * 0.01 for i in range(22)])
        p2 = self._write_timed("tcp_many_slow.pcap", syns + sas, times2)
        ev2 = analyzer.analyze_pcap(p2)
        tcp = ev2["tcp"]
        self.assertEqual(tcp["connect_rtt_ms"], {"samples": 22, "avg_ms": 1094.5,
                                                 "p95_ms": 1180.0, "max_ms": 1189.0,
                                                 "slow_count": 22, "slow_threshold_ms": 1000})
        self.assertEqual(len(tcp["slow_connects"]), 20)
        self.assertEqual(tcp["slow_connects"][0], {
            "flow": "192.168.3.19:55021 -> 93.184.216.34:443", "rtt_ms": 1189.0,
            "syn_frame": 22, "synack_frame": 44, "ts": round(BASE_TS + 1.21, 6),
            "client": "192.168.3.19:55021", "server": "93.184.216.34:443"})
        self.assertEqual(tcp["slow_connects"][-1], {
            "flow": "192.168.3.19:55002 -> 93.184.216.34:443", "rtt_ms": 1018.0,
            "syn_frame": 3, "synack_frame": 25, "ts": round(BASE_TS + 1.02, 6),
            "client": "192.168.3.19:55002", "server": "93.184.216.34:443"})
        e2 = _expert(ev2, "tcp_slow_connect")
        self.assertEqual((e2["frame"], e2["ts"], e2["flow"]), (
            44, round(BASE_TS + 1.21, 6), "192.168.3.19:55021 -> 93.184.216.34:443"))
        self.assertEqual(e2["summary"],
                         "TCP 建连 RTT 偏高：192.168.3.19:55021 -> 93.184.216.34:443 1189 ms（共 22 条 ≥1000ms）")
        ef2 = analyzer._analyze_fallback(str(p2), None, None)
        self.assertEqual(ef2["tcp"]["connect_rtt_ms"], tcp["connect_rtt_ms"])
        self.assertEqual(ef2["tcp"]["slow_connects"], tcp["slow_connects"])
        self.assertEqual(_expert_tuples(ef2), _expert_tuples(ev2))


    @unittest.skipUnless(REAL_SAMPLE.exists(), "real sample pcapng not present")
    def test_real_sample_structural(self):
        # Force the historical dissector for this structural check: the auto
        # engine routes captures this large through the raw fast path instead.
        ev = analyzer.analyze_pcap(REAL_SAMPLE, max_packets=500, engine="scapy")
        self.assertEqual(ev["schema"], "netops.pcap-evidence.v1")
        self.assertEqual(ev["meta"]["engine"], "scapy")
        self.assertEqual(ev["meta"]["packets"], 500)
        self.assertTrue(ev["meta"]["truncated"])
        self.assertGreater(ev["protocols"].get("tcp", 0), 0)
        self.assertTrue(ev["conversations"])
        self.assertIs(ev["meta"]["mutated"], False)
        # auto picks raw for -512 KiB Ethernet captures and reaches full evidence
        # parity with scapy on the same prefix (timestamps/duration included).
        if REAL_SAMPLE.stat().st_size >= analyzer.RAW_AUTO_MIN_BYTES:
            ev_raw = analyzer.analyze_pcap(REAL_SAMPLE, max_packets=500)
            self.assertEqual(ev_raw["meta"]["engine"], "raw")
            self.assertEqual(ev_raw["meta"]["packets"], 500)
            self.assertTrue(ev_raw["meta"]["truncated"])
            meta_scapy = {k: v for k, v in ev["meta"].items() if k not in ("engine", "ts")}
            meta_raw = {k: v for k, v in ev_raw["meta"].items() if k not in ("engine", "ts")}
            self.assertEqual(meta_raw, meta_scapy)
            for key in ("protocols", "conversations", "dns", "tcp", "tls", "icmp", "arp", "experts"):
                self.assertEqual(ev_raw[key], ev[key], key)


    # ---------------- raw fast-path parity for ARP / TCP health / mDNS / ICMP ----------------

    def test_fallback_arp_handling_and_anchors_parity(self):
        req = (Ether(src="00:11:22:33:44:55", dst="ff:ff:ff:ff:ff:ff")
               / ARP(op=1, hwsrc="00:11:22:33:44:55", psrc="192.168.3.19",
                     hwdst="00:00:00:00:00:00", pdst="192.168.3.1"))
        a = _arp_reply("aa:aa:aa:aa:aa:aa")
        b = _arp_reply("bb:bb:bb:bb:bb:bb")
        pkts = _pad(2) + [req.copy() for _ in range(3)] + [a] + _pad(1) + [b.copy(), b.copy()] + _pad(2)
        p = self._write("fb_arp_parity.pcap", pkts)
        ev = analyzer.analyze_pcap(p)
        ef = analyzer._analyze_fallback(str(p), None, None)
        self.assertEqual(ef["meta"]["engine"], "fallback")
        self.assertEqual(ef["arp"], ev["arp"])
        self.assertEqual(ef["arp"]["requests"], 3)
        self.assertEqual(ef["arp"]["replies"], 3)
        self.assertEqual(ef["arp"]["unanswered"], [])
        self.assertEqual(ef["arp"]["ip_mac_conflicts"],
                         [{"ip": "192.168.3.1", "macs": ["aa:aa:aa:aa:aa:aa", "bb:bb:bb:bb:bb:bb"]}])
        self.assertEqual(_expert_tuples(ef), _expert_tuples(ev))
        self.assertEqual(_expert_tuples(ef), [
            ("arp_ip_mac_conflict", "error", 8, round(BASE_TS + 0.07, 6),
             "IP-MAC 冲突: 192.168.3.1 对应 aa:aa:aa:aa:aa:aa, bb:bb:bb:bb:bb:bb", ""),
        ])
        # unanswered ARP request anchored at the first request frame
        unknown = (Ether(src="00:11:22:33:44:55", dst="ff:ff:ff:ff:ff:ff")
                   / ARP(op=1, hwsrc="00:11:22:33:44:55", psrc="192.168.3.19",
                         hwdst="00:00:00:00:00:00", pdst="192.168.3.77"))
        p2 = self._write("fb_arp_unanswered.pcap", _pad(2) + [unknown.copy() for _ in range(3)] + _pad(2))
        ev2 = analyzer.analyze_pcap(p2)
        ef2 = analyzer._analyze_fallback(str(p2), None, None)
        self.assertEqual(ef2["arp"], ev2["arp"])
        self.assertEqual(ef2["arp"]["unanswered"],
                         [{"ip": "192.168.3.77", "requests": 3, "frame": 3,
                           "ts": round(BASE_TS + 0.02, 6)}])
        self.assertEqual(_expert_tuples(ef2), _expert_tuples(ev2))
        self.assertEqual([(e["code"], e["frame"]) for e in ef2["experts"]], [("arp_no_reply", 3)])

    def test_fallback_tcp_health_counters_and_experts_parity(self):
        hs = _handshake()
        data = [Ether() / IP(src="192.168.3.19", dst="93.184.216.34")
                / TCP(sport=50000, dport=443, flags="PA", seq=1001, ack=5001) / Raw(b"x" * 100)
                for _ in range(7)]
        dup = [Ether() / IP(src="192.168.3.19", dst="93.184.216.34")
               / TCP(sport=50000, dport=443, flags="A", seq=1001, ack=5001) for _ in range(4)]
        zw = [Ether() / IP(src="192.168.3.19", dst="93.184.216.34")
              / TCP(sport=50000, dport=443, flags="A", seq=1001, ack=5001, window=0) for _ in range(2)]
        p = self._write("fb_tcp_health.pcap", hs + data + dup + zw)
        ev = analyzer.analyze_pcap(p)
        ef = analyzer._analyze_fallback(str(p), None, None)
        for key in ("retrans", "retrans_rate", "dup_ack", "zero_window"):
            self.assertEqual(ef["tcp"][key], ev["tcp"][key], key)
        self.assertEqual(ev["tcp"]["retrans"], 6)
        self.assertEqual(ev["tcp"]["retrans_rate"], round(6 / 16, 4))
        self.assertEqual(ev["tcp"]["dup_ack"], 6)  # 4 repeated ACKs + 2 zero-window ACKs
        self.assertEqual(ev["tcp"]["zero_window"], 2)
        self.assertEqual([e["code"] for e in ef["experts"]],
                         ["tcp_retrans", "tcp_dup_ack", "tcp_zero_window"])
        self.assertEqual(_expert_tuples(ef), _expert_tuples(ev))
        by_code = {e["code"]: e for e in ef["experts"]}
        self.assertEqual((by_code["tcp_retrans"]["frame"], by_code["tcp_retrans"]["ts"]),
                         (5, round(BASE_TS + 0.04, 6)))  # second copy of the data segment
        self.assertEqual(by_code["tcp_dup_ack"]["frame"], 11)  # first repeated ACK after handshake
        self.assertEqual(by_code["tcp_zero_window"]["frame"], 15)  # first zero-window ACK
        self.assertEqual(decide(ef, table_path=self.dir / "none.json")["diagnosis"],
                         decide(ev, table_path=self.dir / "none.json")["diagnosis"])

    def test_fallback_mdns_llmnr_protocol_count_and_dns_exclusion_parity(self):
        mdns = [Ether() / IP(src="192.168.1.10", dst="224.0.0.251") / UDP(sport=5353, dport=5353)
                / DNS(id=0, qr=0, qd=DNSQR(qname="_airplay._tcp.local", qtype="PTR")) for _ in range(3)]
        llmnr = [Ether() / IP(src="192.168.1.10", dst="224.0.0.252") / UDP(sport=5355, dport=5355)
                 / DNS(id=i, qr=0, qd=DNSQR(qname="wpad")) for i in range(2)]
        pkts = _dns_pair(rcode=0) + _handshake() + mdns + llmnr + _pad(3)
        p = self._write("fb_mdns_parity.pcap", pkts)
        ev = analyzer.analyze_pcap(p)
        ef = analyzer._analyze_fallback(str(p), None, None)
        self.assertEqual(ef["protocols"], ev["protocols"])
        # 5353 (mDNS) is a DNS layer on the wire and counted as mdns; LLMNR on
        # 5355 is dissected as LLMNRQuery (not DNS), so it is neither mdns nor DNS.
        self.assertEqual(ef["protocols"].get("mdns"), 3)
        self.assertEqual(ef["dns"], ev["dns"])
        self.assertEqual((ef["dns"]["query_count"], ef["dns"]["response_count"], ef["dns"]["timeouts"]),
                         (1, 1, 0))
        self.assertEqual(_expert_tuples(ef), _expert_tuples(ev))
        self.assertFalse(any(e["code"].startswith("dns_") for e in ef["experts"]))
        self.assertEqual(decide(ef, table_path=self.dir / "none.json")["diagnosis"], "正常")

    def test_fallback_icmp_counts_and_unreachable_parity(self):
        unreach = (Ether() / IP(src="192.168.3.1", dst="192.168.3.19") / ICMP(type=3, code=1))
        echo = (Ether() / IP(src="192.168.3.19", dst="192.168.3.1") / ICMP(type=8, code=0))
        p = self._write("fb_icmp_parity.pcap", _pad(1) + [unreach.copy(), echo.copy(), unreach.copy()] + _pad(1))
        ev = analyzer.analyze_pcap(p)
        ef = analyzer._analyze_fallback(str(p), None, None)
        self.assertEqual(ef["protocols"], ev["protocols"])
        self.assertEqual(ef["protocols"].get("icmp"), 3)
        self.assertEqual(ef["icmp"], ev["icmp"])
        self.assertEqual(ef["icmp"]["by_type_code"], {"3/1": 2, "8/0": 1})
        self.assertEqual([u["frame"] for u in ef["icmp"]["unreachable"]], [2, 4])
        self.assertEqual(_expert_tuples(ef), _expert_tuples(ev))

    # ---------------- conversation frames / TCP reassembly / TLS metadata ----------------

    def test_conversation_frames_fields_and_summaries(self):
        pkts = _dns_pair(rcode=0) + _handshake() + _pad(2)
        p = self._write("conv_frames.pcap", pkts)
        ev = analyzer.analyze_pcap(p)
        self.assertEqual(ev["meta"]["engine"], "scapy")
        convs = ev["conversations"]
        self.assertEqual(len(convs), 4)
        for c in convs:
            self.assertIsInstance(c["frames"], list)
            self.assertTrue(c["frames"])
            self.assertEqual(c["frames_total"], c["packets"])
            self.assertFalse(c["frames_truncated"])
            self.assertEqual(len(c["frames"]), c["frames_total"])
            self.assertEqual([f["frame"] for f in c["frames"]],
                             sorted(f["frame"] for f in c["frames"]))
            for f in c["frames"]:
                self.assertEqual(set(f), {"frame", "ts", "size", "src", "dst", "sport", "dport",
                                          "flags", "payload_len", "summary"})
                self.assertGreater(f["frame"], 0)
                self.assertGreater(f["ts"], 0)
                self.assertGreater(f["size"], 0)
                self.assertIsInstance(f["summary"], str)
                self.assertTrue(f["summary"])

        dns_conv = next(c for c in convs if any(ep.endswith(":53100") for ep in c["endpoints"]))
        self.assertEqual(dns_conv["frames"], [
            {"frame": 1, "ts": round(BASE_TS, 6), "size": len(bytes(pkts[0])),
             "src": "192.168.3.19", "dst": "192.168.3.1", "sport": 53100, "dport": 53,
             "flags": "", "payload_len": len(bytes(pkts[0][UDP].payload)),
             "summary": "DNS query example.com"},
            {"frame": 2, "ts": round(BASE_TS + 0.01, 6), "size": len(bytes(pkts[1])),
             "src": "192.168.3.1", "dst": "192.168.3.19", "sport": 53, "dport": 53100,
             "flags": "", "payload_len": len(bytes(pkts[1][UDP].payload)),
             "summary": "DNS response example.com"},
        ])
        tcp_conv = next(c for c in convs if any(ep.endswith(":50000") for ep in c["endpoints"]))
        self.assertEqual([f["frame"] for f in tcp_conv["frames"]], [3, 4, 5])
        self.assertEqual([f["flags"] for f in tcp_conv["frames"]], ["SYN", "SYN,ACK", "ACK"])
        self.assertEqual([f["summary"] for f in tcp_conv["frames"]],
                         ["TCP SYN", "TCP SYN,ACK", "TCP ACK"])
        self.assertEqual([f["sport"] for f in tcp_conv["frames"]], [50000, 443, 50000])
        self.assertTrue(all(f["payload_len"] == 0 for f in tcp_conv["frames"]))
        pad_conv = next(c for c in convs if any(ep.endswith(":40000") for ep in c["endpoints"]))
        pad = pad_conv["frames"][0]
        self.assertEqual((pad["frame"], pad["flags"], pad["payload_len"], pad["summary"]),
                         (6, "", 3, "UDP (3 bytes)"))

    def test_conversation_frames_cap_100_and_truncation_flag(self):
        self.assertEqual(analyzer.MAX_CONV_FRAMES, 100)
        pkts = [Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=40000, dport=5000)
                / Raw(b"x") for _ in range(120)]
        p = self._write("conv_frames_120.pcap", pkts)
        ev = analyzer.analyze_pcap(p)
        self.assertEqual(len(ev["conversations"]), 1)
        c = ev["conversations"][0]
        self.assertEqual(len(c["frames"]), 100)
        self.assertEqual(c["frames_total"], 120)
        self.assertTrue(c["frames_truncated"])
        self.assertEqual([f["frame"] for f in c["frames"]], list(range(1, 101)))
        self.assertEqual(c["frames"][0]["ts"], round(BASE_TS, 6))
        self.assertEqual(c["frames"][-1]["ts"], round(BASE_TS + 0.99, 6))
        # raw engine builds identical frames/truncation flags
        self.assertEqual(analyzer.analyze_pcap(p, engine="raw")["conversations"],
                         ev["conversations"])
        # exactly at the cap: retained in full, not flagged truncated
        pkts100 = [Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=40000, dport=5000)
                   / Raw(b"y") for _ in range(100)]
        p100 = self._write("conv_frames_100.pcap", pkts100)
        c100 = analyzer.analyze_pcap(p100)["conversations"][0]
        self.assertEqual((len(c100["frames"]), c100["frames_total"], c100["frames_truncated"]),
                         (100, 100, False))

    def test_tcp_stream_reassembly_out_of_order_and_http_request(self):
        part1 = b"GET /index.html HTTP/1.1\r\n"
        part2 = b"Host: example.com\r\n"
        part3 = b"\r\n"
        base = 1001
        pkts = _handshake() + [
            _tcp_data(seq=base, payload=part1),
            _tcp_data(seq=base + len(part1) + len(part2), payload=part3),
            _tcp_data(seq=base + len(part1), payload=part2),
        ]
        p = self._write("tcp_stream_http.pcap", pkts)
        ev = analyzer.analyze_pcap(p)
        full = part1 + part2 + part3
        self.assertEqual(ev["tcp_streams"], [{
            "endpoints": ["192.168.3.19:50000", "93.184.216.34:443"],
            "proto": "tcp",
            "packets": 6,
            "segments": 3,
            "bytes": len(full),
            "retransmissions": 0,
            "out_of_order": 1,
            "gaps": 0,
            "first_payload": r"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n",
            "http_request": "GET /index.html HTTP/1.1",
        }])
        tcp_conv = next(c for c in ev["conversations"] if any(ep.endswith(":50000") for ep in c["endpoints"]))
        self.assertEqual(tcp_conv["stream"], ev["tcp_streams"][0])
        self.assertEqual([f["summary"] for f in tcp_conv["frames"]], [
            "TCP SYN", "TCP SYN,ACK", "TCP ACK",
            "HTTP GET /index.html HTTP/1.1",
            "TCP PSH,ACK data (2 bytes)",
            "TCP PSH,ACK data (19 bytes)",
        ])
        for other in (analyzer.analyze_pcap(p, engine="raw"),
                      analyzer._analyze_fallback(str(p), None, None)):
            self.assertEqual(other["tcp_streams"], ev["tcp_streams"])
            self.assertEqual(other["conversations"], ev["conversations"])

    def test_tcp_stream_retransmissions_overlap_and_gaps(self):
        pkts = _handshake(sport=50002) + [
            _tcp_data(sport=50002, seq=2001, payload=b"HELLO"),   # new [0,5)
            _tcp_data(sport=50002, seq=2006, payload=b" WORLD"),  # new [5,11)
            _tcp_data(sport=50002, seq=2001, payload=b"HELLO"),   # full duplicate
            _tcp_data(sport=50002, seq=2008, payload=b"LO!!!"),   # overlap 4 + 1 new byte
            _tcp_data(sport=50002, seq=2020, payload=b"END"),     # gap [12,19)
            _tcp_data(sport=50002, seq=2020, payload=b"END"),     # full duplicate
        ]
        p = self._write("tcp_stream_retrans.pcap", pkts)
        ev = analyzer.analyze_pcap(p)
        self.assertEqual(ev["tcp_streams"], [{
            "endpoints": ["192.168.3.19:50002", "93.184.216.34:443"],
            "proto": "tcp",
            "packets": 9,
            "segments": 6,
            "bytes": 15,
            "retransmissions": 3,
            "out_of_order": 0,
            "gaps": 1,
            "first_payload": "HELLO WORLD!",  # contiguous prefix stops at the gap
        }])
        self.assertNotIn("http_request", ev["tcp_streams"][0])
        conv = next(c for c in ev["conversations"] if any(ep.endswith(":50002") for ep in c["endpoints"]))
        self.assertEqual(conv["stream"], ev["tcp_streams"][0])
        for other in (analyzer.analyze_pcap(p, engine="raw"),
                      analyzer._analyze_fallback(str(p), None, None)):
            self.assertEqual(other["tcp_streams"], ev["tcp_streams"])

    def test_tcp_stream_out_of_order_fills_gap_and_handshake_only_flow(self):
        pkts = _handshake(sport=49999) + _handshake(sport=50000) + [
            _tcp_data(seq=3001, payload=b"AAAA"),    # [0,4)
            _tcp_data(seq=3011, payload=b"CCCC"),    # [10,14): gap [4,10)
            _tcp_data(seq=3005, payload=b"BBBBBB"),  # late segment fills the gap
        ]
        p = self._write("tcp_stream_ooo_gap.pcap", pkts)
        ev = analyzer.analyze_pcap(p)
        streams = ev["tcp_streams"]
        self.assertEqual(len(streams), 2)
        main = streams[0]
        self.assertEqual(main, {
            "endpoints": ["192.168.3.19:50000", "93.184.216.34:443"],
            "proto": "tcp",
            "packets": 6,
            "segments": 3,
            "bytes": 14,
            "retransmissions": 0,
            "out_of_order": 1,
            "gaps": 0,
            "first_payload": "AAAABBBBBBCCCC",
        })
        # handshake-only TCP flows are still represented, with zero payload metrics
        self.assertEqual(streams[1], {
            "endpoints": ["192.168.3.19:49999", "93.184.216.34:443"],
            "proto": "tcp",
            "packets": 3,
            "segments": 0,
            "bytes": 0,
            "retransmissions": 0,
            "out_of_order": 0,
            "gaps": 0,
            "first_payload": "",
        })
        self.assertNotIn("http_request", streams[1])
        for other in (analyzer.analyze_pcap(p, engine="raw"),
                      analyzer._analyze_fallback(str(p), None, None)):
            self.assertEqual(other["tcp_streams"], streams)

    def test_tcp_streams_sorted_by_bytes_and_capped_at_20(self):
        pkts = []
        for i in range(22):
            sport = 51000 + i
            pkts += _handshake(sport=sport)
            pkts.append(_tcp_data(sport=sport, seq=1001, payload=b"z" * (10 * (i + 1))))
        p = self._write("tcp_streams_top20.pcap", pkts)
        ev = analyzer.analyze_pcap(p)
        streams = ev["tcp_streams"]
        self.assertEqual(len(streams), 20)
        self.assertEqual([s["bytes"] for s in streams], list(range(220, 20, -10)))
        self.assertTrue(all(s["packets"] == 4 and s["segments"] == 1 for s in streams))
        self.assertTrue(all(s["retransmissions"] == 0 and s["out_of_order"] == 0 and s["gaps"] == 0
                            for s in streams))
        self.assertIn("192.168.3.19:51021", streams[0]["endpoints"])
        self.assertIn("192.168.3.19:51002", streams[-1]["endpoints"])
        flat = {ep for s in streams for ep in s["endpoints"]}
        self.assertNotIn("192.168.3.19:51000", flat)
        self.assertNotIn("192.168.3.19:51001", flat)
        self.assertEqual(analyzer.analyze_pcap(p, engine="raw")["tcp_streams"], streams)

    def test_tls_handshake_metadata_client_and_server_hello(self):
        ch_payload = _client_hello_full("meta.example.com", versions=(0x0304, 0x0303),
                                        suites=(0x1301, 0x1302, 0x1303))
        sh_payload = _server_hello_full(suite=0x1302, selected_version=0x0304)
        pkts = _handshake(sport=50000) + [
            _tcp_data(sport=50000, seq=1001, payload=ch_payload),
            _tcp_data(src="93.184.216.34", dst="192.168.3.19", sport=443, dport=50000,
                      seq=5001, ack=1001 + len(ch_payload), payload=sh_payload),
        ] + _pad(2)
        p = self._write("tls_meta_full.pcap", pkts)
        ev = analyzer.analyze_pcap(p)
        tls = ev["tls"]
        self.assertEqual((tls["client_hellos"], tls["server_hellos"]), (1, 1))
        self.assertEqual(tls["sni"], ["meta.example.com"])
        self.assertEqual(tls["handshake_failures"], [])
        self.assertEqual(tls["alerts"], [])
        self.assertEqual(tls["client_versions"], ["TLS 1.3", "TLS 1.2"])
        self.assertEqual(tls["server_versions"], ["TLS 1.3"])
        # ServerHello selected 0x1302 among client offers -> selected suites win.
        self.assertEqual(tls["cipher_suites"], ["0x1302"])
        tcp_conv = next(c for c in ev["conversations"] if any(ep.endswith(":50000") for ep in c["endpoints"]))
        self.assertEqual(tcp_conv["stream"], ev["tcp_streams"][0])
        self.assertEqual([f["summary"] for f in tcp_conv["frames"]][3:],
                         ["TLS ClientHello", "TLS ServerHello"])
        self.assertEqual(ev["tcp_streams"][0]["bytes"], len(ch_payload) + len(sh_payload))
        for other in (analyzer.analyze_pcap(p, engine="raw"),
                      analyzer._analyze_fallback(str(p), None, None)):
            self.assertEqual(other["tls"], tls)
            self.assertEqual(other["tcp_streams"], ev["tcp_streams"])
            self.assertEqual(other["conversations"], ev["conversations"])

    def test_tls_handshake_metadata_legacy_fallbacks(self):
        # ClientHello without supported_versions: legacy 0x0303 -> TLS 1.2; with no
        # ServerHello, cipher_suites falls back to the client-offered suites.
        ch = _client_hello_full("legacy.example.com", versions=None, suites=(0xC02F, 0xC030))
        p1 = self._write("tls_meta_client_only.pcap",
                         _handshake(sport=50000) + [_tcp_data(sport=50000, seq=1001, payload=ch)]
                         + _pad(2))
        ev1 = analyzer.analyze_pcap(p1)
        tls1 = ev1["tls"]
        self.assertEqual(tls1["client_versions"], ["TLS 1.2"])
        self.assertEqual(tls1["server_versions"], [])
        self.assertEqual(tls1["cipher_suites"], ["0xC02F", "0xC030"])
        self.assertEqual(tls1["sni"], ["legacy.example.com"])
        self.assertEqual(tls1["handshake_failures"][0]["reason"], "client_hello_no_server_hello")
        self.assertEqual(analyzer.analyze_pcap(p1, engine="raw")["tls"], tls1)

        # ServerHello without supported_versions: legacy version + selected cipher.
        ch2 = _client_hello_full("tls12.example.com", versions=None, suites=(0xC02F, 0x009C))
        sh2 = _server_hello_full(suite=0xC02F, selected_version=None, legacy_version=0x0303)
        p2 = self._write("tls_meta_legacy_server.pcap",
                         _handshake(sport=50001) + [
                             _tcp_data(sport=50001, seq=1001, payload=ch2),
                             _tcp_data(src="93.184.216.34", dst="192.168.3.19", sport=443,
                                       dport=50001, seq=5001, ack=1001 + len(ch2), payload=sh2),
                         ] + _pad(2))
        ev2 = analyzer.analyze_pcap(p2)
        tls2 = ev2["tls"]
        self.assertEqual(tls2["client_versions"], ["TLS 1.2"])
        self.assertEqual(tls2["server_versions"], ["TLS 1.2"])
        self.assertEqual(tls2["cipher_suites"], ["0xC02F"])
        self.assertEqual(tls2["handshake_failures"], [])
        self.assertEqual(analyzer.analyze_pcap(p2, engine="raw")["tls"], tls2)
        self.assertEqual(analyzer._analyze_fallback(str(p2), None, None)["tls"], tls2)

    def test_tls_metadata_malformed_handshakes_tolerated(self):
        # Mid-stream (no observed SYN) so the existing handshake-failure heuristic
        # stays silent; malformed hellos contribute no metadata but raise nothing.
        bad = [
            b"\x16\x03\x01\x00\x05\x01\x00",                # truncated ClientHello record
            b"\x16\x03\x01\xff\xff\x01" + b"\x00" * 40,     # length far beyond payload
            _server_hello_bytes(),                          # malformed ServerHello body
            b"\x16\x03\x01\x00\x0a\x01\x00\x00\x06\x03\x03",  # short ClientHello body
        ]
        pkts = [_tcp_data(sport=50000, seq=1001 + 1000 * i, payload=payload)
                for i, payload in enumerate(bad)]
        p = self._write("tls_meta_malformed.pcap", pkts)
        ev = analyzer.analyze_pcap(p)
        tls = ev["tls"]
        self.assertEqual(tls["client_versions"], [])
        self.assertEqual(tls["server_versions"], [])
        self.assertEqual(tls["cipher_suites"], [])
        self.assertEqual(tls["handshake_failures"], [])
        ev_raw = analyzer.analyze_pcap(p, engine="raw")
        self.assertEqual(ev_raw["tls"], tls)
        self.assertEqual(ev_raw["tcp_streams"], ev["tcp_streams"])
        self.assertEqual(ev_raw["conversations"], ev["conversations"])

    def test_tls_metadata_empty_without_tls(self):
        p = self._write("no_tls_meta.pcap", _handshake() + _pad(2))
        ev = analyzer.analyze_pcap(p)
        self.assertEqual(ev["tls"]["sni"], [])
        self.assertEqual(ev["tls"]["handshake_failures"], [])
        self.assertEqual(ev["tls"]["client_versions"], [])
        self.assertEqual(ev["tls"]["server_versions"], [])
        self.assertEqual(ev["tls"]["cipher_suites"], [])
        self.assertEqual(ev["tls"]["certificates"], [])
        self.assertEqual(ev["tls"]["certificate_count"], 0)
        self.assertIsNone(ev["tls"]["certificate_expired"])
        self.assertNotIn("decrypted_flows", ev["tls"])
        for other in (analyzer.analyze_pcap(p, engine="raw"),
                      analyzer._analyze_fallback(str(p), None, None)):
            self.assertEqual(other["tls"], ev["tls"])

    def test_new_evidence_fields_engine_parity(self):
        # One capture exercising DNS frame summaries, a truncated conversation frame
        # list, out-of-order/HTTP stream reassembly and TLS handshake metadata.
        parts = b"POST /submit HTTP/1.1\r\nHost: parity.example\r\nContent-Length: 4\r\n\r\nDATA"
        ch_payload = _client_hello_full("parity.example.com", versions=(0x0304, 0x0303),
                                        suites=(0x1301, 0x1302))
        sh_payload = _server_hello_full(suite=0x1302, selected_version=0x0304)
        pkts = _dns_pair(qname="parity.example.com", id=77, sport=53300)
        pkts += [Ether() / IP(src="10.9.9.1", dst="10.9.9.2") / UDP(sport=40000, dport=5000)
                 / Raw(b"x") for _ in range(105)]
        pkts += _handshake(sport=50000) + [
            _tcp_data(seq=1001, payload=parts[:20]),
            _tcp_data(seq=1021, payload=parts[20:]),
        ]
        pkts += _handshake(sport=50001) + [
            _tcp_data(sport=50001, seq=1001, payload=ch_payload),
            _tcp_data(src="93.184.216.34", dst="192.168.3.19", sport=443, dport=50001,
                      seq=5001, ack=1001 + len(ch_payload), payload=sh_payload),
        ]
        p = self._write("new_fields_parity.pcap", pkts)
        ev_scapy = analyzer.analyze_pcap(p, engine="scapy")
        ev_raw = analyzer.analyze_pcap(p, engine="raw")
        ev_fb = analyzer._analyze_fallback(str(p), None, None)
        self.assertEqual((ev_scapy["meta"]["engine"], ev_raw["meta"]["engine"],
                          ev_fb["meta"]["engine"]), ("scapy", "raw", "fallback"))
        for other in (ev_raw, ev_fb):
            for key in ("protocols", "conversations", "tcp_streams", "dns", "tcp", "tls",
                        "icmp", "arp", "experts"):
                self.assertEqual(other[key], ev_scapy[key], key)
        trunc = next(c for c in ev_scapy["conversations"]
                     if any(ep.endswith(":40000") for ep in c["endpoints"]))
        self.assertEqual((len(trunc["frames"]), trunc["frames_total"], trunc["frames_truncated"]),
                         (100, 105, True))
        dns_conv = next(c for c in ev_scapy["conversations"]
                        if any(ep.endswith(":53300") for ep in c["endpoints"]))
        self.assertEqual([f["summary"] for f in dns_conv["frames"]],
                         ["DNS query parity.example.com", "DNS response parity.example.com"])
        http = next(s for s in ev_scapy["tcp_streams"]
                    if any(ep.endswith(":50000") for ep in s["endpoints"]))
        self.assertEqual(http["http_request"], "POST /submit HTTP/1.1")
        self.assertEqual(http["first_payload"],
                         r"POST /submit HTTP/1.1\r\nHost: parity.example\r\nContent-Length: 4\r\n\r\nDATA")
        self.assertEqual(http["bytes"], len(parts))
        self.assertEqual((http["segments"], http["retransmissions"], http["out_of_order"]),
                         (2, 0, 0))
        tls = ev_scapy["tls"]
        self.assertEqual(tls["sni"], ["parity.example.com"])
        self.assertEqual(tls["client_versions"], ["TLS 1.3", "TLS 1.2"])
        self.assertEqual(tls["server_versions"], ["TLS 1.3"])
        self.assertEqual(tls["cipher_suites"], ["0x1302"])
        streams_by_key = {tuple(s["endpoints"]): s for s in ev_scapy["tcp_streams"]}
        for conv in ev_scapy["conversations"]:
            if conv["proto"] == "tcp":
                self.assertEqual(conv["stream"], streams_by_key[tuple(conv["endpoints"])])
            else:
                self.assertNotIn("stream", conv)
        # the server-selected cipher proves parsing came from ServerHello (client offered 0x1301/0x1302)
        self.assertEqual([f["summary"] for f in next(
            c for c in ev_scapy["conversations"] if any(ep.endswith(":50001") for ep in c["endpoints"])
        )["frames"]][3:], ["TLS ClientHello", "TLS ServerHello"])

    @unittest.skipUnless(HAVE_SCAPY and HAVE_CRYPTO_FIXTURES,
                         "scapy and cryptography required for certificate parity fixtures")
    def test_tls_certificate_metadata_scapy_raw_parity(self):
        ca_cert, ca_key, ca_der = _make_x509(
            cn="NetOps Test CA", sans=(), serial=0xCA,
            not_before_offset_days=-100, not_after_offset_days=3000)
        leaf_cert, _leaf_key, leaf_der = _make_x509(
            cn="example.com", sans=("example.com", "10.0.0.1"), serial=0xAB12,
            not_before_offset_days=-5, not_after_offset_days=30,
            ca_key=ca_key, ca_cert=ca_cert)
        ch = _client_hello_full("example.com", versions=None, suites=(0xC02F,))
        sh = _server_hello_full(suite=0xC02F, selected_version=None, legacy_version=0x0303)
        cm = _certificate_record([leaf_der, ca_der], tls13=False)
        pkts = _handshake(sport=50000) + [
            _tcp_data(sport=50000, seq=1001, payload=ch),
            _tcp_data(src="93.184.216.34", dst="192.168.3.19", sport=443, dport=50000,
                      seq=5001, ack=1001 + len(ch), payload=sh),
            _tcp_data(src="93.184.216.34", dst="192.168.3.19", sport=443, dport=50000,
                      seq=5001 + len(sh), ack=1001 + len(ch), payload=cm),
        ] + _pad(2)
        p = self._write("tls_cert_parity.pcap", pkts)
        ev_scapy = analyzer.analyze_pcap(p, engine="scapy")
        ev_raw = analyzer.analyze_pcap(p, engine="raw")
        ev_fb = analyzer._analyze_fallback(str(p), None, None)
        self.assertEqual((ev_scapy["meta"]["engine"], ev_raw["meta"]["engine"],
                          ev_fb["meta"]["engine"]), ("scapy", "raw", "fallback"))
        for other in (ev_raw, ev_fb):
            self.assertEqual(other["tls"], ev_scapy["tls"])
            self.assertEqual(other["conversations"], ev_scapy["conversations"])
            self.assertEqual(other["tcp_streams"], ev_scapy["tcp_streams"])
        tls = ev_scapy["tls"]
        self.assertEqual(tls["client_versions"], ["TLS 1.2"])
        self.assertEqual(tls["server_versions"], ["TLS 1.2"])
        self.assertEqual(tls["cipher_suites"], ["0xC02F"])
        self.assertEqual(tls["certificate_count"], 2)
        self.assertIs(tls["certificate_expired"], False)
        self.assertEqual([c["sha256"] for c in tls["certificates"]],
                         [hashlib.sha256(leaf_der).hexdigest(),
                          hashlib.sha256(ca_der).hexdigest()])
        leaf, ca = tls["certificates"]
        self.assertEqual(leaf["subject"], leaf_cert.subject.rfc4514_string())
        self.assertEqual(leaf["issuer"], ca_cert.subject.rfc4514_string())
        self.assertEqual(leaf["serial"], format(0xAB12, "x"))
        self.assertEqual(leaf["san"], ["example.com", "10.0.0.1"])
        self.assertEqual(leaf["not_before"], leaf_cert.not_valid_before_utc.isoformat())
        self.assertEqual(leaf["not_after"], leaf_cert.not_valid_after_utc.isoformat())
        self.assertIs(leaf["is_expired"], False)
        self.assertEqual(ca["subject"], ca_cert.subject.rfc4514_string())
        self.assertEqual(ca["san"], [])
        conv = next(c for c in ev_scapy["conversations"]
                    if any(ep.endswith(":50000") for ep in c["endpoints"]))
        self.assertEqual(conv["frames"][-1]["summary"], "TLS Certificate")

    @unittest.skipUnless(HAVE_SCAPY and HAVE_CRYPTO_FIXTURES,
                         "scapy and cryptography required for certificate parity fixtures")
    def test_tls13_and_expired_certificate_scapy_raw_parity(self):
        expired_cert, _key, expired_der = _make_x509(
            cn="expired.example", sans=("expired.example",), serial=0xE1,
            not_before_offset_days=-400, not_after_offset_days=-1)
        ch = _client_hello_full("expired.example", versions=(0x0304, 0x0303),
                                suites=(0x1301,))
        sh = _server_hello_full(suite=0x1302, selected_version=0x0304)
        cm = _certificate_record([expired_der], tls13=True, context=b"request-context")
        pkts = _handshake(sport=50001) + [
            _tcp_data(sport=50001, seq=1001, payload=ch),
            _tcp_data(src="93.184.216.34", dst="192.168.3.19", sport=443, dport=50001,
                      seq=5001, ack=1001 + len(ch), payload=sh),
            _tcp_data(src="93.184.216.34", dst="192.168.3.19", sport=443, dport=50001,
                      seq=5001 + len(sh), ack=1001 + len(ch), payload=cm),
        ] + _pad(2)
        p = self._write("tls13_cert_parity.pcap", pkts)
        ev_scapy = analyzer.analyze_pcap(p, engine="scapy")
        ev_raw = analyzer.analyze_pcap(p, engine="raw")
        ev_fb = analyzer._analyze_fallback(str(p), None, None)
        for other in (ev_raw, ev_fb):
            self.assertEqual(other["tls"], ev_scapy["tls"])
        tls = ev_scapy["tls"]
        self.assertEqual(tls["client_versions"], ["TLS 1.3", "TLS 1.2"])
        self.assertEqual(tls["server_versions"], ["TLS 1.3"])
        self.assertEqual(tls["cipher_suites"], ["0x1302"])
        self.assertEqual(tls["certificate_count"], 1)
        self.assertIs(tls["certificate_expired"], True)
        cert = tls["certificates"][0]
        self.assertIs(cert["is_expired"], True)
        self.assertEqual(cert["sha256"], hashlib.sha256(expired_der).hexdigest())
        self.assertEqual(cert["subject"], expired_cert.subject.rfc4514_string())
        self.assertEqual(cert["not_after"], expired_cert.not_valid_after_utc.isoformat())

    @unittest.skipUnless(HAVE_SCAPY and HAVE_CRYPTO_FIXTURES,
                         "scapy and cryptography required for keylog parity fixtures")
    def test_tls_keylog_decryption_scapy_raw_parity(self):
        client_random = bytes(range(32))
        server_random = bytes(range(32, 64))
        master = bytes(range(48, 96))
        key_block = _tls12_key_block(master, client_random, server_random, 16, "sha256")
        client_key, server_key = key_block[:16], key_block[16:32]
        client_iv, server_iv = key_block[32:36], key_block[36:40]
        ch = _client_hello_full("secret.example", versions=None, suites=(0xC02F,),
                                random_bytes=client_random)
        sh = _server_hello_full(suite=0xC02F, selected_version=None,
                                legacy_version=0x0303, random_bytes=server_random)
        ccs = b"\x14\x03\x03\x00\x01\x01"
        finished = b"\x16\x03\x03\x00\x0c" + b"\x00" * 12
        req = b"GET /secret HTTP/1.1\r\nHost: secret.example\r\n\r\n"
        resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
        client_records = [ch, ccs, finished,
                          _tls12_app_record(client_key, client_iv, 3, req, b"\x01" * 8)]
        server_records = [sh, ccs, finished,
                          _tls12_app_record(server_key, server_iv, 3, resp, b"\x02" * 8)]
        pkts = _handshake(sport=50000)
        cseq = 1001
        for record in client_records:
            pkts.append(_tcp_data(sport=50000, seq=cseq, payload=record))
            cseq += len(record)
        sseq = 5001
        for record in server_records:
            pkts.append(_tcp_data(src="93.184.216.34", dst="192.168.3.19", sport=443,
                                  dport=50000, seq=sseq, ack=cseq, payload=record))
            sseq += len(record)
        pkts += _pad(2)
        p = self._write("tls_keylog_parity.pcap", pkts)
        keylog = self.dir / "sslkeylog.txt"
        keylog.write_text(_keylog_text(client_random, master), encoding="utf-8")
        ev_scapy = analyzer.analyze_pcap(p, engine="scapy", tls_keylog=str(keylog))
        ev_raw = analyzer.analyze_pcap(p, engine="raw", tls_keylog=str(keylog))
        ev_fb = analyzer._analyze_fallback(str(p), None, None, tls_keylog=str(keylog))
        self.assertEqual((ev_scapy["meta"]["engine"], ev_raw["meta"]["engine"],
                          ev_fb["meta"]["engine"]), ("scapy", "raw", "fallback"))
        for other in (ev_raw, ev_fb):
            for key in ("protocols", "conversations", "tcp_streams", "dns", "tcp", "tls",
                        "icmp", "arp", "experts"):
                self.assertEqual(other[key], ev_scapy[key], key)
        tls = ev_scapy["tls"]
        endpoints = ["192.168.3.19:50000", "93.184.216.34:443"]
        self.assertIs(tls["keylog_used"], True)
        self.assertEqual(tls["http_requests"], [{
            "endpoints": endpoints, "method": "GET", "path": "/secret",
            "host": "secret.example"}])
        flow = tls["decrypted_flows"][0]
        self.assertEqual(flow["cipher_suite"], "0xC02F")
        self.assertEqual(flow["client_random"], client_random.hex())
        self.assertEqual(flow["decrypted_records"], 2)
        self.assertEqual(flow["decrypted_bytes"], len(req) + len(resp))
        self.assertEqual(flow["plaintext_preview"],
                         r"GET /secret HTTP/1.1\r\nHost: secret.example\r\n\r\n")
        self.assertEqual(flow["decrypted_by"], "user-supplied SSLKEYLOGFILE")
        self.assertIn("SSLKEYLOGFILE", tls["keylog_note"])
        # Without tls_keylog no engine decrypts or adds keylog fields.
        plain_scapy = analyzer.analyze_pcap(p, engine="scapy")["tls"]
        plain_raw = analyzer.analyze_pcap(p, engine="raw")["tls"]
        plain_fb = analyzer._analyze_fallback(str(p), None, None)["tls"]
        self.assertEqual(plain_raw, plain_scapy)
        self.assertEqual(plain_fb, plain_scapy)
        for key in ("decrypted_flows", "http_requests", "keylog_used", "keylog_note"):
            self.assertNotIn(key, plain_scapy)
        self.assertEqual(plain_scapy["client_versions"], ["TLS 1.2"])
        self.assertEqual(plain_scapy["cipher_suites"], ["0xC02F"])


if __name__ == "__main__":
    unittest.main()
