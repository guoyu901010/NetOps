"""Large-pcap performance, raw-fast-path parity and streaming-reader tests.

Covers the engineering milestone "large pcap performance + raw fast path":
auto engine selection for large Ethernet captures, raw/scapy evidence parity,
pcapng timestamp-resolution regressions, streaming iteration (no whole-file
read) and malformed/truncated capture tolerance.
"""
from __future__ import annotations

import builtins
import struct
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from netops.pcap import analyzer, reader

try:
    from scapy.all import (ARP, DNS, DNSQR, DNSRR, Ether, ICMP, IP, PcapReader,
                           Raw, TCP, UDP, wrpcap)
    HAVE_SCAPY = True
except Exception:  # pragma: no cover
    HAVE_SCAPY = False

BASE_TS = 1_700_000_000.0
PERF_PACKETS = 15_000
ETH_HEAD = bytes.fromhex("00112233445566778899aabb") + b"\x08\x00"
PCAP_HEADER = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)


# ---------------------------------------------------------------- raw builders

def _tcp_frame(sport, dport, seq, ack, flags, payload=b"",
               src=(10, 7, 0, 1), dst=(10, 7, 1, 1), window=8192):
    """Hand-built Ethernet/IPv4/TCP frame (valid lengths, zero checksums)."""
    tcp = struct.pack(">HHIIBBHHH", sport, dport, seq, ack, 0x50, flags, window, 0, 0) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0x1234, 0, 64, 6, 0,
                     bytes(src), bytes(dst))
    return ETH_HEAD + ip + tcp


def _write_record(fh, ts, frame):
    sec = int(ts)
    usec = int(round((ts - sec) * 1_000_000))
    if usec >= 1_000_000:
        sec += 1
        usec -= 1_000_000
    fh.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
    fh.write(frame)


def _tcp_cycle(cport):
    """5-packet handshake/data cycle matching the bench mix (54/54/54/94/54 bytes)."""
    return [
        _tcp_frame(cport, 443, 1000, 0, 0x02),                      # SYN
        _tcp_frame(443, cport, 5000, 1001, 0x12,
                   src=(10, 7, 1, 1), dst=(10, 7, 0, 1)),           # SYN-ACK
        _tcp_frame(cport, 443, 1001, 5001, 0x10),                   # ACK
        _tcp_frame(cport, 443, 1001, 5001, 0x18, b"x" * 40),        # PSH+ACK data
        _tcp_frame(443, cport, 5001, 1041, 0x10,
                   src=(10, 7, 1, 1), dst=(10, 7, 0, 1)),           # ACK
    ]


def _write_tcp_mix_pcap(path, packets, base=BASE_TS):
    """Write 'packets' synthetic frames; client ports cycle 40000..40499."""
    written = 0
    flow = 0
    with open(path, "wb") as fh:
        fh.write(PCAP_HEADER)
        while written < packets:
            frames = _tcp_cycle(40000 + flow % 500)
            t0 = base + flow * 0.0005
            for k, frame in enumerate(frames):
                if written >= packets:
                    break
                _write_record(fh, t0 + k * 0.00001, frame)
                written += 1
            flow += 1
    return written


# ------------------------------------------------------------- pcapng builders

def _pad4(data):
    return data + b"\x00" * ((-len(data)) % 4)


def _pcapng_block(btype, body):
    body = _pad4(body)
    blen = 12 + len(body)
    return struct.pack("<II", btype, blen) + body + struct.pack("<I", blen)


def _pcapng_bytes(records, tsresol=None, tsoffset=None, linktypes=(1,)):
    """Craft a pcapng: one IDB per linktype, then EPBs (iface, ts_raw, frame)."""
    out = bytearray()
    out += _pcapng_block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    for lt in linktypes:
        opts = b""
        if tsresol is not None:
            opts += struct.pack("<HH", 9, 1) + bytes([tsresol]) + b"\x00\x00\x00"
        if tsoffset is not None:
            opts += struct.pack("<HHq", 14, 8, tsoffset)
        if opts:
            opts += struct.pack("<HH", 0, 0)
        out += _pcapng_block(1, struct.pack("<HHI", lt, 0, 65535) + opts)
    for iface, ts_raw, raw in records:
        body = (struct.pack("<IIIII", iface, (ts_raw >> 32) & 0xFFFFFFFF,
                            ts_raw & 0xFFFFFFFF, len(raw), len(raw)) + raw)
        out += _pcapng_block(6, body)
    return bytes(out)


def _pcapng_spb_bytes(frame):
    out = bytearray()
    out += _pcapng_block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    out += _pcapng_block(1, struct.pack("<HHI", 1, 0, 65535))
    out += _pcapng_block(3, struct.pack("<I", len(frame)) + frame)
    return bytes(out)


def _pcap_bytes(linktype, frames):
    buf = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype))
    for i, frame in enumerate(frames):
        sec, usec = 1_700_000_000 + i // 1000, (i % 1000) * 1000
        buf += struct.pack("<IIII", sec, usec, len(frame), len(frame)) + frame
    return bytes(buf)


# ------------------------------------------- scapy-built small parity fixture

def _client_hello(sni="tls.example.com"):
    body = b"\x03\x03" + b"\x00" * 32 + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00"
    name = sni.encode()
    sni_entry = b"\x00" + len(name).to_bytes(2, "big") + name
    sni_list = len(sni_entry).to_bytes(2, "big") + sni_entry
    ext = (0).to_bytes(2, "big") + len(sni_list).to_bytes(2, "big") + sni_list
    body += len(ext).to_bytes(2, "big") + ext
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs


def _tcp_pkt(src, dst, sport, dport, flags, seq, ack, payload=b"", window=8192):
    base = Ether() / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags,
                                                 seq=seq, ack=ack, window=window)
    return base / Raw(payload) if payload else base


def _build_small_parity_capture(path):
    """~32-packet capture exercising ARP, DNS, TCP health, TLS, ICMP and mDNS."""
    pkts = []

    def add(pkt, t):
        pkt.time = BASE_TS + t
        pkts.append(pkt)

    # background UDP conversation
    add(Ether() / IP(src="10.9.9.1", dst="10.9.9.2") / UDP(sport=40000, dport=5000) / Raw(b"pad"), 0.0)
    # ARP: answered request+reply, unanswered request x3, and IP-MAC conflict on 10.0.0.2
    req = (Ether(src="00:11:22:33:44:55", dst="ff:ff:ff:ff:ff:ff")
           / ARP(op=1, hwsrc="00:11:22:33:44:55", psrc="10.0.0.1",
                 hwdst="00:00:00:00:00:00", pdst="10.0.0.2"))
    rep = (Ether(src="00:11:22:33:44:66", dst="00:11:22:33:44:55")
           / ARP(op=2, hwsrc="00:11:22:33:44:66", psrc="10.0.0.2",
                 hwdst="00:11:22:33:44:55", pdst="10.0.0.1"))
    unans = (Ether(src="00:11:22:33:44:55", dst="ff:ff:ff:ff:ff:ff")
             / ARP(op=1, hwsrc="00:11:22:33:44:55", psrc="10.0.0.1",
                   hwdst="00:00:00:00:00:00", pdst="10.0.0.99"))
    conflict = (Ether(src="00:11:22:33:44:77", dst="00:11:22:33:44:55")
                / ARP(op=2, hwsrc="00:11:22:33:44:77", psrc="10.0.0.2",
                      hwdst="00:11:22:33:44:55", pdst="10.0.0.1"))
    add(req, 0.01)
    add(rep, 0.02)
    for t in (0.03, 0.04, 0.05):
        add(unans.copy(), t)
    add(conflict, 0.06)

    # DNS: one slow NOERROR (600 ms) and one NXDOMAIN
    q = (Ether() / IP(src="192.168.3.19", dst="192.168.3.1") / UDP(sport=53100, dport=53)
         / DNS(id=7, qr=0, rd=1, qd=DNSQR(qname="slow.example.com")))
    r = (Ether() / IP(src="192.168.3.1", dst="192.168.3.19") / UDP(sport=53, dport=53100)
         / DNS(id=7, qr=1, aa=1, rd=1, ra=1, rcode=0, qd=DNSQR(qname="slow.example.com"),
               an=DNSRR(rrname="slow.example.com", type="A", ttl=60, rdata="93.184.216.34")))
    q2 = (Ether() / IP(src="192.168.3.19", dst="192.168.3.1") / UDP(sport=53101, dport=53)
          / DNS(id=8, qr=0, rd=1, qd=DNSQR(qname="missing.example.com")))
    r2 = (Ether() / IP(src="192.168.3.1", dst="192.168.3.19") / UDP(sport=53, dport=53101)
          / DNS(id=8, qr=1, aa=1, rd=1, ra=1, rcode=3, qd=DNSQR(qname="missing.example.com")))
    add(q, 0.10)
    add(r, 0.70)
    add(q2, 0.80)
    add(r2, 0.82)

    # TCP health flow: slow connect (1000 ms), 4 identical data segments
    # (3 retransmissions), 4 duplicate ACKs and a zero-window advertisement.
    c, s = "192.168.3.19", "93.184.216.34"
    add(_tcp_pkt(c, s, 50000, 443, "S", 1000, 0), 1.00)
    add(_tcp_pkt(s, c, 443, 50000, "SA", 5000, 1001), 2.00)
    add(_tcp_pkt(c, s, 50000, 443, "A", 1001, 5001), 2.01)
    for t in (2.02, 2.03, 2.04, 2.05):
        add(_tcp_pkt(c, s, 50000, 443, "PA", 1001, 5001, b"D" * 60), t)
    for t in (2.10, 2.11, 2.12, 2.13):
        add(_tcp_pkt(c, s, 50000, 443, "A", 1001, 5001), t)
    add(_tcp_pkt(c, s, 50000, 443, "A", 1001, 5001, window=0), 2.20)

    # TLS flow: ClientHello then alert (no ServerHello) -> handshake failure reason alert
    add(_tcp_pkt(c, s, 50001, 443, "S", 1000, 0), 3.00)
    add(_tcp_pkt(s, c, 443, 50001, "SA", 5000, 1001), 3.02)
    add(_tcp_pkt(c, s, 50001, 443, "A", 1001, 5001), 3.03)
    hello = _client_hello("tls.example.com")
    add(_tcp_pkt(c, s, 50001, 443, "PA", 1001, 5001, hello), 3.04)
    add(_tcp_pkt(s, c, 443, 50001, "PA", 5001, 1001 + len(hello),
                 b"\x15\x03\x01\x00\x02\x02\x28"), 3.06)

    # ICMP destination unreachable + echo request
    add(Ether() / IP(src="192.168.3.1", dst="192.168.3.19") / ICMP(type=3, code=1), 4.00)
    add(Ether() / IP(src="192.168.3.19", dst="192.168.3.1") / ICMP(type=8, code=0), 4.01)

    # mDNS on 5353 (counted as mdns, excluded from DNS) and LLMNR on 5355
    add(Ether() / IP(src="192.168.1.10", dst="224.0.0.251") / UDP(sport=5353, dport=5353)
        / DNS(id=0, qr=0, qd=DNSQR(qname="_airplay._tcp.local", qtype="PTR")), 5.00)
    add(Ether() / IP(src="192.168.1.10", dst="224.0.0.252") / UDP(sport=5355, dport=5355)
        / DNS(id=1, qr=0, qd=DNSQR(qname="wpad")), 5.01)

    wrpcap(str(path), pkts)
    return len(pkts)


def _normalized(ev):
    """Evidence with volatile meta keys removed for cross-engine comparison."""
    copy = dict(ev)
    copy["meta"] = {k: v for k, v in ev["meta"].items() if k not in ("ts", "engine")}
    return copy


# ============================================================================
# Performance + auto engine selection
# ============================================================================

@unittest.skipUnless(HAVE_SCAPY, "scapy required for engine parity/perf tests")
class PcapPerfEngineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._td = tempfile.TemporaryDirectory()
        cls.dir = Path(cls._td.name)
        cls.large = cls.dir / "perf-15k.pcap"
        t0 = time.perf_counter()
        _write_tcp_mix_pcap(cls.large, PERF_PACKETS)
        cls.gen_seconds = time.perf_counter() - t0

    @classmethod
    def tearDownClass(cls):
        cls._td.cleanup()

    def test_auto_picks_raw_fast_path_on_large_ethernet_capture(self):
        size = self.large.stat().st_size
        self.assertGreaterEqual(size, analyzer.RAW_AUTO_MIN_BYTES)
        self.assertEqual(size, 24 + PERF_PACKETS * 78)  # 54/54/54/94/54 + record headers

        t0 = time.perf_counter()
        ev = analyzer.analyze_pcap(self.large)
        raw_elapsed = time.perf_counter() - t0
        self.assertEqual(ev["meta"]["engine"], "raw")
        self.assertEqual(ev["meta"]["packets"], PERF_PACKETS)
        self.assertFalse(ev["meta"]["truncated"])
        self.assertEqual(ev["protocols"], {"ipv4": PERF_PACKETS, "tcp": PERF_PACKETS})
        self.assertAlmostEqual(ev["meta"]["duration_s"], 1.49954, places=6)
        # 500 unique flows x 6 cycles: 10 retransmissions and 10 duplicate ACKs per flow
        self.assertEqual(ev["tcp"]["retrans"], 5000)
        self.assertEqual(ev["tcp"]["retrans_rate"], round(5000 / PERF_PACKETS, 4))
        self.assertEqual(ev["tcp"]["dup_ack"], 5000)
        self.assertEqual(ev["tcp"]["zero_window"], 0)
        self.assertEqual(ev["tcp"]["syn_no_reply"], [])
        self.assertEqual([e["code"] for e in ev["experts"]], ["tcp_retrans", "tcp_dup_ack"])
        # first repeats appear in flow #500 (the 500 client ports cycle): frames 2501/2503
        self.assertEqual((ev["experts"][0]["frame"], ev["experts"][1]["frame"]), (2501, 2503))
        self.assertEqual(len(ev["conversations"]), 50)  # top-50 cap
        self.assertLess(raw_elapsed, 8.0, "auto raw path should analyze 15k packets well under 8s")

        # Explicit scapy on the same capture: slower, same evidence (parity + baseline).
        t0 = time.perf_counter()
        ev_scapy = analyzer.analyze_pcap(self.large, engine="scapy")
        scapy_elapsed = time.perf_counter() - t0
        self.assertEqual(ev_scapy["meta"]["engine"], "scapy")
        self.assertEqual(ev_scapy["meta"]["packets"], PERF_PACKETS)
        self.assertEqual(_normalized(ev), _normalized(ev_scapy))
        # Auto (raw) is much faster than scapy on the same file.
        self.assertLess(raw_elapsed, scapy_elapsed,
                        f"raw {raw_elapsed:.3f}s should beat scapy {scapy_elapsed:.3f}s")

    def test_explicit_engines_and_max_packets(self):
        # explicit scapy keeps the historical engine even on a large capture
        ev_s = analyzer.analyze_pcap(self.large, engine="scapy", max_packets=150)
        self.assertEqual(ev_s["meta"]["engine"], "scapy")
        self.assertEqual(ev_s["meta"]["packets"], 150)
        self.assertTrue(ev_s["meta"]["truncated"])
        # explicit raw, and max_packets works there too
        ev_r = analyzer.analyze_pcap(self.large, engine="raw", max_packets=90)
        self.assertEqual(ev_r["meta"]["engine"], "raw")
        self.assertEqual(ev_r["meta"]["packets"], 90)
        self.assertTrue(ev_r["meta"]["truncated"])
        self.assertEqual(ev_r["protocols"].get("tcp"), 90)
        ev_s90 = analyzer.analyze_pcap(self.large, engine="scapy", max_packets=90)
        self.assertEqual(_normalized(ev_r), _normalized(ev_s90))
        # auto honours max_packets through the raw fast path
        ev_a = analyzer.analyze_pcap(self.large, max_packets=60)
        self.assertEqual((ev_a["meta"]["engine"], ev_a["meta"]["packets"],
                          ev_a["meta"]["truncated"]), ("raw", 60, True))
        # engine names are case-insensitive; 'fallback' is a raw alias
        self.assertEqual(analyzer.analyze_pcap(self.large, engine="AUTO", max_packets=55)
                         ["meta"]["engine"], "raw")
        ev_fb = analyzer.analyze_pcap(self.large, engine="Fallback", max_packets=55)
        self.assertEqual((ev_fb["meta"]["engine"], ev_fb["meta"]["packets"]), ("raw", 55))
        self.assertEqual(analyzer.analyze_pcap(self.large, engine=" ScApY ", max_packets=55)
                         ["meta"]["engine"], "scapy")
        with self.assertRaises(ValueError):
            analyzer.analyze_pcap(self.large, engine="bogus")
        with self.assertRaises(FileNotFoundError):
            analyzer.analyze_pcap(self.dir / "missing.pcap")

    def test_small_ethernet_capture_auto_stays_on_scapy(self):
        small = self.dir / "small.pcap"
        _write_tcp_mix_pcap(small, 20)
        self.assertLess(small.stat().st_size, analyzer.RAW_AUTO_MIN_BYTES)
        ev = analyzer.analyze_pcap(small)
        self.assertEqual(ev["meta"]["engine"], "scapy")
        self.assertEqual(ev["meta"]["packets"], 20)
        ev_raw = analyzer.analyze_pcap(small, engine="raw")
        self.assertEqual(ev_raw["meta"]["engine"], "raw")
        self.assertEqual(_normalized(ev), _normalized(ev_raw))


# ============================================================================
# Raw/scapy parity on a hand-built synthetic capture
# ============================================================================

@unittest.skipUnless(HAVE_SCAPY, "scapy required for raw/scapy parity fixtures")
class RawScapyParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._td = tempfile.TemporaryDirectory()
        cls.dir = Path(cls._td.name)
        cls.path = cls.dir / "parity-small.pcap"
        cls.expected_packets = _build_small_parity_capture(cls.path)

    @classmethod
    def tearDownClass(cls):
        cls._td.cleanup()

    def test_small_capture_auto_uses_scapy_and_raw_matches_full_evidence(self):
        self.assertLess(self.path.stat().st_size, analyzer.RAW_AUTO_MIN_BYTES)
        ev_scapy = analyzer.analyze_pcap(self.path)  # auto -> scapy for small captures
        self.assertEqual(ev_scapy["meta"]["engine"], "scapy")
        ev_raw = analyzer.analyze_pcap(self.path, engine="raw")
        self.assertEqual(ev_raw["meta"]["engine"], "raw")
        self.assertEqual(ev_raw["meta"]["packets"], self.expected_packets)
        # full normalized evidence equality: protocols, conversations, dns, tcp,
        # tls, icmp, arp and every expert (code/severity/frame/ts/summary/flow)
        for key in ("protocols", "conversations", "dns", "tcp", "tls", "icmp", "arp", "experts"):
            self.assertEqual(ev_raw[key], ev_scapy[key], key)
        self.assertEqual(_normalized(ev_raw), _normalized(ev_scapy))

        # sanity: the fixture really exercises the features that used to be missing
        proto = ev_raw["protocols"]
        self.assertEqual((proto.get("arp"), proto.get("dns"), proto.get("mdns"),
                          proto.get("tls"), proto.get("icmp"), proto.get("tcp")),
                         (6, 4, 1, 2, 2, 17))
        arp = ev_raw["arp"]
        self.assertEqual((arp["requests"], arp["replies"]), (4, 2))
        self.assertEqual(len(arp["unanswered"]), 1)
        self.assertEqual(arp["unanswered"][0]["ip"], "10.0.0.99")
        self.assertEqual(arp["unanswered"][0]["requests"], 3)
        self.assertEqual(arp["ip_mac_conflicts"],
                         [{"ip": "10.0.0.2", "macs": ["00:11:22:33:44:66", "00:11:22:33:44:77"]}])
        dns = ev_raw["dns"]
        self.assertEqual((dns["query_count"], dns["response_count"], dns["timeouts"]), (2, 2, 0))
        self.assertEqual(dns["rcodes"], {"NOERROR": 1, "NXDOMAIN": 1})
        self.assertEqual(len(dns["slow_queries"]), 1)
        self.assertEqual(dns["slow_queries"][0]["latency_ms"], 600.0)
        tcp = ev_raw["tcp"]
        self.assertEqual((tcp["retrans"], tcp["dup_ack"], tcp["zero_window"]), (3, 5, 1))
        self.assertEqual(len(tcp["slow_connects"]), 1)
        self.assertEqual(tcp["slow_connects"][0]["rtt_ms"], 1000.0)
        self.assertEqual(tcp["syn_no_reply"], [])
        self.assertEqual(ev_raw["tls"]["handshake_failures"][0]["reason"], "alert")
        self.assertEqual(ev_raw["tls"]["sni"], ["tls.example.com"])
        self.assertEqual(ev_raw["icmp"]["by_type_code"], {"3/1": 1, "8/0": 1})
        self.assertEqual(len(ev_raw["icmp"]["unreachable"]), 1)

        codes = [e["code"] for e in ev_raw["experts"]]
        self.assertEqual(codes, [
            "dns_nxdomain", "tls_alert", "tls_handshake_failure", "dns_slow",
            "tcp_slow_connect", "tcp_retrans", "tcp_dup_ack", "tcp_zero_window",
            "arp_no_reply", "arp_ip_mac_conflict",
        ])
        for e in ev_raw["experts"]:
            self.assertGreater(e["frame"], 0, e)
            self.assertGreater(e["ts"], BASE_TS, e)

    def test_target_filter_parity_on_small_capture(self):
        kwargs = {"target": "93.184.216.34:443"}
        ev_scapy = analyzer.analyze_pcap(self.path, engine="scapy", **kwargs)
        ev_raw = analyzer.analyze_pcap(self.path, engine="raw", **kwargs)
        self.assertEqual((ev_raw["meta"]["target"], ev_raw["meta"]["target_ip"]),
                         ("93.184.216.34:443", "93.184.216.34"))
        self.assertEqual(_normalized(ev_raw), _normalized(ev_scapy))
        self.assertTrue(any(c["proto"] == "tcp" for c in ev_raw["conversations"]))
        self.assertFalse(any(c["proto"] == "udp" for c in ev_raw["conversations"]))


# ============================================================================
# pcapng timestamp resolutions, streaming reader, malformed captures
# ============================================================================

class PcapngAndStreamingReaderTests(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.dir = Path(self._td.name)

    def tearDown(self):
        self._td.cleanup()

    @staticmethod
    def _frames():
        return [_tcp_frame(40000, 443, 1000, 0, 0x02),
                _tcp_frame(40000, 443, 1001, 5001, 0x18, b"x" * 40)]

    @unittest.skipUnless(HAVE_SCAPY, "scapy required to validate pcapng timestamp parity")
    def test_pcapng_tsresol_duration_parity_with_scapy(self):
        f1, f2 = self._frames()
        # default if_tsresol (microseconds): regression for the 6x inflated duration
        p_def = self.dir / "default-us.pcapng"
        p_def.write_bytes(_pcapng_bytes([
            (0, 1_700_000_000_000_000, f1),
            (0, 1_700_000_000_000_000 + 8_031_615, f2),
        ]))
        # nanosecond resolution (if_tsresol = 9)
        p_ns = self.dir / "nano-ns.pcapng"
        p_ns.write_bytes(_pcapng_bytes([
            (0, 1_700_000_000_000_000_000, f1),
            (0, 1_700_000_000_000_000_000 + 7_778_002_000, f2),
        ], tsresol=9))
        # binary resolution 2^-10 (if_tsresol = 0x80 | 10), 3.5 s apart
        p_bin = self.dir / "binary.pcapng"
        p_bin.write_bytes(_pcapng_bytes([
            (0, 1_700_000_000 * 1024, f1),
            (0, (1_700_000_000 + 3) * 1024 + 512, f2),
        ], tsresol=0x80 | 10))

        expectations = [(p_def, 8.031615, 1_700_000_000.0, 1_700_000_008.031615),
                        (p_ns, 7.778002, 1_700_000_000.0, 1_700_000_007.778002),
                        (p_bin, 3.5, 1_700_000_000.0, 1_700_000_003.5)]
        for path, duration, first, second in expectations:
            with self.subTest(path.name):
                items = list(reader.iter_packets(path))
                self.assertEqual(len(items), 2)
                self.assertAlmostEqual(items[0][0], first, places=6)
                self.assertAlmostEqual(items[1][0], second, places=6)
                # raw path: forced engine + reader timestamps
                ev_raw = analyzer.analyze_pcap(path, engine="raw")
                ev_scapy = analyzer.analyze_pcap(path, engine="scapy")
                self.assertEqual(ev_raw["meta"]["engine"], "raw")
                self.assertEqual(ev_scapy["meta"]["engine"], "scapy")
                self.assertAlmostEqual(ev_raw["meta"]["duration_s"], duration, places=6)
                self.assertAlmostEqual(ev_scapy["meta"]["duration_s"], duration, places=6)
                self.assertAlmostEqual(ev_raw["meta"]["duration_s"],
                                       ev_scapy["meta"]["duration_s"], places=6)
                # small Ethernet pcapng stays on scapy in auto mode
                self.assertEqual(analyzer.analyze_pcap(path)["meta"]["engine"], "scapy")
                self.assertEqual(_normalized(ev_raw), _normalized(ev_scapy))
                # absolute timestamps agree with scapy
                with PcapReader(str(path)) as rd:
                    scapy_ts = [float(pkt.time) for pkt in rd]
                self.assertEqual(len(scapy_ts), 2)
                for got, want in zip((items[0][0], items[1][0]), scapy_ts):
                    self.assertAlmostEqual(got, want, places=6)

    def test_pcapng_spb_lacks_timestamp_and_tsoffset_is_applied(self):
        f1, _ = self._frames()
        # Simple Packet Block yields ts=None (no timestamp in the block)
        p_spb = self.dir / "spb.pcapng"
        p_spb.write_bytes(_pcapng_spb_bytes(f1))
        items = list(reader.iter_packets(p_spb))
        self.assertEqual(len(items), 1)
        self.assertIsNone(items[0][0])
        self.assertEqual((items[0][1], items[0][2]), (1, f1))
        ev = analyzer.analyze_pcap(p_spb, engine="raw")
        self.assertEqual(ev["meta"]["packets"], 1)
        self.assertEqual(ev["meta"]["duration_s"], 0.0)
        # binary tsresol + if_tsoffset: raw tick (ts - 100) * 1024 -> 1700000000.5
        raw_ts = int((1_700_000_000.5 - 100) * 1024)
        p_off = self.dir / "tsoffset.pcapng"
        p_off.write_bytes(_pcapng_bytes([(0, raw_ts, f1)], tsresol=0x80 | 10, tsoffset=100))
        items = list(reader.iter_packets(p_off))
        self.assertEqual(len(items), 1)
        self.assertAlmostEqual(items[0][0], 1_700_000_000.5, places=6)

    def test_streaming_reader_never_reads_whole_file_or_calls_read_bytes(self):
        # large classic pcap: read incrementally in tiny requests, never read_bytes
        big = self.dir / "big.pcap"
        _write_tcp_mix_pcap(big, 2000)
        size = big.stat().st_size
        log = []
        actual = []
        real_open = builtins.open

        class RecordingFile:
            def __init__(self, fh, log, actual):
                self._fh = fh
                self._log = log
                self._actual = actual

            def read(self, n=-1):
                data = self._fh.read(n)
                self._log.append(n)
                self._actual.append(len(data))
                return data

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                self._fh.close()
                return False

        def fake_open(file, *args, **kwargs):
            fh = real_open(file, *args, **kwargs)
            return RecordingFile(fh, log, actual) if str(file) == str(big) else fh

        def forbidden_read_bytes(self):
            raise AssertionError("iter_packets must not call Path.read_bytes()")

        with mock.patch.object(Path, "read_bytes", forbidden_read_bytes), \
                mock.patch("builtins.open", side_effect=fake_open):
            items = list(reader.iter_packets(big))
        self.assertEqual(len(items), 2000)
        self.assertEqual(log[0], 4)
        self.assertEqual(log[1], 20)  # remainder of the 24-byte pcap global header
        self.assertLessEqual(max(log), 256)  # max frame read = 94 bytes; never whole file
        self.assertGreater(len(log), 4000)  # header + payload read per packet
        self.assertEqual(sum(actual), size)  # every byte consumed exactly once, incrementally

        # pcapng: same guarantee, streamed block by block
        f1, f2 = self._frames()
        pg = self.dir / "stream.pcapng"
        records = [(0, 1_700_000_000_000_000 + i * 1000, f1 if i % 2 else f2) for i in range(40)]
        pg.write_bytes(_pcapng_bytes(records))
        pg_size = pg.stat().st_size
        log2 = []
        actual2 = []

        def fake_open_ng(file, *args, **kwargs):
            fh = real_open(file, *args, **kwargs)
            return RecordingFile(fh, log2, actual2) if str(file) == str(pg) else fh

        with mock.patch.object(Path, "read_bytes", forbidden_read_bytes), \
                mock.patch("builtins.open", side_effect=fake_open_ng):
            items2 = list(reader.iter_packets(pg))
        self.assertEqual(len(items2), 40)
        self.assertLessEqual(max(log2), 256)
        self.assertGreater(len(log2), 100)
        self.assertEqual(sum(actual2), pg_size)

    def test_truncated_and_malformed_captures_are_tolerated(self):
        f1, _ = self._frames()
        # classic pcap truncated in the middle of the last record: no exception
        good = self.dir / "good.pcap"
        _write_tcp_mix_pcap(good, 40)
        data = good.read_bytes()
        for cut in (1, 9, 17, 40, 78):
            p = self.dir / f"trunc-{cut}.pcap"
            p.write_bytes(data[:-cut])
            items = list(reader.iter_packets(p))  # must not raise
            self.assertLessEqual(len(items), 40)
            self.assertGreaterEqual(len(items), 38)
            ev = analyzer.analyze_pcap(p, engine="raw")
            self.assertEqual(ev["meta"]["packets"], len(items))
        # empty / garbage / header-only files yield nothing and do not raise
        for name, blob in (("empty.pcap", b""), ("short.pcap", b"\xd4\xc3"),
                           ("garbage.pcap", b"not a pcap file at all" * 20),
                           ("header-only.pcap", PCAP_HEADER)):
            p = self.dir / name
            p.write_bytes(blob)
            self.assertEqual(list(reader.iter_packets(p)), [], name)
            ev = analyzer.analyze_pcap(p, engine="raw")
            self.assertEqual((ev["meta"]["packets"], ev["meta"]["duration_s"]), (0, 0.0))

        # pcapng truncated at several points: only complete blocks are yielded
        pg = self.dir / "good.pcapng"
        pg.write_bytes(_pcapng_bytes([(0, 1_700_000_000_000_000 + i * 1000, f1) for i in range(6)]))
        pg_data = pg.read_bytes()
        for cut in (1, 4, 12, 37, 80):
            p = self.dir / f"trunc-{cut}.pcapng"
            p.write_bytes(pg_data[:-cut])
            items = list(reader.iter_packets(p))  # must not raise
            self.assertLessEqual(len(items), 6)
            self.assertGreaterEqual(len(items), 4)
        # malformed pcapng: bad block length -> stops quietly
        bad = self.dir / "badlen.pcapng"
        bad.write_bytes(_pcapng_block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
                        + struct.pack("<II", 6, 4) + b"\x00" * 16)
        self.assertEqual(list(reader.iter_packets(bad)), [])

    def test_probe_capture_classifies_formats_and_ethernet_eligibility(self):
        f1, f2 = self._frames()
        pcap = self.dir / "eth.pcap"
        pcap.write_bytes(_pcap_bytes(1, [f1, f2]))
        info = reader.probe_capture(pcap)
        self.assertEqual(info, {"format": "pcap", "linktypes": [1], "ethernet_only": True})

        pg = self.dir / "eth.pcapng"
        pg.write_bytes(_pcapng_bytes([(0, 1, f1)], linktypes=(1, 1)))
        self.assertEqual(reader.probe_capture(pg),
                         {"format": "pcapng", "linktypes": [1, 1], "ethernet_only": True})

        raw_ip = self.dir / "rawip.pcap"
        raw_ip.write_bytes(_pcap_bytes(101, [b"\x45" + b"\x00" * 39]))
        info = reader.probe_capture(raw_ip)
        self.assertEqual((info["format"], info["linktypes"], info["ethernet_only"]),
                         ("pcap", [101], False))

        mixed = self.dir / "mixed.pcapng"
        mixed.write_bytes(_pcapng_bytes([(0, 1, f1)], linktypes=(1, 101)))
        info = reader.probe_capture(mixed)
        self.assertEqual((info["format"], info["linktypes"], info["ethernet_only"]),
                         ("pcapng", [1, 101], False))

        junk = self.dir / "junk.bin"
        junk.write_bytes(b"\x00\x01\x02\x03" * 100)
        self.assertEqual(reader.probe_capture(junk),
                         {"format": "unknown", "linktypes": [], "ethernet_only": False})
        self.assertFalse(reader.probe_capture(self.dir / "missing.pcap")["ethernet_only"])

        # auto eligibility decision: large Ethernet -> raw; non-Ethernet -> scapy
        big = self.dir / "big-eth.pcap"
        _write_tcp_mix_pcap(big, 8000)  # 624,024 bytes > 512 KiB
        self.assertGreaterEqual(big.stat().st_size, analyzer.RAW_AUTO_MIN_BYTES)
        self.assertEqual(analyzer._select_engine(str(big), "auto", big.stat().st_size), "raw")
        # non-Ethernet large pcap: ineligible for the raw Ethernet decoder
        noneth = self.dir / "big-rawip.pcap"
        noneth.write_bytes(_pcap_bytes(101, [b"\x45" + b"\x00" * 59] * 9000))
        self.assertGreaterEqual(noneth.stat().st_size, analyzer.RAW_AUTO_MIN_BYTES)
        self.assertEqual(analyzer._select_engine(str(noneth), "auto", noneth.stat().st_size), "scapy")
        self.assertEqual(analyzer._select_engine(str(big), "scapy", big.stat().st_size), "scapy")
        self.assertEqual(analyzer._select_engine(str(noneth), "raw", noneth.stat().st_size), "raw")


if __name__ == "__main__":
    unittest.main()
