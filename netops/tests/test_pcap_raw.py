"""Raw-engine and shared-helper tests for pcap evidence extensions.

Covers the per-conversation frame list, TCP stream reassembly and TLS
handshake metadata without requiring scapy, plus parser/preview edge cases.
The raw path must produce these fields on its own; cross-engine parity is
additionally exercised in test_pcap_analyzer.py.
"""
from __future__ import annotations

import socket
import struct
import tempfile
import unittest
from pathlib import Path

from netops.pcap import analyzer, streams

BASE_TS = 1_700_000_000.0
ETH_HEAD = bytes.fromhex("00112233445566778899aabb") + b"\x08\x00"


def _ip4(addr):
    return socket.inet_aton(addr)


def _tcp_frame(src, dst, sport, dport, seq, ack, flags, payload=b"", window=8192):
    tcp = struct.pack(">HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
                      0x50, flags & 0xFF, window, 0, 0) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0,
                     _ip4(src), _ip4(dst))
    return ETH_HEAD + ip + tcp


def _udp_frame(src, dst, sport, dport, payload=b""):
    udp = struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0,
                     _ip4(src), _ip4(dst))
    return ETH_HEAD + ip + udp


def _dns_query_wire(qname, ident):
    q = b"".join(bytes([len(p)]) + p.encode() for p in qname.strip(".").split(".")) + b"\x00"
    return struct.pack(">HHHHHH", ident, 0x0100, 1, 0, 0, 0) + q + struct.pack(">HH", 1, 1)


def _client_hello(sni="raw.example", versions=(0x0304, 0x0303), suites=(0x1301, 0x1302)):
    body = b"\x03\x03" + b"\x00" * 32 + b"\x00"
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


def _server_hello(suite=0x1302, selected_version=0x0304, legacy_version=0x0303):
    body = int(legacy_version).to_bytes(2, "big") + b"\x22" * 32 + b"\x00"
    body += int(suite).to_bytes(2, "big") + b"\x00"
    exts = b""
    if selected_version is not None:
        exts += (43).to_bytes(2, "big") + (2).to_bytes(2, "big") + int(selected_version).to_bytes(2, "big")
    body += len(exts).to_bytes(2, "big") + exts
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + len(hs).to_bytes(2, "big") + hs


def _write_pcap(path, frames, base=BASE_TS, step=0.01):
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, frame in enumerate(frames):
            ts = base + i * step
            sec = int(ts)
            usec = int(round((ts - sec) * 1_000_000))
            fh.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
            fh.write(frame)


class StreamHelperTests(unittest.TestCase):
    def test_tcp_flags_text(self):
        self.assertEqual(streams.tcp_flags_text(0x02), "SYN")
        self.assertEqual(streams.tcp_flags_text(0x12), "SYN,ACK")
        self.assertEqual(streams.tcp_flags_text(0x18), "PSH,ACK")
        self.assertEqual(streams.tcp_flags_text(0x11), "FIN,ACK")
        self.assertEqual(streams.tcp_flags_text(0x04), "RST")
        self.assertEqual(streams.tcp_flags_text(0x10), "ACK")
        self.assertEqual(streams.tcp_flags_text(0), "")
        # bits above the classic flag byte (e.g. NS) do not leak into the label
        self.assertEqual(streams.tcp_flags_text(0x102), "SYN")

    def test_safe_preview_escapes_and_caps(self):
        self.assertEqual(streams.safe_preview(b"GET / HTTP/1.1\r\n"), r"GET / HTTP/1.1\r\n")
        self.assertTrue(streams.safe_preview(b"\x16\x03\x01\x00").startswith(r"\x16\x03\x01\x00"))
        self.assertEqual(streams.safe_preview(b"a\\b"), r"a\\b")
        self.assertEqual(streams.safe_preview(b"plain", 3), "pla")
        self.assertEqual(streams.safe_preview(b"", 200), "")
        self.assertEqual(streams.safe_preview(b"abc", 0), "")
        self.assertEqual(streams.safe_preview(b"x" * 500), "x" * 200)
        # 4-char hex escapes are never cut in half: 50 tokens fit exactly in 200 chars.
        self.assertEqual(streams.safe_preview(b"\x00" * 100), r"\x00" * 50)
        self.assertEqual(len(streams.safe_preview(b"\x00" * 51)), 200)
        everything = streams.safe_preview(bytes(range(256)))
        self.assertLessEqual(len(everything), 200)
        self.assertTrue(all(0x20 <= ord(ch) <= 0x7E for ch in everything))
        self.assertTrue(everything.startswith(r"\x00\x01\x02"))

    def test_frame_summaries(self):
        s = streams.summarize_frame
        self.assertEqual(s("tcp", 0x02, b"", 50000, 443), "TCP SYN")
        self.assertEqual(s("tcp", 0x12, b"", 443, 50000), "TCP SYN,ACK")
        self.assertEqual(s("tcp", 0x11, b"", 50000, 443), "TCP FIN,ACK")
        self.assertEqual(s("tcp", 0x10, b"", 50000, 443), "TCP ACK")
        self.assertEqual(s("tcp", 0x18, b"abc", 50000, 443), "TCP PSH,ACK data (3 bytes)")
        self.assertEqual(s("tcp", 0x18, b"GET /x HTTP/1.1\r\n", 50000, 80),
                         "HTTP GET /x HTTP/1.1")
        self.assertEqual(s("tcp", 0x18, _client_hello(), 50000, 443), "TLS ClientHello")
        self.assertEqual(s("tcp", 0x18, _server_hello(), 443, 50000), "TLS ServerHello")
        self.assertEqual(s("tcp", 0x18, b"\x15\x03\x01\x00\x02\x02\x28", 443, 50000),
                         "TLS alert")
        self.assertEqual(s("udp", 0, _dns_query_wire("example.com", 1), 53100, 53),
                         "DNS query example.com")
        self.assertEqual(s("udp", 0, b"abc", 40000, 5000), "UDP (3 bytes)")
        self.assertEqual(s("udp", 0, b"", 40000, 5000), "UDP")
        # DNS-like ports but unparseable payload degrade to the UDP label
        self.assertEqual(s("udp", 0, b"\x00\x01", 53100, 53), "UDP (2 bytes)")

    def test_build_frame_record_fields(self):
        rec = streams.build_frame_record(7, BASE_TS + 0.06, 99, "10.0.0.1", "10.0.0.2",
                                         50000, 443, "tcp", 0x18, b"hello")
        self.assertEqual(rec, {
            "frame": 7, "ts": round(BASE_TS + 0.06, 6), "size": 99,
            "src": "10.0.0.1", "dst": "10.0.0.2", "sport": 50000, "dport": 443,
            "flags": "PSH,ACK", "payload_len": 5,
            "summary": "TCP PSH,ACK data (5 bytes)",
        })
        udp = streams.build_frame_record(8, BASE_TS, 60, "10.0.0.1", "10.0.0.2",
                                         None, None, "udp", 0x02, b"")
        self.assertEqual((udp["flags"], udp["sport"], udp["dport"], udp["payload_len"]),
                         ("", None, None, 0))

    def test_http_request_methods_and_length_caps(self):
        for method in (b"GET", b"POST", b"HEAD", b"PUT", b"DELETE", b"OPTIONS", b"PATCH"):
            payload = method + b" /x HTTP/1.1\r\nHost: h\r\n\r\n"
            item = streams.summarize_tcp_stream(
                ["c:1", "s:2"], 1, "c:1", [("c", 1, "s", 2, 100, payload)])
            self.assertEqual(item["http_request"], method.decode() + " /x HTTP/1.1")
            self.assertEqual(item["first_payload"], streams.safe_preview(payload))
        for payload in (b"TRACE /x HTTP/1.1\r\n", b"GET /x\r\n", b"get /x HTTP/1.1\r\n",
                        b"HTTP/1.1 200 OK\r\n", b"GETTING / HTTP/1.1\r\n"):
            item = streams.summarize_tcp_stream(
                ["c:1", "s:2"], 1, "c:1", [("c", 1, "s", 2, 100, payload)])
            self.assertNotIn("http_request", item, payload)
        # A long request line is previewed at 200 chars; first_payload is capped too.
        long_line = b"GET /" + b"a" * 300 + b" HTTP/1.1\r\n"
        item = streams.summarize_tcp_stream(
            ["c:1", "s:2"], 1, "c:1", [("c", 1, "s", 2, 100, long_line)])
        self.assertTrue(item["http_request"].startswith("GET /aaa"))
        self.assertEqual(len(item["http_request"]), 200)
        self.assertLessEqual(len(item["first_payload"]), 200)
        self.assertEqual(item["bytes"], len(long_line))
        # Binary payloads are escaped and never contain raw control characters.
        bindata = b"\x16\x03\x01" + bytes(range(1, 120))
        item = streams.summarize_tcp_stream(
            ["c:1", "s:2"], 1, "c:1", [("c", 1, "s", 2, 100, bindata)])
        self.assertTrue(item["first_payload"].startswith(r"\x16\x03\x01"))
        self.assertLessEqual(len(item["first_payload"]), 200)
        self.assertTrue(all(0x20 <= ord(ch) <= 0x7E for ch in item["first_payload"]))
        self.assertNotIn("http_request", item)

    def test_reassembly_out_of_order_gap_and_sequence_wrap(self):
        # Arrival 101 -> 111 -> 105 fills the temporary gap; only 105 is out of order.
        item = streams.summarize_tcp_stream(
            ["c:1", "s:2"], 5, "c:1",
            [("c", 1, "s", 2, 101, b"AAAA"),
             ("c", 1, "s", 2, 111, b"CCCC"),
             ("c", 1, "s", 2, 105, b"BBBBBB")])
        self.assertEqual(item, {
            "endpoints": ["c:1", "s:2"], "proto": "tcp", "packets": 5, "segments": 3,
            "bytes": 14, "retransmissions": 0, "out_of_order": 1, "gaps": 0,
            "first_payload": "AAAABBBBBBCCCC",
        })
        # 32-bit sequence wrap: [0xFFFFFFF0, 0x100000000) then [0, 4) are contiguous.
        wrapped = streams.summarize_tcp_stream(
            ["c:1", "s:2"], 2, "c:1",
            [("c", 1, "s", 2, 0xFFFFFFF0, b"ABCDEFGHIJKLMNOP"),
             ("c", 1, "s", 2, 0, b"QRST")])
        self.assertEqual((wrapped["bytes"], wrapped["gaps"], wrapped["out_of_order"],
                          wrapped["retransmissions"], wrapped["first_payload"]),
                         (20, 0, 0, 0, "ABCDEFGHIJKLMNOPQRST"))
        # Persistent hole: bytes beyond the gap are counted, but the preview stops.
        gap = streams.summarize_tcp_stream(
            ["c:1", "s:2"], 2, "c:1",
            [("c", 1, "s", 2, 100, b"aa"), ("c", 1, "s", 2, 200, b"bb")])
        self.assertEqual((gap["bytes"], gap["gaps"], gap["first_payload"]), (4, 1, "aa"))

    def test_reassembly_retransmissions_overlap_and_directions(self):
        # Duplicate + partial overlap (adds one new byte) + duplicate at the end.
        item = streams.summarize_tcp_stream(
            ["c:1", "s:2"], 9, "c:1",
            [("c", 1, "s", 2, 2001, b"HELLO"),
             ("c", 1, "s", 2, 2006, b" WORLD"),
             ("c", 1, "s", 2, 2001, b"HELLO"),
             ("c", 1, "s", 2, 2008, b"LO!!!"),
             ("c", 1, "s", 2, 2020, b"END"),
             ("c", 1, "s", 2, 2020, b"END")])
        self.assertEqual((item["segments"], item["bytes"], item["retransmissions"],
                          item["out_of_order"], item["gaps"], item["first_payload"]),
                         (6, 15, 3, 0, 1, "HELLO WORLD!"))
        # client->server is the primary preview direction even when the server
        # payload arrived first; spaces and CR/LF are previewed readably.
        request = b"GET / HTTP/1.1\r\n\r\n"
        response = b"HTTP/1.1 200 OK\r\n\r\n"
        item = streams.summarize_tcp_stream(
            ["c:1", "s:2"], 2, "c:1",
            [("s", 2, "c", 1, 5000, response), ("c", 1, "s", 2, 1000, request)])
        self.assertEqual(item["http_request"], "GET / HTTP/1.1")
        self.assertEqual(item["first_payload"], r"GET / HTTP/1.1\r\n\r\n")
        self.assertEqual(item["bytes"], len(request) + len(response))
        # Client sent no payload: preview falls back to the other direction.
        banner = streams.summarize_tcp_stream(
            ["c:1", "s:2"], 2, "c:1", [("s", 2, "c", 1, 5000, b"220 ready\r\n")])
        self.assertEqual(banner["first_payload"], r"220 ready\r\n")
        self.assertEqual(banner["bytes"], 11)
        self.assertNotIn("http_request", banner)
        # No SYN/client observed: earliest arriving payload direction is previewed.
        mids = streams.summarize_tcp_stream(
            ["c:1", "s:2"], 2, None,
            [("s", 2, "c", 1, 5000, b"BANNER"), ("c", 1, "s", 2, 1000, request)])
        self.assertEqual(mids["first_payload"], "BANNER")
        self.assertNotIn("http_request", mids)
        # Empty payload list (handshake-only flow).
        empty = streams.summarize_tcp_stream(["c:1", "s:2"], 3, "c:1", [])
        self.assertEqual(empty, {
            "endpoints": ["c:1", "s:2"], "proto": "tcp", "packets": 3, "segments": 0,
            "bytes": 0, "retransmissions": 0, "out_of_order": 0, "gaps": 0,
            "first_payload": "",
        })

    def test_tls_metadata_parser_units(self):
        ch = _client_hello("tls.example.com", versions=(0x0304, 0x0303),
                           suites=(0x1301, 0x1302, 0xC02F))
        self.assertEqual(streams.parse_tls_client_hello(ch), {
            "versions": ["TLS 1.3", "TLS 1.2"],
            "cipher_suites": ["0x1301", "0x1302", "0xC02F"],
        })
        legacy = _client_hello("legacy.example.com", versions=None, suites=(0x002F,))
        self.assertEqual(streams.parse_tls_client_hello(legacy), {
            "versions": ["TLS 1.2"], "cipher_suites": ["0x002F"]})
        sh = _server_hello(suite=0x1302, selected_version=0x0304, legacy_version=0x0303)
        self.assertEqual(streams.parse_tls_server_hello(sh), {
            "versions": ["TLS 1.3"], "cipher_suites": ["0x1302"]})
        sh12 = _server_hello(suite=0xC030, selected_version=None, legacy_version=0x0303)
        self.assertEqual(streams.parse_tls_server_hello(sh12), {
            "versions": ["TLS 1.2"], "cipher_suites": ["0xC030"]})
        # wrong handshake type / garbage / truncated records never raise
        self.assertIsNone(streams.parse_tls_client_hello(sh))
        self.assertIsNone(streams.parse_tls_server_hello(ch))
        for payload in (b"", b"\x16", b"\x16\x03\x01", b"garbage", b"\x15\x03\x01\x00\x02\x02\x28"):
            self.assertIsNone(streams.parse_tls_client_hello(payload))
            self.assertIsNone(streams.parse_tls_server_hello(payload))
        for cut in range(len(ch)):
            streams.parse_tls_client_hello(ch[:cut])
        for cut in range(len(sh)):
            streams.parse_tls_server_hello(sh[:cut])
        # aggregator: first-seen order, dedupe, server-selected suite preferred,
        # otherwise client proposals; fields() returns copies.
        meta = streams.TlsHandshakeMetadata()
        meta.add_client_hello(ch)
        meta.add_client_hello(ch)
        self.assertEqual(meta.client_versions, ["TLS 1.3", "TLS 1.2"])
        self.assertEqual(meta.server_versions, [])
        self.assertEqual(meta.cipher_suites, ["0x1301", "0x1302", "0xC02F"])
        meta.add_server_hello(sh)
        self.assertEqual(meta.server_versions, ["TLS 1.3"])
        self.assertEqual(meta.cipher_suites, ["0x1302"])
        fields = meta.fields()
        self.assertEqual(fields, {"client_versions": ["TLS 1.3", "TLS 1.2"],
                                  "server_versions": ["TLS 1.3"],
                                  "cipher_suites": ["0x1302"]})
        fields["cipher_suites"].append("0xDEAD")
        self.assertEqual(meta.cipher_suites, ["0x1302"])

    def test_tls_metadata_caps_hostile_lists(self):
        many_suites = tuple(1 + i for i in range(150))
        many_versions = tuple(0x0300 + (i % 8) for i in range(20))
        ch = _client_hello("caps.example", versions=many_versions, suites=many_suites)
        parsed = streams.parse_tls_client_hello(ch)
        self.assertEqual(len(parsed["cipher_suites"]), streams.MAX_TLS_CIPHER_SUITES)
        self.assertLessEqual(len(parsed["versions"]), streams.MAX_TLS_VERSIONS)
        meta = streams.TlsHandshakeMetadata()
        meta.add_client_hello(ch)
        self.assertEqual(len(meta.cipher_suites), streams.MAX_TLS_CIPHER_SUITES)
        self.assertLessEqual(len(meta.client_versions), streams.MAX_TLS_VERSIONS)


class RawEngineNewFieldsTests(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.dir = Path(self._td.name)

    def tearDown(self):
        self._td.cleanup()

    def test_raw_engine_frames_streams_and_tls_metadata_without_scapy(self):
        dns_payload = _dns_query_wire("example.com", 1)
        dns_frame = _udp_frame("192.168.3.19", "192.168.3.1", 53100, 53, dns_payload)
        head = b"GET /raw HTTP/1.1\r\n"
        tail = b"Host: raw.example\r\n\r\n"
        http_payload = head + tail
        ch = _client_hello("raw.example")
        sh = _server_hello(suite=0x1302, selected_version=0x0304)
        frames = [
            dns_frame,  # frame 1
            _tcp_frame("192.168.3.19", "93.184.216.34", 50000, 443, 1000, 0, 0x02),
            _tcp_frame("93.184.216.34", "192.168.3.19", 443, 50000, 5000, 1001, 0x12),
            _tcp_frame("192.168.3.19", "93.184.216.34", 50000, 443, 1001, 5001, 0x10),
            _tcp_frame("192.168.3.19", "93.184.216.34", 50000, 443, 1001 + len(head),
                       5001, 0x18, tail),
            _tcp_frame("192.168.3.19", "93.184.216.34", 50000, 443, 1001, 5001, 0x18, head),
            _tcp_frame("192.168.3.19", "93.184.216.34", 50001, 443, 1000, 0, 0x02),
            _tcp_frame("93.184.216.34", "192.168.3.19", 443, 50001, 5000, 1001, 0x12),
            _tcp_frame("192.168.3.19", "93.184.216.34", 50001, 443, 1001, 5001, 0x10),
            _tcp_frame("192.168.3.19", "93.184.216.34", 50001, 443, 1001, 5001, 0x18, ch),
            _tcp_frame("93.184.216.34", "192.168.3.19", 443, 50001, 5001,
                       1001 + len(ch), 0x18, sh),
        ]
        path = self.dir / "raw_new_fields.pcap"
        _write_pcap(path, frames)

        ev = analyzer.analyze_pcap(str(path), engine="raw")
        self.assertEqual((ev["meta"]["engine"], ev["meta"]["packets"]), ("raw", 11))

        udp_conv = next(c for c in ev["conversations"] if c["proto"] == "udp")
        self.assertEqual(udp_conv["frames"], [{
            "frame": 1, "ts": round(BASE_TS, 6), "size": len(dns_frame),
            "src": "192.168.3.19", "dst": "192.168.3.1", "sport": 53100, "dport": 53,
            "flags": "", "payload_len": len(dns_payload), "summary": "DNS query example.com",
        }])
        self.assertEqual((udp_conv["frames_total"], udp_conv["frames_truncated"]), (1, False))

        http_conv = next(c for c in ev["conversations"]
                         if any(ep.endswith(":50000") for ep in c["endpoints"]))
        self.assertEqual([f["frame"] for f in http_conv["frames"]], [2, 3, 4, 5, 6])
        self.assertEqual([f["flags"] for f in http_conv["frames"]],
                         ["SYN", "SYN,ACK", "ACK", "PSH,ACK", "PSH,ACK"])
        self.assertEqual([f["summary"] for f in http_conv["frames"]][:3],
                         ["TCP SYN", "TCP SYN,ACK", "TCP ACK"])
        self.assertEqual([f["payload_len"] for f in http_conv["frames"]], [0, 0, 0, len(tail), len(head)])
        self.assertEqual((http_conv["frames_total"], http_conv["frames_truncated"]), (5, False))

        tls_conv = next(c for c in ev["conversations"]
                        if any(ep.endswith(":50001") for ep in c["endpoints"]))
        self.assertEqual([f["summary"] for f in tls_conv["frames"]][3:],
                         ["TLS ClientHello", "TLS ServerHello"])

        self.assertEqual(len(ev["tcp_streams"]), 2)
        http_stream = next(s for s in ev["tcp_streams"]
                           if any(ep.endswith(":50000") for ep in s["endpoints"]))
        self.assertEqual(http_stream, {
            "endpoints": ["192.168.3.19:50000", "93.184.216.34:443"],
            "proto": "tcp", "packets": 5, "segments": 2, "bytes": len(http_payload),
            "retransmissions": 0, "out_of_order": 1, "gaps": 0,
            "first_payload": r"GET /raw HTTP/1.1\r\nHost: raw.example\r\n\r\n",
            "http_request": "GET /raw HTTP/1.1",
        })
        self.assertEqual(http_conv["stream"], http_stream)
        tls_stream = next(s for s in ev["tcp_streams"]
                          if any(ep.endswith(":50001") for ep in s["endpoints"]))
        self.assertEqual((tls_stream["packets"], tls_stream["segments"],
                          tls_stream["bytes"], tls_stream["retransmissions"],
                          tls_stream["out_of_order"], tls_stream["gaps"]),
                         (5, 2, len(ch) + len(sh), 0, 0, 0))
        self.assertEqual(tls_stream["first_payload"], streams.safe_preview(ch))
        self.assertNotIn("http_request", tls_stream)
        self.assertEqual(tls_conv["stream"], tls_stream)
        self.assertNotIn("stream", udp_conv)
        # byte order: the TLS flow carries more payload than the HTTP flow
        self.assertEqual(ev["tcp_streams"][0]["endpoints"], tls_stream["endpoints"])

        tls = ev["tls"]
        self.assertEqual((tls["client_hellos"], tls["server_hellos"]), (1, 1))
        self.assertEqual(tls["sni"], ["raw.example"])
        self.assertEqual(tls["client_versions"], ["TLS 1.3", "TLS 1.2"])
        self.assertEqual(tls["server_versions"], ["TLS 1.3"])
        self.assertEqual(tls["cipher_suites"], ["0x1302"])
        self.assertEqual(tls["handshake_failures"], [])

    def test_raw_engine_frame_cap_and_truncation(self):
        frames = [_udp_frame("10.0.0.1", "10.0.0.2", 40000, 5000, b"x") for _ in range(101)]
        path = self.dir / "raw_cap.pcap"
        _write_pcap(path, frames)
        ev = analyzer.analyze_pcap(str(path), engine="raw")
        self.assertEqual(len(ev["conversations"]), 1)
        conv = ev["conversations"][0]
        self.assertEqual(len(conv["frames"]), analyzer.MAX_CONV_FRAMES)
        self.assertEqual(conv["frames_total"], 101)
        self.assertTrue(conv["frames_truncated"])
        self.assertEqual(conv["frames"][0]["frame"], 1)
        self.assertEqual(conv["frames"][-1]["frame"], 100)
        self.assertEqual(conv["frames"][-1]["ts"], round(BASE_TS + 0.99, 6))


if __name__ == "__main__":
    unittest.main()
