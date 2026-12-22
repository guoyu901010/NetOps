"""Raw-engine and shared-helper tests for pcap evidence extensions.

Covers the per-conversation frame list, TCP stream reassembly and TLS
handshake metadata without requiring scapy, plus parser/preview edge cases.
The raw path must produce these fields on its own; cross-engine parity is
additionally exercised in test_pcap_analyzer.py.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import hmac
import ipaddress
import socket
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from netops.pcap import analyzer, streams

try:
    from cryptography import x509 as _x509
    from cryptography.hazmat.primitives import hashes as _hashes
    from cryptography.hazmat.primitives import serialization as _serialization
    from cryptography.hazmat.primitives.asymmetric import rsa as _rsa
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM
    from cryptography.x509.oid import NameOID as _NameOID
    HAVE_CRYPTO = True
except Exception:  # pragma: no cover - cryptography is a declared test dependency
    HAVE_CRYPTO = False
    _AESGCM = None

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


def _client_hello(sni="raw.example", versions=(0x0304, 0x0303), suites=(0x1301, 0x1302),
                  random_bytes=None):
    body = b"\x03\x03" + (bytes(random_bytes) if random_bytes is not None else b"\x00" * 32) + b"\x00"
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


def _server_hello(suite=0x1302, selected_version=0x0304, legacy_version=0x0303,
                  random_bytes=None):
    body = (int(legacy_version).to_bytes(2, "big")
            + (bytes(random_bytes) if random_bytes is not None else b"\x22" * 32) + b"\x00")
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


def _tls_capture_frames(sport, client_records, server_records,
                        client="192.168.3.19", server="93.184.216.34",
                        split_records=False):
    """Build a full TCP handshake + TLS record segments as raw Ethernet frames.

    With split_records=True the last record of each direction is split across
    two TCP segments (reassembly must join it before record parsing).
    """
    frames = [
        _tcp_frame(client, server, sport, 443, 1000, 0, 0x02),
        _tcp_frame(server, client, 443, sport, 5000, 1001, 0x12),
        _tcp_frame(client, server, sport, 443, 1001, 5001, 0x10),
    ]
    cseq = 1001
    for index, record in enumerate(client_records):
        chunks = [record]
        if split_records and index == len(client_records) - 1 and len(record) > 20:
            chunks = [record[:11], record[11:]]
        for chunk in chunks:
            frames.append(_tcp_frame(client, server, sport, 443, cseq, 5001, 0x18, chunk))
            cseq += len(chunk)
    sseq = 5001
    for index, record in enumerate(server_records):
        chunks = [record]
        if split_records and index == len(server_records) - 1 and len(record) > 20:
            chunks = [record[:13], record[13:]]
        for chunk in chunks:
            frames.append(_tcp_frame(server, client, 443, sport, sseq, cseq, 0x18, chunk))
            sseq += len(chunk)
    return frames


def _certificate_record(ders, tls13=False, context=b"", entry_extensions=True):
    """Build a TLS Certificate handshake record (TLS 1.2 or TLS 1.3 layout)."""
    entries = b""
    for der in ders:
        entry = len(der).to_bytes(3, "big") + der
        if tls13:
            ext = b"\x00\x10\x00\x02\x12\x34" if entry_extensions else b""
            entry += len(ext).to_bytes(2, "big") + ext
        entries += entry
    if tls13:
        body = bytes([len(context)]) + context + len(entries).to_bytes(3, "big") + entries
    else:
        body = len(entries).to_bytes(3, "big") + entries
    hs = b"\x0b" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + len(hs).to_bytes(2, "big") + hs


def _make_x509(cn="example.com", sans=("example.com",), serial=0x1234,
               not_before_offset_days=-30, not_after_offset_days=365,
               ca_key=None, ca_cert=None):
    """Self-signed or CA-signed test certificate with validity around BASE_TS.

    Returns (certificate, private_key, der_bytes).
    """
    key = _rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = _dt.datetime.fromtimestamp(BASE_TS, tz=_dt.timezone.utc)
    subject = _x509.Name([
        _x509.NameAttribute(_NameOID.COMMON_NAME, cn),
        _x509.NameAttribute(_NameOID.ORGANIZATION_NAME, "NetOps Test"),
    ])
    if ca_cert is not None:
        issuer = ca_cert.subject
        signing_key = ca_key
    else:
        issuer = subject
        signing_key = key
    builder = (_x509.CertificateBuilder()
               .subject_name(subject).issuer_name(issuer)
               .public_key(key.public_key()).serial_number(int(serial))
               .not_valid_before(now + _dt.timedelta(days=not_before_offset_days))
               .not_valid_after(now + _dt.timedelta(days=not_after_offset_days)))
    if sans:
        names = []
        for value in sans:
            try:
                names.append(_x509.IPAddress(ipaddress.ip_address(value)))
            except ValueError:
                names.append(_x509.DNSName(value))
        builder = builder.add_extension(_x509.SubjectAlternativeName(names), critical=False)
    cert = builder.sign(signing_key, _hashes.SHA256())
    return cert, key, cert.public_bytes(_serialization.Encoding.DER)


def _tls12_p_hash(secret, seed, length, digestmod=hashlib.sha256):
    out = b""
    a = seed
    while len(out) < length:
        a = hmac.new(secret, a, digestmod).digest()
        out += hmac.new(secret, a + seed, digestmod).digest()
    return out[:length]


def _tls12_key_block(master, client_random, server_random, key_len, hash_name="sha256"):
    digestmod = hashlib.sha384 if hash_name == "sha384" else hashlib.sha256
    return _tls12_p_hash(master, b"key expansion" + server_random + client_random,
                         2 * key_len + 8, digestmod)


def _tls12_app_record(key, fixed_iv, seq, plaintext, explicit):
    """Independently encrypt one TLS 1.2 AES-GCM application_data record."""
    aad = (seq.to_bytes(8, "big") + b"\x17" + b"\x03\x03"
           + len(plaintext).to_bytes(2, "big"))
    ciphertext = _AESGCM(key).encrypt(fixed_iv + explicit, plaintext, aad)
    fragment = explicit + ciphertext
    return b"\x17\x03\x03" + len(fragment).to_bytes(2, "big") + fragment


def _keylog_text(client_random, master):
    return ("# Netscape HTTP Cookie File style comment should be ignored\n"
            "\n"
            "CLIENT_RANDOM " + client_random.hex() + " " + master.hex() + "\n"
            "SERVER_HANDSHAKE_TRAFFIC_SECRET " + client_random.hex() + " " + master.hex() + "\n")


def _build_tls12_keylog_capture(path, suite=0xC02F, client_plain=None, server_plain=None,
                                client_random=None, server_random=None, master=None,
                                split_records=False):
    """Write a synthetic TLS 1.2 AES-GCM capture; returns key material dict."""
    client_random = client_random or bytes(range(32))
    server_random = server_random or bytes(range(32, 64))
    master = master or bytes(range(48, 96))
    if client_plain is None:
        client_plain = b"GET /secret HTTP/1.1\r\nHost: secret.example\r\n\r\n"
    if server_plain is None:
        server_plain = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    if suite == 0xC030:
        key_len, hash_name = 32, "sha384"
    elif suite == 0xC02F:
        key_len, hash_name = 16, "sha256"
    else:
        key_len, hash_name = 16, "sha256"
    key_block = _tls12_key_block(master, client_random, server_random, key_len, hash_name)
    client_key = key_block[:key_len]
    server_key = key_block[key_len:2 * key_len]
    client_iv = key_block[2 * key_len:2 * key_len + 4]
    server_iv = key_block[2 * key_len + 4:2 * key_len + 8]
    ch = _client_hello("secret.example", versions=None, suites=(suite,),
                       random_bytes=client_random)
    sh = _server_hello(suite=suite, selected_version=None, legacy_version=0x0303,
                       random_bytes=server_random)
    ccs = b"\x14\x03\x03\x00\x01\x01"
    finished = b"\x16\x03\x03\x00\x0c" + b"\x00" * 12
    client_records = [
        ch, ccs, finished,
        _tls12_app_record(client_key, client_iv, 3, client_plain,
                          b"\x01\x02\x03\x04\x05\x06\x07\x08"),
    ]
    server_records = [
        sh, ccs, finished,
        _tls12_app_record(server_key, server_iv, 3, server_plain,
                          b"\x11\x12\x13\x14\x15\x16\x17\x18"),
    ]
    frames = _tls_capture_frames(50000, client_records, server_records,
                                 split_records=split_records)
    _write_pcap(path, frames)
    return {"client_random": client_random, "server_random": server_random, "master": master,
            "client_plain": client_plain, "server_plain": server_plain}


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


class TlsCertificateAndKeylogTests(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.dir = Path(self._td.name)

    def tearDown(self):
        self._td.cleanup()

    def test_certificate_message_extractors(self):
        fake1 = b"\x30\x82\x00\x05" + b"ABCDE"
        fake2 = b"\x30\x81\x04" + b"1234"
        msg12 = _certificate_record([fake1, fake2], tls13=False)
        self.assertEqual(streams.parse_tls_certificate_message(msg12), [fake1, fake2])
        self.assertEqual(streams.parse_tls_certificate_message(msg12, 0x0303), [fake1, fake2])
        msg13 = _certificate_record([fake1, fake2], tls13=True, context=b"ctx-123")
        self.assertEqual(streams.parse_tls_certificate_message(msg13, 0x0304), [fake1, fake2])
        # without a known version both layouts are tried and the DER-looking one wins
        self.assertEqual(streams.parse_tls_certificate_message(msg13), [fake1, fake2])
        self.assertEqual(streams.parse_tls_certificate_message(msg12), [fake1, fake2])
        # non-empty TLS 1.3 certificate_request_context is skipped; per-entry extensions too
        msg13b = _certificate_record([fake1], tls13=True, context=b"\x00\xff" * 8)
        self.assertEqual(streams.parse_tls_certificate_message(msg13b, 0x0304), [fake1])
        # malformed / wrong handshake type / truncated records never raise
        self.assertEqual(streams.parse_tls_certificate_message(b""), [])
        self.assertEqual(streams.parse_tls_certificate_message(_client_hello()), [])
        self.assertEqual(streams.parse_tls_certificate_message(b"\x16\x03\x03\x00\x05\x0b\x00\x00"), [])
        truncated = _certificate_record([fake1, fake2])[:16]
        self.assertIsInstance(streams.parse_tls_certificate_message(truncated), list)

    def test_http_requests_plaintext_parser(self):
        plain = (b"GET /a HTTP/1.1\r\nHost: a.example\r\n\r\n"
                 b"POST /b?x=1 HTTP/1.1\r\nHost: b.example\r\nContent-Length: 4\r\n\r\nDATA"
                 b"HEAD /c HTTP/1.0\r\nHost: c.example\r\n\r\n")
        expected = [
            {"method": "GET", "path": "/a", "host": "a.example"},
            {"method": "POST", "path": "/b?x=1", "host": "b.example"},
            {"method": "HEAD", "path": "/c", "host": "c.example"},
        ]
        self.assertEqual(streams._parse_http_requests_plaintext(plain), expected)
        self.assertEqual(streams._parse_http_requests_plaintext(plain, limit=1), expected[:1])
        self.assertEqual(streams._parse_http_requests_plaintext(b"not http at all"), [])
        self.assertEqual(streams._parse_http_requests_plaintext(b""), [])

    def test_load_tls_keylog_parser(self):
        client_random = bytes(range(32))
        master = bytes(range(48))
        path = self.dir / "keylog.txt"
        path.write_text(
            "# comment\n\n"
            "CLIENT_RANDOM " + client_random.hex() + " " + master.hex() + "\n"
            "SERVER_HANDSHAKE_TRAFFIC_SECRET " + client_random.hex() + " " + master.hex() + "\n"
            "CLIENT_RANDOM zz " + master.hex() + "\n"
            "CLIENT_RANDOM " + client_random.hex() + " 1234\n"
            "  client_random " + client_random.hex().upper() + " " + master.hex().upper() + "  \n",
            encoding="utf-8")
        self.assertEqual(streams.load_tls_keylog(path), {client_random.hex(): master})
        self.assertEqual(streams.load_tls_keylog(str(path)), {client_random.hex(): master})
        self.assertEqual(streams.load_tls_keylog(self.dir / "missing.txt"), {})
        self.assertEqual(streams.load_tls_keylog(""), {})

    @unittest.skipUnless(HAVE_CRYPTO, "cryptography required for certificate fixtures")
    def test_tls12_certificate_chain_metadata_end_to_end(self):
        ca_cert, ca_key, ca_der = _make_x509(
            cn="NetOps Test CA", sans=(), serial=0xCA,
            not_before_offset_days=-100, not_after_offset_days=3000)
        leaf_cert, _leaf_key, leaf_der = _make_x509(
            cn="example.com", sans=("example.com", "www.example.com", "10.0.0.1"),
            serial=0x1234ABCD, not_before_offset_days=-30, not_after_offset_days=365,
            ca_key=ca_key, ca_cert=ca_cert)
        ch = _client_hello("example.com", versions=None, suites=(0xC02F,))
        sh = _server_hello(suite=0xC02F, selected_version=None, legacy_version=0x0303)
        cm = _certificate_record([leaf_der, ca_der], tls13=False)
        path = self.dir / "tls12-cert-chain.pcap"
        _write_pcap(path, _tls_capture_frames(50000, [ch], [sh, cm]))

        ev = analyzer.analyze_pcap(str(path), engine="raw")
        tls = ev["tls"]
        self.assertEqual(tls["client_versions"], ["TLS 1.2"])
        self.assertEqual(tls["server_versions"], ["TLS 1.2"])
        self.assertEqual(tls["cipher_suites"], ["0xC02F"])
        self.assertEqual(tls["certificate_count"], 2)
        self.assertIs(tls["certificate_expired"], False)
        certs = tls["certificates"]
        self.assertEqual(len(certs), 2)
        leaf, ca = certs
        self.assertEqual(leaf["subject"], leaf_cert.subject.rfc4514_string())
        self.assertIn("CN=example.com", leaf["subject"])
        self.assertEqual(leaf["issuer"], ca_cert.subject.rfc4514_string())
        self.assertNotEqual(leaf["subject"], leaf["issuer"])
        self.assertEqual(leaf["not_before"], leaf_cert.not_valid_before_utc.isoformat())
        self.assertEqual(leaf["not_after"], leaf_cert.not_valid_after_utc.isoformat())
        self.assertEqual(leaf["serial"], format(0x1234ABCD, "x"))
        self.assertEqual(leaf["sha256"], hashlib.sha256(leaf_der).hexdigest())
        self.assertEqual(leaf["san"], ["example.com", "www.example.com", "10.0.0.1"])
        self.assertIs(leaf["is_expired"], False)
        self.assertEqual(ca["subject"], ca_cert.subject.rfc4514_string())
        self.assertEqual(ca["issuer"], ca_cert.subject.rfc4514_string())
        self.assertEqual(ca["sha256"], hashlib.sha256(ca_der).hexdigest())
        self.assertEqual(ca["serial"], format(0xCA, "x"))
        self.assertEqual(ca["san"], [])
        # leaf first, then the issuing CA
        self.assertEqual(ev["conversations"][0]["frames"][-1]["summary"], "TLS Certificate")
        self.assertNotIn("decrypted_flows", tls)
        self.assertNotIn("http_requests", tls)
        self.assertNotIn("keylog_used", tls)

    @unittest.skipUnless(HAVE_CRYPTO, "cryptography required for certificate fixtures")
    def test_certificate_expiry_uses_capture_time_and_tls13_layout(self):
        # expired one day before BASE_TS: expired at capture time even though it
        # might be "less old" than current wall-clock time.
        expired_cert, _ek, expired_der = _make_x509(
            cn="expired.example", sans=("expired.example",), serial=0xE1,
            not_before_offset_days=-400, not_after_offset_days=-1)
        ch12 = _client_hello("expired.example", versions=None, suites=(0xC02F,))
        sh12 = _server_hello(suite=0xC02F, selected_version=None, legacy_version=0x0303)
        p_exp = self.dir / "expired.pcap"
        _write_pcap(p_exp, _tls_capture_frames(
            50000, [ch12], [sh12, _certificate_record([expired_der], tls13=False)]))
        ev_exp = analyzer.analyze_pcap(str(p_exp), engine="raw")
        tls_exp = ev_exp["tls"]
        self.assertEqual(tls_exp["certificate_count"], 1)
        self.assertIs(tls_exp["certificate_expired"], True)
        self.assertIs(tls_exp["certificates"][0]["is_expired"], True)
        self.assertEqual(tls_exp["certificates"][0]["not_after"],
                         expired_cert.not_valid_after_utc.isoformat())

        # TLS 1.3 Certificate layout: certificate_request_context and per-entry
        # extensions are skipped; validity is evaluated at the capture timestamp.
        valid_cert, _vk, valid_der = _make_x509(
            cn="tls13.example", sans=("tls13.example",), serial=0x1301,
            not_before_offset_days=-1, not_after_offset_days=30)
        ch13 = _client_hello("tls13.example", versions=(0x0304, 0x0303), suites=(0x1301,))
        sh13 = _server_hello(suite=0x1302, selected_version=0x0304, legacy_version=0x0303)
        cm13 = _certificate_record([valid_der], tls13=True, context=b"tls13-request-context")
        p13 = self.dir / "tls13-cert.pcap"
        _write_pcap(p13, _tls_capture_frames(50001, [ch13], [sh13, cm13]))
        ev13 = analyzer.analyze_pcap(str(p13), engine="raw")
        tls13 = ev13["tls"]
        self.assertEqual(tls13["client_versions"], ["TLS 1.3", "TLS 1.2"])
        self.assertEqual(tls13["server_versions"], ["TLS 1.3"])
        self.assertEqual(tls13["cipher_suites"], ["0x1302"])
        self.assertEqual(tls13["certificate_count"], 1)
        self.assertIs(tls13["certificate_expired"], False)
        self.assertEqual(tls13["certificates"][0]["sha256"], hashlib.sha256(valid_der).hexdigest())
        self.assertEqual(tls13["certificates"][0]["subject"], valid_cert.subject.rfc4514_string())
        self.assertIs(tls13["certificates"][0]["is_expired"], False)
        self.assertEqual(ev13["conversations"][0]["frames"][-1]["summary"], "TLS Certificate")

        # No Certificate message -> empty metadata and None expiry flag.
        p_none = self.dir / "no-cert.pcap"
        _write_pcap(p_none, _tls_capture_frames(50002, [ch12], [sh12]))
        tls_none = analyzer.analyze_pcap(str(p_none), engine="raw")["tls"]
        self.assertEqual(tls_none["certificates"], [])
        self.assertEqual(tls_none["certificate_count"], 0)
        self.assertIsNone(tls_none["certificate_expired"])

    @unittest.skipUnless(HAVE_CRYPTO, "cryptography required for certificate fixtures")
    def test_certificate_malformed_and_cryptography_unavailable(self):
        _cert, _key, leaf_der = _make_x509(cn="degraded.example")
        ch = _client_hello("degraded.example", versions=None, suites=(0xC02F,))
        sh = _server_hello(suite=0xC02F, selected_version=None, legacy_version=0x0303)
        # malformed / non-DER entries are skipped; analysis keeps working
        bad_msg = _certificate_record([b"\x30\x03abc", b"garbage", leaf_der[:20]])
        p_bad = self.dir / "bad-cert.pcap"
        _write_pcap(p_bad, _tls_capture_frames(50000, [ch], [sh, bad_msg]))
        ev_bad = analyzer.analyze_pcap(str(p_bad), engine="raw")
        self.assertEqual(ev_bad["tls"]["certificates"], [])
        self.assertEqual(ev_bad["tls"]["certificate_count"], 0)
        self.assertIsNone(ev_bad["tls"]["certificate_expired"])
        self.assertEqual(ev_bad["tls"]["client_versions"], ["TLS 1.2"])
        self.assertEqual(ev_bad["tls"]["cipher_suites"], ["0xC02F"])
        # truncated Certificate record
        tls12 = _certificate_record([leaf_der], tls13=False)
        p_trunc = self.dir / "trunc-cert.pcap"
        _write_pcap(p_trunc, _tls_capture_frames(50000, [ch], [sh, tls12[:len(tls12) - 10]]))
        ev_trunc = analyzer.analyze_pcap(str(p_trunc), engine="raw")
        self.assertEqual(ev_trunc["tls"]["certificates"], [])
        self.assertEqual(ev_trunc["tls"]["certificate_count"], 0)
        # cryptography import failure degrades gracefully: empty certificate
        # metadata, no crash, all other evidence intact.
        p_ok = self.dir / "ok-cert.pcap"
        _write_pcap(p_ok, _tls_capture_frames(
            50000, [ch], [sh, _certificate_record([leaf_der], tls13=False)]))
        with mock.patch.dict(sys.modules, {"cryptography": None, "cryptography.x509": None}):
            ev_deg = analyzer.analyze_pcap(str(p_ok), engine="raw")
        tls = ev_deg["tls"]
        self.assertEqual(tls["certificates"], [])
        self.assertEqual(tls["certificate_count"], 0)
        self.assertIsNone(tls["certificate_expired"])
        self.assertEqual(tls["client_versions"], ["TLS 1.2"])
        self.assertEqual(tls["cipher_suites"], ["0xC02F"])
        self.assertEqual(tls["sni"], ["degraded.example"])
        self.assertEqual(ev_deg["conversations"][0]["frames"][-1]["summary"], "TLS Certificate")
        self.assertEqual(len(ev_deg["tcp_streams"]), 1)
        # without the mock the same capture parses the certificate again
        ev_ok = analyzer.analyze_pcap(str(p_ok), engine="raw")
        self.assertEqual(ev_ok["tls"]["certificate_count"], 1)
        self.assertEqual(ev_ok["tls"]["certificates"][0]["sha256"],
                         hashlib.sha256(leaf_der).hexdigest())

    @unittest.skipUnless(HAVE_CRYPTO, "cryptography required for AEAD keylog fixtures")
    def test_tls12_keylog_decrypts_http_end_to_end(self):
        req = b"GET /secret HTTP/1.1\r\nHost: secret.example\r\n\r\n"
        resp = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"
        path = self.dir / "tls12-keylog.pcap"
        material = _build_tls12_keylog_capture(path, suite=0xC02F, client_plain=req,
                                               server_plain=resp, split_records=True)
        keylog = self.dir / "sslkeylog.txt"
        keylog.write_text(_keylog_text(material["client_random"], material["master"]),
                          encoding="utf-8")
        ev = analyzer.analyze_pcap(str(path), engine="raw", tls_keylog=str(keylog))
        tls = ev["tls"]
        endpoints = ["192.168.3.19:50000", "93.184.216.34:443"]
        req_entry = {"method": "GET", "path": "/secret", "host": "secret.example"}
        self.assertIs(tls["keylog_used"], True)
        self.assertIn("SSLKEYLOGFILE", tls["keylog_note"])
        self.assertIn("用户提供", tls["keylog_note"])
        self.assertIn("使用用户提供 keylog 解密", tls["keylog_note"])
        self.assertEqual(tls["decrypted_flows"], [{
            "endpoints": endpoints,
            "cipher_suite": "0xC02F",
            "client_random": material["client_random"].hex(),
            "decrypted_records": 2,       # one client request + one server response record
            "decrypted_bytes": len(req) + len(resp),
            "http_requests": [req_entry],
            "plaintext_preview": r"GET /secret HTTP/1.1\r\nHost: secret.example\r\n\r\n",
            "decrypted_by": "user-supplied SSLKEYLOGFILE",
        }])
        self.assertEqual(tls["http_requests"], [{"endpoints": endpoints, **req_entry}])
        # TLS handshake metadata still present and unchanged
        self.assertEqual(tls["client_versions"], ["TLS 1.2"])
        self.assertEqual(tls["server_versions"], ["TLS 1.2"])
        self.assertEqual(tls["cipher_suites"], ["0xC02F"])
        self.assertEqual(tls["certificates"], [])
        self.assertEqual(tls["certificate_count"], 0)
        self.assertIsNone(tls["certificate_expired"])
        self.assertEqual(tls["sni"], ["secret.example"])
        # the split application_data record was reassembled before decryption
        flow_stream = ev["tcp_streams"][0]
        self.assertEqual(flow_stream["gaps"], 0)
        self.assertGreater(flow_stream["segments"], 4)

        # No keylog argument: no decryption attempted and no keylog fields added.
        ev_plain = analyzer.analyze_pcap(str(path), engine="raw")
        tls_plain = ev_plain["tls"]
        for key in ("decrypted_flows", "http_requests", "keylog_used", "keylog_note"):
            self.assertNotIn(key, tls_plain)
        self.assertEqual({k: v for k, v in tls_plain.items()},
                         {k: v for k, v in tls.items()
                          if k not in ("decrypted_flows", "http_requests", "keylog_used", "keylog_note")})

        # Missing keylog file: decryption silently yields nothing, rest intact.
        ev_missing = analyzer.analyze_pcap(str(path), engine="raw",
                                           tls_keylog=str(self.dir / "missing-keylog.txt"))
        tls_missing = ev_missing["tls"]
        self.assertIs(tls_missing["keylog_used"], False)
        self.assertEqual(tls_missing["decrypted_flows"], [])
        self.assertEqual(tls_missing["http_requests"], [])
        self.assertIn("SSLKEYLOGFILE", tls_missing["keylog_note"])
        self.assertEqual(tls_missing["certificates"], [])
        self.assertEqual(tls_missing["sni"], ["secret.example"])

        # Wrong master secret for the same client_random: authentication fails,
        # nothing is emitted and no bogus plaintext is produced.
        wrong = self.dir / "wrong-keylog.txt"
        wrong.write_text(_keylog_text(material["client_random"], bytes(range(1, 49))),
                         encoding="utf-8")
        ev_wrong = analyzer.analyze_pcap(str(path), engine="raw", tls_keylog=str(wrong))
        self.assertIs(ev_wrong["tls"]["keylog_used"], False)
        self.assertEqual(ev_wrong["tls"]["decrypted_flows"], [])
        self.assertEqual(ev_wrong["tls"]["http_requests"], [])

    @unittest.skipUnless(HAVE_CRYPTO, "cryptography required for AEAD keylog fixtures")
    def test_tls12_keylog_aes256_sha384_and_multiple_requests(self):
        client_plain = (b"GET /one HTTP/1.1\r\nHost: h.example\r\n\r\n"
                        b"POST /two HTTP/1.1\r\nHost: h.example\r\nContent-Length: 3\r\n\r\nabc")
        server_plain = b"HTTP/1.1 204 No Content\r\n\r\n"
        path = self.dir / "tls12-aes256.pcap"
        material = _build_tls12_keylog_capture(path, suite=0xC030,
                                               client_plain=client_plain,
                                               server_plain=server_plain)
        keylog = self.dir / "sslkeylog-aes256.txt"
        keylog.write_text(_keylog_text(material["client_random"], material["master"]),
                          encoding="utf-8")
        ev = analyzer.analyze_pcap(str(path), engine="raw", tls_keylog=str(keylog))
        tls = ev["tls"]
        endpoints = ["192.168.3.19:50000", "93.184.216.34:443"]
        self.assertEqual(tls["cipher_suites"], ["0xC030"])
        self.assertIs(tls["keylog_used"], True)
        self.assertEqual(tls["decrypted_flows"][0]["cipher_suite"], "0xC030")
        self.assertEqual(tls["decrypted_flows"][0]["decrypted_bytes"],
                         len(client_plain) + len(server_plain))
        self.assertEqual(tls["decrypted_flows"][0]["decrypted_records"], 2)
        expected = [
            {"endpoints": endpoints, "method": "GET", "path": "/one", "host": "h.example"},
            {"endpoints": endpoints, "method": "POST", "path": "/two", "host": "h.example"},
        ]
        self.assertEqual(tls["http_requests"], expected)
        self.assertEqual(tls["decrypted_flows"][0]["http_requests"],
                         [{"method": "GET", "path": "/one", "host": "h.example"},
                          {"method": "POST", "path": "/two", "host": "h.example"}])

    @unittest.skipUnless(HAVE_CRYPTO, "cryptography required for certificate fixtures")
    def test_certificate_coalesced_records_and_split_segments(self):
        """Real server flights coalesce records and TCP splits large certificates."""
        _cert, _key, der = _make_x509(cn="coalesced.example", sans=("coalesced.example",))
        ch = _client_hello("coalesced.example", versions=None, suites=(0xC02F,))
        sh = _server_hello(suite=0xC02F, selected_version=None, legacy_version=0x0303)
        cm = _certificate_record([der], tls13=False)
        expected_sha = hashlib.sha256(der).hexdigest()

        # (a) ServerHello and Certificate records coalesced into one TCP segment.
        p1 = self.dir / "coalesced-records.pcap"
        _write_pcap(p1, _tls_capture_frames(50000, [ch], [sh + cm]))
        ev1 = analyzer.analyze_pcap(str(p1), engine="raw")
        self.assertEqual(ev1["tls"]["certificate_count"], 1)
        self.assertEqual(ev1["tls"]["certificates"][0]["sha256"], expected_sha)
        self.assertEqual(ev1["tls"]["certificates"][0]["subject"],
                         "O=NetOps Test,CN=coalesced.example")
        self.assertIs(ev1["tls"]["certificates"][0]["is_expired"], False)
        self.assertEqual(ev1["tls"]["client_versions"], ["TLS 1.2"])
        self.assertEqual(ev1["tls"]["cipher_suites"], ["0xC02F"])

        # (b) ServerHello + Certificate handshake messages inside one TLS record.
        sh_hs, cm_hs = sh[5:], cm[5:]
        combined = (b"\x16\x03\x03" + len(sh_hs + cm_hs).to_bytes(2, "big")
                    + sh_hs + cm_hs)
        p2 = self.dir / "combined-handshakes.pcap"
        _write_pcap(p2, _tls_capture_frames(50001, [ch], [combined]))
        ev2 = analyzer.analyze_pcap(str(p2), engine="raw")
        self.assertEqual(ev2["tls"]["certificate_count"], 1)
        self.assertEqual(ev2["tls"]["certificates"][0]["sha256"], expected_sha)
        self.assertEqual(ev2["tls"]["server_versions"], ["TLS 1.2"])

        # (c) Certificate record split across three TCP segments; reassembly must
        # join the byte stream before TLS record encryption/parsing.
        p3 = self.dir / "split-certificate.pcap"
        _write_pcap(p3, _tls_capture_frames(
            50002, [ch], [sh, cm[:100], cm[100:200], cm[200:]]))
        ev3 = analyzer.analyze_pcap(str(p3), engine="raw")
        self.assertEqual(ev3["tls"]["certificate_count"], 1)
        self.assertEqual(ev3["tls"]["certificates"][0]["sha256"], expected_sha)
        self.assertEqual(ev3["tls"]["certificates"][0]["subject"],
                         "O=NetOps Test,CN=coalesced.example")
        self.assertEqual(ev3["tls"]["cipher_suites"], ["0xC02F"])

    @unittest.skipUnless(HAVE_CRYPTO, "cryptography required for AEAD keylog fixtures")
    def test_keylog_skips_tls13_and_non_gcm_suites(self):
        client_random = bytes(range(32))
        server_random = bytes(range(32, 64))
        master = bytes(range(48, 96))
        keylog = self.dir / "keylog.txt"
        keylog.write_text(_keylog_text(client_random, master), encoding="utf-8")
        # TLS 1.3: keylog CLIENT_RANDOM alone is not enough for these labels/direction.
        ch13 = _client_hello("tls13.example", versions=(0x0304, 0x0303), suites=(0x1301,),
                             random_bytes=client_random)
        sh13 = _server_hello(suite=0x1302, selected_version=0x0304, legacy_version=0x0303,
                             random_bytes=server_random)
        app = b"\x17\x03\x03\x00\x05hello"
        p13 = self.dir / "tls13-keylog.pcap"
        _write_pcap(p13, _tls_capture_frames(50000, [ch13, app], [sh13, app]))
        ev13 = analyzer.analyze_pcap(str(p13), engine="raw", tls_keylog=str(keylog))
        tls13 = ev13["tls"]
        self.assertIs(tls13["keylog_used"], False)
        self.assertEqual(tls13["decrypted_flows"], [])
        self.assertEqual(tls13["http_requests"], [])
        self.assertEqual(tls13["server_versions"], ["TLS 1.3"])
        self.assertEqual(tls13["cipher_suites"], ["0x1302"])

        # TLS 1.2 with a non-AES-GCM suite (CHACHA20-POLY1305) is not supported
        # by the opt-in decryptor; it must stay encrypted without failing.
        p_chacha = self.dir / "tls12-chacha.pcap"
        material = _build_tls12_keylog_capture(p_chacha, suite=0xCCA8)
        keylog2 = self.dir / "keylog2.txt"
        keylog2.write_text(_keylog_text(material["client_random"], material["master"]),
                           encoding="utf-8")
        ev_chacha = analyzer.analyze_pcap(str(p_chacha), engine="raw",
                                          tls_keylog=str(keylog2))
        tls_chacha = ev_chacha["tls"]
        self.assertEqual(tls_chacha["cipher_suites"], ["0xCCA8"])
        self.assertIs(tls_chacha["keylog_used"], False)
        self.assertEqual(tls_chacha["decrypted_flows"], [])
        self.assertEqual(tls_chacha["http_requests"], [])
        self.assertEqual(tls_chacha["certificates"], [])

    @unittest.skipUnless(HAVE_CRYPTO, "cryptography required for AEAD keylog fixtures")
    def test_tls12_keylog_with_split_client_and_server_hello(self):
        """ClientHello/ServerHello split across TCP segments are recovered by the
        stream scanner, so keylog decryption still works."""
        client_random = bytes(range(32))
        server_random = bytes(range(32, 64))
        master = bytes(range(48, 96))
        key_block = _tls12_key_block(master, client_random, server_random, 16, "sha256")
        client_key, server_key = key_block[:16], key_block[16:32]
        client_iv, server_iv = key_block[32:36], key_block[36:40]
        ch = _client_hello("split-http.example", versions=None, suites=(0xC02F,),
                           random_bytes=client_random)
        sh = _server_hello(suite=0xC02F, selected_version=None, legacy_version=0x0303,
                           random_bytes=server_random)
        ccs = b"\x14\x03\x03\x00\x01\x01"
        req = b"GET /split-hello HTTP/1.1\r\nHost: split-http.example\r\n\r\n"
        resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
        client_records = [ch[:20], ch[20:], ccs,
                          _tls12_app_record(client_key, client_iv, 2, req, b"\x03" * 8)]
        server_records = [sh[:15], sh[15:], ccs,
                          _tls12_app_record(server_key, server_iv, 2, resp, b"\x04" * 8)]
        path = self.dir / "tls12-split-hello.pcap"
        _write_pcap(path, _tls_capture_frames(50000, client_records, server_records))
        keylog = self.dir / "keylog-split.txt"
        keylog.write_text(_keylog_text(client_random, master), encoding="utf-8")
        ev = analyzer.analyze_pcap(str(path), engine="raw", tls_keylog=str(keylog))
        tls = ev["tls"]
        self.assertEqual(tls["client_versions"], ["TLS 1.2"])
        self.assertEqual(tls["server_versions"], ["TLS 1.2"])
        self.assertEqual(tls["cipher_suites"], ["0xC02F"])
        self.assertIs(tls["keylog_used"], True)
        self.assertEqual(tls["http_requests"], [{
            "endpoints": ["192.168.3.19:50000", "93.184.216.34:443"],
            "method": "GET", "path": "/split-hello", "host": "split-http.example"}])
        self.assertEqual(tls["decrypted_flows"][0]["decrypted_bytes"], len(req) + len(resp))
        self.assertEqual(tls["decrypted_flows"][0]["decrypted_records"], 2)

    @unittest.skipUnless(HAVE_CRYPTO, "cryptography required for certificate fixtures")
    def test_certificate_cap_leaves_first_count_and_dedupe(self):
        now = _dt.datetime.fromtimestamp(BASE_TS, tz=_dt.timezone.utc)
        key = _rsa.generate_private_key(public_exponent=65537, key_size=2048)

        def make(cn, serial):
            subject = _x509.Name([_x509.NameAttribute(_NameOID.COMMON_NAME, cn)])
            cert = (_x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                    .public_key(key.public_key()).serial_number(serial)
                    .not_valid_before(now - _dt.timedelta(days=1))
                    .not_valid_after(now + _dt.timedelta(days=30))
                    .sign(key, _hashes.SHA256()))
            return cert.public_bytes(_serialization.Encoding.DER)

        leaf1 = make("leaf1.example", 0x101)
        leaf2 = make("leaf2.example", 0x102)
        chains = [make(f"chain{i}.example", 0x200 + i) for i in range(1, 9)]
        ch = _client_hello("multi.example", versions=None, suites=(0xC02F,))
        sh = _server_hello(suite=0xC02F, selected_version=None, legacy_version=0x0303)
        # flow 1: leaf1 + 3 chain certs
        flow1 = _tls_capture_frames(
            50000, [ch], [sh, _certificate_record([leaf1, chains[0], chains[1], chains[2]])])
        # flow 2: leaf2 + 5 more chain certs + duplicate leaf1 (ignored by dedupe)
        flow2 = _tls_capture_frames(
            50001, [ch],
            [sh, _certificate_record([leaf2, chains[3], chains[4], chains[5],
                                      chains[6], chains[7], leaf1])])
        path = self.dir / "cert-cap.pcap"
        _write_pcap(path, flow1 + flow2)
        tls = analyzer.analyze_pcap(str(path), engine="raw")["tls"]
        self.assertEqual(tls["certificate_count"], 10)  # 2 leaves + 8 chain, duplicate ignored
        self.assertEqual(len(tls["certificates"]), 8)   # capped
        # all leaves precede intermediates across flows
        self.assertEqual([c["subject"] for c in tls["certificates"]], [
            "CN=leaf1.example", "CN=leaf2.example",
            "CN=chain1.example", "CN=chain2.example", "CN=chain3.example",
            "CN=chain4.example", "CN=chain5.example", "CN=chain6.example",
        ])
        self.assertIs(tls["certificate_expired"], False)
        self.assertTrue(all(c["is_expired"] is False for c in tls["certificates"]))


if __name__ == "__main__":
    unittest.main()
