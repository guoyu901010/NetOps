"""Schema tests for the pcap evidence extensions.

Validates that pcap-evidence.v1.json documents the new optional fields
(conversation frames, top-level tcp_streams, TLS handshake metadata), that
fresh raw-engine evidence conforms to it, and that pre-extension evidence
(without the new optional fields) still validates.
"""
from __future__ import annotations

import json
import socket
import struct
import tempfile
import unittest
from pathlib import Path

from netops.pcap import analyzer

SCHEMA_PATH = Path(__file__).resolve().parents[1] / "schema" / "pcap-evidence.v1.json"
BASE_TS = 1_700_000_000.0
ETH_HEAD = bytes.fromhex("00112233445566778899aabb") + b"\x08\x00"


def _type_ok(value, expected):
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "null":
        return value is None
    return True


def _validate(instance, schema, path="$"):
    """Minimal draft-07 subset validator (type/const/enum/required/items/maxItems)."""
    errors = []
    expected = schema.get("type")
    if expected is not None:
        types = expected if isinstance(expected, list) else [expected]
        if not any(_type_ok(instance, t) for t in types):
            return [f"{path}: expected {expected}, got {type(instance).__name__}"]
    if "const" in schema and instance != schema["const"]:
        errors.append(f"{path}: expected const {schema['const']!r}, got {instance!r}")
    if "enum" in schema and instance not in schema["enum"]:
        errors.append(f"{path}: {instance!r} not in enum")
    if isinstance(instance, dict):
        for key in schema.get("required", []):
            if key not in instance:
                errors.append(f"{path}: missing required property {key!r}")
        props = schema.get("properties", {})
        for key, value in instance.items():
            if key in props:
                errors.extend(_validate(value, props[key], f"{path}.{key}"))
            elif isinstance(schema.get("additionalProperties"), dict):
                errors.extend(_validate(value, schema["additionalProperties"], f"{path}.{key}"))
    if isinstance(instance, list):
        if "maxItems" in schema and len(instance) > schema["maxItems"]:
            errors.append(f"{path}: has {len(instance)} items > maxItems {schema['maxItems']}")
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for index, item in enumerate(instance):
                errors.extend(_validate(item, item_schema, f"{path}[{index}]"))
    return errors


def _tcp_frame(src, dst, sport, dport, seq, ack, flags, payload=b""):
    tcp = struct.pack(">HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
                      0x50, flags & 0xFF, 8192, 0, 0) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0,
                     socket.inet_aton(src), socket.inet_aton(dst))
    return ETH_HEAD + ip + tcp


def _udp_frame(src, dst, sport, dport, payload=b""):
    udp = struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0,
                     socket.inet_aton(src), socket.inet_aton(dst))
    return ETH_HEAD + ip + udp


def _dns_query_wire(qname, ident):
    q = b"".join(bytes([len(p)]) + p.encode() for p in qname.strip(".").split(".")) + b"\x00"
    return struct.pack(">HHHHHH", ident, 0x0100, 1, 0, 0, 0) + q + struct.pack(">HH", 1, 1)


def _write_pcap(path, frames, base=BASE_TS, step=0.01):
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, frame in enumerate(frames):
            ts = base + i * step
            sec = int(ts)
            usec = int(round((ts - sec) * 1_000_000))
            fh.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
            fh.write(frame)


class PcapEvidenceSchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    def test_schema_documents_new_optional_fields(self):
        props = self.schema["properties"]
        self.assertEqual(self.schema["$id"], "netops/schema/pcap-evidence.v1.json")
        # tcp_streams: top-level array capped at 20, new optional property
        self.assertIn("tcp_streams", props)
        self.assertNotIn("tcp_streams", self.schema["required"])
        streams = props["tcp_streams"]
        self.assertEqual((streams["type"], streams["maxItems"]), ("array", analyzer.MAX_TCP_STREAMS))
        stream_props = streams["items"]["properties"]
        for field in ("endpoints", "proto", "packets", "segments", "bytes",
                      "retransmissions", "out_of_order", "gaps", "first_payload", "http_request"):
            self.assertIn(field, stream_props, field)
        self.assertEqual(stream_props["proto"], {"const": "tcp"})
        self.assertEqual(stream_props["endpoints"]["type"], "array")
        self.assertEqual(stream_props["endpoints"]["items"], {"type": "string"})
        self.assertNotIn("http_request", streams["items"]["required"])
        self.assertTrue({"endpoints", "proto", "packets", "segments", "bytes",
                         "retransmissions", "out_of_order", "gaps", "first_payload"}
                        <= set(streams["items"]["required"]))
        # conversation frames: optional, capped at MAX_CONV_FRAMES, documented fields
        conv_item = props["conversations"]["items"]
        conv_props = conv_item["properties"]
        for field in ("frames", "frames_total", "frames_truncated"):
            self.assertIn(field, conv_props, field)
            self.assertNotIn(field, conv_item.get("required", []))
        self.assertIn("stream", conv_props)
        self.assertNotIn("stream", conv_item.get("required", []))
        self.assertEqual(conv_props["frames"]["maxItems"], analyzer.MAX_CONV_FRAMES)
        frame_props = conv_props["frames"]["items"]["properties"]
        for field in ("frame", "ts", "size", "src", "dst", "sport", "dport",
                      "flags", "payload_len", "summary"):
            self.assertIn(field, frame_props, field)
        self.assertEqual(set(conv_props["frames"]["items"]["required"]),
                         {"frame", "ts", "size", "src", "dst", "sport", "dport",
                          "flags", "payload_len", "summary"})
        self.assertEqual(frame_props["sport"]["type"], ["integer", "null"])
        self.assertEqual(frame_props["dport"]["type"], ["integer", "null"])
        # TLS handshake metadata: optional string lists
        tls_props = props["tls"]["properties"]
        for field in ("client_versions", "server_versions", "cipher_suites"):
            self.assertIn(field, tls_props, field)
            self.assertEqual(tls_props[field]["type"], "array")
            self.assertEqual(tls_props[field]["items"], {"type": "string"})
            self.assertNotIn(field, props["tls"].get("required", []))
        # TLS certificate metadata: optional, leaf first, capped at 8
        cert_schema = tls_props["certificates"]
        self.assertEqual((cert_schema["type"], cert_schema["maxItems"]), ("array", 8))
        cert_fields = cert_schema["items"]["properties"]
        for field in ("subject", "issuer", "not_before", "not_after", "serial",
                      "sha256", "san", "is_expired"):
            self.assertIn(field, cert_fields, field)
        self.assertEqual(set(cert_schema["items"]["required"]),
                         {"subject", "issuer", "not_before", "not_after", "serial",
                          "sha256", "is_expired"})
        self.assertNotIn("san", cert_schema["items"]["required"])
        self.assertEqual(cert_fields["san"]["type"], "array")
        self.assertEqual(cert_fields["san"]["items"], {"type": "string"})
        self.assertEqual(cert_fields["is_expired"]["type"], "boolean")
        self.assertEqual(tls_props["certificate_count"]["type"], "integer")
        self.assertEqual(tls_props["certificate_expired"]["type"], ["boolean", "null"])
        for field in ("certificates", "certificate_count", "certificate_expired"):
            self.assertNotIn(field, props["tls"].get("required", []))
        # Opt-in SSLKEYLOGFILE decryption fields: optional, present only with tls_keylog
        dec_schema = tls_props["decrypted_flows"]
        self.assertEqual((dec_schema["type"], dec_schema["maxItems"]), ("array", 8))
        dec_props = dec_schema["items"]["properties"]
        for field in ("endpoints", "cipher_suite", "client_random", "decrypted_records",
                      "decrypted_bytes", "http_requests", "plaintext_preview", "decrypted_by"):
            self.assertIn(field, dec_props, field)
        self.assertEqual(dec_props["decrypted_by"]["const"], "user-supplied SSLKEYLOGFILE")
        req_schema = tls_props["http_requests"]
        self.assertEqual((req_schema["type"], req_schema["maxItems"]), ("array", 20))
        req_props = req_schema["items"]["properties"]
        for field in ("endpoints", "method", "path", "host"):
            self.assertIn(field, req_props, field)
        self.assertTrue({"method", "path", "host"} <= set(req_schema["items"]["required"]))
        self.assertEqual(tls_props["keylog_used"]["type"], "boolean")
        self.assertEqual(tls_props["keylog_note"]["type"], "string")
        for field in ("decrypted_flows", "http_requests", "keylog_used", "keylog_note"):
            self.assertNotIn(field, props["tls"].get("required", []))
        # pre-existing required lists stay unchanged (backward compatible)
        self.assertEqual(self.schema["required"], ["schema", "meta", "protocols", "conversations",
                                                    "dns", "tcp", "tls", "icmp", "arp", "experts"])

    def test_generated_evidence_and_legacy_evidence_validate(self):
        payload = b"GET /schema HTTP/1.1\r\nHost: schema.example\r\n\r\n"
        frames = [
            _udp_frame("192.168.3.19", "192.168.3.1", 53100, 53,
                       _dns_query_wire("schema.example", 9)),
            _tcp_frame("192.168.3.19", "93.184.216.34", 50000, 443, 1000, 0, 0x02),
            _tcp_frame("93.184.216.34", "192.168.3.19", 443, 50000, 5000, 1001, 0x12),
            _tcp_frame("192.168.3.19", "93.184.216.34", 50000, 443, 1001, 5001, 0x10),
            _tcp_frame("192.168.3.19", "93.184.216.34", 50000, 443, 1001, 5001, 0x18, payload),
        ]
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "schema_evidence.pcap"
            _write_pcap(path, frames)
            ev = analyzer.analyze_pcap(str(path), engine="raw")
        self.assertEqual(_validate(ev, self.schema), [])
        # the fresh evidence really exercises every new block
        self.assertEqual(len(ev["tcp_streams"]), 1)
        self.assertEqual(ev["tcp_streams"][0]["http_request"], "GET /schema HTTP/1.1")
        self.assertTrue(all(c["frames"] for c in ev["conversations"]))
        self.assertEqual(ev["tls"]["client_versions"], [])
        self.assertEqual(ev["tls"]["server_versions"], [])
        self.assertEqual(ev["tls"]["cipher_suites"], [])
        self.assertEqual(ev["tls"]["certificates"], [])
        self.assertEqual(ev["tls"]["certificate_count"], 0)
        self.assertIsNone(ev["tls"]["certificate_expired"])
        for key in ("decrypted_flows", "http_requests", "keylog_used", "keylog_note"):
            self.assertNotIn(key, ev["tls"])

        # Evidence carrying certificate metadata and user-keylog decryption fields
        # (all optional) also validates against the schema.
        rich = json.loads(json.dumps(ev))
        rich["tls"].update({
            "certificates": [{
                "subject": "CN=example.com", "issuer": "CN=Example CA",
                "not_before": "2026-01-01T00:00:00+00:00",
                "not_after": "2027-01-01T00:00:00+00:00",
                "serial": "ab12", "sha256": "0" * 64,
                "san": ["example.com"], "is_expired": False,
            }],
            "certificate_count": 1, "certificate_expired": False,
            "decrypted_flows": [{
                "endpoints": ["10.0.0.1:50000", "10.0.0.2:443"],
                "cipher_suite": "0xC02F", "client_random": "00" * 32,
                "decrypted_records": 2, "decrypted_bytes": 42,
                "http_requests": [{"method": "GET", "path": "/x", "host": "example.com"}],
                "plaintext_preview": "GET /x HTTP/1.1",
                "decrypted_by": "user-supplied SSLKEYLOGFILE",
            }],
            "http_requests": [{
                "endpoints": ["10.0.0.1:50000", "10.0.0.2:443"],
                "method": "GET", "path": "/x", "host": "example.com",
            }],
            "keylog_used": True,
            "keylog_note": "使用用户提供 SSLKEYLOGFILE 解密",
        })
        self.assertEqual(_validate(rich, self.schema), [])
        rich_expired = json.loads(json.dumps(rich))
        rich_expired["tls"]["certificates"][0]["is_expired"] = True
        rich_expired["tls"]["certificate_expired"] = True
        self.assertEqual(_validate(rich_expired, self.schema), [])
        broken_cert = json.loads(json.dumps(rich))
        broken_cert["tls"]["certificates"][0].pop("sha256")
        self.assertTrue(_validate(broken_cert, self.schema))
        broken_dec = json.loads(json.dumps(rich))
        broken_dec["tls"]["decrypted_flows"][0]["decrypted_by"] = "guessed"
        self.assertTrue(_validate(broken_dec, self.schema))

        # Pre-extension evidence (no frames/tcp_streams/TLS metadata) stays valid.
        legacy = {
            "schema": "netops.pcap-evidence.v1",
            "meta": {"file": "old.pcap", "ts": "2026-01-01T00:00:00+08:00", "packets": 1,
                     "bytes": 60, "mutated": False, "engine": "scapy"},
            "protocols": {"ipv4": 1, "tcp": 1},
            "conversations": [{"proto": "tcp", "endpoints": ["10.0.0.1:50000", "10.0.0.2:443"],
                               "packets": 1, "bytes": 60, "first": BASE_TS, "last": BASE_TS,
                               "duration_s": 0.0, "throughput_kbps": 0.0}],
            "dns": {"query_count": 0, "response_count": 0, "rcodes": {}, "timeouts": 0,
                    "records": [], "slow_queries": []},
            "tcp": {"syn_no_reply": [], "rst": [], "retrans": 0, "retrans_rate": 0.0,
                    "dup_ack": 0, "zero_window": 0, "handshake_failures": []},
            "tls": {"client_hellos": 0, "server_hellos": 0, "sni": [], "alerts": [],
                    "handshake_failures": []},
            "icmp": {"by_type_code": {}, "unreachable": []},
            "arp": {"requests": 0, "replies": 0, "unanswered": [], "ip_mac_conflicts": []},
            "experts": [],
        }
        self.assertEqual(_validate(legacy, self.schema), [])
        # sanity: the mini validator does catch schema violations
        broken = dict(legacy, tcp_streams=[{"endpoints": "not-a-list"}])
        self.assertTrue(_validate(broken, self.schema))
        broken_conv = json.loads(json.dumps(legacy))
        broken_conv["conversations"][0]["frames"] = [{"frame": 1}]
        self.assertTrue(_validate(broken_conv, self.schema))


if __name__ == "__main__":
    unittest.main()
