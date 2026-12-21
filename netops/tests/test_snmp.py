"""Tests for the dependency-free read-only SNMP collector (netops.collect.snmp).

All tests are offline: responses are BER-encoded by independent helpers below
and ``send_fn`` is always injected (or patched), so no UDP socket is opened.
"""
import datetime
import json
import socket
import unittest
from pathlib import Path

from netops.collect import snmp
from netops.collect.snmp import (
    OID_IF_ALIAS,
    OID_IF_ADMIN_STATUS,
    OID_IF_DESCR,
    OID_IF_IN_DISCARDS,
    OID_IF_IN_ERRORS,
    OID_IF_NAME,
    OID_IF_NUMBER,
    OID_IF_OPER_STATUS,
    OID_IF_OUT_DISCARDS,
    OID_IF_OUT_ERRORS,
    OID_IF_SPEED,
    OID_IF_TYPE,
    OID_SYS_DESCR,
    OID_SYS_NAME,
    OID_SYS_UPTIME,
    SnmpError,
    collect_snmp,
    snmp_get,
    snmp_walk_column,
)
from netops.decide.engine import decide
from netops.device import analysis

ROOT = Path(__file__).resolve().parents[2]
TABLE = ROOT / "netops" / "action_codes.json"


# ===========================================================================
# Independent BER/TLV helpers (deliberately NOT using snmp.encode_* so the
# module decoder is validated against separately constructed bytes)
# ===========================================================================
def _canon(oid):
    return ".".join(str(int(part)) for part in oid.strip().strip(".").split("."))


def _len_bytes(n):
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _tlv(tag, content):
    if isinstance(content, str):
        content = content.encode("utf-8")
    return bytes([tag]) + _len_bytes(len(content)) + content


def _uint_content(n):
    return n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")


def _int_content(n):
    if n >= 0:
        raw = n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")
        if raw[0] & 0x80:
            raw = b"\x00" + raw
        return raw
    size = 1
    while not (-(1 << (8 * size - 1)) <= n < (1 << (8 * size - 1))):
        size += 1
    return n.to_bytes(size, "big", signed=True)


def _int_tlv(n):
    return _tlv(0x02, _int_content(n))


def _b128(v):
    chunks = [v & 0x7F]
    v >>= 7
    while v:
        chunks.append((v & 0x7F) | 0x80)
        v >>= 7
    return bytes(reversed(chunks))


def _oid_content(oid):
    arcs = [int(part) for part in _canon(oid).split(".")]
    out = bytearray(_b128(40 * arcs[0] + arcs[1]))
    for arc in arcs[2:]:
        out.extend(_b128(arc))
    return bytes(out)


def _oid_tlv(oid):
    return _tlv(0x06, _oid_content(oid))


def _oid_from_content(content):
    nums = []
    value = 0
    for byte in content:
        value = (value << 7) | (byte & 0x7F)
        if not (byte & 0x80):
            nums.append(value)
            value = 0
    first = nums[0]
    if first < 40:
        head = [0, first]
    elif first < 80:
        head = [1, first - 40]
    else:
        head = [2, first - 80]
    return ".".join(str(x) for x in head + nums[1:])


def _read_tlv(data, pos=0):
    tag = data[pos]
    pos += 1
    first = data[pos]
    pos += 1
    if first & 0x80:
        count = first & 0x7F
        length = int.from_bytes(data[pos:pos + count], "big")
        pos += count
    else:
        length = first
    content = data[pos:pos + length]
    assert len(content) == length, "test helper: truncated TLV"
    return tag, content, pos + length


def _parse_request(payload):
    """Independently parse a GET/GETNEXT request built by the module."""
    outer_tag, body, end = _read_tlv(payload, 0)
    assert outer_tag == 0x30 and end == len(payload), "request outer TLV mismatch"
    vtag, vraw, p = _read_tlv(body, 0)
    assert vtag == 0x02
    ctag, community, p = _read_tlv(body, p)
    assert ctag == 0x04
    pdu_tag, pdu, p = _read_tlv(body, p)
    assert pdu_tag in (0xA0, 0xA1)
    assert p == len(body), "trailing bytes in request"
    q = 0
    t, rraw, q = _read_tlv(pdu, q)
    assert t == 0x02
    t, sraw, q = _read_tlv(pdu, q)
    assert t == 0x02
    t, iraw, q = _read_tlv(pdu, q)
    assert t == 0x02
    t, vblist, q = _read_tlv(pdu, q)
    assert t == 0x30
    assert q == len(pdu), "trailing bytes in request PDU"
    varbinds = []
    r = 0
    while r < len(vblist):
        t, one, r = _read_tlv(vblist, r)
        assert t == 0x30
        t, oraw, s = _read_tlv(one, 0)
        assert t == 0x06
        t, nraw, s = _read_tlv(one, s)
        assert t == 0x05 and nraw == b"", "varbind value must be NULL"
        assert s == len(one), "trailing bytes in varbind"
        varbinds.append(_oid_from_content(oraw))
    return {
        "version": int.from_bytes(vraw, "big", signed=True),
        "community": community,
        "pdu": pdu_tag,
        "request_id": int.from_bytes(rraw, "big", signed=True),
        "error_status": int.from_bytes(sraw, "big", signed=True),
        "error_index": int.from_bytes(iraw, "big", signed=True),
        "varbinds": varbinds,
    }


class T:
    """A typed BER value (tag + raw content) for building test responses."""

    __slots__ = ("tag", "content")

    def __init__(self, tag, content):
        self.tag = tag
        self.content = content


def vint(n):
    return T(0x02, _int_content(n))


def vstr(s):
    return T(0x04, s.encode("utf-8") if isinstance(s, str) else bytes(s))


def vbytes(b):
    return T(0x04, bytes(b))


def vnull():
    return T(0x05, b"")


def void(s):
    return T(0x06, _oid_content(s))


def vip(s):
    return T(0x40, bytes(int(p) for p in s.split(".")))


def vcounter(n):
    return T(0x41, _uint_content(n))


def vgauge(n):
    return T(0x42, _uint_content(n))


def vticks(n):
    return T(0x43, _uint_content(n))


def vopaque(b):
    return T(0x44, bytes(b))


def vcounter64(n):
    return T(0x46, _uint_content(n))


def vnosuch():
    return T(0x80, b"")


def vnoinst():
    return T(0x81, b"")


def vend():
    return T(0x82, b"")


def _auto_val(value):
    if isinstance(value, T):
        return value
    if isinstance(value, bool):
        return vint(int(value))
    if isinstance(value, int):
        return vint(value)
    if isinstance(value, str):
        return vstr(value)
    if isinstance(value, (bytes, bytearray)):
        return vbytes(value)
    if value is None:
        return vnull()
    raise TypeError(f"unsupported test value: {type(value)!r}")


def _response_bytes(varbinds, *, request_id=1, error_status=0, error_index=0,
                    version=1, community="public", pdu_tag=0xA2):
    vb_parts = []
    for oid, val in varbinds:
        val = _auto_val(val)
        vb_parts.append(_tlv(0x30, _oid_tlv(oid) + _tlv(val.tag, val.content)))
    pdu_body = (
        _int_tlv(request_id)
        + _int_tlv(error_status)
        + _int_tlv(error_index)
        + _tlv(0x30, b"".join(vb_parts))
    )
    comm = community.encode("utf-8") if isinstance(community, str) else bytes(community)
    message = _int_tlv(version) + _tlv(0x04, comm) + _tlv(pdu_tag, pdu_body)
    return _tlv(0x30, message)


class FakeAgent:
    """In-memory SNMP agent answering GET/GETNEXT from a flat MIB dict."""

    def __init__(self, scalars=None, columns=None, *, version=1, community="public",
                 fail_oids=(), fail_all=False, error_status=0, error_index=0):
        self.version = version
        self.community = community
        self.fail_oids = {_canon(o) for o in fail_oids}
        self.fail_all = fail_all
        self.error_status = error_status
        self.error_index = error_index
        self.requests = []
        self.entries = {}
        for oid, val in (scalars or {}).items():
            self.entries[_canon(oid)] = _auto_val(val)
        for base, rows in (columns or {}).items():
            base_c = _canon(base)
            for idx, val in rows.items():
                self.entries[f"{base_c}.{idx}"] = _auto_val(val)
        self.sorted_oids = sorted(
            self.entries, key=lambda o: tuple(int(x) for x in o.split("."))
        )

    def __call__(self, payload):
        req = _parse_request(payload)
        self.requests.append(req)
        if self.fail_all:
            raise OSError("simulated network down")
        if any(oid in self.fail_oids for oid in req["varbinds"]):
            raise socket.timeout("simulated timeout")
        if self.error_status:
            return _response_bytes([], request_id=req["request_id"],
                                   error_status=self.error_status,
                                   error_index=self.error_index,
                                   version=self.version, community=self.community)
        out = []
        if req["pdu"] == 0xA0:
            for pos, oid in enumerate(req["varbinds"], start=1):
                if oid in self.entries:
                    out.append((oid, self.entries[oid]))
                elif self.version == 0:
                    return _response_bytes([], request_id=req["request_id"],
                                           error_status=2, error_index=pos,
                                           version=0, community=self.community)
                else:
                    out.append((oid, vnosuch()))
        else:
            for oid in req["varbinds"]:
                key = tuple(int(x) for x in oid.split("."))
                nxt = None
                for cand in self.sorted_oids:
                    if tuple(int(x) for x in cand.split(".")) > key:
                        nxt = cand
                        break
                if nxt is None:
                    if self.version == 0:
                        return _response_bytes([], request_id=req["request_id"],
                                               error_status=2, error_index=1,
                                               version=0, community=self.community)
                    out.append((oid, vend()))
                else:
                    out.append((nxt, self.entries[nxt]))
        return _response_bytes(out, request_id=req["request_id"],
                               version=self.version, community=self.community)


# ===========================================================================
# Standard fixture: 3-interface Huawei-ish switch MIB (all ports healthy)
# ===========================================================================
SYS_DESCR = (
    "Huawei Versatile Routing Platform Software\r\n"
    "VRP (R) software, Version 5.170 (S5720 V200R019C00SPC500)\r\n"
    "Copyright (C) Huawei Technologies Co., Ltd."
)
SYS_NAME = "SW-SNMP-01"
SYS_UPTIME_TICKS = 123456  # 1234.56 s -> rounded to 1235


def _std_scalars(**overrides):
    data = {
        OID_SYS_DESCR: vstr(SYS_DESCR),
        OID_SYS_NAME: vstr(SYS_NAME),
        OID_SYS_UPTIME: vticks(SYS_UPTIME_TICKS),
        OID_IF_NUMBER: vint(3),
    }
    data.update(overrides)
    return data


def _base_columns():
    return {
        OID_IF_NAME: {1: vstr("GigabitEthernet0/0/1"), 2: vstr("GigabitEthernet0/0/2"),
                      3: vstr("GigabitEthernet0/0/3")},
        OID_IF_DESCR: {1: vstr("GE0/0/1"), 2: vstr("GE0/0/2"), 3: vstr("GE0/0/3")},
        OID_IF_TYPE: {1: vint(6), 2: vint(6), 3: vint(6)},
        OID_IF_SPEED: {1: vgauge(1_000_000_000), 2: vgauge(1_000_000_000),
                       3: vgauge(100_000_000)},
        OID_IF_ADMIN_STATUS: {1: vint(1), 2: vint(1), 3: vint(1)},
        OID_IF_OPER_STATUS: {1: vint(1), 2: vint(1), 3: vint(1)},
        OID_IF_IN_ERRORS: {1: vcounter(0), 2: vcounter(0), 3: vcounter(0)},
        OID_IF_OUT_ERRORS: {1: vcounter(0), 2: vcounter(0), 3: vcounter(0)},
        OID_IF_ALIAS: {1: vstr("uplink-core"), 2: vstr("access-port"), 3: vstr("spare")},
        OID_IF_IN_DISCARDS: {1: vcounter(0), 2: vcounter(0), 3: vcounter(0)},
        OID_IF_OUT_DISCARDS: {1: vcounter(0), 2: vcounter(0), 3: vcounter(0)},
    }


def _make_agent(columns=None, scalars=None, **kwargs):
    return FakeAgent(
        _std_scalars() if scalars is None else scalars,
        _base_columns() if columns is None else columns,
        **kwargs,
    )


def _collect(agent, **conf):
    data = {
        "name": "SW-INV-01",
        "host": "192.0.2.10",
        "vendor": "huawei_vrp",
        "snmp_community": "public",
        "send_fn": agent,
    }
    data.update(conf)
    return collect_snmp(data)


# ===========================================================================
# BER / OID / INTEGER unit tests
# ===========================================================================
class BerOidTests(unittest.TestCase):
    def test_oid_roundtrip_common_values(self):
        oids = [
            "1.3.6.1.2.1.1.1.0",
            "1.3.6.1.2.1.31.1.1.1.1",
            "1.3.6.1.2.1.2.2.1.8.3",
            "1.3.6.1.4.1.2011.6.1.1.1.1.2.0",
            "2.999.123456789.0",
            "0.0",
            "1.39.0",
        ]
        for oid in oids:
            with self.subTest(oid=oid):
                encoded = snmp.encode_oid(oid)
                self.assertEqual(encoded[0], 0x06)
                self.assertEqual(snmp.decode_oid(encoded), oid)

    def test_oid_normalises_leading_dot_and_zero_padding(self):
        self.assertEqual(snmp.normalize_oid(".1.3.6.1.2.1.1.1.0"), "1.3.6.1.2.1.1.1.0")
        self.assertEqual(snmp.normalize_oid(" 1.03.06.01 "), "1.3.6.1")
        self.assertEqual(snmp.decode_oid(snmp.encode_oid(".1.3.6.1.2.1.1.1.0")),
                         "1.3.6.1.2.1.1.1.0")

    def test_oid_known_rfc_encoding_bytes(self):
        self.assertEqual(snmp.encode_oid("1.3.6.1.2.1.1.1.0"),
                         bytes.fromhex("06082b06010201010100"))
        self.assertEqual(snmp.encode_oid("1.3.6.1.2.1.31.1.1.1.1"),
                         bytes.fromhex("060a2b060102011f01010101"))

    def test_oid_rejects_invalid_input(self):
        for bad in ["", ".", "1", "3.1", "1.40", "abc", "1..3", "1.3.-1", None, 123]:
            with self.subTest(bad=bad):
                with self.assertRaises(SnmpError):
                    snmp.encode_oid(bad)

    def test_oid_decode_rejects_malformed_tlv(self):
        cases = [
            _tlv(0x06, b""),            # empty OID content
            _tlv(0x06, b"\x2b\x81"),    # truncated subidentifier
            _tlv(0x06, b"\x2b\x80\x01"),  # non-minimal leading 0x80
            _tlv(0x04, b"\x2b\x06"),    # wrong tag
        ]
        for data in cases:
            with self.subTest(data=data.hex()):
                with self.assertRaises(SnmpError):
                    snmp.decode_oid(data)

    def test_tlv_roundtrip_short_and_long_lengths(self):
        for size in [0, 1, 2, 127, 128, 255, 256, 1024, 70000]:
            content = bytes((i % 251 for i in range(size)))
            with self.subTest(size=size):
                encoded = snmp.encode_tlv(0x04, content)
                tag, decoded, end = snmp.decode_tlv(encoded, 0)
                self.assertEqual(tag, 0x04)
                self.assertEqual(decoded, content)
                self.assertEqual(end, len(encoded))

    def test_tlv_long_form_header_bytes(self):
        self.assertEqual(snmp.encode_tlv(0x04, b"x" * 128)[:3], b"\x04\x81\x80")
        self.assertEqual(snmp.encode_tlv(0x04, b"x" * 256)[:4], b"\x04\x82\x01\x00")
        self.assertEqual(snmp.encode_tlv(0x05, b""), b"\x05\x00")

    def test_decode_tlv_sequential_offsets(self):
        blob = _tlv(0x02, b"\x05") + _tlv(0x04, b"abc") + _tlv(0x05, b"")
        tag1, c1, end1 = snmp.decode_tlv(blob, 0)
        tag2, c2, end2 = snmp.decode_tlv(blob, end1)
        tag3, c3, end3 = snmp.decode_tlv(blob, end2)
        self.assertEqual((tag1, c1), (0x02, b"\x05"))
        self.assertEqual((tag2, c2), (0x04, b"abc"))
        self.assertEqual((tag3, c3), (0x05, b""))
        self.assertEqual(end3, len(blob))

    def test_decode_tlv_rejects_malformed_bytes(self):
        cases = [
            b"",
            b"\x30",
            b"\x30\x82\x01",            # truncated length field
            b"\x30\x05ab",              # length beyond data
            b"\x30\x80\x00\x00",          # indefinite length
            b"\x1f\x01\x00",            # high tag number form
            b"\x04\x85\x00\x00\x00\x00\x00",  # length field count > 4
        ]
        for data in cases:
            with self.subTest(data=data.hex()):
                with self.assertRaises(SnmpError):
                    snmp.decode_tlv(data, 0)
        with self.assertRaises(SnmpError):
            snmp.decode_tlv(b"\x05\x00", -1)
        with self.assertRaises(SnmpError):
            snmp.decode_tlv(b"\x05\x00", 2)
        with self.assertRaises(SnmpError):
            snmp.decode_tlv("not-bytes", 0)

    def test_integer_roundtrip_and_known_encodings(self):
        values = [0, 1, 127, 128, 255, 256, 32767, 32768, 2**31 - 1,
                  -1, -128, -129, -32768, 2**63, -(2**63)]
        for value in values:
            with self.subTest(value=value):
                self.assertEqual(snmp.decode_integer(snmp.encode_integer(value)), value)
        self.assertEqual(snmp.encode_integer(0), b"\x02\x01\x00")
        self.assertEqual(snmp.encode_integer(127), b"\x02\x01\x7f")
        self.assertEqual(snmp.encode_integer(128), b"\x02\x02\x00\x80")
        self.assertEqual(snmp.encode_integer(255), b"\x02\x02\x00\xff")
        self.assertEqual(snmp.encode_integer(-1), b"\x02\x01\xff")
        self.assertEqual(snmp.encode_integer(-128), b"\x02\x01\x80")
        self.assertEqual(snmp.encode_integer(-129), b"\x02\x02\xff\x7f")

    def test_decode_integer_rejects_bad_tlv(self):
        for data in [_tlv(0x02, b""), _tlv(0x04, b"\x01"), b"\x02\x02\x01"]:
            with self.subTest(data=data.hex()):
                with self.assertRaises(SnmpError):
                    snmp.decode_integer(data)
        with self.assertRaises(SnmpError):
            snmp.encode_tlv("x", b"")
        with self.assertRaises(SnmpError):
            snmp.encode_tlv(0x04, "not-bytes")


# ===========================================================================
# Request encoding tests
# ===========================================================================
class RequestBuildTests(unittest.TestCase):
    OIDS = [OID_SYS_DESCR, OID_SYS_NAME, OID_IF_NUMBER]

    def test_build_request_2c_structure(self):
        payload = snmp.build_request("2c", "public", snmp.PDU_GET, self.OIDS,
                                     request_id=4242)
        req = _parse_request(payload)
        self.assertEqual(req["version"], 1)
        self.assertEqual(req["community"], b"public")
        self.assertEqual(req["pdu"], 0xA0)
        self.assertEqual(req["request_id"], 4242)
        self.assertEqual(req["error_status"], 0)
        self.assertEqual(req["error_index"], 0)
        self.assertEqual(req["varbinds"], self.OIDS)

    def test_build_request_known_hex_for_single_oid(self):
        payload = snmp.build_request("2c", "public", snmp.PDU_GET,
                                     [OID_SYS_DESCR], request_id=7)
        self.assertEqual(payload.hex(),
                         "302602010104067075626c6963a019020107020100020100300e300c"
                         "06082b060102010101000500")

    def test_build_request_version_aliases(self):
        cases = [("2c", 1), ("v2c", 1), ("v2", 1), ("2", 1), ("V2C", 1),
                 ("1", 0), ("v1", 0), ("V1", 0), (0, 0), (1, 1), (2, 1)]
        for version, expected in cases:
            with self.subTest(version=version):
                req = _parse_request(snmp.build_request(
                    version, "public", snmp.PDU_GET, [OID_SYS_DESCR], request_id=1))
                self.assertEqual(req["version"], expected)

    def test_build_request_rejects_unknown_version(self):
        for version in ["3", "v3", "snmpv3", "bogus", 3, True]:
            with self.subTest(version=version):
                with self.assertRaises(SnmpError):
                    snmp.build_request(version, "public", snmp.PDU_GET,
                                       [OID_SYS_DESCR], request_id=1)

    def test_build_request_getnext_pdu_tag(self):
        req = _parse_request(snmp.build_request(
            "2c", "public", snmp.PDU_GETNEXT, [OID_IF_NAME], request_id=9))
        self.assertEqual(req["pdu"], 0xA1)
        self.assertEqual(req["varbinds"], [OID_IF_NAME])

    def test_build_request_rejects_non_read_pdu_types(self):
        for pdu in [snmp.PDU_RESPONSE, 0xA3, 0x00]:
            with self.subTest(pdu=pdu):
                with self.assertRaises(SnmpError):
                    snmp.build_request("2c", "public", pdu, [OID_SYS_DESCR], request_id=1)

    def test_build_request_community_utf8_and_bytes(self):
        req = _parse_request(snmp.build_request(
            "2c", "公共团体", snmp.PDU_GET, [OID_SYS_DESCR], request_id=1))
        self.assertEqual(req["community"], "公共团体".encode("utf-8"))
        req = _parse_request(snmp.build_request(
            "2c", b"\x00\xff", snmp.PDU_GET, [OID_SYS_DESCR], request_id=1))
        self.assertEqual(req["community"], b"\x00\xff")
        with self.assertRaises(SnmpError):
            snmp.build_request("2c", 123, snmp.PDU_GET, [OID_SYS_DESCR], request_id=1)

    def test_build_request_empty_oid_list(self):
        req = _parse_request(snmp.build_request("2c", "public", snmp.PDU_GET, [],
                                                request_id=3))
        self.assertEqual(req["varbinds"], [])
        self.assertEqual(req["pdu"], 0xA0)

    def test_build_request_single_oid_string_and_bad_oids(self):
        req = _parse_request(snmp.build_request(
            "2c", "public", snmp.PDU_GET, OID_SYS_DESCR, request_id=4))
        self.assertEqual(req["varbinds"], [OID_SYS_DESCR])
        for bad in [["1.3.bad"], 123, None]:
            with self.subTest(bad=bad):
                with self.assertRaises(SnmpError):
                    snmp.build_request("2c", "public", snmp.PDU_GET, bad, request_id=1)

    def test_request_ids_are_positive_and_increment(self):
        req1 = _parse_request(snmp.build_request(
            "2c", "public", snmp.PDU_GET, [OID_SYS_DESCR]))
        req2 = _parse_request(snmp.build_request(
            "2c", "public", snmp.PDU_GET, [OID_SYS_DESCR]))
        self.assertGreater(req1["request_id"], 0)
        self.assertGreater(req2["request_id"], 0)
        self.assertNotEqual(req1["request_id"], req2["request_id"])


# ===========================================================================
# Response decoding tests
# ===========================================================================
class ResponseDecodeTests(unittest.TestCase):
    def test_parse_response_all_value_types(self):
        oids = [f"1.3.6.1.4.1.9999.{i}.0" for i in range(1, 18)]
        cases = [
            (vint(-5), -5, None),
            (vint(0), 0, None),
            (vint(2147483647), 2147483647, None),
            (vstr("核心交换机"), "核心交换机", None),
            (vstr("SW-1"), "SW-1", None),
            (vbytes(b"\xff\xfe\x00"), b"\xff\xfe\x00", None),
            (vnull(), None, None),
            (void("1.3.6.1.2.1.1.2.0"), "1.3.6.1.2.1.1.2.0", None),
            (vip("10.0.0.1"), "10.0.0.1", None),
            (vcounter(4294967295), 4294967295, None),
            (vgauge(123), 123, None),
            (vticks(123456), 123456, None),
            (vopaque(b"\x01\x02opaque"), b"\x01\x02opaque", None),
            (vcounter64(2**40), 2**40, None),
            (vnosuch(), None, "noSuchObject"),
            (vnoinst(), None, "noSuchInstance"),
            (vend(), None, "endOfMibView"),
        ]
        varbinds = [(oids[i], val) for i, (val, _expected, _exc) in enumerate(cases)]
        data = _response_bytes(varbinds, request_id=321, version=1, community="public")
        resp = snmp.parse_response(data)
        self.assertEqual(resp.version, 1)
        self.assertEqual(resp.community, b"public")
        self.assertEqual(resp.pdu_type, 0xA2)
        self.assertEqual(resp.request_id, 321)
        self.assertEqual(resp.error_status, 0)
        self.assertEqual(resp.error_index, 0)
        self.assertEqual(len(resp.varbinds), len(cases))
        for vb, (oid, (_val, expected, exc)) in zip(resp.varbinds, zip(oids, cases)):
            self.assertEqual(vb.oid, oid)
            self.assertEqual(vb.value, expected)
            self.assertEqual(vb.exception, exc)

    def test_parse_response_error_status_carries_status_and_index(self):
        for status, index, name in [(1, 0, "tooBig"), (2, 1, "noSuchName"),
                                    (5, 0, "genErr"), (16, 2, "authorizationError")]:
            data = _response_bytes([], error_status=status, error_index=index)
            with self.subTest(status=status):
                with self.assertRaises(SnmpError) as ctx:
                    snmp.parse_response(data)
                self.assertEqual(ctx.exception.status, status)
                self.assertEqual(ctx.exception.index, index)
                msg = str(ctx.exception)
                self.assertIn(str(status), msg)
                self.assertIn(str(index), msg)
                self.assertIn(name, msg)

    def test_parse_response_rejects_non_response_pdu(self):
        for pdu in [0xA0, 0xA1]:
            data = _response_bytes([(OID_SYS_DESCR, vstr("x"))], pdu_tag=pdu)
            with self.subTest(pdu=pdu):
                with self.assertRaises(SnmpError):
                    snmp.parse_response(data)

    def test_parse_response_rejects_bad_versions_and_outer_tag(self):
        with self.assertRaises(SnmpError):
            snmp.parse_response(_response_bytes([(OID_SYS_DESCR, vstr("x"))], version=3))
        with self.assertRaises(SnmpError):
            snmp.parse_response(_tlv(0x04, b"abc"))
        with self.assertRaises(SnmpError):
            snmp.parse_response(b"")
        with self.assertRaises(SnmpError):
            snmp.parse_response("text")

    def test_parse_response_rejects_bad_value_encodings(self):
        cases = [
            _response_bytes([(OID_SYS_DESCR, T(0x47, b"\x01"))]),  # unknown value tag
            _response_bytes([(OID_SYS_DESCR, T(0x40, b"\x01\x02\x03"))]),  # bad IpAddress len
            _response_bytes([(OID_SYS_DESCR, T(0x41, b""))]),  # empty unsigned
            _response_bytes([(OID_SYS_DESCR, T(0x02, b""))]),  # empty integer
        ]
        for data in cases:
            with self.subTest(data=data.hex()[:40]):
                with self.assertRaises(SnmpError):
                    snmp.parse_response(data)

    def test_parse_response_rejects_every_truncated_prefix(self):
        data = _response_bytes([(OID_SYS_DESCR, vstr("descr")),
                                (OID_SYS_NAME, vstr("sw1"))], request_id=77)
        self.assertEqual(len(snmp.parse_response(data).varbinds), 2)
        for cut in range(1, len(data)):
            with self.subTest(cut=cut):
                with self.assertRaises(SnmpError):
                    snmp.parse_response(data[:cut])

    def test_parse_response_rejects_structurally_wrong_sequences(self):
        # SEQUENCE { INTEGER 1, OCTET STRING "public" } - missing PDU
        body = _int_tlv(1) + _tlv(0x04, b"public")
        with self.assertRaises(SnmpError):
            snmp.parse_response(_tlv(0x30, body))
        # RESPONSE PDU whose request-id is an OCTET STRING rather than INTEGER
        pdu_body = (_tlv(0x04, b"rid") + _int_tlv(0) + _int_tlv(0) + _tlv(0x30, b""))
        message = _int_tlv(1) + _tlv(0x04, b"public") + _tlv(0xA2, pdu_body)
        with self.assertRaises(SnmpError):
            snmp.parse_response(_tlv(0x30, message))


# ===========================================================================
# snmp_get tests
# ===========================================================================
class SnmpGetTests(unittest.TestCase):
    HOST = "192.0.2.1"
    COMM = "public"

    def test_get_one_request_with_all_oid_value_types(self):
        oids = [f"1.3.6.1.4.1.9999.{i}.0" for i in range(1, 11)]
        scalars = {
            oids[0]: vstr("descr"),
            oids[1]: vint(42),
            oids[2]: void("1.3.6.1.2.1.1.2.0"),
            oids[3]: vticks(123456),
            oids[4]: vcounter(4294967295),
            oids[5]: vgauge(99),
            oids[6]: vip("192.0.2.1"),
            oids[7]: vcounter64(2**40),
            oids[8]: vopaque(b"\x00\x01"),
            oids[9]: vbytes(b"\xff\xfe"),
        }
        agent = FakeAgent(scalars, {})
        out = snmp_get(self.HOST, self.COMM, oids, send_fn=agent)
        self.assertEqual(out, {
            oids[0]: "descr",
            oids[1]: 42,
            oids[2]: "1.3.6.1.2.1.1.2.0",
            oids[3]: 123456,
            oids[4]: 4294967295,
            oids[5]: 99,
            oids[6]: "192.0.2.1",
            oids[7]: 2**40,
            oids[8]: b"\x00\x01",
            oids[9]: b"\xff\xfe",
        })
        self.assertEqual(len(agent.requests), 1)
        req = agent.requests[0]
        self.assertEqual(req["pdu"], 0xA0)
        self.assertEqual(req["version"], 1)
        self.assertEqual(req["community"], b"public")
        self.assertEqual(req["varbinds"], oids)
        self.assertEqual(req["error_status"], 0)
        self.assertEqual(req["error_index"], 0)
        self.assertIsInstance(req["request_id"], int)

    def test_get_single_oid_string_and_leading_dot_canonical_key(self):
        agent = _make_agent()
        out = snmp_get(self.HOST, self.COMM, "." + OID_SYS_NAME, send_fn=agent)
        self.assertEqual(out, {OID_SYS_NAME: SYS_NAME})
        self.assertEqual(agent.requests[0]["varbinds"], [OID_SYS_NAME])

    def test_get_missing_oid_decodes_to_none(self):
        agent = FakeAgent(_std_scalars(), {})
        out = snmp_get(self.HOST, self.COMM, ["1.3.6.1.4.1.9999.404.0"], send_fn=agent)
        self.assertEqual(out, {"1.3.6.1.4.1.9999.404.0": None})
        # noSuchInstance also maps to None
        missing = "1.3.6.1.4.1.9999.405.0"
        sender = lambda payload: _response_bytes([(missing, vnoinst())])
        self.assertEqual(snmp_get(self.HOST, self.COMM, [missing], send_fn=sender),
                         {missing: None})

    def test_get_error_status_raises_with_status_and_index(self):
        agent = _make_agent(error_status=2, error_index=1)
        with self.assertRaises(SnmpError) as ctx:
            snmp_get(self.HOST, self.COMM, [OID_SYS_DESCR, OID_SYS_NAME], send_fn=agent)
        self.assertEqual(ctx.exception.status, 2)
        self.assertEqual(ctx.exception.index, 1)
        self.assertIn("noSuchName", str(ctx.exception))
        self.assertEqual(len(agent.requests), 1)

    def test_get_v1_missing_oid_error_status_raises(self):
        agent = FakeAgent(_std_scalars(), {}, version=0)
        with self.assertRaises(SnmpError) as ctx:
            snmp_get(self.HOST, self.COMM, [OID_SYS_DESCR, "1.3.6.1.4.1.9999.1.0"],
                     version="1", send_fn=agent)
        self.assertEqual(ctx.exception.status, 2)
        self.assertEqual(ctx.exception.index, 2)
        self.assertEqual(agent.requests[0]["version"], 0)

    def test_get_empty_oids_returns_empty_without_transport(self):
        def boom(payload):
            raise AssertionError("transport must not be called for empty oids")

        self.assertEqual(snmp_get(self.HOST, self.COMM, [], send_fn=boom), {})
        self.assertEqual(snmp_get(self.HOST, self.COMM, (), send_fn=boom), {})

    def test_get_empty_or_varbindless_response_raises(self):
        with self.assertRaises(SnmpError):
            snmp_get(self.HOST, self.COMM, [OID_SYS_DESCR], retries=0,
                     send_fn=lambda payload: b"")
        with self.assertRaises(SnmpError) as ctx:
            snmp_get(self.HOST, self.COMM, [OID_SYS_DESCR], retries=0,
                     send_fn=lambda payload: _response_bytes([]))
        self.assertIn("varbind", str(ctx.exception))

    def test_get_retries_timeout_then_succeeds(self):
        agent = _make_agent()
        calls = {"n": 0}
        payloads = []

        def flaky(payload):
            calls["n"] += 1
            payloads.append(payload)
            if calls["n"] <= 2:
                raise socket.timeout("simulated timeout")
            return agent(payload)

        out = snmp_get(self.HOST, self.COMM, [OID_SYS_DESCR], retries=2,
                       send_fn=flaky)
        self.assertEqual(out, {OID_SYS_DESCR: SYS_DESCR})
        self.assertEqual(calls["n"], 3)
        self.assertEqual(len(set(payloads)), 1)  # same request re-sent on retry

    def test_get_oserror_retries_exhausted(self):
        calls = {"n": 0}

        def failing(payload):
            calls["n"] += 1
            raise OSError("network down")

        with self.assertRaises(SnmpError) as ctx:
            snmp_get(self.HOST, self.COMM, [OID_SYS_DESCR], retries=1, send_fn=failing)
        self.assertEqual(calls["n"], 2)
        self.assertIn("OSError", str(ctx.exception))
        self.assertIn("2", str(ctx.exception))

    def test_get_zero_retries_attempts_once(self):
        calls = {"n": 0}

        def failing(payload):
            calls["n"] += 1
            raise socket.timeout("timeout")

        with self.assertRaises(SnmpError):
            snmp_get(self.HOST, self.COMM, [OID_SYS_DESCR], retries=0, send_fn=failing)
        self.assertEqual(calls["n"], 1)

    def test_get_send_fn_snmp_error_is_retried_then_wrapped(self):
        calls = {"n": 0}

        def failing(payload):
            calls["n"] += 1
            raise SnmpError("boom")

        with self.assertRaises(SnmpError) as ctx:
            snmp_get(self.HOST, self.COMM, [OID_SYS_DESCR], retries=1, send_fn=failing)
        self.assertEqual(calls["n"], 2)
        self.assertIn("boom", str(ctx.exception))

    def test_get_send_fn_returning_non_bytes_raises(self):
        with self.assertRaises(SnmpError) as ctx:
            snmp_get(self.HOST, self.COMM, [OID_SYS_DESCR], retries=0,
                     send_fn=lambda payload: "not bytes")
        self.assertIn("bytes", str(ctx.exception))

    def test_get_ignores_mismatched_request_id_leniently(self):
        sender = lambda payload: _response_bytes([(OID_SYS_DESCR, vstr("v"))],
                                                 request_id=999999)
        self.assertEqual(snmp_get(self.HOST, self.COMM, [OID_SYS_DESCR], send_fn=sender),
                         {OID_SYS_DESCR: "v"})

    def test_get_malformed_response_raises_snmp_error(self):
        valid = _response_bytes([(OID_SYS_DESCR, vstr("v"))])
        cases = [b"\x00", b"\x30\x00", b"\x30\x82\x01", b"\xff" * 10,
                 valid[:5], valid[:-1]]
        for data in cases:
            with self.subTest(data=data.hex()[:30]):
                with self.assertRaises(SnmpError):
                    snmp_get(self.HOST, self.COMM, [OID_SYS_DESCR], retries=0,
                             send_fn=lambda payload, d=data: d)

    def test_get_invalid_arguments_raise_snmp_error(self):
        agent = _make_agent()
        cases = [
            {"host": "", "send_fn": agent},
            {"host": None, "send_fn": agent},
            {"host": "   ", "send_fn": agent},
            {"port": 0, "send_fn": agent},
            {"port": 70000, "send_fn": agent},
            {"port": "abc", "send_fn": agent},
            {"timeout": 0, "send_fn": agent},
            {"timeout": -1, "send_fn": agent},
            {"timeout": "abc", "send_fn": agent},
            {"retries": -1, "send_fn": agent},
            {"version": "v3", "send_fn": agent},
            {"send_fn": 123},
            {"community": None, "send_fn": agent},
        ]
        for case in cases:
            kwargs = dict(case)
            host = kwargs.pop("host", self.HOST)
            community = kwargs.pop("community", self.COMM)
            with self.subTest(case=str(case)[:60]):
                with self.assertRaises(SnmpError):
                    snmp_get(host, community, [OID_SYS_DESCR], **kwargs)
        with self.assertRaises(SnmpError):
            snmp_get(self.HOST, self.COMM, 12345, send_fn=agent)


# ===========================================================================
# snmp_walk_column tests
# ===========================================================================
class SnmpWalkTests(unittest.TestCase):
    HOST = "192.0.2.1"
    COMM = "public"

    def test_walk_column_returns_rows_then_stops_on_end_of_mib(self):
        agent = _make_agent()
        rows = snmp_walk_column(self.HOST, self.COMM, OID_IF_NAME, send_fn=agent)
        self.assertEqual(rows, [
            (f"{OID_IF_NAME}.1", "GigabitEthernet0/0/1"),
            (f"{OID_IF_NAME}.2", "GigabitEthernet0/0/2"),
            (f"{OID_IF_NAME}.3", "GigabitEthernet0/0/3"),
        ])
        self.assertEqual(len(agent.requests), 4)
        self.assertTrue(all(r["pdu"] == 0xA1 for r in agent.requests))
        self.assertEqual([r["varbinds"][0] for r in agent.requests],
                         [OID_IF_NAME, f"{OID_IF_NAME}.1", f"{OID_IF_NAME}.2",
                          f"{OID_IF_NAME}.3"])

    def test_walk_column_stops_when_oid_leaves_subtree(self):
        agent = _make_agent()
        rows = snmp_walk_column(self.HOST, self.COMM, OID_IF_DESCR, send_fn=agent)
        self.assertEqual(rows, [
            (f"{OID_IF_DESCR}.1", "GE0/0/1"),
            (f"{OID_IF_DESCR}.2", "GE0/0/2"),
            (f"{OID_IF_DESCR}.3", "GE0/0/3"),
        ])
        # 4th GETNEXT returned an ifType entry (outside ifDescr subtree) -> stop
        self.assertEqual(len(agent.requests), 4)
        self.assertTrue(all(r["pdu"] == 0xA1 for r in agent.requests))

    def test_walk_column_stops_on_end_of_mib_view(self):
        agent = FakeAgent(_std_scalars(), {OID_IF_NAME: {1: vstr("a"), 2: vstr("b")}})
        rows = snmp_walk_column(self.HOST, self.COMM, OID_IF_NAME, send_fn=agent)
        self.assertEqual(rows, [(f"{OID_IF_NAME}.1", "a"), (f"{OID_IF_NAME}.2", "b")])
        self.assertEqual(len(agent.requests), 3)

    def test_walk_column_stops_on_terminal_varbind_values(self):
        base = "1.3.6.1.2.1.2.2.1.8"
        terminal = [("noSuchObject", vnosuch()), ("noSuchInstance", vnoinst()),
                    ("endOfMibView", vend()), ("NULL", vnull())]
        for label, val in terminal:
            calls = []

            def sender(payload, val=val, calls=calls):
                calls.append(_parse_request(payload))
                return _response_bytes([(base + ".1", val)])

            with self.subTest(label=label):
                self.assertEqual(
                    snmp_walk_column(self.HOST, self.COMM, base, send_fn=sender), [])
                self.assertEqual(len(calls), 1)

    def test_walk_column_stops_on_none_after_rows(self):
        base = "1.3.6.1.2.1.2.2.1.9"
        responses = [
            _response_bytes([(base + ".1", vint(7))]),
            _response_bytes([(base + ".2", vnull())]),
        ]
        calls = []

        def sender(payload):
            calls.append(payload)
            return responses[len(calls) - 1]

        rows = snmp_walk_column(self.HOST, self.COMM, base, send_fn=sender)
        self.assertEqual(rows, [(base + ".1", 7)])
        self.assertEqual(len(calls), 2)

    def test_walk_column_loop_guard_same_oid(self):
        base = "1.3.6.1.2.1.2.2.1.9"
        calls = []

        def sender(payload):
            calls.append(_parse_request(payload))
            return _response_bytes([(base + ".1", vint(1))])

        rows = snmp_walk_column(self.HOST, self.COMM, base, send_fn=sender)
        self.assertEqual(rows, [(base + ".1", 1)])
        self.assertEqual(len(calls), 2)

    def test_walk_column_loop_guard_decreasing_oid(self):
        base = "1.3.6.1.2.1.2.2.1.9"
        responses = [
            _response_bytes([(base + ".5", vint(5))]),
            _response_bytes([(base + ".2", vint(2))]),
        ]
        calls = []

        def sender(payload):
            calls.append(payload)
            return responses[len(calls) - 1]

        rows = snmp_walk_column(self.HOST, self.COMM, base, send_fn=sender)
        self.assertEqual(rows, [(base + ".5", 5)])
        self.assertEqual(len(calls), 2)

    def test_walk_column_max_rows(self):
        columns = {OID_IF_NAME: {i: vstr(f"port{i}") for i in range(1, 8)}}
        agent = FakeAgent(_std_scalars(), columns)
        rows = snmp_walk_column(self.HOST, self.COMM, OID_IF_NAME, max_rows=3,
                                send_fn=agent)
        self.assertEqual([r[0] for r in rows],
                         [f"{OID_IF_NAME}.{i}" for i in (1, 2, 3)])
        self.assertEqual(len(agent.requests), 3)

    def test_walk_column_max_rows_zero_does_not_call_transport(self):
        def boom(payload):
            raise AssertionError("transport must not be called")

        self.assertEqual(snmp_walk_column(self.HOST, self.COMM, OID_IF_NAME,
                                          max_rows=0, send_fn=boom), [])
        with self.assertRaises(SnmpError):
            snmp_walk_column(self.HOST, self.COMM, OID_IF_NAME, max_rows=-1,
                             send_fn=boom)

    def test_walk_column_prefix_edge_does_not_match_next_column(self):
        base = "1.3.6.1.2.1.31.1.1.1.1"
        sibling = "1.3.6.1.2.1.31.1.1.1.10.1"  # "1.10" is NOT a child of "...1.1"
        calls = []

        def sender(payload):
            calls.append(payload)
            return _response_bytes([(sibling, vint(9))])

        rows = snmp_walk_column(self.HOST, self.COMM, base, send_fn=sender)
        self.assertEqual(rows, [])
        self.assertEqual(len(calls), 1)

    def test_walk_column_error_status_raises(self):
        for status in (1, 5, 16):
            agent = _make_agent(error_status=status, error_index=0)
            with self.subTest(status=status):
                with self.assertRaises(SnmpError) as ctx:
                    snmp_walk_column(self.HOST, self.COMM, OID_IF_NAME, send_fn=agent)
                self.assertEqual(ctx.exception.status, status)

    def test_walk_column_v1_no_such_name_terminates_gracefully(self):
        agent = _make_agent(version=0)
        rows = snmp_walk_column(self.HOST, self.COMM, OID_IF_NAME, version="1",
                                send_fn=agent)
        self.assertEqual([r[0] for r in rows],
                         [f"{OID_IF_NAME}.{i}" for i in (1, 2, 3)])
        self.assertEqual(len(agent.requests), 4)
        self.assertTrue(all(r["version"] == 0 for r in agent.requests))
        # a column missing from the MIB: first GETNEXT is noSuchName -> []
        agent2 = _make_agent(version=0)
        absent = "1.3.6.1.2.1.47.1.1.1.1.2"
        self.assertEqual(
            snmp_walk_column(self.HOST, self.COMM, absent, version="v1",
                             send_fn=agent2), [])

    def test_walk_column_retry_on_timeout(self):
        agent = _make_agent()
        calls = {"n": 0}

        def flaky(payload):
            calls["n"] += 1
            if calls["n"] == 1:
                raise socket.timeout("simulated timeout")
            return agent(payload)

        rows = snmp_walk_column(self.HOST, self.COMM, OID_IF_NAME, retries=1,
                                send_fn=flaky)
        self.assertEqual(len(rows), 3)
        self.assertEqual(calls["n"], 5)  # 4 logical requests, first retried once

    def test_walk_column_invalid_arguments_raise(self):
        agent = _make_agent()
        with self.assertRaises(SnmpError):
            snmp_walk_column(self.HOST, self.COMM, "not-an-oid", send_fn=agent)
        with self.assertRaises(SnmpError):
            snmp_walk_column(self.HOST, self.COMM, OID_IF_NAME, version="v3",
                             send_fn=agent)
        with self.assertRaises(SnmpError):
            snmp_walk_column(self.HOST, self.COMM, OID_IF_NAME, max_rows="many",
                             send_fn=agent)
        with self.assertRaises(SnmpError):
            snmp_walk_column("", self.COMM, OID_IF_NAME, send_fn=agent)


# ===========================================================================
# collect_snmp evidence tests
# ===========================================================================
class CollectSnmpTests(unittest.TestCase):
    def _expected_if1(self):
        return {
            "name": "GigabitEthernet0/0/1",
            "kind": "physical",
            "link_type": None,
            "pvid": None,
            "allow_pass": [],
            "stp": None,
            "shutdown": False,
            "ip": None,
            "if_index": 1,
            "if_type": 6,
            "speed_bps": 1_000_000_000,
            "admin_status": "up",
            "oper_status": "up",
            "description": "uplink-core",
        }

    def test_collect_evidence_shape_and_values(self):
        agent = _make_agent()
        ev = _collect(agent, snmp_community="s3cret-public")
        self.assertEqual(ev["schema"], "netops.device-evidence.v1")
        meta = ev["meta"]
        self.assertEqual(meta["device"], SYS_NAME)
        self.assertEqual(meta["version"], "Huawei Versatile Routing Platform Software")
        self.assertEqual(meta["vendor"], "huawei_vrp")
        self.assertEqual(meta["vendor_label"], "华为 VRP")
        self.assertEqual(meta["source"], "snmp:192.0.2.10")
        self.assertEqual(meta["mode"], "online")
        self.assertIs(meta["mutated"], False)
        self.assertEqual(meta["commands"], [])
        self.assertEqual(meta["collector"], "snmp")
        parsed_ts = datetime.datetime.fromisoformat(meta["ts"])
        self.assertIsNotNone(parsed_ts.tzinfo)

        self.assertEqual(list(ev["interfaces"]), [
            "GigabitEthernet0/0/1", "GigabitEthernet0/0/2", "GigabitEthernet0/0/3"])
        self.assertEqual(ev["interfaces"]["GigabitEthernet0/0/1"], self._expected_if1())
        if3 = ev["interfaces"]["GigabitEthernet0/0/3"]
        self.assertEqual(if3["if_index"], 3)
        self.assertEqual(if3["speed_bps"], 100_000_000)
        self.assertEqual(if3["description"], "spare")

        self.assertEqual(ev["interface_brief"], [
            {"name": "GigabitEthernet0/0/1", "phy": "up", "protocol": "up",
             "in_errors": 0, "out_errors": 0, "in_discards": 0, "out_discards": 0},
            {"name": "GigabitEthernet0/0/2", "phy": "up", "protocol": "up",
             "in_errors": 0, "out_errors": 0, "in_discards": 0, "out_discards": 0},
            {"name": "GigabitEthernet0/0/3", "phy": "up", "protocol": "up",
             "in_errors": 0, "out_errors": 0, "in_discards": 0, "out_discards": 0},
        ])
        self.assertEqual(ev["stp"], {"mode": None, "disabled_ports": []})
        self.assertEqual(ev["routing"], {
            "default_routes": [], "static_routes": [],
            "dynamic_protocols": [], "has_default_route": False})
        self.assertEqual(ev["security"], {})
        self.assertEqual(ev["errors"], [])
        self.assertEqual(ev["vlans"], [])
        self.assertEqual(ev["vlan_details"], {})
        self.assertEqual(ev["snmp"], {
            "sys_descr": SYS_DESCR,
            "sys_name": SYS_NAME,
            "sys_uptime_s": 1235,
            "if_number": 3,
        })
        # GET scalar request went out first (one request for the 4 scalars)
        self.assertEqual(agent.requests[0]["pdu"], 0xA0)
        self.assertEqual(agent.requests[0]["varbinds"],
                         [OID_SYS_DESCR, OID_SYS_NAME, OID_SYS_UPTIME, OID_IF_NUMBER])

    def test_collect_community_never_stored_in_evidence(self):
        secret = "TopSecretCommunity-42"
        agent = _make_agent(fail_oids={OID_IF_ALIAS})
        ev = _collect(agent, snmp_community=secret)
        blob = json.dumps(ev, ensure_ascii=False)
        self.assertNotIn(secret, blob)
        self.assertNotIn("community", blob.lower())
        self.assertTrue(ev["errors"])

        def walk_keys(obj):
            if isinstance(obj, dict):
                for key, val in obj.items():
                    yield str(key)
                    yield from walk_keys(val)
            elif isinstance(obj, list):
                for item in obj:
                    yield from walk_keys(item)

        self.assertFalse(any("community" in k.lower() for k in walk_keys(ev)))
        self.assertTrue(all(r["community"] == secret.encode("utf-8")
                            for r in agent.requests))

    def test_collect_vendor_allowlist_and_labels(self):
        cases = [
            ("huawei_vrp", "huawei_vrp", "华为 VRP"),
            ("h3c_comware", "h3c_comware", "H3C Comware"),
            ("cisco_ios", "cisco_ios", "思科 IOS/IOS-XE"),
            ("ruijie_rgos", "ruijie_rgos", "锐捷 RGOS"),
            ("juniper_junos", "juniper_junos", "Juniper Junos"),
            ("zte_zxros", "zte_zxros", "中兴 ZXROS"),
            ("generic", "generic", "通用/未识别"),
            ("weird_vendor", "generic", "通用/未识别"),
            (None, "generic", "通用/未识别"),
        ]
        for raw, expected_vendor, expected_label in cases:
            agent = _make_agent()
            conf = {"name": "SW", "host": "192.0.2.10", "send_fn": agent}
            if raw is not None:
                conf["vendor"] = raw
            with self.subTest(raw=raw):
                ev = collect_snmp(conf)
                self.assertEqual(ev["meta"]["vendor"], expected_vendor)
                self.assertEqual(ev["meta"]["vendor_label"], expected_label)

    def test_collect_port_down_evidence_triggers_device_port_down_rule(self):
        columns = _base_columns()
        columns[OID_IF_OPER_STATUS][2] = vint(2)
        ev = _collect(_make_agent(columns=columns))
        row2 = ev["interface_brief"][1]
        self.assertEqual((row2["name"], row2["phy"], row2["protocol"]),
                         ("GigabitEthernet0/0/2", "down", "down"))
        self.assertFalse(ev["interfaces"]["GigabitEthernet0/0/2"]["shutdown"])
        self.assertEqual(ev["interfaces"]["GigabitEthernet0/0/2"]["oper_status"], "down")
        d = decide(ev, table_path=TABLE)
        self.assertEqual(d["diagnosis"], "设备端口 Down")
        self.assertEqual(d["confidence"], "high")
        self.assertEqual(d["action"], "ACT_PORT_RECOVER")
        self.assertTrue(any("GigabitEthernet0/0/2" in line for line in d["evidence"]))
        problems = analysis.config_problems(ev, d)
        self.assertIn("设备端口 Down", [p["item"] for p in problems])
        self.assertIn("设备端口 Down", analysis.config_summary(ev, d))

    def test_collect_admin_down_excluded_from_port_down_rule(self):
        columns = _base_columns()
        columns[OID_IF_ADMIN_STATUS][3] = vint(2)
        columns[OID_IF_OPER_STATUS][3] = vint(2)
        ev = _collect(_make_agent(columns=columns))
        if3 = ev["interfaces"]["GigabitEthernet0/0/3"]
        self.assertTrue(if3["shutdown"])
        self.assertEqual(if3["admin_status"], "down")
        self.assertEqual(if3["oper_status"], "down")
        brief3 = ev["interface_brief"][2]
        self.assertEqual((brief3["phy"], brief3["protocol"]), ("down", "down"))
        d = decide(ev, table_path=TABLE)
        self.assertEqual(d["diagnosis"], "正常")
        self.assertEqual(d["confidence"], "high")
        items = [p["item"] for p in analysis.config_problems(ev, d)]
        self.assertIn("管理性关闭端口", items)
        self.assertNotIn("设备端口 Down", items)

    def test_collect_healthy_device_diagnosis_normal_high(self):
        ev = _collect(_make_agent())
        d = decide(ev, table_path=TABLE)
        self.assertEqual(d["diagnosis"], "正常")
        self.assertEqual(d["confidence"], "high")
        self.assertEqual(d["action"], "ACT_NOOP")
        self.assertEqual(analysis.config_problems(ev, d), [])

    def test_collect_interface_errors_trigger_interface_error_rule(self):
        columns = _base_columns()
        columns[OID_IF_IN_ERRORS][2] = vcounter(5)
        columns[OID_IF_OUT_ERRORS][2] = vcounter(3)
        ev = _collect(_make_agent(columns=columns))
        row2 = ev["interface_brief"][1]
        self.assertEqual((row2["in_errors"], row2["out_errors"]), (5, 3))
        d = decide(ev, table_path=TABLE)
        self.assertEqual(d["diagnosis"], "接口错包/丢包")
        self.assertEqual(d["confidence"], "medium")
        self.assertEqual(d["action"], "ACT_PORT_DIAG")
        self.assertTrue(any("GigabitEthernet0/0/2(in=5,out=3)" in line
                            for line in d["evidence"]))
        self.assertIn("接口错包/丢包",
                      [p["item"] for p in analysis.config_problems(ev, d)])

    def test_collect_oper_status_testing_maps_to_unknown_not_port_down(self):
        columns = _base_columns()
        columns[OID_IF_OPER_STATUS][1] = vint(3)  # testing
        ev = _collect(_make_agent(columns=columns))
        if1 = ev["interfaces"]["GigabitEthernet0/0/1"]
        self.assertEqual(if1["oper_status"], "unknown")
        self.assertEqual(ev["interface_brief"][0]["phy"], "unknown")
        self.assertEqual(ev["interface_brief"][0]["protocol"], "unknown")
        self.assertEqual(decide(ev, table_path=TABLE)["diagnosis"], "正常")

    def test_collect_missing_admin_and_oper_defaults(self):
        columns = _base_columns()
        del columns[OID_IF_ADMIN_STATUS][1]
        del columns[OID_IF_OPER_STATUS][1]
        ev = _collect(_make_agent(columns=columns))
        if1 = ev["interfaces"]["GigabitEthernet0/0/1"]
        self.assertEqual(if1["admin_status"], "up")
        self.assertEqual(if1["oper_status"], "unknown")
        self.assertFalse(if1["shutdown"])
        self.assertEqual(ev["interface_brief"][0]["phy"], "unknown")
        self.assertEqual(decide(ev, table_path=TABLE)["diagnosis"], "正常")

    def test_collect_optional_column_failure_tolerated_and_recorded(self):
        failed = {OID_IF_ALIAS, OID_IF_IN_DISCARDS, OID_IF_OUT_DISCARDS}
        agent = _make_agent(fail_oids=failed)
        ev = _collect(agent)
        self.assertEqual(len(ev["errors"]), 3)
        self.assertEqual({e["oid"] for e in ev["errors"]}, failed)
        for err in ev["errors"]:
            self.assertEqual(err["section"], "snmp")
            self.assertIn("error", err)
        for entry in ev["interfaces"].values():
            self.assertIsNone(entry["description"])
        for row in ev["interface_brief"]:
            self.assertEqual(row["in_discards"], 0)
            self.assertEqual(row["out_discards"], 0)
        d = decide(ev, table_path=TABLE)
        self.assertEqual(d["diagnosis"], "正常")
        self.assertEqual(d["confidence"], "medium")
        self.assertEqual(len(ev["interfaces"]), 3)

    def test_collect_optional_columns_absent_cleanly_empty(self):
        columns = _base_columns()
        for oid in (OID_IF_ALIAS, OID_IF_IN_DISCARDS, OID_IF_OUT_DISCARDS):
            del columns[oid]
        ev = _collect(_make_agent(columns=columns))
        self.assertEqual(ev["errors"], [])
        self.assertIsNone(ev["interfaces"]["GigabitEthernet0/0/1"]["description"])
        self.assertEqual(ev["interface_brief"][0]["in_discards"], 0)
        self.assertEqual(ev["interface_brief"][0]["out_discards"], 0)
        self.assertEqual(decide(ev, table_path=TABLE)["diagnosis"], "正常")

    def test_collect_ifname_falls_back_to_ifdescr_then_index(self):
        columns = _base_columns()
        del columns[OID_IF_NAME][2]
        del columns[OID_IF_NAME][3]
        del columns[OID_IF_DESCR][3]
        ev = _collect(_make_agent(columns=columns))
        self.assertEqual(list(ev["interfaces"]),
                         ["GigabitEthernet0/0/1", "GE0/0/2", "if3"])
        self.assertEqual([r["name"] for r in ev["interface_brief"]],
                         ["GigabitEthernet0/0/1", "GE0/0/2", "if3"])
        self.assertEqual(ev["interfaces"]["GE0/0/2"]["if_index"], 2)
        self.assertEqual(ev["interfaces"]["if3"]["if_index"], 3)
        self.assertEqual(ev["interfaces"]["if3"]["description"], "spare")

    def test_collect_duplicate_ifnames_are_disambiguated(self):
        columns = _base_columns()
        columns[OID_IF_NAME][1] = vstr("Gi0/1")
        columns[OID_IF_NAME][2] = vstr("Gi0/1")
        ev = _collect(_make_agent(columns=columns))
        keys = list(ev["interfaces"])
        self.assertEqual(keys[:2], ["Gi0/1", "Gi0/1#2"])
        self.assertEqual([r["name"] for r in ev["interface_brief"]], keys)
        self.assertEqual(ev["interfaces"]["Gi0/1"]["description"], "uplink-core")
        self.assertEqual(ev["interfaces"]["Gi0/1#2"]["description"], "access-port")

    def test_collect_core_get_error_status_raises(self):
        agent = _make_agent(error_status=5, error_index=0)
        with self.assertRaises(SnmpError) as ctx:
            _collect(agent)
        self.assertEqual(ctx.exception.status, 5)
        self.assertEqual(len(agent.requests), 1)

    def test_collect_transport_failure_raises_after_retries(self):
        agent = _make_agent(fail_all=True)
        with self.assertRaises(SnmpError) as ctx:
            _collect(agent)
        self.assertIn("SNMP", str(ctx.exception))
        self.assertEqual(len(agent.requests), 2)  # default retries=1 -> 2 attempts

    def test_collect_core_sysdescr_sysname_missing_raises(self):
        scalars = _std_scalars()
        scalars[OID_SYS_DESCR] = vnosuch()
        scalars[OID_SYS_NAME] = vnosuch()
        with self.assertRaises(SnmpError) as ctx:
            _collect(_make_agent(scalars=scalars))
        self.assertIn("sysDescr", str(ctx.exception))
        # only sysName missing is fine: device name falls back to configured name
        scalars = _std_scalars()
        scalars[OID_SYS_NAME] = vnosuch()
        ev = _collect(_make_agent(scalars=scalars))
        self.assertEqual(ev["meta"]["device"], "SW-INV-01")
        self.assertIsNone(ev["snmp"]["sys_name"])
        self.assertIsNotNone(ev["snmp"]["sys_descr"])

    def test_collect_missing_or_invalid_host_raises(self):
        for conf in [None, {}, {"host": ""}, {"host": "   "}, {"host": 123},
                     {"name": "SW"}]:
            with self.subTest(conf=conf):
                with self.assertRaises(SnmpError):
                    collect_snmp(conf)

    def test_collect_device_name_fallback_order(self):
        # empty sysName -> configured name
        scalars = _std_scalars(**{OID_SYS_NAME: vstr("   ")})
        ev = _collect(_make_agent(scalars=scalars))
        self.assertEqual(ev["meta"]["device"], "SW-INV-01")
        self.assertIsNone(ev["snmp"]["sys_name"])
        # empty sysName and no configured name -> host
        agent = _make_agent(scalars=_std_scalars(**{OID_SYS_NAME: vnosuch()}))
        ev = collect_snmp({"host": "198.51.100.7", "vendor": "generic",
                           "send_fn": agent})
        self.assertEqual(ev["meta"]["device"], "198.51.100.7")
        # sysName wins over configured name
        ev = _collect(_make_agent())
        self.assertEqual(ev["meta"]["device"], SYS_NAME)

    def test_collect_version_is_first_line_truncated_to_120(self):
        long_line = "X" * 250
        scalars = _std_scalars(**{OID_SYS_DESCR: vstr(long_line + "\r\nsecond line")})
        ev = _collect(_make_agent(scalars=scalars))
        self.assertEqual(ev["meta"]["version"], "X" * 120)
        self.assertEqual(len(ev["meta"]["version"]), 120)
        self.assertTrue(ev["snmp"]["sys_descr"].startswith(long_line))
        self.assertNotIn("second line", ev["meta"]["version"])

    def test_collect_uptime_and_ifnumber_fallbacks(self):
        scalars = _std_scalars()
        scalars[OID_SYS_UPTIME] = vnosuch()
        scalars[OID_IF_NUMBER] = vnosuch()
        ev = _collect(_make_agent(scalars=scalars))
        self.assertEqual(ev["snmp"]["sys_uptime_s"], 0)
        self.assertEqual(ev["snmp"]["if_number"], 3)  # fallback = interfaces found
        # uptime rounding: 123456 ticks = 1234.56 s -> 1235 s
        ev2 = _collect(_make_agent())
        self.assertEqual(ev2["snmp"]["sys_uptime_s"], 1235)

    def test_collect_v1_mode_full_mib(self):
        agent = FakeAgent(_std_scalars(), _base_columns(), version=0)
        ev = collect_snmp({"name": "SW-V1", "host": "192.0.2.10",
                           "vendor": "huawei_vrp", "snmp_version": "1",
                           "send_fn": agent})
        self.assertEqual(ev["errors"], [])
        self.assertEqual(len(ev["interfaces"]), 3)
        self.assertTrue(all(r["version"] == 0 for r in agent.requests))
        self.assertTrue(all(r["pdu"] in (0xA0, 0xA1) for r in agent.requests))
        self.assertEqual(decide(ev, table_path=TABLE)["diagnosis"], "正常")

    def test_collect_v1_mode_missing_optional_columns_clean(self):
        columns = _base_columns()
        for oid in (OID_IF_ALIAS, OID_IF_IN_DISCARDS, OID_IF_OUT_DISCARDS):
            del columns[oid]
        agent = FakeAgent(_std_scalars(), columns, version=0)
        ev = collect_snmp({"host": "192.0.2.10", "vendor": "generic",
                           "snmp_version": "v1", "send_fn": agent})
        self.assertEqual(ev["errors"], [])
        self.assertEqual(len(ev["interfaces"]), 3)
        self.assertIsNone(ev["interfaces"]["GigabitEthernet0/0/1"]["description"])

    def test_collect_max_rows_applied_per_column(self):
        columns = {OID_IF_NAME: {i: vstr(f"port{i}") for i in range(1, 11)}}
        agent = FakeAgent(_std_scalars(**{OID_IF_NUMBER: vint(10)}), columns)
        ev = _collect(agent, snmp_max_rows=3)
        self.assertEqual(list(ev["interfaces"]), ["port1", "port2", "port3"])
        self.assertEqual(len(ev["interface_brief"]), 3)
        self.assertEqual(ev["snmp"]["if_number"], 10)
        self.assertEqual(ev["errors"], [])

    def test_collect_snmp_settings_from_cfg_fallback(self):
        agent = FakeAgent(_std_scalars(), _base_columns(), version=0)
        ev = collect_snmp({"host": "192.0.2.10", "vendor": "generic"},
                          {"snmp": {"send_fn": agent, "snmp_version": "1"}})
        self.assertEqual(len(ev["interfaces"]), 3)
        self.assertTrue(all(r["version"] == 0 for r in agent.requests))
        failing = _make_agent(fail_all=True)
        with self.assertRaises(SnmpError):
            collect_snmp({"host": "192.0.2.10"},
                         {"snmp": {"send_fn": failing, "snmp_retries": 0}})
        self.assertEqual(len(failing.requests), 1)

    def test_collect_community_key_aliases_and_default(self):
        cases = [
            ({}, b"public"),
            ({"community": "alt-comm"}, b"alt-comm"),
            ({"snmp_community": "prim", "community": "alt"}, b"prim"),
        ]
        for extra, expected in cases:
            agent = _make_agent()
            conf = {"name": "SW", "host": "192.0.2.10", "vendor": "huawei_vrp",
                    "send_fn": agent}
            conf.update(extra)
            with self.subTest(extra=extra):
                collect_snmp(conf)
                self.assertEqual(agent.requests[0]["community"], expected)

    def test_collect_evidence_works_with_analysis_helpers(self):
        columns = _base_columns()
        columns[OID_IF_OPER_STATUS][2] = vint(2)
        ev = _collect(_make_agent(columns=columns))
        d = decide(ev, table_path=TABLE)
        overview = dict(analysis.config_overview(ev))
        self.assertIn("SW-SNMP-01", overview["设备 / 厂家"])
        self.assertIn("共 3 个", overview["接口构成"])
        self.assertIn("物理口 3", overview["接口构成"])
        summary = analysis.config_summary(ev, d)
        self.assertIn("SW-SNMP-01", summary)
        self.assertIn("设备端口 Down", summary)
        self.assertEqual(analysis.config_compliance(ev), [])


if __name__ == "__main__":
    unittest.main()
