"""Tests for the dependency-free read-only SNMP collector (netops.collect.snmp).

All tests are offline: responses are BER-encoded by independent helpers below
and ``send_fn`` is always injected (or patched), so no UDP socket is opened.
"""
import datetime
import json
import socket
import threading
import unittest
from unittest import mock
from pathlib import Path

from netops.collect import snmp, snmp_l2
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
    """Independently parse a GET/GETNEXT/GETBULK request built by the module."""
    outer_tag, body, end = _read_tlv(payload, 0)
    assert outer_tag == 0x30 and end == len(payload), "request outer TLV mismatch"
    vtag, vraw, p = _read_tlv(body, 0)
    assert vtag == 0x02
    ctag, community, p = _read_tlv(body, p)
    assert ctag == 0x04
    pdu_tag, pdu, p = _read_tlv(body, p)
    assert pdu_tag in (0xA0, 0xA1, 0xA5)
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
    field2 = int.from_bytes(sraw, "big", signed=True)
    field3 = int.from_bytes(iraw, "big", signed=True)
    is_bulk = pdu_tag == 0xA5
    return {
        "version": int.from_bytes(vraw, "big", signed=True),
        "community": community,
        "pdu": pdu_tag,
        "request_id": int.from_bytes(rraw, "big", signed=True),
        "error_status": 0 if is_bulk else field2,
        "error_index": 0 if is_bulk else field3,
        "non_repeaters": field2 if is_bulk else 0,
        "max_repetitions": field3 if is_bulk else 0,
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
    """In-memory SNMP agent answering GET/GETNEXT/GETBULK from a flat MIB dict."""

    def __init__(self, scalars=None, columns=None, *, version=1, community="public",
                 fail_oids=(), fail_all=False, error_status=0, error_index=0,
                 getbulk_error_status=None, getbulk_toobig_above=None,
                 getbulk_toobig_status=1, getbulk_empty_above=None):
        self.version = version
        self.community = community
        self.fail_oids = {_canon(o) for o in fail_oids}
        self.fail_all = fail_all
        self.error_status = error_status
        self.error_index = error_index
        # Simulate a v2c agent that does not implement GETBULK (SNMP error-status).
        self.getbulk_error_status = getbulk_error_status
        # Simulate agents whose GETBULK answer is too large: return an
        # error-status (default tooBig=1) while max_repetitions > threshold.
        self.getbulk_toobig_above = getbulk_toobig_above
        self.getbulk_toobig_status = getbulk_toobig_status
        # Simulate an abnormal GETBULK reply with an empty varbind list while
        # max_repetitions > threshold.
        self.getbulk_empty_above = getbulk_empty_above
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

    def _successor(self, oid):
        key = tuple(int(x) for x in oid.split("."))
        for cand in self.sorted_oids:
            if tuple(int(x) for x in cand.split(".")) > key:
                return cand
        return None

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
        elif req["pdu"] == 0xA1:
            for oid in req["varbinds"]:
                nxt = self._successor(oid)
                if nxt is None:
                    if self.version == 0:
                        return _response_bytes([], request_id=req["request_id"],
                                               error_status=2, error_index=1,
                                               version=0, community=self.community)
                    out.append((oid, vend()))
                else:
                    out.append((nxt, self.entries[nxt]))
        elif req["pdu"] == 0xA5:
            if self.version == 0:
                return _response_bytes([], request_id=req["request_id"],
                                       error_status=5, error_index=0,
                                       version=0, community=self.community)
            if self.getbulk_error_status is not None:
                return _response_bytes([], request_id=req["request_id"],
                                       error_status=self.getbulk_error_status,
                                       error_index=1, version=self.version,
                                       community=self.community)
            if (self.getbulk_toobig_above is not None
                    and req["max_repetitions"] > self.getbulk_toobig_above):
                return _response_bytes([], request_id=req["request_id"],
                                       error_status=self.getbulk_toobig_status,
                                       error_index=0, version=self.version,
                                       community=self.community)
            if (self.getbulk_empty_above is not None
                    and req["max_repetitions"] > self.getbulk_empty_above):
                return _response_bytes([], request_id=req["request_id"],
                                       version=self.version,
                                       community=self.community)
            oids = list(req["varbinds"])
            non_repeaters = min(max(req["non_repeaters"], 0), len(oids))
            for oid in oids[:non_repeaters]:
                nxt = self._successor(oid)
                if nxt is None:
                    out.append((oid, vend()))
                else:
                    out.append((nxt, self.entries[nxt]))
            pointers = oids[non_repeaters:]
            for _round in range(max(req["max_repetitions"], 0)):
                if not pointers:
                    break
                for i, oid in enumerate(pointers):
                    nxt = self._successor(oid)
                    if nxt is None:
                        out.append((oid, vend()))
                    else:
                        out.append((nxt, self.entries[nxt]))
                        pointers[i] = nxt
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


def _l2_columns(*, disable_ports=()):
    """BRIDGE-MIB / Q-BRIDGE-MIB columns for the 3-interface fixture.

    The bridge port -> ifIndex mapping is deliberately non-identity so the
    tests prove fields are mapped through dot1dBasePortIfIndex:
      basePort 1 -> ifIndex 3 (GigabitEthernet0/0/3), pvid 30
      basePort 2 -> ifIndex 1 (GigabitEthernet0/0/1), pvid 10
      basePort 3 -> ifIndex 2 (GigabitEthernet0/0/2), pvid 20

    Static egress bitmaps (MSB = basePort 1): vlan 1 -> port 1, vlan 10 and 11
    -> ports 1+2, vlan 20 -> ports 2+3, vlan 30 -> port 1.  VLAN 10+11 are
    contiguous so compact allow_pass tokens exercise range compression.
    Static untagged bitmaps: vlan 10 -> port 2 only, vlan 20 -> port 3 only,
    vlan 30 -> port 1 only; vlan 1 and 11 are tagged on every member.
    Hence (pvid, E, U):
      GE0/0/1 (bp2): pvid 10, E={10,11,20}, U={10}  -> trunk
      GE0/0/2 (bp3): pvid 20, E={20},      U={20}  -> access
      GE0/0/3 (bp1): pvid 30, E={1,10,11,30}, U={30} -> trunk
    All three PVIDs are members of their allow_pass set, so the device rules
    do not report a trunk/VLAN mismatch for this healthy fixture.
    """
    mapping = {1: 3, 2: 1, 3: 2}
    enable = {1: vint(1), 2: vint(1), 3: vint(1)}
    state = {1: vint(5), 2: vint(5), 3: vint(5)}
    for port in disable_ports:
        enable[port] = vint(2)   # dot1dStpPortEnable: disabled(2)
        state[port] = vint(1)    # dot1dStpPortState: disabled(1)
    return {
        snmp_l2.OID_DOT1D_BASE_PORT_IFINDEX: {
            port: vint(if_index) for port, if_index in mapping.items()},
        snmp_l2.OID_DOT1D_STP_PORT_ENABLE: enable,
        snmp_l2.OID_DOT1D_STP_PORT_STATE: state,
        snmp_l2.OID_DOT1Q_PVID: {1: vint(30), 2: vint(10), 3: vint(20)},
        snmp_l2.OID_DOT1Q_VLAN_STATIC_NAME: {
            1: vstr("default"), 10: vstr("MGMT"), 11: vstr("MGMT2"),
            20: vstr("USERS"), 30: vstr("VOICE")},
        snmp_l2.OID_DOT1Q_VLAN_STATIC_EGRESS: {
            1: vbytes(b"\x80"),   # basePort 1 only (non-UTF-8 -> bytes)
            10: vbytes(b"\xc0"),  # basePorts 1+2 (non-UTF-8 -> bytes)
            11: vbytes(b"\xc0"),  # basePorts 1+2 (contiguous with vlan 10)
            20: vbytes(b"\x60"),  # basePorts 2+3 (valid UTF-8 -> str "`")
            30: vbytes(b"\x80"),  # basePort 1 only (non-UTF-8 -> bytes)
        },
        snmp_l2.OID_DOT1Q_VLAN_STATIC_UNTAGGED: {
            10: vbytes(b"\x40"),  # basePort 2 only untagged (pvid of bp2)
            20: vbytes(b"\x20"),  # basePort 3 only untagged (pvid of bp3)
            30: vbytes(b"\x80"),  # basePort 1 only untagged (pvid of bp1)
        },
    }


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
        for version in ["bogus", "snmpv2", True]:
            with self.subTest(version=version):
                with self.assertRaises(SnmpError):
                    snmp.build_request(version, "public", snmp.PDU_GET,
                                       [OID_SYS_DESCR], request_id=1)
        # SNMPv3 needs the USM message format (no community): the v1/v2c builder
        # rejects it with a pointer to snmp_v3 instead of emitting a bad packet.
        for version in ["3", "v3", "snmpv3", 3]:
            with self.subTest(v3_version=version):
                with self.assertRaises(SnmpError) as ctx:
                    snmp.build_request(version, "public", snmp.PDU_GET,
                                       [OID_SYS_DESCR], request_id=1)
                msg = str(ctx.exception)
                self.assertIn("SNMPv3", msg)
                self.assertIn("snmp_v3", msg)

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
        # v2c default: a single GETBULK request returns the whole batch and the
        # walker stops at the first out-of-subtree varbind (ifAlias.1 here).
        self.assertEqual(len(agent.requests), 1)
        req = agent.requests[0]
        self.assertEqual(req["pdu"], 0xA5)
        self.assertEqual(req["version"], 1)
        self.assertEqual(req["non_repeaters"], 0)
        self.assertEqual(req["max_repetitions"], snmp.DEFAULT_GETBULK_MAX_REPETITIONS)
        self.assertEqual(req["varbinds"], [OID_IF_NAME])

    def test_walk_column_stops_when_oid_leaves_subtree(self):
        agent = _make_agent()
        rows = snmp_walk_column(self.HOST, self.COMM, OID_IF_DESCR, send_fn=agent)
        self.assertEqual(rows, [
            (f"{OID_IF_DESCR}.1", "GE0/0/1"),
            (f"{OID_IF_DESCR}.2", "GE0/0/2"),
            (f"{OID_IF_DESCR}.3", "GE0/0/3"),
        ])
        # The GETBULK batch contains an ifType entry (outside ifDescr subtree)
        # after the three rows -> stop there, without a second request.
        self.assertEqual(len(agent.requests), 1)
        self.assertEqual(agent.requests[0]["pdu"], 0xA5)
        # Explicit GETNEXT mode (bulk_size=0) keeps the legacy one-by-one walk.
        agent_next = _make_agent()
        rows_next = snmp_walk_column(self.HOST, self.COMM, OID_IF_DESCR,
                                     bulk_size=0, send_fn=agent_next)
        self.assertEqual(rows_next, rows)
        self.assertEqual(len(agent_next.requests), 4)
        self.assertTrue(all(r["pdu"] == 0xA1 for r in agent_next.requests))
        self.assertEqual([r["varbinds"][0] for r in agent_next.requests],
                         [OID_IF_DESCR, f"{OID_IF_DESCR}.1", f"{OID_IF_DESCR}.2",
                          f"{OID_IF_DESCR}.3"])

    def test_walk_column_stops_on_end_of_mib_view(self):
        agent = FakeAgent(_std_scalars(), {OID_IF_NAME: {1: vstr("a"), 2: vstr("b")}})
        rows = snmp_walk_column(self.HOST, self.COMM, OID_IF_NAME, send_fn=agent)
        self.assertEqual(rows, [(f"{OID_IF_NAME}.1", "a"), (f"{OID_IF_NAME}.2", "b")])
        self.assertEqual(len(agent.requests), 1)
        self.assertEqual(agent.requests[0]["pdu"], 0xA5)
        # GETNEXT mode: third request returns endOfMibView.
        agent_next = FakeAgent(_std_scalars(), {OID_IF_NAME: {1: vstr("a"), 2: vstr("b")}})
        rows_next = snmp_walk_column(self.HOST, self.COMM, OID_IF_NAME,
                                     bulk_size=0, send_fn=agent_next)
        self.assertEqual(rows_next, rows)
        self.assertEqual(len(agent_next.requests), 3)
        self.assertTrue(all(r["pdu"] == 0xA1 for r in agent_next.requests))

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
        # max-repetitions is capped by the rows still allowed (3), so one request.
        self.assertEqual(len(agent.requests), 1)
        self.assertEqual(agent.requests[0]["pdu"], 0xA5)
        self.assertEqual(agent.requests[0]["max_repetitions"], 3)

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
        self.assertEqual(calls["n"], 2)  # 1 logical GETBULK request, retried once
        self.assertTrue(all(r["pdu"] == 0xA5 for r in agent.requests))
        # Same retry semantics on the GETNEXT path (4 logical requests + 1 retry).
        agent_next = _make_agent()
        next_calls = {"n": 0}

        def flaky_next(payload):
            next_calls["n"] += 1
            if next_calls["n"] == 1:
                raise socket.timeout("simulated timeout")
            return agent_next(payload)

        rows_next = snmp_walk_column(self.HOST, self.COMM, OID_IF_NAME, retries=1,
                                     bulk_size=0, send_fn=flaky_next)
        self.assertEqual(rows_next, rows)
        self.assertEqual(next_calls["n"], 5)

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
        # GETBULK tuning is validated eagerly (even when max_rows == 0).
        for bad_bulk in (-1, "many", True):
            with self.subTest(bad_bulk=bad_bulk):
                with self.assertRaises(SnmpError):
                    snmp_walk_column(self.HOST, self.COMM, OID_IF_NAME,
                                     max_rows=0, bulk_size=bad_bulk, send_fn=agent)


# ===========================================================================
# GETBULK request encoding / SNMPv3 refusal / IPv6 transport
# ===========================================================================
class GetBulkRequestTests(unittest.TestCase):
    def test_build_request_getbulk_structure(self):
        payload = snmp.build_request("2c", "public", snmp.PDU_GETBULK, [OID_IF_NAME],
                                     request_id=4242, non_repeaters=0,
                                     max_repetitions=16)
        req = _parse_request(payload)
        self.assertEqual(req["pdu"], 0xA5)
        self.assertEqual(req["version"], 1)
        self.assertEqual(req["community"], b"public")
        self.assertEqual(req["request_id"], 4242)
        self.assertEqual(req["non_repeaters"], 0)
        self.assertEqual(req["max_repetitions"], 16)
        self.assertEqual(req["varbinds"], [OID_IF_NAME])

    def test_build_request_getbulk_matches_independent_encoding(self):
        expected = _tlv(
            0x30,
            _int_tlv(1) + _tlv(0x04, b"public")
            + _tlv(0xA5,
                   _int_tlv(7) + _int_tlv(2) + _int_tlv(5)
                   + _tlv(0x30, _tlv(0x30, _oid_tlv(OID_IF_NAME) + _tlv(0x05, b"")))))
        payload = snmp.build_request("2c", "public", snmp.PDU_GETBULK, [OID_IF_NAME],
                                     request_id=7, non_repeaters=2,
                                     max_repetitions=5)
        self.assertEqual(payload, expected)

    def test_build_request_getbulk_only_for_v2c(self):
        for version in ("1", "v1", 0):
            with self.subTest(version=version):
                with self.assertRaises(SnmpError) as ctx:
                    snmp.build_request(version, "public", snmp.PDU_GETBULK,
                                       [OID_SYS_DESCR], request_id=1)
                msg = str(ctx.exception)
                self.assertIn("GETBULK", msg)
                self.assertIn("v2c", msg.lower())

    def test_build_request_getbulk_rejects_bad_bulk_fields(self):
        for field, bad in (("non_repeaters", -1), ("non_repeaters", "1"),
                           ("non_repeaters", None), ("non_repeaters", True),
                           ("max_repetitions", -1), ("max_repetitions", "10"),
                           ("max_repetitions", None), ("max_repetitions", False)):
            kwargs = {"non_repeaters": 0, "max_repetitions": 10}
            kwargs[field] = bad
            with self.subTest(field=field, bad=bad):
                with self.assertRaises(SnmpError):
                    snmp.build_request("2c", "public", snmp.PDU_GETBULK,
                                       [OID_SYS_DESCR], request_id=1, **kwargs)

    def test_get_getnext_fields_stay_zero_even_with_bulk_kwargs(self):
        for pdu in (snmp.PDU_GET, snmp.PDU_GETNEXT):
            req = _parse_request(snmp.build_request(
                "2c", "public", pdu, [OID_IF_NAME], request_id=5,
                non_repeaters=3, max_repetitions=9))
            with self.subTest(pdu=hex(pdu)):
                self.assertEqual(req["error_status"], 0)
                self.assertEqual(req["error_index"], 0)
                self.assertEqual(req["non_repeaters"], 0)
                self.assertEqual(req["max_repetitions"], 0)

    def test_getbulk_default_max_repetitions_is_ten(self):
        req = _parse_request(snmp.build_request(
            "2c", "public", snmp.PDU_GETBULK, [OID_IF_NAME], request_id=5))
        self.assertEqual(req["non_repeaters"], 0)
        self.assertEqual(req["max_repetitions"], 10)


class SnmpV3LegacyApiTests(unittest.TestCase):
    """SNMPv3 is supported via snmp_v3; the legacy community API guides callers."""

    HOST = "192.0.2.1"

    def test_wire_version_aliases_select_snmpv3(self):
        for version in ("3", "v3", "V3", "snmpv3", "SNMPv3", " 3 ", 3):
            with self.subTest(version=version):
                self.assertEqual(snmp._wire_version(version, allow_v3=True), 3)
        for version in ("2c", "v2c", "2", 1, None):
            with self.subTest(version=version):
                self.assertEqual(snmp._wire_version(version), 1)
        for version in ("1", "v1", 0):
            with self.subTest(version=version):
                self.assertEqual(snmp._wire_version(version), 0)
        # Legacy v1/v2c-only callers (e.g. the connectivity probe) keep getting
        # the historical "SNMPv3 unsupported" error from the default helper.
        for version in ("3", "v3", "snmpv3", 3):
            with self.subTest(legacy_version=version):
                with self.assertRaises(SnmpError) as ctx:
                    snmp._wire_version(version)
                msg = str(ctx.exception)
                self.assertIn("SNMPv3", msg)
                self.assertIn("不支持", msg)
        self.assertEqual(snmp._wire_version("2c"), 1)
        self.assertEqual(snmp._wire_version("1"), 0)

    def test_version_3_without_v3_config_raises_before_transport(self):
        calls = []

        def boom(payload):
            calls.append(payload)
            raise AssertionError("transport must not be called without v3 config")

        for version in ("3", "v3", "V3", "snmpv3", 3):
            with self.subTest(version=version):
                with self.assertRaises(SnmpError) as ctx:
                    snmp_get("192.0.2.1", "public", [OID_SYS_DESCR],
                             version=version, send_fn=boom)
                msg = str(ctx.exception)
                self.assertIn("SNMPv3", msg)
                self.assertIn("v3=", msg)
                self.assertIn("snmp_v3_user", msg)
        self.assertEqual(calls, [])

    def test_version_3_does_not_require_community_but_validates_user(self):
        # Without a community the error is about the missing USM user, not the
        # v1/v2c community (v3 has no community string).
        for conf in ({"host": "192.0.2.1", "snmp_version": "3"},
                     {"host": "192.0.2.1", "snmp_version": "3",
                      "snmp_community": ""}):
            with self.subTest(conf=conf):
                with self.assertRaises(SnmpError) as ctx:
                    collect_snmp(conf)
                msg = str(ctx.exception)
                self.assertIn("SNMPv3", msg)
                self.assertIn("用户名", msg)
                self.assertIn("snmp_v3_user", msg)
                self.assertNotIn("community", msg)
        # With a user and no auth, no community is needed: the request reaches
        # the injected transport (which then fails/timeouts, wrapped as SnmpError).
        calls = []

        def flaky(payload):
            calls.append(payload)
            raise socket.timeout("simulated timeout")

        with self.assertRaises(SnmpError) as ctx:
            snmp_get("192.0.2.1", None, [OID_SYS_DESCR], version="3",
                     v3={"snmp_v3_user": "alice"}, retries=0, send_fn=flaky)
        self.assertNotIn("community", str(ctx.exception))
        self.assertEqual(len(calls), 1)

    def test_v3_message_is_rejected_by_legacy_community_parser(self):
        data = _response_bytes([(OID_SYS_DESCR, vstr("x"))], version=3)
        with self.assertRaises(SnmpError) as ctx:
            snmp.parse_response(data)
        msg = str(ctx.exception)
        self.assertIn("SNMPv3", msg)
        self.assertIn("snmp_v3", msg)
        with self.assertRaises(SnmpError) as ctx:
            snmp_walk_column(self.HOST, "public", OID_IF_NAME, version="3",
                             send_fn=lambda payload: data)
        self.assertIn("snmp_v3", str(ctx.exception))

    def test_validate_version_before_community_or_credentials(self):
        # A bogus version still fails on the version (not on credentials), and a
        # valid v3 version is not misreported as missing community.
        with self.assertRaises(SnmpError) as ctx:
            collect_snmp({"host": "192.0.2.1", "snmp_version": "bogus"})
        self.assertIn("SNMP 版本", str(ctx.exception))
        self.assertNotIn("community", str(ctx.exception))
        self.assertNotIn("snmp_v3_user", str(ctx.exception))


class _RecordingSocket:
    def __init__(self, family, socktype):
        self.family = family
        self.socktype = socktype
        self.timeout = None
        self.sent = []
        self.closed = False
        self.reply = b""
        self.recv_error = None
        self.bufsize = None

    def settimeout(self, value):
        self.timeout = value

    def sendto(self, payload, address):
        self.sent.append((payload, address))
        return len(payload)

    def recvfrom(self, bufsize):
        self.bufsize = bufsize
        if self.recv_error is not None:
            raise self.recv_error
        return self.reply, ("192.0.2.1", 161)

    def close(self):
        self.closed = True


def _fake_socket_factory(created, reply=b""):
    def factory(family, socktype):
        sock = _RecordingSocket(family, socktype)
        sock.reply = reply
        created.append(sock)
        return sock
    return factory


class SnmpIpv6TransportTests(unittest.TestCase):
    def test_make_udp_sender_ipv6_literals_use_af_inet6(self):
        cases = [
            ("2001:db8::10", "2001:db8::10"),
            ("[2001:db8::10]", "2001:db8::10"),
            ("::1", "::1"),
            ("fe80::1%12", "fe80::1%12"),
            ("[fe80::1%eth0]", "fe80::1%eth0"),
        ]
        for host, target in cases:
            created = []
            with mock.patch("netops.collect.snmp.socket.socket",
                            side_effect=_fake_socket_factory(created, b"reply")):
                sender = snmp._make_udp_sender(host, 1161, 1.25)
                self.assertEqual(sender(b"payload"), b"reply")
            with self.subTest(host=host):
                self.assertEqual(len(created), 1)
                sock = created[0]
                self.assertEqual(sock.family, socket.AF_INET6)
                self.assertEqual(sock.socktype, socket.SOCK_DGRAM)
                self.assertEqual(sock.timeout, 1.25)
                self.assertEqual(sock.sent, [(b"payload", (target, 1161))])
                self.assertEqual(sock.bufsize, 65535)
                self.assertTrue(sock.closed)

    def test_make_udp_sender_ipv4_literal_keeps_af_inet_without_dns(self):
        created = []
        with mock.patch("netops.collect.snmp.socket.getaddrinfo",
                        side_effect=AssertionError("literal must not use DNS")), \
                mock.patch("netops.collect.snmp.socket.socket",
                           side_effect=_fake_socket_factory(created, b"ok")):
            self.assertEqual(snmp._make_udp_sender("192.0.2.10", 161, 0.5)(b"x"), b"ok")
        self.assertEqual(created[0].family, socket.AF_INET)
        self.assertEqual(created[0].sent, [(b"x", ("192.0.2.10", 161))])
        self.assertTrue(created[0].closed)

    def test_make_udp_sender_hostname_prefers_aaaa_and_falls_back_to_a(self):
        cases = [
            # A listed first: AAAA must still win (AAAA preferred).
            ("both-a-first", [
                (socket.AF_INET, socket.SOCK_DGRAM, 17, "", ("192.0.2.50", 161)),
                (socket.AF_INET6, socket.SOCK_DGRAM, 17, "", ("2001:db8::50", 161, 0, 0)),
            ], socket.AF_INET6, ("2001:db8::50", 161)),
            ("aaaa-only", [
                (socket.AF_INET6, socket.SOCK_DGRAM, 17, "", ("2001:db8::51", 161, 0, 0)),
            ], socket.AF_INET6, ("2001:db8::51", 161)),
            ("a-only", [
                (socket.AF_INET, socket.SOCK_DGRAM, 17, "", ("192.0.2.51", 161)),
                (socket.AF_INET, socket.SOCK_DGRAM, 17, "", ("192.0.2.52", 161)),
            ], socket.AF_INET, ("192.0.2.51", 161)),
        ]
        for label, infos, family, target in cases:
            created = []
            with self.subTest(case=label):
                with mock.patch("netops.collect.snmp.socket.getaddrinfo",
                                return_value=infos) as gai, \
                        mock.patch("netops.collect.snmp.socket.socket",
                                   side_effect=_fake_socket_factory(created, b"ok")):
                    self.assertEqual(snmp._make_udp_sender("sw.example.test", 161, 0.5)(b"x"), b"ok")
                gai.assert_called_once_with("sw.example.test", 161, type=socket.SOCK_DGRAM)
                self.assertEqual(created[0].family, family)
                self.assertEqual(created[0].sent, [(b"x", target)])
                self.assertTrue(created[0].closed)

    def test_make_udp_sender_hostname_resolution_failure_keeps_af_inet_fallback(self):
        created = []
        with mock.patch("netops.collect.snmp.socket.getaddrinfo",
                        side_effect=socket.gaierror("no such host")), \
                mock.patch("netops.collect.snmp.socket.socket",
                           side_effect=_fake_socket_factory(created, b"ok")):
            self.assertEqual(snmp._make_udp_sender("sw.example.invalid", 161, 0.5)(b"x"), b"ok")
        self.assertEqual(created[0].family, socket.AF_INET)
        # Historical behaviour: unresolved / IPv4-only names stay AF_INET and
        # the original hostname is handed to sendto.
        self.assertEqual(created[0].sent, [(b"x", ("sw.example.invalid", 161))])
        self.assertTrue(created[0].closed)
        # Empty / non-IP getaddrinfo answers also fall back to AF_INET + host.
        for infos in ([], [("garbage",)], [(9999, socket.SOCK_DGRAM, 0, "", "/tmp/x")],
                      [(socket.AF_INET6, socket.SOCK_DGRAM, 17, "", ("", 161, 0, 0))]):
            created = []
            with self.subTest(infos=infos):
                with mock.patch("netops.collect.snmp.socket.getaddrinfo", return_value=infos), \
                        mock.patch("netops.collect.snmp.socket.socket",
                                   side_effect=_fake_socket_factory(created, b"ok")):
                    snmp._make_udp_sender("sw.example.test", 161, 0.5)(b"x")
                self.assertEqual(created[0].family, socket.AF_INET)
                self.assertEqual(created[0].sent, [(b"x", ("sw.example.test", 161))])

    def test_make_udp_sender_hostname_ipv6_scope_and_literal_v4_unchanged(self):
        # Link-local hostname answers carry a scope id; pass the 4-tuple to sendto.
        created = []
        infos = [(socket.AF_INET6, socket.SOCK_DGRAM, 17, "",
                  ("fe80::1", 161, 0, 12))]
        with mock.patch("netops.collect.snmp.socket.getaddrinfo", return_value=infos), \
                mock.patch("netops.collect.snmp.socket.socket",
                           side_effect=_fake_socket_factory(created, b"ok")):
            snmp._make_udp_sender("sw-linklocal.test", 161, 0.5)(b"x")
        self.assertEqual(created[0].family, socket.AF_INET6)
        self.assertEqual(created[0].sent, [(b"x", ("fe80::1", 161, 0, 12))])
        # Literal IPv4 addresses keep the exact literal target (no DNS).
        created = []
        with mock.patch("netops.collect.snmp.socket.socket",
                        side_effect=_fake_socket_factory(created, b"ok")):
            snmp._make_udp_sender("192.0.2.10", 161, 0.5)(b"x")
        self.assertEqual(created[0].family, socket.AF_INET)
        self.assertEqual(created[0].sent, [(b"x", ("192.0.2.10", 161))])
        # The literal-only helper stays AF_INET for hostnames.
        self.assertEqual(snmp._udp_address_family("sw.example.test"), socket.AF_INET)

    def test_snmp_get_hostname_resolves_aaaa_to_ipv6_socket_end_to_end(self):
        reply = _response_bytes([(OID_SYS_DESCR, vstr("v6-host-switch"))])
        created = []
        infos = [
            (socket.AF_INET, socket.SOCK_DGRAM, 17, "", ("192.0.2.60", 1161)),
            (socket.AF_INET6, socket.SOCK_DGRAM, 17, "", ("2001:db8::60", 1161, 0, 0)),
        ]
        with mock.patch("netops.collect.snmp.socket.getaddrinfo", return_value=infos), \
                mock.patch("netops.collect.snmp.socket.socket",
                           side_effect=_fake_socket_factory(created, reply)):
            out = snmp_get("sw6.example.test", "public", [OID_SYS_DESCR],
                           port=1161, timeout=0.75, retries=0)
        self.assertEqual(out, {OID_SYS_DESCR: "v6-host-switch"})
        sock = created[0]
        self.assertEqual(sock.family, socket.AF_INET6)
        self.assertEqual(sock.sent[0][1], ("2001:db8::60", 1161))
        req = _parse_request(sock.sent[0][0])
        self.assertEqual(req["pdu"], 0xA0)
        self.assertEqual(req["varbinds"], [OID_SYS_DESCR])
        self.assertTrue(sock.closed)

    def test_socket_is_closed_when_receive_times_out(self):
        created = []
        base_factory = _fake_socket_factory(created)

        def factory(family, socktype):
            sock = base_factory(family, socktype)
            sock.recv_error = socket.timeout("timed out")
            return sock

        with mock.patch("netops.collect.snmp.socket.socket", side_effect=factory):
            sender = snmp._make_udp_sender("::1", 161, 0.2)
            with self.assertRaises(socket.timeout):
                sender(b"x")
        self.assertEqual(created[0].family, socket.AF_INET6)
        self.assertTrue(created[0].closed)

    def test_snmp_get_over_ipv6_uses_af_inet6_socket_end_to_end(self):
        reply = _response_bytes([(OID_SYS_DESCR, vstr("v6-switch"))])
        created = []
        with mock.patch("netops.collect.snmp.socket.socket",
                        side_effect=_fake_socket_factory(created, reply)):
            out = snmp_get("2001:db8::10", "public", [OID_SYS_DESCR],
                           port=1161, timeout=0.75, retries=0)
        self.assertEqual(out, {OID_SYS_DESCR: "v6-switch"})
        sock = created[0]
        self.assertEqual(sock.family, socket.AF_INET6)
        self.assertEqual(sock.timeout, 0.75)
        self.assertEqual(sock.sent[0][1], ("2001:db8::10", 1161))
        req = _parse_request(sock.sent[0][0])
        self.assertEqual(req["pdu"], 0xA0)
        self.assertEqual(req["version"], 1)
        self.assertEqual(req["community"], b"public")
        self.assertEqual(req["varbinds"], [OID_SYS_DESCR])
        self.assertTrue(sock.closed)

    def test_ipv6_loopback_snmp_get_when_supported(self):
        if not socket.has_ipv6:
            self.skipTest("Python was built without IPv6 support")
        try:
            server = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        except OSError as exc:
            self.skipTest(f"IPv6 unavailable: {exc}")
        try:
            try:
                server.bind(("::1", 0))
            except OSError as exc:
                self.skipTest(f"IPv6 loopback unavailable: {exc}")
            server.settimeout(2.0)
            port = server.getsockname()[1]
            reply = _response_bytes([(OID_SYS_DESCR, vstr("loopback-v6"))])
            state = {}

            def serve():
                try:
                    data, addr = server.recvfrom(65535)
                    state["payload"] = data
                    server.sendto(reply, addr)
                except Exception as exc:
                    state["error"] = exc

            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            try:
                out = snmp_get("::1", "public", [OID_SYS_DESCR], port=port,
                               timeout=2.0, retries=0)
            finally:
                thread.join(3.0)
            if "error" in state:
                self.fail(f"IPv6 responder failed: {state['error']!r}")
            self.assertFalse(thread.is_alive())
            self.assertEqual(out, {OID_SYS_DESCR: "loopback-v6"})
            req = _parse_request(state["payload"])
            self.assertEqual(req["pdu"], 0xA0)
            self.assertEqual(req["community"], b"public")
        finally:
            server.close()
# ===========================================================================


class GetBulkWalkTests(unittest.TestCase):
    HOST = "192.0.2.1"
    COMM = "public"

    def test_v2c_getbulk_batches_and_matches_getnext_and_v1(self):
        columns = {OID_IF_NAME: {i: vstr(f"port{i}") for i in range(1, 6)}}
        agent = FakeAgent(_std_scalars(), columns)
        bulk_rows = snmp_walk_column(self.HOST, self.COMM, OID_IF_NAME,
                                     bulk_size=2, send_fn=agent)
        expected = [(f"{OID_IF_NAME}.{i}", f"port{i}") for i in range(1, 6)]
        self.assertEqual(bulk_rows, expected)
        self.assertEqual([r["pdu"] for r in agent.requests], [0xA5, 0xA5, 0xA5])
        self.assertEqual([r["non_repeaters"] for r in agent.requests], [0, 0, 0])
        self.assertEqual([r["max_repetitions"] for r in agent.requests], [2, 2, 2])
        self.assertEqual([r["varbinds"][0] for r in agent.requests],
                         [OID_IF_NAME, f"{OID_IF_NAME}.2", f"{OID_IF_NAME}.4"])
        self.assertEqual([r["version"] for r in agent.requests], [1, 1, 1])

        next_agent = FakeAgent(_std_scalars(), columns)
        next_rows = snmp_walk_column(self.HOST, self.COMM, OID_IF_NAME,
                                     bulk_size=0, send_fn=next_agent)
        self.assertEqual(next_rows, bulk_rows)
        self.assertTrue(all(r["pdu"] == 0xA1 for r in next_agent.requests))

        v1_agent = FakeAgent(_std_scalars(), columns, version=0)
        v1_rows = snmp_walk_column(self.HOST, self.COMM, OID_IF_NAME, version="1",
                                   bulk_size=2, send_fn=v1_agent)
        self.assertEqual(v1_rows, bulk_rows)
        self.assertTrue(all(r["pdu"] == 0xA1 for r in v1_agent.requests))
        self.assertTrue(all(r["version"] == 0 for r in v1_agent.requests))

    def test_bulk_size_one_still_uses_getbulk(self):
        agent = _make_agent()
        rows = snmp_walk_column(self.HOST, self.COMM, OID_IF_NAME, bulk_size=1,
                                send_fn=agent)
        self.assertEqual(len(rows), 3)
        self.assertTrue(agent.requests)
        self.assertTrue(all(r["pdu"] == 0xA5 for r in agent.requests))
        self.assertTrue(all(r["max_repetitions"] == 1 for r in agent.requests))

    def test_getbulk_max_rows_not_multiple_of_bulk_size(self):
        columns = {OID_IF_NAME: {i: vstr(f"port{i}") for i in range(1, 8)}}
        agent = FakeAgent(_std_scalars(), columns)
        rows = snmp_walk_column(self.HOST, self.COMM, OID_IF_NAME,
                                max_rows=5, bulk_size=2, send_fn=agent)
        self.assertEqual([r[0] for r in rows],
                         [f"{OID_IF_NAME}.{i}" for i in range(1, 6)])
        self.assertEqual([r["max_repetitions"] for r in agent.requests], [2, 2, 1])
        self.assertEqual([r["varbinds"][0] for r in agent.requests],
                         [OID_IF_NAME, f"{OID_IF_NAME}.2", f"{OID_IF_NAME}.4"])

    def test_getbulk_truncates_oversized_agent_response_to_max_rows(self):
        base = OID_IF_NAME
        varbinds = [(f"{base}.{i}", vstr(f"p{i}")) for i in range(1, 6)]
        calls = []

        def sender(payload):
            calls.append(_parse_request(payload))
            return _response_bytes(varbinds)

        rows = snmp_walk_column(self.HOST, self.COMM, base, max_rows=3,
                                send_fn=sender)
        self.assertEqual(rows, [(f"{base}.{i}", f"p{i}") for i in (1, 2, 3)])
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["max_repetitions"], 3)

    def test_getbulk_ordering_and_subtree_guards_within_one_response(self):
        base = "1.3.6.1.2.1.2.2.1.9"
        sibling = "1.3.6.1.2.1.2.2.1.10.1"
        cases = [
            ("decreasing", [(base + ".2", vint(2)), (base + ".1", vint(1)),
                            (base + ".3", vint(3))], [(base + ".2", 2)]),
            ("duplicate", [(base + ".1", vint(1)), (base + ".1", vint(1)),
                           (base + ".2", vint(2))], [(base + ".1", 1)]),
            ("leaves-subtree", [(base + ".1", vint(1)), (sibling, vint(9)),
                                (base + ".2", vint(2))], [(base + ".1", 1)]),
        ]
        for label, varbinds, expected in cases:
            calls = []

            def sender(payload, varbinds=varbinds, calls=calls):
                calls.append(_parse_request(payload))
                return _response_bytes(varbinds)

            with self.subTest(label=label):
                rows = snmp_walk_column(self.HOST, self.COMM, base, send_fn=sender)
                self.assertEqual(rows, expected)
                self.assertEqual(len(calls), 1)

    def test_getbulk_end_of_mib_view_in_batch_stops_cleanly(self):
        base = OID_IF_NAME
        varbinds = [(base + ".1", vstr("a")), (base + ".2", vstr("b")),
                    (base + ".2", vend()), (base + ".2", vend())]
        calls = []

        def sender(payload):
            calls.append(_parse_request(payload))
            return _response_bytes(varbinds)

        rows = snmp_walk_column(self.HOST, self.COMM, base, send_fn=sender)
        self.assertEqual(rows, [(base + ".1", "a"), (base + ".2", "b")])
        self.assertEqual(len(calls), 1)
        # An empty varbind list from GETBULK is abnormal: shrink repetitions
        # (16->8->4->2->1) and, still empty at 1, fall back to GETNEXT (which
        # also answers empty here) without looping forever.
        empty_calls = []

        def empty_sender(payload):
            empty_calls.append(_parse_request(payload))
            return _response_bytes([])

        self.assertEqual(snmp_walk_column(self.HOST, self.COMM, base,
                                          send_fn=empty_sender), [])
        self.assertEqual([r["pdu"] for r in empty_calls],
                         [0xA5] * 5 + [0xA1])
        self.assertEqual([r["max_repetitions"] for r in empty_calls[:5]],
                         [16, 8, 4, 2, 1])
        self.assertEqual(empty_calls[-1]["varbinds"], [base])

    def test_getbulk_error_statuses_shrink_then_fall_back_to_getnext(self):
        for status in (1, 2, 5, 16):
            agent = FakeAgent(_std_scalars(), _base_columns(),
                              getbulk_error_status=status)
            with self.subTest(status=status):
                rows = snmp_walk_column(self.HOST, self.COMM, OID_IF_NAME,
                                        send_fn=agent)
                self.assertEqual([r[0] for r in rows],
                                 [f"{OID_IF_NAME}.{i}" for i in (1, 2, 3)])
                self.assertEqual([r["pdu"] for r in agent.requests],
                                 [0xA5] * 5 + [0xA1] * 4)
                self.assertEqual(
                    [r["max_repetitions"] for r in agent.requests[:5]],
                    [16, 8, 4, 2, 1])
                self.assertEqual(
                    [r["varbinds"] for r in agent.requests[:5]],
                    [[OID_IF_NAME]] * 5)
                # GETNEXT resumes from the base OID (nothing was accepted yet).
                self.assertEqual(
                    [r["varbinds"][0] for r in agent.requests[5:]],
                    [OID_IF_NAME, f"{OID_IF_NAME}.1",
                     f"{OID_IF_NAME}.2", f"{OID_IF_NAME}.3"])

    def test_getbulk_toobig_shrinks_then_succeeds_without_getnext(self):
        total = 40
        columns = {OID_IF_NAME: {i: vstr(f"port{i}") for i in range(1, total + 1)}}
        agent = FakeAgent(_std_scalars(), columns, getbulk_toobig_above=2)
        rows = snmp_walk_column(self.HOST, self.COMM, OID_IF_NAME,
                                send_fn=agent)
        self.assertEqual(len(rows), total)
        self.assertEqual(rows[0], (f"{OID_IF_NAME}.1", "port1"))
        self.assertEqual(rows[-1], (f"{OID_IF_NAME}.{total}", f"port{total}"))
        self.assertEqual([r[0] for r in rows],
                         [f"{OID_IF_NAME}.{i}" for i in range(1, total + 1)])
        max_reps = [r["max_repetitions"] for r in agent.requests]
        self.assertEqual(max_reps[:4], [16, 8, 4, 2])
        # 3 rejected probes + 20 successful pairs + 1 endOfMibView probe; the
        # reduced value (2) is kept for the rest of the walk.
        self.assertEqual(len(max_reps), 3 + total // 2 + 1)
        self.assertTrue(all(rep == 2 for rep in max_reps[3:]))
        self.assertTrue(all(r["pdu"] == 0xA5 for r in agent.requests))
        self.assertTrue(all(r["non_repeaters"] == 0 for r in agent.requests))

    def test_getbulk_toobig_at_one_falls_back_to_getnext(self):
        agent = _make_agent(getbulk_toobig_above=0)  # every GETBULK is tooBig
        rows = snmp_walk_column(self.HOST, self.COMM, OID_IF_NAME,
                                send_fn=agent)
        self.assertEqual([r[0] for r in rows],
                         [f"{OID_IF_NAME}.{i}" for i in (1, 2, 3)])
        self.assertEqual([r["pdu"] for r in agent.requests],
                         [0xA5] * 5 + [0xA1] * 4)
        self.assertEqual([r["max_repetitions"] for r in agent.requests[:5]],
                         [16, 8, 4, 2, 1])

    def test_getbulk_shrink_sequence_for_non_power_of_two_bulk_size(self):
        agent = _make_agent(getbulk_toobig_above=0)
        rows = snmp_walk_column(self.HOST, self.COMM, OID_IF_NAME,
                                bulk_size=10, send_fn=agent)
        self.assertEqual(len(rows), 3)
        self.assertEqual([r["pdu"] for r in agent.requests[:4]],
                         [0xA5] * 4)
        self.assertEqual([r["max_repetitions"] for r in agent.requests[:4]],
                         [10, 5, 2, 1])
        self.assertEqual([r["pdu"] for r in agent.requests[4:]], [0xA1] * 4)

    def test_getbulk_empty_varbinds_shrink_then_fall_back_to_getnext(self):
        agent = _make_agent(getbulk_empty_above=0)  # every GETBULK answer is empty
        rows = snmp_walk_column(self.HOST, self.COMM, OID_IF_NAME,
                                send_fn=agent)
        self.assertEqual([r[0] for r in rows],
                         [f"{OID_IF_NAME}.{i}" for i in (1, 2, 3)])
        self.assertEqual([r["pdu"] for r in agent.requests],
                         [0xA5] * 5 + [0xA1] * 4)
        self.assertEqual([r["max_repetitions"] for r in agent.requests[:5]],
                         [16, 8, 4, 2, 1])

    def test_getbulk_toobig_after_rows_resumes_getnext_from_last_row(self):
        base = OID_IF_NAME
        all_rows = [(f"{base}.{i}", f"p{i}") for i in range(1, 9)]
        calls = []

        def sender(payload):
            req = _parse_request(payload)
            calls.append(req)
            if req["pdu"] == 0xA5:
                if len([r for r in calls if r["pdu"] == 0xA5]) == 1:
                    return _response_bytes(all_rows[:2], request_id=req["request_id"])
                return _response_bytes([], request_id=req["request_id"],
                                       error_status=1, error_index=0)
            # GETNEXT: successor from the requested OID, endOfMibView at the end.
            oid = req["varbinds"][0]
            key = tuple(int(x) for x in oid.split("."))
            for cand_oid, value in all_rows:
                if tuple(int(x) for x in cand_oid.split(".")) > key:
                    return _response_bytes([(cand_oid, vstr(value))],
                                           request_id=req["request_id"])
            return _response_bytes([(oid, vend())], request_id=req["request_id"])

        rows = snmp_walk_column(self.HOST, self.COMM, base, bulk_size=4,
                                send_fn=sender)
        self.assertEqual(rows, all_rows)
        bulk = [r for r in calls if r["pdu"] == 0xA5]
        getnext = [r for r in calls if r["pdu"] == 0xA1]
        # First GETBULK accepted 2 rows; the next ones shrink 4->2->1 and fail.
        self.assertEqual([r["max_repetitions"] for r in bulk], [4, 4, 2, 1])
        self.assertEqual([r["varbinds"][0] for r in bulk],
                         [base, f"{base}.2", f"{base}.2", f"{base}.2"])
        # Fallback continues after the last accepted row: no restart, no dupes.
        self.assertEqual(getnext[0]["varbinds"], [f"{base}.2"])
        self.assertEqual([r["varbinds"][0] for r in getnext[1:]],
                         [f"{base}.{i}" for i in range(3, 9)])

    def test_getbulk_gen_error_after_rows_also_shrinks_then_falls_back(self):
        base = OID_IF_NAME
        first = [(f"{base}.1", vstr("a")), (f"{base}.2", vstr("b")),
                 (f"{base}.3", vstr("c"))]
        calls = []

        def sender(payload):
            req = _parse_request(payload)
            calls.append(req)
            if req["pdu"] == 0xA5:
                if len(calls) == 1:
                    return _response_bytes(first, request_id=req["request_id"])
                return _response_bytes([], request_id=req["request_id"],
                                       error_status=5, error_index=0)
            return _response_bytes([(req["varbinds"][0], vend())],
                                   request_id=req["request_id"])

        rows = snmp_walk_column(self.HOST, self.COMM, base, send_fn=sender)
        self.assertEqual(rows, [(f"{base}.1", "a"), (f"{base}.2", "b"),
                                (f"{base}.3", "c")])
        self.assertEqual([r["pdu"] for r in calls], [0xA5] * 6 + [0xA1])
        self.assertEqual([r["max_repetitions"] for r in calls[:6]],
                         [16, 16, 8, 4, 2, 1])
        self.assertEqual(calls[-1]["varbinds"], [f"{base}.3"])

    def test_getbulk_malformed_response_raises_without_getnext_fallback(self):
        calls = []

        def sender(payload):
            calls.append(payload)
            return b"\x30\x00"

        with self.assertRaises(SnmpError):
            snmp_walk_column(self.HOST, self.COMM, OID_IF_NAME, retries=0,
                             send_fn=sender)
        self.assertEqual(len(calls), 1)

    def test_collect_bulk_size_config_and_getnext_parity(self):
        agent_bulk = _make_agent()
        ev_bulk = _collect(agent_bulk, snmp_bulk_size=2)
        walk_reqs = [r for r in agent_bulk.requests if r["pdu"] != 0xA0]
        self.assertTrue(walk_reqs)
        self.assertTrue(all(r["pdu"] == 0xA5 for r in walk_reqs))
        self.assertTrue(all(1 <= r["max_repetitions"] <= 2 for r in walk_reqs))
        self.assertEqual(ev_bulk["errors"], [])
        agent_next = _make_agent()
        ev_next = _collect(agent_next, snmp_bulk_size=0)
        self.assertTrue(any(r["pdu"] == 0xA1 for r in agent_next.requests))
        self.assertFalse(any(r["pdu"] == 0xA5 for r in agent_next.requests))
        self.assertEqual(ev_bulk["interfaces"], ev_next["interfaces"])
        self.assertEqual(ev_bulk["interface_brief"], ev_next["interface_brief"])
        self.assertEqual(ev_bulk["snmp"], ev_next["snmp"])
        self.assertEqual(ev_bulk["errors"], ev_next["errors"])

    def test_collect_bulk_size_from_cfg_section_and_invalid_values(self):
        agent = _make_agent()
        ev = collect_snmp({"host": "192.0.2.10", "snmp_community": "public",
                           "send_fn": agent},
                          {"snmp": {"snmp_bulk_size": 3}})
        self.assertEqual(ev["errors"], [])
        walk_reqs = [r for r in agent.requests if r["pdu"] != 0xA0]
        self.assertTrue(walk_reqs)
        self.assertTrue(all(r["max_repetitions"] <= 3 for r in walk_reqs))
        for bad in (-1, "many", True):
            with self.subTest(bad=bad):
                agent_bad = _make_agent()
                with self.assertRaises(SnmpError):
                    _collect(agent_bad, snmp_bulk_size=bad)
                self.assertEqual(agent_bad.requests, [])



# collect_snmp evidence tests
# ===========================================================================
class SnmpL2SemanticsTests(unittest.TestCase):
    """Pure unit tests for the Q-BRIDGE bitmaps / STP enum mapping."""

    def test_bitmap_ports_use_msb_first_and_cover_more_than_8_ports(self):
        bitmap = bytes([0x80, 0x01])
        self.assertTrue(l2_bitmap_has(bitmap, 1))
        for port in (2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15):
            self.assertFalse(l2_bitmap_has(bitmap, port), f"port {port}")
        self.assertTrue(l2_bitmap_has(bitmap, 16))
        self.assertFalse(l2_bitmap_has(bitmap, 17))  # beyond supplied octets
        self.assertFalse(l2_bitmap_has(bitmap, 0))
        self.assertFalse(l2_bitmap_has(b"", 1))
        self.assertTrue(l2_bitmap_has(bytes([0x00, 0x80]), 9))
        self.assertTrue(l2_bitmap_has(bytes([0x00, 0x00, 0x01]), 24))

    def test_parse_bitmap_roundtrips_str_and_bytes(self):
        # Walk values: non-UTF-8 OCTET STRINGs stay bytes; valid UTF-8 (incl.
        # control chars / spaces) come back as str.  Both must yield raw bytes.
        self.assertEqual(snmp_l2.parse_bitmap(b"\xc0"), b"\xc0")
        self.assertEqual(snmp_l2.parse_bitmap("`"), b"\x60")
        self.assertEqual(snmp_l2.parse_bitmap(" "), b"\x20")
        self.assertEqual(snmp_l2.parse_bitmap("\x00"), b"\x00")
        # Valid UTF-8 multi-byte text round-trips to its original wire bytes.
        self.assertEqual(snmp_l2.parse_bitmap("é"), "é".encode("utf-8"))
        self.assertEqual(snmp_l2.parse_bitmap("ABC"), b"ABC")
        self.assertEqual(snmp_l2.parse_bitmap(bytearray(b"\x80")), b"\x80")
        self.assertIsNone(snmp_l2.parse_bitmap(None))
        self.assertIsNone(snmp_l2.parse_bitmap(5))
        self.assertIsNone(snmp_l2.parse_bitmap(1.5))

    def test_stp_state_value_maps_enable_and_state_enums(self):
        cases = [
            # (dot1dStpPortEnable, dot1dStpPortState) -> expected
            ((1, 5), "enabled"),   # enabled + forwarding
            ((1, 2), "enabled"),   # blocking(2) is still STP enabled
            ((1, 3), "enabled"),   # listening
            ((1, 4), "enabled"),   # learning
            ((2, 5), "disabled"),  # dot1dStpPortEnable disabled(2) wins
            ((2, None), "disabled"),
            ((1, 1), "disabled"),  # dot1dStpPortState disabled(1)
            ((None, 1), "disabled"),
            ((None, 2), "enabled"),
            ((None, 5), "enabled"),
            ((None, 6), None),     # broken without enable column -> unknown
            ((None, None), None),
            ((0, 0), None),
        ]
        for (enable, state), expected in cases:
            with self.subTest(enable=enable, state=state):
                self.assertEqual(snmp_l2.stp_state_value(enable, state), expected)
                # STRING/INTEGER-like inputs accepted as well
                e = None if enable is None else str(enable)
                s = None if state is None else str(state)
                self.assertEqual(snmp_l2.stp_state_value(e, s), expected)

    def test_infer_link_type_conservative_rules(self):
        cases = [
            # (pvid, egress VLANs, untagged VLANs, expected)
            (10, {10}, {10}, "access"),
            (10, [10], [10], "access"),
            (10, {10}, set(), None),        # single VLAN but tagged -> unknown
            (10, {10}, [], None),
            (10, {10, 20}, {10}, "trunk"),  # native PVID untagged + tagged
            (10, {10, 20, 30}, {10}, "trunk"),
            (10, {10, 20}, set(), "trunk"), # multiple VLANs, all tagged
            (10, {10, 20}, [], "trunk"),
            (10, {10, 20}, {10, 20}, None),       # multiple untagged VLANs
            (10, {10, 20, 30}, {10, 20}, None),   # untagged set not only PVID
            (10, {10, 20}, {20}, None),           # untagged VLAN != PVID
            (20, {10, 20}, {10}, None),           # PVID is tagged, other untagged
            (10, {20}, {20}, None),               # PVID not in egress set
            (10, set(), set(), None),             # port in no static VLAN
            (10, {10, 20}, {10, 30}, None),       # untagged member not in egress
            (None, {10}, {10}, None),             # PVID missing -> unknown
            (0, {10}, {10}, None),                # invalid PVID
            (4095, {10}, {10}, None),             # reserved/invalid PVID
            ("10", ["10", "20"], ["10"], "trunk"),  # str ints tolerated
        ]
        for pvid, egress, untagged, expected in cases:
            with self.subTest(pvid=pvid, egress=egress, untagged=untagged):
                self.assertEqual(
                    snmp_l2.infer_link_type(pvid, egress, untagged), expected)
        # Documented limitation: an access port with an extra tagged VLAN
        # (e.g. voice VLAN) looks like a trunk in the static Q-BRIDGE tables.
        self.assertEqual(snmp_l2.infer_link_type(10, {10, 30}, {10}), "trunk")
    def test_row_index_requires_exact_single_numeric_suffix(self):
        base = "1.3.6.1.2.1.17.7.1.4.5.1.1"
        self.assertEqual(snmp_l2.row_index(base + ".12", base), 12)
        self.assertIsNone(snmp_l2.row_index(base, base))
        self.assertIsNone(snmp_l2.row_index(base + ".1.2", base))
        self.assertIsNone(snmp_l2.row_index(base + ".x", base))
        self.assertIsNone(snmp_l2.row_index("1.3.6.1.2.1.17.7.1.4.5.1.10.1", base))
        self.assertIsNone(snmp_l2.row_index(None, base))


def l2_bitmap_has(bitmap, port):
    return snmp_l2.bitmap_has_port(bitmap, port)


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
        self.assertEqual(ev["warnings"], [])
        self.assertEqual(ev["vlans"], [])
        self.assertEqual(ev["vlan_details"], {})
        self.assertEqual(ev["snmp"], {
            "sys_descr": SYS_DESCR,
            "sys_name": SYS_NAME,
            "sys_uptime_s": 1235,
            "if_number": 3,
            "warnings": [],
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
        # A failed optional column is a warning, never a top-level error.
        self.assertEqual(ev["errors"], [])
        self.assertEqual(len(ev["warnings"]), 1)
        self.assertEqual(ev["warnings"][0]["oid"], OID_IF_ALIAS)
        self.assertEqual(ev["snmp"]["warnings"], ev["warnings"])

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
            conf = {"name": "SW", "host": "192.0.2.10",
                    "snmp_community": "public", "send_fn": agent}
            if raw is not None:
                conf["vendor"] = raw
            with self.subTest(raw=raw):
                ev = collect_snmp(conf)
                self.assertEqual(ev["meta"]["vendor"], expected_vendor)
                self.assertEqual(ev["meta"]["vendor_label"], expected_label)

    def test_collect_port_down_evidence_triggers_device_port_down_rule(self):
        columns = _base_columns()
        columns.update(_l2_columns())
        columns[OID_IF_OPER_STATUS][1] = vint(2)
        ev = _collect(_make_agent(columns=columns))
        row1 = ev["interface_brief"][0]
        self.assertEqual((row1["name"], row1["phy"], row1["protocol"]),
                         ("GigabitEthernet0/0/1", "down", "down"))
        self.assertEqual(ev["interfaces"]["GigabitEthernet0/0/1"]["link_type"], "trunk")
        self.assertFalse(ev["interfaces"]["GigabitEthernet0/0/1"]["shutdown"])
        self.assertEqual(ev["interfaces"]["GigabitEthernet0/0/1"]["oper_status"], "down")
        d = decide(ev, table_path=TABLE)
        self.assertEqual(d["diagnosis"], "设备端口 Down")
        self.assertEqual(d["confidence"], "high")
        self.assertEqual(d["action"], "ACT_PORT_RECOVER")
        self.assertTrue(any("GigabitEthernet0/0/1" in line for line in d["evidence"]))
        problems = analysis.config_problems(ev, d)
        self.assertIn("设备端口 Down", [p["item"] for p in problems])
        self.assertIn("设备端口 Down", analysis.config_summary(ev, d))

    def test_collect_access_or_unknown_port_down_is_a_note_not_high_fault(self):
        for with_l2 in (False, True):
            with self.subTest(with_l2=with_l2):
                columns = _base_columns()
                if with_l2:
                    columns.update(_l2_columns())
                columns[OID_IF_OPER_STATUS][2] = vint(2)
                ev = _collect(_make_agent(columns=columns))
                if with_l2:
                    self.assertEqual(ev["interfaces"]["GigabitEthernet0/0/2"]["link_type"], "access")
                else:
                    self.assertIsNone(ev["interfaces"]["GigabitEthernet0/0/2"]["link_type"])
                d = decide(ev, table_path=TABLE)
                self.assertEqual(d["diagnosis"], "正常")
                self.assertEqual(d["confidence"], "high")
                problems = analysis.config_problems(ev, d)
                self.assertNotIn("设备端口 Down", [p["item"] for p in problems])
                note = next(p for p in problems if p["item"] == "非关键端口无链路")
                self.assertEqual(note["severity"], "note")
                self.assertIn("GigabitEthernet0/0/2", note["detail"])
                self.assertTrue(any("非 Trunk/角色未知" in line for line in d["evidence"]))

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

    def test_collect_optional_column_failure_tolerated_as_warning(self):
        failed = {OID_IF_ALIAS, OID_IF_IN_DISCARDS, OID_IF_OUT_DISCARDS}
        agent = _make_agent(fail_oids=failed)
        ev = _collect(agent)
        # Partial column failures are non-fatal warnings; decide must NOT
        # downgrade a healthy device because of them.
        self.assertEqual(ev["errors"], [])
        self.assertEqual(len(ev["warnings"]), 3)
        self.assertEqual({e["oid"] for e in ev["warnings"]}, failed)
        self.assertEqual(ev["snmp"]["warnings"], ev["warnings"])
        for err in ev["warnings"]:
            self.assertEqual(err["section"], "snmp")
            self.assertIn("error", err)
            self.assertIn("simulated timeout", err["error"])
        for entry in ev["interfaces"].values():
            self.assertIsNone(entry["description"])
        for row in ev["interface_brief"]:
            self.assertEqual(row["in_discards"], 0)
            self.assertEqual(row["out_discards"], 0)
        d = decide(ev, table_path=TABLE)
        self.assertEqual(d["diagnosis"], "正常")
        self.assertEqual(d["confidence"], "high")
        self.assertEqual(len(ev["interfaces"]), 3)
        self.assertEqual(analysis.config_problems(ev, d), [])
        overview = dict(analysis.config_overview(ev))
        self.assertNotIn("解析告警", overview)
        self.assertNotIn("降级", " ".join(d["evidence"]))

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
                           "snmp_community": "public",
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
                           "snmp_community": "public",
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
                           "snmp_version": "v1", "snmp_community": "public",
                           "send_fn": agent})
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
                          {"snmp": {"send_fn": agent, "snmp_version": "1",
                                    "snmp_community": "public"}})
        self.assertEqual(len(ev["interfaces"]), 3)
        self.assertTrue(all(r["version"] == 0 for r in agent.requests))
        failing = _make_agent(fail_all=True)
        with self.assertRaises(SnmpError):
            collect_snmp({"host": "192.0.2.10"},
                         {"snmp": {"send_fn": failing, "snmp_retries": 0,
                                   "snmp_community": "public"}})
        self.assertEqual(len(failing.requests), 1)

    def test_collect_requires_explicit_community(self):
        def boom(payload):
            raise AssertionError("transport must not be called without community")

        agent = _make_agent()
        missing_cases = [
            {},
            {"name": "SW"},
            {"snmp_community": None},
            {"snmp_community": ""},
            {"snmp_community": "   "},
            {"community": None},
            {"community": ""},
            {"snmp_community": None, "community": "  "},
        ]
        for extra in missing_cases:
            conf = {"host": "192.0.2.10", "send_fn": boom}
            conf.update(extra)
            with self.subTest(extra=extra):
                with self.assertRaises(SnmpError) as ctx:
                    collect_snmp(conf)
                msg = str(ctx.exception)
                self.assertIn("community", msg)
                self.assertIn("snmp_community", msg)
                if "不能为空" in msg:
                    self.assertIn("请显式设置", msg)
                else:
                    self.assertIn("public", msg)  # explains the removed implicit default
        # No request may be sent when the community is missing (even with a real agent).
        with self.assertRaises(SnmpError):
            collect_snmp({"host": "192.0.2.10", "send_fn": agent})
        self.assertEqual(agent.requests, [])
        # A cfg section without a community is not enough either.
        with self.assertRaises(SnmpError):
            collect_snmp({"host": "192.0.2.10", "send_fn": agent},
                          {"snmp": {"snmp_port": 1161}, "device": {"snmp_timeout": 1}})
        self.assertEqual(agent.requests, [])
        # Invalid community types fail clearly without leaking the value.
        for bad in [123, 1.5, True, ["x"]]:
            with self.subTest(bad=bad):
                with self.assertRaises(SnmpError) as ctx:
                    collect_snmp({"host": "192.0.2.10", "snmp_community": bad,
                                  "send_fn": agent})
                self.assertIn("community", str(ctx.exception))
                self.assertNotIn(repr(bad), str(ctx.exception))
        self.assertEqual(agent.requests, [])

    def test_collect_community_key_aliases_and_cfg_fallback(self):
        cases = [
            ({"community": "alt-comm"}, b"alt-comm"),
            ({"snmp_community": "prim"}, b"prim"),
            ({"snmp_community": "prim", "community": "alt"}, b"prim"),
            ({"snmp_community": b"raw\x00bytes"}, b"raw\x00bytes"),
        ]
        for extra, expected in cases:
            agent = _make_agent()
            conf = {"name": "SW", "host": "192.0.2.10", "vendor": "huawei_vrp",
                    "send_fn": agent}
            conf.update(extra)
            with self.subTest(extra=extra):
                collect_snmp(conf)
                self.assertEqual(agent.requests[0]["community"], expected)
        # cfg sections are a fallback, and device_conf still wins over them.
        agent = _make_agent()
        ev = collect_snmp({"host": "192.0.2.10", "vendor": "generic", "send_fn": agent},
                          {"snmp": {"snmp_community": "from-cfg"}})
        self.assertNotIn("from-cfg", json.dumps(ev, ensure_ascii=False))
        self.assertTrue(all(r["community"] == b"from-cfg" for r in agent.requests))
        agent = _make_agent()
        collect_snmp({"host": "192.0.2.10", "snmp_community": "from-device",
                      "send_fn": agent},
                     {"snmp": {"snmp_community": "from-cfg"}})
        self.assertTrue(all(r["community"] == b"from-device" for r in agent.requests))
        # cfg['device'] is also searched when cfg['snmp'] has no community.
        agent = _make_agent()
        collect_snmp({"host": "192.0.2.10", "send_fn": agent},
                     {"device": {"community": "device-section"}})
        self.assertTrue(all(r["community"] == b"device-section" for r in agent.requests))

    def test_collect_evidence_works_with_analysis_helpers(self):
        columns = _base_columns()
        columns.update(_l2_columns())
        columns[OID_IF_OPER_STATUS][1] = vint(2)
        ev = _collect(_make_agent(columns=columns))
        d = decide(ev, table_path=TABLE)
        overview = dict(analysis.config_overview(ev))
        self.assertIn("SW-SNMP-01", overview["设备 / 厂家"])
        self.assertIn("共 3 个", overview["接口构成"])
        self.assertIn("物理口 3", overview["接口构成"])
        summary = analysis.config_summary(ev, d)
        self.assertIn("SW-SNMP-01", summary)
        self.assertIn("设备端口 Down", summary)
        self.assertEqual([c["id"] for c in analysis.config_compliance(ev)], ["stp_guard"])


    # ------------------------------------------------------------------
    # Q-BRIDGE / BRIDGE-MIB enrichment (best-effort)
    # ------------------------------------------------------------------
    def test_collect_qbridge_vlan_stp_pvid_and_allow_pass_mapping(self):
        columns = _base_columns()
        columns.update(_l2_columns())
        ev = _collect(_make_agent(columns=columns))
        self.assertEqual(ev["errors"], [])
        self.assertEqual(ev["warnings"], [])
        self.assertEqual(ev["vlans"], [1, 10, 11, 20, 30])
        self.assertEqual(ev["vlan_details"], {
            "1": {"description": "default"},
            "10": {"description": "MGMT"},
            "11": {"description": "MGMT2"},
            "20": {"description": "USERS"},
            "30": {"description": "VOICE"},
        })
        if1 = ev["interfaces"]["GigabitEthernet0/0/1"]   # basePort 2
        if2 = ev["interfaces"]["GigabitEthernet0/0/2"]   # basePort 3
        if3 = ev["interfaces"]["GigabitEthernet0/0/3"]   # basePort 1
        self.assertEqual((if1["pvid"], if1["allow_pass"], if1["stp"], if1["link_type"]),
                         (10, ["10-11", "20"], "enabled", "trunk"))
        self.assertEqual((if2["pvid"], if2["allow_pass"], if2["stp"], if2["link_type"]),
                         (20, ["20"], "enabled", "access"))
        self.assertEqual((if3["pvid"], if3["allow_pass"], if3["stp"], if3["link_type"]),
                         (30, ["1", "10-11", "30"], "enabled", "trunk"))
        # L2 fields are added without touching the IF-MIB fields.
        self.assertEqual(if1["shutdown"], False)
        self.assertEqual(if1["description"], "uplink-core")
        self.assertEqual(if1["oper_status"], "up")
        self.assertEqual(if1["if_index"], 1)
        self.assertEqual(if1["admin_status"], "up")
        self.assertEqual(if1["oper_status"], "up")
        self.assertEqual(if1["speed_bps"], 1_000_000_000)
        self.assertEqual(ev["stp"], {"mode": None, "disabled_ports": []})
        d = decide(ev, table_path=TABLE)
        self.assertEqual(d["diagnosis"], "正常")
        self.assertEqual(d["confidence"], "high")
        self.assertEqual(analysis.config_problems(ev, d), [])
        overview = dict(analysis.config_overview(ev))
        self.assertEqual(overview["VLAN"], "5 个：1, 10-11, 20, 30")
        self.assertEqual(overview["STP"], "未发现关闭 STP 的端口")

    def test_collect_qbridge_stp_disabled_maps_to_stp_rule(self):
        columns = _base_columns()
        columns.update(_l2_columns(disable_ports=(1,)))
        ev = _collect(_make_agent(columns=columns))
        self.assertEqual(ev["errors"], [])
        self.assertEqual(ev["warnings"], [])
        self.assertEqual(ev["stp"], {
            "mode": None,
            "disabled_ports": ["GigabitEthernet0/0/3"],
        })
        self.assertEqual(ev["interfaces"]["GigabitEthernet0/0/3"]["stp"], "disabled")
        self.assertEqual(ev["interfaces"]["GigabitEthernet0/0/1"]["stp"], "enabled")
        self.assertEqual(ev["interfaces"]["GigabitEthernet0/0/2"]["stp"], "enabled")
        # STP state does not disturb the independently inferred link types.
        self.assertEqual(ev["interfaces"]["GigabitEthernet0/0/3"]["link_type"], "trunk")
        self.assertEqual(ev["interfaces"]["GigabitEthernet0/0/2"]["link_type"], "access")
        d = decide(ev, table_path=TABLE)
        self.assertEqual(d["diagnosis"], "STP 配置风险")
        self.assertEqual(d["confidence"], "medium")
        problems = analysis.config_problems(ev, d)
        self.assertIn("STP 配置", [p["item"] for p in problems])
        self.assertEqual(problems[0]["severity"], "warning")
        self.assertIn("GigabitEthernet0/0/3", problems[0]["detail"])
        self.assertEqual(dict(analysis.config_overview(ev))["STP"],
                         "1 个物理口关闭 STP")

    def test_collect_qbridge_partial_failure_is_warning_and_other_tables_apply(self):
        columns = _base_columns()
        columns.update(_l2_columns())
        failed = {snmp_l2.OID_DOT1Q_PVID, snmp_l2.OID_DOT1D_STP_PORT_STATE}
        ev = _collect(_make_agent(columns=columns, fail_oids=failed))
        # L2 failures never reach top-level errors and never discard IF-MIB data.
        self.assertEqual(ev["errors"], [])
        self.assertEqual(len(ev["warnings"]), 2)
        self.assertEqual({w["oid"] for w in ev["warnings"]}, failed)
        for warning in ev["warnings"]:
            self.assertEqual(warning["section"], "snmp.l2")
            self.assertIn("walk 失败", warning["error"])
        self.assertEqual(ev["snmp"]["warnings"], ev["warnings"])
        self.assertEqual(len(ev["interfaces"]), 3)
        for entry in ev["interfaces"].values():
            self.assertIsNone(entry["pvid"])           # dot1qPvid walk failed
            self.assertEqual(entry["stp"], "enabled")  # enable column still mapped
            # Without PVID, link_type stays unknown (never guessed).
            self.assertIsNone(entry["link_type"])
        self.assertEqual(ev["interfaces"]["GigabitEthernet0/0/1"]["description"],
                         "uplink-core")
        self.assertEqual(ev["interfaces"]["GigabitEthernet0/0/1"]["allow_pass"],
                         ["10-11", "20"])
        self.assertEqual(ev["vlans"], [1, 10, 11, 20, 30])
        self.assertEqual(ev["vlan_details"]["10"], {"description": "MGMT"})
        self.assertEqual(ev["stp"], {"mode": None, "disabled_ports": []})
        d = decide(ev, table_path=TABLE)
        self.assertEqual(d["diagnosis"], "正常")
        self.assertEqual(d["confidence"], "high")
        self.assertEqual(analysis.config_problems(ev, d), [])

    def test_collect_all_qbridge_tables_failing_leaves_ifmib_intact(self):
        l2_columns = _l2_columns()
        columns = _base_columns()
        columns.update(l2_columns)
        agent = _make_agent(columns=columns, fail_oids=set(l2_columns))
        ev = _collect(agent)
        self.assertEqual(ev["errors"], [])
        self.assertEqual(len(ev["warnings"]), len(l2_columns))
        self.assertEqual({w["oid"] for w in ev["warnings"]}, set(l2_columns))
        self.assertTrue(all(w["section"] == "snmp.l2" for w in ev["warnings"]))
        # Interface evidence is identical to a collection without any L2 MIB.
        baseline = _collect(_make_agent())
        self.assertEqual(ev["interfaces"], baseline["interfaces"])
        self.assertEqual(ev["interface_brief"], baseline["interface_brief"])
        self.assertEqual(ev["vlans"], [])
        self.assertEqual(ev["vlan_details"], {})
        self.assertEqual(ev["stp"], {"mode": None, "disabled_ports": []})
        d = decide(ev, table_path=TABLE)
        self.assertEqual(d["diagnosis"], "正常")
        self.assertEqual(d["confidence"], "high")
        self.assertEqual(analysis.config_problems(ev, d), [])
        self.assertEqual(ev["interfaces"]["GigabitEthernet0/0/1"]["description"],
                         "uplink-core")

    def test_collect_qbridge_without_bridge_port_map_warns_and_skips_port_fields(self):
        l2_columns = _l2_columns()
        del l2_columns[snmp_l2.OID_DOT1D_BASE_PORT_IFINDEX]
        columns = _base_columns()
        columns.update(l2_columns)
        ev = _collect(_make_agent(columns=columns))
        self.assertEqual(ev["errors"], [])
        self.assertEqual(len(ev["warnings"]), 1)
        warning = ev["warnings"][0]
        self.assertEqual(warning["section"], "snmp.l2")
        self.assertEqual(warning["oid"], snmp_l2.OID_DOT1D_BASE_PORT_IFINDEX)
        self.assertIn("映射", warning["error"])
        for entry in ev["interfaces"].values():
            self.assertIsNone(entry["pvid"])
            self.assertIsNone(entry["stp"])
            self.assertIsNone(entry["link_type"])
            self.assertEqual(entry["allow_pass"], [])
        # VLAN list/names do not need the port map and are still reported.
        self.assertEqual(ev["vlans"], [1, 10, 11, 20, 30])
        self.assertEqual(ev["vlan_details"]["30"], {"description": "VOICE"})
        self.assertEqual(ev["stp"], {"mode": None, "disabled_ports": []})
        d = decide(ev, table_path=TABLE)
        self.assertEqual(d["diagnosis"], "正常")
        self.assertEqual(d["confidence"], "high")
        self.assertEqual(analysis.config_problems(ev, d), [])

    def test_collect_qbridge_missing_untagged_warns_and_keeps_link_type_none(self):
        l2_columns = _l2_columns()
        del l2_columns[snmp_l2.OID_DOT1Q_VLAN_STATIC_UNTAGGED]
        columns = _base_columns()
        columns.update(l2_columns)
        ev = _collect(_make_agent(columns=columns))
        self.assertEqual(ev["errors"], [])
        self.assertEqual(len(ev["warnings"]), 1)
        warning = ev["warnings"][0]
        self.assertEqual(warning["section"], "snmp.l2")
        self.assertEqual(warning["oid"], snmp_l2.OID_DOT1Q_VLAN_STATIC_UNTAGGED)
        self.assertIn("无有效数据", warning["error"])
        self.assertIn("link_type", warning["error"])
        self.assertIn("保持 None", warning["error"])
        for entry in ev["interfaces"].values():
            self.assertIsNone(entry["link_type"])
        # PVID / egress / STP are still mapped from the remaining tables.
        if1 = ev["interfaces"]["GigabitEthernet0/0/1"]
        self.assertEqual((if1["pvid"], if1["allow_pass"], if1["stp"]),
                         (10, ["10-11", "20"], "enabled"))
        self.assertEqual(ev["vlans"], [1, 10, 11, 20, 30])
        d = decide(ev, table_path=TABLE)
        self.assertEqual((d["diagnosis"], d["confidence"]), ("正常", "high"))
        self.assertEqual(analysis.config_problems(ev, d), [])

    def test_collect_qbridge_missing_pvid_warns_and_keeps_link_type_none(self):
        l2_columns = _l2_columns()
        del l2_columns[snmp_l2.OID_DOT1Q_PVID]
        columns = _base_columns()
        columns.update(l2_columns)
        ev = _collect(_make_agent(columns=columns))
        self.assertEqual(ev["errors"], [])
        self.assertEqual(len(ev["warnings"]), 1)
        warning = ev["warnings"][0]
        self.assertEqual(warning["section"], "snmp.l2")
        self.assertEqual(warning["oid"], snmp_l2.OID_DOT1Q_PVID)
        self.assertIn("无有效数据", warning["error"])
        self.assertIn("link_type", warning["error"])
        for entry in ev["interfaces"].values():
            self.assertIsNone(entry["link_type"])
            self.assertIsNone(entry["pvid"])
        if1 = ev["interfaces"]["GigabitEthernet0/0/1"]
        self.assertEqual((if1["allow_pass"], if1["stp"]),
                         (["10-11", "20"], "enabled"))
        self.assertEqual(ev["vlans"], [1, 10, 11, 20, 30])
        d = decide(ev, table_path=TABLE)
        self.assertEqual((d["diagnosis"], d["confidence"]), ("正常", "high"))
        self.assertEqual(analysis.config_problems(ev, d), [])

    def test_collect_l2_link_type_never_overwrites_existing_value(self):
        columns = _base_columns()
        columns.update(_l2_columns())
        agent = _make_agent(columns=columns)

        def walk(oid):
            return snmp_walk_column("192.0.2.10", "public", oid, send_fn=agent)

        interfaces = {
            "GigabitEthernet0/0/1": {"name": "GigabitEthernet0/0/1",
                                     "if_index": 1, "pvid": None,
                                     "allow_pass": [], "stp": None,
                                     "link_type": "access"},  # data says trunk
            "GigabitEthernet0/0/2": {"name": "GigabitEthernet0/0/2",
                                     "if_index": 2, "pvid": None,
                                     "allow_pass": [], "stp": None,
                                     "link_type": None},      # data says access
            "GigabitEthernet0/0/3": {"name": "GigabitEthernet0/0/3",
                                     "if_index": 3, "pvid": None,
                                     "allow_pass": [], "stp": None},  # inferred
        }
        result = snmp_l2.collect_l2(walk, interfaces)
        self.assertEqual(result["warnings"], [])
        self.assertEqual(interfaces["GigabitEthernet0/0/1"]["link_type"], "access")
        self.assertEqual(interfaces["GigabitEthernet0/0/2"]["link_type"], "access")
        self.assertEqual(interfaces["GigabitEthernet0/0/3"]["link_type"], "trunk")
        self.assertEqual(interfaces["GigabitEthernet0/0/2"]["pvid"], 20)
        self.assertEqual(interfaces["GigabitEthernet0/0/3"]["allow_pass"],
                         ["1", "10-11", "30"])
        self.assertEqual(result["vlans"], [1, 10, 11, 20, 30])

    # ------------------------------------------------------------------
    # Warning vs error semantics for partial / fatal collection
    # ------------------------------------------------------------------
    def test_collect_all_if_columns_failing_is_fatal_error(self):
        failed = set(snmp._WALK_COLUMNS.values())
        ev = _collect(_make_agent(fail_oids=failed))
        self.assertEqual(ev["interfaces"], {})
        self.assertEqual(ev["interface_brief"], [])
        self.assertEqual(len(ev["errors"]), len(failed))
        self.assertEqual({e["oid"] for e in ev["errors"]}, failed)
        self.assertTrue(all(e["section"] == "snmp" for e in ev["errors"]))
        self.assertEqual(ev["snmp"]["warnings"], ev["warnings"])
        self.assertEqual(len(ev["warnings"]), len(failed))
        self.assertEqual(ev["warnings"], ev["errors"])
        d = decide(ev, table_path=TABLE)
        self.assertEqual(d["diagnosis"], "设备管理面不可达")
        self.assertEqual(d["confidence"], "high")
        self.assertIn("设备管理面",
                      [p["item"] for p in analysis.config_problems(ev, d)])

    def test_collect_empty_if_mib_without_errors_reports_fatal_error(self):
        ev = _collect(FakeAgent(_std_scalars(), {}))
        self.assertEqual(ev["interfaces"], {})
        self.assertEqual(ev["warnings"], [])
        self.assertEqual(len(ev["errors"]), 1)
        self.assertEqual(ev["errors"][0]["section"], "snmp")
        self.assertIn("未获取到任何接口数据", ev["errors"][0]["error"])
        d = decide(ev, table_path=TABLE)
        self.assertEqual(d["diagnosis"], "设备管理面不可达")
        self.assertEqual(d["confidence"], "high")
        self.assertEqual(analysis.config_problems(ev, d)[0]["item"], "设备管理面")

    def test_collect_warnings_do_not_degrade_but_fatal_errors_are_reported(self):
        # Partial: only warnings, decision stays 正常/high with no error items.
        partial = _collect(_make_agent(fail_oids={OID_IF_ALIAS, OID_IF_OUT_ERRORS}))
        self.assertEqual(partial["errors"], [])
        self.assertEqual(len(partial["warnings"]), 2)
        d_partial = decide(partial, table_path=TABLE)
        self.assertEqual((d_partial["diagnosis"], d_partial["confidence"]),
                         ("正常", "high"))
        self.assertEqual(analysis.config_problems(partial, d_partial), [])
        blob = json.dumps(partial, ensure_ascii=False)
        self.assertIn("snmp", blob)
        # Fatal: no interfaces -> errors populated -> 设备管理面不可达.
        fatal = _collect(_make_agent(fail_oids=set(snmp._WALK_COLUMNS.values())))
        self.assertTrue(fatal["errors"])
        d_fatal = decide(fatal, table_path=TABLE)
        self.assertEqual(d_fatal["diagnosis"], "设备管理面不可达")


if __name__ == "__main__":
    unittest.main()
