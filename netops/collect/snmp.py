"""Dependency-free, read-only SNMP v1/v2c collector (standard library only).

This module implements the small slice of BER/SNMP needed to poll switches and
routers without third-party packages (no pysnmp).  It only ever sends SNMP GET
(0xA0), GETNEXT (0xA1) and (for v2c walks) GETBULK (0xA5) requests and parses
RESPONSE (0xA2) PDUs; nothing is written to the device.  A v2c walk falls back
to GETNEXT when the agent rejects GETBULK; v1 walks always use GETNEXT.
SNMPv3 (USM authentication/privacy) is intentionally not implemented and
raises a clear :class:`SnmpError` instead.  IPv4 and IPv6 literals are both
supported by the default UDP transport.

Public API
----------
* :class:`SnmpError` -- every transport, protocol or BER decoding failure.
* :func:`snmp_get` -- one GET request for a list of OIDs -> ``{oid: value}``.
* :func:`snmp_walk_column` -- walk one table column (GETBULK for v2c, with a
  GETNEXT fallback; GETNEXT only for v1).
* :func:`collect_snmp` -- read-only collection into a
  ``netops.device-evidence.v1`` dict (compatible with the existing device
  rules / analysis; the community string must be configured explicitly and is
  never stored in the evidence).

``send_fn(bytes) -> bytes`` is injectable on the low-level functions (and via
``device_conf["send_fn"]`` for :func:`collect_snmp`) so tests never touch the
network.  The default transport is a plain UDP socket (``sendto`` +
``recvfrom`` with timeout).  ``retries=N`` means up to ``N`` additional
attempts after the first one (total ``N + 1`` attempts).

Version normalization: strings follow the usual names (``"2c"``, ``"v2c"``,
``"v2"``, ``"2"`` -> SNMPv2c wire version 1; ``"1"``, ``"v1"`` -> SNMPv1 wire
version 0).  Integers are treated as wire values (``0`` -> v1, ``1`` -> v2c).
"""
from __future__ import annotations

import datetime as _dt
import ipaddress
import random
import socket
from typing import Any, Callable, Iterable, NamedTuple

from ..device import registry

# ---------------------------------------------------------------------------
# Well-known OIDs used by collect_snmp (module-level so callers/tests can use)
# ---------------------------------------------------------------------------
OID_SYS_DESCR = "1.3.6.1.2.1.1.1.0"
OID_SYS_UPTIME = "1.3.6.1.2.1.1.3.0"
OID_SYS_NAME = "1.3.6.1.2.1.1.5.0"
OID_IF_NUMBER = "1.3.6.1.2.1.2.1.0"

OID_IF_NAME = "1.3.6.1.2.1.31.1.1.1.1"
OID_IF_DESCR = "1.3.6.1.2.1.2.2.1.2"
OID_IF_TYPE = "1.3.6.1.2.1.2.2.1.3"
OID_IF_SPEED = "1.3.6.1.2.1.2.2.1.5"
OID_IF_ADMIN_STATUS = "1.3.6.1.2.1.2.2.1.7"
OID_IF_OPER_STATUS = "1.3.6.1.2.1.2.2.1.8"
OID_IF_IN_DISCARDS = "1.3.6.1.2.1.2.2.1.13"
OID_IF_IN_ERRORS = "1.3.6.1.2.1.2.2.1.14"
OID_IF_OUT_DISCARDS = "1.3.6.1.2.1.2.2.1.19"
OID_IF_OUT_ERRORS = "1.3.6.1.2.1.2.2.1.20"
OID_IF_ALIAS = "1.3.6.1.2.1.31.1.1.1.18"

SNMP_OIDS = {
    "sys_descr": OID_SYS_DESCR,
    "sys_uptime": OID_SYS_UPTIME,
    "sys_name": OID_SYS_NAME,
    "if_number": OID_IF_NUMBER,
    "if_name": OID_IF_NAME,
    "if_descr": OID_IF_DESCR,
    "if_type": OID_IF_TYPE,
    "if_speed": OID_IF_SPEED,
    "if_admin_status": OID_IF_ADMIN_STATUS,
    "if_oper_status": OID_IF_OPER_STATUS,
    "if_in_discards": OID_IF_IN_DISCARDS,
    "if_in_errors": OID_IF_IN_ERRORS,
    "if_out_discards": OID_IF_OUT_DISCARDS,
    "if_out_errors": OID_IF_OUT_ERRORS,
    "if_alias": OID_IF_ALIAS,
}

# Walked interface columns (order is stable; every failure is tolerated and
# recorded in ``errors``).  ifName / ifDescr / ifType / speed / status / error
# counters are core; ifAlias / discard counters are optional in practice.
_WALK_COLUMNS: dict[str, str] = {
    "if_name": OID_IF_NAME,
    "if_descr": OID_IF_DESCR,
    "if_type": OID_IF_TYPE,
    "if_speed": OID_IF_SPEED,
    "if_admin_status": OID_IF_ADMIN_STATUS,
    "if_oper_status": OID_IF_OPER_STATUS,
    "if_in_errors": OID_IF_IN_ERRORS,
    "if_out_errors": OID_IF_OUT_ERRORS,
    "if_alias": OID_IF_ALIAS,
    "if_in_discards": OID_IF_IN_DISCARDS,
    "if_out_discards": OID_IF_OUT_DISCARDS,
}

# ---------------------------------------------------------------------------
# BER / SNMP constants
# ---------------------------------------------------------------------------
TAG_INTEGER = 0x02
TAG_OCTET_STRING = 0x04
TAG_NULL = 0x05
TAG_OID = 0x06
TAG_SEQUENCE = 0x30
TAG_IPADDRESS = 0x40
TAG_COUNTER32 = 0x41
TAG_GAUGE32 = 0x42
TAG_TIMETICKS = 0x43
TAG_OPAQUE = 0x44
TAG_COUNTER64 = 0x46
TAG_NO_SUCH_OBJECT = 0x80
TAG_NO_SUCH_INSTANCE = 0x81
TAG_END_OF_MIB_VIEW = 0x82

PDU_GET = 0xA0
PDU_GETNEXT = 0xA1
PDU_RESPONSE = 0xA2
PDU_GETBULK = 0xA5

SNMP_VERSION_1 = 0
SNMP_VERSION_2C = 1

# Default ``max-repetitions`` for v2c GETBULK walks (capped by remaining rows).
# ``bulk_size=0`` / ``snmp_bulk_size=0`` forces plain GETNEXT even for v2c.
DEFAULT_GETBULK_MAX_REPETITIONS = 16

_SNMPV3_UNSUPPORTED = (
    "不支持 SNMPv3（version=3）：当前为无第三方依赖的 SNMPv1/v2c 只读实现，"
    "未实现 SNMPv3 的 USM 认证/加密（安全模型）；请改用 v1/v2c 或专门的 SNMPv3 工具"
)

SNMP_ERROR_NAMES = {
    1: "tooBig",
    2: "noSuchName",
    3: "badValue",
    4: "readOnly",
    5: "genErr",
    6: "noAccess",
    7: "wrongType",
    8: "wrongLength",
    9: "wrongEncoding",
    10: "wrongValue",
    11: "noCreation",
    12: "inconsistentValue",
    13: "resourceUnavailable",
    14: "commitFailed",
    15: "undoFailed",
    16: "authorizationError",
    17: "notWritable",
    18: "inconsistentName",
}

_EXCEPTION_TAGS = {
    TAG_NO_SUCH_OBJECT: "noSuchObject",
    TAG_NO_SUCH_INSTANCE: "noSuchInstance",
    TAG_END_OF_MIB_VIEW: "endOfMibView",
}


# ---------------------------------------------------------------------------
# Errors / decoded structures
# ---------------------------------------------------------------------------
class SnmpError(Exception):
    """Raised for any SNMP transport, protocol or BER decoding failure.

    For SNMP error-status replies, ``status`` and ``index`` carry the
    ``error-status`` / ``error-index`` integers from the response PDU.
    """

    def __init__(self, message: str = "", *, status: int | None = None,
                 index: int | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.index = index


class VarBind(NamedTuple):
    """One decoded varbind: OID, decoded value and SNMP exception name (if any)."""

    oid: str
    value: Any
    exception: str | None = None


class SnmpResponse(NamedTuple):
    """Decoded RESPONSE PDU.  ``error_status`` is always 0 (otherwise SnmpError)."""

    version: int
    community: bytes
    pdu_type: int
    request_id: int
    error_status: int
    error_index: int
    varbinds: list[VarBind]


# ---------------------------------------------------------------------------
# BER encoding / decoding
# ---------------------------------------------------------------------------
def _encode_length(length: int) -> bytes:
    if length < 0:
        raise SnmpError(f"非法 BER 长度: {length}")
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    if len(raw) > 4:
        raise SnmpError("BER 长度字段过大")
    return bytes([0x80 | len(raw)]) + raw


def encode_tlv(tag: int, content: bytes) -> bytes:
    """Encode one BER TLV (definite length only)."""
    if not isinstance(tag, int) or isinstance(tag, bool) or not 0 <= tag <= 0xFF:
        raise SnmpError(f"非法 BER 标签: {tag!r}")
    if not isinstance(content, (bytes, bytearray, memoryview)):
        raise SnmpError("BER 内容必须是 bytes")
    data = bytes(content)
    return bytes([tag]) + _encode_length(len(data)) + data


def decode_tlv(data: bytes, offset: int = 0) -> tuple[int, bytes, int]:
    """Decode one BER TLV at ``offset`` -> ``(tag, content, next_offset)``.

    Only definite-length encodings without high-tag-number form are supported;
    every truncated / malformed input raises :class:`SnmpError`.
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise SnmpError("BER 数据必须是 bytes")
    buf = bytes(data)
    n = len(buf)
    if offset < 0 or offset >= n:
        raise SnmpError("BER 数据为空或偏移越界")
    if offset + 2 > n:
        raise SnmpError("BER 数据被截断（缺少长度字段）")
    tag = buf[offset]
    if tag & 0x1F == 0x1F:
        raise SnmpError("不支持 BER 高标签号形式")
    first = buf[offset + 1]
    pos = offset + 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0:
            raise SnmpError("不支持 BER 不定长编码")
        if count > 4:
            raise SnmpError("BER 长度字段过大")
        if pos + count > n:
            raise SnmpError("BER 长度字段被截断")
        length = int.from_bytes(buf[pos:pos + count], "big")
        pos += count
    if pos + length > n:
        raise SnmpError(
            f"BER 长度超出数据范围（tag=0x{tag:02X}, len={length}, 剩余={n - pos}）"
        )
    return tag, buf[pos:pos + length], pos + length


def _int_content(value: int) -> bytes:
    if not isinstance(value, int):
        raise SnmpError(f"INTEGER 必须是 int: {value!r}")
    if value >= 0:
        raw = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
        if raw[0] & 0x80:
            raw = b"\x00" + raw
        return raw
    size = 1
    while not (-(1 << (8 * size - 1)) <= value < (1 << (8 * size - 1))):
        size += 1
    return value.to_bytes(size, "big", signed=True)


def _int_from_content(content: bytes) -> int:
    if not content:
        raise SnmpError("INTEGER 内容为空")
    return int.from_bytes(content, "big", signed=True)


def _uint_from_content(content: bytes) -> int:
    if not content:
        raise SnmpError("无符号整数内容为空")
    return int.from_bytes(content, "big", signed=False)


def encode_integer(value: int) -> bytes:
    """Encode a signed INTEGER (tag 0x02) as a complete TLV."""
    return encode_tlv(TAG_INTEGER, _int_content(value))


def decode_integer(tlv: bytes) -> int:
    """Decode a complete INTEGER TLV (tag 0x02)."""
    tag, content, _end = decode_tlv(tlv, 0)
    if tag != TAG_INTEGER:
        raise SnmpError(f"期望 INTEGER 标签 0x02，实际 0x{tag:02X}")
    return _int_from_content(content)


def normalize_oid(oid: str) -> str:
    """Canonical dotted OID string (no leading dot / leading zeros), or SnmpError."""
    if not isinstance(oid, str):
        raise SnmpError(f"OID 必须是字符串: {oid!r}")
    text = oid.strip().strip(".")
    if not text:
        raise SnmpError("OID 不能为空")
    parts = text.split(".")
    if any((not p) or (not p.isascii()) or (not p.isdigit()) for p in parts):
        raise SnmpError(f"非法 OID: {oid!r}")
    arcs = [int(p) for p in parts]
    if len(arcs) < 2:
        raise SnmpError(f"OID 至少需要两个弧: {oid!r}")
    if arcs[0] > 2 or (arcs[0] < 2 and arcs[1] > 39):
        raise SnmpError(f"非法 OID 前缀: {oid!r}")
    if len(arcs) > 128:
        raise SnmpError(f"OID 弧数量过多: {oid!r}")
    return ".".join(str(a) for a in arcs)


def _b128(value: int) -> bytes:
    if value < 0:
        raise SnmpError(f"OID 弧不能为负数: {value}")
    chunks = [value & 0x7F]
    value >>= 7
    while value:
        chunks.append((value & 0x7F) | 0x80)
        value >>= 7
    return bytes(reversed(chunks))


def _oid_content(oid: str) -> bytes:
    arcs = [int(p) for p in normalize_oid(oid).split(".")]
    out = bytearray(_b128(40 * arcs[0] + arcs[1]))
    for arc in arcs[2:]:
        out.extend(_b128(arc))
    return bytes(out)


def _oid_from_content(content: bytes) -> str:
    if not content:
        raise SnmpError("OID 内容为空")
    subs: list[int] = []
    value = 0
    at_start = True
    for byte in content:
        if at_start and byte == 0x80:
            raise SnmpError("OID 子标识符存在非法前导 0x80")
        at_start = False
        value = (value << 7) | (byte & 0x7F)
        if not (byte & 0x80):
            subs.append(value)
            value = 0
            at_start = True
    if not at_start:
        raise SnmpError("OID 子标识符被截断")
    if len(subs) > 128:
        raise SnmpError("OID 弧数量过多")
    first = subs[0]
    if first < 40:
        head = [0, first]
    elif first < 80:
        head = [1, first - 40]
    else:
        head = [2, first - 80]
    return ".".join(str(x) for x in head + subs[1:])


def encode_oid(oid: str) -> bytes:
    """Encode an OID as a complete OBJECT IDENTIFIER TLV (tag 0x06)."""
    return encode_tlv(TAG_OID, _oid_content(oid))


def decode_oid(tlv: bytes) -> str:
    """Decode a complete OBJECT IDENTIFIER TLV (tag 0x06) to a dotted string."""
    tag, content, _end = decode_tlv(tlv, 0)
    if tag != TAG_OID:
        raise SnmpError(f"期望 OID 标签 0x06，实际 0x{tag:02X}")
    return _oid_from_content(content)


def _oid_key(oid: str) -> tuple[int, ...]:
    return tuple(int(p) for p in oid.split("."))


def _wire_version(version: Any) -> int:
    """Normalize a version selector to the SNMP wire integer (0=v1, 1=v2c).

    SNMPv3 selectors raise a dedicated Chinese error explaining that USM
    authentication/privacy is not implemented (this module is v1/v2c only).
    """
    if isinstance(version, bool):
        raise SnmpError(f"不支持的 SNMP 版本: {version!r}")
    if isinstance(version, int):
        if version in (0, 1):
            return version
        if version == 2:
            return SNMP_VERSION_2C
        if version == 3:
            raise SnmpError(_SNMPV3_UNSUPPORTED)
        raise SnmpError(f"不支持的 SNMP 版本: {version!r}")
    if version is None:
        return SNMP_VERSION_2C
    text = str(version).strip().lower()
    if text in ("3", "v3", "snmpv3"):
        raise SnmpError(_SNMPV3_UNSUPPORTED)
    if text in ("2c", "v2c", "v2", "2"):
        return SNMP_VERSION_2C
    if text in ("1", "v1"):
        return SNMP_VERSION_1
    raise SnmpError(f"不支持的 SNMP 版本: {version!r}（支持 1/v1/2c/v2c）")


def _decode_value(tag: int, content: bytes) -> tuple[Any, str | None]:
    """Decode one varbind value TLV -> (value, exception-name-or-None)."""
    if tag == TAG_INTEGER:
        return _int_from_content(content), None
    if tag == TAG_OCTET_STRING:
        try:
            return content.decode("utf-8"), None
        except UnicodeDecodeError:
            return bytes(content), None
    if tag == TAG_NULL:
        return None, None
    if tag == TAG_OID:
        return _oid_from_content(content), None
    if tag == TAG_IPADDRESS:
        if len(content) != 4:
            raise SnmpError(f"IpAddress 长度必须为 4，实际 {len(content)}")
        return ".".join(str(b) for b in content), None
    if tag in (TAG_COUNTER32, TAG_GAUGE32, TAG_TIMETICKS, TAG_COUNTER64):
        return _uint_from_content(content), None
    if tag == TAG_OPAQUE:
        return bytes(content), None
    if tag in _EXCEPTION_TAGS:
        return None, _EXCEPTION_TAGS[tag]
    raise SnmpError(f"不支持的 SNMP 值标签: 0x{tag:02X}")


def parse_response(data: bytes) -> SnmpResponse:
    """Decode a RESPONSE PDU; raise :class:`SnmpError` on malformed/error replies.

    ``error-status != 0`` raises SnmpError with ``status`` / ``index`` set.
    ``noSuchObject`` / ``noSuchInstance`` / ``endOfMibView`` varbind values
    decode to ``None`` and carry the exception name in ``VarBind.exception``.
    """
    try:
        return _parse_response(data)
    except SnmpError:
        raise
    except Exception as exc:  # malformed bytes must always surface as SnmpError
        raise SnmpError(f"SNMP 响应解析失败: {type(exc).__name__}: {exc}") from exc


def _parse_response(data: bytes) -> SnmpResponse:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise SnmpError("SNMP 响应必须是 bytes")
    raw = bytes(data)
    if not raw:
        raise SnmpError("SNMP 响应为空")
    tag, body, _end = decode_tlv(raw, 0)
    if tag != TAG_SEQUENCE:
        raise SnmpError(f"SNMP 消息外层应为 SEQUENCE(0x30)，实际 0x{tag:02X}")
    pos = 0
    t, content, pos = decode_tlv(body, pos)
    if t != TAG_INTEGER:
        raise SnmpError("SNMP 消息缺少 version INTEGER")
    version = _int_from_content(content)
    if version == 3:
        raise SnmpError(
            "不支持 SNMPv3 响应（version=3）：未实现 USM 认证/加密；仅支持 SNMPv1/v2c"
        )
    if version not in (SNMP_VERSION_1, SNMP_VERSION_2C):
        raise SnmpError(f"不支持的 SNMP 响应版本: {version}")
    t, content, pos = decode_tlv(body, pos)
    if t != TAG_OCTET_STRING:
        raise SnmpError("SNMP 消息缺少 community OCTET STRING")
    community = bytes(content)
    t, pdu_body, pos = decode_tlv(body, pos)
    pdu_type = t
    if pdu_type != PDU_RESPONSE:
        raise SnmpError(f"期望 RESPONSE PDU(0xA2)，实际 0x{pdu_type:02X}")
    p = 0
    t, content, p = decode_tlv(pdu_body, p)
    if t != TAG_INTEGER:
        raise SnmpError("RESPONSE 缺少 request-id")
    request_id = _int_from_content(content)
    t, content, p = decode_tlv(pdu_body, p)
    if t != TAG_INTEGER:
        raise SnmpError("RESPONSE 缺少 error-status")
    error_status = _int_from_content(content)
    t, content, p = decode_tlv(pdu_body, p)
    if t != TAG_INTEGER:
        raise SnmpError("RESPONSE 缺少 error-index")
    error_index = _int_from_content(content)
    t, vb_body, p = decode_tlv(pdu_body, p)
    if t != TAG_SEQUENCE:
        raise SnmpError("RESPONSE 缺少 varbindlist SEQUENCE")
    if error_status != 0:
        name = SNMP_ERROR_NAMES.get(error_status, "unknown")
        raise SnmpError(
            f"SNMP 响应错误: error-status={error_status}({name}), error-index={error_index}",
            status=error_status,
            index=error_index,
        )
    varbinds: list[VarBind] = []
    q = 0
    while q < len(vb_body):
        t, one, q = decode_tlv(vb_body, q)
        if t != TAG_SEQUENCE:
            raise SnmpError(f"varbind 应为 SEQUENCE，实际 0x{t:02X}")
        r = 0
        t, oid_content, r = decode_tlv(one, r)
        if t != TAG_OID:
            raise SnmpError(f"varbind 缺少 OID（0x06），实际 0x{t:02X}")
        oid = _oid_from_content(oid_content)
        t, value_content, r = decode_tlv(one, r)
        value, exception = _decode_value(t, value_content)
        varbinds.append(VarBind(oid, value, exception))
    return SnmpResponse(
        version=version,
        community=community,
        pdu_type=pdu_type,
        request_id=request_id,
        error_status=error_status,
        error_index=error_index,
        varbinds=varbinds,
    )


# ---------------------------------------------------------------------------
# Request building / transport
# ---------------------------------------------------------------------------
_request_id_counter = random.randint(1, 0x3FFFFFFF)


def _next_request_id() -> int:
    global _request_id_counter
    value = _request_id_counter
    _request_id_counter = (value % 0x7FFFFFFE) + 1
    return value


def _coerce_bulk_field(name: str, value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise SnmpError(f"{name} 必须是非负整数: {value!r}")
    if value < 0:
        raise SnmpError(f"{name} 不能为负: {value!r}")
    return value


def build_request(version: Any, community: Any, pdu_type: int, oids: Iterable[str],
                  request_id: int | None = None, non_repeaters: int = 0,
                  max_repetitions: int = 10) -> bytes:
    """Build a BER-encoded SNMP GET (0xA0) / GETNEXT (0xA1) / GETBULK (0xA5) request.

    Layout: ``SEQUENCE { version INTEGER, community OCTET STRING,
    PDU { request-id INTEGER, field2 INTEGER, field3 INTEGER,
    varbindlist SEQUENCE OF SEQUENCE { oid, NULL } } }``.  For GET/GETNEXT,
    field2/field3 are always ``error-status=0`` / ``error-index=0``.  For
    GETBULK (SNMPv2c only) they carry ``non_repeaters`` / ``max_repetitions``
    (RFC 3416); both default to 0/10 and must be non-negative integers.
    """
    wire = _wire_version(version)
    if pdu_type not in (PDU_GET, PDU_GETNEXT, PDU_GETBULK):
        raise SnmpError(
            f"不支持的请求 PDU 类型: 0x{pdu_type:02X}（仅支持 GET/GETNEXT/GETBULK）"
        )
    field2, field3 = 0, 0
    if pdu_type == PDU_GETBULK:
        if wire != SNMP_VERSION_2C:
            raise SnmpError("GETBULK 仅支持 SNMPv2c（SNMPv1 请使用 GETNEXT）")
        field2 = _coerce_bulk_field("non_repeaters", non_repeaters)
        field3 = _coerce_bulk_field("max_repetitions", max_repetitions)
    if isinstance(oids, str):
        oid_list = [normalize_oid(oids)]
    else:
        try:
            oid_list = [normalize_oid(o) for o in oids]
        except TypeError as exc:
            raise SnmpError("oids 必须是 OID 字符串或字符串序列") from exc
    if isinstance(community, str):
        comm = community.encode("utf-8")
    elif isinstance(community, (bytes, bytearray, memoryview)):
        comm = bytes(community)
    else:
        raise SnmpError("community 必须是字符串或 bytes")
    rid = _next_request_id() if request_id is None else int(request_id)
    varbinds = b"".join(
        encode_tlv(TAG_SEQUENCE, encode_oid(oid) + encode_tlv(TAG_NULL, b""))
        for oid in oid_list
    )
    pdu_body = (
        encode_integer(rid)
        + encode_integer(field2)
        + encode_integer(field3)
        + encode_tlv(TAG_SEQUENCE, varbinds)
    )
    message = (
        encode_integer(wire)
        + encode_tlv(TAG_OCTET_STRING, comm)
        + encode_tlv(pdu_type, pdu_body)
    )
    return encode_tlv(TAG_SEQUENCE, message)


def _coerce_port(value: Any) -> int:
    if value is None or value == "":
        return 161
    try:
        port = int(value)
    except (TypeError, ValueError) as exc:
        raise SnmpError(f"SNMP 端口无效: {value!r}") from exc
    if not 1 <= port <= 65535:
        raise SnmpError(f"SNMP 端口超出范围: {port}")
    return port


def _coerce_timeout(value: Any) -> float:
    if value is None or value == "":
        return 2.0
    try:
        timeout = float(value)
    except (TypeError, ValueError) as exc:
        raise SnmpError(f"SNMP 超时无效: {value!r}") from exc
    if not timeout > 0:
        raise SnmpError(f"SNMP 超时必须大于 0: {value!r}")
    return timeout


def _coerce_retries(value: Any) -> int:
    if value is None or value == "":
        return 1
    try:
        retries = int(value)
    except (TypeError, ValueError) as exc:
        raise SnmpError(f"SNMP retries 无效: {value!r}") from exc
    if retries < 0:
        raise SnmpError(f"SNMP retries 不能为负: {value!r}")
    return retries


def _coerce_max_rows(value: Any) -> int:
    if value is None or value == "":
        return 256
    try:
        rows = int(value)
    except (TypeError, ValueError) as exc:
        raise SnmpError(f"snmp_max_rows 无效: {value!r}") from exc
    if rows < 0:
        raise SnmpError(f"snmp_max_rows 不能为负: {value!r}")
    return rows


def _coerce_bulk_size(value: Any) -> int:
    """Validate GETBULK max-repetitions (0 disables GETBULK -> GETNEXT only)."""
    if value is None or value == "":
        return DEFAULT_GETBULK_MAX_REPETITIONS
    if isinstance(value, bool):
        raise SnmpError(f"bulk_size（snmp_bulk_size）无效: {value!r}")
    try:
        size = int(value)
    except (TypeError, ValueError) as exc:
        raise SnmpError(f"bulk_size（snmp_bulk_size）无效: {value!r}") from exc
    if size < 0:
        raise SnmpError(f"bulk_size（snmp_bulk_size）不能为负: {value!r}")
    return size


def _require_host(host: Any) -> str:
    if not isinstance(host, str) or not host.strip():
        raise SnmpError("缺少 SNMP 主机地址 host")
    return host.strip()


def _require_community(conf: dict[str, Any], sections: list[dict[str, Any]]) -> Any:
    """Resolve a mandatory SNMP community (device_conf first, cfg sections fallback).

    There is deliberately no implicit ``public`` default: an absent/empty value
    raises a clear Chinese :class:`SnmpError` before any packet is sent.  The
    value is never placed in an error message or in evidence.
    """
    community = _setting(conf, sections, ("snmp_community", "community"), None)
    if community is None:
        raise SnmpError(
            "缺少 SNMP community：必须在设备配置中显式设置 snmp_community（或 community）；"
            "为安全起见不再隐式使用默认值 public"
        )
    if isinstance(community, str):
        if not community.strip():
            raise SnmpError(
                "SNMP community 不能为空：请显式设置 snmp_community（或 community）"
            )
    elif isinstance(community, (bytes, bytearray, memoryview)):
        if not bytes(community):
            raise SnmpError(
                "SNMP community 不能为空：请显式设置 snmp_community（或 community）"
            )
    else:
        raise SnmpError(
            f"SNMP community 必须是字符串或 bytes，实际 {type(community).__name__}"
        )
    return community


def _strip_ipv6_brackets(host: str) -> str:
    text = host.strip()
    if text.startswith("[") and text.endswith("]"):
        return text[1:-1]
    return text


def _udp_address_family(host: str) -> int:
    """Return ``AF_INET6`` for IPv6 literals (incl. ``[..]``/``%zone``), else AF_INET."""
    candidate = _strip_ipv6_brackets(host)
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        return socket.AF_INET  # hostnames/IPv4 literals keep the historical AF_INET path
    return socket.AF_INET6 if address.version == 6 else socket.AF_INET


def _make_udp_sender(host: str, port: int, timeout: float) -> Callable[[bytes], bytes]:
    family = _udp_address_family(host)
    target_host = _strip_ipv6_brackets(host) if family == socket.AF_INET6 else host

    def _send(payload: bytes) -> bytes:
        sock = socket.socket(family, socket.SOCK_DGRAM)
        try:
            sock.settimeout(timeout)
            sock.sendto(payload, (target_host, port))
            data, _addr = sock.recvfrom(65535)
            return data
        finally:
            sock.close()

    return _send


def _exchange(send_fn: Callable[[bytes], bytes], payload: bytes, retries: int,
              target: str, timeout: float) -> bytes:
    attempts = retries + 1
    last: BaseException | None = None
    for _attempt in range(attempts):
        try:
            raw = send_fn(payload)
        except Exception as exc:  # socket.timeout/OSError/SnmpError: retry then wrap
            last = exc
            continue
        if not isinstance(raw, (bytes, bytearray, memoryview)):
            raise SnmpError(f"SNMP send_fn 必须返回 bytes，实际 {type(raw).__name__}")
        if not raw:
            last = SnmpError("收到空响应")
            continue
        return bytes(raw)
    raise SnmpError(
        f"SNMP 请求失败（{target}，已尝试 {attempts} 次，timeout={timeout}s）: "
        f"{type(last).__name__}: {last}"
    ) from last


def _request(host: Any, community: Any, pdu_type: int, oids: Iterable[str], *,
             port: Any, timeout: Any, retries: Any, version: Any,
             send_fn: Callable[[bytes], bytes] | None = None,
             non_repeaters: int = 0, max_repetitions: int = 10) -> SnmpResponse:
    host_text = _require_host(host)
    port_num = _coerce_port(port)
    timeout_num = _coerce_timeout(timeout)
    retry_num = _coerce_retries(retries)
    if send_fn is not None and not callable(send_fn):
        raise SnmpError("send_fn 必须是可调用对象")
    sender = send_fn if send_fn is not None else _make_udp_sender(host_text, port_num, timeout_num)
    payload = build_request(version, community, pdu_type, oids, _next_request_id(),
                            non_repeaters=non_repeaters,
                            max_repetitions=max_repetitions)
    raw = _exchange(sender, payload, retry_num, f"{host_text}:{port_num}", timeout_num)
    return parse_response(raw)


# ---------------------------------------------------------------------------
# Public low-level API
# ---------------------------------------------------------------------------
def snmp_get(host: str, community: Any, oids: Iterable[str] | str, port: int = 161,
             timeout: float = 2.0, retries: int = 1, version: str = "2c",
             send_fn: Callable[[bytes], bytes] | None = None) -> dict[str, Any]:
    """Send ONE GET request for ``oids`` and return ``{canonical_oid: value}``.

    Values decode to ``int`` / ``str`` (valid UTF-8 OCTET STRING) / ``bytes``
    (non-UTF-8 OCTET STRING, Opaque) / OID string; noSuchObject,
    noSuchInstance and endOfMibView map to ``None``.  A non-zero error-status
    raises :class:`SnmpError` (``.status`` / ``.index`` set).  Transport errors
    are retried ``retries`` times (total attempts = ``retries + 1``).
    """
    if isinstance(oids, str):
        oid_list = [normalize_oid(oids)]
    else:
        try:
            oid_list = [normalize_oid(o) for o in oids]
        except TypeError as exc:
            raise SnmpError("oids 必须是 OID 字符串或字符串序列") from exc
    if not oid_list:
        return {}
    resp = _request(host, community, PDU_GET, oid_list, port=port, timeout=timeout,
                    retries=retries, version=version, send_fn=send_fn)
    if not resp.varbinds:
        raise SnmpError("SNMP 响应不含任何 varbind")
    return {vb.oid: vb.value for vb in resp.varbinds}


def _walk_accept(vb: VarBind, *, base: str, prefix: str, limit: int,
                 rows: list[tuple[str, Any]], seen: set[str],
                 current: str) -> bool:
    """Accept one walk varbind into ``rows``; return False when the walk stops."""
    if len(rows) >= limit:
        return False
    if vb.exception is not None or vb.value is None:
        return False  # endOfMibView / noSuchObject / noSuchInstance / NULL
    oid = vb.oid
    if not (oid == base or oid.startswith(prefix)):
        return False  # left the column subtree
    if oid in seen:
        return False  # duplicate -> loop guard
    if _oid_key(oid) <= _oid_key(current):
        return False  # non-increasing -> loop guard
    seen.add(oid)
    rows.append((oid, vb.value))
    return True


def _walk_getnext(*, host: str, community: Any, base: str, prefix: str, port: Any,
                  timeout: Any, retries: Any, version: Any, limit: int,
                  send_fn: Callable[[bytes], bytes] | None,
                  rows: list[tuple[str, Any]], seen: set[str],
                  current: str) -> None:
    """Classic one-successor-per-request walk (SNMPv1, or v2c GETNEXT mode)."""
    while len(rows) < limit:
        try:
            resp = _request(host, community, PDU_GETNEXT, [current], port=port,
                            timeout=timeout, retries=retries, version=version,
                            send_fn=send_fn)
        except SnmpError as exc:
            if getattr(exc, "status", None) == 2:  # SNMPv1 noSuchName = end of MIB
                break
            raise
        if not resp.varbinds:
            break
        vb = resp.varbinds[0]
        if not _walk_accept(vb, base=base, prefix=prefix, limit=limit,
                            rows=rows, seen=seen, current=current):
            break
        current = vb.oid


def _walk_getbulk(*, host: str, community: Any, base: str, prefix: str, port: Any,
                  timeout: Any, retries: Any, version: Any, limit: int,
                  bulk_size: int, send_fn: Callable[[bytes], bytes] | None,
                  rows: list[tuple[str, Any]], seen: set[str],
                  current: str) -> bool:
    """GETBULK walk of one column; return True when the agent rejects GETBULK.

    Each request asks for ``min(bulk_size, rows remaining)`` repetitions of the
    single OID (``non_repeaters=0``).  Varbinds are consumed strictly in
    response order; endOfMibView / a non-increasing OID / leaving the subtree
    ends the walk.  A non-zero SNMP error-status before any row was accepted
    signals an agent without GETBULK support: the caller then retries the
    whole walk with GETNEXT.  Transport/decode errors are never swallowed.
    """
    while len(rows) < limit:
        remaining = limit - len(rows)
        max_reps = min(bulk_size, remaining)
        try:
            resp = _request(host, community, PDU_GETBULK, [current], port=port,
                            timeout=timeout, retries=retries, version=version,
                            send_fn=send_fn, non_repeaters=0,
                            max_repetitions=max_reps)
        except SnmpError as exc:
            status = getattr(exc, "status", None)
            if status is None:
                raise  # transport / BER decode failure: not a GETBULK capability issue
            if not rows:
                return True  # unsupported GETBULK -> caller falls back to GETNEXT
            if status == 2:  # noSuchName: treat as end of MIB (parity with GETNEXT)
                break
            raise
        if not resp.varbinds:
            break
        accepted = 0
        stop = False
        for vb in resp.varbinds:
            if not _walk_accept(vb, base=base, prefix=prefix, limit=limit,
                                rows=rows, seen=seen, current=current):
                stop = True
                break
            current = vb.oid
            accepted += 1
        if stop or accepted == 0:
            break  # terminal/out-of-order/out-of-subtree, or no progress at all
    return False


def snmp_walk_column(host: str, community: Any, base_oid: str, port: int = 161,
                     timeout: float = 2.0, retries: int = 1, version: str = "2c",
                     max_rows: int = 256,
                     send_fn: Callable[[bytes], bytes] | None = None,
                     bulk_size: int = DEFAULT_GETBULK_MAX_REPETITIONS
                     ) -> list[tuple[str, Any]]:
    """Walk the table column rooted at ``base_oid`` -> ``[(oid, value)]``.

    SNMPv2c uses GETBULK (0xA5) with ``non_repeaters=0`` and ``max_repetitions =
    min(bulk_size, rows still allowed)``; if the agent rejects GETBULK with an
    SNMP error-status before yielding any row, the walk transparently falls
    back to GETNEXT (0xA1).  SNMPv1 always uses GETNEXT; ``bulk_size=0`` also
    forces GETNEXT for v2c.  Stops when the returned OID leaves the subtree
    (``base_oid`` itself or ``base_oid + "."`` prefix), on endOfMibView /
    noSuchObject / noSuchInstance / NULL values, on a non-increasing or
    duplicate OID (loop guard), on a ``noSuchName`` error-status reply, or
    after ``max_rows`` rows.  Other SNMP error-status replies raise
    :class:`SnmpError`.
    """
    base = normalize_oid(base_oid)
    limit = _coerce_max_rows(max_rows)
    wire = _wire_version(version)  # validate eagerly (even when max_rows == 0)
    bulk = _coerce_bulk_size(bulk_size)
    if limit == 0:
        return []
    prefix = base + "."
    rows: list[tuple[str, Any]] = []
    seen: set[str] = set()
    current = base
    common = dict(host=host, community=community, base=base, prefix=prefix,
                  port=port, timeout=timeout, retries=retries, version=wire,
                  limit=limit, send_fn=send_fn, rows=rows, seen=seen,
                  current=current)
    if wire == SNMP_VERSION_2C and bulk > 0:
        fallback = _walk_getbulk(**common, bulk_size=bulk)
        if not fallback:
            return rows
        # Agent rejected GETBULK before any row: retry from scratch with GETNEXT.
        rows.clear()
        seen.clear()
        current = base
        common["current"] = current
    _walk_getnext(**common)
    return rows


# ---------------------------------------------------------------------------
# Evidence collection (netops.device-evidence.v1)
# ---------------------------------------------------------------------------
def _now() -> str:
    return _dt.datetime.now().astimezone().isoformat(timespec="seconds")


def _pick(mapping: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in mapping and mapping[key] is not None:
            return mapping[key]
    return None


def _config_sections(cfg: Any) -> list[dict[str, Any]]:
    if not isinstance(cfg, dict):
        return []
    out: list[dict[str, Any]] = []
    for name in ("snmp", "device"):
        section = cfg.get(name)
        if isinstance(section, dict):
            out.append(section)
    return out


def _setting(conf: dict[str, Any], sections: list[dict[str, Any]],
             keys: tuple[str, ...], default: Any) -> Any:
    value = _pick(conf, *keys)
    if value is None:
        for section in sections:
            value = _pick(section, *keys)
            if value is not None:
                break
    return default if value is None else value


def _text_or_none(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray, memoryview)):
        text = bytes(value).decode("utf-8", "replace")
    elif isinstance(value, str):
        text = value
    else:
        text = str(value)
    text = text.replace("\x00", "").strip()
    return text or None


def _to_int(value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if value == value and abs(value) != float("inf") else None
    if isinstance(value, (bytes, bytearray, memoryview)):
        value = bytes(value).decode("utf-8", "replace")
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            return int(text)
        except ValueError:
            try:
                return int(float(text))
            except (TypeError, ValueError, OverflowError):
                return None
    return None


def _count_or_zero(value: Any) -> int:
    number = _to_int(value)
    if number is None or number < 0:
        return 0
    return number


def _column_index(oid: str, base_oid: str) -> int | None:
    prefix = base_oid + "."
    if not oid.startswith(prefix):
        return None
    suffix = oid[len(prefix):]
    if not suffix or not suffix.isascii() or not suffix.isdigit():
        return None
    return int(suffix)


def _first_line(text: str | None, limit: int = 120) -> str | None:
    if not text:
        return None
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    first = next((line.strip() for line in lines if line.strip()), "")
    return first[:limit].strip() or None


def collect_snmp(device_conf: dict, cfg: dict | None = None) -> dict:
    """Collect read-only SNMP v1/v2c evidence into a ``device-evidence.v1`` dict.

    ``device_conf`` keys: ``name``, ``host``, ``vendor`` (default ``generic``),
    ``snmp_community`` or ``community`` (REQUIRED, no implicit ``public``
    default), ``snmp_port`` (161), ``snmp_timeout`` (2.0), ``snmp_version``
    (``"2c"``); optional ``snmp_retries`` (1), ``snmp_max_rows`` (256),
    ``snmp_bulk_size`` (16; v2c GETBULK max-repetitions, 0 forces GETNEXT) and
    ``send_fn`` (tests only).  ``cfg`` (config.json-like dict) may carry the
    same ``snmp_*`` keys in its ``snmp`` / ``device`` sections as fallbacks
    (including ``snmp_community``).  IPv6 literals (also ``[..]`` / ``%zone``)
    use an AF_INET6 UDP socket; other hosts keep the historical AF_INET path.

    A missing/empty community raises :class:`SnmpError` before any packet is
    sent.  Core sysDescr/sysName GET or transport errors raise
    :class:`SnmpError`; per-column walk failures are tolerated and recorded in
    ``errors``.  The community string is never written to the returned
    evidence.  ``snmp_version`` 3 raises a clear unsupported-USM SnmpError.
    """
    if not isinstance(device_conf, dict):
        raise SnmpError("device_conf 必须是 dict")
    conf = device_conf
    host = _require_host(conf.get("host"))
    sections = _config_sections(cfg)

    # Validate the version first so a v3 config without a community still gets the
    # clear "SNMPv3/USM not supported" message instead of a missing-community error.
    wire_version = _wire_version(_setting(conf, sections, ("snmp_version",), "2c"))
    community = _require_community(conf, sections)
    port = _coerce_port(_setting(conf, sections, ("snmp_port",), 161))
    timeout = _coerce_timeout(_setting(conf, sections, ("snmp_timeout", "snmp_timeout_s"), 2.0))
    retries = _coerce_retries(_setting(conf, sections, ("snmp_retries",), 1))
    max_rows = _coerce_max_rows(_setting(conf, sections, ("snmp_max_rows",), 256))
    bulk_size = _coerce_bulk_size(
        _setting(conf, sections, ("snmp_bulk_size",), DEFAULT_GETBULK_MAX_REPETITIONS)
    )

    send_fn = conf.get("send_fn")
    if send_fn is None:
        for section in sections:
            candidate = section.get("send_fn")
            if candidate is not None:
                send_fn = candidate
                break
    if send_fn is None and isinstance(cfg, dict):
        send_fn = cfg.get("send_fn")
    if send_fn is not None and not callable(send_fn):
        raise SnmpError("send_fn 必须是可调用对象")

    vendor_text = _text_or_none(conf.get("vendor")) or "generic"
    vendor = vendor_text if vendor_text in registry.VENDOR_LABELS else "generic"

    # 1) Core scalar GET: sysDescr / sysName / sysUpTime / ifNumber.
    scalars = snmp_get(
        host, community,
        [OID_SYS_DESCR, OID_SYS_NAME, OID_SYS_UPTIME, OID_IF_NUMBER],
        port=port, timeout=timeout, retries=retries, version=wire_version,
        send_fn=send_fn,
    )
    sys_descr = _text_or_none(scalars.get(OID_SYS_DESCR))
    sys_name = _text_or_none(scalars.get(OID_SYS_NAME))
    if sys_descr is None and sys_name is None:
        raise SnmpError("SNMP 核心系统 OID 无有效返回（sysDescr/sysName 均为空）")
    ticks = _to_int(scalars.get(OID_SYS_UPTIME))
    uptime_s = int(round(max(0, ticks) / 100.0)) if ticks is not None else 0
    reported_if_number = _to_int(scalars.get(OID_IF_NUMBER))

    # 2) Walk interface columns; any column failing is tolerated and recorded.
    columns: dict[str, dict[int, Any]] = {}
    errors: list[dict[str, Any]] = []
    for key, base_oid in _WALK_COLUMNS.items():
        try:
            rows = snmp_walk_column(
                host, community, base_oid,
                port=port, timeout=timeout, retries=retries,
                version=wire_version, max_rows=max_rows, send_fn=send_fn,
                bulk_size=bulk_size,
            )
        except Exception as exc:  # optional/core column failures never abort
            columns[key] = {}
            errors.append({"section": "snmp", "oid": base_oid,
                           "error": f"{type(exc).__name__}: {exc}"})
            continue
        column: dict[int, Any] = {}
        for oid, value in rows:
            index = _column_index(oid, base_oid)
            if index is None:
                errors.append({"section": "snmp", "oid": oid,
                               "error": "无法从 OID 解析接口索引"})
                continue
            column[index] = value
        columns[key] = column

    col = {key: columns.get(key, {}) for key in _WALK_COLUMNS}
    indices: set[int] = set()
    for column in col.values():
        indices.update(column.keys())
    ordered = sorted(indices)

    # 3) Build interfaces + interface_brief (same ordering, same names).
    interfaces: dict[str, dict[str, Any]] = {}
    brief: list[dict[str, Any]] = []
    for idx in ordered:
        base_name = _text_or_none(col["if_name"].get(idx))
        if base_name is None:
            base_name = _text_or_none(col["if_descr"].get(idx))
        if base_name is None:
            base_name = f"if{idx}"
        name = base_name
        if name in interfaces:
            name = f"{base_name}#{idx}"
            n = 2
            while name in interfaces:
                name = f"{base_name}#{idx}-{n}"
                n += 1
        admin = _to_int(col["if_admin_status"].get(idx))
        oper = _to_int(col["if_oper_status"].get(idx))
        admin_status = "down" if admin == 2 else "up"
        if oper == 1:
            oper_status = "up"
        elif oper == 2:
            oper_status = "down"
        else:
            oper_status = "unknown"
        shutdown = admin == 2
        description = _text_or_none(col["if_alias"].get(idx))
        in_errors = _count_or_zero(col["if_in_errors"].get(idx))
        out_errors = _count_or_zero(col["if_out_errors"].get(idx))
        in_discards = _count_or_zero(col["if_in_discards"].get(idx))
        out_discards = _count_or_zero(col["if_out_discards"].get(idx))
        interfaces[name] = {
            "name": name,
            "kind": "physical",
            "link_type": None,
            "pvid": None,
            "allow_pass": [],
            "stp": None,
            "shutdown": shutdown,
            "ip": None,
            "if_index": idx,
            "if_type": _count_or_zero(col["if_type"].get(idx)),
            "speed_bps": _count_or_zero(col["if_speed"].get(idx)),
            "admin_status": admin_status,
            "oper_status": oper_status,
            "description": description,
        }
        brief.append({
            "name": name,
            "phy": oper_status,
            "protocol": oper_status,
            "in_errors": in_errors,
            "out_errors": out_errors,
            "in_discards": in_discards,
            "out_discards": out_discards,
        })

    if reported_if_number is None or reported_if_number < 0:
        if_number = len(ordered)
    else:
        if_number = reported_if_number

    device_name = sys_name or _text_or_none(conf.get("name")) or host
    evidence: dict[str, Any] = {
        "schema": "netops.device-evidence.v1",
        "meta": {
            "device": device_name,
            "version": _first_line(sys_descr),
            "vendor": vendor,
            "vendor_label": registry.VENDOR_LABELS.get(vendor, vendor),
            "source": f"snmp:{host}",
            "mode": "online",
            "ts": _now(),
            "mutated": False,
            "commands": [],
            "collector": "snmp",
        },
        "vlans": [],
        "vlan_details": {},
        "interfaces": interfaces,
        "interface_brief": brief,
        "stp": {"mode": None, "disabled_ports": []},
        "routing": {
            "default_routes": [],
            "static_routes": [],
            "dynamic_protocols": [],
            "has_default_route": False,
        },
        "security": {},
        "errors": errors,
        "snmp": {
            "sys_descr": sys_descr,
            "sys_name": sys_name,
            "sys_uptime_s": uptime_s,
            "if_number": if_number,
        },
    }
    return evidence


__all__ = [
    "SnmpError",
    "snmp_get",
    "snmp_walk_column",
    "collect_snmp",
    "build_request",
    "parse_response",
    "encode_tlv",
    "decode_tlv",
    "encode_integer",
    "decode_integer",
    "encode_oid",
    "decode_oid",
    "normalize_oid",
    "VarBind",
    "SnmpResponse",
    "SNMP_OIDS",
]
