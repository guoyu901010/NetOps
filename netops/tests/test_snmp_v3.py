"""Tests for SNMPv3/USM support (netops.collect.snmp_v3 + snmp.py integration).

All tests are offline.  RFC 3414/7860 vectors and an independent USM
implementation (``FakeV3Agent``: separate BER codec, key derivation, HMAC and
AES-CFB via cryptography) validate the production codec end-to-end, including
engine discovery, msgID pairing, time-window resync, auth/priv, error reports
and a real UDP loopback round-trip.  The v1/v2c builder/parser is also checked
to reject v3 while the v3 session/collector paths remain independent from
``community``.
"""
import json
import hashlib
import hmac
import os
import socket
import threading
import unittest
from functools import lru_cache
from unittest import mock

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes as _prim_modes

try:  # cryptography >= 43 moved (deprecated) CFB/TripleDES into decrepit
    from cryptography.hazmat.decrepit.ciphers import modes as _cfb_modes
except Exception:  # pragma: no cover - older cryptography
    from cryptography.hazmat.primitives.ciphers import modes as _cfb_modes

try:
    from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES as _TripleDES
except Exception:  # pragma: no cover - older cryptography
    from cryptography.hazmat.primitives.ciphers.algorithms import TripleDES as _TripleDES

from netops.collect import snmp, snmp_v3
from netops.collect.snmp import (
    OID_IF_NAME,
    OID_SYS_DESCR,
    OID_SYS_NAME,
    SnmpError,
    collect_snmp,
    snmp_get,
    snmp_walk_column,
)
from netops.decide.engine import decide
from netops.tests.test_snmp import (
    SYS_DESCR,
    SYS_NAME,
    T,
    _auto_val,
    _make_agent,
    _base_columns,
    _int_tlv,
    _oid_tlv,
    _read_tlv,
    _std_scalars,
    _tlv,
    vcounter,
    vend,
    vnosuch,
    vstr,
)

ROOT = __import__("pathlib").Path(__file__).resolve().parents[2]
TABLE = ROOT / "netops" / "action_codes.json"

ENGINE_ID = bytes.fromhex("800000000000000000000002")
AGENT_BOOTS = 7
AGENT_TIME = 100000

# Independent protocol tables for the fake agent (RFC 3414 / RFC 7860).
# protocol -> (hashlib name, MAC length in bytes, localized key length)
AUTH_DIGEST_LEN = {
    "md5": ("md5", 12, 16),
    "sha1": ("sha1", 12, 20),
    "sha224": ("sha224", 16, 28),
    "sha256": ("sha256", 24, 32),
    "sha384": ("sha384", 32, 48),
    "sha512": ("sha512", 48, 64),
}
PRIV_KEY_LEN = {"aes128": 16, "aes192": 24, "aes256": 32, "des": 16}

FLAG_AUTH = 0x01
FLAG_PRIV = 0x02
FLAG_REPORTABLE = 0x04
PDU_GET = 0xA0
PDU_GETNEXT = 0xA1
PDU_RESPONSE = 0xA2
PDU_GETBULK = 0xA5
PDU_REPORT = 0xA8

OID_USM_STATS_UNSUPPORTED_SEC_LEVELS = "1.3.6.1.6.3.15.1.1.1.0"
OID_USM_STATS_NOT_IN_TIME_WINDOWS = "1.3.6.1.6.3.15.1.1.2.0"
OID_USM_STATS_UNKNOWN_USER_NAMES = "1.3.6.1.6.3.15.1.1.3.0"
OID_USM_STATS_UNKNOWN_ENGINE_IDS = "1.3.6.1.6.3.15.1.1.4.0"
OID_USM_STATS_WRONG_DIGESTS = "1.3.6.1.6.3.15.1.1.5.0"
OID_USM_STATS_DECRYPTION_ERRORS = "1.3.6.1.6.3.15.1.1.6.0"


# ===========================================================================
# Independent USM / BER / crypto implementation used by FakeV3Agent
# ===========================================================================
def _wire_fields(buf, abs_base=0):
    """Decode all TLVs in buf -> [(tag, content, content_abs_offset)]."""
    out = []
    pos = 0
    while pos < len(buf):
        tag, content, pos = _read_tlv(buf, pos)
        out.append((tag, content, abs_base + (pos - len(content))))
    return out


def _decode_int(field):
    tag, content, _abs = field
    assert tag == 0x02, f"expected INTEGER, got 0x{tag:02X}"
    return int.from_bytes(content, "big", signed=True)


def _parse_pdu_fields(tag, body):
    fields = _wire_fields(body)
    assert len(fields) == 4, f"PDU must have 4 fields, got {len(fields)}"
    request_id = _decode_int(fields[0])
    field2 = _decode_int(fields[1])
    field3 = _decode_int(fields[2])
    assert fields[3][0] == 0x30
    varbinds = []
    for vb_tag, vb_content, _abs in _wire_fields(fields[3][1]):
        assert vb_tag == 0x30
        vfields = _wire_fields(vb_content)
        assert len(vfields) == 2 and vfields[0][0] == 0x06
        oid = _oid_from_wire(vfields[0][1])
        varbinds.append((oid, T(vfields[1][0], vfields[1][1])))
    return {"pdu_type": tag, "request_id": request_id, "field2": field2,
            "field3": field3, "varbinds": varbinds}


def _oid_from_wire(content):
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


def _parse_scoped_wire(content):
    fields = _wire_fields(content)
    assert len(fields) == 3, f"ScopedPDU must have 3 fields, got {len(fields)}"
    assert fields[0][0] == 0x04 and fields[1][0] == 0x04
    out = {"context_engine_id": fields[0][1], "context_name": fields[1][1]}
    out.update(_parse_pdu_fields(fields[2][0], fields[2][1]))
    return out


def _parse_v3_wire(data):
    """Independent structural decoder for a complete SNMPv3 message."""
    raw = bytes(data)
    tag, body, end = _read_tlv(raw, 0)
    assert tag == 0x30 and end == len(raw), "outer SEQUENCE mismatch"
    body_abs = end - len(body)
    top = _wire_fields(body, body_abs)
    assert len(top) == 4, f"SNMPv3 message must have 4 fields, got {len(top)}"
    assert top[0][0] == 0x02 and int.from_bytes(top[0][1], "big", signed=True) == 3
    header_fields = _wire_fields(top[1][1], top[1][2])
    assert top[1][0] == 0x30 and len(header_fields) == 4
    assert header_fields[2][0] == 0x04 and len(header_fields[2][1]) == 1
    msg_id = _decode_int(header_fields[0])
    max_size = _decode_int(header_fields[1])
    flags = header_fields[2][1][0]
    security_model = _decode_int(header_fields[3])
    assert top[2][0] == 0x04, "msgSecurityParameters must be OCTET STRING"
    sec_octets = top[2][1]
    sec_tag, sec_body, sec_end = _read_tlv(sec_octets, 0)
    assert sec_tag == 0x30 and sec_end == len(sec_octets)
    sec_body_abs = top[2][2] + (sec_end - len(sec_body))
    sec_fields = _wire_fields(sec_body, sec_body_abs)
    assert len(sec_fields) == 6, f"USM params need 6 fields, got {len(sec_fields)}"
    for index in (0, 3, 4, 5):
        assert sec_fields[index][0] == 0x04, f"USM field {index} must be OCTET STRING"
    auth_abs_start = sec_fields[4][2]
    auth_span = (auth_abs_start, auth_abs_start + len(sec_fields[4][1]))
    assert raw[auth_span[0]:auth_span[1]] == sec_fields[4][1]
    msg_data_tag, msg_data_content, msg_data_abs = top[3]
    out = {
        "raw": raw,
        "msg_id": msg_id,
        "msg_max_size": max_size,
        "flags": flags,
        "security_model": security_model,
        "engine_id": sec_fields[0][1],
        "boots": _decode_int(sec_fields[1]),
        "time": _decode_int(sec_fields[2]),
        "user_name": sec_fields[3][1],
        "auth_params": sec_fields[4][1],
        "priv_params": sec_fields[5][1],
        "auth_span": auth_span,
        "msg_data_tag": msg_data_tag,
        "encrypted": None,
        "scoped": None,
    }
    if msg_data_tag == 0x04:
        out["encrypted"] = msg_data_content
    elif msg_data_tag == 0x30:
        out["scoped"] = _parse_scoped_wire(msg_data_content)
    else:
        raise AssertionError(f"bad msgData tag 0x{msg_data_tag:02X}")
    if out["scoped"] is not None:
        _attach_scoped(out, out["scoped"])  # flat pdu_type/varbinds for requests
    return out


def _attach_scoped(req, scoped):
    req["scoped"] = scoped
    for key in ("context_engine_id", "context_name", "pdu_type",
                "request_id", "field2", "field3", "varbinds"):
        req[key] = scoped[key]


def _agent_ku(password, digest):
    data = password.encode("utf-8") if isinstance(password, str) else bytes(password)
    repeated = (data * (1048576 // len(data) + 1))[:1048576]
    return hashlib.new(digest, repeated).digest()


@lru_cache(maxsize=128)
def _agent_derive_key(password, engine_id, auth_protocol):
    digest = AUTH_DIGEST_LEN[auth_protocol][0]
    ku = _agent_ku(password, digest)
    return hashlib.new(digest, ku + engine_id + ku).digest()


@lru_cache(maxsize=128)
def _agent_priv_key(password, engine_id, auth_protocol, priv_protocol):
    digest = AUTH_DIGEST_LEN[auth_protocol][0]
    material = _agent_derive_key(password, engine_id, auth_protocol)
    need = PRIV_KEY_LEN[priv_protocol]
    if len(material) >= need:
        return material[:need]
    out = bytearray(material)
    prev = material
    while len(out) < need:
        prev = hashlib.new(digest, prev).digest()
        out.extend(prev)
    return bytes(out[:need])


def _agent_cfb(key, iv, data, *, encrypt):
    cipher = Cipher(algorithms.AES(key), _cfb_modes.CFB(iv))
    ctx = cipher.encryptor() if encrypt else cipher.decryptor()
    return ctx.update(data) + ctx.finalize()


def _agent_des_cbc(key8, iv8, data, *, encrypt, pad_byte=0xA5):
    """Independent single DES-CBC (TripleDES(K,K,K)); pads with pad_byte."""
    payload = bytes(data)
    if encrypt:
        pad = (-len(payload)) % 8
        payload = payload + bytes([pad_byte]) * pad
    elif len(payload) % 8 != 0:
        raise ValueError("DES-CBC ciphertext length must be a multiple of 8")
    cipher = Cipher(_TripleDES(bytes(key8) * 3), _prim_modes.CBC(bytes(iv8)))
    ctx = cipher.encryptor() if encrypt else cipher.decryptor()
    return ctx.update(payload) + ctx.finalize()


def _xor8(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def _agent_encrypt(priv_password, engine_id, auth_protocol, priv_protocol,
                   salt, boots, time_value, plaintext):
    key = _agent_priv_key(priv_password, engine_id, auth_protocol, priv_protocol)
    if priv_protocol == "des":
        if salt is None:
            salt = boots.to_bytes(4, "big") + os.urandom(4)
        if len(salt) != 8:
            raise ValueError("DES salt must be 8 bytes")
        iv = _xor8(key[8:16], salt)  # RFC 3414: pre-IV XOR salt
        return _agent_des_cbc(key[:8], iv, plaintext, encrypt=True, pad_byte=0xA5)
    iv = salt + boots.to_bytes(4, "big") + time_value.to_bytes(4, "big")
    return _agent_cfb(key, iv, plaintext, encrypt=True)


def _agent_decrypt(priv_password, engine_id, auth_protocol, priv_protocol,
                   salt, boots, time_value, ciphertext):
    key = _agent_priv_key(priv_password, engine_id, auth_protocol, priv_protocol)
    if priv_protocol == "des":
        if not isinstance(salt, (bytes, bytearray)) or len(salt) != 8:
            raise ValueError("DES salt must be 8 bytes")
        iv = _xor8(key[8:16], salt)
        return _agent_des_cbc(key[:8], iv, ciphertext, encrypt=False)
    iv = salt + boots.to_bytes(4, "big") + time_value.to_bytes(4, "big")
    return _agent_cfb(key, iv, ciphertext, encrypt=False)


def _agent_scoped_pdu(context_engine_id, context_name, pdu):
    return _tlv(0x30, _tlv(0x04, context_engine_id)
                + _tlv(0x04, context_name) + pdu)


def _agent_pdu(pdu_type, request_id, error_status=0, error_index=0, varbinds=()):
    vb_parts = []
    for oid, val in varbinds:
        val = _auto_val(val)
        vb_parts.append(_tlv(0x30, _oid_tlv(oid) + _tlv(val.tag, val.content)))
    body = (_int_tlv(request_id) + _int_tlv(error_status) + _int_tlv(error_index)
            + _tlv(0x30, b"".join(vb_parts)))
    return _tlv(pdu_type, body)


def _encode_agent_message(*, msg_id, flags, engine_id, boots, time_value,
                          user_name, scoped_pdu, auth_protocol=None,
                          auth_password=None, priv_protocol=None,
                          priv_password=None, salt=None,
                          msg_max_size=65507):
    """Independent SNMPv3 message encoder (mirrors RFC 3412/3414 wire rules)."""
    want_auth = bool(flags & FLAG_AUTH)
    want_priv = bool(flags & FLAG_PRIV)
    if want_auth:
        digest, mac_len, _key_len = AUTH_DIGEST_LEN[auth_protocol]
        auth_key = _agent_derive_key(auth_password, engine_id, auth_protocol)
        placeholder = b"\x00" * mac_len
    else:
        placeholder = b""
        digest = mac_len = None
    priv_params = b""
    if want_priv:
        assert want_auth, "USM priv requires auth"
        if salt is None:
            if priv_protocol == "des":
                salt = boots.to_bytes(4, "big") + os.urandom(4)
            else:
                salt = os.urandom(8)
        ciphertext = _agent_encrypt(priv_password, engine_id, auth_protocol,
                                    priv_protocol, salt, boots, time_value, scoped_pdu)
        msg_data = _tlv(0x04, ciphertext)
        priv_params = salt
    else:
        msg_data = scoped_pdu

    def build(auth_params):
        sec = _tlv(0x30, _tlv(0x04, engine_id) + _int_tlv(boots)
                   + _int_tlv(time_value) + _tlv(0x04, user_name)
                   + _tlv(0x04, auth_params) + _tlv(0x04, priv_params))
        header = _tlv(0x30, _int_tlv(msg_id) + _int_tlv(msg_max_size)
                      + _tlv(0x04, bytes([flags])) + _int_tlv(3))
        return _tlv(0x30, _int_tlv(3) + header + _tlv(0x04, sec) + msg_data)

    if not want_auth:
        return build(b"")
    unsigned = build(placeholder)
    mac = hmac.new(auth_key, unsigned, digest).digest()[:mac_len]
    return build(mac)


def _parse_plain_scoped(data, *, allow_trailing=False):
    raw = bytes(data)
    tag, content, end = _read_tlv(raw, 0)
    assert tag == 0x30, "ScopedPDU outer TLV mismatch"
    if allow_trailing:
        # DES-CBC pads to an 8-octet boundary with an arbitrary value.
        assert 0 <= len(raw) - end <= 7, "bad DES padding length"
    else:
        assert end == len(raw), "ScopedPDU outer TLV mismatch"
    return _parse_scoped_wire(content)


class FakeV3Agent:
    """Independent SNMPv3/USM agent (callable ``send_fn``) backed by a flat MIB.

    It implements the authoritative-engine side of USM for tests: engine
    discovery reports, user/security-level checks, HMAC verification with its
    own key derivation, AES-CFB decryption/encryption, msgID echo, genuine
    REPORT PDUs for the USM error cases and optional misbehaviour switches
    (resync, engine rotation, tampered responses, downgraded flags).
    """

    def __init__(self, scalars=None, columns=None, *, engine_id=ENGINE_ID,
                 engine_boots=AGENT_BOOTS, engine_time=AGENT_TIME,
                 user="alice", auth_protocol="sha256",
                 auth_password="authpass123", priv_protocol=None,
                 priv_password=None, resync_once=False, resync_always=False,
                 unknown_engine_once=False, unknown_engine_always=False,
                 next_engine_id=None, response_error_status=None,
                 response_error_index=0, response_msgid_override=None,
                 response_flags_override=None, response_tamper_auth=False,
                 response_salt=None, getbulk_toobig_above=None):
        self.engine_id = bytes(engine_id)
        self.engine_boots = engine_boots
        self.engine_time = engine_time
        self.user = user
        self.auth_protocol = auth_protocol
        self.auth_password = auth_password if auth_protocol is not None else None
        self.priv_protocol = priv_protocol
        self.priv_password = priv_password if priv_protocol is not None else None
        if priv_protocol is not None and auth_protocol is None:
            raise ValueError("fake agent: priv requires auth")
        self.resync_once = resync_once
        self.resync_always = resync_always
        self.unknown_engine_once = unknown_engine_once
        self.unknown_engine_always = unknown_engine_always
        self.next_engine_id = next_engine_id
        self._unknown_engine_sent = False
        self._engine_seq = 0
        self.response_error_status = response_error_status
        self.response_error_index = response_error_index
        self.response_msgid_override = response_msgid_override
        self.response_flags_override = response_flags_override
        self.response_tamper_auth = response_tamper_auth
        self.response_salt = response_salt
        self.getbulk_toobig_above = getbulk_toobig_above
        self.requests = []
        self.raw_requests = []
        self.entries = {}
        for oid, val in (scalars or {}).items():
            self.entries[oid] = _auto_val(val)
        for base, rows in (columns or {}).items():
            for idx, val in rows.items():
                self.entries[f"{base}.{idx}"] = _auto_val(val)
        self.sorted_oids = sorted(
            self.entries, key=lambda o: tuple(int(x) for x in o.split("."))
        )

    @property
    def has_auth(self):
        return self.auth_protocol is not None

    @property
    def has_priv(self):
        return self.priv_protocol is not None

    def _successor(self, oid):
        key = tuple(int(x) for x in oid.split("."))
        for cand in self.sorted_oids:
            if tuple(int(x) for x in cand.split(".")) > key:
                return cand
        return None

    def _answer(self, pdu_type, oids, field2, field3):
        out = []
        if pdu_type == PDU_GET:
            for oid in oids:
                out.append((oid, self.entries.get(oid, vnosuch())))
            return out, 0, 0
        if pdu_type == PDU_GETNEXT:
            for oid in oids:
                nxt = self._successor(oid)
                if nxt is None:
                    out.append((oid, vend()))
                else:
                    out.append((nxt, self.entries[nxt]))
            return out, 0, 0
        if pdu_type == PDU_GETBULK:
            if (self.getbulk_toobig_above is not None
                    and field3 > self.getbulk_toobig_above):
                return [], 1, 0  # tooBig(1)
            pointers = list(oids)
            non_repeaters = min(max(field2, 0), len(pointers))
            for oid in pointers[:non_repeaters]:
                nxt = self._successor(oid)
                if nxt is None:
                    out.append((oid, vend()))
                else:
                    out.append((nxt, self.entries[nxt]))
            pointers = pointers[non_repeaters:]
            for _round in range(max(field3, 0)):
                if not pointers:
                    break
                for i, oid in enumerate(pointers):
                    nxt = self._successor(oid)
                    if nxt is None:
                        out.append((oid, vend()))
                    else:
                        out.append((nxt, self.entries[nxt]))
                        pointers[i] = nxt
            return out, 0, 0
        return out, 5, 0

    def _rotate_engine(self):
        self._engine_seq += 1
        self.engine_id = (bytes.fromhex("8000000000000000000000")
                          + bytes([self._engine_seq & 0xFF]))
        self.engine_boots += 1
        self.engine_time += 1000

    def _build_report(self, req, oid, *, request_id=None, engine_id=None,
                      boots=None, time_value=None, user_name=None, sign=False):
        engine = self.engine_id if engine_id is None else engine_id
        boots = self.engine_boots if boots is None else boots
        time_value = self.engine_time if time_value is None else time_value
        user = req.get("user_name", b"") if user_name is None else user_name
        rid = req.get("request_id", 0) if request_id is None else request_id
        pdu = _agent_pdu(PDU_REPORT, rid, 0, 0, [(oid, vcounter(1))])
        scoped = _agent_scoped_pdu(engine, b"", pdu)
        flags = FLAG_AUTH if (sign and self.has_auth) else 0
        return _encode_agent_message(
            msg_id=req["msg_id"], flags=flags, engine_id=engine, boots=boots,
            time_value=time_value, user_name=user, scoped_pdu=scoped,
            auth_protocol=self.auth_protocol if flags else None,
            auth_password=self.auth_password if flags else None,
        )

    def _verify_request_auth(self, req):
        if not self.has_auth:
            return False
        digest, mac_len, _key_len = AUTH_DIGEST_LEN[self.auth_protocol]
        if len(req["auth_params"]) != mac_len:
            return False
        key = _agent_derive_key(self.auth_password, req["engine_id"],
                                self.auth_protocol)
        start, end = req["auth_span"]
        zeroed = bytearray(req["raw"])
        zeroed[start:end] = b"\x00" * (end - start)
        expected = hmac.new(key, bytes(zeroed), digest).digest()[:mac_len]
        return hmac.compare_digest(expected, req["auth_params"])

    def _decrypt_request(self, req):
        if not self.has_priv or self.auth_protocol is None:
            return None
        if len(req["priv_params"]) != 8 or req["encrypted"] is None:
            return None
        try:
            plain = _agent_decrypt(
                self.priv_password, req["engine_id"], self.auth_protocol,
                self.priv_protocol, req["priv_params"], req["boots"],
                req["time"], req["encrypted"],
            )
            return _parse_plain_scoped(plain, allow_trailing=(self.priv_protocol == "des"))
        except Exception:
            return None

    def __call__(self, payload):
        raw = bytes(payload)
        req = _parse_v3_wire(raw)
        self.raw_requests.append(raw)
        self.requests.append(req)
        assert req["security_model"] == 3
        req_auth = bool(req["flags"] & FLAG_AUTH)
        req_priv = bool(req["flags"] & FLAG_PRIV)
        user_bytes = self.user.encode("utf-8")

        # Engine ID rotation scenarios (only for non-discovery requests).
        if req["engine_id"] != b"":
            if self.unknown_engine_always:
                self._rotate_engine()
            elif self.unknown_engine_once and not self._unknown_engine_sent:
                self._unknown_engine_sent = True
                self.engine_id = (self.next_engine_id
                                  or bytes.fromhex("800000000000000000000003"))
                self.engine_boots += 2
                self.engine_time += 500
        if req["engine_id"] != self.engine_id:
            return self._build_report(req, OID_USM_STATS_UNKNOWN_ENGINE_IDS)

        # Security level / user checks.
        if req_auth != self.has_auth or req_priv != self.has_priv:
            return self._build_report(req, OID_USM_STATS_UNSUPPORTED_SEC_LEVELS)
        if req["user_name"] != user_bytes:
            return self._build_report(req, OID_USM_STATS_UNKNOWN_USER_NAMES)

        # Authentication first (covers encrypted messages too).
        if req_auth:
            if not self._verify_request_auth(req):
                return self._build_report(req, OID_USM_STATS_WRONG_DIGESTS)
            if self.resync_once or self.resync_always:
                self.engine_boots += 1
                self.engine_time += 1000
                if self.resync_once:
                    self.resync_once = False
                return self._build_report(
                    req, OID_USM_STATS_NOT_IN_TIME_WINDOWS, sign=True)
            if (req["boots"] != self.engine_boots
                    or abs(req["time"] - self.engine_time) > 150):
                return self._build_report(
                    req, OID_USM_STATS_NOT_IN_TIME_WINDOWS, sign=True)

        # Decrypt if privacy was negotiated.
        scoped = req["scoped"]
        if req_priv:
            scoped = self._decrypt_request(req)
            if scoped is None:
                return self._build_report(
                    req, OID_USM_STATS_DECRYPTION_ERRORS, request_id=0)
            _attach_scoped(req, scoped)
        if scoped is None:
            return self._build_report(
                req, OID_USM_STATS_DECRYPTION_ERRORS, request_id=0)

        pdu_type = scoped["pdu_type"]
        request_id = scoped["request_id"]
        oids = [oid for oid, _val in scoped["varbinds"]]
        if self.response_error_status is not None:
            varbinds = []
            err_status = self.response_error_status
            err_index = self.response_error_index
        else:
            varbinds, err_status, err_index = self._answer(
                pdu_type, oids, scoped["field2"], scoped["field3"])
        response_flags = ((FLAG_AUTH if req_auth else 0)
                          | (FLAG_PRIV if req_priv else 0))
        if self.response_flags_override is not None:
            response_flags = self.response_flags_override
        resp_pdu = _agent_pdu(PDU_RESPONSE, request_id, err_status, err_index,
                              varbinds)
        resp_scoped = _agent_scoped_pdu(self.engine_id,
                                        scoped["context_name"], resp_pdu)
        msg_id = (req["msg_id"] if self.response_msgid_override is None
                  else self.response_msgid_override)
        out = _encode_agent_message(
            msg_id=msg_id, flags=response_flags, engine_id=self.engine_id,
            boots=self.engine_boots, time_value=self.engine_time,
            user_name=user_bytes, scoped_pdu=resp_scoped,
            auth_protocol=(self.auth_protocol if (response_flags & FLAG_AUTH) else None),
            auth_password=(self.auth_password if (response_flags & FLAG_AUTH) else None),
            priv_protocol=(self.priv_protocol if (response_flags & FLAG_PRIV) else None),
            priv_password=(self.priv_password if (response_flags & FLAG_PRIV) else None),
            salt=(self.response_salt if (response_flags & FLAG_PRIV) else None),
        )
        if self.response_tamper_auth and (response_flags & FLAG_AUTH):
            parsed = _parse_v3_wire(out)
            start, _end = parsed["auth_span"]
            mutated = bytearray(out)
            mutated[start] ^= 0x01
            out = bytes(mutated)
        return out


def _agent(**overrides):
    data = {"scalars": _std_scalars(), "columns": _base_columns()}
    data.update(overrides)
    return FakeV3Agent(**data)


def _v3_mapping(*, user="alice", auth_protocol=None, auth_password=None,
                priv_protocol=None, priv_password=None, context=None):
    mapping = {"snmp_v3_user": user}
    if auth_protocol is not None:
        mapping["snmp_v3_auth_protocol"] = auth_protocol
        mapping["snmp_v3_auth_password"] = auth_password
    if priv_protocol is not None:
        mapping["snmp_v3_priv_protocol"] = priv_protocol
        mapping["snmp_v3_priv_password"] = priv_password
    if context is not None:
        mapping["snmp_v3_context"] = context
    return mapping


def _auth_v3_device(agent, **overrides):
    data = {
        "name": "SW-V3-01",
        "host": "192.0.2.10",
        "vendor": "huawei_vrp",
        "send_fn": agent,
        "snmp_version": "3",
        "snmp_v3_user": "alice",
    }
    data.update(overrides)
    return data


def _v2_baseline():
    return collect_snmp({
        "name": "SW-V3-01", "host": "192.0.2.10", "vendor": "huawei_vrp",
        "snmp_community": "public", "send_fn": _make_agent(),
    })


def _scoped_get(context=b"ctx", request_id=77, oids=(OID_SYS_DESCR,)):
    pdu = snmp_v3.encode_request_pdu(snmp.PDU_GET, request_id, list(oids))
    return snmp_v3.encode_scoped_pdu(ENGINE_ID, context, pdu)


# ===========================================================================
# 1) RFC 3414 / RFC 7860 key derivation + AES-CFB known vectors
# ===========================================================================
class UsmKeyDerivationTests(unittest.TestCase):
    def test_rfc3414_password_to_key_known_vectors(self):
        # RFC 3414 Appendix A.3: password "maplesyrup".
        self.assertEqual(
            snmp_v3.password_to_key("maplesyrup", "md5").hex(),
            "9faf3283884e92834ebc9847d8edd963")
        self.assertEqual(
            snmp_v3.password_to_key("maplesyrup", "sha1").hex(),
            "9fb5cc0381497b3793528939ff788d5d79145211")
        # Alias "sha" is SHA-1; bytes passwords give identical keys.
        self.assertEqual(snmp_v3.password_to_key(b"maplesyrup", "SHA"),
                         bytes.fromhex("9fb5cc0381497b3793528939ff788d5d79145211"))

    def test_rfc3414_localization_known_vector(self):
        # RFC 3414 Appendix A.3 uses engineID 00..00 02 (11 zero octets + 0x02):
        # MD5 -> 526f5eed9fcce26f8964c2930787d82b, SHA -> 6695febc...f3f.
        engine = bytes.fromhex("000000000000000000000002")
        ku_md5 = snmp_v3.password_to_key("maplesyrup", "md5")
        ku_sha = snmp_v3.password_to_key("maplesyrup", "sha")
        self.assertEqual(
            snmp_v3.localize_key(ku_md5, engine, "md5").hex(),
            "526f5eed9fcce26f8964c2930787d82b")
        self.assertEqual(
            snmp_v3.localize_key(ku_sha, engine, "sha").hex(),
            "6695febc9288e36282235fc7151f128497b38f3f")
        self.assertEqual(
            snmp_v3.derive_key("maplesyrup", engine, "sha1").hex(),
            "6695febc9288e36282235fc7151f128497b38f3f")

    def test_localization_with_engineid_8000000001020304_matches_independent(self):
        # Task vector: passphrase "maplesyrup", engineID 8000000001020304.
        # Expected values come from an independent hashlib implementation in
        # this test file (and are pinned as constants for MD5/SHA-1).
        engine = bytes.fromhex("8000000001020304")
        self.assertEqual(
            snmp_v3.derive_key("maplesyrup", engine, "md5").hex(),
            "74179e6f8905b7ed92bd553ddbfcc908")
        self.assertEqual(
            snmp_v3.derive_key("maplesyrup", engine, "sha1").hex(),
            "893790b309daca26bea3240f307f1526358c3d5d")
        for algo in AUTH_DIGEST_LEN:
            with self.subTest(algo=algo):
                expected = _agent_derive_key("maplesyrup", engine, algo)
                self.assertEqual(expected,
                                 snmp_v3.derive_key("maplesyrup", engine, algo))
                self.assertEqual(len(expected), AUTH_DIGEST_LEN[algo][2])

    def test_auth_protocol_aliases_and_unknown(self):
        cases = [("sha", "sha1"), ("SHA-1", "sha1"), ("hmac-md5", "md5"),
                 ("HMAC-SHA-256", "sha256"), ("sha_384", "sha384"),
                 ("SHA512", "sha512"), ("sha224", "sha224"),
                 ("none", None), ("", None), (" noauth ", None), (None, None)]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(snmp_v3.normalize_auth_protocol(raw), expected)
        for bad in ("bogus", "sha3", 123, True, "md4"):
            with self.subTest(bad=bad):
                with self.assertRaises(SnmpError) as ctx:
                    snmp_v3.normalize_auth_protocol(bad)
                msg = str(ctx.exception)
                self.assertIn("不支持的 SNMPv3 认证协议", msg)
                self.assertIn("sha256", msg)

    def test_priv_protocol_aliases_des_and_unknown(self):
        cases = [("aes", "aes128"), ("AES-128", "aes128"), ("aes128", "aes128"),
                 ("aes192", "aes192"), ("AES_256", "aes256"),
                 # RFC 3414 CBC-DES: des / des-cbc / cbc-des aliases.
                 ("des", "des"), ("DES", "des"), ("des-cbc", "des"),
                 ("DES_CBC", "des"), ("cbc-des", "des"), (" des ", "des"),
                 ("none", None), ("", None), (" noPriv ", None), (None, None)]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(snmp_v3.normalize_priv_protocol(raw), expected)
        # 3DES is not a standard USM privacy protocol (RFC 3414 defines DES-CBC).
        for bad in ("3des", "des3", "tripledes", "DES3", "TripleDES"):
            with self.subTest(bad=bad):
                with self.assertRaises(SnmpError) as ctx:
                    snmp_v3.normalize_priv_protocol(bad)
                msg = str(ctx.exception)
                self.assertIn("不是标准", msg)
                self.assertIn("3DES", msg)
                self.assertIn("CBC-DES", msg)
                self.assertIn("aes", msg)
        for bad in ("blowfish", "aes512", 123, True):
            with self.subTest(bad=bad):
                with self.assertRaises(SnmpError) as ctx:
                    snmp_v3.normalize_priv_protocol(bad)
                msg = str(ctx.exception)
                self.assertIn("不支持的 SNMPv3 隐私协议", msg)
                self.assertIn("aes256", msg)
                self.assertIn("des", msg)

    def test_password_to_key_requires_auth_protocol_and_nonempty_password(self):
        with self.assertRaises(SnmpError):
            snmp_v3.password_to_key("secret", "none")
        with self.assertRaises(SnmpError):
            snmp_v3.password_to_key("", "md5")
        with self.assertRaises(SnmpError):
            snmp_v3.password_to_key(b"", "sha1")
        with self.assertRaises(SnmpError):
            snmp_v3.localize_key(b"ku", b"", "none")
        with self.assertRaises(SnmpError):
            snmp_v3.localize_key("not-bytes", b"engine", "md5")
        with self.assertRaises(SnmpError):
            snmp_v3.localize_key(b"ku", "not-bytes", "md5")

    def test_privacy_key_lengths_and_extension_match_independent(self):
        engine = ENGINE_ID
        auth_md5 = snmp_v3._auth_proto_of("md5")
        auth_sha256 = snmp_v3._auth_proto_of("sha256")
        for auth in ("md5", "sha1", "sha224", "sha256", "sha384", "sha512"):
            for priv, need in PRIV_KEY_LEN.items():
                with self.subTest(auth=auth, priv=priv):
                    proto = snmp_v3._priv_proto_of(priv)
                    key = snmp_v3._privacy_key("privpass123", engine,
                                               snmp_v3._auth_proto_of(auth), proto)
                    self.assertEqual(len(key), need)
                    self.assertEqual(key, _agent_priv_key("privpass123", engine,
                                                          auth, priv))
        # Long hashes truncate without extension; short hashes extend H(Kul) chains.
        self.assertEqual(
            snmp_v3._privacy_key("privpass123", engine, auth_sha256,
                                 snmp_v3._priv_proto_of("aes128")),
            snmp_v3.derive_key("privpass123", engine, "sha256")[:16])
        extended = snmp_v3._privacy_key("privpass123", engine, auth_md5,
                                        snmp_v3._priv_proto_of("aes256"))
        base = snmp_v3.derive_key("privpass123", engine, "md5")
        self.assertEqual(extended[:16], base)
        self.assertEqual(extended[16:32], hashlib.md5(base).digest())

    def test_rfc3414_a52_des_privacy_key_truncation_vectors(self):
        # RFC 3414 A.5.1/A.5.2 sample keyChange results for password "newsyrup"
        # and engineID 000000000000000000000002 (also the A.3 localization ID).
        engine = bytes.fromhex("000000000000000000000002")
        des = snmp_v3._priv_proto_of("des")
        self.assertEqual(snmp_v3.derive_key("newsyrup", engine, "md5").hex(),
                         "87021d7bd9d101ba05ea6e3bf9d9bd4a")
        md5_des = snmp_v3._privacy_key("newsyrup", engine,
                                       snmp_v3._auth_proto_of("md5"), des)
        self.assertEqual(md5_des.hex(), "87021d7bd9d101ba05ea6e3bf9d9bd4a")
        self.assertEqual(len(md5_des), 16)
        # SHA-1 localizes to 20 octets; RFC 3414 A.5.2 explicitly truncates it
        # to the first 16 octets for the DES privacy key.
        self.assertEqual(snmp_v3.derive_key("newsyrup", engine, "sha1").hex(),
                         "78e2dcce79d59403b58c1bbaa5bff46391f1cd25")
        sha1_des = snmp_v3._privacy_key("newsyrup", engine,
                                        snmp_v3._auth_proto_of("sha1"), des)
        self.assertEqual(sha1_des.hex(), "78e2dcce79d59403b58c1bbaa5bff463")
        self.assertEqual(len(sha1_des), 16)
        # Every supported auth hash yields a 16-octet DES secret = localized
        # key prefix (MD5 is exactly 16; SHA-2 >= 28 is truncated by same rule).
        for auth in AUTH_DIGEST_LEN:
            with self.subTest(auth=auth):
                secret = snmp_v3._privacy_key("privpass123", ENGINE_ID,
                                              snmp_v3._auth_proto_of(auth), des)
                self.assertEqual(len(secret), 16)
                self.assertEqual(secret, snmp_v3.derive_key(
                    "privpass123", ENGINE_ID, auth)[:16])
                self.assertEqual(secret, _agent_priv_key("privpass123",
                                                         ENGINE_ID, auth, "des"))


class AesCfbTests(unittest.TestCase):
    def test_nist_sp800_38a_cfb128_aes128_known_vector(self):
        # NIST SP 800-38A F.3.13 CFB128-AES128.Encrypt.
        key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
        iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        plaintext = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
        ciphertext = bytes.fromhex("3b3fd92eb72dad20333449f8e83cfb4a")
        self.assertEqual(snmp_v3.aes_cfb_encrypt(key, iv, plaintext), ciphertext)
        self.assertEqual(snmp_v3.aes_cfb_decrypt(key, iv, ciphertext), plaintext)

    def test_aes_cfb_roundtrip_all_key_sizes_and_validation(self):
        iv = bytes(range(16))
        data = bytes(range(256)) * 2 + b"tail"
        for key_len in (16, 24, 32):
            key = bytes(range(key_len))
            with self.subTest(key_len=key_len):
                ct = snmp_v3.aes_cfb_encrypt(key, iv, data)
                self.assertEqual(len(ct), len(data))
                self.assertNotEqual(ct, data)
                self.assertEqual(snmp_v3.aes_cfb_decrypt(key, iv, ct), data)
                self.assertEqual(snmp_v3.aes_cfb_encrypt(key, iv, b""), b"")
                self.assertEqual(snmp_v3.aes_cfb_decrypt(key, iv, b""), b"")
        for bad_key in (b"", bytes(15), bytes(17), bytes(33), "notbytes"):
            with self.subTest(bad_key=bad_key):
                with self.assertRaises(SnmpError):
                    snmp_v3.aes_cfb_encrypt(bad_key, iv, b"x")
        for bad_iv in (b"", bytes(15), bytes(17), "notbytes"):
            with self.subTest(bad_iv=bad_iv):
                with self.assertRaises(SnmpError):
                    snmp_v3.aes_cfb_encrypt(bytes(16), bad_iv, b"x")
        with self.assertRaises(SnmpError):
            snmp_v3.aes_cfb_encrypt(bytes(16), iv, "notbytes")

    def test_privacy_failure_without_cryptography_is_clear_chinese_error(self):
        with mock.patch.object(snmp_v3, "_require_aes",
                               side_effect=SnmpError("SNMPv3 隐私加密需要 cryptography 依赖")), \
                self.assertRaises(SnmpError) as ctx:
            snmp_v3.aes_cfb_encrypt(bytes(16), bytes(16), b"abc")
        self.assertIn("cryptography", str(ctx.exception))


class DesCbcTests(unittest.TestCase):
    """RFC 3414 CBC-DES privacy: known vectors, salt/IV, padding, key rules."""

    def test_single_des_and_cbc_known_vectors(self):
        # Known single-DES block vector: one CBC block with IV=0 equals ECB.
        key = bytes.fromhex("133457799BBCDFF1")
        self.assertEqual(
            snmp_v3.des_cbc_encrypt(key, bytes(8),
                                    bytes.fromhex("0123456789ABCDEF")).hex(),
            "85e813540f0ab405")
        self.assertEqual(
            snmp_v3.des_cbc_decrypt(key, bytes(8),
                                    bytes.fromhex("85e813540f0ab405")).hex(),
            "0123456789abcdef")
        # NIST/FIPS 81 DES-CBC example (3 blocks, no padding needed).
        key2 = bytes.fromhex("0123456789ABCDEF")
        iv2 = bytes.fromhex("1234567890ABCDEF")
        plaintext = b"Now is the time for all "
        ciphertext = bytes.fromhex(
            "e5c7cdde872bf27c43e934008c389c0f683788499a7c05f6")
        self.assertEqual(len(plaintext), 24)
        self.assertEqual(snmp_v3.des_cbc_encrypt(key2, iv2, plaintext), ciphertext)
        self.assertEqual(snmp_v3.des_cbc_decrypt(key2, iv2, ciphertext), plaintext)

    def test_des_cbc_padding_roundtrip_and_validation(self):
        key = bytes(range(8))
        iv = bytes(range(8, 16))
        for size in range(0, 25):
            data = bytes((i * 7) & 0xFF for i in range(size))
            with self.subTest(size=size):
                ct = snmp_v3.des_cbc_encrypt(key, iv, data)
                self.assertEqual(len(ct) % 8, 0)
                self.assertEqual(len(ct), ((size + 7) // 8) * 8)
                plain = snmp_v3.des_cbc_decrypt(key, iv, ct)
                self.assertEqual(plain[:size], data)
                self.assertEqual(plain[size:], b"\x00" * (len(ct) - size))
        # Already a multiple of 8: no extra full pad block is added.
        self.assertEqual(len(snmp_v3.des_cbc_encrypt(key, iv, bytes(8))), 8)
        self.assertEqual(snmp_v3.des_cbc_encrypt(key, iv, b""), b"")
        self.assertEqual(snmp_v3.des_cbc_decrypt(key, iv, b""), b"")
        # Ciphertext must be an integral multiple of 8 octets (RFC 3414 §8.1.1.3).
        for bad in (b"x", b"1234567", b"123456789", bytes(15)):
            with self.subTest(bad_len=len(bad)):
                with self.assertRaises(SnmpError) as ctx:
                    snmp_v3.des_cbc_decrypt(key, iv, bad)
                self.assertIn("8 的整数倍", str(ctx.exception))
        bad_params = [(b"", iv), (b"short", iv), (bytes(9), iv), ("k" * 8, iv),
                      (key, b""), (key, b"short"), (key, "i" * 8)]
        for bad_key, bad_iv in bad_params:
            with self.subTest(bad_key=repr(bad_key), bad_iv=repr(bad_iv)):
                with self.assertRaises(SnmpError):
                    snmp_v3.des_cbc_encrypt(bad_key, bad_iv, b"x")
                with self.assertRaises(SnmpError):
                    snmp_v3.des_cbc_decrypt(bad_key, bad_iv, bytes(8))
        for fn in (snmp_v3.des_cbc_encrypt, snmp_v3.des_cbc_decrypt):
            with self.assertRaises(SnmpError):
                fn(key, iv, "notbytes")

    def test_des_crypto_failure_without_cryptography_is_clear_chinese_error(self):
        with mock.patch.object(
                snmp_v3, "_require_des",
                side_effect=SnmpError("SNMPv3 DES 隐私加密需要 cryptography 依赖")), \
                self.assertRaises(SnmpError) as ctx:
            snmp_v3.des_cbc_encrypt(bytes(8), bytes(8), b"abc")
        self.assertIn("cryptography", str(ctx.exception))

    def test_des_key_preiv_salt_iv_rules_rfc3414(self):
        # RFC 3414 A.5.2 SHA-1 localized privacy key -> 16-octet DES secret.
        secret = bytes.fromhex("78e2dcce79d59403b58c1bbaa5bff463")
        salt = snmp_v3._des_salt(7, 0x01020304)
        self.assertEqual(salt, bytes.fromhex("0000000701020304"))
        des_key, iv = snmp_v3._des_key_iv(secret, salt)
        self.assertEqual(des_key, bytes.fromhex("78e2dcce79d59403"))
        expected_iv = _xor8(bytes.fromhex("b58c1bbaa5bff463"), salt)
        self.assertEqual(iv, expected_iv)
        # IV changes with salt (boots/local counter); the DES key does not.
        salt2 = snmp_v3._des_salt(7, 0x01020305)
        self.assertEqual(snmp_v3._des_key_iv(secret, salt2)[0], des_key)
        self.assertNotEqual(snmp_v3._des_key_iv(secret, salt2)[1], iv)
        self.assertNotEqual(snmp_v3._des_salt(8, 0x01020304), salt)
        for boots, local in ((-1, 0), (0x80000000, 0), (7, -1), (7, 0x100000000),
                             (True, 0), (7, False)):
            with self.subTest(boots=boots, local=local):
                with self.assertRaises(SnmpError):
                    snmp_v3._des_salt(boots, local)
        with self.assertRaises(SnmpError):
            snmp_v3._des_key_iv(secret[:15], salt)
        with self.assertRaises(SnmpError):
            snmp_v3._des_key_iv(secret, salt[:7])
        for bad in (b"", b"short", bytes(9), "12345678"):
            with self.subTest(bad_salt=bad):
                with self.assertRaises(SnmpError) as ctx:
                    snmp_v3._require_8byte_salt(bad, "DES")
                self.assertIn("8 字节", str(ctx.exception))

    def test_des_scoped_pdu_decrypt_ignores_arbitrary_padding(self):
        scoped = _scoped_get(context=b"des-ctx", request_id=91)
        secret = bytes.fromhex("78e2dcce79d59403b58c1bbaa5bff463")
        salt = snmp_v3._des_salt(AGENT_BOOTS, 0x12345678)
        des_key, iv = snmp_v3._des_key_iv(secret, salt)
        # Independent CBC encryption pads with 0xA5 (RFC 3414: pad value is
        # irrelevant; decryption ignores it).
        ciphertext = _agent_des_cbc(des_key, iv, scoped, encrypt=True, pad_byte=0xA5)
        self.assertEqual(len(ciphertext) % 8, 0)
        self.assertGreaterEqual(len(ciphertext), len(scoped))
        self.assertLess(len(ciphertext) - len(scoped), 8)
        out = snmp_v3.decrypt_scoped_pdu(
            ciphertext, engine_boots=AGENT_BOOTS, engine_time=1234,
            priv_params=salt, priv_key=secret, priv_protocol="des-cbc",
        )
        self.assertEqual((out.context_engine_id, out.context_name,
                          out.pdu_type, out.request_id),
                         (ENGINE_ID, b"des-ctx", PDU_GET, 91))
        self.assertEqual([(vb.oid, vb.value) for vb in out.varbinds],
                         [(OID_SYS_DESCR, None)])
        # 8..15 trailing octets exceed the 0..7 padding allowance -> rejected.
        with self.assertRaises(SnmpError):
            snmp_v3.decrypt_scoped_pdu(
                ciphertext + bytes(8), engine_boots=AGENT_BOOTS,
                engine_time=1234, priv_params=salt, priv_key=secret,
                priv_protocol="des",
            )
        # Wrong DES secret -> clear Chinese SnmpError (garbage ScopedPDU).
        with self.assertRaises(SnmpError) as ctx:
            snmp_v3.decrypt_scoped_pdu(
                ciphertext, engine_boots=AGENT_BOOTS, engine_time=1234,
                priv_params=salt, priv_key=bytes(16), priv_protocol="des",
            )
        self.assertIn("解密", str(ctx.exception))
        # Ciphertext length not a multiple of 8 -> rejected by DES-CBC.
        with self.assertRaises(SnmpError) as ctx:
            snmp_v3.decrypt_scoped_pdu(
                ciphertext + b"\x00", engine_boots=AGENT_BOOTS,
                engine_time=1234, priv_params=salt, priv_key=secret,
                priv_protocol="des",
            )
        self.assertIn("8 的整数倍", str(ctx.exception))
        # Invalid salt length for DES is a clear error.
        with self.assertRaises(SnmpError) as ctx:
            snmp_v3.decrypt_scoped_pdu(
                ciphertext, engine_boots=AGENT_BOOTS, engine_time=1234,
                priv_params=b"short", priv_key=secret, priv_protocol="des",
            )
        self.assertIn("8 字节", str(ctx.exception))

class SnmpV3ConfigTests(unittest.TestCase):
    def test_from_mapping_resolves_canonical_names_aliases_and_levels(self):
        cfg = snmp_v3.SnmpV3Config.from_mapping({
            "snmp_v3_user": "alice",
            "snmp_v3_auth_protocol": "SHA-256",
            "snmp_v3_auth_password": "authpass123",
            "snmp_v3_priv_protocol": "AES",
            "snmp_v3_priv_password": "privpass123",
            "snmp_v3_context": "ctx-1",
        })
        self.assertEqual(cfg.user, "alice")
        self.assertEqual(cfg.auth_protocol, "sha256")
        self.assertEqual(cfg.priv_protocol, "aes128")
        self.assertEqual(cfg.auth_password, b"authpass123")
        self.assertEqual(cfg.priv_password, b"privpass123")
        self.assertEqual(cfg.context, "ctx-1")
        self.assertEqual(cfg.security_level, "authPriv")
        self.assertTrue(cfg.has_auth and cfg.has_priv)
        # noAuthNoPriv / authNoPriv levels and defaults.
        none_cfg = snmp_v3.SnmpV3Config.from_mapping({"snmp_v3_user": "bob"})
        self.assertEqual((none_cfg.auth_protocol, none_cfg.priv_protocol), (None, None))
        self.assertEqual(none_cfg.context, "")
        self.assertEqual(none_cfg.security_level, "noAuthNoPriv")
        self.assertFalse(none_cfg.has_auth or none_cfg.has_priv)
        auth_cfg = snmp_v3.SnmpV3Config.from_mapping({
            "user": "carol", "auth_protocol": "sha1",
            "auth_password": "authpass123"})
        self.assertEqual(auth_cfg.user, "carol")
        self.assertEqual(auth_cfg.security_level, "authNoPriv")
        # Canonical snmp_v3_* keys win over short aliases.
        both = snmp_v3.SnmpV3Config.from_mapping({
            "snmp_v3_user": "alice", "user": "mallory",
            "snmp_v3_auth_protocol": "md5", "auth_protocol": "sha1",
            "snmp_v3_auth_password": "authpass123",
            "auth_password": "otherpass123"})
        self.assertEqual((both.user, both.auth_protocol), ("alice", "md5"))
        self.assertEqual(both.auth_password, b"authpass123")
        # RFC 3414 DES-CBC via the des-cbc alias resolves to authPriv "des".
        des_cfg = snmp_v3.SnmpV3Config.from_mapping({
            "snmp_v3_user": "alice", "snmp_v3_auth_protocol": "sha1",
            "snmp_v3_auth_password": "authpass123",
            "snmp_v3_priv_protocol": "DES-CBC",
            "snmp_v3_priv_password": "privpass123"})
        self.assertEqual((des_cfg.priv_protocol, des_cfg.security_level),
                         ("des", "authPriv"))
        self.assertTrue(des_cfg.has_auth and des_cfg.has_priv)
        # bytes user / context; None context -> empty.
        bytes_cfg = snmp_v3.SnmpV3Config(user=b"alice", auth_protocol=None,
                                         priv_protocol=None, context=None)
        self.assertEqual((bytes_cfg.user, bytes_cfg.context), ("alice", ""))
        self.assertIs(snmp_v3.SnmpV3Config.from_mapping(cfg), cfg)
        with self.assertRaises(SnmpError):
            snmp_v3.SnmpV3Config.from_mapping(["not", "a", "mapping"])

    def test_credentials_never_appear_in_repr_or_errors(self):
        cfg = snmp_v3.SnmpV3Config(user="alice", auth_protocol="sha256",
                                   auth_password="TopSecretAuthPW",
                                   priv_protocol="aes256",
                                   priv_password="TopSecretPrivPW")
        text = repr(cfg)
        self.assertNotIn("TopSecretAuthPW", text)
        self.assertNotIn("TopSecretPrivPW", text)
        self.assertNotIn("authpass", text.lower())
        bad_cases = [
            {"snmp_v3_user": "alice", "snmp_v3_auth_protocol": "bogus",
             "snmp_v3_auth_password": "TopSecretAuthPW"},
            {"snmp_v3_user": "alice", "snmp_v3_priv_protocol": "aes256",
             "snmp_v3_priv_password": "TopSecretPrivPW"},
            {"snmp_v3_user": "alice", "snmp_v3_auth_protocol": "sha256",
             "snmp_v3_auth_password": "TopSecretAuthPW",
             "snmp_v3_priv_protocol": "aes256",
             "snmp_v3_priv_password": "TopSecretPrivPW",
             "snmp_v3_context": 123},
        ]
        for mapping in bad_cases:
            with self.subTest(mapping=list(mapping)):
                with self.assertRaises(SnmpError) as ctx:
                    snmp_v3.SnmpV3Config.from_mapping(mapping)
                self.assertNotIn("TopSecret", str(ctx.exception))

    def test_missing_or_invalid_user_errors(self):
        cases = [({}, "缺少"), ({"snmp_v3_user": ""}, "缺少"),
                 ({"snmp_v3_user": "   "}, "缺少"),
                 ({"user": None}, "缺少"),
                 ({"snmp_v3_user": 123}, "字符串"),
                 ({"snmp_v3_user": "x" * 33}, "过长")]
        for mapping, expected in cases:
            with self.subTest(mapping=mapping):
                with self.assertRaises(SnmpError) as ctx:
                    snmp_v3.SnmpV3Config.from_mapping(mapping)
                msg = str(ctx.exception)
                self.assertIn("用户名", msg)
                self.assertIn(expected, msg)
                self.assertIn("snmp_v3_user", msg)
        # A 32-byte user name is accepted.
        self.assertEqual(snmp_v3.SnmpV3Config(user="x" * 32).user, "x" * 32)

    def test_credential_combination_errors_are_clear_and_leak_nothing(self):
        cases = [
            ({"snmp_v3_user": "alice", "snmp_v3_auth_protocol": "sha256"},
             ["sha256", "snmp_v3_auth_password"]),
            ({"snmp_v3_user": "alice", "snmp_v3_auth_protocol": "sha256",
              "snmp_v3_auth_password": ""}, ["snmp_v3_auth_password"]),
            ({"snmp_v3_user": "alice", "snmp_v3_auth_protocol": "md5",
              "snmp_v3_auth_password": 12345}, ["snmp_v3_auth_password", "bytes"]),
            ({"snmp_v3_user": "alice", "snmp_v3_auth_password": "authpass123"},
             ["snmp_v3_auth_protocol", "none"]),
            ({"snmp_v3_user": "alice", "snmp_v3_priv_protocol": "aes256",
              "snmp_v3_priv_password": "privpass123"},
             ["认证", "noAuthPriv", "snmp_v3_auth_protocol"]),
            # DES is authPriv-only as well: priv without auth is rejected clearly.
            ({"snmp_v3_user": "alice", "snmp_v3_priv_protocol": "des",
              "snmp_v3_priv_password": "privpass123"},
             ["认证", "noAuthPriv", "snmp_v3_auth_protocol"]),
            ({"snmp_v3_user": "alice", "snmp_v3_priv_protocol": "des-cbc",
              "snmp_v3_priv_password": "privpass123"},
             ["认证", "noAuthPriv", "des"]),
            ({"snmp_v3_user": "alice", "snmp_v3_auth_protocol": "sha256",
              "snmp_v3_auth_password": "authpass123",
              "snmp_v3_priv_protocol": "aes256"},
             ["aes256", "snmp_v3_priv_password"]),
            ({"snmp_v3_user": "alice", "snmp_v3_auth_protocol": "sha1",
              "snmp_v3_auth_password": "authpass123",
              "snmp_v3_priv_protocol": "des-cbc"},
             ["des", "snmp_v3_priv_password"]),
            ({"snmp_v3_user": "alice", "snmp_v3_auth_protocol": "sha256",
              "snmp_v3_auth_password": "authpass123",
              "snmp_v3_priv_password": "privpass123"},
             ["snmp_v3_priv_protocol", "none"]),
            ({"snmp_v3_user": "alice", "snmp_v3_auth_protocol": "sha256",
              "snmp_v3_auth_password": "authpass123",
              "snmp_v3_priv_protocol": "aes128",
              "snmp_v3_priv_password": 42},
             ["snmp_v3_priv_password", "bytes"]),
            ({"snmp_v3_user": "alice", "snmp_v3_context": 123},
             ["snmp_v3_context", "字符串"]),
            ({"snmp_v3_user": "alice", "snmp_v3_auth_protocol": "bogus",
              "snmp_v3_auth_password": "authpass123"},
             ["不支持的 SNMPv3 认证协议", "none/md5"]),
            ({"snmp_v3_user": "alice", "snmp_v3_auth_protocol": "sha256",
              "snmp_v3_auth_password": "authpass123",
              "snmp_v3_priv_protocol": "blowfish",
              "snmp_v3_priv_password": "privpass123"},
             ["不支持的 SNMPv3 隐私协议", "none/aes"]),
            ({"snmp_v3_user": "alice", "snmp_v3_auth_protocol": "sha256",
              "snmp_v3_auth_password": "authpass123",
              "snmp_v3_priv_protocol": "3des",
              "snmp_v3_priv_password": "privpass123"},
             ["不是标准", "3DES", "CBC-DES", "aes"]),
        ]
        for mapping, expected_parts in cases:
            with self.subTest(mapping=list(mapping)):
                with self.assertRaises(SnmpError) as ctx:
                    snmp_v3.SnmpV3Config.from_mapping(mapping)
                msg = str(ctx.exception)
                for part in expected_parts:
                    self.assertIn(part, msg)
                self.assertNotIn("authpass123", msg)
                self.assertNotIn("privpass123", msg)

    def test_invalid_v3_config_fails_before_transport_in_collect_and_get(self):
        calls = []

        def boom(payload):
            calls.append(payload)
            raise AssertionError("transport must not be called for invalid config")

        bad_confs = [
            {"host": "192.0.2.1", "snmp_version": "3", "send_fn": boom},
            {"host": "192.0.2.1", "snmp_version": "3", "snmp_v3_user": "alice",
             "snmp_v3_auth_protocol": "sha256", "send_fn": boom},
            {"host": "192.0.2.1", "snmp_version": "3", "snmp_v3_user": "alice",
             "snmp_v3_priv_protocol": "aes", "snmp_v3_priv_password": "privpass123",
             "send_fn": boom},
            {"host": "192.0.2.1", "snmp_version": "3", "snmp_v3_user": "alice",
             "snmp_v3_auth_protocol": "sha256", "snmp_v3_auth_password": "authpass123",
             "snmp_v3_priv_protocol": "3des", "snmp_v3_priv_password": "privpass123",
             "send_fn": boom},
        ]
        for conf in bad_confs:
            with self.subTest(conf=sorted(conf)):
                with self.assertRaises(SnmpError):
                    collect_snmp(conf)
        for mapping in ({},
                        {"snmp_v3_user": "alice", "snmp_v3_auth_protocol": "bogus",
                         "snmp_v3_auth_password": "authpass123"},
                        {"snmp_v3_user": "alice",
                         "snmp_v3_priv_protocol": "aes256",
                         "snmp_v3_priv_password": "privpass123"}):
            with self.subTest(mapping=mapping):
                with self.assertRaises(SnmpError):
                    snmp_get("192.0.2.1", None, [OID_SYS_DESCR], version="3",
                             v3=mapping, send_fn=boom)
        self.assertEqual(calls, [])


test_snmp_v3_part3 = True
# ===========================================================================
# 2) SNMPv3 message codec unit tests
# ===========================================================================
class V3MessageCodecTests(unittest.TestCase):
    def _raw_message(self, *, version=3, model=3, flags=b"\x04", msgdata=None,
                     sec_fields=None):
        if sec_fields is None:
            sec_body = (_tlv(0x04, ENGINE_ID) + _int_tlv(0) + _int_tlv(0)
                        + _tlv(0x04, b"alice") + _tlv(0x04, b"") + _tlv(0x04, b""))
        else:
            sec_body = b"".join(sec_fields)
        sec = _tlv(0x30, sec_body)
        header = _tlv(0x30, _int_tlv(1) + _int_tlv(65507)
                      + _tlv(0x04, flags) + _int_tlv(model))
        if msgdata is None:
            msgdata = _scoped_get()
        return _tlv(0x30, _int_tlv(version) + header + _tlv(0x04, sec) + msgdata)

    def test_encode_plaintext_message_structure_independently(self):
        scoped = _scoped_get()
        msg = snmp_v3.encode_v3_message(
            msg_id=4242, msg_flags=0x04, engine_id=ENGINE_ID,
            engine_boots=7, engine_time=100000, user_name="alice",
            scoped_pdu=scoped,
        )
        wire = _parse_v3_wire(msg)
        self.assertEqual(wire["msg_id"], 4242)
        self.assertEqual(wire["msg_max_size"], 65507)
        self.assertEqual(wire["flags"], 0x04)
        self.assertEqual(wire["security_model"], 3)
        self.assertEqual(wire["engine_id"], ENGINE_ID)
        self.assertEqual((wire["boots"], wire["time"]), (7, 100000))
        self.assertEqual(wire["user_name"], b"alice")
        self.assertEqual(wire["auth_params"], b"")
        self.assertEqual(wire["priv_params"], b"")
        self.assertEqual(wire["msg_data_tag"], 0x30)
        self.assertIsNone(wire["encrypted"])
        scoped_wire = wire["scoped"]
        self.assertEqual(
            {k: v for k, v in scoped_wire.items() if k != "varbinds"},
            {"context_engine_id": ENGINE_ID, "context_name": b"ctx",
             "pdu_type": PDU_GET, "request_id": 77, "field2": 0, "field3": 0})
        self.assertEqual(
            [(oid, val.tag, val.content) for oid, val in scoped_wire["varbinds"]],
            [(OID_SYS_DESCR, 0x05, b"")])
        decoded = snmp_v3.decode_v3_message(msg)
        self.assertEqual(decoded.raw, msg)
        self.assertEqual(decoded.header, snmp_v3.V3Header(4242, 65507, 0x04, 3))
        self.assertEqual(decoded.security, snmp_v3.UsmSecurityParameters(
            ENGINE_ID, 7, 100000, b"alice", b"", b""))
        self.assertEqual(decoded.msg_data_tag, 0x30)
        self.assertIsNone(decoded.encrypted_pdu)
        self.assertEqual(decoded.auth_params_span, (wire["auth_span"][0],
                                                   wire["auth_span"][0]))
        self.assertEqual(decoded.scoped_pdu, snmp_v3.ScopedPdu(
            ENGINE_ID, b"ctx", PDU_GET, 77, 0, 0,
            [snmp.VarBind(OID_SYS_DESCR, None, None)]))
        self.assertEqual(decoded.scoped_pdu.varbinds[0].oid, OID_SYS_DESCR)

    def test_encode_request_pdu_getnext_getbulk_fields_and_validation(self):
        pdu = snmp_v3.encode_request_pdu(snmp.PDU_GETBULK, 9, [OID_IF_NAME],
                                         non_repeaters=0, max_repetitions=5)
        tag, content, end = _read_tlv(pdu, 0)
        self.assertEqual((tag, end), (PDU_GETBULK, len(pdu)))
        parsed = _parse_pdu_fields(tag, content)
        self.assertEqual(parsed["pdu_type"], PDU_GETBULK)
        self.assertEqual(parsed["request_id"], 9)
        self.assertEqual((parsed["field2"], parsed["field3"]), (0, 5))
        self.assertEqual([(oid, val.tag, val.content)
                          for oid, val in parsed["varbinds"]],
                         [(OID_IF_NAME, 0x05, b"")])
        # GET/GETNEXT fields are always zero even with bulk kwargs present.
        for pdu_type in (PDU_GET, PDU_GETNEXT):
            raw = snmp_v3.encode_request_pdu(pdu_type, 10, [OID_IF_NAME],
                                             non_repeaters=3, max_repetitions=9)
            t, body, _end = _read_tlv(raw, 0)
            parsed = _parse_pdu_fields(t, body)
            self.assertEqual((t, parsed["field2"], parsed["field3"]),
                             (pdu_type, 0, 0))
            self.assertEqual(parsed["request_id"], 10)
        raw = snmp_v3.encode_request_pdu(PDU_GET, 11, [OID_SYS_DESCR, OID_IF_NAME])
        t, body, _end = _read_tlv(raw, 0)
        parsed = _parse_pdu_fields(t, body)
        self.assertEqual([oid for oid, _val in parsed["varbinds"]],
                         [OID_SYS_DESCR, OID_IF_NAME])
        raw = snmp_v3.encode_request_pdu(PDU_GET, 12, OID_IF_NAME)  # str accepted
        t, body, _end = _read_tlv(raw, 0)
        self.assertEqual(
            [(oid, val.tag, val.content)
             for oid, val in _parse_pdu_fields(t, body)["varbinds"]],
            [(OID_IF_NAME, 0x05, b"")])
        for pdu_type in (PDU_RESPONSE, PDU_REPORT, 0xA3, 0):
            with self.subTest(pdu_type=pdu_type):
                with self.assertRaises(SnmpError):
                    snmp_v3.encode_request_pdu(pdu_type, 1, [OID_IF_NAME])
        for request_id in ("1", True, None):
            with self.subTest(request_id=request_id):
                with self.assertRaises(SnmpError):
                    snmp_v3.encode_request_pdu(PDU_GET, request_id, [OID_IF_NAME])
        for kwargs in ({"non_repeaters": -1}, {"non_repeaters": "0"},
                       {"non_repeaters": True}, {"max_repetitions": -1},
                       {"max_repetitions": "5"}, {"max_repetitions": None}):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(SnmpError):
                    snmp_v3.encode_request_pdu(PDU_GETBULK, 1, [OID_IF_NAME],
                                               **kwargs)
        for oids in ([123], None, [None], ["1.3.bad"]):
            with self.subTest(oids=oids):
                with self.assertRaises(SnmpError):
                    snmp_v3.encode_request_pdu(PDU_GET, 1, oids)

    def test_encode_v3_message_rejects_bad_arguments(self):
        scoped = _scoped_get()
        base = dict(msg_id=1, msg_flags=0x04, engine_id=ENGINE_ID,
                    engine_boots=0, engine_time=0, user_name="alice",
                    scoped_pdu=scoped)

        def build(**overrides):
            kwargs = dict(base)
            kwargs.update(overrides)
            return snmp_v3.encode_v3_message(**kwargs)

        bad_overrides = [
            {"msg_id": -1}, {"msg_id": 0x80000000}, {"msg_id": True},
            {"msg_id": "1"}, {"msg_flags": 256}, {"msg_flags": -1},
            {"msg_flags": True}, {"msg_flags": "4"}, {"msg_max_size": 483},
            {"msg_max_size": 0}, {"msg_max_size": True}, {"engine_boots": -1},
            {"engine_boots": 0x80000000}, {"engine_time": -1},
            {"engine_time": True}, {"engine_id": 123},
            {"engine_id": b"x" * 33}, {"user_name": b"x" * 33},
            {"user_name": 123}, {"scoped_pdu": "notbytes"},
            {"scoped_pdu": 123},
        ]
        for overrides in bad_overrides:
            with self.subTest(overrides=list(overrides)):
                with self.assertRaises(SnmpError):
                    build(**overrides)
        auth_flag_cases = [
            {"msg_flags": 0x01},
            {"msg_flags": 0x01, "auth_protocol": "sha256"},
            {"msg_flags": 0x01, "auth_protocol": "sha256", "auth_password": ""},
            {"msg_flags": 0x02},
            {"msg_flags": 0x03, "auth_protocol": "sha256",
             "auth_password": "authpass123"},
            {"msg_flags": 0x03, "auth_protocol": "sha256",
             "auth_password": "authpass123", "priv_protocol": "aes128"},
            {"msg_flags": 0x07, "auth_protocol": "sha256",
             "auth_password": "authpass123", "priv_protocol": "aes128",
             "priv_password": "privpass123", "salt": b"short"},
            {"msg_flags": 0x07, "auth_protocol": "sha256",
             "auth_password": "authpass123", "priv_protocol": "aes128",
             "priv_password": "privpass123", "salt": "12345678"},
            {"msg_flags": 0x07, "auth_protocol": "sha1",
             "auth_password": "authpass123", "priv_protocol": "des",
             "priv_password": "privpass123", "salt": b"short"},
            {"msg_flags": 0x07, "auth_protocol": "sha1",
             "auth_password": "authpass123", "priv_protocol": "3des",
             "priv_password": "privpass123"},
            {"msg_flags": 0x07, "auth_protocol": "sha256",
             "auth_password": "authpass123", "priv_protocol": "des",
             "priv_password": "privpass123", "salt": "12345678"},
        ]
        for overrides in auth_flag_cases:
            with self.subTest(overrides=list(overrides)):
                with self.assertRaises(SnmpError):
                    build(**overrides)
        # str engine_id / user_name are encoded as UTF-8; 32-byte max is fine.
        msg = build(msg_id=7, engine_id="engine-1", user_name="alice",
                    msg_flags=0x04)
        wire = _parse_v3_wire(msg)
        self.assertEqual(wire["engine_id"], b"engine-1")
        self.assertEqual(wire["user_name"], b"alice")

    def test_auth_protocols_hmac_lengths_truncation_and_zeroing(self):
        scoped = _scoped_get()
        for proto, (digest, mac_len, key_len) in AUTH_DIGEST_LEN.items():
            with self.subTest(proto=proto):
                self.assertEqual(key_len, len(_agent_derive_key(
                    "authpass123", ENGINE_ID, proto)))
                msg = snmp_v3.encode_v3_message(
                    msg_id=100, msg_flags=0x05, engine_id=ENGINE_ID,
                    engine_boots=7, engine_time=100000, user_name="alice",
                    scoped_pdu=scoped, auth_protocol=proto,
                    auth_password="authpass123",
                )
                wire = _parse_v3_wire(msg)
                self.assertEqual(wire["flags"], 0x05)
                self.assertEqual(len(wire["auth_params"]), mac_len)
                # Independent HMAC over the whole message with the auth field
                # zeroed, truncated per RFC 3414 (MD5/SHA-1: 12) / RFC 7860.
                start, end = wire["auth_span"]
                self.assertEqual(msg[start:end], wire["auth_params"])
                zeroed = bytearray(msg)
                zeroed[start:end] = b"\x00" * (end - start)
                key = _agent_derive_key("authpass123", ENGINE_ID, proto)
                expected = hmac.new(key, bytes(zeroed), digest).digest()[:mac_len]
                self.assertEqual(wire["auth_params"], expected)
                decoded = snmp_v3.decode_v3_message(msg)
                self.assertEqual(decoded.raw, msg)
                self.assertEqual(decoded.auth_params_span, (start, end))
                self.assertEqual(decoded.security.auth_params, expected)
                self.assertIsNone(decoded.encrypted_pdu)
                # Flipping one auth byte breaks independent verification.
                tampered = bytearray(msg)
                tampered[start] ^= 0x01
                self.assertNotEqual(bytes(tampered[start:end]), expected)
                # A changed body byte also invalidates the MAC.
                changed = bytearray(msg)
                changed[-1] ^= 0x01
                changed_mac = hmac.new(key, bytes(changed), digest).digest()[:mac_len]
                self.assertNotEqual(changed_mac, expected)
        # Protocol aliases produce the same MAC as their canonical name.
        for alias, canonical in (("sha", "sha1"), ("SHA-256", "sha256"),
                                 ("hmac-md5", "md5")):
            with self.subTest(alias=alias):
                a = snmp_v3.encode_v3_message(
                    msg_id=5, msg_flags=0x01, engine_id=ENGINE_ID,
                    engine_boots=1, engine_time=2, user_name="alice",
                    scoped_pdu=scoped, auth_protocol=alias,
                    auth_password="authpass123")
                b = snmp_v3.encode_v3_message(
                    msg_id=5, msg_flags=0x01, engine_id=ENGINE_ID,
                    engine_boots=1, engine_time=2, user_name="alice",
                    scoped_pdu=scoped, auth_protocol=canonical,
                    auth_password="authpass123")
                self.assertEqual(a, b)

    def test_priv_encrypts_scoped_pdu_and_roundtrips_all_combinations(self):
        scoped = _scoped_get(context=b"ctx-enc", request_id=88)
        combos = [("md5", "aes128"), ("sha1", "aes128"), ("sha1", "aes192"),
                  ("sha1", "aes256"), ("sha224", "aes192"),
                  ("sha256", "aes128"), ("sha256", "aes192"),
                  ("sha256", "aes256"), ("sha384", "aes256"),
                  ("sha512", "aes256"),
                  # RFC 3414 DES-CBC: DES secret is the localized privacy key
                  # truncated to 16 octets; salt = boots(4) || local32(4).
                  ("md5", "des"), ("sha1", "des"), ("sha224", "des"),
                  ("sha256", "des"), ("sha384", "des"), ("sha512", "des")]
        for auth, priv in combos:
            with self.subTest(auth=auth, priv=priv):
                if priv == "des":
                    salt = snmp_v3._des_salt(9, 0x01020304)
                else:
                    salt = bytes(range(1, 9))
                msg = snmp_v3.encode_v3_message(
                    msg_id=55, msg_flags=0x07, engine_id=ENGINE_ID,
                    engine_boots=9, engine_time=1234, user_name="alice",
                    scoped_pdu=scoped, auth_protocol=auth,
                    auth_password="authpass123", priv_protocol=priv,
                    priv_password="privpass123", salt=salt,
                )
                wire = _parse_v3_wire(msg)
                self.assertEqual(wire["msg_data_tag"], 0x04)
                self.assertIsNone(wire["scoped"])
                self.assertEqual(wire["priv_params"], salt)
                if priv == "des":
                    # DES-CBC pads the ScopedPDU to an 8-octet boundary.
                    self.assertEqual(len(wire["encrypted"]) % 8, 0)
                    self.assertGreaterEqual(len(wire["encrypted"]), len(scoped))
                    self.assertLess(len(wire["encrypted"]) - len(scoped), 8)
                else:
                    self.assertEqual(len(wire["encrypted"]), len(scoped))
                # Independent decryption with the agent-side USM keys/IV.
                key = _agent_priv_key("privpass123", ENGINE_ID, auth, priv)
                self.assertEqual(len(key), PRIV_KEY_LEN[priv])
                plain = _agent_decrypt("privpass123", ENGINE_ID, auth, priv,
                                       salt, 9, 1234, wire["encrypted"])
                if priv == "des":
                    # The independent agent padded with 0xA5 (pad value is
                    # irrelevant per RFC 3414); the ScopedPDU prefix matches.
                    self.assertEqual(plain[:len(scoped)], scoped)
                    self.assertEqual(len(plain) % 8, 0)
                    self.assertTrue(0 <= len(plain) - len(scoped) < 8)
                    inner = _parse_plain_scoped(plain, allow_trailing=True)
                else:
                    self.assertEqual(plain, scoped)
                    inner = _parse_plain_scoped(plain)
                self.assertEqual((inner["context_name"], inner["pdu_type"],
                                  inner["request_id"]),
                                 (b"ctx-enc", PDU_GET, 88))
                # Independent HMAC still covers the full message.
                start, end = wire["auth_span"]
                zeroed = bytearray(msg)
                zeroed[start:end] = b"\x00" * (end - start)
                auth_key = _agent_derive_key("authpass123", ENGINE_ID, auth)
                digest = AUTH_DIGEST_LEN[auth][0]
                expected = hmac.new(auth_key, bytes(zeroed), digest).digest()[:AUTH_DIGEST_LEN[auth][1]]
                self.assertEqual(wire["auth_params"], expected)
                # Module structural decode + module decrypt helper.
                decoded = snmp_v3.decode_v3_message(msg)
                self.assertEqual(decoded.encrypted_pdu, wire["encrypted"])
                self.assertIsNone(decoded.scoped_pdu)
                self.assertEqual(decoded.msg_data_tag, 0x04)
                self.assertEqual(decoded.security.priv_params, salt)
                out = snmp_v3.decrypt_scoped_pdu(
                    decoded.encrypted_pdu, engine_boots=9, engine_time=1234,
                    priv_params=decoded.security.priv_params, priv_key=key,
                    priv_protocol=priv)
                self.assertEqual((out.context_engine_id, out.context_name,
                                  out.pdu_type, out.request_id),
                                 (ENGINE_ID, b"ctx-enc", PDU_GET, 88))
                self.assertEqual([(vb.oid, vb.value) for vb in out.varbinds],
                                 [(OID_SYS_DESCR, None)])
        # Encryption is randomized: two encodings without a fixed salt differ.
        first = snmp_v3.encode_v3_message(
            msg_id=1, msg_flags=0x07, engine_id=ENGINE_ID, engine_boots=0,
            engine_time=0, user_name="alice", scoped_pdu=scoped,
            auth_protocol="sha256", auth_password="authpass123",
            priv_protocol="aes128", priv_password="privpass123")
        second = snmp_v3.encode_v3_message(
            msg_id=1, msg_flags=0x07, engine_id=ENGINE_ID, engine_boots=0,
            engine_time=0, user_name="alice", scoped_pdu=scoped,
            auth_protocol="sha256", auth_password="authpass123",
            priv_protocol="aes128", priv_password="privpass123")
        self.assertNotEqual(first, second)
        self.assertEqual(len(_parse_v3_wire(first)["priv_params"]), 8)

    def test_encode_v3_message_des_cbc_iv_padding_and_auto_salt(self):
        scoped = _scoped_get(context=b"des-ctx", request_id=93)
        salt = snmp_v3._des_salt(7, 0x01020304)
        self.assertEqual(salt, bytes.fromhex("0000000701020304"))
        msg = snmp_v3.encode_v3_message(
            msg_id=61, msg_flags=0x07, engine_id=ENGINE_ID,
            engine_boots=7, engine_time=100000, user_name="alice",
            scoped_pdu=scoped, auth_protocol="md5",
            auth_password="authpass123", priv_protocol="des-cbc",
            priv_password="privpass123", salt=salt,
        )
        wire = _parse_v3_wire(msg)
        self.assertEqual(wire["msg_data_tag"], 0x04)
        self.assertEqual(wire["priv_params"], salt)
        self.assertEqual(len(wire["encrypted"]) % 8, 0)
        self.assertGreaterEqual(len(wire["encrypted"]), len(scoped))
        self.assertLess(len(wire["encrypted"]) - len(scoped), 8)
        # Independent DES-CBC decryption: 16-octet secret = first 16 of the
        # MD5-localized privacy key; DES key = secret[0:8]; IV = secret[8:16]
        # XOR salt (RFC 3414 §8.1.1.1).
        secret = _agent_priv_key("privpass123", ENGINE_ID, "md5", "des")
        self.assertEqual(len(secret), 16)
        des_key, iv = secret[:8], _xor8(secret[8:16], salt)
        plain = _agent_des_cbc(des_key, iv, wire["encrypted"], encrypt=False)
        self.assertEqual(plain[:len(scoped)], scoped)
        inner = _parse_plain_scoped(plain, allow_trailing=True)
        self.assertEqual((inner["context_name"], inner["pdu_type"],
                          inner["request_id"]), (b"des-ctx", PDU_GET, 93))
        decoded = snmp_v3.decode_v3_message(msg)
        self.assertIsNone(decoded.scoped_pdu)
        self.assertEqual(decoded.msg_data_tag, 0x04)
        self.assertEqual(decoded.security.priv_params, salt)
        out = snmp_v3.decrypt_scoped_pdu(
            decoded.encrypted_pdu, engine_boots=7, engine_time=100000,
            priv_params=decoded.security.priv_params, priv_key=secret,
            priv_protocol="des-cbc",
        )
        self.assertEqual((out.context_engine_id, out.context_name,
                          out.pdu_type, out.request_id),
                         (ENGINE_ID, b"des-ctx", PDU_GET, 93))
        # Without an explicit salt the encoder uses engineBoots(4) || random(4).
        auto = snmp_v3.encode_v3_message(
            msg_id=62, msg_flags=0x07, engine_id=ENGINE_ID,
            engine_boots=7, engine_time=100000, user_name="alice",
            scoped_pdu=scoped, auth_protocol="sha1",
            auth_password="authpass123", priv_protocol="des",
            priv_password="privpass123",
        )
        auto_wire = _parse_v3_wire(auto)
        self.assertEqual(len(auto_wire["priv_params"]), 8)
        self.assertEqual(auto_wire["priv_params"][:4], (7).to_bytes(4, "big"))
        self.assertEqual(len(auto_wire["encrypted"]) % 8, 0)
        # The 16-octet DES secret for SHA-1 is the first 16 of its 20-octet
        # localized privacy key (RFC 3414 A.5.2).
        sha1_secret = _agent_priv_key("privpass123", ENGINE_ID, "sha1", "des")
        self.assertEqual(len(sha1_secret), 16)
        self.assertEqual(sha1_secret,
                         snmp_v3.derive_key("privpass123", ENGINE_ID, "sha1")[:16])

    def test_decode_v3_message_rejects_malformed_and_truncated(self):
        valid = snmp_v3.encode_v3_message(
            msg_id=1, msg_flags=0x04, engine_id=ENGINE_ID, engine_boots=1,
            engine_time=2, user_name="alice", scoped_pdu=_scoped_get())
        bad_inputs = [b"", "text", None, b"\x00", b"\x30\x00",
                      b"\x30\x82\x01", b"\xff" * 10, valid + b"\x00",
                      valid[:-1], _tlv(0x04, b"abc")]
        for data in bad_inputs:
            with self.subTest(data=repr(data)[:30]):
                with self.assertRaises(SnmpError):
                    snmp_v3.decode_v3_message(data)
        for cut in range(1, len(valid)):
            with self.subTest(cut=cut):
                with self.assertRaises(SnmpError):
                    snmp_v3.decode_v3_message(valid[:cut])
        # A v1/v2c RESPONSE (msgVersion 1) is not an SNMPv3 message.
        with self.assertRaises(SnmpError) as ctx:
            snmp_v3.decode_v3_message(_tlv(0x30, _int_tlv(1) + _tlv(0x04, b"public")))
        self.assertIn("SNMPv3", str(ctx.exception))

    def test_decode_plaintext_structure_errors(self):
        cases = [
            ("not-v3", self._raw_message(version=2), "msgVersion"),
            ("bad-security-model", self._raw_message(model=2), "安全模型"),
            ("bad-flags-len", self._raw_message(flags=b"\x04\x00"), "msgFlags"),
            ("bad-msgdata-tag", self._raw_message(msgdata=_tlv(0x05, b"")), "msgData"),
            ("sec-missing-fields",
             self._raw_message(sec_fields=[_tlv(0x04, ENGINE_ID)]), "安全参数"),
            ("scoped-trailing",
             self._raw_message(msgdata=_tlv(0x30, _tlv(0x04, ENGINE_ID) + _tlv(0x04, b"")
                                            + _tlv(0x05, b"") + b"\x00")),
             "ScopedPDU"),
        ]
        for label, data, expected in cases:
            with self.subTest(label=label):
                with self.assertRaises(SnmpError) as ctx:
                    snmp_v3.decode_v3_message(data)
                msg = str(ctx.exception)
                if label == "not-v3":
                    self.assertIn("SNMPv3", msg)
                    self.assertIn("msgVersion", msg)
                else:
                    self.assertIn(expected, msg)
        # A clean independently built message decodes (sanity for the raw helper).
        self.assertEqual(snmp_v3.decode_v3_message(self._raw_message()).header.msg_id, 1)

    def test_parse_scoped_pdu_and_encode_scoped_pdu_validation(self):
        pdu = snmp_v3.encode_request_pdu(PDU_GETNEXT, 5, [OID_IF_NAME])
        scoped = snmp_v3.encode_scoped_pdu(ENGINE_ID, b"", pdu)
        parsed = snmp_v3.parse_scoped_pdu(scoped)
        self.assertEqual((parsed.context_engine_id, parsed.context_name,
                          parsed.pdu_type, parsed.request_id),
                         (ENGINE_ID, b"", PDU_GETNEXT, 5))
        # encode_scoped_pdu accepts str context names/ids and rejects bad types.
        as_str = snmp_v3.encode_scoped_pdu(ENGINE_ID.decode("latin-1"), "ctx", pdu)
        self.assertEqual(snmp_v3.parse_scoped_pdu(as_str).context_name, b"ctx")
        for args in ((123, b"", pdu), (ENGINE_ID, 123, pdu),
                     (ENGINE_ID, b"", "pdu"), (ENGINE_ID, b"", None)):
            with self.subTest(args=args):
                with self.assertRaises(SnmpError):
                    snmp_v3.encode_scoped_pdu(*args)
        bad_scoped = [
            b"", "text", None, _tlv(0x04, b"x"), scoped[:-1], scoped + b"\x00",
            _tlv(0x30, _int_tlv(1) + _tlv(0x04, b"") + pdu),
            _tlv(0x30, _tlv(0x04, ENGINE_ID) + _int_tlv(1) + pdu),
            _tlv(0x30, _tlv(0x04, ENGINE_ID) + _tlv(0x04, b"") + _tlv(0x05, b"")),
            _tlv(0x30, _tlv(0x04, ENGINE_ID) + _tlv(0x04, b"") + _tlv(0x30, b"")),
            _tlv(0x30, _tlv(0x04, ENGINE_ID) + _tlv(0x04, b"")
                   + _tlv(0x30, _int_tlv(1) + _int_tlv(0) + _int_tlv(0) + _tlv(0x04, b""))),
        ]
        for data in bad_scoped:
            with self.subTest(data=repr(data)[:24]):
                with self.assertRaises(SnmpError):
                    snmp_v3.parse_scoped_pdu(data)


# ===========================================================================
# 3) End-to-end SNMPv3/USM tests against the independent FakeV3Agent
# ===========================================================================
class SnmpV3CollectEndToEndTests(unittest.TestCase):
    def _assert_same_as_v2(self, ev):
        base = _v2_baseline()
        for key in ("interfaces", "interface_brief", "vlans", "vlan_details",
                    "stp", "routing", "security", "errors", "warnings", "snmp"):
            self.assertEqual(ev[key], base[key], key)
        meta_v3 = {k: v for k, v in ev["meta"].items() if k != "ts"}
        meta_v2 = {k: v for k, v in base["meta"].items() if k != "ts"}
        self.assertEqual(meta_v3, meta_v2)

    def test_v3_authnopriv_sha256_collect_end_to_end(self):
        agent = _agent(auth_protocol="sha256", auth_password="authpass123")
        conf = _auth_v3_device(agent, snmp_v3_auth_protocol="sha256",
                               snmp_v3_auth_password="authpass123")
        ev = collect_snmp(conf)
        self._assert_same_as_v2(ev)
        self.assertEqual(ev["errors"], [])
        self.assertEqual(ev["warnings"], [])
        d = decide(ev, table_path=TABLE)
        self.assertEqual(d["diagnosis"], "正常")
        self.assertEqual(d["confidence"], "high")
        # 1 discovery probe + 1 scalar GET + 11 IF-MIB + 7 L2 column walks
        # (bridge map, STP enable/state, PVID, VLAN name/egress/untagged).
        self.assertEqual(len(agent.requests), 20)
        first = agent.requests[0]
        self.assertEqual((first["engine_id"], first["boots"], first["time"]),
                         (b"", 0, 0))
        self.assertEqual(first["flags"], 0x04)
        self.assertEqual(first["user_name"], b"alice")
        self.assertEqual(first["pdu_type"], PDU_GET)
        self.assertEqual(first["auth_params"], b"")
        self.assertEqual(first["scoped"]["context_engine_id"], b"")
        second = agent.requests[1]
        self.assertEqual(second["pdu_type"], PDU_GET)
        self.assertEqual(second["varbinds"][0][0], OID_SYS_DESCR)
        for req in agent.requests[1:]:
            self.assertEqual(req["engine_id"], ENGINE_ID)
            self.assertEqual(req["boots"], AGENT_BOOTS)
            self.assertEqual(req["flags"], 0x05)
            self.assertEqual(req["user_name"], b"alice")
            self.assertEqual(len(req["auth_params"]), 24)
            self.assertIsNone(req["encrypted"])
            self.assertIn(req["pdu_type"], (PDU_GET, PDU_GETBULK))
            self.assertLessEqual(abs(req["time"] - AGENT_TIME), 60)
            self.assertIsNotNone(req["scoped"])
        self.assertEqual(sum(1 for r in agent.requests[1:] if r["pdu_type"] == PDU_GET), 1)
        self.assertEqual(sum(1 for r in agent.requests[1:] if r["pdu_type"] == PDU_GETBULK), 18)
        blob = json.dumps(ev, ensure_ascii=False)
        for secret in ("authpass123", "privpass123", "snmp_v3", "community", "alice"):
            self.assertNotIn(secret, blob)

    def test_v3_noauthnopriv_collect_end_to_end_with_user_fallback(self):
        agent = _agent(auth_protocol=None, priv_protocol=None)
        conf = {"name": "SW-V3-01", "host": "192.0.2.10",
                "vendor": "huawei_vrp", "send_fn": agent,
                "snmp_version": 3, "user": "alice"}
        ev = collect_snmp(conf)
        self._assert_same_as_v2(ev)
        self.assertEqual(ev["errors"], [])
        self.assertEqual(ev["warnings"], [])
        self.assertEqual(decide(ev, table_path=TABLE)["diagnosis"], "正常")
        self.assertEqual(len(agent.requests), 20)
        first = agent.requests[0]
        self.assertEqual((first["engine_id"], first["boots"], first["time"]),
                         (b"", 0, 0))
        for req in agent.requests:
            self.assertEqual(req["flags"], 0x04)  # reportable, noAuthNoPriv
            self.assertEqual(req["user_name"], b"alice")
            self.assertEqual(req["auth_params"], b"")
            self.assertEqual(req["priv_params"], b"")
            self.assertIsNone(req["encrypted"])
            self.assertIsNotNone(req["scoped"])
        for req in agent.requests[1:]:
            self.assertEqual(req["engine_id"], ENGINE_ID)
            self.assertEqual(req["boots"], AGENT_BOOTS)
            self.assertLessEqual(abs(req["time"] - AGENT_TIME), 60)
        blob = json.dumps(ev, ensure_ascii=False)
        self.assertNotIn("alice", blob)
        self.assertNotIn("snmp_v3", blob)

    def test_v3_authpriv_aes256_collect_end_to_end_with_context(self):
        agent = _agent(auth_protocol="sha256", auth_password="authpass123",
                       priv_protocol="aes256", priv_password="privpass123",
                       response_salt=b"respSalt")
        conf = _auth_v3_device(agent, snmp_v3_auth_protocol="sha256",
                               snmp_v3_auth_password="authpass123",
                               snmp_v3_priv_protocol="aes256",
                               snmp_v3_priv_password="privpass123",
                               snmp_v3_context="ctx-7")
        ev = collect_snmp(conf)
        self._assert_same_as_v2(ev)
        self.assertEqual(ev["errors"], [])
        self.assertEqual(ev["warnings"], [])
        d = decide(ev, table_path=TABLE)
        self.assertEqual((d["diagnosis"], d["confidence"]), ("正常", "high"))
        self.assertEqual(len(agent.requests), 20)
        first = agent.requests[0]
        self.assertEqual((first["engine_id"], first["flags"]), (b"", 0x04))
        for req in agent.requests[1:]:
            self.assertEqual(req["flags"], 0x07)  # auth + priv + reportable
            self.assertEqual(req["engine_id"], ENGINE_ID)
            self.assertEqual(req["boots"], AGENT_BOOTS)
            self.assertEqual(req["user_name"], b"alice")
            self.assertEqual(len(req["auth_params"]), 24)
            self.assertEqual(len(req["priv_params"]), 8)
            self.assertIsNotNone(req["encrypted"])
            # The agent decrypted it; the configured context was carried.
            self.assertIsNotNone(req["scoped"])
            self.assertEqual(req["context_name"], b"ctx-7")
            self.assertIn(req["pdu_type"], (PDU_GET, PDU_GETBULK))
        blob = json.dumps(ev, ensure_ascii=False)
        for secret in ("authpass123", "privpass123", "snmp_v3", "community",
                       "ctx-7", "respSalt"):
            self.assertNotIn(secret, blob)

    def test_v3_authpriv_des_collect_end_to_end_with_context(self):
        agent = _agent(auth_protocol="sha1", auth_password="authpass123",
                       priv_protocol="des", priv_password="privpass123")
        conf = _auth_v3_device(agent, snmp_v3_auth_protocol="sha1",
                               snmp_v3_auth_password="authpass123",
                               snmp_v3_priv_protocol="des-cbc",
                               snmp_v3_priv_password="privpass123",
                               snmp_v3_context="des-ctx")
        ev = collect_snmp(conf)
        self._assert_same_as_v2(ev)
        self.assertEqual(ev["errors"], [])
        self.assertEqual(ev["warnings"], [])
        d = decide(ev, table_path=TABLE)
        self.assertEqual((d["diagnosis"], d["confidence"]), ("正常", "high"))
        self.assertEqual(len(agent.requests), 20)
        first = agent.requests[0]
        self.assertEqual((first["engine_id"], first["flags"]), (b"", 0x04))
        for req in agent.requests[1:]:
            self.assertEqual(req["flags"], 0x07)  # auth + priv + reportable
            self.assertEqual(req["engine_id"], ENGINE_ID)
            self.assertEqual(req["boots"], AGENT_BOOTS)
            self.assertEqual(req["user_name"], b"alice")
            self.assertEqual(len(req["auth_params"]), 12)  # HMAC-SHA-96
            self.assertEqual(len(req["priv_params"]), 8)
            # RFC 3414 DES salt: engineBoots in the first 4 octets.
            self.assertEqual(req["priv_params"][:4],
                             AGENT_BOOTS.to_bytes(4, "big"))
            self.assertIsNotNone(req["encrypted"])
            self.assertEqual(len(req["encrypted"]) % 8, 0)
            # The agent decrypted it; the configured context was carried.
            self.assertIsNotNone(req["scoped"])
            self.assertEqual(req["context_name"], b"des-ctx")
            self.assertIn(req["pdu_type"], (PDU_GET, PDU_GETBULK))
        salts = [r["priv_params"] for r in agent.requests[1:]]
        self.assertEqual(len(set(salts)), len(salts))  # counter never repeats
        blob = json.dumps(ev, ensure_ascii=False)
        for secret in ("authpass123", "privpass123", "snmp_v3", "community",
                       "des-ctx"):
            self.assertNotIn(secret, blob)

    def test_v3_collect_reads_cfg_sections_with_device_override(self):
        # Case 1: all v3 settings come from cfg["snmp"] fallback sections.
        agent = _agent(auth_protocol="sha1", auth_password="authpass123",
                       priv_protocol="aes128", priv_password="privpass123")
        cfg = {"snmp": {
            "snmp_v3_user": "alice",
            "snmp_v3_auth_protocol": "sha1",
            "snmp_v3_auth_password": "authpass123",
            "snmp_v3_priv_protocol": "aes",
            "snmp_v3_priv_password": "privpass123",
            "snmp_v3_context": "cfg-ctx",
        }}
        ev = collect_snmp({"name": "SW-V3-01", "host": "192.0.2.10",
                           "vendor": "huawei_vrp", "snmp_version": "v3",
                           "send_fn": agent}, cfg)
        self.assertEqual(ev["errors"], [])
        self.assertEqual(ev["warnings"], [])
        self.assertEqual(len(agent.requests), 20)
        for req in agent.requests[1:]:
            self.assertEqual(req["flags"], 0x07)
            self.assertEqual(req["context_name"], b"cfg-ctx")
        # Case 2: device_conf wins over cfg; cfg["device"] is also a fallback.
        agent2 = _agent(auth_protocol="sha1", auth_password="authpass123",
                        priv_protocol="aes128", priv_password="privpass123")
        cfg2 = {"snmp": {"snmp_v3_user": "wrong-user",
                         "snmp_v3_auth_protocol": "sha1",
                         "snmp_v3_auth_password": "authpass123",
                         "snmp_v3_priv_protocol": "aes128",
                         "snmp_v3_priv_password": "privpass123",
                         "snmp_v3_context": "cfg-ctx"}}
        ev2 = collect_snmp({"name": "SW-V3-01", "host": "192.0.2.10",
                            "vendor": "huawei_vrp", "snmp_version": "3",
                            "snmp_v3_user": "alice",
                            "snmp_v3_context": "dev-ctx",
                            "send_fn": agent2}, cfg2)
        self.assertEqual(ev2["errors"], [])
        for req in agent2.requests[1:]:
            self.assertEqual(req["user_name"], b"alice")
            self.assertEqual(req["context_name"], b"dev-ctx")
        agent3 = _agent(auth_protocol="sha1", auth_password="authpass123")
        cfg3 = {"device": {"snmp_v3_user": "alice",
                           "snmp_v3_auth_protocol": "sha1",
                           "snmp_v3_auth_password": "authpass123"}}
        ev3 = collect_snmp({"name": "SW-V3-01", "host": "192.0.2.10",
                            "vendor": "huawei_vrp", "snmp_version": "3",
                            "send_fn": agent3}, cfg3)
        self.assertEqual(ev3["errors"], [])
        self.assertEqual([r["flags"] for r in agent3.requests[1:]][0], 0x05)


class SnmpV3ProtocolEndToEndTests(unittest.TestCase):
    HOST = "192.0.2.10"
    OIDS = [OID_SYS_DESCR, OID_SYS_NAME]
    EXPECTED = {OID_SYS_DESCR: SYS_DESCR, OID_SYS_NAME: SYS_NAME}

    def test_v3_snmp_get_noauthnopriv_and_version_aliases(self):
        agent = _agent(auth_protocol=None, priv_protocol=None)
        mapping = _v3_mapping(user="alice")
        out = snmp_get(self.HOST, None, self.OIDS, version="3", v3=mapping,
                       retries=0, timeout=1.0, send_fn=agent)
        self.assertEqual(out, self.EXPECTED)
        self.assertEqual(len(agent.requests), 2)
        self.assertEqual([r["flags"] for r in agent.requests], [0x04, 0x04])
        self.assertEqual(agent.requests[0]["engine_id"], b"")
        self.assertEqual(agent.requests[1]["engine_id"], ENGINE_ID)
        self.assertEqual(agent.requests[1]["auth_params"], b"")
        # SnmpV3Config object and config mapping in the positional slot work too.
        for version in ("3", "v3", "snmpv3", 3):
            with self.subTest(version=version):
                a = _agent(auth_protocol=None, priv_protocol=None)
                out2 = snmp_get(self.HOST, None, self.OIDS, version=version,
                                v3=snmp_v3.SnmpV3Config(user="alice"),
                                retries=0, timeout=1.0, send_fn=a)
                self.assertEqual(out2, self.EXPECTED)
                self.assertEqual(len(a.requests), 2)
        a2 = _agent(auth_protocol=None, priv_protocol=None)
        out3 = snmp_get(self.HOST, mapping, self.OIDS, version="3",
                        retries=0, timeout=1.0, send_fn=a2)
        self.assertEqual(out3, self.EXPECTED)
        self.assertEqual(len(a2.requests), 2)

    def test_v3_snmp_get_all_auth_protocols_authnopriv(self):
        for proto, (digest, mac_len, _key_len) in AUTH_DIGEST_LEN.items():
            with self.subTest(proto=proto):
                agent = _agent(auth_protocol=proto, auth_password="authpass123")
                mapping = _v3_mapping(auth_protocol=proto,
                                      auth_password="authpass123")
                out = snmp_get(self.HOST, None, self.OIDS, version="3",
                               v3=mapping, retries=0, timeout=1.0,
                               send_fn=agent)
                self.assertEqual(out, self.EXPECTED)
                self.assertEqual(len(agent.requests), 2)
                disc, get = agent.requests
                self.assertEqual((disc["engine_id"], disc["flags"],
                                  disc["auth_params"]), (b"", 0x04, b""))
                self.assertEqual(get["engine_id"], ENGINE_ID)
                self.assertEqual(get["flags"], 0x05)
                self.assertEqual(len(get["auth_params"]), mac_len)
                self.assertEqual(get["pdu_type"], PDU_GET)
                self.assertEqual([oid for oid, _v in get["varbinds"]], self.OIDS)
                self.assertLessEqual(abs(get["time"] - AGENT_TIME), 60)

    def test_v3_snmp_get_all_authpriv_combinations(self):
        combos = [("md5", "aes128"), ("sha1", "aes128"), ("sha1", "aes192"),
                  ("sha1", "aes256"), ("sha224", "aes192"),
                  ("sha256", "aes128"), ("sha256", "aes192"),
                  ("sha256", "aes256"), ("sha384", "aes256"),
                  ("sha512", "aes256"),
                  # RFC 3414 CBC-DES end-to-end with each auth protocol.
                  ("md5", "des"), ("sha1", "des"), ("sha224", "des"),
                  ("sha256", "des"), ("sha384", "des"), ("sha512", "des")]
        for auth, priv in combos:
            with self.subTest(auth=auth, priv=priv):
                agent = _agent(auth_protocol=auth, auth_password="authpass123",
                               priv_protocol=priv, priv_password="privpass123",
                               response_salt=(None if priv == "des"
                                              else bytes(range(8))))
                mapping = _v3_mapping(
                    auth_protocol=auth, auth_password="authpass123",
                    priv_protocol=priv, priv_password="privpass123",
                    context="ctx-e2e")
                out = snmp_get(self.HOST, None, self.OIDS, version="3",
                               v3=mapping, retries=0, timeout=1.0,
                               send_fn=agent)
                self.assertEqual(out, self.EXPECTED)
                self.assertEqual(len(agent.requests), 2)
                disc, get = agent.requests
                self.assertEqual(disc["flags"], 0x04)
                self.assertEqual(get["flags"], 0x07)
                self.assertEqual(get["engine_id"], ENGINE_ID)
                self.assertEqual(len(get["auth_params"]), AUTH_DIGEST_LEN[auth][1])
                # msgPrivacyParameters is 8 octets: AES random salt, or
                # RFC 3414 DES salt = engineBoots(4) || local counter(4).
                self.assertEqual(len(get["priv_params"]), 8)
                if priv == "des":
                    self.assertEqual(get["priv_params"][:4],
                                     AGENT_BOOTS.to_bytes(4, "big"))
                    self.assertEqual(len(get["encrypted"]) % 8, 0)
                self.assertIsNotNone(get["encrypted"])
                self.assertIsNotNone(get["scoped"])
                self.assertEqual(get["context_name"], b"ctx-e2e")
                self.assertEqual(get["pdu_type"], PDU_GET)
                self.assertEqual([oid for oid, _v in get["varbinds"]], self.OIDS)

    def test_v3_walk_bulk_size_zero_uses_getnext_only(self):
        agent = _agent(auth_protocol="sha256", auth_password="authpass123",
                       priv_protocol="aes128", priv_password="privpass123")
        mapping = _v3_mapping(auth_protocol="sha256",
                              auth_password="authpass123",
                              priv_protocol="aes128",
                              priv_password="privpass123")
        rows = snmp_walk_column(self.HOST, None, OID_IF_NAME, version="3",
                                v3=mapping, bulk_size=0, retries=0,
                                timeout=1.0, send_fn=agent)
        self.assertEqual([r[0] for r in rows],
                         [f"{OID_IF_NAME}.{i}" for i in (1, 2, 3)])
        self.assertEqual(len(agent.requests), 5)  # discovery + 4 GETNEXT
        self.assertEqual(agent.requests[0]["engine_id"], b"")
        for req in agent.requests[1:]:
            self.assertEqual(req["pdu_type"], PDU_GETNEXT)
            self.assertEqual(req["flags"], 0x07)
            self.assertEqual(req["engine_id"], ENGINE_ID)
        self.assertEqual([r["varbinds"][0][0] for r in agent.requests[1:]],
                         [OID_IF_NAME, f"{OID_IF_NAME}.1",
                          f"{OID_IF_NAME}.2", f"{OID_IF_NAME}.3"])

    def test_v3_walk_getbulk_toobig_shrinks_then_succeeds(self):
        total = 12
        columns = {OID_IF_NAME: {i: vstr(f"port{i}") for i in range(1, total + 1)}}
        agent = _agent(auth_protocol="sha1", auth_password="authpass123",
                       priv_protocol="aes128", priv_password="privpass123",
                       columns=columns, getbulk_toobig_above=2)
        mapping = _v3_mapping(auth_protocol="sha1",
                              auth_password="authpass123",
                              priv_protocol="aes128",
                              priv_password="privpass123")
        rows = snmp_walk_column(self.HOST, None, OID_IF_NAME, version="3",
                                v3=mapping, bulk_size=16, retries=0,
                                timeout=1.0, send_fn=agent)
        self.assertEqual(rows, [(f"{OID_IF_NAME}.{i}", f"port{i}")
                                for i in range(1, total + 1)])
        self.assertEqual(agent.requests[0]["engine_id"], b"")
        bulks = agent.requests[1:]
        # 3 tooBig shrunken probes (16, 8, 4) + 6 successful pairs + 1 end probe.
        self.assertEqual(len(bulks), 10)
        self.assertTrue(all(r["pdu_type"] == PDU_GETBULK for r in bulks))
        self.assertTrue(all(r["flags"] == 0x07 for r in bulks))
        self.assertEqual([r["field3"] for r in bulks[:4]], [16, 8, 4, 2])
        self.assertTrue(all(r["field3"] == 2 for r in bulks[3:]))
        self.assertEqual([r["varbinds"][0][0] for r in bulks[:4]],
                         [OID_IF_NAME, OID_IF_NAME, OID_IF_NAME, OID_IF_NAME])
        self.assertTrue(all(r["scoped"] is not None for r in bulks))

    def test_v3_get_error_status_raises_with_status_and_index(self):
        cases = [(2, 1, "noSuchName"), (1, 0, "tooBig"), (5, 0, "genErr")]
        mapping = _v3_mapping(auth_protocol="sha256",
                              auth_password="authpass123")
        for status, index, name in cases:
            agent = _agent(auth_protocol="sha256", auth_password="authpass123",
                           response_error_status=status,
                           response_error_index=index)
            with self.subTest(status=status):
                with self.assertRaises(SnmpError) as ctx:
                    snmp_get(self.HOST, None, self.OIDS, version="3",
                             v3=mapping, retries=0, timeout=1.0,
                             send_fn=agent)
                self.assertEqual(ctx.exception.status, status)
                self.assertEqual(ctx.exception.index, index)
                msg = str(ctx.exception)
                self.assertIn(str(status), msg)
                self.assertIn(name, msg)
                self.assertEqual(len(agent.requests), 2)

    def test_v3_session_reuse_skips_second_discovery(self):
        agent = _agent(auth_protocol="sha256", auth_password="authpass123")
        cfg = snmp_v3.SnmpV3Config.from_mapping(
            _v3_mapping(auth_protocol="sha256", auth_password="authpass123"))
        session = snmp_v3.SnmpV3Session(cfg, agent, retries=0, timeout=1.0,
                                        target="192.0.2.10:161")
        self.assertFalse(session.discovered)
        out1 = snmp_get(self.HOST, None, [OID_SYS_DESCR], version="3",
                        v3=session)
        self.assertEqual(out1, {OID_SYS_DESCR: SYS_DESCR})
        self.assertTrue(session.discovered)
        self.assertEqual(session.engine_id, ENGINE_ID)
        self.assertEqual(session.engine_boots, AGENT_BOOTS)
        self.assertEqual(session.security_level, "authNoPriv")
        out2 = snmp_get(self.HOST, None, [OID_SYS_NAME], version="3",
                        v3=session)
        self.assertEqual(out2, {OID_SYS_NAME: SYS_NAME})
        out3 = snmp_get(self.HOST, None, self.OIDS, version="3", v3=session)
        self.assertEqual(out3, self.EXPECTED)
        self.assertEqual(len(agent.requests), 4)  # 1 discovery + 3 GETs
        self.assertEqual(agent.requests[0]["engine_id"], b"")
        self.assertTrue(all(r["engine_id"] == ENGINE_ID
                            for r in agent.requests[1:]))
        self.assertTrue(all(r["flags"] == 0x05 for r in agent.requests[1:]))
        self.assertTrue(all(r["pdu_type"] == PDU_GET for r in agent.requests))
        self.assertEqual(session._current_engine_time() >= AGENT_TIME, True)

    def test_v3_des_session_salt_uses_boots_and_incrementing_counter(self):
        agent = _agent(auth_protocol="sha1", auth_password="authpass123",
                       priv_protocol="des", priv_password="privpass123")
        cfg = snmp_v3.SnmpV3Config.from_mapping(
            _v3_mapping(auth_protocol="sha1", auth_password="authpass123",
                        priv_protocol="des", priv_password="privpass123"))
        session = snmp_v3.SnmpV3Session(cfg, agent, retries=0, timeout=1.0,
                                        target="192.0.2.10:161")
        out1 = snmp_get(self.HOST, None, [OID_SYS_DESCR], version="3",
                        v3=session)
        out2 = snmp_get(self.HOST, None, [OID_SYS_NAME], version="3",
                        v3=session)
        self.assertEqual(out1, {OID_SYS_DESCR: SYS_DESCR})
        self.assertEqual(out2, {OID_SYS_NAME: SYS_NAME})
        self.assertEqual(len(agent.requests), 3)  # discovery + 2 DES GETs
        salts = [r["priv_params"] for r in agent.requests[1:]]
        boots_bytes = AGENT_BOOTS.to_bytes(4, "big")
        self.assertEqual([s[:4] for s in salts], [boots_bytes, boots_bytes])
        self.assertEqual(len(salts[0]), 8)
        local0 = int.from_bytes(salts[0][4:], "big")
        local1 = int.from_bytes(salts[1][4:], "big")
        self.assertEqual(local1, (local0 + 1) & 0xFFFFFFFF)
        self.assertEqual(session._des_local, (local1 + 1) & 0xFFFFFFFF)
        # The agent decrypted both requests; the wire ciphertexts differ and
        # each is a multiple of 8 octets (CBC padding).
        for req in agent.requests[1:]:
            self.assertEqual(req["flags"], 0x07)
            self.assertEqual(len(req["encrypted"]) % 8, 0)
            self.assertEqual(req["pdu_type"], PDU_GET)
            self.assertIsNotNone(req["scoped"])
        self.assertEqual(session.security_level, "authPriv")
        self.assertEqual(session.config.priv_protocol, "des")

    def test_v3_session_rejects_bad_transport_and_arguments(self):
        cfg = snmp_v3.SnmpV3Config(user="alice")
        with self.assertRaises(SnmpError):
            snmp_v3.SnmpV3Session(cfg, None)
        with self.assertRaises(SnmpError):
            snmp_v3.SnmpV3Session(cfg, lambda p: b"", retries=-1)
        with self.assertRaises(SnmpError):
            snmp_v3.SnmpV3Session(cfg, lambda p: b"", timeout=0)
        session = snmp_v3.SnmpV3Session(cfg, lambda p: b"", timeout=1.0)
        for pdu_type in (PDU_RESPONSE, PDU_REPORT, 0):
            with self.subTest(pdu_type=pdu_type):
                with self.assertRaises(SnmpError):
                    session.request(pdu_type, [OID_SYS_DESCR])
        with self.assertRaises(SnmpError):
            session.request(PDU_GET, None)
        with self.assertRaises(SnmpError):
            session.request(PDU_GETBULK, [OID_SYS_DESCR], non_repeaters=-1)

    def test_v3_resync_not_in_time_windows_once(self):
        agent = _agent(auth_protocol="sha256", auth_password="authpass123",
                       priv_protocol="aes128", priv_password="privpass123",
                       resync_once=True)
        mapping = _v3_mapping(auth_protocol="sha256",
                              auth_password="authpass123",
                              priv_protocol="aes128",
                              priv_password="privpass123")
        out = snmp_get(self.HOST, None, self.OIDS, version="3", v3=mapping,
                       retries=0, timeout=1.0, send_fn=agent)
        self.assertEqual(out, self.EXPECTED)
        self.assertEqual(len(agent.requests), 3)  # discovery + 2 GET attempts
        self.assertEqual([r["flags"] for r in agent.requests], [0x04, 0x07, 0x07])
        self.assertEqual([r["boots"] for r in agent.requests], [0, 7, 8])
        self.assertLessEqual(abs(agent.requests[2]["time"] - 101000), 60)
        self.assertIsNotNone(agent.requests[2]["scoped"])
        self.assertEqual(agent.requests[2]["varbinds"][0][0], OID_SYS_DESCR)
        # The signed notInTimeWindows REPORT was accepted and used to resync;
        # the retried encrypted request was then decrypted and answered.
        self.assertEqual(agent.requests[2]["pdu_type"], PDU_GET)
        self.assertEqual(agent.requests[2]["engine_id"], ENGINE_ID)
        self.assertEqual(agent.requests[2]["flags"], 0x07)

    def test_v3_persistent_not_in_time_windows_is_bounded(self):
        agent = _agent(auth_protocol="sha256", auth_password="authpass123",
                       resync_always=True)
        mapping = _v3_mapping(auth_protocol="sha256",
                              auth_password="authpass123")
        with self.assertRaises(SnmpError) as ctx:
            snmp_get(self.HOST, None, [OID_SYS_DESCR], version="3", v3=mapping,
                     retries=0, timeout=1.0, send_fn=agent)
        msg = str(ctx.exception)
        self.assertIn("时间窗口", msg)
        self.assertIn("usmStatsNotInTimeWindows", msg)
        self.assertEqual(len(agent.requests), 1 + 1 + snmp_v3.MAX_SYNC_RETRIES)
        self.assertEqual([r["boots"] for r in agent.requests], [0, 7, 8, 9])

    def test_v3_unknown_engine_once_recovers(self):
        new_engine = bytes.fromhex("800000000000000000000003")
        agent = _agent(auth_protocol="sha256", auth_password="authpass123",
                       unknown_engine_once=True, next_engine_id=new_engine)
        mapping = _v3_mapping(auth_protocol="sha256",
                              auth_password="authpass123")
        out = snmp_get(self.HOST, None, self.OIDS, version="3", v3=mapping,
                       retries=0, timeout=1.0, send_fn=agent)
        self.assertEqual(out, self.EXPECTED)
        self.assertEqual(len(agent.requests), 3)
        self.assertEqual([r["engine_id"] for r in agent.requests],
                         [b"", ENGINE_ID, new_engine])
        self.assertEqual([r["flags"] for r in agent.requests], [0x04, 0x05, 0x05])
        self.assertEqual([r["boots"] for r in agent.requests], [0, 7, 9])
        self.assertLessEqual(abs(agent.requests[2]["time"] - 100500), 60)
        self.assertEqual(agent.engine_id, new_engine)

    def test_v3_persistent_unknown_engine_is_bounded(self):
        agent = _agent(auth_protocol="sha256", auth_password="authpass123",
                       unknown_engine_always=True)
        mapping = _v3_mapping(auth_protocol="sha256",
                              auth_password="authpass123")
        with self.assertRaises(SnmpError) as ctx:
            snmp_get(self.HOST, None, [OID_SYS_DESCR], version="3", v3=mapping,
                     retries=0, timeout=1.0, send_fn=agent)
        msg = str(ctx.exception)
        self.assertIn("引擎 ID 无法同步", msg)
        self.assertIn("usmStatsUnknownEngineIDs", msg)
        self.assertEqual(len(agent.requests), 1 + 1 + snmp_v3.MAX_SYNC_RETRIES)

    def test_v3_report_errors_map_to_clear_chinese_errors(self):
        # (case, agent overrides, client mapping overrides, expected fragments)
        cases = [
            ("wrong-auth-password",
             dict(auth_protocol="sha256", auth_password="authpass123"),
             dict(auth_protocol="sha256", auth_password="WrongAuthPass999"),
             ["认证失败", "usmStatsWrongDigests", "snmp_v3_auth_password"]),
            ("wrong-auth-protocol",
             dict(auth_protocol="sha256", auth_password="authpass123"),
             dict(auth_protocol="sha1", auth_password="authpass123"),
             ["认证失败", "usmStatsWrongDigests", "snmp_v3_auth_protocol"]),
            ("wrong-user",
             dict(auth_protocol="sha256", auth_password="authpass123"),
             dict(user="bob", auth_protocol="sha256",
                  auth_password="authpass123"),
             ["认证失败", "usmStatsUnknownUserNames", "bob", "snmp_v3_user"]),
            ("wrong-priv-password",
             dict(auth_protocol="sha256", auth_password="authpass123",
                  priv_protocol="aes256", priv_password="privpass123"),
             dict(auth_protocol="sha256", auth_password="authpass123",
                  priv_protocol="aes256", priv_password="WrongPrivPass999"),
             ["解密失败", "usmStatsDecryptionErrors", "snmp_v3_priv_password"]),
            ("wrong-priv-protocol",
             dict(auth_protocol="sha256", auth_password="authpass123",
                  priv_protocol="aes256", priv_password="privpass123"),
             dict(auth_protocol="sha256", auth_password="authpass123",
                  priv_protocol="aes128", priv_password="privpass123"),
             ["解密失败", "usmStatsDecryptionErrors", "snmp_v3_priv_protocol"]),
            ("wrong-des-priv-password",
             dict(auth_protocol="sha1", auth_password="authpass123",
                  priv_protocol="des", priv_password="privpass123"),
             dict(auth_protocol="sha1", auth_password="authpass123",
                  priv_protocol="des", priv_password="WrongPrivPass999"),
             ["解密失败", "usmStatsDecryptionErrors", "snmp_v3_priv_password"]),
            ("wrong-des-priv-protocol",
             dict(auth_protocol="sha1", auth_password="authpass123",
                  priv_protocol="des", priv_password="privpass123"),
             dict(auth_protocol="sha1", auth_password="authpass123",
                  priv_protocol="aes128", priv_password="privpass123"),
             ["解密失败", "usmStatsDecryptionErrors", "snmp_v3_priv_protocol"]),
            ("unsupported-sec-level",
             dict(auth_protocol="sha256", auth_password="authpass123"),
             dict(user="alice"),  # client noAuthNoPriv vs agent authNoPriv
             ["安全级别", "usmStatsUnsupportedSecLevels", "noAuthNoPriv"]),
        ]
        for label, agent_over, mapping_over, fragments in cases:
            with self.subTest(case=label):
                agent = _agent(**agent_over)
                mapping = _v3_mapping(**mapping_over)
                with self.assertRaises(SnmpError) as ctx:
                    snmp_get(self.HOST, None, [OID_SYS_DESCR], version="3",
                             v3=mapping, retries=0, timeout=1.0, send_fn=agent)
                msg = str(ctx.exception)
                for fragment in fragments:
                    self.assertIn(fragment, msg)
                for secret in ("WrongAuthPass999", "WrongPrivPass999",
                               "authpass123", "privpass123"):
                    self.assertNotIn(secret, msg)
                # discovery + one rejected request, no auth/priv downgrade loops
                self.assertEqual(len(agent.requests), 2)

    def test_v3_tampered_response_auth_is_rejected(self):
        for priv_protocol in (None, "aes128", "des"):
            with self.subTest(priv_protocol=priv_protocol):
                agent = _agent(auth_protocol="sha256",
                               auth_password="authpass123",
                               priv_protocol=priv_protocol,
                               priv_password=("privpass123" if priv_protocol else None),
                               response_tamper_auth=True)
                mapping = _v3_mapping(auth_protocol="sha256",
                                      auth_password="authpass123",
                                      priv_protocol=priv_protocol,
                                      priv_password=("privpass123" if priv_protocol else None))
                with self.assertRaises(SnmpError) as ctx:
                    snmp_get(self.HOST, None, [OID_SYS_DESCR], version="3",
                             v3=mapping, retries=0, timeout=1.0, send_fn=agent)
                msg = str(ctx.exception)
                self.assertIn("认证校验失败", msg)
                self.assertIn("HMAC", msg)
                self.assertEqual(len(agent.requests), 2)

    def test_v3_response_msgid_mismatch_is_rejected(self):
        agent = _agent(auth_protocol="sha256", auth_password="authpass123",
                       response_msgid_override=654321)
        mapping = _v3_mapping(auth_protocol="sha256",
                              auth_password="authpass123")
        with self.assertRaises(SnmpError) as ctx:
            snmp_get(self.HOST, None, [OID_SYS_DESCR], version="3", v3=mapping,
                     retries=0, timeout=1.0, send_fn=agent)
        msg = str(ctx.exception)
        self.assertIn("msgID 不匹配", msg)
        self.assertIn("654321", msg)
        self.assertEqual(len(agent.requests), 2)

    def test_v3_response_security_level_downgrade_is_rejected(self):
        cases = [
            # authNoPriv session, agent answers unsigned (flags=0).
            (dict(auth_protocol="sha256", auth_password="authpass123",
                  response_flags_override=0),
             dict(auth_protocol="sha256", auth_password="authpass123"),
             "authNoPriv"),
            # authPriv session, agent answers auth-only plaintext (flags=0x01).
            (dict(auth_protocol="sha256", auth_password="authpass123",
                  priv_protocol="aes128", priv_password="privpass123",
                  response_flags_override=0x01),
             dict(auth_protocol="sha256", auth_password="authpass123",
                  priv_protocol="aes128", priv_password="privpass123"),
             "authPriv"),
        ]
        for agent_over, mapping_over, level in cases:
            with self.subTest(level=level):
                agent = _agent(**agent_over)
                mapping = _v3_mapping(**mapping_over)
                with self.assertRaises(SnmpError) as ctx:
                    snmp_get(self.HOST, None, [OID_SYS_DESCR], version="3",
                             v3=mapping, retries=0, timeout=1.0, send_fn=agent)
                msg = str(ctx.exception)
                self.assertIn("安全级别", msg)
                self.assertIn(level, msg)
                self.assertIn("响应 msgFlags", msg)
                self.assertEqual(len(agent.requests), 2)

    def test_v3_real_udp_loopback_authpriv_roundtrip(self):
        agent = _agent(auth_protocol="sha256", auth_password="authpass123",
                       priv_protocol="aes128", priv_password="privpass123")
        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server.bind(("127.0.0.1", 0))
        server.settimeout(0.2)
        port = server.getsockname()[1]
        stop = threading.Event()
        errors = []

        def serve():
            try:
                while not stop.is_set():
                    try:
                        data, addr = server.recvfrom(65535)
                    except socket.timeout:
                        continue
                    server.sendto(agent(data), addr)
            except Exception as exc:  # noqa: BLE001 - surfaced by the test
                errors.append(exc)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            mapping = _v3_mapping(auth_protocol="sha256",
                                  auth_password="authpass123",
                                  priv_protocol="aes128",
                                  priv_password="privpass123")
            out = snmp_get("127.0.0.1", None, self.OIDS, port=port,
                           timeout=1.5, retries=0, version="3", v3=mapping)
        finally:
            stop.set()
            thread.join(3.0)
            server.close()
        if errors:
            self.fail(f"UDP fake agent failed: {errors!r}")
        self.assertFalse(thread.is_alive())
        self.assertEqual(out, self.EXPECTED)
        self.assertEqual(len(agent.requests), 2)
        self.assertEqual(agent.requests[0]["flags"], 0x04)
        self.assertEqual(agent.requests[0]["engine_id"], b"")
        self.assertEqual(agent.requests[1]["flags"], 0x07)
        self.assertEqual(agent.requests[1]["engine_id"], ENGINE_ID)
        self.assertIsNotNone(agent.requests[1]["encrypted"])
        self.assertEqual(agent.requests[1]["pdu_type"], PDU_GET)
        self.assertEqual([oid for oid, _v in agent.requests[1]["varbinds"]],
                         self.OIDS)


if __name__ == "__main__":
    unittest.main()
