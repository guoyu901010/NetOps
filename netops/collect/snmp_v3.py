"""SNMPv3 / USM codec and session support for the read-only NetOps collector.

This module implements the small, read-only slice of SNMPv3 needed to poll
switches and routers: RFC 3412 message framing, RFC 3414 USM (engine
discovery, time window, msgID pairing, HMAC-MD5 / HMAC-SHA-1 authentication),
RFC 7860 HMAC-SHA-2 authentication protocols (truncated MACs), AES-CFB
privacy (RFC 3826 AES-128; the common AES-192 / AES-256 extensions) and
RFC 3414 CBC-DES privacy (``des`` / ``des-cbc``).  Only GET / GETNEXT /
GETBULK requests are ever built; nothing is written to the device.

Public API
----------
* :class:`SnmpV3Config` -- validated noAuthNoPriv / authNoPriv / authPriv
  configuration (user, auth protocol+password, priv protocol+password, context).
* :class:`SnmpV3Session` -- message building/validation plus engine discovery,
  msgID pairing, time-window resynchronisation and report handling.
* :func:`encode_v3_message` / :func:`decode_v3_message` -- SNMPv3 message codec
  (structural decode; authentication/decryption is done by the session).
* :func:`password_to_key` / :func:`localize_key` / :func:`derive_key` -- USM key
  derivation (RFC 3414 A.2 / A.3, RFC 7860).
* :func:`aes_cfb_encrypt` / :func:`aes_cfb_decrypt` -- AES-CFB-128 (cryptography).
* :func:`des_cbc_encrypt` / :func:`des_cbc_decrypt` -- single DES-CBC via
  TripleDES(K,K,K) (cryptography; RFC 3414 §8.1.1.2/8.1.1.3).

Scope / limitations
--------------------
* Auth protocols: none, md5, sha/sha1, sha224, sha256, sha384, sha512.
  MAC lengths follow RFC 3414 (12 bytes for MD5/SHA-1) and RFC 7860 (16/24/32/48
  bytes for SHA-224/256/384/512).  Password minimum length is not enforced here
  (agents may reject short passwords with usmStatsWrongDigests).
* Privacy protocols: none, aes/aes128, aes192, aes256, des (aliases des-cbc /
  cbc-des).  AES-CFB uses the RFC 3826 IV = salt(8) || engineBoots(4) ||
  engineTime(4).  AES-192/256 need a privacy key longer than the localized key
  of MD5/SHA-1/SHA-224; in that case the key is deterministically extended with
  repeated H(Kul) chaining (a non-standard but widely used extension) and
  truncated.  For guaranteed standard interoperability prefer SHA-256 or
  stronger with AES-192/256.
* DES-CBC (RFC 3414 §8.1.1.1 / §8.1.1.2 / §8.1.1.3, privacy protocol
  usmDESPrivProtocol) is supported in authPriv:
  - The privacy secret is the localized privacy key (localized with the
    *authentication* protocol hash, exactly as for AES) truncated to its first
    16 octets.  RFC 3414 A.5.2 states this explicitly for SHA-1's 20-octet
    localized key; MD5 already yields 16 octets.  SHA-2 auth hashes (>= 28
    octets) are truncated to 16 by the same rule (extension beyond RFC 3414;
    for classic DES interoperability prefer auth md5 or sha/sha1).
  - First 8 octets of that 16-octet secret = DES key (single DES, 56 effective
    bits); last 8 octets = pre-IV.
  - msgPrivacyParameters = salt(8) = engineBoots(4, MSB first) || local 32-bit
    counter(4, MSB first); the session increments the counter per message.
    IV = pre-IV XOR salt.  (AES salts its 8-byte value differently: AES IV =
    salt || boots || time, and privacyParameters carries that 8-byte salt.)
  - The ScopedPDU is padded at the end to an 8-octet multiple for CBC; RFC 3414
    says the pad value is irrelevant.  We pad with zero octets on encryption
    and ignore the padding on decryption by honouring the ScopedPDU BER outer
    length (trailing leftovers beyond 7 octets are rejected).
  - Cryptography uses TripleDES(K,K,K) (EDE with identical keys equals single
    DES; bare DES is no longer exposed).  DES requires the cryptography
    package just like AES.
* 3DES is NOT a standard USM privacy protocol (RFC 3414 defines CBC-DES only)
  and is not implemented; ``3des``/``des3`` configuration is rejected with a
  clear Chinese error pointing at des/aes instead of being silently mapped.
* Transport is the plain UDP ``send_fn(bytes) -> bytes`` used by
  :mod:`netops.collect.snmp` (timeouts/retries handled by ``_exchange``).
* v3 reports are mapped to clear Chinese errors; usmStatsUnknownEngineIDs and
  usmStatsNotInTimeWindows are recovered from with bounded retries.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import random
import time
from typing import Any, Callable, Iterable, Mapping, NamedTuple

from . import snmp as _snmp

SnmpError = _snmp.SnmpError

SNMP_VERSION_3 = 3
USM_SECURITY_MODEL = 3
PDU_REPORT = 0xA8

FLAG_AUTH = 0x01
FLAG_PRIV = 0x02
FLAG_REPORTABLE = 0x04

DEFAULT_MSG_MAX_SIZE = 65507
TIME_WINDOW_SECONDS = 150
MAX_SYNC_RETRIES = 2

OID_USM_STATS_UNSUPPORTED_SEC_LEVELS = '1.3.6.1.6.3.15.1.1.1.0'
OID_USM_STATS_NOT_IN_TIME_WINDOWS = '1.3.6.1.6.3.15.1.1.2.0'
OID_USM_STATS_UNKNOWN_USER_NAMES = '1.3.6.1.6.3.15.1.1.3.0'
OID_USM_STATS_UNKNOWN_ENGINE_IDS = '1.3.6.1.6.3.15.1.1.4.0'
OID_USM_STATS_WRONG_DIGESTS = '1.3.6.1.6.3.15.1.1.5.0'
OID_USM_STATS_DECRYPTION_ERRORS = '1.3.6.1.6.3.15.1.1.6.0'

USM_STATS_OIDS = {
    OID_USM_STATS_UNSUPPORTED_SEC_LEVELS: 'usmStatsUnsupportedSecLevels',
    OID_USM_STATS_NOT_IN_TIME_WINDOWS: 'usmStatsNotInTimeWindows',
    OID_USM_STATS_UNKNOWN_USER_NAMES: 'usmStatsUnknownUserNames',
    OID_USM_STATS_UNKNOWN_ENGINE_IDS: 'usmStatsUnknownEngineIDs',
    OID_USM_STATS_WRONG_DIGESTS: 'usmStatsWrongDigests',
    OID_USM_STATS_DECRYPTION_ERRORS: 'usmStatsDecryptionErrors',
}


# ---------------------------------------------------------------------------
# Protocol tables / configuration
# ---------------------------------------------------------------------------
class _AuthProto(NamedTuple):
    name: str
    digest: str
    mac_len: int
    key_len: int


class _PrivProto(NamedTuple):
    name: str
    cipher: str
    key_len: int
    block_size: int


_AUTH_PROTOCOLS: dict[str, _AuthProto] = {
    'md5': _AuthProto('md5', 'md5', 12, 16),
    'sha1': _AuthProto('sha1', 'sha1', 12, 20),
    'sha224': _AuthProto('sha224', 'sha224', 16, 28),
    'sha256': _AuthProto('sha256', 'sha256', 24, 32),
    'sha384': _AuthProto('sha384', 'sha384', 32, 48),
    'sha512': _AuthProto('sha512', 'sha512', 48, 64),
}

_PRIV_PROTOCOLS: dict[str, _PrivProto] = {
    'aes128': _PrivProto('aes128', 'aes', 16, 16),
    'aes192': _PrivProto('aes192', 'aes', 24, 16),
    'aes256': _PrivProto('aes256', 'aes', 32, 16),
    # RFC 3414 CBC-DES: the 16-octet USM secret = first 8 key + last 8 pre-IV.
    'des': _PrivProto('des', 'des', 16, 8),
}

_AUTH_CHOICES = 'none/md5/sha/sha1/sha224/sha256/sha384/sha512'
_PRIV_CHOICES = 'none/aes/aes128/aes192/aes256/des'


def normalize_auth_protocol(value: Any) -> str | None:
    '''Normalize an auth-protocol selector -> canonical name or None (none).'''
    if value is None:
        return None
    if isinstance(value, _AuthProto):
        return value.name
    if not isinstance(value, str):
        raise SnmpError(f'不支持的 SNMPv3 认证协议: {value!r}（支持 {_AUTH_CHOICES}）')
    text = value.strip().lower().replace('-', '').replace('_', '').replace(' ', '')
    if text in ('', 'none', 'noauth'):
        return None
    if text.startswith('hmac'):
        text = text[4:]
    if text == 'sha':
        text = 'sha1'
    if text not in _AUTH_PROTOCOLS:
        raise SnmpError(f'不支持的 SNMPv3 认证协议: {value!r}（支持 {_AUTH_CHOICES}）')
    return text


def normalize_priv_protocol(value: Any) -> str | None:
    '''Normalize a privacy-protocol selector -> canonical name or None (none).'''
    if value is None:
        return None
    if isinstance(value, _PrivProto):
        return value.name
    if not isinstance(value, str):
        raise SnmpError(f'不支持的 SNMPv3 隐私协议: {value!r}（支持 {_PRIV_CHOICES}）')
    text = value.strip().lower().replace('-', '').replace('_', '').replace(' ', '')
    if text in ('', 'none', 'nopriv'):
        return None
    if text in ('des', 'descbc', 'cbcdes'):  # RFC 3414 CBC-DES (des / des-cbc)
        return 'des'
    if text in ('des3', '3des', 'tripledes', 'desede', 'tripledesede'):
        raise SnmpError(
            'SNMPv3 隐私协议 3DES 不是标准 USM 隐私协议（RFC 3414 仅定义 CBC-DES）；'
            '请使用 des（或 des-cbc）或 aes/aes128/aes192/aes256'
        )
    aliases = {'aes': 'aes128', 'aes128': 'aes128', 'aes192': 'aes192',
               'aes256': 'aes256'}
    if text not in aliases:
        raise SnmpError(f'不支持的 SNMPv3 隐私协议: {value!r}（支持 {_PRIV_CHOICES}；des 可写作 des-cbc）')
    return aliases[text]


def _auth_proto_of(protocol: Any) -> _AuthProto | None:
    name = normalize_auth_protocol(protocol)
    return _AUTH_PROTOCOLS[name] if name else None


def _priv_proto_of(protocol: Any) -> _PrivProto | None:
    name = normalize_priv_protocol(protocol)
    return _PRIV_PROTOCOLS[name] if name else None


def _is_blank(value: Any) -> bool:
    return value is None or value == '' or value == b''


def _password_bytes(value: Any, field: str) -> bytes:
    if isinstance(value, str):
        data = value.encode('utf-8')
    elif isinstance(value, (bytes, bytearray, memoryview)):
        data = bytes(value)
    else:
        raise SnmpError(f'{field} 必须是字符串或 bytes，实际 {type(value).__name__}')
    if not data:
        raise SnmpError(f'{field} 不能为空')
    return data


class SnmpV3Config:
    '''Validated SNMPv3/USM security settings (never serialized to evidence).

    ``user`` maps to ``snmp_v3_user`` (falling back to ``user``);
    ``auth_protocol`` to ``snmp_v3_auth_protocol`` (none/md5/sha/sha1/sha224/
    sha256/sha384/sha512); ``auth_password`` to ``snmp_v3_auth_password``;
    ``priv_protocol`` to ``snmp_v3_priv_protocol`` (none/aes/aes128/aes192/
    aes256/des; des-cbc is accepted as an alias of des; 3DES is not a standard
    USM protocol and raises a clear unsupported error); ``priv_password`` to
    ``snmp_v3_priv_password``; ``context`` to ``snmp_v3_context`` (default '').
    '''

    __slots__ = ('user', 'auth_protocol', 'auth_password',
                 'priv_protocol', 'priv_password', 'context')

    def __init__(self, user: Any, auth_protocol: Any = 'none',
                 auth_password: Any = None, priv_protocol: Any = 'none',
                 priv_password: Any = None, context: Any = '') -> None:
        if isinstance(user, (bytes, bytearray, memoryview)):
            try:
                user_text = bytes(user).decode('utf-8')
            except UnicodeDecodeError as exc:
                raise SnmpError('SNMPv3 用户名必须是有效的 UTF-8 字符串') from exc
        elif isinstance(user, str):
            user_text = user
        else:
            raise SnmpError('缺少 SNMPv3 用户名：snmp_v3_user（或 user）必须是字符串')
        user_text = user_text.strip()
        if not user_text:
            raise SnmpError('缺少 SNMPv3 用户名：请设置 snmp_v3_user（或 user）')
        if len(user_text.encode('utf-8')) > 32:
            raise SnmpError('SNMPv3 用户名过长：snmp_v3_user（或 user）最多 32 字节（USM userName）')

        auth_name = normalize_auth_protocol(auth_protocol)
        priv_name = normalize_priv_protocol(priv_protocol)
        auth_pw: bytes | None = None
        priv_pw: bytes | None = None
        if auth_name is None:
            if not _is_blank(auth_password):
                raise SnmpError(
                    '已配置 SNMPv3 认证密码，但认证协议为 none：'
                    f'请设置 snmp_v3_auth_protocol（{_AUTH_CHOICES}）'
                )
        else:
            if _is_blank(auth_password):
                raise SnmpError(
                    f'SNMPv3 认证协议 {auth_name} 需要 snmp_v3_auth_password（认证密码不能为空）'
                )
            auth_pw = _password_bytes(auth_password, 'snmp_v3_auth_password')
        if priv_name is not None:
            if auth_name is None:
                raise SnmpError(
                    f'SNMPv3 隐私协议 {priv_name}（authPriv）必须同时启用认证：'
                    '请设置 snmp_v3_auth_protocol 与 snmp_v3_auth_password'
                    '（USM 不支持 noAuthPriv）'
                )
            if _is_blank(priv_password):
                raise SnmpError(
                    f'SNMPv3 隐私协议 {priv_name} 需要 snmp_v3_priv_password（隐私密码不能为空）'
                )
            priv_pw = _password_bytes(priv_password, 'snmp_v3_priv_password')
        elif not _is_blank(priv_password):
            raise SnmpError(
                '已配置 SNMPv3 隐私密码，但隐私协议为 none：'
                f'请设置 snmp_v3_priv_protocol（{_PRIV_CHOICES}）'
            )
        if context is None:
            context_text = ''
        elif isinstance(context, str):
            context_text = context
        elif isinstance(context, (bytes, bytearray, memoryview)):
            context_text = bytes(context).decode('utf-8', 'replace')
        else:
            raise SnmpError('snmp_v3_context 必须是字符串')

        self.user = user_text
        self.auth_protocol = auth_name
        self.auth_password = auth_pw
        self.priv_protocol = priv_name
        self.priv_password = priv_pw
        self.context = context_text

    @property
    def has_auth(self) -> bool:
        return self.auth_protocol is not None

    @property
    def has_priv(self) -> bool:
        return self.priv_protocol is not None

    @property
    def security_level(self) -> str:
        if self.priv_protocol is not None:
            return 'authPriv'
        if self.auth_protocol is not None:
            return 'authNoPriv'
        return 'noAuthNoPriv'

    def __repr__(self) -> str:  # never include passwords
        return (f'SnmpV3Config(user={self.user!r}, '
                f'auth_protocol={self.auth_protocol!r}, '
                f'priv_protocol={self.priv_protocol!r}, context={self.context!r})')

    @classmethod
    def from_mapping(cls, mapping: Mapping[str, Any] | 'SnmpV3Config') -> 'SnmpV3Config':
        '''Build from a device/config mapping using the ``snmp_v3_*`` keys.

        Short aliases (``user``, ``auth_protocol``, ``auth_password``,
        ``priv_protocol``, ``priv_password``, ``context``) are accepted too;
        the canonical ``snmp_v3_*`` names win when both are present.
        '''
        if isinstance(mapping, SnmpV3Config):
            return mapping
        if not isinstance(mapping, Mapping):
            raise SnmpError('SNMPv3 配置必须是 dict 或 SnmpV3Config')

        def pick(*keys: str) -> Any:
            for key in keys:
                if key in mapping and mapping[key] is not None:
                    return mapping[key]
            return None

        auth_protocol = pick('snmp_v3_auth_protocol', 'auth_protocol')
        priv_protocol = pick('snmp_v3_priv_protocol', 'priv_protocol')
        return cls(
            user=pick('snmp_v3_user', 'user'),
            auth_protocol='none' if auth_protocol is None else auth_protocol,
            auth_password=pick('snmp_v3_auth_password', 'auth_password'),
            priv_protocol='none' if priv_protocol is None else priv_protocol,
            priv_password=pick('snmp_v3_priv_password', 'priv_password'),
            context=pick('snmp_v3_context', 'context'),
        )


# ---------------------------------------------------------------------------
# USM key derivation (RFC 3414 A.2 / A.3, RFC 7860)
# ---------------------------------------------------------------------------
def password_to_key(password: str | bytes, protocol: Any) -> bytes:
    '''RFC 3414 A.2: hash 1,048,576 octets of the repeated password (Ku).'''
    proto = _auth_proto_of(protocol)
    if proto is None:
        raise SnmpError('SNMPv3 密钥派生需要认证协议（不能为 none）')
    data = _password_bytes(password, 'SNMPv3 密码')
    repeated = (data * (1048576 // len(data) + 1))[:1048576]
    return hashlib.new(proto.digest, repeated).digest()


def localize_key(ku: bytes, engine_id: bytes, protocol: Any) -> bytes:
    '''RFC 3414 A.2: Kul = H(Ku || engineID || Ku).'''
    proto = _auth_proto_of(protocol)
    if proto is None:
        raise SnmpError('SNMPv3 密钥本地化需要认证协议（不能为 none）')
    if not isinstance(ku, (bytes, bytearray, memoryview)):
        raise SnmpError('SNMPv3 Ku 必须是 bytes')
    if not isinstance(engine_id, (bytes, bytearray, memoryview)):
        raise SnmpError('SNMPv3 engineID 必须是 bytes')
    ku_bytes = bytes(ku)
    engine_bytes = bytes(engine_id)
    return hashlib.new(proto.digest, ku_bytes + engine_bytes + ku_bytes).digest()


def derive_key(password: str | bytes, engine_id: bytes, protocol: Any) -> bytes:
    '''Combined password-to-key + localization -> Kul for ``engine_id``.'''
    return localize_key(password_to_key(password, protocol), engine_id, protocol)


def _privacy_key(priv_password: str | bytes, engine_id: bytes,
                 auth_proto: _AuthProto, priv_proto: _PrivProto) -> bytes:
    '''Privacy key material for ``priv_proto`` from the privacy password.

    The password is converted/localized exactly like an authentication key
    using the *authentication* protocol hash (RFC 3414 §2.6 / §8.2.1).
    The required material length is the protocol's ``key_len``:

    * DES-CBC: 16 octets.  RFC 3414 A.5.2 explicitly truncates SHA-1's
      20-octet localized key to the first 16 octets for DES; MD5 already
      yields 16.  First 8 octets = DES key, last 8 = pre-IV (see
      :func:`_des_key_iv`).  SHA-2 auth hashes (>= 28 octets) are truncated
      to 16 by the same rule (extension beyond RFC 3414).
    * AES-128: 16 octets (every supported hash provides at least 16, so it is
      the localized key prefix).
    * AES-192/256: 24/32 octets.  SHA-256/384/512 provide them directly; with
      MD5/SHA-1/SHA-224 the localized key is shorter than the cipher key and
      is deterministically extended as Kul || H(Kul) || ... (non-standard
      extension; use SHA-256+ for standard-sized keys).
    '''
    material = derive_key(priv_password, engine_id, auth_proto)
    need = priv_proto.key_len
    if len(material) >= need:
        return material[:need]
    out = bytearray(material)
    previous = material
    while len(out) < need:
        previous = hashlib.new(auth_proto.digest, previous).digest()
        out.extend(previous)
    return bytes(out[:need])


# ---------------------------------------------------------------------------
# AES-CFB-128 privacy (RFC 3826)
# ---------------------------------------------------------------------------
def _require_aes() -> tuple[Any, Any, Any]:
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
    except Exception as exc:  # ImportError / binary load failure
        raise SnmpError(
            'SNMPv3 隐私加密需要 cryptography 依赖（未安装或无法导入）；'
            '请安装 cryptography 或改用 authNoPriv/noAuthNoPriv'
        ) from exc
    cfb_mode: Any = None
    try:  # cryptography >= 43 moved (deprecated) CFB into decrepit
        from cryptography.hazmat.decrepit.ciphers import modes as decrepit_modes
        cfb_mode = decrepit_modes.CFB
    except Exception:
        from cryptography.hazmat.primitives.ciphers import modes as legacy_modes
        cfb_mode = legacy_modes.CFB
    return Cipher, algorithms, cfb_mode


def _check_aes_params(key: Any, iv: Any) -> None:
    if not isinstance(key, (bytes, bytearray, memoryview)) or len(key) not in (16, 24, 32):
        raise SnmpError('AES 密钥长度必须为 16/24/32 字节')
    if not isinstance(iv, (bytes, bytearray, memoryview)) or len(iv) != 16:
        raise SnmpError('AES-CFB IV 长度必须为 16 字节')


def aes_cfb_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    '''AES-CFB-128 encryption (no padding, 16-byte segment size).'''
    _check_aes_params(key, iv)
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise SnmpError('AES-CFB 明文必须是 bytes')
    payload = bytes(data)
    if not payload:
        return b''
    Cipher, algorithms, cfb_mode = _require_aes()
    encryptor = Cipher(algorithms.AES(bytes(key)), cfb_mode(bytes(iv))).encryptor()
    return encryptor.update(payload) + encryptor.finalize()


def aes_cfb_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    '''AES-CFB-128 decryption (exact inverse of :func:`aes_cfb_encrypt`).'''
    _check_aes_params(key, iv)
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise SnmpError('AES-CFB 密文必须是 bytes')
    payload = bytes(data)
    if not payload:
        return b''
    Cipher, algorithms, cfb_mode = _require_aes()
    decryptor = Cipher(algorithms.AES(bytes(key)), cfb_mode(bytes(iv))).decryptor()
    return decryptor.update(payload) + decryptor.finalize()


def _privacy_iv(salt: bytes, engine_boots: int, engine_time: int) -> bytes:
    if not isinstance(salt, (bytes, bytearray, memoryview)) or len(salt) != 8:
        raise SnmpError('SNMPv3 隐私参数（salt）长度必须为 8 字节')
    if not (0 <= engine_boots <= 0x7FFFFFFF) or not (0 <= engine_time <= 0x7FFFFFFF):
        raise SnmpError(f'SNMPv3 引擎时间参数非法: boots={engine_boots}, time={engine_time}')
    return bytes(salt) + int(engine_boots).to_bytes(4, 'big') + int(engine_time).to_bytes(4, 'big')


def _encrypt_scoped_pdu(scoped_pdu: bytes, *, engine_boots: int, engine_time: int,
                        priv_key: bytes, salt: bytes) -> tuple[bytes, bytes]:
    iv = _privacy_iv(salt, engine_boots, engine_time)
    return aes_cfb_encrypt(priv_key, iv, scoped_pdu), bytes(salt)


# ---------------------------------------------------------------------------
# DES-CBC privacy (RFC 3414 §8.1.1; usmDESPrivProtocol)
# ---------------------------------------------------------------------------
def _require_des() -> tuple[Any, Any, Any]:
    '''Return (Cipher, TripleDES, CBC) from cryptography for single DES.

    Bare DES is not exposed by cryptography; TripleDES(K, K, K) (EDE with
    identical keys) is mathematically single DES.  The 24-byte repeated key
    avoids cryptography's deprecated 8-byte single-key TripleDES form.
    '''
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, modes as prim_modes
    except Exception as exc:  # ImportError / binary load failure
        raise SnmpError(
            'SNMPv3 DES 隐私加密需要 cryptography 依赖（未安装或无法导入）；'
            '请安装 cryptography 或改用 AES/authNoPriv/noAuthNoPriv'
        ) from exc
    tdes_cls: Any = None
    try:  # cryptography >= 43 moved (deprecated) TripleDES into decrepit
        from cryptography.hazmat.decrepit.ciphers import algorithms as decrepit_algorithms
        tdes_cls = decrepit_algorithms.TripleDES
    except Exception:
        try:
            from cryptography.hazmat.primitives.ciphers import algorithms as legacy_algorithms
            tdes_cls = legacy_algorithms.TripleDES
        except Exception as exc:
            raise SnmpError(
                '当前 cryptography 版本不提供 TripleDES，无法实现 DES-CBC；'
                '请安装带 TripleDES 的 cryptography 或改用 AES'
            ) from exc
    try:
        from cryptography.hazmat.decrepit.ciphers import modes as decrepit_modes
        cbc_mode = decrepit_modes.CBC
    except Exception:
        cbc_mode = prim_modes.CBC
    return Cipher, tdes_cls, cbc_mode


def _check_des_params(key: Any, iv: Any) -> None:
    if not isinstance(key, (bytes, bytearray, memoryview)) or len(key) != 8:
        raise SnmpError('DES 密钥必须为 8 字节')
    if not isinstance(iv, (bytes, bytearray, memoryview)) or len(iv) != 8:
        raise SnmpError('DES-CBC IV 必须为 8 字节')


def des_cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    '''Single DES-CBC encryption (RFC 3414 §8.1.1.2) with zero padding.

    ``key``/``iv`` are 8 octets.  ``data`` is padded with zero octets at the
    end only when its length is not already a multiple of 8 (RFC 3414: the
    pad value is irrelevant; decryption ignores it).  Single DES is computed
    as TripleDES(K, K, K).
    '''
    _check_des_params(key, iv)
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise SnmpError('DES-CBC 明文必须是 bytes')
    payload = bytes(data)
    if not payload:
        return b''
    pad = (-len(payload)) % 8
    if pad:
        payload += b'\x00' * pad
    Cipher, tdes_cls, cbc_mode = _require_des()
    encryptor = Cipher(tdes_cls(bytes(key) * 3), cbc_mode(bytes(iv))).encryptor()
    return encryptor.update(payload) + encryptor.finalize()


def des_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    '''Single DES-CBC decryption (RFC 3414 §8.1.1.3).

    The ciphertext length must be an integral multiple of 8 octets (otherwise
    a clear :class:`SnmpError` is raised).  Returned plaintext may include the
    sender's trailing CBC padding (0..7 octets); callers that parse a
    ScopedPDU strip it by the BER outer length (see
    :func:`decrypt_scoped_pdu`).
    '''
    _check_des_params(key, iv)
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise SnmpError('DES-CBC 密文必须是 bytes')
    payload = bytes(data)
    if not payload:
        return b''
    if len(payload) % 8 != 0:
        raise SnmpError(f'DES-CBC 密文长度必须为 8 的整数倍，实际 {len(payload)} 字节')
    Cipher, tdes_cls, cbc_mode = _require_des()
    decryptor = Cipher(tdes_cls(bytes(key) * 3), cbc_mode(bytes(iv))).decryptor()
    return decryptor.update(payload) + decryptor.finalize()


def _require_8byte_salt(value: Any, label: str = 'SNMPv3') -> bytes:
    '''Validate an 8-octet ``msgPrivacyParameters``/salt value -> bytes.'''
    if not isinstance(value, (bytes, bytearray, memoryview)) or len(value) != 8:
        raise SnmpError(f'{label} 隐私参数（salt）长度必须为 8 字节')
    return bytes(value)


def _des_salt(engine_boots: int, local_value: int) -> bytes:
    '''RFC 3414 §8.1.1.1 salt = engineBoots(4, MSB first) || local32(4, MSB first).'''
    if isinstance(engine_boots, bool) or not isinstance(engine_boots, int) or not 0 <= engine_boots <= 0x7FFFFFFF:
        raise SnmpError(f'SNMPv3 DES engineBoots 必须在 0..2147483647: {engine_boots!r}')
    if isinstance(local_value, bool) or not isinstance(local_value, int) or not 0 <= local_value <= 0xFFFFFFFF:
        raise SnmpError(f'SNMPv3 DES 本地计数器必须在 0..4294967295: {local_value!r}')
    return int(engine_boots).to_bytes(4, 'big') + int(local_value).to_bytes(4, 'big')


def _des_key_iv(priv_secret: bytes, salt: bytes) -> tuple[bytes, bytes]:
    '''RFC 3414 §8.1.1.1 DES key and IV from the 16-octet secret and 8-octet salt.

    First 8 octets of the secret = DES key; last 8 octets = pre-IV;
    IV = pre-IV XOR salt.  (For AES the IV is salt || boots || time instead
    and the salt is carried in msgPrivacyParameters; see :func:`_privacy_iv`.)
    '''
    if not isinstance(priv_secret, (bytes, bytearray, memoryview)) or len(priv_secret) != 16:
        raise SnmpError('DES 隐私密钥（secret）必须为 16 字节：前 8 字节 DES key、后 8 字节 pre-IV')
    salt_bytes = _require_8byte_salt(salt, 'DES')
    secret = bytes(priv_secret)
    pre_iv = secret[8:16]
    iv = bytes(a ^ b for a, b in zip(pre_iv, salt_bytes))
    return secret[:8], iv


def _encrypt_scoped_payload(scoped_pdu: bytes, *, priv_proto: _PrivProto,
                            priv_key: bytes, engine_boots: int, engine_time: int,
                            salt: bytes | None) -> tuple[bytes, bytes]:
    '''Encrypt a ScopedPDU by protocol -> (ciphertext, msgPrivacyParameters).'''
    if priv_proto.cipher == 'des':
        if salt is None:
            # Fixed per-message salt layout: boots || arbitrary local 32-bit id.
            salt = _des_salt(engine_boots, int.from_bytes(os.urandom(4), 'big'))
        salt_bytes = _require_8byte_salt(salt, 'DES')
        des_key, iv = _des_key_iv(priv_key, salt_bytes)
        return des_cbc_encrypt(des_key, iv, scoped_pdu), salt_bytes
    if salt is None:
        salt = os.urandom(8)
    salt_bytes = _require_8byte_salt(salt, 'SNMPv3')
    ciphertext, priv_params = _encrypt_scoped_pdu(
        scoped_pdu, engine_boots=engine_boots, engine_time=engine_time,
        priv_key=priv_key, salt=salt_bytes,
    )
    return ciphertext, priv_params


# ---------------------------------------------------------------------------
# SNMPv3 message codec (RFC 3412)
# ---------------------------------------------------------------------------
class V3Header(NamedTuple):
    msg_id: int
    msg_max_size: int
    msg_flags: int
    security_model: int


class UsmSecurityParameters(NamedTuple):
    engine_id: bytes
    engine_boots: int
    engine_time: int
    user_name: bytes
    auth_params: bytes
    priv_params: bytes


class ScopedPdu(NamedTuple):
    context_engine_id: bytes
    context_name: bytes
    pdu_type: int
    request_id: int
    error_status: int
    error_index: int
    varbinds: list[_snmp.VarBind]


class V3Message(NamedTuple):
    header: V3Header
    security: UsmSecurityParameters
    scoped_pdu: ScopedPdu | None
    encrypted_pdu: bytes | None
    msg_data_tag: int
    raw: bytes
    auth_params_span: tuple[int, int] | None


_PDU_TAGS = frozenset((_snmp.PDU_GET, _snmp.PDU_GETNEXT, _snmp.PDU_RESPONSE,
                       _snmp.PDU_GETBULK, PDU_REPORT))


def encode_scoped_pdu(context_engine_id: bytes, context_name: Any, pdu_bytes: bytes) -> bytes:
    '''Encode a plaintext ``ScopedPDU`` SEQUENCE around ``pdu_bytes``.'''
    if isinstance(context_engine_id, str):
        context_engine_id = context_engine_id.encode('utf-8')
    if not isinstance(context_engine_id, (bytes, bytearray, memoryview)):
        raise SnmpError('contextEngineID 必须是 bytes')
    if isinstance(context_name, str):
        context_bytes = context_name.encode('utf-8')
    elif isinstance(context_name, (bytes, bytearray, memoryview)):
        context_bytes = bytes(context_name)
    else:
        raise SnmpError('contextName 必须是字符串或 bytes')
    if not isinstance(pdu_bytes, (bytes, bytearray, memoryview)):
        raise SnmpError('ScopedPDU 的 PDU 必须是 bytes')
    body = (
        _snmp.encode_tlv(_snmp.TAG_OCTET_STRING, bytes(context_engine_id))
        + _snmp.encode_tlv(_snmp.TAG_OCTET_STRING, context_bytes)
        + bytes(pdu_bytes)
    )
    return _snmp.encode_tlv(_snmp.TAG_SEQUENCE, body)


def encode_request_pdu(pdu_type: int, request_id: int, oids: Iterable[str] | str,
                       *, non_repeaters: int = 0, max_repetitions: int = 0) -> bytes:
    '''Encode a GET / GETNEXT / GETBULK request PDU (all varbind values NULL).'''
    if pdu_type not in (_snmp.PDU_GET, _snmp.PDU_GETNEXT, _snmp.PDU_GETBULK):
        raise SnmpError(
            f'不支持的 SNMPv3 请求 PDU 类型: 0x{pdu_type:02X}（仅支持 GET/GETNEXT/GETBULK）'
        )
    if isinstance(request_id, bool) or not isinstance(request_id, int):
        raise SnmpError(f'request-id 必须是整数: {request_id!r}')
    if pdu_type == _snmp.PDU_GETBULK:
        field2 = _snmp._coerce_bulk_field('non_repeaters', non_repeaters)
        field3 = _snmp._coerce_bulk_field('max_repetitions', max_repetitions)
    else:
        field2 = 0
        field3 = 0
    if isinstance(oids, str):
        oid_list = [_snmp.normalize_oid(oids)]
    else:
        try:
            oid_list = [_snmp.normalize_oid(oid) for oid in oids]
        except TypeError as exc:
            raise SnmpError('oids 必须是 OID 字符串或字符串序列') from exc
    varbinds = b''.join(
        _snmp.encode_tlv(_snmp.TAG_SEQUENCE,
                         _snmp.encode_oid(oid)
                         + _snmp.encode_tlv(_snmp.TAG_NULL, b''))
        for oid in oid_list
    )
    body = (
        _snmp.encode_integer(request_id)
        + _snmp.encode_integer(field2)
        + _snmp.encode_integer(field3)
        + _snmp.encode_tlv(_snmp.TAG_SEQUENCE, varbinds)
    )
    return _snmp.encode_tlv(pdu_type, body)


def encode_v3_message(*, msg_id: int, msg_flags: int, engine_id: bytes,
                      engine_boots: int, engine_time: int, user_name: bytes | str,
                      scoped_pdu: bytes, msg_max_size: int = DEFAULT_MSG_MAX_SIZE,
                      auth_protocol: Any = None, auth_password: Any = None,
                      priv_protocol: Any = None, priv_password: Any = None,
                      salt: bytes | None = None) -> bytes:
    '''Encode one complete SNMPv3/USM message (request or response).

    ``scoped_pdu`` is the plaintext ``ScopedPDU`` TLV (see
    :func:`encode_scoped_pdu`); when ``msg_flags`` has :data:`FLAG_PRIV` it is
    encrypted into an OCTET STRING.  When ``msg_flags`` has :data:`FLAG_AUTH`
    the HMAC is computed over the whole message with a zeroed
    ``msgAuthenticationParameters`` field and truncated to the protocol MAC
    length.  ``salt`` (8 octets) may be injected for deterministic tests:
    for AES it is the random 8-octet salt (IV = salt || boots || time); for
    DES it must be the RFC 3414 salt = engineBoots(4) || local32(4) (IV =
    pre-IV XOR salt).  When omitted, AES uses ``os.urandom(8)`` and DES uses
    ``engineBoots(4) || os.urandom(4)``.  The encoder cannot update the
    session's DES counter; :class:`SnmpV3Session` supplies its own
    incrementing salt.
    '''
    if isinstance(msg_id, bool) or not isinstance(msg_id, int) or not 0 <= msg_id <= 0x7FFFFFFF:
        raise SnmpError(f'SNMPv3 msgID 必须在 0..2147483647: {msg_id!r}')
    if isinstance(msg_flags, bool) or not isinstance(msg_flags, int) or not 0 <= msg_flags <= 0xFF:
        raise SnmpError(f'SNMPv3 msgFlags 必须是 0..255 的整数: {msg_flags!r}')
    if isinstance(msg_max_size, bool) or not isinstance(msg_max_size, int) or not 484 <= msg_max_size <= 0x7FFFFFFF:
        raise SnmpError(f'SNMPv3 msgMaxSize 必须在 484..2147483647: {msg_max_size!r}')
    for label, value in (('engine_boots', engine_boots), ('engine_time', engine_time)):
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 0x7FFFFFFF:
            raise SnmpError(f'SNMPv3 {label} 必须在 0..2147483647: {value!r}')
    if isinstance(engine_id, str):
        engine_id = engine_id.encode('utf-8')
    if not isinstance(engine_id, (bytes, bytearray, memoryview)):
        raise SnmpError('SNMPv3 engineID 必须是 bytes')
    engine_bytes = bytes(engine_id)
    if len(engine_bytes) > 32:
        raise SnmpError(f'SNMPv3 engineID 过长（最多 32 字节）: {len(engine_bytes)}')
    if isinstance(user_name, str):
        user_bytes = user_name.encode('utf-8')
    elif isinstance(user_name, (bytes, bytearray, memoryview)):
        user_bytes = bytes(user_name)
    else:
        raise SnmpError('SNMPv3 userName 必须是字符串或 bytes')
    if len(user_bytes) > 32:
        raise SnmpError(f'SNMPv3 userName 过长（最多 32 字节）: {len(user_bytes)}')
    if not isinstance(scoped_pdu, (bytes, bytearray, memoryview)):
        raise SnmpError('SNMPv3 scoped_pdu 必须是 bytes')
    scoped_bytes = bytes(scoped_pdu)

    want_auth = bool(msg_flags & FLAG_AUTH)
    want_priv = bool(msg_flags & FLAG_PRIV)
    auth_proto = _auth_proto_of(auth_protocol) if want_auth else None
    auth_key: bytes | None = None
    if want_auth:
        if auth_proto is None:
            raise SnmpError('SNMPv3 msgFlags 要求认证（Auth），但未提供认证协议')
        if _is_blank(auth_password):
            raise SnmpError('SNMPv3 认证协议需要认证密码（snmp_v3_auth_password）')
        auth_key = derive_key(auth_password, engine_bytes, auth_proto)
    priv_params = b''
    if want_priv:
        if not want_auth:
            raise SnmpError('SNMPv3 隐私（Priv）必须同时启用认证（Auth）：USM 不支持 noAuthPriv')
        priv_proto = _priv_proto_of(priv_protocol)
        if priv_proto is None:
            raise SnmpError('SNMPv3 msgFlags 要求隐私（Priv），但隐私协议为 none')
        if _is_blank(priv_password):
            raise SnmpError('SNMPv3 隐私协议需要隐私密码（snmp_v3_priv_password）')
        assert auth_proto is not None
        priv_key = _privacy_key(priv_password, engine_bytes, auth_proto, priv_proto)
        ciphertext, priv_params = _encrypt_scoped_payload(
            scoped_bytes, priv_proto=priv_proto, priv_key=priv_key,
            engine_boots=engine_boots, engine_time=engine_time, salt=salt,
        )
        msg_data = _snmp.encode_tlv(_snmp.TAG_OCTET_STRING, ciphertext)
    else:
        msg_data = scoped_bytes

    def _build(auth_params: bytes) -> bytes:
        sec_body = (
            _snmp.encode_tlv(_snmp.TAG_OCTET_STRING, engine_bytes)
            + _snmp.encode_integer(engine_boots)
            + _snmp.encode_integer(engine_time)
            + _snmp.encode_tlv(_snmp.TAG_OCTET_STRING, user_bytes)
            + _snmp.encode_tlv(_snmp.TAG_OCTET_STRING, auth_params)
            + _snmp.encode_tlv(_snmp.TAG_OCTET_STRING, priv_params)
        )
        header = _snmp.encode_tlv(
            _snmp.TAG_SEQUENCE,
            _snmp.encode_integer(msg_id)
            + _snmp.encode_integer(msg_max_size)
            + _snmp.encode_tlv(_snmp.TAG_OCTET_STRING, bytes([msg_flags]))
            + _snmp.encode_integer(USM_SECURITY_MODEL),
        )
        return _snmp.encode_tlv(
            _snmp.TAG_SEQUENCE,
            _snmp.encode_integer(SNMP_VERSION_3)
            + header
            + _snmp.encode_tlv(_snmp.TAG_OCTET_STRING, _snmp.encode_tlv(_snmp.TAG_SEQUENCE, sec_body))
            + msg_data,
        )

    if not want_auth:
        return _build(b'')
    assert auth_proto is not None and auth_key is not None
    placeholder = b'\x00' * auth_proto.mac_len
    unsigned = _build(placeholder)
    digest = hmac.new(auth_key, unsigned, auth_proto.digest).digest()[:auth_proto.mac_len]
    return _build(digest)


def _decode_value_or_raise(tag: int, content: bytes) -> tuple[Any, str | None]:
    try:
        return _snmp._decode_value(tag, content)
    except _snmp.SnmpError:
        raise
    except Exception as exc:
        raise SnmpError(f'varbind 值解码失败: {type(exc).__name__}: {exc}') from exc


def _parse_varbind_list(body: bytes) -> list[_snmp.VarBind]:
    varbinds: list[_snmp.VarBind] = []
    q = 0
    while q < len(body):
        t, one, q = _snmp.decode_tlv(body, q)
        if t != _snmp.TAG_SEQUENCE:
            raise SnmpError(f'varbind 应为 SEQUENCE，实际 0x{t:02X}')
        r = 0
        t, oid_content, r = _snmp.decode_tlv(one, r)
        if t != _snmp.TAG_OID:
            raise SnmpError(f'varbind 缺少 OID（0x06），实际 0x{t:02X}')
        oid = _snmp._oid_from_content(oid_content)
        t, value_content, r = _snmp.decode_tlv(one, r)
        if r != len(one):
            raise SnmpError('varbind 末尾存在多余数据')
        value, exception = _decode_value_or_raise(t, value_content)
        varbinds.append(_snmp.VarBind(oid, value, exception))
    return varbinds


def _parse_pdu(pdu_type: int, pdu_body: bytes) -> tuple[int, int, int, list[_snmp.VarBind]]:
    p = 0
    t, content, p = _snmp.decode_tlv(pdu_body, p)
    if t != _snmp.TAG_INTEGER:
        raise SnmpError('PDU 缺少 request-id INTEGER')
    request_id = _snmp._int_from_content(content)
    t, content, p = _snmp.decode_tlv(pdu_body, p)
    if t != _snmp.TAG_INTEGER:
        raise SnmpError('PDU 缺少 error-status INTEGER')
    error_status = _snmp._int_from_content(content)
    t, content, p = _snmp.decode_tlv(pdu_body, p)
    if t != _snmp.TAG_INTEGER:
        raise SnmpError('PDU 缺少 error-index INTEGER')
    error_index = _snmp._int_from_content(content)
    t, vb_body, p = _snmp.decode_tlv(pdu_body, p)
    if t != _snmp.TAG_SEQUENCE:
        raise SnmpError('PDU 缺少 varbindlist SEQUENCE')
    if p != len(pdu_body):
        raise SnmpError('PDU 末尾存在多余数据')
    return request_id, error_status, error_index, _parse_varbind_list(vb_body)


def _parse_scoped_content(content: bytes) -> ScopedPdu:
    p = 0
    t, context_engine_id, p = _snmp.decode_tlv(content, p)
    if t != _snmp.TAG_OCTET_STRING:
        raise SnmpError('ScopedPDU 缺少 contextEngineID OCTET STRING')
    t, context_name, p = _snmp.decode_tlv(content, p)
    if t != _snmp.TAG_OCTET_STRING:
        raise SnmpError('ScopedPDU 缺少 contextName OCTET STRING')
    t, pdu_body, p = _snmp.decode_tlv(content, p)
    if t not in _PDU_TAGS:
        raise SnmpError(f'ScopedPDU 包含不支持的 PDU 类型: 0x{t:02X}')
    if p != len(content):
        raise SnmpError('ScopedPDU 末尾存在多余数据')
    request_id, error_status, error_index, varbinds = _parse_pdu(t, pdu_body)
    return ScopedPdu(bytes(context_engine_id), bytes(context_name), t,
                     request_id, error_status, error_index, varbinds)


def parse_scoped_pdu(data: bytes) -> ScopedPdu:
    '''Decode a plaintext ``ScopedPDU`` TLV -> :class:`ScopedPdu`.'''
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise SnmpError('ScopedPDU 必须是 bytes')
    raw = bytes(data)
    if not raw:
        raise SnmpError('ScopedPDU 为空')
    try:
        tag, content, end = _snmp.decode_tlv(raw, 0)
        if tag != _snmp.TAG_SEQUENCE:
            raise SnmpError(f'ScopedPDU 外层应为 SEQUENCE(0x30)，实际 0x{tag:02X}')
        if end != len(raw):
            raise SnmpError('ScopedPDU 末尾存在多余数据')
        return _parse_scoped_content(content)
    except SnmpError:
        raise
    except Exception as exc:
        raise SnmpError(f'ScopedPDU 解析失败: {type(exc).__name__}: {exc}') from exc


def _parse_usm_security(sec_bytes: bytes, sec_abs_start: int) -> tuple[UsmSecurityParameters, tuple[int, int]]:
    try:
        return _parse_usm_security_fields(sec_bytes, sec_abs_start)
    except SnmpError as exc:
        raise SnmpError(f'USM 安全参数解析失败: {exc}') from exc
    except Exception as exc:
        raise SnmpError(f'USM 安全参数解析失败: {type(exc).__name__}: {exc}') from exc


def _parse_usm_security_fields(sec_bytes: bytes, sec_abs_start: int) -> tuple[UsmSecurityParameters, tuple[int, int]]:
    tag, sec_body, end = _snmp.decode_tlv(sec_bytes, 0)
    if tag != _snmp.TAG_SEQUENCE:
        raise SnmpError(f'USM 安全参数应为 SEQUENCE(0x30)，实际 0x{tag:02X}')
    if end != len(sec_bytes):
        raise SnmpError('USM 安全参数末尾存在多余数据')
    body_off = end - len(sec_body)
    p = 0
    t, engine_id, p = _snmp.decode_tlv(sec_body, p)
    if t != _snmp.TAG_OCTET_STRING:
        raise SnmpError('USM 安全参数缺少 msgAuthoritativeEngineID')
    t, content, p = _snmp.decode_tlv(sec_body, p)
    if t != _snmp.TAG_INTEGER:
        raise SnmpError('USM 安全参数缺少 msgAuthoritativeEngineBoots')
    engine_boots = _snmp._int_from_content(content)
    t, content, p = _snmp.decode_tlv(sec_body, p)
    if t != _snmp.TAG_INTEGER:
        raise SnmpError('USM 安全参数缺少 msgAuthoritativeEngineTime')
    engine_time = _snmp._int_from_content(content)
    t, user_name, p = _snmp.decode_tlv(sec_body, p)
    if t != _snmp.TAG_OCTET_STRING:
        raise SnmpError('USM 安全参数缺少 msgUserName')
    t, auth_params, auth_next = _snmp.decode_tlv(sec_body, p)
    if t != _snmp.TAG_OCTET_STRING:
        raise SnmpError('USM 安全参数缺少 msgAuthenticationParameters')
    p = auth_next
    t, priv_params, p = _snmp.decode_tlv(sec_body, p)
    if t != _snmp.TAG_OCTET_STRING:
        raise SnmpError('USM 安全参数缺少 msgPrivacyParameters')
    if p != len(sec_body):
        raise SnmpError('USM 安全参数末尾存在多余字段')
    auth_abs_start = sec_abs_start + body_off + (auth_next - len(auth_params))
    span = (auth_abs_start, auth_abs_start + len(auth_params))
    return UsmSecurityParameters(bytes(engine_id), engine_boots, engine_time,
                                 bytes(user_name), bytes(auth_params),
                                 bytes(priv_params)), span


def decode_v3_message(data: bytes) -> V3Message:
    '''Structurally decode an SNMPv3/USM message (no auth/decrypt performed).

    Returns the header, USM security parameters, the plaintext :class:`ScopedPdu`
    (or the raw encrypted bytes) and the absolute byte span of
    ``msgAuthenticationParameters`` inside ``raw`` so authentication can be
    verified over the original wire bytes with that field zeroed.
    '''
    try:
        return _decode_v3_message(data)
    except SnmpError:
        raise
    except Exception as exc:
        raise SnmpError(f'SNMPv3 报文解析失败: {type(exc).__name__}: {exc}') from exc


def _decode_v3_message(data: bytes) -> V3Message:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise SnmpError('SNMPv3 报文必须是 bytes')
    raw = bytes(data)
    if not raw:
        raise SnmpError('SNMPv3 报文为空')
    outer_tag, body, end = _snmp.decode_tlv(raw, 0)
    if outer_tag != _snmp.TAG_SEQUENCE:
        raise SnmpError(f'SNMPv3 报文外层应为 SEQUENCE(0x30)，实际 0x{outer_tag:02X}')
    if end != len(raw):
        raise SnmpError('SNMPv3 报文末尾存在多余数据')
    body_off = end - len(body)
    p = 0
    t, content, p = _snmp.decode_tlv(body, p)
    if t != _snmp.TAG_INTEGER:
        raise SnmpError('SNMPv3 报文缺少 msgVersion INTEGER')
    version = _snmp._int_from_content(content)
    if version != SNMP_VERSION_3:
        raise SnmpError(f'不是 SNMPv3 报文：msgVersion={version}（期望 3）')
    t, header_body, p = _snmp.decode_tlv(body, p)
    if t != _snmp.TAG_SEQUENCE:
        raise SnmpError('SNMPv3 报文缺少 msgGlobalData SEQUENCE')
    q = 0
    t, content, q = _snmp.decode_tlv(header_body, q)
    if t != _snmp.TAG_INTEGER:
        raise SnmpError('SNMPv3 报文缺少 msgID')
    msg_id = _snmp._int_from_content(content)
    t, content, q = _snmp.decode_tlv(header_body, q)
    if t != _snmp.TAG_INTEGER:
        raise SnmpError('SNMPv3 报文缺少 msgMaxSize')
    msg_max_size = _snmp._int_from_content(content)
    t, flags_raw, q = _snmp.decode_tlv(header_body, q)
    if t != _snmp.TAG_OCTET_STRING or len(flags_raw) != 1:
        raise SnmpError('SNMPv3 报文 msgFlags 必须是 1 字节 OCTET STRING')
    msg_flags = flags_raw[0]
    t, content, q = _snmp.decode_tlv(header_body, q)
    if t != _snmp.TAG_INTEGER:
        raise SnmpError('SNMPv3 报文缺少 msgSecurityModel')
    security_model = _snmp._int_from_content(content)
    if q != len(header_body):
        raise SnmpError('SNMPv3 msgGlobalData 末尾存在多余字段')
    if security_model != USM_SECURITY_MODEL:
        raise SnmpError(f'不支持的 SNMPv3 安全模型: {security_model}（仅支持 USM=3）')
    t, sec_bytes, p = _snmp.decode_tlv(body, p)
    if t != _snmp.TAG_OCTET_STRING:
        raise SnmpError('SNMPv3 报文缺少 msgSecurityParameters OCTET STRING')
    sec_abs = body_off + (p - len(sec_bytes))
    security, auth_span = _parse_usm_security(sec_bytes, sec_abs)
    t, msg_data, p = _snmp.decode_tlv(body, p)
    if p != len(body):
        raise SnmpError('SNMPv3 报文在 msgData 之后存在多余数据')
    msg_data_tag = t
    encrypted_pdu: bytes | None = None
    scoped: ScopedPdu | None = None
    if t == _snmp.TAG_OCTET_STRING:
        encrypted_pdu = bytes(msg_data)
    elif t == _snmp.TAG_SEQUENCE:
        scoped = _parse_scoped_content(msg_data)
    else:
        raise SnmpError(f'SNMPv3 msgData 标签非法: 0x{t:02X}（期望 ScopedPDU 或密文 OCTET STRING）')
    if not (0 <= auth_span[0] <= auth_span[1] <= len(raw)):
        raise SnmpError('SNMPv3 认证参数偏移越界')
    return V3Message(
        V3Header(msg_id, msg_max_size, msg_flags, security_model),
        security, scoped, encrypted_pdu, msg_data_tag, raw, auth_span,
    )


def _parse_scoped_pdu_with_padding(data: bytes) -> ScopedPdu:
    '''Parse decrypted DES-CBC plaintext, ignoring the trailing CBC padding.

    RFC 3414 §8.1.1.2 pads the plaintext to an 8-octet multiple with an
    arbitrary value; §8.1.1.3 says decryption ignores the padding.  The
    ScopedPDU's own outer BER length delimits the real bytes, so trailing
    padding of 0..7 octets (any value) is skipped.  More than 7 trailing
    octets is not valid DES padding and is rejected.
    '''
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise SnmpError('ScopedPDU 必须是 bytes')
    raw = bytes(data)
    if not raw:
        raise SnmpError('ScopedPDU 为空')
    try:
        tag, content, end = _snmp.decode_tlv(raw, 0)
        if tag != _snmp.TAG_SEQUENCE:
            raise SnmpError(f'ScopedPDU 外层应为 SEQUENCE(0x30)，实际 0x{tag:02X}')
        if len(raw) - end > 7:
            raise SnmpError(
                f'DES-CBC 解密后 ScopedPDU 末尾存在 {len(raw) - end} 字节多余数据（填充最多 7 字节）'
            )
        return _parse_scoped_content(content)
    except SnmpError:
        raise
    except Exception as exc:
        raise SnmpError(f'ScopedPDU 解析失败: {type(exc).__name__}: {exc}') from exc


def decrypt_scoped_pdu(encrypted: bytes, *, engine_boots: int, engine_time: int,
                       priv_params: bytes, priv_key: bytes,
                       priv_protocol: Any) -> ScopedPdu:
    '''Decrypt an ``encryptedPDU`` OCTET STRING and parse the ScopedPDU.

    AES-CFB (RFC 3826): ``priv_key`` is the 16/24/32-octet cipher key;
    IV = salt(8) || engineBoots(4) || engineTime(4); no padding.
    DES-CBC (RFC 3414 §8.1.1): ``priv_key`` is the 16-octet USM secret (first
    8 = DES key, last 8 = pre-IV); IV = pre-IV XOR priv_params(salt); the
    ciphertext must be a multiple of 8 octets and trailing CBC padding is
    ignored via the ScopedPDU BER length.
    '''
    priv_proto = _priv_proto_of(priv_protocol)
    if priv_proto is None:
        raise SnmpError('SNMPv3 解密需要隐私协议（不能为 none）')
    if priv_proto.cipher == 'des':
        salt = _require_8byte_salt(priv_params, 'DES')
        des_key, iv = _des_key_iv(priv_key, salt)
        plain = des_cbc_decrypt(des_key, iv, bytes(encrypted))
        try:
            return _parse_scoped_pdu_with_padding(plain)
        except SnmpError as exc:
            raise SnmpError(f'SNMPv3 解密后的 ScopedPDU 无法解析（可能隐私密码/协议不匹配）: {exc}') from exc
    iv = _privacy_iv(priv_params, engine_boots, engine_time)
    plain = aes_cfb_decrypt(priv_key, iv, bytes(encrypted))
    try:
        return parse_scoped_pdu(plain)
    except SnmpError as exc:
        raise SnmpError(f'SNMPv3 解密后的 ScopedPDU 无法解析（可能隐私密码/协议不匹配）: {exc}') from exc


# ---------------------------------------------------------------------------
# SNMPv3 session: discovery, msgID pairing, time window, auth/priv
# ---------------------------------------------------------------------------
class SnmpV3Session:
    '''Stateful read-only SNMPv3/USM client for one target/credential pair.

    The session sends one engine-discovery probe (empty authoritative engineID,
    noAuthNoPriv, reportable GET) before the first authenticated request,
    learns ``msgAuthoritativeEngineID`` / boots / time from the
    ``usmStatsUnknownEngineIDs`` REPORT, then signs/encrypts every request and
    validates every response (msgID, msgFlags/security level, user name,
    engineID, HMAC, decrypt).  ``usmStatsUnknownEngineIDs`` and
    ``usmStatsNotInTimeWindows`` reports trigger bounded resynchronisation
    (at most :data:`MAX_SYNC_RETRIES` retries per request); all other reports
    become clear Chinese :class:`SnmpError` messages.

    ``send_fn(bytes) -> bytes`` is the same injectable transport used by
    :mod:`netops.collect.snmp`; ``retries`` counts additional transport
    attempts per datagram.
    '''

    def __init__(self, config: SnmpV3Config | Mapping[str, Any],
                 send_fn: Callable[[bytes], bytes], *, retries: int = 1,
                 timeout: float = 2.0, target: str = '') -> None:
        cfg = config if isinstance(config, SnmpV3Config) else SnmpV3Config.from_mapping(config)
        if not callable(send_fn):
            raise SnmpError('SNMPv3 send_fn 必须是可调用对象')
        if isinstance(retries, bool) or not isinstance(retries, int) or retries < 0:
            raise SnmpError(f'SNMPv3 retries 必须是非负整数: {retries!r}')
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
            raise SnmpError(f'SNMPv3 timeout 必须大于 0: {timeout!r}')
        self.config = cfg
        self._send_fn = send_fn
        self._retries = retries
        self._timeout = float(timeout)
        self.target = str(target or '')
        self._engine_id = b''
        self._engine_boots = 0
        self._engine_time = 0
        self._synced_at: float | None = None
        self._discovered = False
        self._msg_id_counter = random.randint(1, 0x3FFFFFFE)
        # RFC 3414 §8.1.1.1 DES salt local 32-bit integer: arbitrary start,
        # incremented per encrypted message (wraps at 2**32).
        self._des_local = random.randint(0, 0xFFFFFFFF)
        self._user_bytes = cfg.user.encode('utf-8')
        self._context_bytes = cfg.context.encode('utf-8')
        self._keys_cache: tuple[bytes, bytes | None, bytes | None] | None = None

    @property
    def engine_id(self) -> bytes:
        return self._engine_id

    @property
    def engine_boots(self) -> int:
        return self._engine_boots

    @property
    def engine_time(self) -> int:
        return self._engine_time

    @property
    def discovered(self) -> bool:
        return self._discovered

    @property
    def security_level(self) -> str:
        return self.config.security_level

    # -- internal helpers -------------------------------------------------
    def _next_msg_id(self) -> int:
        value = self._msg_id_counter
        self._msg_id_counter = (value % 0x7FFFFFFE) + 1
        return value

    def _next_des_salt(self) -> bytes:
        '''RFC 3414 §8.1.1.1 salt = engineBoots(4) || local counter(4).'''
        local = self._des_local
        self._des_local = (local + 1) & 0xFFFFFFFF
        return _des_salt(self._engine_boots, local)

    def _current_engine_time(self) -> int:
        if self._synced_at is None:
            return max(0, min(self._engine_time, 0x7FFFFFFF))
        elapsed = int(time.monotonic() - self._synced_at)
        value = self._engine_time + max(0, elapsed)
        return max(0, min(value, 0x7FFFFFFF))

    def _sync_clock(self, engine_id: bytes | bytearray | memoryview, boots: int,
                    engine_time: int) -> None:
        engine_bytes = bytes(engine_id)
        if engine_bytes:
            self._engine_id = engine_bytes
        self._engine_boots = int(boots)
        self._engine_time = int(engine_time)
        self._synced_at = time.monotonic()
        self._discovered = bool(self._engine_id)

    def _check_engine_time(self, sec: UsmSecurityParameters, what: str = '响应') -> None:
        if not (0 <= sec.engine_boots <= 0x7FFFFFFF) or not (0 <= sec.engine_time <= 0x7FFFFFFF):
            raise SnmpError(
                f'SNMPv3 {what}的引擎时间参数非法: boots={sec.engine_boots}, time={sec.engine_time}'
            )

    def _keys_for(self, engine_id: bytes) -> tuple[bytes | None, bytes | None]:
        engine_bytes = bytes(engine_id)
        cached = self._keys_cache
        if cached is not None and cached[0] == engine_bytes:
            return cached[1], cached[2]
        auth_proto = _auth_proto_of(self.config.auth_protocol)
        priv_proto = _priv_proto_of(self.config.priv_protocol)
        auth_key: bytes | None = None
        priv_key: bytes | None = None
        if auth_proto is not None:
            assert self.config.auth_password is not None
            auth_key = derive_key(self.config.auth_password, engine_bytes, auth_proto)
            if priv_proto is not None:
                assert self.config.priv_password is not None
                priv_key = _privacy_key(self.config.priv_password, engine_bytes,
                                        auth_proto, priv_proto)
        self._keys_cache = (engine_bytes, auth_key, priv_key)
        return auth_key, priv_key

    def _verify_auth(self, msg: V3Message) -> None:
        if not self.config.has_auth:
            raise SnmpError('SNMPv3 报文启用了认证（Auth），但当前配置为 noAuthNoPriv')
        sec = msg.security
        if msg.auth_params_span is None or not sec.auth_params:
            raise SnmpError('SNMPv3 报文缺少认证参数（msgAuthenticationParameters 为空）')
        auth_proto = _auth_proto_of(self.config.auth_protocol)
        assert auth_proto is not None
        if len(sec.auth_params) != auth_proto.mac_len:
            raise SnmpError(
                f'SNMPv3 报文认证参数长度不符：{auth_proto.name} 期望 {auth_proto.mac_len} 字节，'
                f'实际 {len(sec.auth_params)} 字节'
            )
        auth_key = self._keys_for(sec.engine_id)[0]
        assert auth_key is not None
        start, end = msg.auth_params_span
        zeroed = bytearray(msg.raw)
        zeroed[start:end] = b'\x00' * (end - start)
        expected = hmac.new(auth_key, bytes(zeroed), auth_proto.digest).digest()[:auth_proto.mac_len]
        if not hmac.compare_digest(expected, sec.auth_params):
            raise SnmpError(
                'SNMPv3 报文认证校验失败（HMAC 不匹配）：请检查 snmp_v3_auth_protocol/'
                'snmp_v3_auth_password，或确认报文未被篡改'
            )

    def _open_scoped(self, msg: V3Message) -> ScopedPdu:
        flags = msg.header.msg_flags
        sec = msg.security
        if msg.encrypted_pdu is not None:
            if not self.config.has_priv:
                raise SnmpError('SNMPv3 报文已加密（Priv），但当前配置未启用隐私协议')
            if not (flags & FLAG_PRIV):
                raise SnmpError('SNMPv3 报文 msgData 为密文但 msgFlags 未声明 Priv 标志')
            if not (flags & FLAG_AUTH):
                raise SnmpError('SNMPv3 authPriv 报文缺少认证（Auth）标志')
            self._verify_auth(msg)
            auth_proto = _auth_proto_of(self.config.auth_protocol)
            priv_proto = _priv_proto_of(self.config.priv_protocol)
            if auth_proto is None or priv_proto is None:
                raise SnmpError('SNMPv3 解密需要完整的 authPriv 配置')
            priv_key = self._keys_for(sec.engine_id)[1]
            assert priv_key is not None
            return decrypt_scoped_pdu(
                msg.encrypted_pdu, engine_boots=sec.engine_boots,
                engine_time=sec.engine_time, priv_params=sec.priv_params,
                priv_key=priv_key, priv_protocol=priv_proto,
            )
        if flags & FLAG_PRIV:
            raise SnmpError('SNMPv3 报文 msgFlags 声明 Priv，但 msgData 为明文 ScopedPDU')
        if flags & FLAG_AUTH:
            self._verify_auth(msg)
        scoped = msg.scoped_pdu
        if scoped is None:
            raise SnmpError('SNMPv3 报文缺少 ScopedPDU')
        return scoped

    def _verify_response_security(self, msg: V3Message) -> None:
        flags = msg.header.msg_flags
        has_auth = bool(flags & FLAG_AUTH)
        has_priv = bool(flags & FLAG_PRIV)
        if has_auth != self.config.has_auth or has_priv != self.config.has_priv:
            raise SnmpError(
                f'SNMPv3 响应安全级别与配置不一致：请求 {self.config.security_level}'
                f'（auth={self.config.has_auth}, priv={self.config.has_priv}），'
                f'响应 msgFlags=0x{flags:02X}（auth={has_auth}, priv={has_priv}）'
            )
        sec = msg.security
        if sec.engine_id != self._engine_id:
            raise SnmpError(
                f'SNMPv3 响应的 authoritative engineID 与会话不一致：'
                f'期望 0x{self._engine_id.hex() or "空"}，实际 0x{sec.engine_id.hex() or "空"}'
            )
        if sec.user_name != self._user_bytes:
            raise SnmpError('SNMPv3 响应的 msgUserName 与配置的用户名不一致')

    def _handle_report(self, scoped: ScopedPdu, msg: V3Message, *, stage: str) -> str:
        oids = [vb.oid for vb in scoped.varbinds]
        names = [USM_STATS_OIDS.get(oid, oid) for oid in oids]
        found = set(oids)
        engine_hex = msg.security.engine_id.hex() or '空'
        if OID_USM_STATS_UNKNOWN_ENGINE_IDS in found:
            return 'unknown_engine'
        if OID_USM_STATS_NOT_IN_TIME_WINDOWS in found:
            return 'not_in_time'
        if OID_USM_STATS_UNKNOWN_USER_NAMES in found:
            raise SnmpError(
                f'SNMPv3 认证失败：agent 报告 usmStatsUnknownUserNames（未知用户 {self.config.user}，'
                f'engineID=0x{engine_hex}）；请检查 snmp_v3_user（或 user）'
            )
        if OID_USM_STATS_WRONG_DIGESTS in found:
            raise SnmpError(
                'SNMPv3 认证失败：agent 报告 usmStatsWrongDigests（认证摘要不匹配）；'
                '请检查 snmp_v3_user、snmp_v3_auth_protocol 与 snmp_v3_auth_password'
            )
        if OID_USM_STATS_DECRYPTION_ERRORS in found:
            raise SnmpError(
                'SNMPv3 解密失败：agent 报告 usmStatsDecryptionErrors；'
                '请检查 snmp_v3_priv_protocol 与 snmp_v3_priv_password'
            )
        if OID_USM_STATS_UNSUPPORTED_SEC_LEVELS in found:
            raise SnmpError(
                f'SNMPv3 安全级别不被 agent 支持：usmStatsUnsupportedSecLevels'
                f'（当前 {self.config.security_level}）；请调整认证/隐私协议配置'
            )
        raise SnmpError(
            f'SNMPv3 {stage}失败：agent 返回 REPORT（{", ".join(names) or "无 varbind"}；'
            f'engineID=0x{engine_hex}）'
        )

    def _discover(self) -> None:
        '''Send one reportable noAuthNoPriv probe and learn engineID/boots/time.'''
        msg_id = self._next_msg_id()
        request_id = _snmp._next_request_id()
        pdu = encode_request_pdu(_snmp.PDU_GET, request_id, [_snmp.OID_SYS_DESCR])
        scoped_out = encode_scoped_pdu(b'', b'', pdu)
        payload = encode_v3_message(
            msg_id=msg_id, msg_flags=FLAG_REPORTABLE, engine_id=b'',
            engine_boots=0, engine_time=0, user_name=self._user_bytes,
            scoped_pdu=scoped_out,
        )
        raw = _snmp._exchange(self._send_fn, payload, self._retries,
                              self.target or 'SNMPv3', self._timeout)
        msg = decode_v3_message(raw)
        if msg.header.msg_id != msg_id:
            raise SnmpError(
                f'SNMPv3 引擎发现响应 msgID 不匹配：期望 {msg_id}，实际 {msg.header.msg_id}'
            )
        if msg.encrypted_pdu is not None or (msg.header.msg_flags & FLAG_PRIV):
            raise SnmpError(
                'SNMPv3 引擎发现响应被加密（Priv），无法读取 engineID；'
                '请检查 agent 的 USM 配置'
            )
        scoped = msg.scoped_pdu
        if scoped is None:
            raise SnmpError('SNMPv3 引擎发现响应缺少 ScopedPDU')
        sec = msg.security
        if scoped.pdu_type == PDU_REPORT:
            self._handle_report(scoped, msg, stage='引擎发现')
        elif scoped.pdu_type != _snmp.PDU_RESPONSE:
            raise SnmpError(f'SNMPv3 引擎发现收到意外 PDU 类型: 0x{scoped.pdu_type:02X}')
        if not sec.engine_id:
            raise SnmpError(
                'SNMPv3 引擎发现失败：agent 未返回 authoritative engineID'
                '（请确认目标支持 SNMPv3/USM 且端口正确）'
            )
        self._check_engine_time(sec, '引擎发现响应')
        self._sync_clock(sec.engine_id, sec.engine_boots, sec.engine_time)

    # -- public request API -----------------------------------------------
    def request(self, pdu_type: int, oids: Iterable[str] | str, *,
                non_repeaters: int = 0, max_repetitions: int = 10) -> _snmp.SnmpResponse:
        '''Send one SNMPv3 GET / GETNEXT / GETBULK request -> decoded response.

        A non-zero PDU ``error-status`` raises :class:`SnmpError` with
        ``status`` / ``index`` set (same contract as the v1/v2c path, so the
        GETBULK tooBig retry logic works identically for v3).  REPORT PDUs are
        handled internally; report-only failures raise SnmpError without
        ``status``.
        '''
        if pdu_type not in (_snmp.PDU_GET, _snmp.PDU_GETNEXT, _snmp.PDU_GETBULK):
            raise SnmpError(
                f'不支持的 SNMPv3 请求 PDU 类型: 0x{pdu_type:02X}（仅支持 GET/GETNEXT/GETBULK）'
            )
        if isinstance(oids, str):
            oid_list = [_snmp.normalize_oid(oids)]
        else:
            try:
                oid_list = [_snmp.normalize_oid(oid) for oid in oids]
            except TypeError as exc:
                raise SnmpError('oids 必须是 OID 字符串或字符串序列') from exc
        if pdu_type == _snmp.PDU_GETBULK:
            field2 = _snmp._coerce_bulk_field('non_repeaters', non_repeaters)
            field3 = _snmp._coerce_bulk_field('max_repetitions', max_repetitions)
        else:
            field2 = 0
            field3 = 0
        sync_attempts = 0
        while True:
            if not self._discovered:
                self._discover()
            msg_id = self._next_msg_id()
            request_id = _snmp._next_request_id()
            pdu = encode_request_pdu(pdu_type, request_id, oid_list,
                                     non_repeaters=field2, max_repetitions=field3)
            scoped_out = encode_scoped_pdu(self._engine_id, self._context_bytes, pdu)
            flags = (FLAG_REPORTABLE
                     | (FLAG_AUTH if self.config.has_auth else 0)
                     | (FLAG_PRIV if self.config.has_priv else 0))
            priv_salt: bytes | None = None
            if self.config.has_priv and self.config.priv_protocol == 'des':
                # DES salt layout is engineBoots || local counter (not random).
                priv_salt = self._next_des_salt()
            payload = encode_v3_message(
                msg_id=msg_id, msg_flags=flags, engine_id=self._engine_id,
                engine_boots=self._engine_boots,
                engine_time=self._current_engine_time(),
                user_name=self._user_bytes, scoped_pdu=scoped_out,
                auth_protocol=self.config.auth_protocol,
                auth_password=self.config.auth_password,
                priv_protocol=self.config.priv_protocol,
                priv_password=self.config.priv_password,
                salt=priv_salt,
            )
            raw = _snmp._exchange(self._send_fn, payload, self._retries,
                                  self.target or 'SNMPv3', self._timeout)
            msg = decode_v3_message(raw)
            if msg.header.msg_id != msg_id:
                raise SnmpError(
                    f'SNMPv3 响应 msgID 不匹配：期望 {msg_id}，实际 {msg.header.msg_id}'
                )
            scoped = self._open_scoped(msg)
            if scoped.pdu_type == PDU_REPORT:
                action = self._handle_report(scoped, msg, stage='请求')
                if action == 'unknown_engine':
                    if sync_attempts >= MAX_SYNC_RETRIES:
                        raise SnmpError(
                            'SNMPv3 引擎 ID 无法同步：agent 连续报告 usmStatsUnknownEngineIDs'
                            f'（已重试 {MAX_SYNC_RETRIES} 次）'
                        )
                    sync_attempts += 1
                    self._check_engine_time(msg.security, 'REPORT ')
                    if msg.security.engine_id:
                        self._sync_clock(msg.security.engine_id,
                                         msg.security.engine_boots,
                                         msg.security.engine_time)
                    else:
                        self._engine_id = b''
                        self._discovered = False
                        self._synced_at = None
                    continue
                if action == 'not_in_time':
                    if sync_attempts >= MAX_SYNC_RETRIES:
                        raise SnmpError(
                            'SNMPv3 时间窗口同步失败：agent 连续报告 usmStatsNotInTimeWindows'
                            f'（已重试 {MAX_SYNC_RETRIES} 次）；请检查本机时间与设备时间'
                        )
                    sync_attempts += 1
                    self._check_engine_time(msg.security, 'REPORT ')
                    self._sync_clock(msg.security.engine_id or self._engine_id,
                                     msg.security.engine_boots,
                                     msg.security.engine_time)
                    continue
                raise SnmpError(f'SNMPv3 请求失败：未处理的 REPORT（{action}）')
            if scoped.pdu_type != _snmp.PDU_RESPONSE:
                raise SnmpError(
                    f'SNMPv3 响应 PDU 类型意外: 0x{scoped.pdu_type:02X}（期望 RESPONSE 0xA2）'
                )
            self._verify_response_security(msg)
            self._check_engine_time(msg.security, '响应')
            self._sync_clock(msg.security.engine_id, msg.security.engine_boots,
                             msg.security.engine_time)
            if scoped.error_status != 0:
                name = _snmp.SNMP_ERROR_NAMES.get(scoped.error_status, 'unknown')
                raise SnmpError(
                    f'SNMP 响应错误: error-status={scoped.error_status}({name}), '
                    f'error-index={scoped.error_index}',
                    status=scoped.error_status,
                    index=scoped.error_index,
                )
            return _snmp.SnmpResponse(
                version=SNMP_VERSION_3,
                community=b'',
                pdu_type=_snmp.PDU_RESPONSE,
                request_id=scoped.request_id,
                error_status=0,
                error_index=0,
                varbinds=scoped.varbinds,
            )


__all__ = [
    'SnmpError',
    'SnmpV3Config',
    'SnmpV3Session',
    'encode_v3_message',
    'decode_v3_message',
    'encode_request_pdu',
    'encode_scoped_pdu',
    'parse_scoped_pdu',
    'decrypt_scoped_pdu',
    'password_to_key',
    'localize_key',
    'derive_key',
    'aes_cfb_encrypt',
    'aes_cfb_decrypt',
    'des_cbc_encrypt',
    'des_cbc_decrypt',
    'normalize_auth_protocol',
    'normalize_priv_protocol',
    'V3Header',
    'UsmSecurityParameters',
    'ScopedPdu',
    'V3Message',
    'SNMP_VERSION_3',
    'PDU_REPORT',
    'FLAG_AUTH',
    'FLAG_PRIV',
    'FLAG_REPORTABLE',
    'MAX_SYNC_RETRIES',
    'USM_STATS_OIDS',
]
