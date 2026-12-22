# -*- coding: utf-8 -*-
"""Tests for netops.netusage: Windows IP Helper ctypes layer (pure + mocked + smoke)."""
from __future__ import annotations

import ctypes
import os
import socket
import struct
import sys
import time
import types
import unittest
from unittest import mock

from netops import netusage


# ---------------------------- raw-buffer builders ----------------------------


def _port_dword(port: int) -> int:
    """Host port -> DWORD value whose in-memory bytes are network byte order."""
    return ((int(port) & 0xFF) << 8) | ((int(port) >> 8) & 0xFF)


def _ipv4_dword(ip: str) -> int:
    return struct.unpack("<I", socket.inet_aton(ip))[0]


def _v4_row(state: int, local: str, local_port: int, remote: str, remote_port: int, pid: int) -> bytes:
    return struct.pack("<IIIIII", state, _ipv4_dword(local), _port_dword(local_port),
                       _ipv4_dword(remote), _port_dword(remote_port), pid)


def _v4_table(rows: list[bytes]) -> bytes:
    return struct.pack("<I", len(rows)) + b"".join(rows)


def _v6_row(state: int, local: str, local_port: int, remote: str, remote_port: int, pid: int,
            local_scope: int = 0, remote_scope: int = 0) -> bytes:
    return struct.pack("<16sII16sIIII", socket.inet_pton(socket.AF_INET6, local), local_scope,
                       _port_dword(local_port), socket.inet_pton(socket.AF_INET6, remote), remote_scope,
                       _port_dword(remote_port), state, pid)


def _v6_table(rows: list[bytes]) -> bytes:
    return struct.pack("<I", len(rows)) + b"".join(rows)


# ---------------------------- TCP_ESTATS_DATA_ROD_v0 helpers ----------------------------


_ROD_STRUCT = struct.Struct("<QQQQQQIIIII4xQI4xQ")
assert _ROD_STRUCT.size == 96


def _default_record(**overrides: int) -> dict[str, int]:
    record = {
        "data_bytes_out": 1000,
        "data_segs_out": 10,
        "data_bytes_in": 5000,
        "data_segs_in": 20,
        "segs_out": 15,
        "segs_in": 25,
        "soft_errors": 0,
        "soft_error_reason": 0,
        "snd_una": 1000,
        "snd_nxt": 2000,
        "snd_max": 2000,
        "thru_bytes_acked": 900,
        "rcv_nxt": 5000,
        "thru_bytes_received": 4800,
    }
    record.update(overrides)
    return record


def _rod_bytes(**overrides: int) -> bytes:
    record = _default_record(**overrides)
    return _ROD_STRUCT.pack(*(record[name] for name in netusage._ESTATS_FIELDS))


_ZERO_ROD = b"\x00" * 96

# 96-byte payloads actually returned by GetPerTcpConnectionEStats (rc=0) on this
# Windows machine while SetPerTcpConnectionEStats reports ERROR_NOT_SUPPORTED (50).
# They are leftover heap bytes (UTF-16 path strings / repeated random blocks),
# NOT TCP counters; sanity checks must reject them.
_OBSERVED_GARBAGE_HEX = (
    "53006f006600740077006100720065005c004d006900630072006f0073006f00660074005c004f006c0065000000460065006100740075007200650044006500760065006c006f0070006d0065006e007400500072006f007000650072007400",
    "000000000000000000000000000000005c29350100000000000020005c252800000000000000611100005c2352b90000000000000000000000000000000000005c25350100000000000020005c352800000000000000611700005c355c233b01",
    "5c00533f270000002f0072235c5313004873000072435c43528900000000000000000000000000000000000053403501000000000000532d050000005291000000000000000000000000000000000000350000000000000072435c4328000000",
    "613000005c6a52650000000000000000000000000000000000005c1135010000000000001300481b000072335c2352b90000000000000000000000000000000000005c3422005c1d5c333502000000000000350100000000000020004d1d0000",
)
_OBSERVED_GARBAGE = tuple(bytes.fromhex(h) for h in _OBSERVED_GARBAGE_HEX)


# ---------------------------- fake Win32 APIs ----------------------------


class _FakeGetTcpTable:
    """Stand-in for GetExtendedTcpTable; follows the two-call size protocol."""

    def __init__(self, tables: dict[int, bytes] | None = None, fail_rc: object = None, retry_first: bool = False):
        self.tables = dict(tables or {})
        self.fail_rc = fail_rc
        self.retry_first = retry_first
        self.calls: list[dict] = []
        self._pending: dict[int, bool] = {}

    def __call__(self, table, size_ref, order, af, table_class, reserved):
        self.calls.append({"af": af, "table_class": table_class, "has_buffer": bool(table), "order": order})
        if self.fail_rc is not None:
            rc = self.fail_rc.get(af, 0) if isinstance(self.fail_rc, dict) else int(self.fail_rc)
            if rc != 0:
                return rc
        raw = self.tables.get(af, b"")
        if not table:
            size_ref._obj.value = len(raw)
            return netusage._ERROR_INSUFFICIENT_BUFFER
        if self.retry_first and not self._pending.get(af):
            self._pending[af] = True
            size_ref._obj.value = len(raw) + 64
            return netusage._ERROR_INSUFFICIENT_BUFFER
        size_ref._obj.value = len(raw)
        if raw:
            address = table.value if hasattr(table, "value") else int(table)
            ctypes.memmove(address, raw, len(raw))
        return 0


class _FakeEstats:
    """Stand-in for GetPerTcpConnectionEStats / GetPerTcp6ConnectionEStats."""

    def __init__(self, payloads: object = None, rc: object = 0):
        self.payloads = payloads
        self.rc = rc
        self.calls: list[dict] = []
        self.argtypes = None
        self.restype = None

    def __call__(self, row_ref, estats_type, rw, rw_version, rw_size, ros, ros_version, ros_size,
                 rod, rod_version, rod_size):
        index = len(self.calls)
        self.calls.append({
            "row": row_ref,
            "estats_type": estats_type,
            "rw": rw,
            "ros": ros,
            "rod_version": rod_version,
            "rod_size": rod_size,
        })
        rc = self.rc[index] if isinstance(self.rc, (list, tuple)) else self.rc
        if rc == 0:
            payload = self.payloads[index] if isinstance(self.payloads, (list, tuple)) else self.payloads
            if payload is None:
                payload = _rod_bytes()
            payload = bytes(payload)
            if len(payload) < 96:
                payload += b"\x00" * (96 - len(payload))
            ctypes.memmove(ctypes.byref(rod), payload[:96], 96)
        return rc

    @property
    def rows(self):
        return [call["row"]._obj if hasattr(call["row"], "_obj") else call["row"] for call in self.calls]


class _FakeKernel32:
    """Stand-in for OpenProcess / QueryFullProcessImageNameW / CloseHandle."""

    def __init__(self, names: dict[int, str] | None = None):
        self.names = dict(names or {})
        self.open_calls: list[int] = []
        self.query_calls: list[object] = []
        self.close_calls: list[object] = []
        self.fail_query = False
        self.raise_open = False
        self._handles: dict[int, int] = {}
        self._next = 1000

    def OpenProcess(self, access, inherit, pid):
        self.open_calls.append(int(pid))
        if self.raise_open:
            raise OSError("boom")
        if int(pid) not in self.names:
            return 0
        handle = self._next
        self._next += 1
        self._handles[handle] = int(pid)
        return handle

    def QueryFullProcessImageNameW(self, handle, flags, buf, size_ref):
        self.query_calls.append(handle)
        pid = self._handles.get(handle)
        if pid is None or self.fail_query:
            return 0
        path = self.names[pid]
        buf.value = path
        try:
            size_ref._obj.value = len(path)
        except AttributeError:
            pass
        return 1

    def CloseHandle(self, handle):
        self.close_calls.append(handle)
        self._handles.pop(handle, None)
        return 1


def _patch_win_dll(iphlp: object = None, kernel: object = None):
    def fake_win_dll(name: str):
        if name == "iphlpapi":
            return iphlp
        if name == "kernel32":
            return kernel
        return None
    return mock.patch.object(netusage, "_win_dll", side_effect=fake_win_dll)


def _public_conn(proto: str, local: str, remote: str, state: str, pid: int, process: str = "") -> dict:
    return {"proto": proto, "local": local, "remote": remote, "state": state, "pid": pid, "process": process}


def _make_if_table2_bytes(rows: list[dict]) -> bytes:
    size = ctypes.sizeof(netusage._MIB_IF_ROW2)
    buf = (ctypes.c_ubyte * (8 + len(rows) * size))()
    struct.pack_into("<I", buf, 0, len(rows))
    for index, spec in enumerate(rows):
        row = netusage._MIB_IF_ROW2.from_buffer(buf, 8 + index * size)
        row.InterfaceIndex = int(spec.get("index", index + 1))
        row.Alias = str(spec.get("alias", f"if{index}"))
        row.Flags[0] = int(spec.get("flags", 0))
        row.InOctets = int(spec.get("in", 0))
        row.OutOctets = int(spec.get("out", 0))
    return bytes(buf)


# ---------------------------- pure helpers ----------------------------


class StateAndFormatTests(unittest.TestCase):
    def test_state_names_for_documented_enum_values(self):
        expected = {
            1: "CLOSED", 2: "LISTEN", 3: "SYN_SENT", 4: "SYN_RCVD", 5: "ESTABLISHED",
            6: "FIN_WAIT1", 7: "FIN_WAIT2", 8: "CLOSE_WAIT", 9: "CLOSING",
            10: "LAST_ACK", 11: "TIME_WAIT", 12: "DELETE_TCB",
        }
        for code, name in expected.items():
            self.assertEqual(netusage.tcp_state_name(code), name)
        self.assertEqual(netusage.tcp_state_name(0), "UNKNOWN_0")
        self.assertEqual(netusage.tcp_state_name(99), "UNKNOWN_99")
        self.assertEqual(netusage.tcp_state_name("bad"), "UNKNOWN")  # type: ignore[arg-type]

    def test_decode_port_uses_network_byte_order_and_ignores_high_bits(self):
        self.assertEqual(netusage._decode_port(0x5000), 80)
        self.assertEqual(netusage._decode_port(0xBB01), 443)
        self.assertEqual(netusage._decode_port(0x0000), 0)
        self.assertEqual(netusage._decode_port(0xFFFF), 65535)
        self.assertEqual(netusage._decode_port(0xABCD5000), 80)

    def test_encode_port_round_trips_all_16_bit_values(self):
        for port in (0, 1, 22, 80, 135, 443, 8080, 50116, 65535):
            self.assertEqual(netusage._decode_port(netusage._encode_port(port)), port)
        self.assertEqual(netusage._encode_port(80), 0x5000)
        self.assertEqual(netusage._encode_port(50116), ((50116 & 0xFF) << 8) | (50116 >> 8))

    def test_format_ipv4_from_table_dword(self):
        for ip in ("127.0.0.1", "0.0.0.0", "192.168.0.31", "255.255.255.255", "8.8.8.8"):
            self.assertEqual(netusage._format_ipv4(_ipv4_dword(ip)), ip)
        self.assertEqual(netusage._format_ipv4(0x0100007F), "127.0.0.1")

    def test_format_and_parse_endpoint_round_trip(self):
        cases = [
            ("tcp", "127.0.0.1", 80, "127.0.0.1:80"),
            ("tcp", "0.0.0.0", 0, "0.0.0.0:0"),
            ("tcp6", "::", 135, "[::]:135"),
            ("tcp6", "::1", 443, "[::1]:443"),
            ("tcp6", "fe80::1", 5353, "[fe80::1]:5353"),
            ("tcp6", "2001:db8::5", 50116, "[2001:db8::5]:50116"),
        ]
        for proto, ip, port, text in cases:
            with self.subTest(text=text):
                self.assertEqual(netusage._format_endpoint(proto, ip, port), text)
                self.assertEqual(netusage._parse_endpoint(proto, text), (ip, port))

    def test_parse_endpoint_rejects_malformed(self):
        for proto, text in (
            ("tcp", ""), ("tcp", "127.0.0.1"), ("tcp", "127.0.0.1:"), ("tcp", "127.0.0.1:http"),
            ("tcp", "127.0.0.1:70000"), ("tcp", "127.0.0.1:-1"),
            ("tcp6", "::1:443"), ("tcp6", "[::1]"), ("tcp6", "[::1]:"), ("tcp6", "[::1]:bad"),
            ("tcp", None),
        ):
            with self.subTest(proto=proto, text=text):
                with self.assertRaises(ValueError):
                    netusage._parse_endpoint(proto, text)  # type: ignore[arg-type]


class RawTableParserTests(unittest.TestCase):
    def test_parse_ipv4_raw_buffer(self):
        data = _v4_table([
            _v4_row(2, "0.0.0.0", 135, "0.0.0.0", 0, 1180),
            _v4_row(5, "192.168.0.31", 50115, "112.28.172.54", 443, 15824),
            _v4_row(11, "192.168.0.31", 51000, "104.18.10.66", 443, 0),
        ])
        rows = netusage._parse_tcp_table_v4(data)
        self.assertEqual(len(rows), 3)
        first = rows[0]
        self.assertEqual(first["proto"], "tcp")
        self.assertEqual(first["local_ip"], "0.0.0.0")
        self.assertEqual(first["local_port"], 135)
        self.assertEqual(first["remote_ip"], "0.0.0.0")
        self.assertEqual(first["remote_port"], 0)
        self.assertEqual(first["state_code"], 2)
        self.assertEqual(first["state"], "LISTEN")
        self.assertEqual(first["pid"], 1180)
        self.assertEqual(rows[1]["local_ip"], "192.168.0.31")
        self.assertEqual(rows[1]["local_port"], 50115)
        self.assertEqual(rows[1]["remote_ip"], "112.28.172.54")
        self.assertEqual(rows[1]["remote_port"], 443)
        self.assertEqual(rows[1]["state"], "ESTABLISHED")
        self.assertEqual(rows[1]["pid"], 15824)
        self.assertEqual(rows[2]["state"], "TIME_WAIT")

    def test_parse_ipv6_raw_buffer_keeps_scope_ids(self):
        data = _v6_table([
            _v6_row(2, "::", 135, "::", 0, 1180),
            _v6_row(5, "::1", 50116, "::1", 443, 1234, local_scope=3, remote_scope=7),
            _v6_row(5, "fe80::1", 51000, "2001:db8::9", 8443, 4321, local_scope=12),
        ])
        rows = netusage._parse_tcp_table_v6(data)
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[0]["proto"], "tcp6")
        self.assertEqual(rows[0]["local_ip"], "::")
        self.assertEqual(rows[0]["local_port"], 135)
        self.assertEqual(rows[0]["state"], "LISTEN")
        self.assertEqual(rows[1]["local_ip"], "::1")
        self.assertEqual(rows[1]["local_port"], 50116)
        self.assertEqual(rows[1]["remote_ip"], "::1")
        self.assertEqual(rows[1]["remote_port"], 443)
        self.assertEqual(rows[1]["local_scope"], 3)
        self.assertEqual(rows[1]["remote_scope"], 7)
        self.assertEqual(rows[1]["state"], "ESTABLISHED")
        self.assertEqual(rows[1]["pid"], 1234)
        self.assertEqual(rows[2]["local_ip"], "fe80::1")
        self.assertEqual(rows[2]["remote_ip"], "2001:db8::9")
        self.assertEqual(rows[2]["local_scope"], 12)

    def test_parsers_tolerate_empty_truncated_and_oversized_buffers(self):
        good = _v4_row(5, "127.0.0.1", 50116, "127.0.0.1", 50121, 16844)
        cases = [
            b"", b"\x01", b"\x02", b"\x05\x00\x00\x00",
            struct.pack("<I", 5) + good,  # count says 5, only 1 row present
            struct.pack("<I", 5) + good + b"\xAB" * 10,  # trailing partial row ignored
        ]
        for data in cases:
            with self.subTest(length=len(data)):
                rows = netusage._parse_tcp_table_v4(data)
                self.assertLessEqual(len(rows), 1)
        rows = netusage._parse_tcp_table_v4(struct.pack("<I", 5) + good)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["local_port"], 50116)
        self.assertEqual(rows[0]["remote_port"], 50121)
        self.assertEqual(rows[0]["pid"], 16844)
        self.assertEqual(netusage._parse_tcp_table_v6(b""), [])
        self.assertEqual(netusage._parse_tcp_table_v6(struct.pack("<I", 3) + b"\x00" * 10), [])
        self.assertEqual(netusage._parse_tcp_table_v4(struct.pack("<I", 0)), [])
        self.assertEqual(netusage._parse_tcp_table_v6(struct.pack("<I", 0)), [])

    def test_parser_uses_count_and_ignores_extra_rows_or_slack(self):
        rows = [_v4_row(5, "127.0.0.1", 1000, "127.0.0.1", 2000, 11),
                _v4_row(5, "127.0.0.1", 1001, "127.0.0.1", 2001, 12)]
        data = _v4_table(rows) + b"\x00" * 8  # API may return 8 bytes of slack
        parsed = netusage._parse_tcp_table_v4(data)
        self.assertEqual([r["pid"] for r in parsed], [11, 12])
        only_one = struct.pack("<I", 1) + b"".join(rows)
        parsed = netusage._parse_tcp_table_v4(only_one)
        self.assertEqual([r["pid"] for r in parsed], [11])


@mock.patch.object(netusage, "_IS_WINDOWS", True)
class EnumerationAndProcessTests(unittest.TestCase):
    def setUp(self):
        netusage.clear_process_cache()

    def tearDown(self):
        netusage.clear_process_cache()

    def test_list_tcp_connections_with_fake_api(self):
        tables = {
            netusage.AF_INET: _v4_table([
                _v4_row(5, "127.0.0.1", 51000, "127.0.0.1", 80, 111),
                _v4_row(2, "0.0.0.0", 8080, "0.0.0.0", 0, 222),
                _v4_row(11, "10.0.0.5", 53000, "10.0.0.6", 443, 0),
            ]),
            netusage.AF_INET6: _v6_table([_v6_row(2, "::", 135, "::", 0, 333)]),
        }
        get_table = _FakeGetTcpTable(tables)
        kernel = _FakeKernel32({
            111: "C:\\Program Files\\Chrome\\chrome.exe",
            222: "C:\\Windows\\System32\\svchost.exe",
            333: "C:\\Windows\\System32\\svchost.exe",
        })
        ipp = types.SimpleNamespace(GetExtendedTcpTable=get_table)
        with _patch_win_dll(ipp, kernel):
            conns = netusage.list_tcp_connections()
        self.assertEqual(len(conns), 4)
        self.assertEqual([c["pid"] for c in conns], [111, 222, 333, 0])
        for conn in conns:
            self.assertEqual(set(conn), {"proto", "local", "remote", "state", "pid", "process"})
            self.assertIsInstance(conn["pid"], int)
            self.assertIsInstance(conn["process"], str)
        by_pid = {c["pid"]: c for c in conns}
        self.assertEqual(by_pid[0], {"proto": "tcp", "local": "10.0.0.5:53000", "remote": "10.0.0.6:443",
                                     "state": "TIME_WAIT", "pid": 0, "process": ""})
        self.assertEqual(by_pid[111]["local"], "127.0.0.1:51000")
        self.assertEqual(by_pid[111]["remote"], "127.0.0.1:80")
        self.assertEqual(by_pid[111]["state"], "ESTABLISHED")
        self.assertEqual(by_pid[111]["process"], "chrome.exe")
        self.assertEqual(by_pid[222]["process"], "svchost.exe")
        self.assertEqual(by_pid[222]["state"], "LISTEN")
        self.assertEqual(by_pid[333]["proto"], "tcp6")
        self.assertEqual(by_pid[333]["local"], "[::]:135")
        self.assertEqual(by_pid[333]["remote"], "[::]:0")
        # Both address families queried with OWNER_PID_ALL and ordered; pid 0 skipped.
        self.assertEqual({c["af"] for c in get_table.calls}, {netusage.AF_INET, netusage.AF_INET6})
        self.assertTrue(all(c["table_class"] == netusage.TCP_TABLE_OWNER_PID_ALL for c in get_table.calls))
        self.assertEqual(kernel.open_calls, [111, 222, 333])
        self.assertEqual(len(kernel.close_calls), 3)

    def test_process_name_cache_avoids_repeated_open_process(self):
        tables = {netusage.AF_INET: _v4_table([_v4_row(2, "0.0.0.0", 135, "0.0.0.0", 0, 1180)])}
        get_table = _FakeGetTcpTable(tables)
        kernel = _FakeKernel32({1180: "C:\\Windows\\System32\\svchost.exe"})
        ipp = types.SimpleNamespace(GetExtendedTcpTable=get_table)
        with _patch_win_dll(ipp, kernel):
            self.assertEqual(netusage._process_name(1180), "svchost.exe")
            self.assertEqual(netusage._process_name(1180), "svchost.exe")
            conns = netusage.list_tcp_connections()
        self.assertEqual(kernel.open_calls, [1180])
        self.assertEqual(conns[0]["process"], "svchost.exe")
        self.assertEqual(len(kernel.close_calls), 1)

    def test_process_name_failures_return_empty_string_and_are_not_cached(self):
        kernel = _FakeKernel32({})
        with _patch_win_dll(None, kernel):
            self.assertEqual(netusage._process_name(4), "")
            self.assertEqual(netusage._process_name(4), "")
            self.assertEqual(netusage._process_name(0), "")
            self.assertEqual(netusage._process_name(-5), "")
            self.assertEqual(netusage._process_name(True), "")  # type: ignore[arg-type]
        self.assertEqual(kernel.open_calls, [4, 4])
        kernel2 = _FakeKernel32({77: "C:\\tmp\\tool.exe"})
        kernel2.fail_query = True
        with _patch_win_dll(None, kernel2):
            self.assertEqual(netusage._process_name(77), "")
        self.assertEqual(kernel2.open_calls, [77])
        self.assertEqual(len(kernel2.close_calls), 1)
        kernel3 = _FakeKernel32({88: "C:\\tmp\\x.exe"})
        kernel3.raise_open = True
        with _patch_win_dll(None, kernel3):
            self.assertEqual(netusage._process_name(88), "")

    def test_process_name_uses_basename_and_handles_missing_kernel32(self):
        kernel = _FakeKernel32({5: "C:\\Windows\\System32\\drivers\\etc\\svchost.exe"})
        with _patch_win_dll(None, kernel):
            self.assertEqual(netusage._process_name(5), "svchost.exe")
        with _patch_win_dll(None, types.SimpleNamespace()):
            netusage.clear_process_cache()
            self.assertEqual(netusage._process_name(5), "")

    def test_fetch_tcp_table_retries_when_buffer_grows(self):
        raw = _v4_table([_v4_row(5, "127.0.0.1", 51000, "127.0.0.1", 80, 111)])
        get_table = _FakeGetTcpTable({netusage.AF_INET: raw}, retry_first=True)
        ipp = types.SimpleNamespace(GetExtendedTcpTable=get_table)
        with _patch_win_dll(ipp, None):
            data, error = netusage._fetch_tcp_table(netusage.AF_INET, netusage.TCP_TABLE_OWNER_PID_ALL)
        self.assertIsNone(error)
        self.assertEqual(data, raw)
        # first size query, then two buffer attempts (122 -> larger buffer -> 0)
        self.assertEqual(len(get_table.calls), 3)

    def test_fetch_tcp_table_error_and_exception_paths(self):
        get_table = _FakeGetTcpTable({}, fail_rc=5)
        ipp = types.SimpleNamespace(GetExtendedTcpTable=get_table)
        with _patch_win_dll(ipp, None):
            data, error = netusage._fetch_tcp_table(netusage.AF_INET, netusage.TCP_TABLE_OWNER_PID_ALL)
        self.assertIsNone(data)
        self.assertIn("rc=5", error or "")
        with _patch_win_dll(None, None):
            data, error = netusage._fetch_tcp_table(netusage.AF_INET, netusage.TCP_TABLE_OWNER_PID_ALL)
        self.assertIsNone(data)
        self.assertIn("iphlpapi", error or "")
        with _patch_win_dll(types.SimpleNamespace(), None):
            self.assertIn("不可用", netusage._fetch_tcp_table(netusage.AF_INET, 5)[1] or "")

        class _Boom:
            def __call__(self, *args):
                raise OSError("boom")

        with _patch_win_dll(types.SimpleNamespace(GetExtendedTcpTable=_Boom()), None):
            data, error = netusage._fetch_tcp_table(netusage.AF_INET, 5)
        self.assertIsNone(data)
        self.assertIn("调用异常", error or "")

    def test_enumerate_raw_reports_one_protocol_failure_and_keeps_other(self):
        v6_raw = _v6_table([_v6_row(2, "::", 135, "::", 0, 333)])
        get_table = _FakeGetTcpTable({netusage.AF_INET6: v6_raw}, fail_rc={netusage.AF_INET: 5})
        ipp = types.SimpleNamespace(GetExtendedTcpTable=get_table)
        with _patch_win_dll(ipp, None):
            rows, warnings = netusage._enumerate_raw()
        self.assertEqual([r["pid"] for r in rows], [333])
        self.assertEqual(len(warnings), 1)
        self.assertIn("tcp", warnings[0])
        self.assertIn("rc=5", warnings[0])

    def test_non_windows_short_circuits_without_touching_dlls(self):
        with mock.patch.object(netusage, "_IS_WINDOWS", False), \
                mock.patch.object(netusage, "_win_dll", side_effect=AssertionError("must not load DLLs")):
            self.assertEqual(netusage.list_tcp_connections(), [])
            self.assertIsNone(netusage.system_net_io())
            self.assertEqual(netusage.per_connection_stats(), None)
            probe = netusage.probe_per_connection_stats()
            self.assertEqual(probe, {"available": False, "reason": "not-windows", "samples": 0, "stats": {}})
            snap = netusage.snapshot(top=5)
            self.assertEqual(set(snap), {"ts", "connections", "processes", "system", "stats_available", "warnings"})
            self.assertEqual(snap["connections"], [])
            self.assertEqual(snap["processes"], [])
            self.assertIsNone(snap["system"])
            self.assertFalse(snap["stats_available"])
            self.assertEqual(len(snap["warnings"]), 1)
            self.assertIsInstance(snap["ts"], float)
            rates = netusage.sample_rates(snap, snap)
            self.assertEqual(rates, {"elapsed": 0.0, "in_bps": None, "out_bps": None, "processes": None})


# ---------------------------- eStats sanity ----------------------------


class EstatsSanityTests(unittest.TestCase):
    def test_struct_layouts_match_windows_sdk(self):
        self.assertEqual(ctypes.sizeof(netusage._DATA_ROD), 96)
        offsets = {name: getattr(netusage._DATA_ROD, name).offset for name, _ in netusage._DATA_ROD._fields_}
        self.assertEqual(offsets["DataBytesOut"], 0)
        self.assertEqual(offsets["SoftErrors"], 48)
        self.assertEqual(offsets["ThruBytesAcked"], 72)
        self.assertEqual(offsets["RcvNxt"], 80)
        self.assertEqual(offsets["ThruBytesReceived"], 88)
        self.assertEqual(ctypes.sizeof(netusage._MIB_TCPROW), 20)
        self.assertEqual(ctypes.sizeof(netusage._MIB_TCP6ROW), 52)
        if netusage._IS_WINDOWS:
            self.assertEqual(ctypes.sizeof(netusage._MIB_IF_ROW2), 1352)
            self.assertEqual(netusage._MIB_IF_ROW2.InOctets.offset, 1208)
            self.assertEqual(netusage._MIB_IF_ROW2.OutOctets.offset, 1280)
            self.assertEqual(netusage._MIB_IF_ROW2.OutQLen.offset, 1344)
            self.assertEqual(netusage._MIB_IF_ROW2.Flags.offset, 1152)

    def test_record_decoder_matches_packed_offsets(self):
        record = _default_record()
        raw = _rod_bytes()
        self.assertEqual(netusage._record_from_raw(raw), record)
        self.assertEqual(netusage._record_from_raw(raw[:95]), {})
        self.assertEqual(netusage._record_from_raw(b""), {})
        self.assertEqual(netusage._record_from_raw(None), {})  # type: ignore[arg-type]

    def test_valid_record_passes(self):
        self.assertIsNone(netusage._validate_estats_record(_default_record()))
        self.assertIsNone(netusage._validate_estats_record(
            _default_record(), system={"bytes_in": 1_000_000, "bytes_out": 1_000_000}))

    def test_valid_receive_only_and_send_only_records_pass(self):
        receive_only = _default_record(
            data_bytes_out=0, data_segs_out=0, segs_out=3, thru_bytes_acked=0, snd_una=500, snd_nxt=500, snd_max=500)
        self.assertIsNone(netusage._validate_estats_record(receive_only))
        send_only = _default_record(
            data_bytes_in=0, data_segs_in=0, segs_in=2, thru_bytes_received=0, rcv_nxt=700)
        self.assertIsNone(netusage._validate_estats_record(send_only))
        # SYN/FIN consumption of sequence space: thru counter may exceed data bytes by up to 2.
        borderline = _default_record(data_bytes_out=100, data_segs_out=1, thru_bytes_acked=102)
        self.assertIsNone(netusage._validate_estats_record(borderline))

    def test_sequence_wraparound_is_accepted(self):
        wrapped = _default_record(snd_una=0xFFFFFFF0, snd_nxt=0x00000010, snd_max=0x00000020)
        self.assertIsNone(netusage._validate_estats_record(wrapped))

    def test_observed_garbage_payloads_are_rejected(self):
        for index, raw in enumerate(_OBSERVED_GARBAGE):
            with self.subTest(index=index):
                self.assertEqual(len(raw), 96)
                record = netusage._record_from_raw(raw)
                self.assertIsNotNone(netusage._validate_estats_record(record))
                ok, reason = netusage._evaluate_estats_records([record])
                self.assertFalse(ok)
                self.assertTrue(reason.startswith("implausible:"), reason)

    def test_all_zero_and_non_dict_records_are_rejected(self):
        zero = netusage._record_from_raw(_ZERO_ROD)
        self.assertEqual(netusage._validate_estats_record(zero), "all-zero")
        self.assertFalse(netusage._evaluate_estats_records([zero])[0])
        for bad in (None, {}, [], "x", 0):
            with self.subTest(bad=bad):
                self.assertIsNotNone(netusage._validate_estats_record(bad))

    def test_inconsistent_records_are_rejected_with_reason(self):
        cases = [
            ({"data_segs_out": 0}, "data-out-inconsistent"),
            ({"data_bytes_out": 0, "thru_bytes_acked": 0}, "data-out-inconsistent"),
            ({"data_segs_in": 0, "thru_bytes_received": 0}, "data-in-inconsistent"),
            ({"data_bytes_in": 0, "thru_bytes_received": 0}, "data-in-inconsistent"),
            ({"segs_out": 9}, "segs-out-inconsistent"),
            ({"segs_in": 19}, "segs-in-inconsistent"),
            ({"soft_errors": 0, "soft_error_reason": 5}, "soft-error-reason-inconsistent"),
            ({"thru_bytes_acked": 1003}, "thru-acked-too-large"),
            ({"thru_bytes_received": 5003}, "thru-received-too-large"),
            ({"snd_una": 3000}, "snd-order-inconsistent"),
            ({"snd_max": 1500}, "snd-max-order-inconsistent"),
            ({"data_bytes_out": 1 << 55}, "data_bytes_out-too-large"),
            ({"segs_out": 1 << 55}, "segs_out-too-large"),
            ({"data_bytes_in": -1}, "invalid-data_bytes_in"),
            ({"data_bytes_in": True}, "invalid-data_bytes_in"),
            ({"data_bytes_in": "5000"}, "invalid-data_bytes_in"),
            ({"data_bytes_in": 1.5}, "invalid-data_bytes_in"),
        ]
        for overrides, fragment in cases:
            with self.subTest(overrides=overrides):
                reason = netusage._validate_estats_record(_default_record(**overrides))
                self.assertIsNotNone(reason)
                self.assertIn(fragment, reason or "")
        missing = _default_record()
        del missing["rcv_nxt"]
        self.assertIn("missing-rcv_nxt", netusage._validate_estats_record(missing) or "")

    def test_soft_errors_with_reason_and_nonzero_fields_pass(self):
        record = _default_record(soft_errors=3, soft_error_reason=2)
        self.assertIsNone(netusage._validate_estats_record(record))

    def test_system_total_cross_check_rejects_implausibly_large_connection(self):
        big_in = _default_record(data_bytes_in=300_000_000, data_segs_in=300_000, segs_in=300_010,
                                 thru_bytes_received=300_000_000)
        reason = netusage._validate_estats_record(big_in, system={"bytes_in": 1000, "bytes_out": 1000})
        self.assertEqual(reason, "data-bytes-in-exceeds-system-total")
        self.assertIsNone(netusage._validate_estats_record(big_in, system={"bytes_in": 10_000_000_000, "bytes_out": 1000}))
        big_out = _default_record(data_bytes_out=300_000_000, data_segs_out=300_000, segs_out=300_010,
                                  thru_bytes_acked=300_000_000)
        self.assertEqual(
            netusage._validate_estats_record(big_out, system={"bytes_in": 10_000_000_000, "bytes_out": 1000}),
            "data-bytes-out-exceeds-system-total")
        self.assertIsNone(netusage._validate_estats_record(big_out, system={"bytes_in": 10_000_000_000, "bytes_out": 10_000_000_000}))
        # A missing/malformed system dict does not block absolute-cap validation.
        self.assertIsNone(netusage._validate_estats_record(big_in, system=None))
        self.assertIsNone(netusage._validate_estats_record(big_in, system={"bytes_in": "big"}))

    def test_evaluate_records_requires_nonempty_unique_valid_set(self):
        self.assertEqual(netusage._evaluate_estats_records([]), (False, "no-established-connections"))
        good = _default_record()
        self.assertEqual(netusage._evaluate_estats_records([good]), (True, "ok"))
        self.assertEqual(netusage._evaluate_estats_records([good, good]), (False, "duplicate-records"))
        other = _default_record(rcv_nxt=9999)
        self.assertEqual(netusage._evaluate_estats_records([good, other]), (True, "ok"))
        ok, reason = netusage._evaluate_estats_records([good, _default_record(data_bytes_in=-1)])
        self.assertFalse(ok)
        self.assertEqual(reason, "implausible:invalid-data_bytes_in")


@mock.patch.object(netusage, "_IS_WINDOWS", True)
class ProbeStatsTests(unittest.TestCase):
    def setUp(self):
        netusage.clear_process_cache()

    def tearDown(self):
        netusage.clear_process_cache()

    def _raw_established(self, proto: str = "tcp", count: int = 1) -> list[dict]:
        rows = []
        for index in range(count):
            if proto == "tcp":
                rows.append({"proto": "tcp", "local_ip": "10.0.0.5", "local_port": 50000 + index,
                             "remote_ip": "10.0.0.6", "remote_port": 443, "state": "ESTABLISHED", "pid": 111})
            else:
                rows.append({"proto": "tcp6", "local_ip": "::1", "local_port": 50000 + index, "local_scope": 2,
                             "remote_ip": "::1", "remote_port": 443, "remote_scope": 3,
                             "state": "ESTABLISHED", "pid": 111})
        return rows

    def test_probe_available_with_plausible_records(self):
        first = _rod_bytes()
        second = _rod_bytes(data_bytes_out=2048, data_segs_out=2, data_bytes_in=0, data_segs_in=0,
                            segs_out=4, segs_in=2, snd_una=2000, snd_nxt=4048, snd_max=4048,
                            thru_bytes_acked=2000, rcv_nxt=500, thru_bytes_received=0)
        estats = _FakeEstats([first, second])
        ipp = types.SimpleNamespace(GetPerTcpConnectionEStats=estats)
        rows = self._raw_established("tcp", 2)
        system = {"bytes_in": 1_000_000, "bytes_out": 2_000_000, "time": 100.0}
        with _patch_win_dll(ipp, None):
            probe = netusage._probe_connection_stats(rows, system)
        self.assertTrue(probe["available"], probe)
        self.assertEqual(probe["reason"], "ok")
        self.assertEqual(probe["samples"], 2)
        self.assertEqual(probe["stats"], {
            "tcp|10.0.0.5:50000|10.0.0.6:443|111": {"bytes_in": 5000, "bytes_out": 1000},
            "tcp|10.0.0.5:50001|10.0.0.6:443|111": {"bytes_in": 0, "bytes_out": 2048},
        })
        self.assertEqual(len(estats.calls), 2)
        self.assertEqual(estats.calls[0]["estats_type"], 1)
        self.assertIsNone(estats.calls[0]["rw"])
        self.assertIsNone(estats.calls[0]["ros"])
        self.assertEqual(estats.calls[0]["rod_size"], 96)
        row = estats.rows[0]
        self.assertEqual(row.dwState, 5)
        self.assertEqual(row.dwLocalAddr, _ipv4_dword("10.0.0.5"))
        self.assertEqual(row.dwLocalPort, netusage._encode_port(50000))
        self.assertEqual(row.dwRemoteAddr, _ipv4_dword("10.0.0.6"))
        self.assertEqual(row.dwRemotePort, netusage._encode_port(443))

    def test_probe_ipv6_uses_getpertcp6_and_passes_scope_ids(self):
        estats6 = _FakeEstats(_rod_bytes())
        ipp = types.SimpleNamespace(GetPerTcpConnectionEStats=_FakeEstats(_rod_bytes()),
                                    GetPerTcp6ConnectionEStats=estats6)
        rows = self._raw_established("tcp6", 1)
        with _patch_win_dll(ipp, None):
            probe = netusage._probe_connection_stats(rows, None)
        self.assertTrue(probe["available"], probe)
        self.assertEqual(probe["stats"], {"tcp6|[::1]:50000|[::1]:443|111": {"bytes_in": 5000, "bytes_out": 1000}})
        self.assertEqual(len(estats6.calls), 1)
        row = estats6.rows[0]
        self.assertEqual(row.State, 5)
        self.assertEqual(row.dwLocalScopeId, 2)
        self.assertEqual(row.dwRemoteScopeId, 3)
        self.assertEqual(row.dwLocalPort, netusage._encode_port(50000))
        self.assertEqual(row.dwRemotePort, netusage._encode_port(443))
        self.assertEqual(bytes(row.LocalAddr), socket.inet_pton(socket.AF_INET6, "::1"))

    def test_probe_rejects_garbage_and_never_exposes_stats(self):
        estats = _FakeEstats(list(_OBSERVED_GARBAGE[:2]))
        ipp = types.SimpleNamespace(GetPerTcpConnectionEStats=estats)
        rows = self._raw_established("tcp", 2)
        with _patch_win_dll(ipp, None):
            probe = netusage._probe_connection_stats(rows, {"bytes_in": 1_000_000, "bytes_out": 1_000_000})
            public = netusage.per_connection_stats()
        self.assertFalse(probe["available"])
        self.assertEqual(probe["stats"], {})
        self.assertTrue(probe["reason"].startswith("implausible:"), probe["reason"])
        self.assertIsNone(public)

    def test_probe_rejects_all_zero_records(self):
        ipp = types.SimpleNamespace(GetPerTcpConnectionEStats=_FakeEstats(_ZERO_ROD))
        with _patch_win_dll(ipp, None):
            probe = netusage._probe_connection_stats(self._raw_established("tcp", 1), None)
        self.assertFalse(probe["available"])
        self.assertEqual(probe["reason"], "implausible:all-zero")
        self.assertEqual(probe["stats"], {})

    def test_probe_rejects_duplicate_records(self):
        ipp = types.SimpleNamespace(GetPerTcpConnectionEStats=_FakeEstats([_rod_bytes(), _rod_bytes()]))
        with _patch_win_dll(ipp, None):
            probe = netusage._probe_connection_stats(self._raw_established("tcp", 2), None)
        self.assertFalse(probe["available"])
        self.assertEqual(probe["reason"], "duplicate-records")
        self.assertEqual(probe["stats"], {})

    def test_probe_get_failure_marks_unavailable(self):
        estats = _FakeEstats(_rod_bytes(), rc=5)
        ipp = types.SimpleNamespace(GetPerTcpConnectionEStats=estats)
        with _patch_win_dll(ipp, None):
            probe = netusage._probe_connection_stats(self._raw_established("tcp", 2), None)
        self.assertFalse(probe["available"])
        self.assertEqual(probe["reason"], "get-failed(rc=5)")
        self.assertEqual(probe["stats"], {})
        self.assertEqual(probe["samples"], 2)
        self.assertEqual(len(estats.calls), 2)

    def test_probe_partial_failure_is_conservative(self):
        estats = _FakeEstats([_rod_bytes(), _rod_bytes()], rc=[0, 87])
        ipp = types.SimpleNamespace(GetPerTcpConnectionEStats=estats)
        with _patch_win_dll(ipp, None):
            probe = netusage._probe_connection_stats(self._raw_established("tcp", 2), None)
        self.assertFalse(probe["available"])
        self.assertEqual(probe["reason"], "get-failed(rc=87)")
        self.assertEqual(probe["stats"], {})

    def test_probe_without_established_connections_or_api(self):
        listening = [{"proto": "tcp", "local_ip": "0.0.0.0", "local_port": 80, "remote_ip": "0.0.0.0",
                      "remote_port": 0, "state": "LISTEN", "pid": 4}]
        with _patch_win_dll(None, None):
            probe = netusage._probe_connection_stats(listening, None)
        self.assertFalse(probe["available"])
        self.assertEqual(probe["reason"], "no-established-connections")
        self.assertEqual(probe["samples"], 0)
        with _patch_win_dll(None, None):
            probe = netusage._probe_connection_stats(self._raw_established("tcp", 1), None)
        self.assertFalse(probe["available"])
        self.assertEqual(probe["reason"], "api-unavailable")
        with _patch_win_dll(types.SimpleNamespace(), None):
            probe = netusage._probe_connection_stats(self._raw_established("tcp", 1), None)
        self.assertEqual(probe["reason"], "api-unavailable")

    def test_probe_accepts_public_connection_dicts(self):
        ipp = types.SimpleNamespace(GetPerTcpConnectionEStats=_FakeEstats(_rod_bytes()))
        public = [_public_conn("tcp", "10.0.0.5:50000", "10.0.0.6:443", "ESTABLISHED", 111, "a.exe"),
                  _public_conn("tcp", "0.0.0.0:80", "0.0.0.0:0", "LISTEN", 4, "System"),
                  {"proto": "tcp", "local": "bad", "remote": "worse", "state": "ESTABLISHED", "pid": 1},
                  "not-a-dict"]
        system = {"bytes_in": 1_000_000, "bytes_out": 1_000_000}
        with _patch_win_dll(ipp, None):
            probe = netusage.probe_per_connection_stats(public, system=system)
            stats = netusage.per_connection_stats(public, system=system)
        self.assertTrue(probe["available"], probe)
        self.assertEqual(stats, {"tcp|10.0.0.5:50000|10.0.0.6:443|111": {"bytes_in": 5000, "bytes_out": 1000}})
        self.assertEqual(probe["samples"], 1)

    def test_probe_default_enumerates_then_queries(self):
        raw = _v4_table([_v4_row(5, "10.0.0.5", 50000, "10.0.0.6", 443, 111)])
        estats = _FakeEstats(_rod_bytes())
        ipp = types.SimpleNamespace(GetExtendedTcpTable=_FakeGetTcpTable({netusage.AF_INET: raw}),
                                    GetPerTcpConnectionEStats=estats)
        with _patch_win_dll(ipp, _FakeKernel32({111: "C:\\a\\a.exe"})):
            probe = netusage.probe_per_connection_stats()
        self.assertTrue(probe["available"], probe)
        self.assertEqual(probe["stats"], {"tcp|10.0.0.5:50000|10.0.0.6:443|111": {"bytes_in": 5000, "bytes_out": 1000}})


# ---------------------------- system counters ----------------------------


@mock.patch.object(netusage, "_IS_WINDOWS", True)
class SystemNetIoTests(unittest.TestCase):
    def test_parse_if_table2_reads_flags_alias_and_octets(self):
        raw = _make_if_table2_bytes([
            {"index": 16, "alias": "WLAN", "flags": 0x05, "in": 1000, "out": 2000},
            {"index": 21, "alias": "WLAN-WFP", "flags": 0x02, "in": 1000, "out": 2000},
            {"index": 51, "alias": "Tailscale", "flags": 0x00, "in": 50, "out": 60},
        ])
        rows = netusage._parse_if_table2(raw)
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[0], {"index": 16, "alias": "WLAN", "hardware": True, "filter": False,
                                   "in_octets": 1000, "out_octets": 2000})
        self.assertEqual(rows[1]["filter"], True)
        self.assertEqual(rows[1]["hardware"], False)
        self.assertEqual(rows[2]["alias"], "Tailscale")
        self.assertEqual(rows[2]["in_octets"], 50)
        self.assertEqual(rows[2]["out_octets"], 60)

    def test_parse_if_table2_tolerates_empty_and_truncated_buffers(self):
        for data in (b"", b"\x01", b"\x00" * 7, struct.pack("<I", 3) + b"\x00" * 8):
            with self.subTest(length=len(data)):
                self.assertEqual(netusage._parse_if_table2(data), [])
        raw = _make_if_table2_bytes([{"alias": "A", "flags": 0, "in": 1, "out": 2}])
        parsed = netusage._parse_if_table2(raw[:-1])
        self.assertEqual(parsed, [])
        self.assertEqual(len(netusage._parse_if_table2(raw)), 1)

    def _fake_if_api(self, raw: bytes | None, rc: int = 0):
        state: dict = {"free_calls": [], "get_calls": 0, "buffer": None}

        def get_table(table_ptr_ref):
            state["get_calls"] += 1
            if rc != 0 or raw is None:
                return rc
            padded = (raw or b"") + b"\x00" * max(8 - len(raw or b""), 0)
            buf = (ctypes.c_ubyte * len(padded)).from_buffer_copy(padded)
            state["buffer"] = buf
            table_ptr_ref._obj.value = ctypes.addressof(buf)
            return 0

        def free_table(ptr):
            state["free_calls"].append(ptr)

        return types.SimpleNamespace(GetIfTable2=get_table, FreeMibTable=free_table), state

    def test_system_net_io_sums_only_non_filter_interfaces(self):
        raw = _make_if_table2_bytes([
            {"index": 16, "alias": "WLAN", "flags": 0x05, "in": 1000, "out": 2000},
            {"index": 21, "alias": "WLAN-WFP", "flags": 0x02, "in": 1000, "out": 2000},
            {"index": 51, "alias": "Tailscale", "flags": 0x00, "in": 50, "out": 60},
        ])
        ipp, state = self._fake_if_api(raw)
        with _patch_win_dll(ipp, None):
            before = time.time()
            result = netusage.system_net_io()
        self.assertEqual(set(result or {}), {"bytes_in", "bytes_out", "time"})
        self.assertEqual(result["bytes_in"], 1050)
        self.assertEqual(result["bytes_out"], 2060)
        self.assertIsInstance(result["time"], float)
        self.assertGreaterEqual(result["time"], before)
        self.assertEqual(state["get_calls"], 1)
        self.assertEqual(len(state["free_calls"]), 1)

    def test_system_net_io_returns_none_on_failures(self):
        for raw, rc, label in ((None, 5, "error rc"), (None, 0, "null pointer"), (b"", 0, "empty buffer")):
            with self.subTest(label=label):
                ipp, state = self._fake_if_api(raw, rc=rc)
                with _patch_win_dll(ipp, None):
                    self.assertIsNone(netusage.system_net_io())
                expected_frees = 0 if (rc != 0 or raw is None) else 1
                self.assertEqual(len(state["free_calls"]), expected_frees)
        only_filtered = _make_if_table2_bytes([{"alias": "WLAN-WFP", "flags": 0x02, "in": 10, "out": 20}])
        ipp, _state = self._fake_if_api(only_filtered)
        with _patch_win_dll(ipp, None):
            self.assertIsNone(netusage.system_net_io())
        with _patch_win_dll(None, None):
            self.assertIsNone(netusage.system_net_io())
        with _patch_win_dll(types.SimpleNamespace(), None):
            self.assertIsNone(netusage.system_net_io())


# ---------------------------- aggregation & rates ----------------------------


class AggregationTests(unittest.TestCase):
    def test_aggregate_counts_states_and_sorts_without_stats(self):
        conns = [
            _public_conn("tcp", "10.0.0.5:1", "10.0.0.6:443", "ESTABLISHED", 111, "chrome.exe"),
            _public_conn("tcp", "10.0.0.5:2", "10.0.0.6:443", "ESTABLISHED", 111, "chrome.exe"),
            _public_conn("tcp", "10.0.0.5:3", "10.0.0.6:80", "TIME_WAIT", 111, "chrome.exe"),
            _public_conn("tcp", "0.0.0.0:8080", "0.0.0.0:0", "LISTEN", 222, "svchost.exe"),
            _public_conn("tcp", "0.0.0.0:135", "0.0.0.0:0", "LISTEN", 222, "svchost.exe"),
            _public_conn("tcp", "0.0.0.0:445", "0.0.0.0:0", "LISTEN", 333, "svchost.exe"),
            _public_conn("tcp", "10.0.0.5:4", "10.0.0.6:443", "ESTABLISHED", 444, "a.exe"),
            _public_conn("tcp", "0.0.0.0:9", "0.0.0.0:0", "LISTEN", 555, ""),
        ]
        top = netusage.aggregate_processes(conns, top=10)
        self.assertEqual([p["pid"] for p in top], [111, 222, 444, 333, 555])
        self.assertEqual(top[0], {"pid": 111, "process": "chrome.exe", "connections": 3, "establish": 2, "listen": 0})
        self.assertEqual(top[1], {"pid": 222, "process": "svchost.exe", "connections": 2, "establish": 0, "listen": 2})
        self.assertEqual(top[2]["pid"], 444)
        self.assertEqual(top[2]["connections"], 1)
        self.assertEqual(top[2]["establish"], 1)
        self.assertEqual(top[3]["pid"], 333)
        self.assertEqual(top[4]["pid"], 555)
        self.assertEqual(top[4]["process"], "")
        for process in top:
            self.assertNotIn("bytes_in", process)
            self.assertNotIn("bytes_out", process)
        self.assertEqual(len(netusage.aggregate_processes(conns, top=2)), 2)
        self.assertEqual(netusage.aggregate_processes(conns, top=0), [])
        self.assertEqual(netusage.aggregate_processes(conns, top=-3), [])
        self.assertEqual(len(netusage.aggregate_processes(conns, top="abc")), 5)
        self.assertEqual(len(netusage.aggregate_processes(conns, top=None)), 5)
        self.assertEqual(len(netusage.aggregate_processes(conns, top=10_000)), 5)

    def test_aggregate_adds_bytes_only_when_stats_available(self):
        conns = [
            _public_conn("tcp", "10.0.0.5:1", "10.0.0.6:443", "ESTABLISHED", 111, "chrome.exe"),
            _public_conn("tcp", "10.0.0.5:2", "10.0.0.6:443", "ESTABLISHED", 111, "chrome.exe"),
            _public_conn("tcp", "0.0.0.0:8080", "0.0.0.0:0", "LISTEN", 222, "svchost.exe"),
            _public_conn("tcp6", "[::1]:3", "[::1]:4", "ESTABLISHED", 111, "chrome.exe"),
        ]
        stats = {
            "tcp|10.0.0.5:1|10.0.0.6:443|111": {"bytes_in": 1000, "bytes_out": 2000},
            "tcp|10.0.0.5:2|10.0.0.6:443|111": {"bytes_in": 500, "bytes_out": 250},
            "tcp6|[::1]:3|[::1]:4|111": {"bytes_in": 10, "bytes_out": 20},
        }
        top = netusage.aggregate_processes(conns, top=10, stats=stats)
        self.assertEqual(top[0]["pid"], 111)
        self.assertEqual(top[0]["connections"], 3)
        self.assertEqual(top[0]["establish"], 3)
        self.assertEqual(top[0]["bytes_in"], 1510)
        self.assertEqual(top[0]["bytes_out"], 2270)
        self.assertEqual(top[1]["pid"], 222)
        self.assertEqual(top[1]["bytes_in"], 0)
        self.assertEqual(top[1]["bytes_out"], 0)
        # Non-numeric/invalid stats entries are ignored rather than crashing.
        weird = {"tcp|10.0.0.5:1|10.0.0.6:443|111": {"bytes_in": "x", "bytes_out": True}}
        top2 = netusage.aggregate_processes(conns[:1], top=10, stats=weird)
        self.assertEqual((top2[0]["bytes_in"], top2[0]["bytes_out"]), (0, 0))

    def test_aggregate_prefers_nonempty_process_name_and_skips_bad_entries(self):
        conns = [
            _public_conn("tcp", "10.0.0.5:1", "10.0.0.6:443", "ESTABLISHED", 111, ""),
            _public_conn("tcp", "10.0.0.5:2", "10.0.0.6:443", "ESTABLISHED", 111, "chrome.exe"),
            "junk",
            {"pid": True, "process": "x"},
            {"pid": "bad", "process": "y"},
            {"process": "no-pid"},
        ]
        top = netusage.aggregate_processes(conns, top=10)  # type: ignore[arg-type]
        self.assertEqual(len(top), 1)
        self.assertEqual(top[0]["process"], "chrome.exe")
        self.assertEqual(top[0]["connections"], 2)
        self.assertEqual(netusage.aggregate_processes([], top=10), [])

    def test_conn_stats_key_matches_public_and_raw_forms(self):
        public = _public_conn("tcp6", "[::1]:50000", "[::1]:443", "ESTABLISHED", 111, "a.exe")
        self.assertEqual(netusage._conn_stats_key(public), "tcp6|[::1]:50000|[::1]:443|111")
        raw = {"proto": "tcp6", "local_ip": "::1", "local_port": 50000, "remote_ip": "::1", "remote_port": 443, "pid": 111}
        self.assertEqual(netusage._conn_stats_key(raw), "tcp6|[::1]:50000|[::1]:443|111")


class SampleRatesTests(unittest.TestCase):
    def _snap(self, *, time_value=100.0, bytes_in=1000, bytes_out=2000, processes=None, stats_available=False):
        return {
            "ts": time_value,
            "connections": [],
            "processes": processes or [],
            "system": {"bytes_in": bytes_in, "bytes_out": bytes_out, "time": time_value},
            "stats_available": stats_available,
            "warnings": [],
        }

    def test_system_rates(self):
        prev = self._snap(time_value=100.0, bytes_in=1000, bytes_out=2000)
        cur = self._snap(time_value=102.5, bytes_in=3500, bytes_out=7000)
        rates = netusage.sample_rates(prev, cur)
        self.assertAlmostEqual(rates["elapsed"], 2.5)
        self.assertAlmostEqual(rates["in_bps"], 1000.0)
        self.assertAlmostEqual(rates["out_bps"], 2000.0)
        self.assertIsNone(rates["processes"])

    def test_process_rates_only_for_pids_present_in_both(self):
        prev = self._snap(time_value=10.0, bytes_in=1000, bytes_out=2000, processes=[
            {"pid": 1, "process": "a.exe", "bytes_in": 100, "bytes_out": 200},
            {"pid": 2, "process": "b.exe", "bytes_in": 0, "bytes_out": 0},
            {"pid": 4, "process": "gone.exe", "bytes_in": 5, "bytes_out": 5},
        ], stats_available=True)
        cur = self._snap(time_value=12.0, bytes_in=2000, bytes_out=6000, processes=[
            {"pid": 1, "process": "a.exe", "bytes_in": 400, "bytes_out": 800},
            {"pid": 2, "process": "b.exe", "bytes_in": 100, "bytes_out": 0},
            {"pid": 3, "process": "new.exe", "bytes_in": 50, "bytes_out": 60},
        ], stats_available=True)
        rates = netusage.sample_rates(prev, cur)
        self.assertAlmostEqual(rates["elapsed"], 2.0)
        self.assertAlmostEqual(rates["in_bps"], 500.0)
        self.assertAlmostEqual(rates["out_bps"], 2000.0)
        self.assertEqual(rates["processes"], [
            {"pid": 1, "process": "a.exe", "in_bps": 150.0, "out_bps": 300.0},
            {"pid": 2, "process": "b.exe", "in_bps": 50.0, "out_bps": 0.0},
        ])

    def test_process_rates_none_when_stats_unavailable_or_missing_bytes(self):
        prev = self._snap(time_value=10.0, processes=[{"pid": 1, "process": "a.exe", "bytes_in": 1, "bytes_out": 1}],
                          stats_available=True)
        cur_no_stats = self._snap(time_value=12.0, processes=[{"pid": 1, "process": "a.exe", "bytes_in": 3, "bytes_out": 3}],
                                  stats_available=False)
        self.assertIsNone(netusage.sample_rates(prev, cur_no_stats)["processes"])
        self.assertIsNone(netusage.sample_rates(cur_no_stats, prev)["processes"])
        cur_no_bytes = self._snap(time_value=12.0, processes=[{"pid": 1, "process": "a.exe"}], stats_available=True)
        self.assertEqual(netusage.sample_rates(prev, cur_no_bytes)["processes"], [])
        prev_bad = self._snap(time_value=10.0, processes="oops", stats_available=True)
        self.assertIsNone(netusage.sample_rates(prev_bad, cur_no_bytes)["processes"])
        both_empty = self._snap(time_value=12.0, stats_available=True)
        self.assertEqual(netusage.sample_rates(prev, both_empty)["processes"], [])

    def test_negative_deltas_are_clamped_to_zero(self):
        prev = self._snap(time_value=100.0, bytes_in=5000, bytes_out=5000, processes=[
            {"pid": 7, "process": "x.exe", "bytes_in": 500, "bytes_out": 500}], stats_available=True)
        cur = self._snap(time_value=101.0, bytes_in=100, bytes_out=4000, processes=[
            {"pid": 7, "process": "x.exe", "bytes_in": 100, "bytes_out": 600}], stats_available=True)
        rates = netusage.sample_rates(prev, cur)
        self.assertAlmostEqual(rates["elapsed"], 1.0)
        self.assertEqual(rates["in_bps"], 0.0)
        self.assertEqual(rates["out_bps"], 0.0)
        self.assertEqual(rates["processes"], [{"pid": 7, "process": "x.exe", "in_bps": 0.0, "out_bps": 100.0}])

    def test_missing_or_invalid_system_or_time_yields_unavailable(self):
        good = self._snap(time_value=100.0)
        for bad_prev, bad_cur in (
            (None, good), (good, None), ({}, good),
            ({"system": None}, good), ({"system": {"bytes_in": 1}}, good),
            (self._snap(time_value=100.0), self._snap(time_value=100.0)),
            (self._snap(time_value=100.0), self._snap(time_value=99.0)),
            (self._snap(time_value="x"), self._snap(time_value=101.0)),
            (self._snap(time_value=True), self._snap(time_value=101.0)),
            (self._snap(time_value=float("nan")), self._snap(time_value=101.0)),
        ):
            with self.subTest(prev=bad_prev, cur=bad_cur):
                rates = netusage.sample_rates(bad_prev, bad_cur)  # type: ignore[arg-type]
                self.assertEqual(set(rates), {"elapsed", "in_bps", "out_bps", "processes"})
                self.assertEqual(rates["elapsed"], 0.0)
                self.assertIsNone(rates["in_bps"])
                self.assertIsNone(rates["out_bps"])
                self.assertIsNone(rates["processes"])
        partial = {"system": {"bytes_in": 100, "bytes_out": 50, "time": 1.0}}
        partial2 = {"system": {"bytes_in": 200, "time": 2.0}}
        rates = netusage.sample_rates(partial, partial2)
        self.assertAlmostEqual(rates["elapsed"], 1.0)
        self.assertAlmostEqual(rates["in_bps"], 100.0)
        self.assertIsNone(rates["out_bps"])


# ---------------------------- snapshot integration (fake APIs) ----------------------------


@mock.patch.object(netusage, "_IS_WINDOWS", True)
class SnapshotIntegrationTests(unittest.TestCase):
    def setUp(self):
        netusage.clear_process_cache()

    def tearDown(self):
        netusage.clear_process_cache()

    def _fixture(self, estats_payloads=None, estats_rc=0):
        tables = {
            netusage.AF_INET: _v4_table([
                _v4_row(5, "127.0.0.1", 51000, "127.0.0.1", 80, 111),
                _v4_row(5, "10.0.0.5", 52000, "10.0.0.6", 443, 111),
                _v4_row(2, "0.0.0.0", 8080, "0.0.0.0", 0, 222),
                _v4_row(11, "10.0.0.5", 53000, "10.0.0.6", 443, 0),
            ]),
            netusage.AF_INET6: _v6_table([_v6_row(2, "::", 135, "::", 0, 333)]),
        }
        kernel = _FakeKernel32({
            111: "C:\\Program Files\\Chrome\\chrome.exe",
            222: "C:\\Windows\\System32\\svchost.exe",
            333: "C:\\Windows\\System32\\svchost.exe",
        })
        estats = _FakeEstats(estats_payloads if estats_payloads is not None else [_rod_bytes(), _rod_bytes(
            data_bytes_out=2048, data_segs_out=2, data_bytes_in=0, data_segs_in=0, segs_out=4, segs_in=2,
            snd_una=2000, snd_nxt=4048, snd_max=4048, thru_bytes_acked=2000, rcv_nxt=500, thru_bytes_received=0)],
            rc=estats_rc)
        ipp = types.SimpleNamespace(
            GetExtendedTcpTable=_FakeGetTcpTable(tables),
            GetPerTcpConnectionEStats=estats,
        )
        return ipp, kernel, estats

    def test_snapshot_structure_aggregation_and_top(self):
        ipp, kernel, estats = self._fixture()
        system = {"bytes_in": 1_000_000, "bytes_out": 2_000_000, "time": 100.0}
        with _patch_win_dll(ipp, kernel), mock.patch.object(netusage, "system_net_io", return_value=system):
            snap = netusage.snapshot(top=3)
        self.assertEqual(set(snap), {"ts", "connections", "processes", "system", "stats_available", "warnings"})
        self.assertIsInstance(snap["ts"], float)
        self.assertEqual(snap["system"], system)
        self.assertTrue(snap["stats_available"])
        self.assertEqual(snap["warnings"], [])
        self.assertEqual(len(snap["connections"]), 5)
        self.assertEqual([c["state"] for c in snap["connections"]], ["ESTABLISHED", "ESTABLISHED", "LISTEN", "LISTEN", "TIME_WAIT"])
        self.assertEqual([c["pid"] for c in snap["connections"]], [111, 111, 222, 333, 0])
        for conn in snap["connections"]:
            self.assertEqual(set(conn), {"proto", "local", "remote", "state", "pid", "process"})
        self.assertEqual([(p["pid"], p["process"], p["connections"], p["establish"], p["listen"], p["bytes_in"], p["bytes_out"])
                          for p in snap["processes"]], [
            (111, "chrome.exe", 2, 2, 0, 5000, 3048),
            (222, "svchost.exe", 1, 0, 1, 0, 0),
            (333, "svchost.exe", 1, 0, 1, 0, 0),
        ])
        self.assertEqual(len(estats.calls), 2)
        with _patch_win_dll(ipp, kernel), mock.patch.object(netusage, "system_net_io", return_value=system):
            full = netusage.snapshot(top=10)
            none_top = netusage.snapshot(top=0)
            bad_top = netusage.snapshot(top="abc")
        self.assertEqual([p["pid"] for p in full["processes"]], [111, 222, 333, 0])
        self.assertEqual(none_top["processes"], [])
        self.assertEqual(len(none_top["connections"]), 5)
        self.assertEqual(len(bad_top["processes"]), 4)

    def test_snapshot_marks_stats_unavailable_for_garbage_and_zero(self):
        for label, payloads, expected in (
            ("garbage", list(_OBSERVED_GARBAGE[:2]), "implausible:"),
            ("zero", [_ZERO_ROD, _ZERO_ROD], "implausible:all-zero"),
            ("duplicate", [_rod_bytes(), _rod_bytes()], "duplicate-records"),
        ):
            with self.subTest(label=label):
                ipp, kernel, _estats = self._fixture(estats_payloads=payloads)
                system = {"bytes_in": 1_000_000, "bytes_out": 2_000_000, "time": 100.0}
                with _patch_win_dll(ipp, kernel), mock.patch.object(netusage, "system_net_io", return_value=system):
                    snap = netusage.snapshot(top=10)
                self.assertFalse(snap["stats_available"])
                self.assertEqual(snap["system"], system)
                for process in snap["processes"]:
                    self.assertNotIn("bytes_in", process)
                    self.assertNotIn("bytes_out", process)
                self.assertTrue(any("合理性校验" in warning for warning in snap["warnings"]), snap["warnings"])
                self.assertTrue(any(expected in warning for warning in snap["warnings"]), snap["warnings"])

    def test_snapshot_reports_get_failure_and_system_unavailable(self):
        ipp, kernel, _estats = self._fixture(estats_rc=5)
        with _patch_win_dll(ipp, kernel), mock.patch.object(netusage, "system_net_io", return_value=None):
            snap = netusage.snapshot(top=10)
        self.assertEqual(snap["system"], None)
        self.assertFalse(snap["stats_available"])
        self.assertTrue(any("系统级收发字节不可用" in w for w in snap["warnings"]), snap["warnings"])
        self.assertTrue(any("get-failed(rc=5)" in w for w in snap["warnings"]), snap["warnings"])
        for process in snap["processes"]:
            self.assertNotIn("bytes_in", process)

    def test_snapshot_no_established_connections_warns_but_keeps_listeners(self):
        tables = {netusage.AF_INET: _v4_table([_v4_row(2, "0.0.0.0", 8080, "0.0.0.0", 0, 222)]),
                  netusage.AF_INET6: _v6_table([])}
        ipp = types.SimpleNamespace(GetExtendedTcpTable=_FakeGetTcpTable(tables), GetPerTcpConnectionEStats=_FakeEstats())
        kernel = _FakeKernel32({222: "C:\\Windows\\System32\\svchost.exe"})
        with _patch_win_dll(ipp, kernel), \
                mock.patch.object(netusage, "system_net_io", return_value={"bytes_in": 1, "bytes_out": 2, "time": 5.0}):
            snap = netusage.snapshot(top=10)
        self.assertFalse(snap["stats_available"])
        self.assertEqual(len(snap["connections"]), 1)
        self.assertEqual(snap["processes"], [{"pid": 222, "process": "svchost.exe", "connections": 1,
                                              "establish": 0, "listen": 1}])
        self.assertTrue(any("ESTABLISHED" in w for w in snap["warnings"]), snap["warnings"])

    def test_snapshot_handles_enumeration_errors_gracefully(self):
        get_table = _FakeGetTcpTable({}, fail_rc=5)
        ipp = types.SimpleNamespace(GetExtendedTcpTable=get_table)
        with _patch_win_dll(ipp, _FakeKernel32({})), \
                mock.patch.object(netusage, "system_net_io", return_value={"bytes_in": 1, "bytes_out": 2, "time": 5.0}):
            snap = netusage.snapshot(top=10)
        self.assertEqual(snap["connections"], [])
        self.assertEqual(snap["processes"], [])
        self.assertFalse(snap["stats_available"])
        self.assertTrue(any("TCP 连接枚举失败" in w for w in snap["warnings"]), snap["warnings"])


# ---------------------------- real-machine smoke tests ----------------------------


@unittest.skipUnless(netusage._IS_WINDOWS, "Windows-only smoke tests")
class RealWindowsSmokeTests(unittest.TestCase):
    def setUp(self):
        netusage.clear_process_cache()

    def tearDown(self):
        netusage.clear_process_cache()

    def test_real_list_tcp_connections_returns_well_formed_rows(self):
        conns = netusage.list_tcp_connections()
        self.assertIsInstance(conns, list)
        for conn in conns[:200]:
            self.assertEqual(set(conn), {"proto", "local", "remote", "state", "pid", "process"})
            self.assertIn(conn["proto"], ("tcp", "tcp6"))
            self.assertIsInstance(conn["local"], str)
            self.assertIsInstance(conn["remote"], str)
            self.assertIn(":", conn["local"])
            self.assertIn(":", conn["remote"])
            self.assertIsInstance(conn["state"], str)
            self.assertTrue(conn["state"])
            self.assertIsInstance(conn["pid"], int)
            self.assertGreaterEqual(conn["pid"], 0)
            self.assertIsInstance(conn["process"], str)
            if conn["proto"] == "tcp6":
                self.assertTrue(conn["local"].startswith("["), conn["local"])
                self.assertTrue(conn["remote"].startswith("["), conn["remote"])

    def test_real_own_listener_is_enumerated_with_process_name(self):
        try:
            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
        except OSError as exc:
            self.skipTest(f"cannot bind local listener: {exc}")
        try:
            port = listener.getsockname()[1]
            pid = os.getpid()
            expected_process = os.path.basename(sys.executable)
            conns = netusage.list_tcp_connections()
            matches = [c for c in conns if c["proto"] == "tcp" and c["state"] == "LISTEN"
                       and c["local"] == f"127.0.0.1:{port}" and c["pid"] == pid]
            self.assertEqual(len(matches), 1, f"own listener {port} not found among {len(conns)} rows")
            self.assertEqual(matches[0]["process"].lower(), expected_process.lower())
            self.assertEqual(matches[0]["remote"], "0.0.0.0:0")
            snap = netusage.snapshot(top=netusage.MAX_TOP)
            own = [p for p in snap["processes"] if p["pid"] == pid]
            self.assertTrue(own, "own process missing from snapshot processes")
            self.assertGreaterEqual(own[0]["listen"], 1)
            self.assertEqual(own[0]["process"].lower(), expected_process.lower())
        finally:
            listener.close()

    def test_real_own_ipv6_listener_is_enumerated(self):
        if not socket.has_ipv6:
            self.skipTest("IPv6 not available")
        try:
            listener = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            listener.bind(("::1", 0))
            listener.listen(1)
        except OSError as exc:
            self.skipTest(f"cannot bind IPv6 listener: {exc}")
        try:
            port = listener.getsockname()[1]
            conns = netusage.list_tcp_connections()
            matches = [c for c in conns if c["proto"] == "tcp6" and c["state"] == "LISTEN"
                       and c["local"] == f"[::1]:{port}" and c["pid"] == os.getpid()]
            self.assertTrue(matches, f"own IPv6 listener [::1]:{port} not enumerated")
            self.assertEqual(matches[0]["process"].lower(), os.path.basename(sys.executable).lower())
        finally:
            listener.close()

    def test_real_system_net_io_is_sane(self):
        before = time.time()
        first = netusage.system_net_io()
        after = time.time()
        self.assertIsInstance(first, dict)
        self.assertEqual(set(first), {"bytes_in", "bytes_out", "time"})
        self.assertIsInstance(first["bytes_in"], int)
        self.assertIsInstance(first["bytes_out"], int)
        self.assertGreaterEqual(first["bytes_in"], 0)
        self.assertGreaterEqual(first["bytes_out"], 0)
        self.assertIsInstance(first["time"], float)
        self.assertGreaterEqual(first["time"], before)
        self.assertLessEqual(first["time"], after + 1.0)
        second = netusage.system_net_io()
        self.assertIsInstance(second, dict)
        self.assertGreaterEqual(second["time"], first["time"])

    def test_real_probe_is_consistent_and_never_reports_unvalidated_stats(self):
        probe = netusage.probe_per_connection_stats()
        self.assertIn("available", probe)
        self.assertIn("reason", probe)
        self.assertIn("samples", probe)
        self.assertIn("stats", probe)
        self.assertIsInstance(probe["available"], bool)
        self.assertIsInstance(probe["reason"], str)
        self.assertIsInstance(probe["samples"], int)
        self.assertIsInstance(probe["stats"], dict)
        stats = netusage.per_connection_stats()
        if probe["available"]:
            self.assertEqual(probe["reason"], "ok")
            self.assertEqual(stats, probe["stats"])
            system = netusage.system_net_io() or {}
            for entry in probe["stats"].values():
                self.assertIsInstance(entry["bytes_in"], int)
                self.assertIsInstance(entry["bytes_out"], int)
                self.assertGreaterEqual(entry["bytes_in"], 0)
                self.assertGreaterEqual(entry["bytes_out"], 0)
                if isinstance(system.get("bytes_in"), int):
                    self.assertLessEqual(entry["bytes_in"], max(system["bytes_in"] * 4, 256 * 1024 * 1024))
                if isinstance(system.get("bytes_out"), int):
                    self.assertLessEqual(entry["bytes_out"], max(system["bytes_out"] * 4, 256 * 1024 * 1024))
        else:
            self.assertIsNone(stats)
            self.assertEqual(probe["stats"], {})
            if probe["samples"] == 0:
                self.assertEqual(probe["reason"], "no-established-connections")
            else:
                # This machine’s GetPerTcpConnectionEStats returns rc=0 with garbage;
                # the sanity gate must reject it (or the API might be genuinely unsupported/failing).
                self.assertTrue(
                    probe["reason"].startswith(("implausible:", "duplicate-records", "get-failed("))
                    or probe["reason"] in ("api-unavailable",),
                    probe["reason"],
                )

    def test_real_snapshot_structure_and_stats_consistency(self):
        snap = netusage.snapshot(top=5)
        self.assertEqual(set(snap), {"ts", "connections", "processes", "system", "stats_available", "warnings"})
        self.assertIsInstance(snap["ts"], float)
        self.assertIsInstance(snap["connections"], list)
        self.assertIsInstance(snap["processes"], list)
        self.assertLessEqual(len(snap["processes"]), 5)
        self.assertIsInstance(snap["warnings"], list)
        for warning in snap["warnings"]:
            self.assertIsInstance(warning, str)
        self.assertIsInstance(snap["stats_available"], bool)
        self.assertTrue(snap["system"] is None or set(snap["system"]) == {"bytes_in", "bytes_out", "time"})
        previous = None
        for process in snap["processes"]:
            self.assertEqual(set(process), {"pid", "process", "connections", "establish", "listen"}
                             | ({"bytes_in", "bytes_out"} if snap["stats_available"] else set()))
            self.assertGreaterEqual(process["connections"], 1)
            self.assertGreaterEqual(process["establish"], 0)
            self.assertGreaterEqual(process["listen"], 0)
            if previous is not None:
                self.assertGreaterEqual(previous, process["connections"])
            previous = process["connections"]
        if snap["stats_available"]:
            for process in snap["processes"]:
                self.assertIsInstance(process["bytes_in"], int)
                self.assertIsInstance(process["bytes_out"], int)
        else:
            for process in snap["processes"]:
                self.assertNotIn("bytes_in", process)
                self.assertNotIn("bytes_out", process)

    def test_real_two_snapshots_sample_rates(self):
        prev = netusage.snapshot(top=5)
        time.sleep(0.15)
        cur = netusage.snapshot(top=5)
        rates = netusage.sample_rates(prev, cur)
        self.assertGreater(rates["elapsed"], 0.0)
        if prev["system"] is not None and cur["system"] is not None:
            self.assertIsNotNone(rates["in_bps"])
            self.assertIsNotNone(rates["out_bps"])
            self.assertGreaterEqual(rates["in_bps"], 0.0)
            self.assertGreaterEqual(rates["out_bps"], 0.0)
        if prev["stats_available"] and cur["stats_available"]:
            self.assertIsInstance(rates["processes"], list)
            for entry in rates["processes"]:
                self.assertGreaterEqual(entry["in_bps"], 0.0)
                self.assertGreaterEqual(entry["out_bps"], 0.0)
        else:
            self.assertIsNone(rates["processes"])


if __name__ == "__main__":
    unittest.main()
