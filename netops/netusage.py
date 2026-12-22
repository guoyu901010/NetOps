"""按进程 TCP 连接与吞吐数据层（Windows IP Helper API，只读，纯标准库）。

给 CLI ``netstat`` / Web ``/api/netstat`` 提供数据，不落盘、不写注册表、不修改系统设置：

* ``list_tcp_connections()``：用 ``iphlpapi.GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)``
  枚举 IPv4（``AF_INET``）与 IPv6（``AF_INET6``）TCP 连接。每项字段固定为
  ``proto`` (``"tcp"``/``"tcp6"``)、``local``/``remote`` (``"ip:port"``，IPv6 为
  ``"[ip]:port"``)、``state``（英文状态名，如 ``ESTABLISHED`` / ``LISTEN``）、
  ``pid``、``process``（可执行文件 basename；查不到为 ``""``）。端口按网络字节序
  解码（``ntohs`` 语义）。
* ``system_net_io()``：用 ``iphlpapi.GetIfTable2`` 读取各接口累计收发字节，只累加
  非过滤驱动接口（``MIB_IF_ROW2`` 的 ``FilterInterface`` 位为 0；否则 WFP/Npcap/QoS
  等过滤层会把同一份流量重复计入），返回 ``{"bytes_in", "bytes_out", "time"}``；
  失败返回 ``None``。
* ``per_connection_stats()`` / ``probe_per_connection_stats()``：best-effort 读取
  ``GetPerTcpConnectionEStats(TcpConnectionEstatsData=1, Rod=TCP_ESTATS_DATA_ROD_v0)``
  的每连接累计字节。**该接口在不少 Windows 机器上并未启用/不受支持：实测
  ``GetPerTcpConnectionEStats`` 会返回 0，却把未初始化的堆内容（看似随机的 64 位
  大数、重复的 UTF-16 路径字符串等）当作 ``TCP_ESTATS_DATA_ROD_v0`` 填进缓冲区。**
  因此这里对每条样本做严格合理性校验（全 0、字段量级、收发/分段/序号/确认字节的
  内部一致性、与系统累计字节的量级对比、多条连接记录完全相同等），任一异常即整体
  判定不可用并返回 ``None``，绝不把垃圾值当吞吐。可在支持的机器上自动启用。
* ``snapshot(top=10)``：一次采集的完整快照（字段见函数文档）；``stats_available``
  只有在每连接统计通过校验时才为 ``True``，此时 ``processes`` 才带 ``bytes_in``/
  ``bytes_out``。``top`` 只限制 ``processes`` 条数（``connections`` 始终为全量）。
* ``sample_rates(prev, cur)``：纯函数，根据两次快照算 ``elapsed`` 与系统
  ``in_bps``/``out_bps``（字节/秒）以及可得的每进程速率。

非 Windows 平台优雅降级：枚举返回空、``system_net_io()`` 返回 ``None``、
``probe_per_connection_stats()`` 返回 ``available=False, reason="not-windows"``，
``snapshot()`` 返回空快照并带一条 warning。

限制：按连接/进程的吞吐依赖上述 eStats 接口；不可用时只能提供系统级吞吐。
系统级字节为所有非过滤接口的累计值（含回环/虚拟适配器若有计数），用于增量速率。
"""
from __future__ import annotations

import ctypes
import math
import ntpath
import os
import socket
import struct
import time
from typing import Any

_IS_WINDOWS = os.name == "nt"

AF_INET = 2
AF_INET6 = 23
TCP_TABLE_OWNER_PID_ALL = 5
_ERROR_INSUFFICIENT_BUFFER = 122
_TCP_STATE_ESTABLISHED = 5
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_STATS_TYPE_DATA = 1
_V4_ROW_SIZE = 24
_V6_ROW_SIZE = 56
_ROD_SIZE = 96

DEFAULT_TOP = 10
MAX_TOP = 500
_MAX_STATS_SAMPLES = 32
_MAX_PLAUSIBLE_COUNTER = 1 << 50
_MAX_PLAUSIBLE_BYTES = 1 << 50
_ESTATS_SYSTEM_FLOOR = 256 * 1024 * 1024

_TCP_STATE_NAMES = {
    1: "CLOSED",
    2: "LISTEN",
    3: "SYN_SENT",
    4: "SYN_RCVD",
    5: "ESTABLISHED",
    6: "FIN_WAIT1",
    7: "FIN_WAIT2",
    8: "CLOSE_WAIT",
    9: "CLOSING",
    10: "LAST_ACK",
    11: "TIME_WAIT",
    12: "DELETE_TCB",
}

__all__ = [
    "DEFAULT_TOP",
    "MAX_TOP",
    "tcp_state_name",
    "list_tcp_connections",
    "system_net_io",
    "probe_per_connection_stats",
    "per_connection_stats",
    "snapshot",
    "sample_rates",
    "aggregate_processes",
    "clear_process_cache",
]


# ---------------------------- ctypes 结构（仅 Windows 实际调用） ----------------------------


class _MIB_TCPROW(ctypes.Structure):
    """``MIB_TCPROW_LH``：GetPerTcpConnectionEStats 的 IPv4 连接键。"""

    _fields_ = [
        ("dwState", ctypes.c_uint32),
        ("dwLocalAddr", ctypes.c_uint32),
        ("dwLocalPort", ctypes.c_uint32),
        ("dwRemoteAddr", ctypes.c_uint32),
        ("dwRemotePort", ctypes.c_uint32),
    ]


class _MIB_TCP6ROW(ctypes.Structure):
    """``MIB_TCP6ROW``：GetPerTcp6ConnectionEStats 的 IPv6 连接键。"""

    _fields_ = [
        ("State", ctypes.c_uint32),
        ("LocalAddr", ctypes.c_ubyte * 16),
        ("dwLocalScopeId", ctypes.c_uint32),
        ("dwLocalPort", ctypes.c_uint32),
        ("RemoteAddr", ctypes.c_ubyte * 16),
        ("dwRemoteScopeId", ctypes.c_uint32),
        ("dwRemotePort", ctypes.c_uint32),
    ]


class _DATA_ROD(ctypes.Structure):
    """``TCP_ESTATS_DATA_ROD_v0``（Windows SDK tcpestats.h，96 字节）。"""

    _fields_ = [
        ("DataBytesOut", ctypes.c_uint64),
        ("DataSegsOut", ctypes.c_uint64),
        ("DataBytesIn", ctypes.c_uint64),
        ("DataSegsIn", ctypes.c_uint64),
        ("SegsOut", ctypes.c_uint64),
        ("SegsIn", ctypes.c_uint64),
        ("SoftErrors", ctypes.c_uint32),
        ("SoftErrorReason", ctypes.c_uint32),
        ("SndUna", ctypes.c_uint32),
        ("SndNxt", ctypes.c_uint32),
        ("SndMax", ctypes.c_uint32),
        ("ThruBytesAcked", ctypes.c_uint64),
        ("RcvNxt", ctypes.c_uint32),
        ("ThruBytesReceived", ctypes.c_uint64),
    ]


class _MIB_IF_ROW2(ctypes.Structure):
    """``MIB_IF_ROW2`` 的计数前缀（Windows SDK netioapi.h）。

    Windows 上 sizeof=1352、InOctets 偏移 1208、OutOctets 偏移 1280、OutQLen 偏移
    1344（已与本机 Get-NetAdapterStatistics 对照）。``InterfaceAndOperStatusFlags``
    是位域/字节区：byte0 的 bit0=HardwareInterface、bit1=FilterInterface（其余位
    及后续对齐字段不关心）；Flags 之后到 TransmitLinkSpeed 之间是 OperStatus 等
    字段，这里用 ``_pad`` 占位保持偏移。
    """

    _fields_ = [
        ("InterfaceLuid", ctypes.c_uint64),
        ("InterfaceIndex", ctypes.c_uint32),
        ("InterfaceGuid", ctypes.c_ubyte * 16),
        ("Alias", ctypes.c_wchar * 257),
        ("Description", ctypes.c_wchar * 257),
        ("PhysicalAddressLength", ctypes.c_uint32),
        ("PhysicalAddress", ctypes.c_ubyte * 32),
        ("PermanentPhysicalAddress", ctypes.c_ubyte * 32),
        ("Mtu", ctypes.c_uint32),
        ("Type", ctypes.c_uint32),
        ("TunnelType", ctypes.c_uint32),
        ("MediaType", ctypes.c_uint32),
        ("PhysicalMediumType", ctypes.c_uint32),
        ("AccessType", ctypes.c_uint32),
        ("DirectionType", ctypes.c_uint32),
        ("Flags", ctypes.c_ubyte * 1),
        ("_pad", ctypes.c_ubyte * 39),
        ("TransmitLinkSpeed", ctypes.c_uint64),
        ("ReceiveLinkSpeed", ctypes.c_uint64),
        ("InOctets", ctypes.c_uint64),
        ("InUcastPkts", ctypes.c_uint64),
        ("InNUcastPkts", ctypes.c_uint64),
        ("InDiscards", ctypes.c_uint64),
        ("InErrors", ctypes.c_uint64),
        ("InUnknownProtos", ctypes.c_uint64),
        ("InUcastOctets", ctypes.c_uint64),
        ("InMulticastOctets", ctypes.c_uint64),
        ("InBroadcastOctets", ctypes.c_uint64),
        ("OutOctets", ctypes.c_uint64),
        ("OutUcastPkts", ctypes.c_uint64),
        ("OutNUcastPkts", ctypes.c_uint64),
        ("OutDiscards", ctypes.c_uint64),
        ("OutErrors", ctypes.c_uint64),
        ("OutUcastOctets", ctypes.c_uint64),
        ("OutMulticastOctets", ctypes.c_uint64),
        ("OutBroadcastOctets", ctypes.c_uint64),
        ("OutQLen", ctypes.c_uint64),
    ]


_WIN_DLLS: dict[str, Any] = {}
_PROCESS_NAME_CACHE: dict[int, str] = {}


def clear_process_cache() -> None:
    """清空进程名缓存（测试/长期运行进程按需调用）。"""
    _PROCESS_NAME_CACHE.clear()


def _win_dll(name: str) -> Any | None:
    """延迟加载 Windows DLL；非 Windows 或加载失败返回 ``None``。"""
    if not _IS_WINDOWS:
        return None
    cached = _WIN_DLLS.get(name)
    if cached is not None:
        return cached
    try:
        dll = ctypes.WinDLL(name, use_last_error=True)  # type: ignore[attr-defined]
    except (AttributeError, OSError):
        return None
    _WIN_DLLS[name] = dll
    return dll


def _configure(fn: Any, argtypes: Any, restype: Any) -> None:
    """尽力设置 ctypes 原型；对测试替身（无 argtypes 属性）静默跳过。"""
    try:
        fn.argtypes = argtypes
        fn.restype = restype
    except (AttributeError, TypeError):
        pass


# ---------------------------- 纯转换辅助 ----------------------------


def tcp_state_name(code: int) -> str:
    """``MIB_TCP_STATE`` 数值 → 英文状态名；未知值返回 ``UNKNOWN_<n>``。"""
    try:
        value = int(code)
    except (TypeError, ValueError):
        return "UNKNOWN"
    return _TCP_STATE_NAMES.get(value, f"UNKNOWN_{value}")


def _decode_port(raw: int) -> int:
    """把表项里的端口 DWORD 按网络字节序解码（ntohs，高 16 位忽略）。"""
    return socket.ntohs(int(raw) & 0xFFFF)


def _encode_port(port: int) -> int:
    """主机序端口 → 表项/查询结构所需的网络字节序 DWORD（htons 对称）。"""
    return socket.ntohs(int(port) & 0xFFFF)


def _format_ipv4(addr: int) -> str:
    """``MIB_TCPROW_OWNER_PID.dwLocalAddr``（网络序字节放在 DWORD 内）→ 点分 IPv4。"""
    return socket.inet_ntoa(struct.pack("<I", int(addr) & 0xFFFFFFFF))


def _format_ipv6(raw: bytes) -> str:
    """16 字节 IPv6 地址 → 文本（不含 scope 后缀）。"""
    return socket.inet_ntop(socket.AF_INET6, bytes(raw)[:16])


def _format_endpoint(proto: str, ip: str, port: int) -> str:
    """格式化端点：IPv4 ``ip:port``；IPv6 ``[ip]:port``。"""
    if proto == "tcp6":
        return f"[{ip}]:{int(port)}"
    return f"{ip}:{int(port)}"


def _parse_endpoint(proto: str, text: str) -> tuple[str, int]:
    """``_format_endpoint`` 的逆操作；格式非法抛 ``ValueError``。"""
    if not isinstance(text, str) or not text.strip():
        raise ValueError(f"端点为空：{text!r}")
    value = text.strip()
    if proto == "tcp6":
        if not value.startswith("["):
            raise ValueError(f"IPv6 端点格式错误：{text!r}")
        host, sep, rest = value[1:].partition("]:")
        if not sep:
            raise ValueError(f"IPv6 端点格式错误：{text!r}")
    else:
        host, sep, rest = value.rpartition(":")
        if not sep:
            raise ValueError(f"端点格式错误：{text!r}")
    if not host or not rest.isdigit():
        raise ValueError(f"端点格式错误：{text!r}")
    port = int(rest)
    if port < 0 or port > 65535:
        raise ValueError(f"端口超出范围：{text!r}")
    return host, port


# ---------------------------- 表解析（纯函数，可注入原始缓冲区测试） ----------------------------


def _parse_tcp_table_v4(data: bytes) -> list[dict[str, Any]]:
    """解析 ``MIB_TCPTABLE_OWNER_PID`` 原始字节 → 内部行（含数值端点）。"""
    rows: list[dict[str, Any]] = []
    if not isinstance(data, (bytes, bytearray, memoryview)) or len(data) < 4:
        return rows
    raw = bytes(data)
    count = struct.unpack_from("<I", raw, 0)[0]
    available = (len(raw) - 4) // _V4_ROW_SIZE
    for index in range(min(int(count), available)):
        offset = 4 + index * _V4_ROW_SIZE
        state_code, local_addr, local_port, remote_addr, remote_port, pid = struct.unpack_from("<IIIIII", raw, offset)
        rows.append({
            "proto": "tcp",
            "local_ip": _format_ipv4(local_addr),
            "local_port": _decode_port(local_port),
            "remote_ip": _format_ipv4(remote_addr),
            "remote_port": _decode_port(remote_port),
            "state_code": int(state_code),
            "state": tcp_state_name(state_code),
            "pid": int(pid),
        })
    return rows


def _parse_tcp_table_v6(data: bytes) -> list[dict[str, Any]]:
    """解析 ``MIB_TCP6TABLE_OWNER_PID`` 原始字节 → 内部行（含 scope id）。"""
    rows: list[dict[str, Any]] = []
    if not isinstance(data, (bytes, bytearray, memoryview)) or len(data) < 4:
        return rows
    raw = bytes(data)
    count = struct.unpack_from("<I", raw, 0)[0]
    available = (len(raw) - 4) // _V6_ROW_SIZE
    for index in range(min(int(count), available)):
        offset = 4 + index * _V6_ROW_SIZE
        local_addr, local_scope, local_port, remote_addr, remote_scope, remote_port, state_code, pid = struct.unpack_from(
            "<16sII16sIIII", raw, offset)
        rows.append({
            "proto": "tcp6",
            "local_ip": _format_ipv6(local_addr),
            "local_port": _decode_port(local_port),
            "local_scope": int(local_scope),
            "remote_ip": _format_ipv6(remote_addr),
            "remote_port": _decode_port(remote_port),
            "remote_scope": int(remote_scope),
            "state_code": int(state_code),
            "state": tcp_state_name(state_code),
            "pid": int(pid),
        })
    return rows


def _parse_if_table2(data: bytes) -> list[dict[str, Any]]:
    """解析 ``MIB_IF_TABLE2`` 原始字节 → 接口计数行（输入输出字节、过滤驱动标记）。"""
    rows: list[dict[str, Any]] = []
    if not isinstance(data, (bytes, bytearray, memoryview)) or len(data) < 8:
        return rows
    raw = bytes(data)
    size = ctypes.sizeof(_MIB_IF_ROW2)
    count = struct.unpack_from("<I", raw, 0)[0]
    available = (len(raw) - 8) // size
    for index in range(min(int(count), available)):
        offset = 8 + index * size
        row = _MIB_IF_ROW2.from_buffer_copy(raw, offset)
        flags = int(row.Flags[0])
        rows.append({
            "index": int(row.InterfaceIndex),
            "alias": str(row.Alias),
            "hardware": bool(flags & 0x01),
            "filter": bool(flags & 0x02),
            "in_octets": int(row.InOctets),
            "out_octets": int(row.OutOctets),
        })
    return rows


# ---------------------------- Windows API 读取 ----------------------------


def _fetch_tcp_table(af: int, table_class: int) -> tuple[bytes | None, str | None]:
    """调用 GetExtendedTcpTable；返回 (原始表字节, 错误文案)。表为空时返回空字节串。"""
    ipp = _win_dll("iphlpapi")
    if ipp is None:
        return None, "iphlpapi 不可用"
    try:
        fn = ipp.GetExtendedTcpTable
    except AttributeError:
        return None, "GetExtendedTcpTable 不可用"
    _configure(
        fn,
        [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32), ctypes.c_int, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32],
        ctypes.c_uint32,
    )
    size = ctypes.c_uint32(0)
    try:
        rc = int(fn(None, ctypes.byref(size), 1, int(af), int(table_class), 0))
    except Exception as exc:  # noqa: BLE001 - 驱动/ctypes 异常都不能拖垮控制台
        return None, f"GetExtendedTcpTable 调用异常：{exc}"
    if rc != 0 and rc != _ERROR_INSUFFICIENT_BUFFER:
        return None, f"GetExtendedTcpTable(AF={af}) 失败：rc={rc}"
    for _ in range(4):
        wanted = max(int(size.value), 4)
        buf = ctypes.create_string_buffer(wanted)
        try:
            rc = int(fn(ctypes.cast(buf, ctypes.c_void_p), ctypes.byref(size), 1, int(af), int(table_class), 0))
        except Exception as exc:  # noqa: BLE001
            return None, f"GetExtendedTcpTable 调用异常：{exc}"
        if rc == 0:
            used = min(int(size.value), wanted) if int(size.value) > 0 else wanted
            return buf.raw[:used], None
        if rc != _ERROR_INSUFFICIENT_BUFFER:
            return None, f"GetExtendedTcpTable(AF={af}) 失败：rc={rc}"
    return None, f"GetExtendedTcpTable(AF={af}) 失败：缓冲区大小反复不足"


def _enumerate_raw() -> tuple[list[dict[str, Any]], list[str]]:
    """枚举 IPv4+IPv6 TCP 表；返回 (内部行, warnings)。非 Windows 返回空。"""
    rows: list[dict[str, Any]] = []
    warnings: list[str] = []
    if not _IS_WINDOWS:
        return rows, warnings
    for af, proto, parser in ((AF_INET, "tcp", _parse_tcp_table_v4), (AF_INET6, "tcp6", _parse_tcp_table_v6)):
        data, error = _fetch_tcp_table(af, TCP_TABLE_OWNER_PID_ALL)
        if error:
            warnings.append(f"TCP 连接枚举失败（{proto}）：{error}")
            continue
        if not data:
            continue
        try:
            rows.extend(parser(data))
        except Exception as exc:  # noqa: BLE001 - 单协议解析失败不影响另一协议
            warnings.append(f"TCP 连接表解析失败（{proto}）：{exc}")
    return rows, warnings


def _process_name(pid: int) -> str:
    """PID → 可执行文件 basename（kernel32.OpenProcess + QueryFullProcessImageNameW）。

    失败（无权限/进程已退出/pid<=0）返回 ``""``；成功结果按 PID 缓存。失败不缓存，
    避免 PID 复用或权限变化后永久缺失。
    """
    if not _IS_WINDOWS or isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return ""
    cached = _PROCESS_NAME_CACHE.get(pid)
    if cached is not None:
        return cached
    name = ""
    k32 = _win_dll("kernel32")
    if k32 is not None:
        try:
            open_process = k32.OpenProcess
            query_name = k32.QueryFullProcessImageNameW
            close_handle = k32.CloseHandle
        except AttributeError:
            return ""
        _configure(open_process, [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32], ctypes.c_void_p)
        _configure(query_name, [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint32)], ctypes.c_int)
        _configure(close_handle, [ctypes.c_void_p], ctypes.c_int)
        handle: Any = None
        try:
            handle = open_process(_PROCESS_QUERY_LIMITED_INFORMATION, 0, int(pid))
            if handle:
                capacity = 32768
                buf = ctypes.create_unicode_buffer(capacity)
                size = ctypes.c_uint32(capacity)
                if query_name(handle, 0, buf, ctypes.byref(size)):
                    full = buf.value
                    name = ntpath.basename(full) if full else ""
        except Exception:  # noqa: BLE001 - 进程可能刚好退出
            name = ""
        finally:
            if handle:
                try:
                    close_handle(handle)
                except Exception:  # noqa: BLE001
                    pass
    if name:
        _PROCESS_NAME_CACHE[pid] = name
    return name


def _public_connection(raw: dict[str, Any]) -> dict[str, Any]:
    """内部行 → 对外连接 dict（固定 6 字段）。"""
    proto = str(raw.get("proto") or "tcp")
    pid = int(raw.get("pid") or 0)
    return {
        "proto": proto,
        "local": _format_endpoint(proto, str(raw.get("local_ip") or ""), int(raw.get("local_port") or 0)),
        "remote": _format_endpoint(proto, str(raw.get("remote_ip") or ""), int(raw.get("remote_port") or 0)),
        "state": str(raw.get("state") or ""),
        "pid": pid,
        "process": _process_name(pid),
    }


def _connection_sort_key(conn: dict[str, Any]) -> tuple[Any, ...]:
    process = str(conn.get("process") or "")
    return (
        not bool(process),
        process.casefold(),
        int(conn.get("pid") or 0),
        str(conn.get("proto") or ""),
        str(conn.get("state") or ""),
        str(conn.get("local") or ""),
        str(conn.get("remote") or ""),
    )


def _public_connections(raw_rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """内部行 → 对外连接列表（有名进程优先，再按进程名/PID/端点稳定排序）。"""
    conns = [_public_connection(raw) for raw in raw_rows]
    conns.sort(key=_connection_sort_key)
    return conns


def list_tcp_connections() -> list[dict[str, Any]]:
    """枚举本机 IPv4/IPv6 TCP 连接（含监听/ TIME_WAIT 等全部状态）。

    返回 list[dict]，每项：``proto``、``local``、``remote``、``state``、``pid``、
    ``process``。非 Windows 返回 ``[]``；单个协议失败不影响另一个协议。
    """
    if not _IS_WINDOWS:
        return []
    raw_rows, _warnings = _enumerate_raw()
    return _public_connections(raw_rows)


def _fetch_if_table2_raw() -> tuple[bytes | None, str | None]:
    """调用 GetIfTable2 复制整张接口表 → 原始字节并释放系统内存。"""
    ipp = _win_dll("iphlpapi")
    if ipp is None:
        return None, "iphlpapi 不可用"
    try:
        get_table = ipp.GetIfTable2
        free_table = ipp.FreeMibTable
    except AttributeError:
        return None, "GetIfTable2/FreeMibTable 不可用"
    _configure(get_table, [ctypes.POINTER(ctypes.c_void_p)], ctypes.c_uint32)
    _configure(free_table, [ctypes.c_void_p], None)
    ptr = ctypes.c_void_p()
    try:
        rc = int(get_table(ctypes.byref(ptr)))
    except Exception as exc:  # noqa: BLE001
        return None, f"GetIfTable2 调用异常：{exc}"
    if rc != 0 or not ptr.value:
        return None, f"GetIfTable2 失败：rc={rc}"
    data: bytes | None = None
    error: str | None = None
    try:
        count = struct.unpack("<I", ctypes.string_at(ptr.value, 4))[0]
        if count > 4096:
            error = f"GetIfTable2 返回异常接口数：{count}"
        else:
            total = 8 + int(count) * ctypes.sizeof(_MIB_IF_ROW2)
            data = ctypes.string_at(ptr.value, total)
    except Exception as exc:  # noqa: BLE001
        error = f"GetIfTable2 读取失败：{exc}"
    finally:
        try:
            free_table(ptr)
        except Exception:  # noqa: BLE001
            pass
    return data, error


def system_net_io() -> dict[str, Any] | None:
    """系统级累计收发字节与采样时间；不可用返回 ``None``。

    只累加非过滤驱动接口（``FilterInterface`` 为 0），避免 WFP/Npcap/QoS 过滤层重复
    计数。返回 ``{"bytes_in": int, "bytes_out": int, "time": float}``；``bytes_in`` 为
    接收（InOctets）、``bytes_out`` 为发送（OutOctets）。
    """
    if not _IS_WINDOWS:
        return None
    data, error = _fetch_if_table2_raw()
    if error or not data:
        return None
    try:
        rows = _parse_if_table2(data)
    except Exception:  # noqa: BLE001
        return None
    selected = [row for row in rows if not row["filter"]]
    if not selected:
        return None
    return {
        "bytes_in": sum(int(row["in_octets"]) for row in selected),
        "bytes_out": sum(int(row["out_octets"]) for row in selected),
        "time": time.time(),
    }


# ---------------------------- 每连接 eStats：采集 + 严格 sanity ----------------------------


_ESTATS_FIELDS = (
    "data_bytes_out",
    "data_segs_out",
    "data_bytes_in",
    "data_segs_in",
    "segs_out",
    "segs_in",
    "soft_errors",
    "soft_error_reason",
    "snd_una",
    "snd_nxt",
    "snd_max",
    "thru_bytes_acked",
    "rcv_nxt",
    "thru_bytes_received",
)
_ESTATS_BYTE_FIELDS = frozenset(("data_bytes_out", "data_bytes_in", "thru_bytes_acked", "thru_bytes_received"))


def _record_from_raw(raw: bytes) -> dict[str, int]:
    """按 ``TCP_ESTATS_DATA_ROD_v0`` 布局解码 96 字节（带对齐填充，见 ctypes 结构）。"""
    if not isinstance(raw, (bytes, bytearray, memoryview)) or len(raw) < _ROD_SIZE:
        return {}
    data = bytes(raw)
    return {
        "data_bytes_out": struct.unpack_from("<Q", data, 0)[0],
        "data_segs_out": struct.unpack_from("<Q", data, 8)[0],
        "data_bytes_in": struct.unpack_from("<Q", data, 16)[0],
        "data_segs_in": struct.unpack_from("<Q", data, 24)[0],
        "segs_out": struct.unpack_from("<Q", data, 32)[0],
        "segs_in": struct.unpack_from("<Q", data, 40)[0],
        "soft_errors": struct.unpack_from("<I", data, 48)[0],
        "soft_error_reason": struct.unpack_from("<I", data, 52)[0],
        "snd_una": struct.unpack_from("<I", data, 56)[0],
        "snd_nxt": struct.unpack_from("<I", data, 60)[0],
        "snd_max": struct.unpack_from("<I", data, 64)[0],
        "thru_bytes_acked": struct.unpack_from("<Q", data, 72)[0],
        "rcv_nxt": struct.unpack_from("<I", data, 80)[0],
        "thru_bytes_received": struct.unpack_from("<Q", data, 88)[0],
    }


def _is_plain_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _seq_le(first: int, second: int) -> bool:
    """TCP 32 位序号半序比较：``first`` 不晚于 ``second``（窗口 < 2^31）。"""
    return ((int(second) - int(first)) & 0xFFFFFFFF) < 0x80000000


def _validate_estats_record(record: Any, *, system: dict[str, Any] | None = None) -> str | None:
    """校验单条 ``TCP_ESTATS_DATA_ROD_v0``；合理返回 ``None``，否则返回原因码。

    本机实测该 API 返回 0 但内容是未初始化堆（随机大数/UTF-16 路径串）、或全 0。
    这里保守地拒绝任何不自洽/超量级/全 0 的记录，宁可报告不可用也不输出假吞吐。
    """
    if not isinstance(record, dict) or not record:
        return "empty-record"
    values: dict[str, int] = {}
    for name in _ESTATS_FIELDS:
        if name not in record:
            return f"missing-{name}"
        value = record[name]
        if not _is_plain_int(value) or value < 0:
            return f"invalid-{name}"
        values[name] = value
    for name in _ESTATS_FIELDS:
        limit = _MAX_PLAUSIBLE_BYTES if name in _ESTATS_BYTE_FIELDS else _MAX_PLAUSIBLE_COUNTER
        if values[name] > limit:
            return f"{name}-too-large"
    if not any(values.values()):
        return "all-zero"
    # 收发字节与数据分段数的对应关系（DataSegs 只统计带正长度数据的段）。
    if (values["data_bytes_out"] == 0) != (values["data_segs_out"] == 0):
        return "data-out-inconsistent"
    if (values["data_bytes_in"] == 0) != (values["data_segs_in"] == 0):
        return "data-in-inconsistent"
    if values["segs_out"] < values["data_segs_out"]:
        return "segs-out-inconsistent"
    if values["segs_in"] < values["data_segs_in"]:
        return "segs-in-inconsistent"
    # 软错误原因只在软错误递增时被设置；从未出错时应为 0。
    if values["soft_errors"] == 0 and values["soft_error_reason"] != 0:
        return "soft-error-reason-inconsistent"
    # 累计确认/接收字节不应超过数据字节（允许 SYN/FIN 各占 1 个序号的小余量）。
    if values["thru_bytes_acked"] > values["data_bytes_out"] + 2:
        return "thru-acked-too-large"
    if values["thru_bytes_received"] > values["data_bytes_in"] + 2:
        return "thru-received-too-large"
    # TCP 发送窗口内的序号顺序：SndUna <= SndNxt <= SndMax（模 2^32）。
    if not _seq_le(values["snd_una"], values["snd_nxt"]):
        return "snd-order-inconsistent"
    if not _seq_le(values["snd_nxt"], values["snd_max"]):
        return "snd-max-order-inconsistent"
    # 与系统累计字节量级对比：单连接字节不应远超系统累计（含 4 倍余量与 256MiB 下限）。
    if isinstance(system, dict):
        for field, key, label in (
            ("data_bytes_in", "bytes_in", "in"),
            ("data_bytes_out", "bytes_out", "out"),
        ):
            total = system.get(key)
            if _is_plain_int(total) and total >= 0:
                if values[field] > max(total * 4, _ESTATS_SYSTEM_FLOOR):
                    return f"data-bytes-{label}-exceeds-system-total"
    return None


def _evaluate_estats_records(records: list[dict[str, int]], *, system: dict[str, Any] | None = None) -> tuple[bool, str]:
    """校验一批已成功取回的记录；返回 ``(available, reason)``。"""
    if not records:
        return False, "no-established-connections"
    seen: set[tuple[int, ...]] = set()
    for record in records:
        reason = _validate_estats_record(record, system=system)
        if reason:
            return False, f"implausible:{reason}"
        key = tuple(int(record[name]) for name in _ESTATS_FIELDS)
        if key in seen:
            # 不同连接的全部动态计数完全相同（且非全 0）在真实系统里不可能，
            # 本机实测是同一块未初始化堆内容被反复返回。
            return False, "duplicate-records"
        seen.add(key)
    return True, "ok"


def _conn_stats_key(conn: dict[str, Any]) -> str:
    """连接 → 统计字典键：``proto|local|remote|pid``（与连接展示字段一致）。"""
    proto = str(conn.get("proto") or "tcp")
    if "local" in conn and "remote" in conn:
        local = str(conn.get("local") or "")
        remote = str(conn.get("remote") or "")
    else:
        local = _format_endpoint(proto, str(conn.get("local_ip") or ""), int(conn.get("local_port") or 0))
        remote = _format_endpoint(proto, str(conn.get("remote_ip") or ""), int(conn.get("remote_port") or 0))
    try:
        pid = int(conn.get("pid") or 0)
    except (TypeError, ValueError):
        pid = 0
    return f"{proto}|{local}|{remote}|{pid}"


def _public_to_raw(conn: Any) -> dict[str, Any] | None:
    """把对外连接 dict 还原为探针所需的内部行；非法项返回 ``None``。"""
    if not isinstance(conn, dict):
        return None
    proto = str(conn.get("proto") or "tcp")
    if "local_ip" in conn and "remote_ip" in conn:
        try:
            return {
                "proto": proto,
                "local_ip": str(conn["local_ip"]),
                "local_port": int(conn.get("local_port") or 0),
                "local_scope": int(conn.get("local_scope") or 0),
                "remote_ip": str(conn["remote_ip"]),
                "remote_port": int(conn.get("remote_port") or 0),
                "remote_scope": int(conn.get("remote_scope") or 0),
                "state": str(conn.get("state") or ""),
                "pid": int(conn.get("pid") or 0),
            }
        except (TypeError, ValueError):
            return None
    try:
        local_ip, local_port = _parse_endpoint(proto, conn.get("local"))
        remote_ip, remote_port = _parse_endpoint(proto, conn.get("remote"))
    except (TypeError, ValueError):
        return None
    try:
        pid = int(conn.get("pid") or 0)
    except (TypeError, ValueError):
        pid = 0
    return {
        "proto": proto,
        "local_ip": local_ip,
        "local_port": local_port,
        "local_scope": 0,
        "remote_ip": remote_ip,
        "remote_port": remote_port,
        "remote_scope": 0,
        "state": str(conn.get("state") or "ESTABLISHED"),
        "pid": pid,
    }


def _probe_connection_stats(raw_rows: list[dict[str, Any]], system: dict[str, Any] | None = None) -> dict[str, Any]:
    """对 ESTABLISHED 连接调用 GetPerTcpConnectionEStats 并做严格校验。"""
    result: dict[str, Any] = {"available": False, "reason": "", "samples": 0, "stats": {}}
    if not _IS_WINDOWS:
        result["reason"] = "not-windows"
        return result
    established = [row for row in raw_rows if isinstance(row, dict) and row.get("state") == "ESTABLISHED"]
    established = established[:_MAX_STATS_SAMPLES]
    if not established:
        result["reason"] = "no-established-connections"
        return result
    ipp = _win_dll("iphlpapi")
    if ipp is None:
        result["reason"] = "api-unavailable"
        return result
    try:
        get_v4 = ipp.GetPerTcpConnectionEStats
    except AttributeError:
        result["reason"] = "api-unavailable"
        return result
    get_v6 = getattr(ipp, "GetPerTcp6ConnectionEStats", None)
    _configure(
        get_v4,
        [
            ctypes.POINTER(_MIB_TCPROW), ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32,
            ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.POINTER(_DATA_ROD), ctypes.c_uint32, ctypes.c_uint32,
        ],
        ctypes.c_uint32,
    )
    if get_v6 is not None:
        _configure(
            get_v6,
            [
                ctypes.POINTER(_MIB_TCP6ROW), ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32,
                ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.POINTER(_DATA_ROD), ctypes.c_uint32, ctypes.c_uint32,
            ],
            ctypes.c_uint32,
        )
    records: list[dict[str, int]] = []
    keys: list[str] = []
    failures: list[int] = []
    attempted = 0
    for row in established:
        proto = str(row.get("proto") or "tcp")
        if proto == "tcp6" and get_v6 is None:
            continue
        rod = _DATA_ROD()
        attempted += 1
        try:
            if proto == "tcp":
                query_row = _MIB_TCPROW()
                query_row.dwState = _TCP_STATE_ESTABLISHED
                query_row.dwLocalAddr = struct.unpack("<I", socket.inet_aton(str(row.get("local_ip") or "0.0.0.0")))[0]
                query_row.dwLocalPort = _encode_port(int(row.get("local_port") or 0))
                query_row.dwRemoteAddr = struct.unpack("<I", socket.inet_aton(str(row.get("remote_ip") or "0.0.0.0")))[0]
                query_row.dwRemotePort = _encode_port(int(row.get("remote_port") or 0))
                rc = int(get_v4(
                    ctypes.byref(query_row), _STATS_TYPE_DATA, None, 0, 0, None, 0, 0, rod, 0, ctypes.sizeof(rod)))
            else:
                query_row6 = _MIB_TCP6ROW()
                query_row6.State = _TCP_STATE_ESTABLISHED
                query_row6.LocalAddr = (ctypes.c_ubyte * 16)(*socket.inet_pton(socket.AF_INET6, str(row.get("local_ip") or "::")))
                query_row6.dwLocalScopeId = int(row.get("local_scope") or 0)
                query_row6.dwLocalPort = _encode_port(int(row.get("local_port") or 0))
                query_row6.RemoteAddr = (ctypes.c_ubyte * 16)(*socket.inet_pton(socket.AF_INET6, str(row.get("remote_ip") or "::")))
                query_row6.dwRemoteScopeId = int(row.get("remote_scope") or 0)
                query_row6.dwRemotePort = _encode_port(int(row.get("remote_port") or 0))
                rc = int(get_v6(
                    ctypes.byref(query_row6), _STATS_TYPE_DATA, None, 0, 0, None, 0, 0, rod, 0, ctypes.sizeof(rod)))
        except Exception:  # noqa: BLE001 - 单个连接地址异常不应让整个快照失败
            continue
        if rc != 0:
            failures.append(rc)
            continue
        records.append(_record_from_raw(bytes(rod)))
        keys.append(_conn_stats_key(row))
    result["samples"] = attempted
    if not records:
        result["reason"] = f"get-failed(rc={failures[0]})" if failures else "no-samples"
        return result
    if failures:
        # 保守策略：只要有一条 ESTABLISHED 连接查询失败，就不宣称统计可用。
        result["reason"] = f"get-failed(rc={failures[0]})"
        return result
    ok, reason = _evaluate_estats_records(records, system=system)
    result["reason"] = reason
    if not ok:
        return result
    stats: dict[str, dict[str, int]] = {}
    for key, record in zip(keys, records):
        stats[key] = {"bytes_in": int(record["data_bytes_in"]), "bytes_out": int(record["data_bytes_out"])}
    result["available"] = True
    result["stats"] = stats
    return result


def probe_per_connection_stats(connections: list[dict[str, Any]] | None = None, *,
                               system: dict[str, Any] | None = None) -> dict[str, Any]:
    """best-effort 读取每连接累计字节并返回带状态的探测结果。

    返回 ``{"available": bool, "reason": str, "samples": int, "stats": {key:
    {"bytes_in": int, "bytes_out": int}}}``。``key`` 形如
    ``"tcp|127.0.0.1:50116|127.0.0.1:50121|16844"``（与 ``_conn_stats_key`` 一致）。
    ``connections`` 省略时现枚举本机连接；也可传入 ``list_tcp_connections()`` 的结果。
    只有全部采样成功且通过 :func:`_validate_estats_record` / 重复记录检查时才
    ``available=True``；否则 ``stats={}``，原因在 ``reason``（如 ``not-windows``、
    ``no-established-connections``、``get-failed(rc=...)``、``implausible:<detail>``、
    ``duplicate-records``）。
    """
    if not _IS_WINDOWS:
        return {"available": False, "reason": "not-windows", "samples": 0, "stats": {}}
    if connections is None:
        raw_rows, _warnings = _enumerate_raw()
    else:
        raw_rows = []
        if isinstance(connections, (list, tuple)):
            for conn in connections:
                raw = _public_to_raw(conn)
                if raw is not None:
                    raw_rows.append(raw)
    return _probe_connection_stats(raw_rows, system)


def per_connection_stats(connections: list[dict[str, Any]] | None = None, *,
                         system: dict[str, Any] | None = None) -> dict[str, dict[str, int]] | None:
    """每连接累计字节；不可用/未通过 sanity 校验返回 ``None``。

    可用时返回 ``{"proto|local|remote|pid": {"bytes_in": int, "bytes_out": int}}``；
    需要区分「不可用」原因请用 :func:`probe_per_connection_stats`。
    """
    result = probe_per_connection_stats(connections, system=system)
    if not result.get("available"):
        return None
    return result["stats"]


# ---------------------------- 进程聚合 / 快照 / 速率 ----------------------------


def _clamp_top(top: Any) -> int:
    if isinstance(top, bool):
        return DEFAULT_TOP
    try:
        value = int(top)
    except (TypeError, ValueError):
        return DEFAULT_TOP
    return max(0, min(value, MAX_TOP))


def aggregate_processes(connections: list[dict[str, Any]], *, top: Any = DEFAULT_TOP,
                        stats: dict[str, dict[str, int]] | None = None) -> list[dict[str, Any]]:
    """按 PID 聚合连接并按连接数降序取前 ``top`` 个进程（纯函数）。

    每项：``pid``、``process``、``connections``（全部状态）、``establish``、``listen``；
    仅当 ``stats`` 不为 ``None`` 时附带 ``bytes_in``/``bytes_out``（对匹配到的连接统计
    求和，未匹配按 0）。排序：连接数降序 → 有名进程优先（空进程名排后）→ 进程名
    （忽略大小写）升序 → PID 升序。
    ``top`` 非整数回落 ``DEFAULT_TOP``，负值/0 返回 ``[]``，上限 ``MAX_TOP``。
    """
    wanted = _clamp_top(top)
    if wanted <= 0:
        return []
    groups: dict[int, dict[str, Any]] = {}
    for conn in connections or []:
        if not isinstance(conn, dict):
            continue
        pid_value = conn.get("pid")
        if isinstance(pid_value, bool):
            continue
        try:
            pid = int(pid_value)
        except (TypeError, ValueError):
            continue
        group = groups.get(pid)
        if group is None:
            group = {
                "pid": pid,
                "process": "",
                "connections": 0,
                "establish": 0,
                "listen": 0,
                "_bytes_in": 0,
                "_bytes_out": 0,
            }
            groups[pid] = group
        name = conn.get("process")
        if isinstance(name, str) and name and not group["process"]:
            group["process"] = name
        group["connections"] += 1
        state = conn.get("state")
        if state == "ESTABLISHED":
            group["establish"] += 1
        elif state == "LISTEN":
            group["listen"] += 1
        if stats is not None:
            entry = stats.get(_conn_stats_key(conn))
            if isinstance(entry, dict):
                bytes_in = entry.get("bytes_in", 0)
                bytes_out = entry.get("bytes_out", 0)
                if _is_plain_int(bytes_in):
                    group["_bytes_in"] += max(0, bytes_in)
                if _is_plain_int(bytes_out):
                    group["_bytes_out"] += max(0, bytes_out)
    ordered = sorted(
        groups.values(),
        key=lambda g: (-int(g["connections"]), not bool(g["process"]), str(g["process"]).casefold(), int(g["pid"])),
    )
    result: list[dict[str, Any]] = []
    for group in ordered[:wanted]:
        item: dict[str, Any] = {
            "pid": int(group["pid"]),
            "process": str(group["process"]),
            "connections": int(group["connections"]),
            "establish": int(group["establish"]),
            "listen": int(group["listen"]),
        }
        if stats is not None:
            item["bytes_in"] = int(group["_bytes_in"])
            item["bytes_out"] = int(group["_bytes_out"])
        result.append(item)
    return result


def snapshot(*, top: Any = DEFAULT_TOP) -> dict[str, Any]:
    """采集一次按进程 TCP 连接 + 吞吐快照。

    返回 dict（固定键）::

        {
          "ts": float,                          # epoch 秒
          "connections": [{proto, local, remote, state, pid, process}, ...],
          "processes": [{pid, process, connections, establish, listen,
                         bytes_in?, bytes_out?}, ...],   # 按连接数降序，最多 top 项
          "system": {"bytes_in": int, "bytes_out": int, "time": float} | None,
          "stats_available": bool,             # 每连接统计是否通过 sanity 校验
          "warnings": [str, ...],
        }

    ``top`` 只截断 ``processes``；``connections`` 始终是全量连接（有名进程优先，按
    进程名/PID/端点排序）。只有 ``stats_available`` 为 ``True`` 时 ``processes`` 才带 ``bytes_in``/
    ``bytes_out``（按连接统计聚合）。非 Windows 返回空快照 + 一条 warning。
    """
    ts = time.time()
    if not _IS_WINDOWS:
        return {
            "ts": ts,
            "connections": [],
            "processes": [],
            "system": None,
            "stats_available": False,
            "warnings": ["当前平台不是 Windows：IP Helper API 不可用，无法枚举 TCP 连接/吞吐"],
        }
    raw_rows, warnings = _enumerate_raw()
    warnings = list(warnings)
    connections = _public_connections(raw_rows)
    system = system_net_io()
    if system is None:
        warnings.append("系统级收发字节不可用（GetIfTable2 失败或没有可用接口）")
    probe = _probe_connection_stats(raw_rows, system)
    stats_available = bool(probe.get("available"))
    stats = probe.get("stats") if stats_available else None
    if not stats_available:
        reason = str(probe.get("reason") or "unknown")
        if reason == "no-established-connections":
            warnings.append("每连接吞吐不可用：没有 ESTABLISHED 的 TCP 连接可供采样")
        elif reason == "api-unavailable":
            warnings.append("每连接吞吐不可用：GetPerTcpConnectionEStats 接口不可用")
        elif reason.startswith("get-failed"):
            warnings.append(f"每连接吞吐不可用：GetPerTcpConnectionEStats 调用失败（{reason}）")
        elif reason.startswith("implausible") or reason == "duplicate-records":
            warnings.append("每连接吞吐不可用：GetPerTcpConnectionEStats 返回值未通过合理性校验，已丢弃（" + reason + "）")
        elif reason != "not-windows":
            warnings.append("每连接吞吐不可用：" + reason)
    processes = aggregate_processes(connections, top=top, stats=stats)
    return {
        "ts": ts,
        "connections": connections,
        "processes": processes,
        "system": system,
        "stats_available": stats_available,
        "warnings": warnings,
    }


def _finite_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(float(value))


def _rate(delta: float, elapsed: float) -> float:
    """字节增量 → bytes/s；负增量（计数器回绕/重置）按 0 计。"""
    if delta <= 0:
        return 0.0
    return float(delta) / elapsed


def sample_rates(prev: dict[str, Any] | None, cur: dict[str, Any] | None) -> dict[str, Any]:
    """由两次 :func:`snapshot` 结果计算系统级与（可得的）每进程吞吐（纯函数）。

    返回::

        {
          "elapsed": float,                # 两次 system.time 之差（秒）；不可算为 0.0
          "in_bps": float | None,          # 系统接收 bytes/s；system 缺失/时间非法为 None
          "out_bps": float | None,         # 系统发送 bytes/s
          "processes": [                   # 仅当两次 stats_available 均为 True 且
              {"pid": int, "process": str,  # elapsed>0 时给列表（可为空列表）；
               "in_bps": float,            # 否则为 None（无每进程字节或时间不可用）
               "out_bps": float}, ...
          ] | None,                        # 只含两次都在的 PID，按总速率降序
        }

    负的字节增量（计数器重置）按 0 bytes/s 处理；``in_bps``/``out_bps`` 单位为
    字节/秒（不是 bit/s）。``prev``/``cur`` 不是 dict 或缺字段时安全返回不可算结果。
    """
    result: dict[str, Any] = {"elapsed": 0.0, "in_bps": None, "out_bps": None, "processes": None}
    if not isinstance(prev, dict) or not isinstance(cur, dict):
        return result
    sys_prev = prev.get("system")
    sys_cur = cur.get("system")
    elapsed = 0.0
    if isinstance(sys_prev, dict) and isinstance(sys_cur, dict):
        time_prev = sys_prev.get("time")
        time_cur = sys_cur.get("time")
        if _finite_number(time_prev) and _finite_number(time_cur) and float(time_cur) > float(time_prev):
            elapsed = float(time_cur) - float(time_prev)
            result["elapsed"] = elapsed
            for key, out_key in (("bytes_in", "in_bps"), ("bytes_out", "out_bps")):
                before = sys_prev.get(key)
                after = sys_cur.get(key)
                if _finite_number(before) and _finite_number(after):
                    result[out_key] = _rate(float(after) - float(before), elapsed)
    if elapsed <= 0 or prev.get("stats_available") is not True or cur.get("stats_available") is not True:
        return result
    prev_processes = prev.get("processes")
    cur_processes = cur.get("processes")
    if not isinstance(prev_processes, list) or not isinstance(cur_processes, list):
        return result
    previous: dict[int, dict[str, Any]] = {}
    for item in prev_processes:
        if not isinstance(item, dict):
            continue
        pid = item.get("pid")
        if _is_plain_int(pid) and pid not in previous:
            previous[pid] = item
    process_rates: list[dict[str, Any]] = []
    for item in cur_processes:
        if not isinstance(item, dict):
            continue
        pid = item.get("pid")
        if not _is_plain_int(pid):
            continue
        old = previous.get(pid)
        if old is None:
            continue
        fields = (old.get("bytes_in"), old.get("bytes_out"), item.get("bytes_in"), item.get("bytes_out"))
        if not all(_finite_number(value) for value in fields):
            continue
        process_rates.append({
            "pid": int(pid),
            "process": str(item.get("process") or ""),
            "in_bps": _rate(float(item["bytes_in"]) - float(old["bytes_in"]), elapsed),
            "out_bps": _rate(float(item["bytes_out"]) - float(old["bytes_out"]), elapsed),
        })
    process_rates.sort(key=lambda r: (-(float(r["in_bps"]) + float(r["out_bps"])), str(r["process"]).casefold(), int(r["pid"])))
    result["processes"] = process_rates
    return result
