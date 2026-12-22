"""交付体验核心：运行环境检查与 Npcap 检测 / 安装指引。

本模块只做本地只读检测与官方下载引导，**不随包附带、不下载、不安装** Npcap：

- ``detect_npcap`` 检查 ``<SystemRoot>\\System32\\wpcap.dll`` /
  ``SysWOW64\\wpcap.dll``（以及额外目录），并尽力读取文件版本；
- ``npcap_guidance`` 生成中文多行安装指引（含许可说明）；
- ``delivery_checks`` / ``environment_report`` 汇总运行方式、Npcap、日志目录、
  配置、设备清单、scapy、管理员权限等交付前环境检查；
- ``open_npcap_download`` 只打开 Npcap 官方下载页。

设计要点：纯标准库；不联网；不写注册表或系统目录；检查日志目录可写时只写一个
随即删除的临时文件；所有探测失败都收敛为结构化状态（不抛异常）。
"""
from __future__ import annotations

import ctypes
import datetime as _dt
import importlib.util
import os
import sys
import tempfile
import webbrowser
from pathlib import Path

from . import config as _config
import netops as _netops

# ---------------------------------------------------------------------------
# 常量（供 GUI / CLI / 报告复用）
# ---------------------------------------------------------------------------

DL_URL = "https://npcap.com/#download"
SCHEMA = "netops.delivery.v1"

LICENSE_NOTE = (
    "Npcap 的再分发需要 Nmap Software LLC 的 OEM/商业许可；"
    "本程序不随包附带 Npcap，只做检测与官方下载引导。"
)
# 别名：调用方若希望名字更明确，可用 NPCAP_LICENSE_NOTE。
NPCAP_LICENSE_NOTE = LICENSE_NOTE
NPCAP_INSTALL_NOTE = "安装 Npcap 通常需要管理员权限，勾选 WinPcap API 兼容模式可兼容旧工具"
NPCAP_UNBUNDLED_NOTE = "未随包分发（再分发需 OEM 许可）"
NPCAP_NOT_INSTALLED_MESSAGE = "未安装 Npcap：实时抓包不可用；离线分析/设备采集不受影响"

DEFAULT_LOGS_DIR = "netops/logs"
DEFAULT_CONFIG_FILE = "netops/config.json"
DEFAULT_INVENTORY_FILE = "netops/inventory.json"

# checks_text 的状态标记（确定性输出，便于测试与复制）。
STATUS_MARKS = {"ok": "✓", "warn": "!", "info": "i"}

__all__ = [
    "DL_URL",
    "SCHEMA",
    "LICENSE_NOTE",
    "NPCAP_LICENSE_NOTE",
    "NPCAP_INSTALL_NOTE",
    "NPCAP_UNBUNDLED_NOTE",
    "NPCAP_NOT_INSTALLED_MESSAGE",
    "STATUS_MARKS",
    "detect_npcap",
    "npcap_guidance",
    "open_npcap_download",
    "is_admin",
    "is_frozen",
    "delivery_checks",
    "checks_text",
    "environment_report",
]


# ---------------------------------------------------------------------------
# 路径与配置小工具
# ---------------------------------------------------------------------------


def resolve_path(rel) -> Path:
    """转发到 :func:`netops.config.resolve_path`（响应 ``config.WORKSPACE``）。

    单独包一层，便于调用方/测试 patch 本模块或 ``netops.config.resolve_path``。
    """
    return Path(_config.resolve_path(rel))


def _cfg_paths(cfg: dict | None) -> dict:
    if isinstance(cfg, dict):
        paths = cfg.get("paths")
        if isinstance(paths, dict):
            return paths
    return {}


def _iso_time(now=None) -> str:
    if now is None:
        now = _dt.datetime.now().astimezone()
    if isinstance(now, _dt.datetime):
        return now.isoformat(timespec="seconds")
    return str(now)


# ---------------------------------------------------------------------------
# 管理员 / 打包模式
# ---------------------------------------------------------------------------


def is_admin() -> bool:
    """当前进程是否具备管理员权限；任何失败都返回 ``False``。"""
    try:
        if os.name != "nt":
            return False
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def is_frozen() -> bool:
    """是否运行于打包版（PyInstaller 会设置 ``sys.frozen=True``）。"""
    try:
        value = getattr(sys, "frozen", False)
        if value is True:
            return True
        if isinstance(value, str):
            return value.strip().lower() in ("1", "true", "yes")
        return value == 1
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Npcap 检测
# ---------------------------------------------------------------------------


def _system_root(system_root=None) -> Path:
    if system_root is None:
        system_root = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
    return Path(system_root)


def _extra_dirs(extra_dirs) -> list[Path]:
    """把 ``extra_dirs``（目录/文件路径、单个或列表）规范成 Path 列表，坏值跳过。"""
    if extra_dirs is None:
        return []
    if isinstance(extra_dirs, (str, bytes, os.PathLike)):
        extra_dirs = [extra_dirs]
    try:
        items = list(extra_dirs)
    except TypeError:
        items = []
    out: list[Path] = []
    for item in items:
        if item is None:
            continue
        try:
            out.append(Path(item))
        except (TypeError, ValueError, OSError):
            continue
    return out


def _format_version(ms, ls) -> str | None:
    try:
        ms, ls = int(ms), int(ls)
    except (TypeError, ValueError):
        return None
    parts = ((ms >> 16) & 0xFFFF, ms & 0xFFFF, (ls >> 16) & 0xFFFF, ls & 0xFFFF)
    if not any(parts):
        return None
    return ".".join(str(p) for p in parts)


def _file_version_win32api(path: str) -> str | None:
    """可选路径：pywin32 存在时读取 VS_FIXEDFILEINFO；失败返回 None。"""
    try:
        import win32api  # type: ignore

        info = win32api.GetFileVersionInfo(str(path), "\\")
        if not isinstance(info, dict):
            return None
        return _format_version(info.get("FileVersionMS", 0), info.get("FileVersionLS", 0))
    except Exception:
        return None


def _file_version_ctypes(path: str) -> str | None:
    """通过 Windows ``version.dll`` 读文件版本；任何失败返回 None，绝不抛异常。"""
    try:
        if os.name != "nt" or not hasattr(ctypes, "WinDLL"):
            return None
        from ctypes import wintypes

        version = ctypes.WinDLL("version", use_last_error=True)
        get_size = version.GetFileVersionInfoSizeW
        get_size.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
        get_size.restype = wintypes.DWORD
        get_info = version.GetFileVersionInfoW
        get_info.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p]
        get_info.restype = wintypes.BOOL
        query = version.VerQueryValueW
        query.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.UINT)]
        query.restype = wintypes.BOOL

        handle = wintypes.DWORD(0)
        size = int(get_size(str(path), ctypes.byref(handle)))
        if size <= 0:
            return None
        buf = ctypes.create_string_buffer(size)
        buf_ptr = ctypes.cast(buf, ctypes.c_void_p)
        if not get_info(str(path), 0, size, buf_ptr):
            return None

        # 1) StringFileInfo：取第一个 Translation 的 FileVersion / ProductVersion。
        try:
            trans_ptr = ctypes.c_void_p()
            trans_len = wintypes.UINT(0)
            if query(buf_ptr, "\\VarFileInfo\\Translation", ctypes.byref(trans_ptr), ctypes.byref(trans_len)):
                if trans_ptr.value and trans_len.value >= 4:
                    words = ctypes.cast(trans_ptr, ctypes.POINTER(wintypes.WORD))
                    lang, codepage = int(words[0]), int(words[1])
                    for key in ("FileVersion", "ProductVersion"):
                        sub = f"\\StringFileInfo\\{lang:04x}{codepage:04x}\\{key}"
                        val_ptr = ctypes.c_void_p()
                        val_len = wintypes.UINT(0)
                        if query(buf_ptr, sub, ctypes.byref(val_ptr), ctypes.byref(val_len)):
                            if val_ptr.value and val_len.value > 0:
                                try:
                                    raw = ctypes.wstring_at(val_ptr.value, int(val_len.value))
                                except Exception:
                                    raw = ctypes.wstring_at(val_ptr.value)
                                text = raw.split("\x00", 1)[0].strip()
                                if text:
                                    return text
        except Exception:
            pass

        # 2) VS_FIXEDFILEINFO 兜底。
        try:
            fixed_ptr = ctypes.c_void_p()
            fixed_len = wintypes.UINT(0)
            if query(buf_ptr, "\\", ctypes.byref(fixed_ptr), ctypes.byref(fixed_len)):
                if fixed_ptr.value and fixed_len.value >= 16:
                    words = ctypes.cast(fixed_ptr, ctypes.POINTER(wintypes.DWORD))
                    if int(words[0]) == 0xFEEF04BD:
                        return _format_version(int(words[2]), int(words[3]))
        except Exception:
            pass
        return None
    except Exception:
        return None


def _probe_version(paths) -> str | None:
    """按候选路径依次探测文件版本；全部失败返回 None。"""
    for path in paths or []:
        for probe in (_file_version_win32api, _file_version_ctypes):
            try:
                version = probe(str(path))
            except Exception:
                version = None
            if version:
                return str(version)
    return None


def detect_npcap(system_root: str | Path | None = None, extra_dirs=None) -> dict:
    """检测 Npcap 的 ``wpcap.dll`` / ``Packet.dll``（只读，不安装）。

    默认检查 ``<SystemRoot>\\System32`` 与 ``<SystemRoot>\\SysWOW64``，并追加
    ``extra_dirs``（目录列表或单个目录；也接受直接指向 dll 的路径）。
    ``system_root`` 可注入假根目录用于测试；默认取 ``SystemRoot`` 环境变量或
    ``C:\\Windows``。版本探测失败不影响 ``installed``。
    """
    wpcap_paths: list[str] = []
    packet_dll = False
    seen: set[str] = set()
    dirs: list[Path] = []
    try:
        root = _system_root(system_root)
        dirs = [root / "System32", root / "SysWOW64"]
        dirs.extend(_extra_dirs(extra_dirs))
    except Exception:
        dirs = []

    for directory in dirs:
        try:
            candidates: list[tuple[Path, str]] = []
            try:
                is_file = directory.is_file()
            except OSError:
                is_file = False
            if is_file:
                name = directory.name.lower()
                if name == "wpcap.dll":
                    candidates.append((directory, "wpcap"))
                elif name == "packet.dll":
                    packet_dll = True
            else:
                candidates.append((directory / "wpcap.dll", "wpcap"))
                candidates.append((directory / "Packet.dll", "packet"))
            for candidate, kind in candidates:
                try:
                    if not candidate.is_file():
                        continue
                    key = os.path.normcase(os.path.abspath(str(candidate)))
                except OSError:
                    continue
                if kind == "wpcap":
                    if key in seen:
                        continue
                    seen.add(key)
                    try:
                        wpcap_paths.append(str(candidate.resolve()))
                    except OSError:
                        wpcap_paths.append(str(candidate))
                else:
                    packet_dll = True
        except Exception:
            continue

    installed = bool(wpcap_paths)
    version: str | None = None
    if installed:
        try:
            version = _probe_version(wpcap_paths)
        except Exception:
            version = None
    version = str(version) if version else None

    if installed:
        if version:
            message = f"已安装 Npcap（版本 {version}）"
        else:
            message = "已安装 Npcap（wpcap.dll 已就绪）"
    else:
        message = NPCAP_NOT_INSTALLED_MESSAGE

    return {
        "installed": installed,
        "paths": wpcap_paths,
        "packet_dll": packet_dll,
        "version": version,
        "source": "wpcap" if installed else "none",
        "download_url": DL_URL,
        "license_note": LICENSE_NOTE,
        "message": message,
    }


# ---------------------------------------------------------------------------
# 指引与下载
# ---------------------------------------------------------------------------


def npcap_guidance(info: dict | None = None) -> str:
    """生成中文多行 Npcap 状态 / 安装指引（含不影响的功能、步骤与许可说明）。"""
    if info is None:
        info = detect_npcap()
    if not isinstance(info, dict):
        info = {}
    installed = bool(info.get("installed"))
    lines: list[str] = ["Npcap 检测与安装指引"]
    if installed:
        message = str(info.get("message") or "已安装 Npcap")
        lines.append(f"当前状态：{message}")
        paths = info.get("paths") or []
        if paths:
            try:
                lines.append("检测到：" + "；".join(str(p) for p in paths))
            except Exception:
                pass
        if info.get("packet_dll") is False:
            lines.append("提示：未在同一目录发现 Packet.dll；若抓包异常，可重新安装 Npcap 以补齐组件。")
        lines.append("实时抓包依赖 Npcap；如抓包页没有列出网卡，请点击“刷新网卡”或“重新检测”。")
        lines.append("功能影响：实时抓包可用；未安装时，离线 pcap 分析、SSH/SNMP 采集、配置分析、端点体检等功能不受影响。")
        lines.append("如需升级/重装：官方下载 https://npcap.com/#download → 运行安装程序 → 按提示安装/重启程序 → 抓包页“刷新网卡”或点重新检测。")
    else:
        message = str(info.get("message") or NPCAP_NOT_INSTALLED_MESSAGE)
        lines.append(f"当前状态：{message}")
        lines.append("功能影响：未安装 Npcap 时实时抓包不可用；离线 pcap 分析、SSH/SNMP 采集、配置分析、端点体检等功能不受影响。")
        lines.append("安装步骤：")
        lines.append("  1. 官方下载：https://npcap.com/#download")
        lines.append("  2. 下载并运行安装程序，按提示完成安装（如提示需要，请重启程序或系统）")
        lines.append("  3. 回到 NetOps 抓包页点击“刷新网卡”，或点击“重新检测”刷新本检查")
        lines.append("  4. 若仍找不到网卡，请确认安装时勾选了 WinPcap API 兼容模式后重试")
    lines.append("注意：安装 Npcap 通常需要管理员权限，勾选 WinPcap API 兼容模式可兼容旧工具。")
    lines.append("许可说明：" + LICENSE_NOTE)
    lines.append(NPCAP_UNBUNDLED_NOTE)
    return "\n".join(lines)


def open_npcap_download() -> bool:
    """在默认浏览器打开 Npcap 官方下载页；失败返回 False（不抛异常）。"""
    try:
        return bool(webbrowser.open(DL_URL))
    except Exception:
        return False


# ---------------------------------------------------------------------------
# 交付前环境检查
# ---------------------------------------------------------------------------


def _probe_writable(directory: Path) -> tuple[bool, str | None]:
    """尝试在目录内创建并删除一个临时文件，验证可写；返回 (ok, error)。"""
    tmp_name: str | None = None
    try:
        directory.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".netops-delivery-", suffix=".tmp", dir=str(directory))
        try:
            os.write(fd, b"netops")
        finally:
            os.close(fd)
        os.unlink(tmp_name)
        tmp_name = None
        return True, None
    except Exception as exc:
        if tmp_name:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
        return False, (str(exc) or type(exc).__name__)


def _runtime_check() -> dict:
    if is_frozen():
        return {"id": "runtime", "label": "运行方式", "status": "ok", "detail": "打包版（独立可执行程序）"}
    return {
        "id": "runtime",
        "label": "运行方式",
        "status": "info",
        "detail": f"源码运行：Python {sys.version.split()[0]}",
    }


def _npcap_check(info: dict) -> dict:
    if bool(info.get("installed")):
        detail = str(info.get("message") or "已安装 Npcap")
        status = "ok"
    else:
        detail = str(info.get("message") or NPCAP_NOT_INSTALLED_MESSAGE)
        status = "warn"
    return {"id": "npcap", "label": "Npcap 抓包驱动", "status": status, "detail": detail}


def _logs_check(cfg: dict | None) -> dict:
    paths = _cfg_paths(cfg)
    logs_rel = paths.get("logs_dir") or DEFAULT_LOGS_DIR
    try:
        logs_path = resolve_path(logs_rel)
    except Exception:
        logs_path = Path(str(logs_rel))
    ok, error = _probe_writable(logs_path)
    if ok:
        return {"id": "logs", "label": "日志目录", "status": "ok", "detail": f"日志目录可写：{logs_path}"}
    return {
        "id": "logs",
        "label": "日志目录",
        "status": "warn",
        "detail": f"日志目录不可写：{logs_path}（{error or '未知错误'}）",
    }


def _config_check() -> dict:
    try:
        path = resolve_path(DEFAULT_CONFIG_FILE)
        exists = path.exists()
    except Exception:
        path = Path(DEFAULT_CONFIG_FILE)
        exists = False
    if exists:
        detail = f"已保存配置：{path}"
    else:
        detail = "尚未生成配置（将使用默认值）"
    return {"id": "config", "label": "配置文件", "status": "info", "detail": detail}


def _inventory_check(cfg: dict | None) -> dict:
    paths = _cfg_paths(cfg)
    inv_rel = paths.get("inventory") or DEFAULT_INVENTORY_FILE
    try:
        path = resolve_path(inv_rel)
        exists = path.exists()
    except Exception:
        path = Path(str(inv_rel))
        exists = False
    if exists:
        return {"id": "inventory", "label": "设备清单", "status": "ok", "detail": f"设备清单：{path}"}
    return {
        "id": "inventory",
        "label": "设备清单",
        "status": "info",
        "detail": "未配置设备清单（可选；可复制 inventory.example.json）",
    }


def _scapy_check() -> dict:
    try:
        spec = importlib.util.find_spec("scapy")
    except Exception:
        spec = None
    if spec is not None:
        return {"id": "scapy", "label": "scapy 离线分析", "status": "ok", "detail": "scapy 可用（离线 pcap 分析）"}
    return {"id": "scapy", "label": "scapy 离线分析", "status": "warn", "detail": "scapy 不可用（离线抓包分析受限）"}


def _admin_check(admin=None) -> dict:
    if admin is None:
        try:
            has_admin = bool(is_admin())
        except Exception:
            has_admin = False
    else:
        has_admin = bool(admin)
    if has_admin:
        detail = "已具备管理员权限"
    else:
        detail = "非管理员：多数功能可用；Npcap 安装可能需要管理员权限"
    return {"id": "admin", "label": "管理员权限", "status": "info", "detail": detail}


def delivery_checks(
    cfg: dict | None = None,
    *,
    system_root=None,
    admin=None,
    extra_dirs=None,
) -> list[dict]:
    """执行交付前环境检查，返回 ``[{id,label,status,detail}]``（status: ok|warn|info）。

    - ``cfg``：``load_config()`` 形状的配置；``None`` 时用默认 ``netops/logs`` 等。
    - ``system_root`` / ``extra_dirs``：Npcap 检测的假根目录 / 额外搜索目录。
    - ``admin``：不传时调用 :func:`is_admin`；传 True/False 可覆盖。
    不联网；仅在日志目录写一个随即删除的临时文件。
    """
    npcap_info = detect_npcap(system_root, extra_dirs)
    return [
        _runtime_check(),
        _npcap_check(npcap_info),
        _logs_check(cfg),
        _config_check(),
        _inventory_check(cfg),
        _scapy_check(),
        _admin_check(admin),
    ]


def checks_text(checks) -> str:
    """把检查列表渲染成确定性的多行文本：``  [✓/!/i] label：detail``。"""
    lines: list[str] = []
    for check in checks or []:
        if not isinstance(check, dict):
            continue
        status = str(check.get("status") or "info")
        mark = STATUS_MARKS.get(status, "?")
        label = check.get("label") or check.get("id") or ""
        detail = check.get("detail") or ""
        lines.append(f"  [{mark}] {label}：{detail}")
    return "\n".join(lines)


def environment_report(
    cfg: dict | None = None,
    *,
    system_root=None,
    admin=None,
    extra_dirs=None,
    now=None,
) -> dict:
    """汇总交付环境报告（``netops.delivery.v1``，可直接 JSON 序列化）。

    ``now`` 可注入 ``datetime`` 固化 ``generated`` 以便测试；不联网。
    """
    info = detect_npcap(system_root, extra_dirs)
    checks = delivery_checks(cfg, system_root=system_root, admin=admin, extra_dirs=extra_dirs)
    return {
        "schema": SCHEMA,
        "generated": _iso_time(now),
        "version": getattr(_netops, "__version__", "0.3.0"),
        "frozen": is_frozen(),
        "python": sys.version.split()[0],
        "npcap": info,
        "checks": checks,
        "text": checks_text(checks),
    }

