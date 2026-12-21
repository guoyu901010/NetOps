"""Confirm-gated execution for a tiny allowlist of safe local actions.

设计原则：
- 程序默认只读：只有调用方显式传入 ``confirm=True`` 才会真正变更本机设置。
- 只支持极少量的本机低风险动作（``SUPPORTED_ACTIONS``）；绝不执行设备/网络/交换机配置命令。
- 任何变更前先备份，执行后立即校验，校验失败或执行异常时自动从备份回滚。

判定顺序（apply_decision）：
1. 动作不在白名单（含 ``None`` / ``ESCALATE`` / 其他动作码）→ ``not_supported``，无任何副作用。
2. ``dry_run=True`` → ``dry_run``（预览，不论 confirm 是否为 True 都不会变更）；仅做只读探测。
3. ``confirm`` 不为 True → ``refused``（"需要人工确认后执行"）。
4. 执行对应动作并校验。

通知约定：真正写入 WinINet 代理设置后会调用 InternetSetOptionW 并广播
``WM_SETTINGCHANGE``（区域 ``Windows Settings\\Internet Settings``）；真正写入/删除
HKCU\\Environment 代理变量后会广播 ``WM_SETTINGCHANGE``（区域 ``Environment``）。
这些通知是尽力而为（失败静默忽略），帮助资源管理器与之后新启动的进程尽快感知变更；
已经打开的程序可能仍需重启才会生效。
"""
from __future__ import annotations

import ctypes
import datetime as _dt
import json
import os
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any

from ..audit import now_iso

try:  # pragma: no cover - 非 Windows 环境下仅用于导入安全
    import winreg  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover
    winreg = None  # type: ignore[assignment]

SCHEMA = "netops.execution.v1"
SUPPORTED_ACTIONS = ("ACT_NOOP", "ACT_DNS_REPAIR", "ACT_PROXY_FIX")

_DNS_FLUSH_TIMEOUT_S = 15
_INET_SETTINGS = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
_ENV_KEY = "Environment"

# WM_SETTINGCHANGE 广播（SendMessageTimeoutW）参数与区域名
_INET_AREA = r"Windows Settings\Internet Settings"
_ENV_AREA = "Environment"
_HWND_BROADCAST = 0xFFFF
_WM_SETTINGCHANGE = 0x001A
_SMTO_ABORTIFHUNG = 0x0002
_SETTING_CHANGE_TIMEOUT_MS = 1000


def _refresh_wininet_settings() -> None:
    """调用 WinINet 的 InternetSetOptionW 刷新代理设置（仅 Windows；可能抛异常）。"""
    set_option = ctypes.windll.wininet.InternetSetOptionW
    # BOOL InternetSetOptionW(HINTERNET, DWORD, LPVOID, DWORD)
    set_option.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_void_p, ctypes.c_uint]
    set_option.restype = ctypes.c_int  # BOOL
    set_option(None, 39, None, 0)  # INTERNET_OPTION_SETTINGS_CHANGED
    set_option(None, 37, None, 0)  # INTERNET_OPTION_REFRESH


def _send_setting_change(area: str) -> bool:
    """调用 user32.SendMessageTimeoutW 广播 WM_SETTINGCHANGE（仅 Windows；可能抛异常）。"""
    from ctypes import wintypes

    send = ctypes.windll.user32.SendMessageTimeoutW
    # LRESULT SendMessageTimeoutW(HWND, UINT, WPARAM, LPARAM, UINT, UINT, PDWORD_PTR)
    # WPARAM/LPARAM 在 64 位下是 8 字节，必须显式声明 argtypes/restype 以免指针被截断。
    send.argtypes = [
        wintypes.HWND,
        wintypes.UINT,
        wintypes.WPARAM,
        wintypes.LPARAM,
        wintypes.UINT,
        wintypes.UINT,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    send.restype = wintypes.LPARAM  # LRESULT == LONG_PTR（wintypes 没有 LRESULT）
    area_buf = ctypes.create_unicode_buffer(area)
    result = ctypes.c_size_t(0)
    sent = send(
        _HWND_BROADCAST,
        _WM_SETTINGCHANGE,
        0,
        ctypes.addressof(area_buf),  # LPARAM: 指向以 NUL 结尾的区域名
        _SMTO_ABORTIFHUNG,
        _SETTING_CHANGE_TIMEOUT_MS,
        ctypes.byref(result),
    )
    return bool(sent)


def broadcast_setting_change(area: str) -> bool:
    """尽力广播 WM_SETTINGCHANGE（区域名如 ``Environment`` / ``Windows Settings\\Internet Settings``）。

    成功送达返回 True；非 Windows 或任何失败返回 False，绝不抛异常。
    资源管理器收到 ``Environment`` 后会为之后新启动的进程重新加载环境变量，收到
    ``Windows Settings\\Internet Settings`` 后会刷新 WinINet 代理设置；已经打开的程序
    可能仍需重启才能感知变更。
    """
    if os.name != "nt" or sys.platform != "win32":
        return False
    try:
        return _send_setting_change(area)
    except Exception:
        return False


class SystemBackend:
    """真实 Windows 后端：注册表 / 环境变量 / 子进程 / DNS 解析。

    所有副作用集中在这里，单元测试一律注入 FakeBackend，避免触碰真实注册表。
    """

    def run(self, cmd: list[str], timeout: int) -> tuple[int, str]:
        """执行本机命令，返回 (退出码, 输出文本)。"""
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return 124, f"命令超时（{timeout}s）: {' '.join(cmd)}"
        except OSError as exc:
            return -1, str(exc)
        out = ((proc.stdout or "") + (proc.stderr or "")).strip()
        return proc.returncode, out

    def read_wininet(self) -> dict[str, Any]:
        """读取当前用户的 WinINet 代理设置（ProxyEnable / ProxyServer）。"""
        if winreg is None:
            return {"enable": 0, "server": None}
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _INET_SETTINGS) as key:
                try:
                    enable, _ = winreg.QueryValueEx(key, "ProxyEnable")
                except FileNotFoundError:
                    enable = 0
                try:
                    server, _ = winreg.QueryValueEx(key, "ProxyServer")
                except FileNotFoundError:
                    server = None
        except OSError:
            return {"enable": 0, "server": None}
        return {"enable": int(enable or 0), "server": None if server is None else str(server)}

    def write_wininet(self, enable: int, server: str | None) -> None:
        """写入 ProxyEnable；``server`` 非 None 时才写入 ProxyServer（None 表示保持原值）。

        写入成功后调用 :meth:`_notify_wininet` 通知 WinINet 并广播 WM_SETTINGCHANGE
        （已打开的程序可能仍需重启才能感知）。"""
        if winreg is None:
            raise RuntimeError("当前环境不支持 Windows 注册表")
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _INET_SETTINGS, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, int(enable))
            if server is not None:
                winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, str(server))
        self._notify_wininet()

    @staticmethod
    def _notify_wininet() -> None:
        """尽力通知 WinINet 设置变更并广播 WM_SETTINGCHANGE（失败不影响主流程）。

        先调用 InternetSetOptionW(SETTINGS_CHANGED) 与 REFRESH，再向所有顶层窗口广播
        WM_SETTINGCHANGE(area="Windows Settings\\Internet Settings")，让资源管理器/新启动的
        进程尽快感知；已经打开的程序可能仍需重启才会生效。"""
        try:
            _refresh_wininet_settings()
        except Exception:
            pass
        try:
            broadcast_setting_change(_INET_AREA)
        except Exception:
            pass

    def read_env_proxies(self) -> dict[str, str]:
        """读取 HKCU\\Environment 中名称包含 proxy（不区分大小写）的变量。"""
        if winreg is None:
            return {}
        out: dict[str, str] = {}
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _ENV_KEY) as key:
                i = 0
                while True:
                    try:
                        name, value, _kind = winreg.EnumValue(key, i)
                    except OSError:
                        break
                    i += 1
                    if "proxy" in str(name).lower():
                        out[str(name)] = "" if value is None else str(value)
        except OSError:
            return {}
        return out

    def delete_env_proxies(self, names: list[str]) -> None:
        """删除 HKCU\\Environment 中指定的变量（不存在则忽略）。

        仅当确实删除了至少一个变量时，才广播 WM_SETTINGCHANGE("Environment")。"""
        if winreg is None or not names:
            return
        deleted = False
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _ENV_KEY, 0, winreg.KEY_SET_VALUE) as key:
            for name in names:
                try:
                    winreg.DeleteValue(key, name)
                    deleted = True
                except FileNotFoundError:
                    pass
        if deleted:
            broadcast_setting_change(_ENV_AREA)

    def set_env(self, name: str, value: str) -> None:
        """写入/恢复 HKCU\\Environment 变量，并广播 WM_SETTINGCHANGE("Environment")。"""
        if winreg is None:
            raise RuntimeError("当前环境不支持 Windows 注册表")
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _ENV_KEY, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, name, 0, winreg.REG_SZ, str(value))
        broadcast_setting_change(_ENV_AREA)

    def resolve(self, host: str) -> bool:
        """探测域名能否解析出地址。"""
        try:
            return bool(socket.getaddrinfo(host, None))
        except (OSError, UnicodeError):
            return False


# ---------------------------- helpers ----------------------------


def _result(
    action: str | None,
    *,
    ok: bool,
    status: str,
    detail: str,
    started_ts: str,
    backup_file: str | Path | None = None,
    verification: dict[str, Any] | None = None,
    rollback: str = "",
) -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "ok": bool(ok),
        "action": action,
        "status": status,
        "detail": detail,
        "backup_file": str(backup_file) if backup_file is not None else None,
        "verification": verification if verification is not None else {},
        "started_ts": started_ts,
        "finished_ts": now_iso(),
        "rollback": rollback,
    }


def _atomic_write_json(path: Path, data: Any) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def _dns_domains(params: dict[str, Any], cfg: dict | None) -> list[str]:
    domains = params.get("domains")
    if not (isinstance(domains, list) and domains):
        probe = cfg.get("probe") if isinstance(cfg, dict) else None
        domains = probe.get("dns_domains") if isinstance(probe, dict) else None
    if not (isinstance(domains, list) and domains):
        from ..config import DEFAULTS

        domains = DEFAULTS["probe"]["dns_domains"]
    return [str(d) for d in domains if str(d).strip()]


# ---------------------------- actions ----------------------------


def _dry_run(action: str, params: dict[str, Any], *, cfg: dict | None, backend: Any, started_ts: str) -> dict[str, Any]:
    """预览模式：只读探测，列出计划变更，不写备份、不做任何修改。"""
    if action == "ACT_NOOP":
        plan = ["无需处置"]
    elif action == "ACT_DNS_REPAIR":
        domains = _dns_domains(params, cfg)
        plan = ["执行 ipconfig /flushdns 清理 DNS 缓存", f"解析探测域名: {', '.join(domains)}"]
    else:  # ACT_PROXY_FIX
        wininet = backend.read_wininet()
        env = backend.read_env_proxies()
        enable = int(wininet.get("enable") or 0)
        server = wininet.get("server")
        if enable == 0 and not env:
            plan = ["当前未启用系统代理且无代理环境变量，无需变更"]
        else:
            plan = [f"备份当前系统代理设置（ProxyEnable={enable}，ProxyServer={server or '无'}）"]
            if enable != 0:
                plan.append("设置 ProxyEnable=0（保留 ProxyServer 原值不变）")
            plan.append(
                f"删除 HKCU\\Environment 代理环境变量: {', '.join(sorted(env))}"
                if env
                else "HKCU\\Environment 无代理环境变量，无需删除"
            )
            plan.extend([
                "执行后复核 ProxyEnable == 0",
                "通知 WinINet 并广播 WM_SETTINGCHANGE 刷新系统设置（已打开的程序可能仍需重启）",
            ])
    return _result(
        action,
        ok=True,
        status="dry_run",
        detail="预览（未执行任何变更）：" + "；".join(plan),
        started_ts=started_ts,
        verification={"ok": True, "checks": ["预览模式，未执行任何变更"]},
        rollback="未执行任何变更",
    )


def _dns_repair(params: dict[str, Any], *, cfg: dict | None, backend: Any, started_ts: str) -> dict[str, Any]:
    action = "ACT_DNS_REPAIR"
    domains = _dns_domains(params, cfg)
    rc, out = backend.run(["ipconfig", "/flushdns"], _DNS_FLUSH_TIMEOUT_S)
    resolved = sum(1 for d in domains if backend.resolve(d))
    checked = len(domains)
    verification = {"ok": resolved > 0, "resolved": resolved, "checked": checked}
    if rc != 0:
        return _result(
            action,
            ok=False,
            status="failed",
            detail=f"清理 DNS 缓存失败（退出码 {rc}）: {out[:200]}；域名解析检查 {resolved}/{checked}",
            started_ts=started_ts,
            verification=verification,
            rollback="清 DNS 缓存无需回滚",
        )
    if not verification["ok"]:
        return _result(
            action,
            ok=False,
            status="failed",
            detail=f"已清理 DNS 缓存，但 {checked} 个探测域名均无法解析，请检查 DNS 服务器设置或网络连通性",
            started_ts=started_ts,
            verification=verification,
            rollback="清 DNS 缓存无需回滚",
        )
    return _result(
        action,
        ok=True,
        status="applied",
        detail=f"已清理 DNS 缓存，{resolved}/{checked} 个探测域名可正常解析",
        started_ts=started_ts,
        verification=verification,
        rollback="清 DNS 缓存无需回滚",
    )


def _proxy_fix(*, backend: Any, logs_dir: str | Path | None, backup_dir: str | Path | None, started_ts: str) -> dict[str, Any]:
    action = "ACT_PROXY_FIX"
    wininet = backend.read_wininet()
    env = backend.read_env_proxies()
    orig_enable = int(wininet.get("enable") or 0)
    orig_server = wininet.get("server")

    # 0) 无变更可做：不写备份、不写注册表、不广播通知
    if orig_enable == 0 and not env:
        return _result(
            action,
            ok=True,
            status="applied",
            detail="当前未启用系统代理且无代理环境变量，无需变更",
            started_ts=started_ts,
            verification={"ok": True, "checks": ["ProxyEnable 已为 0", "无代理环境变量"]},
            rollback="未执行任何变更",
        )

    # 1) 备份原设置（原子写入）
    backup = {
        "kind": "proxy_backup",
        "action": action,
        "ts": now_iso(),
        "wininet": {"enable": orig_enable, "server": orig_server},
        "env": dict(env),
    }
    if backup_dir is None:
        base = Path(logs_dir) / "backups" if logs_dir is not None else Path("logs") / "backups"
    else:
        base = Path(backup_dir)
    base.mkdir(parents=True, exist_ok=True)
    stamp = _dt.datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]
    backup_file = base / f"{stamp}-{action}.json"
    n = 1
    while backup_file.exists():
        backup_file = base / f"{stamp}-{action}-{n}.json"
        n += 1
    _atomic_write_json(backup_file, backup)

    def restore() -> None:
        backend.write_wininet(orig_enable, orig_server)
        for name, value in env.items():
            backend.set_env(name, value)

    # 2) 应用变更
    try:
        if orig_enable != 0:
            backend.write_wininet(0, None)  # 只关闭开关，ProxyServer 保持原值
        if env:
            backend.delete_env_proxies(sorted(env))
    except Exception as exc:
        try:
            restore()
        except Exception as rexc:
            return _result(
                action,
                ok=False,
                status="failed",
                detail=f"应用代理设置失败（{exc}），且从备份恢复也失败（{rexc}），请用备份文件手动恢复",
                started_ts=started_ts,
                backup_file=backup_file,
                verification={"ok": False, "error": str(exc)},
                rollback=f"回滚失败，请手动用备份文件恢复: {backup_file}",
            )
        return _result(
            action,
            ok=False,
            status="rolled_back",
            detail=f"应用代理设置失败（{exc}），已从备份恢复原代理设置",
            started_ts=started_ts,
            backup_file=backup_file,
            verification={"ok": False, "error": str(exc)},
            rollback="已从备份恢复原系统代理设置与代理环境变量",
        )

    # 3) 校验
    after = backend.read_wininet()
    after_enable = int(after.get("enable") or 0)
    remaining_env = backend.read_env_proxies()
    verification = {
        "ok": after_enable == 0 and not remaining_env,
        "proxy_enable": after_enable,
        "proxy_server": after.get("server"),
        "env_removed": sorted(k for k in env if k not in remaining_env),
        "env_remaining": sorted(remaining_env),
        "checks": ["ProxyEnable == 0", "代理环境变量已清除"],
    }
    if not verification["ok"]:
        try:
            restore()
        except Exception as rexc:
            return _result(
                action,
                ok=False,
                status="failed",
                detail=f"执行后校验未通过，且从备份恢复也失败（{rexc}），请用备份文件手动恢复",
                started_ts=started_ts,
                backup_file=backup_file,
                verification=verification,
                rollback=f"回滚失败，请手动用备份文件恢复: {backup_file}",
            )
        return _result(
            action,
            ok=False,
            status="rolled_back",
            detail="执行后校验未通过（ProxyEnable 仍不为 0 或代理环境变量未清除），已从备份恢复原代理设置",
            started_ts=started_ts,
            backup_file=backup_file,
            verification=verification,
            rollback="已从备份恢复原系统代理设置与代理环境变量",
        )

    removed_txt = f"，已删除代理环境变量: {', '.join(sorted(env))}" if env else ""
    return _result(
        action,
        ok=True,
        status="applied",
        detail=f"已关闭系统代理（ProxyEnable=0）{removed_txt}，原设置已备份，并已尝试通知系统刷新设置（已打开的程序可能仍需重启）",
        started_ts=started_ts,
        backup_file=backup_file,
        verification=verification,
        rollback=f"如需还原，可调用 rollback() 使用备份文件恢复: {backup_file}",
    )


# ---------------------------- public API ----------------------------


def apply_decision(
    decision: dict,
    *,
    confirm: bool,
    dry_run: bool = False,
    cfg: dict | None = None,
    logs_dir: str | Path | None = None,
    backup_dir: str | Path | None = None,
    backend: Any = None,
) -> dict[str, Any]:
    """按决策执行白名单内的本机安全动作（默认只读，必须显式确认）。

    - ``confirm`` 必须严格为 ``True`` 才会真正执行；否则返回 ``refused``。
    - ``dry_run=True`` 时仅预览计划变更（无论 confirm 是否为 True），返回 ``dry_run``。
    - 不支持的动作返回 ``not_supported``，不做任何变更。
    """
    started = now_iso()
    backend = backend if backend is not None else SystemBackend()
    decision = decision if isinstance(decision, dict) else {}
    action = decision.get("action")
    params = decision.get("action_params")
    if not isinstance(params, dict):
        params = {}

    if action not in SUPPORTED_ACTIONS:
        label = action if action else "无"
        return _result(
            action,
            ok=False,
            status="not_supported",
            detail=f"动作 {label} 不在本机自动执行白名单内（仅支持 {', '.join(SUPPORTED_ACTIONS)}），请按处理建议人工处置，未执行任何变更",
            started_ts=started,
            rollback="未执行任何变更",
        )

    if dry_run:
        return _dry_run(action, params, cfg=cfg, backend=backend, started_ts=started)

    if confirm is not True:
        return _result(
            action,
            ok=False,
            status="refused",
            detail="需要人工确认后执行",
            started_ts=started,
            rollback="未执行任何变更",
        )

    if action == "ACT_NOOP":
        return _result(
            action,
            ok=True,
            status="applied",
            detail="网络正常，无需处置",
            started_ts=started,
            verification={"ok": True, "checks": ["无需处置"]},
            rollback="无需回滚",
        )
    if action == "ACT_DNS_REPAIR":
        return _dns_repair(params, cfg=cfg, backend=backend, started_ts=started)
    return _proxy_fix(backend=backend, logs_dir=logs_dir, backup_dir=backup_dir, started_ts=started)


def rollback(backup_file: str | Path, *, backend: Any = None) -> dict[str, Any]:
    """按代理备份文件恢复系统代理设置（注册表 + 代理环境变量）。"""
    backend = backend if backend is not None else SystemBackend()
    p = Path(backup_file)
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception as exc:
        return {"ok": False, "status": "failed", "detail": f"读取备份文件失败: {exc}"}
    if not isinstance(data, dict) or data.get("kind") != "proxy_backup":
        return {"ok": False, "status": "failed", "detail": "备份文件格式不正确（缺少 kind=proxy_backup）"}
    wininet = data.get("wininet") if isinstance(data.get("wininet"), dict) else {}
    env = data.get("env") if isinstance(data.get("env"), dict) else {}
    try:
        enable = int(wininet.get("enable") or 0)
        backend.write_wininet(enable, wininet.get("server"))
        for name, value in env.items():
            backend.set_env(str(name), "" if value is None else str(value))
    except Exception as exc:
        return {"ok": False, "status": "failed", "detail": f"回滚失败: {exc}"}
    return {
        "ok": True,
        "status": "rolled_back",
        "detail": f"已从备份恢复系统代理设置（ProxyEnable={enable}）及 {len(env)} 个代理环境变量",
    }
