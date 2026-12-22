"""Fast single-device connectivity probes (read-only, no artifacts).

``probe_device`` performs exactly one lightweight check for an inventory entry:
an OpenSSH connection/authentication attempt for SSH devices, or a single SNMP
GET of ``sysDescr.0`` for SNMP devices.  Nothing is written to disk, no audit
log / incident is created and the full configuration is never pulled: this is
the backend of the GUI inventory editor's 「测试连通性」 button, useful before
going on-site.

Return shape: ``{"ok": bool, "kind": "ssh" | "snmp", "detail": str, "elapsed_ms": int}``.
The collector is selected with the same rules as the online batch
(``online_batch._collector_hint``): explicit ``protocol``/``collector`` wins,
then ``snmp: true``, then a ``snmp_community`` without ``user``; otherwise SSH.
"""
from __future__ import annotations

import math
import subprocess
import time
from typing import Any

from .online_batch import _collector_hint

DEFAULT_SSH_TIMEOUT = 8.0
DEFAULT_SNMP_TIMEOUT = 2.0
#: Extra wall-clock grace for the ssh client on top of ConnectTimeout so the
#: client can report its own connection error first.
SSH_SUBPROCESS_GRACE_S = 5.0
SSH_PROBE_COMMAND = "exit"
DETAIL_LIMIT = 400


def _elapsed_ms(started: float) -> int:
    return max(0, int(round((time.monotonic() - started) * 1000)))


def _result(ok: bool, kind: str, detail: str, elapsed_ms: int) -> dict[str, Any]:
    return {
        "ok": bool(ok),
        "kind": "snmp" if kind == "snmp" else "ssh",
        "detail": str(detail or ""),
        "elapsed_ms": max(0, int(elapsed_ms)),
    }


def _kind_for(device_conf: dict[str, Any]) -> str:
    """Return ``"snmp"`` or ``"ssh"`` using the online-batch selection rules."""
    try:
        return "snmp" if _collector_hint(device_conf) == "snmp" else "ssh"
    except Exception:  # noqa: BLE001 - a malformed entry falls back to SSH
        return "ssh"


def _clip(text: Any, limit: int = DETAIL_LIMIT) -> str:
    value = str(text or "").strip()
    if len(value) <= limit:
        return value
    return value[: limit - 1].rstrip() + "…"


def _output_text(raw: Any) -> str:
    if raw is None:
        return ""
    if isinstance(raw, (bytes, bytearray, memoryview)):
        return bytes(raw).decode("utf-8", "replace").strip()
    return str(raw).strip()


def _cfg_sections(cfg: Any) -> list[dict[str, Any]]:
    """Config dicts consulted as fallbacks (same order as the SNMP collector)."""
    if not isinstance(cfg, dict):
        return []
    out: list[dict[str, Any]] = []
    for name in ("snmp", "device"):
        section = cfg.get(name)
        if isinstance(section, dict):
            out.append(section)
    return out


def _pick(conf: dict[str, Any], sections: list[dict[str, Any]], *keys: str,
          default: Any = None) -> Any:
    """Resolve a setting: device entry first, then cfg[snmp]/cfg[device]."""
    for key in keys:
        if key in conf and conf.get(key) is not None:
            return conf.get(key)
    for section in sections:
        for key in keys:
            if key in section and section.get(key) is not None:
                return section.get(key)
    return default


def _ssh_timeout(conf: dict[str, Any], sections: list[dict[str, Any]],
                 explicit: float | None) -> float:
    raw: Any = explicit
    if raw is None:
        raw = _pick(conf, sections, "ssh_timeout_s", "ssh_timeout",
                    default=DEFAULT_SSH_TIMEOUT)
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return DEFAULT_SSH_TIMEOUT
    if not math.isfinite(value) or value <= 0:
        return DEFAULT_SSH_TIMEOUT
    return value


def _probe_ssh(conf: dict[str, Any], cfg: dict[str, Any] | None,
               timeout: float | None) -> tuple[bool, str]:
    """One SSH connection/authentication attempt via the system OpenSSH client."""
    host = str(conf.get("host") or "").strip()
    user = str(conf.get("user") or "").strip()
    if not host or not user:
        missing = [name for name, value in (("host", host), ("user", user)) if not value]
        return False, "SSH 探测缺少必填字段：" + "、".join(missing)
    try:
        from . import device as device_mod
    except Exception as exc:  # noqa: BLE001 - optional dependency must not crash the probe
        return False, f"SSH 采集模块不可用：{type(exc).__name__}: {exc}"
    ssh = device_mod._ssh_exe()
    if not ssh:
        return False, "未找到 ssh 客户端（OpenSSH）；请安装系统 OpenSSH 后重试"
    seconds = _ssh_timeout(conf, _cfg_sections(cfg), timeout)
    connect_timeout = max(1, int(round(seconds)))
    try:
        args = device_mod._ssh_base_args(ssh, conf, connect_timeout, cfg)
    except Exception as exc:  # noqa: BLE001
        return False, f"构造 SSH 参数失败：{type(exc).__name__}: {exc}"
    cmd = list(args) + [SSH_PROBE_COMMAND]
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=seconds + SSH_SUBPROCESS_GRACE_S,
            stdin=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired as exc:
        detail = f"SSH 连接超时（{seconds:g}s）"
        stderr = _output_text(getattr(exc, "stderr", None))
        stdout = _output_text(getattr(exc, "stdout", None))
        if stderr:
            detail += f"；stderr: {_clip(stderr)}"
        elif stdout:
            detail += f"；stdout: {_clip(stdout)}"
        return False, detail
    except FileNotFoundError as exc:
        return False, f"未找到 ssh 客户端：{exc}"
    except Exception as exc:  # noqa: BLE001 - always return a probe result
        return False, f"SSH 探测失败（{type(exc).__name__}）: {exc}"
    try:
        port = int(conf.get("port", 22))
    except (TypeError, ValueError):
        port = 22
    target = f"{user}@{host}:{port}"
    rc = getattr(proc, "returncode", None)
    stdout = _output_text(getattr(proc, "stdout", ""))
    stderr = _output_text(getattr(proc, "stderr", ""))
    if rc == 0:
        detail = f"SSH 连接/认证成功：{target}"
        if stderr:
            detail += f"；stderr: {_clip(stderr)}"
        return True, detail
    parts: list[str] = []
    if stderr:
        parts.append(f"stderr: {_clip(stderr)}")
    if stdout:
        parts.append(f"stdout: {_clip(stdout)}")
    if not parts:
        parts.append(f"ssh 返回码 {rc}")
    return False, f"SSH 连接/认证失败（{target}）：" + "；".join(parts)


def _value_text(value: Any) -> str:
    if isinstance(value, (bytes, bytearray, memoryview)):
        text = bytes(value).decode("utf-8", "replace")
    else:
        text = str(value)
    return text.replace("\x00", "").strip()


def _first_line(text: str, limit: int = 180) -> str:
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    first = next((line.strip() for line in lines if line.strip()), "")
    return first[:limit].strip()


def _probe_snmp(conf: dict[str, Any], cfg: dict[str, Any] | None,
                timeout: float | None) -> tuple[bool, str]:
    """One read-only SNMP GET of ``sysDescr.0`` (v1/v2c only)."""
    try:
        from . import snmp as snmp_mod
        from .snmp import OID_SYS_DESCR, SnmpError, snmp_get
    except Exception as exc:  # noqa: BLE001
        return False, f"SNMP 采集模块不可用：{type(exc).__name__}: {exc}"
    host = str(conf.get("host") or "").strip()
    if not host:
        return False, "SNMP 探测缺少必填字段：host"
    sections = _cfg_sections(cfg)
    version = _pick(conf, sections, "snmp_version", default="2c")
    try:
        wire_version = snmp_mod._wire_version(version, allow_v3=True)
    except SnmpError as exc:
        return False, str(exc)
    v3_conf: dict[str, Any] | None = None
    if wire_version == snmp_mod.SNMP_VERSION_3:
        # SNMPv3/USM: authNoPriv / authPriv.  Missing/invalid options are
        # reported by snmp_get/SnmpV3Config as a clear Chinese SnmpError.
        v3_conf = {
            "snmp_v3_user": _pick(conf, sections, "snmp_v3_user", "user", default=None),
            "snmp_v3_auth_protocol": _pick(conf, sections, "snmp_v3_auth_protocol", default="none"),
            "snmp_v3_auth_password": _pick(conf, sections, "snmp_v3_auth_password", default=None),
            "snmp_v3_priv_protocol": _pick(conf, sections, "snmp_v3_priv_protocol", default="none"),
            "snmp_v3_priv_password": _pick(conf, sections, "snmp_v3_priv_password", default=None),
            "snmp_v3_context": _pick(conf, sections, "snmp_v3_context", default=""),
        }
        community = None
    else:
        community = _pick(conf, sections, "snmp_community", "community", default=None)
        if community is None or (
            isinstance(community, str) and not community.strip()
        ) or (
            isinstance(community, (bytes, bytearray, memoryview)) and not bytes(community)
        ):
            return False, (
                "缺少 SNMP community：请在设备清单中填写只读专用 snmp_community"
                "（与采集一致，不使用隐式默认值 public）"
            )
    raw_timeout: Any = timeout if timeout is not None else _pick(
        conf, sections, "snmp_timeout", "snmp_timeout_s", default=DEFAULT_SNMP_TIMEOUT)
    raw_port = _pick(conf, sections, "snmp_port", default=None)
    if raw_port in (None, ""):
        # Parity with online_batch._port_for: fall back to the generic port.
        raw_port = conf.get("port", 161)
        if raw_port in (None, ""):
            raw_port = 161
    raw_retries = _pick(conf, sections, "snmp_retries", default=0)
    try:
        port = snmp_mod._coerce_port(raw_port)
        seconds = snmp_mod._coerce_timeout(raw_timeout)
        retries = snmp_mod._coerce_retries(raw_retries)
    except SnmpError as exc:
        return False, str(exc)
    send_fn = _pick(conf, sections, "send_fn", default=None)
    if send_fn is None and isinstance(cfg, dict):
        send_fn = cfg.get("send_fn")
    try:
        values = snmp_get(
            host, community, [OID_SYS_DESCR], port=port, timeout=seconds,
            retries=retries, version=wire_version, send_fn=send_fn, v3=v3_conf,
        )
    except SnmpError as exc:
        return False, f"SNMP 请求失败：{exc}"
    except Exception as exc:  # noqa: BLE001 - always return a probe result
        return False, f"SNMP 探测失败（{type(exc).__name__}）: {exc}"
    value = values.get(OID_SYS_DESCR) if isinstance(values, dict) else None
    if value is None:
        return False, (
            f"SNMP 已响应但 sysDescr.0 无有效值（{host}:{port}）；"
            "请确认设备已启用 SNMP 只读代理"
        )
    text = _value_text(value)
    first = _first_line(text)
    if not first:
        return False, f"SNMP 已响应但 sysDescr.0 为空（{host}:{port}）"
    return True, f"SNMP 响应正常（{host}:{port}）：{first}"


def probe_device(device_conf: dict, cfg: dict | None = None,
                 timeout: float | None = None) -> dict:
    """Probe one inventory device; never raises and never writes any artifact.

    ``device_conf`` is a single inventory entry (``host``, ``protocol``/
    ``collector``, ``user``, ``port``, ``key`` and the ``snmp_*`` fields).
    ``cfg`` is the config.json-like dict (used for ``device.ssh_timeout_s`` and
    the ``snmp``/``device`` fallback settings).  ``timeout`` overrides the
    SSH / SNMP timeout in seconds.  Returns
    ``{"ok": bool, "kind": "ssh"|"snmp", "detail": str, "elapsed_ms": int}``.
    """
    started = time.monotonic()
    kind = _kind_for(device_conf) if isinstance(device_conf, dict) else "ssh"
    try:
        if not isinstance(device_conf, dict):
            ok, detail = False, "device_conf 必须是 dict"
        elif kind == "snmp":
            ok, detail = _probe_snmp(device_conf, cfg, timeout)
        else:
            ok, detail = _probe_ssh(device_conf, cfg, timeout)
    except Exception as exc:  # noqa: BLE001 - a probe always returns a result dict
        ok, detail = False, f"探测异常（{type(exc).__name__}）: {exc}"
    return _result(ok, kind, detail, _elapsed_ms(started))


__all__ = ["probe_device"]
