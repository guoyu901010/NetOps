"""Device inventory editor dialog for the NetOps tkinter GUI.

``open_inventory_dialog(app)`` opens a Toplevel that maintains the JSON file
returned by ``app._inventory_path()`` (``netops/inventory.json`` by default):

* lists the devices and lets the user add / delete / select entries;
* edits only the fields the collectors need (name, vendor, host, port,
  protocol, user, SSH key, SNMP community / port and the SNMP v1/v2c/v3
  advanced settings: version, timeout, retries, GETBULK bulk size and the
  ``snmp_v3_*`` USM fields);
* validates the form before saving and writes the JSON back with
  ``ensure_ascii=False, indent=2`` while preserving unknown top-level and
  per-device fields;
* 「测试连通性」 runs :func:`netops.collect.probe.probe_device` on a daemon
  thread (the Tk main thread only polls a queue via ``root.after`` so the UI
  never blocks) and shows ok/fail + detail.

The module is imported lazily from ``pages_device`` (never at module import
time) so importing the GUI package stays free of import cycles.
"""
from __future__ import annotations

import copy
import json
import math
import queue
import threading
from pathlib import Path
from typing import Any

import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from ..collect import probe as probe_module
from ..collect import snmp_v3 as snmp_v3_module
from ..collect.online_batch import _collector_hint
from .widgets import (
    BG, BORDER, CARD, FG, FONT, FONT_B, FONT_H, INFO, MUTED, PANEL, ScrollFrame,
    _btn, _entry,
)

#: Vendors accepted by the editor (order matches the GUI dropdown).
VENDOR_CHOICES = (
    "huawei_vrp", "h3c_comware", "cisco_ios", "ruijie_rgos",
    "zte_zxros", "juniper_junos", "generic",
)
PROTOCOL_CHOICES = ("ssh", "snmp")
#: Alias spellings accepted by ``online_batch._collector_hint`` -> canonical.
_PROTOCOL_ALIASES = {
    "ssh": "ssh", "openssh": "ssh",
    "snmp": "snmp", "snmpv1": "snmp", "snmpv2c": "snmp", "snmpv3": "snmp",
    "snmp2c": "snmp", "v2c": "snmp",
}
#: SNMP version selector values (same spellings as ``snmp._wire_version``).
#: An empty string means "not set" (collector default 2c) and is not written.
SNMP_VERSION_CHOICES = ("2c", "1", "3")
SNMP_VERSION_OPTIONS = ("",) + SNMP_VERSION_CHOICES
SNMP_V3_AUTH_CHOICES = ("none", "md5", "sha", "sha1", "sha224", "sha256",
                        "sha384", "sha512")
#: Privacy protocol choices match the collector's USM selectors (``des`` is
#: RFC 3414 CBC-DES; 3DES is not a USM protocol and is rejected by the collector).
SNMP_V3_PRIV_CHOICES = ("none", "aes", "aes128", "aes192", "aes256", "des")
SNMP_V3_AUTH_OPTIONS = ("",) + SNMP_V3_AUTH_CHOICES
SNMP_V3_PRIV_OPTIONS = ("",) + SNMP_V3_PRIV_CHOICES
SNMP_V3_FIELDS = ("snmp_v3_user", "snmp_v3_auth_protocol", "snmp_v3_auth_password",
                   "snmp_v3_priv_protocol", "snmp_v3_priv_password", "snmp_v3_context")
SNMP_ADVANCED_FIELDS = ("snmp_version", "snmp_timeout", "snmp_retries",
                        "snmp_bulk_size") + SNMP_V3_FIELDS
#: Fields the dialog shows/edits; everything else on a device is preserved.
FORM_FIELDS = ("name", "vendor", "host", "port", "protocol", "user", "key",
               "snmp_community", "snmp_port") + SNMP_ADVANCED_FIELDS

OK_COLOR = "#3fb950"
BAD_COLOR = "#f85149"
PROBE_IDLE_TEXT = (
    "尚未测试连通性。点击「测试连通性」会用当前表单内容发起一次只读探测"
    "（SSH 单次连接/认证检查；SNMP 单次 sysDescr.0 GET）。"
)


class InventoryValidationError(ValueError):
    """Basic validation failed for the inventory form (user-facing message)."""


def probe_device(device_conf, cfg=None, timeout=None):
    """Thin indirection around :func:`netops.collect.probe.probe_device`.

    Resolved at call time so tests can patch either this module's
    ``probe_device`` or the source ``netops.collect.probe.probe_device``.
    """
    if timeout is None:
        return probe_module.probe_device(device_conf, cfg)
    return probe_module.probe_device(device_conf, cfg, timeout=timeout)


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).decode("utf-8", "replace")
    return str(value)


def _entry_label(dev: Any, index: int | None = None) -> str:
    """Human-readable device label for validation messages."""
    name = ""
    if isinstance(dev, dict):
        name = _text(dev.get("name")).strip() or _text(dev.get("host")).strip()
    prefix = f"设备 {index + 1}" if index is not None else "当前设备"
    return f"{prefix}「{name}」" if name else prefix


def _protocol_of(dev: dict[str, Any]) -> str:
    """Return the protocol shown in the form (explicit value wins, else infer)."""
    raw = dev.get("protocol")
    if raw in (None, ""):
        raw = dev.get("collector")
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        try:
            return "snmp" if _collector_hint(dev) == "snmp" else "ssh"
        except Exception:  # noqa: BLE001 - malformed entry: fall back to ssh
            return "ssh"
    return _canonical_protocol(raw)


def _canonical_protocol(raw: Any) -> str:
    text = str(raw).strip().lower()
    key = text.replace("_", "").replace("-", "").replace(" ", "")
    return _PROTOCOL_ALIASES.get(key, text)


def _parse_port(raw: Any, field: str, label: str) -> int:
    if isinstance(raw, bool):
        raise InventoryValidationError(
            f"{label}：{field} 必须是 1-65535 的整数（实际 {raw!r}）")
    if isinstance(raw, int):
        value = raw
    elif isinstance(raw, float):
        if not raw.is_integer():
            raise InventoryValidationError(
                f"{label}：{field} 必须是 1-65535 的整数（实际 {raw!r}）")
        value = int(raw)
    else:
        text = _text(raw).strip()
        try:
            value = int(text)
        except (TypeError, ValueError):
            raise InventoryValidationError(
                f"{label}：{field} 必须是 1-65535 的整数（实际 {text!r}）") from None
    if not 1 <= value <= 65535:
        raise InventoryValidationError(
            f"{label}：{field} 超出范围 1-65535（实际 {value}）")
    return value


#: ``snmp_version`` spellings accepted by ``snmp._wire_version(allow_v3=True)``.
_SNMP_VERSION_ALIASES = {
    "1": "1", "v1": "1",
    "2c": "2c", "v2c": "2c", "v2": "2c", "2": "2c",
    "3": "3", "v3": "3", "snmpv3": "3",
}


def _canonical_snmp_version(raw: Any) -> str:
    """Return '' (unset), '2c', '1', '3' or the raw invalid text."""
    if raw is None:
        return ""
    if isinstance(raw, bool):
        return str(raw).lower()
    if isinstance(raw, int):
        return {0: "1", 1: "1", 2: "2c", 3: "3"}.get(raw, str(raw))
    text = _text(raw).strip().lower()
    if not text:
        return ""
    return _SNMP_VERSION_ALIASES.get(text, text)


def _snmp_version_of(dev: dict[str, Any]) -> str:
    """Form value for snmp_version; '' = unset, raw text when invalid.

    A legacy ``protocol``/``collector`` spelling of ``snmpv3`` implies version
    3 (the collector documents that alias as selecting SNMPv3).
    """
    raw = dev.get("snmp_version")
    if raw not in (None, ""):
        return _canonical_snmp_version(raw)
    proto = _text(dev.get("protocol") or dev.get("collector")).strip().lower()
    if proto.replace("_", "").replace("-", "").replace(" ", "") == "snmpv3":
        return "3"
    return ""


def _parse_positive_float(raw: Any, field: str, label: str) -> float:
    if isinstance(raw, bool):
        raise InventoryValidationError(
            f"{label}：{field} 必须是大于 0 的有限数字（实际 {raw!r}）")
    if isinstance(raw, (int, float)):
        value = float(raw)
    else:
        text = _text(raw).strip()
        try:
            value = float(text)
        except (TypeError, ValueError):
            raise InventoryValidationError(
                f"{label}：{field} 必须是大于 0 的有限数字（实际 {text!r}）") from None
    if not math.isfinite(value) or value <= 0:
        raise InventoryValidationError(
            f"{label}：{field} 必须是大于 0 的有限数字（实际 {raw!r}）")
    return value


def _parse_nonneg_int(raw: Any, field: str, label: str) -> int:
    if isinstance(raw, bool):
        raise InventoryValidationError(
            f"{label}：{field} 必须是非负整数（实际 {raw!r}）")
    if isinstance(raw, int):
        value = raw
    elif isinstance(raw, float):
        if not raw.is_integer():
            raise InventoryValidationError(
                f"{label}：{field} 必须是非负整数（实际 {raw!r}）")
        value = int(raw)
    else:
        text = _text(raw).strip()
        try:
            value = int(text)
        except (TypeError, ValueError):
            raise InventoryValidationError(
                f"{label}：{field} 必须是非负整数（实际 {text!r}）") from None
    if value < 0:
        raise InventoryValidationError(
            f"{label}：{field} 不能为负数（实际 {value}）")
    return value


def _v3_protocol_display(raw: Any, field: str) -> str:
    """Value shown in the auth/priv protocol dropdown (canonical when valid)."""
    text = _text(raw).strip()
    if not text:
        return ""
    lowered = text.lower()
    choices = (SNMP_V3_AUTH_CHOICES if field == "snmp_v3_auth_protocol"
               else SNMP_V3_PRIV_CHOICES)
    if lowered in choices:
        return lowered  # keep the exact documented choice (sha vs sha1, aes vs aes128)
    try:
        if field == "snmp_v3_auth_protocol":
            name = snmp_v3_module.normalize_auth_protocol(text)
        else:
            name = snmp_v3_module.normalize_priv_protocol(text)
    except Exception:  # noqa: BLE001 - keep invalid legacy text for save validation
        if field == "snmp_v3_priv_protocol" and lowered in ("des-cbc", "cbc-des"):
            return "des"  # documented selector; keep it for older collectors too
        return lowered
    return name or "none"


def _normalize_v3_protocol(raw: Any, field: str, label: str) -> str:
    """Canonicalise an auth/priv protocol using the collector's USM rules."""
    text = _text(raw).strip()
    if not text:
        return ""
    lowered = text.lower()
    if field == "snmp_v3_auth_protocol":
        if lowered in SNMP_V3_AUTH_CHOICES:
            return lowered
        try:
            name = snmp_v3_module.normalize_auth_protocol(text)
        except Exception as exc:  # noqa: BLE001 - SnmpError -> form validation error
            raise InventoryValidationError(f"{label}：{field} 无效：{exc}") from None
        name = name or "none"
        choices = SNMP_V3_AUTH_CHOICES
    else:
        if lowered in SNMP_V3_PRIV_CHOICES:
            return lowered
        try:
            name = snmp_v3_module.normalize_priv_protocol(text)
        except Exception as exc:  # noqa: BLE001
            if lowered in ("des", "des-cbc", "cbc-des"):
                name = "des"  # documented selector; keep it for older collectors too
            else:
                raise InventoryValidationError(f"{label}：{field} 无效：{exc}") from None
        name = name or "none"
        choices = SNMP_V3_PRIV_CHOICES
    if name not in choices:
        raise InventoryValidationError(
            f"{label}：{field} 必须是 {' / '.join(choices)}（实际 {text!r}）")
    return name


def normalize_device_entry(dev: dict[str, Any], index: int | None = None) -> dict[str, Any]:
    """Validate one inventory entry and return a normalised deep copy.

    Only the form fields are touched/normalised (host/vendor/protocol required,
    ports coerced to ints, empty optional fields dropped); every unknown field
    is preserved.  Raises :class:`InventoryValidationError` on invalid input.
    """
    if not isinstance(dev, dict):
        where = f"设备 {index + 1}" if index is not None else "设备"
        raise InventoryValidationError(f"{where}：配置项必须是 JSON 对象")
    out = copy.deepcopy(dev)
    label = _entry_label(out, index)
    host = _text(out.get("host")).strip()
    if not host:
        raise InventoryValidationError(f"{label}：host 不能为空")
    out["host"] = host
    vendor = _text(out.get("vendor")).strip()
    if vendor not in VENDOR_CHOICES:
        raise InventoryValidationError(
            f"{label}：vendor 不是合法值 {vendor!r}（可选：{'、'.join(VENDOR_CHOICES)}）")
    out["vendor"] = vendor
    raw_protocol = out.get("protocol")
    if raw_protocol in (None, ""):
        raw_protocol = out.get("collector")
    if raw_protocol is None or (isinstance(raw_protocol, str) and not raw_protocol.strip()):
        protocol = _protocol_of(out)
    else:
        protocol = _canonical_protocol(raw_protocol)
    if protocol not in PROTOCOL_CHOICES:
        raise InventoryValidationError(
            f"{label}：protocol 必须是 ssh 或 snmp（实际 {protocol!r}）")
    # Resolve the version before rewriting ``protocol`` so a legacy
    # protocol/collector spelling of 'snmpv3' still implies version 3.
    version = _snmp_version_of(out)
    out["protocol"] = protocol
    if "collector" in out:
        # Keep the legacy selector alias consistent with the edited protocol.
        out["collector"] = protocol
    name = _text(out.get("name")).strip()
    if name:
        out["name"] = name
    else:
        out.pop("name", None)
    for field in ("user", "key"):
        value = _text(out.get(field)).strip()
        if value:
            out[field] = value
        else:
            out.pop(field, None)
    community = _text(out.get("snmp_community")).strip()
    if community:
        out["snmp_community"] = community
    else:
        out.pop("snmp_community", None)
    raw_port = out.get("port")
    if raw_port is None or (isinstance(raw_port, str) and not raw_port.strip()):
        if protocol == "ssh":
            out["port"] = 22
        else:
            out.pop("port", None)
    else:
        out["port"] = _parse_port(raw_port, "port", label)
    raw_snmp_port = out.get("snmp_port")
    if raw_snmp_port is None or (isinstance(raw_snmp_port, str) and not raw_snmp_port.strip()):
        if protocol == "snmp":
            out["snmp_port"] = 161
        else:
            out.pop("snmp_port", None)
    else:
        out["snmp_port"] = _parse_port(raw_snmp_port, "snmp_port", label)
    # ---- SNMP advanced fields (v0.4.0) ---------------------------------
    # Only fields the user actually filled are written: an empty version /
    # timeout / retries / bulk size means "collector default" and stays out
    # of the JSON (so old entries are not polluted with default values).
    if version:
        if version not in SNMP_VERSION_CHOICES:
            raw_version = out.get("snmp_version")
            raise InventoryValidationError(
                f"{label}：snmp_version 必须是 2c / 1 / 3（留空表示默认 2c；"
                f"实际 {raw_version!r}）")
        out["snmp_version"] = version
    else:
        out.pop("snmp_version", None)
    for field in ("snmp_timeout", "snmp_retries", "snmp_bulk_size"):
        raw_value = out.get(field)
        if raw_value is None or (isinstance(raw_value, str) and not raw_value.strip()):
            out.pop(field, None)
        elif field == "snmp_timeout":
            out[field] = _parse_positive_float(raw_value, field, label)
        else:
            out[field] = _parse_nonneg_int(raw_value, field, label)
    # v3 / USM fields are only persisted for snmp_version=3 devices.  For a
    # device switched to protocol=ssh the SNMP fields are hidden in the form
    # but preserved as they were (switching back to snmp restores them).
    if protocol == "snmp" and version != "3":
        for field in SNMP_V3_FIELDS:
            out.pop(field, None)
    else:
        for field in ("snmp_v3_user", "snmp_v3_context"):
            value = _text(out.get(field)).strip()
            if value:
                out[field] = value
            else:
                out.pop(field, None)
        for field in ("snmp_v3_auth_password", "snmp_v3_priv_password"):
            # Passwords are kept verbatim (no strip); only truly empty values
            # are dropped so a filled field is never lost silently.
            value = _text(out.get(field))
            if value != "":
                out[field] = value
            else:
                out.pop(field, None)
        for field in ("snmp_v3_auth_protocol", "snmp_v3_priv_protocol"):
            raw_value = out.get(field)
            if raw_value is None or not _text(raw_value).strip():
                out.pop(field, None)
            else:
                out[field] = _normalize_v3_protocol(raw_value, field, label)
    return out


def load_inventory_document(path: str | Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Read ``inventory.json`` -> ``(top_extra, devices)``; never mutates data.

    ``top_extra`` keeps every top-level key except ``devices`` (e.g.
    ``_comment``).  Accepted shapes mirror :func:`online_batch.load_inventory`:
    ``{"devices": [...]}``, a top-level array, or a single device object.
    A missing file yields ``({}, [])``; malformed content raises
    :class:`InventoryValidationError` so callers never overwrite it silently.
    """
    path = Path(path)
    if not path.exists():
        return {}, []
    if not path.is_file():
        raise InventoryValidationError(f"设备清单路径不是文件：{path}")
    try:
        raw = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise InventoryValidationError(f"设备清单读取失败：{path}：{exc}") from None
    if not raw.strip():
        raise InventoryValidationError(f"设备清单为空：{path}")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise InventoryValidationError(f"设备清单不是有效的 JSON：{path}：{exc}") from None
    if isinstance(data, dict):
        if "devices" in data:
            entries = data.get("devices")
            if not isinstance(entries, list):
                raise InventoryValidationError(
                    f"设备清单格式错误：devices 必须是数组（{path}）")
            top_extra = {k: copy.deepcopy(v) for k, v in data.items() if k != "devices"}
            devices = list(entries)
        else:
            meaningful = [k for k in data if not str(k).startswith("_")]
            if meaningful:
                top_extra = {}
                devices = [data]
            else:
                top_extra = copy.deepcopy(data)
                devices = []
    elif isinstance(data, list):
        top_extra = {}
        devices = list(data)
    else:
        raise InventoryValidationError(
            f"设备清单格式错误：顶层必须是对象或设备数组（{path}）")
    for i, entry in enumerate(devices):
        if not isinstance(entry, dict):
            raise InventoryValidationError(
                f"设备清单格式错误：第 {i + 1} 项必须是对象（{path}）")
    return top_extra, [copy.deepcopy(d) for d in devices]


def _list_label(dev: dict[str, Any], index: int) -> str:
    name = _text(dev.get("name")).strip()
    host = _text(dev.get("host")).strip()
    proto = _protocol_of(dev) or "?"
    title = name or host or f"设备 {index + 1}"
    suffix = f" · {host}" if name and host else ""
    return f"{title}{suffix}  [{proto}]"


class InventoryDialog(tk.Toplevel):
    """Non-modal editor for the device inventory JSON (``inventory.json``)."""

    def __init__(self, app):
        super().__init__(app.root)
        self.app = app
        self.path = Path(app._inventory_path())
        self.devices: list[dict[str, Any]] = []
        self._top_extra: dict[str, Any] = {}
        self._current_index: int | None = None
        self._load_error: str | None = None
        self._dirty = False
        self.last_error: str | None = None
        self.last_probe_result: dict[str, Any] | None = None
        self._probe_busy = False
        self._probe_seq = 0
        self._probe_queue: queue.Queue = queue.Queue()
        self._probe_after_id: str | None = None
        self._closing = False
        self._refreshing = False
        self._restoring = False

        self.title("设备清单 · NetOps")
        self.configure(bg=BG)
        self.minsize(1000, 620)
        self._place_window(1100, 720)
        try:
            self.transient(app.root)
        except Exception:
            pass

        self._init_vars()
        self._build_ui()
        self.var_protocol.trace_add("write", self._on_protocol_change)
        self.var_snmp_version.trace_add("write", self._on_snmp_version_change)
        self._load()

        try:
            self.protocol("WM_DELETE_WINDOW", self.close)
            self.bind("<Escape>", lambda _e: self.close())
        except Exception:
            pass

    # ---------------- layout ----------------
    def _place_window(self, width: int, height: int) -> None:
        try:
            root = self.app.root
            root.update_idletasks()
            rx = root.winfo_rootx()
            ry = root.winfo_rooty()
            rw = root.winfo_width()
            rh = root.winfo_height()
            x = rx + max(0, (rw - width) // 2)
            y = ry + max(0, (rh - height) // 2)
            self.geometry(f"{width}x{height}+{x}+{y}")
        except Exception:
            self.geometry(f"{width}x{height}")

    def _init_vars(self) -> None:
        self.var_name = tk.StringVar(self, "")
        self.var_vendor = tk.StringVar(self, "")
        self.var_host = tk.StringVar(self, "")
        self.var_port = tk.StringVar(self, "")
        self.var_protocol = tk.StringVar(self, "")
        self.var_user = tk.StringVar(self, "")
        self.var_key = tk.StringVar(self, "")
        self.var_snmp_community = tk.StringVar(self, "")
        self.var_snmp_port = tk.StringVar(self, "")
        self.var_snmp_version = tk.StringVar(self, "")
        self.var_snmp_timeout = tk.StringVar(self, "")
        self.var_snmp_retries = tk.StringVar(self, "")
        self.var_snmp_bulk_size = tk.StringVar(self, "")
        self.var_snmp_v3_user = tk.StringVar(self, "")
        self.var_snmp_v3_auth_protocol = tk.StringVar(self, "")
        self.var_snmp_v3_auth_password = tk.StringVar(self, "")
        self.var_snmp_v3_priv_protocol = tk.StringVar(self, "")
        self.var_snmp_v3_priv_password = tk.StringVar(self, "")
        self.var_snmp_v3_context = tk.StringVar(self, "")
        self.vars = {
            "name": self.var_name, "vendor": self.var_vendor, "host": self.var_host,
            "port": self.var_port, "protocol": self.var_protocol, "user": self.var_user,
            "key": self.var_key, "snmp_community": self.var_snmp_community,
            "snmp_port": self.var_snmp_port, "snmp_version": self.var_snmp_version,
            "snmp_timeout": self.var_snmp_timeout,
            "snmp_retries": self.var_snmp_retries,
            "snmp_bulk_size": self.var_snmp_bulk_size,
            "snmp_v3_user": self.var_snmp_v3_user,
            "snmp_v3_auth_protocol": self.var_snmp_v3_auth_protocol,
            "snmp_v3_auth_password": self.var_snmp_v3_auth_password,
            "snmp_v3_priv_protocol": self.var_snmp_v3_priv_protocol,
            "snmp_v3_priv_password": self.var_snmp_v3_priv_password,
            "snmp_v3_context": self.var_snmp_v3_context,
        }

    def _build_ui(self) -> None:
        head = tk.Frame(self, bg=BG)
        head.pack(side="top", fill="x", padx=22, pady=(16, 4))
        tk.Label(head, text="设备清单", font=FONT_H, bg=BG, fg=FG, anchor="w").pack(anchor="w")
        tk.Label(head, text=("维护 inventory.json：SSH 设备填写 host / user / port / key；SNMP 设备填写只读 "
                             "snmp_community / snmp_port，并按需填写 SNMP 版本、超时/重试/GETBULK 与 SNMPv3/USM 字段。"),
                 font=FONT, bg=BG, fg=MUTED, anchor="w", justify="left",
                 wraplength=1000).pack(anchor="w", pady=(2, 0))
        self.path_label = tk.Label(head, text=f"清单文件：{self.path}",
                                   font=("Microsoft YaHei UI", 9), bg=BG, fg=MUTED,
                                   anchor="w", justify="left", wraplength=1000)
        self.path_label.pack(anchor="w", pady=(2, 0))

        foot = tk.Frame(self, bg=PANEL)
        foot.pack(side="bottom", fill="x")
        inner = tk.Frame(foot, bg=PANEL)
        inner.pack(fill="x", padx=22, pady=10)
        self.lbl_status = tk.Label(inner, text="", font=FONT, bg=PANEL, fg=MUTED,
                                   anchor="w", justify="left")
        self.lbl_status.pack(side="left", fill="x", expand=True)
        self.btn_close = _btn(inner, "关闭", self.close, kind="ghost")
        self.btn_close.pack(side="right")
        self.btn_save = _btn(inner, "保存", self.save, kind="primary")
        self.btn_save.pack(side="right", padx=(0, 8))

        body = tk.Frame(self, bg=BG)
        body.pack(side="top", fill="both", expand=True, padx=22, pady=(8, 8))

        # ---- left: device list + add/delete ----
        left = tk.Frame(body, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        left.pack(side="left", fill="y", padx=(0, 10))
        self.lbl_count = tk.Label(left, text="设备（0）", font=FONT_B, bg=CARD, fg=FG, anchor="w")
        self.lbl_count.pack(fill="x", padx=12, pady=(10, 4))
        list_wrap = tk.Frame(left, bg=CARD)
        list_wrap.pack(fill="both", expand=True, padx=10, pady=(0, 6))
        self.listbox = tk.Listbox(
            list_wrap, width=42, height=20, bg=BG, fg=FG, font=FONT,
            selectbackground="#264f78", selectforeground="#ffffff",
            highlightthickness=1, highlightbackground=BORDER, highlightcolor=INFO,
            activestyle="none", exportselection=False, relief="flat",
        )
        self.listbox.pack(side="left", fill="both", expand=True)
        sb = ttk.Scrollbar(list_wrap, orient="vertical", command=self.listbox.yview)
        sb.pack(side="right", fill="y")
        self.listbox.configure(yscrollcommand=sb.set)
        self.listbox.bind("<<ListboxSelect>>", self._on_list_select)
        list_btns = tk.Frame(left, bg=CARD)
        list_btns.pack(fill="x", padx=10, pady=(0, 10))
        self.btn_add = _btn(list_btns, "新增", self.add_device, kind="info")
        self.btn_add.pack(side="left")
        self.btn_delete = _btn(list_btns, "删除选中", self.delete_selected, kind="ghost")
        self.btn_delete.pack(side="left", padx=(6, 0))

        # ---- right: scrollable form + fixed probe controls/result ----
        right = tk.Frame(body, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        right.pack(side="left", fill="both", expand=True)

        status_block = tk.Frame(right, bg=CARD)
        status_block.pack(side="bottom", fill="x")
        probe_row = tk.Frame(status_block, bg=CARD)
        probe_row.pack(fill="x", padx=16, pady=(6, 0))
        self.btn_test = _btn(probe_row, "测试连通性", self.test_connectivity, kind="info")
        self.btn_test.pack(side="left")
        tk.Label(probe_row, text="后台探测当前表单设备，不写日志/不落盘", font=FONT,
                 bg=CARD, fg=MUTED).pack(side="left", padx=(10, 0))
        self.lbl_result = tk.Label(status_block, text=PROBE_IDLE_TEXT, font=FONT, bg=CARD, fg=MUTED,
                                   anchor="w", justify="left", wraplength=560)
        self.lbl_result.pack(fill="x", padx=16, pady=(6, 10))

        scroll = ScrollFrame(right, bg=CARD)
        scroll.pack(side="top", fill="both", expand=True, padx=0, pady=(8, 0))
        self.form_scroll = scroll
        form = tk.Frame(scroll.inner, bg=CARD)
        form.pack(fill="x", padx=16, pady=(4, 8))
        form.grid_columnconfigure(1, weight=1)
        self.form = form

        def add_row(row: int, label: str, widget: tk.Widget, sticky: str = "we") -> None:
            tk.Label(form, text=label, font=FONT, bg=CARD, fg=FG, anchor="w").grid(
                row=row, column=0, sticky="w", padx=(0, 10), pady=4)
            widget.grid(row=row, column=1, sticky=sticky, pady=4)

        self.entry_name = _entry(form, self.var_name, width=40)
        add_row(0, "名称 name：", self.entry_name)
        self.cmb_vendor = ttk.Combobox(form, textvariable=self.var_vendor,
                                       values=list(VENDOR_CHOICES), state="readonly",
                                       font=FONT, width=28)
        add_row(1, "厂家 vendor：", self.cmb_vendor, sticky="w")
        self.entry_host = _entry(form, self.var_host, width=40)
        add_row(2, "主机 host：", self.entry_host)
        self.cmb_protocol = ttk.Combobox(form, textvariable=self.var_protocol,
                                         values=list(PROTOCOL_CHOICES), state="readonly",
                                         font=FONT, width=12)
        add_row(3, "协议 protocol：", self.cmb_protocol, sticky="w")
        port_wrap = tk.Frame(form, bg=CARD)
        self.entry_port = _entry(port_wrap, self.var_port, width=8)
        self.entry_port.pack(side="left")
        tk.Label(port_wrap, text="（SSH 端口，默认 22）", font=FONT, bg=CARD,
                 fg=MUTED).pack(side="left", padx=(8, 0))
        add_row(4, "端口 port：", port_wrap, sticky="w")
        self.entry_user = _entry(form, self.var_user, width=40)
        add_row(5, "用户 user：", self.entry_user)
        key_wrap = tk.Frame(form, bg=CARD)
        self.entry_key = _entry(key_wrap, self.var_key, width=34)
        self.entry_key.pack(side="left", fill="x", expand=True)
        self.btn_browse_key = _btn(key_wrap, "浏览…", self.browse_key, kind="ghost")
        self.btn_browse_key.pack(side="left", padx=(6, 0))
        add_row(6, "SSH 私钥 key：", key_wrap)

        # ---- SNMP section (only shown/enabled when protocol=snmp) ----
        self.snmp_section = tk.Frame(form, bg=CARD)
        self.snmp_section.grid(row=7, column=0, columnspan=2, sticky="we", pady=(8, 0))
        tk.Label(self.snmp_section, text="SNMP 设置（protocol=snmp 时生效）", font=FONT_B,
                 bg=CARD, fg=FG, anchor="w").pack(fill="x", pady=(0, 2))
        snmp_grid = tk.Frame(self.snmp_section, bg=CARD)
        snmp_grid.pack(fill="x")
        snmp_grid.grid_columnconfigure(1, weight=1)
        self.snmp_grid = snmp_grid

        def add_snmp_row(row: int, label: str, widget: tk.Widget, sticky: str = "w",
                         parent: tk.Frame | None = None) -> None:
            target = parent if parent is not None else snmp_grid
            tk.Label(target, text=label, font=FONT, bg=CARD, fg=FG, anchor="w").grid(
                row=row, column=0, sticky="w", padx=(0, 10), pady=3)
            widget.grid(row=row, column=1, sticky=sticky, pady=3)

        self.entry_snmp_community = _entry(snmp_grid, self.var_snmp_community, width=40)
        self.entry_snmp_community.configure(show="*")
        add_snmp_row(0, "SNMP community：", self.entry_snmp_community, sticky="we")
        self.entry_snmp_port = _entry(snmp_grid, self.var_snmp_port, width=8)
        add_snmp_row(1, "SNMP 端口 snmp_port：", self.entry_snmp_port)

        ver_wrap = tk.Frame(snmp_grid, bg=CARD)
        self.cmb_snmp_version = ttk.Combobox(ver_wrap, textvariable=self.var_snmp_version,
                                             values=list(SNMP_VERSION_OPTIONS),
                                             state="readonly", font=FONT, width=8)
        self.cmb_snmp_version.pack(side="left")
        tk.Label(ver_wrap, text="（留空 = 默认 2c）", font=FONT, bg=CARD,
                 fg=MUTED).pack(side="left", padx=(8, 0))
        add_snmp_row(2, "SNMP 版本 snmp_version：", ver_wrap)

        to_wrap = tk.Frame(snmp_grid, bg=CARD)
        self.entry_snmp_timeout = _entry(to_wrap, self.var_snmp_timeout, width=8)
        self.entry_snmp_timeout.pack(side="left")
        tk.Label(to_wrap, text="秒（正数，留空 = 默认 2.0）", font=FONT, bg=CARD,
                 fg=MUTED).pack(side="left", padx=(8, 0))
        add_snmp_row(3, "超时 snmp_timeout：", to_wrap)

        retries_wrap = tk.Frame(snmp_grid, bg=CARD)
        self.entry_snmp_retries = _entry(retries_wrap, self.var_snmp_retries, width=8)
        self.entry_snmp_retries.pack(side="left")
        tk.Label(retries_wrap, text="（非负整数，留空 = 默认 1）", font=FONT, bg=CARD,
                 fg=MUTED).pack(side="left", padx=(8, 0))
        add_snmp_row(4, "重试 snmp_retries：", retries_wrap)

        bulk_wrap = tk.Frame(snmp_grid, bg=CARD)
        self.entry_snmp_bulk_size = _entry(bulk_wrap, self.var_snmp_bulk_size, width=8)
        self.entry_snmp_bulk_size.pack(side="left")
        tk.Label(bulk_wrap, text="（非负整数，留空 = 默认 16；0 = 仅 GETNEXT）", font=FONT,
                 bg=CARD, fg=MUTED).pack(side="left", padx=(8, 0))
        add_snmp_row(5, "GETBULK snmp_bulk_size：", bulk_wrap)

        # ---- SNMPv3 / USM subsection (enabled only when snmp_version=3) ----
        self.snmp_v3_frame = tk.Frame(self.snmp_section, bg=CARD)
        self.snmp_v3_frame.pack(fill="x", pady=(6, 0))
        tk.Label(self.snmp_v3_frame, text="SNMPv3 / USM（snmp_version=3 时生效）", font=FONT_B,
                 bg=CARD, fg=FG, anchor="w").pack(fill="x", pady=(0, 2))
        v3_grid = tk.Frame(self.snmp_v3_frame, bg=CARD)
        v3_grid.pack(fill="x")
        v3_grid.grid_columnconfigure(1, weight=1)
        self.snmp_v3_grid = v3_grid

        v3_row = 0
        self.entry_snmp_v3_user = _entry(v3_grid, self.var_snmp_v3_user, width=30)
        add_snmp_row(v3_row, "SNMPv3 用户 snmp_v3_user：", self.entry_snmp_v3_user, parent=v3_grid)
        v3_row += 1
        self.entry_snmp_v3_context = _entry(v3_grid, self.var_snmp_v3_context, width=30)
        add_snmp_row(v3_row, "上下文 snmp_v3_context：", self.entry_snmp_v3_context, parent=v3_grid)
        v3_row += 1
        self.cmb_snmp_v3_auth_protocol = ttk.Combobox(
            v3_grid, textvariable=self.var_snmp_v3_auth_protocol,
            values=list(SNMP_V3_AUTH_OPTIONS), state="readonly", font=FONT, width=12)
        add_snmp_row(v3_row, "认证协议 snmp_v3_auth_protocol：",
                     self.cmb_snmp_v3_auth_protocol, parent=v3_grid)
        v3_row += 1
        self.entry_snmp_v3_auth_password = _entry(v3_grid, self.var_snmp_v3_auth_password, width=30)
        self.entry_snmp_v3_auth_password.configure(show="*")
        add_snmp_row(v3_row, "认证密码 snmp_v3_auth_password：",
                     self.entry_snmp_v3_auth_password, sticky="we", parent=v3_grid)
        v3_row += 1
        self.cmb_snmp_v3_priv_protocol = ttk.Combobox(
            v3_grid, textvariable=self.var_snmp_v3_priv_protocol,
            values=list(SNMP_V3_PRIV_OPTIONS), state="readonly", font=FONT, width=12)
        add_snmp_row(v3_row, "隐私协议 snmp_v3_priv_protocol：",
                     self.cmb_snmp_v3_priv_protocol, parent=v3_grid)
        v3_row += 1
        self.entry_snmp_v3_priv_password = _entry(v3_grid, self.var_snmp_v3_priv_password, width=30)
        self.entry_snmp_v3_priv_password.configure(show="*")
        add_snmp_row(v3_row, "隐私密码 snmp_v3_priv_password：",
                     self.entry_snmp_v3_priv_password, sticky="we", parent=v3_grid)

        tk.Label(self.snmp_v3_frame, text=(
            "认证协议非 none 需填 snmp_v3_auth_password；隐私协议非 none 需同时启用认证并填 "
            "snmp_v3_priv_password。缺失可先保存（不阻塞），测试连通性/在线采集会按采集端 "
            "SnmpV3Config 规则报错。协议名与采集端一致（sha=sha1、aes=aes128、des=CBC-DES）。"),
            font=("Microsoft YaHei UI", 9), bg=CARD, fg=MUTED, anchor="w",
            justify="left", wraplength=560).pack(fill="x", pady=(4, 0))

        tk.Label(self.snmp_section, text=(
            "提示：community 与 v3 密码以掩码显示；留空 = 不写入（采集端默认：version 2c、"
            "timeout 2.0、retries 1、bulk_size 16、v3 协议 none）。v1/v2c 需要 community，"
            "v3 不需要 community。"),
            font=("Microsoft YaHei UI", 9), bg=CARD, fg=MUTED, anchor="w",
            justify="left", wraplength=560).pack(fill="x", pady=(6, 2))

        self._sync_snmp_ui()

    # ---------------- SNMP section state ----------------
    def _on_protocol_change(self, *_args) -> None:
        self._sync_snmp_ui()

    def _on_snmp_version_change(self, *_args) -> None:
        self._sync_snmp_ui()

    def _sync_snmp_ui(self) -> None:
        """Show the SNMP section for protocol=snmp; enable v3 fields for version=3."""
        try:
            is_snmp = self.var_protocol.get().strip().lower() == "snmp"
            if is_snmp:
                self.snmp_section.grid()
            else:
                self.snmp_section.grid_remove()
            v3_active = is_snmp and _canonical_snmp_version(self.var_snmp_version.get()) == "3"
            entry_state = "normal" if v3_active else "disabled"
            for widget in (self.entry_snmp_v3_user, self.entry_snmp_v3_context,
                           self.entry_snmp_v3_auth_password,
                           self.entry_snmp_v3_priv_password):
                widget.configure(state=entry_state)
            combo_state = "readonly" if v3_active else "disabled"
            self.cmb_snmp_v3_auth_protocol.configure(state=combo_state)
            self.cmb_snmp_v3_priv_protocol.configure(state=combo_state)
        except tk.TclError:
            pass

    # ---------------- load / list / form ----------------
    def _load(self) -> None:
        try:
            top_extra, devices = load_inventory_document(self.path)
        except InventoryValidationError as exc:
            self._load_error = str(exc)
            self._top_extra = {}
            self.devices = []
            self._set_status(f"读取失败：{exc}", BAD_COLOR)
            self._show_info(
                "设备清单读取失败",
                f"{exc}\n\n为避免覆盖原文件，本次不会写回磁盘；请先修复或备份该文件后重新打开。")
        else:
            self._top_extra = top_extra
            self.devices = devices
            if self.path.exists():
                self._set_status(f"已加载 {len(self.devices)} 台设备：{self.path}")
            else:
                self._set_status(f"未找到设备清单（尚无文件）：{self.path}；可点击「新增」创建并保存。")
        self._refresh_list()
        if self.devices:
            self.select_device(0)
        else:
            self._clear_form()
            try:
                self.listbox.selection_clear(0, "end")
            except Exception:
                pass

    def _refresh_list(self) -> None:
        self._refreshing = True
        try:
            self.listbox.delete(0, "end")
            for i, dev in enumerate(self.devices):
                self.listbox.insert("end", _list_label(dev, i))
            try:
                self.lbl_count.configure(text=f"设备（{len(self.devices)}）")
            except tk.TclError:
                pass
            if self._current_index is not None and 0 <= self._current_index < len(self.devices):
                self.listbox.selection_set(self._current_index)
                self.listbox.activate(self._current_index)
                self.listbox.see(self._current_index)
        finally:
            self._refreshing = False

    def _load_form(self, index: int) -> None:
        dev = self.devices[index]
        self.var_name.set(_text(dev.get("name")))
        self.var_vendor.set(_text(dev.get("vendor")))
        self.var_host.set(_text(dev.get("host")))
        self.var_protocol.set(_protocol_of(dev))
        port = dev.get("port")
        self.var_port.set("" if port in (None, "") else _text(port))
        self.var_user.set(_text(dev.get("user")))
        self.var_key.set(_text(dev.get("key")))
        self.var_snmp_community.set(_text(dev.get("snmp_community")))
        snmp_port = dev.get("snmp_port")
        self.var_snmp_port.set("" if snmp_port in (None, "") else _text(snmp_port))
        self.var_snmp_version.set(_snmp_version_of(dev))
        for field in ("snmp_timeout", "snmp_retries", "snmp_bulk_size"):
            value = dev.get(field)
            self.vars[field].set("" if value in (None, "") else _text(value))
        self.var_snmp_v3_user.set(_text(dev.get("snmp_v3_user")))
        self.var_snmp_v3_auth_protocol.set(
            _v3_protocol_display(dev.get("snmp_v3_auth_protocol"), "snmp_v3_auth_protocol"))
        self.var_snmp_v3_auth_password.set(_text(dev.get("snmp_v3_auth_password")))
        self.var_snmp_v3_priv_protocol.set(
            _v3_protocol_display(dev.get("snmp_v3_priv_protocol"), "snmp_v3_priv_protocol"))
        self.var_snmp_v3_priv_password.set(_text(dev.get("snmp_v3_priv_password")))
        self.var_snmp_v3_context.set(_text(dev.get("snmp_v3_context")))
        self._sync_snmp_ui()

    def _clear_form(self) -> None:
        self._cancel_probe_ui()
        self._current_index = None
        for var in self.vars.values():
            var.set("")
        self._sync_snmp_ui()
        self._reset_probe_label()

    def _cancel_probe_ui(self) -> None:
        """Invalidate a running probe/result when the selection changes."""
        if self._probe_busy:
            self._probe_seq += 1
            self._probe_busy = False
            try:
                self.btn_test.configure(state="normal")
            except Exception:
                pass

    def select_device(self, index: Any) -> int | None:
        """Select the device at ``index`` (loads its fields into the form)."""
        try:
            index = int(index)
        except (TypeError, ValueError):
            return None
        if not (0 <= index < len(self.devices)):
            return None
        self._cancel_probe_ui()  # invalidate a probe targeting the previous device
        self._current_index = index
        self._restoring = True
        try:
            self.listbox.selection_clear(0, "end")
            self.listbox.selection_set(index)
            self.listbox.activate(index)
            self.listbox.see(index)
        except Exception:
            pass
        finally:
            self._restoring = False
        self._load_form(index)
        self._reset_probe_label()
        return index

    def _restore_selection(self) -> None:
        self._restoring = True
        try:
            self.listbox.selection_clear(0, "end")
            if (self._current_index is not None
                    and 0 <= self._current_index < len(self.devices)):
                self.listbox.selection_set(self._current_index)
                self.listbox.activate(self._current_index)
        except Exception:
            pass
        finally:
            self._restoring = False

    def _on_list_select(self, _event=None) -> None:
        if self._refreshing or self._restoring:
            return
        sel = self.listbox.curselection()
        if not sel:
            return
        index = int(sel[0])
        if index == self._current_index:
            return
        if self._current_index is not None and not self._commit_form():
            self._restore_selection()
            return
        self.select_device(index)

    # ---------------- form <-> data ----------------
    def _form_entry(self) -> dict[str, Any]:
        idx = self._current_index
        base = (self.devices[idx] if idx is not None and 0 <= idx < len(self.devices)
                else {})
        raw = copy.deepcopy(base)
        for field in FORM_FIELDS:
            raw[field] = self.vars[field].get()
        return normalize_device_entry(raw, idx)

    def _commit_form(self) -> bool:
        idx = self._current_index
        if idx is None or not (0 <= idx < len(self.devices)):
            return True
        try:
            entry = self._form_entry()
        except InventoryValidationError as exc:
            self.last_error = str(exc)
            self._show_info("设备清单校验失败", str(exc))
            return False
        self.devices[idx] = entry
        self._dirty = True
        self._refresh_list()
        return True

    # ---------------- actions ----------------
    def add_device(self) -> int | None:
        """Append a new empty SSH device, select it and focus the host field."""
        if self._load_error:
            self._show_info("无法编辑设备清单",
                            "当前设备清单读取失败，无法新增设备。请先修复或备份原文件后重新打开。")
            return None
        if self._current_index is not None and not self._commit_form():
            return None
        self.devices.append({"name": "", "vendor": "generic", "host": "",
                             "port": 22, "protocol": "ssh"})
        self._dirty = True
        self._refresh_list()
        index = len(self.devices) - 1
        self.select_device(index)
        try:
            self.entry_host.focus_set()
        except Exception:
            pass
        self._set_status("已新增一台设备：请填写 host 等字段后点击「保存」。")
        return index

    def delete_selected(self) -> int | None:
        """Remove the selected device from the in-memory list (save writes it)."""
        if self._load_error:
            self._show_info("无法编辑设备清单",
                            "当前设备清单读取失败，无法删除设备。请先修复或备份原文件后重新打开。")
            return None
        sel = self.listbox.curselection()
        index = int(sel[0]) if sel else self._current_index
        if index is None or not (0 <= index < len(self.devices)):
            self._show_info("删除设备", "请先在左侧列表中选择要删除的设备。")
            return None
        removed = self.devices.pop(index)
        removed_label = _list_label(removed, index)
        self._dirty = True
        self._cancel_probe_ui()
        self._current_index = None
        self._reset_probe_label()
        self._refresh_list()
        if self.devices:
            self.select_device(min(index, len(self.devices) - 1))
        else:
            self._clear_form()
            try:
                self.listbox.selection_clear(0, "end")
            except Exception:
                pass
        self._set_status(f"已从列表删除「{removed_label}」；点击「保存」后写入文件。")
        return index

    def browse_key(self):
        """Pick an SSH private key file into the key field."""
        try:
            kwargs: dict[str, Any] = {
                "parent": self, "title": "选择 SSH 私钥文件",
                "filetypes": [("私钥文件", "id_* *.pem *.key"), ("所有文件", "*.*")],
            }
            current = self.var_key.get().strip()
            if current:
                parent = Path(current).expanduser().parent
                if parent.exists():
                    kwargs["initialdir"] = str(parent)
            path = filedialog.askopenfilename(**kwargs)
        except Exception as exc:  # noqa: BLE001
            self._show_info("选择私钥失败", f"{type(exc).__name__}: {exc}")
            return None
        if path:
            self.var_key.set(str(path))
            self._dirty = True
        return path

    def save(self) -> bool:
        """Validate every device, then write inventory.json; returns True on success."""
        if self._load_error:
            self._show_info(
                "无法保存设备清单",
                f"读取设备清单失败，未保存任何修改：{self._load_error}\n"
                "请先修复或备份原文件后重新打开。")
            return False
        if self._current_index is not None and not self._commit_form():
            return False
        normalized: list[dict[str, Any]] = []
        for i, dev in enumerate(self.devices):
            try:
                normalized.append(normalize_device_entry(dev, i))
            except InventoryValidationError as exc:
                self.last_error = str(exc)
                self.select_device(i)
                self._show_info("设备清单校验失败", str(exc))
                return False
        self.devices = normalized
        payload = dict(self._top_extra)
        payload["devices"] = self.devices
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            text = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
            self.path.write_text(text, encoding="utf-8")
        except Exception as exc:  # noqa: BLE001
            self.last_error = f"写入失败：{self.path}：{type(exc).__name__}: {exc}"
            self._show_info("保存设备清单失败", self.last_error)
            return False
        self._dirty = False
        self._refresh_list()
        # Re-load the form from the normalised entry (canonical versions/ports,
        # dropped v3 fields when version != 3, etc.) so UI and JSON agree.
        if self._current_index is not None and 0 <= self._current_index < len(self.devices):
            self._load_form(self._current_index)
        self._set_status(f"已保存 {len(self.devices)} 台设备：{self.path}", OK_COLOR)
        try:
            if hasattr(self.app, "status_lbl"):
                self.app.status_lbl.configure(
                    text=f"设备清单已保存：{len(self.devices)} 台设备 → {self.path}")
        except Exception:
            pass
        return True

    # ---------------- connectivity probe ----------------
    def test_connectivity(self) -> bool:
        """Start a background probe of the current form device; never blocks the UI."""
        if self._probe_busy:
            return False
        if self._load_error:
            self._show_info("无法测试连通性",
                            "当前设备清单读取失败，无法测试。请先修复或备份原文件后重新打开。")
            return False
        if self._current_index is None or not (0 <= self._current_index < len(self.devices)):
            self._show_info("测试连通性", "请先在左侧列表中新增或选择一台设备。")
            return False
        if not self._commit_form():
            return False
        index = self._current_index
        device = copy.deepcopy(self.devices[index])
        kind = str(device.get("protocol") or "ssh")
        self.last_probe_result = None
        self._probe_busy = True
        self._probe_seq += 1
        seq = self._probe_seq
        try:
            self.btn_test.configure(state="disabled")
        except Exception:
            pass
        self._set_result(f"正在测试连通性（{kind.upper()}）…", INFO)
        cfg = self.app.cfg

        def worker() -> None:
            try:
                res = probe_device(device, cfg)
            except Exception as exc:  # noqa: BLE001 - never let the worker die silently
                res = {"ok": False, "kind": kind,
                       "detail": f"{type(exc).__name__}: {exc}", "elapsed_ms": 0}
            try:
                self._probe_queue.put((seq, res))
            except Exception:
                pass

        try:
            thread = threading.Thread(target=worker, name="netops-inventory-probe", daemon=True)
            thread.start()
        except Exception as exc:  # noqa: BLE001
            self._probe_busy = False
            try:
                self.btn_test.configure(state="normal")
            except Exception:
                pass
            self._finish_probe({"ok": False, "kind": kind, "elapsed_ms": 0,
                                "detail": f"无法启动探测线程：{type(exc).__name__}: {exc}"})
            return False
        self._schedule_probe_poll()
        return True

    def _schedule_probe_poll(self) -> None:
        if self._closing:
            return
        try:
            self._probe_after_id = self.app.root.after(40, self._poll_probe)
        except Exception:
            self._probe_after_id = None

    def _poll_probe(self) -> None:
        """Tk main-thread poller: drain the probe result queue into the label."""
        self._probe_after_id = None
        if self._closing:
            return
        try:
            if not self.winfo_exists():
                return
        except Exception:
            return
        while True:
            try:
                seq, res = self._probe_queue.get_nowait()
            except queue.Empty:
                break
            except Exception:  # noqa: BLE001
                break
            if seq == self._probe_seq:
                self._finish_probe(res)
        if self._probe_busy and not self._closing:
            self._schedule_probe_poll()

    def _finish_probe(self, res: Any) -> None:
        self._probe_busy = False
        try:
            self.btn_test.configure(state="normal")
        except Exception:
            pass
        if not isinstance(res, dict):
            res = {"ok": False, "kind": "ssh", "detail": str(res), "elapsed_ms": 0}
        ok = bool(res.get("ok"))
        kind = str(res.get("kind") or "ssh").upper()
        detail = str(res.get("detail") or "")
        try:
            elapsed = int(res.get("elapsed_ms") or 0)
        except (TypeError, ValueError):
            elapsed = 0
        self.last_probe_result = dict(res)
        text = f"{'成功' if ok else '失败'}（{kind}，{elapsed} ms）：{detail}"
        self._set_result(text, OK_COLOR if ok else BAD_COLOR)
        self._set_status(f"连通性测试{'成功' if ok else '失败'}：{detail}",
                         OK_COLOR if ok else BAD_COLOR)

    def _reset_probe_label(self) -> None:
        self.last_probe_result = None
        self._set_result(PROBE_IDLE_TEXT, MUTED)

    # ---------------- misc helpers ----------------
    def _set_result(self, text: str, color: str = MUTED) -> None:
        try:
            self.lbl_result.configure(text=text, fg=color)
        except tk.TclError:
            pass

    def _set_status(self, text: str, color: str = MUTED) -> None:
        try:
            self.lbl_status.configure(text=text, fg=color)
        except tk.TclError:
            pass

    def _show_info(self, title: str, message: str) -> None:
        try:
            messagebox.showinfo(title, message, parent=self)
        except Exception:
            pass

    def close(self) -> None:
        """Close the dialog (the caller may discard unsaved edits)."""
        self.destroy()

    def destroy(self) -> None:
        self._closing = True
        after_id = getattr(self, "_probe_after_id", None)
        self._probe_after_id = None
        if after_id is not None:
            try:
                self.app.root.after_cancel(after_id)
            except Exception:
                pass
        if getattr(self.app, "_inventory_dialog", None) is self:
            try:
                self.app._inventory_dialog = None
            except Exception:
                pass
        try:
            tk.Toplevel.destroy(self)
        except Exception:
            pass


def open_inventory_dialog(app) -> InventoryDialog | None:
    """Open (or focus the existing) inventory editor Toplevel for ``app``."""
    existing = getattr(app, "_inventory_dialog", None)
    try:
        if existing is not None and existing.winfo_exists():
            existing.deiconify()
            existing.lift()
            try:
                existing.focus_set()
            except Exception:
                pass
            return existing
    except Exception:
        pass
    try:
        win = InventoryDialog(app)
    except Exception as exc:  # noqa: BLE001
        try:
            messagebox.showinfo("无法打开设备清单",
                                f"{type(exc).__name__}: {exc}",
                                parent=getattr(app, "root", None))
        except Exception:
            pass
        return None
    try:
        app._inventory_dialog = win
    except Exception:
        pass
    return win


__all__ = [
    "InventoryDialog",
    "InventoryValidationError",
    "VENDOR_CHOICES",
    "PROTOCOL_CHOICES",
    "SNMP_VERSION_CHOICES",
    "SNMP_VERSION_OPTIONS",
    "SNMP_V3_AUTH_CHOICES",
    "SNMP_V3_PRIV_CHOICES",
    "SNMP_V3_FIELDS",
    "SNMP_ADVANCED_FIELDS",
    "FORM_FIELDS",
    "load_inventory_document",
    "normalize_device_entry",
    "open_inventory_dialog",
    "probe_device",
]
