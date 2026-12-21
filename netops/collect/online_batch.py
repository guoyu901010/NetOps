"""Online batch collection: inventory -> concurrent per-device diagnosis.

Each inventory entry is collected independently (SSH or SNMP, chosen from the
entry's fields) inside a bounded ``ThreadPoolExecutor``. A failure on one
device becomes an item with ``ok=False`` and never aborts the batch.

This module is read-only: it never writes incidents or the audit log.
"""
from __future__ import annotations

import copy
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Iterable

from .. import audit as _audit
from ..config import load_config, resolve_path
from ..device import analysis as dev_analysis

SCHEMA = "netops.online-batch.v1"
FAILED_DIAGNOSIS = "采集失败"
DEFAULT_INVENTORY = "netops/inventory.json"
_SNMP_HINTS = {"snmp", "snmpv1", "snmpv2c"}


# ---------------------------------------------------------------------------
# Lazy default implementations.
#
# They are module-level attributes so callers/tests can patch them, while the
# real imports happen only when a device is actually processed. That keeps
# importing this module safe even if the optional SNMP collector is missing.
# ---------------------------------------------------------------------------

def collect_snmp(device_conf: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
    """Default SNMP collector: lazily imported from :mod:`.snmp`."""
    from .snmp import collect_snmp as _collect_snmp
    return _collect_snmp(device_conf, cfg)


def collect_online(device_conf: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
    """Default SSH collector: lazily imported from :mod:`.device`."""
    from .device import collect_online as _collect_online
    return _collect_online(device_conf, cfg)


def decide(evidence: dict[str, Any], table_path: Any = None) -> dict[str, Any]:
    """Default decision engine (lazy import from :mod:`netops.decide.engine`)."""
    from ..decide.engine import decide as _decide
    return _decide(evidence, table_path=table_path)


# ---------------------------------------------------------------------------
# Inventory loading
# ---------------------------------------------------------------------------

def _resolve_inventory_path(cfg: dict[str, Any] | None,
                            inventory_path: str | Path | None) -> Path:
    """Return the inventory path: explicit argument > cfg paths.inventory > default."""
    if inventory_path is not None and str(inventory_path).strip():
        return resolve_path(inventory_path)
    if isinstance(cfg, dict):
        paths = cfg.get("paths")
        if isinstance(paths, dict):
            inv = paths.get("inventory")
            if inv:
                return resolve_path(inv)
    return resolve_path(DEFAULT_INVENTORY)


def _normalize_device(raw: dict[str, Any], index: int) -> dict[str, Any]:
    """Deep-copy one device entry; ensure str ``host`` and a fallback ``name``."""
    dev = copy.deepcopy(raw)
    raw_host = dev.get("host")
    host = "" if raw_host is None else str(raw_host)
    dev["host"] = host
    raw_name = dev.get("name")
    name = "" if raw_name is None else str(raw_name)
    if not name.strip():
        name = host if host.strip() else f"device-{index + 1}"
    dev["name"] = name
    return dev


def _normalize_devices(devices: Iterable[Any] | None) -> list[dict[str, Any]]:
    """Copy the device list; malformed entries are kept as per-device failures."""
    out: list[dict[str, Any]] = []
    for i, raw in enumerate(devices or []):
        if isinstance(raw, dict):
            out.append(_normalize_device(raw, i))
        else:
            # Never abort the whole batch because one entry is not an object;
            # the worker turns this marker into a normal failure item.
            out.append({"__invalid_entry__": True, "name": f"device-{i + 1}", "host": ""})
    return out


def load_inventory(cfg: dict[str, Any] | None = None,
                   inventory_path: str | Path | None = None) -> list[dict[str, Any]]:
    """Load the device inventory JSON and return normalized device dict copies.

    Accepted shapes: ``{"devices": [...]}``, a single device object, or a
    top-level array of device objects. Missing file -> ``FileNotFoundError``;
    empty/invalid content or shape -> ``ValueError`` (Chinese message).
    """
    path = _resolve_inventory_path(cfg, inventory_path)
    if not path.exists():
        raise FileNotFoundError(
            f"未找到设备清单：{path}（请复制 netops/inventory.example.json 为 inventory.json 并填写设备）"
        )
    if not path.is_file():
        raise ValueError(f"设备清单路径不是文件：{path}")
    try:
        raw = path.read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        raise FileNotFoundError(f"未找到设备清单：{path}") from None
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"设备清单读取失败：{path}：{exc}") from None
    if not raw.strip():
        raise ValueError(f"设备清单为空：{path}")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"设备清单不是有效的 JSON：{path}：{exc}") from None

    if isinstance(data, dict):
        if "devices" in data:
            entries = data.get("devices")
            if not isinstance(entries, list):
                raise ValueError(f"设备清单格式错误：devices 必须是数组（{path}）")
        else:
            # A single device object; a dict with only comment/meta keys is empty.
            meaningful = [k for k in data if not str(k).startswith("_")]
            entries = [data] if meaningful else []
    elif isinstance(data, list):
        entries = data
    else:
        raise ValueError(f"设备清单格式错误：顶层必须是对象或设备数组（{path}）")
    if not entries:
        raise ValueError(f"设备清单为空：{path}（没有任何设备）")
    for i, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise ValueError(f"设备清单格式错误：第 {i + 1} 项必须是对象（{path}）")
    return [_normalize_device(entry, i) for i, entry in enumerate(entries)]


# ---------------------------------------------------------------------------
# Collector selection / per-device helpers
# ---------------------------------------------------------------------------

def _collector_hint(device_conf: dict[str, Any]) -> str:
    """Return ``snmp`` or ``ssh`` based on the inventory entry fields."""
    hint = str(device_conf.get("collector") or device_conf.get("protocol") or "").strip().lower()
    hint = hint.replace("_", "").replace("-", "").replace(" ", "")
    if hint in _SNMP_HINTS or hint in {"snmp2c", "v2c"}:
        return "snmp"
    if hint in {"ssh", "openssh"}:
        # An explicit SSH entry wins even if it carries a stray community.
        return "ssh"
    if device_conf.get("snmp") is True:
        return "snmp"
    if device_conf.get("snmp_community") and not device_conf.get("user"):
        return "snmp"
    return "ssh"


def _dispatch_collect(device_conf: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
    """Default ``collect_fn``: choose SNMP or SSH for one device."""
    if _collector_hint(device_conf) == "snmp":
        return collect_snmp(device_conf, cfg)
    return collect_online(device_conf, cfg)


def _port_for(device_conf: dict[str, Any], collector: str) -> Any:
    if collector == "snmp":
        raw = device_conf.get("snmp_port")
        if raw in (None, ""):
            raw = device_conf.get("port")
        default: Any = 161
    else:
        raw = device_conf.get("port")
        default = 22
    if raw in (None, ""):
        return default
    try:
        return int(raw)
    except (TypeError, ValueError):
        return raw


def _failure_item(device_conf: dict[str, Any], exc: Exception) -> dict[str, Any]:
    name = str(device_conf.get("name") or "")
    host = str(device_conf.get("host") or "")
    label = name or host
    err = f"{type(exc).__name__}: {exc}"
    vendor = device_conf.get("vendor")
    return {
        "file": label,
        "name": name,
        "host": host,
        "device": label,
        "vendor": vendor,
        "vendor_label": device_conf.get("vendor_label") or vendor,
        "ok": False,
        "error": err,
        "diagnosis": FAILED_DIAGNOSIS,
        "confidence": "",
        "action": None,
        "advice": [],
        "summary": f"采集失败：{err}",
        "problems": [{"severity": "error", "item": "采集失败", "detail": err}],
        "compliance": [],
        "overview": {},
        "decision": None,
        "evidence": None,
    }


def _run_one(device_conf: dict[str, Any], base_cfg: dict[str, Any], *,
             timeout_s: float | None, collect_fn: Any, decide_fn: Any,
             table_path: Any) -> dict[str, Any]:
    """Collect + decide + summarize one device; any exception -> failure item."""
    try:
        if "__invalid_entry__" in device_conf:
            raise ValueError("设备清单项必须是对象")
        local_cfg = copy.deepcopy(base_cfg)
        if timeout_s is not None:
            dev_section = local_cfg.get("device")
            if not isinstance(dev_section, dict):
                dev_section = {}
                local_cfg["device"] = dev_section
            dev_section["ssh_timeout_s"] = timeout_s
            dev_section["snmp_timeout"] = timeout_s
        name = str(device_conf.get("name") or "")
        host = str(device_conf.get("host") or "")
        kind = _collector_hint(device_conf)
        ev = collect_fn(device_conf, local_cfg)
        decision = decide_fn(ev, table_path=table_path)
        meta = ev.get("meta") if isinstance(ev, dict) else None
        if not isinstance(meta, dict):
            meta = {}
        meta_collector = str(meta.get("collector") or "").strip().lower()
        collector = "snmp" if (kind == "snmp" or meta_collector == "snmp") else "ssh"
        return {
            "file": name or host,
            "name": name,
            "host": host,
            "port": _port_for(device_conf, collector),
            "ok": True,
            "collector": collector,
            "device": meta.get("device") or name,
            "vendor": meta.get("vendor"),
            "vendor_label": meta.get("vendor_label"),
            "diagnosis": decision.get("diagnosis"),
            "confidence": decision.get("confidence"),
            "action": decision.get("action"),
            "advice": decision.get("advice") or [],
            "summary": dev_analysis.config_summary(ev, decision),
            "problems": dev_analysis.config_problems(ev, decision),
            "compliance": dev_analysis.config_compliance(ev),
            "overview": dict(dev_analysis.config_overview(ev)),
            "decision": decision,
            "evidence": ev,
        }
    except Exception as exc:  # per-device isolation: never abort the batch
        return _failure_item(device_conf, exc)


def collect_online_many(devices: Iterable[dict[str, Any]] | None,
                        cfg: dict[str, Any] | None, *,
                        workers: int = 4,
                        timeout_s: float | None = None,
                        collect_fn: Any = None,
                        decide_fn: Any = None,
                        table_path: Any = None) -> dict[str, Any]:
    """Collect + diagnose every inventory device concurrently (input order kept).

    ``collect_fn(device_conf, cfg)`` defaults to a dispatcher that uses the SNMP
    collector when the entry says so (protocol/collector = snmp/snmpv1/snmpv2c,
    or ``snmp_community`` without ``user``) and SSH otherwise. ``decide_fn``
    defaults to :func:`netops.decide.engine.decide`. Each task gets its own
    deep copy of ``cfg``; when ``timeout_s`` is given, both ``device.ssh_timeout_s``
    and ``device.snmp_timeout`` are overridden in that copy only.
    """
    base_cfg: dict[str, Any] = cfg if isinstance(cfg, dict) else load_config()
    normalized = _normalize_devices(devices)
    total_devices = len(normalized)
    if table_path is None:
        paths = base_cfg.get("paths")
        configured = paths.get("action_codes") if isinstance(paths, dict) else None
        table_path = resolve_path(configured or "netops/action_codes.json")
    chosen_collect = collect_fn if collect_fn is not None else _dispatch_collect
    chosen_decide = decide_fn if decide_fn is not None else decide

    items: list[dict[str, Any]] = []
    if total_devices:
        try:
            wanted = int(workers)
        except (TypeError, ValueError):
            wanted = 1
        max_workers = min(max(1, wanted), max(1, total_devices))
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = [
                pool.submit(
                    _run_one, dev, base_cfg, timeout_s=timeout_s,
                    collect_fn=chosen_collect, decide_fn=chosen_decide,
                    table_path=table_path,
                )
                for dev in normalized
            ]
            # Iterating the futures in submission order preserves input order.
            items = [fut.result() for fut in futures]

    by_diagnosis: dict[str, int] = {}
    ok = failed = healthy = 0
    for item in items:
        if item.get("ok"):
            ok += 1
        else:
            failed += 1
        diag = item.get("diagnosis")
        key = str(diag) if diag not in (None, "") else "未知"
        by_diagnosis[key] = by_diagnosis.get(key, 0) + 1
        if key == "正常":
            healthy += 1
    total = len(items)
    return {
        "schema": SCHEMA,
        "ts": _audit.now_iso(),
        "inventory": "",
        "summary": {
            "total": total,
            "ok": ok,
            "failed": failed,
            "healthy": healthy,
            "faults": total - healthy,
            "by_diagnosis": by_diagnosis,
        },
        "items": items,
    }


def analyze_inventory(cfg: dict[str, Any] | None,
                      inventory_path: str | Path | None = None, *,
                      workers: int = 4,
                      timeout_s: float | None = None,
                      table_path: Any = None,
                      collect_fn: Any = None,
                      decide_fn: Any = None) -> dict[str, Any]:
    """Load the inventory and run the concurrent online batch (read-only).

    The returned dict is a ``netops.online-batch.v1`` result whose
    ``inventory`` field is the resolved inventory path string. No incidents or
    audit records are written.
    """
    base_cfg: dict[str, Any] = cfg if isinstance(cfg, dict) else load_config()
    path = _resolve_inventory_path(base_cfg, inventory_path)
    devices = load_inventory(base_cfg, path)
    res = collect_online_many(
        devices, base_cfg, workers=workers, timeout_s=timeout_s,
        collect_fn=collect_fn, decide_fn=decide_fn, table_path=table_path,
    )
    res["inventory"] = str(path)
    return res


__all__ = [
    "SCHEMA",
    "load_inventory",
    "collect_online_many",
    "analyze_inventory",
]

