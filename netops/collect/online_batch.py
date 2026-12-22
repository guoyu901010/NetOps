"""Online batch collection: inventory -> concurrent per-device diagnosis.

Each inventory entry is collected independently (SSH or SNMP, chosen from the
entry's fields) inside a bounded worker pool. A failure on one device becomes
an item with ``ok=False`` and never aborts the batch.

Hard wall-clock budget and cancellation
---------------------------------------
``collect_online_many(..., hard_timeout_s=10)`` bounds the *whole* batch:
once ten seconds have elapsed, devices whose collection has not finished are
reported as ``ok=False`` (diagnosis 采集失败, ``item["timed_out"] = True``) and
the call returns without joining still-running collector threads. The pool
uses daemon threads for that reason, so a stuck socket/SSH call cannot keep
the CLI process alive after the results have been printed.

``per_device_timeout_s`` adds an independent wall-clock budget for *each*
device, counted from the moment the batch submits its tasks (queueing time is
included). A device that misses its own budget becomes an ``ok=False`` /
采集失败 placeholder with ``timed_out=True`` and ``timeout_scope="per_device"``;
healthy devices in the same batch are unaffected. It coexists with the whole
batch ``hard_timeout_s``: whichever deadline comes first decides how an
unfinished device is reported (``timeout_scope="batch"`` for the overall
budget, ``"per_device"`` for the per-device budget). As with the batch budget
the collector threads cannot be killed; they are daemon threads and their
late results are ignored.

``cancel_event`` (a ``threading.Event``-like object with ``is_set()``, or a
zero-argument callable) and ``cancel_cb`` are polled before a device starts
and after every completed device; devices that never finish are reported as
``ok=False`` with ``item["cancelled"] = True``. ``progress_cb(done, total, item)``
is invoked once with ``done=0, item=None`` and then after every finalized
device (including timeout/cancel placeholders).

This module is read-only: it never writes incidents or the audit log.
"""
from __future__ import annotations

import copy
import json
import math
import queue
import threading
import time
from concurrent.futures import FIRST_COMPLETED, CancelledError, Future, wait
from pathlib import Path
from typing import Any, Iterable

from .. import audit as _audit
from ..config import load_config, resolve_path
from ..device import analysis as dev_analysis

SCHEMA = "netops.online-batch.v1"
FAILED_DIAGNOSIS = "采集失败"
DEFAULT_INVENTORY = "netops/inventory.json"
_SNMP_HINTS = {"snmp", "snmpv1", "snmpv2c", "snmpv3"}
_POLL_INTERVAL = 0.1


class BatchTimeoutError(Exception):
    """Placeholder failure for a device that did not finish inside the batch budget."""


class DeviceTimeoutError(BatchTimeoutError):
    """Placeholder failure for a device that did not finish inside its own budget."""


class BatchCancelledError(Exception):
    """Placeholder failure for a device left uncollected because the batch was cancelled."""


class _DaemonThreadPool:
    """Small ``ThreadPoolExecutor``-compatible pool whose workers are daemons.

    ``concurrent.futures.ThreadPoolExecutor`` joins its non-daemon workers at
    interpreter shutdown, so a collector stuck in a blocking call would keep the
    CLI process alive after a hard timeout/cancel already returned. The futures
    returned here are standard :class:`concurrent.futures.Future` objects, so
    :func:`concurrent.futures.wait` (and tests that patch the pool) keep working.
    """

    def __init__(self, max_workers: int = 1):
        self._max_workers = max(1, int(max_workers))
        self._queue: queue.SimpleQueue = queue.SimpleQueue()
        self._threads: list[threading.Thread] = []
        self._lock = threading.Lock()
        self._closed = False

    def submit(self, fn: Any, /, *args: Any, **kwargs: Any) -> Future:
        fut: Future = Future()
        with self._lock:
            if self._closed:
                raise RuntimeError("cannot schedule new futures after shutdown")
            self._queue.put((fut, fn, args, kwargs))
            if len(self._threads) < self._max_workers:
                thread = threading.Thread(
                    target=self._worker,
                    name=f"netops-online-batch-{len(self._threads) + 1}",
                    daemon=True,
                )
                thread.start()
                self._threads.append(thread)
        return fut

    def _worker(self) -> None:
        while True:
            item = self._queue.get()
            if item is None:
                return
            fut, fn, args, kwargs = item
            if not fut.set_running_or_notify_cancel():
                continue
            try:
                result = fn(*args, **kwargs)
            except BaseException as exc:  # noqa: BLE001 - mirror ThreadPoolExecutor semantics
                fut.set_exception(exc)
            else:
                fut.set_result(result)

    def shutdown(self, wait: bool = True, *, cancel_futures: bool = False) -> None:
        with self._lock:
            if self._closed:
                threads: list[threading.Thread] = []
            else:
                self._closed = True
                if cancel_futures:
                    while True:
                        try:
                            item = self._queue.get_nowait()
                        except queue.Empty:
                            break
                        if item is not None:
                            item[0].cancel()
                for _ in self._threads:
                    self._queue.put(None)
                threads = list(self._threads)
                self._threads = []
        if wait:
            for thread in threads:
                thread.join()


# Stable module-level seam: existing tests patch ``online_batch.ThreadPoolExecutor``
# to observe clamping / replace the pool with a real ThreadPoolExecutor.
ThreadPoolExecutor = _DaemonThreadPool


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
    if str(device_conf.get("snmp_version") or "").strip().lower() in {"3", "v3", "snmpv3"}:
        return "snmp"
    if any(device_conf.get(k) not in (None, "") for k in
           ("snmp_v3_user", "snmp_v3_auth_protocol", "snmp_v3_priv_protocol")):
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


def _cancelled_item(device_conf: dict[str, Any]) -> dict[str, Any]:
    """Failure placeholder for a device that was not collected because of cancellation."""
    item = _failure_item(device_conf, BatchCancelledError("用户已取消，设备未完成采集"))
    item["cancelled"] = True
    return item


def _timed_out_item(device_conf: dict[str, Any], hard_timeout_s: float) -> dict[str, Any]:
    """Failure placeholder for a device that exceeded the batch wall-clock budget."""
    budget = f"{hard_timeout_s:g}"
    item = _failure_item(
        device_conf,
        BatchTimeoutError(f"批次硬超时（{budget} 秒），设备未在时限内完成采集"),
    )
    item["timed_out"] = True
    item["timeout_scope"] = "batch"
    return item


def _per_device_timed_out_item(device_conf: dict[str, Any],
                               per_device_timeout_s: float) -> dict[str, Any]:
    """Failure placeholder for a device that exceeded its own wall-clock budget."""
    budget = f"{per_device_timeout_s:g}"
    item = _failure_item(
        device_conf,
        DeviceTimeoutError(
            f"单设备超时（{budget} 秒，per-device timeout），设备未在时限内完成采集"
        ),
    )
    item["timed_out"] = True
    item["timeout_scope"] = "per_device"
    return item


def _coerce_hard_timeout(value: Any) -> float | None:
    """Validate the optional overall batch budget (seconds, finite, > 0)."""
    if value is None:
        return None
    try:
        seconds = float(value)
    except (TypeError, ValueError):
        raise ValueError(f"hard_timeout_s 必须是大于 0 的秒数：{value!r}") from None
    if not math.isfinite(seconds) or seconds <= 0:
        raise ValueError("hard_timeout_s 必须是大于 0 的有限秒数")
    return seconds


def _coerce_per_device_timeout(value: Any) -> float | None:
    """Validate the optional per-device wall-clock budget (seconds, finite, > 0)."""
    if value is None:
        return None
    try:
        seconds = float(value)
    except (TypeError, ValueError):
        raise ValueError(f"per_device_timeout_s 必须是大于 0 的秒数：{value!r}") from None
    if not math.isfinite(seconds) or seconds <= 0:
        raise ValueError("per_device_timeout_s 必须是大于 0 的有限秒数")
    return seconds


def _make_cancel_check(cancel_event: Any, cancel_cb: Any):
    """Return a zero-argument predicate combining an event-like object and a callback."""
    def _cancelled() -> bool:
        if cancel_event is not None:
            try:
                is_set = getattr(cancel_event, "is_set", None)
                if callable(is_set):
                    if is_set():
                        return True
                elif callable(cancel_event):
                    if cancel_event():
                        return True
            except Exception:  # noqa: BLE001 - a broken cancel source must not abort the batch
                pass
        if cancel_cb is not None:
            try:
                if cancel_cb():
                    return True
            except Exception:  # noqa: BLE001
                pass
        return False

    return _cancelled


def _emit_progress(progress_cb: Any, done: int, total: int,
                   item: dict[str, Any] | None) -> None:
    if progress_cb is None:
        return
    try:
        progress_cb(done, total, item)
    except Exception:  # noqa: BLE001 - progress display must never break collection
        pass


def _run_one(device_conf: dict[str, Any], base_cfg: dict[str, Any], *,
             timeout_s: float | None, collect_fn: Any, decide_fn: Any,
             table_path: Any, cancel_check: Any = None) -> dict[str, Any]:
    """Collect + decide + summarize one device; any exception -> failure item."""
    try:
        if "__invalid_entry__" in device_conf:
            raise ValueError("设备清单项必须是对象")
        if cancel_check is not None and cancel_check():
            # The batch was cancelled after this task was picked up but before it
            # talked to the device: never start a new collection.
            return _cancelled_item(device_conf)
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
                        hard_timeout_s: float | None = None,
                        per_device_timeout_s: float | None = None,
                        cancel_event: Any = None,
                        cancel_cb: Any = None,
                        progress_cb: Any = None,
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

    ``hard_timeout_s`` is an optional *overall* wall-clock budget for the whole
    batch (seconds, > 0; it includes queueing time). When it expires, every
    unfinished device becomes a failure item (diagnosis 采集失败,
    ``timed_out=True``) and the call returns without waiting for the stuck
    collector threads (they are daemons). ``cancel_event`` (event-like object
    or callable) / ``cancel_cb`` are checked before a device starts and after
    every completed device; devices that are not collected become failure items
    with ``cancelled=True``. ``progress_cb(done, total, item)`` receives
    ``(0, total, None)`` first and then one call per finalized device (including
    timeout/cancel placeholders). The top-level result also exposes
    ``hard_timeout_s``, ``per_device_timeout_s``, ``cancelled`` and
    ``timed_out`` counts (plus the ``hard_timed_out`` / ``per_device_timed_out``
    breakdown); cancelled and timed-out devices count as ``failed`` in
    ``summary``.

    ``per_device_timeout_s`` is an optional wall-clock budget per device
    (seconds, > 0), counted from task submission. Devices that miss their own
    deadline become 采集失败 placeholders with ``timed_out=True`` and
    ``timeout_scope="per_device"``; finished devices are unaffected. When both
    budgets are given, whichever deadline comes first decides the placeholder
    for an unfinished device (the overall budget yields
    ``timeout_scope="batch"``).
    """
    hard_timeout = _coerce_hard_timeout(hard_timeout_s)
    per_device_timeout = _coerce_per_device_timeout(per_device_timeout_s)
    base_cfg: dict[str, Any] = cfg if isinstance(cfg, dict) else load_config()
    normalized = _normalize_devices(devices)
    total_devices = len(normalized)
    if table_path is None:
        paths = base_cfg.get("paths")
        configured = paths.get("action_codes") if isinstance(paths, dict) else None
        table_path = resolve_path(configured or "netops/action_codes.json")
    chosen_collect = collect_fn if collect_fn is not None else _dispatch_collect
    chosen_decide = decide_fn if decide_fn is not None else decide
    cancel_check = _make_cancel_check(cancel_event, cancel_cb)

    _emit_progress(progress_cb, 0, total_devices, None)
    items: list[dict[str, Any]] = []
    if total_devices and cancel_check():
        # Already cancelled before anything started: never touch collectors.
        for done_count, dev in enumerate(normalized, start=1):
            item = _cancelled_item(dev)
            items.append(item)
            _emit_progress(progress_cb, done_count, total_devices, item)
    elif total_devices:
        try:
            wanted = int(workers)
        except (TypeError, ValueError):
            wanted = 1
        max_workers = min(max(1, wanted), max(1, total_devices))
        pool = ThreadPoolExecutor(max_workers=max_workers)
        results: list[dict[str, Any] | None] = [None] * total_devices
        pending: set[Any] = set()
        stop_reason: str | None = None
        processed = 0
        started = time.monotonic()
        deadline = (started + hard_timeout) if hard_timeout is not None else None
        device_deadlines = (
            [started + per_device_timeout] * total_devices
            if per_device_timeout is not None else None
        )

        def _store(idx: int, item: dict[str, Any]) -> None:
            nonlocal processed
            results[idx] = item
            processed += 1
            _emit_progress(progress_cb, processed, total_devices, item)

        def _result_for(idx: int, fut: Any) -> dict[str, Any]:
            try:
                return fut.result()
            except CancelledError:
                return _cancelled_item(normalized[idx])
            except Exception as exc:  # noqa: BLE001 - defensive: _run_one isolates
                return _failure_item(normalized[idx], exc)

        try:
            futures = [
                pool.submit(
                    _run_one, dev, base_cfg, timeout_s=timeout_s,
                    collect_fn=chosen_collect, decide_fn=chosen_decide,
                    table_path=table_path, cancel_check=cancel_check,
                )
                for dev in normalized
            ]
            index_of = {fut: idx for idx, fut in enumerate(futures)}
            pending = set(futures)
            while pending:
                if cancel_check():
                    stop_reason = "cancelled"
                    break
                now = time.monotonic()
                hard_overdue = deadline is not None and now >= deadline
                device_overdue: list[Any] = []
                if device_deadlines is not None:
                    device_overdue = [
                        fut for fut in pending
                        if now >= device_deadlines[index_of[fut]]
                    ]
                if hard_overdue and deadline is not None:
                    # Devices whose own deadline was earlier than the batch
                    # deadline are still reported as per-device timeouts, even
                    # if scheduling jitter meant we only noticed both at once.
                    if device_deadlines is not None:
                        earlier = [
                            fut for fut in pending
                            if device_deadlines[index_of[fut]] < deadline
                        ]
                        for fut in sorted(earlier, key=index_of.__getitem__):
                            idx = index_of[fut]
                            if fut.done():
                                # The worker finished right at the boundary:
                                # prefer its real result over a placeholder.
                                _store(idx, _result_for(idx, fut))
                                pending.discard(fut)
                                continue
                            _store(idx, _per_device_timed_out_item(
                                normalized[idx], per_device_timeout))
                            pending.discard(fut)
                            try:
                                fut.cancel()
                            except Exception:  # noqa: BLE001
                                pass
                    stop_reason = "timeout"
                    break
                if device_overdue:
                    # Per-device budgets came first: turn just these devices
                    # into placeholders and keep waiting for the rest.
                    for fut in sorted(device_overdue, key=index_of.__getitem__):
                        idx = index_of[fut]
                        if fut.done():
                            # Completed at the deadline: keep the real result.
                            _store(idx, _result_for(idx, fut))
                            pending.discard(fut)
                            continue
                        _store(idx, _per_device_timed_out_item(
                            normalized[idx], per_device_timeout))
                        pending.discard(fut)
                        try:
                            fut.cancel()
                        except Exception:  # noqa: BLE001
                            pass
                    if not pending:
                        break
                    continue
                wait_timeout = _POLL_INTERVAL
                now = time.monotonic()
                if deadline is not None:
                    wait_timeout = min(wait_timeout, max(0.0, deadline - now))
                if device_deadlines is not None:
                    earliest = min(device_deadlines[index_of[fut]] for fut in pending)
                    wait_timeout = min(wait_timeout, max(0.0, earliest - now))
                done, pending = wait(
                    pending, timeout=wait_timeout, return_when=FIRST_COMPLETED,
                )
                if not done:
                    continue
                for fut in sorted(done, key=index_of.__getitem__):
                    idx = index_of[fut]
                    _store(idx, _result_for(idx, fut))
                    if cancel_check():  # check after each completed device
                        stop_reason = "cancelled"
                # Loop top re-checks cancellation and the batch deadline.
        finally:
            # Anything still pending is reported as timed out / cancelled in
            # input order; we deliberately do not wait for stuck collector threads.
            for fut in sorted(pending, key=index_of.__getitem__):
                idx = index_of[fut]
                if stop_reason == "timeout" and hard_timeout is not None:
                    item = _timed_out_item(normalized[idx], hard_timeout)
                else:
                    item = _cancelled_item(normalized[idx])
                results[idx] = item
                try:
                    fut.cancel()
                except Exception:  # noqa: BLE001
                    pass
                processed += 1
                _emit_progress(progress_cb, processed, total_devices, item)
            try:
                pool.shutdown(wait=False, cancel_futures=True)
            except TypeError:  # pragma: no cover - very old/custom pools
                pool.shutdown(wait=False)
            except Exception:  # noqa: BLE001 - shutting the pool down is best effort
                pass
        items = [
            item if item is not None else _cancelled_item(normalized[idx])
            for idx, item in enumerate(results)
        ]

    by_diagnosis: dict[str, int] = {}
    ok = failed = healthy = 0
    cancelled_count = timed_out_count = 0
    hard_timed_out_count = per_device_timed_out_count = 0
    for item in items:
        if item.get("ok"):
            ok += 1
        else:
            failed += 1
        if item.get("cancelled"):
            cancelled_count += 1
        if item.get("timed_out"):
            timed_out_count += 1
            scope = item.get("timeout_scope")
            if scope == "per_device":
                per_device_timed_out_count += 1
            elif scope == "batch":
                hard_timed_out_count += 1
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
        "hard_timeout_s": hard_timeout,
        "per_device_timeout_s": per_device_timeout,
        "cancelled": cancelled_count,
        "timed_out": timed_out_count,
        "hard_timed_out": hard_timed_out_count,
        "per_device_timed_out": per_device_timed_out_count,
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
                      hard_timeout_s: float | None = None,
                      per_device_timeout_s: float | None = None,
                      snmp_overrides: dict[str, Any] | None = None,
                      cancel_event: Any = None,
                      cancel_cb: Any = None,
                      progress_cb: Any = None,
                      table_path: Any = None,
                      collect_fn: Any = None,
                      decide_fn: Any = None) -> dict[str, Any]:
    """Load the inventory and run the concurrent online batch (read-only).

    The returned dict is a ``netops.online-batch.v1`` result whose
    ``inventory`` field is the resolved inventory path string. No incidents or
    audit records are written. ``per_device_timeout_s`` is validated and
    forwarded to :func:`collect_online_many`. ``snmp_overrides`` (e.g. from
    CLI flags such as --snmp-version/--snmp-bulk-size) is merged over every
    normal device entry before collection (inventory fields lose to these
    explicit CLI overrides).
    """
    hard_timeout = _coerce_hard_timeout(hard_timeout_s)
    per_device_timeout = _coerce_per_device_timeout(per_device_timeout_s)
    base_cfg: dict[str, Any] = cfg if isinstance(cfg, dict) else load_config()
    path = _resolve_inventory_path(base_cfg, inventory_path)
    devices = load_inventory(base_cfg, path)
    if snmp_overrides:
        devices = [
            ({**dev, **snmp_overrides} if isinstance(dev, dict) and not dev.get("__invalid_entry__") else dev)
            for dev in devices
        ]
    res = collect_online_many(
        devices, base_cfg, workers=workers, timeout_s=timeout_s,
        hard_timeout_s=hard_timeout, per_device_timeout_s=per_device_timeout,
        cancel_event=cancel_event,
        cancel_cb=cancel_cb, progress_cb=progress_cb,
        collect_fn=collect_fn, decide_fn=decide_fn, table_path=table_path,
    )
    res["inventory"] = str(path)
    return res


__all__ = [
    "SCHEMA",
    "load_inventory",
    "collect_online_many",
    "analyze_inventory",
    "BatchTimeoutError",
    "DeviceTimeoutError",
    "BatchCancelledError",
]
