"""Multi-baseline discovery, loading and auto-selection for drift checks.

A "baseline" is a saved configuration file.  Callers may hand in a single
path, a directory of saved configs, or any iterable mixing both; these
helpers discover candidate files deterministically, load them tolerantly and
pick the baseline that belongs to the device currently being analysed.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from . import registry

BASELINE_EXTS = {'.txt', '.cfg', '.conf', '.log'}

_NO_CANDIDATE_REASON = "未找到候选基线文件"


def _resolve_key(path: Path) -> str:
    """Dedupe key: resolved path, case-folded on Windows."""
    try:
        resolved = path.resolve()
    except (OSError, RuntimeError):
        resolved = path.absolute()
    return os.path.normcase(str(resolved))


def _input_items(inputs: Any) -> list[Any]:
    """Normalise a single path/str or an iterable of them to a list."""
    if inputs is None:
        return []
    if isinstance(inputs, (str, os.PathLike)):
        return [inputs]
    if isinstance(inputs, (set, frozenset)):
        return sorted(inputs, key=str)
    try:
        return list(inputs)
    except TypeError:
        return [inputs]


def discover_baselines(inputs: Any) -> list[Path]:
    """Return candidate baseline files for ``inputs`` in deterministic order.

    - A single path (``str`` / ``PathLike``) or an iterable of paths is accepted.
    - Directories contribute their direct children whose suffix is in
      ``BASELINE_EXTS`` (case-insensitive), sorted by file name.
    - Explicit files are kept regardless of extension.
    - Missing / unreadable paths are ignored; duplicates (by resolved path)
      are dropped keeping the first occurrence.
    """
    found: list[Path] = []
    seen: set[str] = set()
    for item in _input_items(inputs):
        if item is None:
            continue
        if isinstance(item, str) and not item.strip():
            continue
        try:
            p = Path(item)
        except (TypeError, ValueError):
            continue
        key = _resolve_key(p)
        if key in seen:
            continue
        try:
            if p.is_dir():
                try:
                    children = sorted(p.iterdir(), key=lambda c: c.name)
                except OSError:
                    continue
                for child in children:
                    if child.suffix.lower() not in BASELINE_EXTS:
                        continue
                    try:
                        if not child.is_file():
                            continue
                    except OSError:
                        continue
                    ckey = _resolve_key(child)
                    if ckey in seen:
                        continue
                    seen.add(ckey)
                    found.append(child)
                continue
            if p.is_file():
                seen.add(key)
                found.append(p)
        except OSError:
            continue
    return found


def _read_text(path: Path) -> str:
    """Read ``path`` tolerating common Chinese/UTF-8 encodings."""
    # Text mode gives the same universal-newline normalisation as
    # ``Path.read_text`` (CRLF -> LF); encodings are tried in order, with
    # replacement decoding as the final never-fails fallback.
    for encoding, errors in (
        ("utf-8-sig", "strict"),
        ("gb18030", "strict"),
        ("utf-8", "replace"),
    ):
        try:
            with path.open("r", encoding=encoding, errors=errors) as handle:
                return handle.read()
        except (UnicodeDecodeError, LookupError):
            continue
    return path.read_bytes().decode("utf-8", errors="replace")


def load_baseline(path: Any) -> dict[str, Any]:
    """Load one baseline config; never raises.

    Returns ``{"path": str, "device": str | None, "vendor": str | None,
    "text": str}``.  Read failures yield empty text; parse failures yield a
    text body with ``device``/``vendor`` left as ``None``.
    """
    result: dict[str, Any] = {
        "path": str(path),
        "device": None,
        "vendor": None,
        "text": "",
    }
    try:
        text = _read_text(Path(path))
    except Exception:
        return result
    result["text"] = text
    try:
        parsed = registry.parse_config(text, str(path))
    except Exception:
        return result
    if isinstance(parsed, dict):
        device = parsed.get("device")
        vendor = parsed.get("vendor")
        if isinstance(device, str) and device.strip():
            result["device"] = device.strip()
        elif device not in (None, ""):
            result["device"] = str(device)
        if isinstance(vendor, str) and vendor:
            result["vendor"] = vendor
    return result


def _parse_actual(actual_text: Any) -> tuple[str | None, str | None]:
    """Extract (device, vendor) from the device's live config, tolerantly."""
    if actual_text is None:
        text = ""
    elif isinstance(actual_text, str):
        text = actual_text
    else:
        text = str(actual_text)
    try:
        parsed = registry.parse_config(text, "actual")
    except Exception:
        return None, None
    if not isinstance(parsed, dict):
        return None, None
    device = parsed.get("device")
    vendor = parsed.get("vendor")
    device = device.strip() if isinstance(device, str) and device.strip() else None
    vendor = vendor if isinstance(vendor, str) and vendor else None
    return device, vendor


def select_baseline(actual_text: Any, inputs: Any) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    """Pick the baseline that best matches the device's ``actual_text``.

    Strategy: exact device-name match (case-insensitive) -> sole candidate ->
    unique same-vendor candidate -> no match.  Among several same-name
    candidates the same vendor is preferred, then the first by sorted path.
    Returns ``(selected_baseline_or_None, info)`` where ``info`` always has
    ``candidates``, ``paths``, ``matched_by``, ``reason``, ``actual_device``
    and ``actual_vendor`` (plus ``ambiguous: True`` for same-name ties).
    """
    actual_device, actual_vendor = _parse_actual(actual_text)
    candidates = discover_baselines(inputs)
    paths = [str(p) for p in candidates]
    info: dict[str, Any] = {
        "candidates": len(candidates),
        "paths": paths,
        "matched_by": None,
        "reason": "",
        "actual_device": actual_device,
        "actual_vendor": actual_vendor,
    }
    if not candidates:
        info["reason"] = _NO_CANDIDATE_REASON
        return None, info

    loaded = [load_baseline(p) for p in candidates]

    # 1) exact device-name match (case-insensitive, trimmed)
    matches: list[dict[str, Any]] = []
    if actual_device:
        target = actual_device.strip().casefold()
        matches = [
            b for b in loaded
            if isinstance(b.get("device"), str) and b["device"].strip().casefold() == target
        ]
    if matches:
        if len(matches) == 1:
            chosen = matches[0]
            info["matched_by"] = "device"
            info["reason"] = f"按设备名匹配到基线：{chosen['path']}"
            return chosen, info
        pool = matches
        preferred = False
        if actual_vendor:
            same_vendor = [b for b in pool if b.get("vendor") == actual_vendor]
            if same_vendor:
                pool = same_vendor
                preferred = True
        pool = sorted(pool, key=lambda b: b["path"])
        chosen = pool[0]
        info["matched_by"] = "device-first"
        info["ambiguous"] = True
        detail = "优先同厂家，" if preferred else ""
        info["reason"] = (
            f"发现 {len(matches)} 份设备名匹配的基线，{detail}"
            f"按路径排序取第一份：{chosen['path']}"
        )
        return chosen, info

    # 2) only one candidate: use it even though the hostname differs
    if len(loaded) == 1:
        chosen = loaded[0]
        info["matched_by"] = "single"
        info["reason"] = f"仅有一份候选基线，直接选用：{chosen['path']}"
        return chosen, info

    # 3) exactly one candidate from the same vendor as the actual device
    if actual_vendor:
        same_vendor = [b for b in loaded if b.get("vendor") == actual_vendor]
        if len(same_vendor) == 1:
            chosen = same_vendor[0]
            info["matched_by"] = "vendor"
            info["reason"] = (
                f"按厂家 {actual_vendor} 唯一匹配到基线：{chosen['path']}"
            )
            return chosen, info

    name = actual_device or "未知设备"
    info["reason"] = f"未找到与设备 {name} 匹配的基线（候选 {len(loaded)} 份）"
    return None, info
