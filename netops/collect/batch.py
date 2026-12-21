"""Batch offline device analysis: config files -> per-file diagnosis summaries.

Each file is parsed and classified independently; a bad/missing file is
captured as an item ``{"file": ..., "error": ...}`` and never aborts the batch.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Iterable

from ..config import load_config, resolve_path
from ..decide.engine import decide
from . import device as device_collector


def _lookup_intent(path: Path, intent_files: dict | None) -> Any:
    if not intent_files:
        return None
    for key in (str(path), str(Path(path))):
        if key in intent_files:
            return intent_files[key]
    try:
        target = path.resolve()
        for key, val in intent_files.items():
            if Path(key).resolve() == target:
                return val
    except Exception:
        pass
    return None


def analyze_device_files(paths: Iterable[str | Path], table_path: str | Path | None = None,
                         intent_files: dict | None = None,
                         intent_dir: str | Path | None = None) -> dict[str, Any]:
    """Analyze multiple offline device config files.

    ``table_path`` defaults to the configured action code table
    (``resolve_path(cfg["paths"]["action_codes"])``). ``intent_files`` is an
    optional mapping ``{config_path: intent_path}`` used for drift comparison.
    ``intent_dir`` is a directory (or file) of candidate baselines; for every
    config file the best matching baseline is auto-selected by device name.
    Returns a ``netops.batch.v1`` dict; per-file errors are recorded in items.
    """
    if table_path is None:
        cfg = load_config()
        table_path = resolve_path(cfg["paths"]["action_codes"])
    items: list[dict[str, Any]] = []
    by_diag: dict[str, int] = {}
    healthy = 0
    faults = 0
    for raw in paths or []:
        p = Path(raw)
        try:
            intent = _lookup_intent(p, intent_files)
            candidates: list[Any] = []
            if intent is not None:
                if isinstance(intent, (list, tuple, set)):
                    candidates.extend(intent)
                else:
                    candidates.append(intent)
            if intent_dir is not None:
                candidates.append(intent_dir)
            if candidates:
                ev = device_collector.collect_from_file(p, intent_files=candidates)
            else:
                ev = device_collector.collect_from_file(p)
            decision = decide(ev, table_path=table_path)
            meta = ev.get("meta") or {}
            from ..device import analysis as dev_analysis
            problems = dev_analysis.config_problems(ev, decision)
            overview = dict(dev_analysis.config_overview(ev))
            compliance = dev_analysis.config_compliance(ev)
            items.append({
                "file": str(raw),
                "device": meta.get("device"),
                "vendor": meta.get("vendor"),
                "vendor_label": meta.get("vendor_label"),
                "diagnosis": decision.get("diagnosis"),
                "confidence": decision.get("confidence"),
                "action": decision.get("action"),
                "advice": decision.get("advice") or [],
                "summary": dev_analysis.config_summary(ev, decision),
                "problems": problems,
                "compliance": compliance,
                "overview": overview,
                "decision": decision,
                "intent_source": (ev.get("intent") or {}).get("source") if isinstance(ev.get("intent"), dict) else None,
            })
            diag = decision.get("diagnosis") or "未知"
            by_diag[diag] = by_diag.get(diag, 0) + 1
            if diag == "正常":
                healthy += 1
            else:
                faults += 1
        except Exception as exc:
            items.append({"file": str(raw), "error": f"{type(exc).__name__}: {exc}",
                          "summary": f"分析失败：{type(exc).__name__}: {exc}",
                          "problems": [{"severity": "error", "item": "分析失败", "detail": f"{type(exc).__name__}: {exc}"}]})
            faults += 1
            by_diag["分析失败"] = by_diag.get("分析失败", 0) + 1
    return {
        "schema": "netops.batch.v1",
        "items": items,
        "summary": {
            "total": len(items),
            "healthy": healthy,
            "faults": faults,
            "by_diagnosis": by_diag,
        },
    }
