"""User-supplied action code table loader.

The table is authoritative: this module never invents action codes. If the
table is missing, malformed, or does not cover a diagnosis category, callers
must escalate (``ESCALATE``) and say what is missing.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

ESCALATE = "ESCALATE"


def load_table(path: str | Path) -> tuple[dict | None, str | None]:
    """Return ``(table, error)``. ``error`` is a human-readable Chinese reason."""
    p = Path(path)
    if not p.exists():
        return None, f"动作码表未提供: {p}"
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception as exc:
        return None, f"动作码表格式非法: {p}: {exc}"
    if not isinstance(data, dict) or not isinstance(data.get("codes"), dict):
        return None, f"动作码表缺少 codes 对象: {p}"
    for code, entry in data["codes"].items():
        if not isinstance(entry, dict):
            return None, f"动作码表条目非法: {code}"
        if not (entry.get("category") or entry.get("categories")):
            return None, f"动作码表条目缺少 category: {code}"
    return data, None


def lookup(table: dict | None, diagnosis: str) -> tuple[str | None, dict | None]:
    """Find the first action code whose category matches ``diagnosis``."""
    if not table:
        return None, None
    for code, entry in table.get("codes", {}).items():
        cats = entry.get("categories")
        if entry.get("category") == diagnosis:
            return code, entry
        if isinstance(cats, list) and diagnosis in cats:
            return code, entry
    return None, None


def filter_params(entry: dict, hint: dict[str, Any]) -> dict[str, Any]:
    """Merge table default_params with hint keys allowed by params_schema.properties."""
    params: dict[str, Any] = {}
    if isinstance(entry.get("default_params"), dict):
        params.update(entry["default_params"])
    props = ((entry.get("params_schema") or {}).get("properties") or {})
    for k, v in (hint or {}).items():
        if k in props:
            params[k] = v
    return params
