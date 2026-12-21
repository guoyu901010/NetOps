"""Incident 状态/备注边车文件（logs/incidents/<id>.meta.json）。

只保存人工处理状态（open 未处理 / done 已处理 / ignored 已忽略）和备注，
不修改 incident 主文件，也不影响只读诊断流程。
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from .audit import now_iso

STATUSES: dict[str, str] = {"open": "未处理", "done": "已处理", "ignored": "已忽略"}


def _meta_path(logs_dir: str | Path, incident_id: str) -> Path:
    return Path(logs_dir) / "incidents" / f"{incident_id}.meta.json"


def _default_meta() -> dict[str, Any]:
    return {"status": "open", "note": "", "updated": None}


def get_meta(logs_dir: str | Path, incident_id: str) -> dict[str, Any]:
    """读取 incident 的状态/备注；不存在或损坏时返回默认值。"""
    meta = _default_meta()
    p = _meta_path(logs_dir, incident_id)
    if not p.exists():
        return meta
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return meta  # 损坏的边车文件按默认值处理
    if isinstance(data, dict):
        if data.get("status") in STATUSES:
            meta["status"] = data["status"]
        if isinstance(data.get("note"), str):
            meta["note"] = data["note"]
        if data.get("updated") is not None:
            meta["updated"] = data["updated"]
    return meta


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def set_status(logs_dir: str | Path, incident_id: str, status: str, note: str | None = None) -> dict[str, Any]:
    """设置 incident 处理状态（可同时更新备注）；``note=None`` 时保留原备注。"""
    if status not in STATUSES:
        raise ValueError(f"不支持的状态: {status}（可选: {', '.join(STATUSES)}）")
    cur = get_meta(logs_dir, incident_id)
    meta = {
        "status": status,
        "note": cur["note"] if note is None else str(note),
        "updated": now_iso(),
    }
    _atomic_write_json(_meta_path(logs_dir, incident_id), meta)
    return meta


def list_metas(logs_dir: str | Path) -> dict[str, dict[str, Any]]:
    """列出 logs/incidents 下所有边车元数据，返回 {incident_id: meta}。"""
    inc_dir = Path(logs_dir) / "incidents"
    out: dict[str, dict[str, Any]] = {}
    if not inc_dir.exists():
        return out
    suffix = ".meta.json"
    for p in sorted(inc_dir.glob(f"*{suffix}")):
        inc_id = p.name[: -len(suffix)]
        if inc_id:
            meta = get_meta(logs_dir, inc_id)
            meta["id"] = inc_id  # 便于 GUI 直接绑定到列表行
            out[inc_id] = meta
    return out
