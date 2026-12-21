"""修复闭环后端：复测（重新采集证据并重新判定）与执行时间线辅助。

复测全程只读：只重新采集证据、重新运行决策引擎，并写入一条新的
``netops.incident.v1`` 记录（``trigger=retest`` / ``mode=retest-readonly``）；
不会执行任何系统或设备变更。旧记录只追加 ``retests`` 摘要，审计日志追加
``trigger=retest`` 记录。

:func:`compare_decisions`、:func:`latest_backup_file`、
:func:`append_execution_event` 同时供 CLI 与 GUI（修复闭环）复用。
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable

from .audit import append_audit, new_incident_id, now_iso, write_incident
from .config import resolve_path

__all__ = [
    "compare_decisions",
    "latest_backup_file",
    "append_execution_event",
    "retest_incident",
]


# ---------------------------- 结论对比 ----------------------------


def compare_decisions(old: dict | None, new: dict | None) -> dict[str, Any]:
    """对比复测前后的决策结论，返回闭环状态与展示文案。

    status 取值：``recovered``（已恢复）/ ``unchanged``（结论未变）/
    ``changed``（结论变化）/ ``regressed``（状态变差）。
    """
    old = old if isinstance(old, dict) else {}
    new = new if isinstance(new, dict) else {}
    old_diag = old.get("diagnosis") or "未知"
    new_diag = new.get("diagnosis") or "未知"
    if old_diag == "正常" and new_diag == "正常":
        status, label, summary = "unchanged", "结论未变", "仍正常：结论未变"
    elif old_diag == new_diag:
        status, label, summary = "unchanged", "结论未变", f"结论未变：{old_diag} → {new_diag}"
    elif new_diag == "正常":
        status, label, summary = "recovered", "已恢复", f"已恢复：{old_diag} → {new_diag}"
    elif old_diag == "正常":
        status, label, summary = "regressed", "状态变差", f"状态变差：{old_diag} → {new_diag}"
    else:
        status, label, summary = "changed", "结论变化", f"结论变化：{old_diag} → {new_diag}"
    return {
        "status": status,
        "label": label,
        "summary": summary,
        "old_diagnosis": old_diag,
        "new_diagnosis": new_diag,
        "old_confidence": old.get("confidence"),
        "new_confidence": new.get("confidence"),
        "old_action": old.get("action"),
        "new_action": new.get("action"),
    }


# ---------------------------- 执行时间线 ----------------------------


def latest_backup_file(incident: dict | None) -> str | None:
    """返回最近一次执行留下的备份文件路径（用于回滚）。

    倒序扫描 ``execution_log`` 中每个事件的 ``result.backup_file``；若没有
    时间线则回退到旧字段 ``execution.backup_file``。找不到返回 ``None``。
    """
    inc = incident if isinstance(incident, dict) else {}
    log = inc.get("execution_log")
    if isinstance(log, list):
        for entry in reversed(log):
            if not isinstance(entry, dict):
                continue
            result = entry.get("result")
            if isinstance(result, dict):
                backup = result.get("backup_file")
                if backup:
                    return str(backup)
    execution = inc.get("execution")
    if isinstance(execution, dict):
        backup = execution.get("backup_file")
        if backup:
            return str(backup)
    return None


def append_execution_event(incident: dict, kind: str, result: dict, ts: str | None = None) -> list:
    """向 incident 的执行时间线追加一条事件并返回时间线列表。

    ``kind`` 为 ``apply``（执行）或 ``rollback``（回滚）；时间戳优先用显式
    ``ts``，其次 ``result['finished_ts']``，最后取当前时间。
    """
    if not isinstance(incident, dict):
        raise TypeError("incident 必须是 dict")
    res = result if isinstance(result, dict) else {}
    log = incident.get("execution_log")
    if not isinstance(log, list):
        log = []
        incident["execution_log"] = log
    log.append({
        "kind": kind,
        "ts": ts or res.get("finished_ts") or now_iso(),
        "result": res,
    })
    return log


# ---------------------------- 复测辅助 ----------------------------


def _endpoint_failure_evidence(exc: Exception) -> dict[str, Any]:
    """端点重新采集抛出异常时使用的结构化失败证据（与 cli 同形）。"""
    return {
        "schema": "netops.evidence.v2",
        "meta": {"ts": now_iso(), "mutated": False},
        "errors": [{"section": "endpoint.collect", "error": str(exc)}],
        "link": {"adapters": [], "updown_events_24h": 0},
        "network": {"default_routes": [], "gateway": {}, "dns": {"servers": {}, "queries": {}}},
        "proxy": {"env": {}, "wininet": {"enable": 0, "server": None},
                  "winhttp": {"type": "unknown"}, "ports": []},
        "app": {"tcp": [], "https": []},
    }


def _file_from_source(source: Any) -> str | None:
    """从 ``file:<path>`` 形式的来源串中取出路径。"""
    text = str(source or "")
    if text.startswith("file:"):
        path = text[len("file:"):].strip()
        return path or None
    return None


def _is_file(path: Any) -> bool:
    if not path:
        return False
    try:
        return Path(str(path)).is_file()
    except OSError:
        return False


def _inventory_devices(cfg: dict) -> list[dict[str, Any]]:
    """读取设备清单（``devices`` 列表或单设备字典），不存在/损坏返回空列表。"""
    paths = cfg.get("paths") if isinstance(cfg, dict) else None
    inv_rel = paths.get("inventory") if isinstance(paths, dict) else None
    if not inv_rel:
        return []
    try:
        inv = resolve_path(inv_rel)
        if not inv.is_file():
            return []
        data = json.loads(inv.read_text(encoding="utf-8"))
    except Exception:
        return []
    if isinstance(data, list):
        return [d for d in data if isinstance(d, dict)]
    if isinstance(data, dict):
        devices = data.get("devices")
        if isinstance(devices, list):
            return [d for d in devices if isinstance(d, dict)]
        if data.get("host"):
            return [data]
    return []


def _ssh_target(source: str) -> str:
    """从 ``ssh:user@host:port`` / ``ssh:user@host`` / ``ssh:host`` 中解析主机名。"""
    text = source[len("ssh:"):].strip() if source.startswith("ssh:") else source.strip()
    if "@" in text:
        text = text.rsplit("@", 1)[1]
    if text.startswith("[") and "]" in text:
        return text[1:text.index("]")]
    if text.count(":") == 1:
        host, _sep, port = text.partition(":")
        if port.isdigit():
            return host
    return text


def _match_inventory_device(cfg: dict, source: str, old_meta: dict) -> dict[str, Any] | None:
    """在设备清单中按主机名（兼容 user@host:port 来源写法）查找旧设备。"""
    target = _ssh_target(source)
    raw = source[len("ssh:"):].strip() if source.startswith("ssh:") else source.strip()
    for dev in _inventory_devices(cfg):
        host = str(dev.get("host") or "")
        if not host:
            continue
        user = dev.get("user")
        port = dev.get("port", 22)
        if target == host:
            return dev
        if user and raw == f"{user}@{host}":
            return dev
        if str(old_meta.get("source") or "") == f"ssh:{user}@{host}:{port}":
            return dev
    return None


# ---------------------------- 复测主流程 ----------------------------


def retest_incident(
    incident: dict,
    incident_file: str | Path,
    cfg: dict,
    logs_dir: str | Path | None = None,
    *,
    endpoint_collect: Callable[..., dict] | None = None,
    device_collect_file: Callable[..., dict] | None = None,
    device_collect_online: Callable[..., dict] | None = None,
    pcap_analyze: Callable[..., dict] | None = None,
    decide_fn: Callable[..., dict] | None = None,
) -> dict[str, Any]:
    """对一条旧 incident 重新采集证据并重新判定（只读复测）。

    逐层刷新：端点重新采集；设备按 ``meta.source``（``file:<path>`` 重新解析、
    ``ssh:<host>`` 在设备清单中匹配后在线只读采集）；抓包按 ``meta.file``
    重新分析。无法刷新或刷新失败时保留旧证据并记录 note，绝不因单一来源失败
    中断复测。随后写入新的 incident、追加审计日志，并把复测摘要追加到旧记录
    的 ``retests`` 字段。
    """
    incident = incident if isinstance(incident, dict) else {}
    cfg = cfg if isinstance(cfg, dict) else {}
    old_evidence = incident.get("evidence") if isinstance(incident.get("evidence"), dict) else {}
    old_decision = incident.get("decision") if isinstance(incident.get("decision"), dict) else {}

    has_ep = isinstance(old_evidence.get("endpoint"), dict)
    has_dev = isinstance(old_evidence.get("device"), dict)
    has_pcap = isinstance(old_evidence.get("pcap"), dict)
    if not (has_ep or has_dev or has_pcap):
        raise ValueError("该记录没有可复测的证据")

    old_id = incident.get("id") or Path(incident_file).stem
    paths = cfg.get("paths") if isinstance(cfg.get("paths"), dict) else {}
    logs = Path(logs_dir) if logs_dir is not None else resolve_path(paths.get("logs_dir", "netops/logs"))

    # 延迟导入默认实现，便于测试注入与避免循环依赖
    if endpoint_collect is None:
        from .collect import endpoint as _ep
        endpoint_collect = _ep.collect
    if device_collect_file is None or device_collect_online is None:
        from .collect import device as _dv
        if device_collect_file is None:
            device_collect_file = _dv.collect_from_file
        if device_collect_online is None:
            device_collect_online = _dv.collect_online
    if pcap_analyze is None:
        from .pcap.analyzer import analyze_pcap as _analyze
        pcap_analyze = _analyze
    if decide_fn is None:
        from .decide.engine import decide as _decide
        decide_fn = _decide

    bundle: dict[str, Any] = dict(old_evidence)  # 保留其它证据键原样
    sources: dict[str, str] = {}
    notes: list[str] = []

    # --- 端点 ---
    if has_ep:
        try:
            fresh_ep = endpoint_collect(cfg)
            if not isinstance(fresh_ep, dict):
                raise TypeError("端点采集返回了非字典证据")
            bundle["endpoint"] = fresh_ep
            sources["endpoint"] = "refreshed"
        except Exception as exc:
            bundle["endpoint"] = _endpoint_failure_evidence(exc)
            sources["endpoint"] = "error"
            notes.append(f"端点重新采集失败，已使用结构化失败证据继续复测: {type(exc).__name__}: {exc}")

    # --- 设备 ---
    if has_dev:
        old_dev = old_evidence["device"]
        meta = old_dev.get("meta") if isinstance(old_dev.get("meta"), dict) else {}
        source = str(meta.get("source") or "")
        if source.startswith("file:"):
            path = _file_from_source(source)
            if _is_file(path):
                intent_file: str | None = None
                intent = old_dev.get("intent")
                if isinstance(intent, dict):
                    ipath = _file_from_source(intent.get("source"))
                    if _is_file(ipath):
                        intent_file = ipath
                try:
                    fresh_dev = device_collect_file(path, intent_file=intent_file)
                    if not isinstance(fresh_dev, dict):
                        raise TypeError("设备配置解析返回了非字典证据")
                    bundle["device"] = fresh_dev
                    sources["device"] = "refreshed"
                except Exception as exc:
                    bundle["device"] = old_dev
                    sources["device"] = "error"
                    notes.append(f"设备配置重新解析失败，已复用旧设备证据: {type(exc).__name__}: {exc}")
            else:
                bundle["device"] = old_dev
                sources["device"] = "reused"
                notes.append(f"设备配置文件不存在，已复用旧设备证据: {path or source}")
        elif source.startswith("ssh:"):
            dev = _match_inventory_device(cfg, source, meta)
            if dev is None:
                bundle["device"] = old_dev
                sources["device"] = "reused"
                notes.append(f"设备清单中未找到与 {source} 匹配的设备，已复用旧设备证据")
            else:
                try:
                    fresh_dev = device_collect_online(dev, cfg)
                    if not isinstance(fresh_dev, dict):
                        raise TypeError("在线设备采集返回了非字典证据")
                    bundle["device"] = fresh_dev
                    sources["device"] = "refreshed"
                except Exception as exc:
                    bundle["device"] = old_dev
                    sources["device"] = "error"
                    notes.append(f"设备在线采集失败，已复用旧设备证据: {type(exc).__name__}: {exc}")
        else:
            bundle["device"] = old_dev
            sources["device"] = "reused"
            notes.append(f"设备证据来源 {source or '未知'} 不支持自动刷新，已复用旧设备证据")

    # --- 抓包 ---
    if has_pcap:
        old_pcap = old_evidence["pcap"]
        meta = old_pcap.get("meta") if isinstance(old_pcap.get("meta"), dict) else {}
        pcap_file = meta.get("file")
        if isinstance(pcap_file, str) and _is_file(pcap_file):
            try:
                fresh_pcap = pcap_analyze(pcap_file, target=meta.get("target"))
                if not isinstance(fresh_pcap, dict):
                    raise TypeError("抓包分析返回了非字典证据")
                bundle["pcap"] = fresh_pcap
                sources["pcap"] = "refreshed"
            except Exception as exc:
                bundle["pcap"] = old_pcap
                sources["pcap"] = "error"
                notes.append(f"抓包文件重新分析失败，已复用旧抓包证据: {type(exc).__name__}: {exc}")
        else:
            bundle["pcap"] = old_pcap
            sources["pcap"] = "reused"
            notes.append(f"抓包文件不可用，已复用旧抓包证据: {pcap_file or '未记录文件路径'}")

    # --- 重新判定 ---
    table_path = resolve_path(paths.get("action_codes", "netops/action_codes.json"))
    new_decision = decide_fn(bundle, table_path=table_path)
    if not isinstance(new_decision, dict):
        raise TypeError("决策引擎返回了非字典结论")
    comparison = compare_decisions(old_decision, new_decision)

    # --- 写入新记录 ---
    new_id = new_incident_id()
    new_ts = now_iso()
    new_incident: dict[str, Any] = {
        "schema": "netops.incident.v1",
        "id": new_id,
        "ts": new_ts,
        "trigger": "retest",
        "mode": "retest-readonly",
        "mutations": [],
        "evidence": bundle,
        "decision": new_decision,
        "extra": {"sources": sources, "notes": notes},
        "retest_of": old_id,
        "retest_sources": sources,
    }
    new_file = write_incident(logs, new_incident)

    append_audit(logs, {
        "ts": new_ts,
        "trigger": "retest",
        "incident_id": new_id,
        "retest_of": old_id,
        "diagnosis": new_decision.get("diagnosis"),
        "confidence": new_decision.get("confidence"),
        "action": new_decision.get("action"),
        "requires_approval": new_decision.get("requires_approval", True),
    })

    # --- 旧记录追加复测摘要并写回 ---
    summary = {
        "ts": new_ts,
        "incident_id": new_id,
        "status": comparison["status"],
        "label": comparison["label"],
        "old_diagnosis": comparison["old_diagnosis"],
        "new_diagnosis": comparison["new_diagnosis"],
        "sources": dict(sources),
    }
    retests = incident.get("retests")
    if not isinstance(retests, list):
        retests = []
        incident["retests"] = retests
    retests.append(summary)
    Path(incident_file).write_text(json.dumps(incident, ensure_ascii=False, indent=2), encoding="utf-8")

    return {
        "ok": True,
        "old_incident_id": old_id,
        "new_incident_id": new_id,
        "new_incident_file": str(new_file),
        "comparison": comparison,
        "sources": sources,
        "notes": notes,
    }
