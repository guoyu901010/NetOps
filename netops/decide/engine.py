"""Decision engine: evidence bundle -> decision.v1 dict.

The engine never invents action codes: it maps the diagnosis category through
the user-supplied action table, otherwise escalates with ``ESCALATE``.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from . import table as table_mod
from .advice import advice_for
from .rules_common import CONF_RANK, Draft, higher_confidence
from .rules_device import classify_device
from .rules_endpoint import classify_endpoint
from .rules_pcap import classify_pcap

SCHEMA_KIND = {
    "netops.evidence.v2": "endpoint",
    "netops.device-evidence.v1": "device",
    "netops.pcap-evidence.v1": "pcap",
}
KIND_ORDER = ("endpoint", "device", "pcap")
CLASSIFIERS = {"endpoint": classify_endpoint, "device": classify_device, "pcap": classify_pcap}


def normalize_evidence(evidence: dict[str, Any]) -> dict[str, dict]:
    if not isinstance(evidence, dict):
        return {}
    kind = SCHEMA_KIND.get(evidence.get("schema"))
    if kind:
        return {kind: evidence}
    return {k: evidence[k] for k in KIND_ORDER if isinstance(evidence.get(k), dict)}


def classify_bundle(bundle: dict[str, dict]) -> tuple[list[Draft], list[str]]:
    drafts: list[Draft] = []
    rule_errors: list[str] = []
    for kind in KIND_ORDER:
        ev = bundle.get(kind)
        if ev is None:
            continue
        try:
            drafts.append(CLASSIFIERS[kind](ev))
        except Exception as exc:  # malformed evidence must not crash diagnosis
            rule_errors.append(f"{kind}: 规则执行失败 {type(exc).__name__}: {exc}")
    return drafts, rule_errors


def decide(evidence: dict[str, Any], table_path: str | Path | None = None,
           table: dict | None = None) -> dict[str, Any]:
    bundle = normalize_evidence(evidence)
    drafts, rule_errors = classify_bundle(bundle)

    if not drafts:
        diag, conf, evid, hint = "未知", "low", (rule_errors or ["证据为空或无法识别 schema"]), {}
    else:
        non = [d for d in drafts if d.diagnosis != "正常"]
        if not non:
            healthy = [d for d in drafts if d.diagnosis == "正常"]
            diag = "正常"
            conf = "high" if all(d.confidence == "high" for d in healthy) else "medium"
            evid = [e for d in healthy for e in d.evidence]
            hint: dict[str, Any] = {}
        else:
            diag = non[0].diagnosis
            same = [d for d in non if d.diagnosis == diag]
            others = sorted({d.diagnosis for d in non if d.diagnosis != diag})
            evid = []
            conf = "low"
            hint = {}
            for d in same:
                evid.extend(d.evidence)
                conf = higher_confidence(conf, d.confidence)
                hint.update(d.params_hint)
            if others:
                if CONF_RANK.get(conf, 0) >= 2:
                    conf = "medium"
                evid.append("conflict: 其他层给出不同诊断: " + ", ".join(others))
    if rule_errors:
        evid.extend(rule_errors)

    table_error = None
    if table is None:
        if table_path is not None:
            table, table_error = table_mod.load_table(table_path)
        else:
            table_error = "动作码表未提供"

    action = None
    action_params: dict[str, Any] = {}
    rollback = "无（未执行任何变更）"
    entry = None

    if diag == "正常":
        code, entry = table_mod.lookup(table, "正常") if table else (None, None)
        if code and entry:
            action = code
            action_params = table_mod.filter_params(entry, {})
            rollback = entry.get("rollback") or "无（未执行任何变更）"
    else:
        if table is None:
            action = table_mod.ESCALATE
            action_params = {"missing": [table_error or "动作码表未提供"]}
        else:
            code, entry = table_mod.lookup(table, diag)
            if code is None or entry is None:
                action = table_mod.ESCALATE
                action_params = {"missing": [f"动作码表未覆盖类别: {diag}"]}
            else:
                action = code
                action_params = table_mod.filter_params(entry, hint)
                rollback = entry.get("rollback") or "无（待用户动作码表补充）"

    advice = advice_for(diag)
    if entry and entry.get("advice"):
        raw = entry["advice"]
        advice = [raw] if isinstance(raw, str) else [str(x) for x in raw]

    return {
        "diagnosis": diag,
        "confidence": conf,
        "evidence": evid,
        "advice": advice,
        "action": action,
        "action_params": action_params,
        "rollback_plan": rollback,
        "requires_approval": True,
    }
