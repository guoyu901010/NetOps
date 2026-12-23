"""Pure presentation helpers for the NetOps GUI (no Tk imports, unit-testable).

Everything here turns netops evidence / decisions / incidents into plain
strings or tuples that the tkinter widgets in ``app.py`` render.
"""
from __future__ import annotations

import datetime as _dt
import ipaddress
import json
import math
import re
from typing import Any

from ..bundle import redact_secrets

CONF_ZH = {"high": "可信度 高", "medium": "可信度 中", "low": "可信度 低"}
SEV_ZH = {"error": "错误", "warning": "警告", "note": "提示"}
HIST_STATUS_ZH = {"open": "未处理", "done": "已处理", "ignored": "已忽略"}
EXEC_STATUS_ZH = {
    "applied": "已执行",
    "rolled_back": "已回滚",
    "failed": "失败",
    "refused": "已拒绝",
    "dry_run": "演练（未执行）",
    "not_supported": "不支持",
}
RETEST_SOURCE_ZH = {"endpoint": "端点", "device": "设备", "pcap": "抓包"}
RETEST_SOURCE_STATUS_ZH = {"refreshed": "已重新采集", "reused": "沿用上次", "error": "失败"}


def fmt_conf(c: str) -> str:
    return CONF_ZH.get(c, f"可信度 {c}")


def status_zh(status: str | None) -> str:
    return HIST_STATUS_ZH.get(status or "open", "未处理")


# --------------------------------------------------------------------------
# endpoint
# --------------------------------------------------------------------------

def endpoint_rows(ev: dict) -> list[tuple[str, str, str, str]]:
    """Rows (检查项, 状态, 说明, tag) for the endpoint evidence."""
    rows: list[tuple[str, str, str, str]] = []
    link = ev.get("link") or {}
    phys = [a for a in (link.get("adapters") or []) if not a.get("is_virtual")]
    up = [a for a in phys if a.get("up")]
    if up:
        rows.append(("网卡链路", "正常", "；".join(f"{a.get('name')} 已连接（{a.get('speed', '')}）" for a in up), "ok"))
    else:
        rows.append(("网卡链路", "异常", "没有可用的物理网卡", "bad"))

    net = ev.get("network") or {}
    routes = net.get("default_routes") or []
    gw = net.get("gateway") or {}
    if not routes:
        rows.append(("默认路由", "异常", "没有默认路由", "bad"))
    elif gw.get("ping"):
        rows.append(("默认路由 / 网关", "正常",
                     f"经 {routes[0].get('nexthop')}（{routes[0].get('interface')}）出网，网关可达", "ok"))
    else:
        rows.append(("默认路由 / 网关", "异常", f"网关 {gw.get('ip')} ping 不通", "bad"))

    queries = (net.get("dns") or {}).get("queries") or {}
    failed = [d for d, v in queries.items() if not v.get("ok")]
    if queries and not failed:
        rows.append(("DNS 解析", "正常", f"{len(queries)}/{len(queries)} 个域名解析成功", "ok"))
    elif queries:
        rows.append(("DNS 解析", "异常", f"{len(failed)}/{len(queries)} 个域名解析失败：" + "、".join(failed[:4]), "bad"))
    else:
        rows.append(("DNS 解析", "未知", "未采集到 DNS 结果", "warn"))

    proxy = ev.get("proxy") or {}
    wininet = proxy.get("wininet") or {}
    ports = proxy.get("ports") or []
    if int(wininet.get("enable") or 0) == 1:
        listening = next((p for p in ports if p.get("listen")), None)
        if listening:
            rows.append(("系统代理", "正常",
                         f"已启用 {wininet.get('server')}，监听进程：{listening.get('owner') or '未知'}", "ok"))
        else:
            rows.append(("系统代理", "异常", f"已启用 {wininet.get('server')}，但该端口没有程序在监听", "bad"))
    else:
        rows.append(("系统代理", "正常", "未启用系统代理", "ok"))

    app = ev.get("app") or {}
    tcp = app.get("tcp") or []
    https = app.get("https") or []
    tcp_ok = [t for t in tcp if t.get("ok")]
    https_ok = [h for h in https if h.get("ok")]
    if tcp_ok or https_ok:
        rows.append(("外网连通性", "正常",
                     f"TCP 测试 {len(tcp_ok)}/{len(tcp)} 通过，HTTPS 测试 {len(https_ok)}/{len(https)} 成功", "ok"))
    else:
        rows.append(("外网连通性", "异常", "TCP 与 HTTPS 测试全部失败", "bad"))
    return rows


# --------------------------------------------------------------------------
# device
# --------------------------------------------------------------------------

def device_summary_text(ev: dict) -> str:
    meta = ev.get("meta") or {}
    return (f"设备：{meta.get('device') or '未知'}　厂家：{meta.get('vendor_label') or meta.get('vendor') or '未识别'}　"
            f"版本：{meta.get('version') or '未知'}　VLAN 数：{len(ev.get('vlans') or [])}　"
            f"接口数：{len(ev.get('interfaces') or {})}")


def device_overview_rows(ev: dict) -> list[tuple[str, str]]:
    """(label, value) rows for the 配置概况 panel."""
    try:
        from ..device.analysis import config_overview
        return list(config_overview(ev))
    except Exception:
        return []


def device_problem_rows(ev: dict, decision: dict | None = None) -> list[tuple[str, str, str, str]]:
    """(级别, 问题, 说明, tag) rows for the 发现的问题 table; always >= 1 row."""
    try:
        from ..device.analysis import SEV_ZH, config_problems
        problems = config_problems(ev, decision)
    except Exception:
        problems = []
    if not problems:
        return [("正常", "未发现问题", "配置符合常见最佳实践，未发现端口/VLAN/Trunk/STP/路由问题", "ok")]
    tag_of = {"error": "bad", "warning": "warn", "note": "note"}
    return [(SEV_ZH.get(p.get("severity", "note"), p.get("severity", "")), p.get("item", ""),
             p.get("detail", ""), tag_of.get(p.get("severity", "note"), "note")) for p in problems]


COMPLIANCE_OK_TEXT = ("未发现 Telnet / SNMP 明文团体名 / HTTP 明文管理 / 明文口令 / 默认管理 VLAN / "
                       "过宽 Trunk / STP 防护缺失等问题。")


def device_compliance_rows(ev: dict) -> list[tuple[str, str, str, str]]:
    """(级别, 风险, 说明, tag) rows for the device compliance section; always >= 1 row.

    Findings come from ``netops.device.compliance`` (imported lazily so the GUI
    still loads if that module is unavailable). ``detail`` is the full
    :func:`compliance_detail_text` (detail + advice + suggested commands).
    A clean device yields one green "正常" row.
    """
    try:
        from ..device.analysis import SEV_ZH
        from ..device.compliance import compliance_detail_text, compliance_findings
        # Old incidents may still carry raw SNMP community / SNMPv3 secret lines
        # in their evidence; never show those verbatim in the GUI.
        findings = redact_secrets(compliance_findings(ev))
    except Exception:
        return []
    if not isinstance(findings, list):
        findings = []
    tag_of = {"error": "bad", "warning": "warn", "note": "note"}
    rows: list[tuple[str, str, str, str]] = []
    for f in findings:
        if not isinstance(f, dict):
            continue
        sev = str(f.get("severity") or "note")
        try:
            detail = str(compliance_detail_text(f) or "")
        except Exception:
            detail = str(f.get("detail") or "")
        rows.append((SEV_ZH.get(sev, sev), str(f.get("title") or f.get("id") or ""),
                     detail, tag_of.get(sev, "note")))
    if not rows:
        if findings:
            # findings existed but none was a usable dict -> treat as unavailable
            return []
        return [("正常", "未发现明显合规风险", COMPLIANCE_OK_TEXT, "ok")]
    return rows


def device_verdict_text(ev: dict, decision: dict | None = None) -> str:
    """配置总结 text shown above the detail tables."""
    try:
        from ..device.analysis import config_summary
        return "配置总结：" + config_summary(ev, decision)
    except Exception:
        return ""


def device_worst_severity(ev: dict, decision: dict | None = None) -> str:
    """'ok' | 'warn' | 'bad' based on the problems found."""
    try:
        from ..device.analysis import config_problems
        problems = config_problems(ev, decision)
    except Exception:
        problems = []
    if any(p.get("severity") == "error" for p in problems):
        return "bad"
    if problems:
        return "warn"
    return "ok"


def _batch_timeout_state(item: dict) -> str:
    """Label for a batch placeholder: cancelled / per-device timeout / hard timeout."""
    if item.get("cancelled"):
        return "已取消"
    if item.get("timed_out"):
        return "单设备超时" if item.get("timeout_scope") == "per_device" else "硬超时"
    return ""


def batch_item_summary_text(item: dict) -> str:
    """Multi-line summary + problem list for a selected batch item."""
    if not isinstance(item, dict):
        return ""
    item = redact_secrets(item)
    lines: list[str] = []
    state = _batch_timeout_state(item)
    error = item.get("error")
    if state:
        # Placeholder item: the device was never collected, so there is no real
        # config summary / problem list.  Say why instead of showing a bogus
        # "分析失败" / clean-compliance result for a device we never read.
        text = f"采集未完成：{state}"
        if error:
            text += f"（{error}）"
        return text
    summary = item.get("summary")
    if summary:
        lines.append("配置总结：" + str(summary))
    problems = item.get("problems") or []
    if problems:
        lines.append("")
        lines.append(f"发现的问题（{len(problems)}）：")
        sev_zh = {"error": "错误", "warning": "警告", "note": "提示"}
        for p in problems[:20]:
            if isinstance(p, dict):
                lines.append(f"  【{sev_zh.get(p.get('severity'), p.get('severity'))}】{p.get('item', '')}：{p.get('detail', '')}")
        if len(problems) > 20:
            lines.append(f"  …共 {len(problems)} 项")
    elif error:
        lines.append("")
        lines.append("分析失败：" + str(error))
    compliance = item.get("compliance")
    if isinstance(compliance, list):
        if compliance:
            lines.append("")
            lines.append(f"合规检查（{len(compliance)} 项）：")
            for f in compliance:
                if isinstance(f, dict):
                    sev = str(f.get("severity") or "note")
                    lines.append(f"  【{SEV_ZH.get(sev, sev)}】{f.get('title', '')}：{f.get('detail', '')}")
        else:
            lines.append("合规检查：未发现明显合规风险。")
    return "\n".join(lines)


def device_check_rows(ev: dict, allow_contains=None) -> list[tuple[str, str, str, str]]:
    """Rows (检查项, 状态, 说明, tag) for a single device evidence bundle."""
    if allow_contains is None:
        from ..device.huawei_vrp import allow_contains as _allow  # local import: vendor module

        allow_contains = _allow
    rows: list[tuple[str, str, str, str]] = []
    ifaces = ev.get("interfaces") or {}
    stp = ev.get("stp") or {}
    stp_off = stp.get("disabled_ports") or []
    if stp.get("mode") == "disabled":
        rows.append(("STP 配置", "警告", "设备全局关闭 STP（no spanning-tree）", "warn"))
    elif stp_off:
        rows.append(("STP 配置", "警告", f"{len(stp_off)} 个端口关闭了 STP：" + "、".join(stp_off[:8]), "warn"))
    else:
        rows.append(("STP 配置", "正常", "未发现关闭 STP 的端口", "ok"))
    trunk_bad = []
    for name, i in ifaces.items():
        if i.get("link_type") == "trunk":
            allow = i.get("allow_pass") or []
            pvid = i.get("pvid")
            if not allow:
                trunk_bad.append(f"{name}（未配置 allow-pass）")
            elif pvid is not None and not allow_contains(allow, pvid):
                trunk_bad.append(f"{name}（pvid {pvid} 不在放通列表）")
    if trunk_bad:
        rows.append(("Trunk 配置", "异常", f"{len(trunk_bad)} 个 Trunk 口不一致：" + "、".join(trunk_bad[:5]), "bad"))
    else:
        rows.append(("Trunk 配置", "正常", "所有 Trunk 口的 pvid 都在 allow-pass 范围内", "ok"))
    routing = ev.get("routing") or {}
    if routing.get("has_default_route") or routing.get("dynamic_protocols"):
        parts = []
        if routing.get("default_routes"):
            parts.append("默认路由：" + "、".join(routing["default_routes"][:2]))
        if routing.get("dynamic_protocols"):
            parts.append("动态协议：" + "、".join(routing["dynamic_protocols"]))
        rows.append(("路由配置", "正常", "；".join(parts), "ok"))
    else:
        l3 = sum(1 for i in ifaces.values() if i.get("ip") or i.get("kind") in ("vlanif", "loopback"))
        if l3:
            rows.append(("路由配置", "警告", f"{l3} 个三层接口，但未发现默认路由/动态路由协议（若无需三层转发可忽略）", "warn"))
        else:
            rows.append(("路由配置", "正常", "未发现三层接口，无需检查路由", "ok"))
    rows.append(("配置解析", "正常", f"已解析 {len(ifaces)} 个接口、{len(ev.get('vlans') or [])} 个 VLAN", "ok"))
    return rows


def batch_row_values(item: dict) -> tuple[str, str, str, str, str, str]:
    """(文件, 设备, 厂家, 诊断, 可信度, 动作码) for one analyze_device_files item."""
    file_name = str(item.get("file") or "")
    try:
        from pathlib import PurePath

        file_name = PurePath(file_name).name or file_name
    except Exception:
        pass
    state = _batch_timeout_state(item)
    if state or item.get("error"):
        return (file_name, str(item.get("device") or "-"), str(item.get("vendor_label") or item.get("vendor") or "-"),
                state or "分析失败", "", "—")
    diagnosis = str(item.get("diagnosis") or "未知")
    conf = fmt_conf(item.get("confidence") or "")
    action = str(item.get("action") or "无需处理")
    return (file_name, str(item.get("device") or "-"), str(item.get("vendor_label") or item.get("vendor") or "-"),
            diagnosis, conf, action)


def batch_row_tag(item: dict) -> str:
    if item.get("cancelled") or item.get("timed_out"):
        return "warn"
    if item.get("error"):
        return "bad"
    diag = str(item.get("diagnosis") or "")
    if diag == "正常":
        return "ok"
    if item.get("action") == "ESCALATE":
        return "warn"
    return "bad"


def batch_item_decision(item: dict) -> dict:
    """Return a DecisionCard-compatible decision dict for a batch item."""
    state = _batch_timeout_state(item)
    d = item.get("decision")
    if isinstance(d, dict) and d.get("diagnosis") and not state:
        return d
    advice = item.get("advice")
    if isinstance(advice, str):
        advice = [advice] if advice else []
    evidence = item.get("evidence")
    if not isinstance(evidence, list):
        evidence = []
    error = item.get("error")
    if state:
        # Cancelled / timed-out devices were never collected: keep the error as
        # evidence, but lead with the real reason instead of "分析失败".
        if error:
            evidence = [f"采集未完成（{state}）：{error}"] + evidence
        diagnosis = state
    else:
        if error:
            evidence = [f"分析失败：{error}"] + evidence
        diagnosis = item.get("diagnosis") or ("分析失败" if error else "未知")
    if state and isinstance(d, dict):
        d = dict(d)
        d["diagnosis"] = diagnosis
        d["evidence"] = evidence
        d.setdefault("advice", advice or [])
        return d
    return {
        "diagnosis": diagnosis,
        "confidence": item.get("confidence") or "",
        "evidence": evidence,
        "advice": advice or [],
        "action": item.get("action"),
        "action_params": item.get("action_params") or {},
        "rollback_plan": item.get("rollback_plan") or "",
    }


# --------------------------------------------------------------------------
# pcap
# --------------------------------------------------------------------------

def pcap_tile_values(ev: dict) -> dict[str, dict]:
    """{tile_key: {"text": str, "color": str|None}} for the five summary tiles."""
    m = ev.get("meta") or {}
    dns = ev.get("dns") or {}
    experts = ev.get("experts") or []
    if any(e.get("severity") == "error" for e in experts):
        expert_color: str | None = "#f85149"
    elif experts:
        expert_color = "#d29922"
    else:
        expert_color = None
    return {
        "packets": {"text": str(m.get("packets", 0)), "color": None},
        "duration": {"text": f"{float(m.get('duration_s') or 0):.1f} 秒", "color": None},
        "convs": {"text": str(len(ev.get("conversations") or [])), "color": None},
        "dns": {"text": f"{dns.get('query_count', 0)}/{dns.get('response_count', 0)}", "color": None},
        "experts": {"text": str(len(experts)), "color": expert_color},
    }


def pcap_expert_rows(ev: dict, limit: int = 200) -> list[tuple[str, str, str, str]]:
    rows = []
    for e in (ev.get("experts") or [])[:limit]:
        sev = e.get("severity", "note")
        rows.append((SEV_ZH.get(sev, sev), str(e.get("code", "")), str(e.get("summary", "")), sev))
    return rows


def _fmt_pkt_ts(ts: Any) -> str:
    """Local-time text for an epoch-seconds packet timestamp; '' when absent."""
    try:
        value = float(ts)
    except (TypeError, ValueError):
        return ""
    if not math.isfinite(value) or value <= 0:
        return ""
    try:
        dt = _dt.datetime.fromtimestamp(value)
        return dt.strftime("%Y-%m-%d %H:%M:%S.") + f"{dt.microsecond // 1000:03d}"
    except (OverflowError, OSError, ValueError):
        return f"{value:.3f}"


def pcap_expert_anchor(expert: dict) -> str:
    """Anchor line for one pcap expert finding, e.g. ``帧 #12 · 时间 2023-11-15 06:13:20.000``.

    ``frame`` is the 1-based capture frame and ``ts`` the epoch-seconds
    timestamp of the packet that triggered the finding. Parts that are
    genuinely unavailable (missing / 0) are omitted, so the result is ``''``
    when the finding carries neither.
    """
    if not isinstance(expert, dict):
        return ""
    parts: list[str] = []
    try:
        frame = int(expert.get("frame") or 0)
    except (TypeError, ValueError):
        frame = 0
    if frame > 0:
        parts.append(f"帧 #{frame}")
    when = _fmt_pkt_ts(expert.get("ts"))
    if when:
        parts.append("时间 " + when)
    return " · ".join(parts)


def pcap_conv_rows(ev: dict, limit: int = 10) -> list[tuple[str, str, str, Any, Any]]:
    rows = []
    for c in (ev.get("conversations") or [])[:limit]:
        eps = c.get("endpoints") or []
        a = eps[0] if len(eps) > 0 else ""
        b = eps[1] if len(eps) > 1 else ""
        rows.append((str(c.get("proto", "")), str(a), str(b), c.get("packets", 0), c.get("bytes", 0)))
    return rows


def _ep_ip(endpoint: str) -> str:
    """Best-effort host part of an endpoint like '1.2.3.4:443'."""
    ep = str(endpoint or "")
    if ep.startswith("[") and "]" in ep:  # [ipv6]:port
        return ep[1:ep.index("]")]
    if ep.count(":") == 1:
        return ep.split(":", 1)[0]
    return ep


# ---- pcap quality metrics (tolerant of legacy evidence without these fields) ----

_PCAP_METRIC_MISSING = "—（旧证据无此指标）"
_IP_TOKEN_RE = re.compile(r"\[[^\[\]\s]+\]|[0-9A-Fa-f:.]+")


def _metric_num(value: Any, default: float = 0.0) -> float:
    """Best-effort finite float for a metric field (None / strings tolerated)."""
    try:
        out = float(value)
    except (TypeError, ValueError):
        return default
    return out if math.isfinite(out) else default


def _metric_count_text(value: Any) -> str:
    """Render a count without a gratuitous trailing '.0' (e.g. 12.0 -> '12')."""
    num = _metric_num(value)
    if float(num).is_integer():
        return str(int(num))
    return f"{num:g}"


def _metric_threshold_text(value: Any, default: float) -> str:
    num = _metric_num(value, default)
    if float(num).is_integer():
        return str(int(num))
    return f"{num:g}"


def _pcap_latency_text(stats: Any, *, empty_text: str, default_threshold_ms: float) -> str:
    """One latency summary line body (DNS or TCP connect RTT).

    ``stats`` is absent on legacy evidence -> explanatory dash. When present
    but it saw no samples -> ``empty_text``. Otherwise avg/P95/max plus an
    optional slow-count suffix using the analyzer's own threshold.
    """
    if not isinstance(stats, dict):
        return _PCAP_METRIC_MISSING
    samples = _metric_num(stats.get("samples"))
    if samples <= 0:
        return empty_text
    avg = _metric_num(stats.get("avg_ms"))
    p95 = _metric_num(stats.get("p95_ms"))
    max_ms = _metric_num(stats.get("max_ms"))
    text = (f"平均 {avg:.1f} ms · P95 {p95:.1f} ms · 最大 {max_ms:.1f} ms · "
            f"样本 {_metric_count_text(samples)}")
    slow_count = _metric_num(stats.get("slow_count"))
    if slow_count > 0:
        threshold = _metric_threshold_text(stats.get("slow_threshold_ms"), default_threshold_ms)
        text += f"（≥{threshold}ms {_metric_count_text(slow_count)} 条）"
    return text


def _slow_flow_text(flow: Any) -> str | None:
    """One slow-flow item: '<proto> <ep0> ⇄ <ep1> · <duration_s>s · <kbps> kbps'."""
    if not isinstance(flow, dict):
        return None
    proto = str(flow.get("proto") or "?")
    eps = flow.get("endpoints") or []
    if not isinstance(eps, (list, tuple)):
        eps = []
    ep0 = str(eps[0]) if len(eps) > 0 else ""
    ep1 = str(eps[1]) if len(eps) > 1 else ""
    duration_s = _metric_num(flow.get("duration_s"))
    kbps = _metric_num(flow.get("throughput_kbps"))
    return f"{proto} {ep0} ⇄ {ep1} · {duration_s:.2f}s · {kbps:.1f} kbps"


def pcap_metrics_rows(ev: dict) -> list[tuple[str, str]]:
    """Three quality-metric rows for the pcap page: DNS latency, TCP RTT, slow flows.

    Old evidence lacking these new analyzer keys still renders (each missing
    metric gets an explanatory dash instead of crashing or showing zeros).
    """
    ev = ev if isinstance(ev, dict) else {}
    dns = ev.get("dns") if isinstance(ev.get("dns"), dict) else {}
    tcp = ev.get("tcp") if isinstance(ev.get("tcp"), dict) else {}

    dns_text = _pcap_latency_text(dns.get("latency_ms"), empty_text="无 DNS 响应样本",
                                  default_threshold_ms=200.0)
    tcp_text = _pcap_latency_text(tcp.get("connect_rtt_ms"), empty_text="无 TCP 建连样本",
                                  default_threshold_ms=1000.0)

    flows = tcp.get("slow_flows")
    if not isinstance(flows, list):
        slow_text = _PCAP_METRIC_MISSING
    else:
        parts = [row for row in (_slow_flow_text(f) for f in flows[:3]) if row]
        slow_text = "；".join(parts) if parts else "无明显慢流"
    return [("DNS 响应耗时", dns_text), ("TCP 建连 RTT", tcp_text), ("慢流 Top", slow_text)]


def pcap_metrics_text(ev: dict) -> str:
    """Multi-line text for the pcap page's '质量指标' card."""
    return "\n".join(f"{label}：{value}" for label, value in pcap_metrics_rows(ev))


# ---- pcap expert card -> matching conversation ----

def _ip_norm(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(str(value).strip().strip("[]")))
    except ValueError:
        return None


def _flow_ip_tokens(flow: str) -> set[str]:
    """Normalised IP tokens found in a flow description (IPv4 + IPv6 safe)."""
    found: set[str] = set()
    for match in _IP_TOKEN_RE.finditer(flow):
        raw = match.group(0)
        candidates = [raw]
        if raw.startswith("[") and raw.endswith("]"):
            candidates.append(raw[1:-1])
        else:
            stripped = raw.strip(":")
            candidates.extend([stripped, _ep_ip(raw), _ep_ip(stripped)])
        for cand in candidates:
            norm = _ip_norm(cand)
            if norm:
                found.add(norm)
    return found


def _endpoint_ip_tokens(endpoint: str) -> set[str]:
    """Normalised IP(s) an endpoint can refer to (bracketed or bare IPv6)."""
    tokens: set[str] = set()
    norm = _ip_norm(_ep_ip(endpoint))
    if norm:
        tokens.add(norm)
    ep = str(endpoint or "")
    if ep.count(":") > 1 and not ep.startswith("["):
        # Bare IPv6 endpoints are written 'addr:port' (ambiguous): also allow
        # the address with the trailing numeric port stripped.
        host, _, port = ep.rpartition(":")
        if port.isdigit() and ":" in host:
            hnorm = _ip_norm(host)
            if hnorm:
                tokens.add(hnorm)
    return tokens


def _endpoint_in_flow(endpoint: str, flow: str) -> bool:
    """True when ``endpoint`` occurs in ``flow`` as a whole token.

    Guards against prefix matches such as '1.1.1.1' inside '1.1.1.10' or
    '10.0.0.5:443' inside '10.0.0.5:4430'.
    """
    if not endpoint or not flow:
        return False
    start = 0
    while True:
        pos = flow.find(endpoint, start)
        if pos < 0:
            return False
        before = flow[pos - 1] if pos > 0 else ""
        after_pos = pos + len(endpoint)
        after = flow[after_pos] if after_pos < len(flow) else ""
        if not (before and (before.isalnum() or before in "._%:")) and \
           not (after and (after.isalnum() or after in "._%:")):
            return True
        start = pos + 1


def pcap_expert_click_target(ev: dict, expert: dict) -> int | None:
    """Best matching conversation index for an expert finding's ``flow``.

    Matches either an exact conversation endpoint inside the flow text, or
    an endpoint IP token found in the flow (IPv4 / IPv6 literal, ports
    optional, '<->' and '->' flows alike). The conversation matching the most
    endpoints wins; ties go to the first conversation in list order. Summary
    findings without a flow (or whose flow matches nothing) return None.
    """
    if not isinstance(ev, dict) or not isinstance(expert, dict):
        return None
    flow = str(expert.get("flow") or "").strip()
    if not flow:
        return None
    convs = ev.get("conversations")
    if not isinstance(convs, list):
        return None
    flow_ips = _flow_ip_tokens(flow)
    best_idx: int | None = None
    best_score: tuple[int, int] | None = None
    for idx, conv in enumerate(convs):
        if not isinstance(conv, dict):
            continue
        eps = conv.get("endpoints") or []
        if not isinstance(eps, (list, tuple)):
            continue
        exact_hits = 0
        ip_hits = 0
        seen_exact: set[str] = set()
        seen_ip: set[str] = set()
        for ep in eps:
            ep_s = str(ep or "")
            if not ep_s:
                continue
            if _endpoint_in_flow(ep_s, flow):
                if ep_s not in seen_exact:
                    seen_exact.add(ep_s)
                    exact_hits += 1
                continue
            ep_ips = _endpoint_ip_tokens(ep_s)
            if ep_ips and ep_ips & flow_ips and ep_s not in seen_ip:
                seen_ip.add(ep_s)
                ip_hits += 1
        if exact_hits + ip_hits <= 0:
            continue
        score = (exact_hits, exact_hits + ip_hits)
        if best_score is None or score > best_score:
            best_idx, best_score = idx, score
    return best_idx


def _frame_ts_text(ts: Any) -> str:
    try:
        return _dt.datetime.fromtimestamp(float(ts)).strftime("%H:%M:%S.%f")[:-3]
    except Exception:
        return "-"


def conv_frames_text(conv: dict) -> str:
    """Frame list for one conversation (first 100 frames kept by the analyzer)."""
    frames = conv.get("frames") or []
    if not isinstance(frames, list) or not frames:
        return ""
    try:
        total = int(conv.get("frames_total", conv.get("packets", len(frames))))
    except Exception:
        total = len(frames)
    lines = ["", f"帧列表（显示前 {len(frames)} 帧 / 共 {total} 个包）："]
    for fr in frames[:100]:
        if not isinstance(fr, dict):
            continue
        src = str(fr.get("src") or "?")
        dst = str(fr.get("dst") or "?")
        if fr.get("sport") is not None:
            src += f":{fr.get('sport')}"
        if fr.get("dport") is not None:
            dst += f":{fr.get('dport')}"
        flags = str(fr.get("flags") or "-")
        lines.append(
            f"  #{fr.get('frame', '?')}  {_frame_ts_text(fr.get('ts'))}  "
            f"{int(fr.get('size') or 0)} B  负载 {int(fr.get('payload_len') or 0)} B  "
            f"{src} → {dst}  {flags}  {fr.get('summary') or ''}"
        )
    if total > len(frames):
        lines.append(f"  …共 {total} 个包，仅保留前 {len(frames)} 帧")
    return "\n".join(lines)


def conv_stream_text(conv: dict) -> str:
    """TCP reassembly summary for one conversation (when the analyzer provided it)."""
    st = conv.get("stream")
    if not isinstance(st, dict):
        return ""
    lines = [
        "", "TCP 流重组摘要：",
        f"  段数 {st.get('segments', 0)} · 去重字节 {st.get('bytes', 0)} · "
        f"重传 {st.get('retransmissions', 0)} · 乱序 {st.get('out_of_order', 0)} · "
        f"缺口 {st.get('gaps', 0)}",
    ]
    req = st.get("http_request")
    if req:
        lines.append("  HTTP 请求行：" + str(req))
    payload = st.get("first_payload")
    if payload:
        lines.append("  首段负载预览：" + str(payload))
    return "\n".join(lines)


def conv_detail_text(ev: dict, conv: dict) -> str:
    """Human-readable drill-down for one conversation (endpoints, DNS, experts)."""
    eps = [str(e) for e in (conv.get("endpoints") or []) if e]
    proto = conv.get("proto") or "?"
    duration = conv.get("duration_s")
    try:
        duration_s = f"{float(duration):3f}".rstrip("0").rstrip(".") + " 秒"
    except Exception:
        duration_s = "-"
    lines = [
        f"协议：{proto}",
        "端点：" + ("  <->  ".join(eps) if eps else "-"),
        f"数据包：{conv.get('packets', 0)} 个　字节：{conv.get('bytes', 0)}",
        f"持续时间：{duration_s}",
    ]
    if conv.get("first") is not None and conv.get("last") is not None:
        try:
            lines.append(f"首包/末包时间戳：{float(conv['first']):.3f} → {float(conv['last']):.3f}")
        except Exception:
            pass
    ips = [ip for ip in (_ep_ip(e) for e in eps) if ip]

    def _matches(text: str) -> bool:
        t = str(text or "")
        if not t:
            return False
        for ep in eps:
            if ep and ep in t:
                return True
        for ip in ips:
            if ip and ip in t:
                return True
        return False

    records = ((ev.get("dns") or {}).get("records")) or []
    dns_hits = [r for r in records if _matches(r.get("client")) or _matches(r.get("server"))]
    lines += ["", f"相关 DNS 记录（{len(dns_hits)} 条）："]
    if dns_hits:
        for r in dns_hits[:60]:
            kind = r.get("kind") or "?"
            answers = r.get("answers") or []
            tail = (" → " + "; ".join(str(a) for a in answers)) if answers else ""
            rcode = f" [{r.get('rcode')}]" if r.get("rcode") else ""
            lines.append(f"  #{r.get('frame', '?')} {kind} {r.get('client', '')} → {r.get('server', '')} "
                         f"{r.get('qname', '')} (type {r.get('qtype', '?')}){rcode}{tail}")
        if len(dns_hits) > 60:
            lines.append(f"  …共 {len(dns_hits)} 条，仅显示前 60 条")
    else:
        lines.append("  （无）")

    experts = ev.get("experts") or []
    exp_hits = [e for e in experts if _matches(e.get("flow"))]
    lines += ["", f"相关异常发现（{len(exp_hits)} 条）："]
    if exp_hits:
        for e in exp_hits[:60]:
            sev = SEV_ZH.get(e.get("severity"), e.get("severity") or "")
            anchor = pcap_expert_anchor(e) or f"#{e.get('frame', '?')}"
            lines.append(f"  [{sev}] {e.get('code', '')}  {anchor}  {e.get('summary', '')}"
                         f"\n      流：{e.get('flow', '')}")
        if len(exp_hits) > 60:
            lines.append(f"  …共 {len(exp_hits)} 条，仅显示前 60 条")
    else:
        lines.append("  （无）")
    extra = [part for part in (conv_stream_text(conv), conv_frames_text(conv)) if part]
    if extra:
        return "\n".join(lines) + "\n" + "\n".join(extra)
    return "\n".join(lines)


# --------------------------------------------------------------------------
# history
# --------------------------------------------------------------------------

def execution_events(incident: dict) -> list[dict]:
    """Normalised execution events in stored order.

    Prefers ``incident['execution_log']``; legacy incidents that only carry a
    single ``incident['execution']`` result get one synthetic ``apply`` entry.
    """
    if not isinstance(incident, dict):
        return []
    log = incident.get("execution_log")
    entries: list[dict] = []
    if isinstance(log, list) and log:
        for item in log:
            if not isinstance(item, dict):
                continue
            result = item.get("result")
            result = result if isinstance(result, dict) else {}
            kind = str(item.get("kind") or "apply")
            ts = item.get("ts") or result.get("finished_ts") or result.get("started_ts") or ""
            entries.append({"kind": kind, "ts": str(ts), "result": result})
        if entries:
            return entries
    legacy = incident.get("execution")
    if isinstance(legacy, dict) and legacy:
        ts = legacy.get("finished_ts") or legacy.get("started_ts") or incident.get("ts") or ""
        entries.append({"kind": "apply", "ts": str(ts), "result": legacy})
    return entries


def _exec_kind_zh(kind: str) -> str:
    return {"apply": "执行", "rollback": "回滚"}.get(kind, kind or "执行")


def execution_timeline_lines(incident: dict) -> list[str]:
    """Timeline lines for the history detail: one per stored execution event."""
    lines: list[str] = []
    for event in execution_events(incident):
        kind = str(event.get("kind") or "apply")
        res = event.get("result") or {}
        ts = str(event.get("ts") or res.get("finished_ts") or res.get("started_ts") or "-")
        status = str(res.get("status") or "")
        status_zh = EXEC_STATUS_ZH.get(status, status or "未知")
        action = res.get("action") or ("ROLLBACK" if kind == "rollback" else "-")
        detail = str(res.get("detail") or "").replace("\r\n", "\n").replace("\n", " ").strip()
        line = f"  [{ts}] {_exec_kind_zh(kind)} {action} → {status_zh}"
        if detail:
            line += f"：{detail}"
        lines.append(line)
        backup = res.get("backup_file")
        if backup:
            lines.append(f"      备份：{backup}")
    return lines


def retest_lines(incident: dict) -> list[str]:
    """Lines describing this incident's ``retest_of`` origin and ``retests`` log."""
    if not isinstance(incident, dict):
        return []
    lines: list[str] = []
    parent = incident.get("retest_of")
    if parent:
        lines.append(f"本记录为复测结果，复测自记录：{parent}")
    retests = incident.get("retests") or []
    if isinstance(retests, list):
        for r in retests:
            if not isinstance(r, dict):
                continue
            ts = r.get("ts") or "-"
            label = r.get("label") or r.get("status") or "复测"
            old = r.get("old_diagnosis") or "?"
            new = r.get("new_diagnosis") or "?"
            new_id = r.get("incident_id") or r.get("new_incident_id") or "?"
            lines.append(f"[{ts}] {label}（{old} → {new}） 新记录：{new_id}")
    return lines


def incident_summary_text(incident: dict) -> str:
    """Compact plain-text summary of an incident for the clipboard."""
    inc = incident if isinstance(incident, dict) else {}
    inc = redact_secrets(inc)
    dec = inc.get("decision") if isinstance(inc.get("decision"), dict) else {}
    conf = fmt_conf(str(dec.get("confidence") or "")) if dec.get("confidence") else "可信度 未知"
    lines = [
        f"记录编号：{inc.get('id') or '-'}",
        f"时间：{inc.get('ts') or '-'}",
        f"诊断结论：{dec.get('diagnosis') or '未知'}（{conf}）",
        f"建议动作：{dec.get('action') or '无需处理'}",
    ]
    evidence = dec.get("evidence") or []
    if isinstance(evidence, list) and evidence:
        lines.append("判断依据：")
        for e in evidence[:5]:
            lines.append(f"  • {e}")
        if len(evidence) > 5:
            lines.append(f"  …共 {len(evidence)} 条")
    advice = dec.get("advice") or []
    if isinstance(advice, list) and advice:
        lines.append("处理建议：")
        for i, a in enumerate(advice[:5], 1):
            lines.append(f"  {i}. {a}")
        if len(advice) > 5:
            lines.append(f"  …共 {len(advice)} 条")
    events = execution_events(inc)
    if events:
        last = events[-1]
        res = last.get("result") or {}
        status = str(res.get("status") or "")
        status_zh = EXEC_STATUS_ZH.get(status, status or "未知")
        kind = str(last.get("kind") or "apply")
        kind_zh = "回滚" if kind == "rollback" else "执行"
        action = res.get("action") or ("ROLLBACK" if kind == "rollback" else "")
        tail = f"{kind_zh} {action}".strip()
        lines.append(f"执行状态：{status_zh}（最近：{tail}）")
    return "\n".join(lines)


def retest_result_text(result: dict) -> str:
    """Messagebox text for the result of a retest run (tolerant of missing keys)."""
    if not isinstance(result, dict):
        return "复测结果：未获取到有效结果。"
    comparison = result.get("comparison") if isinstance(result.get("comparison"), dict) else {}
    summary = str(comparison.get("summary") or "").strip()
    label = str(comparison.get("label") or "").strip()
    lines: list[str] = []
    if result.get("ok"):
        lines.append("复测完成：" + (summary or label or "已完成"))
        if label and label not in summary:
            lines.append(f"对比结论：{label}")
    else:
        err = str(result.get("error") or result.get("detail") or "未知错误")
        lines.append(f"复测失败：{err}")
        if label:
            lines.append(f"对比结论：{label}")
    lines.append(f"原记录编号：{result.get('old_incident_id') or '?'}")
    lines.append(f"新记录编号：{result.get('new_incident_id') or '?'}")
    new_file = result.get("new_incident_file")
    if new_file:
        lines.append(f"新记录文件：{new_file}")
    sources = result.get("sources") if isinstance(result.get("sources"), dict) else {}
    if sources:
        lines.append("证据来源：")
        for key in ("endpoint", "device", "pcap"):
            if key in sources:
                state = str(sources.get(key) or "")
                lines.append(f"  {RETEST_SOURCE_ZH[key]}：{RETEST_SOURCE_STATUS_ZH.get(state, state or '未知')}")
        for key, state in sources.items():
            if key in RETEST_SOURCE_ZH:
                continue
            state_s = str(state or "")
            lines.append(f"  {key}：{RETEST_SOURCE_STATUS_ZH.get(state_s, state_s or '未知')}")
    notes = result.get("notes") or []
    if isinstance(notes, list) and notes:
        lines.append("说明：")
        for n in notes:
            lines.append(f"  - {n}")
    return "\n".join(lines)


def incident_detail_text(inc: dict, path: str, status_label: str = "未处理", note: str = "") -> str:
    inc = redact_secrets(inc) if isinstance(inc, dict) else {}
    dec = inc.get("decision") or {}
    lines = [
        f"记录编号：{inc.get('id')}",
        f"时间：{inc.get('ts')}",
        f"触发方式：{inc.get('trigger')}",
        f"状态：{status_label}",
        f"备注：{note or '（无）'}",
        "",
        f"诊断结论：{dec.get('diagnosis')}（{fmt_conf(dec.get('confidence'))}）",
        "",
        "判断依据：",
    ]
    lines += [f"  • {e}" for e in (dec.get("evidence") or [])]
    advice = dec.get("advice") or []
    if advice:
        lines += ["", "处理建议："]
        lines += [f"  {i}. {a}" for i, a in enumerate(advice, 1)]
    lines += ["", f"建议动作：{dec.get('action') or '无需处理'}"]
    params = dec.get("action_params") or {}
    if params:
        lines.append("动作参数：" + json.dumps(params, ensure_ascii=False))
    lines.append(f"回滚方式：{dec.get('rollback_plan')}")
    lines.append(f"是否需要人工确认：{'是' if dec.get('requires_approval') else '否'}")
    timeline = execution_timeline_lines(inc)
    if timeline:
        lines += ["", "执行时间线："] + timeline
    retests = retest_lines(inc)
    if retests:
        lines += ["", "复测记录："] + retests
    lines += ["", f"记录文件：{path}"]
    return "\n".join(lines)


# --------------------------------------------------------------------------
# settings: probe targets
# --------------------------------------------------------------------------

def _split_lines(text: str) -> list[str]:
    out = []
    for raw in str(text or "").replace("，", "\n").replace(",", "\n").splitlines():
        s = raw.strip()
        if s:
            out.append(s)
    return out


def parse_probe_settings(dns_text: str, tcp_text: str, https_text: str) -> tuple[dict, str | None]:
    """Parse the three probe editors. Returns (values, error_or_None)."""
    dns = _split_lines(dns_text)
    tcp_targets = []
    for i, line in enumerate(_split_lines(tcp_text), 1):
        if ":" not in line:
            return {}, f"TCP 目标第 {i} 行格式应为 host:port：{line}"
        host, _, port_s = line.rpartition(":")
        host = host.strip()
        if not host:
            return {}, f"TCP 目标第 {i} 行缺少主机：{line}"
        try:
            port = int(port_s.strip())
        except ValueError:
            return {}, f"TCP 目标第 {i} 行端口不是整数：{line}"
        if not (1 <= port <= 65535):
            return {}, f"TCP 目标第 {i} 行端口超出范围 1-65535：{line}"
        tcp_targets.append({"host": host, "port": port})
    https_urls = []
    for i, line in enumerate(_split_lines(https_text), 1):
        low = line.lower()
        if not (low.startswith("http://") or low.startswith("https://")):
            return {}, f"HTTPS 地址第 {i} 行需以 http:// 或 https:// 开头：{line}"
        https_urls.append(line)
    return {"dns_domains": dns, "tcp_targets": tcp_targets, "https_urls": https_urls}, None


def format_probe_settings(probe: dict | None) -> tuple[str, str, str]:
    """Current cfg['probe'] values as three editor texts."""
    probe = probe or {}
    dns = "\n".join(str(d) for d in (probe.get("dns_domains") or []))
    tcp_lines = []
    for t in probe.get("tcp_targets") or []:
        if isinstance(t, dict):
            tcp_lines.append(f"{t.get('host', '')}:{t.get('port', '')}")
        elif isinstance(t, str):
            tcp_lines.append(t)
    https = "\n".join(str(u) for u in (probe.get("https_urls") or []))
    return dns, "\n".join(tcp_lines), https
