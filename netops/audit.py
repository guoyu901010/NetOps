"""Audit trail: incidents and append-only JSONL log."""
from __future__ import annotations

import datetime as _dt
import html
import json
import os
import re
from pathlib import Path
from typing import Any


def now_iso() -> str:
    return _dt.datetime.now().astimezone().isoformat(timespec="seconds")


def new_incident_id() -> str:
    return _dt.datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]


def write_incident(logs_dir: str | Path, incident: dict[str, Any]) -> Path:
    inc_dir = Path(logs_dir) / "incidents"
    inc_dir.mkdir(parents=True, exist_ok=True)
    base = str(incident.get("id") or new_incident_id())
    target = inc_dir / f"{base}.json"
    n = 1
    while target.exists():  # never overwrite history
        target = inc_dir / f"{base}-{n}.json"
        n += 1
    target.write_text(json.dumps(incident, ensure_ascii=False, indent=2), encoding="utf-8")
    return target


def append_audit(logs_dir: str | Path, record: dict[str, Any]) -> Path:
    d = Path(logs_dir)
    d.mkdir(parents=True, exist_ok=True)
    log = d / "audit.jsonl"
    with log.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")
    return log


# ---------------------------- rotation ----------------------------


def _atomic_write_text(path: Path, text: str) -> None:
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def rotate_logs(logs_dir: str | Path, max_incidents: int = 500, max_audit_lines: int = 5000) -> dict[str, Any]:
    """清理过旧的 incident 文件并裁剪 audit.jsonl 行数。

    - incidents 目录：按修改时间保留最新 ``max_incidents`` 个 ``*.json``，
      更旧的连同同名 ``.meta.json`` 一起删除。
    - audit.jsonl：超过 ``max_audit_lines`` 行时只保留最后若干行（原子写入）。
    """
    d = Path(logs_dir)
    keep_incidents = max(0, int(max_incidents))
    removed = 0
    inc_dir = d / "incidents"
    if inc_dir.exists():
        files = [p for p in inc_dir.glob("*.json") if not p.name.endswith(".meta.json") and p.is_file()]
        if len(files) > keep_incidents:
            files.sort(key=lambda p: (p.stat().st_mtime, p.name), reverse=True)
            for p in files[keep_incidents:]:
                try:
                    p.unlink()
                except OSError:
                    continue
                removed += 1
                meta = inc_dir / f"{p.stem}.meta.json"
                if meta.exists():
                    try:
                        meta.unlink()
                    except OSError:
                        pass

    audit_trimmed = False
    audit_kept = 0
    log = d / "audit.jsonl"
    if log.exists():
        lines = log.read_text(encoding="utf-8").splitlines()
        max_lines = max(0, int(max_audit_lines))
        if len(lines) > max_lines:
            kept = lines[-max_lines:] if max_lines > 0 else []
            _atomic_write_text(log, "\n".join(kept) + ("\n" if kept else ""))
            audit_trimmed = True
            audit_kept = len(kept)
        else:
            audit_kept = len(lines)
    return {"removed_incidents": removed, "audit_trimmed": audit_trimmed, "audit_kept": audit_kept}


# ---------------------------- HTML report ----------------------------

_CSS = """
* { box-sizing: border-box; }
body { margin: 0; padding: 24px; background: #f4f6f9; color: #1f2937;
       font-family: "Microsoft YaHei", "PingFang SC", "Segoe UI", sans-serif; line-height: 1.6; }
.wrap { max-width: 960px; margin: 0 auto; }
header { background: #0f3d6e; color: #fff; padding: 20px 24px; border-radius: 10px 10px 0 0; }
header h1 { margin: 0; font-size: 22px; }
header .sub { opacity: .85; font-size: 13px; margin-top: 4px; }
main { background: #fff; padding: 8px 24px 16px; border-radius: 0 0 10px 10px; }
section { padding: 12px 0; border-bottom: 1px solid #e5e7eb; }
section:last-child { border-bottom: none; }
h2 { font-size: 16px; color: #0f3d6e; margin: 12px 0 8px; }
h3 { font-size: 14px; color: #374151; margin: 14px 0 6px; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid #eef1f5; vertical-align: top; }
th { width: 140px; color: #4b5563; font-weight: 600; white-space: nowrap; }
pre { margin: 4px 0; padding: 8px 10px; background: #f8fafc; border: 1px solid #e5e7eb;
      border-radius: 6px; font-size: 12px; white-space: pre-wrap; word-break: break-all; }
ul { margin: 4px 0; padding-left: 20px; }
li { margin: 2px 0; }
.diag { font-size: 20px; font-weight: 700; margin: 4px 0; }
.conf { display: inline-block; padding: 1px 8px; border-radius: 10px; background: #e0edff; color: #1d4ed8; font-size: 12px; }
.sub { font-size: 13px; color: #4b5563; font-weight: 600; margin: 10px 0 4px; }
footer { text-align: center; color: #6b7280; font-size: 12px; padding: 14px 0 4px; }
"""


def _esc(value: Any) -> str:
    """转义任意值为 HTML 安全文本（None -> 空串）。"""
    if value is None:
        return ""
    return html.escape(str(value), quote=True)


def _json_pre(value: Any) -> str:
    try:
        text = json.dumps(value, ensure_ascii=False, indent=2, default=str)
    except Exception:
        text = str(value)
    return f"<pre>{_esc(text)}</pre>"


def _kv_html(rows: list[tuple[str, str]]) -> str:
    body = "".join(f"<tr><th>{_esc(k)}</th><td>{v}</td></tr>" for k, v in rows)
    return f"<table>{body}</table>"


def _list_html(items: list[Any]) -> str:
    if not items:
        return "<p>无</p>"
    return "<ul>" + "".join(f"<li>{_esc(x)}</li>" for x in items) + "</ul>"


def _endpoint_summary(ep: dict[str, Any]) -> str:
    link = ep.get("link") if isinstance(ep.get("link"), dict) else {}
    adapters = link.get("adapters") if isinstance(link.get("adapters"), list) else []
    lines = []
    for a in adapters[:20]:
        if isinstance(a, dict):
            kind = "无线" if a.get("is_wireless") else "有线"
            speed = f"，{a.get('speed')}" if a.get("speed") else ""
            lines.append(f"{a.get('name', '?')}（{a.get('status', '?')}，{kind}{speed}）")
    adapter_txt = "；".join(lines) if lines else "无"

    network = ep.get("network") if isinstance(ep.get("network"), dict) else {}
    dns = network.get("dns") if isinstance(network.get("dns"), dict) else {}
    queries = dns.get("queries") if isinstance(dns.get("queries"), dict) else {}
    dns_parts = []
    for dom, q in queries.items():
        ok = q.get("ok") if isinstance(q, dict) else bool(q)
        dns_parts.append(f"{dom}: {'正常' if ok else '失败'}")
    dns_txt = "；".join(dns_parts) if dns_parts else "无"
    servers = dns.get("servers")
    if isinstance(servers, dict) and servers:
        srv_parts = []
        for iface, svrs in servers.items():
            srv_parts.append(f"{iface}: {', '.join(str(s) for s in svrs) if isinstance(svrs, list) else svrs}")
        dns_txt += f"（DNS 服务器: {'；'.join(srv_parts)}）"

    proxy = ep.get("proxy") if isinstance(ep.get("proxy"), dict) else {}
    wininet = proxy.get("wininet") if isinstance(proxy.get("wininet"), dict) else {}
    proxy_parts = [
        f"WinINET ProxyEnable={wininet.get('enable')}",
        f"ProxyServer={wininet.get('server') or '无'}",
    ]
    envp = proxy.get("env")
    if isinstance(envp, dict):
        env_txt = ", ".join(f"{k}={v}" for k, v in envp.items()) if envp else "无"
        proxy_parts.append(f"代理环境变量: {env_txt}")
    ports = proxy.get("ports")
    if isinstance(ports, list) and ports:
        port_parts = [
            f"{p.get('port')}（{'监听' if p.get('listen') else '未监听'}）"
            for p in ports[:10]
            if isinstance(p, dict)
        ]
        if port_parts:
            proxy_parts.append("本地代理端口: " + ", ".join(port_parts))

    app = ep.get("app") if isinstance(ep.get("app"), dict) else {}
    app_parts = []
    if "proxy_url_used" in app:
        app_parts.append(f"实际使用代理: {app.get('proxy_url_used') or '无'}")
    for item in (app.get("https") if isinstance(app.get("https"), list) else [])[:5]:
        if isinstance(item, dict):
            app_parts.append(f"{item.get('url', '?')}: {'正常' if item.get('ok') else '失败'}")
    for item in (app.get("tcp") if isinstance(app.get("tcp"), list) else [])[:5]:
        if isinstance(item, dict):
            app_parts.append(f"TCP {item.get('host', '?')}:{item.get('port', '?')}: {'正常' if item.get('ok') else '失败'}")

    rows = [
        ("网卡适配器", _esc(adapter_txt)),
        ("DNS", _esc(dns_txt)),
        ("代理", _esc("；".join(proxy_parts))),
        ("应用探测", _esc("；".join(app_parts) if app_parts else "无")),
    ]
    return _kv_html(rows)


def _device_summary(dev: dict[str, Any], decision_evidence: list[Any]) -> str:
    meta = dev.get("meta") if isinstance(dev.get("meta"), dict) else {}
    interfaces = dev.get("interfaces")
    vlans = dev.get("vlans")
    findings: list[str] = []
    for e in decision_evidence:
        if isinstance(e, str) and e.startswith("device:"):
            findings.append(e.split(":", 1)[1].strip())
    stp = dev.get("stp") if isinstance(dev.get("stp"), dict) else {}
    disabled = stp.get("disabled_ports") if isinstance(stp.get("disabled_ports"), list) else []
    if disabled and not any("stp" in f.lower() for f in findings):
        findings.append("STP 关闭端口: " + ", ".join(str(x) for x in disabled))
    errors = dev.get("errors") if isinstance(dev.get("errors"), list) else []
    if errors:
        findings.append("采集错误: " + "；".join(str(x) for x in errors[:5]))
    if not findings:
        findings.append("无异常发现")
    rows = [
        ("设备", _esc(meta.get("device") or "未知")),
        ("厂家", _esc(meta.get("vendor_label") or meta.get("vendor") or "未知")),
        ("版本", _esc(meta.get("version") or "未知")),
        ("接口数", _esc(len(interfaces) if isinstance(interfaces, (list, dict)) else 0)),
        ("VLAN 数", _esc(len(vlans) if isinstance(vlans, (list, dict)) else 0)),
        ("发现", _esc("；".join(findings))),
    ]
    try:
        from .device import analysis as dev_analysis
        if isinstance(interfaces, dict):
            for label, val in dev_analysis.config_overview(dev):
                rows.append((f"概况·{label}", _esc(val)))
            problems = dev_analysis.config_problems(dev)
            if problems:
                for pr in problems[:20]:
                    sev = dev_analysis.SEV_ZH.get(pr.get("severity"), pr.get("severity") or "")
                    rows.append((f"问题·{sev}", _esc(f"{pr.get('item', '')}：{pr.get('detail', '')}")))
            else:
                rows.append(("配置问题", "未发现配置问题"))
            compliance = dev_analysis.config_compliance(dev)
            if compliance:
                try:
                    from .device.compliance import compliance_detail_text
                except Exception:
                    compliance_detail_text = None
                for f in compliance[:20]:
                    sev = dev_analysis.SEV_ZH.get(f.get("severity"), f.get("severity") or "")
                    body = compliance_detail_text(f) if callable(compliance_detail_text) else (
                        f"{f.get('title', '')}：{f.get('detail', '')}")
                    rows.append((f"合规·{sev}", _esc(body).replace("\n", "<br>")))
            elif isinstance(dev.get("security"), dict):
                rows.append(("合规检查", "未发现明显合规风险"))
    except Exception:
        pass
    return _kv_html(rows)


def _pcap_summary(pcap: dict[str, Any]) -> str:
    meta = pcap.get("meta") if isinstance(pcap.get("meta"), dict) else {}
    convs = pcap.get("conversations") if isinstance(pcap.get("conversations"), list) else []
    experts = pcap.get("experts") if isinstance(pcap.get("experts"), list) else []
    rows = [
        ("包数", _esc(meta.get("packets", 0))),
        ("时长(秒)", _esc(meta.get("duration_s", 0))),
        ("会话数", _esc(len(convs))),
    ]
    dns = pcap.get("dns") if isinstance(pcap.get("dns"), dict) else {}
    tcp = pcap.get("tcp") if isinstance(pcap.get("tcp"), dict) else {}
    dns_lat = dns.get("latency_ms") if isinstance(dns.get("latency_ms"), dict) else {}
    if dns_lat.get("samples"):
        extra = (f"（≥{dns_lat.get('slow_threshold_ms', 500)}ms {dns_lat.get('slow_count', 0)} 条）"
                 if dns_lat.get("slow_count") else "")
        rows.append(("DNS 响应耗时", _esc(f"平均 {float(dns_lat.get('avg_ms') or 0):.1f} ms / P95 {float(dns_lat.get('p95_ms') or 0):.1f} ms / 最大 {float(dns_lat.get('max_ms') or 0):.1f} ms，样本 {dns_lat.get('samples', 0)}{extra}")))
    rtt = tcp.get("connect_rtt_ms") if isinstance(tcp.get("connect_rtt_ms"), dict) else {}
    if rtt.get("samples"):
        extra = (f"（≥{rtt.get('slow_threshold_ms', 1000)}ms {rtt.get('slow_count', 0)} 条）"
                 if rtt.get("slow_count") else "")
        rows.append(("TCP 建连 RTT", _esc(f"平均 {float(rtt.get('avg_ms') or 0):.1f} ms / P95 {float(rtt.get('p95_ms') or 0):.1f} ms / 最大 {float(rtt.get('max_ms') or 0):.1f} ms，样本 {rtt.get('samples', 0)}{extra}")))
    slow_flows = tcp.get("slow_flows") if isinstance(tcp.get("slow_flows"), list) else []
    if slow_flows:
        rows.append(("慢流 Top", _esc("；".join(
            f"{s.get('proto', '?')} {s.get('endpoints', ['?', '?'])[0]} ⇄ {s.get('endpoints', ['?', '?'])[-1]} · "
            f"{float(s.get('duration_s') or 0):.2f}s · {float(s.get('throughput_kbps') or 0):.1f} kbps"
            for s in slow_flows[:3] if isinstance(s, dict)))))
    exp_items = []
    for e in experts[:20]:
        if isinstance(e, dict):
            flow = f"（{e.get('flow')}）" if e.get("flow") else ""
            exp_items.append(f"[{e.get('severity', '')}] {e.get('code', '')}: {e.get('summary', '')}{flow}")
        else:
            exp_items.append(str(e))
    return _kv_html(rows) + '<div class="sub">专家发现（前 20 条）</div>' + _list_html(exp_items)


def _capture_summary(cap: dict[str, Any]) -> str:
    rows = [
        ("接口", _esc(cap.get("interface") or "默认")),
        ("过滤器", _esc(cap.get("filter") or "无")),
        ("包数", _esc(cap.get("packets", 0))),
        ("文件", _esc(cap.get("out") or "无")),
    ]
    return _kv_html(rows)


def _evidence_summary(incident: dict[str, Any]) -> str:
    ev = incident.get("evidence") if isinstance(incident.get("evidence"), dict) else {}
    dec = incident.get("decision") if isinstance(incident.get("decision"), dict) else {}
    dec_ev = dec.get("evidence") if isinstance(dec.get("evidence"), list) else []
    known = {"endpoint", "device", "pcap", "capture"}
    parts = []
    if isinstance(ev.get("endpoint"), dict):
        parts.append("<h3>终端证据</h3>" + _endpoint_summary(ev["endpoint"]))
    if isinstance(ev.get("device"), dict):
        parts.append("<h3>设备证据</h3>" + _device_summary(ev["device"], dec_ev))
    if isinstance(ev.get("pcap"), dict):
        parts.append("<h3>抓包证据</h3>" + _pcap_summary(ev["pcap"]))
    if isinstance(ev.get("capture"), dict):
        parts.append("<h3>抓包采集</h3>" + _capture_summary(ev["capture"]))
    for k, v in ev.items():
        if k not in known and isinstance(v, (dict, list)):
            parts.append(f"<h3>{_esc(k)}</h3>{_json_pre(v)}")
    if not parts:
        parts.append("<p>无</p>")
    return "".join(parts)


def _execution_section(execution: dict[str, Any]) -> str:
    rows = [
        ("动作", _esc(execution.get("action") or "无")),
        ("状态", _esc(execution.get("status") or "无")),
        ("是否成功", "是" if execution.get("ok") else "否"),
        ("说明", _esc(execution.get("detail") or "")),
        ("备份文件", _esc(execution.get("backup_file") or "无")),
        ("回滚说明", _esc(execution.get("rollback") or "")),
        ("开始时间", _esc(execution.get("started_ts") or "")),
        ("结束时间", _esc(execution.get("finished_ts") or "")),
        ("校验结果", _json_pre(execution.get("verification") or {})),
    ]
    return _kv_html(rows)


_EXEC_EVENT_LABELS = {"apply": "执行", "rollback": "回滚"}


def _timeline_entries(inc: dict[str, Any]) -> list[dict[str, Any]]:
    """取执行时间线事件；没有 execution_log 时回退为单条 execution 事件。"""
    entries: list[dict[str, Any]] = []
    log = inc.get("execution_log")
    if isinstance(log, list):
        for item in log:
            if isinstance(item, dict):
                entries.append(item)
            elif item is not None:
                entries.append({"kind": "apply", "result": item})
    if not entries and isinstance(inc.get("execution"), dict):
        execution = inc["execution"]
        entries.append({
            "kind": "apply",
            "ts": execution.get("finished_ts") or execution.get("started_ts") or "",
            "result": execution,
        })
    return entries


def _timeline_section(inc: dict[str, Any]) -> str:
    """执行时间线：逐条展示 执行/回滚 事件（全部字段 HTML 转义）。"""
    parts: list[str] = []
    for idx, entry in enumerate(_timeline_entries(inc), 1):
        kind_raw = str(entry.get("kind") or "apply")
        kind_label = _EXEC_EVENT_LABELS.get(kind_raw, kind_raw)
        result = entry.get("result") if isinstance(entry.get("result"), dict) else {}
        ts = entry.get("ts") or result.get("finished_ts") or result.get("started_ts") or ""
        rows = [
            ("事件序号", _esc(f"#{idx}")),
            ("事件类型", _esc(kind_label)),
            ("触发时间", _esc(ts)),
            ("动作", _esc(result.get("action") or "无")),
            ("状态", _esc(result.get("status") or "无")),
            ("是否成功", "是" if result.get("ok") else "否"),
            ("说明", _esc(result.get("detail") or "")),
            ("备份文件", _esc(result.get("backup_file") or "无")),
        ]
        parts.append(_kv_html(rows))
    return "".join(parts) if parts else "<p>无</p>"


def _sources_text(sources: Any) -> str:
    if not isinstance(sources, dict) or not sources:
        return "无"
    return "；".join(f"{k}: {v}" for k, v in sources.items())


def _retests_section(retests: list[Any]) -> str:
    """复测记录：旧记录上累积的每次复测摘要。"""
    if not retests:
        return "<p>无</p>"
    parts: list[str] = []
    for idx, item in enumerate(retests, 1):
        if not isinstance(item, dict):
            parts.append(f"<p>{_esc(item)}</p>")
            continue
        rows = [
            ("序号", _esc(f"#{idx}")),
            ("复测时间", _esc(item.get("ts") or "")),
            ("复测记录编号", _esc(item.get("incident_id") or "")),
            ("结论状态", _esc(item.get("label") or item.get("status") or "")),
            ("状态码", _esc(item.get("status") or "")),
            ("原诊断", _esc(item.get("old_diagnosis") or "")),
            ("新诊断", _esc(item.get("new_diagnosis") or "")),
            ("证据来源", _esc(_sources_text(item.get("sources")))),
        ]
        parts.append(_kv_html(rows))
    return "".join(parts)


def _retest_origin_section(inc: dict[str, Any]) -> str:
    """复测来源：复测记录相对原记录的来源摘要与说明。"""
    extra = inc.get("extra") if isinstance(inc.get("extra"), dict) else {}
    sources = inc.get("retest_sources")
    if not isinstance(sources, dict):
        sources = extra.get("sources") if isinstance(extra.get("sources"), dict) else {}
    rows = [
        ("原记录编号", _esc(inc.get("retest_of") or "无")),
        ("证据来源", _esc(_sources_text(sources))),
    ]
    notes = extra.get("notes") if isinstance(extra.get("notes"), list) else []
    if notes:
        rows.append(("复测说明", "<br>".join(_esc(n) for n in notes)))
    return _kv_html(rows)


def report_html(incident: dict) -> str:
    """把一条 incident 渲染为自包含的 HTML 报告（内联 CSS，全部数据做 HTML 转义）。

    渲染前会先对已知敏感值（SNMP community、明文/可逆口令、SNMPv3 密钥、
    代理 URL 凭据等）做脱敏（``<REDACTED>``），原始 incident 不被修改。
    """
    inc = incident if isinstance(incident, dict) else {}
    from .bundle import redact_secrets  # local import: avoid an import cycle at module load
    inc = redact_secrets(inc)
    dec = inc.get("decision") if isinstance(inc.get("decision"), dict) else {}

    diagnosis = dec.get("diagnosis") or "未知"
    confidence = dec.get("confidence") or "unknown"

    info_rows = [
        ("记录编号", _esc(inc.get("id") or "无")),
        ("时间", _esc(inc.get("ts") or "无")),
        ("触发方式", _esc(inc.get("trigger") or "无")),
        ("模式", _esc(inc.get("mode") or "无")),
    ]

    ev_items = dec.get("evidence") if isinstance(dec.get("evidence"), list) else []
    advice = dec.get("advice") if isinstance(dec.get("advice"), list) else []
    action_value = dec.get("action")
    action_rows = [
        ("动作码", _esc(action_value if action_value else "无")),
        ("动作参数", _json_pre(dec.get("action_params") or {})),
        ("回滚方案", _esc(dec.get("rollback_plan") or "无")),
        ("需人工确认", "是" if dec.get("requires_approval", True) else "否"),
    ]

    sections: list[tuple[str, str]] = [
        ("基本信息", _kv_html(info_rows)),
        (
            "诊断结论",
            f'<p class="diag">{_esc(diagnosis)}</p><p>可信度：<span class="conf">{_esc(confidence)}</span></p>',
        ),
        ("判断依据", _list_html(ev_items)),
        ("处理建议", _list_html(advice)),
        ("建议动作", _kv_html(action_rows)),
        ("证据摘要", _evidence_summary(inc)),
    ]
    if isinstance(inc.get("execution"), dict):
        sections.append(("执行结果", _execution_section(inc["execution"])))
    if _timeline_entries(inc):
        sections.append(("执行时间线", _timeline_section(inc)))
    retests = inc.get("retests")
    if isinstance(retests, list) and retests:
        sections.append(("复测记录", _retests_section(retests)))
    if inc.get("retest_of"):
        sections.append(("复测来源", _retest_origin_section(inc)))

    body = "".join(f'<section><h2>{_esc(title)}</h2>{content}</section>' for title, content in sections)
    return (
        "<!DOCTYPE html>\n"
        '<html lang="zh-CN">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        "<title>NetOps 诊断报告</title>\n"
        f"<style>{_CSS}</style>\n</head>\n<body>\n<div class=\"wrap\">\n"
        "<header><h1>NetOps 诊断报告</h1>"
        f'<div class="sub">记录编号：{_esc(inc.get("id") or "无")} · {_esc(inc.get("ts") or "")}</div></header>\n'
        f"<main>{body}</main>\n"
        "<footer>本报告由 NetOps 只读诊断生成</footer>\n"
        "</div>\n</body>\n</html>\n"
    )


def export_report(incident: dict, logs_dir: str | Path) -> Path:
    """导出 HTML 报告到 logs_dir/reports/<incident id>.html（已存在则加 -1/-2 后缀，绝不覆盖）。

    报告内容经 :func:`report_html` 脱敏；原始 incident 文件不被修改。
    """
    inc = incident if isinstance(incident, dict) else {}
    reports = Path(logs_dir) / "reports"
    reports.mkdir(parents=True, exist_ok=True)
    raw_id = str(inc.get("id") or "incident")
    base = re.sub(r"[^0-9A-Za-z._-]", "_", raw_id).strip("._") or "incident"
    content = report_html(inc)
    n = 0
    while True:
        target = reports / (f"{base}.html" if n == 0 else f"{base}-{n}.html")
        try:
            with target.open("x", encoding="utf-8") as f:
                f.write(content)
            return target
        except FileExistsError:
            n += 1
