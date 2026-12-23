"""Human-readable configuration overview, problem list and summary.

Pure functions over ``device-evidence.v1`` (plus optional decision dict) used by
the GUI device page, batch analysis and reports. No Tk / I/O here.
"""
from __future__ import annotations

from typing import Any

SEV_ORDER = {"error": 0, "warning": 1, "note": 2}
SEV_ZH = {"error": "错误", "warning": "警告", "note": "提示"}


def split_down_ports(ev: dict) -> tuple[list[str], list[str]]:
    """Partition PHY/Protocol-down non-shutdown ports into critical and idle candidates.

    A down Trunk/uplink or aggregate port is treated as a critical fault.  Down
    access or unknown-role ports are likely unused/edge ports: they are still
    reported as a note but no longer raise the high-confidence "设备端口 Down"
    diagnosis.  Logical interfaces (VLANIF/Loopback) are not physical ports.
    """
    ifaces = ev.get("interfaces") if isinstance(ev.get("interfaces"), dict) else {}
    critical: list[str] = []
    idle: list[str] = []
    for row in ev.get("interface_brief") or []:
        if not isinstance(row, dict):
            continue
        name = str(row.get("name") or "")
        if not name or str(row.get("phy") or "") != "down" or str(row.get("protocol") or "") != "down":
            continue
        info = ifaces.get(name)
        info = info if isinstance(info, dict) else {}
        if info.get("shutdown"):
            continue
        kind = info.get("kind")
        if kind not in (None, "physical", "eth-trunk"):
            continue
        if kind == "eth-trunk" or info.get("link_type") == "trunk":
            critical.append(name)
        else:
            idle.append(name)
    return critical, idle


def _compact_vlans(vlans: Any) -> str:
    nums = sorted({int(v) for v in (vlans or []) if str(v).isdigit()})
    if not nums:
        return ""
    parts: list[str] = []
    start = prev = nums[0]
    for v in nums[1:]:
        if v == prev + 1:
            prev = v
            continue
        parts.append(str(start) if start == prev else f"{start}-{prev}")
        start = prev = v
    parts.append(str(start) if start == prev else f"{start}-{prev}")
    return ", ".join(parts)


def _iface_breakdown(ifaces: dict) -> dict[str, int]:
    counts = {"physical": 0, "eth-trunk": 0, "subinterface": 0, "vlanif": 0,
              "loopback": 0, "tunnel": 0, "other": 0}
    for i in ifaces.values():
        k = i.get("kind") or "physical"
        counts[k if k in counts else "other"] += 1
    return counts


def _l3_ifaces(ifaces: dict) -> list[dict]:
    return [i for i in ifaces.values()
            if i.get("ip") or i.get("kind") in ("vlanif", "loopback")]


def _trunk_mismatches(ifaces: dict) -> list[tuple[str, str]]:
    from .common import allow_contains
    bad: list[tuple[str, str]] = []
    for name, i in ifaces.items():
        if i.get("kind") not in ("physical", "eth-trunk"):
            continue
        if i.get("link_type") != "trunk":
            continue
        allow = i.get("allow_pass") or []
        pvid = i.get("pvid")
        if not allow:
            bad.append((name, "未配置 allow-pass vlan"))
        elif pvid is not None and not allow_contains(allow, pvid):
            bad.append((name, f"pvid {pvid} 不在 allow-pass {allow}"))
    return bad


def intent_diffs(ev: dict) -> list[str] | None:
    """Compare actual config against ev["intent"]["config"]; None if no baseline.

    Interfaces present on both sides (matched by canonical name) are compared
    field by field; interfaces present on only one side are reported as drift
    too (actual-only uses the actual spelling, baseline-only the baseline spelling).
    """
    intent = ev.get("intent") or {}
    text = intent.get("config")
    if not text:
        return None
    from . import registry
    from .common import expand_compact
    try:
        base = registry.parse_config(text, source=str(intent.get("source") or "intent"))
    except Exception:
        return None
    diffs: list[str] = []
    actual = ev.get("interfaces") or {}
    bifs = base.get("interfaces") or {}
    # 接口名归一化：GigabitEthernet1/0/1 / GE1/0/1 / Gi1/0/1 → 同一 canonical key
    from .names import canonical_interface_map
    amap = canonical_interface_map(actual)
    bmap = canonical_interface_map(bifs)
    for canon in sorted(set(amap) & set(bmap)):
        name = amap[canon]           # 报告用实际配置里的接口名
        bname = bmap[canon]
        a, b = actual.get(name), bifs.get(bname)
        if not isinstance(a, dict) or not isinstance(b, dict):
            continue
        if (a.get("link_type") or None) != (b.get("link_type") or None):
            diffs.append(f"{name}: link-type 期望 {b.get('link_type')} / 实际 {a.get('link_type')}")
        if a.get("pvid") != b.get("pvid"):
            diffs.append(f"{name}: pvid 期望 {b.get('pvid')} / 实际 {a.get('pvid')}")
        if expand_compact(a.get("allow_pass") or []) != expand_compact(b.get("allow_pass") or []):
            diffs.append(f"{name}: allow-pass 期望 {b.get('allow_pass') or []} / 实际 {a.get('allow_pass') or []}")
        if (a.get("stp") or None) != (b.get("stp") or None):
            diffs.append(f"{name}: STP 期望 {b.get('stp') or '默认'} / 实际 {a.get('stp') or '默认'}")
    # 单侧接口：共同接口比较之后，仅现网 / 仅基线的接口也属于配置漂移。
    for canon in sorted(set(amap) - set(bmap)):
        name = amap[canon]
        diffs.append(f"{name}: 基线中不存在（仅现网配置）")
    for canon in sorted(set(bmap) - set(amap)):
        bname = bmap[canon]
        diffs.append(f"{bname}: 现网中不存在（仅基线有）")
    return diffs


def config_compliance(ev: dict) -> list[dict]:
    """Security / compliance findings for a device evidence bundle (advisory).

    Pure wrapper around :mod:`netops.device.compliance`; tolerant of old evidence
    that predates the ``security`` section (interface-based checks still run).
    """
    try:
        from .compliance import compliance_findings
        return compliance_findings(ev)
    except Exception:
        return []


def config_problems(ev: dict, decision: dict | None = None) -> list[dict[str, str]]:
    """All configuration problems found in the evidence, sorted by severity."""
    meta = ev.get("meta") or {}
    ifaces = ev.get("interfaces") or {}
    brief = ev.get("interface_brief") or []
    problems: list[dict[str, str]] = []

    if not ifaces and not brief:
        errs = ev.get("errors") or []
        if meta.get("mode") == "online" or any(e.get("section") == "ssh" for e in errs):
            detail = "未获取到任何设备输出，SSH 连接或认证失败"
            if errs:
                detail += f"：{errs[0].get('error')}"
            problems.append({"severity": "error", "item": "设备管理面", "detail": detail})
        else:
            problems.append({"severity": "warning", "item": "配置解析",
                             "detail": "配置为空或无法识别厂家格式，未能解析出任何接口"})
        return problems

    critical_down, idle_down = split_down_ports(ev)
    if_errs: list[str] = []
    for row in brief:
        name = row.get("name")
        ie, oe = row.get("in_errors"), row.get("out_errors")
        if (isinstance(ie, int) and ie > 0) or (isinstance(oe, int) and oe > 0):
            if_errs.append(f"{name}（入 {ie} / 出 {oe}）")
    if critical_down:
        problems.append({"severity": "error", "item": "设备端口 Down",
                         "detail": f"{len(critical_down)} 个 Trunk/聚合口 PHY/Protocol down："
                                   + "、".join(critical_down[:20])
                                   + (" …" if len(critical_down) > 20 else "")})
    if idle_down:
        tail = " …" if len(idle_down) > 20 else ""
        problems.append({"severity": "note", "item": "非关键端口无链路",
                         "detail": f"{len(idle_down)} 个非 Trunk/角色未知物理口当前无链路"
                                   "（可能是空闲接入口，不按高优先级故障处理）："
                                   + "、".join(idle_down[:20]) + tail})
    if if_errs:
        problems.append({"severity": "error", "item": "接口错包/丢包",
                         "detail": f"{len(if_errs)} 个接口存在错包计数：" + "、".join(if_errs[:10])})

    if (ev.get("intent") or {}).get("config"):
        diffs = intent_diffs(ev)
        if diffs:
            tail = " …" if len(diffs) > 15 else ""
            problems.append({"severity": "error", "item": "配置漂移",
                             "detail": f"与规划基线不一致 {len(diffs)} 处：" + "；".join(diffs[:15]) + tail})

    bad = _trunk_mismatches(ifaces)
    if bad:
        tail = " …" if len(bad) > 10 else ""
        problems.append({"severity": "error", "item": "Trunk 配置",
                         "detail": f"{len(bad)} 个 Trunk 口配置不一致："
                                   + "；".join(f"{n}（{why}）" for n, why in bad[:10]) + tail})

    stp = ev.get("stp") or {}
    stp_off = stp.get("disabled_ports") or []
    if stp.get("mode") == "disabled":
        problems.append({"severity": "warning", "item": "STP 配置",
                         "detail": "全局关闭 STP（no spanning-tree）"})
    elif stp_off:
        tail = " …" if len(stp_off) > 15 else ""
        problems.append({"severity": "warning", "item": "STP 配置",
                         "detail": f"{len(stp_off)} 个物理口关闭了 STP：" + "、".join(stp_off[:15]) + tail})

    routing = ev.get("routing") or {}
    l3 = _l3_ifaces(ifaces)
    switching = any(i.get("link_type") in ("access", "trunk") for i in ifaces.values())
    if l3 and not switching and not (routing.get("has_default_route") or routing.get("default_routes")) \
            and not routing.get("dynamic_protocols"):
        problems.append({"severity": "error", "item": "路由配置",
                         "detail": f"{len(l3)} 个三层接口，但未发现默认路由或动态路由协议"})

    shut = [n for n, i in ifaces.items() if i.get("shutdown") and i.get("kind") == "physical"]
    if shut:
        tail = " …" if len(shut) > 10 else ""
        problems.append({"severity": "note", "item": "管理性关闭端口",
                         "detail": f"{len(shut)} 个物理口配置了 shutdown（闲置口属正常）："
                                   + "、".join(shut[:10]) + tail})

    errs = ev.get("errors") or []
    if errs:
        problems.append({"severity": "warning", "item": "采集/解析告警",
                         "detail": f"{len(errs)} 个错误：" + "；".join(
                             str(e.get("error") or e)[:80] for e in errs[:3])})
    problems.sort(key=lambda p: SEV_ORDER.get(p["severity"], 9))
    return problems


def config_overview(ev: dict) -> list[tuple[str, str]]:
    """Ordered (label, value) rows describing the configuration at a glance."""
    meta = ev.get("meta") or {}
    ifaces = ev.get("interfaces") or {}
    vlans = ev.get("vlans") or []
    counts = _iface_breakdown(ifaces)
    parts: list[str] = []
    for key, label in (("physical", "物理口"), ("eth-trunk", "聚合口"), ("subinterface", "子接口"),
                       ("vlanif", "Vlanif/三层"), ("loopback", "Loopback"), ("tunnel", "Tunnel")):
        if counts.get(key):
            parts.append(f"{label} {counts[key]}")
    if counts.get("other"):
        parts.append(f"其他 {counts['other']}")
    trunk_cnt = sum(1 for i in ifaces.values() if i.get("link_type") == "trunk")
    access_cnt = sum(1 for i in ifaces.values() if i.get("link_type") == "access")
    l3 = _l3_ifaces(ifaces)
    shut = [n for n, i in ifaces.items() if i.get("shutdown") and i.get("kind") == "physical"]
    stp_full = ev.get("stp") or {}
    stp_off = stp_full.get("disabled_ports") or []
    routing = ev.get("routing") or {}
    dyn = routing.get("dynamic_protocols") or []
    dflt = routing.get("default_routes") or []
    statics = routing.get("static_routes") or []
    if dflt:
        route_txt = "默认路由：" + "、".join(dflt[:2])
    elif dyn:
        route_txt = "未配置静态默认路由；动态协议：" + "、".join(dyn)
    else:
        route_txt = "未发现默认路由或动态协议"
    if dflt and dyn:
        route_txt += "；动态协议：" + "、".join(dyn)
    if statics:
        route_txt += f"；静态路由 {len(statics)} 条"
    rows: list[tuple[str, str]] = [
        ("设备 / 厂家", f"{meta.get('device') or '未知'} · {meta.get('vendor_label') or meta.get('vendor') or '未识别'}"
                     f" · 版本 {meta.get('version') or '未知'}"),
        ("VLAN", f"{len(vlans)} 个" + (f"：{_compact_vlans(vlans)}" if vlans else "")),
        ("接口构成", f"共 {len(ifaces)} 个" + ("：" + "、".join(parts) if parts else "")),
        ("端口角色", f"Trunk {trunk_cnt} 个、Access {access_cnt} 个、三层口 {len(l3)} 个"
                 + (f"、shutdown {len(shut)} 个" if shut else "")),
        ("STP", "STP 全局关闭" if stp_full.get("mode") == "disabled"
                else (f"{len(stp_off)} 个物理口关闭 STP" if stp_off else "未发现关闭 STP 的端口")),
        ("路由", route_txt),
    ]
    intent = ev.get("intent") or {}
    if intent.get("config"):
        diffs = intent_diffs(ev) or []
        src = str(intent.get("source") or "").replace("\\", "/")
        base_name = src.rsplit("/", 1)[-1]
        if intent.get("auto"):
            mb = {"device": "按设备名", "device-first": "同名多基线取首份",
                  "single": "唯一候选", "vendor": "按厂家"}.get(intent.get("matched_by"), "自动")
            tag = f"（自动匹配·{mb}" + (f" · {base_name}" if base_name else "") + "）"
        elif base_name:
            tag = f"（{base_name}）"
        else:
            tag = ""
        rows.append(("规划基线", f"已比对{tag}，" + (f"发现 {len(diffs)} 处差异" if diffs else "与基线一致")))
    compliance = config_compliance(ev)
    if compliance:
        cnt = {"error": 0, "warning": 0, "note": 0}
        titles: list[str] = []
        for f in compliance:
            sev = str(f.get("severity") or "note")
            cnt[sev] = cnt.get(sev, 0) + 1
            t = str(f.get("title") or f.get("id") or "")
            if t and t not in titles:
                titles.append(t)
        rows.append(("合规检查", f"发现 {len(compliance)} 项风险（错误 {cnt.get('error', 0)}、警告 {cnt.get('warning', 0)}、提示 {cnt.get('note', 0)}）：" + "、".join(titles[:6])))
    elif "security" in ev:
        rows.append(("合规检查", "未发现明显合规风险"))
    else:
        rows.append(("合规检查", "未发现明显合规风险（旧证据未含安全项）"))
    errs = ev.get("errors") or []
    if errs:
        rows.append(("解析告警", f"{len(errs)} 条"))
    return rows


def config_summary(ev: dict, decision: dict | None = None) -> str:
    """One-paragraph summary: scale of config + problems + verdict."""
    meta = ev.get("meta") or {}
    ifaces = ev.get("interfaces") or {}
    vlans = ev.get("vlans") or []
    problems = config_problems(ev, decision)
    trunk_cnt = sum(1 for i in ifaces.values() if i.get("link_type") == "trunk")
    l3_cnt = len(_l3_ifaces(ifaces))
    base = (f"{meta.get('device') or '未知设备'}（{meta.get('vendor_label') or meta.get('vendor') or '未识别'} "
            f"{meta.get('version') or ''}）共 {len(ifaces)} 个接口（Trunk {trunk_cnt} 个、三层口 {l3_cnt} 个）、"
            f"{len(vlans)} 个 VLAN。").replace(" ）", "）")
    if not problems:
        text = base + "配置总结：未发现配置问题。"
    else:
        cnt = {"error": 0, "warning": 0, "note": 0}
        for p in problems:
            cnt[p.get("severity", "note")] = cnt.get(p.get("severity", "note"), 0) + 1
        items: list[str] = []
        for p in problems:
            if p["item"] not in items:
                items.append(p["item"])
        text = (base + f"配置总结：发现 {len(problems)} 项问题（错误 {cnt['error']}、警告 {cnt['warning']}、"
                       f"提示 {cnt['note']}）：" + "、".join(items) + "。")
    try:
        from .compliance import compliance_summary
        cs = compliance_summary(ev)
        if cs:
            text += cs
    except Exception:
        pass
    if decision and decision.get("diagnosis"):
        diag = decision["diagnosis"]
        if diag == "正常":
            text += "综合诊断结论：正常。"
        else:
            text += f"综合诊断结论：{diag}（建议动作 {decision.get('action') or '—'}）。"
    return text
