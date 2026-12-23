"""Device-layer classification rules (device-evidence.v1 -> Draft).

Priority: management unreachable -> port down -> baseline drift (配置漂移) ->
vlan/trunk mismatch -> stp risk -> interface errors -> healthy/unknown.
"""
from __future__ import annotations

from typing import Any

from ..device import registry
from ..device.common import expand_compact
from ..device.huawei_vrp import allow_contains
from .rules_common import Draft


def _fmt(v: Any) -> str:
    if v is None or v == "" or v == []:
        return "未配置"
    if isinstance(v, list):
        return ",".join(str(x) for x in v)
    return str(v)


def _intent_config(ev: dict[str, Any]) -> str | None:
    intent = ev.get("intent")
    if isinstance(intent, dict):
        text = intent.get("config")
    elif isinstance(intent, str):
        text = intent
    else:
        text = None
    return text if isinstance(text, str) and text.strip() else None


def _compare_interfaces(interfaces: dict[str, dict[str, Any]],
                        base_ifs: dict[str, dict[str, Any]]) -> tuple[list[str], list[str]]:
    """Compare link_type/pvid/allow_pass/stp and report single-sided interfaces.

    Interface names are compared via :func:`netops.device.names.canonical_interface_map`
    so renamed/abbreviated spellings (GigabitEthernet1/0/1 vs GE1/0/1 vs Gi1/0/1)
    still line up; reported names use the actual config's spelling for common and
    actual-only interfaces, and the baseline spelling for baseline-only interfaces.
    Interfaces present on only one side are reported as drift as well, matching
    :func:`netops.device.analysis.intent_diffs`.
    """
    from ..device.names import canonical_interface_map

    names: list[str] = []
    diffs: list[str] = []
    amap = canonical_interface_map(interfaces)
    bmap = canonical_interface_map(base_ifs)
    for canon in amap:
        if canon not in bmap:
            continue
        name = amap[canon]
        act = interfaces.get(name)
        exp = base_ifs.get(bmap[canon])
        if not isinstance(exp, dict) or not isinstance(act, dict):
            continue
        before = len(diffs)
        exp_lt, act_lt = exp.get("link_type"), act.get("link_type")
        if exp_lt != act_lt:
            diffs.append(f"{name}: link-type 期望 {_fmt(exp_lt)} / 实际 {_fmt(act_lt)}")
        exp_pv, act_pv = exp.get("pvid"), act.get("pvid")
        if exp_pv != act_pv:
            diffs.append(f"{name}: pvid 期望 {_fmt(exp_pv)} / 实际 {_fmt(act_pv)}")
        exp_allow = exp.get("allow_pass") or []
        act_allow = act.get("allow_pass") or []
        if expand_compact(exp_allow) != expand_compact(act_allow):
            diffs.append(f"{name}: allow-pass 期望 {_fmt(exp_allow)} / 实际 {_fmt(act_allow)}")
        exp_stp, act_stp = exp.get("stp"), act.get("stp")
        if exp_stp != act_stp:
            diffs.append(f"{name}: stp 期望 {_fmt(exp_stp)} / 实际 {_fmt(act_stp)}")
        if len(diffs) > before:
            names.append(name)
    for canon in sorted(set(amap) - set(bmap)):
        name = amap[canon]
        if not isinstance(interfaces.get(name), dict):
            continue
        diffs.append(f"{name}: 基线中不存在（仅现网配置）")
        names.append(name)
    for canon in sorted(set(bmap) - set(amap)):
        bname = bmap[canon]
        if not isinstance(base_ifs.get(bname), dict):
            continue
        diffs.append(f"{bname}: 现网中不存在（仅基线有）")
        names.append(bname)
    return names, diffs


def classify_device(ev: dict[str, Any]) -> Draft:
    meta = ev.get("meta") or {}
    errors = ev.get("errors") or []
    interfaces = ev.get("interfaces") or {}
    brief = ev.get("interface_brief") or []
    stp = ev.get("stp") or {}
    evidence: list[str] = []
    device = meta.get("device") or "device"

    if not interfaces and not brief:
        if meta.get("mode") == "online" or any(e.get("section") == "ssh" for e in errors):
            evidence.append(f"device: {device} 无任何采集输出（{len(errors)} 个 SSH 错误）")
            if errors:
                evidence.append(f"device: {errors[0].get('error')}")
            return Draft("设备管理面不可达", "high", evidence, {"device": device}, "device")
        return Draft("未知", "low", [f"device: {device} 证据为空"], {}, "device")

    # ---- 1. port down (PHY down, not administratively down) ----
    down: list[str] = []
    for row in brief:
        name = row.get("name")
        phy = str(row.get("phy") or "")
        proto = str(row.get("protocol") or "")
        if name in interfaces and interfaces[name].get("shutdown"):
            continue  # administratively down -> intentional
        if phy == "down" and proto == "down":
            down.append(name)
    if down:
        evidence.append(f"device: {len(down)} 个物理口 PHY/Protocol down: {', '.join(down[:8])}")
        return Draft("设备端口 Down", "high", evidence, {"interfaces": down, "device": device}, "device")

    # ---- 1.5 baseline / intent drift (配置漂移) ----
    intent_text = _intent_config(ev)
    if intent_text is not None:
        try:
            baseline = registry.parse_config(intent_text, source="intent")
        except Exception as exc:
            baseline = None
            evidence.append(f"device: 基线配置解析失败（{type(exc).__name__}: {exc}），跳过漂移比对")
        if baseline is not None:
            base_ifs = baseline.get("interfaces") or {}
            from ..device.names import canonical_interface_map
            compared = sum(1 for c in canonical_interface_map(interfaces) if c in canonical_interface_map(base_ifs))
            drift_ifs, diffs = _compare_interfaces(interfaces, base_ifs)
            if diffs:
                evidence.append(f"device: 与基线对比发现 {len(diffs)} 处差异")
                evidence.extend(diffs[:5])
                return Draft("配置漂移", "high", evidence,
                             {"device": device, "interfaces": drift_ifs, "diffs": diffs}, "device")
            evidence.append(f"device: 与基线配置对比一致（比对 {compared} 个接口）")

    # ---- 2. vlan / trunk mismatch ----
    mismatches: list[str] = []
    for name, i in interfaces.items():
        if i.get("kind") not in ("physical", "eth-trunk"):
            continue
        if i.get("link_type") != "trunk":
            continue
        allow = i.get("allow_pass") or []
        pvid = i.get("pvid")
        if not allow:
            mismatches.append(f"{name}: trunk 未配置 allow-pass vlan")
        elif pvid is not None and not allow_contains(allow, pvid):
            mismatches.append(f"{name}: pvid {pvid} 不在 allow-pass {allow}")
    if mismatches:
        evidence.append(f"device: {len(mismatches)} 个 trunk 口配置不一致: {', '.join(mismatches[:5])}")
        return Draft("VLAN/Trunk 配置不一致", "high", evidence,
                     {"interfaces": [m.split(":")[0] for m in mismatches], "device": device}, "device")

    # ---- 3. stp risk ----
    disabled = stp.get("disabled_ports") or []
    if stp.get("mode") == "disabled":
        evidence.append("device: 全局关闭 STP（no spanning-tree）")
        return Draft("STP 配置风险", "medium", evidence,
                     {"device": device}, "device")
    if disabled:
        evidence.append(f"device: {len(disabled)} 个物理口 stp disable: {', '.join(disabled[:8])}")
        return Draft("STP 配置风险", "medium", evidence,
                     {"interfaces": disabled, "device": device}, "device")

    # ---- 4. interface errors ----
    bad_ifs: list[str] = []
    for row in brief:
        ie = row.get("in_errors")
        oe = row.get("out_errors")
        if (isinstance(ie, int) and ie > 0) or (isinstance(oe, int) and oe > 0):
            bad_ifs.append(f"{row.get('name')}(in={ie},out={oe})")
    if bad_ifs:
        evidence.append(f"device: {len(bad_ifs)} 个接口存在错包/丢包计数: {', '.join(bad_ifs[:5])}")
        return Draft("接口错包/丢包", "medium", evidence,
                     {"interfaces": [b.split("(")[0] for b in bad_ifs], "device": device}, "device")

    # ---- 5. routing configuration (routers / L3 devices) ----
    routing = ev.get("routing") or {}
    l3_ifs = [i for i in interfaces.values()
              if i.get("ip") or i.get("kind") in ("vlanif", "loopback")]
    switching = any(i.get("link_type") in ("access", "trunk") for i in interfaces.values())
    has_default = bool(routing.get("has_default_route") or routing.get("default_routes"))
    has_dyn = bool(routing.get("dynamic_protocols"))
    if len(l3_ifs) >= 1 and not switching and not has_default and not has_dyn:
        evidence.append(
            f"device: {device} 具备 {len(l3_ifs)} 个三层接口，但未发现默认路由或动态路由协议"
        )
        return Draft("路由配置缺失", "medium", evidence,
                     {"device": device, "l3_interfaces": len(l3_ifs)}, "device")

    if errors:
        evidence.append(f"device: 采集存在 {len(errors)} 个错误项，结论降级")
        evidence.append(f"device: {device} 已解析 {len(interfaces)} 个接口，未发现端口/VLAN/STP 异常")
        return Draft("正常", "medium", evidence, {}, "device")

    evidence.append(f"device: {device} 已解析 {len(interfaces)} 个接口，VLAN {len(ev.get('vlans') or [])} 个，未发现端口/VLAN/STP 异常")
    return Draft("正常", "high", evidence, {}, "device")
