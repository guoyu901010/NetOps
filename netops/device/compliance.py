"""Configuration security/compliance checks for device evidence.

Pure functions over raw running-config text and the device-evidence dict.
No I/O, no Tk; every public helper tolerates malformed or missing input.
"""
from __future__ import annotations

import re
from typing import Any

from .common import expand_compact

# ---------------------------------------------------------------------------
# 1. Security-relevant line parsing (parse_security)
# ---------------------------------------------------------------------------

_TELNET_PATTERNS = (
    re.compile(r"^telnet server enable$", re.I),
    re.compile(r"^ip telnet server enable$", re.I),
    re.compile(r"^telnet enable$", re.I),
    re.compile(r"^(?:transport input|protocol inbound)\b.*\b(?:telnet|all)\b", re.I),
    # Junos set-style
    re.compile(r"^set\s+system\s+services\s+telnet(?:\s+.*)?$", re.I),
)

_SNMP_COMMUNITY_RE = re.compile(
    r"^(?:snmp-agent\s+community|snmp-server\s+community|set\s+snmp\s+community|snmp\s+community)\b",
    re.I,
)

_SNMP_V3_RE = re.compile(
    r"^(?:snmp-agent|snmp-server|set\s+snmp)\b.*?"
    r"(?:\bv3\b|\busm-user\b|\bv3-user\b|\buser\b|\bgroup\b|\bversion\s+3\b|"
    r"\btarget-params\b|\bremote-engine\b|\blocal-engine\b|\bauth\b|\bpriv\b)",
    re.I,
)

_HTTP_PLAIN_PATTERNS = (
    re.compile(r"^http server enable$", re.I),
    re.compile(r"^ip http server$", re.I),
    re.compile(r"^ip http enable$", re.I),
    re.compile(r"^local-user\s+\S+\s+service-type\b.*\bhttp\b", re.I),
    re.compile(r"^set\s+system\s+services\s+web-management\s+http(?:\s+.*)?$", re.I),
)

_HTTPS_PATTERNS = (
    re.compile(r"\bsecure-server\b", re.I),
    re.compile(r"^ip https enable$", re.I),
    re.compile(r"\bssl\b", re.I),
    re.compile(r"^set\s+system\s+services\s+web-management\s+https\b", re.I),
)

# Some lines beginning with "password" are policy settings, not secrets.
_PASSWORD_POLICY_TOKENS = {
    "simple", "cipher", "history", "expire", "expiry", "policy", "complexity",
    "length", "composition", "min-length", "max-length", "aging", "control",
    "recovery", "prompt", "attribute", "change", "update", "interval",
    "management", "secure", "reversible", "irreversible-cipher",
}

_LOCAL_USER_PASSWORD_RE = re.compile(
    r"^local-user\s+(\S+)\s+password\s+(simple|cipher)(?=\s|$)", re.I)
_SET_AUTH_PASSWORD_RE = re.compile(
    r"^set\s+authentication\s+password\s+(simple|cipher)(?=\s|$)", re.I)
_GENERIC_PASSWORD_RE = re.compile(r"^password\s+(simple|cipher)(?=\s|$)", re.I)
_USERNAME_PASSWORD_RE = re.compile(r"^username\s+(\S+)\s+password(?=\s|$)", re.I)
_ENABLE_PASSWORD_RE = re.compile(r"^enable\s+password(?=\s|$)", re.I)
_USERNAME_SECRET0_RE = re.compile(r"^username\s+(\S+)\s+secret\s+0(?=\s|$)", re.I)
_ENABLE_SECRET0_RE = re.compile(r"^enable\s+secret\s+0(?=\s|$)", re.I)
_STANDALONE_PASSWORD_RE = re.compile(r"^password\s+(\S+)", re.I)

_WEAK_POLICY_PATTERNS = (
    re.compile(r"^password\s+history\s+record\s+number\s+(?:0|never)(?=\s|$)", re.I),
    re.compile(r"^password\s+expire(?:\s+days)?\s+(?:0|never)(?=\s|$)", re.I),
)

_BPDU_GUARD_RE = re.compile(
    r"bpdu-protection|bpduguard|bpdu-filter|stp\s+edged-port|spanning-tree\s+portfast|"
    r"\bportfast\b|bpdu-block-on-edge",
    re.I,
)


def _mask_password_line(s: str) -> str | None:
    """Return a masked copy of s when it stores a recoverable password.

    None means the line is not a weak-password line. Masked output is rebuilt
    from fixed tokens only: the secret portion of the input is never copied.
    """
    m = _LOCAL_USER_PASSWORD_RE.match(s)
    if m:
        return f"local-user {m.group(1)} password {m.group(2)} ***"
    m = _SET_AUTH_PASSWORD_RE.match(s)
    if m:
        return f"set authentication password {m.group(1)} ***"
    m = _GENERIC_PASSWORD_RE.match(s)
    if m:
        return f"password {m.group(1)} ***"
    m = _USERNAME_PASSWORD_RE.match(s)
    if m:
        return f"username {m.group(1)} password ***"
    if _ENABLE_PASSWORD_RE.match(s):
        return "enable password ***"
    m = _USERNAME_SECRET0_RE.match(s)
    if m:
        return f"username {m.group(1)} secret 0 ***"
    if _ENABLE_SECRET0_RE.match(s):
        return "enable secret 0 ***"
    m = _STANDALONE_PASSWORD_RE.match(s)
    if m and m.group(1).lower() not in _PASSWORD_POLICY_TOKENS:
        return "password ***"
    low = s.lower()
    if "plain-text-password" in low:
        idx = low.find("plain-text-password")
        end = idx + len("plain-text-password")
        if low[end:end + 6] == "-value":
            end += 6
        return s[:end] + " ***"
    return None


def _empty_security() -> dict[str, Any]:
    return {
        "telnet_lines": [],
        "snmp_community_lines": [],
        "snmp_v3_lines": [],
        "http_plain_lines": [],
        "https_lines": [],
        "plaintext_password_lines": [],
        "weak_password_policy_lines": [],
        "bpdu_guard": False,
    }


def parse_security(text: str) -> dict[str, Any]:
    """Extract security-relevant lines from running-config text.

    None/non-str input returns empty defaults; blank and # comment lines are
    skipped; password values are masked and never returned verbatim.
    """
    out = _empty_security()
    if not isinstance(text, str) or not text:
        return out
    try:
        for raw in text.splitlines():
            s = raw.strip()
            if not s or s.startswith("#"):
                continue
            if any(p.search(s) for p in _TELNET_PATTERNS):
                out["telnet_lines"].append(s)
            if _SNMP_COMMUNITY_RE.search(s):
                out["snmp_community_lines"].append(s)
            elif _SNMP_V3_RE.search(s):
                out["snmp_v3_lines"].append(s)
            if any(p.search(s) for p in _HTTP_PLAIN_PATTERNS):
                out["http_plain_lines"].append(s)
            if any(p.search(s) for p in _HTTPS_PATTERNS):
                out["https_lines"].append(s)
            masked = _mask_password_line(s)
            if masked is not None:
                out["plaintext_password_lines"].append(masked)
            if any(p.search(s) for p in _WEAK_POLICY_PATTERNS):
                out["weak_password_policy_lines"].append(s)
            if _BPDU_GUARD_RE.search(s):
                out["bpdu_guard"] = True
    except Exception:
        # Defensive only: parsing must never raise on malformed input.
        return out
    return out


# ---------------------------------------------------------------------------
# 2. Compliance findings (compliance_findings)
# ---------------------------------------------------------------------------

_VENDOR_HUAWEI_H3C = ("huawei_vrp", "h3c_comware")
_VENDOR_CISCO_RUIJIE = ("cisco_ios", "ruijie_rgos")


def _as_dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _as_lines(value: Any) -> list[str]:
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value if v is not None]
    if isinstance(value, str) and value.strip():
        return [value]
    return []


def _iface_name(name: Any, info: dict) -> str:
    return str(info.get("name") or name)


def _pick_commands(vendor: str, huawei: list[str], cisco: list[str], juniper: list[str]) -> list[str]:
    if vendor in _VENDOR_HUAWEI_H3C:
        return list(huawei)
    if vendor in _VENDOR_CISCO_RUIJIE:
        return list(cisco)
    if vendor == "juniper_junos":
        return list(juniper)
    return []


def _allow_vlan_count(allow: list[str]) -> tuple[int, bool]:
    """Return (number of allowed VLANs, is_all) for one Trunk interface."""
    normalized: list[str] = []
    for item in allow:
        s = str(item).strip()
        if s.lower() == "all":
            return 4094, True
        normalized.append(s)
    # Guard against absurd ranges before expand_compact allocates the set.
    cheap = 0
    for s in normalized:
        if "-" in s:
            lo, _, hi = s.partition("-")
            if lo.isdigit() and hi.isdigit():
                cheap += max(0, int(hi) - int(lo) + 1)
        elif s.isdigit():
            cheap += 1
    if cheap > 100000:
        return cheap, False
    try:
        return len(expand_compact(normalized)), False
    except Exception:
        return cheap, False


def _finding(fid: str, severity: str, title: str, detail: str, advice: str,
             commands: list[str]) -> dict[str, Any]:
    return {
        "id": fid,
        "severity": severity,
        "title": title,
        "detail": detail,
        "advice": advice,
        "commands": [str(c) for c in commands],
    }


def _compliance_findings(ev: Any) -> list[dict[str, Any]]:
    evd = _as_dict(ev)
    meta = _as_dict(evd.get("meta"))
    vendor = str(meta.get("vendor") or evd.get("vendor") or "").strip().lower()
    ifaces = _as_dict(evd.get("interfaces"))
    security = evd.get("security")
    has_security = isinstance(security, dict)
    sec = security if has_security else {}
    findings: list[dict[str, Any]] = []

    if has_security:
        # a. Telnet
        telnet = _as_lines(sec.get("telnet_lines"))
        if telnet:
            detail = f"发现 {len(telnet)} 条 Telnet 明文管理配置，例如：{telnet[0]}"
            advice = ("Telnet 以明文传输账号与口令，存在被窃听风险；建议关闭 Telnet 服务，"
                      "仅保留 SSH（Stelnet）管理，并在 VTY 上限制只允许 SSH。")
            cmds = _pick_commands(
                vendor,
                ["system-view", "undo telnet server enable", "user-interface vty 0 4",
                 "protocol inbound ssh", "quit", "quit"],
                ["configure terminal", "line vty 0 4", "transport input ssh", "exit", "end"],
                ["delete system services telnet", "set system services ssh"],
            )
            findings.append(_finding("telnet", "error", "Telnet 明文管理启用",
                                     detail, advice, cmds))

        # b. SNMP v1/v2c community
        snmp_community = _as_lines(sec.get("snmp_community_lines"))
        if snmp_community:
            snmp_v3 = _as_lines(sec.get("snmp_v3_lines"))
            detail = (f"发现 {len(snmp_community)} 条 SNMP v1/v2c 团体名配置（明文传输），"
                      f"例如：{snmp_community[0]}")
            if snmp_v3:
                detail += f"；另发现 {len(snmp_v3)} 条 SNMPv3 配置，可停用 v1/v2c 并仅保留 v3。"
            advice = ("SNMP v1/v2c 团体名以明文在网络中传输，易被窃听或滥用；"
                      "建议改用 SNMPv3（认证+加密），并删除默认/弱团体名。")
            cmds = _pick_commands(
                vendor,
                ["undo snmp-agent community read <团体名>",
                 "undo snmp-agent community write <团体名>",
                 "snmp-agent sys-info version v3"],
                ["no snmp-server community <团体名>"],
                ["delete snmp community <团体名>"],
            )
            findings.append(_finding("snmp_community", "warning", "SNMP v1/v2c 明文团体名",
                                     detail, advice, cmds))

        # c. Plain HTTP management
        http_plain = _as_lines(sec.get("http_plain_lines"))
        if http_plain:
            detail = f"发现 {len(http_plain)} 条明文 HTTP 管理配置，例如：{http_plain[0]}"
            advice = "HTTP 管理流量未加密，账号口令可能被窃听；建议关闭明文 HTTP，仅启用 HTTPS 管理入口。"
            if vendor == "huawei_vrp":
                cmds = ["undo http server enable", "http secure-server enable"]
            elif vendor == "h3c_comware":
                cmds = ["undo ip http enable", "ip https enable"]
            elif vendor in _VENDOR_CISCO_RUIJIE:
                cmds = ["no ip http server", "ip http secure-server"]
            elif vendor == "juniper_junos":
                cmds = ["delete system services web-management http"]
            else:
                cmds = []
            findings.append(_finding("http_plain", "warning", "HTTP 明文管理入口",
                                     detail, advice, cmds))

        # d. Plaintext / reversible passwords
        pw_lines = _as_lines(sec.get("plaintext_password_lines"))
        if pw_lines:
            detail = (f"发现 {len(pw_lines)} 条以明文/可逆方式保存的口令配置，"
                      f"例如：{pw_lines[0]}")
            advice = ("口令以明文或可逆方式保存（simple/cipher/password/secret 0 等），可被还原；"
                      "建议改用不可逆加密（Huawei/H3C 使用 irreversible-cipher，Cisco/Ruijie 使用 secret 哈希）"
                      "并更换已暴露的口令。")
            cmds = _pick_commands(
                vendor,
                ["local-user <用户名> password irreversible-cipher <REDACTED_DEVICE_HASH>"],
                ["username <用户名> secret <新口令>", "enable secret <新口令>"],
                [],
            )
            findings.append(_finding("plaintext_password", "error", "口令以明文/可逆方式保存",
                                     detail, advice, cmds))

        # e. Weak password policy
        weak_policy = _as_lines(sec.get("weak_password_policy_lines"))
        if weak_policy:
            detail = f"发现 {len(weak_policy)} 条过弱口令策略配置，例如：{weak_policy[0]}"
            advice = ("口令永不过期或历史记录为 0 会削弱账号安全；"
                      "建议设置合理的口令有效期（如 90 天）与历史记录数（如 5 次）。")
            cmds = (["local-aaa-user password policy administrator",
                     "password expire <天数, 如 90>",
                     "password history record number <次数, 如 5>"]
                    if vendor in _VENDOR_HUAWEI_H3C else [])
            findings.append(_finding("weak_password_policy", "warning", "口令策略过弱",
                                     detail, advice, cmds))

    # f. Management address on default VLAN 1
    vlan1_entries: list[str] = []
    for name, raw_info in ifaces.items():
        info = _as_dict(raw_info)
        iname = _iface_name(name, info)
        norm = iname.lower().replace(" ", "")
        if norm not in ("vlanif1", "vlan-interface1", "vlan1"):
            continue
        if info.get("kind") == "vlanif" or info.get("ip"):
            ip = info.get("ip")
            addr = ""
            if isinstance(ip, dict):
                a = str(ip.get("address") or "")
                m = str(ip.get("mask") or "")
                addr = f"{a}/{m}" if a and m else a
            elif ip:
                addr = str(ip)
            vlan1_entries.append(f"{iname}（{addr}）" if addr else iname)
    if vlan1_entries:
        detail = ("发现位于默认 VLAN 1 的三层管理接口：" + "、".join(vlan1_entries) +
                  "。管理流量与业务二层域未隔离，易被同 VLAN 主机访问。")
        advice = ("默认 VLAN 1 不可隔离管理流量；建议新建独立管理 VLAN 承载管理地址，并关闭默认 VLAN 1 的三层接口，"
                  "同时同步调整 Trunk 允许列表。以下命令仅为示例模板，请按实际 VLAN、接口与地址调整。")
        template = ["vlan <管理VLAN>", "interface <管理接口>", "ip address <管理地址> <掩码>",
                    "interface <默认VLAN1接口>", "shutdown"]
        cmds = template if vendor in ("huawei_vrp", "h3c_comware", "cisco_ios", "ruijie_rgos") else []
        findings.append(_finding("management_vlan", "warning", "管理地址位于默认 VLAN 1",
                                 detail, advice, cmds))

    # g. Over-permissive Trunk ports
    flagged_trunks: list[tuple[str, int]] = []
    for name, raw_info in ifaces.items():
        info = _as_dict(raw_info)
        if info.get("link_type") != "trunk" or info.get("kind") not in ("physical", "eth-trunk"):
            continue
        raw_allow = info.get("allow_pass")
        if isinstance(raw_allow, str):
            allow = [raw_allow]
        elif isinstance(raw_allow, (list, tuple)):
            allow = [str(x) for x in raw_allow if x is not None]
        else:
            allow = []
        count, is_all = _allow_vlan_count(allow)
        if is_all or count >= 128:
            flagged_trunks.append((_iface_name(name, info), count))
    if flagged_trunks:
        shown = "、".join(f"{n}（{c} 个 VLAN）" for n, c in flagged_trunks[:5])
        detail = (f"发现 {len(flagged_trunks)} 个 Trunk 端口允许的 VLAN 范围过大（all 或 ≥128 个 VLAN）："
                  f"{shown}")
        if len(flagged_trunks) > 5:
            detail += " 等（仅列出前 5 个端口）"
        advice = ("Trunk 端口过度放通会让无关 VLAN 流量进入链路，扩大二层攻击面；"
                  "建议按业务需要收敛为精确的 VLAN 列表，并在变更前确认对端 Trunk 配置一致。")
        cmds: list[str] = []
        top = flagged_trunks[:3]
        if vendor == "huawei_vrp":
            for pname, _cnt in top:
                cmds += ["interface " + pname, "port trunk allow-pass vlan <精确VLAN列表>"]
        elif vendor == "h3c_comware":
            for pname, _cnt in top:
                cmds += ["interface " + pname, "port trunk permit vlan <精确VLAN列表>"]
        elif vendor in _VENDOR_CISCO_RUIJIE:
            for pname, _cnt in top:
                cmds += ["interface " + pname, "switchport trunk allowed vlan <精确VLAN列表>"]
        findings.append(_finding("trunk_overpermit", "warning", "Trunk 放通 VLAN 范围过大",
                                 detail, advice, cmds))

    # h. Missing BPDU guard / edge-port protection on access ports
    access_ports: list[str] = []
    for name, raw_info in ifaces.items():
        info = _as_dict(raw_info)
        if info.get("link_type") == "access" and info.get("kind") in ("physical", "eth-trunk"):
            access_ports.append(_iface_name(name, info))
    bpdu_guard = bool(sec.get("bpdu_guard")) if has_security else False
    if access_ports and not bpdu_guard:
        shown = "、".join(access_ports[:5])
        if len(access_ports) > 5:
            shown += " 等"
        detail = (f"发现 {len(access_ports)} 个接入端口（{shown}），"
                  "但配置中未发现 BPDU 防护/边缘端口配置，存在接入侧环路或 BPDU 攻击风险。")
        advice = ("接入端口建议启用 BPDU 防护与边缘端口（portfast / edged-port），"
                  "防止非法 BPDU 影响生成树；跨厂商命令不同，请人工核对后执行。")
        cmds = _pick_commands(
            vendor,
            ["stp bpdu-protection", "interface <接入端口>", "stp edged-port enable"],
            ["spanning-tree portfast default", "spanning-tree portfast bpduguard default"],
            ["set protocols rstp bpdu-block-on-edge"],
        )
        findings.append(_finding("stp_guard", "note", "未发现 BPDU 防护/边缘端口配置",
                                 detail, advice, cmds))

    return findings


def compliance_findings(ev: dict) -> list[dict]:
    """Return ordered compliance findings for a device-evidence dict.

    Findings require a security section for checks a-e; interface-based
    checks f-h also run for old evidence without one. Never raises.
    """
    try:
        return _compliance_findings(ev)
    except Exception:
        return []


# ---------------------------------------------------------------------------
# 3. Presentation helpers
# ---------------------------------------------------------------------------

_COMMAND_BLOCK_HEADER = "\n建议命令（仅文本，人工核对后在设备上执行；本程序不会自动下发）：\n"


def compliance_detail_text(finding: dict) -> str:
    """Full text for one finding: detail, advice and optional command block."""
    f = finding if isinstance(finding, dict) else {}
    detail = str(f.get("detail") or "")
    advice = str(f.get("advice") or "")
    text = detail + "\n建议：" + advice
    commands = f.get("commands")
    if isinstance(commands, (list, tuple)):
        cmds = [str(c) for c in commands if c is not None and str(c).strip()]
        if cmds:
            text += _COMMAND_BLOCK_HEADER + "\n".join("  " + c for c in cmds)
    return text


def compliance_summary(ev: dict) -> str:
    """One-line Chinese compliance summary for the given evidence."""
    try:
        findings = compliance_findings(ev)
    except Exception:
        findings = []
    if not findings:
        return "合规检查：未发现明显合规风险。"
    counts = {"error": 0, "warning": 0, "note": 0}
    titles: list[str] = []
    for f in findings:
        sev = f.get("severity")
        if sev in counts:
            counts[sev] += 1
        title = str(f.get("title") or "")
        if title and title not in titles:
            titles.append(title)
    return (f"合规检查：发现 {len(findings)} 项风险（错误 {counts['error']}、"
            f"警告 {counts['warning']}、提示 {counts['note']}）："
            + "、".join(titles) + "。")
