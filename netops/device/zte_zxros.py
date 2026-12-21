"""ZTE ZXROS (ZXR10 switches/routers) configuration parsers.

ZXROS syntax is Cisco-like with ZTE-style interface names (gei_1/1, xgei_1/1,
fe_1/1, smartgroup1, vlan10, loopback0) and ``switchport trunk vlan ...`` for
trunk VLAN lists.
"""
from __future__ import annotations

import re
from typing import Any

from . import cisco_ios
from .common import parse_vlan_spec


def _kind(name: str) -> str:
    low = name.lower()
    if low.startswith("vlan"):
        return "vlanif"
    if low.startswith(("smartgroup", "lag", "port-channel", "eth-trunk")):
        return "eth-trunk"
    if low.startswith("loopback"):
        return "loopback"
    if "." in name:
        return "subinterface"
    return "physical"


def _apply_vlan_arg(cur: list[str], arg: str) -> list[str]:
    arg = arg.strip()
    if arg == "none":
        return []
    if arg == "all":
        return ["all"]
    if arg.startswith("add "):
        return cisco_ios._merge(cur, arg[4:], "add")
    if arg.startswith("remove "):
        return cisco_ios._merge(cur, arg[7:], "remove")
    if arg.startswith("only "):
        return parse_vlan_spec(arg[5:])
    return parse_vlan_spec(arg)


def parse_interface(name: str, body: list[str]) -> dict[str, Any]:
    info: dict[str, Any] = {
        "name": name, "kind": _kind(name), "link_type": None, "pvid": None,
        "allow_pass": [], "stp": None, "shutdown": False, "ip": None,
        "description": None, "eth_trunk": None,
    }
    if info["kind"] == "subinterface":
        parent, _, vid = name.rpartition(".")
        info["parent"] = parent
        info["vlan_id"] = int(vid) if vid.isdigit() else None
    for raw in body:
        ln = raw.strip()
        if not ln:
            continue
        m = re.match(r"^switchport mode\s+(\S+)$", ln)
        if m:
            info["link_type"] = m.group(1)
            continue
        m = re.match(r"^switchport access vlan\s+(\d+)$", ln)
        if m:
            info["pvid"] = int(m.group(1))
            continue
        m = re.match(r"^switchport trunk (?:native|pvid) vlan\s+(\d+)$", ln)
        if m:
            info["pvid"] = int(m.group(1))
            continue
        m = re.match(r"^switchport trunk (?:allowed )?vlan\s+(.+)$", ln)
        if m:
            info["allow_pass"] = _apply_vlan_arg(info["allow_pass"], m.group(1))
            continue
        if ln in ("stp disable", "spanning-tree disable", "undo stp enable"):
            info["stp"] = "disabled"
            continue
        if ln in ("stp enable", "spanning-tree enable", "undo stp disable"):
            info["stp"] = "enabled"
            continue
        if ln == "shutdown":
            info["shutdown"] = True
            continue
        if ln == "no shutdown":
            info["shutdown"] = False
            continue
        m = re.match(r"^ip address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)$", ln)
        if m:
            info["ip"] = {"address": m.group(1), "mask": m.group(2)}
            continue
        m = re.match(r"^ip address\s+(\d+\.\d+\.\d+\.\d+)/(\d+)$", ln)
        if m:
            info["ip"] = {"address": m.group(1), "mask": "/" + m.group(2)}
            continue
        m = re.match(r"^description\s+(.+)$", ln)
        if m:
            info["description"] = m.group(1).strip()
            continue
        m = re.match(r"^channel-group\s+(\d+)\b", ln)
        if m:
            info["eth_trunk"] = int(m.group(1))
            continue
    return info


def parse_routing(text: str) -> dict[str, Any]:
    routing = cisco_ios.parse_routing(text)
    dynamic = routing.setdefault("dynamic_protocols", [])
    for raw in text.splitlines():
        s = raw.strip()
        if raw == raw.lstrip():
            m = re.match(r"^(ospf|bgp|isis|rip)\s+(\d+)\b", s)
            if m:
                name = f"{m.group(1)} {m.group(2)}"
                if name not in dynamic:
                    dynamic.append(name)
    return routing


def parse_running_config(text: str, source: str = "inline") -> dict[str, Any]:
    device = None
    m = re.search(r"^(?:hostname|sysname)\s+(\S+)", text, re.M)
    if m:
        device = m.group(1)
    version = None
    m = re.search(r"^version\s+(\S+)", text, re.M)
    if m:
        version = m.group(1)
    else:
        m = re.search(r"(ZXROS[^\r\n]*?Version\s+\S+)", text, re.I)
        if m:
            version = m.group(1)

    vlans: set[int] = set()
    for m in re.finditer(r"^vlan\s+([\d,\s-]+)\s*$", text, re.M):
        for item in parse_vlan_spec(m.group(1)):
            if "-" in item:
                lo, _, hi = item.partition("-")
                vlans.update(range(int(lo), int(hi) + 1))
            else:
                vlans.add(int(item))

    blocks = cisco_ios._interface_blocks(text)
    interfaces = {name: parse_interface(name, body) for name, body in blocks.items()}
    disabled = sorted(n for n, i in interfaces.items() if i["stp"] == "disabled" and i["kind"] == "physical")
    return {
        "device": device, "version": version, "vlans": sorted(vlans), "vlan_details": {},
        "interfaces": interfaces, "stp": {"mode": None, "disabled_ports": disabled},
        "routing": parse_routing(text), "source": source,
    }


def parse_interface_brief(text: str) -> list[dict[str, Any]]:
    """Tolerant parser for ZXR10 ``show ip interface brief`` style output."""
    rows: list[dict[str, Any]] = []
    for ln in text.splitlines():
        parts = ln.split()
        if len(parts) < 3:
            continue
        name = parts[0]
        if not re.match(r"^(?:x?gei_|fe_|eth_|smartgroup|vlan|loopback|gei)\S*$", name, re.I):
            continue
        states = [p.lower() for p in parts[1:] if p.lower() in ("up", "down", "*down", "up(s)", "down(s)")]
        if not states:
            continue
        if len(states) >= 3:  # Admin Phy Protocol
            phy_s, proto_s = states[1], states[2]
        elif len(states) == 2:  # Phy Protocol
            phy_s, proto_s = states[0], states[1]
        else:
            phy_s = proto_s = states[0]
        phy = "up" if phy_s.startswith("up") else "down"
        proto = "up" if proto_s.startswith("up") else "down"
        rows.append({"name": name, "phy": phy, "protocol": proto, "in_errors": None, "out_errors": None})
    return rows
