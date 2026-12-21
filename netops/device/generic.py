"""Generic fallback parser for unrecognised vendor configurations."""
from __future__ import annotations

import re
from typing import Any

from .common import compact_vlan_tokens, expand_vlan_tokens, parse_static_route_cisco, parse_static_route_huawei

_SHORT = {
    "Gi": "GigabitEthernet", "Fa": "FastEthernet", "Te": "TenGigabitEthernet",
    "GE": "GigabitEthernet", "XGE": "Ten-GigabitEthernet", "Po": "Port-channel",
    "Vl": "Vlan", "Lo": "Loopback",
}


def _kind(name: str) -> str:
    low = name.lower()
    if low.startswith("vlanif") or low.startswith("vlan-interface") or low.startswith("vlan"):
        return "vlanif"
    if low.startswith("eth-trunk") or low.startswith("port-channel") or low.startswith("bridge-aggregation"):
        return "eth-trunk"
    if low.startswith("loopback") or low.startswith("lo"):
        return "loopback"
    if "." in name:
        return "subinterface"
    return "physical"


def _blocks(text: str) -> dict[str, list[str]]:
    blocks: dict[str, list[str]] = {}
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        m = re.match(r"^interface\s+(.+?)\s*$", lines[i])
        if not m:
            i += 1
            continue
        name = re.sub(r"\s+", "", m.group(1))
        body: list[str] = []
        i += 1
        while i < len(lines):
            ln = lines[i]
            if not ln.strip():
                i += 1
                continue
            if not ln[0].isspace():
                break
            body.append(ln.strip())
            i += 1
        blocks[name] = body
    return blocks


def _parse_interface(name: str, body: list[str]) -> dict[str, Any]:
    info: dict[str, Any] = {
        "name": name, "kind": _kind(name), "link_type": None, "pvid": None, "allow_pass": [],
        "stp": None, "shutdown": False, "ip": None, "description": None, "eth_trunk": None,
    }
    for raw in body:
        ln = raw.strip()
        m = re.match(r"^(?:port link-type|switchport mode)\s+(\S+)$", ln)
        if m:
            info["link_type"] = m.group(1)
            continue
        m = re.match(r"^(?:port trunk pvid vlan|port default vlan|port access vlan|switchport access vlan|switchport trunk native vlan)\s+(\d+)$", ln)
        if m:
            info["pvid"] = int(m.group(1))
            continue
        m = re.match(r"^(?:port trunk allow-pass vlan|port trunk permit vlan|switchport trunk allowed vlan)\s+(.+)$", ln)
        if m:
            arg = m.group(1).strip()
            if arg in ("all", "add all"):
                info["allow_pass"] = ["all"]
            else:
                arg = re.sub(r"^(add|only|except)\s+", "", arg)
                info["allow_pass"] = compact_vlan_tokens(arg.replace(",", " ").split())
            continue
        if ln in ("stp disable", "undo stp enable"):
            info["stp"] = "disabled"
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
    return info


def parse_running_config(text: str, source: str = "inline") -> dict[str, Any]:
    device = None
    m = re.search(r"^(?:hostname|sysname)\s+(\S+)", text, re.M)
    if m:
        device = m.group(1)
    version = None
    m = re.search(r"^version\s+(\S+)", text, re.M)
    if m:
        version = m.group(1)

    vlans: set[int] = set()
    for m in re.finditer(r"^vlan\s+(\d+)\s*$", text, re.M):
        vlans.add(int(m.group(1)))
    for m in re.finditer(r"^vlan\s+batch\s+(.+)$", text, re.M):
        vlans.update(expand_vlan_tokens(m.group(1).split()))

    blocks = _blocks(text)
    interfaces = {name: _parse_interface(name, body) for name, body in blocks.items()}
    static: list[str] = []
    dynamic: list[str] = []
    for raw in text.splitlines():
        s = raw.strip()
        if s.startswith("ip route-static "):
            r = parse_static_route_huawei(s)
            if r:
                static.append(r)
        elif s.startswith("ip route "):
            r = parse_static_route_cisco(s)
            if r:
                static.append(r)
        if raw == raw.lstrip():
            m = re.match(r"^router\s+(ospf|bgp|eigrp|isis|rip)\s*(\S*)", s)
            if m:
                dynamic.append(f"{m.group(1)} {m.group(2)}".strip())
            m = re.match(r"^(ospf|bgp|isis|rip)\s+(\d+)\b", s)
            if m:
                dynamic.append(f"{m.group(1)} {m.group(2)}")
    default = [r for r in static if r.startswith("0.0.0.0/0") or r.startswith("::/0")]
    return {
        "device": device, "version": version, "vlans": sorted(vlans), "vlan_details": {},
        "interfaces": interfaces, "stp": {"mode": None, "disabled_ports": []},
        "routing": {"default_routes": default, "static_routes": static,
                    "dynamic_protocols": sorted(set(dynamic)), "has_default_route": bool(default)},
        "source": source,
    }
