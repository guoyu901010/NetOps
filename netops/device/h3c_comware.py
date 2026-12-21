"""H3C Comware (v5/v7) configuration parsers."""
from __future__ import annotations

import re
from typing import Any

from .common import (
    allow_contains,
    compact_vlan_tokens,
    parse_static_route_huawei,
)

_BRIEF_SHORT = {
    "GE": "GigabitEthernet",
    "XGE": "Ten-GigabitEthernet",
    "FGE": "FortyGigE",
    "HGE": "HundredGigE",
    "BAGG": "Bridge-Aggregation",
    "RAGG": "Route-Aggregation",
    "Vlan": "Vlan-interface",
}


def _kind(name: str) -> str:
    low = name.lower()
    if low.startswith("vlan-interface") or low.startswith("vlanif"):
        return "vlanif"
    if low.startswith("bridge-aggregation") or low.startswith("route-aggregation"):
        return "eth-trunk"
    if low.startswith("loopback"):
        return "loopback"
    if "." in name:
        return "subinterface"
    return "physical"


def _blocks(text: str) -> dict[str, list[str]]:
    """Extract interface blocks; Comware separates blocks with '#'. Works whether
    the pasted config keeps its original leading whitespace or not."""
    blocks: dict[str, list[str]] = {}
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        m = re.match(r"^\s*interface\s+(\S+)\s*$", lines[i])
        if not m:
            i += 1
            continue
        name = m.group(1)
        body: list[str] = []
        i += 1
        while i < len(lines):
            ln = lines[i]
            if ln.strip() == "#":
                i += 1
                break
            if re.match(r"^\s*interface\s+\S+\s*$", ln):
                break
            if ln.strip():
                body.append(ln.strip())
            i += 1
        blocks[name] = body
    return blocks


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
        m = re.match(r"^port link-type\s+(\S+)$", ln)
        if m:
            info["link_type"] = m.group(1)
            continue
        m = re.match(r"^port trunk pvid vlan\s+(\d+)$", ln)
        if m:
            info["pvid"] = int(m.group(1))
            continue
        m = re.match(r"^port access vlan\s+(\d+)$", ln)
        if m:
            info["pvid"] = int(m.group(1))
            continue
        m = re.match(r"^port trunk permit vlan\s+(.+)$", ln)
        if m:
            arg = m.group(1).strip()
            info["allow_pass"] = ["all"] if arg == "all" else compact_vlan_tokens(arg.split())
            continue
        if ln in ("stp disable", "undo stp enable"):
            info["stp"] = "disabled"
            continue
        if ln in ("stp enable", "undo stp disable"):
            info["stp"] = "enabled"
            continue
        if ln == "shutdown":
            info["shutdown"] = True
            continue
        if ln == "undo shutdown":
            info["shutdown"] = False
            continue
        m = re.match(r"^ip address\s+(\S+)\s+(\S+)$", ln)
        if m:
            info["ip"] = {"address": m.group(1), "mask": m.group(2)}
            continue
        m = re.match(r"^description\s+(.+)$", ln)
        if m:
            info["description"] = m.group(1).strip()
            continue
        m = re.match(r"^port link-aggregation group\s+(\d+)$", ln)
        if m:
            info["eth_trunk"] = int(m.group(1))
            continue
    return info


def parse_routing(text: str) -> dict[str, Any]:
    static: list[str] = []
    dynamic: list[str] = []
    for raw in text.splitlines():
        s = raw.strip()
        if s.startswith("ip route-static "):
            r = parse_static_route_huawei(s)
            if r:
                static.append(r)
        m = re.match(r"^\s*(ospf|bgp|isis|rip)\s+(\d+)\b", raw)
        if m:
            name = f"{m.group(1)} {m.group(2)}"
            if name not in dynamic:
                dynamic.append(name)
    default = [r for r in static if r.startswith("0.0.0.0/0")]
    return {"default_routes": default, "static_routes": static,
            "dynamic_protocols": dynamic, "has_default_route": bool(default)}


def parse_running_config(text: str, source: str = "inline") -> dict[str, Any]:
    sysname = None
    m = re.search(r"^\s*sysname\s+(\S+)", text, re.M)
    if m:
        sysname = m.group(1)
    version = None
    m = re.search(r"Comware Software,\s*Version\s+([^\r\n]+)", text)
    if not m:
        m = re.search(r"^\s*version\s+(\d+[^\r\n,]*(?:,\s*Release\s+\S+)?)", text, re.M)
    if m:
        version = m.group(1).strip()

    vlans: set[int] = set()
    for m in re.finditer(r"^\s*vlan\s+(\d+)\s*$", text, re.M):
        vlans.add(int(m.group(1)))
    for m in re.finditer(r"^\s*vlan\s+batch\s+(.+)$", text, re.M):
        from .common import expand_vlan_tokens
        vlans.update(expand_vlan_tokens(m.group(1).split()))

    blocks = _blocks(text)
    interfaces = {name: parse_interface(name, body) for name, body in blocks.items()}
    disabled = sorted(n for n, i in interfaces.items() if i["stp"] == "disabled" and i["kind"] == "physical")
    return {
        "device": sysname, "version": version, "vlans": sorted(vlans), "vlan_details": {},
        "interfaces": interfaces, "stp": {"mode": None, "disabled_ports": disabled},
        "routing": parse_routing(text), "source": source,
    }


def _norm_iface(name: str) -> str:
    for short, full in _BRIEF_SHORT.items():
        if name.startswith(short) and not name.startswith(full):
            rest = name[len(short):]
            if rest and (rest[0].isdigit() or rest[0].isalpha()):
                return full + rest
    return name


def parse_interface_brief(text: str) -> list[dict[str, Any]]:
    """Parse H3C ``display interface brief`` (Link column)."""
    rows: list[dict[str, Any]] = []
    for ln in text.splitlines():
        m = re.match(r"^\s*(\S+)\s+(UP|DOWN|ADM|UP\^|DOWN\^)\s+(.*)$", ln, re.I)
        if not m:
            continue
        name = _norm_iface(m.group(1))
        link = m.group(2).upper()
        rows.append({"name": name, "phy": "up" if link.startswith("UP") else "down",
                     "protocol": "up" if link.startswith("UP") else "down",
                     "in_errors": None, "out_errors": None})
    return rows


def parse_interface_detail(text: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    m = re.search(r"(\d+)\s+input errors", text)
    if m:
        out["input_errors"] = int(m.group(1))
    m = re.search(r"(\d+)\s+CRC", text)
    if m:
        out["crc"] = int(m.group(1))
    m = re.search(r"(\d+)\s+output errors", text)
    if m:
        out["output_errors"] = int(m.group(1))
    return out
