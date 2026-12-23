"""Cisco IOS / IOS-XE (and Cisco-like Ruijie RGOS) configuration parsers."""
from __future__ import annotations

import re
from typing import Any

from .common import expand_compact, parse_static_route_cisco, parse_vlan_spec

_SHORT = {
    "Gi": "GigabitEthernet", "Fa": "FastEthernet", "Te": "TenGigabitEthernet",
    "Twe": "TwentyFiveGigE", "Fo": "FortyGigabitEthernet", "Hu": "HundredGigE",
    "Po": "Port-channel", "Vl": "Vlan", "Lo": "Loopback", "Eth": "Ethernet",
}


def _kind(name: str) -> str:
    low = name.lower()
    if low.startswith("vlan"):
        return "vlanif"
    if low.startswith("port-channel"):
        return "eth-trunk"
    if low.startswith("loopback"):
        return "loopback"
    if low.startswith("tunnel"):
        return "tunnel"
    if "." in name:
        return "subinterface"
    return "physical"


def _apply_allowed(cur: list[str], arg: str) -> list[str]:
    arg = arg.strip()
    if arg == "none":
        return []
    if arg == "all":
        return ["all"]
    if arg.startswith("add "):
        return _merge(cur, arg[4:], "add")
    if arg.startswith("remove "):
        return _merge(cur, arg[7:], "remove")
    if arg.startswith("except "):
        return ["all"]
    if arg.startswith("only "):
        return parse_vlan_spec(arg[5:])
    return parse_vlan_spec(arg)


def _merge(cur: list[str], spec: str, mode: str) -> list[str]:
    from .common import compact_vlan_set, expand_compact
    base = expand_compact(cur)
    new = expand_compact(parse_vlan_spec(spec))
    res = (base | new) if mode == "add" else (base - new)
    return compact_vlan_set(res)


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
    saw_access_vlan = False
    saw_allowed_vlan = False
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
            saw_access_vlan = True
            continue
        m = re.match(r"^switchport trunk native vlan\s+(\d+)$", ln)
        if m:
            info["pvid"] = int(m.group(1))
            continue
        m = re.match(r"^switchport trunk allowed vlan\s+(.+)$", ln)
        if m:
            info["allow_pass"] = _apply_allowed(info["allow_pass"], m.group(1))
            saw_allowed_vlan = True
            continue
        m = re.match(r"^switchport trunk encapsulation\b", ln)
        if m:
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
        m = re.match(r"^description\s+(.+)$", ln)
        if m:
            info["description"] = m.group(1).strip()
            continue
        m = re.match(r"^channel-group\s+(\d+)\b", ln)
        if m:
            info["eth_trunk"] = int(m.group(1))
            continue
    if info["link_type"] == "trunk" and not saw_allowed_vlan:
        # Cisco-like devices allow all VLANs on a trunk unless an allow list is
        # configured.  RGOS 11.4 omits that default line from running-config.
        info["allow_pass"] = ["all"]
    elif info["link_type"] is None and saw_access_vlan:
        # RGOS omits the default "switchport mode access" line and only prints
        # the access VLAN, while operational state reports the port as ACCESS.
        info["link_type"] = "access"
    return info


def _interface_blocks(text: str) -> dict[str, list[str]]:
    blocks: dict[str, list[str]] = {}
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        m = re.match(r"^interface\s+(.+?)\s*$", lines[i])
        if not m:
            i += 1
            continue
        name = re.sub(r"\s+", "", m.group(1))  # Ruijie: "GigabitEthernet 0/1"
        body: list[str] = []
        i += 1
        while i < len(lines):
            ln = lines[i]
            if ln and not ln[0].isspace():
                break
            if ln.strip():
                body.append(ln.strip())
            i += 1
        blocks[name] = body
    return blocks


def parse_routing(text: str) -> dict[str, Any]:
    static: list[str] = []
    dynamic: list[str] = []
    for raw in text.splitlines():
        s = raw.strip()
        if raw == raw.lstrip():
            if s.startswith("ip route "):
                r = parse_static_route_cisco(s)
                if r:
                    static.append(r)
            m = re.match(r"^router\s+(ospf|bgp|eigrp|isis|rip|ospfv3)\s*(\S*)", s)
            if m:
                name = f"{m.group(1)} {m.group(2)}".strip()
                if name not in dynamic:
                    dynamic.append(name)
    default = [r for r in static if r.startswith("0.0.0.0/0")]
    return {"default_routes": default, "static_routes": static,
            "dynamic_protocols": dynamic, "has_default_route": bool(default)}


def parse_running_config(text: str, source: str = "inline") -> dict[str, Any]:
    device = None
    m = re.search(r"^hostname\s+(\S+)", text, re.M)
    if m:
        device = m.group(1)
    version = None
    m = re.search(r"^version\s+(.+?)\s*$", text, re.M)
    if m:
        version = m.group(1).strip()
    else:
        m = re.search(r"Cisco IOS(?:\s+XE)? Software[^,]*,\s*Version\s+(\S+)", text)
        if m:
            version = m.group(1)

    vlans: set[int] = set()
    details: dict[str, dict[str, Any]] = {}
    lines = text.splitlines()
    for idx, ln in enumerate(lines):
        m = re.match(r"^vlan\s+range\s+(.+?)\s*$", ln)
        if m:
            # RGOS 11.4 collapses the VLAN database to one "vlan range" line.
            vlans.update(expand_compact(parse_vlan_spec(m.group(1))))
            continue
        m = re.match(r"^vlan\s+(\d+)(?:-(\d+))?\s*$", ln)
        if m:
            lo = int(m.group(1))
            hi = int(m.group(2)) if m.group(2) else lo
            vlans.update(range(lo, hi + 1))
            cur = str(lo)
            details.setdefault(cur, {})
            if idx + 1 < len(lines):
                nm = re.match(r"^\s+name\s+(.+)$", lines[idx + 1])
                if nm:
                    details[cur]["description"] = nm.group(1).strip()

    blocks = _interface_blocks(text)
    interfaces = {name: parse_interface(name, body) for name, body in blocks.items()}
    stp_mode = "disabled" if re.search(r"^no\s+spanning-tree\s*$", text, re.M) else None
    return {
        "device": device, "version": version, "vlans": sorted(vlans), "vlan_details": details,
        "interfaces": interfaces, "stp": {"mode": stp_mode, "disabled_ports": []},
        "routing": parse_routing(text), "source": source,
    }


def _norm_iface(name: str) -> str:
    for short, full in _SHORT.items():
        if name.startswith(short) and not name.startswith(full):
            rest = name[len(short):]
            if rest and (rest[0].isdigit() or rest[0] == "o" or rest[0] == "l"):
                return full + rest
    return name


def parse_interface_brief(text: str) -> list[dict[str, Any]]:
    """Parse Cisco ``show ip interface brief``."""
    rows: list[dict[str, Any]] = []
    for ln in text.splitlines():
        m = re.match(r"^\s*(\S+)\s+(\S+)\s+(YES|NO)\s+(\S+)\s+(.+?)\s+(up|down)\s*$", ln)
        if m:
            status = m.group(5).strip().lower()
            name = _norm_iface(m.group(1))
            phy_up = status == "up"
            rows.append({"name": name, "phy": "up" if phy_up else "down",
                         "protocol": m.group(6).lower(), "in_errors": None, "out_errors": None})
            continue
        # RGOS 11.4: "VLAN 2  198.51.100.2/30  no address  up  up" (columns are
        # separated by two or more spaces and interface names contain a space).
        parts = re.split(r"\s{2,}", ln.strip())
        if len(parts) != 5:
            continue
        name, _ip_primary, _ip_secondary, status, protocol = parts
        status_low = status.strip().lower()
        protocol_low = protocol.strip().lower()
        if status_low not in ("up", "down", "administratively down"):
            continue
        if protocol_low not in ("up", "down"):
            continue
        if not name or name.lower() == "interface":
            continue
        rows.append({"name": _norm_iface(re.sub(r"\s+", "", name)),
                     "phy": "up" if status_low == "up" else "down",
                     "protocol": protocol_low, "in_errors": None, "out_errors": None})
    return rows
