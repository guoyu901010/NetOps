"""Juniper Junos configuration parser (``set`` format and brace config)."""
from __future__ import annotations

import ipaddress
import re
from typing import Any

from .common import parse_vlan_spec


def _strip_brace_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    out: list[str] = []
    for ln in text.splitlines():
        if ln.lstrip().startswith("#"):
            continue
        ln = re.sub(r"\s+#.*$", "", ln)
        out.append(ln)
    return "\n".join(out)


def _brace_to_set(text: str) -> str:
    """Convert Junos brace configuration into ``set ...`` lines.

    Example: ``system { hostname R1; }`` -> ``set system hostname R1``.
    Existing ``set ...`` lines in mixed input are kept as-is.
    """
    cleaned = _strip_brace_comments(text)
    out: list[str] = []
    body_lines: list[str] = []
    for ln in cleaned.splitlines():
        if ln.strip().startswith("set "):
            out.append(" ".join(ln.split()))
        else:
            body_lines.append(ln)
    body = "\n".join(body_lines)

    stack: list[str] = []
    buf: list[str] = []

    def flush_statement() -> None:
        stmt = " ".join("".join(buf).split())
        buf.clear()
        if not stmt:
            return
        if stack:
            out.append(" ".join(["set", *stack, stmt]))
        else:
            out.append(f"set {stmt}")

    for ch in body:
        if ch == "{":
            header = " ".join("".join(buf).split())
            buf.clear()
            if header:
                stack.append(header)
            else:
                stack.append("")
        elif ch == "}":
            if "".join(buf).strip():
                flush_statement()
            else:
                buf.clear()
            if stack:
                stack.pop()
        elif ch == ";":
            flush_statement()
        else:
            buf.append(ch)
    return "\n".join(out)


def _empty_iface(name: str) -> dict[str, Any]:
    low = name.lower()
    if low.startswith("irb") or low.startswith("vlan"):
        kind = "vlanif"
    elif low.startswith("ae") or low.startswith("reth"):
        kind = "eth-trunk"
    elif low.startswith("lo"):
        kind = "loopback"
    elif "." in name:
        kind = "subinterface"
    else:
        kind = "physical"
    info: dict[str, Any] = {
        "name": name, "kind": kind, "link_type": None, "pvid": None, "allow_pass": [],
        "stp": None, "shutdown": False, "ip": None, "description": None, "eth_trunk": None,
    }
    if kind == "subinterface":
        parent, _, unit = name.rpartition(".")
        info["parent"] = parent
        info["vlan_id"] = int(unit) if unit.isdigit() else None
    return info


def parse_running_config(text: str, source: str = "inline") -> dict[str, Any]:
    if "{" in text and not re.search(r"^\s*set\s+\S", text, re.M):
        text = _brace_to_set(text)
    device = None
    interfaces: dict[str, dict[str, Any]] = {}
    vlans: set[int] = set()
    details: dict[str, dict[str, Any]] = {}
    static: list[str] = []
    dynamic: list[str] = []

    for raw in text.splitlines():
        s = raw.strip()
        if not s.startswith("set "):
            continue
        toks = s.split()[1:]
        if len(toks) >= 3 and toks[0] == "system" and toks[1] == "hostname":
            device = toks[2]
            continue
        if toks[0] == "vlans" and len(toks) >= 2:
            vname = toks[1]
            if "vlan-id" in toks:
                i = toks.index("vlan-id")
                if i + 1 < len(toks) and toks[i + 1].isdigit():
                    vlans.add(int(toks[i + 1]))
                    details.setdefault(toks[i + 1], {})
            if "description" in toks:
                i = toks.index("description")
                details.setdefault(vname, {})["description"] = " ".join(toks[i + 1:])
            continue
        if toks[0] == "interfaces" and len(toks) >= 2:
            base = toks[1]
            name = base
            if "unit" in toks:
                ui = toks.index("unit")
                if ui + 1 < len(toks):
                    name = f"{base}.{toks[ui + 1]}"
            info = interfaces.setdefault(name, _empty_iface(name))
            if "description" in toks:
                i = toks.index("description")
                info["description"] = " ".join(toks[i + 1:])
            if "disable" in toks:
                info["shutdown"] = True
            if "family" in toks and "inet" in toks and "address" in toks:
                i = toks.index("address")
                if i + 1 < len(toks) and "/" in toks[i + 1]:
                    addr, _, plen = toks[i + 1].partition("/")
                    try:
                        mask = str(ipaddress.IPv4Network(f"0.0.0.0/{plen}").netmask)
                        info["ip"] = {"address": addr, "mask": mask}
                    except Exception:
                        pass
            if "ethernet-switching" in toks:
                if "port-mode" in toks:
                    i = toks.index("port-mode")
                    if i + 1 < len(toks):
                        info["link_type"] = "trunk" if toks[i + 1] == "trunk" else "access"
                if "vlan" in toks and "members" in toks:
                    i = toks.index("members")
                    members = [t.strip("[]") for t in toks[i + 1:]]
                    members = [m for m in members if m]
                    spec = " ".join(members)
                    parsed = parse_vlan_spec(spec) if spec != "all" else []
                    if info["link_type"] == "access":
                        for m in members:
                            if m.isdigit():
                                info["pvid"] = int(m)
                                break
                    else:
                        info["allow_pass"] = ["all"] if spec == "all" else parsed
            continue
        if toks[0] == "routing-options" and "static" in toks and "route" in toks:
            ri = toks.index("route")
            prefix = toks[ri + 1] if ri + 1 < len(toks) else ""
            nh = toks[toks.index("next-hop") + 1] if "next-hop" in toks else ""
            if prefix:
                static.append(f"{prefix} via {nh}" if nh else prefix)
            continue
        if toks[0] == "protocols" and len(toks) >= 2 and toks[1] in ("ospf", "bgp", "isis", "rip", "ospf3"):
            if toks[1] not in dynamic:
                dynamic.append(toks[1])

    default = [r for r in static if r.startswith("0.0.0.0/0") or r.startswith("::/0")]
    return {
        "device": device, "version": None, "vlans": sorted(vlans), "vlan_details": details,
        "interfaces": interfaces, "stp": {"mode": None, "disabled_ports": []},
        "routing": {"default_routes": default, "static_routes": static,
                    "dynamic_protocols": dynamic, "has_default_route": bool(default)},
        "source": source,
    }


def parse_interface_brief(text: str) -> list[dict[str, Any]]:
    """Parse ``show interfaces terse`` lines."""
    rows: list[dict[str, Any]] = []
    for ln in text.splitlines():
        m = re.match(r"^\s*(\S+)\s+(up|down)\s+(up|down)\b", ln)
        if not m:
            continue
        rows.append({"name": m.group(1), "phy": m.group(3), "protocol": m.group(3),
                     "in_errors": None, "out_errors": None})
    return rows
