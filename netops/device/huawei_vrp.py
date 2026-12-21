"""Parsers for Huawei VRP (V200R019 style) text output.

Supported inputs (all read-only text snapshots):
  * ``display current-configuration``  -> :func:`parse_running_config`
  * ``display interface brief``        -> :func:`parse_interface_brief`
  * ``display interface <name>``       -> :func:`parse_interface_detail`
  * ``display version``                -> :func:`parse_version`

The parser never calls a device; it works on text already collected.
"""
from __future__ import annotations

import re
from typing import Any

_IFACE_KINDS = (
    "XGigabitEthernet",
    "GigabitEthernet",
    "Ethernet",
    "Eth-Trunk",
    "Vlanif",
    "MEth",
    "LoopBack",
    "Loopback",
    "NULL",
    "Tunnel",
    "10GE",
    "25GE",
    "40GE",
    "100GE",
)


def _expand_vlan_tokens(tokens: list[str]) -> list[int]:
    """Expand Huawei VLAN token list: ['2', 'to', '10', '20'] -> [2..10, 20]."""
    out: list[int] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok.isdigit():
            if i + 2 < len(tokens) and tokens[i + 1] == "to" and tokens[i + 2].isdigit():
                lo, hi = int(tok), int(tokens[i + 2])
                if lo <= hi:
                    out.extend(range(lo, hi + 1))
                i += 3
                continue
            out.append(int(tok))
        i += 1
    return out


def _compact_vlan_tokens(tokens: list[str]) -> list[str]:
    """Compact VLAN token list: ['10', 'to', '3004'] -> ['10-3004']."""
    out: list[str] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok.isdigit():
            if i + 2 < len(tokens) and tokens[i + 1] == "to" and tokens[i + 2].isdigit():
                out.append(f"{int(tok)}-{int(tokens[i + 2])}")
                i += 3
                continue
            out.append(str(int(tok)))
        i += 1
    return out


def allow_contains(allow_pass: list[str], vlan: int) -> bool:
    """Whether a compact allow-pass list (e.g. ['10-3004', '20']) contains vlan."""
    for item in allow_pass or []:
        s = str(item)
        if s == "all":
            return True
        if "-" in s:
            lo, _, hi = s.partition("-")
            if lo.isdigit() and hi.isdigit() and int(lo) <= vlan <= int(hi):
                return True
        elif s.isdigit() and int(s) == vlan:
            return True
    return False


def parse_vlan_list(text: str) -> list[int]:
    vlans: set[int] = set()
    for m in re.finditer(r"^\s*vlan batch\s+(.+)$", text, re.M):
        vlans.update(_expand_vlan_tokens(m.group(1).split()))
    for m in re.finditer(r"^vlan\s+(\d+)\s*$", text, re.M):
        vlans.add(int(m.group(1)))
    return sorted(vlans)


def _parse_vlan_details(text: str) -> dict[str, dict[str, Any]]:
    details: dict[str, dict[str, Any]] = {}
    lines = text.splitlines()
    cur: str | None = None
    for ln in lines:
        m = re.match(r"^vlan\s+(\d+)\s*$", ln)
        if m:
            cur = m.group(1)
            details.setdefault(cur, {})
            continue
        if cur is not None:
            dm = re.match(r"^\s+description\s+(.+)$", ln)
            if dm:
                details[cur]["description"] = dm.group(1).strip()
            if ln.strip() and not ln.startswith(" ") and not ln.strip() == "#":
                cur = None
    return details


def _parse_interface_blocks(text: str) -> dict[str, list[str]]:
    blocks: dict[str, list[str]] = {}
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        m = re.match(r"^interface\s+(\S+)\s*$", lines[i])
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
            if ln and not ln[0].isspace():
                break
            body.append(ln.strip())
            i += 1
        blocks[name] = body
    return blocks


def _kind(name: str) -> str:
    low = name.lower()
    if low.startswith("vlanif"):
        return "vlanif"
    if low.startswith("eth-trunk"):
        return "eth-trunk"
    if low.startswith("loopback"):
        return "loopback"
    if "." in name:
        return "subinterface"
    return "physical"


def parse_interface(name: str, body: list[str]) -> dict[str, Any]:
    info: dict[str, Any] = {
        "name": name,
        "kind": _kind(name),
        "link_type": None,
        "pvid": None,
        "allow_pass": [],
        "stp": None,
        "shutdown": False,
        "ip": None,
        "description": None,
        "eth_trunk": None,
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
        m = re.match(r"^port default vlan\s+(\d+)$", ln)
        if m:
            info["pvid"] = int(m.group(1))
            continue
        m = re.match(r"^port trunk allow-pass vlan\s+(.+)$", ln)
        if m:
            info["allow_pass"] = _compact_vlan_tokens(m.group(1).split())
            continue
        if ln == "stp disable":
            info["stp"] = "disabled"
            continue
        if ln == "stp enable":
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
        m = re.match(r"^eth-trunk\s+(\d+)$", ln)
        if m:
            info["eth_trunk"] = int(m.group(1))
    return info


def parse_running_config(text: str, source: str = "inline") -> dict[str, Any]:
    sysname = None
    m = re.search(r"^sysname\s+(\S+)", text, re.M)
    if m:
        sysname = m.group(1)
    version = None
    m = re.search(r"^!\s*Software Version\s+(\S+)", text, re.M)
    if m:
        version = m.group(1)
    else:
        m = re.search(r"(V\d{3}R\d{3}C\d{2,3}\w*)", text)
        if m:
            version = m.group(1)

    blocks = _parse_interface_blocks(text)
    interfaces = {name: parse_interface(name, body) for name, body in blocks.items()}

    stp_mode = None
    m = re.search(r"^stp mode\s+(\S+)", text, re.M)
    if m:
        stp_mode = m.group(1)
    disabled_ports = sorted(
        n
        for n, i in interfaces.items()
        if i["stp"] == "disabled" and i["kind"] == "physical"
    )

    return {
        "device": sysname,
        "version": version,
        "vlans": parse_vlan_list(text),
        "vlan_details": _parse_vlan_details(text),
        "interfaces": interfaces,
        "stp": {"mode": stp_mode, "disabled_ports": disabled_ports},
        "routing": parse_routing(text),
        "source": source,
    }


def parse_routing(text: str) -> dict[str, Any]:
    from .common import parse_static_route_huawei
    static: list[str] = []
    dynamic: list[str] = []
    for raw in text.splitlines():
        s = raw.strip()
        if s.startswith("ip route-static "):
            r = parse_static_route_huawei(s)
            if r:
                static.append(r)
        if raw == raw.lstrip():
            m = re.match(r"^(ospf|bgp|isis|rip)\s*(\S*)", s)
            if m:
                name = f"{m.group(1)} {m.group(2)}".strip()
                if name not in dynamic:
                    dynamic.append(name)
    default = [r for r in static if r.startswith("0.0.0.0/0")]
    return {"default_routes": default, "static_routes": static,
            "dynamic_protocols": dynamic, "has_default_route": bool(default)}


_BRIEF_IFACE_RE = re.compile(
    r"^\s*((?:" + "|".join(_IFACE_KINDS) + r")\S*)\s+(\*?down|\*?up)\s+(\*?down|\*?up)(.*)$",
    re.I,
)


def parse_interface_brief(text: str) -> list[dict[str, Any]]:
    """Parse ``display interface brief`` output."""
    rows: list[dict[str, Any]] = []
    for ln in text.splitlines():
        m = _BRIEF_IFACE_RE.match(ln)
        if not m:
            continue
        rest = m.group(4).split()
        nums = [t for t in rest if re.fullmatch(r"\d+(?:\.\d+)?%?", t)]
        in_err = out_err = None
        if len(nums) >= 2:
            tail = [t for t in nums if not t.endswith("%")]
            if len(tail) >= 2 and tail[-1].isdigit() and tail[-2].isdigit():
                in_err, out_err = int(tail[-2]), int(tail[-1])
        rows.append(
            {
                "name": m.group(1),
                "phy": m.group(2).lower(),
                "protocol": m.group(3).lower(),
                "in_errors": in_err,
                "out_errors": out_err,
            }
        )
    return rows


def parse_interface_detail(text: str) -> dict[str, Any]:
    """Extract error counters from ``display interface <name>``."""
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
    m = re.search(r"(\d+)\s+drops", text)
    if m:
        out["drops"] = int(m.group(1))
    return out


def parse_version(text: str) -> dict[str, Any]:
    out: dict[str, Any] = {"version": None}
    m = re.search(r"(V\d{3}R\d{3}C\d{2,3}\w*)", text)
    if m:
        out["version"] = m.group(1)
    return out
