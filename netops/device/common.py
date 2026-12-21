"""Shared helpers for device config parsers (VLAN lists, allow-pass sets)."""
from __future__ import annotations

import re


def expand_vlan_tokens(tokens: list[str]) -> list[int]:
    """Expand Huawei/H3C-style tokens: ['2', 'to', '10', '20'] -> [2..10, 20]."""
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


def compact_vlan_tokens(tokens: list[str]) -> list[str]:
    """Compact tokens: ['10', 'to', '3004'] -> ['10-3004']."""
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


def parse_vlan_spec(spec: str) -> list[str]:
    """Parse Cisco/Ruijie-style VLAN list: '10,20,30-32' -> ['10','20','30-32']."""
    out: list[str] = []
    for part in re.split(r"[,\s]+", (spec or "").strip()):
        part = part.strip()
        if not part:
            continue
        m = re.match(r"^(\d+)-(\d+)$", part)
        if m:
            out.append(f"{int(m.group(1))}-{int(m.group(2))}")
        elif part.isdigit():
            out.append(str(int(part)))
    return out


def expand_compact(items: list[str]) -> set[int]:
    out: set[int] = set()
    for it in items or []:
        s = str(it).strip()
        if s == "all":
            return set(range(1, 4095))
        if "-" in s:
            lo, _, hi = s.partition("-")
            if lo.isdigit() and hi.isdigit():
                out.update(range(int(lo), int(hi) + 1))
        elif s.isdigit():
            out.add(int(s))
    return out


def compact_vlan_set(vlans: set[int]) -> list[str]:
    """[10,11,12,20] -> ['10-12', '20']."""
    if not vlans:
        return []
    out: list[str] = []
    ordered = sorted(vlans)
    start = prev = ordered[0]
    for v in ordered[1:]:
        if v == prev + 1:
            prev = v
            continue
        out.append(str(start) if start == prev else f"{start}-{prev}")
        start = prev = v
    out.append(str(start) if start == prev else f"{start}-{prev}")
    return out


def allow_contains(allow_pass: list[str], vlan: int) -> bool:
    """Whether a compact allow-pass list (['10-3004','20'] or ['all']) contains vlan."""
    for item in allow_pass or []:
        s = str(item).strip()
        if s == "all":
            return True
        if "-" in s:
            lo, _, hi = s.partition("-")
            if lo.isdigit() and hi.isdigit() and int(lo) <= vlan <= int(hi):
                return True
        elif s.isdigit() and int(s) == vlan:
            return True
    return False


def merge_allow(current: list[str], spec: str, mode: str = "set") -> list[str]:
    """Apply a Cisco-style allowed-vlan operation: set / add / remove."""
    base = expand_compact(current)
    new = expand_compact(parse_vlan_spec(spec))
    if mode == "set":
        res = new
    elif mode == "add":
        res = base | new
    elif mode == "remove":
        res = base - new
    else:
        res = base
    return compact_vlan_set(res)


def parse_static_route_huawei(line: str) -> str | None:
    """'ip route-static 0.0.0.0 0.0.0.0 10.0.0.2' -> '0.0.0.0/0 via 10.0.0.2'."""
    m = re.match(r"ip route-static\s+(\S+)\s+(\S+)\s+(\S+)", line)
    if not m:
        return None
    prefix, mask, nh = m.group(1), m.group(2), m.group(3)
    if prefix == "0.0.0.0" and mask in ("0.0.0.0", "0"):
        return f"0.0.0.0/0 via {nh}"
    if "/" in prefix:
        return f"{prefix} via {nh}"
    return f"{prefix}/{mask} via {nh}"


def parse_static_route_cisco(line: str) -> str | None:
    """'ip route 0.0.0.0 0.0.0.0 10.0.0.2' or 'ip route 10.0.0.0/8 10.0.0.1'."""
    m = re.match(r"ip route\s+(\S+)\s+(\S+)(?:\s+(\S+))?", line)
    if not m:
        return None
    a, b, c = m.group(1), m.group(2), m.group(3)
    if a == "0.0.0.0" and b in ("0.0.0.0", "0"):
        return f"0.0.0.0/0 via {c}" if c else "0.0.0.0/0"
    if "/" in a:
        return f"{a} via {b}" if b else a
    return f"{a}/{b} via {c}" if c else f"{a}/{b}"
