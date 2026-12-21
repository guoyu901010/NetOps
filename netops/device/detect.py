"""Vendor / OS detection from configuration text."""
from __future__ import annotations

import re


def detect_vendor(text: str) -> str:
    """Return one of: huawei_vrp / h3c_comware / cisco_ios / ruijie_rgos /
    juniper_junos / generic."""
    low = text.lower()

    # Juniper Junos (set-format or brace config)
    if (
        re.search(r"^set\s+system\s+hostname\b", text, re.M)
        or re.search(r"^set\s+interfaces\s+\S+\s+unit\b", text, re.M)
        or "family ethernet-switching" in low
        or "family inet" in low
        or "junos" in low
        or re.search(r"^\s*routing-options\s*\{", text, re.M)
        or re.search(r"^\s*system\s*\{", text, re.M)
        and re.search(r"^\s*interfaces\s*\{", text, re.M)
    ):
        return "juniper_junos"

    # H3C Comware
    if (
        "comware" in low
        or "port trunk permit vlan" in low
        or "port link-mode bridge" in low
        or ("sysname" in low and "vlan-interface" in low)
        or ("sysname" in low and "bridge-aggregation" in low)
        or re.search(r"^version\s+\d+\.\d+", text, re.M) and "sysname" in low and "interface " in low
    ):
        return "h3c_comware"

    # Huawei VRP
    if (
        "vlanif" in low
        or "port trunk allow-pass" in low
        or "xgigabitethernet" in low
        or re.search(r"!\s*software version\s+v\d{3}", low)
        or ("sysname" in low and "interface " in low and ("ip route-static" in low or "user-interface" in low))
    ):
        return "huawei_vrp"

    # ZTE ZXROS (ZXR10 switches/routers)
    if (
        "zte" in low
        or "zxros" in low
        or "zxr10" in low
        or "中兴" in text
        or re.search(r"^interface\s+(?:x?gei_|fe_|smartgroup)\S*", text, re.M | re.I)
    ):
        return "zte_zxros"

    # Ruijie RGOS (Cisco-like)
    if "ruijie" in low or "rgos" in low:
        return "ruijie_rgos"

    # Cisco IOS / IOS-XE
    if "cisco ios" in low or "ios-xe" in low or "ios software" in low or "cisco systems" in low:
        return "cisco_ios"
    if re.search(r"^hostname\s+\S+", text, re.M) and (
        "switchport" in low or "ip route" in low or "spanning-tree" in low
        or re.search(r"^version\s+\d+\.\d", text, re.M)
    ):
        return "cisco_ios"

    return "generic"
