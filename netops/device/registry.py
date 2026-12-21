"""Vendor registry: detection, config parsing, brief parsing, online commands."""
from __future__ import annotations

from typing import Any, Callable

from . import cisco_ios, generic, h3c_comware, huawei_vrp, juniper_junos, zte_zxros
from .detect import detect_vendor

VENDOR_LABELS = {
    "huawei_vrp": "华为 VRP",
    "h3c_comware": "H3C Comware",
    "cisco_ios": "思科 IOS/IOS-XE",
    "ruijie_rgos": "锐捷 RGOS",
    "juniper_junos": "Juniper Junos",
    "zte_zxros": "中兴 ZXROS",
    "generic": "通用/未识别",
}

CONFIG_PARSERS: dict[str, Callable[[str, str], dict[str, Any]]] = {
    "huawei_vrp": huawei_vrp.parse_running_config,
    "h3c_comware": h3c_comware.parse_running_config,
    "cisco_ios": cisco_ios.parse_running_config,
    "ruijie_rgos": cisco_ios.parse_running_config,
    "juniper_junos": juniper_junos.parse_running_config,
    "zte_zxros": zte_zxros.parse_running_config,
    "generic": generic.parse_running_config,
}

BRIEF_PARSERS = {
    "huawei_vrp": huawei_vrp.parse_interface_brief,
    "h3c_comware": h3c_comware.parse_interface_brief,
    "cisco_ios": cisco_ios.parse_interface_brief,
    "ruijie_rgos": cisco_ios.parse_interface_brief,
    "juniper_junos": juniper_junos.parse_interface_brief,
    "zte_zxros": zte_zxros.parse_interface_brief,
    "generic": lambda _t: [],
}

# Interactive pager-disable commands per vendor; each SSH exec is a separate
# session, so the pager command must be sent in the same session as the reads.
PAGER_COMMANDS = {
    "huawei_vrp": "screen-length 0 temporary",
    "h3c_comware": "screen-length 0 temporary",
    "cisco_ios": "terminal length 0",
    "ruijie_rgos": "terminal length 0",
    "juniper_junos": "set cli screen-length 0",
    "zte_zxros": "terminal length 0",
    "generic": "terminal length 0",
}

# (version, brief, running-config) read-only commands per vendor
ONLINE_COMMANDS = {
    "huawei_vrp": ("display version", "display interface brief", "display current-configuration"),
    "h3c_comware": ("display version", "display interface brief", "display current-configuration"),
    "cisco_ios": ("show version", "show ip interface brief", "show running-config"),
    "ruijie_rgos": ("show version", "show ip interface brief", "show running-config"),
    "juniper_junos": ("show version", "show interfaces terse", "show configuration | display set"),
    "zte_zxros": ("show version", "show ip interface brief", "show running-config"),
    "generic": ("show version", "show ip interface brief", "show running-config"),
}


def parse_config(text: str, source: str = "inline", vendor: str | None = None) -> dict[str, Any]:
    v = vendor or detect_vendor(text)
    parser = CONFIG_PARSERS.get(v, generic.parse_running_config)
    parsed = parser(text, source)
    parsed["vendor"] = v
    parsed.setdefault("vlans", [])
    parsed.setdefault("vlan_details", {})
    parsed.setdefault("interfaces", {})
    parsed.setdefault("stp", {"mode": None, "disabled_ports": []})
    routing = parsed.setdefault("routing", {})
    routing.setdefault("default_routes", [])
    routing.setdefault("static_routes", [])
    routing.setdefault("dynamic_protocols", [])
    if "has_default_route" not in routing:
        routing["has_default_route"] = bool(routing["default_routes"])
    return parsed


def parse_brief(text: str, vendor: str) -> list[dict[str, Any]]:
    fn = BRIEF_PARSERS.get(vendor)
    return fn(text) if fn else []


def commands_for(vendor: str) -> tuple[str, str, str]:
    return ONLINE_COMMANDS.get(vendor, ONLINE_COMMANDS["generic"])


def pager_command_for(vendor: str) -> str:
    """Return the pager-disable command for ``vendor`` (fallback: generic)."""
    return PAGER_COMMANDS.get(vendor, PAGER_COMMANDS["generic"])
