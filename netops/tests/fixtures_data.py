"""Fixture builders for NetOps tests. Run ``python -m netops.tests.make_fixtures``
to (re)generate the JSON files under ``netops/tests/fixtures/``.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path

FIX_DIR = Path(__file__).resolve().parent / "fixtures"


def endpoint_healthy() -> dict:
    domains = ["www.baidu.com", "example.com", "github.com", "www.zhihu.com"]
    return {
        "schema": "netops.evidence.v2",
        "collector": "netops/scripts/collect_endpoint.ps1",
        "meta": {"host": "test-host", "ts": "2026-12-19T21:00:00+08:00", "duration_ms": 10, "mutated": False},
        "errors": [],
        "link": {
            "adapters": [
                {"name": "WLAN", "description": "Intel(R) Wireless-AC 9560", "status": "Up",
                 "speed": "866.7 Mbps", "up": True, "is_wireless": True, "is_virtual": False, "ifindex": 16},
                {"name": "Tailscale", "description": "Tailscale Tunnel", "status": "Up",
                 "speed": "100 Gbps", "up": True, "is_wireless": False, "is_virtual": True, "ifindex": 51},
            ],
            "updown_events_24h": 0,
        },
        "network": {
            "default_routes": [{"nexthop": "192.168.3.1", "interface": "WLAN", "metric": 0}],
            "gateway": {"ip": "192.168.3.1", "ping": True},
            "dns": {
                "servers": {"WLAN": ["192.168.3.1"]},
                "queries": {d: {"ok": True, "ips": ["124.237.178.35"], "error": None} for d in domains},
            },
        },
        "proxy": {
            "env": {},
            "wininet": {"enable": 1, "server": "127.0.0.1:7890", "override_count": 1, "autoconfig_url": None},
            "winhttp": {"type": "direct", "raw": "Direct access (no proxy server)."},
            "ports": [{"port": 7890, "listen": True, "owner": "FlClashCore", "pid": 1234}],
        },
        "app": {
            "tcp": [{"host": "223.5.5.5", "port": 443, "ok": True},
                    {"host": "www.baidu.com", "port": 443, "ok": True}],
            "https": [
                {"url": "https://www.baidu.com", "status": 200, "ok": True, "error": None, "skipped": False},
                {"url": "https://www.baidu.com", "status": 200, "ok": True, "error": None},
            ],
            "proxy_url_used": "http://127.0.0.1:7890",
        },
    }


def endpoint_dns_fail() -> dict:
    ev = endpoint_healthy()
    for d in ev["network"]["dns"]["queries"]:
        ev["network"]["dns"]["queries"][d] = {"ok": False, "ips": [], "error": "SERVFAIL"}
    return ev


def endpoint_proxy_drift() -> dict:
    ev = endpoint_healthy()
    ev["proxy"]["ports"][0]["listen"] = False
    ev["proxy"]["ports"][0]["owner"] = None
    ev["proxy"]["ports"][0]["pid"] = None
    ev["app"]["tcp"][1]["ok"] = False
    ev["app"]["https"][0] = {"url": "https://www.baidu.com", "status": None, "ok": False,
                             "error": "Unable to connect to remote server (proxy 127.0.0.1:7890)", "skipped": False}
    ev["app"]["https"][1] = {"url": "https://www.baidu.com", "status": 200, "ok": True, "error": None}
    return ev


def endpoint_link_flap() -> dict:
    ev = endpoint_healthy()
    ev["link"]["updown_events_24h"] = 6
    return ev


def endpoint_route_blackhole() -> dict:
    ev = endpoint_healthy()
    ev["network"]["default_routes"] = []
    ev["network"]["gateway"] = {"ip": None, "ping": False}
    ev["network"]["dns"]["queries"] = {d: {"ok": False, "ips": [], "error": "timeout"}
                                       for d in ev["network"]["dns"]["queries"]}
    ev["app"]["tcp"] = [{"host": "223.5.5.5", "port": 443, "ok": False}]
    ev["app"]["https"] = [
        {"url": "https://www.baidu.com", "status": None, "ok": False, "error": "timeout", "skipped": False},
        {"url": "https://www.baidu.com", "status": None, "ok": False, "error": "timeout"},
    ]
    return ev


def endpoint_upstream_down() -> dict:
    ev = endpoint_healthy()
    ev["app"]["tcp"] = [{"host": "223.5.5.5", "port": 443, "ok": False},
                        {"host": "www.baidu.com", "port": 443, "ok": False}]
    ev["app"]["https"] = [
        {"url": "https://www.baidu.com", "status": None, "ok": False, "error": "timeout", "skipped": False},
        {"url": "https://www.baidu.com", "status": None, "ok": False, "error": "timeout"},
    ]
    return ev


def endpoint_malformed() -> dict:
    return {"schema": "netops.evidence.v2", "meta": {}, "link": {}, "errors": []}


def _iface(name: str, **kw) -> dict:
    base = {"name": name, "kind": "physical", "link_type": None, "pvid": None, "allow_pass": [],
            "stp": None, "shutdown": False, "ip": None, "description": None, "eth_trunk": None}
    base.update(kw)
    return base


def _device(**kw) -> dict:
    base = {
        "schema": "netops.device-evidence.v1",
        "meta": {"device": "Test-SW01", "version": "V200R019C00SPC500", "source": "fixture",
                 "mode": "offline", "ts": "2026-12-19T21:00:00+08:00", "mutated": False, "commands": []},
        "vlans": [10, 20, 3004],
        "vlan_details": {},
        "interfaces": {
            "XGigabitEthernet1/0/0": _iface("XGigabitEthernet1/0/0", link_type="trunk", pvid=10, allow_pass=["10", "3004"]),
        },
        "interface_brief": [],
        "stp": {"mode": None, "disabled_ports": []},
        "errors": [],
    }
    base.update(kw)
    return base


def device_healthy() -> dict:
    return _device()


def device_port_down() -> dict:
    return _device(
        meta={"device": "Test-SW01", "version": "V200R019C00SPC500", "source": "ssh:test",
              "mode": "online", "ts": "2026-12-19T21:00:00+08:00", "mutated": False,
              "commands": ["display interface brief"]},
        interface_brief=[{"name": "XGigabitEthernet1/0/0", "phy": "down", "protocol": "down",
                          "in_errors": 0, "out_errors": 0}],
    )


def device_vlan_mismatch() -> dict:
    ev = _device()
    ev["interfaces"]["XGigabitEthernet1/0/1"] = _iface(
        "XGigabitEthernet1/0/1", link_type="trunk", pvid=20, allow_pass=["10", "3004"])
    return ev


def device_trunk_missing() -> dict:
    ev = _device()
    ev["interfaces"]["XGigabitEthernet1/0/2"] = _iface(
        "XGigabitEthernet1/0/2", link_type="trunk", pvid=10, allow_pass=[])
    return ev


def device_stp_risk() -> dict:
    ev = _device()
    ev["interfaces"]["XGigabitEthernet1/0/0"]["stp"] = "disabled"
    ev["stp"]["disabled_ports"] = ["XGigabitEthernet1/0/0"]
    return ev


def device_mgmt_unreachable() -> dict:
    return _device(
        meta={"device": "Test-SW01", "version": None, "source": "ssh:test", "mode": "online",
              "ts": "2026-12-19T21:00:00+08:00", "mutated": False, "commands": []},
        interfaces={}, interface_brief=[],
        errors=[{"section": "ssh", "command": "display version", "error": "timeout after 20s"}],
    )


def device_malformed() -> dict:
    return {"schema": "netops.device-evidence.v1", "meta": {"device": "X"}, "interfaces": None}


def table_map() -> dict:
    return {
        "version": 1,
        "codes": {
            "T_DNS_FIX": {
                "category": "DNS 解析失败",
                "description": "test mapping for DNS",
                "params_schema": {"type": "object", "properties": {"domains": {"type": "array"}}},
                "default_params": {"mode": "test"},
                "rollback": "restore dns config",
                "requires_approval": True,
            },
            "T_PROXY_FIX": {
                "category": "代理配置漂移",
                "description": "test mapping for proxy drift",
                "params_schema": {"type": "object", "properties": {}},
                "default_params": {},
                "rollback": "restore proxy config",
                "requires_approval": True,
            },
        },
    }


def table_partial() -> dict:
    t = table_map()
    del t["codes"]["T_PROXY_FIX"]
    return t


def all_fixtures() -> dict[str, object]:
    return {
        "endpoint_healthy": endpoint_healthy(),
        "endpoint_dns_fail": endpoint_dns_fail(),
        "endpoint_proxy_drift": endpoint_proxy_drift(),
        "endpoint_link_flap": endpoint_link_flap(),
        "endpoint_route_blackhole": endpoint_route_blackhole(),
        "endpoint_upstream_down": endpoint_upstream_down(),
        "endpoint_malformed": endpoint_malformed(),
        "device_healthy": device_healthy(),
        "device_port_down": device_port_down(),
        "device_vlan_mismatch": device_vlan_mismatch(),
        "device_trunk_missing": device_trunk_missing(),
        "device_stp_risk": device_stp_risk(),
        "device_mgmt_unreachable": device_mgmt_unreachable(),
        "device_malformed": device_malformed(),
        "table_map": table_map(),
        "table_partial": table_partial(),
    }


VENDOR_CONFIGS: dict[str, str] = {
    "h3c_switch.txt": """#
 version 7.1.070, Release 6126P02
#
 sysname H3C-SW01
#
 vlan 10
  name office
#
 vlan 20
  name guest
#
interface Vlan-interface10
 ip address 192.168.10.1 255.255.255.0
#
interface Vlan-interface20
 ip address 192.168.20.1 255.255.255.0
#
interface GigabitEthernet1/0/1
 port link-type trunk
 port trunk permit vlan 10 20
 port trunk pvid vlan 10
#
interface GigabitEthernet1/0/2
 port link-type access
 port access vlan 10
 stp disable
#
interface GigabitEthernet1/0/3
 port link-type trunk
 port trunk permit vlan all
#
""",
    "cisco_switch.txt": """version 15.2
!
hostname SW-CORE-01
!
vlan 10
 name users
!
vlan 20
 name voice
!
interface GigabitEthernet1/0/1
 switchport mode trunk
 switchport trunk native vlan 10
 switchport trunk allowed vlan 10,20,30-32
!
interface GigabitEthernet1/0/2
 switchport mode access
 switchport access vlan 20
!
interface GigabitEthernet1/0/3
 switchport mode trunk
 switchport trunk allowed vlan 10,20
 switchport trunk native vlan 99
!
interface Vlan10
 ip address 192.168.10.1 255.255.255.0
!
ip route 0.0.0.0 0.0.0.0 192.168.10.254
!
""",
    "cisco_router.txt": """!
version 15.4
!
hostname R-EDGE-01
!
interface GigabitEthernet0/0
 description to-ISP
 ip address 203.0.113.2 255.255.255.252
 no shutdown
!
interface GigabitEthernet0/1
 description to-LAN
 ip address 192.168.50.1 255.255.255.0
 no shutdown
!
ip route 0.0.0.0 0.0.0.0 203.0.113.1
!
router ospf 1
 network 192.168.50.0 0.0.0.255 area 0
!
""",
    "cisco_router_no_default.txt": """!
version 15.4
!
hostname R-BRANCH-01
!
interface GigabitEthernet0/0
 ip address 10.10.10.1 255.255.255.0
!
interface GigabitEthernet0/1
 ip address 10.10.20.1 255.255.255.0
!
""",
    "ruijie_switch.txt": """! Ruijie RGOS Software, Version 11.0(4)B12
!
version 12.5
!
hostname RG-SW01
!
vlan 10
!
vlan 20
!
interface GigabitEthernet 0/1
 switchport mode trunk
 switchport trunk allowed vlan only 10,20
!
interface GigabitEthernet 0/2
 switchport mode access
 switchport access vlan 10
!
interface Vlan 10
 ip address 192.168.10.1 255.255.255.0
!
""",
    "zte_switch.txt": """!
! ZTE ZXROS (ZXR10) configuration
version V3.00.20
!
hostname ZXR10-SW01
!
vlan 10
!
vlan 20
!
interface gei_1/1
 switchport mode trunk
 switchport trunk native vlan 10
 switchport trunk vlan 10,20,30
!
interface gei_1/2
 switchport mode access
 switchport access vlan 20
!
interface gei_1/3
 switchport mode trunk
 switchport trunk vlan 10,20
 switchport trunk native vlan 99
!
interface vlan10
 ip address 192.168.10.1 255.255.255.0
!
""",
    "zte_router.txt": """!
version V3.00.20
!
hostname ZXR10-R01
!
interface gei_0/0/0
 description to-ISP
 ip address 203.0.113.2 255.255.255.252
 no shutdown
!
interface gei_0/0/1
 ip address 192.168.70.1 255.255.255.0
!
ip route 0.0.0.0 0.0.0.0 203.0.113.1
!
router ospf 1
 network 192.168.70.0 0.0.0.255 area 0
!
""",
    "zte_router_no_default.txt": """!
version V3.00.20
!
hostname ZXR10-R02
!
interface gei_0/0/0
 ip address 10.1.1.1 255.255.255.0
!
""",
    "juniper_router.txt": """set system hostname R-JN-01
set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.2/30
set interfaces ge-0/0/1 unit 0 family inet address 192.168.60.1/24
set interfaces ge-0/0/1 unit 0 description to-LAN
set routing-options static route 0.0.0.0/0 next-hop 203.0.113.1
""",
    "h3c_v5.txt": """#
 version 5.20, Release 2221P02
#
 sysname H3C-V5-SW01
#
 vlan 10
  name office
#
 vlan 20
  name guest
#
 interface Vlan-interface10
  ip address 192.168.10.1 255.255.255.0
#
 interface GigabitEthernet1/0/1
  port link-type trunk
  port trunk permit vlan 10 20
  port trunk pvid vlan 10
#
 interface GigabitEthernet1/0/2
  port link-type trunk
  port trunk permit vlan 10 20
  port trunk pvid vlan 20
  stp disable
#
""",
    "cisco_iosxe.txt": """!
! Cisco IOS-XE Software, Version 16.09.04
version 16.9
!
hostname XE-SW01
!
vlan 10
 name users
!
vlan 20
 name voice
!
vlan 30
 name mgmt
!
interface GigabitEthernet0/1
 switchport mode trunk
 switchport trunk allowed vlan 10,20
 switchport trunk allowed vlan add 30
!
interface GigabitEthernet0/2
 no switchport
 ip address 10.1.1.1 255.255.255.252
 no shutdown
!
ip route 0.0.0.0 0.0.0.0 10.1.1.2
!
""",
    "juniper_brace.txt": """system {
    hostname R-JN-BRACE;
}
interfaces {
    ge-0/0/0 {
        unit 0 {
            family inet {
                address 10.0.0.1/30;
            }
        }
    }
    ge-0/0/1 {
        unit 0 {
            family inet {
                address 192.168.60.1/24;
            }
        }
    }
}
routing-options {
    static {
        route 0.0.0.0/0 next-hop 10.0.0.2;
    }
}
protocols {
    ospf {
        area 0.0.0.0 {
            interface ge-0/0/1.0;
        }
    }
}
""",
}


def write_all() -> list[Path]:
    FIX_DIR.mkdir(parents=True, exist_ok=True)
    written = []
    for name, data in all_fixtures().items():
        p = FIX_DIR / f"{name}.json"
        p.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        written.append(p)
    vdir = FIX_DIR / "vendor_configs"
    vdir.mkdir(parents=True, exist_ok=True)
    for name, text in VENDOR_CONFIGS.items():
        p = vdir / name
        p.write_text(text, encoding="utf-8")
        written.append(p)
    return written


if __name__ == "__main__":
    for p in write_all():
        print(p)
