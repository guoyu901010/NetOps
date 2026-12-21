"""Endpoint-layer classification rules (evidence.v2 -> Draft).

Priority (short-circuit): link -> route/gateway -> DNS -> proxy -> app/upstream -> healthy/unknown.
"""
from __future__ import annotations

import re
from typing import Any

from .rules_common import Draft


def _probe_summary(tcp: list, https: list) -> str:
    parts = [f"{t.get('host')}:{t.get('port')}={'ok' if t.get('ok') else 'fail'}" for t in tcp]
    parts += [f"{h.get('url')}={'ok' if h.get('ok') else 'fail'}" for h in https]
    return ", ".join(parts)


def classify_endpoint(ev: dict[str, Any]) -> Draft:
    errors = ev.get("errors") or []
    link = ev.get("link") or {}
    net = ev.get("network") or {}
    proxy = ev.get("proxy") or {}
    app = ev.get("app") or {}

    adapters = link.get("adapters") or []
    phys = [a for a in adapters if not a.get("is_virtual")]
    up_phys = [a for a in phys if a.get("up")]
    updown = int(link.get("updown_events_24h") or 0)
    routes = net.get("default_routes") or []
    gw = net.get("gateway") or {}
    dns = net.get("dns") or {}
    dns_queries = dns.get("queries") or {}
    tcp = app.get("tcp") or []
    https = app.get("https") or []
    via = [x for x in https if "skipped" in x]
    direct = [x for x in https if "skipped" not in x]
    tcp_ok = any(x.get("ok") for x in tcp)
    via_ok = any(x.get("ok") for x in via)
    direct_ok = any(x.get("ok") for x in direct)
    any_ok = any(x.get("ok") for x in tcp) or any(x.get("ok") for x in https)
    evidence: list[str] = []

    # ---- 1. link ----
    if not phys:
        return Draft("未知", "low", ["endpoint: 证据中无物理网卡信息"], {}, "endpoint")
    if not up_phys:
        evidence.append(f"endpoint: 无物理接口 Up（适配器: {', '.join(str(a.get('name')) + '=' + str(a.get('status')) for a in phys)}）")
        if updown:
            evidence.append(f"endpoint: 24h 内 NIC up/down 事件 {updown} 次")
        return Draft("单接口链路抖动", "medium", evidence,
                     {"interfaces": [a.get("name") for a in phys if not a.get("up")]}, "endpoint")
    if updown >= 2:
        evidence.append(f"endpoint: 24h 内 NIC up/down 事件 {updown} 次（当前 Up: {', '.join(str(a.get('name')) for a in up_phys)}）")
        return Draft("单接口链路抖动", "medium", evidence,
                     {"interfaces": [a.get("name") for a in up_phys]}, "endpoint")

    # ---- 2. route / gateway ----
    if not routes:
        evidence.append("endpoint: 默认路由表为空")
        return Draft("路由不可达", "high", evidence, {"gateway": None}, "endpoint")
    gw_ip = gw.get("ip")
    gw_ping = bool(gw.get("ping"))
    if not gw_ip:
        evidence.append("endpoint: 存在默认路由但无法确定网关地址")
        return Draft("路由不可达", "medium", evidence,
                     {"routes": [f"{r.get('nexthop')}/{r.get('interface')}" for r in routes]}, "endpoint")
    if not gw_ping and not direct_ok:
        evidence.append(f"endpoint: 网关 {gw_ip} 不可达（默认路由 {routes[0].get('nexthop')} via {routes[0].get('interface')}）")
        return Draft("路由不可达", "high", evidence, {"gateway": gw_ip}, "endpoint")
    if not gw_ping and direct_ok:
        evidence.append(f"endpoint: 网关 {gw_ip} ping 不通但直连 HTTPS 成功，视为 ICMP 被过滤")

    # ---- 3. DNS ----
    failed = [d for d, v in dns_queries.items() if not v.get("ok")]
    if dns_queries and failed:
        evidence.append(f"endpoint: {len(failed)}/{len(dns_queries)} 个探测域解析失败: {', '.join(failed[:4])}")
        hint = {"domains": failed, "dns_servers": dns.get("servers")}
        if len(failed) == len(dns_queries):
            if tcp_ok or direct_ok:
                evidence.append(f"endpoint: IP 直连成功（{_probe_summary(tcp, direct)}），指向 DNS 解析环节")
                return Draft("DNS 解析失败", "high", evidence, hint, "endpoint")
            evidence.append("endpoint: 全部域名解析失败且无直连成功证据，无法排除上游因素")
            return Draft("DNS 解析失败", "medium", evidence, hint, "endpoint")
        if tcp_ok or direct_ok:
            return Draft("DNS 解析失败", "medium", evidence, hint, "endpoint")

    # ---- 4. proxy drift ----
    wininet = proxy.get("wininet") or {}
    ports = proxy.get("ports") or []
    listen_map: dict[int, dict] = {}
    for p in ports:
        try:
            listen_map[int(p.get("port"))] = p
        except (TypeError, ValueError):
            continue
    env_proxy = proxy.get("env") or {}
    drift: list[str] = []
    proxy_server = wininet.get("server")
    if int(wininet.get("enable") or 0) == 1 and proxy_server:
        _, _, port_s = str(proxy_server).rpartition(":")
        if port_s.isdigit():
            p = listen_map.get(int(port_s))
            if p is not None and not p.get("listen"):
                drift.append(f"endpoint: 系统代理 {proxy_server} 端口无监听进程")
    for k, v in env_proxy.items():
        m = re.search(r"://(?:127\.0\.0\.1|localhost):(\d+)", str(v))
        if m:
            p = listen_map.get(int(m.group(1)))
            if p is not None and not p.get("listen"):
                drift.append(f"endpoint: 环境变量 {k}={v} 指向无监听端口")
    if any(not x.get("skipped") for x in via) and not via_ok and direct_ok:
        drift.append("endpoint: 经系统代理 HTTPS 失败而直连成功")
    if drift:
        evidence.extend(drift)
        return Draft("代理配置漂移", "high", evidence,
                     {"proxy_server": proxy_server, "env": dict(env_proxy)}, "endpoint")

    # ---- 5. app / upstream ----
    if not any_ok:
        if failed:
            # partial DNS failure and no probe succeeded
            evidence.append("endpoint: 应用层探测全部失败")
            return Draft("DNS 解析失败", "medium", evidence,
                         {"domains": failed, "dns_servers": dns.get("servers")}, "endpoint")
        evidence.append(f"endpoint: 网关 {gw_ip} 可达、DNS 正常，但应用探测全部失败（{_probe_summary(tcp, https)}）")
        targets = [f"{t.get('host')}:{t.get('port')}" for t in tcp] + [str(u.get("url")) for u in https]
        return Draft("上游不可达", "high", evidence, {"targets": targets}, "endpoint")

    # ---- 6. healthy / unknown ----
    if errors:
        evidence.append(f"endpoint: 采集存在 {len(errors)} 个错误项，结论降级")
        evidence.append("endpoint: 当前四层探测均通过")
        return Draft("正常", "medium", evidence, {}, "endpoint")
    evidence.append(
        f"endpoint: Up 接口 {', '.join(str(a.get('name')) for a in up_phys)}; 默认路由 {routes[0].get('nexthop')}; "
        f"网关 {gw_ip} 可达; DNS {len(dns_queries) - len(failed)}/{len(dns_queries)} 成功; {_probe_summary(tcp, https)}"
    )
    return Draft("正常", "high", evidence, {}, "endpoint")
