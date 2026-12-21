"""Packet-capture classification rules (pcap-evidence.v1 -> Draft).

Priority: insufficient sample -> DNS failure -> L2 gateway unreachable (ARP) ->
TCP SYN no reply -> TLS handshake failure -> connection reset -> link quality -> healthy/unknown.
"""
from __future__ import annotations

from typing import Any

from .rules_common import Draft

BAD_RCODES = ("SERVFAIL", "NXDOMAIN", "REFUSED")


def classify_pcap(ev: dict[str, Any]) -> Draft:
    meta = ev.get("meta") or {}
    packets = int(meta.get("packets") or 0)
    dns = ev.get("dns") or {}
    tcp = ev.get("tcp") or {}
    tls = ev.get("tls") or {}
    arp = ev.get("arp") or {}
    convs = ev.get("conversations") or []
    evidence: list[str] = []

    if packets < 10:
        return Draft("未知", "low",
                     [f"pcap: 样本不足（{packets} 包 < 10），无法判断"], {}, "pcap")

    tcp_flows_ok = any(c.get("proto") == "tcp" and int(c.get("packets") or 0) > 2 for c in convs)

    # ---- 1. DNS failure ----
    rcodes = dns.get("rcodes") or {}
    bad = {k: int(v) for k, v in rcodes.items() if k in BAD_RCODES and int(v) > 0}
    timeouts = int(dns.get("timeouts") or 0)
    if bad or timeouts:
        parts = []
        if bad:
            parts.append(f"异常响应 {bad}")
        if timeouts:
            parts.append(f"无响应 {timeouts}")
        evidence.append("pcap: DNS " + "，".join(parts))
        if tcp_flows_ok:
            evidence.append("pcap: 同时存在已建立的 TCP 流，指向 DNS 解析环节")
            conf = "high"
        else:
            evidence.append("pcap: 未见成功建立的 TCP 流，无法排除上游因素")
            conf = "medium"
        if timeouts and not bad and meta.get("truncated"):
            evidence.append("pcap: 抓包被截断，无响应计数可能不完整")
            conf = "medium"
        return Draft("DNS 解析失败", conf, evidence, {"rcodes": bad, "timeouts": timeouts}, "pcap")

    # ---- 2. L2 gateway unreachable (ARP) ----
    # ARP requests without reply are common noise (offline peers). Only treat
    # them as an L2 fault when they explain the observed failure: the target IP
    # itself is unanswered, a failed SYN's destination is unanswered, or nothing
    # on the segment answered ARP at all.
    unanswered = arp.get("unanswered") or []
    conflicts = arp.get("ip_mac_conflicts") or []
    syn_no_reply = tcp.get("syn_no_reply") or []
    if unanswered:
        un_ips = {str(u.get("ip")) for u in unanswered}
        syn_dst_ips = set()
        for x in syn_no_reply:
            flow = str(x.get("flow") or "")
            if "->" in flow:
                dst = flow.split("->")[-1].strip()
                syn_dst_ips.add(dst.rsplit(":", 1)[0])
        target_ip = meta.get("target_ip")
        req_total = sum(int(u.get("requests") or 0) for u in unanswered)
        l2_fail = bool(
            (target_ip and str(target_ip) in un_ips)
            or (syn_dst_ips & un_ips)
            or (int(arp.get("replies") or 0) == 0 and req_total >= 5)
        )
        if l2_fail:
            evidence.append("pcap: ARP 请求无应答: " + ", ".join(f"{u.get('ip')}×{u.get('requests')}" for u in unanswered[:5]))
            return Draft("二层网关不可达", "high", evidence,
                         {"unanswered": [u.get("ip") for u in unanswered]}, "pcap")
    if conflicts:
        evidence.append("pcap: IP-MAC 冲突: " + "; ".join(f"{c.get('ip')} -> {c.get('macs')}" for c in conflicts[:3]))
        return Draft("二层网关不可达", "medium", evidence,
                     {"conflicts": [c.get("ip") for c in conflicts]}, "pcap")

    # ---- 3. TCP SYN no reply ----
    if syn_no_reply:
        total = len(syn_no_reply)
        dsts: dict[str, int] = {}
        for x in syn_no_reply:
            flow = str(x.get("flow") or "")
            dst = flow.split("->")[-1].strip() if "->" in flow else flow
            dsts[dst] = dsts.get(dst, 0) + 1
        top = "、".join(f"{d}（{n} 个连接）" for d, n in sorted(dsts.items(), key=lambda kv: -kv[1])[:3])
        evidence.append(f"pcap: {total} 个 TCP 连接尝试未收到 SYN-ACK：{top}")
        return Draft("TCP 握手无响应", "high", evidence,
                     {"flows": [x.get("flow") for x in syn_no_reply[:10]]}, "pcap")

    # ---- 4. TLS handshake failure ----
    # A single TLS alert is normal (close_notify etc.) and is not reported as a
    # fault unless the capture was targeted at a specific host.
    target_ip = meta.get("target_ip")
    tls_fail = tls.get("handshake_failures") or []
    alerts = tls.get("alerts") or []
    if tls_fail:
        evidence.append("pcap: TLS 握手失败: " + ", ".join(
            f"{x.get('flow')}({x.get('reason')}{', SNI=' + x['sni'] if x.get('sni') else ''})"
            for x in tls_fail[:5]))
        if alerts:
            evidence.append(f"pcap: TLS alert 记录 {len(alerts)} 条")
        return Draft("TLS 握手失败", "high", evidence,
                     {"sni": tls.get("sni") or [], "flows": [x.get("flow") for x in tls_fail]}, "pcap")
    if alerts and target_ip:
        evidence.append(f"pcap: 目标流中出现 TLS alert 记录 {len(alerts)} 条")
        return Draft("TLS 握手失败", "medium", evidence,
                     {"sni": tls.get("sni") or [], "flows": []}, "pcap")

    # ---- 5. connection reset ----
    # Sporadic RSTs are normal (client aborts, server closes). Only report when
    # the capture is targeted, or RST is repetitive across flows.
    rsts = tcp.get("rst") or []
    rst_total = sum(int(x.get("rst_count") or 0) for x in rsts)
    if rsts and (target_ip or len(rsts) >= 3 or any(int(x.get("rst_count") or 0) >= 3 for x in rsts)):
        evidence.append("pcap: TCP RST 流: " + ", ".join(f"{x.get('flow')}×{x.get('rst_count')}" for x in rsts[:5]))
        return Draft("连接被重置", "high" if (target_ip or rst_total >= 3) else "medium", evidence,
                     {"flows": [x.get("flow") for x in rsts[:10]]}, "pcap")

    # ---- 6. link quality ----
    retrans = int(tcp.get("retrans") or 0)
    rate = float(tcp.get("retrans_rate") or 0.0)
    dup_ack = int(tcp.get("dup_ack") or 0)
    zero_win = int(tcp.get("zero_window") or 0)
    tcp_pkts = int((ev.get("protocols") or {}).get("tcp") or 0)
    dup_ratio = (dup_ack / tcp_pkts) if tcp_pkts else 0.0
    if (retrans >= 5 and rate >= 0.05) or (dup_ack >= 10 and dup_ratio >= 0.10) or zero_win >= 5:
        evidence.append(f"pcap: 重传 {retrans} 次（率 {rate:.1%}）、重复 ACK {dup_ack} 次（占比 {dup_ratio:.1%}）、零窗口 {zero_win} 次")
        return Draft("链路质量差（丢包/重传）", "medium", evidence,
                     {"retrans": retrans, "dup_ack": dup_ack, "zero_window": zero_win}, "pcap")

    # ---- 7. healthy / unknown ----
    experts = ev.get("experts") or []
    if any(x.get("severity") == "error" for x in experts):
        evidence.append(f"pcap: 存在未归类错误发现 {len(experts)} 条")
        return Draft("未知", "low", evidence, {}, "pcap")
    evidence.append(
        f"pcap: {packets} 包/{float(meta.get('duration_s') or 0):.1f}s，会话 {len(convs)} 条，"
        f"DNS {dns.get('query_count', 0)} 查询/{dns.get('response_count', 0)} 响应，无异常特征"
    )
    # latency insights (present only in newer analyzer output)
    lat_parts: list[str] = []
    dns_lat = dns.get("latency_ms") if isinstance(dns.get("latency_ms"), dict) else {}
    if dns_lat.get("samples"):
        lat_parts.append(f"DNS 平均 {float(dns_lat.get('avg_ms') or 0):.1f}ms / 最大 {float(dns_lat.get('max_ms') or 0):.1f}ms")
    rtt = tcp.get("connect_rtt_ms") if isinstance(tcp.get("connect_rtt_ms"), dict) else {}
    if rtt.get("samples"):
        lat_parts.append(f"TCP 建连 RTT 平均 {float(rtt.get('avg_ms') or 0):.1f}ms / 最大 {float(rtt.get('max_ms') or 0):.1f}ms")
    if lat_parts:
        evidence.append("pcap: 耗时指标 " + "，".join(lat_parts))
    return Draft("正常", "high", evidence, {}, "pcap")
