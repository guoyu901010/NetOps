"""Pcap/pcapng analyzer producing ``netops.pcap-evidence.v1``.

Two engines produce the same evidence shape:

* ``scapy`` -- the historical scapy-based dissector (primary path on hosts that
  have scapy installed).  Best for small captures and non-Ethernet link types.
* ``raw`` -- the pure-Python Ethernet/IP/TCP/UDP decoder in
  :mod:`netops.pcap.reader`; roughly an order of magnitude faster than scapy
  dissection.  Kept at parity with the scapy path for protocols, DNS
  (A/AAAA/CNAME, raw qnames), TCP health (retransmission / duplicate ACK /
  zero window), TCP connect RTT, TLS heuristics, ICMP, ARP and every expert
  anchor (frame + timestamp).

``analyze_pcap(path, target=None, max_packets=None, engine='auto',
dns_slow_ms=None, tcp_slow_ms=None, raw_auto_min_bytes=None,
tls_keylog=None)``:

* ``engine='auto'`` (default) -- use the raw fast path for large captures
  (``size >= raw_auto_min_bytes``, default ``RAW_AUTO_MIN_BYTES`` = 512 KiB;
  override with the ``raw_auto_min_bytes`` kwarg or the
  ``NETOPS_RAW_AUTO_MIN_BYTES`` environment variable, kwarg wins) whose link
  type is Ethernet (classic pcap linktype 1, or pcapng where every IDB is
  linktype 1); use scapy for everything else.  If scapy is not installed the
  raw path always runs.
* ``engine='scapy'`` -- force the historical scapy path (falls back to raw only
  when scapy cannot be imported).
* ``engine='raw'`` (``'fallback'`` is accepted as an alias) -- force the raw
  path.
* ``tls_keylog=path`` (default ``None``) -- optional user-supplied
  SSLKEYLOGFILE.  Only when given are matching TLS 1.2 AES-GCM flows
  decrypted (with those user keys) into ``tls.decrypted_flows`` /
  ``tls.http_requests``; without it nothing is decrypted and no keylog fields
  appear.  A missing/unreadable keylog or unmatched entries leave traffic
  encrypted and never affect the rest of the evidence.

``dns_slow_ms`` / ``tcp_slow_ms`` override the slow-DNS / slow-TCP-connect
thresholds for this analysis (default ``DNS_SLOW_MS`` = 500 ms and
``TCP_SLOW_CONNECT_MS`` = 1000 ms); they must be positive finite numbers.
``raw_auto_min_bytes`` must be a positive whole number.  Invalid option values
raise ``ValueError`` before any capture is read.  The effective thresholds are
recorded in ``dns.latency_ms.slow_threshold_ms`` /
``tcp.connect_rtt_ms.slow_threshold_ms`` and in the ``dns_slow`` /
``tcp_slow_connect`` expert summaries.

``meta.engine`` records which engine actually ran: ``'scapy'``, ``'raw'`` for
auto/explicit raw, or ``'fallback'`` when the private ``_analyze_fallback``
helper is called directly (kept for backwards compatibility with existing
tests/callers).  All engines stream the capture through
``netops.pcap.reader.iter_packets`` / scapy's ``PcapReader`` and honour
``target`` filtering and ``max_packets``.

The analyzer is purely offline and read-only.

Deep metrics: ``dns.latency_ms`` / ``dns.slow_queries`` (query -> response
latency, slow threshold 500 ms by default), ``tcp.connect_rtt_ms`` /
``tcp.slow_connects`` (first SYN -> first SYN-ACK RTT, slow threshold 1000 ms
by default), ``tcp.slow_flows``
(top 10 conversations by duration, tie by bytes) and refined TLS handshake
failure reasons (alert > TCP RST > no ServerHello).  A TLS alert record also
carries ``level`` / ``description`` / ``description_name``.

Expert anchors: every finding in ``experts`` carries the 1-based capture frame
number and the capture timestamp (epoch seconds) of the packet that triggered
it -- the first SYN for ``tcp_syn_no_reply``, the first ClientHello for
``tls_handshake_failure``, the earliest still-pending query for ``dns_timeout``,
the earliest retransmission / duplicate ACK / zero-window advertisement, the
first unanswered request for ``arp_no_reply`` and the first appearance of the
second (conflicting) MAC for ``arp_ip_mac_conflict``.  Values stay ``0`` /
``0.0`` only when the trigger is genuinely unobservable (e.g. the capture has
no packet timestamps, as with pcapng Simple Packet Blocks on the fallback
reader) -- never as a placeholder for a known packet.  ``dns_slow`` anchors the
slowest response in ``slow_queries``; ``tcp_slow_connect`` anchors the SYN-ACK
of the slowest handshake; ``tls_alert`` anchors the alert record itself while
``tls_handshake_failure`` keeps anchoring the first ClientHello.

Evidence extensions (additive, same shape on both engines): each of the
top-50 conversations carries ``frames`` (first ``MAX_CONV_FRAMES`` = 100
frames with frame/ts/size/src/dst/sport/dport/flags/payload_len/summary),
``frames_total`` and ``frames_truncated``; the top-level ``tcp_streams`` list
reassembles up to 20 TCP flows by sequence number (out-of-order,
retransmission/overlap and gap accounting, printable ``first_payload``
preview, optional ``http_request`` line); and ``tls`` gains cleartext
``client_versions`` / ``server_versions`` / ``cipher_suites`` handshake
metadata, plus ``certificates`` / ``certificate_count`` /
``certificate_expired`` parsed from Certificate handshake messages (TLS 1.2
and TLS 1.3 layouts; requires cryptography.x509 and degrades to empty
certificate metadata when it is unavailable).  TLS payloads are never
decrypted unless the caller passes ``tls_keylog=...`` (a user-supplied
SSLKEYLOGFILE): only then are matching TLS 1.2 AES-GCM flows decrypted into
``tls.decrypted_flows`` / ``tls.http_requests`` and flagged
``tls.keylog_used``.  Shared implementation lives in :mod:`netops.pcap.streams`
so the scapy and raw engines agree.
"""
from __future__ import annotations

import collections
import datetime as _dt
import ipaddress
import math
import os
import socket
import struct
from pathlib import Path
from typing import Any

from .streams import (
    MAX_CONV_FRAMES,
    MAX_TCP_STREAMS,
    TLS_KEYLOG_NOTE,
    TlsHandshakeMetadata,
    _dns_read_name as _dns_read_name,
    _parse_dns_message,
    build_frame_record,
    load_tls_keylog,
    summarize_tcp_stream,
)

DNS_RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
DNS_SLOW_MS = 500
TCP_SLOW_CONNECT_MS = 1000

# Captures at/above this size whose link type is Ethernet use the pure-Python
# raw fast path in ``engine='auto'`` mode: large files are where scapy's
# per-packet dissection cost dominates (raw is roughly 10-25x faster).
RAW_AUTO_MIN_BYTES = 512 * 1024
RAW_AUTO_MIN_BYTES_ENV = "NETOPS_RAW_AUTO_MIN_BYTES"
_ENGINE_ALIASES = {"auto": "auto", "scapy": "scapy", "raw": "raw", "fallback": "raw"}


def _normalize_engine(engine: str | None) -> str:
    """Validate ``engine`` -> ``'auto' | 'scapy' | 'raw'`` (``'fallback'`` aliases raw)."""
    key = str(engine if engine is not None else "auto").strip().lower()
    if key not in _ENGINE_ALIASES:
        raise ValueError(f"unsupported pcap engine: {engine!r} (expected auto, scapy or raw)")
    return _ENGINE_ALIASES[key]


def _positive_number(value: Any, name: str, *, integer: bool = False,
                     allow_text: bool = False) -> int | float:
    """Validate an analyzer option as a positive finite number.

    ``integer=True`` additionally requires a whole number and returns ``int``.
    Only environment-variable values opt into text parsing (``allow_text``);
    direct keyword arguments must be real numbers (``bool`` is rejected).
    """
    num: int | float
    if isinstance(value, bool):
        raise ValueError(f"{name} must be a positive number, got {value!r}")
    if isinstance(value, int):
        num = value
    elif isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"{name} must be a positive finite number, got {value!r}")
        num = value
    elif allow_text and isinstance(value, str):
        text = value.strip()
        try:
            num = int(text, 10)
        except ValueError:
            try:
                num = float(text)
            except ValueError:
                raise ValueError(f"{name} must be a positive number, got {value!r}") from None
            if not math.isfinite(num):
                raise ValueError(f"{name} must be a positive finite number, got {value!r}")
    else:
        raise ValueError(f"{name} must be a positive number, got {value!r}")
    if num <= 0:
        raise ValueError(f"{name} must be a positive number, got {value!r}")
    if integer:
        if isinstance(num, float):
            if not num.is_integer():
                raise ValueError(f"{name} must be a positive whole number, got {value!r}")
            return int(num)
        return num
    return num


def _slow_thresholds(dns_slow_ms: int | float | None = None,
                     tcp_slow_ms: int | float | None = None) -> tuple[int | float, int | float]:
    """Resolve/validate slow-connection thresholds (``None`` -> module defaults)."""
    dns = DNS_SLOW_MS if dns_slow_ms is None else _positive_number(dns_slow_ms, "dns_slow_ms")
    tcp = (TCP_SLOW_CONNECT_MS if tcp_slow_ms is None
           else _positive_number(tcp_slow_ms, "tcp_slow_ms"))
    return dns, tcp


def _resolve_raw_auto_min_bytes(raw_auto_min_bytes: int | float | None = None) -> int:
    """Resolve the auto-engine size threshold: kwarg > env > module default."""
    if raw_auto_min_bytes is not None:
        return int(_positive_number(raw_auto_min_bytes, "raw_auto_min_bytes", integer=True))
    env_text = os.environ.get(RAW_AUTO_MIN_BYTES_ENV)
    if env_text is None or not env_text.strip():
        return int(RAW_AUTO_MIN_BYTES)
    return int(_positive_number(env_text, RAW_AUTO_MIN_BYTES_ENV, integer=True, allow_text=True))

# Common TLS alert description codes (RFC 5246 / RFC 8446 / extensions).
TLS_ALERT_NAMES: dict[int, str] = {
    0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac",
    40: "handshake_failure", 42: "bad_certificate", 43: "unsupported_certificate",
    44: "certificate_revoked", 45: "certificate_expired", 46: "certificate_unknown",
    47: "illegal_parameter", 48: "unknown_ca", 50: "decode_error",
    51: "decrypt_error", 70: "protocol_version", 80: "internal_error",
    90: "user_canceled", 109: "missing_extension", 112: "unrecognized_name",
    116: "certificate_required", 120: "no_application_protocol",
}


def _now() -> str:
    return _dt.datetime.now().astimezone().isoformat(timespec="seconds")


def _canonical_ip(value: str | None) -> str:
    """Canonical text form of an IPv4/IPv6 literal; non-IP text is returned as-is."""
    text = str(value or "").strip()
    if not text:
        return text
    try:
        return ipaddress.ip_address(text).compressed
    except ValueError:
        return text


def _resolve_target(target: str | None) -> tuple[str | None, int | None]:
    """Split a target into ``(canonical_ip, port)``.

    Accepted forms: ``host:port``, ``ipv4:port``, ``[ipv6]:port``, a bare
    IPv4/IPv6 literal and a bare hostname (optionally ``host:port``).
    ``meta.target_ip`` intentionally stays a plain canonical IP string (never
    bracketed and never carrying a port) so rules_pcap can keep comparing it
    with ARP IPs and flow destinations.
    """
    if not target:
        return None, None
    text = str(target).strip()
    if not text:
        return None, None
    host = text
    port: int | None = None
    if text.startswith("["):
        end = text.find("]")
        if end > 1:
            host = text[1:end]
            rest = text[end + 1:]
            if rest.startswith(":") and rest[1:].isdigit():
                port = int(rest[1:])
    elif text.count(":") == 1:
        h, _, p = text.partition(":")
        host = h
        port = int(p) if p.isdigit() else None
    host = host.strip()
    # IP literals (IPv4 or IPv6) never go through DNS.
    try:
        return ipaddress.ip_address(host).compressed, port
    except ValueError:
        pass
    try:
        return _canonical_ip(socket.gethostbyname(host)), port
    except OSError:
        pass
    # Hostname that only has AAAA records: resolve to a canonical IPv6 literal.
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError:
        return host, port
    for family in (socket.AF_INET, socket.AF_INET6):
        for info in infos:
            if info[0] == family and info[4]:
                return _canonical_ip(info[4][0]), port
    return host, port


def _udp_payload(available: bytes, udp_len: int) -> bytes:
    """UDP payload bounded by the UDP length field (shared parity helper).

    Both engines pass the bytes following the UDP header up to the end of the
    captured frame plus the on-wire UDP length field.  Padding beyond the
    declared UDP length is excluded, so scapy (which may expose Ethernet
    padding in the UDP payload) and raw agree on payload_len / summaries.
    """
    total = int(udp_len)
    if total < 8:
        return bytes(available)
    return bytes(available)[:total - 8]


def _parse_sni(payload: bytes) -> str | None:
    try:
        p = 5 + 4 + 2 + 32
        sid_len = payload[p]
        p += 1 + sid_len
        cipher_len = struct.unpack(">H", payload[p:p + 2])[0]
        p += 2 + cipher_len
        comp_len = payload[p]
        p += 1 + comp_len
        if p + 2 > len(payload):
            return None
        ext_total = struct.unpack(">H", payload[p:p + 2])[0]
        p += 2
        end = min(len(payload), p + ext_total)
        while p + 4 <= end:
            etype, elen = struct.unpack(">HH", payload[p:p + 4])
            p += 4
            if etype == 0 and p + 5 <= len(payload):
                q = p + 3
                nlen = struct.unpack(">H", payload[q:q + 2])[0]
                return payload[q + 2:q + 2 + nlen].decode("ascii", "replace")
            p += elen
    except Exception:
        return None
    return None


def _latency_stats(values: list[float]) -> dict[str, Any]:
    """samples / avg_ms / p95_ms (nearest-rank) / max_ms, rounded to 2 decimals."""
    n = len(values)
    if n == 0:
        return {"samples": 0, "avg_ms": 0.0, "p95_ms": 0.0, "max_ms": 0.0}
    ordered = sorted(float(v) for v in values)
    rank = max(0, (95 * n + 99) // 100 - 1)  # ceil(0.95 * n) - 1
    return {
        "samples": n,
        "avg_ms": round(sum(ordered) / n, 2),
        "p95_ms": round(ordered[min(rank, n - 1)], 2),
        "max_ms": round(ordered[-1], 2),
    }


def _tls_alert_name(code: int | None) -> str:
    if code is None:
        return "unknown"
    return TLS_ALERT_NAMES.get(int(code), str(code))


def _tls_alert_fields(record: bytes) -> tuple[int | None, int | None, str]:
    """Extract (level, description code, description name) from a TLS alert record.

    ``record`` starts at the 5-byte TLS record header (content type 0x15, version).
    The alert level is byte 5 and the description is byte 6; short/malformed
    records yield ``None`` fields instead of raising.
    """
    level = record[5] if len(record) > 5 else None
    desc = record[6] if len(record) > 6 else None
    return level, desc, _tls_alert_name(desc)


def _tls_alert_summary(desc: int | None, name: str) -> str:
    if desc is None:
        return "TLS alert 记录"
    return f"TLS alert：{name} ({desc})"


def _new_tls_flow(fkey: tuple) -> dict[str, Any]:
    return {"client_hello": False, "server_hello": False, "alert": False, "sni": None,
            "client_hello_frame": 0, "client_hello_ts": 0.0,
            "alert_frame": 0, "alert_ts": 0.0, "alert_desc": None, "alert_name": None,
            "flow": fkey[0] + " <-> " + fkey[1]}


def _build_tls_failures(tls_capture: dict, flows: dict) -> list[dict]:
    """Handshake failures for flows with an observed SYN, ClientHello and no ServerHello.

    The anchor stays the first ClientHello frame/timestamp (existing contract).
    The reason is refined in priority order: TLS alert > TCP RST after ClientHello >
    no ServerHello.
    """
    failures: list[dict] = []
    for fkey, t in tls_capture.items():
        fl = flows.get(fkey) or {}
        if not (t.get("client_hello") and not t.get("server_hello")
                and int(fl.get("syn") or 0) > 0):
            continue
        ch_frame = int(t.get("client_hello_frame") or 0)
        ch_ts = float(t.get("client_hello_ts") or 0.0)
        item: dict[str, Any] = {"flow": t.get("flow", ""), "sni": t.get("sni"),
                                "frame": ch_frame, "ts": round(ch_ts, 6)}
        if t.get("alert"):
            desc_code = t.get("alert_desc")
            name = t.get("alert_name") or _tls_alert_name(desc_code)
            item["reason"] = "alert"
            item["reason_label"] = f"TLS alert：{name} ({desc_code})"
            item["alert_name"] = name
            item["alert_code"] = desc_code
        elif int(fl.get("rst") or 0) > 0:
            item["reason"] = "tcp_reset"
            item["reason_label"] = "ClientHello 后连接被 TCP RST 重置"
        else:
            item["reason"] = "client_hello_no_server_hello"
            item["reason_label"] = "ClientHello 后无 ServerHello"
        failures.append(item)
    return failures


def _tls_failure_summary(item: dict) -> str:
    label = item.get("reason_label") or item.get("reason") or ""
    sni = item.get("sni")
    return f"TLS 握手失败：{label}" + (f" (SNI={sni})" if sni else "")


def _all_tcp_streams(flows: dict) -> list[dict]:
    """Reassembled payload summaries for every TCP flow, sorted bytes desc.

    Uses the per-flow payload segments collected by both analyzer engines:
    stream_segs is the arrival-ordered list of
    (src_ip, sport, dst_ip, dport, seq, payload) and packets the flow's
    total TCP packet count.  Handshake-only flows yield bytes=0 and an empty
    first_payload.
    """
    items: list[dict] = []
    for fkey, fl in flows.items():
        item = summarize_tcp_stream(
            list(fkey), int(fl.get("packets") or 0), fl.get("client"),
            list(fl.get("stream_segs") or []),
        )
        items.append(item)
    items.sort(key=lambda s: (-s["bytes"], -s["packets"], s["endpoints"]))
    return items


def _build_tcp_streams(flows: dict, limit: int = MAX_TCP_STREAMS) -> list[dict]:
    """Top TCP stream summaries by deduplicated payload bytes (desc), capped."""
    return _all_tcp_streams(flows)[:limit]


def _build_tls_evidence(tls: dict, tls_failures: list[dict], tls_meta: TlsHandshakeMetadata,
                        flows: dict, reference_ts: float | None,
                        keylog_entries: dict[str, bytes] | None) -> dict:
    """Assemble the top-level tls block shared by both analyzer engines.

    Certificate metadata is always present (empty lists / None when absent or
    when cryptography.x509 is unavailable).  Keylog decryption fields are only
    added when the caller supplied ``tls_keylog``; without it the evidence
    shape and work are unchanged.
    """
    tls_meta.scan_flow_streams(flows)
    cert_fields = tls_meta.certificate_fields(reference_ts=reference_ts)
    out: dict = {
        "client_hellos": tls["client_hellos"],
        "server_hellos": tls["server_hellos"],
        "sni": tls["sni"],
        "alerts": tls["alerts"][:50],
        "handshake_failures": tls_failures,
        "client_versions": tls_meta.client_versions,
        "server_versions": tls_meta.server_versions,
        "cipher_suites": tls_meta.cipher_suites,
        "certificates": cert_fields["certificates"],
        "certificate_count": cert_fields["certificate_count"],
        "certificate_expired": cert_fields["certificate_expired"],
    }
    if keylog_entries is not None:
        decrypted = tls_meta.decrypt_keylog_flows(flows, keylog_entries)
        out["decrypted_flows"] = decrypted["decrypted_flows"]
        out["http_requests"] = decrypted["http_requests"]
        out["keylog_used"] = decrypted["keylog_used"]
        out["keylog_note"] = TLS_KEYLOG_NOTE
    return out


def _slow_dns_item(rec: dict) -> dict:
    return {"qname": rec["qname"], "qtype": rec["qtype"], "latency_ms": rec["latency_ms"],
            "rcode": rec["rcode"], "frame": rec["frame"], "query_frame": rec["query_frame"],
            "client": rec["client"], "server": rec["server"], "ts": rec["ts"]}


def _tcp_connect_metrics(flows: dict,
                         tcp_slow_ms: int | float | None = None
                         ) -> tuple[dict[str, Any], list[dict], list[dict]]:
    """TCP connect RTT metrics from the earliest SYN / earliest SYN-ACK per flow.

    Returns ``(connect_rtt_ms, slow_connects, experts)``. Flows missing either
    side (or with a negative RTT from out-of-order timestamps) are skipped.
    """
    tcp_ms = (TCP_SLOW_CONNECT_MS if tcp_slow_ms is None
              else _positive_number(tcp_slow_ms, "tcp_slow_ms"))
    samples: list[float] = []
    slow_all: list[dict] = []
    expert_items: list[dict] = []
    for fkey, fl in flows.items():
        syn_ts_list = fl.get("syn_ts") or []
        sa_ts_list = fl.get("synack_ts") or []
        syn_frames = fl.get("syn_frames") or []
        sa_frames = fl.get("synack_frames") or []
        if not syn_ts_list or not sa_ts_list or not syn_frames or not sa_frames:
            continue
        syn_ts_e, syn_frame_e = min(zip(syn_ts_list, syn_frames), key=lambda p: (p[0], p[1]))
        sa_ts_e, sa_frame_e = min(zip(sa_ts_list, sa_frames), key=lambda p: (p[0], p[1]))
        rtt_ms = round((sa_ts_e - syn_ts_e) * 1000.0, 2)
        if rtt_ms < 0:
            continue
        samples.append(rtt_ms)
        client = fl.get("client") or fkey[0]
        server = fl.get("server") or fkey[1]
        if rtt_ms >= tcp_ms:
            slow_all.append({"flow": f"{client} -> {server}", "rtt_ms": rtt_ms,
                             "syn_frame": int(syn_frame_e), "synack_frame": int(sa_frame_e),
                             "ts": round(sa_ts_e, 6), "client": client, "server": server})
    slow_all.sort(key=lambda x: (-x["rtt_ms"], x["synack_frame"]))
    slow_connects = slow_all[:20]
    metrics: dict[str, Any] = _latency_stats(samples)
    metrics["slow_count"] = len(slow_all)
    metrics["slow_threshold_ms"] = tcp_ms
    if slow_connects:
        first = slow_connects[0]
        expert_items.append({
            "severity": "warning", "code": "tcp_slow_connect",
            "frame": first["synack_frame"], "ts": round(first["ts"], 6),
            "summary": (f"TCP 建连 RTT 偏高：{first['flow']} {first['rtt_ms']:g} ms"
                        f"（共 {len(slow_all)} 条 ≥{tcp_ms:g}ms）"),
            "flow": first["flow"],
        })
    return metrics, slow_connects, expert_items


def _analyze_scapy(path: str, target: str | None, max_packets: int | None,
                   dns_slow_ms: int | float | None = None,
                   tcp_slow_ms: int | float | None = None,
                   tls_keylog: str | Path | None = None) -> dict[str, Any]:
    dns_ms, tcp_ms = _slow_thresholds(dns_slow_ms, tcp_slow_ms)
    from scapy.all import (  # type: ignore
        ARP, DNS, DNSQR, DNSRR, ICMP, IP, IPv6, PcapReader, TCP, UDP,
    )

    target_ip, target_port = _resolve_target(target)

    def relevant(ip_src: str | None, ip_dst: str | None, sport: int | None, dport: int | None) -> bool:
        if target_ip is None:
            return True
        # Compare canonical text forms so compressed / expanded IPv6 spellings
        # (and IPv4-mapped forms) all match the resolved target.
        if target_ip not in (_canonical_ip(ip_src), _canonical_ip(ip_dst)):
            return False
        if target_port is None:
            return True
        return target_port in (sport, dport)

    protocols: collections.Counter = collections.Counter()
    conversations: dict[tuple, dict] = {}
    flows: dict[tuple, dict] = {}
    dns_records: list[dict] = []
    dns_rcodes: collections.Counter = collections.Counter()
    dns_pending: dict[tuple, tuple[int, float]] = {}
    dns_latency_samples: list[float] = []
    slow_dns_all: list[dict] = []
    tls: dict[str, Any] = {"client_hellos": 0, "server_hellos": 0, "sni": [], "alerts": []}
    tls_meta = TlsHandshakeMetadata()
    keylog_entries = load_tls_keylog(tls_keylog) if tls_keylog is not None else None
    icmp_by_tc: collections.Counter = collections.Counter()
    icmp_unreachable: list[dict] = []
    arp_requests: collections.Counter = collections.Counter()
    arp_first_seen: dict[str, tuple[int, float]] = {}
    arp_answered: set[str] = set()
    arp_replies = 0
    arp_ip_macs: dict[str, set] = {}
    arp_mac_order: dict[str, list[str]] = {}
    arp_mac_first: dict[tuple[str, str], tuple[int, float]] = {}
    experts: list[dict] = []
    first_retrans: tuple[int, float] | None = None
    first_dup_ack: tuple[int, float] | None = None
    first_zero_window: tuple[int, float] | None = None

    frames = 0
    total_bytes = 0
    ts_first: float | None = None
    ts_last: float | None = None
    truncated = False
    tls_capture: dict[tuple, dict] = {}

    def add_expert(severity: str, code: str, frame: int, ts: float, summary: str, flow: str = "") -> None:
        if len(experts) < 200:
            experts.append({"severity": severity, "code": code, "frame": frame,
                            "ts": round(ts, 6), "summary": summary, "flow": flow})

    def note_arp_mac(ip: str, mac: str) -> None:
        """Record an IP->MAC claim and the first frame/timestamp of each MAC."""
        macs = arp_ip_macs.setdefault(ip, set())
        if mac not in macs:
            macs.add(mac)
            arp_mac_order.setdefault(ip, []).append(mac)
        arp_mac_first.setdefault((ip, mac), (frames, ts))

    def conv(proto: str, a: str, b: str, ts: float, size: int,
             frame_record: dict | None = None) -> None:
        key = (proto, tuple(sorted((a, b))))
        c = conversations.get(key)
        if c is None:
            c = conversations[key] = {"proto": proto, "endpoints": list(key[1]),
                                      "packets": 0, "bytes": 0, "first": ts, "last": ts,
                                      "frames": []}
        c["packets"] += 1
        c["bytes"] += size
        c["first"] = min(c["first"], ts)
        c["last"] = max(c["last"], ts)
        if frame_record is not None and len(c["frames"]) < MAX_CONV_FRAMES:
            c["frames"].append(frame_record)

    with PcapReader(path) as reader:
        for pkt in reader:
            frames += 1
            if max_packets and frames > max_packets:
                truncated = True
                frames -= 1
                break
            try:
                size = len(pkt)
                ts = float(pkt.time)
            except Exception:
                size = 0
                ts = 0.0
            total_bytes += size
            ts_first = ts if ts_first is None else min(ts_first, ts)
            ts_last = ts if ts_last is None else max(ts_last, ts)

            if pkt.haslayer(ARP):
                protocols["arp"] += 1
                arp = pkt[ARP]
                if arp.op == 1:
                    arp_requests[str(arp.pdst)] += 1
                    arp_first_seen.setdefault(str(arp.pdst), (frames, ts))
                    note_arp_mac(str(arp.psrc), str(arp.hwsrc))
                elif arp.op == 2:
                    arp_replies += 1
                    arp_answered.add(str(arp.psrc))
                    note_arp_mac(str(arp.psrc), str(arp.hwsrc))
                continue

            ip_src = ip_dst = None
            if pkt.haslayer(IP):
                protocols["ipv4"] += 1
                ip_src, ip_dst = str(pkt[IP].src), str(pkt[IP].dst)
            elif pkt.haslayer(IPv6):
                protocols["ipv6"] += 1
                ip_src, ip_dst = str(pkt[IPv6].src), str(pkt[IPv6].dst)
            else:
                protocols["other"] += 1
                continue
            sport = dport = 0

            if pkt.haslayer(UDP):
                protocols["udp"] += 1
                udp = pkt[UDP]
                sport, dport = int(udp.sport), int(udp.dport)
                if relevant(ip_src, ip_dst, sport, dport):
                    udp_data = _udp_payload(bytes(udp.payload), int(udp.len))
                    conv("udp", f"{ip_src}:{sport}", f"{ip_dst}:{dport}", ts, size,
                         build_frame_record(frames, ts, size, ip_src, ip_dst, sport,
                                            dport, "udp", 0, udp_data))

            if pkt.haslayer(DNS) and (pkt.haslayer(UDP) or pkt.haslayer(TCP)):
                # mDNS (5353) / LLMNR (5355) / multicast discovery traffic is NOT
                # unicast DNS resolution; counting it as DNS timeouts caused false
                # "DNS 解析失败" verdicts on normal captures.
                is_disc = False
                if pkt.haslayer(UDP):
                    udp_p = pkt[UDP]
                    if int(udp_p.dport) in (5353, 5355) or int(udp_p.sport) in (5353, 5355):
                        is_disc = True
                if (ip_dst or "").startswith("224.") or (ip_dst or "").lower().startswith("ff02"):
                    is_disc = True
                if is_disc:
                    protocols["mdns"] += 1
                    dns = None
                else:
                    protocols["dns"] += 1
                    dns = pkt[DNS]
                try:
                    if dns is None:
                        raise StopIteration
                    qd = dns.qd
                    first_q = qd[0] if isinstance(qd, (list, tuple)) else qd
                    qname = ""
                    qtype = None
                    if first_q is not None and getattr(first_q, "qname", None) is not None:
                        qname = first_q.qname.decode("ascii", "replace") if isinstance(first_q.qname, bytes) else str(first_q.qname)
                        qtype = int(first_q.qtype)
                    if dns.qr == 0:
                        # setdefault: a retransmitted identical query keeps the
                        # earliest frame/timestamp as the dns_timeout anchor.
                        dns_pending.setdefault((int(dns.id), qname), (frames, ts))
                        dns_records.append({"frame": frames, "ts": round(ts, 6), "kind": "query",
                                            "client": f"{ip_src}:{sport}", "server": f"{ip_dst}:{dport}",
                                            "qname": qname, "qtype": qtype, "rcode": None, "answers": []})
                    else:
                        rcode = DNS_RCODES.get(int(dns.rcode), str(dns.rcode))
                        dns_rcodes[rcode] += 1
                        answers: list[str] = []
                        an = dns.an
                        items = an if isinstance(an, (list, tuple)) else [an]
                        for rec in items:
                            while rec is not None and getattr(rec, "rrname", None) is not None:
                                try:
                                    rrtype = getattr(rec, "type", None)
                                    if rrtype == 1:
                                        answers.append(str(rec.rdata))
                                    elif rrtype == 5:
                                        cname = rec.rdata
                                        if isinstance(cname, bytes):
                                            cname = cname.decode("ascii", "replace")
                                        answers.append("CNAME:" + str(cname))
                                    elif rrtype == 28:
                                        # IPv6 AAAA answer: keep an explicit type
                                        # prefix so it is distinguishable from A.
                                        answers.append("AAAA:" + _canonical_ip(str(rec.rdata)))
                                except Exception:
                                    pass
                                nxt = getattr(rec, "payload", None)
                                rec = nxt if isinstance(nxt, (DNSRR, DNSQR)) else None
                        pending = dns_pending.pop((int(dns.id), qname), None)
                        latency_ms = None
                        query_frame = None
                        if pending is not None:
                            query_frame = pending[0]
                            latency_ms = max(0.0, round((ts - pending[1]) * 1000.0, 2))
                        rec = {"frame": frames, "ts": round(ts, 6), "kind": "response",
                               "client": f"{ip_dst}:{dport}", "server": f"{ip_src}:{sport}",
                               "qname": qname, "qtype": qtype,
                               "rcode": rcode, "answers": answers,
                               "latency_ms": latency_ms, "query_frame": query_frame}
                        dns_records.append(rec)
                        if latency_ms is not None:
                            dns_latency_samples.append(latency_ms)
                            if latency_ms >= dns_ms:
                                slow_dns_all.append(_slow_dns_item(rec))
                        if rcode in ("SERVFAIL", "NXDOMAIN", "REFUSED") and len(dns_records) <= 200:
                            add_expert("error", "dns_" + rcode.lower(), frames, ts,
                                       f"DNS 响应 {rcode}: {qname}", f"{ip_dst} -> {ip_src}")
                except Exception:
                    pass
                if len(dns_records) > 200:
                    del dns_records[200:]

            if pkt.haslayer(TCP):
                protocols["tcp"] += 1
                tcp = pkt[TCP]
                sport, dport = int(tcp.sport), int(tcp.dport)
                if not relevant(ip_src, ip_dst, sport, dport):
                    continue
                fkey = tuple(sorted((f"{ip_src}:{sport}", f"{ip_dst}:{dport}")))
                fl = flows.get(fkey)
                if fl is None:
                    fl = flows[fkey] = {
                        "key": fkey, "first_frame": frames, "first_ts": ts,
                        "syn": 0, "synack": 0, "rst": 0, "fin": 0,
                        "syn_frames": [], "syn_ts": [], "rst_frames": [], "rst_ts": [],
                        "synack_frames": [], "synack_ts": [],
                        "client": None, "server": None,
                        "seen_seg": set(), "seen_ack": set(), "retrans": 0, "dup_ack": 0,
                        "zero_window": 0,
                        "packets": 0, "stream_segs": [],
                    }
                flags = int(tcp.flags)
                payload = bytes(tcp.payload)
                conv("tcp", f"{ip_src}:{sport}", f"{ip_dst}:{dport}", ts, size,
                     build_frame_record(frames, ts, size, ip_src, ip_dst, sport, dport,
                                        "tcp", flags, payload))
                fl["packets"] += 1
                if payload:
                    fl["stream_segs"].append((ip_src, sport, ip_dst, dport,
                                              int(tcp.seq), payload))
                is_syn = bool(flags & 0x02) and not bool(flags & 0x10)
                is_synack = bool(flags & 0x02) and bool(flags & 0x10)
                is_rst = bool(flags & 0x04)
                is_fin = bool(flags & 0x01)
                if is_syn:
                    fl["syn"] += 1
                    fl["syn_frames"].append(frames)
                    fl["syn_ts"].append(ts)
                    if fl["client"] is None:
                        fl["client"] = f"{ip_src}:{sport}"
                        fl["server"] = f"{ip_dst}:{dport}"
                if is_synack:
                    fl["synack"] += 1
                    fl["synack_frames"].append(frames)
                    fl["synack_ts"].append(ts)
                if is_rst:
                    fl["rst"] += 1
                    fl["rst_frames"].append(frames)
                    fl["rst_ts"].append(ts)
                    if len(fl["rst_frames"]) <= 1 and len(experts) < 200:
                        add_expert("warning", "tcp_rst", frames, ts, "TCP RST 重置连接",
                                   f"{ip_src}:{sport} -> {ip_dst}:{dport}")
                if is_fin:
                    fl["fin"] += 1
                if int(tcp.window) == 0 and not is_syn and not is_synack:
                    fl["zero_window"] += 1
                    if first_zero_window is None:
                        first_zero_window = (frames, ts)

                seg_key = (ip_src, sport, ip_dst, dport, int(tcp.seq), len(payload))
                if seg_key in fl["seen_seg"] and (len(payload) > 0 or is_syn or is_fin):
                    fl["retrans"] += 1
                    if first_retrans is None:
                        first_retrans = (frames, ts)
                else:
                    fl["seen_seg"].add(seg_key)

                if bool(flags & 0x10) and len(payload) == 0 and not (flags & 0x02) and not is_rst and not is_fin:
                    ack_key = (ip_src, sport, ip_dst, dport, int(tcp.seq), int(tcp.ack))
                    if ack_key in fl["seen_ack"]:
                        fl["dup_ack"] += 1
                        if first_dup_ack is None:
                            first_dup_ack = (frames, ts)
                    else:
                        fl["seen_ack"].add(ack_key)

                # TLS heuristics on payload
                if payload[:1] == b"\x16" and len(payload) > 5:
                    protocols["tls"] += 1
                    hs_type = payload[5]
                    tflow = tls_capture.setdefault(fkey, _new_tls_flow(fkey))
                    if hs_type == 1:
                        tls["client_hellos"] += 1
                        tflow["client_hello"] = True
                        if not tflow["client_hello_frame"]:
                            # Anchor for tls_handshake_failure: the first ClientHello.
                            tflow["client_hello_frame"] = frames
                            tflow["client_hello_ts"] = ts
                        sni = _parse_sni(payload)
                        tls_meta.add_client_hello(payload, fkey)
                        if sni:
                            tflow["sni"] = sni
                            if sni not in tls["sni"]:
                                tls["sni"].append(sni)
                    elif hs_type == 2:
                        tls["server_hellos"] += 1
                        tflow["server_hello"] = True
                        tls_meta.add_server_hello(payload, fkey)
                    elif hs_type == 11:
                        tls_meta.add_certificate(payload, fkey, ts)
                elif payload[:2] == b"\x15\x03":
                    protocols["tls"] += 1
                    level, desc_code, desc_name = _tls_alert_fields(payload)
                    alert_flow = f"{ip_src}:{sport} -> {ip_dst}:{dport}"
                    tls["alerts"].append({"frame": frames, "ts": round(ts, 6), "flow": alert_flow,
                                          "level": level, "description": desc_code,
                                          "description_name": desc_name})
                    tflow = tls_capture.setdefault(fkey, _new_tls_flow(fkey))
                    tflow["alert"] = True
                    if not tflow["alert_frame"]:
                        tflow["alert_frame"] = frames
                        tflow["alert_ts"] = ts
                        tflow["alert_desc"] = desc_code
                        tflow["alert_name"] = desc_name
                    add_expert("error", "tls_alert", frames, ts,
                               _tls_alert_summary(desc_code, desc_name), alert_flow)

            if pkt.haslayer(ICMP):
                protocols["icmp"] += 1
                icmp = pkt[ICMP]
                tc = f"{int(icmp.type)}/{int(icmp.code)}"
                icmp_by_tc[tc] += 1
                if int(icmp.type) == 3 and len(icmp_unreachable) < 50:
                    icmp_unreachable.append({"frame": frames, "ts": round(ts, 6), "src": ip_src,
                                             "dst": ip_dst, "type": int(icmp.type), "code": int(icmp.code)})

    # ---- summaries ----
    syn_no_reply: list[dict] = []
    rst_flows: list[dict] = []
    retrans_total = dup_ack_total = zero_window_total = 0
    tcp_retrans_pkts = 0
    tcp_pkts = protocols.get("tcp", 0)
    for fkey, fl in flows.items():
        retrans_total += fl["retrans"]
        dup_ack_total += fl["dup_ack"]
        zero_window_total += fl["zero_window"]
        tcp_retrans_pkts += fl["retrans"]
        if fl["syn"] > 0 and fl["synack"] == 0:
            src = fl["client"] or fkey[0]
            dst = fl["server"] or fkey[1]
            # Anchor for tcp_syn_no_reply: the flow's first SYN (fall back to
            # the flow's first packet only if no SYN frame was recorded).
            syn_frame = fl["syn_frames"][0] if fl["syn_frames"] else fl["first_frame"]
            syn_ts = fl["syn_ts"][0] if fl["syn_ts"] else fl.get("first_ts", 0.0)
            syn_no_reply.append({"flow": f"{src} -> {dst}", "syn_count": fl["syn"],
                                 "frame": syn_frame, "ts": round(syn_ts, 6)})
            if fl["rst"] == 0:
                add_expert("error", "tcp_syn_no_reply", syn_frame, syn_ts,
                           f"TCP SYN 无 SYN-ACK 响应 ({fl['syn']} 次)", f"{src} -> {dst}")
        if fl["rst"] > 0:
            rst_frame = fl["rst_frames"][0]
            rst_ts = fl["rst_ts"][0] if fl["rst_ts"] else fl.get("first_ts", 0.0)
            rst_flows.append({"flow": " <-> ".join(fkey), "rst_count": fl["rst"],
                              "frame": rst_frame, "ts": round(rst_ts, 6)})

    # Only count a handshake failure when the capture observed the flow's SYN:
    # otherwise the ServerHello may simply be outside the capture window.
    tls_failures = _build_tls_failures(tls_capture, flows)
    for item in tls_failures:
        add_expert("error", "tls_handshake_failure", item["frame"], item["ts"],
                   _tls_failure_summary(item), item["flow"])

    dns_timeouts = len(dns_pending)
    if dns_timeouts:
        # Anchor: the earliest still-pending query (capture order).
        pending_frame, pending_ts = min(dns_pending.values(), key=lambda item: item[0])
        add_expert("warning", "dns_timeout", pending_frame, pending_ts,
                   f"{dns_timeouts} 个 DNS 查询无响应", "")
    slow_dns_all.sort(key=lambda x: (-x["latency_ms"], x["frame"]))
    slow_queries = slow_dns_all[:20]
    if slow_queries:
        first_slow = slow_queries[0]
        add_expert("warning", "dns_slow", first_slow["frame"], first_slow["ts"],
                   f"DNS 响应慢：{first_slow['qname']} {first_slow['latency_ms']:g} ms"
                   f"（共 {len(slow_dns_all)} 条 ≥{dns_ms:g}ms）",
                   f"{first_slow['client']} -> {first_slow['server']}")
    connect_metrics, slow_connects, rtt_experts = _tcp_connect_metrics(flows, tcp_ms)
    for item in rtt_experts:
        add_expert(item["severity"], item["code"], item["frame"], item["ts"],
                   item["summary"], item["flow"])
    retrans_rate = round(tcp_retrans_pkts / tcp_pkts, 4) if tcp_pkts else 0.0
    if tcp_retrans_pkts >= 3 and retrans_rate >= 0.05:
        retrans_frame, retrans_ts = first_retrans or (0, 0.0)
        add_expert("warning", "tcp_retrans", retrans_frame, retrans_ts,
                   f"TCP 重传 {tcp_retrans_pkts} 次 (重传率 {retrans_rate:.1%})", "")
    if dup_ack_total >= 3:
        dup_frame, dup_ts = first_dup_ack or (0, 0.0)
        add_expert("warning", "tcp_dup_ack", dup_frame, dup_ts, f"重复 ACK {dup_ack_total} 次", "")
    if zero_window_total >= 1:
        zw_frame, zw_ts = first_zero_window or (0, 0.0)
        add_expert("warning", "tcp_zero_window", zw_frame, zw_ts,
                   f"零窗口通告 {zero_window_total} 次", "")

    arp_unanswered: list[dict] = []
    for ip, n in arp_requests.items():
        if ip in arp_answered:
            continue
        # Anchor for arp_no_reply: the first ARP request for this unanswered IP.
        first_frame, first_ts = arp_first_seen.get(ip, (0, 0.0))
        arp_unanswered.append({"ip": ip, "requests": n, "frame": first_frame,
                               "ts": round(first_ts, 6)})
    for item in arp_unanswered:
        add_expert("warning", "arp_no_reply", item["frame"], item["ts"],
                   f"ARP 请求无应答: who-has {item['ip']} ({item['requests']} 次，可能主机不在线)", "")
    ip_mac_conflicts: list[dict] = []
    for ip, macs in arp_ip_macs.items():
        if len(macs) <= 1:
            continue
        sorted_macs = sorted(macs)
        ip_mac_conflicts.append({"ip": ip, "macs": sorted_macs})
        # Anchor for arp_ip_mac_conflict: the frame where the conflicting
        # (second distinct) MAC first appears for this IP.
        order = arp_mac_order.get(ip) or []
        culprit = order[1] if len(order) > 1 else (order[0] if order else None)
        c_frame, c_ts = arp_mac_first.get((ip, culprit), (0, 0.0)) if culprit else (0, 0.0)
        add_expert("error", "arp_ip_mac_conflict", c_frame, c_ts,
                   f"IP-MAC 冲突: {ip} 对应 {', '.join(sorted_macs)}", "")

    all_streams = _all_tcp_streams(flows)
    stream_by_key = {tuple(s["endpoints"]): s for s in all_streams}
    for c in conversations.values():
        c["duration_s"] = round(c["last"] - c["first"], 6)
        c["throughput_kbps"] = (round(c["bytes"] * 8 / 1000 / c["duration_s"], 3)
                                 if c["duration_s"] > 0 else 0.0)
        c["first"] = round(c["first"], 6)
        c["last"] = round(c["last"], 6)
        c["frames_total"] = int(c["packets"])
        c["frames_truncated"] = c["frames_total"] > len(c["frames"])
        if c["proto"] == "tcp":
            stream_summary = stream_by_key.get(tuple(c["endpoints"]))
            if stream_summary is not None:
                c["stream"] = dict(stream_summary)
    slow_flows = [
        {"proto": c["proto"], "endpoints": list(c["endpoints"]), "packets": c["packets"],
         "bytes": c["bytes"], "duration_s": c["duration_s"],
         "throughput_kbps": c["throughput_kbps"], "first": c["first"], "last": c["last"]}
        for c in sorted(conversations.values(),
                        key=lambda c: (-c["duration_s"], -c["bytes"]))[:10]
    ]
    conv_list = sorted(conversations.values(), key=lambda c: c["packets"], reverse=True)[:50]

    duration = round((ts_last - ts_first), 6) if ts_first is not None else 0.0
    return {
        "schema": "netops.pcap-evidence.v1",
        "meta": {
            "file": str(path), "ts": _now(), "target": target, "target_ip": target_ip,
            "packets": frames, "bytes": total_bytes, "duration_s": duration,
            "truncated": truncated, "mutated": False, "engine": "scapy",
        },
        "protocols": dict(protocols),
        "conversations": conv_list,
        "tcp_streams": all_streams[:MAX_TCP_STREAMS],
        "dns": {
            "query_count": sum(1 for r in dns_records if r["kind"] == "query"),
            "response_count": sum(1 for r in dns_records if r["kind"] == "response"),
            "rcodes": dict(dns_rcodes),
            "timeouts": dns_timeouts,
            "records": dns_records[:200],
            "latency_ms": {**_latency_stats(dns_latency_samples),
                           "slow_count": len(slow_dns_all), "slow_threshold_ms": dns_ms},
            "slow_queries": slow_queries,
        },
        "tcp": {
            "syn_no_reply": syn_no_reply,
            "rst": rst_flows,
            "retrans": retrans_total,
            "retrans_rate": retrans_rate,
            "dup_ack": dup_ack_total,
            "zero_window": zero_window_total,
            "connect_rtt_ms": connect_metrics,
            "slow_connects": slow_connects,
            "slow_flows": slow_flows,
            "handshake_failures": [dict(x, reason="syn_no_reply") for x in syn_no_reply],
        },
        "tls": _build_tls_evidence(tls, tls_failures, tls_meta, flows, ts_last,
                                   keylog_entries),
        "icmp": {"by_type_code": dict(icmp_by_tc), "unreachable": icmp_unreachable},
        "arp": {
            "requests": sum(arp_requests.values()),
            "replies": arp_replies,
            "unanswered": arp_unanswered[:50],
            "ip_mac_conflicts": ip_mac_conflicts,
        },
        "experts": experts,
    }


# --------------------------------------------------------------------------
# Raw fast path / fallback (no scapy): decoding straight from raw frames
# --------------------------------------------------------------------------
# Decodes IPv4 and IPv6 Ethernet frames (UDP/TCP/ICMP, ARP, skipping common
# IPv6 extension headers), DNS messages (A/AAAA/CNAME answers, raw qnames,
# latency), TCP health (retransmissions / duplicate ACKs / zero-window
# advertisements), TCP connect RTT and TLS heuristics (ClientHello/ServerHello/
# Alert with the same reason refinement as the scapy path), keeping evidence
# at parity with the scapy path.  The reader streams packets from disk; expert
# ts is the real capture timestamp of the triggering frame and stays 0.0 only
# when the capture block carries no timestamp (pcapng Simple Packet Blocks
# yield ts=None from the reader).  Malformed/short frames are skipped without
# raising.

def _analyze_raw(path: str, target: str | None, max_packets: int | None,
                 engine: str = "raw", dns_slow_ms: int | float | None = None,
                 tcp_slow_ms: int | float | None = None,
                 tls_keylog: str | Path | None = None) -> dict[str, Any]:
    from .reader import iter_packets

    dns_ms, tcp_ms = _slow_thresholds(dns_slow_ms, tcp_slow_ms)
    target_ip, target_port = _resolve_target(target)
    protocols: collections.Counter = collections.Counter()
    convs: dict[tuple, dict] = {}
    dns_records: list[dict] = []
    dns_rcodes: collections.Counter = collections.Counter()
    dns_pending: dict[tuple, tuple[int, float]] = {}
    dns_latency_samples: list[float] = []
    slow_dns_all: list[dict] = []
    tls: dict[str, Any] = {"client_hellos": 0, "server_hellos": 0, "sni": [], "alerts": []}
    tls_meta = TlsHandshakeMetadata()
    keylog_entries = load_tls_keylog(tls_keylog) if tls_keylog is not None else None
    tls_capture: dict[tuple, dict] = {}
    flows: dict[tuple, dict] = {}
    experts: list[dict] = []
    icmp_by_tc: collections.Counter = collections.Counter()
    icmp_unreachable: list[dict] = []
    arp_requests: collections.Counter = collections.Counter()
    arp_first_seen: dict[str, tuple[int, float]] = {}
    arp_answered: set[str] = set()
    arp_replies = 0
    arp_ip_macs: dict[str, set] = {}
    arp_mac_order: dict[str, list[str]] = {}
    arp_mac_first: dict[tuple[str, str], tuple[int, float]] = {}
    first_retrans: tuple[int, float] | None = None
    first_dup_ack: tuple[int, float] | None = None
    first_zero_window: tuple[int, float] | None = None
    frames = 0
    total = 0
    truncated = False
    ts_first: float | None = None
    ts_last: float | None = None

    def _ip(b: bytes) -> str:
        if len(b) == 4:
            return f"{b[0]}.{b[1]}.{b[2]}.{b[3]}"
        return ".".join(str(x) for x in b)

    def relevant(ip_src: str | None, ip_dst: str | None, sport: int | None, dport: int | None) -> bool:
        if target_ip is None:
            return True
        if target_ip not in (_canonical_ip(ip_src), _canonical_ip(ip_dst)):
            return False
        if target_port is None:
            return True
        return target_port in (sport, dport)

    def conv(proto_name: str, a: str, b: str, tsf: float, size: int,
             frame_record: dict | None = None) -> None:
        key = (proto_name, tuple(sorted((a, b))))
        c = convs.get(key)
        if c is None:
            c = convs[key] = {"proto": proto_name, "endpoints": list(key[1]),
                              "packets": 0, "bytes": 0, "first": tsf, "last": tsf,
                              "frames": []}
        c["packets"] += 1
        c["bytes"] += size
        c["first"] = min(c["first"], tsf)
        c["last"] = max(c["last"], tsf)
        if frame_record is not None and len(c["frames"]) < MAX_CONV_FRAMES:
            c["frames"].append(frame_record)

    def add_expert(severity: str, code: str, frame: int, ts_val: float,
                   summary: str, flow: str = "") -> None:
        if len(experts) < 200:
            experts.append({"severity": severity, "code": code, "frame": int(frame),
                            "ts": round(float(ts_val), 6), "summary": summary, "flow": flow})

    def note_arp_mac(ip: str, mac: str, ts_val: float) -> None:
        """Record an IP->MAC claim and the first frame/timestamp of each MAC."""
        macs = arp_ip_macs.setdefault(ip, set())
        if mac not in macs:
            macs.add(mac)
            arp_mac_order.setdefault(ip, []).append(mac)
        arp_mac_first.setdefault((ip, mac), (frames, ts_val))

    for ts, lt, raw in iter_packets(path):
        frames += 1
        if max_packets and frames > max_packets:
            truncated = True
            frames -= 1
            break
        total += len(raw)
        tsf = round(float(ts), 6) if ts is not None else 0.0
        if ts is not None:
            ts_first = ts if ts_first is None else min(ts_first, ts)
            ts_last = ts if ts_last is None else max(ts_last, ts)
        if lt != 1 or len(raw) < 14:
            protocols["other"] += 1
            continue
        l4_start = 0
        try:
            etype = struct.unpack_from(">H", raw, 12)[0]
            off = 14
            while etype in (0x8100, 0x88A8) and len(raw) >= off + 4:
                etype = struct.unpack_from(">H", raw, off + 2)[0]
                off += 4
            if etype == 0x0806:
                protocols["arp"] += 1
                if len(raw) >= off + 28:
                    htype, ptype, hlen, plen, op = struct.unpack_from(">HHBBH", raw, off)
                    if htype == 1 and ptype == 0x0800 and hlen == 6 and plen == 4:
                        hwsrc = ":".join(f"{b:02x}" for b in raw[off + 8: off + 14])
                        psrc = _ip(raw[off + 14: off + 18])
                        pdst = _ip(raw[off + 24: off + 28])
                        if op == 1:
                            arp_requests[pdst] += 1
                            arp_first_seen.setdefault(pdst, (frames, tsf))
                            note_arp_mac(psrc, hwsrc, tsf)
                        elif op == 2:
                            arp_replies += 1
                            arp_answered.add(psrc)
                            note_arp_mac(psrc, hwsrc, tsf)
                continue
            if etype == 0x0800:
                if len(raw) < off + 20:
                    protocols["other"] += 1
                    continue
                ip = raw[off:]
                ihl = (ip[0] & 0xF) * 4
                if ihl < 20 or len(ip) < ihl:
                    protocols["other"] += 1
                    continue
                total_len = struct.unpack_from(">H", ip, 2)[0]
                proto = ip[9]
                src, dst = _ip(ip[12:16]), _ip(ip[16:20])
                ip_end = off + total_len if total_len >= ihl else len(raw)
                l4 = raw[off + ihl: min(len(raw), ip_end)]
                l4_start = off + ihl
                protocols["ipv4"] += 1
            elif etype == 0x86DD:
                if len(raw) < off + 40:
                    protocols["other"] += 1
                    continue
                ip6 = raw[off:]
                payload_len = struct.unpack_from(">H", ip6, 4)[0]
                nh = ip6[6]
                src = socket.inet_ntop(socket.AF_INET6, ip6[8:24])
                dst = socket.inet_ntop(socket.AF_INET6, ip6[24:40])
                payload_end = min(len(raw), off + 40 + payload_len) if payload_len else len(raw)
                p = off + 40
                walked = True
                while nh in (0, 43, 44, 60):
                    if nh == 44:
                        if p + 8 > payload_end:
                            walked = False
                            break
                        nh = raw[p]
                        p += 8
                    else:
                        if p + 2 > payload_end:
                            walked = False
                            break
                        hlen = (raw[p + 1] + 1) * 8
                        nh = raw[p]
                        p += hlen
                if not walked or p > payload_end:
                    protocols["other"] += 1
                    continue
                l4 = raw[p:payload_end]
                l4_start = p
                proto = nh
                protocols["ipv6"] += 1
            else:
                protocols["other"] += 1
                continue
        except Exception:
            protocols["other"] += 1
            continue

        if proto == 6:
            protocols["tcp"] += 1
            if len(l4) < 20:
                continue
            sport, dport = struct.unpack_from(">HH", l4, 0)
            if not relevant(src, dst, sport, dport):
                continue
            fkey = tuple(sorted((f"{src}:{sport}", f"{dst}:{dport}")))
            fl = flows.get(fkey)
            if fl is None:
                fl = flows[fkey] = {
                    "key": fkey, "first_frame": frames, "first_ts": tsf,
                    "syn": 0, "synack": 0, "rst": 0, "fin": 0,
                    "syn_frames": [], "syn_ts": [], "synack_frames": [], "synack_ts": [],
                    "rst_frames": [], "rst_ts": [],
                    "client": None, "server": None,
                    "seen_seg": set(), "seen_ack": set(), "retrans": 0, "dup_ack": 0,
                    "zero_window": 0,
                    "packets": 0, "stream_segs": [],
                }
            seq, ack, off_flags, window = struct.unpack_from(">IIHH", l4, 4)
            flags = off_flags & 0xFF
            tcp_hdr_len = ((off_flags >> 12) & 0xF) * 4
            # scapy hands TCP every byte after the TCP header up to the end of
            # the L2 frame (Ethernet padding included, IP length ignored).  Use
            # the same extent so payload length / retransmission / duplicate-ACK
            # accounting matches the scapy path on padded captures.
            payload = (raw[l4_start + tcp_hdr_len:]
                       if 20 <= tcp_hdr_len <= len(l4) else b"")
            conv("tcp", f"{src}:{sport}", f"{dst}:{dport}", tsf, len(raw),
                 build_frame_record(frames, tsf, len(raw), src, dst, sport, dport,
                                    "tcp", flags, payload))
            fl["packets"] += 1
            if payload:
                fl["stream_segs"].append((src, sport, dst, dport, int(seq), payload))
            is_syn = bool(flags & 0x02) and not bool(flags & 0x10)
            is_synack = bool(flags & 0x02) and bool(flags & 0x10)
            is_rst = bool(flags & 0x04)
            is_fin = bool(flags & 0x01)
            if is_syn:
                fl["syn"] += 1
                fl["syn_frames"].append(frames)
                fl["syn_ts"].append(tsf)
                if fl["client"] is None:
                    fl["client"] = f"{src}:{sport}"
                    fl["server"] = f"{dst}:{dport}"
            if is_synack:
                fl["synack"] += 1
                fl["synack_frames"].append(frames)
                fl["synack_ts"].append(tsf)
            if is_rst:
                fl["rst"] += 1
                fl["rst_frames"].append(frames)
                fl["rst_ts"].append(tsf)
                if len(fl["rst_frames"]) <= 1 and len(experts) < 200:
                    add_expert("warning", "tcp_rst", frames, tsf, "TCP RST 重置连接",
                               f"{src}:{sport} -> {dst}:{dport}")
            if is_fin:
                fl["fin"] += 1
            # TCP health accounting (same rules as the scapy path).
            if window == 0 and not is_syn and not is_synack:
                fl["zero_window"] += 1
                if first_zero_window is None:
                    first_zero_window = (frames, tsf)
            seg_len = len(payload)
            seg_key = (src, sport, dst, dport, seq, seg_len)
            if seg_key in fl["seen_seg"] and (seg_len > 0 or is_syn or is_fin):
                fl["retrans"] += 1
                if first_retrans is None:
                    first_retrans = (frames, tsf)
            else:
                fl["seen_seg"].add(seg_key)
            if ((flags & 0x10) and seg_len == 0 and not (flags & 0x02)
                    and not is_rst and not is_fin):
                ack_key = (src, sport, dst, dport, seq, ack)
                if ack_key in fl["seen_ack"]:
                    fl["dup_ack"] += 1
                    if first_dup_ack is None:
                        first_dup_ack = (frames, tsf)
                else:
                    fl["seen_ack"].add(ack_key)
            # TLS heuristics on payload (same rules as the scapy path).
            if payload[:1] == b"\x16" and len(payload) > 5:
                protocols["tls"] += 1
                hs_type = payload[5]
                tflow = tls_capture.setdefault(fkey, _new_tls_flow(fkey))
                if hs_type == 1:
                    tls["client_hellos"] += 1
                    tflow["client_hello"] = True
                    if not tflow["client_hello_frame"]:
                        tflow["client_hello_frame"] = frames
                        tflow["client_hello_ts"] = tsf
                    sni = _parse_sni(payload)
                    tls_meta.add_client_hello(payload, fkey)
                    if sni:
                        tflow["sni"] = sni
                        if sni not in tls["sni"]:
                            tls["sni"].append(sni)
                elif hs_type == 2:
                    tls["server_hellos"] += 1
                    tflow["server_hello"] = True
                    tls_meta.add_server_hello(payload, fkey)
                elif hs_type == 11:
                    tls_meta.add_certificate(payload, fkey, tsf)
            elif payload[:2] == b"\x15\x03":
                protocols["tls"] += 1
                level, desc_code, desc_name = _tls_alert_fields(payload)
                alert_flow = f"{src}:{sport} -> {dst}:{dport}"
                tls["alerts"].append({"frame": frames, "ts": tsf, "flow": alert_flow,
                                      "level": level, "description": desc_code,
                                      "description_name": desc_name})
                tflow = tls_capture.setdefault(fkey, _new_tls_flow(fkey))
                tflow["alert"] = True
                if not tflow["alert_frame"]:
                    tflow["alert_frame"] = frames
                    tflow["alert_ts"] = tsf
                    tflow["alert_desc"] = desc_code
                    tflow["alert_name"] = desc_name
                add_expert("error", "tls_alert", frames, tsf,
                           _tls_alert_summary(desc_code, desc_name), alert_flow)
        elif proto == 17:
            protocols["udp"] += 1
            if len(l4) < 8:
                continue
            sport, dport = struct.unpack_from(">HH", l4, 0)
            # scapy binds DNS on wire for ports 53 and 5353; 5355-only traffic is
            # dissected as LLMNRQuery (not a DNS layer), so it is plain UDP here.
            if sport in (53, 5353) or dport in (53, 5353):
                udp_payload = raw[l4_start + 8:] if l4_start + 8 <= len(raw) else b""
                is_disc = (sport in (5353, 5355) or dport in (5353, 5355)
                           or dst.startswith("224.") or dst.lower().startswith("ff02"))
                if is_disc:
                    # mDNS (5353) / LLMNR (5355) / multicast discovery traffic is
                    # counted as ``mdns`` (never as DNS records/timeouts).  The
                    # scapy path only sees these as DNS when the message dissects,
                    # so require a parseable message here too.
                    if _parse_dns_message(udp_payload) is not None:
                        protocols["mdns"] += 1
                else:
                    msg = _parse_dns_message(udp_payload)
                    if msg is not None:
                        protocols["dns"] += 1
                        qs = msg.get("questions") or []
                        first_q = qs[0] if qs else None
                        qname = first_q["qname"] if first_q else ""
                        qtype = first_q["qtype"] if first_q else None
                        ident = msg["id"]
                        if msg["qr"] == 0:
                            dns_pending.setdefault((ident, qname), (frames, tsf))
                            dns_records.append({"frame": frames, "ts": tsf, "kind": "query",
                                                "client": f"{src}:{sport}", "server": f"{dst}:{dport}",
                                                "qname": qname, "qtype": qtype,
                                                "rcode": None, "answers": []})
                        else:
                            rc = DNS_RCODES.get(msg["rcode"], str(msg["rcode"]))
                            dns_rcodes[rc] += 1
                            pending = dns_pending.pop((ident, qname), None)
                            latency_ms = None
                            query_frame = None
                            if pending is not None:
                                query_frame = pending[0]
                                latency_ms = max(0.0, round((tsf - pending[1]) * 1000.0, 2))
                            rec = {"frame": frames, "ts": tsf, "kind": "response",
                                   "client": f"{dst}:{dport}", "server": f"{src}:{sport}",
                                   "qname": qname, "qtype": qtype, "rcode": rc,
                                   "answers": list(msg.get("answers") or []),
                                   "latency_ms": latency_ms, "query_frame": query_frame}
                            dns_records.append(rec)
                            if latency_ms is not None:
                                dns_latency_samples.append(latency_ms)
                                if latency_ms >= dns_ms:
                                    slow_dns_all.append(_slow_dns_item(rec))
                            if rc in ("SERVFAIL", "NXDOMAIN", "REFUSED") and len(dns_records) <= 200:
                                add_expert("error", "dns_" + rc.lower(), frames, tsf,
                                           f"DNS 响应 {rc}: {qname}", f"{dst} -> {src}")
            if relevant(src, dst, sport, dport):
                udp_available = raw[l4_start + 8:] if l4_start + 8 <= len(raw) else b""
                udp_len_field = struct.unpack_from(">H", l4, 4)[0]
                udp_data = _udp_payload(udp_available, udp_len_field)
                conv("udp", f"{src}:{sport}", f"{dst}:{dport}", tsf, len(raw),
                     build_frame_record(frames, tsf, len(raw), src, dst, sport, dport,
                                        "udp", 0, udp_data))
        elif proto == 1:
            protocols["icmp"] += 1
            itype, icode = (l4[0], l4[1]) if len(l4) >= 2 else (0, 0)
            icmp_by_tc[f"{itype}/{icode}"] += 1
            if itype == 3 and len(icmp_unreachable) < 50:
                icmp_unreachable.append({"frame": frames, "ts": round(tsf, 6),
                                         "src": src, "dst": dst,
                                         "type": itype, "code": icode})
        elif proto == 58:
            # IPv6 ICMPv6: the scapy path's ``haslayer(ICMP)`` does not match
            # ICMPv6, so it is intentionally not counted here either (parity).
            pass

    # ---- summaries (same shapes as the scapy path) ----
    syn_no_reply: list[dict] = []
    rst_flows: list[dict] = []
    retrans_total = dup_ack_total = zero_window_total = 0
    tcp_retrans_pkts = 0
    tcp_pkts = protocols.get("tcp", 0)
    for fkey, fl in flows.items():
        retrans_total += fl["retrans"]
        dup_ack_total += fl["dup_ack"]
        zero_window_total += fl["zero_window"]
        tcp_retrans_pkts += fl["retrans"]
        src_ep = fl["client"] or fkey[0]
        dst_ep = fl["server"] or fkey[1]
        if fl["syn"] > 0 and fl["synack"] == 0:
            syn_frame = fl["syn_frames"][0] if fl["syn_frames"] else fl["first_frame"]
            syn_ts = fl["syn_ts"][0] if fl["syn_ts"] else fl.get("first_ts", 0.0)
            syn_no_reply.append({"flow": f"{src_ep} -> {dst_ep}", "syn_count": fl["syn"],
                                 "frame": syn_frame, "ts": round(syn_ts, 6)})
            if fl["rst"] == 0:
                add_expert("error", "tcp_syn_no_reply", syn_frame, syn_ts,
                           f"TCP SYN 无 SYN-ACK 响应 ({fl['syn']} 次)", f"{src_ep} -> {dst_ep}")
        if fl["rst"] > 0:
            rst_frame = fl["rst_frames"][0]
            rst_ts = fl["rst_ts"][0] if fl["rst_ts"] else fl.get("first_ts", 0.0)
            rst_flows.append({"flow": " <-> ".join(fkey), "rst_count": fl["rst"],
                              "frame": rst_frame, "ts": round(rst_ts, 6)})

    tls_failures = _build_tls_failures(tls_capture, flows)
    for item in tls_failures:
        add_expert("error", "tls_handshake_failure", item["frame"], item["ts"],
                   _tls_failure_summary(item), item["flow"])

    dns_timeouts = len(dns_pending)
    if dns_timeouts:
        pending_frame, pending_ts = min(dns_pending.values(), key=lambda item: item[0])
        add_expert("warning", "dns_timeout", pending_frame, pending_ts,
                   f"{dns_timeouts} 个 DNS 查询无响应", "")
    slow_dns_all.sort(key=lambda x: (-x["latency_ms"], x["frame"]))
    slow_queries = slow_dns_all[:20]
    if slow_queries:
        first_slow = slow_queries[0]
        add_expert("warning", "dns_slow", first_slow["frame"], first_slow["ts"],
                   f"DNS 响应慢：{first_slow['qname']} {first_slow['latency_ms']:g} ms"
                   f"（共 {len(slow_dns_all)} 条 ≥{dns_ms:g}ms）",
                   f"{first_slow['client']} -> {first_slow['server']}")
    connect_metrics, slow_connects, rtt_experts = _tcp_connect_metrics(flows, tcp_ms)
    for item in rtt_experts:
        add_expert(item["severity"], item["code"], item["frame"], item["ts"],
                   item["summary"], item["flow"])

    retrans_rate = round(tcp_retrans_pkts / tcp_pkts, 4) if tcp_pkts else 0.0
    if tcp_retrans_pkts >= 3 and retrans_rate >= 0.05:
        retrans_frame, retrans_ts = first_retrans or (0, 0.0)
        add_expert("warning", "tcp_retrans", retrans_frame, retrans_ts,
                   f"TCP 重传 {tcp_retrans_pkts} 次 (重传率 {retrans_rate:.1%})", "")
    if dup_ack_total >= 3:
        dup_frame, dup_ts = first_dup_ack or (0, 0.0)
        add_expert("warning", "tcp_dup_ack", dup_frame, dup_ts, f"重复 ACK {dup_ack_total} 次", "")
    if zero_window_total >= 1:
        zw_frame, zw_ts = first_zero_window or (0, 0.0)
        add_expert("warning", "tcp_zero_window", zw_frame, zw_ts,
                   f"零窗口通告 {zero_window_total} 次", "")

    arp_unanswered: list[dict] = []
    for ip, n in arp_requests.items():
        if ip in arp_answered:
            continue
        # Anchor for arp_no_reply: the first ARP request for this unanswered IP.
        first_frame, first_ts = arp_first_seen.get(ip, (0, 0.0))
        arp_unanswered.append({"ip": ip, "requests": n, "frame": first_frame,
                               "ts": round(first_ts, 6)})
    for item in arp_unanswered:
        add_expert("warning", "arp_no_reply", item["frame"], item["ts"],
                   f"ARP 请求无应答: who-has {item['ip']} ({item['requests']} 次，可能主机不在线)", "")
    ip_mac_conflicts: list[dict] = []
    for ip, macs in arp_ip_macs.items():
        if len(macs) <= 1:
            continue
        sorted_macs = sorted(macs)
        ip_mac_conflicts.append({"ip": ip, "macs": sorted_macs})
        # Anchor for arp_ip_mac_conflict: the frame where the conflicting
        # (second distinct) MAC first appears for this IP.
        order = arp_mac_order.get(ip) or []
        culprit = order[1] if len(order) > 1 else (order[0] if order else None)
        c_frame, c_ts = arp_mac_first.get((ip, culprit), (0, 0.0)) if culprit else (0, 0.0)
        add_expert("error", "arp_ip_mac_conflict", c_frame, c_ts,
                   f"IP-MAC 冲突: {ip} 对应 {', '.join(sorted_macs)}", "")

    all_streams = _all_tcp_streams(flows)
    stream_by_key = {tuple(s["endpoints"]): s for s in all_streams}
    for c in convs.values():
        c["duration_s"] = round(c["last"] - c["first"], 6)
        c["throughput_kbps"] = (round(c["bytes"] * 8 / 1000 / c["duration_s"], 3)
                                if c["duration_s"] > 0 else 0.0)
        c["first"] = round(c["first"], 6)
        c["last"] = round(c["last"], 6)
        c["frames_total"] = int(c["packets"])
        c["frames_truncated"] = c["frames_total"] > len(c["frames"])
        if c["proto"] == "tcp":
            stream_summary = stream_by_key.get(tuple(c["endpoints"]))
            if stream_summary is not None:
                c["stream"] = dict(stream_summary)
    slow_flows = [
        {"proto": c["proto"], "endpoints": list(c["endpoints"]), "packets": c["packets"],
         "bytes": c["bytes"], "duration_s": c["duration_s"],
         "throughput_kbps": c["throughput_kbps"], "first": c["first"], "last": c["last"]}
        for c in sorted(convs.values(), key=lambda c: (-c["duration_s"], -c["bytes"]))[:10]
    ]
    conv_list = sorted(convs.values(), key=lambda c: c["packets"], reverse=True)[:50]
    return {
        "schema": "netops.pcap-evidence.v1",
        "meta": {"file": str(path), "ts": _now(), "target": target, "target_ip": target_ip,
                 "packets": frames, "bytes": total, "truncated": truncated, "mutated": False,
                 "engine": engine,
                 "duration_s": round((ts_last - ts_first), 6) if ts_first is not None else 0.0},
        "protocols": dict(protocols),
        "conversations": conv_list,
        "tcp_streams": all_streams[:MAX_TCP_STREAMS],
        "dns": {"query_count": sum(1 for r in dns_records if r["kind"] == "query"),
                "response_count": sum(1 for r in dns_records if r["kind"] == "response"),
                "rcodes": dict(dns_rcodes), "timeouts": dns_timeouts,
                "records": dns_records[:200],
                "latency_ms": {**_latency_stats(dns_latency_samples),
                               "slow_count": len(slow_dns_all), "slow_threshold_ms": dns_ms},
                "slow_queries": slow_queries},
        "tcp": {"syn_no_reply": syn_no_reply, "rst": rst_flows, "retrans": retrans_total,
                "retrans_rate": retrans_rate, "dup_ack": dup_ack_total,
                "zero_window": zero_window_total,
                "connect_rtt_ms": connect_metrics, "slow_connects": slow_connects,
                "slow_flows": slow_flows,
                "handshake_failures": [dict(x, reason="syn_no_reply") for x in syn_no_reply]},
        "tls": _build_tls_evidence(tls, tls_failures, tls_meta, flows, ts_last,
                                   keylog_entries),
        "icmp": {"by_type_code": dict(icmp_by_tc), "unreachable": icmp_unreachable},
        "arp": {"requests": sum(arp_requests.values()), "replies": arp_replies,
                "unanswered": arp_unanswered[:50], "ip_mac_conflicts": ip_mac_conflicts},
        "experts": experts,
    }


def _analyze_fallback(path: str, target: str | None, max_packets: int | None,
                      dns_slow_ms: int | float | None = None,
                      tcp_slow_ms: int | float | None = None,
                      tls_keylog: str | Path | None = None) -> dict[str, Any]:
    """Backwards-compatible entry point for the raw decoder (``meta.engine='fallback'``)."""
    return _analyze_raw(path, target, max_packets, engine="fallback",
                        dns_slow_ms=dns_slow_ms, tcp_slow_ms=tcp_slow_ms,
                        tls_keylog=tls_keylog)


def _scapy_available() -> bool:
    try:
        import scapy.all  # noqa: F401
        return True
    except ImportError:
        return False


def _select_engine(path: str, requested: str, size: int,
                   raw_auto_min_bytes: int | float | None = None) -> str:
    """Resolve the requested engine to ``'scapy'`` or ``'raw'`` for this capture."""
    if raw_auto_min_bytes is not None:
        raw_auto_min_bytes = _resolve_raw_auto_min_bytes(raw_auto_min_bytes)
    if requested == "raw":
        return "raw"
    if requested == "scapy":
        return "scapy" if _scapy_available() else "raw"
    # auto: fast raw path for large Ethernet captures only.
    if size >= _resolve_raw_auto_min_bytes(raw_auto_min_bytes):
        try:
            from .reader import probe_capture
            info = probe_capture(path)
        except Exception:
            info = None
        if info and info.get("ethernet_only"):
            # Decided without importing scapy: large-capture auto mode should not
            # pay scapy's multi-hundred-ms import cost only to bypass it.
            return "raw"
    return "scapy" if _scapy_available() else "raw"


def analyze_pcap(path: str | Path, target: str | None = None, max_packets: int | None = None,
                 engine: str = "auto", dns_slow_ms: int | float | None = None,
                 tcp_slow_ms: int | float | None = None,
                 raw_auto_min_bytes: int | float | None = None,
                 tls_keylog: str | Path | None = None) -> dict[str, Any]:
    """Analyze a pcap/pcapng capture into ``netops.pcap-evidence.v1``.

    ``engine`` is ``'auto'`` (default: raw for large Ethernet captures, scapy
    otherwise), ``'scapy'`` (force the scapy dissector) or ``'raw'`` (force the
    pure-Python decoder; ``'fallback'`` is accepted as an alias).

    ``dns_slow_ms`` / ``tcp_slow_ms`` override the slow DNS response / TCP
    connect thresholds for both engines (defaults ``DNS_SLOW_MS`` = 500 and
    ``TCP_SLOW_CONNECT_MS`` = 1000; must be positive finite numbers).
    ``raw_auto_min_bytes`` overrides the auto-engine size threshold (default
    ``RAW_AUTO_MIN_BYTES`` = 512 KiB, or the ``NETOPS_RAW_AUTO_MIN_BYTES``
    environment variable; an explicit kwarg wins over the env var; must be a
    positive whole number).  Invalid values raise ``ValueError``.  See the
    module docstring for details and the resulting ``meta.engine`` values.

    ``tls_keylog`` optionally points at an SSLKEYLOGFILE.  Only when it is
    supplied are matching TLS 1.2 AES-GCM flows decrypted (with the user's
    keys) into ``tls.decrypted_flows`` / ``tls.http_requests``; without it no
    decryption is attempted and no keylog fields are added.  Missing/unreadable
    keylog files or unmatched entries simply leave traffic encrypted and never
    affect the remaining evidence.
    """
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"pcap file not found: {p}")
    requested = _normalize_engine(engine)
    dns_ms, tcp_ms = _slow_thresholds(dns_slow_ms, tcp_slow_ms)
    raw_min = (None if raw_auto_min_bytes is None
               else _resolve_raw_auto_min_bytes(raw_auto_min_bytes))
    mode = _select_engine(str(p), requested, p.stat().st_size, raw_auto_min_bytes=raw_min)
    if mode == "raw":
        return _analyze_raw(str(p), target, max_packets, engine="raw",
                            dns_slow_ms=dns_ms, tcp_slow_ms=tcp_ms,
                            tls_keylog=tls_keylog)
    try:
        return _analyze_scapy(str(p), target, max_packets,
                              dns_slow_ms=dns_ms, tcp_slow_ms=tcp_ms,
                              tls_keylog=tls_keylog)
    except ImportError:
        return _analyze_raw(str(p), target, max_packets, engine="raw",
                            dns_slow_ms=dns_ms, tcp_slow_ms=tcp_ms,
                            tls_keylog=tls_keylog)
