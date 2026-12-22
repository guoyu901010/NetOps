"""Shared pcap evidence enrichment helpers: frame lists, TCP stream
reassembly and TLS handshake metadata.

Both analyzer engines (scapy and raw) feed these helpers so the derived
evidence is identical whichever decoder ran.

* build_frame_record builds one entry for a conversation's "frames" list
  (frame number, timestamp, size, endpoints, TCP flags, payload length and a
  short human summary such as "TCP SYN" / "DNS query example.com" /
  "TLS ClientHello").
* summarize_tcp_stream reassembles TCP payload bytes per direction in
  sequence-number order.  It tolerates out-of-order segments, retransmissions,
  partial overlaps and sequence gaps, and reports the merged byte count, gap
  count, a printable prefix preview and an HTTP request line when present.
  This is transport-level reassembly only: no application protocol bodies are
  decoded or rebuilt beyond the request-line check.
* TlsHandshakeMetadata parses cleartext TLS handshake fields: ClientHello
  supported_versions / offered cipher suites and ServerHello selected version /
  cipher suite.  Nothing is decrypted -- TLS records stay opaque; only fields
  that are sent in the clear are read.

Everything here is defensive: malformed or truncated bytes never raise out of
the public helpers; they simply contribute nothing.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import hmac
import socket
import struct
from typing import Any

# Per-conversation frame list cap (only the top-50 conversations are emitted).
MAX_CONV_FRAMES = 100
# Top-level "tcp_streams" cap (sorted by deduplicated payload bytes desc).
MAX_TCP_STREAMS = 20
# Printable preview / HTTP request line character caps.
PREVIEW_CHARS = 200
# Bytes gathered per direction for the first-payload / HTTP line preview.
_PREFIX_BYTES = 2048
# TLS list caps (defensive: hostile captures must not bloat the evidence).
MAX_TLS_VERSIONS = 16
MAX_TLS_CIPHER_SUITES = 128
# Certificate metadata: output cap (leaves first), internal parsed cap and
# per-message extraction cap (hostile captures must not bloat work/memory).
MAX_TLS_CERTIFICATES = 8
_MAX_TLS_CERTIFICATES_PARSED = 64
_MAX_CERTS_PER_MESSAGE = 32
# Opt-in SSLKEYLOGFILE decryption caps (TLS 1.2 AES-GCM only).
MAX_DECRYPTED_FLOWS = 8
MAX_DECRYPTED_HTTP_REQUESTS = 20
_MAX_TLS_DECRYPT_BYTES = 262144
TLS_KEYLOG_SOURCE = "user-supplied SSLKEYLOGFILE"
TLS_KEYLOG_NOTE = ("使用用户提供 keylog 解密（SSLKEYLOGFILE；仅 TLS 1.2 AES-GCM 且匹配到 "
                   "CLIENT_RANDOM 的流量；其余流量保持加密，无密钥时无法解密）")
# TLS 1.2 AES-GCM cipher suite -> (AES key length, PRF hash for key expansion).
TLS12_AES_GCM_SUITES: dict[int, tuple[int, str]] = {
    0x009C: (16, "sha256"), 0x009D: (32, "sha384"),  # RSA
    0x009E: (16, "sha256"), 0x009F: (32, "sha384"),  # DHE_RSA
    0x00A0: (16, "sha256"), 0x00A1: (32, "sha384"),  # DH_RSA
    0x00A2: (16, "sha256"), 0x00A3: (32, "sha384"),  # DHE_DSS
    0x00A4: (16, "sha256"), 0x00A5: (32, "sha384"),  # DH_DSS
    0x00A6: (16, "sha256"), 0x00A7: (32, "sha384"),  # DH_anon
    0x00AA: (16, "sha256"), 0x00AB: (32, "sha384"),  # DHE_PSK
    0x00AC: (16, "sha256"), 0x00AD: (32, "sha384"),  # RSA_PSK
    0x00AE: (16, "sha256"), 0x00AF: (32, "sha384"),  # PSK
    0xC02B: (16, "sha256"), 0xC02C: (32, "sha384"),  # ECDHE_ECDSA
    0xC02D: (16, "sha256"), 0xC02E: (32, "sha384"),  # ECDH_ECDSA
    0xC02F: (16, "sha256"), 0xC030: (32, "sha384"),  # ECDHE_RSA
    0xC031: (16, "sha256"), 0xC032: (32, "sha384"),  # ECDH_RSA
}

DNS_PORTS = (53, 5353, 5355)
HTTP_REQUEST_METHODS = (b"GET", b"POST", b"HEAD", b"PUT", b"DELETE", b"OPTIONS", b"PATCH")

# Bit order yields the conventional names in the order used by the evidence:
# "SYN", "SYN,ACK", "PSH,ACK", "FIN,ACK", "RST,ACK", ...
TCP_FLAG_NAMES = (
    ("FIN", 0x01), ("SYN", 0x02), ("RST", 0x04), ("PSH", 0x08),
    ("ACK", 0x10), ("URG", 0x20), ("ECE", 0x40), ("CWR", 0x80),
)

TLS_VERSION_NAMES: dict[int, str] = {
    0x0300: "SSL 3.0",
    0x0301: "TLS 1.0",
    0x0302: "TLS 1.1",
    0x0303: "TLS 1.2",
    0x0304: "TLS 1.3",
}


# ---------------------------------------------------------------------------
# Small formatting helpers
# ---------------------------------------------------------------------------

def tcp_flags_text(flags: int) -> str:
    """Canonical comma-joined TCP flag names, e.g. "SYN,ACK" / "PSH,ACK"."""
    value = int(flags or 0)
    return ",".join(name for name, bit in TCP_FLAG_NAMES if value & bit)


def safe_preview(data: bytes, limit: int = PREVIEW_CHARS) -> str:
    """Printable ASCII preview of at most limit characters.

    Printable ASCII (0x20-0x7e) is kept verbatim except backslash (escaped as
    a doubled backslash); CR/LF/TAB become short escapes; every other
    non-printable byte becomes a lowercase hex escape.  Escapes are never split
    across the limit; bytes that do not fit are omitted.
    """
    if not data or limit <= 0:
        return ""
    out: list[str] = []
    used = 0
    for byte in bytes(data):
        if byte == 0x0D:
            token = "\\r"
        elif byte == 0x0A:
            token = "\\n"
        elif byte == 0x09:
            token = "\\t"
        elif byte == 0x5C:
            token = "\\\\"
        elif 0x20 <= byte <= 0x7E:
            token = chr(byte)
        else:
            token = f"\\x{byte:02x}"
        if used + len(token) > limit:
            break
        out.append(token)
        used += len(token)
    return "".join(out)


def _http_request_line(payload: bytes) -> str | None:
    """First line if it looks like an HTTP request line, else None.

    The line must start with a known method token and contain " HTTP/".
    The returned preview is capped at PREVIEW_CHARS characters.
    """
    if not payload:
        return None
    line = bytes(payload).split(b"\n", 1)[0]
    if line.endswith(b"\r"):
        line = line[:-1]
    if not line:
        return None
    method = line.split(b" ", 1)[0]
    if method not in HTTP_REQUEST_METHODS:
        return None
    if b" HTTP/" not in line:
        return None
    return safe_preview(line, PREVIEW_CHARS)


# ---------------------------------------------------------------------------
# DNS wire helpers (shared with the raw analyzer; also used for summaries)
# ---------------------------------------------------------------------------

def _dns_read_name(msg: bytes, off: int) -> tuple[str, int]:
    """Decode a (possibly compressed) DNS domain name; returns (name with trailing '.', next offset)."""
    labels: list[str] = []
    n = len(msg)
    jumped = False
    end_off = off
    jumps = 0
    while True:
        if off >= n:
            raise ValueError("truncated qname")
        ln = msg[off]
        if ln == 0:
            off += 1
            if not jumped:
                end_off = off
            break
        if (ln & 0xC0) == 0xC0:
            if off + 1 >= n:
                raise ValueError("truncated pointer")
            ptr = ((ln & 0x3F) << 8) | msg[off + 1]
            if not jumped:
                end_off = off + 2
            jumped = True
            jumps += 1
            if jumps > 20 or ptr >= n:
                raise ValueError("bad pointer")
            off = ptr
            continue
        if ln & 0xC0:
            raise ValueError("bad label")
        off += 1
        if off + ln > n:
            raise ValueError("truncated label")
        labels.append(msg[off:off + ln].decode("ascii", "replace"))
        off += ln
        if not jumped:
            end_off = off
    return (".".join(labels) + "." if labels else "."), end_off


def _parse_dns_message(msg: bytes) -> dict[str, Any] | None:
    """Minimal DNS message parser for the fallback path (A/AAAA/CNAME answers).

    Returns {'id','qr','rcode','questions':[{'qname','qtype'}],'answers':[str,...]}
    or None when the message is malformed/truncated (never raises).
    """
    try:
        if len(msg) < 12:
            return None
        ident, flags, qdcount, ancount, _nscount, _arcount = struct.unpack_from(">HHHHHH", msg, 0)
        qr = (flags >> 15) & 1
        rcode = flags & 0xF
        off = 12
        questions: list[dict[str, Any]] = []
        for _ in range(min(int(qdcount), 10)):
            qname, off = _dns_read_name(msg, off)
            if off + 4 > len(msg):
                raise ValueError("truncated question")
            qtype, _qclass = struct.unpack_from(">HH", msg, off)
            off += 4
            questions.append({"qname": qname, "qtype": int(qtype)})
        answers: list[str] = []
        for _ in range(min(int(ancount), 100)):
            _name, off = _dns_read_name(msg, off)
            if off + 10 > len(msg):
                raise ValueError("truncated answer")
            rtype, _rclass, _ttl, rdlen = struct.unpack_from(">HHIH", msg, off)
            off += 10
            if off + rdlen > len(msg):
                raise ValueError("truncated rdata")
            rdata = msg[off:off + rdlen]
            if rtype == 1 and rdlen == 4:
                answers.append(socket.inet_ntoa(rdata))
            elif rtype == 28 and rdlen == 16:
                answers.append("AAAA:" + socket.inet_ntop(socket.AF_INET6, rdata))
            elif rtype == 5:
                cname, _ = _dns_read_name(msg, off)
                answers.append("CNAME:" + cname)
            off += rdlen
        return {"id": int(ident), "qr": qr, "rcode": int(rcode),
                "questions": questions, "answers": answers}
    except Exception:
        return None


def _dns_frame_summary(payload: bytes) -> str | None:
    """"DNS query example.com" / "DNS response example.com" for DNS-like UDP payloads."""
    if len(payload) < 12:
        return None
    flags = (payload[2] << 8) | payload[3]
    qr = (flags >> 15) & 1
    qdcount = (payload[4] << 8) | payload[5]
    name = ""
    if qdcount:
        try:
            name, _ = _dns_read_name(payload, 12)
        except Exception:
            name = ""
    name = name.rstrip(".")
    if len(name) > 80:
        name = name[:80]
    # DNS labels are arbitrary bytes: keep the summary printable ASCII.
    name = safe_preview(name.encode("ascii", "replace"), 80)
    kind = "response" if qr else "query"
    return f"DNS {kind} {name}" if name else f"DNS {kind}"


# ---------------------------------------------------------------------------
# Frame records
# ---------------------------------------------------------------------------

def _tls_record_summary(payload: bytes) -> str | None:
    if payload[:1] == b"\x16" and len(payload) > 5:
        hs_type = payload[5]
        if hs_type == 1:
            return "TLS ClientHello"
        if hs_type == 2:
            return "TLS ServerHello"
        if hs_type == 11:
            return "TLS Certificate"
        return "TLS handshake"
    if payload[:2] == b"\x15\x03":
        return "TLS alert"
    return None


def summarize_frame(proto: str, flags: int, payload: bytes, sport: int | None,
                    dport: int | None) -> str:
    """Short human summary for one frame (both engines call this for parity)."""
    data = bytes(payload or b"")
    if proto == "udp":
        if sport in DNS_PORTS or dport in DNS_PORTS:
            dns = _dns_frame_summary(data)
            if dns is not None:
                return dns
        return f"UDP ({len(data)} bytes)" if data else "UDP"
    # TCP (the only other conversation protocol).
    tls_summary = _tls_record_summary(data)
    if tls_summary is not None:
        return tls_summary
    if data:
        request_line = _http_request_line(data)
        if request_line is not None:
            return f"HTTP {request_line}"
    label = "TCP"
    flags_text = tcp_flags_text(flags)
    if flags_text:
        label += " " + flags_text
    if data:
        label += f" data ({len(data)} bytes)"
    return label


def build_frame_record(frame: int, ts: float, size: int, src: str, dst: str,
                       sport: int | None, dport: int | None, proto: str,
                       flags: int, payload: bytes) -> dict[str, Any]:
    """Build one conversations[i]["frames"] entry.

    frame is the 1-based capture packet number (same anchor as experts), ts the
    capture epoch timestamp rounded to microseconds, size the full frame byte
    length and payload_len the transport payload length.  flags is the TCP flag
    list ("" for UDP) and summary a short label.
    """
    data = bytes(payload or b"")
    return {
        "frame": int(frame),
        "ts": round(float(ts), 6),
        "size": int(size),
        "src": str(src),
        "dst": str(dst),
        "sport": int(sport) if sport is not None else None,
        "dport": int(dport) if dport is not None else None,
        "flags": tcp_flags_text(flags) if proto == "tcp" else "",
        "payload_len": len(data),
        "summary": summarize_frame(proto, flags, data, sport, dport),
    }


# ---------------------------------------------------------------------------
# TCP stream reassembly
# ---------------------------------------------------------------------------

def _unwrap_seq(seq: int, ref: int) -> int:
    """Map a 32-bit sequence number to a signed offset relative to ref."""
    return ((int(seq) - int(ref) + 0x80000000) & 0xFFFFFFFF) - 0x80000000


def _add_interval(merged: list[tuple[int, int]], start: int, end: int) -> list[tuple[int, int]]:
    """Insert [start, end) into sorted, non-overlapping merged intervals."""
    if end <= start:
        return merged
    out: list[tuple[int, int]] = []
    inserted = False
    for seg_start, seg_end in merged:
        if seg_end < start:
            out.append((seg_start, seg_end))
        elif end < seg_start:
            if not inserted:
                out.append((start, end))
                inserted = True
            out.append((seg_start, seg_end))
        else:
            start = min(start, seg_start)
            end = max(end, seg_end)
    if not inserted:
        out.append((start, end))
    return out


def _overlap_len(merged: list[tuple[int, int]], start: int, end: int) -> int:
    total = 0
    for seg_start, seg_end in merged:
        if seg_end <= start:
            continue
        if seg_start >= end:
            break
        lo = max(seg_start, start)
        hi = min(seg_end, end)
        if hi > lo:
            total += hi - lo
    return total


def _assemble_prefix(merged: list[tuple[int, int]], pieces: list[tuple[int, bytes]],
                     limit: int = _PREFIX_BYTES) -> bytes:
    """Contiguous reassembled prefix from the lowest sequence byte (capped).

    The prefix stops at the first sequence gap; overlapping copies keep the
    bytes from the earliest-arriving segment.
    """
    if not merged:
        return b""
    start = merged[0][0]
    end = merged[0][1]
    for seg_start, seg_end in merged[1:]:
        if seg_start != end:
            break
        end = seg_end
    need = min(end - start, limit)
    if need <= 0:
        return b""
    buf = bytearray(need)
    have = bytearray(need)
    for rel_start, payload in pieces:
        lo = max(rel_start, start)
        hi = min(rel_start + len(payload), start + need)
        if hi <= lo:
            continue
        src_off = lo - rel_start
        dst_off = lo - start
        count = hi - lo
        if not any(have[dst_off:dst_off + count]):
            buf[dst_off:dst_off + count] = payload[src_off:src_off + count]
            have[dst_off:dst_off + count] = b"\x01" * count
        else:
            for k in range(count):
                if not have[dst_off + k]:
                    buf[dst_off + k] = payload[src_off + k]
                    have[dst_off + k] = 1
    return bytes(buf)


def _reassemble_direction(items: list[tuple[int, bytes]]) -> dict[str, Any]:
    """Reassemble payloads for one direction in arrival order.

    Returns merged intervals, reassembled bytes, payload segment count,
    retransmission (duplicate/overlap) segment count, out-of-order segment
    count, gap count and the per-segment pieces needed for prefix previews.
    """
    ref = int(items[0][0])
    merged: list[tuple[int, int]] = []
    pieces: list[tuple[int, bytes]] = []
    retransmissions = 0
    out_of_order = 0
    max_start: int | None = None
    for seq, payload in items:
        rel_start = _unwrap_seq(seq, ref)
        rel_end = rel_start + len(payload)
        overlap = _overlap_len(merged, rel_start, rel_end)
        if overlap > 0:
            retransmissions += 1
        new_bytes = (rel_end - rel_start) - overlap
        if max_start is not None and rel_start < max_start and new_bytes > 0:
            out_of_order += 1
        if max_start is None or rel_start > max_start:
            max_start = rel_start
        merged = _add_interval(merged, rel_start, rel_end)
        pieces.append((rel_start, payload))
    gaps = sum(1 for i in range(1, len(merged)) if merged[i][0] > merged[i - 1][1])
    total_bytes = sum(seg_end - seg_start for seg_start, seg_end in merged)
    return {
        "merged": merged,
        "pieces": pieces,
        "bytes": total_bytes,
        "segments": len(items),
        "retransmissions": retransmissions,
        "out_of_order": out_of_order,
        "gaps": gaps,
    }


def summarize_tcp_stream(endpoints: list[str], packets: int, client: str | None,
                         segments: list[tuple[str, int, str, int, int, bytes]]) -> dict[str, Any]:
    """Summarize one TCP flow's reassembled payloads.

    segments is the arrival-ordered list of payload-bearing segments
    (src_ip, sport, dst_ip, dport, seq, payload).  Reassembly is done per
    direction, keyed by the 4-tuple; sequence numbers are unwrapped relative to
    the first payload seen in that direction so a 32-bit wrap is tolerated.

    Semantics:
    * packets -- all TCP packets observed for the flow (both directions).
    * segments -- payload-bearing segments observed (duplicates included).
    * bytes -- deduplicated payload bytes after merging overlaps.
    * retransmissions -- payload segments overlapping bytes already seen in the
      same direction (full duplicates or partial overlaps); each counts once.
    * out_of_order -- segments that arrive with a start sequence below the
      highest start seen so far in their direction and contribute new bytes.
    * gaps -- missing sequence ranges between the lowest and highest byte seen,
      counted per direction.
    * first_payload -- printable preview (<=200 chars) of the client -> server
      reassembled prefix, or, when the client sent no payload, of the direction
      that sent payload first.  Stops at the first gap.
    * http_request -- present only when that prefix's first line starts with
      GET/POST/HEAD/PUT/DELETE/OPTIONS/PATCH and contains " HTTP/".
    """
    dirs: dict[tuple[str, int, str, int], dict[str, Any]] = {}
    for index, seg in enumerate(segments):
        src, sport, dst, dport, seq, payload = seg
        data = bytes(payload or b"")
        if not data:
            continue
        key = (str(src), int(sport), str(dst), int(dport))
        bucket = dirs.get(key)
        if bucket is None:
            bucket = dirs[key] = {"items": [], "first_index": index,
                                  "src_ep": f"{src}:{sport}", "dst_ep": f"{dst}:{dport}"}
        bucket["items"].append((int(seq), data))

    stats: dict[tuple[str, int, str, int], dict[str, Any]] = {}
    for key, bucket in dirs.items():
        stats[key] = _reassemble_direction(bucket["items"])

    total_bytes = sum(s["bytes"] for s in stats.values())
    total_segments = sum(s["segments"] for s in stats.values())
    total_retrans = sum(s["retransmissions"] for s in stats.values())
    total_ooo = sum(s["out_of_order"] for s in stats.values())
    total_gaps = sum(s["gaps"] for s in stats.values())

    primary_key: tuple[str, int, str, int] | None = None
    if client:
        for key, bucket in dirs.items():
            if bucket["src_ep"] == client and stats[key]["bytes"] > 0:
                primary_key = key
                break
    if primary_key is None:
        candidates = [key for key in dirs if stats[key]["bytes"] > 0]
        if candidates:
            primary_key = min(candidates,
                              key=lambda k: (dirs[k]["first_index"], dirs[k]["src_ep"], dirs[k]["dst_ep"]))
    prefix = b""
    if primary_key is not None:
        prefix = _assemble_prefix(stats[primary_key]["merged"], stats[primary_key]["pieces"])

    result: dict[str, Any] = {
        "endpoints": [str(e) for e in endpoints],
        "proto": "tcp",
        "packets": int(packets),
        "segments": total_segments,
        "bytes": total_bytes,
        "retransmissions": total_retrans,
        "out_of_order": total_ooo,
        "gaps": total_gaps,
        "first_payload": safe_preview(prefix, PREVIEW_CHARS),
    }
    request_line = _http_request_line(prefix)
    if request_line is not None:
        result["http_request"] = request_line
    return result


# ---------------------------------------------------------------------------
# TLS handshake metadata (cleartext fields only; no decryption)
# ---------------------------------------------------------------------------

def _tls_version_label(value: int) -> str:
    return TLS_VERSION_NAMES.get(int(value), f"0x{int(value) & 0xFFFF:04X}")


def _tls_suite_label(value: int) -> str:
    return f"0x{int(value) & 0xFFFF:04X}"


def _tls_handshake_body(payload: bytes) -> tuple[int, bytes] | None:
    """Return (handshake_type, body) for a TLS handshake record payload.

    payload starts at the 5-byte TLS record header (content type 0x16).  The
    record/handshake lengths bound the body; truncated bytes are tolerated and
    simply yield whatever body is present.
    """
    data = bytes(payload or b"")
    if len(data) < 6:
        return None
    rec_len = (data[3] << 8) | data[4]
    record = data[5:5 + rec_len]
    if not record:
        return None
    hs_type = record[0]
    if len(record) < 4:
        return hs_type, b""
    hs_len = (record[1] << 16) | (record[2] << 8) | record[3]
    return hs_type, record[4:4 + hs_len]


def _parse_client_hello_body(body: bytes) -> tuple[list[int], list[int]] | None:
    """Return (version values, offered cipher suite values) from ClientHello body."""
    if len(body) < 2 + 32 + 1:
        return None
    legacy_version = (body[0] << 8) | body[1]
    p = 2 + 32
    sid_len = body[p]
    p += 1 + sid_len
    suites: list[int] = []
    if p + 2 <= len(body):
        cs_len = (body[p] << 8) | body[p + 1]
        p += 2
        cs_end = min(len(body), p + cs_len)
        q = p
        while q + 2 <= cs_end and len(suites) < MAX_TLS_CIPHER_SUITES:
            suites.append((body[q] << 8) | body[q + 1])
            q += 2
        p += cs_len
    supported: list[int] = []
    if p < len(body):
        comp_len = body[p]
        p += 1 + comp_len
        if p + 2 <= len(body):
            ext_total = (body[p] << 8) | body[p + 1]
            p += 2
            ext_end = min(len(body), p + ext_total)
            while p + 4 <= ext_end:
                ext_type = (body[p] << 8) | body[p + 1]
                ext_len = (body[p + 2] << 8) | body[p + 3]
                p += 4
                ext_data = body[p:min(ext_end, p + ext_len)]
                p += ext_len
                if ext_type == 43 and ext_data:
                    # supported_versions (ClientHello): 1-byte list length + 2-byte versions.
                    vlen = ext_data[0]
                    vdata = ext_data[1:1 + vlen]
                    for i in range(0, len(vdata) - 1, 2):
                        if len(supported) >= MAX_TLS_VERSIONS:
                            break
                        supported.append((vdata[i] << 8) | vdata[i + 1])
    versions = supported if supported else [legacy_version]
    return versions, suites


def _parse_server_hello_body(body: bytes) -> tuple[list[int], list[int]] | None:
    """Return (selected version values, selected cipher suite values) from ServerHello."""
    if len(body) < 2 + 32 + 1:
        return None
    legacy_version = (body[0] << 8) | body[1]
    p = 2 + 32
    sid_len = body[p]
    p += 1 + sid_len
    if p + 2 > len(body):
        return [legacy_version], []
    suite = (body[p] << 8) | body[p + 1]
    p += 2
    supported: list[int] = []
    if p < len(body):
        p += 1  # legacy compression method (single byte in ServerHello)
        if p + 2 <= len(body):
            ext_total = (body[p] << 8) | body[p + 1]
            p += 2
            ext_end = min(len(body), p + ext_total)
            while p + 4 <= ext_end:
                ext_type = (body[p] << 8) | body[p + 1]
                ext_len = (body[p + 2] << 8) | body[p + 3]
                p += 4
                ext_data = body[p:min(ext_end, p + ext_len)]
                p += ext_len
                if ext_type == 43 and len(ext_data) >= 2:
                    # supported_versions (ServerHello): 2-byte selected version.
                    supported.append((ext_data[0] << 8) | ext_data[1])
                    break
    versions = supported[:1] if supported else [legacy_version]
    return versions, [suite]


def parse_tls_client_hello(payload: bytes) -> dict[str, list[str]] | None:
    """Parse a ClientHello record into versions and cipher_suites labels.

    versions comes from the supported_versions extension (43) when present,
    else the legacy client_version.  Cipher labels are "0xXXXX" strings.
    Returns None when the payload is not a parseable ClientHello.
    """
    try:
        parsed = _tls_handshake_body(payload)
        if parsed is None or parsed[0] != 1:
            return None
        body_parsed = _parse_client_hello_body(parsed[1])
        if body_parsed is None:
            return None
        versions, suites = body_parsed
        return {
            "versions": [_tls_version_label(v) for v in versions],
            "cipher_suites": [_tls_suite_label(s) for s in suites],
        }
    except Exception:
        return None


def parse_tls_server_hello(payload: bytes) -> dict[str, list[str]] | None:
    """Parse a ServerHello record into versions and selected cipher_suites labels."""
    try:
        parsed = _tls_handshake_body(payload)
        if parsed is None or parsed[0] != 2:
            return None
        body_parsed = _parse_server_hello_body(parsed[1])
        if body_parsed is None:
            return None
        versions, suites = body_parsed
        return {
            "versions": [_tls_version_label(v) for v in versions],
            "cipher_suites": [_tls_suite_label(s) for s in suites],
        }
    except Exception:
        return None


class TlsHandshakeMetadata:
    """Aggregate cleartext TLS handshake and certificate metadata.

    ClientHello / ServerHello fields sent in the clear are inspected alongside
    Certificate messages (TLS 1.2 and TLS 1.3 layouts).  cipher_suites exposes
    the server-selected suite(s) when a ServerHello was parsed, otherwise the
    client-offered suites from ClientHello records.  Lists are de-duplicated
    in first-seen order.  When a flow key is supplied, per-flow randoms /
    selected version / cipher are remembered so Certificate parsing can pick
    the right layout and the optional :meth:`decrypt_keylog_flows` helper can
    decrypt TLS 1.2 AES-GCM application data with a caller-supplied
    SSLKEYLOGFILE.  No traffic is decrypted without such user-provided keys.
    """

    def __init__(self) -> None:
        self._client_versions: list[str] = []
        self._server_versions: list[str] = []
        self._client_suites: list[str] = []
        self._server_suites: list[str] = []
        self._flow_state: dict[Any, dict[str, Any]] = {}
        self._leaf_certs: list[dict[str, Any]] = []
        self._chain_certs: list[dict[str, Any]] = []
        self._cert_hashes: set[str] = set()
        self._cert_total = 0

    @staticmethod
    def _merge(target: list[str], values: list[str], cap: int) -> None:
        for value in values:
            if len(target) >= cap:
                break
            if value not in target:
                target.append(value)

    def add_client_hello(self, payload: bytes, flow: Any = None) -> None:
        parsed = parse_tls_client_hello(payload)
        if parsed:
            self._merge(self._client_versions, parsed["versions"], MAX_TLS_VERSIONS)
            self._merge(self._client_suites, parsed["cipher_suites"], MAX_TLS_CIPHER_SUITES)
        if flow is not None:
            details = _tls_hello_details(payload, 1)
            if details is not None:
                state = self._flow_state.setdefault(flow, {})
                if "client_random" not in state:
                    state["client_random"] = details["random"]
                    state["client_versions_raw"] = details["versions"]
                    state["client_suites_raw"] = details["suites"]

    def add_server_hello(self, payload: bytes, flow: Any = None) -> None:
        parsed = parse_tls_server_hello(payload)
        if parsed:
            self._merge(self._server_versions, parsed["versions"], MAX_TLS_VERSIONS)
            self._merge(self._server_suites, parsed["cipher_suites"], MAX_TLS_CIPHER_SUITES)
        if flow is not None:
            details = _tls_hello_details(payload, 2)
            if details is not None:
                state = self._flow_state.setdefault(flow, {})
                if "server_random" not in state:
                    state["server_random"] = details["random"]
                    state["server_version"] = (details["versions"][0]
                                                if details["versions"] else None)
                    state["server_cipher"] = (details["suites"][0]
                                               if details["suites"] else None)

    def _store_certificate_ders(self, ders: list[bytes], ts: float | None = None) -> None:
        """Parse DER certificates and record leaf/chain entries (dedupe by sha256)."""
        for index, der in enumerate(ders):
            parsed = _parse_x509_certificate(der, ts)
            if parsed is None:
                continue
            digest = parsed["sha256"]
            if digest in self._cert_hashes:
                continue
            if self._cert_total >= _MAX_TLS_CERTIFICATES_PARSED:
                break
            self._cert_hashes.add(digest)
            self._cert_total += 1
            (self._leaf_certs if index == 0 else self._chain_certs).append(parsed)

    def _scan_tls_stream(self, data: bytes, flow: Any) -> None:
        """Scan one reassembled direction for cleartext TLS handshake messages."""
        records = _iter_tls_records(data)
        if not records or records[0][1] != 0x16:
            return
        first_messages = _iter_handshake_messages(records[0][3])
        if not first_messages or first_messages[0][0] not in (1, 2):
            # Only scan streams that begin at a plaintext ClientHello/ServerHello;
            # mid-stream encrypted handshake records are never guessed at.
            return
        state = self._flow_state.setdefault(flow, {})
        for _seq, ctype, _ver, fragment in records:
            if ctype == 0x14:
                break  # ChangeCipherSpec: subsequent records are encrypted
            if ctype != 0x16:
                continue
            for hs_type, hs_body in _iter_handshake_messages(fragment):
                if hs_type == 1:
                    details = _hello_details_from_body(hs_body, 1)
                    if details is not None:
                        self._merge(self._client_versions,
                                    [_tls_version_label(v) for v in details["versions"]],
                                    MAX_TLS_VERSIONS)
                        self._merge(self._client_suites,
                                    [_tls_suite_label(s) for s in details["suites"]],
                                    MAX_TLS_CIPHER_SUITES)
                        if "client_random" not in state:
                            state["client_random"] = details["random"]
                            state["client_versions_raw"] = details["versions"]
                            state["client_suites_raw"] = details["suites"]
                elif hs_type == 2:
                    details = _hello_details_from_body(hs_body, 2)
                    if details is not None:
                        self._merge(self._server_versions,
                                    [_tls_version_label(v) for v in details["versions"]],
                                    MAX_TLS_VERSIONS)
                        self._merge(self._server_suites,
                                    [_tls_suite_label(s) for s in details["suites"]],
                                    MAX_TLS_CIPHER_SUITES)
                        if "server_random" not in state:
                            state["server_random"] = details["random"]
                            state["server_version"] = (details["versions"][0]
                                                        if details["versions"] else None)
                            state["server_cipher"] = (details["suites"][0]
                                                       if details["suites"] else None)
                elif hs_type == 11:
                    version = state.get("server_version")
                    self._store_certificate_ders(
                        _tls_certificates_from_body(hs_body, version), None)

    def scan_flow_streams(self, flows: dict) -> None:
        """Scan reassembled TCP directions for cleartext TLS handshake records.

        Complements the per-packet TLS heuristics for records that are split
        across TCP segments or coalesced into one payload (common in real
        server flights): ClientHello/ServerHello flow state and Certificate
        messages are recovered in sequence order.  Certificates already parsed
        per packet are de-duplicated by DER sha256, so their frame timestamp is
        kept for is_expired; certificates found only here use the capture
        reference time.  Encrypted records after ChangeCipherSpec are never
        treated as handshake plaintext.
        """
        for fkey, fl in flows.items():
            segments = fl.get("stream_segs") or []
            if not segments:
                continue
            state = self._flow_state.get(fkey)
            has_tls_start = any(len(seg) >= 6 and bytes(seg[5] or b"")[:2] == b"\x16\x03"
                                for seg in segments)
            if state is None and not has_tls_start:
                continue
            dirs: dict[tuple[str, int, str, int], list[tuple[int, bytes]]] = {}
            for seg in segments:
                try:
                    src, sport, dst, dport, seq, payload = seg
                except (TypeError, ValueError):
                    continue
                data = bytes(payload or b"")
                if not data:
                    continue
                dirs.setdefault((str(src), int(sport), str(dst), int(dport)), []).append(
                    (int(seq), data))
            for items in dirs.values():
                stats = _reassemble_direction(items)
                data = _assemble_prefix(stats["merged"], stats["pieces"], _MAX_TLS_DECRYPT_BYTES)
                self._scan_tls_stream(data, fkey)

    def add_certificate(self, payload: bytes, flow: Any = None,
                        ts: float | None = None) -> None:
        """Parse a Certificate handshake message and collect parsed certificates.

        TLS 1.3 layout (with certificate_request_context + per-entry
        extensions) is used when the flow's ServerHello selected 0x0304 or,
        with no known version, when that layout yields valid DER certificates;
        otherwise the TLS 1.2 layout is used.  Leaf certificates are kept
        before intermediates/roots and duplicates (same DER sha256) are
        ignored.  Requires cryptography.x509: when it cannot be imported the
        message is ignored and certificates stay empty (graceful degradation).
        """
        version = None
        if flow is not None:
            version = self._flow_state.get(flow, {}).get("server_version")
        ders = _tls_certificates_from_message(payload, version)
        if not ders:
            return
        self._store_certificate_ders(ders, ts)

    def certificate_fields(self, reference_ts: float | None = None) -> dict[str, Any]:
        """Certificate evidence block: certificates (<=8, leaves first), count, flag.

        is_expired is evaluated at the capture timestamp of the Certificate
        frame that carried the certificate (reproducible for historical
        captures); when that timestamp is missing/0 the capture's last
        timestamp is used, and only if the capture has no timestamps at all
        does it fall back to the current UTC time.  certificate_expired is
        True when any emitted certificate is expired at its reference time and
        None when no certificate metadata is available.
        """
        selected = (self._leaf_certs + self._chain_certs)[:MAX_TLS_CERTIFICATES]
        if not selected:
            return {"certificates": [], "certificate_count": int(self._cert_total),
                    "certificate_expired": None}
        now = _dt.datetime.now(_dt.timezone.utc)
        fallback: _dt.datetime | None = None
        if reference_ts is not None and float(reference_ts) > 0:
            fallback = _dt.datetime.fromtimestamp(float(reference_ts), tz=_dt.timezone.utc)
        certs: list[dict[str, Any]] = []
        for item in selected:
            observed = item.get("_observed_ts")
            if observed is not None and float(observed) > 0:
                reference = _dt.datetime.fromtimestamp(float(observed), tz=_dt.timezone.utc)
            elif fallback is not None:
                reference = fallback
            else:
                reference = now
            expired = reference > item["_not_after_dt"]
            certs.append({
                "subject": item["subject"],
                "issuer": item["issuer"],
                "not_before": item["not_before"],
                "not_after": item["not_after"],
                "serial": item["serial"],
                "sha256": item["sha256"],
                "san": list(item["san"]),
                "is_expired": bool(expired),
            })
        return {
            "certificates": certs,
            "certificate_count": int(self._cert_total),
            "certificate_expired": any(c["is_expired"] for c in certs),
        }

    def decrypt_keylog_flows(self, flows: dict, keylog: dict[str, bytes]) -> dict[str, Any]:
        """Decrypt TLS 1.2 AES-GCM application data using user-supplied keylog entries.

        Only flows whose ClientHello/ServerHello were captured, whose server
        selected TLS 1.2 with an AES-GCM suite in TLS12_AES_GCM_SUITES, and
        whose client_random matches keylog are attempted.  keylog maps
        lowercase client_random hex -> 48-byte master secret (CLIENT_RANDOM
        lines).  Nothing is guessed: unmatched or unsupported flows stay
        encrypted and are omitted from the result.
        """
        decrypted_flows: list[dict[str, Any]] = []
        all_requests: list[dict[str, Any]] = []
        for fkey, fl in flows.items():
            if len(decrypted_flows) >= MAX_DECRYPTED_FLOWS:
                break
            state = self._flow_state.get(fkey)
            if not state:
                continue
            client_random = state.get("client_random") or b""
            server_random = state.get("server_random") or b""
            if len(client_random) != 32 or len(server_random) != 32:
                continue
            master = keylog.get(bytes(client_random).hex())
            if not master or len(master) != 48:
                continue
            if state.get("server_version") != 0x0303:
                continue
            suite = state.get("server_cipher")
            if suite not in TLS12_AES_GCM_SUITES:
                continue
            result = _decrypt_tls12_flow(fkey, fl, bytes(client_random),
                                         bytes(server_random), bytes(master), int(suite))
            if result is None:
                continue
            decrypted_flows.append(result)
            for req in result.get("http_requests") or []:
                if len(all_requests) >= MAX_DECRYPTED_HTTP_REQUESTS:
                    break
                entry = {"endpoints": list(result["endpoints"])}
                entry.update(req)
                all_requests.append(entry)
        return {"decrypted_flows": decrypted_flows, "http_requests": all_requests,
                "keylog_used": bool(decrypted_flows)}

    @property
    def client_versions(self) -> list[str]:
        return list(self._client_versions)

    @property
    def server_versions(self) -> list[str]:
        return list(self._server_versions)

    @property
    def cipher_suites(self) -> list[str]:
        return list(self._server_suites) if self._server_suites else list(self._client_suites)

    def fields(self) -> dict[str, list[str]]:
        return {
            "client_versions": self.client_versions,
            "server_versions": self.server_versions,
            "cipher_suites": self.cipher_suites,
        }


# ---------------------------------------------------------------------------
# TLS helpers: per-flow hello details, Certificate messages (x509 metadata)
# ---------------------------------------------------------------------------

def _tls_hello_details(payload: bytes, hs_type: int) -> dict[str, Any] | None:
    """Raw per-flow ClientHello/ServerHello details (version/suite ints + random)."""
    try:
        parsed = _tls_handshake_body(payload)
        if parsed is None or parsed[0] != hs_type:
            return None
        return _hello_details_from_body(parsed[1], hs_type)
    except Exception:
        return None


def _hello_details_from_body(body: bytes, hs_type: int) -> dict[str, Any] | None:
    """Raw hello details from a handshake message body (without record header)."""
    if hs_type == 1:
        fields = _parse_client_hello_body(body)
    elif hs_type == 2:
        fields = _parse_server_hello_body(body)
    else:
        return None
    if fields is None:
        return None
    versions, suites = fields
    random_bytes = body[2:34] if len(body) >= 34 else b""
    return {"versions": list(versions), "suites": list(suites), "random": random_bytes}


def _iter_handshake_messages(fragment: bytes) -> list[tuple[int, bytes]]:
    """Split a (plaintext) TLS handshake record fragment into (type, body) messages."""
    messages: list[tuple[int, bytes]] = []
    p = 0
    n = len(fragment)
    while p + 4 <= n:
        hs_type = fragment[p]
        hs_len = (fragment[p + 1] << 16) | (fragment[p + 2] << 8) | fragment[p + 3]
        p += 4
        body = fragment[p:p + hs_len]
        messages.append((hs_type, body))
        p += hs_len
        if p > n:
            break
    return messages


def _extract_certs_tls12(body: bytes) -> list[bytes]:
    """Extract DER certificates from a TLS 1.2 (or older) Certificate body."""
    if len(body) < 3:
        return []
    p = 3
    end = min(len(body), 3 + int.from_bytes(body[0:3], "big"))
    certs: list[bytes] = []
    while p + 3 <= end and len(certs) < _MAX_CERTS_PER_MESSAGE:
        clen = int.from_bytes(body[p:p + 3], "big")
        p += 3
        if clen <= 0 or p + clen > end:
            break
        certs.append(body[p:p + clen])
        p += clen
    return certs


def _extract_certs_tls13(body: bytes) -> list[bytes]:
    """Extract DER certificates from a TLS 1.3 Certificate body.

    TLS 1.3 prefixes the list with certificate_request_context and appends
    per-entry extensions, both skipped here.
    """
    if len(body) < 1:
        return []
    ctx_len = body[0]
    p = 1 + ctx_len
    if p + 3 > len(body):
        return []
    end = min(len(body), p + 3 + int.from_bytes(body[p:p + 3], "big"))
    p += 3
    certs: list[bytes] = []
    while p + 3 <= end and len(certs) < _MAX_CERTS_PER_MESSAGE:
        clen = int.from_bytes(body[p:p + 3], "big")
        p += 3
        if clen <= 0 or p + clen > end:
            break
        certs.append(body[p:p + clen])
        p += clen
        if p + 2 > end:
            break
        ext_len = int.from_bytes(body[p:p + 2], "big")
        p += 2 + ext_len
    return certs


def _looks_like_cert_list(certs: list[bytes]) -> bool:
    return bool(certs) and all(len(der) >= 4 and der[0] == 0x30 for der in certs)


def _tls_certificates_from_body(body: bytes, selected_version: int | None = None) -> list[bytes]:
    """Return DER certificates from a Certificate handshake message body."""
    try:
        if selected_version == 0x0304:
            certs = _extract_certs_tls13(body)
            if not _looks_like_cert_list(certs):
                alternate = _extract_certs_tls12(body)
                if _looks_like_cert_list(alternate):
                    return alternate
            return certs
        if selected_version is not None:
            certs = _extract_certs_tls12(body)
            if not _looks_like_cert_list(certs):
                alternate = _extract_certs_tls13(body)
                if _looks_like_cert_list(alternate):
                    return alternate
            return certs
        tls13 = _extract_certs_tls13(body)
        tls12 = _extract_certs_tls12(body)
        ok13 = _looks_like_cert_list(tls13)
        ok12 = _looks_like_cert_list(tls12)
        if ok13 and not ok12:
            return tls13
        if ok12 and not ok13:
            return tls12
        if ok13 and ok12:
            return tls13 if sum(len(c) for c in tls13) >= sum(len(c) for c in tls12) else tls12
        return tls12 if tls12 else tls13
    except Exception:
        return []


def _tls_certificates_from_message(payload: bytes, selected_version: int | None = None) -> list[bytes]:
    """Return DER certificates carried by a TLS Certificate handshake record payload.

    selected_version is the flow's ServerHello selected version (0x0304 selects
    the TLS 1.3 layout).  When unknown, both layouts are attempted and the one
    yielding DER-looking certificates wins.  Malformed/truncated messages yield
    as many complete certificates as could be extracted (possibly none).
    """
    try:
        parsed = _tls_handshake_body(payload)
        if parsed is None or parsed[0] != 11:
            return []
        return _tls_certificates_from_body(parsed[1], selected_version)
    except Exception:
        return []


def parse_tls_certificate_message(payload: bytes, selected_version: int | None = None) -> list[bytes]:
    """Public wrapper: DER certificates from one TLS Certificate record payload."""
    return _tls_certificates_from_message(payload, selected_version)


def _as_utc(value: Any) -> _dt.datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=_dt.timezone.utc)
    return value.astimezone(_dt.timezone.utc)


def _x509_san_list(cert: Any, x509_module: Any) -> list[str]:
    """SubjectAlternativeName values as strings (DNS/IP/email/URI/dirName/RID)."""
    try:
        extension = cert.extensions.get_extension_for_class(x509_module.SubjectAlternativeName)
    except Exception:
        return []
    out: list[str] = []
    for name in extension.value:
        try:
            if isinstance(name, x509_module.DNSName):
                out.append(str(name.value))
            elif isinstance(name, x509_module.IPAddress):
                out.append(str(name.value))
            elif isinstance(name, x509_module.RFC822Name):
                out.append(str(name.value))
            elif isinstance(name, x509_module.UniformResourceIdentifier):
                out.append(str(name.value))
            elif isinstance(name, x509_module.DirectoryName):
                out.append(name.value.rfc4514_string())
            elif isinstance(name, x509_module.RegisteredID):
                out.append(name.value.dotted_string)
            else:
                out.append(str(name.value))
        except Exception:
            continue
    return out


def _parse_x509_certificate(der: bytes, observed_ts: float | None = None) -> dict[str, Any] | None:
    """Parse one DER certificate with cryptography.x509 (None if unavailable/invalid)."""
    try:
        from cryptography import x509
    except Exception:
        # Graceful degradation: no certificate metadata when cryptography is absent.
        return None
    try:
        cert = x509.load_der_x509_certificate(bytes(der))
        not_before = getattr(cert, "not_valid_before_utc", None)
        if not_before is None:
            not_before = cert.not_valid_before
        not_after = getattr(cert, "not_valid_after_utc", None)
        if not_after is None:
            not_after = cert.not_valid_after
        not_before = _as_utc(not_before)
        not_after = _as_utc(not_after)
        try:
            subject = cert.subject.rfc4514_string()
        except Exception:
            subject = ""
        try:
            issuer = cert.issuer.rfc4514_string()
        except Exception:
            issuer = ""
        observed: float | None = None
        if observed_ts is not None:
            try:
                value = float(observed_ts)
                if value > 0:
                    observed = round(value, 6)
            except (TypeError, ValueError):
                observed = None
        return {
            "subject": subject,
            "issuer": issuer,
            "not_before": not_before.isoformat(),
            "not_after": not_after.isoformat(),
            "serial": format(int(cert.serial_number), "x"),
            "sha256": hashlib.sha256(bytes(der)).hexdigest(),
            "san": _x509_san_list(cert, x509),
            "_not_before_dt": not_before,
            "_not_after_dt": not_after,
            "_observed_ts": observed,
        }
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Optional SSLKEYLOGFILE decryption (TLS 1.2 AES-GCM only, user-provided keys)
# ---------------------------------------------------------------------------

def load_tls_keylog(path: Any) -> dict[str, bytes]:
    """Read SSLKEYLOGFILE CLIENT_RANDOM entries -> {client_random_hex: master_secret}.

    Only CLIENT_RANDOM lines are used.  Missing/unreadable files and malformed
    lines simply yield no entries (never raise): a missing keylog never affects
    the rest of the evidence.
    """
    entries: dict[str, bytes] = {}
    if not path:
        return entries
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            lines = fh.readlines()
    except (OSError, TypeError, ValueError):
        return entries
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 3 or parts[0].upper() != "CLIENT_RANDOM":
            continue
        try:
            client_random = bytes.fromhex(parts[1])
            master = bytes.fromhex(parts[2])
        except ValueError:
            continue
        if len(client_random) != 32 or len(master) != 48:
            continue
        entries[client_random.hex()] = master
    return entries


def _p_hash(hash_name: str, secret: bytes, seed: bytes, length: int) -> bytes:
    digestmod = hashlib.sha384 if hash_name == "sha384" else hashlib.sha256
    out = bytearray()
    a = seed
    while len(out) < length:
        a = hmac.new(secret, a, digestmod).digest()
        out += hmac.new(secret, a + seed, digestmod).digest()
    return bytes(out[:length])


def tls12_prf(master_secret: bytes, label: bytes, seed: bytes, length: int,
              hash_name: str = "sha256") -> bytes:
    """TLS 1.2 PRF (P_hash with SHA-256 or SHA-384)."""
    return _p_hash(hash_name, bytes(master_secret), bytes(label) + bytes(seed), int(length))


def _iter_tls_records(data: bytes) -> list[tuple[int, int, bytes, bytes]]:
    """Split a contiguous TLS byte stream into (seq, content_type, version, fragment).

    Sequence numbers start at 0 for the first captured record of a direction
    (the decryption caller only uses streams that begin at the handshake).
    Malformed/short records stop parsing without raising.
    """
    records: list[tuple[int, int, bytes, bytes]] = []
    p = 0
    seq = 0
    n = len(data)
    while p + 5 <= n:
        ctype = data[p]
        version = data[p + 1:p + 3]
        rlen = (data[p + 3] << 8) | data[p + 4]
        if version[:1] != b"\x03" or rlen > 18432:
            break
        if p + 5 + rlen > n:
            break
        records.append((seq, ctype, version, data[p + 5:p + 5 + rlen]))
        seq += 1
        p += 5 + rlen
    return records


def _decrypt_tls12_direction(data: bytes, key: bytes, fixed_iv: bytes) -> tuple[bytes, int, int]:
    """Decrypt TLS 1.2 AES-GCM application_data records of one direction.

    Returns (plaintext, decrypted_record_count, total_record_count).  Every
    record seen increments the sequence number; non-application records are
    skipped.  A record that fails authentication stops that direction so a
    wrong key/sequence never produces bogus plaintext.
    """
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except Exception:
        return b"", 0, 0
    try:
        aes = AESGCM(bytes(key))
    except Exception:
        return b"", 0, 0
    out = bytearray()
    decrypted = 0
    total = 0
    for seq, ctype, version, fragment in _iter_tls_records(data):
        total += 1
        if ctype != 0x17:
            continue
        if len(fragment) < 24:  # 8-byte explicit nonce + 16-byte tag
            continue
        explicit_nonce = fragment[:8]
        ciphertext = fragment[8:]
        plaintext_len = len(ciphertext) - 16
        if plaintext_len < 0:
            continue
        aad = (seq.to_bytes(8, "big") + bytes([ctype]) + bytes(version)
               + plaintext_len.to_bytes(2, "big"))
        try:
            plaintext = aes.decrypt(bytes(fixed_iv) + explicit_nonce, ciphertext, aad)
        except Exception:
            break
        out += plaintext
        decrypted += 1
    return bytes(out), decrypted, total


def _parse_http_requests_plaintext(data: bytes,
                                  limit: int = MAX_DECRYPTED_HTTP_REQUESTS) -> list[dict[str, str]]:
    """Extract HTTP/1.x request method/path/host from decrypted client plaintext."""
    data = bytes(data or b"")
    requests: list[dict[str, str]] = []
    p = 0
    n = len(data)
    while p < n and len(requests) < limit:
        while p < n and data[p] in (0x0D, 0x0A):
            p += 1
        if p >= n:
            break
        crlf_end = data.find(b"\r\n\r\n", p)
        lf_end = data.find(b"\n\n", p)
        if crlf_end >= 0 and (lf_end < 0 or crlf_end <= lf_end):
            header_end, header_sep = crlf_end, 4
        elif lf_end >= 0:
            header_end, header_sep = lf_end, 2
        else:
            break
        head = data[p:header_end]
        lines = head.replace(b"\r\n", b"\n").split(b"\n")
        parts = lines[0].strip().split(b" ")
        if len(parts) < 3 or parts[0] not in HTTP_REQUEST_METHODS or b"HTTP/" not in parts[2]:
            break
        method = parts[0].decode("ascii", "replace")
        path = safe_preview(parts[1], 300)
        host = ""
        content_length = 0
        for line in lines[1:]:
            if b":" not in line:
                continue
            key, _, value = line.partition(b":")
            name = key.strip().lower()
            if name == b"host" and not host:
                host = safe_preview(value.strip(), 200)
            elif name == b"content-length":
                try:
                    content_length = max(0, int(value.strip()))
                except ValueError:
                    content_length = 0
        requests.append({"method": method, "path": path, "host": host})
        body_start = header_end + header_sep
        p = body_start + content_length
    return requests


def _first_handshake_details(data: bytes, hs_type: int) -> dict[str, Any] | None:
    """Details of the first handshake message in a contiguous TLS stream."""
    if len(data) < 5 or data[0] != 0x16:
        return None
    rlen = (data[3] << 8) | data[4]
    if rlen <= 0 or 5 + rlen > len(data):
        return None
    return _tls_hello_details(data[:5 + rlen], hs_type)


def _decrypt_tls12_flow(fkey: Any, fl: dict, client_random: bytes, server_random: bytes,
                        master: bytes, suite: int) -> dict[str, Any] | None:
    """Decrypt one flow's TLS 1.2 AES-GCM application data; None if nothing decrypted."""
    spec = TLS12_AES_GCM_SUITES.get(int(suite))
    if spec is None:
        return None
    key_len, hash_name = spec
    key_block = tls12_prf(master, b"key expansion", server_random + client_random,
                          2 * key_len + 8, hash_name)
    client_key = key_block[:key_len]
    server_key = key_block[key_len:2 * key_len]
    client_iv = key_block[2 * key_len:2 * key_len + 4]
    server_iv = key_block[2 * key_len + 4:2 * key_len + 8]
    dirs: dict[tuple[str, int, str, int], list[tuple[int, bytes]]] = {}
    for seg in fl.get("stream_segs") or []:
        try:
            src, sport, dst, dport, seq, payload = seg
        except (TypeError, ValueError):
            continue
        data = bytes(payload or b"")
        if not data:
            continue
        key = (str(src), int(sport), str(dst), int(dport))
        dirs.setdefault(key, []).append((int(seq), data))
    if not dirs:
        return None
    assembled: dict[tuple[str, int, str, int], bytes] = {}
    for key, items in dirs.items():
        stats = _reassemble_direction(items)
        assembled[key] = _assemble_prefix(stats["merged"], stats["pieces"], _MAX_TLS_DECRYPT_BYTES)

    client_direction: tuple[str, int, str, int] | None = None
    for key, data in assembled.items():
        details = _first_handshake_details(data, 1)
        if details is not None and details.get("random") == client_random:
            client_direction = key
            break
    if client_direction is None:
        client_ep = fl.get("client")
        if client_ep:
            for key in assembled:
                if f"{key[0]}:{key[1]}" == client_ep:
                    client_direction = key
                    break
    if client_direction is None:
        return None

    client_plain, client_decrypted, _ = _decrypt_tls12_direction(
        assembled.get(client_direction, b""), client_key, client_iv)
    server_plain = bytearray()
    server_decrypted = 0
    for key, data in assembled.items():
        if key == client_direction:
            continue
        plain, count, _ = _decrypt_tls12_direction(data, server_key, server_iv)
        if count:
            server_plain += plain
            server_decrypted += count
    records = client_decrypted + server_decrypted
    if records <= 0:
        return None
    client_plain_bytes = bytes(client_plain)
    server_plain_bytes = bytes(server_plain)
    requests = _parse_http_requests_plaintext(client_plain_bytes)
    preview_source = client_plain_bytes if client_plain_bytes else server_plain_bytes
    return {
        "endpoints": [str(e) for e in fkey],
        "cipher_suite": _tls_suite_label(suite),
        "client_random": bytes(client_random).hex(),
        "decrypted_records": int(records),
        "decrypted_bytes": len(client_plain_bytes) + len(server_plain_bytes),
        "http_requests": requests,
        "plaintext_preview": safe_preview(preview_source, PREVIEW_CHARS),
        "decrypted_by": TLS_KEYLOG_SOURCE,
    }
