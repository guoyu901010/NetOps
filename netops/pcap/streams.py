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
    """Aggregate cleartext TLS handshake metadata across a capture.

    No TLS payload is decrypted; only ClientHello / ServerHello fields sent in
    the clear are inspected.  cipher_suites exposes the server-selected
    suite(s) when a ServerHello was parsed, otherwise the client-offered suites
    from ClientHello records.  Lists are de-duplicated in first-seen order.
    """

    def __init__(self) -> None:
        self._client_versions: list[str] = []
        self._server_versions: list[str] = []
        self._client_suites: list[str] = []
        self._server_suites: list[str] = []

    @staticmethod
    def _merge(target: list[str], values: list[str], cap: int) -> None:
        for value in values:
            if len(target) >= cap:
                break
            if value not in target:
                target.append(value)

    def add_client_hello(self, payload: bytes) -> None:
        parsed = parse_tls_client_hello(payload)
        if parsed:
            self._merge(self._client_versions, parsed["versions"], MAX_TLS_VERSIONS)
            self._merge(self._client_suites, parsed["cipher_suites"], MAX_TLS_CIPHER_SUITES)

    def add_server_hello(self, payload: bytes) -> None:
        parsed = parse_tls_server_hello(payload)
        if parsed:
            self._merge(self._server_versions, parsed["versions"], MAX_TLS_VERSIONS)
            self._merge(self._server_suites, parsed["cipher_suites"], MAX_TLS_CIPHER_SUITES)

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
