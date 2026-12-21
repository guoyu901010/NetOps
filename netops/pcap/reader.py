"""Minimal pure-Python pcap / pcapng reader (fallback when scapy is unavailable).

Yields ``(ts_float | None, linktype, raw_bytes)`` tuples.  Refactored from the
workspace's earlier ``pcap_analyze.py`` prototype.

``iter_packets(path)`` streams the capture block-by-block from disk (bounded
memory: the file is never read in full).  ``iter_pcap(data)`` /
``iter_pcapng(data)`` remain for callers that already hold the bytes.

pcapng timestamps follow each Interface Description Block: ``if_tsresol``
(default microseconds; decimal or binary resolutions are honoured) and
``if_tsoffset`` are applied to Enhanced Packet Blocks.  Simple Packet Blocks
carry no timestamp and yield ``None``.  Big-endian sections are detected from
the Section Header Block byte-order magic.  Truncated / malformed blocks end
iteration quietly instead of raising.
"""
from __future__ import annotations

import io
import struct
from pathlib import Path
from typing import BinaryIO, Iterator, Tuple

PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
_SHB_BOM_LE = b"\x4d\x3c\x2b\x1a"
_SHB_BOM_BE = b"\x1a\x2b\x3c\x4d"
_PCAP_MAGIC_LE = (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1")
_PCAP_MAGIC_BE = (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d")

_DEFAULT_TSDIV = 1_000_000  # pcapng default if_tsresol = 6 -> microseconds


class _PrefixedReader:
    """File-like wrapper that serves a small already-read prefix first."""

    def __init__(self, stream: BinaryIO, prefix: bytes = b"") -> None:
        self._stream = stream
        self._prefix = bytearray(prefix)

    def read(self, n: int = -1) -> bytes:
        if n is None or n < 0:
            return bytes(self._prefix) + self._stream.read()
        out = bytearray()
        if self._prefix:
            take = min(n, len(self._prefix))
            out += self._prefix[:take]
            del self._prefix[:take]
            n -= take
        if n > 0:
            out += self._stream.read(n)
        return bytes(out)


def _read_block(f: BinaryIO, n: int) -> bytes:
    """Read exactly ``n`` bytes unless EOF comes first."""
    if n <= 0:
        return b""
    first = f.read(n)
    if not first:
        return b""
    if len(first) == n:
        return first
    chunks: list[bytes] = [first]
    got = len(first)
    while got < n:
        chunk = f.read(n - got)
        if not chunk:
            break
        chunks.append(chunk)
        got += len(chunk)
    return b"".join(chunks)


def _iter_pcapng_stream(f: BinaryIO) -> Iterator[Tuple[float | None, int, bytes]]:
    endian = "<"
    ifaces: list[dict] = []
    while True:
        hdr = _read_block(f, 8)
        if len(hdr) < 8:
            break
        raw_type = hdr[:4]
        if raw_type == PCAPNG_MAGIC:  # SHB -- resets the interface table
            bom = _read_block(f, 4)
            if len(bom) < 4:
                break
            if bom == _SHB_BOM_LE:
                endian = "<"
            elif bom == _SHB_BOM_BE:
                endian = ">"
            else:
                break
            blen = struct.unpack(endian + "I", hdr[4:8])[0]
            if blen < 28:
                break
            # 8 header + 4 byte-order magic already read; body ends before tail.
            rest = _read_block(f, blen - 16)
            tail = _read_block(f, 4)
            if len(rest) < blen - 16 or len(tail) < 4:
                break
            ifaces = []
            continue
        btype = struct.unpack(endian + "I", raw_type)[0]
        blen = struct.unpack(endian + "I", hdr[4:8])[0]
        if blen < 12:
            break
        body = _read_block(f, blen - 12)
        tail = _read_block(f, 4)
        if len(body) < blen - 12 or len(tail) < 4:
            break
        if btype == 0x00000001:  # IDB
            if len(body) < 8:
                continue
            lt, _res, _snap = struct.unpack_from(endian + "HHI", body, 0)
            tsdiv = _DEFAULT_TSDIV
            tsoffset = 0
            p = 8
            while p + 4 <= len(body):
                code, olen = struct.unpack_from(endian + "HH", body, p)
                val = body[p + 4: p + 4 + olen]
                p += 4 + ((olen + 3) & ~3)
                if code == 0:
                    break
                if code == 9 and olen >= 1 and len(val) >= 1:  # if_tsresol
                    v = val[0]
                    tsdiv = (2 if v & 0x80 else 10) ** (v & 0x7F)
                elif code == 14 and olen == 8 and len(val) >= 8:  # if_tsoffset
                    tsoffset = struct.unpack(endian + "q", val[:8])[0]
            ifaces.append({"linktype": lt, "tsdiv": tsdiv, "tsoffset": tsoffset})
        elif btype == 0x00000006:  # EPB
            if len(body) < 20:
                continue
            iface, tsh, tsl, caplen, _origlen = struct.unpack_from(endian + "IIIII", body, 0)
            raw = body[20: 20 + caplen]
            if iface < len(ifaces):
                meta = ifaces[iface]
                ts = ((tsh << 32) | tsl) / meta["tsdiv"] + meta["tsoffset"]
                lt = meta["linktype"]
            else:
                ts = ((tsh << 32) | tsl) / _DEFAULT_TSDIV
                lt = 1
            yield ts, lt, raw
        elif btype == 0x00000003:  # SPB (no timestamp)
            if len(body) < 4:
                continue
            origlen = struct.unpack_from(endian + "I", body, 0)[0]
            raw = body[4: 4 + min(origlen, len(body) - 4)]
            lt = ifaces[0]["linktype"] if ifaces else 1
            yield None, lt, raw


def _iter_pcap_stream(f: BinaryIO) -> Iterator[Tuple[float | None, int, bytes]]:
    header = _read_block(f, 24)
    if len(header) < 24:
        return
    magic = header[:4]
    if magic in _PCAP_MAGIC_LE:
        endian = "<"
        nano = magic == b"\x4d\x3c\xb2\xa1"
    elif magic in _PCAP_MAGIC_BE:
        endian = ">"
        nano = magic == b"\xa1\xb2\x3c\x4d"
    else:
        return
    linktype = struct.unpack_from(endian + "I", header, 20)[0]
    denom = 1_000_000_000 if nano else 1_000_000
    while True:
        rec = _read_block(f, 16)
        if len(rec) < 16:
            break
        ts_sec, ts_frac, caplen, _orig = struct.unpack(endian + "IIII", rec)
        raw = _read_block(f, caplen)
        ts = ts_sec + ts_frac / denom
        yield ts, linktype, raw
        if len(raw) < caplen:
            break


def iter_pcapng(data: bytes) -> Iterator[Tuple[float | None, int, bytes]]:
    yield from _iter_pcapng_stream(io.BytesIO(data))


def iter_pcap(data: bytes) -> Iterator[Tuple[float | None, int, bytes]]:
    yield from _iter_pcap_stream(io.BytesIO(data))


def iter_packets(path: str | Path) -> Iterator[Tuple[float | None, int, bytes]]:
    """Stream ``(ts, linktype, raw)`` tuples from a pcap/pcapng file on disk."""
    with open(path, "rb") as fh:
        magic = fh.read(4)
        reader = _PrefixedReader(fh, magic)
        if magic == PCAPNG_MAGIC:
            yield from _iter_pcapng_stream(reader)
        else:
            yield from _iter_pcap_stream(reader)


def probe_capture(path: str | Path) -> dict:
    """Header-only probe: ``{format, linktypes, ethernet_only}``.

    Reads only the global header / pcapng IDB blocks (skipping packet blocks by
    seeking) so the analyzer can decide whether the raw Ethernet parser is
    eligible without loading the capture.
    """
    info: dict = {"format": "unknown", "linktypes": [], "ethernet_only": False}
    try:
        with open(path, "rb") as fh:
            magic = fh.read(4)
            if magic in _PCAP_MAGIC_LE or magic in _PCAP_MAGIC_BE:
                rest = _read_block(fh, 20)
                if len(rest) < 20:
                    return info
                endian = ">" if magic in _PCAP_MAGIC_BE else "<"
                linktype = struct.unpack_from(endian + "I", rest, 16)[0]
                info.update(format="pcap", linktypes=[linktype],
                            ethernet_only=(linktype == 1))
                return info
            if magic != PCAPNG_MAGIC:
                return info
            fh.seek(0, 2)
            size = fh.tell()
            fh.seek(0)
            endian = "<"
            linktypes: list[int] = []
            while True:
                start = fh.tell()
                hdr = _read_block(fh, 8)
                if len(hdr) < 8:
                    break
                raw_type = hdr[:4]
                if raw_type == PCAPNG_MAGIC:
                    bom = _read_block(fh, 4)
                    if len(bom) < 4:
                        break
                    if bom == _SHB_BOM_LE:
                        endian = "<"
                    elif bom == _SHB_BOM_BE:
                        endian = ">"
                    else:
                        break
                    blen = struct.unpack(endian + "I", hdr[4:8])[0]
                    if blen < 28 or start + blen > size:
                        break
                    fh.seek(start + blen)
                    continue
                btype = struct.unpack(endian + "I", raw_type)[0]
                blen = struct.unpack(endian + "I", hdr[4:8])[0]
                if blen < 12 or start + blen > size:
                    break
                if btype == 0x00000001:  # IDB
                    body = _read_block(fh, blen - 12)
                    if len(body) < 8:
                        break
                    linktypes.append(struct.unpack_from(endian + "H", body, 0)[0])
                fh.seek(start + blen)
            info.update(format="pcapng", linktypes=linktypes,
                        ethernet_only=bool(linktypes) and all(lt == 1 for lt in linktypes))
            return info
    except OSError:
        return info
