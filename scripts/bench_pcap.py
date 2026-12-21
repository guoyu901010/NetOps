#!/usr/bin/env python3
"""Benchmark the NetOps pcap analyzer engines on synthetic or real captures.

Synthetic captures are written as classic Ethernet pcap files.  Packet frames
are built with scapy (``scapy.all.raw``) and cached per flow template, then
written record-by-record to disk -- the default TCP mix is byte-for-byte
identical to the reference ``.cowork-temp/bench-100k.pcap`` used in the perf
baseline (24 + 78 * N bytes, 20k TCP handshake+data flows).

Examples (run from the repository root):

    python scripts/bench_pcap.py                              # 20k packets, auto
    python scripts/bench_pcap.py --packets 100000             # 100k packets, auto
    python scripts/bench_pcap.py --packets 100000 --engine raw --repeat 3
    python scripts/bench_pcap.py --packets 100000 --engine scapy --json
    python scripts/bench_pcap.py --packets 100000 --mix mixed --out .cowork-temp/bench-mixed.pcap
    python scripts/bench_pcap.py --file netops/logs/pcap/gui-20261220-143115.pcapng

``--engine auto`` exercises the production default (large Ethernet captures
>= 512 KiB take the raw fast path); ``--engine scapy`` / ``--engine raw`` force
the historical dissector or the pure-Python decoder for comparison.
"""
from __future__ import annotations

import argparse
import json
import struct
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from netops.pcap.analyzer import RAW_AUTO_MIN_BYTES, analyze_pcap  # noqa: E402

BASE_TS = 1_700_000_000.0
PCAP_HEADER = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
TCP_FLOWS_CACHED = 500  # client ports cycle 40000..40499 -> 500 unique frame sets
TCP_BYTES_PER_PACKET = 78  # (54+54+54+94+54 + 5*16) / 5


def default_out(packets: int, mix: str) -> Path:
    stem = f"bench-{packets // 1000}k" if packets >= 1000 and packets % 1000 == 0 else f"bench-{packets}"
    if mix == "mixed":
        stem += "-mixed"
    return ROOT / ".cowork-temp" / f"{stem}.pcap"


def _write_record(fh, ts: float, frame: bytes) -> None:
    sec = int(ts)
    usec = int(round((ts - sec) * 1_000_000))
    if usec >= 1_000_000:
        sec += 1
        usec -= 1_000_000
    fh.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
    fh.write(frame)


def _tcp_templates() -> list[tuple[bytes, ...]]:
    """Scapy-serialized frames for the 5-packet handshake/data cycle per client port."""
    from scapy.all import Ether, IP, Raw, TCP, raw

    templates: list[tuple[bytes, ...]] = []
    for j in range(TCP_FLOWS_CACHED):
        cport = 40000 + j
        pkts = [
            Ether() / IP(src="10.7.0.1", dst="10.7.1.1") / TCP(sport=cport, dport=443, flags="S", seq=1000),
            Ether() / IP(src="10.7.1.1", dst="10.7.0.1") / TCP(sport=443, dport=cport, flags="SA", seq=5000, ack=1001),
            Ether() / IP(src="10.7.0.1", dst="10.7.1.1") / TCP(sport=cport, dport=443, flags="A", seq=1001, ack=5001),
            Ether() / IP(src="10.7.0.1", dst="10.7.1.1") / TCP(sport=cport, dport=443, flags="PA", seq=1001, ack=5001) / Raw(b"x" * 40),
            Ether() / IP(src="10.7.1.1", dst="10.7.0.1") / TCP(sport=443, dport=cport, flags="A", seq=5001, ack=1041),
        ]
        templates.append(tuple(raw(p) for p in pkts))
    return templates


def generate_tcp_pcap(out: Path, packets: int) -> int:
    """Write ``packets`` synthetic Ethernet/TCP frames (handshake + 40-byte data mix)."""
    templates = _tcp_templates()
    flows = (packets + 4) // 5
    written = 0
    with open(out, "wb") as fh:
        fh.write(PCAP_HEADER)
        for i in range(flows):
            frames = templates[i % len(templates)]
            t0 = BASE_TS + i * 0.0005
            for k in range(5):
                if written >= packets:
                    break
                _write_record(fh, t0 + k * 0.00001, frames[k])
                written += 1
    return written


def generate_mixed_pcap(out: Path, packets: int) -> int:
    """TCP mix plus ARP request/reply, DNS query/response and TLS ClientHello/alert groups."""
    from scapy.all import ARP, DNS, DNSQR, DNSRR, Ether, IP, Raw, TCP, UDP, raw

    templates = _tcp_templates()
    groups = max(1, packets // 20)
    main = max(0, packets - 5 * groups)
    main -= main % 5
    written = 0
    with open(out, "wb") as fh:
        fh.write(PCAP_HEADER)
        for i in range(main // 5):
            frames = templates[i % len(templates)]
            t0 = BASE_TS + i * 0.0005
            for k in range(5):
                _write_record(fh, t0 + k * 0.00001, frames[k])
                written += 1
        t = BASE_TS + main * 0.0001
        for g in range(groups):
            qname = f"host{g % 1000}.example.com"
            sport = 53000 + (g % 100)
            tls_sport = 56000 + (g % 1000)
            extras = [
                Ether(src="00:11:22:33:44:55", dst="ff:ff:ff:ff:ff:ff")
                / ARP(op=1, hwsrc="00:11:22:33:44:55", psrc="10.7.0.1",
                      hwdst="00:00:00:00:00:00", pdst="10.7.1.254"),
                Ether(src="00:11:22:33:44:66", dst="00:11:22:33:44:55")
                / ARP(op=2, hwsrc="00:11:22:33:44:66", psrc="10.7.1.254",
                      hwdst="00:11:22:33:44:55", pdst="10.7.0.1"),
                Ether() / IP(src="10.7.0.1", dst="10.7.0.2") / UDP(sport=sport, dport=53)
                / DNS(id=g & 0xFFFF, qr=0, rd=1, qd=DNSQR(qname=qname)),
                Ether() / IP(src="10.7.0.2", dst="10.7.0.1") / UDP(sport=53, dport=sport)
                / DNS(id=g & 0xFFFF, qr=1, aa=1, rd=1, ra=1, rcode=0, qd=DNSQR(qname=qname),
                      an=DNSRR(rrname=qname, type="A", ttl=60, rdata="10.7.0.2")),
                Ether() / IP(src="10.7.0.1", dst="10.7.0.2")
                / TCP(sport=tls_sport, dport=443, flags="PA", seq=1, ack=1)
                / Raw(b"\x16\x03\x01\x00\x05\x01\x00\x00\x00\x00"),
                Ether() / IP(src="10.7.0.2", dst="10.7.0.1")
                / TCP(sport=443, dport=tls_sport, flags="PA", seq=1, ack=11)
                / Raw(b"\x15\x03\x01\x00\x02\x02\x28"),
            ]
            for pkt in extras:
                _write_record(fh, t, raw(pkt))
                t += 0.0001
                written += 1
    return written


def ensure_capture(args) -> tuple[Path, dict]:
    """Return (capture path, info); (re)generate the synthetic capture when needed."""
    if args.file:
        return Path(args.file), {"generated": False, "generate_seconds": 0.0, "mix": "existing"}
    out = Path(args.out) if args.out else default_out(args.packets, args.mix)
    if not out.is_absolute():
        out = (Path.cwd() / out).resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    info = {"generated": False, "generate_seconds": 0.0, "mix": args.mix}
    if args.mix == "tcp":
        expected = 24 + args.packets * TCP_BYTES_PER_PACKET
        need = args.force or not out.exists() or out.stat().st_size != expected
    else:
        need = args.force or not out.exists()
    if need:
        t0 = time.perf_counter()
        if args.mix == "tcp":
            generate_tcp_pcap(out, args.packets)
        else:
            generate_mixed_pcap(out, args.packets)
        info["generated"] = True
        info["generate_seconds"] = round(time.perf_counter() - t0, 4)
    return out, info


def run_bench(args) -> dict:
    path, gen = ensure_capture(args)
    if not path.exists():
        raise FileNotFoundError(f"capture not found: {path}")
    size = path.stat().st_size
    runs = []
    for _ in range(args.repeat):
        t0 = time.perf_counter()
        ev = analyze_pcap(str(path), engine=args.engine)
        elapsed = time.perf_counter() - t0
        meta = ev.get("meta", {})
        pkts = int(meta.get("packets", 0))
        runs.append({
            "elapsed_s": round(elapsed, 6),
            "engine": meta.get("engine"),
            "packets": pkts,
            "rate_pps": round(pkts / elapsed, 1) if elapsed > 0 else 0.0,
            "capture_duration_s": meta.get("duration_s"),
            "experts": len(ev.get("experts", [])),
            "evidence_bytes": meta.get("bytes"),
        })
    best = min(runs, key=lambda r: r["elapsed_s"])
    return {
        "file": str(path),
        "size_bytes": size,
        "packets_requested": args.packets if not args.file else None,
        "mix": gen["mix"],
        "generated": gen["generated"],
        "generate_seconds": gen["generate_seconds"],
        "requested_engine": args.engine,
        "auto_min_bytes": RAW_AUTO_MIN_BYTES,
        "repeat": args.repeat,
        "runs": runs,
        "best": best,
        "mean_seconds": round(sum(r["elapsed_s"] for r in runs) / len(runs), 6),
    }


def print_human(result: dict) -> None:
    print("NetOps pcap benchmark")
    gen = " (generated in %.2fs)" % result["generate_seconds"] if result["generated"] else " (reused)"
    print(f"  file    : {result['file']}  [{result['size_bytes']:,} bytes, mix={result['mix']}]{gen}")
    print(f"  engine  : {result['requested_engine']}  repeat={result['repeat']}  auto_min_bytes={result['auto_min_bytes']}")
    for idx, run in enumerate(result["runs"], 1):
        print("  run %-2d  : %8.4f s  %10s pkt/s  packets=%d  actual_engine=%s  experts=%d  duration_s=%s" % (
            idx, run["elapsed_s"], f"{run['rate_pps']:,.0f}", run["packets"], run["engine"],
            run["experts"], run["capture_duration_s"]))
    best = result["best"]
    print(f"  best    : {best['elapsed_s']:.4f} s ({best['rate_pps']:,.0f} pkt/s, engine={best['engine']}); mean={result['mean_seconds']:.4f} s")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Benchmark NetOps pcap analysis engines (synthetic TCP/ARP/DNS/TLS or an existing capture).",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--packets", type=int, default=20000,
                        help="number of synthetic packets to generate (mix=tcp -> exact; mixed -> approximate); use 100000 for the full baseline")
    parser.add_argument("--out", default=None,
                        help="synthetic capture path (default: <repo>/.cowork-temp/bench-<N>k.pcap)")
    parser.add_argument("--file", default=None,
                        help="benchmark this existing pcap/pcapng instead of a synthetic capture")
    parser.add_argument("--engine", type=str.lower, choices=("auto", "scapy", "raw"), default="auto",
                        help="analyzer engine to benchmark")
    parser.add_argument("--mix", choices=("tcp", "mixed"), default="tcp",
                        help="tcp = pure handshake+data mix; mixed = tcp plus ARP/DNS/TLS groups")
    parser.add_argument("--repeat", type=int, default=1, help="number of timed analysis runs")
    parser.add_argument("--force", action="store_true", help="regenerate the synthetic capture even if it already exists")
    parser.add_argument("--json", action="store_true", help="print machine-readable JSON instead of the human summary")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.packets < 1:
        print("error: --packets must be >= 1", file=sys.stderr)
        return 2
    if args.repeat < 1:
        print("error: --repeat must be >= 1", file=sys.stderr)
        return 2
    try:
        result = run_bench(args)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print_human(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
