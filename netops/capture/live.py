"""Live packet capture via scapy + Npcap. Passive and read-only.

Requires the Npcap driver (installed on this host) and an elevated session for
capture. If permission is missing the function reports ``needs_admin`` and
does not attempt any privilege escalation.
"""
from __future__ import annotations

import datetime as _dt
import re
import threading
import time as _time
from pathlib import Path
from typing import Any


def _now() -> str:
    return _dt.datetime.now().astimezone().isoformat(timespec="seconds")


_PSEUDO_PAT = re.compile(
    r"(-Npcap Packet Driver|-WFP|-QoS|-Native WiFi Filter|-Virtual WiFi Filter|LightWeight Filter"
    r"|Virtual Switch Extension Filter|^vSwitch|^本地连接\s*\*|Teredo|IP-HTTPS|6to4|Loopback"
    r"|内核调试器|Pseudo-Interface)",
    re.I,
)

# Errors that come from permissions / missing driver rather than from the
# filter expression itself. The capture call reports these with dedicated
# error codes, so filter validation lets them pass.
_PERM_OR_DRIVER_PAT = re.compile(
    r"(permission|access is denied|winerror 5|not permitted|administrator|needs? admin"
    r"|npcap|winpcap|wpcap|libpcap|pcap_compile|driver)",
    re.I,
)


def list_interfaces() -> list[dict[str, Any]]:
    """Real network adapters only (filters out Npcap/WFP/QoS pseudo devices)."""
    try:
        from scapy.arch.windows import get_windows_if_list  # type: ignore
        out = []
        seen = set()
        for i in get_windows_if_list():
            name = i.get("name") or ""
            if not name or name in seen or _PSEUDO_PAT.search(name):
                continue
            seen.add(name)
            out.append({"name": name, "description": i.get("description"), "guid": i.get("guid"),
                        "ips": i.get("ips")})
        return out
    except Exception:
        try:
            from scapy.all import get_if_list  # type: ignore
            return [{"name": n} for n in get_if_list()]
        except Exception:
            return []


def validate_filter(bpf: str, iface: str | None = None) -> tuple[bool, str]:
    """Check a BPF filter expression before a live capture starts.

    Returns ``(ok, error)``. An empty filter is always valid. A permission or
    driver problem is treated as "valid" here, because the real capture call
    reports those with dedicated error codes (``needs_admin`` /
    ``driver_unavailable``) and the GUI shows friendlier guidance for them.
    """
    if not bpf or not bpf.strip():
        return True, ""
    try:
        from scapy.all import sniff  # type: ignore
    except Exception:
        return True, ""  # scapy missing -> capture() reports scapy_unavailable
    try:
        # A zero-packet sniff: compile + attach the filter, then stop almost
        # immediately. Any filter syntax error surfaces at socket setup.
        sniff(iface=iface, filter=bpf, count=1, timeout=0.05, store=False)
        return True, ""
    except Exception as exc:  # noqa: BLE001
        msg = str(exc) or type(exc).__name__
        if isinstance(exc, PermissionError) or _PERM_OR_DRIVER_PAT.search(msg):
            return True, ""
        return False, msg


def _classify_error(exc: Exception) -> tuple[str, str]:
    msg = str(exc)
    low = msg.lower()
    if isinstance(exc, PermissionError):
        return "needs_admin", msg
    if "permission" in low or "access is denied" in low or "winerror 5" in low:
        return "needs_admin", msg
    if "npcap" in low or "winpcap" in low or "wpcap" in low or "libpcap" in low:
        return "driver_unavailable", msg
    return "capture_failed", msg


def _sniff_stoppable(AsyncSniffer, *, iface, bpf, count, timeout, stop_event):
    """Run an AsyncSniffer that can be stopped early via ``stop_event``."""
    if stop_event.is_set():
        return [], True
    sniffer = AsyncSniffer(iface=iface, filter=(bpf or None), count=int(count), store=True)
    sniffer.start()
    deadline = _time.monotonic() + max(0.0, float(timeout))
    stopped = False
    stop_error: Exception | None = None
    try:
        while True:
            thread = sniffer.thread
            if stop_event.is_set():
                stopped = True
                break
            if thread is None or not thread.is_alive():
                break  # count reached or sniffer failed
            if _time.monotonic() >= deadline:
                break
            stop_event.wait(0.1)
    finally:
        thread = sniffer.thread
        if thread is not None and thread.is_alive():
            try:
                sniffer.stop()
            except Exception as exc:  # noqa: BLE001
                stop_error = exc  # e.g. "Not running" race, or the sniff exception
        if thread is not None:
            thread.join(timeout=2.0)
    if sniffer.exception is not None:
        raise sniffer.exception
    if stop_error is not None and sniffer.results is None:
        raise stop_error
    return list(sniffer.results or []), stopped


def capture(iface: str | None = None, bpf: str = "", count: int = 1000, timeout: int = 15,
            snaplen: int = 256, out_path: str | None = None,
            stop_event: threading.Event | None = None) -> dict[str, Any]:
    try:
        if stop_event is None:
            from scapy.all import sniff  # type: ignore
        else:
            from scapy.all import AsyncSniffer  # type: ignore
    except Exception as exc:
        return {"ok": False, "error": "scapy_unavailable", "detail": str(exc)}

    if out_path is None:
        from ..config import WORKSPACE
        ts = _dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        out_path = str(WORKSPACE / "netops" / "logs" / "pcap" / f"{ts}.pcapng")
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)

    stopped = False
    try:
        if stop_event is None:
            pkts = sniff(iface=iface, filter=(bpf or None), count=int(count), timeout=int(timeout),
                         store=True)
        else:
            pkts, stopped = _sniff_stoppable(AsyncSniffer, iface=iface, bpf=bpf, count=count,
                                             timeout=timeout, stop_event=stop_event)
    except PermissionError as exc:
        return {"ok": False, "error": "needs_admin", "detail": str(exc), "out": None}
    except Exception as exc:  # noqa: BLE001
        err, msg = _classify_error(exc)
        return {"ok": False, "error": err, "detail": msg, "out": None}

    written = 0
    total_bytes = 0
    try:
        from scapy.utils import PcapNgWriter  # type: ignore
        writer = PcapNgWriter(str(out))
        try:
            for p in pkts:
                writer.write(p)
                written += 1
                total_bytes += len(p)
        finally:
            writer.close()
        fmt = "pcapng"
    except Exception:
        from scapy.utils import wrpcap  # type: ignore
        wrpcap(str(out), pkts)
        written = len(pkts)
        total_bytes = sum(len(p) for p in pkts)
        fmt = "pcap"

    return {"ok": True, "out": str(out), "format": fmt, "packets": written, "bytes": total_bytes,
            "interface": iface, "filter": bpf or None, "timeout_s": timeout, "ts": _now(),
            "mutated": False, "stopped": bool(stopped)}
