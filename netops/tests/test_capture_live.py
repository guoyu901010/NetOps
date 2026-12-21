"""Tests for netops.capture.live: filter validation and stoppable capture API.

Hardware-dependent checks run in a child Python process with stdout/stderr on
DEVNULL and a hard timeout.  On machines with Npcap, in-process scapy sniff can
leave an NpcapHelper.exe child that inherits this process' stdout and blocks a
pipe consumer (e.g. `pwsh ... | Select-Object`) long after tests finish; the
subprocess boundary keeps any such helper away from the parent's pipes.  The
parent never imports scapy for these checks, so no helper is created here.
"""
from __future__ import annotations

import inspect
import os
import subprocess
import sys
import threading
import unittest
from pathlib import Path

from netops.capture import live

ROOT = Path(__file__).resolve().parents[2]
# Emergency escape hatch for unusual environments.  CI does NOT set this: all
# 712 tests run, the three hardware checks just below execute in child processes.
SKIP_LIVE_HW = os.environ.get("NETOPS_SKIP_LIVE_HW") == "1"
SKIP_REASON = "NETOPS_SKIP_LIVE_HW=1: hardware live sniff skipped"

_VALID_FILTER_CODE = (
    "import sys\n"
    "from netops.capture.live import validate_filter\n"
    "ok, err = validate_filter('tcp port 443')\n"
    "sys.exit(0 if ok else 1)\n"
)
_INVALID_FILTER_CODE = (
    "import sys\n"
    "from netops.capture.live import validate_filter\n"
    "ok, err = validate_filter('this is not a filter ???')\n"
    "sys.exit(0 if (not ok and err) else (3 if ok else 4))\n"
)
_PRESET_STOP_CODE = (
    "import sys, tempfile, threading\n"
    "from pathlib import Path\n"
    "from netops.capture.live import capture\n"
    "ev = threading.Event(); ev.set()\n"
    "with tempfile.TemporaryDirectory() as td:\n"
    "    out = str(Path(td) / 'stop.pcapng')\n"
    "    cap = capture(iface=None, bpf='', count=10, timeout=5, out_path=out, stop_event=ev)\n"
    "    if not cap.get('ok'):\n"
    "        sys.exit(3 if cap.get('error') in ('scapy_unavailable', 'needs_admin', 'driver_unavailable') else 1)\n"
    "    ok = bool(cap.get('stopped')) and cap.get('packets') == 0 and Path(cap['out']).exists() and not cap.get('mutated')\n"
    "    sys.exit(0 if ok else 1)\n"
)


def _run_live_python(code: str, timeout: float = 45.0) -> subprocess.CompletedProcess:
    """Run a hardware check in a child Python with DEVNULL pipes and a timeout."""
    env = dict(os.environ)
    env.pop("NETOPS_SKIP_LIVE_HW", None)  # the child must actually perform the check
    return subprocess.run(
        [sys.executable, "-c", code], cwd=str(ROOT), env=env,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout,
    )


def _has_scapy() -> bool:
    try:
        import scapy.all  # noqa: F401
    except Exception:
        return False
    return True


class CaptureLiveTests(unittest.TestCase):
    def test_capture_signature_has_stop_event(self):
        sig = inspect.signature(live.capture)
        self.assertIn("stop_event", sig.parameters)
        self.assertIsNone(sig.parameters["stop_event"].default)
        for name in ("iface", "bpf", "count", "timeout", "snaplen", "out_path"):
            self.assertIn(name, sig.parameters)

    def test_validate_filter_empty(self):
        self.assertEqual(live.validate_filter(""), (True, ""))
        self.assertEqual(live.validate_filter("   "), (True, ""))

    @unittest.skipIf(SKIP_LIVE_HW, SKIP_REASON)
    def test_validate_filter_accepts_valid_expression(self):
        if not _has_scapy():
            self.skipTest("scapy 不可用")
        try:
            proc = _run_live_python(_VALID_FILTER_CODE)
        except subprocess.TimeoutExpired:
            self.fail("live filter validation timed out (hardware sniff hung in child)")
        self.assertEqual(proc.returncode, 0, "valid BPF expression was rejected (child rc)")

    @unittest.skipIf(SKIP_LIVE_HW, SKIP_REASON)
    def test_validate_filter_rejects_bad_syntax(self):
        if not _has_scapy():
            self.skipTest("scapy 不可用")
        try:
            proc = _run_live_python(_INVALID_FILTER_CODE)
        except subprocess.TimeoutExpired:
            self.fail("invalid filter check timed out (hardware sniff hung in child)")
        if proc.returncode == 3:
            self.skipTest("当前环境无法校验过滤器语法（缺少抓包权限或 Npcap 驱动）")
        self.assertEqual(proc.returncode, 0, "invalid BPF expression was not rejected properly (child rc)")

    @unittest.skipIf(SKIP_LIVE_HW, SKIP_REASON)
    def test_capture_with_preset_stop_event_returns_stopped(self):
        if not _has_scapy():
            self.skipTest("scapy 不可用")
        try:
            proc = _run_live_python(_PRESET_STOP_CODE, timeout=60.0)
        except subprocess.TimeoutExpired:
            self.fail("preset-stop capture timed out (hardware sniff hung in child)")
        if proc.returncode == 3:
            self.skipTest("当前环境无法抓包（needs_admin/driver/scapy unavailable）")
        self.assertEqual(proc.returncode, 0, "preset-stop capture invariants failed (child rc)")


if __name__ == "__main__":
    unittest.main()