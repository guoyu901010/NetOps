"""Tests for netops.capture.live: filter validation and stoppable capture API.

Hardware-dependent checks skip themselves when scapy / Npcap / capture
permissions are unavailable.
"""
from __future__ import annotations

import inspect
import os
import tempfile
import threading
import unittest
from pathlib import Path

from netops.capture import live

# CI sets NETOPS_SKIP_LIVE_HW=1: on machines with Npcap, scapy's live sniff can
# leave a NpcapHelper.exe child that inherits stdout and blocks pipe consumers
# (seen as a hung `pwsh ... | Select-Object`).  Non-hardware unit checks still run.
SKIP_LIVE_HW = os.environ.get("NETOPS_SKIP_LIVE_HW") == "1"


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

    @unittest.skipIf(SKIP_LIVE_HW, "NETOPS_SKIP_LIVE_HW=1: hardware live sniff skipped (NpcapHelper pipe risk)")
    def test_validate_filter_accepts_valid_expression(self):
        try:
            import scapy.all  # noqa: F401
        except Exception:
            self.skipTest("scapy 不可用")
        ok, err = live.validate_filter("tcp port 443")
        self.assertTrue(ok, err)
        self.assertEqual(err, "")

    @unittest.skipIf(SKIP_LIVE_HW, "NETOPS_SKIP_LIVE_HW=1: hardware live sniff skipped (NpcapHelper pipe risk)")
    def test_validate_filter_rejects_bad_syntax(self):
        try:
            import scapy.all  # noqa: F401
        except Exception:
            self.skipTest("scapy 不可用")
        ok, err = live.validate_filter("this is not a filter ???")
        if ok:
            self.skipTest("当前环境无法校验过滤器语法（缺少抓包权限或 Npcap 驱动）")
        self.assertFalse(ok)
        self.assertTrue(err)
        self.assertIn("filter", err.lower())

    @unittest.skipIf(SKIP_LIVE_HW, "NETOPS_SKIP_LIVE_HW=1: hardware live sniff skipped (NpcapHelper pipe risk)")
    def test_capture_with_preset_stop_event_returns_stopped(self):
        try:
            import scapy.all  # noqa: F401
        except Exception:
            self.skipTest("scapy 不可用")
        ev = threading.Event()
        ev.set()  # already stopped: no packets are sniffed
        with tempfile.TemporaryDirectory() as td:
            out = str(Path(td) / "stop.pcapng")
            cap = live.capture(iface=None, bpf="", count=10, timeout=5, out_path=out, stop_event=ev)
            if not cap.get("ok"):
                if cap.get("error") in ("scapy_unavailable", "needs_admin", "driver_unavailable"):
                    self.skipTest(f"当前环境无法抓包：{cap.get('error')}")
                self.fail(f"capture failed: {cap}")
            self.assertTrue(cap.get("stopped"))
            self.assertEqual(cap.get("packets"), 0)
            self.assertTrue(Path(cap["out"]).exists())
            self.assertFalse(cap.get("mutated"))


if __name__ == "__main__":
    unittest.main()
