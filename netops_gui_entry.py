"""Entry point for the packaged NetOps desktop app (PyInstaller).

Usage:
  NetOps.exe                 launch GUI
  NetOps.exe --selftest [out.json]   headless self-check (writes JSON report)
"""
from __future__ import annotations

import json
import sys
import tempfile
import traceback
from pathlib import Path


def _report_path() -> Path:
    if "--selftest" in sys.argv:
        i = sys.argv.index("--selftest")
        if i + 1 < len(sys.argv) and not sys.argv[i + 1].startswith("-"):
            return Path(sys.argv[i + 1])
    return Path(sys.executable).resolve().parent / "selftest-report.json"


def _trace(tag: str) -> None:
    try:
        p = Path(sys.executable).resolve().parent / "selftest-trace.txt"
        with p.open("a", encoding="utf-8") as f:
            f.write(tag + "\n")
    except Exception:
        pass


def _selftest() -> int:
    report: dict = {"ok": False, "checks": {}, "errors": []}
    _trace("start")
    try:
        from netops.config import PACKAGE_DIR, WORKSPACE, load_config, resolve_path
        cfg = load_config()
        report["workspace"] = str(WORKSPACE)
        report["package_dir"] = str(PACKAGE_DIR)
        report["python"] = sys.version
        _trace("config")

        import tkinter  # noqa: F401
        _trace("tkinter")
        import scapy.all  # noqa: F401
        _trace("scapy")
        report["checks"]["imports"] = True

        # Item 5 modules: make sure PyInstaller bundled online batch/SNMP/trend.
        try:
            from netops.collect import online_batch as _online_batch  # noqa: F401
            from netops.collect import snmp as _snmp  # noqa: F401
            from netops.trend import build_trend as _build_trend, trend_summary_text as _trend_text
            from netops import delivery as _delivery
            from netops.gui import onboarding as _onboarding
            from netops.gui import tray as _tray
            _tr = _build_trend(Path(tempfile.gettempdir()) / "netops-selftest-no-such-logs", days=3)
            _np = _delivery.detect_npcap()
            report["checks"]["ops_modules"] = (
                _tr.get("schema") == "netops.trend.v1" and len(_tr.get("per_day") or []) == 3
                and "暂无巡检记录" in _trend_text(_tr)
                and isinstance(_np, dict) and "installed" in _np
                and hasattr(_onboarding, "OnboardingWizard") and hasattr(_tray, "tray_supported")
            )
            report["npcap"] = {"installed": _np.get("installed"), "version": _np.get("version")}
            report["tray_supported"] = bool(_tray.tray_supported())
            _trace("ops_modules")
        except Exception as exc:  # noqa: BLE001
            report["checks"]["ops_modules"] = False
            report["errors"].append(f"ops_modules: {exc}")
        from netops.decide import table as table_mod
        table, err = table_mod.load_table(resolve_path(cfg["paths"]["action_codes"]))
        report["checks"]["action_table"] = table is not None and err is None
        report["action_table_error"] = err
        _trace("table")

        from netops.device import registry
        parsed = registry.parse_config(
            "version 15.2\nhostname T\ninterface GigabitEthernet0/0\n"
            " ip address 10.0.0.1 255.255.255.0\n!\nip route 0.0.0.0 0.0.0.0 10.0.0.2\n"
        )
        report["checks"]["device_parse"] = parsed.get("device") == "T" and parsed.get("vendor") == "cisco_ios"
        _trace("device")

        from scapy.all import Ether, IP, Raw, UDP, wrpcap
        from netops.pcap.analyzer import analyze_pcap
        import shutil
        tmpdir = Path(tempfile.mkdtemp(prefix="netops-selftest-"))
        try:
            tmp = tmpdir / "t.pcap"
            pkts = [Ether() / IP(src="1.1.1.1", dst="2.2.2.2") / UDP(sport=1, dport=2) / Raw(b"x") for _ in range(12)]
            for i, p in enumerate(pkts):
                p.time = 1700000000.0 + i * 0.01
            wrpcap(str(tmp), pkts)
            ev = analyze_pcap(tmp)
            report["checks"]["pcap_analyze"] = ev["meta"]["packets"] == 12
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)
        _trace("pcap")

        from netops.collect import endpoint as ep
        evp = ep.collect(cfg)
        report["checks"]["endpoint_collect"] = evp.get("schema") == "netops.evidence.v2" and not (evp.get("errors") or [])
        report["endpoint_errors"] = evp.get("errors")
        _trace("endpoint")

        try:
            from netops.capture.live import list_interfaces
            report["interfaces"] = [i["name"] for i in list_interfaces()]
            report["checks"]["capture_import"] = True
        except Exception as exc:  # noqa: BLE001
            report["checks"]["capture_import"] = False
            report["errors"].append(f"capture: {exc}")
        _trace("capture")

        from netops.decide.engine import decide
        d = decide(evp, table_path=resolve_path(cfg["paths"]["action_codes"]))
        report["checks"]["decide"] = bool(d.get("diagnosis")) and "advice" in d and d.get("requires_approval") is True
        report["decision_sample"] = {"diagnosis": d.get("diagnosis"), "action": d.get("action")}
        _trace("decide")

        report["ok"] = all(bool(v) for v in report["checks"].values())
    except Exception:  # noqa: BLE001
        report["errors"].append(traceback.format_exc())
        _trace("exception")
    _trace("writing-report")
    out = _report_path()
    try:
        out.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        _trace("report-written")
    except Exception as exc:  # noqa: BLE001
        _trace("report-write-failed: " + repr(exc))
    return 0 if report.get("ok") else 1


def main() -> int:
    if "--selftest" in sys.argv:
        return _selftest()
    try:
        from netops.gui.app import main as gui_main
        gui_main()
        return 0
    except Exception:  # noqa: BLE001
        try:
            log = Path(sys.executable).resolve().parent / "netops-crash.log"
            with log.open("a", encoding="utf-8") as f:
                f.write(traceback.format_exc() + "\n")
        except Exception:
            pass
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
