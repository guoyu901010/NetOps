"""Configuration loading for NetOps.

Resolution of the package root: ``netops`` lives directly under the workspace
root, so ``PACKAGE_DIR.parent`` is the workspace root.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

if getattr(sys, "frozen", False):
    # PyInstaller bundle: resources live in _MEIPASS, user files/logs next to the exe
    _MEIPASS = Path(getattr(sys, "_MEIPASS", str(Path(sys.executable).parent)))
    PACKAGE_DIR = _MEIPASS / "netops"
    WORKSPACE = Path(sys.executable).resolve().parent
else:
    PACKAGE_DIR = Path(__file__).resolve().parent
    WORKSPACE = PACKAGE_DIR.parent

DEFAULTS = {
    "probe": {
        "dns_domains": ["www.baidu.com", "example.com", "github.com", "www.zhihu.com"],
        "tcp_targets": [
            {"host": "223.5.5.5", "port": 443},
            {"host": "www.baidu.com", "port": 443},
        ],
        "https_urls": ["https://www.baidu.com"],
        "gateway_timeout_ms": 1000,
        "step_timeout_s": 10,
    },
    "proxy": {"local_ports": [7890]},
    "device": {"ssh_timeout_s": 12, "ssh_known_hosts": "netops/known_hosts",
               "ssh_host_key_checking": "accept-new"},
    "capture": {"iface": None, "filter": "", "count": 1000, "timeout": 15, "snaplen": 256},
    "pcap": {"dns_slow_ms": 500, "tcp_slow_ms": 1000, "raw_auto_min_bytes": 524288},
    "paths": {
        "action_codes": "netops/action_codes.json",
        "inventory": "netops/inventory.json",
        "logs_dir": "netops/logs",
    },
}


def _merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


def load_config(path: str | Path | None = None) -> dict:
    if path:
        cfg_file = Path(path)
    else:
        candidates = [WORKSPACE / "netops" / "config.json", PACKAGE_DIR / "config.json"]
        cfg_file = next((c for c in candidates if c.exists()), candidates[-1])
    data = {}
    if cfg_file.exists():
        try:
            data = json.loads(cfg_file.read_text(encoding="utf-8"))
        except Exception as exc:  # malformed config -> defaults, report in errors
            data = {"_load_error": f"{cfg_file}: {exc}"}
    return _merge(DEFAULTS, data)


def resolve_path(rel: str | Path) -> Path:
    p = Path(rel)
    return p if p.is_absolute() else (WORKSPACE / p)
