"""Endpoint collector: runs the read-only PowerShell probe and returns evidence.v2."""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

from ..config import PACKAGE_DIR, load_config

SCRIPT = PACKAGE_DIR / "scripts" / "collect_endpoint.ps1"


class CollectError(RuntimeError):
    pass


def _pwsh() -> str:
    for name in ("pwsh", "powershell"):
        exe = shutil.which(name)
        if exe:
            return exe
    for cand in (r"C:\Program Files\PowerShell\7\pwsh.exe",
                 r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"):
        if Path(cand).exists():
            return cand
    raise CollectError("neither pwsh nor powershell found")


def _parse_last_json(text: str) -> dict:
    for line in reversed([ln.strip() for ln in text.splitlines() if ln.strip()]):
        if line.startswith("{") and line.endswith("}"):
            try:
                return json.loads(line)
            except json.JSONDecodeError:
                continue
    raise CollectError(f"no JSON object found in collector output: {text[:500]!r}")


def collect(cfg: dict | None = None, timeout: int = 120) -> dict:
    cfg = cfg or load_config()
    probe = cfg.get("probe", {})
    params = {
        "dns_domains": probe.get("dns_domains", []),
        "tcp_targets": probe.get("tcp_targets", []),
        "https_urls": probe.get("https_urls", []),
        "local_ports": cfg.get("proxy", {}).get("local_ports", []),
        "step_timeout_s": probe.get("step_timeout_s", 10),
    }
    cmd = [
        _pwsh(),
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(SCRIPT),
        "-ParamsJson",
        json.dumps(params, ensure_ascii=False),
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise CollectError(f"endpoint collector timed out after {timeout}s") from exc
    out = (proc.stdout or "").strip()
    if proc.returncode != 0 and not out:
        raise CollectError(f"endpoint collector failed (rc={proc.returncode}): {proc.stderr[:500]}")
    try:
        data = _parse_last_json(out)
    except CollectError:
        if proc.stderr:
            raise CollectError(f"endpoint collector produced no JSON; stderr: {proc.stderr[:500]}")
        raise
    return data
