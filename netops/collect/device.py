"""Device collector: offline config parsing and optional read-only SSH pull."""
from __future__ import annotations

import datetime as _dt
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from ..bundle import redact_secrets, redact_text
from ..config import load_config, resolve_path
from ..device import registry

ONLINE_COMMANDS = list(registry.commands_for("huawei_vrp"))

# ANSI escape sequences (CSI like \x1b[42D, OSC, and 2-byte escapes)
_ANSI_RE = re.compile(
    r"\x1b(?:\[[0-9;?]*[A-Za-z]|\][^\x07]*(?:\x07|\x1b\\)|[@-Z\\-_])"
)
# Interactive pager artifacts, e.g. "  ---- More ----"
_MORE_RE = re.compile(r"-{2,}\s*More\s*-{2,}", re.I)

# Lines that typically start a device configuration section (fallback split).
# Case-sensitive on purpose: "interface x" is config, "Interface ..." is a brief header.
_CONFIG_START_RE = re.compile(
    r"^(?:sysname\b|hostname\b|version\s+\S|set\s+system\b|set\s+interfaces\b|!|#|"
    r"interface\s+\S|vlan\s+\d)"
)


def _now() -> str:
    return _dt.datetime.now().astimezone().isoformat(timespec="seconds")


def _read_text(path: Path) -> str:
    raw = path.read_bytes()
    for enc in ("utf-8-sig", "utf-8", "gb18030"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def _evidence(*, parsed: dict[str, Any], mode: str, source: str, brief: list | None = None,
              commands: list[str] | None = None, errors: list | None = None,
              security: dict | None = None) -> dict[str, Any]:
    return {
        "schema": "netops.device-evidence.v1",
        "meta": {
            "device": parsed.get("device"),
            "version": parsed.get("version"),
            "vendor": parsed.get("vendor"),
            "vendor_label": registry.VENDOR_LABELS.get(parsed.get("vendor") or "", parsed.get("vendor")),
            "source": source,
            "mode": mode,
            "ts": _now(),
            "mutated": False,
            "commands": commands or [],
        },
        "vlans": parsed.get("vlans", []),
        "vlan_details": parsed.get("vlan_details", {}),
        "interfaces": parsed.get("interfaces", {}),
        "interface_brief": brief or [],
        "stp": parsed.get("stp", {"mode": None, "disabled_ports": []}),
        "routing": parsed.get("routing", {"default_routes": [], "static_routes": [],
                                          "dynamic_protocols": [], "has_default_route": False}),
        "security": security if isinstance(security, dict) else {},
        "errors": errors or [],
    }


def _parse_security(text: str) -> dict[str, Any]:
    """Best-effort security/compliance extraction (never aborts collection).

    SNMP community / SNMPv3 auth-priv secrets are replaced with ``<REDACTED>``
    before the lines enter the evidence: the raw config text is never stored
    in evidence, so the diagnosis package itself must not persist them either.
    """
    try:
        from ..device.compliance import parse_security
        result = parse_security(text)
        return redact_secrets(result) if isinstance(result, dict) else {}
    except Exception:
        return {}


def collect_from_file(path: str | Path, intent_file: str | Path | None = None,
                      intent_files: Any = None) -> dict[str, Any]:
    """Parse an offline device config file.

    Baseline / drift inputs:
    * ``intent_file`` — a single baseline file (legacy behaviour), or a directory
      of candidate baselines (auto-selected by device name via
      :mod:`netops.device.baselines`).
    * ``intent_files`` — iterable of baseline files/directories; the best match
      for this device is selected automatically (device name → same vendor →
      sole candidate). The chosen baseline text is attached as ``ev["intent"]``
      with ``auto=True`` / ``matched_by`` info; resolution failures are recorded
      in ``ev["errors"]`` instead of aborting collection.
    """
    p = Path(path)
    text = _read_text(p)
    parsed = registry.parse_config(text, source=f"file:{p}")
    errors: list[dict[str, Any]] = []
    intent: dict[str, Any] | None = None
    candidates: Any = None
    if intent_files is not None:
        candidates = intent_files
    elif intent_file is not None and Path(intent_file).is_dir():
        candidates = [intent_file]

    if candidates is not None:
        try:
            from ..device.baselines import select_baseline
            chosen, info = select_baseline(text, candidates)
        except Exception as exc:  # defensive: baseline discovery must never abort collection
            chosen, info = None, {"reason": f"基线自动选择失败: {type(exc).__name__}: {exc}"}
        if isinstance(chosen, dict) and chosen.get("text"):
            intent = {
                "config": redact_text(chosen.get("text") or ""),
                "source": f"file:{chosen.get('path')}",
                "auto": True,
                "matched_by": info.get("matched_by"),
                "candidates": list(info.get("paths") or []),
                "device": chosen.get("device"),
            }
        else:
            errors.append({"section": "intent",
                           "error": str(info.get("reason") or "未匹配到规划基线")})
    elif intent_file:
        ip = Path(intent_file)
        try:
            intent = {"config": redact_text(_read_text(ip)), "source": f"file:{ip}"}
        except Exception as exc:  # unreadable baseline must not abort collection
            errors.append({"section": "intent",
                           "error": f"基线配置读取失败: {type(exc).__name__}: {exc}"})

    ev = _evidence(parsed=parsed, mode="offline", source=f"file:{p}", errors=errors,
                   security=_parse_security(text))
    if intent is not None:
        ev["intent"] = intent
    return ev


def _ssh_exe() -> str | None:
    return shutil.which("ssh") or (
        r"C:\Windows\System32\OpenSSH\ssh.exe"
        if Path(r"C:\Windows\System32\OpenSSH\ssh.exe").exists()
        else None
    )


# ---------------------------- SSH host-key verification ----------------------------

#: Default persistent known_hosts location, relative to the workspace root.
DEFAULT_KNOWN_HOSTS = "netops/known_hosts"
#: Default host-key policy: trust on first use, then reject changed keys.
DEFAULT_HOST_KEY_CHECKING = "accept-new"

_HOST_KEY_MODE_MAP = {
    "accept-new": "accept-new",
    "accept_new": "accept-new",
    "acceptnew": "accept-new",
    "strict": "yes",
    "yes": "yes",
    "true": "yes",
    "off": "no",
    "no": "no",
    "false": "no",
    "insecure": "no",
    "disabled": "no",
}


def _host_key_mode(raw: Any) -> str:
    """Normalise ``ssh_host_key_checking`` to an OpenSSH StrictHostKeyChecking value.

    Accepts ``accept-new`` (default), ``strict``/``yes``, and ``off``/``no``.
    Unknown values fall back to the safe default ``accept-new``.
    """
    text = str(raw or "").strip().lower()
    return _HOST_KEY_MODE_MAP.get(text, "accept-new")


def _host_key_settings(cfg: dict[str, Any] | None,
                       device_conf: dict[str, Any] | None = None) -> tuple[str, Path]:
    """Return ``(StrictHostKeyChecking, known_hosts_path)`` for an SSH collection.

    Resolution order: per-device inventory fields -> ``cfg["device"]`` ->
    top-level ``cfg`` -> defaults (``accept-new`` + ``WORKSPACE/netops/known_hosts``).
    Relative paths resolve against the workspace root; ``~`` expands to the
    user profile (e.g. ``~/.ssh/known_hosts``).
    """
    cfg = cfg if isinstance(cfg, dict) else {}
    device_conf = device_conf if isinstance(device_conf, dict) else {}
    dev_cfg = cfg.get("device") if isinstance(cfg.get("device"), dict) else {}

    def pick(key: str, default: Any = None) -> Any:
        for source in (device_conf, dev_cfg, cfg):
            if isinstance(source, dict) and source.get(key) not in (None, ""):
                return source.get(key)
        return default

    mode = _host_key_mode(pick("ssh_host_key_checking", DEFAULT_HOST_KEY_CHECKING))
    raw_path = pick("ssh_known_hosts", DEFAULT_KNOWN_HOSTS)
    text = str(raw_path or DEFAULT_KNOWN_HOSTS).strip() or DEFAULT_KNOWN_HOSTS
    path = Path(text).expanduser()
    if not path.is_absolute():
        path = resolve_path(path)
    return mode, path


def _ssh_known_hosts_arg(path: Path) -> str:
    """Quote a known_hosts path for ``-o UserKnownHostsFile=...``."""
    text = str(path).replace("\\", "/").replace("%", "%%")
    if any(ch.isspace() for ch in text) or '"' in text:
        text = '"' + text.replace('"', '\\"') + '"'
    return text


def _prepare_known_hosts(path: Path) -> None:
    """Create the parent directory so ``accept-new`` can persist new host keys."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass


def _ssh_base_args(ssh: str, device_conf: dict[str, Any], timeout: int,
                   cfg: dict[str, Any] | None = None) -> list[str]:
    host = device_conf.get("host")
    user = device_conf.get("user")
    try:
        port = int(device_conf.get("port", 22))
    except (TypeError, ValueError):
        port = 22
    checking, known_hosts = _host_key_settings(cfg, device_conf)
    _prepare_known_hosts(known_hosts)
    args = [
        ssh, "-T",
        "-o", "BatchMode=yes",
        "-o", f"ConnectTimeout={timeout}",
        "-o", f"StrictHostKeyChecking={checking}",
        "-o", f"UserKnownHostsFile={_ssh_known_hosts_arg(known_hosts)}",
        "-o", "LogLevel=ERROR",
        "-p", str(port),
    ]
    if device_conf.get("key"):
        args += ["-i", str(device_conf["key"])]
    args += [f"{user}@{host}"]
    return args


# ---------------------------- output cleaning / section splitting ----------------------------

def _clean_output(text: str) -> str:
    """Strip ANSI escapes, pager artifacts and backspace/CR noise from SSH output."""
    if not text:
        return ""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = _ANSI_RE.sub("", text)
    text = text.replace("\x07", "")
    # Backspace sequences: drop the backspaced character as well
    while "\x08" in text:
        new = re.sub(r"[^\n]\x08", "", text).replace("\x08", "")
        if new == text:
            break
        text = new
    out_lines: list[str] = []
    for ln in text.split("\n"):
        had_more = bool(_MORE_RE.search(ln))
        ln = _MORE_RE.sub("", ln).rstrip()
        if had_more and not ln.strip():
            continue
        out_lines.append(ln)
    return "\n".join(out_lines)


def _split_by_markers(text: str, cmds: list[str]) -> dict[str, str]:
    """Split combined output at command-echo lines (e.g. ``<SW>display version``)."""
    lines = text.split("\n")
    marks: list[tuple[int, str]] = []
    seen: set[str] = set()
    for idx, ln in enumerate(lines):
        s = ln.strip()
        if not s:
            continue
        for cmd in cmds:
            if cmd in seen:
                continue
            if s.endswith(cmd):
                marks.append((idx, cmd))
                seen.add(cmd)
                break
    if not marks:
        return {}
    marks.sort(key=lambda m: m[0])
    out: dict[str, str] = {}
    for pos, (idx, cmd) in enumerate(marks):
        end = marks[pos + 1][0] if pos + 1 < len(marks) else len(lines)
        out[cmd] = "\n".join(lines[idx + 1:end]).strip("\n")
    return out


def _fallback_sections(text: str, cmds: list[str]) -> dict[str, str]:
    """Best-effort split when the device did not echo the commands."""
    version_cmd, brief_cmd, config_cmd = cmds
    lines = text.split("\n")
    out: dict[str, str] = {}
    cfg_start = None
    for idx, ln in enumerate(lines):
        if _CONFIG_START_RE.match(ln.strip()):
            cfg_start = idx
            break
    if cfg_start is None:
        if text.strip():
            out[config_cmd] = text.strip("\n")
        return out
    prefix_lines = lines[:cfg_start]
    out[config_cmd] = "\n".join(lines[cfg_start:]).strip("\n")
    for idx, ln in enumerate(prefix_lines):
        if re.search(r"(version|vrp|comware|junos|ios|zxros|software)", ln, re.I):
            out[version_cmd] = "\n".join(prefix_lines[idx:]).strip("\n")
            break
    for idx, ln in enumerate(prefix_lines):
        if re.match(r"^\s*Interface\b", ln):
            out[brief_cmd] = "\n".join(prefix_lines[idx:]).strip("\n")
            break
    return out


def _extract_sections(text: str, cmds: list[str]) -> dict[str, str]:
    """Extract version/brief/config sections from a combined SSH session output."""
    version_cmd, brief_cmd, config_cmd = cmds
    try:
        sections = _split_by_markers(text, cmds)
        if not sections.get(config_cmd, "").strip():
            fb = _fallback_sections(text, cmds)
            for k, v in fb.items():
                if not sections.get(k, "").strip():
                    sections[k] = v
        return sections
    except Exception:
        return {config_cmd: text} if text else {}


def _run_per_command(ssh: str, device_conf: dict[str, Any], timeout: int,
                     cmds: list[str], errors: list[dict[str, Any]],
                     outputs: dict[str, str], cfg: dict[str, Any] | None = None) -> None:
    """Legacy fallback: one short-lived SSH session per command."""
    for cmd in cmds:
        args = _ssh_base_args(ssh, device_conf, timeout, cfg) + [cmd]
        try:
            proc = subprocess.run(
                args, capture_output=True, text=True, encoding="utf-8",
                errors="replace", timeout=timeout + 8, stdin=subprocess.DEVNULL,
            )
        except subprocess.TimeoutExpired:
            errors.append({"section": "ssh", "command": cmd, "error": f"timeout after {timeout + 8}s"})
            continue
        except Exception as exc:
            errors.append({"section": "ssh", "command": cmd,
                           "error": f"{type(exc).__name__}: {exc}"})
            continue
        if proc.returncode != 0:
            errors.append({
                "section": "ssh", "command": cmd,
                "error": (proc.stderr or proc.stdout or "").strip()[:300] or f"rc={proc.returncode}",
            })
            continue
        outputs[cmd] = _clean_output(proc.stdout or "")


def collect_online(device_conf: dict[str, Any], cfg: dict | None = None) -> dict[str, Any]:
    """Pull read-only ``display``/``show`` output over SSH (system OpenSSH, BatchMode).

    Never executes configuration commands. Each SSH exec is a separate session,
    so the pager-disable command and all read-only commands are first sent in
    ONE SSH session via stdin (otherwise long configs get truncated by
    ``---- More ----``). If that combined attempt fails, fall back to one
    short-lived session per command.
    """
    cfg = cfg or load_config()
    try:
        timeout = int(cfg.get("device", {}).get("ssh_timeout_s", 12))
    except (TypeError, ValueError):
        timeout = 12
    errors: list[dict[str, Any]] = []
    outputs: dict[str, str] = {}
    vendor_hint = device_conf.get("vendor") or "huawei_vrp"
    version_cmd, brief_cmd, config_cmd = registry.commands_for(vendor_hint)
    cmds = [version_cmd, brief_cmd, config_cmd]
    pager_cmd = registry.pager_command_for(vendor_hint)
    ssh = _ssh_exe()
    if not ssh:
        errors.append({"section": "ssh", "error": "ssh client not found"})
    else:
        host = device_conf.get("host")
        user = device_conf.get("user")
        if not host or not user:
            errors.append({"section": "ssh", "error": "inventory entry needs host and user"})
        else:
            combined_ok = False
            combined_error: dict[str, Any] | None = None
            combined_stdin = "\n".join([pager_cmd, version_cmd, brief_cmd, config_cmd, "quit"]) + "\n"
            try:
                proc = subprocess.run(
                    _ssh_base_args(ssh, device_conf, timeout, cfg),
                    capture_output=True, text=True, encoding="utf-8",
                    errors="replace", timeout=timeout + 8, input=combined_stdin,
                )
                raw = proc.stdout or ""
                if proc.returncode == 0 and raw.strip():
                    cleaned = _clean_output(raw)
                    sections = _extract_sections(cleaned, cmds)
                    for cmd in cmds:
                        body = sections.get(cmd, "")
                        if body.strip():
                            outputs[cmd] = body
                        else:
                            errors.append({"section": "parse", "command": cmd,
                                           "error": "combined 会话输出中未解析到该命令"})
                    combined_ok = bool(outputs)
                    if not combined_ok:
                        combined_error = {"section": "ssh", "command": "combined",
                                          "error": "combined output parsed empty"}
                else:
                    detail = ((proc.stderr or proc.stdout or "").strip()[:300]
                              or f"rc={proc.returncode}")
                    combined_error = {"section": "ssh", "command": "combined", "error": detail}
            except subprocess.TimeoutExpired:
                combined_error = {"section": "ssh", "command": "combined",
                                  "error": f"timeout after {timeout + 8}s"}
            except Exception as exc:
                combined_error = {"section": "ssh", "command": "combined",
                                  "error": f"{type(exc).__name__}: {exc}"}

            if not combined_ok:
                # Fall back to the old per-command sessions
                outputs.clear()
                errors = [e for e in errors if e.get("section") != "parse"]
                fallback_errors: list[dict[str, Any]] = []
                _run_per_command(ssh, device_conf, timeout, cmds, fallback_errors, outputs, cfg)
                if fallback_errors:
                    if combined_error:
                        errors.append(combined_error)
                    errors.extend(fallback_errors)
                elif combined_error and not outputs:
                    errors.append(combined_error)

    config_text = outputs.get(config_cmd, "")
    parsed: dict[str, Any] = {"device": device_conf.get("name"), "version": None, "vlans": [],
                              "vlan_details": {}, "interfaces": {},
                              "stp": {"mode": None, "disabled_ports": []},
                              "routing": {"default_routes": [], "static_routes": [],
                                          "dynamic_protocols": [], "has_default_route": False}}
    if config_text:
        try:
            parsed = registry.parse_config(config_text, source=f"ssh:{device_conf.get('host')}")
            if device_conf.get("name"):
                parsed["device"] = device_conf["name"]
        except Exception as exc:
            errors.append({"section": "parse",
                           "error": f"配置解析失败 {type(exc).__name__}: {exc}"})
    if version_cmd in outputs and not parsed.get("version"):
        try:
            vtext = outputs[version_cmd]
            if vendor_hint == "huawei_vrp":
                from ..device import huawei_vrp
                parsed["version"] = huawei_vrp.parse_version(vtext).get("version")
            else:
                m = re.search(r"\bVersion\s+([^\s,]+)", vtext)
                if m:
                    parsed["version"] = m.group(1)
        except Exception as exc:
            errors.append({"section": "parse",
                           "error": f"版本解析失败 {type(exc).__name__}: {exc}"})

    vendor = parsed.get("vendor") or vendor_hint
    brief: list[dict[str, Any]] = []
    try:
        brief = registry.parse_brief(outputs.get(brief_cmd, ""), vendor)
    except Exception as exc:
        errors.append({"section": "parse",
                       "error": f"接口摘要解析失败 {type(exc).__name__}: {exc}"})
    return _evidence(
        parsed=parsed, mode="online",
        source=f"ssh:{device_conf.get('user')}@{device_conf.get('host')}:{device_conf.get('port', 22)}",
        brief=brief, commands=cmds, errors=errors,
        security=_parse_security(config_text) if config_text else {},
    )
