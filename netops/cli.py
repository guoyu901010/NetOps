"""NetOps CLI: collect / capture / analyze-pcap / decide / run.

All commands are read-only with respect to system configuration.
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import threading
import time
from pathlib import Path
from typing import Any

from . import __version__
from .audit import append_audit, new_incident_id, now_iso, write_incident
from .config import PACKAGE_DIR, load_config, resolve_path


# Glyphs that legacy Windows code pages (GBK/cp936) cannot encode; map them to
# visually equivalent characters that the code page does support before the
# final errors="replace" pass, so doctor checks read "√ 正常" instead of "? 正常".
_CONSOLE_GLYPH_FALLBACK = {"✓": "√", "✔": "√", "✗": "×", "✘": "×"}


def _print_json(obj: Any) -> None:
    text = json.dumps(obj, ensure_ascii=False, indent=2)
    try:
        print(text)
    except UnicodeEncodeError:
        # Legacy Windows console code pages (e.g. GBK) cannot encode every
        # glyph (e.g. the ✓ in delivery checks): degrade just those characters
        # instead of crashing the command.  Files / --out stay full UTF-8.
        enc = getattr(sys.stdout, "encoding", None) or "utf-8"
        safe_text = text
        for bad, good in _CONSOLE_GLYPH_FALLBACK.items():
            safe_text = safe_text.replace(bad, good)
        print(safe_text.encode(enc, errors="replace").decode(enc, errors="replace"))


def _load_json_file(path: str) -> Any:
    if path == "-":
        return json.load(sys.stdin)
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _table_path(args, cfg) -> Path:
    p = getattr(args, "action_table", None)
    return Path(p) if p else resolve_path(cfg["paths"]["action_codes"])


# ---------------------------- subcommands ----------------------------

def _positive_int_arg(value: str) -> int:
    """argparse type: a positive integer (1-based indexes, counts, ...)."""
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError(f"必须是正整数：{value!r}") from None
    if number < 1:
        raise argparse.ArgumentTypeError(f"必须是正整数（从 1 开始）：{value!r}")
    return number


def _select_inventory_device(devices: list[dict[str, Any]], *,
                             index: int | None = None,
                             name: str | None = None) -> dict[str, Any]:
    """Pick one normalized inventory device (default: the first).

    ``index`` is 1-based; ``name`` matches a device ``name`` exactly, or its
    ``host``. Raises a clear Chinese ``ValueError`` when nothing matches.
    """
    if index is not None and name is not None:
        raise ValueError("--device-index 与 --device-name 不能同时指定")
    if not devices:
        raise ValueError("设备清单为空：没有任何设备")
    if name is not None:
        wanted = str(name)
        matches = [
            dev for dev in devices
            if str(dev.get("name") or "") == wanted or str(dev.get("host") or "") == wanted
        ]
        if not matches:
            available = "、".join(
                str(dev.get("name") or dev.get("host") or "?") for dev in devices[:10]
            )
            raise ValueError(
                f"未找到设备：{wanted}（--device-name 按 name 精确匹配或 host 匹配；可用设备：{available}）"
            )
        return matches[0]
    if index is not None:
        try:
            position = int(index)
        except (TypeError, ValueError):
            raise ValueError(f"--device-index 必须是正整数：{index!r}") from None
        if position < 1 or position > len(devices):
            raise ValueError(
                f"--device-index 超出范围：{position}（共 {len(devices)} 台设备，序号从 1 开始）"
            )
        return devices[position - 1]
    return devices[0]


_SNMP_OVERRIDE_ATTRS = (
    ("snmp_version", "snmp_version"), ("snmp_port", "snmp_port"),
    ("snmp_timeout", "snmp_timeout"), ("snmp_retries", "snmp_retries"),
    ("snmp_bulk_size", "snmp_bulk_size"),
    ("snmp_v3_user", "snmp_v3_user"),
    ("snmp_v3_auth_protocol", "snmp_v3_auth_protocol"),
    ("snmp_v3_auth_password", "snmp_v3_auth_password"),
    ("snmp_v3_priv_protocol", "snmp_v3_priv_protocol"),
    ("snmp_v3_priv_password", "snmp_v3_priv_password"),
    ("snmp_v3_context", "snmp_v3_context"),
)


def _snmp_overrides(args) -> dict[str, Any]:
    """Explicit SNMP flags for this invocation (None-valued flags are omitted)."""
    out: dict[str, Any] = {}
    for attr, key in _SNMP_OVERRIDE_ATTRS:
        value = getattr(args, attr, None)
        if value is not None:
            out[key] = value
    return out


def _add_snmp_option_args(p) -> None:
    """Add SNMP override flags shared by ``collect`` and ``online-batch``."""
    p.add_argument("--snmp-version", default=None, metavar="VER",
                   help="override SNMP version for this run: 1, 2c or 3 (default: inventory/config value)")
    p.add_argument("--snmp-port", type=int, default=None, metavar="PORT",
                   help="override SNMP UDP port (default 161)")
    p.add_argument("--snmp-timeout", type=float, default=None, metavar="SECONDS",
                   help="override SNMP request timeout in seconds (default 2.0)")
    p.add_argument("--snmp-retries", type=int, default=None, metavar="N",
                   help="override SNMP retries (default 1)")
    p.add_argument("--snmp-bulk-size", type=int, default=None, metavar="N",
                   help="override GETBULK max-repetitions (0 = GETNEXT only)")
    p.add_argument("--snmp-v3-user", default=None, metavar="USER",
                   help="SNMPv3 USM username (also accepts the inventory user field)")
    p.add_argument("--snmp-v3-auth-protocol", default=None, metavar="PROTO",
                   help="SNMPv3 auth protocol: none/md5/sha/sha1/sha224/sha256/sha384/sha512")
    p.add_argument("--snmp-v3-auth-password", default=None, metavar="PASS",
                   help="SNMPv3 authentication password")
    p.add_argument("--snmp-v3-priv-protocol", default=None, metavar="PROTO",
                   help="SNMPv3 privacy protocol: none/aes/aes128/aes192/aes256")
    p.add_argument("--snmp-v3-priv-password", default=None, metavar="PASS",
                   help="SNMPv3 privacy password")
    p.add_argument("--snmp-v3-context", default=None, metavar="NAME",
                   help="SNMPv3 context name (default empty)")


def cmd_collect(args, cfg) -> int:
    from .collect import endpoint as ep
    from .collect import device as dv
    from .collect import online_batch

    do_all = args.all or not (args.endpoint or args.device)
    bundle: dict[str, Any] = {}
    rc = 0
    if args.endpoint or do_all:
        try:
            bundle["endpoint"] = ep.collect(cfg)
        except Exception as exc:
            bundle["endpoint_error"] = str(exc)
            rc = 1
    if args.device or do_all:
        if args.config_file:
            try:
                intent_dir = getattr(args, "intent_dir", None)
                if intent_dir:
                    cands = [intent_dir] + ([args.intent_file] if getattr(args, "intent_file", None) else [])
                    bundle["device"] = dv.collect_from_file(args.config_file, intent_files=cands)
                else:
                    bundle["device"] = dv.collect_from_file(args.config_file, intent_file=getattr(args, "intent_file", None))
            except Exception as exc:
                bundle["device_error"] = str(exc)
                rc = 1
        else:
            inv = Path(args.inventory) if getattr(args, "inventory", None) else resolve_path(cfg["paths"]["inventory"])
            if inv.exists():
                try:
                    devices = online_batch.load_inventory(cfg, inv)
                    dev = _select_inventory_device(
                        devices,
                        index=getattr(args, "device_index", None),
                        name=getattr(args, "device_name", None),
                    )
                except Exception as exc:
                    # Bad inventory content or an unknown/out-of-range
                    # --device-index / --device-name: report it clearly on
                    # stderr (no traceback) and stop without touching any device.
                    print(f"error: {exc}", file=sys.stderr)
                    return 1
                try:
                    if getattr(args, "snmp", False):
                        from .collect import snmp as snmp_collector
                        dev = {**dev, **_snmp_overrides(args)}
                        bundle["device"] = snmp_collector.collect_snmp(dev, cfg)
                    else:
                        bundle["device"] = dv.collect_online(dev, cfg)
                except Exception as exc:
                    bundle["device_error"] = str(exc)
                    rc = 1
            elif (args.device or getattr(args, "device_index", None) is not None
                  or getattr(args, "device_name", None) is not None):
                bundle["device_error"] = f"设备清单不存在: {inv}（用 --config-file 提供离线配置）"
                rc = 1
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(bundle, ensure_ascii=False, indent=2), encoding="utf-8")
    _print_json(bundle)
    return rc


def cmd_capture(args, cfg) -> int:
    from .capture import live
    cap = cfg.get("capture", {})
    res = live.capture(
        iface=args.iface if args.iface is not None else cap.get("iface"),
        bpf=args.filter if args.filter is not None else cap.get("filter", ""),
        count=args.count or cap.get("count", 1000),
        timeout=args.timeout or cap.get("timeout", 15),
        snaplen=args.snaplen or cap.get("snaplen", 256),
        out_path=args.out,
    )
    if getattr(args, "result_file", None):
        out = Path(args.result_file)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
    _print_json(res)
    return 0 if res.get("ok") else 2


def _pcap_options(args, cfg) -> dict:
    """CLI flag > config.pcap > analyzer defaults for pcap tuning knobs."""
    section = cfg.get("pcap") if isinstance(cfg, dict) else None
    section = section if isinstance(section, dict) else {}
    out = {}
    for key in ("dns_slow_ms", "tcp_slow_ms", "raw_auto_min_bytes"):
        value = getattr(args, key, None)
        if value is None:
            value = section.get(key)
        if value is not None:
            out[key] = value
    tls_keylog = getattr(args, "tls_keylog", None)
    if tls_keylog:
        out["tls_keylog"] = tls_keylog
    return out


def cmd_analyze_pcap(args, cfg) -> int:
    from .pcap.analyzer import analyze_pcap
    ev = analyze_pcap(args.file, target=args.target, max_packets=args.max_packets, **_pcap_options(args, cfg))
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(ev, ensure_ascii=False, indent=2), encoding="utf-8")
    _print_json(ev)
    return 0


def cmd_decide(args, cfg) -> int:
    from .decide.engine import decide
    evidence = _load_json_file(args.evidence)
    table = _table_path(args, cfg)
    decision = decide(evidence, table_path=table)
    _print_json(decision)
    return 0


def cmd_batch(args, cfg) -> int:
    from .collect.batch import analyze_device_files
    intent_files = {}
    if getattr(args, "intent_file", None) and len(args.config_files) == 1:
        intent_files[args.config_files[0]] = args.intent_file
    res = analyze_device_files(args.config_files, table_path=_table_path(args, cfg),
                               intent_files=intent_files or None,
                               intent_dir=getattr(args, "intent_dir", None))
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
    _print_json(res)
    return 0


def _load_incident(logs_dir: Path, inc_id: str) -> tuple[Path, dict]:
    inc_dir = logs_dir / "incidents"
    f = inc_dir / f"{inc_id}.json"
    if not f.exists():
        matches = sorted(inc_dir.glob(f"{inc_id}*.json")) if inc_dir.exists() else []
        if not matches:
            raise FileNotFoundError(f"incident not found: {inc_id} in {inc_dir}")
        f = matches[-1]
    return f, json.loads(f.read_text(encoding="utf-8"))


def cmd_apply(args, cfg) -> int:
    """Phase-2 execution: ONLY for allowlisted local actions and ONLY with --confirm."""
    from .exec.executor import apply_decision
    from .retest import append_execution_event
    logs = resolve_path(cfg["paths"]["logs_dir"])
    inc_file, inc = _load_incident(logs, args.incident)
    decision = inc.get("decision") or {}
    res = apply_decision(decision, confirm=bool(args.confirm) and not bool(args.dry_run),
                         dry_run=bool(args.dry_run), cfg=cfg, logs_dir=logs)
    inc["execution"] = res
    append_execution_event(inc, "apply", res)
    inc_file.write_text(json.dumps(inc, ensure_ascii=False, indent=2), encoding="utf-8")
    append_audit(logs, {
        "ts": now_iso(), "incident_id": inc.get("id"), "trigger": "cli-apply",
        "diagnosis": decision.get("diagnosis"), "confidence": decision.get("confidence"),
        "action": decision.get("action"), "execution_status": res.get("status"),
        "requires_approval": False,
    })
    _print_json(res)
    return 0 if res.get("ok") else 1


def cmd_retest(args, cfg) -> int:
    """Re-collect evidence for an existing incident and re-run the decision (read-only)."""
    from .retest import retest_incident
    logs = resolve_path(cfg["paths"]["logs_dir"])
    try:
        inc_file, inc = _load_incident(logs, args.incident)
        res = retest_incident(inc, inc_file, cfg, logs_dir=logs)
    except Exception as exc:
        _print_json({"ok": False, "error": str(exc)})
        return 1
    _print_json(res)
    return 0 if res.get("ok") else 1


def _read_backup_file(path: str) -> tuple[dict[str, Any] | None, str | None]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception as exc:
        return None, f"读取备份文件失败: {exc}"
    if not isinstance(data, dict) or data.get("kind") != "proxy_backup":
        return None, "备份文件格式不正确（缺少 kind=proxy_backup）"
    return data, None


def cmd_rollback(args, cfg) -> int:
    """Restore proxy settings from an execution backup (requires --confirm; --dry-run previews).

    ``target`` may be an existing backup JSON file path, or an incident id/prefix
    (then the latest backup recorded in its execution timeline is used).
    """
    from .exec import executor
    from .retest import append_execution_event, latest_backup_file

    logs = resolve_path(cfg["paths"]["logs_dir"])
    target = str(args.target)
    dry_run = bool(getattr(args, "dry_run", False))
    confirm = bool(getattr(args, "confirm", False))
    incident: dict[str, Any] | None = None
    inc_file: Path | None = None
    backup_path: str | None = None

    direct = Path(target)
    if direct.is_file():
        backup_path = str(direct)
    else:
        try:
            inc_file, incident = _load_incident(logs, target)
        except FileNotFoundError:
            _print_json({"ok": False, "status": "not_found",
                         "detail": f"未找到备份文件或诊断记录: {target}"})
            return 1
        backup_path = latest_backup_file(incident)
        if not backup_path:
            _print_json({"ok": False, "status": "no_backup",
                         "detail": f"记录 {incident.get('id') or target} 没有可回滚的备份文件"})
            return 1

    if dry_run:
        data, err = _read_backup_file(backup_path)
        if err is not None or data is None:
            _print_json({"ok": False, "status": "failed", "backup_file": backup_path,
                         "detail": err or "读取备份文件失败"})
            return 1
        wininet = data.get("wininet") if isinstance(data.get("wininet"), dict) else {}
        env = data.get("env") if isinstance(data.get("env"), dict) else {}
        _print_json({
            "ok": True,
            "status": "dry_run",
            "backup_file": backup_path,
            "wininet": wininet,
            "env": env,
        })
        return 0

    if not confirm:
        _print_json({"ok": False, "status": "refused",
                     "detail": f"需要人工确认后回滚（请添加 --confirm）: {backup_path}"})
        return 1

    rb = executor.rollback(backup_path)
    if not isinstance(rb, dict):
        rb = {"ok": False, "status": "failed", "detail": "回滚执行器返回了非字典结果"}
    action = rb.get("action") or "ROLLBACK"
    incident_id = incident.get("id") if isinstance(incident, dict) else None
    if incident is not None and inc_file is not None:
        append_execution_event(incident, "rollback", dict(rb, action=action))
        inc_file.write_text(json.dumps(incident, ensure_ascii=False, indent=2), encoding="utf-8")
    decision = incident.get("decision") if isinstance(incident, dict) else None
    decision = decision if isinstance(decision, dict) else {}
    append_audit(logs, {
        "ts": now_iso(),
        "trigger": "cli-rollback",
        "incident_id": incident_id,
        "action": action,
        "execution_status": rb.get("status"),
        "backup_file": backup_path,
        "ok": bool(rb.get("ok")),
        "diagnosis": decision.get("diagnosis"),
        "confidence": decision.get("confidence"),
        "requires_approval": False,
    })
    _print_json(rb)
    return 0 if rb.get("ok") else 1


def cmd_report(args, cfg) -> int:
    from .audit import export_report
    logs = resolve_path(cfg["paths"]["logs_dir"])
    _inc_file, inc = _load_incident(logs, args.incident)
    path = export_report(inc, logs)
    _print_json({"report": str(path), "incident_id": inc.get("id")})
    return 0


def cmd_bundle(args, cfg) -> int:
    """Export a diagnostic bundle ZIP (report + evidence + pcap/backups + audit slice)."""
    from .bundle import export_bundle
    logs = resolve_path(cfg["paths"]["logs_dir"])
    _inc_file, inc = _load_incident(logs, args.incident)
    path = export_bundle(inc, logs, out_dir=getattr(args, "out_dir", None))
    _print_json({"bundle": str(path), "incident_id": inc.get("id"),
                 "size": Path(path).stat().st_size})
    return 0


def cmd_rotate(args, cfg) -> int:
    from .audit import rotate_logs
    logs = resolve_path(cfg["paths"]["logs_dir"])
    res = rotate_logs(logs, max_incidents=args.max_incidents, max_audit_lines=args.max_audit_lines)
    _print_json(res)
    return 0


def cmd_doctor(args, cfg) -> int:
    """Delivery/environment self-check (Npcap, logs, config, inventory, admin)."""
    from .delivery import environment_report, npcap_guidance
    res = environment_report(cfg)
    if not (res.get("npcap") or {}).get("installed"):
        try:
            res["npcap_guidance"] = npcap_guidance(res.get("npcap"))
        except Exception:
            pass
    if getattr(args, "out", None):
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
    _print_json(res)
    return 0


def _sigint_cancel_handler(cancel_event: threading.Event, previous: Any):
    """First Ctrl+C -> set the cancel event; second -> hard KeyboardInterrupt."""
    def _handler(signum, frame):
        if cancel_event.is_set():
            try:
                signal.signal(signal.SIGINT, previous if previous is not None else signal.SIG_DFL)
            except Exception:  # noqa: BLE001
                pass
            raise KeyboardInterrupt
        cancel_event.set()

    return _handler


def _install_sigint_cancel(cancel_event: threading.Event) -> tuple[Any, bool]:
    """Install the graceful-Ctrl+C handler when running on the main thread."""
    try:
        previous = signal.getsignal(signal.SIGINT)
        signal.signal(signal.SIGINT, _sigint_cancel_handler(cancel_event, previous))
        return previous, True
    except (ValueError, OSError, AttributeError):
        return None, False


def _restore_sigint(previous: Any, installed: bool) -> None:
    if not installed:
        return
    try:
        signal.signal(signal.SIGINT, previous)
    except Exception:  # noqa: BLE001
        pass


def cmd_online_batch(args, cfg) -> int:
    """Collect every device in inventory concurrently (SSH/SNMP) with per-device diagnosis.

    ``--timeout`` keeps its original meaning (per-connection SSH/SNMP timeout
    override in the per-task config copy). ``--hard-timeout`` / ``--batch-timeout``
    add an overall wall-clock budget for the whole batch: devices that have not
    finished when it expires are reported as ``ok=False`` / 采集失败 / timed_out
    and the command returns promptly. ``--device-timeout`` adds an independent
    wall-clock budget per device (from submission); devices that miss it are
    reported as 采集失败 with ``timed_out=True`` while healthy devices are
    unaffected, and the earlier of the two budgets wins. The first Ctrl+C sets the cancellation
    event: partial results are printed (uncollected devices are marked
    cancelled), then the command exits 1. A second Ctrl+C falls back to the
    normal interrupt exit code 130.
    """
    from .collect.online_batch import analyze_inventory
    cancel_event = threading.Event()
    previous_sigint, sigint_installed = _install_sigint_cancel(cancel_event)
    try:
        res = analyze_inventory(
            cfg, inventory_path=getattr(args, "inventory", None),
            workers=getattr(args, "workers", 4),
            timeout_s=getattr(args, "timeout", None),
            hard_timeout_s=getattr(args, "hard_timeout", None),
            per_device_timeout_s=getattr(args, "device_timeout", None),
            snmp_overrides=_snmp_overrides(args) or None,
            cancel_event=cancel_event,
            table_path=_table_path(args, cfg),
        )
    finally:
        _restore_sigint(previous_sigint, sigint_installed)
    cancelled = int(res.get("cancelled") or 0)
    timed_out = int(res.get("timed_out") or 0)
    hard_timed_out = int(res.get("hard_timed_out") or 0)
    device_timed_out = int(res.get("per_device_timed_out") or 0)
    if timed_out and not (hard_timed_out or device_timed_out):
        # Backward-compatible fallback for callers/results predating the split.
        hard_timed_out = timed_out
    if cancelled:
        print(f"note: 已取消，{cancelled} 台设备未完成采集（已按「采集失败」记录）。", file=sys.stderr)
    if hard_timed_out:
        print(f"note: 批次硬超时（{res.get('hard_timeout_s')} 秒），{hard_timed_out} 台设备未完成采集（已按「采集失败」记录）。",
              file=sys.stderr)
    if device_timed_out:
        print(f"note: 单设备超时（{res.get('per_device_timeout_s')} 秒），{device_timed_out} 台设备未完成采集（已按「采集失败」记录）。",
              file=sys.stderr)
    if getattr(args, "out", None):
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
    _print_json(res)
    return 0 if int((res.get("summary") or {}).get("failed") or 0) == 0 else 1


def cmd_trend(args, cfg) -> int:
    """Inspection trend: last N days vs previous period from incident history."""
    from .trend import build_trend, trend_summary_text
    logs = resolve_path(cfg["paths"]["logs_dir"])
    res = dict(build_trend(
        logs,
        days=getattr(args, "days", 7),
        exclude_retests=bool(getattr(args, "exclude_retests", False)),
    ))
    res["summary_text"] = trend_summary_text(res)
    if getattr(args, "out", None):
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
    _print_json(res)
    return 0


def cmd_update(args, cfg) -> int:
    """Check GitHub Releases for updates; optionally download or install them.

    Modes: default/``--check`` only queries; ``--download DIR`` downloads and
    sha256-verifies the release zip; ``--install`` downloads and
    sha256-verifies the Setup installer and launches it (``--silent`` adds the
    Inno Setup silent flags). The installer is launched only with an explicit
    ``--install`` flag; nothing runs in the default/check/download modes.
    Exit 1 with a plain ``error:`` message on stderr (no traceback) for
    network / API / checksum / missing-asset / launch failures.
    """
    from .update import (UpdateError, check_update, download_update,
                         format_update_text, install_update)

    timeout = getattr(args, "timeout", None)
    json_mode = bool(getattr(args, "json", False))
    download_dir = getattr(args, "download", None)
    install_mode = bool(getattr(args, "install", False))
    silent = bool(getattr(args, "silent", False))
    try:
        if silent and not install_mode:
            raise UpdateError("--silent 只能与 --install 一起使用（不会在未显式指定 --install 时运行安装器）")
        info = check_update(timeout=timeout)
        if install_mode:
            if not info.get("update_available"):
                current = info.get("current") or "未知"
                if json_mode:
                    payload = dict(info)
                    payload.update({"started": False, "up_to_date": True})
                    _print_json(payload)
                else:
                    print(f"当前已是最新版本: {current}（无需安装）")
                return 0
            release = info.get("release")
            if not isinstance(release, dict):
                raise UpdateError("检测到可用更新，但 Release 缺少可下载的 Setup 安装器信息")
            installed = install_update(release, silent=silent, timeout=timeout)
            if not isinstance(installed, dict):
                installed = {}
            started = bool(installed.get("started", True))
            if json_mode:
                payload = dict(info)
                payload.update(installed)
                payload["started"] = started
                payload["install"] = installed
                _print_json(payload)
            else:
                print(f"已下载安装器: {installed.get('path') or ''}")
                print(f"SHA256: {installed.get('sha256') or ''}")
                if started:
                    print("已启动安装器" + ("（静默安装）" if silent else "（图形界面）"))
                else:
                    print("安装器未启动")
            return 0
        if download_dir:
            release = info.get("release")
            if not isinstance(release, dict):
                raise UpdateError("没有可下载的 Release（当前已是最新，或仓库尚无可用 Release）")
            downloaded = download_update(release, download_dir, timeout=timeout)
            if json_mode:
                payload = dict(info)
                payload.update({
                    "path": downloaded["path"],
                    "sha256": downloaded["sha256"],
                    "size": downloaded["size"],
                    "download": downloaded,
                })
                _print_json(payload)
            else:
                print(f"已下载: {downloaded['path']}")
                print(f"SHA256: {downloaded['sha256']}")
        elif json_mode:
            _print_json(info)
        else:
            print(format_update_text(info))
    except (UpdateError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


def cmd_web(args, cfg) -> int:
    """Serve the read-only local Web console (binds 127.0.0.1 unless --host says otherwise)."""
    from .webui import serve_web

    logs = resolve_path(cfg["paths"]["logs_dir"])
    host = getattr(args, "host", None) or "127.0.0.1"
    port = getattr(args, "port", 8765)
    days = getattr(args, "days", 7)
    try:
        result = serve_web(logs_dir=logs, host=host, port=port, days=days)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return int(result) if isinstance(result, int) and not isinstance(result, bool) else 0



def _fmt_rate(value: Any) -> str:
    try:
        v = float(value)
    except (TypeError, ValueError):
        return "-"
    if not (v >= 0):
        return "-"
    if v >= 1024 * 1024:
        return f"{v / 1024 / 1024:.2f} MiB/s"
    if v >= 1024:
        return f"{v / 1024:.1f} KiB/s"
    return f"{v:.0f} B/s"


def _netstat_text(snapshot: dict, rates: dict | None = None, *, top: int = 10,
                  show_connections: bool = False) -> str:
    """Human-readable rendering of one netusage snapshot (optionally with rates)."""
    connections = snapshot.get("connections") or []
    processes = snapshot.get("processes") or []
    warnings = snapshot.get("warnings") or []
    ts = snapshot.get("ts")
    try:
        when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(ts)))
    except (TypeError, ValueError, OSError):
        when = "-"
    lines = [
        f"TCP 连接快照 @ {when}：{len(connections)} 条连接，{len(processes)} 个进程（top {top}）",
    ]
    if rates is not None:
        if rates.get("in_bps") is not None or rates.get("out_bps") is not None:
            lines.append(
                f"系统吞吐（{float(rates.get('elapsed') or 0):.1f}s）："
                f"接收 {_fmt_rate(rates.get('in_bps'))} · 发送 {_fmt_rate(rates.get('out_bps'))}"
            )
        else:
            lines.append("系统吞吐：不可用（无系统级收发计数）")
    else:
        sysinfo = snapshot.get("system")
        if isinstance(sysinfo, dict):
            lines.append(
                f"系统累计：接收 {int(sysinfo.get('bytes_in') or 0)} B · 发送 {int(sysinfo.get('bytes_out') or 0)} B"
                "（加 --watch 秒 可看实时速率）"
            )
    proc_rates = None
    if rates is not None and isinstance(rates.get("processes"), list):
        proc_rates = {int(p.get("pid")): p for p in rates["processes"] if isinstance(p, dict)}
    lines.append("")
    lines.append("按进程（连接数降序）：")
    if not processes:
        lines.append("  （没有 TCP 连接）")
    else:
        lines.append("  PID     进程                     连接  监听  已建立  接收速率      发送速率")
        for p in processes[:top]:
            rate = proc_rates.get(int(p.get("pid") or 0)) if proc_rates is not None else None
            if proc_rates is not None:
                in_txt = _fmt_rate(rate.get("in_bps")) if rate else "-"
                out_txt = _fmt_rate(rate.get("out_bps")) if rate else "-"
            else:
                in_txt = out_txt = "—"
            lines.append(
                f"  {int(p.get('pid') or 0):<7} {str(p.get('process') or '(unknown)'):<24} "
                f"{int(p.get('connections') or 0):>4}  {int(p.get('listen') or 0):>4}  "
                f"{int(p.get('establish') or 0):>6}  {in_txt:<12}  {out_txt}"
            )
    if rates is not None and rates.get("processes") is None:
        lines.append("")
        lines.append("注：本机 GetPerTcpConnectionEStats 不可用（或未通过合理性校验），仅显示系统级吞吐与连接统计。")
    if show_connections:
        lines.append("")
        lines.append("连接列表：")
        for c in connections:
            lines.append(
                f"  {str(c.get('proto') or 'tcp'):<4} {str(c.get('local') or '?')} -> "
                f"{str(c.get('remote') or '?')}  {str(c.get('state') or '?')}  "
                f"pid={c.get('pid')} {c.get('process') or ''}"
            )
    if warnings:
        lines.append("")
        for w in warnings:
            lines.append("warning: " + str(w))
    return "\n".join(lines)


def cmd_netstat(args, cfg=None) -> int:
    """Read-only per-process TCP connection / throughput snapshot (Windows IP Helper)."""
    from . import netusage

    top = getattr(args, "top", 10)
    interval = getattr(args, "interval", None)
    count = getattr(args, "count", None)
    show_connections = bool(getattr(args, "connections", False))
    as_json = bool(getattr(args, "json", False))
    out_path = getattr(args, "out", None)
    try:
        top = int(top)
    except (TypeError, ValueError):
        top = 10
    payload: dict[str, Any] = {"schema": "netops.netstat.v1"}
    if interval is None:
        snap = netusage.snapshot(top=top)
        if as_json:
            payload["snapshot"] = snap
            text = json.dumps(payload, ensure_ascii=False, indent=2)
        else:
            text = _netstat_text(snap, top=top, show_connections=show_connections)
        print(text)
    else:
        if not (isinstance(interval, (int, float)) and not isinstance(interval, bool) and interval > 0):
            print("error: --watch 必须是大于 0 的秒数", file=sys.stderr)
            return 2
        if count is None:
            count = 3
        try:
            count = int(count)
        except (TypeError, ValueError):
            count = 3
        if count < 0:
            print("error: --count 不能为负数（0 表示直到 Ctrl+C）", file=sys.stderr)
            return 2
        samples: list[dict[str, Any]] = []
        prev = netusage.snapshot(top=top)
        try:
            remaining = count if count > 0 else -1
            while remaining != 0:
                time.sleep(float(interval))
                cur = netusage.snapshot(top=top)
                rates = netusage.sample_rates(prev, cur)
                if as_json:
                    samples.append({"snapshot": cur, "rates": rates})
                else:
                    print(_netstat_text(cur, rates, top=top, show_connections=show_connections))
                    print()
                prev = cur
                if remaining > 0:
                    remaining -= 1
        except KeyboardInterrupt:
            print("\n已停止采样。", file=sys.stderr)
            return 0
        if as_json:
            payload["samples"] = samples
            print(json.dumps(payload, ensure_ascii=False, indent=2))
    if out_path:
        try:
            if interval is None:
                out_data = payload if as_json else {"schema": "netops.netstat.v1", "snapshot": snap}
            else:
                out_data = payload if as_json else {"schema": "netops.netstat.v1", "samples": samples}
            out = Path(out_path)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(out_data, ensure_ascii=False, indent=2), encoding="utf-8")
        except OSError as exc:
            print(f"error: 写入 --out 失败: {exc}", file=sys.stderr)
            return 1
    return 0


# ---------------------------- run ----------------------------

def _endpoint_failure_evidence(exc: Exception) -> dict:
    return {
        "schema": "netops.evidence.v2",
        "meta": {"ts": now_iso(), "mutated": False},
        "errors": [{"section": "endpoint.collect", "error": str(exc)}],
        "link": {"adapters": [], "updown_events_24h": 0},
        "network": {"default_routes": [], "gateway": {}, "dns": {"servers": {}, "queries": {}}},
        "proxy": {"env": {}, "wininet": {"enable": 0, "server": None}, "winhttp": {"type": "unknown"}, "ports": []},
        "app": {"tcp": [], "https": []},
    }


def _pick_device(cfg) -> dict | None:
    inv = resolve_path(cfg["paths"]["inventory"])
    if not inv.exists():
        return None
    data = json.loads(inv.read_text(encoding="utf-8"))
    if isinstance(data.get("devices"), list) and data["devices"]:
        return data["devices"][0]
    if data.get("host"):
        return data
    return None


def run_once(args, cfg) -> dict:
    from .collect import endpoint as ep
    from .collect import device as dv
    from .decide.engine import decide

    bundle: dict[str, Any] = {}
    extra: dict[str, Any] = {}
    if not args.skip_endpoint:
        try:
            bundle["endpoint"] = ep.collect(cfg)
        except Exception as exc:
            bundle["endpoint"] = _endpoint_failure_evidence(exc)

    if args.device_config:
        try:
            if getattr(args, "intent_dir", None):
                bundle["device"] = dv.collect_from_file(args.device_config, intent_files=[args.intent_dir])
            else:
                bundle["device"] = dv.collect_from_file(args.device_config)
        except Exception as exc:
            extra["device_error"] = str(exc)
    elif not args.skip_device:
        dev = _pick_device(cfg)
        if dev:
            bundle["device"] = dv.collect_online(dev, cfg)

    pcap_kw = _pcap_options(args, cfg)
    if args.pcap_file:
        from .pcap.analyzer import analyze_pcap
        bundle["pcap"] = analyze_pcap(args.pcap_file, target=args.target, max_packets=args.max_packets, **pcap_kw)
    elif args.capture:
        from .capture import live
        from .pcap.analyzer import analyze_pcap
        cap = cfg.get("capture", {})
        res = live.capture(
            iface=args.iface if args.iface is not None else cap.get("iface"),
            bpf=args.filter if args.filter is not None else cap.get("filter", ""),
            count=args.count or cap.get("count", 1000),
            timeout=args.timeout or cap.get("timeout", 15),
            snaplen=args.snaplen or cap.get("snaplen", 256),
            out_path=args.capture_out,
        )
        extra["capture"] = res
        if res.get("ok"):
            bundle["pcap"] = analyze_pcap(res["out"], target=args.target, max_packets=args.max_packets, **pcap_kw)

    decision = decide(bundle, table_path=_table_path(args, cfg))

    inc_id = new_incident_id()
    incident = {
        "schema": "netops.incident.v1",
        "id": inc_id,
        "ts": now_iso(),
        "trigger": args.trigger,
        "mode": "dry-run" if args.dry_run else "read-only",
        "mutations": [],
        "evidence": bundle,
        "decision": decision,
        "extra": extra,
    }
    logs_dir = resolve_path(cfg["paths"]["logs_dir"])
    inc_file = write_incident(logs_dir, incident)
    append_audit(logs_dir, {
        "ts": incident["ts"], "incident_id": inc_id, "trigger": args.trigger,
        "diagnosis": decision["diagnosis"], "confidence": decision["confidence"],
        "action": decision["action"], "requires_approval": decision["requires_approval"],
    })
    return {"incident_id": inc_id, "incident_file": str(inc_file), "decision": decision}


def _acquire_lock() -> Path | None:
    lock = PACKAGE_DIR / ".lock"
    if lock.exists():
        try:
            if time.time() - lock.stat().st_mtime > 120:
                lock.unlink()
        except OSError:
            pass
    try:
        fd = os.open(str(lock), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        with os.fdopen(fd, "w") as f:
            f.write(str(os.getpid()))
        return lock
    except FileExistsError:
        return None


def cmd_run(args, cfg) -> int:
    if args.watch:
        lock = _acquire_lock()
        if lock is None:
            print("another netops watcher is already running (netops/.lock)", file=sys.stderr)
            return 3
        try:
            while True:
                res = run_once(args, cfg)
                _print_json(res)
                sys.stdout.flush()
                time.sleep(int(args.watch))
        except KeyboardInterrupt:
            return 0
        finally:
            try:
                lock.unlink()
            except OSError:
                pass
    res = run_once(args, cfg)
    _print_json(res)
    return 0


# ---------------------------- parser ----------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="netops", description="NetOps MVP: read-only evidence collection and deterministic diagnosis")
    p.add_argument("--version", action="version", version=f"netops {__version__}")
    p.add_argument("--config", default=None, help="netops config.json path")
    sub = p.add_subparsers(dest="command", required=True)

    c = sub.add_parser("collect", help="collect read-only evidence")
    c.add_argument("--endpoint", action="store_true")
    c.add_argument("--device", action="store_true")
    c.add_argument("--all", action="store_true")
    c.add_argument("--config-file", default=None, help="offline device configuration file")
    c.add_argument("--intent-file", default=None, help="optional baseline/intent config for drift comparison")
    c.add_argument("--intent-dir", default=None, help="directory of baseline configs (auto-select by device name)")
    c.add_argument("--inventory", default=None, help="device inventory JSON path (default: cfg paths.inventory)")
    c.add_argument("--snmp", action="store_true",
                   help="collect the selected inventory device via SNMP (read-only v1/v2c; default: first device)")
    selection = c.add_mutually_exclusive_group()
    selection.add_argument("--device-index", type=_positive_int_arg, default=None, metavar="N",
                           help="1-based inventory device index to collect (default: first device; also with --snmp)")
    selection.add_argument("--device-name", default=None, metavar="NAME",
                           help="inventory device to collect by exact name or host (also with --snmp; default: first device)")
    _add_snmp_option_args(c)
    c.add_argument("--out", default=None)
    c.set_defaults(func=cmd_collect)

    c = sub.add_parser("batch", help="analyze multiple device config files and print a summary")
    c.add_argument("config_files", nargs="+")
    c.add_argument("--intent-file", default=None, help="baseline config (only with a single config file)")
    c.add_argument("--intent-dir", default=None, help="directory of baseline configs (auto-select per device by name)")
    c.add_argument("--action-table", default=None)
    c.add_argument("--out", default=None)
    c.set_defaults(func=cmd_batch)

    c = sub.add_parser("apply", help="execute an allowlisted action for an incident (requires --confirm)")
    c.add_argument("incident", help="incident id (or prefix)")
    c.add_argument("--confirm", action="store_true", help="explicitly confirm execution")
    c.add_argument("--dry-run", action="store_true", help="preview without changing anything")
    c.set_defaults(func=cmd_apply)

    c = sub.add_parser("retest", help="re-collect evidence and re-run the decision for an incident (read-only)")
    c.add_argument("incident", help="incident id (or prefix)")
    c.set_defaults(func=cmd_retest)

    c = sub.add_parser("rollback", help="restore proxy settings from a backup (requires --confirm)")
    c.add_argument("target", help="backup JSON file path or incident id (or prefix)")
    c.add_argument("--confirm", action="store_true", help="explicitly confirm rollback")
    c.add_argument("--dry-run", action="store_true", help="preview restore without changing anything")
    c.set_defaults(func=cmd_rollback)

    c = sub.add_parser("report", help="export an incident as a self-contained HTML report")
    c.add_argument("incident", help="incident id (or prefix)")
    c.set_defaults(func=cmd_report)

    c = sub.add_parser("bundle", help="export an incident as a diagnostic bundle ZIP (report + evidence + attachments)")
    c.add_argument("incident", help="incident id (or prefix)")
    c.add_argument("--out-dir", default=None, help="output directory (default: logs/bundles)")
    c.set_defaults(func=cmd_bundle)

    c = sub.add_parser("rotate", help="trim old incidents and audit log")
    c.add_argument("--max-incidents", type=int, default=500)
    c.add_argument("--max-audit-lines", type=int, default=5000)
    c.set_defaults(func=cmd_rotate)

    c = sub.add_parser("online-batch", help="collect all inventory devices concurrently (SSH/SNMP) and diagnose each")
    c.add_argument("--inventory", default=None, help="device inventory JSON path (default: cfg paths.inventory)")
    c.add_argument("--workers", type=int, default=4, help="max concurrent device collections (default 4)")
    c.add_argument("--timeout", type=float, default=None,
                   help="per-device SSH/SNMP connection timeout override in seconds (config-level; does not stop hung tasks)")
    c.add_argument("--hard-timeout", "--batch-timeout", dest="hard_timeout", type=float,
                   default=None, metavar="SECONDS",
                   help="overall wall-clock budget for the whole batch in seconds; unfinished devices become 采集失败 (default: no limit)")
    c.add_argument("--device-timeout", "--per-device-timeout", dest="device_timeout", type=float,
                   default=None, metavar="SECONDS",
                   help="per-device wall-clock budget in seconds counted from submission; unfinished devices become 采集失败 and healthy devices continue (default: no per-device limit)")
    _add_snmp_option_args(c)
    c.add_argument("--action-table", default=None)
    c.add_argument("--out", default=None)
    c.set_defaults(func=cmd_online_batch)

    c = sub.add_parser("trend", help="inspection trend: last N days vs previous period from incident history (optionally excluding retests)")
    c.add_argument("--days", type=int, default=7, help="window length in days (1..90, default 7)")
    c.add_argument("--exclude-retests", action="store_true",
                   help="exclude retest records (trigger=retest) from both windows, per-day buckets and top diagnoses")
    c.add_argument("--out", default=None)
    c.set_defaults(func=cmd_trend)

    c = sub.add_parser("update", help="check GitHub Releases for updates; optionally download a zip or explicitly --install the verified Setup (never runs without --install)")
    mode = c.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", default=True,
                      help="check for a newer release only (default mode when none of --download/--install is given)")
    mode.add_argument("--download", default=None, metavar="DIR",
                      help="download the latest release zip into DIR and verify its sha256 (does not install)")
    mode.add_argument("--install", action="store_true",
                      help="download + sha256-verify the latest Setup installer and launch it (never runs without --install; only this explicit flag runs the installer, never a silent auto-update)")
    c.add_argument("--silent", action="store_true",
                   help="with --install only: run the Inno Setup installer silently (/VERYSILENT /SUPPRESSMSGBOXES /NORESTART)")
    c.add_argument("--json", action="store_true", help="print machine-readable JSON")
    c.add_argument("--timeout", type=float, default=None, metavar="SECONDS",
                   help="network timeout in seconds (check default 10, download/install default 30)")
    c.set_defaults(func=cmd_update)

    c = sub.add_parser("web", help="serve the read-only local Web console (GET only; binds 127.0.0.1 by default)")
    c.add_argument("--host", default="127.0.0.1",
                   help="bind address (default 127.0.0.1; pass 0.0.0.0 explicitly to listen on all interfaces)")
    c.add_argument("--port", type=int, default=8765,
                   help="TCP port (default 8765; 0 lets the OS pick a free port)")
    c.add_argument("--days", type=int, default=7, help="trend window in days (1..90, default 7)")
    c.set_defaults(func=cmd_web)

    c = sub.add_parser("netstat", help="read-only per-process TCP connections + system/process throughput (Windows IP Helper)")
    c.add_argument("--top", type=int, default=10, metavar="N", help="show top N processes by connection count (default 10)")
    c.add_argument("--watch", dest="interval", type=float, default=None, metavar="SECONDS",
                   help="sample repeatedly every SECONDS (system throughput; per-process when supported)")
    c.add_argument("--count", type=int, default=None, metavar="N",
                   help="with --watch: number of samples (default 3; 0 = until Ctrl+C)")
    c.add_argument("--connections", action="store_true", help="also list every TCP connection")
    c.add_argument("--json", action="store_true", help="print JSON (schema netops.netstat.v1)")
    c.add_argument("--out", default=None, help="also write the JSON result to this path")
    c.set_defaults(func=cmd_netstat)

    c = sub.add_parser("doctor", help="delivery/environment check: Npcap guidance, writable logs, config, inventory, admin")
    c.add_argument("--out", default=None)
    c.set_defaults(func=cmd_doctor)

    c = sub.add_parser("capture", help="live packet capture via Npcap + scapy (needs admin)")
    c.add_argument("--iface", default=None)
    c.add_argument("--filter", default=None, help="BPF filter (Wireshark syntax)")
    c.add_argument("--count", type=int, default=None)
    c.add_argument("--timeout", type=int, default=None)
    c.add_argument("--snaplen", type=int, default=None)
    c.add_argument("--out", default=None, help="output .pcapng path")
    c.add_argument("--result-file", default=None, help="also write capture result JSON to this file")
    c.set_defaults(func=cmd_capture)

    c = sub.add_parser("analyze-pcap", help="offline pcap/pcapng analysis")
    c.add_argument("file")
    c.add_argument("--target", default=None, help="host[:port] filter")
    c.add_argument("--max-packets", type=int, default=None)
    c.add_argument("--dns-slow-ms", type=float, default=None, help="DNS slow-query threshold in ms (default 500 / config pcap.dns_slow_ms)")
    c.add_argument("--tcp-slow-ms", type=float, default=None, help="TCP connect slow threshold in ms (default 1000 / config pcap.tcp_slow_ms)")
    c.add_argument("--raw-auto-min-bytes", type=int, default=None, help="min file size for auto raw engine (default 524288 / config pcap.raw_auto_min_bytes)")
    c.add_argument("--tls-keylog", default=None, metavar="PATH",
                   help="optional SSLKEYLOGFILE to decrypt matching TLS 1.2 AES-GCM application data (never decrypts without it)")
    c.add_argument("--out", default=None)
    c.set_defaults(func=cmd_analyze_pcap)

    c = sub.add_parser("decide", help="evidence JSON -> decision JSON")
    c.add_argument("evidence", help="evidence file or - for stdin")
    c.add_argument("--action-table", default=None, help="user action code table (default netops/action_codes.json)")
    c.set_defaults(func=cmd_decide)

    c = sub.add_parser("run", help="collect + decide + audit")
    c.add_argument("--once", action="store_true", help="single run (default)")
    c.add_argument("--watch", type=int, default=0, help="loop interval seconds")
    c.add_argument("--dry-run", action="store_true", help="label run as dry-run (no execution happens in MVP anyway)")
    c.add_argument("--trigger", default="cli", help="trigger label for audit")
    c.add_argument("--skip-endpoint", action="store_true")
    c.add_argument("--skip-device", action="store_true")
    c.add_argument("--device-config", default=None)
    c.add_argument("--intent-dir", default=None, help="directory of baseline configs (auto-select by device name)")
    c.add_argument("--pcap-file", default=None)
    c.add_argument("--target", default=None)
    c.add_argument("--max-packets", type=int, default=None)
    c.add_argument("--dns-slow-ms", type=float, default=None)
    c.add_argument("--tcp-slow-ms", type=float, default=None)
    c.add_argument("--raw-auto-min-bytes", type=int, default=None)
    c.add_argument("--tls-keylog", default=None, metavar="PATH", help="optional SSLKEYLOGFILE for TLS 1.2 AES-GCM decryption")
    c.add_argument("--capture", action="store_true")
    c.add_argument("--capture-out", default=None)
    c.add_argument("--iface", default=None)
    c.add_argument("--filter", default=None)
    c.add_argument("--count", type=int, default=None)
    c.add_argument("--timeout", type=int, default=None)
    c.add_argument("--snaplen", type=int, default=None)
    c.add_argument("--action-table", default=None)
    c.set_defaults(func=cmd_run)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    cfg = load_config(args.config)
    try:
        return int(args.func(args, cfg) or 0)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
