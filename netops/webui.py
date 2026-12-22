"""Read-only local Web console for NetOps incidents (standard library only).

Serves only a small fixed set of GET/HEAD endpoints from a ThreadingHTTPServer:

* ``/``              self-contained HTML overview (version, counts, trend, table)
* ``/api/trend``     ``netops.trend.v1`` JSON (``?days=7&exclude_retests=1``)
* ``/api/incidents`` recent incident summaries JSON (``?limit=50``)
* ``/api/netstat``   per-process TCP connections / throughput snapshot JSON (``?top=10``)
* ``/healthz``       ``{"ok": true, "version": ...}``

Everything else is 404 and non-GET/HEAD requests are 405. Only the fixed
endpoints above are routed: no arbitrary files are ever served and no request
writes anything (strictly read-only). The default bind address is 127.0.0.1.
"""
from __future__ import annotations

import datetime as _dt
import html
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from . import __version__
from .history import STATUSES
from .netusage import snapshot as netstat_snapshot
from .trend import build_trend, trend_summary_text

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765
DEFAULT_DAYS = 7
DEFAULT_LIMIT = 50
PAGE_RECENT_LIMIT = 20
MAX_LIMIT = 200
DEFAULT_NETSTAT_TOP = 10
STATUS_LABELS = dict(STATUSES)

__all__ = [
    "DEFAULT_HOST",
    "DEFAULT_PORT",
    "DEFAULT_DAYS",
    "DEFAULT_LIMIT",
    "PAGE_RECENT_LIMIT",
    "MAX_LIMIT",
    "DEFAULT_NETSTAT_TOP",
    "make_server",
    "serve_web",
    "render_index",
    "incident_records",
    "count_incidents",
]


# ---------------------------- incident reading ----------------------------


def _incident_paths(logs_dir: str | Path) -> list[Path]:
    """Return sorted incident JSON paths (skipping ``*.meta.json`` sidecars)."""
    inc_dir = Path(logs_dir) / "incidents"
    if not inc_dir.is_dir():
        return []
    try:
        paths = sorted(inc_dir.glob("*.json"))
    except OSError:
        return []
    return [p for p in paths if not p.name.endswith(".meta.json")]


def _load_incident_file(path: Path) -> dict[str, Any] | None:
    """Parse one incident file; silently skip unreadable / invalid / non-object files."""
    try:
        if not path.is_file():
            return None
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except Exception:  # noqa: BLE001 - one bad file must never break the console
        return None
    return data if isinstance(data, dict) else None


def _parse_ts(value: Any) -> float:
    """Best-effort epoch seconds for sorting; ``0.0`` when absent/unparseable."""
    if not isinstance(value, str) or not value.strip():
        return 0.0
    text = value.strip()
    if text[-1] in ("Z", "z"):
        text = text[:-1] + "+00:00"
    try:
        dt = _dt.datetime.fromisoformat(text)
        return float(dt.timestamp())
    except (TypeError, ValueError, OverflowError, OSError):
        return 0.0


def _diagnosis_of(incident: dict[str, Any]) -> str:
    decision = incident.get("decision")
    if isinstance(decision, dict):
        diagnosis = decision.get("diagnosis")
        if isinstance(diagnosis, str) and diagnosis.strip():
            return diagnosis
    return "未知"


def _confidence_of(incident: dict[str, Any]) -> str:
    decision = incident.get("decision")
    if isinstance(decision, dict):
        confidence = decision.get("confidence")
        if isinstance(confidence, str):
            return confidence
        if confidence is not None:
            return str(confidence)
    return ""


def _status_of(logs_dir: str | Path, incident: dict[str, Any], path: Path) -> str:
    """Status precedence: sidecar ``*.meta.json`` > incident ``status`` > ``open``."""
    inc_dir = Path(logs_dir) / "incidents"
    stem = path.name[:-5] if path.name.endswith(".json") else path.stem
    candidates: list[str] = []
    for raw in (incident.get("id"), stem):
        if isinstance(raw, str) and raw and raw not in candidates:
            candidates.append(raw)
    for inc_id in candidates:
        meta_path = inc_dir / f"{inc_id}.meta.json"
        try:
            if not meta_path.is_file():
                continue
            meta = json.loads(meta_path.read_text(encoding="utf-8-sig"))
        except Exception:  # noqa: BLE001 - broken sidecar falls through to default
            continue
        if isinstance(meta, dict):
            status = meta.get("status")
            if isinstance(status, str) and status.strip():
                return status.strip()
    raw_status = incident.get("status")
    if isinstance(raw_status, str) and raw_status.strip():
        return raw_status.strip()
    return "open"


def incident_records(logs_dir: str | Path, *, limit: int = DEFAULT_LIMIT) -> list[dict[str, Any]]:
    """Return up to *limit* recent incident summaries, newest first.

    Only summary fields are exposed (``id/ts/diagnosis/confidence/trigger/status``);
    the evidence body is never returned. ``limit`` is clamped to 0..MAX_LIMIT.
    """
    try:
        wanted = int(limit)
    except (TypeError, ValueError):
        wanted = DEFAULT_LIMIT
    wanted = max(0, min(wanted, MAX_LIMIT))
    rows: list[tuple[float, float, str, dict[str, Any]]] = []
    for path in _incident_paths(logs_dir):
        incident = _load_incident_file(path)
        if incident is None:
            continue
        ts = incident.get("ts")
        ts_text = ts if isinstance(ts, str) else ("" if ts is None else str(ts))
        inc_id = incident.get("id")
        if not isinstance(inc_id, str) or not inc_id:
            inc_id = path.stem
        record = {
            "id": inc_id,
            "ts": ts_text,
            "diagnosis": _diagnosis_of(incident),
            "confidence": _confidence_of(incident),
            "trigger": str(incident.get("trigger") or ""),
            "status": _status_of(logs_dir, incident, path),
        }
        try:
            mtime = path.stat().st_mtime
        except OSError:
            mtime = 0.0
        rows.append((_parse_ts(ts), mtime, path.name, record))
    rows.sort(key=lambda row: (row[0], row[1], row[2]), reverse=True)
    return [row[3] for row in rows[:wanted]]


def count_incidents(logs_dir: str | Path) -> int:
    """Number of valid incident files in ``logs_dir/incidents``."""
    total = 0
    for path in _incident_paths(logs_dir):
        if _load_incident_file(path) is not None:
            total += 1
    return total


# ---------------------------- HTML rendering ----------------------------


def _esc(value: Any) -> str:
    """HTML-escape any dynamic text (quotes included)."""
    return html.escape("" if value is None else str(value), quote=True)


_PAGE_CSS = """
:root { color-scheme: light dark; }
* { box-sizing: border-box; }
body { margin: 0; padding: 24px; font-family: "Segoe UI", "Microsoft YaHei", system-ui, sans-serif;
       line-height: 1.55; background: #f4f6fa; color: #1c2430; }
main { max-width: 1080px; margin: 0 auto; background: #fff; border: 1px solid #d9e0ea;
       border-radius: 12px; padding: 24px 28px; box-shadow: 0 2px 10px rgba(20, 40, 70, .06); }
h1 { margin: 0 0 6px; font-size: 24px; }
h2 { margin: 26px 0 10px; font-size: 17px; }
.meta { color: #526173; font-size: 14px; margin: 0 0 14px; }
.badge { display: inline-block; padding: 1px 8px; border-radius: 999px; background: #e8eef8;
         color: #24456f; font-weight: 600; }
.summary { background: #f0f6ff; border-left: 4px solid #3c73c9; padding: 10px 14px;
           border-radius: 6px; margin: 12px 0; }
table { width: 100%; border-collapse: collapse; font-size: 14px; }
th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #e4e9f1; vertical-align: top;
         word-break: break-word; }
th { background: #f7f9fc; color: #3a4a5e; font-weight: 600; }
td.empty { text-align: center; color: #7b8797; padding: 24px; }
a { color: #1e5fb0; }
footer { margin-top: 22px; color: #6b7789; font-size: 13px; }
@media (prefers-color-scheme: dark) {
  body { background: #11161d; color: #dfe6ef; }
  main { background: #1a222d; border-color: #2c3846; box-shadow: none; }
  .meta, footer { color: #9aa8ba; }
  .summary { background: #16263b; border-left-color: #5a8bd6; }
  th { background: #202a37; color: #b9c6d7; }
  th, td { border-bottom-color: #2c3846; }
  .badge { background: #24354b; color: #b9d2f4; }
  a { color: #8ab4f8; }
}
"""


def render_index(logs_dir: str | Path, *, days: int = DEFAULT_DAYS,
                 recent_limit: int = PAGE_RECENT_LIMIT) -> str:
    """Render the self-contained HTML overview page (all dynamic text escaped)."""
    trend = build_trend(logs_dir, days=days)
    clamped_days = int(trend.get("days") or DEFAULT_DAYS)
    records = incident_records(logs_dir, limit=recent_limit)
    total_incidents = count_incidents(logs_dir)
    summary = trend_summary_text(trend)
    current = trend.get("current") if isinstance(trend.get("current"), dict) else {}
    window_total = current.get("total", 0)
    rows: list[str] = []
    for record in records:
        status = str(record.get("status") or "")
        label = STATUS_LABELS.get(status)
        status_text = f"{label} ({status})" if label and label != status else status
        rows.append(
            "<tr>"
            f"<td>{_esc(record.get('ts'))}</td>"
            f"<td>{_esc(record.get('diagnosis'))}</td>"
            f"<td>{_esc(record.get('confidence'))}</td>"
            f"<td>{_esc(record.get('trigger'))}</td>"
            f"<td>{_esc(status_text)}</td>"
            "</tr>"
        )
    if rows:
        rows_html = "\n".join(rows)
    else:
        rows_html = '<tr><td colspan="5" class="empty">暂无巡检记录</td></tr>'
    trend_url = f"/api/trend?days={clamped_days}&exclude_retests=1"
    incidents_url = f"/api/incidents?limit={DEFAULT_LIMIT}"
    netstat_url = f"/api/netstat?top={DEFAULT_NETSTAT_TOP}"
    return "\n".join([
        "<!DOCTYPE html>",
        '<html lang="zh-CN">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        '<meta name="netops-columns" content="time,diagnosis,confidence,trigger,status">',
        "<title>NetOps 只读控制台</title>",
        f"<style>{_PAGE_CSS}</style>",
        "</head>",
        "<body><main>",
        "<h1>NetOps 只读控制台</h1>",
        f'<p class="meta">版本 <span class="badge">{_esc(__version__)}</span> · '
        f'incidents 共 <strong>{_esc(total_incidents)}</strong> 条 · '
        f'近 {clamped_days} 天 <strong>{_esc(window_total)}</strong> 条</p>',
        "<h2>近 N 天趋势摘要</h2>",
        f'<p class="summary">{_esc(summary)}</p>',
        f'<p class="meta">数据接口：<a href="{_esc(trend_url)}">{_esc(trend_url)}</a> · '
        f'<a href="{_esc(incidents_url)}">{_esc(incidents_url)}</a> · '
        f'<a href="{_esc(netstat_url)}">{_esc(netstat_url)}</a> · '
        '<a href="/healthz">/healthz</a></p>',
        f"<h2>最近 {len(records)} 条记录</h2>",
        "<table><thead><tr><th>时间</th><th>诊断</th><th>可信度</th><th>Trigger</th><th>状态</th></tr></thead>",
        f"<tbody>{rows_html}</tbody></table>",
        '<footer>本地只读控制台：仅提供页面与上述只读 JSON，不提供文件读取、写入或安装操作。按 Ctrl+C 退出。</footer>',
        "</main></body></html>",
    ])


# ---------------------------- HTTP handler ----------------------------


def _query_int(query: dict[str, list[str]], name: str, default: int) -> int:
    values = query.get(name)
    if not values:
        return default
    try:
        return int(str(values[-1]).strip())
    except (TypeError, ValueError):
        return default


def _query_flag(query: dict[str, list[str]], name: str) -> bool:
    values = query.get(name)
    if not values:
        return False
    return str(values[-1]).strip().lower() in ("1", "true", "yes", "on")


class _NetOpsHandler(BaseHTTPRequestHandler):
    """Fixed read-only routes; unknown paths 404, non-GET/HEAD 405."""

    def version_string(self) -> str:
        return f"NetOpsWeb/{__version__}"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - stdlib signature
        """Silence the default per-request stderr access log."""
        return

    def _send(self, status: int, body: bytes, content_type: str, *,
              head_only: bool = False, extra_headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if extra_headers:
            for key, value in extra_headers.items():
                self.send_header(key, value)
        self.end_headers()
        if not head_only:
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                pass

    def _send_json(self, status: int, obj: Any, *, head_only: bool = False,
                   extra_headers: dict[str, str] | None = None) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8",
                   head_only=head_only, extra_headers=extra_headers)

    def _send_html(self, status: int, text: str, *, head_only: bool = False) -> None:
        headers = {
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
            "Referrer-Policy": "no-referrer",
        }
        self._send(status, text.encode("utf-8"), "text/html; charset=utf-8",
                   head_only=head_only, extra_headers=headers)

    def _handle(self, *, head_only: bool) -> None:
        split = urlsplit(self.path)
        path = split.path or "/"
        query = parse_qs(split.query, keep_blank_values=True)
        logs_dir = self.server.logs_dir  # type: ignore[attr-defined]
        server_days = getattr(self.server, "days", DEFAULT_DAYS)
        if path == "/":
            days = _query_int(query, "days", server_days)
            self._send_html(200, render_index(logs_dir, days=days), head_only=head_only)
            return
        if path == "/api/trend":
            days = _query_int(query, "days", server_days)
            exclude = _query_flag(query, "exclude_retests")
            trend = build_trend(logs_dir, days=days, exclude_retests=exclude)
            self._send_json(200, trend, head_only=head_only)
            return
        if path == "/api/incidents":
            limit = _query_int(query, "limit", DEFAULT_LIMIT)
            self._send_json(200, incident_records(logs_dir, limit=limit), head_only=head_only)
            return
        if path == "/api/netstat":
            top = _query_int(query, "top", DEFAULT_NETSTAT_TOP)
            self._send_json(200, netstat_snapshot(top=top), head_only=head_only)
            return
        if path == "/healthz":
            self._send_json(200, {"ok": True, "version": __version__}, head_only=head_only)
            return
        self._send_json(404, {"ok": False, "error": "not found"}, head_only=head_only)

    def _handle_safe(self, *, head_only: bool) -> None:
        try:
            self._handle(head_only=head_only)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass
        except Exception:  # noqa: BLE001 - never leak tracebacks to HTTP clients
            try:
                self._send_json(500, {"ok": False, "error": "internal error"}, head_only=head_only)
            except Exception:  # noqa: BLE001
                pass

    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        self._handle_safe(head_only=False)

    def do_HEAD(self) -> None:  # noqa: N802 - stdlib naming
        self._handle_safe(head_only=True)

    def _method_not_allowed(self) -> None:
        # Drain any request body so closing the connection does not reset it
        # before the client has read the 405 response (notably on Windows).
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except (TypeError, ValueError):
            length = 0
        if length > 0:
            try:
                self.rfile.read(min(length, 1024 * 1024))
            except Exception:  # noqa: BLE001 - best effort drain
                pass
        self._send_json(405, {"ok": False, "error": "method not allowed"},
                        extra_headers={"Allow": "GET, HEAD"})

    do_POST = _method_not_allowed  # noqa: N815
    do_PUT = _method_not_allowed  # noqa: N815
    do_PATCH = _method_not_allowed  # noqa: N815
    do_DELETE = _method_not_allowed  # noqa: N815
    do_OPTIONS = _method_not_allowed  # noqa: N815
    do_TRACE = _method_not_allowed  # noqa: N815

    def __getattr__(self, name: str) -> Any:
        # Any other HTTP method (e.g. PROPFIND/FOO) is also 405, never 501.
        if name.startswith("do_"):
            return self._method_not_allowed
        raise AttributeError(name)


def make_server(logs_dir: str | Path, host: str = DEFAULT_HOST, port: int = DEFAULT_PORT,
                days: int = DEFAULT_DAYS) -> tuple[ThreadingHTTPServer, int]:
    """Create (but do not start) the read-only HTTP server.

    Returns ``(server, actual_port)``; with ``port=0`` the OS picks a free port
    and ``actual_port`` reports it. The default host is 127.0.0.1: the server
    only listens on 0.0.0.0 (or any other address) when the caller passes it
    explicitly. Stop it with ``server.shutdown(); server.server_close()``.
    """
    if not isinstance(host, str) or not host.strip():
        raise ValueError("host 不能为空（默认 127.0.0.1）")
    try:
        wanted_port = int(port)
    except (TypeError, ValueError):
        raise ValueError(f"port 必须是 0..65535 的整数：{port!r}") from None
    if wanted_port < 0 or wanted_port > 65535:
        raise ValueError(f"port 必须在 0..65535 之间：{port!r}")
    server = ThreadingHTTPServer((host.strip(), wanted_port), _NetOpsHandler)
    server.daemon_threads = True
    server.logs_dir = Path(logs_dir)  # type: ignore[attr-defined]
    server.days = int(days)  # type: ignore[attr-defined]
    actual_port = int(server.server_address[1])
    return server, actual_port


def serve_web(logs_dir: str | Path, host: str = DEFAULT_HOST, port: int = DEFAULT_PORT,
              days: int = DEFAULT_DAYS) -> int:
    """Run the read-only console until interrupted (Ctrl+C) and return 0."""
    server, actual_port = make_server(logs_dir, host=host, port=port, days=days)
    shown_host = host.strip()
    if ":" in shown_host and not shown_host.startswith("["):
        shown_host = f"[{shown_host}]"
    print(f"NetOps 只读 Web 控制台: http://{shown_host}:{actual_port}/", flush=True)
    print("按 Ctrl+C 退出。", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        try:
            server.server_close()
        except Exception:  # noqa: BLE001 - best-effort cleanup
            pass
    return 0
