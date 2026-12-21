"""One-click diagnostic bundle export (``netops.bundle.v1``).

Collects a single incident into a self-contained ZIP archive that can be sent to
a colleague for troubleshooting: the full incident, rendered HTML reports, the
evidence JSON documents, pcap attachment, execution backups, linked retest /
parent incidents, matching audit lines, and a Chinese README summary.

The exporter only reads local files below ``logs_dir`` (plus the pcap file and
backup files explicitly referenced by the incident). Missing optional files are
recorded in the manifest ``skipped`` list instead of raising, so a bundle can
still be produced for old or incomplete incidents.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import re
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any, Iterable

from . import __version__

SCHEMA = "netops.bundle.v1"
#: Attachments larger than this are not copied into the bundle.
MAX_ATTACHMENT_BYTES = 200 * 1024 * 1024

_UNSAFE_CHARS = re.compile(r"[^0-9A-Za-z._-]")
_FALLBACK_ID = "incident"


# ---------------------------- small helpers ----------------------------


def _now_iso() -> str:
    return _dt.datetime.now().astimezone().isoformat(timespec="seconds")


def _now_stamp() -> str:
    return _dt.datetime.now().strftime("%Y%m%d-%H%M%S")


def _safe_name(value: Any, fallback: str = "item", max_len: int = 80) -> str:
    """Sanitize *value* to an ASCII token made of ``[0-9A-Za-z._-]`` only.

    No path separators survive, leading/trailing dots or dashes are stripped so
    the result can never be ``..`` or a hidden path segment, and repeated dots
    are collapsed.
    """
    text = "" if value is None else str(value)
    text = _UNSAFE_CHARS.sub("_", text)
    text = text.strip("._-")
    text = re.sub(r"\.{2,}", ".", text)
    if len(text) > max_len:
        text = text[:max_len].rstrip("._-")
    return text or fallback


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _safe_basename(value: Any, fallback: str = "file") -> str:
    """Keep a readable basename (Unicode allowed) that is safe as one zip segment.

    Directory components are dropped; control characters and Windows-illegal
    characters are removed, leading dots / repeated dots are stripped and an
    empty or dot-only name falls back to *fallback*.
    """
    raw = "" if value is None else str(value)
    raw = raw.replace("\\", "/").rstrip("/")
    raw = raw.split("/")[-1] if raw else ""
    raw = re.sub(r"[\x00-\x1f\x7f]", "", raw).strip()
    raw = re.sub(r'[<>:"|?*]', "_", raw)
    raw = raw.lstrip(".")
    raw = re.sub(r"\.{2,}", ".", raw)
    raw = raw.rstrip(" .")
    return raw or fallback


def _is_safe_arcname(name: str) -> bool:
    """True when *name* is a relative POSIX path without ``..`` or drive/root prefix."""
    if not isinstance(name, str) or not name:
        return False
    if name.startswith("/") or "\\" in name or ":" in name or "\x00" in name:
        return False
    parts = name.split("/")
    return all(part not in ("", ".", "..") for part in parts)


def _unique_arcname(used: set[str], name: str) -> str:
    """Return *name* or a ``-1``/``-2`` suffixed variant not present in *used*."""
    if name not in used:
        return name
    p = PurePosixPath(name)
    parent = "" if str(p.parent) == "." else str(p.parent)
    stem, suffix = p.stem, p.suffix
    n = 1
    while True:
        candidate = f"{parent}/{stem}-{n}{suffix}" if parent else f"{stem}-{n}{suffix}"
        if candidate not in used:
            return candidate
        n += 1


def _json_bytes(value: Any) -> bytes:
    try:
        text = json.dumps(value, ensure_ascii=False, indent=2, default=str)
    except Exception:
        text = json.dumps(str(value), ensure_ascii=False)
    return (text + "\n").encode("utf-8")


def _read_json(path: Path) -> tuple[Any, str | None]:
    """Read JSON from *path*; return ``(data, None)`` or ``(None, error)``."""
    try:
        return json.loads(path.read_text(encoding="utf-8")), None
    except Exception as exc:  # missing, unreadable or malformed are all non-fatal
        return None, f"{type(exc).__name__}: {exc}"


def _str_items(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(item) for item in value if item is not None]


def _as_path(raw: Any) -> Path | None:
    if raw is None or isinstance(raw, (list, dict, tuple, set)):
        return None
    text = str(raw).strip()
    if not text or "\x00" in text:
        return None
    try:
        return Path(text)
    except (OSError, ValueError):
        return None


def _resolve_file(raw: Any, logs_dir: Path) -> Path | None:
    """Resolve a file referenced by an incident (absolute, logs-relative or cwd-relative)."""
    p = _as_path(raw)
    if p is None:
        return None
    candidates: list[Path] = []
    name = p.name
    if p.is_absolute():
        candidates.append(p)
        if name:
            candidates.append(logs_dir / name)
            candidates.append(logs_dir / "pcap" / name)
            candidates.append(logs_dir / "backups" / name)
    else:
        candidates.extend([
            logs_dir / p,
            logs_dir.parent / p,
            Path.cwd() / p,
        ])
        if name:
            candidates.extend([
                logs_dir / "pcap" / name,
                logs_dir / "backups" / name,
                logs_dir / name,
            ])
    for candidate in candidates:
        try:
            if candidate.is_file():
                return candidate
        except (OSError, ValueError):
            continue
    return None


# ---------------------------- secret redaction ----------------------------
#
# Exported bundles and reports are shared with colleagues, so known secrets
# must not be copied out verbatim.  The original incident below
# ``logs/incidents`` is never modified (it stays available locally for
# diagnosis); every exported copy is produced from a redacted deep copy.
# Redaction is best-effort and pattern based -- see SECURITY.md and the note
# written into the README of every bundle.

REDACTED = "<REDACTED>"

_SENSITIVE_KEYS = frozenset({
    "password", "passwd", "pwd", "passphrase", "secret", "token",
    "community", "snmp_community", "credential", "credentials",
    "api_key", "apikey", "access_key", "accesskey",
    "private_key", "privatekey", "auth_key", "authkey", "priv_key", "privkey",
    "shared_key", "sharedkey", "shared_secret", "sharedsecret",
    "secret_key", "secretkey", "pre_shared_key", "pre_shared_secret",
})
_SENSITIVE_KEY_SUFFIXES = (
    "_password", "_passwd", "_pwd", "_passphrase", "_secret", "_token",
    "_community", "_api_key", "_apikey", "_access_key", "_accesskey",
    "_private_key", "_privatekey", "_auth_key", "_authkey", "_priv_key",
    "_privkey", "_shared_key", "_sharedkey", "_shared_secret", "_sharedsecret",
    "_credential", "_credentials",
)

# Policy keywords that may follow a standalone ``password`` line without being
# a secret (e.g. ``password expire 0`` / ``password history record number 0``).
_PASSWORD_POLICY_HEADS = frozenset({
    "simple", "cipher", "history", "expire", "expiry", "policy", "complexity",
    "length", "composition", "min-length", "max-length", "aging", "control",
    "recovery", "prompt", "attribute", "change", "update", "interval",
    "management", "secure", "reversible", "irreversible", "irreversible-cipher",
})

# Config-line rules: replace only the secret token, keeping user names, mode
# keywords, RO/RW etc. so exported evidence still shows what was found.
_LINE_SECRET_RULES: list[tuple[re.Pattern[str], str]] = [
    # Huawei/H3C local user + AAA and Cisco/Ruijie/Junos user credentials.
    # Patterns are intentionally unanchored: compliance finding details embed
    # config lines inside prose ("...例如：local-user admin password simple X").
    (re.compile(r"(?P<pre>\s*local-user\s+\S+\s+password\s+(?:(?:irreversible-cipher|simple|cipher|hash)\s+)?)\S.*$", re.I), r"\g<pre>" + REDACTED),
    (re.compile(r"(?P<pre>\s*set\s+authentication\s+password\s+(?:(?:simple|cipher)\s+)?)\S.*$", re.I), r"\g<pre>" + REDACTED),
    (re.compile(r"(?P<pre>\s*username\s+\S+.*?\bpassword\s+(?:\d+\s+)?)\S.*$", re.I), r"\g<pre>" + REDACTED),
    (re.compile(r"(?P<pre>\s*username\s+\S+.*?\bsecret\s+(?:\d+\s+)?)\S.*$", re.I), r"\g<pre>" + REDACTED),
    (re.compile(r"(?P<pre>\s*enable\s+password\s+(?:\d+\s+)?)\S.*$", re.I), r"\g<pre>" + REDACTED),
    (re.compile(r"(?P<pre>\s*enable\s+secret\s+(?:\d+\s+)?)\S.*$", re.I), r"\g<pre>" + REDACTED),
    # SNMP v1/v2c community strings (Huawei/H3C/Cisco/Ruijie/Junos/generic).
    (re.compile(r"(?P<pre>\s*(?:(?:undo|no)\s+)?snmp-agent\s+community\s+(?:(?:read|write)\s+)?(?:(?:mib-view|acl)\s+\S+\s+)*(?:(?:cipher|simple)\s+)?)(?P<secret>\S+)(?P<post>.*)$", re.I), r"\g<pre>" + REDACTED + r"\g<post>"),
    (re.compile(r"(?P<pre>\s*(?:(?:undo|no)\s+)?snmp-server\s+community\s+)(?P<secret>\S+)(?P<post>.*)$", re.I), r"\g<pre>" + REDACTED + r"\g<post>"),
    (re.compile(r"(?P<pre>\s*(?:(?:undo|no)\s+)?set\s+snmp\s+community\s+)(?P<secret>\S+)(?P<post>.*)$", re.I), r"\g<pre>" + REDACTED + r"\g<post>"),
    (re.compile(r"(?P<pre>\s*(?:(?:undo|no)\s+)?snmp\s+community\s+)(?P<secret>\S+)(?P<post>.*)$", re.I), r"\g<pre>" + REDACTED + r"\g<post>"),
    # SNMPv3 USM auth/priv secrets.
    (re.compile(r"(?P<pre>\b(?:authentication-mode|privacy-mode)\s+\S+\s+(?:(?:cipher|simple)\s+)?)(?P<secret>\S+)", re.I), r"\g<pre>" + REDACTED),
    (re.compile(r"(?P<pre>\bauth(?:entication)?\s+(?:md5|sha(?:-?\d+)?)\s+)(?P<secret>\S+)", re.I), r"\g<pre>" + REDACTED),
    (re.compile(r"(?P<pre>\bpriv(?:acy)?\s+(?:des|3des|aes(?:\s+\d+)?)\s+(?:\d+\s+)?)(?P<secret>\S+)", re.I), r"\g<pre>" + REDACTED),
    # Shared keys / pre-shared keys / NTP keys.
    (re.compile(r"(?P<pre>\b(?:shared-key|pre-shared-key|key-string|authentication-key|encryption-key|auth-key|priv-key)\s+(?:(?:cipher|simple)\s+)?)(?P<secret>\S+)", re.I), r"\g<pre>" + REDACTED),
    (re.compile(r"(?P<pre>\b(?:snmp-agent|radius-server|hwtacacs-server|tacacs-server|ntp-service)\b[^\n]*?\b(?:cipher|simple)\s+)(?P<secret>\S+)", re.I), r"\g<pre>" + REDACTED),
    # Junos password stanzas.
    (re.compile(r"(?P<pre>\bplain-text-password(?:-value)?\s+)(?P<secret>\S.*)$", re.I), r"\g<pre>" + REDACTED),
    (re.compile(r"(?P<pre>\bencrypted-password\s+)(?P<secret>\S.*)$", re.I), r"\g<pre>" + REDACTED),
]

_STANDALONE_PASSWORD_RE = re.compile(
    r"(?P<pre>\s*password\s+(?:(?:simple|cipher)\s+|\d+\s+)?)(?P<rest>\S.*)$", re.I)
_GENERIC_COMMUNITY_RE = re.compile(
    r"(?P<pre>\bcommunity\s+)(?!(?:read|write|cipher|simple|acl|mib-view|view|ro|rw|version|string)\b)(?P<secret>\S+)", re.I)
_SNMP_VERSION_SECRET_RE = re.compile(r"(?P<pre>\bversion\s+(?:1|2c)\s+)(?P<secret>\S+)", re.I)
_SNMP_SECURITYNAME_RE = re.compile(r"(?P<pre>\bsecurityname\s+)(?P<secret>\S+)", re.I)
_INLINE_KV_SECRET_RE = re.compile(
    r"(?P<pre>\b(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key|"
    r"private[_-]?key|auth[_-]?key|priv[_-]?key|snmp[_-]?community|community)\b[\"']?\s*[=:]\s*)"
    r"(?P<quote>[\"']?)(?P<secret>[^\s,;\"'}]+)(?P=quote)", re.I)
_URL_USERINFO_RE = re.compile(r"(?P<pre>\b[a-z][a-z0-9+.-]*://[^/\s:@]+:)(?P<secret>[^@\s/]+)(?P<post>@)", re.I)
_BARE_USERINFO_RE = re.compile(
    r"(?P<pre>(?:^|[\s\"'=(])(?P<user>[^/\s:@\"'()]+):)(?P<secret>[^@\s/\"'()]+)(?P<post>@)")
_SCHEME_LIKE_USERINFO = frozenset({
    "ssh", "file", "snmp", "http", "https", "socks", "socks5", "socks5h", "socks4",
    "socks4a", "mailto", "tel", "ftp", "ftps", "ws", "wss", "tcp", "udp", "smb",
    "ldap", "ldaps", "rtsp", "mstsc", "rdp",
})
_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----.*?-----END \1-----", re.S)


def _norm_key(key: Any) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(key).lower()).strip("_")


def _is_sensitive_key(key: Any) -> bool:
    k = _norm_key(key)
    return k in _SENSITIVE_KEYS or k.endswith(_SENSITIVE_KEY_SUFFIXES)


def _redact_bare_userinfo(m: re.Match[str]) -> str:
    if m.group("user").lower() in _SCHEME_LIKE_USERINFO:
        return m.group(0)
    return m.group("pre") + REDACTED + m.group("post")


def _redact_line(line: str) -> str:
    if not line:
        return line
    for pattern, repl in _LINE_SECRET_RULES:
        line = pattern.sub(repl, line)
    m = _STANDALONE_PASSWORD_RE.search(line)
    if m:
        rest = m.group("rest").strip()
        head = rest.split(None, 1)[0].lower() if rest else ""
        if head not in _PASSWORD_POLICY_HEADS:
            line = line[:m.start()] + m.group("pre") + REDACTED
    low = line.lower()
    if "snmp" in low or low.lstrip().startswith("set "):
        line = _GENERIC_COMMUNITY_RE.sub(lambda mm: mm.group("pre") + REDACTED, line)
    if "snmp" in low:
        line = _SNMP_VERSION_SECRET_RE.sub(lambda mm: mm.group("pre") + REDACTED, line)
        line = _SNMP_SECURITYNAME_RE.sub(lambda mm: mm.group("pre") + REDACTED, line)
    line = _INLINE_KV_SECRET_RE.sub(
        lambda mm: mm.group("pre") + mm.group("quote") + REDACTED + mm.group("quote"), line)
    line = _URL_USERINFO_RE.sub(lambda mm: mm.group("pre") + REDACTED + mm.group("post"), line)
    line = _BARE_USERINFO_RE.sub(_redact_bare_userinfo, line)
    return line


def redact_text(text: str) -> str:
    """Redact known secret patterns from free-form text (config, logs, notes)."""
    if not isinstance(text, str) or not text:
        return text
    text = _PEM_PRIVATE_KEY_RE.sub(
        lambda m: f"-----BEGIN {m.group(1)}-----\n{REDACTED}\n-----END {m.group(1)}-----", text)
    return "\n".join(_redact_line(line) for line in text.split("\n"))


def _blank_value(value: Any) -> tuple[Any, int]:
    if isinstance(value, dict):
        out: dict[Any, Any] = {}
        count = 0
        for key, item in value.items():
            blank, n = _blank_value(item)
            out[key] = blank
            count += n
        return out, count
    if isinstance(value, list):
        items: list[Any] = []
        count = 0
        for item in value:
            blank, n = _blank_value(item)
            items.append(blank)
            count += n
        return items, count
    if isinstance(value, tuple):
        items, count = _blank_value(list(value))
        return tuple(items), count
    if value is None:
        return None, 0
    return REDACTED, 1


def _redact_value(value: Any) -> tuple[Any, int]:
    if isinstance(value, dict):
        out: dict[Any, Any] = {}
        count = 0
        for key, item in value.items():
            if _is_sensitive_key(key):
                blank, n = _blank_value(item)
                out[key] = blank
                count += n
            else:
                red, n = _redact_value(item)
                out[key] = red
                count += n
        return out, count
    if isinstance(value, list):
        items: list[Any] = []
        count = 0
        for item in value:
            red, n = _redact_value(item)
            items.append(red)
            count += n
        return items, count
    if isinstance(value, tuple):
        items, count = _redact_value(list(value))
        return tuple(items), count
    if isinstance(value, str):
        new = redact_text(value)
        return new, (1 if new != value else 0)
    return value, 0


def redact_secrets(value: Any) -> Any:
    """Return a deep copy of *value* with known secrets replaced by ``<REDACTED>``.

    Sensitive mapping keys (``password`` / ``secret`` / ``community`` /
    ``token`` ...) are blanked entirely.  Strings everywhere else -- raw
    config text in ``intent.config``, security line lists, notes, error
    messages, backup/audit records -- are scrubbed line by line.  Values
    without known secret patterns are returned unchanged.
    """
    return _redact_value(value)[0]


def _redact_json_bytes(data: bytes) -> tuple[bytes, int]:
    """Redact a JSON document stored as bytes; non-JSON falls back to text."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return data, 0
    try:
        parsed = json.loads(text)
    except Exception:
        new = redact_text(text)
        return (new.encode("utf-8"), 1) if new != text else (data, 0)
    red, count = _redact_value(parsed)
    if not count:
        return data, 0
    return _json_bytes(red), count


def _redact_jsonl(data: bytes) -> tuple[bytes, int]:
    """Redact newline-delimited JSON records (audit slice) line by line."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return data, 0
    out_lines: list[str] = []
    count = 0
    for line in text.splitlines():
        if not line.strip():
            out_lines.append(line)
            continue
        try:
            record = json.loads(line)
        except Exception:
            new = redact_text(line)
            if new != line:
                count += 1
            out_lines.append(new)
            continue
        red, n = _redact_value(record)
        if n:
            count += n
            out_lines.append(json.dumps(red, ensure_ascii=False))
        else:
            out_lines.append(line)
    return ("\n".join(out_lines) + "\n").encode("utf-8"), count


# ---------------------------- incident field helpers ----------------------------


def _decision(incident: dict[str, Any]) -> dict[str, Any]:
    dec = incident.get("decision")
    return dec if isinstance(dec, dict) else {}


def _evidence(incident: dict[str, Any]) -> dict[str, Any]:
    ev = incident.get("evidence")
    return ev if isinstance(ev, dict) else {}


def _linked_ids(incident: dict[str, Any]) -> list[str]:
    """Raw ids of this incident and every linked retest / parent incident."""
    ids: list[str] = []

    def add(value: Any) -> None:
        if isinstance(value, (str, int)) and not isinstance(value, bool):
            text = str(value).strip()
            if text and text not in ids:
                ids.append(text)

    add(incident.get("id"))
    retests = incident.get("retests")
    if isinstance(retests, list):
        for item in retests:
            if isinstance(item, dict):
                add(item.get("incident_id"))
                if not item.get("incident_id"):
                    add(item.get("new_incident_id"))
    add(incident.get("retest_of"))
    return ids


def _related_ids(incident: dict[str, Any]) -> list[str]:
    own = str(incident.get("id") or "").strip()
    return [i for i in _linked_ids(incident) if i != own]


def _plain_incident_id(raw: str) -> bool:
    """Reject linked ids that try to escape ``logs/incidents``."""
    if not raw or raw in (".", "..") or any(c in raw for c in ("/", "\\", ":", "\x00")):
        return False
    try:
        return Path(raw).name == raw
    except (OSError, ValueError):
        return False


# ---------------------------- collectors ----------------------------


def _render_report(incident: dict[str, Any]) -> tuple[str | None, str | None]:
    try:
        from .audit import report_html  # local import: bundle stays usable if audit changes
        html = report_html(incident)
    except Exception as exc:
        return None, f"生成 HTML 报告失败: {type(exc).__name__}: {exc}"
    if not isinstance(html, str) or not html:
        return None, "生成 HTML 报告失败: report_html 返回空内容"
    return html, None


def _collect_audit(logs_dir: Path, linked: Iterable[str]) -> tuple[bytes | None, list[dict[str, str]]]:
    skipped: list[dict[str, str]] = []
    linked_set = set(linked)
    log = logs_dir / "audit.jsonl"
    if not log.is_file():
        skipped.append({"path": "audit/audit.jsonl", "reason": "audit.jsonl 不存在，未包含审计记录"})
        return None, skipped
    try:
        text = log.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        skipped.append({"path": "audit/audit.jsonl", "reason": f"audit.jsonl 无法读取: {exc}"})
        return None, skipped
    kept: list[str] = []
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except Exception:
            continue  # tolerate damaged / partial audit lines
        if isinstance(record, dict) and str(record.get("incident_id")) in linked_set:
            kept.append(line)
    if not kept:
        skipped.append({"path": "audit/audit.jsonl", "reason": "没有与本记录（含关联复测）匹配的审计行"})
        return None, skipped
    return ("\n".join(kept) + "\n").encode("utf-8"), skipped


def _backup_refs(incident: dict[str, Any]) -> list[Any]:
    refs: list[Any] = []
    execution = incident.get("execution")
    if isinstance(execution, dict):
        refs.append(execution.get("backup_file"))
    log = incident.get("execution_log")
    if isinstance(log, list):
        for event in log:
            if isinstance(event, dict):
                result = event.get("result")
                if isinstance(result, dict):
                    refs.append(result.get("backup_file"))
    return refs


def _attachment_ref(incident: dict[str, Any]) -> Any:
    pcap = _evidence(incident).get("pcap")
    if isinstance(pcap, dict):
        meta = pcap.get("meta")
        if isinstance(meta, dict):
            return meta.get("file")
    return None


def _evidence_detail(key: str, value: Any) -> str:
    if isinstance(value, dict):
        if key == "endpoint":
            meta = value.get("meta") if isinstance(value.get("meta"), dict) else {}
            link = value.get("link") if isinstance(value.get("link"), dict) else {}
            adapters = link.get("adapters") if isinstance(link.get("adapters"), list) else []
            host = meta.get("host") or "未知主机"
            return f"主机 {host}，网卡 {len(adapters)} 个"
        if key == "device":
            meta = value.get("meta") if isinstance(value.get("meta"), dict) else {}
            parts = [str(meta.get("device") or "未知设备")]
            if meta.get("vendor_label") or meta.get("vendor"):
                parts.append(str(meta.get("vendor_label") or meta.get("vendor")))
            if meta.get("version"):
                parts.append(str(meta.get("version")))
            return "，".join(parts)
        if key == "pcap":
            meta = value.get("meta") if isinstance(value.get("meta"), dict) else {}
            convs = value.get("conversations") if isinstance(value.get("conversations"), list) else []
            experts = value.get("experts") if isinstance(value.get("experts"), list) else []
            return f"包数 {meta.get('packets', 0)}，会话 {len(convs)} 个，专家发现 {len(experts)} 条"
        if key == "capture":
            return f"接口 {value.get('interface') or '默认'}，包数 {value.get('packets', 0)}，文件 {value.get('out') or '无'}"
        return f"{len(value)} 个字段"
    if isinstance(value, list):
        return f"{len(value)} 项"
    return "（未随包附带）"


# ---------------------------- README ----------------------------


def _build_readme(
    incident: dict[str, Any],
    file_list: list[str],
    skipped: list[dict[str, str]],
    evidence_files: dict[str, str],
    related_ids: list[str],
) -> str:
    inc = incident if isinstance(incident, dict) else {}
    dec = _decision(inc)
    ev = _evidence(inc)
    lines: list[str] = [
        "NetOps 诊断包",
        "==============",
        "",
        f"记录编号: {inc.get('id') or '未知'}",
        f"生成时间: {_now_iso()}",
        f"记录时间: {inc.get('ts') or '未知'}",
        f"触发方式: {inc.get('trigger') or '未知'}",
        "",
        "一、诊断结论",
        "------------",
        f"诊断: {dec.get('diagnosis') or '未知'}",
        f"可信度: {dec.get('confidence') or '未知'}",
        f"建议动作: {dec.get('action') or '无'}",
        f"回滚方案: {dec.get('rollback_plan') or '无'}",
        f"需人工确认: {'是' if dec.get('requires_approval', True) else '否'}",
        "",
        "判断依据:",
    ]
    evidence_lines = _str_items(dec.get("evidence"))
    if evidence_lines:
        lines.extend(f"  - {item}" for item in evidence_lines)
    else:
        lines.append("  （无）")
    lines.extend(["", "处理建议:"])
    advice = _str_items(dec.get("advice"))
    if advice:
        lines.extend(f"  {idx}. {item}" for idx, item in enumerate(advice, 1))
    else:
        lines.append("  （无）")
    lines.extend(["", "二、证据摘要", "------------"])
    if ev:
        for key, value in ev.items():
            arc = evidence_files.get(key)
            detail = _evidence_detail(key, value)
            suffix = f" -> {arc}" if arc else ""
            lines.append(f"  - {key}: {detail}{suffix}")
    else:
        lines.append("  （记录中没有证据数据）")
    execution = inc.get("execution")
    log = inc.get("execution_log")
    has_log = isinstance(log, list) and bool(log)
    if isinstance(execution, dict) or has_log:
        lines.extend(["", "三、执行情况", "------------"])
        if isinstance(execution, dict):
            lines.extend([
                f"动作: {execution.get('action') or '无'}",
                f"状态: {execution.get('status') or '未知'}",
                f"说明: {execution.get('detail') or '无'}",
                f"备份文件: {execution.get('backup_file') or '无'}",
            ])
        if has_log:
            lines.append(f"执行时间线条目: {len(log)} 条（详见 incident.json 的 execution_log）")

    # 关联记录
    if related_ids:
        lines.extend(["", "关联记录", "--------"])
        for rid in related_ids:
            lines.append(f"  - {rid}")
        lines.append("（关联记录的完整内容见 related/ 目录）")

    lines.extend(["", "诊断包文件清单", "--------------"])
    lines.extend(f"  - {name}" for name in file_list)
    if skipped:
        lines.extend(["", "未打包的可选内容", "----------------"])
        for item in skipped:
            lines.append(f"  - {item.get('path', '?')}: {item.get('reason', '')}")
    lines.extend([
        "",
        "说明",
        "----",
        "本诊断包由 NetOps 自动导出，包含完整的记录 JSON、HTML 报告、证据数据、",
        "抓包附件、执行备份和关联复测记录。可将本压缩包直接发送给同事协助排查：",
        "解压后双击 report.html 即可用浏览器查看完整报告，无需安装 NetOps。",
        "",
        "脱敏说明",
        "--------",
        "为便于对外分享，本诊断包导出副本中的已知敏感值（SNMP community、明文/可逆口令、",
        "SNMPv3 认证/加密密钥、代理 URL 凭据、备份/审计记录中的同类字段等）已替换为 <REDACTED>；",
        "原始记录仍保留在本机 NetOps 的 logs/ 目录中，未被修改。",
        "抓包附件（attachments/pcap/）是原始二进制，未做脱敏，可能包含明文口令、Cookie/token、",
        "SNMP community 等载荷；分享前请确认接收方可信，或移除该附件。",
        "脱敏是尽力而为的模式匹配，分享前仍请人工检查。",
        "",
    ])
    return "\n".join(lines)


# ---------------------------- export ----------------------------


def _open_unique_zip(out_dir: Path, base: str) -> tuple[Path, zipfile.ZipFile]:
    n = 0
    while True:
        name = f"{base}.zip" if n == 0 else f"{base}-{n}.zip"
        candidate = out_dir / name
        try:
            return candidate, zipfile.ZipFile(candidate, "x", compression=zipfile.ZIP_DEFLATED)
        except FileExistsError:
            n += 1


def export_bundle(
    incident: dict[str, Any],
    logs_dir: str | Path,
    out_dir: str | Path | None = None,
) -> Path:
    """Export *incident* and everything related into a ZIP diagnostic bundle.

    Parameters
    ----------
    incident:
        A loaded incident dict (as stored in ``logs/incidents/<id>.json``).
    logs_dir:
        The NetOps logs directory (usually ``netops/logs``). Missing optional
        files below it are tolerated and recorded in ``manifest.json``.
    out_dir:
        Destination directory; defaults to ``logs_dir/bundles``.

    Returns the path of the newly created ZIP. Existing archives are never
    overwritten (a ``-1`` / ``-2`` suffix is appended instead).

    Known secrets (SNMP communities, plaintext/reversible passwords, SNMPv3
    auth/priv keys, proxy URL credentials, sensitive dict keys ...) are
    replaced with ``<REDACTED>`` in every exported copy; the caller's incident
    dict and the local incident files are not modified.  Raw pcap attachments
    are copied unchanged (binary payloads cannot be scrubbed).
    """
    raw_inc: dict[str, Any] = incident if isinstance(incident, dict) else {}
    inc, redact_count = _redact_value(raw_inc)
    logs = Path(logs_dir)
    out = Path(out_dir) if out_dir is not None else logs / "bundles"
    out.mkdir(parents=True, exist_ok=True)

    dec = _decision(inc)
    diagnosis = dec.get("diagnosis") or "未知"
    action = dec.get("action")
    raw_id = raw_inc.get("id")
    safe_id = _safe_name(raw_id, _FALLBACK_ID)
    related_ids = _related_ids(raw_inc)
    linked_ids = _linked_ids(raw_inc)

    entries: list[tuple[str, bytes]] = []
    used: set[str] = set()
    skipped: list[dict[str, str]] = []
    evidence_files: dict[str, str] = {}

    def add(arcname: str, data: bytes) -> str:
        if not _is_safe_arcname(arcname):
            raise ValueError(f"unsafe arcname: {arcname!r}")
        used.add(arcname)
        entries.append((arcname, data))
        return arcname

    # 1) Core documents
    add("incident.json", _json_bytes(inc))
    report_text, report_err = _render_report(inc)
    if report_text is not None:
        add("report.html", report_text.encode("utf-8"))
    else:
        skipped.append({"path": "report.html", "reason": report_err or "生成 HTML 报告失败"})

    # 2) Evidence JSON documents
    for key, value in _evidence(inc).items():
        if not isinstance(value, (dict, list)):
            continue
        base_name = _safe_name(key, "evidence")
        arcname = _unique_arcname(used, f"evidence/{base_name}.json")
        add(arcname, _json_bytes(value))
        evidence_files[key] = arcname

    # 3) Audit lines for this incident + linked retests/parent
    audit_bytes, audit_skipped = _collect_audit(logs, linked_ids)
    skipped.extend(audit_skipped)
    if audit_bytes is not None:
        audit_bytes, n = _redact_jsonl(audit_bytes)
        redact_count += n
        add("audit/audit.jsonl", audit_bytes)

    # 4) pcap attachment (max 200 MB)
    att_ref = _attachment_ref(raw_inc)
    if att_ref not in (None, ""):
        raw_text = str(att_ref).replace("\\", "/").rstrip("/")
        raw_base = raw_text.split("/")[-1] if raw_text else ""
        att_base = _safe_basename(raw_base, "capture.pcap")
        tentative = _unique_arcname(used, f"attachments/pcap/{att_base}")
        resolved = _resolve_file(att_ref, logs)
        if resolved is None:
            skipped.append({"path": tentative, "reason": f"抓包附件不存在或不可读: {att_ref}"})
        else:
            try:
                size = resolved.stat().st_size
            except OSError as exc:
                skipped.append({"path": tentative, "reason": f"抓包附件无法读取: {exc}"})
            else:
                if size > MAX_ATTACHMENT_BYTES:
                    skipped.append({
                        "path": tentative,
                        "reason": f"抓包附件过大（{size} 字节 > 上限 {MAX_ATTACHMENT_BYTES} 字节），未打包",
                    })
                else:
                    try:
                        data = resolved.read_bytes()
                    except OSError as exc:
                        skipped.append({"path": tentative, "reason": f"抓包附件无法读取: {exc}"})
                    else:
                        add(tentative, data)

    # 5) Execution backups referenced by execution / execution_log
    seen_backups: set[Path] = set()
    for ref in _backup_refs(raw_inc):
        if ref in (None, ""):
            continue
        resolved = _resolve_file(ref, logs)
        if resolved is None:
            raw_path = _as_path(ref)
            raw_base = raw_path.name if raw_path is not None else str(ref)
            base = _safe_basename(raw_base, "backup.json")
            if not base.lower().endswith(".json"):
                base += ".json"
            skipped.append({"path": f"backups/{base}", "reason": f"备份文件不存在或不可读: {ref}"})
            continue
        try:
            key = resolved.resolve()
        except OSError:
            key = resolved
        if key in seen_backups:
            continue
        seen_backups.add(key)
        base = _safe_basename(resolved.name, "backup.json")
        if not base.lower().endswith(".json"):
            base += ".json"
        arcname = _unique_arcname(used, f"backups/{base}")
        try:
            data = resolved.read_bytes()
        except OSError as exc:
            skipped.append({"path": arcname, "reason": f"备份文件无法读取: {exc}"})
            continue
        data, n = _redact_json_bytes(data)
        redact_count += n
        add(arcname, data)

    # 6) Related retest/parent incidents
    inc_dir = logs / "incidents"
    for rid in related_ids:
        safe_rid = _safe_name(rid, "related")
        if not _plain_incident_id(rid):
            skipped.append({"path": f"related/{safe_rid}.json", "reason": f"关联记录 id 含非法路径字符，未读取: {rid}"})
            continue
        rel_file = inc_dir / f"{rid}.json"
        if not rel_file.is_file():
            skipped.append({"path": f"related/{safe_rid}.json", "reason": f"关联记录不存在: {rid}"})
            continue
        rel_inc, rel_err = _read_json(rel_file)
        if not isinstance(rel_inc, dict):
            skipped.append({"path": f"related/{safe_rid}.json", "reason": f"关联记录无法解析: {rel_err or '不是 JSON 对象'}"})
            continue
        json_arc = _unique_arcname(used, f"related/{safe_rid}.json")
        rel_red, n = _redact_value(rel_inc)
        redact_count += n
        add(json_arc, _json_bytes(rel_red))
        rel_html, rel_html_err = _render_report(rel_red)
        if rel_html is not None:
            stem = json_arc[: -len(".json")]
            add(stem + ".html", rel_html.encode("utf-8"))
        else:
            stem = json_arc[: -len(".json")]
            skipped.append({"path": stem + ".html", "reason": rel_html_err or "生成关联记录 HTML 失败"})

    # 7) Write content, then README (needs the file list), then manifest last.
    # Redact any secret-looking text in skip reasons as well (they can echo
    # incident-supplied paths/ids).
    skipped = [
        dict(item, reason=redact_text(str(item.get("reason") or "")))
        if isinstance(item, dict) else item
        for item in skipped
    ]
    stamp = _now_stamp()
    base_name = f"NetOps-{safe_id}-bundle-{stamp}"
    target, zf = _open_unique_zip(out, base_name)
    files: list[dict[str, Any]] = []
    try:
        for arcname, data in entries:
            zf.writestr(arcname, data)
            files.append({"path": arcname, "size": len(data), "sha256": _sha256(data)})
        planned = [arc for arc, _ in entries] + ["README.txt", "manifest.json"]
        readme_text = _build_readme(inc, planned, skipped, evidence_files, related_ids)
        readme_bytes = readme_text.encode("utf-8")
        zf.writestr("README.txt", readme_bytes)
        files.append({"path": "README.txt", "size": len(readme_bytes), "sha256": _sha256(readme_bytes)})
        manifest = {
            "schema": SCHEMA,
            "created": _now_iso(),
            "incident_id": raw_id,
            "diagnosis": diagnosis,
            "action": action,
            "app_version": __version__,
            "files": files,
            "skipped": skipped,
            "redaction": {
                "schema": "netops.redaction.v1",
                "applied": True,
                "replacements": redact_count,
                "replacement_token": REDACTED,
                "pcap_attachment_redacted": False,
                "note": "导出副本中的已知敏感值已替换为 <REDACTED>；原始本地记录未修改；"
                        "抓包附件为原始二进制、未脱敏，可能含明文敏感载荷。",
            },
        }
        zf.writestr("manifest.json", _json_bytes(manifest))
        zf.close()
    except BaseException:
        try:
            zf.close()
        except Exception:
            pass
        try:
            target.unlink()
        except OSError:
            pass
        raise
    return target


__all__ = ["SCHEMA", "MAX_ATTACHMENT_BYTES", "REDACTED", "export_bundle",
           "redact_secrets", "redact_text"]
