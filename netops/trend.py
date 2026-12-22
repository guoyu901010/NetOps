"""巡检趋势 / 历史周期对比（``netops.trend.v1``）。

纯标准库、只读：扫描 ``logs_dir/incidents/*.json``（跳过 ``*.meta.json`` 边车与
损坏/缺 ts 的文件），按本地日历日分桶，把最近 ``days`` 天（含今天）与紧邻的
上一个 ``days`` 天做对比，输出可直接给 GUI/CLI 展示的结构化趋势与中文摘要。

设计要点：
- 当前窗口 = 截至今天的最近 ``days`` 个日历日（含今天）；上一窗口 = 紧邻其前
  的 ``days`` 个日历日（两窗口等长、不重叠）。
- ``正常`` 只认诊断文本严格等于 ``正常``，其余（含 ``未知`` / 缺失诊断）均算异常。
- ``trend``：上一窗口无任何记录 → ``unknown``（无基线）；否则按异常数增量
  给 ``up`` / ``down`` / ``flat``。
- 不修改任何文件；不依赖网络；不依赖当前时间（``now`` 可注入以便测试）。
"""
from __future__ import annotations

import datetime as _dt
import json
from pathlib import Path
from typing import Any, Iterator

SCHEMA = "netops.trend.v1"
DEFAULT_DAYS = 7
MIN_DAYS = 1
MAX_DAYS = 90
TOP_N = 5
NORMAL_DIAGNOSIS = "正常"
UNKNOWN_DIAGNOSIS = "未知"

_ARROWS = {"up": "↑", "down": "↓", "flat": "→"}

__all__ = [
    "SCHEMA",
    "DEFAULT_DAYS",
    "MIN_DAYS",
    "MAX_DAYS",
    "TOP_N",
    "NORMAL_DIAGNOSIS",
    "UNKNOWN_DIAGNOSIS",
    "build_trend",
    "trend_summary_text",
]


# ---------------------------- small helpers ----------------------------


def _parse_iso_datetime(value: Any) -> _dt.datetime | None:
    """Parse an ISO-8601 string (tolerating a trailing ``Z``); ``None`` on failure."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    if text[-1] in ("Z", "z"):
        text = text[:-1] + "+00:00"
    try:
        return _dt.datetime.fromisoformat(text)
    except (TypeError, ValueError, OverflowError):
        return None


def _incident_local_date(value: Any) -> _dt.date | None:
    """Local calendar date of an incident ``ts``; ``None`` if absent/invalid.

    Aware timestamps are converted to the local timezone before taking the date;
    naive timestamps are treated as local wall-clock time (date taken as-is).
    """
    dt = _parse_iso_datetime(value)
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.date()
    try:
        return dt.astimezone().date()
    except (OverflowError, OSError, ValueError):
        return None


def _coerce_now(now: Any) -> _dt.datetime:
    """Return an aware local datetime for *now* (``None`` → real local now).

    Naive datetimes are interpreted in the local timezone; aware datetimes are
    converted to it so calendar-day bucketing always uses local dates.
    """
    dt: _dt.datetime | None = None
    if isinstance(now, _dt.datetime):
        dt = now
    elif isinstance(now, _dt.date):
        dt = _dt.datetime(now.year, now.month, now.day)
    elif isinstance(now, str):
        dt = _parse_iso_datetime(now)
    if dt is None:
        return _dt.datetime.now().astimezone()
    try:
        return dt.astimezone()
    except (OverflowError, OSError, ValueError):
        return _dt.datetime.now().astimezone()


def _clamp_days(value: Any) -> int:
    """Coerce *value* to an int in ``[MIN_DAYS, MAX_DAYS]`` (invalid → default 7)."""
    if isinstance(value, bool):
        return DEFAULT_DAYS
    try:
        n = int(value)
    except (TypeError, ValueError, OverflowError):
        return DEFAULT_DAYS
    if n < MIN_DAYS:
        return MIN_DAYS
    if n > MAX_DAYS:
        return MAX_DAYS
    return n


def _iter_incidents(inc_dir: Path) -> Iterator[dict[str, Any]]:
    """Yield parsed incident dicts, silently skipping sidecars and bad files."""
    try:
        paths = sorted(inc_dir.glob("*.json"))
    except OSError:
        return
    for path in paths:
        if path.name.endswith(".meta.json"):
            continue
        try:
            if not path.is_file():
                continue
            data = json.loads(path.read_text(encoding="utf-8-sig"))
        except Exception:
            continue
        if isinstance(data, dict):
            yield data


def _diagnosis_of(incident: dict[str, Any]) -> str:
    """Diagnosis text from ``incident["decision"]["diagnosis"]``; fallback ``未知``."""
    decision = incident.get("decision")
    if isinstance(decision, dict):
        diagnosis = decision.get("diagnosis")
        if isinstance(diagnosis, str) and diagnosis.strip():
            return diagnosis
    return UNKNOWN_DIAGNOSIS


# ---------------------------- public API ----------------------------


def build_trend(
    logs_dir: str | Path,
    days: int = DEFAULT_DAYS,
    *,
    now: _dt.datetime | None = None,
    exclude_retests: bool = False,
) -> dict[str, Any]:
    """Build a ``netops.trend.v1`` comparison of the last *days* calendar days.

    Parameters
    ----------
    logs_dir:
        Directory containing ``incidents/`` (the NetOps ``logs`` folder).
    days:
        Window length; coerced to an int and clamped to 1..90 (default 7).
    now:
        Optional clock injection for deterministic tests; naive values are local.
    exclude_retests:
        When true, skip incidents whose ``trigger`` is ``"retest"`` from both
        windows, per-day buckets and top-diagnosis counts.

    Missing ``incidents/`` directory, unreadable/invalid JSON files, non-object
    JSON, missing/invalid ``ts`` and ``*.meta.json`` sidecars are skipped.
    """
    days = _clamp_days(days)
    exclude_retests = bool(exclude_retests)
    local_now = _coerce_now(now)
    end = local_now.date()
    start = end - _dt.timedelta(days=days - 1)
    prev_end = start - _dt.timedelta(days=1)
    prev_start = prev_end - _dt.timedelta(days=days - 1)

    per_day: list[dict[str, Any]] = []
    buckets: dict[str, dict[str, Any]] = {}
    for offset in range(days):
        day = start + _dt.timedelta(days=offset)
        key = day.isoformat()
        row: dict[str, Any] = {"date": key, "total": 0, "normal": 0, "abnormal": 0}
        per_day.append(row)
        buckets[key] = row

    current = {"total": 0, "normal": 0, "abnormal": 0}
    previous = {"total": 0, "normal": 0, "abnormal": 0}
    diagnosis_counts: dict[str, int] = {}

    inc_dir = Path(logs_dir) / "incidents"
    if inc_dir.is_dir():
        for incident in _iter_incidents(inc_dir):
            if exclude_retests and incident.get("trigger") == "retest":
                continue
            incident_day = _incident_local_date(incident.get("ts"))
            if incident_day is None:
                continue
            if start <= incident_day <= end:
                diagnosis = _diagnosis_of(incident)
                is_normal = diagnosis == NORMAL_DIAGNOSIS
                row = buckets[incident_day.isoformat()]
                row["total"] += 1
                current["total"] += 1
                if is_normal:
                    row["normal"] += 1
                    current["normal"] += 1
                else:
                    row["abnormal"] += 1
                    current["abnormal"] += 1
                diagnosis_counts[diagnosis] = diagnosis_counts.get(diagnosis, 0) + 1
            elif prev_start <= incident_day <= prev_end:
                diagnosis = _diagnosis_of(incident)
                previous["total"] += 1
                if diagnosis == NORMAL_DIAGNOSIS:
                    previous["normal"] += 1
                else:
                    previous["abnormal"] += 1

    delta_abnormal = current["abnormal"] - previous["abnormal"]
    if previous["total"] == 0:
        trend = "unknown"
    elif delta_abnormal > 0:
        trend = "up"
    elif delta_abnormal < 0:
        trend = "down"
    else:
        trend = "flat"

    top_diagnoses = [
        {"diagnosis": diagnosis, "count": count}
        for diagnosis, count in sorted(diagnosis_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:TOP_N]
    ]
    total = current["total"]
    abnormal_rate = round(current["abnormal"] / total, 4) if total else 0.0

    return {
        "schema": SCHEMA,
        "generated": local_now.isoformat(timespec="seconds"),
        "days": days,
        "exclude_retests": exclude_retests,
        "window": {"start": start.isoformat(), "end": end.isoformat()},
        "current": current,
        "previous": previous,
        "delta_abnormal": delta_abnormal,
        "trend": trend,
        "total": total,
        "normal": current["normal"],
        "abnormal": current["abnormal"],
        "abnormal_rate": abnormal_rate,
        "per_day": per_day,
        "top_diagnoses": top_diagnoses,
        "previous_window": {"start": prev_start.isoformat(), "end": prev_end.isoformat()},
    }


# ---------------------------- summary text ----------------------------


def _as_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return default


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _summary_days(trend: dict[str, Any]) -> int:
    days = _as_int(trend.get("days"), 0)
    if MIN_DAYS <= days <= MAX_DAYS:
        return days
    per_day = trend.get("per_day")
    if isinstance(per_day, list) and MIN_DAYS <= len(per_day) <= MAX_DAYS:
        return len(per_day)
    return DEFAULT_DAYS


def trend_summary_text(trend: dict) -> str:
    """Render *trend* as a Chinese one-liner for GUI/CLI display.

    Example::

        近 7 天巡检 12 条：正常 9、异常 3（25.0%）；上期 7 天异常 5 → 本期 3（-2 ↓）；
        主要问题：DNS 解析失败 2、TCP 握手无响应 1。

    Empty current window → ``近 7 天暂无巡检记录。``; when the previous window has
    no incidents the baseline reads ``上期无基线``. Malformed/partial trend dicts
    never raise: missing numbers are treated as 0 and missing keys are ignored.
    When ``exclude_retests`` is true a ``（不含复测）`` marker is appended to the
    window description.
    """
    if not isinstance(trend, dict):
        return "巡检趋势数据不可用。"

    days = _summary_days(trend)
    suffix = "（不含复测）" if trend.get("exclude_retests") else ""
    current = _as_dict(trend.get("current"))
    previous = _as_dict(trend.get("previous"))

    def _cur(key: str) -> int:
        raw = current.get(key)
        if raw is None:
            raw = trend.get(key)
        return max(0, _as_int(raw, 0))

    total = _cur("total")
    normal = _cur("normal")
    abnormal = _cur("abnormal")
    if total == 0:
        return f"近 {days} 天暂无巡检记录{suffix}。"

    rate = trend.get("abnormal_rate")
    if isinstance(rate, bool) or not isinstance(rate, (int, float)) or rate < 0:
        rate = abnormal / total
    elif rate > 1:
        rate = rate / 100.0  # tolerate a percentage already expressed as 0..100
    rate_text = f"{rate * 100:.1f}%"

    head = f"近 {days} 天巡检 {total} 条{suffix}：正常 {normal}、异常 {abnormal}（{rate_text}）"

    prev_total = max(0, _as_int(previous.get("total"), 0))
    prev_abnormal = max(0, _as_int(previous.get("abnormal"), 0))
    delta = _as_int(trend.get("delta_abnormal"), abnormal - prev_abnormal)
    direction = trend.get("trend")
    if prev_total == 0:
        baseline = "上期无基线"
    elif direction in ("up", "down", "flat"):
        delta_text = f"{delta:+d}" if delta else "0"
        baseline = f"上期 {days} 天异常 {prev_abnormal} → 本期 {abnormal}（{delta_text} {_ARROWS[direction]}）"
    else:
        baseline = f"上期 {days} 天异常 {prev_abnormal} → 本期 {abnormal}（趋势未知）"

    problems: list[str] = []
    top = trend.get("top_diagnoses")
    if isinstance(top, list):
        for item in top:
            if not isinstance(item, dict):
                continue
            diagnosis = item.get("diagnosis")
            count = _as_int(item.get("count"), 0)
            if not isinstance(diagnosis, str):
                continue
            diagnosis = diagnosis.strip()
            if not diagnosis or count <= 0 or diagnosis == NORMAL_DIAGNOSIS:
                continue
            problems.append(f"{diagnosis} {count}")

    text = f"{head}；{baseline}"
    if problems:
        text += "；主要问题：" + "、".join(problems)
    return text + "。"
