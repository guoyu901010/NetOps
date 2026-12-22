"""Tests for netops.trend: inspection trend / period comparison over incident logs."""
from __future__ import annotations

import contextlib
import datetime
import io
import json
import tempfile
import unittest
from pathlib import Path

from netops.trend import (
    DEFAULT_DAYS,
    MAX_DAYS,
    MIN_DAYS,
    SCHEMA,
    TOP_N,
    build_trend,
    trend_summary_text,
)

# Fixed local wall-clock reference: Sunday 2026-12-20 12:00 local time.
# 7-day window => current 2026-12-14..2026-12-20, previous 2026-12-07..2026-12-13.
# Every date-sensitive test injects this clock, so nothing depends on the real date.
NOW = datetime.datetime(2026, 12, 20, 12, 0, 0).astimezone()


def _local(*args) -> datetime.datetime:
    """Naive local wall-clock datetime -> aware local datetime."""
    return datetime.datetime(*args).astimezone()


def _local_ts(day: int, hour: int = 10, minute: int = 0) -> str:
    """Aware local ISO timestamp on December *day*, 2026."""
    return _local(2026, 12, day, hour, minute).isoformat(timespec="seconds")


def _naive_ts(day: int, hour: int = 10, minute: int = 0) -> str:
    return datetime.datetime(2026, 12, day, hour, minute).isoformat(timespec="seconds")


class TrendTestCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.logs = self.root / "logs"
        self.incidents = self.logs / "incidents"
        self.incidents.mkdir(parents=True)
        self._counter = 0

    def add(self, ts, diagnosis="正常", *, name=None, payload=None, trigger="test"):
        self._counter += 1
        path = self.incidents / (name or f"20261220-{self._counter:06d}.json")
        if payload is not None:
            data = payload
        else:
            data = {
                "schema": "netops.incident.v1",
                "id": path.stem,
                "ts": ts,
                "trigger": trigger,
                "evidence": {},
            }
            if diagnosis is not None:
                data["decision"] = {"diagnosis": diagnosis}
        path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        return path

    def add_raw(self, name, text, encoding="utf-8"):
        path = self.incidents / name
        path.write_text(text, encoding=encoding)
        return path

    def add_many(self, ts, diagnosis, count):
        return [self.add(ts, diagnosis) for _ in range(count)]


class EmptyAndSchemaTests(TrendTestCase):
    def test_empty_incidents_dir_has_stable_shape(self):
        t = build_trend(self.logs, now=NOW)
        self.assertEqual(SCHEMA, "netops.trend.v1")
        self.assertEqual(t["schema"], SCHEMA)
        self.assertEqual(t["days"], 7)
        self.assertIs(t["exclude_retests"], False)
        self.assertEqual(t["window"], {"start": "2026-12-14", "end": "2026-12-20"})
        self.assertEqual(t["previous_window"], {"start": "2026-12-07", "end": "2026-12-13"})
        self.assertEqual(t["current"], {"total": 0, "normal": 0, "abnormal": 0})
        self.assertEqual(t["previous"], {"total": 0, "normal": 0, "abnormal": 0})
        self.assertEqual(t["delta_abnormal"], 0)
        self.assertEqual(t["trend"], "unknown")
        self.assertEqual(t["total"], 0)
        self.assertEqual(t["normal"], 0)
        self.assertEqual(t["abnormal"], 0)
        self.assertEqual(t["abnormal_rate"], 0.0)
        self.assertEqual(t["top_diagnoses"], [])
        self.assertEqual(t["generated"], NOW.isoformat(timespec="seconds"))
        self.assertEqual(
            t["per_day"],
            [{"date": f"2026-12-{day:02d}", "total": 0, "normal": 0, "abnormal": 0} for day in range(14, 21)],
        )
        self.assertEqual(
            set(t.keys()),
            {
                "schema", "generated", "days", "exclude_retests", "window", "current", "previous",
                "delta_abnormal", "trend", "total", "normal", "abnormal",
                "abnormal_rate", "per_day", "top_diagnoses", "previous_window",
            },
        )

    def test_missing_logs_dir(self):
        t = build_trend(self.root / "does-not-exist", days=3, now=NOW)
        self.assertEqual(t["days"], 3)
        self.assertEqual(t["window"], {"start": "2026-12-18", "end": "2026-12-20"})
        self.assertEqual(t["previous_window"], {"start": "2026-12-15", "end": "2026-12-17"})
        self.assertEqual(t["current"], {"total": 0, "normal": 0, "abnormal": 0})
        self.assertEqual(t["previous"], {"total": 0, "normal": 0, "abnormal": 0})
        self.assertEqual(t["delta_abnormal"], 0)
        self.assertEqual(t["trend"], "unknown")
        self.assertEqual(t["abnormal_rate"], 0.0)
        self.assertEqual(len(t["per_day"]), 3)
        self.assertEqual([row["date"] for row in t["per_day"]], ["2026-12-18", "2026-12-19", "2026-12-20"])

    def test_logs_dir_without_incidents_subdir(self):
        empty = self.root / "logs2"
        empty.mkdir()
        t = build_trend(empty, now=NOW)
        self.assertEqual(t["total"], 0)
        self.assertEqual(len(t["per_day"]), 7)
        self.assertEqual(t["trend"], "unknown")

    def test_result_is_json_serialisable_and_deterministic(self):
        self.add(_local_ts(20), "DNS 解析失败")
        self.add(_local_ts(10), "正常")
        t1 = build_trend(self.logs, days=7, now=NOW)
        t2 = build_trend(self.logs, days=7, now=NOW)
        self.assertEqual(t1, t2)
        self.assertEqual(json.loads(json.dumps(t1, ensure_ascii=False)), t1)

    def test_build_trend_is_read_only(self):
        self.add(_local_ts(20), "DNS 解析失败")
        self.add(_local_ts(10), "正常")
        (self.incidents / "20261220-000099.meta.json").write_text("{}", encoding="utf-8")
        before = {p.name: (p.stat().st_mtime_ns, p.read_bytes()) for p in self.incidents.iterdir()}
        build_trend(self.logs, days=7, now=NOW)
        after = {p.name: (p.stat().st_mtime_ns, p.read_bytes()) for p in self.incidents.iterdir()}
        self.assertEqual(before, after)


class WindowBucketTests(TrendTestCase):
    def test_per_day_buckets_oldest_to_newest_with_zero_days(self):
        self.add(_local_ts(14), "正常")
        self.add(_local_ts(14), "DNS 解析失败")
        self.add(_local_ts(16), "DNS 解析失败")
        self.add(_local_ts(16), "TCP 握手无响应")
        self.add(_local_ts(20), "正常")
        self.add(_local_ts(13), "正常")           # previous window
        self.add(_local_ts(7), "未知")             # previous window
        self.add(_local_ts(6), "DNS 解析失败")    # outside both windows
        self.add(_local_ts(21), "DNS 解析失败")   # outside both windows
        t = build_trend(self.logs, now=NOW)
        self.assertEqual([row["date"] for row in t["per_day"]], [f"2026-12-{day:02d}" for day in range(14, 21)])
        self.assertEqual(
            [(row["total"], row["normal"], row["abnormal"]) for row in t["per_day"]],
            [(2, 1, 1), (0, 0, 0), (2, 0, 2), (0, 0, 0), (0, 0, 0), (0, 0, 0), (1, 1, 0)],
        )
        self.assertEqual(t["current"], {"total": 5, "normal": 2, "abnormal": 3})
        self.assertEqual(t["previous"], {"total": 2, "normal": 1, "abnormal": 1})
        self.assertEqual(t["total"], 5)
        self.assertEqual(t["normal"], 2)
        self.assertEqual(t["abnormal"], 3)
        self.assertEqual(t["abnormal_rate"], 0.6)
        self.assertEqual(t["delta_abnormal"], 2)
        self.assertEqual(t["trend"], "up")
        self.assertEqual(sum(row["total"] for row in t["per_day"]), t["current"]["total"])
        self.assertEqual(sum(row["normal"] for row in t["per_day"]), t["current"]["normal"])
        self.assertEqual(sum(row["abnormal"] for row in t["per_day"]), t["current"]["abnormal"])
        self.assertEqual(
            t["top_diagnoses"],
            [
                {"diagnosis": "DNS 解析失败", "count": 2},
                {"diagnosis": "正常", "count": 2},
                {"diagnosis": "TCP 握手无响应", "count": 1},
            ],
        )

    def test_window_boundaries_are_inclusive_and_outside_days_ignored(self):
        start = _local(2026, 12, 14, 0, 0, 0)
        end = _local(2026, 12, 20, 23, 59, 59, 999999)
        prev_start = _local(2026, 12, 7, 0, 0, 0)
        prev_end = _local(2026, 12, 13, 23, 59, 59, 999999)
        before_prev = _local(2026, 12, 6, 23, 59, 59, 999999)
        after_end = _local(2026, 12, 21, 0, 0, 0)
        for dt in (start, end, prev_start, prev_end, before_prev, after_end):
            self.add(dt.isoformat(), "DNS 解析失败")
        t = build_trend(self.logs, now=NOW)
        self.assertEqual(t["current"], {"total": 2, "normal": 0, "abnormal": 2})
        self.assertEqual(t["previous"], {"total": 2, "normal": 0, "abnormal": 2})
        self.assertEqual(t["delta_abnormal"], 0)
        self.assertEqual(t["trend"], "flat")
        self.assertEqual(t["per_day"][0]["total"], 1)
        self.assertEqual(t["per_day"][-1]["total"], 1)
        self.assertEqual(sum(row["total"] for row in t["per_day"]), 2)

    def test_days_one_only_covers_today(self):
        self.add(_local_ts(20), "正常")
        self.add(_local_ts(19), "DNS 解析失败")
        t = build_trend(self.logs, days=1, now=NOW)
        self.assertEqual(t["days"], 1)
        self.assertEqual(t["window"], {"start": "2026-12-20", "end": "2026-12-20"})
        self.assertEqual(t["previous_window"], {"start": "2026-12-19", "end": "2026-12-19"})
        self.assertEqual(t["current"], {"total": 1, "normal": 1, "abnormal": 0})
        self.assertEqual(t["previous"], {"total": 1, "normal": 0, "abnormal": 1})
        self.assertEqual(t["delta_abnormal"], -1)
        self.assertEqual(t["trend"], "down")
        self.assertEqual(t["per_day"], [{"date": "2026-12-20", "total": 1, "normal": 1, "abnormal": 0}])

    def test_normal_is_exact_match_and_everything_else_is_abnormal(self):
        self.add(_local_ts(20), "正常")
        self.add(_local_ts(20), "正常")
        self.add(_local_ts(20), "未知")
        self.add(_local_ts(20), "DNS 解析失败")
        self.add(_local_ts(20), "正常（无异常）")  # not exactly 正常 -> abnormal
        self.add(_local_ts(20), payload={"ts": _local_ts(20)})  # missing decision -> 未知
        self.add(_local_ts(20), payload={"ts": _local_ts(20), "decision": {}})  # missing diagnosis -> 未知
        self.add(_local_ts(20), payload={"ts": _local_ts(20), "decision": {"diagnosis": ""}})
        self.add(_local_ts(20), payload={"ts": _local_ts(20), "decision": {"diagnosis": 123}})
        self.add(_local_ts(20), payload={"ts": _local_ts(20), "decision": "broken"})
        t = build_trend(self.logs, now=NOW)
        self.assertEqual(t["current"], {"total": 10, "normal": 2, "abnormal": 8})
        self.assertEqual(t["total"], 10)
        self.assertEqual(t["normal"], 2)
        self.assertEqual(t["abnormal"], 8)
        self.assertEqual(t["abnormal_rate"], 0.8)
        self.assertEqual(
            {item["diagnosis"]: item["count"] for item in t["top_diagnoses"]},
            {"未知": 6, "正常": 2, "DNS 解析失败": 1, "正常（无异常）": 1},
        )

    def test_top_diagnoses_sorted_by_count_desc_then_name_and_capped_at_five(self):
        self.add_many(_local_ts(20), "正常", 10)
        self.add_many(_local_ts(15), "DNS 解析失败", 2)
        self.add_many(_local_ts(15), "TLS 握手失败", 2)
        self.add_many(_local_ts(16), "未知", 2)
        self.add(_local_ts(17), "TCP 握手无响应")
        self.add(_local_ts(17), "STP 配置风险")
        self.add(_local_ts(18), "路由不可达")
        self.add(_local_ts(18), "配置漂移")
        t = build_trend(self.logs, now=NOW)
        self.assertEqual(t["current"], {"total": 20, "normal": 10, "abnormal": 10})
        self.assertEqual(TOP_N, 5)
        self.assertEqual(len(t["top_diagnoses"]), 5)
        self.assertEqual(
            t["top_diagnoses"],
            [
                {"diagnosis": "正常", "count": 10},
                {"diagnosis": "DNS 解析失败", "count": 2},
                {"diagnosis": "TLS 握手失败", "count": 2},
                {"diagnosis": "未知", "count": 2},
                {"diagnosis": "STP 配置风险", "count": 1},
            ],
        )
        names = [item["diagnosis"] for item in t["top_diagnoses"]]
        for omitted in ("TCP 握手无响应", "路由不可达", "配置漂移"):
            self.assertNotIn(omitted, names)

    def test_abnormal_rate_rounding(self):
        self.add_many(_local_ts(20), "正常", 2)
        self.add(_local_ts(20), "DNS 解析失败")
        t = build_trend(self.logs, days=1, now=NOW)
        self.assertEqual(t["total"], 3)
        self.assertEqual(t["abnormal"], 1)
        self.assertEqual(t["abnormal_rate"], 0.3333)

    def test_logs_dir_accepts_str_and_path(self):
        self.add(_local_ts(20), "正常")
        self.assertEqual(build_trend(str(self.logs), now=NOW), build_trend(self.logs, now=NOW))


class TrendDirectionTests(TrendTestCase):
    def test_unknown_when_previous_window_empty(self):
        self.add_many(_local_ts(20), "DNS 解析失败", 2)
        t = build_trend(self.logs, now=NOW)
        self.assertEqual(t["current"], {"total": 2, "normal": 0, "abnormal": 2})
        self.assertEqual(t["previous"], {"total": 0, "normal": 0, "abnormal": 0})
        self.assertEqual(t["delta_abnormal"], 2)
        self.assertEqual(t["trend"], "unknown")
        text = trend_summary_text(t)
        self.assertIn("上期无基线", text)
        self.assertNotIn("↑", text)
        self.assertNotIn("↓", text)

    def test_unknown_when_previous_empty_even_if_current_all_normal(self):
        self.add_many(_local_ts(20), "正常", 2)
        t = build_trend(self.logs, now=NOW)
        self.assertEqual(t["delta_abnormal"], 0)
        self.assertEqual(t["trend"], "unknown")

    def test_up_when_abnormal_increased(self):
        self.add(_local_ts(10), "DNS 解析失败")
        self.add(_local_ts(10), "正常")
        self.add(_local_ts(20), "DNS 解析失败")
        self.add(_local_ts(20), "DNS 解析失败")
        t = build_trend(self.logs, now=NOW)
        self.assertEqual(t["previous"], {"total": 2, "normal": 1, "abnormal": 1})
        self.assertEqual(t["current"], {"total": 2, "normal": 0, "abnormal": 2})
        self.assertEqual(t["delta_abnormal"], 1)
        self.assertEqual(t["trend"], "up")
        self.assertIn("上期 7 天异常 1 → 本期 2（+1 ↑）", trend_summary_text(t))

    def test_up_when_previous_has_normal_baseline_only(self):
        self.add(_local_ts(10), "正常")
        self.add(_local_ts(20), "DNS 解析失败")
        t = build_trend(self.logs, now=NOW)
        self.assertEqual(t["previous"], {"total": 1, "normal": 1, "abnormal": 0})
        self.assertEqual(t["current"], {"total": 1, "normal": 0, "abnormal": 1})
        self.assertEqual(t["delta_abnormal"], 1)
        self.assertEqual(t["trend"], "up")
        self.assertIn("上期 7 天异常 0 → 本期 1（+1 ↑）", trend_summary_text(t))

    def test_down_when_abnormal_decreased(self):
        self.add_many(_local_ts(10), "DNS 解析失败", 5)
        self.add(_local_ts(20), "DNS 解析失败")
        self.add(_local_ts(20), "DNS 解析失败")
        t = build_trend(self.logs, now=NOW)
        self.assertEqual(t["previous"]["abnormal"], 5)
        self.assertEqual(t["current"]["abnormal"], 2)
        self.assertEqual(t["delta_abnormal"], -3)
        self.assertEqual(t["trend"], "down")
        self.assertIn("上期 7 天异常 5 → 本期 2（-3 ↓）", trend_summary_text(t))

    def test_flat_when_abnormal_unchanged_with_baseline(self):
        self.add_many(_local_ts(10), "DNS 解析失败", 2)
        self.add(_local_ts(10), "正常")
        self.add_many(_local_ts(20), "DNS 解析失败", 2)
        self.add(_local_ts(20), "正常")
        t = build_trend(self.logs, now=NOW)
        self.assertEqual(t["previous"], {"total": 3, "normal": 1, "abnormal": 2})
        self.assertEqual(t["current"], {"total": 3, "normal": 1, "abnormal": 2})
        self.assertEqual(t["delta_abnormal"], 0)
        self.assertEqual(t["trend"], "flat")
        self.assertIn("上期 7 天异常 2 → 本期 2（0 →）", trend_summary_text(t))

    def test_flat_when_previous_has_only_normal_records(self):
        self.add(_local_ts(10), "正常")
        self.add(_local_ts(20), "正常")
        t = build_trend(self.logs, now=NOW)
        self.assertEqual(t["previous"], {"total": 1, "normal": 1, "abnormal": 0})
        self.assertEqual(t["delta_abnormal"], 0)
        self.assertEqual(t["trend"], "flat")
        self.assertIn("上期 7 天异常 0 → 本期 0（0 →）", trend_summary_text(t))

    def test_previous_and_current_windows_do_not_overlap(self):
        self.add(_local_ts(13), "DNS 解析失败")
        self.add(_local_ts(14), "DNS 解析失败")
        t = build_trend(self.logs, now=NOW)
        self.assertEqual(t["previous"]["total"], 1)
        self.assertEqual(t["current"]["total"], 1)
        self.assertEqual(t["trend"], "flat")


class ToleranceTests(TrendTestCase):
    def test_invalid_files_and_bad_ts_are_skipped(self):
        self.add_raw("broken.json", "{not valid json")
        self.add_raw("empty.json", "")
        self.add_raw("list.json", "[1, 2, 3]")
        self.add_raw("null.json", "null")
        self.add_raw("string.json", '"hello"')
        self.add_raw("no_ts.json", json.dumps({"decision": {"diagnosis": "正常"}}))
        self.add_raw("bad_ts.json", json.dumps({"ts": "not-a-date", "decision": {"diagnosis": "正常"}}))
        self.add_raw("numeric_ts.json", json.dumps({"ts": 1766145600, "decision": {"diagnosis": "正常"}}))
        self.add_raw("none_ts.json", json.dumps({"ts": None, "decision": {"diagnosis": "正常"}}))
        self.add_raw("dict_ts.json", json.dumps({"ts": {"iso": "2026-12-20"}, "decision": {"diagnosis": "正常"}}))
        self.add_raw("bad_month.json", json.dumps({"ts": "2026-13-40T10:00:00+08:00"}))
        self.add_raw("readme.txt", "not an incident")
        (self.incidents / "folder.json").mkdir()
        self.add(_local_ts(20), "DNS 解析失败", name="good.json")
        t = build_trend(self.logs, now=NOW)
        self.assertEqual(t["current"], {"total": 1, "normal": 0, "abnormal": 1})
        self.assertEqual(t["total"], 1)
        self.assertEqual(t["previous"]["total"], 0)

    def test_meta_sidecars_are_excluded(self):
        self.add(_local_ts(20), "DNS 解析失败", name="abc.json")
        self.add(_local_ts(20), "正常", name="abc.meta.json")
        self.add(_local_ts(20), "正常", name="other.meta.json")
        t = build_trend(self.logs, now=NOW)
        self.assertEqual(t["current"], {"total": 1, "normal": 0, "abnormal": 1})
        self.assertEqual(t["top_diagnoses"], [{"diagnosis": "DNS 解析失败", "count": 1}])

    def test_utf8_bom_incident_is_readable(self):
        path = self.incidents / "bom.json"
        path.write_text(
            json.dumps({"ts": _local_ts(20), "decision": {"diagnosis": "正常"}}, ensure_ascii=False),
            encoding="utf-8-sig",
        )
        t = build_trend(self.logs, now=NOW)
        self.assertEqual(t["current"], {"total": 1, "normal": 1, "abnormal": 0})

    def test_days_clamped_and_coerced(self):
        cases = [
            (0, 1), (-5, 1), (1, 1), (3, 3), (7, 7), (30, 30), (90, 90),
            (91, 90), (10 ** 6, 90), ("14", 14), (" 5 ", 5), (7.9, 7),
            (None, DEFAULT_DAYS), ("abc", DEFAULT_DAYS), ("", DEFAULT_DAYS),
            (True, DEFAULT_DAYS),
        ]
        for raw, expected in cases:
            with self.subTest(days=raw):
                t = build_trend(self.logs, days=raw, now=NOW)
                self.assertEqual(t["days"], expected)
                self.assertEqual(len(t["per_day"]), expected)
                end = datetime.date(2026, 12, 20)
                start = end - datetime.timedelta(days=expected - 1)
                self.assertEqual(t["window"], {"start": start.isoformat(), "end": end.isoformat()})
                self.assertEqual(t["per_day"][0]["date"], start.isoformat())
                self.assertEqual(t["per_day"][-1]["date"], end.isoformat())
        self.assertEqual(MIN_DAYS, 1)
        self.assertEqual(MAX_DAYS, 90)
        self.assertEqual(DEFAULT_DAYS, 7)


class ExcludeRetestsTests(TrendTestCase):
    def test_exclude_retests_skips_current_previous_and_top_diagnoses(self):
        # Current window: one ordinary normal record + retest records only.
        self.add(_local_ts(20), "正常", trigger="test")
        self.add(_local_ts(20), "DNS 解析失败", trigger="retest")
        self.add(_local_ts(20), "正常", trigger="retest")
        self.add(_local_ts(14), "TCP 握手无响应", trigger="retest")
        for _ in range(6):
            self.add(_local_ts(18), "TLS 握手失败", trigger="retest")
        # Previous window: one ordinary abnormal + one ordinary normal + retests.
        self.add(_local_ts(10), "DNS 解析失败", trigger="test")
        self.add(_local_ts(10), "DNS 解析失败", trigger="retest")
        self.add(_local_ts(7), "正常", trigger="retest")
        self.add(_local_ts(13), "正常", trigger="test")

        default = build_trend(self.logs, now=NOW)
        self.assertIs(default["exclude_retests"], False)
        self.assertEqual(default["current"], {"total": 10, "normal": 2, "abnormal": 8})
        self.assertEqual(default["previous"], {"total": 4, "normal": 2, "abnormal": 2})
        self.assertEqual(default["delta_abnormal"], 6)
        self.assertEqual(default["trend"], "up")
        self.assertEqual(
            [(row["date"], row["total"], row["normal"], row["abnormal"]) for row in default["per_day"]],
            [
                ("2026-12-14", 1, 0, 1),
                ("2026-12-15", 0, 0, 0),
                ("2026-12-16", 0, 0, 0),
                ("2026-12-17", 0, 0, 0),
                ("2026-12-18", 6, 0, 6),
                ("2026-12-19", 0, 0, 0),
                ("2026-12-20", 3, 2, 1),
            ],
        )
        self.assertEqual(
            default["top_diagnoses"],
            [
                {"diagnosis": "TLS 握手失败", "count": 6},
                {"diagnosis": "正常", "count": 2},
                {"diagnosis": "DNS 解析失败", "count": 1},
                {"diagnosis": "TCP 握手无响应", "count": 1},
            ],
        )

        excluded = build_trend(self.logs, now=NOW, exclude_retests=True)
        self.assertIs(excluded["exclude_retests"], True)
        self.assertEqual(excluded["current"], {"total": 1, "normal": 1, "abnormal": 0})
        self.assertEqual(excluded["previous"], {"total": 2, "normal": 1, "abnormal": 1})
        self.assertEqual(excluded["total"], 1)
        self.assertEqual(excluded["normal"], 1)
        self.assertEqual(excluded["abnormal"], 0)
        self.assertEqual(excluded["abnormal_rate"], 0.0)
        self.assertEqual(excluded["delta_abnormal"], -1)
        self.assertEqual(excluded["trend"], "down")
        self.assertEqual(
            [(row["date"], row["total"], row["normal"], row["abnormal"]) for row in excluded["per_day"]],
            [
                ("2026-12-14", 0, 0, 0),
                ("2026-12-15", 0, 0, 0),
                ("2026-12-16", 0, 0, 0),
                ("2026-12-17", 0, 0, 0),
                ("2026-12-18", 0, 0, 0),
                ("2026-12-19", 0, 0, 0),
                ("2026-12-20", 1, 1, 0),
            ],
        )
        self.assertEqual(excluded["top_diagnoses"], [{"diagnosis": "正常", "count": 1}])
        self.assertEqual(sum(row["total"] for row in excluded["per_day"]), excluded["current"]["total"])

    def test_exclude_retests_without_retests_matches_default(self):
        self.add(_local_ts(20), "正常", trigger="test")
        self.add(_local_ts(20), "DNS 解析失败", trigger="gui-home")
        self.add_raw("no-trigger.json", json.dumps(
            {"ts": _local_ts(20), "decision": {"diagnosis": "DNS 解析失败"}}, ensure_ascii=False))
        self.add(_local_ts(10), "正常", trigger="test")
        self.add(_local_ts(11), "TLS 握手失败", trigger="scheduled")
        self.add(_local_ts(12), "DNS 解析失败", trigger="gui-rollback")

        default = build_trend(self.logs, now=NOW)
        excluded = build_trend(self.logs, now=NOW, exclude_retests=True)
        self.assertEqual(default["current"]["total"], 3)
        self.assertEqual(default["previous"]["total"], 3)
        self.assertEqual(excluded["current"]["total"], 3)
        self.assertEqual(excluded["previous"]["total"], 3)
        self.assertIs(default["exclude_retests"], False)
        self.assertIs(excluded["exclude_retests"], True)
        a = dict(default)
        b = dict(excluded)
        a.pop("exclude_retests")
        b.pop("exclude_retests")
        self.assertEqual(a, b)

    def test_exclude_retests_respects_days_clamp(self):
        old_day = NOW.date() - datetime.timedelta(days=80)
        old_ts = datetime.datetime(old_day.year, old_day.month, old_day.day, 10, 0, 0).astimezone().isoformat(
            timespec="seconds")
        self.add(_local_ts(20), "正常", trigger="test")
        self.add(_local_ts(20), "DNS 解析失败", trigger="retest")
        self.add(old_ts, "正常", trigger="test")
        self.add(old_ts, "DNS 解析失败", trigger="retest")

        low = build_trend(self.logs, days=0, now=NOW, exclude_retests=True)
        self.assertEqual(low["days"], MIN_DAYS)
        self.assertEqual(len(low["per_day"]), 1)
        self.assertEqual(low["current"], {"total": 1, "normal": 1, "abnormal": 0})
        self.assertEqual(low["top_diagnoses"], [{"diagnosis": "正常", "count": 1}])

        high = build_trend(self.logs, days=10 ** 6, now=NOW, exclude_retests=True)
        self.assertEqual(high["days"], MAX_DAYS)
        self.assertEqual(len(high["per_day"]), 90)
        self.assertEqual(high["current"], {"total": 2, "normal": 2, "abnormal": 0})
        self.assertEqual(high["top_diagnoses"], [{"diagnosis": "正常", "count": 2}])
        self.assertEqual(sum(row["total"] for row in high["per_day"]), 2)

        high_all = build_trend(self.logs, days=999, now=NOW)
        self.assertEqual(high_all["days"], MAX_DAYS)
        self.assertEqual(high_all["current"], {"total": 4, "normal": 2, "abnormal": 2})
        self.assertEqual(sum(row["total"] for row in high_all["per_day"]), 4)

    def test_summary_text_marks_exclude_retests(self):
        self.add(_local_ts(20), "正常", trigger="test")
        self.add(_local_ts(20), "DNS 解析失败", trigger="retest")
        default = build_trend(self.logs, now=NOW)
        excluded = build_trend(self.logs, now=NOW, exclude_retests=True)
        self.assertEqual(
            trend_summary_text(default),
            "近 7 天巡检 2 条：正常 1、异常 1（50.0%）；上期无基线；主要问题：DNS 解析失败 1。",
        )
        self.assertEqual(
            trend_summary_text(excluded),
            "近 7 天巡检 1 条（不含复测）：正常 1、异常 0（0.0%）；上期无基线。",
        )
        empty = build_trend(self.root / "missing-logs", days=3, now=NOW, exclude_retests=True)
        self.assertEqual(trend_summary_text(empty), "近 3 天暂无巡检记录（不含复测）。")


class TrendCliTests(TrendTestCase):
    def _run_cli(self, *argv):
        from netops import cli

        cfg = self.root / "cfg.json"
        cfg.write_text(json.dumps({"paths": {"logs_dir": str(self.logs)}}, ensure_ascii=False), encoding="utf-8")
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            rc = cli.main(["--config", str(cfg), *argv])
        return rc, out.getvalue()

    def test_cli_trend_exclude_retests_flag(self):
        ts = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
        self.add(ts, "正常", trigger="test")
        self.add(ts, "DNS 解析失败", trigger="retest")

        rc, out = self._run_cli("trend", "--days", "7")
        self.assertEqual(rc, 0)
        default = json.loads(out)
        self.assertIs(default["exclude_retests"], False)
        self.assertEqual(default["current"], {"total": 2, "normal": 1, "abnormal": 1})
        self.assertIn("近 7 天巡检 2 条", default["summary_text"])
        self.assertNotIn("不含复测", default["summary_text"])

        rc, out = self._run_cli("trend", "--days", "7", "--exclude-retests")
        self.assertEqual(rc, 0)
        excluded = json.loads(out)
        self.assertIs(excluded["exclude_retests"], True)
        self.assertEqual(excluded["current"], {"total": 1, "normal": 1, "abnormal": 0})
        self.assertEqual(excluded["top_diagnoses"], [{"diagnosis": "正常", "count": 1}])
        self.assertIn("近 7 天巡检 1 条（不含复测）", excluded["summary_text"])
        self.assertEqual(excluded["summary_text"], trend_summary_text(excluded))

        # An explicit --out still receives the same filtered result.
        out_file = self.root / "trend-out.json"
        rc, out = self._run_cli("trend", "--days", "7", "--exclude-retests", "--out", str(out_file))
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out_file.read_text(encoding="utf-8")), json.loads(out))


class ClockTests(TrendTestCase):
    def test_now_none_uses_real_local_clock(self):
        before = datetime.datetime.now().astimezone().date()
        t = build_trend(self.logs, days=4)
        after = datetime.datetime.now().astimezone().date()
        self.assertIn(t["window"]["end"], {before.isoformat(), after.isoformat()})
        self.assertEqual(t["days"], 4)
        self.assertEqual(len(t["per_day"]), 4)
        generated = datetime.datetime.fromisoformat(t["generated"])
        self.assertIsNotNone(generated.tzinfo)
        self.assertIn(generated.date(), {before, after})

    def test_now_naive_is_treated_as_local(self):
        naive = datetime.datetime(2026, 12, 20, 23, 30, 0)
        t = build_trend(self.logs, now=naive)
        self.assertEqual(t["window"], {"start": "2026-12-14", "end": "2026-12-20"})
        generated = datetime.datetime.fromisoformat(t["generated"])
        self.assertEqual(generated.utcoffset(), naive.astimezone().utcoffset())
        self.assertEqual(generated.replace(tzinfo=None), naive)

    def test_now_aware_is_converted_to_local(self):
        utc_now = NOW.astimezone(datetime.timezone.utc)
        t = build_trend(self.logs, days=1, now=utc_now)
        self.assertEqual(t["window"], {"start": "2026-12-20", "end": "2026-12-20"})
        self.assertEqual(t["previous_window"], {"start": "2026-12-19", "end": "2026-12-19"})
        self.assertEqual(datetime.datetime.fromisoformat(t["generated"]).date(), NOW.date())

    def test_now_controls_window_independently_of_real_date(self):
        self.add(_local_ts(20), "DNS 解析失败")
        t1 = build_trend(self.logs, days=3, now=_local(2026, 12, 20, 12))
        t2 = build_trend(self.logs, days=3, now=_local(2026, 12, 22, 12))
        self.assertEqual(t1["window"], {"start": "2026-12-18", "end": "2026-12-20"})
        self.assertEqual(t2["window"], {"start": "2026-12-20", "end": "2026-12-22"})
        self.assertEqual(t2["previous_window"], {"start": "2026-12-17", "end": "2026-12-19"})
        self.assertEqual(t1["current"]["total"], 1)
        self.assertEqual(t2["current"]["total"], 1)
        self.assertEqual(t1["generated"], _local(2026, 12, 20, 12).isoformat(timespec="seconds"))
        self.assertEqual(t2["generated"], _local(2026, 12, 22, 12).isoformat(timespec="seconds"))


class TimezoneTests(TrendTestCase):
    def test_utc_z_timestamp_is_bucketed_by_local_date(self):
        local_dt = _local(2026, 12, 14, 0, 30, 0)
        utc_dt = local_dt.astimezone(datetime.timezone.utc)
        z_ts = utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        if local_dt.utcoffset() != datetime.timedelta(0):
            # The UTC calendar date differs from the local one for this fixture.
            self.assertNotEqual(utc_dt.date(), local_dt.date())
        self.add(z_ts, "DNS 解析失败")
        t = build_trend(self.logs, days=7, now=NOW)
        self.assertEqual(t["per_day"][0]["date"], local_dt.date().isoformat())
        self.assertEqual(t["per_day"][0]["abnormal"], 1)
        self.assertEqual(t["current"]["abnormal"], 1)
        self.assertEqual(t["previous"]["total"], 0)

    def test_utc_z_timestamp_of_local_tomorrow_is_not_counted_today(self):
        tomorrow_local = _local(2026, 12, 21, 0, 30, 0)
        ts = tomorrow_local.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.add(ts, "DNS 解析失败")
        t = build_trend(self.logs, days=1, now=NOW)
        self.assertEqual(t["current"]["total"], 0)
        self.assertEqual(t["previous"]["total"], 0)

    def test_z_suffix_and_lowercase_z_accepted(self):
        late = _local(2026, 12, 20, 23, 30, 0)
        z_ts = late.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        lower = _local_ts(20, 8, 0)
        lower_z = datetime.datetime.fromisoformat(lower).astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%Sz")
        self.add(z_ts, "正常")
        self.add(lower_z, "DNS 解析失败")
        t = build_trend(self.logs, days=1, now=NOW)
        self.assertEqual(t["current"], {"total": 2, "normal": 1, "abnormal": 1})
        self.assertEqual(t["per_day"][0]["date"], "2026-12-20")

    def test_naive_ts_is_treated_as_local_wall_clock(self):
        self.add("2026-12-14T00:00:00", "正常")
        self.add("2026-12-13T23:59:59", "DNS 解析失败")
        self.add("2026-12-21T00:00:00", "DNS 解析失败")
        t = build_trend(self.logs, days=7, now=NOW)
        self.assertEqual(t["current"], {"total": 1, "normal": 1, "abnormal": 0})
        self.assertEqual(t["previous"], {"total": 1, "normal": 0, "abnormal": 1})
        self.assertEqual(t["per_day"][0]["normal"], 1)

    def test_offset_aware_ts_near_midnight(self):
        first = _local(2026, 12, 14, 0, 0, 0)
        last = _local(2026, 12, 20, 23, 59, 59)
        self.add(first.isoformat(), "正常")
        self.add(last.isoformat(), "DNS 解析失败")
        t = build_trend(self.logs, days=7, now=NOW)
        self.assertEqual(t["per_day"][0]["total"], 1)
        self.assertEqual(t["per_day"][-1]["total"], 1)
        self.assertEqual(t["current"], {"total": 2, "normal": 1, "abnormal": 1})


class SummaryTextTests(TrendTestCase):
    def test_summary_exact_example(self):
        # Current window: 9 normal + 3 abnormal = 12. Previous window: 2 normal + 5 abnormal = 7.
        for day, count in ((14, 2), (15, 1), (16, 2), (17, 1), (18, 1), (19, 1), (20, 1)):
            self.add_many(_local_ts(day), "正常", count)
        self.add_many(_local_ts(14), "DNS 解析失败", 2)
        self.add(_local_ts(16), "TCP 握手无响应")
        self.add_many(_local_ts(10), "DNS 解析失败", 3)
        self.add_many(_local_ts(11), "未知", 2)
        self.add_many(_local_ts(12), "正常", 2)
        t = build_trend(self.logs, now=NOW)
        self.assertEqual(t["current"], {"total": 12, "normal": 9, "abnormal": 3})
        self.assertEqual(t["abnormal_rate"], 0.25)
        self.assertEqual(t["previous"], {"total": 7, "normal": 2, "abnormal": 5})
        self.assertEqual(t["delta_abnormal"], -2)
        self.assertEqual(t["trend"], "down")
        self.assertEqual(
            trend_summary_text(t),
            "近 7 天巡检 12 条：正常 9、异常 3（25.0%）；上期 7 天异常 5 → 本期 3（-2 ↓）；主要问题：DNS 解析失败 2、TCP 握手无响应 1。",
        )

    def test_summary_empty_window_variants(self):
        self.assertEqual(trend_summary_text(build_trend(self.logs, now=NOW)), "近 7 天暂无巡检记录。")
        self.assertEqual(trend_summary_text(build_trend(self.logs, days=1, now=NOW)), "近 1 天暂无巡检记录。")
        self.assertEqual(trend_summary_text(build_trend(self.logs, days=30, now=NOW)), "近 30 天暂无巡检记录。")
        # Records only in the previous window leave the current window empty.
        self.add(_local_ts(10), "DNS 解析失败")
        self.assertEqual(trend_summary_text(build_trend(self.logs, now=NOW)), "近 7 天暂无巡检记录。")
        self.assertEqual(trend_summary_text({}), "近 7 天暂无巡检记录。")

    def test_summary_previous_empty_baseline(self):
        self.add(_local_ts(20), "正常")
        self.add(_local_ts(20), "DNS 解析失败")
        text = trend_summary_text(build_trend(self.logs, now=NOW))
        self.assertEqual(text, "近 7 天巡检 2 条：正常 1、异常 1（50.0%）；上期无基线；主要问题：DNS 解析失败 1。")
        for arrow in ("↑", "↓", "→"):
            self.assertNotIn(arrow, text)

    def test_summary_all_normal_has_no_problem_clause(self):
        self.add_many(_local_ts(20), "正常", 3)
        text = trend_summary_text(build_trend(self.logs, now=NOW))
        self.assertEqual(text, "近 7 天巡检 3 条：正常 3、异常 0（0.0%）；上期无基线。")
        self.assertNotIn("主要问题", text)

    def test_summary_excludes_normal_from_problems(self):
        self.add_many(_local_ts(20), "正常", 3)
        self.add(_local_ts(19), "DNS 解析失败")
        text = trend_summary_text(build_trend(self.logs, now=NOW))
        self.assertIn("主要问题：DNS 解析失败 1。", text)
        self.assertNotIn("主要问题：正常", text)

    def test_summary_lists_unknown_diagnosis_as_problem(self):
        self.add(_local_ts(20), payload={"ts": _local_ts(20)})  # no decision -> 未知
        text = trend_summary_text(build_trend(self.logs, now=NOW))
        self.assertEqual(text, "近 7 天巡检 1 条：正常 0、异常 1（100.0%）；上期无基线；主要问题：未知 1。")

    def test_summary_unknown_direction_for_nonempty_baseline(self):
        base = {
            "days": 7,
            "current": {"total": 2, "normal": 1, "abnormal": 1},
            "previous": {"total": 3, "normal": 1, "abnormal": 2},
            "delta_abnormal": -1,
            "trend": "unknown",
            "abnormal_rate": 0.5,
            "top_diagnoses": [{"diagnosis": "DNS 解析失败", "count": 1}],
        }
        text = trend_summary_text(base)
        self.assertIn("上期 7 天异常 2 → 本期 1（趋势未知）", text)
        missing = dict(base)
        missing.pop("trend")
        self.assertIn("趋势未知", trend_summary_text(missing))
        sideways = dict(base)
        sideways["trend"] = "sideways"
        self.assertIn("趋势未知", trend_summary_text(sideways))

    def test_summary_tolerates_malformed_inputs(self):
        for bad in (None, [], "x", 42, 3.14):
            self.assertEqual(trend_summary_text(bad), "巡检趋势数据不可用。")
        self.assertEqual(trend_summary_text({"current": "oops"}), "近 7 天暂无巡检记录。")
        self.assertEqual(trend_summary_text({"current": {"total": "bad"}}), "近 7 天暂无巡检记录。")
        self.assertEqual(
            trend_summary_text({"days": 0, "current": {"total": 2, "normal": 1, "abnormal": 1}}),
            "近 7 天巡检 2 条：正常 1、异常 1（50.0%）；上期无基线。",
        )
        text = trend_summary_text({
            "days": 999,
            "current": {"total": 2, "normal": 1, "abnormal": 1},
            "abnormal_rate": "oops",
            "top_diagnoses": [
                None,
                5,
                {"diagnosis": "DNS 解析失败", "count": "2"},
                {"diagnosis": "正常", "count": 5},
                {"diagnosis": "", "count": 1},
                {"diagnosis": "X", "count": 0},
            ],
        })
        self.assertIn("近 7 天巡检 2 条", text)
        self.assertIn("50.0%", text)
        self.assertIn("主要问题：DNS 解析失败 2。", text)
        self.assertNotIn("正常", text.split("主要问题：", 1)[1])
        text = trend_summary_text({"days": 3, "current": {"total": 1, "normal": 0, "abnormal": 1}, "top_diagnoses": "bad"})
        self.assertEqual(text, "近 3 天巡检 1 条：正常 0、异常 1（100.0%）；上期无基线。")

    def test_summary_days_falls_back_to_per_day_length(self):
        text = trend_summary_text({
            "days": "oops",
            "per_day": [{}, {}, {}],
            "current": {"total": 1, "normal": 1, "abnormal": 0},
        })
        self.assertEqual(text, "近 3 天巡检 1 条：正常 1、异常 0（0.0%）；上期无基线。")

    def test_summary_rate_computed_when_missing_and_tolerates_percent_value(self):
        base = {
            "days": 7,
            "current": {"total": 2, "normal": 1, "abnormal": 1},
            "previous": {"total": 0, "normal": 0, "abnormal": 0},
        }
        self.assertIn("50.0%", trend_summary_text(base))
        self.assertIn("50.0%", trend_summary_text({**base, "abnormal_rate": 50.0}))
        self.assertIn("50.0%", trend_summary_text({**base, "abnormal_rate": 0.5}))
        self.assertIn("33.3%", trend_summary_text({"days": 7, "current": {"total": 3, "normal": 2, "abnormal": 1}}))

    def test_summary_falls_back_to_top_level_counts(self):
        text = trend_summary_text({"days": 2, "total": 2, "normal": 1, "abnormal": 1, "previous": {"total": 0}})
        self.assertEqual(text, "近 2 天巡检 2 条：正常 1、异常 1（50.0%）；上期无基线。")

    def test_summary_round_trips_through_json(self):
        self.add(_local_ts(20), "正常")
        t = build_trend(self.logs, now=NOW)
        roundtrip = json.loads(json.dumps(t, ensure_ascii=False))
        self.assertEqual(trend_summary_text(roundtrip), trend_summary_text(t))


if __name__ == "__main__":
    unittest.main()
