"""Tests for the remediation-closure backend: retest, execution timeline, CLI retest/rollback."""
import contextlib
import copy
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from netops import cli
from netops.config import DEFAULTS, resolve_path
from netops.decide.engine import decide
from netops.exec import executor
from netops.retest import (
    append_execution_event,
    compare_decisions,
    latest_backup_file,
    retest_incident,
)
from netops.tests.fixtures_data import endpoint_dns_fail, endpoint_healthy

ACTION_CODES = resolve_path("netops/action_codes.json")


def _decision(diag, conf="high", action="ESCALATE", requires_approval=True):
    return {
        "diagnosis": diag,
        "confidence": conf,
        "evidence": ["e"],
        "advice": ["a"],
        "action": action,
        "action_params": {},
        "rollback_plan": "r",
        "requires_approval": requires_approval,
    }


class CompareDecisionsTests(unittest.TestCase):
    def test_both_normal_is_unchanged(self):
        old = _decision("正常", "high", None)
        new = _decision("正常", "high", None)
        c = compare_decisions(old, new)
        self.assertEqual(c["status"], "unchanged")
        self.assertEqual(c["label"], "结论未变")
        self.assertIn("仍正常", c["summary"])
        self.assertEqual(c["old_diagnosis"], "正常")
        self.assertEqual(c["new_diagnosis"], "正常")
        self.assertEqual(c["old_confidence"], "high")
        self.assertEqual(c["new_confidence"], "high")
        self.assertIsNone(c["old_action"])
        self.assertIsNone(c["new_action"])

    def test_same_abnormal_is_unchanged(self):
        old = _decision("DNS 解析失败", "high", "ACT_DNS_REPAIR")
        new = _decision("DNS 解析失败", "medium", "ACT_DNS_REPAIR")
        c = compare_decisions(old, new)
        self.assertEqual(c["status"], "unchanged")
        self.assertEqual(c["label"], "结论未变")
        self.assertIn("DNS 解析失败", c["summary"])
        self.assertEqual(c["old_confidence"], "high")
        self.assertEqual(c["new_confidence"], "medium")
        self.assertEqual(c["old_action"], "ACT_DNS_REPAIR")
        self.assertEqual(c["new_action"], "ACT_DNS_REPAIR")

    def test_abnormal_to_normal_is_recovered(self):
        old = _decision("DNS 解析失败", "high", "ACT_DNS_REPAIR")
        new = _decision("正常", "high", None)
        c = compare_decisions(old, new)
        self.assertEqual(c["status"], "recovered")
        self.assertEqual(c["label"], "已恢复")
        self.assertEqual(c["summary"], "已恢复：DNS 解析失败 → 正常")
        self.assertEqual(c["old_action"], "ACT_DNS_REPAIR")
        self.assertIsNone(c["new_action"])

    def test_normal_to_abnormal_is_regressed(self):
        old = _decision("正常", "high", None)
        new = _decision("上游不可达", "high", "ESCALATE")
        c = compare_decisions(old, new)
        self.assertEqual(c["status"], "regressed")
        self.assertEqual(c["label"], "状态变差")
        self.assertEqual(c["summary"], "状态变差：正常 → 上游不可达")

    def test_different_abnormal_is_changed(self):
        old = _decision("DNS 解析失败", "high", "ACT_DNS_REPAIR")
        new = _decision("代理配置漂移", "medium", "ACT_PROXY_FIX")
        c = compare_decisions(old, new)
        self.assertEqual(c["status"], "changed")
        self.assertEqual(c["label"], "结论变化")
        self.assertEqual(c["summary"], "结论变化：DNS 解析失败 → 代理配置漂移")
        self.assertEqual(c["old_action"], "ACT_DNS_REPAIR")
        self.assertEqual(c["new_action"], "ACT_PROXY_FIX")

    def test_missing_fields_default_to_unknown(self):
        c = compare_decisions({}, {"diagnosis": "正常"})
        self.assertEqual(c["old_diagnosis"], "未知")
        self.assertEqual(c["new_diagnosis"], "正常")
        self.assertEqual(c["status"], "recovered")
        self.assertIsNone(c["old_confidence"])
        self.assertIsNone(c["new_action"])


class TimelineHelperTests(unittest.TestCase):
    def test_latest_backup_scans_execution_log_in_reverse(self):
        inc = {
            "execution_log": [
                {"kind": "apply", "ts": "t1", "result": {"backup_file": "backups/first.json"}},
                {"kind": "rollback", "ts": "t2", "result": {"ok": True, "status": "rolled_back"}},
                {"kind": "apply", "ts": "t3", "result": {"backup_file": "backups/second.json"}},
                "garbage",
                {"kind": "retest", "ts": "t4", "result": None},
                {"kind": "rollback", "ts": "t5", "result": {"backup_file": None}},
            ],
            "execution": {"backup_file": "backups/legacy.json"},
        }
        self.assertEqual(latest_backup_file(inc), "backups/second.json")

    def test_latest_backup_falls_back_to_legacy_execution(self):
        self.assertEqual(
            latest_backup_file({"execution": {"backup_file": "backups/legacy.json"}}),
            "backups/legacy.json",
        )
        # execution_log 存在但没有 backup_file 时同样回退到 execution
        self.assertEqual(
            latest_backup_file({
                "execution_log": [{"kind": "rollback", "ts": "t", "result": {"ok": True}}],
                "execution": {"backup_file": "backups/legacy.json"},
            }),
            "backups/legacy.json",
        )
        self.assertIsNone(latest_backup_file({}))
        self.assertIsNone(latest_backup_file({"execution": {"backup_file": None}}))
        self.assertIsNone(latest_backup_file(None))

    def test_append_execution_event_initializes_list_and_uses_ts_priority(self):
        inc = {}
        res1 = {"ok": True, "finished_ts": "2026-12-20T12:00:00+08:00"}
        log = append_execution_event(inc, "apply", res1)
        self.assertIs(inc["execution_log"], log)
        self.assertEqual(log, [{"kind": "apply", "ts": "2026-12-20T12:00:00+08:00", "result": res1}])
        self.assertIs(log[0]["result"], res1)

        # 显式 ts 优先于 finished_ts
        res2 = {"ok": False, "finished_ts": "ignored"}
        log = append_execution_event(inc, "rollback", res2, ts="2026-12-20T13:00:00+08:00")
        self.assertEqual(len(log), 2)
        self.assertEqual(log[1], {"kind": "rollback", "ts": "2026-12-20T13:00:00+08:00", "result": res2})

        # 无 finished_ts 时自动生成非空时间戳
        log = append_execution_event(inc, "apply", {"ok": True})
        self.assertEqual(len(log), 3)
        self.assertIsInstance(log[2]["ts"], str)
        self.assertTrue(log[2]["ts"])
        self.assertEqual(log[2]["result"], {"ok": True})

    def test_append_execution_event_replaces_non_list_log(self):
        inc = {"execution_log": "not-a-list"}
        log = append_execution_event(inc, "apply", {"ok": True})
        self.assertIs(inc["execution_log"], log)
        self.assertEqual(len(log), 1)
        self.assertEqual(log[0]["kind"], "apply")


class RetestIncidentTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.root = Path(self.td.name)
        self.logs = self.root / "logs"
        self.logs.mkdir()
        self.inv = self.root / "inventory.json"
        self.cfg = copy.deepcopy(DEFAULTS)
        self.cfg["paths"]["logs_dir"] = str(self.logs)
        self.cfg["paths"]["action_codes"] = str(ACTION_CODES)
        self.cfg["paths"]["inventory"] = str(self.inv)

    def _old_incident(self, evidence, decision=None, inc_id="20261220-100000-001"):
        return {
            "schema": "netops.incident.v1",
            "id": inc_id,
            "ts": "2026-12-20T10:00:00+08:00",
            "trigger": "cli",
            "mode": "read-only",
            "mutations": [],
            "evidence": evidence,
            "decision": decision if decision is not None else _decision("DNS 解析失败", "high", "ACT_DNS_REPAIR"),
            "extra": {},
        }

    def _write_old(self, incident):
        inc_dir = self.logs / "incidents"
        inc_dir.mkdir(parents=True, exist_ok=True)
        f = inc_dir / f"{incident['id']}.json"
        f.write_text(json.dumps(incident, ensure_ascii=False, indent=2), encoding="utf-8")
        return f

    def _audit_lines(self):
        log = self.logs / "audit.jsonl"
        if not log.exists():
            return []
        return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line.strip()]

    def test_endpoint_retest_recovers_with_real_decision_engine(self):
        old_ep = endpoint_dns_fail()
        old_decision = decide(old_ep, table_path=ACTION_CODES)
        old_inc = self._old_incident({"endpoint": old_ep}, decision=old_decision)
        old_file = self._write_old(old_inc)

        calls = []
        new_ep = endpoint_healthy()

        def fake_endpoint_collect(cfg):
            calls.append(cfg)
            return new_ep

        res = retest_incident(old_inc, old_file, self.cfg, endpoint_collect=fake_endpoint_collect)

        self.assertIs(res["ok"], True)
        self.assertEqual(res["old_incident_id"], old_inc["id"])
        self.assertNotEqual(res["new_incident_id"], old_inc["id"])
        self.assertEqual(calls, [self.cfg])
        self.assertEqual(res["sources"], {"endpoint": "refreshed"})
        self.assertEqual(res["notes"], [])
        comp = res["comparison"]
        self.assertEqual(comp["status"], "recovered")
        self.assertEqual(comp["label"], "已恢复")
        self.assertEqual(comp["old_diagnosis"], "DNS 解析失败")
        self.assertEqual(comp["new_diagnosis"], "正常")
        self.assertEqual(comp["old_confidence"], "high")
        self.assertEqual(comp["new_confidence"], "high")
        self.assertEqual(comp["old_action"], old_decision["action"])

        new_file = Path(res["new_incident_file"])
        self.assertEqual(new_file, self.logs / "incidents" / f"{res['new_incident_id']}.json")
        self.assertTrue(new_file.exists())
        new_inc = json.loads(new_file.read_text(encoding="utf-8"))
        self.assertEqual(new_inc["schema"], "netops.incident.v1")
        self.assertEqual(new_inc["id"], res["new_incident_id"])
        self.assertEqual(new_inc["trigger"], "retest")
        self.assertEqual(new_inc["mode"], "retest-readonly")
        self.assertEqual(new_inc["mutations"], [])
        self.assertEqual(new_inc["evidence"]["endpoint"], new_ep)
        self.assertEqual(new_inc["decision"]["diagnosis"], "正常")
        self.assertEqual(new_inc["extra"], {"sources": {"endpoint": "refreshed"}, "notes": []})
        self.assertEqual(new_inc["retest_of"], old_inc["id"])
        self.assertEqual(new_inc["retest_sources"], {"endpoint": "refreshed"})
        self.assertEqual(comp["new_action"], new_inc["decision"]["action"])

        # 旧记录追加 retests 摘要并写回
        old_loaded = json.loads(old_file.read_text(encoding="utf-8"))
        self.assertEqual(len(old_loaded["retests"]), 1)
        summary = old_loaded["retests"][0]
        self.assertEqual(summary["ts"], new_inc["ts"])
        self.assertEqual(summary["incident_id"], res["new_incident_id"])
        self.assertEqual(summary["status"], "recovered")
        self.assertEqual(summary["label"], "已恢复")
        self.assertEqual(summary["old_diagnosis"], "DNS 解析失败")
        self.assertEqual(summary["new_diagnosis"], "正常")
        self.assertEqual(summary["sources"], {"endpoint": "refreshed"})

        # 审计记录
        audit = self._audit_lines()
        self.assertEqual(len(audit), 1)
        rec = audit[0]
        self.assertEqual(rec["trigger"], "retest")
        self.assertEqual(rec["incident_id"], res["new_incident_id"])
        self.assertEqual(rec["retest_of"], old_inc["id"])
        self.assertEqual(rec["diagnosis"], "正常")
        self.assertEqual(rec["confidence"], new_inc["decision"]["confidence"])
        self.assertEqual(rec["action"], new_inc["decision"]["action"])
        self.assertEqual(rec["requires_approval"], new_inc["decision"]["requires_approval"])
        self.assertEqual(rec["ts"], new_inc["ts"])

    def test_all_three_sources_refreshed_and_extra_evidence_preserved(self):
        cfg_path = self.root / "device.cfg"
        cfg_text = (
            "sysname RETEST-SW\n#\nvlan batch 10 20\n#\n"
            "interface GigabitEthernet0/0/1\n port link-type trunk\n"
            " port trunk allow-pass vlan 10 20\n#\nreturn\n"
        )
        cfg_path.write_text(cfg_text, encoding="utf-8")
        intent_path = self.root / "intent.cfg"
        intent_path.write_text(cfg_text, encoding="utf-8")
        pcap_path = self.root / "sample.pcap"
        pcap_path.write_bytes(b"dummy-pcap-bytes")

        old_ep = endpoint_dns_fail()
        old_dev = {
            "schema": "netops.device-evidence.v1",
            "meta": {"device": "OLD-SW", "source": f"file:{cfg_path}", "vendor": "huawei_vrp"},
            "interfaces": {},
            "errors": [],
            "intent": {"config": cfg_text, "source": f"file:{intent_path}"},
        }
        old_pcap = {
            "schema": "netops.pcap-evidence.v1",
            "meta": {"file": str(pcap_path), "target": "example.com", "packets": 1},
            "experts": [],
        }
        old_inc = self._old_incident(
            {"endpoint": old_ep, "device": old_dev, "pcap": old_pcap, "custom": {"keep": [1, 2, 3]}},
            decision=_decision("DNS 解析失败", "high", "ACT_DNS_REPAIR"),
        )
        old_file = self._write_old(old_inc)

        fresh_ep = endpoint_healthy()
        fresh_pcap = {"schema": "netops.pcap-evidence.v1", "meta": {"file": str(pcap_path), "target": "example.com", "packets": 7}, "experts": []}
        new_decision = _decision("设备端口 Down", "medium", "ESCALATE", True)
        ep_calls, dev_calls, pcap_calls, decide_calls = [], [], [], []

        from netops.collect.device import collect_from_file as real_collect_file

        def spy_dev(path, intent_file=None):
            dev_calls.append((path, intent_file))
            return real_collect_file(path, intent_file=intent_file)

        def spy_pcap(path, target=None):
            pcap_calls.append((path, target))
            return fresh_pcap

        def spy_decide(evidence, table_path=None):
            decide_calls.append((evidence, table_path))
            return new_decision

        res = retest_incident(
            old_inc,
            old_file,
            self.cfg,
            endpoint_collect=lambda cfg: (ep_calls.append(cfg) or fresh_ep),
            device_collect_file=spy_dev,
            pcap_analyze=spy_pcap,
            decide_fn=spy_decide,
        )

        self.assertIs(res["ok"], True)
        self.assertEqual(res["sources"], {"endpoint": "refreshed", "device": "refreshed", "pcap": "refreshed"})
        self.assertEqual(res["notes"], [])
        self.assertEqual(ep_calls, [self.cfg])
        self.assertEqual(dev_calls, [(str(cfg_path), str(intent_path))])
        self.assertEqual(pcap_calls, [(str(pcap_path), "example.com")])

        # decide_fn 收到刷新后的证据 bundle 与解析后的动作码表路径
        self.assertEqual(len(decide_calls), 1)
        bundle_arg, table_arg = decide_calls[0]
        self.assertEqual(table_arg, ACTION_CODES)
        self.assertEqual(bundle_arg["endpoint"], fresh_ep)
        self.assertEqual(bundle_arg["device"]["meta"]["device"], "RETEST-SW")
        self.assertEqual(bundle_arg["device"]["meta"]["source"], f"file:{cfg_path}")
        self.assertEqual(bundle_arg["device"]["intent"]["source"], f"file:{intent_path}")
        self.assertEqual(bundle_arg["pcap"], fresh_pcap)
        self.assertEqual(bundle_arg["custom"], {"keep": [1, 2, 3]})

        comp = res["comparison"]
        self.assertEqual(comp["status"], "changed")
        self.assertEqual(comp["label"], "结论变化")
        self.assertEqual(comp["old_diagnosis"], "DNS 解析失败")
        self.assertEqual(comp["new_diagnosis"], "设备端口 Down")

        new_inc = json.loads(Path(res["new_incident_file"]).read_text(encoding="utf-8"))
        self.assertEqual(new_inc["decision"], new_decision)
        self.assertEqual(new_inc["evidence"]["custom"], {"keep": [1, 2, 3]})
        self.assertEqual(new_inc["evidence"]["device"]["meta"]["device"], "RETEST-SW")
        self.assertIn("intent", new_inc["evidence"]["device"])
        self.assertEqual(new_inc["evidence"]["pcap"], fresh_pcap)

        old_loaded = json.loads(old_file.read_text(encoding="utf-8"))
        summary = old_loaded["retests"][0]
        self.assertEqual(summary["status"], "changed")
        self.assertEqual(summary["label"], "结论变化")
        self.assertEqual(summary["old_diagnosis"], "DNS 解析失败")
        self.assertEqual(summary["new_diagnosis"], "设备端口 Down")
        self.assertEqual(summary["sources"], {"endpoint": "refreshed", "device": "refreshed", "pcap": "refreshed"})
        # 旧记录原有证据不被就地改写
        self.assertEqual(old_inc["evidence"]["device"], old_dev)
        self.assertEqual(old_inc["evidence"]["endpoint"], old_ep)

        audit = self._audit_lines()
        self.assertEqual(len(audit), 1)
        self.assertEqual(audit[0]["trigger"], "retest")
        self.assertEqual(audit[0]["diagnosis"], "设备端口 Down")
        self.assertEqual(audit[0]["confidence"], "medium")
        self.assertEqual(audit[0]["action"], "ESCALATE")

    def test_reuse_fallbacks_for_unknown_source_and_missing_pcap_file(self):
        old_dev = {"schema": "netops.device-evidence.v1", "meta": {"device": "SW", "source": "fixture"}, "interfaces": {}, "errors": []}
        missing_pcap = self.root / "does-not-exist.pcap"
        old_pcap = {"schema": "netops.pcap-evidence.v1", "meta": {"file": str(missing_pcap)}, "experts": []}
        old_inc = self._old_incident({"device": old_dev, "pcap": old_pcap}, decision=_decision("未知", "low", "ESCALATE"))
        old_file = self._write_old(old_inc)
        calls = []

        def spy_decide(evidence, table_path=None):
            calls.append((evidence, table_path))
            return _decision("正常", "high", None)

        res = retest_incident(old_inc, old_file, self.cfg, decide_fn=spy_decide)

        self.assertEqual(res["sources"], {"device": "reused", "pcap": "reused"})
        self.assertEqual(len(res["notes"]), 2)
        self.assertTrue(any("不支持自动刷新" in n and "fixture" in n for n in res["notes"]))
        self.assertTrue(any("抓包文件不可用" in n for n in res["notes"]))
        self.assertEqual(res["comparison"]["status"], "recovered")
        bundle_arg, table_arg = calls[0]
        self.assertEqual(table_arg, ACTION_CODES)
        self.assertEqual(bundle_arg["device"], old_dev)
        self.assertEqual(bundle_arg["pcap"], old_pcap)
        new_inc = json.loads(Path(res["new_incident_file"]).read_text(encoding="utf-8"))
        self.assertEqual(new_inc["evidence"]["device"], old_dev)
        self.assertEqual(new_inc["evidence"]["pcap"], old_pcap)
        self.assertEqual(new_inc["extra"]["notes"], res["notes"])

    def test_missing_device_file_reuses_old_evidence(self):
        missing_cfg = self.root / "gone.cfg"
        old_dev = {"schema": "netops.device-evidence.v1", "meta": {"device": "SW", "source": f"file:{missing_cfg}"}, "interfaces": {}, "errors": []}
        old_inc = self._old_incident({"device": old_dev})
        old_file = self._write_old(old_inc)

        def fail_file(*args, **kwargs):
            raise AssertionError("missing file must not be re-parsed")

        res = retest_incident(
            old_inc, old_file, self.cfg,
            device_collect_file=fail_file,
            decide_fn=lambda evidence, table_path=None: _decision("DNS 解析失败"),
        )
        self.assertEqual(res["sources"], {"device": "reused"})
        self.assertTrue(any("设备配置文件不存在" in n for n in res["notes"]))
        new_inc = json.loads(Path(res["new_incident_file"]).read_text(encoding="utf-8"))
        self.assertEqual(new_inc["evidence"]["device"], old_dev)

    def test_ssh_device_refresh_matches_inventory_list_and_single_dict(self):
        dev_list = {"devices": [{"name": "SW-5", "host": "10.0.0.5", "user": "admin", "vendor": "huawei_vrp"}]}
        dev_single = {"name": "SW-5", "host": "10.0.0.5", "user": "admin"}
        cases = [
            (dev_list, "ssh:admin@10.0.0.5:22"),
            (dev_single, "ssh:10.0.0.5"),
        ]
        for idx, (inventory, source) in enumerate(cases):
            with self.subTest(source=source):
                self.inv.write_text(json.dumps(inventory, ensure_ascii=False), encoding="utf-8")
                old_dev = {"schema": "netops.device-evidence.v1", "meta": {"device": "SW-5", "source": source}, "interfaces": {}, "errors": []}
                fresh_dev = {"schema": "netops.device-evidence.v1", "meta": {"device": "SW-5", "source": source, "mode": "online"}, "interfaces": {"G0/1": {}}, "errors": []}
                old_inc = self._old_incident({"device": old_dev}, inc_id=f"20261220-100000-10{idx}")
                old_file = self._write_old(old_inc)
                online_calls = []
                decide_calls = []

                def spy_online(dev, cfg):
                    online_calls.append((dev, cfg))
                    return fresh_dev

                def spy_decide(evidence, table_path=None):
                    decide_calls.append((evidence, table_path))
                    return _decision("正常", "high", None)

                res = retest_incident(
                    old_inc, old_file, self.cfg,
                    device_collect_online=spy_online,
                    decide_fn=spy_decide,
                )
                self.assertEqual(res["sources"], {"device": "refreshed"})
                self.assertEqual(res["notes"], [])
                self.assertEqual(len(online_calls), 1)
                dev_arg, cfg_arg = online_calls[0]
                self.assertEqual(dev_arg["host"], "10.0.0.5")
                self.assertIs(cfg_arg, self.cfg)
                self.assertEqual(decide_calls[0][0]["device"], fresh_dev)
                new_inc = json.loads(Path(res["new_incident_file"]).read_text(encoding="utf-8"))
                self.assertEqual(new_inc["evidence"]["device"], fresh_dev)

    def test_ssh_device_no_inventory_match_reuses_old(self):
        self.inv.write_text(json.dumps({"devices": [{"host": "10.0.0.9", "user": "admin"}]}), encoding="utf-8")
        old_dev = {"schema": "netops.device-evidence.v1", "meta": {"source": "ssh:admin@10.0.0.5:22"}, "interfaces": {}, "errors": []}
        old_inc = self._old_incident({"device": old_dev})
        old_file = self._write_old(old_inc)

        def fail_online(*args, **kwargs):
            raise AssertionError("no matching device; online collector must not run")

        res = retest_incident(
            old_inc, old_file, self.cfg,
            device_collect_online=fail_online,
            decide_fn=lambda evidence, table_path=None: _decision("DNS 解析失败"),
        )
        self.assertEqual(res["sources"], {"device": "reused"})
        self.assertTrue(any("未找到" in n for n in res["notes"]))
        new_inc = json.loads(Path(res["new_incident_file"]).read_text(encoding="utf-8"))
        self.assertEqual(new_inc["evidence"]["device"], old_dev)

    def test_ssh_device_online_error_reuses_old_evidence(self):
        self.inv.write_text(json.dumps({"devices": [{"host": "10.0.0.5", "user": "admin"}]}), encoding="utf-8")
        old_dev = {"schema": "netops.device-evidence.v1", "meta": {"source": "ssh:admin@10.0.0.5:22"}, "interfaces": {}, "errors": []}
        old_inc = self._old_incident({"device": old_dev})
        old_file = self._write_old(old_inc)

        def boom(dev, cfg):
            raise RuntimeError("ssh timeout")

        res = retest_incident(
            old_inc, old_file, self.cfg,
            device_collect_online=boom,
            decide_fn=lambda evidence, table_path=None: _decision("DNS 解析失败"),
        )
        self.assertEqual(res["sources"], {"device": "error"})
        self.assertTrue(any("设备在线采集失败" in n and "ssh timeout" in n for n in res["notes"]))
        new_inc = json.loads(Path(res["new_incident_file"]).read_text(encoding="utf-8"))
        self.assertEqual(new_inc["evidence"]["device"], old_dev)

    def test_endpoint_error_uses_structured_failure_evidence(self):
        old_ep = endpoint_dns_fail()
        old_inc = self._old_incident({"endpoint": old_ep})
        old_file = self._write_old(old_inc)
        decide_calls = []

        def boom(cfg):
            raise RuntimeError("probe boom")

        def spy_decide(evidence, table_path=None):
            decide_calls.append((evidence, table_path))
            return _decision("未知", "low", "ESCALATE")

        res = retest_incident(
            old_inc, old_file, self.cfg,
            endpoint_collect=boom,
            decide_fn=spy_decide,
        )
        self.assertIs(res["ok"], True)
        self.assertEqual(res["sources"], {"endpoint": "error"})
        self.assertEqual(len(res["notes"]), 1)
        self.assertIn("端点重新采集失败", res["notes"][0])
        self.assertIn("probe boom", res["notes"][0])
        self.assertEqual(res["comparison"]["status"], "changed")
        self.assertEqual(res["comparison"]["old_diagnosis"], "DNS 解析失败")
        self.assertEqual(res["comparison"]["new_diagnosis"], "未知")

        bundle_arg, _table_arg = decide_calls[0]
        failure = bundle_arg["endpoint"]
        self.assertEqual(failure["schema"], "netops.evidence.v2")
        self.assertIs(failure["meta"]["mutated"], False)
        self.assertTrue(failure["meta"]["ts"])
        self.assertEqual(failure["errors"], [{"section": "endpoint.collect", "error": "probe boom"}])
        self.assertEqual(failure["link"]["adapters"], [])
        self.assertEqual(failure["network"]["dns"]["queries"], {})
        self.assertEqual(failure["app"], {"tcp": [], "https": []})

        new_inc = json.loads(Path(res["new_incident_file"]).read_text(encoding="utf-8"))
        self.assertEqual(new_inc["evidence"]["endpoint"]["errors"][0]["error"], "probe boom")
        self.assertEqual(new_inc["extra"]["sources"], {"endpoint": "error"})
        self.assertEqual(new_inc["decision"]["diagnosis"], "未知")
        audit = self._audit_lines()
        self.assertEqual(audit[-1]["trigger"], "retest")
        self.assertEqual(audit[-1]["diagnosis"], "未知")

    def test_device_and_pcap_errors_reuse_old_evidence(self):
        cfg_path = self.root / "dev.cfg"
        cfg_path.write_text("sysname SW\n", encoding="utf-8")
        pcap_path = self.root / "cap.pcap"
        pcap_path.write_bytes(b"dummy")
        old_dev = {"schema": "netops.device-evidence.v1", "meta": {"device": "OLD", "source": f"file:{cfg_path}"}, "interfaces": {}, "errors": []}
        old_pcap = {"schema": "netops.pcap-evidence.v1", "meta": {"file": str(pcap_path)}, "experts": []}
        old_inc = self._old_incident({"device": old_dev, "pcap": old_pcap})
        old_file = self._write_old(old_inc)
        decide_calls = []

        def boom_dev(path, intent_file=None):
            raise ValueError("parse boom")

        def boom_pcap(path, target=None):
            raise ValueError("pcap boom")

        def spy_decide(evidence, table_path=None):
            decide_calls.append((evidence, table_path))
            return _decision("DNS 解析失败")

        res = retest_incident(
            old_inc, old_file, self.cfg,
            device_collect_file=boom_dev,
            pcap_analyze=boom_pcap,
            decide_fn=spy_decide,
        )
        self.assertIs(res["ok"], True)
        self.assertEqual(res["sources"], {"device": "error", "pcap": "error"})
        self.assertEqual(len(res["notes"]), 2)
        self.assertTrue(any("设备配置重新解析失败" in n and "parse boom" in n for n in res["notes"]))
        self.assertTrue(any("抓包文件重新分析失败" in n and "pcap boom" in n for n in res["notes"]))
        bundle_arg, _ = decide_calls[0]
        self.assertEqual(bundle_arg["device"], old_dev)
        self.assertEqual(bundle_arg["pcap"], old_pcap)
        new_inc = json.loads(Path(res["new_incident_file"]).read_text(encoding="utf-8"))
        self.assertEqual(new_inc["evidence"]["device"], old_dev)
        self.assertEqual(new_inc["evidence"]["pcap"], old_pcap)
        self.assertEqual(res["comparison"]["status"], "unchanged")
        old_loaded = json.loads(old_file.read_text(encoding="utf-8"))
        self.assertEqual(old_loaded["retests"][0]["sources"], {"device": "error", "pcap": "error"})

    def test_no_evidence_raises_value_error(self):
        cases = [
            {},
            {"capture": {"packets": 1}},
            {"endpoint": None, "device": "bad", "pcap": []},
        ]
        for idx, evidence in enumerate(cases):
            with self.subTest(evidence=evidence):
                inc = self._old_incident(evidence, inc_id=f"20261220-100000-20{idx}")
                old_file = self._write_old(inc)
                before = old_file.read_text(encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "该记录没有可复测的证据"):
                    retest_incident(inc, old_file, self.cfg, decide_fn=lambda *a, **k: _decision("正常"))
                self.assertEqual(old_file.read_text(encoding="utf-8"), before)
        self.assertEqual(self._audit_lines(), [])
        inc_dir = self.logs / "incidents"
        self.assertEqual(len(list(inc_dir.glob("*.json"))), 3)


class CliRetestRollbackTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.root = Path(self.td.name)
        self.logs = self.root / "logs"
        self.logs.mkdir()
        self.inv = self.root / "inventory.json"
        self.cfg_file = self.root / "cfg.json"
        self.cfg_file.write_text(json.dumps({
            "paths": {
                "logs_dir": str(self.logs),
                "action_codes": str(ACTION_CODES),
                "inventory": str(self.inv),
            }
        }, ensure_ascii=False), encoding="utf-8")

    def _run_cli(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cli.main(["--config", str(self.cfg_file), *argv])
        text = out.getvalue().strip()
        return rc, (json.loads(text) if text else None)

    def _incident(self, inc_id="20261220-100000-001", evidence=None, decision=None, **extra):
        base = {
            "schema": "netops.incident.v1",
            "id": inc_id,
            "ts": "2026-12-20T10:00:00+08:00",
            "trigger": "cli",
            "mode": "read-only",
            "mutations": [],
            "evidence": evidence if evidence is not None else {
                "device": {"schema": "netops.device-evidence.v1",
                           "meta": {"device": "SW", "source": "fixture"}, "interfaces": {}, "errors": []}
            },
            "decision": decision if decision is not None else _decision("设备端口 Down"),
            "extra": {},
        }
        base.update(extra)
        return base

    def _write_old(self, incident):
        inc_dir = self.logs / "incidents"
        inc_dir.mkdir(parents=True, exist_ok=True)
        f = inc_dir / f"{incident['id']}.json"
        f.write_text(json.dumps(incident, ensure_ascii=False, indent=2), encoding="utf-8")
        return f

    def _audit_lines(self):
        log = self.logs / "audit.jsonl"
        if not log.exists():
            return []
        return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line.strip()]

    def _backup(self, name="backup.json", **overrides):
        data = {
            "kind": "proxy_backup",
            "schema": "netops.proxy-backup.v1",
            "wininet": {"enable": 1, "server": "127.0.0.1:7890"},
            "env": {"HTTP_PROXY": "http://127.0.0.1:7890"},
        }
        data.update(overrides)
        p = self.root / name
        p.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        return p

    def _apply_result(self, backup_path, ts="2026-12-20T11:00:00+08:00"):
        return {
            "schema": "netops.execution.v1",
            "ok": True,
            "action": "ACT_PROXY_FIX",
            "status": "applied",
            "detail": "已关闭系统代理",
            "backup_file": str(backup_path),
            "finished_ts": ts,
            "rollback": "可还原",
            "verification": {"ok": True},
        }

    def _incident_with_apply_log(self, backup_path, inc_id="20261220-100000-001"):
        apply_res = self._apply_result(backup_path)
        inc = self._incident(
            inc_id=inc_id,
            decision=_decision("代理配置漂移", "high", "ACT_PROXY_FIX"),
            execution_log=[{"kind": "apply", "ts": apply_res["finished_ts"], "result": apply_res}],
            execution=apply_res,
        )
        return inc, self._write_old(inc)

    # ---------------- retest ----------------

    def test_cli_retest_success_prints_json_and_writes_records(self):
        old_inc = self._incident()
        old_file = self._write_old(old_inc)
        new_decision = _decision("正常", "high", None)
        with mock.patch("netops.decide.engine.decide", return_value=new_decision) as mdecide:
            rc, out = self._run_cli("retest", old_inc["id"])
        self.assertEqual(rc, 0)
        self.assertIs(out["ok"], True)
        self.assertEqual(out["old_incident_id"], old_inc["id"])
        self.assertNotEqual(out["new_incident_id"], old_inc["id"])
        self.assertEqual(out["comparison"]["status"], "recovered")
        self.assertEqual(out["comparison"]["label"], "已恢复")
        self.assertEqual(out["comparison"]["old_diagnosis"], "设备端口 Down")
        self.assertEqual(out["comparison"]["new_diagnosis"], "正常")
        self.assertEqual(out["sources"], {"device": "reused"})
        self.assertIsInstance(out["notes"], list)
        self.assertTrue(Path(out["new_incident_file"]).exists())

        self.assertEqual(mdecide.call_count, 1)
        args, kwargs = mdecide.call_args
        self.assertEqual(kwargs["table_path"], ACTION_CODES)
        self.assertEqual(args[0]["device"]["meta"]["device"], "SW")

        new_inc = json.loads(Path(out["new_incident_file"]).read_text(encoding="utf-8"))
        self.assertEqual(new_inc["trigger"], "retest")
        self.assertEqual(new_inc["mode"], "retest-readonly")
        self.assertEqual(new_inc["retest_of"], old_inc["id"])
        self.assertEqual(new_inc["extra"]["sources"], {"device": "reused"})
        self.assertEqual(new_inc["decision"], new_decision)

        old_loaded = json.loads(old_file.read_text(encoding="utf-8"))
        self.assertEqual(len(old_loaded["retests"]), 1)
        self.assertEqual(old_loaded["retests"][0]["incident_id"], out["new_incident_id"])
        self.assertEqual(old_loaded["retests"][0]["status"], "recovered")

        audit = self._audit_lines()
        self.assertEqual(len(audit), 1)
        self.assertEqual(audit[0]["trigger"], "retest")
        self.assertEqual(audit[0]["incident_id"], out["new_incident_id"])
        self.assertEqual(audit[0]["retest_of"], old_inc["id"])
        self.assertEqual(audit[0]["diagnosis"], "正常")

    def test_cli_retest_error_outputs_json_and_returns_1(self):
        rc, out = self._run_cli("retest", "no-such-incident")
        self.assertEqual(rc, 1)
        self.assertIs(out["ok"], False)
        self.assertIn("error", out)
        self.assertEqual(self._audit_lines(), [])

        inc = self._incident(inc_id="20261220-100000-002", evidence={})
        old_file = self._write_old(inc)
        before = old_file.read_text(encoding="utf-8")
        rc, out = self._run_cli("retest", inc["id"])
        self.assertEqual(rc, 1)
        self.assertIs(out["ok"], False)
        self.assertIn("该记录没有可复测的证据", out["error"])
        self.assertEqual(old_file.read_text(encoding="utf-8"), before)
        self.assertEqual(self._audit_lines(), [])
        self.assertEqual(len(list((self.logs / "incidents").glob("*.json"))), 1)

    # ---------------- apply timeline ----------------

    def test_cli_apply_appends_execution_event(self):
        fake_res = {
            "schema": "netops.execution.v1",
            "ok": True,
            "action": "ACT_NOOP",
            "status": "applied",
            "detail": "网络正常，无需处置",
            "finished_ts": "2026-12-20T12:00:00+08:00",
            "backup_file": None,
            "rollback": "无需回滚",
            "verification": {"ok": True},
        }
        existing_event = {"kind": "apply", "ts": "t0", "result": {"ok": True, "status": "applied"}}
        inc = self._incident(
            decision=_decision("正常", "high", None, requires_approval=False),
            execution_log=[existing_event],
        )
        f = self._write_old(inc)
        with mock.patch("netops.exec.executor.apply_decision", return_value=fake_res) as mapply, \
                mock.patch("netops.exec.executor.SystemBackend", side_effect=AssertionError("no backend")):
            rc, out = self._run_cli("apply", inc["id"], "--confirm")
        self.assertEqual(rc, 0)
        self.assertEqual(out, fake_res)
        self.assertEqual(mapply.call_count, 1)
        self.assertIs(mapply.call_args.kwargs["confirm"], True)
        self.assertIs(mapply.call_args.kwargs["dry_run"], False)

        reloaded = json.loads(f.read_text(encoding="utf-8"))
        self.assertEqual(reloaded["execution"], fake_res)
        self.assertEqual(len(reloaded["execution_log"]), 2)
        self.assertEqual(reloaded["execution_log"][0], existing_event)
        self.assertEqual(reloaded["execution_log"][1], {
            "kind": "apply",
            "ts": "2026-12-20T12:00:00+08:00",
            "result": fake_res,
        })
        audit = self._audit_lines()
        self.assertEqual(audit[-1]["trigger"], "cli-apply")
        self.assertEqual(audit[-1]["incident_id"], inc["id"])
        self.assertEqual(audit[-1]["execution_status"], "applied")

    # ---------------- rollback ----------------

    def test_cli_rollback_dry_run_makes_no_changes(self):
        backup = self._backup()
        inc, f = self._incident_with_apply_log(backup)
        before = f.read_text(encoding="utf-8")
        with mock.patch.object(executor, "rollback", side_effect=AssertionError("must not rollback")) as mrb, \
                mock.patch.object(executor, "SystemBackend", side_effect=AssertionError("no backend")):
            rc, out = self._run_cli("rollback", inc["id"], "--dry-run")
        self.assertEqual(rc, 0)
        self.assertEqual(out, {
            "ok": True,
            "status": "dry_run",
            "backup_file": str(backup),
            "wininet": {"enable": 1, "server": "127.0.0.1:7890"},
            "env": {"HTTP_PROXY": "http://127.0.0.1:7890"},
        })
        mrb.assert_not_called()
        self.assertEqual(f.read_text(encoding="utf-8"), before)
        self.assertEqual(self._audit_lines(), [])

    def test_cli_rollback_refused_without_confirm(self):
        backup = self._backup()
        inc, f = self._incident_with_apply_log(backup)
        before = f.read_text(encoding="utf-8")
        with mock.patch.object(executor, "rollback", side_effect=AssertionError("must not rollback")) as mrb, \
                mock.patch.object(executor, "SystemBackend", side_effect=AssertionError("no backend")):
            rc, out = self._run_cli("rollback", inc["id"])
        self.assertEqual(rc, 1)
        self.assertIs(out["ok"], False)
        self.assertEqual(out["status"], "refused")
        self.assertIn("--confirm", out["detail"])
        mrb.assert_not_called()
        self.assertEqual(f.read_text(encoding="utf-8"), before)
        self.assertEqual(self._audit_lines(), [])

    def test_cli_rollback_confirm_success_appends_event_and_audit(self):
        backup = self._backup("restore.json")
        inc, f = self._incident_with_apply_log(backup)
        original_log = copy.deepcopy(json.loads(f.read_text(encoding="utf-8"))["execution_log"])
        rb = {"ok": True, "status": "rolled_back", "detail": "已从备份恢复系统代理设置（ProxyEnable=1）"}
        with mock.patch.object(executor, "rollback", return_value=rb) as mrb, \
                mock.patch.object(executor, "SystemBackend", side_effect=AssertionError("no backend")):
            rc, out = self._run_cli("rollback", inc["id"], "--confirm")
        self.assertEqual(rc, 0)
        self.assertEqual(out, rb)
        mrb.assert_called_once_with(str(backup))

        reloaded = json.loads(f.read_text(encoding="utf-8"))
        log = reloaded["execution_log"]
        self.assertEqual(len(log), 2)
        self.assertEqual(log[0], original_log[0])
        self.assertEqual(log[1]["kind"], "rollback")
        self.assertIsInstance(log[1]["ts"], str)
        self.assertTrue(log[1]["ts"])
        self.assertEqual(log[1]["result"], dict(rb, action="ROLLBACK"))
        # 回滚事件没有 backup_file，latest_backup_file 仍能找到原执行备份
        self.assertEqual(latest_backup_file(reloaded), str(backup))

        audit = self._audit_lines()
        self.assertEqual(len(audit), 1)
        rec = audit[0]
        self.assertEqual(rec["trigger"], "cli-rollback")
        self.assertEqual(rec["incident_id"], inc["id"])
        self.assertEqual(rec["action"], "ROLLBACK")
        self.assertEqual(rec["execution_status"], "rolled_back")
        self.assertEqual(rec["backup_file"], str(backup))
        self.assertIs(rec["ok"], True)
        self.assertIs(rec["requires_approval"], False)
        self.assertEqual(rec["diagnosis"], "代理配置漂移")
        self.assertEqual(rec["confidence"], "high")

    def test_cli_rollback_confirm_failure_still_records_event_and_audit(self):
        backup = self._backup("restore.json")
        inc, f = self._incident_with_apply_log(backup)
        rb = {"ok": False, "status": "failed", "detail": "回滚失败: 模拟写入失败"}
        with mock.patch.object(executor, "rollback", return_value=rb) as mrb, \
                mock.patch.object(executor, "SystemBackend", side_effect=AssertionError("no backend")):
            rc, out = self._run_cli("rollback", inc["id"], "--confirm")
        self.assertEqual(rc, 1)
        self.assertEqual(out, rb)
        mrb.assert_called_once_with(str(backup))
        reloaded = json.loads(f.read_text(encoding="utf-8"))
        log = reloaded["execution_log"]
        self.assertEqual(len(log), 2)
        self.assertEqual(log[1]["kind"], "rollback")
        self.assertEqual(log[1]["result"], dict(rb, action="ROLLBACK"))
        self.assertIs(log[1]["result"]["ok"], False)
        audit = self._audit_lines()
        self.assertEqual(len(audit), 1)
        self.assertEqual(audit[0]["trigger"], "cli-rollback")
        self.assertEqual(audit[0]["incident_id"], inc["id"])
        self.assertIs(audit[0]["ok"], False)
        self.assertEqual(audit[0]["execution_status"], "failed")

    def test_cli_rollback_direct_backup_path(self):
        backup = self._backup("direct.json")
        rb = {"ok": True, "status": "rolled_back", "detail": "直接恢复", "action": "ACT_PROXY_FIX"}
        with mock.patch.object(executor, "rollback", return_value=rb) as mrb, \
                mock.patch.object(executor, "SystemBackend", side_effect=AssertionError("no backend")):
            rc, out = self._run_cli("rollback", str(backup), "--confirm")
        self.assertEqual(rc, 0)
        self.assertEqual(out, rb)
        mrb.assert_called_once_with(str(backup))
        audit = self._audit_lines()
        self.assertEqual(len(audit), 1)
        rec = audit[0]
        self.assertEqual(rec["trigger"], "cli-rollback")
        self.assertIsNone(rec["incident_id"])
        self.assertEqual(rec["action"], "ACT_PROXY_FIX")
        self.assertEqual(rec["backup_file"], str(backup))
        self.assertIs(rec["ok"], True)
        self.assertFalse((self.logs / "incidents").exists())

    def test_cli_rollback_legacy_execution_fallback(self):
        backup = self._backup("legacy.json")
        apply_res = self._apply_result(backup)
        inc = self._incident(
            decision=_decision("代理配置漂移", "high", "ACT_PROXY_FIX"),
            execution=apply_res,
        )
        self.assertNotIn("execution_log", inc)
        f = self._write_old(inc)
        rb = {"ok": True, "status": "rolled_back", "detail": "旧记录回滚"}
        with mock.patch.object(executor, "rollback", return_value=rb) as mrb, \
                mock.patch.object(executor, "SystemBackend", side_effect=AssertionError("no backend")):
            rc, out = self._run_cli("rollback", inc["id"], "--confirm")
        self.assertEqual(rc, 0)
        mrb.assert_called_once_with(str(backup))
        reloaded = json.loads(f.read_text(encoding="utf-8"))
        self.assertEqual(reloaded["execution"], apply_res)
        self.assertEqual(len(reloaded["execution_log"]), 1)
        self.assertEqual(reloaded["execution_log"][0]["kind"], "rollback")
        self.assertEqual(reloaded["execution_log"][0]["result"]["action"], "ROLLBACK")
        audit = self._audit_lines()
        self.assertEqual(audit[-1]["incident_id"], inc["id"])
        self.assertEqual(audit[-1]["backup_file"], str(backup))

    def test_cli_rollback_missing_backup_or_unknown_target(self):
        inc = self._incident()
        f = self._write_old(inc)
        before = f.read_text(encoding="utf-8")
        with mock.patch.object(executor, "rollback", side_effect=AssertionError("must not rollback")) as mrb:
            rc, out = self._run_cli("rollback", inc["id"], "--confirm")
        self.assertEqual(rc, 1)
        self.assertIs(out["ok"], False)
        self.assertEqual(out["status"], "no_backup")
        mrb.assert_not_called()
        self.assertEqual(f.read_text(encoding="utf-8"), before)
        self.assertEqual(self._audit_lines(), [])

        rc, out = self._run_cli("rollback", "not-an-incident-or-file")
        self.assertEqual(rc, 1)
        self.assertIs(out["ok"], False)
        self.assertEqual(out["status"], "not_found")

    def test_cli_rollback_dry_run_rejects_bad_backup_files(self):
        inc, f = self._incident_with_apply_log(self._backup())
        before = f.read_text(encoding="utf-8")
        bad_json = self.root / "bad.json"
        bad_json.write_text("not-json", encoding="utf-8")
        wrong_kind = self.root / "wrong.json"
        wrong_kind.write_text(json.dumps({"kind": "other"}), encoding="utf-8")
        with mock.patch.object(executor, "rollback", side_effect=AssertionError("must not rollback")) as mrb:
            rc, out = self._run_cli("rollback", str(bad_json), "--dry-run")
            self.assertEqual(rc, 1)
            self.assertIs(out["ok"], False)
            self.assertEqual(out["status"], "failed")
            self.assertIn("读取备份文件失败", out["detail"])
            rc, out = self._run_cli("rollback", str(wrong_kind), "--dry-run")
            self.assertEqual(rc, 1)
            self.assertIs(out["ok"], False)
            self.assertEqual(out["status"], "failed")
            self.assertIn("proxy_backup", out["detail"])
        mrb.assert_not_called()
        self.assertEqual(f.read_text(encoding="utf-8"), before)
        self.assertEqual(self._audit_lines(), [])

        # 记录里登记的备份文件被删除时 dry-run 失败但不改记录
        missing = self.root / "deleted-backup.json"
        inc2, f2 = self._incident_with_apply_log(missing, inc_id="20261220-100000-009")
        before2 = f2.read_text(encoding="utf-8")
        rc, out = self._run_cli("rollback", inc2["id"], "--dry-run")
        self.assertEqual(rc, 1)
        self.assertIs(out["ok"], False)
        self.assertEqual(out["status"], "failed")
        self.assertEqual(out["backup_file"], str(missing))
        self.assertEqual(f2.read_text(encoding="utf-8"), before2)


if __name__ == "__main__":
    unittest.main()

