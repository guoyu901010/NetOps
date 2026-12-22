"""Tests for netops.collect.probe (fast single-device SSH/SNMP connectivity).

All tests are offline: ``subprocess.run`` is mocked for SSH, and SNMP either
uses an injected ``send_fn`` (a fake UDP transport) or a patched ``snmp_get``.
"""
from __future__ import annotations

import socket
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from netops.collect import probe, snmp
from netops.collect.online_batch import _collector_hint
from netops.collect.probe import probe_device

KEY_PATH = r"C:\keys\id_ed25519"


# ---------------------------------------------------------------------------
# Minimal BER helpers to build SNMP RESPONSE bytes independently of the probe.
# ---------------------------------------------------------------------------
def _len_bytes(n):
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _tlv(tag, content):
    if isinstance(content, str):
        content = content.encode("utf-8")
    return bytes([tag]) + _len_bytes(len(content)) + content


def _int_content(n):
    raw = n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return raw


def _int_tlv(n):
    return _tlv(0x02, _int_content(n))


def _b128(value):
    chunks = [value & 0x7F]
    value >>= 7
    while value:
        chunks.append((value & 0x7F) | 0x80)
        value >>= 7
    return bytes(reversed(chunks))


def _oid_tlv(oid):
    arcs = [int(part) for part in oid.strip(".").split(".")]
    out = bytearray(_b128(40 * arcs[0] + arcs[1]))
    for arc in arcs[2:]:
        out.extend(_b128(arc))
    return _tlv(0x06, bytes(out))


def _sysdescr_response(text, *, value_tag=0x04, value=None, request_id=7,
                       error_status=0, error_index=0, version=1,
                       community="ro-comm"):
    """Build a RESPONSE whose single varbind is sysDescr.0."""
    if value is None:
        value = text.encode("utf-8") if isinstance(text, str) else bytes(text)
    varbind = _tlv(0x30, _oid_tlv(snmp.OID_SYS_DESCR) + _tlv(value_tag, value))
    pdu = _tlv(0xA2, _int_tlv(request_id) + _int_tlv(error_status) + _int_tlv(error_index)
               + _tlv(0x30, varbind))
    return _tlv(0x30, _int_tlv(version) + _tlv(0x04, community.encode("utf-8")) + pdu)


def _request_pdu_info(payload):
    """Return (pdu_tag, community, oid_values_list) parsed from a request payload."""
    _tag, body, _ = snmp.decode_tlv(payload, 0)
    _t, _ver, pos = snmp.decode_tlv(body, 0)
    _t, community, pos = snmp.decode_tlv(body, pos)
    pdu_tag, pdu_body, _ = snmp.decode_tlv(body, pos)
    _t, _rid, p = snmp.decode_tlv(pdu_body, 0)
    _t, _es, p = snmp.decode_tlv(pdu_body, p)
    _t, _ei, p = snmp.decode_tlv(pdu_body, p)
    _t, vbl, p = snmp.decode_tlv(pdu_body, p)
    oids = []
    q = 0
    while q < len(vbl):
        _t, one, q = snmp.decode_tlv(vbl, q)
        _t, oid_content, r = snmp.decode_tlv(one, 0)
        oids.append(snmp.decode_oid(bytes([0x06]) + _len_bytes(len(oid_content)) + oid_content))
    return pdu_tag, bytes(community), oids


class ProbeTestBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmpdir = Path(self._tmp.name)
        self.known_hosts = self.tmpdir / "known_hosts"
        self.cfg = {"device": {"ssh_timeout_s": 5,
                               "ssh_known_hosts": str(self.known_hosts)}}

    def _ssh_device(self, **overrides):
        dev = {"name": "SW-LAB-01", "vendor": "huawei_vrp", "host": "192.0.2.10",
               "port": 2222, "protocol": "ssh", "user": "netops-ro", "key": KEY_PATH}
        dev.update(overrides)
        return dev

    def _run_ssh(self, completed=None, *, side_effect=None, device=None, cfg="default",
                 timeout=None, ssh_exe="ssh"):
        if completed is None and side_effect is None:
            completed = subprocess.CompletedProcess(["ssh"], 0, stdout="", stderr="")
        with mock.patch("netops.collect.device._ssh_exe", return_value=ssh_exe), \
                mock.patch("netops.collect.probe.subprocess.run") as run:
            if side_effect is not None:
                run.side_effect = side_effect
            else:
                run.return_value = completed
            res = probe_device(device if device is not None else self._ssh_device(),
                               cfg=self.cfg if cfg == "default" else cfg, timeout=timeout)
        return res, run


class ProbeResultShapeTests(ProbeTestBase):
    def test_result_shape_and_elapsed_ms_int(self):
        res, _run = self._run_ssh()
        self.assertEqual(set(res), {"ok", "kind", "detail", "elapsed_ms"})
        self.assertIsInstance(res["ok"], bool)
        self.assertIn(res["kind"], ("ssh", "snmp"))
        self.assertIsInstance(res["detail"], str)
        self.assertIsInstance(res["elapsed_ms"], int)
        self.assertGreaterEqual(res["elapsed_ms"], 0)

    def test_elapsed_ms_uses_monotonic_delta(self):
        with mock.patch("netops.collect.probe.time.monotonic", side_effect=[100.0, 100.125]), \
                mock.patch("netops.collect.probe._probe_ssh", return_value=(True, "ok")):
            res = probe_device({"host": "192.0.2.1", "user": "ro"})
        self.assertEqual(res["elapsed_ms"], 125)
        self.assertTrue(res["ok"])

    def test_non_dict_device_conf_is_a_failure_not_an_exception(self):
        for bad in (None, "192.0.2.1", 42, []):
            res = probe_device(bad)
            self.assertFalse(res["ok"])
            self.assertEqual(res["kind"], "ssh")
            self.assertIn("device_conf", res["detail"])
            self.assertIsInstance(res["elapsed_ms"], int)

    def test_unexpected_exception_is_contained(self):
        with mock.patch.object(probe, "_probe_ssh", side_effect=RuntimeError("boom")):
            res = probe_device({"host": "192.0.2.1", "user": "ro"})
        self.assertFalse(res["ok"])
        self.assertEqual(res["kind"], "ssh")
        self.assertIn("RuntimeError", res["detail"])
        self.assertIn("boom", res["detail"])

    def test_collector_selection_matches_online_batch(self):
        cases = [
            ({"host": "192.0.2.1", "user": "ro"}, "ssh"),
            ({"host": "192.0.2.1", "user": "ro", "protocol": "ssh",
              "snmp_community": "stray"}, "ssh"),
            ({"host": "192.0.2.1", "protocol": "snmp"}, "snmp"),
            ({"host": "192.0.2.1", "collector": "snmp"}, "snmp"),
            ({"host": "192.0.2.1", "snmp": True}, "snmp"),
            ({"host": "192.0.2.1", "snmp_community": "ro"}, "snmp"),
            ({"host": "192.0.2.1", "snmp_community": "ro", "user": "ro"}, "ssh"),
        ]
        with mock.patch("netops.collect.device._ssh_exe", return_value=None):
            for dev, expected in cases:
                self.assertEqual(probe._kind_for(dev), expected, dev)
                self.assertEqual(expected, "snmp" if _collector_hint(dev) == "snmp" else "ssh")
                res = probe_device(dev, cfg=self.cfg)
                self.assertEqual(res["kind"], expected, dev)
                self.assertFalse(res["ok"], dev)


class ProbeSshTests(ProbeTestBase):
    def test_ssh_ok_reuses_device_helpers_and_sends_exit(self):
        res, run = self._run_ssh(subprocess.CompletedProcess(["ssh"], 0, stdout="", stderr=""))
        self.assertTrue(res["ok"])
        self.assertEqual(res["kind"], "ssh")
        self.assertIn("SSH 连接/认证成功", res["detail"])
        self.assertIn("netops-ro@192.0.2.10:2222", res["detail"])
        run.assert_called_once()
        args, kwargs = run.call_args
        cmd = args[0]
        self.assertEqual(cmd[0], "ssh")
        self.assertIn("-T", cmd)
        self.assertIn("BatchMode=yes", cmd)
        self.assertIn("ConnectTimeout=5", cmd)
        self.assertIn("StrictHostKeyChecking=accept-new", cmd)
        self.assertIn("LogLevel=ERROR", cmd)
        self.assertEqual(cmd[-1], "exit")
        self.assertIn("netops-ro@192.0.2.10", cmd)
        self.assertEqual(cmd[cmd.index("-p") + 1], "2222")
        self.assertEqual(cmd[cmd.index("-i") + 1], KEY_PATH)
        self.assertEqual(kwargs["timeout"], 5.0 + probe.SSH_SUBPROCESS_GRACE_S)
        self.assertTrue(kwargs["capture_output"])
        self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
        self.assertEqual(kwargs["encoding"], "utf-8")
        # only ONE lightweight ssh invocation, no collection commands
        self.assertNotIn("display version", cmd)
        self.assertNotIn("display current-configuration", cmd)

    def test_ssh_ok_includes_stderr_warning_in_detail(self):
        res, _run = self._run_ssh(subprocess.CompletedProcess(
            ["ssh"], 0, stdout="", stderr="Warning: host key added to known_hosts\n"))
        self.assertTrue(res["ok"])
        self.assertIn("stderr:", res["detail"])
        self.assertIn("Warning: host key added to known_hosts", res["detail"])

    def test_ssh_failure_aggregates_stderr_into_detail(self):
        res, _run = self._run_ssh(subprocess.CompletedProcess(
            ["ssh"], 255, stdout="", stderr="Permission denied (publickey).\n"))
        self.assertFalse(res["ok"])
        self.assertEqual(res["kind"], "ssh")
        self.assertIn("SSH 连接/认证失败", res["detail"])
        self.assertIn("netops-ro@192.0.2.10:2222", res["detail"])
        self.assertIn("stderr:", res["detail"])
        self.assertIn("Permission denied (publickey).", res["detail"])

    def test_ssh_failure_falls_back_to_stdout_and_returncode(self):
        res, _run = self._run_ssh(subprocess.CompletedProcess(
            ["ssh"], 1, stdout="Error: unknown command\n", stderr=""))
        self.assertFalse(res["ok"])
        self.assertIn("stdout:", res["detail"])
        self.assertIn("Error: unknown command", res["detail"])
        res2, _ = self._run_ssh(subprocess.CompletedProcess(["ssh"], 7, stdout="", stderr=""))
        self.assertFalse(res2["ok"])
        self.assertIn("返回码 7", res2["detail"])

    def test_ssh_timeout_returns_failure_with_partial_stderr(self):
        exc = subprocess.TimeoutExpired(cmd=["ssh"], timeout=10, stderr=b"partial banner\n")
        res, run = self._run_ssh(side_effect=exc)
        self.assertFalse(res["ok"])
        self.assertIn("SSH 连接超时", res["detail"])
        self.assertIn("5s", res["detail"])
        self.assertIn("partial banner", res["detail"])
        self.assertEqual(run.call_args.kwargs["timeout"], 10.0)

    def test_ssh_explicit_timeout_and_default_timeout(self):
        cfg_default = {"device": {"ssh_known_hosts": str(self.known_hosts)}}
        res, run = self._run_ssh(cfg=cfg_default)
        self.assertTrue(res["ok"])
        cmd = run.call_args.args[0]
        self.assertIn("ConnectTimeout=8", cmd)
        self.assertEqual(run.call_args.kwargs["timeout"], 8.0 + probe.SSH_SUBPROCESS_GRACE_S)
        res2, run2 = self._run_ssh(timeout=2)
        self.assertTrue(res2["ok"])
        self.assertIn("ConnectTimeout=2", run2.call_args.args[0])
        self.assertEqual(run2.call_args.kwargs["timeout"], 2.0 + probe.SSH_SUBPROCESS_GRACE_S)

    def test_ssh_missing_host_or_user_is_reported_without_spawning(self):
        res, run = self._run_ssh(device=self._ssh_device(host=""), cfg=self.cfg)
        self.assertFalse(res["ok"])
        self.assertIn("host", res["detail"])
        run.assert_not_called()
        res2, run2 = self._run_ssh(device=self._ssh_device(user=""), cfg=self.cfg)
        self.assertFalse(res2["ok"])
        self.assertIn("user", res2["detail"])
        run2.assert_not_called()
        res3, run3 = self._run_ssh(device=self._ssh_device(user="", host=""), cfg=self.cfg)
        self.assertFalse(res3["ok"])
        self.assertIn("host", res3["detail"])
        self.assertIn("user", res3["detail"])
        run3.assert_not_called()

    def test_ssh_client_not_found_is_reported(self):
        res, run = self._run_ssh(ssh_exe=None)
        self.assertFalse(res["ok"])
        self.assertIn("未找到 ssh 客户端", res["detail"])
        run.assert_not_called()

    def test_ssh_oserror_is_reported(self):
        res, _run = self._run_ssh(side_effect=OSError("spawn failed"))
        self.assertFalse(res["ok"])
        self.assertIn("OSError", res["detail"])
        self.assertIn("spawn failed", res["detail"])


class ProbeSnmpTests(ProbeTestBase):
    def _snmp_device(self, send_fn=None, **overrides):
        dev = {"name": "SW-SNMP-01", "host": "192.0.2.20", "protocol": "snmp",
               "snmp_community": "ro-comm", "snmp_port": 1161, "snmp_timeout": 1.5}
        if send_fn is not None:
            dev["send_fn"] = send_fn
        dev.update(overrides)
        return dev

    def test_snmp_ok_sends_single_sysdescr_get(self):
        calls = []
        payloads = []

        def send_fn(payload):
            calls.append(payload)
            payloads.append(_request_pdu_info(payload))
            return _sysdescr_response(
                "Huawei Versatile Routing Platform Software\r\nVRP (R) software, Version 5.170")

        res = probe_device(self._snmp_device(send_fn), cfg={"device": {"snmp_timeout": 99}})
        self.assertTrue(res["ok"])
        self.assertEqual(res["kind"], "snmp")
        self.assertIn("SNMP 响应正常", res["detail"])
        self.assertIn("192.0.2.20:1161", res["detail"])
        self.assertIn("Huawei Versatile Routing Platform Software", res["detail"])
        self.assertNotIn("VRP (R) software", res["detail"])  # only the first line
        self.assertEqual(len(calls), 1, "SNMP probe must be exactly one GET")
        pdu_tag, community, oids = payloads[0]
        self.assertEqual(pdu_tag, 0xA0)  # GET
        self.assertEqual(community, b"ro-comm")
        self.assertEqual(oids, [snmp.OID_SYS_DESCR])

    def test_snmp_ok_with_patched_snmp_get_forwards_settings(self):
        with mock.patch("netops.collect.snmp.snmp_get",
                        return_value={snmp.OID_SYS_DESCR: "Cisco IOS Software"}) as get:
            res = probe_device({"host": "192.0.2.30", "protocol": "snmp"},
                               cfg={"snmp": {"snmp_community": "cfg-ro", "snmp_port": 1161,
                                             "snmp_timeout": 4.0}})
        self.assertTrue(res["ok"])
        self.assertIn("Cisco IOS Software", res["detail"])
        args, kwargs = get.call_args
        self.assertEqual(args[0], "192.0.2.30")
        self.assertEqual(args[1], "cfg-ro")
        self.assertEqual(list(args[2]), [snmp.OID_SYS_DESCR])
        self.assertEqual(kwargs["port"], 1161)
        self.assertEqual(kwargs["timeout"], 4.0)
        self.assertEqual(kwargs["retries"], 0)
        self.assertEqual(kwargs["version"], 1)  # v2c wire value
        self.assertIsNone(kwargs["send_fn"])

    def test_snmp_defaults_and_explicit_timeout(self):
        with mock.patch("netops.collect.snmp.snmp_get",
                        return_value={snmp.OID_SYS_DESCR: "Generic SNMP agent"}) as get:
            res = probe_device(self._snmp_device(snmp_community="ro", snmp_port=None,
                                                snmp_timeout=None, protocol="snmp"))
            self.assertTrue(res["ok"])
            kwargs = get.call_args.kwargs
            self.assertEqual(kwargs["port"], 161)
            self.assertEqual(kwargs["timeout"], 2.0)
            res2 = probe_device(self._snmp_device(snmp_port=None, snmp_timeout=None),
                                timeout=0.75)
            self.assertTrue(res2["ok"])
            self.assertEqual(get.call_args.kwargs["timeout"], 0.75)

    def test_snmp_snmp_port_falls_back_to_generic_port_and_honours_retries(self):
        with mock.patch("netops.collect.snmp.snmp_get",
                        return_value={snmp.OID_SYS_DESCR: "Generic SNMP agent"}) as get:
            probe_device({"host": "192.0.2.31", "protocol": "snmp", "snmp_community": "ro",
                          "port": 1161, "snmp_retries": 2})
            kwargs = get.call_args.kwargs
            self.assertEqual(kwargs["port"], 1161)
            self.assertEqual(kwargs["retries"], 2)

    def test_snmp_timeout_failure_is_reported_as_not_ok(self):
        calls = []

        def send_fn(payload):
            calls.append(payload)
            raise socket.timeout("timed out")

        res = probe_device(self._snmp_device(send_fn, snmp_timeout=0.3))
        self.assertFalse(res["ok"])
        self.assertEqual(res["kind"], "snmp")
        self.assertIn("SNMP 请求失败", res["detail"])
        self.assertIn("timed out", res["detail"])
        self.assertEqual(len(calls), 1, "default retries=0 -> one attempt")

    def test_snmp_error_status_response_is_reported(self):
        def send_fn(payload):
            return _sysdescr_response("", value_tag=0x05, value=b"", error_status=2,
                                      error_index=1)

        res = probe_device(self._snmp_device(send_fn))
        self.assertFalse(res["ok"])
        self.assertIn("SNMP 响应错误", res["detail"])
        self.assertIn("noSuchName", res["detail"])

    def test_snmp_no_such_object_sysdescr_is_a_failure(self):
        def send_fn(payload):
            return _sysdescr_response("", value_tag=0x80, value=b"")

        res = probe_device(self._snmp_device(send_fn))
        self.assertFalse(res["ok"])
        self.assertIn("sysDescr.0", res["detail"])
        self.assertIn("无有效值", res["detail"])

    def test_snmp_missing_host_and_community_are_reported(self):
        res = probe_device({"protocol": "snmp"})
        self.assertFalse(res["ok"])
        self.assertEqual(res["kind"], "snmp")
        self.assertIn("host", res["detail"])
        res2 = probe_device({"host": "192.0.2.20", "protocol": "snmp"})
        self.assertFalse(res2["ok"])
        self.assertIn("snmp_community", res2["detail"])
        self.assertIn("community", res2["detail"])
        res3 = probe_device({"host": "192.0.2.20", "protocol": "snmp", "snmp_community": "   "})
        self.assertFalse(res3["ok"])
        self.assertIn("snmp_community", res3["detail"])

    def test_snmp_invalid_port_timeout_and_version_are_reported(self):
        base = {"host": "192.0.2.20", "protocol": "snmp", "snmp_community": "ro"}
        res = probe_device({**base, "snmp_port": "abc"})
        self.assertFalse(res["ok"])
        self.assertIn("SNMP 端口无效", res["detail"])
        res2 = probe_device({**base, "snmp_timeout": "abc"})
        self.assertFalse(res2["ok"])
        self.assertIn("SNMP 超时无效", res2["detail"])
        res3 = probe_device({**base, "snmp_version": "5"})
        self.assertFalse(res3["ok"])
        self.assertIn("不支持的 SNMP 版本", res3["detail"])

    def test_snmp_v3_probe_builds_usm_config_and_sends_single_get(self):
        with mock.patch("netops.collect.snmp.snmp_get",
                        return_value={snmp.OID_SYS_DESCR: "Huawei VRP V200R021"}) as get:
            res = probe_device({
                "name": "SW-V3", "host": "192.0.2.20", "protocol": "snmp", "snmp_version": "3",
                "snmp_v3_user": "alice", "snmp_v3_auth_protocol": "sha256",
                "snmp_v3_auth_password": "authpass", "snmp_v3_priv_protocol": "aes128",
                "snmp_v3_priv_password": "privpass", "snmp_v3_context": "ctx",
            })
        self.assertTrue(res["ok"], res["detail"])
        self.assertEqual(res["kind"], "snmp")
        args, kwargs = get.call_args
        self.assertIsNone(args[1], "SNMPv3 probe must not send a community")
        self.assertEqual(kwargs.get("version"), 3)
        v3 = kwargs.get("v3") or {}
        self.assertEqual(v3.get("snmp_v3_user"), "alice")
        self.assertEqual(v3.get("snmp_v3_auth_protocol"), "sha256")
        self.assertEqual(v3.get("snmp_v3_auth_password"), "authpass")
        self.assertEqual(v3.get("snmp_v3_priv_protocol"), "aes128")
        self.assertEqual(v3.get("snmp_v3_priv_password"), "privpass")
        self.assertEqual(v3.get("snmp_v3_context"), "ctx")
        self.assertIn("SNMP 响应正常", res["detail"])
        self.assertNotIn("authpass", res["detail"])
        self.assertNotIn("privpass", res["detail"])

    def test_snmp_v3_missing_user_is_reported_without_sending(self):
        send_fn = mock.Mock()
        res = probe_device(self._snmp_device(send_fn, snmp_version="3"))
        self.assertFalse(res["ok"])
        self.assertEqual(res["kind"], "snmp")
        self.assertIn("SNMPv3", res["detail"])
        self.assertIn("用户名", res["detail"])
        send_fn.assert_not_called()
        # v3 does not need a community; the missing-user error still wins
        res2 = probe_device({"host": "192.0.2.20", "protocol": "snmp", "snmp_version": 3})
        self.assertFalse(res2["ok"])
        self.assertIn("SNMPv3", res2["detail"])

    def test_snmp_send_fn_contract_violation_is_contained(self):
        res = probe_device(self._snmp_device(lambda payload: 123))
        self.assertFalse(res["ok"])
        self.assertIn("send_fn", res["detail"])


if __name__ == "__main__":
    unittest.main()
