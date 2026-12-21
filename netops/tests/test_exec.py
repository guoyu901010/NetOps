import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from netops.exec import executor
from netops.exec.executor import SUPPORTED_ACTIONS, SystemBackend, apply_decision, rollback


class FakeBackend:
    """内存后端：绝不触碰真实注册表/环境变量/子进程。

    与 SystemBackend 一致，成功写入/删除/恢复后会向 ``calls`` 追加通知记录
    （``("notify_wininet",)`` / ``("notify_environment",)``），供测试断言通知时机与顺序。
    """

    def __init__(self, enable=1, server="127.0.0.1:7890", env=None, resolve_result=True, flush_rc=0):
        self.enable = int(enable)
        self.server = server
        self.env = dict(env or {})
        self.resolve_result = resolve_result
        self.flush_rc = flush_rc
        self.calls = []
        self.write_count = 0
        self.fail_write_on = set()
        self.fail_verify = False
        self.fail_restore = False
        self.fail_delete = False
        self.resolved_hosts = []

    def run(self, cmd, timeout):
        self.calls.append(("run", list(cmd), timeout))
        return self.flush_rc, "已成功刷新 DNS 解析缓存。"

    def read_wininet(self):
        self.calls.append(("read_wininet",))
        enable = 1 if (self.fail_verify and self.write_count > 0) else self.enable
        return {"enable": enable, "server": self.server}

    def write_wininet(self, enable, server):
        self.write_count += 1
        self.calls.append(("write_wininet", int(enable), server))
        if self.write_count in self.fail_write_on:
            raise RuntimeError("模拟写入注册表失败")
        if self.fail_restore and self.write_count > 1:
            raise RuntimeError("模拟恢复注册表失败")
        self.enable = int(enable)
        if server is not None:
            self.server = server
        self.calls.append(("notify_wininet",))

    def read_env_proxies(self):
        self.calls.append(("read_env_proxies",))
        return {k: v for k, v in self.env.items() if "proxy" in k.lower()}

    def delete_env_proxies(self, names):
        self.calls.append(("delete_env_proxies", list(names)))
        if self.fail_delete:
            raise RuntimeError("模拟删除环境变量失败")
        removed = [n for n in names if n in self.env]
        for n in removed:
            self.env.pop(n, None)
        if removed:  # 与 SystemBackend 一致：只有真的删掉了变量才广播
            self.calls.append(("notify_environment",))

    def set_env(self, name, value):
        self.calls.append(("set_env", name, value))
        self.env[name] = value
        self.calls.append(("notify_environment",))

    def resolve(self, host):
        self.resolved_hosts.append(host)
        if isinstance(self.resolve_result, dict):
            return bool(self.resolve_result.get(host, False))
        return bool(self.resolve_result)


def _calls(fake, kind):
    return [c for c in fake.calls if c[0] == kind]


def _kinds(fake):
    return [c[0] for c in fake.calls]


class ExecGateTests(unittest.TestCase):
    def test_supported_actions_allowlist(self):
        self.assertEqual(SUPPORTED_ACTIONS, ("ACT_NOOP", "ACT_DNS_REPAIR", "ACT_PROXY_FIX"))

    def test_refused_without_confirm(self):
        fake = FakeBackend()
        dec = {"action": "ACT_DNS_REPAIR", "action_params": {}}
        res = apply_decision(dec, confirm=False, backend=fake)
        self.assertEqual(res["schema"], "netops.execution.v1")
        self.assertIs(res["ok"], False)
        self.assertEqual(res["status"], "refused")
        self.assertEqual(res["detail"], "需要人工确认后执行")
        self.assertEqual(fake.calls, [])

    def test_refused_without_confirm_for_noop(self):
        res = apply_decision({"action": "ACT_NOOP"}, confirm=False, backend=FakeBackend())
        self.assertEqual(res["status"], "refused")
        self.assertIs(res["ok"], False)

    def test_not_supported_for_manual_codes(self):
        for action in ("ACT_STP_ENABLE", "ACT_ROUTE_FIX", "ESCALATE", None, "UNKNOWN"):
            with self.subTest(action=action):
                fake = FakeBackend()
                res = apply_decision({"action": action}, confirm=True, backend=fake)
                self.assertEqual(res["status"], "not_supported")
                self.assertIs(res["ok"], False)
                self.assertIn(str(action) if action else "无", res["detail"])
                self.assertIn("人工", res["detail"])
                self.assertEqual(fake.calls, [])

    def test_noop_applied(self):
        fake = FakeBackend()
        res = apply_decision({"action": "ACT_NOOP"}, confirm=True, backend=fake)
        self.assertEqual(res["status"], "applied")
        self.assertIs(res["ok"], True)
        self.assertEqual(res["verification"], {"ok": True, "checks": ["无需处置"]})
        self.assertEqual(fake.calls, [])
        self.assertIsNone(res["backup_file"])


class DnsRepairTests(unittest.TestCase):
    def test_dns_flush_and_verify_ok(self):
        fake = FakeBackend(resolve_result=True)
        dec = {"action": "ACT_DNS_REPAIR", "action_params": {"domains": ["a.example", "b.example"]}}
        res = apply_decision(dec, confirm=True, backend=fake)
        self.assertEqual(res["status"], "applied")
        self.assertIs(res["ok"], True)
        self.assertEqual(res["verification"], {"ok": True, "resolved": 2, "checked": 2})
        self.assertEqual(res["rollback"], "清 DNS 缓存无需回滚")
        runs = _calls(fake, "run")
        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0][1], ["ipconfig", "/flushdns"])
        self.assertEqual(runs[0][2], 15)
        self.assertEqual(fake.resolved_hosts, ["a.example", "b.example"])

    def test_dns_verification_failure(self):
        fake = FakeBackend(resolve_result=False)
        dec = {"action": "ACT_DNS_REPAIR", "action_params": {"domains": ["a.example", "b.example"]}}
        res = apply_decision(dec, confirm=True, backend=fake)
        self.assertEqual(res["status"], "failed")
        self.assertIs(res["ok"], False)
        self.assertEqual(res["verification"], {"ok": False, "resolved": 0, "checked": 2})
        self.assertTrue(res["detail"])

    def test_dns_domains_fallback_to_cfg(self):
        fake = FakeBackend(resolve_result={"only.example": True})
        cfg = {"probe": {"dns_domains": ["only.example", "other.example"]}}
        res = apply_decision({"action": "ACT_DNS_REPAIR", "action_params": {}}, confirm=True, cfg=cfg, backend=fake)
        self.assertEqual(res["status"], "applied")
        self.assertEqual(res["verification"], {"ok": True, "resolved": 1, "checked": 2})
        self.assertEqual(fake.resolved_hosts, ["only.example", "other.example"])

    def test_dns_flush_nonzero_exit(self):
        fake = FakeBackend(resolve_result=True, flush_rc=5)
        res = apply_decision({"action": "ACT_DNS_REPAIR", "action_params": {"domains": ["a.example"]}},
                             confirm=True, backend=fake)
        self.assertEqual(res["status"], "failed")
        self.assertIs(res["ok"], False)
        self.assertIn("退出码 5", res["detail"])

    def test_dns_dry_run_no_side_effects(self):
        fake = FakeBackend()
        res = apply_decision({"action": "ACT_DNS_REPAIR", "action_params": {"domains": ["a.example"]}},
                             confirm=True, dry_run=True, backend=fake)
        self.assertEqual(res["status"], "dry_run")
        self.assertEqual(fake.calls, [])


class ProxyFixTests(unittest.TestCase):
    ENV = {"HTTP_PROXY": "http://127.0.0.1:7890", "HTTPS_PROXY": "http://127.0.0.1:7890", "PATH": "C:\\Windows"}

    def test_dry_run_makes_no_writes(self):
        for confirm in (False, True):
            with self.subTest(confirm=confirm):
                fake = FakeBackend(enable=1, server="127.0.0.1:7890", env=self.ENV)
                with tempfile.TemporaryDirectory() as td:
                    res = apply_decision({"action": "ACT_PROXY_FIX"}, confirm=confirm, dry_run=True,
                                         logs_dir=td, backend=fake)
                    self.assertEqual(res["status"], "dry_run")
                    self.assertIs(res["ok"], True)
                    self.assertIn("预览", res["detail"])
                    self.assertIn("ProxyEnable=1", res["detail"])
                    self.assertIn("HTTP_PROXY", res["detail"])
                    self.assertFalse((Path(td) / "backups").exists())
                    kinds = [c[0] for c in fake.calls]
                    self.assertEqual(kinds, ["read_wininet", "read_env_proxies"])
                    self.assertEqual(fake.enable, 1)
                    self.assertEqual(fake.env, self.ENV)

    def test_apply_success_backup_and_verify(self):
        fake = FakeBackend(enable=1, server="127.0.0.1:7890", env=self.ENV)
        with tempfile.TemporaryDirectory() as td:
            res = apply_decision({"action": "ACT_PROXY_FIX"}, confirm=True, logs_dir=td, backend=fake)
            self.assertEqual(res["status"], "applied")
            self.assertIs(res["ok"], True)
            self.assertEqual(res["verification"]["ok"], True)
            self.assertEqual(res["verification"]["proxy_enable"], 0)
            self.assertEqual(res["verification"]["env_remaining"], [])
            # 备份文件
            backup = Path(res["backup_file"])
            self.assertTrue(backup.exists())
            self.assertTrue(backup.name.endswith("-ACT_PROXY_FIX.json"))
            self.assertEqual(backup.parent, Path(td) / "backups")
            data = json.loads(backup.read_text(encoding="utf-8"))
            self.assertEqual(data["kind"], "proxy_backup")
            self.assertEqual(data["wininet"], {"enable": 1, "server": "127.0.0.1:7890"})
            self.assertEqual(data["env"], {"HTTP_PROXY": "http://127.0.0.1:7890",
                                           "HTTPS_PROXY": "http://127.0.0.1:7890"})
            # 只关闭开关，ProxyServer 保留，代理环境变量删除，非代理变量保留
            self.assertEqual(fake.enable, 0)
            self.assertEqual(fake.server, "127.0.0.1:7890")
            self.assertEqual(fake.env, {"PATH": "C:\\Windows"})
            self.assertEqual(_calls(fake, "write_wininet"), [("write_wininet", 0, None)])
            self.assertEqual(len(_calls(fake, "delete_env_proxies")), 1)
            # 通知顺序：写注册表后通知 WinINet，删环境变量后通知 Environment；只读探测不触发通知
            self.assertEqual(
                _kinds(fake),
                ["read_wininet", "read_env_proxies", "write_wininet", "notify_wininet",
                 "delete_env_proxies", "notify_environment", "read_wininet", "read_env_proxies"],
            )
            self.assertEqual(len(_calls(fake, "notify_wininet")), 1)
            self.assertEqual(len(_calls(fake, "notify_environment")), 1)

    def test_no_change_path_does_not_write_or_notify(self):
        fake = FakeBackend(enable=0, server="127.0.0.1:7890", env={"PATH": "C:\\Windows"})
        with tempfile.TemporaryDirectory() as td:
            res = apply_decision({"action": "ACT_PROXY_FIX"}, confirm=True, logs_dir=td, backend=fake)
            self.assertEqual(res["status"], "applied")
            self.assertIs(res["ok"], True)
            self.assertIn("无需变更", res["detail"])
            self.assertIsNone(res["backup_file"])
            self.assertFalse((Path(td) / "backups").exists())
            self.assertEqual(_kinds(fake), ["read_wininet", "read_env_proxies"])
            self.assertEqual(_calls(fake, "notify_wininet"), [])
            self.assertEqual(_calls(fake, "notify_environment"), [])

    def test_env_only_change_skips_wininet_write_but_notifies_environment(self):
        fake = FakeBackend(enable=0, server="127.0.0.1:7890",
                           env={"HTTP_PROXY": "http://127.0.0.1:7890", "PATH": "C:\\Windows"})
        with tempfile.TemporaryDirectory() as td:
            res = apply_decision({"action": "ACT_PROXY_FIX"}, confirm=True, logs_dir=td, backend=fake)
            self.assertEqual(res["status"], "applied")
            self.assertIs(res["ok"], True)
            self.assertEqual(_calls(fake, "write_wininet"), [])
            self.assertEqual(_calls(fake, "notify_wininet"), [])
            self.assertEqual(
                _kinds(fake),
                ["read_wininet", "read_env_proxies", "delete_env_proxies", "notify_environment",
                 "read_wininet", "read_env_proxies"],
            )
            self.assertEqual(fake.env, {"PATH": "C:\\Windows"})

    def test_verification_failure_triggers_rollback(self):
        fake = FakeBackend(enable=1, server="127.0.0.1:7890", env=self.ENV)
        fake.fail_verify = True
        with tempfile.TemporaryDirectory() as td:
            res = apply_decision({"action": "ACT_PROXY_FIX"}, confirm=True, logs_dir=td, backend=fake)
            self.assertEqual(res["status"], "rolled_back")
            self.assertIs(res["ok"], False)
            self.assertEqual(res["verification"]["ok"], False)
            self.assertTrue(Path(res["backup_file"]).exists())
            # 已尝试恢复原值
            writes = _calls(fake, "write_wininet")
            self.assertEqual(writes[-1], ("write_wininet", 1, "127.0.0.1:7890"))
            self.assertEqual(fake.env, self.ENV)
            self.assertEqual(sorted(_calls(fake, "set_env")),
                             [("set_env", "HTTPS_PROXY", "http://127.0.0.1:7890"),
                              ("set_env", "HTTP_PROXY", "http://127.0.0.1:7890")])
            # 应用阶段通知过，恢复阶段（写回 ProxyEnable + 逐个恢复环境变量）也要再次通知
            self.assertEqual(
                _kinds(fake),
                ["read_wininet", "read_env_proxies", "write_wininet", "notify_wininet",
                 "delete_env_proxies", "notify_environment", "read_wininet", "read_env_proxies",
                 "write_wininet", "notify_wininet",
                 "set_env", "notify_environment", "set_env", "notify_environment"],
            )
            self.assertEqual(len(_calls(fake, "notify_wininet")), 2)
            self.assertEqual(len(_calls(fake, "notify_environment")), 3)

    def test_apply_exception_triggers_rollback(self):
        fake = FakeBackend(enable=1, server="127.0.0.1:7890", env=self.ENV)
        fake.fail_write_on = {1}
        with tempfile.TemporaryDirectory() as td:
            res = apply_decision({"action": "ACT_PROXY_FIX"}, confirm=True, logs_dir=td, backend=fake)
            self.assertEqual(res["status"], "rolled_back")
            self.assertIs(res["ok"], False)
            self.assertIn("模拟写入注册表失败", res["detail"])
            self.assertTrue(Path(res["backup_file"]).exists())
            self.assertEqual(fake.env, self.ENV)
            self.assertEqual(fake.enable, 1)
            # 首次写入失败不通知；随后恢复阶段写入 + 恢复环境变量均触发通知
            self.assertEqual(
                _kinds(fake),
                ["read_wininet", "read_env_proxies", "write_wininet",
                 "write_wininet", "notify_wininet",
                 "set_env", "notify_environment", "set_env", "notify_environment"],
            )

    def test_env_delete_exception_triggers_rollback_and_notifies(self):
        fake = FakeBackend(enable=1, server="127.0.0.1:7890", env=self.ENV)
        fake.fail_delete = True
        with tempfile.TemporaryDirectory() as td:
            res = apply_decision({"action": "ACT_PROXY_FIX"}, confirm=True, logs_dir=td, backend=fake)
            self.assertEqual(res["status"], "rolled_back")
            self.assertIs(res["ok"], False)
            self.assertIn("模拟删除环境变量失败", res["detail"])
            self.assertEqual(fake.env, self.ENV)
            self.assertEqual(fake.enable, 1)
            self.assertEqual(
                _kinds(fake),
                ["read_wininet", "read_env_proxies", "write_wininet", "notify_wininet",
                 "delete_env_proxies",
                 "write_wininet", "notify_wininet",
                 "set_env", "notify_environment", "set_env", "notify_environment"],
            )

    def test_rollback_failure_reports_failed(self):
        fake = FakeBackend(enable=1, server="127.0.0.1:7890", env=self.ENV)
        fake.fail_write_on = {1}
        fake.fail_restore = True
        with tempfile.TemporaryDirectory() as td:
            res = apply_decision({"action": "ACT_PROXY_FIX"}, confirm=True, logs_dir=td, backend=fake)
            self.assertEqual(res["status"], "failed")
            self.assertIs(res["ok"], False)
            self.assertIn("回滚失败", res["rollback"])

    def test_verification_failure_and_rollback_failure_reports_failed(self):
        fake = FakeBackend(enable=1, server="127.0.0.1:7890", env=self.ENV)
        fake.fail_verify = True
        fake.fail_restore = True
        with tempfile.TemporaryDirectory() as td:
            res = apply_decision({"action": "ACT_PROXY_FIX"}, confirm=True, logs_dir=td, backend=fake)
            self.assertEqual(res["status"], "failed")
            self.assertIs(res["ok"], False)
            self.assertIn("回滚失败", res["rollback"])

    def test_rollback_from_backup_file(self):
        fake = FakeBackend(enable=1, server="127.0.0.1:7890", env=self.ENV)
        with tempfile.TemporaryDirectory() as td:
            res = apply_decision({"action": "ACT_PROXY_FIX"}, confirm=True, logs_dir=td, backend=fake)
            self.assertEqual(res["status"], "applied")
            self.assertEqual(fake.enable, 0)
            # 人为把当前状态改成别的值，再从备份恢复
            fake.enable = 0
            fake.env["HTTP_PROXY"] = "http://changed:1"
            rb = rollback(res["backup_file"], backend=fake)
            self.assertIs(rb["ok"], True)
            self.assertEqual(rb["status"], "rolled_back")
            self.assertEqual(fake.enable, 1)
            self.assertEqual(fake.server, "127.0.0.1:7890")
            self.assertEqual(fake.env["HTTP_PROXY"], "http://127.0.0.1:7890")
            self.assertEqual(fake.env["HTTPS_PROXY"], "http://127.0.0.1:7890")
            # 手动 rollback() 同样写回注册表 + 恢复环境变量，并逐项通知
            self.assertEqual(
                _kinds(fake)[-6:],
                ["write_wininet", "notify_wininet", "set_env", "notify_environment",
                 "set_env", "notify_environment"],
            )

    def test_rollback_rejects_bad_backup(self):
        fake = FakeBackend()
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "bad.json"
            p.write_text(json.dumps({"kind": "other"}), encoding="utf-8")
            rb = rollback(p, backend=fake)
            self.assertIs(rb["ok"], False)
            self.assertEqual(rb["status"], "failed")
            missing = rollback(Path(td) / "nope.json", backend=fake)
            self.assertIs(missing["ok"], False)
            self.assertEqual(fake.calls, [])  # 备份不合法时既不改设置也不通知

    def test_default_backend_is_system_backend(self):
        self.assertIsInstance(executor.SystemBackend(), SystemBackend)


class _FakeKey:
    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return False


class _FakeWinReg:
    """最小 winreg 替身：只记录写入/删除，不触碰真实注册表。"""

    HKEY_CURRENT_USER = object()
    KEY_SET_VALUE = 2
    REG_DWORD = 4
    REG_SZ = 1

    def __init__(self, values=None):
        self.values = dict(values or {})
        self.SetValueEx = mock.Mock(side_effect=self._set_value)
        self.DeleteValue = mock.Mock(side_effect=self._delete_value)

    def OpenKey(self, *args, **kwargs):
        return _FakeKey()

    def _set_value(self, key, name, reserved, reg_type, value):
        self.values[name] = value

    def _delete_value(self, key, name):
        if name not in self.values:
            raise FileNotFoundError(name)
        del self.values[name]


class SystemBackendNotificationTests(unittest.TestCase):
    """验证真实 SystemBackend 的接线：写成功才通知、失败不通知、通知失败不影响主流程。"""

    def test_write_wininet_refreshes_wininet_and_broadcasts_after_write(self):
        reg = _FakeWinReg()
        with mock.patch.object(executor, "winreg", reg), \
             mock.patch.object(executor, "_refresh_wininet_settings") as refresh, \
             mock.patch.object(executor, "broadcast_setting_change") as broadcast:
            SystemBackend().write_wininet(0, None)
            self.assertEqual(reg.values, {"ProxyEnable": 0})
            refresh.assert_called_once_with()
            broadcast.assert_called_once_with("Windows Settings\\Internet Settings")

    def test_write_wininet_does_not_notify_when_write_fails(self):
        reg = _FakeWinReg()
        reg.SetValueEx.side_effect = OSError("拒绝访问")
        with mock.patch.object(executor, "winreg", reg), \
             mock.patch.object(executor, "_refresh_wininet_settings") as refresh, \
             mock.patch.object(executor, "broadcast_setting_change") as broadcast:
            with self.assertRaises(OSError):
                SystemBackend().write_wininet(0, None)
            refresh.assert_not_called()
            broadcast.assert_not_called()

    def test_write_wininet_succeeds_even_if_notifications_fail(self):
        reg = _FakeWinReg()
        with mock.patch.object(executor, "winreg", reg), \
             mock.patch.object(executor, "_refresh_wininet_settings", side_effect=OSError("no wininet")), \
             mock.patch.object(executor, "broadcast_setting_change", side_effect=RuntimeError("no user32")):
            SystemBackend().write_wininet(0, None)  # 通知失败必须被吞掉
            self.assertEqual(reg.values, {"ProxyEnable": 0})

    def test_delete_env_proxies_broadcasts_only_when_something_deleted(self):
        reg = _FakeWinReg({"HTTP_PROXY": "http://127.0.0.1:7890", "PATH": "C:\\Windows"})
        with mock.patch.object(executor, "winreg", reg), \
             mock.patch.object(executor, "broadcast_setting_change") as broadcast:
            SystemBackend().delete_env_proxies(["HTTP_PROXY", "HTTPS_PROXY"])
            self.assertEqual(reg.values, {"PATH": "C:\\Windows"})
            broadcast.assert_called_once_with("Environment")
            broadcast.reset_mock()
            SystemBackend().delete_env_proxies(["HTTPS_PROXY"])  # 不存在，无变更
            SystemBackend().delete_env_proxies([])  # 空列表，无变更
            broadcast.assert_not_called()

    def test_set_env_broadcasts_environment(self):
        reg = _FakeWinReg()
        with mock.patch.object(executor, "winreg", reg), \
             mock.patch.object(executor, "broadcast_setting_change") as broadcast:
            SystemBackend().set_env("HTTP_PROXY", "http://127.0.0.1:7890")
            self.assertEqual(reg.values, {"HTTP_PROXY": "http://127.0.0.1:7890"})
            broadcast.assert_called_once_with("Environment")

    def test_set_env_does_not_broadcast_when_write_fails(self):
        reg = _FakeWinReg()
        reg.SetValueEx.side_effect = OSError("拒绝访问")
        with mock.patch.object(executor, "winreg", reg), \
             mock.patch.object(executor, "broadcast_setting_change") as broadcast:
            with self.assertRaises(OSError):
                SystemBackend().set_env("HTTP_PROXY", "http://127.0.0.1:7890")
            broadcast.assert_not_called()


class BroadcastSettingChangeTests(unittest.TestCase):
    def test_returns_true_when_sent(self):
        with mock.patch.object(executor, "_send_setting_change", return_value=True) as send:
            self.assertIs(executor.broadcast_setting_change("Environment"), True)
            send.assert_called_once_with("Environment")

    def test_send_failure_is_swallowed(self):
        with mock.patch.object(executor, "_send_setting_change", side_effect=OSError("user32 不可用")):
            self.assertIs(executor.broadcast_setting_change("Environment"), False)

    def test_non_windows_returns_false_without_calling_win32(self):
        for patched in ("os.name", "sys.platform"):
            with self.subTest(patched=patched):
                if patched == "os.name":
                    ctx = mock.patch.object(executor.os, "name", "posix")
                else:
                    ctx = mock.patch.object(executor.sys, "platform", "linux")
                with ctx, mock.patch.object(executor, "_send_setting_change") as send:
                    self.assertIs(executor.broadcast_setting_change("Environment"), False)
                    send.assert_not_called()

    def test_notify_wininet_refreshes_and_broadcasts_internet_settings(self):
        self.assertEqual(executor._INET_AREA, "Windows Settings\\Internet Settings")
        self.assertEqual(executor._ENV_AREA, "Environment")
        with mock.patch.object(executor, "_refresh_wininet_settings") as refresh, \
             mock.patch.object(executor, "broadcast_setting_change") as broadcast:
            SystemBackend._notify_wininet()
            refresh.assert_called_once_with()
            broadcast.assert_called_once_with("Windows Settings\\Internet Settings")

    def test_notify_wininet_swallows_refresh_and_broadcast_failures(self):
        with mock.patch.object(executor, "_refresh_wininet_settings", side_effect=OSError("no wininet")), \
             mock.patch.object(executor, "broadcast_setting_change", side_effect=RuntimeError("no user32")):
            SystemBackend._notify_wininet()  # 不应抛异常


if __name__ == "__main__":
    unittest.main()
