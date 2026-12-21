import subprocess
import unittest
from types import SimpleNamespace
from unittest import mock

from netops.collect import device as dv


def _proc(rc=0, out="", err=""):
    return SimpleNamespace(returncode=rc, stdout=out, stderr=err)


HUAWEI_COMBINED = (
    "<HUAWEI>screen-length 0 temporary\n"
    "<HUAWEI>display version\n"
    "Huawei Versatile Routing Platform Software\n"
    "VRP (R) software, Version 5.170 (S5720 V200R019C00SPC500)\n"
    "<HUAWEI>display interface brief\n"
    "Interface                   PHY   Protocol  InUti OutUti   inErrors  outErrors\n"
    "XGigabitEthernet1/0/1       up    up        0.01% 0.01%     0         0\n"
    "<HUAWEI>display current-configuration\n"
    "!\n"
    "sysname SW-ONLINE\n"
    "!\n"
    "vlan 10\n"
    "  ---- More ----\x1b[42D\n"
    "interface GigabitEthernet0/0/1\n"
    " port link-type trunk\n"
    " port trunk allow-pass vlan 10 20\n"
    "#\n"
)

CISCO_COMBINED = (
    "SW#terminal length 0\n"
    "SW#show version\n"
    "Cisco IOS Software, Version 15.2\n"
    "SW#show ip interface brief\n"
    "Interface              IP-Address      OK? Method Status                Protocol\n"
    "GigabitEthernet0/1     10.0.0.1        YES NVRAM  up                    up\n"
    "SW#show running-config\n"
    "version 15.2\n"
    "hostname SW-ONLINE\n"
    "interface GigabitEthernet0/1\n"
    " switchport mode access\n"
    " switchport access vlan 10\n"
)

HUAWEI_NO_ECHO = (
    "Huawei Versatile Routing Platform Software\n"
    "VRP (R) software, Version 5.170 (S5720 V200R019C00SPC500)\n"
    "Interface                   PHY   Protocol  InUti OutUti   inErrors  outErrors\n"
    "XGigabitEthernet1/0/1       up    up        0.01% 0.01%     0         0\n"
    "!\n"
    "sysname SW-NOECHO\n"
    "#\n"
    "interface GigabitEthernet0/0/1\n"
    " port link-type trunk\n"
    " port trunk allow-pass vlan 10 20\n"
    "#\n"
)

CFG = {"device": {"ssh_timeout_s": 5}}
DEV = {"name": "", "host": "10.0.0.1", "user": "netops", "port": 22}


class CleanOutputTests(unittest.TestCase):
    def test_strips_ansi_more_and_backspace(self):
        raw = (
            "sysname SW1\r\n"
            "  ---- More ----\x1b[42D   \x08\x08\x08\r\n"
            "port trunk allow-pass vlan 10 20\x1b[0m\r\n"
            "interface Gi1\x07\r\n"
        )
        cleaned = dv._clean_output(raw)
        self.assertNotIn("More", cleaned)
        self.assertNotIn("\x1b", cleaned)
        self.assertNotIn("\x08", cleaned)
        self.assertNotIn("\r", cleaned)
        self.assertIn("sysname SW1", cleaned)
        self.assertIn("port trunk allow-pass vlan 10 20", cleaned)

    def test_more_on_same_line_keeps_content(self):
        cleaned = dv._clean_output("port trunk allow-pass vlan 10 ---- More ---- 20\n")
        self.assertNotIn("More", cleaned)
        self.assertIn("port trunk allow-pass vlan 10", cleaned)
        self.assertIn("20", cleaned)


class CombinedSessionTests(unittest.TestCase):
    def test_single_session_with_pager_and_commands(self):
        with mock.patch("netops.collect.device._ssh_exe", return_value="ssh"), \
             mock.patch("netops.collect.device.subprocess.run",
                        return_value=_proc(out=HUAWEI_COMBINED)) as run:
            ev = dv.collect_online(dict(DEV), cfg=CFG)
        self.assertEqual(run.call_count, 1)
        args = run.call_args.args[0]
        self.assertEqual(args[-1], "netops@10.0.0.1")  # no per-command argument
        stdin_text = run.call_args.kwargs["input"]
        lines = stdin_text.splitlines()
        self.assertEqual(lines, [
            "screen-length 0 temporary",
            "display version",
            "display interface brief",
            "display current-configuration",
            "quit",
        ])
        self.assertEqual(ev["schema"], "netops.device-evidence.v1")
        self.assertEqual(ev["meta"]["mode"], "online")
        self.assertEqual(ev["meta"]["vendor"], "huawei_vrp")
        self.assertEqual(ev["meta"]["device"], "SW-ONLINE")
        self.assertEqual(ev["meta"]["version"], "V200R019C00SPC500")
        self.assertEqual(ev["meta"]["commands"],
                         ["display version", "display interface brief", "display current-configuration"])
        iface = ev["interfaces"]["GigabitEthernet0/0/1"]
        self.assertEqual(iface["link_type"], "trunk")
        self.assertEqual(iface["allow_pass"], ["10", "20"])
        self.assertEqual(ev["interface_brief"][0]["name"], "XGigabitEthernet1/0/1")
        self.assertEqual(ev["errors"], [])

    def test_cisco_pager_command_and_output(self):
        dev = dict(DEV, vendor="cisco_ios")
        with mock.patch("netops.collect.device._ssh_exe", return_value="ssh"), \
             mock.patch("netops.collect.device.subprocess.run",
                        return_value=_proc(out=CISCO_COMBINED)) as run:
            ev = dv.collect_online(dev, cfg=CFG)
        lines = run.call_args.kwargs["input"].splitlines()
        self.assertEqual(lines[0], "terminal length 0")
        self.assertIn("show running-config", lines)
        self.assertEqual(ev["meta"]["vendor"], "cisco_ios")
        self.assertEqual(ev["meta"]["device"], "SW-ONLINE")
        self.assertEqual(ev["interfaces"]["GigabitEthernet0/1"]["pvid"], 10)
        self.assertEqual(ev["interface_brief"][0]["phy"], "up")

    def test_junos_pager_command(self):
        dev = dict(DEV, vendor="juniper_junos")
        combined = (
            "admin@R1> set cli screen-length 0\n"
            "admin@R1> show version\n"
            "Hostname: R1\n"
            "admin@R1> show interfaces terse\n"
            "ge-0/0/0.0              up    up\n"
            "admin@R1> show configuration | display set\n"
            "set system hostname R1\n"
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/30\n"
        )
        with mock.patch("netops.collect.device._ssh_exe", return_value="ssh"), \
             mock.patch("netops.collect.device.subprocess.run",
                        return_value=_proc(out=combined)) as run:
            ev = dv.collect_online(dev, cfg=CFG)
        self.assertEqual(run.call_args.kwargs["input"].splitlines()[0], "set cli screen-length 0")
        self.assertEqual(ev["meta"]["vendor"], "juniper_junos")
        self.assertEqual(ev["meta"]["device"], "R1")
        self.assertEqual(ev["interfaces"]["ge-0/0/0.0"]["ip"]["address"], "10.0.0.1")

    def test_no_command_echo_falls_back_to_config_markers(self):
        with mock.patch("netops.collect.device._ssh_exe", return_value="ssh"), \
             mock.patch("netops.collect.device.subprocess.run",
                        return_value=_proc(out=HUAWEI_NO_ECHO)):
            ev = dv.collect_online(dict(DEV), cfg=CFG)
        self.assertEqual(ev["meta"]["device"], "SW-NOECHO")
        self.assertEqual(ev["interfaces"]["GigabitEthernet0/0/1"]["allow_pass"], ["10", "20"])
        self.assertEqual(ev["interface_brief"][0]["name"], "XGigabitEthernet1/0/1")


class FallbackSessionTests(unittest.TestCase):
    def test_fallback_to_per_command_sessions(self):
        cmds = ["display version", "display interface brief", "display current-configuration"]
        per_cmd = {
            "display version": "VRP (R) software, Version 5.170 (S5720 V200R019C00SPC500)\n",
            "display interface brief": (
                "Interface                   PHY   Protocol  InUti OutUti   inErrors  outErrors\n"
                "XGigabitEthernet1/0/1       up    up        0.01% 0.01%     0         0\n"
            ),
            "display current-configuration": (
                "!\nsysname SW-FALLBACK\n#\n"
                "interface GigabitEthernet0/0/1\n"
                " port link-type trunk\n"
                " port trunk allow-pass vlan 10 20\n#\n"
            ),
        }
        calls = []

        def fake_run(args, **kwargs):
            calls.append((args, kwargs))
            last = args[-1]
            if last in per_cmd:
                return _proc(out=per_cmd[last])
            return _proc(rc=255, err="combined session refused")

        with mock.patch("netops.collect.device._ssh_exe", return_value="ssh"), \
             mock.patch("netops.collect.device.subprocess.run", side_effect=fake_run):
            ev = dv.collect_online(dict(DEV), cfg=CFG)
        self.assertEqual(len(calls), 4)
        self.assertEqual(calls[0][1]["input"].splitlines()[0], "screen-length 0 temporary")
        for idx, cmd in enumerate(cmds, start=1):
            self.assertEqual(calls[idx][0][-1], cmd)
            self.assertEqual(calls[idx][1]["stdin"], subprocess.DEVNULL)
        self.assertEqual(ev["meta"]["device"], "SW-FALLBACK")
        self.assertEqual(ev["meta"]["version"], "V200R019C00SPC500")
        self.assertEqual(ev["interfaces"]["GigabitEthernet0/0/1"]["link_type"], "trunk")
        self.assertEqual(ev["interface_brief"][0]["name"], "XGigabitEthernet1/0/1")
        self.assertEqual(ev["errors"], [])

    def test_empty_combined_output_triggers_fallback(self):
        def fake_run(args, **kwargs):
            last = args[-1]
            if last == "display current-configuration":
                return _proc(out="!\nsysname SW-EMPTY-COMBINED\n")
            if last == "display version":
                return _proc(out="Version 5.170 (V200R019C00SPC500)\n")
            return _proc(rc=0, out="")

        with mock.patch("netops.collect.device._ssh_exe", return_value="ssh"), \
             mock.patch("netops.collect.device.subprocess.run", side_effect=fake_run) as run:
            ev = dv.collect_online(dict(DEV), cfg=CFG)
        self.assertEqual(run.call_count, 4)
        self.assertEqual(ev["meta"]["device"], "SW-EMPTY-COMBINED")

    def test_all_sessions_fail_records_errors(self):
        with mock.patch("netops.collect.device._ssh_exe", return_value="ssh"), \
             mock.patch("netops.collect.device.subprocess.run",
                        return_value=_proc(rc=255, err="connection timed out")):
            ev = dv.collect_online(dict(DEV), cfg=CFG)
        self.assertEqual(ev["interfaces"], {})
        self.assertTrue(any(e.get("section") == "ssh" for e in ev["errors"]))
        self.assertTrue(any("connection timed out" in str(e.get("error")) for e in ev["errors"]))

    def test_missing_host_records_error_without_raising(self):
        with mock.patch("netops.collect.device._ssh_exe", return_value="ssh"), \
             mock.patch("netops.collect.device.subprocess.run") as run:
            ev = dv.collect_online({"name": "x"}, cfg=CFG)
        run.assert_not_called()
        self.assertTrue(any(e.get("error") for e in ev["errors"]))


if __name__ == "__main__":
    unittest.main()
