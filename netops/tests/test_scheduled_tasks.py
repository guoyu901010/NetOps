# -*- coding: utf-8 -*-
"""Tests for the unattended scheduled-inspection assets.

Fast, offline and side-effect free.  Covered:
  * scripts/netops_scheduled_check.ps1        (headless check wrapper)
  * scripts/register_netops_scheduled_task.ps1
  * scripts/unregister_netops_scheduled_task.ps1
  * packaging/SCHEDULING.md

The PowerShell scripts are parsed with the real PowerShell AST parser (pwsh 7
and Windows PowerShell 5.1 when present).  -DryRun plans, argument quoting and
the Windows Task Scheduler command construction are exercised without creating
a task.  The check script is additionally run end-to-end against a *fake* CLI
script (FAKE_CLI below): no network probe, no GUI, no real NetOps CLI call.

No test here ever calls Register-ScheduledTask / Start-ScheduledTask /
Unregister-ScheduledTask for real: every registration/unregistration call uses
-DryRun, a unique throw-away task name is used, and its absence is verified
with "schtasks /Query" afterwards.  The only real process started from a
planned task action is an echo script in a temp directory.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
CHECK_SCRIPT = SCRIPTS / "netops_scheduled_check.ps1"
REGISTER_SCRIPT = SCRIPTS / "register_netops_scheduled_task.ps1"
UNREGISTER_SCRIPT = SCRIPTS / "unregister_netops_scheduled_task.ps1"
SCHEDULING_DOC = ROOT / "packaging" / "SCHEDULING.md"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8-sig")


def _powershell():
    return shutil.which("pwsh") or shutil.which("powershell")


def _windows_powershell():
    """Windows PowerShell 5.1 (the task host used by the registration script)."""
    if os.name != "nt":
        return None
    system_root = os.environ.get("SystemRoot", r"C:\Windows")
    candidate = Path(system_root) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    if candidate.is_file():
        return str(candidate)
    return shutil.which("powershell.exe")


def _base_env(extra=None):
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["NETOPS_PYTHON"] = sys.executable
    if extra:
        env.update(extra)
    return env


def _check_exe():
    """Preferred host for running the scripts in tests (Windows PowerShell 5.1 is faster here)."""
    return _windows_powershell() or _powershell()


def _run_ps(script, *args, exe=None, env=None, timeout=120, cwd=None):
    exe = exe or _check_exe()
    cmd = [exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script)]
    cmd.extend(str(a) for a in args)
    return subprocess.run(
        cmd, cwd=str(cwd or ROOT), capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=timeout, env=_base_env(env),
    )


def _task_exists(name: str) -> bool:
    proc = subprocess.run(
        ["schtasks", "/Query", "/TN", name],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30,
    )
    return proc.returncode == 0


def _unique_task_name() -> str:
    return "NetOps-ScheduledCheck-Test-" + uuid.uuid4().hex[:8]


def _read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def _trace_entries(trace_path):
    p = Path(trace_path)
    if not p.exists():
        return []
    return [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]


# ---------------------------------------------------------------------------
# Fake headless NetOps CLI: same subcommands the scheduled wrapper invokes.
# Driven by FAKE_NETOPS_MODE and recorded with FAKE_NETOPS_TRACE.
# ---------------------------------------------------------------------------

FAKE_CLI = r'''"""Stand-in NetOps CLI for scheduled-check tests (no network, no GUI)."""
import json
import os
import sys
import time
from pathlib import Path

MODE = os.environ.get("FAKE_NETOPS_MODE", "normal")


def _trace(argv, cwd):
    trace = os.environ.get("FAKE_NETOPS_TRACE")
    if trace:
        with open(trace, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"argv": list(argv), "cwd": cwd}) + "\n")


def _load_config(argv):
    args = list(argv)
    cfg_path = None
    while "--config" in args:
        i = args.index("--config")
        cfg_path = args[i + 1]
        del args[i:i + 2]
    cfg = {}
    if cfg_path and Path(cfg_path).exists():
        cfg = json.loads(Path(cfg_path).read_text(encoding="utf-8"))
    return args, cfg


def _opt(args, name, default=None):
    if name in args:
        return args[args.index(name) + 1]
    return default


def _logs_dir(cfg):
    paths = cfg.get("paths") or {}
    logs = paths.get("logs_dir") or "netops/logs"
    p = Path(logs)
    if not p.is_absolute():
        p = Path.cwd() / p
    p.mkdir(parents=True, exist_ok=True)
    return p


def cmd_run(args, cfg):
    trigger = _opt(args, "--trigger", "cli")
    logs = _logs_dir(cfg)
    (logs / "incidents").mkdir(parents=True, exist_ok=True)
    if MODE == "run-fail":
        print("fake run failure", file=sys.stderr)
        return 1
    if MODE == "no-incident":
        print(json.dumps({"incident_id": "none", "decision": {"diagnosis": "OK"}}))
        return 0
    diagnosis, action, confidence = "正常", "NO_ACTION", "high"
    if MODE == "abnormal":
        diagnosis, action = "DNS 解析失败", "ESCALATE"
    if MODE == "evidence-error":
        confidence = "medium"
    errors = [{"section": "endpoint.collect", "error": "fake probe error"}] if MODE == "evidence-error" else []
    stamp = time.strftime("%Y%m%d-%H%M%S") + "-" + str(os.getpid())
    inc = {
        "schema": "netops.incident.v1",
        "id": stamp,
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "trigger": trigger,
        "mode": "read-only",
        "mutations": [],
        "evidence": {"endpoint": {"errors": errors}, "device": {"ok": True}},
        "decision": {
            "diagnosis": diagnosis, "confidence": confidence, "action": action,
            "requires_approval": diagnosis != "正常", "evidence": ["fake evidence"],
        },
        "extra": {},
    }
    inc_file = logs / "incidents" / (stamp + ".json")
    inc_file.write_text(json.dumps(inc, ensure_ascii=False, indent=2), encoding="utf-8")
    with (logs / "audit.jsonl").open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"ts": inc["ts"], "incident_id": stamp, "trigger": trigger,
                             "diagnosis": diagnosis}, ensure_ascii=False) + "\n")
    print(json.dumps({"incident_id": stamp, "incident_file": str(inc_file),
                      "decision": inc["decision"]}, ensure_ascii=False))
    return 0


def cmd_online_batch(args, cfg):
    out = _opt(args, "--out")
    inv = _opt(args, "--inventory", "")
    if MODE == "batch-crash":
        print("fake batch crash", file=sys.stderr)
        return 2
    if MODE == "batch-invalid":
        print("error: fake invalid inventory", file=sys.stderr)
        return 1
    failed = 1 if MODE == "batch-fail" else 0
    faults = 1 if MODE in ("batch-fail", "batch-fault") else 0
    total = 3
    healthy = total - faults
    ok = total - failed
    res = {
        "schema": "netops.online-batch.v1",
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "inventory": inv,
        "summary": {"total": total, "ok": ok, "failed": failed, "healthy": healthy,
                    "faults": faults, "by_diagnosis": {"正常": healthy, "DNS 解析失败": faults}},
        "items": [],
    }
    text = json.dumps(res, ensure_ascii=False, indent=2)
    if out:
        Path(out).parent.mkdir(parents=True, exist_ok=True)
        Path(out).write_text(text, encoding="utf-8")
    print(text)
    return 0 if failed == 0 else 1


def cmd_trend(args, cfg):
    out = _opt(args, "--out")
    days = int(_opt(args, "--days", "7"))
    if MODE == "trend-fail":
        print("fake trend failure", file=sys.stderr)
        return 1
    res = {
        "schema": "netops.trend.v1",
        "generated": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "days": days,
        "total": 4, "normal": 3, "abnormal": 1, "abnormal_rate": 0.25,
        "delta_abnormal": 0,
        "summary_text": "fake trend days=%d total=4 normal=3 abnormal=1" % days,
    }
    text = json.dumps(res, ensure_ascii=False, indent=2)
    if out:
        Path(out).parent.mkdir(parents=True, exist_ok=True)
        Path(out).write_text(text, encoding="utf-8")
    print(text)
    return 0


def main(argv):
    _trace(argv, os.getcwd())
    args, cfg = _load_config(argv)
    if not args:
        print("fake cli: missing subcommand", file=sys.stderr)
        return 2
    cmd, rest = args[0], args[1:]
    if cmd == "run":
        return cmd_run(rest, cfg)
    if cmd == "online-batch":
        return cmd_online_batch(rest, cfg)
    if cmd == "trend":
        return cmd_trend(rest, cfg)
    print("fake cli: unknown subcommand " + cmd, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
'''

ECHO_SCRIPT = r'''param(
    [string]$ConfigPath = "",
    [string]$OutDir = "",
    [string]$ExtraArgs = "",
    [int]$TrendDays = 0,
    [int]$Workers = 0,
    [double]$BatchTimeout = 0,
    [switch]$SkipOnlineBatch
)
$result = [ordered]@{
    ConfigPath = $ConfigPath
    OutDir = $OutDir
    ExtraArgs = $ExtraArgs
    TrendDays = $TrendDays
    Workers = $Workers
    BatchTimeout = $BatchTimeout
    SkipOnlineBatch = [bool]$SkipOnlineBatch
}
$json = $result | ConvertTo-Json -Depth 6
[System.IO.File]::WriteAllText((Join-Path $PSScriptRoot "echo-result.json"), $json, (New-Object System.Text.UTF8Encoding -ArgumentList $false))
'''


def _write_fake_cli(directory: Path) -> Path:
    path = Path(directory) / "fake_netops_cli.py"
    path.write_text(FAKE_CLI, encoding="utf-8")
    return path


def _write_config(directory: Path, *, inventory_exists=False, name="config.json"):
    """Write a temp config whose logs/inventory paths are absolute (temp-only)."""
    directory = Path(directory)
    logs = directory / "logs"
    inv = directory / "inventory.json"
    if inventory_exists:
        inv.write_text(json.dumps({"devices": [
            {"name": "fake-sw01", "host": "192.0.2.1", "vendor": "huawei_vrp"}
        ]}), encoding="utf-8")
    cfg = directory / name
    cfg.write_text(json.dumps({"paths": {"logs_dir": str(logs), "inventory": str(inv)}}), encoding="utf-8")
    return cfg, logs, inv


def _run_check(tmp: Path, *extra_args, exe=None, mode="normal", trace=None, cwd=None):
    """Run the scheduled-check script against the fake CLI in *tmp*."""
    tmp = Path(tmp)
    fake = _write_fake_cli(tmp)
    cfg, logs, inv = _write_config(tmp, inventory_exists=False)
    out = tmp / "scheduled"
    trace = trace or (tmp / "trace.jsonl")
    env = {"FAKE_NETOPS_MODE": mode, "FAKE_NETOPS_TRACE": str(trace)}
    args = ["-CliPath", str(fake), "-ConfigPath", str(cfg), "-OutDir", str(out), *extra_args]
    proc = _run_ps(CHECK_SCRIPT, *args, exe=exe, env=env, cwd=cwd)
    return proc, out, logs, cfg, inv, trace


# ---------------------------------------------------------------------------
# Static asset tests (run everywhere, no PowerShell needed)
# ---------------------------------------------------------------------------

class ScheduledAssetTests(unittest.TestCase):
    def test_scripts_and_doc_exist_and_scripts_are_ascii(self):
        for path in (CHECK_SCRIPT, REGISTER_SCRIPT, UNREGISTER_SCRIPT):
            self.assertTrue(path.is_file(), "missing %s" % path)
            raw = path.read_bytes()
            self.assertGreater(len(raw), 1000, "%s is unexpectedly short" % path.name)
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), "%s should be ASCII without BOM" % path.name)
            text = raw.decode("ascii")  # Windows PowerShell 5.1 safe regardless of code page
            self.assertIn("param(", text)
        self.assertTrue(SCHEDULING_DOC.is_file(), "packaging/SCHEDULING.md missing")

    def test_check_script_contract_tokens(self):
        text = _read(CHECK_SCRIPT)
        for token in (
            "[string]$ConfigPath", "[string]$OutDir", "[string]$ExtraArgs",
            "NetOpsCLI.exe", "'-m', 'netops'", "netops\\logs\\scheduled",
            "latest.json", ".scheduled-check.lock", "run-", ".online-batch.json", ".trend.json",
            "'run', '--once', '--trigger', 'scheduled', '--skip-device'",
            "online-batch", "--inventory", "trend", "--days",
            "SkipOnlineBatch", "DryRun", "Get-PythonLauncher", "NETOPS_PYTHON",
            "LOCALAPPDATA", "Programs\\NetOps", "dist\\NetOps\\NetOpsCLI.exe",
            "Enter-CheckLock", "Exit-CheckLock", "LockStaleMinutes",
            "Invoke-NetOpsCli", "Write-JsonAtomic", "Remove-OldRunArtifacts",
            "exit 2", "exit 3", "exit $exitCode",
        ):
            self.assertIn(token, text, "check script missing token %r" % (token,))
        # Headless + read-only: never launch the GUI or mutating CLI paths.
        self.assertNotIn("tkinter", text.lower())
        self.assertNotIn("NetOps.exe", text)
        self.assertNotIn("--confirm", text)
        self.assertNotIn("'apply'", text)
        self.assertNotIn("rollback", text)

    def test_register_script_contract_tokens(self):
        text = _read(REGISTER_SCRIPT)
        for token in (
            "[int]$EveryMinutes = 60", "[switch]$AtLogOn", "[switch]$RunNow", "[switch]$DryRun",
            "$EveryMinutes -lt 5", "NetOps-ScheduledCheck", "TimeLimitMinutes = 30",
            "Register-ScheduledTask", "Start-ScheduledTask", "New-ScheduledTaskAction",
            "New-ScheduledTaskTrigger", "-RepetitionInterval", "-AtLogOn", "-Force",
            "New-ScheduledTaskSettingsSet", "New-ScheduledTaskPrincipal", "LogonType Interactive",
            "RunLevel Limited", "MultipleInstances IgnoreNew", "StartWhenAvailable",
            "AllowStartIfOnBatteries", "DontStopIfGoingOnBatteries", "ExecutionTimeLimit",
            "ConvertTo-ActionArgument", "powershell.exe", "-ExecutionPolicy", "Bypass",
            "-WindowStyle", "Hidden", "-NoProfile", "-NonInteractive",
            "EveryMinutes must be >= 5", "DRY RUN", "Run now",
        ):
            self.assertIn(token, text, "register script missing token %r" % (token,))
        self.assertNotIn("tkinter", text.lower())
        self.assertNotIn("NetOps.exe", text)

    def test_unregister_script_contract_tokens(self):
        text = _read(UNREGISTER_SCRIPT)
        for token in (
            "$TaskName = 'NetOps-ScheduledCheck'", "[switch]$DryRun",
            "Unregister-ScheduledTask", "-Confirm:$false", "schtasks.exe",
            "Get-ScheduledTask", "not registered", "Logs", "were kept",
        ):
            self.assertIn(token, text, "unregister script missing token %r" % (token,))
        self.assertNotIn("Remove-Item", text)  # must never delete logs / user data
        self.assertNotIn("tkinter", text.lower())

    def test_scheduling_doc_covers_operations_and_limitations(self):
        text = _read(SCHEDULING_DOC)
        for token in (
            "root.after", "GUI", "schtasks /Query /TN", "Start-ScheduledTask",
            "Unregister-ScheduledTask", "-EveryMinutes", "-AtLogOn", "-RunNow", "-DryRun",
            "latest.json", "run-", ".log", ".scheduled-check.lock", "Exit codes", "退出码",
            "netops_scheduled_check.ps1", "register_netops_scheduled_task.ps1",
            "unregister_netops_scheduled_task.ps1", "NETOPS_PYTHON",
            "%LOCALAPPDATA%\\Programs\\NetOps", "dist\\NetOps", "netops\\logs\\scheduled",
            "只读", "凭据", "睡眠", "注销", "锁屏", "任务计划程序",
        ):
            self.assertIn(token, text, "SCHEDULING.md missing topic/token %r" % (token,))

    def test_scheduling_doc_matches_packaged_layout(self):
        text = _read(SCHEDULING_DOC)
        for token in (
            "scripts\\netops_scheduled_check.ps1",
            "scripts\\register_netops_scheduled_task.ps1",
            "scripts\\unregister_netops_scheduled_task.ps1",
            "dist\\NetOps\\scripts\\",
            "dist\\NetOps\\SCHEDULING.md",
            "%LOCALAPPDATA%\\Programs\\NetOps\\scripts\\",
            "%LOCALAPPDATA%\\Programs\\NetOps\\SCHEDULING.md",
            "绿色 zip", "安装器", "内置",
        ):
            self.assertIn(token, text, "SCHEDULING.md missing packaged-layout token %r" % (token,))
        for stale in ("未内置", "脚本未内置"):
            self.assertNotIn(stale, text, "SCHEDULING.md still says scripts are not shipped: %r" % stale)


# ---------------------------------------------------------------------------
# PowerShell AST parsing (pwsh 7 and Windows PowerShell 5.1)
# ---------------------------------------------------------------------------

@unittest.skipUnless(os.name == "nt", "PowerShell AST parsing tests are Windows-only")
class PowerShellSyntaxTests(unittest.TestCase):
    def _parse_with(self, exe):
        for script in (CHECK_SCRIPT, REGISTER_SCRIPT, UNREGISTER_SCRIPT):
            with self.subTest(script=script.name, exe=Path(exe).name):
                env = dict(os.environ)
                env["NETOPS_PS1"] = str(script)
                command = (
                    "$tokens = $null; $errors = $null; "
                    "[void][System.Management.Automation.Language.Parser]::ParseFile($env:NETOPS_PS1, [ref]$tokens, [ref]$errors); "
                    "if ($errors -and $errors.Count -gt 0) { $errors | ForEach-Object { Write-Output $_.Message }; exit 1 }; "
                    "Write-Output 'PARSE_OK'"
                )
                proc = subprocess.run(
                    [exe, "-NoProfile", "-NonInteractive", "-Command", command],
                    capture_output=True, text=True, timeout=60, encoding="utf-8", errors="replace", env=env,
                )
                self.assertEqual(proc.returncode, 0,
                                 "PowerShell parse failed for %s:\n%s\n%s" % (script.name, proc.stdout, proc.stderr))
                self.assertIn("PARSE_OK", proc.stdout)

    def test_parse_with_available_powershell(self):
        exe = _powershell()
        if not exe:
            self.skipTest("no PowerShell executable available")
        self._parse_with(exe)

    def test_parse_with_windows_powershell_51(self):
        exe = _windows_powershell()
        if not exe:
            self.skipTest("Windows PowerShell 5.1 not available")
        self._parse_with(exe)


# ---------------------------------------------------------------------------
# Check script: -DryRun plans (no writes, no CLI execution)
# ---------------------------------------------------------------------------

@unittest.skipUnless(os.name == "nt", "Windows scheduled-check tests are Windows-only")
class CheckScriptDryRunTests(unittest.TestCase):
    def setUp(self):
        if not _check_exe():
            self.skipTest("no PowerShell executable available")

    def _dry_env(self, tmp, *, inventory=False):
        fake = _write_fake_cli(tmp)
        cfg, logs, inv = _write_config(tmp, inventory_exists=inventory)
        out = tmp / "scheduled"
        return fake, cfg, logs, inv, out

    def test_dryrun_without_inventory_plans_run_and_trend_only(self):
        exe = _windows_powershell()
        if not exe:
            self.skipTest("Windows PowerShell 5.1 not available (needed for -ExtraArgs containing quotes)")
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            fake, cfg, logs, inv, out = self._dry_env(tmp)
            extra = '--device-config "C:\\My Configs\\dev.cfg" --dry-run'
            proc = _run_ps(CHECK_SCRIPT, "-CliPath", fake, "-ConfigPath", cfg, "-OutDir", out,
                           "-ExtraArgs", extra, "-DryRun", env={"FAKE_NETOPS_TRACE": str(tmp / "trace.jsonl")},
                           exe=exe)
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            text = proc.stdout
            self.assertIn("DRY RUN", text)
            self.assertIn(str(fake), text)
            self.assertIn("--config " + str(cfg), text)
            self.assertIn("run --once --trigger scheduled --skip-device", text)
            self.assertIn("--device-config", text)
            self.assertIn("dev.cfg", text)
            self.assertIn("--dry-run", text)
            self.assertIn("(skipped - inventory not found", text)
            self.assertNotIn("online-batch --inventory", text)
            self.assertIn("trend --days 7 --out", text)
            self.assertIn(".trend.json", text)
            self.assertFalse(out.exists(), "DryRun must not create OutDir")
            self.assertEqual(_trace_entries(tmp / "trace.jsonl"), [], "DryRun must not execute the CLI")

    def test_dryrun_with_inventory_plans_online_batch_and_options(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            fake, cfg, logs, inv, out = self._dry_env(tmp, inventory=True)
            proc = _run_ps(CHECK_SCRIPT, "-CliPath", fake, "-ConfigPath", cfg, "-OutDir", out,
                           "-InventoryPath", inv, "-TrendDays", "14", "-Workers", "3",
                           "-BatchTimeout", "2.5", "-DryRun")
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            text = proc.stdout
            self.assertIn("online-batch --inventory " + str(inv), text)
            self.assertIn("--workers 3", text)
            self.assertIn("--timeout 2.5", text)
            self.assertIn("trend --days 14 --out", text)
            self.assertIn("Online batch  : enabled (inventory found)", text)
            self.assertIn("--out ", text)
            self.assertIn(".online-batch.json", text)
            self.assertFalse(out.exists())

    def test_dryrun_skip_online_batch(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            fake, cfg, logs, inv, out = self._dry_env(tmp, inventory=True)
            proc = _run_ps(CHECK_SCRIPT, "-CliPath", fake, "-ConfigPath", cfg, "-OutDir", out,
                           "-SkipOnlineBatch", "-DryRun")
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            self.assertIn("skipped by -SkipOnlineBatch", proc.stdout)
            self.assertNotIn("online-batch --inventory", proc.stdout)
            self.assertFalse(out.exists())

    def test_dryrun_default_discovery_does_not_write(self):
        out_candidates = [
            ROOT / "dist" / "NetOps" / "netops" / "logs" / "scheduled",
            ROOT / "netops" / "logs" / "scheduled",
        ]
        before = {p: p.exists() for p in out_candidates}
        proc = _run_ps(CHECK_SCRIPT, "-DryRun")
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn("DRY RUN", proc.stdout)
        self.assertTrue("NetOpsCLI.exe" in proc.stdout or "-m netops" in proc.stdout, proc.stdout)
        for path, existed in before.items():
            if not existed:
                self.assertFalse(path.exists(), "DryRun created default scheduled dir %s" % path)

    def test_dryrun_from_packaged_scripts_layout_discovers_bundled_cli(self):
        with tempfile.TemporaryDirectory() as td:
            app = Path(td).resolve() / "NetOps"
            bundled = app / "scripts"
            bundled.mkdir(parents=True)
            check = bundled / "netops_scheduled_check.ps1"
            shutil.copy2(CHECK_SCRIPT, check)
            # Packaged layout (<app>\scripts\check.ps1 next to <app>\NetOpsCLI.exe).
            # -DryRun only checks that the bundled console exe exists; it never runs it.
            (app / "NetOpsCLI.exe").write_bytes(b"MZ")
            cfg, logs, inv = _write_config(app)
            out = app / "netops" / "logs" / "scheduled"
            proc = _run_ps(check, "-ConfigPath", cfg, "-DryRun", cwd=app)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            text = proc.stdout
            self.assertIn("DRY RUN", text)
            self.assertIn("CLI           : [exe] " + str(app / "NetOpsCLI.exe"), text)
            self.assertIn("Workspace     : " + str(app), text)
            self.assertIn("OutDir        : " + str(out), text)
            self.assertFalse(out.exists(), "DryRun must not write into the packaged layout")

    def test_dryrun_missing_cli_path_fails_and_writes_nothing(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            cfg, logs, inv = _write_config(tmp)
            out = tmp / "scheduled"
            proc = _run_ps(CHECK_SCRIPT, "-CliPath", tmp / "nope.exe", "-ConfigPath", cfg, "-OutDir", out, "-DryRun")
            self.assertEqual(proc.returncode, 2)
            self.assertIn("ERROR", proc.stderr)
            self.assertIn("not found", proc.stderr)
            self.assertFalse(out.exists())

    def test_dryrun_rejects_bad_parameters_and_bad_config(self):
        exe = _windows_powershell()
        if not exe:
            self.skipTest("Windows PowerShell 5.1 not available (needed for -ExtraArgs containing quotes)")
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            fake, cfg, logs, inv, out = self._dry_env(tmp)
            cases = [
                (["-TrendDays", "0"], "-TrendDays"),
                (["-Workers", "-1"], "-Workers"),
                (["-KeepRuns", "-1"], "-KeepRuns"),
                (["-ExtraArgs", '--x "unterminated'], "Unterminated quote"),
            ]
            for extra, expected in cases:
                with self.subTest(args=extra):
                    proc = _run_ps(CHECK_SCRIPT, "-CliPath", fake, "-ConfigPath", cfg,
                                   "-OutDir", out, "-DryRun", *extra, exe=exe)
                    self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                    self.assertIn(expected, proc.stderr)
                    self.assertFalse(out.exists())
            bad = tmp / "bad.json"
            bad.write_text("{not json", encoding="utf-8")
            proc = _run_ps(CHECK_SCRIPT, "-CliPath", fake, "-ConfigPath", bad, "-OutDir", out, "-DryRun", exe=exe)
            self.assertEqual(proc.returncode, 2)
            self.assertIn("not valid JSON", proc.stderr)
            proc = _run_ps(CHECK_SCRIPT, "-CliPath", fake, "-ConfigPath", tmp / "missing.json",
                           "-OutDir", out, "-DryRun", exe=exe)
            self.assertEqual(proc.returncode, 2)
            self.assertIn("-ConfigPath not found", proc.stderr)
            self.assertFalse(out.exists())


# ---------------------------------------------------------------------------
# Check script: end-to-end with the fake CLI
# ---------------------------------------------------------------------------

@unittest.skipUnless(os.name == "nt", "Windows scheduled-check tests are Windows-only")
class CheckScriptRunTests(unittest.TestCase):
    def setUp(self):
        if not _check_exe():
            self.skipTest("no PowerShell executable available")

    def test_healthy_run_writes_artifacts_and_exits_0(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            proc, out, logs, cfg, inv, trace = _run_check(tmp)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            latest = _read_json(out / "latest.json")
            self.assertEqual(latest["schema"], "netops.scheduled.v1")
            self.assertEqual(latest["status"], "ok")
            self.assertEqual(latest["exit_code"], 0)
            self.assertFalse(latest["attention"])
            self.assertEqual(latest["errors"], [])
            self.assertEqual(latest["config"], str(cfg))
            self.assertEqual(latest["out_dir"], str(out))
            self.assertFalse(latest["inventory_found"])
            self.assertEqual([s["name"] for s in latest["steps"]], ["run", "online-batch", "trend"])
            run_step, batch_step, trend_step = latest["steps"]
            self.assertEqual(run_step["status"], "ok")
            self.assertEqual(run_step["exit_code"], 0)
            self.assertEqual(batch_step["status"], "skipped")
            self.assertIn("inventory not found", batch_step["summary"]["reason"])
            self.assertEqual(trend_step["status"], "ok")
            self.assertEqual(trend_step["exit_code"], 0)
            self.assertEqual(latest["decision"]["diagnosis"], "正常")
            self.assertEqual(latest["decision"]["action"], "NO_ACTION")
            self.assertEqual(latest["decision"]["trigger"], "scheduled")
            self.assertEqual(latest["decision"]["evidence_errors"], 0)
            inc_file = Path(latest["decision"]["incident_file"])
            self.assertTrue(inc_file.is_file())
            self.assertEqual(inc_file.parent, logs / "incidents")
            inc = _read_json(inc_file)
            self.assertEqual(inc["trigger"], "scheduled")
            self.assertIsNone(latest["online_batch"])
            self.assertEqual(latest["trend"]["days"], 7)
            self.assertEqual(latest["trend"]["total"], 4)
            self.assertIn("fake trend days=7", latest["trend"]["summary_text"])

            run_id = latest["run_id"]
            self.assertTrue((out / ("run-" + run_id + ".json")).is_file())
            self.assertTrue((out / ("run-" + run_id + ".log")).is_file())
            self.assertTrue((out / ("run-" + run_id + ".trend.json")).is_file())
            self.assertFalse((out / ("run-" + run_id + ".online-batch.json")).exists())
            self.assertEqual(_read_json(out / ("run-" + run_id + ".json")), latest)
            log_text = (out / ("run-" + run_id + ".log")).read_text(encoding="utf-8-sig")
            self.assertIn("RESULT status=ok exit_code=0", log_text)
            self.assertIn("run", log_text)
            self.assertIn("trend", log_text)
            self.assertFalse((out / ".scheduled-check.lock").exists(), "lock must be released")

            entries = _trace_entries(trace)
            self.assertEqual(len(entries), 2, entries)
            self.assertEqual(entries[0]["argv"], ["--config", str(cfg), "run", "--once",
                                                  "--trigger", "scheduled", "--skip-device"])
            self.assertEqual(entries[1]["argv"], ["--config", str(cfg), "trend", "--days", "7",
                                                  "--out", str(out / ("run-" + run_id + ".trend.json"))])
            self.assertEqual(Path(entries[0]["cwd"]).resolve(), ROOT.resolve())
            self.assertFalse(any(e["argv"][2:3] == ["online-batch"] for e in entries))

    def test_extra_args_forwarded_only_to_run(self):
        exe = _windows_powershell()
        if not exe:
            self.skipTest("Windows PowerShell 5.1 not available (needed for -ExtraArgs containing quotes)")
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            extra = '--device-config "C:\\My Configs\\dev.cfg" --dry-run'
            proc, out, logs, cfg, inv, trace = _run_check(tmp, "-ExtraArgs", extra, exe=exe)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            entries = _trace_entries(trace)
            run_argv, trend_argv = entries[0]["argv"], entries[1]["argv"]
            self.assertEqual(run_argv[-3:], ["--device-config", r"C:\My Configs\dev.cfg", "--dry-run"])
            self.assertEqual(run_argv[:6], ["--config", str(cfg), "run", "--once", "--trigger", "scheduled"])
            self.assertEqual(trend_argv, ["--config", str(cfg), "trend", "--days", "7",
                                          "--out", str(out / ("run-" + _read_json(out / "latest.json")["run_id"] + ".trend.json"))])
            self.assertNotIn("--dry-run", trend_argv)

    def test_abnormal_diagnosis_is_attention_exit_1(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            proc, out, logs, cfg, inv, trace = _run_check(tmp, mode="abnormal")
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            latest = _read_json(out / "latest.json")
            self.assertEqual(latest["status"], "attention")
            self.assertEqual(latest["exit_code"], 1)
            self.assertTrue(latest["attention"])
            self.assertEqual(latest["errors"], [])
            self.assertEqual(latest["decision"]["diagnosis"], "DNS 解析失败")
            self.assertEqual(latest["decision"]["action"], "ESCALATE")
            self.assertTrue(latest["decision"]["requires_approval"])
            self.assertEqual(latest["steps"][0]["status"], "abnormal")
            self.assertEqual(latest["steps"][2]["status"], "ok")

    def test_evidence_errors_are_attention_even_when_diagnosis_normal(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            proc, out, logs, cfg, inv, trace = _run_check(tmp, mode="evidence-error")
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            latest = _read_json(out / "latest.json")
            self.assertEqual(latest["status"], "attention")
            self.assertEqual(latest["decision"]["diagnosis"], "正常")
            self.assertEqual(latest["decision"]["confidence"], "medium")
            self.assertEqual(latest["decision"]["evidence_errors"], 1)
            self.assertEqual(latest["steps"][0]["status"], "abnormal")
            self.assertEqual(latest["errors"], [])

    def test_online_batch_runs_when_inventory_exists(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            fake = _write_fake_cli(tmp)
            cfg, logs, inv = _write_config(tmp, inventory_exists=True)
            out = tmp / "scheduled"
            trace = tmp / "trace.jsonl"
            proc = _run_ps(CHECK_SCRIPT, "-CliPath", fake, "-ConfigPath", cfg, "-OutDir", out,
                           "-Workers", "2", "-BatchTimeout", "5.5",
                           env={"FAKE_NETOPS_MODE": "normal", "FAKE_NETOPS_TRACE": str(trace)})
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            latest = _read_json(out / "latest.json")
            self.assertTrue(latest["inventory_found"])
            self.assertEqual([s["name"] for s in latest["steps"]], ["run", "online-batch", "trend"])
            batch_step = latest["steps"][1]
            self.assertEqual(batch_step["status"], "ok")
            self.assertEqual(batch_step["exit_code"], 0)
            self.assertEqual(batch_step["summary"]["total"], 3)
            self.assertEqual(batch_step["summary"]["healthy"], 3)
            self.assertEqual(batch_step["summary"]["failed"], 0)
            self.assertEqual(latest["online_batch"]["inventory"], str(inv))
            self.assertEqual(latest["online_batch"]["file"], str(out / ("run-" + latest["run_id"] + ".online-batch.json")))
            self.assertTrue(Path(latest["online_batch"]["file"]).is_file())

            entries = _trace_entries(trace)
            self.assertEqual([e["argv"][2] for e in entries], ["run", "online-batch", "trend"])
            batch_argv = entries[1]["argv"]
            self.assertEqual(batch_argv[:6], ["--config", str(cfg), "online-batch", "--inventory", str(inv), "--workers"])
            self.assertIn("--timeout", batch_argv)
            self.assertEqual(batch_argv[batch_argv.index("--timeout") + 1], "5.5")
            self.assertEqual(batch_argv[batch_argv.index("--out") + 1],
                             str(out / ("run-" + latest["run_id"] + ".online-batch.json")))

    def test_online_batch_failed_or_unhealthy_devices_are_attention(self):
        for mode in ("batch-fail", "batch-fault"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as td:
                tmp = Path(td).resolve()
                fake = _write_fake_cli(tmp)
                cfg, logs, inv = _write_config(tmp, inventory_exists=True)
                out = tmp / "scheduled"
                proc = _run_ps(CHECK_SCRIPT, "-CliPath", fake, "-ConfigPath", cfg, "-OutDir", out,
                               env={"FAKE_NETOPS_MODE": mode})
                self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                latest = _read_json(out / "latest.json")
                self.assertEqual(latest["status"], "attention")
                self.assertEqual(latest["exit_code"], 1)
                self.assertEqual(latest["errors"], [])
                self.assertEqual(latest["steps"][0]["status"], "ok")
                batch_step = latest["steps"][1]
                self.assertEqual(batch_step["status"], "abnormal")
                if mode == "batch-fail":
                    self.assertEqual(batch_step["exit_code"], 1)
                    self.assertEqual(latest["online_batch"]["failed"], 1)
                else:
                    self.assertEqual(batch_step["exit_code"], 0)
                    self.assertEqual(latest["online_batch"]["failed"], 0)
                self.assertEqual(latest["online_batch"]["faults"], 1)
                self.assertEqual(latest["steps"][2]["status"], "ok")

    def test_online_batch_step_error_is_attention_exit_1(self):
        for mode in ("batch-invalid", "batch-crash"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as td:
                tmp = Path(td).resolve()
                fake = _write_fake_cli(tmp)
                cfg, logs, inv = _write_config(tmp, inventory_exists=True)
                out = tmp / "scheduled"
                proc = _run_ps(CHECK_SCRIPT, "-CliPath", fake, "-ConfigPath", cfg, "-OutDir", out,
                               env={"FAKE_NETOPS_MODE": mode})
                self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                latest = _read_json(out / "latest.json")
                self.assertEqual(latest["status"], "attention")
                self.assertTrue(latest["attention"])
                self.assertEqual(latest["steps"][0]["status"], "ok")
                batch_step = latest["steps"][1]
                self.assertEqual(batch_step["status"], "error")
                self.assertIn("online-batch", batch_step["error"])
                self.assertTrue(latest["errors"])
                self.assertIsNone(latest["online_batch"])
                self.assertEqual(latest["steps"][2]["status"], "ok")  # trend still runs

    def test_trend_failure_is_attention_but_run_result_kept(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            proc, out, logs, cfg, inv, trace = _run_check(tmp, mode="trend-fail")
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            latest = _read_json(out / "latest.json")
            self.assertEqual(latest["status"], "attention")
            self.assertEqual(latest["steps"][0]["status"], "ok")
            self.assertEqual(latest["steps"][2]["status"], "error")
            self.assertIn("trend failed", latest["steps"][2]["error"])
            self.assertTrue(latest["errors"])
            self.assertEqual(latest["decision"]["diagnosis"], "正常")
            self.assertIsNone(latest["trend"])

    def test_core_run_failure_exits_2_and_skips_remaining_steps(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            proc, out, logs, cfg, inv, trace = _run_check(tmp, mode="run-fail")
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            latest = _read_json(out / "latest.json")
            self.assertEqual(latest["status"], "error")
            self.assertEqual(latest["exit_code"], 2)
            self.assertTrue(latest["attention"])
            self.assertEqual([s["name"] for s in latest["steps"]], ["run"])
            self.assertEqual(latest["steps"][0]["status"], "error")
            self.assertIn("run exited with code 1", latest["steps"][0]["error"])
            self.assertTrue(latest["errors"])
            self.assertEqual(_trace_entries(trace)[0]["argv"][2], "run")
            self.assertEqual(len(_trace_entries(trace)), 1, "batch/trend must not run after core failure")
            self.assertFalse((out / ".scheduled-check.lock").exists())

    def test_run_without_new_incident_exits_2(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            proc, out, logs, cfg, inv, trace = _run_check(tmp, mode="no-incident")
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            latest = _read_json(out / "latest.json")
            self.assertEqual(latest["status"], "error")
            self.assertIn("no new incident", latest["steps"][0]["error"])
            self.assertTrue(latest["errors"])

    def test_lock_held_skips_exit_3_without_touching_latest(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            first, out, logs, cfg, inv, trace = _run_check(tmp)
            self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
            before_latest = (out / "latest.json").read_bytes()
            json_before = sorted(p.name for p in out.glob("run-*.json"))
            log_before = sorted(p.name for p in out.glob("run-*.log"))
            lock = out / ".scheduled-check.lock"
            lock.write_text(json.dumps({"pid": os.getpid(), "started": "now"}), encoding="utf-8")
            try:
                second = _run_ps(CHECK_SCRIPT, "-CliPath", tmp / "fake_netops_cli.py",
                                 "-ConfigPath", cfg, "-OutDir", out,
                                 env={"FAKE_NETOPS_MODE": "normal", "FAKE_NETOPS_TRACE": str(trace)})
                self.assertEqual(second.returncode, 3, second.stdout + second.stderr)
                self.assertEqual((out / "latest.json").read_bytes(), before_latest,
                                 "a skipped run must not overwrite latest.json")
                self.assertEqual(sorted(p.name for p in out.glob("run-*.json")), json_before)
                new_logs = [n for n in sorted(p.name for p in out.glob("run-*.log")) if n not in log_before]
                self.assertEqual(len(new_logs), 1)
                skip_log = (out / new_logs[0]).read_text(encoding="utf-8-sig")
                self.assertIn("holds the lock", skip_log)
                self.assertIn("exit 3", skip_log)
                self.assertTrue(lock.exists(), "the other holder's lock must be left alone")
                self.assertEqual(_trace_entries(trace)[-1]["argv"][2], "trend", "no CLI call for the skipped run")
            finally:
                if lock.exists():
                    lock.unlink()

    def test_stale_lock_with_dead_pid_is_recovered(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            fake = _write_fake_cli(tmp)
            cfg, logs, inv = _write_config(tmp)
            out = tmp / "scheduled"
            out.mkdir(parents=True, exist_ok=True)
            (out / ".scheduled-check.lock").write_text(json.dumps({"pid": 999999, "started": "old"}), encoding="utf-8")
            proc = _run_ps(CHECK_SCRIPT, "-CliPath", fake, "-ConfigPath", cfg, "-OutDir", out,
                           env={"FAKE_NETOPS_MODE": "normal"})
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            latest = _read_json(out / "latest.json")
            self.assertEqual(latest["status"], "ok")
            self.assertFalse((out / ".scheduled-check.lock").exists(), "stale lock should be cleared/released")

    def test_retention_keeps_newest_runs(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            fake = _write_fake_cli(tmp)
            cfg, logs, inv = _write_config(tmp)
            out = tmp / "scheduled"
            out.mkdir(parents=True, exist_ok=True)
            old = ["run-20200101-000000.json", "run-20200101-000000.log",
                   "run-20200101-000000.trend.json", "run-20200101-000000.online-batch.json"]
            for name in old:
                (out / name).write_text("{}", encoding="utf-8")
            proc = _run_ps(CHECK_SCRIPT, "-CliPath", fake, "-ConfigPath", cfg, "-OutDir", out,
                           "-KeepRuns", "1", env={"FAKE_NETOPS_MODE": "normal"})
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            for name in old:
                self.assertFalse((out / name).exists(), "old run artifact %s should be pruned" % name)
            latest = _read_json(out / "latest.json")
            run_id = latest["run_id"]
            for suffix in (".json", ".log", ".trend.json"):
                self.assertTrue((out / ("run-" + run_id + suffix)).exists(), suffix)
            self.assertTrue((out / "latest.json").exists())

    def test_default_outdir_follows_cli_workspace_for_cmd_wrapper(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            fake = _write_fake_cli(tmp)
            cfg, logs, inv = _write_config(tmp)
            wrapper = tmp / "NetOpsCLI.cmd"
            wrapper.write_text("@echo off\r\n" + subprocess.list2cmdline([sys.executable, str(fake)]) + " %*\r\n", encoding="ascii")
            trace = tmp / "trace.jsonl"
            proc = _run_ps(CHECK_SCRIPT, "-CliPath", wrapper, "-ConfigPath", cfg,
                           env={"FAKE_NETOPS_MODE": "normal", "FAKE_NETOPS_TRACE": str(trace)})
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            default_out = tmp / "netops" / "logs" / "scheduled"
            self.assertTrue((default_out / "latest.json").is_file(), "default OutDir should be under the CLI workspace")
            latest = _read_json(default_out / "latest.json")
            self.assertEqual(latest["status"], "ok")
            self.assertEqual(Path(latest["out_dir"]), default_out)
            self.assertEqual(_trace_entries(trace)[0]["cwd"], str(tmp))

    def test_runs_under_pwsh7_when_available(self):
        exe = shutil.which("pwsh")
        if not exe:
            self.skipTest("PowerShell 7 (pwsh) not available")
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            proc, out, logs, cfg, inv, trace = _run_check(tmp, exe=exe)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            latest = _read_json(out / "latest.json")
            self.assertEqual(latest["status"], "ok")
            self.assertEqual(latest["decision"]["diagnosis"], "正常")
            self.assertEqual(latest["steps"][2]["status"], "ok")
            log_text = (out / ("run-" + latest["run_id"] + ".log")).read_text(encoding="utf-8-sig")
            # PS 5.1 compatibility: UTF-8 env setup keeps captured CLI output readable.
            self.assertIn("RESULT status=ok exit_code=0", log_text)
            self.assertIn("正常", log_text)


# ---------------------------------------------------------------------------
# Registration / unregistration scripts: -DryRun plans, quoting, no real task
# ---------------------------------------------------------------------------

@unittest.skipUnless(os.name == "nt", "Windows scheduled-task tests are Windows-only")
class RegisterScriptTests(unittest.TestCase):
    def setUp(self):
        if not _check_exe():
            self.skipTest("no PowerShell executable available")

    def test_register_dryrun_default_plan_creates_no_task(self):
        name = _unique_task_name()
        try:
            proc = _run_ps(REGISTER_SCRIPT, "-DryRun", "-TaskName", name)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            text = proc.stdout
            self.assertIn("DRY RUN", text)
            self.assertIn("Task name      : " + name, text)
            self.assertIn("powershell.exe", text)
            self.assertIn(str(CHECK_SCRIPT), text)
            self.assertIn("-NoProfile", text)
            self.assertIn("-NonInteractive", text)
            self.assertIn("-ExecutionPolicy Bypass", text)
            self.assertIn("-WindowStyle Hidden", text)
            self.assertIn('-File "' + str(CHECK_SCRIPT) + '"', text)
            self.assertIn("every 60 minute(s)", text)
            self.assertIn("interactive logon, current user, limited privileges", text)
            self.assertIn("MultipleInstances=IgnoreNew", text)
            self.assertIn("ExecutionTimeLimit=PT30M", text)
            self.assertIn("Run now        : no", text)
            self.assertNotIn("plus at logon", text)
            self.assertIn("Dry run only", text)
            self.assertNotIn("Registered task", text)
        finally:
            self.assertFalse(_task_exists(name), "DryRun must not create scheduled task %s" % name)

    def test_register_dryrun_options_and_quoted_paths(self):
        exe = _windows_powershell()
        if not exe:
            self.skipTest("Windows PowerShell 5.1 not available (task host required for embedded quotes)")
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve()
            spaced = tmp / "net ops data"
            spaced.mkdir()
            cfg = spaced / "my config.json"
            cfg.write_text("{}", encoding="utf-8")
            out = spaced / "out dir"
            name = _unique_task_name()
            try:
                proc = _run_ps(REGISTER_SCRIPT, "-DryRun", "-TaskName", name,
                               "-EveryMinutes", "15", "-AtLogOn", "-RunNow",
                               "-ConfigPath", cfg, "-OutDir", out,
                               "-ExtraArgs", '--device-config "C:\\My Configs\\dev.cfg" --dry-run',
                               "-TrendDays", "14", "-Workers", "2", "-BatchTimeout", "5.5",
                               "-SkipOnlineBatch", exe=exe)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                text = proc.stdout
                self.assertIn("every 15 minute(s)", text)
                self.assertIn("plus at logon of ", text)
                self.assertIn("Run now        : yes - would start task", text)
                self.assertIn("(not started in dry run)", text)
                args_line = next(line for line in text.splitlines() if line.startswith("Arguments      : "))
                args = args_line[len("Arguments      : "):]
                self.assertIn("-ConfigPath " + '"' + str(cfg) + '"', args)
                self.assertIn("-OutDir " + '"' + str(out) + '"', args)
                self.assertIn('-ExtraArgs "--device-config \\"C:\\My Configs\\dev.cfg\\" --dry-run"', args)
                self.assertIn("-TrendDays 14", args)
                self.assertIn("-Workers 2", args)
                self.assertIn("-BatchTimeout 5.5", args)
                self.assertIn("-SkipOnlineBatch", args)
                self.assertNotIn("--inventory", args)
                self.assertNotIn("Registered task", text)
            finally:
                self.assertFalse(_task_exists(name), "DryRun with options must not create scheduled task %s" % name)

    def test_register_dryrun_rejects_interval_below_minimum(self):
        for bad in ("4", "0", "-30"):
            with self.subTest(every=bad), tempfile.TemporaryDirectory() as td:
                name = _unique_task_name()
                try:
                    proc = _run_ps(REGISTER_SCRIPT, "-DryRun", "-TaskName", name, "-EveryMinutes", bad)
                    self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                    self.assertIn("EveryMinutes must be >= 5", proc.stderr)
                    self.assertNotIn("DRY RUN", proc.stdout)
                finally:
                    self.assertFalse(_task_exists(name))

    def test_register_dryrun_missing_check_script_fails(self):
        with tempfile.TemporaryDirectory() as td:
            name = _unique_task_name()
            proc = _run_ps(REGISTER_SCRIPT, "-DryRun", "-TaskName", name,
                           "-CheckScript", Path(td) / "missing.ps1")
            self.assertEqual(proc.returncode, 2)
            self.assertIn("check script not found", proc.stderr)
            self.assertFalse(_task_exists(name))

    def test_register_action_arguments_roundtrip_through_task_host(self):
        exe = _windows_powershell()
        if not exe:
            self.skipTest("Windows PowerShell 5.1 not available")
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td).resolve() / "net ops roundtrip"
            tmp.mkdir(parents=True)
            echo = tmp / "echo args.ps1"
            echo.write_text(ECHO_SCRIPT, encoding="ascii")
            cfg = tmp / "my config.json"
            cfg.write_text("{}", encoding="utf-8")
            out = tmp / "out dir"
            extra = '--device-config "C:\\My Configs\\dev.cfg" --dry-run'
            name = _unique_task_name()
            try:
                proc = _run_ps(REGISTER_SCRIPT, "-DryRun", "-TaskName", name, "-CheckScript", echo,
                               "-ConfigPath", cfg, "-OutDir", out, "-ExtraArgs", extra,
                               "-TrendDays", "14", "-Workers", "2", "-BatchTimeout", "5.5",
                               "-SkipOnlineBatch", exe=exe)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                args_line = next(line for line in proc.stdout.splitlines()
                                 if line.startswith("Arguments      : "))
                arg_string = args_line[len("Arguments      : "):]
                self.assertIn('-File "' + str(echo) + '"', arg_string)
                # Simulate exactly what Task Scheduler does: pass the raw argument
                # string as the process command line (no re-quoting by a shell).
                raw_cmdline = '"' + exe + '" ' + arg_string
                run = subprocess.run(raw_cmdline, cwd=str(tmp), capture_output=True, text=True,
                                     timeout=90, encoding="utf-8", errors="replace")
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                result = _read_json(tmp / "echo-result.json")
                self.assertEqual(result["ConfigPath"], str(cfg))
                self.assertEqual(result["OutDir"], str(out))
                self.assertEqual(result["ExtraArgs"], extra)
                self.assertEqual(result["TrendDays"], 14)
                self.assertEqual(result["Workers"], 2)
                self.assertEqual(result["BatchTimeout"], 5.5)
                self.assertTrue(result["SkipOnlineBatch"])
            finally:
                self.assertFalse(_task_exists(name), "DryRun must not create scheduled task %s" % name)

    def test_unregister_dryrun_reports_missing_task_without_error(self):
        name = _unique_task_name()
        proc = _run_ps(UNREGISTER_SCRIPT, "-DryRun", "-TaskName", name)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("is not registered", proc.stdout)
        self.assertIn(name, proc.stdout)
        self.assertFalse(_task_exists(name))


if __name__ == "__main__":
    unittest.main()
