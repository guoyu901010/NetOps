# -*- coding: utf-8 -*-
"""Tests for the packaged CLI entry point (netops_cli_entry.py) and build_cli.ps1.

Fast, no-build-dependency checks: they never invoke PyInstaller and never
require dist\\NetOpsCLI.exe.  They cover the entry module delegation contract
(same argv / exit codes as ``python -m netops``), source-mode --help/--version,
the static contract of packaging/build_cli.ps1 (console/onedir flags, bundled
data, _internal merge) and - when PowerShell is available - the script AST and
the -SkipBuild/-StageOnly/merge behaviour against throw-away temp directories.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from netops import __version__

ROOT = Path(__file__).resolve().parents[2]
ENTRY = ROOT / "netops_cli_entry.py"
BUILD_SCRIPT = ROOT / "packaging" / "build_cli.ps1"

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8-sig")


def _powershell():
    return shutil.which("pwsh") or shutil.which("powershell")


def _run_entry(*args: str):
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    return subprocess.run(
        [sys.executable, str(ENTRY), *args],
        cwd=str(ROOT), capture_output=True, text=True, timeout=60,
        encoding="utf-8", errors="replace", env=env,
    )


def _make_staging(base: Path) -> Path:
    """Create a minimal fake PyInstaller staging folder (no build needed)."""
    stage = base / "stage"
    internal = stage / "_internal"
    (internal / "netops" / "scripts").mkdir(parents=True)
    (internal / "netops" / "schema").mkdir(parents=True)
    (internal / "cli_only").mkdir(parents=True)
    (stage / "NetOpsCLI.exe").write_bytes(b"MZ" + b"\x00" * 254)
    (internal / "shared.dll").write_bytes(b"cli-shared-dll")
    (internal / "cli_only" / "extra.dat").write_bytes(b"cli-only")
    (internal / "netops" / "action_codes.json").write_text('{"from": "cli"}', encoding="utf-8")
    (internal / "netops" / "scripts" / "collect_endpoint.ps1").write_text("# script\n", encoding="utf-8")
    (internal / "netops" / "schema" / "decision.v1.json").write_text("{}", encoding="utf-8")
    return stage


class EntryPointTests(unittest.TestCase):
    """netops_cli_entry.py delegates to netops.cli.main like ``python -m netops``."""

    def test_entry_file_exists_and_imports(self):
        self.assertTrue(ENTRY.is_file(), "netops_cli_entry.py missing")
        import netops_cli_entry
        self.assertTrue(callable(netops_cli_entry.main))
        doc = netops_cli_entry.__doc__ or ""
        self.assertIn("NetOpsCLI.exe", doc)
        self.assertIn("--help", doc)

    def test_main_delegates_to_netops_cli_main_with_sys_argv(self):
        import netops_cli_entry
        with mock.patch("netops.cli.main", return_value=0) as cli_main:
            with mock.patch.object(sys, "argv", ["NetOpsCLI.exe", "trend", "--days", "7"]):
                rc = netops_cli_entry.main()
        self.assertEqual(rc, 0)
        cli_main.assert_called_once_with(["trend", "--days", "7"])

    def test_main_returns_cli_exit_code(self):
        import netops_cli_entry
        with mock.patch("netops.cli.main", return_value=3):
            with mock.patch.object(sys, "argv", ["NetOpsCLI.exe", "online-batch"]):
                rc = netops_cli_entry.main()
        self.assertEqual(rc, 3)

    def test_main_forwards_explicit_argv(self):
        import netops_cli_entry
        with mock.patch("netops.cli.main", return_value=0) as cli_main:
            rc = netops_cli_entry.main(["--version"])
        self.assertEqual(rc, 0)
        cli_main.assert_called_once_with(["--version"])

    def test_module_dunder_main_exits_with_cli_status(self):
        import runpy
        with mock.patch("netops.cli.main", return_value=5):
            with mock.patch.object(sys, "argv", ["NetOpsCLI.exe", "doctor"]):
                with self.assertRaises(SystemExit) as ctx:
                    runpy.run_module("netops_cli_entry", run_name="__main__")
        self.assertEqual(ctx.exception.code, 5)

    def test_source_mode_help_and_version(self):
        proc = _run_entry("--help")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        for command in ("online-batch", "trend", "doctor", "bundle", "analyze-pcap"):
            self.assertIn(command, proc.stdout)
        proc = _run_entry("--version")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("netops %s" % __version__, proc.stdout)


class BuildCliScriptStaticTests(unittest.TestCase):
    """packaging/build_cli.ps1 contract (text only, no execution)."""

    def test_script_exists_ascii_and_has_expected_build_flags(self):
        self.assertTrue(BUILD_SCRIPT.is_file(), "packaging/build_cli.ps1 missing")
        text = _read(BUILD_SCRIPT)
        # ASCII-only (optionally UTF-8 BOM) keeps Windows PowerShell 5.1 parsing safe.
        text.encode("ascii")
        for token in [
            "param(",
            "$ErrorActionPreference = 'Stop'",
            "[string]$TargetDist",
            "[switch]$StageOnly",
            "[switch]$SkipBuild",
            "[string]$StagingDir",
            "[string]$OutDir",
            "[string]$Python",
            "NETOPS_PY",
            "Python313",
            "netops_cli_entry.py",
            "'--console'",
            "'--onedir'",
            "'--name', 'NetOpsCLI'",
            "'--collect-all', 'scapy'",
            "'--distpath'",
            "'--workpath'",
            "'--specpath'",
            "pyinstaller_cli",
            "cli_dist",
            "'--add-data'",
            "netops\\scripts;netops\\scripts",
            "netops\\schema;netops\\schema",
            "action_codes.json",
            "action_codes.example.json",
            "config.example.json",
            "inventory.example.json",
            "packaging\\netops.ico",
            "'--icon'",
            "NetOpsCLI.exe",
            "_internal",
            "Copy-Item",
            "-Recurse",
            "-Force",
            "build\\cli_dist",
            "dist\\NetOps",
            "Format-Bytes",
            "exit 0",
        ]:
            self.assertIn(token, text, "build_cli.ps1 missing %r" % (token,))

    def test_script_merges_internal_and_preserves_gui_files(self):
        text = _read(BUILD_SCRIPT)
        # The merge must copy staging _internal children into the target _internal
        # (recursive Copy-Item -Force) and never remove the target directory.
        self.assertIn("Get-ChildItem -LiteralPath $stageInternal -Force", text)
        self.assertIn("Copy-Item -LiteralPath $child.FullName -Destination $targetInternal -Recurse -Force", text)
        self.assertIn("Join-Path $TargetDist 'NetOpsCLI.exe'", text)
        self.assertNotIn("Remove-Item -LiteralPath $TargetDist", text)
        self.assertNotIn("Remove-Item -Recurse -Force $TargetDist", text)


@unittest.skipUnless(os.name == "nt", "PowerShell checks are Windows-only")
class BuildCliScriptRuntimeTests(unittest.TestCase):
    """PowerShell AST parse + -SkipBuild/merge behaviour with a fake staging dir."""

    def _run_script(self, *args: str, timeout: int = 120):
        ps = _powershell()
        if not ps:
            self.skipTest("no PowerShell executable available")
        return subprocess.run(
            [ps, "-NoProfile", "-NonInteractive", "-File", str(BUILD_SCRIPT), *args],
            capture_output=True, text=True, timeout=timeout,
            encoding="utf-8", errors="replace",
        )

    def test_script_parses_as_powershell_ast(self):
        ps = _powershell()
        if not ps:
            self.skipTest("no PowerShell executable available")
        quoted = str(BUILD_SCRIPT).replace("'", "''")
        command = (
            "$tokens = $null; $errors = $null; "
            "[void][System.Management.Automation.Language.Parser]::ParseFile('%s', [ref]$tokens, [ref]$errors); "
            "if ($errors -and $errors.Count -gt 0) { $errors | ForEach-Object { Write-Output $_.Message }; exit 1 }; "
            "Write-Output 'PARSE_OK'" % quoted
        )
        proc = subprocess.run(
            [ps, "-NoProfile", "-NonInteractive", "-Command", command],
            capture_output=True, text=True, timeout=60,
            encoding="utf-8", errors="replace",
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("PARSE_OK", proc.stdout)

    def test_skipbuild_without_staging_fails_fast(self):
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "NetOps"
            target.mkdir()
            proc = self._run_script(
                "-SkipBuild", "-StagingDir", str(Path(td) / "missing-stage"),
                "-TargetDist", str(target),
            )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("NetOpsCLI.exe", proc.stdout + proc.stderr)
        self.assertFalse((target / "NetOpsCLI.exe").exists())

    def test_skipbuild_stageonly_reports_sizes_without_touching_target(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            stage = _make_staging(base)
            target = base / "NetOps"
            target.mkdir()
            proc = self._run_script("-SkipBuild", "-StageOnly", "-StagingDir", str(stage), "-TargetDist", str(target))
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("StageOnly", proc.stdout)
            self.assertIn("NetOpsCLI.exe", proc.stdout)
            self.assertIn("_internal", proc.stdout)
            self.assertFalse((target / "NetOpsCLI.exe").exists())
            self.assertFalse((target / "_internal").exists())

    def test_skipbuild_merges_cli_into_target_and_keeps_gui_files(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            stage = _make_staging(base)
            target = base / "NetOps"
            target_internal = target / "_internal"
            (target_internal / "netops").mkdir(parents=True)
            (target / "NetOps.exe").write_bytes(b"MZ" + b"gui" * 16)
            (target_internal / "gui_only.pyd").write_bytes(b"gui-only")
            (target_internal / "shared.dll").write_bytes(b"old-gui-shared")
            (target_internal / "netops" / "action_codes.json").write_text('{"from": "gui"}', encoding="utf-8")
            proc = self._run_script("-SkipBuild", "-StagingDir", str(stage), "-TargetDist", str(target))
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertTrue((target / "NetOpsCLI.exe").is_file())
            self.assertEqual((target / "NetOpsCLI.exe").read_bytes(), (stage / "NetOpsCLI.exe").read_bytes())
            self.assertTrue((target / "NetOps.exe").is_file(), "NetOps.exe must survive the merge")
            self.assertEqual((target_internal / "gui_only.pyd").read_bytes(), b"gui-only")
            self.assertEqual((target_internal / "shared.dll").read_bytes(), b"cli-shared-dll")
            self.assertEqual((target_internal / "cli_only" / "extra.dat").read_bytes(), b"cli-only")
            self.assertTrue((target_internal / "netops" / "scripts" / "collect_endpoint.ps1").is_file())
            self.assertTrue((target_internal / "netops" / "schema" / "decision.v1.json").is_file())
            self.assertEqual(
                (target_internal / "netops" / "action_codes.json").read_text(encoding="utf-8"),
                '{"from": "cli"}',
            )
            # No accidental nested copy such as _internal\_internal or _internal\stage.
            self.assertFalse((target_internal / "_internal").exists())
            self.assertFalse((target_internal / "stage").exists())
            self.assertIn("Done:", proc.stdout)
            self.assertIn("NetOpsCLI.exe", proc.stdout)


if __name__ == "__main__":
    unittest.main()
