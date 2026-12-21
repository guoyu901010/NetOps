# -*- coding: utf-8 -*-
"""Static asset tests for the engineering tooling (CI workflow, coverage, scripts).

These tests are intentionally fast, offline and side-effect free: they parse the
YAML workflow, requirements, coverage config, .gitignore and PowerShell scripts
(text/AST only). They never invoke the coverage pipeline (running it from
inside the unit suite would recurse); scripts/ci.ps1 is exercised separately.
"""

import configparser
import os
import re
import shutil
import subprocess
import unittest
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover - requirements-dev.txt pins PyYAML
    yaml = None

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
REQUIREMENTS = ROOT / "requirements-dev.txt"
COVERAGERC = ROOT / ".coveragerc"
GITIGNORE = ROOT / ".gitignore"
COVERAGE_SCRIPT = ROOT / "scripts" / "coverage.ps1"
CI_SCRIPT = ROOT / "scripts" / "ci.ps1"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8-sig")


def _workflow() -> dict:
    if yaml is None:
        raise unittest.SkipTest("PyYAML is not installed")
    data = yaml.safe_load(_read(WORKFLOW))
    if not isinstance(data, dict):
        raise AssertionError("workflow root is not a mapping")
    return data


def _triggers(data: dict):
    # PyYAML implements YAML 1.1 where an unquoted on: key becomes boolean True.
    return data["on"] if "on" in data else data.get(True)


def _steps(data: dict) -> list:
    return list(data["jobs"]["test"]["steps"])


def _uses(steps: list, prefix: str) -> dict:
    for step in steps:
        if str(step.get("uses", "")).startswith(prefix):
            return step
    raise AssertionError("no workflow step uses %r" % prefix)


def _coverage_config() -> configparser.ConfigParser:
    parser = configparser.ConfigParser(interpolation=None)
    parser.read(str(COVERAGERC), encoding="utf-8-sig")
    return parser


def _requirement_lines() -> list:
    lines = []
    for raw in _read(REQUIREMENTS).splitlines():
        line = raw.split("#", 1)[0].strip()
        if line:
            lines.append(line)
    return lines


def _requirement_pins() -> dict:
    pins = {}
    for line in _requirement_lines():
        name, sep, version = line.partition("==")
        if not sep:
            raise AssertionError("unpinned requirement: %r" % line)
        pins[name.strip().lower()] = version.strip()
    return pins


def _upload_steps(data: dict) -> list:
    return [s for s in _steps(data) if str(s.get("uses", "")).startswith("actions/upload-artifact@")]


def _gitignore_entries() -> list:
    entries = []
    for raw in _read(GITIGNORE).splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            entries.append(line)
    return entries


@unittest.skipIf(yaml is None, "PyYAML is not installed")
class WorkflowAssetTests(unittest.TestCase):
    """GitHub Actions workflow (.github/workflows/ci.yml) contract."""

    def test_workflow_parses_with_expected_triggers_and_permissions(self):
        data = _workflow()
        self.assertEqual(data.get("name"), "NetOps CI")
        triggers = _triggers(data)
        self.assertIsInstance(triggers, dict)
        for event in ("push", "pull_request", "workflow_dispatch"):
            self.assertIn(event, triggers)
        self.assertEqual((data.get("permissions") or {}).get("contents"), "read")

    def test_workflow_has_single_windows_job_with_timeout(self):
        data = _workflow()
        jobs = data.get("jobs") or {}
        self.assertEqual(list(jobs.keys()), ["test"], "expected a single test job")
        job = jobs["test"]
        self.assertEqual(job.get("runs-on"), "windows-latest")
        timeout = job.get("timeout-minutes")
        self.assertIsInstance(timeout, int)
        self.assertGreaterEqual(timeout, 10)
        self.assertLessEqual(timeout, 30)
        steps = _steps(data)
        self.assertGreaterEqual(len(steps), 5)
        for step in steps:
            self.assertTrue(step.get("uses") or step.get("run"), "step without uses/run: %r" % (step,))

    def test_workflow_sets_up_python_313_and_installs_requirements(self):
        data = _workflow()
        steps = _steps(data)
        setup = _uses(steps, "actions/setup-python@")
        self.assertEqual(setup["uses"], "actions/setup-python@v5")
        self.assertEqual(str((setup.get("with") or {}).get("python-version", "")), "3.13")
        script = "\n".join(str(s.get("run", "")) for s in steps)
        self.assertIn("python -m pip install --upgrade pip", script)
        self.assertIn("-r requirements-dev.txt", script)
        self.assertEqual(str((data["jobs"]["test"].get("env") or {}).get("PYTHONUTF8")), "1")

    def test_workflow_runs_ci_script_and_uploads_expected_artifacts(self):
        data = _workflow()
        steps = _steps(data)
        self.assertEqual(_uses(steps, "actions/checkout@")["uses"], "actions/checkout@v4")
        ci_text = "\n".join(str(s.get("run", "")) for s in steps if "scripts/ci.ps1" in str(s.get("run", "")))
        self.assertIn("pwsh -NoProfile -File scripts/ci.ps1", ci_text)
        uploads = _upload_steps(data)
        self.assertGreaterEqual(len(uploads), 3)
        for step in uploads:
            self.assertEqual(step["uses"], "actions/upload-artifact@v4")
            self.assertEqual(str(step.get("if", "")).strip(), "always()")
            self.assertEqual((step.get("with") or {}).get("if-no-files-found"), "warn")
        paths = "\n".join(str((s.get("with") or {}).get("path", "")) for s in uploads)
        self.assertIn("artifacts/coverage.xml", paths)
        self.assertIn("artifacts/htmlcov", paths)
        self.assertIn("artifacts/doctor.json", paths)

    def test_workflow_artifact_paths_match_coverage_config(self):
        uploads = _upload_steps(_workflow())
        paths = [str((s.get("with") or {}).get("path", "")).replace("\\", "/") for s in uploads]
        parser = _coverage_config()
        xml_out = parser.get("xml", "output").strip()
        html_dir = parser.get("html", "directory").strip().rstrip("/") + "/"
        self.assertIn(xml_out, paths)
        self.assertTrue(any(p.rstrip("/") + "/" == html_dir for p in paths), paths)
        self.assertTrue(CI_SCRIPT.is_file())
        self.assertTrue(REQUIREMENTS.is_file())


class RequirementsDevTests(unittest.TestCase):
    def test_requirements_dev_is_fully_pinned(self):
        self.assertTrue(REQUIREMENTS.is_file(), "requirements-dev.txt missing")
        lines = _requirement_lines()
        self.assertGreaterEqual(len(lines), 4)
        for line in lines:
            self.assertRegex(line, r"^[A-Za-z0-9][A-Za-z0-9._-]*==[0-9][0-9A-Za-z.+!_-]*$",
                             "not pinned as name==version: %r" % line)
        names = [line.partition("==")[0].strip().lower() for line in lines]
        self.assertEqual(len(names), len(set(names)), "duplicate requirement entries: %r" % names)

    def test_requirements_dev_pins_expected_runtime_and_test_tools(self):
        pins = _requirement_pins()
        self.assertEqual(pins.get("scapy"), "2.8.0")
        self.assertEqual(pins.get("pyyaml"), "6.0.3")
        coverage_parts = pins.get("coverage", "").split(".")
        self.assertGreaterEqual(len(coverage_parts), 2)
        self.assertTrue(all(part.isdigit() for part in coverage_parts), pins.get("coverage"))
        self.assertTrue(pins.get("pywin32", "").isdigit(), pins.get("pywin32"))
        self.assertNotIn("pillow", pins, "Pillow is not needed by the headless unit suite")

    def test_requirements_dev_comments_explain_versions_and_optional_packaging(self):
        text = _read(REQUIREMENTS)
        self.assertIn("3.13", text)
        self.assertIn("PyInstaller", text)
        self.assertIn("Inno Setup", text)
        self.assertIn("intentionally NOT required", text)


class CoverageConfigTests(unittest.TestCase):
    def test_coveragerc_measures_netops_source_without_tests(self):
        parser = _coverage_config()
        self.assertTrue(parser.has_section("run"), "[run] section missing")
        self.assertEqual(parser.get("run", "source").strip(), "netops")
        omit = [p.strip() for p in parser.get("run", "omit").splitlines() if p.strip()]
        self.assertIn("netops/tests/*", omit)
        self.assertEqual(parser.get("run", "branch").strip().lower(), "false")

    def test_coveragerc_report_threshold_and_exclude_lines(self):
        parser = _coverage_config()
        report = parser["report"]
        omit = [p.strip() for p in report.get("omit", "").splitlines() if p.strip()]
        self.assertIn("netops/tests/*", omit)
        self.assertEqual(str(report.get("show_missing", "")).strip().lower(), "true")
        self.assertEqual(str(report.get("skip_covered", "")).strip().lower(), "false")
        fail_under = float(report.get("fail_under"))
        self.assertGreaterEqual(fail_under, 75.0)
        self.assertLessEqual(fail_under, 100.0)
        patterns = [p.strip() for p in report.get("exclude_lines", "").splitlines() if p.strip()]
        self.assertTrue(any("pragma: no cover" in p for p in patterns), patterns)
        self.assertTrue(any("__name__" in p and "__main__" in p for p in patterns), patterns)

    def test_coveragerc_xml_html_outputs_and_cross_platform_paths(self):
        parser = _coverage_config()
        self.assertEqual(parser.get("xml", "output").strip(), "artifacts/coverage.xml")
        self.assertEqual(parser.get("html", "directory").strip(), "artifacts/htmlcov")
        self.assertTrue(parser.has_option("paths", "source"), "[paths] source missing")
        paths = [p.strip() for p in parser.get("paths", "source").splitlines() if p.strip()]
        self.assertIn("netops", paths)
        self.assertTrue(any("*/netops" in p for p in paths), paths)


class ScriptAssetTests(unittest.TestCase):
    def test_scripts_exist_and_are_ascii_with_root_resolution(self):
        for script in (COVERAGE_SCRIPT, CI_SCRIPT):
            self.assertTrue(script.is_file(), "missing %s" % script)
            try:
                script.read_bytes().decode("ascii")
            except UnicodeDecodeError as exc:
                self.fail("%s must stay ASCII-only: %s" % (script.name, exc))
            text = _read(script)
            self.assertIn("$ErrorActionPreference = 'Stop'", text)
            self.assertIn("$PSScriptRoot", text)

    def test_coverage_script_has_required_switches_and_commands(self):
        text = _read(COVERAGE_SCRIPT)
        for token in ("[int]$FailUnder = 75", "[switch]$NoHtml", "[switch]$NoXml", "NETOPS_PY"):
            self.assertIn(token, text)
        for command in ("erase", "run", "report", "xml", "html"):
            self.assertIn("'coverage', '%s'" % command, text, "coverage %s invocation missing" % command)
        for token in ("unittest", "discover", "netops/tests", "--fail-under", "$LASTEXITCODE"):
            self.assertIn(token, text)
        self.assertIn("exit $failure", text)
        self.assertIn("-NoXml", text)
        self.assertIn("-NoHtml", text)

    def test_ci_script_has_required_steps(self):
        text = _read(CI_SCRIPT)
        for token in ("[int]$CoverageFailUnder = 75", "[switch]$SkipCoverage", "compileall",
                      "netops_gui_entry.py", "netops_cli_entry.py", "netops --help", "doctor", "artifacts/doctor.json",
                      "coverage.ps1", "$LASTEXITCODE", "netops.delivery.v1"):
            self.assertIn(token, text)
        self.assertIn("json", text.lower())
        self.assertIn("exit $Code", text)
        self.assertIn("exit 0", text)

    @unittest.skipUnless(os.name == "nt", "PowerShell AST parsing is Windows-only")
    def test_scripts_parse_as_powershell_ast(self):
        exe = shutil.which("pwsh") or shutil.which("powershell")
        if not exe:
            self.skipTest("no PowerShell executable available")
        for script in (COVERAGE_SCRIPT, CI_SCRIPT):
            quoted = str(script).replace("'", "''")
            command = (
                "$tokens = $null; $errors = $null; "
                "[void][System.Management.Automation.Language.Parser]::ParseFile('%s', [ref]$tokens, [ref]$errors); "
                "if ($errors -and $errors.Count -gt 0) { $errors | ForEach-Object { Write-Output $_.Message }; exit 1 }; "
                "Write-Output 'PARSE_OK'" % quoted
            )
            proc = subprocess.run(
                [exe, "-NoProfile", "-NonInteractive", "-Command", command],
                capture_output=True, text=True, timeout=60, encoding="utf-8", errors="replace",
            )
            self.assertEqual(proc.returncode, 0,
                             "PowerShell parse failed for %s:\n%s\n%s" % (script.name, proc.stdout, proc.stderr))
            self.assertIn("PARSE_OK", proc.stdout)


class GitignoreAssetTests(unittest.TestCase):
    REQUIRED_IGNORES = (
        "__pycache__/", "*.pyc", ".coverage", ".coverage.*", "artifacts/", "htmlcov/",
        "build/", "dist/", ".cowork-temp/", "netops/logs/", "netops/config.json",
        "netops/inventory.json",
    )

    def test_gitignore_ignores_generated_outputs_but_keeps_assets(self):
        self.assertTrue(GITIGNORE.is_file(), ".gitignore missing")
        entries = _gitignore_entries()
        missing = [item for item in self.REQUIRED_IGNORES if item not in entries]
        self.assertFalse(missing, "missing .gitignore entries: %r" % (missing,))
        for protected in ("netops/", "scripts/", ".github/", "packaging/", "NetOps.spec", "*.spec"):
            self.assertNotIn(protected, entries, "%s must stay trackable" % protected)
        for path in (WORKFLOW, REQUIREMENTS, COVERAGERC, GITIGNORE, COVERAGE_SCRIPT, CI_SCRIPT):
            self.assertTrue(path.is_file(), "missing %s" % path)


if __name__ == "__main__":
    unittest.main()
