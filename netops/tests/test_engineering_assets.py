# -*- coding: utf-8 -*-
"""Static asset tests for the engineering tooling (CI/release workflows, coverage, scripts).

These tests are intentionally fast, offline and side-effect free: they parse the
YAML workflow, requirements, coverage config, .gitignore and PowerShell scripts
(text/AST only). They never invoke the coverage pipeline (running it from
inside the unit suite would recurse); scripts/ci.ps1 is exercised separately.
"""

import configparser
import importlib.metadata
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

import netops

try:
    import yaml
except ImportError:  # pragma: no cover - requirements-dev.txt pins PyYAML
    yaml = None

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
RELEASE_WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"
REQUIREMENTS = ROOT / "requirements-dev.txt"
COVERAGERC = ROOT / ".coveragerc"
GITIGNORE = ROOT / ".gitignore"
COVERAGE_SCRIPT = ROOT / "scripts" / "coverage.ps1"
CI_SCRIPT = ROOT / "scripts" / "ci.ps1"
PYPROJECT = ROOT / "pyproject.toml"
SBOM_SCRIPT = ROOT / "scripts" / "make_sbom.py"
BUILD_DIST = ROOT / "build_dist.ps1"
BUILD_CLI = ROOT / "packaging" / "build_cli.ps1"
BUILD_INSTALLER = ROOT / "packaging" / "build_installer.ps1"
SIGN_SCRIPT = ROOT / "packaging" / "sign_dist.ps1"
SCHEDULING_DOC = ROOT / "packaging" / "SCHEDULING.md"
SCHEDULED_SCRIPTS = (
    "netops_scheduled_check.ps1",
    "register_netops_scheduled_task.ps1",
    "unregister_netops_scheduled_task.ps1",
)

# Actions are pinned to Node 24 majors (Node 20 is deprecated on GitHub-hosted runners).
ALLOWED_ACTION_USES = {
    "actions/checkout@v7",
    "actions/setup-python@v7",
    "actions/upload-artifact@v7",
    "actions/download-artifact@v8",
}


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8-sig")


def _workflow(path: Path = WORKFLOW) -> dict:
    if yaml is None:
        raise unittest.SkipTest("PyYAML is not installed")
    data = yaml.safe_load(_read(path))
    if not isinstance(data, dict):
        raise AssertionError("workflow root is not a mapping: %s" % path.name)
    return data


def _triggers(data: dict):
    # PyYAML implements YAML 1.1 where an unquoted on: key becomes boolean True.
    return data["on"] if "on" in data else data.get(True)


def _job(data: dict, job_id: str) -> dict:
    jobs = data.get("jobs") or {}
    if job_id not in jobs:
        raise AssertionError("workflow job %r missing (jobs: %r)" % (job_id, list(jobs)))
    return jobs[job_id]


def _steps(data: dict, job_id: str = "test") -> list:
    return list(_job(data, job_id)["steps"])


def _step(steps: list, name_part: str) -> dict:
    for step in steps:
        if name_part.lower() in str(step.get("name", "")).lower():
            return step
    raise AssertionError("no workflow step named like %r" % name_part)


def _uses(steps: list, prefix: str) -> dict:
    for step in steps:
        if str(step.get("uses", "")).startswith(prefix):
            return step
    raise AssertionError("no workflow step uses %r" % prefix)


def _run_text(steps: list) -> str:
    return "\n".join(str(s.get("run", "")) for s in steps)


def _all_uses(data: dict) -> list:
    return [str(step.get("uses")) for job in (data.get("jobs") or {}).values()
            for step in job.get("steps", []) if step.get("uses")]


def _coverage_config() -> configparser.ConfigParser:
    parser = configparser.ConfigParser(interpolation=None)
    parser.read(str(COVERAGERC), encoding="utf-8-sig")
    return parser


def _pyproject() -> dict:
    if not PYPROJECT.is_file():
        raise AssertionError("pyproject.toml missing")
    with PYPROJECT.open("rb") as fh:
        data = tomllib.load(fh)
    if not isinstance(data, dict):
        raise AssertionError("pyproject.toml root is not a table")
    return data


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


def _upload_steps(data: dict, job_id: str = "test") -> list:
    return [s for s in _steps(data, job_id) if str(s.get("uses", "")).startswith("actions/upload-artifact@")]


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

    def test_workflow_has_test_and_build_jobs_with_timeouts(self):
        data = _workflow()
        jobs = data.get("jobs") or {}
        self.assertEqual(list(jobs.keys()), ["test", "build"],
                         "expected the test job + the build/installer job")
        for job_id, max_minutes in (("test", 30), ("build", 60)):
            job = jobs[job_id]
            self.assertEqual(job.get("runs-on"), "windows-latest", job_id)
            timeout = job.get("timeout-minutes")
            self.assertIsInstance(timeout, int, job_id)
            self.assertGreaterEqual(timeout, 10, job_id)
            self.assertLessEqual(timeout, max_minutes, job_id)
            steps = _steps(data, job_id)
            self.assertGreaterEqual(len(steps), 5, job_id)
            for step in steps:
                self.assertTrue(step.get("uses") or step.get("run"), "step without uses/run: %r" % (step,))

    def test_workflow_sets_up_python_313_and_installs_requirements(self):
        data = _workflow()
        for job_id, requirements in (("test", "-r requirements-dev.txt"),
                                     ("build", "-r requirements-build.txt")):
            job = _job(data, job_id)
            steps = _steps(data, job_id)
            setup = _uses(steps, "actions/setup-python@")
            self.assertEqual(setup["uses"], "actions/setup-python@v7", job_id)
            self.assertEqual(str((setup.get("with") or {}).get("python-version", "")), "3.13", job_id)
            self.assertEqual((setup.get("with") or {}).get("cache"), "pip", job_id)
            script = _run_text(steps)
            self.assertIn("python -m pip install --upgrade pip", script, job_id)
            self.assertIn(requirements, script, job_id)
            self.assertEqual(str((job.get("env") or {}).get("PYTHONUTF8")), "1", job_id)

    def test_test_job_runs_ci_script_and_uploads_expected_artifacts(self):
        data = _workflow()
        steps = _steps(data, "test")
        self.assertEqual(_uses(steps, "actions/checkout@")["uses"], "actions/checkout@v7")
        ci_text = "\n".join(str(s.get("run", "")) for s in steps if "scripts/ci.ps1" in str(s.get("run", "")))
        self.assertIn("pwsh -NoProfile -File scripts/ci.ps1", ci_text)
        uploads = _upload_steps(data, "test")
        self.assertGreaterEqual(len(uploads), 3)
        for step in uploads:
            self.assertEqual(step["uses"], "actions/upload-artifact@v7")
            self.assertEqual(str(step.get("if", "")).strip(), "always()")
            self.assertEqual(str(step.get("continue-on-error")).lower(), "true")
            self.assertEqual((step.get("with") or {}).get("if-no-files-found"), "warn")
        paths = "\n".join(str((s.get("with") or {}).get("path", "")) for s in uploads)
        self.assertIn("artifacts/coverage.xml", paths)
        self.assertIn("artifacts/htmlcov", paths)
        self.assertIn("artifacts/doctor.json", paths)
        self.assertIn("artifacts/sbom.cdx.json", paths)

    def test_test_job_runs_ruff_mypy_and_uploads_sbom(self):
        data = _workflow()
        steps = _steps(data, "test")
        script = _run_text(steps)
        self.assertIn("python -m ruff check .", script)
        self.assertIn("python -m mypy", script)
        upload = _step(steps, "Upload SBOM")
        self.assertEqual(upload["uses"], "actions/upload-artifact@v7")
        self.assertEqual(str(upload.get("if", "")).strip(), "always()")
        self.assertEqual(str(upload.get("continue-on-error")).lower(), "true")
        with_ = upload.get("with") or {}
        self.assertEqual(with_.get("if-no-files-found"), "warn")
        self.assertEqual(str(with_.get("path")), "artifacts/sbom.cdx.json")
        ci_step = next(s for s in steps if "scripts/ci.ps1" in str(s.get("run", "")))
        self.assertIn("SBOM", str(ci_step.get("name", "")))

    def test_workflow_artifact_paths_match_coverage_config(self):
        uploads = _upload_steps(_workflow(), "test")
        paths = [str((s.get("with") or {}).get("path", "")).replace("\\", "/") for s in uploads]
        parser = _coverage_config()
        xml_out = parser.get("xml", "output").strip()
        html_dir = parser.get("html", "directory").strip().rstrip("/") + "/"
        self.assertIn(xml_out, paths)
        self.assertTrue(any(p.rstrip("/") + "/" == html_dir for p in paths), paths)
        self.assertTrue(CI_SCRIPT.is_file())
        self.assertTrue(REQUIREMENTS.is_file())

    def test_build_job_installs_inno_builds_unsigned_and_checks_artifacts(self):
        data = _workflow()
        steps = _steps(data, "build")
        script = _run_text(steps)
        # Inno Setup 6.7.3 comes from the official release, pinned by SHA-256 and probe-compiled.
        self.assertIn("6.7.3", script)
        self.assertIn("innosetup-6.7.3.exe", script)
        self.assertRegex(script, r"[0-9a-f]{64}")
        self.assertIn("ISCC.exe", script)
        self.assertIn("Get-FileHash", script)
        self.assertIn("6.7.3", _step(steps, "Install Inno Setup")["name"])
        # Full unsigned build via build_dist.ps1 (tests -> GUI -> CLI -> zip -> Setup).
        self.assertIn("pwsh -NoProfile -File build_dist.ps1 -NoSign", script)
        # Installer artifact tests (2 tests) and signing asset tests run against the built artifacts.
        self.assertIn("netops.tests.test_installer_assets", script)
        self.assertIn("netops.tests.test_signing_assets", script)
        verify = _step(steps, "Verify build artifacts")
        verify_text = str(verify.get("run", ""))
        for token in ("NetOps-Setup.exe", "NetOpsCLI.exe", "SHA256SUMS.txt", "Get-FileHash"):
            self.assertIn(token, verify_text)
        uploads = _upload_steps(data, "build")
        self.assertEqual(len(uploads), 1)
        upload = uploads[0]
        self.assertEqual(upload["uses"], "actions/upload-artifact@v7")
        self.assertEqual(str(upload.get("if", "")).strip(), "always()")
        self.assertEqual(str(upload.get("continue-on-error")).lower(), "true")
        self.assertEqual((upload.get("with") or {}).get("if-no-files-found"), "warn")
        upload_paths = str((upload.get("with") or {}).get("path", ""))
        for token in ("NetOps-v*-win64.zip", "NetOps-Setup.exe", "SHA256SUMS.txt", "LICENSE"):
            self.assertIn(token, upload_paths)


@unittest.skipIf(yaml is None, "PyYAML is not installed")
class ReleaseWorkflowAssetTests(unittest.TestCase):
    """GitHub Actions release workflow (.github/workflows/release.yml) contract."""

    def _data(self):
        self.assertTrue(RELEASE_WORKFLOW.is_file(), "release workflow missing: %s" % RELEASE_WORKFLOW)
        return _workflow(RELEASE_WORKFLOW)

    def test_release_workflow_is_manual_with_tag_version_publish_inputs(self):
        data = self._data()
        self.assertEqual(data.get("name"), "NetOps Release")
        triggers = _triggers(data)
        self.assertEqual(list(triggers.keys()), ["workflow_dispatch"],
                         "release must stay manual-only (no push/tag trigger)")
        inputs = triggers["workflow_dispatch"].get("inputs") or {}
        for name in ("tag", "version", "publish"):
            self.assertIn(name, inputs)
        self.assertTrue(inputs["tag"].get("required"))
        self.assertEqual(inputs["tag"].get("type"), "string")
        self.assertEqual(inputs["publish"].get("type"), "boolean")
        self.assertIs(inputs["publish"].get("default"), False, "publish must default to false")
        self.assertEqual((data.get("permissions") or {}).get("contents"), "read")
        self.assertIs((data.get("concurrency") or {}).get("cancel-in-progress"), False)

    def test_release_build_job_builds_on_windows_with_python_and_inno(self):
        data = self._data()
        jobs = data.get("jobs") or {}
        self.assertEqual(list(jobs.keys()), ["build", "publish"])
        job = jobs["build"]
        self.assertEqual(job.get("runs-on"), "windows-latest")
        timeout = job.get("timeout-minutes")
        self.assertIsInstance(timeout, int)
        self.assertGreaterEqual(timeout, 20)
        self.assertLessEqual(timeout, 60)
        steps = _steps(data, "build")
        setup = _uses(steps, "actions/setup-python@")
        self.assertEqual(setup["uses"], "actions/setup-python@v7")
        self.assertEqual(str((setup.get("with") or {}).get("python-version", "")), "3.13")
        self.assertEqual(_uses(steps, "actions/checkout@")["uses"], "actions/checkout@v7")
        script = _run_text(steps)
        self.assertIn("-r requirements-build.txt", script)
        self.assertIn("innosetup-6.7.3.exe", script)
        self.assertRegex(script, r"[0-9a-f]{64}")
        self.assertIn("ISCC.exe", script)
        self.assertIn("build_dist.ps1 -NoSign", script)
        self.assertIn("-SignPfx", script)
        self.assertIn("netops.tests.test_installer_assets", script)
        self.assertIn("netops.tests.test_signing_assets", script)

    def test_release_signing_is_optional_uses_secrets_and_cleans_up(self):
        data = self._data()
        steps = _steps(data, "build")
        all_env = {}
        for step in steps:
            all_env.update(step.get("env") or {})
        self.assertEqual(all_env.get("SIGN_PFX_BASE64"), "${{ secrets.SIGN_PFX_BASE64 }}")
        self.assertEqual(all_env.get("SIGN_PFX_PASSWORD"), "${{ secrets.SIGN_PFX_PASSWORD }}")
        script = _run_text(steps)
        self.assertIn("FromBase64String", script)
        self.assertIn("$env:RUNNER_TEMP", script)
        self.assertIn("-NoSign", script)
        self.assertIn("-SignPfx", script)
        self.assertIn("Get-AuthenticodeSignature", script)
        self.assertIn("Valid", script)
        # The decoded PFX lives under RUNNER_TEMP (never the workspace) and is removed with always().
        cleanup = _step(steps, "Remove temporary signing certificate")
        self.assertEqual(str(cleanup.get("if", "")).strip(), "always()")
        self.assertIn("Remove-Item", str(cleanup.get("run", "")))
        self.assertIn("netops-signing", str(cleanup.get("run", "")))
        # No key material or token literals are committed to the workflow.
        raw = _read(RELEASE_WORKFLOW)
        for forbidden in ("BEGIN CERTIFICATE", "BEGIN PRIVATE KEY", "ghp_", "github_pat_"):
            self.assertNotIn(forbidden, raw)

    def test_release_publish_job_is_gated_and_has_contents_write(self):
        data = self._data()
        jobs = data.get("jobs") or {}
        build = jobs["build"]
        publish = jobs["publish"]
        self.assertEqual(publish.get("needs"), "build")
        self.assertIn("inputs.publish", str(publish.get("if", "")))
        self.assertEqual((publish.get("permissions") or {}).get("contents"), "write")
        self.assertEqual((build.get("permissions") or {}).get("contents"), "read")
        steps = _steps(data, "publish")
        download = _uses(steps, "actions/download-artifact@")
        self.assertEqual(download["uses"], "actions/download-artifact@v8")
        self.assertEqual(download["with"]["name"], _upload_steps(data, "build")[0]["with"]["name"])
        script = _run_text(steps)
        self.assertIn("gh release create", script)
        self.assertIn("--target", script)
        self.assertIn("--notes-file", script)
        self.assertIn("sha256sum -c SHA256SUMS.txt", script)
        self.assertIn("gh release view", script)

    def test_release_workflow_protects_v010_and_requires_explicit_new_tag(self):
        data = self._data()
        for job_id in ("build", "publish"):
            script = _run_text(_steps(data, job_id))
            self.assertIn("v0.1.0", script, "%s must refuse the protected v0.1.0 tag" % job_id)
            self.assertIn("gh release view", script, "%s must refuse an existing GitHub Release" % job_id)
            self.assertIn("refs/heads/main", script, "%s must only create new tags from main" % job_id)

    def test_release_workflow_uploads_zip_setup_sums_and_license(self):
        data = self._data()
        uploads = _upload_steps(data, "build")
        self.assertEqual(len(uploads), 1)
        upload = uploads[0]
        self.assertEqual(upload["uses"], "actions/upload-artifact@v7")
        self.assertEqual((upload.get("with") or {}).get("if-no-files-found"), "error")
        paths = str((upload.get("with") or {}).get("path", ""))
        for token in ("NetOps-v*-win64.zip", "NetOps-Setup.exe", "SHA256SUMS.txt", "LICENSE"):
            self.assertIn(token, paths)

    def test_workflows_pin_actions_to_node24_majors(self):
        for path in (WORKFLOW, RELEASE_WORKFLOW):
            data = _workflow(path)
            uses = _all_uses(data)
            self.assertTrue(uses, path.name)
            for use in uses:
                self.assertIn(use, ALLOWED_ACTION_USES,
                              "%s uses %r (expected a Node 24 action major)" % (path.name, use))


class PortablePathTests(unittest.TestCase):
    """No developer-profile absolute paths in build/test scripts; Python is resolved portably."""

    SCRIPTS = (BUILD_DIST, BUILD_CLI, BUILD_INSTALLER, SIGN_SCRIPT, CI_SCRIPT, COVERAGE_SCRIPT)
    TEXT_ASSETS = SCRIPTS + (WORKFLOW, RELEASE_WORKFLOW, ROOT / "build_dist.cmd")
    USER_PROFILE_PATH = re.compile(r"[A-Za-z]:[\\/]Users[\\/][A-Za-z0-9._-]+", re.IGNORECASE)

    def test_scripts_do_not_hardcode_a_local_user_profile_path(self):
        offenders = []
        for path in self.TEXT_ASSETS:
            self.assertTrue(path.is_file(), "missing %s" % path)
            for lineno, line in enumerate(_read(path).splitlines(), 1):
                if self.USER_PROFILE_PATH.search(line):
                    offenders.append("%s:%d: %s" % (path.name, lineno, line.strip()))
        self.assertEqual(offenders, [], "hardcoded local user paths found: %r" % offenders)

    def test_python_resolution_order_is_portable(self):
        for path in (BUILD_DIST, BUILD_CLI):
            text = _read(path)
            self.assertIn("NETOPS_PY", text, path.name)
            self.assertIn("$env:LOCALAPPDATA", text, path.name)
            self.assertIn("Python313", text, path.name)
            self.assertIn("ProgramFiles", text, path.name)
            env_pos = text.index("NETOPS_PY")
            path_pos = text.index("Get-Command 'python'")
            fallback_pos = text.index("$env:LOCALAPPDATA")
            self.assertLess(env_pos, path_pos, "%s: NETOPS_PY must be consulted before PATH python" % path.name)
            self.assertLess(path_pos, fallback_pos, "%s: PATH python must be preferred over the fallback" % path.name)

    def test_build_dist_accepts_explicit_python_override(self):
        text = _read(BUILD_DIST)
        self.assertRegex(text, r"\[string\]\$Python\s*=")
        self.assertIn("-Explicit $Python", text)

    @unittest.skipUnless(os.name == "nt", "PowerShell AST parsing is Windows-only")
    def test_build_scripts_parse_as_powershell_ast(self):
        exe = shutil.which("pwsh") or shutil.which("powershell")
        if not exe:
            self.skipTest("no PowerShell executable available")
        for script in (BUILD_DIST, BUILD_CLI, BUILD_INSTALLER, SIGN_SCRIPT):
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

    @unittest.skipUnless(os.name == "nt", "PowerShell runtime checks are Windows-only")
    def test_build_dist_fails_fast_for_a_missing_explicit_python(self):
        exe = shutil.which("pwsh") or shutil.which("powershell")
        if not exe:
            self.skipTest("no PowerShell executable available")
        proc = subprocess.run(
            [exe, "-NoProfile", "-NonInteractive", "-File", str(BUILD_DIST),
             "-Python", "definitely-not-a-python-xyz"],
            capture_output=True, text=True, timeout=90, encoding="utf-8", errors="replace", cwd=str(ROOT),
        )
        self.assertNotEqual(proc.returncode, 0)
        combined = proc.stdout + proc.stderr
        self.assertIn("Python interpreter not found", combined)
        self.assertNotIn("Running tests", combined)


class ScheduledPackagingAssetTests(unittest.TestCase):
    """build_dist.ps1 ships the scheduled-inspection scripts + guide in zip/installer."""

    def test_scheduled_packaging_sources_exist(self):
        for name in SCHEDULED_SCRIPTS:
            self.assertTrue((ROOT / "scripts" / name).is_file(), "missing scripts/%s" % name)
        self.assertTrue(SCHEDULING_DOC.is_file(), "missing packaging/SCHEDULING.md")

    def test_build_dist_copies_exactly_the_three_scheduled_scripts(self):
        text = _read(BUILD_DIST)
        match = re.search(r"^\$scheduledScripts\s*=\s*(.*)$", text, re.MULTILINE)
        self.assertIsNotNone(match, "build_dist.ps1 must declare $scheduledScripts")
        names = tuple(re.findall(r"'([^']+)'", match.group(1)))
        self.assertEqual(names, SCHEDULED_SCRIPTS)
        self.assertIn('$scheduledScriptsDir = "$root\\dist\\NetOps\\scripts"', text)
        self.assertIn(
            'Copy-Item -LiteralPath $src -Destination "$scheduledScriptsDir\\$name" -Force', text)
        self.assertIn('$src = "$root\\scripts\\$name"', text)
        self.assertIn("if (Test-Path -LiteralPath $src)", text)
        self.assertIn("Write-Warning \"Scheduled-check script not found", text)
        self.assertNotIn(r"scripts\*", text, "build_dist.ps1 must not copy the whole scripts directory")

    def test_build_dist_copies_scheduling_guide_to_the_app_root(self):
        text = _read(BUILD_DIST)
        self.assertRegex(
            text,
            r'Copy-Item[^\r\n]*packaging\\SCHEDULING\.md[^\r\n]*dist\\NetOps\\SCHEDULING\.md',
        )
        self.assertIn('Test-Path -LiteralPath "$root\\packaging\\SCHEDULING.md"', text)
        self.assertIn("Write-Warning 'packaging\\SCHEDULING.md not found - skipping'", text)

    def test_scheduled_assets_are_copied_before_zip_and_installer(self):
        text = _read(BUILD_DIST)
        user_editable = text.index("Copying user-editable files")
        scheduled = text.index("$scheduledScripts =")
        zipping = text.index("[4/5] Zipping")
        installer = text.index("[5/5] Building Windows installer")
        self.assertLess(user_editable, scheduled)
        self.assertLess(scheduled, zipping)
        self.assertLess(zipping, installer)
        # The zip archives the whole dist\NetOps tree, and NetOps.iss recurses into it;
        # a copy that ran after Compress-Archive would not reach either artifact.
        self.assertIn('Compress-Archive -Path "$root\\dist\\NetOps"', text)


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
        # PyYAML is in Dependabot's grouped minor/patch updates: accept any 6.x patch release
        # instead of hard-coding one patch version (hard-coding made the grouped PR fail CI).
        self.assertRegex(pins.get("pyyaml", ""), r"^6\.\d+\.\d+$", pins.get("pyyaml"))
        coverage_parts = pins.get("coverage", "").split(".")
        self.assertGreaterEqual(len(coverage_parts), 2)
        self.assertTrue(all(part.isdigit() for part in coverage_parts), pins.get("coverage"))
        self.assertTrue(pins.get("pywin32", "").isdigit(), pins.get("pywin32"))
        self.assertEqual(pins.get("ruff"), "0.17.5")
        self.assertEqual(pins.get("mypy"), "1.20.2")
        self.assertEqual(pins.get("cryptography"), "50.0.2")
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
        self.assertEqual(parser.get("run", "branch").strip().lower(), "true",
                         "branch coverage must stay enabled in .coveragerc")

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


class PyprojectQualityGateTests(unittest.TestCase):
    """pyproject.toml is the single source of truth for the ruff and mypy gates."""

    def test_pyproject_configures_ruff_for_py313_with_meaningful_rules(self):
        data = _pyproject()
        ruff = (data.get("tool") or {}).get("ruff") or {}
        self.assertEqual(str(ruff.get("target-version")).lower(), "py313")
        line_length = ruff.get("line-length")
        self.assertIsInstance(line_length, int)
        self.assertGreaterEqual(line_length, 100)
        self.assertLessEqual(line_length, 160)
        excludes = [str(x).replace("\\", "/").strip("/") for x in (ruff.get("extend-exclude") or [])]
        for generated in ("artifacts", "dist", "build"):
            self.assertIn(generated, excludes, "ruff must exclude generated dir %s" % generated)
        lint = ruff.get("lint") or {}
        select = [str(s).upper() for s in (lint.get("select") or [])]
        self.assertIn("F", select, "pyflakes (undefined/unused names) must be gated")
        self.assertIn("E9", select, "syntax and I/O errors must be gated")
        self.assertFalse(lint.get("ignore"), "lint gate must not be globally disabled")

    def test_pyproject_configures_mypy_for_the_stable_subset(self):
        data = _pyproject()
        mypy = (data.get("tool") or {}).get("mypy") or {}
        self.assertEqual(str(mypy.get("python_version")), "3.13")
        self.assertIs(mypy.get("ignore_missing_imports"), True)
        files = [str(p).replace("\\", "/") for p in (mypy.get("files") or [])]
        self.assertGreaterEqual(len(files), 1)
        for rel in files:
            self.assertTrue((ROOT / rel).is_file(), "mypy target missing: %s" % rel)
        for expected in ("netops/config.py", "netops/device/names.py", "netops/trend.py"):
            self.assertIn(expected, files)

    def test_ruff_check_passes_on_the_repository(self):
        if importlib.util.find_spec("ruff") is None:
            self.skipTest("ruff is not installed; install requirements-dev.txt")
        proc = subprocess.run(
            [sys.executable, "-m", "ruff", "check", "."],
            cwd=str(ROOT), capture_output=True, text=True, timeout=180,
            encoding="utf-8", errors="replace",
        )
        self.assertEqual(proc.returncode, 0, "ruff check failed:\n%s\n%s" % (proc.stdout, proc.stderr))

    def test_mypy_passes_for_the_configured_subset(self):
        if importlib.util.find_spec("mypy") is None:
            self.skipTest("mypy is not installed; install requirements-dev.txt")
        proc = subprocess.run(
            [sys.executable, "-m", "mypy"],
            cwd=str(ROOT), capture_output=True, text=True, timeout=240,
            encoding="utf-8", errors="replace",
        )
        combined = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, "mypy failed:\n%s" % combined)
        self.assertIn("Success: no issues found", combined)


class SbomAssetTests(unittest.TestCase):
    """scripts/make_sbom.py emits CycloneDX 1.5 for the installed project deps."""

    @staticmethod
    def _normalise(name: str) -> str:
        return re.sub(r"[-_.]+", "-", name).lower()

    def _run(self, out_path: Path, *extra: str):
        return subprocess.run(
            [sys.executable, str(SBOM_SCRIPT), "--out", str(out_path), *extra],
            cwd=str(ROOT), capture_output=True, text=True, timeout=180,
            encoding="utf-8", errors="replace",
        )

    def test_make_sbom_generates_cyclonedx_15_for_installed_requirements(self):
        self.assertTrue(SBOM_SCRIPT.is_file(), "scripts/make_sbom.py missing")
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "sbom.cdx.json"
            proc = self._run(out, "--timestamp", "2026-01-02T03:04:05Z")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertTrue(out.is_file(), "SBOM was not written to --out")
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(data.get("bomFormat"), "CycloneDX")
            self.assertEqual(data.get("specVersion"), "1.5")
            self.assertEqual(data.get("version"), 1)
            self.assertRegex(str(data.get("serialNumber", "")), r"^urn:uuid:[0-9a-f-]{36}$")
            meta = data.get("metadata") or {}
            self.assertEqual(meta.get("timestamp"), "2026-01-02T03:04:05Z")
            self.assertTrue(meta.get("tools"), "metadata.tools missing")
            root = meta.get("component") or {}
            self.assertEqual(root.get("name"), "NetOps")
            self.assertEqual(root.get("version"), netops.__version__)
            components = data.get("components") or []
            self.assertGreaterEqual(len(components), 6)
            by_name = {}
            for item in components:
                self.assertEqual(item.get("type"), "library")
                self.assertTrue(item.get("name"))
                self.assertTrue(item.get("version"))
                self.assertEqual(item.get("scope"), "required")
                self.assertRegex(str(item.get("purl", "")), r"^pkg:pypi/[a-z0-9._-]+@[^\s]+$")
                self.assertEqual(item.get("bom-ref"), item.get("purl"))
                key = self._normalise(item["name"])
                self.assertNotIn(key, by_name, "duplicate SBOM component: %s" % key)
                by_name[key] = item
            # Every requirements-dev pin is installed for the unit suite and must be listed.
            for name, version in _requirement_pins().items():
                self.assertIn(name, by_name, "SBOM missing requirements-dev package %s" % name)
                self.assertEqual(by_name[name]["version"], version, name)
            # Required transitive dependencies of mypy are followed via Requires-Dist.
            for dep in ("mypy-extensions", "typing-extensions", "pathspec"):
                self.assertIn(dep, by_name, "SBOM missing transitive dependency %s" % dep)
            # Unrelated packages from a developer workstation are filtered out.
            for unrelated in ("requests", "playwright", "pytest", "aiohttp", "netmiko"):
                self.assertNotIn(unrelated, by_name, "SBOM should exclude unrelated package %s" % unrelated)
            dependencies = data.get("dependencies") or []
            root_dep = next((d for d in dependencies if d.get("ref") == root.get("bom-ref")), None)
            self.assertIsNotNone(root_dep, "missing root dependency entry")
            self.assertIn(by_name["scapy"]["bom-ref"], root_dep.get("dependsOn", []))

    def test_make_sbom_scopes_components_to_requested_requirements(self):
        with tempfile.TemporaryDirectory() as tmp:
            req = Path(tmp) / "only-coverage.txt"
            req.write_text("coverage==7.18.0\n", encoding="utf-8")
            out = Path(tmp) / "scoped.cdx.json"
            proc = self._run(out, "--requirements", str(req))
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            data = json.loads(out.read_text(encoding="utf-8"))
            names = {self._normalise(c["name"]) for c in data.get("components") or []}
            self.assertIn("coverage", names)
            self.assertNotIn("scapy", names)
            self.assertNotIn("requests", names)
            self.assertEqual(len(names), len(data.get("components") or []), "duplicate component names")

    def test_make_sbom_rejects_missing_requirements_file(self):
        self.assertTrue(SBOM_SCRIPT.is_file(), "scripts/make_sbom.py missing")
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "missing.cdx.json"
            proc = self._run(out, "--requirements", str(Path(tmp) / "nope.txt"))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("requirements file not found", proc.stderr)
            self.assertFalse(out.exists())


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
                      "coverage.ps1", "$LASTEXITCODE", "netops.delivery.v1",
                      "ruff", "check", "mypy", "make_sbom.py", "artifacts/sbom.cdx.json"):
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
        "build/", "dist/", "NetOps.spec", ".cowork-temp/", "netops/logs/", "netops/config.json",
        "netops/inventory.json", "netops/known_hosts", "netops/known_hosts.old",
    )

    def test_gitignore_ignores_generated_outputs_but_keeps_assets(self):
        self.assertTrue(GITIGNORE.is_file(), ".gitignore missing")
        entries = _gitignore_entries()
        missing = [item for item in self.REQUIRED_IGNORES if item not in entries]
        self.assertFalse(missing, "missing .gitignore entries: %r" % (missing,))
        for protected in ("netops/", "scripts/", ".github/", "packaging/", "*.spec"):
            self.assertNotIn(protected, entries, "%s must stay trackable" % protected)
        for path in (WORKFLOW, REQUIREMENTS, COVERAGERC, GITIGNORE, COVERAGE_SCRIPT, CI_SCRIPT):
            self.assertTrue(path.is_file(), "missing %s" % path)


if __name__ == "__main__":
    unittest.main()
