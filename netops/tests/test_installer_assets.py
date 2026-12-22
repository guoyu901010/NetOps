# -*- coding: utf-8 -*-
"""Static and artifact checks for the NetOps Windows installer assets.

Covers packaging/NetOps.iss (Inno Setup 6), packaging/build_installer.ps1,
packaging/安装说明.txt and packaging/netops.ico.  When
dist/NetOps-Setup.exe has been built by packaging/build_installer.ps1 the
artifact tests also check its size, MZ/PE signature and embedded VersionInfo.

These tests are purely static / read-only: they never launch the installer and
never touch the registry or Start Menu.
"""

import json
import os
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from netops import __version__

ROOT = Path(__file__).resolve().parents[2]
PACKAGING = ROOT / "packaging"
ISS_PATH = PACKAGING / "NetOps.iss"
BUILD_SCRIPT = PACKAGING / "build_installer.ps1"
INSTALL_NOTES = PACKAGING / "安装说明.txt"
ICON_PATH = PACKAGING / "netops.ico"
DIST_DIR = ROOT / "dist"
SETUP_EXE = DIST_DIR / "NetOps-Setup.exe"

APP_NAME = "NetOps 网络诊断助手"
APP_GUID = "B5004536-A27B-4B55-A03A-6C28A0780353"
NPCAP_URL = "https://npcap.com/#download"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8-sig")


def _sections(text: str) -> dict:
    """Return {lowercase section name: raw lines} for an Inno Setup script."""
    sections: dict = {}
    current = ""
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1].strip().lower()
            sections[current] = []
        elif current:
            sections[current].append(raw)
    return sections


def _params(line: str) -> dict:
    r"""Parse one Inno Setup entry like 'Name: "x"; Filename: "{app}\y"'."""
    out: dict = {}
    for piece in line.split(";"):
        if ":" not in piece:
            continue
        key, value = piece.split(":", 1)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] == '"':
            value = value[1:-1]
        out[key.strip().lower()] = value
    return out


def _entries(lines) -> list:
    """Parse non-comment Inno Setup entry lines into parameter dicts."""
    result = []
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith(";") or line.startswith("#"):
            continue
        params = _params(line)
        if params:
            result.append(params)
    return result


def _setup_values(text: str) -> dict:
    values: dict = {}
    in_setup = False
    for raw in text.splitlines():
        line = raw.strip()
        if line.lower() == "[setup]":
            in_setup = True
            continue
        if line.startswith("[") and line.endswith("]"):
            in_setup = False
            continue
        if in_setup and line and not line.startswith(";") and "=" in line:
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    return values


def _messages(text: str) -> dict:
    messages: dict = {}
    for raw in _sections(text).get("messages", []):
        line = raw.strip()
        if not line or line.startswith(";") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        messages[key.strip().lower()] = value.strip()
    return messages


def _powershell():
    return shutil.which("pwsh") or shutil.which("powershell")


class InstallerScriptTests(unittest.TestCase):
    """Static checks on the Inno Setup script, build script, icon and notes."""

    def test_required_setup_metadata(self):
        values = _setup_values(_read(ISS_PATH))
        self.assertEqual(values.get("AppName"), APP_NAME)
        # Version fields are Inno preprocessor symbols; the single source is
        # netops.__version__ (build_dist.ps1 passes /DAppVersion=<version>).
        self.assertEqual(values.get("AppVersion"), "{#AppVersion}")
        self.assertEqual(values.get("AppPublisher"), "NetOps")
        self.assertEqual(values.get("VersionInfoVersion"), "{#AppVersion}.0")
        self.assertEqual(values.get("VersionInfoProductVersion"), "{#AppVersion}")
        self.assertIn(f'#define AppVersion "{__version__}"', _read(ISS_PATH))
        self.assertEqual(values.get("VersionInfoProductName"), APP_NAME)
        self.assertEqual(values.get("VersionInfoCompany"), "NetOps")
        description = values.get("VersionInfoDescription", "")
        self.assertIn("NetOps", description)
        self.assertIn("安装程序", description)
        self.assertEqual(values.get("UninstallDisplayName"), APP_NAME)
        # Stable AppId: doubled "{{" is Inno's escape for a literal "{".
        self.assertEqual(values.get("AppId"), "{{" + APP_GUID + "}")
        self.assertRegex(
            values.get("AppId", ""),
            r"^\{\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-"
            r"[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$",
        )

    def test_per_user_install_output_and_platform_flags(self):
        values = _setup_values(_read(ISS_PATH))
        expected = {
            "PrivilegesRequired": "lowest",
            "DefaultDirName": r"{localappdata}\Programs\NetOps",
            "DefaultGroupName": "NetOps",
            "DisableProgramGroupPage": "yes",
            "OutputDir": r"..\dist",
            "OutputBaseFilename": "NetOps-Setup",
            "SetupIconFile": "netops.ico",
            "UninstallDisplayIcon": r"{app}\NetOps.exe",
            "Compression": "lzma2/max",
            "SolidCompression": "yes",
            "WizardStyle": "modern",
            "ArchitecturesAllowed": "x64compatible",
            "ArchitecturesInstallIn64BitMode": "x64compatible",
            "AllowNoIcons": "yes",
            "CloseApplications": "yes",
            "RestartApplications": "no",
            "InfoAfterFile": "安装说明.txt",
        }
        for key, value in expected.items():
            self.assertEqual(values.get(key), value, f"[Setup] {key} mismatch")
        # Windows 10/11 only (no Windows 7/8 installs).
        self.assertTrue(values.get("MinVersion", "").startswith("10."), values.get("MinVersion"))
        self.assertNotIn("AppPublisherURL", values)  # leave empty (not the Npcap site)

    def test_language_prefers_chinese_with_safe_english_fallback(self):
        text = _read(ISS_PATH)
        sections = _sections(text)
        languages = _entries(sections.get("languages", []))
        files = {entry.get("messagesfile", "") for entry in languages}
        self.assertTrue(any("ChineseSimplified.isl" in f for f in files), files)
        self.assertTrue(any("Default.isl" in f for f in files), files)
        for directive in ("#if FileExists(", "#else", "#endif"):
            self.assertIn(directive, text)
        # Chinese is behind a FileExists(CompilerPath + ...) guard so a machine
        # without the optional translation still compiles (English fallback).
        self.assertIn('ChineseSimplified.isl")', text)
        self.assertIn("compiler:Languages\\ChineseSimplified.isl", text)
        self.assertIn("compiler:Default.isl", text)

    def test_payload_sources_dist_netops_and_excludes_selftest_artifacts(self):
        sections = _sections(_read(ISS_PATH))
        files = _entries(sections.get("files", []))
        payload = [entry for entry in files if entry.get("source") == r"..\dist\NetOps\*"]
        self.assertEqual(len(payload), 1, "expected exactly one dist\\NetOps payload entry")
        entry = payload[0]
        self.assertEqual(entry.get("destdir"), "{app}")
        flags = entry.get("flags", "").split()
        for flag in ("ignoreversion", "recursesubdirs", "createallsubdirs"):
            self.assertIn(flag, flags)
        excludes = {item.strip() for item in entry.get("excludes", "").split(",") if item.strip()}
        self.assertEqual(excludes, {"selftest-report.json", "selftest-trace.txt", "argv-debug.txt"})
        notes = [item for item in files if item.get("source") == "安装说明.txt"]
        self.assertEqual(len(notes), 1)
        self.assertEqual(notes[0].get("destdir"), "{app}")
        # Nothing else is bundled (in particular no Npcap installer / PyInstaller build dir).
        self.assertEqual(len(files), 2, files)

    def test_scheduled_inspection_assets_are_not_excluded_from_installer_payload(self):
        # build_dist.ps1 places the three scheduled scripts under dist\NetOps\scripts\
        # with SCHEDULING.md at the app root; the recursive payload below must carry
        # them into %LOCALAPPDATA%\Programs\NetOps (and must not add any new exclude).
        files = _entries(_sections(_read(ISS_PATH)).get("files", []))
        payload = [entry for entry in files if entry.get("source") == r"..\dist\NetOps\*"]
        self.assertEqual(len(payload), 1, "expected exactly one dist\\NetOps payload entry")
        flags = payload[0].get("flags", "").split()
        for flag in ("recursesubdirs", "createallsubdirs"):
            self.assertIn(flag, flags)
        excludes = {item.strip() for item in payload[0].get("excludes", "").split(",") if item.strip()}
        for name in (
            "netops_scheduled_check.ps1",
            "register_netops_scheduled_task.ps1",
            "unregister_netops_scheduled_task.ps1",
            "SCHEDULING.md",
        ):
            self.assertNotIn(name, excludes, "installer payload must not exclude %s" % name)

    def test_tasks_icons_and_postinstall_run(self):
        sections = _sections(_read(ISS_PATH))
        tasks = {entry.get("name"): entry for entry in _entries(sections.get("tasks", []))}
        self.assertIn("startmenuicon", tasks)
        self.assertIn("desktopicon", tasks)
        self.assertNotIn("unchecked", tasks["startmenuicon"].get("flags", "").split())
        self.assertIn("unchecked", tasks["desktopicon"].get("flags", "").split())

        icons = _entries(sections.get("icons", []))
        start_exe = [
            entry for entry in icons
            if entry.get("filename") == r"{app}\NetOps.exe" and entry.get("tasks") == "startmenuicon"
        ]
        self.assertEqual(len(start_exe), 1)
        self.assertIn("主程序", start_exe[0].get("name", ""))
        self.assertTrue(start_exe[0].get("name", "").startswith("{group}\\"))

        guides = [entry for entry in icons if entry.get("filename") == r"{app}\使用说明.txt"]
        self.assertEqual(len(guides), 1)
        self.assertEqual(guides[0].get("tasks"), "startmenuicon")

        uninstallers = [entry for entry in icons if entry.get("filename") == "{uninstallexe}"]
        self.assertEqual(len(uninstallers), 1)
        self.assertEqual(uninstallers[0].get("tasks"), "startmenuicon")

        desktop = [entry for entry in icons if entry.get("tasks") == "desktopicon"]
        self.assertEqual(len(desktop), 1)
        self.assertEqual(desktop[0].get("filename"), r"{app}\NetOps.exe")
        self.assertTrue(desktop[0].get("name", "").startswith("{userdesktop}\\"))
        self.assertIn(APP_NAME, desktop[0].get("name", ""))

        runs = _entries(sections.get("run", []))
        post = [entry for entry in runs if entry.get("filename") == r"{app}\NetOps.exe"]
        self.assertEqual(len(post), 1)
        run_flags = post[0].get("flags", "").split()
        for flag in ("postinstall", "nowait", "skipifsilent"):
            self.assertIn(flag, run_flags)
        self.assertIn("运行 NetOps", post[0].get("description", ""))

    def test_finish_page_reports_npcap_not_bundled_and_user_data_survives(self):
        text = _read(ISS_PATH)
        messages = _messages(text)
        for key in ("finishedlabel", "finishedlabelnoicons"):
            self.assertIn(key, messages, key)
            value = messages[key]
            self.assertIn("Npcap", value)
            self.assertIn(NPCAP_URL, value)
            self.assertIn("OEM", value)
            self.assertIn("不附带", value)
            self.assertIn("[name]", value)
        self.assertEqual(_setup_values(text).get("InfoAfterFile"), "安装说明.txt")
        # Default uninstall must not wipe logs / config / inventory (no [UninstallDelete] entries).
        uninstall_entries = _entries(_sections(text).get("uninstalldelete", []))
        for entry in uninstall_entries:
            joined = " ".join(entry.values()).lower()
            self.assertNotIn("logs", joined)
            self.assertNotIn("config.json", joined)
            self.assertNotIn("inventory.json", joined)
        self.assertIn(r"netops\logs", text)
        self.assertIn(r"netops\config.json", text)
        self.assertIn("保留", text)

    def test_install_notes_cover_os_signing_npcap_and_uninstall(self):
        notes = _read(INSTALL_NOTES)
        self.assertGreater(len(notes), 500)
        required = [
            "Windows 10",
            "Windows 11",
            "64 位",
            "当前用户",
            "管理员",
            "SmartScreen",
            "数字签名",
            "Npcap",
            NPCAP_URL,
            "OEM",
            "不附带",
            r"netops\logs",
            r"netops\config.json",
            "卸载",
            "保留",
            "/VERYSILENT",
            "/MERGETASKS",
        ]
        for needle in required:
            self.assertIn(needle, notes, f"安装说明.txt missing {needle!r}")

    def test_build_script_contract(self):
        text = _read(BUILD_SCRIPT)
        # ASCII-safe payload (optionally UTF-8 BOM) to avoid Windows PowerShell 5.1
        # encoding pitfalls with non-ASCII text.
        text.encode("ascii")
        for needle in [
            "param(",
            "$Iscc",
            "$ErrorActionPreference = 'Stop'",
            r"Programs\Inno Setup 6\ISCC.exe",
            r"Program Files (x86)\Inno Setup 6\ISCC.exe",
            "Get-Command",
            "ISCC.exe",
            "Split-Path -Parent $PSScriptRoot",
            "NetOps.iss",
            r"dist\NetOps\NetOps.exe",
            "run build_dist.ps1 first",
            "NetOps-Setup.exe",
            "Get-FileHash",
            "SHA256",
            "$LASTEXITCODE",
            "exit 0",
        ]:
            self.assertIn(needle, text, f"build_installer.ps1 missing {needle!r}")
        self.assertRegex(text, r"\$ErrorActionPreference\s*=\s*'Stop'")
        self.assertRegex(text, r"\[string\]\$Iscc\s*=")
        # The output must be asserted after ISCC ran and fresh output hash printed.
        self.assertRegex(text, r"\$LASTEXITCODE")
        self.assertIn("MZ", text)

    def test_build_script_has_valid_powershell_syntax(self):
        ps = _powershell()
        if not ps:
            self.skipTest("PowerShell is not available to parse build_installer.ps1")
        command = (
            "$t=$null;$e=$null;"
            "[System.Management.Automation.Language.Parser]::ParseFile($env:NETOPS_PS1,[ref]$t,[ref]$e)|Out-Null;"
            "if($e -and $e.Count){ $e | ForEach-Object { $_.Message }; exit 2 } else { exit 0 }"
        )
        env = dict(os.environ)
        env["NETOPS_PS1"] = str(BUILD_SCRIPT)
        proc = subprocess.run(
            [ps, "-NoProfile", "-NonInteractive", "-Command", command],
            capture_output=True, timeout=60, env=env,
        )
        self.assertEqual(
            proc.returncode, 0,
            "PowerShell parser errors: " + proc.stdout.decode("utf-8", "replace") + proc.stderr.decode("utf-8", "replace"),
        )

    def test_setup_icon_is_valid_multi_size_ico(self):
        self.assertTrue(ICON_PATH.is_file())
        data = ICON_PATH.read_bytes()
        self.assertGreater(len(data), 1024)
        reserved, image_type, count = struct.unpack_from("<HHH", data, 0)
        self.assertEqual((reserved, image_type), (0, 1))
        self.assertGreaterEqual(count, 4)
        self.assertLessEqual(6 + 16 * count, len(data))
        sizes = set()
        for index in range(count):
            width, height, colors, res, planes, bpp, size, offset = struct.unpack_from(
                "<BBBBHHII", data, 6 + 16 * index
            )
            self.assertEqual(res, 0, f"icon entry {index} reserved byte")
            self.assertGreater(size, 0)
            self.assertLessEqual(offset + size, len(data), f"icon entry {index} out of bounds")
            self.assertIn(bpp, (4, 8, 16, 24, 32))
            self.assertEqual(width or 256, height or 256)
            payload = data[offset:offset + size]
            is_png = payload.startswith(b"\x89PNG\r\n\x1a\n")
            is_bmp = len(payload) >= 4 and struct.unpack_from("<I", payload, 0)[0] == 40
            self.assertTrue(is_png or is_bmp, f"icon entry {index} has unknown image format")
            sizes.add(width or 256)
        self.assertTrue({16, 32, 48, 256}.issubset(sizes), sizes)


class VersionSingleSourceTests(unittest.TestCase):
    """The release version comes from netops.__version__, not hardcoded copies."""

    def test_version_info_template_uses_placeholders(self):
        text = _read(PACKAGING / "version_info.txt")
        for token in ("@VERSION@", "@VERSION4@", "@VERSION_TUPLE@"):
            self.assertIn(token, text)
        self.assertNotIn("'FileVersion', '" + __version__, text)

    def test_build_requirements_are_pinned(self):
        req = _read(ROOT / "requirements-build.txt")
        self.assertIn("-r requirements-dev.txt", req)
        self.assertIn("pyinstaller==", req.lower())
        self.assertIn("pillow==", req.lower())
        self.assertIn("Inno Setup", req)

    def test_build_scripts_read_version_from_package(self):
        build = _read(ROOT / "build_dist.ps1")
        self.assertIn("netops.__version__", build)
        self.assertIn("NetOps-v$version-win64.zip", build)
        self.assertIn("-AppVersion $version", build)
        installer = _read(BUILD_SCRIPT)
        self.assertIn("/DAppVersion=", installer)


class BuiltInstallerArtifactTests(unittest.TestCase):
    """Optional checks on dist/NetOps-Setup.exe after packaging/build_installer.ps1."""

    @unittest.skipUnless(
        SETUP_EXE.is_file(),
        "dist/NetOps-Setup.exe not built yet (run packaging/build_installer.ps1)",
    )
    def test_installer_exe_is_built_pe_artifact(self):
        size = SETUP_EXE.stat().st_size
        self.assertGreater(size, 20_000_000, "installer should embed the full dist payload")
        with SETUP_EXE.open("rb") as fh:
            dos_header = fh.read(0x40)
            self.assertEqual(dos_header[:2], b"MZ")
            pe_offset = struct.unpack_from("<I", dos_header, 0x3C)[0]
            self.assertGreater(pe_offset, 0)
            fh.seek(pe_offset)
            self.assertEqual(fh.read(4), b"PE\x00\x00")

    @unittest.skipUnless(
        SETUP_EXE.is_file(),
        "dist/NetOps-Setup.exe not built yet (run packaging/build_installer.ps1)",
    )
    def test_installer_version_info(self):
        ps = _powershell()
        if not ps:
            self.skipTest("PowerShell is not available to read VersionInfo")
        with tempfile.TemporaryDirectory() as td:
            out_json = Path(td) / "version-info.json"
            script = (
                "$ErrorActionPreference = 'Stop';"
                "$vi = (Get-Item -LiteralPath $env:NETOPS_SETUP_EXE).VersionInfo;"
                "[pscustomobject]@{FileDescription=$vi.FileDescription;ProductName=$vi.ProductName;"
                "CompanyName=$vi.CompanyName;FileVersion=$vi.FileVersion;ProductVersion=$vi.ProductVersion} | "
                "ConvertTo-Json -Compress | Set-Content -LiteralPath $env:NETOPS_VI_JSON -Encoding UTF8"
            )
            env = dict(os.environ)
            env["NETOPS_SETUP_EXE"] = str(SETUP_EXE)
            env["NETOPS_VI_JSON"] = str(out_json)
            proc = subprocess.run(
                [ps, "-NoProfile", "-NonInteractive", "-Command", script],
                capture_output=True, timeout=60, env=env,
            )
            self.assertEqual(
                proc.returncode, 0,
                proc.stderr.decode("utf-8", "replace") + proc.stdout.decode("utf-8", "replace"),
            )
            info = json.loads(out_json.read_text(encoding="utf-8-sig"))
        # Windows VersionInfo strings are space-padded to fixed-size buffers.
        info = {key: (value.strip() if isinstance(value, str) else value) for key, value in info.items()}
        self.assertEqual(info.get("CompanyName"), "NetOps")
        self.assertEqual(info.get("ProductName"), APP_NAME)
        self.assertEqual(info.get("FileDescription"), APP_NAME + " 安装程序")
        self.assertTrue(str(info.get("FileVersion", "")).startswith(__version__), info)
        self.assertTrue(str(info.get("ProductVersion", "")).startswith(__version__), info)


if __name__ == "__main__":
    unittest.main()
