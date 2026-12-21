# -*- coding: utf-8 -*-
"""Static checks for local dev code signing, hardware-skip guard and related docs."""
from __future__ import annotations

import hashlib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SIGN_DIR = ROOT / "packaging" / "dev-signing"
CERT = SIGN_DIR / "NetOps-Local-CodeSigning.cer"
README = SIGN_DIR / "README.txt"
BUILD = ROOT / "build_dist.ps1"
COVERAGE = ROOT / "scripts" / "coverage.ps1"
LIVE_TESTS = ROOT / "netops" / "tests" / "test_capture_live.py"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8-sig")


class DevCodeSigningAssetTests(unittest.TestCase):
    def test_dev_cert_and_thumbprint(self):
        self.assertTrue(CERT.is_file(), f"missing dev cert: {CERT}")
        data = CERT.read_bytes()
        self.assertGreater(len(data), 500)
        self.assertEqual(data[0], 0x30, "DER certificate expected")
        thumb = hashlib.sha1(data).hexdigest().upper()
        text = _read(README)
        self.assertIn(thumb, text, "README thumbprint must match the shipped cert")
        self.assertIn("CN=NetOps Local Code Signing", text)
        self.assertIn("self-signed", text.lower())

    def test_cert_lifecycle_scripts_exist(self):
        for name in ("install-dev-cert.ps1", "uninstall-dev-cert.ps1", "new-dev-cert.ps1"):
            path = ROOT / "scripts" / name
            self.assertTrue(path.is_file(), f"missing signing helper: {name}")
            text = _read(path)
            self.assertIn("NetOps-Local-CodeSigning.cer", text)
            self.assertIn("NetOps Local Code Signing", text)
        install = _read(ROOT / "scripts" / "install-dev-cert.ps1")
        self.assertIn("Root", install)
        self.assertIn("TrustedPublisher", install)
        self.assertIn("certutil", install)

    def test_build_auto_detects_dev_cert_and_can_force_unsigned(self):
        text = _read(BUILD)
        self.assertIn("CN=NetOps Local Code Signing", text)
        self.assertIn("dev-signing", text)
        self.assertIn("[switch]$NoSign", text)
        self.assertIn("[switch]$IncludeDevSigning", text)
        self.assertIn("usingDevCert", text)
        self.assertIn("includeDevSigning", text)
        self.assertIn("NetOps-Local-CodeSigning.cer", text)
        self.assertIn("Invoke-Sign @(\"$root\\dist\\NetOps\\NetOps.exe\", \"$root\\dist\\NetOps\\NetOpsCLI.exe\")", text)

    def test_dev_signing_documented_in_user_notes(self):
        usage = _read(ROOT / "packaging" / "使用说明.txt")
        self.assertIn("数字签名说明", usage)
        self.assertIn("NetOps Local Code Signing", usage)
        self.assertIn("install-dev-cert.ps1", usage)
        guide = _read(ROOT / "packaging" / "安装说明.txt")
        self.assertIn("数字签名", guide)
        self.assertIn("NetOps Local Code Signing", guide)


class HardwareIsolationTests(unittest.TestCase):
    def test_live_tests_use_isolated_subprocesses(self):
        text = _read(LIVE_TESTS)
        self.assertIn("NETOPS_SKIP_LIVE_HW", text)
        self.assertIn("subprocess.run(", text)
        self.assertIn("DEVNULL", text)
        self.assertIn("timeout=", text)
        self.assertGreaterEqual(text.count("@unittest.skipIf(SKIP_LIVE_HW"), 3)

    def test_coverage_no_longer_skips_hardware_tests(self):
        text = _read(COVERAGE)
        self.assertNotIn("NETOPS_SKIP_LIVE_HW = '1'", text)
        self.assertIn("coverage', 'run', '-m', 'unittest'", text)


if __name__ == "__main__":
    unittest.main()