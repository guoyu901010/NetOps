# -*- coding: utf-8 -*-
"""Tests for netops.update: GitHub check, download + sha256 verification, CLI."""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

from netops import __version__, cli
from netops import update as upd

GITHUB = "https://api.github.com/repos/guoyu901010/NetOps/releases?per_page=20"
SETUP_NAME = "NetOps-Setup.exe"
SETUP_URL = "https://example.test/dl/NetOps-Setup.exe"
SETUP_DATA = b"MZ-fake-inno-setup-payload"
SETUP_SHA = hashlib.sha256(SETUP_DATA).hexdigest()


class _FakeResponse:
    """Minimal urlopen() response: .read(), .close() and context-manager support."""

    def __init__(self, body):
        self._body = body.encode("utf-8") if isinstance(body, str) else body
        self.closed = False

    def read(self, *args, **kwargs):
        return self._body

    def close(self):
        self.closed = True

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


def _make_urlopen(routes):
    """Return (fake_urlopen, calls) routing full URLs to bytes/Exceptions/callables."""
    calls = []

    def fake(request, timeout=None):
        url = getattr(request, "full_url", str(request))
        calls.append({"url": url, "timeout": timeout, "request": request})
        handler = routes.get(url)
        if handler is None:
            raise urllib.error.URLError("unexpected url: " + url)
        if isinstance(handler, BaseException):
            raise handler
        if callable(handler):
            return handler()
        return _FakeResponse(handler)

    return fake, calls


def _asset(name, *, url=None, size=3, digest=None):
    item = {"name": name, "size": size,
            "browser_download_url": url or ("https://example.test/" + name)}
    if digest is not None:
        item["digest"] = digest
    return item


def _release(tag, *, draft=False, prerelease=False, assets=None, html_url=None):
    return {
        "tag_name": tag,
        "draft": draft,
        "prerelease": prerelease,
        "html_url": html_url or ("https://github.com/guoyu901010/NetOps/releases/tag/" + tag),
        "published_at": "2026-12-20T10:00:00Z",
        "body": "x" * 5000,
        "id": 123,
        "assets": assets if assets is not None else [],
    }


def _releases_json(*releases):
    return json.dumps(list(releases), ensure_ascii=False).encode("utf-8")


class CheckUpdateTests(unittest.TestCase):
    def test_newer_release_available_and_summary_trimmed(self):
        payload = _releases_json(
            _release("v0.2.1"),
            _release("v0.9.0", draft=True),
            _release("v0.3.0", assets=[
                _asset("SHA256SUMS.txt", digest="sha256:" + "a" * 64),
                _asset("NetOps-v0.3.0-win64.zip", digest="sha256:" + "b" * 64),
            ]),
            _release("nightly"),
            _release("v0.2.5", prerelease=True),
        )
        fake, calls = _make_urlopen({GITHUB: payload})
        with mock.patch("urllib.request.urlopen", side_effect=fake):
            res = upd.check_update(current="0.2.1", timeout=3)
        self.assertEqual(res["current"], "0.2.1")
        self.assertEqual(res["latest"], "0.3.0")
        self.assertIs(res["update_available"], True)
        release = res["release"]
        self.assertEqual(release["tag_name"], "v0.3.0")
        self.assertEqual(release["html_url"],
                         "https://github.com/guoyu901010/NetOps/releases/tag/v0.3.0")
        self.assertIs(release["prerelease"], False)
        self.assertEqual(release["published_at"], "2026-12-20T10:00:00Z")
        self.assertNotIn("body", release)
        self.assertNotIn("id", release)
        self.assertEqual([a["name"] for a in release["assets"]],
                         ["SHA256SUMS.txt", "NetOps-v0.3.0-win64.zip"])
        self.assertEqual(set(release["assets"][1]),
                         {"name", "size", "digest", "browser_download_url"})
        self.assertEqual(release["assets"][1]["digest"], "sha256:" + "b" * 64)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["url"], GITHUB)
        self.assertEqual(calls[0]["timeout"], 3.0)
        request = calls[0]["request"]
        self.assertEqual(request.get_method(), "GET")
        self.assertEqual(request.get_header("Accept"), "application/vnd.github+json")
        self.assertIn("NetOps/", request.get_header("User-agent") or "")

    def test_current_defaults_to_package_version_and_equal_latest_means_no_update(self):
        fake, calls = _make_urlopen({GITHUB: _releases_json(_release("v" + __version__))})
        with mock.patch("urllib.request.urlopen", side_effect=fake):
            res = upd.check_update()
        self.assertEqual(res["current"], __version__)
        self.assertEqual(res["latest"], __version__)
        self.assertIs(res["update_available"], False)
        self.assertEqual(res["release"]["tag_name"], "v" + __version__)
        self.assertEqual(calls[0]["timeout"], 10.0)

    def test_older_latest_means_no_update(self):
        fake, _ = _make_urlopen({GITHUB: _releases_json(_release("v0.9.9"))})
        with mock.patch("urllib.request.urlopen", side_effect=fake):
            res = upd.check_update(current="1.0.0", timeout=1)
        self.assertIs(res["update_available"], False)
        self.assertEqual(res["latest"], "0.9.9")

    def test_version_comparison_is_numeric_not_lexicographic(self):
        fake, _ = _make_urlopen({GITHUB: _releases_json(_release("v0.10.0"))})
        with mock.patch("urllib.request.urlopen", side_effect=fake):
            newer = upd.check_update(current="0.9.9", timeout=1)
        self.assertIs(newer["update_available"], True)
        self.assertEqual(newer["latest"], "0.10.0")
        fake, _ = _make_urlopen({GITHUB: _releases_json(_release("v0.9.9"))})
        with mock.patch("urllib.request.urlopen", side_effect=fake):
            older = upd.check_update(current="0.10.0", timeout=1)
        self.assertIs(older["update_available"], False)

    def test_draft_release_is_filtered_and_invalid_tags_ignored(self):
        payload = _releases_json(
            _release("v9.9.9", draft=True),
            _release("release-latest"),
            _release("v0.2.1"),
        )
        fake, _ = _make_urlopen({GITHUB: payload})
        with mock.patch("urllib.request.urlopen", side_effect=fake):
            res = upd.check_update(current="0.2.0", timeout=1)
        self.assertEqual(res["latest"], "0.2.1")
        self.assertIs(res["update_available"], True)
        self.assertEqual(res["release"]["tag_name"], "v0.2.1")

    def test_prerelease_flag_is_reported(self):
        fake, _ = _make_urlopen({GITHUB: _releases_json(_release("v0.4.0", prerelease=True))})
        with mock.patch("urllib.request.urlopen", side_effect=fake):
            res = upd.check_update(current="0.2.1", timeout=1)
        self.assertEqual(res["latest"], "0.4.0")
        self.assertIs(res["release"]["prerelease"], True)

    def test_no_usable_release_returns_empty_result(self):
        for payload in (_releases_json(), _releases_json(_release("v1.0.0", draft=True))):
            with self.subTest(payload=payload):
                fake, _ = _make_urlopen({GITHUB: payload})
                with mock.patch("urllib.request.urlopen", side_effect=fake):
                    res = upd.check_update(current="0.2.1", timeout=1)
                self.assertEqual(res, {"current": "0.2.1", "latest": None,
                                       "update_available": False, "release": None})

    def test_network_errors_are_wrapped_as_update_error(self):
        fake, _ = _make_urlopen({GITHUB: urllib.error.URLError("dns boom")})
        with mock.patch("urllib.request.urlopen", side_effect=fake):
            with self.assertRaises(upd.UpdateError) as cm:
                upd.check_update(current="0.2.1", timeout=1)
        self.assertIn("网络请求失败", str(cm.exception))
        self.assertIsInstance(cm.exception, RuntimeError)
        http_err = urllib.error.HTTPError(GITHUB, 503, "Service Unavailable", {}, None)
        fake, _ = _make_urlopen({GITHUB: http_err})
        with mock.patch("urllib.request.urlopen", side_effect=fake):
            with self.assertRaises(upd.UpdateError) as cm:
                upd.check_update(current="0.2.1", timeout=1)
        self.assertIn("HTTP 503", str(cm.exception))
        self.assertIn("网络请求失败", str(cm.exception))

    def test_malformed_json_and_non_list_payload_raise_update_error(self):
        fake, _ = _make_urlopen({GITHUB: b"not-json{"})
        with mock.patch("urllib.request.urlopen", side_effect=fake):
            with self.assertRaises(upd.UpdateError) as cm:
                upd.check_update(current="0.2.1", timeout=1)
        self.assertIn("JSON", str(cm.exception))
        fake, _ = _make_urlopen({GITHUB: json.dumps({"message": "API rate limit exceeded"}).encode()})
        with mock.patch("urllib.request.urlopen", side_effect=fake):
            with self.assertRaises(upd.UpdateError) as cm:
                upd.check_update(current="0.2.1", timeout=1)
        self.assertIn("格式异常", str(cm.exception))
        self.assertIn("rate limit", str(cm.exception))

    def test_invalid_timeout_and_current_are_rejected_before_network(self):
        must_not_call = mock.Mock(side_effect=AssertionError("urlopen must not be called"))
        for bad in (0, -1, -0.5, "abc", float("nan"), float("inf")):
            with self.subTest(bad=bad):
                with mock.patch("urllib.request.urlopen", must_not_call):
                    with self.assertRaises(ValueError) as cm:
                        upd.check_update(current="0.2.1", timeout=bad)
                self.assertIn("timeout", str(cm.exception))
        with mock.patch("urllib.request.urlopen", must_not_call):
            with self.assertRaises(ValueError) as cm:
                upd.check_update(current="not-a-version", timeout=1)
        self.assertIn("current", str(cm.exception))
        must_not_call.assert_not_called()


class DownloadUpdateTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.base = Path(td.name)
        self.dest = self.base / "downloads"
        self.data = b"PK\x03\x04-fake-zip-payload"
        self.digest = hashlib.sha256(self.data).hexdigest()
        self.zip_name = "NetOps-v0.3.0-win64.zip"
        self.zip_url = "https://example.test/dl/" + self.zip_name
        self.sums_url = "https://example.test/dl/SHA256SUMS.txt"

    def _sums_release(self, sums_text):
        assets = [
            _asset("SHA256SUMS.txt", url=self.sums_url),
            _asset(self.zip_name, url=self.zip_url),
            _asset("NetOps-Setup.exe", url="https://example.test/dl/NetOps-Setup.exe"),
        ]
        release = _release("v0.3.0", assets=assets)
        routes = {self.sums_url: sums_text, self.zip_url: self.data}
        return release, routes

    def test_download_defaults_to_zip_and_verifies_via_sums_file(self):
        sums = ("\ufeff" + "0" * 64 + "  something-else.zip\r\n"
                + self.digest + "  " + self.zip_name + "\n")
        release, routes = self._sums_release(sums)
        fake, calls = _make_urlopen(routes)
        with mock.patch("urllib.request.urlopen", side_effect=fake):
            res = upd.download_update(release, self.dest, timeout=7)
        target = self.dest / self.zip_name
        self.assertEqual(res["path"], str(target))
        self.assertEqual(res["sha256"], self.digest)
        self.assertEqual(res["size"], len(self.data))
        self.assertEqual(target.read_bytes(), self.data)
        self.assertEqual([p.name for p in self.dest.iterdir()], [self.zip_name])
        self.assertEqual([c["url"] for c in calls], [self.sums_url, self.zip_url])
        self.assertTrue(all(c["timeout"] == 7.0 for c in calls))
        self.assertNotIn("NetOps-Setup.exe", [p.name for p in self.dest.iterdir()])

    def test_download_uses_asset_digest_and_skips_sums_fetch(self):
        assets = [
            _asset("SHA256SUMS.txt", url=self.sums_url),
            _asset(self.zip_name, url=self.zip_url, digest="sha256:" + self.digest),
        ]
        release = _release("v0.3.0", assets=assets)
        fake, calls = _make_urlopen({self.zip_url: self.data})
        with mock.patch("urllib.request.urlopen", side_effect=fake):
            res = upd.download_update(release, self.dest)
        self.assertEqual(res["sha256"], self.digest)
        self.assertEqual([c["url"] for c in calls], [self.zip_url])
        self.assertEqual(calls[0]["timeout"], 30.0)
        self.assertEqual((self.dest / self.zip_name).read_bytes(), self.data)

    def test_download_sha256_mismatch_deletes_file_and_raises(self):
        wrong = "0" * 64
        release, routes = self._sums_release(wrong + "  " + self.zip_name + "\n")
        fake, _ = _make_urlopen(routes)
        with mock.patch("urllib.request.urlopen", side_effect=fake):
            with self.assertRaises(upd.UpdateError) as cm:
                upd.download_update(release, self.dest, timeout=2)
        self.assertIn("sha256 校验失败", str(cm.exception))
        self.assertEqual(list(self.dest.iterdir()), [])
        self.assertFalse((self.dest / self.zip_name).exists())
        # Same for a wrong asset.digest (no SHA256SUMS.txt fetch needed).
        assets = [_asset(self.zip_name, url=self.zip_url, digest="sha256:" + wrong)]
        release = _release("v0.3.0", assets=assets)
        fake, _ = _make_urlopen({self.zip_url: self.data})
        with mock.patch("urllib.request.urlopen", side_effect=fake):
            with self.assertRaises(upd.UpdateError):
                upd.download_update(release, self.dest, timeout=2)
        self.assertEqual(list(self.dest.iterdir()), [])

    def test_asset_name_selection_and_path_basename_safety(self):
        exe = b"MZ-installer-bytes"
        exe_digest = hashlib.sha256(exe).hexdigest()
        release = _release("v0.3.0", assets=[
            _asset(self.zip_name, url=self.zip_url, digest="sha256:" + self.digest),
            _asset("NetOps-Setup.exe", url="https://example.test/dl/NetOps-Setup.exe",
                   digest="sha256:" + exe_digest),
        ])
        fake, calls = _make_urlopen({"https://example.test/dl/NetOps-Setup.exe": exe})
        with mock.patch("urllib.request.urlopen", side_effect=fake):
            res = upd.download_update(release, self.dest,
                                      asset_name="../../evil/NetOps-Setup.exe")
        self.assertEqual(Path(res["path"]), self.dest / "NetOps-Setup.exe")
        self.assertEqual(Path(res["path"]).read_bytes(), exe)
        self.assertEqual([c["url"] for c in calls], ["https://example.test/dl/NetOps-Setup.exe"])
        # A traversal-looking asset name from the release is reduced to its basename.
        sneaky = b"sneaky-zip"
        sneaky_digest = hashlib.sha256(sneaky).hexdigest()
        bad_release = _release("v0.3.0", assets=[
            _asset("../../escape.zip", url="https://example.test/dl/escape.zip",
                   digest="sha256:" + sneaky_digest),
        ])
        fake, _ = _make_urlopen({"https://example.test/dl/escape.zip": sneaky})
        with mock.patch("urllib.request.urlopen", side_effect=fake):
            res = upd.download_update(bad_release, self.dest)
        self.assertEqual(Path(res["path"]), self.dest / "escape.zip")
        self.assertTrue((self.dest / "escape.zip").is_file())
        self.assertFalse((self.base / "escape.zip").exists())
        self.assertFalse((self.base.parent / "escape.zip").exists())

    def test_missing_asset_or_no_zip_raises(self):
        release = _release("v0.3.0", assets=[
            _asset("SHA256SUMS.txt", url=self.sums_url),
            _asset("NetOps-Setup.exe", url="https://example.test/setup.exe"),
        ])
        must_not_call = mock.Mock(side_effect=AssertionError("urlopen must not be called"))
        with mock.patch("urllib.request.urlopen", must_not_call):
            with self.assertRaises(upd.UpdateError) as cm:
                upd.download_update(release, self.dest)
            self.assertIn(".zip", str(cm.exception))
            with self.assertRaises(upd.UpdateError) as cm:
                upd.download_update(release, self.dest, asset_name="nope.zip")
            self.assertIn("nope.zip", str(cm.exception))
        must_not_call.assert_not_called()

    def test_missing_checksum_source_or_missing_sums_entry_raises(self):
        release = _release("v0.3.0", assets=[
            _asset(self.zip_name, url=self.zip_url),
        ])
        must_not_call = mock.Mock(side_effect=AssertionError("urlopen must not be called"))
        with mock.patch("urllib.request.urlopen", must_not_call):
            with self.assertRaises(upd.UpdateError) as cm:
                upd.download_update(release, self.dest)
        self.assertIn("SHA256SUMS.txt", str(cm.exception))
        must_not_call.assert_not_called()
        release, routes = self._sums_release(self.digest + "  other.zip\n")
        fake, _ = _make_urlopen(routes)
        with mock.patch("urllib.request.urlopen", side_effect=fake):
            with self.assertRaises(upd.UpdateError) as cm:
                upd.download_update(release, self.dest)
        self.assertIn("没有 " + self.zip_name, str(cm.exception))
        self.assertFalse(self.dest.exists())

    def test_network_error_during_download_cleans_up(self):
        sums = self.digest + "  " + self.zip_name + "\n"
        release, routes = self._sums_release(sums)
        routes[self.zip_url] = urllib.error.URLError("reset by peer")
        fake, _ = _make_urlopen(routes)
        with mock.patch("urllib.request.urlopen", side_effect=fake):
            with self.assertRaises(upd.UpdateError) as cm:
                upd.download_update(release, self.dest, timeout=2)
        self.assertIn("网络请求失败", str(cm.exception))
        self.assertEqual(list(self.dest.iterdir()), [])

    def test_non_http_download_url_and_bad_timeout_are_rejected(self):
        release = _release("v0.3.0", assets=[
            _asset(self.zip_name, url="file:///C:/Windows/win.ini", digest="sha256:" + self.digest),
        ])
        fake, calls = _make_urlopen({})
        with mock.patch("urllib.request.urlopen", side_effect=fake):
            with self.assertRaises(upd.UpdateError) as cm:
                upd.download_update(release, self.dest)
            self.assertIn("下载地址", str(cm.exception))
            for bad in (0, -1, float("nan")):
                with self.assertRaises(ValueError):
                    upd.download_update(release, self.dest, timeout=bad)
        self.assertEqual(calls, [])

    def test_download_update_rejects_non_dict_release(self):
        with self.assertRaises(upd.UpdateError):
            upd.download_update("nope", self.dest)  # type: ignore[arg-type]


class UpdateCliTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name)

    def _run(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(list(argv))
        return rc, out.getvalue(), err.getvalue()

    def _sample_info(self, *, available=True):
        return {
            "current": "0.2.1",
            "latest": "0.3.0",
            "update_available": available,
            "release": {
                "tag_name": "v0.3.0",
                "html_url": "https://github.com/guoyu901010/NetOps/releases/tag/v0.3.0",
                "prerelease": False,
                "published_at": "2026-12-20T10:00:00Z",
                "assets": [],
            },
        }

    def test_parser_defaults_to_check_and_accepts_flags(self):
        parser = cli.build_parser()
        self.assertIs(parser.parse_args(["update"]).check, True)
        args = parser.parse_args(["update", "--download", "D", "--json", "--timeout", "2.5"])
        self.assertEqual(args.download, "D")
        self.assertIs(args.json, True)
        self.assertEqual(args.timeout, 2.5)

    def test_update_check_json_with_mocked_check(self):
        sample = self._sample_info()
        with mock.patch("netops.update.check_update", return_value=sample) as mocked:
            rc, out, err = self._run("update", "--check", "--json")
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out), sample)
        mocked.assert_called_once_with(timeout=None)

    def test_update_no_args_checks_and_prints_human_summary(self):
        sample = self._sample_info()
        with mock.patch("netops.update.check_update", return_value=sample) as mocked:
            rc, out, err = self._run("update")
        self.assertEqual(rc, 0, err)
        self.assertIn("当前版本", out)
        self.assertIn("0.2.1", out)
        self.assertIn("最新版本", out)
        self.assertIn("0.3.0", out)
        self.assertIn("有更新可用", out)
        self.assertIn(sample["release"]["html_url"], out)
        mocked.assert_called_once_with(timeout=None)

    def test_update_check_timeout_is_forwarded(self):
        with mock.patch("netops.update.check_update", return_value=self._sample_info()) as mocked:
            rc, out, err = self._run("update", "--check", "--timeout", "2.5", "--json")
        self.assertEqual(rc, 0, err)
        mocked.assert_called_once_with(timeout=2.5)

    def test_update_download_json_and_human_output(self):
        sample = self._sample_info()
        downloaded = {"path": str(self.tmp / "NetOps-v0.3.0-win64.zip"),
                      "sha256": "a" * 64, "size": 123}
        with mock.patch("netops.update.check_update", return_value=sample), \
                mock.patch("netops.update.download_update", return_value=downloaded) as dl:
            rc, out, err = self._run("update", "--download", str(self.tmp), "--json",
                                     "--timeout", "4")
        self.assertEqual(rc, 0, err)
        payload = json.loads(out)
        self.assertEqual(payload["path"], downloaded["path"])
        self.assertEqual(payload["sha256"], downloaded["sha256"])
        self.assertEqual(payload["size"], 123)
        self.assertEqual(payload["download"], downloaded)
        self.assertEqual(payload["latest"], "0.3.0")
        self.assertEqual(dl.call_args[0][0], sample["release"])
        self.assertEqual(str(dl.call_args[0][1]), str(self.tmp))
        self.assertEqual(dl.call_args[1], {"timeout": 4.0})
        with mock.patch("netops.update.check_update", return_value=sample), \
                mock.patch("netops.update.download_update", return_value=downloaded):
            rc, out, err = self._run("update", "--download", str(self.tmp))
        self.assertEqual(rc, 0, err)
        self.assertIn(downloaded["path"], out)
        self.assertIn(downloaded["sha256"], out)

    def test_update_download_without_release_errors(self):
        sample = self._sample_info(available=False)
        sample["latest"] = None
        sample["release"] = None
        with mock.patch("netops.update.check_update", return_value=sample), \
                mock.patch("netops.update.download_update") as dl:
            rc, out, err = self._run("update", "--download", str(self.tmp))
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        self.assertIn("error:", err)
        self.assertIn("Release", err)
        self.assertNotIn("Traceback", err)
        dl.assert_not_called()

    def test_update_failure_prints_error_without_traceback(self):
        with mock.patch("netops.update.check_update",
                        side_effect=upd.UpdateError("网络请求失败：dns boom")):
            rc, out, err = self._run("update")
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        self.assertTrue(err.startswith("error:"))
        self.assertIn("网络请求失败", err)
        self.assertNotIn("Traceback", err)

    def test_update_invalid_timeout_returns_one_without_network(self):
        with mock.patch("urllib.request.urlopen",
                        side_effect=AssertionError("urlopen must not be called")):
            for bad in ("0", "-1", "nan"):
                with self.subTest(bad=bad):
                    rc, out, err = self._run("update", "--check", "--timeout", bad)
                    self.assertEqual(rc, 1)
                    self.assertEqual(out, "")
                    self.assertIn("error:", err)
                    self.assertIn("timeout", err)
                    self.assertNotIn("Traceback", err)

    def test_format_update_text_handles_missing_release(self):
        text = upd.format_update_text({"current": "0.2.1", "latest": None,
                                       "update_available": False, "release": None})
        self.assertIn("当前版本: 0.2.1", text)
        self.assertIn("最新版本: 未知", text)
        self.assertIn("更新状态: 无更新可用", text)
        self.assertIn("Release: （无）", text)


class PrepareInstallerTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name)
        self.dest = self.tmp / "setup"
        self.zip_url = "https://example.test/dl/NetOps-v0.4.0-win64.zip"
        self.sums_url = "https://example.test/dl/SHA256SUMS.txt"
        self.zip_digest = "1" * 64

    def _install_release(self, setup_digest="sha256:" + SETUP_SHA, *,
                         include_setup=True, setup_name=SETUP_NAME):
        assets = [
            _asset("NetOps-v0.4.0-win64.zip", url=self.zip_url,
                   digest="sha256:" + self.zip_digest),
            _asset("NetOpsCLI.exe", url="https://example.test/dl/NetOpsCLI.exe",
                   digest="sha256:" + "2" * 64),
            _asset("SHA256SUMS.txt", url=self.sums_url),
        ]
        if include_setup:
            setup = _asset(setup_name, url=SETUP_URL)
            if setup_digest is not None:
                setup["digest"] = setup_digest
            assets.append(setup)
        return _release("v0.4.0", assets=assets)

    def _cleanup_installer(self, path):
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
        for directory in (path.parent, path.parent.parent):
            try:
                directory.rmdir()
            except OSError:
                pass

    def test_prepare_selects_setup_asset_and_verifies_via_asset_digest(self):
        release = self._install_release()
        fake, calls = _make_urlopen({SETUP_URL: SETUP_DATA, self.zip_url: b"zip-bytes"})
        with mock.patch("urllib.request.urlopen", side_effect=fake):
            res = upd.prepare_installer(release, self.dest, timeout=7)
        target = self.dest / SETUP_NAME
        self.assertEqual(res, {
            "path": str(target),
            "sha256": SETUP_SHA,
            "size": len(SETUP_DATA),
            "name": SETUP_NAME,
        })
        self.assertEqual(target.read_bytes(), SETUP_DATA)
        self.assertEqual([p.name for p in self.dest.iterdir()], [SETUP_NAME])
        self.assertEqual([c["url"] for c in calls], [SETUP_URL])
        self.assertEqual(calls[0]["timeout"], 7.0)

    def test_prepare_verifies_via_sha256sums_when_asset_has_no_digest(self):
        sums = ("0" * 64 + "  NetOps-v0.4.0-win64.zip\r\n"
                + SETUP_SHA + "  " + SETUP_NAME + "\n")
        release = self._install_release(setup_digest=None)
        fake, calls = _make_urlopen({self.sums_url: sums, SETUP_URL: SETUP_DATA})
        with mock.patch("urllib.request.urlopen", side_effect=fake):
            res = upd.prepare_installer(release, self.dest)
        self.assertEqual(res["path"], str(self.dest / SETUP_NAME))
        self.assertEqual(res["sha256"], SETUP_SHA)
        self.assertEqual(res["size"], len(SETUP_DATA))
        self.assertEqual(res["name"], SETUP_NAME)
        self.assertEqual((self.dest / SETUP_NAME).read_bytes(), SETUP_DATA)
        self.assertEqual([c["url"] for c in calls], [self.sums_url, SETUP_URL])
        self.assertTrue(all(c["timeout"] == 30.0 for c in calls))

    def test_prepare_missing_setup_asset_raises_without_network(self):
        releases = [
            self._install_release(include_setup=False),
            _release("v0.4.0", assets=[
                _asset("NetOps-Setup.zip", url="https://example.test/NetOps-Setup.zip"),
                _asset("NetOps-Setup.msi", url="https://example.test/NetOps-Setup.msi"),
                _asset("Setup.txt", url="https://example.test/Setup.txt"),
            ]),
            _release("v0.4.0", assets=[]),
        ]
        must_not_call = mock.Mock(side_effect=AssertionError("urlopen must not be called"))
        for release in releases:
            with self.subTest(assets=[a["name"] for a in release["assets"]]):
                with mock.patch("urllib.request.urlopen", must_not_call):
                    with self.assertRaises(upd.UpdateError) as cm:
                        upd.prepare_installer(release, self.dest)
                msg = str(cm.exception)
                self.assertIn("Setup", msg)
                self.assertIn("安装器", msg)
                self.assertIn("NetOps-Setup.exe", msg)
                self.assertFalse(self.dest.exists())
        must_not_call.assert_not_called()

    def test_prepare_prefers_netops_setup_and_matches_case_insensitively(self):
        other_data = b"MZ-other-installer"
        other_url = "https://example.test/dl/Other-Setup.exe"
        release = _release("v0.4.0", assets=[
            _asset("Other-Setup.exe", url=other_url,
                   digest="sha256:" + hashlib.sha256(other_data).hexdigest()),
            _asset(SETUP_NAME, url=SETUP_URL, digest="sha256:" + SETUP_SHA),
        ])
        fake, calls = _make_urlopen({SETUP_URL: SETUP_DATA})
        with mock.patch("urllib.request.urlopen", side_effect=fake):
            res = upd.prepare_installer(release, self.dest)
        self.assertEqual(res["name"], SETUP_NAME)
        self.assertEqual([c["url"] for c in calls], [SETUP_URL])
        self.assertEqual((self.dest / SETUP_NAME).read_bytes(), SETUP_DATA)

        lower_release = self._install_release(setup_name="netops-setup.EXE")
        lower_dest = self.tmp / "lower"
        fake, calls = _make_urlopen({SETUP_URL: SETUP_DATA})
        with mock.patch("urllib.request.urlopen", side_effect=fake):
            lower = upd.prepare_installer(lower_release, lower_dest)
        self.assertEqual(lower["name"], "netops-setup.EXE")
        self.assertEqual(Path(lower["path"]), lower_dest / "netops-setup.EXE")
        self.assertEqual(Path(lower["path"]).read_bytes(), SETUP_DATA)

    def test_prepare_default_dest_is_unique_under_temp_netops_update(self):
        release = self._install_release()
        fake, _ = _make_urlopen({SETUP_URL: SETUP_DATA})
        with mock.patch("urllib.request.urlopen", side_effect=fake):
            first = upd.prepare_installer(release)
            second = upd.prepare_installer(release)
        p1, p2 = Path(first["path"]), Path(second["path"])
        self.addCleanup(self._cleanup_installer, p1)
        self.addCleanup(self._cleanup_installer, p2)
        for path, res in ((p1, first), (p2, second)):
            self.assertEqual(path.name, SETUP_NAME)
            self.assertEqual(res["name"], SETUP_NAME)
            self.assertEqual(res["sha256"], SETUP_SHA)
            self.assertTrue(path.is_file())
            self.assertEqual(path.read_bytes(), SETUP_DATA)
            self.assertEqual(path.parent.parent.name, upd.TEMP_UPDATE_DIR_NAME)
            self.assertEqual(path.parent.parent.parent, Path(tempfile.gettempdir()))
        self.assertNotEqual(p1.parent, p2.parent, "each default download uses its own run directory")

    def test_prepare_checksum_mismatch_removes_setup_and_raises(self):
        release = self._install_release(setup_digest="sha256:" + "0" * 64)
        fake, calls = _make_urlopen({SETUP_URL: SETUP_DATA})
        with mock.patch("urllib.request.urlopen", side_effect=fake):
            with self.assertRaises(upd.UpdateError) as cm:
                upd.prepare_installer(release, self.dest)
        self.assertIn("sha256 校验失败", str(cm.exception))
        self.assertFalse((self.dest / SETUP_NAME).exists())
        self.assertEqual(list(self.dest.iterdir()), [])
        self.assertEqual([c["url"] for c in calls], [SETUP_URL])

    def test_prepare_network_error_cleans_up_unique_temp_run_dir(self):
        release = self._install_release()
        base = Path(tempfile.gettempdir()) / upd.TEMP_UPDATE_DIR_NAME
        before = set(base.glob("run-*")) if base.exists() else set()
        fake, _ = _make_urlopen({SETUP_URL: urllib.error.URLError("offline")})
        with mock.patch("urllib.request.urlopen", side_effect=fake):
            with self.assertRaises(upd.UpdateError) as cm:
                upd.prepare_installer(release)
        self.assertIn("网络请求失败", str(cm.exception))
        after = set(base.glob("run-*")) if base.exists() else set()
        self.assertEqual(before, after)
        self.assertFalse(any(p.name == SETUP_NAME for p in after))

    def test_prepare_rejects_invalid_release_and_timeout_before_network(self):
        must_not_call = mock.Mock(side_effect=AssertionError("urlopen must not be called"))
        good = self._install_release()
        with mock.patch("urllib.request.urlopen", must_not_call):
            with self.assertRaises(upd.UpdateError):
                upd.prepare_installer("nope", self.dest)  # type: ignore[arg-type]
            for bad in (0, -1, float("nan"), float("inf")):
                with self.subTest(bad=bad):
                    with self.assertRaises(ValueError):
                        upd.prepare_installer(good, self.dest, timeout=bad)
        must_not_call.assert_not_called()
        self.assertFalse(self.dest.exists())

    def test_prepare_accepts_full_check_update_result(self):
        release = self._install_release()
        wrapped = {"current": "0.3.0", "latest": "0.4.0", "update_available": True,
                   "release": release}
        fake, calls = _make_urlopen({SETUP_URL: SETUP_DATA})
        with mock.patch("urllib.request.urlopen", side_effect=fake):
            res = upd.prepare_installer(wrapped, self.dest)
        self.assertEqual(res["path"], str(self.dest / SETUP_NAME))
        self.assertEqual(res["sha256"], SETUP_SHA)
        self.assertEqual([c["url"] for c in calls], [SETUP_URL])


class LaunchInstallerTests(unittest.TestCase):
    def test_non_silent_popen_receives_argv_list_and_returns_pid(self):
        path = r"C:\Temp\NetOps Update\NetOps-Setup.exe"
        with mock.patch("netops.update.subprocess.Popen") as popen:
            popen.return_value.pid = 4321
            pid = upd.launch_installer(path)
        self.assertEqual(pid, 4321)
        popen.assert_called_once_with([path], shell=False)

    def test_silent_popen_appends_inno_flags(self):
        path = r"C:\Temp\NetOps Update\NetOps-Setup.exe"
        with mock.patch("netops.update.subprocess.Popen") as popen:
            popen.return_value.pid = 987
            pid = upd.launch_installer(path, silent=True)
        self.assertEqual(pid, 987)
        expected = [path, "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"]
        popen.assert_called_once_with(expected, shell=False)
        self.assertIs(popen.call_args.kwargs.get("shell"), False)
        self.assertIsInstance(popen.call_args[0][0], list)

    def test_pathlike_and_shell_metacharacters_are_passed_literally(self):
        path = Path(r"C:\Temp\a & b; calc\NetOps-Setup.exe")
        with mock.patch("netops.update.subprocess.Popen") as popen:
            popen.return_value.pid = 55
            pid = upd.launch_installer(path, silent=True)
        self.assertEqual(pid, 55)
        command = popen.call_args[0][0]
        self.assertEqual(command, [str(path), "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"])
        self.assertIs(popen.call_args.kwargs.get("shell"), False)

    def test_popen_oserror_is_wrapped_and_bad_paths_rejected(self):
        path = r"C:\Temp\NetOps-Setup.exe"
        with mock.patch("netops.update.subprocess.Popen",
                        side_effect=OSError("access denied")):
            with self.assertRaises(upd.UpdateError) as cm:
                upd.launch_installer(path)
        self.assertIn("启动安装器失败", str(cm.exception))
        self.assertIn(path, str(cm.exception))
        with mock.patch("netops.update.subprocess.Popen") as popen:
            for bad in ("", "   ", None, "bad\x00path"):
                with self.subTest(bad=bad):
                    with self.assertRaises(upd.UpdateError):
                        upd.launch_installer(bad)  # type: ignore[arg-type]
        popen.assert_not_called()


class InstallUpdateTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name)
        self.dest = self.tmp / "installer"

    def _release(self, *, setup_digest="sha256:" + SETUP_SHA, include_setup=True):
        assets = [
            _asset("NetOps-v0.4.0-win64.zip", url="https://example.test/dl/NetOps-v0.4.0-win64.zip",
                   digest="sha256:" + "3" * 64),
            _asset("SHA256SUMS.txt", url="https://example.test/dl/SHA256SUMS.txt"),
        ]
        if include_setup:
            setup = _asset(SETUP_NAME, url=SETUP_URL)
            if setup_digest is not None:
                setup["digest"] = setup_digest
            assets.append(setup)
        return _release("v0.4.0", assets=assets)

    def test_install_update_downloads_verifies_and_launches_silently(self):
        release = self._release()
        fake, calls = _make_urlopen({SETUP_URL: SETUP_DATA})
        with mock.patch("urllib.request.urlopen", side_effect=fake), \
                mock.patch("netops.update.subprocess.Popen") as popen:
            popen.return_value.pid = 555
            res = upd.install_update(release, self.dest, silent=True, timeout=4)
        target = self.dest / SETUP_NAME
        self.assertEqual(res, {
            "path": str(target),
            "sha256": SETUP_SHA,
            "size": len(SETUP_DATA),
            "name": SETUP_NAME,
            "pid": 555,
            "started": True,
            "silent": True,
        })
        self.assertEqual(target.read_bytes(), SETUP_DATA)
        self.assertEqual([c["url"] for c in calls], [SETUP_URL])
        self.assertEqual(calls[0]["timeout"], 4.0)
        popen.assert_called_once_with(
            [str(target), "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"], shell=False)

    def test_install_update_non_silent_launches_ui_without_flags(self):
        release = self._release()
        fake, _ = _make_urlopen({SETUP_URL: SETUP_DATA})
        with mock.patch("urllib.request.urlopen", side_effect=fake), \
                mock.patch("netops.update.subprocess.Popen") as popen:
            popen.return_value.pid = 77
            res = upd.install_update(release, self.dest)
        self.assertEqual(res["pid"], 77)
        self.assertIs(res["started"], True)
        self.assertIs(res["silent"], False)
        popen.assert_called_once_with([str(self.dest / SETUP_NAME)], shell=False)

    def test_install_update_prepare_failure_never_launches(self):
        release = self._release(include_setup=False)
        must_not_call = mock.Mock(side_effect=AssertionError("urlopen must not be called"))
        with mock.patch("urllib.request.urlopen", must_not_call), \
                mock.patch("netops.update.subprocess.Popen") as popen:
            with self.assertRaises(upd.UpdateError) as cm:
                upd.install_update(release, self.dest, silent=True)
        self.assertIn("Setup", str(cm.exception))
        popen.assert_not_called()
        must_not_call.assert_not_called()

    def test_install_update_launch_failure_raises_after_verified_download(self):
        release = self._release()
        fake, _ = _make_urlopen({SETUP_URL: SETUP_DATA})
        with mock.patch("urllib.request.urlopen", side_effect=fake), \
                mock.patch("netops.update.subprocess.Popen", side_effect=OSError("no exec")):
            with self.assertRaises(upd.UpdateError) as cm:
                upd.install_update(release, self.dest)
        self.assertIn("启动安装器失败", str(cm.exception))
        self.assertEqual((self.dest / SETUP_NAME).read_bytes(), SETUP_DATA)

    def test_install_update_composes_prepare_and_launch_helpers(self):
        release = {"assets": []}
        prepared = {"path": "P", "sha256": "s", "size": 1, "name": SETUP_NAME}
        with mock.patch("netops.update.prepare_installer", return_value=prepared) as prep, \
                mock.patch("netops.update.launch_installer", return_value=99) as launch:
            res = upd.install_update(release, "D", silent=True, timeout=9)
        prep.assert_called_once_with(release, "D", timeout=9)
        launch.assert_called_once_with("P", silent=True)
        self.assertEqual(res["pid"], 99)
        self.assertEqual(res["path"], "P")
        self.assertIs(res["started"], True)
        self.assertIs(res["silent"], True)


class InstallCliTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name)

    def _run(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(list(argv))
        return rc, out.getvalue(), err.getvalue()

    def _sample_info(self, *, available=True):
        return {
            "current": "0.3.0",
            "latest": "0.4.0" if available else "0.3.0",
            "update_available": available,
            "release": {
                "tag_name": "v0.4.0",
                "html_url": "https://github.com/guoyu901010/NetOps/releases/tag/v0.4.0",
                "prerelease": False,
                "published_at": "2026-12-22T10:00:00Z",
                "assets": [],
            },
        }

    def _installed(self, *, silent=False):
        return {
            "path": str(self.tmp / SETUP_NAME),
            "sha256": "c" * 64,
            "size": 456,
            "name": SETUP_NAME,
            "pid": 4242,
            "started": True,
            "silent": silent,
        }

    def test_parser_install_and_silent_flags_and_mode_exclusion(self):
        parser = cli.build_parser()
        args = parser.parse_args(["update", "--install", "--silent"])
        self.assertIs(args.install, True)
        self.assertIs(args.silent, True)
        self.assertIsNone(args.download)
        self.assertIs(parser.parse_args(["update", "--install"]).silent, False)
        self.assertIs(parser.parse_args(["update"]).install, False)
        self.assertIs(parser.parse_args(["update"]).check, True)
        for argv in (
            ["update", "--install", "--download", "D"],
            ["update", "--install", "--check"],
            ["update", "--download", "D", "--check"],
            ["update", "--check", "--install"],
        ):
            with self.subTest(argv=argv):
                with contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as ctx:
                        parser.parse_args(argv)
                self.assertEqual(ctx.exception.code, 2)

    def test_help_documents_install_silent_and_safety(self):
        parser = cli.build_parser()
        subparsers = next(
            action for action in parser._actions
            if isinstance(action, argparse._SubParsersAction))
        help_text = subparsers.choices["update"].format_help()
        for token in ("--check", "--download", "--install", "--silent",
                      "VERYSILENT", "SUPPRESSMSGBOXES", "NORESTART",
                      "never runs without --install"):
            self.assertIn(token, help_text)
        top_help = parser.format_help()
        self.assertIn("update", top_help)

    def test_install_success_human_prints_path_sha_and_started(self):
        info = self._sample_info()
        installed = self._installed()
        with mock.patch("netops.update.check_update", return_value=info) as chk, \
                mock.patch("netops.update.install_update", return_value=installed) as inst:
            rc, out, err = self._run("update", "--install")
        self.assertEqual(rc, 0, err)
        self.assertEqual(err, "")
        self.assertIn(installed["path"], out)
        self.assertIn(installed["sha256"], out)
        self.assertIn("已启动安装器", out)
        self.assertIn("图形界面", out)
        chk.assert_called_once_with(timeout=None)
        inst.assert_called_once_with(info["release"], silent=False, timeout=None)

    def test_install_success_json_includes_path_sha_started_and_pid(self):
        info = self._sample_info()
        installed = self._installed()
        with mock.patch("netops.update.check_update", return_value=info), \
                mock.patch("netops.update.install_update", return_value=installed) as inst:
            rc, out, err = self._run("update", "--install", "--json")
        self.assertEqual(rc, 0, err)
        payload = json.loads(out)
        self.assertEqual(payload["path"], installed["path"])
        self.assertEqual(payload["sha256"], installed["sha256"])
        self.assertEqual(payload["size"], 456)
        self.assertEqual(payload["name"], SETUP_NAME)
        self.assertEqual(payload["pid"], 4242)
        self.assertIs(payload["started"], True)
        self.assertIs(payload["silent"], False)
        self.assertEqual(payload["install"], installed)
        self.assertEqual(payload["latest"], "0.4.0")
        self.assertIs(payload["update_available"], True)
        inst.assert_called_once_with(info["release"], silent=False, timeout=None)

    def test_install_silent_forwards_flag_and_json_reports_it(self):
        info = self._sample_info()
        installed = self._installed(silent=True)
        with mock.patch("netops.update.check_update", return_value=info), \
                mock.patch("netops.update.install_update", return_value=installed) as inst:
            rc, out, err = self._run("update", "--install", "--silent", "--json",
                                     "--timeout", "3.5")
        self.assertEqual(rc, 0, err)
        payload = json.loads(out)
        self.assertIs(payload["silent"], True)
        self.assertIs(payload["started"], True)
        inst.assert_called_once_with(info["release"], silent=True, timeout=3.5)
        with mock.patch("netops.update.check_update", return_value=info), \
                mock.patch("netops.update.install_update", return_value=installed):
            rc, out, err = self._run("update", "--install", "--silent")
        self.assertEqual(rc, 0, err)
        self.assertIn("已启动安装器", out)
        self.assertIn("静默", out)

    def test_install_no_update_prints_latest_exits_zero_and_skips_installer(self):
        info = self._sample_info(available=False)
        with mock.patch("netops.update.check_update", return_value=info), \
                mock.patch("netops.update.install_update") as inst:
            rc, out, err = self._run("update", "--install")
        self.assertEqual(rc, 0, err)
        self.assertEqual(err, "")
        self.assertIn("已是最新", out)
        self.assertIn("0.3.0", out)
        self.assertNotIn("已启动安装器", out)
        inst.assert_not_called()
        with mock.patch("netops.update.check_update", return_value=info), \
                mock.patch("netops.update.install_update") as inst:
            rc, out, err = self._run("update", "--install", "--json")
        self.assertEqual(rc, 0, err)
        payload = json.loads(out)
        self.assertIs(payload["update_available"], False)
        self.assertIs(payload["started"], False)
        self.assertIs(payload["up_to_date"], True)
        inst.assert_not_called()

    def test_install_network_error_goes_to_stderr_without_traceback(self):
        with mock.patch("netops.update.check_update",
                        side_effect=upd.UpdateError("网络请求失败：dns boom")), \
                mock.patch("netops.update.install_update") as inst:
            rc, out, err = self._run("update", "--install")
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        self.assertTrue(err.startswith("error:"))
        self.assertIn("网络请求失败", err)
        self.assertNotIn("Traceback", err)
        inst.assert_not_called()

    def test_install_missing_setup_or_checksum_or_launch_error_no_traceback(self):
        info = self._sample_info()
        failures = [
            ("Release 中没有可用的 Setup 安装器资产（可用：NetOps-v0.4.0-win64.zip）", "Setup"),
            ("sha256 校验失败：NetOps-Setup.exe", "sha256 校验失败"),
            ("启动安装器失败：NetOps-Setup.exe（access denied）", "启动安装器失败"),
        ]
        for message, expected in failures:
            with self.subTest(message=message):
                with mock.patch("netops.update.check_update", return_value=info), \
                        mock.patch("netops.update.install_update",
                                   side_effect=upd.UpdateError(message)):
                    rc, out, err = self._run("update", "--install")
                self.assertEqual(rc, 1)
                self.assertEqual(out, "")
                self.assertTrue(err.startswith("error:"))
                self.assertIn(expected, err)
                self.assertNotIn("Traceback", err)

    def test_install_without_release_errors_without_calling_installer(self):
        info = self._sample_info()
        info["release"] = None
        with mock.patch("netops.update.check_update", return_value=info), \
                mock.patch("netops.update.install_update") as inst:
            rc, out, err = self._run("update", "--install")
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        self.assertIn("Release", err)
        self.assertNotIn("Traceback", err)
        inst.assert_not_called()

    def test_silent_without_install_is_rejected_before_check_or_popen(self):
        with mock.patch("netops.update.check_update",
                        side_effect=AssertionError("check_update must not run")), \
                mock.patch("subprocess.Popen",
                           side_effect=AssertionError("Popen must not run")) as popen:
            for argv in (("update", "--silent"),
                         ("update", "--download", str(self.tmp), "--silent"),
                         ("update", "--check", "--silent")):
                with self.subTest(argv=argv):
                    rc, out, err = self._run(*argv)
                    self.assertEqual(rc, 1)
                    self.assertEqual(out, "")
                    self.assertTrue(err.startswith("error:"))
                    self.assertIn("--silent", err)
                    self.assertIn("--install", err)
                    self.assertNotIn("Traceback", err)
        popen.assert_not_called()

    def test_check_and_download_modes_never_call_installer_or_popen(self):
        info = self._sample_info()
        downloaded = {"path": str(self.tmp / "NetOps-v0.4.0-win64.zip"),
                      "sha256": "d" * 64, "size": 12}
        with mock.patch("netops.update.check_update", return_value=info), \
                mock.patch("netops.update.download_update", return_value=downloaded), \
                mock.patch("netops.update.install_update") as inst, \
                mock.patch("subprocess.Popen") as popen:
            rc, out, err = self._run("update")
            self.assertEqual(rc, 0, err)
            rc, out, err = self._run("update", "--check", "--json")
            self.assertEqual(rc, 0, err)
            rc, out, err = self._run("update", "--download", str(self.tmp))
            self.assertEqual(rc, 0, err)
        inst.assert_not_called()
        popen.assert_not_called()


if __name__ == "__main__":
    unittest.main()
