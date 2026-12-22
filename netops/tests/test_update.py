# -*- coding: utf-8 -*-
"""Tests for netops.update: GitHub check, download + sha256 verification, CLI."""
from __future__ import annotations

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


if __name__ == "__main__":
    unittest.main()
