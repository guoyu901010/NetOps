"""NetOps update helper: check releases, download + verify assets, launch Setup.

Checking and downloading are read-only with respect to the local installation:
:func:`check_update` only queries the GitHub Releases API and
:func:`download_update` only writes a verified asset into a caller-chosen
directory. Nothing here executes an installer automatically.

The verified Inno Setup installer is launched only through the explicit
helpers :func:`prepare_installer` / :func:`launch_installer` /
:func:`install_update`, which the CLI reaches solely through the explicit
``update --install`` flag. Options for the silent mode are passed as separate
argv entries to ``subprocess.Popen`` (never ``shell=True``).

Only the Python standard library is used so the CLI stays dependency-free.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import subprocess
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from . import __version__

GITHUB_RELEASES_URL = "https://api.github.com/repos/guoyu901010/NetOps/releases?per_page=20"
GITHUB_API_HEADERS = {"Accept": "application/vnd.github+json"}
USER_AGENT = f"NetOps/{__version__} (+https://github.com/guoyu901010/NetOps)"
DEFAULT_CHECK_TIMEOUT = 10.0
DEFAULT_DOWNLOAD_TIMEOUT = 30.0
SUMS_ASSET_NAME = "SHA256SUMS.txt"
SETUP_ASSET_EXAMPLE = "NetOps-Setup.exe"
TEMP_UPDATE_DIR_NAME = "NetOps-Update"
INSTALLER_SILENT_ARGS = ("/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART")

_VERSION_RE = re.compile(r"^[vV]?(\d+)\.(\d+)\.(\d+)$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

__all__ = [
    "GITHUB_RELEASES_URL",
    "DEFAULT_CHECK_TIMEOUT",
    "DEFAULT_DOWNLOAD_TIMEOUT",
    "SUMS_ASSET_NAME",
    "SETUP_ASSET_EXAMPLE",
    "TEMP_UPDATE_DIR_NAME",
    "INSTALLER_SILENT_ARGS",
    "UpdateError",
    "check_update",
    "download_update",
    "prepare_installer",
    "launch_installer",
    "install_update",
    "format_update_text",
]


class UpdateError(RuntimeError):
    """User-facing update failure (network, malformed API response, checksum)."""


def _parse_version(value: Any) -> tuple[int, int, int] | None:
    """Parse ``vX.Y.Z`` / ``X.Y.Z`` to an int tuple; ``None`` when not semver."""
    if not isinstance(value, str):
        return None
    match = _VERSION_RE.match(value.strip())
    if match is None:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def _format_version(parts: tuple[int, int, int]) -> str:
    return "%d.%d.%d" % parts


def _coerce_timeout(value: Any, default: float) -> float:
    """Return a finite positive timeout (seconds); ``None`` -> *default*."""
    if value is None:
        return float(default)
    if isinstance(value, bool):
        raise ValueError("timeout 必须是大于 0 的有限秒数")
    try:
        seconds = float(value)
    except (TypeError, ValueError):
        raise ValueError(f"timeout 必须是大于 0 的秒数：{value!r}") from None
    if not math.isfinite(seconds) or seconds <= 0:
        raise ValueError("timeout 必须是大于 0 的有限秒数")
    return seconds


def _decode_body(body: Any) -> str:
    if isinstance(body, str):
        return body
    if isinstance(body, (bytes, bytearray)):
        return bytes(body).decode("utf-8-sig")
    raise UpdateError("网络响应内容格式异常（期望文本或字节）")


def _http_get(url: str, *, timeout: float, headers: dict[str, str] | None = None) -> Any:
    """GET *url* with the given timeout; wrap network errors as UpdateError."""
    merged = {"User-Agent": USER_AGENT}
    if headers:
        merged.update(headers)
    request = urllib.request.Request(url, headers=merged, method="GET")
    try:
        response = urllib.request.urlopen(request, timeout=timeout)
    except urllib.error.HTTPError as exc:
        raise UpdateError(f"网络请求失败：HTTP {exc.code}（{url}）") from exc
    except urllib.error.URLError as exc:
        reason = getattr(exc, "reason", None) or exc
        raise UpdateError(f"网络请求失败：{reason}（{url}）") from exc
    except (TimeoutError, OSError) as exc:
        raise UpdateError(f"网络请求失败：{exc}（{url}）") from exc
    try:
        body = response.read()
    except Exception as exc:  # noqa: BLE001 - urllib read errors vary by platform
        raise UpdateError(f"读取网络响应失败：{exc}（{url}）") from exc
    finally:
        close = getattr(response, "close", None)
        if callable(close):
            try:
                close()
            except Exception:  # noqa: BLE001
                pass
    return body


def _release_summary(raw: dict[str, Any]) -> dict[str, Any]:
    """Trim one GitHub release object to the small shape returned to callers."""
    assets: list[dict[str, Any]] = []
    raw_assets = raw.get("assets")
    if isinstance(raw_assets, list):
        for asset in raw_assets:
            if not isinstance(asset, dict):
                continue
            size = asset.get("size")
            assets.append({
                "name": str(asset.get("name") or ""),
                "size": size if isinstance(size, int) and not isinstance(size, bool) else None,
                "digest": asset.get("digest") if isinstance(asset.get("digest"), str) else None,
                "browser_download_url": str(asset.get("browser_download_url") or ""),
            })
    return {
        "tag_name": str(raw.get("tag_name") or ""),
        "html_url": str(raw.get("html_url") or ""),
        "prerelease": bool(raw.get("prerelease")),
        "published_at": raw.get("published_at"),
        "assets": assets,
    }


def check_update(current: str | None = None, *, timeout: float = 10,
                 api_url: str = GITHUB_RELEASES_URL) -> dict[str, Any]:
    """Query GitHub Releases and compare with *current* (default __version__).

    Drafts and tags that are not ``vX.Y.Z`` are ignored; the semantically
    largest remaining tag wins. Pre-releases are kept (and flagged in
    ``release.prerelease``). Returns a compact dict with ``current`` (no v),
    ``latest`` (no v, or None when there is no usable release),
    ``update_available`` and the trimmed ``release`` summary.
    Network / API / JSON failures raise :class:`UpdateError`.
    """
    timeout_s = _coerce_timeout(timeout, DEFAULT_CHECK_TIMEOUT)
    current_raw = __version__ if current is None else current
    current_parts = _parse_version(current_raw)
    if current_parts is None:
        raise ValueError(f"current 版本号无法解析：{current_raw!r}（期望 X.Y.Z）")
    current_text = _format_version(current_parts)
    body = _http_get(api_url, timeout=timeout_s, headers=GITHUB_API_HEADERS)
    try:
        text = _decode_body(body)
    except UnicodeDecodeError as exc:
        raise UpdateError(f"更新接口响应解码失败：{exc}") from exc
    try:
        payload = json.loads(text)
    except ValueError as exc:
        raise UpdateError(f"更新接口返回的不是有效 JSON：{exc}") from exc
    if not isinstance(payload, list):
        detail = ""
        if isinstance(payload, dict):
            detail = str(payload.get("message") or "")
        suffix = f"（{detail}）" if detail else ""
        raise UpdateError(f"更新接口返回格式异常：期望 Release 列表{suffix}")

    best: dict[str, Any] | None = None
    best_parts: tuple[int, int, int] | None = None
    for raw_release in payload:
        if not isinstance(raw_release, dict):
            continue
        if raw_release.get("draft"):
            continue
        parts = _parse_version(raw_release.get("tag_name"))
        if parts is None:
            continue
        if best_parts is None or parts > best_parts:
            best = raw_release
            best_parts = parts

    if best is None or best_parts is None:
        return {
            "current": current_text,
            "latest": None,
            "update_available": False,
            "release": None,
        }
    return {
        "current": current_text,
        "latest": _format_version(best_parts),
        "update_available": best_parts > current_parts,
        "release": _release_summary(best),
    }


def _safe_basename(name: Any) -> str:
    """Return only the basename of an asset name (never a path)."""
    raw = str(name or "").replace("\\", "/")
    base = raw.rsplit("/", 1)[-1]
    if base in ("", ".", "..") or "\x00" in base:
        raise UpdateError(f"不安全的资产文件名：{name!r}")
    return base


def _is_http_url(url: str) -> bool:
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return False
    return parts.scheme.lower() in ("http", "https") and bool(parts.netloc)


def _normalize_expected_digest(asset: dict[str, Any]) -> str | None:
    """Return a lower-case sha256 hex digest from asset.digest, if usable."""
    digest = asset.get("digest")
    if not isinstance(digest, str):
        return None
    text = digest.strip().lower()
    if text.startswith("sha256:"):
        candidate = text.split(":", 1)[1].strip()
    elif _SHA256_RE.match(text):
        candidate = text
    else:
        return None
    if _SHA256_RE.match(candidate):
        return candidate
    return None


def _parse_sha256sums(text: str, target_name: str) -> str | None:
    """Find the sha256 for *target_name* in a ``sha256sum``-style file."""
    for raw_line in text.splitlines():
        line = raw_line.strip().lstrip("\ufeff")
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        digest = parts[0].strip().lower()
        if not _SHA256_RE.match(digest):
            continue
        filename = parts[-1].lstrip("*").replace("\\", "/")
        if filename == target_name or os.path.basename(filename) == target_name:
            return digest
    return None


def _pick_asset(assets: list[Any], asset_name: str | None) -> dict[str, Any]:
    clean = [a for a in assets if isinstance(a, dict) and a.get("name")]
    if asset_name:
        wanted = str(asset_name)
        for asset in clean:
            if str(asset.get("name")) == wanted:
                return asset
        wanted_base = _safe_basename(wanted)
        for asset in clean:
            if _safe_basename(asset.get("name")) == wanted_base:
                return asset
        names = "、".join(str(a.get("name")) for a in clean) or "（无）"
        raise UpdateError(f"Release 中没有名为 {asset_name} 的资产（可用：{names}）")
    for asset in clean:
        if str(asset.get("name") or "").lower().endswith(".zip"):
            return asset
    names = "、".join(str(a.get("name")) for a in clean) or "（无）"
    raise UpdateError(f"Release 中没有可下载的 .zip 资产（可用：{names}）")


def _find_sums_asset(assets: list[Any]) -> dict[str, Any] | None:
    for asset in assets:
        if not isinstance(asset, dict) or not asset.get("name"):
            continue
        if _safe_basename(asset.get("name")).lower() == SUMS_ASSET_NAME.lower():
            return asset
    return None


def download_update(release: dict[str, Any], dest_dir: str | os.PathLike[str], *,
                    asset_name: str | None = None,
                    timeout: float = 30) -> dict[str, Any]:
    """Download one release asset into *dest_dir*, verify SHA-256, return its path.

    The asset defaults to the first ``.zip`` in ``release["assets"]`` (or the
    exact ``asset_name`` / its basename). The expected digest comes from the
    asset GitHub ``digest`` (``sha256:...``) or, when absent, from the
    release ``SHA256SUMS.txt`` asset. Bytes are written to a temp file inside
    *dest_dir* and atomically renamed only after verification; on mismatch the
    temp file is deleted and :class:`UpdateError` is raised. No installer is
    executed and only *dest_dir* is written to.
    """
    if not isinstance(release, dict):
        raise UpdateError("release 参数格式错误：期望 check_update() 返回的 release 字典")
    if "assets" not in release and isinstance(release.get("release"), dict):
        # Tolerate callers passing the whole check_update() result.
        release = release["release"]
    timeout_s = _coerce_timeout(timeout, DEFAULT_DOWNLOAD_TIMEOUT)
    raw_assets = release.get("assets")
    assets = raw_assets if isinstance(raw_assets, list) else []
    chosen = _pick_asset(assets, asset_name)
    target_name = _safe_basename(chosen.get("name"))
    url = str(chosen.get("browser_download_url") or "").strip()
    if not _is_http_url(url):
        raise UpdateError(f"资产 {target_name} 缺少有效的 https 下载地址：{url!r}")

    expected = _normalize_expected_digest(chosen)
    if expected is None:
        sums_asset = _find_sums_asset(assets)
        if sums_asset is None:
            raise UpdateError(
                f"无法校验 {target_name} 的 sha256：资产没有 sha256 digest，Release 中也没有 {SUMS_ASSET_NAME}"
            )
        sums_url = str(sums_asset.get("browser_download_url") or "").strip()
        if not _is_http_url(sums_url):
            raise UpdateError(f"{SUMS_ASSET_NAME} 缺少有效的下载地址：{sums_url!r}")
        sums_body = _http_get(sums_url, timeout=timeout_s)
        try:
            sums_text = _decode_body(sums_body)
        except UnicodeDecodeError as exc:
            raise UpdateError(f"{SUMS_ASSET_NAME} 解码失败：{exc}") from exc
        expected = _parse_sha256sums(sums_text, target_name)
        if expected is None:
            raise UpdateError(f"{SUMS_ASSET_NAME} 中没有 {target_name} 的 sha256 校验值")

    directory = Path(dest_dir)
    try:
        directory.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise UpdateError(f"无法创建下载目录：{directory}（{exc}）") from exc
    if not directory.is_dir():
        raise UpdateError(f"下载目标不是目录：{directory}")
    destination = directory / target_name

    payload = _http_get(url, timeout=timeout_s)
    if isinstance(payload, str):
        payload = payload.encode("utf-8")
    if not isinstance(payload, (bytes, bytearray)):
        raise UpdateError(f"下载 {target_name} 返回的内容格式异常")
    data = bytes(payload)

    tmp_path: str | None = None
    actual = ""
    try:
        fd, tmp_path = tempfile.mkstemp(prefix=f".{target_name}.", suffix=".part", dir=str(directory))
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        actual = hashlib.sha256(data).hexdigest()
        if actual != expected:
            raise UpdateError(
                f"sha256 校验失败：{target_name}（期望 {expected}，实际 {actual}）；已删除下载的临时文件"
            )
        os.replace(tmp_path, destination)
        tmp_path = None
    except UpdateError:
        raise
    except OSError as exc:
        raise UpdateError(f"保存下载文件失败：{destination}（{exc}）") from exc
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
    return {"path": str(destination), "sha256": actual, "size": len(data)}


def _find_setup_asset(assets: list[Any]) -> tuple[dict[str, Any], str]:
    """Pick the Setup installer asset (name contains ``setup`` and ends ``.exe``)."""
    candidates: list[tuple[dict[str, Any], str]] = []
    for asset in assets:
        if not isinstance(asset, dict) or not asset.get("name"):
            continue
        try:
            base = _safe_basename(asset.get("name"))
        except UpdateError:
            continue
        lowered = base.lower()
        if lowered.endswith(".exe") and "setup" in lowered:
            candidates.append((asset, base))
    if not candidates:
        names = "、".join(
            str(a.get("name")) for a in assets
            if isinstance(a, dict) and a.get("name")
        ) or "（无）"
        raise UpdateError(
            f"Release 中没有可用的 Setup 安装器资产（需要文件名包含 setup 且以 .exe 结尾，"
            f"例如 {SETUP_ASSET_EXAMPLE}；可用：{names}）"
        )
    for asset, base in candidates:
        if base.lower() == SETUP_ASSET_EXAMPLE.lower():
            return asset, base
    return candidates[0]


def prepare_installer(release: dict[str, Any],
                      dest_dir: str | os.PathLike[str] | None = None, *,
                      timeout: float = 30) -> dict[str, Any]:
    """Download + sha256-verify the release's Inno Setup installer (no launch).

    The Setup asset is the one whose name contains ``setup`` and ends with
    ``.exe`` (preferring ``NetOps-Setup.exe``); a missing asset raises
    :class:`UpdateError`. Verification reuses :func:`download_update`, so the
    expected sha256 comes from the asset ``digest`` (``sha256:...``) or the
    release ``SHA256SUMS.txt`` and a mismatch deletes the downloaded file.

    ``dest_dir=None`` creates a fresh unique directory under the user's temp
    folder (``%TEMP%\\NetOps-Update\\run-...``). Returns
    ``{path, sha256, size, name}``; the installer is never executed here.
    """
    if not isinstance(release, dict):
        raise UpdateError("release 参数格式错误：期望 check_update() 返回的 release 字典")
    if "assets" not in release and isinstance(release.get("release"), dict):
        # Tolerate callers passing the whole check_update() result.
        release = release["release"]
    _coerce_timeout(timeout, DEFAULT_DOWNLOAD_TIMEOUT)
    raw_assets = release.get("assets")
    assets = raw_assets if isinstance(raw_assets, list) else []
    _asset, setup_name = _find_setup_asset(assets)

    created_dir: Path | None = None
    if dest_dir is None:
        base = Path(tempfile.gettempdir()) / TEMP_UPDATE_DIR_NAME
        try:
            base.mkdir(parents=True, exist_ok=True)
            created_dir = Path(tempfile.mkdtemp(prefix="run-", dir=str(base)))
        except OSError as exc:
            raise UpdateError(f"无法创建安装器临时目录：{base}（{exc}）") from exc
        directory = created_dir
    else:
        directory = Path(dest_dir)

    try:
        downloaded = download_update(release, directory, asset_name=setup_name,
                                     timeout=timeout)
    except Exception:
        if created_dir is not None:
            try:
                os.rmdir(created_dir)
            except OSError:
                pass
        raise
    return {
        "path": downloaded["path"],
        "sha256": downloaded["sha256"],
        "size": downloaded["size"],
        "name": setup_name,
    }


def launch_installer(path: str | os.PathLike[str], *, silent: bool = False) -> int:
    """Start the verified Setup installer via ``subprocess.Popen``; return its PID.

    The command is an argv list (never ``shell=True``), so paths with spaces or
    shell metacharacters are passed literally. ``silent=True`` appends Inno
    Setup's ``/VERYSILENT /SUPPRESSMSGBOXES /NORESTART``; otherwise the normal
    interactive wizard is shown. OS launch errors become :class:`UpdateError`.
    """
    try:
        installer = os.fspath(path)
    except TypeError:
        raise UpdateError(f"安装器路径无效：{path!r}") from None
    if not isinstance(installer, str) or not installer.strip() or "\x00" in installer:
        raise UpdateError(f"安装器路径无效：{path!r}")
    command = [installer]
    if silent:
        command.extend(INSTALLER_SILENT_ARGS)
    try:
        process = subprocess.Popen(command, shell=False)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise UpdateError(f"启动安装器失败：{installer}（{exc}）") from exc
    try:
        return int(getattr(process, "pid", 0) or 0)
    except (TypeError, ValueError):
        return 0


def install_update(release: dict[str, Any],
                   dest_dir: str | os.PathLike[str] | None = None, *,
                   silent: bool = False, timeout: float = 30) -> dict[str, Any]:
    """Download + verify the release's Setup installer, then launch it.

    Explicit opt-in helper combining :func:`prepare_installer` and
    :func:`launch_installer`; nothing calls it implicitly. Returns
    ``{path, sha256, size, name, pid, started, silent}``.
    """
    if dest_dir is None:
        prepared = prepare_installer(release, timeout=timeout)
    else:
        prepared = prepare_installer(release, dest_dir, timeout=timeout)
    pid = launch_installer(prepared["path"], silent=silent)
    return {
        "path": prepared["path"],
        "sha256": prepared["sha256"],
        "size": prepared["size"],
        "name": prepared["name"],
        "pid": pid,
        "started": True,
        "silent": bool(silent),
    }


def format_update_text(info: dict[str, Any]) -> str:
    """Render a :func:`check_update` result as human-readable CLI lines."""
    current = info.get("current") or "未知"
    latest = info.get("latest") or "未知"
    status = "有更新可用" if info.get("update_available") else "无更新可用"
    release = info.get("release")
    release = release if isinstance(release, dict) else {}
    url = str(release.get("html_url") or "")
    lines = [
        f"当前版本: {current}",
        f"最新版本: {latest}",
        f"更新状态: {status}",
        f"Release: {url or '（无）'}",
    ]
    if release.get("prerelease"):
        lines.append("注意: 最新 Release 标记为预发布（prerelease）")
    return "\n".join(lines)
