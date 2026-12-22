#!/usr/bin/env python3
"""Generate a CycloneDX 1.5 SBOM for the active NetOps Python environment.

The BOM covers the packages pinned in requirements-dev.txt and
requirements-build.txt plus the required transitive dependencies of those
packages when installed in the current interpreter.  Versions come from
importlib.metadata so the BOM matches what is actually importable.

Usage:
    python scripts/make_sbom.py [--out artifacts/sbom.cdx.json]
                                 [--requirements requirements-dev.txt ...]
"""
from __future__ import annotations

import argparse
import importlib.metadata as metadata
import json
import re
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import netops  # noqa: E402

DEFAULT_REQUIREMENTS = ("requirements-dev.txt", "requirements-build.txt")
DEFAULT_OUT = Path("artifacts") / "sbom.cdx.json"
NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
EXTRA_MARKER_RE = re.compile(r"\bextra\b")

try:
    from packaging.markers import Marker as _Marker
except Exception:  # pragma: no cover - packaging is present with pip/PyInstaller
    _Marker = None


def normalize_name(name: str) -> str:
    """PEP 503 normalised project name (used for lookups and sorting)."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _read_requirements(path: Path, seen: set[Path] | None = None) -> list[str]:
    """Return normalised requirement names in file order (handles -r includes)."""
    resolved = path.resolve()
    seen = set() if seen is None else seen
    if resolved in seen or not resolved.is_file():
        return []
    seen.add(resolved)
    names: list[str] = []
    for raw in resolved.read_text(encoding="utf-8-sig").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        ref: str | None = None
        if parts[0] in ("-r", "--requirement") and len(parts) > 1:
            ref = parts[1]
        elif parts[0].startswith("--requirement="):
            ref = parts[0].split("=", 1)[1]
        if ref is not None:
            for nested in _read_requirements(resolved.parent / ref, seen):
                if nested not in names:
                    names.append(nested)
            continue
        if line.startswith("-"):
            continue
        match = NAME_RE.match(line)
        if match:
            name = normalize_name(match.group(1))
            if name not in names:
                names.append(name)
    return names


def _installed(name: str):
    try:
        return metadata.distribution(name)
    except metadata.PackageNotFoundError:
        return None


def _parse_requires(raw: str) -> tuple[str | None, str]:
    req, sep, marker = raw.partition(";")
    match = NAME_RE.match(req)
    if not match:
        return None, ""
    return normalize_name(match.group(1)), (marker.strip() if sep else "")


def _marker_applies(marker: str) -> bool:
    if not marker:
        return True
    # The BOM records the base install; optional extras are not part of it.
    if EXTRA_MARKER_RE.search(marker):
        return False
    if _Marker is not None:
        try:
            return bool(_Marker(marker).evaluate())
        except Exception:
            return True
    return True


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _purl(name: str, version: str) -> str:
    return "pkg:pypi/%s@%s" % (quote(name, safe=""), quote(version, safe=""))


def build_sbom(requirements_files: list[str | Path] | None = None, timestamp: str | None = None,
               notes: list[str] | None = None) -> dict[str, Any]:
    """Build and return the CycloneDX 1.5 BOM as a JSON-ready dictionary."""
    version = str(getattr(netops, "__version__", "0.0.0"))
    ts = timestamp or _utc_now()
    if requirements_files is None:
        req_paths = [ROOT / rel for rel in DEFAULT_REQUIREMENTS if (ROOT / rel).is_file()]
    else:
        req_paths = [Path(p) for p in requirements_files]

    root_names: list[str] = []
    sources: dict[str, list[str]] = {}
    for req_path in req_paths:
        try:
            label = req_path.resolve().relative_to(ROOT).as_posix()
        except ValueError:
            label = req_path.name
        for name in _read_requirements(req_path):
            if name not in root_names:
                root_names.append(name)
            labels = sources.setdefault(name, [])
            if label not in labels:
                labels.append(label)

    queue = list(root_names)
    seen: set[str] = set()
    components: dict[str, dict[str, Any]] = {}
    missing_roots: list[str] = []
    missing_transitive: list[str] = []
    while queue:
        name = queue.pop(0)
        if name in seen:
            continue
        seen.add(name)
        dist = _installed(name)
        if dist is None:
            if name in sources:
                missing_roots.append(name)
            else:
                missing_transitive.append(name)
            continue
        pkg_version = str(dist.version)
        purl = _purl(name, pkg_version)
        direct = name in sources
        props = [{"name": "netops:requirement", "value": "direct" if direct else "transitive"}]
        if direct:
            props.append({"name": "netops:requirement-source", "value": ", ".join(sources[name])})
        components[name] = {
            "type": "library",
            "bom-ref": purl,
            "name": str(dist.metadata.get("Name") or name),
            "version": pkg_version,
            "scope": "required",
            "purl": purl,
            "properties": props,
        }
        for raw in dist.requires or []:
            dep, marker = _parse_requires(raw)
            if dep and dep not in seen and _marker_applies(marker):
                queue.append(dep)

    ordered = [components[key] for key in sorted(components)]
    root_ref = "netops@%s" % version
    bom: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": "urn:uuid:%s" % uuid.uuid5(
            uuid.NAMESPACE_URL, "https://netops.invalid/sbom/%s/%s" % (version, ts)),
        "version": 1,
        "metadata": {
            "timestamp": ts,
            "tools": [{"vendor": "NetOps", "name": "netops-sbom", "version": version}],
            "component": {"type": "application", "bom-ref": root_ref, "name": "NetOps", "version": version},
        },
        "components": ordered,
        "dependencies": [
            {"ref": root_ref, "dependsOn": [
                c["bom-ref"] for c in ordered
                if any(p["name"] == "netops:requirement" and p["value"] == "direct" for p in c["properties"])
            ]},
        ],
    }
    if notes is not None:
        if missing_roots:
            notes.append("skipped requirements not installed in this interpreter: %s" % ", ".join(missing_roots))
        if missing_transitive:
            notes.append("skipped transitive requirements not installed: %s" % ", ".join(sorted(missing_transitive)))
    return bom


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate CycloneDX 1.5 SBOM for NetOps.")
    parser.add_argument("--out", default=None,
                        help="output path (default: artifacts/sbom.cdx.json under the repo root)")
    parser.add_argument("--requirements", action="append", default=None, metavar="FILE",
                        help="requirements file to use as SBOM roots (repeatable; default: requirements-dev.txt + requirements-build.txt)")
    parser.add_argument("--timestamp", default=None, help="override UTC timestamp (ISO-8601; for reproducible test runs)")
    args = parser.parse_args(argv)

    for item in args.requirements or []:
        if not Path(item).is_file():
            parser.error("requirements file not found: %s" % item)
    out_path = Path(args.out) if args.out else ROOT / DEFAULT_OUT
    notes: list[str] = []
    bom = build_sbom(args.requirements, args.timestamp, notes=notes)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(bom, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    for note in notes:
        print("note: " + note)
    print("SBOM OK: CycloneDX %s, %d components -> %s" % (bom["specVersion"], len(bom["components"]), out_path))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
