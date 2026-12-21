"""Entry point for the packaged NetOps command-line interface (PyInstaller).

Usage (from the installed / portable directory, next to ``NetOps.exe``):

  NetOpsCLI.exe --help
  NetOpsCLI.exe --version
  NetOpsCLI.exe doctor [--out doctor.json]
  NetOpsCLI.exe trend --days 7 [--out trend.json]
  NetOpsCLI.exe analyze-pcap <file.pcapng> [--target host[:port]] [--out evidence.json]
  NetOpsCLI.exe online-batch [--inventory netops\\inventory.json] [--out batch.json]
  NetOpsCLI.exe collect --all [--out evidence.json]

``NetOpsCLI.exe`` accepts exactly the same arguments and exit codes as
``python -m netops`` (the CLI lives in :mod:`netops.cli`).  JSON is printed to
stdout; user-editable files (``netops\\action_codes.json``, ``config.json``,
``inventory.json``) and logs live next to the exe, while bundled resources
(schema, scripts, default action table) are resolved from ``_internal``.
"""
from __future__ import annotations

import sys


def main(argv: list[str] | None = None) -> int:
    """Delegate to :func:`netops.cli.main` (same arguments as ``python -m netops``)."""
    from netops.cli import main as cli_main

    if argv is None:
        argv = sys.argv[1:]
    return cli_main(argv)


if __name__ == '__main__':
    sys.exit(main())
