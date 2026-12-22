# Changelog

All notable changes to NetOps are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Releases are published on the
[GitHub Releases page](https://github.com/guoyu901010/NetOps/releases).

## [Unreleased]

## [0.2.1] - 2026-12-22

> Follow-up usability / accuracy round after the v0.2.0 pre-release: GUI pcap thresholds and
> batch hard timeout, single-sided configuration drift, Pillow 13, trend window / exclude-retests
> options, scheduled-check scripts shipped with the package, and a code of conduct. Published as a
> GitHub pre-release; Windows binaries remain signed with the project's self-signed development
> certificate (`CN=NetOps Local Code Signing`, internal evaluation — not publicly trusted).

### Added

- GUI inputs for the pcap thresholds (`dns_slow_ms`, `tcp_slow_ms`, `raw_auto_min_bytes`) on the
  capture page. Values default to `config.pcap` / built-in defaults, are validated on the Tk main
  thread and are passed to `analyze_pcap` for both offline analysis and live capture (current run
  only; not persisted back to config).
- GUI input for the online-batch hard timeout ("整批硬超时（秒）", blank or 0 = unlimited),
  passed to `analyze_inventory(..., hard_timeout_s=...)` and disabled while a batch is running.
- Trend: `build_trend(..., exclude_retests=True)` / `netops trend --exclude-retests` exclude
  `trigger="retest"` records from both windows, per-day buckets and top diagnoses. The history page
  can choose the trend window (7 / 14 / 30 / 90 days) and toggle "不含复测".
- Unattended scheduled-check scripts (`scripts/netops_scheduled_check.ps1`,
  `register_netops_scheduled_task.ps1`, `unregister_netops_scheduled_task.ps1`) and `SCHEDULING.md`
  now ship inside the portable zip and installer (`scripts\` + `SCHEDULING.md` in the app dir).
- `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1), linked from README / CONTRIBUTING.

### Changed

- Config drift now reports single-sided interfaces as well: interfaces only in the running config
  (`<name>: 基线中不存在（仅现网配置）`) or only in the baseline
  (`<name>: 现网中不存在（仅基线有）`) are listed by `device.analysis.intent_diffs` and by the
  device decide rule (also added to `action_params["interfaces"]`). Previously only interfaces
  present on both sides were compared.
- Cancelled / timed-out online-batch rows now show `已取消` / `硬超时` (warn colour) instead of
  `分析失败`; the decision card and summary text explain that collection was not completed.
- Grouped Dependabot dependency bump (PR #5, after the v0.2.0 release): `coverage` 7.18.0,
  `PyYAML` 6.0.5, `bcrypt` 5.1.0, `zstandard` 0.26.0. The requirements test now accepts any
  PyYAML 6.x patch pin instead of hard-coding 6.0.3.

### Security

- Build-only `Pillow` pin bumped 12.3.0 → 13.0.0 (used by GUI screenshot/smoke tooling; not
  bundled in `dist/NetOps`), closing 43 of the 44 Dependabot alerts. One newer Pillow advisory
  (`GHSA-rr9w-vmjp-9cg9`, affected ≤13.0.0) has no fixed release yet; the Dependabot major-version
  ignore for Pillow was removed.

## [0.2.0] - 2026-12-22

> Hardening, unattended operation, CI/release automation and open-source community docs. Published
> as a GitHub pre-release on 2026-12-22; Windows binaries are signed with the project's self-signed
> development certificate (`CN=NetOps Local Code Signing`) for internal evaluation. The SignPath
> Foundation application is on hold (not submitted); use a commercial/trusted certificate for a
> publicly trusted release.

### Added

- **Unattended runs**: Windows Task Scheduler wrapper scripts (check, register, unregister) and
  `packaging/SCHEDULING.md`, so inspections can run headless without the GUI; per-run logs and
  latest JSON are written under `netops/logs/scheduled/`.
- **Configurable pcap thresholds**: `analyze_pcap(..., dns_slow_ms=..., tcp_slow_ms=...,
  raw_auto_min_bytes=...)`, config keys `pcap.dns_slow_ms` / `pcap.tcp_slow_ms` /
  `pcap.raw_auto_min_bytes`, CLI flags `--dns-slow-ms` / `--tcp-slow-ms` /
  `--raw-auto-min-bytes` (plus env `NETOPS_RAW_AUTO_MIN_BYTES`) let callers tune the DNS slow-query
  threshold, TCP slow-connect threshold and raw fast-path file-size threshold; defaults stay at
  500 ms / 1000 ms / 512 KiB. Boundary and non-Ethernet fallback cases are covered by new tests.
- **Online batch hardening**: whole-batch hard timeout (`--hard-timeout` / `--batch-timeout`),
  cancellation (first Ctrl+C cancels gracefully; GUI cancel button), processed-item progress and
  adjustable concurrency in both CLI and GUI. Timed-out or unstarted devices come back as explicit
  failure items, preserving input order; Ctrl+C exits promptly.
- **SNMP hardening**: SNMPv2c GETBULK, SNMP over IPv6 targets, and an explicit community string
  (the implicit `public` fallback is removed). SNMPv3 is still not implemented and now reports a
  clear unsupported-version error. The collector remains stdlib-only and read-only.
- **CI / release automation**: a build + installer job, a manually dispatched release workflow,
  removal of machine-specific local paths from scripts, and upgraded GitHub Actions versions.
- **Community and docs**: `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`,
  `THIRD_PARTY_NOTICES.md`, `docs/ARCHITECTURE.md`, issue forms (bug report, feature request), a
  PR template and Dependabot configuration; the root README links to them.
- **License bundle**: release packages now include `LICENSE`, `THIRD_PARTY_NOTICES.md` and scapy's
  GPL-2.0 text under `licenses/`; transitive bundle modules are pinned in `requirements-build.txt`.

### Changed

- CI and packaging scripts no longer hard-code a local Python path; they resolve `NETOPS_PY`, then
  `python` on `PATH` (see the scripts for details).
- Dependency and workflow updates from Dependabot are grouped for minor/patch releases (weekly,
  at most 5 open PRs per ecosystem).
- `LICENSE` copyright holder is now `NetOps` (was `guoyu901010`); the GitHub repository owner is unchanged.

### Security

- **Sample anonymization**: `device_running_config.txt` no longer contains real device names or
  internal addressing; synthetic documentation values are used and dependent tests/fixtures were
  updated.
- **Export redaction**: exported diagnosis bundles and HTML reports apply redaction for known
  secrets (SNMP community strings, plaintext passwords, proxy credentials) while raw evidence stays
  available locally for diagnosis. Review exports before sharing; redaction is best effort.
- **SSH host-key verification**: SSH collection now uses a persistent `known_hosts` file and host-key
  checking (default `accept-new`: trust on first use, then reject changed keys) instead of an empty
  per-run `known_hosts` with unconditional trust. The default known_hosts is
  `netops/known_hosts` (relative to the workspace) and the checking mode is configurable
  (`ssh_known_hosts`, `ssh_host_key_checking`, default `accept-new`); see `SECURITY.md` and
  `netops/README.md` for guidance.

## [0.1.0] - 2026-12-21

First public release (published as a GitHub pre-release). Prebuilt Windows packages are signed with
a self-signed development certificate (`CN=NetOps Local Code Signing`) for internal evaluation —
they are **not** publicly trusted and are not a substitute for a commercial or SignPath-issued
signature. Source is released under the MIT License.

### Added

- **End-to-end diagnosis flow**: three read-only evidence sources — local endpoint (NIC, gateway,
  DNS, system proxy, TCP/HTTPS reachability), device configurations (Huawei VRP, H3C Comware v5/v7,
  Cisco IOS/IOS-XE, Ruijie RGOS, ZTE ZXROS, Juniper Junos set/brace, generic fallback), and pcap
  capture/analysis — merged by a deterministic rules engine into the `decision.v1` contract
  (diagnosis, confidence, evidence, advice, action code, rollback plan, approval flag).
- **Device analysis**: VLAN/Trunk/STP/aggregation/static-routing parsing, config-drift detection with
  multi-baseline auto-selection and interface-name normalization, and 8 categories of advisory
  security-compliance checks (commands are text-only suggestions and are never pushed).
- **Online read-only collection**: single-session SSH (`display`/`show` only, pager disabled with
  fallback), stdlib-only SNMP v1/v2c GET/GETNEXT, concurrent inventory batch, and inspection trends.
- **Packet capture analysis**: live capture via Npcap (optional), pcap/pcapng analysis, expert frame
  anchors, IPv6 DNS (AAAA), DNS/TCP latency metrics, slow-flow Top, TLS handshake-failure reasons,
  a pure-Python streaming reader and an automatic raw fast path for large Ethernet captures.
- **Controlled remediation and closure**: explicit confirmation for the 3 allow-listed local actions
  (`ACT_NOOP`, `ACT_DNS_REPAIR`, `ACT_PROXY_FIX`), backup → apply → verify → automatic rollback,
  retest, execution timeline, HTML reports, history/notes, and diagnosis bundles.
- **Desktop delivery**: Tkinter GUI, first-run onboarding, Windows tray, per-user Inno Setup
  installer, `NetOpsCLI.exe` console companion, `NetOps.exe --selftest`, `netops doctor`, and a
  single version source (`netops/__init__.py::__version__`).
- **Engineering**: 714 unit tests in 33 files, ~80% line coverage (threshold 75%), GitHub Actions CI
  on `windows-latest` + Python 3.13, pinned development dependencies, and a self-signed local
  signing path with documented commercial-certificate runbook and SignPath application preparation.
- Project documentation: root `README.md`, `netops/README.md`, `HANDOVER.md`, and packaging docs
  under `packaging/` (usage, certificate runbook, SignPath preparation). MIT `LICENSE`.

### Changed

- GUI split into `widgets.py` plus six page mixins; large Ethernet pcaps (≥512 KiB) automatically
  use the pure-Python raw path (`meta.engine='raw'`), keeping full evidence parity with the scapy
  path on the validated corpus.
- Repository moved to public MIT licensing; the sample device configuration's password hash was
  replaced with `<REDACTED_DEVICE_HASH>` before publication.

### Fixed

- Hosted-CI-only issues: IPv6 pcap tests now give `Ether()` explicit source/destination MACs;
  artifact upload failures no longer fail a green run (account quota).
- `doctor` no longer prints `?` for `✓` on legacy GBK consoles; `sign_dist.ps1` no longer passes a
  duplicate `/fd sha256`; live hardware-sniff tests run in isolated subprocesses to avoid inherited
  stdout handles.

### Security

- Read-only by default: no configuration is pushed to network devices and no system settings are
  changed without explicit confirmation; only three locally allow-listed actions can execute, with
  backup, verification and rollback.
- `netops/config.json`, `netops/inventory.json`, logs, `dist/` and `artifacts/` are excluded from
  version control; SNMP community strings are not written to evidence. The prebuilt packages use a
  self-signed development certificate and must not be presented as publicly trusted releases.

[Unreleased]: https://github.com/guoyu901010/NetOps/compare/v0.2.1...HEAD
[0.2.1]: https://github.com/guoyu901010/NetOps/releases/tag/v0.2.1
[0.2.0]: https://github.com/guoyu901010/NetOps/releases/tag/v0.2.0
[0.1.0]: https://github.com/guoyu901010/NetOps/releases/tag/v0.1.0
