# Changelog

All notable changes to NetOps are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Releases are published on the
[GitHub Releases page](https://github.com/guoyu901010/NetOps/releases).

## [Unreleased]

### Changed

- **Documentation corrections (no code changes)**: `SECURITY.md` now describes the actual SNMP
  capability (v1/v2c/v3 read-only GET/GETNEXT/v2c GETBULK, no SET; USM noAuthNoPriv/authNoPriv/
  authPriv with MD5/SHA-1/SHA-2 and AES-128/192/256 or RFC 3414 DES-CBC; 3DES unsupported) and
  the local-only storage of v3 credentials, and its signing note now names the current v0.4.1
  self-signed pre-release. `netops/README.md` SNMP quick reference now lists `des`
  (`des-cbc` alias) instead of claiming DES is unsupported.

## [0.4.1] - 2026-12-23

> First real-device integration release (Ruijie **S5750V2-48GT4XS-L**, RGOS 11.4(1)B73):
> real SSH capture drove six parser fixes, live SNMP v2c `collect`/`online-batch`/probe
> validated the read-only online path, and down-port diagnosis now separates critical
> Trunk/aggregate faults from likely-idle access ports. Still a self-signed pre-release.

### Fixed

- **Ruijie RGOS 11.4 real-device parsing** (first real-device integration round, 2026-12-23):
  recognize the compact `vlan range ...` VLAN database, implicit access ports that only print
  `switchport access vlan N`, bare `switchport mode trunk` (default allow-all → `["all"]`),
  the RGOS `show ip interface brief` two-value format (VLAN/Mgmt rows), the full
  `version S5700V2L_RGOS 11.4(1)B73` string, and global `no spanning-tree` (`stp.mode="disabled"`).
  The disabled-STP state is now shown as a warning/problem and classified as STP risk.
- Added a sanitized RGOS 11.4 grammar fixture and tests. Verified against a real
  S5750V2-48GT4XS-L: 20 VLANs, 47 access + 5 trunk ports, 5 default-all trunks and 16 brief rows
  now match the device; live SNMP v2c collection, `probe_device` and `online-batch` succeeded
  (dot1qPvid is unavailable on this firmware, so link_type remains a documented warning).
- **Down-port alert noise**: `split_down_ports` now treats only PHY/Protocol-down Trunk or
  aggregate ports as high-confidence `设备端口 Down`. Access/unknown-role down ports (and the
  firmware-unclassified RGOS SNMP ports) stay visible as a `note` (`非关键端口无链路`) instead
  of raising a high-confidence fault; admin-down logical interfaces remain excluded. Added an
  SNMP fixture test for both access and unknown-role down ports (1257 tests total).

## [0.4.0] - 2026-12-22

> Final polish round before real-device integration: SNMPv3 DES-CBC privacy and Q-BRIDGE link_type
> hints, TLS certificate metadata and optional SSLKEYLOGFILE TLS 1.2 decryption, a per-process TCP
> connection/throughput view, explicit `update --install`, GUI inventory SNMP advanced fields, and
> a validated `release.yml` workflow_dispatch run. Published as a GitHub pre-release; Windows
> binaries remain signed with the project's self-signed development certificate (`CN=NetOps Local
> Code Signing`, internal evaluation — not publicly trusted).

### Added

- **SNMPv3 DES-CBC privacy** (RFC 3414): `snmp_v3_priv_protocol: des` / `des-cbc` (aliases
  normalised; 3DES is not a standard USM privacy protocol and is rejected with a clear message).
  Privacy key is the first 16 bytes of the localized key (MD5/SHA-1 vectors per RFC 3414 A.5;
  SHA-2 uses the same truncation); DES pre-IV/salt/IV rules, per-message salt counter (boots ||
  local counter) and 0..7-byte padding follow RFC 3414 §8.1.1. AuthPriv + DES is covered by fake
  agent end-to-end tests for all auth protocols; DES needs `cryptography` (already bundled).
- **Q-BRIDGE link_type hints**: new `dot1qVlanStaticUntaggedPorts` walk and conservative
  `infer_link_type(pvid, egress_vlans, untagged_vlans)` → `interfaces[].link_type` is `access`
  only when egress == {PVID} and PVID is untagged, and `trunk` only when there are multiple egress
  VLANs with some tagged membership and untagged ⊆ {PVID}; everything else stays `None`. Missing
  untagged/PVID/mapping data yields warnings, never guesses. Limitation: access ports carrying an
  extra tagged VLAN (e.g. voice) look like trunk in the static table.
- **TLS certificate metadata**: `tls.certificates` (up to 8, leaf first; `subject`, `issuer`,
  `not_before`, `not_after`, `serial`, `sha256`, `san`, `is_expired`), `tls.certificate_count` and
  `tls.certificate_expired`. TLS 1.2 and TLS 1.3 Certificate layouts are supported; flow-level TCP
  reassembly handles coalesced records and split handshakes; expiry is evaluated at the capture
  timestamp. Parsing is optional (`cryptography.x509`); malformed certificates or a missing
  library leave the metadata empty without breaking the rest of the evidence.
- **Optional TLS 1.2 decryption with a user-supplied SSLKEYLOGFILE**:
  `analyze_pcap(..., tls_keylog=path)` and CLI `analyze-pcap --tls-keylog PATH` /
  `run --tls-keylog PATH`. With a keylog, matching TLS 1.2 AES-GCM flows are decrypted and
  reported as `tls.decrypted_flows` (≤8), `tls.http_requests` (≤20), `tls.keylog_used` and
  `tls.keylog_note`; HTTP/1.x request lines + Host are extracted. Without a keylog nothing is
  decrypted and no keylog fields are added. Only TLS 1.2 AES-GCM (SHA-256/SHA-384 PRF) is
  supported; TLS 1.3, ChaCha20-Poly1305, CBC and renegotiation are not.
- **Per-process TCP connection / throughput view** (`netops/netusage.py`, Windows IP Helper ctypes,
  no new dependencies): `list_tcp_connections()` (IPv4 + IPv6 via GetExtendedTcpTable + process
  names), `system_net_io()` (GetIfTable2, filtering-driver interfaces excluded), best-effort
  per-connection byte counters (`GetPerTcpConnectionEStats`) with a strict plausibility gate
  (garbage/unsupported results are discarded, never reported as throughput), `snapshot()` and
  `sample_rates()`. New CLI `netops netstat [--top N] [--watch SECONDS] [--count N]
  [--connections] [--json] [--out FILE]` and read-only Web `GET /api/netstat?top=10`.
  On machines where eStats is unavailable (including the current test machine) the CLI shows
  per-process connection counts plus **system-level** throughput and says so explicitly.
- **Explicit update install**: `netops update --install [--silent]` checks releases, downloads the
  `NetOps-Setup.exe` asset, verifies its SHA-256 (asset digest / SHA256SUMS.txt), then launches the
  installer (`/VERYSILENT /SUPPRESSMSGBOXES /NORESTART` with `--silent`). New helpers
  `prepare_installer`, `launch_installer`, `install_update`. Never runs without `--install`.
- **GUI inventory editor — SNMP advanced fields**: `snmp_version` (2c/1/3), `snmp_timeout`,
  `snmp_retries`, `snmp_bulk_size`, `snmp_v3_user`, `snmp_v3_auth_protocol`, `snmp_v3_auth_password`,
  `snmp_v3_priv_protocol` (incl. `des`), `snmp_v3_priv_password`, `snmp_v3_context`; SNMP section
  shown only for protocol=snmp, v3 fields enabled only for version=3; aliases/legacy values
  normalised; empty/default values are not written; v3 fields are dropped when downgraded from
  version 3; existing unknown fields are preserved; validation before saving.
- **`release.yml` workflow_dispatch validated**: run
  https://github.com/guoyu901010/NetOps/actions/runs/51062344192 on tag `v0.3.0` with
  `publish=false` — build job success, publish job skipped, no Release created or modified.

### Changed

- GUI 「检查更新…」 now offers 是=download + SHA-256 verify + run the Setup installer, 否=open the
  Release page, 取消=do nothing (never silent, never automatic). The settings hint text was updated.
- README / netops README / ARCHITECTURE / 使用说明 refreshed for the v0.4.0 features and test counts.

### Security

- TLS decryption is strictly opt-in via a user-supplied SSLKEYLOGFILE; no key material is stored or
  logged and no decryption is attempted without it. Per-connection stats are sanity-checked before
  use. `update --install` launches an installer only with the explicit flag and after SHA-256
  verification. `netstat` / `/api/netstat` are read-only.

## [0.3.0] - 2026-12-22

> "Everything except real-device integration" round: SNMPv3/USM, SNMP robustness and L2 semantics,
> GUI inventory editor + connectivity probe, per-device batch timeout, device selection, pcap frame
> list / TCP reassembly / TLS handshake metadata, update check/download and a read-only local Web
> console, plus engineering gates (ruff, mypy, branch coverage, SBOM) and a Code signing policy
> section. Published as a GitHub pre-release; Windows binaries remain signed with the project's
> self-signed development certificate (`CN=NetOps Local Code Signing`, internal evaluation — not
> publicly trusted). TLS payload decryption is not provided (it needs session keys); only plaintext
> handshake metadata is parsed. SNMPv3 DES/3DES privacy is not implemented (AES is supported and
> DES gives a clear error).

### Added

- **SNMPv3 / USM** (`netops/collect/snmp_v3.py`): noAuthNoPriv, authNoPriv and authPriv; auth
  HMAC-MD5 / SHA-1 / SHA-224/256/384/512 (RFC 3414 / RFC 7860 truncation); AES-CFB 128/192/256
  privacy (RFC 3826); engine discovery, time-window resync, msgID pairing, msgFlags checks, HMAC
  verification and REPORT/`usmStats*` error mapping. Config keys: `snmp_v3_user` (fallback `user`),
  `snmp_v3_auth_protocol`, `snmp_v3_auth_password`, `snmp_v3_priv_protocol`, `snmp_v3_priv_password`,
  `snmp_v3_context`. Inventory entries with `snmp_version: "3"` (or `protocol: "snmpv3"`) route to
  SNMP without a community. DES/3DES privacy is not implemented and fails with a clear Chinese error.
- **SNMP override flags** on `collect` and `online-batch`: `--snmp-version`, `--snmp-port`,
  `--snmp-timeout`, `--snmp-retries`, `--snmp-bulk-size`, `--snmp-v3-user`,
  `--snmp-v3-auth-protocol`, `--snmp-v3-auth-password`, `--snmp-v3-priv-protocol`,
  `--snmp-v3-priv-password`, `--snmp-v3-context`. Explicit CLI values win over inventory fields
  (online-batch merges them over each device entry before collection).
- **SNMP L2 semantics** (`netops/collect/snmp_l2.py`, BRIDGE-MIB / Q-BRIDGE-MIB, best effort):
  per-interface `pvid`, `allow_pass` (static egress membership) and `stp` state; top-level `vlans`,
  `vlan_details` and `stp.disabled_ports`. Mapping uses `dot1dBasePortIfIndex`; missing tables only
  produce warnings. `link_type` (access/trunk) is intentionally not guessed.
- **GETBULK resilience**: on any non-zero error-status (e.g. `tooBig`) or an empty varbind list the
  walker halves `max-repetitions` (16→8→4→2→1, non powers of two likewise) and retries, resuming
  from the last accepted row, then falls back to GETNEXT at 1. v1 walks stay GETNEXT-only;
  `snmp_bulk_size=0` forces GETNEXT; transport/BER/v3 REPORT errors are not swallowed.
- **SNMP hostname IPv6**: non-literal host names resolve via `getaddrinfo` (AAAA preferred, A
  fallback); IPv4/IPv6 literals (including `[..]` / `%zone`) keep their existing behaviour.
- **GUI inventory editor** ("设备清单…" on the device page; `netops/gui/inventory_dialog.py`):
  add/edit/delete/select devices, vendor/protocol drop-downs, key file browser, masked
  `snmp_community`, port validation, unknown-field preservation, corrupt-JSON refusal, and a
  background **connectivity test**. New `netops/collect/probe.py::probe_device()` performs one
  lightweight SSH login check (`ssh ... exit`) or one read-only SNMP GET of `sysDescr.0` (v1/v2c/v3),
  with no logs/incidents/artifacts written.
- **Per-device batch timeout**: `collect_online_many(..., per_device_timeout_s=...)` /
  `analyze_inventory(..., per_device_timeout_s=...)`; CLI `online-batch --device-timeout SECONDS`
  (alias `--per-device-timeout`); GUI "单设备超时（秒）" input. Each device gets its own wall-clock
  budget from submission, independent of the whole-batch hard timeout; timeout items get
  `timed_out=True`, `timeout_scope="per_device"` and `DeviceTimeoutError`; results add
  `per_device_timeout_s`, `per_device_timed_out` and `hard_timed_out`.
- **Device selection for `collect --device`**: `--device-index N` (1-based) and `--device-name NAME`
  (exact `name` or `host`), default remains the first device; both work with `--snmp`.
- **pcap frame list / TCP reassembly / TLS metadata** (`netops/pcap/streams.py`, both the scapy and
  raw paths): `conversations[].frames` (first 100 frames: `frame`, `ts`, `size`, `src`, `dst`,
  `sport`, `dport`, `flags`, `payload_len`, `summary`) plus `frames_total` / `frames_truncated`; TCP
  conversations get a `stream` summary; top-level `tcp_streams` (top 20 by bytes: `endpoints`,
  `packets`, `segments`, `bytes`, `retransmissions`, `out_of_order`, `gaps`, `first_payload`,
  `http_request`); `tls.client_versions`, `tls.server_versions`, `tls.cipher_suites`. Schema updated
  with optional fields. The GUI conversation detail now shows the frame list and TCP stream summary.
- **Update check / download** (`netops/update.py`): `check_update()` reads GitHub Releases, compares
  semantic versions and returns release/assets metadata; `download_update()` downloads the zip and
  verifies its SHA-256 against the asset digest or `SHA256SUMS.txt` (atomic write, basename-safe).
  CLI `update [--check] [--download DIR] [--json] [--timeout S]`; settings page "检查更新…" button.
  It never installs or replaces files automatically.
- **Read-only local Web console** (`netops/webui.py`): `GET /` (HTML summary + recent incidents),
  `/api/trend`, `/api/incidents`, `/healthz`; GET/HEAD only, HTML-escaped, no file serving, loopback
  bind by default. CLI `web [--host 127.0.0.1] [--port 8765] [--days 7]`.
- **Engineering gates**: `pyproject.toml` with ruff (E9/F) and mypy (config/device names/trend);
  `scripts/make_sbom.py` generating CycloneDX 1.5 (`artifacts/sbom.cdx.json`, uploaded by CI);
  branch coverage enabled in `.coveragerc` (`fail_under=75`, combined line+branch); CI and
  `scripts/ci.ps1` run ruff/mypy and build the SBOM.
- **Code signing policy** section in README (SignPath Foundation wording, committers/approvers,
  signing scope and privacy statement) — prepared ahead of a future SignPath application.

### Changed

- SNMP partial column failures (IF-MIB column walks, index mapping, Q-BRIDGE enrichment) are now
  non-fatal warnings in `snmp["warnings"]` / top-level `warnings` instead of `errors`, so they no
  longer downgrade a healthy device to medium. Only a complete lack of interface data produces
  top-level errors.
- Online-batch summaries and GUI labels now distinguish `单设备超时` (`timeout_scope="per_device"`)
  from whole-batch `硬超时`; legacy results without the scope keep the old wording.
- `collect --snmp` help now reflects explicit device selection; test counts and coverage numbers in
  the README / netops README were refreshed (1104 tests, 46 files).

### Security

- The update checker only downloads and SHA-256-verifies release assets (never executes an
  installer); the Web console is read-only and binds 127.0.0.1 by default; the connectivity probe
  writes nothing and SNMP credentials are never written to evidence.
- README now carries the SignPath-required "Code signing policy" section; v0.3.0 remains a
  self-signed development-certificate pre-release.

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

[Unreleased]: https://github.com/guoyu901010/NetOps/compare/v0.4.1...HEAD
[0.4.1]: https://github.com/guoyu901010/NetOps/releases/tag/v0.4.1
[0.4.0]: https://github.com/guoyu901010/NetOps/releases/tag/v0.4.0
[0.3.0]: https://github.com/guoyu901010/NetOps/releases/tag/v0.3.0
[0.2.1]: https://github.com/guoyu901010/NetOps/releases/tag/v0.2.1
[0.2.0]: https://github.com/guoyu901010/NetOps/releases/tag/v0.2.0
[0.1.0]: https://github.com/guoyu901010/NetOps/releases/tag/v0.1.0
