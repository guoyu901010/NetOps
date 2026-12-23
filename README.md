# NetOps 网络诊断助手

[![NetOps CI](https://github.com/guoyu901010/NetOps/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/guoyu901010/NetOps/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Windows 桌面网络故障诊断工具：采集**端点 / 网络设备配置 / pcap 抓包**三类只读证据，给出可解释的诊断结论与处理建议，并支持少量白名单本机修复动作（需人工确认、可回滚）。

> 默认全程只读：不向网络设备下发配置，不修改系统设置；只有 `ACT_NOOP` / `ACT_DNS_REPAIR` / `ACT_PROXY_FIX` 三个本机动作在人工确认后执行，失败自动回滚。

## 主要能力

- **一键体检**：网卡、网关、DNS、系统代理、HTTPS/TCP 连通性；给出诊断、置信度、判断依据、处理建议。
- **设备配置分析**：华为 VRP、H3C Comware、思科 IOS/XE、锐捷 RGOS、中兴 ZXROS、Juniper Junos 离线解析；规划基线漂移（含仅基线 / 仅现网的单侧接口差异）；8 类合规检查（仅建议，不下发）；端口 Down 诊断区分 Trunk/聚合口（高优先级）与非 Trunk/角色未知物理口（提示级，可能是空闲接入口）。
- **在线只读采集**：SSH（单会话、`display/show`，默认持久 `known_hosts` + `accept-new` 主机密钥校验）与 SNMP v1/v2c/**v3（USM：noAuthNoPriv / authNoPriv / authPriv；MD5/SHA-1/SHA-2 + AES-128/192/256 + DES-CBC；3DES 非标准不适用）**（GET/GETNEXT/GETBULK，自实现 BER；GETBULK tooBig 自适应缩小/回退 GETNEXT；**community 必须显式配置**，无默认 `public`；IPv6 字面量与主机名 AAAA 解析；Q-BRIDGE/BRIDGE-MIB 的 PVID/静态 egress/STP 状态与 link_type 保守推断 best-effort；部分列失败只记 warnings 不降级诊断）；多设备批量并发，整批硬超时 + **单设备超时**、取消/进度、GUI 并发 1..16；GUI「设备清单…」编辑器（写 `inventory.json`）与 SSH/SNMP **连通性测试**。
- **抓包深挖**：实时抓包（需另装 Npcap）或分析 pcap/pcapng；DNS/TCP 耗时、慢流 Top、TLS 握手失败原因与握手元数据（SNI / 版本 / 密码套件 / 证书元数据；**可选 `--tls-keylog` 解密 TLS 1.2 AES-GCM**，无 keylog 不解密）、专家帧锚点；**会话帧列表**（每会话前 100 帧）与 **TCP 流重组**（乱序/重传/缺口/首段负载/HTTP 请求行）；大文件自动走纯 Python raw 快速路径；慢阈值/raw 阈值可经配置、CLI、GUI 或 API 调整。
- **修复闭环**：一键复测、撤销上次执行（`rollback`）、诊断包 ZIP（导出自动脱敏；pcap 附件原样，分享前请核对）、执行时间线。
- **无人值守巡检**：Windows 任务计划脚本（`scripts/netops_scheduled_check.ps1` + 注册/注销脚本），无 GUI 也能做端点头检、可选 `online-batch` + `trend`，写 `netops/logs/scheduled/`；脚本与 `SCHEDULING.md` 随 zip/安装器分发（程序目录 `scripts` 子目录 + `SCHEDULING.md`），详见 [`packaging/SCHEDULING.md`](packaging/SCHEDULING.md)。
- **交付体验**：Inno Setup 安装器、首次使用向导、Npcap 检测与官方下载引导、系统托盘、`NetOps.exe --selftest` 自检、`NetOpsCLI.exe` 命令行；安装包内含 MIT `LICENSE`、`THIRD_PARTY_NOTICES.md` 与 scapy GPL-2.0 文本。
- **更新与只读 Web 控制台**：`netops update`（检查 GitHub Releases、下载并 SHA-256 校验；**`--install [--silent]`** 明文确认后下载 Setup 并启动安装器；设置页「检查更新…」提供 是=下载并运行安装程序 / 否=打开 Release 页 / 取消）；`netops web` 本机只读控制台（首页 / 趋势 / 最近记录 JSON / `/api/netstat`；默认只监听 127.0.0.1）。
- **按进程连接与吞吐**：`netops netstat [--top N] [--watch 秒] [--count N] [--connections] [--json] [--out f]`（Windows IP Helper：IPv4/IPv6 TCP 连接 + 进程名；系统级实时吞吐；`GetPerTcpConnectionEStats` 可用时才有每进程字节，本机不支持时只显示连接数并明确提示）。
- **隔离与只读**：证据、审计、历史记录（`incidents`、`audit.jsonl`、`reports`、`bundles`）全部在本机 `netops/logs/`。

## 快速开始

预构建见 [GitHub Releases](https://github.com/guoyu901010/NetOps/releases)：最新 [v0.4.1](https://github.com/guoyu901010/NetOps/releases/tag/v0.4.1)（pre-release，自签开发证书，**内部评估用**）。

v0.4.1 资产：`NetOps-v0.4.1-win64.zip`（34,249,239 B / SHA256 `9d7cb4c8265a63208e79037e1e6d96777b81641865593d7ac434b8ced6400c6a`）、`NetOps-Setup.exe`（30,548,040 B / SHA256 `2308b2d521cceaa40dac7794a3b55834440005b76721f1ea5f36e706a16924e0`）、`SHA256SUMS.txt`、`LICENSE`。

环境：Windows 10/11 x64；源码运行需 Python 3.13；实时抓包需自行安装 [Npcap](https://npcap.com/#download)（**不随本程序分发**，再分发需 Nmap 的 OEM 许可）。

```powershell
python -m pip install -r requirements-dev.txt
python -m netops --help                 # CLI
python -m netops.gui                    # 图形界面
python -m unittest discover -s netops/tests -t .   # 1257 tests
```

打包/安装器（需 Inno Setup 6.7.3 + `requirements-build.txt`）：

```powershell
python -m pip install -r requirements-build.txt
pwsh -NoProfile -ExecutionPolicy Bypass -File .\build_dist.ps1
# 产出 dist\NetOps\、dist\NetOps-v0.4.1-win64.zip、dist\NetOps-Setup.exe、dist\SHA256SUMS.txt
# 也可设置 NETOPS_PY 指定 Python，或 -Python <path>；CI 的 Build and installer job 会自动执行同等构建
```

## 文档

- [`netops/README.md`](netops/README.md)：完整用法、命令、数据契约、厂家支持、性能与工程化、测试。
- [`HANDOVER.md`](HANDOVER.md)：交接文档（当前状态、限制、踩坑、逐轮验证记录）。
- [`packaging/CERTIFICATES.md`](packaging/CERTIFICATES.md)：代码签名说明（当前自签开发证书；对外受信证书接入清单）。
- [`packaging/SIGNPATH.md`](packaging/SIGNPATH.md)：开源免费签名（SignPath Foundation）申请准备。
- [`packaging/SCHEDULING.md`](packaging/SCHEDULING.md)：无人值守定时巡检（Windows 任务计划，无 GUI）。
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)：架构、模块地图、数据流与信任边界。
- [`CONTRIBUTING.md`](CONTRIBUTING.md)：开发环境、测试、fixtures 与 PR 约定（MIT，无需 CLA）。
- [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md)：行为准则（Contributor Covenant 2.1；举报渠道见文内）。
- [`SECURITY.md`](SECURITY.md)：安全策略、私下报告漏洞、敏感数据与 SSH/SNMP 安全建议。
- [`CHANGELOG.md`](CHANGELOG.md)：版本变更记录（Keep a Changelog）。
- [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)：第三方依赖许可与再分发注意（含 scapy GPL-2.0）。
- [`NEXT_SESSION.md`](NEXT_SESSION.md)：当前 0.4.1 发布状态与后续事项（维护者交接）。

## 测试与 CI

- 全量：**1257 项测试**（48 个文件），本地 0 fail；覆盖率 **83.72% line / 78.78% branch**（combined 82.40%；16,947 stmts / 2,759 miss，6,150 branches / 1,305 miss）；`fail_under=75`，`.coveragerc` 已启用 `branch=True`。另：`ruff check .`（E9/F）、`mypy`（config/names/trend 3 文件）、CycloneDX 1.5 **SBOM**（`artifacts/sbom.cdx.json`）。
- 本地：`pwsh -NoProfile -ExecutionPolicy Bypass -File scripts\ci.ps1`（compile → JSON 资产 → ruff → mypy → 测试+覆盖率(branch) → SBOM → CLI --help → doctor）。
- GitHub Actions（`.github/workflows/ci.yml`，`windows-latest` + Python 3.13，Actions Node24）：
  - `Tests and coverage`：快速测试 + 覆盖率；
  - `Build and installer`：安装 Inno Setup 6.7.3 → `build_dist.ps1 -NoSign` → 校验 zip/Setup/哈希 → 运行安装器产物测试；
  - 另有手动 `.github/workflows/release.yml`（`workflow_dispatch`：tag/version/publish/prerelease；有 `SIGN_PFX_BASE64`+`SIGN_PFX_PASSWORD` secrets 时走 PFX 签名，否则 unsigned；`publish=true` 才创建 Release，且拒绝覆盖 `v0.1.0`）。
  - **托管实跑（2026-12-21，commit 321ab6c）**：[run 50813310134](https://github.com/guoyu901010/NetOps/actions/runs/50813310134) **success**——`Ran 855 tests — OK (skipped=4)`（runner 环境相关跳过）；build job 实装 Inno 6.7.3、构建 zip/Setup、校验哈希并跑 21 项安装器/签名/工程测试通过；test job coverage `TOTAL 11718 2294 80%`、阈值通过。
  - **v0.2.0 发布实跑（2026-12-22）**：发布 commit `fcc7979` → [run 50939861762](https://github.com/guoyu901010/NetOps/actions/runs/50939861762) **success**；tag `v0.2.0` → [run 50940367195](https://github.com/guoyu901010/NetOps/actions/runs/50940367195) **success**（test job `Ran 855 tests — OK (skipped=4)`、`TOTAL 11718 2294 80%`；build job 21 项资产测试 OK）；合并 Dependabot PR #5 后 main `3e4f6e5` → [run 50941917558](https://github.com/guoyu901010/NetOps/actions/runs/50941917558) **success**。
  - **本轮改进（2026-12-22，commit 5962c65）**：[run 50952407070](https://github.com/guoyu901010/NetOps/actions/runs/50952407070) **success**（test job `Ran 864 tests — OK (skipped=4)`、`TOTAL 11846 2251 81%`；build job Pillow 13.0.0 + 21 项资产测试 OK）。
  - **v0.2.1 发布实跑（2026-12-22）**：发布 commit `741e621` → [run 50960874628](https://github.com/guoyu901010/NetOps/actions/runs/50960874628) **success**；tag `v0.2.1` → [run 50961503554](https://github.com/guoyu901010/NetOps/actions/runs/50961503554) **success**（test job `Ran 877 tests — OK (skipped=4)`、`TOTAL 11871 2251 81%`；build job 含定时脚本的 zip/Setup + 22 项资产测试 OK）。
  - **v0.3.0 发布实跑（2026-12-22）**：发布 commit `fbaf801` → [run 51054945522](https://github.com/guoyu901010/NetOps/actions/runs/51054945522) **success**；tag `v0.3.0` → [run 51055724493](https://github.com/guoyu901010/NetOps/actions/runs/51055724493) **success**（test job `Ran 1104 tests — OK (skipped=4)`、`TOTAL 15058 2590 5354 773 81%`；build 22 项资产测试 OK）。注：首个 release commit `0c9f5d9` 的 hosted test job 因 requirements-dev 缺 cryptography 失败（run 51053856531），`ca28747`/`fbaf801` 修复后绿。
  - **v0.4.0 发布实跑（2026-12-22）**：发布 commit `420f37f` → [run 51070608457](https://github.com/guoyu901010/NetOps/actions/runs/51070608457) **success**；tag `v0.4.0` → [run 51073512787](https://github.com/guoyu901010/NetOps/actions/runs/51073512787) **success**（test job `Ran 1253 tests — OK (skipped=4)`；build 22 项资产测试 OK）。tag 因 github.com 断连改由 GitHub API 创建（annotated tag object `6f517c34…`）。
  - **v0.4.1 发布实跑（2026-12-23）**：发布 commit `272cf43` → [run 51236935097](https://github.com/guoyu901010/NetOps/actions/runs/51236935097) **success**；tag `v0.4.1` → [run 51237897460](https://github.com/guoyu901010/NetOps/actions/runs/51237897460) **success**（两个 job 均 success）；tag 用 GitHub API 创建（github.com 直连中断，annotated tag `148114215…`）。
  - 分支保护要求上述两个 check 通过（strict）；secret scanning / push protection / Dependabot 已启用；详 [`HANDOVER.md`](HANDOVER.md) §23.10。

## 代码签名现状（重要）

- 当前 `dist/` 里的预构建（本地生成）使用自签开发证书 `CN=NetOps Local Code Signing` 签名：**本机已导入信任 → Valid**；其它机器默认不信任。内部试用可运行 `dev-signing\install-dev-cert.ps1`。
- **对外开放的受信任签名**：SignPath Foundation 免费开源签名申请尚未提交（2026-12-22 维护者决定暂缓，见 `packaging/SIGNPATH.md`）；`v0.4.1` pre-release 仍是自签开发证书，请不要把当前构建当作公开受信发布。
- 商业/组织受信证书或 SignPath 通过后的重建清单：`packaging/CERTIFICATES.md`。

## Code signing policy

**Free code signing provided by SignPath.io, certificate by SignPath Foundation** — this is the intended route for publicly trusted release signatures (the SignPath Foundation application is currently on hold / not submitted; see `packaging/SIGNPATH.md`). Until it is approved, prebuilt packages are signed with the project's self-signed development certificate only (internal evaluation, **not** publicly trusted).

- **Committers and reviewers**: [@guoyu901010](https://github.com/guoyu901010) — repository owner / sole maintainer
- **Approvers**: [@guoyu901010](https://github.com/guoyu901010) — repository owner / sole maintainer (each signing request requires manual approval)
- **Signing scope**: only artifacts built from this repository's own source and build scripts by the maintainers — `NetOps.exe`, `NetOpsCLI.exe`, `NetOps-Setup.exe` — for releases tagged from `main`.
- **Privacy**: *This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it.* See [安全与隐私](#安全与隐私); third-party components are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## 许可

[MIT](LICENSE) © 2026 NetOps

第三方依赖保留各自许可：`scapy`（GPL-2.0）、`pywin32`（PSF）、`Pillow`（HPND）等；详见 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)。贡献即按 MIT 协议（无需 CLA），见 [`CONTRIBUTING.md`](CONTRIBUTING.md)。

## 安全与隐私

- 不联网、不上传任何数据（除“体检”时主动探测你在设置里填写的目标地址）。
- 采集/审计/历史仅保存在本机 `netops/logs/`；`netops/config.json`、`netops/inventory.json`、日志与构建产物均不纳入 git。
- 设备配置样例 `device_running_config.txt` 已**完全匿名化**：合成设备名/描述、RFC 5737 与 198.18.0.0/15 合成地址、口令哈希占位符 `<REDACTED_DEVICE_HASH>`；仅作解析/合规测试样例。
- 诊断包 ZIP / HTML 报告 / GUI 导出会脱敏已知 secret（SNMP community、口令、代理凭据等）；pcap 附件不脱敏、脱敏为尽力而为；原始本地 `netops/logs/` 仍含诊断原文，请勿直接公开。
- 漏洞报告请通过 GitHub Security Advisories 私下提交（勿公开 issue），详见 [`SECURITY.md`](SECURITY.md)；分享日志/报告/诊断包前请先脱敏。
