# NetOps 网络诊断助手

[![NetOps CI](https://github.com/guoyu901010/NetOps/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/guoyu901010/NetOps/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Windows 桌面网络故障诊断工具：采集**端点 / 网络设备配置 / pcap 抓包**三类只读证据，给出可解释的诊断结论与处理建议，并支持少量白名单本机修复动作（需人工确认、可回滚）。

> 默认全程只读：不向网络设备下发配置，不修改系统设置；只有 `ACT_NOOP` / `ACT_DNS_REPAIR` / `ACT_PROXY_FIX` 三个本机动作在人工确认后执行，失败自动回滚。

## 主要能力

- **一键体检**：网卡、网关、DNS、系统代理、HTTPS/TCP 连通性；给出诊断、置信度、判断依据、处理建议。
- **设备配置分析**：华为 VRP、H3C Comware、思科 IOS/XE、锐捷 RGOS、中兴 ZXROS、Juniper Junos 离线解析；规划基线漂移；8 类合规检查（仅建议，不下发）。
- **在线只读采集**：SSH（单会话、`display/show`）与 SNMP v1/v2c（GET/GETNEXT，自实现 BER，无第三方依赖）；支持多设备批量并发。
- **抓包深挖**：实时抓包（需另装 Npcap）或分析 pcap/pcapng；DNS/TCP 耗时、慢流 Top、TLS 握手失败原因、专家帧锚点；大文件自动走纯 Python raw 快速路径。
- **修复闭环**：一键复测、撤销上次执行（`rollback`）、诊断包 ZIP（可脱敏分享）、执行时间线。
- **交付体验**：Inno Setup 安装器、首次使用向导、Npcap 检测与官方下载引导、系统托盘、`NetOps.exe --selftest` 自检、`NetOpsCLI.exe` 命令行。
- **隔离与只读**：证据、审计、历史记录（`incidents`、`audit.jsonl`、`reports`、`bundles`）全部在本机 `netops/logs/`。

## 快速开始

预构建（v0.1.0，自签开发证书，**内部评估用**）：<https://github.com/guoyu901010/NetOps/releases/tag/v0.1.0>。

环境：Windows 10/11 x64；源码运行需 Python 3.13；实时抓包需自行安装 [Npcap](https://npcap.com/#download)（**不随本程序分发**，再分发需 Nmap 的 OEM 许可）。

```powershell
python -m pip install -r requirements-dev.txt
python -m netops --help                 # CLI
python -m netops.gui                    # 图形界面
python -m unittest discover -s netops/tests -t .   # 714 tests
```

打包/安装器（需 Inno Setup 6.7.3 + `requirements-build.txt`）：

```powershell
python -m pip install -r requirements-build.txt
pwsh -NoProfile -ExecutionPolicy Bypass -File .\build_dist.ps1
# 产出 dist\NetOps\、dist\NetOps-v0.1.0-win64.zip、dist\NetOps-Setup.exe、dist\SHA256SUMS.txt
```

## 文档

- [`netops/README.md`](netops/README.md)：完整用法、命令、数据契约、厂家支持、性能与工程化、测试。
- [`HANDOVER.md`](HANDOVER.md)：交接文档（当前状态、限制、踩坑、逐轮验证记录）。
- [`packaging/CERTIFICATES.md`](packaging/CERTIFICATES.md)：代码签名说明（当前自签开发证书；对外受信证书接入清单）。
- [`packaging/SIGNPATH.md`](packaging/SIGNPATH.md)：开源免费签名（SignPath Foundation）申请准备。

## 测试与 CI

- 全量：**714 项测试**（33 个文件），本地 0 skip；覆盖率约 80%（门槛 75%）。
- 本地：`pwsh -NoProfile -ExecutionPolicy Bypass -File scripts\ci.ps1`（compile → JSON 资产 → 测试+覆盖率 → CLI --help → doctor）。
- GitHub Actions：`.github/workflows/ci.yml`（`windows-latest` + Python 3.13）；托管 runner 实跑通过（`Ran 714 tests — OK (skipped=4)`，4 项为无 dist 的安装器产物测试与无 Npcap 的硬件 sniff）。

## 代码签名现状（重要）

- 当前 `dist/` 里的预构建（本地生成）使用自签开发证书 `CN=NetOps Local Code Signing` 签名：**本机已导入信任 → Valid**；其它机器默认不信任。内部试用可运行 `dev-signing\install-dev-cert.ps1`。
- **对外开放的受信任签名**：正在准备 SignPath Foundation 免费开源签名申请（见 `packaging/SIGNPATH.md`）；通过前请不要把当前构建当作公开受信发布。
- 商业/组织受信证书或 SignPath 通过后的重建清单：`packaging/CERTIFICATES.md`。

## 许可

[MIT](LICENSE) © 2026 guoyu901010

第三方依赖保留各自许可：`scapy`（GPL-2.0）、`pywin32`（PSF）、`Pillow`（HPND）等；详见各依赖发行说明。

## 安全与隐私

- 不联网、不上传任何数据（除“体检”时主动探测你在设置里填写的目标地址）。
- 采集/审计/历史仅保存在本机 `netops/logs/`；`netops/config.json`、`netops/inventory.json`、日志与构建产物均不纳入 git。
- 设备配置样例 `device_running_config.txt` 已把口令哈希替换为 `<REDACTED_DEVICE_HASH>`；仅作解析/合规测试样例。