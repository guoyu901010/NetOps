# NetOps 架构、数据流与信任边界

> 最后更新：2026-12-21。适用于 v0.1.0 公开版本及之后的小版本（进行中的加固项见 [`CHANGELOG.md`](../CHANGELOG.md) 的 `[Unreleased]`）。
> 本文面向贡献者、代码审查者、安全研究者与 SignPath 等开源审查方，说明系统由哪些模块组成、数据如何流动、信任边界在哪里。
> 用法、命令与数据字段的完整说明见 [`netops/README.md`](../netops/README.md)；状态、限制与逐轮验证记录见 [`HANDOVER.md`](../HANDOVER.md)。

**English summary.** NetOps is a local-only Windows network diagnosis toolbox (Python 3.13 + tkinter, plus a console CLI). Read-only collection from three evidence sources — local endpoint checks, device configurations (offline vendor parsers, read-only SSH, SNMP v1/v2c), and pcap captures — flows into a deterministic rules engine that emits `decision.v1` (diagnosis, confidence, evidence, advice, action code, rollback plan). Local remediation is limited to three allow-listed actions with explicit confirmation, backup, verification and rollback. There is no server, telemetry or auto-update. Trust boundaries: the local user and local config are trusted; device responses, capture/config inputs are untrusted data; exported reports and bundles may contain sensitive network data and must be reviewed before sharing; prebuilt binaries are currently self-signed and not publicly trusted. See [`SECURITY.md`](../SECURITY.md) and [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md).

## 1. 系统上下文

NetOps 是一个**本地运行的 Windows 桌面网络诊断工具**（Python 3.13 + tkinter），同时提供控制台 CLI。它没有服务端、
没有常驻网络监听端口、没有遥测/自动更新，也不依赖任何在线账号或云服务。

- **交付形态**
  - 源码运行：`python -m netops`（CLI）/ `python -m netops.gui`（GUI）；
  - 便携包：`dist/NetOps/`（PyInstaller onedir：`NetOps.exe` + `NetOpsCLI.exe` + `_internal/` + 可编辑示例/说明）；
  - 安装器：`NetOps-Setup.exe`（Inno Setup 6，按当前用户安装，默认 `%LOCALAPPDATA%\Programs\NetOps`）。
- **运行位置与状态**
  - 源码运行时，工作区为仓库根，运行状态写在 `netops/logs/`、`netops/config.json`、`netops/inventory.json`；
  - 冻结（打包）运行时 `config.py` 区分 `PACKAGE_DIR`（`_MEIPASS/netops`，只读资源）与 `WORKSPACE`（exe 所在目录，可写状态/日志）。
- **唯一的外部网络行为（均由用户配置或触发）**
  1. 端点体检：按用户配置的 DNS/TCP/HTTPS 探测目标发起探测（默认目标见 `netops/config.py`）；
  2. 在线采集：对 `inventory.json`/配置中的设备执行只读 SSH 与 SNMP（UDP 161）；
  3. 实时抓包：在本机网卡上经 Npcap/scapy 抓包（需用户另行安装 Npcap）；
  4. 用户点击「Npcap 下载」时用系统浏览器打开 <https://npcap.com/#download>（仅打开浏览器，不上传数据）。

## 2. 模块地图

```
NetOps/
├─ netops/
│  ├─ cli.py                CLI 子命令、run_once 编排、输出格式化（JSON 以 UTF-8 写入 --out）
│  ├─ config.py             DEFAULTS + config.json 合并；源码/冻结路径；config.json 与 inventory.json 的解析
│  ├─ collect/              endpoint.py（调 PowerShell 采集脚本）、device.py（离线/在线 SSH）、batch.py、
│  │                        online_batch.py（inventory 并发采集）、snmp.py（自实现 BER，只读 SNMP v1/v2c/v3）、
│  │                        snmp_v3.py（USM/authPriv；AES + DES-CBC）、snmp_l2.py（BRIDGE/Q-BRIDGE L2 + link_type）、probe.py（连通性探测）
│  ├─ device/               detect.py、huawei_vrp / h3c_comware / cisco_ios / zte_zxros / juniper_junos / generic、
│  │                        registry.py、analysis.py、compliance.py、names.py、baselines.py
│  ├─ capture/live.py       实时抓包（网卡过滤、BPF 语法校验、可停止）
│  ├─ pcap/                 reader.py（流式纯 Python pcap/pcapng 读取）、analyzer.py（scapy / raw / fallback → pcap-evidence.v1）、
│  │                        streams.py（帧记录、TCP 流重组、TLS 握手/证书元数据、可选 keylog TLS1.2 解密）
│  ├─ decide/               engine.py（证据合并）、rules_endpoint.py / rules_device.py / rules_pcap.py、
│  │                        table.py（动作码表查找与参数过滤）、advice.py
│  ├─ exec/executor.py      白名单本机动作：确认、备份、执行、验证、失败自动回滚、手动 rollback
│  ├─ audit.py / history.py  incident 读写、状态边车、audit.jsonl、HTML 报告、日志轮转
│  ├─ retest.py / bundle.py  复测（重新采集/解析并重跑决策）、诊断包 ZIP 导出
│  ├─ trend.py / delivery.py / update.py / webui.py / netusage.py  巡检趋势、环境/交付检查（Npcap 检测、doctor）、
│  │                        更新检查/下载校验、只读本机 Web 控制台
│  ├─ gui/                  app.py（核心/导航/后台任务/托盘接线）、widgets.py、pages_*.py（6 个 mixin）、
│  │                        presenters.py（纯函数展示层）、inventory_dialog.py（设备清单编辑器）、onboarding.py、tray.py、smoke.py
│  ├─ schema/               evidence.v2 / device-evidence.v1 / pcap-evidence.v1 / decision.v1 / action_codes.schema.json
│  ├─ scripts/collect_endpoint.ps1   端点只读采集（兼容 Windows PowerShell 5.1 / 7）
│  ├─ tests/                单元测试（离线）、fixtures 与生成器
│  └─ action_codes.json     当前生效的动作码表（18 个码）；action_codes.example/draft 为样例/草稿
├─ netops_gui_entry.py      打包 GUI 入口 + `--selftest`；netops_cli_entry.py → `NetOpsCLI.exe`
├─ scripts/                 ci.ps1（本地 CI）、coverage.ps1、bench_pcap.py、证书脚本、定时巡检脚本
├─ packaging/               Inno Setup 脚本、PyInstaller 辅助脚本、签名脚本、使用/安装说明、CERTIFICATES.md、SIGNPATH.md、SCHEDULING.md
├─ .github/workflows/       CI（windows-latest + Python 3.13）与发布流程；Issue/PR 模板、dependabot.yml
├─ build_dist.ps1 / .cmd    构建：测试 → PyInstaller GUI → 合并 CLI → zip → Inno 安装器 → 签名/SHA256SUMS
└─ docs/, README.md, CONTRIBUTING.md, SECURITY.md, CHANGELOG.md, THIRD_PARTY_NOTICES.md, HANDOVER.md, LICENSE
```

GUI 的 `App` 由 `app.py` 核心与 6 个页面 mixin 组成（`HomeMixin`、`EndpointMixin`、`DeviceMixin`、`PcapMixin`、
`HistoryMixin`、`SettingsMixin`）；耗时操作通过后台线程执行，再以线程安全方式回到 Tk 主线程更新界面，避免卡死。
`presenters.py` 中的纯函数负责把数据转成展示行，便于无头测试。

## 3. 数据流

```mermaid
flowchart LR
    subgraph SRC["证据来源（只读）"]
        EP["本机端点<br/>collect_endpoint.ps1"]
        DCFG["设备配置文本<br/>离线解析"]
        ONLINE["SSH / SNMP<br/>在线只读采集"]
        PCAP["pcap/pcapng 文件<br/>或 Npcap 实时抓包"]
    end

    EP --> EV["Evidence JSON<br/>evidence.v2 · device-evidence.v1 · pcap-evidence.v1"]
    DCFG --> EV
    ONLINE --> EV
    PCAP --> EV

    TBL[("action_codes.json")] --> DEC
    EV --> DEC["decide 规则引擎<br/>归一化 → 规则 → 合并 → 查表"]
    DEC --> D["decision.v1<br/>诊断 · 置信度 · 依据 · 建议 · 动作码 · 回滚"]

    D --> INC[("logs/incidents/*.json<br/>logs/audit.jsonl")]
    D --> EXEC["executor（白名单）<br/>需显式确认"]
    EXEC --> BK[("logs/backups/*.json")]
    INC --> RETEST["retest 复测"]
    INC --> REPORT["HTML 报告 / 诊断包 ZIP"]
    INC --> TREND["巡检趋势"]
    GUI["GUI"] --> DEC
    GUI --> INC
    CLI["CLI / NetOpsCLI.exe"] --> DEC
    CLI --> INC
```

### 3.1 采集（只读）

- **本机端点**：`collect/endpoint.py` 调用 PowerShell 运行 `netops/scripts/collect_endpoint.ps1`，产出 `netops.evidence.v2`：
  网卡/链路、默认路由与网关、DNS 查询、系统代理（WinINet/WinHTTP/环境变量）、TCP/HTTPS 探测。脚本兼容 Windows PowerShell 5.1 与 PowerShell 7。
- **设备配置**：`collect/device.py::collect_from_file` 读取配置文本（可选规划基线文件或目录），`device/detect.py` 识别厂家，
  对应解析器产出 `netops.device-evidence.v1`（接口、VLAN、STP、路由、接口简报、errors、`security`、可选 `intent`）。只解析文本，不连接设备。
- **在线采集**：`collect/device.py` 用系统 OpenSSH（`BatchMode=yes`，仅密钥）执行厂家注册表中的只读 `display`/`show` 命令，先尝试单会话关闭分页，失败回退逐命令；
  `collect/snmp.py` 是 BER/SNMP 只读客户端（v1/v2c GET/GETNEXT/GETBULK；GETBULK 遇 tooBig 自适应缩小后回退 GETNEXT），
  `collect/snmp_v3.py` 实现 SNMPv3/USM（noAuthNoPriv/authNoPriv/authPriv、MD5/SHA-1/SHA-2、AES-CFB 128/192/256、DES-CBC；3DES 非标准不适用），
  `collect/snmp_l2.py` 做 BRIDGE-MIB/Q-BRIDGE-MIB 的 PVID/allow_pass/STP 与 link_type 保守推断 best-effort 映射（部分失败只写 warnings）；
  **SNMP community/密码必须显式配置**，不写入证据。`collect/probe.py` 做单设备 SSH/SNMP 连通性探测（不落盘）。
  `collect/online_batch.py` 用线程池并发多台设备并逐台诊断（`netops.online-batch.v1`），支持整批硬超时、单设备超时、取消、进度回调与可调并发；
  单台失败不中断整批，超时/未开始设备以 `ok:false` 失败项返回。
- **抓包**：`capture/live.py` 通过 Npcap+scapy 实时抓包；`pcap/analyzer.py::analyze_pcap(..., engine='auto')` 分析 pcap/pcapng：
  默认对 ≥512 KiB 的以太网抓包走纯 Python `raw` 快速路径（流式 reader），否则走 scapy，必要时回退纯 Python；阈值与慢查询/慢连接阈值可配置（默认 500 ms / 1000 ms）。
  输出 `netops.pcap-evidence.v1`（协议统计、会话、DNS、TCP、TLS、ICMP、ARP、专家锚点与耗时指标；0.3.0 起会话带 `frames` 前 100 帧、`stream` 摘要，顶层 `tcp_streams` 与 TLS `client_versions`/`server_versions`/`cipher_suites` 元数据；0.4.0 起 `tls.certificates`/`certificate_count`/`certificate_expired`，并在用户传入 `tls_keylog` 时提供 `tls.decrypted_flows`/`http_requests`——无 keylog 不解密）。

### 3.2 决策

`decide/engine.py` 将证据归一化、按 端点 → 设备 → 抓包 的优先级合并，冲突时降低置信度并记录 `conflict:`；
然后由 `rules_endpoint.py` / `rules_device.py` / `rules_pcap.py` 产生候选诊断（共 19 类，枚举以 `schema/decision.v1.json` 为准）。
`decide/table.py` 按 `category == diagnosis` 在 `action_codes.json`（18 个码）中查找动作码，`action_params` 只透传
`params_schema.properties` 中声明的键；未提供表或未覆盖的类别输出 `ESCALATE`（升级标记，不是动作码）。
`advice.py` 提供每类诊断的内置建议，动作码表条目可用 `advice` 覆盖。`decision.v1` 必填字段：
`diagnosis`、`confidence`、`evidence`、`advice`、`action`、`action_params`、`rollback_plan`、`requires_approval`。

### 3.3 留痕与交付

- `netops run`、GUI 体检记录等会创建 `logs/incidents/<id>.json` 并追加 `logs/audit.jsonl`；`apply`/`rollback`/`retest` 也会追加审计；`history.py` 在 `<id>.meta.json` 维护状态/备注；
- `audit.py::report_html` 渲染自包含 HTML；`export_report` 写到 `logs/reports/<id>.html`；`rotate_logs` 按上限清理；
- `bundle.py::export_bundle` 生成 `logs/bundles/NetOps-<id>-bundle-<ts>.zip`（manifest + incident + report + evidence + attachments + backups + audit 片段 + 关联复测/父记录 + README）；
- `trend.py::build_trend(logs_dir, days=7, exclude_retests=False)` 从 `logs/incidents/*.json` 按本地日历日聚合最近 N 天 vs 上一周期（`netops.trend.v1`；`exclude_retests=True` 跳过 `trigger=retest`）；
- `delivery.py` 提供 `netops doctor` 的环境检查（`netops.delivery.v1`：Npcap 检测与指引、日志/配置/清单/scapy/管理员状态）。
- `update.py` 用 GitHub Releases API 做版本检查并下载/校验 zip；`--install` 时下载 Setup、SHA-256 校验并显式启动安装器（不静默自动更新）；`netusage.py` 用 Windows IP Helper ctypes 提供只读按进程 TCP 连接/吞吐（`netstat` CLI、`/api/netstat`）；`webui.py` 提供只读本机 Web 控制台（`GET /`、`/api/trend`、`/api/incidents`、`/api/netstat`、`/healthz`，默认 127.0.0.1）；GUI 设备页 `inventory_dialog.py` 读写 `inventory.json`（含 SNMP 高级/v3 字段）并调用 `probe.py`。

### 3.4 受控执行与修复闭环

`exec/executor.py` 仅支持 3 个白名单动作：`ACT_NOOP`、`ACT_DNS_REPAIR`（`ipconfig /flushdns` + 验证解析）、
`ACT_PROXY_FIX`（备份 WinINet 代理与用户级代理环境变量 → 关闭代理/清理环境变量 → 验证；失败自动回滚，可手动 rollback）。
执行顺序为：非白名单 → `not_supported`；`dry_run` → `dry_run`（不写不跑）；`confirm is not True` → `refused`；之后才执行。
CLI 的 `apply`/`rollback` 需要 `--confirm`；GUI 仅在白名单动作且存在 incident 时显示确认按钮，二次确认后调用同一执行器。
执行结果写入 incident 的 `execution` / `execution_log`（执行时间线），`rollback` 成功后也追加事件。

`retest.py::retest_incident` 会刷新可用来源：端点重新采集、`file:` 配置重新解析、`ssh:` 设备按 inventory 重新只读采集、pcap 按 `meta.file` 重新分析；
重跑决策后生成 `trigger=retest` 的新记录、在原记录追加 `retests` 摘要与前后对比。不可用/失败时复用旧证据并记录 `sources`/`notes`；
目前 SNMP 来源（`snmp:`）与其它未知来源不支持自动刷新，会复用旧设备证据并在 note 中说明。
`compare_decisions` 给出 `recovered` / `unchanged` / `changed` / `regressed`。

### 3.5 界面与命令行

GUI 页面（首页、本机网络、设备、抓包、历史、设置）通过同一套 collect/decide/exec/audit 函数工作；CLI 子命令包括
`collect`、`batch`、`online-batch`、`trend`、`doctor`、`capture`、`analyze-pcap`、`decide`、`run`、`apply`、`retest`、`rollback`、`report`、`bundle`、`rotate`。
打包版 `NetOpsCLI.exe` 与 `python -m netops` 同参数/退出码。`--out` 写 UTF-8 JSON；旧 GBK 控制台只做显示字形降级。

## 4. 数据契约与状态布局

| 契约 | 定义位置 | 产出/使用 |
|---|---|---|
| `netops.evidence.v2` | `netops/schema/evidence.v2.json` | 端点采集 → `decide` |
| `netops.device-evidence.v1` | `netops/schema/device-evidence.v1.json` | 离线解析 / SSH / SNMP → `decide` |
| `netops.pcap-evidence.v1` | `netops/schema/pcap-evidence.v1.json` | pcap 分析 / 实时抓包 → `decide` |
| `netops.decision.v1` | `netops/schema/decision.v1.json` | 规则引擎输出；报告/诊断包/历史 |
| 动作码表 | `netops/action_codes.schema.json` + `action_codes.json` | `decide` 查表；GUI 设置页可编辑（JSON+结构校验、`.bak` 备份） |
| `netops.online-batch.v1` | 文档/实现（无独立 schema 文件） | 在线批量采集输出 |
| `netops.batch.v1`、`netops.trend.v1`、`netops.delivery.v1` | 文档/实现 | 批量、趋势、doctor 输出 |

- 新增字段优先保持**向后兼容**（旧证据缺字段时按缺省处理）；破坏性变更需新增 schema 版本并同步文档/测试。
- 运行状态（不被 git 跟踪）：`netops/logs/{incidents,reports,bundles,backups,pcap,scheduled}/`、`logs/audit.jsonl`、
  `netops/config.json`（探测目标、GUI 设置、SSH 主机密钥选项等）、`netops/inventory.json`（设备地址、协议、用户/密钥路径、SNMP community 等）、`netops/known_hosts`（默认的 SSH 主机密钥记录）。
  仓库根 `netops/README.md` 说明字段细节；`netops/*.example.json` 是可提交的示例。

## 5. 信任边界与安全控制

| 边界 | 信任假设 | 主要控制 | 残余风险 |
|---|---|---|---|
| 本机用户 ↔ NetOps | 运行用户可信；本地配置（`config.json`、`inventory.json`、`action_codes.json`）由用户控制 | 按用户安装（`PrivilegesRequired=lowest`）；默认无需管理员；不创建服务/监听端口；日志在用户目录 | 同用户下的恶意程序可读写日志/配置；不防御已失陷的本机或管理员攻击 |
| NetOps → 网络设备 | 设备/网络响应不可信；inventory 中的目标由用户授权 | 只发送固定注册表的只读 `display`/`show` 命令；SSH 仅密钥、`BatchMode=yes`、持久 `known_hosts`（默认 `accept-new`）；SNMP 只读、必须显式 community、无 SET；设置超时；不把设备回显当命令执行 | 首次 SSH 连接是 TOFU（可带外核对指纹或改严格模式）；SNMP v1/v2c community 明文传输，无 v3/USM；被授权的目标可能被用户误配置 |
| NetOps → 本机系统 | 仅用户明确确认的白名单动作可改本机 | 白名单 3 动作；`--confirm`/GUI 二次确认；`--dry-run` 无副作用；执行前备份；执行后验证；失败自动回滚；仅操作 WinINet 代理与用户级代理环境变量 | 已打开的程序可能需重启才能读取新环境；备份恢复覆盖当前代理值；不提供通用系统修复 |
| 不可信输入 → 解析/展示 | 设备配置文本、pcap/pcapng、证据 JSON 等均视为不可信数据 | 解析器按数据读取，不执行配置文本；HTML 报告字段 `html.escape`；诊断包使用受控文件清单与安全归档名；pcap 解析有长度/包数上限选项 | 本地解析器崩溃/高内存（DoS）或未知解析缺陷；不能保证覆盖所有恶意输入 |
| 导出物 → 分享对象 | 日志/报告/诊断包可能含敏感网络信息；默认不信任外部接收者 | 样例匿名化；已知 secret 导出脱敏（尽力而为）；`netops/logs`、`config.json`、`inventory.json` 等被 git 忽略；无遥测/上传 | 脱敏非保证；pcap 负载与未识别字段可能泄露；分享前需人工复查 |
| 源码/构建 → 发布物 | 公开仓库与 CI 供应链；发布密钥不进入仓库 | 依赖 pin；GitHub Actions 最小权限（`contents: read`）；托管 runner 构建；自签开发证书仅内部；`SHA256SUMS.txt`；计划中的 SignPath 签名 | 当前预构建为**自签**、公众默认不信任；GitHub/SignPath/上游依赖被攻破；传递依赖未全部 pin |

### 5.1 只读与受控变更

- **默认只读**：采集/解析/诊断不修改网络设备配置，不更改系统设置；合规检查中的 `commands` 仅是建议文本。
- **本机变更**仅限白名单动作，且必须显式确认；GUI 与 CLI 共用 `exec/executor.py`。测试使用 `FakeBackend`，不触碰真实注册表。
- **不连接设备配置通道**：执行层从不向设备下发配置命令；其它动作码在 `apply` 返回 `not_supported`，由人工处理。
- **防误用**：`--dry-run` 优先于确认；`confirm is not True` 一律 `refused`；失败自动回滚（`ACT_PROXY_FIX`），`rollback` 可手动恢复。

### 5.2 敏感数据处理

- **不落盘的秘密**：SNMP community 不写入证据；`plaintext_password` 合规输出已脱敏；设备配置样例 `device_running_config.txt` 的口令哈希已替换为 `<REDACTED_DEVICE_HASH>`，
  设备名与内网地址等已匿名化。
- **会包含敏感数据的位置**：`netops/logs/`（incidents、audit、reports、bundles、backups、pcap）、`config.json`、`inventory.json`；
  导出的诊断包 ZIP 与 HTML 报告。请按敏感资料管理，分享前复查并脱敏。
- **导出脱敏**：对已知 secret 字段（SNMP community、明文口令、代理凭据等）在**导出副本**中脱敏，同时在本地保留诊断所需的原始证据；这是尽力而为的防线，不是数据分类保证。
- **仓库卫生**：`.gitignore` 排除运行态与构建产物；示例配置只含占位符/合成值；不得提交私钥、token、真实设备配置或真实 pcap。

### 5.3 构建、签名与供应链

- 依赖由 `requirements-dev.txt` / `requirements-build.txt` 固定版本；`THIRD_PARTY_NOTICES.md` 汇总许可与分发注意（scapy 为 GPL-2.0）。
- CI 在 GitHub 托管 `windows-latest` 上运行 Python 3.13（测试 job + 构建/安装器 job）；CI workflow 顶层权限为 `contents: read`，发布 workflow 默认只读、仅创建 Release 的 job 临时申请 `contents: write`；密钥不进入仓库（签名用 secret 仅用于可选发布流程）。
- **签名现状（2026-12-21）**：预构建包使用自签开发证书 `CN=NetOps Local Code Signing`，仅本机/显式信任它的机器显示 Valid；
  对外受信任签名（商业证书或 SignPath Foundation）尚在准备/申请阶段，勿将当前构建描述为公开受信发布。详见 [`packaging/CERTIFICATES.md`](../packaging/CERTIFICATES.md) 与 [`packaging/SIGNPATH.md`](../packaging/SIGNPATH.md)。
- 发布资产应附 `SHA256SUMS.txt` 与 `LICENSE`；再分发二进制时须遵守第三方许可（尤其 scapy GPL-2.0 的源码/声明义务），见 [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md)。

## 6. 失败处理与可观测性

- 采集错误写入对应证据的 `errors[]`（如某列 SNMP walk 失败），不伪造成功；证据不足时决策输出 `未知` / `ESCALATE`。
- 在线批量：单台失败、超时或取消会生成 `ok:false` 的失败项（`diagnosis=采集失败`），结果保持输入顺序，不中断其余设备；CLI 有失败时退出码 1。
- 审计留痕：`logs/audit.jsonl`、incident 的 `execution`/`execution_log`/`retests`；`rotate` 与历史页自动轮转限制留存规模。
- 自检与诊断：`NetOps.exe --selftest` 写 `selftest-report.json`（打包模块/依赖可用性）、`netops doctor` 输出环境检查与 Npcap 指引、`netops trend` 汇总异常率。
- CI 通过 `scripts/ci.ps1` 做 compile、JSON 资产校验、测试+覆盖率（75% 门槛）、CLI `--help` 与 `doctor` 冒烟。

## 7. 已知限制（摘要）

- 仅支持 Windows 10/11 x64；实时抓包需用户自装 Npcap（不随包分发）。
- SSH/SNMP 在线采集尚未做真机联调（仅 mock/样例测试）；非华为厂商解析器以合成样例验证。
- SNMP 仅 v1/v2c 只读（无 v3/USM、无 SET）；配置语义只覆盖 IF-MIB 接口表，无 VLAN/Trunk/STP 配置语义。
- 抓包分析不做 TCP 重组/TLS 解密；TLS 判断为启发式；纯 Python raw 路径仅对 ≥阈值且全为以太网 linktype 的抓包自动启用。
- 配置漂移比较共同接口并报告单侧接口差异（仅基线 / 仅现网）；单侧接口也会计入配置漂移。
- 执行层仅有 3 个本机动作；其它建议人工处理；已打开的程序可能需重启才能感知代理环境变量变化。
- 当前预构建为自签开发证书（非公开受信）；SignPath 申请尚未提交；无自动更新。

更完整的限制清单见 [`netops/README.md`](../netops/README.md) 与 [`HANDOVER.md`](../HANDOVER.md) §6。

## 8. 扩展指南（要点）

- **新增诊断类别**：同步 `schema/decision.v1.json` 枚举、`decide/advice.py`、`action_codes.json`（+ draft）、对应 `rules_*.py`，并补覆盖测试；
- **新增设备厂家**：写 `device/<vendor>.py`（`parse_running_config` + 可选 `parse_interface_brief`）→ 在 `registry.py` 注册标签/命令/pager → `detect.py` 加识别 → `fixtures_data.VENDOR_CONFIGS` 加样例 → 运行 `python -m netops.tests.make_fixtures` → 补测试；
- **修改 GUI 方法**：`test_gui_split.py` 冻结了 112 个方法的归属与 AST 哈希；有意改动需同步 `EXPECTED_METHODS` 与 `fixtures/gui_split_baseline.json` 并在 PR 说明；
- **修改 schema/CLI/配置键**：保持向后兼容，更新 `netops/README.md`、`CHANGELOG.md` 的 `[Unreleased]` 与测试；
- **贡献流程与测试/构建命令**：见 [`CONTRIBUTING.md`](../CONTRIBUTING.md)；漏洞报告见 [`SECURITY.md`](../SECURITY.md)。