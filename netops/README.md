# NetOps — 网络故障诊断与受控修复工具

独立运行的网络运维诊断程序（不依赖 LobsterAI 定时任务）：采集端点 / 交换机路由器配置 / 抓包三类证据 → 确定性规则诊断 → 严格 JSON 契约 `decision`（含处理建议与动作码）→ 审计留痕；对少量安全的本地动作，可在**人工显式确认**后执行并自动验证/回滚。

## 可视化客户端（推荐）

双击根目录 **`启动NetOps网络诊断助手.cmd`**（或桌面快捷方式「NetOps 网络诊断助手」）打开界面：

- **一键体检**：勾选本机网络 / 交换机路由器配置 / 抓包文件，点「开始体检」看结论卡片（诊断 + 判断依据 + 处理建议 + 建议动作 + 回滚方式）；支持**定时体检**（每 N 分钟自动检查，异常可弹窗提醒，设置持久化在 `netops/config.json` 的 `gui` 段）
- **本机网络**：网卡、网关、DNS、系统代理、外网连通性状态表
- **交换机 / 路由器**：可一次选多个配置文件批量分析（汇总表：文件/设备/厂家/诊断/可信度/动作码），也可单文件看明细——单文件分析会显示**配置总结**（一句话结论）、**配置概况**（设备/厂家/版本、VLAN 列表、接口构成、端口角色、STP、路由、基线/合规比对）、**发现的问题**清单（错误/警告/提示逐条列出，如 Trunk 不一致的具体端口、STP 关闭端口、路由配置缺失、配置漂移差异等；没有问题显示「未发现问题」）和**合规检查**卡片（Telnet、SNMP 明文团体名、HTTP 明文管理、明文口令、口令策略、默认 VLAN 1 管理地址、Trunk 放通范围过大、BPDU 防护缺失；每项含说明、建议与**仅文本的建议命令**，程序不会向设备下发）；批量模式下选中一行也显示该设备的配置总结、问题清单与合规段。可选「规划基线」文件或目录做**配置漂移**比对（link-type/pvid/allow-pass/STP 与基线不一致时诊断「配置漂移」；目录内多份基线按设备名/厂家自动匹配，接口名支持 GigabitEthernet/GE/Gi 等归一化；只在基线或只在现网出现的接口也会报告（仅基线 / 仅现网））
- **在线批量采集 / SNMP 只读**：`netops online-batch`（或设备页「在线采集全部设备」按钮）读取 `netops/inventory.json`，按设备并发（CLI `--workers`；GUI Spinbox 1..16，默认 4）执行只读 SSH 或 SNMP v1/v2c/v3；`--timeout` 仍只覆盖单设备 SSH/SNMP 连接超时，**`--hard-timeout`（别名 `--batch-timeout`）是整批总墙钟预算**，**`--device-timeout`（别名 `--per-device-timeout`）是每台设备从提交起算的独立预算**（到点记 `ok=false`/`timed_out=true`/`timeout_scope="per_device"`/`DeviceTimeoutError`，与硬超时先到者生效），都不再等卡住的线程；首次 Ctrl+C 触发优雅取消（未完成设备 `cancelled=true`），输出部分 JSON、exit 1（第二次 Ctrl+C → 130）。GUI 有进度条/「已处理 x/y」/「取消」按钮、「整批硬超时（秒）」与「单设备超时（秒）」输入（留空或 0 不限）、「设备清单…」编辑器（增删改设备、掩码 community、key 浏览、保存校验、后台 **SSH/SNMP 连通性测试**），运行中禁用并发、超时输入与采集；被取消/超时的设备在结果表显示「已取消」/「硬超时」/「单设备超时」（warn 色），详情说明采集未完成。
  输出 `netops.online-batch.v1`（`summary` + `items`）；顶层有新 `hard_timeout_s` / `per_device_timeout_s` / `cancelled` / `timed_out` / `hard_timed_out` / `per_device_timed_out`，`summary` 六键不变（取消/超时计入 `failed` 与 `by_diagnosis["采集失败"]`）。SNMP 为自实现 BER 客户端（只读 GET/GETNEXT/GETBULK；**v2c walk 默认 GETBULK**，`snmp_bulk_size` 默认 16，0=仅 GETNEXT，v1 仅 GETNEXT；GETBULK 遇 error-status/空 varbind 自适应减半 max-repetitions（16→8→4→2→1）并从已接收行续走，1 仍失败回退 GETNEXT；支持 **SNMPv3/USM**：noAuthNoPriv/authNoPriv/authPriv、MD5/SHA-1/SHA-2、AES-128/192/256、DES-CBC（3DES 非标准不支持））：采集 sysDescr/sysName/sysUpTime + IF-MIB 接口表 + BRIDGE/Q-BRIDGE-MIB（PVID/静态 egress/STP）→ `device-evidence.v1`（`meta.collector=snmp`、`meta.source=snmp:<host>`、顶层 `snmp` 摘要），参与既有设备规则；community/密码不写入证据。
  **SNMP community 必须显式配置**（`snmp_community`/`community`，设备条目或 `cfg.snmp`/`cfg.device` 段），不再默认 `public`；缺失会在发包前报 `SnmpError`。支持 IPv6 字面量（`AF_INET6`，含 `[..]`/`%zone`）与主机名 `getaddrinfo`（AAAA 优先、A 回退）。**SNMPv3/USM** 配置键：`snmp_v3_user`（回退 `user`）、`snmp_v3_auth_protocol`（none/md5/sha/sha1/sha224/sha256/sha384/sha512）、`snmp_v3_auth_password`、`snmp_v3_priv_protocol`（none/aes/aes128/aes192/aes256）、`snmp_v3_priv_password`、`snmp_v3_context`；`snmp_version: "3"`（或 `protocol: "snmpv3"`）即走 v3 且不需要 community。**部分列失败非致命**：IF-MIB 单列失败/索引映射/Q-BRIDGE 读取失败写入 `snmp["warnings"]` 与顶层 `warnings`（不进 `errors`），不会把「正常」降级；只有完全拿不到接口数据才写 `errors`。inventory 条目设 `"protocol": "snmp"` + `"snmp_community"`（或仅有 `snmp_community` 且无 `user`）即可走 SNMP。
- **交付体验 / 首次运行**：`dist\NetOps-Setup.exe`（Inno Setup 6 中文安装器；按当前用户安装到 `%LOCALAPPDATA%\Programs\NetOps`，开始菜单/可选桌面快捷方式、标准卸载器；不附带 Npcap）。首次启动自动弹「首次使用向导」：环境检查（Npcap/日志/配置/设备清单/管理员权限）、只读安全说明与快捷入口；设置页可「重新打开首次使用向导」并为缺失的 Npcap 显示下载指引（抓包页也有「Npcap 安装指引」）。系统托盘：关闭窗口默认最小化到托盘，右键可打开主界面/退出（设置页也有「退出程序」）。`netops doctor` 输出 `netops.delivery.v1` 环境报告；`packaging\sign_dist.ps1` 支持可选 Authenticode 签名（PFX/证书指纹；无证书时如实报告 NotSigned）；窗口图标 + DPI 感知 + exe 版本信息。
- **巡检趋势**：`netops trend [--days 7] [--exclude-retests]` 从 `logs/incidents/*.json` 按本地日历日汇总最近 N 天 vs 上一周期（`per_day` / `current` / `previous` / `delta_abnormal` / `trend` / `top_diagnoses` / `summary_text`；`--exclude-retests` / `build_trend(..., exclude_retests=True)` 会跳过 `trigger=retest` 记录，输出带 `exclude_retests` 字段，摘要标注“（不含复测）”；默认仍含复测）。历史页可选趋势窗口（7/14/30/90 天）与「不含复测」复选框（默认 7 天、含复测），显示异常率 + 与上期对比 + 主要问题。
- **工程化 / 性能**：GUI 拆分为 `widgets.py` + 6 个页面 mixin（`app.py` 2879 → 603 行，112 个方法的 AST 冻结基线，旧 import/补丁兼容）；**大 pcap 自动 raw 快速路径**（`analyze_pcap(..., engine='auto')`：≥512KiB 的以太网抓包走纯 Python 解析并流式读取，`meta.engine='raw'`；小文件/非以太网仍走 scapy；可显式 `engine='scapy'|'raw'`）；慢阈值/raw 阈值可配（见下方 0.2.x 节）；基准脚本 `scripts/bench_pcap.py`；CI（GitHub Actions `windows-latest` + Python 3.13，test + build/installer 两个 job）、`scripts/ci.ps1` / `coverage.ps1`、覆盖率门槛 75%、`requirements-dev.txt`。
- **抓包分析（0.3.0 起）**：会话详情含**帧列表**（每会话前 100 帧：`frame`/`ts`/`size`/`src`/`dst`/`sport`/`dport`/`flags`/`payload_len`/`summary`，`frames_total`/`frames_truncated`）与 **TCP 流重组**摘要（`tcp_streams` 前 20 条：`segments`/`bytes`/`retransmissions`/`out_of_order`/`gaps`/`first_payload`/`http_request`），`tls` 增加 `client_versions`/`server_versions`/`cipher_suites` 元数据（**不做 TLS 解密**，仅明文握手字段）；schema 新增可选字段。分析已有 pcap/pcapng；实时抓包（网卡、BPF 过滤条件会先校验语法、可随时「停止抓包」、倒计时状态）；**质量指标**卡片显示 DNS 响应耗时（平均/P95/最大，默认慢查询阈值 500ms）、TCP 建连 RTT（SYN→SYN-ACK，默认慢连接阈值 1000ms）和慢流 Top；阈值可经 `pcap.dns_slow_ms`/`pcap.tcp_slow_ms`、CLI `--dns-slow-ms`/`--tcp-slow-ms`、抓包页阈值输入（默认取 `config.pcap` / 内置默认，仅本次运行生效）或 `analyze_pcap(...)` 参数调整，证据中 `slow_threshold_ms` 回显实际值；异常发现卡片显示触发帧号与时间（`帧 #N · 时间 ...`），**点击异常卡片可定位并打开匹配的会话**；双击会话行下钻查看端点/DNS 记录/相关异常（DNS 记录含 A/AAAA/CNAME，目标过滤支持 IPv4、IPv6 与 `[ipv6]:port`）；TLS 握手失败原因细化为 `alert`（含 alert 名称/编号）、`tcp_reset`、`client_hello_no_server_hello`；无 scapy 回退路径也支持 IPv6、DNS A/AAAA/CNAME、TLS 告警/握手失败与耗时指标
- **历史记录与修复闭环**：状态标记（未处理 / 已处理 / 已忽略）+ 备注、导出 HTML 报告、打开报告文件夹、自动轮转清理旧记录；支持**一键复测**（重新采集/解析证据并对比修复前后结论，生成新记录）、**撤销上次执行**（按执行备份恢复系统代理设置）、**导出诊断包(ZIP)**（报告 + 证据 JSON + 抓包附件 + 备份 + 审计片段 + 关联复测记录，可直接发给同事；导出副本自动脱敏已知 secret，pcap 附件不脱敏）、**复制摘要**；详情页显示执行时间线与复测记录
- **安全加固（0.2.0）**：SSH 默认使用持久 `netops/known_hosts` + `StrictHostKeyChecking=accept-new`（首次信任、之后拒绝变更；`device.ssh_known_hosts`/`ssh_host_key_checking` 可配，支持 `strict`/`off`）；诊断包/HTML/报告/GUI 展示/新采集证据边界对 SNMP community、口令、代理凭据等脱敏（尽力而为，pcap 不脱敏）；样例配置完全匿名化；详见 [`SECURITY.md`](../SECURITY.md)。
- **设置**：在线编辑动作码表（保存前 JSON + 表结构校验，旧文件自动备份 `.bak`）、编辑探测目标（DNS 域名 / TCP 目标 / HTTPS URL），保存到 `netops/config.json`；「软件更新」区显示当前版本与「检查更新…」按钮（查 GitHub Releases，有更新可打开 Release 页，不自动安装）
- **更新与 Web 控制台（0.3.0+0.4.0）**：`netops update [--check] [--download DIR] [--install [--silent]] [--json]`（查 Releases、下载 zip/Setup 并用 asset digest / `SHA256SUMS.txt` 校验 SHA-256；**仅 `--install` 显式要求时才启动安装器**，从不静默自动更新）；`netops web [--host 127.0.0.1] [--port 8765] [--days 7]` 只读控制台（`/`、`/api/trend`、`/api/incidents`、`/api/netstat`、`/healthz`；GET/HEAD；HTML 转义；默认 loopback）
- **按进程连接 / 吞吐（0.4.0）**：`netops netstat [--top N] [--watch 秒] [--count N] [--connections] [--json] [--out f]`。`netops/netusage.py` 用 IP Helper（GetExtendedTcpTable IPv4+IPv6、GetIfTable2 系统累计）枚举连接与进程名；每连接/每进程字节依赖 `GetPerTcpConnectionEStats`（本机实测不支持 → 严格合理性校验后丢弃，仅显示连接数与系统级吞吐，CLI 明确提示）。Web `GET /api/netstat?top=10`。
- **TLS 证书与可选 keylog 解密（0.4.0）**：`tls.certificates`（subject/issuer/not_before/not_after/serial/sha256/san/is_expired，≤8 叶优先）、`certificate_count`、`certificate_expired`；`analyze_pcap(..., tls_keylog=path)` / CLI `analyze-pcap --tls-keylog PATH` 支持用户 SSLKEYLOGFILE 的 **TLS 1.2 AES-GCM** 解密 → `tls.decrypted_flows`、`tls.http_requests`、`tls.keylog_used`、`tls.keylog_note`（TLS1.3/ChaCha20/CBC 不支持；无 keylog 不解密）。
- **受控执行**：当诊断给出白名单内的本机动作（`ACT_NOOP` / `ACT_DNS_REPAIR` / `ACT_PROXY_FIX`）且为本次记录生成的结论时，卡片底部出现「✔ 确认执行此动作」按钮——确认后先备份、执行、自动验证，失败自动回滚，并把执行结果写回该条记录

界面默认全程只读；只有你点击「确认执行」并再次确认后才会改动本机（仅白名单内动作），不会向设备下发任何配置命令。

## 运行环境

- Windows 10/11 x64；Windows PowerShell 5.1 或 PowerShell 7 均可（采集脚本两者兼容）
- 开发/源码运行：Python 3.13（`python` 在 PATH，或设置 `NETOPS_PY`；构建脚本也支持 `-Python <path>`），`pip install -r requirements-dev.txt`（含 `scapy 2.8.0`）
- 实时抓包：需要另行安装 Npcap 驱动（`https://npcap.com/#download`）；**本安装包/zip 不随包分发 Npcap**（其再分发需要 Nmap Software LLC 的 OEM/商业许可），只做检测与官方下载引导。无管理员权限时返回 `needs_admin`
- 设备在线采集：系统 OpenSSH `ssh.exe`（可选，使用密钥 `BatchMode=yes`）

便捷包装脚本 `netops.cmd`（依次用 `NETOPS_PY` → `%LOCALAPPDATA%\Programs\Python\Python313\python.exe` → PATH `python` 运行 `-m netops`）。`启动NetOps网络诊断助手.cmd` 同样可用 `NETOPS_PY` 指向 `pythonw.exe`。

## 命令

| 命令 | 说明 |
|---|---|
| `netops collect --endpoint [--out f.json]` | 端点四层只读采集 → `evidence.v2` |
| `netops collect --device --config-file <file> [--intent-file <base>] [--intent-dir <dir>]` | 离线解析设备配置（自动识别厂家）+ 合规检查；可选单基线或基线目录（按设备名自动匹配）做漂移比对 |
| `netops collect --device [--inventory f] [--device-index N \| --device-name NAME]` | 按 `netops/inventory.json`（或 `--inventory`）单会话 SSH 只读采集（先发分页关闭命令，如 `screen-length 0 temporary` / `terminal length 0`）；默认第一台，可按 1-based 序号或 name/host 精确选设备 |
| `netops collect --device --snmp [--inventory f] [--device-index N \| --device-name NAME]` | 对选中的设备（默认第一台）走 SNMP v1/v2c/**v3** 只读 GET/GETNEXT/GETBULK → 设备证据（`meta.collector=snmp`）；community 必须显式配置；v3 用 `snmp_v3_*` 字段；支持 IPv6 字面量/主机名 |
| `netops online-batch [--inventory f] [--workers 4] [--timeout 秒] [--hard-timeout 秒 \| --batch-timeout 秒] [--device-timeout 秒 \| --per-device-timeout 秒] [--action-table t] [--out f.json]` | inventory 多台设备并发采集 + 逐台诊断，输出 `netops.online-batch.v1` 汇总（单台失败 item `ok=false` 不影响其余；有失败/取消/超时退出码 1；`--timeout` 仅连接超时，`--hard-timeout` 为整批总墙钟预算，`--device-timeout` 为单设备独立预算；Ctrl+C 优雅取消；只读不写 incidents） |
| `netops trend [--days 7] [--exclude-retests] [--out f.json]` | 巡检趋势：最近 N 天 vs 上一周期（JSON 含 `summary_text`；`--exclude-retests` 排除复测记录） |
| `netops doctor [--out f.json]` | 环境/交付检查 → `netops.delivery.v1`（Npcap 状态与指引、日志可写、配置/清单、scapy、管理员） |
| `netops batch <cfg1> <cfg2> ... [--intent-file b] [--intent-dir d] [--out f.json]` | 批量分析多份配置并输出 `netops.batch.v1` 汇总（每项含 `problems` / `compliance` / `overview`；`--intent-dir` 按设备名自动选择基线） |
| `netops capture --iface WLAN --filter "tcp port 443" --count 1000 --timeout 15 --out x.pcapng [--result-file r.json]` | 实时抓包（Npcap + scapy），输出标准 pcapng |
| `netops analyze-pcap <file> [--target host:port] [--max-packets N] [--dns-slow-ms N] [--tcp-slow-ms N] [--raw-auto-min-bytes N] [--tls-keylog PATH]` | 离线 pcap/pcapng 分析 → `pcap-evidence.v1`；阈值缺省取 `config.pcap`，再退回 500/1000ms/512KiB；`--tls-keylog` 传入用户 SSLKEYLOGFILE 时额外解密匹配的 TLS 1.2 AES-GCM 明文 |
| `netops decide <evidence.json \| -> [--action-table t.json]` | 证据 → `decision.v1`（`schema/decision.v1.json`） |
| `netops run --once [--dry-run] [--device-config f] [--intent-dir d] [--pcap-file f] [--capture]` | 采集 → 决策 → 写 `logs/incidents/<id>.json` 与 `logs/audit.jsonl` |
| `netops run --watch 300` | 常驻轮询（文件锁 `netops/.lock`） |
| `netops apply <incident_id> [--confirm] [--dry-run]` | **执行层**：仅白名单动作；不带 `--confirm` 一律拒绝；`--dry-run` 只预览。结果写入 incident 的 `execution` 字段 |
| `netops report <incident_id>` | 导出独立 HTML 诊断报告到 `logs/reports/<id>.html` |
| `netops retest <incident_id>` | 对已有记录重新采集/解析证据并重跑决策（只读）；生成一条 `trigger=retest` 新记录，原记录追加 `retests` 摘要与前后结论对比 |
| `netops rollback <incident_id\|backup.json> [--confirm] [--dry-run]` | 按执行备份恢复系统代理设置；与 `apply` 一样必须带 `--confirm`，`--dry-run` 只预览备份内容 |
| `netops bundle <incident_id> [--out-dir dir]` | 导出诊断包 ZIP 到 `logs/bundles/`：HTML 报告 + incident/证据 JSON + pcap 附件 + 执行备份 + 审计片段 + 关联复测记录 + README。导出副本自动脱敏已知 secret（`manifest.json` 记录 `redaction` 统计）；pcap 附件原样、不脱敏，分享前请核对 |
| `netops rotate [--max-incidents 500] [--max-audit-lines 5000]` | 清理旧记录与审计日志 |
| `netops update [--check] [--download DIR] [--install [--silent]] [--json] [--timeout S]` | 检查 GitHub Releases；`--download` 下载 zip 并 SHA-256 校验；`--install` 下载 **Setup** 并校验后启动安装器（`--silent` 传 `/VERYSILENT /SUPPRESSMSGBOXES /NORESTART`）；仅显式 `--install` 才运行，绝不自动更新 |
| `netops web [--host 127.0.0.1] [--port 8765] [--days 7]` | 只读本机 Web 控制台（HTML 摘要 + `/api/trend` + `/api/incidents` + `/api/netstat` + `/healthz`；GET/HEAD） |
| `netops netstat [--top N] [--watch 秒] [--count N] [--connections] [--json] [--out f]` | 只读按进程 TCP 连接/吞吐：IPv4+IPv6 连接 + 进程名；`--watch` 连续采样得系统级实时吞吐；每连接字节仅在 `GetPerTcpConnectionEStats` 通过合理性校验时显示 |

`collect` 与 `online-batch` 共有 SNMP 覆盖参数：`--snmp-version {1,2c,3}`、`--snmp-port`、`--snmp-timeout`、`--snmp-retries`、`--snmp-bulk-size`、`--snmp-v3-user`、`--snmp-v3-auth-protocol`、`--snmp-v3-auth-password`、`--snmp-v3-priv-protocol`、`--snmp-v3-priv-password`、`--snmp-v3-context`（显式 CLI 值优先于 inventory 字段）。

**打包版命令行**：安装包/绿色包同目录附带 `NetOpsCLI.exe`（console 子系统，与 `python -m netops` 参数/退出码一致；由 `packaging/build_cli.ps1` 构建并合并进 onedir 的 `_internal`，共享依赖）。常用：`NetOpsCLI.exe doctor --out doctor.json`、`trend --days 7 --out trend.json`、`online-batch --workers 4 --out batch.json`、`analyze-pcap cap.pcapng --out ev.json`、`batch cfg1 cfg2 --out batch.json`、`bundle <id>`、`retest <id>`。默认读取程序目录下 `netops\config.json`/`netops\inventory.json`；建议用 `--out` 输出 UTF-8 JSON（旧 GBK 控制台会把 ✓ 降级）。

## 动作码表 `netops/action_codes.json`

格式见 `action_codes.schema.json` / `action_codes.example.json`。`category` 必须与 `diagnosis` 完全一致；命中后动作码、参数、回滚说明进入决策；`action_params` 只透传 `params_schema.properties` 中出现的键。未提供表或类别未覆盖时输出 `ESCALATE`，不编造动作码。`advice` 默认按诊断类别内置（`decide/advice.py`），条目可用 `"advice": ["..."]` 覆盖。

### 执行层（Phase 2）支持的动作

| 动作码 | 行为 | 备份/回滚 |
|---|---|---|
| `ACT_NOOP` | 无需处置 | 无 |
| `ACT_DNS_REPAIR` | `ipconfig /flushdns`，随后验证探测域名可解析 | 清缓存无需回滚 |
| `ACT_PROXY_FIX` | 备份后关闭系统代理（ProxyEnable=0）、删除用户级代理环境变量，并验证；变更后刷新 WinINet 并广播 WM_SETTINGCHANGE（`Windows Settings\Internet Settings` / `Environment`），让资源管理器和新启动进程尽快感知（已打开的程序可能仍需重启） | 备份到 `logs/backups/<ts>-ACT_PROXY_FIX.json`；验证失败自动恢复，也可 `rollback(backup_file)` |

其它动作码（如设备配置类、抓包排查类）`apply` 返回 `not_supported`，按处理建议人工处理。执行层从不向网络设备下发配置命令。

每次 `apply`（CLI 或 GUI 确认执行）都会把结果追加到 incident 的 `execution_log` 执行时间线（兼容旧字段 `execution`）；`retest` 生成 `trigger=retest` 的新记录并把摘要追加到原记录 `retests`；`rollback` 支持按记录 id 或备份 JSON 路径恢复（`--confirm` 才执行；`--dry-run` 只预览备份中的 `wininet`/`env`）。

## 设备厂家支持

`collect --device --config-file`、`batch`、界面「交换机 / 路由器」自动识别厂家（`netops/device/`）：

| 厂家/系统 | 识别特征 | 支持内容 |
|---|---|---|
| 华为 VRP | `sysname`、`Vlanif`、`port trunk allow-pass` | VLAN、Vlanif、Trunk/access、STP、Eth-Trunk、子接口、路由 |
| H3C Comware（v5/v7） | `Comware`、`port trunk permit vlan`、`Vlan-interface` | 同上（含 `permit vlan`） |
| 思科 IOS / IOS-XE | `hostname`、`switchport`、`ip route`、`router ospf/bgp` | VLAN、Trunk(native/allowed/add/remove)、access、路由口、shutdown、路由 |
| 锐捷 RGOS | `Ruijie`/`RGOS` | 同思科；RGOS 11.4 实测：`vlan range`、隐含 access、默认全放通 Trunk、全局 `no spanning-tree`、RGOS 两列空格式 `show ip interface brief` |
| 中兴 ZXROS | `ZTE`/`ZXR10`/`gei_x/y`、`switchport trunk vlan` | 端口/VLAN/Trunk/access/STP、smartgroup、路由 |
| Juniper Junos | `set ...` 或块状 `{ }` 配置 | set 与 brace 两种格式：接口/单元、inet 地址、ether-switching、路由 |
| 通用兜底 | 以上均不匹配 | 尽力解析主机名、接口地址、shutdown、路由 |

在线采集可在 `inventory.json` 每台设备指定 `"vendor"`（默认 `huawei_vrp`），按厂家选择只读命令并禁用分页；单会话失败时回退逐命令会话。

## 配置合规检查（安全基线，仅建议）

设备证据的 `security` 段由 `netops/device/compliance.py::parse_security` 从原始配置文本提取；`analysis.config_compliance(ev)` 返回 `[{id,severity,title,detail,advice,commands}]`。检查项：

| id | 严重度 | 说明 |
|---|---|---|
| `telnet` | error | 启用 Telnet 明文管理（服务或 VTY `transport input telnet/all`、`protocol inbound telnet/all`） |
| `snmp_community` | warning | 配置 SNMP v1/v2c 团体名（`snmp-agent community` / `snmp-server community` 等）；发现 v3 时提示迁移 |
| `http_plain` | warning | 明文 HTTP 管理入口（`http server enable`、`ip http server`、本地用户 `service-type ... http` 等） |
| `plaintext_password` | error | 口令以明文/可逆方式保存（`password simple/cipher`、`username ... password` 等，输出已脱敏） |
| `weak_password_policy` | warning | `password history record number 0` / `password expire 0` 等弱口令策略 |
| `management_vlan` | warning | 管理三层接口位于默认 VLAN 1 |
| `trunk_overpermit` | warning | Trunk 放通 `all` 或 ≥128 个 VLAN |
| `stp_guard` | note | 存在 access 端口但未发现 BPDU 防护/边缘端口配置 |

合规检查是**独立建议**（不改变 `config_problems` 和 `decision` 诊断结论）；旧证据没有 `security` 段时只做接口类检查（`management_vlan`/`trunk_overpermit`/`stp_guard`）。`commands` 仅是建议命令文本（按厂家给出，含 `<占位符>`），需人工核对后在设备上执行，程序不会下发任何设备命令。

### 多基线自动选择与接口名归一化

- `netops/device/baselines.py`：`discover_baselines` / `load_baseline` / `select_baseline`。`collect --intent-dir`、`batch --intent-dir` 与界面「基线目录…」都可传入目录；按 **设备名精确匹配 → 同厂家唯一候选 → 唯一候选** 的顺序选择基线，结果写入 `ev["intent"]`（`auto: true` / `matched_by` / `candidates`）；匹配不到会在 `errors` 记录 `section=intent` 并跳过漂移比对。
- `netops/device/names.py`：`canonical_ifname` / `canonical_interface_map` 把 `GigabitEthernet1/0/1` / `GE1/0/1` / `Gi1/0/1` 归一成 `ge1/0/1`（Eth-Trunk/Bridge-Aggregation/Port-channel→`agg`、Vlanif/Vlan-interface/Vlan→`vlanif` 等；Juniper `ge-0/0/0` 保持独立），漂移规则与 `analysis.intent_diffs` 都用它匹配接口名。

## 诊断类别

- 端点：正常、DNS 解析失败、代理配置漂移、单接口链路抖动、路由不可达、上游不可达、未知
- 设备：设备端口 Down、VLAN/Trunk 配置不一致、STP 配置风险、接口错包/丢包、路由配置缺失、配置漂移、设备管理面不可达、未知
- 抓包：DNS 解析失败、TCP 握手无响应、TLS 握手失败、连接被重置、二层网关不可达、链路质量差（丢包/重传）、未知

合并多源证据时按 端点 → 设备 → 抓包 取根因；冲突时 `confidence` 降为 medium 并记录 `conflict:`。证据不足一律 `ESCALATE`/`未知`。

## 数据与留存

- `netops/logs/incidents/<id>.json` + `<id>.meta.json`（状态/备注）、`execution_log`（执行时间线）、`retests`（复测摘要）、`audit.jsonl`、`pcap/`、`backups/`、`reports/`、`bundles/`（诊断包 ZIP）
- 界面打开历史页时自动 `rotate_logs`（默认保留 500 条记录、5000 行审计）；可用 `netops rotate` 手动执行
- HTML 报告自包含内联样式，所有字段转义，可直接发送给同事

## 性能与工程化

### 大 pcap 快速路径

- `netops/pcap/analyzer.py::analyze_pcap(path, target=None, max_packets=None, engine='auto', dns_slow_ms=None, tcp_slow_ms=None, raw_auto_min_bytes=None)`；`engine` 可取 `auto`（默认）/ `scapy` / `raw`（`fallback` 作为 raw 别名）。慢阈值默认 500/1000ms；`raw_auto_min_bytes` 默认 524288，也可用环境变量 `NETOPS_RAW_AUTO_MIN_BYTES`（显式参数 > env > 默认）；非正/非法值在读取抓包前报 `ValueError`。
- `auto` 规则：文件 ≥ `RAW_AUTO_MIN_BYTES`（512 KiB，经典 pcap linktype 1 或 pcapng 所有接口 linktype 1）→ 纯 Python 解析（`meta.engine='raw'`）；否则走 scapy（`meta.engine='scapy'`）。`_analyze_fallback` 保持 `meta.engine='fallback'` 兼容旧测试。
- raw 路径已与 scapy 对齐：IPv4/IPv6 DNS（A/AAAA/CNAME、耗时）、TLS 握手/告警与原因细化、TCP 健康（retrans/dup_ack/zero_window 及专家锚点）、ARP 请求/应答/未应答/冲突、ICMP unreachable、mDNS 计数、慢流/建连 RTT、`target` 过滤与 `max_packets`；`netops/pcap/reader.py` 改为流式读取（不整文件 `read_bytes`），修复 pcapng 默认 tsresol（10^-6）/二进制 tsresol/if_tsoffset/大端区块。
- 基准（本机）：100k 合成 TCP 包（7.8MB）scapy 22.3s → auto raw **约 1.0s（≈98k pkt/s，约 22×）**；真实 1.09MB pcapng 1146 包 scapy 1.2s（含 import）/warm 0.31s → raw/auto **约 0.02s**；10.8MB 20,894 包实录 scapy 5.61s → raw 0.28s；与 scapy 归一化完整证据对比 13 个真实抓包 + 合成/实录样本 0 diff。
- 基准工具：`python scripts/bench_pcap.py --packets 100000 --engine auto --repeat 3 --json`（默认 20k；`--file` 可测已有抓包；`--engine auto|scapy|raw`）。

### GUI 拆分（原 `app.py` 2879 行 → 603 行核心）

- `netops/gui/widgets.py`（352 行）：配色/字体、DPI/图标 helper、`_btn/_entry/_check/_text_editor`、`ScrollFrame`、`DecisionCard`。
- 页面 mixin：`pages_home.py`（269）、`pages_endpoint.py`（63）、`pages_device.py`（416）、`pages_pcap.py`（584）、`pages_history.py`（473）、`pages_settings.py`（265）；`App` 继承 6 个 mixin；`app.py` 保留 `__init__`/导航/后台任务/配置/向导与托盘接线/`main()`。
- 兼容：`netops.gui.app` 继续 re-export 全部常量/helpers/`ScrollFrame`/`DecisionCard`；`mock.patch('netops.gui.app.messagebox.*')`、`filedialog`、`simpledialog`、`load_config` 仍生效；`test_gui_split.py` 9 项守卫：**115 个方法** + 2 个类 + 8 个函数冻结为 `netops/tests/fixtures/gui_split_baseline.json` 的 AST sha256 基线（0.2.0 加固后 110 → 0.2.1 的 112 → 0.3.0 的 115：新增 `_open_inventory_dialog`、`_online_device_timeout_value`、`_check_update` 并重算相关方法哈希）。

### CI 与覆盖率

- `.github/workflows/ci.yml`（2026-12-21 晚重构，Actions Node24：checkout@v7 / setup-python@v7 / upload-artifact@v7 / download-artifact@v8）：`push` / `pull_request` / `workflow_dispatch`；`windows-latest` + Python 3.13。
  - **`Tests and coverage`**：`pip install -r requirements-dev.txt` → `pwsh -NoProfile -File scripts/ci.ps1`；上传 `artifacts/coverage.xml`、`htmlcov/`、`doctor.json`、`artifacts/sbom.cdx.json`（`continue-on-error: true`，账号配额不足不阻断）。
  - **`Build and installer`**：安装 Inno Setup 6.7.3（官方 release 安装包，SHA256 固定）→ `pip install -r requirements-build.txt` → `pwsh -NoProfile -File build_dist.ps1 -NoSign` → 校验 zip/NetOps.exe/NetOpsCLI.exe/Setup/SHA256SUMS → 运行 `test_installer_assets`（2 项产物测试不再 skip）+ `test_signing_assets` → 上传 `netops-windows-build` 产物（continue-on-error）。
- 本地等价：`pwsh -NoProfile -ExecutionPolicy Bypass -File scripts\ci.ps1`：compile check → JSON 资产 parse → **ruff** → **mypy** → 测试+覆盖率（`scripts/coverage.ps1`，**branch 已启用**）→ **SBOM**（`scripts/make_sbom.py`）→ `netops --help` → `netops doctor --out artifacts/doctor.json`。`coverage.ps1` 支持 `-FailUnder`（默认 75）和 `-NoHtml/-NoXml`。
- 覆盖率配置 `.coveragerc`：`source=netops`，`omit=netops/tests/*`，`branch=True`，`fail_under=75`；当前 **1257 项测试（48 个文件）**；本地全量 1257 OK；覆盖率 **83.72% line / 78.78% branch（combined 82.40%）**：16,947 stmts / 2,759 miss、6,150 branches / 1,305 miss。`ruff check .`（E9/F）与 `mypy`（config/names/trend）通过；`artifacts/sbom.cdx.json`（CycloneDX 1.5，23 组件本地 / CI dev 环境约 10 个）。
- **硬件抓包测试与管道挂起（根因已隔离）**：`test_capture_live.py` 的 3 项硬件 sniff 用例在**子 Python 进程**执行（`stdout=DEVNULL, stderr=DEVNULL, timeout=45~60`）；`scripts/coverage.ps1` 不设 `NETOPS_SKIP_LIVE_HW`，本地全跑；`NETOPS_SKIP_LIVE_HW=1` 仅作紧急跳过开关。托管 runner 无 Npcap → 3 项 skip；`test_pcap_analyzer` 的 real-sample 测试需设置 `NETOPS_REAL_SAMPLE`（本地默认 `netops/logs/pcap/real-sample.pcapng`，被 gitignore），托管无样本 → 1 项 skip。
- `.github/workflows/release.yml`：**手动** `workflow_dispatch`（`tag`、可选 `version`、`publish` 默认 false、`prerelease` 默认 true）。校验 tag 语义/版本一致/main 来源；`SIGN_PFX_BASE64`+`SIGN_PFX_PASSWORD` 同时存在则用 PFX 签名并要求 Authenticode `Valid`，否则 unsigned 构建；上传 zip/Setup/SHA256SUMS/LICENSE artifact；仅 `publish=true` 才用 `gh release create` 发布（拒绝覆盖 `v0.1.0`）。当前没有配置签名 secrets。
- `requirements-dev.txt`：`scapy==2.8.0`、`coverage==7.18.0`、`pywin32==312`、`PyYAML==6.0.5`、`ruff==0.17.5`、`mypy==1.20.2`、`cryptography==50.0.2`（SNMPv3 AES）；`requirements-build.txt` 另加 `pyinstaller==6.22.3`、`pillow==13.0.0`、`cryptography==50.0.2`、`bcrypt==5.1.0`、`zstandard==0.26.0`。`.gitignore` 还忽略 `netops/known_hosts(.old)`、`NetOps.spec`、`artifacts/`。
- **托管 CI 结果**：0.2.0 候选 commit `321ab6c` → [run 50813310134](https://github.com/guoyu901010/NetOps/actions/runs/50813310134) **success**：`Tests and coverage`（855 OK skipped=4、coverage 80%）+ `Build and installer`（Inno 6.7.3、855 OK、zip/Setup 校验、21 项安装器/签名/工程测试 OK、artifact 上传成功）。托管踩坑与修复见 `HANDOVER.md` §23.10；`v0.1.0` 旧 tag 已重新清洗并修复（d7fe669）。
- **v0.2.0 发布 CI（2026-12-22）**：发布 commit `fcc7979` → [run 50939861762](https://github.com/guoyu901010/NetOps/actions/runs/50939861762) **success**；tag `v0.2.0` → [run 50940367195](https://github.com/guoyu901010/NetOps/actions/runs/50940367195) **success**；合并 Dependabot PR #5 后 main `3e4f6e5` → [run 50941917558](https://github.com/guoyu901010/NetOps/actions/runs/50941917558) **success**。v0.2.0 pre-release（自签 dev cert）与资产：<https://github.com/guoyu901010/NetOps/releases/tag/v0.2.0>；release 细节见 `HANDOVER.md` §24。
- **本轮改进 CI（2026-12-22，commit `5962c65`）**：[run 50952407070](https://github.com/guoyu901010/NetOps/actions/runs/50952407070) **success**（test `Ran 864 — OK (skipped=4)`、`TOTAL 11846 2251 81%`；build Pillow 13.0.0 + 21 项资产测试 OK）。
- **v0.2.1 发布 CI（2026-12-22）**：发布 commit `741e621` → [run 50960874628](https://github.com/guoyu901010/NetOps/actions/runs/50960874628) **success**；tag `v0.2.1` → [run 50961503554](https://github.com/guoyu901010/NetOps/actions/runs/50961503554) **success**（test `Ran 877 — OK (skipped=4)`、`TOTAL 11871 2251 81%`；build 22 项资产测试 OK）。v0.2.1 pre-release（自签 dev cert）与资产：<https://github.com/guoyu901010/NetOps/releases/tag/v0.2.1>。
- **v0.3.0 发布 CI（2026-12-22）**：发布 commit `fbaf801` → [run 51054945522](https://github.com/guoyu901010/NetOps/actions/runs/51054945522) **success**；tag `v0.3.0` → [run 51055724493](https://github.com/guoyu901010/NetOps/actions/runs/51055724493) **success**（test `Ran 1104 — OK (skipped=4)`、`TOTAL 15058 2590 5354 773 81%`；build 22 项资产测试 OK）。v0.3.0 pre-release（自签 dev cert）与资产：<https://github.com/guoyu901010/NetOps/releases/tag/v0.3.0>。首次 `0c9f5d9` 的 hosted test job 因 requirements-dev 缺 cryptography 失败（51053856531），`ca28747`/`fbaf801` 补 `cryptography==50.0.2` 后绿。
- **v0.4.0 发布 CI（2026-12-22）**：发布 commit `420f37f` → [run 51070608457](https://github.com/guoyu901010/NetOps/actions/runs/51070608457) **success**；tag `v0.4.0` → [run 51073512787](https://github.com/guoyu901010/NetOps/actions/runs/51073512787) **success**（test `Ran 1253 — OK (skipped=4)`；build 22 项资产测试 OK）。v0.4.0 pre-release（自签 dev cert）与资产：<https://github.com/guoyu901010/NetOps/releases/tag/v0.4.0>。
- **v0.4.1 发布 CI（2026-12-23）**：发布 commit `272cf43` → [run 51236935097](https://github.com/guoyu901010/NetOps/actions/runs/51236935097) **success**；tag `v0.4.1` → [run 51237897460](https://github.com/guoyu901010/NetOps/actions/runs/51237897460) **success**（两个 job 均 success）。v0.4.1 pre-release（自签 dev cert）：<https://github.com/guoyu901010/NetOps/releases/tag/v0.4.1>。

## 打包发布 / 安装 / 签名

前置：`pip install -r requirements-build.txt`（含 dev 依赖 + PyInstaller 6.22.3 / Pillow 13.0.0 + 传递依赖 pin）；安装器另需本机 Inno Setup 6.7.3（ISCC）。
根目录 `build_dist.cmd`（或 `pwsh -File build_dist.ps1 [-Python <path>] [-NoSign] [-SkipInstaller]`）一键：跑全量测试 → PyInstaller 构建 GUI（onedir、windowed、内嵌 scapy，图标 + 渲染的版本信息）→ 复制用户可编辑文件（`action_codes.json`、`inventory.example.json` 等）、`使用说明.txt`、**`LICENSE` + `THIRD_PARTY_NOTICES.md` + `licenses/scapy-GPL-2.0.txt`** → `packaging/build_cli.ps1` 构建控制台 `NetOpsCLI.exe` 并合并 `_internal` → 压缩 `dist/NetOps-v<version>-win64.zip` → `packaging/build_installer.ps1 -AppVersion <version>`（Inno Setup 6）生成 `dist/NetOps-Setup.exe` → 写 `dist/SHA256SUMS.txt`。`-SkipInstaller` 可跳过安装器；无 ISCC 时只警告不中断便携包构建。Python 解析顺序：`-Python` → `NETOPS_PY` → PATH `python` → `%LOCALAPPDATA%\Programs\Python\Python313\python.exe` → `%ProgramFiles%\Python313\python.exe`。

- **版本单一来源**：`netops/__init__.py::__version__`（当前 0.4.1）。`build_dist.ps1` 读取它并生成 `build/version_info.txt`（`packaging/version_info.txt` 为含 `@VERSION@/@VERSION4@/@VERSION_TUPLE@` 占位符的模板）、决定 zip 名，并把 `/DAppVersion=<version>` 传给 ISCC；`.iss` 内 `#define AppVersion "0.4.1"` 仅作独立运行 ISCC 的默认值，测试会核对它与 `__version__` 一致。改版本只需改 `__version__` 后重建（README/HANDOVER 文字可后补）。

- **安装器**：`packaging/NetOps.iss`（Per-user `PrivilegesRequired=lowest`，默认装到 `{localappdata}\Programs\NetOps`；开始菜单快捷方式默认、桌面快捷方式可选；卸载保留用户日志/配置；`InfoAfterFile=安装说明.txt`；完成页含 Npcap 未随包/OEM 说明）。安装器产物约 29.7 MB（含 NetOps.exe + NetOpsCLI.exe），使用 ChineseSimplified.isl 中文界面。
- **代码签名（本轮已签：自签开发证书）**：`packaging/sign_dist.ps1 -Pfx cert.pfx -PfxPassword *** [-TimestampUrl ...]` 或 `-Thumbprint <SHA1>`；有 signtool 用 signtool，否则用 Set-AuthenticodeSignature。`build_dist.ps1` 在打包前同时签 `NetOps.exe` + `NetOpsCLI.exe`，生成安装器后再签 `NetOps-Setup.exe`。
  - 当前交付物由自签证书 **CN=NetOps Local Code Signing**（SHA-1 `E25017A579FB7737661E099569D6A648E5D4B66D`，2026-12-21 ~ 2028-12-21）签名；公钥在 `packaging/dev-signing/NetOps-Local-CodeSigning.cer`（zip 内 `NetOps/dev-signing/` 也带一份）。
  - **本机信任已导入**：`scripts/install-dev-cert.ps1` 用 `certutil -user -addstore -f` 把公钥加入 CurrentUser\Root 与 TrustedPublisher（本机已实际跑通，无需人工确认 UI）；三个 exe 当前 `Get-AuthenticodeSignature` 状态均为 **`Valid`**，`sign_dist.ps1 -VerifyOnly` exit 0。**其他机器默认不受信任**（提示未知发布者；运行 zip 内 `dev-signing\install-dev-cert.ps1` 后可 Valid）——自签仍**不是**公开受信任签名。撤销：`dev-signing\uninstall-dev-cert.ps1`。
  - `build_dist.ps1` 在未传 `-SignPfx/-SignThumbprint` 时自动发现 `CN=NetOps Local Code Signing` 并用它签名（自签自动跳过 RFC 3161 时间戳）；`-NoSign` 强制不签；传商业 PFX/指纹时走真实证书与时间戳。**`dev-signing/` 仅在自签构建（自动/该指纹）或 `-IncludeDevSigning` 时复制进 zip/安装器；传商业 PFX/其它指纹时不会带开发证书**。证书丢失用 `scripts/new-dev-cert.ps1` 重建。
  - **可见桌面验收（2026-12-21）**：真实打包 exe 启动后自动弹出「首次使用向导」；已用 PrintWindow 截图确认向导/主界面渲染（`netops/logs/gui-desktop-onboarding.png`、`gui-desktop-main.png`）。Alt+F4/关闭 → 主窗口隐藏、进程存活（托盘生效）；找到隐藏托盘窗口 `NetOpsTrayIcon_<pid>_*`，发送菜单命令 100 → 主窗口恢复可见、101 → 进程退出清理。CUA 的 `getScreenshot` 对 Tk 窗口报 `NATIVE_OPERATION 0x80070057`，`click/pressKey` 未能激活 Tk 按钮（UIA Invoke 只设焦点）；因此向导按钮点击/`onboarding_done` 写入、GUI 抓包页鼠标流程仍由 headless/注入测试覆盖，未做真实鼠标点击。`NetOpsCLI.exe capture --timeout 4` 真实 Npcap 抓包冒烟成功（20 包 / pcapng 4212B）。
  - **对外正式发布仍需受信任的商业/组织证书**（当前环境无；自签仅内部试用）。拿到证书后的完整接入清单（PFX/指纹、验证、已测/未测）见 [`packaging/CERTIFICATES.md`](../packaging/CERTIFICATES.md)；`-SignPfx` 的 PowerShell fallback 路径已用一次性 PFX 副本实测 Valid，`signtool` 重复 `/fd` 参数已修。
  - **doctor 旧 GBK 控制台**：`✓` 现在降级为 GBK 可编码的 `√`（`_print_json` 映射 `✓/✔→√`、`✗/✘→×`，其余不兼容字符仍 `?`），不再显示 `? 正常`；`--out`/管道 UTF-8 JSON 不受影响。
- **Npcap 许可**：明确不随包分发。`netops/delivery.py` 通过 `System32/SysWOW64\wpcap.dll` 检测（含版本）；首次向导、设置页、抓包页「Npcap 安装指引」、`netops doctor` 均给出状态与官方下载引导（https://npcap.com/#download）。
- **首次运行**：`main()` 在 `gui.onboarding_done` 未置位时自动打开「首次使用向导」（`netops/gui/onboarding.py`）；完成/跳过写 `gui.onboarding_done=true`。托盘 `netops/gui/tray.py`（pywin32，可选；无 win32 时静默降级）；`main()` 设置 DPI 与窗口图标。
- **打包版自检**：`NetOps.exe --selftest`（在程序目录运行，生成 `selftest-report.json` 与 `selftest-trace.txt`；8 项含 `ops_modules`：online_batch/snmp/trend/delivery/onboarding/tray 已打包且可运行）。

## 目录结构

```
netops/
  cli.py config.py update.py webui.py audit.py history.py retest.py bundle.py trend.py delivery.py
  ../netops_cli_entry.py          打包版控制台入口（NetOpsCLI.exe）
  scripts/collect_endpoint.ps1     端点只读采集（兼容 PS 5.1 / 7）
  collect/endpoint.py device.py batch.py online_batch.py snmp.py snmp_v3.py snmp_l2.py probe.py
  device/  huawei_vrp h3c_comware cisco_ios ruijie(zte/juniper/generic/detect/registry/common)
              compliance.py（parse_security/compliance_findings）names.py（接口名归一化）baselines.py（多基线选择）
  capture/live.py                  实时抓包（可停止、过滤校验）
  pcap/reader.py（流式 pcap/pcapng 读取） analyzer.py（auto→raw 快速路径 / scapy / fallback） streams.py（帧记录/流重组/TLS 元数据）
  decide/table.py advice.py rules_*.py engine.py
  exec/executor.py                 白名单受控执行（确认/备份/验证/回滚）
  gui/ app.py（核心 603 行） widgets.py presenters.py inventory_dialog.py
        pages_home.py pages_endpoint.py pages_device.py pages_pcap.py pages_history.py pages_settings.py
        onboarding.py tray.py（pywin32 可选） smoke.py __main__.py
  schema/*.json                    数据契约
  tests/                           48 个 test_*.py（1257 项）+ fixtures
# 仓库根：README.md LICENSE CHANGELOG.md CONTRIBUTING.md SECURITY.md THIRD_PARTY_NOTICES.md HANDOVER.md docs/ARCHITECTURE.md
#          scripts/ci.ps1 coverage.ps1 bench_pcap.py install-dev-cert.ps1 uninstall-dev-cert.ps1 new-dev-cert.ps1
#                  netops_scheduled_check.ps1 register_netops_scheduled_task.ps1 unregister_netops_scheduled_task.ps1
#          .github/workflows/{ci.yml,release.yml} .github/{dependabot.yml,pull_request_template.md,ISSUE_TEMPLATE/}
#          packaging/（NetOps.iss build_installer.ps1 build_cli.ps1 sign_dist.ps1 version_info.txt netops.ico 安装说明.txt 使用说明.txt dev-signing/ licenses/ CERTIFICATES.md SIGNPATH.md SCHEDULING.md）
```

## 测试

```powershell
& $py -m netops.tests.make_fixtures
& $py -m unittest discover -s netops/tests -t . -v
```

当前 **1257 个用例（48 个测试文件）**：端点/设备/抓包/动作码表/冲突/覆盖度/厂家解析/SSH/漂移/批量/执行层/审计/历史/无头 GUI/交付体验；抓包覆盖专家锚点、IPv6 AAAA、DNS/TCP 耗时与慢流 Top、TLS 失败原因、回退 IPv6/TLS、异常卡片点击定位、大端/多 section/if_tsoffset、可配阈值；修复闭环、诊断包、合规检查、多基线、在线批量（硬超时/取消/进度/并发）、SNMP（GETBULK/IPv6/显式 community）、巡检趋势；安全（`test_security_hardening.py` 31 项：匿名化、bundle/报告/GUI 脱敏、SSH known_hosts）；定时巡检（`test_scheduled_tasks.py` 36 项）；工程化覆盖 `test_gui_split.py` 9 项（冻结 AST 基线，无 skip）、`test_engineering_assets.py` 41 项（CI/release workflow、Node24、无本机路径、Python 解析、定时脚本随包、ruff/mypy/SBOM）、`test_cli_entry.py` 12 项、`test_signing_assets.py` 6 项、`test_cli_console_encoding.py` 2 项。0.3.0 新增覆盖：SNMPv3/USM（`test_snmp_v3.py` 44 项）、GETBULK/L2/部分失败（`test_snmp.py` 132 项）、设备清单编辑器与连通性探测（`test_inventory_dialog.py`、`test_probe.py`）、pcap 帧/流（`test_pcap_raw.py`、`test_pcap_schema.py`、`test_pcap_frames_presenter.py`；`test_pcap_analyzer.py` 62 项）、单设备超时（`test_online_batch_timeout.py`）、`collect` 选设备（`test_collect_device_select.py`）、`update`/`web`（`test_update.py`、`test_webui.py`）、CLI SNMP 覆盖（`test_cli_snmp_flags.py`）。

## 0.2.x / 0.3.0 新增配置 / 运维速查

- **SSH 主机密钥**：`device.ssh_known_hosts`（默认 `netops/known_hosts`，相对 workspace；支持 `~`/绝对路径；inventory 单设备可覆盖）与 `device.ssh_host_key_checking`（默认 `accept-new`；`strict`/`yes`；`off`/`no` 仅隔离实验环境）。首次连接为 TOFU，请带外核对指纹；生产建议 `strict`。运行时文件已加入 `.gitignore`。
- **SNMP**：`snmp_community`/`community` 必填（v1/v2c；设备条目或 `cfg.snmp`/`cfg.device` 段）；`snmp_bulk_size` 默认 16（0=GETNEXT；v1 始终 GETNEXT；GETBULK tooBig/error-status 自动减半重试再回退）；`snmp_port`、`snmp_timeout`、`snmp_retries`、`snmp_version`（`1`/`2c`/`3`）同前。**SNMPv3**：`snmp_v3_user`（回退 `user`）、`snmp_v3_auth_protocol`（none/md5/sha/sha1/sha224/sha256/sha384/sha512）、`snmp_v3_auth_password`、`snmp_v3_priv_protocol`（none/aes/aes128/aes192/aes256/des；`des-cbc` 为 `des` 的别名，即 RFC 3414 DES-CBC；3DES 非标准，不支持）、`snmp_v3_priv_password`、`snmp_v3_context`。部分列失败 → `snmp["warnings"]`/顶层 `warnings`，不降级。Q-BRIDGE 结果：`interfaces[].pvid/allow_pass/stp`、顶层 `vlans`/`vlan_details`/`stp.disabled_ports`。
- **在线批量**：`--hard-timeout`/`--batch-timeout`、`--device-timeout`/`--per-device-timeout`；核心 `collect_online_many(..., hard_timeout_s=, per_device_timeout_s=, cancel_event=, cancel_cb=, progress_cb=)`；结果 `per_device_timeout_s`/`hard_timed_out`/`per_device_timed_out`，单设备超时项 `timeout_scope="per_device"`；GUI 并发 1..16、整批硬超时/单设备超时输入、进度、取消、设备清单编辑器与连通性测试。
- **0.3.0 更新 / Web**：`netops update [--check] [--download DIR] [--json]`；设置页「检查更新…」；`netops web [--host 127.0.0.1] [--port 8765] [--days 7]`（只读；`/api/trend`、`/api/incidents`、`/healthz`）。
- **抓包阈值**：`config.pcap.dns_slow_ms` / `pcap.tcp_slow_ms` / `pcap.raw_auto_min_bytes`；CLI `analyze-pcap`/`run` 的 `--dns-slow-ms` / `--tcp-slow-ms` / `--raw-auto-min-bytes`；环境变量 `NETOPS_RAW_AUTO_MIN_BYTES`（auto 引擎时生效）；`analyze_pcap(...)` 同名参数。GUI 抓包页有同名阈值输入（默认取 `config.pcap` / 内置默认，仅本次运行生效，不写回 config）。
- **无人值守**：见 [`packaging/SCHEDULING.md`](../packaging/SCHEDULING.md)（`scripts/netops_scheduled_check.ps1`、`register_netops_scheduled_task.ps1`、`unregister_netops_scheduled_task.ps1`；退出码 0 健康 / 1 需关注 / 2 错误 / 3 锁占用跳过）。脚本与 `SCHEDULING.md` 现随 zip/安装器分发（程序目录 `scripts` 子目录 + `SCHEDULING.md`；安装版 `%LOCALAPPDATA%\Programs\NetOps\scripts\`）。
- **脱敏范围**：`bundle` ZIP、独立 HTML 报告、GUI 展示、`collect_from_file` 的 `intent.config` 与新采集的 security 段均已脱敏；`pcap` 附件原样、不脱敏（`manifest.json` 标记 `pcap_attachment_redacted: false`）；本地原始 incident/audit 仍保留原文。

## 许可

[MIT](../LICENSE) © 2026 NetOps。第三方依赖保留各自许可（scapy GPL-2.0、pywin32 PSF、Pillow HPND 等）。
