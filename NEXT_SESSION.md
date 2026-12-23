# NetOps 新会话交接（2026-12-23 14:24 Asia/Shanghai）

> **新会话先读这一页。** 完整历史在 [HANDOVER.md](HANDOVER.md)（最新 **§32：上下文压缩说明**；§31：v0.4.1、真机后续收尾；§30：真机首轮）。真实设备证据、原始配置与凭据只在 gitignored 的 `artifacts/real-device/` 与 `netops/inventory.json`——**绝不提交/外传**。

## 0. 现在状态

- **v0.4.1 pre-release 已发布（自签）**：<https://github.com/guoyu901010/NetOps/releases/tag/v0.4.1>（release id `493963638`）；tag `v0.4.1` → **`272cf43`**（`Release v0.4.1: RGOS 11.4 real-device fixes and down-port tuning`），annotated tag object `148114215dfc71023b9bf09af879f183c8765e87`。
- 发布后还有 docs/handover commits（**本页所在 commit 为最新 main**，以 `git log -1` 为准；remote main 已更新）。工作树应干净：先 `git status --short`。
- **测试 / CI**：1257 tests / 48 files；本地 `scripts/ci.ps1` PASS；覆盖率 **83.72% line / 78.78% branch（combined 82.40%）**（16,947 stmts / 2,759 miss；6,150 branches / 1,305 miss）。托管 CI：main `272cf43` → run [51236935097](https://github.com/guoyu901010/NetOps/actions/runs/51236935097) **success**（test + build jobs）；tag `v0.4.1` → run [51237897460](https://github.com/guoyu901010/NetOps/actions/runs/51237897460) **success**。
- **真机这轮全部收尾**：锐捷 S5750V2-48GT4XS-L / RGOS 11.4(1)B73；只读 SNMP 条目已**写入启动配置**；真实 SNMP `probe_device`/`collect --device --snmp`/`online-batch` 成功；源码 GUI 用真实 Tk 控件链路验收成功；端口 Down 噪声已修。
- **最新（13:12）无代码/配置改动**：用户问「上下文又自动压缩了？老自动压缩是为什么」；只读查了 DSH 0.3.0-rc.4 文档、profile 与当前 session 日志。记录见 HANDOVER §32：实际发生的是 `compaction/prune`（裁剪旧工具输出），不是摘要式 compaction；触发阈值约 550,464 tokens（1M − 384k maxTokens − 65,536 headroom）。未调整模型/压缩设置；新会话是新上下文，不会继承这份累积。
- **最新（14:24）文档口径修正 + 全量 CI 复跑（无代码/版本/Release 改动）**：只改 `SECURITY.md`（SNMP 实际支持 v1/v2c/v3 只读 GET/GETNEXT/v2c GETBULK，无 SET；USM noAuthNoPriv/authNoPriv/authPriv，MD5/SHA-1/SHA-2，AES-128/192/256 与 RFC 3414 DES-CBC，3DES 不支持；v3 凭据只存本地、不写 evidence；签名说明 v0.1.0→当前 v0.4.1 自签 pre-release）和 `netops/README.md`（SNMP 速查补 `des`/`des-cbc`，删「DES 暂不支持」），并在 CHANGELOG `[Unreleased]` 记录。`pwsh -NoProfile -ExecutionPolicy Bypass -File scripts\ci.ps1` **exit 0 / CI PASSED**：1257 tests passed（coverage 下 95.46s）；coverage **83.72% line（14188/16947）/ 78.78% branch（4845/6150）/ combined 82.40%**；compile、ruff、mypy（3 files）、JSON（12 files）、CLI `--help`、doctor（7 checks，npcap installed）、SBOM（CycloneDX 1.5，23 components）全过。日志在 `artifacts/ci-docs-2026-12-23.log`（gitignored）。详见 HANDOVER §33。

## 1. v0.4.1 资产（API digest 与本地一致）

| 资产 | 大小 (B) | SHA-256 |
|---|---:|---|
| `NetOps-v0.4.1-win64.zip`（1411 entries） | 34,249,239 | `9d7cb4c8265a63208e79037e1e6d96777b81641865593d7ac434b8ced6400c6a` |
| `NetOps-Setup.exe` | 30,548,040 | `2308b2d521cceaa40dac7794a3b55834440005b76721f1ea5f36e706a16924e0` |
| `SHA256SUMS.txt` | 175 | — |
| `LICENSE` | 1,084 | — |

- zip 内 `NetOps.exe` 8,834,008 B；`NetOpsCLI.exe` 8,560,264 B；FileVersion **0.4.1.0**；`NetOpsCLI --version` = `netops 0.4.1`；三 exe + Setup Authenticode **Valid**（`CN=NetOps Local Code Signing`，自签开发证书，非公开受信）。
- 解压 selftest **8/8**；silent install rc=0 → installed selftest 8/8 → silent uninstall rc=0（只余测试自写 JSON，已删临时目录）。
- 旧 v0.4.0 dist 已移到 `C:\Temp\netops-dist-0.4.0-backup`（`%TEMP%` 在本机是 C:\Temp）。旧 releases 保留；新 installer 用 Inno Setup 6.7.3。

## 2. 真机访问 / 配置现状（保密！）

- `netops/inventory.json`（gitignored，本机）= 这台真机：vendor `ruijie_rgos`，protocol `snmp`，v2c，随机生成的**只读 community**，port 161/timeout 2.0/retries 1/bulk 16。community 明文只在 `netops/inventory.json` 和 `artifacts/real-device/snmp-community.secret`；**不要打印/提交/外传**。
- 用户明确授权后加了 1 条只读 SNMP community；后来用户说「一次性都做完」，已 `write memory` 持久化。写前备份 `artifacts/real-device/pre-save/`，写后复核 `post-save/`：running 与 startup 规范化 body 均 271 行且**完全一致**，各 1 条 `snmp-server community <hidden> ro`。只读条目重启后应保留。
- 写前 diff 还有一个**先前就存在**的 `username` type-7 密文差异（running 当前值 = 第一次抓到的值；startup 更早值）；`write memory` 把当前 running 值固化到了 startup。现在无差异。备份可用于追溯；不要恢复旧 hash 以免改动当前登录凭据。
- 登录仍可使用之前给的账号/口令（**不要写进仓库/文档**）。同账号 enable 后 privilege 15；不需要再次获取。
- **NetOps 系统 OpenSSH SSH 路径仍不兼容这台旧 RGOS**：设备 TCP 23 关、22 开；只 offer 旧 KEX（group-exchange-sha1/group14-sha1/group1-sha1）+ `ssh-rsa` **768-bit** 主机密钥；账号口令 + enable 后 privilege 15，Paramiko 只可靠支持交互式 shell（`exec_command` 超时）。这是本次实测限制，SSH 传输层未修；不要假设 NetOps GUI 的 SSH 采集在这台可用。
- 只读兼容访问脚本：`artifacts/real-device/rgos_session.py`（gitignored）。仅进程内给 Paramiko 注册 group14-sha1 + ssh-rsa/SHA1，通过环境变量 `NETOPS_DEVICE_PASSWORD`/`NETOPS_ENABLE_PASSWORD` 读取口令，进入 enable 后只发 `terminal length 0` 与 `show ...`。**非产品代码**。
- **RGOS `?` help 会回放执行已完整命令行**：曾误加 `PLACEHOLDER` 后立即清掉。改配置前备份、命令明确、最后另开会话 `show running-config/show startup-config` 复核。终端输出默认分页；先 `terminal length 0`。长命令行回显会折行；关键命令后按空闲时间读完整回显，勿只看 prompt 正则。

## 3. 本轮完成的代码/功能改动（v0.4.1）

1. **RGOS 11.4 解析 6 类修复**（详见 HANDOVER §30.3）：`vlan range`（20 VLAN）；隐含 access（47 access + 5 trunk，0 差异）；裸 trunk 默认 `allow_pass=['all']`（5/5）；完整版本 `S5700V2L_RGOS 11.4(1)B73`；RGOS 两列 `show ip interface brief`（0→16 行）；全局 `no spanning-tree` → `stp.mode='disabled'` 并在概览/问题/诊断/检查行提示。
2. **端口 Down 降噪**：`netops/device/analysis.py::split_down_ports`；仅 **Trunk/聚合口** PHY/Protocol down → 高置信 `设备端口 Down` / `ACT_PORT_RECOVER`；access/角色未知物理 down → 提示级 `非关键端口无链路`（可能空闲接入）；VLANIF/Loopback 与 admin shutdown 排除。实机 SNMP `online-batch` 诊断从 `设备端口 Down` high 变为 **`接口错包/丢包` medium / `ACT_PORT_DIAG`**（Gi0/29 入 17 个错包；与 `show interfaces` 的 17 input errors / 2 CRC / 12654 dropped 一致）+ note 25 个非关键无链路口（24 真实 down 物理口 + Mg0）。
3. 测试：`test_device_vendors`/`test_config_analysis` 新增 RGOS 用例和 STP 用例；`test_snmp`、`test_online_batch` 改为 Trunk-down 才是 high，并新增 access/未知角色 down 仅 note 的测试。fixture `ruijie_rgos114_switch.txt` 为脱敏合成；vendor fixture 计数 13。
4. 版本 4 源 bump：`netops/__init__.py`、`netops/delivery.py` fallback、`packaging/NetOps.iss`、`packaging/build_cli.ps1` fallback → 0.4.1；CHANGELOG `[0.4.1] - 2026-12-23`；README/netops README 当前计数、覆盖率、release 资产/CI 行。

## 4. 真机在线 SNMP / GUI 验收证据

- 真机 SNMP（`artifacts/real-device/snmp-real-baseline.json` / `snmp-real-after-rulefix.json`）：errors=[]；warnings=1（`dot1qPvid` 无有效数据→link_type None，保守不猜）；vlans=20；interfaces=69（52 物理 + 15 VLAN + Mgmt + Null0）；52 物理口的 up/down 与速率与 `show interfaces status` 完全一致（up 28/down 24）。`online-batch-after-rulefix.json` summary total=1 ok=1 failed=0。
- **dot1qPvid 复核**：直接 `snmp_get` `.17.7.1.4.5.1.1.1`/`.1.1.1` 都返回 None，`snmp_walk_column(OID_DOT1Q_PVID)` 0 行；该固件确实没有可用标准 PVID，不是采集器漏读。在线 `link_type/pvid` 仍 None（warning 明确）。SNMP 也看不到全局 no-spanning-tree；接口名是 `ifName` 缩写 `Gi/Te/Vl/Nu` 且 collector 全 kind=physical。
- **GUI 验收（源码 v0.4.1）**：CUA 的 Windows PowerShell app 访问申请 `APP_ACCESS_TIMED_OUT`（用户未响应），未重试该 app；改用 `artifacts/real-device/gui_acceptance.py` 驱动真实 Tk 控件：设备页 →「设备清单…」→「测试连通性」→ 真实后台线程 → 结果 `ok=true, kind=snmp, 11ms`，标签成功；→「在线采集全部设备」→ 真实 `analyze_inventory` → 已处理 1/1、共 1 台成功 1 失败 0 正常 0 异常 1，diagnosis `接口错包/丢包` medium，问题含 error+note。窗口标题 `NetOps 网络诊断助手 v0.4.1（只读）`。证据：`gui-acceptance-result.json`、`gui-01-device-page.png`、`gui-02-inventory-probe.png`、`gui-03-online-batch.png`。**不是真实鼠标级输入**（审批超时）。
- 提醒：`gui-02` 截图的 ttk vendor/snmp_version 文字显示似空白，但 `cmb_vendor.get()=='ruijie_rgos'`、`cmb_snmp_version.get()=='2c'`、探真机成功；暂按渲染捕获问题记录，没定性。

## 5. 仍有限制 / 后续可选（非阻塞）

- 系统 OpenSSH SSH 路径对这台旧 RGOS 不可用（旧 KEX/768-bit host key/口令+交互 shell）；不建议把弱 SSH/明文口令 storage 加入产品。需要在线配置时用 SNMP + 离线原配置分析；要在线 Trunk/Access 需查厂商私有 MIB 补 PVID，或先有用户确认的端口规划/基线，别猜 link_type。
- 降噪后：本应在线但 link_type unknown 的 access 口 down 只到 note，可能漏高优先级；需要精准告警可加“重要口/规划基线”标记或历史比较，属于可选新功能。
- 已发布 v0.4.1 仍自签 pre-release；SignPath 暂缓；旧 release 保留；Pillow advisory 未变。真实鼠标级 GUI 验收未做（CUA 审批超时）。
- 若下一会话要继续：最值得做的是（a）用现有 inventory 让用户亲自打开 GUI 点一遍确认；（b）调查锐捷私有 MIB 的 PVID 能力；（c）如确需 SSH，再单独立项评估设备升级/硬件或安全 transport，不应默认改设备。

## 6. 关键文件

- 本地证据（全部 gitignored）：`artifacts/real-device/`（第 30/31 轮所有配置输出、before/after 证据、`integration-report.md`、`release-notes-v041.md`、`ci-v041-pre.log`、`build-v041.log`、GUI 截图/结果、`snmp-community.secret`、`rgos_session.py`、`github_api_push.py`）。
- 本地 secrets：`netops/inventory.json`（只读 community，本机生效且设备已持久化）。**不要提交 `netops/inventory.json`/`netops/known_hosts`/`artifacts/**`/raw running-config。**
- 源码：`netops/__init__.py`（0.4.1）、`netops/device/cisco_ios.py`、`netops/device/analysis.py`、`netops/decide/rules_device.py`、`netops/gui/presenters.py`、`netops/tests/test_device_vendors.py`、`netops/tests/test_config_analysis.py`、`netops/tests/test_snmp.py`、`netops/tests/test_online_batch.py`、fixture。
- 测试/CI：`python -m unittest discover -s netops/tests -t .`（1257，~83s）；`pwsh -NoProfile -ExecutionPolicy Bypass -File scripts\ci.ps1`（~4–5min，需无旧 dist 才能避免 `BuiltInstallerArtifactTests` 对旧 FileVersion 失败；旧 dist 已备份）。

## 7. 可直接对用户说的话

「v0.4.1 pre-release 已发布：真机 RGOS 11.4 的 6 类解析差异修了，端口 Down 降噪，真机只读 SNMP 已持久化，源码 GUI 真机验收通过，1257 tests + 本地 CI 通过，main/tag 托管 CI 成功。资产哈希/链接见 Release。仍不支持这台旧 RGOS 的系统 SSH；SNMP PVID 暂缺；这次 GUI 走的是真实 Tk 控件链路（CUA 审批超时，不是物理鼠标）。」
