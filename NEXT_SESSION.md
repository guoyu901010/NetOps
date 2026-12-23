# NetOps 新会话交接（2026-12-23 09:15 Asia/Shanghai）

> **新会话先读这一页。** 完整历史在 [HANDOVER.md](HANDOVER.md)（最新 **§28：v0.4.0 pre-release**；§27：v0.3.0；§26：v0.2.1；§25：…）。SignPath 申请草稿在 [packaging/SIGNPATH.md](packaging/SIGNPATH.md)。
> 用户轨迹：SignPath 暂缓、LICENSE © 2026 NetOps、真机联调留最后；「开始」→「继续」→「一次性都做完」→「真机联调放最后 还有什么要优化的 一次性优化完」→ 本轮 v0.4.0（§28）。

## 0. 新会话从这里开始（2026-12-23 09:15，先读这一节）

- **现在状态**：v0.4.0 已发布（pre-release，自签）；**代码冻结**。`main` = `decc781`（2026-12-23 handover commit；v0.4.0 发布 commit `420f37f`，前序 docs commit `ff65869`）；工作树干净；1253 tests 全绿；CI 全绿（main 51070608457、tag 51073512787、docs 51075413098、handover 51216636350）；未决 issue/PR = 0；Dependabot 只有 1 个 Pillow（构建期，无 fix）。
- **上一轮结论**（2026-12-23 09:12）：用户问「软件还有修的必要吗」→ 回复：无已知必修项，建议停止改代码、下一步真机联调 → 用户说「写交接文档 新会话继续」。
- **新会话建议动作**：
  1. `git log --oneline -3` + `git status` 确认状态（应为 `ff65869` 或其后 docs-only commit，工作树干净）。
  2. **不要**在没有新证据时继续堆功能；先问用户这轮要做什么（默认：真机联调）。
  3. 若做真机联调：先向用户要 **设备厂家/型号/OS 版本、管理 IP、只读 SSH 密钥账号（BatchMode，无交互密码）或 SNMP v1/v2c/v3 凭据、本机是否可达**；用 GUI「设备清单…」或 `netops/inventory.json` 填清单。
  4. 真机首轮命令见下面「真机联调快速开始」。
- **真机联调快速开始**（源码在仓库根；打包版把 `python -m netops` 换成 `NetOpsCLI.exe`；打包版 inventory 在程序目录 `netops\inventory.json`）：
  ```powershell
  python -m netops doctor --out artifacts\doctor.json
  python -m netops collect --device --device-index 1 --out artifacts\ssh-evidence.json
  python -m netops collect --device --snmp --device-index 1 --snmp-version 3 --out artifacts\snmp-evidence.json
  python -m netops online-batch --workers 2 --timeout 15 --device-timeout 60 --out artifacts\online-batch.json
  python -m netops netstat --top 10 --watch 2 --count 3
  ```
  GUI：设备页「设备清单…」→「测试连通性」→「在线采集全部设备」。验收看 `errors`/`warnings`、`meta.collector`、`interfaces`/`version`/`stp`/`vlans`/`link_type` 是否与设备实际一致；发现解析差异再按厂家模块补规则 + fixture。
- **若用户要更多功能**：现有 backlog 只剩可选边界（§2.3 / §4）；先确认值不值得做。

## 1. 一句话状态

- 仓库：公开 MIT，<https://github.com/guoyu901010/NetOps>。当前 `main` 为 **`decc781`**（2026-12-23 handover commit；v0.4.0 发布 commit 为 `420f37f`）；工作树干净；最新以 `git log -1` 为准。
- **v0.4.0 已发布为 GitHub pre-release**（release id `492925083`；tag `v0.4.0` → `420f37f`）：<https://github.com/guoyu901010/NetOps/releases/tag/v0.4.0>。**自签 dev cert，内部评估用，非公开受信。**
  - `NetOps-v0.4.0-win64.zip` **34,246,198 B** / SHA256 `017174c7b37de67577ff25d5e25b84faaa99c43ef4447c70d1eb405565d0ee42`；zip **1411 entries**
  - `NetOps-Setup.exe` **30,546,264 B** / SHA256 `566f3d555d81f58683e1ae7560bbfd4ec9bcc005b8a6c88489198023236aa6b5`
  - `SHA256SUMS.txt` 175 B；`LICENSE` 1,084 B
  - `NetOps.exe` 8,832,080 / `NetOpsCLI.exe` 8,558,432；FileVersion 0.4.0.0；三 exe Valid；解压 selftest 8/8；`NetOpsCLI --version` = netops 0.4.0；`--help` 含 `netstat` 与 `update --install`。
- **测试：1253 tests / 48 files**（1104 → 1253，+149；+2 文件：test_netusage.py、test_cli_netstat.py）；覆盖率 **83.69% line / 78.74% branch（combined 82.37%）**（line/branch/combined）。
- `ruff check .`（E9/F）通过；`mypy`（config.py、device/names.py、trend.py）通过；SBOM 由 CI 上传。
- 托管 CI：main `420f37f` → [51070608457](https://github.com/guoyu901010/NetOps/actions/runs/51070608457) **success**；tag `v0.4.0` → [51073512787](https://github.com/guoyu901010/NetOps/actions/runs/51073512787) **success**；docs `ff65869` → [51075413098](https://github.com/guoyu901010/NetOps/actions/runs/51075413098) **success**；handover `decc781` → [51216636350](https://github.com/guoyu901010/NetOps/actions/runs/51216636350) **success**。
- **`release.yml` workflow_dispatch 已实跑验证**：run [51062344192](https://github.com/guoyu901010/NetOps/actions/runs/51062344192)（ref v0.3.0，publish=false）→ build success / publish skipped，未创建 Release。
- 旧 0.3.0 dist 备份：`%TEMP%\netops-dist-0.3.0-backup`。旧 release（v0.1.0/v0.2.0/v0.2.1/v0.3.0）保留。**SignPath 仍暂缓未提交**；真机联调未做；Dependabot 仍 1 个 Pillow advisory（无 fix，构建期）。
- 安装器 silent 冒烟（v0.4.0）已通过（install rc=0、selftest 8/8、uninstall rc=0 且目录清除）。

## 2. 待确认 / 待办

1. **真机联调**（用户说放最后）：需真机 + 管理面可达 + 只读 SSH 密钥账号或 SNMP v1/v2c/v3 凭据 + `netops/inventory.json`（GUI 设备清单编辑器已支持 SNMP 高级/v3 字段与连通性测试）。
2. **SignPath（暂缓）**：README "Code signing policy" 已就绪；恢复时按 packaging/SIGNPATH.md 办。
3. 无其它已列 backlog。可选：旧 release 清理（未做，保留历史）；真实鼠标级 GUI 验收（Tk+CUA 限制）；TLS 1.3 keylog 解密 / ChaCha20 / CBC；每进程吞吐在支持 eStats 的机器上才有；SNMPv3 3DES（非标准）；Q-BRIDGE 动态表/link_type 更精细。
4. 1 个 Pillow advisory。

## 3. 本轮（v0.4.0，真机前的最后打磨）做了什么 — 摘要

Lead + 5 teammate（snmp-pro/snmp、inv-gui、pcap-pro、ops-cli、net-probe）完成 task-10..14；详见 HANDOVER §28：
- **SNMP**：SNMPv3 DES-CBC（RFC 3414：des/des-cbc；3DES 拒绝；pre-IV/salt/IV/padding、authPriv DES 全测试）；Q-BRIDGE link_type 保守推断（新增 untagged 表；access/trunk/None 规则）。
- **GUI**：设备清单新增 SNMP 高级字段（version/timeout/retries/bulk_size + v3 user/auth/priv/context；动态启用、空值不写、v3 降级丢弃、别名回填）；「检查更新…」改 是=下载+校验+启动安装器 / 否=打开 Release / 取消。
- **TLS（pcap）**：`tls.certificates`（≤8 叶优先）、`certificate_count`、`certificate_expired`；`analyze_pcap(..., tls_keylog=path)` + CLI `analyze-pcap --tls-keylog PATH`/`run --tls-keylog` 解密 TLS1.2 AES-GCM → `tls.decrypted_flows`、`tls.http_requests`、`tls.keylog_used`、`tls.keylog_note`（TLS1.3/ChaCha20/CBC 不支持；无 keylog 不解密）。
- **update**：`update --install [--silent]` + `prepare_installer`/`launch_installer`/`install_update`（下载 Setup、sha256 校验、启动安装器；仅显式 --install）。
- **netstat/吞吐**：新 `netops/netusage.py`（GetExtendedTcpTable IPv4+IPv6、进程名、GetIfTable2 系统吞吐、GetPerTcpConnectionEStats 严格 sanity 门）；CLI `netops netstat [--top] [--watch 秒] [--count] [--connections] [--json] [--out]`；Web `/api/netstat?top=10`。**本机 eStats 不支持（返回垃圾被拒）→ 只显示连接数+系统级吞吐并提示**。

## 4. 未做 / 已知限制（不要误称已完成）

- 真机联调未做（所有网络路径 mock/合成 agent）。
- TLS 解密仅 user SSLKEYLOGFILE 的 TLS1.2 AES-GCM；TLS1.3/ChaCha20/CBC/重协商不支持；证书不验签/不查吊销/不校验主机名；无 keylog 不解密。
- 按进程吞吐仅当系统 GetPerTcpConnectionEStats 可用且通过 sanity；本机不可用，只显示连接数+系统级吞吐。
- SNMPv3 DES 已支持；3DES 非标准不支持；Q-BRIDGE link_type 仅静态表（access+voice VLAN 可能判 trunk）。
- 自动更新需显式 `--install`/GUI「是」；启动安装器后不等待/不确认结果（可触发 UAC）；无静默自动更新/自替换。
- 旧 release 未清；SignPath 暂缓；真实鼠标级 GUI 验收未做；1 个 Pillow advisory；`test_gui_split` 115 方法。

## 5. 关键文件 / 命令 / 环境

- 工作目录：`C:\Users\guoyu\lobsterai\NetOps`；Python 3.13：`C:\Users\guoyu\AppData\Local\Programs\Python\Python313\python.exe`。已装 coverage 7.18.0 / PyYAML 6.0.5 / Pillow 13.0.0 / scapy 2.8.0 / pywin32 312 / ruff 0.17.5 / mypy 1.20.2 / cryptography 50.0.2。
- 全量测试：`python -m unittest discover -s netops/tests -t .`（~77 s 无覆盖率；1253 项）；本地 CI：`pwsh -NoProfile -ExecutionPolicy Bypass -File scripts\ci.ps1`（~4–5 min）。
- 重建：`pwsh -NoProfile -ExecutionPolicy Bypass -File .\build_dist.ps1`（~5–6 min）；版本变化前先移走旧 dist（本轮 `Move-Item dist %TEMP%\netops-dist-0.3.0-backup`）。
- 修改 GUI 方法：同步 `netops/tests/test_gui_split.py::EXPECTED_METHODS`（**115**）与 `netops/tests/fixtures/gui_split_baseline.json`（`hashlib.sha256(ast.dump(node).encode())`）。本轮改 `SettingsMixin._build_settings`/`_check_update`。
- 本轮新增/改：`netops/netusage.py`、`netops/tests/test_netusage.py`、`netops/tests/test_cli_netstat.py`、`netops/pcap/streams.py`（TLS 证书/keylog）、`netops/gui/inventory_dialog.py`（SNMP 高级字段）、`netops/update.py`（--install）、`netops/webui.py`（/api/netstat）、`netops/cli.py`（netstat + --tls-keylog + update --install）。
- GitHub：无 gh CLI；token 用 GCM `git credential fill`；账号 `guoyu901010`。**本地 git 代理 127.0.0.1:7890 常挂：push/fetch 用 `git -c http.proxy= -c https.proxy= ...`；网络抖动时重试即可**。本轮 docs commit 曾因 github.com 断连改走 GitHub Git Data API（blobs/trees/commits/PATCH ref）再 `git fetch origin main && git reset --hard origin/main`。
- 分支保护：required checks `Tests and coverage (Windows, Python 3.13)`、`Build and installer (Windows, Python 3.13)`（strict；enforce_admins=false）。流程：push main → 等 CI → tag → 等 tag CI → Release（本地 dev-signed 产物 + API 上传）。

## 6. 本轮踩坑（避免重复）

- **本地有 cryptography（build 依赖）而 CI test job 只装 requirements-dev** → v0.3.0 首轮 hosted 失败；已把 `cryptography==50.0.2` 加进 requirements-dev。任何测试 import 的新包都必须加到 requirements-dev。
- **CRLF 文本 replace 坑**：requirements-dev.txt/test_engineering_assets.py 是 CRLF；用 `\n` 的 `str.replace` 不命中（v0.3.0 `ca28747` 只提交 README 行，真正依赖在 `fbaf801`）。先 normalize 或用 `\r?\n`。
- **构建与 ci.ps1 别并发**；build 前移走旧 dist；build 会先跑全量测试（dist 缺失 → 4 skip），构建后 ci.ps1 0 skip。
- 本轮全量测试时间：无覆盖率 ~77s，ci.ps1 带覆盖率 ~4–5min。新增 pcap 证书/keylog 测试较重。
- `test_gui_split` 基线本轮只需更新 SettingsMixin 两个方法（`_build_settings`、`_check_update`）；inv-gui 改的是 inventory_dialog（不在冻结列表）。
- `netusage.snapshot()` 的 connections 是全量（不随 top 截断）；左右 CLI 输出 `--top` 只影响 processes。
- github.com 直连时常断（connect timeout/reset）；api.github.com 正常；可重试或 Git Data API 兜底。

## 7. 可直接对用户说的确认语

「v0.4.0 pre-release 已发（tag + Release，哈希/CI 绿；selftest 8/8；安装器 silent 冒烟通过；release.yml workflow_dispatch 已实跑通过）。本轮做了：SNMPv3 DES-CBC、Q-BRIDGE link_type、TLS 证书元数据 + 可选 SSLKEYLOGFILE TLS1.2 解密、按进程连接/系统吞吐 netstat、update --install、GUI 设备清单 SNMP 高级字段、检查更新一键下载安装；1253 测试全绿。没做的：真机联调、TLS1.3/ChaCha20 解密、每进程吞吐本机不支持（仅系统级）、签名仍自签；旧版本保留。」
