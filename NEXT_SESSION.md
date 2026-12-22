# NetOps 新会话交接（2026-12-22 20:10 Asia/Shanghai）

> **新会话先读这一页。** 完整历史/细节在 [HANDOVER.md](HANDOVER.md)（最新 **§27：v0.3.0 pre-release**；§26：v0.2.1；§25：GUI 阈值/硬超时、单侧漂移、Pillow 13；§24：v0.2.0；§23：0.2.0 加固；§22：MIT 开源 / SignPath 准备）；SignPath 申请草稿在 [packaging/SIGNPATH.md](packaging/SIGNPATH.md)。
> 用户轨迹：2026-12-22 确认 SignPath 暂缓、LICENSE © 2026 NetOps、真机联调留最后；随后「开始」(§25) →「继续」(v0.2.1，§26) → 问「真机联调需要什么条件」→ 问「除了真机联调 软件还有要优化的点吗」→ 说「**一次性都做完**」→ 本轮 v0.3.0（§27）。

## 1. 一句话状态

- 仓库：公开 MIT，<https://github.com/guoyu901010/NetOps>。`main` 在写此页时为 **`fbaf801`**（v0.3.0 发布 commit），随后会再提交只含文档/CI 行的 commit，最新 SHA 以 `git log -1` 为准。工作树应干净。
- **v0.3.0 已发布为 GitHub pre-release**（release id `492798366`；tag `v0.3.0` → `fbaf801`）：<https://github.com/guoyu901010/NetOps/releases/tag/v0.3.0>。**自签 dev cert（CN=NetOps Local Code Signing，本机 Valid），内部评估用，非公开受信。**
  - `NetOps-v0.3.0-win64.zip` **34,108,422 B** / SHA256 `b4297a8d9a1b67db5627cfc2677f963e37873f5e6282aade761d147b9080be1d`；zip **1411 entries**（新 .py 模块在 PyInstaller PYZ 内；仍含 scripts/ + SCHEDULING.md）
  - `NetOps-Setup.exe` **30,406,416 B** / SHA256 `bff71593e856621e4b595253bd995aaafe83a63ddb999cab71e85e89e5d6cab0`
  - `SHA256SUMS.txt` 175 B；`LICENSE` 1,084 B（© 2026 NetOps）
  - `NetOps.exe` 8,760,424 / `NetOpsCLI.exe` 8,494,504；FileVersion 0.3.0.0；三 exe Valid；解压 selftest 8/8；`NetOpsCLI --version` = netops 0.3.0；`--help` 含 `update`/`web`。
- **测试：1104 tests / 46 files**（877 → 1104，+227；+11 测试文件）；`Ran 1104 tests — OK`；覆盖率 **line 82.84% / branch 77.75% / combined 81.51%**（12474/15058 lines，4163/5354 branches；`.coveragerc` branch=True，fail_under 75）。
- `ruff check .`（E9/F，pyproject.toml）通过；`mypy`（config.py、device/names.py、trend.py）通过；`artifacts/sbom.cdx.json`（CycloneDX 1.5，本地 23 components）。
- 托管 CI：main `fbaf801` → [run 51054945522](https://github.com/guoyu901010/NetOps/actions/runs/51054945522) **success**；tag `v0.3.0` → [run 51055724493](https://github.com/guoyu901010/NetOps/actions/runs/51055724493) **success**；docs commit → 写此页后的 docs-only commit（见 `git log -1`）→ Actions 最新 run（提交时尚未出结果，可查）。
- v0.2.1（741e621）、v0.2.0（fcc7979）、v0.1.0 release 保留；旧 0.2.1 dist 备份在 `%TEMP%\netops-dist-0.2.1-backup`（可删）。**SignPath 仍暂缓未提交**；README 已加 "Code signing policy" 节。真机联调未做；Dependabot 仍 1 个 Pillow advisory（无 fix，构建期）。
- 安装器 silent install/uninstall 冒烟：已通过（`/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /CURRENTUSER /NOICONS /DIR=<临时>` rc=0；含 scripts/ + SCHEDULING.md；安装后 selftest 8/8；`unins000.exe /VERYSILENT` rc=0 后目录清除）。

## 2. 待确认 / 待办（没有阻塞项）

1. **真机联调**（用户说放最后）：需真机 + 管理面可达 + 只读 SSH 密钥账号或 SNMP v1/v2c/v3 凭据 + 填 `netops/inventory.json`。本轮新增 GUI 设备清单编辑器 + 连通性探测正是为此准备；真机尚未验证（SSH/SNMP/SNMPv3/Q-BRIDGE 全是 mock/合成 agent）。
2. **SignPath（暂缓）**：README 的 "Code signing policy" 节已写好（措辞、维护者/审批人 @guoyu901010、范围、隐私）；申请前还要 README/Release 页保持该节并确认所有条款（见 packaging/SIGNPATH.md §5）。
3. **后续可选**：按进程实时网络吞吐（未做；Windows 需 ETW/驱动，无标准接口）；GUI 设备清单加 SNMP v3/bulk/version 高级字段（目前编辑 community/port，其它走 CLI/JSON）；旧 v0.1.0/v0.2.0 资产清理；`release.yml` workflow_dispatch 发布链实跑；真实鼠标级 GUI 验收；TLS 解密（需 session key，不可行）；SNMPv3 DES；更完整 Q-BRIDGE link_type 推断。
4. 1 个 Pillow advisory；`v0.2.1` 及更早资产保留。

## 3. 本轮（v0.3.0，用户「一次性都做完」）做了什么 — 摘要

Lead + 5 个 teammate 并行（task-5..9），全部在 HANDOVER §27 详述：
- **task-5 inv-gui**：`netops/collect/probe.py::probe_device()`（SSH exit / SNMP sysDescr GET v1/v2c/v3，不落盘）+ `netops/gui/inventory_dialog.py` 设备清单编辑器 + 设备页「设备清单…」按钮 `_open_inventory_dialog`。
- **task-6 snmp-pro**：`snmp_v3.py`（USM：noAuthNoPriv/authNoPriv/authPriv、MD5/SHA-1/SHA-2、AES-128/192/256；DES 未实现）、`snmp_l2.py`（BRIDGE/Q-BRIDGE→pvid/allow_pass/stp/vlans）、GETBULK tooBig 自适应减半+回退、部分列失败→warnings（不降级）、hostname AAAA 解析。
- **task-7 pcap-pro**：`pcap/streams.py`；conversations[].frames（前 100 帧）、stream、顶层 tcp_streams（top 20）、tls client_versions/server_versions/cipher_suites；两引擎 parity。**TLS 解密未做**（仅握手元数据）。
- **task-8 ops-cli**：`online-batch --device-timeout`（per_device_timeout_s / timeout_scope / DeviceTimeoutError）、`collect --device-index/--device-name`、`netops/update.py`（check/download+sha256，不安装）、`netops/webui.py`（只读本机 Web：/、/api/trend、/api/incidents、/healthz）、CLI `update`/`web`。
- **task-9 eng-gate**：`pyproject.toml`（ruff E9/F、mypy 3 files）、branch coverage、`scripts/make_sbom.py`（CycloneDX）、ci.ps1/ci.yml 更新、requirements-dev 加 ruff/mypy、test_engineering_assets 41。
- **Lead 接线**：pages_device「单设备超时（秒）」+ GUI 区分「单设备超时」label；pages_settings「软件更新/检查更新…」`_check_update`；`presenters.conv_detail_text` 追加帧列表+TCP 流摘要；`_collector_hint` 识别 SNMPv3（snmp_version:3 / snmpv3 / snmp_v3_*）；`analyze_inventory(..., snmp_overrides=)`；CLI 11 个 SNMP 覆盖参数（--snmp-version/-port/-timeout/-retries/-bulk-size + --snmp-v3-*）；probe 支持 v3；test_probe 旧 v3 断言改新；gui_split 基线 112→115 方法；新测试 `test_cli_snmp_flags.py`(5)、`test_pcap_frames_presenter.py`(5)、test_gui_headless +2。
- **文档/版本**：version 0.3.0（4 处）；CHANGELOG `[0.3.0] - 2026-12-22`；README（能力/测试/覆盖率/CI/资产/Code signing policy）；netops README（命令表/配置/测试）；ARCHITECTURE；使用说明；HANDOVER §27；本页。

## 4. 未做 / 已知限制（不要误称已完成）

- 真机联调未做；TLS 解密未做；SNMPv3 DES/3DES 未实现（AES 可用；MD5/SHA1/SHA224+AES192/256 密钥扩展非标准 H(Kul) 链式，推荐 SHA256+）；按进程实时吞吐未做；自动更新仅检查+下载+校验，不自动安装；SignPath 暂缓/公开受信签名未做；旧 v0.1.0/v0.2.0 资产未清；release.yml workflow_dispatch 未实跑；真实鼠标级 GUI 验收未做。
- SNMPv3 `_wire_version(version)` 默认仍拒绝 v3（旧调用兼容）；走 v3 需 `allow_v3=True`（probe 已用）或直接 `snmp_v3`；`_collector_hint` 在 inventory 标 `snmp_version: "3"` / `protocol: snmpv3` / `snmp_v3_*` 时自动走 SNMP（不需 community）。
- GUI 设备清单编辑器只含 name/vendor/host/port/protocol/user/key/snmp_community/snmp_port；SNMP version/bulk/retries/timeout/v3 auth/priv 目前通过 config/inventory JSON 或 CLI 覆盖参数设置。
- Q-BRIDGE 仅 best-effort；`allow_pass`=静态 egress 成员（非 CLI trunk allow-pass 语义）；link_type 不推断；无 L2 MIB 的设备只读 IF-MIB。部分列失败只 warnings；只有完全无接口数据才 errors。
- TCP 重组仅传输层（无应用层 body；另识别 HTTP 请求行）；TLS 仅明文握手字段，不跨段重组；大 pcap 内存随 TCP 负载增长。
- per-device 超时从提交起算（含排队），线程不能强杀（daemon 弃置）；Web 控制台只读/默认 loopback/无认证（不做管理）。
- 1 个 Pillow advisory；`test_gui_split` 9 项 + gui_split 基线 115 方法；改动 GUI 方法必须同步 EXPECTED_METHODS 与 gui_split_baseline 的 AST sha256（算法见 test_gui_split._method_dumps）。

## 5. 关键文件 / 命令 / 环境

- 工作目录：`C:\Users\guoyu\lobsterai\NetOps`；Python 3.13：`C:\Users\guoyu\AppData\Local\Programs\Python\Python313\python.exe`。本地已装 coverage 7.18.0 / PyYAML 6.0.5 / Pillow 13.0.0 / scapy 2.8.0 / pywin32 312 / ruff 0.17.5 / mypy 1.20.2 / cryptography 50.0.2。
- 全量测试：`python -m unittest discover -s netops/tests -t .`（~196 s，1104 项）；本地 CI：`pwsh -NoProfile -ExecutionPolicy Bypass -File scripts\ci.ps1`（~3.5 min，含 ruff/mypy/tests/coverage/SBOM/doctor）。
- 重建：`pwsh -NoProfile -ExecutionPolicy Bypass -File .\build_dist.ps1`（约 6–7 分钟：全量测试 ~196s + PyInstaller + zip + Inno + dev 签名）。**版本号变化时**先把旧 `dist` 移走（否则 test_installer_version_info 失败）；本轮 `Move-Item dist %TEMP%\netops-dist-0.2.1-backup`。
- 修改 GUI 方法：同步 `netops/tests/test_gui_split.py::EXPECTED_METHODS`（现在 **115**）与 `netops/tests/fixtures/gui_split_baseline.json`（用临时脚本按 `hashlib.sha256(ast.dump(node).encode())` 重算受影响方法；`_split_class_methods()` 可复用）。
- 本轮新增源文件：`netops/collect/probe.py`、`snmp_v3.py`、`snmp_l2.py`、`netops/gui/inventory_dialog.py`、`netops/pcap/streams.py`、`netops/update.py`、`netops/webui.py`、`scripts/make_sbom.py`、`pyproject.toml`。
- GitHub：无 gh CLI；token 用 GCM `git credential fill`（protocol=https, host=github.com；不打印）；账号 `guoyu901010`。**本轮本地代理 127.0.0.1:7890 挂了 → `git push` 用 `git -c http.proxy= -c https.proxy= push origin main` 成功（Invoke-RestMethod 仍直连 OK）**。
- 分支保护：required checks `Tests and coverage (Windows, Python 3.13)`、`Build and installer (Windows, Python 3.13)`（strict；enforce_admins=false）。流程：push main → 等 CI → tag push → 等 tag CI → 建 Release（本地 dev-signed 产物 + API 上传；不 resolve release.yml 的 unsigned 构建）。
- `dist/`、`build/`、`artifacts/`、`netops/logs/` 全部 gitignored；`artifacts/sbom.cdx.json` 本地已生成。

## 6. 本轮踩坑（避免重复）

- **hosted test job 只装 requirements-dev**：新模块若 import 仅 build 的包（如 `cryptography` 用于 snmp_v3 AES），必须也 pin 进 requirements-dev，否则 hosted 报 `ModuleNotFoundError: cryptography`（首轮 0c9f5d9 的 test job 失败 run 51053856531；`fbaf801` 在 requirements-dev 加 `cryptography==50.0.2` 后绿）。
- **CRLF 文本替换坑**：requirements-dev.txt / test_engineering_assets.py 是 CRLF；用 `'\n'` 字符串 replace 不会命中（本轮 `ca28747` 只提交了 README 行，真正依赖在 `fbaf801`）。改这些文件先 `replace(/\r\n/g,'\n')` 或按 `\r?\n` 匹配。
- **版本 bump 后未重建前**：`test_installer_version_info` 会因旧 dist（0.2.1）失败；先把 dist 移走再 build_dist（build_dist 先跑全量测试，dist 缺失时产物测试 skip，构建后再跑全量有 0 skip）。
- **构建与 ci.ps1 不要并发**：本轮 eng-gate 的 ci.ps1 与 build 有重叠风险；应等 build 完成再跑最终 ci。
- 测试从 877 增到 1104，本地全量 ~196s；build_dist ≈6–7 min；超时预算要够。
- `ruff` 自动修造成的小改：app.py/onboarding.py 的 legacy re-export 保留并加 `# noqa: F401`；h3c_comware 删未用 import；trend 局部变量 day→incident_day 修 mypy；fixtures/test 里清未用 import/变量。GUI split AST 哈希未受 import/注释影响。
- `.coveragerc` branch=True 后 fail_under 75 是 combined（line+branch）口径：本轮 81.51% 达标；无需 line-only fallback。
- test_gui_headless setUp 里要 reset `var_online_device_timeout` / `online_device_timeout_entry`（新控件）。
- `snmp._wire_version(version)` 默认对 v3 报错（旧 API 兼容）；probe.py 已改 `allow_v3=True` + `snmp_get(..., v3=config)`；inventory 用 `snmp_version:"3"` 且不填 community 时 `_collector_hint` 也识别。
- `snmp-pro` 说明：RFC 3414 A.3 官方 engineID 是 `000000000000000000000002`，不是 `8000000001020304`（后者测试单独锁定，勿当同一官方向量写文档）。
- `git diff --cached --check` 可能对新增文件 blank line at EOF 报 warning；提交前 `git add -A` 注意别带 `.ptc-repl-*.js` / 临时脚本（用 `%TEMP%`）。
- `ask_user_question` 默认 120s 超时，需 `timeoutMs: 600000`。

## 7. 可直接对用户说的确认语

「v0.3.0 pre-release 已发（tag + GitHub Release，zip/Setup/SHA256SUMS/LICENSE 已上传并核对哈希；托管 CI 绿；selftest 8/8；安装器 silent 冒烟通过）。本轮一次性做了：SNMPv3/USM + GETBULK 回退 + Q-BRIDGE 语义、GUI 设备清单编辑/连通性探测、单设备批量超时、collect 选设备、pcap 帧列表/TCP 重组/TLS 握手元数据、update 检查下载、只读 Web 控制台、ruff/mypy/branch coverage/SBOM、Code signing policy 章节；1104 测试全绿、line 82.84% / branch 77.75%。没做的：真机联调、TLS 解密、SNMPv3 DES、按进程实时吞吐、自动安装更新、SignPath/公开受信签名。」
