# NetOps 新会话交接（2026-12-23 10:45 Asia/Shanghai）

> **新会话先读这一页。** 完整历史在 [HANDOVER.md](HANDOVER.md)，最新 **§30：首轮真机联调（锐捷 RGOS 11.4）**；§29 是上一轮交接。真实设备证据、原始配置与凭据只在 gitignored 的 `artifacts/real-device/` 与 `netops/inventory.json`——**绝不提交/外传**。

## 0. 现在状态（2026-12-23 10:45）

- 最新 GitHub Release 仍是 **v0.4.0 pre-release（自签）**，未重建 dist、未升版本、未发新 release、未推送本轮提交。
- 本轮本地实现 commit **`506da21`**（真机解析修复 + 测试 + 初始文档）；随后仅一个 handover commit。上一基线 `c882ddb`；工作树应干净（`git status --short` 确认）。本地提交，**未 push**。
- **真机联调首轮已做，且在线 SNMP 采集已打通**：`probe_device` ok、`collect --device --snmp` errors=0、`online-batch` total=1/ok=1。真实设备：锐捷 **S5750V2-48GT4XS-L**，**S5700V2L_RGOS 11.4(1)B73**，本机直连管理面（地址只在本地清单）。
- **NetOps 自带 SSH 在线路径对该设备不可用**：设备只 offer 旧 KEX（group-exchange-sha1 / group14-sha1 / group1-sha1）+ 仅 `ssh-rsa` **768-bit** 主机密钥；Windows OpenSSH 9.5 先 KEX 不匹配，加 legacy 选项后 `Invalid key length`。设备口令登录 + enable 后 privilege 15；Paramiko 仅交互 shell 可用（无 PTY exec_command 超时）。NetOps 是 `BatchMode=yes` + 私钥 + exec 命令设计，本轮**未改 SSH 传输层**。
- 已通过本地兼容只读会话 `artifacts/real-device/rgos_session.py` 取真实 `show ...`，**仅用于证据收集**，不是产品代码。该脚本只在进程内注册 legacy KEX/ssh-rsa，口令从环境变量读。

## 1. 真机在线 SNMP（已成功，下一步先看这里）

- `netops/inventory.json`（已被 `.gitignore`）现在有 1 台真机：vendor `ruijie_rgos`, protocol `snmp`, `snmp_version=2c`, `snmp_port=161`, timeout 2.0/retries 1/bulk 16，**随机生成的只读 community**。community 仅在本机 `netops/inventory.json` 和 `artifacts/real-device/snmp-community.secret`；**不要打印/提交**。
- 该只读 community 是用户明确授权后添加的：设备 running-config 有 1 条 `snmp-server community <hidden> ro`。**未执行 write memory，未写入 startup-config**（重启会消失）。下一会话先向用户确认是否要保存到启动配置；不要擅自 `write memory`。
- 已验证命令/结果：
  - `probe_device(inv["devices"][0])` → ok=true, kind=snmp, ~25 ms，detail 返回锐捷 sysDescr。证据 `artifacts/real-device/snmp-probe-real.json`。
  - `python -m netops collect --device --snmp --inventory netops\inventory.json --out artifacts\real-device\snmp-real-baseline.json` → meta.collector=snmp/mode=online；errors=[]；warnings 1 条；vlans=20；interfaces=69；interface_brief=69。
  - `python -m netops online-batch --inventory netops\inventory.json --workers 2 --timeout 15 --device-timeout 60 --out artifacts\real-device\online-batch-real.json` → total 1、ok 1、failed 0；collector snmp；diagnosis=设备端口 Down high。
- **SNMP 已知限制（真实设备发现，未修）**：RGOS 11.4 的 `dot1qPvid` 无有效数据；尽管静态 egress/untagged 表取到了，代码按设计保守不推断，因此 69 个接口 `link_type` 全为 None、`pvid` 全为 None，`overview` 显示 0 Trunk/0 Access。warning 明确记录：`dot1qPvid 无有效数据...无法推断 link_type；接口 link_type 保持 None`。IF-MIB 状态、速率、错误计数仍准确：52/52 物理口 up/down 与 `show interfaces status` 一致（up 28/down 24），速率一致，Gi0/29 in_errors=17/out_discards=12654 与 `show interfaces` 原文一致。
- SNMP 证据的 25 个 down = 24 个实际 down 物理口 + Mg0（Mgmt0 真实 down/down）；`online-batch` 因此给“设备端口 Down” high，并带“接口错包/丢包”。这些是真实状态；很多下联口可能只是空闲，是否算故障需人工判断（规则可能过告警）。
- SNMP 接口名是 `ifName` 缩写（Gi0/1、Te0/49、Vl2、Mg0、Nu0）且 collector 全置 `kind=physical`；`canonical_ifname` 还没映射 `Vl`/`Nu`，后续若做 SNMP↔配置比较需补。SNMP 的 `stp.disabled_ports` 为空，看不到全局 `no spanning-tree`（IF/Q-BRIDGE MIB 无此语义）。

## 2. 本轮代码/测试改动（本地已通过 CI）

- 修改：`netops/device/cisco_ios.py`（RGOS 共用 Cisco-like parser）、`netops/device/analysis.py`、`netops/decide/rules_device.py`、`netops/gui/presenters.py`、`netops/tests/test_device_vendors.py`、`netops/tests/test_config_analysis.py`、`netops/tests/test_baselines.py`（fixture count 12→13）、新增 `netops/tests/fixtures/vendor_configs/ruijie_rgos114_switch.txt`（脱敏合成 fixture）。
- 修复 5+1 个真实差异（修复前→后）：
  1. `vlan range ...` 识别：VLAN 0→20，与 `show vlan` 完全一致；
  2. 仅 `switchport access vlan N` 省略 `mode access`：access 0→47，trunk 5 保持；52 物理口角色 0 差异；access pvid 47/47 一致；
  3. 无显式 allowed 的 `switchport mode trunk`：默认 `allow_pass=['all']`（5/5 trunk），不再误报缺 allow-pass；
  4. 版本取整行：`S5700V2L_RGOS`→`S5700V2L_RGOS 11.4(1)B73`；
  5. RGOS `show ip interface brief` 5 列（PRI/SEC/Status/Protocol）解析：0→16 行；
  6. `no spanning-tree` → `stp.mode='disabled'`，并在 overview/problems/presenter/decide 中提示“STP 全局关闭/配置风险”。
- 测试：**1256 tests / 48 files 全绿**；本地 `scripts/ci.ps1` **通过**（compile/ruff/mypy/JSON/coverage/CLI/doctor/SBOM）；覆盖率 **83.71% line / 78.78% branch（combined 82.40%）**，16,934 stmts / 2,758 miss，6,144 branches / 1,304 miss。`README.md` 与 `netops/README.md` 当前态计数/覆盖率已同步；`CHANGELOG.md` 的 `[Unreleased]` 已记录；`HANDOVER.md §30` 详细记录。
- 未重新构建 dist/未发布新版本。pyinstaller 包仍是 v0.4.0 的旧产物，不含本轮 parser 修复。

## 3. 下一步建议 / 待确认

1. **先问用户**：SNMP 只读条目目前只运行配置有效，是否执行 `write memory` 持久化？用户之前只授权“临时添加只读 community、测完保留”，未单独授权保存启动配置。
2. 如需验证 GUI：`netops/inventory.json` 已是真机 SNMP 清单；可让用户打开设备页→「设备清单…」→「测试连通性」/「在线采集全部设备」。底层 `probe_device` 与 `online-batch` 已实测成功；本轮未做真实鼠标点击级 GUI（README 既有 Tk/CUA 限制）。
3. 若继续优化 SNMP `link_type`：需解决 RGOS dot1qPvid 缺失（查 vendor MIB），或在用户同意下重新评估“基于 untagged/egress 的启发式推断”；不要偷偷把保守 warning 改成猜测。
4. SSH 在线支持是更大改动（旧 KEX + 768-bit host key + 口令/enable + 交互 shell；NetOps 当前 BatchMode 密钥 + exec 设计）。未做；如要做先和用户确认范围与设备改动风险（不建议默认改固件/SSH）。
5. 本轮提交只在本地（未 push）；后续如要发布，按旧流程跑 CI→重建→tag→Release，先同步版本/覆盖率/资产等文档。

## 4. 关键文件/环境/证据

- 工作目录 `C:\Users\guoyu\lobsterai\NetOps`；Python 3.13。全量测试 `python -m unittest discover -s netops/tests -t .`（~78s，1256 项）；本地 CI `pwsh -NoProfile -ExecutionPolicy Bypass -File scripts\ci.ps1`（本轮 107s 测试 + 约 4–5 分）。
- 本地真机证据（**全部 gitignored**）：`artifacts/real-device/integration-report.md`（详细）、`real-device-verification.json`、`offline-parsed.json`（修复前）/`offline-parsed-final.json`（修复后）、`run2/`（真机 show 输出）、`snmp-real-baseline.json`、`online-batch-real.json`、`snmp-probe-real.json`、`04-show-running-config.raw.txt`、`rgos_session.py`、`snmp-community.secret`、`ci.log`；`artifacts/coverage.json`。
- 本地 secrets：`netops/inventory.json`（含 community）与 `artifacts/real-device/snmp-community.secret`；`.gitignore` 已排除 `netops/inventory.json` 与整个 `artifacts/`。**不要把真实 raw running-config/凭据粘进跟踪的文档/fixture**。
- 本轮 `netops doctor` 7 项中 inventory 已 ok；`netstat --top 10 --watch 2 --count 3` rc=0（本机 eStats 仍不支持，仅系统吞吐）。

## 5. 本轮踩坑（务必避免）

- **RGOS `?` help 会回放执行当前行**：若行已完整（如 `snmp-server community X ?`）会真的应用配置！曾因此误加 `snmp-server community PLACEHOLDER`，立即 `no snmp-server community PLACEHOLDER` 清掉。以后查 `?` 只能在命令明显不完整时用；改配置必须一条条明确、验证、可回滚。
- 用长命令（尤其密文 token）时终端回显会折行/插 prompt，不要只靠 prompt 正则提前结束；关键配置命令后应空闲读取并把回显去掉再判断，最后**另开只读会话 `show running-config` 复核**。终端默认 pager 在命令输出中会 `--More--`；应先在 exec 模式 `terminal length 0`。`terminal width 0` 会让输出排版变怪，不要当通用解法。
- 不要用 type-7 密文去 `no snmp-server community 7 <cipher> ro`，实测无效；用原文/`PLACEHOLDER` 这种已知明文才能匹配删除。本次最终社区明文已保存在被忽略的 secret 文件；以后若需删除可直接读它。
- `no spanning-tree` 是 RGOS**全局关闭**，解析到 `stp.mode='disabled'`；不要把 per-port disabled_ports 的旧语义混淆。
- NetOps 的 SSH `rc=255` 为空 stderr 是因为 `LogLevel=ERROR`  suppresses 了错误；排障用系统 `ssh -vvv` 或兼容脚本。
- 真实配置的 GBK 中文：`_read_text` 会自动 gb18030 回退（读取原 GBK 导出即可）；如果先把 raw 用 UTF-8 有损解码再喂，会含 �（本轮早期快照即为有损，后来用 GB18030 导出纠正）。

## 6. 可直接对用户说的简短结论

「真机联调已开始：锐捷 S5750V2-48GT4XS-L / RGOS 11.4(1)B73 已直连成功。NetOps 现有 SSH 客户端对它不兼容（旧 KEX、768-bit 主机密钥、口令+交互 shell），但已在你授权后新增一条只读 SNMP community，并用 NetOps 自带 `collect --device --snmp` / `online-batch` 真实采集成功。真实配置发现的 5+1 类解析差异已修复：VLAN 20 个、Access 47/Trunk 5、默认全放通 trunk、RGOS brief 16 行、完整版本号、全局 STP 关闭，1256 tests 全绿、本地 CI 通过。SNMP 目前取不到 PVID（有 warning，link_type 不推断），且只读 community 只在 running-config，未保存启动配置。是否保存到启动配置待你确认。」
