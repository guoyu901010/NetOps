# 参与贡献 / Contributing to NetOps

感谢你愿意改进 NetOps！本文档说明开发环境、测试、fixtures 与 PR 约定。
Issues and pull requests are welcome in Chinese or English (the templates are bilingual).

## 基本约定 / Ground rules

- 尊重、友善、对事不对人；不要公开他人的真实网络数据、凭据或隐私。参与即表示同意遵守 [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md)（Contributor Covenant 2.1）。
- 提交前先搜索现有 issue 与文档：[`netops/README.md`](netops/README.md)、[`HANDOVER.md`](HANDOVER.md)、[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)。
- **安全漏洞不要开公开 issue**，请按 [`SECURITY.md`](SECURITY.md) 通过 GitHub Security Advisories 私下报告。
- 功能建议请先开 issue 讨论范围，尤其是需要新依赖、额外网络访问或管理员权限的改动。
- AI 辅助的贡献可以接受，但提交者需对正确性、许可与测试负责。

## 开发环境

| 要求 | 说明 |
|---|---|
| 操作系统 | Windows 10/11 x64（项目仅支持 Windows；CI 使用 `windows-latest`） |
| Python | **3.13.x**（`python --version` 确认；不要用旧版本） |
| PowerShell | Windows PowerShell 5.1 或 PowerShell 7；端点采集脚本两者兼容，CI 脚本用 `pwsh` |
| Git | 任意近期版本 |
| Npcap（可选） | 仅实时抓包需要，**不随仓库分发**；从 <https://npcap.com/#download> 安装。无 Npcap 时相关硬件 sniff 测试会跳过 |
| Inno Setup 6.7.3（可选） | 仅生成 `NetOps-Setup.exe` 需要；不安装也可运行与构建便携 zip |

```powershell
git clone https://github.com/guoyu901010/NetOps.git
cd NetOps
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements-dev.txt
python -m netops --help
python -m netops.gui
```

- 运行/测试依赖见 [`requirements-dev.txt`](requirements-dev.txt)（scapy 2.8.0、coverage 7.18.0、pywin32 312、PyYAML 6.0.5）；
  打包另需 [`requirements-build.txt`](requirements-build.txt)（PyInstaller 6.22.3、Pillow 13.0.0）。
- 不要把 `.venv/`、`netops/config.json`、`netops/inventory.json`、`netops/logs/`、`dist/`、`artifacts/`、`.coverage` 提交进 git（`.gitignore` 已覆盖）。
- 脚本按 `NETOPS_PY` 环境变量 → `PATH` 上的 `python` → 常见 Python 3.13 安装路径的顺序解析 Python；机器上有多个 Python 时建议设置 `NETOPS_PY`。
- 系统 `python` 不是 3.13 时，请用 `py -3.13` 或绝对路径调用。

## 常用命令

```powershell
# CLI / GUI
python -m netops --help
python -m netops doctor
python -m netops.gui

# 全量测试（离线、无需真实设备）
python -m unittest discover -s netops/tests -t .

# 相关模块的聚焦测试
python -m unittest netops.tests.test_online_batch -v

# 覆盖率（门槛 75%；可选 -FailUnder N / -NoHtml / -NoXml）
pwsh -NoProfile -ExecutionPolicy Bypass -File scripts\coverage.ps1

# 本地完整 CI：compile → JSON 资产校验 → 测试+覆盖率 → CLI --help → doctor
pwsh -NoProfile -ExecutionPolicy Bypass -File scripts\ci.ps1

# 重新生成测试 fixtures（改了 netops/tests/fixtures_data.py 之后）
python -m netops.tests.make_fixtures

# 构建发行包（需 requirements-build.txt；生成安装器还需 Inno Setup 6.7.3）
python -m pip install -r requirements-build.txt
pwsh -NoProfile -ExecutionPolicy Bypass -File .\build_dist.ps1 -NoSign
# 产出 dist\NetOps\、dist\NetOps-v0.1.0-win64.zip、dist\NetOps-Setup.exe、dist\SHA256SUMS.txt
# -SkipInstaller 只做便携包；本地自签签名路径见 packaging\CERTIFICATES.md
```

## 测试

- **全量**：`python -m unittest discover -s netops/tests -t .`（当前约 700+ 项，Windows 上约 30–60 秒；CI 使用 `windows-latest` + Python 3.13）。测试数量随改动变化，请以实际输出为准。
- **聚焦**：`python -m unittest netops.tests.test_<module> -v`。改动涉及哪些模块，至少跑对应测试，再跑全量。
- **覆盖率**：`scripts/coverage.ps1` 以 `netops` 为统计范围、排除测试，门槛 75%（`.coveragerc`）；`scripts/ci.ps1` 依次做 compile、JSON 资产校验、测试+覆盖率、`--help` 与 `doctor` 冒烟。
- **离线**：单元测试不访问真实网络设备，不依赖外网；不要提交依赖真实交换机/路由器、真实抓包网卡或在线服务的测试。
- **无头 GUI 测试**：GUI 测试使用隐藏窗口/注入回调，不需要真实鼠标操作；执行层测试使用 `FakeBackend`，**不得触碰真实 Windows 注册表或系统代理**。
- **真实抓包（Npcap）**：`test_capture_live.py` 的 3 项硬件 sniff 测试在独立子进程中执行并带超时；未安装 Npcap 时会跳过。`NETOPS_SKIP_LIVE_HW=1` 仅作紧急人工跳过开关，**不要在 PR 里用它掩盖失败**。
- **安装器产物测试**：部分用例依赖已构建的 `dist/`，本地未构建时会跳过；如改动打包/安装器，请先按上文构建后再跑 `test_installer_assets.py` 与 `test_signing_assets.py`。
- 新测试放在 `netops/tests/test_*.py`，命名 `test_*`；尽量使用临时目录，不要写入仓库跟踪文件。

## Fixtures 与样例数据

- 大多数 JSON fixtures 与 vendor 配置样例由 [`netops/tests/fixtures_data.py`](netops/tests/fixtures_data.py) 生成：
  修改生成器后运行 `python -m netops.tests.make_fixtures`，并提交重新生成的 `netops/tests/fixtures/*.json` 与 `netops/tests/fixtures/vendor_configs/*.txt`。
- `netops/tests/fixtures/gui_split_baseline.json` **不是**生成器产物，是 GUI 拆分后的 AST 冻结基线；见下文。
- 根目录 `device_running_config.txt` 是经过匿名化、用于解析/合规测试的华为风格样例（含真实形态的口令占位符 `<REDACTED_DEVICE_HASH>`）。测试依赖其中的设备名/地址；如需修改标识符，请同步更新所有依赖断言，**不要**换回真实配置。
- 严禁提交真实设备配置、真实 pcap、`netops/logs/`、`netops/config.json`、`netops/inventory.json`、SNMP community、SSH 私钥、token 或任何凭据。
  请使用合成数据、文档地址段（如 RFC 5737 的 192.0.2.0/24、198.51.100.0/24、203.0.113.0/24）和 `<REDACTED_*>` 占位符。

### GUI 拆分基线

- `netops/gui/app.py` 是核心，页面逻辑在 `widgets.py` 与 `pages_*.py`（`HomeMixin`/`EndpointMixin`/`DeviceMixin`/`PcapMixin`/`HistoryMixin`/`SettingsMixin`）。
- `netops/tests/test_gui_split.py` 校验方法归属（`EXPECTED_METHODS`）与方法/类/函数的 AST 哈希，基线在 `netops/tests/fixtures/gui_split_baseline.json`。
- 如确需新增/修改/移动 App、widgets 或页面 mixin 的方法：请有意更新 `EXPECTED_METHODS` 与基线哈希，并在 PR 中说明原因；不要为通过测试而削弱这些守卫。

## 代码与目录

模块、数据流与信任边界见 [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)；完整用法与数据契约见 [`netops/README.md`](netops/README.md)。简要地图：

| 路径 | 内容 |
|---|---|
| `netops/cli.py` | CLI 子命令与 `run_once` 编排 |
| `netops/collect/` | 端点 / 设备离线 / 在线 SSH / SNMP / 在线批量采集，`netops/scripts/collect_endpoint.ps1` |
| `netops/device/` | 厂家解析、合规检查、漂移与接口名归一化 |
| `netops/pcap/` | 纯 Python pcap/pcapng 读取与 scapy/raw/fallback 分析 |
| `netops/decide/` | 动作码表、规则与 `decision.v1` 合并 |
| `netops/exec/` | 白名单本机动作：确认、备份、验证、回滚 |
| `netops/audit.py`、`history.py`、`retest.py`、`bundle.py`、`trend.py`、`delivery.py` | 留痕、历史、复测、诊断包、趋势、环境检查 |
| `netops/gui/` | Tkinter GUI（app、页面 mixin、presenters、onboarding、tray、smoke） |
| `netops/schema/` | 证据/决策 JSON Schema（数据契约的权威定义） |
| `netops/tests/` | 单元测试、fixtures 与生成器 |
| `scripts/`、`.github/workflows/` | 本地 CI、覆盖率、基准、证书脚本与 GitHub Actions |
| `packaging/`、`build_dist.ps1` | PyInstaller / Inno Setup 打包、签名与使用说明 |

## 编码约定

- **标准库优先**：直接声明的运行期依赖只有 scapy 与可选的 pywin32（Pillow 仅用于构建/截图工具；PyInstaller 还可能因 scapy 的可选导入带入传递依赖，见 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)）。新增依赖请先在 issue 讨论，并同步 `requirements-*.txt` 与 notices。
- **数据契约优先**：`netops/schema/*.json` 与 `netops.*.v1` schema 字符串是兼容性边界。修改证据/决策字段、动作码表或 CLI 参数时，保持向后兼容并补 schema/文档/测试；破坏性变更需要新的 schema 版本。
- **确定性**：诊断规则不调用 LLM、不随机；相同证据产生相同决策。只读采集不得向设备下发配置，执行层只允许白名单动作（`ACT_NOOP` / `ACT_DNS_REPAIR` / `ACT_PROXY_FIX`）。
- **安全**：所有 HTML/输出转义；导出物避免泄露 secret；日志中不写密码/community；涉及文件路径的参数要防止目录穿越。参见 [`SECURITY.md`](SECURITY.md)。
- **编码与风格**：源码 UTF-8；沿用现有模块风格（小函数、纯函数 presenters、可注入 backend）。不需要为了风格大改无关代码。
- **新增诊断类别/厂家**：按 [`HANDOVER.md`](HANDOVER.md) §4 的清单同步 schema、advice、action codes、规则、fixtures 与测试。

## Pull Request 约定

- 从 `main` 拉分支，一个 PR 聚焦一个逻辑改动；小步提交，写清“为什么”。提交信息中英文均可，推荐 `feat:` / `fix:` / `docs:` / `test:` / `refactor:` / `ci:` / `chore:` 前缀。
- 按 [PR 模板](.github/pull_request_template.md) 填写：摘要、关联 issue、改动、测试计划、自查清单。模板为双语，删掉不适用项即可。
- **测试**：行为变更必须补/改测试并在 PR 中列出运行结果（聚焦模块 + 全量）；修 bug 最好先写复现用例。
- **文档**：用户可见的变更同步更新 `README.md`、`netops/README.md`，并在 `CHANGELOG.md` 的 `[Unreleased]` 下加一条；数据契约/配置键变化要写清楚。
- **不要提交生成物**：`dist/`、`artifacts/`、`netops/logs/`、`netops/config.json`、`netops/inventory.json`、`.coverage`、`build/`、虚拟环境等。
- **不要提交敏感数据**：日志、截图、诊断包、pcap、配置样例都可能含网络敏感信息；提交前脱敏。
- 保持 CI 绿色；维护者可能会要求拆分或补测试后再合并（通常 squash merge）。
- 安全相关修复请走私下的 GitHub Security Advisories，不要直接开公开 PR 讨论利用细节。

## 许可与贡献者条款

- 项目使用 [MIT License](LICENSE)；**不要求 CLA**。提交 PR 即表示你有权按 MIT 协议贡献该改动（inbound = outbound），并同意保留项目现有版权与许可声明。
- 引入第三方代码/资源时，请确认许可兼容（MIT 项目；注意现有 scapy GPL-2.0 的分发义务），并在 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) 与 PR 中说明来源与许可。
- 不要移除或弱化项目现有的版权、许可与第三方声明。

## 发布（维护者备忘）

1. 更新 `CHANGELOG.md`（把 `[Unreleased]` 整理为带日期的版本）。
2. 版本单一来源是 `netops/__init__.py::__version__`；同步 `packaging/NetOps.iss` 的默认 `AppVersion`（测试会核对）、文档中的版本/测试数/覆盖率等数字。
3. 运行 `scripts/ci.ps1`，按 [`packaging/CERTIFICATES.md`](packaging/CERTIFICATES.md) 或 [`packaging/SIGNPATH.md`](packaging/SIGNPATH.md) 构建并签名，检查 `dist/SHA256SUMS.txt` 与 Authenticode 状态。
4. 创建 GitHub Release 并上传 zip、Setup、`SHA256SUMS.txt`、`LICENSE`（以及 `THIRD_PARTY_NOTICES.md` 等合规材料）；不要把自签构建描述为公开受信签名。
