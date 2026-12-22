# NetOps 新会话交接（2026-12-22 11:25 Asia/Shanghai）

> **新会话先读这一页。** 完整历史/细节在 [HANDOVER.md](HANDOVER.md)（最新 §26：v0.2.1 pre-release；§25：GUI 阈值/硬超时、单侧漂移、Pillow 13；§24：v0.2.0 pre-release；§23：0.2.0 加固；§22：MIT 开源 / SignPath 准备）；SignPath 申请草稿在 [packaging/SIGNPATH.md](packaging/SIGNPATH.md)。
> 上一轮用户确认（2026-12-22）：SignPath 暂不提交；LICENSE © 2026 NetOps；真机联调暂不安排。随后说「开始」→ 做了三件（§25）；再说「继续」→ 做了趋势/定时脚本随包/CoC 并发 v0.2.1（§26）。

## 1. 一句话状态

- 仓库：公开 MIT，<https://github.com/guoyu901010/NetOps>。`main` 在写此页时为 **`741e621`**（v0.2.1 发布 commit）；写此页后会再提交只含交接文档的 commit，最新 SHA 以 `git log -1` 为准。工作树干净。
- **v0.2.1 已发布为 GitHub pre-release**（2026-12-22 11:19 +08；release id `492197841`；tag `v0.2.1` → `741e621`）：<https://github.com/guoyu901010/NetOps/releases/tag/v0.2.1>。**自签 dev cert（CN=NetOps Local Code Signing，本机 Valid），内部评估用，非公开受信。**
  - `NetOps-v0.2.1-win64.zip` **33,803,605 B** / SHA256 `1611bfb904ce7f96e2bb733be8ff9700d3ae85a9db17b2d98cd665bae426bd49`；zip **1411 entries**（含 3 个定时脚本 + `SCHEDULING.md`）
  - `NetOps-Setup.exe` **29,823,776 B** / SHA256 `2be7e6442f6e7cd164882e5af9a7aee60a7f50ecf94892a2217f48a11e576fb8`
  - `SHA256SUMS.txt` 175 B；`LICENSE` 1,084 B（© 2026 NetOps）
  - `NetOps.exe` 8,592,856 / `NetOpsCLI.exe` 8,361,400；FileVersion 0.2.1.0；三 exe Valid；解压 selftest 8/8；`NetOpsCLI --version` = netops 0.2.1
- **测试：877 tests / 35 files**（864 → 877，+13）；本地 877 OK（0 skip）；覆盖率 **81.11%**（line-rate 0.8111；11,871 stmts / 2,243 miss）；本地 `scripts/ci.ps1` exit 0。
- 托管 CI：main `741e621` → [run 50960874628](https://github.com/guoyu901010/NetOps/actions/runs/50960874628) **success**；tag `v0.2.1` → [run 50961503554](https://github.com/guoyu901010/NetOps/actions/runs/50961503554) **success**（test `Ran 877 — OK (skipped=4)`、`TOTAL 11871 2251 81%`；build 22 项资产测试 OK）。
- v0.2.0 pre-release（id 492086417；tag → fcc7979）与 v0.1.0 都保留未动。LICENSE 版权人 © 2026 NetOps。
- **SignPath 仍暂缓未提交；真机联调未做**；Dependabot 仍 **1** 个 Pillow advisory（`GHSA-rr9w-vmjp-9cg9`，≤13.0.0，暂无 fixed version；Pillow 仅构建/截图用，不在 dist）。

## 2. 待确认 / 待办（没有阻塞项；需要时再问用户）

1. **真机联调**（未安排，用户说留到最后）：真实 SSH/SNMP/多厂家设备；未做，不要假装做了。
2. **SignPath（暂缓）**：恢复前按 `packaging/SIGNPATH.md` §5 第 0 步补 “Code signing policy” 章节（README 首页 + Release 页 + 角色 + 隐私声明），再向用户要邮箱/姓名与 Terms/CoC 同意；表单 <https://signpath.org/apply>。
3. **公开受信正式发布**：v0.2.1 仍是自签 pre-release；需商业/组织证书或 SignPath 通过后重建。
4. **后续大功能（未做）**：逐帧查看器 → TCP 重组/TLS 解密；SNMPv3/USM；自动更新；Web UI；真实鼠标级 GUI 验收；`netops/gui/pages_history` 趋势之外其它 UX 小项。
5. 剩余 1 个 Pillow advisory（无 fix）；本轮未重跑安装器 silent install/uninstall 冒烟。
6. `v0.1.0`/`v0.2.0` 旧 Release 资产保留。

## 3. 本轮（2026-12-22 近午，v0.2.1）做了什么 — 摘要

Lead + 2 teammate（`trend-ux` task-3 / `pkg-scheduler` task-4）；lead 做 CoC、版本 bump、构建、发布、文档、CI。
- **趋势（task-3）**：`build_trend(..., exclude_retests=False)` / CLI `netops trend --exclude-retests`（跳过 `trigger=retest`，输出 `exclude_retests`，摘要“（不含复测）”）；历史页新增趋势窗口 Combobox（7/14/30/90 天，默认 7）与「不含复测」Checkbutton；`_refresh_trend_label` 读两 var。`gui_split_baseline.json` 更新 `_build_history`/`_refresh_trend_label` 两个哈希（无新方法，EXPECTED_METHODS 仍 112）。测试：test_trend 50（+5）、test_gui_headless 60（+1，共 6 新）。
- **定时巡检脚本随包（task-4）**：`build_dist.ps1` 复制 3 个脚本到 `dist\NetOps\scripts\` + `packaging\SCHEDULING.md` → `dist\NetOps\SCHEDULING.md`（zip 1411 entries 包含；安装器递归带）；`packaging/SCHEDULING.md` 全量更新发行说明/路径；测试 +7（test_engineering_assets 33、test_scheduled_tasks 36、test_installer_assets 16；含假 CLI `-DryRun` 从 `<app>\scripts\` 自动发现 `<app>\NetOpsCLI.exe`）。
- **CODE_OF_CONDUCT.md**（Contributor Covenant 2.1；举报渠道 GitHub Security Advisories / @guoyu901010；README 文档索引 + CONTRIBUTING 链接）；CONTRIBUTING 依赖版本同步 coverage 7.18.0 / PyYAML 6.0.5。
- **版本 bump 0.2.1**：`netops/__init__.py`、`NetOps.iss` 默认、`build_cli.ps1` fallback、`delivery.py` fallback；CHANGELOG 新 `[0.2.1] - 2026-12-22`（并入上轮 [Unreleased] 全部）；README release/资产/哈希/测试数；`packaging/使用说明.txt`（趋势窗口/不含复测/定时脚本内置）；docs/ARCHITECTURE。
- **构建/发布**：旧 dist 移到 `%TEMP%\netops-dist-0.2.0-backup` → `build_dist.ps1`（自动 dev cert）→ 新哈希见 §1；push main `741e621` → CI 绿；tag `v0.2.1` → CI 绿；GitHub Release（pre-release，id 492197841）上传 4 资产，API digest 匹配；HANDOVER §26、本页。

## 4. 未做 / 已知限制（不要误称已完成）

- 真机联调、SignPath、公开受信签名、自动更新未做；1 个 Pillow advisory 无 fix。
- 定时巡检脚本已随包，但**未在本机真注册任务**（仅 -DryRun/伪 CLI 测试）；安装器 silent install 冒烟本轮未重跑。
- 配置漂移现在会报单侧接口（仅基线 / 仅现网）——partial baseline 需补全全部接口，否则多出“配置漂移”。
- GUI 抓包阈值仅本次运行生效（不写回 config）；GUI 硬超时仍是整批预算（非单设备），线程不能强杀（daemon 弃置）。
- 历史段落（HANDOVER §6/§22/§23 等）是历史记录，别当现状；最新状态看 §25/§26 与本页。

## 5. 关键文件 / 命令 / 环境

- 工作目录：`C:\Users\guoyu\lobsterai\NetOps`；Python 3.13：`C:\Users\guoyu\AppData\Local\Programs\Python\Python313\python.exe`。本地已装 coverage 7.18.0 / PyYAML 6.0.5 / Pillow 13.0.0 / scapy 2.8.0 / pywin32 312。
- 全量测试：`python -m unittest discover -s netops/tests -t .`（~68–78 s）；本地 CI：`pwsh -NoProfile -ExecutionPolicy Bypass -File scripts\ci.ps1`（~2.5 min）。
- 重建：`pwsh -NoProfile -ExecutionPolicy Bypass -File .\build_dist.ps1`（~3 min；自动 dev cert；`-NoSign` 跳过签名）。**版本号变化时**先把旧 `dist` 移走（否则 `test_installer_version_info` 会因旧 Setup 版本不等于新 __version__ 失败）。
- 修改 GUI 方法：同步 `netops/tests/test_gui_split.py::EXPECTED_METHODS`（现在 **112**）与 `netops/tests/fixtures/gui_split_baseline.json` 中对应方法的 AST sha256（算法见 `test_gui_split._method_dumps`）；页面 ≤700 行。
- 漂移语义：`analysis.intent_diffs` 与 `decide/rules_device.py::_compare_interfaces` 两处必须一致；`intent_diffs` 还用于 `config_problems` / `config_overview`。
- 定时巡检文件：仓库 `scripts/netops_scheduled_check.ps1`、`register_netops_scheduled_task.ps1`、`unregister_netops_scheduled_task.ps1` + `packaging/SCHEDULING.md`；已随 zip（`dist/NetOps/scripts/`、`dist/NetOps/SCHEDULING.md`）与安装器。
- GitHub：无 gh CLI；token 用 GCM `git credential fill`（protocol=https, host=github.com；不打印）；账号 `guoyu901010`。v0.2.1 release id `492197841`；tag `v0.2.1` → `741e621`。
- 分支保护：required checks `Tests and coverage (Windows, Python 3.13)`、`Build and installer (Windows, Python 3.13)`（strict；enforce_admins=false）。流程：改 → push main → 等 CI → tag push → 等 tag CI → 建 Release（本地 dev-signed 产物 + API 上传；不 resolve `release.yml` 的 unsigned 构建）。
- `dist/`、`build/`、`artifacts/`、`netops/logs/` 全部 gitignored；旧 0.2.0 dist 备份在 `%TEMP%\netops-dist-0.2.0-backup`。

## 6. 本轮踩坑（避免重复）

- 版本 bump 前先把旧 `dist` 移走，否则 `test_installer_version_info` 失败（chicken-and-egg）；build_dist 先跑全量测试（dist 不在 → 产物测试 skip），构建后再跑全量会包含产物测试（本地 0 skip）。
- `git add -A` 前先 `git status` 看有没有临时文件（本会话 `.tmp_release_body.md` 用完删除，别提交）；`git diff --cached --check` 会对 CODE_OF_CONDUCT.md 报 blank line at EOF（无害）。
- 上传 `LICENSE` 资产是 working-tree 文件（本次为 CRLF，1,084 B），与 zip 内一致；v0.2.0 时是 LF 1,063 B——不影响内容，但若在意字节一致可 `git show HEAD:LICENSE > tmp` 再上传。
- 修改 `requirements-build`/git checkout 后 working tree 换行可能变 CRLF；dist 以构建时 working tree 为准。
- `ask_user_question` 在 run_code 默认 120s 超时：要设 `timeoutMs: 600000`。
- teammate 协作：task write_scopes 不够时用 `team_task_update(action="edit", write_scopes=...)` 扩 scope 再继续（本轮 trend 与 packaging 都没越界）。

## 7. 可直接对用户说的确认语

「v0.2.1 pre-release 已发（tag + GitHub Release，zip/Setup/SHA256SUMS/LICENSE 已上传并核对哈希；托管 CI 绿）。本轮含：趋势窗口/不含复测、定时巡检脚本随包、CODE_OF_CONDUCT、Pillow 13、GUI 阈值/硬超时、单侧漂移；877 测试全绿、覆盖 81.11%。剩下的大项是真机联调、SignPath/正式签名，以及逐帧查看器、SNMPv3 等功能。」
