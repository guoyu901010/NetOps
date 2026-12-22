# NetOps 新会话交接（2026-12-22 09:15 Asia/Shanghai）

> **新会话先读这一页。** 完整历史/细节在 [HANDOVER.md](HANDOVER.md)（重点 §24：2026-12-22 v0.2.0 pre-release 发布；§23：0.2.0 加固；§22：MIT 开源 / SignPath 准备）；SignPath 申请答案草稿在 [packaging/SIGNPATH.md](packaging/SIGNPATH.md)。
> 上一轮用户确认（2026-12-22）：**SignPath 暂不提交；现在发 v0.2.0 pre-release（自签 dev cert、内部评估）；LICENSE 版权人改为 © 2026 NetOps；真机联调暂不安排；Dependabot PR #5 发完 0.2.0 再处理**。这几项已完成，见 §1/§3。

## 1. 一句话状态

- 仓库：公开 MIT，<https://github.com/guoyu901010/NetOps>。`main` 在写此页时为 **`3e4f6e5`**（v0.2.0 发布 commit `fcc7979` + Dependabot PR #5 squash `3e4f6e5`）；写此页后已提交只含交接文档的 commit `9ed94ce`（CI run [50942879815](https://github.com/guoyu901010/NetOps/actions/runs/50942879815) success）；之后若再改文档，最新 SHA 以 `git log -1` 为准。
- **v0.2.0 已发布为 GitHub pre-release**（2026-12-22 09:03 +08；release id `492086417`）：<https://github.com/guoyu901010/NetOps/releases/tag/v0.2.0>；tag `v0.2.0`（annotated，tag object `db0bc36`）→ commit `fcc7979`。**自签 dev cert（CN=NetOps Local Code Signing，本机 Valid），内部评估用，非公开受信。**
- 发布资产（API digest 与本地一致）：
  - `NetOps-v0.2.0-win64.zip` **33,766,844 B** / SHA256 `569c4bd32020bee2c5d2018b4fe6aa9c7c0732297969c79c6db5e5ac24b4d155`；zip 1407 entries
  - `NetOps-Setup.exe` **29,782,952 B** / SHA256 `bc5ef2ebcd316e6104392bb4ec61c4cb28421fc5f71c8ce43b63d1f809ecd7b6`
  - `SHA256SUMS.txt` 175 B；`LICENSE` 1,063 B
  - zip 解压 `NetOps.exe --selftest` → 8/8 ok；`NetOpsCLI.exe --version` → `netops 0.2.0`；`NetOps.exe` 8,585,888 B / `NetOpsCLI.exe` 8,359,184 B；FileVersion 0.2.0.0；三 exe Authenticode Valid。
- **LICENSE 版权人已改为 `© 2026 NetOps`**（原 guoyu901010；GitHub owner/URL 不变；README/netops README/使用说明/SIGNPATH 同步）。
- 测试：**855 tests / 35 files**；本地全量 OK（0 skip，含安装器产物测试）、覆盖率 80.49%。托管 CI：main `9ed94ce`（文档）→ [50942879815](https://github.com/guoyu901010/NetOps/actions/runs/50942879815) **success**；main `3e4f6e5`（PR #5 合并后）→ [50941917558](https://github.com/guoyu901010/NetOps/actions/runs/50941917558) **success**；tag `v0.2.0` → [50940367195](https://github.com/guoyu901010/NetOps/actions/runs/50940367195) **success**；发布 commit `fcc7979` main → [50939861762](https://github.com/guoyu901010/NetOps/actions/runs/50939861762) **success**。
- **Dependabot PR #5 已合并**：coverage 7.18.0 / PyYAML 6.0.5 / bcrypt 5.1.0 / zstandard 0.26.0；PR CI [50941274824](https://github.com/guoyu901010/NetOps/actions/runs/50941274824) success → squash merge `3e4f6e5` → main CI success；`test_engineering_assets` 的 PyYAML 断言已改成接受任意 6.x patch pin。dependabot 分支已删。
- **SignPath 申请：尚未提交；用户 2026-12-22 决定暂缓。真机联调：未做 / 未安排。**
- 旧的 0.2.0 候选哈希 `5a11bb40…` / `3e192908…` 已被上面新哈希取代（因为 LICENSE / 使用说明内容变了）。

## 2. 待确认 / 待办（没有阻塞项）

本轮 5 个确认项用户都已回答并完成。后续候选（未排期，需要时再问用户）：
1. **SignPath（已暂缓）**：如要恢复申请——先按条款在 README 首页 + Release 页补 “Code signing policy” 章节（正文 “Free code signing provided by SignPath.io, certificate by SignPath Foundation”、团队角色、隐私声明；清单见 `packaging/SIGNPATH.md` §5 第 0 步），再向用户要联系邮箱、First/Last Name 与 Terms/CoC 同意；申请表 <https://signpath.org/apply>（HubSpot 嵌入，需浏览器）。通过后接 SignPath GitHub App + 签名 workflow（目前 `release.yml` 的 SIGNPATH_* secrets 未配置）。
2. **公开受信任正式发布**：v0.2.0 是自签 pre-release；正式对外仍需商业/组织证书或 SignPath 通过后重建发布。
3. **真机联调**（用户 2026-12-22 确认继续留到最后）：真实 SSH/SNMP/多厂家设备；未做，不要假装做了。
4. 后续大功能（未做）：SNMPv3/USM、TCP 重组/TLS 解密、逐帧查看器、自动更新、GUI 阈值输入、真实鼠标级 GUI 验收；`CODE_OF_CONDUCT.md` 未加。
5. 旧 `v0.1.0` Release 资产（自签旧构建）保留未替换。
6. Dependabot 提示 43 个 vulnerability alerts（5 critical / 24 high / 14 moderate），本轮未逐项核对/处理：<https://github.com/guoyu901010/NetOps/security/dependabot>。
7. 本轮没有重跑安装器 silent install/uninstall 冒烟（只做了 zip 解压 selftest 8/8、哈希/签名核对、21 项安装器/签名/工程资产测试）。

## 3. 本轮（2026-12-22 上午）做了什么 — 摘要

- 用户确认后：commit `fcc7979`（LICENSE © 2026 NetOps；README/netops README/使用说明/SIGNPATH 同步；README 指向 v0.2.0 Release + 资产清单；CHANGELOG `[0.2.0] - 2026-12-22` 已发布 pre-release 说明；SIGNPATH 状态暂缓 + §5 第 0 步 checklist）。
- 从 `fcc7979` 本地重建：`pwsh -NoProfile -ExecutionPolicy Bypass -File .\build_dist.ps1`（自动发现 dev cert）→ 855 tests OK → PyInstaller → CLI → 签 exe → zip → Inno Setup 6.7.3 → 签 Setup → SHA256SUMS；新哈希见 §1；zip 解压 selftest 8/8；CLI 0.2.0；构建后全量 855 OK（0 skip）。
- push main `fcc7979` → CI [50939861762](https://github.com/guoyu901010/NetOps/actions/runs/50939861762) success；push tag `v0.2.0` → CI [50940367195](https://github.com/guoyu901010/NetOps/actions/runs/50940367195) success；创建 GitHub Release v0.2.0（pre-release，id 492086417；name `NetOps v0.2.0 (pre-release, dev-signed)`）并上传 4 个资产，API digest 校验一致。
- Dependabot PR #5：rebase 到 main + 放宽 PyYAML 断言 → PR CI [50941274824](https://github.com/guoyu901010/NetOps/actions/runs/50941274824) success → squash merge `3e4f6e5` → main CI [50941917558](https://github.com/guoyu901010/NetOps/actions/runs/50941917558) success → 删 dependabot 分支；`[Unreleased]` CHANGELOG 记一条。
- 文档更新：HANDOVER §24、本页、README/netops README CI 结果与依赖 pin、CHANGELOG `[Unreleased]`。

## 4. 未做 / 已知限制（不要误称已完成）

- 真机联调未做；SignPath 申请未提交（暂缓）；无公开受信签名（v0.2.0 pre-release 是自签 dev cert）；没有正式版 Release（只有 pre-release）。
- 本轮未重跑安装器 silent install/uninstall 冒烟；未逐项处理 43 个 Dependabot vulnerability alerts；v0.1.0 旧资产未替换。
- 文档里的 HISTORICAL 段落（HANDOVER §22/§23 等）仍写 © 2026 guoyu901010 —— 那是历史记录，最新版权人为 © 2026 NetOps（LICENSE）。
- 历史清洗/匿名化状态同 §23（不要恢复已删数据；`netops/logs/` 等 ignored）。

## 5. 关键文件 / 命令 / 环境

- 工作目录：`C:\Users\guoyu\lobsterai\NetOps`；Python 3.13：`C:\Users\guoyu\AppData\Local\Programs\Python\Python313\python.exe`。
- 全量测试：`python -m unittest discover -s netops/tests -t .`（本地 ~60–120 s）。
- 本地 CI：`pwsh -NoProfile -ExecutionPolicy Bypass -File scripts\ci.ps1`。
- 重建：`pwsh -NoProfile -ExecutionPolicy Bypass -File .\build_dist.ps1`（约 3 min；自动发现本机 dev cert；`-NoSign` 跳过签名）。重建后哈希会变，发布前记得同步 Release 资产/文档。
- 签名验证：`Get-AuthenticodeSignature dist\NetOps\NetOps.exe,dist\NetOps\NetOpsCLI.exe,dist\NetOps-Setup.exe` → 本机 Valid（CN=NetOps Local Code Signing）。
- 文档：`HANDOVER.md` §24（本轮）/ §23（0.2.0 加固）/ §22（MIT+SignPath）；`packaging/SIGNPATH.md`（状态=暂缓 + §5 第 0 步 checklist）；`packaging/CERTIFICATES.md`；`packaging/SCHEDULING.md`；`CHANGELOG.md`。
- GitHub：无 gh CLI；token 用 GCM：`git credential fill`（protocol=https, host=github.com；不打印/不写 token）；API header `Authorization: Bearer <token>`；账号 `guoyu901010`。Release id `492086417`；tag `v0.2.0`。
- GitHub Release API：`POST /repos/guoyu901010/NetOps/releases`（`prerelease=true`/`draft=false`）+ `POST <upload_url>?name=...`（上传 zip/Setup/SHA256SUMS/LICENSE；响应带 `digest: sha256:...` 可核对）。`dist/`、`build/`、`artifacts/`、`netops/logs/` 全部 gitignored。
- 分支保护：required checks `Tests and coverage (Windows, Python 3.13)`、`Build and installer (Windows, Python 3.13)`（strict；enforce_admins=false）。push main 直接推可（admin），但需等 CI 绿后做 tag/release。建议流程：改 → push main → 等 CI → tag push → 等 tag CI → 建 Release。
- 本机 ignored 数据：`netops/logs/pcap/real-sample.pcapng`、`netops/logs/archive/`、截图 `netops/logs/gui-desktop-*.png`。

## 6. 本轮踩坑（避免重复）

- `ask_user_question` 在 `run_code` 默认 120 s 超时；第一次问 5 个确认项超时被取消 → 用 `run_code` 的 `timeoutMs: 600000` 重新问成功。以后向用户提问时给 `run_code` 设大 timeout。
- `git add -A` 把 `.tmp_session_inspect.py` 临时文件带进 commit → 已 `git rm --cached` 并 amend（未 push 前）。用临时文件后记得删，别 `git add -A`。
- 版本 0.2.0 不变时 build_dist.ps1 的 chicken-and-egg 不存在（老 dist 就是 0.2.0）；但 LICENSE/使用说明变化会让 zip/Setup 哈希变化 → 必须用新哈希。
- Dependabot PR 的 CI 失败只因 `test_engineering_assets` 硬编码 `PyYAML==6.0.3`；已改为正则 `^6\.\d+\.\d+$`。以后 Dependabot minor/patch 组应该能过（其他硬编码 pin 目前只剩 scapy 2.8.0）。
- 修改 dependabot 分支要先 `git fetch origin dependabot/...`，rebase 到 main，再 `git push --force-with-lease origin <local>:dependabot/...`；PR 是 strict 保护，必须 rebase 到最新 main 才能 merge。
- 托管 CI 日志可用 API `GET /repos/.../actions/jobs/<job_id>/logs` 下载（`%TEMP%\netops-ci-logs`）。
- 写文档时 HANDOVER 是 CRLF；`tools.edit` 混合换行也能匹配（已验证）。

## 7. 可直接对用户说的确认语

「v0.2.0 已发布为 pre-release（tag + GitHub Release，zip/Setup/SHA256SUMS/LICENSE 已上传，哈希核对一致；托管 CI 绿；855 测试通过）。SignPath 暂缓未提交、真机联调未安排；Dependabot PR #5 已合并、CI 绿。下一步要我做什么？」
