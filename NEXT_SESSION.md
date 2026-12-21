# NetOps 新会话交接（2026-12-21 22:10 Asia/Shanghai）

> **新会话先读这一页。** 完整历史/细节在 [HANDOVER.md](HANDOVER.md)（重点 §23：Agent Teams 0.2.0 加固）；SignPath 申请答案草稿在 [packaging/SIGNPATH.md](packaging/SIGNPATH.md)。
> 上一轮用户要求：**「除了真机联调，智能体团队协作都弄完再找我确认」**。工作已完成，正在等用户确认（见 §2）。**不要重新做已完成的工作。**

## 1. 一句话状态

- 仓库：公开 MIT，<https://github.com/guoyu901010/NetOps>，工作树干净。`main` 在写此页时为 **`5dfd6a4`**（0.2.0 加固 + 文档；CI run 50815142091 success）；写此页后又提交了**只含本交接文档**的 commit，最新 SHA 以 `git log -1` 为准。
- 版本：**0.2.0 候选**（`netops/__init__.py::__version__` 已是 `0.2.0`）；`v0.2.0` tag 和 GitHub Release **尚未创建**（等用户确认）。
- 测试/CI：**855 tests / 35 files**（原 714）；本地 0 skip，本地 `scripts/ci.ps1` exit 0；覆盖率 **80.49%**（11,718 stmts / 2,286 miss）。
- 托管 CI：最终 main run [50815142091](https://github.com/guoyu901010/NetOps/actions/runs/50815142091) **success**（`Tests and coverage` + `Build and installer` 两 job）；前一个 run 50813310134 也是 success；`v0.1.0` tag（d7fe669）run 50814349764 success。
- 本地构建（自签开发证书，**尚未发布**）：`dist/NetOps-v0.2.0-win64.zip` 33,766,623 B / SHA256 `5a11bb401a34da3d28dd78f493443bea222848c262f2013e6a140cc496b61229`；`dist/NetOps-Setup.exe` 29,786,056 B / SHA256 `3e1929089edbc72e4579c1e774415de40517188cc3480e879ddd2e261474745f`；zip 1407 entries；selftest 8/8；CLI `--version` = netops 0.2.0；三 exe 自签 dev cert Valid。
- **SignPath 申请尚未提交**；`v0.2.0` **未发布**；**真机联调未做**（用户明确排除）。

## 2. 等用户确认的事（新会话开场应先问）

1. **SignPath 申请**：需要用户提供**联系邮箱** + 明确同意 SignPath 的 **Terms** 与 **Code of Conduct**（<https://signpath.org/terms>）。拿到后去 <https://signpath.org/apply> 提交；申请表是 HubSpot 嵌入表单（需浏览器；本机无 gh CLI，可用 Python + GitHub token 处理其他 API）。答案草稿在 `packaging/SIGNPATH.md`；项目名 NetOps、repo URL、MIT、v0.2.0 candidate、联系人等按文档。**不得说已经提交/获批。**
2. **v0.2.0 是否现在发布 / 怎么发**：
   - a) 现在发 **pre-release（自签 dev cert，内部评估）**：创建并 push `v0.2.0` tag（从 main），然后建 GitHub Release、上传本地 `dist/NetOps-v0.2.0-win64.zip` / `NetOps-Setup.exe` / `SHA256SUMS.txt` / `LICENSE`（需把 `dist/SHA256SUMS.txt` 同步为 0.2.0 的两行；当前已是 0.2.0，见 §5）。
   - b) 等 SignPath / 商业证书到位再发正式版（推荐对外；届时 `release.yml` 或本地 `build_dist.ps1 -SignPfx` 重建签名包）。
   - 手动 `.github/workflows/release.yml` 已就绪：`workflow_dispatch` 输入 `tag=v0.2.0`、`version=0.2.0`、`publish=true/false`；没有 `SIGN_PFX_BASE64`/`SIGN_PFX_PASSWORD` secrets 时只能 unsigned 构建；`publish=true` 会拒绝已存在 release；**拒绝覆盖 v0.1.0**。如果只是现在发 dev-signed pre-release，用本地构建产物 + API 上传更符合当前状态。
3. 小项：`LICENSE` 版权人目前是 `guoyu901010`（要不要真名/公司名）。
4. （可选）是否开始**真机联调**（用户之前说最后再做；没有设备/时间时不要假装做了）。

## 3. 本轮（0.2.0 候选）做了什么 — 摘要

7 个 teammate（security-hardening / snmp-hardening / ops-ux / pcap-tuning / scheduled-checks / ci-release / docs-oss，task-22..28）+ lead 集成；完整细节见 HANDOVER §23。

- **安全**：`device_running_config.txt` 完全匿名化（合成设备名/描述/IP；`<REDACTED_DEVICE_HASH>`）；`bundle`/HTML/`gui.presenters`/device evidence 边界脱敏（pcap 附件不脱敏；本地原始日志仍明文）；SSH 持久 `netops/known_hosts` + `accept-new`、`device.ssh_known_hosts`/`ssh_host_key_checking`；`.gitignore` 加 `netops/known_hosts(.old)`；**git 历史已用 filter-branch 清洗**（旧哈希/内网地址/baseline/spec 移除并强推）；baseline 文件移到 ignored `netops/logs/archive/`；`NetOps.spec` 不再跟踪。
- **SNMP**：显式 `snmp_community`（无默认 public；缺失报中文错）；v2c GETBULK（`snmp_bulk_size` 默认16，0=GETNEXT；v1 仅 GETNEXT；首次 error-status 回退）；IPv6 字面量 AF_INET6；v3 明确报错（USM 未实现）。
- **在线批量**：整批 `--hard-timeout`（别名 `--batch-timeout`）；`cancel_event`/`cancel_cb`；Ctrl+C 优雅取消；daemon 线程池不阻塞退出；GUI 并发 1..16 + 进度条/已处理 + 取消；结果新增 `hard_timeout_s`/`cancelled`/`timed_out`。
- **pcap**：`dns_slow_ms`/`tcp_slow_ms`/`raw_auto_min_bytes` 参数；`NETOPS_RAW_AUTO_MIN_BYTES`；config `pcap.*`；CLI `analyze-pcap`/`run` 的 `--dns-slow-ms`/`--tcp-slow-ms`/`--raw-auto-min-bytes`；默认 500/1000ms/512KiB；GUI/retest 仍用默认。
- **无人值守**：`scripts/netops_scheduled_check.ps1` / `register_netops_scheduled_task.ps1` / `unregister_netops_scheduled_task.ps1`、`packaging/SCHEDULING.md`、`netops/tests/test_scheduled_tasks.py`（34 项）；**未真实注册任务**；脚本未进 zip/安装器。
- **CI/发布**：`ci.yml` 两 job（`Tests and coverage`、`Build and installer`；Inno 6.7.3 固定 SHA256；Node24 actions：checkout@v7 / setup-python@v7 / upload-artifact@v7 / download-artifact@v8）；`release.yml` 手动；`build_dist.ps1 -Python/-NoSign`、去本机路径；`requirements-build` pin cryptography 50.0.2 / bcrypt 5.0.0 / zstandard 0.25.0；安装包带 `LICENSE` / `THIRD_PARTY_NOTICES.md` / `licenses/scapy-GPL-2.0.txt`。
- **文档/社区**：`CHANGELOG`、`CONTRIBUTING`、`SECURITY`、`THIRD_PARTY_NOTICES`、`docs/ARCHITECTURE.md`、issue 模板、PR 模板、`dependabot.yml`；README/netops README/使用说明更新。
- **GitHub 设置**：main 分支保护（required checks：`Tests and coverage (Windows, Python 3.13)`、`Build and installer (Windows, Python 3.13)`；strict；force push/delete 禁止；linear history；enforce_admins=false）；secret scanning + push protection + Dependabot security updates + vulnerability alerts + automated fixes + private vulnerability reporting 均开启；non-provider patterns/validity checks 请求返回 disabled。Dependabot 4 个 PR 已关闭并删除分支；`dependabot.yml` 加 pillow/cryptography major ignore。

## 4. 未做 / 已知限制（不要误称已完成）

- **真机联调**（用户明确排除）：真实 SSH/SNMP/多厂家配置；当前只有 mock/假 agent + 本机 IPv6 loopback。
- SignPath 申请/审批/正式签名；v0.2.0 发布；真实商业证书（仍无）。
- 上一轮建议中列为后续大功能的：SNMPv3/USM、TCP 重组/TLS 解密、逐帧查看器、自动更新、安装包瘦身、GUI 阈值输入、真实鼠标级 GUI 验收；`CODE_OF_CONDUCT.md` 未加。
- 旧 GitHub Release v0.1.0 的资产仍是旧的自签构建（0.1.0，未替换）；历史清洗后旧 commit 可能被 GitHub 短暂缓存（无 fork/clone 记录）。
- `dist/` 当前本地产物是 dev-signed；托管 build job 的产物是 unsigned 且未用于 Release。构建发生在历史清洗/字符串修复之前，但唯一差异是 compliance 提示命令里的占位符文本；随后托管 build job 从当前代码实建成功（unsigned）。如要发布，建议确认后从当前 HEAD 重新本地构建或按选定的签名路线重建，并同步哈希。

## 5. 关键文件 / 命令 / 环境

- 工作目录：`C:\Users\guoyu\lobsterai\NetOps`；Python 3.13：`C:\Users\guoyu\AppData\Local\Programs\Python\Python313\python.exe`。
- 全量测试：`python -m unittest discover -s netops/tests -t .`（本地 ~2 min）。
- 本地 CI：`pwsh -NoProfile -ExecutionPolicy Bypass -File scripts\ci.ps1`（exit 0；写 artifacts/，ignored）。
- 重建：`pwsh -NoProfile -ExecutionPolicy Bypass -File .\build_dist.ps1`（约 3–5 min；自动发现本机自签 dev cert 并签三 exe；`-NoSign` 可跳过）。**注意**：若改版本号后旧 `dist` 的安装器版本测试会先失败（chicken-and-egg）；先把旧 `dist` 移走再构建，构建后重跑全量。
- 打包签名验证：`Get-AuthenticodeSignature dist\NetOps\NetOps.exe,dist\NetOps\NetOpsCLI.exe,dist\NetOps-Setup.exe` → 本机 Valid（CN=NetOps Local Code Signing）。
- 资质/流程：`packaging/SIGNPATH.md`（申请答案草稿 + 通过后接入）、`packaging/CERTIFICATES.md`（PFX/证书 runbook）、`packaging/SCHEDULING.md`、`HANDOVER.md` §23、`CHANGELOG.md`。
- `dist/SHA256SUMS.txt` 当前：zip 5a11bb40…、Setup 3e192908…（与 HANDOVER §23.1 一致）。`dist/`、`build/`、`artifacts/`、`netops/logs/` 全部 gitignored。
- 本机 ignored 数据：`netops/logs/pcap/real-sample.pcapng`（复制来的真实样本，本地 `test_pcap_analyzer` 的 REAL_SAMPLE 默认路径；可用 `NETOPS_REAL_SAMPLE` 覆盖；托管无样本→skip 1）；`netops/logs/archive/`（baseline 旧档）；截图在 `netops/logs/gui-desktop-*.png`。
- GitHub token：无 gh CLI；用 GCM 模式取（不打印/不写 token）：`git credential fill`（protocol=https, host=github.com）；API header `Authorization: Bearer <token>`；账号 `guoyu901010`。旧的 `.cowork-temp` 已删除（曾含 pre-scrub bundle 已删）。
- 分支保护已开启：直接 push main 仍可用（enforce_admins=false，admin）；不要 force push main，除非明确需要（保护开 allow_force_pushes=false，会拒绝）。

## 6. 本轮踩坑（避免新会话重复）

- `test_scheduled_tasks.py` 在托管 runner 上因 `TEMP` 为 8.3 短路径（RUNNER~1）失败 8 项 → 已把测试里 `tmp = Path(td)` 改成 `Path(td).resolve()`（22 处）；本地 34 项 OK；托管全绿。
- 历史 scrub 的 regex `password irreversible-cipher \S+` 曾吃掉字符串闭合引号 → `compliance.py` / `test_compliance.py` / `test_security_hardening.py` SyntaxError；已在 `2e60739` 修 6 处；v0.1.0 tag 也单独修复 4 处（tag d7fe669，run 50814349764 success）。若再改 scrub 正则务必先跑 `compileall`。
- 首个 0.2.0 本地 build 因旧 dist 0.1.0 版本测试失败 → 移走旧 dist 再 build。
- 托管 `Build and installer` 首次就成功安装 Inno 6.7.3 并构建；artifact 上传也成功（之前 0.1.0 时配额问题目前未见）。
- 网络偶发 TLS timeout/SSL EOF；脚本重试即可；push 曾失败一次，重试成功。
- GitHub API 的 `required_status_checks.contexts` 返回可能是字符串数组（不是 dict）；不要像旧脚本那样按 dict 索引。
- 历史清洗后旧 `v0.1.0` tag SHA 已变（`d7fe669`）；GitHub Release v0.1.0 仍存在（资产旧）。`.cowork-temp` 已删，没有本机 pre-scrub 备份；不要尝试恢复旧真实数据。

## 7. 可直接对用户说的确认语（中文）

「除真机外都做完并绿了（855 测试，托管 CI 双 job 通过，0.2.0 候选自签构建就绪）。请你确认三件事：① 给我 SignPath 的联系邮箱并同意 Terms/CoC，我提交申请；② v0.2.0 现在发 pre-release（自签）还是等 SignPath/证书再发；③ 版权人保持 guoyu901010 可以吗？真机联调留到后面。」
