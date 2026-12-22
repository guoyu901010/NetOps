# SignPath Foundation 开源免费签名：申请与接入准备

官方页面：<https://signpath.org/> · 条款：<https://signpath.org/terms> · 申请表：<https://signpath.org/apply>

> 状态（2026-12-22）：**尚未提交申请；维护者决定暂缓**（先发布 `v0.2.0` 自签 pre-release）。项目已选择 MIT 协议、仓库已公开；`v0.1.0` 与 `v0.2.0` 均已作为 pre-release 发布（<https://github.com/guoyu901010/NetOps/releases>），二进制使用自签开发证书。申请表仍需要维护者联系邮箱、姓名与对 Terms/Code of Conduct 的确认；提交前还需按条款补齐 “Code signing policy” 章节（见 §5 第 0 步）。
> 审核结果与时长由 SignPath Foundation 决定；本文档是申请材料与通过后的接入步骤。

## 1. 免费签名是什么

- SignPath Foundation 为符合条件开源项目提供免费 SignPath.io 云端签名；私钥保存在其 HSM，不在本机。
- 通过 SignPath Foundation 证书签名时，**发布者显示为 SignPath Foundation**（证书发给 Foundation，不是个人/公司）；
  它验证“二进制来自公开的开源仓库构建”并为其背书。
- 需要申请+审核；通过后在 GitHub Actions 中调用 SignPath 签名动作，**免费**。
- 官方条款（节选）：<https://signpath.org/terms>
  - 无恶意软件；使用 **OSI 认可的开源协议**，无商业双授权；不得包含专有/闭源组件（系统库除外）；
  - 项目活跃维护、**已发布**、有文档；
  - 只签自己的项目/源码构建产物；遵守 Code of Conduct；SignPath 可在违规时暂停/吊销。

## 2. 当前资格核对（2026-12-21）

| 条件 | 状态 | 说明 |
|---|---|---|
| OSI 开源协议 | ✅ | 根目录 [`LICENSE`](../LICENSE) 为 MIT（© 2026 NetOps） |
| 公开仓库 | ✅（本轮改 public） | <https://github.com/guoyu901010/NetOps> |
| 已发布（Released） | ✅ | GitHub Release `v0.1.0`（2026-12-21，pre-release）与 `v0.2.0`（2026-12-22，pre-release）：<https://github.com/guoyu901010/NetOps/releases>；预构建均为自签开发证书；正式签名待 SignPath 通过后出新版 |
| 有文档 | ✅ | 根 [`README.md`](../README.md)、[`netops/README.md`](../netops/README.md)、[`HANDOVER.md`](../HANDOVER.md)、`packaging/使用说明.txt` |
| 活跃维护 | ✅ | 2026-12-19 起持续迭代，CI 通过 |
| 无专有组件/商业双授权 | ✅ | 项目代码 MIT；依赖均为开源（scapy GPL-2.0、pywin32 PSF、Pillow HPND、PyYAML MIT、coverage Apache-2.0 等）；不包含闭源组件 |
| 只签自己的构建 | ✅ | 源码+构建脚本均在本仓库 |
| 无恶意软件 | ✅ | 全程只读诊断工具；白名单 3 个本机动作需确认 |

备注：`scapy` 为 GPL-2.0，PyInstaller 打包会把其放入便携包；发布二进制时请保留/遵守其 GPL 条款（源码链接、许可声明）。若审核方对此有疑问，可先提交申请确认。

## 3. 申请前还需要你（维护者）提供/确认

**2026-12-22 维护者决定：暂缓提交申请**（先发布 v0.2.0 自签 pre-release）。恢复申请时先确认下列 1-3 并补齐 §5 第 0 步的条款要求。

1. **联系邮箱**（SignPath 表单必填；建议用你能长期接收的邮箱）与姓名/称呼；
2. 勾选同意 **Terms** 与 **Code of Conduct**（<https://signpath.org/terms>）；
3. 是否以个人维护者身份申请（SignPath Foundation 不要求个人实名证书，但表单会问项目/组织信息）；
4. 审核通过后：在 GitHub 安装 **SignPath GitHub App** 并授权本仓库；在 SignPath 创建 project / signing policy，取得 organization ID、project slug、policy slug 与 API token（存 GitHub Actions secret）。

我可以代填草稿并提交（需要你给邮箱与确认条款）；也可以你在 <https://signpath.org/apply> 自己提交，我把下面答案准备好。

## 4. 申请表答案草稿

- **Project name**: NetOps
- **Repository**: https://github.com/guoyu901010/NetOps
- **License**: MIT
- **Primary language / stack**: Python 3.13, Windows desktop (Tkinter), PyInstaller onedir, Inno Setup 6 installer
- **Project description**: NetOps is a read-only Windows network diagnosis toolbox. It collects local endpoint checks, vendor switch/router configurations (Huawei VRP, H3C Comware, Cisco IOS/XE, Ruijie RGOS, ZTE, Juniper) and pcap evidence, then produces deterministic diagnosis, compliance suggestions, incident history, retest/rollback closure and bundle reports. A local-only Tkinter GUI plus a console CLI are included; safe remediation is limited to three allow-listed local actions with explicit confirmation and rollback.
- **Why it qualifies**: fully open-source MIT code; own code; no proprietary dependencies; actively maintained; documented; released via GitHub Releases; built from public repo via GitHub Actions (once signing workflow added).
- **Release**: v0.2.0 (candidate; hardening + unattended runs + CI/release automation); v0.1.0 already published as a pre-release with source archives and an initial Windows package (self-signed dev certificate, to be replaced by a SignPath-signed build).
- **Maintainer**: guoyu901010 (GitHub); contact email: <待填>
- **Existing signing**: local self-signed dev certificate only, for testing; no commercial certificate.

## 5. 通过后的接入步骤（待办）

0. **提交前必须补齐（SignPath Terms 的 “Specify a code signing policy” 要求，当前未做）**：
   - 在 `README.md` 首页与 Release 页（download 页）用 “Code signing policy” 作标题/链接，写明 “Free code signing provided by SignPath.io, certificate by SignPath Foundation”；
   - 写明团队角色与成员（本仓库当前为单人维护者，按实际如实填写）：Committers and reviewers: @guoyu901010；Approvers: @guoyu901010；
   - 隐私政策链接或声明（可引用 README「安全与隐私」：不向其它网络系统传输信息，除用户明确发起的探测目标/采集设备；并说明第三方组件）；
   - Release 页的 Download URL 字段应指向一个写明上述 policy 的页面（如 GitHub Releases 页 + README 链接）。
1. 在 SignPath 创建项目 + signing policy（例如 `release-signing`），记录 `organization-id`、`project-slug`、`policy-slug`；把 API token 放进 GitHub repo secret `SIGNPATH_API_TOKEN`。
   仓库已有手动 `.github/workflows/release.yml`（build → 可选 PFX 签名 → 校验 → 可选 publish）与 `Build and installer` CI job，可作为接入基础；当前无 `SIGNPATH_*` secrets。
2. 增加构建 job：在 `windows-latest` 上 `pip install -r requirements-build.txt`，安装 Inno Setup 6（choco/innosetup 或官网安装包），运行 `build_dist.ps1 -SkipInstaller`（先出 zip；安装器可在签名后另跑）；
   用 `signpath/github-action-submit-signing-request` 上传待签产物/发起签名；或用 SignPath 的“GitHub Actions 构建验证”模式。
3. 签名策略（自由文本）示例：
   - 仅允许来自 `refs/tags/v*` 的构建；
   - 仅允许 `dist/NetOps/NetOps.exe`、`dist/NetOps/NetOpsCLI.exe`、`dist/NetOps-Setup.exe` 作为签名产物；
   - 要求审批（maintainer manual approval）后再签。
4. 签名后的产物上传 GitHub Release；`Get-AuthenticodeSignature` 显示 `Valid`、发布者 `SignPath Foundation`；
   `SHA256SUMS.txt` 重新生成；不再附带 `dev-signing/`。
5. 更新 README / HANDOVER 的签名说明和下载链接。

参考工作流片段（需替换 org/project/policy；当前**未启用**，等账号和密钥就绪后再加）：

```yaml
name: SignPath release signing
on:
  workflow_dispatch:
  push:
    tags: ['v*']
permissions:
  contents: read
  actions: read
jobs:
  build-and-sign:
    runs-on: windows-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: '3.13' }
      - run: |
          python -m pip install -r requirements-build.txt
          # install Inno Setup 6.7.3 on the runner, then build unsigned artifacts
          pwsh -NoProfile -File .\build_dist.ps1 -NoSign
      - name: Sign with SignPath
        uses: signpath/github-action-submission@v1
        with:
          organization-id: ${{ vars.SIGNPATH_ORG_ID }}
          project-slug: netops
          signing-policy-slug: release-signing
          github-token: ${{ secrets.GITHUB_TOKEN }}
          api-token: ${{ secrets.SIGNPATH_API_TOKEN }}
          wait-for-completion: true
          output-artifact-directory: signed
```

（示意片段：动作名称/参数与实际签名顺序以 SignPath 当前文档为准——通常先签 `NetOps.exe`/`NetOpsCLI.exe`，再打入安装器并签 `NetOps-Setup.exe`，最后上传 Release；<https://about.signpath.io/documentation/>；通过后再精确对齐版本与 policy。）

## 6. 若申请不通过/来不及

- 不公开/内部：自签开发证书（见 `CERTIFICATES.md` 第 5 节）本机 Valid + `dev-signing\install-dev-cert.ps1`；
- 对外发布：购买受信任 OV/EV 代码签名证书或用 Azure Artifact Signing（付费）；
- 不要用自签证书冒充公开受信，也不要声称已取得 SignPath 签名（尚未提交）。
