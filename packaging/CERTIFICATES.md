# 对外正式签名（商业/组织受信证书）接入清单

> 现状：仓库交付物使用自签开发证书 `CN=NetOps Local Code Signing`，本机已导入信任（Valid），
> 但**公众机器默认不信任**。对外发布必须换用受信任的商业/组织代码签名证书。本文件是拿到证书后的
> 操作清单；所有代码路径已就绪并测试（见下）。

## 1. 准备证书（一次性）

任一形式：
- **PFX 文件**（推荐）：从受信 CA（DigiCert / Sectigo / GlobalSign / Certum / SSL.com 等 OV/EV Code Signing）
  取得 `.pfx` 与密码；不要把 PFX/密码提交进 git。
- **证书存储 + 指纹**：证书装在构建机 `CurrentUser\My` 或 `LocalMachine\My`（含私钥，例如 USB token/HSM 驱动）；
  记下 SHA-1 指纹。

签名证书要求：Code Signing EKU、带私钥、未过期；EV/OV 证书对 SmartScreen 信誉更有利。

## 2. 重建并签名

```powershell
# PFX 方式（时间戳默认 http://timestamp.digicert.com，可用 -TimestampUrl 覆盖）
pwsh -File .\build_dist.ps1 -SignPfx C:\secure\NetOps-CodeSigning.pfx -SignPfxPassword '<password>'

# 或：证书存储中的指纹（USB token/HSM 等）
pwsh -File .\build_dist.ps1 -SignThumbprint <SHA1-thumbprint>
```

- 传入 `-SignPfx` 或非开发证书的 `-SignThumbprint` 时，`build_dist.ps1` **不会**把 `dev-signing/`（自签公钥/信任脚本）复制进 zip/安装器；
  也不要再加 `-IncludeDevSigning`。
- 会依次签：`dist\NetOps\NetOps.exe`、`dist\NetOps\NetOpsCLI.exe`（zip 前）、`dist\NetOps-Setup.exe`（Inno 之后）。
- `sign_dist.ps1` 若有 `signtool.exe`（PATH 或 Windows Kits）用 signtool；否则用 PowerShell `Set-AuthenticodeSignature`。
  signtool 参数中的重复 `/fd sha256` 已修复（2026-12-21）。
- `-SkipInstaller` 仍可用（只签便携包，不生成安装器）。

## 3. 验证（必须做）

```powershell
$root = (Get-Location).Path
& .\packaging\sign_dist.ps1 -VerifyOnly -Files @("$root\dist\NetOps\NetOps.exe", "$root\dist\NetOps\NetOpsCLI.exe", "$root\dist\NetOps-Setup.exe")
Get-AuthenticodeSignature dist\NetOps\NetOps.exe, dist\NetOps\NetOpsCLI.exe, dist\NetOps-Setup.exe |
    Select-Object Path, Status, @{n='Signer';e={$_.SignerCertificate.Subject}}
Get-Content dist\SHA256SUMS.txt
```

（`-Files` 是数组参数，需在当前 PowerShell 会话里用 `& .\packaging\sign_dist.ps1 ...` 调用；`pwsh -File` 会把逗号分隔参数当字符串，默认不带 `-Files` 则校验 `NetOps.exe`+`NetOps-Setup.exe`。）

- 期望：三个文件 `Status=Valid`、Signer 为你的 CA/组织名称、带时间戳（`TimeStamperCertificate` 非空）。
- 在一台**未安装任何自签根证书**的干净 Windows 10/11 上复制 zip/Setup，确认“属性 → 数字签名”显示你的发布者，
  且 SmartScreen 不再显示“未知发布者”（EV/新证书仍可能有声誉积累期）。
- `dist/NetOps/dev-signing/` 不应存在；`使用说明.txt` 第八节仍描述自签（商业签名版本可在发版前改文案）。

## 4. 已测试 / 未测试

- 已测：`-Thumbprint`（开发证书）签名 → Valid；`-Pfx` 的 PowerShell fallback 路径用一次性密码保护 PFX 副本签 `NetOps.exe` → Valid；
  `-VerifyOnly` 返回 0；自签 → UnknownError → 信任 → Valid 生命周期；`dev-signing/` 条件复制。
- 未测：**signtool.exe 真实路径**（本机无 Windows SDK/signtool；参数已对照文档修正，逻辑与 signtool `/fd sha256 /f <pfx> /p <pwd> /tr <url> /td sha256 <file>` 一致）；真实 CA 证书（当前环境没有）。
- CI（GitHub Actions）现有两个 job：`Tests and coverage` 与 `Build and installer`（Inno 6.7.3 → `build_dist.ps1 -NoSign` → 校验产物 → 安装器产物测试），不持有签名密钥。
- 手动 `.github/workflows/release.yml`（`workflow_dispatch`）支持可选 repo secrets `SIGN_PFX_BASE64` 与 `SIGN_PFX_PASSWORD`：两者同时存在时解码到 `RUNNER_TEMP` → `build_dist.ps1 -SignPfx ...` → 要求 Authenticode `Valid` → always 清理；否则 unsigned。`publish=true` 才创建 GitHub Release（拒绝覆盖 `v0.1.0`）。不要把 PFX/密码提交进仓库；当前未配置 secrets，故 release workflow 尚未做真实证书签名验证。

## 5. 自签开发证书路径（仅内部试用）

`CN=NetOps Local Code Signing`（SHA-1 `E25017A579FB7737661E099569D6A648E5D4B66D`，2026-12-21~2028-12-21）：
- 本机已导入 CurrentUser Root + TrustedPublisher → 三个 exe Valid。
- 他机信任：运行 zip/安装目录 `dev-signing\install-dev-cert.ps1`；撤销 `dev-signing\uninstall-dev-cert.ps1`。
- **不要**把自签证书当作对外公开信任根。