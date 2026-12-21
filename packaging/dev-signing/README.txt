NetOps Local Code Signing — 开发/内部试用签名证书
====================================================

证书: CN=NetOps Local Code Signing（RSA 3072 / SHA-256，代码签名 EKU）
有效期: 2026-12-21 ~ 2028-12-21
SHA-1 指纹: E25017A579FB7737661E099569D6A648E5D4B66D
公钥证书: NetOps-Local-CodeSigning.cer（本目录；可公开分发）

用途与限制
---------
* 这是自签（self-signed）的开发证书，仅用于本机/内部试用包签名，让签名流程、时间戳、
  Authenticode 校验链路可端到端运行；**不是**商业/公开受信任证书。
* 默认情况下 Windows 不信任它：Get-AuthenticodeSignature 状态会是 UnknownError
  （不受信任的根证书），SmartScreen 仍可能拦截。
* 如要在自己的机器上信任它：以当前用户运行同目录的 install-dev-cert.ps1（在仓库里是
  scripts\install-dev-cert.ps1），Windows 会弹出安全确认，请核对指纹后点“是”；脚本把公钥
  导入 CurrentUser\Root 与 CurrentUser\TrustedPublisher。信任后签名状态应为 Valid。
* 撤销信任：同目录 uninstall-dev-cert.ps1（仓库里 scripts\uninstall-dev-cert.ps1）。
* 私钥仅保存在构建机的 CurrentUser\My 证书存储（可导出），**没有**提交进仓库/zip。
* 对外正式发布请用受信任的商业/组织证书重新构建：
    pwsh -File build_dist.ps1 -SignPfx cert.pfx -SignPfxPassword ***
  或 -SignThumbprint <SHA1>；不要把本开发证书作为对外信任根。

重建流程
--------
1. 在装有证书的机器上直接运行 build_dist.ps1（会自动发现 CN=NetOps Local Code Signing
   并用于签名；也可显式传 -SignThumbprint E25017A579FB7737661E099569D6A648E5D4B66D）。
2. 证书丢失/过期：运行 scripts\new-dev-cert.ps1 生成新证书并更新本目录的 .cer，然后重建。

自动发现条件：CN=NetOps Local Code Signing 且 HasPrivateKey，位于 CurrentUser\My。
传 -SignPfx 或 -SignThumbprint 时优先用传入的证书；-NoSign 可强制不签名。