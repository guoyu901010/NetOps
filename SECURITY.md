# 安全策略 / Security Policy

NetOps 是一个本地运行的 Windows 网络诊断工具：默认只读采集，不向设备下发配置，不带遥测，也没有常驻网络服务。
我们欢迎善意的安全研究与漏洞报告，并会尽力在合理时间内修复。

## 支持范围 / Supported versions

| 版本 | 是否接收安全修复 | 说明 |
|---|---|---|
| 0.2.x（当前 `main`，候选发布） | ✅ 尽力支持 | 发布安全修复与新构建 |
| 0.1.x（GitHub Release `v0.1.0`） | ✅ 尽力支持 | 旧 pre-release，仍接收安全修复报告 |
| 更早的构建、个人修改版、未发布的中间提交 | ❌ 不保证 | 请先升级到最新版本再确认问题是否仍存在 |

截至 2026-12-21，最新公开 pre-release 为 `v0.1.0`；`0.2.0` 为包含本轮安全加固的候选版本（发布状态见 Releases）。
预构建包目前使用**自签开发证书**，不是公开受信任的代码签名；请只从 [GitHub Releases](https://github.com/guoyu901010/NetOps/releases)
下载并核对 `SHA256SUMS.txt`（0.2.0 的构建在确认发布前只在本地产出）。

## 报告漏洞 / Reporting a vulnerability

**请不要为安全漏洞开公开 issue、公开 PR 或 discussion。**

请通过 GitHub 的私密安全报告功能联系维护者：

- 入口：仓库 **Security** 标签页 → **Report a vulnerability**（GitHub Security Advisories）
- 直达链接：<https://github.com/guoyu901010/NetOps/security/advisories/new>

本项目**没有公布安全邮箱**，也请不要把漏洞细节发到公开渠道。若无法使用 GitHub Security Advisories，
可以开一个**不含任何漏洞细节**的 issue，仅说明需要私下联系渠道。

### 请尽量提供

- 受影响的版本/commit、Windows 版本与构建方式（安装版 / 便携 zip / 源码运行）、是否为源码运行（Python 版本）；
- 受影响的组件（GUI、CLI、采集、解析、导出、打包/签名等）、威胁模型与最小复现步骤；
- 使用**合成数据**的最小 PoC（示例配置、文档地址段、虚构 community/口令）；实际结果与预期结果；
- 影响评估（机密性 / 完整性 / 可用性）与可选的修复建议。

**报告与附件也要脱敏**：不要发送真实设备配置、真实 pcap、`netops/config.json`、`netops/inventory.json`、
私钥、token 或日志中的真实网络信息。用占位符替换敏感值；如必须证明泄露，请只附最小的伪造标记。

### 我们如何处理

- 这是志愿者维护的项目，处理按**尽力而为**进行：我们会在约 5 个工作日内确认收到（如未能及时回复，可开一个不含漏洞细节的 issue 礼貌提醒）；
- 确认后会评估影响、在 `main` 上准备修复，并与你协调披露时间（目标为修复发布后的 GitHub Security Advisory / Release Note）；
- 在修复可用前，请不要公开利用细节；也欢迎在修复发布后自行公开。
- 如你愿意，我们会在 Advisory / Release Note 中致谢。
- **没有漏洞赏金（no bounty）**：本项目不提供金钱奖励，也不会为报告支付报酬。

## 安全边界与范围 / Scope

NetOps 的攻击面主要来自：本地输入（配置、证据、pcap、动作码表）、从网络或设备读回的数据（配置文本、SNMP 响应、抓包）、
导出物（报告、诊断包 ZIP、日志），以及构建与发布链。

**在范围内的例子**

- **敏感信息泄露**：导出的诊断包、HTML 报告或日志中残留 SNMP community、明文口令/口令哈希、代理凭据等已知 secret，或脱敏可被绕过。
- **SSH 主机密钥校验**：默认配置可被中间人利用（例如主机密钥校验可被静默绕过），或 `known_hosts` 处理不安全。
- **执行层**：绕过人工确认或白名单（在 `ACT_NOOP` / `ACT_DNS_REPAIR` / `ACT_PROXY_FIX` 之外修改本机）、`--dry-run` 产生副作用、失败后未回滚。
- **注入与路径问题**：命令/参数注入（如受控主机名、设备名、inventory 字段、文件名）、导出/报告/incident 标识的目录穿越或任意文件读写。
- **输出转义**：HTML 报告或 GUI 展示中的注入（如设备配置内容导致脚本执行）。
- **不可信输入解析**：解析恶意构造的设备配置或 pcap/pcapng 导致越界、崩溃或代码执行（本地 DoS 影响较低，仍欢迎报告）。
- **默认配置与供应链**：不安全的默认值、CI 权限过大、发布产物完整性或签名校验缺陷、安装器提权。

**不在范围内（Out of scope）**

- 需要本机管理员权限、物理接触、已控制受害者机器或可篡改本地文件（`netops/config.json`、`netops/inventory.json`、`netops/action_codes.json` 等）的攻击；
  本地配置由用户控制并被视为可信输入；
- 第三方组件（Windows、Npcap、OpenSSH、Python、scapy、pywin32、Pillow 等）自身的漏洞——请上报给对应上游，我们会在合适时更新依赖 pin；
- 单纯的功能缺失、诊断误判、UI/性能问题或已知限制（例如系统 SSH 仅支持现代算法/密钥、TLS 解密仅限用户提供 keylog 的 TLS 1.2 AES-GCM、SNMP 只读不执行 SET、自动更新仅在显式 `--install` 时执行等，见 [`netops/README.md`](netops/README.md) 与 [`HANDOVER.md`](HANDOVER.md)）；
- 对**你无权测试**的第三方网络、设备或在线服务的主动扫描/探测；本工具按用户意图向其配置的目标发起只读探测属于预期功能；
- 社会工程、钓鱼、物理访问、垃圾信息，以及没有安全影响的崩溃。

## 敏感数据与安全使用建议 / Handling sensitive data

NetOps 的采集与导出物**可能包含敏感网络数据**，请把它们当作机密资料对待。

可能包含的数据：

- 本机端点证据：网卡名称/MAC、网关、路由、DNS 服务器与查询域名、系统代理设置、探测目标；
- 设备配置：主机名、接口描述、内网 IP/网段、用户/口令哈希或可逆口令、SNMP community、ACL、路由等；
- 抓包：完整数据包负载，可能含明文口令、Cookie/token、DNS 查询、TLS SNI 等；
- 本地留存：`netops/logs/`（incidents、audit、reports、bundles、backups、pcap、scheduled）、`netops/config.json`、`netops/inventory.json`。

已采取的保护：

- `netops/logs/`、`netops/config.json`、`netops/inventory.json`、`dist/`、`artifacts/` 被 `.gitignore` 排除；无遥测、不上传数据；
- 仓库中的设备配置样例 `device_running_config.txt` 已匿名化（使用合成值/文档地址段与 `<REDACTED_DEVICE_HASH>` 占位符）；
- SNMP community 不写入证据；诊断包/HTML 报告导出时对已知敏感字段做**尽力而为**的脱敏；
- 报告 HTML 对字段做转义；诊断包只写入受控清单内的文件。

**但脱敏不是保证**：导出物与日志仍可能包含未识别的敏感信息。分享前请自行检查并脱敏；
不要公开粘贴原始 `bundle` ZIP、pcap、`config.json`、`inventory.json` 或完整设备配置；
提交 issue 时请只提供最小、合成或已脱敏的片段。

### SSH 凭据与主机密钥

- 在线 SSH 采集使用系统 OpenSSH 客户端、仅密钥认证（`BatchMode=yes`），NetOps 不保存密码或私钥；
  请用 ssh-agent 或受密码保护/权限受控的密钥文件管理凭据，**不要把私钥放进仓库或 inventory**。
- NetOps 使用持久化的 `known_hosts` 做主机密钥校验，默认路径为工作区下的 `netops/known_hosts`（打包版相对 exe 目录；可用 `~` 指向用户目录，如 `~/.ssh/known_hosts`），
  默认策略为 `accept-new`（首次连接记录并信任该主机密钥，之后密钥变化会拒绝）；不再每次以空的 `known_hosts` 无条件接受任何主机密钥。
- 可通过配置项调整（`config.json` 的 `device` 段或 inventory 单设备字段）：`ssh_known_hosts`（known_hosts 文件路径）与 `ssh_host_key_checking`。
  `ssh_host_key_checking` 默认 `accept-new`，可设为 `strict`/`yes`（严格校验）或 `off`/`no`（关闭校验，**仅**隔离实验环境考虑）；未知值会回退到安全的 `accept-new`。
  具体默认值与取值以 [`netops/README.md`](netops/README.md) / `netops/config.py` 为准。`netops/known_hosts` 是本地运行状态，不应提交进 git。
- 首次连接请通过带外方式核对主机密钥指纹；生产环境建议使用严格校验，并保护好 `known_hosts` 文件。

### SNMP community 与设备凭据

- SNMP 采集为**只读**：支持 **v1/v2c/v3** 的 GET / GETNEXT / v2c GETBULK，不支持 SET；
- v3/USM 支持 noAuthNoPriv / authNoPriv / authPriv，认证 MD5/SHA-1/SHA-2，加密 AES-128/192/256 与 DES-CBC（3DES 非标准，不支持）；生产环境建议使用 authPriv；
- **v1/v2c 必须显式配置 community**（`snmp_community` / `community`），不再隐式使用默认值 `public`；缺失或为空会在发包前报错；
- 请使用专用的**只读（RO）community**，按设备/网段区分，避免复用 `public` 或可猜测字符串；
- community 与 v3 凭据（`snmp_v3_user` / `snmp_v3_auth_password` / `snmp_v3_priv_password` 等）只存放在你的 `inventory.json` / 配置中（受控的本地文件），请限制文件权限，不要提交或外传；
- community 与 v3 口令不会写入证据（evidence）或错误信息；
- 如合规要求其他未支持的协议（如 3DES），请暂用相应工具，或关注后续版本。

### 下载、安装与签名

- 只从 [GitHub Releases](https://github.com/guoyu901010/NetOps/releases) 获取预构建包，并用 `SHA256SUMS.txt` 核对哈希；
- 当前 `v0.4.1` 预构建使用**自签开发证书**（`CN=NetOps Local Code Signing`），其他机器默认不信任；
  它仅供内部评估，**不是**公开受信任的发布签名。正式受信任签名（如 SignPath Foundation）仍在准备中，详见 [`packaging/SIGNPATH.md`](packaging/SIGNPATH.md)；
- 不要通过非官方镜像分发或运行来路不明的「NetOps」二进制；
- Npcap 不随 NetOps 分发，请从 <https://npcap.com/#download> 安装；其再分发需 Nmap Software LLC 的 OEM 许可；
- 安装器默认按当前用户安装（`PrivilegesRequired=lowest`）；不需要管理员权限即可运行只读诊断，仅在安装 Npcap 或个别抓包场景需要管理员。

## 善意研究安全港 / Safe harbor

我们欢迎并感谢善意的安全研究。若你遵守以下原则，我们不会就你针对本项目进行的研究而主动采取法律行动：

- 只在你拥有的设备、账户或明确授权的测试环境中测试，不对第三方网络/设备/服务进行未授权测试；
- 不访问、修改或泄露他人的数据；不破坏数据、不干扰服务、不进行拒绝服务或大规模扫描；
- 使用合成或已脱敏的数据，避免在报告中包含真实凭据或个人信息；
- 发现问题后尽快通过上文渠道私下报告，并给我们合理的时间在公开披露前修复；
- 遵守适用的法律法规与 GitHub 的条款。

本声明是善意的意向说明，不构成法律合同，也不能豁免第三方或适用法律的权利与义务；它不是法律意见。

## 其他

- 漏洞赏金：**无**。
- 第三方依赖许可与分发注意：见 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)。
- 架构与信任边界：见 [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)。
