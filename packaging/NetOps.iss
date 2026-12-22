; ============================================================================
; NetOps 网络诊断助手 — Inno Setup 6 安装脚本
;
; 构建（在项目根目录）：
;   pwsh -NoProfile -ExecutionPolicy Bypass -File .\packaging\build_installer.ps1
; 需先运行 build_dist.ps1 生成 dist\NetOps\（含 NetOps.exe 与 使用说明.txt）。
; 输出：dist\NetOps-Setup.exe
;
; 说明：
;   · 按当前用户安装，不需要管理员权限（PrivilegesRequired=lowest）。
;   · 仅支持 64 位 Windows 10/11。
;   · Npcap 不随本安装包分发（再分发需 Nmap OEM 许可），完成页/安装说明给出官网链接。
;   · 卸载默认保留 netops\logs、netops\config.json 等用户数据。
; ============================================================================

; Version comes from netops.__version__: build_dist.ps1 passes /DAppVersion=<x.y.z>.
; The default below keeps a standalone ISCC compile usable; keep it in sync with netops/__init__.py.
#ifndef AppVersion
  #define AppVersion "0.4.0"
#endif

[Setup]
AppId={{B5004536-A27B-4B55-A03A-6C28A0780353}
AppName=NetOps 网络诊断助手
AppVersion={#AppVersion}
AppVerName=NetOps 网络诊断助手 {#AppVersion}
AppPublisher=NetOps
VersionInfoVersion={#AppVersion}.0
VersionInfoCompany=NetOps
VersionInfoDescription=NetOps 网络诊断助手 安装程序
VersionInfoProductName=NetOps 网络诊断助手
VersionInfoProductVersion={#AppVersion}
; 按当前用户安装，无需管理员权限
PrivilegesRequired=lowest
DefaultDirName={localappdata}\Programs\NetOps
DefaultGroupName=NetOps
DisableProgramGroupPage=yes
; 仅 64 位 Windows 10/11（ARM64 可经系统 x64 兼容层运行）
MinVersion=10.0
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
; 输出 dist\NetOps-Setup.exe（路径相对本 .iss 所在目录）
OutputDir=..\dist
OutputBaseFilename=NetOps-Setup
SetupIconFile=netops.ico
UninstallDisplayIcon={app}\NetOps.exe
UninstallDisplayName=NetOps 网络诊断助手
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
AllowNoIcons=yes
CloseApplications=yes
RestartApplications=no
SetupLogging=yes
; 安装完成后在“信息”页显示安装说明（静默安装自动跳过；Npcap 提示也在 [Messages] 完成页中）
InfoAfterFile=安装说明.txt

[Languages]
; 若官方 ChineseSimplified.isl 已装到 Inno Setup 的 Languages 目录则用中文界面；
; 否则自动回退到默认英文，构建不会因缺少语言包而失败。
#if FileExists(AddBackslash(CompilerPath) + "Languages\ChineseSimplified.isl")
Name: "chinesesimplified"; MessagesFile: "compiler:Languages\ChineseSimplified.isl"
#else
Name: "english"; MessagesFile: "compiler:Default.isl"
#endif

[Tasks]
; 开始菜单快捷方式默认勾选（取消后升级时保持）；桌面快捷方式默认不勾选
Name: "startmenuicon"; Description: "创建开始菜单快捷方式(&S)"; GroupDescription: "附加任务："; Flags: checkedonce
Name: "desktopicon"; Description: "创建桌面快捷方式(&D)"; GroupDescription: "附加任务："; Flags: unchecked

[Files]
; 打包 dist\NetOps 全部文件，排除自检/调试产物
Source: "..\dist\NetOps\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs; Excludes: "selftest-report.json,selftest-trace.txt,argv-debug.txt"
; 安装说明随程序安装（安装完成页后的“信息”页也会显示）
Source: "安装说明.txt"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\主程序"; Filename: "{app}\NetOps.exe"; WorkingDir: "{app}"; Comment: "NetOps 网络诊断助手"; Tasks: startmenuicon
Name: "{group}\使用说明"; Filename: "{app}\使用说明.txt"; Tasks: startmenuicon
Name: "{group}\卸载 NetOps 网络诊断助手"; Filename: "{uninstallexe}"; Tasks: startmenuicon
Name: "{userdesktop}\NetOps 网络诊断助手"; Filename: "{app}\NetOps.exe"; WorkingDir: "{app}"; Comment: "NetOps 网络诊断助手"; Tasks: desktopicon

[Run]
Filename: "{app}\NetOps.exe"; Description: "安装完成后运行 NetOps"; WorkingDir: "{app}"; Flags: nowait postinstall skipifsilent

; 卸载时仅由卸载程序删除安装包放入的文件与快捷方式（不设 [UninstallDelete]）。
; 用户数据（{app}\netops\logs、{app}\netops\config.json、{app}\netops\inventory.json 等）默认保留，
; 如需彻底清理请手动删除安装目录。

[Messages]
; 完成页提示：Npcap 不随安装包分发（再分发需要 Nmap 的 OEM 许可）并给出官网下载地址
FinishedLabel=安装程序已在您的电脑中安装了 [name]。%n%n提示：实时抓包需要另行安装 Npcap 驱动；为遵守 Nmap 的 OEM 许可，本安装包不附带 Npcap。请前往 https://npcap.com/#download 免费下载安装（安装 Npcap 需要管理员权限）。%n%n您可以通过已安装的快捷方式运行此应用程序。
FinishedLabelNoIcons=安装程序已在您的电脑中安装了 [name]。%n%n提示：实时抓包需要另行安装 Npcap 驱动；为遵守 Nmap 的 OEM 许可，本安装包不附带 Npcap。请前往 https://npcap.com/#download 免费下载安装（安装 Npcap 需要管理员权限）。%n%n点击“完成”退出安装程序。

[UninstallDelete]
; Remove only self-test/debug artifacts generated after install; user logs, config and inventory are intentionally kept.
Type: files; Name: "{app}\selftest-report.json"
Type: files; Name: "{app}\selftest-trace.txt"
Type: files; Name: "{app}\argv-debug.txt"
Type: files; Name: "{app}\netops-crash.log"
