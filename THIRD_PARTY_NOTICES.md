# 第三方依赖与许可声明 / Third-Party Notices

> 最后更新：2026-12-21（对应版本：NetOps 0.1.0）
>
> 本文件是便于分发的**概览**，不是完整许可文本，也不构成法律意见。正式再分发前，请对照各上游的
> 完整许可文本并确认合规（尤其 GPL-2.0 与构建工具条款）。

NetOps 自身代码以 [MIT License](LICENSE) 发布。下列第三方组件的许可归各自作者所有，
并继续适用于相应组件。

## 1. 随预构建 Windows 包分发的运行时组件

以下组件会出现在 `dist\NetOps\`（PyInstaller onedir）与 `NetOps-Setup.exe` 生成的安装目录中。
版本以 `requirements-dev.txt` / `requirements-build.txt` 的 pin 与构建环境为准。

| 组件 | 版本 | 许可（SPDX） | 在 NetOps 中的用途 | 上游 / 许可链接 |
|---|---|---|---|---|
| Python 运行时（含标准库、`python313.dll`、tkinter/Tcl/Tk、OpenSSL 等随 Python 发行的库） | 3.13.x（当前 3.13.14） | PSF-2.0；Tcl/Tk License；OpenSSL Apache-2.0 | 运行环境；GUI 使用 tkinter | [PSF License](https://www.python.org/psf/license/) · [Python license](https://docs.python.org/3/license.html) · [Tcl/Tk](https://www.tcl-lang.org/software/tcltk/license.html) · [OpenSSL](https://www.openssl.org/source/license.html) |
| scapy | 2.8.0 | **GPL-2.0-only** | 实时抓包、pcap/pcapng 分析（scapy 主路径；大文件可走纯 Python raw 路径） | [scapy.net](https://scapy.net) · [源码](https://github.com/secdev/scapy) · [LICENSE](https://github.com/secdev/scapy/blob/master/LICENSE) · [PyPI](https://pypi.org/project/scapy/2.8.0/) |
| pywin32 | 312 | PSF | Windows 集成：系统托盘、Npcap 文件版本等（可选，缺失时降级） | [pywin32 源码](https://github.com/mhammond/pywin32)（许可文件：`win32/License.txt`；wheel 另含其附带的第三方声明） |
| cryptography | 50.0.2（当前构建环境） | Apache-2.0 OR BSD-3-Clause | **传递依赖**：PyInstaller 收集 scapy 可选模块/依赖时一并带入（当前 `dist` 可见） | [pyca/cryptography](https://github.com/pyca/cryptography) · [LICENSE](https://github.com/pyca/cryptography/blob/main/LICENSE) |
| bcrypt | 5.0.0（当前构建环境） | Apache-2.0 | **传递依赖**：PyInstaller 收集 scapy 可选模块/依赖时一并带入（当前 `dist` 可见） | [pyca/bcrypt](https://github.com/pyca/bcrypt) · [LICENSE](https://github.com/pyca/bcrypt/blob/main/LICENSE) |
| zstandard | 0.25.0（当前构建环境） | BSD-3-Clause | **传递依赖**：PyInstaller 收集 scapy 可选模块/依赖时一并带入（当前 `dist` 可见） | [python-zstandard](https://github.com/indygreg/python-zstandard) · [LICENSE](https://github.com/indygreg/python-zstandard/blob/main/LICENSE) |
| PyYAML | 6.0.3 | MIT | 开发/测试用（解析 `.github/workflows/ci.yml`）；当前 `dist` 也因 PyInstaller 收集 scapy 可选模块而带有 `yaml` 包 | [pyyaml](https://github.com/yaml/pyyaml) · [LICENSE](https://github.com/yaml/pyyaml/blob/main/LICENSE) |

说明：

- Python 发行版自带的 Tcl/Tk 与 OpenSSL 动态库会随 tkinter / Python 运行时一并出现（当前 `_internal` 中可见 `tcl86t.dll`、`tk86t.dll`、`libcrypto-3.dll`、`libssl-3.dll`），其许可见上表链接；
- `cryptography`、`bcrypt`、`zstandard` 并非 NetOps 直接声明的依赖，而是构建时 PyInstaller 收集 scapy 可选导入/依赖的结果，**当前未在 `requirements-build.txt` 中显式 pin**；干净环境中 `pip install -r requirements-build.txt` 可能不会安装它们，是否进入发行包以实际构建产物及其 `*.dist-info` 为准。发布前建议固定版本或从打包中排除（见 §4）；
- `Pillow` **不在**当前 `dist` 中（仅用于构建/截图工具，见 §2）。

## 2. 构建 / 测试 / CI 工具（不随源码分发，或仅构建时使用）

| 工具 | 版本 | 许可 | 说明 | 链接 |
|---|---|---|---|---|
| PyInstaller | 6.22.3 | GPL-2.0-or-later，附 **bootloader exception**（允许用其构建并分发非自由/商业程序） | 构建 `NetOps.exe` / `NetOpsCLI.exe`；生成的 exe 内含 PyInstaller bootloader，适用该例外 | [许可说明](https://pyinstaller.org/en/stable/license.html) · [源码](https://github.com/pyinstaller/pyinstaller) |
| Inno Setup | 6.7.3 | Inno Setup License（免费使用；构建器本身不随项目源码分发） | 仅构建时生成 `dist/NetOps-Setup.exe`；安装器内含 Inno Setup 运行时代码，按其许可使用 | [官网](https://jrsoftware.org/isinfo.php) · [许可](https://jrsoftware.org/files/is/license.txt) |
| coverage | 7.17.3 | Apache-2.0 | 仅测试覆盖率（`scripts/coverage.ps1`，门槛 75%）；不进入发行包 | [coveragepy](https://github.com/nedbat/coveragepy) · [LICENSE](https://github.com/nedbat/coveragepy/blob/master/LICENSE.txt) |
| Pillow | 13.0.0 | HPND（Pillow 的 MIT-CMU 许可文本） | 构建/开发辅助（GUI 冒烟截图 `netops/gui/smoke.py` 使用 `ImageGrab`）；当前发行包未包含 | [Pillow](https://github.com/python-pillow/Pillow) · [LICENSE](https://github.com/python-pillow/Pillow/blob/main/LICENSE) |
| GitHub Actions（`actions/checkout`、`actions/setup-python`、`actions/upload-artifact` 等） | 见 workflow | 各 action 的 MIT 等许可 | 仅 CI / 发布流程使用，不随产品分发 | [GitHub Actions](https://docs.github.com/actions) |

## 3. 不随项目分发的外部组件

| 组件 | 许可 / 状态 | 说明 |
|---|---|---|
| **Npcap**（Nmap Software LLC） | 专有/免费使用；**再分发需 OEM 许可** | **不随 NetOps 分发**（zip/安装器均不含）。实时抓包需用户自行从 <https://npcap.com/#download> 安装；获取再分发许可见 <https://npcap.com/oem/>。NetOps 只做检测与官方下载引导。 |
| OpenSSH 客户端（`ssh.exe`） | Windows 可选功能 / 各自许可 | 在线 SSH 采集调用系统 `ssh.exe`；不随项目分发。 |
| Windows PowerShell / PowerShell 7 | Windows 组件 / MIT | 端点采集脚本 `netops/scripts/collect_endpoint.ps1` 在用户机器上由系统 PowerShell 执行；不随项目分发。 |

## 4. 分发注意（尤其是 scapy 的 GPL-2.0）

`dist\NetOps-v0.1.0-win64.zip` 与 `NetOps-Setup.exe` 内含 Python 运行时与经 PyInstaller 打包的 **scapy 2.8.0（GPL-2.0-only）**。
如果你再分发这些预构建产物（复制、上传、内部分发或商业分发），请自行确保满足 GPL-2.0 对 scapy 的要求，通常包括：

1. **附带许可与版权声明**：随分发物提供 GPL-2.0 许可文本（<https://www.gnu.org/licenses/old-licenses/gpl-2.0.html>）及 scapy 的版权/许可声明；
2. **提供对应源代码**：提供 scapy 2.8.0 的完整对应源码，或有效的书面获取要约。上游源码：<https://github.com/secdev/scapy>；
   PyPI 源码包可用 `pip download scapy==2.8.0 --no-binary :all:` 获取（`scapy-2.8.0.tar.gz`）；NetOps 的构建脚本、依赖 pin 与安装说明在本仓库中可复现构建；
3. **不得对 scapy 施加额外限制**：不得禁止接收者对 scapy 部分行使 GPL-2.0 赋予的权利，也不得把 GPL 组件描绘成 MIT 或专有代码。

NetOps 自身代码采用 MIT，并不改变其中第三方组件（尤其 scapy）的许可。GPL 义务的准确范围（例如聚合/衍生作品判断）
需结合具体分发方式由你或法律顾问确认；本文件不构成法律意见。

**当前状态与待办**：仓库通过本文件与上游链接提供声明；GitHub Release 的 `v0.1.0` 资产目前包含 `LICENSE`，尚未附带完整的第三方许可文本包。
在正式公开再分发二进制前，建议把 GPL-2.0、PSF、HPND、Apache-2.0、BSD-3-Clause 等完整许可文本（及 scapy 源码获取说明）一并放入 zip/安装目录/Release 资产；
同时固定或排除 `cryptography`/`bcrypt`/`zstandard` 等未 pin 的传递依赖。

## 5. 如何核对 / 获取完整文本

- 直接依赖 pin 见 [`requirements-dev.txt`](requirements-dev.txt) 与 [`requirements-build.txt`](requirements-build.txt)；
- 已安装轮子的许可文件在其 `*.dist-info/licenses/` 目录中（例如 `scapy-2.8.0.dist-info/licenses/LICENSE`、`pillow-13.0.0.dist-info/licenses/LICENSE`）；
- `dist\NetOps\_internal\` 下的 `*.dist-info` 可用于核对该构建实际包含的包；
- 如对本文件有疑问或发现遗漏，请开普通 issue（不要包含敏感信息）或按 [`SECURITY.md`](SECURITY.md) 私下报告安全问题。
