# NetOps 无人值守定时巡检（Windows 任务计划）

> 适用范围：NetOps v0.2.1+（2026-12-22）。三个脚本位于仓库 **`scripts\`**，并随绿色 zip 与安装器分发：
> `netops_scheduled_check.ps1`（无 GUI 检查）、`register_netops_scheduled_task.ps1`（注册任务）、
> `unregister_netops_scheduled_task.ps1`（注销任务）；本说明 `SCHEDULING.md` 也随包提供。
> 脚本只读、无界面，不依赖 Tk/GUI。
> 本文档中的命令默认在仓库根目录执行；绿色版在解压后的 `dist\NetOps` 目录、安装版在
> `%LOCALAPPDATA%\Programs\NetOps` 目录执行（脚本都位于其 `scripts\` 子目录）。

---

## 1. 为什么需要任务计划（GUI 定时体检为什么会停）

GUI 首页的「定时体检」用 Tk 的 `root.after(minutes*60_000, self._auto_check_tick)` 计时，
只在 **NetOps GUI 进程存活、Tk 主循环在跑** 时才会触发（`netops/gui/pages_home.py`）：

- 关闭到托盘时进程还在，计时器还能跑；但托盘右键「退出 NetOps」/ 设置页「退出程序」/ 任务管理器结束进程后，计时器就没了。
- 注销、重启、睡眠/休眠、换一台机器登录——没有 GUI 进程，就没有自动体检。
- GUI 自动体检的提醒是 `messagebox` 弹窗 + 响铃（`gui-auto`），只在当前桌面会话可见；无人值守时没人点「确定」。
- 它按首页勾选项体检，结果写入 `netops\logs\incidents`（trigger=`gui-auto`），依赖这台机器上的桌面会话。

Windows 任务计划由操作系统调度，不需要 NetOps 窗口常驻；每次触发只启动一个隐藏的
Windows PowerShell 进程，用 **同一套只读 CLI** 完成检查：

1. **`run --once --trigger scheduled --skip-device`**：端点证据采集 → 确定性决策 → 写 incident + audit（进入趋势/历史）；
2. **`online-batch --inventory <inventory.json>`**（**仅当 inventory 文件存在且未加 `-SkipOnlineBatch`**）：只读 SSH/SNMP 采集清单内全部设备并逐台诊断；
3. **`trend --days 7`**：基于 `logs\incidents` 的巡检趋势摘要。

全程只读：**不会**调用 `apply` / `rollback` / `--confirm`，不改系统配置，不打开 Tk/GUI。
如果只需要 GUI 定时体检那种「本机体检」，任务计划版就是它的无界面替代（另外还多了设备批量与趋势）。

> GUI 定时体检和任务计划可以并存：两者写各自的 incident（`gui-auto` / `scheduled`），都会进入同一份趋势；
> 锁只互斥任务计划运行，不影响 GUI。推荐二选一，避免同一台机器重复体检。

---

## 2. 前置条件与文件位置

- Windows 10/11，**当前用户**能创建自己的计划任务（无需管理员）。
- CLI 二选一：
  - **打包版 `NetOpsCLI.exe`**（推荐）：绿色版解压目录 `dist\NetOps\NetOpsCLI.exe`，或
    `%LOCALAPPDATA%\Programs\NetOps\NetOpsCLI.exe`（安装版）；**不需要 Python**。
  - **源码模式**：仓库内 `python -m netops`（需要 Python 3.10+ 在 `PATH` 上，或设置环境变量
    `NETOPS_PYTHON` 指向真实 `python.exe`；不依赖 GUI/scapy）。
- 配置文件可选：`netops\config.json`（不存在时用默认探测目标）；设备清单可选：
  `netops\inventory.json`（不存在则自动跳过 online-batch，不影响端点体检）。
- PowerShell 脚本是 **ASCII-only**，Windows PowerShell 5.1 与 PowerShell 7 都能解析/运行；
  注册出的计划任务用系统自带的 **Windows PowerShell 5.1**（`powershell.exe`）作为宿主。
- **发行包说明（绿色 zip / 安装器）**：两者现在都内置以下 4 个文件（仅这 3 个脚本，不含仓库
  `scripts\` 里的其它构建/维护脚本）：
  - `scripts\netops_scheduled_check.ps1`
  - `scripts\register_netops_scheduled_task.ps1`
  - `scripts\unregister_netops_scheduled_task.ps1`
  - `SCHEDULING.md`（程序目录根下）
  绿色版位于解压目录 `dist\NetOps\scripts\` 与 `dist\NetOps\SCHEDULING.md`；安装后位于
  `%LOCALAPPDATA%\Programs\NetOps\scripts\` 与 `%LOCALAPPDATA%\Programs\NetOps\SCHEDULING.md`。
  无需再从仓库复制脚本。检查脚本在 `<程序目录>\scripts\` 时，`$PSScriptRoot` 的父目录就是
  `<程序目录>`，会自动发现同目录的 `NetOpsCLI.exe`（见下方“CLI 自动发现顺序”）。
  注册脚本会把**绝对路径**写进任务，所以注册后不要移动/删除脚本与 CLI。

### CLI 自动发现顺序（`netops_scheduled_check.ps1`）

1. `-CliPath <exe>`（显式；也接受 `.py` 入口，用 Python 运行）；
2. `<脚本所在目录>\NetOpsCLI.exe`；
3. `<workspace>\NetOpsCLI.exe`（脚本放在安装目录或其 `scripts\` 子目录时）；
4. `<workspace>\dist\NetOps\NetOpsCLI.exe`（仓库开发布局）；
5. `%LOCALAPPDATA%\Programs\NetOps\NetOpsCLI.exe`（安装器默认目录）；
6. `python -m netops`（源码模式；依次尝试 `NETOPS_PYTHON`、`python`、`py -3`，要求脚本所在
   工作区含 `netops\__init__.py`）。

`-DryRun` 会打印实际解析到的 `CLI`、`Workspace`、`Logs dir`、`OutDir`、`Inventory` 与三步命令，
**不执行任何 CLI、不创建目录/日志/锁/latest.json**。排查路径问题时先跑它：

~~~powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\netops_scheduled_check.ps1 -DryRun
~~~

---

## 3. 快速开始（注册 / 立即跑一次 / 查询 / 注销）

在仓库根目录、绿色版解压目录（`dist\NetOps`）或安装目录（`%LOCALAPPDATA%\Programs\NetOps`）执行
（以下命令均从程序根目录调用 `.\scripts\...`）；建议使用 **`powershell.exe`（Windows PowerShell 5.1）**
调用注册脚本（任务宿主也是它，`-ExtraArgs` 的引号规则经过实测，见 §7）：

~~~powershell
# 0) 只看计划，不注册、不启动任何东西（安全）
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\netops_scheduled_check.ps1 -DryRun
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\register_netops_scheduled_task.ps1 -DryRun

# 1) 注册：每 60 分钟一次（默认），约 1 分钟后首次自动运行
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\register_netops_scheduled_task.ps1

# 2) 常用变体
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\register_netops_scheduled_task.ps1 -EveryMinutes 15 -AtLogOn
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\register_netops_scheduled_task.ps1 -EveryMinutes 60 -RunNow
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\register_netops_scheduled_task.ps1 -EveryMinutes 60 -RunNow -ExtraArgs '--device-config "C:\NetOps\device_running_config.txt"'

# 3) 查询（任务是否存在 / 上次结果 / 下次运行）
schtasks /Query /TN "NetOps-ScheduledCheck" /V /FO LIST
Get-ScheduledTask -TaskName "NetOps-ScheduledCheck" | Get-ScheduledTaskInfo | Format-List LastRunTime,LastTaskResult,NextRunTime
Start-ScheduledTask -TaskName "NetOps-ScheduledCheck"     # 手动触发一次

# 4) 注销（保留日志/配置/设备清单）
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\unregister_netops_scheduled_task.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\unregister_netops_scheduled_task.ps1 -DryRun
~~~

**注意：不要在测试里真注册任务**；测试（`netops/tests/test_scheduled_tasks.py`）只运行 `-DryRun`、
AST 解析和伪 CLI 端到端，从不调用 `Register-ScheduledTask` / `Start-ScheduledTask` / `Unregister-ScheduledTask`。

### 3.1 `register_netops_scheduled_task.ps1` 参数

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `-EveryMinutes <int>` | `60` | 重复间隔（分钟）。**最小 5**；`<5` 直接报错退出 2，不注册、不静默钳制。 |
| `-AtLogOn` | 关 | 额外加一个「当前用户登录时」触发器（间隔触发器保留）。**不是替代间隔**。 |
| `-RunNow` | 关 | 注册成功后立即 `Start-ScheduledTask` 启动一次；**只有显式传入才启动**。`-DryRun -RunNow` 只打印“会启动”，不会启动。 |
| `-DryRun` | 关 | 打印完整计划（Program / Arguments / 触发器 / 设置 / 等效注册对象 / 命令行）后退出 0；不注册、不修改、不启动任何任务。 |
| `-TaskName <str>` | `NetOps-ScheduledCheck` | 任务名；同一名字重复注册会**替换**（`-Force`）。 |
| `-CheckScript <path>` | 同目录 `netops_scheduled_check.ps1` | 被调度的检查脚本路径。 |
| `-ConfigPath <path>` | 无 | 透传 `-ConfigPath`（必须存在且为合法 JSON）。 |
| `-OutDir <path>` | 无 | 透传 `-OutDir`（日志/latest.json 目录，可含空格）。 |
| `-ExtraArgs <str>` | 无 | 透传 `-ExtraArgs`（只追加给 `run` 子命令；引号规则见 §7）。 |
| `-CliPath <path>` | 无 | 透传 `-CliPath`（指定 `NetOpsCLI.exe`）。 |
| `-InventoryPath <path>` | 无 | 透传 `-InventoryPath`（覆盖 inventory 路径）。 |
| `-TrendDays <int>` | `0`（用检查脚本默认 7） | 透传 `-TrendDays`（1..365）。 |
| `-Workers <int>` | `0`（用 CLI 默认 4） | 透传 `-Workers`（>0 时传 `online-batch --workers`）。 |
| `-BatchTimeout <double>` | `0` | 透传 `-BatchTimeout`（>0 时传 `online-batch --timeout`，秒）。 |
| `-SkipOnlineBatch` | 关 | 透传 `-SkipOnlineBatch`（永不跑设备批量）。 |
| `-TimeLimitMinutes <int>` | `30` | 任务计划「运行时间超过此时长则停止」；防挂死长期占锁。 |

注册出来的任务（可通过 `-DryRun` 查看）：

- **运行账户**：当前用户，交互式登录令牌（`LogonType Interactive`）、`RunLevel Limited`（非提权）。
- **触发器**：`每 -EveryMinutes 分钟`（注册后约 1 分钟首次，无结束日期）＋ 可选「用户登录时」。
- **设置**：`StartWhenAvailable=True`（错过计划后尽快补跑一次）、`AllowStartIfOnBatteries=True`、
  `DontStopIfGoingOnBatteries=True`、`MultipleInstances=IgnoreNew`（与脚本文件锁双重防重入）、
  `ExecutionTimeLimit=PT<TimeLimitMinutes>M`（到点由任务计划终止进程）。
- **动作**：`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "<绝对路径>\netops_scheduled_check.ps1" [透传参数...]`；
  工作目录 = 检查脚本所在目录。
- 重复执行注册脚本会更新同名任务；不想覆盖就先 `-TaskName` 换名或先注销。

### 3.2 `unregister_netops_scheduled_task.ps1`

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `-TaskName <str>` | `NetOps-ScheduledCheck` | 要移除的任务名。 |
| `-DryRun` | 关 | 只报告任务是否存在、是否会移除；不删除。 |

- 已注册 → `Unregister-ScheduledTask -TaskName <name> -Confirm:$false`（无 ScheduledTasks 模块时回退
  `schtasks /Delete /TN <name> /F`），退出 0。
- 未注册 → 打印 “is not registered; nothing to remove.”，退出 0（幂等）。
- **不会**删除 `netops\logs\scheduled` 日志、`incidents`、配置、设备清单或程序文件。
- 手动等价命令：`Unregister-ScheduledTask -TaskName "NetOps-ScheduledCheck" -Confirm:$false`
  或 `schtasks /Delete /TN "NetOps-ScheduledCheck" /F`。
- 卸载 NetOps 前请先运行注销脚本：Inno 卸载器只清理安装文件，**不会**自动删除这个计划任务
  （`netops\logs`、`config.json`、`inventory.json` 会保留）。

---

## 4. 每次巡检做什么、退出码、如何看结果

### 4.1 执行步骤（`netops_scheduled_check.ps1` 默认行为，按顺序）

| 步骤 | 命令（经 CLI 自动发现后执行） | 输出 |
| --- | --- | --- |
| 1. `run` | `[--config <cfg>] run --once --trigger scheduled --skip-device [ExtraArgs...]` | 新 incident（`logs\incidents`）+ audit；`latest.json` 的 `decision` |
| 2. `online-batch`（可选） | `[--config <cfg>] online-batch --inventory <inventory> [--workers N] [--timeout S] --out <OutDir>\run-<id>.online-batch.json` | 汇总进 `online_batch`；完整结果在同名文件。**inventory 不存在或 `-SkipOnlineBatch` 时跳过（不算错误）** |
| 3. `trend` | `[--config <cfg>] trend --days <TrendDays> --out <OutDir>\run-<id>.trend.json` | 汇总进 `trend`（`summary_text` 可直接读） |

- 步骤 1 始终 `--skip-device`：设备由步骤 2 的 online-batch 统一负责，避免重复采集。用
  `-ExtraArgs '--device-config "C:\...\device_running_config.txt"'` 可以额外做本地配置文件诊断
  （`run` 的 `--device-config` 优先于 `--skip-device`）。
- 步骤 1 若失败（`run` 退出非 0，或退出 0 但 `logs\incidents` 下没有新 incident）→ 不再跑步骤 2/3，退出码 2。
- 步骤 2/3 属辅助步骤：失败不会丢掉步骤 1 的结果，但整体变成需关注（退出码 1，`errors` 记录原因）。
- 每个步骤的原始 stdout/stderr 都以 `[CLI]` 行写入本次 `run-<id>.log`（含完整 JSON，注意 §8 的隐私提示）。

### 4.2 退出码（Exit codes）

| 退出码 | `latest.json` 的 `status` | 含义 |
| --- | --- | --- |
| **0** | `ok` | 全部步骤完成；端点诊断 `正常`、证据无错误；若跑了 online-batch 则设备全部健康（`failed=0` 且 `faults=0`）；trend 成功。 |
| **1** | `attention` | 检查完成但**需要关注**：端点诊断 ≠ `正常`；或端点证据里仍有错误项（即使结论是 `正常`，`confidence` 可能降级）；或 online-batch 有 `failed>0` / `faults>0`；或 online-batch/trend 步骤失败（`errors` 有原因）。 |
| **2** | `error` | **核心检查没能完成**：参数/`-ConfigPath` 非法、找不到 CLI、`run` 退出非 0、没有产生新 incident、或未预期异常。已产生日志时也会写 `latest.json`（`status=error`）。 |
| **3** | （不写 latest） | **跳过**：另一个定时检查持有 `.scheduled-check.lock`（PID 仍存活且锁未过期）。仅写本次 `run-<id>.log`，**不覆盖 `latest.json`**；等下一轮。 |

> 任务计划程序里的「上次运行结果（LastTaskResult）」就是这里脚本的退出码（0/1/2/3；
> 看到 267009/267011 等大数是任务计划自己的“正在运行/尚未运行”，不是脚本错误）。
> 退出码 1 不代表脚本坏了，而是花时间看一下 `latest.json` 的 `decision` / `online_batch` / `errors`。
> 注意：命中锁而跳过时返回 3，任务计划历史会记为失败，这是有意的“本次未执行”信号；日志里有说明。

### 4.3 日志与 `latest.json` 位置

默认 **`OutDir = <CLI workspace>\netops\logs\scheduled`**（`-OutDir` 可覆盖）：

| 运行方式 | CLI workspace | 默认 `OutDir` |
| --- | --- | --- |
| 安装版 `%LOCALAPPDATA%\Programs\NetOps\NetOpsCLI.exe` | `%LOCALAPPDATA%\Programs\NetOps` | `%LOCALAPPDATA%\Programs\NetOps\netops\logs\scheduled` |
| 仓库 + `dist\NetOps\NetOpsCLI.exe` | `dist\NetOps`（exe 所在目录） | `<repo>\dist\NetOps\netops\logs\scheduled` |
| 源码模式 `python -m netops` | 仓库根目录 | `<repo>\netops\logs\scheduled` |
| 显式 `-OutDir C:\...` | — | `C:\...` |

> 打包版 exe 的配置、inventory、日志都相对 **exe 所在目录**（`netops\config.json`、
> `netops\inventory.json`、`netops\logs`）。从仓库运行 `dist\NetOps\NetOpsCLI.exe` 时，
> 默认读的是 `dist\NetOps\netops\...` 而不是仓库根 `netops\...`；要让仓库的 config/inventory
> 生效，请在 config 里写**绝对路径**并用 `-ConfigPath <绝对路径>\netops\config.json`，或改用源码模式。
> 以 `-DryRun` 输出的 `OutDir` / `Logs dir` / `Inventory` 为准。

`OutDir` 内容（`<id>` = `yyyyMMdd-HHmmss`，同秒重入会带 `-<pid>`）：

| 文件 | 说明 |
| --- | --- |
| `latest.json` | **最近一次完成检查**的摘要，原子替换（先写临时文件再 Move）；schema `netops.scheduled.v1`。锁跳过（3）不会改它。 |
| `run-<id>.json` | 该次检查的完整摘要，内容与当次写入的 `latest.json` 相同。 |
| `run-<id>.log` | 逐行日志（时间、命令、CLI 输出、步骤结果、最终状态）。 |
| `run-<id>.trend.json` | 步骤 3 的完整 trend 结果（可选）。 |
| `run-<id>.online-batch.json` | 步骤 2 的完整 online-batch 结果（含每台设备 evidence/decision；仅当跑了批量）。 |
| `.scheduled-check.lock` | 运行期间的互斥锁（PID/时间/主机），正常结束或异常都会在 `finally` 释放；崩溃残留由下次运行自动识别陈旧锁并回收。 |

- **保留策略**：默认 `-KeepRuns 30`，按 `run-<id>.json` 名字倒序保留最新 30 组（同名前缀的
  `.json/.log/.trend.json/.online-batch.json` 一起清理）；`-KeepRuns 0` 不清理。`latest.json` 不受清理影响。
- **CLI 自己的日志**（incident / audit / trend 数据源）仍在 CLI 的 `logs_dir`（默认
  `<CLI workspace>\netops\logs`）：`incidents\<id>.json`、`audit.jsonl`。`OutDir` 只放定时巡检自己的
  摘要/日志/步骤输出；**`-OutDir` 不改变 CLI 的 `logs_dir`**（`trend` 读的始终是 `logs_dir`）。
- 日志为 UTF-8；`latest.json` 为 UTF-8 无 BOM。旧 GBK 控制台直接 `type latest.json` 可能显示乱码，
  用 `Get-Content -Raw -Encoding UTF8` 或编辑器/`ConvertFrom-Json` 读取。

**`latest.json` 主要字段**（示例值仅示意）：

~~~json
{
  "schema": "netops.scheduled.v1",
  "run_id": "20261221-203846",
  "started": "2026-12-21T20:38:45+08:00",
  "finished": "2026-12-21T20:38:48+08:00",
  "duration_ms": 3040,
  "host": "DESKTOP-XXXX",
  "user": "DESKTOP-XXXX\\user",
  "cli": { "kind": "exe", "path": "C:\\...\\NetOpsCLI.exe" },
  "config": "C:\\...\\netops\\config.json",
  "out_dir": "C:\\...\\netops\\logs\\scheduled",
  "log_file": "C:\\...\\run-20261221-203846.log",
  "lock_file": "C:\\...\\.scheduled-check.lock",
  "inventory": "C:\\...\\netops\\inventory.json",
  "inventory_found": false,
  "extra_args": [],
  "status": "ok",
  "exit_code": 0,
  "attention": false,
  "errors": [],
  "steps": [
    { "name": "run", "status": "ok", "exit_code": 0, "duration_ms": 410,
      "command": ["--config", "...", "run", "--once", "--trigger", "scheduled", "--skip-device"],
      "error": null,
      "summary": { "diagnosis": "正常", "confidence": "high", "action": "NO_ACTION",
                   "requires_approval": false, "trigger": "scheduled",
                   "incident_id": "20261221-203847-15292", "incident_file": "...", "evidence_errors": 0 } },
    { "name": "online-batch", "status": "skipped", "exit_code": null, "duration_ms": 0,
      "command": [], "error": null,
      "summary": { "reason": "inventory not found: C:\\...\\netops\\inventory.json" } },
    { "name": "trend", "status": "ok", "exit_code": 0, "duration_ms": 229,
      "command": ["--config", "...", "trend", "--days", "7", "--out", "..."],
      "error": null,
      "summary": { "days": 7, "total": 4, "normal": 3, "abnormal": 1, "abnormal_rate": 0.25,
                   "delta_abnormal": 0, "generated": "...", "summary_text": "近 7 天巡检 4 条：...", "file": "..." } }
  ],
  "decision": { "diagnosis": "正常", "confidence": "high", "action": "NO_ACTION",
                "requires_approval": false, "trigger": "scheduled", "incident_id": "...",
                "incident_file": "...", "evidence_errors": 0, "ts": "..." },
  "online_batch": null,
  "trend": { "days": 7, "total": 4, "normal": 3, "abnormal": 1, "abnormal_rate": 0.25,
             "delta_abnormal": 0, "generated": "...", "summary_text": "...", "file": "..." }
}
~~~

- `status`：`ok` / `attention` / `error`；步骤 `status`：`ok` / `abnormal` / `skipped` / `error`。
- `decision` 来自步骤 1 的 incident（`trigger=scheduled`）：`diagnosis`、`confidence`、`action`、
  `requires_approval`、`incident_id`、`incident_file`、`evidence_errors`。
- `online_batch` 存在时含：`total/ok/failed/healthy/faults/by_diagnosis/inventory/file`。
- `trend` 存在时含：`days/total/normal/abnormal/abnormal_rate/delta_abnormal/generated/summary_text/file`。
- `steps[i].command` 是不含可执行文件的参数数组（可执行文件见 `cli.path` / 日志）；`steps[i].error` 为 null 或原因。

常用查看命令：

~~~powershell
$latest = Get-Content -Raw -Encoding UTF8 .\netops\logs\scheduled\latest.json | ConvertFrom-Json
$latest.status; $latest.exit_code; $latest.decision.diagnosis; $latest.trend.summary_text
Get-ChildItem .\netops\logs\scheduled | Sort-Object LastWriteTime -Descending | Select-Object -First 10 Name,Length,LastWriteTime
Get-Content -Tail 40 (Get-ChildItem .\netops\logs\scheduled\run-*.log | Sort-Object LastWriteTime | Select-Object -Last 1).FullName
~~~

（实际 `OutDir` 以 `-DryRun` 输出为准，例如仓库+dist 时是 `dist\NetOps\netops\logs\scheduled`。）

---

## 5. 检查脚本 `netops_scheduled_check.ps1` 参数速查

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `-ConfigPath <path>` | 无 | 显式 `config.json`；经 `--config` 传给所有 CLI 步骤。必须存在且为合法 JSON（脚本会先校验并失败退出 2），相对路径按当前 PowerShell 位置解析，计划任务里始终是绝对路径。 |
| `-OutDir <path>` | 见 §4.3 | 日志/latest/步骤输出目录。 |
| `-ExtraArgs <str>` | 空 | **只追加给 `run`** 的额外参数；按 Windows 风格引号拆分（支持 `"..."`/`'...'`，双引号内 `\"` 转义）。示例：`-ExtraArgs '--device-config "C:\NetOps\device_running_config.txt" --dry-run'`。不能改子命令；相对路径按 CLI 工作目录解析，建议绝对路径。 |
| `-CliPath <path>` | 自动发现 | 显式 `NetOpsCLI.exe`（或 `.py` 入口，用 Python 跑）。 |
| `-InventoryPath <path>` | 配置/默认 | 覆盖设备清单路径。 |
| `-TrendDays <int>` | `7` | trend 天数（1..365）。 |
| `-Workers <int>` | `0` | `>0` 时传 `online-batch --workers N`。 |
| `-BatchTimeout <double>` | `0` | `>0` 时传 `online-batch --timeout S`（每设备 SSH/SNMP 连接超时覆盖，秒；不是整批硬超时）。 |
| `-KeepRuns <int>` | `30` | 保留最新 N 组 `run-*` 产物；`0` 全保留。 |
| `-LockStaleMinutes <int>` | `180` | 锁文件超过此分钟数（或持有 PID 已死）视为陈旧并回收。 |
| `-SkipOnlineBatch` | 关 | 即使 inventory 存在也不跑设备批量。 |
| `-DryRun` | 关 | 打印计划（CLI/路径/三步命令/产物位置）并退出 0；不执行、不写任何东西。 |

要临时关掉 `online-batch`/调间隔：改注册脚本参数重新注册，或手动 `Start-ScheduledTask` 前直接运行检查脚本。
需要彻底自定义命令时，可直接执行 `netops_scheduled_check.ps1` 或编辑计划任务动作（保证仍只读）。

---

## 6. 与配置 / inventory / 趋势的配合

- **端点体检**（步骤 1）不需要 `inventory.json`；探测目标来自 `config.json` 的 `probe` 段（默认百度/示例/GitHub/知乎等，见 `netops/config.example.json`）。无人值守时确保这台机器能访问这些探测目标，否则 `decision` 会如实报告异常/`attention`。
- **设备批量**（步骤 2）只在 inventory 文件存在时运行：字段/协议/只读采集见 `netops/inventory.example.json` 与 `netops/README.md`；SSH 密钥/密码、SNMP community 等凭据由 inventory 或环境提供。**脚本不读取、不写入、不记录任何账号密码**；不要把凭据放进 `-ExtraArgs`（会在任务动作与日志里可见）。请用文件 ACL 保护 `inventory.json`（它不属于 `netops/logs`，不会进入日志）。
- **首次使用**：把 `netops\inventory.example.json` 复制为 `inventory.json` 并填写；先手动运行一次 `netops_scheduled_check.ps1`（或 `NetOpsCLI.exe online-batch --out ...`）确认能采集，再注册计划任务。inventory 缺失时批量步骤是 `skipped`，不是失败。
- **趋势**：`trend` 读取 `logs_dir\incidents`；计划任务每一步 `run` 写入 `trigger=scheduled` 的 incident，所以会自动进入趋势；GUI 的 `gui-auto`、手动 CLI 的 `cli` 也在内。`trend` 是信息性摘要，不影响退出码（trend 步骤本身失败才会令退出码 1）。
- **配置路径语义**：`config.json` 里的相对路径（`paths.logs_dir`、`paths.inventory`、`paths.action_codes`）相对 **CLI workspace** 解析（与 `netops/config.py::resolve_path` 一致）：exe 模式 = exe 目录；源码模式 = 仓库根。检查脚本按同样规则推导 `logs_dir`（用于找新 incident）与 inventory；与 CLI 实际行为一致。
- **轮换**：`netops rotate` 可手动裁剪 incidents/audit；计划任务不自动调用 `rotate`（避免与在线检查并发修改历史）。需要时在低峰手动执行 `NetOpsCLI.exe rotate --max-incidents 500 --max-audit-lines 5000`。

---

## 7. 引号、路径与 `-ExtraArgs` 注意

- 任务动作里的路径都用双引号包裹；脚本内部用 Windows 命令行转义（`\"` 表示引号、反斜杠按规则加倍），
  已在 Windows PowerShell 5.1 上做「任务计划同款原始命令行 → 参数回读」测试（含含空格路径与带引号的 `ExtraArgs`）。
- **注册脚本建议用 `powershell.exe -File ...`**（或直接在 PowerShell 会话里 `& .\scripts\register_netops_scheduled_task.ps1 ...`）。
  `pwsh 7 -File` 对以 `-` 开头或含引号的 `-ExtraArgs` 参数有一个已知的原始命令行解析差异，可能报
  “参数 'ExtraArgs' 缺少自变量”；任务宿主是 `powershell.exe` 5.1，不受影响。`pwsh 7` 下注册脚本的
  其它参数（`-EveryMinutes`、`-AtLogOn`、`-DryRun`、无引号的 `-OutDir` 等）可正常使用。
- `-ExtraArgs` 外层用单引号，内部路径用双引号（如 §5 示例）；路径含 `'` 时改用转义后的双引号写法，或
  把路径放进 config/`-ConfigPath` 避免传参。
- 相对路径：`-ConfigPath`/`-OutDir`/`-CliPath`/`-InventoryPath` 相对**当前 PowerShell 位置**解析并转为绝对
  路径；`ExtraArgs` 里的相对路径由 CLI 相对其工作目录（exe 目录或源码仓库根）解析。计划任务启动时
  当前目录是脚本目录，所以定时任务中**一律传绝对路径**（注册脚本已自动把路径绝对化）。
- 移动了安装目录/仓库/脚本目录后，重新运行注册脚本（旧任务动作指向旧绝对路径）；`-TaskName` 可多实例。

---

## 8. 限制与注意事项（务必阅读）

1. **无 GUI / 无通知**：定时检查是后台隐藏进程，不弹窗、不响铃、不写托盘气泡/`_auto_last`。看结果请查
   `latest.json` + `run-*.log` + 任务计划「上次运行结果」；若需告警，可在外部监控 `latest.json` 的
   `status`/`exit_code` 或任务计划的 LastTaskResult（本仓库未实现邮件/Webhook 通知）。
2. **需要用户登录会话**：任务使用当前用户**交互式**令牌（`LogonType Interactive`），只在当前用户
   登录期间触发。**锁屏/屏保仍算登录**，会照常运行；**注销、关机、睡眠/休眠**期间不会运行；
   重新登录/唤醒后 `StartWhenAvailable` 会尽快补跑一次（只补一次，不追补全部错过周期）。
   机器不唤醒（未设 WakeToRun）；若需无人登录也运行，得改成“不管用户是否登录都运行”，需要保存凭据
   （密码/证书）——本脚本**不保存凭据**、默认不启用，且需自行处理凭据管理。
3. **凭据与隐私**：脚本本身不含任何 token/密码/密钥；SSH/SNMP 凭据来自 `inventory.json`/环境/密钥文件，
   由当前用户读取。日志（尤其 `run-*.log`、完整 `online-batch` 输出与 incident 文件）可能包含内网
   IP、主机名、设备配置摘要/证据、探测目标等敏感信息；请保护 `netops\logs` 与 `inventory.json` 的
   目录权限，不要公开发布日志。不要通过 `-ExtraArgs` 传凭据（会出现在任务动作/日志/`latest.json` 的
   `extra_args` 中）。
4. **只读**：脚本只运行 `run`（单次、只读）、`online-batch`（只读采集）、`trend`；永不 `apply`/`rollback`/
   `--confirm`，也不修改系统代理/路由等。`ExtraArgs` 由管理员自行控制，勿追加具有副作用的参数（当前
   `run` 本身只读；`--capture` 会抓包，需要 Npcap/管理员）。
5. **路径与分发**：三个定时巡检脚本与 `SCHEDULING.md` 已随绿色 zip 与安装器分发（见 §2；绿色版
   `scripts\`，安装版 `%LOCALAPPDATA%\Programs\NetOps\scripts\`，`SCHEDULING.md` 在程序根目录）。
   自签开发证书未受信的机器/杀软可能 SmartScreen 拦截 `NetOpsCLI.exe`；请用受信任签名构建或先按
   `packaging\dev-signing\README.txt` 信任本机开发证书（不要对外分发开发证书）。
   `-ExecutionPolicy Bypass` 若被组策略禁用，需要改用已签名脚本/调整策略。安装/仓库/脚本移动后需重新注册。
6. **重入与超时**：任务计划 `MultipleInstances=IgnoreNew` + 脚本锁 `.scheduled-check.lock`。若上一次仍在运行，
   本次触发会被任务计划跳过；若手动/其他方式同时启动，检查脚本返回 **退出码 3** 且不改 `latest.json`。
   默认任务执行时限 **30 分钟**（`-TimeLimitMinutes`）；挂死运行会被任务计划终止，残留锁在下一次运行
   通过「PID 已死」立即回收；手工运行（非任务计划）没有超时，请自行观察。修改 `-TimeLimitMinutes` 时保持
   它明显小于 `-LockStaleMinutes`（默认 180）以避免活进程的锁被误判陈旧。
7. **online-batch 耗时 / 不写历史**：设备多、不可达时 `online-batch` 可能跑很久（`-BatchTimeout`/`--workers`
   可调）；它本身**不写 incident/audit**，只产出汇总文件并进入 `latest.json`；其失败/异常设备通过退出码 1
   与 `online_batch.failed/faults` 可见。当前 CLI 的 `online-batch --timeout` 是每设备 SSH/SNMP 连接超时覆盖；
   另有 `--hard-timeout <秒>` 批次硬超时（超时设备按 `failed` 计入）。本包装脚本只透传 `-BatchTimeout` → `--timeout`，
   未暴露 `--hard-timeout`；需要时可在任务动作/手工命令里追加，并保留 `-TimeLimitMinutes` 作为最终兜底。
8. **尚未做**：本会话**没有真注册**任务（按任务约束只用 `-DryRun`、AST、参数回读与伪 CLI 端到端验证）；
   真实 `Register-ScheduledTask`/`Start-ScheduledTask` 与真实设备 SSH/SNMP 巡检需在有权限的机器上由用户
   首次手工执行确认（`-DryRun` → 真注册 → 手动 `Start-ScheduledTask` → 查看 `latest.json`）。真机联调
   仍属“待最后做”的遗留项。

---

## 9. 故障排查

| 现象 | 排查 |
| --- | --- |
| 任务计划「上次运行结果」= 2 / `latest.json` `status=error` | 先手动 `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\netops_scheduled_check.ps1 -DryRun` 看 CLI/路径；再看 `run-*.log` 里的 `ERROR`。常见：`-ConfigPath` 不存在或 JSON 非法、找不到 `NetOpsCLI.exe` 且无 `python`、`run` 失败、没有新 incident。 |
| 结果 = 3 | 上一次巡检还在跑（`.scheduled-check.lock` 的 PID 存活且锁未过期）。等下一轮；确认没有卡住的 `powershell.exe`/批量采集；锁文件在 `OutDir`，如确认进程已死可删除（或等下一轮自动回收）。 |
| 结果 = 1 | 看 `latest.json` 的 `decision.diagnosis`（是否 ≠ `正常`）、`decision.evidence_errors`、`online_batch.failed/faults`、`errors`。异常诊断本身是有效结果，不是脚本故障。 |
| 任务没触发 | `schtasks /Query /TN "NetOps-ScheduledCheck" /V /FO LIST` 看状态/上次/下次/触发器；确认当前用户**已登录**（锁屏可以，注销/睡眠不行）、任务已启用、注册时间已过首跑时间（约 1 分钟）。任务计划 GUI `taskschd.msc` → 任务计划程序库。 |
| `Register-ScheduledTask` 失败 | 看 stderr 的错误；确认 ScheduledTasks 模块可用（Windows 10/11 自带）、任务名合法、不是被组策略禁止；`-DryRun` 可先验证动作字符串。 |
| `latest.json` 中文显示乱码 | 文件是 UTF-8 无 BOM；PowerShell 用 `Get-Content -Raw -Encoding UTF8`，旧 `cmd` 控制台 `chcp 65001` 或换编辑器。 |
| 任务动作的 `-ExtraArgs` 参数丢失 | 用 `powershell.exe -File`（或会话内调用）注册；避开 `pwsh 7 -File` 对含 `-`/引号 `-ExtraArgs` 的解析差异（§7）。检查 DryRun 的 `Arguments` 行。 |
| 想手动立刻验证一次 | `Start-ScheduledTask -TaskName "NetOps-ScheduledCheck"`，然后 `Get-ScheduledTaskInfo ...` 看 `LastTaskResult`，再读 `latest.json` 与最新 `run-*.log`。 |
| 日志/任务计划事件 | 任务计划程序 → 事件查看器 `Applications and Services Logs\Microsoft\Windows\TaskScheduler\Operational`；或 `Get-WinEvent -LogName 'Microsoft-Windows-TaskScheduler/Operational' -MaxEvents 30`。 |

验证命令（开发/维持者）：

~~~powershell
# 只读、无真实任务注册；需要 Windows + PowerShell
python -m unittest netops.tests.test_scheduled_tasks -v
# 全量测试（与其他并发改动一起跑）
python -m unittest
~~~

---

## 10. 相关文件

前三个脚本与 `SCHEDULING.md` 随绿色 zip/安装器分发：仓库位于 `scripts\` 与 `packaging\`；绿色版位于
解压目录的 `scripts\` 与根目录；安装版位于 `%LOCALAPPDATA%\Programs\NetOps\scripts\` 与
`%LOCALAPPDATA%\Programs\NetOps\SCHEDULING.md`。

| 文件 | 作用 |
| --- | --- |
| `scripts\netops_scheduled_check.ps1` | 无 GUI 巡检封装：CLI 发现、三步检查、锁、日志、`latest.json`、退出码。 |
| `scripts\register_netops_scheduled_task.ps1` | 注册当前用户任务（`-EveryMinutes` / `-AtLogOn` / `-RunNow` / `-DryRun` / 透传参数）。 |
| `scripts\unregister_netops_scheduled_task.ps1` | 注销任务（`-DryRun`；保留日志/数据）。 |
| `packaging\SCHEDULING.md`（发行包：`<程序目录>\SCHEDULING.md`） | 本说明：部署、参数、输出与限制。 |
| `netops\tests\test_scheduled_tasks.py` | AST / DryRun / 参数引用回读 / 伪 CLI 端到端 / 锁 / 退出码测试（不真注册任务）。 |
| `netops\config.example.json`、`netops\inventory.example.json` | 端点探测目标与设备清单示例。 |
| `packaging\CERTIFICATES.md`、`packaging\SIGNPATH.md` | 代码签名与发布说明（计划任务依赖受信 exe 时参考）。 |
