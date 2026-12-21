# 网络运维诊断层 · 四层基线证据快照

- 采集时间：2026-12-19 20:48–20:52 (Asia/Shanghai)
- 采集主机：本机（Windows，用户 guoyu）
- 采集性质：只读探测，未做任何变更
- 触发源：无告警（本轮为基线采集，非故障响应）

## 阶段一：症状/基线采集

### 链路层

| 接口 | 状态 | 链路速率 | 双工 | 说明 |
|---|---|---|---|---|
| WLAN (Intel Wireless-AC 9560) | Up / Connected | 866.7 Mbps | FullDuplex=false（无线，不适用） | 默认出口接口 |
| 以太网 (I219-V) | Disconnected | 0 bps | — | 未插线，169.254.x 地址 + 10.222.138.82 残留 |
| Tailscale | Up / Connected | 100 Gbps | FullDuplex=true | 虚拟隧道 |
| vEthernet (Default Switch) | Up / Connected | 10 Gbps | — | Hyper-V 虚拟交换机 |
| 以太网 2 (AnyConnect) | Not Present | 0 bps | — | VPN 虚拟网卡未启用 |

- 24h 内无 NIC 链路 up/down 类事件（System 日志仅 Kernel-Boot 27/32，非链路抖动）。
- 驱动未暴露 ReceivedDiscards/Errors 计数器（null），无法读取 CRC 计数；无证据显示链路异常。

### 网络层

- 默认路由：`0.0.0.0/0 → 192.168.3.1 (WLAN, metric 0)`；备用 `0.0.0.0/0 → 10.222.138.65 (以太网, metric 256)`。
- 网关可达性：`ping 192.168.3.1` 成功（True）。
- DNS 服务器：WLAN → 192.168.3.1；以太网 → 10.221.200.251。
- DNS 解析：
  - www.baidu.com → 124.237.178.35, 124.237.178.212
  - example.com → 172.66.147.243, 104.20.23.154
  - github.com → 20.247.166.64
  - 均解析成功，无 SERVFAIL/NXDOMAIN。

### 代理层

- 环境变量：无任何 `*proxy*` 变量（无残留）。
- WinINET 系统代理：`ProxyEnable=1`，`ProxyServer=127.0.0.1:7890`，`ProxyOverride` 为常规内网/本地绕过列表。
- WinHTTP：`Direct access (no proxy server)`。
- 代理端口：`127.0.0.1:7890` 处于 Listen，属主进程 `FlClashCore`（PID 16236，`C:\Program Files\FlClash\FlClashCore.exe`），TCP 连接测试成功。

### 应用层

- 直连 TCP 443：223.5.5.5:443 成功；www.baidu.com:443（124.237.178.35）成功。
- HTTPS（经系统代理）：`https://www.baidu.com` → HTTP 200，227 bytes。
- HTTPS（`-NoProxy` 直连）：`https://www.baidu.com` → HTTP 200，227 bytes。

## 阶段二：根因判断

四层全部健康，未发现任何故障类别对应证据。当前无告警输入，本次采集仅作为健康基线存档。

## 阶段三：动作码输出

```json
{
  "diagnosis": "未知",
  "confidence": "low",
  "evidence": [
    "WLAN/网关 192.168.3.1 可达，默认路由指向 WLAN；DNS 对 baidu/example/github 均解析成功",
    "系统代理 127.0.0.1:7890 有 FlClashCore 监听，经代理与 -NoProxy 直连 HTTPS 均返回 200",
    "无环境变量代理残留；24h 内无 NIC 链路 up/down 事件",
    "本轮无告警/故障描述输入，且动作码表未提供"
  ],
  "action": "ESCALATE",
  "action_params": {},
  "rollback_plan": "无（未执行任何变更）"
}
```

缺失信息：
1. 动作码表（动作码、参数、回滚方式）——粘贴文本在输出格式处截断，未包含该表；
2. 故障告警/现象描述（目标域名/IP/端口、起始时间、影响范围、报错原文）。
