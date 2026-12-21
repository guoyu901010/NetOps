# NetOps endpoint evidence collector (READ-ONLY).
# Collects link / network / proxy / application layer evidence as JSON.
# No cmdlet in this script changes system state.
param(
    [string]$ParamsJson = '{}'
)

$ErrorActionPreference = 'Continue'
try { [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new() } catch {}
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls11 } catch {}

function Invoke-HttpProbe([string]$url, [string]$proxyUrl, [int]$timeoutSec) {
    # Works in both Windows PowerShell 5.1 and PowerShell 7
    try {
        $req = [System.Net.HttpWebRequest]::Create($url)
        $req.Method = 'GET'
        $req.Timeout = $timeoutSec * 1000
        $req.ReadWriteTimeout = $timeoutSec * 1000
        $req.AllowAutoRedirect = $true
        $req.UserAgent = 'NetOps-Probe'
        if ($proxyUrl) { $req.Proxy = New-Object System.Net.WebProxy($proxyUrl) } else { $req.Proxy = $null }
        $resp = $req.GetResponse()
        $code = [int]$resp.StatusCode
        try { $resp.Close() } catch {}
        return @{ ok = ($code -lt 500); status = $code; error = $null }
    } catch [System.Net.WebException] {
        $r = $_.Exception.Response
        if ($r) {
            $code = [int]$r.StatusCode
            try { $r.Close() } catch {}
            return @{ ok = ($code -lt 500); status = $code; error = $null }
        }
        return @{ ok = $false; status = $null; error = $_.Exception.Message }
    } catch {
        return @{ ok = $false; status = $null; error = $_.Exception.Message }
    }
}

$sw = [System.Diagnostics.Stopwatch]::StartNew()
$P = $ParamsJson | ConvertFrom-Json
function Get-Param($name, $default) {
    if ($null -ne $P -and $null -ne $P.$name) { return $P.$name }
    return $default
}

$dnsDomains = @(Get-Param 'dns_domains' @('www.baidu.com', 'example.com', 'github.com', 'www.zhihu.com'))
$tcpTargets = @(Get-Param 'tcp_targets' @(@{ host = '223.5.5.5'; port = 443 }))
$httpsUrls = @(Get-Param 'https_urls' @('https://www.baidu.com'))
$proxyPorts = @(Get-Param 'local_ports' @(7890))
$stepTimeout = [int](Get-Param 'step_timeout_s' 10)

$errors = [System.Collections.Generic.List[object]]::new()
function Add-Err($section, $msg) { $errors.Add(@{ section = $section; error = [string]$msg }) }

# ---------------- link layer ----------------
$adapters = @()
$updown = 0
try {
    $adapters = @(Get-NetAdapter -ErrorAction Stop | ForEach-Object {
        $desc = [string]$_.InterfaceDescription
        @{
            name        = [string]$_.Name
            description = $desc
            status      = [string]$_.Status
            speed       = [string]$_.LinkSpeed
            up          = ($_.Status -eq 'Up')
            is_wireless = ($desc -match 'Wireless|Wi-Fi|WiFi|WLAN|802\.11')
            is_virtual  = ($desc -match 'Virtual|Hyper-V|Tailscale|TAP|VPN|Loopback|VMware|Bluetooth|AnyConnect')
            ifindex     = [int]$_.ifIndex
        }
    })
} catch { Add-Err 'link.adapters' $_.Exception.Message }

try {
    $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 27, 32; StartTime = (Get-Date).AddHours(-24) } -ErrorAction Stop)
    $updown = @($ev | Where-Object { $_.ProviderName -match 'NDIS' -or $_.Message -match 'link|链接' }).Count
} catch { Add-Err 'link.events' $_.Exception.Message }

# ---------------- network layer ----------------
$routes = @()
$gatewayIp = $null
$gatewayPing = $false
try {
    $routes = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction Stop |
        Sort-Object RouteMetric | ForEach-Object {
            @{ nexthop = [string]$_.NextHop; interface = [string]$_.InterfaceAlias; metric = [int]$_.RouteMetric }
        })
    if ($routes.Count -gt 0) {
        $gatewayIp = $routes[0].nexthop
        $gatewayPing = [bool](Test-Connection -ComputerName $gatewayIp -Count 1 -Quiet -ErrorAction SilentlyContinue)
    }
} catch { Add-Err 'network.routes' $_.Exception.Message }

$dnsServers = @{}
try {
    Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction Stop | Where-Object { $_.ServerAddresses.Count -gt 0 } | ForEach-Object {
        $dnsServers[[string]$_.InterfaceAlias] = @($_.ServerAddresses)
    }
} catch { Add-Err 'network.dns_servers' $_.Exception.Message }

$dnsQuick = $false
try { $dnsQuick = (Get-Command Resolve-DnsName -ErrorAction Stop).Parameters.ContainsKey('QuickTimeout') } catch {}
$dnsQueries = @{}
foreach ($d in $dnsDomains) {
    try {
        if ($dnsQuick) { $r = @(Resolve-DnsName -Name $d -Type A -DnsOnly -QuickTimeout -ErrorAction Stop) }
        else { $r = @(Resolve-DnsName -Name $d -Type A -DnsOnly -ErrorAction Stop) }
        $ips = @($r | Where-Object { $_.IPAddress } | ForEach-Object { [string]$_.IPAddress })
        $dnsQueries[$d] = @{ ok = ($ips.Count -gt 0); ips = $ips; error = $null }
    } catch {
        $dnsQueries[$d] = @{ ok = $false; ips = @(); error = $_.Exception.Message }
    }
}

# ---------------- proxy layer ----------------
$proxyEnv = @{}
try {
    Get-ChildItem env: -ErrorAction Stop | Where-Object { $_.Name -match '(?i)proxy' } | ForEach-Object {
        $proxyEnv[$_.Name] = [string]$_.Value
    }
} catch { Add-Err 'proxy.env' $_.Exception.Message }

$wininet = @{ enable = 0; server = $null; override_count = 0; autoconfig_url = $null }
try {
    $k = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction Stop
    $wininet.enable = [int]$k.ProxyEnable
    $wininet.server = if ($k.ProxyServer) { [string]$k.ProxyServer } else { $null }
    $wininet.override_count = if ($k.ProxyOverride) { @(([string]$k.ProxyOverride) -split ';').Count } else { 0 }
    $wininet.autoconfig_url = if ($k.AutoConfigURL) { [string]$k.AutoConfigURL } else { $null }
} catch { Add-Err 'proxy.wininet' $_.Exception.Message }

$winhttp = @{ type = 'unknown'; raw = '' }
try {
    $raw = (netsh winhttp show proxy 2>&1 | Out-String).Trim()
    $winhttp.raw = $raw
    if ($raw -match 'Direct access|直接访问') { $winhttp.type = 'direct' } else { $winhttp.type = 'proxy' }
} catch { Add-Err 'proxy.winhttp' $_.Exception.Message }

$ports = @()
foreach ($p in $proxyPorts) {
    $listen = $false; $owner = $null; $procId = $null
    try {
        $c = @(Get-NetTCPConnection -LocalPort ([int]$p) -State Listen -ErrorAction SilentlyContinue)
        if ($c.Count -gt 0) {
            $listen = $true
            $procId = [int]$c[0].OwningProcess
            $pr = Get-Process -Id $procId -ErrorAction SilentlyContinue
            if ($pr) { $owner = [string]$pr.ProcessName }
        }
    } catch { Add-Err "proxy.port.$p" $_.Exception.Message }
    $ports += @{ port = [int]$p; listen = $listen; owner = $owner; pid = $procId }
}

# ---------------- application layer ----------------
$tcpResults = @()
foreach ($t in $tcpTargets) {
    $ok = $false
    try {
        $ok = [bool](Test-NetConnection -ComputerName ([string]$t.host) -Port ([int]$t.port) -InformationLevel Quiet -WarningAction SilentlyContinue -ErrorAction Stop)
    } catch { Add-Err "app.tcp.$($t.host):$($t.port)" $_.Exception.Message }
    $tcpResults += @{ host = [string]$t.host; port = [int]$t.port; ok = $ok }
}

$proxyUrl = $null
if ($wininet.enable -eq 1 -and $wininet.server) {
    $s = [string]$wininet.server
    if ($s -notmatch '://') { $s = "http://$s" }
    $proxyUrl = $s
}

$httpsResults = @()
foreach ($u in $httpsUrls) {
    $via = @{ url = [string]$u; status = $null; ok = $false; error = $null; skipped = $false }
    if ($proxyUrl) {
        $pr = Invoke-HttpProbe -url ([string]$u) -proxyUrl $proxyUrl -timeoutSec $stepTimeout
        $via.status = $pr.status; $via.ok = [bool]$pr.ok; $via.error = $pr.error
    } else { $via.skipped = $true }
    $httpsResults += $via

    $dir = @{ url = [string]$u; status = $null; ok = $false; error = $null }
    $pr2 = Invoke-HttpProbe -url ([string]$u) -proxyUrl $null -timeoutSec $stepTimeout
    $dir.status = $pr2.status; $dir.ok = [bool]$pr2.ok; $dir.error = $pr2.error
    $httpsResults += $dir
}

$sw.Stop()
$result = @{
    schema    = 'netops.evidence.v2'
    collector = 'netops/scripts/collect_endpoint.ps1'
    meta      = @{
        host        = [string]$env:COMPUTERNAME
        ts          = (Get-Date).ToString('o')
        duration_ms = [int]$sw.ElapsedMilliseconds
        mutated     = $false
    }
    errors    = @($errors)
    link      = @{ adapters = @($adapters); updown_events_24h = [int]$updown }
    network   = @{
        default_routes = @($routes)
        gateway        = @{ ip = $gatewayIp; ping = $gatewayPing }
        dns            = @{ servers = $dnsServers; queries = $dnsQueries }
    }
    proxy     = @{
        env     = $proxyEnv
        wininet = $wininet
        winhttp = $winhttp
        ports   = @($ports)
    }
    app       = @{
        tcp              = @($tcpResults)
        https            = @($httpsResults)
        proxy_url_used   = $proxyUrl
    }
}
$result | ConvertTo-Json -Depth 10 -Compress
