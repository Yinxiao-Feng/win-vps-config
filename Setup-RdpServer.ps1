#Requires -Version 5.1
<#
.SYNOPSIS
    将 Windows 11 LTSC (en-US) 配置为面向公网的远程桌面服务器 —— 交互式脚本。

.DESCRIPTION
    菜单式执行，每一步都可单独运行、重复运行：
      1) 系统语言与区域改为简体中文（含欢迎屏幕、新用户、已有的其他用户）
      2) 远程桌面：改端口（默认 13389）、强制 NLA/TLS、防火墙规则
      3) 防爆破：关闭账户锁定（避免被攻击者刷到账户被锁），改为按来源 IP 自动封禁
      4) 安装 OpenSSH Server 并改端口（默认 10022）
      5) 新增远程桌面用户
      6) 服务器化调优：电源、防火墙基线、更新重启时段
      R) 撤回：首次运行时自动记录原始配置，之后可逐条恢复

.NOTES
    运行方式（管理员）：
        powershell -ExecutionPolicy Bypass -File .\Setup-RdpServer.ps1
    本文件必须保持 "UTF-8 with BOM" 编码，否则 Windows PowerShell 5.1 会把中文读成乱码。
#>
[CmdletBinding()]
param()

# ---------------------------------------------------------------------------
# 自提权；若在 PowerShell 7 中启动则切回 Windows PowerShell 5.1（LocalAccounts 等模块更稳定）
# ---------------------------------------------------------------------------
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$isAdmin = (New-Object Security.Principal.WindowsPrincipal $identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin -or $PSVersionTable.PSEdition -eq 'Core') {
    $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"{0}"' -f $PSCommandPath))
    try {
        if ($isAdmin) { Start-Process -FilePath $psExe -ArgumentList $argList }
        else { Start-Process -FilePath $psExe -ArgumentList $argList -Verb RunAs }
    }
    catch {
        Write-Host '需要管理员权限：请在"以管理员身份运行"的 Windows PowerShell 中执行本脚本。' -ForegroundColor Red
    }
    exit
}

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'Continue'

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------
$TsKey          = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$RdpKey         = "$TsKey\WinStations\RDP-Tcp"
$TsPolicyKey    = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
$FwGroup        = 'ServerSetup'
$FwRdpBuiltin   = '@FirewallAPI.dll,-28752'   # 内置 "Remote Desktop" 规则组（与显示语言无关）
$FwFileSharing  = '@FirewallAPI.dll,-28502'   # 内置 "File and Printer Sharing"
$FwNetDiscovery = '@FirewallAPI.dll,-32752'   # 内置 "Network Discovery"
$GuardDir       = Join-Path $env:ProgramFiles 'ServerGuard'
$GuardScript    = Join-Path $GuardDir 'guard.ps1'
$GuardTask      = 'ServerGuard'
$SshdConfig     = Join-Path $env:ProgramData 'ssh\sshd_config'
$SshAdminKeys   = Join-Path $env:ProgramData 'ssh\administrators_authorized_keys'
$WuPolicyKey    = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
$LogonAuditGuid = '{0CCE9215-69AE-11D9-BED3-505054503030}'   # 审核子类别"登录"，用 GUID 指定不受显示语言影响
$BackupDir      = Join-Path $env:ProgramFiles 'ServerSetup'  # 原始配置快照（普通用户不可写）
$BaselineFile   = Join-Path $BackupDir 'baseline.json'
$ProfileBackupDir = Join-Path $BackupDir 'profiles'
$SidAdmins      = 'S-1-5-32-544'
$SidUsers       = 'S-1-5-32-545'
$SidRdpUsers    = 'S-1-5-32-555'

$script:RebootNeeded      = $false
$script:RdpRestartPending = $false
$script:Baseline          = $null

# ---------------------------------------------------------------------------
# 通用辅助函数
# ---------------------------------------------------------------------------
function Write-Title([string]$Text) {
    Write-Host ''
    Write-Host ('==== {0} ====' -f $Text) -ForegroundColor Cyan
}
function Write-Ok([string]$Text)   { Write-Host ('  [OK] {0}' -f $Text) -ForegroundColor Green }
function Write-Info([string]$Text) { Write-Host ('  [..] {0}' -f $Text) -ForegroundColor Gray }
function Write-Note([string]$Text) { Write-Host ('  [!!] {0}' -f $Text) -ForegroundColor Yellow }
function Write-Fail([string]$Text) { Write-Host ('  [XX] {0}' -f $Text) -ForegroundColor Red }

function Read-YesNo([string]$Prompt, [bool]$Default = $true) {
    $hint = if ($Default) { 'Y/n' } else { 'y/N' }
    while ($true) {
        $answer = (Read-Host ('{0} [{1}]' -f $Prompt, $hint)).Trim().ToLower()
        if ($answer -eq '') { return $Default }
        if ($answer -in @('y', 'yes')) { return $true }
        if ($answer -in @('n', 'no')) { return $false }
    }
}

function Read-Default([string]$Prompt, [string]$Default) {
    $answer = (Read-Host ('{0} [{1}]' -f $Prompt, $Default)).Trim()
    if ($answer -eq '') { return $Default }
    return $answer
}

function Read-Int([string]$Prompt, [int]$Default, [int]$Min, [int]$Max) {
    while ($true) {
        $raw = Read-Default $Prompt ([string]$Default)
        $n = 0
        if ([int]::TryParse($raw, [ref]$n) -and $n -ge $Min -and $n -le $Max) { return $n }
        Write-Note ('请输入 {0} ~ {1} 之间的整数。' -f $Min, $Max)
    }
}

function Read-Port([string]$Prompt, [int]$Default, [int[]]$Exclude = @()) {
    while ($true) {
        $n = Read-Int $Prompt $Default 1 65535
        if ($Exclude -contains $n) {
            Write-Note ('端口 {0} 已分配给本机另一项服务，请换一个。' -f $n)
            continue
        }
        return $n
    }
}

function Test-AddressToken([string]$Token) {
    $parts = $Token.Split('/')
    if ($parts.Count -gt 2 -or $parts[0] -notmatch '[.:]') { return $false }
    $ip = $null
    if (-not [Net.IPAddress]::TryParse($parts[0], [ref]$ip)) { return $false }
    if ($parts.Count -eq 2) {
        $bits = 0
        $max = if ($ip.AddressFamily -eq 'InterNetworkV6') { 128 } else { 32 }
        if (-not [int]::TryParse($parts[1], [ref]$bits) -or $bits -lt 0 -or $bits -gt $max) { return $false }
    }
    return $true
}

# 读取以逗号/空格分隔的 IP 或 CIDR 列表；留空返回空数组。调用处请用 @() 包裹。
function Read-AddressList([string]$Prompt) {
    while ($true) {
        $raw = (Read-Host $Prompt).Trim()
        if ($raw -eq '') { return @() }
        $items = @($raw -split '[,;\s]+' | Where-Object { $_ })
        $bad = @($items | Where-Object { -not (Test-AddressToken $_) })
        if ($bad.Count -eq 0) { return $items }
        Write-Note ('无法识别：{0}（示例：203.0.113.5, 198.51.100.0/24）' -f ($bad -join ', '))
    }
}

function Set-Reg([string]$Path, [string]$Name, $Value, [string]$Type = 'DWord') {
    if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
    New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
}

function Get-RegValue([string]$Path, [string]$Name) {
    $property = Get-ItemProperty -Path $Path -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $property) { return $null }
    return $property.$Name
}

# 临时文件放在 Windows\Temp：路径不含空格，传给 secedit / auditpol 更稳妥
function New-TempFile([string]$Extension) {
    return Join-Path (Join-Path $env:SystemRoot 'Temp') ('srvsetup_{0}.{1}' -f [guid]::NewGuid().ToString('N'), $Extension)
}

# 运行原生命令并检查退出码（PS 5.1 下 stderr 重定向在 Stop 模式会误报，这里局部放宽）
function Invoke-Native([string]$Exe, [string[]]$Arguments, [switch]$IgnoreExitCode) {
    $ErrorActionPreference = 'Continue'
    $output = (& $Exe @Arguments 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -and -not $IgnoreExitCode) {
        throw ('{0} {1} 失败（退出码 {2}）：{3}' -f $Exe, ($Arguments -join ' '), $LASTEXITCODE, $output)
    }
    return $output
}

function Invoke-Step([string]$Name, [scriptblock]$Body) {
    try { & $Body }
    catch {
        Write-Fail ('[{0}] 执行失败：{1}' -f $Name, $_.Exception.Message)
        if ($_.InvocationInfo) {
            Write-Host ('       {0}' -f $_.InvocationInfo.PositionMessage) -ForegroundColor DarkGray
        }
    }
}

function Test-InRdpSession {
    if ($env:SESSIONNAME -like 'RDP-*') { return $true }
    try {
        Add-Type -AssemblyName System.Windows.Forms
        return [bool][System.Windows.Forms.SystemInformation]::TerminalServerSession
    }
    catch { return $false }
}

function Get-RdpPort { return [int](Get-ItemProperty -Path $RdpKey -Name PortNumber).PortNumber }

function Get-SshPort {
    if (Test-Path $SshdConfig) {
        foreach ($line in Get-Content $SshdConfig) {
            if ($line -match '^\s*Port\s+(\d+)') { return [int]$Matches[1] }
        }
    }
    return 22
}

function Test-SshInstalled { return [bool](Get-Service -Name sshd -ErrorAction SilentlyContinue) }

function Test-Listening([int]$Port) {
    return [bool](Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue)
}

# 当前远程连接进来的客户端 IP（用于提示加入白名单）
function Get-CurrentClientIps {
    $ips = @()
    if ($env:SSH_CLIENT) { $ips += ($env:SSH_CLIENT -split '\s+')[0] }
    try {
        $ports = @((Get-RdpPort), 3389) | Select-Object -Unique
        $ips += @(Get-NetTCPConnection -State Established -LocalPort $ports -ErrorAction SilentlyContinue |
                ForEach-Object { $_.RemoteAddress })
    }
    catch { }
    return @($ips | Where-Object { $_ -and $_ -notin @('127.0.0.1', '::1') } | Sort-Object -Unique)
}

function Set-FwAllowRule([string]$Name, [string]$DisplayName, [string]$Protocol, [int]$Port, [string[]]$RemoteAddress) {
    Get-NetFirewallRule -Name $Name -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    $params = @{
        Name = $Name; DisplayName = $DisplayName; Group = $FwGroup
        Direction = 'Inbound'; Action = 'Allow'; Profile = 'Any'
        Protocol = $Protocol; LocalPort = $Port
    }
    if ($RemoteAddress -and $RemoteAddress.Count -gt 0) { $params.RemoteAddress = $RemoteAddress }
    New-NetFirewallRule @params | Out-Null
}

# 读取 Windows 授权策略值（只读查询）；读取失败返回 $null
function Get-LicensePolicy([string]$Name) {
    try {
        if (-not ('SrvSetup.Slc' -as [type])) {
            Add-Type -Namespace SrvSetup -Name Slc -MemberDefinition '[DllImport("slc.dll", CharSet = CharSet.Unicode)] public static extern int SLGetWindowsInformationDWORD(string name, out int value);'
        }
        $value = 0
        if ([SrvSetup.Slc]::SLGetWindowsInformationDWORD($Name, [ref]$value) -ne 0) { return $null }
        return $value
    }
    catch { return $null }
}

# 与"多个用户能否同时在线"相关的系统信息：版本 ID + 远程桌面授权策略
function Get-MultiSessionSummary {
    $edition = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').EditionID
    $text = 'EditionID={0}' -f $edition
    $appServer = Get-LicensePolicy 'TerminalServices-RemoteConnectionManager-AllowAppServerMode'
    if ($null -ne $appServer) { $text += '，授权策略 AllowAppServerMode={0}' -f $appServer }
    $limit = (Get-ItemProperty -Path $TsPolicyKey -ErrorAction SilentlyContinue).MaxInstanceCount
    $text += '，连接数上限={0}' -f $(if ($limit) { $limit } else { '系统默认' })
    return $text
}

# 本地安全策略（用 secedit 读取，不依赖显示语言）
function Get-SecPolicy {
    $tmp = New-TempFile 'inf'
    try {
        Invoke-Native 'secedit.exe' @('/export', '/cfg', $tmp, '/areas', 'SECURITYPOLICY', '/quiet') | Out-Null
        $table = @{}
        foreach ($line in Get-Content $tmp) {
            if ($line -match '^\s*(\w+)\s*=\s*(.*)$') { $table[$Matches[1]] = $Matches[2].Trim() }
        }
        return $table
    }
    finally { Remove-Item $tmp -Force -ErrorAction SilentlyContinue }
}

# 写入 [System Access] 下的若干安全策略值（只改给出的键）
function Set-SecPolicyValues([System.Collections.IDictionary]$Values) {
    $inf = New-TempFile 'inf'
    $db = New-TempFile 'sdb'
    try {
        $content = @('[Unicode]', 'Unicode=yes', '[Version]', 'signature="$CHICAGO$"', 'Revision=1', '[System Access]')
        foreach ($key in $Values.Keys) { $content += ('{0} = {1}' -f $key, $Values[$key]) }
        Set-Content -Path $inf -Value $content -Encoding Unicode
        Invoke-Native 'secedit.exe' @('/configure', '/db', $db, '/cfg', $inf, '/areas', 'SECURITYPOLICY', '/quiet') | Out-Null
    }
    finally { Remove-Item $inf, $db -Force -ErrorAction SilentlyContinue }
}

# ---------------------------------------------------------------------------
# 1) 语言
# ---------------------------------------------------------------------------
function Copy-LanguageToOtherProfiles {
    $mySid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $profiles = @(Get-CimInstance Win32_UserProfile |
            Where-Object { -not $_.Special -and $_.SID -like 'S-1-5-21-*' -and $_.SID -ne $mySid })
    if ($profiles.Count -eq 0) {
        Write-Info '没有其他已存在的用户配置文件，跳过。'
        return
    }
    foreach ($userProfile in $profiles) {
        $sid = $userProfile.SID
        $name = Get-AccountName $sid
        try {
            Invoke-WithProfileHive $sid $userProfile.LocalPath {
                param($root)
                # 修改前先备份该用户的原始设置，供菜单 R 撤回
                Backup-ProfileLanguage $sid $name $root
                Invoke-Native 'reg.exe' @('copy', 'HKCU\Control Panel\International', "$root\Control Panel\International", '/s', '/f') | Out-Null
                Invoke-Native 'reg.exe' @('copy', 'HKCU\Keyboard Layout\Preload', "$root\Keyboard Layout\Preload", '/s', '/f') -IgnoreExitCode | Out-Null
                Invoke-Native 'reg.exe' @('add', "$root\Control Panel\Desktop", '/v', 'PreferredUILanguages', '/t', 'REG_MULTI_SZ', '/d', 'zh-CN', '/f') | Out-Null
            }
            Write-Ok ('{0}：已同步（该用户下次登录生效）' -f $name)
        }
        catch { Write-Note ('{0}：同步失败，已跳过 - {1}' -f $name, $_.Exception.Message) }
    }
}

function Step-Language {
    Write-Title '系统语言与区域 → 简体中文 (zh-CN)'
    $lang = 'zh-CN'
    if (-not (Get-Command Install-Language -ErrorAction SilentlyContinue)) {
        throw '系统缺少 Install-Language 命令（需要 Windows 11 22H2 及以上版本）。'
    }

    $installed = Get-InstalledLanguage | Where-Object { $_.LanguageId -eq $lang }
    if ($installed -and ([string]$installed.LanguagePacks) -match 'LpCab|LXP') {
        Write-Ok '中文语言包已安装。'
    }
    else {
        Write-Info '正在从 Windows Update 下载并安装中文语言包，通常需要 5~20 分钟，期间请勿关闭窗口...'
        try { Install-Language -Language $lang | Out-Null }
        catch {
            throw ('语言包安装失败：{0}。请确认本机能访问 Windows Update（未被 WSUS/代理/防火墙拦截）后重试。' -f $_.Exception.Message)
        }
        Write-Ok '中文语言包安装完成。'
    }

    # 系统级首选显示语言 + 当前用户显示语言
    Set-SystemPreferredUILanguage -Language $lang
    Set-WinUILanguageOverride -Language $lang

    # 当前用户：语言列表（保留英文键盘作为第二输入法，方便敲命令）、区域格式、所在地
    $languageList = New-WinUserLanguageList -Language $lang
    $languageList.Add('en-US')
    Set-WinUserLanguageList -LanguageList $languageList -Force -WarningAction SilentlyContinue
    Set-Culture -CultureInfo $lang
    Set-WinHomeLocation -GeoId 45          # 45 = 中国
    Write-Ok '当前用户：显示语言 / 输入法 / 区域格式已设为简体中文。'

    # 非 Unicode 程序使用的系统区域（代码页 936），避免中文软件乱码
    Set-WinSystemLocale -SystemLocale $lang
    Write-Ok '系统区域（非 Unicode 程序语言）已设为 zh-CN。'

    # 欢迎屏幕（登录界面）+ 新用户默认配置
    if (Get-Command Copy-UserInternationalSettingsToSystem -ErrorAction SilentlyContinue) {
        Copy-UserInternationalSettingsToSystem -WelcomeScreen $true -NewUser $true
        Write-Ok '已复制到欢迎屏幕和新用户默认配置（之后新建的用户默认即为中文）。'
    }
    else {
        Write-Note '系统缺少 Copy-UserInternationalSettingsToSystem，请在"区域 > 管理 > 复制设置"中手动复制。'
    }

    if (Read-YesNo '同时把语言设置同步给本机已存在的其他用户？' $true) {
        Copy-LanguageToOtherProfiles
    }

    if (Read-YesNo '时区设为中国标准时间 (UTC+8)？' $true) {
        Set-TimeZone -Id 'China Standard Time'
        Write-Ok '时区已设为 China Standard Time。'
    }

    $script:RebootNeeded = $true
    Write-Note '语言更改需要重启后才会完全生效。'
}

# ---------------------------------------------------------------------------
# 2) 远程桌面
# ---------------------------------------------------------------------------
function Restart-RdpService {
    $port = Get-RdpPort
    Write-Info '正在重启远程桌面服务 (TermService)...'
    Restart-Service -Name TermService -Force
    Start-Sleep -Seconds 3
    # 新端口生效后再撤掉旧端口的放行规则，避免操作过程中把自己挡在外面
    Get-NetFirewallRule -Name 'SrvSetup-RDP-Old-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    if ($port -ne 3389) {
        Get-NetFirewallRule -Group $FwRdpBuiltin -ErrorAction SilentlyContinue | Disable-NetFirewallRule
    }
    $script:RdpRestartPending = $false
    if (Test-Listening $port) { Write-Ok ('远程桌面已在 TCP {0} 上监听。' -f $port) }
    else { Write-Note ('暂未检测到 {0} 端口监听，请稍后用菜单 S 查看状态。' -f $port) }
}

# 修改 RDP 端口并让防火墙跟上；旧端口在新端口真正生效前保持可用
function Set-RdpPort([int]$Port, [string[]]$Allow) {
    $oldPort = Get-RdpPort
    if ($Port -ne $oldPort -and (Test-Listening $oldPort)) {
        Set-FwAllowRule 'SrvSetup-RDP-Old-TCP' ('Remote Desktop (old TCP {0}, temporary)' -f $oldPort) 'TCP' $oldPort @()
        Set-FwAllowRule 'SrvSetup-RDP-Old-UDP' ('Remote Desktop (old UDP {0}, temporary)' -f $oldPort) 'UDP' $oldPort @()
    }
    Set-Reg $RdpKey 'PortNumber' $Port
    Set-FwAllowRule 'SrvSetup-RDP-TCP' ('Remote Desktop (TCP {0})' -f $Port) 'TCP' $Port $Allow
    Set-FwAllowRule 'SrvSetup-RDP-UDP' ('Remote Desktop (UDP {0})' -f $Port) 'UDP' $Port $Allow
}

# 端口变化后询问是否立即重启远程桌面服务
function Request-RdpRestart([int]$OldPort, [int]$Port) {
    if ($Port -eq $OldPort -and (Test-Listening $Port)) {
        Write-Ok '端口未变化，无需重启远程桌面服务。'
        if ($Port -ne 3389) {
            Get-NetFirewallRule -Group $FwRdpBuiltin -ErrorAction SilentlyContinue | Disable-NetFirewallRule
        }
        return
    }

    $script:RdpRestartPending = $true
    $restartNow = $true
    if (Test-InRdpSession) {
        Write-Note '你当前正通过 RDP 连接：重启服务会断开本次连接（会话不会丢失），之后需用新端口重连。'
        $restartNow = Read-YesNo '现在就重启远程桌面服务使新端口生效？（选 N 则在下次重启系统后生效）' $false
    }
    else {
        $restartNow = Read-YesNo '现在重启远程桌面服务使新端口生效？' $true
    }

    if ($restartNow) { Restart-RdpService }
    else { Write-Note ('新端口 {0} 将在重启系统后生效；在此之前仍使用原端口 {1}。' -f $Port, $OldPort) }
}

function Step-Rdp {
    Write-Title '远程桌面：端口 / NLA / 防火墙'
    $exclude = @()
    if (Test-SshInstalled) { $exclude += Get-SshPort }
    $oldPort = Get-RdpPort
    $port = Read-Port 'RDP 端口' 13389 $exclude

    Write-Host '  可选：只允许指定来源 IP 连接 RDP（公网最有效的防护）。直接回车 = 不限制来源。'
    $allow = @(Read-AddressList '  允许的来源 IP/CIDR（逗号分隔）')

    # 启用远程桌面 + 端口
    Set-Reg $TsKey 'fDenyTSConnections' 0
    # 强制网络级别身份验证 (NLA) + TLS + 高加密级别
    Set-Reg $RdpKey 'UserAuthentication' 1
    Set-Reg $RdpKey 'SecurityLayer' 2
    Set-Reg $RdpKey 'MinEncryptionLevel' 3
    # 每个用户只保留一个会话（断线重连回到原会话）；公网链路保活
    Set-Reg $TsKey 'fSingleSessionPerUser' 1
    Set-Reg $TsPolicyKey 'KeepAliveEnable' 1
    Set-Reg $TsPolicyKey 'KeepAliveInterval' 1
    # 多用户：取消连接数上限，让不同用户的会话可以并存（能否真正同时在线取决于系统版本授权，见菜单 S）
    Set-Reg $TsPolicyKey 'MaxInstanceCount' 999999
    $keepHours = Read-Int '已断开的会话保留多少小时后自动注销以释放内存？（0 = 永不注销）' 0 0 168
    if ($keepHours -gt 0) { Set-Reg $TsPolicyKey 'MaxDisconnectionTime' ($keepHours * 3600000) }
    else { Remove-ItemProperty -Path $TsPolicyKey -Name 'MaxDisconnectionTime' -ErrorAction SilentlyContinue }
    Write-Ok ('已启用远程桌面，端口 {0}，强制 NLA + TLS。' -f $port)

    Set-RdpPort $port $allow
    if ($allow.Count -gt 0) { Write-Ok ('防火墙：已放行 TCP/UDP {0}，仅限来源 {1}' -f $port, ($allow -join ', ')) }
    else { Write-Ok ('防火墙：已放行 TCP/UDP {0}（任意来源）' -f $port) }

    Write-Note ('请确认云厂商安全组 / 路由器端口映射也已放行 TCP+UDP {0}，否则改端口后将无法连入。' -f $port)

    Request-RdpRestart $oldPort $port
}

# ---------------------------------------------------------------------------
# 3) 防爆破
# ---------------------------------------------------------------------------
# 写入 C:\Program Files\ServerGuard\guard.ps1，由计划任务以 SYSTEM 身份每分钟运行一次。
$GuardSource = @'
# ServerGuard - bans source IPs with repeated failed logons (RDP / SSH / any 4625) via Windows Firewall.
# Usage:  guard.ps1            scan once (run by the scheduled task every minute)
#         guard.ps1 -List      show current bans
#         guard.ps1 -Unban IP  remove a ban
param(
    [switch]$List,
    [string]$Unban
)
$ErrorActionPreference = 'Stop'
$Base       = Split-Path -Parent $MyInvocation.MyCommand.Path
$CfgPath    = Join-Path $Base 'config.json'
$StatePath  = Join-Path $Base 'state.json'
$LogPath    = Join-Path $Base 'guard.log'
$RulePrefix = 'ServerGuard-Block-'
$ChunkSize  = 500

function Write-Log([string]$Message) {
    try {
        if ((Test-Path $LogPath) -and (Get-Item $LogPath).Length -gt 2MB) {
            Move-Item -Path $LogPath -Destination "$LogPath.1" -Force
        }
        Add-Content -Path $LogPath -Encoding UTF8 -Value ('{0} {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message)
    }
    catch { }
}

function ConvertTo-Utc($Value) {
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    $style = [Globalization.DateTimeStyles]::RoundtripKind
    return [datetime]::Parse([string]$Value, [Globalization.CultureInfo]::InvariantCulture, $style).ToUniversalTime()
}

function Read-State {
    $state = @{ Bans = @{}; Pardons = @{} }
    if (Test-Path $StatePath) {
        try {
            $obj = Get-Content $StatePath -Raw | ConvertFrom-Json
            foreach ($section in 'Bans', 'Pardons') {
                if ($obj.$section) {
                    foreach ($p in $obj.$section.PSObject.Properties) { $state[$section][$p.Name] = ConvertTo-Utc $p.Value }
                }
            }
        }
        catch { Write-Log ('state file unreadable, starting empty: {0}' -f $_.Exception.Message) }
    }
    return $state
}

function Write-State($State) {
    $obj = [ordered]@{ Bans = [ordered]@{}; Pardons = [ordered]@{} }
    foreach ($section in 'Bans', 'Pardons') {
        foreach ($key in @($State[$section].Keys | Sort-Object)) { $obj[$section][$key] = $State[$section][$key].ToString('o') }
    }
    $tmp = "$StatePath.tmp"
    Set-Content -Path $tmp -Value ($obj | ConvertTo-Json -Depth 4) -Encoding UTF8
    Move-Item -Path $tmp -Destination $StatePath -Force
}

function Test-InCidr([Net.IPAddress]$Ip, [string]$Cidr) {
    $parts = $Cidr.Split('/')
    $net = $null
    if (-not [Net.IPAddress]::TryParse($parts[0], [ref]$net)) { return $false }
    if ($net.AddressFamily -ne $Ip.AddressFamily) { return $false }
    if ($parts.Count -lt 2) { return $net.Equals($Ip) }
    $bits = [int]$parts[1]
    $a = $Ip.GetAddressBytes()
    $b = $net.GetAddressBytes()
    for ($i = 0; $i -lt $a.Length; $i++) {
        $take = [Math]::Min(8, [Math]::Max(0, $bits - 8 * $i))
        if ($take -eq 0) { break }
        $mask = (0xFF -shl (8 - $take)) -band 0xFF
        if (($a[$i] -band $mask) -ne ($b[$i] -band $mask)) { return $false }
    }
    return $true
}

# Returns a normalized, bannable IP string, or $null (unparsable / loopback / link-local / whitelisted).
function Resolve-ClientIp([string]$Raw) {
    if ([string]::IsNullOrWhiteSpace($Raw)) { return $null }
    $Raw = $Raw.Trim()
    if ($Raw -notmatch '[.:]') { return $null }
    $ip = $null
    if (-not [Net.IPAddress]::TryParse($Raw, [ref]$ip)) { return $null }
    if ($ip.IsIPv4MappedToIPv6) { $ip = $ip.MapToIPv4() }
    if ([Net.IPAddress]::IsLoopback($ip) -or $ip.IsIPv6LinkLocal) { return $null }
    if ($ip.Equals([Net.IPAddress]::Any) -or $ip.Equals([Net.IPAddress]::IPv6Any)) { return $null }
    foreach ($entry in @($cfg.Whitelist)) {
        if ($entry -and (Test-InCidr $ip ([string]$entry))) { return $null }
    }
    return $ip.ToString()
}

# One block rule per 500 addresses. A rule is never created with an empty address list
# (that would mean "block everyone"): with no bans, all rules are removed.
function Sync-Firewall($State) {
    $ips = @($State.Bans.Keys | Sort-Object)
    $chunks = @()
    for ($i = 0; $i -lt $ips.Count; $i += $ChunkSize) {
        $chunks += , @($ips[$i..([Math]::Min($i + $ChunkSize - 1, $ips.Count - 1))])
    }
    $existing = @(Get-NetFirewallRule -Name "$RulePrefix*" -ErrorAction SilentlyContinue)
    for ($n = 0; $n -lt $chunks.Count; $n++) {
        $name = "$RulePrefix$n"
        if ($existing | Where-Object { $_.Name -eq $name }) {
            Set-NetFirewallRule -Name $name -RemoteAddress $chunks[$n] -Enabled True -Action Block
        }
        else {
            New-NetFirewallRule -Name $name -DisplayName $name -Group 'ServerGuard' -Direction Inbound `
                -Action Block -Profile Any -RemoteAddress $chunks[$n] | Out-Null
        }
    }
    foreach ($rule in $existing) {
        $index = -1
        if (-not [int]::TryParse($rule.Name.Substring($RulePrefix.Length), [ref]$index) -or $index -ge $chunks.Count) {
            Remove-NetFirewallRule -Name $rule.Name
        }
    }
}

$cfg   = Get-Content $CfgPath -Raw | ConvertFrom-Json
$state = Read-State
$now   = [datetime]::UtcNow

if ($List) {
    if ($state.Bans.Count -eq 0) { Write-Host 'No banned addresses.'; return }
    $state.Bans.GetEnumerator() | Sort-Object Value |
        ForEach-Object { [pscustomobject]@{ IP = $_.Key; BannedUntil = $_.Value.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss') } } |
        Format-Table -AutoSize | Out-Host
    return
}

if ($Unban) {
    $parsed = $null
    if (-not [Net.IPAddress]::TryParse($Unban.Trim(), [ref]$parsed)) { Write-Host "Not an IP address: $Unban"; return }
    $key = $parsed.ToString()
    if ($state.Bans.ContainsKey($key)) { $state.Bans.Remove($key) }
    # Ignore this address's failures up to now, otherwise the next scan would ban it again.
    $state.Pardons[$key] = $now
    Write-State $state
    Sync-Firewall $state
    Write-Log "unban $key (manual)"
    Write-Host "Unbanned $key"
    return
}

# ---- collect failed logons within the window --------------------------------
$since = (Get-Date).AddMinutes(-[int]$cfg.WindowMinutes)
$hits = @{}

function Add-Hit([string]$Source, [string]$RawIp, [datetime]$Time) {
    $ip = Resolve-ClientIp $RawIp
    if (-not $ip) { return }
    if ($state.Pardons.ContainsKey($ip) -and $Time.ToUniversalTime() -le $state.Pardons[$ip]) { return }
    if (-not $hits.ContainsKey($ip)) { $hits[$ip] = @{ sec = 0; rdp = 0; ssh = 0 } }
    $hits[$ip][$Source]++
}

# Security 4625 (logon failure); property 19 = IpAddress. Covers RDP with NLA, SMB, etc.
try {
    Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = $since } -ErrorAction SilentlyContinue |
        ForEach-Object {
            if ($_.Properties.Count -gt 19) { Add-Hit 'sec' ([string]$_.Properties[19].Value) $_.TimeCreated }
        }
}
catch { Write-Log ('security log query failed: {0}' -f $_.Exception.Message) }

# RdpCoreTS 140: failed RDP logon with client address (fills in when 4625 carries no address).
try {
    Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational'; Id = 140; StartTime = $since } -ErrorAction SilentlyContinue |
        ForEach-Object {
            if ($_.Properties.Count -gt 0) { Add-Hit 'rdp' ([string]$_.Properties[0].Value) $_.TimeCreated }
        }
}
catch { }

# OpenSSH. Greedy match anchored at the end of the line, so a crafted user name
# ("x from 1.2.3.4 port 1") cannot get someone else's address banned.
try {
    Get-WinEvent -FilterHashtable @{ LogName = 'OpenSSH/Operational'; StartTime = $since } -ErrorAction SilentlyContinue |
        ForEach-Object {
            $text = (@($_.Properties | ForEach-Object { [string]$_.Value }) -join ' ').Trim()
            if ($text -match '(?:Failed password for|Invalid user) .* from (\S+) port \d+(?: ssh2)?$') {
                Add-Hit 'ssh' $Matches[1] $_.TimeCreated
            }
        }
}
catch { }

# ---- decide -----------------------------------------------------------------
$stateChanged = $false
$fwChanged = $false

foreach ($ip in @($state.Bans.Keys)) {
    if ($state.Bans[$ip] -le $now) {
        $state.Bans.Remove($ip)
        $stateChanged = $true; $fwChanged = $true
        Write-Log "unban $ip (expired)"
    }
}
foreach ($ip in @($state.Pardons.Keys)) {
    if ($state.Pardons[$ip] -lt $now.AddMinutes(-[int]$cfg.WindowMinutes)) {
        $state.Pardons.Remove($ip)
        $stateChanged = $true
    }
}
foreach ($ip in $hits.Keys) {
    if ($state.Bans.ContainsKey($ip)) { continue }
    # 4625 and RdpCoreTS 140 can describe the same attempt, so take the larger of the two.
    $count = [Math]::Max($hits[$ip].sec, $hits[$ip].rdp) + $hits[$ip].ssh
    if ($count -ge [int]$cfg.Threshold) {
        $state.Bans[$ip] = $now.AddHours([double]$cfg.BanHours)
        $stateChanged = $true; $fwChanged = $true
        Write-Log ('ban {0} ({1} failures in {2} min, for {3} h)' -f $ip, $count, $cfg.WindowMinutes, $cfg.BanHours)
    }
}

if ($stateChanged) { Write-State $state }

$expectedRules = [int][Math]::Ceiling($state.Bans.Count / $ChunkSize)
$actualRules = @(Get-NetFirewallRule -Name "$RulePrefix*" -ErrorAction SilentlyContinue).Count
if ($fwChanged -or $expectedRules -ne $actualRules) {
    try { Sync-Firewall $state }
    catch { Write-Log ('firewall sync failed: {0}' -f $_.Exception.Message) }
}
'@

function Install-Guard([int]$Threshold, [int]$WindowMinutes, [int]$BanHours, [string[]]$Whitelist) {
    if (-not (Test-Path $GuardDir)) { New-Item -ItemType Directory -Path $GuardDir -Force | Out-Null }
    Set-Content -Path $GuardScript -Value $GuardSource -Encoding UTF8

    $config = [ordered]@{
        Threshold     = $Threshold
        WindowMinutes = $WindowMinutes
        BanHours      = $BanHours
        Whitelist     = @($Whitelist)
    }
    Set-Content -Path (Join-Path $GuardDir 'config.json') -Value ($config | ConvertTo-Json) -Encoding UTF8

    $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $action = New-ScheduledTaskAction -Execute $psExe `
        -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}"' -f $GuardScript)
    $everyMinute = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1)
    $atStartup = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
        -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
    Register-ScheduledTask -TaskName $GuardTask -Action $action -Trigger @($everyMinute, $atStartup) `
        -Principal $principal -Settings $settings -Force `
        -Description 'Bans source IPs with repeated failed logons (RDP/SSH) via Windows Firewall.' | Out-Null
    Start-ScheduledTask -TaskName $GuardTask
}

function Step-Guard {
    Write-Title '防爆破：关闭账户锁定 + 失败 IP 自动封禁'

    # --- 账户锁定：关闭。公网上保留锁定策略 = 任何人都能靠乱试密码把你的账户锁住 ---
    Invoke-Native 'net.exe' @('accounts', '/lockoutthreshold:0') | Out-Null
    Write-Ok '账户锁定阈值已设为 0：登录失败次数再多也不会锁定账户。'
    Write-Info '取而代之的是下面的"按来源 IP 封禁"：只挡攻击者的 IP，不影响账户本身。'

    # --- 密码策略：关闭锁定后，强密码是第一道防线 ---
    $minLength = Read-Int '密码最小长度（8~14）' 12 8 14
    Invoke-Native 'net.exe' @('accounts', ('/minpwlen:{0}' -f $minLength)) | Out-Null
    try {
        Set-SecPolicyValues ([ordered]@{ PasswordComplexity = 1 })
        Write-Ok ('密码策略：最小长度 {0}，启用复杂度要求（只对之后设置的密码生效）。' -f $minLength)
    }
    catch { Write-Note ('最小长度已设置，但启用复杂度要求失败：{0}' -f $_.Exception.Message) }
    Write-Note '请确认现有账户（尤其是管理员）已经在使用足够强的密码。'

    if (Read-YesNo '关闭密码定期过期？（启用 NLA 后，密码一旦过期将无法通过 RDP 登录，也无法远程改密）' $true) {
        Invoke-Native 'net.exe' @('accounts', '/maxpwage:unlimited') | Out-Null
        Write-Ok '密码最长使用期限：无限制。'
    }

    # --- 审核登录失败（事件 4625），用 GUID 指定子类别，不受显示语言影响 ---
    Invoke-Native 'auditpol.exe' @('/set', '/subcategory:{0CCE9215-69AE-11D9-BED3-505054503030}', '/success:enable', '/failure:enable') | Out-Null
    Write-Ok '已启用登录成功/失败审核。'

    # --- 内置 Administrator 是被爆破最多的用户名 ---
    $mySid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $builtin = Get-LocalUser | Where-Object { $_.SID.Value -like 'S-1-5-21-*-500' }
    if ($builtin -and $builtin.Enabled) {
        if ($builtin.SID.Value -eq $mySid) {
            Write-Note ('你正在使用内置管理员账户 "{0}"，它是被爆破最多的用户名。建议用菜单 5 新建一个管理员，改用新账户后再禁用它。' -f $builtin.Name)
        }
        elseif (Read-YesNo ('内置管理员账户 "{0}" 处于启用状态，是否禁用？' -f $builtin.Name) $true) {
            Disable-LocalUser -SID $builtin.SID
            Write-Ok '已禁用内置管理员账户。'
        }
    }

    # --- IP 封禁 ---
    Write-Host ''
    Write-Host '  IP 自动封禁：同一来源 IP 在时间窗口内登录失败达到阈值，即由防火墙封禁（对 RDP 和 SSH 均生效）。'
    $threshold = Read-Int '  失败次数阈值' 6 2 100
    $window = Read-Int '  统计窗口（分钟）' 30 1 1440
    $banHours = Read-Int '  封禁时长（小时）' 24 1 8760

    $whitelist = @('127.0.0.0/8', '::1', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')
    Write-Host ('  默认白名单（永不封禁）：{0}' -f ($whitelist -join ', '))
    $current = @(Get-CurrentClientIps)
    if ($current.Count -gt 0) {
        Write-Host ('  检测到当前远程连接的来源 IP：{0}' -f ($current -join ', '))
        if (Read-YesNo '  把它加入白名单？（家用宽带 IP 会变化，仅固定 IP 才有意义）' $true) { $whitelist += $current }
    }
    $whitelist += @(Read-AddressList '  追加白名单 IP/CIDR（逗号分隔，回车跳过）')
    $whitelist = @($whitelist | Select-Object -Unique)

    Install-Guard $threshold $window $banHours $whitelist
    Write-Ok ('已安装 IP 封禁守护（计划任务 "{0}"，每分钟扫描一次）。' -f $GuardTask)
    Write-Info ('规则：{0} 分钟内失败 {1} 次 → 封禁 {2} 小时。目录：{3}' -f $window, $threshold, $banHours, $GuardDir)
    Write-Info '查看封禁列表 / 解封：菜单 7。若把自己封了，可从云控制台 (VNC) 登录后解封。'
}

function Step-GuardManage {
    Write-Title '封禁列表 / 解封'
    if (-not (Test-Path $GuardScript)) {
        Write-Note '尚未安装 IP 封禁守护，请先执行菜单 3。'
        return
    }
    & $GuardScript -List
    $ip = (Read-Host '  输入要解封的 IP（回车返回）').Trim()
    if ($ip -ne '') { & $GuardScript -Unban $ip }
}

# ---------------------------------------------------------------------------
# 4) OpenSSH Server
# ---------------------------------------------------------------------------
function Step-Ssh {
    Write-Title 'OpenSSH Server：安装并修改端口'
    $port = Read-Port 'SSH 端口' 10022 @((Get-RdpPort))

    if ($env:SSH_CONNECTION) {
        Write-Note '你当前正通过 SSH 连接：修改端口并重启 sshd 可能中断本次连接。'
        if (-not (Read-YesNo '继续？' $false)) { return }
    }

    $capability = Get-WindowsCapability -Online -Name 'OpenSSH.Server*' | Select-Object -First 1
    if (-not $capability) { throw '未找到 OpenSSH.Server 功能包。' }
    if ($capability.State -ne 'Installed') {
        Write-Info '正在安装 OpenSSH Server（需要联网访问 Windows Update，可能需要几分钟）...'
        try { Add-WindowsCapability -Online -Name $capability.Name | Out-Null }
        catch {
            throw ('安装失败：{0}。若本机无法访问 Windows Update，可改用 github.com/PowerShell/Win32-OpenSSH 的 MSI 安装包，安装后重新执行本步骤。' -f $_.Exception.Message)
        }
        Write-Ok 'OpenSSH Server 安装完成。'
    }
    else { Write-Ok 'OpenSSH Server 已安装。' }

    # 首次启动会生成 sshd_config 和主机密钥
    if (-not (Test-Path $SshdConfig)) {
        Start-Service sshd
        Start-Sleep -Seconds 2
        Stop-Service sshd -Force
    }
    if (-not (Test-Path $SshdConfig)) { throw ('未生成配置文件：{0}' -f $SshdConfig) }

    # --- 可选：管理员公钥 ---
    $passwordAuth = 'yes'
    Write-Host '  可选：为管理员账户添加 SSH 公钥（粘贴 ssh-ed25519 / ssh-rsa ... 整行；回车跳过）。'
    $pubKey = (Read-Host '  公钥').Trim()
    if ($pubKey -ne '') {
        if ($pubKey -match '^(ssh-(rsa|ed25519|dss)|ecdsa-sha2-\S+|sk-\S+)\s+[A-Za-z0-9+/=]+(\s.*)?$') {
            $keyFile = $SshAdminKeys
            $existing = @()
            if (Test-Path $keyFile) { $existing = @(Get-Content $keyFile) }
            if ($existing -notcontains $pubKey) {
                [IO.File]::AppendAllText($keyFile, $pubKey + "`n", (New-Object Text.UTF8Encoding $false))
            }
            # sshd 要求该文件只能由 Administrators 和 SYSTEM 访问
            Invoke-Native 'icacls.exe' @($keyFile, '/inheritance:r', '/grant', ('*{0}:F' -f $SidAdmins), '/grant', '*S-1-5-18:F') | Out-Null
            Write-Ok ('公钥已写入 {0}（对所有管理员账户生效）。' -f $keyFile)
            if (Read-YesNo '  禁用 SSH 密码登录，只允许公钥？（非管理员用户需自行在 ~\.ssh\authorized_keys 放置公钥）' $false) {
                $passwordAuth = 'no'
            }
        }
        else { Write-Note '公钥格式无法识别，已跳过。' }
    }

    # --- 写入 sshd_config：在文件顶部维护一个托管块（必须位于 Match 段之前，且首次出现的值生效）---
    $backup = '{0}.bak-{1}' -f $SshdConfig, (Get-Date -Format 'yyyyMMddHHmmss')
    Copy-Item -Path $SshdConfig -Destination $backup -Force
    $begin = '# >>> ServerSetup managed block >>>'
    $end = '# <<< ServerSetup managed block <<<'
    $block = @(
        $begin
        ('Port {0}' -f $port)
        'PubkeyAuthentication yes'
        ('PasswordAuthentication {0}' -f $passwordAuth)
        'PermitEmptyPasswords no'
        'LoginGraceTime 30'
        $end
        ''
    )
    $rest = New-Object System.Collections.Generic.List[string]
    $inBlock = $false
    foreach ($line in Get-Content $SshdConfig) {
        if ($line -eq $begin) { $inBlock = $true; continue }
        if ($line -eq $end) { $inBlock = $false; continue }
        if ($inBlock) { continue }
        # Port 指令可叠加，其余位置的生效 Port 行必须注释掉
        if ($line -match '^\s*Port\s+\d+') { $rest.Add('#' + $line); continue }
        $rest.Add($line)
    }
    while ($rest.Count -gt 0 -and $rest[0].Trim() -eq '') { $rest.RemoveAt(0) }
    # sshd 不接受带 BOM 的配置文件
    [IO.File]::WriteAllLines($SshdConfig, [string[]]($block + $rest.ToArray()), (New-Object Text.UTF8Encoding $false))

    if (Read-YesNo '  将 SSH 默认 Shell 设为 PowerShell？（否则为 cmd.exe）' $true) {
        Set-Reg 'HKLM:\SOFTWARE\OpenSSH' 'DefaultShell' (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') 'String'
    }

    # --- 防火墙：先放行新端口，再重启服务；失败则回滚配置 ---
    Set-FwAllowRule 'SrvSetup-SSH-TCP' ('OpenSSH Server (TCP {0})' -f $port) 'TCP' $port @()
    try {
        Restart-Service sshd -Force
        (Get-Service sshd).WaitForStatus('Running', [TimeSpan]::FromSeconds(20))
    }
    catch {
        Copy-Item -Path $backup -Destination $SshdConfig -Force
        Restart-Service sshd -Force -ErrorAction SilentlyContinue
        throw ('sshd 使用新配置启动失败，已回滚到 {0}：{1}' -f $backup, $_.Exception.Message)
    }
    Set-Service -Name sshd -StartupType Automatic
    if ($port -ne 22) {
        # 安装包自带的 22 端口规则不再需要
        Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue | Disable-NetFirewallRule
    }

    Write-Ok ('sshd 已运行并设为开机自启，端口 {0}，密码登录：{1}。' -f $port, $passwordAuth)
    Write-Note ('请确认云厂商安全组 / 路由器端口映射已放行 TCP {0}。连接示例：ssh -p {0} 用户名@服务器IP' -f $port)
}

# ---------------------------------------------------------------------------
# 5) 用户
# ---------------------------------------------------------------------------
function Read-NewPassword {
    while ($true) {
        $first = Read-Host '  密码' -AsSecureString
        $second = Read-Host '  再次输入密码' -AsSecureString
        $a = (New-Object Net.NetworkCredential('', $first)).Password
        $b = (New-Object Net.NetworkCredential('', $second)).Password
        if ($a -cne $b) { Write-Note '两次输入不一致，请重新输入。'; continue }
        if ($a.Length -lt 8) { Write-Note '密码太短（至少 8 位，建议 12 位以上并混合大小写/数字/符号）。'; continue }
        return $first
    }
}

function Step-Users {
    Write-Title '新增远程桌面用户'
    Write-Info '新用户会加入 "Remote Desktop Users" 组，密码设为永不过期（NLA 下密码过期将无法远程登录）。'

    while (Read-YesNo '新增一个用户？' $true) {
        $name = (Read-Host '  用户名').Trim()
        if ($name -notmatch '^[^"/\\\[\]:;|=,+*?<>@\s]{1,20}$') {
            Write-Note '用户名不合法：最长 20 个字符，不能包含空格和 " / \ [ ] : ; | = , + * ? < > @'
            continue
        }

        $isNew = -not (Get-LocalUser -Name $name -ErrorAction SilentlyContinue)
        if (-not $isNew) {
            if (-not (Read-YesNo ('  用户 "{0}" 已存在，仅为其授予远程桌面登录权限？' -f $name) $true)) { continue }
        }
        $makeAdmin = Read-YesNo '  授予管理员权限？' $false

        try {
            if ($isNew) {
                $password = Read-NewPassword
                New-LocalUser -Name $name -Password $password -PasswordNeverExpires -AccountNeverExpires | Out-Null
            }
            $groups = @($SidUsers, $SidRdpUsers)
            if ($makeAdmin) { $groups += $SidAdmins }
            foreach ($groupSid in $groups) {
                try { Add-LocalGroupMember -SID $groupSid -Member $name -ErrorAction Stop }
                catch {
                    # 已是成员则忽略
                    if ($_.FullyQualifiedErrorId -notlike 'MemberExists*') { throw }
                }
            }
            $role = if ($makeAdmin) { '管理员' } else { '标准用户' }
            Write-Ok ('用户 "{0}" 已就绪（{1}，可通过远程桌面和 SSH 登录）。' -f $name, $role)
        }
        catch {
            Write-Fail ('处理用户 "{0}" 失败：{1}' -f $name, $_.Exception.Message)
            Write-Info '若提示密码不符合要求：需满足最小长度，并包含大写/小写/数字/符号中的至少三类，且不能包含用户名。'
        }
    }

    Write-Host ''
    Write-Note '多个用户同时在线：'
    Write-Host ('       {0}' -f (Get-MultiSessionSummary))
    Write-Host '       脚本已在配置层面放开（菜单 2：取消连接数上限，每个用户各自一个会话）。'
    Write-Host '       验证方法：用两个不同账户同时连接。若第二个用户登录时提示"要断开另一位用户"，'
    Write-Host '       说明当前系统版本只授权单个交互式会话；本脚本不会修改 termsrv.dll 去改变这一点。'
}

# ---------------------------------------------------------------------------
# 6) 服务器化调优
# ---------------------------------------------------------------------------
function Step-Tweaks {
    Write-Title '服务器化调优：电源 / 防火墙基线 / 更新重启时段'

    # --- 电源：永不睡眠/休眠，否则远程连不上 ---
    if (Read-YesNo '电源：禁用睡眠、休眠和快速启动，使用高性能电源计划？' $true) {
        # 先切换电源计划，再改超时：超时值是写在"当前计划"上的
        Invoke-Native 'powercfg.exe' @('/setactive', 'SCHEME_MIN') -IgnoreExitCode | Out-Null
        foreach ($setting in 'standby-timeout-ac', 'standby-timeout-dc', 'hibernate-timeout-ac', 'hibernate-timeout-dc', 'disk-timeout-ac') {
            Invoke-Native 'powercfg.exe' @('/change', $setting, '0') -IgnoreExitCode | Out-Null
        }
        Invoke-Native 'powercfg.exe' @('/hibernate', 'off') -IgnoreExitCode | Out-Null
        Write-Ok '已禁用睡眠/休眠/快速启动，并切换到高性能电源计划。'
    }

    # --- 防火墙基线 ---
    if (Read-YesNo '防火墙：在所有网络配置文件上启用，并默认拒绝入站？' $true) {
        # 开启前确保正在使用的远程端口已有放行规则，避免把自己挡在外面
        if ((Get-ItemProperty $TsKey).fDenyTSConnections -eq 0) {
            $rdpPort = Get-RdpPort
            if (-not (Get-NetFirewallRule -Name 'SrvSetup-RDP-TCP' -ErrorAction SilentlyContinue)) {
                Set-FwAllowRule 'SrvSetup-RDP-TCP' ('Remote Desktop (TCP {0})' -f $rdpPort) 'TCP' $rdpPort @()
                Set-FwAllowRule 'SrvSetup-RDP-UDP' ('Remote Desktop (UDP {0})' -f $rdpPort) 'UDP' $rdpPort @()
            }
        }
        if ((Test-SshInstalled) -and -not (Get-NetFirewallRule -Name 'SrvSetup-SSH-TCP' -ErrorAction SilentlyContinue)) {
            $sshPort = Get-SshPort
            Set-FwAllowRule 'SrvSetup-SSH-TCP' ('OpenSSH Server (TCP {0})' -f $sshPort) 'TCP' $sshPort @()
        }
        Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow
        Write-Ok '防火墙已在 域/专用/公用 配置文件上启用，默认拒绝入站。'
    }

    if (Read-YesNo '防火墙：关闭"文件和打印机共享 (SMB 445)"与"网络发现"的入站规则？（公网强烈建议）' $true) {
        foreach ($group in $FwFileSharing, $FwNetDiscovery) {
            Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue |
                Where-Object { $_.Direction -eq 'Inbound' } | Disable-NetFirewallRule
        }
        Write-Ok '已关闭文件共享与网络发现的入站规则。'
    }

    if (Read-YesNo '防火墙：允许被 ping (ICMPv4 Echo)？便于监控和排障' $true) {
        Get-NetFirewallRule -Name 'SrvSetup-ICMPv4-Echo' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
        New-NetFirewallRule -Name 'SrvSetup-ICMPv4-Echo' -DisplayName 'ICMPv4 Echo Request' -Group $FwGroup `
            -Direction Inbound -Action Allow -Profile Any -Protocol ICMPv4 -IcmpType 8 | Out-Null
        Write-Ok '已允许 ICMPv4 Echo。'
    }

    # --- Windows 更新：保持自动安装补丁，但把自动重启限制在凌晨 ---
    if (Read-YesNo 'Windows 更新：设置使用时段 08:00~次日 02:00（更新只会在 02:00~08:00 自动重启）？' $true) {
        Set-Reg $WuPolicyKey 'SetActiveHours' 1
        Set-Reg $WuPolicyKey 'ActiveHoursStart' 8
        Set-Reg $WuPolicyKey 'ActiveHoursEnd' 2
        Write-Ok '已设置使用时段，补丁仍会自动安装。'
    }
}

# ---------------------------------------------------------------------------
# 状态
# ---------------------------------------------------------------------------
function Show-Status {
    Write-Title '当前状态'
    $row = '  {0,-26}{1}'

    $rdpEnabled = ((Get-ItemProperty $TsKey).fDenyTSConnections -eq 0)
    $rdpPort = Get-RdpPort
    $rdp = Get-ItemProperty $RdpKey
    Write-Host ($row -f '远程桌面', $(if ($rdpEnabled) { '已启用' } else { '未启用' }))
    Write-Host ($row -f 'RDP 端口（配置）', $rdpPort)
    Write-Host ($row -f 'RDP 端口监听中', $(if (Test-Listening $rdpPort) { '是' } else { '否（服务未重启或未启用）' }))
    Write-Host ($row -f '网络级别身份验证 NLA', $(if ($rdp.UserAuthentication -eq 1) { '强制' } else { '未强制' }))

    try {
        $policy = Get-SecPolicy
        $lockout = if ($policy['LockoutBadCount'] -eq '0') { '已关闭（不会锁定）' } else { '{0} 次失败后锁定' -f $policy['LockoutBadCount'] }
        Write-Host ($row -f '账户锁定', $lockout)
        Write-Host ($row -f '密码最小长度', $policy['MinimumPasswordLength'])
        Write-Host ($row -f '密码复杂度要求', $(if ($policy['PasswordComplexity'] -eq '1') { '启用' } else { '未启用' }))
    }
    catch { Write-Host ($row -f '安全策略', '读取失败') }

    $task = Get-ScheduledTask -TaskName $GuardTask -ErrorAction SilentlyContinue
    if ($task) {
        $banCount = 0
        foreach ($rule in @(Get-NetFirewallRule -Name 'ServerGuard-Block-*' -ErrorAction SilentlyContinue)) {
            $banCount += @(($rule | Get-NetFirewallAddressFilter).RemoteAddress).Count
        }
        Write-Host ($row -f 'IP 封禁守护', ('已安装（任务状态 {0}），当前封禁 {1} 个 IP' -f $task.State, $banCount))
    }
    else { Write-Host ($row -f 'IP 封禁守护', '未安装') }

    $sshd = Get-Service -Name sshd -ErrorAction SilentlyContinue
    if ($sshd) { Write-Host ($row -f 'OpenSSH Server', ('{0}，端口 {1}，启动类型 {2}' -f $sshd.Status, (Get-SshPort), $sshd.StartType)) }
    else { Write-Host ($row -f 'OpenSSH Server', '未安装') }

    try {
        $uiLanguage = if (Get-Command Get-SystemPreferredUILanguage -ErrorAction SilentlyContinue) { Get-SystemPreferredUILanguage } else { (Get-UICulture).Name }
        Write-Host ($row -f '系统显示语言', $uiLanguage)
        Write-Host ($row -f '系统区域', (Get-WinSystemLocale).Name)
    }
    catch { }

    try {
        $members = @(Get-LocalGroupMember -SID $SidRdpUsers | ForEach-Object { $_.Name })
        Write-Host ($row -f 'Remote Desktop Users', $(if ($members.Count) { $members -join ', ' } else { '（空，仅管理员可登录）' }))
    }
    catch { }

    Write-Host ($row -f '多用户会话', (Get-MultiSessionSummary))

    $firewall = @(Get-NetFirewallProfile | ForEach-Object { '{0}={1}' -f $_.Name, $(if ($_.Enabled) { '开' } else { '关' }) })
    Write-Host ($row -f '防火墙', ($firewall -join '  '))
}

# ---------------------------------------------------------------------------
# 原始配置快照与逐条撤回
# ---------------------------------------------------------------------------
# 首次运行时，把本脚本可能改动的每一项的当前值记录到 baseline.json（之后不再覆盖）。
# 菜单 R 把"当前值"与"原始值"逐项比对，列出有差异的项目，可逐条恢复。
#
# 每个可撤回项是一个对象：
#   Id / Name   标识与显示名
#   Get         { param($src) }                      读取当前值，返回有序字典（可序列化为 JSON）
#   Set         { param($original, $src) }           恢复为原始值；返回 $false 表示未执行
#   Expand      { param($original, $current, $src) } 可选：展开为多条撤回条目（例如每个新增用户一条）
#   Show        { param($value, $src) }              可选：把值格式化成一行文字

# 排序必须与显示语言无关，否则切换语言后同一份数据的序列化结果会不同
function Get-OrdinalSorted($Items) {
    $list = [string[]]@($Items | Where-Object { $null -ne $_ })
    [Array]::Sort($list, [StringComparer]::Ordinal)
    return $list
}

function ConvertTo-Snapshot($Value) {
    return ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $Value -Depth 8 -Compress)
}

function ConvertTo-CompactJson($Value) {
    return ConvertTo-Json -InputObject $Value -Depth 8 -Compress
}

function Format-UndoValue($Value) {
    if ($null -eq $Value) { return '（无）' }
    $parts = foreach ($p in $Value.PSObject.Properties) {
        $v = $p.Value
        $text = if ($null -eq $v) { '未设置' } elseif ($v -is [array]) { '[' + ($v -join ', ') + ']' } else { [string]$v }
        '{0}={1}' -f $p.Name, $text
    }
    $line = @($parts) -join '，'
    if ($line.Length -gt 110) { $line = $line.Substring(0, 107) + '...' }
    return $line
}

function Get-AccountName([string]$Sid) {
    try { return (New-Object Security.Principal.SecurityIdentifier $Sid).Translate([Security.Principal.NTAccount]).Value }
    catch { return $Sid }
}

# --- 各类设置的读取 / 恢复 -----------------------------------------------------
$RegGet = {
    param($src)
    $value = [ordered]@{}
    foreach ($spec in $src.Specs) { $value[$spec.Name] = Get-RegValue $spec.Path $spec.Name }
    $value
}
$RegSet = {
    param($original, $src)
    foreach ($spec in $src.Specs) {
        $value = $original.($spec.Name)
        if ($null -eq $value) { Remove-ItemProperty -Path $spec.Path -Name $spec.Name -ErrorAction SilentlyContinue }
        else { Set-Reg $spec.Path $spec.Name $value $spec.Type }
    }
}

$SecGet = {
    param($src)
    $policy = Get-SecPolicy
    $value = [ordered]@{}
    foreach ($key in $src.PolicyKeys) { $value[$key] = $policy[$key] }
    $value
}
$SecSet = {
    param($original, $src)
    $values = [ordered]@{}
    foreach ($key in $src.PolicyKeys) {
        $x = $original.$key
        if ($null -ne $x -and [string]$x -ne '') { $values[$key] = [string]$x }
    }
    # 阈值为 0（不锁定）时，另外两项没有意义，也不能写入
    if ($values.Contains('LockoutBadCount') -and $values['LockoutBadCount'] -eq '0') {
        $values.Remove('ResetLockoutCount')
        $values.Remove('LockoutDuration')
    }
    if ($values.Count -gt 0) { Set-SecPolicyValues $values }
}

# 内置防火墙规则的启用状态（按规则组或规则名）
$FwStateGet = {
    param($src)
    $rules = if ($src.Group) { @(Get-NetFirewallRule -Group $src.Group -ErrorAction SilentlyContinue) }
    else { @(Get-NetFirewallRule -Name $src.RuleName -ErrorAction SilentlyContinue) }
    $byName = @{}
    foreach ($rule in $rules) { $byName[$rule.Name] = [string]$rule.Enabled }
    $value = [ordered]@{}
    foreach ($name in @(Get-OrdinalSorted $byName.Keys)) { $value[$name] = $byName[$name] }
    $value
}
$FwStateSet = {
    param($original, $src)
    foreach ($p in $original.PSObject.Properties) {
        Set-NetFirewallRule -Name $p.Name -Enabled $p.Value -ErrorAction SilentlyContinue
    }
}
$FwStateShow = {
    param($value, $src)
    $all = @($value.PSObject.Properties)
    '{0} 条规则，其中 {1} 条启用' -f $all.Count, @($all | Where-Object { $_.Value -eq 'True' }).Count
}

function Get-TextFile([string]$Path) {
    if (Test-Path -LiteralPath $Path) { return [IO.File]::ReadAllText($Path) }
    return $null
}

function Get-LogonAuditSetting {
    # auditpol /backup 的最后一列是数值（0 不审核 / 1 成功 / 2 失败 / 3 成功和失败），不受显示语言影响
    $tmp = New-TempFile 'csv'
    try {
        Invoke-Native 'auditpol.exe' @('/backup', ('/file:{0}' -f $tmp)) | Out-Null
        $line = Get-Content $tmp | Where-Object { $_.IndexOf($LogonAuditGuid, [StringComparison]::OrdinalIgnoreCase) -ge 0 } | Select-Object -First 1
        if ($line) { return [int]($line.Split(',')[-1]) }
        return 0
    }
    finally { Remove-Item $tmp -Force -ErrorAction SilentlyContinue }
}

function Get-UserUiLanguage {
    $desktop = Get-ItemProperty -Path 'HKCU:\Control Panel\Desktop' -ErrorAction SilentlyContinue
    foreach ($name in 'PreferredUILanguagesPending', 'PreferredUILanguages') {
        $first = @($desktop.$name) | Where-Object { $_ } | Select-Object -First 1
        if ($first) { return [string]$first }
    }
    return (Get-UICulture).Name
}

function Test-LanguagePackInstalled([string]$Language) {
    try {
        $entry = Get-InstalledLanguage | Where-Object { $_.LanguageId -eq $Language }
        return [bool]($entry -and ([string]$entry.LanguagePacks) -match 'LpCab|LXP')
    }
    catch { return $false }
}

$PowerTimeouts = @(
    @{ Id = 'Standby'; Sub = 'SUB_SLEEP'; Setting = 'STANDBYIDLE' }
    @{ Id = 'Hibernate'; Sub = 'SUB_SLEEP'; Setting = 'HIBERNATEIDLE' }
    @{ Id = 'Disk'; Sub = 'SUB_DISK'; Setting = 'DISKIDLE' }
)

function Get-PowerState {
    $state = [ordered]@{ Scheme = $null }
    $out = Invoke-Native 'powercfg.exe' @('/getactivescheme') -IgnoreExitCode
    if ($out -match '[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}') { $state.Scheme = $Matches[0].ToLower() }
    foreach ($t in $PowerTimeouts) {
        # 输出末尾两个十六进制数依次是 交流 / 电池 的当前值（秒）
        $query = Invoke-Native 'powercfg.exe' @('/query', 'SCHEME_CURRENT', $t.Sub, $t.Setting) -IgnoreExitCode
        $numbers = @([regex]::Matches($query, '0x([0-9a-fA-F]{8})') | ForEach-Object { [Convert]::ToInt64($_.Groups[1].Value, 16) })
        $state[$t.Id + 'AC'] = $null
        $state[$t.Id + 'DC'] = $null
        if ($numbers.Count -ge 2) {
            $state[$t.Id + 'AC'] = $numbers[$numbers.Count - 2]
            $state[$t.Id + 'DC'] = $numbers[$numbers.Count - 1]
        }
    }
    $state.HibernateEnabled = ((Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Power' 'HibernateEnabled') -ne 0)
    return $state
}

function Restore-PowerState($Original) {
    if ($Original.Scheme) {
        foreach ($t in $PowerTimeouts) {
            $ac = $Original.($t.Id + 'AC')
            $dc = $Original.($t.Id + 'DC')
            if ($null -ne $ac) { Invoke-Native 'powercfg.exe' @('/setacvalueindex', $Original.Scheme, $t.Sub, $t.Setting, [string]$ac) -IgnoreExitCode | Out-Null }
            if ($null -ne $dc) { Invoke-Native 'powercfg.exe' @('/setdcvalueindex', $Original.Scheme, $t.Sub, $t.Setting, [string]$dc) -IgnoreExitCode | Out-Null }
        }
        Invoke-Native 'powercfg.exe' @('/setactive', $Original.Scheme) | Out-Null
    }
    $hibernate = if ($Original.HibernateEnabled) { 'on' } else { 'off' }
    Invoke-Native 'powercfg.exe' @('/hibernate', $hibernate) -IgnoreExitCode | Out-Null
}

function Get-GroupMemberSids([string]$GroupSid) {
    try {
        $sids = @(Get-LocalGroupMember -SID $GroupSid -ErrorAction Stop | ForEach-Object { $_.SID.Value })
        return [pscustomobject]@{ Ok = $true; Sids = @(Get-OrdinalSorted $sids) }
    }
    catch { return [pscustomobject]@{ Ok = $false; Sids = @() } }
}

function Uninstall-Guard {
    Unregister-ScheduledTask -TaskName $GuardTask -Confirm:$false -ErrorAction SilentlyContinue
    Get-NetFirewallRule -Name 'ServerGuard-Block-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    if (Test-Path $GuardDir) { Remove-Item -Path $GuardDir -Recurse -Force }
    Write-Info '已删除计划任务、全部封禁规则和守护目录。'
}

function Uninstall-Ssh {
    if ($env:SSH_CONNECTION -and -not (Read-YesNo '  你当前正通过 SSH 连接，卸载后连接会中断。继续？' $false)) { return $false }
    $capability = Get-WindowsCapability -Online -Name 'OpenSSH.Server*' | Select-Object -First 1
    if (-not $capability -or $capability.State -ne 'Installed') {
        throw 'OpenSSH Server 不是通过 Windows 可选功能安装的，请手动卸载。'
    }
    Stop-Service sshd -Force -ErrorAction SilentlyContinue
    Write-Info '正在卸载 OpenSSH Server...'
    Remove-WindowsCapability -Online -Name $capability.Name | Out-Null
    Get-NetFirewallRule -Name 'SrvSetup-SSH-TCP' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    Write-Info ('配置文件和主机密钥保留在 {0}，可手动删除。' -f (Split-Path $SshdConfig))
}

# --- 其他用户的语言设置：修改前按用户备份注册表子树，撤回时原样写回 -------------
function Invoke-WithProfileHive([string]$Sid, [string]$ProfilePath, [scriptblock]$Body) {
    $root = 'HKU\{0}' -f $Sid
    $loadedHere = $false
    if (-not (Test-Path ('Registry::HKEY_USERS\{0}' -f $Sid))) {
        # 用户未登录：临时挂载其 NTUSER.DAT
        $hive = Join-Path $ProfilePath 'NTUSER.DAT'
        if (-not (Test-Path -LiteralPath $hive)) { throw '找不到该用户的 NTUSER.DAT。' }
        $root = 'HKU\SrvSetupTmp'
        Invoke-Native 'reg.exe' @('load', $root, $hive) | Out-Null
        $loadedHere = $true
    }
    try { & $Body $root }
    finally {
        if ($loadedHere) {
            [gc]::Collect()
            [gc]::WaitForPendingFinalizers()
            Invoke-Native 'reg.exe' @('unload', $root) -IgnoreExitCode | Out-Null
        }
    }
}

$ProfileLanguageKeys = @(
    @{ File = 'International.hiv'; SubKey = 'Control Panel\International' }
    @{ File = 'Preload.hiv'; SubKey = 'Keyboard Layout\Preload' }
)

function Backup-ProfileLanguage([string]$Sid, [string]$AccountName, [string]$Root) {
    $dir = Join-Path $ProfileBackupDir $Sid
    $metaFile = Join-Path $dir 'meta.json'
    if (Test-Path $metaFile) { return }          # 只保留第一次修改前的状态
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    foreach ($key in $ProfileLanguageKeys) {
        Invoke-Native 'reg.exe' @('save', ('{0}\{1}' -f $Root, $key.SubKey), (Join-Path $dir $key.File), '/y') -IgnoreExitCode | Out-Null
    }
    $preferred = Get-RegValue ('Registry::HKEY_USERS\{0}\Control Panel\Desktop' -f $Root.Substring(4)) 'PreferredUILanguages'
    $meta = [ordered]@{ Sid = $Sid; Account = $AccountName; HasPreferred = ($null -ne $preferred); Preferred = @($preferred | Where-Object { $_ }) }
    Set-Content -Path $metaFile -Value (ConvertTo-Json -InputObject $meta) -Encoding UTF8
}

function Restore-ProfileLanguage([string]$Sid) {
    $dir = Join-Path $ProfileBackupDir $Sid
    $meta = Get-Content (Join-Path $dir 'meta.json') -Raw | ConvertFrom-Json
    $userProfile = Get-CimInstance Win32_UserProfile | Where-Object { $_.SID -eq $Sid }
    if (-not $userProfile) {
        Remove-Item -Path $dir -Recurse -Force
        Write-Note '该用户的配置文件已不存在，备份已清理。'
        return $false
    }
    Invoke-WithProfileHive $Sid $userProfile.LocalPath {
        param($root)
        foreach ($key in $ProfileLanguageKeys) {
            $file = Join-Path $dir $key.File
            if (-not (Test-Path $file)) { continue }
            $target = '{0}\{1}' -f $root, $key.SubKey
            Invoke-Native 'reg.exe' @('load', 'HKLM\SrvSetupBak', $file) | Out-Null
            try {
                Invoke-Native 'reg.exe' @('delete', $target, '/f') -IgnoreExitCode | Out-Null
                Invoke-Native 'reg.exe' @('copy', 'HKLM\SrvSetupBak', $target, '/s', '/f') | Out-Null
            }
            finally { Invoke-Native 'reg.exe' @('unload', 'HKLM\SrvSetupBak') -IgnoreExitCode | Out-Null }
        }
        $desktop = '{0}\Control Panel\Desktop' -f $root
        if ($meta.HasPreferred -and @($meta.Preferred).Count -gt 0) {
            Invoke-Native 'reg.exe' @('add', $desktop, '/v', 'PreferredUILanguages', '/t', 'REG_MULTI_SZ', '/d', (@($meta.Preferred) -join '\0'), '/f') | Out-Null
        }
        else {
            Invoke-Native 'reg.exe' @('delete', $desktop, '/v', 'PreferredUILanguages', '/f') -IgnoreExitCode | Out-Null
        }
    }
    Remove-Item -Path $dir -Recurse -Force
}

# --- 可撤回项清单（顺序即菜单 R 中的显示顺序）-----------------------------------
$UndoItems = @(
    # ---- 远程桌面 ----
    [pscustomobject]@{
        Id = 'rdp.enabled'; Name = '远程桌面开关 (fDenyTSConnections：0=启用 1=禁用)'
        Specs = @(@{ Path = $TsKey; Name = 'fDenyTSConnections'; Type = 'DWord' })
        Get = $RegGet
        Set = {
            param($original, $src)
            if ($original.fDenyTSConnections -ne 0 -and (Test-InRdpSession)) {
                if (-not (Read-YesNo '  原始状态是"禁用远程桌面"，恢复后当前 RDP 连接将无法重连。继续？' $false)) { return $false }
            }
            & $RegSet $original $src
        }
    }
    [pscustomobject]@{
        Id = 'rdp.port'; Name = 'RDP 端口'
        Get = { param($src) [ordered]@{ PortNumber = Get-RdpPort } }
        Set = {
            param($original, $src)
            $oldPort = Get-RdpPort
            $port = [int]$original.PortNumber
            Set-RdpPort $port @()
            Write-Note ('请确认云安全组 / 端口映射已放行 TCP+UDP {0}。' -f $port)
            Request-RdpRestart $oldPort $port
        }
    }
    [pscustomobject]@{
        Id = 'rdp.nla'; Name = 'RDP 安全层 (NLA / TLS / 加密级别)'
        Specs = @(
            @{ Path = $RdpKey; Name = 'UserAuthentication'; Type = 'DWord' }
            @{ Path = $RdpKey; Name = 'SecurityLayer'; Type = 'DWord' }
            @{ Path = $RdpKey; Name = 'MinEncryptionLevel'; Type = 'DWord' }
        )
        Get = $RegGet; Set = $RegSet
    }
    [pscustomobject]@{
        Id = 'rdp.session'; Name = 'RDP 会话策略 (单会话 / 保活 / 连接数上限 / 断开后注销)'
        Specs = @(
            @{ Path = $TsKey; Name = 'fSingleSessionPerUser'; Type = 'DWord' }
            @{ Path = $TsPolicyKey; Name = 'KeepAliveEnable'; Type = 'DWord' }
            @{ Path = $TsPolicyKey; Name = 'KeepAliveInterval'; Type = 'DWord' }
            @{ Path = $TsPolicyKey; Name = 'MaxInstanceCount'; Type = 'DWord' }
            @{ Path = $TsPolicyKey; Name = 'MaxDisconnectionTime'; Type = 'DWord' }
        )
        Get = $RegGet; Set = $RegSet
    }
    [pscustomobject]@{
        Id = 'fw.builtin.rdp'; Name = '防火墙：内置"远程桌面"规则组的启用状态'
        Group = $FwRdpBuiltin; RuleName = $null
        Get = $FwStateGet; Set = $FwStateSet; Show = $FwStateShow
    }

    # ---- 账户与防爆破 ----
    [pscustomobject]@{
        Id = 'sec.lockout'; Name = '账户锁定策略 (阈值 / 计数重置分钟 / 锁定分钟)'
        PolicyKeys = @('LockoutBadCount', 'ResetLockoutCount', 'LockoutDuration')
        Get = $SecGet; Set = $SecSet
    }
    [pscustomobject]@{
        Id = 'sec.password'; Name = '密码策略 (最小长度 / 复杂度)'
        PolicyKeys = @('MinimumPasswordLength', 'PasswordComplexity')
        Get = $SecGet; Set = $SecSet
    }
    [pscustomobject]@{
        Id = 'sec.maxage'; Name = '密码最长使用期限 (天，-1 = 永不过期)'
        PolicyKeys = @('MaximumPasswordAge')
        Get = $SecGet; Set = $SecSet
    }
    [pscustomobject]@{
        Id = 'sec.audit'; Name = '登录审核策略'
        Get = { param($src) [ordered]@{ Logon = Get-LogonAuditSetting } }
        Set = {
            param($original, $src)
            $n = [int]$original.Logon
            $success = if ($n -band 1) { 'enable' } else { 'disable' }
            $failure = if ($n -band 2) { 'enable' } else { 'disable' }
            Invoke-Native 'auditpol.exe' @('/set', ('/subcategory:{0}' -f $LogonAuditGuid), ('/success:{0}' -f $success), ('/failure:{0}' -f $failure)) | Out-Null
            if (-not ($n -band 2) -and (Test-Path $GuardScript)) {
                Write-Note 'IP 封禁守护依赖登录失败审核，关闭后它将检测不到 RDP 登录失败。'
            }
        }
        Show = { param($value, $src) @('不审核', '仅成功', '仅失败', '成功和失败')[([int]$value.Logon) -band 3] }
    }
    [pscustomobject]@{
        Id = 'sec.builtinadmin'; Name = '内置 Administrator 账户的启用状态'
        Get = {
            param($src)
            $account = Get-LocalUser | Where-Object { $_.SID.Value -like 'S-1-5-21-*-500' } | Select-Object -First 1
            [ordered]@{ Enabled = [bool]($account -and $account.Enabled) }
        }
        Set = {
            param($original, $src)
            $account = Get-LocalUser | Where-Object { $_.SID.Value -like 'S-1-5-21-*-500' } | Select-Object -First 1
            if (-not $account) { return $false }
            if ($original.Enabled) { Enable-LocalUser -SID $account.SID } else { Disable-LocalUser -SID $account.SID }
        }
        Show = { param($value, $src) if ($value.Enabled) { '启用' } else { '禁用' } }
    }
    [pscustomobject]@{
        Id = 'guard.installed'; Name = 'IP 封禁守护 (计划任务 + 封禁规则)'
        Get = { param($src) [ordered]@{ Installed = [bool]((Get-ScheduledTask -TaskName $GuardTask -ErrorAction SilentlyContinue) -or (Test-Path $GuardScript)) } }
        Set = {
            param($original, $src)
            if ($original.Installed) { Write-Note '首次运行时守护已存在，不做处理。'; return $false }
            Uninstall-Guard
        }
        Show = { param($value, $src) if ($value.Installed) { '已安装' } else { '未安装' } }
    }

    # ---- OpenSSH ----
    [pscustomobject]@{
        Id = 'ssh.installed'; Name = 'OpenSSH Server 安装状态与服务启动方式'
        Get = {
            param($src)
            $service = Get-Service -Name sshd -ErrorAction SilentlyContinue
            $startType = if ($service) { [string]$service.StartType } else { $null }
            [ordered]@{ Installed = [bool]$service; StartType = $startType; Running = [bool]($service -and $service.Status -eq 'Running') }
        }
        Set = {
            param($original, $src)
            if (-not $original.Installed) { return (Uninstall-Ssh) }
            if (-not (Test-SshInstalled)) { Write-Note '首次运行时已安装 OpenSSH Server，现在已不存在，请用菜单 4 重新安装。'; return $false }
            Set-Service -Name sshd -StartupType $original.StartType
            if ($original.Running) { Start-Service sshd } else { Stop-Service sshd -Force }
        }
    }
    [pscustomobject]@{
        Id = 'ssh.config'; Name = 'sshd_config (端口、密码登录等)'
        Get = { param($src) [ordered]@{ Content = Get-TextFile $SshdConfig } }
        Set = {
            param($original, $src)
            if ($null -eq $original.Content) {
                Write-Note '首次运行时还没有 sshd_config（OpenSSH 尚未安装），请改为撤回"OpenSSH Server 安装状态"。'
                return $false
            }
            [IO.File]::WriteAllText($SshdConfig, [string]$original.Content, (New-Object Text.UTF8Encoding $false))
            $port = Get-SshPort
            if (Get-NetFirewallRule -Name 'SrvSetup-SSH-TCP' -ErrorAction SilentlyContinue) {
                Set-FwAllowRule 'SrvSetup-SSH-TCP' ('OpenSSH Server (TCP {0})' -f $port) 'TCP' $port @()
            }
            $service = Get-Service -Name sshd -ErrorAction SilentlyContinue
            if ($service -and $service.Status -eq 'Running') { Restart-Service sshd -Force }
            Write-Info ('sshd 现在使用端口 {0}。' -f $port)
        }
        Show = {
            param($value, $src)
            if ($null -eq $value.Content) { return '（文件不存在）' }
            $port = '22'
            $password = 'yes'
            if ($value.Content -match '(?m)^\s*Port\s+(\d+)') { $port = $Matches[1] }
            if ($value.Content -match '(?m)^\s*PasswordAuthentication\s+(\w+)') { $password = $Matches[1] }
            'Port={0}，PasswordAuthentication={1}' -f $port, $password
        }
    }
    [pscustomobject]@{
        Id = 'ssh.adminkeys'; Name = '管理员 SSH 公钥文件 (administrators_authorized_keys)'
        Get = { param($src) [ordered]@{ Content = Get-TextFile $SshAdminKeys } }
        Set = {
            param($original, $src)
            if ($null -eq $original.Content) { Remove-Item -Path $SshAdminKeys -Force -ErrorAction SilentlyContinue; return }
            [IO.File]::WriteAllText($SshAdminKeys, [string]$original.Content, (New-Object Text.UTF8Encoding $false))
            Invoke-Native 'icacls.exe' @($SshAdminKeys, '/inheritance:r', '/grant', ('*{0}:F' -f $SidAdmins), '/grant', '*S-1-5-18:F') | Out-Null
        }
        Show = {
            param($value, $src)
            if ($null -eq $value.Content) { return '（文件不存在）' }
            '{0} 个公钥' -f @($value.Content -split "`n" | Where-Object { $_.Trim() -and $_ -notmatch '^\s*#' }).Count
        }
    }
    [pscustomobject]@{
        Id = 'ssh.shell'; Name = 'SSH 默认 Shell'
        Specs = @(@{ Path = 'HKLM:\SOFTWARE\OpenSSH'; Name = 'DefaultShell'; Type = 'String' })
        Get = $RegGet; Set = $RegSet
    }
    [pscustomobject]@{
        Id = 'fw.builtin.ssh'; Name = '防火墙：OpenSSH 自带的 22 端口规则的启用状态'
        Group = $null; RuleName = 'OpenSSH-Server-In-TCP'
        Get = $FwStateGet; Set = $FwStateSet; Show = $FwStateShow
    }

    # ---- 用户 ----
    [pscustomobject]@{
        Id = 'users'; Name = '本地用户'
        Get = { param($src) [ordered]@{ Sids = @(Get-OrdinalSorted (Get-LocalUser | ForEach-Object { $_.SID.Value })) } }
        Expand = {
            param($original, $current, $src)
            $known = @($original.Sids)
            $mySid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
            foreach ($user in Get-LocalUser) {
                $sid = $user.SID.Value
                if ($known -contains $sid -or $sid -eq $mySid) { continue }
                [pscustomobject]@{
                    Title = '用户 "{0}"（首次运行后新增）' -f $user.Name
                    From = '存在'; To = '不存在（删除该用户）'
                    Note = '只删除账户，C:\Users 下的个人文件夹需手动清理'
                    Arg = $sid
                    Run = {
                        param($arg)
                        if (-not (Read-YesNo '  确认删除该用户？' $false)) { return $false }
                        Remove-LocalUser -SID $arg
                    }
                }
            }
        }
    }
    [pscustomobject]@{
        Id = 'groups'; Name = '本地组成员'
        Get = {
            param($src)
            $value = [ordered]@{}
            foreach ($group in $SidAdmins, $SidUsers, $SidRdpUsers) {
                $members = Get-GroupMemberSids $group
                if ($members.Ok) { $value[$group] = $members.Sids } else { $value[$group] = $null }
            }
            $value
        }
        Expand = {
            param($original, $current, $src)
            $mySid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
            $knownUsers = @($script:Baseline.Items['users'].Sids)
            foreach ($group in $SidAdmins, $SidUsers, $SidRdpUsers) {
                $before = $original.$group
                $now = $current.$group
                # 任一侧读取失败（为 null）时不做比较，避免把原有成员误判为新增
                if ($null -eq $before -or $null -eq $now) { continue }
                foreach ($member in @($now)) {
                    if (@($before) -contains $member -or $member -eq $mySid) { continue }
                    # 首次运行后新建的用户由"删除用户"条目处理
                    if ($member -like 'S-1-5-21-*' -and $knownUsers -notcontains $member) { continue }
                    [pscustomobject]@{
                        Title = '组成员："{0}" 在 "{1}" 组中' -f (Get-AccountName $member), (Get-AccountName $group)
                        From = '是成员'; To = '不是成员（移出该组）'
                        Arg = [pscustomobject]@{ Group = $group; Member = $member }
                        Run = { param($arg) Remove-LocalGroupMember -SID $arg.Group -Member $arg.Member }
                    }
                }
            }
        }
    }

    # ---- 调优 ----
    [pscustomobject]@{
        Id = 'power'; Name = '电源 (电源计划 / 睡眠 / 休眠 / 硬盘超时，单位秒)'
        Get = { param($src) Get-PowerState }
        Set = { param($original, $src) Restore-PowerState $original }
    }
    [pscustomobject]@{
        Id = 'fw.profiles'; Name = '防火墙：各配置文件的开关与默认动作'
        Get = {
            param($src)
            $value = [ordered]@{}
            foreach ($name in 'Domain', 'Private', 'Public') {
                $p = Get-NetFirewallProfile -Name $name
                $value[$name] = [ordered]@{
                    Enabled = [string]$p.Enabled; Inbound = [string]$p.DefaultInboundAction; Outbound = [string]$p.DefaultOutboundAction
                }
            }
            $value
        }
        Set = {
            param($original, $src)
            foreach ($p in $original.PSObject.Properties) {
                Set-NetFirewallProfile -Name $p.Name -Enabled $p.Value.Enabled `
                    -DefaultInboundAction $p.Value.Inbound -DefaultOutboundAction $p.Value.Outbound
            }
        }
        Show = {
            param($value, $src)
            @($value.PSObject.Properties | ForEach-Object {
                    '{0}:{1} 入站={2}' -f $_.Name, $(if ($_.Value.Enabled -eq 'True') { '开' } else { '关' }), $_.Value.Inbound
                }) -join '，'
        }
    }
    [pscustomobject]@{
        Id = 'fw.builtin.share'; Name = '防火墙：内置"文件和打印机共享"规则组的启用状态'
        Group = $FwFileSharing; RuleName = $null
        Get = $FwStateGet; Set = $FwStateSet; Show = $FwStateShow
    }
    [pscustomobject]@{
        Id = 'fw.builtin.discovery'; Name = '防火墙：内置"网络发现"规则组的启用状态'
        Group = $FwNetDiscovery; RuleName = $null
        Get = $FwStateGet; Set = $FwStateSet; Show = $FwStateShow
    }
    [pscustomobject]@{
        Id = 'wu.activehours'; Name = 'Windows 更新使用时段策略'
        Specs = @(
            @{ Path = $WuPolicyKey; Name = 'SetActiveHours'; Type = 'DWord' }
            @{ Path = $WuPolicyKey; Name = 'ActiveHoursStart'; Type = 'DWord' }
            @{ Path = $WuPolicyKey; Name = 'ActiveHoursEnd'; Type = 'DWord' }
        )
        Get = $RegGet; Set = $RegSet
    }
    [pscustomobject]@{
        Id = 'fw.rules'; Name = '本脚本创建的防火墙规则'
        Get = { param($src) [ordered]@{ Names = @(Get-OrdinalSorted (Get-NetFirewallRule -Name 'SrvSetup-*' -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })) } }
        Expand = {
            param($original, $current, $src)
            $known = @($original.Names)
            foreach ($rule in @(Get-NetFirewallRule -Name 'SrvSetup-*' -ErrorAction SilentlyContinue)) {
                if ($known -contains $rule.Name) { continue }
                $entry = [pscustomobject]@{
                    Title = '防火墙规则 "{0}"' -f $rule.DisplayName
                    From = '存在'; To = '不存在（删除该规则）'; Note = $null
                    Arg = $rule.Name
                    Run = {
                        param($arg)
                        if ($arg -match 'RDP|SSH' -and -not (Read-YesNo '  删除后该端口将无法从外部访问（除非另有放行规则）。继续？' $false)) { return $false }
                        Remove-NetFirewallRule -Name $arg
                    }
                }
                if ($rule.Name -match 'RDP|SSH') { $entry.Note = '这是远程访问端口的放行规则；通常应先撤回对应的端口，再删除它' }
                $entry
            }
        }
    }

    # ---- 语言 ----
    [pscustomobject]@{
        Id = 'lang.systemui'; Name = '系统首选显示语言'
        Get = { param($src) [ordered]@{ Language = [string](Get-SystemPreferredUILanguage) } }
        Set = { param($original, $src) Set-SystemPreferredUILanguage -Language $original.Language; $script:RebootNeeded = $true }
    }
    [pscustomobject]@{
        Id = 'lang.user'; Name = '当前用户：显示语言 / 语言列表 / 区域格式 / 所在地'
        Get = {
            param($src)
            [ordered]@{
                UILanguage = Get-UserUiLanguage
                Languages = @(Get-WinUserLanguageList | ForEach-Object { $_.LanguageTag })
                Culture = [string](Get-RegValue 'HKCU:\Control Panel\International' 'LocaleName')
                GeoId = [int](Get-WinHomeLocation).GeoId
            }
        }
        Set = {
            param($original, $src)
            Set-WinUILanguageOverride -Language $original.UILanguage
            $tags = @($original.Languages)
            if ($tags.Count -gt 0) {
                $list = New-WinUserLanguageList -Language $tags[0]
                foreach ($tag in ($tags | Select-Object -Skip 1)) { $list.Add($tag) }
                Set-WinUserLanguageList -LanguageList $list -Force -WarningAction SilentlyContinue
            }
            if ($original.Culture) { Set-Culture -CultureInfo $original.Culture }
            Set-WinHomeLocation -GeoId ([int]$original.GeoId)
            $script:RebootNeeded = $true
            Write-Info '注销并重新登录后生效；输入法恢复为各语言的默认键盘。'
        }
    }
    [pscustomobject]@{
        Id = 'lang.syslocale'; Name = '系统区域 (非 Unicode 程序的语言，LCID)'
        Get = { param($src) [ordered]@{ Lcid = [string](Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Nls\Language' 'Default') } }
        Set = {
            param($original, $src)
            $culture = [Globalization.CultureInfo]::GetCultureInfo([Convert]::ToInt32([string]$original.Lcid, 16))
            Set-WinSystemLocale -SystemLocale $culture.Name
            $script:RebootNeeded = $true
        }
    }
    [pscustomobject]@{
        Id = 'lang.welcome'; Name = '欢迎屏幕与新用户默认的语言设置'
        Get = {
            param($src)
            $default = 'Registry::HKEY_USERS\.DEFAULT\Control Panel'
            $ui = $null
            foreach ($name in 'PreferredUILanguagesPending', 'PreferredUILanguages') {
                if (-not $ui) { $ui = @(Get-RegValue "$default\Desktop" $name) | Where-Object { $_ } | Select-Object -First 1 }
            }
            [ordered]@{ Locale = [string](Get-RegValue "$default\International" 'LocaleName'); UILanguage = [string]$ui }
        }
        Set = {
            param($original, $src)
            # 系统只提供"把当前用户的设置复制过去"这一种写入方式，所以要求当前用户已先恢复
            $userItem = $UndoItems | Where-Object { $_.Id -eq 'lang.user' }
            $userNow = ConvertTo-CompactJson (ConvertTo-Snapshot (& $userItem.Get $userItem))
            if ($userNow -cne (ConvertTo-CompactJson $script:Baseline.Items['lang.user'])) {
                Write-Note '请先撤回"当前用户：显示语言..."一项，本项会把当前用户的设置重新复制到欢迎屏幕和新用户默认配置。'
                return $false
            }
            Copy-UserInternationalSettingsToSystem -WelcomeScreen $true -NewUser $true
            $script:RebootNeeded = $true
        }
    }
    [pscustomobject]@{
        Id = 'lang.others'; Name = '其他用户的语言设置'
        Expand = {
            param($original, $current, $src)
            if (-not (Test-Path $ProfileBackupDir)) { return }
            foreach ($dir in Get-ChildItem -Path $ProfileBackupDir -Directory) {
                $metaFile = Join-Path $dir.FullName 'meta.json'
                if (-not (Test-Path $metaFile)) { continue }
                $meta = Get-Content $metaFile -Raw | ConvertFrom-Json
                [pscustomobject]@{
                    Title = '用户 "{0}" 的语言设置' -f $meta.Account
                    From = '已同步为简体中文'; To = '同步前的设置（来自修改前的注册表备份）'
                    Note = '该用户下次登录后生效'
                    Arg = $dir.Name
                    Run = { param($arg) Restore-ProfileLanguage $arg }
                }
            }
        }
    }
    [pscustomobject]@{
        Id = 'lang.timezone'; Name = '时区'
        Get = { param($src) [ordered]@{ Id = (Get-TimeZone).Id } }
        Set = { param($original, $src) Set-TimeZone -Id $original.Id }
    }
    [pscustomobject]@{
        Id = 'lang.pack'; Name = '中文语言包 (zh-CN)'
        Get = { param($src) [ordered]@{ Installed = Test-LanguagePackInstalled 'zh-CN' } }
        Set = {
            param($original, $src)
            if ($original.Installed) { Write-Note '首次运行时语言包已安装，不做处理。'; return $false }
            Write-Info '正在卸载中文语言包（需要先撤回其余语言项并重启，否则可能因语言正在使用而失败）...'
            Uninstall-Language -Language 'zh-CN' | Out-Null
            $script:RebootNeeded = $true
        }
        Show = { param($value, $src) if ($value.Installed) { '已安装' } else { '未安装' } }
    }
)

function Initialize-Baseline {
    $isNew = -not (Test-Path $BaselineFile)
    $data = [ordered]@{
        Created = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'); Computer = $env:COMPUTERNAME; Items = [ordered]@{}
    }
    if ($isNew) {
        if (-not (Test-Path $BackupDir)) { New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null }
        Write-Info '首次运行：正在记录原始配置（约需十几秒）...'
    }
    else {
        $saved = Get-Content $BaselineFile -Raw | ConvertFrom-Json
        $data.Created = $saved.Created
        $data.Computer = $saved.Computer
        foreach ($p in $saved.Items.PSObject.Properties) { $data.Items[$p.Name] = $p.Value }
    }

    # 首次运行记录全部；之后只补录新版本脚本新增的项目，已有记录永不覆盖
    $added = 0
    foreach ($item in $UndoItems) {
        if (-not $item.Get -or $data.Items.Contains($item.Id)) { continue }
        try {
            $data.Items[$item.Id] = ConvertTo-Snapshot (& $item.Get $item)
            $added++
        }
        catch { Write-Note ('无法记录 "{0}" 的原始值，该项将不支持撤回：{1}' -f $item.Name, $_.Exception.Message) }
    }
    if ($added -gt 0) {
        Set-Content -Path $BaselineFile -Value (ConvertTo-Json -InputObject $data -Depth 10) -Encoding UTF8
    }
    $script:Baseline = $data

    if ($isNew) {
        # 另存两份系统原生格式的完整导出，便于人工查阅或手工恢复
        try {
            Invoke-Native 'secedit.exe' @('/export', '/cfg', (Join-Path $BackupDir 'secpol-original.inf'), '/quiet') -IgnoreExitCode | Out-Null
            Invoke-Native 'auditpol.exe' @('/backup', ('/file:{0}' -f (Join-Path $BackupDir 'auditpol-original.csv'))) -IgnoreExitCode | Out-Null
        }
        catch { }
        Write-Ok ('原始配置已保存到 {0}（菜单 R 可逐条撤回）。' -f $BaselineFile)
    }
}

function Get-UndoEntries {
    $entries = New-Object System.Collections.Generic.List[object]
    foreach ($item in $UndoItems) {
        try {
            $original = $null
            $current = $null
            if ($item.Get) {
                if (-not $script:Baseline.Items.Contains($item.Id)) { continue }
                $original = $script:Baseline.Items[$item.Id]
                $current = ConvertTo-Snapshot (& $item.Get $item)
            }
            if ($item.Expand) {
                foreach ($entry in @(& $item.Expand $original $current $item)) {
                    if ($entry) {
                        $entry | Add-Member -NotePropertyName Source -NotePropertyValue $item -Force
                        $entries.Add($entry)
                    }
                }
            }
            elseif ((ConvertTo-CompactJson $current) -cne (ConvertTo-CompactJson $original)) {
                $show = if ($item.Show) { $item.Show } else { { param($value, $src) Format-UndoValue $value } }
                $entries.Add([pscustomobject]@{
                        Title = $item.Name
                        From = [string](& $show $current $item)
                        To = [string](& $show $original $item)
                        Note = $null
                        Arg = $original
                        Run = $item.Set
                        Source = $item
                    })
            }
        }
        catch { Write-Note ('读取 "{0}" 失败，已跳过：{1}' -f $item.Name, $_.Exception.Message) }
    }
    return $entries.ToArray()
}

function Step-Undo {
    if (-not $script:Baseline) {
        Write-Note '没有可用的原始配置记录，无法撤回。'
        return
    }
    while ($true) {
        Write-Title ('撤回更改（原始配置记录于 {0}）' -f $script:Baseline.Created)
        Write-Info ('原始配置文件：{0}' -f $BaselineFile)
        Write-Info '正在比对当前配置与原始配置...'
        $entries = @(Get-UndoEntries)
        if ($entries.Count -eq 0) {
            Write-Ok '当前配置与原始配置一致，没有可撤回的项目。'
            return
        }
        Write-Host ''
        for ($i = 0; $i -lt $entries.Count; $i++) {
            $entry = $entries[$i]
            Write-Host ('  {0,2}) {1}' -f ($i + 1), $entry.Title) -ForegroundColor White
            Write-Host ('        当前：{0}' -f $entry.From) -ForegroundColor Gray
            Write-Host ('        原始：{0}' -f $entry.To) -ForegroundColor Gray
            if ($entry.Note) { Write-Host ('        注意：{0}' -f $entry.Note) -ForegroundColor Yellow }
        }
        Write-Host ''
        $raw = (Read-Host '输入要撤回的编号（多个用逗号分隔；回车返回主菜单）').Trim()
        if ($raw -eq '') { return }

        $picked = @()
        foreach ($token in ($raw -split '[,，;\s]+' | Where-Object { $_ })) {
            $n = 0
            if ([int]::TryParse($token, [ref]$n) -and $n -ge 1 -and $n -le $entries.Count) {
                if ($picked -notcontains $n) { $picked += $n }
            }
            else { Write-Note ('已忽略无效编号：{0}' -f $token) }
        }
        foreach ($n in $picked) {
            $entry = $entries[$n - 1]
            Invoke-Step $entry.Title {
                Write-Info ('正在撤回：{0}' -f $entry.Title)
                $result = & $entry.Run $entry.Arg $entry.Source
                if ($result -is [bool] -and -not $result) { Write-Note ('未撤回：{0}' -f $entry.Title) }
                else { Write-Ok ('已撤回：{0}' -f $entry.Title) }
            }
        }
    }
}

# ---------------------------------------------------------------------------
# 主菜单
# ---------------------------------------------------------------------------
function Show-Menu {
    Write-Host ''
    Write-Host '================================================================' -ForegroundColor Cyan
    Write-Host '   Windows 11 LTSC → 公网远程桌面服务器 配置向导' -ForegroundColor Cyan
    Write-Host '================================================================' -ForegroundColor Cyan
    Write-Host '   1) 系统语言与区域 → 简体中文'
    Write-Host '   2) 远程桌面：端口 / NLA / 防火墙'
    Write-Host '   3) 防爆破：关闭账户锁定 + 失败 IP 自动封禁 + 密码策略'
    Write-Host '   4) OpenSSH Server：安装并修改端口'
    Write-Host '   5) 用户：新增远程桌面用户'
    Write-Host '   6) 服务器化调优：电源 / 防火墙基线 / 更新重启时段'
    Write-Host '   7) 封禁列表 / 解封 IP'
    Write-Host '   R) 撤回更改（与首次运行时记录的原始配置逐项比对，逐条恢复）'
    Write-Host '   A) 依次执行 1 ~ 6'
    Write-Host '   S) 查看当前状态'
    Write-Host '   Q) 退出'
    if ($script:RdpRestartPending) { Write-Host '   * RDP 新端口尚未生效（等待重启服务或系统）' -ForegroundColor Yellow }
    if ($script:RebootNeeded) { Write-Host '   * 有更改需要重启系统后生效' -ForegroundColor Yellow }
}

# 必须先于任何改动：首次运行时记录原始配置
Invoke-Step '原始配置' { Initialize-Baseline }
if (-not $script:Baseline) {
    Write-Note '原始配置记录失败：本次运行所做的更改将无法通过菜单 R 撤回。'
    if (-not (Read-YesNo '仍要继续？' $false)) { exit }
}

# 上次运行遗留的状态：旧端口已不再监听则清理临时规则；配置端口未监听则提示待生效
Invoke-Step '初始化' {
    $configuredPort = Get-RdpPort
    foreach ($rule in @(Get-NetFirewallRule -Name 'SrvSetup-RDP-Old-TCP' -ErrorAction SilentlyContinue)) {
        $oldRulePort = [int](($rule | Get-NetFirewallPortFilter).LocalPort | Select-Object -First 1)
        if ($oldRulePort -eq $configuredPort -or -not (Test-Listening $oldRulePort)) {
            Get-NetFirewallRule -Name 'SrvSetup-RDP-Old-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
            if ($configuredPort -ne 3389) {
                Get-NetFirewallRule -Group $FwRdpBuiltin -ErrorAction SilentlyContinue | Disable-NetFirewallRule
            }
        }
    }
    if ((Get-ItemProperty $TsKey).fDenyTSConnections -eq 0 -and -not (Test-Listening $configuredPort)) {
        $script:RdpRestartPending = $true
    }
}

$running = $true
while ($running) {
    Show-Menu
    switch ((Read-Host '请选择').Trim().ToUpper()) {
        '1' { Invoke-Step '语言' { Step-Language } }
        '2' { Invoke-Step '远程桌面' { Step-Rdp } }
        '3' { Invoke-Step '防爆破' { Step-Guard } }
        '4' { Invoke-Step 'OpenSSH' { Step-Ssh } }
        '5' { Invoke-Step '用户' { Step-Users } }
        '6' { Invoke-Step '调优' { Step-Tweaks } }
        '7' { Invoke-Step '封禁管理' { Step-GuardManage } }
        'A' {
            Invoke-Step '语言' { Step-Language }
            Invoke-Step '远程桌面' { Step-Rdp }
            Invoke-Step '防爆破' { Step-Guard }
            Invoke-Step 'OpenSSH' { Step-Ssh }
            Invoke-Step '用户' { Step-Users }
            Invoke-Step '调优' { Step-Tweaks }
            Invoke-Step '状态' { Show-Status }
        }
        'S' { Invoke-Step '状态' { Show-Status } }
        'R' { Invoke-Step '撤回' { Step-Undo } }
        'Q' { $running = $false }
        default { Write-Note '无效的选项。' }
    }
}

# ---------------------------------------------------------------------------
# 收尾
# ---------------------------------------------------------------------------
if ($script:RdpRestartPending -or $script:RebootNeeded) {
    Write-Host ''
    if ($script:RdpRestartPending) {
        Write-Note ('重启后远程桌面将改用端口 {0}，请确认安全组/端口映射已放行，再用 "IP:{0}" 连接。' -f (Get-RdpPort))
    }
    if (Read-YesNo '有更改需要重启系统才能生效，现在重启？' $false) {
        Restart-Computer -Force
    }
}
