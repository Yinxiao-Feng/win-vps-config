#Requires -Version 5.1
<#
.SYNOPSIS
    把一台 Windows VPS 配置成多人远程桌面服务器。
    支持 Windows Server 2025 (Desktop Experience) 和 Windows 11 24H2（含 Enterprise LTSC 2024），
    en-US 或 zh-CN 镜像均可；系统相关的判断一律使用 SID、GUID、资源 ID 和数值，不依赖显示语言。

.DESCRIPTION
    菜单式执行，每一步都可单独运行、重复运行。除"SSH 公钥"和"新增用户"外，各步骤都按内置默认值
    直接执行，不逐项询问；要改默认值，修改下面"可调默认值"一节即可。
      1) 系统语言改为简体中文（含欢迎屏幕和新用户默认）
      2) 远程桌面：端口改为 13389，确保 NLA/TLS，添加防火墙规则
      3) 防爆破：关闭账户锁定和密码过期，安装按来源 IP 自动封禁的守护
      4) OpenSSH Server：启用，端口改为 10022，默认 Shell 设为 PowerShell，可选添加管理员公钥
      5) 新增远程桌面用户
      6) 内存与系统占用：分页文件、内存压缩、后台服务、服务器管理器、Defender 扫描
      7) 浏览器：Edge 关闭广告与推荐、降低内存占用
      8) 其他：防火墙基线、关闭 SMB/网络发现入站、高性能电源计划
      R) 撤回：首次运行时记录原始配置，之后可逐条恢复（语言和新建用户除外，需手动恢复）

.NOTES
    运行方式（管理员）：
        powershell -ExecutionPolicy Bypass -File .\Setup-RdpServer.ps1
    本文件必须保持 "UTF-8 with BOM" 编码，否则 Windows PowerShell 5.1 会把中文读成乱码。
#>
[CmdletBinding()]
param(
    [Parameter(DontShow)]
    [switch]$NoAutoRun      # 仅供测试：只加载函数，不执行
)

# ---------------------------------------------------------------------------
# 自提权；若在 PowerShell 7 中启动则切回 Windows PowerShell 5.1
# ---------------------------------------------------------------------------
if (-not $NoAutoRun) {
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
            Write-Host 'Administrator rights are required: run this script from an elevated Windows PowerShell.' -ForegroundColor Red
            Write-Host '需要管理员权限：请在"以管理员身份运行"的 Windows PowerShell 中执行本脚本。' -ForegroundColor Red
        }
        exit
    }
}

$ErrorActionPreference = 'Stop'

# en-US 镜像的传统控制台（conhost，代码页 437）默认字体没有中文字形，本脚本的菜单会显示成方块。
# 把输出代码页切到 936 后，控制台会换用带中文字形的字体。Windows Terminal 和 SSH 会话本来就能
# 显示中文，zh-CN 镜像的代码页本来就是 936，这几种情况都不处理。
if (-not $NoAutoRun -and -not $env:WT_SESSION -and -not $env:SSH_CONNECTION) {
    try {
        if ([Console]::OutputEncoding.CodePage -ne 936) {
            [Console]::OutputEncoding = [Text.Encoding]::GetEncoding(936)
            Write-Host 'If the Chinese text below is unreadable, run this script in Windows Terminal (wt.exe) or over SSH.' -ForegroundColor DarkGray
        }
    }
    catch { }
}

# ---------------------------------------------------------------------------
# 可调默认值
# ---------------------------------------------------------------------------
$RdpPort            = 13389
$SshPort            = 10022
$GuardThreshold     = 6       # 同一来源 IP 在窗口内登录失败达到这个次数即封禁
$GuardWindowMinutes = 30
$GuardBanHours      = 24
$GuardWhitelist     = @('127.0.0.0/8', '::1', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')   # 永不封禁

# 对多人远程桌面服务器没有用处、占用又比较明显的服务。
# 后四个是"按用户服务"：每登录一个用户就多启动一份。
$SlimServices = @('DiagTrack', 'MapsBroker', 'OneSyncSvc', 'UnistoreSvc', 'UserDataSvc', 'PimIndexMaintenanceSvc')

# Edge 组策略：界面里的广告、推荐、推广，以及数据上报
$EdgeUiPolicies = [ordered]@{
    HideFirstRunExperience                        = 1   # 跳过首次运行向导
    NewTabPageContentEnabled                      = 0   # 新标签页不显示 MSN 资讯流
    NewTabPageHideDefaultTopSites                 = 1   # 隐藏预置/赞助的快捷链接
    NewTabPageAllowedBackgroundTypes              = 3   # 新标签页不加载背景图
    NewTabPageBingChatEnabled                     = 0   # 新标签页不显示 Copilot 入口
    ShowRecommendationsEnabled                    = 0   # 关闭功能推荐与推广通知
    SpotlightExperiencesAndRecommendationsEnabled = 0   # 关闭"聚焦"推荐
    MicrosoftEdgeInsiderPromotionEnabled          = 0   # 不推广预览版
    DefaultBrowserSettingEnabled                  = 0   # 不再提示设为默认浏览器
    EdgeShoppingAssistantEnabled                  = 0   # 关闭购物助手 / 优惠券
    ShowMicrosoftRewards                          = 0   # 关闭 Rewards
    HubsSidebarEnabled                            = 0   # 关闭侧边栏（含 Copilot）
    StandaloneHubsSidebarEnabled                  = 0   # 关闭桌面独立侧边栏
    ShowAcrobatSubscriptionButton                 = 0   # PDF 阅读器不显示 Acrobat 订阅按钮
    PersonalizationReportingEnabled               = 0   # 不上报浏览数据用于个性化广告
    DiagnosticData                                = 0   # 关闭诊断数据
    UserFeedbackAllowed                           = 0   # 关闭反馈入口
    AdsSettingForIntrusiveAdsSites                = 2   # 拦截"侵扰性广告"站点上的广告
}

# Edge 组策略：多人同时使用时的内存占用
$EdgeMemoryPolicies = [ordered]@{
    StartupBoostEnabled        = 0     # 禁用启动加速（否则每个登录用户都常驻一组 Edge 进程）
    BackgroundModeEnabled      = 0     # 关闭浏览器后不保留后台进程
    NewTabPagePrerenderEnabled = 0     # 不预渲染新标签页
    SleepingTabsEnabled        = 1     # 启用标签页休眠
    SleepingTabsTimeout        = 900   # 标签页闲置 15 分钟后休眠
}

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------
$TsKey          = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$RdpKey         = "$TsKey\WinStations\RDP-Tcp"
$TsPolicyKey    = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
$MemoryKey      = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management'
$ServicesKey    = 'HKLM:\SYSTEM\CurrentControlSet\Services'
$ServerManagerPolicyKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Server\ServerManager'
$EdgePolicyKey  = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
$OpenSshKey     = 'HKLM:\SOFTWARE\OpenSSH'
$PsExePath      = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$FwGroup        = 'ServerSetup'
$FwRdpBuiltin   = '@FirewallAPI.dll,-28752'   # 内置 "Remote Desktop" 规则组（与显示语言无关）
$FwFileSharing  = '@FirewallAPI.dll,-28502'   # 内置 "File and Printer Sharing" 规则组（与显示语言无关）
$FwNetDiscovery = '@FirewallAPI.dll,-32752'   # 内置 "Network Discovery"
$GuardDir       = Join-Path $env:ProgramFiles 'ServerGuard'
$GuardScript    = Join-Path $GuardDir 'guard.ps1'
$GuardTask      = 'ServerGuard'
$SshdConfig     = Join-Path $env:ProgramData 'ssh\sshd_config'
$SshAdminKeys   = Join-Path $env:ProgramData 'ssh\administrators_authorized_keys'
$LogonAuditGuid = '{0CCE9215-69AE-11D9-BED3-505054503030}'   # 审核子类别"登录"，用 GUID 指定不受显示语言影响
$HighPerformanceScheme = '8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c'
$BackupDir      = Join-Path $env:ProgramFiles 'ServerSetup'  # 原始配置快照（普通用户不可写）
$BaselineFile   = Join-Path $BackupDir 'baseline.json'
$SidAdmins      = 'S-1-5-32-544'
$SidUsers       = 'S-1-5-32-545'
$SidRdpUsers    = 'S-1-5-32-555'

$script:RebootNeeded = $false
$script:Baseline     = $null
$script:IsServer     = $null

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
        $answer = ([string](Read-Host ('{0} [{1}]' -f $Prompt, $hint))).Trim().ToLower()
        if ($answer -eq '') { return $Default }
        if ($answer -in @('y', 'yes')) { return $true }
        if ($answer -in @('n', 'no')) { return $false }
    }
}

function Get-RegValue([string]$Path, [string]$Name) {
    $property = Get-ItemProperty -Path $Path -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $property) { return $null }
    return $property.$Name
}

function Set-Reg([string]$Path, [string]$Name, $Value, [string]$Type = 'DWord') {
    if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
    New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
}

# 仅当现值与目标不同时才写入（Server 默认已满足的配置不重复写）；返回是否发生了改动
function Set-RegIfNeeded([string]$Path, [string]$Name, $Value, [string]$Type = 'DWord') {
    $current = Get-RegValue $Path $Name
    if ($null -ne $current -and [string]$current -ceq [string]$Value) { return $false }
    Set-Reg $Path $Name $Value $Type
    return $true
}

function Set-RegGroup([string]$Title, [string]$Path, [System.Collections.IDictionary]$Values) {
    $changed = 0
    foreach ($name in @($Values.Keys)) {
        if (Set-RegIfNeeded $Path $name $Values[$name]) { $changed++ }
    }
    if ($changed -eq 0) { Write-Ok ('{0}：已是所需配置，无需改动。' -f $Title) }
    else { Write-Ok ('{0}：已写入 {1} 项，另有 {2} 项原本就符合。' -f $Title, $changed, ($Values.Count - $changed)) }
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

# 临时文件放在 Windows\Temp：路径不含空格，传给 secedit / auditpol 更稳妥
function New-TempFile([string]$Extension) {
    return Join-Path (Join-Path $env:SystemRoot 'Temp') ('srvsetup_{0}.{1}' -f [guid]::NewGuid().ToString('N'), $Extension)
}

function Get-TextFile([string]$Path) {
    if (Test-Path -LiteralPath $Path) { return [IO.File]::ReadAllText($Path) }
    return $null
}

# 本地安全策略（用 secedit 读写，不依赖显示语言）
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

# auditpol /backup 的最后一列是数值（0 不审核 / 1 成功 / 2 失败 / 3 成功和失败），不受显示语言影响
function Get-LogonAuditSetting {
    $tmp = New-TempFile 'csv'
    try {
        Invoke-Native 'auditpol.exe' @('/backup', ('/file:{0}' -f $tmp)) | Out-Null
        $line = Get-Content $tmp | Where-Object { $_.IndexOf($LogonAuditGuid, [StringComparison]::OrdinalIgnoreCase) -ge 0 } | Select-Object -First 1
        if ($line) { return [int]($line.Split(',')[-1]) }
        return 0
    }
    finally { Remove-Item $tmp -Force -ErrorAction SilentlyContinue }
}

# Windows Server 还是客户端系统（Windows 11）。ProductType：1 = 客户端，2 / 3 = Server
function Test-ServerOs {
    if ($null -eq $script:IsServer) { $script:IsServer = ((Get-CimInstance Win32_OperatingSystem).ProductType -ne 1) }
    return $script:IsServer
}

# 系统显示语言、系统区域和当前会话的界面语言是否都已是简体中文
# （zh-CN 镜像本来如此；en-US 镜像在执行菜单 1 并重启之后也是）
function Test-ChineseApplied {
    try {
        $systemUi = ''
        if (Get-Command Get-SystemPreferredUILanguage -ErrorAction SilentlyContinue) { $systemUi = [string](Get-SystemPreferredUILanguage) }
        if (-not $systemUi) { $systemUi = [Globalization.CultureInfo]::InstalledUICulture.Name }
        $zhTags = @('zh-CN', 'zh-Hans-CN', 'zh-Hans')
        return ($systemUi -in $zhTags -and (Get-WinSystemLocale).Name -in $zhTags -and (Get-UICulture).Name -in $zhTags)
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

function Test-Listening([int]$Port) {
    return [bool](Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue)
}

# 创建或原地更新一条入站放行规则（已存在时不删除重建，避免出现空窗切断当前连接）
function Set-FwAllowRule([string]$Name, [string]$DisplayName, [string]$Protocol, [int[]]$Ports) {
    if (Get-NetFirewallRule -Name $Name -ErrorAction SilentlyContinue) {
        Set-NetFirewallRule -Name $Name -NewDisplayName $DisplayName -Enabled True -Action Allow -Protocol $Protocol -LocalPort $Ports | Out-Null
    }
    else {
        New-NetFirewallRule -Name $Name -DisplayName $DisplayName -Group $FwGroup -Direction Inbound -Action Allow `
            -Profile Any -Protocol $Protocol -LocalPort $Ports | Out-Null
    }
}

# 放行 RDP 目标端口（不动系统内置的 3389 规则，只新建/更新目标端口规则）
function Set-RdpFirewall([int]$Port = $RdpPort) {
    Set-FwAllowRule 'SrvSetup-RDP-TCP' ('Remote Desktop (TCP {0})' -f $Port) 'TCP' @($Port)
    Set-FwAllowRule 'SrvSetup-RDP-UDP' ('Remote Desktop (UDP {0})' -f $Port) 'UDP' @($Port)
    return @($Port)
}

# 检查系统是否已有覆盖全部配置文件且启用的 3389 入站 TCP 放行规则
function Test-Rdp3389Allowed {
    $candidates = @(
        Get-NetFirewallRule -Group $FwRdpBuiltin -ErrorAction SilentlyContinue
        Get-NetFirewallRule -Name 'SrvSetup-RDP-*' -ErrorAction SilentlyContinue
    )
    foreach ($rule in $candidates) {
        if (-not $rule) { continue }
        if ([string]$rule.Enabled -ne 'True' -or [string]$rule.Direction -ne 'Inbound' -or [string]$rule.Action -ne 'Allow') { continue }
        $prof = [string]$rule.Profile
        $profOk = ($prof -eq 'Any') -or ($prof -match '\bDomain\b' -and $prof -match '\bPrivate\b' -and $prof -match '\bPublic\b')
        if (-not $profOk) { continue }
        $pf = $rule | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue
        if ($pf -and [string]$pf.Protocol -eq 'TCP' -and (@($pf.LocalPort) -contains '3389')) { return $true }
    }
    return $false
}

# ---------------------------------------------------------------------------
# 1) 语言
# ---------------------------------------------------------------------------
function Step-Language {
    Write-Title '系统语言 → 简体中文 (zh-CN)'
    $lang = 'zh-CN'
    if (Test-ChineseApplied) {
        Write-Ok '系统显示语言、系统区域和当前界面语言已是简体中文，无需改动。'
        return
    }
    if (-not (Get-Command Install-Language -ErrorAction SilentlyContinue)) {
        throw '系统缺少 Install-Language 命令（需要 Windows Server 2025 或 Windows 11 22H2 及以上版本）。'
    }

    $installed = Get-InstalledLanguage | Where-Object { $_.LanguageId -eq $lang }
    if ($installed -and ([string]$installed.LanguagePacks) -match 'LpCab|LXP') { Write-Ok '中文语言包已安装。' }
    else {
        Write-Info '正在从 Windows Update 下载并安装中文语言包，通常需要 5~20 分钟，期间请勿关闭窗口...'
        try { Install-Language -Language $lang | Out-Null }
        catch { throw ('语言包安装失败：{0}。请确认本机能访问 Windows Update 后重试。' -f $_.Exception.Message) }
        Write-Ok '中文语言包安装完成。'
    }

    # 系统首选显示语言 + 当前用户的显示语言、语言列表（保留英文键盘方便敲命令）、区域格式、所在地
    Set-SystemPreferredUILanguage -Language $lang
    Set-WinUILanguageOverride -Language $lang
    $languageList = New-WinUserLanguageList -Language $lang
    $languageList.Add('en-US')
    Set-WinUserLanguageList -LanguageList $languageList -Force -WarningAction SilentlyContinue
    Set-Culture -CultureInfo $lang
    Set-WinHomeLocation -GeoId 45          # 45 = 中国
    # 非 Unicode 程序使用的系统区域（代码页 936），避免中文软件乱码
    Set-WinSystemLocale -SystemLocale $lang
    # 欢迎屏幕 + 新用户默认配置：之后新建的用户默认即为中文
    Copy-UserInternationalSettingsToSystem -WelcomeScreen $true -NewUser $true

    $script:RebootNeeded = $true
    Write-Ok '显示语言、输入法、区域格式和系统区域已设为简体中文，重启后完全生效。'
    Write-Info '此项不在菜单 R 的撤回范围内；要改回英文，请在"设置 > 时间和语言"中手动调整。'
}

# ---------------------------------------------------------------------------
# 2) 远程桌面
# ---------------------------------------------------------------------------
function Step-Rdp {
    Write-Title ('远程桌面：端口 {0} / NLA / 防火墙' -f $RdpPort)

    if (Set-RegIfNeeded $TsKey 'fDenyTSConnections' 0) { Write-Ok '已启用远程桌面。' }
    else { Write-Ok '远程桌面已处于启用状态。' }
    Set-RegGroup 'NLA / TLS / 加密级别' $RdpKey ([ordered]@{ UserAuthentication = 1; SecurityLayer = 2; MinEncryptionLevel = 3 })
    Set-RegGroup '连接保活' $TsPolicyKey ([ordered]@{ KeepAliveEnable = 1; KeepAliveInterval = 1 })

    # 不动系统内置的 3389 规则，只放行新端口，再改监听端口
    $ports = @(Set-RdpFirewall)
    Write-Ok ('防火墙：已新建/更新 TCP/UDP {0} 放行规则（未改动系统内置 3389 规则）' -f ($ports -join ', '))

    if (Set-RegIfNeeded $RdpKey 'PortNumber' $RdpPort) {
        $script:RebootNeeded = $true
        Write-Ok ('RDP 端口已改为 {0}，重启系统后生效；在此之前仍使用原端口。' -f $RdpPort)
        Write-Note ('重启前请确认 VPS 服务商的安全组 / 防火墙已放行 TCP+UDP {0}，否则重启后将无法连入。' -f $RdpPort)
    }
    elseif (Test-Listening $RdpPort) { Write-Ok ('RDP 已在端口 {0} 上监听。' -f $RdpPort) }
    else {
        $script:RebootNeeded = $true
        Write-Note ('RDP 端口已配置为 {0}，但尚未生效，需要重启系统。' -f $RdpPort)
    }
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
$StatePath  = Join-Path $Base 'state.json'
$LogPath    = Join-Path $Base 'guard.log'
$RulePrefix = 'ServerGuard-Block-'
$ChunkSize  = 1000
$cfg        = Get-Content (Join-Path $Base 'config.json') -Raw | ConvertFrom-Json

function Write-Log([string]$Message) {
    try { Add-Content -Path $LogPath -Encoding UTF8 -Value ('{0} {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message) }
    catch { }
}

# State: Bans = ip -> expiry (UTC); Pardons = ip -> time of a manual unban (earlier failures are ignored).
function Read-State {
    $state = @{ Bans = @{}; Pardons = @{} }
    if (Test-Path $StatePath) {
        try {
            $obj = Get-Content $StatePath -Raw | ConvertFrom-Json
            $style = [Globalization.DateTimeStyles]::RoundtripKind
            foreach ($section in 'Bans', 'Pardons') {
                if (-not $obj.$section) { continue }
                foreach ($p in $obj.$section.PSObject.Properties) {
                    $value = $p.Value
                    if ($value -isnot [datetime]) { $value = [datetime]::Parse([string]$value, [Globalization.CultureInfo]::InvariantCulture, $style) }
                    $state[$section][$p.Name] = $value.ToUniversalTime()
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
    Set-Content -Path $StatePath -Value ($obj | ConvertTo-Json -Depth 4) -Encoding UTF8
}

function Test-InCidr([Net.IPAddress]$Ip, [string]$Cidr) {
    $parts = ([string]$Cidr).Trim().Split('/')
    $net = $null
    if ($parts.Count -gt 2 -or -not [Net.IPAddress]::TryParse($parts[0], [ref]$net)) { return $false }
    if ($net.IsIPv4MappedToIPv6) { $net = $net.MapToIPv4() }
    if ($net.AddressFamily -ne $Ip.AddressFamily) { return $false }
    if ($parts.Count -lt 2) { return $net.Equals($Ip) }
    $bits = 0
    if (-not [int]::TryParse($parts[1], [ref]$bits) -or $bits -lt 0) { return $false }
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
    $Raw = ([string]$Raw).Trim()
    # Some logs append the client port: "1.2.3.4:5555" or "[2001:db8::1]:5555".
    if ($Raw -match '^\[([^\]]+)\]:\d+$' -or $Raw -match '^(\d{1,3}(?:\.\d{1,3}){3}):\d+$') { $Raw = $Matches[1] }
    $ip = $null
    if ($Raw -notmatch '[.:]' -or -not [Net.IPAddress]::TryParse($Raw, [ref]$ip)) { return $null }
    if ($ip.IsIPv4MappedToIPv6) { $ip = $ip.MapToIPv4() }
    if ([Net.IPAddress]::IsLoopback($ip) -or $ip.IsIPv6LinkLocal) { return $null }
    if ($ip.Equals([Net.IPAddress]::Any) -or $ip.Equals([Net.IPAddress]::IPv6Any)) { return $null }
    foreach ($entry in @($cfg.Whitelist)) {
        if ($entry -and (Test-InCidr $ip ([string]$entry))) { return $null }
    }
    return $ip.ToString()
}

# One block rule per 1000 addresses. A rule is never created with an empty address list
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
    if ($parsed.IsIPv4MappedToIPv6) { $parsed = $parsed.MapToIPv4() }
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
# ("x from 1.2.3.4 port 1") cannot get someone else's address banned. "Failed publickey"
# is deliberately not counted: clients that offer several keys log it on successful logins too.
try {
    Get-WinEvent -FilterHashtable @{ LogName = 'OpenSSH/Operational'; StartTime = $since } -ErrorAction SilentlyContinue |
        ForEach-Object {
            $text = (@($_.Properties | ForEach-Object { [string]$_.Value }) -join ' ').Trim()
            if ($text -match '(?:Failed (?:password|keyboard-interactive\S*) for|Invalid user|maximum authentication attempts exceeded for) .* from (\S+) port \d+(?: ssh2)?(?: \[preauth\])?$') {
                Add-Hit 'ssh' $Matches[1] $_.TimeCreated
            }
        }
}
catch { }

# ---- decide -----------------------------------------------------------------
$changed = $false
foreach ($ip in @($state.Bans.Keys)) {
    if ($state.Bans[$ip] -le $now) {
        $state.Bans.Remove($ip)
        $changed = $true
        Write-Log "unban $ip (expired)"
    }
}
foreach ($ip in @($state.Pardons.Keys)) {
    if ($state.Pardons[$ip] -lt $now.AddMinutes(-[int]$cfg.WindowMinutes)) {
        $state.Pardons.Remove($ip)
        $changed = $true
    }
}
foreach ($ip in $hits.Keys) {
    if ($state.Bans.ContainsKey($ip)) { continue }
    # 4625 and RdpCoreTS 140 can describe the same attempt, so take the larger of the two.
    $count = [Math]::Max($hits[$ip].sec, $hits[$ip].rdp) + $hits[$ip].ssh
    if ($count -ge [int]$cfg.Threshold) {
        $state.Bans[$ip] = $now.AddHours([double]$cfg.BanHours)
        $changed = $true
        Write-Log ('ban {0} ({1} failures in {2} min, for {3} h)' -f $ip, $count, $cfg.WindowMinutes, $cfg.BanHours)
    }
}

if ($changed) { Write-State $state }

# Also re-sync when rules were removed by hand or the firewall was reset.
$expectedRules = [int][Math]::Ceiling($state.Bans.Count / $ChunkSize)
$actualRules = @(Get-NetFirewallRule -Name "$RulePrefix*" -ErrorAction SilentlyContinue).Count
if ($changed -or $expectedRules -ne $actualRules) {
    try { Sync-Firewall $state }
    catch { Write-Log ('firewall sync failed: {0}' -f $_.Exception.Message) }
}
'@

function Install-Guard {
    if (-not (Test-Path $GuardDir)) { New-Item -ItemType Directory -Path $GuardDir -Force | Out-Null }
    Set-Content -Path $GuardScript -Value $GuardSource -Encoding UTF8

    # 已有的 config.json 可能被手工调整过（例如加了自己的固定 IP），不覆盖
    $configFile = Join-Path $GuardDir 'config.json'
    if (-not (Test-Path $configFile)) {
        $config = [ordered]@{
            Threshold     = $GuardThreshold
            WindowMinutes = $GuardWindowMinutes
            BanHours      = $GuardBanHours
            Whitelist     = @($GuardWhitelist)
        }
        Set-Content -Path $configFile -Value ($config | ConvertTo-Json) -Encoding UTF8
    }

    $action = New-ScheduledTaskAction -Execute $PsExePath `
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
    return $configFile
}

function Step-Guard {
    Write-Title '防爆破：关闭账户锁定 + 失败 IP 自动封禁'
    $policy = Get-SecPolicy

    # 公网上保留账户锁定 = 任何人都能靠乱试密码把你的账户锁住；改为只封攻击者的来源 IP
    if ($policy['LockoutBadCount'] -eq '0') { Write-Ok '账户锁定已是关闭状态。' }
    else {
        Invoke-Native 'net.exe' @('accounts', '/lockoutthreshold:0') | Out-Null
        Write-Ok ('账户锁定阈值已由 {0} 改为 0：登录失败次数再多也不会锁定账户。' -f $policy['LockoutBadCount'])
    }

    # 启用 NLA 后，密码一旦过期就无法通过 RDP 登录，也无法远程改密
    if ($policy['MaximumPasswordAge'] -eq '-1') { Write-Ok '密码已是永不过期。' }
    else {
        Invoke-Native 'net.exe' @('accounts', '/maxpwage:unlimited') | Out-Null
        Write-Ok '已关闭密码定期过期。'
    }

    # 封禁守护靠登录失败审核（事件 4625）取得来源 IP；Server 默认已开启
    if ((Get-LogonAuditSetting) -band 2) { Write-Ok '登录失败审核已启用。' }
    else {
        Invoke-Native 'auditpol.exe' @('/set', ('/subcategory:{0}' -f $LogonAuditGuid), '/failure:enable') | Out-Null
        Write-Ok '已启用登录失败审核。'
    }

    $configFile = Install-Guard
    $config = Get-Content $configFile -Raw | ConvertFrom-Json
    Write-Ok ('已安装 IP 封禁守护：{0} 分钟内失败 {1} 次 → 封禁 {2} 小时（对 RDP 和 SSH 均生效）。' -f $config.WindowMinutes, $config.Threshold, $config.BanHours)
    Write-Info ('白名单和参数在 {0}，可直接编辑（例如加入自己的固定 IP）。' -f $configFile)
    Write-Info '自己输错密码过多也会被封：从 VPS 服务商的控制台登录后用菜单 B 解封。账户不再锁定，请务必使用强密码。'
}

function Step-GuardManage {
    Write-Title '封禁列表 / 解封'
    if (-not (Test-Path $GuardScript)) {
        Write-Note '尚未安装 IP 封禁守护，请先执行菜单 3。'
        return
    }
    & $GuardScript -List
    $ip = ([string](Read-Host '  输入要解封的 IP（回车返回）')).Trim()
    if ($ip -ne '') { & $GuardScript -Unban $ip }
}

# ---------------------------------------------------------------------------
# 4) OpenSSH Server
# ---------------------------------------------------------------------------
function Step-Ssh {
    Write-Title ('OpenSSH Server：启用，端口 {0}' -f $SshPort)
    if ($env:SSH_CONNECTION) {
        Write-Note '你当前正通过 SSH 连接：修改端口并重启 sshd 可能中断本次连接。'
        if (-not (Read-YesNo '继续？' $false)) { return }
    }

    # Server 2025 自带 OpenSSH Server（未启用）；Windows 11 只带客户端，服务端要作为可选功能安装
    if (Get-Service -Name sshd -ErrorAction SilentlyContinue) { Write-Ok 'OpenSSH Server 已安装。' }
    else {
        $capability = Get-WindowsCapability -Online -Name 'OpenSSH.Server*' | Select-Object -First 1
        if (-not $capability) { throw '未找到 OpenSSH Server 可选功能。' }
        Write-Info '正在安装 OpenSSH Server（需要联网访问 Windows Update，可能需要几分钟）...'
        try { Add-WindowsCapability -Online -Name $capability.Name | Out-Null }
        catch { throw ('OpenSSH Server 安装失败：{0}。请确认本机能访问 Windows Update（未被 WSUS / 代理拦截）后重试。' -f $_.Exception.Message) }
        Write-Ok 'OpenSSH Server 安装完成。'
    }

    # 首次启动会生成 sshd_config 和主机密钥
    if (-not (Test-Path $SshdConfig)) {
        Start-Service sshd
        Start-Sleep -Seconds 2
        Stop-Service sshd -Force
    }
    if (-not (Test-Path $SshdConfig)) { throw ('未生成配置文件：{0}' -f $SshdConfig) }

    # --- 可选：管理员公钥 ---
    Write-Host '  可选：为管理员账户添加 SSH 公钥（粘贴 ssh-ed25519 / ssh-rsa ... 整行；回车跳过）。'
    $pubKey = ([string](Read-Host '  公钥')).Trim()
    if ($pubKey -ne '') {
        if ($pubKey -match '^(ssh-(rsa|ed25519|dss)|ecdsa-sha2-\S+|sk-\S+)\s+[A-Za-z0-9+/=]+(\s.*)?$') {
            $existing = [string](Get-TextFile $SshAdminKeys)
            if (@($existing -split "`r?`n" | ForEach-Object { $_.Trim() }) -notcontains $pubKey) {
                # 已有内容若不以换行结尾，直接追加会把两个公钥拼到同一行
                $prefix = if ($existing.Length -gt 0 -and -not $existing.EndsWith("`n")) { "`n" } else { '' }
                [IO.File]::AppendAllText($SshAdminKeys, $prefix + $pubKey + "`n", (New-Object Text.UTF8Encoding $false))
            }
            # sshd 要求该文件只能由 Administrators 和 SYSTEM 访问
            Invoke-Native 'icacls.exe' @($SshAdminKeys, '/inheritance:r', '/grant', ('*{0}:F' -f $SidAdmins), '/grant', '*S-1-5-18:F') | Out-Null
            Write-Ok ('公钥已写入 {0}（对所有管理员账户生效）。' -f $SshAdminKeys)
        }
        else { Write-Note '公钥格式无法识别，已跳过。' }
    }

    # --- 密码登录：默认保持当前设置，只有存在管理员公钥时才询问是否禁用 ---
    $passwordAuth = 'yes'
    foreach ($line in Get-Content $SshdConfig) {
        if ($line -match '^\s*PasswordAuthentication\s+(yes|no)\b') { $passwordAuth = $Matches[1].ToLower(); break }
    }
    $hasAdminKeys = @(([string](Get-TextFile $SshAdminKeys)) -split "`r?`n" | Where-Object { $_.Trim() -and $_ -notmatch '^\s*#' }).Count -gt 0
    if ($hasAdminKeys -or $passwordAuth -eq 'no') {
        $disable = Read-YesNo '  禁用 SSH 密码登录，只允许公钥？（普通用户需自行在 ~\.ssh\authorized_keys 放置公钥）' ($passwordAuth -eq 'no')
        $passwordAuth = if ($disable) { 'no' } else { 'yes' }
    }

    # --- 写入 sshd_config：在文件顶部维护一个托管块（必须位于 Match 段之前，首次出现的值生效）---
    if (-not (Test-Path $BackupDir)) { New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null }
    $backup = Join-Path $BackupDir 'sshd_config.last.bak'
    Copy-Item -Path $SshdConfig -Destination $backup -Force
    $begin = '# >>> ServerSetup managed block >>>'
    $end = '# <<< ServerSetup managed block <<<'
    $block = @($begin, ('Port {0}' -f $SshPort), ('PasswordAuthentication {0}' -f $passwordAuth), $end, '')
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

    Set-RegIfNeeded $OpenSshKey 'DefaultShell' $PsExePath 'String' | Out-Null

    # --- 先放行端口，再重启服务；启动失败则回滚配置 ---
    Set-FwAllowRule 'SrvSetup-SSH-TCP' 'OpenSSH Server (TCP)' 'TCP' $SshPort
    try {
        Restart-Service sshd -Force
        (Get-Service sshd).WaitForStatus('Running', [TimeSpan]::FromSeconds(20))
    }
    catch {
        Copy-Item -Path $backup -Destination $SshdConfig -Force
        Restart-Service sshd -Force -ErrorAction SilentlyContinue
        throw ('sshd 使用新配置启动失败，已回滚到上一份配置：{0}' -f $_.Exception.Message)
    }
    Set-Service -Name sshd -StartupType Automatic

    Write-Ok ('sshd 已运行并设为开机自启：端口 {0}，默认 Shell 为 PowerShell，密码登录 {1}。' -f $SshPort, $passwordAuth)
    Write-Note ('请确认 VPS 服务商的安全组 / 防火墙已放行 TCP {0}。连接示例：ssh -p {0} 用户名@服务器IP' -f $SshPort)
}

# ---------------------------------------------------------------------------
# 5) 用户
# ---------------------------------------------------------------------------
function Read-NewPassword {
    while ($true) {
        $first = Read-Host '  密码' -AsSecureString
        $second = Read-Host '  再次输入密码' -AsSecureString
        if ($null -eq $first -or $null -eq $second) { throw '输入已取消。' }
        $a = (New-Object Net.NetworkCredential('', $first)).Password
        $b = (New-Object Net.NetworkCredential('', $second)).Password
        if ($a -cne $b) { Write-Note '两次输入不一致，请重新输入。'; continue }
        if ($a.Length -lt 8) { Write-Note '密码太短（至少 8 位，建议 12 位以上并混合大小写/数字/符号）。'; continue }
        return $first
    }
}

function Step-Users {
    Write-Title '新增远程桌面用户'
    Write-Info '新用户加入 Remote Desktop Users 组（以及 OpenSSH Users 组，如果系统里有），密码永不过期。'
    if (Test-ServerOs) { Write-Info 'Windows Server 默认最多 2 人同时在线。' }
    else { Write-Info 'Windows 11 同一时刻只允许 1 个交互式会话：后登录的用户会把前一个用户的会话断开。' }
    Write-Info '此项不在菜单 R 的撤回范围内，删除用户请手动操作。'
    # 较新的 OpenSSH 默认配置只允许 administrators 和 "OpenSSH Users" 组登录；系统里没有这个组时跳过
    $sshGroup = Get-LocalGroup -Name 'OpenSSH Users' -ErrorAction SilentlyContinue

    while ($true) {
        $name = ([string](Read-Host '  用户名（直接回车结束）')).Trim()
        if ($name -eq '') { break }
        if ($name -notmatch '^[^"/\\\[\]:;|=,+*?<>@\s]{1,20}$' -or $name.EndsWith('.')) {
            Write-Note '用户名不合法：最长 20 个字符，不能以句点结尾，也不能包含空格和 " / \ [ ] : ; | = , + * ? < > @'
            continue
        }
        try {
            if (Get-LocalUser -Name $name -ErrorAction SilentlyContinue) { Write-Info '用户已存在，只补充组成员。' }
            else {
                $password = Read-NewPassword
                New-LocalUser -Name $name -Password $password -PasswordNeverExpires -AccountNeverExpires | Out-Null
            }
            $groups = @($SidUsers, $SidRdpUsers)
            if ($sshGroup) { $groups += $sshGroup.SID.Value }
            $makeAdmin = Read-YesNo '  授予管理员权限？' $false
            if ($makeAdmin) { $groups += $SidAdmins }
            foreach ($groupSid in $groups) {
                try { Add-LocalGroupMember -SID $groupSid -Member $name -ErrorAction Stop }
                catch {
                    # 已是成员则忽略
                    if ($_.FullyQualifiedErrorId -notlike 'MemberExists*') { throw }
                }
            }
            Write-Ok ('用户 "{0}" 已就绪（{1}）。' -f $name, $(if ($makeAdmin) { '管理员' } else { '标准用户' }))
        }
        catch {
            Write-Fail ('处理用户 "{0}" 失败：{1}' -f $name, $_.Exception.Message)
            Write-Info '若提示密码不符合要求：需包含大写/小写/数字/符号中的至少三类，且不能包含用户名。'
        }
    }
}

# ---------------------------------------------------------------------------
# 6) 内存与系统占用
# ---------------------------------------------------------------------------
function Get-DefenderScanSettings {
    $settings = [ordered]@{ ScanAvgCPULoadFactor = $null; EnableLowCpuPriority = $null }
    try {
        $preference = Get-MpPreference -ErrorAction Stop
        $settings.ScanAvgCPULoadFactor = [int]$preference.ScanAvgCPULoadFactor
        $settings.EnableLowCpuPriority = [bool]$preference.EnableLowCpuPriority
    }
    catch { }
    return $settings
}

function Step-Memory {
    Write-Title '内存与系统占用：分页文件 / 内存压缩 / 后台服务'

    # --- 分页文件（相当于 Linux 的 swap）：初始 = 物理内存（2~16 GB），最大 = 2 倍（4~32 GB），系统盘至少留 8 GB ---
    $drive = $env:SystemDrive
    $ramMb = [int][Math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1MB)
    $freeMb = [int][Math]::Floor((Get-CimInstance Win32_LogicalDisk -Filter ("DeviceID='{0}'" -f $drive)).FreeSpace / 1MB)
    # 系统盘上现有的分页文件会被新设置取代，它占的空间可以重新计入预算
    $usage = Get-CimInstance Win32_PageFileUsage | Where-Object { $_.Name -like ('{0}*' -f $drive) } | Measure-Object -Property AllocatedBaseSize -Sum
    $budgetMb = $freeMb + [int]$usage.Sum - 8192
    $maximum = [Math]::Min($budgetMb, [Math]::Min(32768, [Math]::Max(4096, 2 * $ramMb)))
    $initial = [Math]::Min($maximum, [Math]::Min(16384, [Math]::Max(2048, $ramMb)))
    $entry = '{0}\pagefile.sys {1} {2}' -f $drive, $initial, $maximum
    $paging = @(Get-RegValue $MemoryKey 'PagingFiles' | Where-Object { $_ })
    if ($budgetMb -lt 1024) { Write-Note ('系统盘可用空间不足（{0} MB），跳过分页文件设置。' -f $freeMb) }
    elseif ($paging -contains $entry) { Write-Ok ('分页文件已是 {0}。' -f $entry) }
    else {
        # 保留其他盘上已有的分页文件设置，只替换系统盘和"自动管理"(?:\pagefile.sys) 条目
        $others = @($paging | Where-Object { $_ -notmatch '^\?:' -and -not $_.StartsWith($drive, [StringComparison]::OrdinalIgnoreCase) })
        Set-Reg $MemoryKey 'PagingFiles' ([string[]](@($entry) + $others)) 'MultiString'
        $script:RebootNeeded = $true
        Write-Ok ('分页文件已设为初始 {0} MB、最大 {1} MB（物理内存 {2} MB），重启后生效。' -f $initial, $maximum, $ramMb)
    }

    # --- 内存压缩：Server 默认关闭（Windows 11 默认已开）；用少量 CPU 换内存，由 SysMain 服务承载 ---
    try {
        if ((Get-MMAgent -ErrorAction Stop).MemoryCompression) { Write-Ok '内存压缩已启用。' }
        else {
            Set-Service -Name SysMain -StartupType Automatic
            Start-Service -Name SysMain -ErrorAction SilentlyContinue
            Enable-MMAgent -MemoryCompression
            $script:RebootNeeded = $true
            Write-Ok '已启用内存压缩，重启后生效。'
        }
    }
    catch { Write-Note ('内存压缩：无法查询或启用，已跳过 - {0}' -f $_.Exception.Message) }

    # --- 后台服务：普通服务通过服务管理器禁用；"按用户服务"改的是模板，已登录用户的实例到重启后消失 ---
    $disabled = @()
    foreach ($name in $SlimServices) {
        $key = '{0}\{1}' -f $ServicesKey, $name
        $start = Get-RegValue $key 'Start'
        if ($null -eq $start -or $start -eq 4) { continue }
        Set-Service -Name $name -StartupType Disabled -ErrorAction SilentlyContinue
        Set-Reg $key 'Start' 4
        Get-Service -Name $name, ('{0}_*' -f $name) -ErrorAction SilentlyContinue |
            Where-Object { $_.Status -eq 'Running' } |
            Stop-Service -Force -ErrorAction SilentlyContinue
        $disabled += $name
    }
    if ($disabled.Count -eq 0) { Write-Ok '遥测、地图和同步类后台服务均已禁用或不存在。' }
    else { Write-Ok ('已禁用后台服务：{0}' -f ($disabled -join ', ')) }

    # --- 服务器管理器：默认每个管理员登录都会自动打开，单个实例就要占用上百 MB ---
    if (-not (Test-ServerOs)) { Write-Info '客户端系统没有服务器管理器，跳过。' }
    elseif (Set-RegIfNeeded $ServerManagerPolicyKey 'DoNotOpenAtLogon' 1) { Write-Ok '服务器管理器不再随管理员登录自动打开。' }
    else { Write-Ok '服务器管理器已设为登录时不自动打开。' }

    # --- Defender：保留实时防护，只限制扫描对 CPU 的占用 ---
    $defender = Get-DefenderScanSettings
    if ($null -eq $defender.ScanAvgCPULoadFactor) { Write-Info 'Defender 不可用，跳过扫描限制。' }
    elseif ($defender.ScanAvgCPULoadFactor -le 20 -and $defender.EnableLowCpuPriority) { Write-Ok 'Defender 扫描的 CPU 占用已受限。' }
    else {
        Set-MpPreference -ScanAvgCPULoadFactor 20 -EnableLowCpuPriority $true
        Write-Ok 'Defender 扫描的 CPU 占用上限已设为 20%，并以低优先级运行。'
    }
}

# ---------------------------------------------------------------------------
# 7) 浏览器
# ---------------------------------------------------------------------------
function Step-Browser {
    Write-Title '浏览器：Edge 去广告与推荐、降低内存占用'
    Set-RegGroup 'Edge 广告与推荐' $EdgePolicyKey $EdgeUiPolicies
    Set-RegGroup 'Edge 内存占用' $EdgePolicyKey $EdgeMemoryPolicies
    Write-Info '以组策略方式写入，对本机所有用户生效；重启 Edge 后可在 edge://policy 查看。'
}

# ---------------------------------------------------------------------------
# 8) 其他
# ---------------------------------------------------------------------------
function Get-PowerScheme {
    $out = Invoke-Native 'powercfg.exe' @('/getactivescheme') -IgnoreExitCode
    if ($out -match '[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}') { return $Matches[0].ToLower() }
    return $null
}

function Step-Tweaks {
    Write-Title '其他：防火墙基线 / SMB 入站 / 电源计划'

    # --- 防火墙基线（Server 默认即为全部启用、入站默认拒绝；封禁守护依赖防火墙处于开启状态）---
    $weak = @(Get-NetFirewallProfile | Where-Object { [string]$_.Enabled -ne 'True' -or [string]$_.DefaultInboundAction -eq 'Allow' })
    if ($weak.Count -eq 0) { Write-Ok '防火墙已在所有配置文件上启用且默认拒绝入站。' }
    else {
        # 启用前先确保已配置的端口与当前实际监听的 RDP 端口均有放行规则，避免把自己挡在外面
        if ((Get-RegValue $TsKey 'fDenyTSConnections') -eq 0) {
            $curRdpPort = Get-RdpPort
            if ($curRdpPort -ne 3389) { Set-RdpFirewall $curRdpPort | Out-Null }
            if ((Test-Listening $RdpPort) -and $curRdpPort -ne $RdpPort) { Set-RdpFirewall $RdpPort | Out-Null }
            if ((Test-Listening 3389) -and -not (Test-Rdp3389Allowed)) {
                Set-FwAllowRule 'SrvSetup-RDP-3389-TCP' 'Remote Desktop (temporary TCP 3389)' 'TCP' @(3389)
                Set-FwAllowRule 'SrvSetup-RDP-3389-UDP' 'Remote Desktop (temporary UDP 3389)' 'UDP' @(3389)
                Write-Note '检测到 3389 端口正在监听但系统未启用 3389 放行规则，已临时添加 SrvSetup-RDP-3389-* 防止当前连接中断（重启改用新端口后可在菜单 R 中清理）。'
            }
        }
        $sshd = Get-Service -Name sshd -ErrorAction SilentlyContinue
        if ($sshd -and $sshd.Status -eq 'Running') { Set-FwAllowRule 'SrvSetup-SSH-TCP' 'OpenSSH Server (TCP)' 'TCP' (Get-SshPort) }
        Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow
        Write-Ok ('防火墙原先在 {0} 配置文件上未启用或放开了入站，现已启用并默认拒绝入站。' -f (($weak | ForEach-Object { $_.Name }) -join '/'))
    }

    # --- 公网上 445 端口是常见攻击入口 ---
    $shareRules = @(foreach ($group in $FwFileSharing, $FwNetDiscovery) {
            Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue |
                Where-Object { $_.Direction -eq 'Inbound' -and [string]$_.Enabled -eq 'True' }
        })
    if ($shareRules.Count -eq 0) { Write-Ok '"文件和打印机共享"与"网络发现"的入站规则均未启用。' }
    else {
        $shareRules | Disable-NetFirewallRule
        Write-Ok ('已关闭"文件和打印机共享 (SMB 445)"与"网络发现"中的 {0} 条入站规则。' -f $shareRules.Count)
    }

    # --- 电源计划：Server 默认为"平衡" ---
    if ((Get-PowerScheme) -eq $HighPerformanceScheme) { Write-Ok '已在使用高性能电源计划。' }
    else {
        Invoke-Native 'powercfg.exe' @('/setactive', $HighPerformanceScheme) -IgnoreExitCode | Out-Null
        if ((Get-PowerScheme) -eq $HighPerformanceScheme) { Write-Ok '已切换到高性能电源计划。' }
        else { Write-Note '此系统没有可用的高性能电源计划，已跳过。' }
    }
}

# ---------------------------------------------------------------------------
# 状态
# ---------------------------------------------------------------------------
function Show-Status {
    Write-Title '当前状态'
    $row = '  {0,-24}{1}'
    $os = Get-CimInstance Win32_OperatingSystem
    $sessions = if (Test-ServerOs) { '最多 2 个并发会话' } else { '同一时刻 1 个会话' }
    Write-Host ($row -f '系统', ('{0} (build {1})，{2}' -f $os.Caption, $os.BuildNumber, $sessions))

    $port = Get-RdpPort
    Write-Host ($row -f '远程桌面', $(if ((Get-RegValue $TsKey 'fDenyTSConnections') -eq 0) { '已启用' } else { '未启用' }))
    Write-Host ($row -f 'RDP 端口', ('{0}（{1}）' -f $port, $(if (Test-Listening $port) { '监听中' } else { '未监听，需重启' })))
    Write-Host ($row -f 'NLA', $(if ((Get-RegValue $RdpKey 'UserAuthentication') -eq 1) { '强制' } else { '未强制' }))

    $policy = Get-SecPolicy
    Write-Host ($row -f '账户锁定', $(if ($policy['LockoutBadCount'] -eq '0') { '已关闭' } else { '{0} 次失败后锁定' -f $policy['LockoutBadCount'] }))
    Write-Host ($row -f '密码过期', $(if ($policy['MaximumPasswordAge'] -eq '-1') { '永不过期' } else { '{0} 天' -f $policy['MaximumPasswordAge'] }))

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

    $ramMb = [int][Math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1MB)
    Write-Host ($row -f '物理内存', ('{0} MB，可用 {1} MB' -f $ramMb, [int][Math]::Round($os.FreePhysicalMemory / 1KB)))
    $paging = @(Get-RegValue $MemoryKey 'PagingFiles' | Where-Object { $_ })
    Write-Host ($row -f '分页文件设置', $(if ($paging.Count) { $paging -join '；' } else { '无' }))
    try { Write-Host ($row -f '内存压缩', $(if ((Get-MMAgent -ErrorAction Stop).MemoryCompression) { '启用' } else { '未启用' })) }
    catch { }
    $edgeCount = @(Get-Item -Path $EdgePolicyKey -ErrorAction SilentlyContinue | ForEach-Object { $_.Property }).Count
    Write-Host ($row -f 'Edge 策略', ('已设置 {0} 项' -f $edgeCount))
    Write-Host ($row -f '界面语言 / 系统区域', ('{0} / {1}' -f (Get-UICulture).Name, (Get-WinSystemLocale).Name))

    try {
        $members = @(Get-LocalGroupMember -SID $SidRdpUsers | ForEach-Object { $_.Name })
        Write-Host ($row -f 'Remote Desktop Users', $(if ($members.Count) { $members -join ', ' } else { '（空，仅管理员可登录）' }))
    }
    catch { }
    $firewall = @(Get-NetFirewallProfile | ForEach-Object { '{0}={1}' -f $_.Name, $(if ([string]$_.Enabled -eq 'True') { '开' } else { '关' }) })
    Write-Host ($row -f '防火墙', ($firewall -join '  '))
}

# ---------------------------------------------------------------------------
# 原始配置快照与逐条撤回
# ---------------------------------------------------------------------------
# 首次运行时，把本脚本会改动的每一项的当前值记录到 baseline.json（之后不再覆盖）。
# 菜单 R 把"当前值"与"原始值"逐项比对，列出有差异的项目，可逐条恢复。
# 语言和新建用户不在其中，需手动恢复。
#
# 每个撤回项：Id / Name / Note（可选）
#   Get  { param($src) }             读取当前值，返回有序字典（可序列化为 JSON）
#   Set  { param($original, $src) }  恢复为原始值；返回 $false 表示未执行
#   Show { param($value) }           可选：把值格式化成一行文字

function ConvertTo-Snapshot($Value) {
    return ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $Value -Depth 8 -Compress)
}

# 只比较双方都有的属性：旧版本脚本生成的 baseline.json 里字段可能更多或更少
function Test-UndoEqual($Current, $Original) {
    $a = [ordered]@{}
    $b = [ordered]@{}
    foreach ($p in $Current.PSObject.Properties) {
        if ($null -ne $Original.PSObject.Properties[$p.Name]) {
            $a[$p.Name] = $p.Value
            $b[$p.Name] = $Original.($p.Name)
        }
    }
    return ((ConvertTo-Json -InputObject $a -Depth 8 -Compress) -ceq (ConvertTo-Json -InputObject $b -Depth 8 -Compress))
}

function Format-UndoValue($Value) {
    $parts = foreach ($p in $Value.PSObject.Properties) {
        $v = $p.Value
        $text = if ($null -eq $v) { '未设置' } elseif ($v -is [array]) { '[' + ($v -join ', ') + ']' } else { [string]$v }
        '{0}={1}' -f $p.Name, $text
    }
    $line = @($parts) -join '，'
    if ($line.Length -gt 110) { $line = $line.Substring(0, 107) + '...' }
    return $line
}

# --- 通用的读取 / 恢复实现 ---
# 注册表值：$src.Specs 是若干 @{ Path; Name; Type; Label（可选，结果里的键名）; KeepIfMissing（可选）}
$RegGet = {
    param($src)
    $value = [ordered]@{}
    foreach ($spec in $src.Specs) {
        $label = if ($spec.Label) { $spec.Label } else { $spec.Name }
        $value[$label] = Get-RegValue $spec.Path $spec.Name
    }
    $value
}
$RegSet = {
    param($original, $src)
    foreach ($spec in $src.Specs) {
        $label = if ($spec.Label) { $spec.Label } else { $spec.Name }
        if ($null -eq $original.PSObject.Properties[$label]) { continue }      # 原始记录里没有这一项
        $value = $original.$label
        if ($null -eq $value) {
            # KeepIfMissing：原始值读不到时不删除（例如服务的 Start 值，删掉会损坏服务）
            if (-not $spec.KeepIfMissing) { Remove-ItemProperty -Path $spec.Path -Name $spec.Name -ErrorAction SilentlyContinue }
        }
        elseif ($spec.Type -eq 'MultiString') { Set-Reg $spec.Path $spec.Name ([string[]]@($value)) 'MultiString' }
        else { Set-Reg $spec.Path $spec.Name $value $spec.Type }
    }
}
$PolicyShow = {
    param($value)
    $all = @($value.PSObject.Properties)
    '{0} 项策略中已设置 {1} 项' -f $all.Count, @($all | Where-Object { $null -ne $_.Value }).Count
}
function New-PolicySpecs([string]$Path, [System.Collections.IDictionary]$Values) {
    return @(foreach ($name in $Values.Keys) { @{ Path = $Path; Name = $name; Type = 'DWord' } })
}

# 本地安全策略：$src.PolicyKeys 是 secedit 里的键名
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

# 内置防火墙规则组中各规则的启用状态
$FwStateGet = {
    param($src)
    $byName = @{}
    foreach ($rule in @(Get-NetFirewallRule -Group $src.Group -ErrorAction SilentlyContinue)) { $byName[$rule.Name] = [string]$rule.Enabled }
    $names = [string[]]@($byName.Keys)
    [Array]::Sort($names, [StringComparer]::Ordinal)      # 排序不能受显示语言影响
    $value = [ordered]@{}
    foreach ($name in $names) { $value[$name] = $byName[$name] }
    $value
}
$FwStateSet = {
    param($original, $src)
    foreach ($p in $original.PSObject.Properties) {
        Set-NetFirewallRule -Name $p.Name -Enabled $p.Value -ErrorAction SilentlyContinue
    }
}
$FwStateShow = {
    param($value)
    $all = @($value.PSObject.Properties)
    '{0} 条规则，其中 {1} 条启用' -f $all.Count, @($all | Where-Object { $_.Value -eq 'True' }).Count
}
$FileShow = {
    param($value)
    if ($null -eq $value.Content) { return '（文件不存在）' }
    '{0} 行' -f @(([string]$value.Content) -split "`n" | Where-Object { $_.Trim() }).Count
}

# --- 可撤回项清单（顺序即菜单 R 中的显示顺序）---
$UndoItems = @(
    # ---- 远程桌面 ----
    [pscustomobject]@{
        Id = 'rdp.enabled'; Name = '远程桌面开关 (fDenyTSConnections：0=启用 1=禁用)'
        Specs = @(@{ Path = $TsKey; Name = 'fDenyTSConnections'; Type = 'DWord' })
        Get = $RegGet; Set = $RegSet
    }
    [pscustomobject]@{
        Id = 'rdp.port'; Name = 'RDP 端口'
        Note = '重启后生效；重启前请确认 VPS 安全组也放行了原端口'
        Specs = @(@{ Path = $RdpKey; Name = 'PortNumber'; Type = 'DWord' })
        Get = $RegGet
        Set = { param($original, $src) & $RegSet $original $src; $script:RebootNeeded = $true }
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
        # 后两项现在的脚本不再设置；保留在这里，旧版本脚本设置过的会话超时仍可撤回
        Id = 'rdp.session'; Name = 'RDP 会话策略 (连接保活 / 会话超时)'
        Specs = @(
            @{ Path = $TsPolicyKey; Name = 'KeepAliveEnable'; Type = 'DWord' }
            @{ Path = $TsPolicyKey; Name = 'KeepAliveInterval'; Type = 'DWord' }
            @{ Path = $TsPolicyKey; Name = 'MaxIdleTime'; Type = 'DWord' }
            @{ Path = $TsPolicyKey; Name = 'MaxDisconnectionTime'; Type = 'DWord' }
        )
        Get = $RegGet; Set = $RegSet
    }

    # ---- 账户与防爆破 ----
    [pscustomobject]@{
        Id = 'sec.lockout'; Name = '账户锁定策略 (阈值 / 计数重置分钟 / 锁定分钟)'
        PolicyKeys = @('LockoutBadCount', 'ResetLockoutCount', 'LockoutDuration')
        Get = $SecGet; Set = $SecSet
    }
    [pscustomobject]@{
        Id = 'sec.maxage'; Name = '密码最长使用期限 (天，-1 = 永不过期)'
        PolicyKeys = @('MaximumPasswordAge')
        Get = $SecGet; Set = $SecSet
    }
    [pscustomobject]@{
        Id = 'sec.audit'; Name = '登录审核策略 (0 不审核 / 1 成功 / 2 失败 / 3 成功和失败)'
        Get = { param($src) [ordered]@{ Logon = Get-LogonAuditSetting } }
        Set = {
            param($original, $src)
            $n = [int]$original.Logon
            $success = if ($n -band 1) { 'enable' } else { 'disable' }
            $failure = if ($n -band 2) { 'enable' } else { 'disable' }
            Invoke-Native 'auditpol.exe' @('/set', ('/subcategory:{0}' -f $LogonAuditGuid), ('/success:{0}' -f $success), ('/failure:{0}' -f $failure)) | Out-Null
        }
    }
    [pscustomobject]@{
        Id = 'guard.installed'; Name = 'IP 封禁守护 (计划任务 + 封禁规则 + 守护目录)'
        Get = { param($src) [ordered]@{ Installed = [bool]((Get-ScheduledTask -TaskName $GuardTask -ErrorAction SilentlyContinue) -or (Test-Path $GuardScript)) } }
        Set = {
            param($original, $src)
            if ($original.Installed) { return $false }
            Unregister-ScheduledTask -TaskName $GuardTask -Confirm:$false -ErrorAction SilentlyContinue
            Get-NetFirewallRule -Name 'ServerGuard-Block-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
            if (Test-Path $GuardDir) { Remove-Item -Path $GuardDir -Recurse -Force }
        }
    }

    # ---- OpenSSH ----
    [pscustomobject]@{
        Id = 'ssh.installed'; Name = 'sshd 服务的启动方式与运行状态'
        Get = {
            param($src)
            $service = Get-Service -Name sshd -ErrorAction SilentlyContinue
            $startType = if ($service) { [string]$service.StartType } else { $null }
            [ordered]@{ Installed = [bool]$service; StartType = $startType; Running = [bool]($service -and $service.Status -eq 'Running') }
        }
        Set = {
            param($original, $src)
            if (-not $original.Installed -or -not (Get-Service -Name sshd -ErrorAction SilentlyContinue)) {
                Write-Note '首次运行时系统里没有 sshd 服务；如需卸载 OpenSSH Server，请在"可选功能"中手动操作。'
                return $false
            }
            Set-Service -Name sshd -StartupType $original.StartType
            if ($original.Running) { Start-Service sshd } else { Stop-Service sshd -Force }
        }
    }
    [pscustomobject]@{
        Id = 'ssh.config'; Name = 'sshd_config (端口、密码登录)'
        Get = { param($src) [ordered]@{ Content = Get-TextFile $SshdConfig } }
        Set = {
            param($original, $src)
            $service = Get-Service -Name sshd -ErrorAction SilentlyContinue
            if ($null -eq $original.Content) {
                # 首次运行时 sshd 还没启动过、配置文件尚不存在：停止服务、恢复原启动方式并删除文件
                # （不恢复启动方式的话，重启后 sshd 会带着默认配置在 22 端口启动）
                if ($service) {
                    Stop-Service sshd -Force -ErrorAction SilentlyContinue
                    $originalService = $script:Baseline.Items['ssh.installed']
                    if ($originalService -and $originalService.StartType) { Set-Service -Name sshd -StartupType $originalService.StartType }
                }
                Remove-Item -LiteralPath $SshdConfig -Force -ErrorAction SilentlyContinue
                Write-Info '已停止 sshd、恢复其原启动方式并删除 sshd_config（下次启动 sshd 时会重新生成默认配置）。'
                return
            }
            [IO.File]::WriteAllText($SshdConfig, [string]$original.Content, (New-Object Text.UTF8Encoding $false))
            $port = Get-SshPort
            if (Get-NetFirewallRule -Name 'SrvSetup-SSH-TCP' -ErrorAction SilentlyContinue) {
                Set-FwAllowRule 'SrvSetup-SSH-TCP' ('OpenSSH Server (TCP {0})' -f $port) 'TCP' @($port)
            }
            if ($service -and $service.Status -eq 'Running') { Restart-Service sshd -Force }
            Write-Info ('sshd 现在使用端口 {0}。' -f $port)
        }
        Show = $FileShow
    }
    [pscustomobject]@{
        Id = 'ssh.adminkeys'; Name = '管理员 SSH 公钥文件 (administrators_authorized_keys)'
        Get = { param($src) [ordered]@{ Content = Get-TextFile $SshAdminKeys } }
        Set = {
            param($original, $src)
            if ($null -eq $original.Content) { Remove-Item -LiteralPath $SshAdminKeys -Force -ErrorAction SilentlyContinue; return }
            [IO.File]::WriteAllText($SshAdminKeys, [string]$original.Content, (New-Object Text.UTF8Encoding $false))
            Invoke-Native 'icacls.exe' @($SshAdminKeys, '/inheritance:r', '/grant', ('*{0}:F' -f $SidAdmins), '/grant', '*S-1-5-18:F') | Out-Null
        }
        Show = $FileShow
    }
    [pscustomobject]@{
        Id = 'ssh.shell'; Name = 'SSH 默认 Shell'
        Specs = @(@{ Path = $OpenSshKey; Name = 'DefaultShell'; Type = 'String' })
        Get = $RegGet; Set = $RegSet
    }

    # ---- 内存与系统占用 ----
    [pscustomobject]@{
        Id = 'mem.pagefile'; Name = '分页文件设置'
        Note = '重启后生效'
        Specs = @(@{ Path = $MemoryKey; Name = 'PagingFiles'; Type = 'MultiString'; KeepIfMissing = $true })
        Get = $RegGet
        Set = { param($original, $src) & $RegSet $original $src; $script:RebootNeeded = $true }
    }
    [pscustomobject]@{
        Id = 'mem.compression'; Name = '内存压缩与 SysMain 服务启动方式'
        Note = '重启后生效'
        Get = {
            param($src)
            $enabled = $null
            try { $enabled = [bool](Get-MMAgent -ErrorAction Stop).MemoryCompression } catch { }
            [ordered]@{ MemoryCompression = $enabled; SysMainStart = Get-RegValue ('{0}\SysMain' -f $ServicesKey) 'Start' }
        }
        Set = {
            param($original, $src)
            if ($null -ne $original.MemoryCompression) {
                if ($original.MemoryCompression) { Enable-MMAgent -MemoryCompression } else { Disable-MMAgent -MemoryCompression }
            }
            if ($null -ne $original.SysMainStart) { Set-Reg ('{0}\SysMain' -f $ServicesKey) 'Start' ([int]$original.SysMainStart) }
            $script:RebootNeeded = $true
        }
    }
    [pscustomobject]@{
        Id = 'svc.slim'; Name = '后台服务的启动方式 (2=自动 3=手动 4=禁用)'
        Note = '重启后服务按原启动方式运行'
        Specs = @(foreach ($serviceName in $SlimServices) {
                @{ Path = ('{0}\{1}' -f $ServicesKey, $serviceName); Name = 'Start'; Label = $serviceName; Type = 'DWord'; KeepIfMissing = $true }
            })
        Get = $RegGet
        Set = { param($original, $src) & $RegSet $original $src; $script:RebootNeeded = $true }
    }
    [pscustomobject]@{
        Id = 'servermanager'; Name = '服务器管理器登录时自动打开的策略'
        Specs = @(@{ Path = $ServerManagerPolicyKey; Name = 'DoNotOpenAtLogon'; Type = 'DWord' })
        Get = $RegGet; Set = $RegSet
    }
    [pscustomobject]@{
        Id = 'defender.scan'; Name = 'Defender 扫描的 CPU 占用上限与优先级'
        Get = { param($src) Get-DefenderScanSettings }
        Set = {
            param($original, $src)
            if ($null -eq $original.ScanAvgCPULoadFactor) { return $false }
            Set-MpPreference -ScanAvgCPULoadFactor ([int]$original.ScanAvgCPULoadFactor) -EnableLowCpuPriority ([bool]$original.EnableLowCpuPriority)
        }
    }

    # ---- 浏览器 ----
    [pscustomobject]@{
        Id = 'browser.edge.ui'; Name = 'Edge 策略：广告、推荐与数据上报'
        Specs = @(New-PolicySpecs $EdgePolicyKey $EdgeUiPolicies)
        Get = $RegGet; Set = $RegSet; Show = $PolicyShow
    }
    [pscustomobject]@{
        Id = 'browser.edge.memory'; Name = 'Edge 策略：启动加速、后台常驻、标签页休眠'
        Specs = @(New-PolicySpecs $EdgePolicyKey $EdgeMemoryPolicies)
        Get = $RegGet; Set = $RegSet; Show = $PolicyShow
    }

    # ---- 其他 ----
    [pscustomobject]@{
        Id = 'power'; Name = '电源计划 (GUID)'
        Get = { param($src) [ordered]@{ Scheme = Get-PowerScheme } }
        Set = {
            param($original, $src)
            if (-not $original.Scheme) { return $false }
            Invoke-Native 'powercfg.exe' @('/setactive', [string]$original.Scheme) | Out-Null
        }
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
            param($value)
            @($value.PSObject.Properties | ForEach-Object {
                    '{0}:{1} 入站={2}' -f $_.Name, $(if ($_.Value.Enabled -eq 'True') { '开' } else { '关' }), $_.Value.Inbound
                }) -join '，'
        }
    }
    [pscustomobject]@{
        Id = 'fw.builtin.share'; Name = '防火墙：内置"文件和打印机共享"规则组的启用状态'
        Group = $FwFileSharing
        Get = $FwStateGet; Set = $FwStateSet; Show = $FwStateShow
    }
    [pscustomobject]@{
        Id = 'fw.builtin.discovery'; Name = '防火墙：内置"网络发现"规则组的启用状态'
        Group = $FwNetDiscovery
        Get = $FwStateGet; Set = $FwStateSet; Show = $FwStateShow
    }
    [pscustomobject]@{
        Id = 'fw.rules'; Name = '本脚本创建的防火墙放行规则 (SrvSetup-*)'
        Get = {
            param($src)
            $names = [string[]]@(Get-NetFirewallRule -Name 'SrvSetup-*' -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
            [Array]::Sort($names, [StringComparer]::Ordinal)
            [ordered]@{ Names = $names }
        }
        Set = {
            param($original, $src)
            # 仍在使用的端口对应的规则先不删，否则会把自己挡在外面
            $rdpInUse = ((Get-RdpPort) -eq $RdpPort) -or (Test-Listening $RdpPort)
            $rdp3389InUse = ((Get-RdpPort) -eq 3389) -or (Test-Listening 3389)
            $sshd = Get-Service -Name sshd -ErrorAction SilentlyContinue
            $sshInUse = [bool]($sshd -and $sshd.Status -eq 'Running' -and (Get-SshPort) -eq $SshPort)
            $kept = @()
            foreach ($rule in @(Get-NetFirewallRule -Name 'SrvSetup-*' -ErrorAction SilentlyContinue)) {
                if (@($original.Names) -contains $rule.Name) { continue }
                if (($rule.Name -like 'SrvSetup-RDP-3389-*' -and $rdp3389InUse) -or
                    ($rule.Name -like 'SrvSetup-RDP-*' -and $rule.Name -notlike 'SrvSetup-RDP-3389-*' -and $rdpInUse) -or
                    ($rule.Name -like 'SrvSetup-SSH-*' -and $sshInUse)) {
                    $kept += $rule.Name
                    continue
                }
                Remove-NetFirewallRule -Name $rule.Name
            }
            if ($kept.Count -gt 0) {
                Write-Note ('以下规则对应的端口仍在使用，已保留：{0}。请先撤回 RDP 端口（并重启）或 sshd 配置，再撤回本项。' -f ($kept -join ', '))
                return $false
            }
        }
    }
)

function Initialize-Baseline {
    $isNew = -not (Test-Path $BaselineFile)
    $data = [ordered]@{ Created = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'); Computer = $env:COMPUTERNAME; Items = [ordered]@{} }
    if ($isNew) {
        if (-not (Test-Path $BackupDir)) { New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null }
        Write-Info '首次运行：正在记录原始配置...'
    }
    else {
        $saved = Get-Content $BaselineFile -Raw | ConvertFrom-Json
        $data.Created = $saved.Created
        $data.Computer = $saved.Computer
        foreach ($p in $saved.Items.PSObject.Properties) { $data.Items[$p.Name] = $p.Value }
    }

    # 首次运行记录全部；之后只补录新增的撤回项，已有记录永不覆盖
    $added = 0
    foreach ($item in $UndoItems) {
        if ($data.Items.Contains($item.Id)) { continue }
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
    if ($isNew) { Write-Ok ('原始配置已保存到 {0}（菜单 R 可逐条撤回）。' -f $BaselineFile) }
}

function Get-UndoEntries {
    $entries = New-Object System.Collections.Generic.List[object]
    foreach ($item in $UndoItems) {
        if (-not $script:Baseline.Items.Contains($item.Id)) { continue }
        try {
            $original = $script:Baseline.Items[$item.Id]
            $current = ConvertTo-Snapshot (& $item.Get $item)
            if (Test-UndoEqual $current $original) { continue }
            $show = if ($item.Show) { $item.Show } else { { param($value) Format-UndoValue $value } }
            $entries.Add([pscustomobject]@{
                    Title  = $item.Name
                    From   = [string](& $show $current)
                    To     = [string](& $show $original)
                    Note   = $item.Note
                    Arg    = $original
                    Run    = $item.Set
                    Source = $item
                })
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
        Write-Info ('原始配置文件：{0}；语言和新建用户不在撤回范围内。' -f $BaselineFile)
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
        $raw = ([string](Read-Host '输入要撤回的编号（多个用逗号分隔；回车返回主菜单）')).Trim()
        if ($raw -eq '') { return }

        foreach ($token in @($raw -split '[,，;\s]+' | Where-Object { $_ } | Select-Object -Unique)) {
            $n = 0
            if (-not ([int]::TryParse($token, [ref]$n) -and $n -ge 1 -and $n -le $entries.Count)) {
                Write-Note ('已忽略无效编号：{0}' -f $token)
                continue
            }
            $entry = $entries[$n - 1]
            Invoke-Step $entry.Title {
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
    Write-Host '   Windows VPS：多人远程桌面 配置向导' -ForegroundColor Cyan
    Write-Host '================================================================' -ForegroundColor Cyan
    Write-Host '   1) 系统语言 → 简体中文'
    Write-Host ('   2) 远程桌面：端口 {0} / NLA / 防火墙' -f $RdpPort)
    Write-Host '   3) 防爆破：关闭账户锁定和密码过期 + 失败 IP 自动封禁'
    Write-Host ('   4) OpenSSH Server：启用，端口 {0}，可选管理员公钥' -f $SshPort)
    Write-Host '   5) 新增远程桌面用户'
    Write-Host '   6) 内存与系统占用：分页文件 / 内存压缩 / 后台服务 / Defender 扫描'
    Write-Host '   7) 浏览器：Edge 去广告与推荐、降低内存占用'
    Write-Host '   8) 其他：防火墙基线 / SMB 入站 / 高性能电源计划'
    Write-Host '   A) 依次执行 1 ~ 8'
    Write-Host '   B) 封禁列表 / 解封 IP'
    Write-Host '   R) 撤回更改（与首次运行时记录的原始配置逐项比对，逐条恢复）'
    Write-Host '   S) 查看当前状态'
    Write-Host '   Q) 退出'
    if ($script:RebootNeeded) { Write-Host '   * 有更改需要重启系统后生效' -ForegroundColor Yellow }
}

if (-not $NoAutoRun) {
    $os = Get-CimInstance Win32_OperatingSystem
    if ([int]$os.BuildNumber -lt 26100) {
        Write-Note ('本脚本针对 Windows Server 2025 和 Windows 11 24H2（含 Enterprise LTSC 2024）；当前系统是 {0} (build {1})，部分步骤可能不适用。' -f $os.Caption, $os.BuildNumber)
        if (-not (Read-YesNo '仍要继续？' $false)) { exit }
    }

    # 必须先于任何改动：首次运行时记录原始配置
    Invoke-Step '原始配置' { Initialize-Baseline }
    if (-not $script:Baseline) {
        Write-Note '原始配置记录失败：本次运行所做的更改将无法通过菜单 R 撤回。'
        if (-not (Read-YesNo '仍要继续？' $false)) { exit }
    }

    $steps = [ordered]@{
        '1' = @{ Name = '语言'; Run = { Step-Language } }
        '2' = @{ Name = '远程桌面'; Run = { Step-Rdp } }
        '3' = @{ Name = '防爆破'; Run = { Step-Guard } }
        '4' = @{ Name = 'OpenSSH'; Run = { Step-Ssh } }
        '5' = @{ Name = '用户'; Run = { Step-Users } }
        '6' = @{ Name = '内存与系统占用'; Run = { Step-Memory } }
        '7' = @{ Name = '浏览器'; Run = { Step-Browser } }
        '8' = @{ Name = '其他'; Run = { Step-Tweaks } }
        'B' = @{ Name = '封禁管理'; Run = { Step-GuardManage } }
        'R' = @{ Name = '撤回'; Run = { Step-Undo } }
        'S' = @{ Name = '状态'; Run = { Show-Status } }
    }
    while ($true) {
        Show-Menu
        $raw = Read-Host '请选择'
        if ($null -eq $raw) { break }                     # 输入流结束
        $choice = $raw.Trim().ToUpper()
        if ($choice -eq 'Q') { break }
        elseif ($choice -eq 'A') {
            foreach ($key in '1', '2', '3', '4', '5', '6', '7', '8', 'S') { Invoke-Step $steps[$key].Name $steps[$key].Run }
        }
        elseif ($steps.Contains($choice)) { Invoke-Step $steps[$choice].Name $steps[$choice].Run }
        else { Write-Note '无效的选项。' }
    }

    if ($script:RebootNeeded) {
        Write-Host ''
        if ((Get-RdpPort) -ne 3389 -and -not (Test-Listening (Get-RdpPort))) {
            Write-Note ('重启后远程桌面将改用端口 {0}：请先确认安全组已放行，再用 "IP:{0}" 连接。' -f (Get-RdpPort))
        }
        if (Read-YesNo '有更改需要重启系统才能生效，现在重启？' $false) { Restart-Computer -Force }
    }
}
