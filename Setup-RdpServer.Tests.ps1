#Requires -Version 5.1
<#
.SYNOPSIS
    Automated Pester test suite for Setup-RdpServer.ps1 and embedded ServerGuard (guard.ps1).
#>

$script:RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$script:MainScript = Join-Path $script:RepoRoot 'Setup-RdpServer.ps1'

. $script:MainScript -NoAutoRun

Describe 'Setup-RdpServer File & Static Integrity' {
    It 'preserves UTF-8 with BOM encoding on Setup-RdpServer.ps1' {
        $bytes = [IO.File]::ReadAllBytes($script:MainScript)
        $bytes[0] | Should Be 239
        $bytes[1] | Should Be 187
        $bytes[2] | Should Be 191
    }

    It 'uses CRLF line endings exclusively on Setup-RdpServer.ps1' {
        $bytes = [IO.File]::ReadAllBytes($script:MainScript)
        $text = [Text.Encoding]::UTF8.GetString($bytes, 3, $bytes.Length - 3)
        ([regex]::Matches($text, '(?<!\r)\n')).Count | Should Be 0
    }

    It 'parses Setup-RdpServer.ps1 and embedded GuardSource with zero AST syntax errors' {
        $errors = $null; $tokens = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile($script:MainScript, [ref]$tokens, [ref]$errors)
        $errors.Count | Should Be 0

        $gErrors = $null; $gTokens = $null
        [void][System.Management.Automation.Language.Parser]::ParseInput($GuardSource, [ref]$gTokens, [ref]$gErrors)
        $gErrors.Count | Should Be 0
    }

    It 'defines unique IDs and handlers for all UndoItems and omits deprecated PromotionalTabsEnabled' {
        $ids = @($UndoItems | ForEach-Object { $_.Id })
        ($ids | Select-Object -Unique).Count | Should Be $UndoItems.Count
        foreach ($item in $UndoItems) {
            [string]::IsNullOrWhiteSpace($item.Name) | Should Be $false
            [bool]($item.Get -or $item.Expand) | Should Be $true
            [bool]($item.Set -or $item.Expand) | Should Be $true
        }
        $EdgeUiPolicies.Contains('PromotionalTabsEnabled') | Should Be $false
        $ChromePolicies.Contains('PromotionalTabsEnabled') | Should Be $false
    }
}

Describe 'Input, IP, and CIDR Helpers' {
    It 'validates canonical IPv4/IPv6 addresses and CIDRs while rejecting partial, octal, wildcard, and scoped tokens' {
        Test-AddressToken '203.0.113.5' | Should Be $true
        Test-AddressToken '198.51.100.0/24' | Should Be $true
        Test-AddressToken '2001:db8::1' | Should Be $true
        Test-AddressToken '2001:db8::/32' | Should Be $true

        Test-AddressToken '1.2.3' | Should Be $false
        Test-AddressToken '192.168.1/24' | Should Be $false
        Test-AddressToken '010.0.0.1' | Should Be $false
        Test-AddressToken '0.0.0.0' | Should Be $false
        Test-AddressToken '0.0.0.0/0' | Should Be $false
        Test-AddressToken '::/0' | Should Be $false
        Test-AddressToken '203.0.113.5/0' | Should Be $false
        Test-AddressToken '203.0.113.5/33' | Should Be $false
        Test-AddressToken '2001:db8::/129' | Should Be $false
        Test-AddressToken 'fe80::1%12' | Should Be $false
        Test-AddressToken '::ffff:203.0.113.5' | Should Be $false
    }

    It 'matches CIDRs accurately including IPv4-mapped IPv6 addresses' {
        $v4 = [Net.IPAddress]::Parse('203.0.113.42')
        $mapped = [Net.IPAddress]::Parse('::ffff:203.0.113.42')
        $v6 = [Net.IPAddress]::Parse('2001:db8:abcd::99')

        Test-IpInCidr $v4 '203.0.113.0/24' | Should Be $true
        Test-IpInCidr $v4 '203.0.114.0/24' | Should Be $false
        Test-IpInCidr $mapped '203.0.113.0/24' | Should Be $true
        Test-IpInCidr $v4 '::ffff:203.0.113.42' | Should Be $true
        Test-IpInCidr $v6 '2001:db8:abcd::/48' | Should Be $true
        Test-IpInCidr $v6 '2001:db8:abce::/48' | Should Be $false
        Test-IpInCidr $v4 'bad/cidr/value' | Should Be $false

        Test-IpAllowed '203.0.113.42' @('198.51.100.0/24', '203.0.113.0/24') | Should Be $true
        Test-IpAllowed '203.0.113.42' @('198.51.100.0/24') | Should Be $false
        Test-IpAllowed '203.0.113.42' @() | Should Be $true
    }

    It 'converts firewall subnet-mask tokens and canonicalizes client IPs' {
        ConvertFrom-FwAddressToken '198.51.100.0/255.255.255.0' | Should Be '198.51.100.0/24'
        ConvertFrom-FwAddressToken '203.0.113.5/255.255.255.255' | Should Be '203.0.113.5'
        ConvertFrom-FwAddressToken 'Any' | Should Be $null
        ConvertFrom-FwAddressToken '*' | Should Be $null

        ConvertTo-CanonicalIp '::ffff:203.0.113.5' | Should Be '203.0.113.5'
        ConvertTo-CanonicalIp '127.0.0.1' | Should Be $null
        ConvertTo-CanonicalIp '::1' | Should Be $null
        ConvertTo-CanonicalIp 'fe80::1' | Should Be $null
        ConvertTo-CanonicalIp '0.0.0.0' | Should Be $null
    }

    It 'handles EOF in Read-Line and preserves/clears current list in Read-AddressList' {
        Mock Read-Host { return $null }
        (Read-Line 'prompt' -AllowEof) | Should Be $null
        { Read-Line 'prompt' } | Should Throw

        # Invoke-Step catches OperationCanceledException without failing
        Mock Write-Fail { throw 'Write-Fail should not be called on cancellation' }
        Invoke-Step 'TestCancel' { [void](Read-Line 'prompt') }

        Mock Read-Host { return '   ' }
        $kept = @(Read-AddressList 'prompt' @('203.0.113.5'))
        $kept.Count | Should Be 1
        $kept[0] | Should Be '203.0.113.5'

        Mock Read-Host { return '*' }
        $cleared = @(Read-AddressList 'prompt' @('203.0.113.5'))
        $cleared.Count | Should Be 0
    }
}

Describe 'Registry, Firewall Security, and Undo Logic' {
    It 'writes registry values idempotently for DWord, String, and MultiString' {
        $testKey = 'HKCU:\Software\SrvSetupPesterTest_' + [guid]::NewGuid().ToString('N')
        try {
            (Set-RegIfNeeded $testKey 'Flag' 1 'DWord') | Should Be $true
            (Set-RegIfNeeded $testKey 'Flag' 1 'DWord') | Should Be $false
            (Set-RegIfNeeded $testKey 'Flag' 2 'DWord') | Should Be $true

            (Set-RegIfNeeded $testKey 'Items' @('a', 'b') 'MultiString') | Should Be $true
            (Set-RegIfNeeded $testKey 'Items' @('a', 'b') 'MultiString') | Should Be $false
            (Set-RegIfNeeded $testKey 'Items' @('a', 'c') 'MultiString') | Should Be $true
        }
        finally {
            Remove-Item -Path $testKey -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    Context 'Sync-BuiltinRdpFirewall' {
        It 'disables built-in RDP 3389 rules when port 3389 has a source IP restriction' {
            $script:disabledGroups = @()
            function Get-NetFirewallRule {
                param($Name, $Group, $ErrorAction)
                if ($Group -eq $FwRdpBuiltin) { return @([pscustomobject]@{ Name = 'RemoteDesktop-UserMode-In-TCP'; Group = $Group }) }
                return $null
            }
            function Disable-NetFirewallRule {
                param([Parameter(ValueFromPipeline = $true)]$InputObject)
                process { if ($InputObject) { $script:disabledGroups += $InputObject.Name } }
            }

            Mock Get-RuleAllowedAddresses { return @() }
            Sync-BuiltinRdpFirewall 3389
            $script:disabledGroups.Count | Should Be 0

            Mock Get-RuleAllowedAddresses { return @('203.0.113.5') }
            Sync-BuiltinRdpFirewall 3389
            $script:disabledGroups.Count | Should Be 1
            $script:disabledGroups[0] | Should Be 'RemoteDesktop-UserMode-In-TCP'
        }
    }

    It 'performs a clean Baseline -> Modify -> Get-UndoEntries -> Undo round-trip' {
        $testRegKey = 'HKCU:\Software\SrvSetupUndoTest_' + [guid]::NewGuid().ToString('N')
        $oldBackupDir = $BackupDir
        $oldBaselineFile = $BaselineFile
        $oldUndoItems = $UndoItems
        $oldBaseline = $script:Baseline

        $BackupDir = Join-Path $TestDrive 'ServerSetup'
        $BaselineFile = Join-Path $BackupDir 'baseline.json'
        $UndoItems = @(
            [pscustomobject]@{
                Id    = 'test.reg'
                Name  = '测试注册表项'
                Specs = @(@{ Path = $testRegKey; Name = 'SampleValue'; Type = 'DWord' })
                Get   = $RegGet
                Set   = $RegSet
            }
        )
        $script:Baseline = $null

        try {
            Initialize-Baseline
            (Test-Path $BaselineFile) | Should Be $true
            @(Get-UndoEntries).Count | Should Be 0

            Set-Reg $testRegKey 'SampleValue' 42 'DWord'
            $entries = @(Get-UndoEntries)
            $entries.Count | Should Be 1
            $entries[0].Title | Should Be '测试注册表项'

            & $entries[0].Run $entries[0].Arg $entries[0].Source
            (Get-RegValue $testRegKey 'SampleValue') | Should Be $null
            @(Get-UndoEntries).Count | Should Be 0
        }
        finally {
            Remove-Item -Path $testRegKey -Recurse -Force -ErrorAction SilentlyContinue
            $BackupDir = $oldBackupDir
            $BaselineFile = $oldBaselineFile
            $UndoItems = $oldUndoItems
            $script:Baseline = $oldBaseline
        }
    }

    Context 'ssh.config undo' {
        It 'undoes ssh.config cleanly when original sshd_config did not exist on fresh Server 2025' {
            $oldSshdConfig = $SshdConfig
            $tempSshConfig = Join-Path $TestDrive 'sshd_config'
            Set-Content -Path $tempSshConfig -Value 'Port 10022' -Encoding UTF8
            $SshdConfig = $tempSshConfig
            try {
                Mock Get-Service { return [pscustomobject]@{ Name = 'sshd'; Status = 'Running' } }
                Mock Read-YesNo { return $true }
                Mock Stop-Service { $script:stoppedSshFlag = $true }
                Mock Get-RuleAllowedAddresses { return @('203.0.113.5') }
                Mock Get-NetFirewallRule { param($Name) if ($Name -eq 'SrvSetup-SSH-TCP') { return [pscustomobject]@{ Name = 'SrvSetup-SSH-TCP' } }; return $null }
                Mock Set-FwAllowRule {
                    param($Name, $DisplayName, $Protocol, $Port, $RemoteAddress)
                    $script:syncedSshRule = [pscustomobject]@{ Name = $Name; Port = $Port; Allow = @($RemoteAddress) }
                }
                $script:stoppedSshFlag = $false
                $script:syncedSshRule = $null

                $sshConfigItem = $UndoItems | Where-Object { $_.Id -eq 'ssh.config' }
                $orig = [pscustomobject]@{ Content = $null }
                $res = & $sshConfigItem.Set $orig $sshConfigItem
                ($res -eq $false) | Should Be $false
                $script:stoppedSshFlag | Should Be $true
                (Test-Path $tempSshConfig) | Should Be $false
                (& $sshConfigItem.Get $sshConfigItem).Content | Should Be $null
                ($null -ne $script:syncedSshRule) | Should Be $true
                $script:syncedSshRule.Port | Should Be 22
                $script:syncedSshRule.Allow.Count | Should Be 1
                $script:syncedSshRule.Allow[0] | Should Be '203.0.113.5'
            }
            finally {
                $SshdConfig = $oldSshdConfig
            }
        }
    }

    Context 'ssh.config undo when sshd was originally not running' {
        It 'restores sshd StartType and removes SrvSetup-SSH-TCP instead of opening port 22' {
            $oldSshdConfig = $SshdConfig
            $oldBaseline = $script:Baseline
            $tempSshConfig = Join-Path $TestDrive 'sshd_config'
            Set-Content -Path $tempSshConfig -Value 'Port 10022' -Encoding UTF8
            $SshdConfig = $tempSshConfig
            $script:Baseline = [ordered]@{
                Items = [ordered]@{
                    'ssh.installed' = [pscustomobject]@{ Installed = $true; StartType = 'Manual'; Running = $false }
                }
            }
            try {
                $script:restoredStartType = $null
                $script:removedSshFw = $false
                Mock Get-Service { return [pscustomobject]@{ Name = 'sshd'; Status = 'Running' } }
                Mock Read-YesNo { return $true }
                Mock Stop-Service { }
                Mock Set-Service { param($Name, $StartupType) if ($Name -eq 'sshd') { $script:restoredStartType = $StartupType } }
                Mock Get-NetFirewallRule { param($Name) if ($Name -eq 'SrvSetup-SSH-TCP') { return [pscustomobject]@{ Name = 'SrvSetup-SSH-TCP' } }; return $null }
                function Remove-NetFirewallRule {
                    param([Parameter(ValueFromPipeline = $true)]$InputObject, $Name)
                    process { $script:removedSshFw = $true }
                }
                Mock Set-FwAllowRule { throw 'Set-FwAllowRule must not open port 22 when sshd was originally stopped' }

                $sshConfigItem = $UndoItems | Where-Object { $_.Id -eq 'ssh.config' }
                $res = & $sshConfigItem.Set ([pscustomobject]@{ Content = $null }) $sshConfigItem
                ($res -eq $false) | Should Be $false
                (Test-Path $tempSshConfig) | Should Be $false
                $script:restoredStartType | Should Be 'Manual'
                $script:removedSshFw | Should Be $true
            }
            finally {
                $SshdConfig = $oldSshdConfig
                $script:Baseline = $oldBaseline
            }
        }
    }

    Context 'firewall in-place update and custom tokens' {
        It 'updates existing firewall rules in-place without Remove-NetFirewallRule and preserves custom address tokens' {
            function Get-NetFirewallRule {
                param($Name, $ErrorAction)
                return [pscustomobject]@{ Name = $Name }
            }
            function Get-NetFirewallAddressFilter {
                param([Parameter(ValueFromPipeline = $true)]$AssociatedNetFirewallRule)
                process {
                    return [pscustomobject]@{ RemoteAddress = @('Any', '203.0.113.5/255.255.255.255', 'LocalSubnet', '192.168.1.1-192.168.1.50') }
                }
            }
            $allowed = @(Get-RuleAllowedAddresses 'SrvSetup-RDP-TCP')
            $allowed.Count | Should Be 3
            ($allowed -contains '203.0.113.5') | Should Be $true
            ($allowed -contains 'LocalSubnet') | Should Be $true
            ($allowed -contains '192.168.1.1-192.168.1.50') | Should Be $true

            $script:removedRule = $false
            $script:updatedRule = $null
            function Remove-NetFirewallRule {
                param([Parameter(ValueFromPipeline = $true)]$InputObject, $Name)
                $script:removedRule = $true
            }
            function Set-NetFirewallRule {
                param($Name, $NewDisplayName, $Direction, $Action, $Profile, $Enabled, $Protocol, $LocalPort, $RemoteAddress)
                $script:updatedRule = [pscustomobject]@{ Name = $Name; Port = $LocalPort; RemoteAddress = @($RemoteAddress) }
            }
            Set-FwAllowRule 'SrvSetup-RDP-TCP' 'Remote Desktop (TCP 13389)' 'TCP' 13389 @('LocalSubnet', '203.0.113.5')
            $script:removedRule | Should Be $false
            ($null -ne $script:updatedRule) | Should Be $true
            $script:updatedRule.Port | Should Be 13389
            $script:updatedRule.RemoteAddress.Count | Should Be 2
        }
    }

    Context 'rdp.port undo' {
        It 'preserves source IP restrictions when undoing rdp.port and skips re-enabling builtin 3389 rules' {
            $oldBaseline = $script:Baseline
            $script:Baseline = [ordered]@{
                Items = [ordered]@{
                    'fw.builtin.rdp' = [pscustomobject]@{ 'RemoteDesktop-UserMode-In-TCP' = 'True' }
                }
            }
            try {
                $script:rdpPortCall = $null
                $script:builtinRestored = $false
                Mock Get-RdpPort { return 13389 }
                Mock Get-RuleAllowedAddresses { return @('203.0.113.5') }
                Mock Set-RdpPort {
                    param($Port, $Allow)
                    $script:rdpPortCall = [pscustomobject]@{ Port = $Port; Allow = @($Allow) }
                }
                Mock Request-RdpRestart { }
                Mock Set-NetFirewallRule { $script:builtinRestored = $true }

                $rdpPortItem = $UndoItems | Where-Object { $_.Id -eq 'rdp.port' }
                & $rdpPortItem.Set ([pscustomobject]@{ PortNumber = 3389 }) $rdpPortItem
                ($null -ne $script:rdpPortCall) | Should Be $true
                $script:rdpPortCall.Port | Should Be 3389
                $script:rdpPortCall.Allow.Count | Should Be 1
                $script:rdpPortCall.Allow[0] | Should Be '203.0.113.5'
                $script:builtinRestored | Should Be $false
            }
            finally {
                $script:Baseline = $oldBaseline
            }
        }
    }

    It 'updates both base service and per-user service instance registry keys without failing on -Filter' {
        $oldServicesKey = $ServicesKey
        $tempServices = 'HKCU:\Software\SrvSetupSvcTest_' + [guid]::NewGuid().ToString('N')
        $ServicesKey = $tempServices
        try {
            Set-Reg "$tempServices\OneSyncSvc" 'Start' 2
            Set-Reg "$tempServices\OneSyncSvc_4a2b3" 'Start' 2
            Set-Reg "$tempServices\OneSyncSvc_9c8d7" 'Start' 2
            Set-Reg "$tempServices\OtherSvc_4a2b3" 'Start' 2

            Set-ServiceAndInstancesStart 'OneSyncSvc' 4

            (Get-RegValue "$tempServices\OneSyncSvc" 'Start') | Should Be 4
            (Get-RegValue "$tempServices\OneSyncSvc_4a2b3" 'Start') | Should Be 4
            (Get-RegValue "$tempServices\OneSyncSvc_9c8d7" 'Start') | Should Be 4
            (Get-RegValue "$tempServices\OtherSvc_4a2b3" 'Start') | Should Be 2

            Set-ServiceAndInstancesStart 'OneSyncSvc' 3
            (Get-RegValue "$tempServices\OneSyncSvc" 'Start') | Should Be 3
            (Get-RegValue "$tempServices\OneSyncSvc_4a2b3" 'Start') | Should Be 3
        }
        finally {
            Remove-Item -Path $tempServices -Recurse -Force -ErrorAction SilentlyContinue
            $ServicesKey = $oldServicesKey
        }
    }

    It 'treats legacy baseline lang.user (missing Override) as equal and allows lang.welcome undo' {
        $oldBaseline = $script:Baseline
        $oldUndoItems = $UndoItems
        try {
            $langUserItem = $UndoItems | Where-Object { $_.Id -eq 'lang.user' }
            $langWelcomeItem = $UndoItems | Where-Object { $_.Id -eq 'lang.welcome' }
            $legacyUserOriginal = [pscustomobject]@{
                UILanguage = 'en-US'
                Languages  = @('en-US')
                Culture    = 'en-US'
                GeoId      = 244
            }
            $currentUserSnapshot = ConvertTo-Snapshot ([ordered]@{
                UILanguage = 'en-US'
                Override   = ''
                Languages  = @('en-US')
                Culture    = 'en-US'
                GeoId      = 244
            })
            (Test-UndoEqual $langUserItem $currentUserSnapshot $legacyUserOriginal) | Should Be $true

            $genericOrig = [pscustomobject]@{ Alpha = 1; Beta = 'x' }
            $genericCurrSame = ConvertTo-Snapshot ([ordered]@{ Alpha = 1; Beta = 'x'; Gamma = 'new' })
            $genericCurrDiff = ConvertTo-Snapshot ([ordered]@{ Alpha = 2; Beta = 'x'; Gamma = 'new' })
            (Test-UndoEqual ([pscustomobject]@{ Id = 'any.future.item' }) $genericCurrSame $genericOrig) | Should Be $true
            (Test-UndoEqual ([pscustomobject]@{ Id = 'any.future.item' }) $genericCurrDiff $genericOrig) | Should Be $false

            $UndoItems = @(
                [pscustomobject]@{
                    Id   = 'lang.user'
                    Name = $langUserItem.Name
                    Get  = {
                        param($src)
                        [ordered]@{
                            UILanguage = 'en-US'
                            Override   = ''
                            Languages  = @('en-US')
                            Culture    = 'en-US'
                            GeoId      = 244
                        }
                    }
                    Set  = $langUserItem.Set
                }
            )
            $script:Baseline = [ordered]@{
                Items = [ordered]@{
                    'lang.user' = $legacyUserOriginal
                }
            }

            @(Get-UndoEntries).Count | Should Be 0

            $script:copiedWelcome = $false
            function global:Copy-UserInternationalSettingsToSystem {
                param($WelcomeScreen, $NewUser)
                $script:copiedWelcome = $true
            }
            try {
                $res = & $langWelcomeItem.Set ([pscustomobject]@{ Locale = 'en-US'; UILanguage = 'en-US' }) $langWelcomeItem
                ($res -eq $false) | Should Be $false
                $script:copiedWelcome | Should Be $true
            }
            finally {
                Remove-Item -Path 'Function:\global:Copy-UserInternationalSettingsToSystem' -ErrorAction SilentlyContinue
            }
        }
        finally {
            $UndoItems = $oldUndoItems
            $script:Baseline = $oldBaseline
        }
    }

    Context 'Set-ServiceStartValue SCM path' {
        It 'notifies SCM via Set-Service when available and falls back to Set-Reg on Set-Service failure' {
            $script:scmCalls = @()
            $script:regFallbackCalls = @()
            Mock Get-Service { param($Name) return [pscustomobject]@{ Name = $Name } }
            Mock Set-Service {
                param($Name, $StartupType)
                if ($Name -eq 'OneSyncSvc') { throw 'Access denied' }
                $script:scmCalls += [pscustomobject]@{ Name = $Name; StartupType = $StartupType }
            }
            Mock Set-Reg {
                param($Path, $Name, $Value)
                $script:regFallbackCalls += [pscustomobject]@{ Path = $Path; Name = $Name; Value = $Value }
            }

            Set-ServiceStartValue 'DiagTrack' 4
            $script:scmCalls.Count | Should Be 1
            $script:scmCalls[0].Name | Should Be 'DiagTrack'
            $script:scmCalls[0].StartupType | Should Be 'Disabled'
            $script:regFallbackCalls.Count | Should Be 0

            Set-ServiceStartValue 'OneSyncSvc' 4
            $script:regFallbackCalls.Count | Should Be 1
            $script:regFallbackCalls[0].Value | Should Be 4
        }
    }

    Context 'Step-Memory Get-MMAgent isolation' {
        It 'continues Step-Memory past a failing Get-MMAgent' {
            function global:Get-MMAgent { throw 'MMAgent unsupported' }
            try {
                Mock Get-CimInstance {
                    param($ClassName)
                    if ($ClassName -eq 'Win32_ComputerSystem') { return [pscustomobject]@{ TotalPhysicalMemory = 4GB } }
                    if ($ClassName -eq 'Win32_LogicalDisk') { return [pscustomobject]@{ FreeSpace = 2GB } }
                    return @()
                }
                Mock Get-RegValue { return $null }
                Mock Get-ServiceStartValue { return $null }
                Mock Get-DefenderScanSettings { return [ordered]@{ ScanAvgCPULoadFactor = $null; EnableLowCpuPriority = $null } }
                Mock Read-YesNo { return $false }
                $script:mmNoteSeen = $false
                Mock Write-Note { param($Text) if ($Text -match '内存压缩') { $script:mmNoteSeen = $true } }
                Mock Write-Ok { }

                Step-Memory
                $script:mmNoteSeen | Should Be $true
            }
            finally {
                Remove-Item -Path 'Function:\global:Get-MMAgent' -ErrorAction SilentlyContinue
            }
        }
    }

    Context 'Step-Memory cancellation propagation' {
        It 'rethrows OperationCanceledException from inside the Get-MMAgent block' {
            function global:Get-MMAgent { return [pscustomobject]@{ MemoryCompression = $false } }
            try {
                Mock Get-CimInstance {
                    param($ClassName)
                    if ($ClassName -eq 'Win32_ComputerSystem') { return [pscustomobject]@{ TotalPhysicalMemory = 4GB } }
                    if ($ClassName -eq 'Win32_LogicalDisk') { return [pscustomobject]@{ FreeSpace = 2GB } }
                    return @()
                }
                Mock Get-RegValue { return $null }
                Mock Read-YesNo {
                    param($Prompt)
                    if ($Prompt -match '内存压缩') { throw (New-Object System.OperationCanceledException 'cancelled') }
                    return $false
                }
                Mock Write-Note { throw 'Write-Note must not swallow OperationCanceledException' }

                { Step-Memory } | Should Throw
            }
            finally {
                Remove-Item -Path 'Function:\global:Get-MMAgent' -ErrorAction SilentlyContinue
            }
        }
    }

    Context 'Step-Guard RelaxMinimumPasswordLengthLimits' {
        It 'enables RelaxMinimumPasswordLengthLimits and verifies readback when minLen > 14' {
            $oldSamKey = $SamKey
            $tempSamKey = 'HKCU:\Software\SrvSetupSamTest_' + [guid]::NewGuid().ToString('N')
            $SamKey = $tempSamKey
            try {
                $script:curMinPwLen = '8'
                Mock Get-SecPolicy {
                    return @{
                        LockoutBadCount       = '0'
                        MinimumPasswordLength = $script:curMinPwLen
                        PasswordComplexity    = '1'
                        MaximumPasswordAge    = '-1'
                    }
                }
                Mock Read-Int {
                    param($Prompt, $Default)
                    if ($Prompt -match '密码最小长度') { return 16 }
                    return $Default
                }
                Mock Get-LogonAuditSetting { return 2 }
                Mock Get-LocalUser { return @() }
                Mock Get-CurrentClientIps { return @() }
                Mock Read-AddressList { return @() }
                $script:secPolicyWritten = $null
                Mock Set-SecPolicyValues {
                    param($Values)
                    $script:secPolicyWritten = $Values
                    if ($Values.Contains('MinimumPasswordLength')) { $script:curMinPwLen = [string]$Values['MinimumPasswordLength'] }
                }
                Mock Install-Guard { }
                $script:pwOkSeen = $false
                Mock Write-Ok { param($Text) if ($Text -match '密码最小长度已设为 16') { $script:pwOkSeen = $true } }
                Mock Write-Info { }
                Mock Write-Note { param($Text) if ($Text -match '回读') { throw "Unexpected readback warning: $Text" } }

                Step-Guard

                (Get-RegValue $tempSamKey 'RelaxMinimumPasswordLengthLimits') | Should Be 1
                ($null -ne $script:secPolicyWritten) | Should Be $true
                $script:secPolicyWritten['MinimumPasswordLength'] | Should Be 16
                $script:pwOkSeen | Should Be $true
            }
            finally {
                Remove-Item -Path $tempSamKey -Recurse -Force -ErrorAction SilentlyContinue
                $SamKey = $oldSamKey
            }
        }
    }

    Context 'sec.pwlenrelax undo guard' {
        It 'refuses to undo sec.pwlenrelax while MinimumPasswordLength is still > 14' {
            $relaxItem = $UndoItems | Where-Object { $_.Id -eq 'sec.pwlenrelax' }
            $script:mockMinLen = '16'
            Mock Get-SecPolicy { return @{ MinimumPasswordLength = $script:mockMinLen } }
            Mock Write-Note { }
            Mock Remove-ItemProperty { throw 'Should not remove RelaxMinimumPasswordLengthLimits while minLen > 14' }

            $res = & $relaxItem.Set ([pscustomobject]@{ RelaxMinimumPasswordLengthLimits = $null }) $relaxItem
            ($res -eq $false) | Should Be $true
        }
    }

    Context 'Get-CurrentClientIps session isolation' {
        It 'resolves server-observed RDP IP from LocalSessionManager 21/25 events without scanning TCP sockets' {
            $oldSshClient = $env:SSH_CLIENT
            $env:SSH_CLIENT = '198.51.100.12 54321 22'
            $mySid = [System.Diagnostics.Process]::GetCurrentProcess().SessionId
            try {
                Mock Test-InRdpSession { return $true }
                Mock Get-NetTCPConnection { throw 'Get-NetTCPConnection must not be called by Get-CurrentClientIps' }
                Mock Get-WinEvent {
                    return @(
                        [pscustomobject]@{
                            Id         = 21
                            Properties = @(
                                [pscustomobject]@{ Value = 'OtherUser' }
                                [pscustomobject]@{ Value = ($mySid + 100) }
                                [pscustomobject]@{ Value = '192.0.2.99' }
                            )
                        }
                        [pscustomobject]@{
                            Id         = 25
                            Properties = @(
                                [pscustomobject]@{ Value = 'Admin' }
                                [pscustomobject]@{ Value = $mySid }
                                [pscustomobject]@{ Value = '::ffff:203.0.113.25' }
                            )
                        }
                    )
                }

                $ips = @(Get-CurrentClientIps)
                $ips.Count | Should Be 2
                ($ips -contains '198.51.100.12') | Should Be $true
                ($ips -contains '203.0.113.25') | Should Be $true
                ($ips -contains '192.0.2.99') | Should Be $false
            }
            finally {
                $env:SSH_CLIENT = $oldSshClient
            }
        }
    }

    Context 'Step-Ssh custom address anti-lockout' {
        It 'skips CIDR-only lockout warning when SSH allow-list contains custom firewall expressions' {
            $oldSshConn = $env:SSH_CONNECTION
            $oldSshClient = $env:SSH_CLIENT
            $env:SSH_CONNECTION = '198.51.100.12 54321 203.0.113.1 22'
            $env:SSH_CLIENT = '198.51.100.12 54321 22'
            try {
                Mock Test-SshInstalled { return $true }
                Mock Get-SshPort { return 22 }
                Mock Get-RdpPort { return 13389 }
                Mock Read-Port { return 22 }
                Mock Get-RuleAllowedAddresses { return @('LocalSubnet') }
                Mock Read-AddressList { return @('LocalSubnet') }
                Mock Test-IpAllowed { throw 'Test-IpAllowed should not be called for custom expressions' }
                $script:customNoteSeen = $false
                Mock Write-Note { param($Text) if ($Text -match '自定义防火墙来源表达式') { $script:customNoteSeen = $true } }
                Mock Read-YesNo { return $false }

                Step-Ssh
                $script:customNoteSeen | Should Be $true
            }
            finally {
                $env:SSH_CONNECTION = $oldSshConn
                $env:SSH_CLIENT = $oldSshClient
            }
        }
    }
}

Describe 'ServerGuard (guard.ps1) End-to-End Daemon Behavior' {
    BeforeEach {
        $script:guardTestDir = Join-Path $TestDrive ('guard_' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $script:guardTestDir -Force | Out-Null
        $script:guardTestScript = Join-Path $script:guardTestDir 'guard.ps1'
        Set-Content -Path $script:guardTestScript -Value $GuardSource -Encoding UTF8
        $cfg = [ordered]@{
            Threshold     = 3
            WindowMinutes = 30
            BanHours      = 12
            Whitelist     = @('127.0.0.0/8', '::1', '10.0.0.0/8', '203.0.113.10', 'malformed/cidr/token')
        }
        Set-Content -Path (Join-Path $script:guardTestDir 'config.json') -Value ($cfg | ConvertTo-Json) -Encoding UTF8
        $global:fwRules = @{}

        function global:Get-NetFirewallRule {
            param($Name, $ErrorAction)
            if ($Name -eq 'ServerGuard-Block-*') { return @($global:fwRules.Values) }
            if ($global:fwRules.ContainsKey($Name)) { return $global:fwRules[$Name] }
            return $null
        }
        function global:New-NetFirewallRule {
            param($Name, $DisplayName, $Group, $Direction, $Action, $Profile, $RemoteAddress)
            $global:fwRules[$Name] = [pscustomobject]@{ Name = $Name; RemoteAddress = @($RemoteAddress) }
            return $global:fwRules[$Name]
        }
        function global:Set-NetFirewallRule {
            param($Name, $RemoteAddress, $Enabled, $Action)
            $global:fwRules[$Name] = [pscustomobject]@{ Name = $Name; RemoteAddress = @($RemoteAddress) }
        }
        function global:Remove-NetFirewallRule {
            param($Name)
            [void]$global:fwRules.Remove($Name)
        }
    }

    AfterEach {
        foreach ($fn in 'Get-NetFirewallRule', 'New-NetFirewallRule', 'Set-NetFirewallRule', 'Remove-NetFirewallRule') {
            Remove-Item -Path "Function:\global:$fn" -ErrorAction SilentlyContinue
        }
        Remove-Variable -Name fwRules -Scope Global -ErrorAction SilentlyContinue
    }

    function New-Fake4625([string]$Ip, [datetime]$Time) {
        $props = foreach ($idx in 0..20) {
            [pscustomobject]@{ Value = $(if ($idx -eq 19) { $Ip } else { '-' }) }
        }
        return [pscustomobject]@{ Properties = $props; TimeCreated = $Time }
    }

    function New-FakeRdp140([string]$Ip, [datetime]$Time) {
        return [pscustomobject]@{ Properties = @([pscustomobject]@{ Value = $Ip }); TimeCreated = $Time }
    }

    function New-FakeSsh([string]$Line, [datetime]$Time) {
        return [pscustomobject]@{ Properties = @([pscustomobject]@{ Value = $Line }); TimeCreated = $Time }
    }

    It 'deduplicates 4625+140, resists SSH username spoofing, honors IPv4-mapped whitelist, and pardons manual unbans' {
        $now = Get-Date
        Mock Get-WinEvent {
            param($FilterHashtable)
            switch ($FilterHashtable.LogName) {
                'Security' {
                    return @(
                        (New-Fake4625 '198.51.100.77' $now.AddMinutes(-2))
                        (New-Fake4625 '198.51.100.77' $now.AddMinutes(-1))
                        # Whitelisted IP presented as IPv4-mapped IPv6: must NOT be banned
                        (New-Fake4625 '::ffff:203.0.113.10' $now.AddMinutes(-1))
                        (New-Fake4625 '::ffff:203.0.113.10' $now.AddMinutes(-1))
                        (New-Fake4625 '::ffff:203.0.113.10' $now.AddMinutes(-1))
                        (New-Fake4625 '::ffff:203.0.113.10' $now.AddMinutes(-1))
                    )
                }
                'Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational' {
                    return @(
                        (New-FakeRdp140 '198.51.100.77:54321' $now.AddMinutes(-2))
                        (New-FakeRdp140 '198.51.100.77:54322' $now.AddMinutes(-1))
                    )
                }
                'OpenSSH/Operational' {
                    return @(
                        # Crafted username trying to frame 8.8.8.8; real client is 198.51.100.77!
                        (New-FakeSsh 'Invalid user admin from 8.8.8.8 port 22 from 198.51.100.77 port 55111' $now.AddMinutes(-1))
                        # Publickey failure for 192.0.2.55 (only 1 hit, below threshold 3)
                        (New-FakeSsh 'Failed publickey for administrator from 192.0.2.55 port 44222 ssh2: RSA SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU' $now.AddMinutes(-1))
                    )
                }
            }
        }

        & $script:guardTestScript

        $global:fwRules.Count | Should Be 1
        $banned = @($global:fwRules['ServerGuard-Block-0'].RemoteAddress)
        $banned.Count | Should Be 1
        $banned[0] | Should Be '198.51.100.77'

        # Manual unban using IPv4-mapped IPv6 form should unban 198.51.100.77 and pardon past hits
        & $script:guardTestScript -Unban '::ffff:198.51.100.77' | Out-Null
        $global:fwRules.Count | Should Be 0

        # Re-scanning the same past events must NOT re-ban pardoned 198.51.100.77
        & $script:guardTestScript
        $global:fwRules.Count | Should Be 0
    }

    It 'does not ban multi-key SSH users on Failed publickey while still banning Failed password' {
        $now = Get-Date
        Mock Get-WinEvent {
            param($FilterHashtable)
            if ($FilterHashtable.LogName -eq 'OpenSSH/Operational') {
                return @(
                    (New-FakeSsh 'Failed publickey for alice from 192.0.2.55 port 44221 ssh2: RSA SHA256:AAAA' $now.AddMinutes(-2))
                    (New-FakeSsh 'Failed publickey for alice from 192.0.2.55 port 44222 ssh2: ED25519 SHA256:BBBB' $now.AddMinutes(-2))
                    (New-FakeSsh 'Failed publickey for alice from 192.0.2.55 port 44223 ssh2: ECDSA SHA256:CCCC' $now.AddMinutes(-1))
                    (New-FakeSsh 'Failed publickey for alice from 192.0.2.55 port 44224 ssh2: RSA SHA256:DDDD' $now.AddMinutes(-1))
                    (New-FakeSsh 'Failed password for alice from 198.51.100.88 port 51001 ssh2' $now.AddMinutes(-2))
                    (New-FakeSsh 'Failed password for alice from 198.51.100.88 port 51002 ssh2' $now.AddMinutes(-1))
                    (New-FakeSsh 'Failed password for alice from 198.51.100.88 port 51003 ssh2' $now.AddMinutes(-1))
                )
            }
            return @()
        }

        & $script:guardTestScript

        $global:fwRules.Count | Should Be 1
        $banned = @($global:fwRules['ServerGuard-Block-0'].RemoteAddress)
        $banned.Count | Should Be 1
        $banned[0] | Should Be '198.51.100.88'
    }

    It 'evicts already-banned IPs when added to Whitelist and chunks >500 bans across multiple firewall rules' {
        $futureIso = ([datetime]::UtcNow.AddHours(6)).ToString('o')
        $bans = [ordered]@{}
        for ($i = 1; $i -le 505; $i++) {
            $b2 = [int][Math]::Floor($i / 250)
            $b3 = ($i % 250) + 1
            $bans[('198.18.{0}.{1}' -f $b2, $b3)] = $futureIso
        }
        $bans['203.0.113.10'] = $futureIso # In whitelist -> must be evicted!
        $stateObj = [ordered]@{ Bans = $bans; Pardons = [ordered]@{} }
        Set-Content -Path (Join-Path $script:guardTestDir 'state.json') -Value ($stateObj | ConvertTo-Json -Depth 4) -Encoding UTF8

        Mock Get-WinEvent { return @() }
        & $script:guardTestScript

        $global:fwRules.Count | Should Be 2
        $global:fwRules['ServerGuard-Block-0'].RemoteAddress.Count | Should Be 500
        $global:fwRules['ServerGuard-Block-1'].RemoteAddress.Count | Should Be 5
        (@($global:fwRules['ServerGuard-Block-0'].RemoteAddress) -contains '203.0.113.10') | Should Be $false
        (@($global:fwRules['ServerGuard-Block-1'].RemoteAddress) -contains '203.0.113.10') | Should Be $false
    }

    It 'uses exclusive file locking on guard.lock and releases handle cleanly after scan' {
        Mock Get-WinEvent { return @() }
        & $script:guardTestScript
        $lockFile = Join-Path $script:guardTestDir 'guard.lock'
        (Test-Path $lockFile) | Should Be $true

        # After guard.ps1 exits, guard.lock must not remain locked
        $handle = [IO.File]::Open($lockFile, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
        ($null -ne $handle) | Should Be $true
        $handle.Dispose()
    }
}

