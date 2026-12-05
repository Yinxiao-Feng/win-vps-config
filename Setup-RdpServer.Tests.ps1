#Requires -Version 5.1
<#
.SYNOPSIS
    Pester tests for Setup-RdpServer.ps1 and the embedded ServerGuard (guard.ps1).
    Run on Windows:  Invoke-Pester .\Setup-RdpServer.Tests.ps1
#>

$script:RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$script:MainScript = Join-Path $script:RepoRoot 'Setup-RdpServer.ps1'

. $script:MainScript -NoAutoRun

Describe 'File and static integrity' {
    It 'keeps UTF-8 with BOM and CRLF line endings' {
        $bytes = [IO.File]::ReadAllBytes($script:MainScript)
        $bytes[0] | Should Be 239
        $bytes[1] | Should Be 187
        $bytes[2] | Should Be 191
        $text = [Text.Encoding]::UTF8.GetString($bytes, 3, $bytes.Length - 3)
        ([regex]::Matches($text, '(?<!\r)\n')).Count | Should Be 0
    }

    It 'parses the main script and the embedded guard script without syntax errors' {
        $errors = $null; $tokens = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile($script:MainScript, [ref]$tokens, [ref]$errors)
        $errors.Count | Should Be 0

        $guardErrors = $null; $guardTokens = $null
        [void][System.Management.Automation.Language.Parser]::ParseInput($GuardSource, [ref]$guardTokens, [ref]$guardErrors)
        $guardErrors.Count | Should Be 0
    }

    It 'defines a unique id, a name and Get/Set handlers for every undo item' {
        $ids = @($UndoItems | ForEach-Object { $_.Id })
        ($ids | Select-Object -Unique).Count | Should Be $UndoItems.Count
        foreach ($item in $UndoItems) {
            [string]::IsNullOrWhiteSpace($item.Name) | Should Be $false
            [bool]$item.Get | Should Be $true
            [bool]$item.Set | Should Be $true
        }
    }
}

Describe 'Edition and language detection' {
    It 'reports Chinese as applied only when system UI, system locale and session UI are all zh-CN' {
        Mock Get-SystemPreferredUILanguage { return 'zh-CN' }
        Mock Get-WinSystemLocale { return [pscustomobject]@{ Name = 'zh-CN' } }
        Mock Get-UICulture { return [pscustomobject]@{ Name = 'zh-CN' } }
        Test-ChineseApplied | Should Be $true

        # Windows actually returns zh-Hans-CN after Set-SystemPreferredUILanguage zh-CN
        Mock Get-SystemPreferredUILanguage { return 'zh-Hans-CN' }
        Test-ChineseApplied | Should Be $true

        # en-US image right after menu 1, before the reboot: the session is still English
        Mock Get-UICulture { return [pscustomobject]@{ Name = 'en-US' } }
        Test-ChineseApplied | Should Be $false
    }

    It 'tells Windows Server from a client system by ProductType' {
        $oldIsServer = $script:IsServer
        try {
            $script:IsServer = $null
            Mock Get-CimInstance { return [pscustomobject]@{ ProductType = 1 } }
            Test-ServerOs | Should Be $false

            $script:IsServer = $null
            Mock Get-CimInstance { return [pscustomobject]@{ ProductType = 3 } }
            Test-ServerOs | Should Be $true
        }
        finally { $script:IsServer = $oldIsServer }
    }
}

Describe 'Registry helper and undo round trip' {
    It 'writes registry values only when they differ' {
        $testKey = 'HKCU:\Software\SrvSetupPesterTest_' + [guid]::NewGuid().ToString('N')
        try {
            (Set-RegIfNeeded $testKey 'Flag' 1 'DWord') | Should Be $true
            (Set-RegIfNeeded $testKey 'Flag' 1 'DWord') | Should Be $false
            (Set-RegIfNeeded $testKey 'Flag' 2 'DWord') | Should Be $true
            (Set-RegIfNeeded $testKey 'Shell' 'a.exe' 'String') | Should Be $true
            (Set-RegIfNeeded $testKey 'Shell' 'a.exe' 'String') | Should Be $false
        }
        finally {
            Remove-Item -Path $testKey -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'runs Baseline -> modify -> Get-UndoEntries -> undo back to a clean state' {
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
                Name  = 'test registry item'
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
            $entries[0].Title | Should Be 'test registry item'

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

    It 'compares only the properties present on both sides, so older baselines stay usable' {
        $original = [pscustomobject]@{ Alpha = 1; Beta = 'x'; Legacy = 'only in old baseline' }
        (Test-UndoEqual (ConvertTo-Snapshot ([ordered]@{ Alpha = 1; Beta = 'x'; Gamma = 'new' })) $original) | Should Be $true
        (Test-UndoEqual (ConvertTo-Snapshot ([ordered]@{ Alpha = 2; Beta = 'x'; Gamma = 'new' })) $original) | Should Be $false
    }

    Context 'RDP firewall rule' {
        It 'configures SrvSetup-RDP-* strictly for the target port without adding 3389' {
            $script:fwCalls = @()
            Mock Test-Listening { return $true }
            Mock Set-FwAllowRule {
                param($Name, $DisplayName, $Protocol, $Ports)
                $script:fwCalls += [pscustomobject]@{ Name = $Name; DisplayName = $DisplayName; Protocol = $Protocol; Ports = @($Ports) }
            }

            $ports = @(Set-RdpFirewall)
            $ports.Count | Should Be 1
            $ports[0] | Should Be $RdpPort
            $script:fwCalls.Count | Should Be 2
            ($script:fwCalls | Where-Object { $_.Name -eq 'SrvSetup-RDP-TCP' }).Ports -join ',' | Should Be ([string]$RdpPort)
            ($script:fwCalls | Where-Object { $_.Name -eq 'SrvSetup-RDP-UDP' }).Ports -join ',' | Should Be ([string]$RdpPort)
        }
    }

    Context 'ssh.config undo port sync' {
        It 'updates SrvSetup-SSH-TCP to the restored port when undoing an existing sshd_config' {
            $oldSshdConfig = $SshdConfig
            $tempSshConfig = Join-Path $TestDrive 'sshd_config'
            Set-Content -Path $tempSshConfig -Value "Port $SshPort`nPasswordAuthentication no" -Encoding UTF8
            $SshdConfig = $tempSshConfig
            try {
                $script:syncedSsh = $null
                $script:restartedSsh = $false
                Mock Get-Service { return [pscustomobject]@{ Name = 'sshd'; Status = 'Running' } }
                Mock Get-NetFirewallRule { param($Name) if ($Name -eq 'SrvSetup-SSH-TCP') { return [pscustomobject]@{ Name = 'SrvSetup-SSH-TCP' } }; return $null }
                Mock Set-FwAllowRule {
                    param($Name, $DisplayName, $Protocol, $Ports)
                    $script:syncedSsh = [pscustomobject]@{ Name = $Name; Protocol = $Protocol; Ports = @($Ports) }
                }
                Mock Restart-Service { $script:restartedSsh = $true }
                Mock Write-Info { }

                $sshConfigItem = $UndoItems | Where-Object { $_.Id -eq 'ssh.config' }
                & $sshConfigItem.Set ([pscustomobject]@{ Content = "Port 2222`nPasswordAuthentication yes`n" }) $sshConfigItem

                ($null -ne $script:syncedSsh) | Should Be $true
                $script:syncedSsh.Ports.Count | Should Be 1
                $script:syncedSsh.Ports[0] | Should Be 2222
                $script:restartedSsh | Should Be $true
            }
            finally {
                $SshdConfig = $oldSshdConfig
            }
        }
    }

    Context 'Test-Rdp3389Allowed' {
        It 'returns true only when an enabled inbound Allow TCP 3389 rule covers all profiles' {
            $script:mockBuiltinRules = @()
            function Get-NetFirewallRule {
                param($Group, $Name, $ErrorAction)
                if ($Group -eq $FwRdpBuiltin) { return $script:mockBuiltinRules }
                return @()
            }
            function Get-NetFirewallPortFilter {
                param([Parameter(ValueFromPipeline = $true)]$InputObject)
                process { return [pscustomobject]@{ Protocol = $InputObject.Protocol; LocalPort = $InputObject.LocalPort } }
            }

            $script:mockBuiltinRules = @(
                [pscustomobject]@{ Name = 'RD-Disabled'; Enabled = 'False'; Direction = 'Inbound'; Action = 'Allow'; Profile = 'Domain, Private, Public'; Protocol = 'TCP'; LocalPort = '3389' }
                [pscustomobject]@{ Name = 'RD-PrivateOnly'; Enabled = 'True'; Direction = 'Inbound'; Action = 'Allow'; Profile = 'Private'; Protocol = 'TCP'; LocalPort = '3389' }
                [pscustomobject]@{ Name = 'RD-Shadow'; Enabled = 'True'; Direction = 'Inbound'; Action = 'Allow'; Profile = 'Any'; Protocol = 'TCP'; LocalPort = 'Any' }
            )
            Test-Rdp3389Allowed | Should Be $false

            $script:mockBuiltinRules += [pscustomobject]@{ Name = 'RD-Valid'; Enabled = 'True'; Direction = 'Inbound'; Action = 'Allow'; Profile = 'Domain, Private, Public'; Protocol = 'TCP'; LocalPort = '3389' }
            Test-Rdp3389Allowed | Should Be $true
        }
    }

    Context 'Step-Tweaks firewall guard when 3389 rule is missing' {
        It 'creates temporary SrvSetup-RDP-3389-* rules before enabling firewall when 3389 is listening without allow rules' {
            $script:eventsOrder = @()
            Mock Get-NetFirewallProfile { return @([pscustomobject]@{ Name = 'Public'; Enabled = 'False'; DefaultInboundAction = 'Allow' }) }
            Mock Get-RegValue { return 0 }
            Mock Get-RdpPort { return 13389 }
            Mock Test-Listening { param($Port) return ($Port -eq 3389) }
            Mock Test-Rdp3389Allowed { return $false }
            Mock Get-Service { return $null }
            Mock Set-FwAllowRule {
                param($Name, $DisplayName, $Protocol, $Ports)
                $script:eventsOrder += ('fw:{0}:{1}' -f $Name, ($Ports -join ','))
            }
            Mock Set-NetFirewallProfile { $script:eventsOrder += 'profile:enable' }
            Mock Get-NetFirewallRule { return @() }
            Mock Get-PowerScheme { return $HighPerformanceScheme }
            Mock Write-Title { }
            Mock Write-Ok { }
            Mock Write-Note { }

            Step-Tweaks

            ($script:eventsOrder -contains 'fw:SrvSetup-RDP-TCP:13389') | Should Be $true
            ($script:eventsOrder -contains 'fw:SrvSetup-RDP-UDP:13389') | Should Be $true
            ($script:eventsOrder -contains 'fw:SrvSetup-RDP-3389-TCP:3389') | Should Be $true
            ($script:eventsOrder -contains 'fw:SrvSetup-RDP-3389-UDP:3389') | Should Be $true
            $script:eventsOrder[-1] | Should Be 'profile:enable'
        }
    }

    Context 'Step-Tweaks firewall guard when 3389 rule already exists' {
        It 'skips SrvSetup-RDP-3389-* when an enabled 3389 allow rule already exists' {
            $script:createdRuleNames = @()
            Mock Get-NetFirewallProfile { return @([pscustomobject]@{ Name = 'Public'; Enabled = 'False'; DefaultInboundAction = 'Allow' }) }
            Mock Get-RegValue { return 0 }
            Mock Get-RdpPort { return 13389 }
            Mock Test-Listening { param($Port) return ($Port -eq 3389) }
            Mock Test-Rdp3389Allowed { return $true }
            Mock Get-Service { return $null }
            Mock Set-FwAllowRule {
                param($Name, $DisplayName, $Protocol, $Ports)
                $script:createdRuleNames += $Name
            }
            Mock Set-NetFirewallProfile { }
            Mock Get-NetFirewallRule { return @() }
            Mock Get-PowerScheme { return $HighPerformanceScheme }
            Mock Write-Title { }
            Mock Write-Ok { }
            Mock Write-Note { }

            Step-Tweaks

            ($script:createdRuleNames -contains 'SrvSetup-RDP-TCP') | Should Be $true
            ($script:createdRuleNames -contains 'SrvSetup-RDP-3389-TCP') | Should Be $false
            ($script:createdRuleNames -contains 'SrvSetup-RDP-3389-UDP') | Should Be $false
        }
    }

    Context 'fw.rules undo cleans temporary 3389 rules' {
        It 'removes SrvSetup-RDP-3389-* once 3389 is no longer in use while keeping SrvSetup-RDP-* for active 13389' {
            $script:removedRules = @()
            Mock Get-RdpPort { return 13389 }
            Mock Test-Listening { param($Port) return ($Port -eq 13389) }
            Mock Get-Service { return $null }
            Mock Get-NetFirewallRule {
                return @(
                    [pscustomobject]@{ Name = 'SrvSetup-RDP-TCP' }
                    [pscustomobject]@{ Name = 'SrvSetup-RDP-UDP' }
                    [pscustomobject]@{ Name = 'SrvSetup-RDP-3389-TCP' }
                    [pscustomobject]@{ Name = 'SrvSetup-RDP-3389-UDP' }
                )
            }
            Mock Remove-NetFirewallRule { param($Name) $script:removedRules += $Name }
            Mock Write-Note { }

            $fwItem = $UndoItems | Where-Object { $_.Id -eq 'fw.rules' }
            $res = & $fwItem.Set ([pscustomobject]@{ Names = @() }) $fwItem

            ($res -eq $false) | Should Be $true
            ($script:removedRules -contains 'SrvSetup-RDP-3389-TCP') | Should Be $true
            ($script:removedRules -contains 'SrvSetup-RDP-3389-UDP') | Should Be $true
            ($script:removedRules -contains 'SrvSetup-RDP-TCP') | Should Be $false
            ($script:removedRules -contains 'SrvSetup-RDP-UDP') | Should Be $false
        }
    }
}

Describe 'ServerGuard (guard.ps1) end to end' {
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

    It 'bans on repeated failures, dedups 4625 with 140, resists SSH user-name spoofing, honours the whitelist and pardons a manual unban' {
        $now = Get-Date
        Mock Get-WinEvent {
            param($FilterHashtable)
            switch ($FilterHashtable.LogName) {
                'Security' {
                    return @(
                        (New-Fake4625 '198.51.100.77' $now.AddMinutes(-2))
                        (New-Fake4625 '198.51.100.77' $now.AddMinutes(-1))
                        # Whitelisted address written as IPv4-mapped IPv6: must not be banned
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
                        # Crafted user name trying to frame 8.8.8.8; the real client is 198.51.100.77
                        (New-FakeSsh 'Invalid user admin from 8.8.8.8 port 22 from 198.51.100.77 port 55111' $now.AddMinutes(-1))
                    )
                }
            }
        }

        & $script:guardTestScript

        $global:fwRules.Count | Should Be 1
        $banned = @($global:fwRules['ServerGuard-Block-0'].RemoteAddress)
        $banned.Count | Should Be 1
        $banned[0] | Should Be '198.51.100.77'

        # A manual unban removes the rule and pardons the earlier failures
        & $script:guardTestScript -Unban '::ffff:198.51.100.77' | Out-Null
        $global:fwRules.Count | Should Be 0

        # Scanning the same events again must not ban the pardoned address
        & $script:guardTestScript
        $global:fwRules.Count | Should Be 0
    }

    It 'does not count Failed publickey (multi-key clients) but still bans on Failed password' {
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
}
