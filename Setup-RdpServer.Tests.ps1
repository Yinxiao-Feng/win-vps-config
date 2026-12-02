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

    It 'undoes ssh.config cleanly when original sshd_config did not exist on fresh Server 2025' {
        $oldSshdConfig = $SshdConfig
        $tempSshConfig = Join-Path $TestDrive 'sshd_config'
        Set-Content -Path $tempSshConfig -Value 'Port 10022' -Encoding UTF8
        $SshdConfig = $tempSshConfig
        try {
            $stoppedSsh = $false
            Mock Get-Service { return [pscustomobject]@{ Name = 'sshd'; Status = 'Running' } }
            Mock Read-YesNo { return $true }
            Mock Stop-Service { $script:stoppedSshFlag = $true }
            $script:stoppedSshFlag = $false

            $sshConfigItem = $UndoItems | Where-Object { $_.Id -eq 'ssh.config' }
            $orig = [pscustomobject]@{ Content = $null }
            $res = & $sshConfigItem.Set $orig $sshConfigItem
            ($res -eq $false) | Should Be $false
            $script:stoppedSshFlag | Should Be $true
            (Test-Path $tempSshConfig) | Should Be $false
            (& $sshConfigItem.Get $sshConfigItem).Content | Should Be $null
        }
        finally {
            $SshdConfig = $oldSshdConfig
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

