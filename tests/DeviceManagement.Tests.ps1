# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Write = { param([string] $Dir, [string] $Name, $Data) New-Item -ItemType Directory -Path $Dir -Force | Out-Null; ConvertTo-Json -InputObject $Data -Depth 10 | Set-Content -LiteralPath (Join-Path $Dir "$Name.json") }
    $script:Checks = {
        param([string] $Dir)
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache }
        $pf = Join-Path $Dir 'profile.json'
        '{ "version": 1, "identityModel": "hybrid-connect", "platforms": ["windows"], "licenses": ["Intune", "P1"] }' | Set-Content $pf
        $r = Invoke-PostureChecks -Evidence $Dir -Domain devices -ProfilePath $pf -PassThru; $by = @{}; foreach ($x in $r.results) { $by[$x.id] = $x }; @{ by = $by; run = $r }
    }
    # Hybrid-joined Windows devices in Entra: two nothing in the cloud manages, one Intune manages, one Configuration
    # Manager reports through tenant attach (Entra says not managed), and one that has not signed in for months.
    $script:Entra = @(
        @{ DeviceId = 'e1'; DisplayName = 'GP-ONLY-1'; OperatingSystem = 'Windows'; JoinType = 'HybridJoined'; AccountEnabled = $true; ApproximateLastSignInDateTime = '2026-11-01T00:00:00Z'; IsManaged = $false; Stale = $false }
        @{ DeviceId = 'e2'; DisplayName = 'GP-ONLY-2'; OperatingSystem = 'Windows'; JoinType = 'HybridJoined'; AccountEnabled = $true; ApproximateLastSignInDateTime = '2026-11-01T00:00:00Z'; IsManaged = $false; Stale = $false }
        @{ DeviceId = 'e3'; DisplayName = 'INTUNE-1'; OperatingSystem = 'Windows'; JoinType = 'HybridJoined'; AccountEnabled = $true; ApproximateLastSignInDateTime = '2026-11-01T00:00:00Z'; IsManaged = $true; Stale = $false }
        @{ DeviceId = 'e4'; DisplayName = 'SCCM-ONLY-1'; OperatingSystem = 'Windows'; JoinType = 'HybridJoined'; AccountEnabled = $true; ApproximateLastSignInDateTime = '2026-11-01T00:00:00Z'; IsManaged = $false; Stale = $false }
        @{ DeviceId = 'e5'; DisplayName = 'OLD-1'; OperatingSystem = 'Windows'; JoinType = 'HybridJoined'; AccountEnabled = $true; ApproximateLastSignInDateTime = '2026-11-01T00:00:00Z'; IsManaged = $false; Stale = $true }
    )
    $script:Managed = @(
        @{ DeviceName = 'INTUNE-1'; OperatingSystem = 'Windows'; OSVersion = '10.0.26100.1'; UserPrincipalName = 'user@contoso.example'; AutopilotEnrolled = $false; IsEncrypted = $true; ManagementAgent = 'mdm'; AzureAdDeviceId = 'e3'; ComplianceState = 'compliant'; IntuneWorkloads = '' }
        @{ DeviceName = 'SCCM-ONLY-1'; OperatingSystem = 'Windows'; OSVersion = '10.0.26100.1'; UserPrincipalName = 'user@contoso.example'; AutopilotEnrolled = $false; IsEncrypted = $true; ManagementAgent = 'configurationManagerClient'; AzureAdDeviceId = 'e4'; ComplianceState = 'unknown'; IntuneWorkloads = '' }
        @{ DeviceName = 'COMGMT-1'; OperatingSystem = 'Windows'; OSVersion = '10.0.26100.1'; UserPrincipalName = 'user@contoso.example'; AutopilotEnrolled = $false; IsEncrypted = $true; ManagementAgent = 'configurationManagerClientMdm'; AzureAdDeviceId = 'e6'; ComplianceState = 'compliant'; IntuneWorkloads = 'compliancePolicy;deviceConfiguration' }
        @{ DeviceName = 'COMGMT-2'; OperatingSystem = 'Windows'; OSVersion = '10.0.26100.1'; UserPrincipalName = 'user@contoso.example'; AutopilotEnrolled = $false; IsEncrypted = $true; ManagementAgent = 'configurationManagerClientMdm'; AzureAdDeviceId = 'e7'; ComplianceState = 'compliant'; IntuneWorkloads = 'compliancePolicy;deviceConfiguration;windowsUpdateForBusiness;endpointProtection' }
    )
}

Describe 'Who manages the Windows fleet' {
    It 'finds devices on Configuration Manager alone, hybrid devices with no cloud management, and co-management left half done' {
        $d = Join-Path $TestDrive 'mixed'
        & $script:Write $d '08-entra-devices' $script:Entra
        & $script:Write $d '09-intune-managed-devices' $script:Managed
        & $script:Write $d '09-intune-comanagement' @{ CoManagedDevices = 2; Workloads = @(@{ Name = 'compliancePolicy'; OnIntune = 2 }, @{ Name = 'windowsUpdateForBusiness'; OnIntune = 1 }) }
        $r = & $script:Checks $d
        $r.by['DEV-019'].status | Should -Be 'fail'
        @($r.by['DEV-019'].affected.name) | Should -Be @('SCCM-ONLY-1')
        $r.by['DEV-020'].status | Should -Be 'fail'
        @($r.by['DEV-020'].affected.name | Sort-Object) | Should -Be @('GP-ONLY-1', 'GP-ONLY-2') -Because 'the tenant-attached device is counted under Configuration Manager, and the stale one is not in use'
        $r.by['DEV-020'].observed['adOnlyWindowsPct'] | Should -Be 50
        $r.by['DEV-021'].status | Should -Be 'fail'
        @($r.by['DEV-021'].affected)[0].detail | Should -Be 'on Configuration Manager: Windows Update policies, endpoint protection'
    }

    It 'adds the workstations in AD that Entra does not know at all, leaving out servers, domain controllers and old ones' {
        $d = Join-Path $TestDrive 'with-ad'
        & $script:Write $d '08-entra-devices' $script:Entra
        & $script:Write $d '09-intune-managed-devices' $script:Managed
        & $script:Write $d 'ad-06-computers' @(
            @{ Name = 'GP-ONLY-1'; OperatingSystem = 'Windows 11 Enterprise'; IsServer = $false; IsDomainController = $false; Stale = $false }
            @{ Name = 'DESK-NOENTRA'; OperatingSystem = 'Windows 11 Enterprise'; IsServer = $false; IsDomainController = $false; Stale = $false }
            @{ Name = 'SRV-1'; OperatingSystem = 'Windows Server 2022 Standard'; IsServer = $true; IsDomainController = $false; Stale = $false }
            @{ Name = 'DC01'; OperatingSystem = 'Windows Server 2022 Standard'; IsServer = $true; IsDomainController = $true; Stale = $false }
            @{ Name = 'DESK-OLD'; OperatingSystem = 'Windows 10 Pro'; IsServer = $false; IsDomainController = $false; Stale = $true }
        )
        $r = & $script:Checks $d
        $o = $r.by['DEV-020'].observed
        $r.run.domains['devices'].facts['adWorkstationsNotInEntra'] | Should -Be 1
        $o['adOnlyWindowsPct'] | Should -Be 60 -Because 'three of five workstations in use: two hybrid and unmanaged, one Entra never heard of'
        @($r.by['DEV-020'].affected.name) | Should -Contain 'DESK-NOENTRA'
    }

    It 'passes with a computer in AD that never reported an operating system, and has no answer for one that does not say what it is' {
        # Active Directory leaves operatingSystem unset on an account no machine ever used (pre-staged, a cluster
        # name): there and empty, it is not a Windows machine in use. A row without IsServer cannot be placed.
        $d = Join-Path $TestDrive 'ad-no-os'
        & $script:Write $d '08-entra-devices' @($script:Entra[2])
        & $script:Write $d '09-intune-managed-devices' @($script:Managed[0])
        & $script:Write $d 'ad-06-computers' @(@{ Name = 'PRESTAGED-1'; OperatingSystem = $null; IsServer = $false; IsDomainController = $false; Stale = $false })
        $r = & $script:Checks $d
        $r.by['DEV-020'].status | Should -Be 'pass' -Because $r.by['DEV-020'].reason
        $r.run.domains['devices'].facts['adWorkstationsNotInEntra'] | Should -Be 0
        & $script:Write $d 'ad-06-computers' @(@{ Name = 'WS-UNSURE'; OperatingSystem = 'Windows 11 Enterprise'; IsDomainController = $false; Stale = $false })
        $r = & $script:Checks $d
        $r.by['DEV-020'].status | Should -Be 'notEvaluated' -Because 'a computer that does not say whether it is a server could be a workstation Entra never heard of'
    }

    It 'never passes without the AD collector''s list, and keeps a fail found without it' {
        # The workstations Entra does not know are in Active Directory's list alone.
        $d = Join-Path $TestDrive 'no-ad'
        & $script:Write $d '08-entra-devices' @($script:Entra[2])
        & $script:Write $d '09-intune-managed-devices' @($script:Managed[0])
        $r = & $script:Checks $d
        $r.by['DEV-020'].status | Should -Be 'notEvaluated'
        $r.by['DEV-020'].reason | Should -Match 'ad-06-computers\.json was not collected'
        $r.by['DEV-020'].reason | Should -Match 'Get-ADBaseline\.ps1'
        # No hybrid-joined device in use at all: a share of nothing, not a share of zero.
        & $script:Write $d '08-entra-devices' @($script:Entra[4])
        $r = & $script:Checks $d
        $r.by['DEV-020'].status | Should -Be 'notEvaluated'
        $r.by['DEV-020'].reason | Should -Match 'ad-06-computers\.json was not collected'
        $r.run.domains['devices'].facts['adOnlyWindowsPct'] | Should -BeNullOrEmpty
        & $script:Write $d '08-entra-devices' $script:Entra
        & $script:Write $d '09-intune-managed-devices' $script:Managed
        $r = & $script:Checks $d
        $r.by['DEV-020'].status | Should -Be 'fail' -Because 'one more workstation could only raise the share'
        $r.by['DEV-020'].judgedOnPart | Should -Match 'ad-06-computers\.json was not collected'
    }

    It 'has no answer when a Windows device in use does not say how it is joined, unless the answer is the same either way' {
        $d = Join-Path $TestDrive 'no-join'
        $unsaid = { param([int] $N, [bool] $IsManaged, [bool] $IsStale) @(1..$N | ForEach-Object { @{ DeviceId = "u$_"; DisplayName = "UNSAID-$_"; OperatingSystem = 'Windows'; JoinType = ''; AccountEnabled = $true; ApproximateLastSignInDateTime = '2026-11-01T00:00:00Z'; IsManaged = $IsManaged; Stale = $IsStale } }) }
        & $script:Write $d '09-intune-managed-devices' @($script:Managed[0])
        & $script:Write $d 'ad-06-computers' @(@{ Name = 'INTUNE-1'; OperatingSystem = 'Windows 11 Enterprise'; IsServer = $false; IsDomainController = $false; Stale = $false })
        $judge = { param([object[]] $Rows) & $script:Write $d '08-entra-devices' $Rows; (& $script:Checks $d).by['DEV-020'] }
        $r = & $judge @(@($script:Entra[2]) + @(& $unsaid 1 $false $false))
        $r.status | Should -Be 'notEvaluated' -Because 'hybrid joined, it would be half of them'
        $r.reason | Should -Match '1 Windows device\(s\) in use in 08-entra-devices do not say how they are joined'
        # Two of three fail today; nineteen times as many devices, all managed, could take the share under the limit.
        (& $judge @($script:Entra[0..2] + @(& $unsaid 40 $true $false))).status | Should -Be 'notEvaluated'
        $fail = & $judge @($script:Entra[0..2] + @(& $unsaid 2 $true $false))
        $fail.status | Should -Be 'fail' -Because 'two of five is still over the limit'
        $fail.judgedOnPart | Should -Match '2 Windows device\(s\) in use'
        (& $judge @(@($script:Entra[2]) + @(& $unsaid 3 $true $false))).status | Should -Be 'pass' -Because 'Intune manages them however they are joined'
        (& $judge @(@($script:Entra[2]) + @(& $unsaid 3 $false $true))).status | Should -Be 'pass' -Because 'a device not in use is not counted either way'
        # Two of three fail today, and more devices nothing manages only raise the share.
        (& $judge @($script:Entra[0..2] + @(& $unsaid 40 $false $false))).status | Should -Be 'fail' -Because 'the ones that turn out hybrid joined are over the limit too'
        # Entra does not call it managed, and Intune has it all the same: managed however it is joined.
        $known = @(& $unsaid 1 $false $false); $known[0].DeviceId = 'u-intune'
        $second = $script:Managed[0].Clone(); $second.AzureAdDeviceId = 'u-intune'
        & $script:Write $d '09-intune-managed-devices' @($script:Managed[0], $second)
        (& $judge @(@($script:Entra[2]) + $known)).status | Should -Be 'pass' -Because 'Intune manages it however it is joined'
    }

    It 'passes when Intune manages everything, and says plainly when the evidence predates the workload read' {
        $d = Join-Path $TestDrive 'clean'
        & $script:Write $d '08-entra-devices' @($script:Entra[2])
        & $script:Write $d '09-intune-managed-devices' @($script:Managed[0])
        & $script:Write $d 'ad-06-computers' @(@{ Name = 'INTUNE-1'; OperatingSystem = 'Windows 11 Enterprise'; IsServer = $false; IsDomainController = $false; Stale = $false })
        $r = & $script:Checks $d
        foreach ($id in 'DEV-019', 'DEV-020', 'DEV-021') { $r.by[$id].status | Should -Be 'pass' -Because "$id has nothing to flag" }
        $old = Join-Path $TestDrive 'old'
        & $script:Write $old '08-entra-devices' @($script:Entra[2])
        & $script:Write $old '09-intune-managed-devices' @(@{ DeviceName = 'COMGMT-OLD'; OperatingSystem = 'Windows'; OSVersion = '10.0.26100.1'; UserPrincipalName = 'user@contoso.example'; AutopilotEnrolled = $false; IsEncrypted = $true; ManagementAgent = 'configurationManagerClientMdm'; AzureAdDeviceId = 'e3'; ComplianceState = 'compliant' })
        $r2 = & $script:Checks $old
        $r2.by['DEV-021'].status | Should -Be 'notEvaluated'
        $r2.by['DEV-021'].reason | Should -Match 'collected before'
    }

    It 'draws the fleet by who manages it and the workloads moved' {
        $d = Join-Path $TestDrive 'chart'
        & $script:Write $d '08-entra-devices' $script:Entra
        & $script:Write $d '09-intune-managed-devices' $script:Managed
        & $script:Write $d '09-intune-comanagement' @{ CoManagedDevices = 2; Workloads = @(@{ Name = 'compliancePolicy'; OnIntune = 2 }, @{ Name = 'windowsUpdateForBusiness'; OnIntune = 1 }) }
        $facts = (& $script:Checks $d).run.domains['devices'].facts
        InModuleScope TenantKeep.Posture -Parameters @{ D = $d; F = $facts } {
            $c = Get-PostureChartData -Evidence $D -DomainFacts @{ devices = $F }
            @($c.deviceManagement.segment | ForEach-Object { $_.value }) | Should -Be @(1, 2, 1, 2, 0)
            $c.deviceManagement.takeaway | Should -Match '^50% of 6 Windows devices'
            @($c.coManagement.rows.label) | Should -Be @('Compliance policies', 'Windows Update policies')
            ($c.coManagement.rows | Where-Object label -eq 'Windows Update policies').onConfigMgr | Should -Be 1
        }
        $rep = New-PostureReport -Evidence $d -OutputPath (Join-Path $TestDrive 'out') -PassThru 6>$null
        $html = Get-Content -Raw ($rep.Files | Where-Object { $_ -like '*report.html' })
        $html | Should -Match 'Windows Devices by Who Manages Them'
        $html | Should -Match 'Co-management Workloads'
    }
}

Describe 'Targets the organisation chooses (DEV-001, DEV-003, DEV-004, DEV-014)' {
    BeforeAll {
        # Defaults of 0 or 100 passed every tenant: compliance of 0% and no Linux machine at all met them. The catalog
        # leaves these targets unset, so a check has no answer until the profile or a baseline sets one.
        $script:TargetRun = {
            param([string] $Dir, [hashtable] $Thresholds)
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache }
            $pf = Join-Path $Dir 'profile.json'
            @{ version = 1; identityModel = 'hybrid-connect'; platforms = @('windows', 'linux'); licenses = @('Intune', 'P1'); thresholds = $(if ($Thresholds) { $Thresholds } else { @{} }) } | ConvertTo-Json -Depth 5 | Set-Content $pf
            $r = Invoke-PostureChecks -Evidence $Dir -Domain devices -ProfilePath $pf -PassThru; $by = @{}; foreach ($x in $r.results) { $by[$x.id] = $x }; $by
        }
        $script:TargetDir = Join-Path $TestDrive 'targets'
        & $script:Write $script:TargetDir '08-entra-devices' $script:Entra
        & $script:Write $script:TargetDir '09-intune-managed-devices' $script:Managed
        & $script:Write $script:TargetDir '09-autopilot-devices' @()
    }

    It '<Id> has no answer while no target is set, and says how to set one' -ForEach @(
        @{ Id = 'DEV-001'; Key = 'minCompliancePct' }
        @{ Id = 'DEV-003'; Key = 'maxHybridJoinedPct' }
        @{ Id = 'DEV-004'; Key = 'minAutopilotPct' }
        @{ Id = 'DEV-014'; Key = 'minLinuxDevices' }
    ) {
        $r = (& $script:TargetRun $script:TargetDir $null)[$Id]
        $r.status | Should -Be 'notEvaluated' -Because ($r.reason)
        $r.reason | Should -Match '^No target set'
        $r.reason | Should -Match ([regex]::Escape("""$Key"""))
    }

    It 'judges each against the target the profile sets' {
        $by = & $script:TargetRun $script:TargetDir @{ minCompliancePct = 50; maxHybridJoinedPct = 50; minAutopilotPct = 10; minLinuxDevices = 1 }
        $by['DEV-003'].status | Should -Be 'fail' -Because 'every Entra device here is hybrid joined'
        $by['DEV-004'].status | Should -Be 'fail' -Because 'no Windows device came through Autopilot'
        $by['DEV-014'].status | Should -Be 'fail' -Because 'no Linux device is enrolled'
        $by['DEV-001'].status | Should -BeIn @('pass', 'fail') -Because ($by['DEV-001'].reason)
    }
}

Describe 'A device that does not say how it is joined (DEV-003, DEV-005)' {
    # The collector writes an empty join type for a device Entra sent no trustType for. It may be hybrid joined or not,
    # joined to Entra or only registered: an answer only when it is the same either way.
    BeforeAll {
        $script:JoinRun = {
            param([string] $Name, [object[]] $Rows, [string[]] $Key = @(), [hashtable] $Thresholds = @{ maxHybridJoinedPct = 50; minBitLockerEscrowedPct = 80 })
            $d = Join-Path $TestDrive "join-$Name"
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache }
            & $script:Write $d '08-entra-devices' $Rows
            & $script:Write $d '08-bitlocker-keys-by-device' @($Key | ForEach-Object { @{ DeviceId = $_; Keys = 1 } })
            $pf = Join-Path $d 'profile.json'
            @{ version = 1; identityModel = 'cloud-only'; platforms = @('windows'); licenses = @('Intune', 'P1'); thresholds = $Thresholds } | ConvertTo-Json -Depth 5 | Set-Content $pf
            $by = @{}; foreach ($x in (Invoke-PostureChecks -Evidence $d -Domain devices -ProfilePath $pf -PassThru).results) { $by[$x.id] = $x }; $by
        }
        # Devices of one join type, with ids <prefix>1, <prefix>2 and so on.
        $script:Join = {
            param([string] $Prefix, [int] $N, [string] $JoinType, [string] $Os = 'Windows', [bool] $Enabled = $true, [bool] $Stale = $false, [object] $LastSignIn = '2026-11-01T00:00:00Z')
            @(1..$N | ForEach-Object { @{ DeviceId = "$Prefix$_"; DisplayName = "PC-$Prefix$_"; OperatingSystem = $Os; JoinType = $JoinType; AccountEnabled = $Enabled; ApproximateLastSignInDateTime = $LastSignIn; IsManaged = $true; IsCompliant = $true; Stale = $Stale } })
        }
        # Devices that do not say how they are joined and are not in use: last sign-in long ago, sent empty (never
        # signed in), or not sent at all, which the collector calls stale too.
        $script:Idle = {
            param([string] $Kind, [int] $N)
            $rows = @(& $script:Join 'u' $N '' 'Windows' $true $true $(if ($Kind -eq 'long ago') { '2026-01-01T00:00:00Z' } else { $null }))
            if ($Kind -eq 'not sent') { foreach ($r in $rows) { $r.Remove('ApproximateLastSignInDateTime') } }
            $rows
        }
        $script:KeyOf = { param([string] $Prefix, [int] $N) @(1..$N | ForEach-Object { "$Prefix$_" }) }
    }

    It 'DEV-003 has no answer when the share of hybrid joined devices could be on either side of the target' {
        $r = (& $script:JoinRun 'h-either' @(@(& $script:Join 'h' 4 'HybridJoined') + @(& $script:Join 'e' 4 'EntraJoined') + @(& $script:Join 'u' 2 '')))['DEV-003']
        $r.status | Should -Be 'notEvaluated' -Because 'four of ten today, six of ten if both are hybrid joined'
        $r.reason | Should -Match '^2 device\(s\) in 08-entra-devices do not say how they are joined'
        $all = (& $script:JoinRun 'h-all' @(& $script:Join 'u' 2 ''))['DEV-003']
        $all.status | Should -Be 'notEvaluated'
        $all.reason | Should -Match '^2 device\(s\) in 08-entra-devices do not say how they are joined'
    }

    It 'DEV-003 keeps an answer that is the same either way' {
        (& $script:JoinRun 'h-pass' @(@(& $script:Join 'h' 1 'HybridJoined') + @(& $script:Join 'e' 8 'EntraJoined') + @(& $script:Join 'u' 1 '')))['DEV-003'].status | Should -Be 'pass' -Because 'two of ten at most'
        $fail = (& $script:JoinRun 'h-fail' @(@(& $script:Join 'h' 8 'HybridJoined') + @(& $script:Join 'e' 1 'EntraJoined') + @(& $script:Join 'u' 1 '')))['DEV-003']
        $fail.status | Should -Be 'fail' -Because 'eight of ten at least'
        $fail.judgedOnPart | Should -Match '1 device\(s\) in 08-entra-devices'
        (& $script:JoinRun 'h-off' @(@(& $script:Join 'h' 1 'HybridJoined') + @(& $script:Join 'e' 1 'EntraJoined') + @(& $script:Join 'u' 5 '' 'Windows' $false)))['DEV-003'].status | Should -Be 'pass' -Because 'a disabled device is not counted'
        (& $script:JoinRun 'h-target' @(@(& $script:Join 'h' 4 'HybridJoined') + @(& $script:Join 'u' 2 '')) @() @{})['DEV-003'].reason | Should -Match '^No target set'
    }

    It 'leaves out a device not in use: last sign-in <Kind>' -ForEach @(
        @{ Kind = 'long ago' }
        @{ Kind = 'never' }
    ) {
        $idle = @(& $script:Idle $Kind 10)
        $name = $Kind -replace ' '
        $rows = @(@(& $script:Join 'h' 4 'HybridJoined') + @(& $script:Join 'e' 6 'EntraJoined'))
        $keys = @(@(& $script:KeyOf 'h' 4) + @(& $script:KeyOf 'e' 6))
        $by = & $script:JoinRun "idle-pass-$name" @($rows + $idle) $keys
        $by['DEV-003'].status | Should -Be 'pass' -Because 'four of the ten that count'
        $by['DEV-003'].reason | Should -Be '10 devices that are not in use and do not say how they are joined were left out of the share.'
        $by['DEV-005'].status | Should -Be 'pass' -Because 'ten of the ten that count'
        # Left out of the share altogether: four of six are hybrid joined, not four of sixteen.
        $by = & $script:JoinRun "idle-fail-$name" @(@(& $script:Join 'h' 4 'HybridJoined') + @(& $script:Join 'e' 2 'EntraJoined') + $idle) @()
        $by['DEV-003'].status | Should -Be 'fail'
        $by['DEV-003'].reason | Should -Be '10 devices that are not in use and do not say how they are joined were left out of the share.'
        $by['DEV-003'].judgedOnPart | Should -BeNullOrEmpty
        $by['DEV-005'].status | Should -Be 'fail'
        $by['DEV-005'].judgedOnPart | Should -BeNullOrEmpty
        $alone = & $script:JoinRun "idle-alone-$name" $idle
        $alone['DEV-003'].reason | Should -Match '^No enabled device in Entra .* 10 devices that are not in use and do not say how they are joined were left out of the share\.$'
        $alone['DEV-005'].reason | Should -Match '^No Windows devices joined to Entra'
    }

    It 'DEV-003 says how many were left out beside a share it cannot place, and nothing when none were' {
        $mix = @(@(& $script:Join 'h' 4 'HybridJoined') + @(& $script:Join 'e' 4 'EntraJoined'))
        $either = (& $script:JoinRun 'idle-either' @($mix + @(& $script:Join 'n' 2 '') + @(& $script:Idle 'never' 1)))['DEV-003']
        $either.status | Should -Be 'notEvaluated'
        $either.reason | Should -Match '^2 device\(s\) .* 1 device that is not in use and does not say how it is joined was left out of the share\.$'
        $over = (& $script:JoinRun 'idle-over' @(@(& $script:Join 'h' 8 'HybridJoined') + @(& $script:Join 'n' 1 '') + @(& $script:Idle 'never' 1)))['DEV-003']
        $over.status | Should -Be 'fail'
        $over.reason | Should -Match '^1 device that is not in use .* left out of the share\. 1 device\(s\) in 08-entra-devices do not say how they are joined'
        $over.judgedOnPart | Should -Not -Match 'left out of the share'
        (& $script:JoinRun 'idle-none' $mix)['DEV-003'].reason | Should -BeNullOrEmpty
    }

    It 'keeps a device whose last sign-in was not sent, which may be in use' {
        $by = & $script:JoinRun 'idle-unsent' @(@(& $script:Join 'h' 4 'HybridJoined') + @(& $script:Join 'e' 6 'EntraJoined') + @(& $script:Idle 'not sent' 10)) @(@(& $script:KeyOf 'h' 4) + @(& $script:KeyOf 'e' 6))
        $by['DEV-003'].status | Should -Be 'notEvaluated'
        $by['DEV-003'].reason | Should -Match '^10 device\(s\)'
        $by['DEV-005'].status | Should -Be 'notEvaluated'
        $by['DEV-005'].reason | Should -Match '^10 Windows device\(s\)'
    }

    It 'DEV-005 has no answer when the share of Windows devices with a recovery key could be on either side of the limit' {
        # Eight of ten joined devices have a key, which is the limit; one more without a key would take it under.
        $rows = @(& $script:Join 'e' 10 'EntraJoined')
        $r = (& $script:JoinRun 'k-under' @($rows + @(& $script:Join 'u' 1 '')) (& $script:KeyOf 'e' 8))['DEV-005']
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match '^1 Windows device\(s\) in 08-entra-devices do not say how they are joined'
        # Seven of ten are under it; five more with a key would take it over.
        (& $script:JoinRun 'k-over' @($rows + @(& $script:Join 'u' 5 '')) @(@(& $script:KeyOf 'e' 7) + @(& $script:KeyOf 'u' 5)))['DEV-005'].status | Should -Be 'notEvaluated'
        # No device that says it is joined: none that has to have a key, or these.
        $none = (& $script:JoinRun 'k-none' @(& $script:Join 'u' 2 '') (& $script:KeyOf 'u' 2))['DEV-005']
        $none.status | Should -Be 'notEvaluated'
        $none.reason | Should -Match '^2 Windows device\(s\) in 08-entra-devices do not say how they are joined'
    }

    It 'DEV-005 keeps an answer that is the same either way' {
        $rows = @(& $script:Join 'e' 10 'EntraJoined')
        (& $script:JoinRun 'k-pass' @($rows + @(& $script:Join 'u' 1 '')) @(@(& $script:KeyOf 'e' 8) + 'u1'))['DEV-005'].status | Should -Be 'pass' -Because 'it has a key'
        (& $script:JoinRun 'k-room' @($rows + @(& $script:Join 'u' 1 '')) (& $script:KeyOf 'e' 10))['DEV-005'].status | Should -Be 'pass' -Because 'ten of eleven is over the limit'
        $fail = (& $script:JoinRun 'k-fail' @($rows + @(& $script:Join 'u' 1 '')) @(@(& $script:KeyOf 'e' 2) + 'u1'))['DEV-005']
        $fail.status | Should -Be 'fail' -Because 'three of eleven at most'
        $fail.judgedOnPart | Should -Match '1 Windows device\(s\) in 08-entra-devices'
        (& $script:JoinRun 'k-phone' @($rows + @(& $script:Join 'u' 5 '' 'Android')) (& $script:KeyOf 'e' 8))['DEV-005'].status | Should -Be 'pass' -Because 'a phone has no BitLocker key to expect'
    }
}

Describe 'A policy of each kind, assigned, for each platform in scope (DEV-028 to DEV-030, DEV-032, DEV-036, DEV-037)' {
    # Microsoft's Zero Trust Assessment asks, per platform, for an assigned compliance policy of that platform's own
    # kind, enrollment notifications, and Defender for Endpoint onboarding Android. A platform the profile leaves out
    # is not applicable, never a pass.
    BeforeAll {
        $script:KindRun = {
            param([string] $Dir, [string[]] $Platforms = @('windows', 'macOS', 'iOS', 'android'), [string] $Byod = 'mdm')
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache }
            $pf = Join-Path $Dir 'profile.json'
            @{ version = 1; identityModel = 'cloud-only'; platforms = $Platforms; byod = $Byod; licenses = @('Intune', 'P1', 'MDE2') } | ConvertTo-Json -Depth 5 | Set-Content $pf
            $r = Invoke-PostureChecks -Evidence $Dir -Domain devices -ProfilePath $pf -PassThru; $by = @{}; foreach ($x in $r.results) { $by[$x.id] = $x }; $by
        }
        $script:Cp = {
            param([string] $Type, [int] $Assignments = 1)
            @{ Id = "cp-$Type"; DisplayName = $Type; Type = $Type; Assignments = $Assignments; DeviceThreatProtectionEnabled = $false; DeviceThreatProtectionRequiredSecurityLevel = 'unavailable' }
        }
        $script:AllKinds = @('windows10CompliancePolicy', 'macOSCompliancePolicy', 'iosCompliancePolicy', 'androidWorkProfileCompliancePolicy')
        $script:Mde = @{ Id = 'fc780465-2017-40d4-a0c5-307022471b92'; PartnerState = 'enabled'; LastHeartbeatDateTime = '2026-11-29T00:00:00Z'; DaysSinceLastHeartbeat = 0; WindowsEnabled = $true; MacEnabled = $true; IosEnabled = $true; AndroidEnabled = $true; MicrosoftDefenderForEndpointAttachEnabled = $false }
        $script:Notify = @{ Id = 'notify'; DisplayName = 'Enrollment notification'; Type = 'deviceEnrollmentNotificationConfiguration'; Priority = 1; Assignments = 1 }
        $script:KindDir = {
            param([string] $Name, $Policies, $Mde, $Enrollment)
            $d = Join-Path $TestDrive $Name
            & $script:Write $d '08-entra-devices' @()
            & $script:Write $d '09-intune-managed-devices' @()
            & $script:Write $d '09-intune-compliance-policies' @($Policies)
            & $script:Write $d '09-intune-mde-connector' @($Mde)
            & $script:Write $d '09-intune-enrollment-restrictions' @($Enrollment)
            $d
        }
        $script:AllPolicies = { @($script:AllKinds | ForEach-Object { & $script:Cp $_ }) }
        $script:Ids = @('DEV-028', 'DEV-029', 'DEV-030', 'DEV-032', 'DEV-036', 'DEV-037')
    }

    It 'passes every one when each kind is there and assigned' {
        $d = & $script:KindDir 'kinds-all' (& $script:AllPolicies) $script:Mde $script:Notify
        $by = & $script:KindRun $d
        foreach ($id in $script:Ids) { $by[$id].status | Should -Be 'pass' -Because "$id`: $($by[$id].reason)" }
    }

    It 'fails <Id> when <What>' -ForEach @(
        @{ Id = 'DEV-028'; What = 'the Windows policy is assigned to nobody'; Drop = ''; Unassign = 'windows10CompliancePolicy'; Add = '' }
        @{ Id = 'DEV-028'; What = 'the only Windows policy is for Windows 8.1'; Drop = 'windows10CompliancePolicy'; Unassign = ''; Add = 'windows81CompliancePolicy' }
        @{ Id = 'DEV-028'; What = 'the only Windows policy has the type windows11CompliancePolicy, which the list does not name'; Drop = 'windows10CompliancePolicy'; Unassign = ''; Add = 'windows11CompliancePolicy' }
        @{ Id = 'DEV-029'; What = 'there is no macOS policy'; Drop = 'macOSCompliancePolicy'; Unassign = ''; Add = '' }
        @{ Id = 'DEV-030'; What = 'there is no iOS policy'; Drop = 'iosCompliancePolicy'; Unassign = ''; Add = '' }
        @{ Id = 'DEV-030'; What = 'the only iOS policy has the type iosDeviceCompliancePolicy, which the list does not name'; Drop = 'iosCompliancePolicy'; Unassign = ''; Add = 'iosDeviceCompliancePolicy' }
        @{ Id = 'DEV-032'; What = 'the only Android policy is for device administrator'; Drop = 'androidWorkProfileCompliancePolicy'; Unassign = ''; Add = 'androidCompliancePolicy' }
    ) {
        $kinds = @($script:AllKinds | Where-Object { $_ -ne $Drop } | ForEach-Object { & $script:Cp $_ $(if ($_ -eq $Unassign) { 0 } else { 1 }) })
        if ($Add) { $kinds += & $script:Cp $Add }
        $d = & $script:KindDir "kinds-$Id-$($Drop)$($Unassign)$($Add)" $kinds $script:Mde $script:Notify
        $by = & $script:KindRun $d
        $by[$Id].status | Should -Be 'fail' -Because $by[$Id].reason
        foreach ($other in @($script:Ids | Where-Object { $_ -ne $Id })) { $by[$other].status | Should -Be 'pass' -Because "$other`: $($by[$other].reason)" }
    }

    It 'fails DEV-036 with no enrollment notification assigned, and DEV-037 with Android onboarding off' {
        $off = $script:Mde.Clone(); $off.AndroidEnabled = $false
        $quiet = $script:Notify.Clone(); $quiet.Assignments = 0
        $d = & $script:KindDir 'notify-mde' (& $script:AllPolicies) $off $quiet
        $by = & $script:KindRun $d
        $by['DEV-036'].status | Should -Be 'fail' -Because $by['DEV-036'].reason
        $by['DEV-037'].status | Should -Be 'fail' -Because $by['DEV-037'].reason
        $by['DEV-012'].status | Should -Be 'pass' -Because 'Windows and macOS onboarding is on, which is what DEV-012 asks'
    }

    It 'fails DEV-037 when the Defender connector is only available, not enabled' {
        $avail = $script:Mde.Clone(); $avail.PartnerState = 'available'
        $d = & $script:KindDir 'mde-available' (& $script:AllPolicies) $avail $script:Notify
        (& $script:KindRun $d)['DEV-037'].status | Should -Be 'fail'
    }

    It 'is not applicable for a platform the profile leaves out, and the work profile check needs BYOD on MDM' {
        $d = & $script:KindDir 'kinds-windows-only' @() $script:Mde $script:Notify
        $by = & $script:KindRun $d @('windows') 'mam'
        foreach ($id in 'DEV-029', 'DEV-030', 'DEV-032', 'DEV-037') { $by[$id].status | Should -Be 'notApplicable' -Because "$id`: $($by[$id].reason)" }
        $by['DEV-028'].status | Should -Be 'fail'
        $by = & $script:KindRun $d @('android') 'mam'
        $by['DEV-032'].status | Should -Be 'notApplicable'
        $by = & $script:KindRun $d @('android') 'mdm'
        $by['DEV-032'].status | Should -Be 'fail'
    }

    It 'has no answer for DEV-037 when the connector row does not say its id, and fails when no row is Defender''s' {
        $noId = $script:Mde.Clone(); $noId.Remove('Id')
        $d = & $script:KindDir 'mde-no-id' (& $script:AllPolicies) $noId $script:Notify
        $r = (& $script:KindRun $d)['DEV-037']
        $r.status | Should -Be 'notEvaluated' -Because 'a row with no id could be the Defender connector'
        $other = $script:Mde.Clone(); $other.Id = 'another-partner'
        $d = & $script:KindDir 'mde-other' (& $script:AllPolicies) $other $script:Notify
        (& $script:KindRun $d)['DEV-037'].status | Should -Be 'fail'
    }

    It 'has no answer when a row does not say its kind or how often it is assigned' {
        $d = & $script:KindDir 'kinds-vague' @(@{ Id = 'x'; DisplayName = 'x' }) @{ Id = 'fc780465-2017-40d4-a0c5-307022471b92'; PartnerState = 'enabled' } @(@{ Id = 'n'; DisplayName = 'n' })
        $by = & $script:KindRun $d
        foreach ($id in $script:Ids) { $by[$id].status | Should -Be 'notEvaluated' -Because "$id`: $($by[$id].reason)" }
    }

    It 'has no answer when a row''s kind is empty, as the collector writes it when Graph sends no @odata.type' {
        # No macOS policy, and one row of no known kind: that row could be the macOS policy.
        $kinds = @($script:AllKinds | Where-Object { $_ -ne 'macOSCompliancePolicy' } | ForEach-Object { & $script:Cp $_ })
        $kinds += & $script:Cp ''
        $quiet = $script:Notify.Clone(); $quiet.Assignments = 0
        $blank = @{ Id = 'blank'; DisplayName = 'blank'; Type = ''; Priority = 2; Assignments = 1 }
        $d = & $script:KindDir 'kinds-empty-type' $kinds $script:Mde @($quiet, $blank)
        $by = & $script:KindRun $d
        $by['DEV-029'].status | Should -Be 'notEvaluated' -Because $by['DEV-029'].reason
        $by['DEV-036'].status | Should -Be 'notEvaluated' -Because "an enrollment row of no kind could be the notification: $($by['DEV-036'].reason)"
        $by['DEV-028'].status | Should -Be 'pass' -Because 'a Windows policy found is an answer whatever the other rows say'
    }

    It 'has no answer when the list holds a null row, never a fail' {
        $kinds = @($script:AllKinds | Where-Object { $_ -ne 'macOSCompliancePolicy' } | ForEach-Object { & $script:Cp $_ })
        $kinds += $null
        $quiet = $script:Notify.Clone(); $quiet.Assignments = 0
        $d = & $script:KindDir 'kinds-null-row' $kinds $script:Mde @($quiet, $null)
        $by = & $script:KindRun $d
        $by['DEV-029'].status | Should -Be 'notEvaluated' -Because "a null row could be the macOS policy: $($by['DEV-029'].reason)"
        $by['DEV-036'].status | Should -Be 'notEvaluated' -Because "a null row could be the notification: $($by['DEV-036'].reason)"
        $by['DEV-030'].status | Should -Be 'pass' -Because $by['DEV-030'].reason
    }

    It 'has no answer for DEV-037 when the connector list holds a null row and no row is Defender''s, never a fail' {
        $other = $script:Mde.Clone(); $other.Id = 'another-partner'
        $d = & $script:KindDir 'mde-null-row' (& $script:AllPolicies) @($other, $null) $script:Notify
        $r = (& $script:KindRun $d)['DEV-037']
        $r.status | Should -Be 'notEvaluated' -Because "a null row could be the Defender connector: $($r.reason)"
        $d = & $script:KindDir 'mde-null-row-found' (& $script:AllPolicies) @($script:Mde, $null) $script:Notify
        (& $script:KindRun $d)['DEV-037'].status | Should -Be 'pass' -Because 'the Defender connector found is an answer whatever the other rows say'
    }
}

Describe 'Intune tenant settings Maester reads (DEV-038 to DEV-040)' {
    # DEV-038: the managed Google Play binding bound and validated, its last app sync a success at most a day before
    # the read (Maester's MT.1095); not applicable when Android Enterprise is not bound. DEV-039: the MDM authority is
    # Intune (MT.1105). DEV-040: a macOS Automated Device Enrollment profile creates a local administrator and sets
    # a password rotation period, as MT.1217 asks (filed out of scope: Maester also fails a tenant without Macs).
    BeforeAll {
        $script:TenantRun = {
            param([string] $Dir, [string[]] $Platforms = @('windows', 'macOS', 'iOS', 'android'))
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache }
            $pf = Join-Path $Dir 'profile.json'
            @{ version = 1; identityModel = 'cloud-only'; platforms = $Platforms; byod = 'mam'; licenses = @('Intune', 'P1') } | ConvertTo-Json -Depth 5 | Set-Content $pf
            $r = Invoke-PostureChecks -Evidence $Dir -Domain devices -ProfilePath $pf -PassThru; $by = @{}; foreach ($x in $r.results) { $by[$x.id] = $x }; $by
        }
        $script:Android = @{ NotFound = $false; BindStatus = 'boundAndValidated'; LastAppSyncStatus = 'success'; LastAppSyncDateTime = '2026-11-29T20:00:00Z'; DaysSinceLastAppSync = 0 }
        $script:MacLaps = @{ TokenName = 'ABM'; Id = 'p1'; DisplayName = 'Macs'; Type = 'depMacOSEnrollmentProfile'; IsDefault = $true; HasAdminAccount = $true; HasPasswordRotation = $true; AutoRotationPeriodInDays = 30; RotateOnRetrieval = $true }
        $script:IosProfile = @{ TokenName = 'ABM'; Id = 'p2'; DisplayName = 'iPhones'; Type = 'depIOSEnrollmentProfile'; IsDefault = $true }
        $script:TenantDir = {
            param([string] $Name, $Android = $script:Android, $Authority = @{ MobileDeviceManagementAuthority = 'intune' }, $Profiles = @($script:MacLaps, $script:IosProfile), $Devices = @(@{ TokenName = 'ABM'; ProfileId = 'p1'; DisplayName = 'Macs'; HasDevices = $true }))
            $d = Join-Path $TestDrive $Name
            & $script:Write $d '08-entra-devices' @()
            & $script:Write $d '09-intune-managed-devices' @()
            & $script:Write $d '09-android-enterprise' $Android
            & $script:Write $d '09-intune-mdm-authority' $Authority
            & $script:Write $d '09-apple-ade-profiles' @($Profiles)
            if ($null -ne $Devices) { & $script:Write $d '09-apple-ade-profile-devices' @($Devices) }
            $d
        }
        $script:TenantIds = @('DEV-038', 'DEV-039', 'DEV-040')
    }

    It 'passes each when the binding is healthy, Intune is the authority, and the Mac profile rotates its admin password' {
        $by = & $script:TenantRun (& $script:TenantDir 'tenant-good')
        foreach ($id in $script:TenantIds) { $by[$id].status | Should -Be 'pass' -Because "$id`: $($by[$id].reason)" }
    }

    It 'fails DEV-038 when <What>' -ForEach @(
        @{ What = 'the binding is bound but not validated'; Key = 'BindStatus'; Value = 'bound' }
        @{ What = 'the last app sync did not succeed'; Key = 'LastAppSyncStatus'; Value = 'credentialsNotValid' }
        @{ What = 'the last app sync was two days before the read'; Key = 'DaysSinceLastAppSync'; Value = 2 }
    ) {
        $a = $script:Android.Clone(); $a[$Key] = $Value
        $by = & $script:TenantRun (& $script:TenantDir "android-$Key" -Android $a)
        $by['DEV-038'].status | Should -Be 'fail' -Because $by['DEV-038'].reason
    }

    It 'passes DEV-038 a day after the last sync, as Maester does' {
        $a = $script:Android.Clone(); $a.DaysSinceLastAppSync = 1
        (& $script:TenantRun (& $script:TenantDir 'android-one-day' -Android $a))['DEV-038'].status | Should -Be 'pass'
    }

    It 'is not applicable for DEV-038 when Android Enterprise is not bound, or Intune has no managed Google Play account' {
        $by = & $script:TenantRun (& $script:TenantDir 'android-not-bound' -Android @{ NotFound = $false; BindStatus = 'notBound'; LastAppSyncStatus = 'success'; DaysSinceLastAppSync = $null })
        $by['DEV-038'].status | Should -Be 'notApplicable' -Because $by['DEV-038'].reason
        $by = & $script:TenantRun (& $script:TenantDir 'android-none' -Android @{ NotFound = $true })
        $by['DEV-038'].status | Should -Be 'notApplicable' -Because $by['DEV-038'].reason
    }

    It 'has no answer for DEV-038 when the file does not say whether there is a binding, or its bind status, or a validated binding never synced' {
        $by = & $script:TenantRun (& $script:TenantDir 'android-vague' -Android @{ NotFound = $false; LastAppSyncStatus = 'success'; DaysSinceLastAppSync = 0 })
        $by['DEV-038'].status | Should -Be 'notEvaluated' -Because $by['DEV-038'].reason
        $a = $script:Android.Clone(); $a.Remove('NotFound')
        (& $script:TenantRun (& $script:TenantDir 'android-no-notfound' -Android $a))['DEV-038'].status | Should -Be 'notEvaluated'
        $a = $script:Android.Clone(); $a.LastAppSyncDateTime = $null; $a.DaysSinceLastAppSync = $null
        (& $script:TenantRun (& $script:TenantDir 'android-never' -Android $a))['DEV-038'].status | Should -Be 'notEvaluated'
    }

    It 'fails DEV-039 for an authority of <Authority>, and has no answer when the file does not say it' -ForEach @(
        @{ Authority = 'unknown' }, @{ Authority = 'office365' }, @{ Authority = 'sccm' }
    ) {
        $by = & $script:TenantRun (& $script:TenantDir "mdm-$Authority" -Authority @{ MobileDeviceManagementAuthority = $Authority })
        $by['DEV-039'].status | Should -Be 'fail' -Because $by['DEV-039'].reason
        $by = & $script:TenantRun (& $script:TenantDir "mdm-vague-$Authority" -Authority @{})
        $by['DEV-039'].status | Should -Be 'notEvaluated' -Because $by['DEV-039'].reason
    }

    It 'fails DEV-040 when <What>' -ForEach @(
        @{ What = 'there is no Automated Device Enrollment profile at all'; Case = 'none' }
        @{ What = 'only an iOS profile is there'; Case = 'ios' }
        @{ What = 'the macOS profile has no local administrator'; Case = 'noadmin' }
        @{ What = 'the macOS profile''s administrator has no password rotation'; Case = 'static' }
    ) {
        $profiles = switch ($Case) {
            'none' { @() }
            'ios' { @($script:IosProfile) }
            'noadmin' { $p = $script:MacLaps.Clone(); $p.HasAdminAccount = $false; $p.HasPasswordRotation = $false; $p.Remove('AutoRotationPeriodInDays'); $p.Remove('RotateOnRetrieval'); @($p) }
            'static' { $p = $script:MacLaps.Clone(); $p.HasPasswordRotation = $false; $p.Remove('AutoRotationPeriodInDays'); $p.Remove('RotateOnRetrieval'); @($p) }
        }
        $by = & $script:TenantRun (& $script:TenantDir "mac-$Case" -Profiles $profiles)
        $by['DEV-040'].status | Should -Be 'fail' -Because $by['DEV-040'].reason
    }

    It 'passes DEV-040 when one Mac profile rotates, whatever another does, as Maester does' {
        $p = $script:MacLaps.Clone(); $p.Id = 'p3'; $p.DisplayName = 'Lab Macs'; $p.IsDefault = $false; $p.HasPasswordRotation = $false
        (& $script:TenantRun (& $script:TenantDir 'mac-mixed' -Profiles @($script:MacLaps, $p)))['DEV-040'].status | Should -Be 'pass'
        $q = $script:MacLaps.Clone(); $q.Id = 'p4'; $q.Remove('HasAdminAccount')
        (& $script:TenantRun (& $script:TenantDir 'mac-one-vague' -Profiles @($script:MacLaps, $q)))['DEV-040'].status | Should -Be 'pass' -Because 'one profile found is an answer whatever the others say'
    }

    It 'fails DEV-040 when no device is assigned to a Mac profile that rotates (Zero Trust 24561)' {
        $status = { param([string] $Name, $Devices, $Profiles = @($script:MacLaps)) "$((& $script:TenantRun (& $script:TenantDir "macdev-$Name" -Profiles $Profiles -Devices $Devices))['DEV-040'].status)" }
        & $status 'empty' @(@{ ProfileId = 'p1'; HasDevices = $false }) | Should -Be 'fail'
        $static = $script:MacLaps.Clone(); $static.Id = 'p3'; $static.HasPasswordRotation = $false
        & $status 'other' @(@{ ProfileId = 'p1'; HasDevices = $false }, @{ ProfileId = 'p3'; HasDevices = $true }) @($script:MacLaps, $static) | Should -Be 'fail' -Because 'the profile with devices is not the one that rotates'
        & $status 'silent' @(@{ ProfileId = 'p1' }) | Should -Be 'notEvaluated' -Because 'a profile whose devices Graph did not send has no answer'
        & $status 'missing' @() | Should -Be 'notEvaluated' -Because 'a profile with no row was not asked about'
        & $status 'older' $null | Should -Be 'notEvaluated' -Because 'an earlier collection has no such file'
        & $status 'older-none' $null @() | Should -Be 'fail' -Because 'with no Mac profile at all the devices do not matter'
    }

    It 'says why the devices of a Mac profile that rotates were not read, in the failed step''s own words (DEV-040)' {
        $dir = & $script:TenantDir 'macdev-refused' -Profiles @($script:MacLaps) -Devices $null
        $logs = InModuleScope TenantKeep.Posture -Parameters @{ D = $dir } { (Get-PostureRunLayout -Folder $D).logs }
        New-Item -ItemType Directory -Path $logs -Force | Out-Null
        @(
            @{ kind = 'step'; state = 'started'; collector = 'Intune'; step = 'Apple ADE profile devices' }
            @{ kind = 'step'; state = 'failed'; collector = 'Intune'; step = 'Apple ADE profile devices'; cause = 'permission'; message = 'Response status code does not indicate success: Forbidden.' }
        ) | ForEach-Object { ConvertTo-Json -InputObject $_ -Compress } | Set-Content -LiteralPath (Join-Path $logs 'journal.jsonl')
        $r = (& $script:TenantRun $dir)['DEV-040']
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match "'Apple ADE profile devices' failed: Response status code does not indicate success: Forbidden\. "
        $static = $script:MacLaps.Clone(); $static.HasPasswordRotation = $false
        & $script:Write $dir '09-apple-ade-profiles' @($static)
        (& $script:TenantRun $dir)['DEV-040'].status | Should -Be 'fail' -Because 'with no profile that rotates the devices do not matter'
    }

    It 'is not applicable for DEV-040 without Macs in the profile, and has no answer when a profile does not say its kind or its admin account' {
        $by = & $script:TenantRun (& $script:TenantDir 'mac-none-no-macs' -Profiles @()) @('windows')
        $by['DEV-040'].status | Should -Be 'notApplicable'
        $p = $script:MacLaps.Clone(); $p.Remove('Type')
        (& $script:TenantRun (& $script:TenantDir 'mac-no-type' -Profiles @($p)))['DEV-040'].status | Should -Be 'notEvaluated'
        $p = $script:MacLaps.Clone(); $p.Remove('HasAdminAccount')
        (& $script:TenantRun (& $script:TenantDir 'mac-no-admin-flag' -Profiles @($p)))['DEV-040'].status | Should -Be 'notEvaluated'
    }

    It 'has no answer for each when its file was not collected' {
        $d = Join-Path $TestDrive 'tenant-missing'
        & $script:Write $d '08-entra-devices' @()
        & $script:Write $d '09-intune-managed-devices' @()
        $by = & $script:TenantRun $d
        foreach ($id in $script:TenantIds) { $by[$id].status | Should -Be 'notEvaluated' -Because "$id`: $($by[$id].reason)" }
    }
}

Describe 'Who may join a device to Entra, and who becomes its local administrator (DEV-041 to DEV-043)' {
    # The tenant's device registration policy (policies/deviceRegistrationPolicy, v1.0), as the Entra collector saves it.
    # DEV-041: joining restricted to selected people or to nobody (Maester's MT.1070). DEV-042: Global Administrators
    # are not added as local administrators on join (MT.1090). DEV-043: the person who joins a device is not added as
    # its local administrator, nobody (MT.1091): Selected fails too.
    BeforeAll {
        $script:Join = { param([string] $Kind) @{ '@odata.type' = "#microsoft.graph.$($Kind)DeviceRegistrationMembership" } }
        $script:Good = {
            @{
                id = 'deviceRegistrationPolicy'; userDeviceQuota = 50; multiFactorAuthConfiguration = 'notRequired'
                azureADJoin = @{
                    isAdminConfigurable = $true; allowedToJoin = @{ '@odata.type' = '#microsoft.graph.enumeratedDeviceRegistrationMembership'; users = @(); groups = @('g-joiners') }
                    localAdmins = @{ enableGlobalAdmins = $false; registeringUsers = (& $script:Join 'no') }
                }
                localAdminPassword = @{ isEnabled = $true }
            }
        }
        $script:RegRun = {
            param([string] $Name, $Policy)
            $d = Join-Path $TestDrive $Name
            & $script:Write $d '08-entra-devices' @()
            & $script:Write $d '09-intune-managed-devices' @()
            if ($null -ne $Policy) { & $script:Write $d '02-device-registration-policy' $Policy }
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache }
            $pf = Join-Path $d 'profile.json'
            @{ version = 1; identityModel = 'cloud-only'; platforms = @('windows'); licenses = @('Intune', 'P1') } | ConvertTo-Json -Depth 5 | Set-Content $pf
            $r = Invoke-PostureChecks -Evidence $d -Domain devices -ProfilePath $pf -PassThru; $by = @{}; foreach ($x in $r.results) { $by[$x.id] = $x }; $by
        }
        $script:RegIds = @('DEV-041', 'DEV-042', 'DEV-043')
    }

    It 'passes each when joining is limited to a group, and neither Global Administrators nor the joining person become local administrators' {
        $by = & $script:RegRun 'reg-good' (& $script:Good)
        foreach ($id in $script:RegIds) { $by[$id].status | Should -Be 'pass' -Because "$id`: $($by[$id].reason)" }
    }

    It 'passes DEV-041 when nobody may join, and fails DEV-043 when selected people become local administrators (MT.1091)' {
        $p = & $script:Good; $p.azureADJoin.allowedToJoin = & $script:Join 'no'; $p.azureADJoin.localAdmins.registeringUsers = @{ '@odata.type' = '#microsoft.graph.enumeratedDeviceRegistrationMembership'; users = @('u-tech'); groups = @() }
        $by = & $script:RegRun 'reg-none-selected' $p
        $by['DEV-041'].status | Should -Be 'pass' -Because $by['DEV-041'].reason
        $by['DEV-043'].status | Should -Be 'fail' -Because $by['DEV-043'].reason
    }

    It 'fails each on Microsoft''s defaults: anyone may join, and Global Administrators and the joining person become local administrators' {
        $p = & $script:Good; $p.azureADJoin.allowedToJoin = & $script:Join 'all'; $p.azureADJoin.localAdmins.enableGlobalAdmins = $true; $p.azureADJoin.localAdmins.registeringUsers = & $script:Join 'all'
        $by = & $script:RegRun 'reg-defaults' $p
        foreach ($id in $script:RegIds) { $by[$id].status | Should -Be 'fail' -Because "$id`: $($by[$id].reason)" }
    }

    It 'fails DEV-041 and DEV-043 on a kind of membership Microsoft has not documented, as Maester does for joining' {
        $p = & $script:Good; $p.azureADJoin.allowedToJoin = @{ '@odata.type' = '#microsoft.graph.someNewDeviceRegistrationMembership' }; $p.azureADJoin.localAdmins.registeringUsers = @{ '@odata.type' = '#microsoft.graph.someNewDeviceRegistrationMembership' }
        $by = & $script:RegRun 'reg-unknown' $p
        $by['DEV-041'].status | Should -Be 'fail' -Because $by['DEV-041'].reason
        $by['DEV-043'].status | Should -Be 'fail' -Because $by['DEV-043'].reason
    }

    It 'has no answer for <Id> when the policy does not say <What>' -ForEach @(
        @{ Id = 'DEV-041'; What = 'who may join'; Case = 'noJoin' }
        @{ Id = 'DEV-041'; What = 'the kind of the join membership'; Case = 'noJoinType' }
        @{ Id = 'DEV-042'; What = 'whether Global Administrators are added'; Case = 'noGa' }
        @{ Id = 'DEV-043'; What = 'whether the joining person is added'; Case = 'noRegistering' }
        @{ Id = 'DEV-043'; What = 'the kind of the local administrator membership'; Case = 'noRegisteringType' }
    ) {
        $p = & $script:Good
        switch ($Case) {
            'noJoin' { $p.azureADJoin.Remove('allowedToJoin') }
            'noJoinType' { $p.azureADJoin.allowedToJoin.Remove('@odata.type') }
            'noGa' { $p.azureADJoin.localAdmins.Remove('enableGlobalAdmins') }
            'noRegistering' { $p.azureADJoin.localAdmins.Remove('registeringUsers') }
            'noRegisteringType' { $p.azureADJoin.localAdmins.registeringUsers.Remove('@odata.type') }
        }
        $by = & $script:RegRun "reg-$Case" $p
        $by[$Id].status | Should -Be 'notEvaluated' -Because $by[$Id].reason
    }

    It 'has no answer for any when the policy says nothing of joining, or was not collected' {
        $p = & $script:Good; $p.Remove('azureADJoin')
        $by = & $script:RegRun 'reg-no-join' $p
        foreach ($id in $script:RegIds) { $by[$id].status | Should -Be 'notEvaluated' -Because "$id`: $($by[$id].reason)" }
        $by = & $script:RegRun 'reg-missing' $null
        foreach ($id in $script:RegIds) {
            $by[$id].status | Should -Be 'notEvaluated' -Because "$id`: $($by[$id].reason)"
            $by[$id].reason | Should -Match '02-device-registration-policy'
        }
    }
}
