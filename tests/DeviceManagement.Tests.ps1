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

    It 'passes when Intune manages everything, and says plainly when the evidence predates the workload read' {
        $d = Join-Path $TestDrive 'clean'
        & $script:Write $d '08-entra-devices' @($script:Entra[2])
        & $script:Write $d '09-intune-managed-devices' @($script:Managed[0])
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
        $script:Mde = @{ Id = 'fc780465-2017-40d4-a0c5-307022471b92'; PartnerState = 'enabled'; WindowsEnabled = $true; MacEnabled = $true; IosEnabled = $true; AndroidEnabled = $true; MicrosoftDefenderForEndpointAttachEnabled = $false }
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
            param([string] $Name, $Android = $script:Android, $Authority = @{ MobileDeviceManagementAuthority = 'intune' }, $Profiles = @($script:MacLaps, $script:IosProfile))
            $d = Join-Path $TestDrive $Name
            & $script:Write $d '08-entra-devices' @()
            & $script:Write $d '09-intune-managed-devices' @()
            & $script:Write $d '09-android-enterprise' $Android
            & $script:Write $d '09-intune-mdm-authority' $Authority
            & $script:Write $d '09-apple-ade-profiles' @($Profiles)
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
