# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }
# The contradiction audit of 2026-11-30 (devices, endpoint and mail): one tenant for each finding that reproduced,
# judged through the engine from its evidence.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-audit-$([guid]::NewGuid().ToString('N'))"
    # One check on the files given, with the profile given: its result.
    $script:Judge = {
        param([string] $Id, [string] $Domain, [System.Collections.IDictionary] $Files, [string] $OrgProfile = '{ "version": 1, "licenses": ["E5", "Intune"], "byod": "mam", "platforms": ["windows", "iOS", "android", "macOS"] }')
        $d = Join-Path $script:Root ([guid]::NewGuid().ToString('N')); $null = New-Item -ItemType Directory -Force -Path $d
        foreach ($name in @($Files.get_Keys())) { ConvertTo-Json -InputObject $Files[$name] -Depth 8 | Set-Content -LiteralPath (Join-Path $d "$name.json") }
        $p = Join-Path $d 'profile.json'; Set-Content -LiteralPath $p -Value $OrgProfile
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        @((Invoke-PostureChecks -Evidence $d -ProfilePath $p -Domain $Domain -PassThru).results | Where-Object { $_.id -eq $Id })[0]
    }
    $script:Single = { param([string] $Platform, [hashtable] $With) $r = @{ Id = 's'; DisplayName = 's'; Type = 'deviceEnrollmentPlatformRestrictionConfiguration'; Priority = 1; Assignments = 1; PlatformType = $Platform; Targets = @('group') }; foreach ($k in $With.Keys) { $r[$k] = $With[$k] }; $r }
    $script:Default = { param([hashtable] $With = @{}) $r = @{ Id = 'd'; Type = 'deviceEnrollmentPlatformRestrictionsConfiguration'; Priority = 0; Assignments = 1 }; foreach ($k in 'windows', 'macOS', 'ios', 'android', 'androidForWork') { $r["$($k)PlatformBlocked"] = $false; $r["$($k)PersonalBlocked"] = $false }; foreach ($k in $With.Keys) { $r[$k] = $With[$k] }; $r }
}

AfterAll { if (Test-Path -LiteralPath $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force } }

Describe 'Enrollment restrictions (DEV-009, DEV-016)' {
    It 'does not take an iOS restriction for a group as Windows closed' {
        $ios = & $script:Single 'ios' @{ iosPlatformBlocked = $false; iosPersonalBlocked = $true; windowsPersonalBlocked = $true }
        (& $script:Judge 'DEV-009' 'devices' @{ '09-intune-enrollment-restrictions' = @((& $script:Default), $ios) }).status | Should -Be 'fail'
        (& $script:Judge 'DEV-009' 'devices' @{ '09-intune-enrollment-restrictions' = @((& $script:Default @{ windowsPersonalBlocked = $true }), $ios) }).status | Should -Be 'pass'
    }

    It 'judges the restriction that governs everyone, by priority and by whom it reaches' {
        $tight = { param([string[]] $To, [int] $Priority = 1) & $script:Single 'windows' @{ Id = "t$Priority"; DisplayName = "Tight $Priority"; Priority = $Priority; Targets = $To; windowsPersonalBlocked = $true; windowsPlatformBlocked = $false } }
        $loose = { param([string[]] $To, [int] $Priority = 1) & $script:Single 'windows' @{ Id = "l$Priority"; DisplayName = "Loose $Priority"; Priority = $Priority; Targets = $To; windowsPersonalBlocked = $false; windowsPlatformBlocked = $false } }
        $open = & $script:Default; $shut = & $script:Default @{ windowsPersonalBlocked = $true }
        $status = { param([object[]] $Rows) (& $script:Judge 'DEV-009' 'devices' @{ '09-intune-enrollment-restrictions' = $Rows }).status }
        & $status @($open, (& $tight @('allUsers'))) | Should -Be 'pass' -Because 'the default applies only until a higher-priority policy is assigned'
        & $status @($shut, (& $loose @('allUsers'))) | Should -Be 'fail'
        & $status @($open, (& $tight @('group'))) | Should -Be 'fail' -Because 'a group restriction that tightens leaves everyone else on the default'
        & $status @($shut, (& $loose @('group'))) | Should -Be 'fail' -Because 'a group restriction loosens it for its members'
        & $status @($open, (& $tight @('allUsers') 1), (& $loose @('group') 2)) | Should -Be 'pass' -Because 'nobody reaches the second'
        & $status @($open, (& $loose @('group') 1), (& $tight @('allUsers') 2)) | Should -Be 'fail'
        & $status @($open, (& $tight @('allUsers', 'groupExcluded'))) | Should -Be 'fail' -Because 'the excluded meet the default'
        & $status @($open, (& $tight @('allUsers+filter'))) | Should -Be 'fail' -Because 'a device the filter leaves out meets the default'
        & $status @($shut, (& $loose @('group+filter'))) | Should -Be 'notEvaluated' -Because 'the filter may leave personal devices out, as Microsoft documents'
        $off = & $loose @('allUsers'); $off.Assignments = 0; $off.Targets = @()
        & $status @($shut, $off) | Should -Be 'pass' -Because 'it is assigned to nobody'
        (& $script:Judge 'DEV-009' 'devices' @{ '09-intune-enrollment-restrictions' = @($shut, (& $loose @('group'))) }).affected.name | Should -Be @('Loose 1')
    }

    It 'has no answer on two restrictions of the same priority that disagree, unless something before them lets personal devices in' {
        $row = { param([string] $Name, [bool] $Blocked, [string[]] $To, [int] $Priority = 1) & $script:Single 'windows' @{ Id = $Name; DisplayName = $Name; Priority = $Priority; Targets = $To; windowsPersonalBlocked = $Blocked; windowsPlatformBlocked = $false } }
        $judge = { param([object[]] $Rows) & $script:Judge 'DEV-009' 'devices' @{ '09-intune-enrollment-restrictions' = $Rows } }
        $shut = & $script:Default @{ windowsPersonalBlocked = $true }
        foreach ($pair in @((& $row 'Tight' $true @('allUsers')), (& $row 'Loose' $false @('group'))), @((& $row 'Loose' $false @('group')), (& $row 'Tight' $true @('allUsers')))) {
            $r = & $judge @(@($shut) + $pair)
            $r.status | Should -Be 'notEvaluated' -Because 'which comes first is not known'
            $r.reason | Should -Match 'same priority'
        }
        (& $judge @($shut, (& $row 'Tight' $true @('allUsers')), (& $row 'Tighter' $true @('group')))).status | Should -Be 'pass' -Because 'they agree'
        (& $judge @($shut, (& $row 'First' $false @('group') 1), (& $row 'Tight' $true @('allUsers') 2), (& $row 'Loose' $false @('group') 2))).status | Should -Be 'fail'
        (& $judge @($shut, (& $row 'All' $true @('allUsers') 1), (& $row 'Tight' $true @('group') 2), (& $row 'Loose' $false @('group') 2))).status | Should -Be 'pass' -Because 'nobody reaches them'
        $phones = @{ iosPersonalBlocked = $true; macOSPersonalBlocked = $true; androidPersonalBlocked = $true; androidForWorkPersonalBlocked = $true }
        $ios = { param([string] $Name, [bool] $Blocked, [string[]] $To) & $script:Single 'ios' @{ DisplayName = $Name; Targets = $To; iosPersonalBlocked = $Blocked; iosPlatformBlocked = $false } }
        $r = & $script:Judge 'DEV-016' 'devices' @{ '09-intune-enrollment-restrictions' = @((& $script:Default $phones), (& $ios 'Tight' $true @('allUsers')), (& $ios 'Loose' $false @('group'))) }
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'same priority'
    }

    It 'has no answer on a run that did not say whom a restriction reaches, where it disagrees with the rest' {
        $old = { param([bool] $Blocked) $r = & $script:Single 'windows' @{ windowsPersonalBlocked = $Blocked; windowsPlatformBlocked = $false }; $r.Remove('Targets'); $r }
        $status = { param([object[]] $Rows) (& $script:Judge 'DEV-009' 'devices' @{ '09-intune-enrollment-restrictions' = $Rows }) }
        (& $status @((& $script:Default), (& $old $true))).status | Should -Be 'notEvaluated'
        $r = & $status @((& $script:Default @{ windowsPersonalBlocked = $true }), (& $old $false))
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'Collect Intune again'
        (& $status @((& $script:Default @{ windowsPersonalBlocked = $true }), (& $old $true))).status | Should -Be 'pass' -Because 'it says the same as the default'
    }

    It 'takes a target whose reach is not known (<Kind>) for no answer, never for a closing or an opening' -ForEach @(@{ Kind = 'unknown' }, @{ Kind = 'allDevices' }) {
        $row = { param([string] $Platform, [bool] $Blocked, [string[]] $To, [int] $Priority = 1) & $script:Single $Platform @{ Id = "r$Priority"; DisplayName = "Restriction $Priority"; Priority = $Priority; Targets = $To; "$($Platform)PersonalBlocked" = $Blocked; "$($Platform)PlatformBlocked" = $false } }
        $phones = @{ iosPersonalBlocked = $true; macOSPersonalBlocked = $true; androidPersonalBlocked = $true; androidForWorkPersonalBlocked = $true }
        $phonesOpen = $phones.Clone(); $phonesOpen.iosPersonalBlocked = $false
        foreach ($case in @(@{ Id = 'DEV-009'; On = 'windows'; Open = (& $script:Default); Shut = (& $script:Default @{ windowsPersonalBlocked = $true }) }, @{ Id = 'DEV-016'; On = 'ios'; Open = (& $script:Default $phonesOpen); Shut = (& $script:Default $phones) })) {
            $status = { param([object[]] $Rows) (& $script:Judge $case.Id 'devices' @{ '09-intune-enrollment-restrictions' = $Rows }).status }
            & $status @($case.Open, (& $row $case.On $true @('allUsers', $Kind))) | Should -Be 'notEvaluated' -Because "$($case.Id): it hides no open default"
            & $status @($case.Open, (& $row $case.On $true @($Kind))) | Should -Be 'notEvaluated' -Because $case.Id
            & $status @($case.Shut, (& $row $case.On $false @($Kind))) | Should -Be 'notEvaluated' -Because $case.Id
            & $status @($case.Shut, (& $row $case.On $false @($Kind) 1), (& $row $case.On $true @('allUsers') 2)) | Should -Be 'notEvaluated' -Because "$($case.Id): it comes before the one for everybody"
            & $status @($case.Shut, (& $row $case.On $true @($Kind))) | Should -Be 'pass' -Because "$($case.Id): it says the same as the rest"
            & $status @($case.Shut, (& $row $case.On $false @('group') 1), (& $row $case.On $false @($Kind) 2)) | Should -Be 'fail' -Because "$($case.Id): an opening that is known stands"
        }
    }

    It 'gives a restriction aimed only at Configuration Manager collections no credit, and counts the way in it opens' {
        # Microsoft documents assigning a platform restriction to groups or all users (create-platform-restrictions,
        # ms.date 2026-11-11), never to a collection; who is in one is not read. As DEV-010 and DEV-011 read a policy
        # aimed at collections alone, it closes nothing, and as the endpoint checks read one that weakens, the devices
        # of the collection may enrol under it.
        $row = { param([string] $Platform, [bool] $Blocked, [string[]] $To, [int] $Priority = 1) & $script:Single $Platform @{ Id = "r$Priority"; DisplayName = "Restriction $Priority"; Priority = $Priority; Targets = $To; "$($Platform)PersonalBlocked" = $Blocked; "$($Platform)PlatformBlocked" = $false } }
        $phones = @{ iosPersonalBlocked = $true; macOSPersonalBlocked = $true; androidPersonalBlocked = $true; androidForWorkPersonalBlocked = $true }
        $phonesOpen = $phones.Clone(); $phonesOpen.iosPersonalBlocked = $false
        $cm = @('configurationManagerCollection')
        foreach ($case in @(@{ Id = 'DEV-009'; On = 'windows'; Open = (& $script:Default); Shut = (& $script:Default @{ windowsPersonalBlocked = $true }) }, @{ Id = 'DEV-016'; On = 'ios'; Open = (& $script:Default $phonesOpen); Shut = (& $script:Default $phones) })) {
            $judge = { param([object[]] $Rows) & $script:Judge $case.Id 'devices' @{ '09-intune-enrollment-restrictions' = $Rows } }
            (& $judge @($case.Open, (& $row $case.On $true $cm))).status | Should -Be 'fail' -Because "$($case.Id): a closing aimed at a collection alone closes nothing, and the default is open"
            (& $judge @($case.Shut, (& $row $case.On $true @('configurationManagerCollection', 'groupExcluded')))).status | Should -Be 'pass' -Because $case.Id
            $r = & $judge @($case.Shut, (& $row $case.On $false $cm))
            $r.status | Should -Be 'fail' -Because "$($case.Id): the devices of the collection may enrol under it"
            ($r.affected | ConvertTo-Json -Depth 4) | Should -Match 'Restriction 1'
            (& $judge @($case.Shut, (& $row $case.On $false $cm 1), (& $row $case.On $true @('allUsers') 2))).status | Should -Be 'fail' -Because "$($case.Id): it comes before the one for everybody"
            (& $judge @($case.Open, (& $row $case.On $true @('allUsers', 'configurationManagerCollection')))).status | Should -Be 'pass' -Because "$($case.Id): it reaches all users, whatever the collection adds"
            $r = & $judge @($case.Shut, (& $row $case.On $false @('configurationManagerCollection+filter')))
            $r.status | Should -Be 'notEvaluated' -Because "$($case.Id): the filter may leave personal devices out, as for a group"
            $r.reason | Should -Not -Match '0\.4\.1'
        }
    }

    It 'says what is not known of a restriction on a fresh run, and names an older collection only on a row from one' {
        $loose = { param([hashtable] $With) $r = & $script:Single 'windows' @{ DisplayName = 'Loose'; windowsPersonalBlocked = $false; windowsPlatformBlocked = $false }; foreach ($k in $With.Keys) { $r[$k] = $With[$k] }; $r }
        $judge = { param([object] $Row) & $script:Judge 'DEV-009' 'devices' @{ '09-intune-enrollment-restrictions' = @((& $script:Default @{ windowsPersonalBlocked = $true }), $Row) } }
        $r = & $judge (& $loose @{ Targets = @('unknown') })
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Not -Match '0\.4\.1' -Because 'the run read its targets; one is of a kind the collector does not know'
        $r.reason | Should -Match 'Loose'
        $r.reason | Should -Match 'kind'
        # This collector leaves out Assignments and Targets together when Graph returned no assignments.
        $unsaid = & $loose @{}; $unsaid.Remove('Assignments'); $unsaid.Remove('Targets')
        $r = & $judge $unsaid
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Not -Match '0\.4\.1'
        $r.reason | Should -Match 'Collect Intune again'
        $r = & $judge (& $loose @{ Priority = $null })
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'priority'
        $r.reason | Should -Not -Match '0\.4\.1'
        # Before 0.4.1 a row counted its assignments and wrote no Targets.
        $old = & $loose @{}; $old.Remove('Targets')
        $r = & $judge $old
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'before 0\.4\.1'
        $r.reason | Should -Match 'Collect Intune again'
    }

    It 'names a target of a kind the collector does not know, not missing assignments, on a fresh row with no count' {
        # The collector leaves Assignments out when every assignment's target is of a kind it does not know, and still
        # writes Targets: whom it is assigned to is said, and collecting again reads the same targets.
        $row = & $script:Single 'windows' @{ DisplayName = 'Loose'; Targets = @('unknown'); windowsPersonalBlocked = $false; windowsPlatformBlocked = $false }; $row.Remove('Assignments')
        $r = & $script:Judge 'DEV-009' 'devices' @{ '09-intune-enrollment-restrictions' = @((& $script:Default @{ windowsPersonalBlocked = $true }), $row) }
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'Loose is assigned to a target of a kind the collector does not know'
        $r.reason | Should -Not -Match 'does not say whom it is assigned to'
        $r.reason | Should -Not -Match 'Collect Intune again' -Because 'a new collection reads the same targets'
    }

    It 'says the count and the targets disagree, not an unknown kind, when that is the cause (<What>)' -ForEach @(
        @{ What = 'a count that is no number'; Assignments = 'several'; Targets = @('group'); Says = 'does not give its count of assignments as a number' }
        @{ What = 'a count beside excluded groups only'; Assignments = 1; Targets = @('groupExcluded'); Says = 'has a count of assignments that its targets do not bear out' }
        @{ What = 'a count beside no targets'; Assignments = 2; Targets = @(); Says = 'has a count of assignments that its targets do not bear out' }
    ) {
        $row = & $script:Single 'windows' @{ DisplayName = 'Loose'; Assignments = $Assignments; Targets = $Targets; windowsPersonalBlocked = $false; windowsPlatformBlocked = $false }
        $r = & $script:Judge 'DEV-009' 'devices' @{ '09-intune-enrollment-restrictions' = @((& $script:Default @{ windowsPersonalBlocked = $true }), $row) }
        $r.status | Should -Be 'notEvaluated' -Because $What
        $r.reason | Should -Match "Loose $Says"
        $r.reason | Should -Not -Match 'kind' -Because 'every target is of a kind the collector knows'
        # This version of the collector writes no such row, so it comes from another collection.
        $r.reason | Should -Match 'Collect Intune again'
    }

    It 'fails on a closed restriction aimed at collections alone that does not say its priority, beside an open default' {
        # It earns no credit whatever its priority, so its priority cannot change the answer.
        $phones = @{ iosPersonalBlocked = $true; macOSPersonalBlocked = $true; androidPersonalBlocked = $true; androidForWorkPersonalBlocked = $true }
        $phonesOpen = $phones.Clone(); $phonesOpen.iosPersonalBlocked = $false
        foreach ($case in @(@{ Id = 'DEV-009'; On = 'windows'; Open = (& $script:Default) }, @{ Id = 'DEV-016'; On = 'ios'; Open = (& $script:Default $phonesOpen) })) {
            $cm = & $script:Single $case.On @{ DisplayName = 'Collections'; Priority = $null; Targets = @('configurationManagerCollection'); "$($case.On)PersonalBlocked" = $true; "$($case.On)PlatformBlocked" = $false }
            $r = & $script:Judge $case.Id 'devices' @{ '09-intune-enrollment-restrictions' = @($case.Open, $cm) }
            $r.status | Should -Be 'fail' -Because "$($case.Id): $($r.reason)"
            # An opening aimed at collections alone still counts, so where it stands in the order still matters.
            $shut = $(if ($case.Id -eq 'DEV-009') { & $script:Default @{ windowsPersonalBlocked = $true } } else { & $script:Default $phones })
            $cm["$($case.On)PersonalBlocked"] = $false
            (& $script:Judge $case.Id 'devices' @{ '09-intune-enrollment-restrictions' = @($shut, $cm) }).status | Should -Be 'notEvaluated' -Because $case.Id
        }
    }

    It 'does the same for phones (DEV-016)' {
        $base = @{ iosPersonalBlocked = $true; macOSPersonalBlocked = $true; androidPersonalBlocked = $true }
        $work = { param([bool] $Blocked, [string[]] $To) & $script:Single 'androidForWork' @{ DisplayName = 'Work profile'; Targets = $To; androidForWorkPersonalBlocked = $Blocked; androidForWorkPlatformBlocked = $false } }
        $status = { param([object[]] $Rows) (& $script:Judge 'DEV-016' 'devices' @{ '09-intune-enrollment-restrictions' = $Rows }) }
        (& $status @((& $script:Default $base), (& $work $true @('allUsers')))).status | Should -Be 'pass'
        (& $status @((& $script:Default $base), (& $work $true @('group')))).status | Should -Be 'fail'
        $base.androidForWorkPersonalBlocked = $true
        $r = & $status @((& $script:Default $base), (& $work $false @('group')))
        $r.status | Should -Be 'fail'
        $r.affected.detail | Should -Match 'Work profile'
        (& $status @((& $script:Default $base), (& $work $false @('allUsers')))).status | Should -Be 'fail'
    }

    It 'counts a platform blocked altogether as closed, and has no answer without the default or its switches' {
        (& $script:Judge 'DEV-009' 'devices' @{ '09-intune-enrollment-restrictions' = @(, (& $script:Default @{ windowsPlatformBlocked = $true })) }).status | Should -Be 'pass'
        (& $script:Judge 'DEV-009' 'devices' @{ '09-intune-enrollment-restrictions' = @() }).status | Should -Be 'notEvaluated'
        $bare = & $script:Default; $bare.Remove('windowsPlatformBlocked')
        (& $script:Judge 'DEV-009' 'devices' @{ '09-intune-enrollment-restrictions' = @(, $bare) }).status | Should -Be 'notEvaluated'
    }

    It 'asks for the Android work profile as well as device administrator' {
        $closed = @{ iosPersonalBlocked = $true; macOSPersonalBlocked = $true; androidPersonalBlocked = $true }
        $r = & $script:Judge 'DEV-016' 'devices' @{ '09-intune-enrollment-restrictions' = @(, (& $script:Default $closed)) }
        $r.status | Should -Be 'fail'
        $r.affected.name | Should -Be @('android')
        $r.affected.detail | Should -Match 'with a work profile'
        $r.affected.detail | Should -Match 'restriction: Default restriction' -Because 'the default carries no name here'
        $closed.androidForWorkPersonalBlocked = $true
        (& $script:Judge 'DEV-016' 'devices' @{ '09-intune-enrollment-restrictions' = @(, (& $script:Default $closed)) }).status | Should -Be 'pass'
        (& $script:Judge 'DEV-016' 'devices' @{ '09-intune-enrollment-restrictions' = @(, (& $script:Default @{ iosPersonalBlocked = $true; macOSPlatformBlocked = $true; androidPlatformBlocked = $true; androidForWorkPersonalBlocked = $true })) }).status | Should -Be 'pass'
    }
}

Describe 'Device risk in compliance (DEV-015)' {
    BeforeAll {
        $script:Policy = { param([string] $Type, [hashtable] $With) $r = @{ Id = $Type; DisplayName = $Type; Type = $Type; Assignments = 1; DeviceThreatProtectionEnabled = $false; DeviceThreatProtectionRequiredSecurityLevel = 'unavailable' }; foreach ($k in $With.Keys) { $r[$k] = $With[$k] }; $r }
        $script:Risk = { param($Policies) & $script:Judge 'DEV-015' 'devices' @{ '09-intune-compliance-policies' = @($Policies) } '{ "version": 1, "licenses": ["E5", "MDE2", "MDO2", "Intune"], "platforms": ["windows", "iOS", "android", "macOS"] }' }
    }

    It 'reads Defender''s own level on Macs and phones, never the threat defence partner''s' {
        (& $script:Risk @(, (& $script:Policy 'macOSCompliancePolicy' @{ AdvancedThreatProtectionRequiredSecurityLevel = 'low' }))).status | Should -Be 'pass'
        foreach ($type in 'macOSCompliancePolicy', 'iosCompliancePolicy', 'androidDeviceOwnerCompliancePolicy') {
            (& $script:Risk @(, (& $script:Policy $type @{ DeviceThreatProtectionEnabled = $true; DeviceThreatProtectionRequiredSecurityLevel = 'low'; AdvancedThreatProtectionRequiredSecurityLevel = 'notSet' }))).status | Should -Be 'fail'
        }
    }

    It 'accepts Clear and Low alone, and has no answer where the level was not read' {
        (& $script:Risk @(, (& $script:Policy 'windows10CompliancePolicy' @{ DeviceThreatProtectionEnabled = $true; DeviceThreatProtectionRequiredSecurityLevel = 'secured' }))).status | Should -Be 'pass'
        foreach ($level in 'medium', 'high') { (& $script:Risk @(, (& $script:Policy 'windows10CompliancePolicy' @{ DeviceThreatProtectionEnabled = $true; DeviceThreatProtectionRequiredSecurityLevel = $level }))).status | Should -Be 'fail' }
        (& $script:Risk @(, (& $script:Policy 'macOSCompliancePolicy' @{}))).status | Should -Be 'notEvaluated' -Because 'a run from before the property was read'
        (& $script:Risk @((& $script:Policy 'windows10CompliancePolicy' @{ DeviceThreatProtectionEnabled = $true; DeviceThreatProtectionRequiredSecurityLevel = 'low' }), (& $script:Policy 'aospDeviceOwnerCompliancePolicy' @{}))).status | Should -Be 'pass' -Because 'an AOSP policy has no such setting'
    }
}

Describe 'Intune connections (DEV-002, DEV-008, DEV-012)' {
    It 'does not let an Intune cleanup rule stand for stale Entra devices' {
        $stale = @{ DeviceId = 'a'; DisplayName = 'OLD-PC'; AccountEnabled = $true; Stale = $true; OperatingSystem = 'Windows'; JoinType = 'EntraJoined'; IsManaged = $false; IsCompliant = $false; ApproximateLastSignInDateTime = '2025-01-01T00:00:00Z' }
        (& $script:Judge 'DEV-002' 'devices' @{ '08-entra-devices' = @(, $stale); '09-intune-device-cleanup' = @{ Enabled = $true; DeviceInactivityBeforeRetirementInDays = 90 } }).status | Should -Be 'fail'
    }

    It 'fails a VPP token that stopped syncing, and has no answer where the run did not count the days' {
        $apns = @{ Present = $true; ExpirationDateTime = [datetime]::UtcNow.AddDays(300).ToString('o') }
        $token = { param([hashtable] $With) $r = @{ OrganizationName = 'Contoso'; ExpirationDateTime = [datetime]::UtcNow.AddDays(300).ToString('o'); LastSyncDateTime = '2026-10-01T00:00:00Z' }; foreach ($k in $With.Keys) { $r[$k] = $With[$k] }; @(, $r) }
        (& $script:Judge 'DEV-008' 'devices' @{ '09-apple-push-cert' = $apns; '09-apple-vpp-tokens' = (& $token @{ DaysSinceLastSync = 1 }) }).status | Should -Be 'pass'
        $bad = & $script:Judge 'DEV-008' 'devices' @{ '09-apple-push-cert' = $apns; '09-apple-vpp-tokens' = (& $token @{ DaysSinceLastSync = 30 }) }
        $bad.status | Should -Be 'fail'
        $bad.affected.detail | Should -Match 'last synced 2026-10-01'
        (& $script:Judge 'DEV-008' 'devices' @{ '09-apple-push-cert' = $apns; '09-apple-vpp-tokens' = (& $token @{ DaysSinceLastSync = $null }) }).status | Should -Be 'fail'
        (& $script:Judge 'DEV-008' 'devices' @{ '09-apple-push-cert' = $apns; '09-apple-vpp-tokens' = (& $token @{}) }).status | Should -Be 'notEvaluated'
        (& $script:Judge 'DEV-008' 'devices' @{ '09-apple-push-cert' = $apns; '09-apple-vpp-tokens' = @() }).status | Should -Be 'pass'
    }

    It 'takes Defender''s connector alone, enabled and heard from' {
        $connector = { param([hashtable] $With) $r = @{ Id = 'fc780465-2017-40d4-a0c5-307022471b92'; PartnerState = 'enabled'; LastHeartbeatDateTime = '2026-11-29T00:00:00Z'; DaysSinceLastHeartbeat = 0; WindowsEnabled = $true; MacEnabled = $false; MicrosoftDefenderForEndpointAttachEnabled = $false }; foreach ($k in $With.Keys) { $r[$k] = $With[$k] }; $r }
        $status = { param($Row) (& $script:Judge 'DEV-012' 'devices' @{ '09-intune-mde-connector' = @($Row) } '{ "version": 1, "licenses": ["E5", "MDE2", "MDO2", "Intune"], "platforms": ["windows"] }').status }
        & $status (& $connector @{}) | Should -Be 'pass'
        & $status (& $connector @{ Id = '2c7790de-8b02-4814-85cf-e0c59380dee8' }) | Should -Be 'fail' -Because 'that is another vendor''s connector'
        & $status (& $connector @{ PartnerState = 'available' }) | Should -Be 'fail'
        & $status (& $connector @{ DaysSinceLastHeartbeat = 30 }) | Should -Be 'fail'
        $bare = & $connector @{}; $bare.Remove('DaysSinceLastHeartbeat')
        & $status (& $connector @{ DaysSinceLastHeartbeat = $null; LastHeartbeatDateTime = $null }) | Should -Be 'fail' -Because 'it has never been heard from'
        & $status $bare | Should -Be 'notEvaluated'
    }
}

Describe 'Defender Antivirus, every assigned policy (EP-005, EP-007, EP-026 to EP-031)' {
    BeforeAll {
        $script:Set = { param([string] $Policy, [string] $Setting, [string] $Value) @{ PolicyId = $Policy; PolicyName = $Policy; Platforms = 'windows10'; SettingDefinitionId = "device_vendor_msft_policy_config_defender_$Setting"; Value = $Value } }
        $script:Pick = { param([string] $Policy, [string] $Setting, [string] $Suffix) & $script:Set $Policy $Setting "device_vendor_msft_policy_config_defender_$($Setting)_$Suffix" }
        $script:Av = {
            param([string] $Id, [object[]] $Rows)
            $catalog = @('all', 'pilot' | ForEach-Object { @{ Id = $_; Name = $_; Platforms = 'windows10'; Technologies = 'mdm,microsoftSense'; TemplateFamily = 'endpointSecurityAntivirus'; TemplateDisplayName = 'Microsoft Defender Antivirus'; Assignments = 1; Targets = @('group') } })
            & $script:Judge $Id 'endpoint' @{ '09-intune-config-profiles-settings-catalog' = $catalog; '09-intune-policy-settings' = @($Rows) } '{ "version": 1, "licenses": ["E5", "MDE2", "MDO2", "Intune"], "platforms": ["windows"] }'
        }
        $script:Full = @((& $script:Pick 'all' 'allowrealtimemonitoring' '1'), (& $script:Pick 'all' 'allowcloudprotection' '1'), (& $script:Pick 'all' 'puaprotection' '1'), (& $script:Pick 'all' 'submitsamplesconsent' '1'), (& $script:Pick 'all' 'schedulescanday' '0'))
    }

    It 'fails a policy that turns a setting off whatever another sets, names it, and lets one that leaves it out stand' {
        (& $script:Av 'EP-005' $script:Full).status | Should -Be 'pass' -Because 'the pilot policy leaves the settings out'
        $off = & $script:Av 'EP-005' @($script:Full + (& $script:Pick 'pilot' 'allowrealtimemonitoring' '0'))
        $off.status | Should -Be 'fail'
        $off.affected.name | Should -Be @('real-time protection')
        $off.affected.detail | Should -Match 'pilot'
        (& $script:Av 'EP-005' @($script:Full | Select-Object -Skip 1)).affected.detail | Should -Be 'not set in any assigned Windows policy'
    }

    It 'does the same for <Id> on <Setting>' -ForEach @(
        @{ Id = 'EP-007'; Setting = 'enablenetworkprotection'; Good = '1'; Bad = '0'; Rest = @() }
        @{ Id = 'EP-026'; Setting = 'allowemailscanning'; Good = '1'; Bad = '0'; Rest = @('allowarchivescanning_1', 'allowscriptscanning_1', 'allowfullscanremovabledrivescanning_1', 'allowscanningnetworkfiles_1') }
        @{ Id = 'EP-027'; Setting = 'allowbehaviormonitoring'; Good = '1'; Bad = '0'; Rest = @('realtimescandirection_0') }
        @{ Id = 'EP-028'; Setting = 'cloudblocklevel'; Good = '2'; Bad = '0'; Rest = @('cloudextendedtimeout=50') }
        @{ Id = 'EP-028'; Setting = 'cloudextendedtimeout'; Good = '=50'; Bad = '=10'; Rest = @('cloudblocklevel_2') }
        @{ Id = 'EP-029'; Setting = 'checkforsignaturesbeforerunningscan'; Good = '1'; Bad = '0'; Rest = @('signatureupdateinterval=4') }
        @{ Id = 'EP-029'; Setting = 'signatureupdateinterval'; Good = '=4'; Bad = '=24'; Rest = @('checkforsignaturesbeforerunningscan_1') }
        @{ Id = 'EP-031'; Setting = 'daystoretaincleanedmalware'; Good = '=60'; Bad = '=5'; Rest = @() }
    ) {
        $row = { param([string] $Policy, [string] $Name, [string] $Value) if ($Value[0] -eq '=') { & $script:Set $Policy $Name $Value.Substring(1) } else { & $script:Pick $Policy $Name $Value } }
        $base = @(foreach ($x in $Rest) { if ($x -match '^(.+)(=\d+)$') { & $row 'all' $Matches[1] $Matches[2] } elseif ($x -match '^(.+)_(\d)$') { & $row 'all' $Matches[1] $Matches[2] } }) + @(& $row 'all' $Setting $Good)
        (& $script:Av $Id $base).status | Should -Be 'pass'
        $bad = & $script:Av $Id @($base + (& $row 'pilot' $Setting $Bad))
        $bad.status | Should -Be 'fail'
        "$($bad.affected.detail)" | Should -Match 'pilot'
        (& $script:Av $Id @($base | Where-Object { $_.SettingDefinitionId -notlike "*$Setting" }) ).status | Should -Be 'fail' -Because 'no policy sets it'
    }

    It 'has no answer on a policy whose value was not read' {
        (& $script:Av 'EP-007' @((& $script:Pick 'all' 'enablenetworkprotection' '1'), (& $script:Set 'pilot' 'enablenetworkprotection' ''))).status | Should -Be 'notEvaluated'
        (& $script:Av 'EP-031' @((& $script:Set 'all' 'daystoretaincleanedmalware' '60'), (& $script:Set 'pilot' 'daystoretaincleanedmalware' ''))).status | Should -Be 'notEvaluated'
        (& $script:Av 'EP-031' @((& $script:Set 'all' 'daystoretaincleanedmalware' '5'), (& $script:Set 'pilot' 'daystoretaincleanedmalware' ''))).status | Should -Be 'fail'
    }
}

Describe 'Phones and Defender state (EP-018, EP-046, EP-039, EP-020, EP-021, EP-024)' {
    BeforeAll {
        $script:Phones = {
            param([string] $Id, [string] $Platforms, [string[]] $Protected = @('ios'))
            & $script:Judge $Id 'endpoint' @{
                '09-intune-config-profiles-settings-catalog' = @()
                '09-intune-app-protection-policies'          = @($Protected | ForEach-Object { @{ Id = $_; Type = "$($_)ManagedAppProtection"; IsAssigned = $true } })
                '09-intune-app-protection-access'            = @()
                # The settings count only for a policy the list says is assigned (IntuneAssignmentReach.Tests.ps1).
                '09-intune-compliance-policies'              = @(@{ Id = 'cp-ios'; Type = 'iosCompliancePolicy'; Assignments = 1 }, @{ Id = 'cp-android'; Type = 'androidDeviceOwnerCompliancePolicy'; Assignments = 1 })
                '09-intune-compliance-policy-settings'       = @(@{ PolicyId = 'cp-ios'; Type = 'iosCompliancePolicy'; Setting = 'securityBlockJailbrokenDevices'; Value = $true }, @{ PolicyId = 'cp-android'; Type = 'androidDeviceOwnerCompliancePolicy'; Setting = 'securityBlockJailbrokenDevices'; Value = $true })
            } "{ ""version"": 1, ""licenses"": [""E5"", ""MDE2"", ""Intune""], ""platforms"": [$Platforms] }"
        }
        $script:Device = { param([hashtable] $With = @{}) $r = @{ DeviceId = 'a'; DeviceName = 'PC'; OSPlatform = 'Windows11'; OnboardingStatus = 'Onboarded'; SensorHealthState = 'Active'; AadDeviceId = 'x'; LastSeen = '2026-11-29T00:00:00Z' }; foreach ($k in $With.Keys) { $r[$k] = $With[$k] }; $r }
        $script:Def = { param([string] $Id, [hashtable] $Files) & $script:Judge $Id 'endpoint' (@{ '09-intune-config-profiles-settings-catalog' = @() } + $Files) '{ "version": 1, "licenses": ["E5", "MDE2", "MDO2", "Intune"], "platforms": ["windows"] }' }
    }

    It 'judges each platform on its own, and has no answer when the profile names none' {
        (& $script:Phones 'EP-018' '"iOS"').status | Should -Be 'pass'
        (& $script:Phones 'EP-046' '"iOS"').status | Should -Not -Be 'pass' -Because 'an iOS profile says nothing for Android'
        $android = & $script:Phones 'EP-046' '"iOS", "android"'
        $android.status | Should -Be 'fail'
        $android.affected.name | Should -Be @('Android app protection policy')
        (& $script:Phones 'EP-046' '"android"' @('android')).status | Should -Be 'pass'
        foreach ($id in 'EP-018', 'EP-046', 'EP-039', 'EP-040') { (& $script:Phones $id '').status | Should -Be 'notEvaluated' -Because "$id cannot pass where no platform is known" }
    }

    It 'has no answer on sensors when nothing is onboarded, and fails a sensor with both faults' {
        (& $script:Def 'EP-020' @{ 'def-01-devices' = @(, (& $script:Device)) }).status | Should -Be 'pass'
        (& $script:Def 'EP-020' @{ 'def-01-devices' = @() }).status | Should -Be 'notEvaluated'
        (& $script:Def 'EP-020' @{ 'def-01-devices' = @(, (& $script:Device @{ OnboardingStatus = 'Can be onboarded'; SensorHealthState = '' })) }).status | Should -Be 'notEvaluated'
        (& $script:Def 'EP-020' @{ 'def-01-devices' = @(, (& $script:Device @{ SensorHealthState = 'NoSensorDataImpairedCommunication' })) }).status | Should -Be 'fail'
    }

    # M148: advanced hunting's DeviceInfo writes the sensor state in words ("No sensor data", seen on a live tenant,
    # 2026-12-10), where the machine API writes NoSensorData. Both are read; a state neither names is no answer, and
    # its reason names it rather than asking for another collection, which would read it the same way.
    It 'reads the sensor state as hunting writes it, in words, and names a state it does not know' {
        $server = & $script:Device @{ DeviceId = 'b'; DeviceName = 'SRV'; OSPlatform = 'WindowsServer2025'; SensorHealthState = 'No sensor data'; AadDeviceId = '' }
        $r = & $script:Def 'EP-020' @{ 'def-01-devices' = @((& $script:Device), $server) }
        $r.status | Should -Be 'fail' -Because "a sensor that sends no data is not healthy ($($r.reason))"
        @($r.affected.name) | Should -Be @('SRV')
        (& $script:Def 'EP-019' @{ 'def-01-devices' = @((& $script:Device), $server) }).reason | Should -Not -Match 'does not say whether the device is onboarded'
        foreach ($state in 'Impaired communications', 'Inactive') { (& $script:Def 'EP-020' @{ 'def-01-devices' = @(, (& $script:Device @{ SensorHealthState = $state })) }).status | Should -Be 'fail' -Because $state }
        $odd = & $script:Def 'EP-020' @{ 'def-01-devices' = @((& $script:Device), (& $script:Device @{ DeviceId = 'c'; SensorHealthState = 'Misconfigured' })) }
        $odd.status | Should -Be 'notEvaluated'
        $odd.reason | Should -Match 'Misconfigured'
        $odd.reason | Should -Not -Match 'Collect Defender again'
    }

    It 'has no answer on the antivirus mode where no device said one' {
        $av = { param([string] $Mode) @{ DeviceId = "d$Mode"; DeviceName = 'PC'; AvMode = $Mode; AvIsSignatureUpToDate = 'True' } }
        (& $script:Def 'EP-021' @{ 'def-02-av-state' = @(, (& $av '0')) }).status | Should -Be 'pass'
        (& $script:Def 'EP-021' @{ 'def-02-av-state' = @() }).status | Should -Be 'notEvaluated'
        (& $script:Def 'EP-021' @{ 'def-02-av-state' = @((& $av '0'), (& $av '')) }).status | Should -Be 'notEvaluated'
        (& $script:Def 'EP-021' @{ 'def-02-av-state' = @((& $av '1'), (& $av '')) }).status | Should -Be 'fail'
        foreach ($phone in 'iOS', 'Android') {
            $p = & $av ''; $p.OSPlatform = $phone
            (& $script:Def 'EP-021' @{ 'def-02-av-state' = @((& $av '0'), $p) }).status | Should -Be 'pass' -Because "$phone has no Defender Antivirus mode"
            (& $script:Def 'EP-021' @{ 'def-02-av-state' = @(, $p) }).status | Should -Be 'notEvaluated'
        }
    }

    It 'needs an assessed device before no vulnerability is an answer' {
        (& $script:Def 'EP-024' @{ 'def-04-vulnerabilities-summary' = @{ CriticalCves = 0; CriticalCvesOver30d = 0; DevicesAssessed = 12 } }).status | Should -Be 'pass'
        (& $script:Def 'EP-024' @{ 'def-04-vulnerabilities-summary' = @{ CriticalCves = 0; CriticalCvesOver30d = 0; DevicesAssessed = 0 } }).status | Should -Be 'notEvaluated'
        (& $script:Def 'EP-024' @{ 'def-04-vulnerabilities-summary' = @{ CriticalCves = 0; CriticalCvesOver30d = 0 } }).status | Should -Be 'notEvaluated'
        (& $script:Def 'EP-024' @{ 'def-04-vulnerabilities-summary' = @{ CriticalCves = 1; CriticalCvesOver30d = 1 } }).status | Should -Be 'fail'
    }

    It 'has no answer on a tenant-wide Windows Hello setting an older run looked for under the wrong name' {
        $hello = { param($File) & $script:Judge 'EP-012' 'endpoint' @{ '09-intune-config-profiles-settings-catalog' = @(); '09-intune-policy-settings' = @(); '09-intune-windows-hello' = $File } '{ "version": 1, "licenses": ["E5", "Intune"], "platforms": ["windows"] }' }
        $old = & $hello @{ Present = $false }
        $old.status | Should -Be 'notEvaluated'
        $old.reason | Should -Match 'Collect Intune again'
        (& $hello @{ Present = $false; ReadAs = 'deviceEnrollmentWindowsHelloForBusinessConfiguration' }).status | Should -Be 'fail'
        (& $hello @{ Present = $true; State = 'enabled'; ReadAs = 'deviceEnrollmentWindowsHelloForBusinessConfiguration' }).status | Should -Be 'pass'
    }

    It 'counts every LAPS action that resets the password' {
        # The rows name a policy the list has: a setting of a policy that is not listed gives no answer.
        $rows = @(@{ PolicyId = 'all'; PolicyName = 'LAPS'; Platforms = 'windows10'; SettingDefinitionId = 'device_vendor_msft_laps_policies_backupdirectory'; Value = 'device_vendor_msft_laps_policies_backupdirectory_1' }, @{ PolicyId = 'all'; PolicyName = 'LAPS'; Platforms = 'windows10'; SettingDefinitionId = 'device_vendor_msft_laps_policies_postauthenticationactions'; Value = 'device_vendor_msft_laps_policies_postauthenticationactions_11' })
        (& $script:Av 'EP-004' $rows).status | Should -Be 'pass'
    }
}

Describe 'Mail (EM-007, EM-010, EM-011, EM-020, EM-021)' {
    BeforeAll {
        $script:Mail = { param([string] $Id, [System.Collections.IDictionary] $Files) & $script:Judge $Id 'email' $Files '{ "version": 1, "licenses": ["E5", "MDE2", "MDO2", "Intune"], "platforms": ["windows"] }' }
        $script:AtMicrosoft = @(, @{ Domain = 'contoso.example'; MX = 'contoso-example.mail.protection.outlook.com'; LookupFailed = '' })
        $script:AtGateway = @(, @{ Domain = 'contoso.example'; MX = 'mx1.gateway.example'; LookupFailed = '' })
        $script:Connector = { param([hashtable] $With = @{}) $r = @{ Name = 'Gateway'; Enabled = $true; ConnectorType = 'Partner'; SenderDomains = @('smtp:*;1'); EFSkipLastIP = $true; EFSkipIPs = @(); EFUsers = @(); EFTestMode = $false; SenderIPAddresses = @('203.0.113.10'); RestrictDomainsToIPAddresses = $true; RestrictDomainsToCertificate = $false }; foreach ($k in $With.Keys) { $r[$k] = $With[$k] }; $r }
        $script:Bank = & $script:Connector @{ Name = 'Bank'; SenderDomains = @('smtp:bank.example;1'); EFSkipLastIP = $false }
        $script:Filtering = { param($Mx, $Connectors) & $script:Mail 'EM-011' @{ 'dns-01-mail-records' = $Mx; 'exo-03-inbound-connectors' = @($Connectors) } }
    }

    It 'asks nothing of a tenant whose MX is at Microsoft and that has a bank''s connector' {
        (& $script:Filtering $script:AtMicrosoft @(, $script:Bank)).status | Should -Be 'pass'
        (& $script:Mail 'EM-021' @{ 'dns-01-mail-records' = $script:AtMicrosoft; 'exo-03-inbound-connectors' = @(, $script:Bank); 'exo-01-arc-config' = @{ ArcTrustedSealers = '' } }).status | Should -Be 'pass'
        foreach ($mx in 'contoso-example.o-v1.mx.microsoft', '.') { (& $script:Filtering @(, @{ Domain = 'contoso.example'; MX = $mx; LookupFailed = '' }) @()).status | Should -Be 'pass' }
        (& $script:Mail 'EM-021' @{ 'dns-01-mail-records' = $script:AtGateway; 'exo-03-inbound-connectors' = @(); 'exo-01-arc-config' = @{ ArcTrustedSealers = '' } }).status | Should -Be 'fail'
    }

    It 'takes <Mx> as a host at Microsoft' -ForEach @(
        @{ Mx = 'contoso-example.mail.protection.office365.us' }, @{ Mx = '0 contoso-example.a-v1.usgovcloud-mx.microsoft.' }, @{ Mx = 'contoso-example.protection.apps.mil' }
        @{ Mx = 'contoso-example.mail.protection.partner.outlook.cn' }, @{ Mx = 'contoso-example.a-v1.sovcloud-mx.cn' }, @{ Mx = 'contoso-example.mail.protection.outlook.com' }
    ) {
        $here = @(, @{ Domain = 'contoso.example'; MX = $Mx; LookupFailed = '' })
        (& $script:Filtering $here @()).status | Should -Be 'pass'
        (& $script:Mail 'EM-021' @{ 'dns-01-mail-records' = $here; 'exo-01-arc-config' = @{ ArcTrustedSealers = '' } }).status | Should -Be 'pass'
        $direct = & $script:Mail 'EM-026' @{ 'dns-01-mail-records' = $here; 'exo-03-inbound-connectors' = @() }
        $elsewhere = & $script:Mail 'EM-026' @{ 'dns-01-mail-records' = $script:AtGateway; 'exo-03-inbound-connectors' = @() }
        $elsewhere.status | Should -Be 'fail'
        $direct.status | Should -Not -Be 'fail'
    }

    It 'takes <Mx> as a host elsewhere' -ForEach @(@{ Mx = 'office365.us.evil.example' }, @{ Mx = 'notsovcloud-mx.cn' }, @{ Mx = 'mx.gateway.office365.us' }, @{ Mx = 'contoso.partner.outlook.cn' }) {
        (& $script:Filtering @(, @{ Domain = 'contoso.example'; MX = $Mx; LookupFailed = '' }) @()).status | Should -Be 'fail'
    }

    It 'takes any host elsewhere as elsewhere, beside a Microsoft one' {
        $mixed = @(, @{ Domain = 'contoso.example'; MX = 'mx1.gateway.example | contoso-example.mail.protection.outlook.com'; LookupFailed = '' })
        (& $script:Filtering $mixed @()).status | Should -Be 'fail'
        (& $script:Mail 'EM-021' @{ 'dns-01-mail-records' = $mixed; 'exo-01-arc-config' = @{ ArcTrustedSealers = '' } }).status | Should -Be 'fail'
        (& $script:Mail 'EM-026' @{ 'dns-01-mail-records' = $mixed; 'exo-03-inbound-connectors' = @() }).status | Should -Be 'fail'
        (& $script:Filtering @(, @{ Domain = 'contoso.example'; MX = '10 a.mail.protection.outlook.com. | 20 b.mail.protection.outlook.com'; LookupFailed = '' }) @()).status | Should -Be 'pass'
        (& $script:Filtering @(, @{ Domain = 'contoso.example'; MX = 'mail.protection.outlook.com.evil.example'; LookupFailed = '' }) @()).status | Should -Be 'fail'
    }

    It 'asks Enhanced Filtering of the gateway''s connector, for everyone and not as a test' {
        (& $script:Filtering $script:AtGateway @((& $script:Connector), $script:Bank)).status | Should -Be 'pass' -Because 'the bank''s connector is not the gateway''s'
        foreach ($case in @{ EFUsers = @('a@contoso.example', 'b@contoso.example') }, @{ EFTestMode = $true }, @{ EFSkipLastIP = $false }) { (& $script:Filtering $script:AtGateway @(, (& $script:Connector $case))).status | Should -Be 'fail' }
        (& $script:Filtering $script:AtGateway @(, $script:Bank)).status | Should -Be 'fail' -Because 'Enhanced Filtering is on nowhere'
        (& $script:Filtering $script:AtGateway @((& $script:Connector), (& $script:Connector @{ Name = 'Hybrid'; ConnectorType = 'OnPremises'; EFSkipLastIP = $false }))).status | Should -Be 'pass' -Because 'Microsoft does not support it on mail that comes back from on-premises'
        (& $script:Filtering $script:AtGateway @(, (& $script:Connector @{ ConnectorType = 'OnPremises'; EFSkipLastIP = $false }))).status | Should -Be 'fail' -Because 'the mail comes in through on-premises Exchange'
        (& $script:Filtering @($script:AtGateway + $script:AtMicrosoft) @()).status | Should -Be 'notEvaluated'
        $onPrem = & $script:Filtering $script:AtGateway @(, (& $script:Connector @{ Name = 'Hybrid'; ConnectorType = 'OnPremises'; EFSkipLastIP = $false }))
        $onPrem.affected.detail | Should -Match 'only if internet mail arrives through your on-premises servers'
        $onPrem.affected.detail | Should -Match 'partner connector'
        $old = & $script:Connector; $old.Remove('EFTestMode')
        (& $script:Filtering $script:AtGateway @(, $old)).status | Should -Be 'notEvaluated'
        (& $script:Mail 'EM-011' @{ 'exo-03-inbound-connectors' = @(, (& $script:Connector)) }).status | Should -Be 'notEvaluated'
        (& $script:Filtering $script:AtGateway @(, (& $script:Connector @{ EFUsers = $null; EFSkipIPs = $null }))).status | Should -Be 'pass' -Because 'null is Microsoft''s "applied to all recipients"'
    }

    It 'takes only Authentication-Results, in any of its four forms, or an address range as a scope' {
        $rule = { param([hashtable] $With = @{}) $r = @{ Name = 'Bypass'; State = 'Enabled'; SetSCL = -1; SenderIpRanges = @(); FromScope = 'NotInOrganization' }; foreach ($form in 'HeaderContainsMessageHeader', 'HeaderContainsWords', 'HeaderMatchesMessageHeader', 'HeaderMatchesPatterns', 'ExceptIfHeaderContainsMessageHeader', 'ExceptIfHeaderContainsWords', 'ExceptIfHeaderMatchesMessageHeader', 'ExceptIfHeaderMatchesPatterns') { $r[$form] = $null }; foreach ($k in $With.Keys) { $r[$k] = $With[$k] }; $r }
        $status = { param($Row) (& $script:Mail 'EM-010' @{ 'exo-03-transport-rules' = @(, $Row) }).status }
        & $status (& $rule @{ HeaderContainsMessageHeader = 'X-Mailer'; HeaderContainsWords = @('Partner') }) | Should -Be 'fail'
        foreach ($form in @('HeaderContainsMessageHeader', 'HeaderContainsWords'), @('HeaderMatchesMessageHeader', 'HeaderMatchesPatterns'), @('ExceptIfHeaderContainsMessageHeader', 'ExceptIfHeaderContainsWords'), @('ExceptIfHeaderMatchesMessageHeader', 'ExceptIfHeaderMatchesPatterns')) {
            & $status (& $rule @{ $form[0] = 'Authentication-Results'; $form[1] = @('dmarc=pass') }) | Should -Be 'pass' -Because "$($form[0]) tests it"
        }
        & $status (& $rule @{ SenderIpRanges = @('203.0.113.0/24') }) | Should -Be 'pass'
        & $status (& $rule) | Should -Be 'fail'
        & $status @{ Name = 'Bypass'; State = 'Enabled'; SetSCL = -1; SenderIpRanges = @(); HeaderContainsMessageHeader = $null } | Should -Be 'notEvaluated' -Because 'a run from before the other forms were read'
    }

    It 'counts notifications only on a quarantine policy that holds something' {
        $quarantine = @(@{ Name = 'AdminOnlyAccessPolicy'; ESNEnabled = $false }, @{ Name = 'DefaultFullAccessPolicy'; ESNEnabled = $false }, @{ Name = 'DefaultFullAccessWithNotificationPolicy'; ESNEnabled = $true })
        $filter = { param([hashtable] $With = @{}) $r = @{ Name = 'Default'; HighConfidencePhishAction = 'Quarantine'; HighConfidencePhishQuarantineTag = 'AdminOnlyAccessPolicy'; SpamAction = 'MoveToJmf'; SpamQuarantineTag = 'DefaultFullAccessPolicy'; HighConfidenceSpamAction = 'Quarantine'; HighConfidenceSpamQuarantineTag = 'DefaultFullAccessWithNotificationPolicy'; BulkSpamAction = 'MoveToJmf'; BulkQuarantineTag = 'DefaultFullAccessPolicy' }; foreach ($k in $With.Keys) { $r[$k] = $With[$k] }; $r }
        $judge = { param($Row) & $script:Mail 'EM-007' @{ 'exo-04-eop-content-filter' = @(, $Row); 'exo-05-quarantine-policies' = $quarantine } }
        (& $judge (& $filter)).status | Should -Be 'pass'
        $silent = & $judge (& $filter @{ HighConfidenceSpamQuarantineTag = 'DefaultFullAccessPolicy' })
        $silent.status | Should -Be 'fail'
        $silent.affected.detail | Should -Match 'high-confidence spam is held with the quarantine policy DefaultFullAccessPolicy'
        (& $judge (& $filter @{ HighConfidenceSpamQuarantineTag = 'Gone' })).status | Should -Be 'notEvaluated'
        (& $judge (& $filter @{ HighConfidenceSpamAction = 'MoveToJmf' })).status | Should -Be 'pass' -Because 'nothing is held from anyone'
    }

    It 'counts a simulation that ran, not one that is planned, failed or canceled' {
        $at = { param([int] $Days) [datetime]::UtcNow.AddDays($Days).ToString('o') }
        $run = { param([string] $Status, $Launch, $Done) (& $script:Mail 'EM-020' @{ 'exo-11-attack-simulations' = @(, @{ DisplayName = 's'; Status = $Status; LaunchDateTime = $Launch; CompletionDateTime = $Done }) }).status }
        & $run 'succeeded' (& $at -40) (& $at -30) | Should -Be 'pass'
        & $run 'running' (& $at -3) $null | Should -Be 'pass'
        & $run 'scheduled' (& $at 30) $null | Should -Be 'fail'
        & $run 'running' (& $at 30) $null | Should -Be 'fail'
        foreach ($status in 'canceled', 'failed', 'draft') { & $run $status (& $at -10) $null | Should -Be 'fail' }
        & $run 'succeeded' (& $at -300) (& $at -290) | Should -Be 'fail'
        (& $script:Mail 'EM-020' @{ 'exo-11-attack-simulations' = @(, @{ DisplayName = 's'; LaunchDateTime = (& $at -10); CompletionDateTime = $null }) }).status | Should -Be 'notEvaluated'
    }
}

Describe 'Secure Score mappings' {
    It 'files the Secure Score actions on what impersonation does under the check that reads the action' {
        foreach ($action in 'mdo_targeteduserprotectionaction', 'mdo_targeteddomainprotectionaction') {
            $doc = Get-Content -Raw (Join-Path $PSScriptRoot '..' 'checks' 'email.json') | ConvertFrom-Json -AsHashtable
            @($doc.checks | Where-Object { $_['references'] -and $_['references']['secureScore'] -contains $action } | ForEach-Object { $_['id'] }) | Should -Be @('EM-036')
        }
    }
}

# A settings catalog policy whose reach is not known gives a reason that says to collect Intune again only where a new
# collection can change the answer: a row from an older collection, assignments Graph did not return, or a row this
# version of the collector does not write. A target of a kind the collector does not know is read the same way again,
# so the reason sends the person to the policy's assignments in Intune.
Describe 'What the reason says to do about a policy whose reach is not known' {
    BeforeAll {
        # A settings catalog policy of a template family: Assignments left out when $null, Targets when 'gone'.
        $script:Fam = {
            param([string] $Id, [string] $Family, $Assignments = 1, $Targets = @('group'), [string] $Template = '')
            $row = [ordered]@{ Id = $Id; Name = "Policy $Id"; Platforms = 'windows10'; Technologies = 'mdm,microsoftSense'; TemplateFamily = $Family; TemplateDisplayName = $Template }
            if ($null -ne $Assignments) { $row.Assignments = $Assignments }
            if (-not ($Targets -is [string] -and $Targets -eq 'gone')) { $row.Targets = @($Targets) }
            $row
        }
        # DEV-010 with every family assigned to a group but the firewall, whose row is as given.
        $script:Dev010 = {
            param($Assignments, $Targets)
            $catalog = @(
                (& $script:Fam 'av' 'endpointSecurityAntivirus'), (& $script:Fam 'disk' 'endpointSecurityDiskEncryption'), (& $script:Fam 'asr' 'endpointSecurityAttackSurfaceReduction')
                (& $script:Fam 'edr' 'endpointSecurityEndpointDetectionAndResponse'), (& $script:Fam 'fw' 'endpointSecurityFirewall' $Assignments $Targets)
            )
            & $script:Judge 'DEV-010' 'devices' @{ '09-intune-config-profiles-settings-catalog' = $catalog; '09-intune-policy-settings' = @() }
        }
        # EP-005 with its one antivirus policy as given, setting everything the check asks for.
        $script:Ep005 = {
            param($Assignments, $Targets)
            $pick = { param([string] $Setting, [string] $Suffix) @{ PolicyId = 'all'; PolicyName = 'Policy all'; Platforms = 'windows10'; SettingDefinitionId = "device_vendor_msft_policy_config_defender_$Setting"; Value = "device_vendor_msft_policy_config_defender_$($Setting)_$Suffix" } }
            $rows = @((& $pick 'allowrealtimemonitoring' '1'), (& $pick 'allowcloudprotection' '1'), (& $pick 'puaprotection' '1'), (& $pick 'submitsamplesconsent' '1'), (& $pick 'schedulescanday' '0'))
            $catalog = @(, (& $script:Fam 'all' 'endpointSecurityAntivirus' $Assignments $Targets 'Microsoft Defender Antivirus'))
            & $script:Judge 'EP-005' 'endpoint' @{ '09-intune-config-profiles-settings-catalog' = $catalog; '09-intune-policy-settings' = $rows } '{ "version": 1, "licenses": ["E5", "MDE2", "MDO2", "Intune"], "platforms": ["windows"] }'
        }
        $script:Cases = @{
            unknownKind = @{ Assignments = 1; Targets = @('configurationManagerCollection', 'unknown') }
            unknownOnly = @{ Assignments = $null; Targets = @('unknown') }
            notReturned = @{ Assignments = $null; Targets = 'gone' }
            older       = @{ Assignments = 1; Targets = 'gone' }
            disagree    = @{ Assignments = 1; Targets = @('groupExcluded') }
        }
    }

    It 'sends the person to the policy in Intune, not to a new collection, for a target of a kind the collector does not know (<Case>, <Check>)' -ForEach @(
        @{ Case = 'unknownKind'; Check = 'DEV-010' }, @{ Case = 'unknownOnly'; Check = 'DEV-010' }, @{ Case = 'unknownKind'; Check = 'EP-005' }, @{ Case = 'unknownOnly'; Check = 'EP-005' }
    ) {
        $c = $script:Cases[$Case]
        $r = & $(if ($Check -eq 'DEV-010') { $script:Dev010 } else { $script:Ep005 }) $c.Assignments $c.Targets
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
        $r.reason | Should -Match 'assigned to a target of a kind the collector does not know'
        $r.reason | Should -Match 'assignments in Intune'
        $r.reason | Should -Not -Match 'Collect Intune again' -Because 'a new collection reads the same targets'
        $r.cause | Should -Be 'unknownReach'
    }

    It 'says to collect Intune again where a new collection can change the answer (<Case>, <Check>)' -ForEach @(
        @{ Case = 'notReturned'; Check = 'DEV-010'; Says = 'Graph did not return the assignments of' }
        @{ Case = 'older'; Check = 'DEV-010'; Says = 'older collection' }
        @{ Case = 'disagree'; Check = 'DEV-010'; Says = 'count of assignments that its targets do not bear out' }
        @{ Case = 'notReturned'; Check = 'EP-005'; Says = 'Graph did not return the assignments of' }
        @{ Case = 'older'; Check = 'EP-005'; Says = 'older collection' }
    ) {
        $c = $script:Cases[$Case]
        $r = & $(if ($Check -eq 'DEV-010') { $script:Dev010 } else { $script:Ep005 }) $c.Assignments $c.Targets
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
        $r.reason | Should -Match $Says
        $r.reason | Should -Match 'Collect Intune again'
        $r.cause | Should -Be 'unknownReach'
    }

    It 'says to collect again when any source can change, and for sources that carry no cause, as before' {
        InModuleScope TenantKeep.Posture {
            $kind = @{ name = 'A'; kind = 'policy'; causes = @('unknownKind') }
            (Get-PostureUnknownReachText -Sources @(, $kind)).reason | Should -Not -Match 'Collect Intune again'
            (Get-PostureUnknownReachText -Sources @($kind, @{ name = 'B'; kind = 'policy'; causes = @('notReturned') })).reason | Should -Match 'Collect Intune again'
            (Get-PostureUnknownReachText -Sources @($kind, @{ name = 'r'; kind = 'rows'; count = 1 })).reason | Should -Match 'Collect Intune again' -Because 'rows that name no policy in the list come from lists read apart'
            (Get-PostureUnknownReachText -Sources @(, @{ name = 'C'; kind = 'policy' })).reason | Should -Match 'Collect Intune again' -Because 'the cause is not known'
            $two = Get-PostureUnknownReachText -Sources @($kind, @{ name = 'D'; kind = 'policy'; causes = @('unknownKind') })
            $two.reason | Should -Match 'A and D are assigned to a target of a kind'
            $two.reason | Should -Match "Check each policy's assignments in Intune"
        }
    }
}

# M134: a reason that names several policies or restrictions says of each only what is true of it.
Describe 'A reason that names several policies says of each only what is true of it' {
    It 'gives the settings catalog policies with no id no cause they do not share (EP-001)' {
        # The Windows and Edge baselines reach a group; the Defender baseline is only in two policies with no id, whose
        # reach is not known for different reasons, so EP-001 turns on them. The provider takes them as one source.
        $base = { param([string] $Id, [string] $Template) [ordered]@{ Id = $Id; Name = "Policy $Template"; Platforms = 'windows10'; Technologies = 'mdm'; TemplateFamily = 'baseline'; TemplateDisplayName = $Template; Assignments = 1; Targets = @('group') } }
        $noId = {
            param([string] $Name, $Targets)
            $row = [ordered]@{ Id = ''; Name = $Name; Platforms = 'windows10'; Technologies = 'mdm,microsoftSense'; TemplateFamily = 'baseline'; TemplateDisplayName = 'Microsoft Defender for Endpoint Security Baseline' }
            if ($null -ne $Targets) { $row.Targets = @($Targets) }
            $row
        }
        $judge = { param([object[]] $Defender) & $script:Judge 'EP-001' 'endpoint' @{ '09-intune-config-profiles-settings-catalog' = @((& $base 'w' 'Security Baseline for Windows 10 and later'), (& $base 'e' 'Security Baseline for Microsoft Edge')) + $Defender; '09-intune-policy-settings' = @() } '{ "version": 1, "licenses": ["E5", "Intune"], "platforms": ["windows"] }' }

        # Defender A: Graph did not return its assignments. Defender B: a target of a kind the collector does not know.
        $r = & $judge @((& $noId 'Defender A' $null), (& $noId 'Defender B' @('unknown')))
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
        $r.reason | Should -Match 'Defender A, Defender B'
        $r.reason | Should -Not -Match 'Graph did not return the assignments of' -Because 'Graph returned the assignments of Defender B'
        $r.reason | Should -Not -Match 'a target of a kind the collector does not know' -Because 'Defender A names no target at all'
        $r.reason | Should -Match 'Collect Intune again' -Because 'a new collection can read the assignments of Defender A'

        # The same cause for both is true of each, and is said.
        $r = & $judge @((& $noId 'Defender A' $null), (& $noId 'Defender B' $null))
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
        $r.reason | Should -Match 'Graph did not return the assignments of Defender A, Defender B\.'
    }

    It 'says a count that is no number is a row this version of the collector does not write' {
        InModuleScope TenantKeep.Posture {
            $said = Get-PostureUnknownReachText -Sources @(, @{ name = 'A'; kind = 'policy'; causes = @('noCount') })
            $said.reason | Should -Match 'A does not give its count of assignments as a number; this version of the collector writes no such row\.'
            $said = Get-PostureUnknownReachText -Sources @(, @{ name = 'A'; kind = 'policy'; causes = @('disagree') })
            $said.reason | Should -Match 'A has a count of assignments that its targets do not bear out; this version of the collector writes no such row\.'
            $said.reason | Should -Not -Match 'always writes' -Because 'the collector leaves the count out when it does not know it'
        }
    }

    It 'keeps every restriction''s reason beside one from an older collection, and names them in the plural (DEV-009)' {
        $shut = & $script:Default @{ windowsPersonalBlocked = $true }
        $old = & $script:Single 'windows' @{ Id = 'o'; DisplayName = 'Old loose'; Priority = 1; windowsPersonalBlocked = $false; windowsPlatformBlocked = $false }; $old.Remove('Targets')
        $kind = & $script:Single 'windows' @{ Id = 'k'; DisplayName = 'Kind loose'; Priority = 2; Targets = @('unknown'); windowsPersonalBlocked = $false; windowsPlatformBlocked = $false }; $kind.Remove('Assignments')
        $r = & $script:Judge 'DEV-009' 'devices' @{ '09-intune-enrollment-restrictions' = @($shut, $old, $kind) }
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
        $r.reason | Should -Match 'Old loose comes from a run before 0\.4\.1'
        $r.reason | Should -Match 'Kind loose is assigned to a target of a kind the collector does not know' -Because 'the older row does not take the other reason away'
        $r.reason | Should -Match '2 platform restrictions in 09-intune-enrollment-restrictions\.json say otherwise than the rest'
        $r.reason | Should -Match 'Collect Intune again' -Because 'a new collection reads Old loose again'

        # Two whose targets are of a kind not known: each restriction is to be checked, not "the restriction".
        $kind2 = & $script:Single 'windows' @{ Id = 'k2'; DisplayName = 'Kind loose 2'; Priority = 3; Targets = @('unknown'); windowsPersonalBlocked = $false; windowsPlatformBlocked = $false }; $kind2.Remove('Assignments')
        $r = & $script:Judge 'DEV-009' 'devices' @{ '09-intune-enrollment-restrictions' = @($shut, $kind, $kind2) }
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
        $r.reason | Should -Match "Check each restriction's assignments and priority in Intune\."
        $r.reason | Should -Not -Match 'Collect Intune again' -Because 'a new collection reads the same targets'

        # One alone keeps the singular.
        $r = & $script:Judge 'DEV-009' 'devices' @{ '09-intune-enrollment-restrictions' = @($shut, $kind) }
        $r.reason | Should -Match 'A platform restriction in 09-intune-enrollment-restrictions\.json says otherwise than the rest'
        $r.reason | Should -Match "Check the restriction's assignments and priority in Intune\."
    }

    It 'lists as many restrictions as it counts when two read alike (DEV-009)' {
        # Two restrictions with no name and the same reason: the lead counts two, so the list names two, told apart
        # by their ids, rather than one line for both.
        $shut = & $script:Default @{ windowsPersonalBlocked = $true }
        $a = & $script:Single 'windows' @{ Id = 'k1'; Priority = 2; Targets = @('unknown'); windowsPersonalBlocked = $false; windowsPlatformBlocked = $false }; $a.Remove('Assignments'); $a.Remove('DisplayName')
        $b = & $script:Single 'windows' @{ Id = 'k2'; Priority = 3; Targets = @('unknown'); windowsPersonalBlocked = $false; windowsPlatformBlocked = $false }; $b.Remove('Assignments'); $b.Remove('DisplayName')
        $r = & $script:Judge 'DEV-009' 'devices' @{ '09-intune-enrollment-restrictions' = @($shut, $a, $b) }
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
        $r.reason | Should -Match '2 platform restrictions in 09-intune-enrollment-restrictions\.json say otherwise than the rest'
        $r.reason | Should -Match 'one with no name \(id k1\) is assigned to a target of a kind the collector does not know; one with no name \(id k2\) is assigned to a target of a kind the collector does not know\.'
    }
}
