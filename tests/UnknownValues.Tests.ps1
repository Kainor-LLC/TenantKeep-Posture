# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# A value the code does not know, or a value of the wrong type, never passes a check. Each case takes the made-up
# demo tenant, where the check passes, changes one setting in its evidence, and judges the domain again:
#   - a setting compared with the one value it must not have ("anything but All") is now held to the values it may
#     have, and any other has no answer, with the value named (CL-014, CL-029, the SharePoint sharing level behind
#     CL-002, CL-021, CL-022 and CP-005, who may invite guests behind ID-020 and ID-072);
#   - a flag read with a [bool] cast read the text "false", and any object, as true. Read strictly
#     (ConvertTo-PostureBool), "false" is false and anything else has no answer (AU-012, AU-014);
#   - a string where a list belongs, and null where a list belongs, end in no answer, never a pass.
# The property contract (tests/PropertyContract.Tests.ps1) changes every property a check reads to a value Microsoft
# does not use and holds every domain to it; the cases here say what the answer must then be.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'demo tenant, made-up data' } }
    $script:Made = & (Join-Path $PSScriptRoot '..' 'samples' 'demo' 'New-PostureDemoRun.ps1') -Path (Join-Path $TestDrive 'fernquill')
    $script:Profile = Join-Path $script:Made.Client 'profile.json'
    # Judges one domain with one evidence file changed by $Change, then puts the file back. Returns the results by check id.
    $script:JudgeWith = {
        param([string] $Domain, [string] $File, [scriptblock] $Change)
        $path = Join-Path $script:Made.Evidence "$File.json"
        $kept = [System.IO.File]::ReadAllText($path)
        try {
            if ($Change) {
                $parsed = ConvertFrom-Json -InputObject $kept -AsHashtable -Depth 40
                # $Change edits the parsed file in place, or returns @{ replaceWith = ... } for a file of another shape.
                $out = & $Change $parsed
                if ($out -is [System.Collections.IDictionary] -and $out.Contains('replaceWith')) { $parsed = $out['replaceWith'] }
                [System.IO.File]::WriteAllText($path, (ConvertTo-Json -InputObject $parsed -Depth 40))
            }
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache }
            $by = @{}
            foreach ($r in @((Invoke-PostureChecks -Evidence $script:Made.Evidence -ProfilePath $script:Profile -Domain $Domain -PassThru).results)) { $by[[string]$r.id] = $r }
            $by
        }
        finally { [System.IO.File]::WriteAllText($path, $kept); InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache } }
    }
    $script:Row = { param($Rows, [string] $Name) @($Rows | Where-Object { $_['SettingName'] -eq $Name })[0] }
    $script:Method = { param($Policy, [string] $Id) @($Policy['authenticationMethodConfigurations'] | Where-Object { $_['id'] -eq $Id })[0] }
    # A Conditional Access policy in policies.json by its id, whether the file is the list or Graph's page around it.
    $script:Policy = { param($File, [string] $Id) @($(if ($File -is [System.Collections.IDictionary] -and $File.Contains('value')) { $File['value'] } else { $File }) | Where-Object { $_['id'] -eq $Id })[0] }
}

AfterAll {
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null }
}

Describe 'A setting value the code does not know' {
    It 'passes CL-014 and CL-029 only on None, fails them on All, and names any other value' {
        $base = & $script:JudgeWith 'collaboration' 'teams-app-settings' { param($f) (& $script:Row $f 'PrivateApp')['SettingValue'] = 'None' }
        $base['CL-014'].status | Should -Be 'pass'
        $base['CL-029'].status | Should -Be 'pass'
        $all = & $script:JudgeWith 'collaboration' 'teams-app-settings' { param($f) (& $script:Row $f 'GlobalApp')['SettingValue'] = 'All'; (& $script:Row $f 'PrivateApp')['SettingValue'] = 'All' }
        $all['CL-014'].status | Should -Be 'fail'
        $all['CL-029'].status | Should -Be 'fail'
        $odd = & $script:JudgeWith 'collaboration' 'teams-app-settings' { param($f) (& $script:Row $f 'GlobalApp')['SettingValue'] = 'Some'; (& $script:Row $f 'PrivateApp')['SettingValue'] = 'Blocked' }
        $odd['CL-014'].status | Should -Be 'notEvaluated' -Because 'Some is documented for Copilot extensibility only, and was passed as "not All"'
        $odd['CL-014'].reason | Should -Match "'Some'"
        $odd['CL-029'].status | Should -Be 'notEvaluated'
        $odd['CL-029'].reason | Should -Match "'Blocked'"
    }

    It 'gives the Anyone link checks no answer for a SharePoint sharing level it does not know' {
        $base = & $script:JudgeWith 'collaboration' 'spo-tenant-settings' { param($f) $f['SharingCapability'] = 'ExistingExternalUserSharingOnly' }
        foreach ($id in 'CL-002', 'CL-021', 'CL-022') { $base[$id].status | Should -Be 'pass' -Because "$id passes when Anyone links cannot be made" }
        $odd = & $script:JudgeWith 'collaboration' 'spo-tenant-settings' { param($f) $f['SharingCapability'] = 'SomeNewLevel' }
        foreach ($id in 'CL-001', 'CL-002') {
            $odd[$id].status | Should -Be 'notEvaluated' -Because "$id was passed when the level was anything but ExternalUserAndGuestSharing"
            $odd[$id].reason | Should -Match "'SomeNewLevel'"
        }
        # CL-021 and CL-022 pass on their other half alone, or not at all: an unknown level counts for no more than the
        # level that allows Anyone links.
        $open = & $script:JudgeWith 'collaboration' 'spo-tenant-settings' { param($f) $f['SharingCapability'] = 'ExternalUserAndGuestSharing'; $f['FileAnonymousLinkType'] = 'Edit'; $f['EmailAttestationRequired'] = $false }
        $oddOpen = & $script:JudgeWith 'collaboration' 'spo-tenant-settings' { param($f) $f['SharingCapability'] = 'SomeNewLevel'; $f['FileAnonymousLinkType'] = 'Edit'; $f['EmailAttestationRequired'] = $false }
        foreach ($id in 'CL-021', 'CL-022') {
            $open[$id].status | Should -Be 'fail' -Because "$id fails with Anyone links that can edit and no reauthentication"
            $oddOpen[$id].status | Should -Be 'notEvaluated' -Because "$id was passed on a level that was anything but ExternalUserAndGuestSharing"
        }
    }

    It 'gives CP-005 no answer for a SharePoint sharing level it does not know' {
        InModuleScope TenantKeep.Posture -Parameters @{ Ev = $script:Made.Evidence } {
            param($Ev)
            $path = Join-Path $Ev 'spo-tenant-settings.json'
            $kept = [System.IO.File]::ReadAllText($path)
            try {
                foreach ($case in @(@{ level = 'ExistingExternalUserSharingOnly'; controlled = $true }, @{ level = 'SomeNewLevel'; controlled = $null })) {
                    $f = ConvertFrom-Json -InputObject $kept -AsHashtable -Depth 40
                    $f['SharingCapability'] = $case.level
                    [System.IO.File]::WriteAllText($path, (ConvertTo-Json -InputObject $f -Depth 40))
                    Clear-PostureEvidenceCache
                    $said = Get-PostureCopilotFact -Evidence $Ev -Thresholds @{ anonymousLinkMaxDays = 30 }
                    $said.facts['anonymousLinksControlled'] | Should -Be $case.controlled -Because $case.level
                    if ($null -eq $case.controlled) { $said.notEvaluated['CP-005'] | Should -Match "'SomeNewLevel'" }
                }
            }
            finally { [System.IO.File]::WriteAllText($path, $kept); Clear-PostureEvidenceCache }
        }
    }

    It 'gives ID-020 and ID-072 no answer for an invitation setting it does not know' {
        $base = & $script:JudgeWith 'identity' '02-authorization-policy' $null
        $base['ID-020'].status | Should -Be 'pass'
        $base['ID-072'].status | Should -Be 'pass'
        $odd = & $script:JudgeWith 'identity' '02-authorization-policy' { param($f) $f['allowInvitesFrom'] = 'unknownFutureValue' }
        foreach ($id in 'ID-020', 'ID-072') {
            $odd[$id].status | Should -Be 'notEvaluated' -Because "$id read every value but everyone as safe"
            $odd[$id].reason | Should -Match "'unknownFutureValue'"
        }
    }
}

Describe 'A row whose kind or state the code does not know' {
    # Such a row is never left out of what a check judges: it could be the row that fails. A check that fails on
    # the other rows still fails; one that would pass has no answer, naming the row and its value.
    It 'gives CA-014 no answer for a policy in a state it does not know, and keeps a fail that holds whatever the state' {
        $base = & $script:JudgeWith 'ca' 'policies' $null
        $base['CA-014'].status | Should -Be 'fail' -Because 'p-006 has been disabled for over 90 days'
        $odd = & $script:JudgeWith 'ca' 'policies' { param($f) (& $script:Policy $f 'p-006')['state'] = 'enabledForSomethingNew' }
        $odd['CA-014'].status | Should -Be 'notEvaluated' -Because 'p-006 may still be disabled, and was left out as if it were not'
        $odd['CA-014'].reason | Should -Match 'p-006'
        $odd['CA-014'].reason | Should -Match "'enabledForSomethingNew'"
        # An answer the policy cannot change keeps it: MFA for all users comes from p-002 whatever p-006 is.
        $odd['CA-002'].status | Should -Be $base['CA-002'].status
        $odd['CA-002'].status | Should -BeIn 'pass', 'fail'
        $both = & $script:JudgeWith 'ca' 'policies' { param($f) (& $script:Policy $f 'p-006')['state'] = 'enabledForSomethingNew'; (& $script:Policy $f 'p-003')['state'] = 'disabled' }
        $both['CA-014'].status | Should -Be 'fail' -Because 'p-003 has been disabled for over 90 days, whatever p-006 is'
    }

    It 'gives CA-006 no answer when the report-only policy is in a state it does not know' {
        $odd = & $script:JudgeWith 'ca' 'policies' { param($f) (& $script:Policy $f 'p-008')['state'] = 'reportingV2'; (& $script:Policy $f 'p-004')['state'] = 'enabled' }
        $odd['CA-006'].status | Should -Be 'notEvaluated'
        $odd['CA-006'].reason | Should -Match "p-008\): 'reportingV2'"
        $known = & $script:JudgeWith 'ca' 'policies' { param($f) (& $script:Policy $f 'p-008')['state'] = 'enabled'; (& $script:Policy $f 'p-004')['state'] = 'enabled' }
        $known['CA-006'].status | Should -Be 'pass' -Because 'no policy is left in report-only'
    }

    It 'gives AU-015 and AU-001 no answer for SMS in a state it does not know, and fails them on voice call that is on' {
        $base = & $script:JudgeWith 'auth' '02-authentication-methods-policy' { param($f) (& $script:Method $f 'Sms')['state'] = 'disabled' }
        $base['AU-015'].status | Should -Be 'pass'
        $base['AU-001'].status | Should -Be 'pass'
        $odd = & $script:JudgeWith 'auth' '02-authentication-methods-policy' { param($f) (& $script:Method $f 'Sms')['state'] = 'enabledLater' }
        foreach ($id in 'AU-001', 'AU-015') {
            $odd[$id].status | Should -Be 'notEvaluated' -Because "$id read a state that is not enabled as off"
            $odd[$id].reason | Should -Match "SMS is in the state 'enabledLater'"
        }
        $voice = & $script:JudgeWith 'auth' '02-authentication-methods-policy' { param($f) (& $script:Method $f 'Sms')['state'] = 'enabledLater'; $v = & $script:Method $f 'Voice'; $v['state'] = 'enabled'; $v['includeTargets'] = @(@{ id = 'all_users'; targetType = 'group' }) }
        $voice['AU-015'].status | Should -Be 'fail'
        $voice['AU-001'].status | Should -Be 'fail'
    }

    It 'gives AU-015 no answer when SMS is not listed and a method it does not know is' {
        $odd = & $script:JudgeWith 'auth' '02-authentication-methods-policy' { param($f) (& $script:Method $f 'Sms')['id'] = 'SmsNext' }
        $odd['AU-015'].status | Should -Be 'notEvaluated' -Because 'a method not listed was read as off, and SmsNext could be SMS'
        $odd['AU-015'].reason | Should -Match "'SmsNext'"
        $voice = & $script:JudgeWith 'auth' '02-authentication-methods-policy' { param($f) (& $script:Method $f 'Sms')['id'] = 'SmsNext'; (& $script:Method $f 'Voice')['state'] = 'enabled' }
        $voice['AU-015'].status | Should -Be 'fail'
    }

    It 'gives AU-001 no answer for an SMS target that is neither all users nor a group' {
        $group = & $script:JudgeWith 'auth' '02-authentication-methods-policy' { param($f) (& $script:Method $f 'Sms')['includeTargets'] = @(@{ id = '6f1c3a52-0000-4000-8000-000000000003'; targetType = 'group' }) }
        $group['AU-001'].status | Should -Be 'pass' -Because 'a group kept on SMS while it moves passes'
        $odd = & $script:JudgeWith 'auth' '02-authentication-methods-policy' { param($f) (& $script:Method $f 'Sms')['includeTargets'] = @(@{ id = 'everyone_new'; targetType = 'group' }) }
        $odd['AU-001'].status | Should -Be 'notEvaluated'
        $odd['AU-001'].reason | Should -Match "'everyone_new'"
    }

    It 'gives ID-002 no answer for a role held in a way it does not know, and keeps the fail beside one it does' {
        $base = & $script:JudgeWith 'identity' '04-role-holders' $null
        $base['ID-002'].status | Should -Be 'fail'
        # The rows that fail ID-002 (held for good, by someone who is not a break-glass account) held in a new way.
        $odd = & $script:JudgeWith 'identity' '04-role-holders' { param($f) foreach ($r in $f) { if ($r['Held'] -in 'Direct', 'Group' -and $r['UserPrincipalName'] -notlike 'breakglass*') { $r['Held'] = 'Standing' } } }
        $odd['ID-002'].status | Should -Be 'notEvaluated' -Because 'a role held in a way the code does not know was left out'
        $odd['ID-002'].reason | Should -Match "'Standing'"
        $one = & $script:JudgeWith 'identity' '04-role-holders' { param($f) @($f | Where-Object { $_['Held'] -eq 'Eligible' })[0]['Held'] = 'Standing' }
        $one['ID-002'].status | Should -Be 'fail'
        $one['ID-002'].reason | Should -Match "'Standing'"
    }

    It 'gives ID-071 no answer for a role held by a kind of principal it does not know, and keeps the fail beside one it does' {
        $base = & $script:JudgeWith 'identity' '04-role-assignments-active' $null
        $base['ID-071'].status | Should -Be 'fail'
        $odd = & $script:JudgeWith 'identity' '04-role-assignments-active' { param($f) foreach ($r in $f) { if ($r['PrincipalType'] -eq 'servicePrincipal') { $r['PrincipalType'] = 'agentIdentity' } } }
        $odd['ID-071'].status | Should -Be 'notEvaluated' -Because 'the application that holds the role was left out'
        $odd['ID-071'].reason | Should -Match "'agentIdentity'"
        $both = & $script:JudgeWith 'identity' '04-role-assignments-active' { param($f) foreach ($r in $f) { if ($r['PrincipalType'] -eq 'group') { $r['PrincipalType'] = 'agentIdentity' } } }
        $both['ID-071'].status | Should -Be 'fail'
        $both['ID-071'].reason | Should -Match "'agentIdentity'"
    }

    It 'reads the Teams allowed domains as AllowAllKnownDomains or a list of domains, and gives CL-010 no answer for anything else' {
        foreach ($case in @(@{ value = 'AllowAllKnownDomains'; status = 'fail' }, @{ value = 'partner.example'; status = 'pass' }, @{ value = 'Domain=partner.example, Domain=other.example'; status = 'pass' }, @{ value = '{Domain=partner.example}'; status = 'pass' })) {
            $r = & $script:JudgeWith 'collaboration' 'teams-federation' { param($f) $f['AllowedDomains'] = $case.value }.GetNewClosure()
            $r['CL-010'].status | Should -Be $case.status -Because $case.value
        }
        $odd = & $script:JudgeWith 'collaboration' 'teams-federation' { param($f) $f['AllowedDomains'] = 'AllowListV2' }
        $odd['CL-010'].status | Should -Be 'notEvaluated' -Because 'any text but AllowAllKnownDomains was read as a list of named domains'
        $odd['CL-010'].reason | Should -Match "'AllowListV2'"
        # An object the collector could not flatten is written as its .NET type name, which has the shape of a domain.
        foreach ($typeName in 'System.Collections.Hashtable', 'Microsoft.Rtc.Management.WritableConfig.Settings.Edge.SomethingNew') {
            $r = & $script:JudgeWith 'collaboration' 'teams-federation' { param($f) $f['AllowedDomains'] = $typeName }.GetNewClosure()
            $r['CL-010'].status | Should -Be 'notEvaluated' -Because "'$typeName' is a type name, not a domain"
            $r['CL-010'].reason | Should -Match ([regex]::Escape("'$typeName'"))
        }
    }

    It 'counts an insider risk policy as on only when it says true (PV-007)' {
        $on = & $script:JudgeWith 'purview' 'pv-04-insider-risk-policies' { param($f) @{ replaceWith = @(@{ Name = 'Data leaks'; Enabled = $true }, @{ Name = 'Departing'; Enabled = 'maybe' }) } }
        $on['PV-007'].status | Should -Be 'pass' -Because 'one policy is known to be on'
        $odd = & $script:JudgeWith 'purview' 'pv-04-insider-risk-policies' { param($f) @{ replaceWith = @(@{ Name = 'Data leaks'; Enabled = 'maybe' }, @{ Name = 'Departing'; Enabled = $false }) } }
        $odd['PV-007'].status | Should -Be 'notEvaluated' -Because 'a value that is not false was counted as on'
        $odd['PV-007'].reason | Should -Match "'maybe'"
        $off = & $script:JudgeWith 'purview' 'pv-04-insider-risk-policies' { param($f) @{ replaceWith = @(@{ Name = 'Data leaks'; Enabled = 'false' }) } }
        $off['PV-007'].status | Should -Be 'fail'
    }
}

Describe 'A value of the wrong type' {
    It 'reads the text "false" as false, and an object where a boolean belongs as no answer (AU-012)' {
        $base = & $script:JudgeWith 'auth' '02-authentication-methods-policy' $null
        $base['AU-012'].status | Should -Be 'pass'
        $text = & $script:JudgeWith 'auth' '02-authentication-methods-policy' { param($f) (& $script:Method $f 'Fido2')['isSelfServiceRegistrationAllowed'] = 'false' }
        $text['AU-012'].status | Should -Be 'fail' -Because 'a [bool] cast read the text "false" as true'
        $object = & $script:JudgeWith 'auth' '02-authentication-methods-policy' { param($f) (& $script:Method $f 'Fido2')['isSelfServiceRegistrationAllowed'] = @{ value = $true } }
        $object['AU-012'].status | Should -Be 'notEvaluated'
        $object['AU-012'].reason | Should -Match 'neither true nor false'
    }

    It 'reads the text "true" as true, and an object as no answer (AU-014)' {
        $base = & $script:JudgeWith 'auth' '02-authentication-methods-policy' $null
        $base['AU-014'].status | Should -Be 'pass'
        $text = & $script:JudgeWith 'auth' '02-authentication-methods-policy' { param($f) (& $script:Method $f 'MicrosoftAuthenticator')['isSoftwareOathEnabled'] = 'TRUE' }
        $text['AU-014'].status | Should -Be 'fail'
        $object = & $script:JudgeWith 'auth' '02-authentication-methods-policy' { param($f) (& $script:Method $f 'MicrosoftAuthenticator')['isSoftwareOathEnabled'] = @('no') }
        $object['AU-014'].status | Should -Be 'notEvaluated'
    }

    It 'gives no pass for a string where a list belongs, or null where a list belongs (CL-014)' {
        # The org-wide app settings: a list of rows. Text in its place, or null, is no list of settings.
        $text = & $script:JudgeWith 'collaboration' 'teams-app-settings' { param($f) @{ replaceWith = 'GlobalApp=None' } }
        $text['CL-014'].status | Should -Be 'notEvaluated'
        # Rows that are null, where the setting rows belong: once dropped as no rows, which sent CL-014 to the older
        # permission policy and passed it.
        $nulls = & $script:JudgeWith 'collaboration' 'teams-app-settings' { param($f) @{ replaceWith = @($null, $null) } }
        $nulls['CL-014'].status | Should -Be 'notEvaluated'
    }

    It 'converts only real booleans and the words true and false' {
        InModuleScope TenantKeep.Posture {
            ConvertTo-PostureBool $true | Should -BeOfType [bool]
            ConvertTo-PostureBool $true | Should -BeTrue
            ConvertTo-PostureBool 'False' | Should -BeOfType [bool]
            ConvertTo-PostureBool 'False' | Should -BeFalse
            ConvertTo-PostureBool 'TRUE' | Should -BeTrue
            foreach ($odd in @($null, '', ' true', 'yes', 1, 0, @{ value = $true }, @($true), [pscustomobject]@{ a = 1 })) {
                ConvertTo-PostureBool $odd | Should -BeNullOrEmpty -Because "$odd is neither true nor false"
                $null -eq (ConvertTo-PostureBool $odd) | Should -BeTrue
            }
        }
    }
}
