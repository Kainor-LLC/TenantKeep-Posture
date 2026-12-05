# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-idpw-$([guid]::NewGuid().ToString('n'))"
    # A tenant that holds every licence: this made-up evidence has no subscription list, and the checks are judged on
    # their facts, not on the licence gate.
    . (Join-Path $PSScriptRoot 'Fixtures' 'LicensedProfile.ps1')
    $script:Licensed = Write-TestLicensedProfile -Folder (Join-Path $script:Root 'licensed')
    $script:Write = { param([string] $Dir, [string] $Name, $Data) New-Item -ItemType Directory -Path $Dir -Force | Out-Null; ConvertTo-Json -InputObject $Data -Depth 10 | Set-Content -LiteralPath (Join-Path $Dir "$Name.json") }
    # One part of a cross-tenant access setting: users and groups, and applications, each allowed or blocked for everyone.
    $script:Part = { param([string] $Access, [string] $AppAccess = $Access) @{ usersAndGroups = @{ accessType = $Access; targets = @(@{ target = 'AllUsers'; targetType = 'user' }) }; applications = @{ accessType = $AppAccess; targets = @(@{ target = 'AllApplications'; targetType = 'application' }) } } }
    $script:Checks = { param([string] $Dir) InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache }; $r = Invoke-PostureChecks -Evidence $Dir -Domain identity -ProfilePath $script:Licensed -PassThru; $by = @{}; foreach ($x in $r.results) { $by[$x.id] = $x }; $by }
}

AfterAll { if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force } }

Describe 'Passwords to NIST and guest settings' {
    It 'fails an open tenant: expiring passwords, no banned list, guests inviting guests with member access, outbound open' {
        $d = Join-Path $script:Root 'open'
        & $script:Write $d '01-domains' @(@{ Id = 'contoso.example'; IsVerified = $true; AuthenticationType = 'Managed'; PasswordValidityPeriodInDays = 90 }, @{ Id = 'fed.example'; IsVerified = $true; AuthenticationType = 'Federated'; PasswordValidityPeriodInDays = 30 })
        & $script:Write $d '02-directory-settings' @()
        & $script:Write $d '02-authorization-policy' @{ allowInvitesFrom = 'everyone'; guestUserRoleId = 'a0b1b346-4d3e-4e8b-98f8-753987be4970' }
        & $script:Write $d '02-cross-tenant-access-defaults' @{ b2bCollaborationOutbound = @{ usersAndGroups = @{ accessType = 'allowed'; targets = @(@{ target = 'AllUsers' }) }; applications = @{ accessType = 'allowed'; targets = @(@{ target = 'AllApplications' }) } } }
        $by = & $script:Checks $d
        $by['ID-017'].affected.name | Should -Be @('contoso.example') -Because 'a federated domain''s passwords are set on-premises'
        $by['ID-018'].status | Should -Be 'fail' -Because 'no Password Rule Settings object means the defaults: no custom list'
        $by['ID-020'].status | Should -Be 'fail'
        $by['ID-021'].status | Should -Be 'fail'
        $by['ID-022'].status | Should -Be 'fail'
    }

    It 'passes a tidy tenant and reads Password Protection on-premises' {
        $d = Join-Path $script:Root 'tidy'
        & $script:Write $d '01-domains' @(@{ Id = 'contoso.example'; IsVerified = $true; AuthenticationType = 'Managed'; PasswordValidityPeriodInDays = 2147483647 })
        & $script:Write $d '02-directory-settings' @(@{ DisplayName = 'Password Rule Settings'; TemplateId = '5cf42378-d67d-4f36-ba46-e8b86229381d'; Values = @{ EnableBannedPasswordCheck = 'True'; BannedPasswordCount = 12; EnableBannedPasswordCheckOnPremises = 'True'; BannedPasswordCheckOnPremisesMode = 'Enforce' } })
        & $script:Write $d '02-authorization-policy' @{ allowInvitesFrom = 'adminsAndGuestInviters'; guestUserRoleId = '2af84b1e-32c8-42b7-82bc-daa82404023b' }
        & $script:Write $d '02-cross-tenant-access-defaults' @{ b2bCollaborationOutbound = (& $script:Part 'blocked'); b2bDirectConnectOutbound = (& $script:Part 'blocked') }
        $by = & $script:Checks $d
        foreach ($id in 'ID-017', 'ID-018', 'ID-020', 'ID-021', 'ID-022') { $by[$id].status | Should -Be 'pass' -Because $id }
        InModuleScope TenantKeep.Posture -Parameters @{ D = $d } { param($D) Clear-PostureEvidenceCache; (Get-PostureIdentityFact -Evidence $D).facts.bannedPasswordOnPremEnforced | Should -BeTrue }
    }

    It 'ID-021 fails Microsoft''s default, limited guest access, and passes it under a baseline that accepts it' {
        $d = Join-Path $script:Root 'guest-limited'
        & $script:Write $d '02-authorization-policy' @{ allowInvitesFrom = 'adminsAndGuestInviters'; guestUserRoleId = '10dae51f-b6af-4016-8d66-8c2a99b929b3' }
        $by = & $script:Checks $d
        $by['ID-021'].status | Should -Be 'fail' -Because 'Microsoft''s Zero Trust Assessment (21792) and Maester (EIDSCA.AP07) ask for the most restricted level'
        $cisa = InModuleScope TenantKeep.Posture -Parameters @{ D = $d } { param($D) Clear-PostureEvidenceCache; Get-PostureIdentityFact -Evidence $D -Thresholds @{ guestAccess = 'limited' } }
        $cisa.facts.guestAccessTooOpen | Should -BeFalse -Because 'CISA''s MS.AAD.8.1 accepts limited or restricted access'
        $other = InModuleScope TenantKeep.Posture -Parameters @{ D = $d } { param($D) Clear-PostureEvidenceCache; Get-PostureIdentityFact -Evidence $D -Thresholds @{ guestAccess = 'members' } }
        $other.notEvaluated['ID-021'] | Should -Match "^The threshold guestAccess is set to 'members'"
        & $script:Write $d '02-authorization-policy' @{ allowInvitesFrom = 'adminsAndGuestInviters'; guestUserRoleId = '00000000-0000-0000-0000-000000000001' }
        (& $script:Checks $d)['ID-021'].status | Should -Be 'notEvaluated' -Because 'a role id that is none of Microsoft''s three is not known to be safe'
    }

    It 'ID-021 passes limited guest access when the engine runs the CISA SCuBA baseline, and fails it under the standard one' {
        $d = Join-Path $script:Root 'guest-limited-baseline'
        & $script:Write $d '02-authorization-policy' @{ allowInvitesFrom = 'adminsAndGuestInviters'; guestUserRoleId = '10dae51f-b6af-4016-8d66-8c2a99b929b3' }
        $run = { param([string] $Baseline) InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache }; $r = Invoke-PostureChecks -Evidence $d -Domain identity -Baseline $Baseline -OutputPath (Join-Path $d "out-$Baseline") -PassThru; @($r.results | Where-Object { $_.id -eq 'ID-021' })[0] }
        (& $run 'cisa-scuba').status | Should -Be 'pass' -Because 'baselines/cisa-scuba.json sets guestAccess to limited, as MS.AAD.8.1 allows'
        (& $run 'standard').status | Should -Be 'fail'
    }

    It 'ID-072 passes only administrators and Guest Inviters inviting guests, where ID-020 passes members too (EIDSCA.AP04)' {
        $d = Join-Path $script:Root 'guest-inviters'
        $judge = { param([string] $Invites) & $script:Write $d '02-authorization-policy' @{ allowInvitesFrom = $Invites; guestUserRoleId = '2af84b1e-32c8-42b7-82bc-daa82404023b' }; & $script:Checks $d }
        foreach ($open in 'everyone', 'adminsGuestInvitersAndAllMembers') { (& $judge $open)['ID-072'].status | Should -Be 'fail' -Because "Maester's EIDSCA.AP04 fails $open" }
        $members = & $judge 'adminsGuestInvitersAndAllMembers'
        $members['ID-020'].status | Should -Be 'pass' -Because 'ID-020 under the standard baseline fails only guests inviting guests'
        foreach ($closed in 'adminsAndGuestInviters', 'none') { (& $judge $closed)['ID-072'].status | Should -Be 'pass' -Because "Maester's EIDSCA.AP04 passes $closed" }
        & $script:Write $d '02-authorization-policy' @{ guestUserRoleId = '2af84b1e-32c8-42b7-82bc-daa82404023b' }
        $silent = & $script:Checks $d
        foreach ($id in 'ID-020', 'ID-072') { $silent[$id].status | Should -Be 'notEvaluated' -Because "$id has no answer from a policy that does not say who may invite" }
    }

    It 'ID-022 passes only when B2B collaboration and B2B direct connect are both blocked outbound for everyone' {
        $d = Join-Path $script:Root 'outbound'
        $group = @{ usersAndGroups = @{ accessType = 'allowed'; targets = @(@{ target = 'g-partners'; targetType = 'group' }) }; applications = @{ accessType = 'allowed'; targets = @(@{ target = 'AllApplications'; targetType = 'application' }) } }
        & $script:Write $d '02-cross-tenant-access-defaults' @{ b2bCollaborationOutbound = $group; b2bDirectConnectOutbound = (& $script:Part 'blocked') }
        (& $script:Checks $d)['ID-022'].status | Should -Be 'fail' -Because 'a default open to a group still lets that group go to any tenant'
        & $script:Write $d '02-cross-tenant-access-defaults' @{ b2bCollaborationOutbound = (& $script:Part 'blocked'); b2bDirectConnectOutbound = (& $script:Part 'allowed') }
        (& $script:Checks $d)['ID-022'].status | Should -Be 'fail' -Because 'B2B direct connect outbound is open'
        & $script:Write $d '02-cross-tenant-access-defaults' @{ b2bCollaborationOutbound = (& $script:Part 'blocked' 'allowed'); b2bDirectConnectOutbound = (& $script:Part 'blocked') }
        (& $script:Checks $d)['ID-022'].status | Should -Be 'fail' -Because 'every application is still allowed'
        & $script:Write $d '02-cross-tenant-access-defaults' @{ b2bCollaborationOutbound = (& $script:Part 'blocked') }
        $r = (& $script:Checks $d)['ID-022']
        $r.status | Should -Be 'notEvaluated' -Because 'the defaults do not say what B2B direct connect does outbound'
    }

    It 'ID-064 passes only when the Azure AD PowerShell enterprise app is turned off, and has no answer when it needs assignment' {
        $d = Join-Path $script:Root 'aadps'
        $row = { param($Enabled, $Assignment) [ordered]@{ Id = 'sp-aadps'; AppId = '1b730954-1685-4b74-9bfd-dac224a7b894'; DisplayName = 'Azure Active Directory PowerShell'; AccountEnabled = $Enabled; AppRoleAssignmentRequired = $Assignment } }
        $other = [ordered]@{ Id = 'sp-x'; AppId = '00000003-0000-0000-c000-000000000000'; DisplayName = 'Microsoft Graph'; AccountEnabled = $true; AppRoleAssignmentRequired = $false }
        & $script:Write $d '10-service-principals' @($other)
        $r = (& $script:Checks $d)['ID-064']
        $r.status | Should -Be 'fail' -Because 'Microsoft''s test fails a tenant with no enterprise app for the module, reading it as open to everyone (verify)'
        & $script:Write $d '10-service-principals' @($other, (& $row $true $false))
        (& $script:Checks $d)['ID-064'].status | Should -Be 'fail'
        & $script:Write $d '10-service-principals' @($other, (& $row $false $false))
        (& $script:Checks $d)['ID-064'].status | Should -Be 'pass'
        & $script:Write $d '10-service-principals' @($other, (& $row $true $true))
        $r = (& $script:Checks $d)['ID-064']
        $r.status | Should -Be 'notEvaluated' -Because 'only those assigned can sign in, and who they are is not read; Microsoft''s test 21844 marks it Investigate'
        $r.reason | Should -Match 'requires assignment' -Because 'the reason says what was found'
        $r.reason | Should -Match 'Check who is assigned' -Because 'the reason says what to do'
        & $script:Write $d '10-service-principals' @($other, [ordered]@{ Id = 'sp-aadps'; AppId = '1b730954-1685-4b74-9bfd-dac224a7b894'; DisplayName = 'Azure Active Directory PowerShell'; AppRoleAssignmentRequired = $false })
        (& $script:Checks $d)['ID-064'].status | Should -Be 'notEvaluated' -Because 'the row does not say whether the app is on'
        & $script:Write $d '10-service-principals' @($other, [ordered]@{ Id = 'sp-aadps'; AppId = '1b730954-1685-4b74-9bfd-dac224a7b894'; DisplayName = 'Azure Active Directory PowerShell'; AccountEnabled = $false })
        (& $script:Checks $d)['ID-064'].status | Should -Be 'pass' -Because 'turned off answers on its own, whatever the row says of assignment'
        & $script:Write $d '10-service-principals' @()
        (& $script:Checks $d)['ID-064'].status | Should -Be 'notEvaluated' -Because 'every tenant has service principals, so an empty list was not read whole'
        & $script:Write $d '10-service-principals' @($other, [ordered]@{ Id = 'sp-y'; DisplayName = 'Unnamed'; AccountEnabled = $true; AppRoleAssignmentRequired = $false })
        (& $script:Checks $d)['ID-064'].status | Should -Be 'notEvaluated' -Because 'a row with no app id could be the module'
    }

    It 'asks for a fresh collection when the domains were read before password expiry was' {
        $d = Join-Path $script:Root 'old'
        & $script:Write $d '01-domains' @(@{ Id = 'contoso.example'; IsVerified = $true; AuthenticationType = 'Managed' })
        (& $script:Checks $d)['ID-017'].reason | Should -Match 'collected before'
    }
}
