# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# Tests of Microsoft's Zero Trust Assessment 3.1.0 on settings the Entra collector reads: ID-012 (21858), ID-074 (21777),
# ID-075 (21823), ID-076 (21868), ID-077 (25401), DEV-044 (21837), DEV-045 (21953), DEV-046 (24546), GV-013 (21929), GV-019 (21875), GV-022 (21877), and the three filed under none, GV-020, GV-021 and ID-087.
# Each case is the evidence as the collector writes it, broken one way at a time.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-zt-entra-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    $script:Write = { param([string] $Dir, [string] $Name, $Data) ConvertTo-Json -InputObject $Data -Depth 20 | Set-Content -LiteralPath (Join-Path $Dir "$Name.json") }
    $script:Now = [datetime]::UtcNow
    $script:Ago = { param([double] $Days) $script:Now.AddDays(-$Days).ToString('yyyy-MM-ddTHH:mm:ssZ') }
    $script:Guest = {
        param([string] $Id, $Interactive = (& $script:Ago 5), $Success = (& $script:Ago 5), $Made = (& $script:Ago 400))
        [ordered]@{ Id = $Id; UserPrincipalName = "$Id#EXT#@contoso.example"; DisplayName = $Id; AccountEnabled = $true; CreatedDateTime = $Made; ExternalUserState = 'Accepted'; LastInteractiveSignIn = $Interactive; LastSuccessfulSignIn = $Success }
    }
    $script:App = { param([string] $Name, [string] $Audience = 'AzureADMultipleOrgs', $Lock = $true) [ordered]@{ Id = "o-$Name"; AppId = "a-$Name"; DisplayName = $Name; SignInAudience = $Audience; Secrets = 0; Certs = 0; EarliestExpiry = $null; ExpiredCredentials = 0; PropertyLockEnabled = $Lock; LongestCertDays = 0 } }
    $script:Owned = { param([string] $Name, [string[]] $Ids = @(), [int] $Count = $Ids.Count) [ordered]@{ Id = "o-$Name"; AppId = "a-$Name"; DisplayName = $Name; OwnerCount = $Count; UserOwnerCount = $Count; OwnerUpns = ''; OwnersCapped = ($Count -ge 20); OwnerIds = ($Ids -join ';'); OwnerIdsComplete = ($Count -lt 20 -and $Ids.Count -eq $Count) } }
    $script:Sp = { param([string] $Name, [string[]] $Ids = @(), [int] $Count = $Ids.Count) [ordered]@{ Id = "s-$Name"; AppId = "a-$Name"; DisplayName = $Name; AccountEnabled = $true; ServicePrincipalType = 'Application'; AppOwnerOrganizationId = 'x'; HomeTenantApp = $true; IsEnterpriseAppListed = $true; Secrets = 0; Certs = 0; SigningCredentials = 0; OwnerCount = $Count; OwnerIds = ($Ids -join ';'); OwnerIdsComplete = ($Count -lt 20 -and $Ids.Count -eq $Count) } }
    $script:Policy = {
        param([hashtable] $With = @{}, [string[]] $Without = @())
        $p = [ordered]@{ Id = 'p1'; DisplayName = 'Partners'; AccessPackageId = 'k1'; AccessPackageName = 'Workspace'; AllowedTargetScope = 'specificConnectedOrganizationUsers'; RequestsAllowed = $true; ExpirationType = 'noExpiration'; ReviewEnabled = $false; ReviewRecurrence = $null; AddRequestsAllowed = $true; AddApprovalRequired = $true; Automatic = $false }
        foreach ($k in $With.get_Keys()) { $p[$k] = $With[$k] }
        foreach ($k in $Without) { $p.Remove($k) }
        $p
    }
    # A sound tenant's files; -With replaces one by name, and $null leaves it out.
    $script:Run = {
        param([string] $Name, [string] $Domain, [hashtable] $With = @{}, [string[]] $Platforms = @('windows'))
        $dir = Join-Path $script:Root $Name
        New-Item -ItemType Directory -Path $dir | Out-Null
        $files = @{
            '04-role-assignments-active' = @(); '06-users-summary' = @{ Members = 10; Guests = 1; SignInActivityAvailable = $true; StaleDays = 90 }; '06-users-guests' = @(& $script:Guest 'g1')
            '08-entra-devices' = @(); '09-intune-managed-devices' = @()
            '10-app-registrations' = @(& $script:App 'Portal'); '10-app-registration-owners' = @(& $script:Owned 'Portal' @('u1')); '10-service-principals' = @(& $script:Sp 'Portal' @('u1'))
            '10-app-proxy' = @(@{ Id = 'x1'; AppId = 'x'; DisplayName = 'Wiki'; ExternalAuthenticationType = 'aadPreAuthentication' })
            '02-authentication-flows-policy' = @{ selfServiceSignUp = @{ isEnabled = $false } }
            '02-device-registration-policy' = @{ userDeviceQuota = 20; localAdminPassword = @{ isEnabled = $true } }
            '02-mdm-policies' = @(@{ Id = 'm1'; DisplayName = 'Other MDM'; AppliesTo = 'none' }, @{ Id = 'm2'; DisplayName = 'Microsoft Intune'; AppliesTo = 'selected' })
            'gov-02-assignment-policies' = @(& $script:Policy @{ ExpirationType = 'afterDuration' })
            '06-guest-sponsors' = @(@{ UserPrincipalName = 'g1#EXT#@contoso.example'; SponsorCount = 1 })
            '11-risky-workload-identities' = @(@{ DisplayName = 'Sync'; AppId = 'a'; IsEnabled = $true; RiskLevel = 'high'; RiskState = 'dismissed'; RiskLastUpdatedDateTime = (& $script:Ago 60) })
        }
        foreach ($k in $With.get_Keys()) { $files[$k] = $With[$k] }
        foreach ($k in $files.get_Keys()) { if ($null -ne $files[$k]) { & $script:Write $dir $k $files[$k] } }
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $pf = Join-Path $dir 'profile.json'
        @{ version = 1; identityModel = 'cloud-only'; platforms = $Platforms; licenses = @('P1', 'P2', 'Intune', 'WorkloadID') } | ConvertTo-Json | Set-Content -LiteralPath $pf
        $by = @{}; foreach ($x in (Invoke-PostureChecks -Evidence $dir -Domain $Domain -ProfilePath $pf -OutputPath (Join-Path $dir 'out') -PassThru).results) { $by[[string]$x.id] = $x }
        $by
    }
    $script:DomainOf = { param([string] $Id) switch -Wildcard ($Id) { 'ID-*' { 'identity' } 'DEV-*' { 'devices' } default { 'governance' } } }
}

AfterAll {
    Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null }
}

Describe 'Zero Trust Assessment settings the Entra collector reads' {
    It 'passes <_> on a sound tenant' -ForEach 'ID-012', 'ID-074', 'ID-075', 'ID-076', 'ID-077', 'DEV-044', 'DEV-045', 'DEV-046', 'GV-013', 'GV-019', 'GV-020', 'GV-021', 'GV-022', 'ID-087' {
        $r = (& $script:Run "good-$_" (& $script:DomainOf $_))[$_]
        $r.status | Should -Be 'pass' -Because "$_`: $($r.reason)"
    }

    It '<Id> has no answer without <File>, and names it' -ForEach @(
        @{ Id = 'ID-074'; File = '10-app-registrations' }, @{ Id = 'ID-075'; File = '02-authentication-flows-policy' }, @{ Id = 'ID-076'; File = '10-app-registration-owners' }, @{ Id = 'ID-076'; File = '10-service-principals' }
        @{ Id = 'ID-076'; File = '06-users-guests' }, @{ Id = 'ID-077'; File = '10-app-proxy' }, @{ Id = 'DEV-044'; File = '02-device-registration-policy' }, @{ Id = 'DEV-045'; File = '02-device-registration-policy' }
        @{ Id = 'DEV-046'; File = '02-mdm-policies' }, @{ Id = 'GV-013'; File = 'gov-02-assignment-policies' }
        @{ Id = 'GV-019'; File = 'gov-02-assignment-policies' }, @{ Id = 'GV-020'; File = 'gov-02-assignment-policies' }, @{ Id = 'GV-021'; File = 'gov-02-assignment-policies' }, @{ Id = 'GV-022'; File = '06-guest-sponsors' }, @{ Id = 'ID-087'; File = '11-risky-workload-identities' }
    ) {
        $r = (& $script:Run "none-$Id-$File" (& $script:DomainOf $Id) @{ $File = $null })[$Id]
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match $File
    }
}

Describe 'Inactive guests (ID-012, 21858)' {
    It '<What>' -ForEach @(
        @{ What = 'fails a guest whose attempts are recent and whose last success is not'; Interactive = 2; Success = 100; Made = 400; Status = 'fail' }
        @{ What = 'fails a guest who never succeeded and was made before the threshold'; Interactive = 2; Success = $null; Made = 100; Status = 'fail' }
        @{ What = 'passes a new guest who has not succeeded yet, as Microsoft does'; Interactive = 2; Success = $null; Made = 10; Status = 'pass' }
        @{ What = 'still fails a guest whose last interactive attempt is old, whatever succeeded without them'; Interactive = 100; Success = 2; Made = 400; Status = 'fail' }
        @{ What = 'fails a guest whose success is empty text and who was made before the threshold'; Interactive = 2; Success = ''; Made = 100; Status = 'fail' }
        @{ What = 'passes a new guest whose success is empty text'; Interactive = 2; Success = ''; Made = 10; Status = 'pass' }
        @{ What = 'fails a guest who never signed in, made before the threshold'; Interactive = $null; Success = $null; Made = 100; Status = 'fail' }
        @{ What = 'passes a guest invited recently who never signed in, as Microsoft does'; Interactive = $null; Success = $null; Made = 10; Status = 'pass' }
        @{ What = 'still fails a guest with no interactive sign-in since before the threshold, whatever succeeded without them'; Interactive = $null; Success = 2; Made = 400; Status = 'fail' }
    ) {
        $at = { param($d) if ($d -is [string]) { $d } elseif ($null -ne $d) { & $script:Ago $d } }
        $g = & $script:Guest 'g1' (& $at $Interactive) (& $at $Success) (& $at $Made)
        (& $script:Run "guest-$([guid]::NewGuid().ToString('n'))" 'identity' @{ '06-users-guests' = @($g) })['ID-012'].status | Should -Be $Status
    }

    It 'has no answer when the success is not there, or a guest without one does not say when they were made' {
        $g = & $script:Guest 'g1'; $g.Remove('LastSuccessfulSignIn')
        (& $script:Run 'guest-old' 'identity' @{ '06-users-guests' = @($g) })['ID-012'].status | Should -Be 'notEvaluated' -Because 'a run from before the collector kept it cannot say'
        $g = & $script:Guest 'g1' (& $script:Ago 2) $null; $g.Remove('CreatedDateTime')
        (& $script:Run 'guest-unmade' 'identity' @{ '06-users-guests' = @($g) })['ID-012'].status | Should -Be 'notEvaluated'
        $g = & $script:Guest 'g1' $null $null; $g.Remove('CreatedDateTime')
        (& $script:Run 'guest-never-unmade' 'identity' @{ '06-users-guests' = @($g) })['ID-012'].status | Should -Be 'notEvaluated'
    }

    It 'reads the year 1 as none on record and never as a date' {
        $made = & $script:Ago 10
        $r = (& $script:Run 'guest-year1' 'identity' @{ '06-users-guests' = @(& $script:Guest 'g1' (& $script:Ago 2) '0001-01-01T00:00:00Z' $made) })['ID-012']
        $r.status | Should -Be 'fail' -Because 'Microsoft''s test reads it as a date long past, whenever the guest was made (verify that Graph sends the year 1 for no success)'
        $r.affected[0].detail | Should -Match '^no successful sign-in on record'
        $r = (& $script:Run 'guest-year1-never' 'identity' @{ '06-users-guests' = @(& $script:Guest 'g1' '0001-01-01T00:00:00Z' $null (& $script:Ago 100)) })['ID-012']
        $r.affected[0].detail | Should -Match '^never signed in'
        ($r | ConvertTo-Json -Depth 6) | Should -Not -Match '0001-01-01'
    }

    It 'tells a list read before the column was kept from one that says none, though the CSV beside the list cannot' {
        $g = & $script:Guest 'g1'; $g.Remove('LastSuccessfulSignIn')
        $dir = Join-Path $script:Root 'guest-csv'
        $null = & $script:Run 'guest-csv' 'identity' @{ '06-users-guests' = @($g) }
        '"Id","UserPrincipalName","CreatedDateTime","LastInteractiveSignIn","LastSuccessfulSignIn"', "`"g1`",`"g1`",`"$(& $script:Ago 400)`",`"$(& $script:Ago 2)`",`"`"" | Set-Content -LiteralPath (Join-Path $dir '06-users-guests.csv')
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $r = @((Invoke-PostureChecks -Evidence $dir -Domain identity -ProfilePath (Join-Path $dir 'profile.json') -OutputPath (Join-Path $dir 'out2') -PassThru).results | Where-Object id -eq 'ID-012')[0]
        $r.status | Should -Be 'notEvaluated' -Because 'the empty cell is a column an earlier version did not collect, not a guest who never succeeded'
    }
}

Describe 'App instance property lock (ID-074, 21777)' {
    It '<What>' -ForEach @(
        @{ What = 'fails a multitenant registration without the lock'; Audience = 'AzureADMultipleOrgs'; Lock = $false; Status = 'fail' }
        @{ What = 'fails one open to personal accounts as well'; Audience = 'AzureADandPersonalMicrosoftAccount'; Lock = $false; Status = 'fail' }
        @{ What = 'leaves out one for this organisation only'; Audience = 'AzureADMyOrg'; Lock = $false; Status = 'pass' }
        @{ What = 'leaves out one for personal accounts only, as Microsoft does'; Audience = 'PersonalMicrosoftAccount'; Lock = $false; Status = 'pass' }
        @{ What = 'has no answer when the lock is not there'; Audience = 'AzureADMultipleOrgs'; Lock = 'absent'; Status = 'notEvaluated' }
        @{ What = 'has no answer when an unlocked one does not say who can use it'; Audience = ''; Lock = $false; Status = 'notEvaluated' }
    ) {
        $a = & $script:App 'Portal' $Audience $Lock
        if ($Lock -is [string]) { $a.Remove('PropertyLockEnabled') }; if (-not $Audience) { $a.Remove('SignInAudience') }
        $r = (& $script:Run "lock-$([guid]::NewGuid().ToString('n'))" 'identity' @{ '10-app-registrations' = @($a) })['ID-074']
        $r.status | Should -Be $Status -Because $r.reason
    }

    It 'fails on the registrations that say, when others do not' {
        $silent = & $script:App 'Silent'; $silent.Remove('PropertyLockEnabled')
        (& $script:Run 'lock-some' 'identity' @{ '10-app-registrations' = @($silent, (& $script:App 'Open' 'AzureADMultipleOrgs' $false)) })['ID-074'].status | Should -Be 'fail'
    }
}

Describe 'Guests who own applications (ID-076, 21868)' {
    It 'fails a guest who owns <What>, and names both' -ForEach @(@{ What = 'an app registration'; File = '10-app-registration-owners' }, @{ What = 'a service principal'; File = '10-service-principals' }) {
        $with = @{ $File = @($(if ($File -eq '10-service-principals') { & $script:Sp 'Portal' @('u1', 'G1') } else { & $script:Owned 'Portal' @('u1', 'G1') })) }
        $r = (& $script:Run "owner-$File" 'identity' $with)['ID-076']
        $r.status | Should -Be 'fail' -Because $r.reason
        ($r | ConvertTo-Json -Depth 6) | Should -Match 'Portal: g1#EXT#@contoso.example'
    }

    It 'has no answer when <What>' -ForEach @(
        @{ What = 'an app registration has 20 owners, the most Graph sends'; Case = 'capped' }, @{ What = 'a service principal has 20 owners'; Case = 'spCapped' }
        @{ What = 'an owner came without an id'; Case = 'noId' }, @{ What = 'the registrations were read before the ids were kept'; Case = 'oldApps' }
        @{ What = 'the service principals were read before the ids were kept'; Case = 'oldSps' }, @{ What = 'a guest has no id'; Case = 'guestNoId' }
        @{ What = 'a registration does not say whether those are all its owners'; Case = 'unsaid' }, @{ What = 'a service principal does not say whether those are all its owners'; Case = 'spUnsaid' }
    ) {
        $a = & $script:Owned 'Portal' @('u1'); $s = & $script:Sp 'Portal' @('u1'); $g = & $script:Guest 'g1'
        switch ($Case) {
            'capped' { $a = & $script:Owned 'Portal' @(1..20 | ForEach-Object { "u$_" }) }
            'spCapped' { $s = & $script:Sp 'Portal' @(1..20 | ForEach-Object { "u$_" }) }
            'noId' { $a = & $script:Owned 'Portal' @('u1') 2 }
            'unsaid' { $a.Remove('OwnerIdsComplete') }
            'spUnsaid' { $s.Remove('OwnerIdsComplete') }
            'oldApps' { $a.Remove('OwnerIds') }
            'oldSps' { $s.Remove('OwnerIds') }
            'guestNoId' { $g.Remove('Id') }
        }
        $r = (& $script:Run "owner-$Case" 'identity' @{ '10-app-registration-owners' = @($a); '10-service-principals' = @($s); '06-users-guests' = @($g) })['ID-076']
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
    }
}

Describe 'Self-service sign-up and Application Proxy (ID-075 21823, ID-077 25401)' {
    It 'ID-075 fails when sign-up is on, and has no answer when the policy does not say' {
        (& $script:Run 'signup-on' 'identity' @{ '02-authentication-flows-policy' = @{ selfServiceSignUp = @{ isEnabled = $true } } })['ID-075'].status | Should -Be 'fail'
        (& $script:Run 'signup-unsaid' 'identity' @{ '02-authentication-flows-policy' = @{ id = 'x' } })['ID-075'].status | Should -Be 'notEvaluated'
    }

    It 'ID-077 <What>' -ForEach @(
        @{ What = 'fails passthrough'; Types = @('aadPreAuthentication', 'passthru'); Status = 'fail' }
        @{ What = 'fails passthrough though another application was not read'; Types = @('', 'passthru'); Status = 'fail' }
        @{ What = 'has no answer when an application was not read'; Types = @('aadPreAuthentication', ''); Status = 'notEvaluated' }
        @{ What = 'is not applicable with no application published'; Types = @(); Status = 'notApplicable' }
    ) {
        $n = 0
        $rows = @(foreach ($t in $Types) { $n++; $x = [ordered]@{ Id = "x$n"; AppId = "a$n"; DisplayName = "App $n" }; if ($t) { $x.ExternalAuthenticationType = $t }; $x })
        $r = (& $script:Run "proxy-$([guid]::NewGuid().ToString('n'))" 'identity' @{ '10-app-proxy' = $rows })['ID-077']
        $r.status | Should -Be $Status -Because $r.reason
    }
}

Describe 'Device limit, Entra LAPS and automatic enrolment (DEV-044 21837, DEV-045 21953, DEV-046 24546)' {
    It '<Id> <What>' -ForEach @(
        @{ Id = 'DEV-044'; What = 'fails 21 devices'; Policy = @{ userDeviceQuota = 21 }; Status = 'fail' }
        @{ Id = 'DEV-044'; What = 'fails no limit'; Policy = @{ userDeviceQuota = 2147483647 }; Status = 'fail' }
        @{ Id = 'DEV-044'; What = 'has no answer when the limit is not there'; Policy = @{ id = 'x' }; Status = 'notEvaluated' }
        @{ Id = 'DEV-044'; What = 'has no answer on a limit with no value'; Policy = @{ userDeviceQuota = $null }; Status = 'notEvaluated' }
        @{ Id = 'DEV-045'; What = 'fails the switch off'; Policy = @{ localAdminPassword = @{ isEnabled = $false } }; Status = 'fail' }
        @{ Id = 'DEV-045'; What = 'has no answer when the switch is not there'; Policy = @{ userDeviceQuota = 10 }; Status = 'notEvaluated' }
    ) {
        $r = (& $script:Run "reg-$([guid]::NewGuid().ToString('n'))" 'devices' @{ '02-device-registration-policy' = $Policy })[$Id]
        $r.status | Should -Be $Status -Because $r.reason
    }

    It 'DEV-045 and DEV-046 are not applicable where the profile names no Windows' {
        $by = & $script:Run 'macs' 'devices' @{} @('macos')
        foreach ($id in 'DEV-045', 'DEV-046') { $by[$id].status | Should -Be 'notApplicable' }
    }

    It 'DEV-046 <What>' -ForEach @(
        @{ What = 'passes everyone'; Rows = @(@{ DisplayName = 'Microsoft Intune'; AppliesTo = 'all' }); Status = 'pass' }
        @{ What = 'fails nobody'; Rows = @(@{ DisplayName = 'Microsoft Intune'; AppliesTo = 'none' }); Status = 'fail' }
        @{ What = 'fails a scope Microsoft has not documented'; Rows = @(@{ DisplayName = 'Microsoft Intune'; AppliesTo = 'unknownFutureValue' }); Status = 'fail' }
        @{ What = 'fails a tenant with no Microsoft Intune policy'; Rows = @(@{ DisplayName = 'Microsoft Intune Enrollment'; AppliesTo = 'all' }); Status = 'fail' }
        @{ What = 'fails a tenant with no policy at all'; Rows = @(); Status = 'fail' }
        @{ What = 'has no answer when Intune does not say its scope'; Rows = @(@{ DisplayName = 'Microsoft Intune' }); Status = 'notEvaluated' }
        @{ What = 'has no answer when a policy without a name could be Intune'; Rows = @(@{ AppliesTo = 'none' }); Status = 'notEvaluated' }
    ) {
        $r = (& $script:Run "mdm-$([guid]::NewGuid().ToString('n'))" 'devices' @{ '02-mdm-policies' = $Rows })['DEV-046']
        $r.status | Should -Be $Status -Because $r.reason
    }
}

Describe 'Access package policies for guests (GV-013, 21929)' {
    It '<What>' -ForEach @(
        @{ What = 'fails connected organisations with no end and no review'; With = @{}; Without = @(); Status = 'fail' }
        @{ What = 'fails every connected organisation'; With = @{ AllowedTargetScope = 'allConfiguredConnectedOrganizationUsers' }; Without = @(); Status = 'fail' }
        @{ What = 'fails everyone outside'; With = @{ AllowedTargetScope = 'allExternalUsers' }; Without = @(); Status = 'fail' }
        @{ What = 'fails all directory users, guests included'; With = @{ AllowedTargetScope = 'allDirectoryUsers' }; Without = @(); Status = 'fail' }
        @{ What = 'fails no expiration sent as null'; With = @{ ExpirationType = $null }; Without = @(); Status = 'fail' }
        @{ What = 'fails reviews that are on and do not repeat'; With = @{ ReviewEnabled = $true }; Without = @(); Status = 'fail' }
        @{ What = 'passes an expiration date'; With = @{ ExpirationType = 'afterDateTime' }; Without = @('ReviewEnabled'); Status = 'pass' }
        @{ What = 'passes reviews that repeat'; With = @{ ReviewEnabled = $true; ReviewRecurrence = 'absoluteMonthly' }; Without = @('ExpirationType'); Status = 'pass' }
        @{ What = 'leaves out a policy nobody can ask through'; With = @{ RequestsAllowed = $false }; Without = @(); Status = 'pass' }
        @{ What = 'leaves out a policy for members'; With = @{ AllowedTargetScope = 'allMemberUsers' }; Without = @(); Status = 'pass' }
        @{ What = 'has no answer on a kind of target Microsoft has not documented'; With = @{ AllowedTargetScope = 'unknownFutureValue' }; Without = @(); Status = 'notEvaluated' }
        @{ What = 'has no answer when the target is not there'; With = @{}; Without = @('AllowedTargetScope'); Status = 'notEvaluated' }
        @{ What = 'has no answer when who can ask is not there'; With = @{}; Without = @('RequestsAllowed'); Status = 'notEvaluated' }
        @{ What = 'has no answer when the expiration is not there'; With = @{}; Without = @('ExpirationType'); Status = 'notEvaluated' }
        @{ What = 'has no answer when the reviews are not there'; With = @{}; Without = @('ReviewEnabled'); Status = 'notEvaluated' }
        @{ What = 'has no answer when the repeat is not there'; With = @{ ReviewEnabled = $true }; Without = @('ReviewRecurrence'); Status = 'notEvaluated' }
    ) {
        $r = (& $script:Run "gov-$([guid]::NewGuid().ToString('n'))" 'governance' @{ 'gov-02-assignment-policies' = @(& $script:Policy $With $Without) })['GV-013']
        $r.status | Should -Be $Status -Because $r.reason
    }

    It 'says where it asks for more than Microsoft''s test' {
        $narrative = [string](InModuleScope TenantKeep.Posture { @((Import-PostureCheckCatalog).checks | Where-Object id -eq 'GV-013')[0].narrative })
        $narrative | Should -Match 'stricter than Microsoft''s Zero Trust Assessment' -Because 'the reader can see why the two differ'
        $narrative | Should -Match 'all directory users'
        $narrative | Should -Match 'only a date or a number of days counts as an expiration'
    }

    It 'fails on a policy that says, when another does not' {
        (& $script:Run 'gov-some' 'governance' @{ 'gov-02-assignment-policies' = @((& $script:Policy @{} @('ExpirationType')), (& $script:Policy)) })['GV-013'].status | Should -Be 'fail'
    }
}

Describe 'Whom access packages let in, with whose approval and for how long (GV-019, GV-020, GV-021)' {
    It '<Id> <What>' -ForEach @(
        @{ Id = 'GV-019'; What = 'fails a policy for everyone outside'; With = @{ AllowedTargetScope = 'allExternalUsers' }; Without = @(); Status = 'fail' }
        @{ Id = 'GV-019'; What = 'fails one nobody can ask through, as Microsoft does'; With = @{ AllowedTargetScope = 'allExternalUsers'; RequestsAllowed = $false; AddRequestsAllowed = $false }; Without = @(); Status = 'fail' }
        @{ Id = 'GV-019'; What = 'passes every configured organisation, which Microsoft only asks to look into'; With = @{ AllowedTargetScope = 'allConfiguredConnectedOrganizationUsers' }; Without = @(); Status = 'pass' }
        @{ Id = 'GV-019'; What = 'has no answer when the target is not there'; With = @{}; Without = @('AllowedTargetScope'); Status = 'notEvaluated' }
        @{ Id = 'GV-019'; What = 'has no answer on a kind of target Microsoft has not documented'; With = @{ AllowedTargetScope = 'unknownFutureValue' }; Without = @(); Status = 'notEvaluated' }
        @{ Id = 'GV-020'; What = 'fails connected organisations without approval'; With = @{ AddApprovalRequired = $false }; Without = @(); Status = 'fail' }
        @{ Id = 'GV-020'; What = 'fails everyone outside without approval'; With = @{ AllowedTargetScope = 'allExternalUsers'; AddApprovalRequired = $false }; Without = @(); Status = 'fail' }
        @{ Id = 'GV-020'; What = 'fails all directory users, guests included, without approval'; With = @{ AllowedTargetScope = 'allDirectoryUsers'; AddApprovalRequired = $false }; Without = @(); Status = 'fail' }
        @{ Id = 'GV-020'; What = 'passes a policy that requires approval'; With = @{}; Without = @(); Status = 'pass' }
        @{ Id = 'GV-020'; What = 'leaves out members only'; With = @{ AllowedTargetScope = 'allMemberUsers'; AddApprovalRequired = $false }; Without = @(); Status = 'pass' }
        @{ Id = 'GV-020'; What = 'leaves out a policy nobody can ask for access through'; With = @{ AddRequestsAllowed = $false; AddApprovalRequired = $false }; Without = @(); Status = 'pass' }
        @{ Id = 'GV-020'; What = 'has no answer when the target is not there'; With = @{ AddApprovalRequired = $false }; Without = @('AllowedTargetScope'); Status = 'notEvaluated' }
        @{ Id = 'GV-020'; What = 'has no answer when who can ask is not there'; With = @{ AddApprovalRequired = $false }; Without = @('AddRequestsAllowed'); Status = 'notEvaluated' }
        @{ Id = 'GV-020'; What = 'has no answer when the approval is not there'; With = @{}; Without = @('AddApprovalRequired'); Status = 'notEvaluated' }
        @{ Id = 'GV-021'; What = 'fails a policy for members with no end and no review'; With = @{ AllowedTargetScope = 'allMemberUsers' }; Without = @(); Status = 'fail' }
        @{ Id = 'GV-021'; What = 'fails access only administrators assign, with no end and no review'; With = @{ AllowedTargetScope = 'notSpecified'; RequestsAllowed = $false }; Without = @(); Status = 'fail' }
        @{ Id = 'GV-021'; What = 'fails a policy for guests nobody can ask through, which GV-013 leaves out'; With = @{ RequestsAllowed = $false }; Without = @(); Status = 'fail' }
        @{ Id = 'GV-021'; What = 'fails reviews that do not repeat'; With = @{ AllowedTargetScope = 'allMemberUsers'; ReviewEnabled = $true }; Without = @(); Status = 'fail' }
        @{ Id = 'GV-021'; What = 'leaves out a policy GV-013 judges'; With = @{}; Without = @(); Status = 'pass' }
        @{ Id = 'GV-021'; What = 'leaves out automatic assignment, which ends with the rule'; With = @{ AllowedTargetScope = 'specificDirectoryUsers'; Automatic = $true }; Without = @(); Status = 'pass' }
        @{ Id = 'GV-021'; What = 'passes an expiration'; With = @{ AllowedTargetScope = 'allMemberUsers'; ExpirationType = 'afterDuration' }; Without = @(); Status = 'pass' }
        @{ Id = 'GV-021'; What = 'passes reviews that repeat'; With = @{ AllowedTargetScope = 'allMemberUsers'; ReviewEnabled = $true; ReviewRecurrence = 'absoluteMonthly' }; Without = @(); Status = 'pass' }
        @{ Id = 'GV-021'; What = 'has no answer when it does not say whether it is automatic'; With = @{ AllowedTargetScope = 'allMemberUsers' }; Without = @('Automatic'); Status = 'notEvaluated' }
        @{ Id = 'GV-021'; What = 'has no answer when the expiration is not there'; With = @{ AllowedTargetScope = 'allMemberUsers' }; Without = @('ExpirationType'); Status = 'notEvaluated' }
        @{ Id = 'GV-021'; What = 'has no answer when the reviews are not there'; With = @{ AllowedTargetScope = 'allMemberUsers' }; Without = @('ReviewEnabled'); Status = 'notEvaluated' }
        @{ Id = 'GV-021'; What = 'has no answer when the target is not there'; With = @{}; Without = @('AllowedTargetScope'); Status = 'notEvaluated' }
        @{ Id = 'GV-021'; What = 'has no answer when who can ask is not there'; With = @{}; Without = @('RequestsAllowed'); Status = 'notEvaluated' }
    ) {
        $r = (& $script:Run "gov-$([guid]::NewGuid().ToString('n'))" 'governance' @{ 'gov-02-assignment-policies' = @(& $script:Policy $With $Without) })[$Id]
        $r.status | Should -Be $Status -Because $r.reason
    }

    It '<Id> passes a tenant with no policies, and fails on a policy that says when another does not' -ForEach @(
        @{ Id = 'GV-019'; Bad = @{ AllowedTargetScope = 'allExternalUsers' }; Gone = 'AllowedTargetScope' }
        @{ Id = 'GV-020'; Bad = @{ AddApprovalRequired = $false }; Gone = 'AddApprovalRequired' }
        @{ Id = 'GV-021'; Bad = @{ AllowedTargetScope = 'allMemberUsers' }; Gone = 'AllowedTargetScope' }
    ) {
        (& $script:Run "pol-none-$Id" 'governance' @{ 'gov-02-assignment-policies' = @() })[$Id].status | Should -Be 'pass'
        $r = (& $script:Run "pol-some-$Id" 'governance' @{ 'gov-02-assignment-policies' = @((& $script:Policy @{} @($Gone)), (& $script:Policy $Bad)) })[$Id]
        $r.status | Should -Be 'fail'
        @($r.affected)[0].name | Should -Be 'Workspace: Partners'
    }
}

Describe 'Sponsors of guests (GV-022, 21877)' {
    It '<What>' -ForEach @(
        @{ What = 'passes a tenant with no guests'; Rows = @(); Status = 'pass' }
        @{ What = 'fails a guest with no sponsor'; Rows = @(@{ UserPrincipalName = 'a'; SponsorCount = 1 }, @{ UserPrincipalName = 'b'; SponsorCount = 0 }); Status = 'fail' }
        @{ What = 'has no answer when a guest came back without the property'; Rows = @(@{ UserPrincipalName = 'a'; SponsorCount = 1 }, @{ UserPrincipalName = 'b' }); Status = 'notEvaluated' }
        @{ What = 'fails on a guest that says, when another does not'; Rows = @(@{ UserPrincipalName = 'a'; SponsorCount = 0 }, @{ UserPrincipalName = 'b' }); Status = 'fail' }
    ) {
        $r = (& $script:Run "sponsor-$([guid]::NewGuid().ToString('n'))" 'governance' @{ '06-guest-sponsors' = $Rows })['GV-022']
        $r.status | Should -Be $Status -Because $r.reason
        if ($What -like 'fails on*') { $r.reason | Should -Match '1 guest' }
    }
}

Describe 'Risky workload identities (ID-087)' {
    It '<What>' -ForEach @(
        @{ What = 'passes none'; Row = $null; Status = 'pass' }
        @{ What = 'fails one at risk for longer than the threshold, whatever the level'; Row = @{ RiskLevel = 'low' }; Status = 'fail' }
        @{ What = 'fails one confirmed as compromised and still on'; Row = @{ RiskState = 'confirmedCompromised' }; Status = 'fail' }
        @{ What = 'fails one confirmed a moment ago and still on, whatever its age'; Row = @{ RiskState = 'confirmedCompromised'; RiskLastUpdatedDateTime = 'fresh' }; Status = 'fail' }
        @{ What = 'fails one confirmed and still on that does not say since when'; Row = @{ RiskState = 'confirmedCompromised'; RiskLastUpdatedDateTime = 'gone' }; Status = 'fail' }
        @{ What = 'passes one confirmed a moment ago and turned off'; Row = @{ RiskState = 'confirmedCompromised'; IsEnabled = $false; RiskLastUpdatedDateTime = 'fresh' }; Status = 'pass' }
        @{ What = 'has no answer on one confirmed a moment ago that does not say whether it is on'; Row = @{ RiskState = 'confirmedCompromised'; IsEnabled = 'gone'; RiskLastUpdatedDateTime = 'fresh' }; Status = 'notEvaluated' }
        @{ What = 'passes one confirmed as compromised and turned off'; Row = @{ RiskState = 'confirmedCompromised'; IsEnabled = $false }; Status = 'pass' }
        @{ What = 'has no answer on one confirmed that does not say whether it is on'; Row = @{ RiskState = 'confirmedCompromised'; IsEnabled = 'gone' }; Status = 'notEvaluated' }
        @{ What = 'fails one at risk and turned off, which nobody has decided on'; Row = @{ IsEnabled = $false }; Status = 'fail' }
        @{ What = 'passes one flagged within the threshold'; Row = @{ RiskLastUpdatedDateTime = 'fresh' }; Status = 'pass' }
        @{ What = 'passes one dismissed'; Row = @{ RiskState = 'dismissed' }; Status = 'pass' }
        @{ What = 'has no answer when the state is not there'; Row = @{ RiskState = 'gone' }; Status = 'notEvaluated' }
        @{ What = 'has no answer when the date is not there'; Row = @{ RiskLastUpdatedDateTime = 'gone' }; Status = 'notEvaluated' }
    ) {
        $rows = @($(if ($Row) {
                    $x = [ordered]@{ DisplayName = 'Sync'; AppId = 'a'; IsEnabled = $true; RiskLevel = 'high'; RiskState = 'atRisk'; RiskLastUpdatedDateTime = (& $script:Ago 8) }
                    foreach ($k in $Row.get_Keys()) { if ($Row[$k] -is [string] -and $Row[$k] -eq 'gone') { $x.Remove($k) } elseif ($Row[$k] -is [string] -and $Row[$k] -eq 'fresh') { $x[$k] = & $script:Ago 2 } else { $x[$k] = $Row[$k] } }
                    $x
                }))
        $r = (& $script:Run "wid-$([guid]::NewGuid().ToString('n'))" 'identity' @{ '11-risky-workload-identities' = $rows })['ID-087']
        $r.status | Should -Be $Status -Because $r.reason
    }
}

Describe 'What ID-087 says of its own age' {
    It 'says it ages from the last change of risk, and that a confirmed one is not aged' {
        $n = [string](InModuleScope TenantKeep.Posture { @((Import-PostureCheckCatalog).checks | Where-Object id -eq 'ID-087')[0].narrative })
        $n | Should -Match 'last change of its risk'
        $n | Should -Match 'again and again'
        $n | Should -Match 'confirmed as compromised fails at once'
    }
}
