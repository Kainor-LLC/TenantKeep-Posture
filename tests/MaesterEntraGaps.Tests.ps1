# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# Four checks judged from what every Entra collection already saves, with no new request, three of them for Maester 2.3.0 tests:
#   ID-059: nobody who holds a privileged role has gone without signing in beyond the window (Maester's MT.1029
#   stays planned: it reads PIM's alert, whose window the tenant sets);
#   ID-060 (MT.1021): security defaults on in a tenant without Entra ID P1;
#   CA-033 (MT.1020): the directory synchronization accounts left out of every enabled policy for all cloud apps;
#   CA-034 (Maester's MT.1036, apart from the break-glass and sync accounts): every object an enabled policy excludes is
#   included by an enabled policy.
# Maester's code: tests/Maester/Entra/Test-PrivilegedAssignments.Tests.ps1 and Test-ConditionalAccessBaseline.Tests.ps1,
# powershell/public/maester/entra/Test-MtCaExclusionForDirectorySyncAccount.ps1 and Test-MtCaGap.ps1.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-maester-gaps-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    $script:Write = { param([string] $Dir, [string] $Name, $Data) ConvertTo-Json -InputObject $Data -Depth 20 | Set-Content -LiteralPath (Join-Path $Dir "$Name.json") }
    $script:Day = { param([double] $Ago) [datetime]::UtcNow.AddDays(-$Ago).ToString('yyyy-MM-ddTHH:mm:ssZ') }
    $script:Roles = @{ 'Global Administrator' = '62e90394-69f5-4237-9190-012177145e10'; 'Exchange Administrator' = '29232cdf-9323-42fd-ade2-1d097af3e4de'; 'Reports Reader' = '4a5d8f65-41da-4de4-8968-e035b65339cf'; 'User Administrator' = 'fe930be7-5e62-47db-91af-98c3a49a38b1' }

    # Role holders and their user rows, as the Entra collector writes them. A person is @{ who; role; held; last;
    # other; created; group }, where last and other are days since the interactive and non-interactive sign-in
    # (-1 never) and a key set to 'absent' is left out of the user row. success is days since the last sign-in that
    # succeeded, the later of the two where the key is not given.
    $script:Tenant = {
        param([string] $Name, [object[]] $People, [object] $Summary = @{ SignInActivityAvailable = $true; StaleDays = 90 }, [string[]] $GroupsNotRead = @(), [string[]] $NoUserRow = @())
        $dir = Join-Path $script:Root $Name
        New-Item -ItemType Directory -Path $dir | Out-Null
        $active = [System.Collections.Generic.List[object]]::new(); $eligible = [System.Collections.Generic.List[object]]::new()
        $holders = [System.Collections.Generic.List[object]]::new(); $users = [System.Collections.Generic.List[object]]::new()
        foreach ($p in $People) {
            foreach ($k in 'held', 'group') { if (-not $p.Contains($k)) { $p[$k] = $null } }
            $held = $(if ($p.held) { $p.held } else { 'Direct' })
            $type = $(if ($held -in 'Eligible', 'EligibleGroup') { 'Eligible' } else { 'Assigned' })
            $upn = "$($p.who)@contoso.example"
            $row = [ordered]@{ Role = $p.role; RoleDefinitionId = $script:Roles[$p.role]; AssignmentType = $type; MemberType = 'Direct'; DirectoryScopeId = '/'; StartDateTime = '2026-01-01T00:00:00Z'; EndDateTime = $null; PrincipalType = $(if ($p.group) { 'group' } else { 'user' }); PrincipalName = $(if ($p.group) { $p.group } else { $p.who }); PrincipalUpn = $(if ($p.group) { $null } else { $upn }); PrincipalSynced = $false; PrincipalId = "id-$(if ($p.group) { $p.group } else { $p.who })" }
            if ($type -eq 'Eligible') { $eligible.Add($row) } else { $active.Add($row) }
            if ($p.group -and $p.group -in $GroupsNotRead) { continue }
            $holders.Add([ordered]@{ UserId = "id-$($p.who)"; UserPrincipalName = $upn; DisplayName = $p.who; AccountEnabled = $true; Synced = $false; Role = $p.role; RoleDefinitionId = $script:Roles[$p.role]; DirectoryScopeId = '/'; AssignmentType = $type; Held = $held; GroupId = $(if ($p.group) { "id-$($p.group)" }); GroupName = $(if ($p.group) { $p.group }); Membership = $(if ($p.group) { 'Member' } else { '' }) })
            if ($p.who -in $NoUserRow -or @($users | Where-Object { $_.UserPrincipalName -eq $upn }).Count) { continue }
            $u = [ordered]@{ Id = "id-$($p.who)"; UserPrincipalName = $upn; DisplayName = $p.who; AccountEnabled = $true; UserType = 'Member'; LicenseCount = 0; CreatedDateTime = (& $script:Day $(if ($p.Contains('created') -and $p.created -ne 'absent') { $p.created } else { 900 })) }
            foreach ($k in @(@('last', 'LastInteractiveSignIn'), @('other', 'LastNonInteractiveSignIn'))) {
                $days = $(if ($p.Contains($k[0])) { $p[$k[0]] } else { 1 })
                if ($days -ne 'absent') { $u[$k[1]] = $(if ($days -lt 0) { $null } else { & $script:Day $days }) }
            }
            if (-not $p.Contains('success')) { $dates = @($u['LastInteractiveSignIn'], $u['LastNonInteractiveSignIn'] | Where-Object { $_ } | Sort-Object -Descending); $u.LastSuccessfulSignIn = $(if ($dates.Count) { $dates[0] } else { $null }) }
            elseif ($p.success -ne 'absent') { $u.LastSuccessfulSignIn = $(if ($p.success -is [string]) { $p.success } elseif ($p.success -lt 0) { $null } else { & $script:Day $p.success }) }
            if ($p.Contains('created') -and $p.created -eq 'absent') { $u.Remove('CreatedDateTime') }
            $users.Add($u)
        }
        & $script:Write $dir '04-role-assignments-active' @($active)
        & $script:Write $dir '04-role-assignments-pim-eligible' @($eligible)
        & $script:Write $dir '04-role-assignments-summary' @{ source = 'pim'; active = $active.Count; eligible = $eligible.Count }
        & $script:Write $dir '04-role-holders' @($holders)
        & $script:Write $dir '04-role-holders-summary' @{ Holders = $holders.Count; GroupsNotRead = @($GroupsNotRead); EligibleMembersNotRead = @() }
        & $script:Write $dir '06-users-admins' @($users)
        # Which roles Entra marks privileged, Microsoft's flags for these four: without the file ID-059 has no answer
        # unless it finds a stale holder (RoleHolders.Tests.ps1).
        & $script:Write $dir '04-role-privilege' @(@(@('Global Administrator', $true), @('Exchange Administrator', $false), @('Reports Reader', $false), @('User Administrator', $true)) | ForEach-Object { [ordered]@{ Id = $script:Roles[$_[0]]; DisplayName = $_[0]; IsBuiltIn = $true; IsPrivileged = $_[1] } })
        if ($null -ne $Summary) { & $script:Write $dir '06-users-summary' $Summary }
        $dir
    }
    $script:Facts = {
        param([string] $Dir, [hashtable] $Thresholds = @{}, [string[]] $Licenses = @(), [string[]] $BreakGlass = @(), [string] $LicensesSource)
        InModuleScope TenantKeep.Posture -Parameters @{ D = $Dir; T = $Thresholds; L = $Licenses; B = $BreakGlass; S = $LicensesSource } {
            Clear-PostureEvidenceCache -Confirm:$false
            $p = Import-PostureProfile; $p['licenses'] = @($L); if ($B.Count) { $p['breakGlass'] = @($B) }
            if ($S) { $p['licensesSource'] = $S }
            Get-PostureIdentityFact -Evidence $D -OrgProfile $p -Thresholds $T
        }
    }
    # A tenant that holds every licence: most folders here have no subscription list, and the checks are judged on
    # their facts.
    . (Join-Path $PSScriptRoot 'Fixtures' 'LicensedProfile.ps1')
    $script:Licensed = Write-TestLicensedProfile -Folder (Join-Path $script:Root 'licensed')
    $script:Judge = {
        param([string] $Dir, [string] $Domain)
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $run = Invoke-PostureChecks -Evidence $Dir -Domain $Domain -ProfilePath $script:Licensed -OutputPath (Join-Path $Dir 'out') -PassThru
        $by = @{}; foreach ($x in $run.results) { $by[[string]$x.id] = $x }
        $by
    }
    # Two Global Administrators who sign in, one eligible Exchange Administrator, a Reports Reader (not a privileged role).
    $script:Recent = @(
        @{ who = 'gina'; role = 'Global Administrator' }, @{ who = 'gus'; role = 'Global Administrator' }
        @{ who = 'eve'; role = 'Exchange Administrator'; held = 'Eligible' }, @{ who = 'rita'; role = 'Reports Reader'; last = 400; other = 400 }
    )

    # A Conditional Access snapshot: the sample, with its policies as given, and the role assignments beside it.
    $script:Sample = Join-Path $PSScriptRoot '..' 'samples' 'ca-snapshot'
    $script:SyncRole = 'd29b2b05-8046-44ba-8758-1e26182fcf32'
    $script:Snapshot = {
        param([string] $Name, [scriptblock] $EditPolicies = {}, [object] $Assignments = @(), [object] $Eligible = @(), [object] $Summary = @{ source = 'pim' })
        $dir = Join-Path $script:Root $Name
        New-Item -ItemType Directory -Path $dir | Out-Null
        Copy-Item -Path (Join-Path $script:Sample '*.json') -Destination $dir
        $policies = @(Get-Content -Raw -LiteralPath (Join-Path $dir 'policies.json') | ConvertFrom-Json -AsHashtable -Depth 30)
        $by = @{}; foreach ($p in $policies) { $by[$p.id] = $p }
        & $EditPolicies $by
        & $script:Write $dir 'policies' @($by.Values | Sort-Object { $_.id })
        if ($null -ne $Assignments) { & $script:Write $dir '04-role-assignments-active' @($Assignments) }
        if ($null -ne $Eligible) { & $script:Write $dir '04-role-assignments-pim-eligible' @($Eligible) }
        if ($null -ne $Summary) { & $script:Write $dir '04-role-assignments-summary' $Summary }
        $dir
    }
    $script:SyncAssignment = {
        param([string] $Id = 'sync-1', [string] $Type = 'user', [string] $RoleId = $script:SyncRole)
        [ordered]@{ Role = 'Directory Synchronization Accounts'; RoleDefinitionId = $RoleId; AssignmentType = 'Assigned'; MemberType = 'Direct'; DirectoryScopeId = '/'; PrincipalType = $Type; PrincipalName = "Sync_$Id"; PrincipalUpn = "Sync_$Id@contoso.example"; PrincipalId = $Id }
    }
    $script:Ca = {
        param([string] $Dir)
        InModuleScope TenantKeep.Posture -Parameters @{ D = $Dir } { Clear-PostureEvidenceCache -Confirm:$false; Get-PostureCaFact -Evidence $D -OrgProfile (Import-PostureProfile) -Thresholds @{} }
    }
    # A fallback policy that names every object the sample's enabled policies exclude.
    $script:Fallback = {
        param($by, [string] $State = 'enabled')
        $p = Get-Content -Raw -LiteralPath (Join-Path $script:Sample 'policies.json') | ConvertFrom-Json -AsHashtable -Depth 30 | Select-Object -First 1
        $p.id = 'p-900'; $p.displayName = 'CA-900-Exclusions-Require phishing-resistant MFA'; $p.state = $State
        $p.conditions.users = @{ includeUsers = @('11111111-1111-1111-1111-111111111111', '11111111-1111-1111-1111-111111111112'); excludeUsers = @(); includeGroups = @('22222222-2222-2222-2222-222222222201', '22222222-2222-2222-2222-222222222202', '22222222-2222-2222-2222-222222222203', '22222222-2222-2222-2222-222222222299'); excludeGroups = @(); includeRoles = @(); excludeRoles = @() }
        $p.conditions.locations = @{ includeLocations = @('AllTrusted', '55555555-5555-5555-5555-555555555599'); excludeLocations = @() }
        $by['p-900'] = $p
    }
}

AfterAll {
    Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null }
}

Describe 'Privileged role holders who no longer sign in (ID-059)' {
    It 'passes when every holder of a privileged role signed in within the window, a role that is not privileged left aside' {
        $dir = & $script:Tenant 'stale-pass' $script:Recent
        $f = & $script:Facts $dir
        $f.facts.privilegedHoldersStale | Should -Be 0
        $f.notEvaluated.Contains('ID-059') | Should -BeFalse
        (& $script:Judge $dir 'identity')['ID-059'].status | Should -Be 'pass'
    }

    It 'fails a holder whose last sign-in, interactive or not, is older than the window, an eligible one and one through a group included' {
        $people = @($script:Recent) + @(
            @{ who = 'old'; role = 'Exchange Administrator'; held = 'Eligible'; last = 200; other = 120 }
            @{ who = 'tom'; role = 'Global Administrator'; held = 'Group'; group = 'Tier0'; last = 95; other = -1 }
        )
        $dir = & $script:Tenant 'stale-fail' $people
        $f = & $script:Facts $dir
        $f.facts.privilegedHoldersStale | Should -Be 2
        @($f.affected.privilegedHoldersStale | ForEach-Object { $_.name }) | Should -Be @('old', 'tom')
        $f.affected.privilegedHoldersStale[0].detail | Should -Match '^old@contoso\.example, Exchange Administrator; last sign-in \d{4}-\d{2}-\d{2}, more than 90 days ago$'
        (& $script:Judge $dir 'identity')['ID-059'].status | Should -Be 'fail'
    }

    It 'counts a recent non-interactive sign-in as in use, and an account that never signed in only once it is older than the window' {
        $people = @($script:Recent) + @(
            @{ who = 'app'; role = 'Global Administrator'; last = 300; other = 2 }
            @{ who = 'new'; role = 'Global Administrator'; last = -1; other = -1; created = 10 }
            @{ who = 'never'; role = 'User Administrator'; last = -1; other = -1; created = 400 }
        )
        $f = & $script:Facts (& $script:Tenant 'stale-never' $people)
        $f.facts.privilegedHoldersStale | Should -Be 1
        $f.affected.privilegedHoldersStale[0].name | Should -Be 'never'
        $f.affected.privilegedHoldersStale[0].detail | Should -Match 'never signed in, and the account was created \d{4}-\d{2}-\d{2}'
    }

    It 'does not take an attempt that failed for use, where the list holds the last sign-in that succeeded' {
        $people = @($script:Recent | ForEach-Object { $x = $_.Clone(); $x.success = 1; $x }) + @(
            # Somebody tries these accounts every day; nobody has got in.
            @{ who = 'guessed'; role = 'Global Administrator'; last = 1; other = 1; success = 200 }
            @{ who = 'batch'; role = 'Global Administrator'; last = 200; other = 2; success = 190 }
            @{ who = 'noone'; role = 'Global Administrator'; last = 1; other = -1; success = -1 }
            @{ who = 'yearone'; role = 'Global Administrator'; last = 1; other = -1; success = '0001-01-01T00:00:00Z' }
            @{ who = 'newcomer'; role = 'Global Administrator'; last = 1; other = -1; success = -1; created = 10 }
            # In use: the last success counts, of either kind.
            @{ who = 'used'; role = 'Global Administrator'; last = 300; other = 300; success = 5 }
        )
        $dir = & $script:Tenant 'stale-attempt' $people
        $f = & $script:Facts $dir
        $f.notEvaluated.Contains('ID-059') | Should -BeFalse
        @($f.affected.privilegedHoldersStale | ForEach-Object { $_.name }) | Should -Be @('batch', 'guessed', 'noone', 'yearone')
        $detail = @{}; foreach ($a in $f.affected.privilegedHoldersStale) { $detail[$a.name] = $a.detail }
        $detail['guessed'] | Should -Match 'last successful sign-in \d{4}-\d{2}-\d{2}, more than 90 days ago; an attempt since did not succeed$'
        $detail['noone'] | Should -Match 'no successful sign-in on record, and the account was created \d{4}-\d{2}-\d{2}$'
        $detail['yearone'] | Should -Not -Match '0001'
        (& $script:Judge $dir 'identity')['ID-059'].status | Should -Be 'fail'
    }

    It 'has no answer on a recent attempt where the list does not hold the last success, or holds none for anyone' {
        $before = @($script:Recent | ForEach-Object { $x = $_.Clone(); $x.success = 'absent'; $x })
        (& $script:Facts (& $script:Tenant 'stale-old-list' $before)).notEvaluated['ID-059'] | Should -Match '3 holder\(s\) .*: eve@contoso\.example, gina@contoso\.example, gus@contoso\.example. Collect Entra again with this version \(Resume-PostureRun -Path \{run\} -Collector Entra\), which keeps the last sign-in that succeeded\.$'
        $f = & $script:Facts (& $script:Tenant 'stale-old-list-fail' ($before + @(@{ who = 'old'; role = 'Global Administrator'; last = 200; other = 200; success = 'absent' })))
        @($f.affected.privilegedHoldersStale | ForEach-Object { $_.name }) | Should -Be @('old') -Because 'no attempt is no success'
        $f.notEvaluated.Contains('ID-059') | Should -BeFalse
        $f.notes['ID-059'] | Should -Match '^Judged on the holders whose last sign-in is known; 3 holder\(s\) .* Collect Entra again with this version \(Resume-PostureRun -Path \{run\} -Collector Entra\), which keeps the last sign-in that succeeded\.$'
        $none = @($script:Recent | ForEach-Object { $x = $_.Clone(); $x.success = -1; $x })
        $f = & $script:Facts (& $script:Tenant 'stale-no-success' $none)
        $f.notEvaluated['ID-059'] | Should -Match 'no successful sign-in is on record for any administrator' -Because 'a column that is empty for everyone does not say that nobody signed in'
        $undated = @($script:Recent | ForEach-Object { $x = $_.Clone(); $x.success = 1; $x }) + @(@{ who = 'ghost'; role = 'Global Administrator'; last = 1; other = -1; success = -1; created = 'absent' })
        (& $script:Facts (& $script:Tenant 'stale-undated' $undated)).notEvaluated['ID-059'] | Should -Match 'ghost@contoso\.example.*Collect Entra again \(Resume' -Because 'the list holds the last success, so this version is not what is missing'
    }

    It 'leaves out the break-glass accounts, as Maester does, and holds the window the threshold sets' {
        $people = @($script:Recent) + @(@{ who = 'breakglass01'; role = 'Global Administrator'; last = 150; other = 150 }, @{ who = 'idle'; role = 'Global Administrator'; last = 45; other = 45 })
        $dir = & $script:Tenant 'stale-window' $people
        (& $script:Facts $dir).facts.privilegedHoldersStale | Should -Be 0 -Because 'the break-glass account is left out and 45 days is within 90'
        (& $script:Facts $dir @{} @() @('idle@contoso.example')).facts.privilegedHoldersStale | Should -Be 1 -Because 'with the profile naming the break-glass accounts, the name alone is not enough'
        (& $script:Facts $dir @{ staleAdminDays = 30 }).facts.privilegedHoldersStale | Should -Be 1
        (& $script:Facts $dir @{ staleAdminDays = 'month' }).notEvaluated['ID-059'] | Should -Match '^The threshold staleAdminDays is set to ''month'''
    }

    It 'has no answer when sign-in activity was not read, or the summary that says so is missing' {
        $f = & $script:Facts (& $script:Tenant 'stale-nosignin' $script:Recent -Summary @{ SignInActivityAvailable = $false })
        $f.notEvaluated['ID-059'] | Should -Match '^Sign-in activity was not collected'
        $f.facts.privilegedHoldersStale | Should -BeNullOrEmpty
        (& $script:Facts (& $script:Tenant 'stale-nosummary' $script:Recent -Summary $null)).notEvaluated['ID-059'] | Should -Match '06-users-summary.json was not collected'
        (& $script:Judge (& $script:Tenant 'stale-nosummary-judged' $script:Recent -Summary $null) 'identity')['ID-059'].status | Should -Be 'notEvaluated'
    }

    It 'has no answer when a holder''s sign-in is not known, and still fails on one that is stale' {
        # No user row, the interactive sign-in not there, or old with the non-interactive one not there.
        foreach ($case in @(
                @{ name = 'stale-norow'; people = @(@{ who = 'ghost'; role = 'Global Administrator' }); norow = @('ghost') }
                @{ name = 'stale-noint'; people = @(@{ who = 'ghost'; role = 'Global Administrator'; last = 'absent' }); norow = @() }
                @{ name = 'stale-nononint'; people = @(@{ who = 'ghost'; role = 'Global Administrator'; last = 200; other = 'absent' }); norow = @() }
                @{ name = 'stale-nocreated'; people = @(@{ who = 'ghost'; role = 'Global Administrator'; last = -1; other = -1; created = 'absent' }); norow = @() }
            )) {
            $f = & $script:Facts (& $script:Tenant $case.name (@($script:Recent) + $case.people) -NoUserRow $case.norow)
            $f.notEvaluated['ID-059'] | Should -Match '^No holder of a privileged role inactive beyond 90 days among those whose last sign-in is known, but 1 holder\(s\) .*: ghost@contoso\.example' -Because $case.name
        }
        $people = @($script:Recent) + @(@{ who = 'ghost'; role = 'Global Administrator'; last = 'absent' }, @{ who = 'old'; role = 'Global Administrator'; last = 200; other = 200 })
        $f = & $script:Facts (& $script:Tenant 'stale-part' $people)
        $f.notEvaluated.Contains('ID-059') | Should -BeFalse
        $f.facts.privilegedHoldersStale | Should -Be 1
        $f.notes['ID-059'] | Should -Match '^Judged on the holders whose last sign-in is known; 1 holder\(s\)'
    }

    It 'has no answer when a group that holds a privileged role was not opened, unless a stale holder was found' {
        $people = @($script:Recent) + @(@{ who = 'tom'; role = 'Global Administrator'; held = 'Group'; group = 'Tier0' })
        $f = & $script:Facts (& $script:Tenant 'stale-unread' $people -GroupsNotRead 'Tier0')
        $f.notEvaluated['ID-059'] | Should -Match 'the members of 1 group\(s\) that hold a role were not read \(Tier0\)'
        $people += @{ who = 'old'; role = 'Global Administrator'; last = 200; other = 200 }
        $f = & $script:Facts (& $script:Tenant 'stale-unread-fail' $people -GroupsNotRead 'Tier0')
        $f.facts.privilegedHoldersStale | Should -Be 1
        $f.notes['ID-059'] | Should -Match 'Tier0'
    }
}

Describe 'Security defaults in a tenant without Entra ID P1 (ID-060, MT.1021)' {
    BeforeAll {
        $script:Defaults = {
            param([string] $Name, [object] $Defaults, [object] $Skus = $null)
            $dir = Join-Path $script:Root $Name
            New-Item -ItemType Directory -Path $dir | Out-Null
            if ($null -ne $Defaults) { & $script:Write $dir '02-security-defaults' $Defaults }
            if ($null -ne $Skus) { & $script:Write $dir '01-subscribed-skus' @($Skus) }
            $dir
        }
        $script:Standard = @{ skuPartNumber = 'O365_BUSINESS_PREMIUM'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'EXCHANGE_S_STANDARD'; provisioningStatus = 'Success' }) }
        $script:Premium = @{ skuPartNumber = 'SPB'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM'; provisioningStatus = 'Success' }) }
    }

    It 'passes security defaults that are on, and fails them off, in a tenant whose subscriptions hold no Entra ID P1' {
        $on = & $script:Defaults 'sd-on' @{ id = '00000000-0000-0000-0000-000000000000'; isEnabled = $true } $script:Standard
        (& $script:Facts $on).facts.securityDefaultsEnabled | Should -BeTrue
        (& $script:Judge $on 'identity')['ID-060'].status | Should -Be 'pass'
        $off = & $script:Defaults 'sd-off' @{ id = '00000000-0000-0000-0000-000000000000'; isEnabled = $false } $script:Standard
        (& $script:Facts $off).facts.securityDefaultsEnabled | Should -BeFalse
        (& $script:Judge $off 'identity')['ID-060'].status | Should -Be 'fail'
        (& $script:Facts (& $script:Defaults 'sd-off-lic' @{ isEnabled = $false })  @{} @('MDO1')).notApplicable.Contains('ID-060') | Should -BeFalse -Because 'the profile lists licences, and Entra ID P1 is not among them'
    }

    It 'is not applicable where the tenant holds Entra ID P1, as Maester skips it there: the subscriptions say, or the profile when they were not read' {
        $dir = & $script:Defaults 'sd-p1' @{ isEnabled = $false } $script:Premium
        (& $script:Facts $dir).notApplicable['ID-060'] | Should -Match 'Entra ID P1'
        (& $script:Judge $dir 'identity')['ID-060'].status | Should -Be 'notApplicable'
        (& $script:Facts (& $script:Defaults 'sd-p1-profile' @{ isEnabled = $false }) @{} @('BusinessPremium')).notApplicable['ID-060'] | Should -Match 'Entra ID P1'
        # A token alone in the profile, with no subscriptions read: every token whose every licence brings P1 counts.
        foreach ($token in 'BusinessPremium', 'EntraSuite', 'Governance', 'P2') {
            $dir = & $script:Defaults "sd-bundle-$token" @{ isEnabled = $false }
            (& $script:Facts $dir @{} @($token)).notApplicable['ID-060'] | Should -Match 'Entra ID P1' -Because "$token brings Entra ID P1"
        }
        $dir = & $script:Defaults 'sd-bundle-judged' @{ isEnabled = $false }
        Set-Content -LiteralPath (Join-Path $dir 'profile.json') -Value '{ "licenses": ["BusinessPremium"] }'
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $run = Invoke-PostureChecks -Evidence $dir -ProfilePath (Join-Path $dir 'profile.json') -Domain identity -OutputPath (Join-Path $dir 'out') -PassThru
        @($run.results | Where-Object { $_.id -eq 'ID-060' })[0].status | Should -Be 'notApplicable'
        # Several subscriptions: the one that brings P1 is found wherever it stands in the list.
        foreach ($order in @(, @($script:Standard, $script:Premium)), @(, @($script:Premium, $script:Standard))) {
            (& $script:Facts (& $script:Defaults "sd-several-$($order[0][0].skuPartNumber)" @{ isEnabled = $false } $order[0])).notApplicable['ID-060'] | Should -Match 'Entra ID P1' -Because 'one of two subscriptions brings it'
        }
        $f = & $script:Facts (& $script:Defaults 'sd-p1-stale-profile' @{ isEnabled = $false } $script:Standard) @{} @('P1')
        $f.notApplicable.Contains('ID-060') | Should -BeFalse -Because 'the subscriptions this run read hold no Entra ID P1, whatever an older profile says'
        $f.facts.securityDefaultsEnabled | Should -BeFalse
    }

    It 'takes M365A5 or M365G5 alone for no answer on P1, and gates no Conditional Access check out on them' {
        # bundles.json lists no part number of Microsoft 365 A5 or G5, so the report does not know what either brings:
        # not known, never "brings nothing".
        foreach ($token in 'M365A5', 'M365G5') {
            $dir = & $script:Defaults "sd-unresolved-$token" @{ isEnabled = $false }
            $f = & $script:Facts $dir @{} @($token)
            $f.notApplicable.Contains('ID-060') | Should -BeFalse
            $f.notEvaluated['ID-060'] | Should -Match "^Whether the tenant has Entra ID P1 is not known: .*the profile lists $token, a suite whose features this report does not list" -Because "$token may bring P1"
            Set-Content -LiteralPath (Join-Path $dir 'profile.json') -Value "{ ""licenses"": [""$token""] }"
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
            $run = Invoke-PostureChecks -Evidence $dir -ProfilePath (Join-Path $dir 'profile.json') -Domain identity -OutputPath (Join-Path $dir 'out') -PassThru
            @($run.results | Where-Object { $_.id -eq 'ID-060' })[0].status | Should -Not -Be 'fail'
            $ca = Join-Path $script:Root "ca-unresolved-$token"
            New-Item -ItemType Directory -Path $ca -Force | Out-Null
            Copy-Item -Path (Join-Path $PSScriptRoot '..' 'samples' 'ca-snapshot' '*') -Destination $ca -Recurse
            Remove-Item -LiteralPath (Join-Path $ca '01-subscribed-skus.json')
            Set-Content -LiteralPath (Join-Path $ca 'profile.json') -Value "{ ""licenses"": [""$token""] }"
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
            $p1 = @(InModuleScope TenantKeep.Posture { (Import-PostureCheckCatalog).checks | Where-Object { [string]$_['domain'] -eq 'ca' -and @($_['license']) -contains 'P1' } | ForEach-Object { [string]$_['id'] } })
            $gated = @((Invoke-PostureChecks -Evidence $ca -ProfilePath (Join-Path $ca 'profile.json') -Domain ca -OutputPath (Join-Path $ca 'out') -PassThru).results | Where-Object { $_.id -in $p1 -and $_.status -eq 'notApplicable' -and [string]$_.reason -like 'Requires *' } | ForEach-Object { $_.id })
            $gated | Should -BeNullOrEmpty -Because "what $token brings is not known, so no check is gated out on it"
        }
    }

    It 'sends the admin to collect again beside M365A5 only when the subscriptions were not read whole' {
        # Read whole and empty: collecting again reads the same list, so only the profile can say. Not collected:
        # collecting again is the remedy too. The resume command names the run's folder, so its ending is a pattern.
        $lead = [regex]::Escape('Whether the tenant has Entra ID P1 is not known: ')
        $says = [regex]::Escape(', and the profile lists M365A5, a suite whose features this report does not list, without P1 beside it. Without P1 security defaults are needed; with it Conditional Access takes their place. ')
        foreach ($case in @(
                @{ Name = 'empty'; Skus = @(); Sku = [regex]::Escape('01-subscribed-skus.json was read and lists no subscription'); Then = [regex]::Escape('List P1 in the profile if the tenant has it (New-PostureProfile -Licenses).') }
                @{ Name = 'missing'; Skus = $null; Sku = [regex]::Escape('01-subscribed-skus.json was not collected or was read in part'); Then = 'Collect Entra again \(Resume-PostureRun [^)]*-Collector Entra\), or list P1 in the profile if the tenant has it\.' }
                # Read in part (the journal says the step failed after writing it): collecting again can read the
                # rest, as when it was not collected. Last, as the mock holds to the end of the test.
                @{ Name = 'partial'; Skus = @($script:Standard); Partial = $true; Sku = [regex]::Escape('01-subscribed-skus.json was not collected or was read in part'); Then = 'Collect Entra again \(Resume-PostureRun [^)]*-Collector Entra\), or list P1 in the profile if the tenant has it\.' })) {
            if ($case.Contains('Partial')) { Mock -ModuleName TenantKeep.Posture Get-PosturePartialEvidence { @([ordered]@{ name = '01-subscribed-skus'; collector = 'Entra'; step = 'Subscribed SKUs'; why = 'The read stopped after the first page.' }) } }
            $dir = & $script:Defaults "sd-unresolved-ending-$($case.Name)" @{ isEnabled = $false } $case.Skus
            Set-Content -LiteralPath (Join-Path $dir 'profile.json') -Value '{ "licenses": ["M365A5"] }'
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
            $run = Invoke-PostureChecks -Evidence $dir -ProfilePath (Join-Path $dir 'profile.json') -Domain identity -OutputPath (Join-Path $dir 'out') -PassThru
            $r = @($run.results | Where-Object { $_.id -eq 'ID-060' })[0]
            $r.status | Should -Be 'notEvaluated'
            $r.reason | Should -MatchExactly ('^' + $lead + $case.Sku + $says + $case.Then + '$') -Because "the subscriptions were $($case.Name)"
        }
    }

    It 'takes E3 or E5 alone in a profile written by hand for no answer, since each also names an Office 365 suite without Entra ID P1' {
        foreach ($token in 'E3', 'E5') {
            # Security defaults off, and the subscriptions not collected or listing none (read in part: below).
            $missing = & $script:Defaults "sd-suite-$token" @{ isEnabled = $false }
            $empty = & $script:Defaults "sd-suite-empty-$token" @{ isEnabled = $false } @()
            foreach ($dir in $missing, $empty) {
                $f = & $script:Facts $dir @{} @($token)
                $f.notApplicable.Contains('ID-060') | Should -BeFalse -Because "$token may be Office 365 $token, which has no Entra ID P1"
                $f.notEvaluated['ID-060'] | Should -Match "^Whether the tenant has Entra ID P1 is not known: the profile lists $token, .*Office 365 suite, which does not"
            }
            # With P1 listed beside it the profile does say.
            (& $script:Facts $missing @{} @($token, 'P1')).notApplicable['ID-060'] | Should -Match 'Entra ID P1'
            # A profile labelled as detected is no proof the list is what detection found: New-PostureProfile
            # -Evidence keeps licences given with -Licenses under that label, and profile.json is edited by hand.
            foreach ($source in 'evidence:/runs/20261101-0900', 'graph:2026-11-01') {
                $f = & $script:Facts $missing @{} @($token) -LicensesSource $source
                $f.notApplicable.Contains('ID-060') | Should -BeFalse
                $f.notEvaluated['ID-060'] | Should -Match "^Whether the tenant has Entra ID P1 is not known: the profile lists $token, " -Because "licensesSource $source does not say $token was detected"
            }
        }
        $dir = & $script:Defaults 'sd-suite-judged' @{ isEnabled = $false }
        Set-Content -LiteralPath (Join-Path $dir 'profile.json') -Value '{ "licenses": ["E5"] }'
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $run = Invoke-PostureChecks -Evidence $dir -ProfilePath (Join-Path $dir 'profile.json') -Domain identity -OutputPath (Join-Path $dir 'out') -PassThru
        @($run.results | Where-Object { $_.id -eq 'ID-060' })[0].status | Should -Be 'notEvaluated'
        # The second review's case: a Microsoft 365 E5 tenant whose profile was made with -Evidence and -Licenses E5,
        # so it reads licences E5 under an evidence: label. Security defaults off and the subscriptions not read (or
        # listing none) is no answer, never a fail of a tenant that has P1.
        foreach ($skus in @($null, @())) {
            $dir = & $script:Defaults "sd-suite-labelled-$(if ($null -eq $skus) { 'missing' } else { 'empty' })" @{ isEnabled = $false } $skus
            Set-Content -LiteralPath (Join-Path $dir 'profile.json') -Value '{ "licenses": ["E5"], "licensesSource": "evidence:/runs/20261101-0900" }'
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
            $run = Invoke-PostureChecks -Evidence $dir -ProfilePath (Join-Path $dir 'profile.json') -Domain identity -OutputPath (Join-Path $dir 'out') -PassThru
            $r = @($run.results | Where-Object { $_.id -eq 'ID-060' })[0]
            $r.status | Should -Be 'notEvaluated'
            if ($null -ne $skus) { $r.reason | Should -Match '^Whether the tenant has Entra ID P1 is not known: the profile lists E5, ' }
        }
        # The subscriptions read in part: what they hold is not the whole answer, so the profile is read as above.
        Mock -ModuleName TenantKeep.Posture Get-PosturePartialEvidence { @([ordered]@{ name = '01-subscribed-skus'; collector = 'Entra'; step = 'Subscribed SKUs'; why = 'The read stopped after the first page.' }) }
        $partial = & $script:Defaults 'sd-suite-partial' @{ isEnabled = $false } $script:Standard
        (& $script:Facts $partial @{} @('E5')).notEvaluated['ID-060'] | Should -Match '^Whether the tenant has Entra ID P1 is not known: the profile lists E5, '
    }

    It 'has no answer when the subscription that would bring Entra ID P1 does not say its state, whatever the profile lists' {
        $silent = $script:Premium.Clone(); $silent.Remove('capabilityStatus')
        $f = & $script:Facts (& $script:Defaults 'sd-unstated' @{ isEnabled = $false } @($script:Standard, $silent)) @{} @('P1')
        $f.notApplicable.Contains('ID-060') | Should -BeFalse -Because 'a suspended subscription does not count, and this one does not say whether it is'
        $f.notEvaluated['ID-060'] | Should -Match '01-subscribed-skus\.json does not say the state \(capabilityStatus\) of SPB, '
        $empty = $script:Premium.Clone(); $empty.capabilityStatus = ''
        (& $script:Facts (& $script:Defaults 'sd-unstated-empty' @{ isEnabled = $false } @($empty))).notEvaluated['ID-060'] | Should -Match 'SPB'
        # Entra ID P1 held by a subscription that says its state, or brought by none of them: known either way.
        $other = $script:Standard.Clone(); $other.Remove('capabilityStatus')
        (& $script:Facts (& $script:Defaults 'sd-unstated-other' @{ isEnabled = $false } @($script:Premium, $silent, $other))).notApplicable['ID-060'] | Should -Match 'Entra ID P1'
        $f = & $script:Facts (& $script:Defaults 'sd-unstated-none' @{ isEnabled = $false } @($other))
        $f.notApplicable.Contains('ID-060') -or $f.notEvaluated.Contains('ID-060') | Should -BeFalse -Because 'on or suspended, it brings no Entra ID P1'
    }

    It 'has no answer when the subscriptions carry Entra ID P1 only under a suffixed plan name, unless the profile settles it' {
        # A government cloud names the plan AAD_PREMIUM_GOV: the subscriptions cannot show P1 either way
        # (Get-PostureSubscriptionLicence puts it in cannotShow), so a tenant that may well have P1 is not failed.
        $gov = @{ skuPartNumber = 'SPB_GOV'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM_GOV'; provisioningStatus = 'Success' }) }
        $dir = & $script:Defaults 'sd-gov' @{ isEnabled = $false } @($script:Standard, $gov)
        $f = & $script:Facts $dir
        $f.notApplicable.Contains('ID-060') | Should -BeFalse
        $f.notEvaluated['ID-060'] | Should -Match '^Whether the tenant has Entra ID P1 is not known: 01-subscribed-skus\.json carries AAD_PREMIUM_GOV, a plan of Entra ID P1 or P2 under a name this report does not list'
        $f.notEvaluated['ID-060'] | Should -Match 'New-PostureProfile -Licenses' -Because 'collecting again reads the same plan name, so only the profile can say'
        $f.notEvaluated['ID-060'] | Should -Not -Match 'Collect Entra again'
        (& $script:Judge $dir 'identity')['ID-060'].status | Should -Not -Be 'fail'
        # A profile can only confirm P1: one that lists it makes the check not applicable. One that lists licences
        # without it is no answer, since a profile made from these subscriptions leaves P1 out for the same reason;
        # E3 or E5 alone is still no answer.
        (& $script:Facts $dir @{} @('P1')).notApplicable['ID-060'] | Should -Match 'Entra ID P1'
        $f = & $script:Facts $dir @{} @('MDO1')
        $f.notApplicable.Contains('ID-060') | Should -BeFalse
        $f.notEvaluated['ID-060'] | Should -Match 'AAD_PREMIUM_GOV.*the profile does not list it.*List P1 in the profile'
        (& $script:Facts $dir @{} @('E5')).notEvaluated['ID-060'] | Should -Match '^Whether the tenant has Entra ID P1 is not known: the profile lists E5, '
        # The documented flow: a profile made with New-PostureProfile -Evidence from the same folder, which lists
        # Intune and not P1 because it reads the same plan names.
        $detected = & $script:Defaults 'sd-gov-detected' @{ isEnabled = $false } @(@{ skuPartNumber = 'SPB_GOV'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM_GOV'; provisioningStatus = 'Success' }, @{ servicePlanName = 'INTUNE_A'; provisioningStatus = 'Success' }) })
        $profilePath = Join-Path $detected 'profile.json'
        New-PostureProfile -Path $profilePath -Evidence $detected -NonInteractive | Out-Null
        @((Get-Content -Raw -LiteralPath $profilePath | ConvertFrom-Json).licenses) | Should -Not -Contain 'P1'
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $run = Invoke-PostureChecks -Evidence $detected -ProfilePath $profilePath -Domain identity -OutputPath (Join-Path $detected 'out') -PassThru
        @($run.results | Where-Object { $_.id -eq 'ID-060' })[0].status | Should -Be 'notEvaluated'
        # Beside a subscription that does not say its state, the suffixed plan is still seen.
        $silent = $script:Standard.Clone(); $silent.Remove('capabilityStatus')
        $f = & $script:Facts (& $script:Defaults 'sd-gov-silent' @{ isEnabled = $false } @($gov, $silent))
        $f.notApplicable.Contains('ID-060') | Should -BeFalse
        $f.notEvaluated['ID-060'] | Should -Match 'AAD_PREMIUM_GOV'
        # A suffixed plan on a subscription that does not say its state is seen too: it could be enabled.
        $govSilent = $gov.Clone(); $govSilent.Remove('capabilityStatus')
        (& $script:Facts (& $script:Defaults 'sd-gov-own-silent' @{ isEnabled = $false } @($script:Standard, $govSilent))).notEvaluated['ID-060'] | Should -Match 'AAD_PREMIUM_GOV'
        # On a suspended subscription it brings nothing.
        $govSuspended = $gov.Clone(); $govSuspended.capabilityStatus = 'Suspended'
        $f = & $script:Facts (& $script:Defaults 'sd-gov-suspended' @{ isEnabled = $false } @($script:Standard, $govSuspended))
        $f.notApplicable.Contains('ID-060') -or $f.notEvaluated.Contains('ID-060') | Should -BeFalse
        # The unsuffixed plan beside it is P1 held, as before.
        (& $script:Facts (& $script:Defaults 'sd-gov-and-p1' @{ isEnabled = $false } @($gov, $script:Premium))).notApplicable['ID-060'] | Should -Match 'Entra ID P1'
    }

    # The licence gate reads a token the profile cannot show (cannotShow in Get-PostureHeldLicence: what a hand-written
    # M365A5 or M365G5 could bring, or what a detected profile records in licensesUnknown) as neither held nor
    # missing, and the AI brief says the profile cannot say whether it holds it. Beside subscriptions that cannot show
    # P1 either, ID-060 says the same, never that the profile does not list it. The answer stays no answer.
    It 'says the profile cannot say whether the tenant has Entra ID P1 when <Case>, beside subscriptions that cannot show it' -ForEach @(
        @{ Case = 'a hand-written profile lists M365A5'; Json = '{ "licenses": ["M365A5"] }'; Why = 'it lists M365A5, a suite whose features this report does not list' }
        @{ Case = 'a hand-written profile lists M365G5'; Json = '{ "licenses": ["M365G5"] }'; Why = 'it lists M365G5, a suite whose features this report does not list' }
        @{ Case = 'a detected profile records P1 as not known'; Json = '{ "licenses": ["MDO1"], "licensesUnknown": { "P1": ["AAD_PREMIUM_GOV"] } }'; Why = 'it records P1 as one the subscriptions it was made from could not show' }
    ) {
        $gov = @{ skuPartNumber = 'SPB_GOV'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM_GOV'; provisioningStatus = 'Success' }) }
        $dir = & $script:Defaults "sd-gov-cannot-$($Case -replace '\W', '-')" @{ isEnabled = $false } @($script:Standard, $gov)
        Set-Content -LiteralPath (Join-Path $dir 'profile.json') -Value $Json
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $run = Invoke-PostureChecks -Evidence $dir -ProfilePath (Join-Path $dir 'profile.json') -Domain identity -OutputPath (Join-Path $dir 'out') -PassThru
        $r = @($run.results | Where-Object { $_.id -eq 'ID-060' })[0]
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -BeExactly "Whether the tenant has Entra ID P1 is not known: 01-subscribed-skus.json carries AAD_PREMIUM_GOV, a plan of Entra ID P1 or P2 under a name this report does not list (as a government cloud does), so it cannot show whether the tenant has P1, and the profile cannot say whether the tenant holds it: $Why. Without P1 security defaults are needed; with it Conditional Access takes their place. List P1 in the profile if the tenant has it (New-PostureProfile -Licenses)."
        $r.reason | Should -Not -Match 'the profile does not list it'
    }

    # A detected profile records in licensesUnknown what the subscriptions it was made from could not show. Any token
    # there that brings Entra ID P1 (P1, P2, BusinessPremium, a suite name such as M365E5 through what it brings) leaves
    # P1 not known, as the licence gate and the AI brief read it, and the reason names the tokens recorded, never P1 for
    # a token that is not P1. Read whole and empty, collecting again reads the same list, so only the profile is named;
    # not collected, collecting again is the remedy too, as for any other reason ID-060 has no answer.
    It 'has no answer when a detected profile records <Token> as not known, beside subscriptions that show no Entra ID P1' -ForEach @(
        @{ Token = 'BusinessPremium' }
        @{ Token = 'P2' }
        @{ Token = 'P1' }
        @{ Token = 'M365E5' }
    ) {
        $json = '{ "licenses": ["MDO1"], "licensesUnknown": { "' + $Token + '": ["UNLISTED_PART"] } }'
        # The resume command names the run's folder, filled in when the run is judged, so the tail is a pattern.
        foreach ($case in @(
                @{ Name = 'empty'; Skus = @(); Says = '01-subscribed-skus.json was read and lists no subscription'; Then = [regex]::Escape('List P1 in the profile if the tenant has it (New-PostureProfile -Licenses).') }
                @{ Name = 'missing'; Skus = $null; Says = '01-subscribed-skus.json was not collected or was read in part'; Then = 'Collect Entra again \(Resume-PostureRun [^)]*-Collector Entra\), or list P1 in the profile if the tenant has it\.' })) {
            $dir = & $script:Defaults "sd-unknown-$Token-$($case.Name)" @{ isEnabled = $false } $case.Skus
            Set-Content -LiteralPath (Join-Path $dir 'profile.json') -Value $json
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
            $run = Invoke-PostureChecks -Evidence $dir -ProfilePath (Join-Path $dir 'profile.json') -Domain identity -OutputPath (Join-Path $dir 'out') -PassThru
            $r = @($run.results | Where-Object { $_.id -eq 'ID-060' })[0]
            $r.status | Should -Be 'notEvaluated' -Because "$Token brings Entra ID P1 and the profile could not show it ($($case.Name) subscriptions)"
            $r.reason | Should -MatchExactly ('^' + [regex]::Escape("Whether the tenant has Entra ID P1 is not known: $($case.Says), and the profile cannot say whether the tenant holds it: it records $Token as one the subscriptions it was made from could not show. Without P1 security defaults are needed; with it Conditional Access takes their place. ") + $case.Then + '$')
        }
    }

    It 'names every token that brings Entra ID P1 in a detected profile''s licensesUnknown, and only those, as a list in words' -ForEach @(
        @{ Unknown = '"P2": ["UNLISTED_A"], "BusinessPremium": ["UNLISTED_B"], "Intune": ["UNLISTED_C"]'; Names = 'BusinessPremium and P2' }
        @{ Unknown = '"P2": ["UNLISTED_A"], "BusinessPremium": ["UNLISTED_B"], "EntraSuite": ["UNLISTED_D"], "Intune": ["UNLISTED_C"]'; Names = 'BusinessPremium, EntraSuite and P2' }
    ) {
        $dir = & $script:Defaults "sd-unknown-several-$($Names.Length)" @{ isEnabled = $false } @()
        Set-Content -LiteralPath (Join-Path $dir 'profile.json') -Value ('{ "licenses": ["MDO1"], "licensesUnknown": { ' + $Unknown + ' } }')
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $run = Invoke-PostureChecks -Evidence $dir -ProfilePath (Join-Path $dir 'profile.json') -Domain identity -OutputPath (Join-Path $dir 'out') -PassThru
        $r = @($run.results | Where-Object { $_.id -eq 'ID-060' })[0]
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match "it records $Names as ones the subscriptions it was made from could not show\."
        $r.reason | Should -Not -Match 'Intune'
    }

    It 'still judges ID-060 when a detected profile''s licensesUnknown holds only tokens that do not bring Entra ID P1 (<Unknown>)' -ForEach @(
        @{ Unknown = '"Intune": ["UNLISTED_PART"], "MDE2": ["UNLISTED_OTHER"]'; Why = 'neither Intune nor MDE2 brings Entra ID P1' }
        @{ Unknown = '"E5": ["UNLISTED_PART"]'; Why = 'E5 alone may be Office 365 E5, which has no Entra ID P1, so it is not read as Microsoft 365 E5' }
    ) {
        foreach ($on in $true, $false) {
            $dir = & $script:Defaults "sd-unknown-other-$($Unknown.Length)-$on" @{ isEnabled = $on } @()
            Set-Content -LiteralPath (Join-Path $dir 'profile.json') -Value ('{ "licenses": ["MDO1"], "licensesUnknown": { ' + $Unknown + ' } }')
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
            $run = Invoke-PostureChecks -Evidence $dir -ProfilePath (Join-Path $dir 'profile.json') -Domain identity -OutputPath (Join-Path $dir 'out') -PassThru
            @($run.results | Where-Object { $_.id -eq 'ID-060' })[0].status | Should -Be $(if ($on) { 'pass' } else { 'fail' }) -Because "$Why, and the profile lists no licence that does"
        }
    }

    It 'still says the profile does not list Entra ID P1 when the profile can show it, beside subscriptions that cannot' {
        $gov = @{ skuPartNumber = 'SPB_GOV'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM_GOV'; provisioningStatus = 'Success' }) }
        $dir = & $script:Defaults 'sd-gov-can-show' @{ isEnabled = $false } @($script:Standard, $gov)
        Set-Content -LiteralPath (Join-Path $dir 'profile.json') -Value '{ "licenses": ["MDO1"] }'
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $run = Invoke-PostureChecks -Evidence $dir -ProfilePath (Join-Path $dir 'profile.json') -Domain identity -OutputPath (Join-Path $dir 'out') -PassThru
        $r = @($run.results | Where-Object { $_.id -eq 'ID-060' })[0]
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'AAD_PREMIUM_GOV.*the profile does not list it, which a profile made from these subscriptions cannot either\.'
    }

    It 'has no answer when whether the tenant has Entra ID P1 is not known, or the policy does not say whether it is on' {
        (& $script:Facts (& $script:Defaults 'sd-nolic' @{ isEnabled = $false })).notEvaluated['ID-060'] | Should -Match '^Whether the tenant has Entra ID P1 is not known'
        (& $script:Facts (& $script:Defaults 'sd-noskus' @{ isEnabled = $true } @())).notEvaluated['ID-060'] | Should -Match '^Whether the tenant has Entra ID P1 is not known'
        $f = & $script:Facts (& $script:Defaults 'sd-unsaid' @{ id = '00000000-0000-0000-0000-000000000000' } $script:Standard)
        $f.notEvaluated['ID-060'] | Should -Match 'does not say whether security defaults are on'
        $f.facts.securityDefaultsEnabled | Should -BeNullOrEmpty
        (& $script:Facts (& $script:Defaults 'sd-missing' $null $script:Standard)).notEvaluated['ID-060'] | Should -Match '02-security-defaults.json was not collected'
    }

    It 'says a subscription list read whole and empty as the engine does: the profile can say, collecting again cannot' {
        # Graph answered and listed no subscription: collecting again reads the same list (the engine's licence gate
        # says the same), so the admin is sent to the profile. Not collected: collecting again is still the remedy.
        $empty = & $script:Facts (& $script:Defaults 'sd-empty-say' @{ isEnabled = $false } @())
        $empty.notEvaluated['ID-060'] | Should -Be 'Whether the tenant has Entra ID P1 is not known: 01-subscribed-skus.json was read and lists no subscription, and the profile lists no licences. Without P1 security defaults are needed; with it Conditional Access takes their place. Name the tenant''s licences in the profile (New-PostureProfile -Licenses).'
        $suite = & $script:Facts (& $script:Defaults 'sd-empty-say-e5' @{ isEnabled = $false } @()) @{} @('E5')
        $suite.notEvaluated['ID-060'] | Should -Match '01-subscribed-skus\.json was read and lists no subscription\. .*List P1 in the profile if the tenant has it \(New-PostureProfile -Licenses\)\.$'
        foreach ($r in $empty, $suite) { $r.notEvaluated['ID-060'] | Should -Not -Match 'Collect Entra again|every tenant has one' }
        $missing = & $script:Facts (& $script:Defaults 'sd-missing-say' @{ isEnabled = $false })
        $missing.notEvaluated['ID-060'] | Should -Match '^Whether the tenant has Entra ID P1 is not known: 01-subscribed-skus\.json was not collected or was read in part, .*Collect Entra again'
    }
}

Describe 'The directory synchronization accounts in Conditional Access (CA-033, MT.1020)' {
    It 'is not applicable to a tenant with no user in a directory synchronization role, or only a service principal, as Maester says' {
        $dir = & $script:Snapshot 'sync-none' -Assignments @()
        (& $script:Ca $dir).notApplicable['CA-033'] | Should -Match '^No user holds Directory Synchronization Accounts or On Premises Directory Sync Account'
        (& $script:Judge $dir 'ca')['CA-033'].status | Should -Be 'notApplicable'
        (& $script:Ca (& $script:Snapshot 'sync-sp' -Assignments @((& $script:SyncAssignment 'app-1' 'servicePrincipal')))).notApplicable.Contains('CA-033') | Should -BeTrue
        # Who is eligible for the role not read: the user who could be is not known.
        $f = & $script:Ca (& $script:Snapshot 'sync-noeligible' -Assignments @() -Eligible $null)
        $f.notApplicable.Contains('CA-033') | Should -BeFalse
        $f.notEvaluated['CA-033'] | Should -Match '04-role-assignments-pim-eligible.json was not collected'
    }

    It 'reads a user eligible for the role as Maester does, beside the active ones' {
        $row = & $script:SyncAssignment; $row.AssignmentType = 'Eligible'
        $f = & $script:Ca (& $script:Snapshot 'sync-eligible' -Assignments @() -Eligible @($row))
        $f.facts.syncAccountPoliciesNotExcluding | Should -Be 2
        $f.notApplicable.Contains('CA-033') | Should -BeFalse
    }

    It 'fails every enabled policy for all cloud apps that leaves the sync account in, and passes once each leaves it out by role or by name' {
        $dir = & $script:Snapshot 'sync-fail' -Assignments @((& $script:SyncAssignment))
        $f = & $script:Ca $dir
        $f.facts.syncAccountPoliciesNotExcluding | Should -Be 2 -Because 'p-001 and p-002 are for all cloud apps; p-003 blocks only legacy clients, p-005 is for Office 365 and p-007 for a user action'
        @($f.affected.syncAccountPoliciesNotExcluding | ForEach-Object { $_.name } | Sort-Object) | Should -Be @('CA-001-Admins-Require phishing-resistant MFA', 'CA-002-Users-Require MFA for all cloud apps')
        (& $script:Judge $dir 'ca')['CA-033'].status | Should -Be 'fail'
        $dir = & $script:Snapshot 'sync-excluded' -Assignments @((& $script:SyncAssignment)) -EditPolicies {
            param($by)
            $by['p-001'].conditions.users.excludeUsers += 'sync-1'
            $by['p-002'].conditions.users.excludeRoles = @($script:SyncRole)
        }
        (& $script:Ca $dir).facts.syncAccountPoliciesNotExcluding | Should -Be 0
        (& $script:Judge $dir 'ca')['CA-033'].status | Should -Be 'pass'
    }

    It 'leaves alone a policy that names the sync account or its role among those it includes, or names guests only, as Maester does' {
        $dir = & $script:Snapshot 'sync-included' -Assignments @((& $script:SyncAssignment)) -EditPolicies {
            param($by)
            $by['p-001'].conditions.users.includeRoles += $script:SyncRole
            $by['p-002'].conditions.users.includeUsers = @(); $by['p-002'].conditions.users['includeGuestsOrExternalUsers'] = @{ guestOrExternalUserTypes = 'b2bCollaborationGuest' }
        }
        (& $script:Ca $dir).facts.syncAccountPoliciesNotExcluding | Should -Be 0
        # Two sync accounts: leaving one out by name is not enough.
        $dir = & $script:Snapshot 'sync-two' -Assignments @((& $script:SyncAssignment 'sync-1'), (& $script:SyncAssignment 'sync-2' 'user' 'a92aed5d-d78a-4d16-b381-09adb37eb3b0')) -EditPolicies {
            param($by)
            $by['p-001'].conditions.users.excludeUsers += 'sync-1'; $by['p-002'].conditions.users.excludeUsers += 'sync-1'
        }
        (& $script:Ca $dir).facts.syncAccountPoliciesNotExcluding | Should -Be 2
    }

    It 'has no answer when the eligible list may fall short: PIM refused, a summary that does not say, or a list read in part' {
        $eligibleGapCases = @(
            @{ name = 'refused'; summary = @{ source = 'roleAssignments' }; says = 'PIM was refused' }
            @{ name = 'unsaid'; summary = @{ active = 1 }; says = 'does not say it was read from PIM' }
            @{ name = 'nosummary'; summary = $null; says = 'does not say it was read from PIM' }
        )
        foreach ($case in $eligibleGapCases) {
            # No sync user among the active assignments: not "not applicable", since one may be eligible.
            $f = & $script:Ca (& $script:Snapshot "sync-gap-none-$($case.name)" -Assignments @() -Summary $case.summary)
            $f.notApplicable.Contains('CA-033') | Should -BeFalse -Because "the eligible list is empty and $($case.says)"
            $f.notEvaluated['CA-033'] | Should -Match "^No user holds a directory synchronization role among the assignments read, and .*$($case.says)"
            # A sync user every policy leaves out: no pass, since an eligible one may be left in.
            $dir = & $script:Snapshot "sync-gap-out-$($case.name)" -Assignments @((& $script:SyncAssignment)) -Summary $case.summary -EditPolicies {
                param($by)
                $by['p-001'].conditions.users.excludeRoles = @($script:SyncRole); $by['p-002'].conditions.users.excludeRoles = @($script:SyncRole)
            }
            $f = & $script:Ca $dir
            $f.facts.syncAccountPoliciesNotExcluding | Should -BeNullOrEmpty
            $f.notEvaluated['CA-033'] | Should -Match "^Every enabled policy for all cloud apps leaves out the directory synchronization accounts read, but .*$($case.says)"
            (& $script:Judge $dir 'ca')['CA-033'].status | Should -Be 'notEvaluated'
            # A policy that leaves in a sync user that was read fails whatever else is unread.
            $f = & $script:Ca (& $script:Snapshot "sync-gap-in-$($case.name)" -Assignments @((& $script:SyncAssignment)) -Summary $case.summary)
            $f.facts.syncAccountPoliciesNotExcluding | Should -Be 2
            $f.notEvaluated.Contains('CA-033') | Should -BeFalse
        }
        # An empty list from a run that says it read PIM, or from a tenant known to have no PIM, is the whole answer.
        (& $script:Ca (& $script:Snapshot 'sync-gap-pim' -Assignments @())).notApplicable.Contains('CA-033') | Should -BeTrue
        $dir = & $script:Snapshot 'sync-gap-nopim' -Assignments @() -Summary @{ source = 'roleAssignments' }
        & $script:Write $dir '01-subscribed-skus' @(@{ skuPartNumber = 'SPB'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM' }) })
        (& $script:Ca $dir).notApplicable.Contains('CA-033') | Should -BeTrue -Because 'Business Premium has Entra ID P1 and no PIM, so nobody can be eligible'
        # The eligible list read in part, though it names someone and the run says it read PIM.
        Mock -ModuleName TenantKeep.Posture Get-PosturePartialEvidence { @([ordered]@{ name = '04-role-assignments-pim-eligible'; collector = 'Entra'; step = 'Role assignments'; why = 'The read stopped after the first page.' }) }
        $row = & $script:SyncAssignment 'sync-9'; $row.AssignmentType = 'Eligible'; $row.RoleDefinitionId = '62e90394-69f5-4237-9190-012177145e10'
        $f = & $script:Ca (& $script:Snapshot 'sync-gap-partial' -Assignments @() -Eligible @($row))
        $f.notApplicable.Contains('CA-033') | Should -BeFalse
        $f.notEvaluated['CA-033'] | Should -Match 'read in part'
    }

    It 'has no answer without the role assignments, or with a row that does not say which role it is or, for a sync role, who holds it' {
        $f = & $script:Ca (& $script:Snapshot 'sync-nofile' -Assignments $null)
        $f.facts.syncAccountPoliciesNotExcluding | Should -BeNullOrEmpty
        $row = & $script:SyncAssignment; $row.Remove('RoleDefinitionId')
        (& $script:Ca (& $script:Snapshot 'sync-norole' -Assignments @($row))).notEvaluated['CA-033'] | Should -Match '^1 row\(s\) of the role assignments do not say which role they assign'
        $row = & $script:SyncAssignment; $row.Remove('PrincipalType')
        (& $script:Ca (& $script:Snapshot 'sync-notype' -Assignments @($row))).notEvaluated['CA-033'] | Should -Match 'what holds it'
        $r = (& $script:Judge (& $script:Snapshot 'sync-nofile-judged' -Assignments $null) 'ca')['CA-033']
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match '04-role-assignments-active.json was not collected'
    }
}

Describe 'Objects excluded from a policy with no policy that includes them (CA-034)' {
    It 'fails each object an enabled policy excludes that no enabled policy includes, and names it' {
        $dir = & $script:Snapshot 'gap-sample'
        $f = & $script:Ca $dir
        $f.facts.excludedWithoutFallback | Should -Be 6 -Because 'four groups and two locations are excluded, and only All users and All locations are included; the two break-glass users need no policy that includes them (CA-012)'
        @($f.affected.excludedWithoutFallback | Where-Object { $_.name -like 'BreakGlass-*' }).Count | Should -Be 0
        $legacy = @($f.affected.excludedWithoutFallback | Where-Object { $_.name -eq 'CA-Exclude-MFA-Legacy' })[0]
        $legacy.detail | Should -Be 'group excluded from CA-002-Users-Require MFA for all cloud apps, CA-005-Users-Require compliant device for Windows and macOS; no enabled policy includes it'
        @($f.affected.excludedWithoutFallback | ForEach-Object { $_.detail -replace ' excluded from.*$', '' } | Sort-Object -Unique) | Should -Be @('group', 'location')
        (& $script:Judge $dir 'ca')['CA-034'].status | Should -Be 'fail'
    }

    It 'passes once an enabled policy includes each of them, and does not count a policy that is off or in report-only' {
        $dir = & $script:Snapshot 'gap-fallback' -EditPolicies { param($by) & $script:Fallback $by }
        (& $script:Ca $dir).facts.excludedWithoutFallback | Should -Be 0
        (& $script:Judge $dir 'ca')['CA-034'].status | Should -Be 'pass'
        foreach ($state in 'disabled', 'enabledForReportingButNotEnforced') {
            (& $script:Ca (& $script:Snapshot "gap-$state" -EditPolicies { param($by) & $script:Fallback $by $state })).facts.excludedWithoutFallback | Should -Be 6
        }
        # An exclusion in a policy that is not enforced needs no fallback either.
        $dir = & $script:Snapshot 'gap-off-excludes' -EditPolicies { param($by) & $script:Fallback $by; $by['p-004'].conditions.users.excludeUsers = @('c0000000-0000-4000-8000-000000000001') }
        (& $script:Ca $dir).facts.excludedWithoutFallback | Should -Be 0
    }

    It 'reads applications, workload identities and platforms the same way, and needs no fallback for the directory synchronization role' {
        $dir = & $script:Snapshot 'gap-kinds' -EditPolicies {
            param($by)
            & $script:Fallback $by
            $by['p-002'].conditions.applications.excludeApplications = @('00000003-0000-0ff1-ce00-000000000000')
            $by['p-002'].conditions.users.excludeRoles = @($script:SyncRole, '729827e3-9c14-49f7-bb1b-9608f156bbb8')
            $by['p-005'].conditions.platforms.excludePlatforms = @('linux')
            $by['p-002'].conditions['clientApplications'] = @{ includeServicePrincipals = @(); excludeServicePrincipals = @('44444444-4444-4444-4444-444444444402') }
        }
        $f = & $script:Ca $dir
        @($f.affected.excludedWithoutFallback | ForEach-Object { ($_.detail -split ' excluded')[0] } | Sort-Object) | Should -Be @('application', 'platform', 'role', 'workload identity')
        $f.facts.excludedWithoutFallback | Should -Be 4 -Because 'the directory synchronization role is left out of every policy on purpose (CA-033), as Maester''s own comment says it means to'
    }
}
