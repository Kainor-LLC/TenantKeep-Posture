# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-PostureIdentityFact {
    <#
    .SYNOPSIS
        Fact provider for the identity and privileged access domain (spec 4.1). Reads the A.1 files in a collection folder.
    .DESCRIPTION
        Files read: 04-role-assignments-active, 04-role-assignments-pim-eligible, 04-role-privilege, 06-users, 06-users-summary,
        02-authorization-policy, 02-admin-consent-request-policy, 02-cross-tenant-access-defaults,
        10-app-registrations, 10-graph-app-permissions, 11-risky-users, 11-risky-workload-identities. A check whose file is missing is marked
        not evaluated with the file named. Thresholds read: minBreakGlassAccounts, minGlobalAdmins, maxGlobalAdmins,
        credentialExpiryWarningDays, riskyUserMaxAgeDays, inactiveGuestDays, syncedAdminScope, userConsentAllowed,
        guestInviters, guestAccess, maxGlobalAdminRatio, maxGlobalAdminSharePercent, maxGlobalAdminsAnyHold, narrowerRoleList, pimRoleList,
        staleAdminDays. Profile read: breakGlass,
        licenses. Also read: az-09-entra-diagnostic-settings, for ID-014 and ID-073; 02-security-defaults and 01-subscribed-skus, for ID-060; 10-service-principals, for ID-023 and ID-064;
        04-role-holders-service-principals and its summary, for ID-007 and ID-063; policies, for ID-006;
        04-pim-alerts, 04-pim-alert-stale and 04-pim-alert-outside, for ID-081, ID-084 and ID-085;
        05-auth-registration-admins, for ID-005; 10-exchange-sharepoint-app-permissions, for ID-011. 10-app-registration-owners, with 05-auth-registration
        and 10-service-principals looked up by key, for ID-070 and ID-071; with 10-service-principals and 06-users-guests, for ID-076.
        02-authentication-flows-policy, for ID-075. 10-app-proxy, for ID-077. 10-app-federated-credentials, a row at a
        time, and its summary, with az-25-managed-identity-federated-credentials and its summary where Azure was
        read, for ID-088. 04-role-holders-service-principals and its
        summary, 10-service-principals looked up by key and the lists of agents and blueprint principals, for ID-080.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [string] $Evidence,
        [Parameter()] [System.Collections.IDictionary] $OrgProfile = @{},
        [Parameter()] [System.Collections.IDictionary] $Thresholds = @{},
        [datetime] $AsOf = [datetime]::UtcNow
    )

    $ErrorActionPreference = 'Stop'
    $t = @{ minBreakGlassAccounts = 2; minGlobalAdmins = 2; maxGlobalAdmins = 4; maxGlobalAdminRatio = 1; maxGlobalAdminSharePercent = 50; narrowerRoleList = 'privileged'; pimRoleList = 'privileged'; credentialExpiryWarningDays = 30; riskyUserMaxAgeDays = 7; riskyWorkloadMaxAgeDays = 7; inactiveGuestDays = 90; maxActivationHours = 8; unusedAppDays = 90; staleAdminDays = 90; syncedAdminScope = 'all'; userConsentAllowed = 'lowImpact'; guestInviters = 'members'; guestAccess = 'restricted'; maxGlobalAdminsAnyHold = 8 }
    foreach ($k in @($Thresholds.Keys)) { $t[$k] = $Thresholds[$k] }

    # Parsed once per evaluation and shared with the other domains (Read-PostureEvidenceFile); a missing file is
    # $null, an empty one an empty array.
    $load = {
        param([string] $Name)
        $parsed = Read-PostureEvidenceFile -Folder $Evidence -Name $Name
        if ($null -eq $parsed) { return $null }
        if ($parsed -is [array] -and $parsed.Count -eq 0) { return , @() }
        return $parsed
    }
    $v = { param($o, [string] $p) Get-PostureValue $o $p }
    $facts = [ordered]@{}; $affected = [ordered]@{}; $notEvaluated = @{}; $notApplicable = @{}; $notLicensed = @{}; $notes = @{}; $reasons = @{}
    # A list of affected objects holds 500 at most; affectedCounts carries how many there are.
    $affectedCounts = @{}
    $missing = { param([string] $Id, [string] $File) $notEvaluated[$Id] = "$File.json was not collected (run Invoke-PostureCollection, check errors.txt and the scopes)." }

    $active = & $load '04-role-assignments-active'
    $eligible = & $load '04-role-assignments-pim-eligible'
    $usersSummary = & $load '06-users-summary'
    # The collector's slim files (admins, break-glass candidates, guests) instead of every user; the full list only for
    # runs made before them.
    $adminRows = Get-PostureAdminRow -Folder $Evidence -List Users
    $bgRows = & $load '06-users-breakglass-candidates'
    $usersByUpn = @{}
    foreach ($u in @($adminRows | Where-Object { $_ })) { if ((Get-PostureValue $u 'UserPrincipalName')) { $usersByUpn[[string](Get-PostureValue $u 'UserPrincipalName')] = $u } }

    # Break-glass accounts: profile list first, else name heuristic over users.
    $bgNames = @($OrgProfile['breakGlass'] | Where-Object { $_ })
    $isBreakGlassUser = {
        param($upn, $name)
        if ($bgNames.Count -gt 0) { return [bool]($bgNames | Where-Object { $_ -eq $upn -or $_ -eq $name }) }
        return ([string]$upn -match '(?i)break.?glass|emergency') -or ([string]$name -match '(?i)break.?glass|emergency')
    }
    # A run from before the break-glass candidates file: the accounts that read as break-glass out of all users, a row at a time.
    if ($null -eq $bgRows) {
        $found = [System.Collections.Generic.List[object]]::new()
        if (Read-PostureEvidenceRow -Folder $Evidence -Name '06-users' -OnRow { param($u) if (& $isBreakGlassUser ([string](& $v $u 'UserPrincipalName')) ([string](& $v $u 'DisplayName'))) { $found.Add($u) } }) { $bgRows = $found.ToArray() }
    }
    $privilegedRoles = $script:PosturePrivilegedRoleList
    # What the checks count as privileged (ID-026, ID-027, ID-059, ID-062, and ID-002 but for the two reader roles
    # below): every role Entra marks privileged (04-role-privilege) and the sixteen above, so no role they judged before
    # drops out (Entra does not mark Exchange, SharePoint or Billing Administrator). Without the file, the sixteen
    # alone, and those checks say so. A role the file does not classify is unknown, never "not privileged"
    # (Get-PosturePrivilegedRole). ID-057 and ID-058 keep the sixteen, or CISA's eight: their readings are CISA's, and
    # a longer narrower list would lower ID-057's bar.
    $privilege = Get-PosturePrivilegedRole -Folder $Evidence -List $privilegedRoles
    $privileged = [string[]]@($privilege.names)
    $isPrivileged = { param([string] $Role) Test-PosturePrivilegedRole -Privilege $privilege -Role $Role }
    # ID-002 alone does not count a permanent Global Reader or Security Reader: its result names them as a heads-up
    # (decided 2026-11-30). They are told by their template ids ($script:PostureStandingReaderRole), never by name: a
    # custom role can carry either name, so a row with the name and no id is unknown. Every other check that judges
    # privileged roles counts both.
    $readerRoles = $script:PostureStandingReaderRole
    $readerIds = [string[]]@($readerRoles.get_Keys())
    # 'reader', 'unknown' (one of the names, with no id), or '' for any other role.
    $readerKind = { param([string] $RoleId, [string] $Role) if ($RoleId) { if ($RoleId -in $readerIds) { 'reader' } else { '' } } elseif ($Role -in $readerRoles.get_Values()) { 'unknown' } else { '' } }
    $addNote = { param([string] $Id, [string] $Text) if ($Text) { $notes[$Id] = (@([string]$notes[$Id], $Text) | Where-Object { $_ }) -join ' ' } }
    # The roles held that 04-role-privilege does not classify, in a sentence, or nothing.
    $unclassified = {
        param([string[]] $Roles)
        $u = @($Roles | Where-Object { $_ } | Sort-Object -Unique | Where-Object { $null -eq (& $isPrivileged $_) })
        if ($u.Count -eq 0) { return $null }
        "04-role-privilege.json does not say whether $(Format-PostureCount $u.Count 'role held here is' 'roles held here are') privileged ($(@($u | Select-Object -First 5) -join ', ')$(if ($u.Count -gt 5) { " and $($u.Count - 5) more" }))"
    }
    # For a check that counts privileged roles: a role whose privilege is unknown could be one, so a finding stands
    # with a note and none found has no answer. Without the file, the note says the sixteen were used.
    $privilegeVerdict = {
        param([string] $Id, [int] $Found, [string[]] $Roles, [string] $What)
        & $addNote $Id $privilege.note
        $gap = & $unclassified $Roles
        if (-not $gap -or $notEvaluated.Contains($Id)) { return }
        if ($Found -gt 0) { & $addNote $Id "Judged on the roles whose privilege is known; $gap." }
        else { $notEvaluated[$Id] = "No $What among the roles whose privilege is known, but $gap. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
    }
    # For a check that counts the roles Entra marks privileged (ID-002, all but the two readers, and ID-059, filed
    # under Maester's MT.1029, PIM's alert on stale accounts in a privileged role): without 04-role-privilege a role off the catalog's list
    # could be one, so a gap on the list stands with the note and none found has no answer, as ID-027 does.
    $needsMarked = {
        param([string] $Id, [string] $Fact, [int] $Found, [string] $What)
        if ($privilege.source -eq 'definitions' -or $notEvaluated.Contains($Id) -or $Found -gt 0) { return }
        $notEvaluated[$Id] = "No $What among the $($privilege.list.Count) roles TenantKeep lists, but 04-role-privilege.json was not collected, so the roles Entra marks privileged were not read. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))."
        $facts[$Fact] = $null
    }

    # Whether who is eligible for a role went unread, in a sentence, or nothing when it was read
    # (Get-PostureEligibleGap says when an empty list is the whole answer). ID-003 under syncedAdminScope all,
    # ID-057, ID-059, ID-061, ID-062 and ID-063 count the eligible holders; ID-005 reads who holds a role for good.
    $summarySource = [string](& $v (& $load '04-role-assignments-summary') 'source')
    $eligibleUnread = { Get-PostureEligibleGap -Evidence $Evidence -OrgProfile $OrgProfile }
    # CISA's highly privileged roles (ScubaGear v2.0.0, ScubaConfigDefaults.json privilegedRoles), for the readings
    # its baseline sets: ID-057 under narrowerRoleList cisa and ID-058 under pimRoleList cisa.
    $cisaPrivilegedRoles = @('Global Administrator', 'Privileged Role Administrator', 'User Administrator', 'SharePoint Administrator', 'Exchange Administrator',
        'Hybrid Identity Administrator', 'Application Administrator', 'Cloud Application Administrator')
    $roleList = { param([string] $Name) if ([string]$t[$Name] -eq 'cisa') { $cisaPrivilegedRoles } else { $privilegedRoles } }

    if ($null -eq $active) {
        foreach ($id in 'ID-001', 'ID-002', 'ID-003', 'ID-004', 'ID-007', 'ID-057', 'ID-058', 'ID-059', 'ID-061', 'ID-062', 'ID-063', 'ID-080') { & $missing $id '04-role-assignments-active' }
    }
    else {
        # People, not assignment rows: someone holds a role when it is assigned to them or to a group they are in
        # (04-role-holders). "Standing" is held now and for good: Direct or Group, and not a PIM activation that
        # ends by itself. A group whose members were not read is not a person, and the checks below say so.
        $holders = Get-PostureRoleHolder -Folder $Evidence
        # One entry per person and role; held directly wins over held through a group as well. ID-002 alone tells a
        # reader role apart from a custom role of the same name, in a list of its own ($standingByKind).
        $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $seenKind = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $standingByKind = [System.Collections.Generic.List[object]]::new()
        $standing = @(foreach ($person in $holders.people.get_Values()) {
                foreach ($r in @($person.roles | Sort-Object { $_.held -ne 'Direct' })) {
                    if ($r.held -notin 'Direct', 'Group' -or $r.assignmentType -eq 'Activated') { continue }
                    $kind = & $readerKind $r.roleId $r.role
                    $entry = @{ person = $person; role = $r.role; roleId = $r.roleId; reader = $kind; group = $r.groupName; assignmentType = $r.assignmentType }
                    if ($seenKind.Add("$($person.upn)|$($r.role)|$kind")) { $standingByKind.Add($entry) }
                    if ($seen.Add("$($person.upn)|$($r.role)")) { $entry }
                }
            })
        $how = { param($x) if ($x.group) { "through the group $($x.group)" } else { [string]$x.assignmentType } }
        $permanent = @($active | Where-Object { (Get-PostureValue $_ 'AssignmentType') -ne 'Activated' })
        # A role held by something that is neither a person nor a group (a service principal) counts as before.
        $others = @($permanent | Where-Object { (Get-PostureValue $_ 'PrincipalType') -notin 'user', 'group' })
        $partial = {
            param([string] $Id, [int] $Gaps, [string] $What, [string[]] $Role = @(), [string[]] $ExceptRoleId = @())
            $gap = Get-PostureRoleHolderGap -Holder $holders -Role $Role -ExceptRoleId $ExceptRoleId -Standing
            if (-not $gap) { return }
            if ($Gaps -gt 0) { $notes[$Id] = "Judged on the role holders that were read; $gap." }
            else { $notEvaluated[$Id] = "No $What among the role holders that were read, but $gap. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        }

        # An assignment row that does not say what holds the role, which role, or how, could be anyone.
        $vague = @($active | Where-Object { $_ -and -not (Test-PostureRowValue $_ 'PrincipalType', 'Role', 'AssignmentType') })
        # One that assigns a reader role by its id is no gap for ID-002, whoever holds it.
        $vagueSay = { param([int] $Rows) "$(Format-PostureCount $Rows 'row of 04-role-assignments-active.json does not' 'rows of 04-role-assignments-active.json do not') say what holds the role, which role, or how. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        if ($vague.Count -gt 0) { foreach ($id in 'ID-001', 'ID-003', 'ID-004', 'ID-007', 'ID-057', 'ID-061', 'ID-062', 'ID-063') { $notEvaluated[$id] = & $vagueSay $vague.Count } }
        $vagueOther = @($vague | Where-Object { [string](Get-PostureValue $_ 'RoleDefinitionId') -notin $readerIds })
        if ($vagueOther.Count -gt 0) { $notEvaluated['ID-002'] = & $vagueSay $vagueOther.Count }
        $gaPeople = @($standing | Where-Object { $_.role -eq 'Global Administrator' })
        $gaOthers = @($others | Where-Object { (Get-PostureValue $_ 'Role') -eq 'Global Administrator' })
        $facts.globalAdmins = $gaPeople.Count + $gaOthers.Count
        $affected.globalAdmins = @(@($gaPeople | ForEach-Object { [ordered]@{ name = "$($_.person.name)"; detail = "user $($_.person.upn) ($(& $how $_))" } }) +
            @($gaOthers | ForEach-Object { [ordered]@{ name = "$((Get-PostureValue $_ 'PrincipalName'))"; detail = "$((Get-PostureValue $_ 'PrincipalType')) $((Get-PostureValue $_ 'PrincipalUpn')) ($((Get-PostureValue $_ 'AssignmentType')))" } }))
        # The report's count of standing Global Administrators: a floor while a group that holds the role is unopened,
        # so it is not shown unless it is over the limit already.
        $gaGap = Get-PostureRoleHolderGap -Holder $holders -Role 'Global Administrator' -Standing
        if ($notEvaluated.Contains('ID-001') -or ($gaGap -and $facts.globalAdmins -le [int]$t.maxGlobalAdmins)) { $facts.globalAdmins = $null }

        $notBreakGlass = @($standingByKind | Where-Object { -not (& $isBreakGlassUser $_.person.upn $_.person.name) })
        $outside = @($notBreakGlass | Where-Object { -not $_.reader -and (& $isPrivileged $_.role) -eq $true })
        $facts.permanentPrivilegedOutsideBreakGlass = $outside.Count
        # Unknown, not zero, when the eligible assignments were not collected.
        $facts.eligiblePrivileged = $(if ($null -eq $eligible) { $null } else { @($eligible | Where-Object { $_ -and (& $isPrivileged ([string](Get-PostureValue $_ 'Role'))) -eq $true }).Count })
        $affected.permanentPrivilegedOutsideBreakGlass = @($outside | ForEach-Object { [ordered]@{ name = "$($_.person.name): $($_.role)"; detail = "permanent $($_.role) for $($_.person.upn)$(if ($_.group) { " through the group $($_.group)" })" } })
        & $partial 'ID-002' $outside.Count 'permanent privileged assignment outside break-glass' $privileged $readerIds
        & $privilegeVerdict 'ID-002' $outside.Count @($notBreakGlass | Where-Object { $_.reader -ne 'reader' } | ForEach-Object { [string]$_.role }) 'permanent privileged assignment outside break-glass'
        # A reader's name with no id: the reader role, which does not count, or a custom role of that name, which would.
        $unsaidReader = @($notBreakGlass | Where-Object { $_.reader -eq 'unknown' -and (& $isPrivileged $_.role) -eq $true })
        if ($unsaidReader.Count -gt 0 -and -not $notEvaluated.Contains('ID-002')) {
            $what = "$(Format-PostureCount $unsaidReader.Count 'permanent assignment of a role named Global Reader or Security Reader does not' 'permanent assignments of a role named Global Reader or Security Reader do not') carry the role's id, so whether it is the built-in role is not known"
            if ($outside.Count -gt 0) { & $addNote 'ID-002' "Judged on the other assignments; $what." }
            else { $notEvaluated['ID-002'] = "No permanent privileged assignment outside break-glass among the other assignments, but $what. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        }
        & $needsMarked 'ID-002' 'permanentPrivilegedOutsideBreakGlass' $outside.Count 'permanent privileged assignment outside break-glass'
        # The heads-up, on a pass and on a fail. Accounts by sign-in name, which a redacted report replaces.
        $standingReaders = @($notBreakGlass | Where-Object { $_.reader -eq 'reader' })
        $readerGroups = @($holders.unread | Where-Object { $_.missing -eq 'members' -and @($_.roles | Where-Object { $_.assignmentType -notin 'Eligible', 'Activated' -and $_.roleId -in $readerIds }).Count -gt 0 })
        # Rows that assign a reader role for good, or may, and do not say who holds it, how, or the role's name. One
        # assignment can be incomplete in both files, so the files are named and the rows are not added up.
        $holderRows = @($holders.incompleteRoles | Where-Object { $_.roleId -in $readerIds -and $_.held -notin 'Eligible', 'EligibleGroup' -and $_.assignmentType -notin 'Eligible', 'Activated' })
        $vagueReaders = @($vague | Where-Object { [string](Get-PostureValue $_ 'RoleDefinitionId') -in $readerIds -and (Get-PostureValue $_ 'AssignmentType') -ne 'Activated' })
        $readerRows = @(
            $(if ($holderRows.Count -gt 0) { Format-PostureCount $holderRows.Count 'row of 04-role-holders.json' 'rows of 04-role-holders.json' })
            $(if ($vagueReaders.Count -gt 0) { Format-PostureCount $vagueReaders.Count 'row of 04-role-assignments-active.json' 'rows of 04-role-assignments-active.json' })
        ).Where({ $_ })
        if ($standingReaders.Count -gt 0 -or $readerGroups.Count -gt 0 -or $readerRows.Count -gt 0) {
            $upnsOf = { param($List) @($List | ForEach-Object { [string]$_.person.upn } | Sort-Object -Unique) }
            $perRole = @(foreach ($id in $readerIds) {
                    $upns = @(& $upnsOf @($standingReaders | Where-Object { $_.roleId -eq $id }))
                    if ($upns.Count -gt 0) { "$($readerRoles[$id]), $($upns.Count) account$(if ($upns.Count -ne 1) { 's' }) ($(@($upns | Select-Object -First 5) -join ', ')$(if ($upns.Count -gt 5) { " and $($upns.Count - 5) more" }))" }
                })
            $unopened = @(
                $(if ($readerGroups.Count -gt 0) { "the members of $(Format-PostureCount $readerGroups.Count 'group that holds' 'groups that hold') Global Reader or Security Reader for good were not read" })
                $(if ($readerRows.Count -gt 0) { "$($readerRows -join ' and ') $(if (($holderRows.Count + $vagueReaders.Count) -eq 1) { 'that assigns Global Reader or Security Reader is' } else { 'that assign Global Reader or Security Reader are' }) incomplete$(if ($readerRows.Count -gt 1) { ' (one assignment can be in both)' })" })
            ).Where({ $_ }) -join '; '
            $heads = $(if ($perRole.Count -gt 0) { "Heads-up: $(Format-PostureCount @(& $upnsOf $standingReaders).Count 'account holds' 'accounts hold') permanent read access to security settings, which this check does not fail: $($perRole -join '; ').$(if ($unopened) { " There may be more: $unopened." })" }
                else { "Heads-up: $unopened. Permanent read access to security settings does not fail this check." })
            $reasons['ID-002'] = "$(if ($outside.Count -gt 0) { "$(Format-PostureCount $outside.Count 'permanent privileged assignment' 'permanent privileged assignments') outside break-glass. " })$heads Global Reader and Security Reader can both read BitLocker recovery keys, so they are best held through PIM where the tenant has it."
        }

        # A person whose row does not say whether the account is synced, or a group's, is not known either way.
        # There and null is an account that never synced (Get-PostureRoleHolder reads it so). A service principal has
        # no onPremisesSyncEnabled in Graph's schema and is never synced from AD, so its row lacking it says nothing
        # unknown.
        # thresholds.syncedAdminScope 'all' (the default; CISA's MS.AAD.7.3, Microsoft's Zero Trust Assessment 21814)
        # judges every holder, eligible and activated through PIM as well: a synced account that can take up a role is as
        # open to a takeover from AD as one that holds it. 'standing' judges the people who hold a role today.
        $syncScope = $(if ([string]$t.syncedAdminScope -eq 'all') { @(foreach ($person in $holders.people.get_Values()) { foreach ($r in @($person.roles | Select-Object -First 1)) { @{ person = $person; role = $r.role; group = $r.groupName; assignmentType = $r.assignmentType } } }) } else { $standing })
        $syncUnknown = @(@($syncScope | Where-Object { $null -eq $_.person.synced }) + @($permanent | Where-Object { [string](Get-PostureValue $_ 'PrincipalType') -eq 'group' -and -not (Test-PostureValuePresent $_ 'PrincipalSynced') }))
        $syncedPeople = @($syncScope | Where-Object { $_.person.synced -eq $true })
        $syncedOthers = @($permanent | Where-Object { (Get-PostureValue $_ 'PrincipalType') -ne 'user' -and (Get-PostureValue $_ 'PrincipalSynced') -eq $true })
        $facts.adminsSyncedFromOnPrem = $syncedPeople.Count + $syncedOthers.Count
        $affected.adminsSyncedFromOnPrem = @(@($syncedPeople | ForEach-Object { [ordered]@{ name = "$($_.person.name): $($_.role)"; detail = "synced from on-premises AD$(if ($_.group) { ", holds the role through the group $($_.group)" })" } }) +
            @($syncedOthers | ForEach-Object { [ordered]@{ name = "$((Get-PostureValue $_ 'PrincipalName')): $((Get-PostureValue $_ 'Role'))"; detail = 'synced from on-premises AD' } }))
        if ([string]$t.syncedAdminScope -eq 'all') {
            # Every holder, so a group whose eligible members were not read leaves people out too. The eligible
            # holders are the point of this reading, so a run that did not read them cannot pass it ($eligibleUnread).
            $syncGap = Get-PostureRoleHolderGap -Holder $holders
            $syncGap = @(@($syncGap) + @(& $eligibleUnread) | Where-Object { $_ }) -join '; '
            if ($syncGap -and $facts.adminsSyncedFromOnPrem -gt 0) { $notes['ID-003'] = "Judged on the role holders that were read; $syncGap." }
            elseif ($syncGap) { $notEvaluated['ID-003'] = "No administrator synced from on-premises AD among the role holders that were read, but $syncGap. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        }
        else { & $partial 'ID-003' $facts.adminsSyncedFromOnPrem 'administrator synced from on-premises AD' }
        if ($syncUnknown.Count -gt 0 -and -not $notEvaluated.Contains('ID-003')) {
            if ($facts.adminsSyncedFromOnPrem -gt 0) { $notes['ID-003'] = "Judged on the administrators whose rows say whether they are synced; $($syncUnknown.Count) do not." }
            else {
                # 06-users-admins answers for a person the role rows leave unknown (Get-PostureRoleHolder), so name it when it is not there.
                $usersFile = $(if ($null -eq (& $load '06-users-admins')) { ', and 06-users-admins.json, whose rows would say, was not collected' })
                $notEvaluated['ID-003'] = "No administrator synced from on-premises AD among those whose rows say so, but $(Format-PostureCount $syncUnknown.Count 'row does' 'rows do') not say$usersFile. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))."
            }
        }

        $adminUsers = @($standing | ForEach-Object { [string]$_.person.upn } | Where-Object { $_ } | Sort-Object -Unique)
        if ($null -eq $adminRows) { & $missing 'ID-004' '06-users' }
        elseif (-not (Test-PostureRowValue @($adminRows | Where-Object { $_ }) 'UserPrincipalName', 'LicenseCount')) { $notEvaluated['ID-004'] = "An administrator's row in the users file does not say who it is or how many licences it has. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        else {
            $licensed = @($adminUsers | Where-Object { $usersByUpn.ContainsKey($_) -and [int](Get-PostureValue $usersByUpn[$_] 'LicenseCount') -gt 0 -and -not (& $isBreakGlassUser $_ (Get-PostureValue $usersByUpn[$_] 'DisplayName')) })
            $facts.adminsWithLicenses = $licensed.Count
            $affected.adminsWithLicenses = @($licensed | ForEach-Object { [ordered]@{ name = $_; detail = "$(Format-PostureCount (Get-PostureValue $usersByUpn[$_] 'LicenseCount') 'license' 'licenses'); an admin account should be a separate, unlicensed identity" } })
            & $partial 'ID-004' $licensed.Count 'licensed administrator account'
        }

        $spRoles = @($permanent | Where-Object { (Get-PostureValue $_ 'PrincipalType') -eq 'servicePrincipal' })
        $facts.servicePrincipalsWithRoles = $spRoles.Count
        $facts.servicePrincipalsWithGlobalAdmin = @($spRoles | Where-Object { (Get-PostureValue $_ 'Role') -eq 'Global Administrator' }).Count
        $affected.servicePrincipalsWithRoles = @($spRoles | ForEach-Object { [ordered]@{ name = "$((Get-PostureValue $_ 'PrincipalName')): $((Get-PostureValue $_ 'Role'))"; detail = 'service principal holding a directory role' } })

        # ID-080: an application or a managed identity that holds a privileged role for good ($permanent, as ID-002 counts
        # it), by an assignment of its own or as a member of a group that holds it. Left out, never by a name:
        # Microsoft's own service principals, by the organisation that owns the application (a managed identity is the
        # tenant's whatever that says), and the two directory synchronization roles, by their ids, which are Entra
        # Connect's own. Microsoft's page on application authentication (read 2026-11-30) gives Entra Connect's
        # application permissions on the synchronization service and no directory role, so an application holding one
        # is unusual and the result counts it (verify on a tenant that syncs that way). Nothing is
        # left to another check, which a baseline may leave out: what ID-007 (Global Administrator) and ID-051 (agents)
        # fail is listed here too. An agent is named as one where its list or the assignment's own type says so. A name is
        # in an affected row's name alone, which a share copy replaces: the sentences and details carry counts and kinds.
        $syncRoles = @{ 'd29b2b05-8046-44ba-8758-1e26182fcf32' = 'Directory Synchronization Accounts'; 'a92aed5d-d78a-4d16-b381-09adb37eb3b0' = 'On Premises Directory Sync Account' }
        $agentKinds = @{ agentIdentity = 'agent identity'; agentIdentityBlueprintPrincipal = 'agent blueprint principal' }
        $agentKind = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($list in @(@{ file = '10-agent-identities'; kind = 'agentIdentity' }, @{ file = '10-agent-blueprint-principals'; kind = 'agentIdentityBlueprintPrincipal' })) {
            foreach ($a in @((& $load $list.file) | Where-Object { $_ })) { $agentId = [string](Get-PostureValue $a 'Id'); if ($agentId) { $agentKind[$agentId] = $agentKinds[$list.kind] } }
        }
        $appGaps = [System.Collections.Generic.List[string]]::new()
        # A row that does not say what holds it, which role, or how could be an application's, unless it says it is not.
        $vagueApp = @($vague | Where-Object { [string](Get-PostureValue $_ 'PrincipalType') -ne 'user' -and [string](Get-PostureValue $_ 'AssignmentType') -ne 'Activated' }).Count
        if ($vagueApp -gt 0) { $appGaps.Add("$(Format-PostureCount $vagueApp 'row of 04-role-assignments-active.json does not' 'rows of 04-role-assignments-active.json do not') say what holds the role, which role, or how") }
        # A kind of principal this does not know, or an empty one, holding for good a role that is privileged, or may be,
        # could be an application. A row with no kind at all, no role, or no word on how it is held is counted above.
        # An agent user is a user account: ID-051 judges the roles it holds.
        $knownKinds = @('user', 'group', 'servicePrincipal', 'agentUser') + @($agentKinds.get_Keys())
        $appOtherKind = @($permanent | Where-Object { [string](Get-PostureValue $_ 'PrincipalType') -notin $knownKinds -and (Test-PostureRowValue $_ 'PrincipalType', 'Role', 'AssignmentType') -and (& $isPrivileged ([string](Get-PostureValue $_ 'Role'))) -ne $false }).Count
        if ($appOtherKind -gt 0) { $appGaps.Add("$(Format-PostureCount $appOtherKind 'assignment of a privileged role is' 'assignments of a privileged role are') held by a kind of principal that is not known here") }
        $appRoles = [System.Collections.Generic.List[object]]::new()
        foreach ($r in @($permanent | Where-Object { [string](Get-PostureValue $_ 'PrincipalType') -in @('servicePrincipal') + @($agentKinds.get_Keys()) -and (Test-PostureRowValue $_ 'Role', 'AssignmentType') })) {
            $appType = [string](Get-PostureValue $r 'PrincipalType')
            $appRoles.Add(@{ agent = $(if ($agentKinds.ContainsKey($appType)) { $agentKinds[$appType] }); id = [string](Get-PostureValue $r 'PrincipalId'); shown = [string](Get-PostureValue $r 'PrincipalName'); role = [string](Get-PostureValue $r 'Role'); roleId = [string](Get-PostureValue $r 'RoleDefinitionId'); group = $null; file = '04-role-assignments-active' })
        }
        # The groups that hold a role that is privileged, or may be, and whether their service principals were read.
        $appMembers = & $load '04-role-holders-service-principals'
        $appSummary = & $load '04-role-holders-service-principals-summary'
        $appGroups = @($permanent | Where-Object { [string](Get-PostureValue $_ 'PrincipalType') -eq 'group' -and (Get-PostureValue $_ 'Role') -and (& $isPrivileged ([string](Get-PostureValue $_ 'Role'))) -ne $false } | ForEach-Object { [string](Get-PostureValue $_ 'PrincipalName') } | Sort-Object -Unique)
        if ($appGroups.Count -gt 0) {
            if ($null -eq $appMembers -or $null -eq $appSummary) { $appGaps.Add("the service principals among the members of $(Format-PostureCount $appGroups.Count 'group that holds' 'groups that hold') a privileged role were not read: this collection is from before TenantKeep read them, or the step that reads them did not run") }
            elseif (-not (Test-PostureValuePresent $appSummary 'ServicePrincipalGroupsNotRead')) { $appGaps.Add('04-role-holders-service-principals-summary.json does not say which groups'' service principals were not read') }
            else {
                $appUnread = @(@(Get-PostureValue $appSummary 'ServicePrincipalGroupsNotRead') | Where-Object { [string]$_ -in $appGroups })
                if ($appUnread.Count -gt 0) { $appGaps.Add("the service principals among the members of $(Format-PostureCount $appUnread.Count 'group that holds' 'groups that hold') a privileged role could not be read") }
            }
        }
        $vagueMember = 0
        foreach ($r in @($appMembers | Where-Object { $_ -and [string](Get-PostureValue $_ 'AssignmentType') -notin 'Eligible', 'Activated' })) {
            if (-not (Test-PostureRowValue $r 'Role', 'AssignmentType')) { $vagueMember++; continue }
            $appRoles.Add(@{ agent = $null; id = [string](Get-PostureValue $r 'ServicePrincipalId'); shown = [string](Get-PostureValue $r 'DisplayName'); role = [string](Get-PostureValue $r 'Role'); roleId = [string](Get-PostureValue $r 'RoleDefinitionId'); group = [string](Get-PostureValue $r 'GroupName'); file = '04-role-holders-service-principals' })
        }
        if ($vagueMember -gt 0) { $appGaps.Add("$(Format-PostureCount $vagueMember 'row of 04-role-holders-service-principals.json does not' 'rows of 04-role-holders-service-principals.json do not') say which role is held, or how") }
        # What is left to judge: a role that is privileged, or may be.
        $appRoles = @($appRoles | Where-Object { (& $isPrivileged $_.role) -ne $false })
        $appRows = $(if ($appRoles.Count -gt 0) { Find-PostureEvidenceRow -Folder $Evidence -Name '10-service-principals' -Key 'Id' -Value @($appRoles | ForEach-Object { $_.id } | Where-Object { $_ } | Sort-Object -Unique) } else { @{} })
        if ($null -eq $appRows) { $appGaps.Add('10-service-principals.json was not collected, so whose applications hold a privileged role is not known') }
        $appFound = [System.Collections.Generic.List[object]]::new(); $appSync = [System.Collections.Generic.List[string]]::new(); $appUnsure = [System.Collections.Generic.List[string]]::new(); $appUnclassified = [System.Collections.Generic.List[string]]::new()
        $appSeen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($h in $appRoles) {
            if (-not $h.id) { $appGaps.Add("a row of $($h.file).json does not say which service principal holds the role"); continue }
            if ($null -eq $appRows) { continue }
            $sp = $(if ($appRows.ContainsKey($h.id)) { $appRows[$h.id] })
            $spName = [string](Get-PostureValue $sp 'DisplayName'); if (-not $spName) { $spName = $(if ($h.shown) { $h.shown } else { $h.id }) }
            # A name with no id: the built-in role, or a custom role of that name.
            if (-not $h.roleId -and $h.role -in $syncRoles.get_Values()) { $appGaps.Add("an assignment of $($h.role) to an application does not carry the role's id, so whether it is the built-in role is not known"); continue }
            $owner = [string](Get-PostureValue $sp 'AppOwnerOrganizationId'); $type = [string](Get-PostureValue $sp 'ServicePrincipalType')
            $own = Test-PostureTrue (Get-PostureValue $sp 'HomeTenantApp')
            $kind = $(if ($type -eq 'ManagedIdentity') { 'managed identity' }
                elseif ($own) { 'application' }
                elseif ($owner -eq 'f8cdef31-a31e-4b4a-93e4-5f571e91255a') { if ($type) { 'microsoft' } }
                elseif ($owner) { if (Test-PostureRowValue $sp 'HomeTenantApp') { 'application published by another organisation' } else { 'application' } })
            if ($kind -eq 'microsoft') { continue }
            if ($h.roleId -and $syncRoles.ContainsKey($h.roleId)) { if (-not $appSync.Contains($h.id)) { $appSync.Add($h.id) }; continue }
            if ((& $isPrivileged $h.role) -ne $true) { $appUnclassified.Add($h.role); continue }
            if (-not $kind) { $appUnsure.Add($spName); continue }
            $agent = $(if ($h.agent) { $h.agent } elseif ($agentKind.ContainsKey($h.id)) { $agentKind[$h.id] })
            if ($agent) { $kind = $kind -replace '^application', $agent }
            if ($appSeen.Add("$($h.id)|$($h.role)")) { $appFound.Add([ordered]@{ name = "${spName}: $($h.role)"; detail = "$kind, $(if ($h.group) { 'through a group' } else { 'permanent' })" }) }
        }
        if ($appUnsure.Count -gt 0) { $appGaps.Add("10-service-principals.json does not say whose application $(Format-PostureCount $appUnsure.Count 'holder of a privileged role is' 'holders of a privileged role are')") }
        $facts.applicationsWithPrivilegedRoles = $appFound.Count
        $affected.applicationsWithPrivilegedRoles = @($appFound | Sort-Object { $_.name })
        if ($appGaps.Count -gt 0) {
            $appGap = @($appGaps | Select-Object -Unique) -join '; '
            if ($appFound.Count -gt 0) { $notes['ID-080'] = "Judged on the applications that were read; $appGap." }
            else { $notEvaluated['ID-080'] = "No application with a permanent privileged role among those that were read, but $appGap. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        }
        & $privilegeVerdict 'ID-080' $appFound.Count $appUnclassified.ToArray() 'application with a permanent privileged role'
        & $needsMarked 'ID-080' 'applicationsWithPrivilegedRoles' $appFound.Count 'application with a permanent privileged role'
        if ($notEvaluated.Contains('ID-080')) { $facts.applicationsWithPrivilegedRoles = $null }
        elseif ($appSync.Count -gt 0) { $reasons['ID-080'] = "$(if ($appFound.Count -gt 0) { "$(Format-PostureCount $appFound.Count 'permanent privileged role held by an application' 'permanent privileged roles held by applications'). " })$(if ($appSync.Count -eq 1) { '1 application left out: it holds' } else { "$($appSync.Count) applications left out: they hold" }) a directory synchronization role, which is Entra Connect's own. See in Entra, Roles and admins, that each is its application." }

        # ID-057 (CISA's MS.AAD.7.2): no more Global Administrators than holders of a narrower privileged role. People
        # only, as CISA's policy counts users and ScubaGear v2.0.0 reads only its privileged users (it sets service
        # principals apart before 7.2 is judged): everyone who holds a role however it is held (directly, as eligible,
        # through a group, activated), and someone who holds Global Administrator and a narrower role once, as a Global
        # Administrator. thresholds.maxGlobalAdminRatio is how many Global Administrators each narrower holder allows
        # (CISA's is 1); thresholds.narrowerRoleList 'privileged' (the default) takes the catalog's privileged roles as
        # the narrower ones, 'cisa' the eight CISA names.
        # Two places this may count more narrower holders than ScubaGear does (verify, on a tenant that has them): a
        # role assigned for an administrative unit only, which ScubaGear's read of directoryRoles/{id}/members probably
        # leaves out, and an owner PIM for Groups lets someone become (EligibleOwner), whom ScubaGear skips.
        $narrowerRoles = @(& $roleList 'narrowerRoleList' | Where-Object { $_ -ne 'Global Administrator' })
        $ratio = 0.0
        $ratioRead = [double]::TryParse([string]$t.maxGlobalAdminRatio, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref] $ratio) -and $ratio -ge 0 -and [double]::IsFinite($ratio)
        $gaHolders = [System.Collections.Generic.List[object]]::new(); $narrowerCount = 0
        foreach ($person in $holders.people.get_Values()) {
            $held = @($person.roles | ForEach-Object { [string]$_.role })
            if ('Global Administrator' -in $held) {
                $how = @($person.roles | Where-Object { $_.role -eq 'Global Administrator' } | ForEach-Object { if ($_.groupName) { "through the group $($_.groupName)" } else { [string]$_.held } } | Sort-Object -Unique) -join ', '
                $gaHolders.Add([ordered]@{ name = $(if ($person.name) { [string]$person.name } else { [string]$person.upn }); detail = "user $($person.upn), $how" })
            }
            elseif (@($held | Where-Object { $_ -in $narrowerRoles }).Count -gt 0) { $narrowerCount++ }
        }
        $facts.globalAdminHolders = $gaHolders.Count
        $facts.narrowerRoleHolders = $narrowerCount
        $affected.globalAdminHolders = @($gaHolders | Sort-Object { $_.name })
        $facts.globalAdminsBeyondRatio = $(if ($ratioRead) { [int][Math]::Max(0, [Math]::Ceiling($gaHolders.Count - $ratio * $narrowerCount)) } else { $null })
        if (-not $ratioRead) { $notEvaluated['ID-057'] = "The threshold maxGlobalAdminRatio is set to '$($t.maxGlobalAdminRatio)', which is not a finite number of 0 or more. Correct it in the baseline or the profile." }
        elseif (-not $notEvaluated.Contains('ID-057')) {
            if ($gaHolders.Count -eq 0) {
                # Every tenant has a Global Administrator, so none among the holders read says the role files are not whole,
                # not that the tenant passes (0 against 0 would).
                $notEvaluated['ID-057'] = "No Global Administrator among the role holders that were read, and every tenant has one, so who holds the roles is not known. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))."
            }
            else {
                # A group whose people are unknown, or eligible holders not read, can move either count. A result stands
                # only when what is unknown can push it no further the other way: more Global Administrators can only
                # deepen a failure, more narrower holders only firm up a pass.
                $gapGa = Get-PostureRoleHolderGap -Holder $holders -Role 'Global Administrator'
                $gapNarrow = Get-PostureRoleHolderGap -Holder $holders -Role $narrowerRoles
                $eligibleGap = & $eligibleUnread
                $failing = $facts.globalAdminsBeyondRatio -gt 0
                $against = $(if ($failing) { $gapNarrow } else { $gapGa })
                $along = $(if ($failing) { $gapGa } else { $gapNarrow })
                if ($against -or $eligibleGap) {
                    $gap = @(@(Get-PostureRoleHolderGap -Holder $holders -Role (@('Global Administrator') + $narrowerRoles)) + @($eligibleGap) | Where-Object { $_ }) -join '; '
                    $notEvaluated['ID-057'] = "$(Format-PostureCount $gaHolders.Count 'Global Administrator' 'Global Administrators') and $(Format-PostureCount $narrowerCount 'holder' 'holders') of a narrower role among the role holders that were read, but $gap. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))."
                }
                elseif ($along) { $notes['ID-057'] = "Judged on the role holders that were read; $along." }
            }
        }

        # ID-058 (CISA's MS.AAD.7.5): no active assignment to a privileged role made outside PIM. An assignment made
        # through PIM has a start time in its schedule instance, and one made directly (the role's page without PIM,
        # PowerShell, the roleAssignments API) has none: CISA's instructions read a Start time of "-" among the active
        # assignments as made outside PIM, and ScubaGear fails a role with an assignment whose StartDateTime is null
        # (verify on a live tenant that Graph sends null there). Plain role assignments, which the collection reads
        # when PIM is refused, have no start time at all, so only a run that read from PIM can answer.
        # thresholds.pimRoleList: 'privileged' (the default), the catalog's privileged roles; 'cisa', CISA's eight.
        $pimRoles = @(& $roleList 'pimRoleList')
        $facts.privilegedAssignedOutsidePim = $null
        if ($summarySource -eq 'roleAssignments') { $notEvaluated['ID-058'] = "The role assignments were read as plain role assignments because PIM was refused, and those have no start time, so an assignment made outside PIM cannot be told from one made in it. Collect Entra again once PIM can be read ($(Get-PostureResumeCommand -Collector Entra))." }
        elseif ($summarySource -ne 'pim') { $notEvaluated['ID-058'] = "04-role-assignments-summary.json does not say the assignments were read from PIM, so their start times cannot be relied on. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        else {
            $rows = @($active | Where-Object { $_ })
            $unsaid = @($rows | Where-Object { -not (Test-PostureRowValue $_ 'Role') -or ((Get-PostureValue $_ 'Role') -in $pimRoles -and -not (Test-PostureValuePresent $_ 'StartDateTime')) })
            $outsidePim = @($rows | Where-Object { (Get-PostureValue $_ 'Role') -in $pimRoles -and (Test-PostureValuePresent $_ 'StartDateTime') -and -not [string](Get-PostureValue $_ 'StartDateTime') })
            $facts.privilegedAssignedOutsidePim = $outsidePim.Count
            $affected.privilegedAssignedOutsidePim = @($outsidePim | ForEach-Object {
                    $type = [string](Get-PostureValue $_ 'PrincipalType'); $upn = [string](Get-PostureValue $_ 'PrincipalUpn')
                    [ordered]@{ name = "$((Get-PostureValue $_ 'PrincipalName')): $((Get-PostureValue $_ 'Role'))"; detail = "$type$(if ($upn) { " $upn" }), assigned outside PIM: the assignment has no start time" }
                })
            if ($unsaid.Count -gt 0) {
                $what = "$(Format-PostureCount $unsaid.Count 'row of 04-role-assignments-active.json does not say which role it assigns' 'rows of 04-role-assignments-active.json do not say which role they assign') or when the assignment starts"
                if ($outsidePim.Count -gt 0) { $notes['ID-058'] = "Judged on the assignments that say when they start; $what." }
                else { $notEvaluated['ID-058'] = "No privileged role assigned outside PIM among the assignments that say when they start, but $what. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
            }
        }

        # ID-059 (Maester's MT.1029): nobody who holds a privileged role has gone without signing in for longer than
        # thresholds.staleAdminDays. Maester reads PIM's alert on stale accounts in a privileged role
        # (identityGovernance/roleManagementAlerts), which this module does not read; the same question is asked here of the role holders' last sign-ins, which the users
        # read already carries. The window is 90 days, the collector's stale window, as the alert's own number of
        # days is a setting of the tenant's that is not read (verify the alert's default). Every holder of a privileged
        # role counts, eligible and through a group included (verify that the alert counts eligible holders), and the
        # break-glass accounts are left out as Maester leaves them out. The later of the interactive and
        # non-interactive sign-in counts: an account that signs in without a person is still in use (verify that the
        # PIM alert counts both). There and empty is an account that never signed in (as ID-012 reads it), stale once
        # the account is older than the window; not there is a row that cannot say. Both dates are attempts, and
        # somebody guessing at an account is not its use, so the last sign-in that succeeded decides (as GV-001 reads
        # it). A list with no success on record for any administrator does not say that nobody signed in, and a recent
        # attempt in a list made before the column was kept says nothing either way (ID-012 reads it so).
        $staleDays = 0
        $facts.privilegedHoldersStale = $null
        if (-not ([int]::TryParse([string]$t.staleAdminDays, [ref] $staleDays) -and $staleDays -gt 0)) { $notEvaluated['ID-059'] = "The threshold staleAdminDays is set to '$($t.staleAdminDays)', which is not a whole number of days above 0. Correct it in the baseline or the profile." }
        elseif ($null -eq $usersSummary) { & $missing 'ID-059' '06-users-summary' }
        elseif ((& $v $usersSummary 'SignInActivityAvailable') -ne $true) { $notEvaluated['ID-059'] = 'Sign-in activity was not collected (AuditLog.Read.All and Entra ID P1), or the users summary does not say whether it was, so when an administrator last signed in is not known.' }
        elseif ($null -eq $adminRows) { & $missing 'ID-059' '06-users-admins' }
        else {
            $staleCutoff = $AsOf.AddDays(-$staleDays)
            $staleHolders = [System.Collections.Generic.List[object]]::new(); $signInUnknown = [System.Collections.Generic.List[string]]::new()
            # The roles of holders who would be stale, or whose last sign-in is not known, and whose privilege is unknown.
            $staleUnknownRoles = [System.Collections.Generic.List[string]]::new()
            # The year 1 is no date, as for a guest (Get-PostureGuestActivity).
            $when = { param($Row, [string] $Name) $x = Get-PostureValue $Row $Name; if ($x) { $d = ConvertTo-PostureUtcDateTime $x; if ($d -and $d.Year -gt 1) { $d } } }
            $anySuccess = @($usersByUpn.get_Values() | Where-Object { & $when $_ 'LastSuccessfulSignIn' }).Count -gt 0
            $noSuccessKept = 0
            # A row that does not hold the last success at all, which only a collection made with this version settles.
            $successNotHeld = $false
            foreach ($person in $holders.people.get_Values()) {
                $roleNames = @($person.roles | ForEach-Object { [string]$_.role } | Sort-Object -Unique)
                $held = @($roleNames | Where-Object { (& $isPrivileged $_) -eq $true })
                $maybe = @($roleNames | Where-Object { $null -eq (& $isPrivileged $_) })
                if (($held.Count -eq 0 -and $maybe.Count -eq 0) -or (& $isBreakGlassUser $person.upn $person.name)) { continue }
                # Someone who holds only roles of unknown privilege is not a holder of a privileged role, nor known not
                # to be one: when they would count, their roles are named instead.
                $unknownOnly = $held.Count -eq 0
                $row = $(if ($usersByUpn.ContainsKey([string]$person.upn)) { $usersByUpn[[string]$person.upn] })
                if (-not $row -or -not (Test-PostureValuePresent $row 'LastInteractiveSignIn')) { if ($unknownOnly) { $staleUnknownRoles.AddRange([string[]]$maybe) } else { $signInUnknown.Add([string]$person.upn) }; continue }
                $success = & $when $row 'LastSuccessfulSignIn'
                if ($success -and $success -ge $staleCutoff) { continue }
                $interactive = & $when $row 'LastInteractiveSignIn'
                if (-not (Test-PostureValuePresent $row 'LastNonInteractiveSignIn')) { if ($unknownOnly) { $staleUnknownRoles.AddRange([string[]]$maybe) } else { $signInUnknown.Add([string]$person.upn) }; continue }
                $other = & $when $row 'LastNonInteractiveSignIn'
                $last = @(@($interactive, $other) | Where-Object { $_ } | Sort-Object -Descending | Select-Object -First 1)
                # An attempt within the window that the row does not say succeeded.
                $tried = $last.Count -gt 0 -and $last[0] -ge $staleCutoff
                if ($last.Count -eq 0 -and $success) { $last = @($success) }
                $created = $null
                if ($last.Count -eq 0 -or ($tried -and -not $success)) {
                    $created = & $when $row 'CreatedDateTime'
                    if (-not $created) { if ($unknownOnly) { $staleUnknownRoles.AddRange([string[]]$maybe) } else { $signInUnknown.Add([string]$person.upn) }; continue }
                    if ($created -ge $staleCutoff) { continue }
                }
                if ($tried -and -not (Test-PostureValuePresent $row 'LastSuccessfulSignIn')) { if ($unknownOnly) { $staleUnknownRoles.AddRange([string[]]$maybe) } else { $signInUnknown.Add([string]$person.upn); $successNotHeld = $true }; continue }
                if ($tried -and -not $success -and -not $anySuccess) { if ($unknownOnly) { $staleUnknownRoles.AddRange([string[]]$maybe) } else { $noSuccessKept++ }; continue }
                if ($unknownOnly) { $staleUnknownRoles.AddRange([string[]]$maybe); continue }
                $detail = $(
                    if ($tried -and $success) { "last successful sign-in $($success.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture)), more than $staleDays days ago; an attempt since did not succeed" }
                    elseif ($tried) { "no successful sign-in on record, and the account was created $($created.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture))" }
                    elseif ($last.Count) { "last sign-in $($last[0].ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture)), more than $staleDays days ago" }
                    else { "never signed in, and the account was created $($created.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture))" }
                )
                $staleHolders.Add([ordered]@{
                        name   = $(if ($person.name) { [string]$person.name } else { [string]$person.upn })
                        detail = "$($person.upn), $($held -join ', '); $detail"
                    })
            }
            $facts.privilegedHoldersStale = $staleHolders.Count
            $affected.privilegedHoldersStale = @($staleHolders | Sort-Object { $_.name })
            # Someone whose sign-in is not known, or a group whose people were not read, could be stale: a stale holder
            # found is a finding all the same, and none found is no answer.
            $gaps = @(@(
                    $(if ($signInUnknown.Count) { "$(Format-PostureCount $signInUnknown.Count 'holder has' 'holders have') no row in the users file, or a row that does not say when they last signed in, with success or at all, or, never having signed in, when the account was created: $(@($signInUnknown | Sort-Object | Select-Object -First 5) -join ', ')$(if ($signInUnknown.Count -gt 5) { " and $($signInUnknown.Count - 5) more" })" })
                    $(if ($noSuccessKept) { "$(Format-PostureCount $noSuccessKept 'holder has' 'holders have') attempts to sign in within $staleDays days, and no successful sign-in is on record for any administrator" })
                    (Get-PostureRoleHolderGap -Holder $holders -Role $privileged)
                    (& $eligibleUnread)
                ) | Where-Object { $_ })
            $collectAgain = "Collect Entra again$(if ($successNotHeld) { ' with this version' }) ($(Get-PostureResumeCommand -Collector Entra))$(if ($successNotHeld) { ', which keeps the last sign-in that succeeded' })."
            if ($gaps.Count -gt 0 -and $staleHolders.Count -gt 0) { $notes['ID-059'] = "Judged on the holders whose last sign-in is known; $($gaps -join '; ').$(if ($successNotHeld) { " $collectAgain" })" }
            elseif ($gaps.Count -gt 0) { $notEvaluated['ID-059'] = "No holder of a privileged role inactive beyond $staleDays days among those whose last sign-in is known, but $($gaps -join '; '). $collectAgain" }
            & $privilegeVerdict 'ID-059' $staleHolders.Count $staleUnknownRoles.ToArray() "holder of a privileged role inactive beyond $staleDays days"
            & $needsMarked 'ID-059' 'privilegedHoldersStale' $staleHolders.Count "holder of a privileged role inactive beyond $staleDays days"
        }

        # ID-063 (Microsoft's Zero Trust Assessment 21812): no more than eight Global Administrators, however the role is
        # held. Microsoft's test (release 3.1.0) counts, each once, the users and service principals assigned the role
        # or eligible for it (eligible only where the tenant has Entra ID P2), and the users and service principals
        # among the direct members of each group assigned or eligible for it; it reads no one PIM for Groups lets join a
        # group. Here: every person who holds the role (04-role-holders: directly, as eligible, through a group,
        # activated, and someone PIM for Groups lets join a group, whom Microsoft leaves out), every service principal
        # assigned or eligible directly, and every service principal among the members of a group that holds it
        # (04-role-holders-service-principals, members of nested groups included, though a role-assignable group cannot
        # hold another (verify)). Counted on the same tenant, the number is never lower than Microsoft's.
        # thresholds.maxGlobalAdminsAnyHold is the most allowed (Microsoft's is eight).
        $gaPrincipals = @(@($active) + @($eligible) | Where-Object { $_ -and (Get-PostureValue $_ 'Role') -eq 'Global Administrator' -and (Test-PostureRowValue $_ 'PrincipalType') -and (Get-PostureValue $_ 'PrincipalType') -notin 'user', 'group' })
        $gaSp = [ordered]@{}
        foreach ($p in $gaPrincipals) {
            $spKey = [string](Get-PostureValue $p 'PrincipalId'); if (-not $spKey) { $spKey = "$((Get-PostureValue $p 'PrincipalName'))|$((Get-PostureValue $p 'PrincipalType'))" }
            if (-not $gaSp.Contains($spKey)) { $gaSp[$spKey] = [ordered]@{ name = "$((Get-PostureValue $p 'PrincipalName'))"; detail = "$((Get-PostureValue $p 'PrincipalType')) ($((Get-PostureValue $p 'AssignmentType')))" } }
        }
        # The groups that hold Global Administrator, and whether the service principals among their members were read.
        $gaGroups = @(@($active) + @($eligible) | Where-Object { $_ -and (Get-PostureValue $_ 'Role') -eq 'Global Administrator' -and (Get-PostureValue $_ 'PrincipalType') -eq 'group' } | ForEach-Object { [string](Get-PostureValue $_ 'PrincipalName') } | Sort-Object -Unique)
        # The Role group service principals step writes the rows and a summary naming each group it could not read. A
        # collection from before that step has neither; a summary that does not carry the list does not say.
        $spMembers = & $load '04-role-holders-service-principals'
        $spSummary = & $load '04-role-holders-service-principals-summary'
        $spGapOf = {
            param([string[]] $Groups)
            if (@($Groups | Where-Object { $_ }).Count -eq 0) { return }
            if ($null -eq $spMembers -or $null -eq $spSummary) { return "the service principals among the members of $(Format-PostureCount @($Groups).Count 'group that holds' 'groups that hold') Global Administrator were not read: this collection is from before TenantKeep read them, or the step that reads them did not run" }
            if (-not (Test-PostureValuePresent $spSummary 'ServicePrincipalGroupsNotRead')) { return '04-role-holders-service-principals-summary.json does not say which groups'' service principals were not read' }
            $spUnread = @(@(Get-PostureValue $spSummary 'ServicePrincipalGroupsNotRead') | Where-Object { [string]$_ -in $Groups })
            if ($spUnread.Count -gt 0) { return "the service principals among the members of $(Format-PostureCount $spUnread.Count 'group that holds' 'groups that hold') Global Administrator could not be read ($(@($spUnread | Select-Object -First 5) -join ', '))" }
        }
        $spGap = & $spGapOf $gaGroups
        # A row that does not say its role could be a Global Administrator, so it is a gap, as a row that does not say
        # which service principal it is. Each kind of gap is said once, however many rows have it.
        $spRowGaps = [System.Collections.Generic.List[string]]::new()
        # An eligible assignment that does not say what holds it, or which role, could be an application's or a person's.
        # The active ones that do not are unknown above ($vague).
        $vagueEligible = @($eligible | Where-Object { $_ -and -not (Test-PostureRowValue $_ 'PrincipalType', 'Role') -and [string](Get-PostureValue $_ 'Role') -in 'Global Administrator', '' }).Count
        if ($vagueEligible -gt 0) { $spRowGaps.Add("$(Format-PostureCount $vagueEligible 'eligible assignment does not' 'eligible assignments do not') say what holds the role, or which role") }
        foreach ($r in @($spMembers | Where-Object { $_ })) {
            $spRole = [string](Get-PostureValue $r 'Role')
            if (-not $spRole) { $spRowGaps.Add('a row of 04-role-holders-service-principals.json does not say which role it holds'); continue }
            if ($spRole -ne 'Global Administrator') { continue }
            $spKey = [string](Get-PostureValue $r 'ServicePrincipalId')
            if (-not $spKey) { $spRowGaps.Add('a row of 04-role-holders-service-principals.json does not say which service principal it is'); continue }
            if (-not $gaSp.Contains($spKey)) { $gaSp[$spKey] = [ordered]@{ name = "$((Get-PostureValue $r 'DisplayName'))"; detail = "service principal, through the group $((Get-PostureValue $r 'GroupName'))" } }
        }
        if ($spRowGaps.Count -gt 0) { $spGap = @(@($spGap) + @($spRowGaps | Select-Object -Unique) | Where-Object { $_ }) -join '; ' }
        # ID-007 also counts a service principal that holds Global Administrator as a member of a group assigned it:
        # a member of the group holds the role as much as one assigned it. An eligible assignment, direct or to a
        # group, is not holding the role, and is left out (ID-063 counts those).
        $directSp = @($spRoles | Where-Object { (Get-PostureValue $_ 'Role') -eq 'Global Administrator' } | ForEach-Object { [string](Get-PostureValue $_ 'PrincipalId') })
        $groupSp = [ordered]@{}; $sp7Gaps = [System.Collections.Generic.List[string]]::new()
        foreach ($r in @($spMembers | Where-Object { $_ -and [string](Get-PostureValue $_ 'Role') -in 'Global Administrator', '' })) {
            if (-not (Test-PostureRowValue $r 'Role', 'ServicePrincipalId', 'Held', 'AssignmentType')) { $sp7Gaps.Add('a row of 04-role-holders-service-principals.json does not say which service principal it is, which role it holds, or how'); continue }
            if ((Get-PostureValue $r 'Held') -ne 'Group' -or (Get-PostureValue $r 'AssignmentType') -eq 'Activated') { continue }
            $spKey = [string](Get-PostureValue $r 'ServicePrincipalId')
            if ($spKey -in $directSp -or $groupSp.Contains($spKey)) { continue }
            $groupSp[$spKey] = [ordered]@{ name = "$((Get-PostureValue $r 'DisplayName')): Global Administrator"; detail = "service principal holding a directory role through the group $((Get-PostureValue $r 'GroupName'))" }
        }
        $facts.servicePrincipalsWithGlobalAdmin += $groupSp.get_Count()
        $affected.servicePrincipalsWithRoles = @(@($affected.servicePrincipalsWithRoles) + @($groupSp.get_Values()))
        $standingGaGroups = @($permanent | Where-Object { (Get-PostureValue $_ 'Role') -eq 'Global Administrator' -and (Get-PostureValue $_ 'PrincipalType') -eq 'group' } | ForEach-Object { [string](Get-PostureValue $_ 'PrincipalName') } | Sort-Object -Unique)
        $sp7Gap = @(@(& $spGapOf $standingGaGroups) + @($sp7Gaps | Select-Object -Unique) | Where-Object { $_ }) -join '; '
        if ($sp7Gap -and $facts.servicePrincipalsWithGlobalAdmin -gt 0) { & $addNote 'ID-007' "Judged on the service principals that were read; $sp7Gap." }
        elseif ($sp7Gap -and -not $notEvaluated.Contains('ID-007')) { $notEvaluated['ID-007'] = "No service principal holds Global Administrator among those that were read, but $sp7Gap. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        # ID-001 (CISA's MS.AAD.7.1; Microsoft's best practices page, 2026-06-01: "fewer than five people"): everyone who
        # holds the role, eligible and through a group included, and every service principal ID-063 counts, assigned,
        # eligible or in a group that holds it; and at least two people who hold it for good, as Microsoft asks of the
        # emergency accounts. Whether ScubaGear counts people only is not known here (verify), so the upper end counts
        # both and the lower end people alone: each fails wherever either count would.
        $facts.globalAdminsStandingPeople = $gaPeople.Count
        $facts.globalAdminsHeld = $gaHolders.Count + $gaSp.get_Count()
        $affected.globalAdminsHeld = @(@($gaHolders) + @($gaSp.get_Values()))
        # Unread holders can only add: over the limit already is a finding. Too few for good is one when everybody who
        # holds the role now was read, whoever else is eligible. Anything else with a gap has no answer.
        $heldGap = @(@(Get-PostureRoleHolderGap -Holder $holders -Role 'Global Administrator') + @(& $eligibleUnread) + @($spGap) | Where-Object { $_ }) -join '; '
        if ($notEvaluated.Contains('ID-001')) { $facts.globalAdminsHeld = $null }
        elseif ($facts.globalAdminsHeld -eq 0) { $notEvaluated['ID-001'] = "No Global Administrator among the role holders that were read, and every tenant has one, so who holds the role is not known. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))."; $facts.globalAdmins = $null }
        elseif ($heldGap -and $facts.globalAdminsHeld -gt [int]$t.maxGlobalAdmins) { $notes['ID-001'] = "At least $($facts.globalAdminsHeld): $heldGap." }
        elseif ($heldGap -and ($gaGap -or $facts.globalAdminsStandingPeople -ge [int]$t.minGlobalAdmins)) { $notEvaluated['ID-001'] = "$(Format-PostureCount $facts.globalAdminsHeld 'Global Administrator' 'Global Administrators') among the role holders that were read, but $heldGap, so the number is not known. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        elseif ($heldGap) { $notes['ID-001'] = "$($facts.globalAdminsStandingPeople) hold the role for good; $heldGap." }
        $facts.globalAdminsAnyHold = $gaHolders.Count + $gaSp.get_Count()
        $affected.globalAdminsAnyHold = @(@($gaHolders) + @($gaSp.get_Values()) | Sort-Object { $_.name })
        $maxAny = 0
        if (-not [int]::TryParse([string]$t.maxGlobalAdminsAnyHold, [ref] $maxAny) -or $maxAny -lt 1) {
            $notEvaluated['ID-063'] = "The threshold maxGlobalAdminsAnyHold is set to '$($t.maxGlobalAdminsAnyHold)', which is not a whole number of 1 or more. Correct it in the baseline or the profile."
            $facts.globalAdminsAnyHold = $null
        }
        elseif (-not $notEvaluated.Contains('ID-063')) {
            # A group whose people are unread, or eligible holders not read, can only add to the count: over the limit
            # already is a finding, anything else has no answer. Every tenant has a Global Administrator, so none read
            # says the role files are not whole.
            $anyGap = @(@(Get-PostureRoleHolderGap -Holder $holders -Role 'Global Administrator') + @(& $eligibleUnread) + @($spGap) | Where-Object { $_ }) -join '; '
            if ($facts.globalAdminsAnyHold -eq 0) {
                $notEvaluated['ID-063'] = "No Global Administrator among the role holders that were read, and every tenant has one, so who holds the role is not known. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))."
                $facts.globalAdminsAnyHold = $null
            }
            elseif ($anyGap -and $facts.globalAdminsAnyHold -gt $maxAny) { $notes['ID-063'] = "At least $($facts.globalAdminsAnyHold): $anyGap." }
            elseif ($anyGap) {
                $notEvaluated['ID-063'] = "$(Format-PostureCount $facts.globalAdminsAnyHold 'Global Administrator' 'Global Administrators') among the role holders that were read, but $anyGap, so the number is not known. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))."
                $facts.globalAdminsAnyHold = $null
            }
        }

        # ID-061 (Microsoft's Zero Trust Assessment 21813): Global Administrators are less than half of the people who
        # hold a role Entra marks privileged. Microsoft's test (release 3.1.0) counts each user once among the Global
        # Administrators and once among the holders of another privileged role, a user who holds both in each, from
        # the active and eligible assignments and the members of the groups that hold them; it passes under 30 per
        # cent, asks for a look from 30 to under 50, and fails from 50 (rounded to two places, as here). Here a Global
        # Administrator is counted however the role is held, someone PIM for Groups lets join a group included; among
        # the others that one is left out, as Microsoft's test reads a group's members only (verify). Both lean the
        # same way: the share can only come out higher than Microsoft's. Only the roles Entra marks count among the
        # others, never the sixteen of the catalog's list: a role on the list Entra does not mark would lower the share.
        # thresholds.maxGlobalAdminSharePercent is the share at which the check fails (Microsoft's is 50).
        $limit = 0.0
        $facts.globalAdminSharePercent = $null
        $limitRead = [double]::TryParse([string]$t.maxGlobalAdminSharePercent, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref] $limit) -and $limit -gt 0 -and $limit -le 100
        if (-not $limitRead) { $notEvaluated['ID-061'] = "The threshold maxGlobalAdminSharePercent is set to '$($t.maxGlobalAdminSharePercent)', which is not a number above 0 and up to 100. Correct it in the baseline or the profile." }
        elseif ($privilege.source -ne 'definitions') { & $missing 'ID-061' '04-role-privilege' }
        elseif (-not $notEvaluated.Contains('ID-061')) {
            $gaCount = 0; $otherCount = 0
            $unknownRoles = [System.Collections.Generic.List[string]]::new(); $membershipUnknown = [System.Collections.Generic.List[string]]::new()
            $shareRows = [System.Collections.Generic.List[object]]::new()
            foreach ($person in $holders.people.get_Values()) {
                $isGa = $false; $others = [System.Collections.Generic.List[string]]::new()
                foreach ($r in @($person.roles)) {
                    if ([string]$r.role -eq 'Global Administrator') { $isGa = $true; continue }
                    if ([string]$r.membership -in 'EligibleMember', 'EligibleOwner') { continue }
                    # Held through a group as eligible with no kind of membership said: a member of a group eligible
                    # for the role counts, someone who can join it does not, so which it is is not known.
                    if ([string]$r.held -eq 'EligibleGroup' -and [string]$r.membership -ne 'Member') { if (-not $privilege.unmarked.Contains([string]$r.role)) { $membershipUnknown.Add([string]$person.upn) }; continue }
                    if ($privilege.marked.Contains([string]$r.role)) { $others.Add([string]$r.role) }
                    elseif (-not $privilege.unmarked.Contains([string]$r.role)) { $unknownRoles.Add([string]$r.role) }
                }
                if ($isGa) { $gaCount++ }
                if ($others.Count -gt 0) { $otherCount++ }
                if ($isGa) { $shareRows.Add([ordered]@{ name = $(if ($person.name) { [string]$person.name } else { [string]$person.upn }); detail = "Global Administrator, user $($person.upn)$(if ($others.Count) { "; also $(@($others | Sort-Object -Unique) -join ', ')" })" }) }
            }
            $facts.globalAdminsAmongPrivileged = $gaCount
            $facts.otherPrivilegedRoleHolders = $otherCount
            $affected.globalAdminSharePercent = @($shareRows | Sort-Object { $_.name })
            if ($gaCount -eq 0) {
                # Every tenant has a Global Administrator, so none among the holders read says the role files are not whole.
                $notEvaluated['ID-061'] = "No Global Administrator among the role holders that were read, and every tenant has one, so who holds the roles is not known. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))."
            }
            else {
                $facts.globalAdminSharePercent = [math]::Round(100.0 * $gaCount / ($gaCount + $otherCount), 2)
                # What is unknown can move the share one way only. More Global Administrators can only raise it, more
                # holders of other roles (unread group members, roles Entra does not classify) only lower it.
                $failing = $facts.globalAdminSharePercent -ge $limit
                # The other roles that count: those Entra marks, and, since an unread group could hold one, those the
                # file does not classify. The catalog's list does not settle a role here, as it does for
                # $unclassified: this check counts only what Entra marks.
                $groupRoles = @($holders.unread | ForEach-Object { $_.roles } | ForEach-Object { [string]$_.role } | Where-Object { $_ -and -not $privilege.unmarked.Contains($_) })
                $otherRoles = @(@($privilege.marked) + $groupRoles | Where-Object { $_ -ne 'Global Administrator' } | Sort-Object -Unique)
                $gapGa = Get-PostureRoleHolderGap -Holder $holders -Role 'Global Administrator'
                $memberGap = $(if ($membershipUnknown.Count) { $m = @($membershipUnknown | Sort-Object -Unique); "$(if ($m.Count -eq 1) { '1 holder of a role through a group eligible for it has rows of 04-role-holders.json that do not say whether the holder is a member of the group or can join it' } else { "$($m.Count) holders of a role through a group eligible for it have rows of 04-role-holders.json that do not say whether they are members of the group or can join it" }) ($(@($m | Select-Object -First 5) -join ', ')$(if ($m.Count -gt 5) { " and $($m.Count - 5) more" }))" })
                $unknownHeld = @($unknownRoles | Where-Object { $_ } | Sort-Object -Unique)
                $roleGap = $(if ($unknownHeld.Count) { "04-role-privilege.json does not say whether Entra marks $(Format-PostureCount $unknownHeld.Count 'role' 'roles') held here privileged ($(@($unknownHeld | Select-Object -First 5) -join ', ')$(if ($unknownHeld.Count -gt 5) { " and $($unknownHeld.Count - 5) more" }))" })
                $gapOther = @(@(Get-PostureRoleHolderGap -Holder $holders -Role $otherRoles) + @($roleGap) + @($memberGap) | Where-Object { $_ }) -join '; '
                $eligibleGap = & $eligibleUnread
                $against = $(if ($failing) { $gapOther } else { $gapGa })
                $along = $(if ($failing) { $gapGa } else { $gapOther })
                if ($against -or $eligibleGap) {
                    $gap = @(@($against) + @($eligibleGap) | Where-Object { $_ }) -join '; '
                    $notEvaluated['ID-061'] = "$(Format-PostureCount $gaCount 'Global Administrator' 'Global Administrators') and $(Format-PostureCount $otherCount 'holder' 'holders') of another privileged role among the role holders that were read ($($facts.globalAdminSharePercent) per cent), but $gap. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))."
                    $facts.globalAdminSharePercent = $null
                }
                elseif ($along) { & $addNote 'ID-061' "Judged on the role holders that were read; $along." }
            }
        }

        # ID-062 (Microsoft's Zero Trust Assessment 22128): no guest holds a privileged role, however it is held:
        # directly, as eligible, through a group, or as someone PIM for Groups lets join one. Microsoft's test fails a
        # guest (userType Guest) in any role Entra marks privileged; here the catalog's sixteen count too, and the Control Plane roles (Test-PostureControlPlaneRole, for Maester's
        # MT.1025, which fails a guest assigned one, activated or not), known by their ids. Whether a
        # holder is a guest comes from their row in 06-users-admins; a holder with no row, or a row that does not say,
        # is unknown.
        $facts.guestsWithPrivilegedRoles = $null
        if ($null -eq $adminRows) { & $missing 'ID-062' '06-users-admins' }
        elseif (-not $notEvaluated.Contains('ID-062')) {
            $guestHolders = [System.Collections.Generic.List[object]]::new(); $typeUnknown = [System.Collections.Generic.List[string]]::new()
            $guestUnknownRoles = [System.Collections.Generic.List[string]]::new(); $guestNoId = [System.Collections.Generic.List[string]]::new()
            foreach ($person in $holders.people.get_Values()) {
                $roleNames = @($person.roles | ForEach-Object { [string]$_.role } | Sort-Object -Unique)
                $held = @($roleNames | Where-Object { (& $isPrivileged $_) -eq $true })
                # Without 04-role-privilege a role off the catalog's list is not known to be privileged or not: Entra
                # may mark it, and Microsoft's test would fail a guest in it. So it is unknown here, not "not privileged".
                $maybe = @($roleNames | Where-Object { $null -eq (& $isPrivileged $_) -or ($privilege.source -ne 'definitions' -and -not $privilege.names.Contains($_)) })
                $plane = @($person.roles | Where-Object { [string]$_.role -notin $held -and (Test-PostureControlPlaneRole $_.roleId) -eq $true } | ForEach-Object { [string]$_.role } | Sort-Object -Unique)
                $held = @(@($held) + @($plane) | Sort-Object -Unique)
                # A role with no id that is not privileged by name: Control Plane or not is not known.
                $noId = @($person.roles | Where-Object { -not $_.roleId -and [string]$_.role -notin $held -and [string]$_.role -notin $maybe } | ForEach-Object { [string]$_.role } | Sort-Object -Unique)
                $maybe = @($maybe | Where-Object { $_ -notin $held })
                if ($held.Count -eq 0 -and $maybe.Count -eq 0 -and $noId.Count -eq 0) { continue }
                $row = $(if ($usersByUpn.ContainsKey([string]$person.upn)) { $usersByUpn[[string]$person.upn] })
                if (-not $row -or -not (Test-PostureRowValue $row 'UserType')) { $typeUnknown.Add([string]$person.upn); continue }
                if ([string](Get-PostureValue $row 'UserType') -ne 'Guest') { continue }
                if ($held.Count -eq 0) { $guestUnknownRoles.AddRange([string[]]$maybe); $guestNoId.AddRange([string[]]$noId); continue }
                $how = @($person.roles | Where-Object { $_.role -in $held } | ForEach-Object { if ($_.groupName) { "$($_.role) through the group $($_.groupName)" } else { "$($_.role) ($($_.held))" } } | Sort-Object -Unique) -join ', '
                $guestHolders.Add([ordered]@{ name = $(if ($person.name) { [string]$person.name } else { [string]$person.upn }); detail = "guest $($person.upn): $how" })
            }
            $facts.guestsWithPrivilegedRoles = $guestHolders.Count
            $affected.guestsWithPrivilegedRoles = @($guestHolders | Sort-Object { $_.name })
            $gaps = @(@(
                    $(if ($typeUnknown.Count) { "$(Format-PostureCount $typeUnknown.Count 'holder has' 'holders have') no row in the users file, or a row that does not say whether the account is a guest: $(@($typeUnknown | Sort-Object | Select-Object -First 5) -join ', ')$(if ($typeUnknown.Count -gt 5) { " and $($typeUnknown.Count - 5) more" })" })
                    $(if ($guestNoId.Count) { "$(Format-PostureCount $guestNoId.Count 'role held by a guest carries no id, so whether it is a Control Plane role' 'roles held by a guest carry no id, so whether they are Control Plane roles') is not known ($(@($guestNoId | Sort-Object -Unique | Select-Object -First 5) -join ', '))" })
                    (Get-PostureRoleHolderGap -Holder $holders -Role @(@($privileged) + @($holders.unread | ForEach-Object { $_.roles } | Where-Object { (Test-PostureControlPlaneRole $_.roleId) -eq $true } | ForEach-Object { [string]$_.role })))
                    (& $eligibleUnread)
                ) | Where-Object { $_ })
            if ($gaps.Count -gt 0 -and $guestHolders.Count -gt 0) { & $addNote 'ID-062' "Judged on the holders whose account type is known; $($gaps -join '; ')." }
            elseif ($gaps.Count -gt 0) { $notEvaluated['ID-062'] = "No guest in a privileged role among the holders whose account type is known, but $($gaps -join '; '). Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
            & $privilegeVerdict 'ID-062' $guestHolders.Count $guestUnknownRoles.ToArray() 'guest in a privileged role'
            # Without the file, the roles off the list that guests hold are the ones whose privilege is unknown.
            if ($privilege.source -ne 'definitions' -and $guestUnknownRoles.Count -gt 0 -and -not $notEvaluated.Contains('ID-062')) {
                $u = @($guestUnknownRoles | Sort-Object -Unique)
                $what = "04-role-privilege.json was not collected, so whether $(Format-PostureCount $u.Count 'role held by guests is' 'roles held by guests are') privileged is not known ($(@($u | Select-Object -First 5) -join ', ')$(if ($u.Count -gt 5) { " and $($u.Count - 5) more" }))"
                if ($guestHolders.Count -gt 0) { & $addNote 'ID-062' "Judged on the roles whose privilege is known; $what." }
                else { $notEvaluated['ID-062'] = "No guest in a privileged role among the roles whose privilege is known, but $what. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
            }
        }
    }

    if ($null -eq $bgRows) { & $missing 'ID-005' '06-users' }
    else {
        $bg = @($bgRows | Where-Object { $_ -and (& $isBreakGlassUser (Get-PostureValue $_ 'UserPrincipalName') (Get-PostureValue $_ 'DisplayName')) })
        # Microsoft's emergency access page (security-emergency-access, 2026-06-04, read 2026-11-30): two or more accounts,
        # cloud-only, Global Administrator active and permanent rather than eligible, each with a passkey (FIDO2) or a
        # certificate, which satisfy the MFA Microsoft makes mandatory; a password alone does not. ID-001 counts these
        # Global Administrators, ID-002 leaves them out, and AU-008 takes the same methods and Windows Hello.
        $bgPeople = $(if ($null -ne $active) { $holders.people })
        $bgRegistration = Get-PostureAdminRow -Folder $Evidence -List Registration
        $bgMethods = @{}; foreach ($r in @($bgRegistration | Where-Object { $_ })) { $rowUpn = [string](Get-PostureValue $r 'UserPrincipalName'); if ($rowUpn) { $bgMethods[$rowUpn] = $r } }
        # A security key, a device-bound passkey, or a certificate. Windows Hello in either form is one computer, and
        # the page names neither: it asks for a passkey registered with a security key, or a certificate. The values of
        # the registration report are not listed on Microsoft's page, so these names are the module's (verify).
        $bgPhishing = @($script:PostureDeviceBoundMethods | Where-Object { $_ -notin 'windowsHelloForBusiness', 'passKeyDeviceBoundWindowsHello' })
        # admin and method: $true, $false, or $null when the evidence does not say, with why. A Global Administrator
        # assignment that ends, or an eligible one, is not permanent.
        $bgState = @(foreach ($row in $bg) {
                $upn = [string](Get-PostureValue $row 'UserPrincipalName')
                $state = [ordered]@{ upn = $upn; admin = $null; adminWhy = ''; holds = $null; method = $null; methods = '' }
                if ($null -eq $bgPeople) { $state.adminWhy = 'the role assignments were not collected (04-role-assignments-active.json)' }
                else {
                    $key = $upn.ToLowerInvariant()
                    $entries = @($(if ($bgPeople.Contains($key)) { $bgPeople[$key].roles | Where-Object { $_.role -eq 'Global Administrator' } }))
                    $standingEntries = @($entries | Where-Object { $_.held -in 'Direct', 'Group' -and $_.assignmentType -ne 'Activated' })
                    $state.holds = $entries.Count -gt 0
                    $roleGap = @(@(Get-PostureRoleHolderGap -Holder $holders -Role 'Global Administrator' -Standing) + @($(if ($vague.Count -gt 0) { "$(Format-PostureCount $vague.Count 'row of 04-role-assignments-active.json does not' 'rows of 04-role-assignments-active.json do not') say what holds the role, which role, or how" })) | Where-Object { $_ }) -join '; '
                    if ($standingEntries.Count -gt 0) {
                        # The assignment itself, the account's or its group's, says whether it ends. A plain role
                        # assignment (the tenant has no PIM) carries no end and never ends.
                        $ids = @($standingEntries | ForEach-Object { if ($_.held -eq 'Group') { [string]$_.groupId } else { [string]$bgPeople[$key].id } })
                        $assigned = @($active | Where-Object { $_ -and (Get-PostureValue $_ 'Role') -eq 'Global Administrator' -and (Get-PostureValue $_ 'AssignmentType') -ne 'Activated' -and ([string](Get-PostureValue $_ 'PrincipalId') -in $ids -or ([string](Get-PostureValue $_ 'PrincipalUpn') -and [string](Get-PostureValue $_ 'PrincipalUpn') -eq $upn)) })
                        $endless = @($assigned | Where-Object { (Test-PostureRowValue $_ 'AssignmentType') -and (Test-PostureValuePresent $_ 'EndDateTime') -and -not [string](Get-PostureValue $_ 'EndDateTime') })
                        $endUnsaid = @($assigned | Where-Object { -not (Test-PostureRowValue $_ 'AssignmentType') -or -not (Test-PostureValuePresent $_ 'EndDateTime') })
                        if ($endless.Count -gt 0) { $state.admin = $true }
                        elseif ($assigned.Count -eq 0) { $state.adminWhy = 'the assignment that gives it Global Administrator is not in 04-role-assignments-active.json, so whether it ends is not known' }
                        elseif (@($endUnsaid | Where-Object { Test-PostureRowValue $_ 'AssignmentType' }).Count -gt 0 -and $summarySource -ne 'pim' -and -not (& $eligibleUnread)) { $state.admin = $true }
                        elseif ($endUnsaid.Count -gt 0) { $state.adminWhy = 'whether its Global Administrator assignment ends is not known (04-role-assignments-active.json does not say)' }
                        else { $state.admin = $false; $state.adminWhy = 'holds Global Administrator only until a set date' }
                    }
                    elseif ($roleGap) { $state.adminWhy = $roleGap }
                    else { $state.admin = $false; $state.adminWhy = $(if ($entries.Count -gt 0) { 'is only eligible for Global Administrator, or has activated it for a time' } else { 'does not hold Global Administrator' }) }
                }
                if ($null -eq $bgRegistration) { $state.methods = 'the registered methods were not collected (05-auth-registration-admins.json; needs AuditLog.Read.All and Entra ID P1)' }
                elseif (-not $bgMethods.ContainsKey($upn)) { $state.methods = 'the registration report has no row for it' }
                elseif (-not (Test-PostureValuePresent $bgMethods[$upn] 'MethodsRegistered')) { $state.methods = 'the registration report does not say what is registered' }
                else {
                    $said = [string](Get-PostureValue $bgMethods[$upn] 'MethodsRegistered')
                    $state.method = @($said -split ';' | Where-Object { $_ -in $bgPhishing }).Count -gt 0
                    $state.methods = "registered: $(if ($said) { $said } else { 'nothing' })"
                }
                $state
            })
        # With no list in the profile the accounts are told by name, and another account can be named that way (an
        # emergency department's mailbox): only those that hold Global Administrator in some way count then, unless
        # who holds it is not known.
        if ($bgNames.Count -eq 0) {
            $leave = @($bgState | Where-Object { $_.holds -eq $false -and $_.admin -eq $false } | ForEach-Object { $_.upn })
            if ($leave.Count -gt 0) {
                $bg = @($bg | Where-Object { [string](Get-PostureValue $_ 'UserPrincipalName') -notin $leave }); $bgState = @($bgState | Where-Object { $_.upn -notin $leave })
                & $addNote 'ID-005' "Named like a break-glass account and not counted, as it does not hold Global Administrator: $(@($leave | Select-Object -First 5) -join ', ')$(if ($leave.Count -gt 5) { " and $($leave.Count - 5) more" }). Name the break-glass accounts in the profile."
            }
        }
        $facts.breakGlassWithoutGlobalAdmin = $(if (@($bgState | Where-Object { $_.admin -eq $false }).Count -gt 0 -or @($bgState | Where-Object { $null -eq $_.admin }).Count -eq 0) { @($bgState | Where-Object { $_.admin -eq $false }).Count } else { $null })
        $facts.breakGlassWithoutPhishingResistant = $(if (@($bgState | Where-Object { $_.method -eq $false }).Count -gt 0 -or @($bgState | Where-Object { $null -eq $_.method }).Count -eq 0) { @($bgState | Where-Object { $_.method -eq $false }).Count } else { $null })
        # A row with no sign-in name cannot be matched to the break-glass list; a row that does not say whether the
        # account is on, or synced, has no answer on that. OnPremisesSyncEnabled there and null is an account that
        # never synced (Graph: "null if this object has never been synced from an on-premises directory (default)").
        $facts.breakGlassAccounts = $(if (Test-PostureRowValue @($bgRows | Where-Object { $_ }) 'UserPrincipalName') { $bg.Count } else { $null })
        $facts.breakGlassSynced = $(if (@($bg | Where-Object { -not (Test-PostureValuePresent $_ 'OnPremisesSyncEnabled') }).Count) { $null } else { @($bg | Where-Object { (Get-PostureValue $_ 'OnPremisesSyncEnabled') -eq $true }).Count })
        $facts.breakGlassDisabled = $(if (Test-PostureRowValue $bg 'AccountEnabled') { @($bg | Where-Object { (Get-PostureValue $_ 'AccountEnabled') -eq $false }).Count } else { $null })
        $affected.breakGlassProblems = @(@($bg | Where-Object { (Get-PostureValue $_ 'OnPremisesSyncEnabled') -eq $true } | ForEach-Object { [ordered]@{ name = (Get-PostureValue $_ 'UserPrincipalName'); detail = 'break-glass account is synced from on-premises AD' } }) +
            @($bg | Where-Object { (Get-PostureValue $_ 'AccountEnabled') -eq $false } | ForEach-Object { [ordered]@{ name = (Get-PostureValue $_ 'UserPrincipalName'); detail = 'break-glass account is disabled' } }) +
            @($bgState | Where-Object { $_.admin -eq $false } | ForEach-Object { [ordered]@{ name = $_.upn; detail = "break-glass account $($_.adminWhy)" } }) +
            @($bgState | Where-Object { $_.method -eq $false } | ForEach-Object { [ordered]@{ name = $_.upn; detail = "break-glass account has no passkey or certificate registered ($($_.methods))" } }))
        # What went unread, said only when it is what leaves the check without an answer.
        $short = $null -ne $facts.breakGlassAccounts -and $facts.breakGlassAccounts -lt [int]$t.minBreakGlassAccounts
        $bgFails = $short -or [int]$facts.breakGlassSynced -gt 0 -or [int]$facts.breakGlassDisabled -gt 0 -or [int]$facts.breakGlassWithoutGlobalAdmin -gt 0 -or [int]$facts.breakGlassWithoutPhishingResistant -gt 0
        $bgGap = @(@($bgState | Where-Object { $null -eq $_.admin } | ForEach-Object { "$($_.upn): $($_.adminWhy)" }) + @($bgState | Where-Object { $null -eq $_.method } | ForEach-Object { "$($_.upn): $($_.methods)" }))
        if ($bgGap.Count -gt 0) {
            $bgText = (@($bgGap | Select-Object -First 5) -join '; ') + $(if ($bgGap.Count -gt 5) { "; and $($bgGap.Count - 5) more" })
            if ($bgFails) { & $addNote 'ID-005' "Judged on what was read; $bgText." }
            else { $notEvaluated['ID-005'] = "Nothing wrong with the break-glass accounts in what was read, but not everything was: $bgText." }
        }
    }

    $pim = & $load '04-pim-role-policies'
    if ($null -eq $pim) { & $missing 'ID-006' '04-pim-role-policies' }
    elseif (@($pim).Count -eq 0) { $notEvaluated['ID-006'] = 'No PIM role management policies were returned (Entra ID P2 and PIM needed).' }
    else {
        $topRoles = @('Global Administrator', 'Privileged Role Administrator', 'Security Administrator', 'Conditional Access Administrator')
        $maxHours = [double]$(if ($t.ContainsKey('maxActivationHours')) { $t.maxActivationHours } else { 8 })
        $checked = @($pim | Where-Object { (Get-PostureValue $_ 'Role') -in $topRoles })
        # A policy that did not say what an activation needs has no answer. MaxActivationHours there and empty is the
        # collector's "no maximum": the expiration rule came back without one.
        # MFA on activation is asked for in one of two ways: the plain setting, or a Conditional Access authentication
        # context, which Microsoft recommends over it with an authentication strength (pim-how-to-change-default-settings,
        # 2026-04-23). The portal sets one or the other (verify in Graph's rules). A context asks what the policies that
        # target it ask: an enabled one has to ask for MFA or an authentication strength. With no policy in the tenant
        # that targets it, PIM asks for MFA by itself; with one that is off or report-only, the same page says it does not.
        # Such a policy protects the people it reaches, and PIM's own MFA does not step in for anyone it leaves out (same
        # page). Who is eligible is not matched to a policy here, so it is known to reach them only when it is for all
        # users, leaves out nobody but break-glass accounts, and has no condition that narrows it; otherwise no answer.
        $resolvedNames = & $load 'resolved-names'
        $emergencyIds = @($bgRows | Where-Object { $_ -and (& $isBreakGlassUser (Get-PostureValue $_ 'UserPrincipalName') (Get-PostureValue $_ 'DisplayName')) } | ForEach-Object { [string](Get-PostureValue $_ 'Id') } | Where-Object { $_ })
        $isEmergencyId = {
            param([string] $Id)
            if ($Id -in $emergencyIds) { return $true }
            $ref = Get-PostureValue $resolvedNames $Id
            return [bool]($ref -and (& $isBreakGlassUser (Get-PostureValue $ref 'userPrincipalName') (Get-PostureValue $ref 'displayName')))
        }
        $reachesAll = {
            param($Ca)
            $list = { param([string] $Path) @(Get-PostureValue $Ca "conditions.$Path" | Where-Object { $_ }) }
            if ((& $list 'users.includeUsers') -notcontains 'All') { return $false }
            foreach ($id in @(& $list 'users.excludeUsers') + @(& $list 'users.excludeGroups')) { if (-not (& $isEmergencyId ([string]$id))) { return $false } }
            foreach ($path in 'users.excludeRoles', 'users.excludeGuestsOrExternalUsers', 'platforms', 'locations', 'signInRiskLevels', 'userRiskLevels', 'insiderRiskLevels', 'devices', 'authenticationFlows') { if (@(& $list $path).Count -gt 0) { return $false } }
            return @(& $list 'clientAppTypes' | Where-Object { $_ -ne 'all' }).Count -eq 0
        }
        $raw = & $load 'policies'
        $caItems = @($(if ($raw -is [System.Collections.IDictionary] -and $raw.Contains('value')) { $raw['value'] } else { $raw }) | Where-Object { $_ })
        # $true MFA is asked for, $false it is not, $null not known; why says which.
        $activationMfa = {
            param($Policy)
            if ((Get-PostureValue $Policy 'ActivationMfaRequired') -eq $true) { return @{ asked = $true; why = '' } }
            if (-not (Test-PostureRowValue $Policy 'ActivationMfaRequired')) { return @{ asked = $null; why = 'did not say what an activation needs' } }
            if (-not (Test-PostureValuePresent $Policy 'ActivationAuthContext')) { return @{ asked = $null; why = 'was collected before TenantKeep read the authentication context, which can ask for MFA in its place' } }
            $claim = [string](Get-PostureValue $Policy 'ActivationAuthContext')
            if (-not $claim) { return @{ asked = $false; why = 'no MFA on activation' } }
            if ($null -eq $raw) { return @{ asked = $null; why = "asks for the authentication context $claim, and the Conditional Access policies that say what it needs were not collected (policies.json)" } }
            $targeting = @($caItems | Where-Object { @(Get-PostureValue $_ 'conditions.applications.includeAuthenticationContextClassReferences') -contains $claim })
            if ($targeting.Count -eq 0) { return @{ asked = $true; why = '' } }
            $narrow = $false
            foreach ($ca in @($targeting | Where-Object { [string](Get-PostureValue $_ 'state') -eq 'enabled' })) {
                $controls = @(Get-PostureValue $ca 'grantControls.builtInControls' | Where-Object { $_ })
                $strength = [string](Get-PostureValue $ca 'grantControls.authenticationStrength.id')
                $others = @($controls | Where-Object { $_ -ne 'mfa' }).Count + @(Get-PostureValue $ca 'grantControls.termsOfUse' | Where-Object { $_ }).Count + @(Get-PostureValue $ca 'grantControls.customAuthenticationFactors' | Where-Object { $_ }).Count
                if ($controls -contains 'block' -or (($strength -or $controls -contains 'mfa') -and ($others -eq 0 -or [string](Get-PostureValue $ca 'grantControls.operator') -eq 'AND'))) {
                    if (& $reachesAll $ca) { return @{ asked = $true; why = '' } }
                    $narrow = $true
                }
            }
            if ($narrow) { return @{ asked = $null; why = "asks for the authentication context $claim, and no enabled policy for it is for all users, with nobody but break-glass accounts left out and no other condition, so whether it reaches the people eligible for the role is not known" } }
            return @{ asked = $false; why = "no MFA on activation: no enabled Conditional Access policy for the authentication context $claim asks for MFA or an authentication strength" }
        }
        $mfaOf = @{}; foreach ($pol in $checked) { $mfaOf[[string](Get-PostureValue $pol 'Role')] = & $activationMfa $pol }
        $unread = @($checked | Where-Object { -not (Test-PostureRowValue $_ 'ActivationMfaRequired', 'ActivationJustificationRequired') -or -not (Test-PostureValuePresent $_ 'MaxActivationHours') -or ((Get-PostureValue $_ 'Role') -eq 'Global Administrator' -and -not (Test-PostureRowValue $_ 'ApprovalRequired')) })
        # Who approves Global Administrator (Microsoft's Zero Trust Assessment 21817): with approval on and nobody named, the
        # active Privileged Role and Global Administrators approve, and with none active nobody can (same page, 2026-04-23).
        # Not recorded before 0.4.1, or not sent by Graph, is no answer unless something else fails.
        $approverUnknown = @($checked | Where-Object { (Get-PostureValue $_ 'Role') -eq 'Global Administrator' -and (Get-PostureValue $_ 'ApprovalRequired') -eq $true -and -not (Test-PostureRowValue $_ 'ApproverCount') })
        # A role whose MFA on activation is not known: one that fails for another reason, or another role, still fails.
        $mfaUnknown = @($checked | Where-Object { $null -eq $mfaOf[[string](Get-PostureValue $_ 'Role')].asked })
        $problems = foreach ($pol in $checked) {
            $issues = @()
            $mfa = $mfaOf[[string](Get-PostureValue $pol 'Role')]
            if ($mfa.asked -eq $false) { $issues += $mfa.why }
            if (-not (Get-PostureValue $pol 'ActivationJustificationRequired')) { $issues += 'no justification' }
            if ($null -eq (Get-PostureValue $pol 'MaxActivationHours') -or [double](Get-PostureValue $pol 'MaxActivationHours') -gt $maxHours) { $issues += "activation up to $(if ($null -ne (Get-PostureValue $pol 'MaxActivationHours')) { "$((Get-PostureValue $pol 'MaxActivationHours'))h" } else { 'unlimited' }) (max $($maxHours)h)" }
            if ((Get-PostureValue $pol 'Role') -eq 'Global Administrator' -and -not (Get-PostureValue $pol 'ApprovalRequired')) { $issues += 'no approval' }
            elseif ((Get-PostureValue $pol 'Role') -eq 'Global Administrator' -and (Test-PostureRowValue $pol 'ApproverCount') -and [int](Get-PostureValue $pol 'ApproverCount') -eq 0) { $issues += 'approval names no approver' }
            if ($issues.Count -gt 0) { [ordered]@{ name = (Get-PostureValue $pol 'Role'); detail = ($issues -join ', ') } }
        }
        # The policy list is the tenant's whole list (as for ID-027): without one for Global Administrator nothing asks for
        # approval, and Microsoft's test fails it. A row that does not say its role could be that one.
        $noGaPolicy = $checked.Count -gt 0 -and @($checked | Where-Object { (Get-PostureValue $_ 'Role') -eq 'Global Administrator' }).Count -eq 0
        $roleUnsaid = $noGaPolicy -and -not (Test-PostureRowValue @($pim | Where-Object { $_ }) 'Role')
        if ($noGaPolicy -and -not $roleUnsaid) { $problems = @(@($problems | Where-Object { $_ }) + @([ordered]@{ name = 'Global Administrator'; detail = 'no PIM policy came back for this role, so nothing says activating it needs approval'; moduleLabel = $true })) }
        $facts.pimPolicyRolesChecked = $checked.Count + $(if ($noGaPolicy) { 1 } else { 0 })
        $facts.pimPolicyCompliantRoles = $(if ($unread.Count -or (($mfaUnknown.Count -or $approverUnknown.Count -or $roleUnsaid) -and @($problems).Count -eq 0)) { $null } else { $facts.pimPolicyRolesChecked - @($problems).Count })
        $affected.pimPolicyProblems = @($problems)
        if ($checked.Count -eq 0) { $notEvaluated['ID-006'] = 'None of the four top roles has a PIM policy in the collection.' }
        elseif ($unread.Count) { $notEvaluated['ID-006'] = "The PIM policy of $(@($unread | ForEach-Object { [string](Get-PostureValue $_ 'Role') }) -join ', ') did not say what an activation needs." }
        elseif ($roleUnsaid -and @($problems).Count -eq 0) { $notEvaluated['ID-006'] = "04-pim-role-policies.json holds a policy that does not say its role, and none for Global Administrator. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        elseif ($approverUnknown.Count -and @($problems).Count -eq 0) { $notEvaluated['ID-006'] = "04-pim-role-policies.json does not say how many approvers activating Global Administrator names. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        elseif ($mfaUnknown.Count) {
            $mfaSay = @($mfaUnknown | ForEach-Object { "the PIM policy of $([string](Get-PostureValue $_ 'Role')) $($mfaOf[[string](Get-PostureValue $_ 'Role')].why)" }) -join '; '
            if (@($problems).Count -gt 0) { & $addNote 'ID-006' "Judged on the rest; $mfaSay." }
            else { $notEvaluated['ID-006'] = "Whether an activation asks for MFA is not known: $mfaSay." }
        }
    }
    # ID-026 and ID-027: who is told when a privileged role is handed out, and when one is activated. A role's
    # settings carry three alerts: someone was made eligible, was made active, activated the role. Each goes to the
    # administrators Microsoft sends it to by default, to further addresses, or to nobody. thresholds.alertRecipients
    # 'named' (CISA's baseline) counts only a further address, a mailbox someone watches; 'any' counts either.
    if ($null -eq $pim) { & $missing 'ID-026' '04-pim-role-policies'; & $missing 'ID-027' '04-pim-role-policies' }
    elseif (@($pim).Count -eq 0) { foreach ($id in 'ID-026', 'ID-027') { $notEvaluated[$id] = 'No PIM role management policies were returned (PIM needed, which Entra ID P2 and Entra ID Governance include).' } }
    else {
        $alertRoles = @($pim | Where-Object { $_ -and (& $isPrivileged ([string](Get-PostureValue $_ 'Role'))) -eq $true })
        # The roles whose policy came back and whose privilege 04-role-privilege does not say.
        $alertUnknown = @($pim | Where-Object { $_ } | ForEach-Object { [string](Get-PostureValue $_ 'Role') } | Where-Object { $null -eq (& $isPrivileged $_) })
        $carries = { param($x, [string] $Name) if ($x -is [System.Collections.IDictionary]) { $x.Contains($Name) } else { $null -ne $x.PSObject.Properties[$Name] } }
        if ($alertRoles.Count -eq 0) { foreach ($id in 'ID-026', 'ID-027') { $notEvaluated[$id] = 'None of the privileged roles has a PIM policy in the collection.' } }
        elseif (@($alertRoles | Where-Object { & $carries $_ 'ActivationAlertToAdmins' }).Count -eq 0) {
            foreach ($id in 'ID-026', 'ID-027') { $notEvaluated[$id] = "04-pim-role-policies was collected before TenantKeep read the alert rules. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        }
        else {
            $named = [string]$t['alertRecipients'] -eq 'named'
            # $true someone is told, $false nobody is (or nobody that counts), $null the rule did not come back.
            # Either half not there is no answer: the other half alone does not say who is told.
            $told = { param($Admins, $Others) if ($null -eq $Admins -or $null -eq $Others) { return $null }; if ($named) { [int]$Others -gt 0 } else { ($Admins -eq $true) -or ([int]$Others -gt 0) } }
            $goesTo = { param($Admins) if ($named -and $Admins -eq $true) { 'goes only to the administrators Microsoft sends it to by default' } else { 'goes to nobody' } }
            $assignGaps = [System.Collections.Generic.List[object]]::new(); $activateGaps = [System.Collections.Generic.List[object]]::new()
            $assignKnown = 0; $activateKnown = 0
            foreach ($pol in $alertRoles) {
                $ea = Get-PostureValue $pol 'EligibleAlertToAdmins'; $aa = Get-PostureValue $pol 'ActiveAlertToAdmins'; $xa = Get-PostureValue $pol 'ActivationAlertToAdmins'
                $e = & $told $ea (Get-PostureValue $pol 'EligibleAlertOtherRecipients')
                $a = & $told $aa (Get-PostureValue $pol 'ActiveAlertOtherRecipients')
                $x = & $told $xa (Get-PostureValue $pol 'ActivationAlertOtherRecipients')
                if ($null -ne $e -and $null -ne $a) {
                    $assignKnown++
                    $gaps = @($(if (-not $e) { "the alert that someone was made eligible $(& $goesTo $ea)" }), $(if (-not $a) { "the alert that someone was made active $(& $goesTo $aa)" })) | Where-Object { $_ }
                    if (@($gaps).Count -gt 0) { $assignGaps.Add([ordered]@{ name = [string](Get-PostureValue $pol 'Role'); detail = (@($gaps) -join '; ') }) }
                }
                if ($null -ne $x) {
                    $activateKnown++
                    if (-not $x) { $activateGaps.Add([ordered]@{ name = [string](Get-PostureValue $pol 'Role'); detail = "the alert that someone activated the role $(& $goesTo $xa)" }) }
                }
            }
            # Roles whose rules did not come back: a gap seen in the others stands, no gap seen is no answer.
            $judge = {
                param([string] $Id, [int] $Known, $Gaps, [string] $Fact, [string] $What)
                $unknown = $alertRoles.Count - $Known
                if ($Known -eq 0) { $notEvaluated[$Id] = "The role settings came back without their $What." }
                elseif ($unknown -gt 0 -and $Gaps.Count -eq 0) { $notEvaluated[$Id] = "No gap in the $(Format-PostureCount $Known 'role' 'roles') whose $What came back, but $(Format-PostureCount $unknown 'role' 'roles') came back without them." }
                else {
                    $facts["$($Fact)RolesChecked"] = $Known; $facts["$($Fact)Gaps"] = $Gaps.Count; $affected["$($Fact)Gaps"] = $Gaps.ToArray()
                    if ($unknown -gt 0) { $notes[$Id] = "Judged on the $(Format-PostureCount $Known 'role' 'roles') whose $What came back; $unknown came back without them." }
                }
            }
            # A role Entra marks privileged whose PIM policy did not come back with the others: nothing says anyone is
            # told when it is activated, and Microsoft's Zero Trust Assessment (21820) fails it. The policy list is the
            # tenant's whole list (scopeType DirectoryRole) and the step fails when it is not read whole, so a role
            # missing from it has no policy (verify that Entra makes one for every built-in and custom role).
            if ($privilege.source -eq 'definitions') {
                $withPolicy = [System.Collections.Generic.HashSet[string]]::new([string[]]@($pim | Where-Object { $_ } | ForEach-Object { [string](Get-PostureValue $_ 'Role') } | Where-Object { $_ }), [System.StringComparer]::OrdinalIgnoreCase)
                foreach ($name in @($privilege.marked | Sort-Object)) {
                    if (-not $withPolicy.Contains($name)) { $activateGaps.Add([ordered]@{ name = $name; detail = 'no PIM policy came back for this role, so nothing says anyone is told when it is activated' }) }
                }
            }
            & $judge 'ID-026' $assignKnown $assignGaps 'pimAssignmentAlert' 'assignment alert rules'
            & $judge 'ID-027' $activateKnown $activateGaps 'pimActivationAlert' 'activation alert rule'
            & $privilegeVerdict 'ID-026' ([int]$facts['pimAssignmentAlertGaps']) $alertUnknown 'gap in the assignment alerts'
            & $privilegeVerdict 'ID-027' ([int]$facts['pimActivationAlertGaps']) $alertUnknown 'gap in the activation alert'
            # Without 04-role-privilege, a role Entra marks privileged and the list leaves out could have its alert off,
            # or no PIM policy, and Microsoft's Zero Trust Assessment (21820) fails either. A gap on the list stands with
            # the note; none found is no answer.
            if ($privilege.source -ne 'definitions' -and -not $notEvaluated.Contains('ID-027') -and [int]$facts['pimActivationAlertGaps'] -eq 0) {
                $notEvaluated['ID-027'] = "No gap in the activation alert among the $($privilege.list.Count) roles TenantKeep lists, but 04-role-privilege.json was not collected, so the roles Entra marks privileged were not read, nor whether each has a PIM policy. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))."
                $facts['pimActivationAlertGaps'] = $null
            }
        }
    }
    # ID-083 (Microsoft's Zero Trust Assessment 21818): every one of the nine notification rules of each privileged role
    # reaches someone. Microsoft's page (pim-how-to-change-default-settings, 2026-04-23): an email is off when the default
    # recipient box is cleared and no other recipient is named. A rule that does not say is unknown. Microsoft judges the
    # roles Entra marks and leaves out one with no policy, which ID-027 fails.
    if ($null -eq $pim) { & $missing 'ID-083' '04-pim-role-policies' }
    elseif (@($pim).Count -eq 0) { $notEvaluated['ID-083'] = 'No PIM role management policies were returned (PIM needed, which Entra ID P2 and Entra ID Governance include).' }
    else {
        $noticeRules = @(
            @{ d = 'EligibleAlertToAdmins'; o = 'EligibleAlertOtherRecipients'; say = 'the alert that someone was made eligible' }, @{ d = 'EligibleNoticeToAssignee'; o = 'EligibleNoticeOtherRecipients'; say = 'the notice to the person made eligible' }
            @{ d = 'EligibleNoticeToApprovers'; o = 'EligibleApproverOtherRecipients'; say = 'the request to renew an eligible assignment' }, @{ d = 'ActiveAlertToAdmins'; o = 'ActiveAlertOtherRecipients'; say = 'the alert that someone was made active' }
            @{ d = 'ActiveNoticeToAssignee'; o = 'ActiveNoticeOtherRecipients'; say = 'the notice to the person made active' }, @{ d = 'ActiveNoticeToApprovers'; o = 'ActiveApproverOtherRecipients'; say = 'the request to renew an active assignment' }
            @{ d = 'ActivationAlertToAdmins'; o = 'ActivationAlertOtherRecipients'; say = 'the alert that someone activated the role' }, @{ d = 'ActivationNoticeToRequestor'; o = 'ActivationNoticeOtherRecipients'; say = 'the notice to the person who activated the role' }
            @{ d = 'ActivationNoticeToApprovers'; o = 'ActivationApproverOtherRecipients'; say = 'the request to approve an activation' }
        )
        $noticeRoles = @($pim | Where-Object { $_ -and (& $isPrivileged ([string](Get-PostureValue $_ 'Role'))) -eq $true })
        $noticeOff = [System.Collections.Generic.List[object]]::new(); $noticeUnsaid = 0
        foreach ($pol in $noticeRoles) {
            $off = @(foreach ($rule in $noticeRules) {
                    if (-not (Test-PostureRowValue $pol $rule.d) -or -not (Test-PostureRowValue $pol $rule.o)) { $noticeUnsaid++; continue }
                    if ((Get-PostureValue $pol $rule.d) -ne $true -and [int](Get-PostureValue $pol $rule.o) -eq 0) { $rule.say }
                })
            if ($off.Count -gt 0) { $noticeOff.Add([ordered]@{ name = [string](Get-PostureValue $pol 'Role'); detail = "sent to nobody: $($off -join '; ')" }) }
        }
        if ($noticeRoles.Count -eq 0) { $notEvaluated['ID-083'] = 'None of the privileged roles has a PIM policy in the collection.' }
        else {
            $facts.pimNotificationGaps = $noticeOff.Count; $affected.pimNotificationGaps = $noticeOff.ToArray()
            if ($noticeUnsaid -gt 0) {
                $what = "$(Format-PostureCount $noticeUnsaid 'notification rule of the privileged roles came back without who it goes' 'notification rules of the privileged roles came back without who they go') to, or the collection is from before TenantKeep read them"
                if ($noticeOff.Count -gt 0) { & $addNote 'ID-083' "Judged on the rules that say; $what." }
                else { $notEvaluated['ID-083'] = "No notification rule sent to nobody among those that say, but $what. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))."; $facts.pimNotificationGaps = $null }
            }
            & $privilegeVerdict 'ID-083' $noticeOff.Count @($pim | Where-Object { $_ } | ForEach-Object { [string](Get-PostureValue $_ 'Role') } | Where-Object { $null -eq (& $isPrivileged $_) }) 'notification rule sent to nobody'
            & $needsMarked 'ID-083' 'pimNotificationGaps' $noticeOff.Count 'notification rule sent to nobody'
        }
    }
    # ID-028 and ID-029: the tenant's app management policy, which can refuse a new client secret on any application
    # and cap how long a secret or a certificate lives. A restriction counts when the policy is on and the restriction
    # is. CISA's baseline says 180 days for secrets and its instructions say to enter 181; the secret default follows
    # the instructions (verify what the portal stores). Certificates are held to 180 days, the limit ID-044 holds
    # each application certificate to, which is stricter than CISA's 365: a policy that allows a year lets a
    # certificate be issued that ID-044 then fails.
    $appPolicy = & $load '02-app-management-policy'
    if ($null -eq $appPolicy) { & $missing 'ID-028' '02-app-management-policy'; & $missing 'ID-029' '02-app-management-policy' }
    elseif ($null -eq (& $v $appPolicy 'isEnabled')) { foreach ($id in 'ID-028', 'ID-029') { $notEvaluated[$id] = 'The app management policy did not say whether it is on.' } }
    else {
        $policyOn = (& $v $appPolicy 'isEnabled') -eq $true
        $restriction = {
            param([string] $Kind, [string] $Type)
            @(& $v $appPolicy "applicationRestrictions.$Kind" | Where-Object { $_ -and [string](& $v $_ 'restrictionType') -eq $Type -and [string](& $v $_ 'state') -eq 'enabled' }) | Select-Object -First 1
        }
        $days = { param($r) $d = [string](& $v $r 'maxLifetime'); if (-not $d) { return $null }; try { [math]::Round([System.Xml.XmlConvert]::ToTimeSpan($d).TotalDays) } catch { $null } }
        $noNewSecrets = $(if ($policyOn) { & $restriction 'passwordCredentials' 'passwordAddition' })
        $facts.appManagementPolicyOn = [bool]$policyOn
        $facts.appSecretAdditionBlocked = [bool]($null -ne $noNewSecrets)
        # A restriction dated in the future, or dated at all, leaves the applications created before that day free of it.
        # The evidence reader hands a date back as a date; year 1 is how Graph writes "no date".
        $from = & $v $noNewSecrets 'restrictForAppsCreatedAfterDateTime'
        $dated = $false
        if ($from -is [datetime]) { if ($from.Year -gt 1) { $dated = $true; $facts.appSecretAdditionAppliesFrom = $from.ToUniversalTime().ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture) } }
        elseif ([string]$from -and [string]$from -notmatch '^0001-') { $dated = $true; $facts.appSecretAdditionAppliesFrom = [string]$from }
        # ID-028 asks that the refusal cover the applications that already exist: no date. A date leaves every
        # application made before it free to take a new secret. Graph writes no date as null or as year 1 (the
        # applicationRestrictions page; verify on a tenant). A restriction that does not carry the property at all
        # does not say whom it covers.
        $facts.appSecretAdditionCoversExisting = $(if (-not $facts.appSecretAdditionBlocked) { $false } elseif ($dated) { $false } elseif (Test-PostureValuePresent $noNewSecrets 'restrictForAppsCreatedAfterDateTime') { $true } else { $null })
        if ($facts.appSecretAdditionBlocked -and $null -eq $facts.appSecretAdditionCoversExisting) { $notEvaluated['ID-028'] = "The app management policy refuses new client secrets, but the restriction does not say which applications it covers (its date), so it may leave the older ones out. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra)), or check the date in Enterprise apps, Security, Application policies." }
        $maxSecret = [double]$(if ($t.ContainsKey('maxAppSecretDays')) { $t.maxAppSecretDays } else { 181 })
        $maxCertificate = [double]$(if ($t.ContainsKey('maxAppCertificateDays')) { $t.maxAppCertificateDays } else { 180 })
        $secretLife = $(if ($policyOn) { & $restriction 'passwordCredentials' 'passwordLifetime' }); $certificateLife = $(if ($policyOn) { & $restriction 'keyCredentials' 'asymmetricKeyLifetime' })
        $secretDays = $(if ($secretLife) { & $days $secretLife }); $certificateDays = $(if ($certificateLife) { & $days $certificateLife })
        $facts.appSecretMaxDays = $secretDays; $facts.appCertificateMaxDays = $certificateDays
        $lifetimeGaps = [System.Collections.Generic.List[object]]::new()
        # A tenant that refuses new secrets has nothing left to cap on that side.
        if (-not $facts.appSecretAdditionBlocked) {
            if ($null -eq $secretDays) { $lifetimeGaps.Add([ordered]@{ name = 'Client secrets'; detail = 'no maximum lifetime'; moduleLabel = $true }) }
            elseif ($secretDays -gt $maxSecret) { $lifetimeGaps.Add([ordered]@{ name = 'Client secrets'; detail = "may live $secretDays days (limit $maxSecret)"; moduleLabel = $true }) }
        }
        if ($null -eq $certificateDays) { $lifetimeGaps.Add([ordered]@{ name = 'Certificates'; detail = 'no maximum lifetime'; moduleLabel = $true }) }
        elseif ($certificateDays -gt $maxCertificate) { $lifetimeGaps.Add([ordered]@{ name = 'Certificates'; detail = "may live $certificateDays days (limit $maxCertificate)"; moduleLabel = $true }) }
        $facts.appCredentialLifetimeGaps = $lifetimeGaps.Count
        $affected.appCredentialLifetimeGaps = $lifetimeGaps.ToArray()
    }
    # ID-014: the Entra diagnostic settings (microsoft.aadiam) from the Azure collector; sign-in and audit logs to a workspace or event hub.
    $diag = & $load 'az-09-entra-diagnostic-settings'
    if ($null -eq $diag) { $notEvaluated['ID-014'] = 'az-09-entra-diagnostic-settings.json was not collected (Invoke-PostureCollection -Collector Azure; needs a Connect-AzAccount session).' }
    else {
        $exports = @($diag | Where-Object { $_ -and ((Get-PostureValue $_ 'WorkspaceId') -or (Get-PostureValue $_ 'EventHub')) })
        $cats = @($exports | ForEach-Object { @((Get-PostureValue $_ 'Categories')) } | ForEach-Object { [string]$_ })
        # A setting that does not say where it sends, or what, has no answer. There and empty is a destination it
        # does not have.
        $settingRows = @($diag | Where-Object { $_ })
        $known = (Test-PostureRowValue $settingRows 'Categories') -and @($settingRows | Where-Object { -not (Test-PostureValuePresent $_ 'WorkspaceId') -or -not (Test-PostureValuePresent $_ 'EventHub') }).Count -eq 0
        $facts.logExportConfigured = $(if ($known) { ($exports.Count -gt 0) -and ($cats -contains 'SignInLogs') -and ($cats -contains 'AuditLogs') } else { $null })
        $facts.logExportCategories = @($cats | Sort-Object -Unique)
        # ID-073 (Zero Trust 21860): the fifteen log categories Microsoft's test asks for, exported by any of the
        # settings, to any destination. A setting that does not say what it exports could hold what is missing.
        $wantedLogs = 'AuditLogs', 'SignInLogs', 'NonInteractiveUserSignInLogs', 'ServicePrincipalSignInLogs', 'ManagedIdentitySignInLogs', 'ProvisioningLogs', 'ADFSSignInLogs',
        'RiskyUsers', 'UserRiskEvents', 'NetworkAccessTrafficLogs', 'RiskyServicePrincipals', 'ServicePrincipalRiskEvents', 'EnrichedOffice365AuditLogs', 'MicrosoftGraphActivityLogs', 'RemoteNetworkHealthLogs'
        $exported = @($settingRows | ForEach-Object { @(Get-PostureValue $_ 'Categories') } | ForEach-Object { [string]$_ })
        $missingLogs = @($wantedLogs | Where-Object { $_ -notin $exported })
        $facts.entraLogCategoriesMissing = $(if ($missingLogs.Count -eq 0 -or (Test-PostureRowValue $settingRows 'Categories')) { $missingLogs.Count } else { $null })
        $affected.entraLogCategoriesMissing = @($missingLogs | ForEach-Object { [ordered]@{ name = $_; detail = 'not exported by any diagnostic setting' } })
    }

    $authz = & $load '02-authorization-policy'
    if ($null -eq $authz) { & $missing 'ID-008' '02-authorization-policy' }
    else {
        $grants = @(& $v $authz 'defaultUserRolePermissions.permissionGrantPoliciesAssigned')
        # ManagePermissionGrantsForOwnedResource.* entries are what people may let an app do to resources they own (a
        # team, a chat). Microsoft's page keeps them when user consent is turned off (configure-user-consent, updated
        # 2026-08-04, read 2026-11-30), so they say nothing about user consent and every other entry does.
        $userGrants = @($grants | Where-Object { [string]$_ -notlike 'ManagePermissionGrantsForOwnedResource.*' })
        # No entry left is no user consent at all; a policy that does not carry the list has no answer. Low impact only
        # when every entry is Microsoft's low-impact policy: people may consent to whatever any one of them allows. So
        # Microsoft's managed setting (microsoft-user-default-recommended) and the low policy beside another both fail, as
        # in Zero Trust 21776. Maester's EIDSCA.AP08 asks less from 3.0.0: it passes the recommended policy, fails the
        # legacy one and skips any other, so every tenant it fails fails here too. Case is ignored, as AP08 does.
        $facts.userConsentMode = if (-not (Test-PostureRowValue $authz 'defaultUserRolePermissions.permissionGrantPoliciesAssigned')) { $null } elseif ($userGrants.Count -eq 0) { 'none' } elseif (@($userGrants | Where-Object { [string]$_ -ne 'ManagePermissionGrantsForSelf.microsoft-user-default-low' }).Count -eq 0) { 'low' } else { 'all' }
        $facts.userConsentPolicies = ($grants -join ', ')
        # ID-008: thresholds.userConsentAllowed 'lowImpact' (the default) passes consent to verified publishers for
        # low-impact permissions; 'none' (CISA's baseline, MS.AAD.5.2, which says to choose Do not allow user consent;
        # verify how ScubaGear treats the low-impact setting) passes no user consent only.
        $facts.userConsentWithinLimit = $(if ($null -eq $facts.userConsentMode) { $null } elseif ([string]$t.userConsentAllowed -eq 'none') { $facts.userConsentMode -eq 'none' } else { $facts.userConsentMode -ne 'all' })
    }
    # ID-025: whether an ordinary user may register an application, which is how a consent-phishing app or a
    # forgotten test app with a secret comes to exist.
    if ($null -eq $authz) { & $missing 'ID-025' '02-authorization-policy' }
    else {
        $mayRegister = & $v $authz 'defaultUserRolePermissions.allowedToCreateApps'
        if ($null -eq $mayRegister) { $notEvaluated['ID-025'] = 'The authorization policy did not say whether users may register applications.' }
        else { $facts.usersCanRegisterApps = [bool]($mayRegister -eq $true) }
    }
    # ID-030, ID-031, ID-033, ID-034: more switches of the authorization policy. Each is its own question, and one the
    # policy did not answer has no answer.
    if ($null -eq $authz) { foreach ($id in 'ID-030', 'ID-031', 'ID-033', 'ID-034', 'ID-040', 'ID-041') { & $missing $id '02-authorization-policy' } }
    else {
        $switch = {
            param([string] $Id, [string] $Path, [string] $Fact, [string] $What)
            $value = & $v $authz $Path
            if ($null -eq $value) { $notEvaluated[$Id] = "The authorization policy did not say whether $What." } else { $facts[$Fact] = [bool]($value -eq $true) }
        }
        & $switch 'ID-030' 'defaultUserRolePermissions.allowedToCreateTenants' 'usersCanCreateTenants' 'users may create tenants'
        & $switch 'ID-031' 'defaultUserRolePermissions.allowedToCreateSecurityGroups' 'usersCanCreateSecurityGroups' 'users may create security groups'
        & $switch 'ID-034' 'allowedToUseSSPR' 'adminsCanSelfServiceReset' 'administrators may reset their own password by self-service'
        # ID-040: the MSOnline PowerShell module, retired by Microsoft and still a way in for old scripts and old tooling.
        & $switch 'ID-040' 'blockMsolPowerShell' 'msolPowerShellBlocked' 'the MSOnline PowerShell module is blocked'
        # ID-041: whether a person can read the BitLocker recovery keys of the devices they own, from their own account.
        & $switch 'ID-041' 'defaultUserRolePermissions.allowedToReadBitlockerKeysForOwnedDevice' 'usersCanReadOwnBitLockerKeys' 'people may read the BitLocker keys of their own devices'
        # ID-033: two ways into the directory with nothing but an email address: signing up for a self-service
        # subscription, and joining the tenant by proving ownership of a mailbox in one of its domains.
        $signUp = & $v $authz 'allowedToSignUpEmailBasedSubscriptions'; $joinByEmail = & $v $authz 'allowEmailVerifiedUsersToJoinOrganization'
        if ($null -eq $signUp -or $null -eq $joinByEmail) { $notEvaluated['ID-033'] = 'The authorization policy did not say whether people may join the tenant with an email address alone.' }
        else {
            $open = @($(if ($signUp -eq $true) { [ordered]@{ name = 'Email-based subscriptions'; detail = 'anyone with a mailbox in one of the tenant''s domains can sign up for a self-service subscription and get an account'; moduleLabel = $true } }), $(if ($joinByEmail -eq $true) { [ordered]@{ name = 'Join by email validation'; detail = 'anyone who proves they own a mailbox in one of the tenant''s domains gets an account in the directory'; moduleLabel = $true } })) | Where-Object { $_ }
            $facts.emailSelfJoinWays = @($open).Count
            $affected.emailSelfJoinWays = @($open)
        }
    }
    if ($null -eq $authz) { foreach ($id in 'ID-020', 'ID-021', 'ID-072') { & $missing $id '02-authorization-policy' } }
    else {
        # Who can invite guests, and what guests can see: guests inviting guests, and guests with member access, are
        # the two settings that open the directory.
        # A policy that does not say has no answer: neither setting is taken to be the safe one.
        $invites = & $v $authz 'allowInvitesFrom'
        $facts.guestInviteSetting = $(if ($null -eq $invites) { $null } else { [string]$invites })
        # The values Microsoft documents for allowInvitesFrom (authorizationPolicy, v1.0): none, adminsAndGuestInviters,
        # adminsGuestInvitersAndAllMembers and everyone. Any other (unknownFutureValue, or one added later) has no
        # answer, so that a value the code does not know can never read as "only administrators invite".
        if ($null -ne $invites -and [string]$invites -notin 'none', 'adminsAndGuestInviters', 'adminsGuestInvitersAndAllMembers', 'everyone') {
            foreach ($id in 'ID-020', 'ID-072') { $notEvaluated[$id] = "The authorization policy says '$invites' for who may invite guests, a value TenantKeep does not know." }
            $invites = $null
        }
        $facts.guestsCanInviteGuests = $(if ($null -eq $invites) { $null } else { [string]$invites -eq 'everyone' })
        # ID-020: thresholds.guestInviters 'members' (the default) fails only guests inviting guests; 'guestInviters'
        # (CISA's baseline, MS.AAD.8.2) fails every member inviting as well, so that only administrators and the Guest
        # Inviter role can (adminsAndGuestInviters, or none).
        $facts.guestInvitesTooOpen = $(if ($null -eq $invites) { $null } elseif ([string]$t.guestInviters -eq 'guestInviters') { [string]$invites -notin 'adminsAndGuestInviters', 'none' } else { [string]$invites -eq 'everyone' })
        # ID-072: only administrators and the Guest Inviter role invite, whatever the baseline, as Maester's EIDSCA.AP04
        # asks (adminsAndGuestInviters, or none). ID-020 keeps its own threshold.
        $facts.guestInvitesBeyondInviters = $(if ($null -eq $invites) { $null } else { [string]$invites -notin 'adminsAndGuestInviters', 'none' })
        $roleOf = @{ '2af84b1e-32c8-42b7-82bc-daa82404023b' = 'restricted'; '10dae51f-b6af-4016-8d66-8c2a99b929b3' = 'limited'; 'a0b1b346-4d3e-4e8b-98f8-753987be4970' = 'same as members' }
        $gr = [string](& $v $authz 'guestUserRoleId')
        # A role id that is none of Microsoft's three is not known to be safe either.
        $facts.guestAccessLevel = $(if ($roleOf.ContainsKey($gr)) { $roleOf[$gr] } else { $null })
        # ID-021: thresholds.guestAccess 'restricted' (the default) asks for the most restricted level, Guest user access
        # is restricted to properties and memberships of their own directory objects, as Microsoft's Zero Trust
        # Assessment (21792) and Maester (EIDSCA.AP07) do; 'limited' (CISA's baseline, MS.AAD.8.1) accepts limited
        # access as well, Microsoft's default.
        $accepted = $(if ([string]$t.guestAccess -eq 'limited') { 'restricted', 'limited' } else { @('restricted') })
        $facts.guestAccessTooOpen = $(if ($null -eq $facts.guestAccessLevel) { $null } else { $facts.guestAccessLevel -notin $accepted })
    }

    # NIST SP 800-63B: no periodic password change. Each managed verified domain's expiry, 2147483647 meaning never.
    $doms = & $load '01-domains'
    if ($null -eq $doms) { & $missing 'ID-017' '01-domains' }
    elseif (@($doms | Where-Object { $_ }).Count -and @($doms | Where-Object { $_ -and (& $v $_ 'IsVerified') -eq $true -and ($_ -is [System.Collections.IDictionary]) -and $_.Contains('PasswordValidityPeriodInDays') }).Count -eq 0) { $notEvaluated['ID-017'] = "01-domains.json was collected before TenantKeep read password expiry. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
    else {
        $managed = @($doms | Where-Object { $_ -and (& $v $_ 'IsVerified') -eq $true -and [string](& $v $_ 'AuthenticationType') -ne 'Federated' })
        # A root domain with no value set: Microsoft's page says "If the property isn't set, a default value of 90 days is
        # used" (domain resource, v1.0, read 2026-11-30), but whether Graph sends null for such a domain has not been seen
        # (verify), so null is no answer. A child domain takes its root's value and carries none of its own, so one
        # without is not judged.
        # A domain whose only services are SharePoint's has nobody signing in with it (verify what Graph lists for one).
        $sitesOnly = { param($d) $x = @(& $v $d 'SupportedServices' | Where-Object { $_ }); $x.Count -gt 0 -and @($x | Where-Object { [string]$_ -notin 'Sharepoint', 'SharePointPublic', 'SharePointDefaultDomain' }).Count -eq 0 }
        $unset = @($managed | Where-Object { $null -eq (& $v $_ 'PasswordValidityPeriodInDays') -and -not (& $sitesOnly $_) })
        $rootUnsaid = @($unset | Where-Object { -not (Test-PostureRowValue $_ 'IsRoot') -or (& $v $_ 'IsRoot') -eq $true })
        $expiring = @($managed | Where-Object { $null -ne (& $v $_ 'PasswordValidityPeriodInDays') -and [long](& $v $_ 'PasswordValidityPeriodInDays') -lt 2147483647 })
        $found = $expiring.Count
        $facts.domainsWithPasswordExpiry = $(if ($found -gt 0 -or $rootUnsaid.Count -eq 0) { $found } else { $null })
        $affected.domainsWithPasswordExpiry = @($expiring | ForEach-Object { [ordered]@{ name = [string](& $v $_ 'Id'); detail = "passwords expire every $(& $v $_ 'PasswordValidityPeriodInDays') days" } })
        if ($rootUnsaid.Count -gt 0) {
            # There and null is Graph's null; anything else that is not there, a run from before it was collected.
            $nullRoots = @($rootUnsaid | Where-Object { (& $v $_ 'IsRoot') -eq $true -and (Test-PostureValuePresent $_ 'PasswordValidityPeriodInDays') -and (Test-PostureValuePresent $_ 'SupportedServices') })
            $unread = @($rootUnsaid | Where-Object { $_ -notin $nullRoots })
            $some = { param($List) @($List | Select-Object -First 5 | ForEach-Object { [string](& $v $_ 'Id') }) -join ', ' }
            $what = @(
                if ($nullRoots.Count -gt 0) { "$(Format-PostureCount $nullRoots.Count 'root domain has' 'root domains have') no password validity period set ($(& $some $nullRoots)), which Microsoft's page reads as its default of 90 days, and TenantKeep has not seen what Entra returns for such a domain; set the period to never expire to settle it" }
                if ($unread.Count -gt 0) { "01-domains.json does not say the password validity period of $(Format-PostureCount $unread.Count 'domain, whether it is a root domain, or which services it carries' 'domains, whether they are root domains, or which services they carry') ($(& $some $unread)); collect Entra again ($(Get-PostureResumeCommand -Collector Entra))" }
            ) -join '. '
            if ($found -gt 0) { $notes['ID-017'] = "Judged on the domains that say. $what." }
            else { $notEvaluated['ID-017'] = "No domain with password expiry among those that say. $what." }
        }
    }
    # Entra Password Protection: the custom banned list, and enforcement on-premises for hybrid identity.
    $dirSettings = & $load '02-directory-settings'
    # A settings object that does not say which template it is could be any of them: nothing in the file is judged.
    $settingsKnown = $null -ne $dirSettings -and (Test-PostureRowValue @($dirSettings | Where-Object { $_ }) 'TemplateId')
    if ($null -eq $dirSettings) { & $missing 'ID-018' '02-directory-settings'; & $missing 'ID-019' '02-directory-settings' }
    elseif (-not $settingsKnown) { foreach ($id in 'ID-018', 'ID-019') { $notEvaluated[$id] = 'A directory settings object in 02-directory-settings.json does not say which template it is.' } }
    else {
        $pr = @($dirSettings | Where-Object { $_ -and [string](& $v $_ 'TemplateId') -eq '5cf42378-d67d-4f36-ba46-e8b86229381d' })
        $pv = $(if ($pr.Count) { & $v $pr[0] 'Values' } else { $null })
        # No Password Rule Settings object: no custom list, as Microsoft has it for a tenant that never set one. An
        # object that does not carry a setting has no answer on that setting.
        $setting = { param([string] $Name, $Default) if (-not $pv) { $Default } else { & $v $pv $Name } }
        $check = & $setting 'EnableBannedPasswordCheck' 'False'
        $facts.bannedPasswordCheckEnabled = $(if ($null -eq $check) { $null } else { [string]$check -eq 'True' })
        $banned = & $setting 'BannedPasswordCount' 0
        $facts.bannedPasswordCount = $(if ($null -eq $banned) { $null } else { [int]$banned })
        $onPrem = & $setting 'EnableBannedPasswordCheckOnPremises' 'False'; $mode = & $setting 'BannedPasswordCheckOnPremisesMode' ''
        $facts.bannedPasswordOnPremEnforced = $(if ($null -eq $onPrem -or $null -eq $mode) { $null } else { [string]$onPrem -eq 'True' -and [string]$mode -eq 'Enforce' })
    }
    # More directory settings. A tenant that never changed a group of settings has no object for it, and Microsoft's
    # defaults apply: that is an answer where the default is documented, and no answer where it is not.
    if ($null -eq $dirSettings) { foreach ($id in 'ID-032', 'ID-036', 'ID-038', 'ID-039') { & $missing $id '02-directory-settings' } }
    elseif (-not $settingsKnown) { foreach ($id in 'ID-032', 'ID-036', 'ID-038', 'ID-039') { $notEvaluated[$id] = 'A directory settings object in 02-directory-settings.json does not say which template it is.' } }
    else {
        $settingsOf = { param([string] $TemplateId) $o = @($dirSettings | Where-Object { $_ -and [string](& $v $_ 'TemplateId') -eq $TemplateId }) | Select-Object -First 1; if ($o) { & $v $o 'Values' } }
        $isTrue = { param($x) [string]$x -match '(?i)^true$' }
        # ID-038: smart lockout. Microsoft's defaults are ten failed sign-ins and sixty seconds.
        $lockout = & $settingsOf '5cf42378-d67d-4f36-ba46-e8b86229381d'
        $threshold = $(if ($lockout -and [string](& $v $lockout 'LockoutThreshold') -match '^\d+$') { [int](& $v $lockout 'LockoutThreshold') } else { 10 })
        $seconds = $(if ($lockout -and [string](& $v $lockout 'LockoutDurationInSeconds') -match '^\d+$') { [int](& $v $lockout 'LockoutDurationInSeconds') } else { 60 })
        $maxThreshold = [int]$(if ($t.ContainsKey('maxLockoutThreshold')) { $t.maxLockoutThreshold } else { 10 }); $minSeconds = [int]$(if ($t.ContainsKey('minLockoutSeconds')) { $t.minLockoutSeconds } else { 60 })
        $facts.lockoutThreshold = $threshold; $facts.lockoutSeconds = $seconds
        $facts.smartLockoutOk = [bool]($threshold -le $maxThreshold -and $seconds -ge $minSeconds)
        # ID-032 and ID-039: Microsoft 365 groups. With no settings object everyone may create a group and no guest may own one.
        $unified = & $settingsOf '62375ab9-6b52-47ed-826b-58e47e0e304b'
        $facts.groupCreationOpenToAll = [bool](-not $unified -or [string](& $v $unified 'EnableGroupCreation') -eq '' -or (& $isTrue (& $v $unified 'EnableGroupCreation')))
        $facts.guestsCanOwnGroups = [bool]($unified -and (& $isTrue (& $v $unified 'AllowGuestsToBeGroupOwner')))
        # ID-036: a group or team owner agreeing to an app that reads the group's data. The default for a tenant with
        # no consent settings object is not one this check can state (verify), so it has no answer there. Nor for an
        # object without EnableGroupSpecificConsent: a live tenant's held the risky-app and admin consent request values
        # alone (2026-12-10). No Microsoft page read states a default for it (verify): its pages set it explicitly
        # (configure-risk-based-step-up-consent), and send a reader whose setting may have been granted otherwise to
        # the group owner consent policies assigned to the default user role (manage-group-owner-consent-policies, both
        # read 2026-12-10). Another collection reads the same object, so the admin center is what says.
        $consentSettings = & $settingsOf 'dffd5d46-495d-40a9-8e21-954ff55e198a'
        $ownerConsent = $(if ($consentSettings) { [string](& $v $consentSettings 'EnableGroupSpecificConsent') } else { '' })
        $whereSaid = 'Check Group owner consent for apps accessing data in the Entra admin center (Enterprise apps, Consent and permissions, User consent settings).'
        if (-not $ownerConsent -and -not $consentSettings) { $notEvaluated['ID-036'] = "The tenant has no consent settings object, so Microsoft's default for group owner consent applies, and the collection cannot read what that is. $whereSaid" }
        elseif (-not $ownerConsent) { $notEvaluated['ID-036'] = "The tenant's consent settings object (Consent Policy Settings) does not carry EnableGroupSpecificConsent, and the collection cannot read what applies without it, so whether group owners can consent to apps is not known. $whereSaid" }
        else { $facts.groupOwnersCanConsent = [bool](& $isTrue $ownerConsent) }
    }
    # ID-035: a consent request Microsoft judges risky (an unverified publisher asking for more than basic permissions)
    # goes to an administrator. Two places say it: the authorization policy, and the consent settings object where
    # the tenant has one. Either saying "allowed" fails; neither saying anything is Microsoft's default, which blocks
    # (verify). Both files are needed: one alone could pass a tenant the other would fail.
    if ($null -eq $authz) { & $missing 'ID-035' '02-authorization-policy' }
    elseif ($null -eq $dirSettings) { & $missing 'ID-035' '02-directory-settings' }
    elseif (-not $settingsKnown) { $notEvaluated['ID-035'] = 'A directory settings object in 02-directory-settings.json does not say which template it is.' }
    elseif (-not (Test-PostureValuePresent $authz 'allowUserConsentForRiskyApps')) { $notEvaluated['ID-035'] = "The authorization policy did not say whether people may consent to risky apps. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
    else {
        # There and null is Microsoft's default: "Default value is false" (authorizationPolicy, Graph v1.0; verify
        # that v1.0 returns the property for every tenant). Not there at all is no answer.
        $riskyAllowed = & $v $authz 'allowUserConsentForRiskyApps'
        $blockSetting = ''
        $cs = @($dirSettings | Where-Object { $_ -and [string](& $v $_ 'TemplateId') -eq 'dffd5d46-495d-40a9-8e21-954ff55e198a' }) | Select-Object -First 1
        if ($cs) { $blockSetting = [string](& $v $cs 'Values.BlockUserConsentForRiskyApps') }
        $facts.riskyConsentAllowed = [bool]($riskyAllowed -eq $true -or $blockSetting -match '(?i)^false$')
        $facts.riskyConsentSetting = $(if ($null -ne $riskyAllowed -or $blockSetting) { 'set' } else { 'Microsoft default' })
    }

    $consent = & $load '02-admin-consent-request-policy'
    if ($null -eq $consent) { & $missing 'ID-009' '02-admin-consent-request-policy' }
    else {
        # A policy that did not say whether the workflow is on, or who reviews, has no answer on either.
        $workflowOn = & $v $consent 'isEnabled'
        $facts.adminConsentWorkflowEnabled = $(if ($null -eq $workflowOn) { $null } else { [bool]($workflowOn -eq $true) })
        $facts.adminConsentReviewers = $(if (Test-PostureRowValue $consent 'reviewers') { @(& $v $consent 'reviewers').Count } else { $null })
    }
    # ID-037: a request nobody is told about waits until it expires. Judged only where the workflow is on (ID-009).
    if ($null -eq $consent) { & $missing 'ID-037' '02-admin-consent-request-policy' }
    elseif ($null -eq $facts.adminConsentWorkflowEnabled) { $notEvaluated['ID-037'] = 'The admin consent request policy did not say whether the workflow is on.' }
    elseif (-not $facts.adminConsentWorkflowEnabled) { $notEvaluated['ID-037'] = 'The admin consent workflow is off, so there are no requests to send a notice about. ID-009 comes first.' }
    elseif (-not (Test-PostureRowValue $consent 'notifyReviewers', 'remindersEnabled', 'requestDurationInDays')) { $notEvaluated['ID-037'] = 'The admin consent request policy did not say whether reviewers are notified and reminded, or how long a request lasts.' }
    else {
        $maxDays = [int]$(if ($t.ContainsKey('maxConsentRequestDays')) { $t.maxConsentRequestDays } else { 30 })
        $days = [int](& $v $consent 'requestDurationInDays')
        $gaps = @($(if ((& $v $consent 'notifyReviewers') -ne $true) { [ordered]@{ name = 'New requests'; detail = 'reviewers are not emailed when someone asks'; moduleLabel = $true } }),
            $(if ((& $v $consent 'remindersEnabled') -ne $true) { [ordered]@{ name = 'Reminders'; detail = 'reviewers are not reminded before a request expires'; moduleLabel = $true } }),
            $(if ($days -gt $maxDays) { [ordered]@{ name = 'Expiry'; detail = "a request stays open $days days (limit $maxDays)"; moduleLabel = $true } })) | Where-Object { $_ }
        $facts.consentRequestDays = $days
        $facts.consentRequestGaps = @($gaps).Count
        $affected.consentRequestGaps = @($gaps)
    }

    # ID-043: app registrations that sign in with a client secret. ID-044: a certificate valid for longer than the
    # threshold, start to end; evidence from before the lifetime was saved cannot say. ID-010: credentials expired or
    # near their date. The list has a row per application: read a row at a time from its JSON, keeping only the
    # registrations a check names.
    $maxDays = [int]$(if ($t.ContainsKey('maxCertificateLifetimeDays')) { $t.maxCertificateLifetimeDays } else { 180 })
    $warn = $AsOf.AddDays([int]$t.credentialExpiryWarningDays)
    $appState = @{ n = 0; secretsKnown = $true; lifetimes = $false; lifetimesUnsaid = 0; credentialsKnown = $true; redirectsUnsaid = 0 }
    $unsafeRedirects = [System.Collections.Generic.List[object]]::new()
    $redirectKinds = [ordered]@{ WildcardRedirects = 'with a wildcard'; HttpRedirects = 'over plain http'; ShortenerRedirects = 'on a URL shortener' }
    $withSecrets = [System.Collections.Generic.List[object]]::new(); $longLived = [System.Collections.Generic.List[object]]::new()
    $expired = [System.Collections.Generic.List[object]]::new(); $soon = [System.Collections.Generic.List[object]]::new()
    $lock = @{ multitenant = 0; unknown = 0 }; $unlocked = [System.Collections.Generic.List[object]]::new()
    $haveApps = Read-PostureEvidenceJsonRow -Folder $Evidence -Name '10-app-registrations' -OnRow {
        param($app)
        $appState.n++
        if ([int](Get-PostureValue $app 'Secrets') -gt 0) { $withSecrets.Add($app) }
        # A registration that does not say how many secrets it has, or how many have expired (EarliestExpiry is
        # empty on one with none), has no answer.
        if (-not (Test-PostureRowValue @($app) 'Secrets')) { $appState.secretsKnown = $false }
        if ($app -is [System.Collections.IDictionary] -and $app.Contains('LongestCertDays')) { $appState.lifetimes = $true }
        if ($null -eq (Get-PostureNumber $app 'LongestCertDays')) { $appState.lifetimesUnsaid++ }
        if ([int](Get-PostureValue $app 'LongestCertDays') -gt $maxDays) { $longLived.Add($app) }
        $expiredCount = [int](Get-PostureValue $app 'ExpiredCredentials')
        if ($expiredCount -gt 0) { $expired.Add($app) }
        if ((Get-PostureValue $app 'EarliestExpiry') -and $expiredCount -eq 0 -and (ConvertTo-PostureUtcDateTime (Get-PostureValue $app 'EarliestExpiry')) -lt $warn) { $soon.Add($app) }
        # ID-086: redirect addresses of a kind Microsoft says not to use, counted by the collector (Get-PostureRedirectSummary).
        $kinds = @(foreach ($k in $redirectKinds.get_Keys()) { $n = Get-PostureNumber $app $k; if ($n -gt 0) { "$n $($redirectKinds[$k])" } })
        if ($kinds.Count -gt 0) { $unsafeRedirects.Add([ordered]@{ name = [string](Get-PostureValue $app 'DisplayName'); detail = "redirect addresses: $($kinds -join ', ')" }) }
        elseif (@($redirectKinds.get_Keys() | Where-Object { $null -eq (Get-PostureNumber $app $_) }).Count -gt 0) { $appState.redirectsUnsaid++ }
        # ID-074 (Zero Trust 21777): the app instance property lock on a registration other organisations can use, the two
        # kinds Microsoft's test reads. An audience that is not there could be either.
        $audience = [string](Get-PostureValue $app 'SignInAudience')
        $locked = $(if (-not $audience -or $audience -in 'AzureADMultipleOrgs', 'AzureADandPersonalMicrosoftAccount') { Get-PostureValue $app 'PropertyLockEnabled' } else { $true })
        if ($audience -in 'AzureADMultipleOrgs', 'AzureADandPersonalMicrosoftAccount') { $lock.multitenant++ }
        if ($locked -isnot [bool] -or (-not $audience -and -not $locked)) { $lock.unknown++ }
        elseif (-not $locked) { $unlocked.Add([ordered]@{ name = [string](Get-PostureValue $app 'DisplayName'); detail = 'other organisations can use it and its app instance property lock is off' }) }
        if (-not (Test-PostureRowValue @($app) 'ExpiredCredentials') -or -not (Test-PostureRowPresent @($app) 'EarliestExpiry')) { $appState.credentialsKnown = $false }
    }
    if (-not $haveApps) { foreach ($id in 'ID-010', 'ID-043', 'ID-044', 'ID-074', 'ID-086') { & $missing $id '10-app-registrations' } }
    else {
        $facts.appsWithSecrets = $(if ($appState.secretsKnown) { $withSecrets.Count } else { $null })
        $affected.appsWithSecrets = @($withSecrets | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'DisplayName'); detail = (Format-PostureCount ([int](Get-PostureValue $_ 'Secrets')) 'client secret' 'client secrets') } })
        if ($appState.n -gt 0 -and -not $appState.lifetimes) { $notEvaluated['ID-044'] = "10-app-registrations.json was collected before certificate lifetimes were saved. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        else {
            # A registration whose certificates Graph did not send: what was found stands, and none found is no answer.
            $unsaid = "$(Format-PostureCount $appState.lifetimesUnsaid 'app registration does not say how long its' 'app registrations do not say how long their') certificates are valid"
            $facts.appsWithLongCertificates = $(if ($longLived.Count -gt 0 -or $appState.lifetimesUnsaid -eq 0) { $longLived.Count } else { $null })
            if ($appState.lifetimesUnsaid -gt 0 -and $longLived.Count -eq 0) { $notEvaluated['ID-044'] = "None is valid for too long among the certificates that were read, but $unsaid. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
            elseif ($appState.lifetimesUnsaid -gt 0) { $notes['ID-044'] = "Judged on the certificates that were read; $unsaid." }
            $affected.appsWithLongCertificates = @($longLived | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'DisplayName'); detail = "a certificate valid for $([int](Get-PostureValue $_ 'LongestCertDays')) days (limit $maxDays)" } })
        }
        $facts.appCredentialsExpired = $(if ($appState.credentialsKnown) { $expired.Count } else { $null })
        $facts.appCredentialsExpiringSoon = $(if ($appState.credentialsKnown) { $soon.Count } else { $null })
        $affected.appCredentialProblems = @(@($expired | ForEach-Object { [ordered]@{ name = (Get-PostureValue $_ 'DisplayName'); detail = (Format-PostureCount (Get-PostureValue $_ 'ExpiredCredentials') 'expired credential' 'expired credentials') } }) +
            @($soon | ForEach-Object { [ordered]@{ name = (Get-PostureValue $_ 'DisplayName'); detail = "credential expires $((ConvertTo-PostureUtcDateTime (Get-PostureValue $_ 'EarliestExpiry')).ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture))" } }))
    }

    if ($haveApps) {
        $facts.appsWithUnsafeRedirects = $(if ($unsafeRedirects.Count -gt 0 -or $appState.redirectsUnsaid -eq 0) { $unsafeRedirects.Count } else { $null })
        $affected.appsWithUnsafeRedirects = @($unsafeRedirects | Sort-Object { $_.name })
        if ($appState.redirectsUnsaid -gt 0 -and $unsafeRedirects.Count -eq 0) { $notEvaluated['ID-086'] = "$(Format-PostureCount $appState.redirectsUnsaid 'row of 10-app-registrations.json does not' 'rows of 10-app-registrations.json do not') say what the redirect addresses are like. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        elseif ($appState.redirectsUnsaid -gt 0) { $notes['ID-086'] = "Judged on the registrations whose rows say; $($appState.redirectsUnsaid) do not." }
        $facts.multitenantApps = $lock.multitenant
        $facts.multitenantAppsWithoutLock = $(if ($unlocked.Count -gt 0 -or $lock.unknown -eq 0) { $unlocked.Count } else { $null })
        $affected.multitenantAppsWithoutLock = @($unlocked | Sort-Object { $_.name })
        if ($unlocked.Count -eq 0 -and $lock.unknown -gt 0) { $notEvaluated['ID-074'] = "$(Format-PostureCount $lock.unknown 'row of 10-app-registrations.json does not' 'rows of 10-app-registrations.json do not') say who can use the application or whether its properties are locked. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        elseif ($lock.unknown -gt 0) { $notes['ID-074'] = "Judged on the registrations whose rows say; $($lock.unknown) do not." }
    }

    # ID-070 (Maester's MT.1063): every user who owns an app registration has MFA registered. The owners are in a file
    # of their own (10-app-registration-owners), read a row at a time, and each user owner is looked up by sign-in name
    # in the registration report. An owner the report does not have (Maester names service principals and disabled
    # users) is set aside and counted, as Maester skips it. An owner is counted once for each registration it owns, as
    # Maester lists each one. A registration whose owners are not all known (20 or more, the most Graph sends, or a
    # user owner with no sign-in name) can fail on the owners that were read but never pass.
    $ownerState = @{ n = 0; unread = 0; idsUnread = 0; appsUnsaid = 0 }
    # The owners by object id, for ID-076 below; ID-070 looks at sign-in names.
    $ownedById = [System.Collections.Generic.List[object]]::new()
    $ownedBy = [System.Collections.Generic.List[object]]::new(); $notAllKnown = [System.Collections.Generic.List[string]]::new()
    $haveOwners = Read-PostureEvidenceJsonRow -Folder $Evidence -Name '10-app-registration-owners' -OnRow {
        param($row)
        $ownerState.n++
        if (-not [string](Get-PostureValue $row 'AppId')) { $ownerState.appsUnsaid++ }
        $allOwners = Get-PostureValue $row 'OwnerIdsComplete'
        if (-not (Test-PostureRowValue @($row) 'OwnerIds') -or $allOwners -isnot [bool]) { $ownerState.idsUnread++ }
        else {
            $ids = @(([string](Get-PostureValue $row 'OwnerIds')).Split(';') | Where-Object { $_ })
            if ($ids.Count -gt 0 -or -not $allOwners) { $ownedById.Add(@{ kind = 'app registration'; name = [string](Get-PostureValue $row 'DisplayName'); ids = $ids; notAll = -not $allOwners }) }
        }
        if (-not (Test-PostureRowValue @($row) 'OwnerCount', 'UserOwnerCount', 'OwnersCapped') -or -not (Test-PostureRowPresent @($row) 'OwnerUpns')) { $ownerState.unread++; return }
        $name = [string](Get-PostureValue $row 'DisplayName')
        $upns = @(([string](Get-PostureValue $row 'OwnerUpns')).Split(';') | Where-Object { $_ })
        if ($upns.Count -gt 0) { $ownedBy.Add(@{ name = $name; upns = $upns }) }
        if (Test-PostureTrue (Get-PostureValue $row 'OwnersCapped')) { $notAllKnown.Add("$name (20 or more owners, of which only 20 were read)") }
        elseif ([int](Get-PostureValue $row 'UserOwnerCount') -gt $upns.Count) { $notAllKnown.Add("$name (a user owner with no sign-in name)") }
    }
    if (-not $haveOwners) { & $missing 'ID-070' '10-app-registration-owners' }
    elseif ($ownerState.unread -gt 0) { $notEvaluated['ID-070'] = "$(Format-PostureCount $ownerState.unread 'row of 10-app-registration-owners.json does not' 'rows of 10-app-registration-owners.json do not') say who owns the registration. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
    else {
        $ownerUpns = @($ownedBy | ForEach-Object { $_.upns } | Sort-Object -Unique)
        $registered = Find-PostureEvidenceRow -Folder $Evidence -Name '05-auth-registration' -Key 'UserPrincipalName' -Value $ownerUpns
        if ($null -eq $registered) { & $missing 'ID-070' '05-auth-registration' }
        # Not one owner in the report is more likely a report that does not say who each row is than owners who all
        # left: no answer rather than a pass.
        elseif ($ownerUpns.Count -gt 0 -and $registered.get_Count() -eq 0) { $notEvaluated['ID-070'] = "None of the $($ownerUpns.Count) owners of app registrations is in the registration report (05-auth-registration.json), so whether they registered MFA is not known." }
        else {
            $withoutMfa = [System.Collections.Generic.List[object]]::new(); $notInReport = 0; $unsaid = 0
            foreach ($owned in $ownedBy) {
                foreach ($upn in $owned.upns) {
                    if (-not $registered.ContainsKey($upn)) { $notInReport++; continue }
                    $row = $registered[$upn]
                    if (-not (Test-PostureRowValue @($row) 'IsMfaRegistered')) { $unsaid++; continue }
                    if (-not (Test-PostureTrue (Get-PostureValue $row 'IsMfaRegistered'))) { $withoutMfa.Add([ordered]@{ name = "$($owned.name): $upn"; detail = 'owner of the app registration with no MFA method registered' }) }
                }
            }
            $facts.appOwnersWithoutMfa = $withoutMfa.Count
            $affected.appOwnersWithoutMfa = @($withoutMfa | Sort-Object { $_.name })
            $gaps = @($(if ($unsaid -gt 0) { "$(Format-PostureCount $unsaid 'owner has' 'owners have') a row in the registration report that does not say whether MFA is registered" }),
                $(if ($notAllKnown.Count -gt 0) { "not every owner is known for $(@($notAllKnown | Select-Object -First 5) -join ', ')$(if ($notAllKnown.Count -gt 5) { " and $($notAllKnown.Count - 5) more" })" })) | Where-Object { $_ }
            if (@($gaps).Count -gt 0 -and $withoutMfa.Count -eq 0) { $notEvaluated['ID-070'] = "Whether every owner of an app registration has MFA registered is not known: $(@($gaps) -join '; ')."; $facts.appOwnersWithoutMfa = $null }
            elseif (@($gaps).Count -gt 0) { $notes['ID-070'] = "Judged on the owners that are known; $(@($gaps) -join '; ')." }
            elseif ($notInReport -gt 0) { $notes['ID-070'] = "$(Format-PostureCount $notInReport 'owner of app registrations is not in the registration report (a disabled or deleted account, or one Microsoft does not list) and was' 'owners of app registrations are not in the registration report (a disabled or deleted account, or one Microsoft does not list) and were') set aside, as Maester does." }
        }
    }

    # ID-071: no owner of an application that holds a directory role holds less than the application does. Whoever owns
    # it can add a credential and act with its role, so an owner without the role is an elevation of privilege, the one
    # Microsoft's page on application owners warns of (overview-assign-app-owners, 2024-12-06, read 2026-12-01); the same
    # page asks for at least two owners where possible, so an owner who holds the role is no finding. An owner holds it
    # when the role is assigned to them, directly or through a group, over the whole tenant or over the scope the
    # application has it, or when they are a Global Administrator or Privileged Role Administrator, who can take any role.
    # Eligible, or activated for now, is not enough: owning the application uses the role without activating it. Where a
    # group holds a role, or the holders' file is there, the summaries must say whose members were read.
    # Every directory role counts, held, eligible or activated, at any scope. The holders are looked up by id in the
    # service principal list, and their registrations' owners by application id, never loaded whole. A managed identity
    # and an application from another organisation have no registration here and are judged on the service principal
    # alone. A role an application holds through a group is not counted (verify whether it can hold one that way).
    if ($null -eq $active) { & $missing 'ID-071' '04-role-assignments-active' }
    else {
        $spRows = @(@($active) + @($eligible) | Where-Object { $_ -and [string](Get-PostureValue $_ 'PrincipalType') -eq 'servicePrincipal' })
        $rolesOf = @{}
        foreach ($r in $spRows) {
            $id = [string](Get-PostureValue $r 'PrincipalId')
            if (-not $id) { continue }
            if (-not $rolesOf.ContainsKey($id)) { $rolesOf[$id] = [System.Collections.Generic.List[object]]::new() }
            $rolesOf[$id].Add($r)
        }
        $spIds = @($rolesOf.get_Keys())
        $roleSps = Find-PostureEvidenceRow -Folder $Evidence -Name '10-service-principals' -Key 'Id' -Value $spIds
        $appIdsOf = @($(if ($null -ne $roleSps) { $roleSps.get_Values() | ForEach-Object { [string](Get-PostureValue $_ 'AppId') } | Where-Object { $_ } }))
        $registrations = Find-PostureEvidenceRow -Folder $Evidence -Name '10-app-registration-owners' -Key 'AppId' -Value $appIdsOf
        if ($null -eq $roleSps) { & $missing 'ID-071' '10-service-principals' }
        elseif ($null -eq $registrations) { & $missing 'ID-071' '10-app-registration-owners' }
        elseif (@(@($active) + @($eligible) | Where-Object { $_ -and -not (Test-PostureRowValue @($_) 'PrincipalType') }).Count -gt 0) { $notEvaluated['ID-071'] = "A role assignment in 04-role-assignments-active.json does not say what kind of principal holds it. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        elseif (@($spRows | Where-Object { -not (Test-PostureRowValue @($_) 'PrincipalId') }).Count -gt 0) { $notEvaluated['ID-071'] = "A role assignment held by a service principal in 04-role-assignments-active.json does not say which one. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        else {
            # Who holds which role where: the assignments by principal, and the people and the service principals who hold
            # one through a group. An owner who is not found to hold the role is a finding only when all of it was read.
            $viaGroup = @(@(& $load '04-role-holders') | Where-Object { $_ }); $viaGroupSp = @(@(& $load '04-role-holders-service-principals') | Where-Object { $_ })
            $heldBy = [System.Collections.Generic.Dictionary[string, System.Collections.Generic.HashSet[string]]]::new([System.StringComparer]::OrdinalIgnoreCase)
            $holderSummary = & $load '04-role-holders-summary'; $spSummaryFile = & $load '04-role-holders-service-principals-summary'
            $groupsHold = @($holders.groups).Count -gt 0
            $whole = -not (Get-PostureRoleHolderGap -Holder $holders)
            if (($groupsHold -or $viaGroup.Count -gt 0) -and ($null -eq $holderSummary -or -not (Test-PostureRowValue @($holderSummary) 'GroupsNotRead', 'EligibleMembersNotRead'))) { $whole = $false }
            if (($groupsHold -or $viaGroupSp.Count -gt 0) -and ($null -eq (& $load '04-role-holders-service-principals') -or $null -eq $spSummaryFile -or -not (Test-PostureRowValue @($spSummaryFile) 'ServicePrincipalGroupsNotRead') -or @(& $v $spSummaryFile 'ServicePrincipalGroupsNotRead' | Where-Object { $_ }).Count -gt 0)) { $whole = $false }
            foreach ($set in @(@{ rows = @($active | Where-Object { $_ }); key = 'PrincipalId'; how = @() }, @{ rows = $viaGroup; key = 'UserId'; how = @('Held') }, @{ rows = $viaGroupSp; key = 'ServicePrincipalId'; how = @('Held') })) {
                foreach ($row in $set.rows) {
                    if (-not (Test-PostureRowValue @($row) (@($set.key, 'RoleDefinitionId', 'DirectoryScopeId', 'AssignmentType') + $set.how))) { $whole = $false; continue }
                    if ([string](Get-PostureValue $row 'AssignmentType') -in 'Eligible', 'Activated') { continue }
                    if ($set.how -and [string](Get-PostureValue $row 'Held') -notin 'Direct', 'Group') { continue }
                    $who = [string](Get-PostureValue $row $set.key)
                    if (-not $heldBy.ContainsKey($who)) { $heldBy[$who] = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase) }
                    $null = $heldBy[$who].Add("$([string](Get-PostureValue $row 'RoleDefinitionId'))|$([string](Get-PostureValue $row 'DirectoryScopeId'))")
                }
            }
            # Global Administrator and Privileged Role Administrator, by template id, which a built-in role has as its own.
            $anyRole = '62e90394-69f5-4237-9190-012177145e10|/', 'e8611ab8-c189-46e8-94e1-60213ab1f814|/'
            $covers = {
                param([string] $Owner, $Roles)
                if (-not $heldBy.ContainsKey($Owner)) { return $false }
                $holds = $heldBy[$Owner]
                foreach ($any in $anyRole) { if ($holds.Contains($any)) { return $true } }
                foreach ($r in $Roles) {
                    $role = [string](Get-PostureValue $r 'RoleDefinitionId')
                    if (-not $holds.Contains("$role|/") -and -not $holds.Contains("$role|$([string](Get-PostureValue $r 'DirectoryScopeId'))")) { return $false }
                }
                $true
            }
            $owned = [System.Collections.Generic.List[object]]::new(); $unknown = [System.Collections.Generic.List[string]]::new(); $alone = [System.Collections.Generic.List[string]]::new()
            foreach ($id in $spIds) {
                $roles = @($rolesOf[$id] | ForEach-Object { [string](Get-PostureValue $_ 'Role') } | Where-Object { $_ } | Sort-Object -Unique)
                if (-not $roleSps.ContainsKey($id)) { $unknown.Add('is not in the service principal list'); continue }
                $sp = $roleSps[$id]
                if ($null -eq (Get-PostureNumber $sp 'OwnerCount') -or -not [string](Get-PostureValue $sp 'AppId')) { $unknown.Add('has a row that does not say how many owners it has'); continue }
                $appId = [string](Get-PostureValue $sp 'AppId')
                $ownApp = (Test-PostureTrue (Get-PostureValue $sp 'HomeTenantApp')) -and [string](Get-PostureValue $sp 'ServicePrincipalType') -eq 'Application'
                $ownedRows = [System.Collections.Generic.List[object]]::new(); $ownedRows.Add($sp)
                if ($registrations.ContainsKey($appId)) { $ownedRows.Add($registrations[$appId]) }
                # Its own registration is not in the owner list: deleted, most likely, which leaves the service principal
                # working with nobody able to own the registration. Judged on the service principal alone (verify on a
                # tenant with such an application); collecting again would not bring the registration back.
                elseif ($ownApp -and $ownerState.appsUnsaid -gt 0) { $unknown.Add('may have an app registration whose row does not say which application it is') }
                elseif ($ownApp) { $alone.Add([string](Get-PostureValue $sp 'DisplayName')) }
                $ownerSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase); $gap = ''
                foreach ($row in $ownedRows) {
                    # From the CSV when the lookup reads it, so as a number and a flag rather than as JSON's types.
                    $ownerCount = Get-PostureNumber $row 'OwnerCount'
                    if ($null -eq $ownerCount) { $gap = 'has an app registration whose owners were not read'; continue }
                    if ($ownerCount -eq 0) { continue }
                    $allNamed = Get-PostureFlag $row 'OwnerIdsComplete'
                    if (-not (Test-PostureRowValue @($row) 'OwnerIds') -or $null -eq $allNamed) { $gap = 'has owners its row does not name'; continue }
                    foreach ($o in @(([string](Get-PostureValue $row 'OwnerIds')).Split(';') | Where-Object { $_ })) { $null = $ownerSet.Add($o) }
                    if (-not $allNamed) { $gap = 'has more owners than were read' }
                }
                $roleKnown = Test-PostureRowValue @($rolesOf[$id]) 'RoleDefinitionId', 'DirectoryScopeId'
                $without = @($ownerSet | Where-Object { -not (& $covers $_ $rolesOf[$id]) })
                if ($without.Count -gt 0 -and $roleKnown -and $whole) { $owned.Add([ordered]@{ name = [string](Get-PostureValue $sp 'DisplayName'); detail = "$(Format-PostureCount $without.Count 'owner' 'owners') without its role$(if ($gap) { ", and it $gap" }); holds $($roles -join ', ')" }) }
                elseif ($without.Count -gt 0) { $unknown.Add('has an owner who may hold its role: the role holders were not all read') }
                elseif ($gap) { $unknown.Add($gap) }
            }
            $facts.appsOwnedBelowTheirRole = $owned.Count
            $affected.appsOwnedBelowTheirRole = @($owned | Sort-Object { $_.name })
            # The eligible list is optional (no PIM, no file), but one written by a step that then failed may leave out
            # an application that is eligible for a role.
            $eligiblePart = @(Get-PosturePartialEvidence -Folder $Evidence | Where-Object { [string]$_.name -eq '04-role-assignments-pim-eligible' }).Count -gt 0
            # A role held by a kind of principal this version does not know could be held by an application under
            # another name. The kinds are the collector's, from the principal's @odata.type on Graph's
            # unifiedRoleAssignment: user, group, servicePrincipal (verify that no other directory object holds a role).
            $oddPrincipal = @(@($active) + @($eligible) | Where-Object { $_ -and [string](Get-PostureValue $_ 'PrincipalType') -notin 'user', 'group', 'servicePrincipal' } | ForEach-Object { "'$([string](Get-PostureValue $_ 'PrincipalType'))' holding $([string](Get-PostureValue $_ 'Role')) ($([string](Get-PostureValue $_ 'PrincipalId')))" } | Select-Object -Unique)
            $why = @($(if ($unknown.Count -gt 0) { "$($unknown.Count) of the $($spIds.Count) applications that hold a directory role cannot be judged: $(@($unknown | Sort-Object -Unique) -join '; ') (collect Entra again)" }),
                $(if ($eligiblePart) { '04-role-assignments-pim-eligible.json was read in part (Run Health says why), so an application eligible for a role may be missing' }),
                $(if ($oddPrincipal.Count -gt 0) { "$(Format-PostureCount $oddPrincipal.Count 'role assignment is' 'role assignments are') held by a kind of principal TenantKeep does not know, which could be an application: $(@($oddPrincipal | Select-Object -First 5) -join '; ')" })) | Where-Object { $_ }
            if (@($why).Count -gt 0) {
                $text = "$(@($why) -join '. ')."
                if ($owned.Count -eq 0) { $notEvaluated['ID-071'] = $text; $facts.appsOwnedBelowTheirRole = $null } else { $notes['ID-071'] = $text }
            }
            elseif ($alone.Count -gt 0) { $notes['ID-071'] = "Judged on the enterprise application alone for $(@($alone | Sort-Object -Unique) -join ', '): its app registration is not in this tenant's list, most likely deleted." }
        }
    }

    $perms = & $load '10-graph-app-permissions'
    $high = @('Directory.ReadWrite.All', 'RoleManagement.ReadWrite.Directory', 'Application.ReadWrite.All', 'AppRoleAssignment.ReadWrite.All',
        'Mail.ReadWrite', 'Mail.Send', 'Mail.Read', 'MailboxSettings.ReadWrite', 'Files.ReadWrite.All', 'Files.Read.All', 'Sites.FullControl.All', 'Sites.Manage.All', 'Sites.ReadWrite.All', 'Sites.Read.All',
        'User.ReadWrite.All', 'Group.ReadWrite.All', 'GroupMember.ReadWrite.All', 'Policy.ReadWrite.ConditionalAccess', 'Policy.ReadWrite.AuthenticationMethod',
        'UserAuthenticationMethod.ReadWrite.All', 'DeviceManagementConfiguration.ReadWrite.All', 'PrivilegedAccess.ReadWrite.AzureAD')
    if ($null -eq $perms) { & $missing 'ID-011' '10-graph-app-permissions' }
    else {
        # The same kind of permission on Office 365 Exchange Online (full_access_as_app) and Office 365 SharePoint Online, which are APIs of their own: a grant there is not among Graph's.
        $otherPerms = & $load '10-exchange-sharepoint-app-permissions'
        $allPerms = @(@($perms) + @($otherPerms) | Where-Object { $_ })
        # By API: a name means another thing on each (User.ReadWrite.All on SharePoint is user profiles, on Graph the
        # directory's accounts). Exchange.ManageAsApp is not here: it opens nothing until the application is given a
        # directory or Exchange role, which is what decides what it may do, and TenantKeep's own scheduled Purview read
        # holds it beside Global Reader (deploy/setup/New-PosturePurviewApp.ps1).
        $highOn = @{ 'Office 365 Exchange Online' = @('full_access_as_app'); 'Office 365 SharePoint Online' = @('Sites.FullControl.All', 'Sites.Manage.All', 'Sites.ReadWrite.All', 'Sites.Read.All') }
        $hits = @(@(@($perms) | Where-Object { $_ -and (Get-PostureValue $_ 'Permission') -in $high }) +
            @(@($otherPerms) | Where-Object { $_ -and [string](Get-PostureValue $_ 'Resource') -and $highOn.ContainsKey([string](Get-PostureValue $_ 'Resource')) -and (Get-PostureValue $_ 'Permission') -in $highOn[[string](Get-PostureValue $_ 'Resource')] }))
        # A grant that does not say which permission it is could be any of them, and a list not read whole may hold one:
        # a grant seen stands, none seen is no answer.
        $otherPart = @(Get-PosturePartialEvidence -Folder $Evidence | Where-Object { [string]$_.name -eq '10-exchange-sharepoint-app-permissions' }).Count -gt 0
        $permGap = @($(if ($null -eq $otherPerms) { '10-exchange-sharepoint-app-permissions.json was not collected, so the application permissions on Exchange Online and SharePoint Online were not read' } elseif ($otherPart) { '10-exchange-sharepoint-app-permissions.json was read in part' }),
            $(if (-not (Test-PostureRowValue $allPerms 'Permission') -or -not (Test-PostureRowValue @(@($otherPerms) | Where-Object { $_ }) 'Resource')) { 'a grant does not say which permission it is, or on which API' })) | Where-Object { $_ }
        $facts.highPrivilegeAppPermissions = $(if ($hits.Count -gt 0 -or @($permGap).Count -eq 0) { $hits.Count } else { $null })
        if (@($permGap).Count -gt 0) {
            $gapText = @($permGap) -join '; '
            if ($hits.Count -gt 0) { $notes['ID-011'] = "Judged on the grants that were read; $gapText." }
            else { $notEvaluated['ID-011'] = "No high-privilege application permission among the grants that were read, but $gapText. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        }
        $affected.highPrivilegeAppPermissions = @($hits | ForEach-Object { $api = [string](& $v $_ 'Resource'); [ordered]@{ name = "$((Get-PostureValue $_ 'PrincipalDisplayName')): $((Get-PostureValue $_ 'Permission'))"; detail = "application permission$(if ($api) { " on $api" })$(if ($grantedUtc = Format-PostureUtcTime (& $v $_ 'CreatedDateTime')) { " granted $grantedUtc" })" } })
    }

    # ID-078 and ID-079: permissions with a direct, or an indirect, path to Global Administrator, held by an application
    # itself or granted for it to act for a signed-in user. The two lists are those Maester 3.0.0 reads for MT.1050 and
    # MT.1051 (Test-MtHighRiskAppPermissions, after Emilien Socchi's azure-tiering). As it does, an application
    # permission is one of Microsoft Graph's, and a delegated one is judged by its name whatever API it is for. The
    # delegated grants are read a row at a time; a client and permission are kept once, with how many grants. An
    # application permission Graph's own list does not name, or a grant that does not say its scope, could be any.
    $pathTo = @{
        Direct   = @('Policy.ReadWrite.ConditionalAccess', 'PrivilegedAccess.ReadWrite.AzureADGroup', 'PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup', 'RoleAssignmentSchedule.ReadWrite.Directory',
            'RoleManagement.ReadWrite.Directory', 'User.DeleteRestore.All', 'User.EnableDisableAccount.All', 'UserAuthenticationMethod.ReadWrite.All')
        Indirect = @('AdministrativeUnit.ReadWrite.All', 'AppRoleAssignment.ReadWrite.All', 'Application.ReadWrite.All', 'Application.ReadWrite.OwnedBy', 'DeviceManagementConfiguration.ReadWrite.All',
            'DeviceManagementRBAC.ReadWrite.All', 'Directory.ReadWrite.All', 'Domain.ReadWrite.All', 'EntitlementManagement.ReadWrite.All', 'Group.ReadWrite.All', 'GroupMember.ReadWrite.All',
            'Organization.ReadWrite.All', 'Policy.ReadWrite.AuthenticationMethod', 'Policy.ReadWrite.PermissionGrant', 'PrivilegedEligibilitySchedule.ReadWrite.AzureADGroup',
            'RoleEligibilitySchedule.ReadWrite.Directory', 'RoleManagementPolicy.ReadWrite.AzureADGroup', 'RoleManagementPolicy.ReadWrite.Directory', 'User-PasswordProfile.ReadWrite.All', 'User.ReadWrite.All')
    }
    $pathOf = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($kind in 'Direct', 'Indirect') { foreach ($name in $pathTo[$kind]) { $pathOf[$name] = $kind } }
    $grantState = @{ unsaid = 0 }; $delegatedHits = [ordered]@{}
    $haveGrants = Read-PostureEvidenceJsonRow -Folder $Evidence -Name '10-oauth2-delegated-grants' -OnRow {
        param($grant)
        $scope = & $v $grant 'Scope'
        if ($null -eq $scope) { $grantState.unsaid++; return }
        foreach ($name in ([string]$scope -split '\s+')) {
            if (-not $name -or -not $pathOf.ContainsKey($name)) { continue }
            $key = "$([string](& $v $grant 'ClientId'))|$($name.ToLowerInvariant())"
            if (-not $delegatedHits.Contains($key)) { $delegatedHits[$key] = @{ client = [string](& $v $grant 'ClientId'); permission = $name; everyone = $false; users = 0 } }
            if ([string](& $v $grant 'ConsentType') -eq 'AllPrincipals') { $delegatedHits[$key].everyone = $true } else { $delegatedHits[$key].users++ }
        }
    }
    if ($null -eq $perms) { foreach ($id in 'ID-078', 'ID-079') { & $missing $id '10-graph-app-permissions' } }
    elseif (-not $haveGrants) { foreach ($id in 'ID-078', 'ID-079') { & $missing $id '10-oauth2-delegated-grants' } }
    else {
        $permRows = @($perms | Where-Object { $_ })
        $unnamed = @($permRows | Where-Object { -not [string](& $v $_ 'Permission') }).Count
        $clientIds = @($delegatedHits.get_Values() | ForEach-Object { $_.client } | Where-Object { $_ } | Sort-Object -Unique)
        $clients = $(if ($clientIds.Count -gt 0) { Find-PostureEvidenceRow -Folder $Evidence -Name '10-service-principals' -Key 'Id' -Value $clientIds } else { @{} })
        $gaps = @($(if ($unnamed -gt 0) { "$(Format-PostureCount $unnamed 'application permission' 'application permissions') came back without a name" }), $(if ($grantState.unsaid -gt 0) { Format-PostureCount $grantState.unsaid 'delegated grant does not say what it grants' 'delegated grants do not say what they grant' })) | Where-Object { $_ }
        foreach ($set in @(@{ id = 'ID-078'; kind = 'Direct'; fact = 'appsWithDirectAdminPath' }, @{ id = 'ID-079'; kind = 'Indirect'; fact = 'appsWithIndirectAdminPath' })) {
            $found = [System.Collections.Generic.List[object]]::new()
            foreach ($row in $permRows) {
                $name = [string](& $v $row 'Permission')
                if ($name -and $pathOf.ContainsKey($name) -and $pathOf[$name] -eq $set.kind) { $found.Add([ordered]@{ name = "$([string](& $v $row 'PrincipalDisplayName')): $name"; detail = 'application permission: it needs no signed-in user' }) }
            }
            foreach ($hit in @($delegatedHits.get_Values() | Where-Object { $pathOf[$_.permission] -eq $set.kind })) {
                $who = $(if ($null -ne $clients -and $hit.client -and $clients.ContainsKey($hit.client)) { [string](& $v $clients[$hit.client] 'DisplayName') } else { '' })
                if (-not $who) { $who = $hit.client }
                $found.Add([ordered]@{ name = "$($who): $($hit.permission)"; detail = "delegated, for $(if ($hit.everyone) { 'every user' } else { Format-PostureCount $hit.users 'user' 'users' })" })
            }
            $facts[$set.fact] = $(if ($found.Count -gt 0 -or @($gaps).Count -eq 0) { $found.Count } else { $null })
            $affected[$set.fact] = @($found | Sort-Object { $_.name })
            if (@($gaps).Count -gt 0) {
                if ($found.Count -eq 0) { $notEvaluated[$set.id] = "$(@($gaps) -join ' and '), so whether one is among these permissions is not known. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
                else { $notes[$set.id] = "Judged on the permissions that are named; $(@($gaps) -join ' and ')." }
            }
        }
    }

    # ID-081 (Maester's MT.1030): PIM's alert "Administrators aren't using their privileged roles" names nobody. Maester
    # keeps the roles of its own Control Plane list and leaves out the emergency accounts it works out; every role and
    # every account the alert names counts here, so a tenant that fails its test fails this. An emergency account holds
    # its role permanently and has nothing to activate, so it is not expected in this alert (verify); one the alert does
    # name is eligible, and that is worth knowing. An alert that is off names nobody and says nothing.
    # Whether an alert has ever scanned the tenant: the date of the last run, there and not the year 1.
    $alertRan = { param($Alert) $x = & $v $Alert 'LastScannedDateTime'; $day = $(if ($x) { ConvertTo-PostureUtcDateTime $x }); [bool]($day -and $day.Year -gt 2010) }
    # PIM scans for its alerts only in a tenant with Entra ID P2 or Entra ID Governance. Where the subscriptions, read
    # whole, show that no enabled one carries either plan set up (a suite that includes Entra ID P2 counts; a suspended
    # subscription does not), the three alert checks are not applicable, whatever the profile lists, rather than asking
    # for a scan the tenant cannot run. Where a subscription that could carry them does not say its state, its plans or
    # whether a plan is set up (Test-PostureServicePlanHeld answers null), whether PIM can scan is not known and the
    # three have no answer. Without the list, or with it read in part, the alerts decide as before: the list is not
    # what they are judged on, and the alerts' own files say whether PIM scanned.
    $pimSkus = @((& $load '01-subscribed-skus') | Where-Object { $_ })
    if ($pimSkus.Count -gt 0 -and @(Get-PosturePartialEvidence -Folder $Evidence | Where-Object { [string]$_.name -eq '01-subscribed-skus' }).Count -eq 0) {
        # A subscription in Warning is in its grace period and still held, as the licence gate counts it.
        $pimHeld = Test-PostureServicePlanHeld -Sku $pimSkus -Plan 'AAD_PREMIUM_P2', 'Entra_Identity_Governance' -Counted 'Enabled', 'Warning'
        foreach ($id in 'ID-081', 'ID-084', 'ID-085') {
            if ($pimHeld -eq $false) { $notLicensed[$id] = 'No enabled subscription in 01-subscribed-skus.json carries Entra ID P2 or Entra ID Governance, which PIM needs to scan for its alerts, whatever the profile lists. Nothing to collect or scan.' }
            elseif ($null -eq $pimHeld) { $notEvaluated[$id] = "Whether the tenant holds Entra ID P2 or Entra ID Governance, which PIM needs to scan for its alerts, is not known: a subscription in 01-subscribed-skus.json does not say its state, its service plans or whether a plan is set up. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        }
    }
    $pimAlert = & $load '04-pim-alerts'
    if ($null -eq $pimAlert) { & $missing 'ID-081' '04-pim-alerts' }
    else {
        $alertActive = & $v $pimAlert 'IsActive'; $alertOn = & $v $pimAlert 'IsEnabled'
        $idle = @(@(& $v $pimAlert 'Incidents') | Where-Object { $_ })
        if ($alertActive -isnot [bool] -or ($alertActive -and -not (Test-PostureValuePresent $pimAlert 'Incidents'))) { $notEvaluated['ID-081'] = "04-pim-alerts.json does not say whether the alert is active or whom it names. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        elseif ($alertActive -and $idle.Count -eq 0) { $notEvaluated['ID-081'] = "04-pim-alerts.json says the alert is active and names nobody, so whom it found is not known. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        elseif (-not $alertActive -and -not (& $alertRan $pimAlert)) { $notEvaluated['ID-081'] = '04-pim-alerts.json does not say the alert has ever run, so that it is not active says nothing. Open PIM, Microsoft Entra roles, Alerts, scan, and collect again.' }
        elseif (-not $alertActive -and $alertOn -ne $true) { $notEvaluated['ID-081'] = $(if ($alertOn -eq $false) { 'The PIM alert for administrators who do not use their privileged roles is turned off, so it names nobody. Turn it on in PIM, Microsoft Entra roles, Alerts, Setting, and collect again after its next scan.' } else { '04-pim-alerts.json does not say whether the PIM alert for administrators who do not use their privileged roles is on.' }) }
        else {
            $facts.eligibleRolesNotUsed = $(if ($alertActive) { $idle.Count } else { 0 })
            $affected.eligibleRolesNotUsed = @($(if ($alertActive) { $idle }) | Where-Object { $_ } | ForEach-Object {
                    $who = [string](& $v $_ 'AssigneeUserPrincipalName'); if (-not $who) { $who = [string](& $v $_ 'AssigneeDisplayName') }
                    $last = & $v $_ 'LastActivationDateTime'
                    $day = $(if ($last) { ConvertTo-PostureUtcDateTime $last })
                    $emergency = & $isBreakGlassUser $who ([string](& $v $_ 'AssigneeDisplayName'))
                    [ordered]@{ name = "$who`: $([string](& $v $_ 'Role'))"; detail = "$(if ($day -and $day.Year -gt 2010) { "last activated $($day.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture))" } else { 'no activation on record' })$(if ($emergency) { '; a break-glass account, which should hold its role permanently' })" }
                } | Sort-Object { $_.name })
        }
    }

    # ID-084 and ID-085 (Maester's MT.1031): PIM's alerts on stale accounts in a privileged role and on roles assigned
    # outside PIM name nobody, whatever the role. ID-085 counts every account, so a tenant that fails MT.1031 fails it.
    # ID-084 leaves out a break-glass account that signed in within 90 days: Microsoft's page asks for a test at least every
    # 90 days (security-emergency-access, 2026-06-04), and the alert's window, which the tenant sets, may be shorter. One
    # past the 90 days counts, and one with no date has no answer unless another account fails. Maester's MT.1029 leaves
    # out emergency accounts it works out itself, so ID-084 is not filed under it. An alert that is off, never ran, or is
    # active and names nobody says nothing.
    foreach ($a in @(
            @{ id = 'ID-084'; file = '04-pim-alert-stale'; fact = 'pimStaleAccounts'; about = 'potential stale accounts in a privileged role'; date = 'LastSignInDateTime'; when = 'last sign-in'; never = 'no sign-in on record'; emergency = 'a break-glass account, whose sign-in is to be tested at least every 90 days' }
            @{ id = 'ID-085'; file = '04-pim-alert-outside'; fact = 'pimAssignedOutside'; about = 'roles assigned outside PIM'; date = 'AssignmentCreatedDateTime'; when = 'assigned'; never = 'no date on record'; emergency = 'a break-glass account, whose permanent assignment is to be made in PIM' }
        )) {
        $alert = & $load $a.file
        if ($null -eq $alert) { & $missing $a.id $a.file; continue }
        $isActive = & $v $alert 'IsActive'; $isOn = & $v $alert 'IsEnabled'
        $named = @(@(& $v $alert 'Incidents') | Where-Object { $_ })
        if ($isActive -isnot [bool] -or ($isActive -and -not (Test-PostureValuePresent $alert 'Incidents'))) { $notEvaluated[$a.id] = "$($a.file).json does not say whether the alert is active or whom it names. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))."; continue }
        if ($isActive -and $named.Count -eq 0) { $notEvaluated[$a.id] = "$($a.file).json says the alert is active and names nobody, so whom it found is not known. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))."; continue }
        if (-not $isActive -and -not (& $alertRan $alert)) { $notEvaluated[$a.id] = "$($a.file).json does not say the alert has ever run, so that it is not active says nothing. Open PIM, Microsoft Entra roles, Alerts, scan, and collect again."; continue }
        if (-not $isActive -and $isOn -ne $true) { $notEvaluated[$a.id] = $(if ($isOn -eq $false) { "The PIM alert for $($a.about) is turned off, so it names nobody. Turn it on in PIM, Microsoft Entra roles, Alerts, Setting, and collect again after its next scan." } else { "$($a.file).json does not say whether the PIM alert for $($a.about) is on." }); continue }
        $counted = [System.Collections.Generic.List[object]]::new(); $tested = 0; $undated = 0
        foreach ($incident in @($(if ($isActive) { $named }))) {
            if (-not $incident) { continue }
            $who = [string](& $v $incident 'AssigneeUserPrincipalName'); if (-not $who) { $who = [string](& $v $incident 'AssigneeDisplayName') }
            $dateValue = & $v $incident $a.date
            $day = $(if ($dateValue) { ConvertTo-PostureUtcDateTime $dateValue })
            if ($day -and $day.Year -le 2010) { $day = $null }
            $emergency = & $isBreakGlassUser $who ([string](& $v $incident 'AssigneeDisplayName'))
            if ($emergency -and $a.id -eq 'ID-084') {
                if (-not $day) { $undated++; continue }
                if ($day -ge $AsOf.AddDays(-90)) { $tested++; continue }
            }
            $counted.Add([ordered]@{ name = "$who`: $([string](& $v $incident 'Role'))"; detail = "$(if ($day) { "$($a.when) $($day.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture))" } else { $a.never })$(if ($emergency) { "; $($a.emergency)" })" })
        }
        $facts[$a.fact] = $counted.Count
        $affected[$a.fact] = @($counted | Sort-Object { $_.name })
        if ($a.id -ne 'ID-084') { continue }
        if ($undated -gt 0) {
            $what = "$(Format-PostureCount $undated 'break-glass account the alert names carries no date of a last sign-in, so whether it was' 'break-glass accounts the alert names carry no date of a last sign-in, so whether they were') tested in the last 90 days is not known"
            if ($counted.Count -gt 0) { & $addNote 'ID-084' "Judged on the other accounts; $what." }
            else { $notEvaluated['ID-084'] = "No other account is named, but $what. Test their sign-in and collect Entra again ($(Get-PostureResumeCommand -Collector Entra))."; $facts[$a.fact] = $null; continue }
        }
        # The window, where Graph sent one, and who was left out.
        $days = $null
        $windowText = [string](& $v $alert 'Window')
        if ($windowText) { try { $days = [int][System.Xml.XmlConvert]::ToTimeSpan($windowText).TotalDays } catch { $days = $null } }
        $say = @(
            $(if ($counted.Count -gt 0) { "$($counted.Count) account and role named." })
            $(if ($tested -gt 0) { "$(Format-PostureCount $tested 'break-glass account' 'break-glass accounts') left out: signed in within the last 90 days, as Microsoft asks." })
            $(if ($days -and $isActive) { "The alert counts accounts with no sign-in for $days days." })
        ) | Where-Object { $_ }
        if (@($say).Count -gt 0) { $reasons['ID-084'] = @($say) -join ' ' }
    }

    # ID-082 (Maester's MT.1112): no enabled account is linked, in Defender, to a person whose primary account is
    # disabled. Each row is one such account. Privileged or not, as Maester counts them (the collector says why).
    $linked = & $load 'def-11-linked-accounts'
    if ($null -eq $linked) { $notEvaluated['ID-082'] = "def-11-linked-accounts.json was not collected (Defender collector; needs ThreatHunting.Read.All and the IdentityAccountInfo table of Microsoft Defender for Identity; check errors.txt)." }
    elseif (-not (Test-PostureValuePresent $linked 'Rows')) { $notEvaluated['ID-082'] = "def-11-linked-accounts.json does not hold its rows. Collect Defender again ($(Get-PostureResumeCommand -Collector Defender))." }
    else {
        $stray = @(@(& $v $linked 'Rows') | Where-Object { $_ })
        $facts.linkedAccountsOfDisabledPeople = $stray.Count
        $affected.linkedAccountsOfDisabledPeople = @($stray | ForEach-Object { $who = [string](& $v $_ 'AccountUpn'); if (-not $who) { $who = [string](& $v $_ 'AccountName') }; $primary = [string](& $v $_ 'PrimaryUpn'); [ordered]@{ name = $who; detail = "enabled, and linked to $(if ($primary) { $primary } else { 'a primary account' }), which is disabled" } } | Sort-Object { $_.name })
    }

    # ID-024: applications that hold application permissions on Microsoft Graph, Exchange Online or SharePoint Online and
    # have not signed in for unusedAppDays. The permissions are from 10-graph-app-permissions and
    # 10-exchange-sharepoint-app-permissions (optional: none found unused without it is no answer); who each holder is, and when it was made, from the service
    # principals (looked up by id, never loaded whole); its last sign-in from 10-app-signin-activity, which has a
    # row for each application Entra has seen sign in. An application made inside the window is too new to judge.
    if ($null -eq $perms) { & $missing 'ID-024' '10-graph-app-permissions' }
    else {
        $otherGrants = & $load '10-exchange-sharepoint-app-permissions'
        $unusedGap = $(if ($null -eq $otherGrants) { '10-exchange-sharepoint-app-permissions.json was not collected, so the application permissions on Exchange Online and SharePoint Online were not read' }
            elseif (@(Get-PosturePartialEvidence -Folder $Evidence | Where-Object { [string]$_.name -eq '10-exchange-sharepoint-app-permissions' }).Count -gt 0) { '10-exchange-sharepoint-app-permissions.json was read in part' })
        $heldGrants = @(@($perms) + @($otherGrants) | Where-Object { $_ })
        $holderIds = @($heldGrants | Where-Object { [string](& $v $_ 'PrincipalType') -ne 'User' } | ForEach-Object { [string](& $v $_ 'PrincipalId') } | Where-Object { $_ } | Sort-Object -Unique)
        $holders = Find-PostureEvidenceRow -Folder $Evidence -Name '10-service-principals' -Key 'Id' -Value $holderIds
        $appIds = @($(if ($null -ne $holders) { $holders.get_Values() | ForEach-Object { [string](& $v $_ 'AppId') } | Where-Object { $_ } }))
        $activity = Find-PostureEvidenceRow -Folder $Evidence -Name '10-app-signin-activity' -Key 'AppId' -Value $appIds
        if ($null -eq $holders) { & $missing 'ID-024' '10-service-principals' }
        elseif (-not (Test-PostureRowValue $heldGrants 'PrincipalId', 'PrincipalType', 'Permission')) { $notEvaluated['ID-024'] = "A grant in 10-graph-app-permissions.json or 10-exchange-sharepoint-app-permissions.json does not say who holds it, or what. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        elseif ($null -eq $activity) { $notEvaluated['ID-024'] = '10-app-signin-activity.json was not collected (the Entra collector; needs AuditLog.Read.All, and Entra ID P1 for the sign-in record).' }
        else {
            $unusedCutoff = $AsOf.AddDays(-[int]$t.unusedAppDays)
            $unused = [System.Collections.Generic.List[object]]::new()
            # Each holder's permissions, indexed once rather than looked for in every grant for every holder.
            $permissionsOf = [System.Collections.Generic.Dictionary[string, System.Collections.Generic.List[string]]]::new([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($grant in $heldGrants) {
                $holder = [string](& $v $grant 'PrincipalId')
                if (-not $permissionsOf.ContainsKey($holder)) { $permissionsOf[$holder] = [System.Collections.Generic.List[string]]::new() }
                $permissionsOf[$holder].Add([string](& $v $grant 'Permission'))
            }
            $notFound = 0; $undated = 0
            foreach ($id in $holderIds) {
                # A holder that is not in this run's service principal list cannot be judged: counted, never taken as in use.
                if (-not $holders.ContainsKey($id)) { $notFound++; continue }
                $sp = $holders[$id]
                # A holder that does not say when it was made, or which app it is, cannot be judged either.
                if (-not (Test-PostureRowValue $sp 'CreatedDateTime', 'AppId')) { $undated++; continue }
                $made = ConvertTo-PostureUtcDateTime (& $v $sp 'CreatedDateTime')
                if ($made -and $made -gt $unusedCutoff) { continue }
                $appId = [string](& $v $sp 'AppId')
                $last = $(if ($appId -and $activity.ContainsKey($appId)) { ConvertTo-PostureUtcDateTime (& $v $activity[$appId] 'LastSignIn') } else { $null })
                if ($last -and $last -ge $unusedCutoff) { continue }
                $held = @($(if ($permissionsOf.ContainsKey($id)) { $permissionsOf[$id] }) | Where-Object { $_ } | Sort-Object -Unique)
                $unused.Add([ordered]@{ name = [string](& $v $sp 'DisplayName'); detail = "$(Format-PostureCount $held.Count 'application permission' 'application permissions'): $(@($held | Select-Object -First 3) -join ', ')$(if ($held.Count -gt 3) { ' and more' }); $(if ($last) { "last sign-in $($last.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture))" } else { 'no sign-in on record' })" })
            }
            $facts.appsWithGraphPermissions = $holderIds.Count
            $facts.unusedAppsWithPermissions = $unused.Count
            $affected.unusedAppsWithPermissions = @($unused | Sort-Object { $_.name })
            $why = @($(if ($notFound) { "$notFound are not in this run's service principal list" }), $(if ($undated) { "$undated have rows that do not say when they were made or which app they are" })) | Where-Object { $_ }
            $left = $notFound + $undated
            if ($left -gt 0 -and $unused.Count -eq 0) { $notEvaluated['ID-024'] = $(if (-not $undated) { "$notFound of the $($holderIds.Count) applications that hold application permissions are not in this run's service principal list, so whether they still sign in is not known." } else { "Of the $($holderIds.Count) applications that hold application permissions, $(@($why) -join ' and '), so whether they still sign in is not known." }) }
            elseif ($left -gt 0) { $notes['ID-024'] = $(if (-not $undated) { "Judged on $($holderIds.Count - $notFound) of the $($holderIds.Count) applications that hold application permissions; the other $notFound are not in this run's service principal list." } else { "Judged on $($holderIds.Count - $left) of the $($holderIds.Count) applications that hold application permissions; of the others, $(@($why) -join ' and ')." }) }
            if ($unusedGap) {
                if ($unused.Count -gt 0) { & $addNote 'ID-024' "Judged on the permissions that were read; $unusedGap." }
                elseif (-not $notEvaluated.Contains('ID-024')) { $notEvaluated['ID-024'] = "No unused application among those that were read, but $unusedGap. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
            }
        }
    }

    # ID-076 (Zero Trust 21868): no guest owns an app registration or a service principal. Microsoft's test joins the
    # owners to the users by id; here the owners' ids are gathered first and looked for among the guests below.
    # The summary of the service principals, asked for once and used by ID-045, ID-046 and ID-064 too: outside an
    # evaluation each call makes its own, and two or three of them were in memory at once.
    $spSummary = Get-PostureServicePrincipalSummary -Evidence $Evidence
    if ($null -ne $spSummary) { foreach ($o in $spSummary.owned) { $ownedById.Add(@{ kind = 'enterprise application'; name = $o.name; ids = $o.ids; notAll = $o.notAll }) } }
    $ownerIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($o in $ownedById) { foreach ($id in $o.ids) { $null = $ownerIds.Add($id) } }
    $guestOwners = @{}

    # Guests a row at a time: all counted, the first 500 inactive ones kept for the report. From the JSON, which tells a
    # column that was never collected from an empty one. A run from before the guests file reads the guests among all
    # users, still a row at a time. Which guest is inactive (ID-012, Zero Trust 21858): Get-PostureGuestActivity.
    $guestState = @{ n = 0; inactive = 0; unknown = 0; unnamed = 0 }; $inactiveGuests = [System.Collections.Generic.List[object]]::new()
    $guestCutoff = $AsOf.AddDays(-[int]$t.inactiveGuestDays)
    $onGuest = {
        param($g)
        $guestState.n++
        $guestId = [string](& $v $g 'Id')
        if (-not $guestId) { $guestState.unnamed++ }
        elseif ($ownerIds.Contains($guestId)) { $guestOwners[$guestId] = [string](& $v $g 'UserPrincipalName') }
        $activity = Get-PostureGuestActivity -Row $g -Cutoff $guestCutoff
        if ($activity.state -eq 'unknown') { $guestState.unknown++; return }
        if ($activity.state -eq 'active') { return }
        $guestState.inactive++
        if ($inactiveGuests.Count -lt 500) { $inactiveGuests.Add([ordered]@{ name = [string](& $v $g 'UserPrincipalName'); detail = $activity.why }) }
    }
    $haveGuests = Read-PostureEvidenceJsonRow -Folder $Evidence -Name '06-users-guests' -OnRow $onGuest
    if (-not $haveGuests) { $haveGuests = Read-PostureEvidenceJsonRow -Folder $Evidence -Name '06-users' -OnRow { param($u) if ([string](& $v $u 'UserType') -eq 'Guest') { & $onGuest $u } } }
    if ($null -eq $usersSummary) { & $missing 'ID-012' '06-users-summary' }
    elseif (-not $haveGuests) { & $missing 'ID-012' '06-users' }
    elseif (-not (& $v $usersSummary 'SignInActivityAvailable')) { $notEvaluated['ID-012'] = 'Sign-in activity was not available (AuditLog.Read.All), so guest inactivity cannot be measured.' }
    elseif ($guestState.unknown -gt 0 -and $guestState.inactive -eq 0) { $notEvaluated['ID-012'] = "No inactive guest among those whose rows say when they last signed in and last succeeded, but $(Format-PostureCount $guestState.unknown 'guest row does' 'guest rows do') not. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
    else {
        $facts.inactiveGuests = $guestState.inactive
        $facts.guests = $guestState.n
        $affected.inactiveGuests = @($inactiveGuests); $affectedCounts.inactiveGuests = $guestState.inactive
        if ($guestState.unknown -gt 0) { $notes['ID-012'] = "Judged on the guests whose rows say when they last signed in and last succeeded; $($guestState.unknown) do not." }
    }

    if (-not $haveOwners) { & $missing 'ID-076' '10-app-registration-owners' }
    elseif ($null -eq $spSummary) { & $missing 'ID-076' '10-service-principals' }
    elseif (-not $haveGuests) { & $missing 'ID-076' '06-users-guests' }
    else {
        $guestOwned = @(foreach ($o in $ownedById) { foreach ($id in $o.ids) { if ($guestOwners.ContainsKey($id)) { [ordered]@{ name = "$($o.name): $($guestOwners[$id])"; detail = "a guest owns this $($o.kind)" } } } })
        $partly = @($ownedById | Where-Object { $_.notAll } | ForEach-Object { $_.name } | Sort-Object -Unique)
        $gaps = @($(if ($ownerState.idsUnread -gt 0) { "$(Format-PostureCount $ownerState.idsUnread 'row of 10-app-registration-owners.json does not' 'rows of 10-app-registration-owners.json do not') say who the owners are" }),
            $(if (-not $spSummary.ownersKnown) { 'a row of 10-service-principals.json does not say who the owners are' }),
            $(if ($guestState.unnamed -gt 0) { Format-PostureCount $guestState.unnamed 'guest row has no id' 'guest rows have no id' }),
            $(if ($partly.Count -gt 0) { "not every owner is known for $(@($partly | Select-Object -First 5) -join ', ')$(if ($partly.Count -gt 5) { " and $($partly.Count - 5) more" }), since Graph sends at most 20" })) | Where-Object { $_ }
        $facts.guestOwnedApps = $(if ($guestOwned.Count -gt 0 -or @($gaps).Count -eq 0) { $guestOwned.Count } else { $null })
        $affected.guestOwnedApps = @($guestOwned | Sort-Object { $_.name })
        if (@($gaps).Count -gt 0 -and $guestOwned.Count -eq 0) { $notEvaluated['ID-076'] = "Whether a guest owns an application is not known: $(@($gaps) -join '; '). Collect Entra again if a row lacks something ($(Get-PostureResumeCommand -Collector Entra))." }
        elseif (@($gaps).Count -gt 0) { $notes['ID-076'] = "Judged on the owners that are known; $(@($gaps) -join '; ')." }
    }

    # ID-077 (Zero Trust 25401): every application published through Application Proxy has Entra check the person first.
    $proxy = & $load '10-app-proxy'
    if ($null -eq $proxy) { & $missing 'ID-077' '10-app-proxy' }
    else {
        $proxyRows = @($proxy | Where-Object { $_ })
        $vague = @($proxyRows | Where-Object { -not [string](& $v $_ 'ExternalAuthenticationType') })
        $through = @($proxyRows | Where-Object { [string](& $v $_ 'ExternalAuthenticationType') -and [string](& $v $_ 'ExternalAuthenticationType') -ne 'aadPreAuthentication' })
        if ($proxyRows.Count -eq 0) { $notApplicable['ID-077'] = 'No application is published through Application Proxy.' }
        $facts.proxyApps = $proxyRows.Count
        $facts.proxyAppsWithoutPreauthentication = $(if ($through.Count -gt 0 -or $vague.Count -eq 0) { $through.Count } else { $null })
        $affected.proxyAppsWithoutPreauthentication = @($through | ForEach-Object { [ordered]@{ name = [string](& $v $_ 'DisplayName'); detail = "pre-authentication: $([string](& $v $_ 'ExternalAuthenticationType'))" } } | Sort-Object { $_.name })
        if ($vague.Count -gt 0 -and $through.Count -gt 0) { $notes['ID-077'] = "Judged on the applications whose settings were read; $($vague.Count) were not." }
    }

    # ID-088 (Maester MT.1226): no federated identity credential for GitHub Actions or GitLab trusts a subject that can be
    # renamed. A repository or project path can be renamed, or freed and taken by someone else, who then signs in as the
    # application; a numeric id never moves. GitHub is known by its issuer, token.actions.githubusercontent.com, with an
    # enterprise's own path after it or none. Its subject is immutable when it leads with repo:owner@ownerId/repo@repoId:,
    # the form GitHub sends once immutable subjects are on in the repository's or organisation's OIDC settings
    # (Microsoft's "Migrate GitHub Actions federated credentials to immutable subjects", read 2026-12-06), or when a
    # subject built from a template carries the repository_id claim with its number. GitLab is known by gitlab.com as the
    # issuer, or on a GitLab of the organisation's own by its claims (project_path, project_id, ref_type), as Maester
    # reads it. Its subject is immutable when it leads with project_id:<number>, which a project gets by setting
    # ci_id_token_sub_claim_components (Microsoft's "Mutable subjects in federated identity credentials", read
    # 2026-12-06), or through a flexible credential that matches the project_id claim. A marker counts only as a claim,
    # with its number in a subject, so a path that merely holds the word (repo:contoso/deploy:ref:refs/heads/repository_id)
    # is still a path. An expression counts when it matches claims['repository_id'] or claims['project_id'], or holds an
    # id-led subject; its language is not otherwise read (verify on a live flexible credential). A credential from any
    # other issuer is not judged. The rows are read a row at a time, from the CSV where there is one.
    # Two kinds of holder are read: app registrations (10-app-federated-credentials, the Entra collector) and
    # user-assigned managed identities (az-25-managed-identity-federated-credentials, the Azure collector), which hold
    # the same credentials with an issuer and a subject. Microsoft.ManagedIdentity 2024-11-30 documents no claims
    # matching expression; later preview versions may add one, and what 2024-11-30 returns for such a credential is not
    # known (verify): with no subject the row counts as not saying it, which is no answer, never a pass. Maester
    # 3.0.0's MT.1226 reads the app registrations only. The two kinds of holder are read alike: the engine asks for
    # one of the two credential files (evidenceAnyOf) and leaves the rest here, and what was not read of one (its file
    # or summary not collected, its file read in part, credentials it could not read) is a gap, so a weak credential
    # found in the other fails whether or not the first was read, with a note, and otherwise there is no answer.
    # Where the profile says the tenant has no Azure (azure: none) and nothing
    # shows that the Azure collector ran or was tried (no az-01-subscriptions, no Azure in collection.json's
    # collectors, which lists the collectors that finished, and no journal entry whose collector is Azure, which a
    # collector that started always leaves), there is no managed identity to read. The journal's run entry is not a
    # witness: it lists the collectors asked for, and Azure is asked for by default and skipped without a session. Where Azure was collected
    # or tried all the same, a missing file is a gap as for any other profile. A summary in which every identity listed
    # answered as gone is not believed: a wrong version or a cloud without the type could answer every one that way.
    # collection.json may be beside the evidence or at the run's root.
    $ficJudge = {
        param([string] $Issuer, [string] $Subject, [string] $Expression)
        $text = $(if ($Subject) { $Subject } else { $Expression })
        $gitLabClaims = $text -match '(?:^|[''"])project_(?:id|path):|(?:^|[:''"])ref_type:|\bproject_(?:id|path)\b'
        $provider = $(if ($Issuer -match '^https://token\.actions\.githubusercontent\.com(/[^/]+)?/?$') { 'GitHub' } elseif ($Issuer -match '^https://gitlab\.com/?$' -or $gitLabClaims) { 'GitLab' } elseif (-not $Issuer) { $null } else { 'other' })
        if ($provider -eq 'other') { return @{ kind = 'other' } }
        if ($null -eq $provider -or -not $text) { return @{ kind = 'unsaid' } }
        $ficClaim = $(if ($provider -eq 'GitHub') { 'repository_id' } else { 'project_id' })
        $idLed = $(if ($provider -eq 'GitHub') { 'repo:[^:@/''"]+@\d+/[^:@/''"]+@\d+:' } else { 'project_id:\d+(?::|$|[''"])' })
        $immutable = $(if ($Subject) { $Subject -match "^$idLed" -or $Subject -match "(?:^|:)$($ficClaim):\d+(?::|$)" }
            else { $Expression -match "claims\[\s*['""]$ficClaim['""]\s*\]" -or $Expression -match "(?:^|['""\s])$idLed" })
        @{ kind = 'judged'; provider = $provider; text = $text; immutable = [bool]$immutable }
    }
    $ficSummary = & $load '10-app-federated-credentials-summary'
    $ficRenameable = [System.Collections.Generic.List[object]]::new(); $ficState = @{ judged = 0; unsaid = 0 }
    $haveFic = Read-PostureEvidenceRow -Folder $Evidence -Name '10-app-federated-credentials' -OnRow {
        param($_row)
        $j = & $ficJudge ([string](Get-PostureValue $_row 'Issuer')) ([string](Get-PostureValue $_row 'Subject')) ([string](Get-PostureValue $_row 'Expression'))
        if ($j.kind -eq 'other') { return }
        if ($j.kind -eq 'unsaid') { $ficState.unsaid++; return }
        $ficState.judged++
        if (-not $j.immutable) { $ficRenameable.Add([ordered]@{ name = "$([string](Get-PostureValue $_row 'DisplayName')): $([string](Get-PostureValue $_row 'CredentialName'))"; detail = "app registration; trusts $($j.provider) by a path that can be renamed: $($j.text)" }) }
    }
    $miFile = 'az-25-managed-identity-federated-credentials'
    $miState = @{ judged = 0; unsaid = 0 }
    $haveMi = Read-PostureEvidenceRow -Folder $Evidence -Name $miFile -OnRow {
        param($_row)
        $j = & $ficJudge ([string](Get-PostureValue $_row 'Issuer')) ([string](Get-PostureValue $_row 'Subject')) ''
        if ($j.kind -eq 'other') { return }
        if ($j.kind -eq 'unsaid') { $miState.unsaid++; return }
        $miState.judged++
        if (-not $j.immutable) { $ficRenameable.Add([ordered]@{ name = "managed identity $([string](Get-PostureValue $_row 'IdentityName')): $([string](Get-PostureValue $_row 'CredentialName'))"; detail = "user-assigned managed identity in subscription $([string](Get-PostureValue $_row 'SubscriptionId')), resource group $([string](Get-PostureValue $_row 'ResourceGroup')); trusts $($j.provider) by a path that can be renamed: $($j.text)" }) }
    }
    $miSummary = & $load 'az-25-managed-identity-federated-credentials-summary'
    $azureCollected = @('az-01-subscriptions.json', 'az-01-subscriptions.csv' | Where-Object { Test-Path -LiteralPath (Join-Path $Evidence $_) }).Count -gt 0
    if (-not $azureCollected) {
        $runRoot = (Get-PostureRunLayout -Folder $Evidence).root
        foreach ($manifestPath in @(@((Join-Path $Evidence 'collection.json'), (Join-Path $runRoot 'collection.json')) | Select-Object -Unique)) {
            if (-not (Test-Path -LiteralPath $manifestPath)) { continue }
            $manifest = $(try { Get-Content -Raw -LiteralPath $manifestPath | ConvertFrom-Json -AsHashtable -Depth 10 } catch { $null })
            if (@(Get-PostureValue $manifest 'collectors') -contains 'Azure') { $azureCollected = $true }
        }
        foreach ($entry in @(Read-PostureJournal -Folder $Evidence)) {
            if ([string](Get-PostureValue $entry 'collector') -eq 'Azure') { $azureCollected = $true }
        }
    }
    $noAzure = [string]$(if ($OrgProfile.Contains('azure')) { $OrgProfile['azure'] }) -eq 'none' -and -not $azureCollected
    $miGaps = @($(if (-not $haveMi -and $noAzure) { }
            elseif (-not $haveMi) { "$miFile.json was not collected, so the federated credentials of user-assigned managed identities are not known" }
            elseif ($miFile -in @(Get-PosturePartialEvidence -Folder $Evidence | ForEach-Object { [string]$_.name })) { "$miFile.json was read in part (Run Health says why)" }
            elseif ($null -eq $miSummary) { "$miFile-summary.json was not collected, so whether every user-assigned managed identity was read is not known" }
            else {
                $miNotRead = Get-PostureValue $miSummary 'CredentialsNotRead'
                $miListed = Get-PostureValue $miSummary 'Identities'; $miGone = Get-PostureValue $miSummary 'Gone'
                if ($null -eq $miNotRead) { "$miFile-summary.json does not say how many user-assigned managed identities' credentials could not be read" }
                elseif ($null -ne $miListed -and $null -ne $miGone -and [int]$miListed -gt 0 -and [int]$miGone -eq [int]$miListed) { "$miFile-summary.json says every one of the $([int]$miListed) user-assigned managed identities listed was gone when its credentials were asked for, which a wrong version could also explain" }
                elseif ([int]$miNotRead -gt 0) { "the federated credentials of $([int]$miNotRead) user-assigned managed identit$(if ([int]$miNotRead -eq 1) { 'y' } else { 'ies' }) could not be read" }
            }),
        $(if ($miState.unsaid -gt 0) { "$(Format-PostureCount $miState.unsaid 'managed identity credential does not say its' 'managed identity credentials do not say their') issuer, or a GitHub or GitLab one says no subject" })) | Where-Object { $_ }
    $appFile = '10-app-federated-credentials'
    $appGaps = @($(if (-not $haveFic) { "$appFile.json was not collected, so the federated credentials of app registrations are not known" }
            elseif ($appFile -in @(Get-PosturePartialEvidence -Folder $Evidence | ForEach-Object { [string]$_.name })) { "$appFile.json was read in part (Run Health says why)" }
            elseif ($null -eq $ficSummary) { "$appFile-summary.json was not collected, so whether every app registration was read is not known" }
            else {
                $ficNotRead = Get-PostureValue $ficSummary 'CredentialsNotRead'
                if ($null -eq $ficNotRead) { "$appFile-summary.json does not say how many registrations came without their credentials and were not read" }
                elseif ([int]$ficNotRead -gt 0) { "$(Format-PostureCount ([int]$ficNotRead) 'application came back without its' 'applications came back without their') federated credentials, which were not read" }
            }),
        $(if ($ficState.unsaid -gt 0) { "$(Format-PostureCount $ficState.unsaid 'credential does not say its' 'credentials do not say their') issuer, or a GitHub or GitLab one says neither its subject nor an expression" })) | Where-Object { $_ }
    $gaps = @(@($appGaps) + @($miGaps))
    $again = @($(if (@($appGaps).Count -gt 0) { "Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }), $(if (@($miGaps).Count -gt 0) { "Collect Azure again; Run Health says why a read failed ($(Get-PostureResumeCommand -Collector Azure))." })) -join ' '
    $facts.federatedCredentialsRenameable = $(if ($ficRenameable.Count -gt 0 -or $gaps.Count -eq 0) { $ficRenameable.Count } else { $null })
    $affected.federatedCredentialsRenameable = @($ficRenameable | Sort-Object { $_.name })
    if ($gaps.Count -gt 0 -and $ficRenameable.Count -eq 0) { $notEvaluated['ID-088'] = "Whether a GitHub or GitLab credential trusts a path that can be renamed is not known: $($gaps -join '; '). $again" }
    elseif ($gaps.Count -gt 0) { $notes['ID-088'] = "Judged on the credentials that could be read; $($gaps -join '; ')." }
    elseif ($ficState.judged + $miState.judged -eq 0) { $notApplicable['ID-088'] = $(if ($noAzure -and -not $haveMi) { 'No app registration has a federated identity credential for GitHub Actions or GitLab, and the profile says the tenant has no Azure, so it has no user-assigned managed identity.' } else { 'No app registration or user-assigned managed identity has a federated identity credential for GitHub Actions or GitLab.' }) }
    elseif ($noAzure -and -not $haveMi) { $reasons['ID-088'] = 'Judged on the app registrations: the profile says the tenant has no Azure (azure: none), so no user-assigned managed identity was read.' }

    # ID-075 (Zero Trust 21823): guests cannot make their own account through a self-service sign-up user flow.
    $flows = & $load '02-authentication-flows-policy'
    if ($null -eq $flows) { & $missing 'ID-075' '02-authentication-flows-policy' }
    else { $signUp = & $v $flows 'selfServiceSignUp.isEnabled'; $facts.guestSelfServiceSignUp = $(if ($signUp -is [bool]) { $signUp } else { $null }) }

    # ID-045 and ID-046: credentials on a service principal itself. Any application's secret or certificate belongs
    # on its registration, where owners and expiry are looked after; one added to the service principal lets its
    # holder sign in as the application from outside it. On a Microsoft application it is a known way to keep access.
    # The list is read a row at a time into a summary the other domains share (Get-PostureServicePrincipalSummary):
    # the service principals that hold credentials are its rows, and what holds for every row is its flags.
    if ($null -eq $spSummary) { foreach ($id in 'ID-045', 'ID-046') { & $missing $id '10-service-principals' } }
    else {
        if ($spSummary.count -gt 0 -and -not $spSummary.credentialsCounted) { foreach ($id in 'ID-045', 'ID-046') { $notEvaluated[$id] = "10-service-principals.json was collected before the credentials of a service principal were counted. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." } }
        elseif (-not $spSummary.credentialsKnown -or -not $spSummary.ownerKnown) { foreach ($id in 'ID-045', 'ID-046') { $notEvaluated[$id] = "A service principal in 10-service-principals.json does not say how many credentials it holds, or whose application it is. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." } }
        else {
            $microsoftTenant = 'f8cdef31-a31e-4b4a-93e4-5f571e91255a'
            # A row with SigningCredentials was counted with a SAML application's token signing set left out of
            # Secrets and Certs (the collector). One from before it was counted with that set in, so the credentials
            # of a SAML application there may be its signing certificate: not a finding, and no proof of none.
            $holding = @($spSummary.withCredentials)
            $older = { param($row) -not (Test-PostureValuePresent $row 'SigningCredentials') }
            $samlBefore = @($holding | Where-Object { (& $older $_) -and [string](Get-PostureValue $_ 'PreferredSingleSignOnMode') -eq 'saml' })
            $judged = @($holding | Where-Object { $_ -notin $samlBefore })
            # An older row also left out every certificate marked Verify, which is how a credential an application
            # signs in with is marked: with no finding among them there is no answer either.
            $anyOlder = -not $spSummary.signingCounted
            $describe = { param($row) [ordered]@{ name = [string](Get-PostureValue $row 'DisplayName'); detail = "$(Format-PostureCount (Get-PostureValue $row 'Secrets') 'secret' 'secrets'), $(Format-PostureCount (Get-PostureValue $row 'Certs') 'certificate' 'certificates') on the service principal" } }
            $isMicrosoft = { param($row) [string](Get-PostureValue $row 'AppOwnerOrganizationId') -eq $microsoftTenant }
            $again = "10-service-principals.json was collected before the token signing certificate of a SAML application was told apart from a credential added to it. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))."
            foreach ($pair in @(@('ID-045', 'servicePrincipalsWithCredentials', $false), @('ID-046', 'microsoftAppsWithCredentials', $true))) {
                $found = @($judged | Where-Object { (& $isMicrosoft $_) -eq $pair[2] })
                $facts[$pair[1]] = $found.Count
                $affected[$pair[1]] = @($found | ForEach-Object { & $describe $_ })
                $unjudged = @($samlBefore | Where-Object { (& $isMicrosoft $_) -eq $pair[2] }).Count
                if ($anyOlder -and $found.Count -eq 0) { $notEvaluated[$pair[0]] = $again }
                elseif ($anyOlder) { $notes[$pair[0]] = "Judged on a collection from before the token signing certificate of a SAML application was told apart$(if ($unjudged -gt 0) { "; $(Format-PostureCount $unjudged 'SAML application holding credentials was' 'SAML applications holding credentials were') not judged" }). Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
            }
        }
    }

    $xtap = & $load '02-cross-tenant-access-defaults'
    if ($null -eq $xtap) { & $missing 'ID-013' '02-cross-tenant-access-defaults'; & $missing 'ID-042' '02-cross-tenant-access-defaults' }
    else {
        # ID-042: the tenant restrictions policy blocks other organisations by default, for all users and all
        # applications. The policy says what is allowed; something has to enforce it on the device or the network
        # (NET-017 asks about Global Secure Access doing so).
        # Each part of a setting (users and groups, applications) says allowed or blocked for a list of targets. A part
        # that does not say either, or a target with no name, leaves the setting with no answer.
        $covers = {
            param($Part, [string] $Access, [string] $Target)
            if (-not (Test-PostureRowValue $Part 'accessType', 'targets') -or -not (Test-PostureRowValue @(& $v $Part 'targets') 'target')) { return $null }
            # An access type other than allowed or blocked, or a target that is neither one of Microsoft's keywords nor an
            # object id, says nothing about who is covered: no answer, never "not covered".
            if ([string](& $v $Part 'accessType') -notin 'allowed', 'blocked') { return $null }
            if (@(@(& $v $Part 'targets') | Where-Object { [string](& $v $_ 'target') -notin 'AllUsers', 'AllApplications', 'Office365' -and [string](& $v $_ 'target') -notmatch '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$' }).Count) { return $null }
            ((& $v $Part 'accessType') -eq $Access) -and [bool](@(& $v $Part 'targets') | Where-Object { (& $v $_ 'target') -eq $Target })
        }
        $both = { param($a, $b) if ($a -eq $false -or $b -eq $false) { $false } elseif ($null -eq $a -or $null -eq $b) { $null } else { $true } }
        $restrictions = & $v $xtap 'tenantRestrictions'
        if ($null -eq $restrictions) { $notEvaluated['ID-042'] = 'The cross-tenant access defaults did not carry the tenant restrictions policy.' }
        else {
            $facts.tenantRestrictionsDefaultBlocks = & $both (& $covers (& $v $restrictions 'usersAndGroups') 'blocked' 'AllUsers') (& $covers (& $v $restrictions 'applications') 'blocked' 'AllApplications')
        }
        $facts.crossTenantInboundDefaultOpen = & $both (& $covers (& $v $xtap 'b2bCollaborationInbound.usersAndGroups') 'allowed' 'AllUsers') (& $covers (& $v $xtap 'b2bCollaborationInbound.applications') 'allowed' 'AllApplications')
        # Not said, or neither true nor false, is not known (ConvertTo-PostureBool), never false.
        $facts.crossTenantInboundTrustMfa = ConvertTo-PostureBool (& $v $xtap 'inboundTrust.isMfaAccepted')
        # ID-022, outbound: the default blocks B2B collaboration and B2B direct connect for all users and all applications,
        # so people reach another tenant only where an organizational setting allows that partner. Microsoft's Zero
        # Trust Assessment (21790) asks the same of the default policy. A default open to a group, or to some
        # applications, still lets them reach any tenant.
        $blockedFor = { param([string] $Setting) & $both (& $covers (& $v $xtap "$Setting.usersAndGroups") 'blocked' 'AllUsers') (& $covers (& $v $xtap "$Setting.applications") 'blocked' 'AllApplications') }
        $facts.crossTenantOutboundDefaultBlocked = & $both (& $blockedFor 'b2bCollaborationOutbound') (& $blockedFor 'b2bDirectConnectOutbound')
    }
    if ($null -eq $xtap) { & $missing 'ID-022' '02-cross-tenant-access-defaults' }

    # Risky users a row at a time: only those at high risk for longer than the threshold are kept. Still at risk, or
    # confirmed as compromised by an administrator and left that way: both are unaddressed. Remediated and dismissed
    # are not, and neither is a risk that has passed.
    $riskState = @{ stale = 0; unknown = 0 }; $staleRisk = [System.Collections.Generic.List[object]]::new()
    $riskOld = $AsOf.AddDays(-[int]$t.riskyUserMaxAgeDays)
    $haveRisky = Read-PostureEvidenceRow -Folder $Evidence -Name '11-risky-users' -OnRow {
        param($r)
        # A row that does not say how risky, in what state, or since when, could be any of them.
        if (-not (Test-PostureRowValue $r 'RiskLevel', 'RiskState', 'RiskLastUpdatedDateTime')) { $riskState.unknown++; return }
        $state = [string](& $v $r 'RiskState')
        if ([string](& $v $r 'RiskLevel') -ne 'high' -or $state -notin 'atRisk', 'confirmedCompromised') { return }
        $updated = & $v $r 'RiskLastUpdatedDateTime'
        if (-not $updated) { return }
        $when = ConvertTo-PostureUtcDateTime $updated
        if ($when -ge $riskOld) { return }
        $riskState.stale++
        if ($staleRisk.Count -lt 500) { $staleRisk.Add([ordered]@{ name = [string](& $v $r 'UserPrincipalName'); detail = "high risk since $($when.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture))$(if ($state -eq 'confirmedCompromised') { ', confirmed compromised' })" }) }
    }
    if (-not $haveRisky) { $notEvaluated['ID-015'] = '11-risky-users.json was not collected (needs Entra ID P2 and IdentityRiskyUser.Read.All).' }
    elseif ($riskState.unknown -gt 0 -and $riskState.stale -eq 0) { $notEvaluated['ID-015'] = "No high-risk user left unaddressed among the rows that say so, but $(Format-PostureCount $riskState.unknown 'row of 11-risky-users.json does not' 'rows of 11-risky-users.json do not') say how risky, in what state, or since when." }
    else {
        $facts.highRiskUsersUnaddressed = $riskState.stale
        $affected.highRiskUsersUnaddressed = @($staleRisk); $affectedCounts.highRiskUsersUnaddressed = $riskState.stale
        if ($riskState.unknown -gt 0) { $notes['ID-015'] = "Judged on the risky users whose rows say how risky, in what state and since when; $($riskState.unknown) do not." }
    }

    # ID-087: an application Entra ID Protection flags is decided on within the threshold, whatever the level. At risk
    # longer than that fails, turned off or not, because nobody has dismissed or confirmed it; the age is from the last
    # change of its risk. Confirmed as compromised and still on is a standing state and fails at once, whatever its age. Microsoft's 21862 and 22659 fail one flagged a minute ago, which is triage and not a setting.
    $workloadState = @{ stale = 0; unknown = 0 }; $staleWorkload = [System.Collections.Generic.List[object]]::new()
    $workloadOld = $AsOf.AddDays(-[int]$t.riskyWorkloadMaxAgeDays)
    $haveWorkloads = Read-PostureEvidenceRow -Folder $Evidence -Name '11-risky-workload-identities' -OnRow {
        param($r)
        $state = [string](& $v $r 'RiskState')
        if ($state -in 'none', 'confirmedSafe', 'remediated', 'dismissed') { return }
        if ($state -notin 'atRisk', 'confirmedCompromised') { $workloadState.unknown++; return }
        $on = [string](& $v $r 'IsEnabled')
        $confirmed = $state -eq 'confirmedCompromised'
        if ($confirmed -and $on -match '(?i)^false$') { return }
        if ($confirmed -and $on -notmatch '(?i)^true$') { $workloadState.unknown++; return }
        $updated = & $v $r 'RiskLastUpdatedDateTime'
        $when = $(if ($updated) { ConvertTo-PostureUtcDateTime $updated })
        if (-not $confirmed) {
            if (-not $when) { $workloadState.unknown++; return }
            if ($when -ge $workloadOld) { return }
        }
        $workloadState.stale++
        if ($staleWorkload.Count -lt 500) { $staleWorkload.Add([ordered]@{ name = [string](& $v $r 'DisplayName'); detail = "$(if ($confirmed) { 'confirmed compromised and still on' } else { "at risk ($([string](& $v $r 'RiskLevel')))" })$(if ($when) { " since $($when.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture))" })" }) }
    }
    if (-not $haveWorkloads) { $notEvaluated['ID-087'] = '11-risky-workload-identities.json was not collected (needs Microsoft Entra Workload ID Premium and IdentityRiskyServicePrincipal.Read.All).' }
    elseif ($workloadState.unknown -gt 0 -and $workloadState.stale -eq 0) { $notEvaluated['ID-087'] = "No workload identity left at risk among the rows that say so, but $(Format-PostureCount $workloadState.unknown 'row of 11-risky-workload-identities.json does not' 'rows of 11-risky-workload-identities.json do not') say in what state, since when, or whether the application is on." }
    else {
        $facts.riskyWorkloadsUnaddressed = $workloadState.stale
        $affected.riskyWorkloadsUnaddressed = @($staleWorkload); $affectedCounts.riskyWorkloadsUnaddressed = $workloadState.stale
        if ($workloadState.unknown -gt 0) { $notes['ID-087'] = "Judged on the rows that say in what state, since when and whether the application is on; $($workloadState.unknown) do not." }
    }

    # ID-016 from the sign-in log (SignIns collector): who still signs in over a legacy protocol.
    $signIns = & $load '06-signins-summary'
    if ($null -eq $signIns) { $notEvaluated['ID-016'] = 'The sign-in log was not read (the SignIns collector needs AuditLog.Read.All with Reports Reader or Global Reader, and Entra ID P1).' }
    else {
        $facts.legacySignIns = Get-PostureNumber $signIns 'LegacySignIns'
        $facts.legacySignInUsers = Get-PostureNumber $signIns 'LegacyUsers'
        $facts.signInDays = Get-PostureNumber $signIns 'Days'
        $affected.legacySignInUsers = @(@(& $load '06-signins-legacy-users') | Where-Object { $_ } | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'UserPrincipalName'); detail = "$(if ($null -eq (Get-PostureValue $_ 'SignIns')) { 'sign-ins' } else { Format-PostureCount (Get-PostureValue $_ 'SignIns') 'sign-in' 'sign-ins' }) over $(([string](Get-PostureValue $_ 'ClientApps')) -replace ';', ', ')$(if ($legacyLast = Format-PostureUtcTime (Get-PostureValue $_ 'LastSignIn')) { ", last $legacyLast" })" } })
        # The collector lists the most active legacy users (500 by default) and counts them all: the count is the
        # number affected, however many are listed.
        if ($null -ne $facts.legacySignInUsers) { $affectedCounts.legacySignInUsers = [int]$facts.legacySignInUsers }
        # The sign-ins are counted in full, which is what ID-016 judges; the accounts stop being counted at a ceiling
        # (Coverage.LegacyAccountsCounted, or LegacyUsersCapped alone in an older summary). Then the number of
        # accounts is a floor, and the result's reason says so. A summary that says neither adds nothing.
        $cut = Get-PostureValue $signIns 'Coverage.LegacyAccountsCounted.Truncated'
        if ($null -eq $cut) { $cut = Get-PostureValue $signIns 'LegacyUsersCapped' }
        if ($cut -eq $true -and $null -ne $facts.legacySignInUsers) {
            $ceiling = Get-PostureNumber $signIns 'Coverage.LegacyAccountsCounted.Limit'
            $reasons['ID-016'] = "At least $('{0:N0}' -f [long]$facts.legacySignInUsers) accounts signed in over a legacy protocol: the sign-in collector $(if ($null -ne $ceiling) { "stops counting accounts at $('{0:N0}' -f [long]$ceiling)" } else { 'stopped counting accounts at its ceiling' })."
        }
    }

    # ID-023: Microsoft's admin command-line tools open only to the people who need them (Get-PostureAdminToolRestriction).
    $tools = Get-PostureAdminToolRestriction -Evidence $Evidence
    if ($null -eq $tools) { $notEvaluated['ID-023'] = '10-service-principals.json was not collected (the Entra collector).' }
    else {
        $open = @($tools | Where-Object { $_.restricted -eq $false })
        $unknownTools = @($tools | Where-Object { $null -eq $_.restricted })
        if ($unknownTools.Count -gt 0) {
            $facts.adminToolsOpenToEveryone = $null
            $notEvaluated['ID-023'] = $(if ($null -eq (Read-PostureEvidenceFile -Folder $Evidence -Name 'policies')) { "policies.json (the Conditional Access snapshot) was not collected, so whether a policy blocks $($unknownTools.Count) of the admin tools is unknown: $(@($unknownTools | ForEach-Object { $_.name }) -join ', ')." } else { "Whether $($unknownTools.Count) of the admin tools are closed is unknown: $(@($unknownTools | ForEach-Object { "$($_.name) ($($_.detail))" }) -join ', ')." })
        }
        else {
            $facts.adminToolsOpenToEveryone = $open.Count
            $affected.adminToolsOpenToEveryone = @($open | ForEach-Object { [ordered]@{ name = $_.name; detail = $_.detail } })
        }
    }

    # ID-064 (Microsoft's Zero Trust Assessment 21844): the legacy Azure AD PowerShell module (AzureAD and
    # AzureADPreview) turned off on its enterprise application. Microsoft's test passes only turned off, marks an
    # application that requires assignment Investigate, which has no answer here (who is assigned is not read), and
    # fails a tenant with no such application. Two things are taken from Microsoft and not seen here (verify): that any
    # signed-in user can sign in to the module while its application is on and open, and that with no application
    # Entra creates one, open to everyone, at the first sign-in. A Conditional Access block is not counted, as
    # Microsoft's test does not count one. Every tenant has service principals, so a list with none is not read whole.
    $aadSps = $spSummary
    $facts.azureAdPowerShellBlocked = $null
    if ($null -eq $aadSps) { & $missing 'ID-064' '10-service-principals' }
    elseif ($aadSps.count -eq 0) { $notEvaluated['ID-064'] = "10-service-principals.json has no rows, and every tenant has service principals, so the list was not read whole. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
    else {
        $aadRow = $(if ($aadSps.toolsByAppId.ContainsKey($script:PostureAzureAdPowerShellAppId)) { $aadSps.toolsByAppId[$script:PostureAzureAdPowerShellAppId] } else { $null })
        # Turned off answers on its own; otherwise the row has to say whether assignment is required.
        if ($aadRow -and (Get-PostureValue $aadRow 'AccountEnabled') -eq $false) { $facts.azureAdPowerShellBlocked = $true }
        elseif ($aadRow -and -not (Test-PostureRowValue @($aadRow) 'AccountEnabled', 'AppRoleAssignmentRequired')) { $notEvaluated['ID-064'] = "The Azure AD PowerShell row of 10-service-principals.json does not say whether the app is on or whether it needs assignment. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        elseif ($aadRow -and (Get-PostureValue $aadRow 'AppRoleAssignmentRequired') -eq $true) { $notEvaluated['ID-064'] = 'The Azure AD PowerShell app is on and requires assignment, so only the users and groups assigned to it can sign in to the module, and who they are is not read. Check who is assigned, or turn the app off.' }
        elseif ($aadRow) { $facts.azureAdPowerShellBlocked = $false }
        elseif (-not $aadSps.appIdKnown) { $notEvaluated['ID-064'] = "A row of 10-service-principals.json does not say which application it is, so whether Azure AD PowerShell is there is not known. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        else {
            $facts.azureAdPowerShellBlocked = $false
            $notes['ID-064'] = 'The tenant has no enterprise application for Azure AD PowerShell to turn off. Microsoft treats that as not blocked: create the application and turn it off.'
        }
    }

    # ID-047 to ID-056: AI agents, in a file of their own (Get-PostureAgentFinding). For an agent the list of
    # permissions that matter is longer: the ones that lead to a role, directly or by a step, count too.
    $agentPermissions = @($high) + @('AdministrativeUnit.ReadWrite.All', 'DeviceManagementRBAC.ReadWrite.All', 'PrivilegedAccess.ReadWrite.AzureADGroup', 'PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup',
        'PrivilegedEligibilitySchedule.ReadWrite.AzureADGroup', 'RoleAssignmentSchedule.ReadWrite.Directory', 'RoleEligibilitySchedule.ReadWrite.Directory', 'RoleManagementPolicy.ReadWrite.AzureADGroup', 'RoleManagementPolicy.ReadWrite.Directory')
    $agentFinding = Get-PostureAgentFinding -Evidence $Evidence -OrgProfile $OrgProfile -Thresholds $t -Privilege $privilege -HighPrivilegePermission $agentPermissions
    foreach ($k in @($agentFinding.facts.Keys)) { $facts[$k] = $agentFinding.facts[$k] }
    foreach ($k in @($agentFinding.notEvaluated.Keys)) { $notEvaluated[$k] = $agentFinding.notEvaluated[$k] }
    foreach ($k in @($agentFinding.affected.Keys)) {
        $list = @($agentFinding.affected[$k])
        if ($list.Count -gt 500) { $affectedCounts[$k] = $list.Count; $list = @($list | Select-Object -First 500) }
        $affected[$k] = $list
    }

    # A threshold that picks a reading, set to one the provider does not know, leaves its check with no answer.
    # ID-060 (Maester's MT.1021): security defaults on in a tenant without Entra ID P1. Without P1 there is no
    # Conditional Access, and security defaults are what asks everyone for MFA and blocks legacy sign-in. With P1,
    # Conditional Access takes their place (CA-001, CA-002 and the rest judge it), and Maester skips its test, so the
    # check is not applicable there. Whether the tenant has P1 is read from the run's subscriptions (Entra ID P1 among
    # the features they hold, Plan 2 and the bundles included, a suspended subscription not counted), which are what
    # the tenant holds on the day; the profile's licences (any token that brings P1), which may come from an earlier
    # run or be written by hand, only when the subscriptions were not read whole. Neither: not known. A subscription
    # that does not say its state could be a suspended one: when Entra ID P1 rests on it, whether the tenant has P1 is
    # not known, and the profile, older than the read, does not settle it. A plan of P1 or P2 carried under a suffixed
    # name (AAD_PREMIUM_GOV, in a government cloud) is one the subscriptions cannot show either way, as
    # Get-PostureSubscriptionLicence reads it (cannotShow): collecting again reads the same name, so only a profile that
    # lists P1 settles it, and otherwise P1 is not known, never "not held".
    $defaults = & $load '02-security-defaults'
    $facts.securityDefaultsEnabled = $null
    if ($null -eq $defaults) { & $missing 'ID-060' '02-security-defaults' }
    elseif (-not (Test-PostureRowValue @($defaults) 'isEnabled')) { $notEvaluated['ID-060'] = "02-security-defaults.json does not say whether security defaults are on. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
    else {
        $facts.securityDefaultsEnabled = (& $v $defaults 'isEnabled') -eq $true
        $skuFile = & $load '01-subscribed-skus'
        $skuRows = @($skuFile | Where-Object { $_ })
        $skuPartial = @(Get-PosturePartialEvidence -Folder $Evidence | Where-Object { [string]$_.name -eq '01-subscribed-skus' }).Count -gt 0
        # Read whole and empty: Graph listed no subscription, and collecting again reads the same list, so only the
        # profile can say (the engine's licence gate says the same). Not collected or read in part: collect again.
        $skuEmpty = $null -ne $skuFile -and -not $skuPartial -and $skuRows.Count -eq 0
        $skuSays = $(if ($skuEmpty) { '01-subscribed-skus.json was read and lists no subscription' } else { '01-subscribed-skus.json was not collected or was read in part' })
        # A suite name brings what its suite has: M365E5 brings P1, O365E5 does not (Expand-PostureLicenceToken).
        $lic = @(Expand-PostureLicenceToken -Token @($OrgProfile['licenses'] | Where-Object { $_ } | ForEach-Object { [string]$_ }))
        $p1 = $null
        $p1Reason = $null
        $p1Unseen = $false
        $skuRead = $skuRows.Count -gt 0 -and -not $skuPartial
        if ($skuRead) {
            $unstated = @($skuRows | Where-Object { -not [string](& $v $_ 'capabilityStatus') })
            $bringing = @($unstated | Where-Object { 'entraP1' -in @(Get-PostureOwnedFeature -Sku @($_)) })
            if ('entraP1' -in @(Get-PostureOwnedFeature -Sku @($skuRows | Where-Object { [string](& $v $_ 'capabilityStatus') }))) { $p1 = $true }
            elseif ($bringing.Count -gt 0) {
                $p1Reason = "Whether the tenant has Entra ID P1 is not known: 01-subscribed-skus.json does not say the state (capabilityStatus) of $(@($bringing | ForEach-Object { $n = [string](& $v $_ 'skuPartNumber'); $(if ($n) { $n } else { 'a subscription' }) } | Sort-Object -Unique) -join ', '), which would bring it unless suspended. Without P1 security defaults are needed; with it Conditional Access takes their place. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))."
            }
            else {
                # The suffixed names, read from every subscription not said to be suspended, as
                # Get-PostureSubscriptionLicence reads them, including one that does not say its state (it could be
                # enabled), where that helper gives no answer at all.
                $data = Get-PostureLicensingData
                $p1Plans = @(@($data.features.get_Values() | Where-Object { [string](Get-PostureValue $_ 'id') -in 'entraP1', 'entraP2' } | ForEach-Object { @(Get-PostureValue $_ 'plans') }) | Where-Object { $_ } | ForEach-Object { [string]$_ })
                $carried = @(foreach ($r in $skuRows) { if ([string](& $v $r 'capabilityStatus') -notin 'Suspended', 'Deleted', 'LockedOut') { foreach ($sp in @(& $v $r 'servicePlans')) { [string](Get-PostureValue $sp 'servicePlanName') } } })
                $suffixed = @($carried | Where-Object { $c = $_; $c -and $c -notin $p1Plans -and @($p1Plans | Where-Object { $c.StartsWith("$($_)_", [System.StringComparison]::OrdinalIgnoreCase) }).Count -gt 0 } | Sort-Object -Unique)
                if ($suffixed.Count -gt 0) {
                    $p1Unseen = $true
                    $skuSays = "01-subscribed-skus.json carries $($suffixed -join ', '), a plan of Entra ID P1 or P2 under a name this report does not list (as a government cloud does), so it cannot show whether the tenant has P1"
                }
                else { $p1 = $false }
            }
        }
        # Collecting again cannot change a list read whole and empty, or a plan name the report does not list: only the
        # profile can say.
        $profileOnly = $skuEmpty -or $p1Unseen
        if ((-not $skuRead -or $p1Unseen) -and $lic.Count -gt 0) {
            # A profile token brings P1 when every licence it stands for does (licensing/features.json and
            # bundles.json: P1, P2, BusinessPremium, EntraSuite). E3 and E5 also name the Office 365 suites, which
            # have no P1, so either alone says nothing about P1. The profile's licensesSource does not settle it: a
            # profile made from evidence keeps licences given by hand under that label, and is edited by hand.
            # Where the subscriptions cannot show P1, a profile can only confirm it: one made from those subscriptions
            # (New-PostureProfile -Evidence or -FromGraph) leaves P1 out for the same reason, so a list without it is
            # no answer, never "not held".
            # Governance is added by hand: Microsoft sells Entra ID Governance to tenants that have P1 or P2 (verify).
            $data = Get-PostureLicensingData
            $byToken = @{}
            foreach ($b in @($data.bundles | Where-Object { $_.Contains('token') -and $_['token'] })) {
                $tok = [string]$b['token']
                if (-not $byToken.ContainsKey($tok)) { $byToken[$tok] = @{ with = 0; without = 0 } }
                # An add-on without P1 is bought on top of a licence that has it: the Entra Suite step-up is sold to
                # tenants with Entra ID P2 (verify), so EntraSuite still brings P1.
                if (@(Get-PostureValue $b 'features') -contains 'entraP1') { $byToken[$tok].with++ } elseif ([string](Get-PostureValue $b 'kind') -ne 'addon') { $byToken[$tok].without++ }
            }
            $p1Tokens = @(@($data.features.get_Values() | Where-Object { [string](Get-PostureValue $_ 'id') -eq 'entraP1' -or @(Get-PostureValue $_ 'includes') -contains 'entraP1' } | ForEach-Object { [string](Get-PostureValue $_ 'token') }) +
                @($byToken.get_Keys() | Where-Object { $byToken[$_].with -gt 0 -and $byToken[$_].without -eq 0 }) + @('Governance') | Where-Object { $_ } | Sort-Object -Unique)
            $eitherTokens = @($byToken.get_Keys() | Where-Object { $byToken[$_].with -gt 0 -and $byToken[$_].without -gt 0 })
            $unsure = @($lic | Where-Object { $_ -in $eitherTokens } | Sort-Object -Unique)
            $p1Suites = @((Get-PostureUnresolvedLicence -OrgProfile $OrgProfile -Held $lic).suites)
            # A token that brings P1 and the profile cannot show, read as the licence gate and the AI brief read it
            # (Get-PostureHeldLicence, cannotShow: what a hand-written M365A5 or M365G5 could bring, or what a
            # detected profile records in licensesUnknown, less what its list names): the profile cannot say, rather
            # than does not list it. Any such token counts, not P1 and P2 alone: BusinessPremium or EntraSuite
            # recorded there could bring P1 just the same, and so could a suite name (M365E5), read through what it
            # brings as the list is (Expand-PostureLicenceToken); the sentence keeps the name recorded. E3 and E5
            # alone are not expanded: they may name an Office 365 suite, which has no P1.
            $profileHeld = Get-PostureHeldLicence -Evidence $Evidence -OrgProfile $OrgProfile
            $p1Cannot = @($(if ($profileHeld -and [string]$profileHeld.source -eq 'profile') { $profileHeld.cannotShow }) | Where-Object { $_ -and @(Expand-PostureLicenceToken -Token @([string]$_) | Where-Object { $_ -in $p1Tokens }).Count -gt 0 } | ForEach-Object { [string]$_ } | Sort-Object -Unique)
            $p1CannotList = $(if ($p1Cannot.Count -le 1) { $p1Cannot -join '' } else { "$(@($p1Cannot | Select-Object -SkipLast 1) -join ', ') and $($p1Cannot[-1])" })
            $cannotSays = "the profile cannot say whether the tenant holds it: it records $p1CannotList as $(if ($p1Cannot.Count -eq 1) { 'one' } else { 'ones' }) the subscriptions it was made from could not show"
            if (@($lic | Where-Object { $_ -in $p1Tokens }).Count -gt 0) { $p1 = $true }
            elseif ($unsure.Count -gt 0) {
                $p1Reason = "Whether the tenant has Entra ID P1 is not known: the profile lists $($unsure -join ' and '), which stands for both the Microsoft 365 suite, which includes Entra ID P1, and the Office 365 suite, which does not, and $skuSays. Without P1 security defaults are needed; with it Conditional Access takes their place. $(if ($profileOnly) { 'List P1 in the profile if the tenant has it (New-PostureProfile -Licenses).' } else { "Collect Entra again ($(Get-PostureResumeCommand -Collector Entra)), or list P1 in the profile if the tenant has it." })"
            }
            elseif ($p1Unseen) {
                $profileSays = $(
                    if ($p1Cannot.Count -eq 0) { 'the profile does not list it, which a profile made from these subscriptions cannot either' }
                    elseif ($p1Suites.Count -gt 0) { "the profile cannot say whether the tenant holds it: it lists $($p1Suites -join ' and '), a suite whose features this report does not list" }
                    else { $cannotSays })
                $p1Reason = "Whether the tenant has Entra ID P1 is not known: $skuSays, and $profileSays. Without P1 security defaults are needed; with it Conditional Access takes their place. List P1 in the profile if the tenant has it (New-PostureProfile -Licenses)."
            }
            # A suite name whose features the report does not know (Get-PostureUnresolvedLicence: M365A5, M365G5) may
            # bring P1, so a list without P1 beside it is no answer.
            elseif ($p1Suites.Count -gt 0) {
                $p1Reason = "Whether the tenant has Entra ID P1 is not known: $skuSays, and the profile lists $($p1Suites -join ' and '), a suite whose features this report does not list, without P1 beside it. Without P1 security defaults are needed; with it Conditional Access takes their place. $(if ($profileOnly) { 'List P1 in the profile if the tenant has it (New-PostureProfile -Licenses).' } else { "Collect Entra again ($(Get-PostureResumeCommand -Collector Entra)), or list P1 in the profile if the tenant has it." })"
            }
            # The profile records a token that brings P1 as one the subscriptions it was made from could not show.
            elseif ($p1Cannot.Count -gt 0) {
                $p1Reason = "Whether the tenant has Entra ID P1 is not known: $skuSays, and $cannotSays. Without P1 security defaults are needed; with it Conditional Access takes their place. $(if ($profileOnly) { 'List P1 in the profile if the tenant has it (New-PostureProfile -Licenses).' } else { "Collect Entra again ($(Get-PostureResumeCommand -Collector Entra)), or list P1 in the profile if the tenant has it." })"
            }
            else { $p1 = $false }
        }
        if ($p1 -eq $true) { $notApplicable['ID-060'] = 'The tenant holds Entra ID P1, where Conditional Access takes the place of security defaults and the Conditional Access checks judge it; Maester asks this only of a tenant without it (MT.1021).' }
        elseif ($null -eq $p1) { $notEvaluated['ID-060'] = $(if ($p1Reason) { $p1Reason } else { "Whether the tenant has Entra ID P1 is not known: $skuSays, and the profile lists no licences. Without P1 security defaults are needed; with it Conditional Access takes their place. $(if ($profileOnly) { 'Name the tenant''s licences in the profile (New-PostureProfile -Licenses).' } else { "Collect Entra again ($(Get-PostureResumeCommand -Collector Entra)), or name the tenant's licences in the profile (New-PostureProfile -Licenses)." })" }) }
    }

    $problems = Get-PostureThresholdProblem -Thresholds $t -Choice @{ 'ID-003' = @{ name = 'syncedAdminScope'; values = 'standing', 'all' }; 'ID-057' = @{ name = 'narrowerRoleList'; values = 'privileged', 'cisa' }; 'ID-058' = @{ name = 'pimRoleList'; values = 'privileged', 'cisa' }; 'ID-008' = @{ name = 'userConsentAllowed'; values = 'lowImpact', 'none' }; 'ID-020' = @{ name = 'guestInviters'; values = 'members', 'guestInviters' }; 'ID-021' = @{ name = 'guestAccess'; values = 'restricted', 'limited' } }
    foreach ($id in @($problems.get_Keys())) { $notEvaluated[$id] = $problems[$id] }
    return @{ available = $true; facts = $facts; affected = $affected; affectedCounts = $affectedCounts; notEvaluated = $notEvaluated; notApplicable = $notApplicable; notLicensed = $notLicensed; notes = $notes; reasons = $reasons; evidence = @('04-role-assignments-active.json', '06-users.json', '06-signins-summary.json', '02-authorization-policy.json', '10-app-registrations.json', '10-app-registration-owners.json', '10-graph-app-permissions.json', '10-agent-identities.json', '10-agent-blueprints.json', '10-agent-blueprint-principals.json', '10-agent-users.json', '10-service-principals.json') }
}
