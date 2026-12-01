# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-PostureIdentityFact {
    <#
    .SYNOPSIS
        Fact provider for the identity and privileged access domain (spec 4.1). Reads the A.1 files in a collection folder.
    .DESCRIPTION
        Files read: 04-role-assignments-active, 04-role-assignments-pim-eligible, 04-role-privilege, 06-users, 06-users-summary,
        02-authorization-policy, 02-admin-consent-request-policy, 02-cross-tenant-access-defaults,
        10-app-registrations, 10-graph-app-permissions, 11-risky-users. A check whose file is missing is marked
        not evaluated with the file named. Thresholds read: minGlobalAdmins, maxGlobalAdmins,
        credentialExpiryWarningDays, riskyUserMaxAgeDays, inactiveGuestDays, syncedAdminScope, userConsentAllowed,
        guestInviters, maxGlobalAdminRatio, maxGlobalAdminSharePercent, narrowerRoleList, pimRoleList, staleAdminDays. Profile read: breakGlass,
        licenses. Also read: 02-security-defaults and 01-subscribed-skus, for ID-060.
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
    $t = @{ minGlobalAdmins = 2; maxGlobalAdmins = 5; maxGlobalAdminRatio = 1; maxGlobalAdminSharePercent = 50; narrowerRoleList = 'privileged'; pimRoleList = 'privileged'; credentialExpiryWarningDays = 30; riskyUserMaxAgeDays = 7; inactiveGuestDays = 90; maxActivationHours = 8; unusedAppDays = 90; staleAdminDays = 90; syncedAdminScope = 'standing'; userConsentAllowed = 'lowImpact'; guestInviters = 'members' }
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
    $facts = [ordered]@{}; $affected = [ordered]@{}; $notEvaluated = @{}; $notApplicable = @{}; $notes = @{}; $reasons = @{}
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
    $privilegedRoles = @('Global Administrator', 'Application Administrator', 'Authentication Administrator', 'Billing Administrator', 'Cloud Application Administrator',
        'Conditional Access Administrator', 'Exchange Administrator', 'Helpdesk Administrator', 'Password Administrator', 'Privileged Authentication Administrator',
        'Privileged Role Administrator', 'Security Administrator', 'SharePoint Administrator', 'User Administrator', 'Intune Administrator', 'Hybrid Identity Administrator')
    # What the checks count as privileged (ID-002, ID-026, ID-027, ID-059, ID-062): every role Entra marks privileged
    # (04-role-privilege) and the sixteen above, so no role they judged before drops out (Entra does not mark Exchange,
    # SharePoint or Billing Administrator). Without the file, the sixteen alone, and those checks say so. A role the
    # file does not classify is unknown, never "not privileged" (Get-PosturePrivilegedRole). ID-057 and ID-058 keep
    # the sixteen, or CISA's eight: their readings are CISA's, and a longer narrower list would lower ID-057's bar.
    $privilege = Get-PosturePrivilegedRole -Folder $Evidence -List $privilegedRoles
    $privileged = [string[]]@($privilege.names)
    $isPrivileged = { param([string] $Role) Test-PosturePrivilegedRole -Privilege $privilege -Role $Role }
    $addNote = { param([string] $Id, [string] $Text) if ($Text) { $notes[$Id] = (@([string]$notes[$Id], $Text) | Where-Object { $_ }) -join ' ' } }
    # The roles held that 04-role-privilege does not classify, in a sentence, or nothing.
    $unclassified = {
        param([string[]] $Roles)
        $u = @($Roles | Where-Object { $_ } | Sort-Object -Unique | Where-Object { $null -eq (& $isPrivileged $_) })
        if ($u.Count -eq 0) { return $null }
        "04-role-privilege.json does not say whether $($u.Count) role(s) held here are privileged ($(@($u | Select-Object -First 5) -join ', ')$(if ($u.Count -gt 5) { " and $($u.Count - 5) more" }))"
    }
    # For a check that counts privileged roles: a role whose privilege is unknown could be one, so a finding stands
    # with a note and none found has no answer. Without the file, the note says the sixteen were used.
    $privilegeVerdict = {
        param([string] $Id, [int] $Found, [string[]] $Roles, [string] $What)
        & $addNote $Id $privilege.note
        $gap = & $unclassified $Roles
        if (-not $gap -or $notEvaluated.Contains($Id)) { return }
        if ($Found -gt 0) { & $addNote $Id "Judged on the roles whose privilege is known; $gap." }
        else { $notEvaluated[$Id] = "No $What among the roles whose privilege is known, but $gap. Collect Entra again (Resume-PostureRun -Collector Entra)." }
    }
    # For a check that counts every role Entra marks privileged (ID-002, and ID-059, filed under Maester's MT.1029,
    # PIM's alert on stale accounts in a privileged role): without 04-role-privilege a role off the catalog's list
    # could be one, so a gap on the list stands with the note and none found has no answer, as ID-027 does.
    $needsMarked = {
        param([string] $Id, [string] $Fact, [int] $Found, [string] $What)
        if ($privilege.source -eq 'definitions' -or $notEvaluated.Contains($Id) -or $Found -gt 0) { return }
        $notEvaluated[$Id] = "No $What among the $($privilege.list.Count) roles TenantKeep lists, but 04-role-privilege.json was not collected, so the roles Entra marks privileged were not read. Collect Entra again (Resume-PostureRun -Collector Entra)."
        $facts[$Fact] = $null
    }

    # Whether who is eligible for a role went unread, in a sentence, or nothing when it was read
    # (Get-PostureEligibleGap says when an empty list is the whole answer). ID-003 under syncedAdminScope all and
    # ID-057 count the eligible holders.
    $summarySource = [string](& $v (& $load '04-role-assignments-summary') 'source')
    $eligibleUnread = { Get-PostureEligibleGap -Evidence $Evidence -OrgProfile $OrgProfile }
    # CISA's highly privileged roles (ScubaGear v2.0.0, ScubaConfigDefaults.json privilegedRoles), for the readings
    # its baseline sets: ID-057 under narrowerRoleList cisa and ID-058 under pimRoleList cisa.
    $cisaPrivilegedRoles = @('Global Administrator', 'Privileged Role Administrator', 'User Administrator', 'SharePoint Administrator', 'Exchange Administrator',
        'Hybrid Identity Administrator', 'Application Administrator', 'Cloud Application Administrator')
    $roleList = { param([string] $Name) if ([string]$t[$Name] -eq 'cisa') { $cisaPrivilegedRoles } else { $privilegedRoles } }

    if ($null -eq $active) {
        foreach ($id in 'ID-001', 'ID-002', 'ID-003', 'ID-004', 'ID-007', 'ID-057', 'ID-058', 'ID-059', 'ID-061', 'ID-062') { & $missing $id '04-role-assignments-active' }
    }
    else {
        # People, not assignment rows: someone holds a role when it is assigned to them or to a group they are in
        # (04-role-holders). "Standing" is held now and for good: Direct or Group, and not a PIM activation that
        # ends by itself. A group whose members were not read is not a person, and the checks below say so.
        $holders = Get-PostureRoleHolder -Folder $Evidence
        # One entry per person and role; held directly wins over held through a group as well.
        $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $standing = @(foreach ($person in $holders.people.get_Values()) {
                foreach ($r in @($person.roles | Sort-Object { $_.held -ne 'Direct' })) {
                    if ($r.held -in 'Direct', 'Group' -and $r.assignmentType -ne 'Activated' -and $seen.Add("$($person.upn)|$($r.role)")) { @{ person = $person; role = $r.role; group = $r.groupName; assignmentType = $r.assignmentType } }
                }
            })
        $how = { param($x) if ($x.group) { "through the group $($x.group)" } else { [string]$x.assignmentType } }
        $permanent = @($active | Where-Object { (Get-PostureValue $_ 'AssignmentType') -ne 'Activated' })
        # A role held by something that is neither a person nor a group (a service principal) counts as before.
        $others = @($permanent | Where-Object { (Get-PostureValue $_ 'PrincipalType') -notin 'user', 'group' })
        $partial = {
            param([string] $Id, [int] $Gaps, [string] $What, [string[]] $Role = @())
            $gap = Get-PostureRoleHolderGap -Holder $holders -Role $Role -Standing
            if (-not $gap) { return }
            if ($Gaps -gt 0) { $notes[$Id] = "Judged on the role holders that were read; $gap." }
            else { $notEvaluated[$Id] = "No $What among the role holders that were read, but $gap. Collect Entra again (Resume-PostureRun -Collector Entra)." }
        }

        # An assignment row that does not say what holds the role, which role, or how, could be anyone.
        $vague = @($active | Where-Object { $_ -and -not (Test-PostureRowValue $_ 'PrincipalType', 'Role', 'AssignmentType') })
        if ($vague.Count -gt 0) { foreach ($id in 'ID-001', 'ID-002', 'ID-003', 'ID-004', 'ID-007', 'ID-057', 'ID-061', 'ID-062') { $notEvaluated[$id] = "$($vague.Count) row(s) of 04-role-assignments-active.json do not say what holds the role, which role, or how. Collect Entra again (Resume-PostureRun -Collector Entra)." } }
        $gaPeople = @($standing | Where-Object { $_.role -eq 'Global Administrator' })
        $gaOthers = @($others | Where-Object { (Get-PostureValue $_ 'Role') -eq 'Global Administrator' })
        $facts.globalAdmins = $gaPeople.Count + $gaOthers.Count
        $affected.globalAdmins = @(@($gaPeople | ForEach-Object { [ordered]@{ name = "$($_.person.name)"; detail = "user $($_.person.upn) ($(& $how $_))" } }) +
            @($gaOthers | ForEach-Object { [ordered]@{ name = "$((Get-PostureValue $_ 'PrincipalName'))"; detail = "$((Get-PostureValue $_ 'PrincipalType')) $((Get-PostureValue $_ 'PrincipalUpn')) ($((Get-PostureValue $_ 'AssignmentType')))" } }))
        # The count is a floor while a group that holds the role is unopened: over the limit already is a finding,
        # anything else has no answer.
        $gaGap = Get-PostureRoleHolderGap -Holder $holders -Role 'Global Administrator' -Standing
        if ($gaGap -and $facts.globalAdmins -gt [int]$t.maxGlobalAdmins) { $notes['ID-001'] = "At least $($facts.globalAdmins): $gaGap." }
        elseif ($gaGap) { $notEvaluated['ID-001'] = "$($facts.globalAdmins) Global Administrator(s) among the role holders that were read, but $gaGap, so the number is not known. Collect Entra again (Resume-PostureRun -Collector Entra)." }

        $notBreakGlass = @($standing | Where-Object { -not (& $isBreakGlassUser $_.person.upn $_.person.name) })
        $outside = @($notBreakGlass | Where-Object { (& $isPrivileged $_.role) -eq $true })
        $facts.permanentPrivilegedOutsideBreakGlass = $outside.Count
        # Unknown, not zero, when the eligible assignments were not collected.
        $facts.eligiblePrivileged = $(if ($null -eq $eligible) { $null } else { @($eligible | Where-Object { $_ -and (& $isPrivileged ([string](Get-PostureValue $_ 'Role'))) -eq $true }).Count })
        $affected.permanentPrivilegedOutsideBreakGlass = @($outside | ForEach-Object { [ordered]@{ name = "$($_.person.name): $($_.role)"; detail = "permanent $($_.role) for $($_.person.upn)$(if ($_.group) { " through the group $($_.group)" })" } })
        & $partial 'ID-002' $outside.Count 'permanent privileged assignment outside break-glass' $privileged
        & $privilegeVerdict 'ID-002' $outside.Count @($notBreakGlass | ForEach-Object { [string]$_.role }) 'permanent privileged assignment outside break-glass'
        & $needsMarked 'ID-002' 'permanentPrivilegedOutsideBreakGlass' $outside.Count 'permanent privileged assignment outside break-glass'

        # A person whose row does not say whether the account is synced, or a group's, is not known either way.
        # There and null is an account that never synced (Get-PostureRoleHolder reads it so). A service principal has
        # no onPremisesSyncEnabled in Graph's schema and is never synced from AD, so its row lacking it says nothing
        # unknown.
        # thresholds.syncedAdminScope 'standing' (the default) judges the people who hold a role today; 'all' (CISA's
        # baseline, MS.AAD.7.3) every holder, eligible and activated through PIM as well: a synced account that can
        # take up a role is as open to a takeover from AD as one that holds it.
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
            elseif ($syncGap) { $notEvaluated['ID-003'] = "No administrator synced from on-premises AD among the role holders that were read, but $syncGap. Collect Entra again (Resume-PostureRun -Collector Entra)." }
        }
        else { & $partial 'ID-003' $facts.adminsSyncedFromOnPrem 'administrator synced from on-premises AD' }
        if ($syncUnknown.Count -gt 0 -and -not $notEvaluated.Contains('ID-003')) {
            if ($facts.adminsSyncedFromOnPrem -gt 0) { $notes['ID-003'] = "Judged on the administrators whose rows say whether they are synced; $($syncUnknown.Count) do not." }
            else {
                # 06-users-admins answers for a person the role rows leave unknown (Get-PostureRoleHolder), so name it when it is not there.
                $usersFile = $(if ($null -eq (& $load '06-users-admins')) { ', and 06-users-admins.json, whose rows would say, was not collected' })
                $notEvaluated['ID-003'] = "No administrator synced from on-premises AD among those whose rows say so, but $($syncUnknown.Count) row(s) do not say$usersFile. Collect Entra again (Resume-PostureRun -Collector Entra)."
            }
        }

        $adminUsers = @($standing | ForEach-Object { [string]$_.person.upn } | Where-Object { $_ } | Sort-Object -Unique)
        if ($null -eq $adminRows) { & $missing 'ID-004' '06-users' }
        elseif (-not (Test-PostureRowValue @($adminRows | Where-Object { $_ }) 'UserPrincipalName', 'LicenseCount')) { $notEvaluated['ID-004'] = 'An administrator''s row in the users file does not say who it is or how many licences it has. Collect Entra again (Resume-PostureRun -Collector Entra).' }
        else {
            $licensed = @($adminUsers | Where-Object { $usersByUpn.ContainsKey($_) -and [int](Get-PostureValue $usersByUpn[$_] 'LicenseCount') -gt 0 -and -not (& $isBreakGlassUser $_ (Get-PostureValue $usersByUpn[$_] 'DisplayName')) })
            $facts.adminsWithLicenses = $licensed.Count
            $affected.adminsWithLicenses = @($licensed | ForEach-Object { [ordered]@{ name = $_; detail = "$((Get-PostureValue $usersByUpn[$_] 'LicenseCount')) license(s); an admin account should be a separate, unlicensed identity" } })
            & $partial 'ID-004' $licensed.Count 'licensed administrator account'
        }

        $spRoles = @($permanent | Where-Object { (Get-PostureValue $_ 'PrincipalType') -eq 'servicePrincipal' })
        $facts.servicePrincipalsWithRoles = $spRoles.Count
        $facts.servicePrincipalsWithGlobalAdmin = @($spRoles | Where-Object { (Get-PostureValue $_ 'Role') -eq 'Global Administrator' }).Count
        $affected.servicePrincipalsWithRoles = @($spRoles | ForEach-Object { [ordered]@{ name = "$((Get-PostureValue $_ 'PrincipalName')): $((Get-PostureValue $_ 'Role'))"; detail = 'service principal holding a directory role' } })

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
                $notEvaluated['ID-057'] = 'No Global Administrator among the role holders that were read, and every tenant has one, so who holds the roles is not known. Collect Entra again (Resume-PostureRun -Collector Entra).'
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
                    $notEvaluated['ID-057'] = "$($gaHolders.Count) Global Administrator(s) and $narrowerCount holder(s) of a narrower role among the role holders that were read, but $gap. Collect Entra again (Resume-PostureRun -Collector Entra)."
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
        if ($summarySource -eq 'roleAssignments') { $notEvaluated['ID-058'] = 'The role assignments were read as plain role assignments because PIM was refused, and those have no start time, so an assignment made outside PIM cannot be told from one made in it. Collect Entra again once PIM can be read (Resume-PostureRun -Collector Entra).' }
        elseif ($summarySource -ne 'pim') { $notEvaluated['ID-058'] = '04-role-assignments-summary.json does not say the assignments were read from PIM, so their start times cannot be relied on. Collect Entra again (Resume-PostureRun -Collector Entra).' }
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
                $what = "$($unsaid.Count) row(s) of 04-role-assignments-active.json do not say which role they assign or when the assignment starts"
                if ($outsidePim.Count -gt 0) { $notes['ID-058'] = "Judged on the assignments that say when they start; $what." }
                else { $notEvaluated['ID-058'] = "No privileged role assigned outside PIM among the assignments that say when they start, but $what. Collect Entra again (Resume-PostureRun -Collector Entra)." }
            }
        }

        # ID-059 (Maester's MT.1029): nobody who holds a privileged role has gone without signing in for longer than
        # thresholds.staleAdminDays. Maester reads PIM's alert on stale accounts in a privileged role
        # (identityGovernance/roleManagementAlerts, which needs RoleManagementAlert.Read.Directory, a permission this
        # module does not hold); the same question is asked here of the role holders' last sign-ins, which the users
        # read already carries. The window is 90 days, the collector's stale window, as the alert's own number of
        # days is a setting of the tenant's that is not read (verify the alert's default). Every holder of a privileged
        # role counts, eligible and through a group included (verify that the alert counts eligible holders), and the
        # break-glass accounts are left out as Maester leaves them out. The later of the interactive and
        # non-interactive sign-in counts: an account that signs in without a person is still in use (verify that the
        # PIM alert counts both). There and empty is an account that never signed in (as ID-012 reads it), stale once
        # the account is older than the window; not there is a row that cannot say.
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
            $when = { param($Row, [string] $Name) $x = Get-PostureValue $Row $Name; if ($x) { ConvertTo-PostureUtcDateTime $x } }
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
                $interactive = & $when $row 'LastInteractiveSignIn'
                if ($interactive -and $interactive -ge $staleCutoff) { continue }
                if (-not (Test-PostureValuePresent $row 'LastNonInteractiveSignIn')) { if ($unknownOnly) { $staleUnknownRoles.AddRange([string[]]$maybe) } else { $signInUnknown.Add([string]$person.upn) }; continue }
                $other = & $when $row 'LastNonInteractiveSignIn'
                if ($other -and $other -ge $staleCutoff) { continue }
                $last = @(@($interactive, $other) | Where-Object { $_ } | Sort-Object -Descending | Select-Object -First 1)
                $created = $null
                if ($last.Count -eq 0) {
                    $created = & $when $row 'CreatedDateTime'
                    if (-not $created) { if ($unknownOnly) { $staleUnknownRoles.AddRange([string[]]$maybe) } else { $signInUnknown.Add([string]$person.upn) }; continue }
                    if ($created -ge $staleCutoff) { continue }
                }
                if ($unknownOnly) { $staleUnknownRoles.AddRange([string[]]$maybe); continue }
                $staleHolders.Add([ordered]@{
                        name   = $(if ($person.name) { [string]$person.name } else { [string]$person.upn })
                        detail = "$($person.upn), $($held -join ', '); $(if ($last.Count) { "last sign-in $($last[0].ToString('yyyy-MM-dd')), more than $staleDays days ago" } else { "never signed in, and the account was created $($created.ToString('yyyy-MM-dd'))" })"
                    })
            }
            $facts.privilegedHoldersStale = $staleHolders.Count
            $affected.privilegedHoldersStale = @($staleHolders | Sort-Object { $_.name })
            # Someone whose sign-in is not known, or a group whose people were not read, could be stale: a stale holder
            # found is a finding all the same, and none found is no answer.
            $gaps = @(@(
                    $(if ($signInUnknown.Count) { "$($signInUnknown.Count) holder(s) have no row in the users file, or a row that does not say when they last signed in or, never having signed in, when the account was created: $(@($signInUnknown | Sort-Object | Select-Object -First 5) -join ', ')$(if ($signInUnknown.Count -gt 5) { " and $($signInUnknown.Count - 5) more" })" })
                    (Get-PostureRoleHolderGap -Holder $holders -Role $privileged)
                ) | Where-Object { $_ })
            if ($gaps.Count -gt 0 -and $staleHolders.Count -gt 0) { $notes['ID-059'] = "Judged on the holders whose last sign-in is known; $($gaps -join '; ')." }
            elseif ($gaps.Count -gt 0) { $notEvaluated['ID-059'] = "No holder of a privileged role inactive beyond $staleDays days among those whose last sign-in is known, but $($gaps -join '; '). Collect Entra again (Resume-PostureRun -Collector Entra)." }
            & $privilegeVerdict 'ID-059' $staleHolders.Count $staleUnknownRoles.ToArray() "holder of a privileged role inactive beyond $staleDays days"
            & $needsMarked 'ID-059' 'privilegedHoldersStale' $staleHolders.Count "holder of a privileged role inactive beyond $staleDays days"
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
                $notEvaluated['ID-061'] = 'No Global Administrator among the role holders that were read, and every tenant has one, so who holds the roles is not known. Collect Entra again (Resume-PostureRun -Collector Entra).'
            }
            else {
                $facts.globalAdminSharePercent = [math]::Round(100.0 * $gaCount / ($gaCount + $otherCount), 2)
                # What is unknown can move the share one way only. More Global Administrators can only raise it, more
                # holders of other roles (unread group members, roles Entra does not classify) only lower it.
                $failing = $facts.globalAdminSharePercent -ge $limit
                $otherRoles = @($privilege.marked | Where-Object { $_ -ne 'Global Administrator' })
                $gapGa = Get-PostureRoleHolderGap -Holder $holders -Role 'Global Administrator'
                $memberGap = $(if ($membershipUnknown.Count) { $m = @($membershipUnknown | Sort-Object -Unique); "$($m.Count) holder(s) of a role through a group eligible for it have rows of 04-role-holders.json that do not say whether they are members of the group or can join it ($(@($m | Select-Object -First 5) -join ', ')$(if ($m.Count -gt 5) { " and $($m.Count - 5) more" }))" })
                $gapOther = @(@(Get-PostureRoleHolderGap -Holder $holders -Role $otherRoles) + @(& $unclassified $unknownRoles.ToArray()) + @($memberGap) | Where-Object { $_ }) -join '; '
                $eligibleGap = & $eligibleUnread
                $against = $(if ($failing) { $gapOther } else { $gapGa })
                $along = $(if ($failing) { $gapGa } else { $gapOther })
                if ($against -or $eligibleGap) {
                    $gap = @(@($against) + @($eligibleGap) | Where-Object { $_ }) -join '; '
                    $notEvaluated['ID-061'] = "$gaCount Global Administrator(s) and $otherCount holder(s) of another privileged role among the role holders that were read ($($facts.globalAdminSharePercent) per cent), but $gap. Collect Entra again (Resume-PostureRun -Collector Entra)."
                    $facts.globalAdminSharePercent = $null
                }
                elseif ($along) { & $addNote 'ID-061' "Judged on the role holders that were read; $along." }
            }
        }

        # ID-062 (Microsoft's Zero Trust Assessment 22128): no guest holds a privileged role, however it is held:
        # directly, as eligible, through a group, or as someone PIM for Groups lets join one. Microsoft's test fails a
        # guest (userType Guest) in any role Entra marks privileged; here the catalog's sixteen count too. Whether a
        # holder is a guest comes from their row in 06-users-admins; a holder with no row, or a row that does not say,
        # is unknown.
        $facts.guestsWithPrivilegedRoles = $null
        if ($null -eq $adminRows) { & $missing 'ID-062' '06-users-admins' }
        elseif (-not $notEvaluated.Contains('ID-062')) {
            $guestHolders = [System.Collections.Generic.List[object]]::new(); $typeUnknown = [System.Collections.Generic.List[string]]::new()
            $guestUnknownRoles = [System.Collections.Generic.List[string]]::new()
            foreach ($person in $holders.people.get_Values()) {
                $roleNames = @($person.roles | ForEach-Object { [string]$_.role } | Sort-Object -Unique)
                $held = @($roleNames | Where-Object { (& $isPrivileged $_) -eq $true })
                # Without 04-role-privilege a role off the catalog's list is not known to be privileged or not: Entra
                # may mark it, and Microsoft's test would fail a guest in it. So it is unknown here, not "not privileged".
                $maybe = @($roleNames | Where-Object { $null -eq (& $isPrivileged $_) -or ($privilege.source -ne 'definitions' -and -not $privilege.names.Contains($_)) })
                if ($held.Count -eq 0 -and $maybe.Count -eq 0) { continue }
                $row = $(if ($usersByUpn.ContainsKey([string]$person.upn)) { $usersByUpn[[string]$person.upn] })
                if (-not $row -or -not (Test-PostureRowValue $row 'UserType')) { $typeUnknown.Add([string]$person.upn); continue }
                if ([string](Get-PostureValue $row 'UserType') -ne 'Guest') { continue }
                if ($held.Count -eq 0) { $guestUnknownRoles.AddRange([string[]]$maybe); continue }
                $how = @($person.roles | Where-Object { $_.role -in $held } | ForEach-Object { if ($_.groupName) { "$($_.role) through the group $($_.groupName)" } else { "$($_.role) ($($_.held))" } } | Sort-Object -Unique) -join ', '
                $guestHolders.Add([ordered]@{ name = $(if ($person.name) { [string]$person.name } else { [string]$person.upn }); detail = "guest $($person.upn): $how" })
            }
            $facts.guestsWithPrivilegedRoles = $guestHolders.Count
            $affected.guestsWithPrivilegedRoles = @($guestHolders | Sort-Object { $_.name })
            $gaps = @(@(
                    $(if ($typeUnknown.Count) { "$($typeUnknown.Count) holder(s) have no row in the users file, or a row that does not say whether the account is a guest: $(@($typeUnknown | Sort-Object | Select-Object -First 5) -join ', ')$(if ($typeUnknown.Count -gt 5) { " and $($typeUnknown.Count - 5) more" })" })
                    (Get-PostureRoleHolderGap -Holder $holders -Role $privileged)
                ) | Where-Object { $_ })
            if ($gaps.Count -gt 0 -and $guestHolders.Count -gt 0) { & $addNote 'ID-062' "Judged on the holders whose account type is known; $($gaps -join '; ')." }
            elseif ($gaps.Count -gt 0) { $notEvaluated['ID-062'] = "No guest in a privileged role among the holders whose account type is known, but $($gaps -join '; '). Collect Entra again (Resume-PostureRun -Collector Entra)." }
            & $privilegeVerdict 'ID-062' $guestHolders.Count $guestUnknownRoles.ToArray() 'guest in a privileged role'
            # Without the file, the roles off the list that guests hold are the ones whose privilege is unknown.
            if ($privilege.source -ne 'definitions' -and $guestUnknownRoles.Count -gt 0 -and -not $notEvaluated.Contains('ID-062')) {
                $u = @($guestUnknownRoles | Sort-Object -Unique)
                $what = "04-role-privilege.json was not collected, so whether $($u.Count) role(s) held by guests are privileged is not known ($(@($u | Select-Object -First 5) -join ', ')$(if ($u.Count -gt 5) { " and $($u.Count - 5) more" }))"
                if ($guestHolders.Count -gt 0) { & $addNote 'ID-062' "Judged on the roles whose privilege is known; $what." }
                else { $notEvaluated['ID-062'] = "No guest in a privileged role among the roles whose privilege is known, but $what. Collect Entra again (Resume-PostureRun -Collector Entra)." }
            }
        }
    }

    if ($null -eq $bgRows) { & $missing 'ID-005' '06-users' }
    else {
        $bg = @($bgRows | Where-Object { $_ -and (& $isBreakGlassUser (Get-PostureValue $_ 'UserPrincipalName') (Get-PostureValue $_ 'DisplayName')) })
        # A row with no sign-in name cannot be matched to the break-glass list; a row that does not say whether the
        # account is on, or synced, has no answer on that. OnPremisesSyncEnabled there and null is an account that
        # never synced (Graph: "null if this object has never been synced from an on-premises directory (default)").
        $facts.breakGlassAccounts = $(if (Test-PostureRowValue @($bgRows | Where-Object { $_ }) 'UserPrincipalName') { $bg.Count } else { $null })
        $facts.breakGlassSynced = $(if (@($bg | Where-Object { -not (Test-PostureValuePresent $_ 'OnPremisesSyncEnabled') }).Count) { $null } else { @($bg | Where-Object { (Get-PostureValue $_ 'OnPremisesSyncEnabled') -eq $true }).Count })
        $facts.breakGlassDisabled = $(if (Test-PostureRowValue $bg 'AccountEnabled') { @($bg | Where-Object { (Get-PostureValue $_ 'AccountEnabled') -eq $false }).Count } else { $null })
        $affected.breakGlassProblems = @(@($bg | Where-Object { (Get-PostureValue $_ 'OnPremisesSyncEnabled') -eq $true } | ForEach-Object { [ordered]@{ name = (Get-PostureValue $_ 'UserPrincipalName'); detail = 'break-glass account is synced from on-premises AD' } }) +
            @($bg | Where-Object { (Get-PostureValue $_ 'AccountEnabled') -eq $false } | ForEach-Object { [ordered]@{ name = (Get-PostureValue $_ 'UserPrincipalName'); detail = 'break-glass account is disabled' } }))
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
        $unread = @($checked | Where-Object { -not (Test-PostureRowValue $_ 'ActivationMfaRequired', 'ActivationJustificationRequired') -or -not (Test-PostureValuePresent $_ 'MaxActivationHours') -or ((Get-PostureValue $_ 'Role') -eq 'Global Administrator' -and -not (Test-PostureRowValue $_ 'ApprovalRequired')) })
        $problems = foreach ($pol in $checked) {
            $issues = @()
            if (-not (Get-PostureValue $pol 'ActivationMfaRequired')) { $issues += 'no MFA on activation' }
            if (-not (Get-PostureValue $pol 'ActivationJustificationRequired')) { $issues += 'no justification' }
            if ($null -eq (Get-PostureValue $pol 'MaxActivationHours') -or [double](Get-PostureValue $pol 'MaxActivationHours') -gt $maxHours) { $issues += "activation up to $(if ($null -ne (Get-PostureValue $pol 'MaxActivationHours')) { "$((Get-PostureValue $pol 'MaxActivationHours'))h" } else { 'unlimited' }) (max $($maxHours)h)" }
            if ((Get-PostureValue $pol 'Role') -eq 'Global Administrator' -and -not (Get-PostureValue $pol 'ApprovalRequired')) { $issues += 'no approval' }
            if ($issues.Count -gt 0) { [ordered]@{ name = (Get-PostureValue $pol 'Role'); detail = ($issues -join ', ') } }
        }
        $facts.pimPolicyRolesChecked = $checked.Count
        $facts.pimPolicyCompliantRoles = $(if ($unread.Count) { $null } else { $checked.Count - @($problems).Count })
        $affected.pimPolicyProblems = @($problems)
        if ($checked.Count -eq 0) { $notEvaluated['ID-006'] = 'None of the four top roles has a PIM policy in the collection.' }
        elseif ($unread.Count) { $notEvaluated['ID-006'] = "The PIM policy of $(@($unread | ForEach-Object { [string](Get-PostureValue $_ 'Role') }) -join ', ') did not say what an activation needs." }
    }
    # ID-026 and ID-027: who is told when a privileged role is handed out, and when one is activated. A role's
    # settings carry three alerts: someone was made eligible, was made active, activated the role. Each goes to the
    # administrators Microsoft sends it to by default, to further addresses, or to nobody. thresholds.alertRecipients
    # 'named' (CISA's baseline) counts only a further address, a mailbox someone watches; 'any' counts either.
    if ($null -eq $pim) { & $missing 'ID-026' '04-pim-role-policies'; & $missing 'ID-027' '04-pim-role-policies' }
    elseif (@($pim).Count -eq 0) { foreach ($id in 'ID-026', 'ID-027') { $notEvaluated[$id] = 'No PIM role management policies were returned (Entra ID P2 and PIM needed).' } }
    else {
        $alertRoles = @($pim | Where-Object { $_ -and (& $isPrivileged ([string](Get-PostureValue $_ 'Role'))) -eq $true })
        # The roles whose policy came back and whose privilege 04-role-privilege does not say.
        $alertUnknown = @($pim | Where-Object { $_ } | ForEach-Object { [string](Get-PostureValue $_ 'Role') } | Where-Object { $null -eq (& $isPrivileged $_) })
        $carries = { param($x, [string] $Name) if ($x -is [System.Collections.IDictionary]) { $x.Contains($Name) } else { $null -ne $x.PSObject.Properties[$Name] } }
        if ($alertRoles.Count -eq 0) { foreach ($id in 'ID-026', 'ID-027') { $notEvaluated[$id] = 'None of the privileged roles has a PIM policy in the collection.' } }
        elseif (@($alertRoles | Where-Object { & $carries $_ 'ActivationAlertToAdmins' }).Count -eq 0) {
            foreach ($id in 'ID-026', 'ID-027') { $notEvaluated[$id] = '04-pim-role-policies was collected before TenantKeep read the alert rules. Collect Entra again (Resume-PostureRun -Collector Entra).' }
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
                elseif ($unknown -gt 0 -and $Gaps.Count -eq 0) { $notEvaluated[$Id] = "No gap in the $Known role(s) whose $What came back, but $unknown role(s) came back without them." }
                else {
                    $facts["$($Fact)RolesChecked"] = $Known; $facts["$($Fact)Gaps"] = $Gaps.Count; $affected["$($Fact)Gaps"] = $Gaps.ToArray()
                    if ($unknown -gt 0) { $notes[$Id] = "Judged on the $Known role(s) whose $What came back; $unknown came back without them." }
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
                $notEvaluated['ID-027'] = "No gap in the activation alert among the $($privilege.list.Count) roles TenantKeep lists, but 04-role-privilege.json was not collected, so the roles Entra marks privileged were not read, nor whether each has a PIM policy. Collect Entra again (Resume-PostureRun -Collector Entra)."
                $facts['pimActivationAlertGaps'] = $null
            }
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
        if ($from -is [datetime]) { if ($from.Year -gt 1) { $dated = $true; $facts.appSecretAdditionAppliesFrom = $from.ToUniversalTime().ToString('yyyy-MM-dd') } }
        elseif ([string]$from -and [string]$from -notmatch '^0001-') { $dated = $true; $facts.appSecretAdditionAppliesFrom = [string]$from }
        # ID-028 asks that the refusal cover the applications that already exist: no date. A date leaves every
        # application made before it free to take a new secret. Graph writes no date as null or as year 1 (the
        # applicationRestrictions page; verify on a tenant). A restriction that does not carry the property at all
        # does not say whom it covers.
        $facts.appSecretAdditionCoversExisting = $(if (-not $facts.appSecretAdditionBlocked) { $false } elseif ($dated) { $false } elseif (Test-PostureValuePresent $noNewSecrets 'restrictForAppsCreatedAfterDateTime') { $true } else { $null })
        if ($facts.appSecretAdditionBlocked -and $null -eq $facts.appSecretAdditionCoversExisting) { $notEvaluated['ID-028'] = 'The app management policy refuses new client secrets, but the restriction does not say which applications it covers (its date), so it may leave the older ones out. Collect Entra again (Resume-PostureRun -Collector Entra), or check the date in Enterprise apps, Security, Application policies.' }
        $maxSecret = [double]$(if ($t.ContainsKey('maxAppSecretDays')) { $t.maxAppSecretDays } else { 181 })
        $maxCertificate = [double]$(if ($t.ContainsKey('maxAppCertificateDays')) { $t.maxAppCertificateDays } else { 180 })
        $secretLife = $(if ($policyOn) { & $restriction 'passwordCredentials' 'passwordLifetime' }); $certificateLife = $(if ($policyOn) { & $restriction 'keyCredentials' 'asymmetricKeyLifetime' })
        $secretDays = $(if ($secretLife) { & $days $secretLife }); $certificateDays = $(if ($certificateLife) { & $days $certificateLife })
        $facts.appSecretMaxDays = $secretDays; $facts.appCertificateMaxDays = $certificateDays
        $lifetimeGaps = [System.Collections.Generic.List[object]]::new()
        # A tenant that refuses new secrets has nothing left to cap on that side.
        if (-not $facts.appSecretAdditionBlocked) {
            if ($null -eq $secretDays) { $lifetimeGaps.Add([ordered]@{ name = 'Client secrets'; detail = 'no maximum lifetime' }) }
            elseif ($secretDays -gt $maxSecret) { $lifetimeGaps.Add([ordered]@{ name = 'Client secrets'; detail = "may live $secretDays days (limit $maxSecret)" }) }
        }
        if ($null -eq $certificateDays) { $lifetimeGaps.Add([ordered]@{ name = 'Certificates'; detail = 'no maximum lifetime' }) }
        elseif ($certificateDays -gt $maxCertificate) { $lifetimeGaps.Add([ordered]@{ name = 'Certificates'; detail = "may live $certificateDays days (limit $maxCertificate)" }) }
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
    }

    $authz = & $load '02-authorization-policy'
    if ($null -eq $authz) { & $missing 'ID-008' '02-authorization-policy' }
    else {
        $grants = @(& $v $authz 'defaultUserRolePermissions.permissionGrantPoliciesAssigned')
        # An empty list is no user consent at all; a policy that does not carry the list has no answer.
        $facts.userConsentMode = if (-not (Test-PostureRowValue $authz 'defaultUserRolePermissions.permissionGrantPoliciesAssigned')) { $null } elseif ($grants.Count -eq 0) { 'none' } elseif ($grants -match 'microsoft-user-default-low') { 'low' } else { 'all' }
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
            $open = @($(if ($signUp -eq $true) { [ordered]@{ name = 'Email-based subscriptions'; detail = 'anyone with a mailbox in one of the tenant''s domains can sign up for a self-service subscription and get an account' } }), $(if ($joinByEmail -eq $true) { [ordered]@{ name = 'Join by email validation'; detail = 'anyone who proves they own a mailbox in one of the tenant''s domains gets an account in the directory' } })) | Where-Object { $_ }
            $facts.emailSelfJoinWays = @($open).Count
            $affected.emailSelfJoinWays = @($open)
        }
    }
    if ($null -eq $authz) { & $missing 'ID-020' '02-authorization-policy'; & $missing 'ID-021' '02-authorization-policy' }
    else {
        # Who can invite guests, and what guests can see: guests inviting guests, and guests with member access, are
        # the two settings that open the directory.
        # A policy that does not say has no answer: neither setting is taken to be the safe one.
        $invites = & $v $authz 'allowInvitesFrom'
        $facts.guestInviteSetting = $(if ($null -eq $invites) { $null } else { [string]$invites })
        $facts.guestsCanInviteGuests = $(if ($null -eq $invites) { $null } else { [string]$invites -eq 'everyone' })
        # ID-020: thresholds.guestInviters 'members' (the default) fails only guests inviting guests; 'guestInviters'
        # (CISA's baseline, MS.AAD.8.2) fails every member inviting as well, so that only administrators and the Guest
        # Inviter role can (adminsAndGuestInviters, or none).
        $facts.guestInvitesTooOpen = $(if ($null -eq $invites) { $null } elseif ([string]$t.guestInviters -eq 'guestInviters') { [string]$invites -notin 'adminsAndGuestInviters', 'none' } else { [string]$invites -eq 'everyone' })
        $roleOf = @{ '2af84b1e-32c8-42b7-82bc-daa82404023b' = 'restricted'; '10dae51f-b6af-4016-8d66-8c2a99b929b3' = 'limited'; 'a0b1b346-4d3e-4e8b-98f8-753987be4970' = 'same as members' }
        $gr = [string](& $v $authz 'guestUserRoleId')
        # A role id that is none of Microsoft's three is not known to be safe either.
        $facts.guestAccessLevel = $(if ($roleOf.ContainsKey($gr)) { $roleOf[$gr] } else { $null })
        $facts.guestAccessAsMembers = $(if ($null -eq $facts.guestAccessLevel) { $null } else { $facts.guestAccessLevel -eq 'same as members' })
    }

    # NIST SP 800-63B: no periodic password change. Each managed verified domain's expiry, 2147483647 meaning never.
    $doms = & $load '01-domains'
    if ($null -eq $doms) { & $missing 'ID-017' '01-domains' }
    elseif (@($doms | Where-Object { $_ }).Count -and @($doms | Where-Object { $_ -and (& $v $_ 'IsVerified') -eq $true -and ($_ -is [System.Collections.IDictionary]) -and $_.Contains('PasswordValidityPeriodInDays') }).Count -eq 0) { $notEvaluated['ID-017'] = '01-domains.json was collected before TenantKeep read password expiry. Collect Entra again (Resume-PostureRun -Collector Entra).' }
    else {
        $expiring = @($doms | Where-Object { $_ -and (& $v $_ 'IsVerified') -eq $true -and [string](& $v $_ 'AuthenticationType') -ne 'Federated' -and $null -ne (& $v $_ 'PasswordValidityPeriodInDays') -and [long](& $v $_ 'PasswordValidityPeriodInDays') -lt 2147483647 })
        $facts.domainsWithPasswordExpiry = $expiring.Count
        $affected.domainsWithPasswordExpiry = @($expiring | ForEach-Object { [ordered]@{ name = [string](& $v $_ 'Id'); detail = "passwords expire every $(& $v $_ 'PasswordValidityPeriodInDays') days" } })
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
        $count = & $setting 'BannedPasswordCount' 0
        $facts.bannedPasswordCount = $(if ($null -eq $count) { $null } else { [int]$count })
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
        # no consent settings object is not one this check can state (verify), so it has no answer there.
        $consentSettings = & $settingsOf 'dffd5d46-495d-40a9-8e21-954ff55e198a'
        $ownerConsent = $(if ($consentSettings) { [string](& $v $consentSettings 'EnableGroupSpecificConsent') } else { '' })
        if (-not $ownerConsent) { $notEvaluated['ID-036'] = 'The tenant has no consent settings object, so Microsoft''s default for group owner consent applies, and the collection does not say what that is.' }
        else { $facts.groupOwnersCanConsent = [bool](& $isTrue $ownerConsent) }
    }
    # ID-035: a consent request Microsoft judges risky (an unverified publisher asking for more than basic permissions)
    # goes to an administrator. Two places say it: the authorization policy, and the consent settings object where
    # the tenant has one. Either saying "allowed" fails; neither saying anything is Microsoft's default, which blocks
    # (verify). Both files are needed: one alone could pass a tenant the other would fail.
    if ($null -eq $authz) { & $missing 'ID-035' '02-authorization-policy' }
    elseif ($null -eq $dirSettings) { & $missing 'ID-035' '02-directory-settings' }
    elseif (-not $settingsKnown) { $notEvaluated['ID-035'] = 'A directory settings object in 02-directory-settings.json does not say which template it is.' }
    elseif (-not (Test-PostureValuePresent $authz 'allowUserConsentForRiskyApps')) { $notEvaluated['ID-035'] = 'The authorization policy did not say whether people may consent to risky apps. Collect Entra again (Resume-PostureRun -Collector Entra).' }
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
        $gaps = @($(if ((& $v $consent 'notifyReviewers') -ne $true) { [ordered]@{ name = 'New requests'; detail = 'reviewers are not emailed when someone asks' } }),
            $(if ((& $v $consent 'remindersEnabled') -ne $true) { [ordered]@{ name = 'Reminders'; detail = 'reviewers are not reminded before a request expires' } }),
            $(if ($days -gt $maxDays) { [ordered]@{ name = 'Expiry'; detail = "a request stays open $days days (limit $maxDays)" } })) | Where-Object { $_ }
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
    $appState = @{ n = 0; secretsKnown = $true; lifetimes = $false; credentialsKnown = $true }
    $withSecrets = [System.Collections.Generic.List[object]]::new(); $longLived = [System.Collections.Generic.List[object]]::new()
    $expired = [System.Collections.Generic.List[object]]::new(); $soon = [System.Collections.Generic.List[object]]::new()
    $haveApps = Read-PostureEvidenceJsonRow -Folder $Evidence -Name '10-app-registrations' -OnRow {
        param($app)
        $appState.n++
        if ([int](Get-PostureValue $app 'Secrets') -gt 0) { $withSecrets.Add($app) }
        # A registration that does not say how many secrets it has, or how many have expired (EarliestExpiry is
        # empty on one with none), has no answer.
        if (-not (Test-PostureRowValue @($app) 'Secrets')) { $appState.secretsKnown = $false }
        if ($app -is [System.Collections.IDictionary] -and $app.Contains('LongestCertDays')) { $appState.lifetimes = $true }
        if ([int](Get-PostureValue $app 'LongestCertDays') -gt $maxDays) { $longLived.Add($app) }
        $expiredCount = [int](Get-PostureValue $app 'ExpiredCredentials')
        if ($expiredCount -gt 0) { $expired.Add($app) }
        if ((Get-PostureValue $app 'EarliestExpiry') -and $expiredCount -eq 0 -and (ConvertTo-PostureUtcDateTime (Get-PostureValue $app 'EarliestExpiry')) -lt $warn) { $soon.Add($app) }
        if (-not (Test-PostureRowValue @($app) 'ExpiredCredentials') -or -not (Test-PostureRowPresent @($app) 'EarliestExpiry')) { $appState.credentialsKnown = $false }
    }
    if (-not $haveApps) { foreach ($id in 'ID-010', 'ID-043', 'ID-044') { & $missing $id '10-app-registrations' } }
    else {
        $facts.appsWithSecrets = $(if ($appState.secretsKnown) { $withSecrets.Count } else { $null })
        $affected.appsWithSecrets = @($withSecrets | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'DisplayName'); detail = "$([int](Get-PostureValue $_ 'Secrets')) client secret(s)" } })
        if ($appState.n -gt 0 -and -not $appState.lifetimes) { $notEvaluated['ID-044'] = '10-app-registrations.json was collected before certificate lifetimes were saved. Collect Entra again (Resume-PostureRun -Collector Entra).' }
        else {
            $facts.appsWithLongCertificates = $longLived.Count
            $affected.appsWithLongCertificates = @($longLived | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'DisplayName'); detail = "a certificate valid for $([int](Get-PostureValue $_ 'LongestCertDays')) days (limit $maxDays)" } })
        }
        $facts.appCredentialsExpired = $(if ($appState.credentialsKnown) { $expired.Count } else { $null })
        $facts.appCredentialsExpiringSoon = $(if ($appState.credentialsKnown) { $soon.Count } else { $null })
        $affected.appCredentialProblems = @(@($expired | ForEach-Object { [ordered]@{ name = (Get-PostureValue $_ 'DisplayName'); detail = "$((Get-PostureValue $_ 'ExpiredCredentials')) expired credential(s)" } }) +
            @($soon | ForEach-Object { [ordered]@{ name = (Get-PostureValue $_ 'DisplayName'); detail = "credential expires $((ConvertTo-PostureUtcDateTime (Get-PostureValue $_ 'EarliestExpiry')).ToString('yyyy-MM-dd'))" } }))
    }

    $perms = & $load '10-graph-app-permissions'
    $high = @('Directory.ReadWrite.All', 'RoleManagement.ReadWrite.Directory', 'Application.ReadWrite.All', 'AppRoleAssignment.ReadWrite.All', 'Directory.AccessAsUser.All',
        'Mail.ReadWrite', 'Mail.Send', 'Mail.Read', 'MailboxSettings.ReadWrite', 'Files.ReadWrite.All', 'Files.Read.All', 'Sites.FullControl.All', 'Sites.ReadWrite.All', 'Sites.Read.All',
        'User.ReadWrite.All', 'Group.ReadWrite.All', 'GroupMember.ReadWrite.All', 'Policy.ReadWrite.ConditionalAccess', 'Policy.ReadWrite.AuthenticationMethod',
        'UserAuthenticationMethod.ReadWrite.All', 'Exchange.ManageAsApp', 'full_access_as_app', 'DeviceManagementConfiguration.ReadWrite.All', 'PrivilegedAccess.ReadWrite.AzureAD')
    if ($null -eq $perms) { & $missing 'ID-011' '10-graph-app-permissions' }
    else {
        $hits = @($perms | Where-Object { (Get-PostureValue $_ 'Permission') -in $high })
        # A grant that does not say which permission it is could be any of them.
        $facts.highPrivilegeAppPermissions = $(if (Test-PostureRowValue @($perms | Where-Object { $_ }) 'Permission') { $hits.Count } else { $null })
        $affected.highPrivilegeAppPermissions = @($hits | ForEach-Object { [ordered]@{ name = "$((Get-PostureValue $_ 'PrincipalDisplayName')): $((Get-PostureValue $_ 'Permission'))"; detail = "application permission granted $((& $v $_ 'CreatedDateTime'))" } })
    }

    # ID-024: applications that hold Graph application permissions and have not signed in for unusedAppDays. The
    # permissions are from 10-graph-app-permissions; who each holder is, and when it was made, from the service
    # principals (looked up by id, never loaded whole); its last sign-in from 10-app-signin-activity, which has a
    # row for each application Entra has seen sign in. An application made inside the window is too new to judge.
    if ($null -eq $perms) { & $missing 'ID-024' '10-graph-app-permissions' }
    else {
        $holderIds = @($perms | Where-Object { $_ -and [string](& $v $_ 'PrincipalType') -ne 'User' } | ForEach-Object { [string](& $v $_ 'PrincipalId') } | Where-Object { $_ } | Sort-Object -Unique)
        $holders = Find-PostureEvidenceRow -Folder $Evidence -Name '10-service-principals' -Key 'Id' -Value $holderIds
        $appIds = @($(if ($null -ne $holders) { $holders.get_Values() | ForEach-Object { [string](& $v $_ 'AppId') } | Where-Object { $_ } }))
        $activity = Find-PostureEvidenceRow -Folder $Evidence -Name '10-app-signin-activity' -Key 'AppId' -Value $appIds
        if ($null -eq $holders) { & $missing 'ID-024' '10-service-principals' }
        elseif (-not (Test-PostureRowValue @($perms | Where-Object { $_ }) 'PrincipalId', 'PrincipalType', 'Permission')) { $notEvaluated['ID-024'] = 'A grant in 10-graph-app-permissions.json does not say who holds it, or what. Collect Entra again (Resume-PostureRun -Collector Entra).' }
        elseif ($null -eq $activity) { $notEvaluated['ID-024'] = '10-app-signin-activity.json was not collected (the Entra collector; needs AuditLog.Read.All, and Entra ID P1 for the sign-in record).' }
        else {
            $unusedCutoff = $AsOf.AddDays(-[int]$t.unusedAppDays)
            $unused = [System.Collections.Generic.List[object]]::new()
            # Each holder's permissions, indexed once rather than looked for in every grant for every holder.
            $permissionsOf = [System.Collections.Generic.Dictionary[string, System.Collections.Generic.List[string]]]::new([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($grant in @($perms | Where-Object { $_ })) {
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
                $unused.Add([ordered]@{ name = [string](& $v $sp 'DisplayName'); detail = "$($held.Count) Graph permission(s): $(@($held | Select-Object -First 3) -join ', ')$(if ($held.Count -gt 3) { ' and more' }); $(if ($last) { "last sign-in $($last.ToString('yyyy-MM-dd'))" } else { 'no sign-in on record' })" })
            }
            $facts.appsWithGraphPermissions = $holderIds.Count
            $facts.unusedAppsWithPermissions = $unused.Count
            $affected.unusedAppsWithPermissions = @($unused | Sort-Object { $_.name })
            $why = @($(if ($notFound) { "$notFound are not in this run's service principal list" }), $(if ($undated) { "$undated have rows that do not say when they were made or which app they are" })) | Where-Object { $_ }
            $left = $notFound + $undated
            if ($left -gt 0 -and $unused.Count -eq 0) { $notEvaluated['ID-024'] = $(if (-not $undated) { "$notFound of the $($holderIds.Count) applications that hold Graph permissions are not in this run's service principal list, so whether they still sign in is not known." } else { "Of the $($holderIds.Count) applications that hold Graph permissions, $(@($why) -join ' and '), so whether they still sign in is not known." }) }
            elseif ($left -gt 0) { $notes['ID-024'] = $(if (-not $undated) { "Judged on $($holderIds.Count - $notFound) of the $($holderIds.Count) applications that hold Graph permissions; the other $notFound are not in this run's service principal list." } else { "Judged on $($holderIds.Count - $left) of the $($holderIds.Count) applications that hold Graph permissions; of the others, $(@($why) -join ' and ')." }) }
        }
    }

    # Guests a row at a time: all counted, the first 500 inactive ones kept for the report. A run from before the
    # guests file reads the guests among all users, still a row at a time.
    $guestState = @{ n = 0; inactive = 0; unknown = 0 }; $inactiveGuests = [System.Collections.Generic.List[object]]::new()
    $guestCutoff = $AsOf.AddDays(-[int]$t.inactiveGuestDays)
    $onGuest = {
        param($g)
        $guestState.n++
        # There and empty is a guest who never signed in (Graph leaves lastSignInDateTime empty then; verify the
        # wording on the signInActivity page). Not there at all is a row that cannot say.
        if (-not (Test-PostureValuePresent $g 'LastInteractiveSignIn')) { $guestState.unknown++; return }
        $last = & $v $g 'LastInteractiveSignIn'
        $when = $(if ($last) { ConvertTo-PostureUtcDateTime $last })
        if ($when -and $when -ge $guestCutoff) { return }
        $guestState.inactive++
        if ($inactiveGuests.Count -lt 500) { $inactiveGuests.Add([ordered]@{ name = [string](& $v $g 'UserPrincipalName'); detail = $(if ($when) { "last sign-in $($when.ToString('yyyy-MM-dd'))" } else { 'never signed in' }) }) }
    }
    $haveGuests = Read-PostureEvidenceRow -Folder $Evidence -Name '06-users-guests' -OnRow $onGuest
    if (-not $haveGuests) { $haveGuests = Read-PostureEvidenceRow -Folder $Evidence -Name '06-users' -OnRow { param($u) if ([string](& $v $u 'UserType') -eq 'Guest') { & $onGuest $u } } }
    if ($null -eq $usersSummary) { & $missing 'ID-012' '06-users-summary' }
    elseif (-not $haveGuests) { & $missing 'ID-012' '06-users' }
    elseif (-not (& $v $usersSummary 'SignInActivityAvailable')) { $notEvaluated['ID-012'] = 'Sign-in activity was not available (AuditLog.Read.All), so guest inactivity cannot be measured.' }
    elseif ($guestState.unknown -gt 0 -and $guestState.inactive -eq 0) { $notEvaluated['ID-012'] = "No inactive guest among those whose rows carry a last sign-in, but $($guestState.unknown) guest row(s) do not. Collect Entra again (Resume-PostureRun -Collector Entra)." }
    else {
        $facts.inactiveGuests = $guestState.inactive
        $facts.guests = $guestState.n
        $affected.inactiveGuests = @($inactiveGuests); $affectedCounts.inactiveGuests = $guestState.inactive
        if ($guestState.unknown -gt 0) { $notes['ID-012'] = "Judged on the guests whose rows carry a last sign-in; $($guestState.unknown) do not." }
    }

    # ID-045 and ID-046: credentials on a service principal itself. Any application's secret or certificate belongs
    # on its registration, where owners and expiry are looked after; one added to the service principal lets its
    # holder sign in as the application from outside it. On a Microsoft application it is a known way to keep access.
    # The list is read a row at a time into a summary the other domains share (Get-PostureServicePrincipalSummary):
    # the service principals that hold credentials are its rows, and what holds for every row is its flags.
    $spSummary = Get-PostureServicePrincipalSummary -Evidence $Evidence
    if ($null -eq $spSummary) { foreach ($id in 'ID-045', 'ID-046') { & $missing $id '10-service-principals' } }
    else {
        if ($spSummary.count -gt 0 -and -not $spSummary.credentialsCounted) { foreach ($id in 'ID-045', 'ID-046') { $notEvaluated[$id] = '10-service-principals.json was collected before the credentials of a service principal were counted. Collect Entra again (Resume-PostureRun -Collector Entra).' } }
        elseif (-not $spSummary.credentialsKnown -or -not $spSummary.ownerKnown) { foreach ($id in 'ID-045', 'ID-046') { $notEvaluated[$id] = 'A service principal in 10-service-principals.json does not say how many credentials it holds, or whose application it is. Collect Entra again (Resume-PostureRun -Collector Entra).' } }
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
            $describe = { param($row) [ordered]@{ name = [string](Get-PostureValue $row 'DisplayName'); detail = "$([int](Get-PostureValue $row 'Secrets')) secret(s), $([int](Get-PostureValue $row 'Certs')) certificate(s) on the service principal" } }
            $isMicrosoft = { param($row) [string](Get-PostureValue $row 'AppOwnerOrganizationId') -eq $microsoftTenant }
            $again = '10-service-principals.json was collected before the token signing certificate of a SAML application was told apart from a credential added to it. Collect Entra again (Resume-PostureRun -Collector Entra).'
            foreach ($pair in @(@('ID-045', 'servicePrincipalsWithCredentials', $false), @('ID-046', 'microsoftAppsWithCredentials', $true))) {
                $found = @($judged | Where-Object { (& $isMicrosoft $_) -eq $pair[2] })
                $facts[$pair[1]] = $found.Count
                $affected[$pair[1]] = @($found | ForEach-Object { & $describe $_ })
                $unjudged = @($samlBefore | Where-Object { (& $isMicrosoft $_) -eq $pair[2] }).Count
                if ($anyOlder -and $found.Count -eq 0) { $notEvaluated[$pair[0]] = $again }
                elseif ($anyOlder) { $notes[$pair[0]] = "Judged on a collection from before the token signing certificate of a SAML application was told apart$(if ($unjudged -gt 0) { "; $unjudged SAML application(s) holding credentials were not judged" }). Collect Entra again (Resume-PostureRun -Collector Entra)." }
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
            ((& $v $Part 'accessType') -eq $Access) -and [bool](@(& $v $Part 'targets') | Where-Object { (& $v $_ 'target') -eq $Target })
        }
        $both = { param($a, $b) if ($a -eq $false -or $b -eq $false) { $false } elseif ($null -eq $a -or $null -eq $b) { $null } else { $true } }
        $restrictions = & $v $xtap 'tenantRestrictions'
        if ($null -eq $restrictions) { $notEvaluated['ID-042'] = 'The cross-tenant access defaults did not carry the tenant restrictions policy.' }
        else {
            $facts.tenantRestrictionsDefaultBlocks = & $both (& $covers (& $v $restrictions 'usersAndGroups') 'blocked' 'AllUsers') (& $covers (& $v $restrictions 'applications') 'blocked' 'AllApplications')
        }
        $facts.crossTenantInboundDefaultOpen = & $both (& $covers (& $v $xtap 'b2bCollaborationInbound.usersAndGroups') 'allowed' 'AllUsers') (& $covers (& $v $xtap 'b2bCollaborationInbound.applications') 'allowed' 'AllApplications')
        $facts.crossTenantInboundTrustMfa = [bool](& $v $xtap 'inboundTrust.isMfaAccepted')
        # Outbound: whether everyone may accept guest invitations to any other tenant, for any app.
        $facts.crossTenantOutboundDefaultOpen = & $both (& $covers (& $v $xtap 'b2bCollaborationOutbound.usersAndGroups') 'allowed' 'AllUsers') (& $covers (& $v $xtap 'b2bCollaborationOutbound.applications') 'allowed' 'AllApplications')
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
        if ($staleRisk.Count -lt 500) { $staleRisk.Add([ordered]@{ name = [string](& $v $r 'UserPrincipalName'); detail = "high risk since $($when.ToString('yyyy-MM-dd'))$(if ($state -eq 'confirmedCompromised') { ', confirmed compromised' })" }) }
    }
    if (-not $haveRisky) { $notEvaluated['ID-015'] = '11-risky-users.json was not collected (needs Entra ID P2 and IdentityRiskyUser.Read.All).' }
    elseif ($riskState.unknown -gt 0 -and $riskState.stale -eq 0) { $notEvaluated['ID-015'] = "No high-risk user left unaddressed among the rows that say so, but $($riskState.unknown) row(s) of 11-risky-users.json do not say how risky, in what state, or since when." }
    else {
        $facts.highRiskUsersUnaddressed = $riskState.stale
        $affected.highRiskUsersUnaddressed = @($staleRisk); $affectedCounts.highRiskUsersUnaddressed = $riskState.stale
        if ($riskState.unknown -gt 0) { $notes['ID-015'] = "Judged on the risky users whose rows say how risky, in what state and since when; $($riskState.unknown) do not." }
    }

    # ID-016 from the sign-in log (SignIns collector): who still signs in over a legacy protocol.
    $signIns = & $load '06-signins-summary'
    if ($null -eq $signIns) { $notEvaluated['ID-016'] = 'The sign-in log was not read (the SignIns collector needs AuditLog.Read.All with Reports Reader or Global Reader, and Entra ID P1).' }
    else {
        $facts.legacySignIns = Get-PostureNumber $signIns 'LegacySignIns'
        $facts.legacySignInUsers = Get-PostureNumber $signIns 'LegacyUsers'
        $facts.signInDays = Get-PostureNumber $signIns 'Days'
        $affected.legacySignInUsers = @(@(& $load '06-signins-legacy-users') | Where-Object { $_ } | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'UserPrincipalName'); detail = "$((Get-PostureValue $_ 'SignIns')) sign-in(s) over $(([string](Get-PostureValue $_ 'ClientApps')) -replace ';', ', '), last $((Get-PostureValue $_ 'LastSignIn'))" } })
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

    # ID-047 to ID-056: AI agents, in a file of their own (Get-PostureAgentFinding). For an agent the list of
    # permissions that matter is longer: the ones that lead to a role, directly or by a step, count too.
    $agentPermissions = @($high) + @('AdministrativeUnit.ReadWrite.All', 'DeviceManagementRBAC.ReadWrite.All', 'PrivilegedAccess.ReadWrite.AzureADGroup', 'PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup',
        'PrivilegedEligibilitySchedule.ReadWrite.AzureADGroup', 'RoleAssignmentSchedule.ReadWrite.Directory', 'RoleEligibilitySchedule.ReadWrite.Directory', 'RoleManagementPolicy.ReadWrite.AzureADGroup', 'RoleManagementPolicy.ReadWrite.Directory')
    $agentFinding = Get-PostureAgentFinding -Evidence $Evidence -Thresholds $t -PrivilegedRole $privilegedRoles -HighPrivilegePermission $agentPermissions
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
    # run or be written by hand, only when the subscriptions were not read whole. Neither: not known.
    $defaults = & $load '02-security-defaults'
    $facts.securityDefaultsEnabled = $null
    if ($null -eq $defaults) { & $missing 'ID-060' '02-security-defaults' }
    elseif (-not (Test-PostureRowValue @($defaults) 'isEnabled')) { $notEvaluated['ID-060'] = '02-security-defaults.json does not say whether security defaults are on. Collect Entra again (Resume-PostureRun -Collector Entra).' }
    else {
        $facts.securityDefaultsEnabled = (& $v $defaults 'isEnabled') -eq $true
        $skuRows = @(& $load '01-subscribed-skus' | Where-Object { $_ })
        $lic = @($OrgProfile['licenses'] | Where-Object { $_ } | ForEach-Object { [string]$_ })
        $p1 = $null
        $p1Reason = $null
        if ($skuRows.Count -gt 0 -and @(Get-PosturePartialEvidence -Folder $Evidence | Where-Object { [string]$_.name -eq '01-subscribed-skus' }).Count -eq 0) { $p1 = 'entraP1' -in @(Get-PostureOwnedFeature -Sku $skuRows) }
        elseif ($lic.Count -gt 0) {
            # A profile token brings P1 when every licence it stands for does (licensing/features.json and
            # bundles.json: P1, P2, BusinessPremium, EntraSuite). E3 and E5 also name the Office 365 suites, which
            # have no P1, so either alone says nothing about P1. The profile's licensesSource does not settle it: a
            # profile made from evidence keeps licences given by hand under that label, and is edited by hand.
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
            if (@($lic | Where-Object { $_ -in $p1Tokens }).Count -gt 0) { $p1 = $true }
            elseif ($unsure.Count -gt 0) {
                $p1Reason = "Whether the tenant has Entra ID P1 is not known: the profile lists $($unsure -join ' and '), which stands for both the Microsoft 365 suite, which includes Entra ID P1, and the Office 365 suite, which does not, and 01-subscribed-skus.json was not collected, was read in part or lists no subscription. Without P1 security defaults are needed; with it Conditional Access takes their place. Collect Entra again (Resume-PostureRun -Collector Entra), or list P1 in the profile if the tenant has it."
            }
            else { $p1 = $false }
        }
        if ($p1 -eq $true) { $notApplicable['ID-060'] = 'The tenant holds Entra ID P1, where Conditional Access takes the place of security defaults and the Conditional Access checks judge it; Maester asks this only of a tenant without it (MT.1021).' }
        elseif ($null -eq $p1) { $notEvaluated['ID-060'] = $(if ($p1Reason) { $p1Reason } else { 'Whether the tenant has Entra ID P1 is not known: 01-subscribed-skus.json was not collected, was read in part or lists no subscription, and the profile lists no licences. Without P1 security defaults are needed; with it Conditional Access takes their place. Collect Entra again (Resume-PostureRun -Collector Entra).' }) }
    }

    $problems = Get-PostureThresholdProblem -Thresholds $t -Choice @{ 'ID-003' = @{ name = 'syncedAdminScope'; values = 'standing', 'all' }; 'ID-057' = @{ name = 'narrowerRoleList'; values = 'privileged', 'cisa' }; 'ID-058' = @{ name = 'pimRoleList'; values = 'privileged', 'cisa' }; 'ID-008' = @{ name = 'userConsentAllowed'; values = 'lowImpact', 'none' }; 'ID-020' = @{ name = 'guestInviters'; values = 'members', 'guestInviters' } }
    foreach ($id in @($problems.get_Keys())) { $notEvaluated[$id] = $problems[$id] }
    return @{ available = $true; facts = $facts; affected = $affected; affectedCounts = $affectedCounts; notEvaluated = $notEvaluated; notApplicable = $notApplicable; notes = $notes; reasons = $reasons; evidence = @('04-role-assignments-active.json', '06-users.json', '06-signins-summary.json', '02-authorization-policy.json', '10-app-registrations.json', '10-graph-app-permissions.json', '10-agent-identities.json', '10-agent-blueprints.json', '10-agent-blueprint-principals.json', '10-agent-users.json') }
}
