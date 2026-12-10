# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
# The two roles ID-002 does not count when they are held for good, by template id, which a built-in role definition has
# as its own id (Microsoft's built-in roles page, read 2026-11-30). No other check leaves them out.
$script:PostureStandingReaderRole = [ordered]@{ 'f2ef992c-3afb-46b9-b7cf-a126ee74c451' = 'Global Reader'; '5d6b6bb7-de71-4623-b4af-96380a352509' = 'Security Reader' }

function Get-PostureRoleHolder {
    <#
    .SYNOPSIS
        Everyone who holds a directory role in an evidence folder: the people, how each holds each role, and which
        groups' people are unknown.
    .DESCRIPTION
        A role is held directly, as eligible, or through a group that holds it: as a member, or as someone PIM for
        Groups lets become one. The role assignments name the group, never its people, so a tenant that assigns its
        roles to groups had "one administrator" per group and its real administrators went uncounted.

        Reads 04-role-holders, which the Entra collector writes from the assignments and the groups' members (since
        2026-11-21). For a run made before it, falls back to the people the assignments name themselves; source is
        then 'assignments' and every group that holds a role is listed in unread. Every admin set in the module
        (registration, users, sign-in tallies, the checks, the admins table) comes from here, so they agree.

        Held is one of Direct, Eligible, Group, EligibleGroup. EligibleGroup covers both ways a group makes a role
        something a person can take up: the group is eligible for the role, or the person is eligible to join it.
    .OUTPUTS
        Hashtable: available (false when no role file is in the folder), source ('holders' or 'assignments'),
        people (ordered, by user principal name in lower case: upn, id, name, synced, enabled, roles = list of role,
        roleId (the role definition's id, empty when the row does not say), held, assignmentType, groupId, groupName,
        membership), upns (a case-insensitive set of the names), incomplete
        (how many rows of 04-role-holders lack the holder, the role or how it is held, or say how in a word other
        than the four above; Get-PostureRoleHolderGap names them), incompleteRoles (roleId, role, held, heldUnknown
        (it says how in another word) and assignmentType of each of those rows, empty where it does not say), unread (one entry per group whose people are not all known: name, missing = 'members' or 'eligible',
        roles = list of role, roleId and assignmentType), servicePrincipals and groups (the assignment rows of those
        principal types).
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [string] $Folder
    )

    $ErrorActionPreference = 'Stop'
    $v = { param($o, [string] $p) Get-PostureValue $o $p }
    $rows = { param($o) @($o | Where-Object { $_ }) }
    # Whether an account is synced from on-premises AD. Graph's user resource (read 2026-11-29): onPremisesSyncEnabled
    # is "true if this user object is currently being synced from an on-premises Active Directory (AD); otherwise the
    # user isn't being synced", and the group and organization pages say null is "never synced (default)". So there
    # and null is false. Not there at all is unknown.
    $synced = { param($Row, [string] $Name) if (Test-PostureValuePresent $Row $Name) { (& $v $Row $Name) -eq $true } else { $null } }
    # The same read on a role row, where not there is not the end of it: the person's row in 06-users-admins answers
    # instead ($fromUsers, below), and only when that row does not say either is the person unknown. Marked
    # -AbsentIsAnswer for tests/PropertyContract.Tests.ps1, which names this read.
    $roleSynced = { param($Row, [string] $Name) if (Test-PostureValuePresent $Row $Name -AbsentIsAnswer) { (& $v $Row $Name) -eq $true } else { $null } }
    # The same page says the property "requires $select to retrieve", and the role assignments expand their principal
    # without one, so a person's role rows may not carry it (a cloud-only tenant's had none, 2026-11-29). The users
    # read asks for it by name and writes each role holder's row to 06-users-admins, whose OnPremisesSyncEnabled is
    # what Graph returned there (a null Graph sent is written as false, which the page above says it means; a value
    # that is neither true nor false is written as null). That row answers for a person the role rows leave unknown.
    # A run from before 06-users-admins keeps them unknown: the full user list is not read for this.
    $fromUsers = {
        $unknown = @($out.people.get_Values() | Where-Object { $null -eq $_.synced })
        if ($unknown.Count -eq 0) { return }
        $users = Read-PostureEvidenceFile -Folder $Folder -Name '06-users-admins'
        if ($null -eq $users) { return }
        $byUpn = @{}
        foreach ($u in @($users | Where-Object { $_ })) { $upn = [string](& $v $u 'UserPrincipalName'); if ($upn) { $byUpn[$upn.ToLowerInvariant()] = $u } }
        foreach ($person in $unknown) {
            $key = ([string]$person.upn).ToLowerInvariant()
            if ($byUpn.ContainsKey($key)) { $person.synced = & $synced $byUpn[$key] 'OnPremisesSyncEnabled' }
        }
    }
    $out = @{
        available = $false; source = $null
        people = [ordered]@{}; upns = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        unread = @(); servicePrincipals = @(); groups = @()
        # Rows of 04-role-holders that do not say who holds which role, or how: who they are is unknown.
        incomplete = 0; incompleteRoles = [System.Collections.Generic.List[object]]::new()
    }
    $add = {
        param([string] $Upn, [string] $Id, [string] $Name, $Synced, $Enabled, [hashtable] $Role)
        if (-not $Upn) { return }
        $key = $Upn.ToLowerInvariant()
        if (-not $out.people.Contains($key)) { $out.people[$key] = @{ upn = $Upn; id = $Id; name = $Name; synced = $Synced; enabled = $Enabled; roles = [System.Collections.Generic.List[object]]::new() }; $null = $out.upns.Add($Upn) }
        $person = $out.people[$key]
        if ($null -eq $person.synced -and $null -ne $Synced) { $person.synced = $Synced }
        if ($null -eq $person.enabled -and $null -ne $Enabled) { $person.enabled = $Enabled }
        $person.roles.Add($Role)
    }

    $active = Read-PostureEvidenceFile -Folder $Folder -Name '04-role-assignments-active'
    $eligible = Read-PostureEvidenceFile -Folder $Folder -Name '04-role-assignments-pim-eligible'
    $holders = Read-PostureEvidenceFile -Folder $Folder -Name '04-role-holders'
    if ($null -eq $active -and $null -eq $eligible -and $null -eq $holders) { return $out }
    $out.available = $true
    $assignments = @(& $rows $active) + @(& $rows $eligible)
    $out.servicePrincipals = @($assignments | Where-Object { [string](& $v $_ 'PrincipalType') -eq 'servicePrincipal' })
    $out.groups = @($assignments | Where-Object { [string](& $v $_ 'PrincipalType') -eq 'group' })
    # What each group holds, by the group's name: the roles a group's unread people would hold.
    $held = @{}
    foreach ($g in $out.groups) {
        $name = [string](& $v $g 'PrincipalName')
        if (-not $held.ContainsKey($name)) { $held[$name] = [System.Collections.Generic.List[object]]::new() }
        $held[$name].Add(@{ role = [string](& $v $g 'Role'); roleId = [string](& $v $g 'RoleDefinitionId'); assignmentType = [string](& $v $g 'AssignmentType') })
    }
    $unread = { param([string] $Name, [string] $Missing) @{ name = $Name; missing = $Missing; roles = @($(if ($held.ContainsKey($Name)) { $held[$Name] })) } }

    if ($null -ne $holders) {
        $out.source = 'holders'
        foreach ($h in @(& $rows $holders)) {
            # Held is one of the four words the collector writes (above). A row with any other says how the role is
            # held in a way this version does not know, so who holds it how is not known: it is incomplete too.
            $heldKnown = [string](& $v $h 'Held') -in 'Direct', 'Eligible', 'Group', 'EligibleGroup'
            if (-not (Test-PostureRowValue $h 'UserPrincipalName', 'Role', 'Held', 'AssignmentType') -or -not $heldKnown) { $out.incomplete++; $out.incompleteRoles.Add(@{ roleId = [string](& $v $h 'RoleDefinitionId'); role = [string](& $v $h 'Role'); held = [string](& $v $h 'Held'); heldUnknown = (Test-PostureRowValue $h 'Held') -and -not $heldKnown; assignmentType = [string](& $v $h 'AssignmentType') }); continue }
            & $add ([string](& $v $h 'UserPrincipalName')) ([string](& $v $h 'UserId')) ([string](& $v $h 'DisplayName')) (& $roleSynced $h 'Synced') (& $v $h 'AccountEnabled') @{
                role = [string](& $v $h 'Role'); roleId = [string](& $v $h 'RoleDefinitionId'); held = [string](& $v $h 'Held'); assignmentType = [string](& $v $h 'AssignmentType')
                groupId = [string](& $v $h 'GroupId'); groupName = [string](& $v $h 'GroupName'); membership = [string](& $v $h 'Membership')
            }
        }
        $summary = Read-PostureEvidenceFile -Folder $Folder -Name '04-role-holders-summary'
        # A summary that does not carry a list, or is not there, does not say which groups were read, so none is taken as read.
        $notRead = { param([string] $List) if ($held.get_Count() -gt 0 -and -not (Test-PostureValuePresent $summary $List)) { @($held.get_Keys() | Sort-Object) } else { @(& $v $summary $List | Where-Object { $_ }) } }
        $out.unread = @(
            @(& $notRead 'GroupsNotRead' | ForEach-Object { & $unread ([string]$_) 'members' }) +
            @(& $notRead 'EligibleMembersNotRead' | ForEach-Object { & $unread ([string]$_) 'eligible' })
        )
        & $fromUsers
        return $out
    }

    # A run from before 04-role-holders: the people the assignments name, and every group left unopened.
    $out.source = 'assignments'
    foreach ($a in $assignments) {
        # A row with a sign-in name is a person, whether or not it says so (older rows carry no PrincipalType).
        if ([string](& $v $a 'PrincipalType') -notin 'user', '' -or -not (& $v $a 'PrincipalUpn')) { continue }
        $type = [string](& $v $a 'AssignmentType')
        & $add ([string](& $v $a 'PrincipalUpn')) ([string](& $v $a 'PrincipalId')) ([string](& $v $a 'PrincipalName')) (& $roleSynced $a 'PrincipalSynced') $null @{
            role = [string](& $v $a 'Role'); roleId = [string](& $v $a 'RoleDefinitionId'); held = $(if ($type -eq 'Eligible') { 'Eligible' } else { 'Direct' }); assignmentType = $type; groupId = ''; groupName = ''; membership = ''
        }
    }
    $out.unread = @($held.get_Keys() | Sort-Object | ForEach-Object { & $unread ([string]$_) 'members' })
    & $fromUsers
    return $out
}

function Get-PostureRoleHolderGap {
    <#
    .SYNOPSIS
        One sentence saying which role holders are unknown for a question, or nothing when everyone it asks about
        was read.
    .DESCRIPTION
        A check that counts administrators can only speak for the people in the list. When a group that holds a role
        was not opened, the check says so: a gap it saw is still a finding, judged on those read; with no gap among
        them it has no answer. -Role narrows the question to groups holding one of those roles. -Standing asks only
        about people who hold a role today: groups assigned the role (not eligible for it) whose members are unread;
        who could join a group later does not change who holds the role now. -ExceptRoleId leaves out the roles with
        those definition ids (ID-002 and the two reader roles): a group that holds only such a role, and an incomplete
        row that names one, are no gap.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [hashtable] $Holder,
        [string[]] $Role = @(),
        [string[]] $ExceptRoleId = @(),
        [switch] $Standing
    )

    $ErrorActionPreference = 'Stop'
    $relevant = @(foreach ($u in @($Holder.unread)) {
            if ($Standing -and $u.missing -ne 'members') { continue }
            $roles = @($u.roles | Where-Object { (-not $Standing -or $_.assignmentType -ne 'Eligible') -and ($Role.Count -eq 0 -or $_.role -in $Role) -and (-not $_.roleId -or $_.roleId -notin $ExceptRoleId) })
            # A group the summary names with no assignment row beside it still counts when no role is asked for.
            if ($roles.Count -gt 0 -or ($Role.Count -eq 0 -and -not $Standing -and @($u.roles).Count -eq 0)) { $u }
        })
    $incomplete = $(if ($Holder.Contains('incomplete')) { [int]$Holder['incomplete'] } else { 0 })
    if ($ExceptRoleId.Count -gt 0 -and $Holder.Contains('incompleteRoles')) { $incomplete -= @($Holder['incompleteRoles'] | Where-Object { $_.roleId -and $_.roleId -in $ExceptRoleId }).Count }
    if ($relevant.Count -eq 0 -and $incomplete -eq 0) { return $null }
    $what = $(if ($Role.Count -eq 1) { $Role[0] } else { 'a role' })
    $names = { param($list) $n = @($list | ForEach-Object { [string]$_.name }); "$(@($n | Select-Object -First 5) -join ', ')$(if ($n.Count -gt 5) { " and $($n.Count - 5) more" })" }
    $members = @($relevant | Where-Object { $_.missing -eq 'members' }); $eligible = @($relevant | Where-Object { $_.missing -eq 'eligible' })
    # Rows that say how the role is held in a word this version does not know: the words and the roles.
    $heldSaid = {
        $odd = @($(if ($Holder.Contains('incompleteRoles')) { $Holder['incompleteRoles'] }) | Where-Object { $_ -and $_.heldUnknown -and (-not $_.roleId -or $_.roleId -notin $ExceptRoleId) })
        if ($odd.Count -eq 0) { return '' }
        "; $($odd.Count) of them say how in a word TenantKeep does not know ($(@($odd | ForEach-Object { "'$($_.held)' for $($_.role)" } | Select-Object -Unique -First 5) -join ', '))"
    }
    $parts = @(
        $(if ($members.Count -gt 0 -and $Holder.source -eq 'assignments') { "$(Format-PostureCount $members.Count "group holds $what and this evidence is from before its members were read" "groups hold $what and this evidence is from before their members were read") ($(& $names $members))" })
        $(if ($members.Count -gt 0 -and $Holder.source -ne 'assignments') { "the members of $(Format-PostureCount $members.Count 'group that holds' 'groups that hold') $what were not read ($(& $names $members))" })
        $(if ($eligible.Count -gt 0) { "who can join $(Format-PostureCount $eligible.Count 'group that holds' 'groups that hold') $what through PIM for Groups was not read ($(& $names $eligible))" })
        $(if ($incomplete -gt 0) { "$(Format-PostureCount $incomplete 'row of 04-role-holders.json does' 'rows of 04-role-holders.json do') not say who holds which role, or how$(& $heldSaid)" })
    ) | Where-Object { $_ }
    return (@($parts) -join '; ')
}

# The catalog's own list of privileged roles, beside the ones Entra marks (Get-PosturePrivilegedRole).
$script:PosturePrivilegedRoleList = @('Global Administrator', 'Application Administrator', 'Authentication Administrator', 'Billing Administrator', 'Cloud Application Administrator',
    'Conditional Access Administrator', 'Exchange Administrator', 'Helpdesk Administrator', 'Password Administrator', 'Privileged Authentication Administrator',
    'Privileged Role Administrator', 'Security Administrator', 'SharePoint Administrator', 'User Administrator', 'Intune Administrator', 'Hybrid Identity Administrator')

function Get-PosturePrivilegedRole {
    <#
    .SYNOPSIS
        Which directory roles count as privileged in an evidence folder: the roles Entra marks privileged, with the
        catalog's own list beside them.
    .DESCRIPTION
        Entra marks a role privileged when it carries at least one sensitive permission, built in or custom
        (unifiedRoleDefinition isPrivileged; Microsoft's page, read 2026-11-29, says null "indicates that the
        privileged classification is unavailable, not that the role is nonprivileged"). The Entra collector reads it
        into 04-role-privilege since 0.4.1, from beta: v1.0 refused isPrivileged in a $select on a live run on
        2026-10-13. Microsoft's v1.0 page now lists the property, so whether v1.0 still refuses it is not known
        (verify).

        names is what the checks count as privileged: every role Entra marks, and every role on -List, the catalog's
        sixteen, so that a role the checks held to account before (Exchange, SharePoint and Billing Administrator,
        which Entra does not mark) is not dropped. Without the file, names is -List alone and note says so. A role
        neither on -List nor in the file with a value is unknown: Test-PosturePrivilegedRole answers it with $null,
        never with "not privileged".
    .OUTPUTS
        Hashtable: source ('definitions' or 'list'), marked (the names Entra marks privileged), unmarked (the names it
        says are not), names (marked and -List), list (-List), note (a sentence when the file was not collected, else
        $null). The sets are case-insensitive.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [string] $Folder,
        [Parameter()] [AllowEmptyCollection()] [string[]] $List = @()
    )

    $ErrorActionPreference = 'Stop'
    $out = @{ source = 'list'; note = $null }
    foreach ($k in 'marked', 'unmarked', 'names', 'list') { $out[$k] = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase) }
    foreach ($n in @($List | Where-Object { $_ })) { $null = $out.list.Add($n); $null = $out.names.Add($n) }
    $defs = Read-PostureEvidenceFile -Folder $Folder -Name '04-role-privilege'
    if ($null -eq $defs) {
        $out.note = "04-role-privilege.json was not collected, so the roles Entra marks privileged were not read: only the $($out.list.Count) roles TenantKeep lists were judged. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))."
        return $out
    }
    $out.source = 'definitions'
    foreach ($d in @($defs | Where-Object { $_ })) {
        $name = [string](Get-PostureValue $d 'DisplayName')
        $flag = Get-PostureValue $d 'IsPrivileged'
        # Not there, or there with no value, is a role whose classification is unknown: it joins neither set.
        if (-not $name -or $null -eq $flag) { continue }
        if ($flag -eq $true) { $null = $out.marked.Add($name); $null = $out.names.Add($name) }
        elseif ($flag -eq $false) { $null = $out.unmarked.Add($name) }
    }
    return $out
}

function Test-PosturePrivilegedRole {
    <#
    .SYNOPSIS
        Whether a role counts as privileged (Get-PosturePrivilegedRole): $true, $false, or $null when the evidence
        does not say.
    .DESCRIPTION
        A role on the catalog's list, or one Entra marks, is privileged. Without 04-role-privilege a role off the list
        is not, as before the file existed (Get-PosturePrivilegedRole's note says so). With it, a role Entra says is
        not privileged is not, and a role the file does not classify is unknown.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory)] [hashtable] $Privilege,
        [Parameter()] [AllowEmptyString()] [string] $Role
    )

    if (-not $Role) { return $null }
    if ($Privilege.names.Contains($Role)) { return $true }
    if ($Privilege.source -ne 'definitions' -or $Privilege.unmarked.Contains($Role)) { return $false }
    return $null
}
