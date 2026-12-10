# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
# The numbers behind the charts on report-only policies, privileged access, the sign-ins to look at first, and Secure
# Score over time. Each function returns a chart (or nothing) and, when there is nothing to draw, why: the file that was
# not collected. Counts only, and no takeaway names an object, so ConvertTo-PostureRedactedReport has only the rows to hide.

function Get-PostureChartList {
    <#
    .SYNOPSIS
        A list an evidence object carries: known, and its items. One that is not there, or is null, is not known; one
        that is there and empty is.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([AllowNull()] [object] $Object, [Parameter(Mandatory)] [string] $Name)
    if (-not ($Object -is [System.Collections.IDictionary] -and $Object.Contains($Name)) -or $null -eq $Object[$Name]) { return @{ known = $false; items = @() } }
    return @{ known = $true; items = @($Object[$Name] | Where-Object { $_ }) }
}

function Get-PostureNotCollected {
    <#
    .SYNOPSIS
        Why a chart was not drawn: which of the files it is drawn from are not in the folder. Empty when they all are.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $Evidence, [Parameter(Mandatory)] [string[]] $File, [Parameter(Mandatory)] [string] $Collector)
    $gone = @($File | Where-Object { $null -eq (Read-PostureEvidenceFile -Folder $Evidence -Name $_) } | ForEach-Object { "$_.json" })
    if ($gone.Count -eq 0) { return '' }
    $list = $(if ($gone.Count -eq 1) { $gone[0] } else { "$(@($gone | Select-Object -SkipLast 1) -join ', ') and $($gone[-1])" })
    return "$list $(if ($gone.Count -eq 1) { 'was' } else { 'were' }) not collected ($Collector)."
}

function Get-PostureReportOnlyChart {
    <#
    .SYNOPSIS
        What turning each report-only Conditional Access policy on would have done to the sign-ins read: blocked,
        interrupted or let through, and how many people that is. The most people first, twelve at most.
    .DESCRIPTION
        From the ReportOnlyPolicies tally of 06-signins-summary. A report-only policy in policies.json that is not in
        the tally had no sign-in it applied to, which is not "no effect". A policy in the tally that policies.json no
        longer has as report-only says so. A number the tally does not carry is $null.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] [string] $Evidence)

    $ErrorActionPreference = 'Stop'
    $signins = Read-PostureEvidenceFile -Folder $Evidence -Name '06-signins-summary'
    if ($null -eq $signins) { return @{ chart = $null; missing = '06-signins-summary.json was not collected (the Entra collector; it needs Entra ID P1 or P2).' } }
    $list = Get-PostureChartList $signins 'ReportOnlyPolicies'
    if (-not $list.known) { return @{ chart = $null; missing = '06-signins-summary.json does not say what report-only policies would have done. Collect the sign-ins again.' } }
    $policyFile = Read-PostureEvidenceFile -Folder $Evidence -Name 'policies'
    $policies = $(if ($null -ne $policyFile) { @($(if ($policyFile -is [System.Collections.IDictionary] -and $policyFile.Contains('value')) { $policyFile['value'] } else { $policyFile }) | Where-Object { $_ }) })
    $state = @{}; foreach ($p in @($policies)) { if ($p) { $state[[string](Get-PostureValue $p 'id')] = [string](Get-PostureValue $p 'state') } }
    $days = Get-PostureNumber $signins 'Days'
    $window = $(if ($null -ne $days) { "over the last $days days" } else { 'in the sign-ins read' })
    $part = { param([string] $Label, $Value, [string] $Tone) [ordered]@{ label = $Label; value = $Value; tone = $(if ($null -eq $Value) { 'unk' } else { $Tone }) } }
    $seen = [System.Collections.Generic.HashSet[string]]::new()
    $rows = @(foreach ($r in @($list.items)) {
            $id = [string](Get-PostureValue $r 'Id'); if ($id) { $null = $seen.Add($id) }
            $users = Get-PostureNumber $r 'UsersAffected'; $more = Get-PostureFlag $r 'UsersAffectedOrMore'
            [ordered]@{
                name    = [string]$(if ($r -is [string]) { $r } else { Get-PostureValue $r 'Name' })
                state   = $(if ($null -ne $policies -and $id -and [string]$state[$id] -ne 'enabledForReportingButNotEnforced') { 'gone' } else { 'seen' })
                segment = @((& $part 'Would block' (Get-PostureNumber $r 'WouldBlock') 'err'), (& $part 'Would interrupt' (Get-PostureNumber $r 'WouldInterrupt') 'warn'), (& $part 'Would let through' (Get-PostureNumber $r 'WouldPass') 'ok'))
                users   = $users
                # Without the flag the count may have stopped at its ceiling, so it is a floor.
                people  = $(if ($null -eq $users) { 'people not read' } else { $n = '{0:N0}' -f $users; $who = $(if ($users -eq 1) { 'person' } else { 'people' }); if ($more -eq $true) { "$n $who or more" } elseif ($null -eq $more) { "at least $n $who" } else { "$n $who" } })
            }
        })
    $rows = @($rows | Sort-Object { if ($null -eq $_.users) { 1 } else { 0 } }, { if ($null -eq $_.users) { 0 } else { - $_.users } }, { $_.name })
    $quiet = @(foreach ($p in @($policies | Where-Object { $_ -and [string](Get-PostureValue $_ 'state') -eq 'enabledForReportingButNotEnforced' -and -not $seen.Contains([string](Get-PostureValue $_ 'id')) } | Sort-Object { [string](Get-PostureValue $_ 'displayName') })) {
            [ordered]@{ name = [string](Get-PostureValue $p 'displayName'); state = 'notSeen'; segment = @(); users = $null; people = '' }
        })
    $scope = [string](Get-PostureValue $signins 'Scope')
    $counted = $(if ($scope -match '^Interactive user sign-ins') { 'Only interactive sign-ins are counted.' } elseif ($scope) { $scope } else { 'The summary does not say which kinds of sign-in it counts.' })
    $first = $(
        if ($rows.Count) { "What each report-only policy would have done to the sign-ins $window; the one that affects the most people first." }
        elseif ($quiet.Count) { "No report-only policy applied to a sign-in $window, which does not say it would have no effect." }
        elseif ($null -eq $policies) { "No report-only policy applied to a sign-in $window; the policies were not read, so whether there is one is not known." }
        else { "The tenant has no report-only policy, and none applied to a sign-in $window." }
    )
    $all = @($rows) + @($quiet)
    return @{ missing = $null; chart = [ordered]@{ days = $days; rows = @($all | Select-Object -First 12); more = [Math]::Max(0, $all.Count - 12); takeaway = "$first $counted" } }
}

function Get-PosturePrivilegedAccessChart {
    <#
    .SYNOPSIS
        Who holds real power: a row per privileged role held, by whose word it is privileged, how many people hold it
        for good and how many only when they need it, how many applications hold it directly, and what activating it
        asks for. Above the rows, Global Administrators against the holders of another privileged role.
    .DESCRIPTION
        People, not assignment rows (Get-PostureRoleHolder), each once per role; someone who holds a role for good is
        not counted again among those who can take it up. A role Entra does not classify is a row of its own kind,
        never "not privileged". A role with a group nobody opened, or a row that does not say who or how, is a floor,
        and a floor of none is not read. Eligible holders nobody read are not read, never 0. The share of Global
        Administrators is ID-061's own (the facts), and left out where that check has no answer.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [string] $Evidence,
        [System.Collections.IDictionary] $IdentityFact,
        [System.Collections.IDictionary] $Threshold = @{},
        [string[]] $PartName = @()
    )

    $ErrorActionPreference = 'Stop'
    $load = { param([string] $Name) Read-PostureEvidenceFile -Folder $Evidence -Name $Name }
    $holders = Get-PostureRoleHolder -Folder $Evidence
    if (-not $holders.available) { return @{ chart = $null; missing = (Get-PostureNotCollected -Evidence $Evidence -File '04-role-assignments-active', '04-role-assignments-pim-eligible', '04-role-holders' -Collector 'the Entra collector') } }
    $active = & $load '04-role-assignments-active'; $eligible = & $load '04-role-assignments-pim-eligible'
    $privilege = Get-PosturePrivilegedRole -Folder $Evidence -List $script:PosturePrivilegedRoleList
    $source = [string](Get-PostureValue (& $load '04-role-assignments-summary') 'source')
    $noEligible = $null -eq $eligible -or $source -eq 'roleAssignments' -or ($source -ne 'pim' -and @($eligible | Where-Object { $_ }).Count -eq 0)
    $noStanding = $null -eq $active -and $holders.source -eq 'assignments'
    $definitions = & $load '04-role-privilege'
    $builtIn = @{}; foreach ($d in @($definitions | Where-Object { $_ })) { $builtIn[[string](Get-PostureValue $d 'DisplayName')] = (Get-PostureFlag $d 'IsBuiltIn') -eq $true }

    $role = @{}
    $entry = { param([string] $Name) if (-not $role.ContainsKey($Name)) { $role[$Name] = @{ ids = [System.Collections.Generic.HashSet[string]]::new(); standing = [System.Collections.Generic.HashSet[string]]::new(); needed = [System.Collections.Generic.HashSet[string]]::new(); apps = [System.Collections.Generic.HashSet[string]]::new(); floorStanding = $false; floorNeeded = $false } }; $role[$Name] }
    # Parts written before a step failed, and rows that do not say who, which role or how, could be anyone's.
    $allStanding = $allNeeded = @('04-role-holders', '04-role-assignments-active', '04-role-assignments-pim-eligible' | Where-Object { $_ -in $PartName }).Count -gt 0
    foreach ($person in $holders.people.get_Values()) {
        foreach ($r in @($person.roles)) {
            if (-not [string]$r.role) { $allStanding = $allNeeded = $true; continue }
            $e = & $entry ([string]$r.role)
            if ($r.roleId) { $null = $e.ids.Add([string]$r.roleId) }
            $key = ([string]$person.upn).ToLowerInvariant()
            if ($r.held -in 'Direct', 'Group' -and [string]$r.assignmentType -eq '') { $e.floorStanding = $e.floorNeeded = $true }
            elseif ($r.held -in 'Direct', 'Group' -and [string]$r.assignmentType -ne 'Activated') { $null = $e.standing.Add($key) }
            else { $null = $e.needed.Add($key) }
        }
    }
    foreach ($x in @($holders.incompleteRoles)) {
        $mine = @($role.get_Keys() | Where-Object { $x.roleId -and $role[$_].ids.Contains([string]$x.roleId) })
        if ($mine.Count) { foreach ($n in $mine) { $role[$n].floorStanding = $role[$n].floorNeeded = $true } } else { $allStanding = $allNeeded = $true }
    }
    $rowsOf = @(@($active | Where-Object { $_ } | ForEach-Object { @{ row = $_; eligible = $false } }) + @($eligible | Where-Object { $_ } | ForEach-Object { @{ row = $_; eligible = $true } }))
    foreach ($x in $rowsOf) {
        $a = $x.row
        $n = [string](Get-PostureValue $a 'Role')
        if (-not $n) { $allStanding = $allNeeded = $true; continue }
        $e = & $entry $n
        $id = [string](Get-PostureValue $a 'RoleDefinitionId'); if ($id) { $null = $e.ids.Add($id) }
        $type = [string](Get-PostureValue $a 'PrincipalType')
        if ($type -eq 'servicePrincipal') { $null = $e.apps.Add([string]$(if (Get-PostureValue $a 'PrincipalId') { Get-PostureValue $a 'PrincipalId' } else { Get-PostureValue $a 'PrincipalName' })) }
        if (-not $type -or -not [string](Get-PostureValue $a 'AssignmentType')) { $e.floorStanding = $e.floorNeeded = $true }
        # A person's row with no sign-in name is someone who holds the role and cannot be counted.
        if ($type -in 'user', '' -and -not [string](Get-PostureValue $a 'PrincipalUpn')) { if ($x.eligible -or [string](Get-PostureValue $a 'AssignmentType') -eq 'Activated') { $e.floorNeeded = $true } else { $e.floorStanding = $true } }
    }
    foreach ($u in @($holders.unread)) {
        if (@($u.roles).Count -eq 0) { $allStanding = $allNeeded = $true }
        foreach ($r in @($u.roles)) {
            if (-not $r.role) { $allStanding = $allNeeded = $true; continue }
            $e = & $entry ([string]$r.role)
            if ($u.missing -eq 'members' -and $r.assignmentType -ne 'Eligible') { $e.floorStanding = $true }
            $e.floorNeeded = $true
        }
    }
    # Every tenant has a Global Administrator: a list that names none is not whole, whatever else it holds.
    $noGlobal = -not $role.ContainsKey('Global Administrator')
    $said = { param([int] $Count, [bool] $Floor, [bool] $Unread) if (-not $Floor -and -not $Unread) { '{0:N0}' -f $Count } elseif ($Count -eq 0) { 'not read' } else { 'at least {0:N0}' -f $Count } }

    # What activation asks for. A rule that did not come back is a cell nobody read.
    $pim = & $load '04-pim-role-policies'
    $top = 'Global Administrator', 'Privileged Role Administrator', 'Security Administrator', 'Conditional Access Administrator'
    $named = [string]$Threshold['alertRecipients'] -eq 'named'
    $cell = { param([string] $State, [string] $Text) @{ state = $State; text = $Text } }
    $cellsOf = {
        param([string] $Name, $Ids)
        $p = @(@($pim | Where-Object { $_ }) | Where-Object { $id = [string](Get-PostureValue $_ 'RoleDefinitionId'); if ($id -and $Ids.get_Count()) { $Ids.Contains($id) } else { [string](Get-PostureValue $_ 'Role') -eq $Name } }) | Select-Object -First 1
        $mfa = Get-PostureFlag $p 'ActivationMfaRequired'; $approval = Get-PostureFlag $p 'ApprovalRequired'; $why = Get-PostureFlag $p 'ActivationJustificationRequired'; $hours = Get-PostureNumber $p 'MaxActivationHours'
        $context = Get-PostureValue $p 'ActivationAuthContext'
        $told = @('Eligible', 'Active', 'Activation' | ForEach-Object {
                $admins = Get-PostureFlag $p "$($_)AlertToAdmins"; $others = Get-PostureNumber $p "$($_)AlertOtherRecipients"
                if ($null -eq $admins -or $null -eq $others) { 'unread' } elseif ($others -gt 0 -or ($admins -and -not $named)) { 'yes' } else { 'no' }
            })
        $yes = @($told | Where-Object { $_ -eq 'yes' }).Count
        @{
            # A Conditional Access authentication context is the other way to ask, and whether its policy does is ID-006's to say.
            MFA           = $(if ($mfa -eq $true) { & $cell 'on' 'Asked' } elseif ([string]$context) { & $cell 'none' 'Authentication context' } elseif ($mfa -eq $false -and $null -ne $context) { & $cell 'off' 'Not asked' } else { & $cell 'unread' })
            Approval      = $(if ($approval -eq $true) { & $cell 'on' 'Needed' } elseif ($approval -eq $false) { & $cell $(if ($Name -eq 'Global Administrator') { 'off' } else { 'none' }) 'Not needed' } else { & $cell 'unread' })
            Justification = $(if ($why -eq $true) { & $cell 'on' 'Asked' } elseif ($why -eq $false) { & $cell $(if ($Name -in $top) { 'off' } else { 'none' }) 'Not asked' } else { & $cell 'unread' })
            Alerts        = $(if ('unread' -in $told) { & $cell 'unread' } elseif ($yes -eq 3) { & $cell 'on' 'All 3' } elseif ($yes) { & $cell 'partly' "$yes of 3" } else { & $cell 'off' 'None' })
            Longest       = & $cell 'plain' $(if ($null -ne $hours) { "$hours hour$(if ($hours -ne 1) { 's' })" } else { $null })
        }
    }
    $readers = @($script:PostureStandingReaderRole.get_Keys())
    $isReader = { param($E) @($E.ids | Where-Object { $_ -in $readers }).Count -gt 0 }
    $standing = [System.Collections.Generic.HashSet[string]]::new(); $needed = [System.Collections.Generic.HashSet[string]]::new(); $readerOnly = [System.Collections.Generic.HashSet[string]]::new()
    $floorHeld = $allStanding -or $noGlobal; $floorCan = $allNeeded -or $noGlobal
    $rows = @(foreach ($name in @($role.get_Keys())) {
            $is = Test-PosturePrivilegedRole -Privilege $privilege -Role $name
            if ($is -eq $false) { continue }
            $e = $role[$name]
            foreach ($k in @($e.standing)) { $null = $e.needed.Remove($k) }
            $reader = & $isReader $e
            $floorS = $allStanding -or $e.floorStanding -or $noStanding -or $noGlobal; $floorN = $allNeeded -or $e.floorNeeded -or $noEligible -or $noGlobal
            if ($is -eq $true) {
                foreach ($k in @($e.standing)) { if ($reader) { $null = $readerOnly.Add($k) } else { $null = $standing.Add($k) } }
                foreach ($k in @($e.needed)) { $null = $needed.Add($k) }
                if ($floorS) { $floorHeld = $true }; if ($floorN) { $floorCan = $true }
            }
            [ordered]@{
                role     = $name
                builtIn  = [bool]($builtIn.ContainsKey($name) -and $builtIn[$name]) -or $privilege.list.Contains($name)
                heldBy   = $e.standing.get_Count()
                canHold  = $e.needed.get_Count()
                standing = (& $said $e.standing.get_Count() $floorS $noStanding)
                needed   = (& $said $e.needed.get_Count() $floorN $noEligible)
                apps     = (& $said $e.apps.get_Count() $noGlobal ($null -eq $active))
                tag      = $(if ($is -ne $true) { 'Not classified' } elseif ($privilege.marked.Contains($name)) { if ($privilege.list.Contains($name)) { 'Entra and TenantKeep' } else { 'Entra' } } else { "TenantKeep's list" })
                cells    = (& $cellsOf $name $e.ids)
            }
        })
    $rows = @($rows | Sort-Object { - $_.heldBy }, { - $_.canHold }, { $_.role })
    foreach ($k in @($standing)) { $null = $needed.Remove($k); $null = $readerOnly.Remove($k) }
    foreach ($k in @($readerOnly)) { $null = $needed.Remove($k) }
    $s = { param([int] $n, [string] $One, [string] $Many) if ($n -eq 1) { $One } else { $Many } }
    $nS = $standing.get_Count(); $nN = $needed.get_Count(); $nR = $readerOnly.get_Count()
    $takeaway = "$(if ($floorHeld) { 'At least ' })$nS $(& $s $nS 'person holds' 'people hold') a privileged role for good$(if ($noEligible) { '; who holds one only when they need it was not read' } else { " and $(if ($floorCan) { 'at least ' })$nN only when they need it" }).$(if ($nR) { " $nR $(& $s $nR 'holds' 'hold') only Global Reader or Security Reader for good, a heads-up rather than a fault." })"
    if ($floorHeld -and $nS -eq 0) { $takeaway = 'How many people hold a privileged role for good was not read: the role holders were read in part, or not at all.' }
    if ($rows.Count -eq 0) { $takeaway = 'Who holds a privileged role was not read: every tenant has a Global Administrator, and the role assignments that were read name none.' }
    $note = @(
        $(if ($privilege.source -ne 'definitions') { "04-role-privilege.json was not collected, so the roles Entra marks privileged were not read: only the $($privilege.list.Count) roles TenantKeep lists are here." })
        # (verify) that an activation is among the plain role assignments, and so counts as held for good.
        $(if ($source -eq 'roleAssignments') { 'The assignments were read without PIM, so a role activated at that moment counts as held for good, and who is eligible was not read.' } elseif ($null -eq $eligible) { '04-role-assignments-pim-eligible.json was not collected, so who is eligible was not read.' })
        $(if ($null -eq $pim) { '04-pim-role-policies.json was not collected, so what activation asks for was not read.' } elseif (@($pim | Where-Object { $_ }).Count -eq 0) { 'No PIM role policies were returned (Entra ID P2 and PIM needed), so what activation asks for is not known.' })
        $(if ($holders.unread.Count -or $holders.incomplete) { "Not every group's members, or every row, could be read: those counts are at least what they say." })
        'People, each once per role; the applications are those assigned a role directly.'
    ) | Where-Object { $_ }

    $share = $null; $shareNote = 'The share of Global Administrators is not known: ID-061 has no answer in this run.'
    $percent = Get-PostureNumber $IdentityFact 'globalAdminSharePercent'; $ga = Get-PostureNumber $IdentityFact 'globalAdminsAmongPrivileged'; $other = Get-PostureNumber $IdentityFact 'otherPrivilegedRoleHolders'
    if ($null -ne $percent -and $null -ne $ga -and $null -ne $other) {
        $share = [ordered]@{
            segment = @([ordered]@{ label = 'Global Administrators'; value = $ga; tone = 'c1' }, [ordered]@{ label = 'Holders of another privileged role'; value = $other; tone = 'na' })
            percent = $percent; limit = (Get-PostureNumber $Threshold 'maxGlobalAdminSharePercent')
        }
        $shareNote = ''
    }
    return @{ missing = $null; chart = [ordered]@{ share = $share; shareNote = $shareNote; rows = @($rows | Select-Object -First 15); more = [Math]::Max(0, $rows.Count - 15); takeaway = $takeaway; note = (@($note) -join ' ') } }
}

function Get-PostureSignInsFirstChart {
    <#
    .SYNOPSIS
        Of the sign-ins read: how many used a legacy protocol, were risky, were an administrator's with a single
        factor, and how many addresses look like a password spray. Counts, never a name or an address.
    .DESCRIPTION
        The collector tallies administrators from the role files in the folder, so without them its list is empty for
        want of names: that tile is not read. A capped count is a floor, and a floor of none is not read.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] [string] $Evidence)

    $ErrorActionPreference = 'Stop'
    $signins = Read-PostureEvidenceFile -Folder $Evidence -Name '06-signins-summary'
    if ($null -eq $signins) { return @{ chart = $null; missing = '06-signins-summary.json was not collected (the Entra collector; it needs Entra ID P1 or P2).' } }
    $said = { param($Value, [bool] $Floor) if ($null -eq $Value -or ($Floor -and $Value -eq 0)) { 'not read' } elseif ($Floor) { 'at least {0:N0}' -f $Value } else { '{0:N0}' -f $Value } }
    $days = Get-PostureNumber $signins 'Days'
    $window = $(if ($null -ne $days) { "in the last $days days" } else { 'in the sign-ins read' })

    $users = Get-PostureNumber $signins 'LegacyUsers'; $usersFloor = (Get-PostureFlag $signins 'LegacyUsersCapped') -ne $false
    $who = $(if ($null -eq $users) { ', by how many accounts was not read' } else { ", by $(if ($usersFloor) { 'at least ' })$('{0:N0}' -f $users) account$(if ($users -ne 1) { 's' })" })
    $legacy = Get-PostureNumber $signins 'LegacySignIns'

    $holders = Get-PostureRoleHolder -Folder $Evidence
    $adminRows = Get-PostureChartList $signins 'AdminSignIns'
    $single = $null; $singleFloor = $false
    if ($adminRows.known -and $holders.upns.get_Count() -gt 0) {
        $counts = @($adminRows.items | ForEach-Object { , (Get-PostureNumber $_ 'SingleFactor') })
        $single = [double](@($counts | Where-Object { $null -ne $_ }) + 0 | Measure-Object -Sum).Sum
        $singleFloor = @($counts | Where-Object { $null -eq $_ }).Count -gt 0 -or [bool](Get-PostureRoleHolderGap -Holder $holders)
    }

    $addresses = Get-PostureChartList $signins 'SprayAddresses'
    $spray = $(if ($addresses.known) { $addresses.items.Count } else { $null })
    $sprayFloor = (Get-PostureFlag $signins 'SprayTrackingCapped') -ne $false
    if ((Get-PostureFlag $signins 'Coverage.SprayAddressesListed.Truncated') -eq $true) {
        $total = Get-PostureNumber $signins 'Coverage.SprayAddressesListed.Total'
        if ($null -ne $total) { $spray = $total } else { $sprayFloor = $true }
    }
    $tile = { param([string] $Label, [string] $Value, [string] $Text) [ordered]@{ label = $Label; value = $Value; text = $Text } }
    $byApp = Get-PostureValue $signins 'ByClientApp'
    $legacyApps = @($script:PostureLegacyClientApps)
    $item = @(if ($byApp -is [System.Collections.IDictionary]) { @($byApp.get_Keys()) | Where-Object { $_ -in $legacyApps } | ForEach-Object { [ordered]@{ label = [string]$_; value = (Get-PostureNumber $byApp $_); tone = 'err' } } })
    $scope = [string](Get-PostureValue $signins 'Scope')
    return @{ missing = $null; chart = [ordered]@{
            tiles    = @(
                (& $tile 'Legacy protocol attempts' (& $said $legacy $false) "Sign-in attempts, failed ones included$who. These protocols cannot ask for MFA.")
                (& $tile 'Risky sign-ins' (& $said (Get-PostureNumber $signins 'Risky') $false) 'Sign-ins Identity Protection rated at any risk as they happened.')
                (& $tile 'Administrators, single factor' (& $said $single $singleFloor) $(if ($null -eq $single) { 'Who holds a role was not read, so the administrators'' sign-ins are not known.' } else { 'Successful sign-ins by someone who holds a role, with no second factor asked.' }))
                (& $tile 'Addresses that look like a spray' (& $said $spray $sprayFloor) 'Addresses where ten or more accounts failed with a wrong password or a lockout.')
            )
            item     = $item
            barNote  = $(if ($item.Count) { '' } elseif (-not ($byApp -is [System.Collections.IDictionary])) { 'The sign-ins by protocol were not read, so there is no bar.' } else { 'No sign-in used a legacy protocol, so there is no bar.' })
            takeaway = "What to look at first $window.$(if ($scope -match '^Interactive user sign-ins') { ' Only interactive sign-ins are counted.' } elseif ($scope) { " $scope" })"
        }
    }
}

function Get-PostureSecureScoreChart {
    <#
    .SYNOPSIS
        Microsoft Secure Score against the averages Microsoft gives, and, where the days were read, a point a day over
        the days Microsoft keeps.
    .DESCRIPTION
        A day's point is its score against the points available that day. A day without both, or with no row, is a gap.
        That Microsoft's averages are percentages is not said on its page (averageComparativeScore, read 2026-12-01:
        "Average score within specified basis") (verify).
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] [string] $Evidence)

    $ErrorActionPreference = 'Stop'
    $s = { param([double] $n) if ($n -ne 1) { 's' } else { '' } }
    $item = { param([string] $Label, $Value, [string] $Tone) [ordered]@{ label = $Label; value = $Value; tone = $(if ($null -eq $Value) { 'unk' } else { $Tone }) } }
    $ss = Read-PostureEvidenceFile -Folder $Evidence -Name 'def-06-secure-score'
    $history = Read-PostureEvidenceFile -Folder $Evidence -Name 'def-06-secure-score-history'
    $missing = $(if ($null -eq $history) { 'def-06-secure-score-history.json was not collected (the Defender collector; it needs SecurityEvents.Read.All).' })
    $most = $(if ($ss) { Get-PostureNumber $ss 'MaxScore' })
    $current = $(if ($ss) { Get-PostureNumber $ss 'CurrentScore' })
    $chart = [ordered]@{ item = @(); takeaway = '' }
    $mine = $(if ($most -gt 0 -and $null -ne $current) { [Math]::Round(100 * $current / $most) } else { $null })
    $reference = [System.Collections.Generic.List[object]]::new(); $noAverage = [System.Collections.Generic.List[string]]::new()
    if ($most -gt 0) {
        $chart.item = @(, (& $item 'This tenant' $mine 'c1'))
        foreach ($a in @(Get-PostureValue $ss 'AverageComparativeScores' | Where-Object { $_ })) {
            $average = Get-PostureNumber $a 'AverageScore'; $basis = [string](Get-PostureValue $a 'Basis')
            $label = $(switch ($basis) { 'AllTenants' { 'All tenants (average)' } 'TotalSeats' { 'Tenants of a similar size' } 'IndustryTypes' { 'Tenants of the same industry' } default { $basis } })
            $value = $(if ($null -ne $average) { [Math]::Round($average) } else { $null })
            $chart.item += & $item $label $value 'na'
            if ($null -ne $value) { $reference.Add([ordered]@{ label = $label; value = $value }) } else { $noAverage.Add($label) }
        }
        $chart.takeaway = $(if ($null -eq $mine) { 'Microsoft Secure Score was not read.' } else { "Microsoft Secure Score $mine%." })
    }
    # A point a day, from the first to the last; two rows of one day, and the later counts.
    $byDay = @{}
    foreach ($r in @($history | Where-Object { $_ } | Sort-Object { $d = $(try { ConvertTo-PostureUtcDateTime (Get-PostureValue $_ 'Date') } catch { $null }); if ($d) { $d } else { [datetime]::MinValue } })) {
        $day = $(try { ConvertTo-PostureUtcDateTime (Get-PostureValue $r 'Date') } catch { $null }); if (-not $day -or $day.Year -le 1) { continue }
        $have = Get-PostureNumber $r 'CurrentScore'; $can = Get-PostureNumber $r 'MaxScore'
        $byDay[$day.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture)] = $(if ($null -ne $have -and $can -gt 0) { [Math]::Round(100 * $have / $can, 1) } else { $null })
    }
    $days = @($byDay.get_Keys() | Sort-Object)
    if ($days.Count -ge 2) {
        $points = @(for ($d = [datetime]::ParseExact($days[0], 'yyyy-MM-dd', [cultureinfo]::InvariantCulture); $d -le [datetime]::ParseExact($days[-1], 'yyyy-MM-dd', [cultureinfo]::InvariantCulture); $d = $d.AddDays(1)) { $k = $d.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture); [ordered]@{ label = $k; value = $(if ($byDay.ContainsKey($k)) { $byDay[$k] } else { $null }) } })
        $read = @($points | Where-Object { $null -ne $_.value })
        if ($read.Count -ge 2) {
            $gaps = $points.Count - $read.Count
            $now = $(if ($null -ne $mine) { $mine } else { [Math]::Round($read[-1].value) })
            $chart.point = $points
            $chart.reference = $reference.ToArray()
            $chart.takeaway = "Microsoft Secure Score $now%, from $([Math]::Round($read[0].value))% on $($read[0].label).$(if ($gaps) { " $gaps day$(& $s $gaps) $(if ($gaps -eq 1) { 'has' } else { 'have' }) no score and $(if ($gaps -eq 1) { 'is a gap' } else { 'are gaps' }) in the line." })$(if ($noAverage.Count) { " The average of $($noAverage -join ' and of ') was not read." })"
        }
    }
    if (-not $missing -and -not $chart.Contains('point')) { $missing = 'def-06-secure-score-history.json has fewer than two days with a score.' }
    return @{ missing = $missing; chart = $(if ($chart.Contains('point') -or $chart.item.Count) { $chart }) }
}

function Get-PostureWindowsRelease {
    <#
    .SYNOPSIS
        The release of Windows a build belongs to (Windows 11 25H2), and its rank, newest first. A build that is not
        known keeps its number and comes after the ones that are.
    .DESCRIPTION
        From Microsoft's release information page for Windows 11 (read 2026-12-01: 26H2 is 26300, 26H1 is 28000) and
        for Windows 10 (verify). Newest is by release, not by number: 26H1 has the higher build.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] [string] $Build)

    $known = [ordered]@{
        '26300' = 'Windows 11 26H2'; '28000' = 'Windows 11 26H1'; '26200' = 'Windows 11 25H2'; '26100' = 'Windows 11 24H2'; '22631' = 'Windows 11 23H2'; '22621' = 'Windows 11 22H2'; '22000' = 'Windows 11 21H2'
        '19045' = 'Windows 10 22H2'; '19044' = 'Windows 10 21H2'; '19043' = 'Windows 10 21H1'; '19042' = 'Windows 10 20H2'; '19041' = 'Windows 10 2004'; '18363' = 'Windows 10 1909'; '17763' = 'Windows 10 1809'; '14393' = 'Windows 10 1607'
    }
    $m = [regex]::Match($Build, '^10\.0\.(\d{5})(\.|$)')
    if (-not $m.Success) { return @{ label = $Build; rank = 99999 } }
    $n = $m.Groups[1].Value
    if ($known.Contains($n)) { return @{ label = [string]$known[$n]; rank = @($known.get_Keys()).IndexOf($n) } }
    return @{ label = "Build $n"; rank = 99998 - [int]$n / 100000 }
}

function Get-PostureScoreMark {
    <#
    .SYNOPSIS
        The score history with a mark on each run whose check catalog is not the one before it, since the two scores
        are then not measured the same way. A run that does not say which catalog it used is marked as not known.
        And a tierMark on each run whose licence tier is not the one before it, naming both (decided 2026-12-07): the
        two runs may count different domains. Only where both runs say their tier; a run that does not gets no mark,
        and neither does the run after it. No value changes.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param([Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Point)

    for ($i = 0; $i -lt $Point.Count; $i++) {
        $p = $Point[$i]; $o = [ordered]@{}; foreach ($k in @($p.get_Keys())) { $o[$k] = $p[$k] }
        $o.mark = $null
        if ($i -gt 0) {
            $was = [string]$Point[$i - 1]['catalog']; $is = [string]$p['catalog']
            if (-not $was -and -not $is) { $o.mark = $null }
            elseif (-not $was -or -not $is) { $o.mark = 'Check catalog not known' }
            elseif ($was -ne $is) { $o.mark = "Check catalog $was to $is" }
        }
        $o.tierMark = $null
        if ($i -gt 0) {
            $tierWas = $(if ($Point[$i - 1].Contains('tier')) { [string]$Point[$i - 1]['tier'] }); $tierIs = $(if ($p.Contains('tier')) { [string]$p['tier'] })
            if ($tierWas -and $tierIs -and $tierWas -ne $tierIs) { $o.tierMark = "Licence tier $(Get-PostureTierLabel -Tier $tierWas) to $(Get-PostureTierLabel -Tier $tierIs)" }
        }
        $o
    }
}

function Get-PostureTierChangeCaption {
    <#
    .SYNOPSIS
        The words under a score history that crosses a change of licence tier: where each change is, and what it does
        to the points on either side. Empty when no two runs in a row say different tiers.
    .DESCRIPTION
        -Point is the history as Get-PostureScoreMark returns it (label, tier, tierMark). Below the full tier every
        earlier run was counted over the current tier's domains (Get-PostureScoreHistory -Domain), so the points
        compare. On the full tier a run on a lower tier was counted over Conditional Access only, and is not recounted.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Point)

    $said = @(for ($i = 1; $i -lt $Point.Count; $i++) {
            $p = $Point[$i]
            if ($p -is [System.Collections.IDictionary] -and $p.Contains('tierMark') -and $p['tierMark']) {
                "The licence tier changed from $(Get-PostureTierLabel -Tier ([string]$Point[$i - 1]['tier'])) to $(Get-PostureTierLabel -Tier ([string]$p['tier'])) between $($Point[$i - 1]['label']) and $($p['label'])."
            }
        })
    if (-not $said.Count) { return '' }
    $last = $(if ($Point[-1] -is [System.Collections.IDictionary] -and $Point[-1].Contains('tier')) { [string]$Point[-1]['tier'] })
    return "$($said -join ' ') $(Get-PostureTierChangeNote -Tier $last)"
}

function Get-PostureTierChangeNote {
    <#
    .SYNOPSIS
        What a mark for a change of licence tier does to the points of a chart, by the current run's tier (-Tier).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyString()] [string] $Tier)

    if ($Tier -eq 'full') { return 'A run on a lower tier was scored over Conditional Access only, so the points on either side of the line do not count the same domains; no score was recounted.' }
    return 'Every run is counted over the domains the current tier assesses, so the points compare.'
}

function Set-PostureChartCovered {
    <#
    .SYNOPSIS
        Says on a chart that another product covers what it draws, where the check behind it says so, and takes the
        fault's colour off it.
    #>
    [CmdletBinding()]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Changes the chart object it was given, nothing else.')]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Chart, [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Result)

    # The rows of the grids and the plans: each cell, and each plan, names the check behind it. What is there is still there.
    $productOf = @{}
    foreach ($r in @($Result | Where-Object { $_ -and $_.status -eq 'coveredBy' })) { $who = $(if ($r.Contains('coveredBy')) { [string]$r['coveredBy'] } else { '' }); $productOf[[string]$r.id] = $(if ($who -match ':') { @($who -split ':', 2)[1] } elseif ($who) { $who } else { 'another product' }) }
    foreach ($k in 'intuneCoverage', 'appProtection', 'dataProtection') {
        if (-not $Chart.Contains($k)) { continue }
        foreach ($cell in @($Chart[$k].rows | ForEach-Object { $_.cells.get_Values() })) { if ($cell.Contains('check') -and $cell.check -and $productOf.ContainsKey([string]$cell.check) -and $cell.state -ne 'on') { $cell.state = 'none'; $cell.text = "Covered by $($productOf[[string]$cell.check])" } }
    }
    if ($Chart.Contains('defenderPlans')) {
        foreach ($row in @($Chart.defenderPlans.rows | Where-Object { $productOf.ContainsKey([string]$_.check) })) { $row.label = "$($row.label) (covered by $($productOf[[string]$row.check]))"; foreach ($p in @($row.segment)) { if ($p.tone -eq 'err') { $p.tone = 'na' } } }
    }
    $judged = @{ asr = 'EP-008' }
    foreach ($k in @($judged.get_Keys())) {
        if (-not $Chart.Contains($k)) { continue }
        $r = @($Result | Where-Object { $_.id -eq $judged[$k] -and $_.status -eq 'coveredBy' }) | Select-Object -First 1
        if (-not $r) { continue }
        foreach ($p in @($Chart[$k].segment)) { if ($p.tone -in 'err', 'warn') { $p.tone = 'na' } }
        $Chart[$k].takeaway = "$($r.reason) $($Chart[$k].takeaway)"
    }
}
