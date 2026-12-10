# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-PostureAgentFinding {
    <#
    .SYNOPSIS
        What the identity checks on AI agents need (ID-047 to ID-056), from the agent evidence the Entra collector
        writes: agent identities, the blueprints they are made from, the blueprints' service principals and the
        user accounts paired with agents.
    .DESCRIPTION
        Files read: 10-agent-identities, 10-agent-blueprints, 10-agent-blueprint-principals, 10-agent-users,
        04-role-assignments-active, 04-role-assignments-pim-eligible, 04-role-holders, 04-role-privilege (through
        -Privilege), 10-graph-app-permissions.
        None is a long list. Thresholds read: maxAgentCredentialDays, maxAgentActiveSecrets.

        A list that was not collected leaves its checks without an answer (the engine names the file). A part of
        a list that could not be read, such as the owners or the sponsors, comes through as an empty value on
        every row: the fact is then $null and the check is named in notEvaluated. Nothing here turns a part that
        was not read into zero.

        A tenant with no agents passes these checks with nothing found.
    .PARAMETER Privilege
        Which directory roles count as privileged (Get-PosturePrivilegedRole).
    .PARAMETER OrgProfile
        The profile; its licences say whether an empty eligible list is the whole answer (Get-PostureEligibleGap).
    .PARAMETER HighPrivilegePermission
        The Microsoft Graph application permissions the identity checks treat as high privilege.
    .OUTPUTS
        @{ facts; affected; notEvaluated }, to be merged into the identity provider's answer.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [string] $Evidence,
        [hashtable] $Thresholds = @{},
        [Parameter(Mandatory)] [hashtable] $Privilege,
        [System.Collections.IDictionary] $OrgProfile = @{},
        [string[]] $HighPrivilegePermission = @()
    )

    $ErrorActionPreference = 'Stop'
    $t = @{ maxAgentCredentialDays = 730; maxAgentActiveSecrets = 2 }
    foreach ($k in @($Thresholds.Keys)) { $t[$k] = $Thresholds[$k] }
    $facts = [ordered]@{}; $affected = [ordered]@{}; $notEvaluated = @{}
    # $null when the file is not in the folder, an array (empty or not) when it is.
    $load = {
        param([string] $Name)
        $parsed = Read-PostureEvidenceFile -Folder $Evidence -Name $Name
        if ($null -eq $parsed) { return $null }
        return , @(@($parsed) | Where-Object { $_ })
    }
    $name = { param($row) $n = [string](Get-PostureValue $row 'DisplayName'); if ($n) { $n } else { "(no name) $([string](Get-PostureValue $row 'Id'))" } }
    $agents = & $load '10-agent-identities'
    $blueprints = & $load '10-agent-blueprints'
    $principals = & $load '10-agent-blueprint-principals'
    $agentUsers = & $load '10-agent-users'
    $kinds = @(
        @{ rows = $agents; kind = 'agent identity'; many = 'agent identities' }
        @{ rows = $blueprints; kind = 'agent blueprint'; many = 'agent blueprints' }
        @{ rows = $principals; kind = 'agent blueprint principal'; many = 'agent blueprint principals' }
    )
    $allThree = ($null -ne $agents -and $null -ne $blueprints -and $null -ne $principals)

    # ID-047 and ID-048: an owner looks after the object, a sponsor answers for why the agent exists. The count on a
    # row is empty when the collector could not read that part.
    foreach ($part in @(@{ id = 'ID-047'; column = 'Owners'; fact = 'agentObjectsWithoutOwner'; word = 'owner' }, @{ id = 'ID-048'; column = 'Sponsors'; fact = 'agentObjectsWithoutSponsor'; word = 'sponsor' })) {
        if (-not $allThree) { continue }
        $unread = [System.Collections.Generic.List[string]]::new(); $without = [System.Collections.Generic.List[object]]::new(); $unsaid = $false
        foreach ($k in $kinds) {
            $rows = @($k.rows)
            if ($rows.Count -gt 0 -and @($rows | Where-Object { $null -ne (Get-PostureValue $_ $part.column) }).Count -eq 0) { $unread.Add($k.many); continue }
            # Some rows say and one does not: none found missing among the rest is no answer for that one.
            if (@($rows | Where-Object { $null -eq (Get-PostureValue $_ $part.column) }).Count -gt 0) { $unsaid = $true }
            foreach ($row in @($rows | Where-Object { $null -ne (Get-PostureValue $_ $part.column) -and [int](Get-PostureValue $_ $part.column) -eq 0 })) { $without.Add([ordered]@{ name = (& $name $row); detail = "$($k.kind) with no $($part.word)" }) }
        }
        if ($unread.Count -gt 0) {
            $facts[$part.fact] = $null
            $notEvaluated[$part.id] = "The $($part.word)s of the $($unread -join ' and the ') could not be read: Graph refused that part of the list. 10-agent-summary.json names what was not read."
        }
        else { $facts[$part.fact] = $(if ($without.Count -gt 0 -or -not $unsaid) { $without.Count } else { $null }); $affected[$part.fact] = $without.ToArray() }
    }

    # ID-049: an agent, or a blueprint's service principal, that was turned off and left where it is.
    if ($null -ne $agents -and $null -ne $principals) {
        $off = @(@($agents | ForEach-Object { @{ row = $_; kind = 'agent identity' } }) + @($principals | ForEach-Object { @{ row = $_; kind = 'agent blueprint principal' } }) | Where-Object { (Get-PostureValue $_.row 'AccountEnabled') -eq $false })
        # A row that does not say whether the object is on has no answer.
        $facts.disabledAgentObjects = $(if (Test-PostureRowValue (@($agents) + @($principals)) 'AccountEnabled') { $off.Count } else { $null })
        $affected.disabledAgentObjects = @($off | ForEach-Object { [ordered]@{ name = (& $name $_.row); detail = "$($_.kind), disabled" } })
    }

    # ID-047 judges both (Microsoft's Zero Trust Assessment 61014, which fails an agent identity or a blueprint principal
    # with no owner, or turned off), each object once, whatever it fails on. ID-049 lists the disabled ones by themselves.
    if ($facts.Contains('agentObjectsWithoutOwner') -and $facts.Contains('disabledAgentObjects')) {
        $bad = [System.Collections.Generic.List[object]]::new()
        foreach ($k in $kinds) {
            foreach ($row in @($k.rows)) {
                $faults = @(
                    $(if ($null -ne (Get-PostureValue $row 'Owners') -and [int](Get-PostureValue $row 'Owners') -eq 0) { 'with no owner' })
                    $(if ($k.kind -ne 'agent blueprint' -and (Get-PostureValue $row 'AccountEnabled') -eq $false) { 'disabled' })
                ) | Where-Object { $_ }
                if (@($faults).Count -eq 0) { continue }
                $bad.Add([ordered]@{ name = (& $name $row); detail = "$($k.kind)$(if (@($faults)[0] -eq 'disabled') { ',' }) $(@($faults) -join ', ')" })
            }
        }
        $affected.agentObjectsUnownedOrDisabled = $bad.ToArray()
        $facts.agentObjectsUnownedOrDisabled = $(if ($bad.Count -gt 0 -or ($null -ne $facts.agentObjectsWithoutOwner -and $null -ne $facts.disabledAgentObjects)) { $bad.Count })
    }

    # ID-050: an object whose parent is gone. An agent identity names its blueprint by application id; an agent user
    # names its agent identity by object id; a blueprint's service principal in the tenant that owns the blueprint
    # has the blueprint itself beside it. A principal for a blueprint another organisation publishes has none here,
    # and is not judged.
    if ($allThree -and $null -ne $agentUsers) {
        $principalApps = @{}; foreach ($p in $principals) { if ((Get-PostureValue $p 'AppId')) { $principalApps[[string](Get-PostureValue $p 'AppId')] = $true } }
        $blueprintApps = @{}; foreach ($b in $blueprints) { if ((Get-PostureValue $b 'AppId')) { $blueprintApps[[string](Get-PostureValue $b 'AppId')] = $true } }
        $agentIds = @{}; foreach ($a in $agents) { if ((Get-PostureValue $a 'Id')) { $agentIds[[string](Get-PostureValue $a 'Id')] = $true } }
        $orphans = [System.Collections.Generic.List[object]]::new()
        # A row that does not carry the ids that tie it to its parent, or a principal whose home is unknown, cannot be
        # judged an orphan or not one: an orphan found among the others stands, none found is no answer.
        $untied = 0
        foreach ($a in $agents) {
            if (-not (Test-PostureValuePresent $a 'BlueprintAppId')) { $untied++; continue }
            if (-not (Get-PostureValue $a 'BlueprintAppId') -or -not $principalApps.ContainsKey([string](Get-PostureValue $a 'BlueprintAppId'))) { $orphans.Add([ordered]@{ name = (& $name $a); detail = 'agent identity whose blueprint is not in this tenant' }) }
        }
        foreach ($p in $principals) {
            if (-not (Test-PostureRowValue $p 'AppId', 'HomeTenant')) { $untied++; continue }
            if ((Get-PostureValue $p 'HomeTenant') -eq $true -and -not $blueprintApps.ContainsKey([string](Get-PostureValue $p 'AppId'))) { $orphans.Add([ordered]@{ name = (& $name $p); detail = 'agent blueprint principal whose blueprint has been deleted' }) }
        }
        foreach ($u in $agentUsers) {
            if (-not (Test-PostureValuePresent $u 'ParentId')) { $untied++; continue }
            if (-not (Get-PostureValue $u 'ParentId') -or -not $agentIds.ContainsKey([string](Get-PostureValue $u 'ParentId'))) { $orphans.Add([ordered]@{ name = $(if ((Get-PostureValue $u 'UserPrincipalName')) { [string](Get-PostureValue $u 'UserPrincipalName') } else { & $name $u }); detail = 'agent user whose agent identity is gone' }) }
        }
        # A parent is only known to be gone when every parent row says its id: otherwise nothing here is judged.
        $parentsWhole = (Test-PostureRowValue $principals 'AppId') -and (Test-PostureRowValue $blueprints 'AppId') -and (Test-PostureRowValue $agents 'Id')
        $facts.orphanedAgentObjects = $(if ($parentsWhole -and ($orphans.Count -gt 0 -or $untied -eq 0)) { $orphans.Count } else { $null })
        $affected.orphanedAgentObjects = $orphans.ToArray()
    }

    # ID-051: a privileged directory role held by an agent, by a blueprint's service principal or by an agent's user
    # account: assigned, eligible, or through a group that holds the role. The role assignments name the kind of
    # principal, and the agent lists name the ids; either is enough to know an agent when one holds a role.
    $active = & $load '04-role-assignments-active'
    if ($null -ne $active -and $null -ne $agents -and $null -ne $principals -and $null -ne $agentUsers) {
        $who = @{}
        foreach ($a in $agents) { $who[[string](Get-PostureValue $a 'Id')] = @{ name = (& $name $a); kind = 'agent identity' } }
        foreach ($p in $principals) { $who[[string](Get-PostureValue $p 'Id')] = @{ name = (& $name $p); kind = $(if ((Get-PostureValue $p 'HomeTenant') -eq $false) { 'agent blueprint principal published by another organisation' } else { 'agent blueprint principal' }) } }
        foreach ($u in $agentUsers) { $who[[string](Get-PostureValue $u 'Id')] = @{ name = $(if ((Get-PostureValue $u 'UserPrincipalName')) { [string](Get-PostureValue $u 'UserPrincipalName') } else { & $name $u }); kind = 'agent user' } }
        $agentTypes = @{ agentIdentity = 'agent identity'; agentIdentityBlueprintPrincipal = 'agent blueprint principal'; agentUser = 'agent user' }
        $held = [System.Collections.Generic.List[object]]::new(); $seen = @{}
        # The roles agents hold that the evidence does not classify: one could be privileged.
        $unsure = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $note = {
            param([string] $Id, [string] $Type, [string] $Shown, [string] $Role, [string] $How)
            $known = $(if ($Id -and $who.ContainsKey($Id)) { $who[$Id] } elseif ($agentTypes.ContainsKey($Type)) { @{ name = $(if ($Shown) { $Shown } else { $Id }); kind = $agentTypes[$Type] } })
            if (-not $known) { return }
            # Every role Entra marks privileged counts, as for a person (ID-059, ID-062), and Maester's list is Entra's marks
            # (MT.1207, MT.1209). Without 04-role-privilege a role off the catalog's list is not known either way.
            $is = Test-PosturePrivilegedRole -Privilege $Privilege -Role $Role
            if ($is -ne $true) { if ($Role -and ($null -eq $is -or $Privilege.source -ne 'definitions')) { $null = $unsure.Add($Role) }; return }
            $key = "$Id|$Role"
            if ($seen.ContainsKey($key)) { return }
            $seen[$key] = $true
            $held.Add([ordered]@{ name = "$($known.name): $Role"; detail = "$($known.kind), $How" })
        }
        # The eligible assignments and the people who hold a role through a group add to the answer when their files
        # are there. An agent found is a finding without them; none found needs the eligible assignments (below).
        $eligible = & $load '04-role-assignments-pim-eligible'
        $throughGroups = & $load '04-role-holders'
        foreach ($row in $active) { & $note ([string](Get-PostureValue $row 'PrincipalId')) ([string](Get-PostureValue $row 'PrincipalType')) ([string](Get-PostureValue $row 'PrincipalName')) ([string](Get-PostureValue $row 'Role')) 'assigned' }
        foreach ($row in @($eligible | Where-Object { $_ })) { & $note ([string](Get-PostureValue $row 'PrincipalId')) ([string](Get-PostureValue $row 'PrincipalType')) ([string](Get-PostureValue $row 'PrincipalName')) ([string](Get-PostureValue $row 'Role')) 'eligible' }
        foreach ($row in @($throughGroups | Where-Object { $_ -and [string](Get-PostureValue $_ 'Held') -in 'Group', 'EligibleGroup' })) { & $note ([string](Get-PostureValue $row 'UserId')) '' ([string](Get-PostureValue $row 'UserPrincipalName')) ([string](Get-PostureValue $row 'Role')) "through the group $([string](Get-PostureValue $row 'GroupName'))" }
        # A row that does not say who holds which role could be an agent's.
        $named = (Test-PostureRowValue $active 'PrincipalId', 'Role') -and (Test-PostureRowValue @($eligible | Where-Object { $_ }) 'PrincipalId', 'Role') -and (Test-PostureRowValue (@($agents) + @($principals) + @($agentUsers)) 'Id')
        $facts.agentsWithPrivilegedRoles = $(if ($named) { $held.Count } else { $null })
        $affected.agentsWithPrivilegedRoles = $held.ToArray()
        # A file of who holds a role that its step wrote and then failed holds part of the answer: an agent may be in
        # the rest. One seen holding a role still fails the check; seeing none is no answer. (The active assignments
        # are in the check's evidence, where the engine itself stops on a file read in part.)
        $rolePart = @(Get-PosturePartialEvidence -Folder $Evidence | Where-Object { [string]$_.name -in '04-role-assignments-pim-eligible', '04-role-holders' } | ForEach-Object { "$([string]$_.name).json" })
        $gaps = @($(if ($rolePart.Count -gt 0) { "$($rolePart -join ', ') $(if ($rolePart.Count -eq 1) { 'was' } else { 'were' }) read in part" }),
            # Without an agent in the tenant nobody eligible can be one.
            $(if ($who.Count -gt 0) { Get-PostureEligibleGap -Evidence $Evidence -OrgProfile $OrgProfile }),
            $(if ($unsure.Count -gt 0) { "$(if ($Privilege.source -eq 'definitions') { '04-role-privilege.json does not say' } else { '04-role-privilege.json was not collected, so it is not known' }) whether $(Format-PostureCount $unsure.Count 'role agents hold is' 'roles agents hold are') privileged ($(@($unsure | Sort-Object | Select-Object -First 5) -join ', '))" })) | Where-Object { $_ }
        if (@($gaps).Count -gt 0 -and $held.Count -eq 0 -and $null -ne $facts.agentsWithPrivilegedRoles) {
            $facts.agentsWithPrivilegedRoles = $null
            $notEvaluated['ID-051'] = "No agent holds a privileged role among the role holders that were read, but $(@($gaps) -join '; '). Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))."
        }
    }

    # ID-052: a Microsoft Graph application permission that can change the directory, its policies or who holds a
    # role, granted to an agent or to a blueprint's service principal (whose agents can be given what it holds).
    $perms = & $load '10-graph-app-permissions'
    if ($null -ne $perms -and $null -ne $agents -and $null -ne $principals) {
        $holders = @{}
        foreach ($a in $agents) { $holders[[string](Get-PostureValue $a 'Id')] = 'agent identity' }
        foreach ($p in $principals) { $holders[[string](Get-PostureValue $p 'Id')] = 'agent blueprint principal' }
        $hits = @($perms | Where-Object { $holders.ContainsKey([string](Get-PostureValue $_ 'PrincipalId')) -and [string](Get-PostureValue $_ 'Permission') -in $HighPrivilegePermission })
        $facts.agentsWithHighPrivilegeGraphPermissions = $(if ((Test-PostureRowValue @($perms) 'PrincipalId', 'Permission') -and (Test-PostureRowValue (@($agents) + @($principals)) 'Id')) { $hits.Count } else { $null })
        $affected.agentsWithHighPrivilegeGraphPermissions = @($hits | ForEach-Object { [ordered]@{ name = "$([string](Get-PostureValue $_ 'PrincipalDisplayName')): $([string](Get-PostureValue $_ 'Permission'))"; detail = "$($holders[[string](Get-PostureValue $_ 'PrincipalId')]), application permission" } })
    }

    if ($null -ne $blueprints) {
        # ID-053: a blueprint that passes on every permission it holds on an API, now and later, to every agent made
        # from it. Empty on every row when the collector could not read what blueprints pass on.
        if ($blueprints.Count -gt 0 -and @($blueprints | Where-Object { $null -ne (Get-PostureValue $_ 'InheritAllScopes') -or $null -ne (Get-PostureValue $_ 'InheritAllRoles') }).Count -eq 0) {
            $facts.agentBlueprintsPassingOnEverything = $null
            $notEvaluated['ID-053'] = 'What the agent blueprints pass on to their agents could not be read (inheritable permissions; needs AgentIdentityBlueprint.Read.All).'
        }
        else {
            $all = @($blueprints | Where-Object { [int](Get-PostureValue $_ 'InheritAllScopes') + [int](Get-PostureValue $_ 'InheritAllRoles') -gt 0 })
            $facts.agentBlueprintsPassingOnEverything = $(if (Test-PostureRowValue $blueprints 'InheritAllScopes', 'InheritAllRoles') { $all.Count } else { $null })
            $affected.agentBlueprintsPassingOnEverything = @($all | ForEach-Object { [ordered]@{ name = (& $name $_); detail = "passes on everything it holds on $(Format-PostureCount ([int](Get-PostureValue $_ 'InheritAllScopes')) 'API' 'APIs') as delegated permissions and on $([int](Get-PostureValue $_ 'InheritAllRoles')) as application permissions" } })
        }

        # ID-055: a redirect address with a wildcard, or plain http to another machine.
        $unsafe = @($blueprints | Where-Object { [int](Get-PostureValue $_ 'WildcardRedirects') + [int](Get-PostureValue $_ 'HttpRedirects') -gt 0 })
        $facts.agentBlueprintsWithUnsafeRedirects = $(if (Test-PostureRowValue $blueprints 'WildcardRedirects', 'HttpRedirects') { $unsafe.Count } else { $null })
        $affected.agentBlueprintsWithUnsafeRedirects = @($unsafe | ForEach-Object { [ordered]@{ name = (& $name $_); detail = "$(Format-PostureCount ([int](Get-PostureValue $_ 'WildcardRedirects')) 'redirect address' 'redirect addresses') with a wildcard, $([int](Get-PostureValue $_ 'HttpRedirects')) over plain http" } })

        # ID-056: credentials on a blueprint: none expired, none valid for longer than the threshold, no more working
        # secrets than the threshold, and no secret kept beside a federated credential.
        $problems = [System.Collections.Generic.List[object]]::new(); $unknownFederated = 0
        foreach ($b in $blueprints) {
            $why = [System.Collections.Generic.List[string]]::new()
            if ([int](Get-PostureValue $b 'ExpiredCredentials') -gt 0) { $why.Add("$(Format-PostureCount ([int](Get-PostureValue $b 'ExpiredCredentials')) 'expired credential' 'expired credentials')") }
            if ([int](Get-PostureValue $b 'LongestCredentialDays') -gt [int]$t.maxAgentCredentialDays) { $why.Add("a credential valid for $([int](Get-PostureValue $b 'LongestCredentialDays')) days") }
            if ([int](Get-PostureValue $b 'ActiveSecrets') -gt [int]$t.maxAgentActiveSecrets) { $why.Add("$([int](Get-PostureValue $b 'ActiveSecrets')) working secrets") }
            if ([int](Get-PostureValue $b 'ActiveSecrets') -gt 0) {
                if ($null -eq (Get-PostureValue $b 'FederatedCredentials')) { $unknownFederated++ }
                elseif ([int](Get-PostureValue $b 'FederatedCredentials') -gt 0) { $why.Add('a secret kept beside a federated credential') }
            }
            if ($why.Count -gt 0) { $problems.Add([ordered]@{ name = (& $name $b); detail = ($why -join '; ') }) }
        }
        # A blueprint that does not say how many credentials it has, or how old they are, has no answer.
        $counted = Test-PostureRowValue $blueprints 'ExpiredCredentials', 'LongestCredentialDays', 'ActiveSecrets'
        if ($problems.Count -eq 0 -and -not $counted) {
            $facts.agentBlueprintsWithCredentialProblems = $null
            $notEvaluated['ID-056'] = "An agent blueprint in 10-agent-blueprints.json does not say how many credentials it holds or how long they last. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))."
        }
        elseif ($problems.Count -eq 0 -and $unknownFederated -gt 0) {
            $facts.agentBlueprintsWithCredentialProblems = $null
            $notEvaluated['ID-056'] = "Whether $(Format-PostureCount $unknownFederated 'agent blueprint with a working secret also has a federated credential could not be read; nothing else is wrong with its credentials' 'agent blueprints with a working secret also have a federated credential could not be read; nothing else is wrong with their credentials')."
        }
        else { $facts.agentBlueprintsWithCredentialProblems = $problems.Count; $affected.agentBlueprintsWithCredentialProblems = $problems.ToArray() }
    }

    # ID-054: a blueprint's service principal that exposes application roles and hands them to any caller.
    if ($null -ne $principals) {
        $open = @($principals | Where-Object { [int](Get-PostureValue $_ 'EnabledAppRoles') -gt 0 -and (Get-PostureValue $_ 'AppRoleAssignmentRequired') -eq $false })
        $facts.agentBlueprintsOpenToAnyCaller = $(if (Test-PostureRowValue $principals 'EnabledAppRoles', 'AppRoleAssignmentRequired') { $open.Count } else { $null })
        $affected.agentBlueprintsOpenToAnyCaller = @($open | ForEach-Object { [ordered]@{ name = (& $name $_); detail = "exposes $(Format-PostureCount ([int](Get-PostureValue $_ 'EnabledAppRoles')) 'application role' 'application roles') and does not require assignment" } })
    }

    return @{ facts = $facts; affected = $affected; notEvaluated = $notEvaluated }
}
