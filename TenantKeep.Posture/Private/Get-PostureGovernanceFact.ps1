# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-PostureGovernanceFact {
    <#
    .SYNOPSIS
        Fact provider for the governance domain (spec 4.8): inactive members, access reviews on roles and guests,
        access packages and their policies, lifecycle workflows, PIM for Groups, the SSO protocol mix, SAML certificate expiry,
        administrative units, application owners and an HR-driven provisioning connector.
    .DESCRIPTION
        Reads 06-users-summary, 06-guest-sponsors, 07-groups, 07-groups-memberof, 07-groups-dynamic-status (a row at a
        time), 04-role-holders, 10-service-principals and the gov-* files. Profile read: breakGlass. Thresholds read:
        maxInactiveMemberPct, maxPasswordSsoPct, samlCertWarningDays, adminUnitScaleUsers,
        minimumApplicationOwners. The interview items in the
        spec (deprovisioning SLA, orphan accounts against an HR extract, SCIM error review) are not checks yet.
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
    $t = @{ maxInactiveMemberPct = 5; maxPasswordSsoPct = 10; samlCertWarningDays = 90; adminUnitScaleUsers = 1000; minimumApplicationOwners = 2 }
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
    $rows = { param($o) @($o | Where-Object { $_ }) }
    $pct = { param($n, $d) if ($null -eq $n -or $null -eq $d) { $null } elseif ($d -le 0) { 0 } else { [Math]::Round(100.0 * $n / $d, 1) } }
    $facts = [ordered]@{}; $affected = [ordered]@{}; $affectedCounts = [ordered]@{}; $notEvaluated = @{}; $notes = @{}
    # Checks judged on part of a list (the engine's partial: a gap found fails, none found is no answer).
    $partial = @{}
    # A check with nothing to judge in this tenant (GV-023 where no dynamic group is processed): none of something is not a pass.
    $notApplicable = @{}
    $missing = { param([string[]] $Ids, [string] $File, [string] $Scope) foreach ($id in $Ids) { $notEvaluated[$id] = "$File.json was not collected (Entra collector; needs $Scope; check errors.txt)." } }

    $users = & $load '06-users-summary'
    if ($null -eq $users) { return @{ available = $false; reason = 'No identity evidence in the folder (Invoke-PostureCollection -Collector Entra).' } }
    $facts.members = Get-PostureNumber $users 'Members'
    $facts.guests = Get-PostureNumber $users 'Guests'
    $facts.enabledInactiveMembers = Get-PostureNumber $users 'EnabledInactiveMembers'
    # GV-001: the share of enabled members with no sign-in since the stale window began. EnabledInactiveMembers holds only
    # those whose last sign-in is old; an enabled account that never signed in and was made before the window is as
    # unused, and the share is of the enabled members, as the narrative says.
    $facts.enabledMembers = Get-PostureNumber $users 'EnabledMembers'
    $facts.enabledMembersUnused = Get-PostureNumber $users 'EnabledMembersUnused'
    # Rounded up: over the limit is over the limit, by however little.
    $facts.inactiveMemberPct = $(if ($null -eq $facts.enabledMembersUnused -or $null -eq $facts.enabledMembers) { $null } elseif ($facts.enabledMembers -le 0) { 0 } else { [Math]::Ceiling(1000.0 * $facts.enabledMembersUnused / $facts.enabledMembers) / 10 })
    if ($null -eq $facts.inactiveMemberPct) { $notEvaluated['GV-001'] = "06-users-summary.json was collected before TenantKeep counted the enabled members and those who never signed in. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
    $undatedMembers = Get-PostureNumber $users 'EnabledMembersUndated'
    if (($null -eq $undatedMembers -or $undatedMembers -gt 0) -and $null -ne $facts.inactiveMemberPct -and $facts.inactiveMemberPct -le [double]$t.maxInactiveMemberPct) { $notEvaluated['GV-001'] = "$(if ($null -eq $undatedMembers) { 'An unknown number of enabled members' } else { Format-PostureCount $undatedMembers 'enabled member' 'enabled members' }) never signed in and the users list does not say when the account was made. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
    # Not said is not available: inactive members are only counted when the summary says sign-in activity was read.
    if ((& $v $users 'SignInActivityAvailable') -ne $true) { $notEvaluated['GV-001'] = 'Sign-in activity was not collected (AuditLog.Read.All), or the users summary does not say whether it was; inactive members cannot be counted.' }
    $facts.staleDays = & $v $users 'StaleDays'

    # Access reviews (GV-002, GV-003)
    $reviews = & $load 'gov-01-access-reviews'
    if ($null -eq $reviews) { & $missing @('GV-002', 'GV-003') 'gov-01-access-reviews' 'AccessReview.Read.All' }
    else {
        $active = @(& $rows $reviews | Where-Object { (Get-PostureValue $_ 'Recurring') -eq $true -and [string](Get-PostureValue $_ 'Status') -notin @('Completed', 'Canceled') })
        $facts.accessReviewDefinitions = @(& $rows $reviews).Count
        # (verify) the scope query shapes: role reviews point at roleManagement/directory or privilegedAccess; guest reviews filter userType eq 'Guest'
        # A review that does not say whether it repeats, its state or what it covers could be the one asked for.
        $reviewsKnown = Test-PostureRowValue @(& $rows $reviews) 'Recurring', 'Status', 'ScopeQuery'
        $facts.privilegedRoleReviews = $(if ($reviewsKnown) { @($active | Where-Object { [string](Get-PostureValue $_ 'ScopeQuery') -match 'roleManagement/directory|privilegedAccess|roleAssignment' }).Count } else { $null })
        $facts.guestReviews = $(if ($reviewsKnown) { @($active | Where-Object { [string](Get-PostureValue $_ 'ScopeQuery') -match "userType eq 'Guest'|userType eq ''Guest''|/guest" }).Count } else { $null })
    }

    # Access packages (GV-004)
    $ap = & $load 'gov-02-access-packages-summary'
    if ($null -eq $ap) { & $missing @('GV-004') 'gov-02-access-packages-summary' 'EntitlementManagement.Read.All' }
    else { $facts.accessPackages = Get-PostureNumber $ap 'Packages'; $facts.accessPackageCatalogs = Get-PostureNumber $ap 'Catalogs'; $facts.connectedOrganizations = Get-PostureNumber $ap 'ConnectedOrganizations' }

    # GV-013 (Zero Trust 21929): every policy that lets guests ask for an access package ends their access, by a date or
    # by a repeating review. The policies that reach guests are those for connected organisations and for everyone
    # outside, and for all directory users, guests included, which Microsoft's test may leave out (verify). As in
    # Microsoft's test a policy nobody can ask through is not judged. Stricter than it on the expiration: only a date or
    # a number of days counts, not a kind Microsoft has not documented. A policy that lacks a part the answer turns on
    # leaves the check with no answer, unless another policy already fails it.
    $reach = 'specificConnectedOrganizationUsers', 'allConfiguredConnectedOrganizationUsers', 'allExternalUsers', 'allDirectoryUsers'
    $inside = 'notSpecified', 'specificDirectoryUsers', 'specificDirectoryServicePrincipals', 'allMemberUsers', 'allDirectoryServicePrincipals', 'allDirectoryAgentIdentities'
    $packageState = @{ external = 0; unknown = 0; anyoneUnknown = 0; approvalUnknown = 0; insideUnknown = 0 }; $open = [System.Collections.Generic.List[object]]::new()
    # From the same rows. GV-019 (21875): no policy is for everyone outside, whether or not anyone can ask through it now,
    # as Microsoft's test reads it; every configured organisation is only to look into there, and passes. GV-020, filed
    # under none: a policy that reaches guests, by the scopes of GV-013, asks for approval before it lets anyone in. Microsoft's 21879
    # reads the acceptRequests and isApprovalRequired of Graph beta from v1.0, which lists neither, so it fails nobody (verify).
    # GV-021, filed under none: every policy GV-013 leaves out, for people inside or with requests off, ends its access by
    # an expiration or a repeating review. Automatic assignment ends when the rule no longer matches, and Microsoft offers
    # no expiration on it, so it is left out; Microsoft's 21878 fails it, and a policy that is reviewed.
    $anyone = [System.Collections.Generic.List[object]]::new(); $unapproved = [System.Collections.Generic.List[object]]::new(); $insideOpen = [System.Collections.Generic.List[object]]::new()
    $havePolicies = Read-PostureEvidenceJsonRow -Folder $Evidence -Name 'gov-02-assignment-policies' -OnRow {
        param($p)
        $target = [string](Get-PostureValue $p 'AllowedTargetScope'); $asks = Get-PostureValue $p 'RequestsAllowed'
        $package = [string](Get-PostureValue $p 'AccessPackageName'); $label = "$(if ($package) { "$package`: " })$([string](Get-PostureValue $p 'DisplayName'))"
        $known = $target -in $reach -or $target -in $inside
        if ($target -eq 'allExternalUsers') { $anyone.Add([ordered]@{ name = $label; detail = "for everyone outside$(if ($asks -is [bool] -and -not $asks) { '; nobody can ask through it now' })" }) }
        elseif (-not $known) { $packageState.anyoneUnknown++ }
        $adds = Get-PostureValue $p 'AddRequestsAllowed'; $approval = Get-PostureValue $p 'AddApprovalRequired'
        if ($target -notin $inside -and $approval -ne $true -and -not ($adds -is [bool] -and -not $adds)) {
            if ($target -in $reach -and $adds -is [bool] -and $approval -is [bool]) { $unapproved.Add([ordered]@{ name = $label; detail = 'guests get access through this policy without approval' }) }
            else { $packageState.approvalUnknown++ }
        }
        # There and null is Microsoft's null: no expiration, no reviews, no repeat. Not there is not known.
        $expires = $(if (-not (Test-PostureValuePresent $p 'ExpirationType')) { $null } else { [string](Get-PostureValue $p 'ExpirationType') -in 'afterDateTime', 'afterDuration' })
        $reviewed = $(
            if (-not (Test-PostureValuePresent $p 'ReviewEnabled')) { $null }
            elseif ((Get-PostureValue $p 'ReviewEnabled') -ne $true) { $false }
            elseif (-not (Test-PostureValuePresent $p 'ReviewRecurrence')) { $null }
            else { [bool](Get-PostureValue $p 'ReviewRecurrence') })
        $off = $target -in $inside -or ($asks -is [bool] -and -not $asks)
        if (-not ($known -and $target -in $reach -and $asks -is [bool] -and $asks)) {
            $automatic = Get-PostureValue $p 'Automatic'
            if ($automatic -ne $true -and $expires -ne $true -and $reviewed -ne $true) {
                if ($known -and $off -and $automatic -is [bool] -and $null -ne $expires -and $null -ne $reviewed) { $insideOpen.Add([ordered]@{ name = $label; detail = 'access through this policy has no expiration and no repeating review' }) }
                else { $packageState.insideUnknown++ }
            }
        }
        if ($off) { return }
        $judged = $target -in $reach -and $asks -is [bool]
        if ($judged) { $packageState.external++ }
        if ($expires -eq $true -or $reviewed -eq $true) { return }
        if (-not $judged -or $null -eq $expires -or $null -eq $reviewed) { $packageState.unknown++; return }
        $open.Add([ordered]@{ name = $label; detail = 'guests can ask for access through this policy, which has no expiration and no repeating review' })
    }
    if (-not $havePolicies) { & $missing @('GV-013', 'GV-019', 'GV-020', 'GV-021') 'gov-02-assignment-policies' 'EntitlementManagement.Read.All' }
    else {
        $facts.guestPackagePolicies = $packageState.external
        $facts.guestPackagePoliciesOpenEnded = $(if ($open.Count -gt 0 -or $packageState.unknown -eq 0) { $open.Count } else { $null })
        $affected.guestPackagePoliciesOpenEnded = @($open | Sort-Object { $_.name })
        if ($open.Count -eq 0 -and $packageState.unknown -gt 0) { $notEvaluated['GV-013'] = "$($packageState.unknown) access package polic$(if ($packageState.unknown -eq 1) { 'y does' } else { 'ies do' }) not say who can ask, whether access expires or whether it is reviewed (gov-02-assignment-policies.json)." }
        foreach ($set in @(
                @{ id = 'GV-019'; fact = 'packagePoliciesForAnyone'; rows = $anyone; unknown = $packageState.anyoneUnknown; what = 'whom they let in, or name a kind Microsoft has not documented' }
                @{ id = 'GV-020'; fact = 'guestPackagePoliciesWithoutApproval'; rows = $unapproved; unknown = $packageState.approvalUnknown; what = 'whom they let in, whether anyone can ask or whether approval is required' }
                @{ id = 'GV-021'; fact = 'insidePackagePoliciesOpenEnded'; rows = $insideOpen; unknown = $packageState.insideUnknown; what = 'whom they let in, whether anyone can ask, whether they assign automatically, whether access expires or whether it is reviewed' }
            )) {
            $facts[$set.fact] = $(if ($set.rows.Count -gt 0 -or $set.unknown -eq 0) { $set.rows.Count } else { $null })
            $affected[$set.fact] = @($set.rows | Sort-Object { $_.name })
            if ($set.unknown -eq 0) { continue }
            $said = "$($set.unknown) access package polic$(if ($set.unknown -eq 1) { 'y does' } else { 'ies do' }) not say $($set.what) (gov-02-assignment-policies.json)"
            if ($set.rows.Count -eq 0) { $notEvaluated[$set.id] = "$said. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." } else { $notes[$set.id] = "Judged on the others; $said." }
        }
    }

    # GV-022 (Zero Trust 21877): every guest has a sponsor. Read a row at a time; a guest whose sponsors Graph did not send
    # could have one or not.
    $sponsor = @{ guests = 0; none = 0; unknown = 0 }; $unsponsored = [System.Collections.Generic.List[object]]::new()
    $haveSponsors = Read-PostureEvidenceRow -Folder $Evidence -Name '06-guest-sponsors' -OnRow {
        param($r)
        $sponsor.guests++; $n = Get-PostureNumber $r 'SponsorCount'
        if ($null -eq $n) { $sponsor.unknown++; return }
        if ($n -gt 0) { return }
        $sponsor.none++
        if ($unsponsored.Count -lt 500) { $unsponsored.Add([ordered]@{ name = [string](Get-PostureValue $r 'UserPrincipalName'); detail = 'guest with no sponsor' }) }
    }
    if (-not $haveSponsors) { & $missing @('GV-022') '06-guest-sponsors' 'User.Read.All' }
    else {
        $facts.guestsRead = $sponsor.guests
        $facts.guestsWithoutSponsor = $(if ($sponsor.none -gt 0 -or $sponsor.unknown -eq 0) { $sponsor.none } else { $null })
        $affected.guestsWithoutSponsor = @($unsponsored); $affectedCounts.guestsWithoutSponsor = $sponsor.none
        if ($sponsor.unknown -gt 0) {
            $said = "$(Format-PostureCount $sponsor.unknown 'guest' 'guests') came back without their sponsors (06-guest-sponsors.json)"
            if ($sponsor.none -eq 0) { $notEvaluated['GV-022'] = "$said. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." } else { $notes['GV-022'] = "Judged on the others; $said." }
        }
    }

    # Access package upkeep (Maester's MT.1107, MT.1109 and MT.1110): no package, catalog or policy names a group that is
    # gone (GV-015), the approvers a policy names can answer (GV-016), and no catalog holds a resource that none of its
    # packages hands out (GV-017). The approvers are a row per policy, with counts; the resources are one document with
    # the packages and the catalogs. A part that was not read leaves the answer open unless another part already fails.
    $again = "Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))."
    $gonePlaces = [System.Collections.Generic.List[object]]::new(); $goneUnknown = 0
    $broken = [System.Collections.Generic.List[object]]::new(); $brokenState = @{ unknown = 0; required = 0; goneUnknown = 0 }
    $haveApprovers = Read-PostureEvidenceJsonRow -Folder $Evidence -Name 'gov-02-package-approvers' -OnRow {
        param($p)
        $package = [string](Get-PostureValue $p 'AccessPackageName'); $name = "$(if ($package) { "$package`: " })$([string](Get-PostureValue $p 'PolicyName'))"
        $n = @{
            bare = Get-PostureNumber $p 'StagesWithoutApprover'; noId = Get-PostureNumber $p 'WithoutId'; gone = Get-PostureNumber $p 'PeopleGone'; off = Get-PostureNumber $p 'PeopleOff'
            lostGroups = Get-PostureNumber $p 'GroupsGone'; hollow = Get-PostureNumber $p 'GroupsEmpty'; unread = Get-PostureNumber $p 'NotRead'; steps = Get-PostureNumber $p 'Stages'
        }
        if ($n.lostGroups -gt 0) { $gonePlaces.Add([ordered]@{ name = $name; detail = (Format-PostureCount $n.lostGroups 'approver group no longer exists' 'approver groups no longer exist') }) }
        elseif ($null -eq $n.lostGroups -or $null -eq $n.unread -or $n.unread -gt 0) { $brokenState.goneUnknown++ }
        # Only a policy that asks for approval is held up by its approvers.
        $required = Get-PostureValue $p 'ApprovalRequired'
        if ($required -is [bool] -and -not $required) { return }
        if ($required -is [bool]) { $brokenState.required++ }
        $why = @(
            $(if ($n.steps -eq 0 -and $null -ne $n.steps) { 'approval is required and no stage is set' })
            $(if ($n.bare -gt 0) { Format-PostureCount $n.bare 'stage with no approver' 'stages with no approver' })
            $(if ($n.noId -gt 0) { Format-PostureCount $n.noId 'approver with no id' 'approvers with no id' })
            $(if ($n.gone -gt 0) { Format-PostureCount $n.gone 'approver no longer exists' 'approvers no longer exist' })
            $(if ($n.off -gt 0) { Format-PostureCount $n.off 'approver with a disabled account' 'approvers with a disabled account' })
            $(if ($n.lostGroups -gt 0) { Format-PostureCount $n.lostGroups 'approver group no longer exists' 'approver groups no longer exist' })
            $(if ($n.hollow -gt 0) { Format-PostureCount $n.hollow 'approver group with no members' 'approver groups with no members' })
        ) | Where-Object { $_ }
        if (@($why).Count -gt 0 -and $required -is [bool]) { $broken.Add([ordered]@{ name = $name; detail = (@($why) -join ', ') }); return }
        if ($required -isnot [bool] -or @($n.get_Values() | Where-Object { $null -eq $_ }).Count -gt 0 -or $n.unread -gt 0) { $brokenState.unknown++ }
    }
    if (-not $haveApprovers) { & $missing @('GV-015', 'GV-016') 'gov-02-package-approvers' 'EntitlementManagement.Read.All' }
    else {
        $facts.packagePoliciesWithApproval = $brokenState.required
        $facts.packagePoliciesWithBrokenApproval = $broken.Count
        $affected.packagePoliciesWithBrokenApproval = @($broken | Sort-Object { $_.name })
        if ($brokenState.unknown -gt 0) {
            $said = "$($brokenState.unknown) access package polic$(if ($brokenState.unknown -eq 1) { 'y does' } else { 'ies do' }) not say whether approval is required, or name an approver that could not be read (gov-02-package-approvers.json)"
            $partial['GV-016'] = @{ note = "Judged on the others; $said."; noAnswer = "$said. $again" }
        }
    }
    $held = & $load 'gov-02-catalog-resources'
    if ($null -eq $held) { & $missing @('GV-015', 'GV-017') 'gov-02-catalog-resources' 'EntitlementManagement.Read.All' }
    elseif (-not (Test-PostureValuePresent $held 'Packages') -or -not (Test-PostureValuePresent $held 'Catalogs')) { foreach ($id in 'GV-015', 'GV-017') { $notEvaluated[$id] = "gov-02-catalog-resources.json does not say what the access packages or the catalogs hold. $again" } }
    else {
        $packageRows = @(& $rows (Get-PostureValue $held 'Packages')); $catalogRows = @(& $rows (Get-PostureValue $held 'Catalogs'))
        $readWhole = { param($o) (Get-PostureValue $o 'Read') -eq $true -and (Test-PostureValuePresent $o 'Resources') }
        foreach ($set in @(@{ rows = $packageRows; kind = 'access package' }, @{ rows = $catalogRows; kind = 'catalog' })) {
            foreach ($o in $set.rows) {
                if (-not (& $readWhole $o)) { $goneUnknown++; continue }
                $gone = 0; $open = $false
                foreach ($r in @(& $rows (Get-PostureValue $o 'Resources'))) {
                    $system = [string](Get-PostureValue $r 'OriginSystem')
                    # There and empty is a resource Microsoft gave no origin id, which is no group to look for.
                    if (-not $system -or -not (Test-PostureValuePresent $r 'OriginId')) { $open = $true; continue }
                    if ($system -ne 'AadGroup' -or -not [string](Get-PostureValue $r 'OriginId')) { continue }
                    $there = Get-PostureValue $r 'GroupExists'
                    if ($there -eq $false) { $gone++ } elseif ($there -ne $true) { $open = $true }
                }
                if ($gone -gt 0) { $gonePlaces.Add([ordered]@{ name = [string](Get-PostureValue $o 'Name'); detail = "the $($set.kind) names $(Format-PostureCount $gone 'group that no longer exists' 'groups that no longer exist')" }) }
                elseif ($open) { $goneUnknown++ }
            }
        }
        # GV-017. A catalog with no package is left out, as Maester leaves it out. A resource is handed out when a package
        # of its catalog has a scope with the resource's own origin id, which is how Maester compares them. A package that
        # was not read, or does not say its catalog, could hand out any resource.
        $unplaced = @($packageRows | Where-Object { -not (& $readWhole $_) -or -not [string](Get-PostureValue $_ 'CatalogId') }).Count
        $unused = [System.Collections.Generic.List[object]]::new(); $unusedUnknown = [System.Collections.Generic.List[string]]::new()
        foreach ($c in $catalogRows) {
            $cid = [string](Get-PostureValue $c 'Id')
            $own = @($packageRows | Where-Object { $cid -and [string](Get-PostureValue $_ 'CatalogId') -eq $cid })
            if (-not $cid -or -not (& $readWhole $c)) { $unusedUnknown.Add([string](Get-PostureValue $c 'Name')); continue }
            if ($own.Count -eq 0) { continue }
            $used = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase); $vague = $unplaced -gt 0
            foreach ($p in $own) { foreach ($r in @(& $rows (Get-PostureValue $p 'Resources'))) { if (-not (Test-PostureValuePresent $r 'OriginId')) { $vague = $true } else { $null = $used.Add([string](Get-PostureValue $r 'OriginId')) } } }
            foreach ($r in @(& $rows (Get-PostureValue $c 'Resources'))) {
                # There and empty is a resource with no origin id, which Maester does not judge either.
                if (-not (Test-PostureValuePresent $r 'OriginId')) { $vague = $true; continue }
                $origin = [string](Get-PostureValue $r 'OriginId')
                if (-not $origin -or $used.Contains($origin)) { continue }
                if ($vague) { $unusedUnknown.Add([string](Get-PostureValue $c 'Name')) }
                else { $unused.Add([ordered]@{ name = "$([string](Get-PostureValue $c 'Name')): $([string](Get-PostureValue $r 'DisplayName'))"; detail = "in the catalog, in none of its $(Format-PostureCount $own.Count 'access package' 'access packages')" }) }
            }
            if ($vague) { $unusedUnknown.Add([string](Get-PostureValue $c 'Name')) }
        }
        # Whether a package that says no catalog is a catalog's only one is not known either.
        if ($unplaced -gt 0 -and $catalogRows.Count -gt 0) { $unusedUnknown.Add('') }
        $facts.catalogResourcesUnused = $unused.Count
        $affected.catalogResourcesUnused = @($unused | Sort-Object { $_.name })
        # Graph lists a catalog's SharePoint sites only to a signed-in person, so a run by an application has not seen them.
        if ($unusedUnknown.Count -gt 0) {
            $said = 'what some access packages or catalogs hold could not be read whole (gov-02-catalog-resources.json)'
            $partial['GV-017'] = @{ note = "Judged on the others; $said."; noAnswer = "No unused resource among those that could be judged, but $said. $again" }
        }
        elseif ($catalogRows.Count -gt 0 -and (Get-PostureValue $held 'SharePointSitesListed') -ne $true) {
            $said = 'Microsoft lists the SharePoint sites of a catalog only to a signed-in administrator, and this run signed in as an application or does not say'
            $partial['GV-017'] = @{ note = "Judged without SharePoint sites: $said."; noAnswer = "No unused resource among the groups and applications, but $said, so there is no answer for the sites. Collect Entra as an administrator for one." }
        }
        if ($haveApprovers) {
            $facts.accessPackageGroupsGone = $gonePlaces.Count
            $affected.accessPackageGroupsGone = @($gonePlaces | Sort-Object { $_.name })
            $open = $goneUnknown + $brokenState.goneUnknown
            if ($open -gt 0) {
                $said = "$(Format-PostureCount $open 'access package, catalog or policy' 'access packages, catalogs or policies') could not be read whole (gov-02-catalog-resources.json and gov-02-package-approvers.json)"
                $partial['GV-015'] = @{ note = "Judged on the others; $said."; noAnswer = "$said. $again" }
            }
        }
    }

    # Lifecycle workflows (GV-005)
    $wf = & $load 'gov-03-lifecycle-workflows'
    if ($null -eq $wf) { & $missing @('GV-005') 'gov-03-lifecycle-workflows' 'LifecycleWorkflows.Read.All' }
    else {
        $enabled = @(& $rows $wf | Where-Object { (Get-PostureValue $_ 'IsEnabled') -eq $true })
        $wfKnown = Test-PostureRowValue @(& $rows $wf) 'IsEnabled', 'Category'
        $facts.lifecycleWorkflowsEnabled = $(if ($wfKnown) { $enabled.Count } else { $null })
        $facts.joinerWorkflow = $(if ($wfKnown) { @($enabled | Where-Object { [string](Get-PostureValue $_ 'Category') -match '(?i)joiner' }).Count -gt 0 } else { $null })
        $facts.leaverWorkflow = $(if ($wfKnown) { @($enabled | Where-Object { [string](Get-PostureValue $_ 'Category') -match '(?i)leaver' }).Count -gt 0 } else { $null })
    }

    # Dynamic groups on the ended memberOf preview (GV-014). Microsoft ended it on November 3, 2026: a group with a
    # user.memberOf or device.memberOf rule stopped updating, unless it was moved to MemberOf Next, which keeps the
    # rule and sets the group's priority to Standard. Microsoft says High is the default, but documents on no beta group
    # page the property or the permission that reads it (verify), so a priority that came back null is not taken for the
    # default until that is seen live: it is as unknown as one that is not there.
    $memberOf = & $load '07-groups-memberof'
    if ($null -eq $memberOf) { & $missing @('GV-014') '07-groups-memberof' 'Directory.Read.All' }
    else {
        $memberOfRows = @(& $rows $memberOf)
        $unsaid = @($memberOfRows | Where-Object { -not [string](Get-PostureValue $_ 'DynamicMembershipPriority') })
        $ended = @($memberOfRows | Where-Object { [string](Get-PostureValue $_ 'DynamicMembershipPriority') -notin '', 'Standard' })
        $facts.memberOfGroups = $memberOfRows.Count
        $facts.memberOfGroupsNotMoved = $ended.Count
        $affected.memberOfGroupsNotMoved = @($ended | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'DisplayName'); detail = "uses a memberOf rule, priority $([string](Get-PostureValue $_ 'DynamicMembershipPriority'))" } } | Sort-Object { $_.name })
        if ($unsaid.Count -gt 0) {
            $said = "$($unsaid.Count) of the $($memberOfRows.Count) groups with a memberOf rule came back without a priority, or with an empty one (07-groups-memberof.json). The property is not documented in Microsoft's reference for a group, so an empty one is not read as the default"
            $partial['GV-014'] = @{ note = "Judged on the groups that have one. $said."; noAnswer = "$said, and whether those groups still update is not known. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        }
    }

    # Dynamic groups whose rule processing failed (GV-023, Maester MT.1265). Until the error is fixed the group's
    # membership no longer follows its rule: someone who should have left keeps what it grants. Only a group whose
    # processing is on has a status; a paused one is not judged, as Maester leaves it out. Microsoft's status is one of
    # NotStarted, Running, Failed and Succeeded (Graph beta, membershipRuleProcessingStatus). A group with processing on
    # and no status, or one that does not say whether processing is on, could be the one that failed. Read a row at a time.
    $dynamicState = @{ on = 0; unsaid = 0 }; $dynamicFailed = [System.Collections.Generic.List[object]]::new()
    $haveDynamic = Read-PostureEvidenceRow -Folder $Evidence -Name '07-groups-dynamic-status' -OnRow {
        param($_row)
        $state = [string](Get-PostureValue $_row 'ProcessingState')
        if (-not $state) { $dynamicState.unsaid++; return }
        if ($state -ne 'On') { return }
        $dynamicState.on++
        $status = [string](Get-PostureValue $_row 'Status')
        if (-not $status) { $dynamicState.unsaid++ }
        elseif ($status -eq 'Failed') {
            $message = [string](Get-PostureValue $_row 'ErrorMessage')
            $dynamicFailed.Add([ordered]@{ name = [string](Get-PostureValue $_row 'DisplayName'); detail = $(if ($message) { "rule processing failed: $(if ($message.Length -gt 300) { $message.Substring(0, 300) + '...' } else { $message })" } else { 'rule processing failed; Microsoft gave no error message' }) })
        }
    }
    if (-not $haveDynamic) { & $missing @('GV-023') '07-groups-dynamic-status' 'Directory.Read.All' }
    else {
        $facts.dynamicGroupsProcessingFailed = $dynamicFailed.Count
        $affected.dynamicGroupsProcessingFailed = @($dynamicFailed | Sort-Object { $_.name })
        if ($dynamicState.unsaid -gt 0) {
            $said = "$(Format-PostureCount $dynamicState.unsaid 'dynamic group in 07-groups-dynamic-status.json does not say whether its processing is on, or has it on and came back' 'dynamic groups in 07-groups-dynamic-status.json do not say whether their processing is on, or have it on and came back') without a status"
            $partial['GV-023'] = @{ note = "Judged on the groups that say. $said."; noAnswer = "$said, so whether their membership still follows their rule is not known. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        }
        elseif ($dynamicState.on -eq 0) { $notApplicable['GV-023'] = 'No dynamic group has its rule processing on.' }
    }

    # PIM for Groups (GV-006)
    $pim = & $load 'gov-04-pim-groups-summary'
    # Counted a row at a time from the group list.
    $assignable = @{ n = 0; vague = 0 }
    $haveGroups = Read-PostureEvidenceRow -Folder $Evidence -Name '07-groups' -OnRow { param($_row) if (-not (Test-PostureRowValue $_row 'IsAssignableToRole')) { $assignable.vague++ } elseif (Test-PostureTrue (Get-PostureValue $_row 'IsAssignableToRole')) { $assignable.n++ } }
    if (-not $haveGroups) { & $missing @('GV-006') '07-groups' 'Directory.Read.All' }
    elseif ($null -eq $pim) { & $missing @('GV-006') 'gov-04-pim-groups-summary' 'PrivilegedEligibilitySchedule.Read.AzureADGroup' }
    else {
        $facts.roleAssignableGroups = $(if ($assignable.vague -eq 0) { $assignable.n } else { $null })
        $facts.pimManagedGroups = Get-PostureNumber $pim 'Groups'
        $facts.pimEligibleGroupAssignments = Get-PostureNumber $pim 'EligibleAssignments'
        # GV-006 asks it of each group that gives someone a role for good: assigned to the group, with members who hold it
        # now (04-role-holders). A group eligible for a role, whose members activate it, and a group nobody is a member of
        # make nobody a permanent administrator. A group is under PIM when someone is eligible to become a member of it
        # (gov-04-pim-groups); owning it does not make a membership eligible. Members still permanent in such a group are
        # ID-002's. A group whose only members are the break-glass accounts is left out, as ID-002 leaves them out.
        # How many groups the eligibility read covered: the collector's count, or 100 for evidence from before it
        # read them all. Groups it never asked about are not groups without PIM.
        $facts.roleGroupsWithoutPim = $null
        $groupsRead = $(if ($null -ne (& $v $pim 'GroupsRead')) { [int](& $v $pim 'GroupsRead') } else { [Math]::Min(100, $assignable.n) })
        $again = "Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))."
        $pimRows = & $load 'gov-04-pim-groups'
        $roleHolders = Get-PostureRoleHolder -Folder $Evidence
        if ($assignable.vague -eq 0 -and $assignable.n -eq 0) { $facts.roleGroupsWithoutPim = 0 }
        elseif ($assignable.vague -gt 0) { $notEvaluated['GV-006'] = "07-groups does not say of $(Format-PostureCount $assignable.vague 'group whether it' 'groups whether they') can be assigned a role. $again" }
        elseif ($null -eq $pimRows) { & $missing @('GV-006') 'gov-04-pim-groups' 'PrivilegedEligibilitySchedule.Read.AzureADGroup' }
        elseif ($roleHolders.source -ne 'holders') { $notEvaluated['GV-006'] = "04-role-holders.json was not collected, so which groups give people a role is not known. $again" }
        else {
            $emergency = @($OrgProfile['breakGlass'] | Where-Object { $_ })
            $isEmergency = { param($Person) if ($emergency.Count -gt 0) { $Person.upn -in $emergency -or $Person.name -in $emergency } else { "$($Person.upn) $($Person.name)" -match '(?i)break.?glass|emergency' } }
            $giving = [ordered]@{}; $nameless = 0
            foreach ($person in $roleHolders.people.get_Values()) {
                if (& $isEmergency $person) { continue }
                foreach ($r in $person.roles) {
                    if ($r.held -ne 'Group' -or $r.assignmentType -eq 'Activated') { continue }
                    if (-not $r.groupId) { $nameless++; continue }
                    if (-not $giving.Contains([string]$r.groupId)) { $giving[[string]$r.groupId] = @{ name = [string]$r.groupName; roles = [System.Collections.Generic.SortedSet[string]]::new(); people = [System.Collections.Generic.HashSet[string]]::new() } }
                    $null = $giving[[string]$r.groupId].roles.Add([string]$r.role); $null = $giving[[string]$r.groupId].people.Add([string]$person.upn)
                }
            }
            $underPim = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($r in @(& $rows $pimRows | Where-Object { [string](Get-PostureValue $_ 'AccessId') -eq 'member' })) { $null = $underPim.Add([string](Get-PostureValue $r 'GroupId')) }
            $bare = @($giving.get_Keys() | Where-Object { -not $underPim.Contains($_) })
            $affected.roleGroupsWithoutPim = @($bare | ForEach-Object { [ordered]@{ name = $(if ($giving[$_].name) { $giving[$_].name } else { $_ }); detail = "gives $(Format-PostureCount $giving[$_].people.Count 'member' 'members') $(@($giving[$_].roles) -join ', ') for good, and nobody is eligible for its membership" } })
            $facts.roleGroupsWithoutPim = $bare.Count
            # A group not asked about, or a row that does not say its group, could be the one that answers; a group whose
            # members were not read, or whose name a row leaves out, could be one more without PIM.
            $unsaid = (Test-PostureRowValue @(& $rows $pimRows) 'GroupId', 'AccessId') -eq $false
            $memberGap = @(@(Get-PostureRoleHolderGap -Holder $roleHolders -Standing) + @($(if ($nameless -gt 0) { "$(Format-PostureCount $nameless 'row of 04-role-holders.json does not' 'rows of 04-role-holders.json do not') say which group gives the role" })) | Where-Object { $_ }) -join '; '
            if ($bare.Count -gt 0 -and $groupsRead -lt $assignable.n) { $facts.roleGroupsWithoutPim = $null; $notEvaluated['GV-006'] = "No PIM for Groups on $(Format-PostureCount $bare.Count 'group that gives' 'groups that give') a role, among the $groupsRead role-assignable groups that were read; the other $(Format-PostureCount ($assignable.n - $groupsRead) 'was' 'were') not read. $again" }
            elseif ($bare.Count -gt 0 -and $unsaid) { $facts.roleGroupsWithoutPim = $null; $notEvaluated['GV-006'] = "A row of gov-04-pim-groups.json does not say which group it is for, or whether it is for membership. $again" }
            elseif ($bare.Count -gt 0 -and $memberGap) { $notes['GV-006'] = "Judged on the groups that were read; $memberGap." }
            elseif ($memberGap) { $facts.roleGroupsWithoutPim = $null; $notEvaluated['GV-006'] = "No group without PIM among those that were read, but $memberGap. $again" }
        }
    }

    # Service principals: SSO mix (GV-007), SAML certificates (GV-008), owners (GV-010), HR connector (GV-011)
    # The list read a row at a time into a summary the other domains share (Get-PostureServicePrincipalSummary): the
    # enterprise apps and the HR connectors are its rows, and whether every row says it is listed and on.
    $sps = Get-PostureServicePrincipalSummary -Evidence $Evidence
    if ($null -eq $sps) { & $missing @('GV-007', 'GV-008', 'GV-010', 'GV-011', 'GV-012', 'GV-018') '10-service-principals' 'Directory.Read.All' }
    else {
        $apps = @($sps.enterpriseApps)
        # Which service principals are enterprise apps is only known when each says whether it is listed and on.
        $listed = $sps.listedKnown
        # Graph's preferredSingleSignOnMode is empty on an app with no single sign-on set up; not there is no answer.
        $ssoKnown = $listed -and (Test-PostureRowPresent $apps 'PreferredSingleSignOnMode')
        $facts.enterpriseApps = $(if ($listed) { $apps.Count } else { $null })
        # GV-012: applications from other organisations (not your own, not Microsoft's) that any account in the tenant
        # can sign in to, because they do not ask for an assignment.
        $openToAll = @($apps | Where-Object { (Get-PostureValue $_ 'HomeTenantApp') -ne $true -and [string](Get-PostureValue $_ 'AppOwnerOrganizationId') -ne 'f8cdef31-a31e-4b4a-93e4-5f571e91255a' -and (Get-PostureValue $_ 'AppRoleAssignmentRequired') -ne $true })
        $facts.thirdPartyAppsOpenToAll = $(if ($listed -and (Test-PostureRowValue $apps 'HomeTenantApp', 'AppRoleAssignmentRequired') -and (Test-PostureRowPresent $apps 'AppOwnerOrganizationId')) { $openToAll.Count } else { $null })
        $affected.thirdPartyAppsOpenToAll = @($openToAll | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'DisplayName'); detail = 'any account in the tenant can sign in to it' } })
        # GV-018 (Zero Trust 21869): an application that is on, has single sign-on set up, asks for no assignment and does not
        # provision accounts for a chosen set either. Microsoft's own applications count where they have single sign-on set
        # up, as Microsoft's test counts them. 10-app-provisioning has a row for each such application: its provisioning
        # jobs and how many have a mapping without a scope; an application it does not answer for is unknown.
        $openSso = @($sps.openSso); $unscoped = [System.Collections.Generic.List[object]]::new(); $provisioningUnknown = 0
        $provisioning = $(if ($openSso.Count -gt 0) { Find-PostureEvidenceRow -Folder $Evidence -Name '10-app-provisioning' -Key 'Id' -Value @($openSso | ForEach-Object { [string](Get-PostureValue $_ 'Id') } | Where-Object { $_ }) })
        foreach ($app in $openSso) {
            $id = [string](Get-PostureValue $app 'Id')
            $row = $(if ($null -ne $provisioning -and $id -and $provisioning.ContainsKey($id)) { $provisioning[$id] })
            $jobs = Get-PostureNumber $row 'Jobs'; $wide = Get-PostureNumber $row 'UnscopedJobs'
            if ($jobs -eq 0 -and $null -ne $jobs) { $unscoped.Add([ordered]@{ name = [string](Get-PostureValue $app 'DisplayName'); detail = 'asks for no assignment and has no provisioning job' }) }
            elseif ($wide -gt 0) { $unscoped.Add([ordered]@{ name = [string](Get-PostureValue $app 'DisplayName'); detail = "asks for no assignment; $(Format-PostureCount $wide 'provisioning job' 'provisioning jobs') without a scope" }) }
            elseif ($null -eq $jobs -or $null -eq $wide) { $provisioningUnknown++ }
        }
        $facts.ssoAppsOpenToAll = $(if ($unscoped.Count -gt 0 -or ($provisioningUnknown -eq 0 -and $sps.openSsoUnknown -eq 0)) { $unscoped.Count } else { $null })
        $affected.ssoAppsOpenToAll = @($unscoped | Sort-Object { $_.name })
        $ssoGap = @($(if ($provisioningUnknown -gt 0) { "the provisioning of $(Format-PostureCount $provisioningUnknown 'application with single sign-on that asks' 'applications with single sign-on that ask') for no assignment was not read (10-app-provisioning.json; needs Synchronization.Read.All)" }),
            $(if ($sps.openSsoUnknown -gt 0) { "$(Format-PostureCount $sps.openSsoUnknown 'service principal does not say whether it has single sign-on, is on or asks' 'service principals do not say whether they have single sign-on, are on or ask') for an assignment" })) | Where-Object { $_ }
        if (@($ssoGap).Count -gt 0 -and $unscoped.Count -eq 0) { $notEvaluated['GV-018'] = "None is open to all among the applications that were read, but $(@($ssoGap) -join '; '). Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        elseif (@($ssoGap).Count -gt 0) { $notes['GV-018'] = "Judged on the applications that were read; $(@($ssoGap) -join '; ')." }
        $byMode = @{}
        foreach ($a in $apps) { $m = [string](Get-PostureValue $a 'PreferredSingleSignOnMode'); if (-not $m) { $m = 'none' }; $byMode[$m] = 1 + $(if ($byMode.ContainsKey($m)) { $byMode[$m] } else { 0 }) }
        $facts.ssoByMode = [ordered]@{}; foreach ($k in ($byMode.Keys | Sort-Object)) { $facts.ssoByMode[$k] = $byMode[$k] }
        $federated = @($apps | Where-Object { [string](Get-PostureValue $_ 'PreferredSingleSignOnMode') -in @('saml', 'oidc') }).Count
        $password = @($apps | Where-Object { [string](Get-PostureValue $_ 'PreferredSingleSignOnMode') -eq 'password' })
        $facts.ssoFederatedApps = $(if ($ssoKnown) { $federated } else { $null })
        $facts.ssoPasswordApps = $(if ($ssoKnown) { $password.Count } else { $null })
        $facts.passwordSsoPct = $(if ($ssoKnown) { & $pct $password.Count ($federated + $password.Count) } else { $null })
        $affected.passwordSsoApps = @($password | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'DisplayName'); detail = 'password-based single sign-on' } })

        $warn = $AsOf.AddDays([int]$t.samlCertWarningDays)
        # Only applications signed in through SAML: every service principal can carry a Verify key, including first-party and retired apps.
        $expiring = @($apps | Where-Object { [string](Get-PostureValue $_ 'PreferredSingleSignOnMode') -eq 'saml' -and (Get-PostureValue $_ 'SamlCertExpiry') } | Where-Object { $d = ConvertTo-PostureUtcDateTime (Get-PostureValue $_ 'SamlCertExpiry'); $d -and $d -lt $warn })
        $facts.samlCertsExpiringSoon = $(if ($ssoKnown -and (Test-PostureRowPresent @($apps | Where-Object { [string](Get-PostureValue $_ 'PreferredSingleSignOnMode') -eq 'saml' }) 'SamlCertExpiry')) { $expiring.Count } else { $null })
        $affected.samlCertsExpiringSoon = @($expiring | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'DisplayName'); detail = "SAML signing certificate expires $((ConvertTo-PostureUtcDateTime (Get-PostureValue $_ 'SamlCertExpiry')).ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture))" } })

        if (@($apps | Where-Object { $_.Contains('OwnerCount') }).Count -eq 0 -and $apps.Count -gt 0) { $notEvaluated['GV-010'] = "10-service-principals.json does not say how many owners any application has: it predates the owner count, or Graph sent the service principals without their owners. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        elseif (-not $listed -or @($apps | Where-Object { $null -eq (Get-PostureNumber $_ 'OwnerCount') }).Count -gt 0) { $notEvaluated['GV-010'] = "A service principal in 10-service-principals.json does not say whether it is an enterprise app, whether it is on, or how many owners it has, as a number (Graph may have sent it without its owners). Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        else {
            $ownerless = @($apps | Where-Object { (Get-PostureNumber $_ 'OwnerCount') -lt [int]$t.minimumApplicationOwners } | Sort-Object { Get-PostureNumber $_ 'OwnerCount' })
            $facts.enterpriseAppsWithFewerThanTwoOwners = $ownerless.Count
            $affected.enterpriseAppsWithFewerThanTwoOwners = @($ownerless | ForEach-Object { $n = Get-PostureNumber $_ 'OwnerCount'; [ordered]@{ name = [string](Get-PostureValue $_ 'DisplayName'); detail = "enterprise application with $(if ($n -eq 0) { 'no owner' } elseif ($n -eq 1) { 'one owner' } else { "$n owners" })" } })
        }

        # (verify) HR connector detection by name (the pattern is in Get-PostureServicePrincipalSummary)
        $facts.hrProvisioningConnectors = @($sps.hrConnectors).Count
    }

    # Administrative units (GV-009)
    $aus = & $load 'gov-05-administrative-units'
    if ($null -eq $aus) { & $missing @('GV-009') 'gov-05-administrative-units' 'AdministrativeUnit.Read.All' }
    else { $facts.administrativeUnits = @(& $rows $aus).Count }

    return @{ available = $true; facts = $facts; affected = $affected; affectedCounts = $affectedCounts; notEvaluated = $notEvaluated; notApplicable = $notApplicable; partial = $partial; notes = $notes; evidence = @('06-users-summary.json', '10-service-principals.json') }
}
