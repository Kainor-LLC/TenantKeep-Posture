# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-PostureCaFact {
    <#
    .SYNOPSIS
        Fact provider for the Conditional Access domain (spec 4.3). Reads an Export-PostureCaSnapshot folder.
    .DESCRIPTION
        Called once per run by the check engine. Returns facts (numbers, booleans, lists) that the checks/ca.json pass
        expressions compare against thresholds, plus the affected-object lists behind them. Thresholds read:
        maxExclusionGroupMembers, reportOnlyMaxDays, disabledMaxDays, namePattern, registrationControl,
        maxGuestSessionHours, maxAdminSessionHours, adminRoleList, riskPolicyControl,
        compliantDeviceScope, policyExclusions, agentRiskPolicyWhen. Profile read: breakGlass (UPNs or display names),
        platforms, licenses, thresholds.namePattern. Also read: 01-subscribed-skus, for CA-031 under agentRiskPolicyWhen licensed and for CA-040 when the profile names no licence,
        04-role-assignments-active, 04-role-assignments-pim-eligible and 04-role-assignments-summary, for the
        directory sync accounts, 02-authentication-methods-policy, for CA-004, and 06-users-breakglass-candidates, for
        the ids of the emergency accounts the profile names.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [string] $Evidence,
        [Parameter()] [System.Collections.IDictionary] $OrgProfile = @{},
        [Parameter()] [System.Collections.IDictionary] $Thresholds = @{},
        # For the provider's own use (below): read every policy in a state it does not know as in this state.
        [Parameter(DontShow)] [ValidateSet('enabled', 'disabled', 'enabledForReportingButNotEnforced')] [string] $UnknownStateAs
    )

    $ErrorActionPreference = 'Stop'

    # The snapshot is seven files that belong together. None of them, or no policies: no snapshot. Some of them: an
    # incomplete one, named file by file. The reason never carries the folder's path: it is read by people elsewhere.
    $required = 'policies', 'named-locations', 'auth-strengths', 'auth-context', 'resolved-names', 'group-scope', 'metadata'
    $absent = @($required | Where-Object { -not (Test-Path -LiteralPath (Join-Path $Evidence "$_.json")) })
    if ($absent -contains 'policies' -or $absent.Count -eq $required.Count) {
        return @{ available = $false; reason = 'No Conditional Access snapshot in the run folder (Start-PostureRun takes one, or Export-PostureCaSnapshot).' }
    }
    if ($absent.Count -gt 0) {
        return @{ available = $false; reason = "The Conditional Access snapshot is incomplete: $(@($absent | ForEach-Object { "$_.json" }) -join ', ') missing. Take it again ($(Get-PostureResumeCommand -Collector Entra), or Export-PostureCaSnapshot)." }
    }
    # A snapshot whose files do not say what they are is no snapshot: no answer, never a provider that fails.
    try { $snap = Import-PostureCaSnapshot -Path $Evidence }
    catch {
        Write-Verbose "Import-PostureCaSnapshot: $($_.Exception.Message)"
        return @{ available = $false; reason = "The Conditional Access snapshot could not be read as one: its metadata.json does not say it is a Conditional Access snapshot. Take it again ($(Get-PostureResumeCommand -Collector Entra), or Export-PostureCaSnapshot)." }
    }
    # A policy that does not say its id, name or state, a named location its id or kind (or, for an IP range,
    # whether it is trusted: a country location has no such property), a group its id, or the snapshot when it was
    # taken, cannot be read: nothing is judged. The rest of a policy is read as Graph sends it, where a part that is
    # not there is not set up (ConvertTo-PostureCaPolicyModel).
    # A policies file saved as Graph's page ({ value = [...] }) holds its policies under value.
    $listed = @($snap.Policies | ForEach-Object { if ($_ -is [System.Collections.IDictionary] -and $_.Contains('value') -and -not $_.Contains('id')) { $_['value'] } else { $_ } } | Where-Object { $_ })
    $snap['Policies'] = $listed
    $vague = @($listed | Where-Object { -not (Test-PostureRowValue $_ 'id', 'displayName', 'state') })
    $locationsVague = @($snap.NamedLocations | Where-Object { -not (Test-PostureRowValue $_ 'id', '@odata.type') -or ([string](Get-PostureValue $_ '@odata.type') -match 'ipNamedLocation' -and -not (Test-PostureValuePresent $_ 'isTrusted')) })
    $scopeVague = @($snap.GroupScope.get_Values() | Where-Object { -not (Test-PostureRowValue $_ 'groupId') })
    if ($vague.Count -gt 0 -or $locationsVague.Count -gt 0 -or $scopeVague.Count -gt 0 -or -not (Test-PostureRowValue $snap.Metadata 'timestampUtc')) {
        return @{ available = $false; reason = "A policy, named location or group in the Conditional Access snapshot does not say its id, name or state, so the snapshot cannot be read whole. Take it again ($(Get-PostureResumeCommand -Collector Entra), or Export-PostureCaSnapshot)." }
    }
    # The states Graph gives a policy (conditionalAccessPolicy, state: enabled, disabled,
    # enabledForReportingButNotEnforced; Microsoft's v1.0 resource page, verify). A policy in any other state may be
    # in force or may not, so it is never left out quietly: the facts below leave it out, and are worked out again
    # with it in each of the three states (alternatives, at the end). An answer stands only where all agree
    # (Invoke-PostureCheckEvaluation). In those runs the policy is a copy with the state given; the file is not touched.
    $knownStates = 'enabled', 'disabled', 'enabledForReportingButNotEnforced'
    $oddState = @($listed | Where-Object { [string](Get-PostureValue $_ 'state') -notin $knownStates })
    if ($UnknownStateAs -and $oddState.Count -gt 0) {
        $listed = @(foreach ($p in $listed) {
                if ($p -notin $oddState) { $p } else { Copy-PostureRow -Row $p -Set @{ state = $UnknownStateAs } }
            })
        $snap['Policies'] = $listed
    }
    $t = @{ maxExclusionGroupMembers = 25; reportOnlyMaxDays = 90; disabledMaxDays = 90; namePattern = $null; registrationControl = 'any'; maxGuestSessionHours = 24; adminRoleList = 'microsoft'; riskPolicyControl = 'any'; compliantDeviceScope = 'office365Desktop'; agentRiskPolicyWhen = 'agents'; policyExclusions = 'microsoft'; maxAdminSessionHours = 24 }
    foreach ($k in @($Thresholds.Keys)) { $t[$k] = $Thresholds[$k] }
    $namePattern = $t.namePattern
    if (-not $namePattern -and $OrgProfile.Contains('thresholds') -and $OrgProfile.thresholds -and $OrgProfile.thresholds.Contains('namePattern')) { $namePattern = $OrgProfile.thresholds.namePattern }
    $modelParams = @{ Snapshot = $snap; ExclusionGroupThreshold = [int]$t.maxExclusionGroupMembers; ReportOnlyDays = [int]$t.reportOnlyMaxDays; DisabledDays = [int]$t.disabledMaxDays }
    if ($namePattern) { $modelParams.NamePattern = [string]$namePattern }
    $policies = @(ConvertTo-PostureCaPolicyModel @modelParams)
    $enabled = @($policies | Where-Object { $_.state -eq 'enabled' })

    # Break-glass accounts: from the profile, else any excluded user or group whose name says so. A profile entry is a
    # sign-in name or a display name; its id comes from the names the snapshot resolved and from the accounts the Entra
    # collector kept as candidates (06-users-breakglass-candidates), where either holds it.
    $bgNames = @($OrgProfile['breakGlass'] | Where-Object { $_ } | ForEach-Object { [string]$_ })
    $resolved = Get-PostureValue $snap 'ResolvedNames'
    $bgIds = @{}
    if ($bgNames.Count -gt 0) {
        foreach ($n in $bgNames) { $bgIds[$n] = [System.Collections.Generic.List[string]]::new() }
        if ($resolved -is [System.Collections.IDictionary]) {
            foreach ($id in @($resolved.get_Keys())) {
                $entry = $resolved[$id]
                if ([string](Get-PostureValue $entry 'type') -ne 'user') { continue }
                foreach ($n in $bgNames) { if ($n -eq [string](Get-PostureValue $entry 'userPrincipalName') -or $n -eq [string](Get-PostureValue $entry 'displayName')) { $bgIds[$n].Add([string]$id) } }
            }
        }
        $candidates = Read-PostureEvidenceFile -Folder $Evidence -Name '06-users-breakglass-candidates'
        foreach ($row in @($candidates | Where-Object { $_ })) {
            $id = [string](Get-PostureValue $row 'Id')
            foreach ($n in $bgNames) { if ($id -and ($n -eq [string](Get-PostureValue $row 'UserPrincipalName') -or $n -eq [string](Get-PostureValue $row 'DisplayName')) -and $id -notin $bgIds[$n]) { $bgIds[$n].Add($id) } }
        }
    }
    $bgKnownIds = @($bgIds.get_Values() | ForEach-Object { $_ } | Sort-Object -Unique)
    # Which of these accounts a group holds. The snapshot keeps a group's size and a hash of its sorted member ids (the
    # members themselves only with -IncludeMembers), so a group made of some of the accounts and nobody else, which is
    # the dedicated group Microsoft advises, is known by its hash. $null is a group that could hold others, or them.
    $bgHashes = @{}
    if ($bgKnownIds.Count -gt 0 -and $bgKnownIds.Count -le 8) {
        for ($mask = 1; $mask -lt [int][Math]::Pow(2, $bgKnownIds.Count); $mask++) {
            $set = [System.Collections.Generic.List[string]]::new()
            for ($i = 0; $i -lt $bgKnownIds.Count; $i++) { if ($mask -band (1 -shl $i)) { $set.Add($bgKnownIds[$i]) } }
            $set.Sort([System.StringComparer]::Ordinal)
            $bgHashes[[System.Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData([System.Text.Encoding]::UTF8.GetBytes($set -join "`n"))).ToLowerInvariant()] = $set.ToArray()
        }
    }
    # @{ ids = which of the accounts it holds; only = it holds nobody else }, or $null when that is not known.
    $bgInGroup = {
        param([string] $GroupId)
        if (-not $snap.GroupScope.ContainsKey($GroupId)) { return $null }
        $scope = $snap.GroupScope[$GroupId]
        if ((Get-PostureValue $scope 'deleted') -eq $true) { return @{ ids = @(); only = $false } }
        # There only when the snapshot was taken with -IncludeMembers.
        $members = Get-PostureValue $scope 'members' -AbsentIsAnswer
        if ($null -ne $members) { $in = @($members | Where-Object { $_ } | ForEach-Object { [string](Get-PostureValue $_ 'id') }); return @{ ids = @($bgKnownIds | Where-Object { $_ -in $in }); only = $in.Count -gt 0 -and @($in | Where-Object { $_ -notin $bgKnownIds }).Count -eq 0 } }
        $count = Get-PostureValue $scope 'memberCount'
        if ($null -eq $count) { return $null }
        if ([long]$count -eq 0) { return @{ ids = @(); only = $false } }
        $hash = [string](Get-PostureValue $scope 'memberHash')
        if ($hash -and $bgHashes.ContainsKey($hash)) { return @{ ids = @($bgHashes[$hash]); only = $true } }
        # One member, and it is none of the accounts.
        if ($hash -and [long]$count -eq 1 -and $bgHashes.Count -gt 0) { return @{ ids = @(); only = $false } }
        return $null
    }
    # Under policyExclusions 'breakGlassOnly' (below) a group is taken for break-glass only when its size is known and at
    # most ten, so a large group cannot leave everyone out by its name.
    $strict = [string]$t.policyExclusions -eq 'breakGlassOnly'
    $small = { param($Ref) $scope = $(if ($snap.GroupScope.ContainsKey([string]$Ref.id)) { $snap.GroupScope[[string]$Ref.id] } else { $null }); $n = Get-PostureValue $scope 'memberCount'; $null -ne $n -and [long]$n -le 10 }
    $isBreakGlass = {
        param($Ref)
        if ($strict -and [string]$Ref.type -eq 'group' -and -not (& $small $Ref)) { return $false }
        if ($bgNames.Count -gt 0) {
            if (@($bgNames | Where-Object { $_ -eq $Ref.name -or $_ -eq (Get-PostureValue $Ref 'userPrincipalName') }).Count -gt 0 -or $Ref.id -in $bgKnownIds) { return $true }
            if ([string]$Ref.type -ne 'group') { return $false }
            $held = & $bgInGroup ([string]$Ref.id)
            return [bool]($held -and $held.only)
        }
        return ([string]$Ref.name -match '(?i)break.?glass|emergency') -or ([string](Get-PostureValue $Ref 'userPrincipalName') -match '(?i)break.?glass|emergency')
    }
    $bgFound = @{}
    foreach ($p in $policies) { foreach ($r in @($p.assignments.excludeUsers) + @($p.assignments.excludeGroups)) { if (& $isBreakGlass $r) { $bgFound[$r.id] = $r.name } } }
    $breakGlassIdentified = ($bgNames.Count -gt 0) -or ($bgFound.Count -gt 0)

    # The directory sync accounts, as CA-033 reads them below: Microsoft's templates leave them out of a policy by role,
    # and CA-033 asks for it, by role or by name, so leaving them out is never an exclusion too many.
    $syncRoleIds = @('d29b2b05-8046-44ba-8758-1e26182fcf32', 'a92aed5d-d78a-4d16-b381-09adb37eb3b0')
    $roleRows = Read-PostureEvidenceFile -Folder $Evidence -Name '04-role-assignments-active'
    $eligibleRoleRows = Read-PostureEvidenceFile -Folder $Evidence -Name '04-role-assignments-pim-eligible'
    $syncHolders = @(@(@($roleRows) + @($eligibleRoleRows) | Where-Object { $_ }) | Where-Object { [string](Get-PostureValue $_ 'RoleDefinitionId') -in $syncRoleIds -and [string](Get-PostureValue $_ 'PrincipalType') -eq 'user' } | ForEach-Object { [string](Get-PostureValue $_ 'PrincipalId') } | Where-Object { $_ } | Sort-Object -Unique)

    $has = { param($Refs, [string] $Id) [bool]@(@($Refs) | Where-Object { $_ -and $_.id -eq $Id }) }
    $allUsers = { param($p) & $has $p.assignments.includeUsers 'All' }
    $allApps = { param($p) & $has $p.targets.includeApplications 'All' }
    $office365OrAll = { param($p) (& $has $p.targets.includeApplications 'All') -or (& $has $p.targets.includeApplications 'Office365') }
    $legacyOnly = { param($p) $types = @($p.conditions.clientAppTypes); $types.Count -gt 0 -and @($types | Where-Object { $_ -notin @('exchangeActiveSync', 'other') }).Count -eq 0 }
    $blocks = { param($p) @($p.grant.builtInControls) -contains 'block' }
    $mfaLevel = { param($p) Get-PostureCaStrengthLevel -Policy $p }
    $groupsNarrow = { param($p) @(@($p.assignments.excludeGroups) | Where-Object { $null -ne $_.memberCount -and $_.memberCount -gt [int]$t.maxExclusionGroupMembers }).Count -eq 0 }
    # An excluded group whose members could not be read has no count. It is not known to be under the threshold: a
    # check that counts members judges the groups that were read, and has no answer where only that group could
    # fail it.
    $unread = { param($g) $g -is [System.Collections.IDictionary] -and $g.Contains('membersUnread') -and $g['membersUnread'] -eq $true }
    $unreadIn = { param($p) @(@($p.assignments.excludeGroups) | Where-Object { & $unread $_ }) }
    $again = "Take the snapshot again ($(Get-PostureResumeCommand -Collector Entra), or Export-PostureCaSnapshot)."
    # A count with its words, singular or plural, and the verb that agrees: & $count 2 'policy asks' 'policies ask'.
    $count = { param([int] $N, [string] $One, [string] $Many) "$N $(if ($N -eq 1) { $One } else { $Many })" }
    # What a policy for all users, or for administrators, leaves out beyond what it may, by name. thresholds.policyExclusions
    # 'microsoft' (the default) allows what Microsoft's own pages leave out: the break-glass accounts; the directory
    # sync accounts (Require MFA for all users, 2026-03-24); guests, when another policy asks the same of every kind of
    # guest (same page); Microsoft Rights Management Services (Entra configuration for encrypted content, 2026-10-26)
    # and the app Windows subscription activation uses (2026-07-15); and an app another policy for all users asks the
    # same for. 'breakGlassOnly' (CISA's baseline: ScubaGear v2.0.0 fails a policy that leaves out any user, group,
    # role, kind of guest or app the agency has not listed) allows the break-glass accounts alone, which stand for what
    # an agency would list. -Level is what the other policy has to ask; 0 takes no other policy.
    $appsMicrosoftLeavesOut = '00000012-0000-0000-c000-000000000000', '45a330b1-b1ec-4cc1-9161-9f03992aa49f'
    $guestKinds = 'internalGuest', 'b2bCollaborationGuest', 'b2bCollaborationMember', 'b2bDirectConnectUser', 'otherExternalUser', 'serviceProvider'
    # The kinds of guest a guest condition names, from any organisation; none when it names particular organisations.
    $kindsOf = {
        param($Guests)
        if ($null -eq $Guests) { return }
        $tenants = Get-PostureValue $Guests 'externalTenants' -AbsentIsAnswer
        if ($null -ne $tenants -and [string](Get-PostureValue $tenants 'membershipKind' -AbsentIsAnswer) -eq 'enumerated') { return }
        @(@(Get-PostureValue $Guests 'guestOrExternalUserTypes' -AbsentIsAnswer) -join ',' -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    }
    $everyGuest = { param($p) $kinds = @(& $kindsOf $p.assignments.includeGuestsOrExternal); (& $has $p.assignments.includeUsers 'GuestsOrExternalUsers') -or @($guestKinds | Where-Object { $_ -notin $kinds }).Count -eq 0 }
    # Guests left out, in either shape: the kinds of guest, or the older GuestsOrExternalUsers among the users.
    $leavesGuests = { param($p) $null -ne $p.assignments.excludeGuestsOrExternal -or (& $has $p.assignments.excludeUsers 'GuestsOrExternalUsers') }
    # MFA at a level, asked for and not offered beside a control that lets a sign-in through without it. "MFA or a managed
    # device" counts as MFA: it is a Microsoft template. With no operator in the snapshot it is not known ($null).
    $asksMfa = {
        param($p, [int] $Level)
        if ((& $mfaLevel $p) -lt $Level) { return $false }
        $weaker = @(@($p.grant.builtInControls | Where-Object { $_ -ne 'mfa' -and ($Level -gt 1 -or $_ -notin 'compliantDevice', 'domainJoinedDevice') }) + @($p.grant.termsOfUse) + @($p.grant.customFactors) | Where-Object { $_ })
        if ($Level -gt 1 -and @($p.grant.builtInControls) -contains 'mfa') { $weaker += 'mfa' }
        if ($weaker.Count -eq 0) { return $true }
        if (-not $p.grant.operator) { return $null }
        return [string]$p.grant.operator -eq 'AND'
    }
    $extraExcluded = {
        param($p, [int] $Level = 0)
        foreach ($r in @($p.assignments.excludeUsers)) { if ($r.id -ne 'GuestsOrExternalUsers' -and -not (& $isBreakGlass $r) -and ($strict -or $r.id -notin $syncHolders)) { $r.name } }
        foreach ($r in @($p.assignments.excludeGroups)) { if (-not (& $isBreakGlass $r)) { $r.name } }
        foreach ($r in @($p.assignments.excludeRoles)) { if ($strict -or $r.id -notin $syncRoleIds) { $r.name } }
        if (& $leavesGuests $p) {
            $asked = -not $strict -and $Level -gt 0 -and @($enabled | Where-Object { (& $everyGuest $_) -and (& $allApps $_) -and (& $asksMfa $_ $Level) -eq $true -and -not (& $leavesGuests $_) -and @(& $narrowedBy $_).Count -eq 0 -and @(& $extraExcluded $_).Count -eq 0 }).Count -gt 0
            if (-not $asked) { 'guests or external users' }
        }
        foreach ($r in @($p.targets.excludeApplications)) {
            if (-not $strict -and $r.id -in $appsMicrosoftLeavesOut) { continue }
            if (-not $strict -and $Level -gt 0 -and @($enabled | Where-Object { $_.id -ne $p.id -and (& $allUsers $_) -and (& $has $_.targets.includeApplications $r.id) -and (& $asksMfa $_ $Level) -eq $true -and @(& $narrowedBy $_).Count -eq 0 -and @(& $extraExcluded $_).Count -eq 0 }).Count -gt 0) { continue }
            "the app $($r.name)"
        }
        if ([string](Get-PostureValue $p.targets.applicationFilter 'mode' -AbsentIsAnswer) -eq 'exclude') { 'the apps its filter picks' }
    }
    # The conditions that keep a policy from applying to every sign-in, in words. A trusted location it leaves out is not
    # one of them: Microsoft's page allows it and CA-008 judges it. -Ignore names the kinds a check judges itself.
    $narrowedBy = {
        param($p, [string[]] $Ignore = @())
        $c = $p.conditions
        if ('risk' -notin $Ignore -and (@($c.signInRiskLevels).Count -gt 0 -or @($c.userRiskLevels).Count -gt 0 -or @($c.insiderRiskLevels | Where-Object { $_ }).Count -gt 0 -or @($p.grant.builtInControls | Where-Object { $_ -in 'passwordChange', 'riskRemediation' }).Count -gt 0)) { 'a risk condition' }
        if ('flow' -notin $Ignore -and [string](Get-PostureValue $p.raw 'conditions.authenticationFlows.transferMethods' -AbsentIsAnswer)) { 'an authentication flow' }
        $in = @($c.includePlatforms | Where-Object { $_ })
        if ('platforms' -notin $Ignore -and (($in.Count -gt 0 -and $in -notcontains 'all') -or @($c.excludePlatforms | Where-Object { $_ }).Count -gt 0)) { 'some device platforms' }
        $at = @($c.includeLocations)
        if (($at.Count -gt 0 -and -not (& $has $at 'All')) -or ('leftPlaces' -notin $Ignore -and @($c.excludeLocations | Where-Object { $_.id -ne 'AllTrusted' -and $_.id -notin $trustedIds }).Count -gt 0)) { 'some locations' }
        $clients = @($c.clientAppTypes | Where-Object { $_ })
        if ('clients' -notin $Ignore -and $clients.Count -gt 0 -and $clients -notcontains 'all' -and -not ($clients -contains 'browser' -and $clients -contains 'mobileAppsAndDesktopClients')) { 'some client apps' }
        $mode = [string](Get-PostureValue $c.deviceFilter 'mode' -AbsentIsAnswer)
        if ($mode -eq 'include' -or ($mode -and 'excludedDevices' -notin $Ignore)) { 'some devices' }
    }
    # A block, a risk policy or a session limit that leaves out any location, trusted or not, leaves what it holds open
    # there, and no check judges that as CA-008 does for MFA. CA-001 to CA-004, CA-009, CA-018, CA-021, CA-022, CA-025
    # and CA-032 count none, CA-016 only the one exception Microsoft's page gives, and CA-036 no such policy on registering devices.
    $leavesPlaces = { param($p) @($p.conditions.excludeLocations | Where-Object { $_ }).Count -gt 0 }
    # Every location, for a session limit: none left out, and not for some alone.
    $everyPlace = { param($p) $at = @($p.conditions.includeLocations | Where-Object { $_ }); -not (& $leavesPlaces $p) -and ($at.Count -eq 0 -or (& $has $at 'All')) }
    $trustedIds = @((Get-PostureValue $snap 'NamedLocations') | Where-Object { Get-PostureValue $_ 'isTrusted' } | ForEach-Object { [string](Get-PostureValue $_ 'id') })
    # A managed device, required: not offered beside a control that lets any device in (MFA, an authentication strength,
    # terms of use, app protection). With one of those the operator must be AND; with no operator in the snapshot the
    # policy has no answer ($null). Read by CA-005, CA-017 (under managedDevice) and CA-035, from the policy as Graph
    # sent it.
    $deviceControls = 'compliantDevice', 'domainJoinedDevice'
    $deviceRequired = {
        param($policy)
        $controls = @(& $valuesAt $policy 'grantControls.builtInControls')
        if (@($controls | Where-Object { $_ -in $deviceControls }).Count -eq 0) { return $false }
        $weaker = @($controls | Where-Object { $_ -notin $deviceControls }) + @('authenticationStrength', 'termsOfUse', 'customAuthenticationFactors' | Where-Object { @(Get-PostureValue $policy "grantControls.$_" -AbsentIsAnswer | Where-Object { $_ }).Count -gt 0 })
        if ($weaker.Count -eq 0) { return $true }
        $operator = [string](Get-PostureValue $policy 'grantControls.operator')
        if (-not $operator) { return $null }
        return $operator -eq 'AND'
    }
    $valuesAt = { param($policy, [string] $path) @(Get-PostureValue $policy $path -AbsentIsAnswer | Where-Object { $_ } | ForEach-Object { [string]$_ }) }
    # Why a policy is not counted, for the affected list. Platforms and client apps are not among the reasons: policies
    # are taken together over those ($union).
    $shortOf = {
        param($p, [int] $Level)
        $out = @(& $extraExcluded $p $Level | Select-Object -Unique); $when = @(& $narrowedBy $p @('platforms', 'clients'))
        @($(if ($out.Count) { "excludes more than break-glass: $($out -join ', ')" }), $(if ($when.Count) { "applies only to $($when -join ', ')" }), $(if ((& $asksMfa $p $Level) -eq $false) { 'offers another control in place of it' }) | Where-Object { $_ }) -join '; '
    }
    # What policies leave open between them, by device platform and client app (as CA-035 takes them by platform): a
    # platform and client is held by a policy that asks for the MFA, or by a block for the same people on all resources.
    # 'otherPlatforms' is every platform with no name of its own, which only a policy for any platform reaches. Returns
    # the open ones in words; nothing when all are held.
    $signInPlatforms = [ordered]@{ windows = 'Windows'; macOS = 'macOS'; iOS = 'iOS'; android = 'Android'; linux = 'Linux'; windowsPhone = 'Windows Phone'; otherPlatforms = 'other platforms' }
    $signInClients = [ordered]@{ browser = 'browsers'; mobileAppsAndDesktopClients = 'mobile apps and desktop clients' }
    $union = {
        param([object[]] $Set)
        foreach ($client in @($signInClients.get_Keys())) {
            $open = @(foreach ($platform in @($signInPlatforms.get_Keys())) {
                    $held = @($Set | Where-Object {
                            $in = @($_.conditions.includePlatforms | Where-Object { $_ }); $not = @($_.conditions.excludePlatforms | Where-Object { $_ }); $types = @($_.conditions.clientAppTypes | Where-Object { $_ })
                            ($in.Count -eq 0 -or $in -contains 'all' -or $in -contains $platform) -and $not -notcontains $platform -and $not -notcontains 'all' -and ($types.Count -eq 0 -or $types -contains 'all' -or $types -contains $client)
                        }).Count -gt 0
                    if (-not $held) { $signInPlatforms[$platform] }
                })
            if ($open.Count -gt 0) { "$($signInClients[$client]) on $(if ($open.Count -eq $signInPlatforms.Count) { 'every platform' } else { $open -join ', ' })" }
        }
    }
    $label = { param($p, [string] $detail) [ordered]@{ name = $p.name; id = $p.id; detail = $detail } }

    $facts = [ordered]@{}
    $affected = [ordered]@{}
    $notEvaluated = @{}; $notApplicable = @{}; $notes = @{}

    # CA-001 legacy auth: both legacy client types, Exchange ActiveSync and Other clients, blocked for all users and
    # all cloud apps, by one policy or two. A block on one type leaves the other signing in with a password alone,
    # which is what Maester's MT.1009 (other clients) and MT.1010 (Exchange ActiveSync) each fail (verify that both
    # also ask for all cloud apps, as the remediation does).
    $legacyTypes = @{ exchangeActiveSync = 'Exchange ActiveSync clients'; other = 'Other clients' }
    # Microsoft's page lets the accounts that still need legacy authentication be left out, so people and small groups
    # may be, up to the threshold; a role, guests, an app or a larger number may not, nor may a condition narrow the block.
    $legacyBlock = @($enabled | Where-Object { (& $blocks $_) -and (& $legacyOnly $_) -and (& $allUsers $_) -and (& $allApps $_) })
    $legacyWide = {
        param($p)
        if (@(& $narrowedBy $p @('clients')).Count -gt 0) { return "applies only to $(@(& $narrowedBy $p @('clients')) -join ', ')" }
        if (& $leavesPlaces $p) { return 'leaves out some locations' }
        $out = @(& $extraExcluded $p)
        if (-not $strict) {
            $people = @(@($p.assignments.excludeUsers) | Where-Object { $_.id -ne 'GuestsOrExternalUsers' -and -not (& $isBreakGlass $_) -and $_.id -notin $syncHolders })
            if ($people.Count -gt [int]$t.maxExclusionGroupMembers) { return "excludes $($people.Count) accounts, over the threshold" }
            $allowed = @(@($p.assignments.excludeUsers) + @($p.assignments.excludeGroups) | Where-Object { $_.id -ne 'GuestsOrExternalUsers' } | ForEach-Object { $_.name })
            $out = @($out | Where-Object { $_ -notin $allowed })
        }
        if ($out.Count -gt 0) { return "excludes $($out -join ', ')" }
        if (-not (& $groupsNarrow $p)) { return 'excludes a group over the threshold' }
    }
    $legacyCounted = @($legacyBlock | Where-Object { -not (& $legacyWide $_) -and @(& $unreadIn $_).Count -eq 0 })
    $facts.legacyAuthBlockPolicies = $legacyCounted.Count
    $legacyOpen = @($legacyTypes.get_Keys() | Where-Object { $type = $_; @($legacyCounted | Where-Object { @($_.conditions.clientAppTypes) -contains $type }).Count -eq 0 } | Sort-Object)
    $facts.legacyAuthClientTypesOpen = $legacyOpen.Count
    $affected.legacyAuthGaps = @(@($legacyOpen | ForEach-Object { [ordered]@{ name = $legacyTypes[$_]; detail = 'no enabled policy blocks this legacy client type for all users and all cloud apps' } }) +
        @(if ($legacyOpen.Count -gt 0) { $legacyBlock | ForEach-Object { $why = & $legacyWide $_; if ($why) { & $label $_ "blocks legacy auth but $why" } } }))
    $legacyUnknown = @($legacyBlock | Where-Object { -not (& $legacyWide $_) -and @(& $unreadIn $_).Count -gt 0 })
    $unknownTypes = @($legacyUnknown | ForEach-Object { @($_.conditions.clientAppTypes) })
    if ($legacyOpen.Count -gt 0 -and @($legacyOpen | Where-Object { $_ -notin $unknownTypes }).Count -eq 0) {
        $names = @($legacyUnknown | ForEach-Object { & $unreadIn $_ } | ForEach-Object { [string]$_.name } | Sort-Object -Unique)
        $notEvaluated['CA-001'] = "Legacy authentication is blocked by $(& $count $legacyUnknown.Count 'policy that excludes' 'policies that exclude') a group whose members could not be read ($($names -join ', ')), so whether the exclusions stay under the threshold is not known. $again"
    }

    # CA-002 MFA for all users: asked of every user at every sign-in to every resource, by one enabled policy or by
    # several that share out the device platforms or the client apps, with a block on the rest at most. A policy that
    # acts on risk asks nobody for MFA at an ordinary sign-in (Maester's MT.1006, MT.1007 and MT.1016 drop it too).
    # CA-032 is the same at phishing-resistant strength (CISA's MS.AAD.3.1).
    $blockShape = @($enabled | Where-Object { (& $allUsers $_) -and (& $allApps $_) -and (& $blocks $_) -and @(& $extraExcluded $_).Count -eq 0 -and @(& $narrowedBy $_ @('platforms', 'clients')).Count -eq 0 })
    $blockers = @($blockShape | Where-Object { -not (& $leavesPlaces $_) })
    foreach ($want in @(@{ id = 'CA-002'; level = 1; fact = 'mfaAllUsersPolicies'; list = 'mfaAllUsersWithExtraExclusions' }, @{ id = 'CA-032'; level = 3; fact = 'phishingResistantAllUsersPolicies'; list = 'phishingResistantAllUsersWithExclusions' })) {
        $level = [int]$want.level
        $asking = @($enabled | Where-Object { (& $allUsers $_) -and (& $allApps $_) -and (& $mfaLevel $_) -ge $level })
        $sound = @($asking | Where-Object { -not (& $shortOf $_ $level) })
        $known = @($sound | Where-Object { (& $asksMfa $_ $level) -eq $true })
        $open = @(if ($known.Count -gt 0) { & $union @($known + $blockers) } else { 'everything' })
        $facts[$want.fact] = $(if ($open.Count -eq 0) { $known.Count } else { 0 })
        if ($open.Count -gt 0 -and $sound.Count -gt $known.Count -and @(& $union @($sound + $blockers)).Count -eq 0) {
            $facts[$want.fact] = $null
            $notEvaluated[$want.id] = "$(& $count ($sound.Count - $known.Count) 'enabled policy for all users asks' 'enabled policies for all users ask') for MFA beside another control, and the snapshot does not say whether one of them is enough or all are needed (the grant's operator). $again"
        }
        # A policy on risk does what it is for: it is named only where nothing asks at every sign-in.
        $affected[$want.list] = @(@($asking | Where-Object { $open.Count -gt 0 -or @(& $narrowedBy $_) -notcontains 'a risk condition' } | ForEach-Object { $why = & $shortOf $_ $level; if ($why) { & $label $_ $why } }) +
            @(if ($known.Count -gt 0 -and $open.Count -gt 0) { foreach ($p in $known) { & $label $p "does not cover every sign-in, and no other policy does; open between them: $($open -join '; ')" }; foreach ($p in @($blockShape | Where-Object { & $leavesPlaces $_ })) { & $label $p 'blocks the rest but leaves out some locations, where it blocks nothing' } }))
    }

    # CA-003 phishing-resistant for admin roles (verify: Microsoft's recommended 14 roles). thresholds.adminRoleList
    # 'microsoft' (the default) is those fourteen; 'microsoftAndCisa' adds Hybrid Identity Administrator, which CISA's
    # baseline names among its eight highly privileged roles (MS.AAD.3.6). The other seven are in Microsoft's list.
    $adminRoles = @(@('Global Administrator', 'Application Administrator', 'Authentication Administrator', 'Billing Administrator', 'Cloud Application Administrator',
            'Conditional Access Administrator', 'Exchange Administrator', 'Helpdesk Administrator', 'Password Administrator', 'Privileged Authentication Administrator',
            'Privileged Role Administrator', 'Security Administrator', 'SharePoint Administrator', 'User Administrator') + @($(if ([string]$t.adminRoleList -eq 'microsoftAndCisa') { 'Hybrid Identity Administrator' })))
    # A policy counts when it leaves out nobody but break-glass and the directory sync accounts; for each role the
    # policies that include it are taken together as for CA-002.
    $phish = @($enabled | Where-Object { (& $allApps $_) -and -not (& $shortOf $_ 3) -and (& $mfaLevel $_) -ge 3 })
    $roleBlocks = @($enabled | Where-Object { (& $allApps $_) -and -not (& $leavesPlaces $_) -and (& $blocks $_) -and @(& $extraExcluded $_).Count -eq 0 -and @(& $narrowedBy $_ @('platforms', 'clients')).Count -eq 0 })
    $roleGaps = [ordered]@{}; $rolesUnsaid = [System.Collections.Generic.List[string]]::new()
    foreach ($role in $adminRoles) {
        $for = { param([object[]] $Set) @($Set | Where-Object { (& $allUsers $_) -or @($_.assignments.includeRoles | Where-Object { $_.name -eq $role }).Count -gt 0 }) }
        $mine = @(& $for $phish); $sure = @($mine | Where-Object { (& $asksMfa $_ 3) -eq $true }); $shut = @(& $for $roleBlocks)
        $open = @(if ($sure.Count -gt 0) { & $union @($sure + $shut) } else { 'everything' })
        if ($open.Count -eq 0) { continue }
        if ($mine.Count -gt $sure.Count -and @(& $union @($mine + $shut)).Count -eq 0) { $rolesUnsaid.Add($role) }
        $roleGaps[$role] = $(if ($sure.Count -eq 0) { 'no enabled policy requires phishing-resistant MFA for this role' } else { "phishing-resistant MFA is not required for this role in $($open -join '; ')" })
    }
    $facts.adminRolesTotal = $adminRoles.Count
    $facts.adminRolesPhishingResistant = $adminRoles.Count - $roleGaps.Count
    if ($rolesUnsaid.Count -gt 0 -and $rolesUnsaid.Count -eq $roleGaps.Count) {
        $facts.adminRolesPhishingResistant = $null
        $notEvaluated['CA-003'] = "The policies for $(& $count $rolesUnsaid.Count 'administrator role' 'administrator roles') ask for phishing-resistant MFA beside another control, and the snapshot does not say whether one of them is enough or all are needed (the grant's operator). $again"
    }
    $affected.adminRolesWithoutPhishingResistant = @(foreach ($role in @($roleGaps.get_Keys())) { [ordered]@{ name = $role; detail = $roleGaps[$role] } })

    # CA-004 risk policies, as Microsoft's page sets them up (Risk policies, 2026-10-08): all users, all resources, the
    # high level, one risk to a policy. thresholds.riskPolicyControl 'any' (the default) counts one that asks for MFA,
    # risk remediation or a password change (user risk) or blocks. Who a risk policy leaves out is CA-007's question.
    # 'blockHigh' (CISA's baseline, MS.AAD.2.1 and 2.3) counts only a policy that blocks high risk for all users and
    # all apps, with nobody left out but break-glass, and one risk to a policy: a policy with both conditions applies
    # only when both are met.
    if ([string]$t.riskPolicyControl -eq 'blockHigh') {
        $blocksHigh = { param($p, [string] $Kind, [string] $Other) @($p.conditions.$Kind) -contains 'high' -and @($p.conditions.$Other).Count -eq 0 -and (& $blocks $p) -and (& $allUsers $p) -and (& $allApps $p) -and @(& $extraExcluded $p).Count -eq 0 -and -not (& $leavesPlaces $p) -and @(& $narrowedBy $p @('risk')).Count -eq 0 }
        $facts.signInRiskPolicies = @($enabled | Where-Object { & $blocksHigh $_ 'signInRiskLevels' 'userRiskLevels' }).Count
        $facts.userRiskPolicies = @($enabled | Where-Object { & $blocksHigh $_ 'userRiskLevels' 'signInRiskLevels' }).Count
    }
    else {
        # Sign-in risk: a policy for all users that acts on high risk, as Microsoft's Zero Trust Assessment (21799) reads
        # it. With no authentication method on, Microsoft counts only a block, since nobody could answer an MFA prompt.
        $onRisk = { param($p, [string] $Kind, [string] $Other) @($p.conditions.$Kind) -contains 'high' -and @($p.conditions.$Other).Count -eq 0 -and (& $allUsers $p) -and (& $allApps $p) -and -not (& $leavesPlaces $p) -and @(& $narrowedBy $p @('risk')).Count -eq 0 }
        $signInRisk = @($enabled | Where-Object { & $onRisk $_ 'signInRiskLevels' 'userRiskLevels' })
        $riskBlocks = @($signInRisk | Where-Object { & $blocks $_ })
        $riskAnswered = @($signInRisk | Where-Object { (& $mfaLevel $_) -ge 1 -or (& $blocks $_) })
        $methodPolicy = Read-PostureEvidenceFile -Folder $Evidence -Name '02-authentication-methods-policy'
        $methods = @(Get-PostureValue $methodPolicy 'authenticationMethodConfigurations' | Where-Object { $_ })
        $methodOn = $(if ($null -eq $methodPolicy -or @($methods | Where-Object { [string](Get-PostureValue $_ 'state') -eq 'enabled' }).Count -gt 0) { $true } elseif ($methods.Count -eq 0 -or -not (Test-PostureRowValue $methods 'state')) { $null } else { $false })
        $facts.signInRiskPolicies = $(if ($methodOn -eq $true) { $riskAnswered.Count } elseif ($riskBlocks.Count -gt 0 -or $methodOn -eq $false -or $riskAnswered.Count -eq 0) { $riskBlocks.Count } else { $null })
        $facts.userRiskPolicies = @($enabled | Where-Object { (& $onRisk $_ 'userRiskLevels' 'signInRiskLevels') -and ((& $mfaLevel $_) -ge 1 -or (& $blocks $_) -or @($_.grant.builtInControls | Where-Object { $_ -in 'passwordChange', 'riskRemediation' }).Count -gt 0) }).Count
        # A pass that rests on an MFA policy, with the methods policy not collected, says so.
        if ($null -eq $methodPolicy -and $riskAnswered.Count -gt 0 -and $riskBlocks.Count -eq 0 -and $facts.userRiskPolicies -gt 0) { $notes['CA-004'] = "The authentication methods policy was not read (02-authentication-methods-policy.json was not collected), so whether a method is on, without which nobody can answer an MFA prompt, is not known. The sign-in risk policy that asks for MFA is counted. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
    }

    # The risk policies that would count were it not for a location they leave out, named where the risk is open.
    $affected.riskPoliciesShort = @(foreach ($half in @('signInRiskLevels', 'userRiskLevels', 'signInRiskPolicies'), @('userRiskLevels', 'signInRiskLevels', 'userRiskPolicies')) {
            if ($facts[$half[2]] -ne 0) { continue }
            foreach ($p in @($enabled | Where-Object { @($_.conditions[$half[0]]) -contains 'high' -and @($_.conditions[$half[1]]).Count -eq 0 -and (& $allUsers $_) -and (& $allApps $_) -and (& $leavesPlaces $_) })) { & $label $p 'acts on high risk but leaves out some locations, where it does nothing' }
        })

    # CA-005 device compliance for Office 365 on the desktop platforms in scope. thresholds.compliantDeviceScope
    # 'office365Desktop' (the default) asks for Office 365 on Windows and macOS; 'allAppsAllPlatforms' (CISA's
    # baseline, MS.AAD.3.7: managed devices required for authentication) for every cloud app on every platform, one
    # requirement named 'all platforms', which a policy that leaves a platform out does not meet.
    $everywhere = [string]$t.compliantDeviceScope -eq 'allAppsAllPlatforms'
    if ($everywhere) { $platformsInScope = @('all platforms') }
    else { $platformsInScope = @($OrgProfile['platforms'] | Where-Object { $_ -in @('windows', 'macOS') }) }
    if ($platformsInScope.Count -eq 0) { $platformsInScope = @('windows', 'macOS') }
    # The device has to be required: offered beside MFA it lets an unmanaged computer in (as CA-035). How many people a
    # policy leaves out is CA-007's question, except where only the break-glass accounts may be (policyExclusions).
    $forDevice = @($enabled | Where-Object { $(if ($everywhere) { & $allApps $_ } else { & $office365OrAll $_ }) -and (& $allUsers $_) -and (-not $strict -or @(& $extraExcluded $_).Count -eq 0) })
    $compliance = @($forDevice | Where-Object { (& $deviceRequired $_.raw) -eq $true })
    $complianceUnsaid = @($forDevice | Where-Object { $null -eq (& $deviceRequired $_.raw) })
    $onPlatform = {
        param([object[]] $Set, [string] $Platform)
        @($Set | Where-Object {
                $in = @($_.conditions.includePlatforms | Where-Object { $_ }); $out = @($_.conditions.excludePlatforms | Where-Object { $_ })
                if ($everywhere) { ($in.Count -eq 0 -or $in -contains 'all') -and $out.Count -eq 0 }
                else { ($in.Count -eq 0 -or $in -contains 'all' -or $in -contains $Platform) -and $out -notcontains 'all' -and $out -notcontains $Platform }
            }).Count -gt 0
    }
    $coveredPlatforms = @($platformsInScope | Where-Object { & $onPlatform $compliance $_ })
    $facts.devicePlatformsRequired = $platformsInScope.Count
    $platformsOpen = @($platformsInScope | Where-Object { $_ -notin $coveredPlatforms })
    if ($platformsOpen.Count -gt 0 -and @($platformsOpen | Where-Object { -not (& $onPlatform $complianceUnsaid $_) }).Count -eq 0) {
        $facts.devicePlatformsWithCompliance = $null
        $notEvaluated['CA-005'] = "$(& $count $complianceUnsaid.Count 'enabled policy asks' 'enabled policies ask') for a managed device beside another control, and the snapshot does not say whether one of them is enough or all are needed (the grant's operator). $again"
    }
    else { $facts.devicePlatformsWithCompliance = $coveredPlatforms.Count }
    $affected.devicePlatformsWithoutCompliance = @($platformsInScope | Where-Object { $_ -notin $coveredPlatforms } | ForEach-Object { [ordered]@{ name = $_; detail = $(if ($everywhere) { 'no enabled policy requires a compliant or hybrid joined device for every cloud app on every platform' } else { 'no enabled policy requires a compliant device for Office 365 on this platform' }) } })

    # CA-006, CA-014 pileups from the model's health flags
    $affected.reportOnlyOverThreshold = @($policies | Where-Object { $_.healthFlags | Where-Object { $_.code -eq 'reportOnlyAge' } } | ForEach-Object { & $label $_ (($_.healthFlags | Where-Object { $_.code -eq 'reportOnlyAge' }).message) })
    $facts.reportOnlyOverThreshold = $affected.reportOnlyOverThreshold.Count
    $affected.disabledOverThreshold = @($policies | Where-Object { $_.healthFlags | Where-Object { $_.code -eq 'disabledAge' } } | ForEach-Object { & $label $_ (($_.healthFlags | Where-Object { $_.code -eq 'disabledAge' }).message) })
    $facts.disabledOverThreshold = $affected.disabledOverThreshold.Count
    # How long a policy has been in its state is counted from its last change (Get-PostureCaLastChange: the creation
    # date when Graph sends modifiedDateTime null). One that does not say when that was is judged only when it was
    # created within the limit: it cannot have been in its state longer than it exists. Any other is not known to be
    # under the limit.
    $partial = @{}
    $takenAt = ConvertTo-PostureUtcDateTime (Get-PostureValue $snap.Metadata 'timestampUtc')
    foreach ($pile in @(@{ id = 'CA-006'; state = 'reportOnly'; one = 'policy in report-only'; many = 'policies in report-only'; days = [int]$t.reportOnlyMaxDays }, @{ id = 'CA-014'; state = 'disabled'; one = 'disabled policy'; many = 'disabled policies'; days = [int]$t.disabledMaxDays })) {
        $undated = @($policies | Where-Object { $_.state -eq $pile.state -and $null -eq (Get-PostureCaLastChange -Policy $_) -and -not ($_.created -and [Math]::Floor(($takenAt - $_.created).TotalDays) -le $pile.days) })
        if ($undated.Count -eq 0) { continue }
        $who = "$($undated.Count) $(if ($undated.Count -eq 1) { "$($pile.one) in policies.json does not say when it was" } else { "$($pile.many) in policies.json do not say when they were" }) last changed (modifiedDateTime): $(@($undated | ForEach-Object { $_.name } | Sort-Object | Select-Object -First 5) -join ', ')$(if ($undated.Count -gt 5) { " and $($undated.Count - 5) more" })"
        $partial[$pile.id] = @{
            note     = "Judged on the policies that say when they were last changed; $who."
            noAnswer = "None of the policies that say when they were last changed is past the $($pile.days) days, but $who. $again"
        }
    }

    # CA-007 exclusion groups over the threshold, de-duplicated by group
    $big = @{}
    foreach ($p in $policies) {
        foreach ($g in @($p.assignments.excludeGroups)) {
            if ($null -ne $g.memberCount -and $g.memberCount -gt [int]$t.maxExclusionGroupMembers) {
                if (-not $big.ContainsKey($g.id)) { $big[$g.id] = [ordered]@{ name = $g.name; id = $g.id; memberCount = $g.memberCount; policies = @() } }
                $big[$g.id].policies += $p.name
            }
        }
    }
    $affected.exclusionGroupsOverThreshold = @($big.Values | ForEach-Object { $_.detail = "$($_.memberCount) members, excluded from: $($_.policies -join ', ')"; $_ } | Sort-Object { $_.name })
    $facts.exclusionGroupsOverThreshold = $affected.exclusionGroupsOverThreshold.Count
    $notCounted = @($policies | ForEach-Object { & $unreadIn $_ } | ForEach-Object { [string]$_.name } | Sort-Object -Unique)
    if ($notCounted.Count -gt 0) {
        $partial['CA-007'] = @{
            note     = "Judged on the excluded groups whose members were read; the members of $($notCounted.Count) could not be read: $($notCounted -join ', ')."
            noAnswer = "No excluded group over the threshold among those whose members were read, but the members of $($notCounted.Count) could not be read: $($notCounted -join ', '). $again"
        }
    }

    # CA-008 trusted-location bypass on MFA policies
    # CA-028: a named location marked as trusted, which ID Protection also uses to judge sign-in risk.
    $facts.trustedNamedLocations = $trustedIds.Count
    $bypass = @($enabled | Where-Object { (& $mfaLevel $_) -ge 1 -and @(@($_.conditions.excludeLocations) | Where-Object { $_.id -eq 'AllTrusted' -or $_.id -in $trustedIds }).Count -gt 0 })
    $affected.trustedLocationMfaBypass = @($bypass | ForEach-Object { & $label $_ "skips MFA from: $(@($_.conditions.excludeLocations | ForEach-Object { $_.name }) -join ', ')" })
    $facts.trustedLocationMfaBypass = $affected.trustedLocationMfaBypass.Count

    # CA-009 admin session controls: each of the administrator roles CA-003 names is held to a sign-in frequency within
    # the threshold and to a browser session that does not persist, on all resources, in one policy or two. The limit is
    # a day, the longest Microsoft's Zero Trust Assessment accepts (21825, without Entra ID P2; with it, four hours). A
    # session limit that leaves out a location holds nobody there.
    $within = {
        param($F, [double] $Hours)
        if (-not $F -or (Get-PostureValue $F 'isEnabled' -AbsentIsAnswer) -ne $true) { return $false }
        if ([string](Get-PostureValue $F 'frequencyInterval' -AbsentIsAnswer) -eq 'everyTime') { return $true }
        $length = [double](Get-PostureValue $F 'value' -AbsentIsAnswer) * $(if ([string](Get-PostureValue $F 'type' -AbsentIsAnswer) -eq 'days') { 24 } else { 1 })
        return ($length -gt 0 -and $length -le $Hours)
    }
    $sessions = @($enabled | Where-Object { (& $allApps $_) -and -not (& $leavesPlaces $_) -and @(& $narrowedBy $_ @('clients')).Count -eq 0 })
    $holdsRole = { param([object[]] $Set, [string] $Role) @($Set | Where-Object { @($_.assignments.excludeRoles | Where-Object { $_.name -eq $Role }).Count -eq 0 -and ((& $allUsers $_) -or @($_.assignments.includeRoles | Where-Object { $_.name -eq $Role }).Count -gt 0) }).Count -gt 0 }
    $frequent = @($sessions | Where-Object { & $within $_.session.signInFrequency ([double]$t.maxAdminSessionHours) })
    $ending = @($sessions | Where-Object { (Get-PostureValue $_.session.persistentBrowser 'isEnabled' -AbsentIsAnswer) -eq $true -and [string](Get-PostureValue $_.session.persistentBrowser 'mode' -AbsentIsAnswer) -eq 'never' })
    $microsoftRoles = @($adminRoles | Where-Object { $_ -ne 'Hybrid Identity Administrator' })
    $openRoles = @($microsoftRoles | Where-Object { -not (& $holdsRole $frequent $_) -or -not (& $holdsRole $ending $_) })
    $facts.adminRolesWithoutSessionControls = $openRoles.Count
    $affected.adminRolesWithoutSessionControls = @($openRoles | ForEach-Object { [ordered]@{ name = $_; detail = "no enabled policy on all resources $(@($(if (-not (& $holdsRole $frequent $_)) { "asks this role to sign in again within $($t.maxAdminSessionHours) hours" }), $(if (-not (& $holdsRole $ending $_)) { 'keeps its browser session from persisting' }) | Where-Object { $_ }) -join ', and none ')" } })

    # CA-011 Microsoft-managed policies
    $managed = @($policies | Where-Object { $_.name -like 'Microsoft-managed:*' })
    $facts.microsoftManagedPolicies = $managed.Count
    $affected.microsoftManagedDisabled = @($managed | Where-Object { $_.state -eq 'disabled' } | ForEach-Object { & $label $_ 'Microsoft-managed policy is disabled' })
    $facts.microsoftManagedDisabled = $affected.microsoftManagedDisabled.Count

    # CA-012 the emergency accounts left out of every enabled policy that blocks or restricts sign-in, as Microsoft's
    # page asks (Manage emergency access admin accounts, 2026-06-04): "If an emergency access account is subject to a
    # Conditional Access policy that requires MFA, a compliant device, or another control, the account might be unusable
    # during the exact emergency scenarios it's designed for". Report-only needs no exclusion, says the same page. Every
    # account the profile names has to be left out, by name, through a group known to hold it, or through a group the
    # profile names beside it. With none named, one account or group that reads as break-glass is asked for, and the
    # result says so. A policy is judged when it reaches the accounts, as Microsoft's Zero Trust Assessment reads it
    # (21835): it is for all users, for a group or a role they are known to be in, or for one of them by name, at the
    # resources people sign in to. A group the snapshot cannot see into, or a role whose holders were not read, could
    # reach them: that is no answer, unless another policy is known to. A user action or an authentication context is
    # not a sign-in.
    $facts.breakGlassIdentified = $breakGlassIdentified
    # The accounts to look for: those the profile names, or, with none named, those that read as break-glass.
    $bgLook = [ordered]@{}
    $groupNames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($p in $policies) { foreach ($g in @($p.assignments.excludeGroups) + @($p.assignments.includeGroups)) { $null = $groupNames.Add([string]$g.name) } }
    $bgGroupNames = @($bgNames | Where-Object { $groupNames.Contains($_) -and $bgIds[$_].Count -eq 0 })
    $accounts = @($bgNames | Where-Object { $_ -notin $bgGroupNames })
    if ($bgNames.Count -gt 0) { foreach ($n in $(if ($accounts.Count -gt 0) { $accounts } else { $bgGroupNames })) { $bgLook[$n] = @($bgIds[$n]) } }
    else { $bgLook['the accounts that read as break-glass'] = @(foreach ($p in $policies) { foreach ($r in @($p.assignments.excludeUsers)) { if (& $isBreakGlass $r) { $r.id } } }) | Sort-Object -Unique }
    $roleHolders = Get-PostureRoleHolder -Folder $Evidence
    # Whether an account holds a directory role: $true, 'eligible' when only once it activates it, $false, or $null when its
    # holders were not all read.
    $inRole = {
        param($Role, [string] $Name, [string[]] $Ids)
        if (-not $roleHolders.available) { return $null }
        $eligible = $false
        foreach ($person in @($roleHolders.people.get_Values())) {
            if (-not ($person.upn -eq $Name -or $person.name -eq $Name -or ($person.id -and $person.id -in $Ids))) { continue }
            $mine = @($person.roles | Where-Object { $_.roleId -eq $Role.id -or $_.role -eq $Role.name })
            if (@($mine | Where-Object { $_.held -in 'Direct', 'Group' }).Count -gt 0) { return $true }
            if ($mine.Count -gt 0) { $eligible = $true }
        }
        if ($eligible) { return 'eligible' }
        if ($bgNames.Count -eq 0 -and $Ids.Count -eq 0) { return $null }
        if (Get-PostureRoleHolderGap -Holder $roleHolders -Role ([string]$Role.name)) { return $null }
        return $false
    }
    $reach = {
        param($p, [string] $Name, [string[]] $Ids)
        $a = $p.assignments
        if ((& $has $a.includeUsers 'All') -or @($a.includeUsers | Where-Object { $_.id -in $Ids -or $_.name -eq $Name -or (Get-PostureValue $_ 'userPrincipalName') -eq $Name }).Count -gt 0) { return $true }
        if ($bgNames.Count -eq 0 -and @($a.includeUsers | Where-Object { & $isBreakGlass $_ }).Count -gt 0) { return $true }
        $unknown = $false; $eligible = $false
        foreach ($g in @($a.includeGroups | Where-Object { -not $_.deleted })) {
            if ($g.name -eq $Name -or $g.name -in $bgGroupNames) { return $true }
            if ($null -ne $g.memberCount -and [long]$g.memberCount -eq 0) { continue }
            $held = & $bgInGroup ([string]$g.id)
            if ($null -eq $held -or $Ids.Count -eq 0) { $unknown = $true }
            elseif (@($held.ids | Where-Object { $_ -in $Ids }).Count -gt 0) { return $true }
        }
        foreach ($r in @($a.includeRoles)) {
            $holds = & $inRole $r $Name $Ids
            if ("$holds" -eq 'eligible') { $eligible = $true }
            elseif ($holds -eq $true) { return $true }
            elseif ($null -eq $holds) { $unknown = $true }
        }
        if ($eligible) { return 'eligible' }
        if ($unknown) { return $null }
        return $false
    }
    # Left out: $true, $false, or $null when it is left out only through a group that may hold it.
    $leftOut = {
        param($p, [string] $Name, [string[]] $Ids)
        $out = @($p.assignments.excludeUsers); $outGroups = @($p.assignments.excludeGroups | Where-Object { -not $_.deleted })
        if ($bgNames.Count -eq 0) { return @($out + $outGroups | Where-Object { & $isBreakGlass $_ }).Count -gt 0 }
        if (@($out + $outGroups | Where-Object { $_.name -eq $Name -or (Get-PostureValue $_ 'userPrincipalName') -eq $Name }).Count -gt 0 -or @($out | Where-Object { $_.id -in $Ids }).Count -gt 0) { return $true }
        # A group named alone stands for accounts nobody named: people left out by name may be them.
        $maybe = $Name -in $bgGroupNames -and $out.Count -gt 0
        foreach ($g in $outGroups) {
            if ($null -ne $g.memberCount -and [long]$g.memberCount -eq 0) { continue }
            $held = & $bgInGroup ([string]$g.id)
            if ($held -and $Ids.Count -gt 0) { if (@($held.ids | Where-Object { $_ -in $Ids }).Count -gt 0) { return $true } }
            elseif ($g.name -in $bgGroupNames) { return $true }
            else { $maybe = $true }
        }
        if ($maybe) { return $null }
        return $false
    }
    $restricts = {
        param($p)
        $sessions = @('signInFrequency', 'persistentBrowser', 'applicationEnforcedRestrictions', 'cloudAppSecurity', 'secureSignInSession' | Where-Object { (Get-PostureValue $p.session[$_] 'isEnabled' -AbsentIsAnswer) -eq $true })
        $controls = @($p.grant.builtInControls).Count -gt 0 -or $p.grant.authenticationStrength -or @($p.grant.termsOfUse).Count -gt 0 -or @($p.grant.customFactors).Count -gt 0 -or $sessions.Count -gt 0
        $controls -and (@($p.targets.includeApplications | Where-Object { $_.id -ne 'None' }).Count -gt 0 -or $p.targets.applicationFilter)
    }
    $missed = [System.Collections.Generic.List[object]]::new(); $unsure = [System.Collections.Generic.List[string]]::new(); $reaching = 0
    foreach ($p in @($enabled | Where-Object { & $restricts $_ })) {
        $left = [System.Collections.Generic.List[string]]::new(); $reached = $false
        $why = [System.Collections.Generic.List[string]]::new()
        foreach ($n in @($bgLook.get_Keys())) {
            $ids = @($bgLook[$n] | Where-Object { $_ })
            $to = & $reach $p $n $ids
            if ($to -eq $false) { continue }
            # A policy for a role applies to an account that is only eligible for it once the role is activated.
            $once = "$to" -eq 'eligible'
            if ($once) { $to = $true }
            $reached = $true
            $gone = & $leftOut $p $n $ids
            if ($gone -eq $true) { continue }
            if ($to -eq $true -and $gone -eq $false) { $left.Add("$n$(if ($once) { ' (once it activates a role it is eligible for)' })") }
            elseif ($null -eq $to) { $for = "it is for $(@(@($p.assignments.includeGroups) + @($p.assignments.includeRoles) | ForEach-Object { $_.name }) -join ', ')"; if ($for -notin $why) { $why.Add($for) } }
            else { $outs = "it leaves out $(@(@($p.assignments.excludeGroups) + @($(if ($bgGroupNames.Count -gt 0) { $p.assignments.excludeUsers })) | Where-Object { $_ } | ForEach-Object { $_.name }) -join ', ')"; if ($outs -notin $why) { $why.Add($outs) } }
        }
        if ($reached) { $reaching++ }
        if ($left.Count -gt 0) { $missed.Add((& $label $p $(if ($bgNames.Count -eq 0) { 'applies without excluding a break-glass account or group' } else { "applies to $($left -join ', ')" }))) }
        elseif ($why.Count -gt 0) { $unsure.Add("$($p.name) ($($why -join ' and '))") }
    }
    $affected.policiesMissingBreakGlass = $missed.ToArray()
    $facts.policiesMissingBreakGlass = $missed.Count
    $facts.policiesReachingBreakGlass = $reaching
    $noNames = 'The profile names no break-glass account, so accounts and groups whose name says break-glass or emergency were taken for them. Name them in the profile to have each one checked.'
    if ($unsure.Count -gt 0) {
        $how = "Whether $(& $count $unsure.Count 'enabled policy applies' 'enabled policies apply') to a break-glass account is not known, because the members of a group or the holders of a role were not read: $(@($unsure | Sort-Object | Select-Object -First 5) -join ', ')$(if ($unsure.Count -gt 5) { " and $($unsure.Count - 5) more" })"
        if ($missed.Count -eq 0) { $notEvaluated['CA-012'] = "$how. Leave the accounts out of each by name, or through a group the profile names beside them (breakGlass), or collect Entra and take the snapshot with -IncludeMembers." }
        else { $notes['CA-012'] = "Judged on the other policies. $how." }
    }
    elseif ($bgNames.Count -eq 0 -and $breakGlassIdentified) { $notes['CA-012'] = $noNames }

    # CA-013 deleted references
    $affected.policiesWithDeletedReferences = @($policies | Where-Object { $_.healthFlags | Where-Object { $_.code -eq 'deletedReference' } } | ForEach-Object { & $label $_ ((@($_.healthFlags | Where-Object { $_.code -eq 'deletedReference' } | ForEach-Object { $_.message })) -join ' ') })
    $facts.policiesWithDeletedReferences = $affected.policiesWithDeletedReferences.Count

    # CA-015 naming
    $facts.namingPatternConfigured = [bool]$namePattern
    if ($namePattern) {
        $affected.namingNonConforming = @($policies | Where-Object { $_.healthFlags | Where-Object { $_.code -eq 'namingMismatch' } } | ForEach-Object { & $label $_ "does not match $namePattern" })
        $facts.namingNonConforming = $affected.namingNonConforming.Count
    }
    else {
        # No pattern configured: look for a convention in the names themselves. A structured name starts with a short
        # prefix and a number, or an upper-case tag, followed by a separator (CA-001-..., CA01 ..., GRANT-...). Eight in ten
        # or more names structured counts as a convention; the rest are the finding either way. Decided 2026-10-15: a
        # tenant without a convention is a finding, not an unevaluated check.
        $structured = '^([A-Za-z]{1,8}[-_ ]?\d{1,4}[-_ :]|[A-Z]{2,8}[-_:])'
        $named = @($policies | Where-Object { $_.name -cmatch $structured })   # case-sensitive: an upper-case tag, not a word like Sign-in
        $facts.namingConventionDetected = ($policies.Count -ge 3 -and $named.Count -ge [Math]::Ceiling(0.8 * $policies.Count))
        $affected.namingNonConforming = @($policies | Where-Object { $_.name -cnotmatch $structured } | ForEach-Object { & $label $_ $(if ($facts.namingConventionDetected) { 'does not follow the convention most policies use' } else { 'no naming convention: free text name' }) })
        $facts.namingNonConforming = $affected.namingNonConforming.Count
    }

    $facts.policyCount = $policies.Count
    $facts.enabledPolicyCount = $enabled.Count

    # CA-017: registering a sign-in method is itself behind Conditional Access, so a stolen password alone cannot add
    # the attacker's own authenticator. An enabled policy for all users on the user action Register security
    # information that blocks, or asks for a managed device, or for MFA (a Temporary Access Pass answers that for a
    # newcomer). thresholds.registrationControl 'managedDevice' (CISA's baseline) counts only the managed device.
    $registration = @($enabled | Where-Object { (& $has $_.targets.userActions 'urn:user:registersecurityinfo') -and (& $allUsers $_) })
    # There it has to be required, not offered beside MFA, and only the break-glass accounts may be left out.
    $registrationDevice = @($registration | Where-Object { @($_.grant.builtInControls | Where-Object { $_ -in $deviceControls }).Count -gt 0 })
    $registrationFor = @($registrationDevice | Where-Object { -not $strict -or @(& $extraExcluded $_).Count -eq 0 })
    $registrationManaged = @($registrationFor | Where-Object { (& $deviceRequired $_.raw) -eq $true })
    $registrationUnsaid = @($registrationFor | Where-Object { $null -eq (& $deviceRequired $_.raw) })
    $registrationAny = @($registration | Where-Object { $_ -in $registrationDevice -or (& $blocks $_) -or (& $mfaLevel $_) -ge 1 })
    $facts.registrationPolicies = $registrationAny.Count
    $facts.registrationPoliciesManagedDevice = $registrationManaged.Count
    $facts.registrationProtected = $(if ([string]$t.registrationControl -ne 'managedDevice') { $registrationAny.Count -gt 0 } elseif ($registrationManaged.Count -gt 0) { $true } elseif ($registrationUnsaid.Count -gt 0) { $null } else { $false })
    if ($null -eq $facts.registrationProtected) { $notEvaluated['CA-017'] = "$(& $count $registrationUnsaid.Count 'enabled policy on registering security information asks' 'enabled policies on registering security information ask') for a managed device beside another control, and the snapshot does not say whether one of them is enough or all are needed (the grant's operator). $again" }

    # CA-036: MFA for registering or joining a device asked by Conditional Access, and there alone (Zero Trust
    # Assessment 21872, Maester's MT.1061). Microsoft's page (Require MFA for device registration, 2026-03-24): a policy
    # for all users but the emergency accounts on the user action Register or join devices, and with it the device
    # setting that requires MFA to register or join must be No, or the policy is not properly enforced. A policy in
    # report-only enforces nothing. The setting is read from the device registration
    # policy (02-device-registration-policy, the Entra collector), which the check names as its evidence: without the
    # file the engine leaves CA-036 with no answer and names it, and a snapshot taken alone is no reason for more.
    $deviceRegistration = Read-PostureEvidenceFile -Folder $Evidence -Name '02-device-registration-policy'
    if ($null -ne $deviceRegistration) {
        $registerDevice = @($enabled | Where-Object { & $has $_.targets.userActions 'urn:user:registerdevice' })
        $mfaSetting = Get-PostureValue $deviceRegistration 'multiFactorAuthConfiguration'
        $facts.deviceRegistrationPolicies = $registerDevice.Count
        $registerShort = {
            param($p)
            $out = @(& $extraExcluded $p | Select-Object -Unique); $when = @(& $narrowedBy $p)
            @($(if (-not (& $allUsers $p)) { 'is not for all users' }), $(if ($out.Count) { "excludes more than break-glass: $($out -join ', ')" }), $(if ($when.Count) { "applies only to $($when -join ', ')" }),
                $(if (& $leavesPlaces $p) { 'leaves out some locations' }), $(if ((& $asksMfa $p 1) -eq $false) { 'does not ask for MFA' }) | Where-Object { $_ }) -join '; '
        }
        $registerSound = @($registerDevice | Where-Object { -not (& $registerShort $_) })
        $registerKnown = @($registerSound | Where-Object { (& $asksMfa $_ 1) -eq $true })
        $facts.deviceRegistrationMfaPolicies = $(if ($registerKnown.Count -gt 0 -or $registerSound.Count -eq 0) { $registerKnown.Count } else { $null })
        $facts.deviceRegistrationMfaSetting = $(if ($null -ne $mfaSetting -and "$mfaSetting" -ne '') { [string]$mfaSetting } else { $null })
        $affected.deviceRegistrationMfaConflict = @(
            if ([string]$facts.deviceRegistrationMfaSetting -eq 'required') { $registerDevice | ForEach-Object { & $label $_ 'targets Register or join devices while the device settings also require MFA to register or join' } }
            elseif ($facts.deviceRegistrationMfaPolicies -eq 0) { $registerDevice | ForEach-Object { & $label $_ "targets Register or join devices but $(& $registerShort $_)" } })
        # Said only where it is what leaves the check without an answer: the setting on fails it either way.
        if ($null -eq $facts.deviceRegistrationMfaPolicies -and [string]$facts.deviceRegistrationMfaSetting -ne 'required') { $notEvaluated['CA-036'] = "$(& $count $registerSound.Count 'enabled policy on registering or joining devices asks' 'enabled policies on registering or joining devices ask') for MFA beside another control, and the snapshot does not say whether one of them is enough or all are needed (the grant's operator). $again" }
    }

    # CA-016: device code sign-in blocked for everyone. Read from the snapshot as Graph sent it: the policy model leaves
    # authentication flows out. A snapshot whose API version does not return them at all cannot say (verify v1.0).
    # The policies as listed above: the same rows as policies.json holds, with a policy in a state this version does
    # not know read in the state it is given while the alternatives are worked out.
    $rawItems = $listed
    $carriesFlows = @($rawItems | Where-Object { $c = Get-PostureValue $_ 'conditions' -AbsentIsAnswer; $c -is [System.Collections.IDictionary] -and $c.Contains('authenticationFlows') }).Count -gt 0
    if ($rawItems.Count -gt 0 -and -not $carriesFlows) { $notEvaluated['CA-016'] = 'The Conditional Access snapshot carries no authentication flows, so a device code block cannot be read from it. Take the snapshot again (Export-PostureCaSnapshot -ApiVersion beta) and check the policy in the portal.' }
    else {
        # All users, all resources (Microsoft's page, 2026-03-24), every client, network and
        # platform (Maester's MT.1052 asks for all client types and no one location). The people who need the flow may
        # be left out, as the page says, and so may devices by filter. For device code flow alone Microsoft's page on
        # authentication flows (2026-03-24) also gives a location: "block device code flow everywhere except for Android
        # devices in a specific network location". That takes policies by platform: a block on Android alone may leave out
        # named IP networks of this tenant (not all trusted locations, nor a country), and blocks with no location left
        # out hold the other platforms. The page names no such use for authentication transfer.
        $flowBlock = {
            param([string] $Flow, [string[]] $Ignore = @())
            @($enabled | Where-Object {
                    [string](Get-PostureValue $_.raw 'conditions.authenticationFlows.transferMethods' -AbsentIsAnswer) -match $Flow -and (& $blocks $_) -and (& $allUsers $_) -and (& $allApps $_) -and
                    @(& $narrowedBy $_ (@('flow', 'clients', 'excludedDevices') + $Ignore)).Count -eq 0 -and @($_.conditions.clientAppTypes | Where-Object { $_ -and $_ -ne 'all' }).Count -eq 0
                })
        }
        $networks = @((Get-PostureValue $snap 'NamedLocations') | Where-Object { [string](Get-PostureValue $_ '@odata.type') -match 'ipNamedLocation' } | ForEach-Object { [string](Get-PostureValue $_ 'id') })
        $androidRooms = {
            param($p)
            $in = @($p.conditions.includePlatforms | Where-Object { $_ })
            $in.Count -eq 1 -and $in[0] -eq 'android' -and @($p.conditions.excludeLocations | Where-Object { $_ -and $_.id -notin $networks }).Count -eq 0
        }
        $codeBlocks = @(& $flowBlock 'deviceCodeFlow' @('platforms', 'leftPlaces'))
        $codeCounted = @($codeBlocks | Where-Object { -not (& $leavesPlaces $_) -or (& $androidRooms $_) })
        $codeOpen = @(if ($codeCounted.Count -gt 0) { & $union $codeCounted } else { 'everything' })
        $facts.deviceCodeFlowBlockPolicies = $(if ($codeOpen.Count -eq 0) { $codeCounted.Count } else { 0 })
        $affected.deviceCodeBlocksShort = @(if ($codeOpen.Count -gt 0) {
                foreach ($p in $codeBlocks) { & $label $p $(if ($p -in $codeCounted) { "blocks device code flow on some device platforms; open between the policies: $($codeOpen -join '; ')" } else { 'blocks device code flow but leaves out some locations' }) }
            })
        # CA-018: authentication transfer, the QR code that carries a signed-in session from a computer to a phone. The
        # same condition of the same snapshot as the device code block, for all users and all resources, as Microsoft's
        # Zero Trust Assessment (21828) reads it: a block on some resources leaves the rest open to the transfer.
        $transferBlocks = @(& $flowBlock 'authenticationTransfer')
        $facts.authTransferBlockPolicies = @($transferBlocks | Where-Object { -not (& $leavesPlaces $_) }).Count
        $affected.authTransferBlocksShort = @(if ($facts.authTransferBlockPolicies -eq 0) { $transferBlocks | ForEach-Object { & $label $_ 'blocks authentication transfer but leaves out some locations' } })
    }
    if ($notEvaluated.ContainsKey('CA-016')) { $notEvaluated['CA-018'] = 'The Conditional Access snapshot carries no authentication flows, so a block on authentication transfer cannot be read from it. Take the snapshot again (Export-PostureCaSnapshot -ApiVersion beta) and check the policy in the portal.' }

    # CA-019: the approved client app grant, which Microsoft has retired in favour of app protection policy. On June 30,
    # 2026 every policy with it moved to a read-only state: it can be turned off or deleted, not created or edited, and it
    # is "enforced for end users" as long as it is on (Migrate approved client app, 2026-05-29). The grant asks for an app
    # from a list and not for a protection policy on it, so the check asks for the newer one. The same page moves policies
    # that use "only" that grant to "Require approved client app or Require app protection policy", one of the selected
    # controls: a policy with app protection among its choices no longer needs the old grant and does not count (CA-029
    # judges what it leaves open). With both controls and an operator that is not AND or OR, it could be either.
    $retiredGrant = @($enabled | Where-Object { @($_.grant.builtInControls) -contains 'approvedApplication' })
    $retiredBeside = @($retiredGrant | Where-Object { @($_.grant.builtInControls) -contains 'compliantApplication' })
    $retiredUnsaid = @($retiredBeside | Where-Object { [string]$_.grant.operator -notin 'AND', 'OR' })
    $retiredNeeded = @($retiredGrant | Where-Object { $_ -notin $retiredBeside -or [string]$_.grant.operator -eq 'AND' })
    $facts.retiredGrantPolicies = $(if ($retiredNeeded.Count -eq 0 -and $retiredUnsaid.Count -gt 0) { $null } else { $retiredNeeded.Count })
    if ($null -eq $facts.retiredGrantPolicies) { $notEvaluated['CA-019'] = "$(& $count $retiredUnsaid.Count 'enabled policy asks' 'enabled policies ask') for the retired approved client app grant beside app protection, and the snapshot does not say whether one of them is enough or all are needed (the grant's operator). $again" }
    $affected.retiredGrantPolicies = @($retiredNeeded | ForEach-Object { & $label $_ 'needs the retired approved client app grant: still enforced, and it can no longer be edited' })

    # CA-020: user risk and sign-in risk in one policy. A policy applies only when every condition is met, so this
    # one acts only on a risky sign-in by a user who is already at risk, and misses each of the two on its own.
    $bothRisks = @($enabled | Where-Object { @($_.conditions.signInRiskLevels).Count -gt 0 -and @($_.conditions.userRiskLevels).Count -gt 0 })
    $facts.combinedRiskPolicies = $bothRisks.Count
    $affected.combinedRiskPolicies = @($bothRisks | ForEach-Object { & $label $_ 'has a user risk and a sign-in risk condition, and applies only when both are met' })

    # CA-021: a block for device platforms the tenant does not name: every platform included, the known ones excluded.
    # For all users and all resources, as Microsoft's page sets it up (2026-03-24).
    $platformBlocks = @($enabled | Where-Object { (& $blocks $_) -and (& $allUsers $_) -and (& $allApps $_) -and @($_.conditions.includePlatforms) -contains 'all' -and @($_.conditions.excludePlatforms | Where-Object { $_ }).Count -gt 0 -and @(& $narrowedBy $_ | Where-Object { $_ -ne 'some device platforms' }).Count -eq 0 })
    $facts.unknownPlatformBlockPolicies = @($platformBlocks | Where-Object { -not (& $leavesPlaces $_) }).Count
    $affected.unknownPlatformBlocksShort = @(if ($facts.unknownPlatformBlockPolicies -eq 0) { $platformBlocks | ForEach-Object { & $label $_ 'blocks unknown device platforms but leaves out some locations' } })

    # CA-022: a device the organisation does not manage gets a browser session that ends: no "stay signed in", and a
    # sign-in again after some hours. A policy counts when its device filter picks out unmanaged devices (it includes
    # the ones that are not compliant, or excludes the ones that are) and it sets the session control.
    $unmanaged = {
        param($p)
        $filter = $p.conditions.deviceFilter
        $mode = [string](Get-PostureValue $filter 'mode' -AbsentIsAnswer); $rule = [string](Get-PostureValue $filter 'rule' -AbsentIsAnswer)
        ($mode -eq 'include' -and $rule -match '(?i)device\.isCompliant\s+-ne\s+True') -or ($mode -eq 'exclude' -and $rule -match '(?i)device\.isCompliant\s+-eq\s+True')
    }
    # For all users, all resources and every location, as Microsoft's page sets it up (2026-03-24).
    $forUnmanaged = @($enabled | Where-Object { (& $unmanaged $_) -and (& $allUsers $_) -and (& $allApps $_) -and (& $everyPlace $_) })
    $facts.unmanagedNonPersistentPolicies = @($forUnmanaged | Where-Object { (Get-PostureValue $_.session.persistentBrowser 'isEnabled' -AbsentIsAnswer) -eq $true -and [string](Get-PostureValue $_.session.persistentBrowser 'mode' -AbsentIsAnswer) -eq 'never' }).Count
    $facts.unmanagedSignInFrequencyPolicies = @($forUnmanaged | Where-Object { (Get-PostureValue $_.session.signInFrequency 'isEnabled' -AbsentIsAnswer) -eq $true }).Count

    # CA-023: Office 365 told to apply its own limits on a device that is not managed (no download, no sync), which
    # SharePoint and Exchange then enforce.
    $facts.appEnforcedRestrictionPolicies = @($enabled | Where-Object { (& $allUsers $_) -and (& $office365OrAll $_) -and (Get-PostureValue $_.session.applicationEnforcedRestrictions 'isEnabled' -AbsentIsAnswer) -eq $true }).Count

    # CA-040: Defender for Cloud Apps session control (Conditional Access App Control) on some resource, as Microsoft's
    # Zero Trust Assessment reads it (41080): an enabled policy, whoever it is for, with the control on. Stricter in one
    # way: Monitor only records a session and stops nothing, so it does not count. A kind the snapshot does not name, or
    # one Graph had no name for, is not known. The licences come from where the engine's licence gate reads them
    # (Get-PostureHeldLicence): the profile when it names some, else the subscriptions read whole. A token in
    # cannotShow (a plan carried under a suffixed name, such as AAD_PREMIUM_GOV) is neither held nor missing, as the
    # gate reads it.
    $heldLicence = Get-PostureHeldLicence -Evidence $Evidence -OrgProfile $OrgProfile
    $tokens = @($(if ($heldLicence) { $heldLicence.held }) | Where-Object { $_ })
    $cannotShow = @($(if ($heldLicence) { $heldLicence.cannotShow }) | Where-Object { $_ })
    $appControl = @($enabled | Where-Object { (Get-PostureValue $_.session.cloudAppSecurity 'isEnabled' -AbsentIsAnswer) -eq $true -and @($_.targets.includeApplications | Where-Object { $_ -and $_.id -and $_.id -ne 'None' }).Count -gt 0 })
    $appControlKind = { param($p) [string](Get-PostureValue $p.session.cloudAppSecurity 'cloudAppSecurityType' -AbsentIsAnswer) }
    $appControlKnown = @($appControl | Where-Object { (& $appControlKind $_) -in 'mcasConfigured', 'blockDownloads' })
    $appControlUnsaid = @($appControl | Where-Object { (& $appControlKind $_) -notin 'mcasConfigured', 'blockDownloads', 'monitorOnly' })
    $facts.appControlPolicies = $(if ($appControlKnown.Count -gt 0 -or $appControlUnsaid.Count -eq 0) { $appControlKnown.Count } else { $null })
    if ($null -eq $facts.appControlPolicies) { $notEvaluated['CA-040'] = "$(& $count $appControlUnsaid.Count 'enabled policy uses' 'enabled policies use') Defender for Cloud Apps session control, and the snapshot does not say what it does (cloudAppSecurityType). $again" }
    $affected.appControlMonitorOnly = @(if ($facts.appControlPolicies -eq 0) { $appControl | ForEach-Object { & $label $_ 'uses session control that only watches (monitor only)' } })
    # Nobody is asked to use a product the tenant is not known to hold.
    if ($facts.appControlPolicies -eq 0 -and $tokens -notcontains 'MDCA') {
        $notEvaluated['CA-040'] = $(if ($null -eq $heldLicence) { 'No enabled policy uses session control, and neither the profile nor the subscription list (01-subscribed-skus.json) says whether the tenant holds Defender for Cloud Apps. Name the licences in the profile.' }
            elseif ($cannotShow -contains 'MDCA') { 'No enabled policy uses session control, and the subscription list (01-subscribed-skus.json) cannot show whether the tenant holds Defender for Cloud Apps: a plan is carried under a name this report does not list. Name the licences in the profile.' }
            else { 'Requires MDCA.' })
    }
    # Defender for Cloud Apps on its own, without Entra ID P1, has no Conditional Access to route a session through.
    # Only when P1 is known to be missing: not held, and not a licence the subscriptions cannot show.
    if ($tokens -contains 'MDCA' -and @(@($tokens) + @($cannotShow) | Where-Object { $_ -in 'P1', 'P2', 'E3', 'E5', 'BusinessPremium', 'EntraSuite' }).Count -eq 0) { $notApplicable['CA-040'] = 'The tenant holds Defender for Cloud Apps without Entra ID P1, and a session control needs Conditional Access.' }

    # CA-024: an enabled policy that names no application, no user action and no authentication context applies to
    # nothing, whatever its name promises.
    $untargeted = @($enabled | Where-Object {
            @($_.targets.includeApplications | Where-Object { $_ -and $_.id -and $_.id -ne 'None' }).Count -eq 0 -and @($_.targets.userActions | Where-Object { $_ }).Count -eq 0 -and
            @($_.targets.authenticationContexts | Where-Object { $_ }).Count -eq 0 -and -not $_.targets.applicationFilter
        })
    $facts.untargetedPolicies = $untargeted.Count
    $affected.untargetedPolicies = @($untargeted | ForEach-Object { & $label $_ 'names no application, user action or authentication context, so it applies to nothing' })

    # CA-025 to CA-027, read from the snapshot as Graph sent it: the policy model above leaves out guest targeting by
    # kind, session lengths and workload identities.
    $rawOn = @($rawItems | Where-Object { [string](Get-PostureValue $_ 'state') -eq 'enabled' })
    $hasAny = { param($policy, [string] $path) @(Get-PostureValue $policy $path -AbsentIsAnswer | Where-Object { $_ }).Count -gt 0 }

    # CA-010: token protection for all users on Windows (21786, 21941). The shape follows Microsoft's Windows deployment
    # guide, which is also what Microsoft's Zero Trust Assessment reads: an enforced policy (one in report-only binds no
    # token) on the Windows platform alone, for mobile apps and desktop clients alone, naming Office 365 Exchange Online
    # and Office 365 SharePoint Online among its resources (the guide lists Microsoft Teams Services with them). The
    # guide warns that browsers, the Office 365 group and other resources can be blocked. All users is TenantKeep's own
    # bar: neither the guide nor the assessment asks for it, and the guide starts with a pilot group, which this check
    # reports as a gap until the policy covers everyone. A policy for Apple devices alone is outside the check: Apple
    # devices have a guide and a policy of their own (verify that guide's steps). The policies not counted are listed
    # only when none counts.
    $exoId = '00000002-0000-0ff1-ce00-000000000000'; $spoId = '00000003-0000-0ff1-ce00-000000000000'
    $tokenShapeGap = {
        param($policy)
        $gaps = [System.Collections.Generic.List[string]]::new()
        if (@(& $valuesAt $policy 'conditions.users.includeUsers') -notcontains 'All') { $gaps.Add('is not for all users') }
        $platforms = @(& $valuesAt $policy 'conditions.platforms.includePlatforms')
        if ($platforms.Count -eq 0) { $gaps.Add('names no device platform') }
        elseif ($platforms.Count -ne 1 -or $platforms[0] -ne 'windows') { $gaps.Add('names platforms other than Windows alone') }
        $clients = @(& $valuesAt $policy 'conditions.clientAppTypes')
        if ($clients.Count -ne 1 -or $clients[0] -ne 'mobileAppsAndDesktopClients') { $gaps.Add('is not for mobile apps and desktop clients alone') }
        $apps = @(& $valuesAt $policy 'conditions.applications.includeApplications')
        if ($apps -contains 'All') { $gaps.Add('names all resources, not Exchange Online and SharePoint Online') }
        elseif ($apps -notcontains $exoId -or $apps -notcontains $spoId) { $gaps.Add('does not name Exchange Online and SharePoint Online as its resources') }
        $gaps.ToArray()
    }
    $appleOnly = { param($policy) $in = @(& $valuesAt $policy 'conditions.platforms.includePlatforms'); $in.Count -gt 0 -and @($in | Where-Object { $_ -notin 'iOS', 'macOS' }).Count -eq 0 }
    $tokenOn = @($rawOn | Where-Object { (Get-PostureValue $_ 'sessionControls.secureSignInSession.isEnabled' -AbsentIsAnswer) -eq $true })
    $facts.tokenProtectionPolicies = @($tokenOn | Where-Object { @(& $tokenShapeGap $_).Count -eq 0 }).Count
    $affected.tokenProtectionNotCounted = @(if ($facts.tokenProtectionPolicies -eq 0) {
            $tokenOn | Where-Object { -not (& $appleOnly $_) } | ForEach-Object { $g = @(& $tokenShapeGap $_); [ordered]@{ name = [string](Get-PostureValue $_ 'displayName'); id = [string](Get-PostureValue $_ 'id'); detail = "requires token protection but $($g -join ', ')" } }
        })

    # CA-035: a managed device for every sign-in, as Microsoft's Zero Trust Assessment reads it (21892): an enabled
    # policy for all users and all resources that requires a compliant or a hybrid joined device ($deviceRequired). Each
    # of Android, iOS, macOS and Windows must be held to it, by one policy with no platform condition or several.
    $everyone = @($rawOn | Where-Object { @(& $valuesAt $_ 'conditions.users.includeUsers') -contains 'All' -and @(& $valuesAt $_ 'conditions.applications.includeApplications') -contains 'All' })
    $deviceKnown = @($everyone | Where-Object { (& $deviceRequired $_) -eq $true })
    $deviceUnsaid = @($everyone | Where-Object { $null -eq (& $deviceRequired $_) })
    $holds = {
        param([object[]] $set, [string] $platform)
        @($set | Where-Object {
                $in = @(& $valuesAt $_ 'conditions.platforms.includePlatforms'); $out = @(& $valuesAt $_ 'conditions.platforms.excludePlatforms')
                ($in.Count -eq 0 -or $in -contains 'all' -or $in -contains $platform) -and $out -notcontains $platform -and $out -notcontains 'all'
            }).Count -gt 0
    }
    $devicePlatforms = 'windows', 'macOS', 'iOS', 'android'
    $deviceHeld = @($devicePlatforms | Where-Object { & $holds $deviceKnown $_ })
    $deviceOpen = @($devicePlatforms | Where-Object { $_ -notin $deviceHeld })
    $facts.managedDevicePlatformsRequired = $devicePlatforms.Count
    if (@($deviceOpen | Where-Object { & $holds $deviceUnsaid $_ }).Count -gt 0) {
        $facts.managedDevicePlatformsCovered = $null
        $notEvaluated['CA-035'] = "$(& $count $deviceUnsaid.Count 'enabled policy for all users and all resources asks' 'enabled policies for all users and all resources ask') for a managed device beside another control, and the snapshot does not say whether one of them is enough or all are needed (the grant's operator). $again"
    }
    else { $facts.managedDevicePlatformsCovered = $deviceHeld.Count }
    # The policies that ask for a managed device and fall short, each with what it lacks and the platforms still open.
    # With none, nothing is named and the facts carry the gap.
    $platformName = @{ windows = 'Windows'; macOS = 'macOS'; iOS = 'iOS'; android = 'Android' }
    $openText = ($deviceOpen | ForEach-Object { $platformName[$_] }) -join ', '
    $affected.managedDevicePoliciesShort = @(if ($deviceOpen.Count -gt 0) {
            $rawOn | Where-Object { @(& $valuesAt $_ 'grantControls.builtInControls' | Where-Object { $_ -in $deviceControls }).Count -gt 0 } | ForEach-Object {
                $gaps = [System.Collections.Generic.List[string]]::new()
                if (@(& $valuesAt $_ 'conditions.users.includeUsers') -notcontains 'All') { $gaps.Add('is not for all users') }
                if (@(& $valuesAt $_ 'conditions.applications.includeApplications') -notcontains 'All') { $gaps.Add('is not for all resources') }
                $req = & $deviceRequired $_
                if ($req -eq $false) { $gaps.Add('offers the device beside a control that lets an unmanaged device in') }
                elseif ($null -eq $req) { $gaps.Add('does not say whether the device or another control is enough (no grant operator)') }
                $said = $(if ($gaps.Count -gt 0) { "asks for a managed device but $($gaps -join ', ')" } else { 'requires a managed device of all users for all resources, on some platforms only' })
                [ordered]@{ name = [string](Get-PostureValue $_ 'displayName'); id = [string](Get-PostureValue $_ 'id'); detail = "$said; still open: $openText" }
            }
        })
    # What narrows a policy for all users or roles to some of their sign-ins: each condition that is set, in words.
    # A condition that is not there is not set up (-AbsentIsAnswer, as for the rest of a policy). -AnyPlatform leaves the
    # platforms to the caller.
    $narrowing = {
        param($policy, [switch] $AnyPlatform)
        $out = [System.Collections.Generic.List[string]]::new()
        $in = @(& $valuesAt $policy 'conditions.platforms.includePlatforms'); $left = @(& $valuesAt $policy 'conditions.platforms.excludePlatforms')
        if (-not $AnyPlatform -and (($in.Count -gt 0 -and $in -notcontains 'all') -or $left.Count -gt 0)) { $out.Add('some device platforms only') }
        $in = @(& $valuesAt $policy 'conditions.locations.includeLocations'); $left = @(& $valuesAt $policy 'conditions.locations.excludeLocations')
        if (($in.Count -gt 0 -and $in -notcontains 'All') -or $left.Count -gt 0) { $out.Add('some locations only') }
        if ((& $hasAny $policy 'conditions.signInRiskLevels') -or (& $hasAny $policy 'conditions.userRiskLevels') -or (& $hasAny $policy 'conditions.insiderRiskLevels')) { $out.Add('sign-ins or users at risk only') }
        if (& $hasAny $policy 'conditions.devices.deviceFilter') { $out.Add('some devices only (a device filter)') }
        if (& $hasAny $policy 'conditions.authenticationFlows.transferMethods') { $out.Add('some authentication flows only') }
        $out.ToArray()
    }

    # CA-037 (Maester's MT.1014): every role in Microsoft's template for administrators held to a compliant or hybrid joined
    # device, for all apps, on each of Android, iOS, macOS and Windows, by one enabled policy with no platform condition or
    # several that cover the four between them (as CA-035 counts them). Each policy that counts is read as Maester 3.0.0 reads it (Test-MtCaDeviceComplianceAdminsExists):
    # all users or each of the fourteen roles included, none of them excluded, all apps, the device required and not
    # offered beside another control. Two readings are stricter: an authentication strength or terms of use offered
    # beside the device counts as another control, and a policy narrowed to some sign-ins other than by platform does not
    # count, nor platforms left open, which Maester does not look at. Neither looks at the
    # people, groups or apps the policy leaves out.
    $adminRoleIds = '62e90394-69f5-4237-9190-012177145e10', '9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3', 'c4e39bd9-1100-46d3-8c65-fb160da0071f', 'b0f54661-2d74-4c50-afa3-1ec803f12efe', '158c047a-c907-4556-b7ef-446551a6b5f7',
    'b1be1c3e-b65d-4f19-8427-f6fa0d97feb9', '29232cdf-9323-42fd-ade2-1d097af3e4de', '729827e3-9c14-49f7-bb1b-9608f156bbb8', '966707d0-3269-4727-9be2-8c3a10f19b9d', '7be44c8a-adaf-4e2a-84d6-ab2649e08a13',
    'e8611ab8-c189-46e8-94e1-60213ab1f814', '194ae4cb-b126-40b2-bd5b-6091b380977d', 'f28a1f50-f6e7-4571-818b-6a12f2af6b6c', 'fe930be7-5e62-47db-91af-98c3a49a38b1'
    $adminDeviceGap = {
        param($policy)
        $out = [System.Collections.Generic.List[string]]::new()
        $roles = @(& $valuesAt $policy 'conditions.users.includeRoles'); $leftRoles = @(& $valuesAt $policy 'conditions.users.excludeRoles')
        if (@(& $valuesAt $policy 'conditions.users.includeUsers') -notcontains 'All') { $short = @($adminRoleIds | Where-Object { $_ -notin $roles }); if ($short.Count -gt 0) { $out.Add("leaves out $($short.Count) of the 14 administrator roles") } }
        $leftOut = @($adminRoleIds | Where-Object { $_ -in $leftRoles })
        if ($leftOut.Count -gt 0) { $out.Add("excludes $($leftOut.Count) of the 14 administrator roles") }
        if (@(& $valuesAt $policy 'conditions.applications.includeApplications') -notcontains 'All') { $out.Add('is not for all apps') }
        $narrow = @(& $narrowing $policy -AnyPlatform)
        $clients = @(& $valuesAt $policy 'conditions.clientAppTypes')
        if ($clients.Count -gt 0 -and $clients -notcontains 'all' -and ($clients -notcontains 'browser' -or $clients -notcontains 'mobileAppsAndDesktopClients')) { $narrow += 'some client apps only' }
        if ($narrow.Count -gt 0) { $out.Add("is for $($narrow -join ', ')") }
        if ((& $deviceRequired $policy) -eq $false) { $out.Add('offers the device beside a control that lets an unmanaged device in') }
        $out.ToArray()
    }
    $asksForDevice = @($rawOn | Where-Object { @(& $valuesAt $_ 'grantControls.builtInControls' | Where-Object { $_ -in $deviceControls }).Count -gt 0 })
    $adminDevice = @($asksForDevice | Where-Object { @(& $adminDeviceGap $_).Count -eq 0 })
    $adminDeviceKnown = @($adminDevice | Where-Object { (& $deviceRequired $_) -eq $true })
    $adminDeviceUnsaid = @($adminDevice | Where-Object { $null -eq (& $deviceRequired $_) })
    $adminOpen = @($devicePlatforms | Where-Object { -not (& $holds $adminDeviceKnown $_) })
    $adminOpenText = ($adminOpen | ForEach-Object { $platformName[$_] }) -join ', '
    $facts.adminDevicePlatformsRequired = $devicePlatforms.Count
    $facts.adminDevicePlatformsCovered = $devicePlatforms.Count - $adminOpen.Count
    if ($adminOpen.Count -gt 0 -and @($adminOpen | Where-Object { -not (& $holds $adminDeviceUnsaid $_) }).Count -eq 0) {
        $facts.adminDevicePlatformsCovered = $null
        $notEvaluated['CA-037'] = "$(& $count $adminDeviceUnsaid.Count 'enabled policy for the administrator roles asks' 'enabled policies for the administrator roles ask') for a managed device beside another control, and the snapshot does not say whether one of them is enough or all are needed (the grant's operator). $again"
    }
    $affected.adminDevicePoliciesShort = @(if ($adminOpen.Count -gt 0) {
            $asksForDevice | ForEach-Object {
                $short = @(& $adminDeviceGap $_)
                $said = $(if ($short.Count -gt 0) { "asks for a managed device but $($short -join '; ')" }
                    elseif ($null -eq (& $deviceRequired $_)) { 'asks for a managed device beside another control, and the snapshot does not say whether one of them is enough' }
                    else { 'requires a managed device on some device platforms' })
                [ordered]@{ name = [string](Get-PostureValue $_ 'displayName'); id = [string](Get-PostureValue $_ 'id'); detail = "$said; still open: $adminOpenText" }
            }
        })

    # CA-038: legacy authentication blocked for every member but the break-glass accounts. CA-001 counts a block that
    # leaves out people by name or a group, under its limit; here each of the two legacy client types needs a
    # block that leaves out nobody but break-glass accounts, break-glass groups under that limit, and groups with no
    # members. Guests may be left out (Maester's MT.1033 asks about members), but not guests from other organisations
    # who are members here (b2bCollaborationMember). Local reading of MT.1033, which is not covered: see its note.
    $legacyShort = {
        param($p)
        $out = [System.Collections.Generic.List[string]]::new()
        foreach ($n in @(& $narrowing $p.raw)) { $out.Add("is for $n") }
        if (& $hasAny $p.raw 'conditions.applications.excludeApplications') { $out.Add('leaves out an app') }
        $people = @(@($p.assignments.excludeUsers) | Where-Object { $_ -and -not $_.deleted -and $_.id -ne 'GuestsOrExternalUsers' -and -not (& $isBreakGlass $_) } | ForEach-Object { [string]$_.name })
        $roles = @(@($p.assignments.excludeRoles) | Where-Object { $_ } | ForEach-Object { [string]$_.name })
        $wide = @(@($p.assignments.excludeGroups) | Where-Object { $_ -and -not $_.deleted -and $null -ne $_.memberCount -and $_.memberCount -gt 0 -and (-not (& $isBreakGlass $_) -or $_.memberCount -gt [int]$t.maxExclusionGroupMembers) } | ForEach-Object { "$($_.name) ($($_.memberCount) members)" })
        $names = @($people) + @($roles) + @($wide)
        if ($names.Count -gt 0) { $out.Add("leaves out $($names -join ', ')") }
        if ([string](Get-PostureValue $p.raw 'conditions.users.excludeGuestsOrExternalUsers.guestOrExternalUserTypes' -AbsentIsAnswer) -match '(?i)b2bCollaborationMember') { $out.Add('leaves out members from other organisations') }
        $out.ToArray()
    }
    # An excluded group that is not deleted and has no count is as unread as one whose read failed.
    $uncounted = { param($p) @(@($p.assignments.excludeGroups) | Where-Object { $_ -and -not $_.deleted -and $null -eq $_.memberCount }) }
    $legacyWhole = @($legacyBlock | Where-Object { @(& $legacyShort $_).Count -eq 0 })
    $legacyKnown = @($legacyWhole | Where-Object { @(& $uncounted $_).Count -eq 0 })
    $legacyUnread = @($legacyWhole | Where-Object { @(& $uncounted $_).Count -gt 0 })
    $legacyLeft = @($legacyTypes.get_Keys() | Where-Object { $type = $_; @($legacyKnown | Where-Object { @($_.conditions.clientAppTypes) -contains $type }).Count -eq 0 } | Sort-Object)
    $facts.legacyAuthTypesNotBlockedForAll = $legacyLeft.Count
    $legacyMaybe = @($legacyUnread | ForEach-Object { @($_.conditions.clientAppTypes) })
    if ($legacyLeft.Count -gt 0 -and @($legacyLeft | Where-Object { $_ -notin $legacyMaybe }).Count -eq 0) {
        $facts.legacyAuthTypesNotBlockedForAll = $null
        $names = @($legacyUnread | ForEach-Object { & $uncounted $_ } | ForEach-Object { [string]$_.name } | Sort-Object -Unique)
        $notEvaluated['CA-038'] = "Legacy authentication is blocked by a policy that excludes a group whose members could not be read ($($names -join ', ')), so whether it leaves anyone out but break-glass is not known. $again"
    }
    # Where CA-001 fails there is no block to judge the exclusions of: one fault is one finding, CA-001's.
    if (-not $notEvaluated.Contains('CA-001') -and ($facts.legacyAuthBlockPolicies -eq 0 -or $legacyOpen.Count -gt 0)) {
        $notEvaluated.Remove('CA-038')
        $notApplicable['CA-038'] = 'Legacy authentication is not blocked for both legacy client types, which CA-001 fails. Once CA-001 passes, this check judges whom the block leaves out.'
    }
    $affected.legacyAuthNotBlockedForAll = @(if ($legacyLeft.Count -gt 0) {
            $legacyLeft | ForEach-Object { [ordered]@{ name = $legacyTypes[$_]; detail = 'no enabled policy blocks this legacy client type for everyone but the break-glass accounts' } }
            $legacyBlock | Where-Object { @(& $legacyShort $_).Count -gt 0 } | ForEach-Object { & $label $_ "blocks legacy authentication, but: $(@(& $legacyShort $_) -join '; ')" }
        })

    # CA-039 (Maester's MT.1035): each group a policy that is on or in report-only includes or excludes is protected: it
    # can hold a role, or it is in a restricted management administrative unit. Otherwise whoever owns the group, or
    # any of the roles that manage groups, changes whom the policy reaches. Read as Maester 3.0.0 reads it
    # (Test-MtCaGroupsRestricted), which passes over a group that is gone. Maester reads each group from beta without
    # $select (verify that such an answer carries isManagementRestricted: if it does not, Maester fails a group that a
    # restricted management administrative unit protects, which passes here). The answer for a group is yes, no or not
    # known (Get-PostureGroupProtection): a group that is not in the file has none.
    $caGroups = Read-PostureEvidenceFile -Folder $Evidence -Name '07-ca-groups'
    if ($null -ne $caGroups) {
        $groupRow = @{}
        foreach ($g in @($caGroups | Where-Object { $_ })) { $id = [string](Get-PostureValue $g 'Id'); if ($id) { $groupRow[$id] = $g } }
        $usedIn = [ordered]@{}
        foreach ($p in @($rawItems | Where-Object { [string](Get-PostureValue $_ 'state') -in 'enabled', 'enabledForReportingButNotEnforced' })) {
            foreach ($side in 'include', 'exclude') {
                foreach ($id in @(& $valuesAt $p "conditions.users.$($side)Groups")) {
                    if (-not $usedIn.Contains($id)) { $usedIn[$id] = [System.Collections.Generic.List[string]]::new() }
                    $usedIn[$id].Add("$($side)d in $([string](Get-PostureValue $p 'displayName'))")
                }
            }
        }
        $openGroups = [System.Collections.Generic.List[object]]::new(); $groupsUnknown = 0
        foreach ($id in @($usedIn.get_Keys())) {
            $state = Get-PostureGroupProtection -Row $(if ($groupRow.ContainsKey($id)) { $groupRow[$id] })
            if ($state -eq 'unknown') { $groupsUnknown++ }
            elseif ($state -eq 'open') { $name = [string](Get-PostureValue $groupRow[$id] 'DisplayName'); $openGroups.Add([ordered]@{ name = $(if ($name) { $name } else { $id }); id = $id; detail = "neither role-assignable nor management-restricted; $(@($usedIn[$id] | Select-Object -Unique) -join ', ')" }) }
        }
        $facts.caGroupsUnprotected = $openGroups.Count
        $affected.caGroupsUnprotected = @($openGroups | Sort-Object { $_.name })
        if ($groupsUnknown -gt 0) {
            $collectAgain = "Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))."
            $partial['CA-039'] = @{
                note     = "Judged on the groups that were read; whether $groupsUnknown more are protected is not known. $collectAgain"
                noAnswer = "Whether $groupsUnknown of the $($usedIn.get_Count()) groups Conditional Access policies name are protected is not known: 07-ca-groups.json does not have them, or does not say. $collectAgain"
            }
        }
    }

    # CA-025: guests sign in again within a day, on all resources and from every location. A policy for all users that leaves no guest out, one
    # for guests as a whole, or policies that name the kinds of guest between them, each kind for any organisation.
    $guestSessions = @($enabled | Where-Object { (& $allApps $_) -and (& $everyPlace $_) -and (& $within $_.session.signInFrequency ([double]$t.maxGuestSessionHours)) })
    $facts.guestSessionPolicies = $guestSessions.Count
    $heldKinds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($p in $guestSessions) {
        if (& $has $p.assignments.excludeUsers 'GuestsOrExternalUsers') { continue }
        $left = @(if ($null -ne $p.assignments.excludeGuestsOrExternal) { @(Get-PostureValue $p.assignments.excludeGuestsOrExternal 'guestOrExternalUserTypes' -AbsentIsAnswer) -join ',' -split ',' | ForEach-Object { $_.Trim() } })
        $named = @(if ((& $allUsers $p) -or (& $has $p.assignments.includeUsers 'GuestsOrExternalUsers')) { $guestKinds } else { & $kindsOf $p.assignments.includeGuestsOrExternal })
        foreach ($k in $named) { if ($k -notin $left) { $null = $heldKinds.Add($k) } }
    }
    $facts.guestKindsWithoutSessionLimit = @($guestKinds | Where-Object { -not $heldKinds.Contains($_) }).Count
    $affected.guestKindsWithoutSessionLimit = @($guestKinds | Where-Object { -not $heldKinds.Contains($_) } | ForEach-Object { [ordered]@{ name = $_; detail = "no enabled policy on all resources asks this kind of guest to sign in again within $($t.maxGuestSessionHours) hours"; moduleLabel = $true } })
    # CA-026 and CA-027: service principals under Conditional Access. One policy blocks them when Microsoft rates them
    # risky; another holds them to the networks they are known to call from.
    $forWorkloads = @($rawOn | Where-Object { (& $hasAny $_ 'conditions.clientApplications.includeServicePrincipals') -and @(Get-PostureValue $_ 'grantControls.builtInControls' -AbsentIsAnswer) -contains 'block' })
    $facts.workloadRiskPolicies = @($forWorkloads | Where-Object { & $hasAny $_ 'conditions.servicePrincipalRiskLevels' }).Count
    # CA-027 counts a policy that holds them to named networks: it blocks every location and leaves out the named
    # ones (or the trusted ones). A block on a named place, a country say, leaves every other network open.
    $facts.workloadLocationPolicies = @($forWorkloads | Where-Object { @(Get-PostureValue $_ 'conditions.locations.includeLocations' -AbsentIsAnswer) -contains 'All' -and (& $hasAny $_ 'conditions.locations.excludeLocations') }).Count
    # CA-029: phones and tablets reach the organisation's data only through apps under an app protection policy. One
    # policy with no platform condition covers both; otherwise iOS and Android each need to be named by a policy.
    # The control has to be required: offered with OR beside a control that lets any app in (MFA, an authentication
    # strength, terms of use, the retired approved client app grant) it is a choice the person can skip. Beside a
    # compliant device it is not: that phone is managed by the organisation. Nor beside a hybrid joined device,
    # which a phone cannot be. With one control the operator decides
    # nothing; with more and no operator in the snapshot the policy could be either, and has no answer.
    # The approved client app grant is such a control: Microsoft made policies with it read-only on June 30, 2026, and its
    # page says they "continue to be enforced for end users" (Migrate approved client app, 2026-05-29).
    # The policy is for all users, and for Office 365 or all resources: one for a pilot group or one app leaves the rest
    # of the data open to any app.
    $asking = @($rawOn | Where-Object {
            $apps = @(& $valuesAt $_ 'conditions.applications.includeApplications')
            @(& $valuesAt $_ 'grantControls.builtInControls') -contains 'compliantApplication' -and @(& $valuesAt $_ 'conditions.users.includeUsers') -contains 'All' -and ($apps -contains 'All' -or $apps -contains 'Office365')
        })
    $required = {
        param($policy)
        $controls = @(Get-PostureValue $policy 'grantControls.builtInControls' -AbsentIsAnswer | Where-Object { $_ } | ForEach-Object { [string]$_ })
        # Not there is not asked for (as for the built-in controls above).
        $weaker = @($controls | Where-Object { $_ -notin 'compliantApplication', 'compliantDevice', 'domainJoinedDevice' }) + @('authenticationStrength', 'termsOfUse', 'customAuthenticationFactors' | Where-Object { @(Get-PostureValue $policy "grantControls.$_" -AbsentIsAnswer | Where-Object { $_ }).Count -gt 0 })
        if ($weaker.Count -eq 0) { return $true }
        $operator = [string](Get-PostureValue $policy 'grantControls.operator')
        if (-not $operator) { return $null }
        return $operator -eq 'AND'
    }
    $protectedApps = @($asking | Where-Object { (& $required $_) -eq $true })
    $undecided = @($asking | Where-Object { $null -eq (& $required $_) })
    $names = { param($policy) @(Get-PostureValue $policy 'conditions.platforms.includePlatforms' -AbsentIsAnswer | Where-Object { $_ } | ForEach-Object { [string]$_ }) }
    $coversIn = { param([object[]] $set, [string] $platform) @($set | Where-Object { $n = @(& $names $_); $out = @(& $valuesAt $_ 'conditions.platforms.excludePlatforms'); ($n.Count -eq 0 -or $n -contains 'all' -or $n -contains $platform) -and $out -notcontains $platform -and $out -notcontains 'all' }).Count -gt 0 }
    $facts.appProtectionPolicies = $protectedApps.Count
    # A platform no policy is known to cover, where one whose operator is not in the snapshot would: unknown.
    $facts.appProtectionForIos = $(if (& $coversIn $protectedApps 'iOS') { $true } elseif (& $coversIn $undecided 'iOS') { $null } else { $false })
    $facts.appProtectionForAndroid = $(if (& $coversIn $protectedApps 'android') { $true } elseif (& $coversIn $undecided 'android') { $null } else { $false })
    if ($facts.appProtectionForIos -ne $false -and $facts.appProtectionForAndroid -ne $false -and ($null -eq $facts.appProtectionForIos -or $null -eq $facts.appProtectionForAndroid)) {
        $notEvaluated['CA-029'] = "$(& $count $undecided.Count 'enabled policy asks' 'enabled policies ask') for an app protection policy beside another control, and the snapshot does not say whether one of them is enough or all are needed (the grant's operator). $again"
    }

    # CA-033 (Maester's MT.1020): the directory synchronization accounts left out of every enabled policy for all
    # cloud apps. Older installations of Microsoft Entra Connect sign in as a user that holds Directory
    # Synchronization Accounts or On Premises Directory Sync Account, and a policy that asks that user for MFA or a
    # compliant device stops the sync; since version 2.5.76.0 a new installation signs in as a service principal,
    # which the user conditions of a policy do not reach. Read as Maester 3.0.0 reads it
    # (Test-MtCaExclusionForDirectorySyncAccount): the holders of those two roles that are not service principals,
    # from the active and eligible role assignments (by role id: built-in roles keep their template id); then each enabled policy
    # for all cloud apps, skipping one that names only guests, one that blocks only legacy clients, and one that
    # includes a sync account or role by name, and failing one that leaves them out neither by role nor each of
    # them by name. (verify) on a tenant that syncs with a user account: that the role's schedule instances list it.
    $facts.syncAccountPoliciesNotExcluding = $null
    # Without the active assignments the fact stays empty, and the check, which lists the file among its evidence,
    # has no answer that names it. The eligible ones are read beside them, as Maester's Get-MtRoleMember reads both.
    # The check lists the eligible file as optional, so the engine does not hold it to a file read in part; that is
    # asked here, with the other ways the list can fall short (Get-PostureEligibleGap: not collected, or empty when
    # PIM was refused or the summary does not say it was read). A sync account the run did not read can be left in a
    # policy, so with such a gap a policy that leaves out every account read is no answer, and one that leaves in an
    # account read still fails.
    $eligibleGap = $(if (@(Get-PosturePartialEvidence -Folder $Evidence | Where-Object { [string]$_.name -eq '04-role-assignments-pim-eligible' }).Count -gt 0) { '04-role-assignments-pim-eligible.json was read in part (Run Health says why), so who is eligible for a role is not known whole' } else { Get-PostureEligibleGap -Evidence $Evidence -OrgProfile $OrgProfile })
    if ($null -ne $roleRows) {
        $assigned = @(@($roleRows) + @($eligibleRoleRows) | Where-Object { $_ })
        $roleUnsaid = @($assigned | Where-Object { -not (Test-PostureRowValue $_ 'RoleDefinitionId') })
        $syncRows = @($assigned | Where-Object { [string](Get-PostureValue $_ 'RoleDefinitionId') -in $syncRoleIds })
        $holderUnsaid = @($syncRows | Where-Object { -not (Test-PostureRowValue $_ 'PrincipalType', 'PrincipalId') })
        if ($roleUnsaid.Count -gt 0) { $notEvaluated['CA-033'] = "$(& $count $roleUnsaid.Count 'row of the role assignments does not say which role it assigns' 'rows of the role assignments do not say which role they assign'), so who holds the directory synchronization roles is not known. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        elseif ($holderUnsaid.Count -gt 0) { $notEvaluated['CA-033'] = "$(& $count $holderUnsaid.Count 'assignment of a directory synchronization role does not say what holds it' 'assignments of a directory synchronization role do not say what holds them'). Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        else {
            $syncUsers = @($syncRows | Where-Object { [string](Get-PostureValue $_ 'PrincipalType') -ne 'servicePrincipal' } | ForEach-Object { [string](Get-PostureValue $_ 'PrincipalId') } | Sort-Object -Unique)
            # The policy as Graph sends it: a part that is not there is not set up (-AbsentIsAnswer).
            $list = { param($p, [string] $path) @(Get-PostureValue $p $path -AbsentIsAnswer | Where-Object { $_ } | ForEach-Object { [string]$_ }) }
            # No user holds either role: Connect signs in as an application, or the tenant does not sync. There is no
            # account to leave out, which Maester reports as not applicable; so does this check, once the eligible
            # assignments were read too.
            if ($syncUsers.Count -eq 0 -and $eligibleGap) { $notEvaluated['CA-033'] = "No user holds a directory synchronization role among the assignments read, and $eligibleGap. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
            elseif ($syncUsers.Count -eq 0) { $notApplicable['CA-033'] = 'No user holds Directory Synchronization Accounts or On Premises Directory Sync Account: Microsoft Entra Connect signs in as an application, or the tenant does not sync, so no policy has a sync account to leave out.' }
            $leftIn = @(if ($syncUsers.Count -gt 0) {
                    foreach ($p in $rawOn) {
                        if (@(& $list $p 'conditions.applications.includeApplications') -notcontains 'All') { continue }
                        $guestsOnly = @(& $list $p 'conditions.users.includeUsers').Count -eq 0 -and @(& $list $p 'conditions.users.includeGroups').Count -eq 0 -and @(& $list $p 'conditions.users.includeRoles').Count -eq 0 -and $null -ne (Get-PostureValue $p 'conditions.users.includeGuestsOrExternalUsers' -AbsentIsAnswer)
                        $types = @(& $list $p 'conditions.clientAppTypes')
                        $legacyBlock = @(& $list $p 'grantControls.builtInControls') -contains 'block' -and $types -contains 'exchangeActiveSync' -and $types -contains 'other'
                        if ($guestsOnly -or $legacyBlock) { continue }
                        $includeUsers = @(& $list $p 'conditions.users.includeUsers')
                        if (@($syncUsers | Where-Object { $_ -in $includeUsers }).Count -gt 0 -or @(& $list $p 'conditions.users.includeRoles' | Where-Object { $_ -in $syncRoleIds }).Count -gt 0) { continue }
                        $excludeUsers = @(& $list $p 'conditions.users.excludeUsers')
                        $byRole = @(& $list $p 'conditions.users.excludeRoles' | Where-Object { $_ -in $syncRoleIds }).Count -gt 0
                        $byName = @($syncUsers | Where-Object { $_ -notin $excludeUsers }).Count -eq 0
                        if (-not $byRole -and -not $byName) { [ordered]@{ name = [string](Get-PostureValue $p 'displayName'); id = [string](Get-PostureValue $p 'id'); detail = "applies to all cloud apps and does not leave out the directory synchronization accounts ($($syncUsers.Count)) by role or by name" } }
                    }
                })
            $affected.syncAccountPoliciesNotExcluding = @($leftIn | Sort-Object { $_.name })
            if ($syncUsers.Count -gt 0 -and $leftIn.Count -eq 0 -and $eligibleGap) { $notEvaluated['CA-033'] = "Every enabled policy for all cloud apps leaves out the directory synchronization accounts read, but $eligibleGap, and an account eligible for the role may be left in. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
            else { $facts.syncAccountPoliciesNotExcluding = $leftIn.Count }
        }
    }

    # CA-034 (after Maester's MT.1036): every object an enabled policy excludes is included by an enabled policy, so that
    # what is left out of one control is held to another. Read as Maester 3.0.0 reads it (Test-MtCaGap): users,
    # groups, roles, applications, workload identities, locations and platforms, each id an enabled policy excludes
    # against every id an enabled policy of the same kind includes, by name ("All" is not a fallback for one user).
    # Two readings differ. An emergency account, and a group known to hold only them, needs no policy that includes it:
    # Microsoft asks for these accounts to be left out of every policy that blocks or restricts sign-in (2026-06-04), and
    # so does CA-012; Maester's test fails a tenant that does. And the Directory Synchronization Accounts and On Premises
    # Directory Sync Account roles need no fallback, nor do their holders by name, as CA-033 asks for them to be left
    # out. Maester's code means to skip the first role (its comment says so) but compares the policy, not the role, so
    # its test fails a tenant that leaves the sync role out.
    $gapKinds = [ordered]@{
        user = 'conditions.users.{0}Users'; group = 'conditions.users.{0}Groups'; role = 'conditions.users.{0}Roles'
        application = 'conditions.applications.{0}Applications'; 'workload identity' = 'conditions.clientApplications.{0}ServicePrincipals'
        location = 'conditions.locations.{0}Locations'; platform = 'conditions.platforms.{0}Platforms'
    }
    $gapList = { param($p, [string] $path) @(Get-PostureValue $p $path -AbsentIsAnswer | Where-Object { $_ } | ForEach-Object { [string]$_ }) }
    $gapName = {
        param([string] $Kind, [string] $Id)
        if ($Id -eq 'AllTrusted') { return 'All trusted locations' }
        if ($resolved -is [System.Collections.IDictionary] -and $resolved.Contains($Id)) { $n = [string](Get-PostureValue $resolved[$Id] 'displayName'); if ($n) { return $n } }
        if ($Kind -eq 'location') { $n = [string](Get-PostureValue (@(Get-PostureValue $snap 'NamedLocations') | Where-Object { [string](Get-PostureValue $_ 'id') -eq $Id } | Select-Object -First 1) 'displayName'); if ($n) { return $n } }
        return $Id
    }
    $gaps = [System.Collections.Generic.List[object]]::new()
    foreach ($kind in @($gapKinds.get_Keys())) {
        $included = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($p in $rawOn) { foreach ($x in (& $gapList $p ($gapKinds[$kind] -f 'include'))) { $null = $included.Add($x) } }
        $without = [ordered]@{}
        foreach ($p in $rawOn) {
            foreach ($x in (& $gapList $p ($gapKinds[$kind] -f 'exclude'))) {
                if ($included.Contains($x) -or ($kind -eq 'role' -and $x -in $syncRoleIds) -or ($kind -eq 'user' -and $x -in $syncHolders)) { continue }
                if ($kind -in 'user', 'group' -and (& $isBreakGlass (Resolve-PostureCaRef -Snapshot $snap -Id $x -ExpectedType $kind))) { continue }
                if (-not $without.Contains($x)) { $without[$x] = [System.Collections.Generic.List[string]]::new() }
                $without[$x].Add([string](Get-PostureValue $p 'displayName'))
            }
        }
        foreach ($x in @($without.get_Keys())) { $gaps.Add([ordered]@{ name = (& $gapName $kind $x); id = $x; detail = "$kind excluded from $(@($without[$x] | Select-Object -Unique) -join ', '); no enabled policy includes it" }) }
    }
    $facts.excludedWithoutFallback = $gaps.Count
    $affected.excludedWithoutFallback = @($gaps)

    # CA-030 and CA-031: agents under Conditional Access. The conditions that name agents are in the beta form of a
    # policy, which the snapshot above does not carry, so the Entra collector saves the policies that name agents
    # as a few fields each (10-agent-ca-policies), and how many agents there are (10-agent-summary). A count that
    # was not read stays empty: a tenant is failed for having no policy only when it is known to have agents.
    $agentSummary = Read-PostureEvidenceFile -Folder $Evidence -Name '10-agent-summary'
    $facts.agentIdentities = $(if ($agentSummary) { Get-PostureValue $agentSummary 'AgentIdentities' })
    $facts.agentUsers = $(if ($agentSummary) { Get-PostureValue $agentSummary 'AgentUsers' })
    # Without the file the engine names it as what the two checks wait for (a snapshot taken by itself has none).
    $agentPolicies = Read-PostureEvidenceFile -Folder $Evidence -Name '10-agent-ca-policies'
    if ($null -ne $agentPolicies) {
        $blocking = @(@($agentPolicies) | Where-Object { $_ -and [string](Get-PostureValue $_ 'State') -eq 'enabled' -and (Get-PostureValue $_ 'Blocks') -eq $true })
        # A policy counts for agent identities only when it covers all of them, the approved ones left out at most: one
        # that names a single agent leaves every other one untouched. A row collected before CoversAllAgentIdentities
        # was written still counts when AllAgentIdentities says every agent with none left out; otherwise it cannot
        # say, and when no row is known to count the answer is unknown.
        $covers = { param($p) $c = Get-PostureValue $p 'CoversAllAgentIdentities'; if ($null -ne $c) { $c -eq $true } elseif ((Get-PostureValue $p 'AllAgentIdentities') -eq $true) { $true } elseif ((Get-PostureValue $p 'AgentIdentities') -eq $true) { $null } else { $false } }
        $agentCount = {
            param([string] $Id, $Rows)
            $known = @($Rows | Where-Object { (& $covers $_) -eq $true }).Count
            if ($known -gt 0 -or @($Rows | Where-Object { $null -eq (& $covers $_) }).Count -eq 0) { return $known }
            if ($facts.agentIdentities -ne 0) { $notEvaluated[$Id] = 'A policy that names agent identities was collected before TenantKeep read whether it covers all of them or only some; collect again (Invoke-PostureCollection -Collector Entra).' }
            return $null
        }
        $facts.agentIdentityBlockPolicies = & $agentCount 'CA-030' $blocking
        $facts.agentUserBlockPolicies = @($blocking | Where-Object { (Get-PostureValue $_ 'AgentUsers') -eq $true }).Count
        $facts.agentRiskPolicies = & $agentCount 'CA-031' @($blocking | Where-Object { (([string](Get-PostureValue $_ 'RiskLevels')) -split ',') -contains 'high' })
    }
    # When CA-031 asks for the policy. thresholds.agentRiskPolicyWhen 'agents' (the default): once the tenant has an
    # agent identity. 'licensed' (CISA's baseline): once it holds Agent 365 or Microsoft 365 E7, agents or none, as
    # ScubaGear v2.0.0 judges MS.AAD.9.1 (AADConfig.rego: not applicable without one of those SKUs with enabled units,
    # otherwise an enabled policy that blocks all agent identities at high risk). The licence is read from the run's
    # subscribed SKUs (Get-PostureOwnedFeature: Agent 365 by itself or inside Microsoft 365 E7, a suspended or deleted
    # subscription not counted); the profile has no licence name for Agent 365, so it cannot say. A policy that is
    # there passes either way, as ScubaGear passes it; without one, a list that was not read, or read empty, is no
    # answer, never "not licensed".
    $facts.riskPolicyOnlyWithAgents = [string]$t.agentRiskPolicyWhen -ne 'licensed'
    if ([string]$t.agentRiskPolicyWhen -eq 'licensed' -and -not ($facts.Contains('agentRiskPolicies') -and $facts['agentRiskPolicies'] -ge 1)) {
        $skus = Read-PostureEvidenceFile -Folder $Evidence -Name '01-subscribed-skus'
        $skuRows = @($skus | Where-Object { $_ })
        if ($null -eq $skus) { $notEvaluated['CA-031'] = "Whether the tenant holds Agent 365 or Microsoft 365 E7 is not known: 01-subscribed-skus.json was not collected ($(Get-PostureResumeCommand -Collector Entra))." }
        elseif (@(Get-PosturePartialEvidence -Folder $Evidence | Where-Object { [string]$_.name -eq '01-subscribed-skus' }).Count -gt 0) { $notEvaluated['CA-031'] = "Whether the tenant holds Agent 365 or Microsoft 365 E7 is not known: 01-subscribed-skus.json was read in part (Run Health says why; $(Get-PostureResumeCommand -Collector Entra))." }
        elseif ($skuRows.Count -eq 0) { $notEvaluated['CA-031'] = 'Whether the tenant holds Agent 365 or Microsoft 365 E7 is not known: 01-subscribed-skus.json was read and lists no subscription, and the profile has no licence name for either. A policy that blocks every agent identity at high risk passes this check whatever the licences.' }
        elseif ('agent365' -notin @(Get-PostureOwnedFeature -Sku $skuRows)) { $notApplicable['CA-031'] = 'The tenant holds neither Agent 365 nor Microsoft 365 E7, which CISA''s baseline asks for before a risk policy for agents (MS.AAD.9.1).' }
    }

    # A threshold that picks a reading, set to one the provider does not know, leaves its check with no answer.
    $problems = Get-PostureThresholdProblem -Thresholds $t -Choice @{ 'CA-003' = @{ name = 'adminRoleList'; values = 'microsoft', 'microsoftAndCisa' }; 'CA-004' = @{ name = 'riskPolicyControl'; values = 'any', 'blockHigh' }; 'CA-005' = @{ name = 'compliantDeviceScope'; values = 'office365Desktop', 'allAppsAllPlatforms' }; 'CA-031' = @{ name = 'agentRiskPolicyWhen'; values = 'agents', 'licensed' } }
    foreach ($id in 'CA-001', 'CA-002', 'CA-003', 'CA-004', 'CA-005', 'CA-017', 'CA-032') {
        $outside = Get-PostureThresholdProblem -Thresholds $t -Choice @{ $id = @{ name = 'policyExclusions'; values = 'microsoft', 'breakGlassOnly' } }
        if ($outside.Contains($id) -and -not $problems.Contains($id)) { $problems[$id] = $outside[$id] }
    }
    foreach ($id in @($problems.get_Keys())) { $notEvaluated[$id] = $problems[$id] }
    # A policy in a state this version does not know: the facts once more for each state it could be in. The
    # policy is named by its id and name, and the state as Graph gave it.
    $alternatives = $null
    # Every policy in an unknown state is given the same state in each alternative (three runs, not every mix of
    # states). That assumes no check's answer turns on a mix of states; none that does was found (2026-12-04).
    if (-not $UnknownStateAs -and $oddState.Count -gt 0) {
        $named = @($oddState | Select-Object -First 5 | ForEach-Object { "$([string](Get-PostureValue $_ 'displayName')) ($([string](Get-PostureValue $_ 'id'))): '$([string](Get-PostureValue $_ 'state'))'" })
        $more = $(if ($oddState.Count -gt 5) { " and $($oddState.Count - 5) more" } else { '' })
        $alternatives = @{
            reason    = "$($oddState.Count) Conditional Access $(if ($oddState.Count -eq 1) { 'policy is' } else { 'policies are' }) in a state TenantKeep does not know, so whether $(if ($oddState.Count -eq 1) { 'it is' } else { 'they are' }) in force is not known, and the answer turns on it: $($named -join '; ')$more. Check the policy in the Entra admin center; a later version of TenantKeep may know the state."
            # A person can read the state in the Entra admin center, so the AI brief asks for it under this cause.
            cause     = 'caPolicyState'
            notJudged = "Not judged: $($oddState.Count) Conditional Access $(if ($oddState.Count -eq 1) { 'policy' } else { 'policies' }) in a state TenantKeep does not know ($($named -join '; ')$more). The check fails whichever state $(if ($oddState.Count -eq 1) { 'it is' } else { 'they are' }) in."
            results   = @(foreach ($as in $knownStates) { Get-PostureCaFact -Evidence $Evidence -OrgProfile $OrgProfile -Thresholds $Thresholds -UnknownStateAs $as })
        }
    }
    return @{
        alternatives  = $alternatives
        available     = $true
        facts         = $facts
        affected      = $affected
        notEvaluated  = $notEvaluated
        notApplicable = $notApplicable
        notes         = $notes
        partial       = $partial
        evidence      = @('policies.json', 'named-locations.json', 'auth-strengths.json', 'resolved-names.json', 'group-scope.json', '07-ca-groups.json', '10-agent-ca-policies.json', '10-agent-summary.json')
    }
}
