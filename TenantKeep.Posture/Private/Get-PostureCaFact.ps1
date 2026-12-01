# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-PostureCaFact {
    <#
    .SYNOPSIS
        Fact provider for the Conditional Access domain (spec 4.3). Reads an Export-PostureCaSnapshot folder.
    .DESCRIPTION
        Called once per run by the check engine. Returns facts (numbers, booleans, lists) that the checks/ca.json pass
        expressions compare against thresholds, plus the affected-object lists behind them. Thresholds read:
        maxExclusionGroupMembers, reportOnlyMaxDays, disabledMaxDays, namePattern. Profile read: breakGlass (UPNs or
        display names), platforms, thresholds.namePattern.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [string] $Evidence,
        [Parameter()] [System.Collections.IDictionary] $OrgProfile = @{},
        [Parameter()] [System.Collections.IDictionary] $Thresholds = @{}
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
        return @{ available = $false; reason = "The Conditional Access snapshot is incomplete: $(@($absent | ForEach-Object { "$_.json" }) -join ', ') missing. Take it again (Resume-PostureRun -Collector Entra, or Export-PostureCaSnapshot)." }
    }
    # A snapshot whose files do not say what they are is no snapshot: no answer, never a provider that fails.
    try { $snap = Import-PostureCaSnapshot -Path $Evidence }
    catch {
        Write-Verbose "Import-PostureCaSnapshot: $($_.Exception.Message)"
        return @{ available = $false; reason = 'The Conditional Access snapshot could not be read as one: its metadata.json does not say it is a Conditional Access snapshot. Take it again (Resume-PostureRun -Collector Entra, or Export-PostureCaSnapshot).' }
    }
    # A policy that does not say its id, name or state, a named location its id or kind (or, for an IP range,
    # whether it is trusted: a country location has no such property), a group its id, or the snapshot when it was
    # taken, cannot be read: nothing is judged. The rest of a policy is read as Graph sends it, where a part that is
    # not there is not set up (ConvertTo-PostureCaPolicyModel).
    # A policies file saved as Graph's page ({ value = [...] }) holds its policies under value.
    $listed = @($snap.Policies | ForEach-Object { if ($_ -is [System.Collections.IDictionary] -and $_.Contains('value') -and -not $_.Contains('id')) { $_['value'] } else { $_ } } | Where-Object { $_ })
    $vague = @($listed | Where-Object { -not (Test-PostureRowValue $_ 'id', 'displayName', 'state') })
    $locationsVague = @($snap.NamedLocations | Where-Object { -not (Test-PostureRowValue $_ 'id', '@odata.type') -or ([string](Get-PostureValue $_ '@odata.type') -match 'ipNamedLocation' -and -not (Test-PostureValuePresent $_ 'isTrusted')) })
    $scopeVague = @($snap.GroupScope.get_Values() | Where-Object { -not (Test-PostureRowValue $_ 'groupId') })
    if ($vague.Count -gt 0 -or $locationsVague.Count -gt 0 -or $scopeVague.Count -gt 0 -or -not (Test-PostureRowValue $snap.Metadata 'timestampUtc')) {
        return @{ available = $false; reason = 'A policy, named location or group in the Conditional Access snapshot does not say its id, name or state, so the snapshot cannot be read whole. Take it again (Resume-PostureRun -Collector Entra, or Export-PostureCaSnapshot).' }
    }
    $t = @{ maxExclusionGroupMembers = 25; reportOnlyMaxDays = 90; disabledMaxDays = 90; namePattern = $null; registrationControl = 'any'; maxGuestSessionHours = 24 }
    foreach ($k in @($Thresholds.Keys)) { $t[$k] = $Thresholds[$k] }
    $namePattern = $t.namePattern
    if (-not $namePattern -and $OrgProfile.Contains('thresholds') -and $OrgProfile.thresholds -and $OrgProfile.thresholds.Contains('namePattern')) { $namePattern = $OrgProfile.thresholds.namePattern }
    $modelParams = @{ Snapshot = $snap; ExclusionGroupThreshold = [int]$t.maxExclusionGroupMembers; ReportOnlyDays = [int]$t.reportOnlyMaxDays; DisabledDays = [int]$t.disabledMaxDays }
    if ($namePattern) { $modelParams.NamePattern = [string]$namePattern }
    $policies = @(ConvertTo-PostureCaPolicyModel @modelParams)
    $enabled = @($policies | Where-Object { $_.state -eq 'enabled' })

    # Break-glass accounts: from the profile, else any excluded user or group whose name says so.
    $bgNames = @($OrgProfile['breakGlass'] | Where-Object { $_ })
    $isBreakGlass = {
        param($Ref)
        if ($bgNames.Count -gt 0) { return [bool]($bgNames | Where-Object { $_ -eq $Ref.name -or $_ -eq (Get-PostureValue $Ref 'userPrincipalName') }) }
        return ([string]$Ref.name -match '(?i)break.?glass|emergency') -or ([string](Get-PostureValue $Ref 'userPrincipalName') -match '(?i)break.?glass|emergency')
    }
    $bgFound = @{}
    foreach ($p in $policies) { foreach ($r in @($p.assignments.excludeUsers) + @($p.assignments.excludeGroups)) { if (& $isBreakGlass $r) { $bgFound[$r.id] = $r.name } } }
    $breakGlassIdentified = ($bgNames.Count -gt 0) -or ($bgFound.Count -gt 0)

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
    $again = 'Take the snapshot again (Resume-PostureRun -Collector Entra, or Export-PostureCaSnapshot).'
    $breakGlassOnly = {
        param($p)
        $users = @($p.assignments.excludeUsers); $groups = @($p.assignments.excludeGroups)
        @($p.assignments.excludeRoles).Count -eq 0 -and
        @($users | Where-Object { -not (& $isBreakGlass $_) }).Count -eq 0 -and
        @($groups | Where-Object { -not (& $isBreakGlass $_) }).Count -eq 0
    }
    $label = { param($p, [string] $detail) [ordered]@{ name = $p.name; id = $p.id; detail = $detail } }

    $facts = [ordered]@{}
    $affected = [ordered]@{}
    $notEvaluated = @{}

    # CA-001 legacy auth
    $legacyBlock = @($enabled | Where-Object { (& $blocks $_) -and (& $legacyOnly $_) -and (& $allUsers $_) })
    $facts.legacyAuthBlockPolicies = @($legacyBlock | Where-Object { (& $groupsNarrow $_) -and @(& $unreadIn $_).Count -eq 0 }).Count
    $affected.legacyAuthBroadExclusions = @($legacyBlock | Where-Object { -not (& $groupsNarrow $_) } | ForEach-Object { & $label $_ 'blocks legacy auth but excludes a group over the threshold' })
    $legacyUnknown = @($legacyBlock | Where-Object { (& $groupsNarrow $_) -and @(& $unreadIn $_).Count -gt 0 })
    if ($facts.legacyAuthBlockPolicies -eq 0 -and $legacyUnknown.Count -gt 0) {
        $names = @($legacyUnknown | ForEach-Object { & $unreadIn $_ } | ForEach-Object { [string]$_.name } | Sort-Object -Unique)
        $notEvaluated['CA-001'] = "Legacy authentication is blocked by $($legacyUnknown.Count) policy(ies) that exclude a group whose members could not be read ($($names -join ', ')), so whether the exclusions stay under the threshold is not known. $again"
    }

    # CA-002 MFA for all users
    $mfaAll = @($enabled | Where-Object { (& $allUsers $_) -and (& $allApps $_) -and (& $mfaLevel $_) -ge 1 })
    $facts.mfaAllUsersPolicies = @($mfaAll | Where-Object { & $breakGlassOnly $_ }).Count
    $affected.mfaAllUsersWithExtraExclusions = @($mfaAll | Where-Object { -not (& $breakGlassOnly $_) } | ForEach-Object { & $label $_ "excludes more than break-glass: $(@(@($_.assignments.excludeUsers) + @($_.assignments.excludeGroups) + @($_.assignments.excludeRoles) | Where-Object { -not (& $isBreakGlass $_) } | ForEach-Object { $_.name }) -join ', ')" })

    # CA-003 phishing-resistant for admin roles (verify: Microsoft's recommended 14 roles)
    $adminRoles = @('Global Administrator', 'Application Administrator', 'Authentication Administrator', 'Billing Administrator', 'Cloud Application Administrator',
        'Conditional Access Administrator', 'Exchange Administrator', 'Helpdesk Administrator', 'Password Administrator', 'Privileged Authentication Administrator',
        'Privileged Role Administrator', 'Security Administrator', 'SharePoint Administrator', 'User Administrator')
    $phish = @($enabled | Where-Object { (& $mfaLevel $_) -ge 3 -and (& $allApps $_) })
    $coveredRoles = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($p in $phish) {
        if ((& $allUsers $p) -and @($p.assignments.excludeRoles).Count -eq 0) { foreach ($r in $adminRoles) { $null = $coveredRoles.Add($r) } }
        foreach ($r in @($p.assignments.includeRoles)) { $null = $coveredRoles.Add([string]$r.name) }
    }
    $facts.adminRolesTotal = $adminRoles.Count
    $facts.adminRolesPhishingResistant = @($adminRoles | Where-Object { $coveredRoles.Contains($_) }).Count
    $affected.adminRolesWithoutPhishingResistant = @($adminRoles | Where-Object { -not $coveredRoles.Contains($_) } | ForEach-Object { [ordered]@{ name = $_; detail = 'no enabled policy requires phishing-resistant MFA for this role' } })

    # CA-004 risk policies
    $facts.signInRiskPolicies = @($enabled | Where-Object { @($_.conditions.signInRiskLevels).Count -gt 0 -and ((& $mfaLevel $_) -ge 1 -or (& $blocks $_)) }).Count
    $facts.userRiskPolicies = @($enabled | Where-Object { @($_.conditions.userRiskLevels).Count -gt 0 -and ((& $mfaLevel $_) -ge 1 -or (& $blocks $_) -or @($_.grant.builtInControls) -contains 'passwordChange') }).Count

    # CA-005 device compliance for Office 365 on the desktop platforms in scope
    $platformsInScope = @($OrgProfile['platforms'] | Where-Object { $_ -in @('windows', 'macOS') })
    if ($platformsInScope.Count -eq 0) { $platformsInScope = @('windows', 'macOS') }
    $compliance = @($enabled | Where-Object { @($_.grant.builtInControls | Where-Object { $_ -in @('compliantDevice', 'domainJoinedDevice') }).Count -gt 0 -and (& $office365OrAll $_) -and (& $allUsers $_) })
    $coveredPlatforms = @($platformsInScope | Where-Object { $plat = $_; @($compliance | Where-Object { @($_.conditions.includePlatforms).Count -eq 0 -or @($_.conditions.includePlatforms) -contains 'all' -or @($_.conditions.includePlatforms) -contains $plat }).Count -gt 0 })
    $facts.devicePlatformsRequired = $platformsInScope.Count
    $facts.devicePlatformsWithCompliance = $coveredPlatforms.Count
    $affected.devicePlatformsWithoutCompliance = @($platformsInScope | Where-Object { $_ -notin $coveredPlatforms } | ForEach-Object { [ordered]@{ name = $_; detail = 'no enabled policy requires a compliant device for Office 365 on this platform' } })

    # CA-006, CA-014 pileups from the model's health flags
    $affected.reportOnlyOverThreshold = @($policies | Where-Object { $_.healthFlags | Where-Object { $_.code -eq 'reportOnlyAge' } } | ForEach-Object { & $label $_ (($_.healthFlags | Where-Object { $_.code -eq 'reportOnlyAge' }).message) })
    $facts.reportOnlyOverThreshold = $affected.reportOnlyOverThreshold.Count
    $affected.disabledOverThreshold = @($policies | Where-Object { $_.healthFlags | Where-Object { $_.code -eq 'disabledAge' } } | ForEach-Object { & $label $_ (($_.healthFlags | Where-Object { $_.code -eq 'disabledAge' }).message) })
    $facts.disabledOverThreshold = $affected.disabledOverThreshold.Count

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
    $partial = @{}
    if ($notCounted.Count -gt 0) {
        $partial['CA-007'] = @{
            note     = "Judged on the excluded groups whose members were read; the members of $($notCounted.Count) could not be read: $($notCounted -join ', ')."
            noAnswer = "No excluded group over the threshold among those whose members were read, but the members of $($notCounted.Count) could not be read: $($notCounted -join ', '). $again"
        }
    }

    # CA-008 trusted-location bypass on MFA policies
    $trustedIds = @((Get-PostureValue $snap 'NamedLocations') | Where-Object { Get-PostureValue $_ 'isTrusted' } | ForEach-Object { [string](Get-PostureValue $_ 'id') })
    # CA-028: a named location marked as trusted, which ID Protection also uses to judge sign-in risk.
    $facts.trustedNamedLocations = $trustedIds.Count
    $bypass = @($enabled | Where-Object { (& $mfaLevel $_) -ge 1 -and @(@($_.conditions.excludeLocations) | Where-Object { $_.id -eq 'AllTrusted' -or $_.id -in $trustedIds }).Count -gt 0 })
    $affected.trustedLocationMfaBypass = @($bypass | ForEach-Object { & $label $_ "skips MFA from: $(@($_.conditions.excludeLocations | ForEach-Object { $_.name }) -join ', ')" })
    $facts.trustedLocationMfaBypass = $affected.trustedLocationMfaBypass.Count

    # CA-009 admin session controls
    $facts.adminSessionControlPolicies = @($enabled | Where-Object {
            @($_.assignments.includeRoles).Count -gt 0 -and $_.session.signInFrequency -and (Get-PostureValue $_.session.signInFrequency 'isEnabled' -AbsentIsAnswer) -and
            $_.session.persistentBrowser -and (Get-PostureValue $_.session.persistentBrowser 'isEnabled' -AbsentIsAnswer) -and (Get-PostureValue $_.session.persistentBrowser 'mode' -AbsentIsAnswer) -eq 'never'
        }).Count

    # CA-010 token protection
    $facts.tokenProtectionPolicies = @($policies | Where-Object { $_.state -in @('enabled', 'reportOnly') -and $_.session.secureSignInSession -and (Get-PostureValue $_.session.secureSignInSession 'isEnabled' -AbsentIsAnswer) }).Count

    # CA-011 Microsoft-managed policies
    $managed = @($policies | Where-Object { $_.name -like 'Microsoft-managed:*' })
    $facts.microsoftManagedPolicies = $managed.Count
    $affected.microsoftManagedDisabled = @($managed | Where-Object { $_.state -eq 'disabled' } | ForEach-Object { & $label $_ 'Microsoft-managed policy is disabled' })
    $facts.microsoftManagedDisabled = $affected.microsoftManagedDisabled.Count

    # CA-012 break-glass excluded from every blocking policy
    $facts.breakGlassIdentified = $breakGlassIdentified
    $blocking = @($enabled | Where-Object { & $blocks $_ })
    $affected.blockPoliciesMissingBreakGlass = @($blocking | Where-Object { @(@($_.assignments.excludeUsers) + @($_.assignments.excludeGroups) | Where-Object { & $isBreakGlass $_ }).Count -eq 0 } | ForEach-Object { & $label $_ 'blocks access without excluding a break-glass account or group' })
    $facts.blockPoliciesMissingBreakGlass = $affected.blockPoliciesMissingBreakGlass.Count
    $facts.blockPolicies = $blocking.Count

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
        # or more names structured counts as a convention; the rest are the finding either way. Connor, 2026-10-15: a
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
    $registrationManaged = @($registration | Where-Object { @($_.grant.builtInControls | Where-Object { $_ -in @('compliantDevice', 'domainJoinedDevice') }).Count -gt 0 })
    $registrationAny = @($registration | Where-Object { $_ -in $registrationManaged -or (& $blocks $_) -or (& $mfaLevel $_) -ge 1 })
    $facts.registrationPolicies = $registrationAny.Count
    $facts.registrationPoliciesManagedDevice = $registrationManaged.Count
    $facts.registrationProtected = $(if ([string]$t.registrationControl -eq 'managedDevice') { $registrationManaged.Count -gt 0 } else { $registrationAny.Count -gt 0 })

    # CA-016: device code sign-in blocked for everyone. Read from the snapshot as Graph sent it: the policy model leaves
    # authentication flows out. A snapshot whose API version does not return them at all cannot say (verify v1.0).
    $raw = Read-PostureEvidenceFile -Folder $Evidence -Name 'policies'
    $rawItems = @($(if ($raw -is [System.Collections.IDictionary] -and $raw.Contains('value')) { $raw['value'] } else { $raw }) | Where-Object { $_ })
    $carriesFlows = @($rawItems | Where-Object { $c = Get-PostureValue $_ 'conditions' -AbsentIsAnswer; $c -is [System.Collections.IDictionary] -and $c.Contains('authenticationFlows') }).Count -gt 0
    if ($rawItems.Count -gt 0 -and -not $carriesFlows) { $notEvaluated['CA-016'] = 'The Conditional Access snapshot carries no authentication flows, so a device code block cannot be read from it. Take the snapshot again (Export-PostureCaSnapshot -ApiVersion beta) and check the policy in the portal.' }
    else {
        $deviceCode = @($rawItems | Where-Object {
                [string](Get-PostureValue $_ 'state') -eq 'enabled' -and @(Get-PostureValue $_ 'grantControls.builtInControls' -AbsentIsAnswer) -contains 'block' -and
                @(Get-PostureValue $_ 'conditions.users.includeUsers' -AbsentIsAnswer) -contains 'All' -and [string](Get-PostureValue $_ 'conditions.authenticationFlows.transferMethods' -AbsentIsAnswer) -match 'deviceCodeFlow'
            })
        $facts.deviceCodeFlowBlockPolicies = $deviceCode.Count
        # CA-018: authentication transfer, the QR code that carries a signed-in session from a computer to a phone. The
        # same condition of the same snapshot as the device code block.
        $facts.authTransferBlockPolicies = @($rawItems | Where-Object {
                [string](Get-PostureValue $_ 'state') -eq 'enabled' -and @(Get-PostureValue $_ 'grantControls.builtInControls' -AbsentIsAnswer) -contains 'block' -and
                @(Get-PostureValue $_ 'conditions.users.includeUsers' -AbsentIsAnswer) -contains 'All' -and [string](Get-PostureValue $_ 'conditions.authenticationFlows.transferMethods' -AbsentIsAnswer) -match 'authenticationTransfer'
            }).Count
    }
    if ($notEvaluated.ContainsKey('CA-016')) { $notEvaluated['CA-018'] = 'The Conditional Access snapshot carries no authentication flows, so a block on authentication transfer cannot be read from it. Take the snapshot again (Export-PostureCaSnapshot -ApiVersion beta) and check the policy in the portal.' }

    # CA-019: the approved client app grant, which Microsoft has retired in favour of app protection policy. A policy
    # that still asks for it stops granting access to the apps it was written for.
    $retiredGrant = @($enabled | Where-Object { @($_.grant.builtInControls) -contains 'approvedApplication' })
    $facts.retiredGrantPolicies = $retiredGrant.Count
    $affected.retiredGrantPolicies = @($retiredGrant | ForEach-Object { & $label $_ 'asks for an approved client app' })

    # CA-020: user risk and sign-in risk in one policy. A policy applies only when every condition is met, so this
    # one acts only on a risky sign-in by a user who is already at risk, and misses each of the two on its own.
    $bothRisks = @($enabled | Where-Object { @($_.conditions.signInRiskLevels).Count -gt 0 -and @($_.conditions.userRiskLevels).Count -gt 0 })
    $facts.combinedRiskPolicies = $bothRisks.Count
    $affected.combinedRiskPolicies = @($bothRisks | ForEach-Object { & $label $_ 'has a user risk and a sign-in risk condition, and applies only when both are met' })

    # CA-021: a block for device platforms the tenant does not name: every platform included, the known ones excluded.
    $facts.unknownPlatformBlockPolicies = @($enabled | Where-Object { (& $blocks $_) -and @($_.conditions.includePlatforms) -contains 'all' -and @($_.conditions.excludePlatforms | Where-Object { $_ }).Count -gt 0 }).Count

    # CA-022: a device the organisation does not manage gets a browser session that ends: no "stay signed in", and a
    # sign-in again after some hours. A policy counts when its device filter picks out unmanaged devices (it includes
    # the ones that are not compliant, or excludes the ones that are) and it sets the session control.
    $unmanaged = {
        param($p)
        $filter = $p.conditions.deviceFilter
        $mode = [string](Get-PostureValue $filter 'mode' -AbsentIsAnswer); $rule = [string](Get-PostureValue $filter 'rule' -AbsentIsAnswer)
        ($mode -eq 'include' -and $rule -match '(?i)device\.isCompliant\s+-ne\s+True') -or ($mode -eq 'exclude' -and $rule -match '(?i)device\.isCompliant\s+-eq\s+True')
    }
    $forUnmanaged = @($enabled | Where-Object { & $unmanaged $_ })
    $facts.unmanagedNonPersistentPolicies = @($forUnmanaged | Where-Object { (Get-PostureValue $_.session.persistentBrowser 'isEnabled' -AbsentIsAnswer) -eq $true -and [string](Get-PostureValue $_.session.persistentBrowser 'mode' -AbsentIsAnswer) -eq 'never' }).Count
    $facts.unmanagedSignInFrequencyPolicies = @($forUnmanaged | Where-Object { (Get-PostureValue $_.session.signInFrequency 'isEnabled' -AbsentIsAnswer) -eq $true }).Count

    # CA-023: Office 365 told to apply its own limits on a device that is not managed (no download, no sync), which
    # SharePoint and Exchange then enforce.
    $facts.appEnforcedRestrictionPolicies = @($enabled | Where-Object { (& $allUsers $_) -and (& $office365OrAll $_) -and (Get-PostureValue $_.session.applicationEnforcedRestrictions 'isEnabled' -AbsentIsAnswer) -eq $true }).Count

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
    # CA-025: guests sign in again within a day. A policy counts when it names guests, or names all users without
    # leaving guests out, and sets a sign-in frequency of at most the threshold.
    $reachesGuests = {
        param($policy)
        $include = @(Get-PostureValue $policy 'conditions.users.includeUsers' -AbsentIsAnswer | ForEach-Object { [string]$_ })
        $exclude = @(Get-PostureValue $policy 'conditions.users.excludeUsers' -AbsentIsAnswer | ForEach-Object { [string]$_ })
        ($null -ne (Get-PostureValue $policy 'conditions.users.includeGuestsOrExternalUsers' -AbsentIsAnswer)) -or ($include -contains 'GuestsOrExternalUsers') -or
        ($include -contains 'All' -and $null -eq (Get-PostureValue $policy 'conditions.users.excludeGuestsOrExternalUsers' -AbsentIsAnswer) -and $exclude -notcontains 'GuestsOrExternalUsers')
    }
    $shortSession = {
        param($policy)
        $f = Get-PostureValue $policy 'sessionControls.signInFrequency' -AbsentIsAnswer
        if (-not $f -or (Get-PostureValue $f 'isEnabled' -AbsentIsAnswer) -ne $true) { return $false }
        if ([string](Get-PostureValue $f 'frequencyInterval' -AbsentIsAnswer) -eq 'everyTime') { return $true }
        $hours = [double](Get-PostureValue $f 'value' -AbsentIsAnswer) * $(if ([string](Get-PostureValue $f 'type' -AbsentIsAnswer) -eq 'days') { 24 } else { 1 })
        return ($hours -gt 0 -and $hours -le [double]$t.maxGuestSessionHours)
    }
    $facts.guestSessionPolicies = @($rawOn | Where-Object { (& $reachesGuests $_) -and (& $shortSession $_) }).Count
    # CA-026 and CA-027: service principals under Conditional Access. One policy blocks them when Microsoft rates them
    # risky; another holds them to the networks they are known to call from.
    $forWorkloads = @($rawOn | Where-Object { (& $hasAny $_ 'conditions.clientApplications.includeServicePrincipals') -and @(Get-PostureValue $_ 'grantControls.builtInControls' -AbsentIsAnswer) -contains 'block' })
    $facts.workloadRiskPolicies = @($forWorkloads | Where-Object { & $hasAny $_ 'conditions.servicePrincipalRiskLevels' }).Count
    $facts.workloadLocationPolicies = @($forWorkloads | Where-Object { (& $hasAny $_ 'conditions.locations.includeLocations') -or (& $hasAny $_ 'conditions.locations.excludeLocations') }).Count
    # CA-029: phones and tablets reach the organisation's data only through apps under an app protection policy. One
    # policy with no platform condition covers both; otherwise iOS and Android each need to be named by a policy.
    $protectedApps = @($rawOn | Where-Object { @(Get-PostureValue $_ 'grantControls.builtInControls' -AbsentIsAnswer) -contains 'compliantApplication' })
    $names = { param($policy) @(Get-PostureValue $policy 'conditions.platforms.includePlatforms' -AbsentIsAnswer | Where-Object { $_ } | ForEach-Object { [string]$_ }) }
    $covers = { param([string] $platform) @($protectedApps | Where-Object { $n = @(& $names $_); $n.Count -eq 0 -or $n -contains 'all' -or $n -contains $platform }).Count -gt 0 }
    $facts.appProtectionPolicies = $protectedApps.Count
    $facts.appProtectionForIos = & $covers 'iOS'
    $facts.appProtectionForAndroid = & $covers 'android'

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
        $facts.agentIdentityBlockPolicies = @($blocking | Where-Object { (Get-PostureValue $_ 'AgentIdentities') -eq $true }).Count
        $facts.agentUserBlockPolicies = @($blocking | Where-Object { (Get-PostureValue $_ 'AgentUsers') -eq $true }).Count
        $facts.agentRiskPolicies = @($blocking | Where-Object { (Get-PostureValue $_ 'AgentIdentities') -eq $true -and (([string](Get-PostureValue $_ 'RiskLevels')) -split ',') -contains 'high' }).Count
    }

    return @{
        available    = $true
        facts        = $facts
        affected     = $affected
        notEvaluated = $notEvaluated
        partial      = $partial
        evidence     = @('policies.json', 'named-locations.json', 'auth-strengths.json', 'resolved-names.json', 'group-scope.json', '10-agent-ca-policies.json', '10-agent-summary.json')
    }
}
