# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-PostureCollaborationFact {
    <#
    .SYNOPSIS
        Fact provider for the collaboration domain (spec 4.6): SharePoint tenant sharing settings, site ownership,
        restricted access control, the Microsoft 365 group expiration policy, and Teams federation, guest access,
        meeting lobby and app permission settings.
    .DESCRIPTION
        Reads spo-tenant-settings, spo-sites-summary, 07-groups-ownerless, 02-group-lifecycle-policy and the
        teams-* files. Thresholds read: maxAnonymousLinkDays, maxGuestExpireDays, minOneDriveRetentionDays,
        maxIdleSignOutMinutes, maxVerificationCodeReauthDays, maxSharingLevel, maxOneDriveSharingLevel,
        sharingDomainRestriction, lobbyCountsDialIn. Profile read: externalCollaboration.
        The oversharing views that need SharePoint Advanced Management reports (Everyone-except-external sites, active
        anonymous links, inactive sites) are not collected yet.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [string] $Evidence,
        [Parameter()] [System.Collections.IDictionary] $OrgProfile = @{},
        [Parameter()] [System.Collections.IDictionary] $Thresholds = @{}
    )

    $ErrorActionPreference = 'Stop'
    $t = @{ maxAnonymousLinkDays = 30; maxGuestExpireDays = 60; minOneDriveRetentionDays = 30; maxIdleSignOutMinutes = 480; maxVerificationCodeReauthDays = 30; maxSharingLevel = 'newGuests'; maxOneDriveSharingLevel = 'newGuests'; sharingDomainRestriction = 'allowOrBlockList'; lobbyCountsDialIn = $false }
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
    # Typed reads that keep a setting that did not come back as no value, never as off, zero or empty.
    $flag = { param($o, [string] $p) Get-PostureFlag $o $p }
    $num = { param($o, [string] $p) Get-PostureNumber $o $p }
    $text = { param($o, [string] $p) Get-PostureText $o $p }
    # A test of a value that is not there is no answer.
    $isIn = { param($Value, [string[]] $Set) if ($null -eq $Value) { $null } else { [string]$Value -in $Set } }
    $facts = [ordered]@{}; $affected = [ordered]@{}; $notEvaluated = @{}
    $missing = { param([string[]] $Ids, [string] $File, [string] $Collector) foreach ($id in $Ids) { $notEvaluated[$id] = "$File.json was not collected (Invoke-PostureCollection -Collector $Collector; check errors.txt)." } }

    # The SharePoint admin read when it was collected, otherwise the part Graph returns (Read-PostureSharePointSetting).
    $spoRead = Read-PostureSharePointSetting -Evidence $Evidence
    $spo = $(if ($spoRead) { $spoRead.settings } else { $null })
    $graphOnly = $null -ne $spoRead -and $spoRead.source -eq 'graph'
    $adminOnly = { param([string] $Id, [string] $What) $notEvaluated[$Id] = "Graph's SharePoint settings do not include $What. It needs the SharePoint admin read: the TenantKeep SharePoint app for named admins (deploy/setup/Grant-PostureSharePointAccess.ps1), or the Windows collector, Get-SpoBaseline.ps1 (Export-PostureCollector -Kind SharePoint writes it with its instructions), brought in with Import-PostureEvidence." }
    $teamsFed = & $load 'teams-federation'
    if ($null -eq $spo -and $null -eq $teamsFed) { return @{ available = $false; reason = 'No SharePoint or Teams evidence in the folder (the Entra collector reads Graph''s SharePoint settings; Invoke-PostureCollection -Collector Teams needs a Teams session).' } }

    # How open a sharing level is, from only people in the organisation to Anyone links, and the most open a limit
    # (thresholds.maxSharingLevel for SharePoint, maxOneDriveSharingLevel for OneDrive) allows. The default limit is
    # new guests, so only Anyone fails; CISA's baseline (MS.SHAREPOINT.1.1 and 1.2) sets existing guests. A level
    # SharePoint does not use, or a limit not named here, has no answer.
    $levelRank = @{ Disabled = 0; ExistingExternalUserSharingOnly = 1; ExternalUserSharingOnly = 2; ExternalUserAndGuestSharing = 3 }
    $limitRank = @{ organization = 0; existingGuests = 1; newGuests = 2; anyone = 3 }
    # A sharing level tested against a set: no answer for a level SharePoint does not use, as for one not there, so
    # that a new or odd level never reads as "not Anyone" (which would pass the Anyone link checks).
    $levelIn = { param($Level, [string[]] $Set) if ($null -eq $Level -or -not $levelRank.ContainsKey([string]$Level)) { $null } else { [string]$Level -in $Set } }
    $withinLimit = { param($Level, [string] $Limit) if ($null -eq $Level -or -not $levelRank.ContainsKey([string]$Level) -or -not $limitRank.ContainsKey($Limit)) { $null } else { $levelRank[[string]$Level] -le $limitRank[$Limit] } }

    # SharePoint tenant settings (CL-001 to CL-006, CL-008, CL-016)
    if ($null -eq $spo) { foreach ($id in 'CL-001', 'CL-002', 'CL-003', 'CL-004', 'CL-005', 'CL-006', 'CL-008', 'CL-016', 'CL-021', 'CL-022', 'CL-025', 'CL-026') { $notEvaluated[$id] = 'No SharePoint settings were collected: the Entra collector reads them through Graph (SharePointTenantSettings.Read.All); check errors.txt.' } }
    else {
        $cap = & $text $spo 'SharingCapability'
        $facts.sharingCapability = $cap
        $facts.anyoneLinksAllowed = & $levelIn $cap 'ExternalUserAndGuestSharing'
        # CL-021 and CL-022 can still pass on their other half (Anyone links view only, reauthentication set), as they
        # do when the level is not there at all; the two that turn on the level alone say which level it was.
        if ($null -ne $cap -and $null -eq $facts.anyoneLinksAllowed) { foreach ($id in 'CL-001', 'CL-002') { $notEvaluated[$id] = "SharePoint's sharing level is '$cap', a level TenantKeep does not know, so how far files can be shared is not known." } }
        $facts.tenantSharingLevelOk = & $withinLimit $cap ([string]$t.maxSharingLevel)
        $facts.sharingDomainRestrictionMode = & $text $spo 'SharingDomainRestrictionMode'
        # CL-004: thresholds.sharingDomainRestriction 'allowOrBlockList' (the default) passes either list; 'allowList'
        # (CISA's baseline, MS.SHAREPOINT.1.3) only a list of the domains allowed, since a list of those refused lets
        # every other domain in.
        $restrictionModes = [string[]]$(if ([string]$t.sharingDomainRestriction -eq 'allowList') { 'AllowList' } else { 'AllowList', 'BlockList' })
        $facts.sharingDomainRestricted = & $isIn $facts.sharingDomainRestrictionMode $restrictionModes
        $facts.legacyAuthProtocolsEnabled = & $flag $spo 'LegacyAuthProtocolsEnabled'
        # CL-025: apps that sign in to SharePoint with a user name and password, which skip the second factor. Both
        # ways of reading carry it; a value that did not come back is no answer.
        if ($null -eq (& $v $spo 'LegacyAuthProtocolsEnabled')) { $notEvaluated['CL-025'] = 'The SharePoint settings that were read did not say whether legacy authentication is allowed.' }
        # CL-026: whether a guest may share on something they do not own.
        $reshare = & $v $spo 'PreventExternalUsersFromResharing'
        if ($null -eq $reshare) { if ((& $text $spo 'SharingCapability') -ne 'Disabled') { $notEvaluated['CL-026'] = 'The SharePoint settings that were read did not say whether guests may share items they do not own.' } }
        else { $facts.guestsCanReshare = [bool]($reshare -ne $true) }
        # CL-004, CL-006 and CL-026: with sharing off there is nothing a domain list, a guest expiry or a limit on sharing on
        # would hold back. Kept apart from
        # guestExpirationOk, which CL-012 reads for the guests of Teams.
        $facts.externalSharingOff = & $levelIn $cap 'Disabled'
        $facts.externalSharingToNewPeople = & $levelIn $cap 'ExternalUserSharingOnly', 'ExternalUserAndGuestSharing'
    }
    # CL-017 to CL-019: three settings Graph carries whichever way the rest was read. A departed user's OneDrive
    # (the admin read has that one too), sync limited to the organisation's own domain-joined computers, and
    # signing idle browser sessions out. A value Graph did not return is no answer.
    $graphSettings = & $load 'spo-tenant-settings-graph'
    $keepDays = $(if ($null -ne $graphSettings) { & $v $graphSettings 'deletedUserPersonalSiteRetentionPeriodInDays' })
    if ($null -eq $keepDays -and $null -ne $spo -and -not $graphOnly) { $keepDays = & $v $spo 'OrphanedPersonalSitesRetentionPeriod' }
    if ($null -eq $keepDays -or "$keepDays" -eq '') { $notEvaluated['CL-017'] = 'How long a deleted user''s OneDrive is kept was not in what was read (Graph''s SharePoint settings, or the SharePoint admin read).' }
    else { $facts.oneDriveRetentionDays = [int]$keepDays }
    if ($null -eq $graphSettings) { foreach ($id in 'CL-018', 'CL-019') { $notEvaluated[$id] = 'spo-tenant-settings-graph.json was not collected: the Entra collector reads it through Graph (SharePointTenantSettings.Read.All); check errors.txt.' } }
    else {
        $restricted = & $v $graphSettings 'isUnmanagedSyncAppForTenantRestricted'
        if ($null -eq $restricted) { $notEvaluated['CL-018'] = 'Graph did not return whether OneDrive sync is limited to the organisation''s computers.' }
        else {
            $syncDomains = @(& $v $graphSettings 'allowedDomainGuidsForSyncApp' | Where-Object { $_ })
            $facts.oneDriveSyncAllowedDomains = $syncDomains.Count
            # On, with at least one domain named: on with none named lets no domain-joined computer sync, or all, depending on the client (verify), so it is not counted as limited.
            $facts.oneDriveSyncRestricted = [bool]($restricted -eq $true -and $syncDomains.Count -gt 0)
        }
        $idle = & $v $graphSettings 'idleSessionSignOut'
        $idleOn = $(if ($null -ne $idle) { & $v $idle 'isEnabled' })
        if ($null -eq $idleOn) { $notEvaluated['CL-019'] = 'Graph did not return the idle session sign-out setting.' }
        else {
            $facts.idleSignOutEnabled = [bool]($idleOn -eq $true)
            $seconds = & $num $idle 'signOutAfterInSeconds'
            $facts.idleSignOutMinutes = $(if ($facts.idleSignOutEnabled -and $null -ne $seconds) { [int][Math]::Round($seconds / 60) } else { $null })
            # On, and not saying after how long, has no answer.
            $facts.idleSignOutWithinLimit = $(if (-not $facts.idleSignOutEnabled) { $false } elseif ($null -eq $facts.idleSignOutMinutes) { $null } else { [bool]($facts.idleSignOutMinutes -gt 0 -and $facts.idleSignOutMinutes -le [int]$t.maxIdleSignOutMinutes) })
        }
    }

    # With Graph alone: OneDrive and Anyone links still answer when the tenant level rules Anyone out, since neither
    # can be more open than the tenant. The rest needs the admin read.
    if ($graphOnly) {
        if ($facts.anyoneLinksAllowed -ne $false) { & $adminOnly 'CL-002' 'the Anyone link expiry' }
        else { $facts.oneDriveAnyoneLinks = $false; $facts.anonymousLinksControlled = $true }
        # OneDrive within its limit when the tenant level already is.
        if ((& $withinLimit $facts.sharingCapability ([string]$t.maxOneDriveSharingLevel)) -eq $true) { $facts.oneDriveSharingTooOpen = $false }
        else { & $adminOnly 'CL-016' 'the OneDrive sharing level' }
        & $adminOnly 'CL-003' 'the default sharing link'
        & $adminOnly 'CL-005' 'the Everyone claims in the people picker'
        if ($facts.externalSharingOff -ne $true) { & $adminOnly 'CL-006' 'the guest access expiry' }
        & $adminOnly 'CL-008' 'restricted access control'
        if ($facts.anyoneLinksAllowed) { & $adminOnly 'CL-021' 'what an Anyone link may do' }
        if ($facts.externalSharingToNewPeople) { & $adminOnly 'CL-022' 'verification code reauthentication' }
    }
    elseif ($null -ne $spo) {
        # CL-016: OneDrive holds personal working files; Anyone links there are rarely deliberate.
        $oneDriveLevel = & $text $spo 'OneDriveSharingCapability'
        $facts.oneDriveAnyoneLinks = & $levelIn $oneDriveLevel 'ExternalUserAndGuestSharing'
        $oneDriveOk = & $withinLimit $oneDriveLevel ([string]$t.maxOneDriveSharingLevel)
        $facts.oneDriveSharingTooOpen = $(if ($null -eq $oneDriveOk) { $null } else { -not $oneDriveOk })
        # 0 is no expiry, which SharePoint writes; a setting that is not there is no answer.
        $days = & $num $spo 'RequireAnonymousLinksExpireInDays'
        $facts.anonymousLinkExpireDays = $(if ($null -ne $days) { [int]$days } else { $null })
        $facts.anonymousLinksControlled = $(if ($facts.anyoneLinksAllowed -eq $false) { $true } elseif ($null -eq $facts.anyoneLinksAllowed -or $null -eq $days) { $null } else { $days -ge 1 -and $days -le [int]$t.maxAnonymousLinkDays })
        $facts.defaultSharingLinkType = & $text $spo 'DefaultSharingLinkType'
        $facts.defaultLinkPermission = & $text $spo 'DefaultLinkPermission'
        $facts.defaultLinkSpecificPeopleView = $(if ($null -eq $facts.defaultSharingLinkType -or $null -eq $facts.defaultLinkPermission) { $null } else { $facts.defaultSharingLinkType -eq 'Direct' -and $facts.defaultLinkPermission -eq 'View' })
        $claims = @((& $flag $spo 'ShowEveryoneClaim'), (& $flag $spo 'ShowEveryoneExceptExternalUsersClaim'), (& $flag $spo 'ShowAllUsersClaim'))
        $facts.everyoneClaimsHidden = $(if ($claims -contains $true) { $false } elseif (@($claims | Where-Object { $null -eq $_ }).Count) { $null } else { $true })
        $affected.everyoneClaimsShown = @(@(@('Everyone', (& $v $spo 'ShowEveryoneClaim')), @('Everyone except external users', (& $v $spo 'ShowEveryoneExceptExternalUsersClaim')), @('All Users', (& $v $spo 'ShowAllUsersClaim'))) | Where-Object { $_[1] -eq $true } | ForEach-Object { [ordered]@{ name = $_[0]; detail = 'shown in the people picker' } })
        $exp = & $num $spo 'ExternalUserExpireInDays'
        $facts.guestExpirationRequired = & $flag $spo 'ExternalUserExpirationRequired'
        $facts.guestExpireDays = $(if ($null -ne $exp) { [int]$exp } else { $null })
        $facts.guestExpirationOk = $(if ($facts.guestExpirationRequired -eq $false) { $false } elseif ($null -eq $facts.guestExpirationRequired -or $null -eq $exp) { $null } else { $exp -ge 1 -and $exp -le [int]$t.maxGuestExpireDays })
        $facts.restrictedAccessControlEnabled = & $flag $spo 'EnableRestrictedAccessControl'
        # CL-021: an Anyone link that lets its holder edit. Only the links' types are read; no link is.
        $fileLink = [string](& $v $spo 'FileAnonymousLinkType'); $folderLink = [string](& $v $spo 'FolderAnonymousLinkType')
        if ($facts.anyoneLinksAllowed -and (-not $fileLink -or -not $folderLink)) { $notEvaluated['CL-021'] = 'The SharePoint settings that were read did not say what an Anyone link may do.' }
        else { $facts.anyoneLinksViewOnly = [bool]($fileLink -eq 'View' -and $folderLink -eq 'View'); $facts.anyoneLinkPermissions = "files $fileLink, folders $folderLink" }
        # CL-022: people who sign in with a one-time code are asked for a new one after so many days. A collection
        # from before 2026-11-23 did not save the two settings.
        $codeRequired = & $v $spo 'EmailAttestationRequired'; $codeDays = & $v $spo 'EmailAttestationReAuthDays'
        if ($null -eq $codeRequired) { if ($facts.externalSharingToNewPeople) { $notEvaluated['CL-022'] = "spo-tenant-settings.json was collected before TenantKeep read the verification code settings. Collect SharePoint again ($(Get-PostureResumeCommand -Collector SharePoint))." } }
        else {
            $facts.verificationCodeReauthRequired = [bool]($codeRequired -eq $true)
            $facts.verificationCodeReauthDays = $(if ($null -ne $codeDays) { [int]$codeDays } else { $null })
            # Required, and not saying after how many days, has no answer.
            $facts.verificationCodeReauthOk = $(if (-not $facts.verificationCodeReauthRequired) { $false } elseif ($null -eq $codeDays) { $null } else { [bool]($facts.verificationCodeReauthDays -ge 1 -and $facts.verificationCodeReauthDays -le [int]$t.maxVerificationCodeReauthDays) })
        }
    }

    # Ownerless sites and teams (CL-007)
    $sites = & $load 'spo-sites-summary'; $groups = & $load '07-groups-ownerless'; $groupSummary = & $load '07-groups-ownerless-summary'
    if ($null -eq $sites) { $notEvaluated['CL-007'] = 'The site list was not collected: it comes from the SharePoint admin read (the TenantKeep SharePoint app, or Get-SpoBaseline.ps1 from Export-PostureCollector -Kind SharePoint, brought in with Import-PostureEvidence), without -SkipSiteEnumeration.' }
    elseif ($null -eq $groups) { & $missing @('CL-007') '07-groups-ownerless' 'Entra' }
    else {
        # The ownerless sites, a row at a time from the site list.
        $ownerlessSites = [System.Collections.Generic.List[object]]::new()
        $null = Read-PostureEvidenceRow -Folder $Evidence -Name 'spo-sites' -OnRow { param($_row) if (Test-PostureTrue (Get-PostureValue $_row 'Ownerless')) { $ownerlessSites.Add($_row) } }
        $facts.ownerlessSites = & $num $sites 'Ownerless'
        $facts.ownerlessGroups = @(& $rows $groups).Count
        $facts.unifiedGroups = $(if ($null -ne $groupSummary) { [int](& $v $groupSummary 'UnifiedGroups') } else { $null })
        $affected.ownerless = @(@(@($ownerlessSites) | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'Url'); detail = "site ($((Get-PostureValue $_ 'Template'))) with no owner" } }) +
            @(& $rows $groups | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'DisplayName'); detail = "Microsoft 365 group with no owner$(if ($createdUtc = Format-PostureUtcTime (Get-PostureValue $_ 'CreatedDateTime')) { ", created $createdUtc" })" } }))
        $facts.sitesAnonymousSharingAllowed = & $num $sites 'AnonymousSharingAllowed'
    }

    # Group expiration policy (CL-009)
    $lifecycle = & $load '02-group-lifecycle-policy'
    if ($null -eq $lifecycle) { & $missing @('CL-009') '02-group-lifecycle-policy' 'Entra' }
    else {
        # No policy at all is a no; a policy that does not say which groups it manages has no answer.
        $present = & $flag $lifecycle 'Present'
        $facts.groupExpirationPolicy = $(if ($present -eq $false) { $false } elseif ($null -eq $present) { $null } else { & $isIn (& $text $lifecycle 'ManagedGroupTypes') 'All', 'Selected' })
        $facts.groupExpirationDays = & $v $lifecycle 'GroupLifetimeInDays'
    }

    # Broad sharing (CL-015) from the SharePoint Advanced Management site permissions report the admin downloads;
    # Import-PostureSharingReport or the run summarises it. No file is "not provided", never zero.
    $dag = & $load 'spo-dag-site-permissions'
    if ($null -eq $dag) { $notEvaluated['CL-015'] = 'The SharePoint site permissions report was not provided. Run Site permissions across your organization under Reports, Data access governance in the SharePoint admin center, download the CSV and add it with Import-PostureSharingReport.' }
    else {
        $dt = & $v $dag 'totals'
        $facts.oversharedSites = [int](& $v $dag 'exposedSites')
        foreach ($k in 'sites', 'sitesWithAnyoneLinks', 'anyoneLinks', 'sitesWithOrgLinks', 'orgLinks', 'sitesWithEeeu', 'eeeuGrants', 'sitesWithEveryone', 'everyoneGrants') { $facts["sharing$($k.Substring(0,1).ToUpper())$($k.Substring(1))"] = [int](& $v $dt $k) }
        $facts.sharingReportDateUtc = [string](& $v $dag 'reportDateUtc')
        $affected.oversharedSites = @(@(& $rows (& $v $dag 'listed')) | ForEach-Object {
                $parts = @(@(@('Anyone links', $_.anyone), @('organization-wide links', $_.org), @('Everyone except external users grants', $_.eeeu), @('Everyone grants', $_.everyone)) | Where-Object { [int]$_[1] -gt 0 } | ForEach-Object { "$($_[1]) $($_[0])" })
                [ordered]@{ name = [string]$_.url; detail = ($parts -join ', ') + $(if ($_.label) { "; label $($_.label)" } else { '; no sensitivity label' }) }
            })
    }

    # Teams (CL-010 to CL-014)
    if ($null -eq $teamsFed) { & $missing @('CL-010', 'CL-011') 'teams-federation' 'Teams' }
    else {
        $facts.teamsFederationEnabled = & $flag $teamsFed 'AllowFederatedUsers'
        # The allowed domains are empty when none is named; not there at all is no answer. Get-CsTenantFederationConfiguration
        # gives either AllowAllKnownDomains or an allow list of domains (Microsoft's cmdlet page, verify how the list
        # is written: as the domain names, each perhaps as Domain=<name>, in braces or not). The collector keeps the
        # text of the object (ConvertTo-PostureFlatObject), or its items as a list. Text of any other shape is not read
        # as either, since it could be the one that lets every domain in: no answer, naming it.
        $domainsRaw = & $v $teamsFed 'AllowedDomains'
        $allowed = $(if ($domainsRaw -is [System.Collections.IList]) { (@($domainsRaw) | ForEach-Object { [string]$_ }) -join ',' } else { [string]$domainsRaw }).Trim()
        $listKnown = Test-PostureValuePresent $teamsFed 'AllowedDomains'
        $tokens = @($allowed.Trim('{', '}', ' ') -split '[,;\s]+' | Where-Object { $_ } | ForEach-Object { $_ -replace '^(?i)Domain=', '' })
        $domainShape = '^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z][A-Za-z0-9-]{0,62}$'
        # An object the collector could not flatten is written as its .NET type name (System.Collections.Hashtable,
        # Microsoft.Rtc.Management...), which has the shape of a domain: a lone token that starts with System. or
        # Microsoft. is not read as one. The parsing as a whole stays (verify) until a live allow list is seen.
        $typeName = ($tokens.Count -eq 1 -and $tokens[0] -match '^(?i)(System|Microsoft)\.' -and $tokens[0] -notmatch '^(?:[\w.]+\.)?AllowAllKnownDomains$')
        $listShape = $(if ($allowed -eq '') { 'empty' } elseif ($tokens.Count -eq 1 -and $tokens[0] -match '^(?:[\w.]+\.)?AllowAllKnownDomains$') { 'all' } elseif (-not $typeName -and $tokens.Count -gt 0 -and @($tokens | Where-Object { $_ -notmatch $domainShape }).Count -eq 0) { 'list' } else { $null })
        $facts.teamsFederationAllowList = $(if ($facts.teamsFederationEnabled -eq $false) { $false } elseif ($null -eq $facts.teamsFederationEnabled -or -not $listKnown -or $null -eq $listShape) { $null } else { $listShape -eq 'list' })
        $facts.teamsFederationOpen = $(if ($facts.teamsFederationEnabled -eq $false) { $false } elseif ($null -eq $facts.teamsFederationAllowList) { $null } else { -not $facts.teamsFederationAllowList })
        if ($facts.teamsFederationEnabled -eq $true -and $listKnown -and $null -eq $listShape) {
            $shown = $(if ($allowed.Length -gt 120) { "$($allowed.Substring(0, 120))..." } else { $allowed })
            $notEvaluated['CL-010'] = "teams-federation.json gives the allowed domains as '$shown', which is neither AllowAllKnownDomains nor a list of domain names, so whether every domain is let in is not known. Check External access in the Teams admin center."
        }
        # CL-010: an external access policy may name domains of its own, which take precedence over the organisation's
        # list for whoever holds it, while external access is on (Microsoft's page on trusted organisations, 2025-11-19,
        # updated 2026-08-07). Who holds a policy is not read, so one that lets every domain in leaves an allow list with
        # no answer, never a pass. The policies are not asked about where external access is open or off anyway.
        if ($facts.teamsFederationOpen -eq $false -and $facts.teamsFederationEnabled -ne $false) {
            $accessPolicies = & $load 'teams-external-access'
            if ($null -eq $accessPolicies) { & $missing @('CL-010') 'teams-external-access' 'Teams' }
            else {
                $ownDomains = 'AllowAllExternalDomains', 'BlockSpecificExternalDomains'
                $closed = 'OrganizationDefault', 'AllowSpecificExternalDomains', 'BlockAllExternalDomains'
                $opening = @(& $rows $accessPolicies | Where-Object { [string](& $v $_ 'CommunicationWithExternalOrgs') -in $ownDomains -and (& $flag $_ 'EnableFederationAccess') -eq $true })
                $vague = @(& $rows $accessPolicies | Where-Object { (& $flag $_ 'EnableFederationAccess') -ne $false -and $_ -notin $opening -and [string](& $v $_ 'CommunicationWithExternalOrgs') -notin $closed })
                $facts.teamsPoliciesOpenToAllDomains = $opening.Count
                # Teams always has the Global policy, so a list with no row in it was not read.
                if (@(& $rows $accessPolicies).Count -eq 0) { $notEvaluated['CL-010'] = "teams-external-access.json is empty, and Teams always has a Global policy, so the external access policies were not read. Collect Teams again ($(Get-PostureResumeCommand -Collector Teams))." }
                elseif ($opening.Count) { $notEvaluated['CL-010'] = "The organization's external access is limited to an allow list, but $($opening.Count) external access $(if ($opening.Count -eq 1) { 'policy lets' } else { 'policies let' }) in domains that are not on it ($(@($opening | Select-Object -First 5 | ForEach-Object { ([string](& $v $_ 'Identity')) -replace '^Tag:' }) -join ', ')), for whoever $(if ($opening.Count -eq 1) { 'it is' } else { 'they are' }) assigned to. Who that is was not read: look in the Teams admin center under Users, External access, Policies." }
                elseif ($vague.Count) { $notEvaluated['CL-010'] = "$($vague.Count) external access $(if ($vague.Count -eq 1) { 'policy does' } else { 'policies do' }) not say which outside domains $(if ($vague.Count -eq 1) { 'it allows' } else { 'they allow' }). Collect Teams again ($(Get-PostureResumeCommand -Collector Teams))." }
            }
        }
        $consumer = & $flag $teamsFed 'AllowTeamsConsumer'; $public = & $flag $teamsFed 'AllowPublicUsers'
        $facts.teamsConsumerBlocked = $(if ($consumer -eq $true -or $public -eq $true) { $false } elseif ($null -eq $consumer -or $null -eq $public) { $null } else { $true })
    }
    $client = & $load 'teams-client-config'
    if ($null -eq $client) { & $missing @('CL-012', 'CL-020') 'teams-client-config' 'Teams' }
    else {
        $facts.teamsGuestAccess = & $flag $client 'AllowGuestUser'
        # CL-020: a channel's email address, which lets anyone who learns it post into the channel.
        $channelMail = & $v $client 'AllowEmailIntoChannel'
        if ($null -eq $channelMail) { $notEvaluated['CL-020'] = 'The Teams client configuration did not say whether channels accept email.' }
        else { $facts.teamsEmailIntoChannel = [bool]($channelMail -eq $true) }
        # Guests off needs nothing more. Guests on is governed by guest expiry, which only the SharePoint admin read
        # reports: without it the answer is unknown, not "ungoverned".
        $facts.teamsGuestAccessGoverned = $(if ($facts.teamsGuestAccess -eq $false) { $true } elseif ($null -eq $facts.teamsGuestAccess) { $null } elseif ($facts.Contains('guestExpirationOk') -and $null -ne $facts.guestExpirationOk) { [bool]$facts.guestExpirationOk } else { $null })
    }
    $meeting = & $load 'teams-meeting-policy-global'
    if ($null -eq $meeting) { & $missing @('CL-013', 'CL-023', 'CL-024', 'CL-027', 'CL-030') 'teams-meeting-policy-global' 'Teams' }
    else {
        $facts.anonymousMeetingJoin = & $flag $meeting 'AllowAnonymousUsersToJoinMeeting'
        $facts.anonymousCanStartMeeting = & $flag $meeting 'AllowAnonymousUsersToStartMeeting'
        $facts.autoAdmittedUsers = & $text $meeting 'AutoAdmittedUsers'
        $facts.lobbyForExternal = & $isIn $facts.autoAdmittedUsers 'EveryoneInCompany', 'EveryoneInCompanyExcludingGuests', 'OrganizerOnly', 'InvitedUsers'
        # People in trusted organisations are those external access allows (Microsoft's lobby page, 2025-06-30, updated
        # 2026-07-09: "a trusted organization, as defined in Teams external access"; its page on trusted organisations,
        # 2025-11-19: the allowed and blocked domains define which are trusted). Letting them skip the lobby, as Microsoft's
        # baseline for meetings does (2024-12-13), holds where external access is off or an allow list, and where it is
        # open to every domain the lobby is open to every organisation. As unsure as CL-010 is, so is this.
        $trustedUnknown = $false
        if ($facts.autoAdmittedUsers -eq 'EveryoneInSameAndFederatedCompany') {
            $facts.lobbyForExternal = $(if (-not $facts.Contains('teamsFederationOpen') -or $null -eq $facts.teamsFederationOpen) { $null } elseif ($facts.teamsFederationOpen) { $false } elseif ($notEvaluated.ContainsKey('CL-010')) { $null } else { $true })
            $trustedUnknown = $null -eq $facts.lobbyForExternal
        }
        # thresholds.lobbyCountsDialIn (CISA's baseline, MS.TEAMS.1.3, which names dial-in callers beside anonymous
        # users) holds callers by phone to the lobby as well: one who walks past it is admitted automatically.
        if ($t.lobbyCountsDialIn -eq $true -and $facts.lobbyForExternal -ne $false) {
            $pstnBypass = & $flag $meeting 'AllowPSTNUsersToBypassLobby'
            $facts.lobbyForExternal = $(if ($pstnBypass -eq $true) { $false } elseif ($null -eq $pstnBypass -or $null -eq $facts.lobbyForExternal) { $null } else { $true })
        }
        # A lobby found open, or a start by anonymous users, still fails.
        if ($trustedUnknown -and $facts.lobbyForExternal -ne $false -and $facts.anonymousCanStartMeeting -ne $true) { $notEvaluated['CL-013'] = "The lobby lets in people from trusted organizations, and which those are is not known. $(if ($notEvaluated.ContainsKey('CL-010')) { $notEvaluated['CL-010'] } else { 'The external access settings that were read do not say.' })" }
        # CL-023 and CL-024: an outside participant taking control of a shared screen, and callers by phone walking
        # past the lobby. Each is one setting of the global meeting policy; one that did not come back is no answer.
        $control = & $v $meeting 'AllowExternalParticipantGiveRequestControl'
        if ($null -eq $control) { $notEvaluated['CL-023'] = 'The global meeting policy did not say whether outside participants may take control.' }
        else { $facts.teamsExternalControl = [bool]($control -eq $true) }
        # CL-030 (Maester MT.1037): the same for everyone else in the meeting, colleagues included.
        $anyControl = & $flag $meeting 'AllowParticipantGiveRequestControl'
        if ($null -eq $anyControl) { $notEvaluated['CL-030'] = 'The global meeting policy did not say whether participants may take control.' }
        else { $facts.teamsParticipantControl = $anyControl }
        $dialIn = & $v $meeting 'AllowPSTNUsersToBypassLobby'
        if ($null -eq $dialIn) { $notEvaluated['CL-024'] = 'The global meeting policy did not say whether callers by phone skip the lobby.' }
        else { $facts.teamsDialInBypassLobby = [bool]($dialIn -eq $true) }
        # CL-027: whether anyone may record a meeting under the policy everybody gets. A recording holds all that was
        # said and shown, and lands in the recorder's OneDrive or the channel's site.
        $recording = & $v $meeting 'AllowCloudRecording'
        if ($null -eq $recording) { $notEvaluated['CL-027'] = 'The global meeting policy did not say whether meetings may be recorded.' }
        else { $facts.teamsRecordingByDefault = [bool]($recording -eq $true) }
    }
    # CL-028: a live event recorded always, whatever its organiser wants. One setting of the global live events policy,
    # which a collection saves from version 0.4.0.
    $liveEvents = & $load 'teams-live-event-policy-global'
    if ($null -eq $liveEvents) { & $missing @('CL-028') 'teams-live-event-policy-global' 'Teams' }
    else {
        $recordingMode = [string](& $v $liveEvents 'BroadcastRecordingMode')
        if (-not $recordingMode) { $notEvaluated['CL-028'] = 'The global live events policy did not say when an event is recorded.' }
        else { $facts.teamsLiveEventRecordingMode = $recordingMode; $facts.teamsLiveEventsAlwaysRecorded = [bool]($recordingMode -eq 'AlwaysEnabled') }
    }
    # CL-014. Under app centric management the org-wide setting for third-party apps decides whether every third-party
    # app is available by default; GlobalApp is that setting, as GlobalCatalogApps named third-party apps in the old
    # permission policies (verify: Microsoft's cmdlet page lists DefaultApp, GlobalApp and PrivateApp without saying which
    # is which). A tenant not moved yet, or evidence from before this read, falls back to the global permission policy.
    $appSettings = & $load 'teams-app-settings'
    # The values Microsoft documents for DefaultApp, GlobalApp and PrivateApp (Get-M365UnifiedTenantSettings, read
    # 2026-12-04): All, open to everyone, and None. Some is documented for EnableCopilotExtensibility only. Any other
    # value has no answer: restricted only on None, never on "anything but All".
    $appValueKnown = { param($x) [string]$x -in 'All', 'None' }
    # The fallback is for a tenant not moved yet and for evidence from before this read. A run that tried the read and
    # could not make it is neither: the old permission policy is not what a moved tenant goes by, so judging on it
    # would answer for the wrong setting.
    $appSettingsFailed = $false
    if ($null -eq $appSettings) { $appSettingsFailed = @(Read-PostureRunFailure -Folder $Evidence | Where-Object { $_ -and [string]$_['step'] -eq 'Teams org-wide app settings' }).Count -gt 0 }
    $thirdParty = @($(if ($null -ne $appSettings) { & $rows $appSettings | Where-Object { [string](& $v $_ 'SettingName') -eq 'GlobalApp' } }) | Select-Object -First 1)
    $apps = & $load 'teams-app-permission-policies'
    # A setting row that does not say which setting it is could be the one asked for; the setting found and not
    # saying its value is no answer either. Neither falls back to the old permission policy.
    # A null in place of a row is a row that says nothing either: read unfiltered, so that it is not dropped.
    $settingsNamed = $null -eq $appSettings -or (Test-PostureRowValue @($appSettings) 'SettingName')
    if (-not $settingsNamed) { foreach ($id in 'CL-014', 'CL-029') { $notEvaluated[$id] = 'A row of teams-app-settings.json does not say which org-wide app setting it is.' } }
    elseif ($thirdParty.Count -and -not [string](& $v $thirdParty[0] 'SettingValue')) { $notEvaluated['CL-014'] = 'The org-wide app setting for third-party apps did not say its value.' }
    elseif ($thirdParty.Count -and -not (& $appValueKnown (& $v $thirdParty[0] 'SettingValue'))) { $notEvaluated['CL-014'] = "The org-wide app setting for third-party apps is '$([string](& $v $thirdParty[0] 'SettingValue'))', a value TenantKeep does not know (Microsoft documents All and None), so whether third-party apps are open to everyone is not known." }
    elseif ($thirdParty.Count) {
        $default = [string](& $v $thirdParty[0] 'SettingValue')
        $facts.thirdPartyAppsRestricted = $default -eq 'None'
        $facts.thirdPartyAppsSource = 'app centric management'
        # Every app's availability, all kinds together: the per-app list carries no publisher, so it is context, not the verdict.
        $catalog = & $load 'teams-app-availability'
        $tally = ''
        if ($null -ne $catalog) {
            $all = @(& $rows $catalog | Where-Object { $_ })
            $open = @($all | Where-Object { [string](& $v $_ 'IsBlocked') -ne 'Blocked' })
            $tally = "; of the $($all.Count) apps in the catalog, $(@($open | Where-Object { [string](& $v $_ 'AvailableTo') -eq 'Everyone' }).Count) are available to everyone, $(@($open | Where-Object { [string](& $v $_ 'AvailableTo') -eq 'UsersandGroups' }).Count) to named users or groups, and $(@($all | Where-Object { [string](& $v $_ 'IsBlocked') -eq 'Blocked' }).Count) are blocked"
        }
        $affected.thirdPartyAppsRestricted = @($(if (-not $facts.thirdPartyAppsRestricted) { [ordered]@{ name = 'Org-wide app settings'; detail = "every third-party app is available to everyone unless it is limited one by one$tally"; moduleLabel = $true } }))
    }
    elseif ($appSettingsFailed) { $notEvaluated['CL-014'] = 'The org-wide app settings could not be read in this run (Run Health says why), and the older app permission policy is not what a tenant on app centric management goes by.' }
    elseif ($null -ne $apps) {
        $global = @(& $rows $apps | Where-Object { [string](Get-PostureValue $_ 'Identity') -match 'Global$' } | Select-Object -First 1)
        $facts.thirdPartyAppsRestricted = [bool]($global.Count -gt 0 -and [string](& $v $global[0] 'GlobalCatalogAppsType') -eq 'AllowedAppList')
        $facts.thirdPartyAppsSource = 'app permission policy'
        $affected.thirdPartyAppsRestricted = @($(if (-not $facts.thirdPartyAppsRestricted) { [ordered]@{ moduleLabel = $true; name = 'Global app permission policy'; detail = "third-party apps: $(if ($global.Count) { [string](& $v $global[0] 'GlobalCatalogAppsType') } else { 'no global policy' })" } }))
    }
    else { & $missing @('CL-014') 'teams-app-settings' 'Teams' }
    # CL-029: custom apps, the ones somebody in the organisation uploads. The same two sources as CL-014: the org-wide
    # setting PrivateApp under app centric management (verify: Microsoft's cmdlet page does not say which of DefaultApp,
    # GlobalApp and PrivateApp is which; PrivateCatalogApps named custom apps in the old permission policies), else the
    # global permission policy.
    $customApps = @($(if ($null -ne $appSettings) { & $rows $appSettings | Where-Object { [string](& $v $_ 'SettingName') -eq 'PrivateApp' } }) | Select-Object -First 1)
    if (-not $settingsNamed) { Write-Verbose 'CL-029 has no answer: a row of the org-wide app settings is not named.' }
    elseif ($customApps.Count -and -not [string](& $v $customApps[0] 'SettingValue')) { $notEvaluated['CL-029'] = 'The org-wide app setting for custom apps did not say its value.' }
    elseif ($customApps.Count -and -not (& $appValueKnown (& $v $customApps[0] 'SettingValue'))) { $notEvaluated['CL-029'] = "The org-wide app setting for custom apps is '$([string](& $v $customApps[0] 'SettingValue'))', a value TenantKeep does not know (Microsoft documents All and None), so whether custom apps are open to everyone is not known." }
    elseif ($customApps.Count) {
        $facts.customAppsRestricted = [string](& $v $customApps[0] 'SettingValue') -eq 'None'
        $affected.customAppsRestricted = @($(if (-not $facts.customAppsRestricted) { [ordered]@{ name = 'Org-wide app settings'; detail = 'every custom app is available to everyone unless it is limited one by one'; moduleLabel = $true } }))
    }
    elseif ($appSettingsFailed) { $notEvaluated['CL-029'] = 'The org-wide app settings could not be read in this run (Run Health says why), and the older app permission policy is not what a tenant on app centric management goes by.' }
    elseif ($null -ne $apps) {
        $globalApps = @(& $rows $apps | Where-Object { [string](Get-PostureValue $_ 'Identity') -match 'Global$' } | Select-Object -First 1)
        $customType = $(if ($globalApps.Count) { [string](& $v $globalApps[0] 'PrivateCatalogAppsType') } else { '' })
        if (-not $customType) { $notEvaluated['CL-029'] = 'The global app permission policy did not say how custom apps are treated.' }
        else {
            $facts.customAppsRestricted = [bool]($customType -eq 'AllowedAppList')
            $affected.customAppsRestricted = @($(if (-not $facts.customAppsRestricted) { [ordered]@{ name = 'Global app permission policy'; detail = "custom apps: $customType"; moduleLabel = $true } }))
        }
    }
    else { & $missing @('CL-029') 'teams-app-settings' 'Teams' }

    # A threshold that picks a reading, set to one the provider does not know, leaves its check with no answer.
    $problems = Get-PostureThresholdProblem -Thresholds $t -Choice @{ 'CL-001' = @{ name = 'maxSharingLevel'; values = 'organization', 'existingGuests', 'newGuests', 'anyone' }; 'CL-016' = @{ name = 'maxOneDriveSharingLevel'; values = 'organization', 'existingGuests', 'newGuests', 'anyone' }; 'CL-004' = @{ name = 'sharingDomainRestriction'; values = 'allowOrBlockList', 'allowList' }; 'CL-013' = @{ name = 'lobbyCountsDialIn'; values = $true, $false } }
    foreach ($id in @($problems.get_Keys())) { $notEvaluated[$id] = $problems[$id] }
    return @{ available = $true; facts = $facts; affected = $affected; notEvaluated = $notEvaluated; evidence = @('spo-tenant-settings.json', 'teams-federation.json', 'spo-dag-site-permissions.json') }
}
