# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-PostureCopilotFact {
    <#
    .SYNOPSIS
        Fact provider for the copilot domain (spec 4.7): the readiness gates, read from the evidence the other
        collectors already wrote. Audit log, SharePoint Advanced Management licence, sharing defaults, labels,
        restricted access control on the top tier, restricted search, access reviews and packages, DLP for the
        Copilot location, ownerless sites, and the deployed-ahead-of-baseline status.
    .DESCRIPTION
        The oversharing baseline is dated by the site permissions reports in the client folder. The gates no read answers
        (restricted content discovery, site access reviews, DSPM for AI, Copilot settings) pass on a dated attestation
        in the profile and come back not evaluated without one. The label inheritance
        test is a profile answer (operations.copilotLabelInheritanceTestedUtc). Profile read: licenses (with none named,
        the subscriptions read whole, as the engine's licence gate reads them), copilot, operations. Thresholds read: anonymousLinkMaxDays.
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
    $t = @{ anonymousLinkMaxDays = 30 }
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
    $facts = [ordered]@{}; $affected = [ordered]@{}; $notEvaluated = @{}
    # The licences, from where the engine's licence gate reads them (Get-PostureHeldLicence): the profile when it names
    # some, else the subscriptions read whole. A token the subscriptions cannot show (SAM has no service plan of its own,
    # so they show it only through Copilot, which implies it) is no answer, and neither is a source that does not say.
    $heldLicence = Get-PostureHeldLicence -Evidence $Evidence -OrgProfile $OrgProfile
    $ops = $(if ($OrgProfile.Contains('operations') -and $OrgProfile['operations']) { $OrgProfile['operations'] } else { @{} })

    $spoRead = Read-PostureSharePointSetting -Evidence $Evidence
    $spo = $(if ($spoRead) { $spoRead.settings } else { $null }); $audit = & $load 'exo-01-audit-config'; $labels = & $load 'pv-01-sensitivity-labels'
    if ($null -eq $spo -and $null -eq $audit -and $null -eq $labels) { return @{ available = $false; reason = 'No SharePoint, Exchange or Purview evidence in the folder; the Copilot gates read all three.' } }

    # C1 audit log
    if ($null -eq $audit) { $notEvaluated['CP-001'] = 'exo-01-audit-config.json was not collected (Exchange collector).' }
    else { $facts.auditLogEnabled = Get-PostureFlag $audit 'UnifiedAuditLogIngestionEnabled' }

    # C2 SAM, C17 deployed ahead
    $facts.samLicensed = Test-PostureHeldToken -Held $heldLicence -Token 'SAM'
    $facts.copilotLicensed = Test-PostureHeldToken -Held $heldLicence -Token 'Copilot'
    $facts.copilotStatus = [string]$(if ($OrgProfile.Contains('copilot')) { $OrgProfile['copilot'] })
    if ($null -eq $heldLicence) { $notEvaluated['CP-002'] = 'Whether the tenant holds SharePoint Advanced Management is not known: neither the profile nor the subscription list (01-subscribed-skus.json) says which licences the tenant holds. Name them in the profile (New-PostureProfile -Licenses).' }
    elseif ($null -eq $facts.samLicensed) { $notEvaluated['CP-002'] = 'Whether the tenant holds SharePoint Advanced Management is not known: the subscription list (01-subscribed-skus.json) cannot show it, as it has no service plan of its own and comes with Microsoft 365 Copilot, which the subscriptions do not carry. Name SAM in the profile (New-PostureProfile -Licenses) if the tenant holds it.' }

    # C3 oversharing baseline and C17 deployed-ahead read the site permissions report the admin downloads into the client
    # folder (imports/sam-dag), by the report's own date; C8, C10, C14 and C15 have no read API and read a dated attestation from the profile
    # (profile.attestations, recorded with Set-PostureAttestation; the check's panel copies the command). Nothing here is guessed.
    $maxAge = [int]$(if ($t.Contains('attestationMaxDays')) { $t.attestationMaxDays } else { 90 })
    $baselineMax = [int]$(if ($t.Contains('oversharingBaselineMaxDays')) { $t.oversharingBaselineMaxDays } else { 90 })
    $clientFolder = $(if ($OrgProfile.Contains('path') -and $OrgProfile['path']) { Split-Path -Parent ([string]$OrgProfile['path']) } else { $null })
    $importFolder = $(if ($clientFolder) { Join-Path $clientFolder 'imports' 'sam-dag' } else { $null })
    # Only Microsoft's "Site permissions across your organization" report of the SharePoint sites is the baseline: the
    # other data access governance reports show 28 days of activity, and OneDrive's has no sites. It says when it was made
    # (Report Date); a file's name, or when it was copied here, does not.
    $csvFiles = @($(if ($importFolder -and (Test-Path -LiteralPath $importFolder)) { Get-ChildItem -LiteralPath $importFolder -File -Filter '*.csv' }))
    $reports = @($csvFiles | ForEach-Object { $t2 = Test-PostureSharingReport -Path $_.FullName; if ($t2.valid -and -not $t2.empty -and -not $t2.oneDrive) { $t2 } })
    $dated = @($reports | Where-Object { $_.reportDate } | Sort-Object { $_.reportDate } -Descending)
    $facts.overSharingBaselineRecent = $false; $facts.samReportCount = $reports.Count
    if ($dated.Count -eq 0) {
        $where = $(if ($importFolder) { $importFolder } else { 'the client folder (no profile.json path known)' })
        $get = "In the SharePoint admin center, open Reports, Data access governance, run Site permissions across your organization for SharePoint, download the CSV and add it with Import-PostureSharingReport, or save it into $where."
        $notEvaluated['CP-003'] = $(if ($reports.Count) { $written = @($reports | ForEach-Object { [string]$_.reportDateText } | Where-Object { $_ } | Select-Object -First 1); "The site permissions report in $where $(if ($written.Count) { "has the Report Date '$($written[0])', which is ahead of today or can be read more than one way or not at all" } else { 'has no Report Date' }), so how old it is cannot be told. $get" } elseif ($csvFiles.Count) { "$(if ($csvFiles.Count -eq 1) { "The CSV file in $where is not" } else { "None of the $($csvFiles.Count) CSV files in $where is" }) a site permissions report of the SharePoint sites. $get" } else { "No site permissions report found. $get" })
        $copilotSaid = [string]$(if ($OrgProfile.Contains('copilot')) { $OrgProfile['copilot'] })
        $notEvaluated['CP-017'] = "Whether Copilot was deployed ahead of the oversharing baseline cannot be told without a dated baseline: Microsoft's site permissions report of the SharePoint sites, which is not here or has no date that can be read (CP-003 says how to add it). $(if ($copilotSaid) { "The profile gives Copilot's status as '$copilotSaid'." } else { 'The profile does not give Copilot''s status.' })"
    }
    else {
        $newest = [datetime]$dated[0].reportDate
        $facts.overSharingBaselineRunUtc = $newest.ToString('o'); $facts.overSharingBaselineAgeDays = [int][Math]::Max(0, ([datetime]::UtcNow - $newest).TotalDays)
        $facts.overSharingBaselineRecent = $facts.overSharingBaselineAgeDays -le $baselineMax
    }
    $att = $(if ($OrgProfile.Contains('attestations') -and $OrgProfile['attestations']) { $OrgProfile['attestations'] } else { @{} })
    $attested = { param([string] $key) $d = ConvertTo-PostureUtcDateTime $(if ($att.Contains($key)) { $att[$key] } else { $null }); if ($d) { ([datetime]::UtcNow - $d).TotalDays -le $maxAge } else { $null } }
    foreach ($pair in @(@('CP-008', 'restrictedDiscoveryReviewedUtc', 'restrictedDiscoveryReviewed', 'Which of the flagged sites still wait for a review is not recorded anywhere a read can find. Record the date you went through them and restricted the discovery of those that do (Set-PostureAttestation; this check''s panel copies the command).'), @('CP-010', 'siteAccessReviewsStartedUtc', 'siteAccessReviewsStarted', 'Record the date site access reviews were started from the data access governance reports (Set-PostureAttestation; this check''s panel copies the command).'), @('CP-014', 'dspmReviewedUtc', 'dspmReviewed', 'DSPM for AI has no read API. Record the date it was reviewed (Set-PostureAttestation; this check''s panel copies the command).'), @('CP-015', 'copilotSettingsReviewedUtc', 'copilotSettingsGoverned', 'Copilot admin settings have no read API yet. Record the date they were reviewed (Set-PostureAttestation; this check''s panel copies the command).'))) {
        $ok = & $attested $pair[1]
        if ($null -eq $ok) { $notEvaluated[$pair[0]] = $pair[3]; $facts[$pair[2]] = $false }
        else { $facts[$pair[2]] = [bool]$ok; if (-not $ok) { $facts["$($pair[2])Stale"] = $true } }
    }

    # C4, C5, C9 from SharePoint
    $adminRead = 'It needs the SharePoint admin read: the TenantKeep SharePoint app for named admins (deploy/setup/Grant-PostureSharePointAccess.ps1), or the Windows collector, Get-SpoBaseline.ps1 (Export-PostureCollector -Kind SharePoint writes it with its instructions), brought in with Import-PostureEvidence.'
    # The sharing levels SharePoint uses. Anyone links are ruled out by every level but ExternalUserAndGuestSharing;
    # a level not on this list, or none, rules nothing out.
    $sharingLevels = 'Disabled', 'ExistingExternalUserSharingOnly', 'ExternalUserSharingOnly', 'ExternalUserAndGuestSharing'
    $unknownLevel = { param($cap) "SharePoint's sharing level is '$cap', a level TenantKeep does not know, so whether Anyone links can be made is not known." }
    if ($null -eq $spo) { foreach ($id in 'CP-004', 'CP-005', 'CP-009') { $notEvaluated[$id] = 'No SharePoint settings were collected: the Entra collector reads them through Graph (SharePointTenantSettings.Read.All); check errors.txt.' } }
    elseif ($spoRead.source -eq 'graph') {
        # Graph has the tenant sharing level, so Anyone links answer when the tenant rules them out; the rest does not.
        $graphCap = Get-PostureText $spo 'SharingCapability'
        if ($null -eq $graphCap) { $notEvaluated['CP-005'] = 'The SharePoint settings Graph returned did not say the sharing level.' }
        elseif ($graphCap -notin $sharingLevels) { $notEvaluated['CP-005'] = & $unknownLevel $graphCap }
        elseif ($graphCap -ne 'ExternalUserAndGuestSharing') { $facts.anonymousLinksControlled = $true }
        else { $notEvaluated['CP-005'] = "Graph's SharePoint settings do not include the Anyone link expiry. $adminRead" }
        $notEvaluated['CP-004'] = "Graph's SharePoint settings do not include the default sharing link. $adminRead"
        $notEvaluated['CP-009'] = "Graph does not report Restricted SharePoint Search. $adminRead"
    }
    else {
        # A setting that did not come back is no answer, never the safe value.
        $linkType = Get-PostureText $spo 'DefaultSharingLinkType'
        $facts.defaultLinkSpecificPeople = $(if ($null -eq $linkType) { $null } else { $linkType -eq 'Direct' })
        $cap = Get-PostureText $spo 'SharingCapability'; $days = Get-PostureNumber $spo 'RequireAnonymousLinksExpireInDays'
        if ($null -ne $cap -and $cap -notin $sharingLevels) { $notEvaluated['CP-005'] = & $unknownLevel $cap }
        $facts.anonymousLinksControlled = $(if ($null -eq $cap -or $cap -notin $sharingLevels) { $null } elseif ($cap -ne 'ExternalUserAndGuestSharing') { $true } elseif ($null -eq $days) { $null } else { $days -ge 1 -and $days -le [int]$t.anonymousLinkMaxDays })
        $search = & $load 'spo-restricted-search'
        if ($null -eq $search) { $notEvaluated['CP-009'] = 'spo-restricted-search.json was not collected: run the SharePoint collector again, which now reads the restricted search mode.' }
        else {
            $mode = [string](& $v $search 'Mode')
            $facts.restrictedSearchMode = $mode
            $facts.restrictedSearchAllowListSites = Get-PostureNumber $search 'AllowedSites'
            if ([string]::IsNullOrWhiteSpace($mode)) { $notEvaluated['CP-009'] = 'spo-restricted-search.json holds no mode: run the SharePoint collector again.' }
            else {
                # PnP answers Disabled, Enabled, or on a tenant that never set it "Restricted search mode is currently not set.", which is off.
                # Off is the end state; on with an allow list is the stopgap and passes; on with an empty list blocks search for everyone and is a finding.
                $on = $mode -match '(?i)\b(enabled|on)\b'
                $facts.restrictedSearchOk = $(if (-not $on) { $true } elseif ($null -eq $facts.restrictedSearchAllowListSites) { $null } else { $facts.restrictedSearchAllowListSites -gt 0 })
            }
        }
    }

    # C6 labels, C7 RAC on the top tier, C18 ownerless
    # Whether the site list was collected; its rows are read a row at a time where a check needs them.
    $sitesCollected = (Test-Path -LiteralPath (Join-Path $Evidence 'spo-sites.json')) -or (Test-Path -LiteralPath (Join-Path $Evidence 'spo-sites.csv')); $siteSummary = & $load 'spo-sites-summary'
    if ($null -eq $labels) { foreach ($id in 'CP-006', 'CP-007') { $notEvaluated[$id] = 'pv-01-sensitivity-labels.json was not collected (Purview collector).' } }
    else {
        $l = @(& $rows $labels | Where-Object { (Get-PostureValue $_ 'Disabled') -ne $true })
        $policies = & $load 'pv-01-label-policies'
        # No labels is not published; labels with the policies not collected is unknown.
        # A label that does not say whether it is off, or a policy whether it is on, has no answer.
        $labelsKnown = Test-PostureRowValue @(& $rows $labels) 'Disabled'
        $facts.labelsPublished = $(if (-not $labelsKnown) { $null } elseif ($l.Count -eq 0) { $false } elseif ($null -eq $policies -or -not (Test-PostureRowValue @(& $rows $policies) 'Enabled')) { $null } else { @(& $rows $policies | Where-Object { (Get-PostureValue $_ 'Enabled') -ne $false }).Count -gt 0 })
        $settings = { param($x) (@(@(Get-PostureValue $x 'Settings') | ForEach-Object { [string]$_ }) -join ' ') }   # Settings is absent on older collections
        $encrypting = @($l | Where-Object { (Get-PostureValue $_ 'EncryptionEnabled') -eq $true -or (& $settings $_) -match '(?i)\[encryptionenabled, ?true\]' })
        # A label that does not carry its encryption switch (empty on older collections, which read the Settings
        # text instead) has no answer on it.
        $facts.encryptingLabels = $(if ($labelsKnown -and (Test-PostureRowPresent $l 'EncryptionEnabled')) { $encrypting.Count } else { $null })
        $facts.containerLabels = @($l | Where-Object { (Get-PostureValue $_ 'SiteAndGroupProtectionEnabled') -eq $true -or (& $settings $_) -match '(?i)\[siteandgroupprotectionenabled, ?true\]' -or [string](Get-PostureValue $_ 'ContentType') -match '(?i)Site|UnifiedGroup' }).Count
        # Top tier: the encrypting label with the highest priority number (Purview orders them low to high).
        $top = @($encrypting | Sort-Object { [int](Get-PostureValue $_ 'Priority') } -Descending | Select-Object -First 1)
        $facts.topTierLabel = $(if ($top.Count -gt 0) { [string](Get-PostureValue $top[0] 'DisplayName') } else { $null })
        if (-not $sitesCollected) { $notEvaluated['CP-007'] = 'spo-sites.json was not collected (SharePoint collector without -SkipSiteEnumeration).' }
        # Get-SpoBaseline.ps1 says when it did not read every site on its own, which is where a site's label comes from.
        elseif ((Get-PostureFlag $siteSummary 'SiteDetailsRead') -eq $false) { $notEvaluated['CP-007'] = 'The site list does not carry every site''s sensitivity label: Get-SpoBaseline.ps1 ran with -SkipSiteDetails, or a site could not be read on its own (errors.txt names it). The sites carrying the top-tier label are not known.' }
        elseif (-not $labelsKnown -or -not (Test-PostureRowValue $encrypting 'Priority', 'Guid', 'DisplayName') -or -not (Test-PostureRowPresent $l 'EncryptionEnabled')) { $notEvaluated['CP-007'] = 'A label in pv-01-sensitivity-labels.json does not say whether it is turned off, whether it encrypts, its id or its priority, so the top tier is not known.' }
        elseif ($top.Count -eq 0) { $notEvaluated['CP-007'] = 'No sensitivity label that encrypts was found, so there is no top tier to look for on the sites. CP-006 asks for one.' }
        else {
            # A row at a time: only the sites carrying the top-tier label are kept.
            $topSites = [System.Collections.Generic.List[object]]::new()
            $null = Read-PostureEvidenceRow -Folder $Evidence -Name 'spo-sites' -OnRow { param($_row) if (-not (Test-PostureTrue (Get-PostureValue $_row 'IsOneDrive')) -and ([string](Get-PostureValue $_row 'SensitivityLabel') -eq [string](Get-PostureValue $top[0] 'Guid') -or [string](Get-PostureValue $_row 'SensitivityLabel') -eq [string](Get-PostureValue $top[0] 'DisplayName'))) { $topSites.Add($_row) } }
            $facts.topTierSites = $topSites.Count
            $noRac = @($topSites | Where-Object { -not (Test-PostureTrue (Get-PostureValue $_ 'RestrictedAccessControl')) })
            $facts.topTierSitesWithoutRac = $noRac.Count
            $affected.topTierSitesWithoutRac = @($noRac | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'Url'); detail = "labeled $((Get-PostureValue $top[0] 'DisplayName')), restricted access control off" } })
        }
    }
    if ($null -eq $siteSummary) { $notEvaluated['CP-018'] = 'spo-sites-summary.json was not collected (SharePoint collector).' }
    else { $facts.ownerlessSites = Get-PostureNumber $siteSummary 'Ownerless' }

    # C11, C12 from governance evidence
    $reviews = & $load 'gov-01-access-reviews'
    if ($null -eq $reviews) { $notEvaluated['CP-011'] = 'gov-01-access-reviews.json was not collected (Entra collector; AccessReview.Read.All).' }
    else {
        $active = @(& $rows $reviews | Where-Object { (Get-PostureValue $_ 'Recurring') -eq $true -and [string](Get-PostureValue $_ 'Status') -notin @('Completed', 'Canceled') })
        # A review that does not say whether it repeats, its state or what it covers could be the one asked for.
        $reviewsKnown = Test-PostureRowValue @(& $rows $reviews) 'Recurring', 'Status', 'ScopeQuery'
        $facts.recurringRoleReviews = $(if ($reviewsKnown) { @($active | Where-Object { [string](Get-PostureValue $_ 'ScopeQuery') -match 'roleManagement/directory|privilegedAccess|roleAssignment' }).Count } else { $null })
        $facts.recurringGuestReviews = $(if ($reviewsKnown) { @($active | Where-Object { [string](Get-PostureValue $_ 'ScopeQuery') -match "userType eq 'Guest'|userType eq ''Guest''|/guest" }).Count } else { $null })
        $facts.recurringReviewsOk = $(if ($reviewsKnown) { $facts.recurringRoleReviews -gt 0 -and $facts.recurringGuestReviews -gt 0 } else { $null })
    }
    $packages = & $load 'gov-02-access-packages-summary'
    if ($null -eq $packages) { $notEvaluated['CP-012'] = 'gov-02-access-packages-summary.json was not collected (Entra collector; EntitlementManagement.Read.All).' }
    else { $facts.accessPackages = Get-PostureNumber $packages 'Packages' }

    # C13 DLP for the Copilot location. (verify) how Get-DlpCompliancePolicy exposes the Microsoft 365 Copilot location
    $dlp = & $load 'pv-02-dlp-policies'
    if ($null -eq $dlp) { $notEvaluated['CP-013'] = 'pv-02-dlp-policies.json was not collected (Purview collector).' }
    else {
        # Microsoft Learn (New-DlpCompliancePolicy, 2026-11-21): the Copilot location is workload Applications, location
        # 470f2276-e011-4e9d-a6ec-20768be3a4b0, enforcement plane CopilotExperiences. The location id or the plane decides when
        # the evidence carries them (verify that Get-DlpCompliancePolicy returns Locations and EnforcementPlanes); older
        # evidence falls back to the Applications workload, seen on a live tenant 2026-10-15, or a value naming Copilot.
        $copilotId = '470f2276-e011-4e9d-a6ec-20768be3a4b0'
        $copilotDlp = @(& $rows $dlp | Where-Object { (Get-PostureValue $_ 'Enabled') -ne $false -and [string](Get-PostureValue $_ 'Mode') -match '(?i)^Enable' } | Where-Object {
                $located = (@(Get-PostureValue $_ 'Locations') -join ' ') + ' ' + (@(Get-PostureValue $_ 'EnforcementPlanes') -join ' ')
                if ($located.Trim()) { $located -match "(?i)$copilotId|CopilotExperiences" }
                else { [string](Get-PostureValue $_ 'Workload') -match '(?i)Applications' -or (@($_.Values | ForEach-Object { [string]$_ }) -join ' ') -match '(?i)copilot' }
            })
        $facts.dlpPoliciesForCopilot = $(if ($copilotDlp.Count -gt 0 -or (Test-PostureRowValue @(& $rows $dlp) 'Enabled', 'Mode')) { $copilotDlp.Count } else { $null })
    }

    # C16 label inheritance test from the profile
    $tested = ConvertTo-PostureUtcDateTime $(if ($ops.Contains('copilotLabelInheritanceTestedUtc')) { $ops['copilotLabelInheritanceTestedUtc'] })
    $facts.labelInheritanceTested = [bool]$tested
    if (-not $OrgProfile['present']) { $notEvaluated['CP-016'] = 'No profile; the label inheritance test is recorded there.' }

    # Roll-up for the report: hard gates and readiness. The engine sets statuses; this is the summary the page leads with.
    $facts.hardGates = @('CP-001', 'CP-002', 'CP-003', 'CP-004', 'CP-006')

    return @{ available = $true; facts = $facts; affected = $affected; notEvaluated = $notEvaluated; evidence = @('spo-tenant-settings.json', 'pv-01-sensitivity-labels.json', 'exo-01-audit-config.json') }
}
