# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-PosturePurviewFact {
    <#
    .SYNOPSIS
        Fact provider for the purview domain (spec 4.5): audit log and retention, sensitivity labels published,
        auto-labeling, container labels in use, DLP by workload, retention policies, insider risk, communication
        compliance for Copilot, Purview role groups.
    .DESCRIPTION
        Reads exo-01-audit-config and the pv-* files, plus spo-sites-summary for labeled sites and spo-tenant-settings
        for labels on SharePoint and OneDrive files. Thresholds read: maxComplianceAdmins, minAuditRetentionMonths,
        alertPolicyList, maxGlobalLabels. Profile read: licenses (E5 or Purview makes Endpoint DLP and an audit retention
        policy expected; with no licence named, the subscriptions read whole say, by the EndpointDLP and AuditPremium
        plans, as the engine's licence gate reads them).
        Endpoint DLP device onboarding and DSPM for AI have no collector yet.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [string] $Evidence,
        [Parameter()] [System.Collections.IDictionary] $OrgProfile = @{},
        [Parameter()] [System.Collections.IDictionary] $Thresholds = @{}
    )

    $ErrorActionPreference = 'Stop'
    $t = @{ maxComplianceAdmins = 5; minAuditRetentionMonths = 0; alertPolicyList = 'hijack'; maxGlobalLabels = 25 }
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
    $rows = { param($o) @($o | Where-Object { $_ }) }
    # Callers wrap the result in @( ): a one-element array unrolls on return from a scriptblock.
    $list = { param($x) @($(if ($x -is [string]) { $x -split '[;|,]' } else { @($x) }) | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ }) }
    $facts = [ordered]@{}; $affected = [ordered]@{}; $notEvaluated = @{}
    $missing = { param([string[]] $Ids, [string] $File) foreach ($id in $Ids) { $notEvaluated[$id] = "$File.json was not collected (Invoke-PostureCollection -Collector Purview; needs Connect-IPPSSession; check errors.txt)." } }

    if (@(Get-ChildItem -LiteralPath $Evidence -Filter 'pv-*.json' -ErrorAction SilentlyContinue).Count -eq 0) {
        return @{ available = $false; reason = 'No Purview evidence in the folder (Invoke-PostureCollection -Collector Purview needs a Connect-IPPSSession session).' }
    }
    # The licences, from where the engine's licence gate reads them (Get-PostureHeldLicence): the profile when it names
    # some (E5 or Purview, as before, or the feature's own token), else the subscriptions read whole, where the feature's
    # own service plan answers (Office 365 E5 carries Audit (Premium) and no Endpoint DLP). true, false, or $null when
    # not known or a plan the subscriptions cannot show; never "not held" for "not known".
    $heldLicence = Get-PostureHeldLicence -Evidence $Evidence -OrgProfile $OrgProfile
    $premiumAudit = Test-PostureHeldToken -Held $heldLicence -Token 'E5', 'Purview', 'AuditPremium' -SubscriptionToken 'AuditPremium'
    $endpointDlp = Test-PostureHeldToken -Held $heldLicence -Token 'E5', 'Purview', 'EndpointDLP' -SubscriptionToken 'EndpointDLP'
    $facts.premiumAuditExpected = $premiumAudit

    # Audit (PV-001)
    $audit = & $load 'exo-01-audit-config'; $ret = & $load 'pv-05-audit-retention-policies'
    if ($null -eq $audit) { $notEvaluated['PV-001'] = 'exo-01-audit-config.json was not collected (Exchange collector).' }
    # Where Premium Audit is expected, or may be, an unread retention list is not an empty one: Global Reader alone
    # cannot read it.
    elseif ($premiumAudit -ne $false -and $null -eq $ret) { & $missing @('PV-001') 'pv-05-audit-retention-policies' }
    else {
        $facts.unifiedAuditLogEnabled = Get-PostureFlag $audit 'UnifiedAuditLogIngestionEnabled'
        $facts.auditRetentionPolicies = $(if ($null -ne $ret) { @(& $rows $ret).Count } else { 0 })
        $minMonths = 0
        if (-not [int]::TryParse([string]$t.minAuditRetentionMonths, [ref]$minMonths)) { $notEvaluated['PV-001'] = "The threshold minAuditRetentionMonths is set to '$($t.minAuditRetentionMonths)', which is not a whole number of months. Correct it in the baseline or the profile." }
        elseif ($minMonths -le 0) {
            $facts.auditRetentionOk = $(if ($facts.auditRetentionPolicies -gt 0 -or $premiumAudit -eq $false) { $true } elseif ($premiumAudit -eq $true) { $false } else { $null })
            # No policy, and whether one is expected is not known: say which licence, why, and what settles it. Not
            # when the audit log is off, which fails whatever the licence. Collecting again reads the same licences.
            if ($null -eq $facts.auditRetentionOk -and $facts.unifiedAuditLogEnabled -ne $false) {
                # "A", "A and B", "A, B and C".
                $inWords = { param([string[]] $Items) $(if ($Items.Count -le 1) { $Items -join '' } else { "$(@($Items | Select-Object -First ($Items.Count - 1)) -join ', ') and $($Items[-1])" }) }
                # How to settle it: a hand-written profile's suite name has to give way to the licences it stands for.
                $settle = 'List AuditPremium in the profile if the tenant holds it, or the licences it does hold if not (New-PostureProfile -Licenses).'
                $why = $(
                    if ($null -eq $heldLicence) { 'no profile names the tenant''s licences and 01-subscribed-skus.json was not read whole' }
                    elseif ([string]$heldLicence.source -eq 'profile') {
                        # A profile written by hand (no licensesUnknown record) records nothing as not known: what it
                        # leaves unknown comes from a suite name in its list whose licences bundles.json cannot resolve.
                        $handSuites = @((Get-PostureUnresolvedLicence -OrgProfile $OrgProfile -Held @($heldLicence.held)).suites)
                        if ($handSuites.Count -gt 0) {
                            $settle = "Replace $(& $inWords $handSuites) in the profile with the licences the tenant holds, AuditPremium among them if it holds it (New-PostureProfile -Licenses)."
                            "the profile lists $(& $inWords $handSuites), $(if ($handSuites.Count -eq 1) { 'a suite' } else { 'suites' }) whose features this report cannot resolve"
                        }
                        else {
                            $unsure = @(@($heldLicence.cannotShow) | Where-Object { $_ -in 'E5', 'Purview', 'AuditPremium' } | Sort-Object -Unique)
                            "the profile records $(& $inWords $unsure) as $(if ($unsure.Count -eq 1) { 'a licence' } else { 'licences' }) the subscriptions it was made from could not show"
                        }
                    }
                    else { '01-subscribed-skus.json carries a plan of Audit (Premium) under a name this report does not list, as a government cloud does' })
                $notEvaluated['PV-001'] = "No audit retention policy is set, and whether one is expected is not known: whether the tenant holds Purview Audit (Premium) is not known, because $why. $settle"
            }
        }
        else {
            # thresholds.minAuditRetentionMonths (CISA's baseline, MS.SECURITYSUITE.5.2: retrievable for 12 months)
            # asks for a retention policy that keeps records that long, whatever the licence: without one, Audit
            # (Standard) keeps them 180 days. A policy whose duration is not one of Microsoft's names has no answer.
            $months = @{ SevenDays = 0; OneMonth = 1; ThreeMonths = 3; SixMonths = 6; NineMonths = 9; TwelveMonths = 12; OneYear = 12; ThreeYears = 36; FiveYears = 60; SevenYears = 84; TenYears = 120 }
            $durations = @(& $rows $ret | ForEach-Object { [string](Get-PostureValue $_ 'RetentionDuration') })
            $longEnough = @($durations | Where-Object { $months.ContainsKey($_) -and $months[$_] -ge $minMonths })
            $facts.auditRetentionOk = $(if ($longEnough.Count -gt 0) { $true } elseif (@($durations | Where-Object { -not $months.ContainsKey($_) }).Count -gt 0) { $null } else { $false })
        }
    }

    # Sensitivity labels (PV-002), container labels (PV-004)
    $labels = & $load 'pv-01-sensitivity-labels'; $policies = & $load 'pv-01-label-policies'
    if ($null -eq $labels -or $null -eq $policies) { & $missing @('PV-002', 'PV-004') $(if ($null -eq $labels) { 'pv-01-sensitivity-labels' } else { 'pv-01-label-policies' }) }
    if ($null -eq $policies) { & $missing @('PV-009', 'PV-015', 'PV-016', 'PV-017', 'PV-018') 'pv-01-label-policies' }
    else {
        $l = @(& $rows $labels | Where-Object { (Get-PostureValue $_ 'Disabled') -ne $true }); $p = @(& $rows $policies | Where-Object { (Get-PostureValue $_ 'Enabled') -ne $false })
        # A label that does not say whether it is off, or a policy whether it is on or where it is published (the
        # locations are empty when it is published nowhere), has no answer.
        $labelsKnown = Test-PostureRowValue @(& $rows $labels) 'Disabled'
        $policiesKnown = (Test-PostureRowValue @(& $rows $policies) 'Enabled') -and (Test-PostureRowPresent $p 'ExchangeLocation', 'ModernGroupLocation')
        $facts.sensitivityLabels = $(if ($labelsKnown) { $l.Count } else { $null })
        $facts.labelPoliciesEnabled = $(if (Test-PostureRowValue @(& $rows $policies) 'Enabled') { $p.Count } else { $null })
        $facts.labelPolicyToAllUsers = $(if ($policiesKnown) { @($p | Where-Object { @(& $list (Get-PostureValue $_ 'ExchangeLocation')) -contains 'All' -or @(& $list (Get-PostureValue $_ 'ModernGroupLocation')) -contains 'All' }).Count -gt 0 } else { $null })
        # Get-Label exposes the switches inside Settings as '[encryptionenabled, true]' strings on some tenants and as properties on others (confirmed 2026-10-15: properties null, Settings carries them).
        $settings = { param($x) (@(@(Get-PostureValue $x 'Settings') | ForEach-Object { [string]$_ }) -join ' ') }   # Settings is absent on older collections
        $facts.encryptingLabels = $(if (-not $labelsKnown) { $null } else { @($l | Where-Object { (Get-PostureValue $_ 'EncryptionEnabled') -eq $true -or (& $settings $_) -match '(?i)\[encryptionenabled, ?true\]' }).Count })
        # A container label is one whose scope (ContentType) holds both Site and UnifiedGroup, as Microsoft's Zero Trust
        # Assessment (35012) reads it: a label for sites alone, or one that says it protects sites and groups without
        # that scope, does not count. A label that does not say its scope has no answer.
        $isContainer = { param($x) $types = @(& $list (Get-PostureValue $x 'ContentType')); ($types -contains 'Site') -and ($types -contains 'UnifiedGroup') }
        $facts.containerLabels = $(if (-not $labelsKnown -or -not (Test-PostureRowPresent $l 'ContentType')) { $null } else { @($l | Where-Object { & $isContainer $_ }).Count })
        # PV-009: an email takes the label of its attachment. A label policy carries that as the setting attachmentaction
        # (Automatic or Recommended) among its Settings, which a collection before 2026-11-23 did not save: then the
        # policies are there and the answer is not, so the check has none.
        # Saved and empty is an answer (the policy has no such setting); not saved at all is not.
        $savedSettings = { param($x) if ($x -is [System.Collections.IDictionary]) { $x.Contains('Settings') } else { $null -ne $x.PSObject.Properties['Settings'] } }
        if ($p.Count -gt 0 -and @($p | Where-Object { & $savedSettings $_ }).Count -eq 0) {
            $notEvaluated['PV-009'] = 'pv-01-label-policies.json was collected before label policy settings were saved; collect Purview again.'
        }
        else {
            $inheriting = @($p | Where-Object { (& $settings $_) -match '(?i)\[attachmentaction, ?(automatic|recommended)\]' })
            $facts.labelPoliciesWithAttachmentInheritance = $inheriting.Count
            $facts.labelPoliciesWithoutAttachmentInheritance = $p.Count - $inheriting.Count
            $affected.labelPoliciesWithoutAttachmentInheritance = @($p | Where-Object { $_ -notin $inheriting } | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'Name'); detail = 'an email does not take the label of its attachment' } })
        }
        # PV-015 to PV-018, as Microsoft's Zero Trust Assessment (35015 to 35018) reads the enabled label policies. A
        # policy's settings come as '[key, value]' strings, the keys of its PolicySettingsBlob (verify that Settings
        # carries every key the blob does). Not saved at all is no answer, as for PV-009.
        $enabled = @(& $rows $policies | Where-Object { (Get-PostureValue $_ 'Enabled') -eq $true })
        $enabledKnown = Test-PostureRowValue @(& $rows $policies) 'Enabled'
        $settingsOf = {
            param($x)
            $map = @{}
            foreach ($entry in @(Get-PostureValue $x 'Settings')) { if ([string]$entry -match '^\s*\[\s*([^,\]]+?)\s*,\s*(.*?)\s*\]\s*$') { $map[$Matches[1].ToLowerInvariant()] = $Matches[2] } }
            $map
        }
        $isTrue = { param($m, [string] $Key) $m.ContainsKey($Key) -and ([string]$m[$Key]).Trim() -ieq 'true' }
        $isLabelId = { param($m, [string] $Key) $g = [guid]::Empty; $m.ContainsKey($Key) -and [guid]::TryParse(([string]$m[$Key]).Trim(), [ref]$g) }
        $settingIds = @('PV-016', 'PV-017', 'PV-018')
        if (-not $enabledKnown) { foreach ($id in $settingIds) { $notEvaluated[$id] = "A label policy in pv-01-label-policies.json does not say whether it is on. Collect Purview again ($(Get-PostureResumeCommand -Collector Purview))." } }
        elseif ($enabled.Count -gt 0 -and @($enabled | Where-Object { & $savedSettings $_ }).Count -eq 0) {
            foreach ($id in $settingIds) { $notEvaluated[$id] = 'pv-01-label-policies.json was collected before label policy settings were saved; collect Purview again.' }
        }
        else {
            # Mandatory for email, files and meetings, sites and groups, or Power BI. Email is not mandatory where
            # Outlook is told to skip it (DisableMandatoryInOutlook).
            $mandatory = @($enabled | Where-Object { $m = & $settingsOf $_; ((& $isTrue $m 'mandatory') -and -not (& $isTrue $m 'disablemandatoryinoutlook')) -or (& $isTrue $m 'teamworkmandatory') -or (& $isTrue $m 'siteandgroupmandatory') -or (& $isTrue $m 'powerbimandatory') })
            $facts.labelPoliciesMandatory = $mandatory.Count
            # A default label is given by its id; None, or a name, is no default.
            $defaulted = @($enabled | Where-Object { $m = & $settingsOf $_; (& $isLabelId $m 'defaultlabelid') -or (& $isLabelId $m 'outlookdefaultlabel') -or (& $isLabelId $m 'powerbidefaultlabelid') -or (& $isLabelId $m 'siteandgroupdefaultlabelid') })
            $facts.labelPoliciesWithDefaultLabel = $defaulted.Count
            $justified = @($enabled | Where-Object { & $isTrue (& $settingsOf $_) 'requiredowngradejustification' })
            $facts.labelPoliciesRequiringDowngradeJustification = $justified.Count
        }
        # PV-015: the labels published to everyone, each counted once. A policy is for everyone when a location it is
        # published to is All. Microsoft documents only ExchangeLocation and ModernGroupLocation for a label policy
        # and lists the other locations as reserved for its own use. The collector saves SharePointLocation and
        # OneDriveLocation, which count when present and are not asked for; the Skype and public folder locations are
        # not collected and not read. A policy that is not for everyone by what it says, and leaves out either of the
        # two documented locations, could be; it leaves the count unknown unless those known to be for everyone are
        # already over the limit.
        $maxGlobal = 0
        if (-not [int]::TryParse([string]$t.maxGlobalLabels, [ref]$maxGlobal)) { $notEvaluated['PV-015'] = "The threshold maxGlobalLabels is set to '$($t.maxGlobalLabels)', which is not a whole number. Correct it in the baseline or the profile." }
        elseif (-not $enabledKnown) { $notEvaluated['PV-015'] = "A label policy in pv-01-label-policies.json does not say whether it is on. Collect Purview again ($(Get-PostureResumeCommand -Collector Purview))." }
        else {
            $isGlobal = { param($x) @(foreach ($loc in 'ExchangeLocation', 'ModernGroupLocation', 'SharePointLocation', 'OneDriveLocation') { & $list (Get-PostureValue $x $loc) }) -contains 'All' }
            $global = @($enabled | Where-Object { & $isGlobal $_ })
            $unsure = @($enabled | Where-Object { $_ -notin $global -and -not (Test-PostureRowPresent @($_) 'ExchangeLocation', 'ModernGroupLocation') })
            # Each label counted once by its name as saved, case and all, as Microsoft's test does (Select-Object -Unique).
            $unique = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
            foreach ($g in $global) { foreach ($name in @(& $list (Get-PostureValue $g 'Labels'))) { $null = $unique.Add($name) } }
            $labelsSaid = Test-PostureRowPresent $global 'Labels'
            if ($labelsSaid -and $unique.Count -gt $maxGlobal) { $facts.globalLabelsPublished = $unique.Count }
            elseif (-not $labelsSaid) { $facts.globalLabelsPublished = $null; $notEvaluated['PV-015'] = "A label policy published to everyone does not say which labels it publishes. Collect Purview again ($(Get-PostureResumeCommand -Collector Purview))." }
            elseif ($unsure.Count -gt 0) { $facts.globalLabelsPublished = $null; $notEvaluated['PV-015'] = "$(Format-PostureCount $unsure.Count 'enabled label policy does not say where it is' 'enabled label policies do not say where they are') published, so the labels published to everyone are not known ($(@($unsure | ForEach-Object { [string](Get-PostureValue $_ 'Name') }) -join ', '))." }
            else { $facts.globalLabelsPublished = $unique.Count }
            $affected.globalLabelsPublished = @($global | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'Name'); detail = "published to everyone with $(Format-PostureCount @(& $list (Get-PostureValue $_ 'Labels')).Count 'label' 'labels')" } })
        }
        $sites = & $load 'spo-sites-summary'
        $facts.labeledSites = $(if ($null -ne $sites) { Get-PostureNumber $sites 'Labeled' } else { $null })
        if ($null -eq $sites) { $notEvaluated['PV-004'] = 'spo-sites-summary.json was not collected (SharePoint collector); labeled sites unknown.' }
    }

    # PV-019 (Zero Trust 35005): sensitivity labels turned on for files in SharePoint and OneDrive, the SharePoint
    # tenant setting EnableAIPIntegration. Graph's SharePoint settings do not carry it; only the SharePoint admin read does.
    $spoRead = Read-PostureSharePointSetting -Evidence $Evidence
    if ($null -eq $spoRead) { $notEvaluated['PV-019'] = 'spo-tenant-settings.json was not collected (the SharePoint admin read: the TenantKeep SharePoint app, or Get-SpoBaseline.ps1 brought in with Import-PostureEvidence).' }
    elseif ($spoRead.source -ne 'admin') { $notEvaluated['PV-019'] = 'Graph''s SharePoint settings do not say whether sensitivity labels are on for files. It needs the SharePoint admin read: the TenantKeep SharePoint app, or Get-SpoBaseline.ps1 brought in with Import-PostureEvidence.' }
    else {
        $aip = Get-PostureValue $spoRead.settings 'EnableAIPIntegration'
        $facts.spoSensitivityLabelsEnabled = $(if ($null -eq $aip) { $null } else { $aip -eq $true -or [string]$aip -ieq 'true' })
        if ($null -eq $aip) { $notEvaluated['PV-019'] = 'spo-tenant-settings.json does not say whether sensitivity labels are on for files (EnableAIPIntegration). Collect SharePoint again.' }
    }

    # PV-022 (Zero Trust 35006): labels on PDF files. PV-023 (35008): document libraries may have a default label. Both
    # are SharePoint tenant settings only the SharePoint admin read carries, in a collection made since each was added.
    foreach ($x in @(@('PV-022', 'EnableSensitivityLabelforPDF', 'spoPdfLabelsEnabled', 'whether PDF files can be labelled'), @('PV-023', 'DisableDocumentLibraryDefaultLabeling', 'spoLibraryDefaultLabelDisabled', 'whether a document library may have a default label'))) {
        $id, $name, $fact, $what = $x
        if ($null -eq $spoRead) { $notEvaluated[$id] = 'spo-tenant-settings.json was not collected (the SharePoint admin read: the TenantKeep SharePoint app, or Get-SpoBaseline.ps1 brought in with Import-PostureEvidence).'; continue }
        if ($spoRead.source -ne 'admin') { $notEvaluated[$id] = "Graph's SharePoint settings do not say $what. It needs the SharePoint admin read: the TenantKeep SharePoint app, or Get-SpoBaseline.ps1 brought in with Import-PostureEvidence."; continue }
        $set = Get-PostureValue $spoRead.settings $name
        $facts[$fact] = $(if ($null -eq $set) { $null } else { $set -eq $true -or [string]$set -ieq 'true' })
        if ($null -eq $set) { $notEvaluated[$id] = "spo-tenant-settings.json does not say $what ($name). Collect SharePoint again." }
    }

    # PV-021 (Zero Trust 35024 and 35025): Azure Rights Management on, and internal licensing with it, from the IRM
    # configuration of Exchange Online.
    $irm = & $load 'exo-15-irm-configuration'
    if ($null -eq $irm) { $notEvaluated['PV-021'] = "exo-15-irm-configuration.json was not collected ($(Get-PostureResumeCommand -Collector Exchange); check errors.txt)." }
    else {
        $facts.azureRmsEnabled = Get-PostureFlag $irm 'AzureRMSLicensingEnabled'
        $facts.internalRmsLicensingEnabled = Get-PostureFlag $irm 'InternalLicensingEnabled'
    }

    # Auto-labeling (PV-003): one policy that is on, in enforcement, and reaches files in SharePoint or OneDrive (Zero
    # Trust 35021; a policy for mail alone labels no file). Workload is a list in text, and some sessions return a list.
    $auto = & $load 'pv-01-autolabel-policies'
    if ($null -eq $auto) { & $missing @('PV-003') 'pv-01-autolabel-policies' }
    else {
        $autoRows = @(& $rows $auto)
        $onFiles = @($autoRows | Where-Object { (Get-PostureValue $_ 'Enabled') -eq $true -and [string](Get-PostureValue $_ 'Mode') -eq 'Enable' -and @(@(Get-PostureValue $_ 'Workload') | ForEach-Object { ([string]$_) -split '[,;\s]+' } | Where-Object { $_ -in 'SharePoint', 'OneDriveForBusiness' }).Count -gt 0 })
        $facts.autoLabelPoliciesEnforcedOnFiles = $(if ($onFiles.Count -gt 0) { $onFiles.Count } elseif (Test-PostureRowValue $autoRows 'Enabled', 'Mode', 'Workload') { 0 } else { $null })
    }

    # DLP by workload (PV-005)
    $dlp = & $load 'pv-02-dlp-policies'
    if ($null -eq $dlp) { & $missing @('PV-005') 'pv-02-dlp-policies' }
    else {
        $enforced = @(& $rows $dlp | Where-Object { (Get-PostureValue $_ 'Enabled') -ne $false -and [string](Get-PostureValue $_ 'Mode') -match '(?i)^Enable' })
        $covered = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($d in $enforced) {
            foreach ($w in @(& $list (Get-PostureValue $d 'Workload'))) { $null = $covered.Add($w.Trim()) }
            foreach ($pair in @(@('Exchange', (Get-PostureValue $d 'ExchangeLocation')), @('SharePoint', (Get-PostureValue $d 'SharePointLocation')), @('OneDriveForBusiness', (Get-PostureValue $d 'OneDriveLocation')), @('Teams', (Get-PostureValue $d 'TeamsLocation')), @('EndpointDevices', (Get-PostureValue $d 'EndpointDlpLocation')))) { if (@(& $list $pair[1]).Count -gt 0) { $null = $covered.Add($pair[0]) } }
        }
        $required = @('Exchange', 'SharePoint', 'OneDriveForBusiness', 'Teams') + @($(if ($endpointDlp -ne $false) { 'EndpointDevices' }))
        # A policy that does not say whether it is on and enforced, or where it applies, has no answer.
        $dlpKnown = (Test-PostureRowValue @(& $rows $dlp) 'Enabled', 'Mode') -and (Test-PostureRowPresent $enforced 'Workload', 'ExchangeLocation', 'SharePointLocation', 'OneDriveLocation', 'TeamsLocation', 'EndpointDlpLocation')
        $facts.dlpPoliciesEnforced = $(if ($dlpKnown) { $enforced.Count } else { $null })
        $facts.dlpWorkloadsCovered = @($covered | Sort-Object)
        # Devices uncovered while whether Endpoint DLP is held is not known: not a gap to list. With another workload
        # missing the check fails all the same; with none it has no answer.
        $devicesUnknown = $null -eq $endpointDlp -and -not $covered.Contains('EndpointDevices')
        $gaps = @($required | Where-Object { -not $covered.Contains($_) -and -not ($devicesUnknown -and $_ -eq 'EndpointDevices') })
        $facts.dlpWorkloadsMissing = $(if (-not $dlpKnown -or ($devicesUnknown -and $gaps.Count -eq 0)) { $null } else { $gaps.Count })
        $affected.dlpWorkloadsMissing = @($gaps | ForEach-Object { [ordered]@{ name = $_; detail = 'no enforced DLP policy covers this workload'; moduleLabel = $true } })
    }

    # What an enforced DLP policy does when it matches (PV-010), and whether the person is told (PV-011). A policy
    # whose rules only report lets the message or the share through; a block with no policy tip leaves the person
    # guessing and calling the help desk. A rule belongs to its policy by ParentPolicyName.
    $saved = { param($x, [string] $Name) if ($x -is [System.Collections.IDictionary]) { $x.Contains($Name) } else { $null -ne $x.PSObject.Properties[$Name] } }
    $dlpRules = & $load 'pv-02-dlp-rules'
    if ($null -eq $dlp) { & $missing @('PV-010', 'PV-011') 'pv-02-dlp-policies' }
    elseif ($null -eq $dlpRules) { & $missing @('PV-010', 'PV-011') 'pv-02-dlp-rules' }
    else {
        $enforcedPolicies = @(& $rows $dlp | Where-Object { (Get-PostureValue $_ 'Enabled') -ne $false -and [string](Get-PostureValue $_ 'Mode') -match '(?i)^Enable' })
        $liveRules = @(& $rows $dlpRules | Where-Object { (Get-PostureValue $_ 'Disabled') -ne $true })
        $rulesOf = { param([string] $Policy) @($liveRules | Where-Object { [string](Get-PostureValue $_ 'ParentPolicyName') -eq $Policy }) }
        $before = "pv-02-dlp-rules.json was collected before TenantKeep read what a rule does. Collect Purview again ($(Get-PostureResumeCommand -Collector Purview))."
        $blocking = @()
        if ($liveRules.Count -gt 0 -and @($liveRules | Where-Object { & $saved $_ 'BlockAccess' }).Count -eq 0) { $notEvaluated['PV-010'] = $before; $notEvaluated['PV-011'] = $before }
        # A policy that does not say its name, whether it is on or enforced, or a rule its policy or whether it is off,
        # leaves which rules belong to which enforced policy unknown.
        elseif (-not (Test-PostureRowValue @(& $rows $dlp) 'Name', 'Enabled', 'Mode') -or -not (Test-PostureRowValue @(& $rows $dlpRules) 'ParentPolicyName', 'Disabled')) { foreach ($id in 'PV-010', 'PV-011') { $notEvaluated[$id] = "A DLP policy or rule does not say its name, its policy, or whether it is on. Collect Purview again ($(Get-PostureResumeCommand -Collector Purview))." } }
        else {
            $blocking = @($enforcedPolicies | Where-Object { @(& $rulesOf ([string](Get-PostureValue $_ 'Name')) | Where-Object { (Get-PostureValue $_ 'BlockAccess') -eq $true }).Count -gt 0 })
            $facts.dlpPoliciesBlocking = $blocking.Count
            $reportOnly = @($enforcedPolicies | Where-Object { $_ -notin $blocking })
            $facts.dlpPoliciesReportOnly = $reportOnly.Count
            $affected.dlpPoliciesReportOnly = @($reportOnly | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'Name'); detail = 'no rule in this policy blocks: a match is reported and let through' } })
            # PV-011 judges the policies that block. With none, there is no block to explain, and that is PV-010's finding.
            if ($blocking.Count -eq 0) { $notEvaluated['PV-011'] = 'No enforced DLP policy blocks anything yet, so there is no block to explain. PV-010 comes first.' }
            elseif (@($liveRules | Where-Object { & $saved $_ 'NotifyUser' }).Count -eq 0) { $notEvaluated['PV-011'] = $before }
            else {
                $silent = @($blocking | Where-Object { @(& $rulesOf ([string](Get-PostureValue $_ 'Name')) | Where-Object { (Get-PostureValue $_ 'BlockAccess') -eq $true -and @(& $list (Get-PostureValue $_ 'NotifyUser')).Count -eq 0 }).Count -gt 0 })
                $facts.dlpPoliciesBlockingSilently = $silent.Count
                $affected.dlpPoliciesBlockingSilently = @($silent | ForEach-Object { $name = [string](Get-PostureValue $_ 'Name'); [ordered]@{ name = $name; detail = "blocks without telling the person: $(@(& $rulesOf $name | Where-Object { (Get-PostureValue $_ 'BlockAccess') -eq $true -and @(& $list (Get-PostureValue $_ 'NotifyUser')).Count -eq 0 } | ForEach-Object { [string](Get-PostureValue $_ 'Name') }) -join ', ')" } })
            }
        }
    }

    # PV-014 (CISA's MS.SECURITYSUITE.3.1): credit card numbers, ITINs and Social Security numbers, each looked for by
    # a rule that is on and blocks, in a DLP policy that is on and enforced. ScubaGear v2.0.0 asks that each of the
    # three is in a rule that is on, of a policy that is on and enforced; this check also asks that the rule blocks, as
    # CISA's statement does ("blocking at a minimum"). Where the policy applies is PV-005's (MS.SECURITYSUITE.3.2). A
    # type counts by Microsoft's built-in name or by its id (verify the ids against Microsoft's sensitive information
    # type definitions; these are the ones ScubaGear's tests carry). The collector saves the types of a rule as
    # SensitiveInformationTypes from catalog 2026.12.0; a rule without it, or with a type that gives neither a name nor
    # an id, does not say what it looks for, and a result stands only when such rules could not change it.
    $wantedTypes = @(
        @{ name = 'Credit Card Number'; id = '50842eb7-edc8-4019-85dd-5a5c1f2bb085' }
        @{ name = 'U.S. Individual Taxpayer Identification Number (ITIN)'; id = 'e55e2a32-f92d-4985-a35d-a0b269eb687b' }
        @{ name = 'U.S. Social Security Number (SSN)'; id = 'a44669fe-0d48-453d-a9b1-2cc83f2cba77' }
    )
    if ($null -eq $dlp) { & $missing @('PV-014') 'pv-02-dlp-policies' }
    elseif ($null -eq $dlpRules) { & $missing @('PV-014') 'pv-02-dlp-rules' }
    # BlockAccess there and null is a rule that does not block, as PV-010 reads it; not there is not known.
    elseif (-not (Test-PostureRowValue @(& $rows $dlp) 'Name', 'Enabled', 'Mode') -or -not (Test-PostureRowValue @(& $rows $dlpRules) 'Name', 'ParentPolicyName', 'Disabled') -or -not (Test-PostureRowPresent @(& $rows $dlpRules) 'BlockAccess')) {
        $notEvaluated['PV-014'] = "A DLP policy or rule does not say its name, its policy, whether it is on, or whether it blocks. Collect Purview again ($(Get-PostureResumeCommand -Collector Purview))."
    }
    else {
        $enforcedNames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($d in @(& $rows $dlp)) { if ((Get-PostureValue $d 'Enabled') -eq $true -and [string](Get-PostureValue $d 'Mode') -match '(?i)^Enable') { $null = $enforcedNames.Add([string](Get-PostureValue $d 'Name')) } }
        $blockingRules = @(& $rows $dlpRules | Where-Object { (Get-PostureValue $_ 'Disabled') -ne $true -and (Get-PostureValue $_ 'BlockAccess') -eq $true -and $enforcedNames.Contains([string](Get-PostureValue $_ 'ParentPolicyName')) })
        $typesSaid = { param($r) (Test-PostureValuePresent $r 'SensitiveInformationTypes') -and @(@(Get-PostureValue $r 'SensitiveInformationTypes') | Where-Object { $null -eq $_ -or -not ((Get-PostureValue $_ 'Name') -or (Get-PostureValue $_ 'Id')) }).Count -eq 0 }
        $said = @($blockingRules | Where-Object { & $typesSaid $_ })
        $unsaid = @($blockingRules | Where-Object { $_ -notin $said })
        $isType = { param($t, $w) ([string](Get-PostureValue $t 'Name')).Trim() -ieq $w.name -or ([string](Get-PostureValue $t 'Id')).Trim() -ieq $w.id }
        $unblocked = @($wantedTypes | Where-Object { $w = $_; @($said | Where-Object { @(@(Get-PostureValue $_ 'SensitiveInformationTypes') | Where-Object { & $isType $_ $w }).Count -gt 0 }).Count -eq 0 })
        $facts.dlpSensitiveTypesUnblocked = $unblocked.Count
        $affected.dlpSensitiveTypesUnblocked = @($unblocked | ForEach-Object { [ordered]@{ name = $_.name; detail = 'no rule that blocks it in a DLP policy that is on and enforced' } })
        # A rule that does not say its types could block any of those not found; with none missing it changes nothing.
        if ($unblocked.Count -gt 0 -and $unsaid.Count -gt 0) {
            $facts.dlpSensitiveTypesUnblocked = $null
            if (@(& $rows $dlpRules | Where-Object { Test-PostureValuePresent $_ 'SensitiveInformationTypes' }).Count -eq 0) { $notEvaluated['PV-014'] = "pv-02-dlp-rules.json was collected before TenantKeep read which sensitive information types a rule looks for. Collect Purview again ($(Get-PostureResumeCommand -Collector Purview))." }
            else { $notEvaluated['PV-014'] = "$($unblocked.Count) of the 3 sensitive information types $(if ($unblocked.Count -eq 1) { 'is' } else { 'are' }) not blocked by a rule that says what it looks for, but $(Format-PostureCount $unsaid.Count 'blocking rule of an enforced DLP policy does not say which types it looks' 'blocking rules of an enforced DLP policy do not say which types they look') for ($(@($unsaid | ForEach-Object { [string](Get-PostureValue $_ 'Name') }) -join ', ')). Collect Purview again ($(Get-PostureResumeCommand -Collector Purview))." }
        }
    }

    # PV-024: a rule that is on, in an enforced policy, that applies by the insider risk level of the person (Adaptive
    # Protection). PV-027 (Zero Trust 35041): an enforced policy that works in the browser (enforcement plane Browser)
    # and has a rule that is on. Only a policy or a rule that could be the one asked for has to say what it is.
    if ($null -eq $dlp) { & $missing @('PV-024', 'PV-027') 'pv-02-dlp-policies' }
    elseif ($null -eq $dlpRules) { & $missing @('PV-024', 'PV-027') 'pv-02-dlp-rules' }
    elseif (-not (Test-PostureRowValue @(& $rows $dlp) 'Name', 'Enabled', 'Mode') -or -not (Test-PostureRowValue @(& $rows $dlpRules) 'ParentPolicyName', 'Disabled')) {
        foreach ($id in 'PV-024', 'PV-027') { $notEvaluated[$id] = "A DLP policy or rule does not say its name, its policy, or whether it is on. Collect Purview again ($(Get-PostureResumeCommand -Collector Purview))." }
    }
    else {
        $on = @(& $rows $dlp | Where-Object { (Get-PostureValue $_ 'Enabled') -eq $true -and [string](Get-PostureValue $_ 'Mode') -match '(?i)^Enable' })
        $onNames = @($on | ForEach-Object { [string](Get-PostureValue $_ 'Name') })
        $onRules = @(& $rows $dlpRules | Where-Object { (Get-PostureValue $_ 'Disabled') -ne $true -and [string](Get-PostureValue $_ 'ParentPolicyName') -in $onNames })
        $byRisk = @($onRules | Where-Object { (Get-PostureValue $_ 'UsesInsiderRiskLevel') -eq $true })
        $facts.dlpRulesByInsiderRisk = $byRisk.Count
        if ($byRisk.Count -eq 0 -and -not (Test-PostureRowValue $onRules 'UsesInsiderRiskLevel')) {
            $facts.dlpRulesByInsiderRisk = $null
            $notEvaluated['PV-024'] = "pv-02-dlp-rules.json does not say of every rule whether it looks at the insider risk level of the person, which is saved since 0.4.1. Collect Purview again ($(Get-PostureResumeCommand -Collector Purview))."
        }
        $ruled = @($on | Where-Object { [string](Get-PostureValue $_ 'Name') -in @($onRules | ForEach-Object { [string](Get-PostureValue $_ 'ParentPolicyName') }) })
        $browser = @($ruled | Where-Object { @(& $list (Get-PostureValue $_ 'EnforcementPlanes')) -contains 'Browser' })
        $facts.dlpPoliciesInBrowser = $browser.Count
        # EnforcementPlanes there and empty is a policy with no plane of its own; not there is not known.
        if ($browser.Count -eq 0 -and -not (Test-PostureRowPresent $ruled 'EnforcementPlanes')) {
            $facts.dlpPoliciesInBrowser = $null
            $notEvaluated['PV-027'] = "An enforced DLP policy does not say where it is enforced (EnforcementPlanes). Collect Purview again ($(Get-PostureResumeCommand -Collector Purview))."
        }
    }

    # Alert policies (PV-012, PV-013): six of the built-in policies CISA's baseline names, which tell an administrator
    # that the tenant is sending spam, that a connector or a forwarding rule looks hijacked, or that mail is held up.
    # A policy counts when it is in the list and not turned off. A tenant always has built-in policies, so an empty
    # list is a list that could not be read, not a tenant with none.
    $alerts = & $load 'pv-07-alert-policies'
    if ($null -eq $alerts) { & $missing @('PV-012', 'PV-013', 'PV-020') 'pv-07-alert-policies' }
    elseif (@(& $rows $alerts).Count -eq 0) {
        foreach ($id in 'PV-012', 'PV-013', 'PV-020') { $notEvaluated[$id] = 'The alert policy list came back empty. A tenant always has built-in alert policies, so the account that collected could not read them (Purview collector; check errors.txt).' }
    }
    else {
        # thresholds.alertPolicyList 'hijack' (the default) is those six; 'cisa' adds the alert on a click on a
        # potentially malicious link, which CISA's baseline (MS.SECURITYSUITE.4.1) also asks for (verify the list
        # against ScubaGear's).
        $wanted = @(@('Suspicious email sending patterns detected', 'Suspicious connector activity', 'Suspicious email forwarding activity', 'Messages have been delayed', 'Tenant restricted from sending unprovisioned email', 'Tenant restricted from sending email') + @($(if ([string]$t.alertPolicyList -eq 'cisa') { 'A potentially malicious URL click was detected' })))
        $byName = @{}
        foreach ($a in @(& $rows $alerts)) { $n = ([string](Get-PostureValue $a 'Name')).Trim(); if ($n) { $byName[$n.ToLowerInvariant()] = $a } }
        # A policy that does not say its name could be one of those asked for; one that does not say whether it is off has no answer.
        $alertsNamed = Test-PostureRowValue @(& $rows $alerts) 'Name'
        $off = [System.Collections.Generic.List[object]]::new(); $on = [System.Collections.Generic.List[object]]::new()
        foreach ($w in $wanted) {
            $a = $byName[$w.ToLowerInvariant()]
            if ($null -eq $a) { $off.Add([ordered]@{ name = $w; detail = 'not found among the alert policies' }) }
            elseif ((Get-PostureValue $a 'Disabled') -eq $true) { $off.Add([ordered]@{ name = $w; detail = 'turned off' }) }
            else { $on.Add($a) }
        }
        $facts.alertPoliciesExpected = $wanted.Count
        $alertsSaid = $alertsNamed -and (Test-PostureRowValue @($wanted | ForEach-Object { $byName[$_.ToLowerInvariant()] } | Where-Object { $_ }) 'Disabled')
        $facts.alertPoliciesOff = $(if ($alertsSaid) { $off.Count } else { $null })
        $affected.alertPoliciesOff = $off.ToArray()
        # PV-013: an alert that emails nobody is seen only by someone who opens the portal. The report can see that
        # an alert has a recipient, not that anybody reads the mailbox.
        if (-not $alertsSaid) { $notEvaluated['PV-013'] = 'An alert policy does not say its name or whether it is turned off, so which of the alert policies asked for are on is not known.' }
        elseif ($on.Count -eq 0) { $notEvaluated['PV-013'] = 'None of the alert policies asked for is on, so there is no recipient to judge. PV-012 comes first.' }
        elseif (@($on | Where-Object { & $saved $_ 'NotifyUser' }).Count -eq 0) { $notEvaluated['PV-013'] = "pv-07-alert-policies.json was collected before TenantKeep read who an alert is sent to. Collect Purview again ($(Get-PostureResumeCommand -Collector Purview))." }
        else {
            $quiet = @($on | Where-Object { @(& $list (Get-PostureValue $_ 'NotifyUser')).Count -eq 0 -or (Get-PostureValue $_ 'NotificationEnabled') -eq $false })
            $facts.alertPoliciesWithoutRecipient = $(if ((Test-PostureRowPresent $on 'NotifyUser') -and (Test-PostureRowValue $on 'NotificationEnabled')) { $quiet.Count } else { $null })
            $affected.alertPoliciesWithoutRecipient = @($quiet | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'Name'); detail = $(if ((Get-PostureValue $_ 'NotificationEnabled') -eq $false) { 'email notification is off' } else { 'no recipient' }) } })
        }
        # PV-020: the fourteen built-in alerts Maester's ORCA.242 names. Microsoft's alert policy table lists ten of them
        # as starting an automated investigation in Defender for Office 365 Plan 2; the other four (ZAP disabled, an
        # ETR override, forwarding, a Teams message reported) start none and still warn. On a tenant without Plan 2
        # none of the fourteen starts an investigation: Microsoft's AIR page, read 2026-11-30, says AIR needs Plan 2
        # licences. As there, only the built-in policies are judged (a
        # custom one that shares a name is not the built-in one), and an alert the tenant does not have is not judged:
        # it comes with a plan the tenant may not hold. A policy that does not say whether it is built in is judged,
        # as it may be.
        $airWanted = 'A potentially malicious URL click was detected', 'Teams message reported by user as security risk', 'Email messages containing phish URLs removed after delivery',
        'Suspicious Email Forwarding Activity', 'Malware not zapped because ZAP is disabled', 'Phish delivered due to an ETR override', 'Email messages containing malicious file removed after delivery',
        'Email reported by user as malware or phish', 'Email messages containing malicious URL removed after delivery', 'Email messages containing malware removed after delivery',
        'A user clicked through to a potentially malicious URL', 'Email messages from a campaign removed after delivery', 'Email messages removed after delivery', 'Suspicious email sending patterns detected'
        $airFound = @(& $rows $alerts | Where-Object { (Get-PostureValue $_ 'IsSystemRule') -ne $false -and ([string](Get-PostureValue $_ 'Name')).Trim() -in $airWanted })
        $airOff = @($airFound | Where-Object { (Get-PostureValue $_ 'Disabled') -eq $true })
        if (-not $alertsNamed) { $notEvaluated['PV-020'] = 'An alert policy does not say its name, so it could be one of the built-in alerts Maester''s ORCA.242 names.' }
        elseif (-not (Test-PostureRowValue $airFound 'Disabled')) { $notEvaluated['PV-020'] = 'One of the built-in alerts Maester''s ORCA.242 names does not say whether it is turned off.' }
        else { $facts.airAlertPoliciesOff = $airOff.Count }
        $affected.airAlertPoliciesOff = @($airOff | ForEach-Object { [ordered]@{ name = ([string](Get-PostureValue $_ 'Name')).Trim(); detail = 'turned off' } })
    }

    # Retention (PV-006)
    $rp = & $load 'pv-03-retention-policies'
    if ($null -eq $rp) { & $missing @('PV-006') 'pv-03-retention-policies' }
    else {
        $on = @(& $rows $rp | Where-Object { (Get-PostureValue $_ 'Enabled') -ne $false })
        $rpKnown = (Test-PostureRowValue @(& $rows $rp) 'Enabled') -and (Test-PostureRowPresent $on 'Workload', 'ExchangeLocation', 'SharePointLocation')
        $facts.retentionPoliciesEnabled = $(if (Test-PostureRowValue @(& $rows $rp) 'Enabled') { $on.Count } else { $null })
        $wl = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($r in $on) { foreach ($w in @(& $list (Get-PostureValue $r 'Workload'))) { $null = $wl.Add($w.Trim()) }; if (@(& $list (Get-PostureValue $r 'ExchangeLocation')).Count -gt 0) { $null = $wl.Add('Exchange') }; if (@(& $list (Get-PostureValue $r 'SharePointLocation')).Count -gt 0) { $null = $wl.Add('SharePoint') } }
        $facts.retentionCoversExchangeAndSharePoint = $(if ($rpKnown) { $wl.Contains('Exchange') -and $wl.Contains('SharePoint') } else { $null })
    }

    # Insider risk (PV-007)
    $irm = & $load 'pv-04-insider-risk-policies'
    if ($null -eq $irm) { & $missing @('PV-007') 'pv-04-insider-risk-policies' }
    else {
        # On is true, off is false (ConvertTo-PostureBool); anything else is not known to be either. One policy known to
        # be on is enough for PV-007; with none, a policy not known to be on or off leaves it with no answer.
        $irmOnCount = @(& $rows $irm | Where-Object { (ConvertTo-PostureBool (Get-PostureValue $_ 'Enabled')) -eq $true }).Count
        $irmUnknown = @(& $rows $irm | Where-Object { $null -eq (ConvertTo-PostureBool (Get-PostureValue $_ 'Enabled')) })
        $irmSaid = Test-PostureRowValue @(& $rows $irm) 'Enabled'
        $facts.insiderRiskPoliciesEnabled = $(if (-not $irmSaid) { $null } elseif ($irmOnCount -gt 0 -or $irmUnknown.Count -eq 0) { $irmOnCount } else { $null })
        if ($irmSaid -and $irmOnCount -eq 0 -and $irmUnknown.Count -gt 0) {
            $notEvaluated['PV-007'] = "No insider risk policy is known to be on: $(@($irmUnknown | Select-Object -First 5 | ForEach-Object { "$([string](Get-PostureValue $_ 'Name')) says Enabled is '$([string](Get-PostureValue $_ 'Enabled'))'" }) -join '; '), which is neither true nor false."
        }
    }

    # PV-025 (Zero Trust 35038): a policy that is on and opted in to Adaptive Protection (OptInDrpForDlp, as the test
    # names it; verify on a live tenant). There and empty is not opted in, as the test reads it; not there is not known.
    if ($null -eq $irm) { & $missing @('PV-025') 'pv-04-insider-risk-policies' }
    else {
        $isOn = { param($x) $x -eq $true -or [string]$x -ieq 'true' }
        $onIrm = @(& $rows $irm | Where-Object { & $isOn (Get-PostureValue $_ 'Enabled') })
        $feeding = @($onIrm | Where-Object { & $isOn (Get-PostureValue $_ 'OptInDrpForDlp') })
        $facts.insiderRiskPoliciesFeedingAdaptiveProtection = $(if ($feeding.Count -gt 0 -or ((Test-PostureRowValue @(& $rows $irm) 'Enabled') -and (Test-PostureRowPresent $onIrm 'OptInDrpForDlp'))) { $feeding.Count } else { $null })
        if ($null -eq $facts.insiderRiskPoliciesFeedingAdaptiveProtection) { $notEvaluated['PV-025'] = "An insider risk policy does not say whether it is on, or whether it is used for Adaptive Protection, which is saved since 0.4.1. Collect Purview again ($(Get-PostureResumeCommand -Collector Purview))." }
    }

    # PV-026 (Zero Trust 35039): a communication compliance policy that is on, has a review mailbox and has a rule that
    # reads Copilot. A rule belongs to its policy by the policy's id.
    $review = & $load 'pv-04-communication-compliance'; $reviewRules = & $load 'pv-04-communication-compliance-rules'
    if ($null -eq $review) { & $missing @('PV-026') 'pv-04-communication-compliance' }
    elseif ($null -eq $reviewRules) { & $missing @('PV-026') 'pv-04-communication-compliance-rules' }
    else {
        $policyId = { param($x) ([string]$x).Trim().ToLowerInvariant() }
        $copilotRuleRows = @(& $rows $reviewRules | Where-Object { (Get-PostureValue $_ 'ReadsCopilot') -eq $true })
        $copilotPolicies = @($copilotRuleRows | ForEach-Object { & $policyId (Get-PostureValue $_ 'Policy') } | Where-Object { $_ })
        $reviewed = @(& $rows $review | Where-Object { (Get-PostureValue $_ 'Enabled') -eq $true -and (Get-PostureValue $_ 'HasReviewMailbox') -eq $true -and (& $policyId (Get-PostureValue $_ 'Guid')) -in $copilotPolicies })
        $reviewKnown = (Test-PostureRowValue @(& $rows $review) 'Enabled', 'Guid', 'HasReviewMailbox') -and (Test-PostureRowValue @(& $rows $reviewRules) 'ReadsCopilot') -and (Test-PostureRowValue $copilotRuleRows 'Policy')
        $facts.copilotReviewPolicies = $(if ($reviewed.Count -gt 0 -or $reviewKnown) { $reviewed.Count } else { $null })
        if ($null -eq $facts.copilotReviewPolicies) { $notEvaluated['PV-026'] = "A communication compliance policy or rule does not say whether it is on, what it reads or who reviews it, which is saved since 0.4.1. Collect Purview again ($(Get-PostureResumeCommand -Collector Purview))." }
    }

    # Purview role groups (PV-008)
    $rg = & $load 'pv-08-role-groups'
    if ($null -eq $rg) { & $missing @('PV-008') 'pv-08-role-groups' }
    else {
        # Purview names its role groups without spaces (ComplianceAdministrator, OrganizationManagement; confirmed 2026-10-15); Exchange uses spaces.
        $admin = @(& $rows $rg | Where-Object { [string](Get-PostureValue $_ 'Name') -match '(?i)^(Compliance ?Administrator|Organization ?Management)$' })
        $members = @($admin | ForEach-Object { & $list (Get-PostureValue $_ 'Members') } | Sort-Object -Unique)
        $facts.complianceAdminMembers = $(if ((Test-PostureRowValue @(& $rows $rg) 'Name') -and (Test-PostureRowPresent $admin 'Members')) { $members.Count } else { $null })
        $affected.complianceAdminMembers = @($members | ForEach-Object { [ordered]@{ name = $_; detail = 'member of Compliance Administrator or Organization Management in Purview' } })
    }

    # A threshold that picks a reading, set to one the provider does not know, leaves its check with no answer.
    $problems = Get-PostureThresholdProblem -Thresholds $t -Choice @{ 'PV-012' = @{ name = 'alertPolicyList'; values = 'hijack', 'cisa' } }
    foreach ($id in @($problems.get_Keys())) { $notEvaluated[$id] = $problems[$id] }
    return @{ available = $true; facts = $facts; affected = $affected; notEvaluated = $notEvaluated; evidence = @('pv-01-sensitivity-labels.json', 'pv-02-dlp-policies.json') }
}
