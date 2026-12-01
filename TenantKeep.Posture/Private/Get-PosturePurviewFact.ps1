# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-PosturePurviewFact {
    <#
    .SYNOPSIS
        Fact provider for the purview domain (spec 4.5): audit log and retention, sensitivity labels published,
        auto-labeling, container labels in use, DLP by workload, retention policies, insider risk, Purview role groups.
    .DESCRIPTION
        Reads exo-01-audit-config and the pv-* files, plus spo-sites-summary for labeled sites. Thresholds read:
        maxComplianceAdmins, minAuditRetentionMonths, alertPolicyList. Profile read: licenses (E5 makes Endpoint DLP and one-year audit retention expected).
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
    $t = @{ maxComplianceAdmins = 5; minAuditRetentionMonths = 0; alertPolicyList = 'hijack' }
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
    $lic = @($OrgProfile['licenses'] | Where-Object { $_ })
    $e5 = [bool](@($lic | Where-Object { $_ -in @('E5', 'Purview') }).Count -gt 0)
    $facts.premiumAuditExpected = $e5

    # Audit (PV-001)
    $audit = & $load 'exo-01-audit-config'; $ret = & $load 'pv-05-audit-retention-policies'
    if ($null -eq $audit) { $notEvaluated['PV-001'] = 'exo-01-audit-config.json was not collected (Exchange collector).' }
    # Where Premium Audit is expected, an unread retention list is not an empty one: Global Reader alone cannot read it.
    elseif ($e5 -and $null -eq $ret) { & $missing @('PV-001') 'pv-05-audit-retention-policies' }
    else {
        $facts.unifiedAuditLogEnabled = Get-PostureFlag $audit 'UnifiedAuditLogIngestionEnabled'
        $facts.auditRetentionPolicies = $(if ($null -ne $ret) { @(& $rows $ret).Count } else { 0 })
        $minMonths = 0
        if (-not [int]::TryParse([string]$t.minAuditRetentionMonths, [ref]$minMonths)) { $notEvaluated['PV-001'] = "The threshold minAuditRetentionMonths is set to '$($t.minAuditRetentionMonths)', which is not a whole number of months. Correct it in the baseline or the profile." }
        elseif ($minMonths -le 0) { $facts.auditRetentionOk = (-not $e5) -or $facts.auditRetentionPolicies -gt 0 }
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
    if ($null -eq $policies) { & $missing @('PV-009') 'pv-01-label-policies' }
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
        $facts.containerLabels = $(if (-not $labelsKnown) { $null } else { @($l | Where-Object { (Get-PostureValue $_ 'SiteAndGroupProtectionEnabled') -eq $true -or (& $settings $_) -match '(?i)\[siteandgroupprotectionenabled, ?true\]' -or [string](Get-PostureValue $_ 'ContentType') -match '(?i)Site|UnifiedGroup' }).Count })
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
        $sites = & $load 'spo-sites-summary'
        $facts.labeledSites = $(if ($null -ne $sites) { Get-PostureNumber $sites 'Labeled' } else { $null })
        if ($null -eq $sites) { $notEvaluated['PV-004'] = 'spo-sites-summary.json was not collected (SharePoint collector); labeled sites unknown.' }
    }

    # Auto-labeling (PV-003)
    $auto = & $load 'pv-01-autolabel-policies'
    if ($null -eq $auto) { & $missing @('PV-003') 'pv-01-autolabel-policies' }
    else { $facts.autoLabelPoliciesEnforced = $(if (Test-PostureRowValue @(& $rows $auto) 'Enabled', 'Mode') { @(& $rows $auto | Where-Object { (Get-PostureValue $_ 'Enabled') -ne $false -and [string](Get-PostureValue $_ 'Mode') -match '(?i)^Enable' }).Count } else { $null }) }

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
        $required = @('Exchange', 'SharePoint', 'OneDriveForBusiness', 'Teams') + @($(if ($e5) { 'EndpointDevices' }))
        # A policy that does not say whether it is on and enforced, or where it applies, has no answer.
        $dlpKnown = (Test-PostureRowValue @(& $rows $dlp) 'Enabled', 'Mode') -and (Test-PostureRowPresent $enforced 'Workload', 'ExchangeLocation', 'SharePointLocation', 'OneDriveLocation', 'TeamsLocation', 'EndpointDlpLocation')
        $facts.dlpPoliciesEnforced = $(if ($dlpKnown) { $enforced.Count } else { $null })
        $facts.dlpWorkloadsCovered = @($covered | Sort-Object)
        $gaps = @($required | Where-Object { -not $covered.Contains($_) })
        $facts.dlpWorkloadsMissing = $(if ($dlpKnown) { $gaps.Count } else { $null })
        $affected.dlpWorkloadsMissing = @($gaps | ForEach-Object { [ordered]@{ name = $_; detail = 'no enforced DLP policy covers this workload' } })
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
        $before = 'pv-02-dlp-rules.json was collected before TenantKeep read what a rule does. Collect Purview again (Resume-PostureRun -Collector Purview).'
        $blocking = @()
        if ($liveRules.Count -gt 0 -and @($liveRules | Where-Object { & $saved $_ 'BlockAccess' }).Count -eq 0) { $notEvaluated['PV-010'] = $before; $notEvaluated['PV-011'] = $before }
        # A policy that does not say its name, whether it is on or enforced, or a rule its policy or whether it is off,
        # leaves which rules belong to which enforced policy unknown.
        elseif (-not (Test-PostureRowValue @(& $rows $dlp) 'Name', 'Enabled', 'Mode') -or -not (Test-PostureRowValue @(& $rows $dlpRules) 'ParentPolicyName', 'Disabled')) { foreach ($id in 'PV-010', 'PV-011') { $notEvaluated[$id] = 'A DLP policy or rule does not say its name, its policy, or whether it is on. Collect Purview again (Resume-PostureRun -Collector Purview).' } }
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
        $notEvaluated['PV-014'] = 'A DLP policy or rule does not say its name, its policy, whether it is on, or whether it blocks. Collect Purview again (Resume-PostureRun -Collector Purview).'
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
            if (@(& $rows $dlpRules | Where-Object { Test-PostureValuePresent $_ 'SensitiveInformationTypes' }).Count -eq 0) { $notEvaluated['PV-014'] = 'pv-02-dlp-rules.json was collected before TenantKeep read which sensitive information types a rule looks for. Collect Purview again (Resume-PostureRun -Collector Purview).' }
            else { $notEvaluated['PV-014'] = "$($unblocked.Count) of the 3 sensitive information types are not blocked by a rule that says what it looks for, but $($unsaid.Count) blocking rule(s) of an enforced DLP policy do not say which types they look for ($(@($unsaid | ForEach-Object { [string](Get-PostureValue $_ 'Name') }) -join ', ')). Collect Purview again (Resume-PostureRun -Collector Purview)." }
        }
    }

    # Alert policies (PV-012, PV-013): six of the built-in policies CISA's baseline names, which tell an administrator
    # that the tenant is sending spam, that a connector or a forwarding rule looks hijacked, or that mail is held up.
    # A policy counts when it is in the list and not turned off. A tenant always has built-in policies, so an empty
    # list is a list that could not be read, not a tenant with none.
    $alerts = & $load 'pv-07-alert-policies'
    if ($null -eq $alerts) { & $missing @('PV-012', 'PV-013') 'pv-07-alert-policies' }
    elseif (@(& $rows $alerts).Count -eq 0) {
        foreach ($id in 'PV-012', 'PV-013') { $notEvaluated[$id] = 'The alert policy list came back empty. A tenant always has built-in alert policies, so the account that collected could not read them (Purview collector; check errors.txt).' }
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
        elseif (@($on | Where-Object { & $saved $_ 'NotifyUser' }).Count -eq 0) { $notEvaluated['PV-013'] = 'pv-07-alert-policies.json was collected before TenantKeep read who an alert is sent to. Collect Purview again (Resume-PostureRun -Collector Purview).' }
        else {
            $quiet = @($on | Where-Object { @(& $list (Get-PostureValue $_ 'NotifyUser')).Count -eq 0 -or (Get-PostureValue $_ 'NotificationEnabled') -eq $false })
            $facts.alertPoliciesWithoutRecipient = $(if ((Test-PostureRowPresent $on 'NotifyUser') -and (Test-PostureRowValue $on 'NotificationEnabled')) { $quiet.Count } else { $null })
            $affected.alertPoliciesWithoutRecipient = @($quiet | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'Name'); detail = $(if ((Get-PostureValue $_ 'NotificationEnabled') -eq $false) { 'email notification is off' } else { 'no recipient' }) } })
        }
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
    else { $facts.insiderRiskPoliciesEnabled = $(if (Test-PostureRowValue @(& $rows $irm) 'Enabled') { @(& $rows $irm | Where-Object { (Get-PostureValue $_ 'Enabled') -ne $false }).Count } else { $null }) }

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
