# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-PostureEmailFact {
    <#
    .SYNOPSIS
        Fact provider for the email domain (spec 4.10) from the A.2 Exchange Online files: preset policies, anti-phish,
        Safe Links and Attachments, ZAP, quarantine, forwarding, connection filter, SCL bypass rules, Enhanced
        Filtering, DKIM, SPF, DMARC, MTA-STS and TLS-RPT, legacy protocols, shared mailbox sign-in, auditing, attack
        simulation, ARC, internal sender malware notices, modern authentication, delicensing resiliency, mail
        from the onmicrosoft.com domain, exceptions to the built-in protection rule, the Tenant Allow/Block List's
        allow entries, Outlook add-ins people install themselves, impersonation protection for partner domains,
        Teams protection, apps limited to some mailboxes by RBAC for Applications that hold the same access to all, and
        apps with a mail permission in Entra that no application access policy restricts.
    .DESCRIPTION
        Thresholds read: minDmarcPolicy (quarantine or reject), spfRequireHardFail, maxDaysSinceSimulation,
        fileFilterTypes.
        Profile read: licenses (E5 makes Safe Documents expected, only when 01-subscribed-skus was not read whole: a
        list read whole decides alone, by the SAFEDOCS service plan; otherwise a profile without E5 leaves it not
        known) and partnerDomains (EM-048).
        Also read: 01-subscribed-skus, as Maester reads it, for EM-043 (more than 5,000 Exchange licences) and EM-044
        (Defender for Office 365 Plan 2); and for EM-050 and EM-051 the Entra collector's 10-graph-app-permissions,
        10-exchange-sharepoint-app-permissions (EM-050 only) and 10-service-principals (a row at a time, by id).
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
    $t = @{ minDmarcPolicy = 'reject'; spfRequireHardFail = $true; maxDaysSinceSimulation = 90; fileFilterTypes = 'any' }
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
    $facts = [ordered]@{}; $affected = [ordered]@{}; $notEvaluated = @{}; $notes = @{}; $reasons = @{}; $notApplicable = @{}
    # A list of affected objects holds 500 at most; affectedCounts carries how many there are when the list is cut.
    $affectedCounts = @{}
    $missing = { param([string[]] $Ids, [string] $File) foreach ($id in $Ids) { $notEvaluated[$id] = "$File.json was not collected (Invoke-PostureCollection -Collector Exchange; check errors.txt)." } }
    # A fact judged on these rows can be stated when every row has a value for each property in -Value (an empty list
    # is a value: Exchange returns a list with nothing in it, never null) and carries each in -Present, which is only
    # for a property Exchange leaves empty when the thing is not set; each such use says what empty means there.
    # Otherwise the fact is unknown.
    $carry = { param($Rows, [string[]] $Value = @(), [string[]] $Present = @()) ($Value.Count -eq 0 -or (Test-PostureRowValue @($Rows | Where-Object { $null -ne $_ }) $Value)) -and ($Present.Count -eq 0 -or (Test-PostureRowPresent @($Rows | Where-Object { $null -ne $_ }) $Present)) }
    $either = { param([bool] $Known, $Answer) if ($Known) { $Answer } else { $null } }
    # One policy that does it is enough; none seen, and a policy that does not say, is no answer.
    $anyOf = { param($Rows, [string[]] $Need, [scriptblock] $Test) if (@($Rows | Where-Object $Test).Count -gt 0) { $true } elseif (& $carry $Rows $Need) { $false } else { $null } }

    if (@(Get-ChildItem -LiteralPath $Evidence -Filter 'exo-*.json' -ErrorAction SilentlyContinue).Count -eq 0) {
        return @{ available = $false; reason = 'No Exchange Online evidence in the folder (Invoke-PostureCollection -Collector Exchange needs a Connect-ExchangeOnline session).' }
    }

    # Accepted domains: the custom authoritative ones are what DKIM and the DNS checks cover.
    $accepted = & $load 'exo-02-accepted-domains'
    $acceptedNames = @(& $rows $accepted | ForEach-Object { ([string](Get-PostureValue $_ 'DomainName')).ToLowerInvariant() })
    $custom = @(& $rows $accepted | Where-Object { [string](Get-PostureValue $_ 'DomainType') -eq 'Authoritative' -and [string](Get-PostureValue $_ 'DomainName') -notmatch '(?i)\.onmicrosoft\.com$' } | ForEach-Object { ([string](Get-PostureValue $_ 'DomainName')).ToLowerInvariant() })
    $facts.customDomains = $custom.Count

    # Preset security policies (EM-001, EM-002)
    foreach ($pair in @(@('exo-04-preset-rules-eop', 'Eop', 'EM-001'), @('exo-04-preset-rules-mdo', 'Mdo', 'EM-002'))) {
        $file, $kind, $id = $pair
        $r = & $load $file
        if ($null -eq $r) { & $missing @($id) $file; continue }
        $enabled = @(& $rows $r | Where-Object { [string](Get-PostureValue $_ 'State') -eq 'Enabled' -and [string](Get-PostureValue $_ 'Name') -match '(?i)standard|strict' })
        $scope = @('SentTo', 'SentToMemberOf', 'RecipientDomainIs', 'ExceptIfSentTo', 'ExceptIfSentToMemberOf', 'ExceptIfRecipientDomainIs')
        $all = @($enabled | Where-Object { $rule = $_; @($scope | Where-Object { @((Get-PostureValue $rule $_) | Where-Object { $_ }).Count -gt 0 }).Count -eq 0 })
        $facts["preset${kind}Enabled"] = & $either (& $carry (& $rows $r) 'State', 'Name') ($enabled.Count -gt 0)
        # Who a rule covers: a rule with none of the three lists names everyone, unless one of the three ExceptIf lists
        # leaves someone out. A rule that does not carry all six cannot say.
        $facts["preset${kind}AllUsers"] = & $either ((& $carry (& $rows $r) 'State', 'Name') -and (& $carry $enabled $scope)) ($all.Count -gt 0)
        $facts["preset${kind}Names"] = @($enabled | ForEach-Object { [string](Get-PostureValue $_ 'Name') })
    }

    # Anti-phish (EM-003 spoof, EM-004 impersonation)
    $ap = & $load 'exo-04-antiphish'
    if ($null -eq $ap) { & $missing @('EM-003', 'EM-004', 'EM-032') 'exo-04-antiphish' }
    else {
        $pol = @(& $rows $ap | Where-Object { (Get-PostureValue $_ 'Enabled') -ne $false })
        $onKnown = & $carry (& $rows $ap) 'Enabled'
        $facts.antiPhishPolicies = & $either $onKnown $pol.Count
        $spoofGaps = @($pol | Where-Object { (Get-PostureValue $_ 'EnableSpoofIntelligence') -ne $true -or (Get-PostureValue $_ 'HonorDmarcPolicy') -ne $true })
        $facts.antiPhishSpoofGaps = & $either ($onKnown -and (& $carry $pol 'EnableSpoofIntelligence', 'HonorDmarcPolicy')) $spoofGaps.Count
        $affected.antiPhishSpoofGaps = @($spoofGaps | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'Name'); detail = "spoof intelligence $((Get-PostureValue $_ 'EnableSpoofIntelligence')), DMARC honoured $((Get-PostureValue $_ 'HonorDmarcPolicy'))" } })
        $impGaps = @($pol | Where-Object { (Get-PostureValue $_ 'EnableTargetedUserProtection') -ne $true -or @((Get-PostureValue $_ 'TargetedUsersToProtect') | Where-Object { $_ }).Count -eq 0 -or (Get-PostureValue $_ 'EnableOrganizationDomainsProtection') -ne $true -or (Get-PostureValue $_ 'EnableMailboxIntelligence') -ne $true })
        $facts.antiPhishImpersonationGaps = & $either ($onKnown -and (& $carry $pol 'EnableTargetedUserProtection', 'EnableOrganizationDomainsProtection', 'EnableMailboxIntelligence', 'TargetedUsersToProtect')) $impGaps.Count
        $affected.antiPhishImpersonationGaps = @($impGaps | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'Name'); detail = "targeted users $(@((Get-PostureValue $_ 'TargetedUsersToProtect') | Where-Object { $_ }).Count), org domains $((Get-PostureValue $_ 'EnableOrganizationDomainsProtection')), mailbox intelligence $((Get-PostureValue $_ 'EnableMailboxIntelligence'))" } })
    }

    # Safe Links, Safe Attachments, global MDO settings (EM-005)
    $sl = & $load 'exo-05-mdo-safelinks'; $sa = & $load 'exo-05-mdo-safeattachments'; $g = & $load 'exo-05-mdo-global'
    if ($null -eq $sl -or $null -eq $sa -or $null -eq $g) { & $missing @('EM-005', 'EM-027') 'exo-05-mdo-*' }
    else {
        $facts.safeLinksComplete = & $anyOf @(& $rows $sl) @('EnableSafeLinksForEmail', 'EnableSafeLinksForTeams', 'EnableSafeLinksForOffice') { (Get-PostureValue $_ 'EnableSafeLinksForEmail') -eq $true -and (Get-PostureValue $_ 'EnableSafeLinksForTeams') -eq $true -and (Get-PostureValue $_ 'EnableSafeLinksForOffice') -eq $true }
        $facts.safeAttachmentsEnabled = & $anyOf @(& $rows $sa) @('Enable', 'Action') { (Get-PostureValue $_ 'Enable') -eq $true -and [string](Get-PostureValue $_ 'Action') -in @('Block', 'DynamicDelivery') }
        $g1 = @(& $rows $g | Select-Object -First 1)
        $facts.safeAttachmentsSpoEnabled = $(if ($g1.Count -eq 0) { $false } else { Get-PostureFlag $g1[0] 'EnableATPForSPOTeamsODB' })
        # EM-027: the parts a mail gateway does not reach, files and links in SharePoint, OneDrive, Teams and Office.
        $facts.safeLinksTeamsOffice = & $anyOf @(& $rows $sl) @('EnableSafeLinksForTeams', 'EnableSafeLinksForOffice') { (Get-PostureValue $_ 'EnableSafeLinksForTeams') -eq $true -and (Get-PostureValue $_ 'EnableSafeLinksForOffice') -eq $true }
        $facts.safeDocumentsEnabled = $(if ($g1.Count -eq 0) { $false } else { Get-PostureFlag $g1[0] 'EnableSafeDocs' })
        # Safe Documents, from Microsoft's page (https://learn.microsoft.com/defender-office-365/safe-documents-in-e5-plus-security-about,
        # updated 2026-12-05): "Safe Documents is controlled by the Office 365 SafeDocs (or SAFEDOCS or
        # bf6f5520-59e3-4f82-974b-7dbbc4fd27c7) service plan. This service plan is available in the following products:"
        # Microsoft 365 A5, Microsoft 365 E5, Microsoft 365 GCC G5, Microsoft 365 GCC High G5 and Microsoft Defender
        # Suite; "Safe Documents isn't included in Microsoft Defender for Office 365 Plan 1 or Plan 2", and "Users
        # don't need Defender for Endpoint installed". So Defender for Endpoint P2 alone does not bring it.
        # Which source decides, as ID-060 reads P1: a subscription list read whole (Get-PostureSubscriptionLicence: every
        # row says its state and its plans) is what the tenant holds on the day, and decides alone, whatever the
        # profile says: a profile's E5 may be Office 365 E5, which has no SAFEDOCS. There the SAFEDOCS plan, by name or
        # id, on a subscription not suspended, makes it expected; a plan named SAFEDOCS with a suffix (a government
        # cloud's) is one the subscriptions cannot show, so no answer; neither, not expected. A list not read whole
        # (not there, empty, or a row that does not list its plans) can only confirm: the plan on a row that says it
        # is active, or a licence name in the profile whose products all carry the plan (licensing/suite-tokens.json:
        # M365E5, M365A5, M365G5, DefenderSuite), makes it expected, and so does a profile's bare E5, written before
        # those names, as it did before them. Anything else is not known, never "not expected": a profile that lists
        # O365E5 alone does not say the tenant holds nothing else that carries the plan. A row that does not say its
        # state could be suspended, so its plan confirms nothing. The plan is read here rather than through
        # licensing/features.json: a feature there enters the licence advisor, and bundles.json, which says which
        # licences carry it, is built from Microsoft's CSV.
        $safeDocsWhole = Get-PostureSubscriptionLicence -Evidence $Evidence
        $safeDocsPlans = @(foreach ($r in @(& $rows (& $load '01-subscribed-skus'))) { $state = [string](Get-PostureValue $r 'capabilityStatus'); if ($state -and $state -notin 'Suspended', 'Deleted', 'LockedOut') { @(Get-PostureValue $r 'servicePlans') | Where-Object { $_ } } })
        $safeDocsPlan = @($safeDocsPlans | Where-Object { [string](Get-PostureValue $_ 'servicePlanName') -eq 'SAFEDOCS' -or [string](Get-PostureValue $_ 'servicePlanId') -eq 'bf6f5520-59e3-4f82-974b-7dbbc4fd27c7' }).Count -gt 0
        $safeDocsSuffixed = @($safeDocsPlans | Where-Object { ([string](Get-PostureValue $_ 'servicePlanName')).StartsWith('SAFEDOCS_', [System.StringComparison]::OrdinalIgnoreCase) }).Count -gt 0
        $safeDocsProfile = $(if (-not $safeDocsWhole) { Get-PostureHeldLicence -Evidence $Evidence -OrgProfile $OrgProfile })
        $safeDocsSuites = Get-PostureSuiteToken
        $safeDocsTokens = @(@('E5') + @($safeDocsSuites.get_Keys() | Where-Object { @($safeDocsSuites[$_].servicePlans) -contains 'SAFEDOCS' }))
        $facts.safeDocumentsExpected = $(if ($safeDocsPlan) { $true }
            elseif ($safeDocsWhole) { if ($safeDocsSuffixed) { $null } else { $false } }
            elseif ($safeDocsProfile -and @(@(Get-PostureValue $safeDocsProfile 'held') | Where-Object { $_ -in $safeDocsTokens }).Count -gt 0) { $true }
            else { $null })
        # EM-005 stands for several Maester tests, so its list names each setting that is off. A setting not known
        # (null) is not listed: the check has no answer on it. Safe Links is three of those tests (ORCA.236, 237 and
        # 238), so its line says which of the three no policy turns on.
        $slRows = @(& $rows $sl)
        $slParts = [ordered]@{ EnableSafeLinksForEmail = 'email'; EnableSafeLinksForTeams = 'Teams'; EnableSafeLinksForOffice = 'Office apps' }
        $slOff = @(@($slParts.get_Keys()) | Where-Object { $part = $_; @($slRows | Where-Object { (Get-PostureValue $_ $part) -eq $true }).Count -eq 0 } | ForEach-Object { $slParts[$_] })
        $slDetail = $(if ($slOff.Count -eq 0) { 'each is on in one policy or another, and no enabled policy turns on all three' }
            elseif ($slOff.Count -eq 1) { "no enabled policy turns on Safe Links for $($slOff[0])" }
            else { "no enabled policy turns on Safe Links for $(@($slOff | Select-Object -First ($slOff.Count - 1)) -join ', ') or $($slOff[-1])" })
        $affected.mdoProtectionGaps = @(
            @(@('Safe Links for email, Teams and Office apps', $facts.safeLinksComplete, $slDetail),
                @('Safe Attachments for mail', $facts.safeAttachmentsEnabled, 'no policy is on with the action Block or Dynamic Delivery'),
                @('Safe Attachments for SharePoint, OneDrive and Teams', $facts.safeAttachmentsSpoEnabled, 'off in the global settings'),
                @('Safe Documents', $(if ($facts.safeDocumentsExpected) { $facts.safeDocumentsEnabled } else { $true }), 'off in the global settings, and the licence includes it')) |
                Where-Object { $_[1] -eq $false } | ForEach-Object { [ordered]@{ name = $_[0]; detail = $_[2] } })
    }

    # ZAP (EM-006) and quarantine (EM-007) from the content filter and malware policies
    $cf = & $load 'exo-04-eop-content-filter'; $mw = & $load 'exo-04-eop-malware'
    if ($null -eq $cf) { & $missing @('EM-006', 'EM-007') 'exo-04-eop-content-filter' }
    else {
        $cfRows = @(& $rows $cf)
        $zapGaps = @(@($cfRows | Where-Object { (Get-PostureValue $_ 'ZapEnabled') -ne $true -or (Get-PostureValue $_ 'SpamZapEnabled') -ne $true -or (Get-PostureValue $_ 'PhishZapEnabled') -ne $true } | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'Name'); detail = "content filter: ZAP $((Get-PostureValue $_ 'ZapEnabled')), spam $((Get-PostureValue $_ 'SpamZapEnabled')), phish $((Get-PostureValue $_ 'PhishZapEnabled'))" } }) +
            @($(if ($null -ne $mw) { @(& $rows $mw | Where-Object { (Get-PostureValue $_ 'ZapEnabled') -ne $true } | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'Name'); detail = 'malware filter: ZAP off' } }) })))
        $facts.zapGaps = & $either ((& $carry $cfRows 'ZapEnabled', 'SpamZapEnabled', 'PhishZapEnabled') -and ($null -eq $mw -or (& $carry (& $rows $mw) 'ZapEnabled'))) $zapGaps.Count
        $affected.zapGaps = $zapGaps
        # EM-007: high-confidence phish goes to quarantine (the action) and only an admin can release it (the tag). A
        # message redirected or deleted never reaches the quarantine its tag describes, which is Maester's ORCA.104.
        $phishLoose = { param($p) [string](Get-PostureValue $p 'HighConfidencePhishAction') -ne 'Quarantine' -or [string](Get-PostureValue $p 'HighConfidencePhishQuarantineTag') -ne 'AdminOnlyAccessPolicy' }
        $facts.highConfidencePhishAdminOnly = & $either (& $carry $cfRows 'HighConfidencePhishAction', 'HighConfidencePhishQuarantineTag') (@($cfRows | Where-Object { & $phishLoose $_ }).Count -eq 0 -and $cfRows.Count -gt 0)
        $affected.highConfidencePhishReleasable = @($cfRows | Where-Object { & $phishLoose $_ } | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'Name'); detail = "high-confidence phish action $((Get-PostureValue $_ 'HighConfidencePhishAction')), quarantine tag $((Get-PostureValue $_ 'HighConfidencePhishQuarantineTag'))" } })
        # Who is told of what was held: the quarantine policy each anti-spam policy names for spam, high-confidence spam
        # and bulk mail, where its action is Quarantine (Maester's ORCA.107). A quarantine policy with notifications that
        # nothing uses, which every tenant has (DefaultFullAccessWithNotificationPolicy; quarantine policies page, ms.date
        # 2026-08-31), tells nobody. Mail that goes to Junk needs no notice.
        $q = & $load 'exo-05-quarantine-policies'
        $facts.quarantineNotificationsEnabled = $null
        if ($null -ne $q) {
            $notices = @{}; foreach ($x in @(& $rows $q)) { $notices[[string](Get-PostureValue $x 'Name')] = Get-PostureFlag $x 'ESNEnabled' }
            $silent = [System.Collections.Generic.List[object]]::new(); $noticeUnsaid = 0
            foreach ($p in $cfRows) {
                foreach ($verdict in @(@('SpamAction', 'SpamQuarantineTag', 'spam'), @('HighConfidenceSpamAction', 'HighConfidenceSpamQuarantineTag', 'high-confidence spam'), @('BulkSpamAction', 'BulkQuarantineTag', 'bulk mail'))) {
                    $action = [string](Get-PostureValue $p $verdict[0])
                    if (-not $action) { $noticeUnsaid++; continue }
                    if ($action -ne 'Quarantine') { continue }
                    $tag = [string](Get-PostureValue $p $verdict[1])
                    # A policy that names no quarantine policy, or one that is not in the list, cannot say.
                    if (-not $tag -or -not $notices.ContainsKey($tag) -or $null -eq $notices[$tag]) { $noticeUnsaid++ }
                    elseif (-not $notices[$tag]) { $silent.Add([ordered]@{ name = [string](Get-PostureValue $p 'Name'); detail = "$($verdict[2]) is held with the quarantine policy $tag, which notifies nobody" }) }
                }
            }
            $facts.quarantineNotificationsEnabled = $(if ($silent.Count -gt 0) { $false } elseif ($noticeUnsaid -gt 0 -or $cfRows.Count -eq 0) { $null } else { $true })
            $affected.highConfidencePhishReleasable = @(@($affected.highConfidencePhishReleasable) + @($silent))
        }
    }

    # Automatic external forwarding (EM-008), and what happens at the sending limits (EM-022)
    $os = & $load 'exo-04-outbound-spam'
    if ($null -eq $os) { & $missing @('EM-008') 'exo-04-outbound-spam' }
    else {
        # Off passes; On and Automatic count as forwarding. Microsoft changed Automatic to mean Off for new
        # organisations in 2021, says it can still mean On in one that used it before, and advises On or Off instead
        # (outbound spam forwarding page, read 2026-11-24), so Automatic is not known to block and the policy's row says
        # why. A policy that does not say its mode, or says one other than these three, has no answer.
        # Judged are the policies in use (outbound spam policy page, read 2026-11-30): the default policy has no rule and
        # always applies; a custom one applies when an enabled outbound spam rule names it. A custom policy in use fails
        # on On however narrow its rule is: Secure Score's mdo_blockmailforward asks that all forms of forwarding are
        # blocked, and whether it lets a scoped policy through is not documented (verify), as whether it reads a policy
        # no rule applies (verify).
        $modes = 'Off', 'On', 'Automatic'
        $osRules = & $load 'exo-04-outbound-spam-rules'
        $ruleRows = @(& $rows $osRules)
        $osName = { param($p) ([string](Get-PostureValue $p 'Name')).Trim() }
        $osMode = { param($p) [string](Get-PostureValue $p 'AutoForwardingMode') }
        $rulePolicy = { param($r) ([string](Get-PostureValue $r 'HostedOutboundSpamFilterPolicy')).Trim() }
        $ruleState = { param($r) [string](Get-PostureValue $r 'State') }
        # That a rule names its policy by the policy's Name has not been seen on a tenant (verify). So a rule that may be
        # on and names no policy that was read shows the names may not be what they are taken for: it could apply any
        # custom policy with no rule of its own.
        $osNames = @(& $rows $os | ForEach-Object { & $osName $_ } | Where-Object { $_ })
        $strayRules = @($ruleRows | Where-Object { (& $ruleState $_) -ne 'Disabled' -and (& $rulePolicy $_) -and (& $rulePolicy $_) -notin $osNames })
        # True, false, or null when it is not known. A rule without a state, or with one other than Enabled and Disabled,
        # may be on; one without its policy name may apply any policy; a policy without its name may be in any rule.
        $inUse = {
            param($p)
            $isDefault = Get-PostureValue $p 'IsDefault'
            if ($isDefault -eq $true) { return $true }
            if ($null -eq $osRules) { return $null }
            $name = & $osName $p
            $live = @($ruleRows | Where-Object { (& $ruleState $_) -ne 'Disabled' })
            if ($name -and @($live | Where-Object { (& $ruleState $_) -eq 'Enabled' -and (& $rulePolicy $_) -eq $name }).Count -gt 0) { return $true }
            if ($null -eq $isDefault) { return $null }
            if (@($live | Where-Object { -not $name -or -not (& $rulePolicy $_) -or (& $rulePolicy $_) -eq $name }).Count -gt 0) { return $null }
            if ($strayRules.Count -gt 0 -and @($ruleRows | Where-Object { (& $rulePolicy $_) -eq $name }).Count -eq 0) { return $null }
            return $false
        }
        # Every policy that is not Off, with whether it is in use. An empty mode is no value, not one outside the three.
        $notOff = @(& $rows $os | Where-Object { (& $osMode $_) -ne 'Off' } | ForEach-Object { @{ row = $_; name = (& $osName $_); mode = (& $osMode $_); used = (& $inUse $_) } })
        $open = @($notOff | Where-Object { $_.used -eq $true -and $_.mode -in 'On', 'Automatic' })
        $unused = @($notOff | Where-Object { $_.used -eq $false })
        $odd = @($notOff | Where-Object { $_.used -ne $false -and $_.mode -ne '' -and $_.mode -notin $modes })
        $noMode = @($notOff | Where-Object { $_.used -ne $false -and $_.mode -eq '' })
        $unsure = @($notOff | Where-Object { $null -eq $_.used -and $_.mode -in 'On', 'Automatic' })
        $show = { param($List) @($List | ForEach-Object { if ($_.name) { $_.name } else { '(no name)' } }) -join ', ' }
        # One policy in use that forwards is a finding whatever the others say.
        $facts.outboundPoliciesAllowingAutoForward = & $either ($open.Count -gt 0 -or ($odd.Count + $noMode.Count + $unsure.Count) -eq 0) $open.Count
        $oddSay = $(if ($odd.Count -gt 0) { "Outbound spam policy $(@($odd | ForEach-Object { "$($_.name) says AutoForwardingMode $($_.mode)" }) -join '; '), which is not Off, On or Automatic, so whether it forwards is not known. Check the policy in the Defender portal." })
        # Why it is not known whether a policy is in use, and which policies were left out because nobody is under them.
        $unsureWhy = "$(if ($null -eq $osRules) { "this run has no exo-04-outbound-spam-rules.json (collected before 0.4.1, or the Get-HostedOutboundSpamFilterRule step failed: see Run Health). Collect Exchange again ($(Get-PostureResumeCommand -Collector Exchange))" } elseif ($strayRules.Count -gt 0) { "outbound spam rule $(& $show @($strayRules | ForEach-Object { @{ name = [string](Get-PostureValue $_ 'Name') } })) names a policy that is not among those read, so which policy it applies is not known. Compare the rules with the policies in the Defender portal" } else { 'a policy or a rule does not say its name, its state or whether it is the default' })."
        $unusedText = { param($List) if (@($List).Count -gt 0) { $them = $(if (@($List).Count -eq 1) { 'it' } else { 'them' }); "Not counted, because no enabled rule applies $($them): outbound spam policy $(& $show $List). Secure Score may still count $them." } }
        $unsureSay = $(if ($unsure.Count -gt 0) { "Whether anyone is under outbound spam policy $(& $show $unsure), set to On or Automatic, is not known: $unsureWhy" })
        $noModeSay = $(if ($noMode.Count -gt 0 -and $open.Count -gt 0) { "Outbound spam policy $(& $show $noMode) does not say its AutoForwardingMode." })
        $unusedSay = & $unusedText $unused
        if ($open.Count -eq 0 -and ($odd.Count + $unsure.Count) -gt 0) { $notEvaluated['EM-008'] = @(@($oddSay, $unsureSay) | Where-Object { $_ }) -join ' ' }
        $why = 'Microsoft says Automatic can still allow forwarding in an organisation that used it before 2021. Set it to Off (or On, if forwarding is meant to be allowed).'
        # Whose mail a custom policy covers: its enabled rules, by the number of senders, groups and domains each names.
        $scopeOf = {
            param($p)
            @($ruleRows | Where-Object { $p.name -and (& $ruleState $_) -eq 'Enabled' -and (& $rulePolicy $_) -eq $p.name } | ForEach-Object {
                    $r = $_
                    $parts = foreach ($k in @(@('From', 'sender'), @('FromMemberOf', 'group'), @('SenderDomainIs', 'domain'))) { $n = @((Get-PostureValue $r $k[0]) | Where-Object { $_ }).Count; if ($n -gt 0) { "$n $($k[1])$(if ($n -ne 1) { 's' })" } }
                    if ($parts) { ", for $(@($parts) -join ', ') (rule $([string](Get-PostureValue $r 'Name')))" }
                }) -join ''
        }
        $affected.outboundPoliciesAllowingAutoForward = @($open | ForEach-Object { [ordered]@{ name = $_.name; detail = "AutoForwardingMode $($_.mode)$(& $scopeOf $_)$(if ($_.mode -eq 'Automatic') { ". $why" })" } })
        # The result says it too (reasons, not notes: every policy was read), so the result alone says why Automatic fails.
        $automatic = @($open | Where-Object { $_.mode -eq 'Automatic' })
        $autoSay = $(if ($automatic.Count -gt 0) { "$($automatic.Count) outbound spam $(if ($automatic.Count -eq 1) { 'policy says' } else { 'policies say' }) Automatic. $why" })
        $say = @(@($autoSay, $oddSay, $unsureSay, $noModeSay, $unusedSay) | Where-Object { $_ }) -join ' '
        if ($say) { $reasons['EM-008'] = $say }
        # EM-022: a mailbox over its sending limits is stopped, not only reported.
        # Judged on the policies in use, as EM-008 is. The mapping to ORCA.103 holds: Maester 3.0.0 (orcaClass.psm1:176)
        # makes a policy that is disabled or not applied Informational, which Test-ORCA103 passes. Secure Score may count
        # one (verify).
        $notStopped = @(& $rows $os | ForEach-Object { @{ row = $_; name = (& $osName $_); action = [string](Get-PostureValue $_ 'ActionWhenThresholdReached'); used = (& $inUse $_) } } | Where-Object { $_.action -notin 'BlockUser', 'BlockUserForToday' })
        $alertOnly = @($notStopped | Where-Object { $_.used -eq $true -and $_.action -ne '' })
        $alertUnused = @($notStopped | Where-Object { $_.used -eq $false })
        $alertUnsure = @($notStopped | Where-Object { $null -eq $_.used -and $_.action -ne '' })
        $noAction = @($notStopped | Where-Object { $_.used -ne $false -and $_.action -eq '' })
        $facts.outboundPoliciesAlertOnly = & $either ($alertOnly.Count -gt 0 -or ($alertUnsure.Count + $noAction.Count) -eq 0) $alertOnly.Count
        $affected.outboundPoliciesAlertOnly = @($alertOnly | ForEach-Object { [ordered]@{ name = $_.name; detail = "when limits are reached: $($_.action)$(& $scopeOf $_)" } })
        $alertUnsureSay = $(if ($alertUnsure.Count -gt 0) { "Whether anyone is under outbound spam policy $(& $show $alertUnsure), which only alerts when a mailbox reaches its limits, is not known: $unsureWhy" })
        $noActionSay = $(if ($noAction.Count -gt 0 -and $alertOnly.Count -gt 0) { "Outbound spam policy $(& $show $noAction) does not say what happens when a mailbox reaches its limits." })
        if ($alertOnly.Count -eq 0 -and $alertUnsure.Count -gt 0) { $notEvaluated['EM-022'] = $alertUnsureSay }
        $say = @(@($alertUnsureSay, $noActionSay, (& $unusedText $alertUnused)) | Where-Object { $_ }) -join ' '
        if ($say) { $reasons['EM-022'] = $say }
    }
    if ($null -eq $os) { & $missing @('EM-022') 'exo-04-outbound-spam' }
    # EM-023: the common attachment filter blocks the file types malware arrives in. thresholds.fileFilterTypes 'any'
    # (the default) asks only that the filter is on; 'cisa' (CISA's baseline, MS.SECURITYSUITE.1.1) that its list
    # holds .exe, .cmd and .vbe as well. Zero-hour auto purge must be on in the policy too, as Microsoft's Zero Trust
    # Assessment (41029) asks of each policy; EM-006 judges auto purge over every kind of policy. Every policy counts,
    # one no enabled rule applies included, because the anti-malware rules are not collected.
    if ($null -eq $mw) { & $missing @('EM-023') 'exo-04-eop-malware' }
    else {
        $mwRows = @(& $rows $mw)
        $needTypes = @($(if ([string]$t.fileFilterTypes -eq 'cisa') { 'exe', 'cmd', 'vbe' }))
        $typesLeftOut = { param($p) $listed = @(@(Get-PostureValue $p 'FileTypes') | Where-Object { $_ } | ForEach-Object { ([string]$_).TrimStart('.').ToLowerInvariant() }); @($needTypes | Where-Object { $_ -notin $listed }) }
        # A setting a policy does not say is not a gap. One gap seen is a finding; with none seen, every policy must say
        # both, and one with the filter on must carry its list when types are asked for.
        $off = { param($p, [string] $Name) $x = Get-PostureValue $p $Name; $null -ne $x -and $x -ne $true }
        $typesSay = { param($p) $needTypes.Count -gt 0 -and (Get-PostureValue $p 'EnableFileFilter') -eq $true -and $null -ne (Get-PostureValue $p 'FileTypes') }
        $mwGaps = @(foreach ($p in $mwRows) {
                $left = @(if (& $typesSay $p) { & $typesLeftOut $p })
                $what = @($(if (& $off $p 'EnableFileFilter') { 'common attachment filter off' } elseif ($left.Count -gt 0) { "common attachment filter on, without $($left -join ', ')" }), $(if (& $off $p 'ZapEnabled') { 'zero-hour auto purge off' }) | Where-Object { $_ })
                if ($what.Count -gt 0) { [ordered]@{ name = [string](Get-PostureValue $p 'Name'); detail = ($what -join ', ') } }
            })
        $mwKnown = (& $carry $mwRows 'EnableFileFilter', 'ZapEnabled') -and ($needTypes.Count -eq 0 -or (& $carry @($mwRows | Where-Object { (Get-PostureValue $_ 'EnableFileFilter') -eq $true }) 'FileTypes'))
        $facts.malwarePolicyGaps = & $either ($mwGaps.Count -gt 0 -or $mwKnown) $mwGaps.Count
        $affected.malwarePolicyGaps = $mwGaps
    }
    # EM-041 (Maester ORCA.110): no anti-malware policy tells an internal sender that their message held malware.
    # Microsoft documents -EnableInternalSenderNotifications on Set-MalwareFilterPolicy for on-premises Exchange only,
    # and the Defender portal offers only the admin notices, so whether an Exchange Online policy can carry it on, and
    # how it is turned off there, is not known (verify on a tenant that has one). Every
    # policy is judged, presets and policies whose rule is off included, because the rules are not collected: stricter
    # than ORCA, which judges only the policies that apply. A policy that does not carry the setting cannot say.
    # Exchange Online sends no EnableInternalSenderNotifications at all (Get-MalwareFilterPolicy on a live tenant,
    # 2026-12-10, with the admin notices and the rest of the policy there), as Microsoft's page for the parameter says
    # ("available only in on-premises Exchange", read 2026-12-10). So with no policy carrying it the notice is not one
    # the tenant can set, and the check does not apply: -AbsentIsAnswer, which tests/PropertyContract.Tests.ps1 names.
    # Some policies with it and some without is a shape not seen, and stays no answer.
    if ($null -eq $mw) { & $missing @('EM-041') 'exo-04-eop-malware' }
    else {
        $mwAll = @(& $rows $mw)
        $notifying = @($mwAll | Where-Object { (Get-PostureValue $_ 'EnableInternalSenderNotifications') -eq $true -or [string](Get-PostureValue $_ 'EnableInternalSenderNotifications') -eq 'True' })
        $facts.malwarePoliciesNotifyingInternalSenders = & $either (& $carry $mwAll 'EnableInternalSenderNotifications') $notifying.Count
        $affected.malwarePoliciesNotifyingInternalSenders = @($notifying | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'Name'); detail = 'tells internal senders when their message held malware' } })
        if ($mwAll.Count -gt 0 -and @($mwAll | Where-Object { Test-PostureValuePresent $_ 'EnableInternalSenderNotifications' -AbsentIsAnswer }).Count -eq 0) {
            $facts.malwarePoliciesNotifyingInternalSenders = $null
            $notApplicable['EM-041'] = 'No anti-malware policy carries the notice to internal senders: Exchange Online does not return that setting, and Microsoft documents its parameter, EnableInternalSenderNotifications, for on-premises Exchange only, so there is nothing here to turn off.'
        }
    }

    # EM-046 (Zero Trust 41040): an allow entry of the Tenant Allow/Block List that an administrator made (the Tenant
    # subtype; a phishing simulation's and a submission's entries are left out) with no end date and no note. An entry
    # set to go a while after its last use has no end date (verify). An entry that does not say one of the four things
    # could be one: with none found, there is no answer.
    $tabl = & $load 'exo-14-allow-block-list'
    if ($null -eq $tabl) { & $missing @('EM-046') 'exo-14-allow-block-list' }
    else {
        $openAllows = [System.Collections.Generic.List[object]]::new(); $allowUnsure = 0
        foreach ($e in @(& $rows $tabl)) {
            $action = [string](Get-PostureValue $e 'Action'); $kind = [string](Get-PostureValue $e 'ListSubType'); $hasNote = Get-PostureValue $e 'HasNotes'
            if (($action -and $action -ne 'Allow') -or ($kind -and $kind -ne 'Tenant') -or $hasNote -eq $true -or [string](Get-PostureValue $e 'ExpirationDate')) { continue }
            if (-not $action -or -not $kind -or $null -eq $hasNote -or -not (Test-PostureRowPresent @($e) 'ExpirationDate')) { $allowUnsure++; continue }
            $changed = $null
            try { $changed = ConvertTo-PostureUtcDateTime (Get-PostureValue $e 'LastModifiedDateTime') } catch { $changed = $null }
            $openAllows.Add([ordered]@{ name = [string](Get-PostureValue $e 'Value'); detail = "$([string](Get-PostureValue $e 'ListType')) allow entry, no end date and no note$(if ($changed) { ", last changed $($changed.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture))" })" })
        }
        $facts.allowEntriesWithoutEndOrNote = & $either ($openAllows.Count -gt 0 -or $allowUnsure -eq 0) $openAllows.Count
        $affected.allowEntriesWithoutEndOrNote = @($openAllows | Select-Object -First 500)
        $affectedCounts.allowEntriesWithoutEndOrNote = $openAllows.Count
    }

    # EM-045 (Maester ORCA.239): who the built-in protection rule leaves out. The rule gives Safe Links and Safe
    # Attachments to everyone no other policy covers, and each recipient, group or domain it excepts goes without.
    # Like Maester, every entry counts, whatever the rule's state (Microsoft documents that it is always on). Exchange
    # leaves an exception list it has nothing in empty or null (verify which on a live tenant), so a null list is
    # read as holding nobody, as Maester reads it. A rule without one of the lists could only have more exceptions:
    # an exception found is a finding all the same, and only a count of zero needs all three lists. Microsoft
    # documents one built-in protection rule that is always there with Defender for Office 365, so a read that found
    # no rule says nothing about exceptions and has no answer either, where Maester would pass it (verify).
    $bip = & $load 'exo-04-builtin-protection-rule'
    if ($null -eq $bip) { & $missing @('EM-045') 'exo-04-builtin-protection-rule' }
    elseif (@(& $rows $bip).Count -eq 0) { $notEvaluated['EM-045'] = "The read returned no built-in protection rule, which a tenant with Defender for Office 365 always has. If the tenant has Defender for Office 365, collect Exchange again ($(Get-PostureResumeCommand -Collector Exchange))." }
    else {
        $bipRows = @(& $rows $bip)
        $bipLists = [ordered]@{ ExceptIfSentTo = 'recipient left out'; ExceptIfSentToMemberOf = 'group left out'; ExceptIfRecipientDomainIs = 'domain left out' }
        $bipOut = @(foreach ($rule in $bipRows) { foreach ($list in @($bipLists.get_Keys())) { foreach ($entry in @(Get-PostureValue $rule $list | Where-Object { $_ })) { [ordered]@{ name = [string]$entry; detail = $bipLists[$list] } } } })
        $facts.builtInProtectionExclusions = $(if ($bipOut.Count -gt 0) { $bipOut.Count } else { & $either (& $carry $bipRows -Present @($bipLists.get_Keys())) 0 })
        $affected.builtInProtectionExclusions = $bipOut
    }

    # EM-040: automatic forwarding to outside domains, as the remote domains allow it (CISA's MS.EXO.1.1). The default
    # remote domain (*) speaks for every domain without one of its own; each named one for itself. A tenant always
    # has the default, so a list with none is not a list that was read; a domain that does not say has no answer.
    $remote = & $load 'exo-06-remote-domains'
    if ($null -eq $remote) { & $missing @('EM-040') 'exo-06-remote-domains' }
    elseif (@(& $rows $remote).Count -eq 0) { $notEvaluated['EM-040'] = "exo-06-remote-domains.json lists no remote domain. Every tenant has the default one (*), so the list was not read whole. Collect Exchange again ($(Get-PostureResumeCommand -Collector Exchange))." }
    else {
        $remoteRows = @(& $rows $remote)
        $forwarding = @($remoteRows | Where-Object { (Get-PostureValue $_ 'AutoForwardEnabled') -eq $true })
        $facts.remoteDomainsAllowingAutoForward = & $either (& $carry $remoteRows 'AutoForwardEnabled', 'DomainName') $forwarding.Count
        $affected.remoteDomainsAllowingAutoForward = @($forwarding | ForEach-Object { $d = [string](Get-PostureValue $_ 'DomainName'); [ordered]@{ name = $(if ($d -eq '*') { 'Default (*)' } else { $d }); detail = $(if ($d -eq '*') { 'automatic forwarding allowed to every outside domain without a remote domain of its own' } else { 'automatic forwarding allowed to this domain' }) } })
    }

    # Connection filter allow list (EM-009)
    $conn = & $load 'exo-04-eop-connection-filter'
    if ($null -eq $conn) { & $missing @('EM-009') 'exo-04-eop-connection-filter' }
    else {
        $entries = @(& $rows $conn | ForEach-Object { $p = $_; @((Get-PostureValue $p 'IPAllowList') | Where-Object { $_ }) | ForEach-Object { [ordered]@{ name = [string]$_; detail = "allow listed in $((Get-PostureValue $p 'Name'))" } } })
        $facts.connectionFilterAllowListEntries = & $either (& $carry (& $rows $conn) 'IPAllowList') $entries.Count
        $affected.connectionFilterAllowListEntries = $entries
    }

    # EM-031: the connection filter's safe list lets a list of senders kept by Microsoft skip spam filtering.
    if ($null -eq $conn) { & $missing @('EM-031') 'exo-04-eop-connection-filter' }
    else {
        $safeList = @(& $rows $conn | Where-Object { (& $v $_ 'EnableSafeList') -eq $true })
        $facts.connectionFilterSafeListOn = & $either (& $carry (& $rows $conn) 'EnableSafeList') $safeList.Count
        $affected.connectionFilterSafeListOn = @($safeList | ForEach-Object { [ordered]@{ name = [string](& $v $_ 'Name'); detail = 'safe list on' } })
    }

    # EM-029: a sender domain on an anti-spam policy's allowed list skips spam filtering and the spoof checks.
    if ($null -eq $cf) { & $missing @('EM-029') 'exo-04-eop-content-filter' }
    else {
        $allowedDomains = @(& $rows $cf | ForEach-Object {
                $policy = $_
                @(& $v $policy 'AllowedSenderDomains') | Where-Object { $_ } | ForEach-Object {
                    # A domain is saved as text, or as an object with the domain in it, depending on the module's version.
                    $domain = $(if ($_ -is [string]) { $_ } else { $inner = & $v $_ 'Domain'; if ($inner) { $inner } else { [string]$_ } })
                    [ordered]@{ name = [string]$domain; detail = "allowed in $(& $v $policy 'Name')" }
                }
            })
        $facts.antiSpamAllowedSenderDomains = & $either (& $carry (& $rows $cf) 'AllowedSenderDomains') $allowedDomains.Count
        $affected.antiSpamAllowedSenderDomains = $allowedDomains
    }

    # EM-030: Safe Links that checks a link before the message arrives, records clicks, lets nobody click through a
    # warning and covers mail between colleagues. The built-in protection policy applies only to people no other policy covers, so it is judged only
    # when it is the one policy there is.
    if ($null -eq $sl) { & $missing @('EM-030') 'exo-05-mdo-safelinks' }
    else {
        $slAll = @(& $rows $sl)
        $slOwn = @($slAll | Where-Object { (& $v $_ 'IsBuiltInProtection') -ne $true })
        $slJudged = @($(if ($slOwn.Count -gt 0) { $slOwn } else { $slAll }))
        $slGaps = @($slJudged | Where-Object { (& $v $_ 'ScanUrls') -ne $true -or (& $v $_ 'DeliverMessageAfterScan') -ne $true -or (& $v $_ 'TrackClicks') -ne $true -or (& $v $_ 'AllowClickThrough') -ne $false -or (& $v $_ 'EnableForInternalSenders') -eq $false })
        # A policy that does not say whether it is the built-in one, or how it treats a link, has no answer.
        $slKnown = (& $carry $slAll 'IsBuiltInProtection') -and (& $carry $slJudged 'ScanUrls', 'DeliverMessageAfterScan', 'TrackClicks', 'AllowClickThrough', 'EnableForInternalSenders')
        $facts.safeLinksPoliciesJudged = & $either $slKnown $slJudged.Count
        $facts.safeLinksPoliciesWithGaps = & $either $slKnown $slGaps.Count
        $affected.safeLinksPoliciesWithGaps = @($slGaps | ForEach-Object { [ordered]@{ name = [string](& $v $_ 'Name'); detail = "checks links $(& $v $_ 'ScanUrls'), holds the message until checked $(& $v $_ 'DeliverMessageAfterScan'), records clicks $(& $v $_ 'TrackClicks'), click-through allowed $(& $v $_ 'AllowClickThrough'), mail between colleagues checked $(& $v $_ 'EnableForInternalSenders')" } })
    }

    # EM-032: the safety tips an anti-phishing policy shows in the message: first contact, a look-alike sender or
    # domain, unusual characters in a name.
    if ($null -ne $ap) {
        $tips = 'EnableFirstContactSafetyTips', 'EnableSimilarUsersSafetyTips', 'EnableSimilarDomainsSafetyTips', 'EnableUnusualCharactersSafetyTips'
        $enabledPolicies = @(& $rows $ap | Where-Object { (& $v $_ 'Enabled') -ne $false })
        $tipGaps = @($enabledPolicies | Where-Object { $policy = $_; @($tips | Where-Object { (& $v $policy $_) -ne $true }).Count -gt 0 })
        $facts.antiPhishSafetyTipGaps = & $either ((& $carry (& $rows $ap) 'Enabled') -and (& $carry $enabledPolicies $tips)) $tipGaps.Count
        $affected.antiPhishSafetyTipGaps = @($tipGaps | ForEach-Object { $policy = $_; [ordered]@{ name = [string](& $v $policy 'Name'); detail = 'off: ' + ((@($tips | Where-Object { (& $v $policy $_) -ne $true }) | ForEach-Object { ($_ -replace '^Enable|SafetyTips$', '') -creplace '([a-z])([A-Z])', '$1 $2' }) -join ', ').ToLowerInvariant() } })
    }

    # EM-033: an enabled sharing policy that gives every outside domain contacts or calendar detail. Free and busy
    # time alone is not counted.
    $sharing = & $load 'exo-06-sharing-policies'
    if ($null -eq $sharing) { & $missing @('EM-033') 'exo-06-sharing-policies' }
    else {
        $openSharing = @(& $rows $sharing | Where-Object { (& $v $_ 'Enabled') -ne $false } | ForEach-Object {
                $policy = $_
                @(& $v $policy 'Domains') | Where-Object { $_ } | ForEach-Object {
                    # "domain:what is shared", as text or as an object with the two parts.
                    $text = $(if ($_ -is [string]) { $_ } else { "$(& $v $_ 'Domain'):$(@(& $v $_ 'Actions') -join ', ')" })
                    $domain, $shared = $text -split ':', 2
                    if ($domain.Trim() -eq '*' -and $shared -match '(?i)ContactsSharing|CalendarSharingFreeBusyDetail|CalendarSharingFreeBusyReviewer') {
                        [ordered]@{ name = [string](& $v $policy 'Name'); detail = "every outside domain gets $((@($shared -split ',') | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '(?i)Contacts|Detail|Reviewer' }) -join ', ')" }
                    }
                }
            })
        $facts.sharingPoliciesOpenToAllDomains = & $either (& $carry (& $rows $sharing) 'Enabled', 'Domains') $openSharing.Count
        $affected.sharingPoliciesOpenToAllDomains = $openSharing
    }

    # SCL -1 transport rules (EM-010)
    $tr = & $load 'exo-03-transport-rules'
    if ($null -eq $tr) { & $missing @('EM-010') 'exo-03-transport-rules' }
    else {
        $bypass = @(& $rows $tr | Where-Object { [string](Get-PostureValue $_ 'State') -eq 'Enabled' -and [string](Get-PostureValue $_ 'SetSCL') -eq '-1' })
        # Scoped: to the sender's addresses, or to Exchange's own verdict in the Authentication-Results header, which is
        # what Microsoft's safe sender page asks (ms.date 2026-07-24, read 2026-11-30). Any other header is the sender's
        # to write. The four forms are a condition or an exception, by words or by pattern, as Maester's ORCA.118.4
        # reads them. The conditions are empty on a rule that does not test them; one collected before 0.4.1 carries
        # only the first.
        $headerForms = @(@('HeaderContainsMessageHeader', 'HeaderContainsWords'), @('HeaderMatchesMessageHeader', 'HeaderMatchesPatterns'), @('ExceptIfHeaderContainsMessageHeader', 'ExceptIfHeaderContainsWords'), @('ExceptIfHeaderMatchesMessageHeader', 'ExceptIfHeaderMatchesPatterns'))
        $scopeOf = {
            param($Rule)
            if (@((Get-PostureValue $Rule 'SenderIpRanges') | Where-Object { $_ }).Count -gt 0) { return 'scoped' }
            $unsaid = -not (Test-PostureRowValue @($Rule) 'SenderIpRanges')
            foreach ($form in $headerForms) {
                if (-not (Test-PostureValuePresent $Rule $form[0])) { $unsaid = $true; continue }
                if ([string](@(Get-PostureValue $Rule $form[0]) -join ' ') -notmatch '(?i)^\s*Authentication-Results\s*$') { continue }
                if (@((Get-PostureValue $Rule $form[1]) | Where-Object { $_ }).Count -gt 0) { return 'scoped' }
                if (-not (Test-PostureValuePresent $Rule $form[1])) { $unsaid = $true }
            }
            if ($unsaid) { 'unsaid' } else { 'open' }
        }
        $judgedRules = @($bypass | ForEach-Object { @{ rule = $_; scope = (& $scopeOf $_) } })
        $unscoped = @($judgedRules | Where-Object { $_.scope -eq 'open' } | ForEach-Object { $_.rule })
        $ruleUnsaid = @($judgedRules | Where-Object { $_.scope -eq 'unsaid' }).Count
        # SetSCL is empty on a rule that does not set it.
        $trKnown = & $carry (& $rows $tr) 'State' -Present 'SetSCL'
        $facts.sclBypassRules = & $either $trKnown $bypass.Count
        $facts.sclBypassRulesUnscoped = & $either ($unscoped.Count -gt 0 -or ($trKnown -and $ruleUnsaid -eq 0)) $unscoped.Count
        if ($null -eq $facts.sclBypassRulesUnscoped -and $trKnown) { $notEvaluated['EM-010'] = "$(Format-PostureCount $ruleUnsaid 'rule in exo-03-transport-rules.json skips filtering and does not carry' 'rules in exo-03-transport-rules.json skip filtering and do not carry') every header condition (runs before 0.4.1 did not read them). Collect Exchange again ($(Get-PostureResumeCommand -Collector Exchange))." }
        $affected.sclBypassRulesUnscoped = @($unscoped | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'Name'); detail = "SCL -1 with no sender IP range and no Authentication-Results condition (from scope $((Get-PostureValue $_ 'FromScope')))" } })
    }

    # Whether another mail system stands in front of Exchange Online: an MX record of one of the domains points elsewhere.
    # Without it there is nothing for Enhanced Filtering or a trusted ARC sealer to undo: Microsoft's page says Enhanced
    # Filtering is for a domain whose MX does not point to Microsoft 365 (ms.date 2026-10-15, read 2026-11-30), and a
    # sealer trusted for no gateway is trust for nothing. A vendor named in the profile says nothing about the MX (one
    # may read mail through an API), so it is not asked here.
    # Which hosts are Exchange Online, the sovereign clouds' included, is Get-PostureMxHost's to say; a lone dot is a
    # domain that takes no mail.
    $mxRows = & $load 'dns-01-mail-records'
    # The collector joins a domain's hosts with a bar: one host elsewhere is mail that arrives elsewhere, whatever else
    # is listed. Maester's ORCA.243 counts a lone dot as elsewhere; there is no mail there to seal.
    $mxElsewhere = @(& $rows $mxRows | Where-Object { (Get-PostureMxHost -Mx ([string](& $v $_ 'MX'))).elsewhere.Count -gt 0 })
    $mxUnknown = @(& $rows $mxRows | Where-Object { 'MX' -in @(([string](& $v $_ 'LookupFailed')) -split ';') -or -not (Test-PostureValuePresent $_ 'MX') })
    $facts.mxPointsElsewhere = $(if ($mxElsewhere.Count -gt 0) { $true } elseif ($null -eq $mxRows -or $mxUnknown.Count -gt 0) { $null } else { $false })
    if ($null -eq $facts.mxPointsElsewhere) { foreach ($id in 'EM-011', 'EM-021') { $notEvaluated[$id] = "The MX records were not read (dns-01-mail-records.json), so whether another mail system stands in front of Microsoft 365 is not known. Collect Exchange again ($(Get-PostureResumeCommand -Collector Exchange))." } }

    # A connector for every sender: Exchange writes its sender domains as smtp:*;1. One for *.partner.example is not.
    $isDefault = { param($Connector) @(@(& $v $Connector 'SenderDomains') | ForEach-Object { ([string]$_) -split '[,\s]+' } | Where-Object { $_ -match '(?i)^(smtp:)?\*(;\d*)?$' }).Count -gt 0 }

    # Inbound connectors: Enhanced Filtering (EM-011) and ARC (EM-021)
    $ic = & $load 'exo-03-inbound-connectors'
    if ($null -eq $ic) { & $missing @('EM-011', 'EM-024') 'exo-03-inbound-connectors' }
    else {
        $partner = @(& $rows $ic | Where-Object { (Get-PostureValue $_ 'Enabled') -ne $false -and [string](Get-PostureValue $_ 'ConnectorType') -eq 'Partner' })
        $icKnown = & $carry (& $rows $ic) 'Enabled', 'ConnectorType'
        # The connector the gateway's mail comes in on: a partner connector for every sender, or, with none, the one from
        # the organisation's own servers (internet mail routed through on-premises Exchange). Where a partner connector
        # is there, the on-premises one is left out: Microsoft does not support Enhanced Filtering on it when mail comes
        # back from on-premises servers. A connector for one partner's domain carries no gateway's mail. EFUsers and
        # EFTestMode limit Enhanced Filtering to a test: it counts when neither does.
        $everyone = @(& $rows $ic | Where-Object { (Get-PostureValue $_ 'Enabled') -ne $false -and (& $isDefault $_) })
        $fronting = @($everyone | Where-Object { [string](Get-PostureValue $_ 'ConnectorType') -eq 'Partner' })
        if ($fronting.Count -eq 0) { $fronting = @($everyone | Where-Object { [string](Get-PostureValue $_ 'ConnectorType') -eq 'OnPremises' }) }
        $efGaps = [System.Collections.Generic.List[object]]::new(); $efUnsaid = 0
        foreach ($c in $fronting) {
            # EFSkipIPs and EFUsers are empty, and null, on a connector where nothing was set: "The default value is
            # blank ($null), which means Enhanced Filtering for Connectors is applied to all recipients".
            $users = @(Get-PostureValue $c 'EFUsers' | Where-Object { $_ }).Count
            $set = $(if ((Get-PostureValue $c 'EFSkipLastIP') -eq $true -or @(Get-PostureValue $c 'EFSkipIPs' | Where-Object { $_ }).Count -gt 0) { $true } elseif ((Test-PostureRowValue @($c) 'EFSkipLastIP') -and (Test-PostureValuePresent $c 'EFSkipIPs')) { $false } else { $null })
            $test = Get-PostureFlag $c 'EFTestMode'
            $why = $(if ($set -eq $false) { 'Enhanced Filtering is off' } elseif ($test -eq $true) { 'Enhanced Filtering is in test mode' } elseif ($users -gt 0) { "Enhanced Filtering is on for $(Format-PostureCount $users 'recipient address' 'recipient addresses') only" } else { '' })
            if ($why -and [string](Get-PostureValue $c 'ConnectorType') -eq 'OnPremises') { $why += '. Turn it on here only if internet mail arrives through your on-premises servers; otherwise create a partner connector for the gateway' }
            if ($why) { $efGaps.Add([ordered]@{ name = [string](Get-PostureValue $c 'Name'); detail = "$why, senders $(@(Get-PostureValue $c 'SenderIPAddresses') -join ' ')" }) }
            elseif ($null -eq $set -or $null -eq $test -or -not (Test-PostureValuePresent $c 'EFUsers')) { $efUnsaid++ }
        }
        # With no such connector, every domain elsewhere is mail that arrives with no connector to filter by. With some
        # domains at Microsoft, the others may have their mailboxes in another system altogether: not known.
        $mxHere = @(& $rows $mxRows | Where-Object { [string](& $v $_ 'MX') }).Count - $mxElsewhere.Count
        if ($facts.mxPointsElsewhere -and $fronting.Count -eq 0 -and $mxHere -gt 0) { $efUnsaid++ }
        elseif ($facts.mxPointsElsewhere -and $fronting.Count -eq 0) { $efGaps.Add([ordered]@{ moduleLabel = $true; name = 'No inbound connector'; detail = 'the MX points to another mail system, and no enabled connector accepts its mail (sender domains *), so Enhanced Filtering is on nowhere' }) }
        $efKnown = $icKnown -and (& $carry @(& $rows $ic | Where-Object { (Get-PostureValue $_ 'Enabled') -ne $false }) 'SenderDomains')
        $facts.gatewayConnectorsWithoutEnhancedFiltering = & $either ($efKnown -and ($efGaps.Count -gt 0 -or $efUnsaid -eq 0)) $efGaps.Count
        $affected.gatewayConnectorsWithoutEnhancedFiltering = $efGaps.ToArray()
        if ($facts.mxPointsElsewhere -and $efKnown -and $null -eq $facts.gatewayConnectorsWithoutEnhancedFiltering -and $fronting.Count -eq 0) { $notEvaluated['EM-011'] = "The MX of $(@($mxElsewhere | ForEach-Object { [string](& $v $_ 'Domain') }) -join ', ') points to another mail system and no inbound connector takes mail for every sender, so whether that mail reaches this tenant at all is not known." }
        elseif ($facts.mxPointsElsewhere -and $efKnown -and $null -eq $facts.gatewayConnectorsWithoutEnhancedFiltering) { $notEvaluated['EM-011'] = "A connector in exo-03-inbound-connectors.json does not say whether its Enhanced Filtering is in test mode or limited to some users (runs before 0.4.1 did not read it). Collect Exchange again ($(Get-PostureResumeCommand -Collector Exchange))." }
        # EM-024: a partner connector should accept mail only from that partner's addresses or certificate.
        $open = @($partner | Where-Object { (Get-PostureValue $_ 'RestrictDomainsToIPAddresses') -ne $true -and (Get-PostureValue $_ 'RestrictDomainsToCertificate') -ne $true })
        $facts.partnerConnectorsUnrestricted = & $either ($icKnown -and (& $carry $partner 'RestrictDomainsToIPAddresses', 'RestrictDomainsToCertificate')) $open.Count
        $affected.partnerConnectorsUnrestricted = @($open | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'Name'); detail = 'accepts any sender address and certificate' } })
    }
    $org = & $load 'exo-01-orgconfig'
    if ($null -eq $org) { & $missing @('EM-019', 'EM-028') 'exo-01-orgconfig' }
    else {
        $facts.mailboxAuditDisabledOrgWide = Get-PostureFlag $org 'AuditDisabled'
        # EM-028: Direct Send, mail handed to the tenant's own endpoint with no sign-in, claiming to be from one of
        # its own domains. An organisation config without the setting (read before the collector asked for it, or
        # a cloud that does not have it) is no answer, never "not rejected".
        $reject = & $v $org 'RejectDirectSend'
        if ($null -eq $reject -or "$reject" -eq '') { $notEvaluated['EM-028'] = "The organisation configuration in this run does not say whether Direct Send is rejected: it was read before the collector asked for it, or this Exchange environment does not have the setting. Collect Exchange again ($(Get-PostureResumeCommand -Collector Exchange))." }
        else { $facts.directSendRejected = ($reject -eq $true -or "$reject" -eq 'True') }
        # EM-042 (Maester MT.1044): modern authentication for Outlook and the other Exchange clients.
        $oauth = & $v $org 'OAuth2ClientProfileEnabled'
        $facts.exoModernAuthEnabled = $(if ($null -eq $oauth -or "$oauth" -eq '') { $null } else { $oauth -eq $true -or "$oauth" -eq 'True' })
    }
    if ($null -eq $org) { & $missing @('EM-042', 'EM-043') 'exo-01-orgconfig' }

    # The subscriptions, read as Maester reads them (Get-PostureMaesterLicence): EM-043 applies only above 5,000
    # Exchange licences, and EM-044 reads outbound mail where Defender for Office 365 Plan 2 is held, mailboxes elsewhere.
    $skuFile = & $load '01-subscribed-skus'
    # Not collected, or read in part: collecting again is the answer. Read whole and empty: Graph listed no
    # subscription, collecting again reads the same list, and only the profile can say (as the engine's licence gate
    # says); EM-043 counts licences, which no profile token does.
    $skuEmpty = $false; $em044From = $null
    $skuNote = $(if ($null -eq $skuFile) { "01-subscribed-skus.json was not collected ($(Get-PostureResumeCommand -Collector Entra))." }
        elseif (@(Get-PosturePartialEvidence -Folder $Evidence | Where-Object { [string]$_.name -eq '01-subscribed-skus' }).Count -gt 0) { "01-subscribed-skus.json was read in part (Run Health says why; $(Get-PostureResumeCommand -Collector Entra))." }
        elseif (@(& $rows $skuFile).Count -eq 0) { $skuEmpty = $true; $null }
        else { $null })
    $held = $(if (-not $skuNote -and -not $skuEmpty) { Get-PostureMaesterLicence -Sku @(& $rows $skuFile) })
    $emptySays = '01-subscribed-skus.json was read and lists no subscription'
    # EM-044 on an empty list: Plan 2 from the profile's licences (MDO2, or E5, every suite of which carries it).
    if ($skuEmpty) {
        $fromProfile = Get-PostureHeldLicence -Evidence $Evidence -OrgProfile $OrgProfile
        $held = @{ exchangeLicences = $null; mdoPlan2 = $(if ($fromProfile) { @($fromProfile.held | Where-Object { $_ -in 'MDO2', 'E5' }).Count -gt 0 } else { $null }); unknown = @{} }
        $em044From = $(if ($fromProfile) { "$emptySays, so whether the tenant holds Defender for Office 365 Plan 2 is taken from the profile's licences." })
    }

    # EM-043 (Maester MT.1083): delicensing resiliency, which Microsoft offers only above 5,000 licences. The state is
    # matched the way Maester matches it, "Enabled: True" in the text Exchange gives (verify the text on a tenant
    # that qualifies: none has been seen).
    if ($null -ne $org) {
        if ($skuNote) { $notEvaluated['EM-043'] = "Whether the tenant holds more than 5,000 Exchange licences is not known: $skuNote" }
        elseif ($skuEmpty) { $notEvaluated['EM-043'] = "Whether the tenant holds more than 5,000 Exchange licences is not known: $emptySays, and the profile has no licence that says how many Exchange licences the tenant holds." }
        elseif ($null -eq $held.exchangeLicences) { $notEvaluated['EM-043'] = "Whether the tenant holds more than 5,000 Exchange licences is not known: $($held.unknown.exchangeLicences) in 01-subscribed-skus.json. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
        elseif ($held.exchangeLicences -le 5000) { $notApplicable['EM-043'] = "Delicensing resiliency is offered only to tenants with more than 5,000 Exchange licences; the enabled subscriptions hold $($held.exchangeLicences) Exchange licences." }
        else {
            $state = & $v $org 'DelayedDelicensingEnabledState'
            if ($null -eq $state -or "$state" -eq '') { $notEvaluated['EM-043'] = "The organisation configuration in this run does not carry DelayedDelicensingEnabledState: it was read before the collector asked for it. Collect Exchange again ($(Get-PostureResumeCommand -Collector Exchange))." }
            else { $facts.delicensingResiliencyEnabled = ((@($state) | ForEach-Object { [string]$_ }) -join ' ') -match 'Enabled: True' }
        }
    }

    # ARC trusted sealers (EM-021). Microsoft documents them on Get-ArcConfig (exo-01-arc-config), as one value with
    # the domains separated by commas (verify the shape on a tenant that has sealers; a list is read the same way).
    # A run without that file (collected before that read, or its Get-ArcConfig step failed) has only the
    # organisation config's ArcTrustedSealers, which
    # Get-OrganizationConfig may not carry at all (verify): there and with a value, it is judged on and the result
    # says so; not there, or null (the collector before 0.4.1 wrote a property it did not get as null), it is no
    # answer. With every MX at Microsoft there is nothing to seal for, so the check passes on that alone.
    $sealerCount = { param($x) @(@($x) | ForEach-Object { ([string]$_).Split(',') } | Where-Object { $_.Trim() }).Count }
    $again = "Collect Exchange again ($(Get-PostureResumeCommand -Collector Exchange)), which reads them from Get-ArcConfig."
    # No ARC config file has two causes the folder cannot tell apart: a run from before 0.4.1, or a later run whose
    # Get-ArcConfig step was refused or failed. The sentence names both.
    $noArc = 'This run has no exo-01-arc-config.json (collected before 0.4.1, or the Get-ArcConfig step failed: see Run Health)'
    $facts.arcTrustedSealers = $null; $arcUnknown = $null; $arcFromOrg = $false
    $arc = & $load 'exo-01-arc-config'
    if ($null -ne $arc) {
        # Present and empty is Microsoft's answer for an organisation that trusts no sealer (verify): Get-ArcConfig
        # shows ArcTrustedSealers blank until Set-ArcConfig adds one. Not there is no answer.
        if (Test-PostureValuePresent $arc 'ArcTrustedSealers') { $facts.arcTrustedSealers = & $sealerCount (& $v $arc 'ArcTrustedSealers') }
        else { $arcUnknown = "exo-01-arc-config.json in this run does not say which ARC sealers are trusted. $again" }
    }
    elseif ($null -ne $org) {
        # An empty list is a value here (Exchange returned the property with nothing in it); null or not there is not.
        if (-not (Test-PostureRowValue @($org) 'ArcTrustedSealers')) { $arcUnknown = "$noArc, and its organisation configuration does not say which ARC sealers are trusted. $again" }
        else { $facts.arcTrustedSealers = & $sealerCount (& $v $org 'ArcTrustedSealers'); $arcFromOrg = $true }
    }
    # Only where the sealers decide it: with the MX at Microsoft the check passes on that alone.
    if ($facts.mxPointsElsewhere) {
        if ($arcUnknown) { $notEvaluated['EM-021'] = $arcUnknown }
        # Another source, read whole, not part of the data: a plain reason, not a note Run Health lists.
        elseif ($arcFromOrg) { $reasons['EM-021'] = "Judged on the organisation configuration's ArcTrustedSealers. $noArc, and Microsoft keeps the sealers in Get-ArcConfig. $again" }
    }

    # DKIM (EM-012)
    $dk = & $load 'exo-02-dkim'
    if ($null -eq $dk) { & $missing @('EM-012') 'exo-02-dkim' }
    else {
        $signed = @{}; foreach ($d in @(& $rows $dk)) { $signed[([string](Get-PostureValue $d 'Domain')).ToLowerInvariant()] = ((Get-PostureValue $d 'Enabled') -eq $true) }
        $gaps = @($custom | Where-Object { -not ($signed.ContainsKey($_) -and $signed[$_]) })
        # A signing config that does not say its domain or whether it is on, or a domain that does not say its name
        # or kind, leaves which domains sign unknown.
        $facts.dkimDomainsWithoutSigning = & $either ((& $carry (& $rows $dk) 'Domain', 'Enabled') -and (& $carry (& $rows $accepted) 'DomainName', 'DomainType')) $gaps.Count
        $affected.dkimDomainsWithoutSigning = @($gaps | ForEach-Object { [ordered]@{ name = $_; detail = $(if ($signed.ContainsKey($_)) { 'DKIM signing config present but disabled' } else { 'no DKIM signing config' }) } })
    }

    # Mail DNS (EM-013 DMARC, EM-014 SPF, EM-015 MTA-STS and TLS-RPT)
    $dns = & $load 'dns-01-mail-records'
    if ($null -eq $dns) { & $missing @('EM-013', 'EM-014', 'EM-015') 'dns-01-mail-records' }
    else {
        $dnsRows = @(& $rows $dns)
        $rank = @{ none = 0; quarantine = 1; reject = 2 }
        $minRank = $(if ($rank.ContainsKey([string]$t.minDmarcPolicy)) { $rank[[string]$t.minDmarcPolicy] } else { 2 })
        $dmarcGaps = @(); $spfGaps = @(); $stsGaps = @()
        # Records whose lookup failed are unknown for that domain (LookupFailed, written by the collector since 2026-11-21).
        $dnsUnknown = @{ DMARC = [System.Collections.Generic.List[string]]::new(); SPF = [System.Collections.Generic.List[string]]::new(); STS = [System.Collections.Generic.List[string]]::new() }
        foreach ($r in $dnsRows) {
            $d = [string](Get-PostureValue $r 'Domain')
            $lookupFailed = @(([string](& $v $r 'LookupFailed')) -split ';' | Where-Object { $_ })
            # The collector writes each record, empty when the domain has none. A record that is not in the row at all
            # is unknown for that domain, as a lookup that failed is.
            foreach ($rec in 'DMARC', 'SPF', 'MTASTS', 'TLSRPT') { if (-not (Test-PostureValuePresent $r $rec)) { $lookupFailed += $rec } }
            $dmarc = [string](Get-PostureValue $r 'DMARC')
            if ('DMARC' -in $lookupFailed) { $dnsUnknown.DMARC.Add($d) }
            elseif (-not $dmarc) { $dmarcGaps += , [ordered]@{ name = $d; detail = 'no DMARC record' } }
            else {
                $p = $(if ($dmarc -match '(?i)(?:^|;)\s*p\s*=\s*([a-z]+)') { $Matches[1].ToLowerInvariant() } else { 'none' })
                $rua = $dmarc -match '(?i)(?:^|;)\s*rua\s*='
                $pr = $(if ($rank.ContainsKey($p)) { $rank[$p] } else { 0 })
                if ($pr -lt $minRank) { $dmarcGaps += , [ordered]@{ name = $d; detail = "p=$p, target $($t.minDmarcPolicy)" } }
                elseif (-not $rua) { $dmarcGaps += , [ordered]@{ name = $d; detail = "p=$p but no rua reporting address" } }
            }
            $spf = [string](Get-PostureValue $r 'SPF')
            if ('SPF' -in $lookupFailed) { $dnsUnknown.SPF.Add($d) }
            elseif (-not $spf) { $spfGaps += , [ordered]@{ name = $d; detail = 'no SPF record' } }
            else {
                $lookups = @([regex]::Matches($spf, '(?i)(?:^|\s)(?:include:|a(?=[\s:/]|$)|mx(?=[\s:/]|$)|ptr|exists:|redirect=)')).Count
                $allTerm = $(if ($spf -match '(?i)([-~?+]?)all\s*$') { $Matches[1] } else { $null })
                if ($lookups -gt 10) { $spfGaps += , [ordered]@{ name = $d; detail = "$lookups lookup mechanisms in the record (limit 10, nested includes not counted)" } }
                elseif ($null -eq $allTerm) { $spfGaps += , [ordered]@{ name = $d; detail = 'no all mechanism' } }
                elseif ([bool]$t.spfRequireHardFail -and $allTerm -ne '-') { $spfGaps += , [ordered]@{ name = $d; detail = "ends with ${allTerm}all, not -all" } }
                elseif ($allTerm -in @('+', '?')) { $spfGaps += , [ordered]@{ name = $d; detail = "ends with ${allTerm}all" } }
            }
            if ('MTASTS' -in $lookupFailed -or 'TLSRPT' -in $lookupFailed) { $dnsUnknown.STS.Add($d) }
            elseif (-not [string](Get-PostureValue $r 'MTASTS') -or -not [string](Get-PostureValue $r 'TLSRPT')) { $stsGaps += , [ordered]@{ name = $d; detail = "MTA-STS $(if ((Get-PostureValue $r 'MTASTS')) { 'published' } else { 'missing' }), TLS-RPT $(if ((Get-PostureValue $r 'TLSRPT')) { 'published' } else { 'missing' })" } }
        }
        # A gap that was seen fails the check. With none seen and some domains unanswered, there is no answer yet.
        foreach ($pair in @(@('EM-013', 'DMARC', $dmarcGaps.Count, 'DMARC'), @('EM-014', 'SPF', $spfGaps.Count, 'SPF'), @('EM-015', 'STS', $stsGaps.Count, 'MTA-STS and TLS-RPT'))) {
            $unknownDomains = @($dnsUnknown[$pair[1]])
            if ($unknownDomains.Count -gt 0 -and $pair[2] -eq 0) { $notEvaluated[$pair[0]] = "The DNS lookup failed for $(Format-PostureCount $unknownDomains.Count 'domain' 'domains') ($(@($unknownDomains | Select-Object -First 5) -join ', ')), so $(if ($unknownDomains.Count -eq 1) { "its $($pair[3]) record is" } else { "their $($pair[3]) records are" }) unknown; no gap was found on the others. Collect Exchange again ($(Get-PostureResumeCommand -Collector Exchange))." }
        }
        $facts.dnsLookupsFailed = @($dnsRows | Where-Object { [string](& $v $_ 'LookupFailed') }).Count
        $facts.dnsDomains = $dnsRows.Count
        $facts.dmarcGaps = $dmarcGaps.Count; $affected.dmarcGaps = @($dmarcGaps)
        $facts.spfGaps = $spfGaps.Count; $affected.spfGaps = @($spfGaps)
        $facts.mtaStsGaps = $stsGaps.Count; $affected.mtaStsGaps = @($stsGaps)
    }

    # Mailboxes (EM-016 forwarding, EM-018 shared mailbox sign-in, EM-019 auditing)
    # One pass over the mailbox list, a row at a time: the count, the forwarding mailboxes and the shared ones.
    $mbxCount = @{ n = 0; noForward = 0; noKind = 0 }; $forwarders = [System.Collections.Generic.List[object]]::new(); $sharedRows = [System.Collections.Generic.List[object]]::new()
    $haveMbx = Read-PostureEvidenceRow -Folder $Evidence -Name 'exo-09-mailboxes' -OnRow {
        param($_row)
        $mbxCount.n++
        # The forwarding addresses are empty on a mailbox that does not forward: Exchange holds no value there until
        # one is set, and clearing forwarding sets it back to $null (Set-Mailbox; verify on a live mailbox list), so an
        # empty cell is Microsoft's "does not forward". A row without the columns, or without its kind, cannot say.
        if (-not (Test-PostureRowPresent $_row 'ForwardingSmtpAddress', 'ForwardingAddress')) { $mbxCount.noForward++ }
        if (-not (Test-PostureRowValue $_row 'RecipientTypeDetails')) { $mbxCount.noKind++ }
        if ((Get-PostureValue $_row 'ForwardingSmtpAddress') -or (Get-PostureValue $_row 'ForwardingAddress')) { $forwarders.Add($_row) }
        if ([string](Get-PostureValue $_row 'RecipientTypeDetails') -eq 'SharedMailbox') { $sharedRows.Add($_row) }
    }
    if (-not $haveMbx) { & $missing @('EM-016', 'EM-018') 'exo-09-mailboxes' }
    else {
        $facts.mailboxes = $mbxCount.n
        $facts.mailboxesForwardingExternally = $null
        # Where each forward goes. ForwardingSmtpAddress is an address: outside when its domain is not accepted.
        # ForwardingAddress names a recipient in the directory, which may be a mailbox of the organisation or a
        # contact or mail user that delivers outside. Only the mailbox list is collected, so a recipient it holds by
        # sign-in name or directory id is inside, one written as an address is judged as one, and any other is not
        # known to be either (verify the form Exchange gives the recipient in, on a tenant). A display name is not
        # matched: it is not unique, and a contact for someone's own outside address can carry the name of their
        # mailbox.
        $outside = { param([string] $Address) $Address -match '@([^@]+)$' -and $Matches[1].ToLowerInvariant() -notin $acceptedNames }
        $toResolve = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($m in $forwarders) { $to = [string](Get-PostureValue $m 'ForwardingAddress'); if ($to -and $to -notmatch '@') { $null = $toResolve.Add($to) } }
        $inside = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        if ($toResolve.Count -gt 0) {
            # A second pass, a row at a time, and only when a forward names a recipient: rare in any tenant.
            $null = Read-PostureEvidenceRow -Folder $Evidence -Name 'exo-09-mailboxes' -OnRow {
                param($_row)
                foreach ($id in 'UserPrincipalName', 'ExternalDirectoryObjectId') { $x = [string](Get-PostureValue $_row $id); if ($x -and $toResolve.Contains($x)) { $null = $inside.Add($x) } }
            }
        }
        $fwd = [System.Collections.Generic.List[object]]::new(); $unresolved = [System.Collections.Generic.List[string]]::new()
        foreach ($m in $forwarders) {
            $upn = [string](Get-PostureValue $m 'UserPrincipalName')
            $smtp = ([string](Get-PostureValue $m 'ForwardingSmtpAddress')) -replace '^smtp:', ''
            $to = [string](Get-PostureValue $m 'ForwardingAddress')
            $away = @(@($smtp, $to) | Where-Object { $_ -and (& $outside $_) })
            if ($away.Count -gt 0) { $fwd.Add([ordered]@{ name = $upn; detail = "forwards to $($away -join ' and ') (external)" }) }
            elseif ($to -and $to -notmatch '@' -and -not $inside.Contains($to)) { $unresolved.Add("$upn to $to") }
            elseif ($smtp -and $smtp -notmatch '@') { $unresolved.Add("$upn to $smtp") }
        }
        $notSaid = @(@($(if ($mbxCount.noForward -gt 0) { "$(Format-PostureCount $mbxCount.noForward 'mailbox row does' 'mailbox rows do') not carry the forwarding addresses" }), $(if ($unresolved.Count -gt 0) { "$(Format-PostureCount $unresolved.Count 'forward names' 'forwards name') a recipient that is not one of the mailboxes, which may be a contact outside the organisation: $(@($unresolved | Select-Object -First 5) -join ', ')" })) | Where-Object { $_ })
        if ($fwd.Count -gt 0 -or $notSaid.Count -eq 0) { $facts.mailboxesForwardingExternally = $fwd.Count }
        if ($notSaid.Count -gt 0 -and $fwd.Count -gt 0) { $notes['EM-016'] = "Judged on the forwards whose destination is known; $($notSaid -join '; ')." }
        elseif ($notSaid.Count -gt 0) { $notEvaluated['EM-016'] = "No mailbox is known to forward outside the organisation, but $($notSaid -join '; '). Check those recipients in the Exchange admin center." }
        $affected.mailboxesForwardingExternally = $fwd.ToArray()

        $shared = @($sharedRows)
        $facts.sharedMailboxes = $(if ($mbxCount.noKind -eq 0) { $shared.Count } else { $null })
        # Only the shared mailboxes' accounts, read a row at a time from the users file, not every user.
        $accounts = Find-PostureEvidenceRow -Folder $Evidence -Name '06-users' -Key 'Id' -Value @($shared | ForEach-Object { [string](Get-PostureValue $_ 'ExternalDirectoryObjectId') })
        if ($null -eq $accounts) { $notEvaluated['EM-018'] = '06-users.json was not collected (Entra collector); the shared mailbox sign-in state needs it.' }
        elseif (-not (Test-PostureRowValue $shared 'ExternalDirectoryObjectId')) { $notEvaluated['EM-018'] = 'A shared mailbox in exo-09-mailboxes.json does not say which account it is, so whether that account can sign in is not known.' }
        elseif ($mbxCount.noKind -gt 0) { $notEvaluated['EM-018'] = "$(Format-PostureCount $mbxCount.noKind 'row of exo-09-mailboxes.json does not say what kind of mailbox it is' 'rows of exo-09-mailboxes.json do not say what kind of mailbox they are'), so which are shared is not known." }
        else {
            $signIn = @($shared | Where-Object { $id = [string](Get-PostureValue $_ 'ExternalDirectoryObjectId'); $id -and $accounts.ContainsKey($id) -and [string](Get-PostureValue $accounts[$id] 'AccountEnabled') -eq 'True' })
            $facts.sharedMailboxesSignInEnabled = $signIn.Count
            $affected.sharedMailboxesSignInEnabled = @($signIn | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'UserPrincipalName'); detail = 'shared mailbox whose account is enabled for sign-in' } })
        }
    }

    # Protocols (EM-017)
    $tc = & $load 'exo-01-transport-config'; $cas = & $load 'exo-10-cas-summary'
    if ($null -eq $tc -or $null -eq $cas) { & $missing @('EM-017') 'exo-01-transport-config, exo-10-cas-summary' }
    else {
        $facts.smtpClientAuthDisabled = Get-PostureFlag $tc 'SmtpClientAuthenticationDisabled'
        # Mailboxes that did not say a protocol are not in the counts: none counted with some unsaid is no answer.
        # ProtocolsNotSaid not there is a summary from before 0.4.1, whose collector counted every mailbox (one that
        # did not say counted as off), so it is read as none unsaid, as that run had it.
        $notSaid = [int](Get-PostureNumber $cas 'ProtocolsNotSaid')
        $facts.mailboxesWithPop = Get-PostureNumber $cas 'PopEnabled'; $facts.mailboxesWithImap = Get-PostureNumber $cas 'ImapEnabled'
        if ($notSaid -gt 0) { foreach ($k in 'mailboxesWithPop', 'mailboxesWithImap') { if ($facts[$k] -eq 0) { $facts[$k] = $null } } }
        $facts.mailboxesWithSmtpAuthOverride = Get-PostureNumber $cas 'SmtpAuthExplicitlyEnabled'
        # The mailboxes behind those counts, a row at a time: the first 500 are kept for the report.
        $legacy = @{ n = 0 }; $legacyList = [System.Collections.Generic.List[object]]::new()
        $null = Read-PostureEvidenceRow -Folder $Evidence -Name 'exo-10-cas-mailboxes' -OnRow {
            param($m)
            $pop = Test-PostureTrue (& $v $m 'PopEnabled'); $imap = Test-PostureTrue (& $v $m 'ImapEnabled'); $smtp = [string](& $v $m 'SmtpClientAuthenticationDisabled') -eq 'False'
            if (-not ($pop -or $imap -or $smtp)) { return }
            $legacy.n++
            if ($legacyList.Count -lt 500) { $legacyList.Add([ordered]@{ name = [string](& $v $m 'PrimarySmtpAddress'); detail = (@($(if ($pop) { 'POP' }), $(if ($imap) { 'IMAP' }), $(if ($smtp) { 'SMTP AUTH override' })) | Where-Object { $_ }) -join ', ' }) }
        }
        $affected.legacyProtocolMailboxes = @($legacyList); $affectedCounts.legacyProtocolMailboxes = $legacy.n
    }

    # Audit (EM-019)
    $audit = & $load 'exo-01-audit-config'
    if ($null -eq $audit) { & $missing @('EM-019') 'exo-01-audit-config' }
    else { $facts.unifiedAuditLogEnabled = Get-PostureFlag $audit 'UnifiedAuditLogIngestionEnabled' }

    # Attack simulation (EM-020)
    $sim = & $load 'exo-11-attack-simulations'
    if ($null -eq $sim) { & $missing @('EM-020') 'exo-11-attack-simulations' }
    else {
        $window = $AsOf.AddDays(-[int]$t.maxDaysSinceSimulation)
        # A campaign that ran: one that succeeded, finished (or, with no completion date, launched) inside the window, or
        # one running now that launched inside it. Scheduled, draft, failed, canceled and excluded ones have not run
        # (simulationStatus, Graph v1.0, ms.date 2024-03-27, read 2026-11-30), and no date may be after the evaluation.
        $at = { param($Row, [string] $Name) ConvertTo-PostureUtcDateTime (Get-PostureValue $Row $Name) }
        $inWindow = { param($When) [bool]($When -and $When -ge $window -and $When -le $AsOf) }
        $recent = @(& $rows $sim | Where-Object {
                $done = & $at $_ 'CompletionDateTime'; $launched = & $at $_ 'LaunchDateTime'
                switch ([string](Get-PostureValue $_ 'Status')) { 'succeeded' { & $inWindow $(if ($done) { $done } elseif (Test-PostureValuePresent $_ 'CompletionDateTime') { $launched }) } 'running' { & $inWindow $launched } default { $false } }
            })
        $facts.attackSimulations = @(& $rows $sim).Count
        # A simulation that has not finished has no completion date; one that does not carry the dates cannot say.
        $facts.attackSimulationsInWindow = $(if ($recent.Count -gt 0 -or ((Test-PostureRowPresent @(& $rows $sim) 'CompletionDateTime', 'LaunchDateTime') -and (Test-PostureRowValue @(& $rows $sim) 'Status'))) { $recent.Count } else { $null })
    }

    # EM-026: with a gateway in front (MX pointing elsewhere, or an email vendor in the profile), mail must not be able
    # to reach Exchange Online directly and skip it: an enabled partner connector for every sender (*) that accepts mail
    # only from the gateway's addresses or certificate.
    $inbound = & $load 'exo-03-inbound-connectors'
    $tp = $(if ($OrgProfile.Contains('thirdParty') -and $OrgProfile['thirdParty']) { $OrgProfile['thirdParty'] } else { @{} })
    $emailVendor = $(if ($tp.Contains('email')) { [string]$tp['email'] } else { '' })
    if ($null -eq $inbound) { & $missing @('EM-026') 'exo-03-inbound-connectors' }
    else {
        $elsewhere = $mxElsewhere
        # A gateway is in front when an MX record points elsewhere or the profile names a vendor. Without the DNS
        # records and without a vendor it is unknown: no records is not the same as records that point at Microsoft.
        $facts.gatewayInFront = $(if ($elsewhere.Count -gt 0 -or ($emailVendor -and $emailVendor -ne 'none')) { $true } elseif ($null -eq $mxRows -or $mxUnknown.Count -gt 0) { $null } else { $false })
        $lock = @(& $rows $inbound | Where-Object { (& $v $_ 'Enabled') -eq $true -and [string](& $v $_ 'ConnectorType') -eq 'Partner' -and (& $isDefault $_) -and ((& $v $_ 'RestrictDomainsToIPAddresses') -eq $true -or (& $v $_ 'RestrictDomainsToCertificate') -eq $true) })
        $facts.gatewayLockedDown = $lock.Count -gt 0
        $affected.gatewayBypass = @($(if ($facts.gatewayInFront -and -not $facts.gatewayLockedDown) {
                    if ($elsewhere.Count) { $elsewhere | ForEach-Object { [ordered]@{ name = [string](& $v $_ 'Domain'); detail = "MX $([string](& $v $_ 'MX')); nothing stops mail sent straight to Exchange Online" } } }
                    else { [ordered]@{ name = $emailVendor; detail = 'no inbound connector limits mail to the gateway' } }
                }))
    }

    # EM-025: Exchange Online PowerShell only for administrators: either its app is closed to everyone else, or no one
    # but an administrator has the per-user setting on. Shared, room and equipment mailboxes do not sign in.
    $tools = Get-PostureAdminToolRestriction -Evidence $Evidence
    $exoApp = $(if ($tools) { @($tools | Where-Object { (Get-PostureValue $_ 'appId') -eq 'fb78d390-0c51-40cd-8e17-fdbfab77341b' })[0] } else { $null })
    # Unknown when the service principals were not collected, or when only a Conditional Access policy could close the app and the snapshot is missing.
    $facts.exoPowerShellAppRestricted = $(if ($null -eq $tools -or -not $exoApp) { $null } else { $exoApp.restricted })
    # Administrators: everyone who holds a role, directly, as eligible or through a group (04-role-holders).
    $roleRows = & $load '04-role-assignments-active'
    $roleHolders = Get-PostureRoleHolder -Folder $Evidence
    $admins = $roleHolders.upns
    $psUsers = [System.Collections.Generic.List[object]]::new(); $psCount = @{ n = 0; adminsListed = 0 }
    # The collector counts the accounts and keeps the first 500 (exo-12-remote-powershell-summary carries NonAdmin
    # since 2026-11-21); a run from before that lists every account with the setting on.
    $psSummary = & $load 'exo-12-remote-powershell-summary'
    $counted = [bool]($psSummary -and $null -ne (& $v $psSummary 'NonAdmin'))
    $adminsExcluded = $counted -and (Test-PostureTrue (& $v $psSummary 'AdminsExcluded'))
    $havePs = Read-PostureEvidenceRow -Folder $Evidence -Name 'exo-12-remote-powershell-users' -OnRow {
        param($_row)
        $upn = [string](& $v $_row 'UserPrincipalName')
        if ([string](& $v $_row 'RecipientTypeDetails') -match '^(SharedMailbox|RoomMailbox|EquipmentMailbox|SchedulingMailbox)$') { return }
        if (-not $adminsExcluded -and $admins.Contains($upn)) { $psCount.adminsListed++; return }
        $psCount.n++
        if ($psUsers.Count -lt 500) { $psUsers.Add([ordered]@{ name = $upn; detail = 'Exchange Online PowerShell on, not an administrator' }) }
    }
    if (-not $havePs -and $facts.exoPowerShellAppRestricted -ne $true) { $notEvaluated['EM-025'] = "exo-12-remote-powershell-users was not collected: the Exchange collector reads it since 2026-11-20, unless -SkipMailboxEnumeration ($(Get-PostureResumeCommand -Collector Exchange))." }
    else {
        # How many, and how sure. Counted by the collector with the administrators left out: that number. Otherwise
        # the administrators are told apart here, which needs the role holders, and the whole list: when the
        # collector kept 500 of more, the count is a floor.
        $total = $(if ($counted) { [int](& $v $psSummary 'NonAdmin') } else { $null })
        $capped = [bool]($counted -and -not $adminsExcluded -and $total -gt [int](& $v $psSummary 'Listed'))
        $known = $adminsExcluded -or $null -ne $roleRows
        $facts.nonAdminRemotePowerShell = $(
            if (-not $havePs) { $null }
            elseif ($adminsExcluded) { $total }
            elseif (-not $known -and $psCount.n -gt 0) { $null }
            elseif ($capped -and $psCount.n -eq 0) { $null }
            else { $psCount.n })
        $affected.nonAdminRemotePowerShell = @($(if ($known) { $psUsers }))
        if ($known) { $affectedCounts.nonAdminRemotePowerShell = $(if ($adminsExcluded) { $total } else { $psCount.n }) }
        if ($capped) {
            $advice = "the list holds the first $([int](& $v $psSummary 'Listed')) of $total accounts and the administrators were not known when Exchange was collected. Collect Exchange again into the run folder that holds the Entra evidence ($(Get-PostureResumeCommand -Collector Exchange))."
            if ($psCount.n -gt 0) { $notes['EM-025'] = "At least $($psCount.n): $advice" }
            elseif ($havePs -and $known -and $facts.exoPowerShellAppRestricted -ne $true) { $notEvaluated['EM-025'] = "No account that is not an administrator among those listed, but $advice" }
        }
        # With a group that holds a role unopened, some of the accounts listed may be administrators.
        $roleGap = Get-PostureRoleHolderGap -Holder $roleHolders
        if ($roleGap -and $known -and $psCount.n -gt 0 -and -not $notes.ContainsKey('EM-025')) { $notes['EM-025'] = "Some of the accounts listed may be administrators: $roleGap." }
    }

    # EM-044 (Maester MT.1074): mail sent from the onmicrosoft.com domain, which Microsoft throttles. As Maester reads
    # it: where Defender for Office 365 Plan 2 is held, advanced hunting counts the days in the last 14 on which a
    # domain ending .onmicrosoft.com sent 100 messages or more (def-07-onmicrosoft-outbound); elsewhere, any mailbox
    # but a discovery mailbox whose primary address is on such a domain, counted by the collector as it wrote the
    # mailbox list (exo-09-mailboxes-summary), so the list is not read here. Each reading has no answer without its file.
    if ($skuNote) { $notEvaluated['EM-044'] = "Which of the two readings applies (outbound mail with Defender for Office 365 Plan 2, the mailboxes without it) is not known: $skuNote" }
    elseif ($skuEmpty -and $null -eq $held.mdoPlan2) { $notEvaluated['EM-044'] = "Which of the two readings applies (outbound mail with Defender for Office 365 Plan 2, the mailboxes without it) is not known: $emptySays, and the profile names no licences. Name them (New-PostureProfile -Licenses)." }
    elseif ($null -eq $held.mdoPlan2) { $notEvaluated['EM-044'] = "Which of the two readings applies is not known: whether the tenant holds Defender for Office 365 Plan 2 cannot be told, as $($held.unknown.mdoPlan2) in 01-subscribed-skus.json. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }
    elseif ($held.mdoPlan2) {
        $out = & $load 'def-07-onmicrosoft-outbound'
        if ($null -eq $out -or -not (Test-PostureValuePresent $out 'Rows')) { $notEvaluated['EM-044'] = "The tenant holds Defender for Office 365 Plan 2, so the outbound mail is read, and def-07-onmicrosoft-outbound.json was not collected ($(Get-PostureResumeCommand -Collector Defender); it needs ThreatHunting.Read.All and Security Reader)." }
        else {
            $heavy = @(@(& $v $out 'Rows') | Where-Object { $_ })
            $facts.onMicrosoftMailUse = $heavy.Count
            $affected.onMicrosoftMailUse = @($heavy | ForEach-Object { $day = ConvertTo-PostureUtcDateTime (& $v $_ 'Day'); [ordered]@{ name = [string](& $v $_ 'SenderMailFromDomain'); detail = "$([string](& $v $_ 'Count')) messages out on $(if ($day) { $day.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture) } else { [string](& $v $_ 'Day') })" } })
            $reasons['EM-044'] = "Judged on the outbound mail of the last $([string](& $v $out 'Days')) days (advanced hunting), as the tenant holds Defender for Office 365 Plan 2: a day on which an onmicrosoft.com domain sent $([string](& $v $out 'Threshold')) messages or more counts."
        }
    }
    else {
        $mbxSum = & $load 'exo-09-mailboxes-summary'
        if ($null -eq $mbxSum -or -not (Test-PostureValuePresent $mbxSum 'OnMicrosoftPrimary')) { $notEvaluated['EM-044'] = "exo-09-mailboxes-summary.json was not collected, or was written before TenantKeep counted the primary addresses ($(Get-PostureResumeCommand -Collector Exchange))." }
        else {
            $onMs = [int](& $v $mbxSum 'OnMicrosoftPrimary')
            $unsaid = $(if (Test-PostureValuePresent $mbxSum 'PrimaryNotSaid') { & $v $mbxSum 'PrimaryNotSaid' } else { $null })
            if ($onMs -eq 0 -and ($null -eq $unsaid -or "$unsaid" -eq '')) { $notEvaluated['EM-044'] = "No mailbox is known to use an onmicrosoft.com primary address, but exo-09-mailboxes-summary.json does not say how many mailboxes did not give their primary address. Collect Exchange again ($(Get-PostureResumeCommand -Collector Exchange))." }
            elseif ($onMs -eq 0 -and [int]$unsaid -gt 0) { $notEvaluated['EM-044'] = "No mailbox is known to use an onmicrosoft.com primary address, but $(Format-PostureCount $unsaid 'mailbox row does not say its' 'mailbox rows do not say their') primary address." }
            else {
                $facts.onMicrosoftMailUse = $onMs
                $affected.onMicrosoftMailUse = @(@(& $v $mbxSum 'OnMicrosoftPrimaryListed') | Where-Object { $_ } | ForEach-Object { [ordered]@{ name = [string](& $v $_ 'PrimarySmtpAddress'); detail = "$([string](& $v $_ 'RecipientTypeDetails')) with its primary address on onmicrosoft.com" } })
                if ($onMs -gt @($affected.onMicrosoftMailUse).Count) { $affectedCounts['onMicrosoftMailUse'] = $onMs }
                $reasons['EM-044'] = 'Judged on the mailboxes, as the tenant holds no Defender for Office 365 Plan 2 to read the outbound mail with: a mailbox whose primary address is on onmicrosoft.com counts.'
            }
        }
    }

    # ---------- Mail protection detail (EM-034 to EM-039) ----------
    # A policy is judged only when it can apply. A preset security policy carries Microsoft's own values, and where
    # the Standard or Strict preset covers everyone no other anti-spam or anti-phishing policy ever applies: then there
    # is nothing left to judge and the check passes on the preset. Whether a preset covers everyone comes from the
    # preset rules, so each check that leans on it names that file. A custom policy is judged whether or not its
    # rule is on: the rules are not collected, and a policy held ready with weak settings is worth knowing about.
    $isPreset = { param($p) [string](& $v $p 'RecommendedPolicyType') -in @('Standard', 'Strict') -or [string](& $v $p 'Name') -match '(?i)^(Standard|Strict) Preset Security Policy' }
    # Whether a policy is a preset is only known when it says its type and its name. The type is Standard or Strict
    # on a preset; it is read as present because a policy Exchange made before presets existed may carry it empty
    # (verify on a live tenant).
    $typed = { param($Rows) & $carry $Rows 'Name' -Present 'RecommendedPolicyType' }
    $nameOf = { param($p) $n = [string](& $v $p 'Name'); if ($n) { $n } else { [string](& $v $p 'Identity') } }
    $carries = { param($x, [string] $Name) if ($x -is [System.Collections.IDictionary]) { $x.Contains($Name) } else { $null -ne $x.PSObject.Properties[$Name] } }
    $again = "Collect Exchange again ($(Get-PostureResumeCommand -Collector Exchange))."

    # Whether a quarantine policy leaves what it holds to administrators: Microsoft's own by name, a custom one by what it
    # allows (no permission, or the header view every policy has: quarantine policies page, 2026-08-31, 128 and 0). $null
    # where the policies were not read, do not list it or do not say. Which of the two properties
    # Get-QuarantinePolicy fills, and how it writes the permissions, is not yet seen on a tenant (verify).
    $quarantineList = @(& $rows (& $load 'exo-05-quarantine-policies'))
    $adminOnly = {
        param([string] $Tag)
        if ($Tag -eq 'AdminOnlyAccessPolicy') { return $true }
        if ($Tag -in 'DefaultFullAccessPolicy', 'DefaultFullAccessWithNotificationPolicy') { return $false }
        $held = @($quarantineList | Where-Object { [string](& $v $_ 'Name') -eq $Tag })
        if ($held.Count -ne 1) { return $null }
        $number = [string](& $v $held[0] 'EndUserQuarantinePermissionsValue')
        if ($number -match '^\d+$') { return [long]$number -in 0, 128 }
        $said = [string](& $v $held[0] 'EndUserQuarantinePermissions')
        if ($said -match '(?i)PermissionTo\w+\s*[:=]\s*(True|False)') { return $said -notmatch '(?i)PermissionTo(?!ViewHeader\b)\w+\s*[:=]\s*True' }
        if ($said -eq 'None') { return $true }
        if ($said -in 'Full', 'Limited') { return $false }
        return $null
    }

    # EM-034: what the anti-spam policies do with what they catch. EM-039: individual senders they let through.
    if ($null -eq $cf) { & $missing @('EM-034', 'EM-039') 'exo-04-eop-content-filter' }
    else {
        # The default policy and the custom ones, unless a preset covers everyone: presets come first (Microsoft's preset
        # page, 2026-07-03), so nobody is under any other policy then. Microsoft's Zero Trust 41034 judges them there too,
        # so it is not filed here. A preset covers everyone with a rule that is on, leaves nobody out, and names nobody or
        # every accepted domain. Where that is not known there is no answer.
        $presetRules = & $load 'exo-04-preset-rules-eop'
        $presetCovers = $null
        if ($null -ne $presetRules) {
            $presetAnswers = @(& $rows $presetRules | ForEach-Object {
                    $rule = $_
                    $state = [string](& $v $rule 'State'); $ruleName = [string](& $v $rule 'Name')
                    if (($state -and $state -ne 'Enabled') -or ($ruleName -and $ruleName -notmatch '(?i)standard|strict')) { 'no' }
                    elseif (@('SentTo', 'SentToMemberOf', 'ExceptIfSentTo', 'ExceptIfSentToMemberOf', 'ExceptIfRecipientDomainIs' | Where-Object { @(& $v $rule $_ | Where-Object { $_ }).Count -gt 0 }).Count -gt 0) { 'no' }
                    elseif (-not $state -or -not $ruleName) { 'unknown' }
                    elseif (-not (& $carry @($rule) 'SentTo', 'SentToMemberOf', 'RecipientDomainIs', 'ExceptIfSentTo', 'ExceptIfSentToMemberOf', 'ExceptIfRecipientDomainIs')) { 'unknown' }
                    else {
                        $named = @(& $v $rule 'RecipientDomainIs' | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() })
                        if ($named.Count -eq 0) { 'yes' }
                        elseif ($acceptedNames.Count -eq 0 -or $acceptedNames -contains '') { 'unknown' }
                        elseif (@($acceptedNames | Where-Object { $_ -notin $named }).Count -eq 0) { 'yes' }
                        else { 'no' }
                    }
                })
            $presetCovers = $(if ($presetAnswers -contains 'yes') { $true } elseif ($presetAnswers -contains 'unknown') { $null } else { $false })
        }
        $cfAll = @(& $rows $cf)
        $spam = @($(if ($presetCovers -eq $true) { @() } else { @($cfAll | Where-Object { -not (& $isPreset $_) }) }))
        $asf = 'IncreaseScoreWithImageLinks', 'IncreaseScoreWithNumericIps', 'IncreaseScoreWithRedirectToOtherPort', 'IncreaseScoreWithBizOrInfoUrls', 'MarkAsSpamEmptyMessages', 'MarkAsSpamJavaScriptInHtml', 'MarkAsSpamFramesInHtml', 'MarkAsSpamObjectTagsInHtml', 'MarkAsSpamEmbedTagsInHtml', 'MarkAsSpamFormTagsInHtml', 'MarkAsSpamWebBugsInHtml', 'MarkAsSpamSensitiveWordList', 'MarkAsSpamFromAddressAuthFail', 'MarkAsSpamNdrBackscatter', 'MarkAsSpamSpfRecordHardFail'
        $need = @('SpamAction', 'BulkSpamAction', 'HighConfidenceSpamAction', 'PhishSpamAction', 'HighConfidencePhishAction', 'HighConfidencePhishQuarantineTag', 'BulkThreshold', 'MarkAsSpamBulkMail', 'QuarantineRetentionPeriod', 'InlineSafetyTipsEnabled', 'PhishZapEnabled', 'SpamZapEnabled', 'AllowedSenders', 'AllowedSenderDomains') + $asf
        if ($presetCovers -ne $true -and $cfAll.Count -gt 0 -and @($cfAll | Where-Object { [string](& $v $_ 'SpamAction') }).Count -eq 0) { $notEvaluated['EM-034'] = "exo-04-eop-content-filter.json does not say what each policy does with spam. $again" }
        elseif ($presetCovers -ne $true -and (-not (& $typed $cfAll) -or -not (& $carry $cfAll 'IsDefault'))) { $notEvaluated['EM-034'] = "Which anti-spam policies are the default, a custom or a preset one is not known: a policy does not say what kind it is. $again" }
        elseif ($presetCovers -ne $true -and @($spam | Where-Object { (Get-PostureFlag $_ 'IsDefault') -eq $true }).Count -eq 0) { $notEvaluated['EM-034'] = "exo-04-eop-content-filter.json does not list the default anti-spam policy, which every organisation has. $again" }
        elseif (-not (& $carry $spam $need) -or @($spam | Where-Object { $p = $_; @('SpamAction', 'BulkSpamAction', 'HighConfidenceSpamAction', 'PhishSpamAction', 'HighConfidencePhishAction', 'HighConfidencePhishQuarantineTag', 'MarkAsSpamBulkMail' | Where-Object { -not [string](& $v $p $_) }).Count -gt 0 }).Count -gt 0) { $notEvaluated['EM-034'] = "An anti-spam policy in exo-04-eop-content-filter.json does not carry every setting this check reads. $again" }
        else {
            $maxBulk = [int]$(if ($t.ContainsKey('maxBulkThreshold')) { $t.maxBulkThreshold } else { 6 })
            $wanted = @(
                @{ setting = 'SpamAction'; what = 'spam'; ok = @('MoveToJmf', 'Quarantine') }, @{ setting = 'BulkSpamAction'; what = 'bulk mail'; ok = @('MoveToJmf', 'Quarantine') },
                @{ setting = 'HighConfidenceSpamAction'; what = 'high-confidence spam'; ok = @('Quarantine') }, @{ setting = 'PhishSpamAction'; what = 'phishing'; ok = @('Quarantine') }, @{ setting = 'HighConfidencePhishAction'; what = 'high-confidence phishing'; ok = @('Quarantine') }
            )
            $spamGaps = foreach ($p in $spam) {
                $issues = [System.Collections.Generic.List[string]]::new()
                $bulk = & $v $p 'BulkThreshold'
                if ($null -ne $bulk -and [int]$bulk -gt $maxBulk) { $issues.Add("bulk threshold $bulk (limit $maxBulk)") }
                $markBulk = [string](& $v $p 'MarkAsSpamBulkMail')
                if ($markBulk -and $markBulk -ne 'On') { $issues.Add('bulk mail is not marked as spam') }
                foreach ($w in $wanted) { $act = [string](& $v $p $w.setting); if ($act -and $act -notin $w.ok) { $issues.Add("$($w.what): $act") } }
                $keep = & $v $p 'QuarantineRetentionPeriod'
                if ($null -ne $keep -and [int]$keep -lt 30) { $issues.Add("quarantine kept $keep days") }
                $phishTag = [string](& $v $p 'HighConfidencePhishQuarantineTag')
                if ((& $adminOnly $phishTag) -eq $false) { $issues.Add("high-confidence phishing held under $phishTag") }
                if ((& $v $p 'PhishZapEnabled') -ne $true) { $issues.Add('zero-hour auto purge off for phishing') }
                if ((& $v $p 'SpamZapEnabled') -ne $true) { $issues.Add('zero-hour auto purge off for spam') }
                $allowedHere = @(& $v $p 'AllowedSenders' | Where-Object { $_ }).Count; $allowedDomainsHere = @(& $v $p 'AllowedSenderDomains' | Where-Object { $_ }).Count
                if ($allowedHere -gt 0) { $issues.Add((Format-PostureCount $allowedHere 'allowed sender' 'allowed senders')) }
                if ($allowedDomainsHere -gt 0) { $issues.Add((Format-PostureCount $allowedDomainsHere 'allowed sender domain' 'allowed sender domains')) }
                if ((& $v $p 'InlineSafetyTipsEnabled') -ne $true) { $issues.Add('safety tips off') }
                $asfOn = @($asf | Where-Object { [string](& $v $p $_) -eq 'On' })
                if ($asfOn.Count -gt 0) { $issues.Add("$(Format-PostureCount $asfOn.Count 'advanced spam filter option' 'advanced spam filter options') on") }
                if ($issues.Count -gt 0) { [ordered]@{ name = (& $nameOf $p); detail = ($issues -join '; ') } }
            }
            $tagUnknown = @($spam | Where-Object { $null -eq (& $adminOnly ([string](& $v $_ 'HighConfidencePhishQuarantineTag'))) }).Count -gt 0
            $facts.antiSpamPoliciesJudged = $spam.Count
            $facts.antiSpamSettingGaps = & $either ($null -ne $presetCovers -and (@($spamGaps).Count -gt 0 -or -not $tagUnknown)) @($spamGaps).Count
            if ($null -eq $facts.antiSpamSettingGaps) {
                $notEvaluated['EM-034'] = $(if ($null -eq $presetRules) { "exo-04-preset-rules-eop.json was not collected, so whether another anti-spam policy applies to anyone is not known. $again" }
                    elseif ($null -eq $presetCovers) { "Whether a preset covers everyone, so that no other anti-spam policy applies to anyone, is not known: a preset rule, or the accepted domains, do not say. $again" }
                    else { "What the quarantine policy that holds high-confidence phishing allows is not known: exo-05-quarantine-policies.json does not say. $again" })
            }
            $affected.antiSpamSettingGaps = @($spamGaps)
        }
        $allowedSenders = @(& $rows $cf | ForEach-Object {
                $policy = $_
                @(& $v $policy 'AllowedSenders') | Where-Object { $_ } | ForEach-Object {
                    # An address is saved as text, or as an object with the address in it, depending on the module's version (verify).
                    $address = $(if ($_ -is [string]) { $_ } else { $inner = & $v $_ 'Sender.Address'; if (-not $inner) { $inner = & $v $_ 'Sender' }; if (-not $inner) { $inner = & $v $_ 'Address' }; if ($inner) { $inner } else { [string]$_ } })
                    [ordered]@{ name = [string]$address; detail = "allowed in $(& $nameOf $policy)" }
                }
            })
        $facts.antiSpamAllowedSenders = & $either (& $carry (& $rows $cf) 'AllowedSenders') $allowedSenders.Count
        $affected.antiSpamAllowedSenders = $allowedSenders
    }

    # EM-035 (every tenant) and EM-036 (Defender for Office 365): what the anti-phishing policies do.
    if ($null -eq $ap) { & $missing @('EM-035', 'EM-036') 'exo-04-antiphish' }
    else {
        $own = @(& $rows $ap | Where-Object { (& $v $_ 'Enabled') -ne $false -and -not (& $isPreset $_) })
        if (-not $facts.Contains('presetEopAllUsers')) { & $missing @('EM-035') 'exo-04-preset-rules-eop' }
        else {
            $spoof = @($(if ($facts.presetEopAllUsers) { @() } else { $own }))
            if ($spoof.Count -gt 0 -and @($spoof | Where-Object { [string](& $v $_ 'AuthenticationFailAction') }).Count -eq 0) { $notEvaluated['EM-035'] = "exo-04-antiphish.json does not say what each policy does with spoofed mail. $again" }
            elseif ($null -eq $facts.presetEopAllUsers -or -not (& $carry (& $rows $ap) 'Enabled') -or (-not $facts.presetEopAllUsers -and -not (& $typed (& $rows $ap)))) { $notEvaluated['EM-035'] = "Which anti-phishing policies apply is not known: a preset rule or a policy does not say whom it covers, whether it is on, or what kind it is. $again" }
            elseif (-not (& $carry $spoof 'EnableUnauthenticatedSender', 'AuthenticationFailAction')) { $notEvaluated['EM-035'] = "An anti-phishing policy in exo-04-antiphish.json does not say what it does with spoofed mail. $again" }
            else {
                $spoofGaps = foreach ($p in $spoof) {
                    $issues = [System.Collections.Generic.List[string]]::new()
                    if ((& $v $p 'EnableUnauthenticatedSender') -eq $false) { $issues.Add('no question mark on senders that fail authentication') }
                    $act = [string](& $v $p 'AuthenticationFailAction')
                    if ($act -and $act -notin @('MoveToJmf', 'Quarantine')) { $issues.Add("spoofed mail: $act") }
                    if ($issues.Count -gt 0) { [ordered]@{ name = (& $nameOf $p); detail = ($issues -join '; ') } }
                }
                $facts.antiPhishSpoofActionGaps = @($spoofGaps).Count
                $affected.antiPhishSpoofActionGaps = @($spoofGaps)
            }
        }
        if (-not $facts.Contains('presetMdoAllUsers')) { & $missing @('EM-036') 'exo-04-preset-rules-mdo' }
        else {
            $imp = @($(if ($facts.presetMdoAllUsers) { @() } else { $own }))
            if ($imp.Count -gt 0 -and @($imp | Where-Object { $null -ne (& $v $_ 'PhishThresholdLevel') }).Count -eq 0) { $notEvaluated['EM-036'] = "exo-04-antiphish.json does not carry the Defender for Office 365 settings of the policies. $again" }
            elseif ($null -eq $facts.presetMdoAllUsers -or -not (& $carry (& $rows $ap) 'Enabled') -or (-not $facts.presetMdoAllUsers -and -not (& $typed (& $rows $ap)))) { $notEvaluated['EM-036'] = "Which anti-phishing policies apply is not known: a preset rule or a policy does not say whom it covers, whether it is on, or what kind it is. $again" }
            elseif (-not (& $carry $imp 'PhishThresholdLevel', 'EnableMailboxIntelligenceProtection', 'EnableTargetedUserProtection', 'EnableOrganizationDomainsProtection', 'EnableTargetedDomainsProtection', 'MailboxIntelligenceProtectionAction', 'TargetedUserProtectionAction', 'TargetedDomainProtectionAction', 'ExcludedSenders', 'ExcludedDomains')) { $notEvaluated['EM-036'] = "An anti-phishing policy in exo-04-antiphish.json does not carry every impersonation setting this check reads. $again" }
            else {
                $minLevel = [int]$(if ($t.ContainsKey('minPhishThresholdLevel')) { $t.minPhishThresholdLevel } else { 3 })
                $impGaps2 = foreach ($p in $imp) {
                    $issues = [System.Collections.Generic.List[string]]::new()
                    $level = & $v $p 'PhishThresholdLevel'
                    if ($null -ne $level -and [int]$level -lt $minLevel) { $issues.Add("phishing threshold $level (at least $minLevel)") }
                    if ((& $v $p 'EnableMailboxIntelligenceProtection') -eq $false) { $issues.Add('mailbox intelligence does not act on impersonation') }
                    else { $act = [string](& $v $p 'MailboxIntelligenceProtectionAction'); if ($act -and $act -notin @('MoveToJmf', 'Quarantine')) { $issues.Add("mailbox intelligence: $act") } }
                    $act = [string](& $v $p 'TargetedUserProtectionAction')
                    if ((& $v $p 'EnableTargetedUserProtection') -eq $true -and $act -and $act -ne 'Quarantine') { $issues.Add("impersonated people: $act") }
                    $act = [string](& $v $p 'TargetedDomainProtectionAction')
                    if (((& $v $p 'EnableTargetedDomainsProtection') -eq $true -or (& $v $p 'EnableOrganizationDomainsProtection') -eq $true) -and $act -and $act -ne 'Quarantine') { $issues.Add("impersonated domains: $act") }
                    $trustedSenders = @(& $v $p 'ExcludedSenders' | Where-Object { $_ }).Count; $trustedDomains = @(& $v $p 'ExcludedDomains' | Where-Object { $_ }).Count
                    if ($trustedSenders -gt 0) { $issues.Add("$(Format-PostureCount $trustedSenders 'trusted sender skips' 'trusted senders skip') impersonation protection") }
                    if ($trustedDomains -gt 0) { $issues.Add("$(Format-PostureCount $trustedDomains 'trusted domain skips' 'trusted domains skip') impersonation protection") }
                    if ($issues.Count -gt 0) { [ordered]@{ name = (& $nameOf $p); detail = ($issues -join '; ') } }
                }
                $facts.antiPhishImpersonationActionGaps = @($impGaps2).Count
                $affected.antiPhishImpersonationActionGaps = @($impGaps2)
            }
        }
    }

    # EM-037: Safe Attachments that blocks what it cannot clear and holds it for an administrator, and
    # Safe Documents with no way past the warning. The built-in protection policy is judged beside the others: it covers
    # everyone they do not. Microsoft's page (2026-08-10) has Block and AdminOnlyAccessPolicy in every column; a
    # custom quarantine policy that lets people do nothing is its equal. Zero Trust 41031 asks for the name, so it fails
    # that and is not filed here.
    # A policy that is off holds nothing, so what its quarantine policy is does not matter.
    $saBlank = @(& $rows $sa | Where-Object { (& $v $_ 'Enable') -eq $true -and -not [string](& $v $_ 'QuarantineTag') }).Count -gt 0
    if ($null -eq $sa) { & $missing @('EM-037') 'exo-05-mdo-safeattachments' }
    elseif ($null -eq $g) { & $missing @('EM-037') 'exo-05-mdo-global' }
    elseif (@(& $rows $sa).Count -eq 0) { $notEvaluated['EM-037'] = 'There is no Safe Attachments policy to judge. EM-005 comes first.' }
    elseif ($saBlank -or -not (& $carry (& $rows $sa) 'Enable', 'Action', 'IsBuiltInProtection') -or (@(& $rows $g).Count -gt 0 -and -not (& $carry @(& $rows $g | Select-Object -First 1) 'EnableSafeDocs', 'AllowSafeDocsOpen'))) { $notEvaluated['EM-037'] = "A Safe Attachments policy, or the global settings, does not carry every setting this check reads. $again" }
    else {
        $saAll = @(& $rows $sa)
        $saGaps = [System.Collections.Generic.List[object]]::new()
        if (@($saAll | Where-Object { (& $v $_ 'IsBuiltInProtection') -eq $true }).Count -eq 0) { $saGaps.Add([ordered]@{ name = 'Built-in protection'; detail = 'the built-in protection policy, which covers everyone no other policy does, is not there'; moduleLabel = $true }) }
        foreach ($p in $saAll) {
            if ((& $v $p 'Enable') -ne $true) { $saGaps.Add([ordered]@{ name = (& $nameOf $p); detail = 'the policy is off' }); continue }
            $tag = [string](& $v $p 'QuarantineTag')
            $issues = @($(if ([string](& $v $p 'Action') -ne 'Block') { "an attachment it cannot clear: $([string](& $v $p 'Action'))" }), $(if ((& $adminOnly $tag) -eq $false) { "held under $tag, which lets people act on what it holds" }) | Where-Object { $_ })
            if ($issues.Count -gt 0) { $saGaps.Add([ordered]@{ name = (& $nameOf $p); detail = ($issues -join '; ') }) }
        }
        $global = @(& $rows $g | Select-Object -First 1)
        if ($global.Count -gt 0 -and (& $v $global[0] 'EnableSafeDocs') -eq $true -and (& $v $global[0] 'AllowSafeDocsOpen') -eq $true) { $saGaps.Add([ordered]@{ name = 'Safe Documents'; detail = 'people can leave Protected View for a file Safe Documents flagged'; moduleLabel = $true }) }
        $saTagUnknown = @($saAll | Where-Object { (& $v $_ 'Enable') -eq $true -and $null -eq (& $adminOnly ([string](& $v $_ 'QuarantineTag'))) }).Count -gt 0
        $facts.safeAttachmentGaps = & $either ($saGaps.Count -gt 0 -or -not $saTagUnknown) $saGaps.Count
        if ($null -eq $facts.safeAttachmentGaps) { $notEvaluated['EM-037'] = "What the quarantine policy of a Safe Attachments policy allows is not known: exo-05-quarantine-policies.json was not collected or does not say. $again" }
        $affected.safeAttachmentGaps = $saGaps.ToArray()
    }

    # EM-038: a transport rule that sets the header telling Defender to skip Safe Attachments or Safe Links.
    if ($null -eq $tr) { & $missing @('EM-038') 'exo-03-transport-rules' }
    elseif (@(& $rows $tr).Count -gt 0 -and @(& $rows $tr | Where-Object { & $carries $_ 'SetHeaderName' }).Count -eq 0) { $notEvaluated['EM-038'] = "exo-03-transport-rules.json was collected before TenantKeep read the headers a rule sets. $again" }
    else {
        $skips = @(& $rows $tr | Where-Object { [string](& $v $_ 'State') -eq 'Enabled' -and [string](& $v $_ 'SetHeaderName') -match '(?i)^X-MS-Exchange-Organization-Skip(SafeAttachment|SafeLinks)Processing$' })
        # SetHeaderName is empty on a rule that sets no header.
        $facts.safeScanBypassRules = & $either (& $carry (& $rows $tr) 'State' -Present 'SetHeaderName') $skips.Count
        $affected.safeScanBypassRules = @($skips | ForEach-Object { [ordered]@{ name = [string](& $v $_ 'Name'); detail = "sets $([string](& $v $_ 'SetHeaderName'))" } })
    }

    # EM-049 (Zero Trust 41114): the four parts of Teams protection. A part that is off is a finding; with none off, a
    # part that does not say leaves no answer. Every Safe Links policy is judged, one whose rule is off included, as the
    # rules are not collected: stricter than Microsoft's test. It reads a tenant with no Teams protection policy, with more
    # than one, or with no built-in Safe Links policy as one to look at, so each is no answer here.
    $teamsZap = & $load 'exo-05-teams-protection'; $reporting = & $load 'exo-13-report-submission'
    if ($null -eq $g) { & $missing @('EM-049') 'exo-05-mdo-global' }
    elseif ($null -eq $sl) { & $missing @('EM-049') 'exo-05-mdo-safelinks' }
    elseif ($null -eq $teamsZap) { & $missing @('EM-049') 'exo-05-teams-protection' }
    elseif ($null -eq $reporting) { & $missing @('EM-049') 'exo-13-report-submission' }
    else {
        $one = { param($Rows, [string] $Name) if (@($Rows).Count -eq 1) { Get-PostureFlag @($Rows)[0] $Name } else { $null } }
        $slRowsAll = @(& $rows $sl); $zapRows = @(& $rows $teamsZap); $gRows = @(& $rows $g | Select-Object -First 1)
        # Each part with the row it is listed by. The parts the module names are marked moduleLabel, so a copy made to
        # share keeps their names; a policy is named by the tenant, and its row is not.
        $zapDetail = 'zero-hour auto purge is off for Teams messages'
        $parts = @(
            @{ on = (& $one $gRows 'EnableATPForSPOTeamsODB'); row = [ordered]@{ name = 'Safe Attachments for SharePoint, OneDrive and Teams'; detail = 'off in the global settings'; moduleLabel = $true } }
            @{ on = (& $one $zapRows 'ZapEnabled'); row = $(if ($zapRows.Count -eq 1) { [ordered]@{ name = (& $nameOf $zapRows[0]); detail = $zapDetail } } else { [ordered]@{ name = 'Teams protection policy'; detail = $zapDetail; moduleLabel = $true } }) }
            foreach ($p in $slRowsAll) { @{ on = (Get-PostureFlag $p 'EnableSafeLinksForTeams'); row = [ordered]@{ name = (& $nameOf $p); detail = 'Safe Links is off for Teams in this policy' } } }
            @{ on = (& $one @(& $rows $reporting) 'ReportChatMessageEnabled'); row = [ordered]@{ name = 'User reported settings'; detail = 'what people report in Teams is not sent to Microsoft'; moduleLabel = $true } }
        )
        $teamsOff = @($parts | Where-Object { $_.on -eq $false })
        $teamsKnown = @($parts | Where-Object { $null -eq $_.on }).Count -eq 0 -and (& $carry $slRowsAll 'IsBuiltInProtection') -and @($slRowsAll | Where-Object { (Get-PostureFlag $_ 'IsBuiltInProtection') -eq $true }).Count -gt 0
        $facts.teamsProtectionGaps = & $either ($teamsOff.Count -gt 0 -or $teamsKnown) $teamsOff.Count
        if ($null -eq $facts.teamsProtectionGaps) { $notEvaluated['EM-049'] = "Whether every part of Teams protection is on is not known: the Safe Links policies, the Teams protection policy, the global settings or the user reported settings do not say. $again" }
        $affected.teamsProtectionGaps = @($teamsOff | ForEach-Object { $_.row })
    }

    # EM-047 (Maester MT.1041): the roles that let people install Outlook add-ins, on the policy named Default Role
    # Assignment Policy, which Maester reads, and on the one that is the default, which new mailboxes get.
    $roleAssignments = & $load 'exo-08-role-assignment-policies'
    $appRoles = 'My Custom Apps', 'My Marketplace Apps', 'My ReadWriteMailbox Apps'
    if ($null -eq $roleAssignments) { & $missing @('EM-047') 'exo-08-role-assignment-policies' }
    else {
        $raRows = @(& $rows $roleAssignments)
        $judged = @($raRows | Where-Object { [string](& $v $_ 'Name') -eq 'Default Role Assignment Policy' -or (Get-PostureFlag $_ 'IsDefault') -eq $true })
        $raGaps = @($judged | ForEach-Object { $held = @(& $v $_ 'Roles' | Where-Object { $_ -in $appRoles }); if ($held.Count -gt 0) { [ordered]@{ name = [string](& $v $_ 'Name'); detail = "assigned $($held -join ', ')" } } })
        $affected.addInInstallPolicies = $raGaps
        if ($raGaps.Count -gt 0) { $facts.addInInstallPolicies = $raGaps.Count }
        elseif ($judged.Count -gt 0 -and (& $carry $raRows 'Name', 'IsDefault') -and (& $carry $judged 'Roles')) { $facts.addInInstallPolicies = 0 }
        else { $facts.addInInstallPolicies = $null; $notEvaluated['EM-047'] = "exo-08-role-assignment-policies.json does not say which role assignment policy is the default, or which roles it has. $again" }
    }

    # EM-048 (CISA MS.SECURITYSUITE.2.3): an anti-phishing policy that covers everyone protects every partner domain the
    # profile names, and quarantines. As ScubaGear reads it (verify: its Rego was not at hand), one policy that does is
    # enough, and it has to hold them all.
    # A policy covers everyone when it is the default one, a preset whose two rules leave nobody out (ScubaGear reads only
    # the first (verify); the second is where Defender for Office 365's part of the preset applies), or a custom one with an
    # enabled rule for every accepted domain and nothing else. Each part answers true, false or not known.
    $partners = @($OrgProfile['partnerDomains'] | Where-Object { $_ } | ForEach-Object { ([string]$_).Trim().TrimStart('@').ToLowerInvariant() } | Where-Object { $_ } | Sort-Object -Unique)
    $phishRules = & $load 'exo-04-antiphish-rules'
    if ($null -eq $ap) { & $missing @('EM-048') 'exo-04-antiphish' }
    elseif ($partners.Count -eq 0) { $notEvaluated['EM-048'] = 'The profile names no partner domains to protect. Name the suppliers and partners whose mail people act on under partnerDomains in profile.json (New-PostureProfile -PartnerDomains), and the check is judged on them.' }
    elseif (@(& $rows $ap).Count -eq 0) { $notEvaluated['EM-048'] = "exo-04-antiphish.json lists no policy, and every organisation has the default one. $again" }
    else {
        $listed = { param($o, [string] $p) @(& $v $o $p | Where-Object { $_ }) }
        $scopeLists = 'SentTo', 'SentToMemberOf', 'ExceptIfSentTo', 'ExceptIfSentToMemberOf', 'ExceptIfRecipientDomainIs'
        # A rule's list Exchange returns empty is null or an empty list (verify on a live tenant); either is nobody named.
        $presetRule = {
            param([string] $File, [string] $Tier)
            $r = & $load $File
            if ($null -eq $r) { return $null }
            $mine = @(& $rows $r | Where-Object { [string](& $v $_ 'Name') -match "(?i)^$Tier\b" -and [string](& $v $_ 'State') -eq 'Enabled' })
            if (@($mine | Where-Object { $x = $_; @(@($scopeLists) + 'RecipientDomainIs' | Where-Object { @(& $listed $x $_).Count -gt 0 }).Count -eq 0 -and (& $carry @($x) -Present (@($scopeLists) + 'RecipientDomainIs')) }).Count -gt 0) { return $true }
            if (-not (& $carry (& $rows $r) 'Name', 'State') -or -not (& $carry $mine -Present (@($scopeLists) + 'RecipientDomainIs'))) { return $null }
            return $false
        }
        # A preset that would count but for its rule naming domains, for the list of what is wrong.
        $presetByDomain = {
            param([string] $Tier)
            foreach ($f in 'exo-04-preset-rules-eop', 'exo-04-preset-rules-mdo') { if (@(& $rows (& $load $f) | Where-Object { [string](& $v $_ 'Name') -match "(?i)^$Tier\b" -and [string](& $v $_ 'State') -eq 'Enabled' -and @(& $listed $_ 'RecipientDomainIs').Count -gt 0 }).Count -gt 0) { return $true } }
            return $false
        }
        $tierOf = { param($p) if ([string](& $v $p 'RecommendedPolicyType') -in 'Standard', 'Strict') { [string](& $v $p 'RecommendedPolicyType') } else { ([string](& $v $p 'Name') -split ' ')[0] } }
        # Every part true is true, any part false is false, and otherwise it is not known.
        $every = { param([object[]] $Parts) if (@($Parts | Where-Object { $_ -eq $false -and $null -ne $_ }).Count -gt 0) { $false } elseif (@($Parts | Where-Object { $null -eq $_ }).Count -gt 0) { $null } else { $true } }
        $coversEveryone = {
            param($p)
            $isDefault = Get-PostureFlag $p 'IsDefault'
            if ($isDefault -eq $true) { return $true }
            if (& $isPreset $p) {
                $tier = & $tierOf $p
                return & $every @((& $presetRule 'exo-04-preset-rules-eop' $tier), (& $presetRule 'exo-04-preset-rules-mdo' $tier))
            }
            if ($null -eq $phishRules) { return $null }
            $name = Get-PostureText $p 'Name'
            $mine = @(& $rows $phishRules | Where-Object { [string](& $v $_ 'AntiPhishPolicy') -eq $name -and [string](& $v $_ 'State') -eq 'Enabled' })
            $answers = @($mine | ForEach-Object {
                    $rule = $_
                    $domains = @(& $listed $rule 'RecipientDomainIs' | ForEach-Object { ([string]$_).ToLowerInvariant() })
                    if (@($scopeLists | Where-Object { @(& $listed $rule $_).Count -gt 0 }).Count -gt 0) { $false }
                    elseif (-not (& $carry @($rule) -Present (@($scopeLists) + 'RecipientDomainIs')) -or $acceptedNames.Count -eq 0 -or $acceptedNames -contains '') { 'unknown' }
                    else { @($acceptedNames | Where-Object { $_ -notin $domains }).Count -eq 0 }
                })
            if (@($answers | Where-Object { $_ -is [bool] -and $_ }).Count -gt 0) { return $true }
            if ($null -eq $name -or $null -eq $isDefault -or @($answers | Where-Object { $_ -is [string] }).Count -gt 0 -or -not (& $carry (& $rows $phishRules) 'AntiPhishPolicy', 'State')) { return $null }
            return $false
        }
        $answersByPolicy = @(& $rows $ap | ForEach-Object {
                $p = $_
                $action = Get-PostureText $p 'TargetedDomainProtectionAction'
                $held = @(& $listed $p 'TargetedDomainsToProtect' | ForEach-Object { ([string]$_).ToLowerInvariant() })
                $left = @($partners | Where-Object { $_ -notin $held })
                $parts = [ordered]@{
                    on      = Get-PostureFlag $p 'EnableTargetedDomainsProtection'
                    domains = $(if (& $carry @($p) 'TargetedDomainsToProtect') { $left.Count -eq 0 } else { $null })
                    action  = $(if ($action) { $action -eq 'Quarantine' } else { $null })
                }
                $covers = & $every @((Get-PostureFlag $p 'Enabled'), (& $coversEveryone $p))
                $issues = @($(if ($parts.on -eq $false) { 'protection for named domains is off' }), $(if ($parts.domains -eq $false) { "does not name $($left -join ', ')" }), $(if ($parts.action -eq $false) { "what it catches: $action" }) | Where-Object { $_ })
                [pscustomobject]@{ policy = (& $nameOf $p); covers = $covers; answer = (& $every @($covers, $parts.on, $parts.domains, $parts.action)); issues = ($issues -join '; '); byDomain = ($covers -eq $false -and (& $isPreset $p) -and (& $presetByDomain (& $tierOf $p))) }
            })
        $facts.partnerDomains = $partners.Count
        $facts.partnerDomainsProtected = $(if (@($answersByPolicy | Where-Object { $_.answer -eq $true }).Count -gt 0) { $true } elseif (@($answersByPolicy | Where-Object { $null -eq $_.answer }).Count -gt 0) { $null } else { $false })
        if ($null -eq $facts.partnerDomainsProtected) { $notEvaluated['EM-048'] = "Whether a policy that covers everyone protects the partner domains is not known: a policy, its rule, a preset rule or the accepted domains do not say everything this check reads. $again" }
        $affected.partnerDomainGaps = @($(if ($facts.partnerDomainsProtected -eq $false) {
                    $wide = @($answersByPolicy | Where-Object { $_.covers -eq $true })
                    foreach ($x in @($answersByPolicy | Where-Object { $_.byDomain })) { [ordered]@{ name = $x.policy; detail = "left out: its preset rule names domains, so it is not taken to cover everyone$(if ($x.issues) { "; $($x.issues)" })" } }
                    if ($wide.Count -gt 0) { $wide | ForEach-Object { [ordered]@{ name = $_.policy; detail = $_.issues } } } else { [ordered]@{ name = 'Anti-phishing policies'; detail = 'none covers everyone'; moduleLabel = $true } }
                }))
    }

    # EM-050 (Maester MT.1252): an application limited to some mailboxes by Exchange RBAC for Applications that also holds,
    # for every mailbox, a permission in Entra that overlaps the one Exchange limits: the Exchange scope then does not
    # hold, since the two grants add together. As Maester 3.0.0 reads it (Test-MtExoAppRbacOverlap): an assignment that is
    # on, of an Application role, with a management scope, an administrative unit or a group, and the Microsoft Graph
    # application permission of the role's name, or the ones Microsoft's table gives the roles named otherwise. Stricter
    # than Maester in three ways: a tenant-wide grant fails whether it includes the scoped permission (Mail.ReadWrite
    # beside a scoped Mail.Read, which Maester fails) or is included in it (Mail.Read beside a scoped Mail.ReadWrite: the
    # app reads every mailbox, which the scope means it may not); Office 365 Exchange Online's full_access_as_app counts
    # too, overlapping every role (it opens every mailbox through EWS); and an Exchange application access policy takes
    # a grant off the list only where Microsoft plainly says a policy limits it. Exchange Online's other application
    # permissions (Mail.Read and the like on that API) are not counted: whether Exchange Online still honours them for
    # mailbox data has not been seen (verify), and until it is they are no evidence the scope is undone.
    # The application access policies (exo-08-app-access-policies): Microsoft's page on RBAC for Applications says they
    # limit only the grants in Entra, and New-ApplicationAccessPolicy gives the order: a DenyAccess policy keeps the app
    # from its group's members, and any RestrictAccess policy for the app leaves it only the members of the groups those
    # name. So a RestrictAccess policy for the app's application id means the grant no longer reaches every mailbox, and
    # a DenyAccess policy alone leaves every other mailbox reached. A policy limits the Graph mail, calendar, contacts and
    # mailbox settings permissions: the list Maester 3.0.0 reads ($policySupportedPermissions, the reference this check is
    # filed under), and the one Microsoft's Graph page on limiting mailbox access gave (read 2026-12-07 in its 2022 copy,
    # since that page now leads to RBAC for Applications). That page also named full_access_as_app, and
    # New-ApplicationAccessPolicy names EWS, but Get-ApplicationAccessPolicy says the feature applies only to Microsoft
    # Graph: with Microsoft's pages at odds, full_access_as_app is not taken as limited (verify). A policy for every app
    # (an app id of *) is not counted either, though Maester counts it: New-ApplicationAccessPolicy allows it in one
    # sentence, with nothing on how it is applied (verify). The detail then says such a policy was not counted, rather
    # than that none limits the app. Without the policies, a grant a policy could limit has no answer; one it cannot
    # still fails.
    $appRbac = & $load 'exo-08-app-role-assignments'
    $graphGrants = & $load '10-graph-app-permissions'
    # The application access policies by application id, read once for EM-050 and EM-051: the groups each app is
    # restricted to or denied, the apps a policy names without saying which of the two it does, and whether a policy
    # does not say which app it is for. A file read in part is still parsed, so that a restriction found in it counts;
    # $aapWhy says the rest is not known.
    $aap = & $load 'exo-08-app-access-policies'
    $aapWhy = $(if ($null -eq $aap) { 'exo-08-app-access-policies.json was not collected' } elseif (@(Get-PosturePartialEvidence -Folder $Evidence | Where-Object { [string]$_.name -eq 'exo-08-app-access-policies' }).Count -gt 0) { 'exo-08-app-access-policies.json was read in part' })
    $restricted = @{}; $denied = @{}; $rightUnsaid = @{}; $noApp = $false
    foreach ($p in @(& $rows $aap)) {
        $ids = @(@(Get-PostureValue $p 'AppId') | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | ForEach-Object { ([string]$_).ToLowerInvariant() })
        if ($ids.Count -eq 0) { $noApp = $true; continue }
        $right = Get-PostureText $p 'AccessRight'
        $group = $(if (Get-PostureText $p 'ScopeName') { Get-PostureText $p 'ScopeName' } elseif (Get-PostureText $p 'ScopeIdentity') { Get-PostureText $p 'ScopeIdentity' } else { 'a group' })
        $into = $(if ($right -eq 'RestrictAccess') { $restricted } elseif ($right -eq 'DenyAccess') { $denied } else { $rightUnsaid })
        foreach ($id in $ids) { if (-not $into.ContainsKey($id)) { $into[$id] = [System.Collections.Generic.List[string]]::new() }; $into[$id].Add($group) }
    }
    # The permissions a policy limits, as Microsoft's Graph page listed them and Maester 3.0.0 reads them (the comment above).
    $policyLimits = 'Mail.Read', 'Mail.ReadBasic', 'Mail.ReadBasic.All', 'Mail.ReadWrite', 'Mail.Send', 'MailboxSettings.Read', 'MailboxSettings.ReadWrite', 'Calendars.Read', 'Calendars.ReadWrite', 'Contacts.Read', 'Contacts.ReadWrite'
    # Why an app no policy is counted as limiting is listed: its own deny, or none for it, and a policy for every app
    # (*), restrict or deny, which neither check counts. Said so, rather than that no policy limits the app.
    $notLimitedBecause = {
        param([string] $AppId)
        $own = $(if ($AppId -and $denied.ContainsKey($AppId.ToLowerInvariant())) { @($denied[$AppId.ToLowerInvariant()] | Sort-Object -Unique) -join ', ' })
        $allRestrict = $restricted.ContainsKey('*'); $allDeny = $denied.ContainsKey('*')
        $said = $(if ($own) { "its application access policy only denies it the mailboxes in $own" } elseif ($allRestrict -or $allDeny) { 'no application access policy names it' } else { 'no application access policy limits it' })
        if ($allRestrict -and $allDeny) { $said += ', and a policy and a deny policy for every app (*) are not counted' }
        elseif ($allRestrict) { $said += ', and a policy for every app (*) is not counted' }
        elseif ($allDeny) { $said += ', and a deny policy for every app (*) is not counted as limiting it' }
        $said
    }
    if ($null -eq $appRbac) { & $missing @('EM-050') 'exo-08-app-role-assignments' }
    elseif ($null -eq $graphGrants) { $notEvaluated['EM-050'] = "10-graph-app-permissions.json was not collected, so which applications hold a Microsoft Graph permission for every mailbox is not known (Invoke-PostureCollection -Collector Entra; check errors.txt)." }
    else {
        $roleGrants = @{
            'Application MailboxFolder.Read' = @('MailboxFolder.Read.All'); 'Application MailboxFolder.ReadWrite' = @('MailboxFolder.ReadWrite.All')
            'Application MailboxItem.Read' = @('MailboxItem.Read.All'); 'Application MailboxItem.ReadWrite' = @('MailboxItem.ReadWrite.All')
            'Application MailboxItem.Export' = @('MailboxItem.Export.All'); 'Application MailboxItem.ImportExport' = @('MailboxItem.ImportExport.All')
            'Application Mail Full Access' = @('Mail.ReadWrite', 'Mail.Send')
            'Application Exchange Full Access' = @('Mail.ReadWrite', 'Mail.Send', 'MailboxSettings.ReadWrite', 'Calendars.ReadWrite', 'Contacts.ReadWrite')
        }
        # The permissions each one includes, as Maester lists them: the read and write form of the same permission.
        $includes = @{
            'Mail.ReadWrite' = @('Mail.Read', 'Mail.ReadBasic', 'Mail.ReadBasic.All'); 'Mail.Read' = @('Mail.ReadBasic', 'Mail.ReadBasic.All'); 'Mail.ReadBasic.All' = @('Mail.ReadBasic')
            'MailboxSettings.ReadWrite' = @('MailboxSettings.Read'); 'Calendars.ReadWrite' = @('Calendars.Read'); 'Contacts.ReadWrite' = @('Contacts.Read')
            'MailboxFolder.ReadWrite.All' = @('MailboxFolder.Read.All'); 'MailboxItem.ReadWrite.All' = @('MailboxItem.Read.All'); 'MailboxConfigItem.ReadWrite' = @('MailboxConfigItem.Read')
        }
        $byLower = @{}; foreach ($k in $roleGrants.get_Keys()) { $byLower[$k.ToLowerInvariant()] = $roleGrants[$k] }
        $incLower = @{}; foreach ($k in $includes.get_Keys()) { $incLower[$k.ToLowerInvariant()] = @($includes[$k] | ForEach-Object { $_.ToLowerInvariant() }) }
        $overlaps = {
            param([string] $Scoped, [string] $Held)
            $s = $Scoped.ToLowerInvariant(); $h = $Held.ToLowerInvariant()
            $s -eq $h -or ($incLower.ContainsKey($h) -and $s -in $incLower[$h]) -or ($incLower.ContainsKey($s) -and $h -in $incLower[$s])
        }
        # Each assignment: judged (on, an Application role, scoped), passed over (another role, off, or no scope, which in
        # Exchange already reaches every mailbox), or not known. Maester reads three scope properties; the fourth, an
        # organisational unit, counts when Exchange sends it with a value.
        $judged = [System.Collections.Generic.List[object]]::new(); $unknown = [System.Collections.Generic.List[string]]::new()
        $scopeProps = 'CustomResourceScope', 'RecipientAdministrativeUnitScope', 'RecipientGroupScope'
        foreach ($a in @(& $rows $appRbac)) {
            $label = $(if (Get-PostureText $a 'Name') { Get-PostureText $a 'Name' } else { 'an assignment' })
            $role = Get-PostureText $a 'Role'
            if (-not $role) { $unknown.Add("$label does not say its role"); continue }
            if ($role -notlike 'Application *') { continue }
            $on = Get-PostureFlag $a 'Enabled'
            if ($on -eq $false) { continue }
            if ($null -eq $on) { $unknown.Add("$label does not say whether it is on"); continue }
            $scope = @(@($scopeProps) + 'RecipientOrganizationalUnitScope' | ForEach-Object { Get-PostureText $a $_ } | Where-Object { $_ } | Select-Object -First 1)
            if ($scope.Count -eq 0) {
                if (@($scopeProps | Where-Object { -not (Test-PostureValuePresent $a $_) }).Count -gt 0) { $unknown.Add("$label does not say its scope") }
                continue
            }
            $app = Get-PostureText $a 'App'
            if (-not $app) { $unknown.Add("$label does not say which app holds it"); continue }
            $judged.Add(@{ label = $label; role = $role; app = $app; scope = $scope[0]; holder = (Get-PostureText $a 'RoleAssigneeName') })
        }
        # The app, by its service principal's object id as Maester reads it, or by its application id.
        $apps = @($judged | ForEach-Object { $_.app } | Sort-Object -Unique)
        $spById = $(if ($apps.Count -gt 0) { Find-PostureEvidenceRow -Folder $Evidence -Name '10-service-principals' -Key 'Id' -Value $apps } else { @{} })
        $spByAppId = $(if ($apps.Count -gt 0) { Find-PostureEvidenceRow -Folder $Evidence -Name '10-service-principals' -Key 'AppId' -Value @($apps | Where-Object { $null -eq $spById -or -not $spById.ContainsKey($_) }) } else { @{} })
        # Grants by service principal: Graph's by permission name, and Exchange Online's full_access_as_app, which opens every mailbox.
        $exoGrants = & $load '10-exchange-sharepoint-app-permissions'
        $held = @{}; $grantGaps = [System.Collections.Generic.List[string]]::new()
        $hold = { param([string] $Principal, [string] $Permission, [string] $Api) if (-not $held.ContainsKey($Principal)) { $held[$Principal] = [System.Collections.Generic.List[object]]::new() }; $held[$Principal].Add(@{ permission = $Permission; api = $Api }) }
        foreach ($g in @(& $rows $graphGrants)) {
            $who = Get-PostureText $g 'PrincipalId'; $what = Get-PostureText $g 'Permission'
            if (-not $who -or -not $what) { $grantGaps.Add('a grant in 10-graph-app-permissions.json does not say who holds it, or what'); continue }
            & $hold $who.ToLowerInvariant() $what 'Microsoft Graph'
        }
        if ($null -eq $exoGrants) { $grantGaps.Add('10-exchange-sharepoint-app-permissions.json was not collected, so the permissions on Office 365 Exchange Online were not read') }
        else {
            # An optional file read in part is this provider's to say: the engine judges only the files a check needs.
            if (@(Get-PosturePartialEvidence -Folder $Evidence | Where-Object { [string]$_.name -eq '10-exchange-sharepoint-app-permissions' }).Count -gt 0) { $grantGaps.Add('10-exchange-sharepoint-app-permissions.json was read in part') }
            foreach ($g in @(& $rows $exoGrants)) {
                $api = Get-PostureText $g 'Resource'
                if ($api -and $api -ne 'Office 365 Exchange Online') { continue }
                $who = Get-PostureText $g 'PrincipalId'; $what = Get-PostureText $g 'Permission'
                if (-not $api -or -not $who -or -not $what) { $grantGaps.Add('a grant in 10-exchange-sharepoint-app-permissions.json does not say who holds it, what, or on which API'); continue }
                # Only full_access_as_app, as the comment above the check says (verify the others live first).
                if ($what -ne 'full_access_as_app') { continue }
                & $hold $who.ToLowerInvariant() $what 'Office 365 Exchange Online'
            }
        }
        $undone = [System.Collections.Generic.List[object]]::new()
        foreach ($j in $judged) {
            $sp = $(if ($spById -and $spById.ContainsKey($j.app)) { $spById[$j.app] } elseif ($spByAppId -and $spByAppId.ContainsKey($j.app)) { $spByAppId[$j.app] })
            $spId = $(if ($sp) { Get-PostureText $sp 'Id' })
            if (-not $spId) { $unknown.Add("the app $($j.app) of $($j.label) is not among the service principals in 10-service-principals.json"); continue }
            $name = $(if (Get-PostureText $sp 'DisplayName') { Get-PostureText $sp 'DisplayName' } elseif ($j.holder) { $j.holder } else { $j.app })
            $scoped = $(if ($byLower.ContainsKey($j.role.ToLowerInvariant())) { $byLower[$j.role.ToLowerInvariant()] } else { @($j.role -replace '(?i)^Application ', '') })
            $hits = @(foreach ($g in @($(if ($held.ContainsKey($spId.ToLowerInvariant())) { $held[$spId.ToLowerInvariant()] }))) {
                    $wide = $(if ($g.api -eq 'Office 365 Exchange Online') { $true } else { @($scoped | Where-Object { & $overlaps $_ $g.permission }).Count -gt 0 })
                    if ($wide) { @{ text = "$($g.permission) on $($g.api)"; limitable = ($g.api -eq 'Microsoft Graph' -and $g.permission -in $policyLimits) } }
                })
            if ($hits.Count -eq 0) { continue }
            # Whether a policy restricts the app: yes, no, or not known (and why).
            $appId = Get-PostureText $sp 'AppId'
            $limited = $null; $why = $aapWhy
            if (-not $aapWhy) {
                if ($noApp) { $why = 'an application access policy in exo-08-app-access-policies.json does not say which app it is for' }
                elseif (-not $appId) { if ($restricted.get_Count() -eq 0 -and $rightUnsaid.get_Count() -eq 0) { $limited = $false } else { $why = "the service principal of $name in 10-service-principals.json does not say its application id, which application access policies name" } }
                elseif ($restricted.ContainsKey($appId.ToLowerInvariant())) { $limited = $true }
                elseif ($rightUnsaid.ContainsKey($appId.ToLowerInvariant())) { $why = "an application access policy for $name does not say whether it restricts or denies" }
                else { $limited = $false }
            }
            $shown = @($hits | Where-Object { $limited -eq $false -or -not $_.limitable } | ForEach-Object { $_.text } | Sort-Object -Unique)
            $open = @($hits | Where-Object { $null -eq $limited -and $_.limitable } | ForEach-Object { $_.text } | Sort-Object -Unique)
            if ($open.Count -gt 0) { $unknown.Add("whether an application access policy limits $name's $($open -join ', ') is not known: $why") }
            if ($shown.Count -eq 0) { continue }
            $because = $(if ($limited -ne $false) { 'an application access policy is not counted as limiting these' } else { & $notLimitedBecause $appId })
            $undone.Add([ordered]@{ name = "$($name): $($j.role)"; detail = "scoped to $($j.scope), and holds $($shown -join ', ') in Entra, for every mailbox; $because" })
        }
        # A grant that could not be read matters only where there is a scope it could undo.
        $gaps = @(@($unknown) + @($(if ($judged.Count -gt 0) { $grantGaps | Sort-Object -Unique })))
        $affected.appRbacScopesUndone = $undone.ToArray()
        if ($undone.Count -gt 0) {
            $facts.appRbacScopesUndone = $undone.Count
            if ($gaps.Count -gt 0) { $notes['EM-050'] = "Judged on the assignments and grants that could be read; $($gaps -join '; ')." }
        }
        elseif ($gaps.Count -gt 0) { $facts.appRbacScopesUndone = $null; $notEvaluated['EM-050'] = "No scoped app holds an overlapping permission for every mailbox among what could be read, but $($gaps -join '; '). Collect Exchange and Entra again ($(Get-PostureResumeCommand -Collector Exchange), $(Get-PostureResumeCommand -Collector Entra))." }
        elseif ($judged.Count -eq 0) { $facts.appRbacScopesUndone = $null; $notApplicable['EM-050'] = 'No app has an Exchange RBAC for Applications assignment that is on and limited to some mailboxes, so there is no scope a grant in Entra could undo.' }
        else { $facts.appRbacScopesUndone = 0 }
    }

    # EM-051 (Maester MT.1058): every app granted a Microsoft Graph mail, mailbox settings, calendar or contacts
    # application permission in Entra, which reaches every mailbox, has an Exchange application access policy that
    # restricts it. As Maester 3.0.0 reads it (Test-MtSpExchangeAppAccessPolicy): the eleven permissions of
    # $policyLimits, held by any service principal, and a RestrictAccess policy whose application id is the app's own.
    # A DenyAccess policy alone leaves every other mailbox reached, and Maester stopped counting it in 3.0; a policy
    # for every app (*) does not match the app's id in Maester's test either. An app scoped by Exchange RBAC for
    # Applications still holds the grant in Entra, which adds to the Exchange scope, so Maester fails it and so does
    # this check (decided 2026-12-08); its detail names the assignment and says Microsoft recommends RBAC for
    # Applications, where the fix is to remove the grant in Entra. The assignments only add to the detail. The grants
    # and the policies are the ones EM-050 reads above.
    if ($null -eq $graphGrants) { $notEvaluated['EM-051'] = "10-graph-app-permissions.json was not collected, so which applications hold a Microsoft Graph mail permission for every mailbox is not known (Invoke-PostureCollection -Collector Entra; check errors.txt)." }
    else {
        # Mail permissions by service principal, keyed in lower case, with the id as the file gives it.
        $mailHeld = @{}; $mailIds = @{}; $mailNames = @{}; $mailGaps = [System.Collections.Generic.List[string]]::new()
        foreach ($g in @(& $rows $graphGrants)) {
            $who = Get-PostureText $g 'PrincipalId'; $what = Get-PostureText $g 'Permission'
            if (-not $who -or -not $what) { $mailGaps.Add('a grant in 10-graph-app-permissions.json does not say who holds it, or what'); continue }
            if ($what -notin $policyLimits) { continue }
            $key = $who.ToLowerInvariant()
            if (-not $mailHeld.ContainsKey($key)) { $mailHeld[$key] = [System.Collections.Generic.List[string]]::new(); $mailIds[$key] = $who; $mailNames[$key] = Get-PostureText $g 'PrincipalDisplayName' }
            $mailHeld[$key].Add($what)
        }
        # Exchange RBAC for Applications assignments that are on and limited to some mailboxes, by the app they name (its
        # service principal's object id or its application id): words for the detail only. One with no scope already
        # reaches every mailbox in Exchange and limits nothing, so it is not named.
        $rbacFor = @{}
        foreach ($a in @(& $rows $appRbac)) {
            $role = Get-PostureText $a 'Role'; $app = Get-PostureText $a 'App'
            if (-not $role -or -not $app -or $role -notlike 'Application *' -or (Get-PostureFlag $a 'Enabled') -eq $false) { continue }
            $scope = @('CustomResourceScope', 'RecipientAdministrativeUnitScope', 'RecipientGroupScope', 'RecipientOrganizationalUnitScope' | ForEach-Object { Get-PostureText $a $_ } | Where-Object { $_ } | Select-Object -First 1)
            if ($scope.Count -eq 0) { continue }
            $words = "$role, scoped to $($scope[0])"
            $k = $app.ToLowerInvariant()
            if (-not $rbacFor.ContainsKey($k)) { $rbacFor[$k] = [System.Collections.Generic.List[string]]::new() }
            $rbacFor[$k].Add($words)
        }
        $mailSps = $(if ($mailHeld.get_Count() -gt 0) { Find-PostureEvidenceRow -Folder $Evidence -Name '10-service-principals' -Key 'Id' -Value @($mailIds.get_Values()) } else { @{} })
        $unrestricted = [System.Collections.Generic.List[object]]::new(); $mailUnknown = [System.Collections.Generic.List[string]]::new()
        foreach ($key in @($mailHeld.get_Keys())) {
            $sp = $(if ($mailSps -and $mailSps.ContainsKey($mailIds[$key])) { $mailSps[$mailIds[$key]] })
            $appId = $(if ($sp) { Get-PostureText $sp 'AppId' })
            $name = $(if ($sp -and (Get-PostureText $sp 'DisplayName')) { Get-PostureText $sp 'DisplayName' } elseif ($mailNames[$key]) { $mailNames[$key] } else { $mailIds[$key] })
            # Restricted, not restricted, or not known (and why). Without the app's id, only a tenant whose policies
            # restrict no app at all, and leave none unsaid, can be judged.
            $limited = $null; $why = $null
            if ($appId -and $restricted.ContainsKey($appId.ToLowerInvariant())) { $limited = $true }
            elseif ($aapWhy) { $why = $aapWhy }
            elseif ($noApp) { $why = 'an application access policy in exo-08-app-access-policies.json does not say which app it is for' }
            elseif (-not $appId) {
                if (@($restricted.get_Keys() | Where-Object { $_ -ne '*' }).Count -eq 0 -and $rightUnsaid.get_Count() -eq 0) { $limited = $false }
                elseif (-not $sp) { $why = "the service principal of $name is not among those in 10-service-principals.json, so its application id, which application access policies name, is not known" }
                else { $why = "the service principal of $name in 10-service-principals.json does not say its application id, which application access policies name" }
            }
            elseif ($rightUnsaid.ContainsKey($appId.ToLowerInvariant())) { $why = "an application access policy for $name does not say whether it restricts or denies" }
            else { $limited = $false }
            if ($null -eq $limited) { $mailUnknown.Add("whether an application access policy restricts $name is not known: $why"); continue }
            if ($limited) { continue }
            $perms = @($mailHeld[$key] | Sort-Object -Unique)
            $detail = "holds $($perms -join ', ') on Microsoft Graph in Entra, for every mailbox; $(& $notLimitedBecause $appId)"
            $scopes = @(@($mailIds[$key], $appId) | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() } | Where-Object { $rbacFor.ContainsKey($_) } | ForEach-Object { $rbacFor[$_] } | Sort-Object -Unique)
            if ($scopes.Count -gt 0) { $detail += ". It is also scoped by Exchange RBAC for Applications ($($scopes -join '; ')), which Microsoft recommends in place of an application access policy, but the grant in Entra adds to that scope: where the Exchange role covers what the app needs, remove the permission in Entra rather than add a policy" }
            $unrestricted.Add([ordered]@{ name = $name; detail = $detail })
        }
        # Grants read in part: an app found stays listed, but finding none says nothing of the grants not read.
        if (@(Get-PosturePartialEvidence -Folder $Evidence | Where-Object { [string]$_.name -eq '10-graph-app-permissions' }).Count -gt 0) { $mailGaps.Add('10-graph-app-permissions.json was read in part, so an app with a mail permission may be among the grants not read') }
        $mailGapsAll = @(@($mailUnknown) + @($mailGaps | Sort-Object -Unique))
        $affected.mailAppsUnrestricted = @($unrestricted | Sort-Object { $_.name })
        if ($unrestricted.Count -gt 0) {
            $facts.mailAppsUnrestricted = $unrestricted.Count
            if ($mailGapsAll.Count -gt 0) { $notes['EM-051'] = "Judged on the grants and policies that could be read; $($mailGapsAll -join '; ')." }
        }
        elseif ($mailGapsAll.Count -gt 0) { $facts.mailAppsUnrestricted = $null; $notEvaluated['EM-051'] = "No app with a mail permission is left without a restricting policy among what could be read, but $($mailGapsAll -join '; '). Collect Exchange and Entra again ($(Get-PostureResumeCommand -Collector Exchange), $(Get-PostureResumeCommand -Collector Entra))." }
        elseif ($mailHeld.get_Count() -eq 0) { $facts.mailAppsUnrestricted = $null; $notApplicable['EM-051'] = 'No app holds a Microsoft Graph mail, mailbox settings, calendar or contacts application permission, so there is no grant an application access policy would restrict.' }
        else { $facts.mailAppsUnrestricted = 0 }
    }

    # A threshold that picks a reading, set to one the provider does not know, leaves its check with no answer.
    $problems = Get-PostureThresholdProblem -Thresholds $t -Choice @{ 'EM-023' = @{ name = 'fileFilterTypes'; values = 'any', 'cisa' } }
    foreach ($id in @($problems.get_Keys())) { $notEvaluated[$id] = $problems[$id] }
    # EM-044 judged on the profile's licences, the subscription list being empty: its reason says where the answer came from.
    if ($skuEmpty -and $em044From -and $reasons.Contains('EM-044')) { $reasons['EM-044'] = "$em044From $($reasons['EM-044'])" }
    return @{ available = $true; facts = $facts; affected = $affected; affectedCounts = $affectedCounts; notEvaluated = $notEvaluated; notApplicable = $notApplicable; notes = $notes; reasons = $reasons; evidence = @('exo-01-orgconfig.json', 'dns-01-mail-records.json') }
}
