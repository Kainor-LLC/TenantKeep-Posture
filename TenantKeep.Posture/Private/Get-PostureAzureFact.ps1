# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-PostureAzureFact {
    <#
    .SYNOPSIS
        Fact provider for the azure domain (spec 4.13): tenant and subscription hygiene, Defender for Cloud plans
        and contacts, policy coverage, activity log export, resource locks, tags and orphans, and the IAM layer:
        owners, standing root rights, guests, service principals, orphaned assignments, custom roles, classic
        administrators, user assignments at resource scope, Key Vault, storage and SQL authentication, and the
        Conditional Access policy over Azure management, and the subscription policy that says whether subscriptions
        may leave the tenant or enter it.
    .DESCRIPTION
        Reads the az-* files and joins role assignments to 06-users, 07-groups and 10-service-principals when they
        are there. Thresholds read: maxOwnersPerSubscription, minTaggedPct, maxUserResourceScopeAssignments,
        maxServicePrincipalOwners. Microsoft's Azure Secure Score and assessments are facts for the report, not grades.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [string] $Evidence,
        [Parameter()] [System.Collections.IDictionary] $OrgProfile = @{},
        [Parameter()] [System.Collections.IDictionary] $Thresholds = @{},
        # For the provider's own use (below): read every subscription in a state it does not know as in this state.
        [Parameter(DontShow)] [ValidateSet('Enabled')] [string] $UnknownStateAs
    )

    $ErrorActionPreference = 'Stop'
    $t = @{ maxOwnersPerSubscription = 3; minTaggedPct = 95; maxUserResourceScopeAssignments = 10; maxServicePrincipalOwners = 0; minPolicyCompliancePct = 80; sentinelInteractiveDays = 90; sentinelTotalDays = 365 }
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
    $pct = { param([double] $n, [double] $d) if ($d -le 0) { $null } else { [Math]::Round(100.0 * $n / $d, 1) } }
    $facts = [ordered]@{}; $affected = [ordered]@{}; $notEvaluated = @{}; $notApplicable = @{}; $notes = @{}; $reasons = @{}
    $missing = { param([string[]] $Ids, [string] $File) foreach ($id in $Ids) { $notEvaluated[$id] = "$File.json was not collected (Invoke-PostureCollection -Collector Azure; check errors.txt and the Reader and Security Reader roles)." } }

    $subs = & $load 'az-01-subscriptions'
    if ($null -eq $subs) { return @{ available = $false; reason = 'No Azure evidence in the folder (Invoke-PostureCollection -Collector Azure needs a Connect-AzAccount session).' } }
    # Every Azure check stands on the subscription list: a subscription that does not say its id, its name, its state
    # or where it sits could be any of them, so nothing is judged.
    if (-not (Test-PostureRowValue @(& $rows $subs) 'SubscriptionId', 'State')) {
        return @{ available = $false; reason = "A subscription in az-01-subscriptions.json does not say its id or state. Collect Azure again ($(Get-PostureResumeCommand -Collector Azure))." }
    }
    # The states Azure Resource Manager gives a subscription (SubscriptionState: Enabled, Warned, PastDue, Disabled,
    # Deleted; the Subscriptions REST reference, verify). Only Enabled ones are judged and read in detail. One in any
    # other state may be in use or may not, so it is never left out quietly: the facts below leave it out, and are
    # worked out again with it Enabled (alternatives, at the end), where the collector did not read it in detail. An
    # answer stands only where the two agree (Invoke-PostureCheckEvaluation). That run reads a copy of the row.
    $knownStates = 'Enabled', 'Warned', 'PastDue', 'Disabled', 'Deleted'
    $oddSubs = @(& $rows $subs | Where-Object { [string](Get-PostureValue $_ 'State') -notin $knownStates })
    if ($UnknownStateAs -and $oddSubs.Count -gt 0) {
        $subs = @(foreach ($x in @(& $rows $subs)) {
                if ($x -notin $oddSubs) { $x } else { Copy-PostureRow -Row $x -Set @{ State = $UnknownStateAs } }
            })
    }
    $s = @(& $rows $subs | Where-Object { [string](Get-PostureValue $_ 'State') -eq 'Enabled' })
    $facts.subscriptions = $s.Count
    # Which subscriptions the per-subscription reads covered: the collector's DetailRead flag. Evidence from before
    # the flag read the first 200 enabled subscriptions, so up to 200 all were read; above that az-13-budgets, which
    # has one row for every subscription read, says which. The checks below that read per-subscription files judge
    # these and only these: a subscription that was never read has no contact, no export and no plan in the files,
    # and is not a finding.
    $has = { param($o, [string] $k) if ($o -is [System.Collections.IDictionary]) { $o.Contains($k) } else { $null -ne $o.PSObject.Properties[$k] } }
    $read = $s
    # DetailRead not there at all is evidence from before the flag, whose meaning is known (above): an answer of its own.
    if (@($s | Where-Object { Test-PostureValuePresent $_ 'DetailRead' -AbsentIsAnswer }).Count -gt 0) { $read = @($s | Where-Object { (& $v $_ 'DetailRead') -eq $true }) }
    elseif ($s.Count -gt 200) {
        $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($row in @(& $rows (& $load 'az-13-budgets'))) { $null = $seen.Add([string](& $v $row 'SubscriptionId')) }
        $read = @($s | Where-Object { $seen.Contains([string](Get-PostureValue $_ 'SubscriptionId')) })
    }
    $facts.subscriptionsRead = $read.Count
    # A gap that was seen is a finding, with how much was looked at. With no gap among those read and others unread,
    # there is no answer for the tenant.
    $partial = {
        param([string] $Id, [int] $Gaps, [string] $What)
        if ($read.Count -ge $s.Count) { return }
        if ($read.Count -eq 0) { $notEvaluated[$Id] = "The evidence does not say which of the $($s.Count) subscriptions were read in detail. Collect Azure again ($(Get-PostureResumeCommand -Collector Azure))."; return }
        if ($Gaps -gt 0) { $notes[$Id] = "Judged on $($read.Count) of $($s.Count) subscriptions; the other $($s.Count - $read.Count) were not read." }
        else { $notEvaluated[$Id] = "No $What among the $($read.Count) subscriptions that were read; the other $($s.Count - $read.Count) were not read (errors.txt says why), so there is no answer for the tenant yet." }
    }
    # The same rule for a list the collector reads only the first part of (Limit-PostureList), from the summary it
    # writes beside the list: Total is how many there are, and the rows are the ones read. A file from before the
    # summary was read up to $OldLimit rows, so one with fewer is whole and one with that many may have stopped there.
    # Returns whether the rows are the whole list, and the two sentences for when they are not: the note a gap or a
    # find among the rows read carries, and the reason there is no answer otherwise.
    $coverage = {
        param([object[]] $Rows, [string] $Summary, [int] $OldLimit, [string] $Noun)
        $n = @($Rows).Count
        $again = "Collect Azure again ($(Get-PostureResumeCommand -Collector Azure))."
        $sum = & $load $Summary
        # A Total that is not a number says nothing.
        $said = $(if ($null -ne $sum) { Get-PostureValue $sum 'Total' })
        $total = $(if ($null -ne $said) { $said -as [long] })
        if ($null -ne $total) {
            $t = [Math]::Max([long]$total, [long]$n)
            if ($t -le $n) { return @{ whole = $true } }
            $rest = "the other $($t - $n) were not read (TenantKeep reads the first $n)"
            return @{ whole = $false; note = "Judged on $n of $t $Noun; $rest."; noAnswer = "The $n of $t $Noun that were read do not settle it; $rest, so there is no answer for the tenant yet." }
        }
        if ($null -eq $sum -and $n -lt $OldLimit) { return @{ whole = $true } }
        $why = $(if ($null -eq $sum) { 'the file was collected before TenantKeep recorded how much it read' } else { "its summary ($Summary.json) does not say how many there are" })
        @{ whole = $false; note = "Judged on the $n $Noun in the file; $why, so there may be more. $again"; noAnswer = "The $n $Noun in the file do not settle it: $why, so there may be more and there is no answer for the tenant yet. $again" }
    }
    # A check judged on such a list: a gap seen, or what one item is enough for found, is an answer with the note;
    # anything else has no answer.
    $onCoverage = {
        param([string] $Id, [hashtable] $Cover, [bool] $Answered)
        if ($Cover.whole -or $notEvaluated.ContainsKey($Id)) { return }
        if ($Answered) { $notes[$Id] = (@($Cover.note, $notes[$Id]) | Where-Object { $_ }) -join ' ' }
        else { $notEvaluated[$Id] = $Cover.noAnswer }
    }
    $subName = @{}; foreach ($x in $s) { $subName[[string](Get-PostureValue $x 'SubscriptionId')] = [string](Get-PostureValue $x 'Name') }
    $label = { param([string] $id) $(if ($subName.ContainsKey($id)) { "$($subName[$id]) ($id)" } else { $id }) }

    # AZ-001 management group hierarchy
    $mgs = & $load 'az-01-management-groups'
    $facts.managementGroups = $(if ($null -ne $mgs) { @(& $rows $mgs).Count } else { 0 })
    $atRoot = @($s | Where-Object { (Get-PostureValue $_ 'AtTenantRoot') -eq $true })
    # A subscription that does not say whether it sits at the root could.
    $facts.subscriptionsAtTenantRoot = $(if (Test-PostureRowValue $s 'AtTenantRoot') { $atRoot.Count } else { $null })
    $affected.subscriptionsAtTenantRoot = @($atRoot | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'Name'); detail = 'sits directly under the tenant root group' } })

    # AZ-002 MCSB assigned, AZ-008 policy coverage
    $pol = & $load 'az-03-policy-assignments'
    if ($null -eq $pol) { & $missing @('AZ-002', 'AZ-008') 'az-03-policy-assignments' }
    else {
        $p = @(& $rows $pol)
        # An assignment that does not say its scope or whether it is the benchmark could be either.
        $polKnown = (Test-PostureRowValue $p 'Scope', 'IsMcsb') -and (Test-PostureRowPresent $s 'ManagementGroupNames')
        # An assignment covers a subscription at root scope, at the subscription itself, or at a management group in
        # the subscription's ancestor chain. The assignments are indexed by scope once, the benchmark apart from the
        # rest, so each subscription is a few lookups rather than a pass over every assignment.
        $atScope = @{ mcsb = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase); other = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase) }
        foreach ($assignment in $p) {
            $scope = [string](Get-PostureValue $assignment 'Scope')
            $benchmark = $(if ((Get-PostureValue $assignment 'IsMcsb') -eq $true) { 'mcsb' } else { 'other' })
            $at = $(if ($scope -eq '/') { 'root' } elseif ($scope -match '^/subscriptions/([^/]*)/?$') { "sub|$($Matches[1])" } elseif ($scope -match '^/providers/Microsoft\.Management/managementGroups/([^/]+)/?$') { "mg|$($Matches[1])" })
            if ($at) { $null = $atScope[$benchmark].Add($at) }
        }
        $covered = {
            param([string] $Kind, $sub)
            $set = $atScope[$Kind]
            if ($set.Contains('root') -or $set.Contains("sub|$([string](Get-PostureValue $sub 'SubscriptionId'))")) { return $true }
            foreach ($mg in @(Get-PostureValue $sub 'ManagementGroupNames')) { if ($set.Contains("mg|$([string]$mg)")) { return $true } }
            $false
        }
        $noMcsb = @($s | Where-Object { -not (& $covered 'mcsb' $_) })
        $facts.subscriptionsWithoutMcsb = $(if ($polKnown) { $noMcsb.Count } else { $null })
        $affected.subscriptionsWithoutMcsb = @($noMcsb | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'Name'); detail = 'no Microsoft cloud security benchmark assignment at subscription, management group or root scope' } })
        $noPolicy = @($s | Where-Object { -not (& $covered 'other' $_) })
        $facts.subscriptionsWithoutOwnPolicy = $(if ($polKnown) { $noPolicy.Count } else { $null })
        $affected.subscriptionsWithoutOwnPolicy = @($noPolicy | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'Name'); detail = 'no policy assignment beyond the benchmark' } })
    }

    # AZ-003 Defender plans where the resource types exist, AZ-004 Defender CSPM
    $pricing = & $load 'az-02-defender-pricings'; $byType = & $load 'az-06-resources-by-type'
    if ($null -eq $pricing) { & $missing @('AZ-003', 'AZ-004') 'az-02-defender-pricings' }
    else {
        $pr = @(& $rows $pricing)
        # (verify) plan names as the pricings API spells them
        $planFor = [ordered]@{ VirtualMachines = 'microsoft.compute/virtualmachines'; StorageAccounts = 'microsoft.storage/storageaccounts'; KeyVaults = 'microsoft.keyvault/vaults'; SqlServers = 'microsoft.sql/servers'; Containers = 'microsoft.containerservice/managedclusters'; AppServices = 'microsoft.web/sites'; Api = 'microsoft.apimanagement/service' }
        # Resource types and plan tiers by subscription, built once: asked per subscription from the lists themselves
        # this took minutes on a tenant of 1,500 subscriptions.
        $typesBySub = @{}
        foreach ($row in @(& $rows $byType)) { $k = [string](Get-PostureValue $row 'SubscriptionId'); if (-not $typesBySub.ContainsKey($k)) { $typesBySub[$k] = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase) }; $null = $typesBySub[$k].Add([string](Get-PostureValue $row 'Type')) }
        $tiersBySubPlan = @{}
        foreach ($row in $pr) { $k = "$([string](Get-PostureValue $row 'SubscriptionId'))|$([string](Get-PostureValue $row 'Plan'))"; if (-not $tiersBySubPlan.ContainsKey($k)) { $tiersBySubPlan[$k] = [System.Collections.Generic.List[string]]::new() }; $tiersBySubPlan[$k].Add([string](Get-PostureValue $row 'Tier')) }
        $gaps = [System.Collections.Generic.List[object]]::new()
        foreach ($sub in $read) {
            $id = [string](Get-PostureValue $sub 'SubscriptionId')
            $types = $typesBySub[$id]
            foreach ($plan in $planFor.Keys) {
                if (-not $types -or -not $types.Contains($planFor[$plan])) { continue }
                $tier = @($(if ($tiersBySubPlan.ContainsKey("$id|$plan")) { $tiersBySubPlan["$id|$plan"] }))
                if ($tier -notcontains 'Standard') { $gaps.Add([ordered]@{ name = "$(& $label $id): $plan"; detail = "resources of that type exist and the plan is $(if ($tier.Count -gt 0) { $tier[0] } else { 'absent' })" }) }
            }
            $arm = @($(if ($tiersBySubPlan.ContainsKey("$id|Arm")) { $tiersBySubPlan["$id|Arm"] }))
            if ($arm -notcontains 'Standard') { $gaps.Add([ordered]@{ name = "$(& $label $id): Arm"; detail = 'Defender for Resource Manager off' }) }
        }
        # A plan or a resource row that does not say its subscription, plan, tier or type could be the one asked for.
        $plansKnown = (Test-PostureRowValue $pr 'SubscriptionId', 'Plan', 'Tier') -and (Test-PostureRowValue @(& $rows $byType) 'SubscriptionId', 'Type')
        $facts.defenderPlanGaps = $(if ($plansKnown) { $gaps.Count } else { $null })
        $affected.defenderPlanGaps = @($gaps)
        if ($plansKnown) { & $partial 'AZ-003' $gaps.Count 'Defender plan gap' }
        # AZ-004 asks for the plan on one subscription. Not on, with every enabled subscription read and every plan row
        # saying its subscription, plan and tier, is the plan not bought: a gap, as AZ-051 and AZ-003 count a plan that
        # is off. With no enabled subscription there is nothing to put it on.
        $facts.defenderCspmSubscriptions = @($pr | Where-Object { [string](Get-PostureValue $_ 'Plan') -eq 'CloudPosture' -and [string](Get-PostureValue $_ 'Tier') -eq 'Standard' } | ForEach-Object { (Get-PostureValue $_ 'SubscriptionId') } | Sort-Object -Unique).Count
        if ($facts.defenderCspmSubscriptions -eq 0) {
            if ($s.Count -eq 0) { $notApplicable['AZ-004'] = 'No enabled subscription.' }
            elseif ($read.Count -lt $s.Count) { $notEvaluated['AZ-004'] = "Defender CSPM is on none of the $($read.Count) subscriptions that were read; the other $($s.Count - $read.Count) were not read." }
            elseif (-not (Test-PostureRowValue $pr 'SubscriptionId', 'Plan', 'Tier')) { $facts.defenderCspmSubscriptions = $null; $notEvaluated['AZ-004'] = "Defender CSPM is on none of the subscriptions, but a row of az-02-defender-pricings.json does not say its subscription, plan or tier. Collect Azure again ($(Get-PostureResumeCommand -Collector Azure))." }
        }

        # AZ-051 Defender CSPM on every subscription that was read: a plan row that is not Standard, or no row for the
        # plan at all, is a gap. A plan row that does not say its subscription, plan or tier could be the one asked for.
        $pricingKnown = Test-PostureRowValue $pr 'SubscriptionId', 'Plan', 'Tier'
        # The tier of a plan on a subscription, the first the list gives, or 'absent' when it names none.
        $tierOf = { param([string] $Sub, [string] $Plan) $(if ($tiersBySubPlan.ContainsKey("$Sub|$Plan")) { $tiersBySubPlan["$Sub|$Plan"][0] } else { 'absent' }) }
        $isOn = { param([string] $Sub, [string] $Plan) $tiersBySubPlan.ContainsKey("$Sub|$Plan") -and $tiersBySubPlan["$Sub|$Plan"] -contains 'Standard' }
        $noCspm = @($read | Where-Object { -not (& $isOn ([string](Get-PostureValue $_ 'SubscriptionId')) 'CloudPosture') })
        $facts.subscriptionsWithoutDefenderCspm = $(if ($pricingKnown) { $noCspm.Count } else { $null })
        $affected.subscriptionsWithoutDefenderCspm = @($noCspm | ForEach-Object { $cspmSub = [string](Get-PostureValue $_ 'SubscriptionId'); [ordered]@{ name = (& $label $cspmSub); detail = "Defender CSPM is $(& $tierOf $cspmSub 'CloudPosture')" } })
        if ($pricingKnown) { & $partial 'AZ-051' $noCspm.Count 'subscription without Defender CSPM' }
        if ($s.Count -eq 0) { $notApplicable['AZ-051'] = 'No enabled subscription.' }

        # AZ-052 Defender for AI Services (the pricings API's AI plan, verify) on every subscription that was read and
        # holds an Azure OpenAI or AI Services account, the two kinds Microsoft's test counts. Other kinds (Speech,
        # Translator, Document Intelligence) are not asked for. Without the count by kind, from a collection before it,
        # or with a row that does not say its subscription or kind, there is no answer: the type count cannot tell the
        # kinds apart. Microsoft's test also counts subscriptions that are not Enabled (Warned, PastDue); this judges
        # the Enabled ones that were read, and the collector reads no plans for the others. So a subscription that is
        # not Enabled and holds such an account leaves AZ-052 with no answer, naming it and its state; a gap seen on
        # an Enabled one still fails, with the same sentence as a note. One the subscription list does not name, or
        # whose row has no state, counts as not Enabled.
        $aiKinds = & $load 'az-06-ai-accounts-by-kind'
        $aiCount = @{}; $aiByKind = $null
        if ($null -eq $aiKinds) { $facts.defenderAiGaps = $null; & $missing @('AZ-052') 'az-06-ai-accounts-by-kind' }
        else {
            $kindRows = @(& $rows $aiKinds)
            $aiByKind = [ordered]@{}
            foreach ($row in $kindRows) { $kind = [string](Get-PostureValue $row 'Kind'); if (-not $kind) { $kind = 'Kind not said' }; $n = Get-PostureNumber $row 'Count'; $aiByKind[$kind] = $(if ($null -eq $n -or ($aiByKind.Contains($kind) -and $null -eq $aiByKind[$kind])) { $null } else { $n + $(if ($aiByKind.Contains($kind)) { $aiByKind[$kind] } else { 0 }) }) }
            $stateOf = @{}; foreach ($x in @(& $rows $subs)) { $stateOf[[string](Get-PostureValue $x 'SubscriptionId')] = $x }
            $notEnabledAi = [System.Collections.Generic.List[string]]::new()
            foreach ($row in $kindRows) {
                if ([string](Get-PostureValue $row 'Kind') -notin 'OpenAI', 'AIServices') { continue }
                $k = [string](Get-PostureValue $row 'SubscriptionId')
                # A subscription the list does not name, or whose row does not say its state, is not known to be
                # Enabled, so it is treated as one that is not: its plans were not read.
                $state = $(if ($stateOf.ContainsKey($k)) { [string](Get-PostureValue $stateOf[$k] 'State') })
                $subLabel = $(if (-not $stateOf.ContainsKey($k)) { "$k, not in az-01-subscriptions" } elseif ($state) { "$([string](Get-PostureValue $stateOf[$k] 'Name')) ($k), $state" } else { "$([string](Get-PostureValue $stateOf[$k] 'Name')) ($k), state not given" })
                if ($k -and $state -ne 'Enabled' -and -not $notEnabledAi.Contains($subLabel)) { $notEnabledAi.Add($subLabel) }
                # A row without a count leaves the fact unknown (aiKnown below); it is added here as none.
                $accounts = (Get-PostureValue $row 'Count') -as [long]
                if ($null -eq $accounts) { $accounts = [long]0 }
                $aiCount[$k] = [long]$(if ($aiCount.ContainsKey($k)) { $aiCount[$k] } else { 0 }) + $accounts
            }
            $aiSubs = @($read | Where-Object { $aiCount.ContainsKey([string](Get-PostureValue $_ 'SubscriptionId')) })
            $noAi = @($aiSubs | Where-Object { -not (& $isOn ([string](Get-PostureValue $_ 'SubscriptionId')) 'AI') })
            $aiKnown = $pricingKnown -and (Test-PostureRowValue $kindRows 'SubscriptionId', 'Kind', 'Count')
            $facts.defenderAiGaps = $(if ($aiKnown) { $noAi.Count } else { $null })
            $affected.defenderAiGaps = @($noAi | ForEach-Object { $aiSub = [string](Get-PostureValue $_ 'SubscriptionId'); [ordered]@{ name = (& $label $aiSub); detail = "$($aiCount[$aiSub]) Azure OpenAI or AI Services account$(if ($aiCount[$aiSub] -ne 1) { 's' }), and Defender for AI Services is $(& $tierOf $aiSub 'AI')" } })
            if ($aiKnown) {
                & $partial 'AZ-052' $noAi.Count 'subscription with an Azure OpenAI or AI Services account and without Defender for AI Services'
                if ($notEnabledAi.Count -gt 0 -and -not $notEvaluated.ContainsKey('AZ-052')) {
                    $unread = "Microsoft's test also counts subscriptions that are not Enabled, and TenantKeep does not read their Defender plans. Not Enabled, or not known to be, and holding an Azure OpenAI or AI Services account: $($notEnabledAi -join '; ')."
                    if ($noAi.Count -gt 0) { $notes['AZ-052'] = (@($notes['AZ-052'], $unread) | Where-Object { $_ }) -join ' ' }
                    else { $notEvaluated['AZ-052'] = "$unread So there is no answer for the tenant." }
                }
                elseif ($aiSubs.Count -eq 0 -and -not $notEvaluated.ContainsKey('AZ-052')) { $notApplicable['AZ-052'] = 'No subscription that was read holds an Azure OpenAI or AI Services account.' }
            }
        }
        # The plans counted, for the chart, from the lists this pass already holds. A plan row that does not say its
        # subscription or plan could be any, so a plan with no row is then not known to be off.
        # A subscription by its name, as the secure score chart has it; its id with it only where two have one name.
        $plainName = { param([string] $id) $n = [string]$(if ($subName.ContainsKey($id)) { $subName[$id] }); if (-not $n) { $id } elseif (@($subName.get_Values() | Where-Object { $_ -eq $n }).Count -gt 1) { "$n ($id)" } else { $n } }
        $facts.defenderPlanTally = Get-PostureDefenderPlanTally -Subscription $s -Read $read -All @(& $rows $subs) -Tier $tiersBySubPlan -Type $typesBySub -PlanType $planFor -AiCount $aiCount -AiKind $aiByKind -Label $plainName `
            -PlanKnown (Test-PostureRowValue $pr 'SubscriptionId', 'Plan') -TypeKnown ($null -ne $byType -and (Test-PostureRowValue @(& $rows $byType) 'SubscriptionId', 'Type')) -AiKnown ($null -ne $aiKinds -and (Test-PostureRowValue @(& $rows $aiKinds) 'SubscriptionId', 'Kind', 'Count'))
    }

    # AZ-005 security contacts
    $contacts = & $load 'az-02-security-contacts'
    if ($null -eq $contacts) { & $missing @('AZ-005') 'az-02-security-contacts' }
    else {
        $c = @(& $rows $contacts)
        # The subscriptions that have a working contact, as a set: one pass over the contacts, one over the subscriptions.
        $withContact = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($row in $c) { if ((Get-PostureValue $row 'Emails') -and [string](Get-PostureValue $row 'AlertState') -ne 'Off' -and (Get-PostureValue $row 'IsEnabled') -ne $false) { $null = $withContact.Add([string](Get-PostureValue $row 'SubscriptionId')) } }
        $noContact = @($read | Where-Object { -not $withContact.Contains([string](Get-PostureValue $_ 'SubscriptionId')) })
        # The emails are empty on a contact with none; a contact that does not carry them, its subscription or its state cannot say.
        $facts.subscriptionsWithoutSecurityContact = $(if ((Test-PostureRowValue $c 'SubscriptionId') -and (Test-PostureRowPresent $c 'Emails', 'AlertState', 'IsEnabled')) { $noContact.Count } else { $null })
        $affected.subscriptionsWithoutSecurityContact = @($noContact | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'Name'); detail = 'no security contact with alert notifications on' } })
        if ($null -ne $facts.subscriptionsWithoutSecurityContact) { & $partial 'AZ-005' $noContact.Count 'subscription without a security contact' }
    }

    # AZ-006 activity log export
    $exports = & $load 'az-04-activity-log-exports'
    if ($null -eq $exports) { & $missing @('AZ-006') 'az-04-activity-log-exports' }
    else {
        $e = @(& $rows $exports)
        $withExport = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($row in $e) { if (((Get-PostureValue $row 'WorkspaceId') -or (Get-PostureValue $row 'EventHub')) -and [int](Get-PostureValue $row 'Categories') -gt 0) { $null = $withExport.Add([string](Get-PostureValue $row 'SubscriptionId')) } }
        $noExport = @($read | Where-Object { -not $withExport.Contains([string](Get-PostureValue $_ 'SubscriptionId')) })
        $facts.subscriptionsWithoutActivityLogExport = $(if ((Test-PostureRowValue $e 'SubscriptionId', 'Categories') -and (Test-PostureRowPresent $e 'WorkspaceId', 'EventHub')) { $noExport.Count } else { $null })
        $affected.subscriptionsWithoutActivityLogExport = @($noExport | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'Name'); detail = 'no diagnostic setting sends the activity log to a workspace or event hub' } })
        if ($null -ne $facts.subscriptionsWithoutActivityLogExport) { & $partial 'AZ-006' $noExport.Count 'subscription without an activity log export' }
    }

    # AZ-007 locks on vaults, AZ-009 tags, AZ-010 orphans
    $locks = & $load 'az-06-management-locks'; $vaults = & $load 'az-06-vaults'
    if ($null -eq $vaults) { & $missing @('AZ-007') 'az-06-vaults' }
    elseif ($null -eq $locks) { $notEvaluated['AZ-007'] = "az-06-management-locks.json was not collected. Before 0.4.1 the locks were asked of Resource Graph, which does not list them. Collect Azure again ($(Get-PostureResumeCommand -Collector Azure))." }
    else {
        $lockScopes = @(& $rows $locks | Where-Object { [string](Get-PostureValue $_ 'Level') -in 'CanNotDelete', 'ReadOnly' } | ForEach-Object { ([string](Get-PostureValue $_ 'LockedScope')).ToLowerInvariant() })
        # A read-only lock stops a deletion too (Management Locks, 2026-10-23). The locks are read of the enabled
        # subscriptions; a vault in another one is not judged.
        $inEnabled = { param($x) [string](Get-PostureValue $x 'Id') -match '^/subscriptions/([^/]+)/' -and $subName.ContainsKey($Matches[1]) }
        $judged = @(& $rows $vaults | Where-Object { & $inEnabled $_ })
        # A lock covers its own scope and what is under it: the scope itself, or the scope and a slash. Without the slash
        # a lock on resource group "app" would count for a vault in "app2".
        $unlocked = @($judged | Where-Object { $id = ([string](Get-PostureValue $_ 'Id')).ToLowerInvariant(); @($lockScopes | Where-Object { $scope = $_.TrimEnd('/'); $scope -and ($id -eq $scope -or $id.StartsWith("$scope/")) }).Count -eq 0 })
        $facts.vaults = @(& $rows $vaults).Count
        $facts.vaultsWithoutDeleteLock = $(if ((Test-PostureRowValue @(& $rows $vaults) 'Id') -and (Test-PostureRowValue @(& $rows $locks) 'Level', 'LockedScope')) { $unlocked.Count } else { $null })
        $affected.vaultsWithoutDeleteLock = @($unlocked | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'Name'); detail = "$((Get-PostureValue $_ 'Type')) with no delete or read-only lock at any scope" } })
        $apart = @(& $rows $vaults).Count - $judged.Count
        if ($judged.Count -eq 0 -and $apart -gt 0 -and $null -ne $facts.vaultsWithoutDeleteLock) { $notEvaluated['AZ-007'] = "Every vault ($apart) is in a subscription that is not enabled, where the locks are not read." }
        elseif ($apart -gt 0 -and $null -ne $facts.vaultsWithoutDeleteLock) { $notes['AZ-007'] = "$(Format-PostureCount $apart 'vault in a subscription that is not enabled was' 'vaults in a subscription that is not enabled were') not judged." }
    }
    $summary = & $load 'az-06-resources-summary'
    if ($null -eq $summary) { & $missing @('AZ-009', 'AZ-010') 'az-06-resources-summary' }
    else {
        $facts.resources = Get-PostureNumber $summary 'Resources'
        $tagged = Get-PostureNumber $summary 'TaggedOwnerAndEnvironment'
        $facts.taggedPct = $(if ($null -ne $tagged -and $null -ne $facts.resources) { & $pct $tagged $facts.resources } else { $null })
        if ($facts.resources -eq 0) { $notEvaluated['AZ-009'] = 'No resources in the subscriptions.'; $notEvaluated['AZ-010'] = 'No resources in the subscriptions.' }
        elseif ($null -eq $facts.resources) { foreach ($id in 'AZ-009', 'AZ-010') { $notEvaluated[$id] = 'az-06-resources-summary.json does not say how many resources there are.' } }
        $orphans = @(@(@('Unattached disks', [int](& $v $summary 'UnattachedDisks')), @('Unused public IPs', [int](& $v $summary 'UnusedPublicIps')), @('NICs without a VM', [int](& $v $summary 'NicsWithoutVm')), @('Empty resource groups', [int](& $v $summary 'EmptyResourceGroups'))) | Where-Object { $_[1] -gt 0 } | ForEach-Object { [ordered]@{ name = $_[0]; detail = "$($_[1])" } })
        $facts.orphanedResources = $(if (Test-PostureRowValue $summary 'UnattachedDisks', 'UnusedPublicIps', 'NicsWithoutVm', 'EmptyResourceGroups') { [int](@($orphans | ForEach-Object { [int]$_.detail }) + 0 | Measure-Object -Sum).Sum } else { $null })
        $affected.orphanedResources = $orphans
    }

    # IAM: role assignments joined to the identity evidence
    $ra = & $load 'az-05-role-assignments'
    if ($null -eq $ra) { & $missing @('AZ-011', 'AZ-012', 'AZ-013', 'AZ-014', 'AZ-015', 'AZ-018') 'az-05-role-assignments' }
    else {
        $a = @(& $rows $ra)
        # The assignments at the root and at management groups, as Resource Manager lists them above each subscription;
        # Resource Graph may leave them out. Without that list an owner or an administrator seen still fails its check,
        # and finding none is no answer.
        $above = & $load 'az-05-role-assignments-inherited'
        if ($null -ne $above) {
            $listedAbove = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($x in @(& $rows $above)) { $null = $listedAbove.Add(([string](Get-PostureValue $x 'Id') -split '/')[-1]) }
            $a = @(@($a | Where-Object { -not $listedAbove.Contains(([string](Get-PostureValue $_ 'Id') -split '/')[-1]) }) + @(& $rows $above))
        }
        $aboveRead = $null -ne $above -and 'az-05-role-assignments-inherited' -notin @(Get-PosturePartialEvidence -Folder $Evidence | ForEach-Object { [string]$_.name })
        # An assignment that does not say who holds it, which role, how or where, could be any of them. SubscriptionId
        # is empty on one at the root or a management group. The id is what tells one listed twice from two.
        $raKnown = (Test-PostureRowValue $a 'Id', 'PrincipalId', 'PrincipalType', 'RoleName', 'ScopeLevel', 'Scope') -and (Test-PostureRowPresent $a 'SubscriptionId')
        if (-not $raKnown) { foreach ($id in 'AZ-011', 'AZ-012', 'AZ-013', 'AZ-014', 'AZ-015', 'AZ-018') { $notEvaluated[$id] = "A role assignment in az-05-role-assignments.json does not say who holds it, which role, or at what scope. Collect Azure again ($(Get-PostureResumeCommand -Collector Azure))." } }
        # Only the principals the assignments name, read a row at a time from each list, not every user, group and app.
        $principalIds = @($a | ForEach-Object { [string](Get-PostureValue $_ 'PrincipalId') } | Sort-Object -Unique)
        $users = Find-PostureEvidenceRow -Folder $Evidence -Name '06-users' -Key 'Id' -Value $principalIds
        $groups = Find-PostureEvidenceRow -Folder $Evidence -Name '07-groups' -Key 'Id' -Value $principalIds
        $sps = Find-PostureEvidenceRow -Folder $Evidence -Name '10-service-principals' -Key 'Id' -Value $principalIds
        $userById = $(if ($null -ne $users) { $users } else { @{} })
        $groupIds = $(if ($null -ne $groups) { $groups } else { @{} })
        $spById = $(if ($null -ne $sps) { $sps } else { @{} })
        $who = { param($x) $id = [string](Get-PostureValue $x 'PrincipalId'); if ($userById.ContainsKey($id)) { [string](Get-PostureValue $userById[$id] 'UserPrincipalName') } elseif ($spById.ContainsKey($id)) { [string](Get-PostureValue $spById[$id] 'DisplayName') } elseif ($groupIds.ContainsKey($id)) { [string](Get-PostureValue $groupIds[$id] 'DisplayName') } else { "$((Get-PostureValue $x 'PrincipalType')) $id" } }

        # AZ-011 owners per subscription (direct plus inherited from management group and root)
        $owners = @($a | Where-Object { [string](Get-PostureValue $_ 'RoleName') -eq 'Owner' })
        $overLimit = @(); $syncedOwners = @()
        # Owners by subscription, built once; the ones at the root or a management group apply to every subscription.
        $inheritedOwners = @($owners | Where-Object { [string](Get-PostureValue $_ 'ScopeLevel') -in @('root', 'managementGroup') })
        $ownersBySub = @{}
        foreach ($o in $owners) { if ([string](Get-PostureValue $o 'ScopeLevel') -ne 'subscription') { continue }; $k = [string](Get-PostureValue $o 'SubscriptionId'); if (-not $ownersBySub.ContainsKey($k)) { $ownersBySub[$k] = [System.Collections.Generic.List[object]]::new() }; $ownersBySub[$k].Add($o) }
        foreach ($sub in $s) {
            $mine = @(@($(if ($ownersBySub.ContainsKey([string](Get-PostureValue $sub 'SubscriptionId'))) { $ownersBySub[[string](Get-PostureValue $sub 'SubscriptionId')] })) + @($inheritedOwners))
            $principals = @($mine | ForEach-Object { (Get-PostureValue $_ 'PrincipalId') } | Sort-Object -Unique)
            if ($principals.Count -gt [int]$t.maxOwnersPerSubscription) { $overLimit += , [ordered]@{ name = [string](Get-PostureValue $sub 'Name'); detail = "$($principals.Count) owners (limit $($t.maxOwnersPerSubscription)): $(@($mine | ForEach-Object { & $who $_ } | Sort-Object -Unique) -join ', ')" } }
            foreach ($o in $mine) { $u = $userById[[string](Get-PostureValue $o 'PrincipalId')]; if ($u -and (Get-PostureValue $u 'OnPremisesSyncEnabled') -eq $true) { $syncedOwners += , [ordered]@{ name = [string](Get-PostureValue $u 'UserPrincipalName'); detail = "Owner on $((Get-PostureValue $sub 'Name')), synced from on-premises AD" } } }
        }
        $facts.subscriptionsOverOwnerLimit = $(if ($aboveRead -or $overLimit.Count -gt 0) { $overLimit.Count } else { $null })
        # Unknown without the user list: an owner cannot be told synced from cloud-only.
        $facts.syncedOwners = $(if ($null -eq $users) { $null } else { @($syncedOwners | ForEach-Object { $_.name } | Sort-Object -Unique).Count })
        $affected.ownerProblems = @($overLimit + $syncedOwners)

        # AZ-012 standing Owner, User Access Administrator or Role Based Access Control Administrator at root or management
        # group: the three that can hand out any role. The last with a condition is the constrained delegation Microsoft
        # recommends, and is not counted; whether there is a condition is not known from a row that does not say.
        $high = @($a | Where-Object { [string](Get-PostureValue $_ 'ScopeLevel') -in @('root', 'managementGroup') })
        $rbacAdmins = @($high | Where-Object { [string](Get-PostureValue $_ 'RoleName') -eq 'Role Based Access Control Administrator' })
        $standing = @(@($high | Where-Object { [string](Get-PostureValue $_ 'RoleName') -in @('Owner', 'User Access Administrator') }) + @($rbacAdmins | Where-Object { (Get-PostureFlag $_ 'Conditional') -eq $false }))
        $conditionUnsaid = @($rbacAdmins | Where-Object { $null -eq (Get-PostureFlag $_ 'Conditional') }).Count
        $facts.standingRootOrMgAdmins = $(if ($standing.Count -gt 0 -or ($aboveRead -and $conditionUnsaid -eq 0)) { $standing.Count } else { $null })
        $whyAbove = "The role assignments above the subscriptions were not all read (az-05-role-assignments-inherited.json; errors.txt says why, and evidence from before 0.4.1 does not have it)"
        # The same for a check that counts assignments at any scope: what was found stands, finding none is no answer.
        $judgedWithoutAbove = {
            param([string] $Id, [string] $Fact, [int] $Limit)
            if (-not $raKnown -or $aboveRead -or $notEvaluated.ContainsKey($Id)) { return }
            if ($facts[$Fact] -gt $Limit) { $notes[$Id] = "$whyAbove, so there may be more." }
            else { $facts[$Fact] = $null; $notEvaluated[$Id] = "Nothing wrong was found among the assignments that were read. $whyAbove, so there is no answer. Collect Azure again ($(Get-PostureResumeCommand -Collector Azure))." }
        }
        if ($raKnown -and -not $aboveRead) {
            if ($standing.Count -eq 0) { $notEvaluated['AZ-012'] = "No such assignment was found. $whyAbove, so there is no answer. Collect Azure again ($(Get-PostureResumeCommand -Collector Azure))." } else { $notes['AZ-012'] = "$whyAbove, so there may be more." }
            if ($overLimit.Count -eq 0 -and $syncedOwners.Count -eq 0) { $notEvaluated['AZ-011'] = "Nothing wrong was found among the owners that were read. $whyAbove, so there is no answer. Collect Azure again ($(Get-PostureResumeCommand -Collector Azure))." } else { $notes['AZ-011'] = "$whyAbove, so there may be more owners." }
        }
        elseif ($raKnown -and $standing.Count -eq 0 -and $conditionUnsaid -gt 0) { $notEvaluated['AZ-012'] = "$(Format-PostureCount $conditionUnsaid 'Role Based Access Control Administrator assignment does not say whether a condition limits it' 'Role Based Access Control Administrator assignments do not say whether a condition limits them'). Collect Azure again ($(Get-PostureResumeCommand -Collector Azure))." }
        $affected.standingRootOrMgAdmins = @($standing | ForEach-Object { [ordered]@{ name = (& $who $_); detail = "$((Get-PostureValue $_ 'RoleName')) at $((Get-PostureValue $_ 'Scope'))" } })

        # AZ-013 guests, AZ-014 service principals with Owner or Contributor, AZ-015 orphaned, AZ-018 users at resource scope
        if ($null -eq $users) { $notEvaluated['AZ-013'] = '06-users.json was not collected; guests cannot be told from members.' }
        else {
            $guest = @($a | Where-Object { $u = $userById[[string](Get-PostureValue $_ 'PrincipalId')]; $u -and [string](Get-PostureValue $u 'UserType') -eq 'Guest' })
            $facts.guestRoleAssignments = $guest.Count
            & $judgedWithoutAbove 'AZ-013' 'guestRoleAssignments' 0
            $affected.guestRoleAssignments = @($guest | ForEach-Object { [ordered]@{ name = (& $who $_); detail = "$((Get-PostureValue $_ 'RoleName')) at $((Get-PostureValue $_ 'Scope'))" } })
        }
        $spPriv = @($a | Where-Object { [string](Get-PostureValue $_ 'PrincipalType') -eq 'ServicePrincipal' -and [string](Get-PostureValue $_ 'RoleName') -in @('Owner', 'Contributor') })
        $facts.servicePrincipalOwnersOrContributors = $spPriv.Count
        & $judgedWithoutAbove 'AZ-014' 'servicePrincipalOwnersOrContributors' ([int]$t.maxServicePrincipalOwners)
        $affected.servicePrincipalOwnersOrContributors = @($spPriv | ForEach-Object { [ordered]@{ name = (& $who $_); detail = "$((Get-PostureValue $_ 'RoleName')) at $((Get-PostureValue $_ 'Scope'))" } })
        # Only the types the three lists hold: a partner's group (ForeignGroup), a device or an agent is in none of them
        # and is not looked for. A principal is orphaned when none of the three lists holds it, which can be said only when all three were
        # read whole. Without one, an assignment Azure itself calls Unknown still fails the check; finding none is no
        # answer.
        $partialLists = @(Get-PosturePartialEvidence -Folder $Evidence | ForEach-Object { [string]$_.name })
        $unreadLists = @(foreach ($list in @(@('06-users', $users), @('07-groups', $groups), @('10-service-principals', $sps))) { if ($null -eq $list[1] -or $list[0] -in $partialLists) { $list[0] } })
        $known = $unreadLists.Count -eq 0
        $orphan = @($a | Where-Object { [string](Get-PostureValue $_ 'PrincipalType') -eq 'Unknown' -or ($known -and [string](Get-PostureValue $_ 'PrincipalType') -in 'User', 'Group', 'ServicePrincipal' -and -not ($userById.ContainsKey([string](Get-PostureValue $_ 'PrincipalId')) -or $groupIds.ContainsKey([string](Get-PostureValue $_ 'PrincipalId')) -or $spById.ContainsKey([string](Get-PostureValue $_ 'PrincipalId')))) })
        $facts.orphanedRoleAssignments = $(if ($known -or $orphan.Count -gt 0) { $orphan.Count } else { $null })
        if (-not $known -and $orphan.Count -eq 0 -and -not $notEvaluated.ContainsKey('AZ-015')) { $notEvaluated['AZ-015'] = "Whether the principal of each role assignment still exists cannot be told: $($unreadLists -join ', ') $(if ($unreadLists.Count -eq 1) { 'was' } else { 'were' }) not collected whole (Invoke-PostureCollection -Collector Entra; check errors.txt)." }
        & $judgedWithoutAbove 'AZ-015' 'orphanedRoleAssignments' 0
        $affected.orphanedRoleAssignments = @($orphan | ForEach-Object { [ordered]@{ name = "$((Get-PostureValue $_ 'PrincipalType')) $((Get-PostureValue $_ 'PrincipalId'))"; detail = "$((Get-PostureValue $_ 'RoleName')) at $((Get-PostureValue $_ 'Scope')); principal not found$(if (-not $known) { ' (type Unknown)' })" } })
        # An assignment on one resource is never above a subscription, so the list above cannot change this count (AZ-018).
        $facts.userAssignmentsAtResourceScope = @($a | Where-Object { [string](Get-PostureValue $_ 'PrincipalType') -eq 'User' -and [string](Get-PostureValue $_ 'ScopeLevel') -eq 'resource' }).Count

        # An assignment of a kind the checks above do not know is not left out of what they judge. The scope levels
        # are the collector's own words; the principal types are Azure's (principalType on a role assignment: User,
        # Group, ServicePrincipal, ForeignGroup, Device; the Role Assignments REST reference, verify), with Unknown,
        # which AZ-015 reads above, and AgentServicePrincipal, which AZ-015 takes for an agent (verify the spelling). A role whose name the collector could not find is written as its definition's id
        # and could be any role. One at a subscription the subscription list does not name cannot be placed. Each
        # could be the one that fails: a check that fails without them still fails, saying so, and one that would
        # pass has no answer. Named by the assignment's id and the value.
        if ($raKnown) {
            $scopeLevels = 'root', 'managementGroup', 'subscription', 'resourceGroup', 'resource'
            $principalTypes = 'User', 'Group', 'ServicePrincipal', 'ForeignGroup', 'Device', 'Unknown', 'AgentServicePrincipal'
            $listedSubs = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($x in @(& $rows $subs)) { $null = $listedSubs.Add([string](Get-PostureValue $x 'SubscriptionId')) }
            $assignmentId = { param($x) ([string](Get-PostureValue $x 'Id') -split '/')[-1] }
            $oddLevel = @($a | Where-Object { [string](Get-PostureValue $_ 'ScopeLevel') -notin $scopeLevels } | ForEach-Object { "$(& $assignmentId $_): scope level '$([string](Get-PostureValue $_ 'ScopeLevel'))'" })
            $oddType = @($a | Where-Object { [string](Get-PostureValue $_ 'PrincipalType') -notin $principalTypes } | ForEach-Object { "$(& $assignmentId $_): principal type '$([string](Get-PostureValue $_ 'PrincipalType'))'" })
            $oddRole = @($a | Where-Object { $definition = ([string](Get-PostureValue $_ 'RoleDefinitionId') -split '/')[-1]; $definition -and [string](Get-PostureValue $_ 'RoleName') -eq $definition } | ForEach-Object { "$(& $assignmentId $_): a role whose name was not found ($([string](Get-PostureValue $_ 'RoleName')))" })
            $oddSub = @($a | Where-Object { [string](Get-PostureValue $_ 'ScopeLevel') -eq 'subscription' -and -not $listedSubs.Contains([string](Get-PostureValue $_ 'SubscriptionId')) } | ForEach-Object { "$(& $assignmentId $_): subscription $([string](Get-PostureValue $_ 'SubscriptionId')), which az-01-subscriptions.json does not list" })
            $judgedWithoutOdd = {
                param([string] $Id, [bool] $Failing, [string[]] $Odd)
                $Odd = @($Odd | Where-Object { $_ } | Select-Object -Unique)
                if ($Odd.Count -eq 0 -or $notEvaluated.ContainsKey($Id)) { return }
                $which = "$(Format-PostureCount $Odd.Count 'role assignment is' 'role assignments are') of a kind TenantKeep does not know, and could be the one that fails: $(@($Odd | Select-Object -First 5) -join '; ')$(if ($Odd.Count -gt 5) { " and $($Odd.Count - 5) more" })"
                if ($Failing) { $notes[$Id] = (@($notes[$Id], "Judged on the other assignments; $which.") | Where-Object { $_ }) -join ' ' }
                else { $notEvaluated[$Id] = "Nothing wrong was found among the other assignments, but $which. Collect Azure again ($(Get-PostureResumeCommand -Collector Azure)), or check the assignments in the Azure portal." }
            }
            & $judgedWithoutOdd 'AZ-011' ($facts.subscriptionsOverOwnerLimit -gt 0 -or $facts.syncedOwners -gt 0) @($oddLevel + $oddRole + $oddSub)
            & $judgedWithoutOdd 'AZ-012' ($facts.standingRootOrMgAdmins -gt 0) @($oddLevel + $oddRole)
            & $judgedWithoutOdd 'AZ-014' ($facts.servicePrincipalOwnersOrContributors -gt [int]$t.maxServicePrincipalOwners) @($oddType + $oddRole)
            & $judgedWithoutOdd 'AZ-015' ($facts.orphanedRoleAssignments -gt 0) $oddType
            & $judgedWithoutOdd 'AZ-018' ($facts.userAssignmentsAtResourceScope -gt [int]$t.maxUserResourceScopeAssignments) @($oddLevel + $oddType)
        }
    }

    # AZ-016 custom roles with wildcards
    $custom = & $load 'az-05-role-definitions-custom'
    if ($null -eq $custom) { & $missing @('AZ-016') 'az-05-role-definitions-custom' }
    else {
        $wild = @(& $rows $custom | Where-Object { (Get-PostureValue $_ 'Wildcard') -eq $true })
        $facts.customRolesWithWildcard = $(if (Test-PostureRowValue @(& $rows $custom) 'Wildcard') { $wild.Count } else { $null })
        $affected.customRolesWithWildcard = @($wild | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'RoleName'); detail = 'custom role with * in Actions or DataActions' } })
    }

    # AZ-017 classic administrators
    $classic = & $load 'az-05-classic-administrators'
    if ($null -eq $classic) { & $missing @('AZ-017') 'az-05-classic-administrators' }
    else {
        $cl = @(& $rows $classic | Where-Object { [string](Get-PostureValue $_ 'Role') -notmatch '(?i)^AccountAdministrator$' })
        $facts.classicAdministrators = $(if (Test-PostureRowValue @(& $rows $classic) 'Role') { $cl.Count } else { $null })
        $affected.classicAdministrators = @($cl | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'EmailAddress'); detail = "$((Get-PostureValue $_ 'Role')) on $(& $label (Get-PostureValue $_ 'SubscriptionId'))" } })
        & $partial 'AZ-017' $cl.Count 'classic administrator'
    }

    # AZ-019 Key Vault, AZ-020 storage, AZ-021 SQL
    $kv = & $load 'az-07-keyvaults'
    if ($null -eq $kv) { & $missing @('AZ-019') 'az-07-keyvaults' }
    else {
        # The query writes every column of every row, so empty is a vault that does not set the property. Microsoft's words
        # for that (Vaults - Get, 2026-10-23): RBAC authorization "is created with the default value of false"; purge
        # protection "does not accept false as its value", so it is on only when it says true. Soft delete left unset is
        # on by default on new vaults and not settled for old ones: no gap, and no answer where nothing else is wrong.
        $open = { param($x) [string](Get-PostureValue $x 'PublicNetworkAccess') -notmatch '(?i)disabled' -and [string](Get-PostureValue $x 'DefaultAction') -notmatch '(?i)deny' }
        $off = { param($x, [string] $p) (Test-PostureRowPresent $x $p) -and (Get-PostureValue $x $p) -ne $true }
        $gapsOf = { param($x) @($(if (& $off $x 'RbacAuthorization') { 'access policies instead of RBAC' }), $(if (& $off $x 'PurgeProtection') { 'no purge protection' }), $(if ((Get-PostureValue $x 'SoftDelete') -eq $false) { 'soft delete off' }), $(if ((Test-PostureRowPresent $x 'PublicNetworkAccess', 'DefaultAction') -and (& $open $x)) { 'public network access' })) | Where-Object { $_ } }
        $bad = @(& $rows $kv | Where-Object { @(& $gapsOf $_).Count -gt 0 })
        $kvSaid = (Test-PostureRowValue @(& $rows $kv) 'SoftDelete') -and (Test-PostureRowPresent @(& $rows $kv) 'RbacAuthorization', 'PurgeProtection', 'PublicNetworkAccess', 'DefaultAction')
        $facts.keyVaults = @(& $rows $kv).Count
        # PublicNetworkAccess and DefaultAction there and empty is a vault that sets neither: the collector's query
        # writes tostring() of the property, which is empty when the vault does not have it. Key Vault then takes
        # public network access as enabled and, with no network rules, allows every network (verify on Microsoft's
        # Key Vault network security page), so empty reads as open. Not there at all is a row that cannot say.
        $facts.keyVaultsOffModel = $(if ($bad.Count -gt 0 -or $kvSaid) { $bad.Count } else { $null })
        $affected.keyVaultsOffModel = @($bad | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'Name'); detail = (@(& $gapsOf $_) -join ', ') } })
    }
    $st = & $load 'az-07-storage'
    if ($null -eq $st) { & $missing @('AZ-020') 'az-07-storage' }
    else {
        # As for the vaults, empty is a property the account does not set. AllowSharedKeyAccess: "permits requests that are
        # authorized with Shared Key when the property value is null or when it is true" (Prevent authorization with
        # Shared Key, 2026-08-11). MinimumTlsVersion: "The default interpretation is TLS 1.0", and 1.3 is not offered as a
        # minimum (Storage Accounts - Get Properties, 2026-10-23). Anonymous access left unset is no gap and no answer:
        # that page reads null as off and Microsoft's page on preventing anonymous access lists it with the open ones.
        $storageGaps = { param($x) @($(if ((Test-PostureRowPresent $x 'AllowSharedKeyAccess') -and (Get-PostureValue $x 'AllowSharedKeyAccess') -ne $false) { 'shared key access on' }), $(if ((Get-PostureValue $x 'AllowBlobPublicAccess') -eq $true) { 'anonymous blob access allowed' }), $(if ((Get-PostureValue $x 'HttpsOnly') -eq $false) { 'HTTP allowed' }), $(if ((Test-PostureRowPresent $x 'MinimumTlsVersion') -and [string](Get-PostureValue $x 'MinimumTlsVersion') -ne 'TLS1_2') { $(if ([string](Get-PostureValue $x 'MinimumTlsVersion')) { "TLS $([string](Get-PostureValue $x 'MinimumTlsVersion'))" } else { 'no minimum TLS version (TLS 1.0)' }) })) | Where-Object { $_ } }
        $bad = @(& $rows $st | Where-Object { @(& $storageGaps $_).Count -gt 0 })
        $stSaid = (Test-PostureRowValue @(& $rows $st) 'AllowBlobPublicAccess', 'HttpsOnly') -and (Test-PostureRowPresent @(& $rows $st) 'AllowSharedKeyAccess', 'MinimumTlsVersion')
        $facts.storageAccounts = @(& $rows $st).Count
        $facts.storageAccountsOffModel = $(if ($bad.Count -gt 0 -or $stSaid) { $bad.Count } else { $null })
        $affected.storageAccountsOffModel = @($bad | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'Name'); detail = (@(& $storageGaps $_) -join ', ') } })
    }
    $sql = & $load 'az-07-sql-servers'
    if ($null -eq $sql) { & $missing @('AZ-021') 'az-07-sql-servers' }
    else {
        # Empty is a server neither read could settle (the collector asks Resource Manager when Resource Graph has no value).
        $bad = @(& $rows $sql | Where-Object { (Get-PostureValue $_ 'EntraOnlyAuthentication') -eq $false })
        $facts.sqlServers = @(& $rows $sql).Count
        $facts.sqlServersWithLocalAuth = $(if ($bad.Count -gt 0 -or (Test-PostureRowValue @(& $rows $sql) 'EntraOnlyAuthentication')) { $bad.Count } else { $null })
        $affected.sqlServersWithLocalAuth = @($bad | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'Name'); detail = 'SQL authentication is on' } })
        # The list is Resource Graph's, read whole across the subscriptions (a step that failed after writing it leaves
        # the file read in part, which the engine never takes for none): no row is no SQL server to judge.
        if ($facts.sqlServers -eq 0) { $notApplicable['AZ-021'] = 'No Azure SQL servers in the subscriptions.' }
    }

    # AZ-022 Conditional Access over the Azure management plane, from the CA snapshot in the same folder
    $raw = & $load 'policies'
    if ($null -eq $raw) { $notEvaluated['AZ-022'] = 'policies.json (the Conditional Access snapshot) is not in the folder.' }
    else {
        # All users, the application or all resources, and a grant that cannot be met with a password alone at any sign-in
        # (Test-PostureCaAppRequirement). A policy for some people, some platforms or one client type does not cover the
        # management plane; one that leaves out named locations counts.
        $azureApp = '797f4846-ba00-4fd7-ba43-dac1f8f63013'
        # The snapshot's file is the list, or Graph's envelope around it.
        $answers = @(& $rows $(if ($raw -is [System.Collections.IDictionary] -and $raw.Contains('value')) { $raw['value'] } else { $raw }) | ForEach-Object { [ordered]@{ policy = $_; read = (Test-PostureCaAppRequirement -Policy $_ -AppId $azureApp -Requirement mfa) } })
        $hit = @($answers | Where-Object { $_.read.answer -eq 'covers' -or ($_.read.answer -eq 'partly' -and @($_.read.why | Where-Object { $_ -ne 'locations' }).Count -eq 0) })
        $unsaid = @($answers | Where-Object { $_.read.answer -eq 'unsaid' -and @($_.read.partly | Where-Object { $_ -ne 'locations' }).Count -eq 0 })
        $facts.azureManagementCaPolicies = $(if ($hit.Count -gt 0 -or $unsaid.Count -eq 0) { $hit.Count } else { $null })
        if ($null -eq $facts.azureManagementCaPolicies) { $notEvaluated['AZ-022'] = "$(Format-PostureCount $unsaid.Count 'Conditional Access policy in the snapshot does not say whether it is on, whom or which apps it covers, or whether one of its controls is enough' 'Conditional Access policies in the snapshot do not say whether they are on, whom or which apps they cover, or whether one of their controls is enough'). Take the snapshot again (Export-PostureCaSnapshot)." }
    }

    # Microsoft's own numbers for the report, not grades.
    $scores = & $load 'az-02-secure-scores'
    if ($null -ne $scores) { $facts.azureSecureScores = @(& $rows $scores | ForEach-Object { [ordered]@{ subscription = (& $label (Get-PostureValue $_ 'SubscriptionId')); current = (Get-PostureValue $_ 'Current'); max = (Get-PostureValue $_ 'Max'); percentage = (Get-PostureValue $_ 'Percentage') } }) }

    # A budget counts when it alerts someone (BudgetsWithAlert, counted by the collector from each budget's
    # notifications). A row with no budget has no alert, whenever it was collected. A row with budgets and no count
    # of alerting ones is from before the collector counted them: whether they alert was not read.
    $alertGap = { param($row) $n = & $v $row 'Budgets'; $null -ne $n -and ([int]$n -eq 0 -or ($null -ne (& $v $row 'BudgetsWithAlert') -and [int](& $v $row 'BudgetsWithAlert') -eq 0)) }
    $alertUnknown = { param($row) $n = & $v $row 'Budgets'; $null -eq $n -or ([int]$n -gt 0 -and $null -eq (& $v $row 'BudgetsWithAlert')) }
    $alertDetail = { param($row) if ([int](& $v $row 'Budgets') -eq 0) { 'no budget' } else { Format-PostureCount ([int](& $v $row 'Budgets')) 'budget, which alerts nobody' 'budgets, none alerts anyone' } }
    $alertBefore = "collected before TenantKeep counted which budgets alert someone. Collect Azure again ($(Get-PostureResumeCommand -Collector Azure))."
    # Why a set of rows has no answer: rows that do not say how many budgets they have, and rows with budgets whose
    # alerts were not counted, each said as what it is.
    $alertWhy = {
        param([object[]] $Rows, [string] $File)
        $noCount = @($Rows | Where-Object { $null -eq (& $v $_ 'Budgets') }).Count
        $notCounted = @($Rows | Where-Object { $null -ne (& $v $_ 'Budgets') -and [int](& $v $_ 'Budgets') -gt 0 -and $null -eq (& $v $_ 'BudgetsWithAlert') }).Count
        @(
            $(if ($noCount -gt 0) { "$(Format-PostureCount $noCount "subscription row of $File.json does not say how many budgets it has" "subscription rows of $File.json do not say how many budgets they have")" })
            $(if ($notCounted -gt 0) { "$(Format-PostureCount $notCounted 'subscription has' 'subscriptions have') budgets, but $File.json was $($alertBefore.TrimEnd('.'))" })
        ) -join '; '
    }
    # Microsoft 365 pay-as-you-go: every paying subscription has a budget that alerts someone (AZ-023).
    $payg = & $load 'az-10-m365-payg'
    if ($null -eq $payg) { $notEvaluated['AZ-023'] = 'az-10-m365-payg.json was not collected (the Azure collector; Cost Management Reader on the subscriptions).' }
    else {
        $paying = @($payg | Where-Object { $_ })
        $noBudget = @($paying | Where-Object { & $alertGap $_ })
        $unknownPaying = @($paying | Where-Object { & $alertUnknown $_ }).Count
        $facts.m365PaygSubscriptions = $paying.Count
        $facts.m365PaygWithoutBudget = $(if ($noBudget.Count -gt 0 -or $unknownPaying -eq 0) { $noBudget.Count } else { $null })
        $affected.m365PaygWithoutBudget = @($noBudget | ForEach-Object { [ordered]@{ name = [string](& $v $_ 'SubscriptionId'); detail = "$(& $alertDetail $_); $(@(& $v $_ 'Services' | ForEach-Object { "$(& $v $_ 'Name') $(& $v $_ 'Cost') $(& $v $_ 'Currency')" }) -join '; ')" } })
        if ($null -ne $facts.m365PaygWithoutBudget) { & $partial 'AZ-023' $noBudget.Count 'pay-as-you-go spend without a budget that alerts' }
        if ($unknownPaying -gt 0 -and $null -eq $facts.m365PaygWithoutBudget) { $notEvaluated['AZ-023'] = "No paying subscription is known to lack a budget that alerts, but $(& $alertWhy $paying 'az-10-m365-payg')." }
        elseif ($unknownPaying -gt 0 -and -not $notes.Contains('AZ-023')) { $notes['AZ-023'] = "Judged on the subscriptions whose budgets are known to alert or not; $(& $alertWhy $paying 'az-10-m365-payg')." }
    }
    # AZ-024: management ports (SSH, RDP, WinRM) open to the internet on a network security group in use.
    $ports = & $load 'az-12-open-management-ports'
    if ($null -eq $ports) { & $missing @('AZ-024') 'az-12-open-management-ports' }
    else { $open = @(& $rows $ports); $facts.managementPortsOpen = $open.Count; $affected.managementPortsOpen = @($open | ForEach-Object { [ordered]@{ name = "$((Get-PostureValue $_ 'Nsg')) / $((Get-PostureValue $_ 'Rule'))"; detail = "ports $((Get-PostureValue $_ 'Ports')) open to the internet, $(& $label (Get-PostureValue $_ 'SubscriptionId'))" } }) }

    # AZ-025: a budget with an alert on every subscription (a spike in spend is often the first sign of misuse).
    $budgets = & $load 'az-13-budgets'
    if ($null -eq $budgets) { & $missing @('AZ-025') 'az-13-budgets' }
    elseif (-not (Test-PostureRowValue @(& $rows $budgets) 'SubscriptionId', 'Budgets')) { $notEvaluated['AZ-025'] = 'A row of az-13-budgets.json does not say its subscription or how many budgets it has.' }
    else {
        $none = @(& $rows $budgets | Where-Object { & $alertGap $_ })
        $unknownBudgets = @(& $rows $budgets | Where-Object { & $alertUnknown $_ }).Count
        $facts.subscriptionsWithoutBudget = $(if ($none.Count -gt 0 -or $unknownBudgets -eq 0) { $none.Count } else { $null })
        $affected.subscriptionsWithoutBudget = @($none | ForEach-Object { [ordered]@{ name = (& $label (Get-PostureValue $_ 'SubscriptionId')); detail = (& $alertDetail $_) } })
        if ($null -ne $facts.subscriptionsWithoutBudget) { & $partial 'AZ-025' $none.Count 'subscription without a budget that alerts' }
        if ($unknownBudgets -gt 0 -and $null -eq $facts.subscriptionsWithoutBudget) { $notEvaluated['AZ-025'] = "No subscription read is known to lack a budget that alerts, but $(& $alertWhy @(& $rows $budgets) 'az-13-budgets')." }
        elseif ($unknownBudgets -gt 0 -and -not $notes.Contains('AZ-025')) { $notes['AZ-025'] = "Judged on the subscriptions whose budgets are known to alert or not; $(& $alertWhy @(& $rows $budgets) 'az-13-budgets')." }
    }

    # AZ-026: backup vaults keep deleted backups (soft delete) and refuse to shorten or remove them (immutability).
    $bv = & $load 'az-14-backup-vaults'
    if ($null -eq $bv) { & $missing @('AZ-026') 'az-14-backup-vaults' }
    else {
        $weak = @(& $rows $bv | Where-Object { [string](Get-PostureValue $_ 'SoftDelete') -notin 'Enabled', 'AlwaysON', 'On' -or [string](Get-PostureValue $_ 'Immutability') -notin 'Unlocked', 'Locked' })
        # Soft delete and immutability are empty on a vault where they are off; a vault without them cannot say.
        $facts.backupVaultsUnprotected = $(if (Test-PostureRowPresent @(& $rows $bv) 'SoftDelete', 'Immutability') { $weak.Count } else { $null })
        # Nothing to protect is not a pass, and a list read whole with no vault in it is no missing data either: not
        # applicable, as AZ-021 is for SQL.
        if (@(& $rows $bv).Count -eq 0) { $notApplicable['AZ-026'] = 'No backup vaults in the subscriptions.' }
        $affected.backupVaultsUnprotected = @($weak | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'Name'); detail = "soft delete $(if ((Get-PostureValue $_ 'SoftDelete')) { (Get-PostureValue $_ 'SoftDelete') } else { 'off' }), immutability $(if ((Get-PostureValue $_ 'Immutability')) { (Get-PostureValue $_ 'Immutability') } else { 'off' })" } })
    }

    # AZ-031, AZ-032: Azure Firewall policies. Threat intelligence and, on Premium, intrusion detection can alert or
    # deny; only Deny stops the connection. TLS inspection is what lets Premium see inside encrypted traffic at all.
    $fwPolicies = & $load 'az-18-firewall-policies'
    if ($null -eq $fwPolicies) { & $missing @('AZ-031', 'AZ-032') 'az-18-firewall-policies' }
    else {
        $fw = @(& $rows $fwPolicies | Where-Object { [string](Get-PostureValue $_ 'Tier') -in 'Standard', 'Premium' })
        $premium = @($fw | Where-Object { [string](Get-PostureValue $_ 'Tier') -eq 'Premium' })
        $facts.firewallPolicies = $fw.Count
        # None of a tier is known only when every policy names its tier: one that does not could be Standard or Premium.
        $tiersSaid = @(& $rows $fwPolicies | Where-Object { -not [string](Get-PostureValue $_ 'Tier') }).Count -eq 0
        $tierUnsaid = "A policy in az-18-firewall-policies.json does not say its tier. Collect Azure again ($(Get-PostureResumeCommand -Collector Azure))."
        if ($fw.Count -eq 0) { if ($tiersSaid) { $notApplicable['AZ-031'] = 'No Azure Firewall policy (Standard or Premium) in the subscriptions.' } else { $notEvaluated['AZ-031'] = $tierUnsaid } }
        $soft = foreach ($p in $fw) {
            $issues = @($(if ([string](Get-PostureValue $p 'ThreatIntelMode') -ne 'Deny') { "threat intelligence: $(if ((Get-PostureValue $p 'ThreatIntelMode')) { (Get-PostureValue $p 'ThreatIntelMode') } else { 'off' })" }), $(if ([string](Get-PostureValue $p 'Tier') -eq 'Premium' -and [string](Get-PostureValue $p 'IdpsMode') -ne 'Deny') { "intrusion detection: $(if ((Get-PostureValue $p 'IdpsMode')) { (Get-PostureValue $p 'IdpsMode') } else { 'off' })" })) | Where-Object { $_ }
            if (@($issues).Count -gt 0) { [ordered]@{ name = [string](Get-PostureValue $p 'Name'); detail = "$(@($issues) -join '; '), $(& $label (Get-PostureValue $p 'SubscriptionId'))" } }
        }
        # The modes are empty when off; a policy that does not carry them, or its tier, cannot say.
        $fwKnown = (Test-PostureRowPresent @(& $rows $fwPolicies) 'Tier', 'ThreatIntelMode') -and (Test-PostureRowPresent $premium 'IdpsMode')
        $facts.firewallPoliciesNotDenying = $(if ($fwKnown) { @($soft).Count } else { $null })
        $affected.firewallPoliciesNotDenying = @($soft)
        if ($premium.Count -eq 0) { if ($tiersSaid) { $notApplicable['AZ-032'] = 'No Azure Firewall Premium policy in the subscriptions; TLS inspection is a Premium feature.' } else { $notEvaluated['AZ-032'] = $tierUnsaid } }
        $blind = @($premium | Where-Object { (Get-PostureValue $_ 'TlsInspection') -ne $true })
        $facts.firewallPoliciesWithoutTlsInspection = $(if ($fwKnown -and (Test-PostureRowValue $premium 'TlsInspection')) { $blind.Count } else { $null })
        $affected.firewallPoliciesWithoutTlsInspection = @($blind | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'Name'); detail = "no TLS inspection certificate, $(& $label (Get-PostureValue $_ 'SubscriptionId'))" } })
    }

    # AZ-033 to AZ-036: web application firewall policies. For each kind, one check on the basics (on, in Prevention,
    # reading request bodies, running the default rules) and one on bots and floods. Both judge the policies in use.
    # AZ-056: a policy attached to nothing is on and in Prevention, the state it would go into use in.
    $wafPolicies = & $load 'az-19-waf-policies'
    if ($null -eq $wafPolicies) { & $missing @('AZ-033', 'AZ-034', 'AZ-035', 'AZ-036', 'AZ-056') 'az-19-waf-policies' }
    else {
        foreach ($kind in @(@{ name = 'ApplicationGateway'; label = 'Application Gateway'; basics = 'AZ-033'; floods = 'AZ-034'; fact = 'appGatewayWaf' }, @{ name = 'FrontDoor'; label = 'Front Door'; basics = 'AZ-035'; floods = 'AZ-036'; fact = 'frontDoorWaf' })) {
            $inUse = @(& $rows $wafPolicies | Where-Object { [string](Get-PostureValue $_ 'Kind') -eq $kind.name -and [int](Get-PostureValue $_ 'Attached') -ge 1 })
            # A policy that does not say its kind or what it is attached to could be one in use; one in use that does not
            # say a setting these checks read has no answer on it.
            $wafKnown = Test-PostureRowValue @(& $rows $wafPolicies) 'Kind', 'Attached'
            # What a Front Door policy can do depends on its tier. Microsoft's pages, read 2026-12-01 (the tier comparison
            # of 2026-10-19, the HTTP DDoS page of 2026-10-15, the challenge pages of 2025-11-12 and 2026-10-28): the
            # managed rule sets and both challenges come with Premium, and Standard has custom rules only. The best
            # practices page (2026-10-22) asks an internet-facing application for managed rules, and no page recommends
            # going without, so a Standard policy fails both checks, whatever else it sets. Only a Premium policy is
            # asked for bot protection and the HTTP DDoS rule set by name (verify on a tenant with Front Door). The tier
            # is the policy's Sku; Classic is taken to offer the default rule set and both challenges as Premium does
            # (verify). A policy that does not say its tier is held to what every tier fails without.
            $tier = { param($p) [string](Get-PostureValue $p 'Sku') }
            $isStandard = { param($p) $kind.name -eq 'FrontDoor' -and (& $tier $p) -eq 'Standard_AzureFrontDoor' }
            $offersBot = { param($p) $(if ($kind.name -ne 'FrontDoor') { $true } elseif (-not (& $tier $p)) { $null } else { (& $tier $p) -eq 'Premium_AzureFrontDoor' }) }
            $tierKnown = { param($Rows, [string] $Set, [scriptblock] $Offers) @($Rows | Where-Object { (Get-PostureValue $_ $Set) -ne $true -and $null -eq (& $Offers $_) }).Count -eq 0 }
            # A gateway policy on nothing that does not say whether it is on an Application Gateway for Containers comes
            # from an older collection, which did not count a listener or a path rule either: it could be in use.
            $unplaced = @(& $rows $wafPolicies | Where-Object { $kind.name -eq 'ApplicationGateway' -and [string](Get-PostureValue $_ 'Kind') -eq $kind.name -and $null -ne (Get-PostureValue $_ 'Attached') -and [int](Get-PostureValue $_ 'Attached') -lt 1 -and $null -eq (Get-PostureValue $_ 'AttachedForContainers') })
            $basicsKnown = $wafKnown -and $unplaced.Count -eq 0 -and (Test-PostureRowValue $inUse 'State', 'RequestBodyCheck', 'DefaultRuleSet') -and (Test-PostureRowPresent $inUse 'Mode', 'Sku')
            $challengeSets = @($(if ($kind.name -eq 'FrontDoor') { 'ChallengeRules', 'CaptchaRules' } else { 'ChallengeRules' }))
            $challengesKnown = Test-PostureRowValue $inUse $challengeSets
            # Bots and floods: the policy stops them only when it is on and in Prevention, with the rule sets and rules
            # there. A gap that is seen stands; a property that is not there is no gap, and leaves no answer where no
            # gap is seen. Microsoft's 27015 and 27024 fail an HTTP DDoS rule set with both of its rules off (500100 and
            # 500110; Front Door's two geo rules are in preview), so here both off fail and one off is a heads-up.
            $isGateway = $kind.name -ne 'FrontDoor'
            $ddosRows = @($inUse | Where-Object { (& $offersBot $_) -ne $false })
            $ddosKnown = (Test-PostureRowValue $ddosRows 'HttpDdosRuleSet') -and (Test-PostureRowValue @($ddosRows | Where-Object { (Get-PostureValue $_ 'HttpDdosRuleSet') -eq $true }) 'HttpDdosRulesOff') -and (& $tierKnown $ddosRows 'HttpDdosRuleSet' $offersBot)
            $floodsKnown = $wafKnown -and $unplaced.Count -eq 0 -and (Test-PostureRowValue $inUse 'State', 'RateLimitRules') -and (Test-PostureRowPresent $inUse 'Mode', 'Sku', 'BotRuleSet') -and (& $tierKnown $inUse 'BotRuleSet' $offersBot) -and $challengesKnown -and $ddosKnown
            $facts["$($kind.fact)Policies"] = $inUse.Count
            # None in use is known when every policy says its kind and what it is attached to, and no gateway policy
            # comes from the older collection that did not look at listeners and path rules ($unplaced, below).
            if ($inUse.Count -eq 0) {
                $noneInUse = "No $($kind.label) WAF policy in use in the subscriptions.$(if ($isGateway) { ' A policy on an Application Gateway for Containers is not judged.' })"
                foreach ($id in $kind.basics, $kind.floods) { if ($wafKnown -and $unplaced.Count -eq 0) { $notApplicable[$id] = $noneInUse } else { $notEvaluated[$id] = "$noneInUse But a policy in az-19-waf-policies.json does not say its kind or what it is attached to, and could be one. Collect Azure again ($(Get-PostureResumeCommand -Collector Azure))." } }
            }
            # As below: a gap that is seen stands, and a property that is not there is no gap.
            $weak = foreach ($p in $inUse) {
                $issues = @($(if ((Test-PostureRowValue @($p) 'State') -and [string](Get-PostureValue $p 'State') -ne 'Enabled') { 'the policy is off' }), $(if ((Test-PostureRowPresent @($p) 'Mode') -and [string](Get-PostureValue $p 'Mode') -ne 'Prevention') { "mode $(if ((Get-PostureValue $p 'Mode')) { (Get-PostureValue $p 'Mode') } else { 'not set' })" }), $(if ((Get-PostureValue $p 'RequestBodyCheck') -eq $false) { 'request bodies are not inspected' }), $(if (& $isStandard $p) { 'the Standard tier, which offers no default rule set' } elseif ((Get-PostureValue $p 'DefaultRuleSet') -eq $false) { 'no default rule set' })) | Where-Object { $_ }
                if (@($issues).Count -gt 0) { [ordered]@{ name = [string](Get-PostureValue $p 'Name'); detail = "$(@($issues) -join '; '), $(& $label (Get-PostureValue $p 'SubscriptionId'))" } }
            }
            $facts["$($kind.fact)BasicGaps"] = $(if (@($weak).Count -gt 0) { @($weak).Count } elseif ($basicsKnown) { 0 } else { $null })
            $affected["$($kind.fact)BasicGaps"] = @($weak)
            $isZero = { param($p, [string] $Name) $n = Get-PostureValue $p $Name; $null -ne $n -and [int]$n -eq 0 }
            $open = foreach ($p in $inUse) {
                $off = Get-PostureValue $p 'HttpDdosRulesOff'
                # Front Door's CAPTCHA challenge has no Application Gateway twin, and its Standard tier has none of these.
                $standard = & $isStandard $p
                $issues = @($(if ((Test-PostureRowValue @($p) 'State') -and [string](Get-PostureValue $p 'State') -ne 'Enabled') { 'the policy is off' }), $(if ((Test-PostureRowPresent @($p) 'Mode') -and [string](Get-PostureValue $p 'Mode') -ne 'Prevention') { "mode $(if ((Get-PostureValue $p 'Mode')) { (Get-PostureValue $p 'Mode') } else { 'not set' })" }),
                    $(if ((& $offersBot $p) -eq $true -and (Test-PostureRowPresent @($p) 'BotRuleSet') -and (Get-PostureValue $p 'BotRuleSet') -ne $true) { 'no bot protection rule set' }), $(if ((& $offersBot $p) -eq $true -and (Get-PostureValue $p 'HttpDdosRuleSet') -eq $false) { 'no HTTP DDoS rule set' }),
                    $(if ((& $offersBot $p) -eq $true -and (Get-PostureValue $p 'HttpDdosRuleSet') -eq $true -and $null -ne $off -and [int]$off -ge 2) { 'every rule of the HTTP DDoS rule set turned off' }), $(if (& $isZero $p 'RateLimitRules') { 'no rate limit rule' }),
                    $(if ($standard) { 'the Standard tier, which offers no bot protection, JavaScript challenge or CAPTCHA' }), $(if (-not $standard -and (& $isZero $p 'ChallengeRules')) { 'no JavaScript challenge rule' }), $(if (-not $isGateway -and -not $standard -and (& $isZero $p 'CaptchaRules')) { 'no CAPTCHA rule' })) | Where-Object { $_ }
                if (@($issues).Count -gt 0) { [ordered]@{ name = [string](Get-PostureValue $p 'Name'); detail = "$(@($issues) -join '; '), $(& $label (Get-PostureValue $p 'SubscriptionId'))" } }
            }
            $facts["$($kind.fact)FloodGaps"] = $(if (@($open).Count -gt 0) { @($open).Count } elseif ($floodsKnown) { 0 } else { $null })
            $affected["$($kind.fact)FloodGaps"] = @($open)
            $oneOff = @($inUse | Where-Object { (& $offersBot $_) -eq $true -and (Get-PostureValue $_ 'HttpDdosRuleSet') -eq $true -and [int](Get-PostureValue $_ 'HttpDdosRulesOff') -eq 1 })
            if ($oneOff.Count -gt 0 -and $null -ne $facts["$($kind.fact)FloodGaps"]) { $reasons[$kind.floods] = "$(if (@($open).Count -gt 0) { "$(@($open).Count) WAF policy or policies with gaps. " })Heads-up: $(if ($oneOff.Count -eq 1) { '1 policy has' } else { "$($oneOff.Count) policies have" }) one rule of the HTTP DDoS rule set turned off, which this check does not fail. Turn it back on unless something breaks with it." }
            if ($inUse.Count -gt 0 -and $null -eq $facts["$($kind.fact)FloodGaps"] -and -not (Test-PostureRowPresent @($ddosRows | Where-Object { (Get-PostureValue $_ 'HttpDdosRuleSet') -eq $true }) 'HttpDdosRulesOff')) { $notEvaluated[$kind.floods] = "No gap is seen, but az-19-waf-policies.json does not say whether rules of the HTTP DDoS rule set are turned off (HttpDdosRulesOff), which this version of TenantKeep collects. Collect Azure again ($(Get-PostureResumeCommand -Collector Azure))." }
            if ($unplaced.Count -gt 0) { foreach ($pair in @(@($kind.basics, 'BasicGaps'), @($kind.floods, 'FloodGaps'))) { if ($null -eq $facts["$($kind.fact)$($pair[1])"] -or $inUse.Count -eq 0) { $notEvaluated[$pair[0]] = "No gap is seen, but a gateway policy in az-19-waf-policies.json may be on a listener or a path rule, which the collection it comes from did not look at. Collect Azure again ($(Get-PostureResumeCommand -Collector Azure))." } } }
        }
    }

    if ($null -ne $wafPolicies) {
        # A gateway policy can also be on an Application Gateway for Containers: it is in use there, and one that does
        # not say whether it is may be.
        $allWaf = @(& $rows $wafPolicies)
        $unattached = @($allWaf | Where-Object { $null -ne (Get-PostureValue $_ 'Attached') -and [int](Get-PostureValue $_ 'Attached') -lt 1 -and $null -ne (Get-PostureValue $_ 'Kind') })
        $idle = @($unattached | Where-Object { [string](Get-PostureValue $_ 'Kind') -eq 'FrontDoor' -or ($null -ne (Get-PostureValue $_ 'AttachedForContainers') -and [int](Get-PostureValue $_ 'AttachedForContainers') -lt 1) })
        $placeUnsaid = @($unattached | Where-Object { [string](Get-PostureValue $_ 'Kind') -ne 'FrontDoor' -and $null -eq (Get-PostureValue $_ 'AttachedForContainers') })
        $loose = foreach ($p in $idle) {
            $mode = [string](Get-PostureValue $p 'Mode')
            $issues = @($(if ((Test-PostureRowValue @($p) 'State') -and [string](Get-PostureValue $p 'State') -ne 'Enabled') { 'the policy is off' }), $(if ((Test-PostureRowPresent @($p) 'Mode') -and $mode -ne 'Prevention') { "mode $(if ($mode) { $mode } else { 'not set' })" })) | Where-Object { $_ }
            if (@($issues).Count -gt 0) { [ordered]@{ name = [string](Get-PostureValue $p 'Name'); detail = "$(if ([string](Get-PostureValue $p 'Kind') -eq 'FrontDoor') { 'Front Door' } else { 'Application Gateway' }) policy: $(@($issues) -join '; '), $(& $label (Get-PostureValue $p 'SubscriptionId'))" } }
        }
        $idleKnown = (Test-PostureRowValue $allWaf 'Kind', 'Attached') -and $placeUnsaid.Count -eq 0 -and (Test-PostureRowValue $idle 'State') -and (Test-PostureRowPresent $idle 'Mode')
        $facts.idleWafPolicyGaps = $(if (@($loose).Count -gt 0) { @($loose).Count } elseif ($idleKnown) { 0 } else { $null })
        $affected.idleWafPolicyGaps = @($loose)
        if ($idle.Count -eq 0 -and $idleKnown) { $notApplicable['AZ-056'] = 'No WAF policy attached to nothing in the subscriptions.' }
        elseif ($placeUnsaid.Count -gt 0 -and @($loose).Count -eq 0) { $notEvaluated['AZ-056'] = "az-19-waf-policies.json does not say whether a gateway policy is on an Application Gateway for Containers (AttachedForContainers), which this version of TenantKeep collects. Collect Azure again ($(Get-PostureResumeCommand -Collector Azure))." }
    }

    # AZ-053: every Front Door Premium profile has a WAF policy in front of it that stops bots: a Premium policy that
    # is attached to the profile, on, in Prevention and with the bot protection rule set. A profile with no such policy
    # fails, one with no policy at all included, which AZ-036 cannot see. A profile whose only candidates do not say
    # one of these has no answer.
    $edgeProfiles = & $load 'az-23-front-door-profiles'
    if ($null -eq $edgeProfiles) { & $missing @('AZ-053') 'az-23-front-door-profiles' }
    elseif ($null -eq $wafPolicies) { & $missing @('AZ-053') 'az-19-waf-policies' }
    else {
        $edgeRows = @(& $rows $edgeProfiles)
        $premiumProfiles = @($edgeRows | Where-Object { [string](Get-PostureValue $_ 'Sku') -eq 'Premium_AzureFrontDoor' })
        # A policy that does not say its kind could be a Front Door one; one that is for a gateway is not.
        $edgeWaf = @(& $rows $wafPolicies | Where-Object { $null -eq (Get-PostureValue $_ 'Kind') -or [string](Get-PostureValue $_ 'Kind') -eq 'FrontDoor' })
        $bare = [System.Collections.Generic.List[object]]::new(); $unsure = 0
        foreach ($edge in $premiumProfiles) {
            $edgeId = ([string](Get-PostureValue $edge 'Id')).ToLowerInvariant()
            if (-not $edgeId) { $unsure++; continue }
            $stops = $false; $maybe = $false; $seen = [System.Collections.Generic.List[string]]::new()
            foreach ($p in $edgeWaf) {
                # Of each thing asked: no, or not said. A no settles the policy, and one with neither stops bots here.
                $onKnown = Test-PostureRowValue @($p) 'FrontDoorProfiles'
                $attachedHere = @(Get-PostureValue $p 'FrontDoorProfiles' | ForEach-Object { [string]$_ }) -contains $edgeId
                $asked = @(
                    $(if ($null -eq (Get-PostureValue $p 'Kind')) { 'unsaid' }),
                    $(if (-not $onKnown) { 'unsaid' } elseif (-not $attachedHere) { 'no' }),
                    $(if (-not [string](Get-PostureValue $p 'Sku')) { 'unsaid' } elseif ([string](Get-PostureValue $p 'Sku') -ne 'Premium_AzureFrontDoor') { 'no' }),
                    $(if (-not (Test-PostureRowValue @($p) 'State')) { 'unsaid' } elseif ([string](Get-PostureValue $p 'State') -ne 'Enabled') { 'no' }),
                    $(if (-not (Test-PostureRowPresent @($p) 'Mode')) { 'unsaid' } elseif ([string](Get-PostureValue $p 'Mode') -ne 'Prevention') { 'no' }),
                    $(if (-not (Test-PostureRowPresent @($p) 'BotRuleSet')) { 'unsaid' } elseif ((Get-PostureValue $p 'BotRuleSet') -ne $true) { 'no' })
                )
                if ($attachedHere) { $seen.Add([string](Get-PostureValue $p 'Name')) }
                if ($asked -contains 'no') { continue }
                if ($asked -contains 'unsaid') { $maybe = $true } else { $stops = $true; break }
            }
            if ($stops) { continue }
            if ($maybe) { $unsure++; continue }
            $bare.Add([ordered]@{ name = [string](Get-PostureValue $edge 'Name'); detail = "$(if ($seen.Count -gt 0) { "attached to $($seen -join ', '), none of them a Premium policy that is on, in Prevention and with the bot protection rule set" } else { 'no WAF policy attached among those read in the subscriptions' }), $(& $label (Get-PostureValue $edge 'SubscriptionId'))" })
        }
        $tiersKnown = Test-PostureRowValue $edgeRows 'Sku'
        $facts.frontDoorPremiumWithoutBotWaf = $(if ($bare.Count -gt 0) { $bare.Count } elseif ($unsure -gt 0 -or -not $tiersKnown) { $null } else { 0 })
        $affected.frontDoorPremiumWithoutBotWaf = @($bare)
        if ($null -eq $facts.frontDoorPremiumWithoutBotWaf -and $tiersKnown -and -not (Test-PostureRowValue $edgeWaf 'FrontDoorProfiles')) { $notEvaluated['AZ-053'] = "A row of az-19-waf-policies.json does not say which Front Door profiles its policy is attached to (FrontDoorProfiles), which this version of TenantKeep collects. Collect Azure again ($(Get-PostureResumeCommand -Collector Azure))." }
        elseif ($premiumProfiles.Count -eq 0 -and $tiersKnown) { $notApplicable['AZ-053'] = 'No Front Door Premium profile in the subscriptions; bot protection on Front Door is a Premium feature.' }
    }

    # AZ-037: the firewalls, gateways, Front Door profiles and DDoS-protected addresses whose logs go nowhere, or that
    # leave out a log asked for by name: the firewall's of a Front Door profile with a WAF policy, the notifications and
    # flow logs of a protected address. AZ-055: the protected addresses whose metrics go nowhere. A resource whose
    # settings could not be read is not counted as a gap.
    $diag = & $load 'az-20-network-diagnostics'
    if ($null -eq $diag) { & $missing @('AZ-037', 'AZ-055') 'az-20-network-diagnostics' }
    else {
        # An address that may inherit protection and whose network could not be worked out (az-21) is not in the list of
        # what is read: it could be a protected one. So could any address where that file is not there.
        $addresses = & $load 'az-21-public-ip-ddos'
        $unplacedIps = $(if ($null -eq $addresses) { 0 } else { @(& $rows $addresses | Where-Object { $null -eq (Get-PostureValue $_ 'Protected') }).Count })
        $unplacedText = "For $(Format-PostureCount $unplacedIps 'public IP address it is not known whether the virtual network it sits in protects it, so its' 'public IP addresses it is not known whether the virtual network they sit in protects them, so their') {0} are not judged (az-21-public-ip-ddos.json)."
        $seen = @(& $rows $diag | Where-Object { (Get-PostureValue $_ 'Read') -ne $false })
        $facts.networkResourcesWithLogsRead = $seen.Count
        $none = @(& $rows $diag).Count -eq 0
        if ($none) { $notEvaluated['AZ-037'] = 'No Azure Firewall, Application Gateway WAF, Front Door profile or DDoS-protected public IP in the subscriptions.' }
        elseif ($seen.Count -eq 0) { $notEvaluated['AZ-037'] = 'The diagnostic settings of the network resources could not be read (Monitoring Reader or Reader on the subscriptions).' }
        # Rows without Metrics come from an older collection, which left out an address with protection of its own that
        # is attached to nothing. A file with no rows says it in the summary (ProtectedUnattached).
        $diagSummary = & $load 'az-20-network-diagnostics-summary'
        $diagOlder = $(if (@(& $rows $diag).Count -gt 0) { -not (Test-PostureRowPresent @(& $rows $diag) 'Metrics') } else { $null -eq $diagSummary -or $null -eq (Get-PostureValue $diagSummary 'ProtectedUnattached') })
        $olderText = "az-20-network-diagnostics.json is from a collection that left out an address with DDoS protection of its own attached to nothing, and did not say whether metrics are sent (Metrics). Collect Azure again ($(Get-PostureResumeCommand -Collector Azure))."
        $asksByName = @($seen | Where-Object { [string](Get-PostureValue $_ 'Kind') -in '', 'Front Door', 'Public IP with DDoS protection' })
        $silent = @($seen | Where-Object { (Get-PostureValue $_ 'LogsToDestination') -eq $false -or [string](Get-PostureValue $_ 'MissingLogs') })
        $logsKnown = (Test-PostureRowValue $seen 'Read', 'Kind', 'LogsToDestination') -and (Test-PostureRowValue @($asksByName | Where-Object { (Get-PostureValue $_ 'LogsToDestination') -ne $false }) 'MissingLogs')
        $facts.networkResourcesWithoutLogs = $(if ($silent.Count -gt 0) { $silent.Count } elseif ($logsKnown -and -not $diagOlder) { 0 } else { $null })
        $affected.networkResourcesWithoutLogs = @($silent | ForEach-Object { [ordered]@{ name = "$([string](Get-PostureValue $_ 'Kind')): $([string](Get-PostureValue $_ 'Name'))"; detail = "$(if ($null -ne (Get-PostureValue $_ 'Settings') -and [int](Get-PostureValue $_ 'Settings') -eq 0) { 'no diagnostic setting' } elseif ((Get-PostureValue $_ 'LogsToDestination') -eq $false) { 'no log category sent to a workspace, storage account or event hub' } else { "not sent: $([string](Get-PostureValue $_ 'MissingLogs'))" }), $(& $label (Get-PostureValue $_ 'SubscriptionId'))" } })
        if ($seen.Count -gt 0 -and $null -eq $facts.networkResourcesWithoutLogs -and (Test-PostureRowPresent $asksByName 'MissingLogs') -and -not $diagOlder -and (Test-PostureRowValue $seen 'Read', 'Kind', 'LogsToDestination')) { $notEvaluated['AZ-037'] = 'No gap is seen, but whether every log asked for is sent is not known: a diagnostic setting sends a category group other than all logs, which may or may not hold it, or a WAF policy does not say which Front Door profile it is on.' }
        if ($seen.Count -gt 0 -and $null -eq $facts.networkResourcesWithoutLogs -and -not (Test-PostureRowPresent $asksByName 'MissingLogs')) { $notEvaluated['AZ-037'] = "No gap is seen, but az-20-network-diagnostics.json does not say which logs a Front Door profile or a protected address leaves out (MissingLogs), which this version of TenantKeep collects. Collect Azure again ($(Get-PostureResumeCommand -Collector Azure))." }
        if ($seen.Count -gt 0 -and $diagOlder -and $silent.Count -eq 0 -and -not $notEvaluated.ContainsKey('AZ-037')) { $notEvaluated['AZ-037'] = "No gap is seen, but $olderText" }
        $left = $(if ($null -ne $diagSummary) { [int](& $v $diagSummary 'NotRead') + [int](& $v $diagSummary 'BeyondLimit') } else { 0 })
        # Resources not read (refused, or past the first 200): a gap among those read is a finding, and with none
        # there is no answer.
        if ($left -gt 0 -and $silent.Count -eq 0 -and $null -ne $facts.networkResourcesWithoutLogs -and -not $notEvaluated.ContainsKey('AZ-037')) { $notEvaluated['AZ-037'] = "Every one of the $($seen.Count) resources whose settings were read sends its logs; $left more were not read (refused, or beyond the first 200), so there is no answer for the tenant yet." }
        if ($silent.Count -gt 0) {
            $aside = @($(if ($left -gt 0) { "$(Format-PostureCount $left 'more resource was not read (refused, or beyond the first 200) and is' 'more resources were not read (refused, or beyond the first 200) and are') not judged." }), $(if ($unplacedIps -gt 0) { $unplacedText -f 'logs' })) | Where-Object { $_ }
            if (@($aside).Count -gt 0 -and -not $notEvaluated.ContainsKey('AZ-037')) { $notes['AZ-037'] = @($aside) -join ' ' }
        }
        # An address that may be protected is not among what was read: none of the above says there is no gap.
        elseif ($null -eq $addresses -or $unplacedIps -gt 0) {
            $facts.networkResourcesWithoutLogs = $null
            if ($none -or -not $notEvaluated.ContainsKey('AZ-037')) {
                $notEvaluated.Remove('AZ-037')
                if ($null -eq $addresses) { & $missing @('AZ-037') 'az-21-public-ip-ddos' } else { $notEvaluated['AZ-037'] = "No gap is seen. $($unplacedText -f 'logs')" }
            }
        }
        # Nothing whose logs to keep: none is listed, the collection says whether an address with protection of its
        # own and attached to nothing was left out (it was not, from this version on), and every public IP address is
        # known to be protected or not. Public IP addresses with no protection at all are AZ-038's finding, not this one.
        if ($none) {
            $noneText = 'No Azure Firewall, Application Gateway WAF, Front Door profile or DDoS-protected public IP in the subscriptions.'
            if (-not $diagOlder -and $null -ne $addresses -and $unplacedIps -eq 0 -and $left -eq 0) {
                $notEvaluated.Remove('AZ-037')
                $notApplicable['AZ-037'] = "$noneText$(if (@(& $rows $addresses).Count -gt 0) { ' AZ-038 asks whether the public IP addresses in use have DDoS protection.' })"
            }
            elseif ($diagOlder -and $null -ne $addresses -and $unplacedIps -eq 0) { $notEvaluated['AZ-037'] = "None is listed, but $olderText" }
        }
    }

    if ($null -ne $diag) {
        $guarded = @(& $rows $diag | Where-Object { [string](Get-PostureValue $_ 'Kind') -eq 'Public IP with DDoS protection' })
        $guardedRead = @($guarded | Where-Object { (Get-PostureValue $_ 'Read') -ne $false })
        $unmetered = @($guardedRead | Where-Object { (Get-PostureValue $_ 'Metrics') -eq $false })
        $metricsKnown = (Test-PostureRowValue @(& $rows $diag) 'Kind', 'Read') -and (Test-PostureRowValue $guardedRead 'Metrics')
        $facts.protectedIpsWithoutMetrics = $(if ($unmetered.Count -gt 0) { $unmetered.Count } elseif ($metricsKnown -and -not $diagOlder -and $null -ne $addresses -and $unplacedIps -eq 0) { 0 } else { $null })
        $affected.protectedIpsWithoutMetrics = @($unmetered | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'Name'); detail = "no metrics sent to a workspace, storage account or event hub, $(& $label (Get-PostureValue $_ 'SubscriptionId'))" } })
        # The protected addresses come last in the list of what is read, so the ones past the first 200 are theirs first.
        $guardedLeft = ($guarded.Count - $guardedRead.Count) + $(if ($null -ne $diagSummary) { [int](& $v $diagSummary 'BeyondLimit') } else { 0 })
        if ($unmetered.Count -gt 0) {
            $aside = @($(if ($guardedLeft -gt 0) { "$(Format-PostureCount $guardedLeft 'more resource was not read (refused, or beyond the first 200) and is' 'more resources were not read (refused, or beyond the first 200) and are') not judged." }), $(if ($unplacedIps -gt 0) { ($unplacedText -f 'metrics') })) | Where-Object { $_ }
            if (@($aside).Count -gt 0) { $notes['AZ-055'] = @($aside) -join ' ' }
        }
        elseif ($guardedLeft -gt 0) { $notEvaluated['AZ-055'] = "Every protected address whose settings were read ($($guardedRead.Count)) sends its metrics, but $(Format-PostureCount $guardedLeft 'more resource was' 'more resources were') not read (refused, or beyond the first 200), so there is no answer for the tenant yet." }
        elseif ($diagOlder) { $notEvaluated['AZ-055'] = $olderText }
        elseif ($null -eq $addresses) { & $missing @('AZ-055') 'az-21-public-ip-ddos' }
        elseif ($unplacedIps -gt 0) { $notEvaluated['AZ-055'] = "No gap is seen. $($unplacedText -f 'metrics')" }
        elseif ($guarded.Count -eq 0 -and $metricsKnown) { $notApplicable['AZ-055'] = 'No public IP address with DDoS protection in the subscriptions.' }
    }

    # AZ-038: public IP addresses in use without DDoS protection, their own or their virtual network's. An address
    # whose network could not be worked out is unknown and is not counted either way.
    $ddos = & $load 'az-21-public-ip-ddos'
    if ($null -eq $ddos) { & $missing @('AZ-038') 'az-21-public-ip-ddos' }
    else {
        $ipRows = @(& $rows $ddos)
        $known = @($ipRows | Where-Object { $null -ne (Get-PostureValue $_ 'Protected') })
        $facts.publicIpsInUse = $ipRows.Count
        $facts.publicIpsDdosUnknown = $ipRows.Count - $known.Count
        # The file holds every public IP address attached to something (Resource Graph, read whole): none is nothing to protect.
        if ($ipRows.Count -eq 0) { $notApplicable['AZ-038'] = 'No public IP address attached to anything in the subscriptions.' }
        elseif ($known.Count -eq 0) { $notEvaluated['AZ-038'] = 'None of the public IP addresses could be matched to a virtual network, so whether they inherit DDoS protection is not known.' }
        $bare = @($known | Where-Object { (Get-PostureValue $_ 'Protected') -ne $true })
        $facts.publicIpsUnprotected = $bare.Count
        $affected.publicIpsUnprotected = @($bare | Select-Object -First 500 | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'Name'); detail = "$(if ([string](Get-PostureValue $_ 'ProtectionMode') -eq 'VirtualNetworkInherited') { "inherits from $(if ((Get-PostureValue $_ 'VirtualNetwork')) { (Get-PostureValue $_ 'VirtualNetwork') } else { 'its virtual network' }), which has no DDoS protection plan" } else { 'DDoS protection is off for this address' }), attached to a $([string](Get-PostureValue $_ 'AttachedTo')), $(& $label (Get-PostureValue $_ 'SubscriptionId'))" } })
    }

    # What the profile says of a SIEM. One that names Sentinel can mean a workspace in another tenant (the question says
    # so), so it never stands for the workspaces here. That is why AZ-027 and AZ-057 to AZ-059 carry "coveredBy": [] in
    # the catalog: with siem:* a Sentinel in another tenant would read as covering these workspaces, and one that is
    # here would never be judged. They are not applicable instead, where the profile names another product.
    $siem = Get-PostureSiemAnswer -OrgProfile $OrgProfile
    $noSentinel = 'No Microsoft Sentinel workspace in the subscriptions; OP-001 and AZ-057 ask whether a SIEM receives the logs.'
    # A check that judges how a Sentinel workspace is set up, where its file lists none. There is none, and nothing to
    # judge, when the list is whole and the onboarding state was read for every Log Analytics workspace with Sentinel
    # on for none (sentinelOn false, AZ-057). Otherwise there is no answer: a Sentinel the list does not show may be on,
    # and one the profile names may be in a subscription or tenant this sign-in does not read. Whether a SIEM receives
    # the logs at all stays OP-001's and AZ-057's question.
    $noWorkspace = {
        param([string[]] $Ids, [hashtable] $Cover, [string] $File)
        $why = $(if (-not $Cover.whole) { $Cover.noAnswer }
            elseif ($facts['sentinelOn'] -eq $true) { "Microsoft Sentinel is on in the subscriptions, but $File.json lists no workspace with it, so how it is set up was not read. Collect Azure again ($(Get-PostureResumeCommand -Collector Azure))." }
            elseif ($facts['sentinelOn'] -ne $false) { "No Microsoft Sentinel workspace is listed in the subscriptions, but whether Sentinel is on for every Log Analytics workspace was not read (az-15-sentinel.json and its summary). Collect Azure again ($(Get-PostureResumeCommand -Collector Azure))." }
            elseif ($siem.state -eq 'sentinel') { "The profile names $($siem.name), and no Microsoft Sentinel workspace is in the subscriptions this sign-in reads. It may be in a subscription or tenant this sign-in does not read." })
        foreach ($id in $Ids) { if ($why) { $notEvaluated[$id] = $why } else { $notApplicable[$id] = $noSentinel } }
    }

    # AZ-027: a Sentinel workspace receives Entra, Microsoft 365 and Defender XDR.
    $sentinel = & $load 'az-15-sentinel'
    if ($null -eq $sentinel) { & $missing @('AZ-027') 'az-15-sentinel' }
    else {
        $ws = @(& $rows $sentinel)
        $core = @('AzureActiveDirectory', 'Office365', 'MicrosoftThreatProtection')
        $complete = @($ws | Where-Object { $have = @(([string](Get-PostureValue $_ 'Connectors')) -split ',\s*'); @($core | Where-Object { $_ -notin $have }).Count -eq 0 })
        $facts.sentinelWorkspaces = $ws.Count
        # The connectors are empty on a workspace with none; one without the field cannot say.
        $facts.sentinelWithCoreConnectors = $(if ($complete.Count -gt 0 -or (Test-PostureRowPresent $ws 'Connectors')) { $complete.Count } else { $null })
        $affected.sentinelWithCoreConnectors = @($ws | Where-Object { $_ -notin $complete } | ForEach-Object { $have = @(([string](Get-PostureValue $_ 'Connectors')) -split ',\s*'); [ordered]@{ name = [string](Get-PostureValue $_ 'Workspace'); detail = "missing $(@($core | Where-Object { $_ -notin $have }) -join ', ')" } })
        # AZ-057: where there are log workspaces, Sentinel is on for one. Without a workspace, or with another SIEM,
        # there is nothing to judge; a Sentinel the profile names and this sign-in does not see has no answer.
        $summary = & $load 'az-15-sentinel-summary'
        $logs = Get-PostureValue $summary 'LogWorkspaces'; $onboarded = Get-PostureValue $summary 'OnboardedWorkspaces'; $notAsked = Get-PostureValue $summary 'OnboardingNotRead'
        $facts.logWorkspaces = $logs
        $facts.sentinelOn = $(if ($ws.Count -gt 0 -or [int]$onboarded -ge 1) { $true } elseif ($null -ne $logs -and $null -ne $onboarded -and $null -ne $notAsked -and [int]$notAsked -eq 0) { $false })
        $wsCover = & $coverage $ws 'az-15-sentinel-summary' 50 'Sentinel workspaces'
        if ($ws.Count -eq 0) { & $noWorkspace @('AZ-027') $wsCover 'az-15-sentinel' }
        if ($facts.sentinelOn -ne $true) {
            if ($siem.state -eq 'other') { $notApplicable['AZ-057'] = "The profile names $($siem.name) as the SIEM, so Microsoft Sentinel is not asked for. Verify there that it receives these logs." }
            elseif ($null -eq $logs) { $notEvaluated['AZ-057'] = "az-15-sentinel-summary.json does not say how many Log Analytics workspaces there are. Collect Azure again ($(Get-PostureResumeCommand -Collector Azure))." }
            elseif ([int]$logs -eq 0 -and [int](Get-PostureValue $summary 'DefaultWorkspaces') -ge 1) { $notApplicable['AZ-057'] = "The only Log Analytics workspaces in the subscriptions are the $([int](Get-PostureValue $summary 'DefaultWorkspaces')) that Defender for Cloud makes by itself, which cannot hold Microsoft Sentinel; OP-001 asks whether a SIEM is in place." }
            elseif ([int]$logs -eq 0) { $notApplicable['AZ-057'] = 'No Log Analytics workspace in the subscriptions for Microsoft Sentinel to watch; OP-001 asks whether a SIEM is in place.' }
            elseif ($siem.state -eq 'sentinel') { $notEvaluated['AZ-057'] = "The profile names $($siem.name), and $(if ([int]$logs -eq 1) { 'the 1 Log Analytics workspace this sign-in can see does not have' } else { "none of the $([int]$logs) Log Analytics workspaces this sign-in can see has" }) Microsoft Sentinel. It may be in a subscription or tenant this sign-in does not read." }
            elseif ($siem.state -eq 'unanswered') { $notEvaluated['AZ-057'] = 'The profile does not say whether a SIEM is in place, and another SIEM would watch these logs as well. Answer it with New-PostureProfile.' }
            elseif ($null -eq $facts.sentinelOn) { $notEvaluated['AZ-057'] = "Whether Microsoft Sentinel is on could not be read for every Log Analytics workspace. Collect Azure again ($(Get-PostureResumeCommand -Collector Azure)) with Reader on the subscriptions." }
        }
        # AZ-058: both agent risk logs reach one Sentinel workspace, by one diagnostic setting or several. Asked only of
        # a tenant that has agents, whose risk the logs are about.
        $agentSummary = & $load '10-agent-summary'
        $agents = $(if ($null -ne $agentSummary) { Get-PostureValue $agentSummary 'AgentIdentities' })
        if ($ws.Count -eq 0) { & $noWorkspace @('AZ-058') $wsCover 'az-15-sentinel' }
        elseif ($null -ne $agentSummary -and $null -eq $agents) { $notEvaluated['AZ-058'] = '10-agent-summary.json does not say how many agent identities there are; its NotRead names what could not be read.' }
        elseif ($null -ne $agents -and [int]$agents -eq 0) { $notApplicable['AZ-058'] = 'The tenant has no agent identity, so there is no agent risk to log.' }
        $facts.sentinelAgentRiskLogs = $null
        $entraLogs = & $load 'az-09-entra-diagnostic-settings'
        if ($null -ne $entraLogs) {
            $entraLogs = @(& $rows $entraLogs)
            $same = { param($x) ([string]$x).Trim().TrimEnd('/').ToLowerInvariant() }
            $wanted = @('RiskyAgents', 'AgentRiskEvents')
            # One answer per workspace: which of the two do not reach it. A workspace without its id cannot be matched.
            $short = @(foreach ($w in @($ws | Where-Object { Get-PostureValue $_ 'WorkspaceId' })) {
                    $id = & $same (Get-PostureValue $w 'WorkspaceId')
                    $sent = @($entraLogs | Where-Object { (& $same (Get-PostureValue $_ 'WorkspaceId')) -eq $id } | ForEach-Object { @(Get-PostureValue $_ 'Categories') } | ForEach-Object { [string]$_ })
                    [pscustomobject]@{ Label = [string](Get-PostureValue $w 'Workspace'); Missing = @($wanted | Where-Object { $_ -notin $sent }) }
                })
            # A setting says where it sends (null is nowhere) and what; one without either could be the one.
            $said = (Test-PostureRowValue $ws 'WorkspaceId') -and (Test-PostureRowPresent $entraLogs 'WorkspaceId') -and (Test-PostureRowPresent $entraLogs 'Categories')
            $facts.sentinelAgentRiskLogs = $(if (@($short | Where-Object { $_.Missing.Count -eq 0 }).Count -gt 0) { $true } elseif ($said) { $false })
            $affected.sentinelAgentRiskLogs = @($short | Where-Object { $_.Missing.Count -gt 0 } | ForEach-Object { [ordered]@{ name = $_.Label; detail = "does not receive $($_.Missing -join ', ')" } })
        }
        # The first 50 workspaces are read (az-15-sentinel-summary): one of those that has it answers for the tenant.
        # AZ-027 waits for the solutions, below.
        & $onCoverage 'AZ-058' $wsCover ($facts.sentinelAgentRiskLogs -eq $true)
    }

    # AZ-039 to AZ-050 and AZ-059: how each Microsoft Sentinel workspace is set up, one row per workspace in
    # az-22-sentinel-settings. A part the collector could not read is empty in the row and named in NotRead, and a
    # workspace with an empty field has no answer for the check that reads it. A check that asks for one workspace
    # passes on the first that has it and fails only when every workspace was read and none has it. A check that
    # asks it of every workspace fails on the first that lacks it, and has no answer when none lacks it and one was
    # not read.
    $sentinelChecks = @('AZ-039', 'AZ-040', 'AZ-041', 'AZ-042', 'AZ-043', 'AZ-044', 'AZ-045', 'AZ-046', 'AZ-047', 'AZ-048', 'AZ-049', 'AZ-050', 'AZ-059')
    $settings = & $load 'az-22-sentinel-settings'
    if ($null -eq $settings) { & $missing $sentinelChecks 'az-22-sentinel-settings' }
    else {
        $sw = @(& $rows $settings)
        $facts.sentinelSettingsWorkspaces = $sw.Count
        if ($sw.Count -eq 0) { & $noWorkspace $sentinelChecks (& $coverage $sw 'az-22-sentinel-settings-summary' 50 'Sentinel workspaces') 'az-22-sentinel-settings' }
        else {
            # $one: true when a workspace has it, false when all were read and none has it, otherwise unknown.
            $one = {
                param([string[]] $Field, [scriptblock] $Has)
                $known = @($sw | Where-Object { $w = $_; @($Field | Where-Object { $null -eq (Get-PostureValue $w $_) }).Count -eq 0 })
                if (@($known | Where-Object $Has).Count -gt 0) { return $true }
                if ($known.Count -lt $sw.Count) { return $null }
                return $false
            }
            # $lacking: the workspaces known to lack it, and how many could not be read for it.
            $lacking = {
                param([string[]] $Field, [scriptblock] $Has)
                $known = @($sw | Where-Object { $w = $_; @($Field | Where-Object { $null -eq (Get-PostureValue $w $_) }).Count -eq 0 })
                # $with, never $has: PowerShell variables ignore case, and that would overwrite the parameter.
                $with = @($known | Where-Object $Has)
                @{ rows = @($known | Where-Object { $_ -notin $with }); unread = $sw.Count - $known.Count }
            }
            # Sets a "how many workspaces lack it" fact: the count when one is known to, zero when all were read and
            # none does, unknown when none is known to and some were not read.
            $every = {
                param([string] $Fact, [string[]] $Field, [scriptblock] $Has, [scriptblock] $Detail)
                $l = & $lacking $Field $Has
                $facts[$Fact] = $(if ($l.rows.Count -gt 0) { $l.rows.Count } elseif ($l.unread -gt 0) { $null } else { 0 })
                $affected[$Fact] = @($l.rows | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'Workspace'); detail = [string](& $Detail $_) } })
            }
            $pairs = { param([string] $Text) $map = [ordered]@{}; foreach ($p in @(([string]$Text) -split ';\s*' | Where-Object { $_ -match '=' })) { $k, $val = $p -split '=', 2; $map[$k.Trim()] = $val.Trim() }; $map }
            $substantive = @('Scheduled', 'NRT', 'MicrosoftSecurityIncidentCreation')

            # AZ-039: detection rules beyond Fusion, which is on by default and detects little by itself.
            $facts.sentinelDetectionRules = & $one @('RulesEnabled', 'RuleKinds') { [int](Get-PostureValue $_ 'RulesEnabled') -gt 0 -and @(([string](Get-PostureValue $_ 'RuleKinds')) -split ',\s*' | Where-Object { $_ -in $substantive }).Count -gt 0 }
            $affected.sentinelDetectionRules = @($sw | Where-Object { $null -ne (Get-PostureValue $_ 'RulesEnabled') } | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'Workspace'); detail = "$(Format-PostureCount ([int](Get-PostureValue $_ 'RulesEnabled')) 'rule' 'rules') on$(if ([string](Get-PostureValue $_ 'RuleKinds')) { ": $([string](Get-PostureValue $_ 'RuleKinds'))" })" } })
            # AZ-040 and AZ-041: an automation rule that is on, and one that runs a playbook that is on.
            $facts.sentinelAutomationRule = & $one @('AutomationActive') { [int](Get-PostureValue $_ 'AutomationActive') -ge 1 }
            $withPlaybooks = @($sw | Where-Object { $null -ne (Get-PostureValue $_ 'PlaybookRules') })
            $facts.sentinelPlaybookRules = $(if (@($withPlaybooks | Where-Object { [int](Get-PostureValue $_ 'PlaybookRules') -ge 1 }).Count -gt 0 -or $withPlaybooks.Count -eq $sw.Count) { [int](@($withPlaybooks | ForEach-Object { [int](Get-PostureValue $_ 'PlaybookRules') } | Measure-Object -Sum).Sum) } else { $null })
            $offKnown = @($withPlaybooks | Where-Object { $null -ne (Get-PostureValue $_ 'PlaybooksOff') })
            $facts.sentinelPlaybooksOff = $(if (@($offKnown | Where-Object { [int](Get-PostureValue $_ 'PlaybooksOff') -ge 1 }).Count -gt 0 -or $offKnown.Count -eq $sw.Count) { [int](@($offKnown | ForEach-Object { [int](Get-PostureValue $_ 'PlaybooksOff') } | Measure-Object -Sum).Sum) } else { $null })
            $affected.sentinelPlaybooksOff = @($offKnown | Where-Object { [int](Get-PostureValue $_ 'PlaybooksOff') -ge 1 } | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'Workspace'); detail = "$(Format-PostureCount ([int](Get-PostureValue $_ 'PlaybooksOff')) 'playbook an automation rule runs is' 'playbooks an automation rule runs are') turned off" } })
            # AZ-042: behaviour analytics on, with something to analyse, in every workspace.
            & $every 'sentinelWithoutUeba' @('Ueba') { [string](Get-PostureValue $_ 'Ueba') -eq 'on' -and [string](Get-PostureValue $_ 'UebaSources') } { $(if ([string](Get-PostureValue $_ 'Ueba') -eq 'on') { 'on, with no data source chosen' } else { 'off' }) }
            # AZ-043: threat intelligence indicators in a workspace.
            $facts.sentinelThreatIntel = & $one @('ThreatIndicators') { [int](Get-PostureValue $_ 'ThreatIndicators') -gt 0 }
            # AZ-044: Sentinel's own health and audit events are kept.
            $facts.sentinelHealthLogs = & $one @('HealthLogs') { [string](Get-PostureValue $_ 'HealthLogs') -eq 'on' }
            # AZ-045: how long each workspace keeps security logs to hand, and in total.
            & $every 'sentinelShortRetention' @('RetentionDays', 'TableRetention') {
                [int](Get-PostureValue $_ 'RetentionDays') -ge [int]$t.sentinelInteractiveDays -and @((& $pairs (Get-PostureValue $_ 'TableRetention')).get_Values() | Where-Object { [int]$_ -lt [int]$t.sentinelTotalDays }).Count -eq 0
            } {
                $short = & $pairs (Get-PostureValue $_ 'TableRetention')
                $names = @($short.get_Keys() | Where-Object { [int]$short[$_] -lt [int]$t.sentinelTotalDays } | ForEach-Object { "$_ $($short[$_]) days" })
                (@($(if ([int](Get-PostureValue $_ 'RetentionDays') -lt [int]$t.sentinelInteractiveDays) { "to hand for $([int](Get-PostureValue $_ 'RetentionDays')) days" }), $(if ($names.Count) { "kept in total: $($names -join ', ')" })) | Where-Object { $_ }) -join '; '
            }
            # AZ-046 and AZ-047: a watchlist, and hunting in use.
            # A watchlist marked deleted is none. Evidence from before that was read (no ActiveWatchlists) counts them all,
            # so it answers only where it counted none.
            $activeLists = { param($w) $n = Get-PostureValue $w 'ActiveWatchlists'; $all = Get-PostureValue $w 'Watchlists'; if ($null -ne $n) { [int]$n } elseif ($null -ne $all -and [int]$all -eq 0) { 0 } }
            $facts.sentinelWatchlist = $(if (@($sw | Where-Object { $n = & $activeLists $_; $null -ne $n -and $n -ge 1 }).Count -gt 0) { $true } elseif (@($sw | Where-Object { $null -eq (& $activeLists $_) }).Count -gt 0) { $null } else { $false })
            $countedAll = @($sw | Where-Object { $null -eq (& $activeLists $_) -and $null -ne (Get-PostureValue $_ 'Watchlists') })
            if ($null -eq $facts.sentinelWatchlist -and $countedAll.Count -gt 0) { $notEvaluated['AZ-046'] = "$(Format-PostureCount $countedAll.Count 'workspace has' 'workspaces have') watchlists, and the evidence does not say whether they are deleted ones (ActiveWatchlists), which this version of TenantKeep collects. Collect Azure again ($(Get-PostureResumeCommand -Collector Azure))." }
            # A bookmark is what a hunt leaves. Saved hunting queries are not counted: the solutions installed from
            # the Content hub add their own, and the saved searches the collector reads do not say who wrote one
            # (verify; Sentinel's content metadata would, and is not read). Saved queries with no bookmark are
            # therefore no answer, never a pass and never a fail.
            $facts.sentinelHunting = & $one @('Bookmarks') { [int](Get-PostureValue $_ 'Bookmarks') -ge 1 }
            if ($facts.sentinelHunting -eq $false -and @($sw | Where-Object { [int](Get-PostureValue $_ 'HuntingQueries') -ge 1 }).Count -gt 0) {
                $facts.sentinelHunting = $null
                $notEvaluated['AZ-047'] = 'No workspace has a hunting bookmark, and the saved hunting queries there may be the ones the installed solutions brought, which the evidence cannot tell from your own. Check Hunting in the Sentinel portal for queries your team runs.'
            }
            # How many saved queries a workspace has was not read: which of the two it is, is not known either.
            $queriesUnsaid = @($sw | Where-Object { $null -eq (Get-PostureValue $_ 'HuntingQueries') })
            if ($facts.sentinelHunting -eq $false -and $queriesUnsaid.Count -gt 0) {
                $facts.sentinelHunting = $null
                $notEvaluated['AZ-047'] = "No workspace has a hunting bookmark, and the evidence does not say how many saved hunting queries $(Format-PostureCount $queriesUnsaid.Count 'workspace has' 'workspaces have'). Saved queries could be your team's own, so this is no finding. Collect Azure again ($(Get-PostureResumeCommand -Collector Azure)), or check Hunting in the Sentinel portal."
            }
            # AZ-048 and AZ-049: every workspace has a workbook, and a data collection rule that sends to it.
            & $every 'sentinelWithoutWorkbook' @('Workbooks') { [int](Get-PostureValue $_ 'Workbooks') -ge 1 } { 'no workbook' }
            & $every 'sentinelWithoutCollectionRule' @('CollectionRules') { [int](Get-PostureValue $_ 'CollectionRules') -ge 1 } { 'no data collection rule sends to it' }
            # AZ-050: the tables detection reads are on the Analytics plan.
            & $every 'sentinelOffPlanTables' @('TablePlans') { @((& $pairs (Get-PostureValue $_ 'TablePlans')).get_Values() | Where-Object { $_ -ne 'Analytics' }).Count -eq 0 } { $plans = & $pairs (Get-PostureValue $_ 'TablePlans'); @($plans.get_Keys() | Where-Object { $plans[$_] -ne 'Analytics' } | ForEach-Object { "$_ on $($plans[$_])" }) -join ', ' }
            # AZ-027 and AZ-059: a solution from the Content hub, by its whole name, in a workspace. Defender XDR's
            # carries its connector, and had another name before.
            $installed = { param($w, [string[]] $Names) @(([string](Get-PostureValue $w 'Solutions')) -split ';\s*' | Where-Object { $_ -in $Names }).Count -gt 0 }
            $facts.sentinelDefenderXdrSolution = & $one @('Solutions') { & $installed $_ @('Microsoft Defender XDR', 'Microsoft 365 Defender') }
            $facts.sentinelPurviewSolution = & $one @('Solutions') { & $installed $_ @('Microsoft Purview Information Protection') }
            if ($facts.sentinelDefenderXdrSolution -eq $false) { $affected.sentinelWithCoreConnectors = @(@($affected.sentinelWithCoreConnectors) + @($sw | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'Workspace'); detail = 'the Microsoft Defender XDR solution is not installed' } }) | Where-Object { $_ }) }
            $labels = & $load 'pv-01-sensitivity-labels'
            if ($null -ne $labels -and @(& $rows $labels).Count -eq 0) { $notApplicable['AZ-059'] = 'The tenant has no sensitivity label, so there is no label activity to send.' }
            $unread = @($sw | Where-Object { [string](Get-PostureValue $_ 'NotRead') })
            if ($unread.Count -gt 0) { foreach ($id in $sentinelChecks) { $notes[$id] = "Not everything could be read in $($unread.Count) of $(Format-PostureCount $sw.Count 'workspace' 'workspaces'): $(@($unread | ForEach-Object { "$([string](Get-PostureValue $_ 'Workspace')) ($([string](Get-PostureValue $_ 'NotRead')))" }) -join '; ')." } }
            # The first 50 workspaces are read. Beyond them, a check that asks for one workspace answers when one of
            # those read has it, and one that asks it of every workspace when one of those read lacks it.
            $swCover = & $coverage $sw 'az-22-sentinel-settings-summary' 50 'Sentinel workspaces'
            $answered = [ordered]@{
                'AZ-039' = ($facts.sentinelDetectionRules -eq $true); 'AZ-040' = ($facts.sentinelAutomationRule -eq $true); 'AZ-041' = ($facts.sentinelPlaybooksOff -ge 1)
                'AZ-042' = ($facts.sentinelWithoutUeba -ge 1); 'AZ-043' = ($facts.sentinelThreatIntel -eq $true); 'AZ-044' = ($facts.sentinelHealthLogs -eq $true)
                'AZ-045' = ($facts.sentinelShortRetention -ge 1); 'AZ-046' = ($facts.sentinelWatchlist -eq $true); 'AZ-047' = ($facts.sentinelHunting -eq $true)
                'AZ-048' = ($facts.sentinelWithoutWorkbook -ge 1); 'AZ-049' = ($facts.sentinelWithoutCollectionRule -ge 1); 'AZ-050' = ($facts.sentinelOffPlanTables -ge 1)
                'AZ-059' = ($facts.sentinelPurviewSolution -eq $true)
            }
            foreach ($id in $sentinelChecks) { & $onCoverage $id $swCover ([bool]$answered[$id]) }
        }
    }
    # AZ-027 stands on both files: the first 50 workspaces are read, and one with the connectors and one with the
    # solution answer for the tenant.
    if ($null -ne $sentinel) {
        $passes = $facts.sentinelWithCoreConnectors -ge 1 -and $facts['sentinelDefenderXdrSolution'] -eq $true
        & $onCoverage 'AZ-027' (& $coverage @(& $rows $sentinel) 'az-15-sentinel-summary' 50 'Sentinel workspaces') $passes
        if ($null -ne $settings) { & $onCoverage 'AZ-027' (& $coverage @(& $rows $settings) 'az-22-sentinel-settings-summary' 50 'Sentinel workspaces') $passes }
    }
    # A workspace that is there is judged, whatever SIEM the profile names: someone pays for it and may rely on it. With
    # another SIEM and no Sentinel listed there is nothing to ask. A Sentinel its onboarding state shows, and the list
    # does not, was not read, so it keeps no answer.
    $listed = @(& $rows $sentinel).Count + @(& $rows $settings).Count
    if ($siem.state -eq 'other' -and $listed -eq 0 -and $facts['sentinelOn'] -ne $true) {
        # Where the onboarding state was not read, a Sentinel that is not listed can be there.
        $sentinelNone = $(if ($facts['sentinelOn'] -eq $false) { 'the subscriptions have no Microsoft Sentinel workspace' } else { 'no Sentinel workspace is listed in the subscriptions' })
        foreach ($id in @('AZ-027', 'AZ-058') + $sentinelChecks) {
            $notEvaluated.Remove($id)
            $notApplicable[$id] = "The profile names $($siem.name) as the SIEM and $sentinelNone. Verify there that it receives these logs."
        }
    }

    # AZ-028: Entra Domain Services without NTLMv1, TLS 1.0, RC4 or NTLM password hashes it does not need.
    $ds = & $load 'az-16-entra-domain-services'
    if ($null -eq $ds) { & $missing @('AZ-028') 'az-16-entra-domain-services' }
    else {
        $weakDs = @(& $rows $ds | ForEach-Object {
                $x = $_; $why = @(@(@('NTLMv1', 'NtlmV1'), @('TLS 1.0', 'TlsV1'), @('Kerberos RC4', 'KerberosRc4Encryption'), @('NTLM password sync', 'SyncNtlmPasswords')) | Where-Object { [string](& $v $x $_[1]) -eq 'Enabled' } | ForEach-Object { $_[0] })
                if ($why.Count) { [ordered]@{ name = [string](Get-PostureValue $x 'Name'); detail = "$($why -join ', ') on" } }
            })
        # Each of the four is Enabled or Disabled; any other value could be on, and leaves the count unknown.
        $dsOdd = @(& $rows $ds | Where-Object { $x = $_; @('NtlmV1', 'TlsV1', 'KerberosRc4Encryption', 'SyncNtlmPasswords' | Where-Object { $null -ne (& $v $x $_) -and [string](& $v $x $_) -notin 'Enabled', 'Disabled' }).Count -gt 0 })
        $facts.entraDomainServicesWeak = $(if ($dsOdd.Count -eq 0 -and (Test-PostureRowValue @(& $rows $ds) 'NtlmV1', 'TlsV1', 'KerberosRc4Encryption', 'SyncNtlmPasswords')) { $weakDs.Count } else { $null })
        if (@(& $rows $ds).Count -eq 0) { $notApplicable['AZ-028'] = 'No Entra Domain Services in the subscriptions.' }
        $affected.entraDomainServicesWeak = @($weakDs)
    }

    # AZ-029: what Azure Policy found. The share of evaluated resources that break no policy, across the
    # subscriptions, and the assignments most resources break. No evaluated resources is no answer: either nothing
    # is assigned (AZ-002 and AZ-008 say so) or the first evaluation has not run.
    $compliance = & $load 'az-03-policy-compliance'
    if ($null -eq $compliance) { & $missing @('AZ-029') 'az-03-policy-compliance' }
    else {
        $evaluated = [long](@(& $rows $compliance | ForEach-Object { [long](& $v $_ 'Resources') } | Measure-Object -Sum).Sum)
        $breaking = [long](@(& $rows $compliance | ForEach-Object { [long](& $v $_ 'NonCompliant') } | Measure-Object -Sum).Sum)
        # A row that does not say how many resources were evaluated, or how many break a policy, has no answer.
        if (-not (Test-PostureRowValue @(& $rows $compliance) 'Resources', 'NonCompliant')) { $evaluated = 0; $breaking = 0; $notEvaluated['AZ-029'] = 'A row of az-03-policy-compliance.json does not say how many resources were evaluated, or how many are not compliant.' }
        $facts.policyEvaluatedResources = $evaluated
        $facts.policyNonCompliantResources = $breaking
        if ($notEvaluated.ContainsKey('AZ-029')) { $facts.policyNonCompliantResources = $null }
        elseif ($evaluated -eq 0) { $notEvaluated['AZ-029'] = 'Azure Policy has evaluated no resources in the subscriptions that were read: nothing is assigned, or the first evaluation has not run.' }
        else {
            $facts.policyCompliancePct = [Math]::Round(100.0 * ($evaluated - $breaking) / $evaluated, 1)
            $names = @{}; foreach ($a in @(& $rows (& $load 'az-03-policy-assignments'))) { $names[([string](& $v $a 'Id')).ToLowerInvariant()] = [string](& $v $a 'DisplayName') }
            $worst = @(& $rows (& $load 'az-03-policy-noncompliant-assignments') | Sort-Object { - [long](& $v $_ 'Resources') })
            $facts.policyNonCompliantAssignments = $worst.Count
            $affected.policyNonCompliantAssignments = @($worst | ForEach-Object {
                    $id = ([string](& $v $_ 'AssignmentId')).ToLowerInvariant()
                    [ordered]@{ name = $(if ($names.ContainsKey($id) -and $names[$id]) { $names[$id] } else { [string](& $v $_ 'Assignment') }); detail = (Format-PostureCount ([long](& $v $_ 'Resources')) 'resource not compliant' 'resources not compliant') }
                })
        }
    }

    # AZ-030: Azure Lighthouse. Another tenant holding a role over a subscription or resource group here, by an
    # offer that was accepted once and stays until someone removes it. Roles that only read are left alone; a
    # delegation with any other role, or one whose roles could not be read, is listed to be justified.
    $lighthouse = & $load 'az-17-lighthouse-delegations'
    if ($null -eq $lighthouse) { & $missing @('AZ-030') 'az-17-lighthouse-delegations' }
    else {
        # Built-in roles that read and change nothing, and the role that lets the managing tenant end its own delegation.
        $readOnly = @{
            'acdd72a7-3385-48ef-bd42-f606fba81ae7' = 'Reader'; '39bc4728-0917-49c7-9d2c-d95423bc2eb4' = 'Security Reader'; '43d0d8ad-25c7-4714-9337-8ba259a9fe05' = 'Monitoring Reader'
            '73c42c96-874c-492b-b04d-ab87d138a893' = 'Log Analytics Reader'; '91c1777a-f3dc-4fae-b103-61d183457e46' = 'Managed Services Registration assignment Delete Role'
        }
        $known = @{ 'b24988ac-6180-42a0-ab88-20f7382dd24c' = 'Contributor'; '8e3af657-a8ff-443c-a75c-2fe8c4bcb635' = 'Owner'; '18d7d88d-d35e-4fb5-a5c3-7773c20a72d9' = 'User Access Administrator'; '9980e02c-c2be-4d73-94e8-173b1dc7cf3c' = 'Virtual Machine Contributor'; 'fb1c8493-542b-48eb-b624-b4c8fea62acd' = 'Security Admin' }
        $roleName = { param([string] $Id) if ($readOnly.ContainsKey($Id)) { $readOnly[$Id] } elseif ($known.ContainsKey($Id)) { $known[$Id] } else { "role $Id" } }
        $all = @(& $rows $lighthouse)
        $toJustify = @(foreach ($d in $all) {
                $roles = @((([string](& $v $d 'Roles')) + ';' + ([string](& $v $d 'EligibleRoles'))) -split ';' | Where-Object { $_ } | Sort-Object -Unique)
                $beyondRead = @($roles | Where-Object { -not $readOnly.ContainsKey($_) })
                $read = (& $v $d 'DefinitionRead')
                if ("$read" -ne 'False' -and $read -ne $false -and $beyondRead.Count -eq 0) { continue }
                $where = $(if ([string](& $v $d 'ResourceGroup')) { "resource group $([string](& $v $d 'ResourceGroup')) in $([string](& $v $d 'SubscriptionId'))" } else { "subscription $([string](& $v $d 'SubscriptionId'))" })
                $who = $(if ([string](& $v $d 'ManagedByTenantName')) { [string](& $v $d 'ManagedByTenantName') } elseif ([string](& $v $d 'ManagedByTenantId')) { "tenant $([string](& $v $d 'ManagedByTenantId'))" } else { 'a tenant that could not be read' })
                [ordered]@{ name = "$(if ([string](& $v $d 'Offer')) { [string](& $v $d 'Offer') } else { 'Delegation' }), managed by $who"; detail = "$where`: $(if ($beyondRead.Count -gt 0) { @($beyondRead | ForEach-Object { & $roleName $_ }) -join ', ' } else { 'roles could not be read' })" }
            })
        $facts.lighthouseDelegations = $all.Count
        $facts.lighthouseWriteDelegations = $toJustify.Count
        $affected.lighthouseWriteDelegations = @($toJustify)
    }

    # AZ-054 (Maester MT.1064): who may create management groups, a setting of the root group alone. A 404 is what Azure
    # answers where the hierarchy settings are not there, which Microsoft does not say the meaning of (verify: a tenant
    # that never set one may answer so), so it is no answer.
    $mg = & $load 'az-01-management-group-settings'
    if ($null -eq $mg) { & $missing @('AZ-054') 'az-01-management-group-settings' }
    else {
        $setting = @(& $rows $mg | Select-Object -First 1)
        $facts.managementGroupCreationRestricted = $(if ($setting.Count -gt 0) { Get-PostureFlag $setting[0] 'RequireAuthorizationForGroupCreation' })
        if ($null -eq $facts.managementGroupCreationRestricted) {
            $notEvaluated['AZ-054'] = $(if ($setting.Count -eq 0 -or -not (Get-PostureText $setting[0] 'RootGroup')) { 'The root management group was not among the groups this sign-in can see: the tenant may have none yet, or the sign-in needs Reader on it.' }
                elseif ((Get-PostureFlag $setting[0] 'SettingsFound') -eq $false) { 'Azure has no hierarchy settings to read on the root management group (404). Open the Settings page of the root group in the Azure portal to see whether write permissions are required for creating management groups.' }
                else { "az-01-management-group-settings.json does not say whether creating a management group needs permission. Collect Azure again ($(Get-PostureResumeCommand -Collector Azure))." })
        }
    }

    # AZ-060 (Maester MT.1227): subscriptions blocked from leaving the tenant and from being brought into it, by the
    # tenant's subscription policy. A policy never saved (PolicySaved false: Azure answered TenantPolicyNotFound) blocks
    # both, as Microsoft's page on subscription policies says of every tenant since 1 May 2026 and recommends; a tenant
    # that saved Allow everyone before then keeps it, and the saved setting is what is judged. A direction that is open
    # is a finding whatever the other says; a setting the file does not carry is unknown.
    $subPolicy = & $load 'az-01-subscription-policy'
    if ($null -eq $subPolicy) { & $missing @('AZ-060') 'az-01-subscription-policy' }
    else {
        $doc = @(& $rows $subPolicy | Select-Object -First 1)
        $saved = $(if ($doc.Count -gt 0) { Get-PostureFlag $doc[0] 'PolicySaved' })
        $again = "Collect Azure again ($(Get-PostureResumeCommand -Collector Azure))."
        if ($saved -eq $false) {
            $facts.subscriptionTransferDirectionsOpen = 0
            $affected.subscriptionTransferDirectionsOpen = @()
            $reasons['AZ-060'] = 'The tenant never saved a subscription policy, and since 1 May 2026 a tenant without one blocks subscriptions from leaving and entering it (Microsoft''s page on subscription policies). Save the policy with both set to Allow no users to keep that if the default changes.'
        }
        elseif ($null -eq $saved) { $facts.subscriptionTransferDirectionsOpen = $null; $notEvaluated['AZ-060'] = "az-01-subscription-policy.json does not say whether the tenant saved a subscription policy. $again" }
        else {
            $open = [System.Collections.Generic.List[object]]::new(); $unsaid = 0
            foreach ($d in @(@{ key = 'BlockSubscriptionsLeavingTenant'; name = 'Subscriptions leaving the tenant'; detail = 'Allow all users: an owner of a subscription can move it, with its resources, to another tenant' }, @{ key = 'BlockSubscriptionsIntoTenant'; name = 'Subscriptions entering the tenant'; detail = 'Allow all users: someone can bring in a subscription made in another tenant, with what it holds' })) {
                $block = Get-PostureFlag $doc[0] $d.key
                if ($block -eq $false) { $open.Add([ordered]@{ name = $d.name; detail = $d.detail }) } elseif ($null -eq $block) { $unsaid++ }
            }
            $facts.subscriptionTransferDirectionsOpen = $(if ($open.Count -gt 0 -or $unsaid -eq 0) { $open.Count } else { $null })
            $affected.subscriptionTransferDirectionsOpen = $open.ToArray()
            if ($unsaid -gt 0) {
                if ($open.Count -gt 0) { $notes['AZ-060'] = 'Judged on one direction: az-01-subscription-policy.json does not say the other.' }
                else { $notEvaluated['AZ-060'] = "az-01-subscription-policy.json does not say whether subscriptions may leave the tenant, or enter it. $again" }
            }
        }
    }

    # A subscription in a state this version does not know: the facts once more with it Enabled, named by its name and
    # id, with the state as Azure gave it.
    $alternatives = $null
    if (-not $UnknownStateAs -and $oddSubs.Count -gt 0) {
        $named = @($oddSubs | Select-Object -First 5 | ForEach-Object { "$([string](Get-PostureValue $_ 'Name')) ($([string](Get-PostureValue $_ 'SubscriptionId'))): '$([string](Get-PostureValue $_ 'State'))'" })
        $more = $(if ($oddSubs.Count -gt 5) { " and $($oddSubs.Count - 5) more" } else { '' })
        $alternatives = @{
            reason    = "$($oddSubs.Count) subscription$(if ($oddSubs.Count -eq 1) { ' is' } else { 's are' }) in a state TenantKeep does not know, so whether $(if ($oddSubs.Count -eq 1) { 'it is' } else { 'they are' }) in use is not known, and the answer turns on it: $($named -join '; ')$more. Check the subscription in the Azure portal; a later version of TenantKeep may know the state."
            # A person can read the state in the Azure portal, so the AI brief asks for it under this cause.
            cause     = 'subscriptionState'
            notJudged = "Not judged: $($oddSubs.Count) subscription$(if ($oddSubs.Count -eq 1) { '' } else { 's' }) in a state TenantKeep does not know ($($named -join '; ')$more). The check fails whether or not $(if ($oddSubs.Count -eq 1) { 'it is' } else { 'they are' }) in use."
            results   = @(Get-PostureAzureFact -Evidence $Evidence -OrgProfile $OrgProfile -Thresholds $Thresholds -UnknownStateAs 'Enabled')
        }
    }
    return @{ alternatives = $alternatives; available = $true; facts = $facts; affected = $affected; notEvaluated = $notEvaluated; notApplicable = $notApplicable; notes = $notes; reasons = $reasons; evidence = @('az-01-subscriptions.json', 'az-05-role-assignments.json', 'az-12-open-management-ports.json', 'az-13-budgets.json', 'az-14-backup-vaults.json', 'az-15-sentinel.json', 'az-16-entra-domain-services.json') }
}
