# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Invoke-PostureAzureCollection {
    <#
    .SYNOPSIS
        The Azure collector (spec 4.13): subscriptions and management groups, Defender for Cloud plans, contacts,
        secure scores and assessments, policy assignments, activity log exports, role assignments and definitions,
        classic administrators, Lighthouse delegations, the federated credentials of user-assigned managed identities,
        resource hygiene (tags, locks, orphans), Key Vault, storage and SQL posture, Entra Connect Health, the Entra
        diagnostic settings that feed the log export check, and the tenant's subscription policy.
    .DESCRIPTION
        Needs a Connect-AzAccount session with Reader on the subscriptions (or the management group) and Security
        Reader; never connects. Resource Graph at tenant scope carries the fleet-wide reads; per-subscription REST reads
        go to every enabled subscription. Three lists are read further for their first items only (Limit-PostureList):
        50 Sentinel workspaces for their connectors and their configuration, and 200 network resources for their
        diagnostic settings; each summary says how many there are. Every call goes through the two Get-only entry points. API versions are pinned
        per call; items marked (verify) are confirmed against documentation only until the first live run.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] [string] $Folder)

    $ErrorActionPreference = 'Stop'
    $files = [System.Collections.Generic.List[string]]::new()
    $save = { param($Data, [string] $Name, [bool] $Csv = $false) $files.Add((Write-PostureEvidence -Folder $Folder -Name $Name -InputObject $Data -AsArray -Csv:$Csv)) }
    $saveOne = { param($Data, [string] $Name) $files.Add((Write-PostureEvidence -Folder $Folder -Name $Name -InputObject $Data)) }
    $q = { param([string] $Kql) @(Invoke-PostureAzureQuery -Query $Kql) }
    $rest = { param([string] $Path) @(Invoke-PostureAzureRequest -Path $Path) }
    # One resource, not a list: a settings object, a workspace. A list read throws on an answer without 'value'.
    $restOne = { param([string] $Path) Invoke-PostureAzureRequest -Path $Path -Single }
    $v = { param($o, [string] $p) Get-PostureValue $o $p }
    $str = { param($x) [string]$x }
    # A row property from what Azure sent: left out of the JSON row when the object does not have it, null when it
    # has it with no value (Get-PostureReturnedValue); -Then turns a returned value into what the row holds. In a CSV
    # the column stays and the cell is empty, which the readers take for no value. A Resource Graph row carries
    # every column its query projects, so those are read as they are.
    $given = { param($o, [string] $p, [scriptblock] $Then) Get-PostureReturnedValue -Object $o -Path $p -Then $Then }
    $asText = $str

    # ---------- 1. Subscriptions and management groups ----------
    $subs = @(Invoke-PostureStep -Label 'Azure subscriptions' -Folder $Folder -Script {
            $rows = & $q "resourcecontainers | where type == 'microsoft.resources/subscriptions' | project subscriptionId, name, state = tostring(properties.state), chain = properties.managementGroupAncestorsChain | order by subscriptionId asc"
            $flat = @($rows | ForEach-Object {
                    $chainObjects = @(& $v $_ 'chain')
                    $chain = @($chainObjects | ForEach-Object { [string](& $v $_ 'displayName') } | Where-Object { $_ })
                    $chainNames = @($chainObjects | ForEach-Object { [string](& $v $_ 'name') } | Where-Object { $_ })
                    [ordered]@{ SubscriptionId = (& $str $_.subscriptionId); Name = (& $str $_.name); State = (& $str $_.state); ManagementGroupChain = ($chain -join ' / '); ManagementGroupNames = $chainNames; AtTenantRoot = ($chain.Count -le 1); DetailRead = $false }
                })
            # The per-subscription reads below (Defender plans, contacts, activity log export, classic administrators,
            # budgets, spend) go to every enabled subscription. DetailRead says which of them answered every one of
            # those reads, so the checks judge those and say how many were left out, and never count a subscription
            # that was not read as a gap. It is false here and set once the reads are done: a run that stops in
            # between leaves a list that claims nothing.
            & $save $flat 'az-01-subscriptions' $true
            $flat
        })
    $subIds = @($subs | Where-Object { $_ -and $_.State -eq 'Enabled' } | ForEach-Object { $_.SubscriptionId })
    # The per-subscription steps read the list above. When it was not read they are not attempted: run over no
    # subscriptions, each would finish and save an empty file, as if the tenant had none.
    $needsList = @{ 'Azure subscriptions' = 'the subscription list was not read' }
    # One read per subscription. A subscription that refuses costs its own rows, never the step's: the others are
    # read and written, the refusal is kept against the subscription, and the step is logged once with how many refused.
    $subErrors = @{}; $subFailures = @{}
    $eachSub = {
        param([string] $What, [scriptblock] $Read, [string[]] $Only = $subIds)
        $subFailures[$What] = @{ n = 0; first = $null; of = @($Only).Count }
        $done = 0
        foreach ($sub in $Only) {
            try { & $Read $sub }
            catch {
                $message = (([string]$_.Exception.Message) -replace '\s*[\r\n]+\s*', ' ').Trim()
                $subFailures[$What].n++
                if (-not $subFailures[$What].first) { $subFailures[$What].first = "$($sub): $message" }
                if (-not $subErrors.ContainsKey($sub)) { $subErrors[$sub] = [System.Collections.Generic.List[string]]::new() }
                $subErrors[$sub].Add("$($What): $message")
            }
            $done++
            if ($script:PostureProgress -and @($Only).Count -gt 20 -and $done % 20 -eq 0) { $script:PostureProgress.label = "$($What): $done of $(@($Only).Count) subscriptions"; Write-PostureProgress }
        }
    }
    $refusals = { param([string] $What) if ($subFailures[$What].n -gt 0) { throw "$What could not be read for $($subFailures[$What].n) of $($subFailures[$What].of) subscriptions. The first: $($subFailures[$What].first)" } }
    Invoke-PostureStep -Label 'Azure management groups' -Folder $Folder -Script {
        $rows = & $q "resourcecontainers | where type == 'microsoft.management/managementgroups' | project name, displayName = tostring(properties.displayName), parent = tostring(properties.details.parent.name) | order by name asc"
        & $save @($rows | ForEach-Object { [ordered]@{ Name = (& $str $_.name); DisplayName = (& $str $_.displayName); Parent = (& $str $_.parent) } }) 'az-01-management-groups' $true
    } | Out-Null

    Invoke-PostureStep -Label 'Azure management group settings' -Folder $Folder -Script {
        # Whether creating a management group needs write permission on the root one (AZ-054, Maester MT.1064). The root
        # group's name is the tenant's id; a sign-in with no role on the root group does not see it. Reader on the root
        # group is expected to be enough, as its actions are */read (verify).
        $root = @(& $q "resourcecontainers | where type == 'microsoft.management/managementgroups' | where name =~ tostring(tenantId) | project name | order by name asc" | Select-Object -First 1)
        $doc = [ordered]@{ RootGroup = $(if ($root.Count -gt 0) { & $str $root[0].name }); SettingsFound = $false }
        if ($root.Count -gt 0) {
            # A 404 is an answer, with no setting in it: recorded, not logged as a failed read. Anything else is a failure.
            $settings = @(try { & $restOne "/providers/Microsoft.Management/managementGroups/$($doc.RootGroup)/settings/default?api-version=2020-05-01" } catch { if ($_.Exception.Data['StatusCode'] -eq 404) { $null } else { throw } })
            $found = @($settings | Where-Object { $_ } | Select-Object -First 1)
            if ($found.Count -gt 0) { $doc.SettingsFound = $true; $doc.RequireAuthorizationForGroupCreation = (& $given $found[0] 'properties.requireAuthorizationForGroupCreation') }
        }
        & $saveOne $doc 'az-01-management-group-settings'
    } | Out-Null

    Invoke-PostureStep -Label 'Azure subscription policy' -Folder $Folder -Script {
        # Whether subscriptions may be moved out of the tenant or into it (AZ-060, Maester MT.1227): the tenant's
        # subscription policy, one object at tenant scope. Microsoft's page on subscription policies (2026-04-15) says
        # every user can read it, and that since 1 May 2026 a tenant that never set it blocks both. Azure answers a
        # tenant that never saved one with the error code TenantPolicyNotFound, as Maester 3.0.0 reads it (verify on a
        # live tenant): that is recorded as PolicySaved false, an answer. Any other refusal fails the step. A setting
        # Azure does not send is left out of the file. The exempted users are not read: Microsoft shows them to Global
        # Administrators alone.
        $doc = [ordered]@{ PolicySaved = $true }
        $answer = @(try { & $restOne '/providers/Microsoft.Subscription/policies/default?api-version=2021-10-01' } catch { if ($_.Exception.Data['ErrorCode'] -eq 'TenantPolicyNotFound') { $doc.PolicySaved = $false } else { throw } })
        if ($doc.PolicySaved) {
            $policy = @($answer | Where-Object { $_ } | Select-Object -First 1)
            if ($policy.Count -eq 0) { throw 'Azure answered the subscription policy read with nothing, so whether subscriptions may move is not known.' }
            $doc.BlockSubscriptionsLeavingTenant = (& $given $policy[0] 'properties.blockSubscriptionsLeavingTenant')
            $doc.BlockSubscriptionsIntoTenant = (& $given $policy[0] 'properties.blockSubscriptionsIntoTenant')
        }
        & $saveOne $doc 'az-01-subscription-policy'
    } | Out-Null

    # ---------- 2. Defender for Cloud ----------
    Invoke-PostureStep -Label 'Defender for Cloud plans' -Folder $Folder -DependsOn $needsList -Script {
        $rows = & $eachSub 'Defender for Cloud plans' {
            param($s)
            foreach ($p in @(& $rest "/subscriptions/$s/providers/Microsoft.Security/pricings?api-version=2024-01-01")) { [ordered]@{ SubscriptionId = $s; Plan = (& $given $p 'name'); Tier = (& $given $p 'properties.pricingTier'); SubPlan = (& $given $p 'properties.subPlan') } }
        }
        & $save @($rows) 'az-02-defender-pricings' $true
        & $refusals 'Defender for Cloud plans'
    } | Out-Null
    Invoke-PostureStep -Label 'Defender for Cloud security contacts' -Folder $Folder -DependsOn $needsList -Script {
        # The 2023-12-01-preview shape carries notificationsSources (sourceType Alert with minimalSeverity) and isEnabled; older contacts carry alertNotifications. Both are read (live shape confirmed 2026-10-15).
        $rows = & $eachSub 'Defender for Cloud security contacts' {
            param($s)
            foreach ($c in @(& $rest "/subscriptions/$s/providers/Microsoft.Security/securityContacts?api-version=2023-12-01-preview")) {
                $alertSource = @(@(& $v $c 'properties.notificationsSources') | Where-Object { [string](& $v $_ 'sourceType') -eq 'Alert' } | Select-Object -First 1)
                $minimal = & $v $c 'properties.alertNotifications.minimalSeverity'
                if (-not $minimal -and $alertSource.Count -gt 0) { $minimal = & $v $alertSource[0] 'minimalSeverity' }
                $state = & $v $c 'properties.alertNotifications.state'
                if (-not $state) { $state = $(if ($alertSource.Count -gt 0) { 'On' } elseif ((& $v $c 'properties.notificationsSources')) { 'Off' } else { $null }) }
                # A contact without addresses, or of the older shape without the switch, is written as null for either, which
                # AZ-005 reads as no address and as not switched off.
                [ordered]@{ SubscriptionId = $s; Name = (& $given $c 'name'); Emails = (& $v $c 'properties.emails'); AlertState = $state; MinimalSeverity = $minimal; NotifyRoles = @(@(& $v $c 'properties.notificationsByRole.roles') | ForEach-Object { [string]$_ }); IsEnabled = (& $v $c 'properties.isEnabled') }
            }
        }
        & $save @($rows) 'az-02-security-contacts' $true
        & $refusals 'Defender for Cloud security contacts'
    } | Out-Null
    Invoke-PostureStep -Label 'Azure Secure Score and assessments' -Folder $Folder -Script {
        $scores = & $q "securityresources | where type == 'microsoft.security/securescores' | project subscriptionId, name, current = todouble(properties.score.current), max = todouble(properties.score.max), percentage = todouble(properties.score.percentage) | order by subscriptionId asc, name asc"
        & $save @($scores | ForEach-Object { [ordered]@{ SubscriptionId = (& $str $_.subscriptionId); Name = (& $str $_.name); Current = $_.current; Max = $_.max; Percentage = $_.percentage } }) 'az-02-secure-scores' $true
        $summary = & $q "securityresources | where type == 'microsoft.security/assessments' | extend status = tostring(properties.status.code), severity = tostring(properties.metadata.severity) | summarize Count = count() by subscriptionId, status, severity | order by subscriptionId asc, status asc, severity asc"
        & $save @($summary | ForEach-Object { [ordered]@{ SubscriptionId = (& $str $_.subscriptionId); Status = (& $str $_.status); Severity = (& $str $_.severity); Count = [int]$_.Count } }) 'az-02-assessments-summary' $true
        # The type says whether a recommendation is Microsoft's (BuiltIn) or the customer's own (CustomPolicy,
        # CustomerManaged): Microsoft's Resource Graph sample reads it at properties.metadata.assessmentType
        # (learn.microsoft.com/azure/defender-for-cloud/resource-graph-samples, ms.date 2025-05-18, read 2026-12-01). A copy
        # of the report made to share hides the name of any that is not Microsoft's.
        $top = & $q "securityresources | where type == 'microsoft.security/assessments' | where tostring(properties.status.code) == 'Unhealthy' | extend severity = tostring(properties.metadata.severity), displayName = tostring(properties.displayName), assessmentType = tostring(properties.metadata.assessmentType) | summarize Affected = count() by displayName, severity, assessmentType | top 50 by Affected desc"
        & $save @($top | ForEach-Object { [ordered]@{ Recommendation = (& $str $_.displayName); AssessmentType = (& $str $_.assessmentType); Severity = (& $str $_.severity); Affected = [int]$_.Affected } }) 'az-02-assessments-top' $true
    } | Out-Null

    # ---------- 3. Policy ----------
    Invoke-PostureStep -Label 'Azure Policy assignments' -Folder $Folder -Script {
        $rows = & $q "policyresources | where type == 'microsoft.authorization/policyassignments' | project id, name, displayName = tostring(properties.displayName), scope = tostring(properties.scope), policyDefinitionId = tostring(properties.policyDefinitionId), enforcementMode = tostring(properties.enforcementMode) | order by id asc"
        & $save @($rows | ForEach-Object { [ordered]@{ Id = (& $str $_.id); Name = (& $str $_.name); DisplayName = (& $str $_.displayName); Scope = (& $str $_.scope); PolicyDefinitionId = (& $str $_.policyDefinitionId); EnforcementMode = (& $str $_.enforcementMode); IsMcsb = ([string]$_.policyDefinitionId -match '(?i)1f3afdf9-d0c9-4c3d-847f-89da613e70a8' -or [string]$_.displayName -match '(?i)cloud security benchmark') } }) 'az-03-policy-assignments' $true
    } | Out-Null
    Invoke-PostureStep -Label 'Azure Policy compliance' -Folder $Folder -Script {
        # What Azure Policy found when it last evaluated: for each subscription how many resources it looked at and
        # how many break at least one policy, and the assignments that most resources break. Counts of distinct
        # resources, from the policy states Resource Graph keeps (the latest evaluation of each).
        $bySub = & $q "policyresources | where type == 'microsoft.policyinsights/policystates' | extend resourceId = tolower(tostring(properties.resourceId)), state = tostring(properties.complianceState) | summarize NonCompliant = dcountif(resourceId, state == 'NonCompliant'), Resources = dcount(resourceId) by subscriptionId | order by subscriptionId asc"
        & $save @($bySub | ForEach-Object { [ordered]@{ SubscriptionId = (& $str $_.subscriptionId); Resources = [long]$_.Resources; NonCompliant = [long]$_.NonCompliant } }) 'az-03-policy-compliance' $true
        $top = & $q "policyresources | where type == 'microsoft.policyinsights/policystates' | where tostring(properties.complianceState) == 'NonCompliant' | summarize Resources = dcount(tolower(tostring(properties.resourceId))) by assignmentId = tolower(tostring(properties.policyAssignmentId)), assignment = tostring(properties.policyAssignmentName) | order by Resources desc | take 50"
        & $save @($top | ForEach-Object { [ordered]@{ AssignmentId = (& $str $_.assignmentId); Assignment = (& $str $_.assignment); Resources = [long]$_.Resources } }) 'az-03-policy-noncompliant-assignments' $true
    } | Out-Null

    # ---------- 4. Activity log export ----------
    Invoke-PostureStep -Label 'Activity log diagnostic settings' -Folder $Folder -DependsOn $needsList -Script {
        $rows = & $eachSub 'Activity log diagnostic settings' {
            param($s)
            $settings = @(& $rest "/subscriptions/$s/providers/Microsoft.Insights/diagnosticSettings?api-version=2021-05-01-preview")
            if ($settings.Count -eq 0) { [ordered]@{ SubscriptionId = $s; Name = $null; WorkspaceId = $null; EventHub = $null; StorageAccountId = $null; Categories = 0 } }
            # A diagnostic setting names the destinations it sends to. One it does not name is none, whether Azure
            # sends it as null or leaves it out (verify), so the destinations are written as null on every row, which
            # AZ-006 reads as no such destination.
            foreach ($d in $settings) { [ordered]@{ SubscriptionId = $s; Name = (& $given $d 'name'); WorkspaceId = (& $v $d 'properties.workspaceId'); EventHub = (& $v $d 'properties.eventHubAuthorizationRuleId'); StorageAccountId = (& $v $d 'properties.storageAccountId'); Categories = @(@(& $v $d 'properties.logs') | Where-Object { (& $v $_ 'enabled') -eq $true }).Count } }
        }
        & $save @($rows) 'az-04-activity-log-exports' $true
        & $refusals 'Activity log diagnostic settings'
    } | Out-Null

    # ---------- 5. IAM ----------
    # Role names by role id, filled by the first step and read by both. A row for an assignment, from Resource Graph or from
    # Resource Manager: the same properties under different envelopes.
    $roleNames = @{}
    $assignmentRow = {
        param([string] $Id, [string] $PrincipalId, [string] $PrincipalType, [string] $RoleDefinitionId, [string] $Scope, [string] $CreatedOn, [string] $Condition)
        $level = $(if ($Scope -eq '/') { 'root' } elseif ($Scope -match '^/providers/Microsoft\.Management/managementGroups/') { 'managementGroup' } elseif ($Scope -match '^/subscriptions/[^/]+/?$') { 'subscription' } elseif ($Scope -match '^/subscriptions/[^/]+/resourceGroups/[^/]+/?$') { 'resourceGroup' } else { 'resource' })
        $subId = $(if ($Scope -match '^/subscriptions/([^/]+)') { $Matches[1] } else { $null })
        $roleKey = ($RoleDefinitionId.ToLowerInvariant() -split '/')[-1]
        [ordered]@{ Id = $Id; PrincipalId = $PrincipalId; PrincipalType = $PrincipalType; RoleName = $(if ($roleNames.ContainsKey($roleKey)) { $roleNames[$roleKey] } else { $roleKey }); RoleDefinitionId = $RoleDefinitionId; Scope = $Scope; ScopeLevel = $level; SubscriptionId = $subId; CreatedOn = $CreatedOn; Conditional = [bool]$Condition }
    }
    Invoke-PostureStep -Label 'Azure role assignments' -Folder $Folder -Script {
        $defs = & $q "authorizationresources | where type == 'microsoft.authorization/roledefinitions' | project id, roleName = tostring(properties.roleName), roleType = tostring(properties.type), actions = properties.permissions[0].actions, dataActions = properties.permissions[0].dataActions | order by id asc"
        # By the id's last part: the same built-in role is /providers/... in one list and /subscriptions/.../providers/...
        # in another, and only that part is the role's own id.
        foreach ($d in $defs) { $roleNames[(([string]$d.id).ToLowerInvariant() -split '/')[-1]] = [string]$d.roleName }
        $custom = @($defs | Where-Object { [string]$_.roleType -eq 'CustomRole' } | ForEach-Object {
                $acts = @(@($_.actions) | ForEach-Object { [string]$_ }); $data = @(@($_.dataActions) | ForEach-Object { [string]$_ })
                [ordered]@{ Id = (& $str $_.id); RoleName = (& $str $_.roleName); Actions = $acts.Count; Wildcard = (($acts -contains '*') -or ($data -contains '*')) }
            })
        & $save $custom 'az-05-role-definitions-custom' $true
        $rows = & $q "authorizationresources | where type == 'microsoft.authorization/roleassignments' | project id, principalId = tostring(properties.principalId), principalType = tostring(properties.principalType), roleDefinitionId = tostring(properties.roleDefinitionId), scope = tostring(properties.scope), createdOn = tostring(properties.createdOn), condition = tostring(properties.condition) | order by id asc"
        & $save @($rows | ForEach-Object { & $assignmentRow $_.id $_.principalId $_.principalType $_.roleDefinitionId $_.scope $_.createdOn (& $v $_ 'condition') }) 'az-05-role-assignments' $true
    } | Out-Null
    # The assignments above the subscriptions, at the root and at management groups, asked of Resource Manager. Resource
    # Graph returns "assignments for the given scope and all child scopes" unless its authorization scope filter says
    # otherwise, Search-AzGraph has no parameter for that filter, and what tenant scope then returns is not stated. With
    # atScope() Resource Manager returns "all role assignments at or above the scope" (Role Assignments List For Scope,
    # 2026-10-23), which Reader on one subscription is enough to read.
    Invoke-PostureStep -Label 'Azure role assignments above the subscriptions' -Folder $Folder -DependsOn ($needsList + @{ 'Azure role assignments' = 'the role definitions were not read' }) -Script {
        $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $rows = & $eachSub 'Azure role assignments above the subscriptions' {
            param($s)
            foreach ($a in @(& $rest "/subscriptions/$s/providers/Microsoft.Authorization/roleAssignments?`$filter=atScope()&api-version=2022-04-01")) {
                $row = & $assignmentRow (& $v $a 'id') (& $v $a 'properties.principalId') (& $v $a 'properties.principalType') (& $v $a 'properties.roleDefinitionId') (& $v $a 'properties.scope') (& $v $a 'properties.createdOn') (& $v $a 'properties.condition')
                # By the assignment's own name: its id can carry the scope it was asked for.
                if ($row.ScopeLevel -in 'root', 'managementGroup' -and $seen.Add(($row.Id -split '/')[-1])) { $row }
            }
        }
        & $save @($rows) 'az-05-role-assignments-inherited' $true
        & $refusals 'Azure role assignments above the subscriptions'
    } | Out-Null
    Invoke-PostureStep -Label 'Classic administrators' -Folder $Folder -DependsOn $needsList -Script {
        # The classic administrators resource type is gone on tenants that completed the 2024 retirement (confirmed 2026-10-15: 404 InvalidResourceType);
        # that answer means none are left, which is the pass. Any other error is logged. The status and code are read
        # from the exception, never from its message: the message holds the subscription id and Azure's own text, so
        # a refusal could carry the digits 404 and read as "none".
        $rows = & $eachSub 'Classic administrators' {
            param($s)
            $answer = $(try { @(& $rest "/subscriptions/$s/providers/Microsoft.Authorization/classicAdministrators?api-version=2015-06-01") } catch { if ($_.Exception.Data['StatusCode'] -eq 404 -and $_.Exception.Data['ErrorCode'] -eq 'InvalidResourceType') { @() } else { throw } })
            foreach ($a in $answer) { [ordered]@{ SubscriptionId = $s; EmailAddress = (& $given $a 'properties.emailAddress'); Role = (& $given $a 'properties.role') } }
        }
        & $save @($rows) 'az-05-classic-administrators' $true
        & $refusals 'Classic administrators'
    } | Out-Null
    Invoke-PostureStep -Label 'Azure Lighthouse delegations' -Folder $Folder -Script {
        # Subscriptions and resource groups another tenant manages through Azure Lighthouse: who, under which offer,
        # with which roles. The assignment says where, the definition says who and what; they are read apart and
        # joined here. A delegation whose definition cannot be read keeps its row, with its roles unknown. The Resource
        # Graph table is managedservicesresources, "services" in the plural; any other spelling is a bad request.
        $assignments = & $q "managedservicesresources | where type == 'microsoft.managedservices/registrationassignments' | project id, subscriptionId, resourceGroup, definitionId = tolower(tostring(properties.registrationDefinitionId)) | order by id asc"
        $definitions = & $q "managedservicesresources | where type == 'microsoft.managedservices/registrationdefinitions' | project definitionId = tolower(id), offer = tostring(properties.registrationDefinitionName), managedByTenantId = tostring(properties.managedByTenantId), managedByTenantName = tostring(properties.managedByTenantName), authorizations = properties.authorizations, eligible = properties.eligibleAuthorizations | order by definitionId asc"
        $byDefinition = @{}; foreach ($d in $definitions) { $byDefinition[(& $str $d.definitionId)] = $d }
        $roleIds = { param($list) @(@($list) | Where-Object { $_ } | ForEach-Object { ((& $str (& $v $_ 'roleDefinitionId')) -split '/')[-1].ToLowerInvariant() } | Where-Object { $_ } | Sort-Object -Unique) }
        & $save @($assignments | ForEach-Object {
                $key = & $str $_.definitionId
                $d = $(if ($byDefinition.ContainsKey($key)) { $byDefinition[$key] } else { $null })
                [ordered]@{
                    Id = (& $str $_.id); SubscriptionId = (& $str $_.subscriptionId); ResourceGroup = (& $str $_.resourceGroup)
                    DefinitionRead = ($null -ne $d); Offer = $(if ($d) { & $str $d.offer }); ManagedByTenantId = $(if ($d) { & $str $d.managedByTenantId }); ManagedByTenantName = $(if ($d) { & $str $d.managedByTenantName })
                    Roles = $(if ($d) { (& $roleIds $d.authorizations) -join ';' }); EligibleRoles = $(if ($d) { (& $roleIds $d.eligible) -join ';' })
                    Principals = $(if ($d) { @(@($d.authorizations) + @($d.eligible) | Where-Object { $_ } | ForEach-Object { & $str (& $v $_ 'principalId') } | Where-Object { $_ } | Sort-Object -Unique).Count })
                }
            }) 'az-17-lighthouse-delegations' $true
    } | Out-Null
    Invoke-PostureStep -Label 'Managed identity federated credentials' -Folder $Folder -Script {
        # The federated identity credentials of every user-assigned managed identity (ID-088, beside the app
        # registrations the Entra collector reads): a row for each, with its issuer and the subject it trusts, so a
        # GitHub or GitLab trust on a repository path someone can rename is seen whichever kind of identity holds it.
        # The identities are listed by Resource Graph; their credentials are not in Resource Graph (verify), so each
        # identity's list is asked of Resource Manager, one request each, paged through nextLink, on
        # Microsoft.ManagedIdentity 2024-11-30, the version Microsoft's REST reference documents as current (read
        # 2026-12-07). Reader covers it (Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/read
        # is a read action, verify on a live tenant). A system-assigned identity cannot hold a federated credential
        # (verify), so none is asked. Microsoft's later preview versions may give a credential a claims matching
        # expression in place of a subject; what 2024-11-30 returns for one is not known (verify), and a row with no
        # subject is no answer for ID-088, never a pass. An identity that answers 404 with ResourceNotFound,
        # ParentResourceNotFound or ResourceGroupNotFound was deleted, or its group was, after the list was read, and
        # is counted as gone (verify which of the three Azure sends for each). Any other 404, such as InvalidResourceType
        # for a version or a child type this cloud does not know, is a read that failed. One that refuses costs its own rows: it is counted as not read, the others are
        # read, and once the file and the summary are written the step fails with the first refusal, so Run Health
        # says why, the file is read in part, and a resume reads it again. The resource group is taken from the
        # identity's id, which keeps Azure's casing; Resource Graph's resourceGroup column is lower case (verify that
        # the id keeps it). Written as the rows arrive; the tally is the summary.
        $identities = & $q "resources | where type =~ 'microsoft.managedidentity/userassignedidentities' | project id, name, subscriptionId, resourceGroup | order by id asc"
        $tally = [ordered]@{ Identities = 0; IdentitiesWithCredentials = 0; Credentials = 0; CredentialsNotRead = 0; Gone = 0 }
        $firstRefusal = $null
        $stream = Open-PostureEvidenceStream -Folder $Folder -Name 'az-25-managed-identity-federated-credentials' -Csv -Confirm:$false
        try {
            foreach ($identity in @($identities | Where-Object { $_ })) {
                $tally.Identities++
                $id = & $str $identity.id
                $credentials = $null
                try { $credentials = @(& $rest "$id/federatedIdentityCredentials?api-version=2024-11-30" | Where-Object { $_ }) }
                catch {
                    if ($_.Exception.Data['StatusCode'] -eq 404 -and $_.Exception.Data['ErrorCode'] -in 'ResourceNotFound', 'ParentResourceNotFound', 'ResourceGroupNotFound') { $tally.Gone++; continue }
                    $tally.CredentialsNotRead++
                    if (-not $firstRefusal) { $firstRefusal = "$(& $str $identity.name): $((([string]$_.Exception.Message) -replace '\s*[\r\n]+\s*', ' ').Trim())" }
                    continue
                }
                $group = $(if ($id -match '(?i)/resourceGroups/([^/]+)/') { $Matches[1] } else { & $str $identity.resourceGroup })
                if ($credentials.Count -gt 0) { $tally.IdentitiesWithCredentials++ }
                foreach ($credential in $credentials) {
                    $tally.Credentials++
                    Add-PostureEvidenceRow -Stream $stream -Row ([ordered]@{
                            IdentityId = $id; IdentityName = (& $str $identity.name); SubscriptionId = (& $str $identity.subscriptionId); ResourceGroup = $group
                            CredentialName = (& $given $credential 'name'); Issuer = (& $given $credential 'properties.issuer'); Subject = (& $given $credential 'properties.subject')
                        })
                }
                if ($script:PostureProgress -and $tally.Identities % 20 -eq 0) { $script:PostureProgress.label = "Managed identity federated credentials: $($tally.Identities) identities"; Write-PostureProgress }
            }
            $files.Add((Close-PostureEvidenceStream -Stream $stream))
        }
        catch { Stop-PostureEvidenceStream -Stream $stream -Confirm:$false; throw }
        & $saveOne $tally 'az-25-managed-identity-federated-credentials-summary'
        if ($tally.CredentialsNotRead -gt 0) { throw "The federated credentials of $($tally.CredentialsNotRead) of $($tally.Identities) user-assigned managed identities could not be read. The first: $firstRefusal" }
    } | Out-Null

    # ---------- 6. Resource hygiene ----------
    Invoke-PostureStep -Label 'Azure resource hygiene' -Folder $Folder -Script {
        $byType = & $q "resources | summarize Count = count() by subscriptionId, type | order by subscriptionId asc, type asc"
        & $save @($byType | ForEach-Object { [ordered]@{ SubscriptionId = (& $str $_.subscriptionId); Type = (& $str $_.type); Count = [int]$_.Count } }) 'az-06-resources-by-type' $true
        $tags = @(& $q "resources | extend hasOwner = isnotempty(tags['owner']) or isnotempty(tags['Owner']), hasEnv = isnotempty(tags['environment']) or isnotempty(tags['Environment']) | summarize Total = count(), Tagged = countif(hasOwner and hasEnv)")
        $disks = @(& $q "resources | where type == 'microsoft.compute/disks' and tostring(properties.diskState) == 'Unattached' | summarize Count = count()")
        $pips = @(& $q "resources | where type == 'microsoft.network/publicipaddresses' and isnull(properties.ipConfiguration) and isnull(properties.natGateway) | summarize Count = count()")
        $nics = @(& $q "resources | where type == 'microsoft.network/networkinterfaces' and isnull(properties.virtualMachine) and isnull(properties.privateEndpoint) | summarize Count = count()")
        $emptyRg = @(& $q "resourcecontainers | where type == 'microsoft.resources/subscriptions/resourcegroups' | project subscriptionId, resourceGroup = tolower(name) | join kind=leftouter (resources | summarize c = count() by subscriptionId, resourceGroup = tolower(resourceGroup)) on subscriptionId, resourceGroup | where isnull(c) | summarize Count = count()")
        $first = { param($r, [string] $n) $x = @($r | Select-Object -First 1); if ($x.Count -gt 0) { [int](& $v $x[0] $n) } else { 0 } }
        & $saveOne ([ordered]@{ Resources = (& $first $tags 'Total'); TaggedOwnerAndEnvironment = (& $first $tags 'Tagged'); UnattachedDisks = (& $first $disks 'Count'); UnusedPublicIps = (& $first $pips 'Count'); NicsWithoutVm = (& $first $nics 'Count'); EmptyResourceGroups = (& $first $emptyRg 'Count') }) 'az-06-resources-summary'
        $vaults = & $q "resources | where type in~ ('microsoft.keyvault/vaults', 'microsoft.recoveryservices/vaults') | project id, name, type, subscriptionId, resourceGroup | order by id asc"
        & $save @($vaults | ForEach-Object { [ordered]@{ Id = (& $str $_.id); Name = (& $str $_.name); Type = (& $str $_.type); SubscriptionId = (& $str $_.subscriptionId); ResourceGroup = (& $str $_.resourceGroup) } }) 'az-06-vaults' $true
    } | Out-Null

    # The locks, of Resource Manager and not of Resource Graph, which lists no lock in any table (Azure Resource Graph table
    # and resource type reference, 2026-11-10): asked there, every tenant had none. One list for each subscription holds
    # the locks on it, its resource groups and its resources.
    Invoke-PostureStep -Label 'Azure management locks' -Folder $Folder -DependsOn $needsList -Script {
        $rows = & $eachSub 'Azure management locks' {
            param($s)
            foreach ($l in @(& $rest "/subscriptions/$s/providers/Microsoft.Authorization/locks?api-version=2016-09-01")) { [ordered]@{ Id = (& $given $l 'id' $asText); Name = (& $given $l 'name'); Level = (& $given $l 'properties.level'); LockedScope = (& $given $l 'id' { param($x) ([string]$x) -replace '(?i)/providers/Microsoft\.Authorization/locks/[^/]*$', '' }) } }
        }
        & $save @($rows) 'az-06-management-locks' $true
        & $refusals 'Azure management locks'
    } | Out-Null

    # Azure AI accounts counted by subscription and kind, never a row per account: Defender for AI Services protects
    # the OpenAI and AIServices kinds (AZ-052), and the type count above cannot tell them from Speech or Translator.
    Invoke-PostureStep -Label 'Azure AI accounts' -Folder $Folder -Script {
        $ai = & $q "resources | where type =~ 'microsoft.cognitiveservices/accounts' | summarize Count = count() by subscriptionId, kind | order by subscriptionId asc, kind asc"
        & $save @($ai | ForEach-Object { [ordered]@{ SubscriptionId = (& $str $_.subscriptionId); Kind = (& $str $_.kind); Count = [int]$_.Count } }) 'az-06-ai-accounts-by-kind' $true
    } | Out-Null

    # ---------- 7. Data plane posture ----------
    Invoke-PostureStep -Label 'Key Vault, storage and SQL posture' -Folder $Folder -Script {
        $kv = & $q "resources | where type == 'microsoft.keyvault/vaults' | project id, name, subscriptionId, rbac = tobool(properties.enableRbacAuthorization), purge = tobool(properties.enablePurgeProtection), softDelete = tobool(properties.enableSoftDelete), publicNetworkAccess = tostring(properties.publicNetworkAccess), defaultAction = tostring(properties.networkAcls.defaultAction) | order by id asc"
        & $save @($kv | ForEach-Object { [ordered]@{ Id = (& $str $_.id); Name = (& $str $_.name); SubscriptionId = (& $str $_.subscriptionId); RbacAuthorization = $_.rbac; PurgeProtection = $_.purge; SoftDelete = $_.softDelete; PublicNetworkAccess = (& $str $_.publicNetworkAccess); DefaultAction = (& $str $_.defaultAction) } }) 'az-07-keyvaults' $true
        $st = & $q "resources | where type == 'microsoft.storage/storageaccounts' | project id, name, subscriptionId, sharedKey = tobool(properties.allowSharedKeyAccess), blobPublic = tobool(properties.allowBlobPublicAccess), httpsOnly = tobool(properties.supportsHttpsTrafficOnly), minTls = tostring(properties.minimumTlsVersion), publicNetworkAccess = tostring(properties.publicNetworkAccess) | order by id asc"
        & $save @($st | ForEach-Object { [ordered]@{ Id = (& $str $_.id); Name = (& $str $_.name); SubscriptionId = (& $str $_.subscriptionId); AllowSharedKeyAccess = $_.sharedKey; AllowBlobPublicAccess = $_.blobPublic; HttpsOnly = $_.httpsOnly; MinimumTlsVersion = (& $str $_.minTls); PublicNetworkAccess = (& $str $_.publicNetworkAccess) } }) 'az-07-storage' $true
    } | Out-Null
    Invoke-PostureStep -Label 'Azure SQL servers' -Folder $Folder -Script {
        $sql = & $q "resources | where type == 'microsoft.sql/servers' | project id, name, subscriptionId, aadOnly = tobool(properties.administrators.azureADOnlyAuthentication), publicNetworkAccess = tostring(properties.publicNetworkAccess) | order by id asc"
        # No value means no Entra administrator, or that Resource Graph does not carry the administrators (verify). Resource
        # Manager settles it: asked to expand them, it lists the administrators of a server that has any (Servers - Get,
        # 2026-10-23), so a server it returns without has none and signs people in with passwords (verify on a server without one).
        $expanded = @{}
        $null = & $eachSub 'Azure SQL servers' -Only @($sql | Where-Object { $null -eq $_.aadOnly } | ForEach-Object { [string]$_.subscriptionId } | Sort-Object -Unique) -Read {
            param($s)
            foreach ($server in @(& $rest "/subscriptions/$s/providers/Microsoft.Sql/servers?`$expand=administrators/activedirectory&api-version=2021-11-01")) {
                $only = & $v $server 'properties.administrators.azureADOnlyAuthentication'
                $has = $null -ne (& $v $server 'properties.administrators')
                $expanded[([string](& $v $server 'id')).ToLowerInvariant()] = $(if ($null -ne $only) { $only } elseif ($has) { $null } else { $false })
            }
        }
        & $save @($sql | ForEach-Object { [ordered]@{ Id = (& $str $_.id); Name = (& $str $_.name); SubscriptionId = (& $str $_.subscriptionId); EntraOnlyAuthentication = $(if ($null -ne $_.aadOnly) { $_.aadOnly } else { $expanded[([string]$_.id).ToLowerInvariant()] }); PublicNetworkAccess = (& $str $_.publicNetworkAccess) } }) 'az-07-sql-servers' $true
        & $refusals 'Azure SQL servers'
    } | Out-Null

    # ---------- 8. Entra Connect Health, 9. Entra diagnostic settings ----------
    Invoke-PostureStep -Label 'Entra Connect Health' -Folder $Folder -Script {
        # (verify) the ADHybridHealthService endpoint and its fields; it answers only for tenants with the agent registered
        $services = @(& $rest '/providers/Microsoft.ADHybridHealthService/services?api-version=2014-01-01')
        & $save @($services | ForEach-Object { [ordered]@{ Name = (& $given $_ 'serviceName'); Type = (& $given $_ 'type'); Health = (& $given $_ 'health'); ActiveAlerts = (& $given $_ 'activeAlerts'); MonitoringConfigurationsComputed = (& $given $_ 'monitoringConfigurationsComputed') } }) 'az-08-entra-connect-health' $true
    } | Out-Null
    Invoke-PostureStep -Label 'Entra diagnostic settings' -Folder $Folder -Script {
        $settings = @(& $rest '/providers/microsoft.aadiam/diagnosticSettings?api-version=2017-04-01-preview')
        # The destinations as for the activity log: one a setting does not name is none, written as null (ID-014).
        & $save @($settings | ForEach-Object { [ordered]@{ Name = (& $given $_ 'name'); WorkspaceId = (& $v $_ 'properties.workspaceId'); EventHub = (& $v $_ 'properties.eventHubAuthorizationRuleId'); StorageAccountId = (& $v $_ 'properties.storageAccountId'); Categories = @(@(& $v $_ 'properties.logs') | Where-Object { (& $v $_ 'enabled') -eq $true } | ForEach-Object { [string](& $v $_ 'category') }) } }) 'az-09-entra-diagnostic-settings' $true
    } | Out-Null

    Invoke-PostureStep -Label 'Intune diagnostic settings' -Folder $Folder -Script {
        # Where Intune sends its logs, and which of them are on (DEV-048, Maester MT.1100). The API answers only at this
        # preview version, as for Entra's own; which role reads it is not seen on a tenant (verify).
        $settings = @(& $rest '/providers/microsoft.intune/diagnosticSettings?api-version=2017-04-01-preview')
        & $save @($settings | Where-Object { $_ } | ForEach-Object {
                $row = [ordered]@{ Name = (& $given $_ 'name'); WorkspaceId = (& $v $_ 'properties.workspaceId'); EventHub = (& $v $_ 'properties.eventHubAuthorizationRuleId'); StorageAccountId = (& $v $_ 'properties.storageAccountId') }
                if (Test-PostureValuePresent $_ 'properties.logs') { $row.Categories = @(@(& $v $_ 'properties.logs') | Where-Object { $_ -and (& $v $_ 'enabled') -eq $true } | ForEach-Object { [string](& $v $_ 'category') }) }
                $row
            }) 'az-24-intune-diagnostic-settings' $true
    } | Out-Null

    # ---------- 5b. Exposure, cost guard rails, backup vaults, Sentinel, Entra Domain Services ----------
    Invoke-PostureStep -Label 'Management ports open to the internet' -Folder $Folder -Script {
        # A group holds up to 1,000 rules and mv-expand takes 128 unless told more (2,000 at most).
        # Inbound allow rules from anywhere on network security groups attached to something; ports judged here.
        $rules = & $q "resources | where type =~ 'microsoft.network/networksecuritygroups' | where array_length(properties.networkInterfaces) > 0 or array_length(properties.subnets) > 0 | mv-expand rule = properties.securityRules limit 2000 | where tostring(rule.properties.direction) =~ 'Inbound' and tostring(rule.properties.access) =~ 'Allow' | extend src = tostring(rule.properties.sourceAddressPrefix), srcs = tostring(rule.properties.sourceAddressPrefixes) | where src in~ ('*', 'Internet', '0.0.0.0/0', '::/0', 'Any') or srcs has '0.0.0.0/0' or srcs contains '`"::/0`"' or srcs has 'Internet' | project nsg = name, subscriptionId, resourceGroup, rule = tostring(rule.name), port = tostring(rule.properties.destinationPortRange), ports = tostring(rule.properties.destinationPortRanges) | order by subscriptionId asc, resourceGroup asc, nsg asc, rule asc"
        $mgmt = @(22, 3389, 5985, 5986)
        $hits = foreach ($r in $rules) {
            $specs = @(@([string]$r.port) + @(([string]$r.ports) -replace '[\[\]"]', '' -split ',') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            $open = @($mgmt | Where-Object { $p = $_; @($specs | Where-Object { $_ -eq '*' -or $_ -eq [string]$p -or ($_ -match '^(\d+)-(\d+)$' -and [int]$Matches[1] -le $p -and [int]$Matches[2] -ge $p) }).Count -gt 0 })
            if ($open.Count) { [ordered]@{ Nsg = (& $str $r.nsg); SubscriptionId = (& $str $r.subscriptionId); ResourceGroup = (& $str $r.resourceGroup); Rule = (& $str $r.rule); Ports = ($open -join ', ') } }
        }
        & $save @($hits) 'az-12-open-management-ports' $true
    } | Out-Null
    $budgetCount = @{}
    # How many budgets a subscription has, and how many of them alert someone: a notification that is on and goes to
    # an address, a role or an action group (properties.notifications of each budget, in the same answer; verify the
    # shape on a tenant with budgets). A budget with no alert is a number nobody is told about.
    $countBudgets = {
        param([string] $Sub)
        $list = @(& $rest "/subscriptions/$Sub/providers/Microsoft.Consumption/budgets?api-version=2023-05-01" | Where-Object { $_ })
        $alerting = @($list | Where-Object {
                $n = & $v $_ 'properties.notifications'
                $each = @($(if ($n -is [System.Collections.IDictionary]) { $n.get_Values() } elseif ($n) { $n.PSObject.Properties | ForEach-Object { $_.Value } }))
                @($each | Where-Object { $_ -and (& $v $_ 'enabled') -eq $true -and @(@(& $v $_ 'contactEmails') + @(& $v $_ 'contactRoles') + @(& $v $_ 'contactGroups') | Where-Object { $_ }).Count -gt 0 }).Count -gt 0
            })
        @{ Budgets = $list.Count; BudgetsWithAlert = $alerting.Count }
    }
    Invoke-PostureStep -Label 'Subscription budgets' -Folder $Folder -DependsOn $needsList -Script {
        # Read once here and kept by subscription: the pay-as-you-go step below asks the same question.
        $rows = & $eachSub 'Subscription budgets' {
            param($s)
            $budgetCount[$s] = & $countBudgets $s
            [ordered]@{ SubscriptionId = $s; Budgets = $budgetCount[$s].Budgets; BudgetsWithAlert = $budgetCount[$s].BudgetsWithAlert }
        }
        & $save @($rows) 'az-13-budgets' $true
        & $refusals 'Subscription budgets'
    } | Out-Null
    Invoke-PostureStep -Label 'Backup vault protection' -Folder $Folder -Script {
        # Soft delete keeps deleted backups recoverable; immutability stops backups being shortened or removed (verify the
        # property paths on Backup vaults).
        $bv = & $q "resources | where type in~ ('microsoft.recoveryservices/vaults', 'microsoft.dataprotection/backupvaults') | project name, type, subscriptionId, resourceGroup, softDelete = tostring(coalesce(properties.securitySettings.softDeleteSettings.softDeleteState, properties.securitySettings.softDeleteSettings.state)), immutability = tostring(properties.securitySettings.immutabilitySettings.state) | order by subscriptionId asc, resourceGroup asc, type asc, name asc"
        & $save @($bv | ForEach-Object { [ordered]@{ Name = (& $str $_.name); Type = (& $str $_.type); SubscriptionId = (& $str $_.subscriptionId); ResourceGroup = (& $str $_.resourceGroup); SoftDelete = (& $str $_.softDelete); Immutability = (& $str $_.immutability) } }) 'az-14-backup-vaults' $true
    } | Out-Null
    Invoke-PostureStep -Label 'Microsoft Sentinel' -Folder $Folder -Script {
        # Workspaces with Sentinel, and which data connectors they have (verify: content hub connectors may report a different kind).
        # The list is whole; the connectors are read for the first 50 workspaces, and the summary says how many there are.
        $ws = & $q "resources | where type =~ 'microsoft.operationsmanagement/solutions' and name startswith 'SecurityInsights' | project workspaceId = tostring(properties.workspaceResourceId), subscriptionId | order by workspaceId asc, subscriptionId asc"
        $cut = Limit-PostureList -InputObject @($ws | Where-Object { $_.workspaceId }) -Limit 50
        & $save @($cut.Items | ForEach-Object {
                $kinds = @(& $rest "$($_.workspaceId)/providers/Microsoft.SecurityInsights/dataConnectors?api-version=2024-03-01" | ForEach-Object { & $str (& $v $_ 'kind') } | Sort-Object -Unique)
                [ordered]@{ Workspace = (Split-Path ([string]$_.workspaceId) -Leaf); SubscriptionId = (& $str $_.subscriptionId); WorkspaceId = (& $str $_.workspaceId); Connectors = ($kinds -join ', ') }
            }) 'az-15-sentinel' $true
        $summary = [ordered]@{}; foreach ($k in $cut.Coverage.get_Keys()) { $summary[$k] = $cut.Coverage[$k] }
        # How many Log Analytics workspaces there are to put Sentinel on (AZ-057): not the ones Defender for Cloud makes
        # by itself, which cannot hold it. Where no Sentinel solution is listed, each is asked whether Sentinel is on:
        # 404 is no, any other refusal is not read, and so is one beyond the first 200. Not read at all leaves the
        # counts out, and the check has no answer.
        try {
            $everyLog = @(& $q "resources | where type =~ 'microsoft.operationalinsights/workspaces' | project id = tostring(id) | order by id asc" | ForEach-Object { & $str (& $v $_ 'id') } | Where-Object { $_ })
            $logWorkspaces = @($everyLog | Where-Object { (Split-Path $_ -Leaf) -notlike 'DefaultWorkspace-*' })
            $summary.DefaultWorkspaces = $everyLog.Count - $logWorkspaces.Count
            $summary.LogWorkspaces = $logWorkspaces.Count
            if ($cut.Coverage.Total -eq 0) {
                $on = 0; $unread = 0
                $asked = Limit-PostureList -InputObject $logWorkspaces -Limit 200
                foreach ($id in $asked.Items) {
                    try { $state = @(& $restOne "$id/providers/Microsoft.SecurityInsights/onboardingStates/default?api-version=2024-09-01" | Where-Object { $_ }); if ($state.Count -gt 0) { $on++ } else { $unread++ } }
                    catch { if ($_.Exception.Data['StatusCode'] -ne 404) { $unread++; Write-Verbose "Sentinel onboarding state not read for $(Split-Path $id -Leaf): $($_.Exception.Message)" } }
                }
                $summary.OnboardedWorkspaces = $on
                $summary.OnboardingNotRead = $unread + ($logWorkspaces.Count - @($asked.Items).Count)
            }
        }
        catch { Write-Verbose "Log Analytics workspaces not read: $($_.Exception.Message)" }
        & $saveOne $summary 'az-15-sentinel-summary'
    } | Out-Null
    Invoke-PostureStep -Label 'Microsoft Sentinel configuration' -Folder $Folder -Script {
        # What each Sentinel workspace is set up to do with what it receives: detect, respond, keep, and watch
        # itself. One row per workspace, holding counts and the names of settings, never a rule's query or an
        # indicator. A part that cannot be read is named in NotRead and its fields stay empty, so a check has no
        # answer for it and never reads it as zero. The first 50 workspaces are read, and the summary says how many
        # there are.
        $cut = Limit-PostureList -InputObject @(& $q "resources | where type =~ 'microsoft.operationsmanagement/solutions' and name startswith 'SecurityInsights' | project workspaceId = tostring(properties.workspaceResourceId), subscriptionId | order by workspaceId asc, subscriptionId asc" | Where-Object { $_.workspaceId }) -Limit 50
        $ws = @($cut.Items)
        # Listed once for every workspace: the Sentinel workbooks, the data collection rules with where they send,
        # and which Logic Apps are turned on (a playbook is one).
        $shared = @{ workbooks = $null; rules = $null; logicApps = $null }
        if ($ws.Count -gt 0) {
            try { $shared.workbooks = @(& $q "resources | where type =~ 'microsoft.insights/workbooks' | where tostring(properties.category) =~ 'sentinel' | project source = tolower(tostring(properties.sourceId)) | order by source asc") } catch { Write-Verbose "Sentinel workbooks not read: $($_.Exception.Message)" }
            try { $shared.rules = @(& $q "resources | where type =~ 'microsoft.insights/datacollectionrules' | mv-expand destination = properties.destinations.logAnalytics | extend destinationName = tostring(destination.name), workspace = tolower(tostring(destination.workspaceResourceId)) | where isnotempty(workspace) | mv-expand flow = properties.dataFlows | where flow.destinations has destinationName | summarize flows = count() by id, workspace | order by id asc, workspace asc") } catch { Write-Verbose "Data collection rules not read: $($_.Exception.Message)" }
            try { $shared.logicApps = @(& $q "resources | where type =~ 'microsoft.logic/workflows' | project id = tolower(id), state = tostring(properties.state) | order by id asc") } catch { Write-Verbose "Logic Apps not read: $($_.Exception.Message)" }
        }
        $securityTables = @('SecurityEvent', 'SigninLogs', 'AuditLogs', 'AADNonInteractiveUserSignInLogs', 'AADServicePrincipalSignInLogs', 'OfficeActivity', 'SecurityAlert', 'SecurityIncident', 'CommonSecurityLog', 'Syslog', 'WindowsFirewall', 'DeviceLogonEvents', 'IdentityLogonEvents', 'EmailEvents', 'CloudAppEvents', 'NetworkAccessTraffic', 'NetworkAccessConnectionEvents', 'NetworkAccessAlerts')
        $detectionTables = @('SigninLogs', 'AuditLogs', 'AADNonInteractiveUserSignInLogs', 'AADServicePrincipalSignInLogs', 'OfficeActivity', 'SecurityAlert', 'SecurityIncident', 'IdentityLogonEvents', 'EmailEvents', 'CloudAppEvents', 'SecurityEvent')
        $now = [datetime]::UtcNow
        & $save @($ws | ForEach-Object {
                $id = [string]$_.workspaceId; $key = $id.ToLowerInvariant(); $si = "$id/providers/Microsoft.SecurityInsights"
                $notRead = [System.Collections.Generic.List[string]]::new()
                $row = [ordered]@{ Workspace = (Split-Path $id -Leaf); SubscriptionId = (& $str $_.subscriptionId) }
                # Each part by itself: one refusal leaves the others read.
                $part = { param([string] $What, [scriptblock] $Read) try { & $Read } catch { $notRead.Add($What); Write-Verbose "Sentinel $What not read for $($row.Workspace): $($_.Exception.Message)" } }
                foreach ($field in 'RulesEnabled', 'RuleKinds', 'AutomationActive', 'PlaybookRules', 'PlaybooksOff', 'Watchlists', 'ActiveWatchlists', 'Ueba', 'UebaSources', 'ThreatIntelConnectors', 'ThreatIndicators', 'HealthLogs', 'RetentionDays', 'TableRetention', 'TablePlans', 'HuntingQueries', 'Bookmarks', 'Workbooks', 'CollectionRules', 'Solutions') { $row[$field] = $null }
                & $part 'analytics rules' {
                    $on = @(& $rest "$si/alertRules?api-version=2024-09-01" | Where-Object { (& $v $_ 'properties.enabled') -eq $true })
                    $row.RulesEnabled = $on.Count
                    $row.RuleKinds = (@($on | ForEach-Object { & $str (& $v $_ 'kind') } | Sort-Object -Unique) -join ', ')
                }
                & $part 'automation rules' {
                    # Active: turned on and not past its expiry.
                    $active = @(& $rest "$si/automationRules?api-version=2024-09-01" | Where-Object {
                            $expires = & $v $_ 'properties.triggeringLogic.expirationTimeUtc'
                            (& $v $_ 'properties.triggeringLogic.isEnabled') -eq $true -and (-not $expires -or (ConvertTo-PostureUtcDateTime $expires) -gt $now)
                        })
                    $playbooks = @($active | ForEach-Object { @(& $v $_ 'properties.actions') } | Where-Object { $_ -and [string](& $v $_ 'actionType') -eq 'RunPlaybook' } | ForEach-Object { ([string](& $v $_ 'actionConfiguration.logicAppResourceId')).ToLowerInvariant() } | Where-Object { $_ })
                    $row.AutomationActive = $active.Count
                    $row.PlaybookRules = $playbooks.Count
                    # A playbook the list of Logic Apps shows as turned off. One it does not show (a Standard Logic App) is not counted.
                    if ($null -ne $shared.logicApps) { $row.PlaybooksOff = @($playbooks | Where-Object { $p = $_; @($shared.logicApps | Where-Object { [string]$_.id -eq $p -and [string]$_.state -ne 'Enabled' }).Count -gt 0 }).Count }
                }
                & $part 'watchlists' {
                    # Every watchlist listed, and those not marked deleted (verify that Sentinel lists a deleted one).
                    $watchlists = @(& $rest "$si/watchlists?api-version=2024-09-01")
                    $row.Watchlists = $watchlists.Count
                    $row.ActiveWatchlists = @($watchlists | Where-Object { (& $v $_ 'properties.isDeleted') -ne $true }).Count
                }
                & $part 'UEBA' {
                    try { $ueba = & $restOne "$si/settings/Ueba?api-version=2024-10-01-preview"; $sources = @(@(& $v $ueba 'properties.dataSources') | Where-Object { $_ }); $row.Ueba = 'on'; $row.UebaSources = ($sources -join ', ') }
                    catch { if ([string]$_.Exception.Message -match 'returned 404') { $row.Ueba = 'off'; $row.UebaSources = '' } else { throw } }
                }
                & $part 'threat intelligence' {
                    $row.ThreatIntelConnectors = (@(& $rest "$si/dataConnectors?api-version=2024-03-01" | ForEach-Object { & $str (& $v $_ 'kind') } | Where-Object { $_ -in 'MicrosoftThreatIntelligence', 'ThreatIntelligence', 'ThreatIntelligenceTaxii' } | Sort-Object -Unique) -join ', ')
                    $total = 0
                    foreach ($m in @(& $rest "$si/threatIntelligence/main/metrics?api-version=2024-09-01")) { foreach ($source in @(& $v $m 'properties.sourceMetrics')) { if ($source) { $total += [int](& $v $source 'metricValue') } } }
                    $row.ThreatIndicators = $total
                }
                & $part 'health and audit logging' {
                    # The setting Sentinel's "Auditing and health monitoring" makes is a diagnostic setting on Sentinel's
                    # own resource (settings/SentinelHealth), sent to a workspace. A diagnostic setting on the workspace
                    # sends the workspace's own logs and is not this. It counts when it sends every category: all logs,
                    # or DataConnectors, Analytics and Automation by name (Microsoft's enable-monitoring page; verify the
                    # names on a tenant with Sentinel). No setting there answers 404; any other refusal is not read.
                    $settings = @(try { & $rest "$si/settings/SentinelHealth/providers/microsoft.insights/diagnosticSettings?api-version=2021-05-01-preview" } catch { if ($_.Exception.Data['StatusCode'] -ne 404) { throw } })
                    $sends = {
                        param($Setting)
                        if (-not $Setting -or -not (& $v $Setting 'properties.workspaceId')) { return $false }
                        $on = @(@(& $v $Setting 'properties.logs') | Where-Object { $_ -and (& $v $_ 'enabled') -eq $true })
                        if (@($on | Where-Object { [string](& $v $_ 'categoryGroup') -eq 'allLogs' }).Count -gt 0) { return $true }
                        $named = @($on | ForEach-Object { [string](& $v $_ 'category') })
                        return @('DataConnectors', 'Analytics', 'Automation' | Where-Object { $_ -notin $named }).Count -eq 0
                    }
                    $row.HealthLogs = $(if (@($settings | Where-Object { & $sends $_ }).Count -gt 0) { 'on' } else { 'off' })
                }
                & $part 'retention' {
                    # Not given, or not a number, stays empty (not read), never 0: AZ-045 then has no answer for this workspace.
                    $days = & $v (& $restOne "$($id)?api-version=2023-09-01") 'properties.retentionInDays'
                    $row.RetentionDays = $(if ($null -ne $days) { $days -as [int] })
                    $tables = @(& $rest "$id/tables?api-version=2022-10-01")
                    # The days each security table the workspace has is kept in total, and the plan each detection table is on.
                    $row.TableRetention = (@($tables | Where-Object { [string](& $v $_ 'name') -in $securityTables -and $null -ne (& $v $_ 'properties.totalRetentionInDays') } | ForEach-Object { "$(& $v $_ 'name')=$([int](& $v $_ 'properties.totalRetentionInDays'))" }) -join '; ')
                    $row.TablePlans = (@($tables | Where-Object { [string](& $v $_ 'name') -in $detectionTables -and [string](& $v $_ 'properties.plan') } | ForEach-Object { "$(& $v $_ 'name')=$(& $v $_ 'properties.plan')" }) -join '; ')
                }
                & $part 'hunting' {
                    $row.HuntingQueries = @(& $rest "$id/savedSearches?api-version=2020-08-01" | Where-Object { [string](& $v $_ 'properties.category') -eq 'Hunting Queries' }).Count
                    $row.Bookmarks = @(& $rest "$si/bookmarks?api-version=2024-09-01").Count
                }
                & $part 'solutions' { $row.Solutions = (@(& $rest "$si/contentPackages?api-version=2024-09-01" | ForEach-Object { & $str (& $v $_ 'properties.displayName') } | Where-Object { $_ } | Sort-Object -Unique) -join '; ') }
                if ($null -ne $shared.workbooks) { $row.Workbooks = @($shared.workbooks | Where-Object { [string]$_.source -eq $key }).Count } else { $notRead.Add('workbooks') }
                if ($null -ne $shared.rules) { $row.CollectionRules = @($shared.rules | Where-Object { [string]$_.workspace -eq $key }).Count } else { $notRead.Add('data collection rules') }
                $row.NotRead = ($notRead -join ', ')
                $row
            }) 'az-22-sentinel-settings' $true
        & $saveOne $cut.Coverage 'az-22-sentinel-settings-summary'
    } | Out-Null
    # The Front Door profiles a policy is attached to: each link is a security policy of a profile, whose id starts
    # with the profile's. Unknown (null) when a link has no id.
    $profilesOf = {
        param($Links)
        $ids = @(@($Links) | Where-Object { $_ } | ForEach-Object { [string](& $v $_ 'id') })
        if (@($ids | Where-Object { -not $_ }).Count -gt 0) { return $null }
        return , @($ids | ForEach-Object { ($_ -replace '(?i)/securitypolicies/[^/]*$', '').ToLowerInvariant() } | Sort-Object -Unique)
    }
    Invoke-PostureStep -Label 'Network security policies' -Folder $Folder -Script {
        # Azure Firewall policies and the two kinds of web application firewall policy: what each does with what it
        # detects. Resource Graph gives the rule sets and custom rules as they are; what is kept is whether the ones
        # Microsoft's Zero Trust Assessment looks for are there and on, not the rules themselves.
        $fw = & $q "resources | where type =~ 'microsoft.network/firewallpolicies' | project name, subscriptionId, resourceGroup, tier = tostring(properties.sku.tier), threatIntelMode = tostring(properties.threatIntelMode), idpsMode = tostring(properties.intrusionDetection.mode), tlsCa = tostring(properties.transportSecurity.certificateAuthority.name), firewalls = coalesce(array_length(properties.firewalls), 0) | order by subscriptionId asc, resourceGroup asc, name asc"
        & $save @($fw | ForEach-Object {
                [ordered]@{ Name = (& $str $_.name); SubscriptionId = (& $str $_.subscriptionId); ResourceGroup = (& $str $_.resourceGroup); Tier = (& $str $_.tier); ThreatIntelMode = (& $str $_.threatIntelMode); IdpsMode = (& $str $_.idpsMode); TlsInspection = [bool](& $str $_.tlsCa); Firewalls = [int]$_.firewalls }
            }) 'az-18-firewall-policies' $true
        $count = { param($Rules, [scriptblock] $Test) @(@($Rules) | Where-Object { $_ } | Where-Object $Test).Count }
        $has = { param($Sets, [string[]] $Kind) [bool]@(@($Sets) | Where-Object { $_ -and [string]$_.ruleSetType -in $Kind }).Count }
        # How many of the two generally available rules of the HTTP DDoS rule set (500100 and 500110) an override turns
        # off; Front Door's two geo rules are in preview and are not counted. A rule with no override keeps its default,
        # which is on. Unknown (null) when an override does not say which rule it is for, or whether that rule is on, and
        # the others do not turn off both. The property is state on Application Gateway and enabledState on Front Door
        # (verify on a tenant that overrides one).
        $ddosOff = {
            param($Sets, [string] $Property)
            $off = @{}; $unsaid = $false
            foreach ($set in @(@($Sets) | Where-Object { $_ -and [string]$_.ruleSetType -eq 'Microsoft_HTTPDDoSRuleSet' })) {
                foreach ($group in @(@(& $v $set 'ruleGroupOverrides') | Where-Object { $_ })) {
                    foreach ($rule in @(@(& $v $group 'rules') | Where-Object { $_ })) {
                        $ruleId = [string](& $v $rule 'ruleId'); $state = [string](& $v $rule $Property)
                        if ($ruleId -and $ruleId -notin '500100', '500110') { continue }
                        if (-not $state -or (-not $ruleId -and $state -eq 'Disabled')) { $unsaid = $true }
                        elseif ($state -eq 'Disabled') { $off[$ruleId] = $true }
                    }
                }
            }
            if ($unsaid -and $off.get_Count() -lt 2) { $null } else { $off.get_Count() }
        }
        # A policy on an Application Gateway for Containers is counted apart, so it is not taken for one on nothing.
        # A policy is attached to a whole gateway, to one listener of it or to one path rule (verify that Azure lists a
        # policy on a listener or a path rule there only).
        $appGw = & $q "resources | where type =~ 'microsoft.network/applicationgatewaywebapplicationfirewallpolicies' | project name, subscriptionId, resourceGroup, attached = coalesce(array_length(properties.applicationGateways), 0) + coalesce(array_length(properties.httpListeners), 0) + coalesce(array_length(properties.pathBasedRules), 0), containers = coalesce(array_length(properties.applicationGatewayForContainers), 0), state = tostring(properties.policySettings.state), mode = tostring(properties.policySettings.mode), bodyCheck = tostring(properties.policySettings.requestBodyCheck), ruleSets = properties.managedRules.managedRuleSets, customRules = properties.customRules | order by subscriptionId asc, resourceGroup asc, name asc"
        $frontDoor = & $q "resources | where type =~ 'microsoft.network/frontdoorwebapplicationfirewallpolicies' | project name, subscriptionId, resourceGroup, sku = tostring(sku.name), attached = coalesce(array_length(properties.frontendEndpointLinks), 0) + coalesce(array_length(properties.securityPolicyLinks), 0), state = tostring(properties.policySettings.enabledState), mode = tostring(properties.policySettings.mode), bodyCheck = tostring(properties.policySettings.requestBodyCheck), ruleSets = properties.managedRules.managedRuleSets, customRules = properties.customRules.rules, securityPolicies = properties.securityPolicyLinks | order by subscriptionId asc, resourceGroup asc, name asc"
        $waf = @(
            @($appGw | ForEach-Object {
                    [ordered]@{
                        Kind = 'ApplicationGateway'; Name = (& $str $_.name); SubscriptionId = (& $str $_.subscriptionId); ResourceGroup = (& $str $_.resourceGroup); Sku = ''; Attached = [int]$_.attached; AttachedForContainers = [int](& $v $_ 'containers')
                        State = (& $str $_.state); Mode = (& $str $_.mode); RequestBodyCheck = [bool]((& $str $_.bodyCheck) -match '(?i)^(true|enabled)$')
                        DefaultRuleSet = (& $has $_.ruleSets @('Microsoft_DefaultRuleSet', 'OWASP')); BotRuleSet = (& $has $_.ruleSets @('Microsoft_BotManagerRuleSet')); HttpDdosRuleSet = (& $has $_.ruleSets @('Microsoft_HTTPDDoSRuleSet'))
                        RateLimitRules = (& $count $_.customRules { [string]$_.ruleType -eq 'RateLimitRule' -and [string]$_.state -eq 'Enabled' }); ChallengeRules = (& $count $_.customRules { [string]$_.action -eq 'JSChallenge' -and [string]$_.state -eq 'Enabled' }); CaptchaRules = 0
                        HttpDdosRulesOff = (& $ddosOff $_.ruleSets 'state'); FrontDoorProfiles = @()
                    }
                })
            @($frontDoor | ForEach-Object {
                    [ordered]@{
                        Kind = 'FrontDoor'; Name = (& $str $_.name); SubscriptionId = (& $str $_.subscriptionId); ResourceGroup = (& $str $_.resourceGroup); Sku = (& $str $_.sku); Attached = [int]$_.attached; AttachedForContainers = 0
                        State = (& $str $_.state); Mode = (& $str $_.mode); RequestBodyCheck = [bool]((& $str $_.bodyCheck) -match '(?i)^(true|enabled)$')
                        DefaultRuleSet = (& $has $_.ruleSets @('Microsoft_DefaultRuleSet')); BotRuleSet = (& $has $_.ruleSets @('Microsoft_BotManagerRuleSet')); HttpDdosRuleSet = (& $has $_.ruleSets @('Microsoft_HTTPDDoSRuleSet'))
                        RateLimitRules = (& $count $_.customRules { [string]$_.ruleType -eq 'RateLimitRule' -and [string]$_.enabledState -eq 'Enabled' }); ChallengeRules = (& $count $_.customRules { [string]$_.action -eq 'JSChallenge' -and [string]$_.enabledState -eq 'Enabled' })
                        CaptchaRules = (& $count $_.customRules { [string]$_.action -eq 'Captcha' -and [string]$_.enabledState -eq 'Enabled' })
                        HttpDdosRulesOff = (& $ddosOff $_.ruleSets 'enabledState'); FrontDoorProfiles = (& $profilesOf $_.securityPolicies)
                    }
                })
        )
        & $save @($waf | Where-Object { $_ }) 'az-19-waf-policies' $true
    } | Out-Null
    Invoke-PostureStep -Label 'Front Door profiles' -Folder $Folder -Script {
        # Every Front Door Standard and Premium profile, so that a Premium one with no WAF in front of it is seen: the
        # WAF policies alone cannot show it. Which policy is attached to which profile is in az-19-waf-policies.
        $profiles = & $q "resources | where type =~ 'microsoft.cdn/profiles' | where tostring(sku.name) in~ ('Standard_AzureFrontDoor', 'Premium_AzureFrontDoor') | project id, name, subscriptionId, resourceGroup, sku = tostring(sku.name) | order by id asc"
        & $save @($profiles | ForEach-Object { [ordered]@{ Name = (& $str $_.name); SubscriptionId = (& $str $_.subscriptionId); ResourceGroup = (& $str $_.resourceGroup); Sku = (& $str $_.sku); Id = (& $str $_.id) } }) 'az-23-front-door-profiles' $true
    } | Out-Null
    # The public IPs found to be protected, kept for the diagnostic settings step that follows.
    $protectedIps = [System.Collections.Generic.List[object]]::new()
    Invoke-PostureStep -Label 'Public IP DDoS protection' -Folder $Folder -Script {
        # A public IP is protected when DDoS protection is on for the address itself, or when it inherits it from a
        # virtual network that has a DDoS protection plan. Which virtual network an address sits in is worked out from
        # what it is attached to: a network interface, a firewall, a bastion, a gateway, an application gateway, or a
        # load balancer (through the interfaces behind it). An address attached to nothing is left out, and one whose
        # network cannot be worked out is saved as unknown, not as unprotected. (verify the property paths live.)
        $ips = & $q "resources | where type =~ 'microsoft.network/publicipaddresses' | project id = tolower(id), name, subscriptionId, resourceGroup, mode = tostring(properties.ddosSettings.protectionMode), ipConfig = tolower(tostring(properties.ipConfiguration.id)) | order by id asc"
        $attached = @($ips | Where-Object { & $str $_.ipConfig })
        $vnetOf = @{}; $nicOfBalancer = @{}; $vnetDdos = @{}; $vnetName = @{}
        $kindName = @{ networkinterfaces = 'network interface'; azurefirewalls = 'Azure Firewall'; loadbalancers = 'load balancer'; applicationgateways = 'application gateway'; bastionhosts = 'Bastion host'; virtualnetworkgateways = 'virtual network gateway' }
        if ($attached.Count -gt 0) {
            foreach ($row in @(& $q "resources | where type in~ ('microsoft.network/networkinterfaces', 'microsoft.network/azurefirewalls', 'microsoft.network/bastionhosts', 'microsoft.network/virtualnetworkgateways') | mv-expand ipc = properties.ipConfigurations | extend subnetId = tolower(tostring(ipc.properties.subnet.id)) | where isnotempty(subnetId) | project owner = tolower(id), vnet = tostring(split(subnetId, '/subnets/')[0]) | distinct owner, vnet | order by owner asc, vnet asc")) { $vnetOf[(& $str $row.owner)] = (& $str $row.vnet) }
            foreach ($row in @(& $q "resources | where type =~ 'microsoft.network/applicationgateways' | mv-expand ipc = properties.gatewayIPConfigurations | extend subnetId = tolower(tostring(ipc.properties.subnet.id)) | where isnotempty(subnetId) | project owner = tolower(id), vnet = tostring(split(subnetId, '/subnets/')[0]) | distinct owner, vnet | order by owner asc, vnet asc")) { $vnetOf[(& $str $row.owner)] = (& $str $row.vnet) }
            foreach ($row in @(& $q "resources | where type =~ 'microsoft.network/loadbalancers' | mv-expand pool = properties.backendAddressPools | mv-expand ipc = pool.properties.backendIPConfigurations | project owner = tolower(id), nic = tostring(split(tolower(tostring(ipc.id)), '/ipconfigurations/')[0]) | distinct owner, nic | order by owner asc, nic asc")) { if (-not $nicOfBalancer.ContainsKey((& $str $row.owner)) -and $vnetOf.ContainsKey((& $str $row.nic))) { $nicOfBalancer[(& $str $row.owner)] = (& $str $row.nic) } }
            foreach ($row in @(& $q "resources | where type =~ 'microsoft.network/virtualnetworks' | project vnet = tolower(id), name, ddos = tobool(properties.enableDdosProtection) | order by vnet asc")) { $vnetDdos[(& $str $row.vnet)] = [bool]($row.ddos -eq $true); $vnetName[(& $str $row.vnet)] = (& $str $row.name) }
        }
        # An address that has protection of its own while attached to nothing: not in the file, but its diagnostic
        # settings are read.
        foreach ($ip in @($ips | Where-Object { -not (& $str $_.ipConfig) -and (& $str $_.mode) -eq 'Enabled' })) { $protectedIps.Add([pscustomobject]@{ id = (& $str $ip.id); name = (& $str $ip.name); subscriptionId = (& $str $ip.subscriptionId); resourceGroup = (& $str $ip.resourceGroup); kind = 'Public IP with DDoS protection'; attached = $false }) }
        & $save @($attached | ForEach-Object {
                $owner = [regex]::Replace((& $str $_.ipConfig), '/[a-z]*ipconfigurations/[^/]+$', '')
                $ownerType = (($owner -split '/providers/microsoft.network/')[-1] -split '/')[0]
                $vnet = $(if ($vnetOf.ContainsKey($owner)) { $vnetOf[$owner] } elseif ($nicOfBalancer.ContainsKey($owner) -and $vnetOf.ContainsKey($nicOfBalancer[$owner])) { $vnetOf[$nicOfBalancer[$owner]] } else { '' })
                $mode = $(if (& $str $_.mode) { & $str $_.mode } else { 'Disabled' })
                $protected = $(if ($mode -eq 'Enabled') { $true } elseif ($mode -ne 'VirtualNetworkInherited') { $false } elseif ($vnet -and $vnetDdos.ContainsKey($vnet)) { [bool]$vnetDdos[$vnet] } else { $null })
                if ($protected -eq $true) { $protectedIps.Add([pscustomobject]@{ id = (& $str $_.id); name = (& $str $_.name); subscriptionId = (& $str $_.subscriptionId); resourceGroup = (& $str $_.resourceGroup); kind = 'Public IP with DDoS protection'; attached = $true }) }
                [ordered]@{ Id = (& $str $_.id); Name = (& $str $_.name); SubscriptionId = (& $str $_.subscriptionId); ResourceGroup = (& $str $_.resourceGroup); ProtectionMode = $mode; AttachedTo = $(if ($kindName.ContainsKey($ownerType)) { $kindName[$ownerType] } else { $ownerType }); VirtualNetwork = $(if ($vnet -and $vnetName.ContainsKey($vnet)) { $vnetName[$vnet] } else { '' }); Protected = $protected }
            }) 'az-21-public-ip-ddos' $true
    } | Out-Null
    # The protected addresses come from the step above: without them the list of what is read would leave them out.
    Invoke-PostureStep -Label 'Network diagnostic settings' -Folder $Folder -DependsOn @{ 'Public IP DDoS protection' = 'the public IP addresses with DDoS protection were not read' } -Script {
        # Whether the things that see attacks write down what they see: each Azure Firewall, each Application Gateway
        # with a web application firewall, each Front Door profile and each public IP with DDoS protection, and whether
        # one of its diagnostic settings sends a log category to a workspace, a storage account or an event hub. Two
        # kinds are asked for particular logs: a Front Door profile with a WAF policy for the firewall's, and a
        # protected address for the attack notifications and the mitigation flow logs (Microsoft is retiring the third DDoS
        # category, the mitigation reports, from August to September 2026; verify that it is gone). Whether metrics are sent is kept too. One request per
        # resource, so the first 200 are read and the rest are counted.
        # The query only lists; which of them count is decided here. Asked of Resource Graph in one query (a computed
        # column named kind, filtered on), it answered BadRequest on a live tenant, 2026-11-23.
        $targets = @(& $q "resources | where type in~ ('microsoft.network/azurefirewalls', 'microsoft.network/applicationgateways', 'microsoft.cdn/profiles') | project id, name, type, subscriptionId, resourceGroup, tier = tostring(properties.sku.tier), skuName = tostring(sku.name) | order by id asc" | ForEach-Object {
                # Every Azure Firewall; an Application Gateway only when its tier has a web application firewall; a
                # CDN profile only when it is Front Door Standard or Premium.
                $found = $_
                $what = switch ((& $str $found.type).ToLowerInvariant()) {
                    'microsoft.network/azurefirewalls' { 'Azure Firewall' }
                    'microsoft.network/applicationgateways' { if ((& $str $found.tier) -like 'WAF*') { 'Application Gateway' } }
                    'microsoft.cdn/profiles' { if ((& $str $found.skuName) -in 'Standard_AzureFrontDoor', 'Premium_AzureFrontDoor') { 'Front Door' } }
                }
                if ($what) { [pscustomobject]@{ id = (& $str $found.id); name = (& $str $found.name); subscriptionId = (& $str $found.subscriptionId); resourceGroup = (& $str $found.resourceGroup); kind = $what } }
            })
        $targets += @($protectedIps.ToArray())
        # The Front Door profiles with a WAF policy on them. Every profile could be one when a link does not say where it goes.
        $withWaf = @{}; $linkUnsaid = $false
        foreach ($policy in @(& $q "resources | where type =~ 'microsoft.network/frontdoorwebapplicationfirewallpolicies' | project id, securityPolicies = properties.securityPolicyLinks | order by id asc")) {
            $on = & $profilesOf $policy.securityPolicies
            if ($null -eq $on) { $linkUnsaid = $true } else { foreach ($id in $on) { $withWaf[$id] = $true } }
        }
        $cut = Limit-PostureList -InputObject @($targets) -Limit 200
        $rows = @($cut.Items | ForEach-Object {
                $target = $_
                $row = [ordered]@{ Kind = (& $str $target.kind); Name = (& $str $target.name); SubscriptionId = (& $str $target.subscriptionId); ResourceGroup = (& $str $target.resourceGroup); Read = $true; Settings = 0; LogsToDestination = $false; Destinations = ''; MissingLogs = $null; Metrics = $null }
                $hasWaf = $withWaf.ContainsKey((& $str $target.id).ToLowerInvariant())
                $required = @($(switch ($row.Kind) { 'Front Door' { if ($hasWaf -or $linkUnsaid) { 'FrontDoorWebApplicationFirewallLog' } } 'Public IP with DDoS protection' { 'DDoSProtectionNotifications'; 'DDoSMitigationFlowLogs' } }))
                try {
                    $settings = @(& $rest "$(& $str $target.id)/providers/Microsoft.Insights/diagnosticSettings?api-version=2021-05-01-preview")
                    $sending = @($settings | Where-Object { $_ -and @(@(& $v $_ 'properties.logs') | Where-Object { $_ -and (& $v $_ 'enabled') -eq $true }).Count -gt 0 -and ((& $v $_ 'properties.workspaceId') -or (& $v $_ 'properties.storageAccountId') -or (& $v $_ 'properties.eventHubAuthorizationRuleId')) })
                    # The logs asked for that no setting sends. A category group other than allLogs may or may not hold
                    # one, and a profile that may have no WAF may not need it: unknown (null) then, not missing.
                    $on = @($sending | ForEach-Object { @(& $v $_ 'properties.logs') } | Where-Object { $_ -and (& $v $_ 'enabled') -eq $true })
                    $groups = @($on | ForEach-Object { [string](& $v $_ 'categoryGroup') } | Where-Object { $_ })
                    $named = @($on | ForEach-Object { [string](& $v $_ 'category') })
                    $lacking = @($(if ('allLogs' -notin $groups) { $required | Where-Object { $_ -notin $named } }))
                    $row.MissingLogs = $(if ($lacking.Count -gt 0 -and ($groups.Count -gt 0 -or ($row.Kind -eq 'Front Door' -and -not $hasWaf))) { $null } else { $lacking -join ', ' })
                    $row.Metrics = [bool]@($settings | Where-Object { $_ -and ((& $v $_ 'properties.workspaceId') -or (& $v $_ 'properties.storageAccountId') -or (& $v $_ 'properties.eventHubAuthorizationRuleId')) -and @(@(& $v $_ 'properties.metrics') | Where-Object { $_ -and (& $v $_ 'enabled') -eq $true }).Count -gt 0 }).Count
                    $row.Settings = $settings.Count
                    $row.LogsToDestination = [bool]($sending.Count -gt 0)
                    $row.Destinations = (@($(if (@($sending | Where-Object { & $v $_ 'properties.workspaceId' }).Count) { 'Log Analytics' }), $(if (@($sending | Where-Object { & $v $_ 'properties.storageAccountId' }).Count) { 'Storage' }), $(if (@($sending | Where-Object { & $v $_ 'properties.eventHubAuthorizationRuleId' }).Count) { 'Event Hub' })) | Where-Object { $_ }) -join ', '
                }
                catch { $row.Read = $false }
                $row
            })
        & $save $rows 'az-20-network-diagnostics' $true
        & $saveOne ([ordered]@{ Resources = $targets.Count; Read = @($rows | Where-Object { $_.Read }).Count; NotRead = @($rows | Where-Object { -not $_.Read }).Count; BeyondLimit = $cut.Coverage.Total - $cut.Coverage.Read; ProtectedUnattached = @($protectedIps | Where-Object { -not $_.attached }).Count }) 'az-20-network-diagnostics-summary'
    } | Out-Null
    Invoke-PostureStep -Label 'Entra Domain Services' -Folder $Folder -Script {
        $ds = & $q "resources | where type =~ 'microsoft.aad/domainservices' | project name, subscriptionId, s = properties.domainSecuritySettings | order by subscriptionId asc, name asc"
        & $save @($ds | ForEach-Object { [ordered]@{ Name = (& $str $_.name); SubscriptionId = (& $str $_.subscriptionId); NtlmV1 = (& $given $_.s 'ntlmV1' $str); TlsV1 = (& $given $_.s 'tlsV1' $str); SyncNtlmPasswords = (& $given $_.s 'syncNtlmPasswords' $str); KerberosRc4Encryption = (& $given $_.s 'kerberosRc4Encryption' $str); KerberosArmoring = (& $given $_.s 'kerberosArmoring' $str); LdapSigning = (& $given $_.s 'ldapSigning' $str); ChannelBinding = (& $given $_.s 'channelBinding' $str) } }) 'az-16-entra-domain-services' $true
    } | Out-Null

    # ---------- 6. Microsoft 365 pay-as-you-go and Backup ----------
    # What the spend step learns for the Backup step: whether every subscription answered, and whether one pays for Backup.
    $payg = @{ known = $false; backup = $false }
    Invoke-PostureStep -Label 'Microsoft 365 pay-as-you-go spend' -Folder $Folder -DependsOn $needsList -Script {
        # Which subscriptions pay for Microsoft 365 pay-as-you-go services (Backup, Archive, SharePoint Premium, Copilot
        # messages) over the last 30 days, and whether each has a budget. Service names are Cost Management's (verify).
        $to = [datetime]::UtcNow.Date; $from = $to.AddDays(-30)
        $query = [ordered]@{ type = 'ActualCost'; timeframe = 'Custom'; timePeriod = [ordered]@{ from = $from.ToString('yyyy-MM-ddT00:00:00Z', [cultureinfo]::InvariantCulture); to = $to.ToString('yyyy-MM-ddT00:00:00Z', [cultureinfo]::InvariantCulture) }; dataset = [ordered]@{ granularity = 'None'; aggregation = [ordered]@{ totalCost = [ordered]@{ name = 'Cost'; function = 'Sum' } }; grouping = @([ordered]@{ type = 'Dimension'; name = 'ServiceName' }) } }
        $rows = & $eachSub 'Microsoft 365 pay-as-you-go spend' {
            param($s)
            $costs = @(Invoke-PostureCostQuery -Path "/subscriptions/$s/providers/Microsoft.CostManagement/query?api-version=2023-11-01" -Query $query)
            $m365 = @($costs | Where-Object { [string](& $v $_ 'ServiceName') -match 'Microsoft 365|SharePoint|Syntex|Purview|Copilot' -and [double](& $v $_ 'Cost') -gt 0 })
            if ($m365.Count -eq 0) { return }
            # The budgets step already counted them; asked again only when that step did not reach this subscription.
            $budgets = $(if ($budgetCount.ContainsKey($s)) { $budgetCount[$s] } else { & $countBudgets $s })
            [ordered]@{ SubscriptionId = $s; Services = @($m365 | ForEach-Object { [ordered]@{ Name = (& $given $_ 'ServiceName' $asText); Cost = [Math]::Round([double](& $v $_ 'Cost'), 2); Currency = (& $given $_ 'Currency' $asText) } }); Budgets = $budgets.Budgets; BudgetsWithAlert = $budgets.BudgetsWithAlert }
        }
        & $save @($rows) 'az-10-m365-payg'
        & $refusals 'Microsoft 365 pay-as-you-go spend'
        # Every subscription answered: the Backup step below can go by this.
        $payg.known = $subIds.Count -gt 0
        $payg.backup = @($rows | Where-Object { $_ } | ForEach-Object { $_['Services'] } | Where-Object { $_ -and [string]$_['Name'] -match 'Backup' }).Count -gt 0
    } | Out-Null

    # Which subscriptions answered every per-subscription read: written into the list now that the reads are done.
    Invoke-PostureStep -Label 'Azure subscriptions read in detail' -Folder $Folder -DependsOn $needsList -Script {
        if ($subs.Count -eq 0) { return }
        $final = @($subs | ForEach-Object {
                $row = [ordered]@{}; foreach ($k in $_.get_Keys()) { $row[$k] = $_[$k] }
                $id = [string]$row.SubscriptionId
                $row.DetailRead = ([string]$row.State -eq 'Enabled' -and -not $subErrors.ContainsKey($id))
                $row.DetailError = $(if ($subErrors.ContainsKey($id)) { ($subErrors[$id] -join ' | ') } else { $null })
                $row
            })
        & $save $final 'az-01-subscriptions' $true
    } | Out-Null
    Invoke-PostureStep -Label 'Microsoft 365 Backup' -Folder $Folder -Script {
        # Microsoft 365 Backup through Graph: which workloads have an active protection policy, and whether the service
        # is on. The policies are read with BackupRestore-Configuration.Read.All, which the module asks for. The
        # service's own status is behind another permission, BackupRestore-Control.Read.All, which Microsoft documents
        # for registered backup controller applications and the module does not ask for: a refusal there leaves the
        # status unknown (ServiceStatusRead false) and the step done. The check is then decided by the policies when
        # they already fail it, and has no answer otherwise.
        # Microsoft 365 Backup is paid for through an Azure subscription and no other way. Where every subscription
        # answered the spend read above and none was billed for Backup in the last 30 days, nothing is being backed up
        # by it: that is written down (Billed false, the policies not read) and Graph is not asked, since Graph
        # refuses this read to a tenant without the service and there would be an error row for a question already
        # answered. A subscription the account cannot see is not counted, which the check says with its verdict.
        if ($payg.known -and -not $payg.backup) {
            & $saveOne ([ordered]@{ ServiceStatus = $null; ServiceStatusRead = $false; Billed = $false; SubscriptionsRead = $subIds.Count; SharePointPolicies = $null; OneDrivePolicies = $null; ExchangePolicies = $null }) 'az-11-m365-backup'
            return
        }
        $active = { param([string] $kind) @(Invoke-PostureGraphRequest -Uri "solutions/backupRestore/$kind" -ApiVersion 'v1.0' | Where-Object { [string](& $v $_ 'status') -eq 'active' }).Count }
        $context = Get-MgContext
        $carries = [bool]($context -and 'BackupRestore-Configuration.Read.All' -in @($context.Scopes))
        try { $row = [ordered]@{ ServiceStatus = $null; ServiceStatusRead = $false; Billed = $(if ($payg.known) { $true } else { $null }); SharePointPolicies = (& $active 'sharePointProtectionPolicies'); OneDrivePolicies = (& $active 'oneDriveForBusinessProtectionPolicies'); ExchangePolicies = (& $active 'exchangeProtectionPolicies') } }
        catch {
            # Seen on a live run: a Global Administrator with the permission consented is refused the policies too.
            # With the permission on the sign-in there is nothing an admin can grant, so the step says that and does
            # not send anyone to grant a role. Without the permission the refusal is the ordinary one.
            if ($carries -and (Get-PostureHttpStatus -ErrorRecord $_) -eq 403) { throw 'Not readable with this sign-in: Microsoft 365 Backup refused the read of its protection policies although the sign-in carries BackupRestore-Configuration.Read.All. Microsoft documents these reads for registered backup controller applications, and a tenant that never turned the service on may answer the same way (verify).' }
            throw
        }
        try {
            $svc = Invoke-PostureGraphRequest -Uri 'solutions/backupRestore' -ApiVersion 'v1.0' -Single
            $row.ServiceStatus = (& $given $svc 'serviceStatus.status'); $row.ServiceStatusRead = $true
        }
        catch { if ((Get-PostureHttpStatus -ErrorRecord $_) -ne 403) { throw } }
        & $saveOne $row 'az-11-m365-backup'
    } | Out-Null

    $errorsPath = Join-Path (Get-PostureRunLayout -Folder $Folder).errors 'errors.txt'
    return @{ files = $files.ToArray(); errors = @(if (Test-Path -LiteralPath $errorsPath) { Get-Content -LiteralPath $errorsPath }); subscriptions = $subIds.Count }
}
