# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-PostureGovernanceFact {
    <#
    .SYNOPSIS
        Fact provider for the governance domain (spec 4.8): inactive members, access reviews on roles and guests,
        access packages, lifecycle workflows, PIM for Groups, the SSO protocol mix, SAML certificate expiry,
        administrative units, application owners and an HR-driven provisioning connector.
    .DESCRIPTION
        Reads 06-users-summary, 07-groups, 10-service-principals and the gov-* files. Thresholds read:
        maxInactiveMemberPct, maxPasswordSsoPct, samlCertWarningDays, adminUnitScaleUsers. The interview items in the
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
    $t = @{ maxInactiveMemberPct = 5; maxPasswordSsoPct = 10; samlCertWarningDays = 90; adminUnitScaleUsers = 1000 }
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
    $facts = [ordered]@{}; $affected = [ordered]@{}; $notEvaluated = @{}
    $missing = { param([string[]] $Ids, [string] $File, [string] $Scope) foreach ($id in $Ids) { $notEvaluated[$id] = "$File.json was not collected (Entra collector; needs $Scope; check errors.txt)." } }

    $users = & $load '06-users-summary'
    if ($null -eq $users) { return @{ available = $false; reason = 'No identity evidence in the folder (Invoke-PostureCollection -Collector Entra).' } }
    $facts.members = Get-PostureNumber $users 'Members'
    $facts.guests = Get-PostureNumber $users 'Guests'
    $facts.enabledInactiveMembers = Get-PostureNumber $users 'EnabledInactiveMembers'
    $facts.inactiveMemberPct = & $pct $facts.enabledInactiveMembers $facts.members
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
        # How many groups the eligibility read covered: the collector's count, or 100 for evidence from before it
        # read them all. Groups it never asked about are not groups without PIM.
        $groupsRead = $(if ($null -ne (& $v $pim 'GroupsRead')) { [int](& $v $pim 'GroupsRead') } else { [Math]::Min(100, $assignable.n) })
        if ($groupsRead -lt $assignable.n -and $facts.pimManagedGroups -eq 0) { $notEvaluated['GV-006'] = "No PIM for Groups among the $groupsRead role-assignable groups that were read; the other $($assignable.n - $groupsRead) were not read. Collect Entra again (Resume-PostureRun -Collector Entra)." }
    }

    # Service principals: SSO mix (GV-007), SAML certificates (GV-008), owners (GV-010), HR connector (GV-011)
    $sps = & $load '10-service-principals'
    if ($null -eq $sps) { & $missing @('GV-007', 'GV-008', 'GV-010', 'GV-011', 'GV-012') '10-service-principals' 'Directory.Read.All' }
    else {
        $apps = @(& $rows $sps | Where-Object { (Get-PostureValue $_ 'IsEnterpriseAppListed') -eq $true -and (Get-PostureValue $_ 'AccountEnabled') -ne $false })
        # Which service principals are enterprise apps is only known when each says whether it is listed and on.
        $listed = Test-PostureRowValue @(& $rows $sps) 'IsEnterpriseAppListed', 'AccountEnabled'
        # Graph's preferredSingleSignOnMode is empty on an app with no single sign-on set up; not there is no answer.
        $ssoKnown = $listed -and (Test-PostureRowPresent $apps 'PreferredSingleSignOnMode')
        $facts.enterpriseApps = $(if ($listed) { $apps.Count } else { $null })
        # GV-012: applications from other organisations (not your own, not Microsoft's) that any account in the tenant
        # can sign in to, because they do not ask for an assignment.
        $openToAll = @($apps | Where-Object { (Get-PostureValue $_ 'HomeTenantApp') -ne $true -and [string](Get-PostureValue $_ 'AppOwnerOrganizationId') -ne 'f8cdef31-a31e-4b4a-93e4-5f571e91255a' -and (Get-PostureValue $_ 'AppRoleAssignmentRequired') -ne $true })
        $facts.thirdPartyAppsOpenToAll = $(if ($listed -and (Test-PostureRowValue $apps 'HomeTenantApp', 'AppRoleAssignmentRequired') -and (Test-PostureRowPresent $apps 'AppOwnerOrganizationId')) { $openToAll.Count } else { $null })
        $affected.thirdPartyAppsOpenToAll = @($openToAll | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'DisplayName'); detail = 'any account in the tenant can sign in to it' } })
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
        $affected.samlCertsExpiringSoon = @($expiring | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'DisplayName'); detail = "SAML signing certificate expires $((ConvertTo-PostureUtcDateTime (Get-PostureValue $_ 'SamlCertExpiry')).ToString('yyyy-MM-dd'))" } })

        if (@($apps | Where-Object { $_.Contains('OwnerCount') }).Count -eq 0 -and $apps.Count -gt 0) { $notEvaluated['GV-010'] = '10-service-principals.json predates the owner count; collect again.' }
        elseif (-not $listed -or -not (Test-PostureRowValue $apps 'OwnerCount')) { $notEvaluated['GV-010'] = 'A service principal in 10-service-principals.json does not say whether it is an enterprise app, whether it is on, or how many owners it has. Collect Entra again (Resume-PostureRun -Collector Entra).' }
        else {
            $ownerless = @($apps | Where-Object { [int](Get-PostureValue $_ 'OwnerCount') -eq 0 })
            $facts.enterpriseAppsWithoutOwner = $ownerless.Count
            $affected.enterpriseAppsWithoutOwner = @($ownerless | ForEach-Object { [ordered]@{ name = [string](Get-PostureValue $_ 'DisplayName'); detail = 'enterprise application with no owner' } })
        }

        # (verify) HR connector detection by name; API-driven inbound provisioning apps carry the template name
        $hr = @(& $rows $sps | Where-Object { [string](Get-PostureValue $_ 'DisplayName') -match '(?i)workday|successfactors|api-driven|oracle hcm|oracle fusion|\bukg\b|bamboohr|\badp\b' })
        $facts.hrProvisioningConnectors = $hr.Count
    }

    # Administrative units (GV-009)
    $aus = & $load 'gov-05-administrative-units'
    if ($null -eq $aus) { & $missing @('GV-009') 'gov-05-administrative-units' 'AdministrativeUnit.Read.All' }
    else { $facts.administrativeUnits = @(& $rows $aus).Count }

    return @{ available = $true; facts = $facts; affected = $affected; notEvaluated = $notEvaluated; evidence = @('06-users-summary.json', '10-service-principals.json') }
}
