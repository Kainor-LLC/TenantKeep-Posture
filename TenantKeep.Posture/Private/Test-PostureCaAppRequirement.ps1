# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Test-PostureCaAppRequirement {
    <#
    .SYNOPSIS
        Whether a Conditional Access policy, as the snapshot has it, asks everyone for MFA, for phishing-resistant MFA or
        for a managed device each time they sign in to one application: covers, partly, no or unsaid, with why.
    .DESCRIPTION
        no      the policy is not on, does not reach the application, does not ask for it, accepts something weaker in
                its place, or asks only at a risk level.
        partly  it asks, and only of some: named users, a device platform, a location, one kind of client, a device
                filter, a sign-in flow. Whether that is enough is the caller's to say. Excluded people are not judged
                here, as in CA-010 and CA-035; CA-002 and CA-012 judge them.
        unsaid  the snapshot does not carry what decides it.

        mfa is the multifactor authentication control or an authentication strength that satisfies it. A managed device
        offered beside it is accepted, as in Microsoft's template "Require a compliant device, hybrid joined device, or
        multifactor authentication for all users". managedDevice is a compliant or a hybrid joined device, and nothing
        else offered beside it. phishingResistant is an authentication strength that allows nothing else, the built-in one
        or a custom one, with nothing else offered beside it.

        A part of the conditions or of the grant that is not in the snapshot is not set up, as the Conditional Access
        domain reads the same file; the state, the users, the applications and the operator are read as sent.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [object] $Policy,
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $AppId,
        [Parameter(Mandatory)] [ValidateSet('mfa', 'managedDevice', 'phishingResistant')] [string] $Requirement
    )

    $ErrorActionPreference = 'Stop'
    $set = { param([string] $Path) @(Get-PostureValue $Policy $Path -AbsentIsAnswer | Where-Object { $_ } | ForEach-Object { [string]$_ }) }
    $result = { param([string] $Answer, [string[]] $Why = @()) @{ answer = $Answer; why = @($Why) } }
    $unsaid = [System.Collections.Generic.List[string]]::new()

    if (-not (Test-PostureRowValue $Policy 'state')) { $unsaid.Add('state') }
    elseif ([string](Get-PostureValue $Policy 'state') -ne 'enabled') { return (& $result 'no' 'state') }

    $controls = @(& $set 'grantControls.builtInControls')
    $strength = Get-PostureValue $Policy 'grantControls.authenticationStrength' -AbsentIsAnswer
    $satisfies = [string](Get-PostureValue $Policy 'grantControls.authenticationStrength.requirementsSatisfied' -AbsentIsAnswer)
    $strong = $satisfies -match '(?i)\bmfa\b'
    # A strength that does not say what it satisfies may be MFA or not.
    $strengthUnsaid = $null -ne $strength -and -not $satisfies
    $managed = 'compliantDevice', 'domainJoinedDevice'
    # Asked only after a risk is found, whatever the conditions say.
    if (@($controls | Where-Object { $_ -in 'block', 'passwordChange', 'riskRemediation' }).Count -gt 0) { return (& $result 'no' 'grant') }
    $other = @('termsOfUse', 'customAuthenticationFactors' | Where-Object { @(& $set "grantControls.$_").Count -gt 0 })
    if ($Requirement -eq 'mfa') {
        if ($controls -notcontains 'mfa' -and -not $strong) { if ($strengthUnsaid) { $unsaid.Add('authentication strength') } else { return (& $result 'no' 'grant') } }
        $weaker = @($controls | Where-Object { $_ -ne 'mfa' -and $_ -notin $managed }) + $other + @(if ($null -ne $strength -and -not $strong -and -not $strengthUnsaid) { 'authenticationStrength' })
    }
    elseif ($Requirement -eq 'phishingResistant') {
        if ($null -eq $strength) { return (& $result 'no' 'grant') }
        $methods = @(& $set 'grantControls.authenticationStrength.allowedCombinations')
        # The built-in strength has a fixed id. Another one that does not say what it allows may be as strong or not.
        if ([string](Get-PostureValue $Policy 'grantControls.authenticationStrength.id') -ne '00000000-0000-0000-0000-000000000004') {
            if ($methods.Count -eq 0) { $unsaid.Add('authentication strength') }
            elseif (@($methods | Where-Object { $_ -notin 'fido2', 'windowsHelloForBusiness', 'x509CertificateMultiFactor' }).Count -gt 0) { return (& $result 'no' 'grant') }
        }
        $weaker = @($controls) + $other
    }
    else {
        if (@($controls | Where-Object { $_ -in $managed }).Count -eq 0) { return (& $result 'no' 'grant') }
        $weaker = @($controls | Where-Object { $_ -notin $managed }) + $other + @(if ($null -ne $strength) { 'authenticationStrength' })
    }
    if ($weaker.Count -gt 0) {
        $operator = [string](Get-PostureValue $Policy 'grantControls.operator')
        if (-not $operator) { $unsaid.Add('operator') } elseif ($operator -ne 'AND') { return (& $result 'no' 'operator') }
    }
    # Beside MFA, such a strength matters where either is enough.
    if ($Requirement -eq 'mfa' -and $strengthUnsaid -and $controls -contains 'mfa' -and [string](Get-PostureValue $Policy 'grantControls.operator') -ne 'AND') { $unsaid.Add('authentication strength') }
    foreach ($risk in 'userRiskLevels', 'signInRiskLevels', 'insiderRiskLevels', 'agentIdRiskLevels', 'servicePrincipalRiskLevels') { if (@(& $set "conditions.$risk").Count -gt 0) { return (& $result 'no' 'risk') } }

    $partly = [System.Collections.Generic.List[string]]::new()
    if (-not (Test-PostureRowPresent $Policy 'conditions.applications.includeApplications')) { $unsaid.Add('applications') }
    else {
        $apps = @(Get-PostureValue $Policy 'conditions.applications.includeApplications' | Where-Object { $_ } | ForEach-Object { [string]$_ })
        $filter = [string](Get-PostureValue $Policy 'conditions.applications.applicationFilter.mode' -AbsentIsAnswer)
        $left = @(& $set 'conditions.applications.excludeApplications')
        # An application whose id is not in the evidence may be any one a policy names, whether it takes it in or leaves it out.
        if (-not $AppId -and ($left.Count -gt 0 -or ($apps -notcontains 'All' -and @($apps | Where-Object { $_ -ne 'None' }).Count -gt 0))) { $unsaid.Add('application id') }
        elseif ($left -contains $AppId) { return (& $result 'no' 'applications') }
        elseif ($apps -notcontains 'All' -and $apps -notcontains $AppId) {
            # A filter picks the applications by custom attributes, which Microsoft documents for Private Access and which
            # are not in the evidence, so whether it takes this one in is not known.
            if ($filter -eq 'include') { $partly.Add('application filter') } else { return (& $result 'no' 'applications') }
        }
        elseif ($filter -eq 'exclude') { $partly.Add('application filter') }
    }
    $clients = @(& $set 'conditions.clientAppTypes')
    if ($clients.Count -gt 0 -and $clients -notcontains 'all') {
        $modern = @('browser', 'mobileAppsAndDesktopClients' | Where-Object { $clients -contains $_ })
        if ($modern.Count -eq 0) { return (& $result 'no' 'client types') }
        if ($modern.Count -lt 2) { $partly.Add('client types') }
    }
    if (-not (Test-PostureRowPresent $Policy 'conditions.users.includeUsers')) { $unsaid.Add('users') }
    else {
        $users = @(Get-PostureValue $Policy 'conditions.users.includeUsers' | ForEach-Object { [string]$_ })
        # None beside a group, a role or guests is whoever those are.
        if ($users -contains 'None' -and @(& $set 'conditions.users.includeGroups').Count -eq 0 -and @(& $set 'conditions.users.includeRoles').Count -eq 0 -and $null -eq (Get-PostureValue $Policy 'conditions.users.includeGuestsOrExternalUsers' -AbsentIsAnswer)) { return (& $result 'no' 'users') }
        if ($users -notcontains 'All') { $partly.Add('users') }
    }
    $platforms = @(& $set 'conditions.platforms.includePlatforms')
    if (($platforms.Count -gt 0 -and $platforms -notcontains 'all') -or @(& $set 'conditions.platforms.excludePlatforms').Count -gt 0) { $partly.Add('device platforms') }
    $places = @(& $set 'conditions.locations.includeLocations')
    if ($places.Count -gt 0 -and $places -notcontains 'All') { $partly.Add('named locations only') }
    elseif (@(& $set 'conditions.locations.excludeLocations').Count -gt 0) { $partly.Add('locations') }
    if ($null -ne (Get-PostureValue $Policy 'conditions.devices.deviceFilter' -AbsentIsAnswer)) { $partly.Add('device filter') }
    $flows = [string](Get-PostureValue $Policy 'conditions.authenticationFlows.transferMethods' -AbsentIsAnswer)
    if ($flows -and $flows -ne 'none') { $partly.Add('sign-in flow') }

    # What narrows a policy narrows it whatever the snapshot leaves out: the caller is told both.
    if ($unsaid.Count -gt 0) { return @{ answer = 'unsaid'; why = @($unsaid) + @($partly); partly = @($partly) } }
    if ($partly.Count -gt 0) { return (& $result 'partly' $partly.ToArray()) }
    return (& $result 'covers')
}
