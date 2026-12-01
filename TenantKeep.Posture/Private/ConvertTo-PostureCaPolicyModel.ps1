# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function ConvertTo-PostureCaPolicyModel {
    <#
    .SYNOPSIS
        Builds the per-policy model that every CA document and diff renders: names instead of ids, a plain-English
        summary line, and health flags.
    .DESCRIPTION
        Input is an Import-PostureCaSnapshot object. Output is one ordered dictionary per policy, sorted by display
        name. Ages (report-only, disabled) are measured as of the snapshot timestamp unless -AsOf is given, so a
        document rendered later describes what the tenant looked like at snapshot time.
    .PARAMETER ExclusionGroupThreshold
        An excluded group with more members than this raises a health flag. Spec 4.3 default: 25.
    .PARAMETER ReportOnlyDays
        A policy left in report-only longer than this raises a health flag. Default 90.
    .PARAMETER DisabledDays
        A policy disabled longer than this raises a health flag. Default 90.
    .PARAMETER NamePattern
        Regex the policy name must match. Omit to skip the naming flag.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary[]])]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Snapshot,
        [int] $ExclusionGroupThreshold = 25,
        [int] $ReportOnlyDays = 90,
        [int] $DisabledDays = 90,
        [string] $NamePattern,
        [datetime] $AsOf
    )

    $ErrorActionPreference = 'Stop'

    if (-not $PSBoundParameters.ContainsKey('AsOf')) {
        $stamp = Get-PostureValue $Snapshot.Metadata 'timestampUtc'
        $AsOf = if ($stamp) { ConvertTo-PostureUtcDateTime $stamp } else { [datetime]::UtcNow }
    }

    # The leading comma keeps an empty result an array; a bare @() unrolls to nothing on return.
    $refs = {
        param([object] $Ids, [string] $Type)
        , @(foreach ($id in @($Ids)) { if ($id) { Resolve-PostureCaRef -Snapshot $Snapshot -Id ([string]$id) -ExpectedType $Type } })
    }
    # Graph omits empty lists; @($null) would be a one-element array, so lists go through here. A part of a policy
    # that is not there is a part that is not set up (Graph leaves out what has no value; verify for every property),
    # so the reads of a policy below are marked -AbsentIsAnswer: tests/PropertyContract.Tests.ps1 allows them to answer
    # without the property, and lists them. The policy's id, name and state are always there, and its dates say nothing by
    # being absent (Get-PostureCaFact, CA-006 and CA-014): neither are marked.
    $list = { param([object] $Value) , @(@($Value) | Where-Object { $null -ne $_ }) }
    $strengthById = @{}
    foreach ($s in $Snapshot.AuthStrengths) { $strengthById[[string](Get-PostureValue $s 'id')] = $s }

    $models = foreach ($p in $Snapshot.Policies) {
        $stateRaw = [string](Get-PostureValue $p 'state')
        $state = switch ($stateRaw) {
            'enabled' { 'enabled' }
            'enabledForReportingButNotEnforced' { 'reportOnly' }
            'disabled' { 'disabled' }
            default { $stateRaw }
        }
        $stateLabel = @{ enabled = 'Enabled'; reportOnly = 'Report-only'; disabled = 'Disabled' }[$state]
        if (-not $stateLabel) { $stateLabel = $stateRaw }

        $users = Get-PostureValue $p 'conditions.users' -AbsentIsAnswer
        $apps = Get-PostureValue $p 'conditions.applications' -AbsentIsAnswer
        $clientApps = Get-PostureValue $p 'conditions.clientApplications' -AbsentIsAnswer
        $locations = Get-PostureValue $p 'conditions.locations' -AbsentIsAnswer
        $platforms = Get-PostureValue $p 'conditions.platforms' -AbsentIsAnswer
        $grant = Get-PostureValue $p 'grantControls' -AbsentIsAnswer
        $session = Get-PostureValue $p 'sessionControls' -AbsentIsAnswer

        $assignments = [ordered]@{
            includeUsers             = & $refs (Get-PostureValue $users 'includeUsers' -AbsentIsAnswer) 'user'
            excludeUsers             = & $refs (Get-PostureValue $users 'excludeUsers' -AbsentIsAnswer) 'user'
            includeGroups            = & $refs (Get-PostureValue $users 'includeGroups' -AbsentIsAnswer) 'group'
            excludeGroups            = & $refs (Get-PostureValue $users 'excludeGroups' -AbsentIsAnswer) 'group'
            includeRoles             = & $refs (Get-PostureValue $users 'includeRoles' -AbsentIsAnswer) 'role'
            excludeRoles             = & $refs (Get-PostureValue $users 'excludeRoles' -AbsentIsAnswer) 'role'
            includeGuestsOrExternal  = Get-PostureValue $users 'includeGuestsOrExternalUsers' -AbsentIsAnswer
            excludeGuestsOrExternal  = Get-PostureValue $users 'excludeGuestsOrExternalUsers' -AbsentIsAnswer
            includeServicePrincipals = & $refs (Get-PostureValue $clientApps 'includeServicePrincipals' -AbsentIsAnswer) 'servicePrincipal'
            excludeServicePrincipals = & $refs (Get-PostureValue $clientApps 'excludeServicePrincipals' -AbsentIsAnswer) 'servicePrincipal'
        }
        $targets = [ordered]@{
            includeApplications    = & $refs (Get-PostureValue $apps 'includeApplications' -AbsentIsAnswer) 'application'
            excludeApplications    = & $refs (Get-PostureValue $apps 'excludeApplications' -AbsentIsAnswer) 'application'
            userActions            = & $refs (Get-PostureValue $apps 'includeUserActions' -AbsentIsAnswer) 'userAction'
            authenticationContexts = & $refs (Get-PostureValue $apps 'includeAuthenticationContextClassReferences' -AbsentIsAnswer) 'authenticationContext'
            applicationFilter      = Get-PostureValue $apps 'applicationFilter' -AbsentIsAnswer
        }
        $conditions = [ordered]@{
            clientAppTypes   = & $list (Get-PostureValue $p 'conditions.clientAppTypes' -AbsentIsAnswer)
            includePlatforms = & $list (Get-PostureValue $platforms 'includePlatforms' -AbsentIsAnswer)
            excludePlatforms = & $list (Get-PostureValue $platforms 'excludePlatforms' -AbsentIsAnswer)
            includeLocations = & $refs (Get-PostureValue $locations 'includeLocations' -AbsentIsAnswer) 'namedLocation'
            excludeLocations = & $refs (Get-PostureValue $locations 'excludeLocations' -AbsentIsAnswer) 'namedLocation'
            signInRiskLevels = & $list (Get-PostureValue $p 'conditions.signInRiskLevels' -AbsentIsAnswer)
            userRiskLevels   = & $list (Get-PostureValue $p 'conditions.userRiskLevels' -AbsentIsAnswer)
            insiderRiskLevels = Get-PostureValue $p 'conditions.insiderRiskLevels' -AbsentIsAnswer
            deviceFilter     = Get-PostureValue $p 'conditions.devices.deviceFilter' -AbsentIsAnswer
        }

        $strengthId = Get-PostureValue $grant 'authenticationStrength.id' -AbsentIsAnswer
        $strength = $null
        if ($strengthId) {
            $ref = Resolve-PostureCaRef -Snapshot $Snapshot -Id ([string]$strengthId) -ExpectedType 'authenticationStrength'
            $strength = [ordered]@{ id = $ref.id; name = $ref.name; type = 'authenticationStrength'; deleted = $ref.deleted; allowedCombinations = @() }
            if ($strengthById.ContainsKey([string]$strengthId)) {
                $strength.allowedCombinations = & $list (Get-PostureValue $strengthById[[string]$strengthId] 'allowedCombinations')
            }
        }
        $grantModel = [ordered]@{
            operator               = Get-PostureValue $grant 'operator' -AbsentIsAnswer
            builtInControls        = & $list (Get-PostureValue $grant 'builtInControls' -AbsentIsAnswer)
            authenticationStrength = $strength
            termsOfUse             = & $list (Get-PostureValue $grant 'termsOfUse' -AbsentIsAnswer)
            customFactors          = & $list (Get-PostureValue $grant 'customAuthenticationFactors' -AbsentIsAnswer)
        }
        $sessionModel = [ordered]@{
            signInFrequency             = Get-PostureValue $session 'signInFrequency' -AbsentIsAnswer
            persistentBrowser           = Get-PostureValue $session 'persistentBrowser' -AbsentIsAnswer
            applicationEnforcedRestrictions = Get-PostureValue $session 'applicationEnforcedRestrictions' -AbsentIsAnswer
            cloudAppSecurity            = Get-PostureValue $session 'cloudAppSecurity' -AbsentIsAnswer
            continuousAccessEvaluation  = Get-PostureValue $session 'continuousAccessEvaluation' -AbsentIsAnswer
            secureSignInSession         = Get-PostureValue $session 'secureSignInSession' -AbsentIsAnswer
            disableResilienceDefaults   = Get-PostureValue $session 'disableResilienceDefaults' -AbsentIsAnswer
        }

        $model = [ordered]@{
            id          = [string](Get-PostureValue $p 'id')
            name        = [string](Get-PostureValue $p 'displayName')
            state       = $state
            stateLabel  = $stateLabel
            created     = ConvertTo-PostureUtcDateTime (Get-PostureValue $p 'createdDateTime')
            modified    = ConvertTo-PostureUtcDateTime (Get-PostureValue $p 'modifiedDateTime')
            assignments = $assignments
            targets     = $targets
            conditions  = $conditions
            grant       = $grantModel
            session     = $sessionModel
            summary     = $null
            healthFlags = @()
            raw         = $p
        }
        $model.summary = Get-PostureCaPolicySummary -Policy $model
        $model.healthFlags = @(Get-PostureCaHealthFlag -Policy $model -AsOf $AsOf -ExclusionGroupThreshold $ExclusionGroupThreshold -ReportOnlyDays $ReportOnlyDays -DisabledDays $DisabledDays -NamePattern $NamePattern)
        $model
    }

    return @($models | Sort-Object { $_.name })
}
