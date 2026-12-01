# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-PostureServicePrincipalSummary {
    <#
    .SYNOPSIS
        What the readers of 10-service-principals need from it, from one pass over the list a row at a time; $null
        when the list was not collected.
    .DESCRIPTION
        The list has a row for every application the tenant knows, Microsoft's own among them: thousands on a large
        tenant. Four readers used to parse it whole, each on its own, and a file over the evidence cache's limit
        (8 MB) was parsed again for each. Now one pass, through Read-PostureEvidenceJsonRow, makes this summary, and
        inside an evaluation the first reader to ask makes it and the others share it (PostureEvaluationShared).
        Outside one (a provider called on its own, the Exchange collector) each call makes its own. While the
        property contract test records the reads, each call makes its own too, so the test sees every domain read
        the rows it depends on.

        The JSON rather than the CSV: the readers tell a property that is there and null from one that is not there
        (a collection from before the collector wrote it), which a CSV cell cannot.

        It holds, for each service principal, nothing, unless the row is one a reader goes on to look at by itself;
        then it holds the properties that list's readers judge on and no others. On a large tenant most rows are
        enterprise applications, and the summary lives for the whole evaluation: whole rows of about twenty
        properties took some 4 KB each, against 1 KB. A property a row does not have is left out of what is kept, and one that is
        there and null is kept as null, so a reader tells the two apart as it would on the row. A reader that needs
        one more property adds it to its list here; until then it reads as not there. Only toolsByAppId, a dozen
        applications at most, keeps the row as the evidence reader parsed it:
        - toolsByAppId: Microsoft's admin command-line tools (Get-PostureAdminToolRestriction: ID-023, EM-025) and the
          legacy Azure AD PowerShell module (ID-064), by app id.
        - withCredentials: those with a secret or a certificate of their own (ID-045, ID-046).
        - enterpriseApps: those listed as enterprise applications and not turned off (GV-007, GV-008, GV-010, GV-012).
        - openSso: those that are on, have single sign-on set up and ask for no assignment (GV-018).
        - samlWithExpiry: SAML applications with a signing certificate date (OP-006).
        - hrConnectors: those named like an HR provisioning connector (GV-011).
        - owned: for those with an owner, the name, the owners' ids and whether there may be more (ID-076); not the row.
        And, over every row: count, and flags for whether every row says what a reader judges on (a row that does
        not leaves that reader's checks with no answer, as it did when the reader saw every row).
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] [string] $Evidence)

    $ErrorActionPreference = 'Stop'
    $share = $null -ne $script:PostureEvaluationShared -and $null -eq $script:PostureReadRecorder
    $key = "10-service-principals|$Evidence"
    if ($share -and $script:PostureEvaluationShared.ContainsKey($key)) { return $script:PostureEvaluationShared[$key] }

    $tools = [System.Collections.Generic.HashSet[string]]::new([string[]]@(@($script:PostureAdminTools.get_Keys()) + $script:PostureAzureAdPowerShellAppId), [System.StringComparer]::OrdinalIgnoreCase)
    # (verify) HR connector detection by name; API-driven inbound provisioning apps carry the template name
    $hrName = '(?i)workday|successfactors|api-driven|oracle hcm|oracle fusion|\bukg\b|bamboohr|\badp\b'
    $s = @{
        count = 0
        toolsByAppId = @{}
        withCredentials = [System.Collections.Generic.List[object]]::new()
        enterpriseApps = [System.Collections.Generic.List[object]]::new()
        openSso = [System.Collections.Generic.List[object]]::new()
        # Rows with single sign-on, or that do not say, which do not say whether they are on or ask for an assignment.
        openSsoUnknown = 0
        # SAML applications, or rows that do not say, sent without the keys that hold the signing certificate.
        samlExpiryUnknown = 0
        samlWithExpiry = [System.Collections.Generic.List[object]]::new()
        hrConnectors = [System.Collections.Generic.List[object]]::new()
        owned = [System.Collections.Generic.List[object]]::new()
        # Every row says who its owners are: a collection from before the owners' ids were kept has none.
        ownersKnown = $true
        # Some row has Secrets: a collection from before the credentials of a service principal were counted has none.
        credentialsCounted = $false
        # Every row has a value for Secrets and Certs, and has AppOwnerOrganizationId, with a value or Microsoft's null.
        credentialsKnown = $true
        ownerKnown = $true
        # Every row has SigningCredentials: a collection from before the token signing set of a SAML application was
        # counted apart has none.
        signingCounted = $true
        # Every row says whether it is listed as an enterprise application and whether it is on.
        listedKnown = $true
        # Every row says which application it is.
        appIdKnown = $true
    }
    # What is kept of a row: these properties, each read as any other row read is, so the property contract test sees
    # it. The names are this file's own strings, shared by every row kept.
    $kept = @{
        withCredentials = @('Id', 'DisplayName', 'AppOwnerOrganizationId', 'PreferredSingleSignOnMode', 'Secrets', 'Certs', 'SigningCredentials')
        enterpriseApps = @('Id', 'DisplayName', 'AppOwnerOrganizationId', 'HomeTenantApp', 'AppRoleAssignmentRequired', 'PreferredSingleSignOnMode', 'SamlCertExpiry', 'OwnerCount')
        openSso = @('Id', 'DisplayName')
        samlWithExpiry = @('Id', 'DisplayName', 'SamlCertExpiry')
        hrConnectors = @('Id')
    }
    $isDate = { param($Value) try { $null -ne (ConvertTo-PostureUtcDateTime $Value) } catch { $false } }
    $keep = {
        param([string] $List, $Row)
        $slim = @{}
        foreach ($name in $kept[$List]) {
            $at = Resolve-PostureValuePath -Object $Row -Path $name
            if (-not $at.found) { continue }
            # A date that is not one says no more than one that is not there.
            if ($name -eq 'SamlCertExpiry' -and $at.value -and -not (& $isDate $at.value)) { continue }
            $slim[$name] = $at.value
        }
        $s[$List].Add($slim)
    }
    $read = Read-PostureEvidenceJsonRow -Folder $Evidence -Name '10-service-principals' -OnRow {
        param($row)
        $s.count++
        if ($row -is [System.Collections.IDictionary] -and $row.Contains('Secrets')) { $s.credentialsCounted = $true }
        if (-not (Test-PostureRowValue @($row) 'Secrets', 'Certs')) { $s.credentialsKnown = $false }
        if (-not (Test-PostureValuePresent $row 'AppOwnerOrganizationId')) { $s.ownerKnown = $false }
        if (-not (Test-PostureValuePresent $row 'SigningCredentials')) { $s.signingCounted = $false }
        if (-not (Test-PostureRowValue @($row) 'IsEnterpriseAppListed', 'AccountEnabled')) { $s.listedKnown = $false }
        if (-not (Test-PostureRowValue @($row) 'AppId')) { $s.appIdKnown = $false }
        $appId = [string](Get-PostureValue $row 'AppId')
        if ($tools.Contains($appId)) { $s.toolsByAppId[$appId] = $row }
        # A count that is not a number says no more than one that is not there: the credentials are unknown, and
        # ID-045 and ID-046 have no answer, while the other readers carry on.
        $secrets = (Get-PostureValue $row 'Secrets') -as [int]; $certs = (Get-PostureValue $row 'Certs') -as [int]
        if ($null -eq $secrets -or $null -eq $certs) { $s.credentialsKnown = $false }
        elseif ($secrets + $certs -gt 0) { & $keep 'withCredentials' $row }
        if ((Get-PostureValue $row 'IsEnterpriseAppListed') -eq $true -and (Get-PostureValue $row 'AccountEnabled') -ne $false) { & $keep 'enterpriseApps' $row }
        $modeSaid = Test-PostureValuePresent $row 'PreferredSingleSignOnMode'
        if (-not $modeSaid -or [string](Get-PostureValue $row 'PreferredSingleSignOnMode') -in $script:PostureSsoModes) {
            $on = Get-PostureValue $row 'AccountEnabled'; $asks = Get-PostureValue $row 'AppRoleAssignmentRequired'
            # Off, or asking for an assignment, settles it whatever else the row leaves out.
            $settled = $on -eq $false -or $asks -eq $true
            if (-not $settled -and (-not $modeSaid -or $on -isnot [bool] -or $asks -isnot [bool])) { $s.openSsoUnknown++ }
            elseif (-not $settled) { & $keep 'openSso' $row }
        }
        $ownerIds = Get-PostureValue $row 'OwnerIds'; $allOwners = Get-PostureValue $row 'OwnerIdsComplete'
        if ($null -eq $ownerIds -or $allOwners -isnot [bool]) { $s.ownersKnown = $false }
        elseif ([string]$ownerIds -or -not $allOwners) { $s.owned.Add(@{ name = [string](Get-PostureValue $row 'DisplayName'); ids = @(([string]$ownerIds).Split(';') | Where-Object { $_ }); notAll = -not $allOwners }) }
        # There and null is an application with no signing certificate; not there is one whose keys Graph did not send,
        # and a value that is not a date is not known either.
        $ends = Get-PostureValue $row 'SamlCertExpiry'; $dated = $ends -and (& $isDate $ends)
        if ((-not (Test-PostureValuePresent $row 'SamlCertExpiry') -or ($ends -and -not $dated)) -and (-not $modeSaid -or [string](Get-PostureValue $row 'PreferredSingleSignOnMode') -eq 'saml')) { $s.samlExpiryUnknown++ }
        if ($dated -and [string](Get-PostureValue $row 'PreferredSingleSignOnMode') -eq 'saml') { & $keep 'samlWithExpiry' $row }
        if ([string](Get-PostureValue $row 'DisplayName') -match $hrName) { & $keep 'hrConnectors' $row }
    }
    $summary = $null
    if ($read) {
        foreach ($list in 'withCredentials', 'enterpriseApps', 'openSso', 'samlWithExpiry', 'hrConnectors', 'owned') { $s[$list] = $s[$list].ToArray() }
        $summary = $s
    }
    if ($share) { $script:PostureEvaluationShared[$key] = $summary }
    return $summary
}
