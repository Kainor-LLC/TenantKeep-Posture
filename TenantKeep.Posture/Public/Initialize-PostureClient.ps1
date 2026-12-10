# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Initialize-PostureClient {
    <#
    .SYNOPSIS
        Sets up a client folder where you want it, with the licence in place, so Start-PostureRun has everything on the first run.
    .DESCRIPTION
        One-time, local, and the only thing it touches is the folder it creates: profile.json seeded with the tenant and
        client name, imports/ and hybrid/ for the files you provide, and tenantkeep.lic copied in when you pass
        -LicensePath. The licence is verified before anything is written: an ECDSA signature against the public keys
        built into the module, the tenant it names, its expiry. Nothing is sent anywhere and nothing in the tenant
        is read or changed. Without a licence the folder still works and the Conditional Access domain runs without one.
    .PARAMETER Path
        The client folder. Default: ~/tenantkeep/clients/<client name, lower case, spaces to dashes>, so either -Path
        or a client name (-ClientName, or the customer named in the licence) is needed.
    .PARAMETER LicensePath
        The licence file to verify and copy into the folder as tenantkeep.lic.
    .PARAMETER TenantId
        The tenant this folder is for, by its id or a domain. The licence must name it; Start-PostureRun -Client refuses
        a sign-in to any other. Default: the tenant the licence names. A licence and the profile hold the tenant's id,
        so a domain is matched to an id from the sign-in this session already holds (Connect-PostureSession), by the
        tenant's initial domain (<name>.onmicrosoft.com). Nothing is asked of Microsoft. A licence beside a domain that
        cannot be matched that way is refused, since they may be two tenants; without a licence the profile then records
        no tenant, and the first Start-PostureRun records the id it signs in to.
    .PARAMETER ClientName
        How the report names the customer. Default: the customer named in the licence.
    .PARAMETER PassThru
        Return the folder, licence status and tenant as an object instead of printing them.
    .EXAMPLE
        Initialize-PostureClient -LicensePath ~/Downloads/tenantkeep.lic
    .EXAMPLE
        Initialize-PostureClient -Path /Volumes/Clients/Contoso/posture -LicensePath ./tenantkeep.lic -TenantId 00000000-0000-0000-0000-000000000000
    .EXAMPLE
        Initialize-PostureClient -Path ~/tenantkeep/clients/contoso -ClientName 'Contoso Ltd'   # no licence yet: Conditional Access only
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([string], [pscustomobject])]
    [System.Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Setup summary for the admin at the console.')]
    param(
        [string] $Path,
        [string] $LicensePath,
        [ValidatePattern('^([0-9a-fA-F-]{36}|[A-Za-z0-9.-]+\.[A-Za-z]{2,})$')] [string] $TenantId,
        [string] $ClientName,
        [switch] $PassThru
    )

    $ErrorActionPreference = 'Stop'
    Set-StrictMode -Version Latest

    # A tenant id as it is, a domain as the id of the tenant it belongs to, or nothing when that is not known here.
    # Only from what the module already holds: the signed-in session's tenant id and its initial domain.
    $isId = { param([string] $Id) $Id -match '^[0-9a-fA-F-]{36}$' }
    $toId = {
        param([string] $Id)
        if (-not $Id -or (& $isId $Id)) { return $Id }
        $s = $script:PostureSession
        if ($s -is [System.Collections.IDictionary] -and $s['tenantId'] -and $s['tenantName'] -and $Id -ieq "$($s['tenantName']).onmicrosoft.com") { return [string]$s['tenantId'] }
        return $null
    }
    $domain = $(if ($TenantId -and -not (& $isId $TenantId)) { $TenantId })
    if ($domain) { $known = & $toId $domain; if ($known) { $TenantId = $known } }

    # 1. The licence, verified before anything is written.
    $licence = $null
    if ($LicensePath) {
        $LicensePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($LicensePath)
        if (-not (Test-Path -LiteralPath $LicensePath -PathType Leaf)) { throw "No licence file at $LicensePath." }
        # Without -TenantId the folder is for the tenant the licence names. A domain no sign-in has matched to a tenant
        # id is refused below: the licence's tenant may be another one. The tier is granted later, against the tenant in
        # each run's evidence (Get-PostureEntitlement), and Start-PostureRun -Client refuses a sign-in to a tenant other
        # than the one the profile records.
        $r = $(if (& $isId $TenantId) { Test-PostureLicense -Path $LicensePath -TenantId $TenantId } else { Test-PostureLicense -Path $LicensePath -AnyTenant })
        if (-not $r.valid) { throw "The licence at $LicensePath is not usable: $($r.reason)" }
        $licence = $r.licence
        if ($TenantId -and -not (& $isId $TenantId)) {
            throw "The licence at $LicensePath is for tenant $($licence.tenantId), and no sign-in in this session says that $TenantId is that tenant, so the folder was not made. If they are the same tenant, sign in first (Connect-PostureSession -TenantId $TenantId; the tenant's initial <name>.onmicrosoft.com domain is the one that is matched), or run this again with -TenantId $($licence.tenantId), or leave -TenantId out. If they are not, use the licence for $TenantId."
        }
        if (-not (& $isId $TenantId)) { $TenantId = [string]$licence.tenantId }
        if (-not $ClientName) { $ClientName = [string]$licence.customer }
    }

    # 2. The folder.
    if (-not $Path) {
        if (-not $ClientName) { throw 'Pass -Path, or -ClientName, or a licence that names the customer, so the folder has a name.' }
        $slug = ($ClientName.ToLowerInvariant() -replace '[^a-z0-9]+', '-').Trim('-')
        if (-not $slug) { throw "'$ClientName' leaves nothing usable for a folder name; pass -Path." }
        $Path = Join-Path (Get-PostureHomeRoot) 'tenantkeep' 'clients' $slug
    }
    $Path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    if (-not $PSCmdlet.ShouldProcess($Path, 'Create the client folder')) { return }
    # The client folder holds the profile, the licence and what the admin files there: the owner's alone when the
    # module makes it, with ~/tenantkeep and clients/ above it when it makes those too. One already there is left as it is.
    $null = New-PosturePrivateFolder -Path $Path, (Join-Path $Path 'imports'), (Join-Path $Path 'hybrid') -Confirm:$false

    # 3. The licence copy, the profile seed. Existing files are left alone.
    $licenceTarget = Join-Path $Path 'tenantkeep.lic'
    if ($licence) {
        if ((Resolve-Path -LiteralPath $LicensePath).Path -ne $licenceTarget) { Copy-Item -LiteralPath $LicensePath -Destination $licenceTarget -Force }
    }
    $profilePath = Join-Path $Path 'profile.json'
    if (-not (Test-Path -LiteralPath $profilePath)) {
        # The profile records a tenant id only: Start-PostureRun compares it with the id it signs in to.
        $seed = [ordered]@{}
        if (& $isId $TenantId) { $seed['tenantId'] = $TenantId }
        if ($ClientName) { $seed['clientName'] = $ClientName }
        if ($seed.Count -gt 0) { Save-PostureJsonFile -Path $profilePath -InputObject $seed -Confirm:$false }
    }
    elseif ($TenantId) {
        $existing = Get-Content -Raw -LiteralPath $profilePath | ConvertFrom-Json -AsHashtable -Depth 10
        $recorded = [string]$(if ($existing.Contains('tenantId')) { $existing['tenantId'] })
        # Both sides as ids where that is known, a domain against a domain otherwise. An id against a domain no
        # sign-in matches cannot be compared: the profile is left as it is, and the first run's sign-in decides.
        $recordedId = & $toId $recorded
        if ($recordedId -and (& $isId $TenantId)) { $same = $recordedId -eq $TenantId }
        elseif ($recorded -and -not (& $isId $recorded) -and -not (& $isId $TenantId)) { $same = $recorded -eq $TenantId }
        else { $same = $null }
        if ($recorded -and $same -eq $false) { throw "$profilePath already belongs to tenant $recorded, not $TenantId. Use another folder." }
        if ($recorded -and $null -eq $same) { Write-Warning "$profilePath belongs to tenant $recorded, and no sign-in in this session says whether $TenantId is that tenant. The profile is left as it is; Start-PostureRun refuses a sign-in to any other tenant." }
    }

    # 4. What the admin has now. The licence is shown against a tenant id, never a domain, which it would take for
    # another tenant: the id given or matched, else the one the profile records, else none, and then it is shown for
    # the tenant it names. Showing it grants nothing.
    $shownFor = $(if (& $isId $TenantId) { $TenantId } elseif (Test-Path -LiteralPath $profilePath) {
            $p = Get-Content -Raw -LiteralPath $profilePath | ConvertFrom-Json -AsHashtable -Depth 10
            $id = [string]$(if ($p -is [System.Collections.IDictionary] -and $p.Contains('tenantId')) { $p['tenantId'] })
            if (& $isId $id) { $id }
        })
    $statusArgs = @{ Path = $(if (Test-Path -LiteralPath $licenceTarget) { $licenceTarget } else { [System.IO.Path]::Combine($Path, 'no-licence') }) }
    if ($shownFor) { $statusArgs.TenantId = $shownFor }
    $status = Get-PostureLicense @statusArgs
    $tierLine = $(if ($status.Valid) { "$($status.Tier) tier for $($status.Customer), expires $(([datetime]$status.ExpiresUtc).ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture))" } else { 'no licence: the Conditional Access domain runs without one, everything else needs the Full tier (https://tenantkeep.app/licensing/)' })
    $next = "Start-PostureRun -Client '$Path'$(if ($TenantId) { " -TenantId $TenantId" })"
    if ($PassThru) {
        return [pscustomobject]@{ Path = $Path; TenantId = $TenantId; ClientName = $ClientName; Licence = $status; Next = $next }
    }
    Write-Host "Client folder: $Path"
    Write-Host "Licence:       $tierLine"
    if ($TenantId) { Write-Host "Tenant:        $TenantId" }
    Write-Host "Next:          $next"
    return $Path
}
