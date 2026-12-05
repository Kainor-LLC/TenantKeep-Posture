# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Test-PostureAzureSession {
    <#
    .SYNOPSIS
        True when an Az.Accounts context is signed in (Connect-AzAccount). Never connects. With -TenantId, only when
        that context is in that tenant: Az saves its context between sessions, so the current one can belong to a
        tenant signed in to days ago.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([string] $TenantId)

    $ErrorActionPreference = 'Stop'
    if (-not (Get-Command -Name Get-AzContext -ErrorAction SilentlyContinue)) { return $false }
    $c = $null
    try { $c = Get-AzContext -ErrorAction Stop } catch { return $false }
    if (-not ($c -and $c.Account -and $c.Tenant)) { return $false }
    if ($TenantId -and [string]$c.Tenant.Id -ne $TenantId) { return $false }
    # A context can outlive its tokens (the cache dies, the session stays listed); prove it with one small read, which
    # works for every context type including one built from a supplied access token.
    Add-PostureCallRecord -Service azure -Method GET -Target '/subscriptions'
    Add-PostureAzureApiVersion -Target '/subscriptions?api-version=2022-12-01'
    try { $r = Invoke-AzRestMethod -Method GET -Path '/subscriptions?api-version=2022-12-01' -ErrorAction Stop; return ($r.StatusCode -lt 400) } catch { return $false }
}

function Add-PostureAzureApiVersion {
    <#
    .SYNOPSIS
        Records the provider namespace and api-version of a Resource Manager address the run sends, for collection.json.
    .DESCRIPTION
        The namespace is the last /providers/<namespace> of the address (a diagnostic setting on a workspace is sent
        to microsoft.insights, not to the workspace's provider), or Microsoft.Resources for an address with none, such
        as /subscriptions. An address that pins no api-version records nothing. The call ledger keeps the address
        without its query, so the version is taken here, before that.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Target)

    $ErrorActionPreference = 'Stop'
    $version = [regex]::Match($Target, '[?&]api-version=([^&#]+)')
    if (-not $version.Success) { return }
    $path = ($Target -split '\?', 2)[0]
    $providers = [regex]::Matches($path, '(?i)/providers/([^/?]+)')
    $namespace = $(if ($providers.Count) { $providers[$providers.Count - 1].Groups[1].Value } else { 'Microsoft.Resources' })
    $null = $script:AzureApiVersionsUsed.Add("$namespace $([uri]::UnescapeDataString($version.Groups[1].Value))")
}

function Assert-PostureAzureRead {
    <#
    .SYNOPSIS
        Throws unless a Resource Manager request is one of the module's reads: a GET, or a POST in PostureReadPost
        (the Cost Management query), addressed to Resource Manager.
    .DESCRIPTION
        Invoke-PostureAzureRest calls it before each request it sends, a first page and every next link alike, so a
        mistake at a call site cannot write and a next link cannot carry the Azure token to another host. The address
        is a Path, which Az joins to Resource Manager's own, or a Uri on https://management.azure.com/. A request that
        names neither, or both, is refused: there would be no address to check.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [hashtable] $Parameter)

    $ErrorActionPreference = 'Stop'
    $hasPath = $Parameter.ContainsKey('Path'); $hasUri = $Parameter.ContainsKey('Uri')
    if ($hasPath -eq $hasUri) { throw 'Refused: an Azure request names its address as a Path or a Uri, one of the two, so that it can be checked before it is sent.' }
    $target = [string]$(if ($hasPath) { $Parameter['Path'] } else { $Parameter['Uri'] })
    # .NET reads a backslash in an address as a slash and drops what follows a #, so the address sent is not the one
    # checked here: '/s\...\vm1\powerOff#/providers/Microsoft.CostManagement/query' reads as the Cost Management
    # query and is sent as a POST to the virtual machine, and '/\host/...' as '//host/...'. Resource Manager's
    # addresses hold neither character.
    if ($target.IndexOfAny([char[]]@('\', '#')) -ge 0) { throw 'Refused: an Azure address holds a backslash or a #, which would change where it is sent; the addresses this module reads hold neither.' }
    # A path that does not start with one slash could, joined to Resource Manager's address, name another host:
    # "//host/..." as a reference relative to the scheme, "@host/..." after the host as an account name. (verify) how
    # Az joins the two; the module's own paths all start with one slash, so neither form is ever needed.
    if ($hasPath -and $target -notmatch '^/(?!/)') { throw 'Refused: an Azure path must start with a single /, so that it can only be joined to Resource Manager''s address; this one does not.' }
    if ($hasUri -and -not (Test-PostureUrlHost -Url $target -HostName 'management.azure.com')) {
        throw "Refused: an Azure request goes only to https://management.azure.com/, and this one goes to $(Get-PostureUrlOrigin -Url $target)."
    }
    # Compared character by character: "GE<U+200B>T" -eq 'GET' is true.
    $verb = ([string]$Parameter['Method']).ToUpperInvariant()
    if ([string]::Equals($verb, 'GET', [System.StringComparison]::Ordinal) -or
        ([string]::Equals($verb, 'POST', [System.StringComparison]::Ordinal) -and (Test-PostureReadPost -Service azure -Target $target))) { return }
    throw "Refused: $(if ($verb) { $verb } else { 'a request with no method' }) to $(ConvertTo-PostureCallTarget -Target $target) is not one of the reads this module makes."
}

function Invoke-PostureAzureRest {
    <#
    .SYNOPSIS
        One Azure Resource Manager request with the retry policy: throttling (429) and a busy or failing service
        (500, 502, 503, 504) are waited out, after Retry-After when the answer carries one. Returns the response
        whatever its status once the attempts are used; the caller decides what a refusal means.
    .DESCRIPTION
        Resource Manager throttles per subscription and per tenant. A run over hundreds of subscriptions meets the
        limit sooner or later, and without this one 429 failed a whole step.

        Reads only, whatever the parameters ask: a GET, or the Cost Management query, the one POST that is a read,
        to Resource Manager and nowhere else (Assert-PostureAzureRead). Anything else is refused before it is sent.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [hashtable] $Parameter)

    Assert-PostureAzureRead -Parameter $Parameter
    # Counted here, once however many attempts it takes, and only after the check: as Graph's pages are, so the
    # ledger holds what was sent and nothing that was refused.
    Add-PostureCallRecord -Service azure -Method ([string]$Parameter['Method']) -Target ([string]$(if ($Parameter.ContainsKey('Path')) { $Parameter['Path'] } else { $Parameter['Uri'] }))
    Add-PostureAzureApiVersion -Target ([string]$(if ($Parameter.ContainsKey('Path')) { $Parameter['Path'] } else { $Parameter['Uri'] }))
    $policy = $script:PostureGraphRetry
    for ($attempt = 1; ; $attempt++) {
        $response = Invoke-AzRestMethod @Parameter -ErrorAction Stop
        if ([int]$response.StatusCode -notin 429, 500, 502, 503, 504 -or $attempt -ge $policy.maxAttempts) { return $response }
        $asked = 0
        try {
            $headers = $(if ($response.PSObject.Properties['Headers']) { $response.Headers })
            if ($headers -and $headers.PSObject.Properties['RetryAfter'] -and $headers.RetryAfter -and $headers.RetryAfter.Delta) { $asked = [int]$headers.RetryAfter.Delta.TotalSeconds }
        }
        catch { $asked = 0 }
        $delay = [Math]::Min($policy.maxWaitSeconds, [Math]::Max($asked, $policy.baseSeconds * [Math]::Pow(2, $attempt - 1)))
        Write-Verbose "Azure answered $([int]$response.StatusCode); waiting $([int]$delay) s (attempt $attempt of $($policy.maxAttempts))."
        if ($script:PostureProgress) { $script:PostureProgress.label = Get-PostureRetryLabel -Status ([int]$response.StatusCode) -Seconds $delay -Service 'Azure' -RetryAfter:($asked -gt 0); Write-PostureProgress -Force }
        if ($delay -gt 0) { Start-Sleep -Seconds $delay }
    }
}

function Get-PostureAzureResourceToken {
    <#
    .SYNOPSIS
        An access token for another Microsoft API from the Azure session that is open: for a scheduled run, whose only
        sign-in is the managed identity's. Az is asked for it and nothing is stored.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [ValidatePattern('^https://[a-z0-9.-]+(/[a-z0-9./-]*)?$')] [string] $ResourceUrl)

    $ErrorActionPreference = 'Stop'
    if (-not (Get-Command -Name Get-AzAccessToken -ErrorAction SilentlyContinue)) { throw 'There is no sign-in to read this with. Start-PostureRun signs in; a scheduled run needs Az.Accounts and the session of its managed identity.' }
    $answer = Get-AzAccessToken -ResourceUrl $ResourceUrl -ErrorAction Stop
    $value = $answer.Token
    # Az.Accounts hands the token back as a secure string from version 5; older ones as text.
    if ($value -is [securestring]) { return [System.Net.NetworkCredential]::new('', $value).Password }
    return [string]$value
}

function Invoke-PostureAzureQuery {
    <#
    .SYNOPSIS
        The single entry point for Azure Resource Graph: one KQL query at tenant scope, paged through the skip token.
        Reads only; Resource Graph has no write surface.
    .DESCRIPTION
        A full page that comes with no skip token is followed by asking for the rows after it by position (-Skip),
        until a page comes back short. When Resource Graph leaves the token out is not something Microsoft's page
        states plainly (verify); the fallback does not depend on why. Paging by position is only as good as the
        order of the rows: Resource Graph does not promise the same order to two requests for a query without an
        order by (verify), and pages could then repeat or miss rows. So every query the Azure collector sends
        that can run past one page ends in an order by on a key that tells its rows apart (tests/AzureRequests).
        An answer
        Resource Graph itself marks as truncated, with no way to page it, is an error: a short list must not be
        read as the whole one. (verify) live: -Skip paging and the truncation flag, plan check 6.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)] [string] $Query,
        [ValidateRange(1, 1000)] [int] $PageSize = 1000
    )

    $ErrorActionPreference = 'Stop'
    Update-PostureServiceSession -Name azure
    if (-not (Get-Command -Name Search-AzGraph -ErrorAction SilentlyContinue)) { throw 'Search-AzGraph is not available; install Az.ResourceGraph and connect first.' }
    $items = [System.Collections.Generic.List[object]]::new()
    $token = $null; $skip = 0
    $what = "Resource Graph query $((($Query -split '\|')[0]).Trim())"
    $guard = Initialize-PosturePageGuard -First ''
    do {
        $params = @{ Query = $Query; First = $PageSize; UseTenantScope = $true; ErrorAction = 'Stop' }
        if ($token) { $params.SkipToken = $token } elseif ($skip -gt 0) { $params.Skip = $skip }
        Add-PostureCallRecord -Service azure -Method query -Target "Resource Graph: $((($Query -split '\|')[0]).Trim())"
        $page = Search-AzGraph @params
        $got = 0
        foreach ($row in @($page)) { if ($null -ne $row) { $items.Add($row); $got++ } }
        $token = $(if ($page -and $page.PSObject.Properties['SkipToken']) { $page.SkipToken } else { $null })
        $skip = $(if (-not $token -and $got -ge $PageSize) { $items.Count } else { 0 })
        if (-not $token -and $skip -eq 0 -and $page -and $page.PSObject.Properties['ResultTruncated'] -and [string]$page.ResultTruncated -eq 'true') {
            throw "Resource Graph cut the answer short after $($items.Count) rows and gave no way to page it: $((($Query -split '\|')[0]).Trim())"
        }
        if ($items.Count -gt 5000000) { throw 'Resource Graph returned more than five million rows for one query; stopping.' }
        # A skip token already followed, or page upon empty page each with a token, would never end. Paging by position
        # needs no guard: a short page ends it.
        Assert-PosturePageGuard -Guard $guard -Next ([string]$token) -Rows $got -Service 'Azure Resource Graph' -Address $what
    } while ($token -or $skip -gt 0)
    return $items.ToArray()
}

function ConvertTo-PostureAzureRequestError {
    <#
    .SYNOPSIS
        The error a Resource Manager answer of 400 or more becomes. The message names the request, its status and the
        start of Azure's answer, for errors.txt; the exception carries the status (Data.StatusCode) and the code from
        Azure's error body (Data.ErrorCode, null when the body is not that shape). A caller that treats one answer as
        expected tests those two, never the message, which holds the path and ids that can contain any digits.
    #>
    [CmdletBinding()]
    [OutputType([System.Exception])]
    param(
        [Parameter(Mandatory)] [string] $Path,
        [Parameter(Mandatory)] [int] $StatusCode,
        [AllowEmptyString()] [string] $Content = ''
    )

    $ErrorActionPreference = 'Stop'
    $exception = [System.Exception]::new("GET $Path returned $($StatusCode): $($Content.Substring(0, [Math]::Min(300, $Content.Length)))")
    $code = $null
    try {
        $body = ConvertFrom-Json -InputObject $Content -AsHashtable -Depth 10
        if ($body -is [System.Collections.IDictionary] -and $body.ContainsKey('error') -and $body['error'] -is [System.Collections.IDictionary] -and $body['error'].ContainsKey('code')) { $code = [string]$body['error']['code'] }
    }
    catch { $code = $null }
    $exception.Data['StatusCode'] = $StatusCode
    $exception.Data['ErrorCode'] = $code
    return $exception
}

function Invoke-PostureAzureRequest {
    <#
    .SYNOPSIS
        The single entry point for Azure Resource Manager REST reads: GET only, the JSON body parsed, nextLink followed
        on https://management.azure.com/ only (Invoke-PostureAzureRest refuses any other host).
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)] [string] $Path,
        [switch] $Single
    )

    $ErrorActionPreference = 'Stop'
    Update-PostureServiceSession -Name azure
    if (-not (Get-Command -Name Invoke-AzRestMethod -ErrorAction SilentlyContinue)) { throw 'Invoke-AzRestMethod is not available; install Az.Accounts and connect first.' }
    $items = [System.Collections.Generic.List[object]]::new()
    $next = $Path
    $guard = Initialize-PosturePageGuard -First $Path
    while ($next) {
        $params = $(if ($next -match '^https?://') { @{ Uri = $next } } else { @{ Path = $next } })
        $params.Method = 'GET'
        $response = Invoke-PostureAzureRest -Parameter $params
        if ($response.StatusCode -ge 400) { throw (ConvertTo-PostureAzureRequestError -Path $next -StatusCode ([int]$response.StatusCode) -Content ([string]$response.Content)) }
        $body = $(if ($response.Content) { ConvertFrom-Json -InputObject $response.Content -AsHashtable -Depth 30 } else { @{} })
        if ($Single) { return $body }
        # A list read takes a list: an answer without 'value' (an empty body included), or with one that is not a
        # list, is thrown with the path, never read as no rows (Get-PosturePageItem). A read of one object says -Single.
        $rows = @(Get-PosturePageItem -Page $body -Service 'Azure Resource Manager' -Address "GET $next")
        foreach ($v in $rows) { $items.Add($v) }
        $next = $(if ($body.Contains('nextLink')) { [string]$body['nextLink'] } else { $null })
        Assert-PosturePageGuard -Guard $guard -Next ([string]$next) -Rows $rows.Count -Service 'Azure Resource Manager' -Address "GET $Path"
    }
    return $items.ToArray()
}

function Invoke-PostureCostQuery {
    <#
    .SYNOPSIS
        A Cost Management query, the one Azure read that is a POST: Microsoft.CostManagement/query takes the question
        in the body and changes nothing. Any other path is refused, so this cannot become a way to write.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)] [ValidatePattern('^/subscriptions/[^/?]+/providers/Microsoft\.CostManagement/query\?api-version=[0-9-]+(-preview)?$')] [string] $Path,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Query
    )

    $ErrorActionPreference = 'Stop'
    Update-PostureServiceSession -Name azure
    if (-not (Get-Command -Name Invoke-AzRestMethod -ErrorAction SilentlyContinue)) { throw 'Invoke-AzRestMethod is not available; install Az.Accounts and connect first.' }
    $payload = ConvertTo-Json -InputObject $Query -Depth 10 -Compress
    $response = Invoke-PostureAzureRest -Parameter @{ Method = 'POST'; Path = $Path; Payload = $payload }   # posture:read-only-post (Cost Management query; Invoke-PostureAzureRest counts it in the ledger)
    if ($response.StatusCode -ge 400) { throw "Cost query on $Path returned $($response.StatusCode): $(([string]$response.Content).Substring(0, [Math]::Min(300, ([string]$response.Content).Length)))" }
    $body = ConvertFrom-Json -InputObject $response.Content -AsHashtable -Depth 30
    $cols = @($body.properties.columns | ForEach-Object { [string]$_.name })
    return @(@($body.properties.rows) | ForEach-Object { $row = $_; $o = [ordered]@{}; for ($i = 0; $i -lt $cols.Count; $i++) { $o[$cols[$i]] = $row[$i] }; $o })
}
