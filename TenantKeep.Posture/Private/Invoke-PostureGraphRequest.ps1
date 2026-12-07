# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
# How hard a Graph read keeps trying: retries per page for throttling and transient failures, the longest single
# wait, and how many times an expired access token is renewed from the sign-in before giving up. Tests set the
# waits to zero.
$script:PostureGraphRetry = @{ maxAttempts = 8; maxWaitSeconds = 300; baseSeconds = 2; maxTokenRenewals = 5 }

# The POSTs this module sends, by service. Each is a read that carries its question in the body: a Graph batch of
# GETs, an advanced hunting query, a lookup of directory objects by id, the Cost Management query, and the listing of
# the Power Platform tenant settings. The functions that send requests refuse any other POST before it goes
# (Assert-PostureGraphRead, Assert-PostureAzureRead, Invoke-PosturePowerRest), and the call ledger counts these and
# no other POST as reads (Get-PostureCallSummary), all from this one table. A pattern is matched against the address
# without its host, its leading slash and its query string (Test-PostureReadPost), so a whole address and the
# ledger's cleaned target are judged alike.
$script:PostureReadPost = @{
    graph         = '^(v1\.0|beta)/(\$batch|security/runHuntingQuery|directoryObjects/getByIds)$'
    azure         = '^subscriptions/[^/]+/providers/Microsoft\.CostManagement/query$'
    powerplatform = '^providers/Microsoft\.BusinessAppPlatform/listTenantSettings$'
}

function Test-PostureReadPost {
    <#
    .SYNOPSIS
        True when a POST to this address is one of the module's reads (PostureReadPost), for the service named. The
        address can be whole or the call ledger's cleaned target; its host and query string are not part of the match.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Service,
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Target
    )

    if (-not $script:PostureReadPost.ContainsKey($Service)) { return $false }
    $path = ($Target -replace '^https?://[^/]+', '' -replace '\?.*$', '').TrimStart('/')
    return [bool]($path -match $script:PostureReadPost[$Service])
}

function Test-PostureUrlHost {
    <#
    .SYNOPSIS
        True when a web address goes to this host, over https on the usual port. The host compared is the name .NET
        resolves (IdnHost), compared character by character: graph.microsoft.com.attacker.example,
        graph.microsoft.com@attacker.example, http://graph.microsoft.com and a name with a character inside it that a
        linguistic comparison ignores (graph.micro<U+0640>soft.com, which .NET resolves as graph.xn--microsoft-z9l.com)
        all answer false, and a link that writes the port out (https://management.azure.com:443/) answers true.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Url,
        [Parameter(Mandatory)] [string] $HostName
    )

    $parsed = $null
    if ($Url -notmatch '^https://' -or -not [uri]::TryCreate($Url, [System.UriKind]::Absolute, [ref]$parsed)) { return $false }
    # Not -eq: PowerShell compares text by culture, which gives some characters no weight at all.
    $resolved = $(try { [string]$parsed.IdnHost } catch { '' })
    return [bool]([string]::Equals($parsed.Scheme, 'https', [System.StringComparison]::Ordinal) -and
        [string]::Equals($resolved, $HostName, [System.StringComparison]::OrdinalIgnoreCase) -and $parsed.Port -eq 443 -and -not $parsed.UserInfo)
}

function Get-PostureUrlOrigin {
    <#
    .SYNOPSIS
        The scheme and host a web address would really go to ('https://attacker.example' for
        'https://graph.microsoft.com@attacker.example/v1.0/users'), for saying where a refused request was going
        without repeating its path. The host is written as .NET resolves it (IdnHost), so a name that only looks like
        Graph's reads as the name it is. An address that names no host is said to be one.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Url)

    $parsed = $null
    if ($Url -match '^[A-Za-z][A-Za-z0-9+.-]*://' -and [uri]::TryCreate($Url, [System.UriKind]::Absolute, [ref]$parsed)) {
        $resolved = $(try { [string]$parsed.IdnHost } catch { '' })
        if ($resolved) { return "$($parsed.Scheme)://$resolved$(if (-not $parsed.IsDefaultPort) { ":$($parsed.Port)" })" }
    }
    return 'an address that names no host'
}

function Assert-PostureGraphRead {
    <#
    .SYNOPSIS
        Throws unless a Graph request is one of the module's reads: a GET, or a POST in PostureReadPost, to
        https://graph.microsoft.com/. A $batch passes only when every request inside it is a GET to an address
        relative to the batch.
    .DESCRIPTION
        Invoke-PostureGraphPage calls it before each request it sends, the first page and every next link alike, so a
        mistake at a call site cannot write, and a next link, a -StartAt address or an absolute -Uri cannot carry the
        Graph token to another host. Nothing refused is sent or counted in the call ledger.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Url,
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Method,
        [hashtable] $Body
    )

    $ErrorActionPreference = 'Stop'
    if (-not (Test-PostureUrlHost -Url $Url -HostName 'graph.microsoft.com')) {
        throw "Refused: a Graph request goes only to https://graph.microsoft.com/, and this one goes to $(Get-PostureUrlOrigin -Url $Url)."
    }
    # Methods compared character by character too: "GE<U+200B>T" -eq 'GET' is true.
    $verb = $Method.ToUpperInvariant()
    if ([string]::Equals($verb, 'GET', [System.StringComparison]::Ordinal)) { return }
    $target = ConvertTo-PostureCallTarget -Target $Url
    if (-not [string]::Equals($verb, 'POST', [System.StringComparison]::Ordinal) -or -not (Test-PostureReadPost -Service graph -Target $Url)) { throw "Refused: $verb to $target is not one of the reads this module makes." }
    if ($target -notmatch '/\$batch$') { return }
    $inner = @(@(if ($Body -and $Body.ContainsKey('requests')) { $Body['requests'] }) | Where-Object { $null -ne $_ })
    if ($inner.Count -eq 0) { throw 'Refused: a Graph batch with no requests in it is not one this module sends.' }
    foreach ($request in $inner) {
        $innerVerb = $(if ($request -is [System.Collections.IDictionary]) { ([string]$request['method']).ToUpperInvariant() } else { '' })
        $innerUrl = $(if ($request -is [System.Collections.IDictionary]) { [string]$request['url'] } else { '' })
        # A scheme ("https:") or two slashes in front ("//host") make the address whole, not relative to the batch.
        if (-not $innerUrl -or $innerUrl -match '^\s*([A-Za-z][A-Za-z0-9+.-]*:|[\\/]{2})') { throw 'Refused: a request inside a Graph batch names a whole address, or none; this module batches only addresses relative to Graph, such as /users.' }
        if (-not [string]::Equals($innerVerb, 'GET', [System.StringComparison]::Ordinal)) { throw "Refused: $(if ($innerVerb) { $innerVerb } else { 'a request with no method' }) to $(ConvertTo-PostureCallTarget -Target $innerUrl) inside a Graph batch is not one of the reads this module makes; a batch holds GET requests only." }
    }
}

function Invoke-PostureGraphRequest {
    <#
    .SYNOPSIS
        The single Graph entry point for the module. Wraps Invoke-MgGraphRequest, follows @odata.nextLink, returns raw hashtables.
    .DESCRIPTION
        Every Graph call in the module goes through here so that tests can mock one function and so the read-only guard
        in the module tests has one place to look. Responses are returned as hashtables (wire JSON, untouched casing).
        Collection responses are flattened: all pages of 'value' are returned as one array, or, with -OnPage, handed to
        the caller one page at a time and never held together, which is how tenants with hundreds of thousands of
        objects and millions of sign-ins are read.

        Reads only, whatever the caller asks: every request sent, page links included, is first held to a GET or one
        of the POSTs in PostureReadPost, on https://graph.microsoft.com/ (Assert-PostureGraphRead). Anything else is
        refused before it is sent.

        Built to run for hours: a page that is throttled (429) or fails transiently (5xx, a timeout, a dropped
        connection) is requested again after the Retry-After Graph sends, or an exponential wait with jitter, up to
        PostureGraphRetry.maxAttempts times. An access token that expires part-way through is renewed from the
        sign-in's refresh token and the same page is requested again. Only a failure that persists past all of that
        is thrown, and it carries the nextLink it stopped at (-StartAt resumes there).
    .PARAMETER Uri
        Relative Graph URI, for example 'identity/conditionalAccess/policies'. An absolute URI is sent only when it is
        on https://graph.microsoft.com/.
    .PARAMETER Method
        GET by default. POST only to $batch (every request inside it a GET to a relative address),
        security/runHuntingQuery and directoryObjects/getByIds: the reads in PostureReadPost.
    .PARAMETER Body
        Request body for POST, as a hashtable.
    .PARAMETER ApiVersion
        v1.0 or beta. Mandatory: every call pins its version (docs/conventions.md) and the set used is recorded in metadata.json.
    .PARAMETER Single
        Return the single object as-is instead of unwrapping 'value'. Without it the answer must be a list: a page
        without 'value', or with a 'value' that is not a list, is thrown with the address (Get-PosturePageItem), and
        so is a next link already followed or a long run of empty pages (Assert-PosturePageGuard).
    .PARAMETER OnPage
        Called with each page's items and @{ number; count; nextLink } instead of collecting them; the function then
        returns the number of items read. A page is handed over only once it arrived whole.
    .PARAMETER StartAt
        A nextLink to continue from (a checkpoint), in place of Uri's first page. Only on https://graph.microsoft.com/.
    .PARAMETER Label
        What the progress line calls this read, for example 'Users'.
    #>
    [CmdletBinding()]
    [OutputType([hashtable], [object[]], [long])]
    param(
        [Parameter(Mandatory)] [string] $Uri,
        [ValidateSet('GET', 'POST')] [string] $Method = 'GET',
        [hashtable] $Body,
        [Parameter(Mandatory)] [ValidateSet('v1.0', 'beta')] [string] $ApiVersion,
        [switch] $Single,
        [scriptblock] $OnPage,
        [string] $StartAt,
        [string] $Label,
        # Request headers, for the few reads that need one (ConsistencyLevel: eventual on a count).
        [hashtable] $Headers
    )

    $ErrorActionPreference = 'Stop'

    # Every local here carries the graph prefix on purpose. An -OnPage block runs inside this function, so a name it
    # reads from its own caller ($total, $items, $page, $next) would find this function's variable of that name
    # first: a collector's counter called $total once came back as this function's row count.
    $graphUrl = if ($Uri -match '^https?://') { $Uri } else { "https://graph.microsoft.com/$ApiVersion/$($Uri.TrimStart('/'))" }
    $null = $script:GraphApiVersionsUsed.Add($ApiVersion)

    # Not $( ): a subexpression unrolls an empty list to nothing.
    $graphItems = $null
    if (-not $OnPage) { $graphItems = [System.Collections.Generic.List[object]]::new() }
    $graphNext = $(if ($StartAt) { $StartAt } else { $graphUrl })
    $graphPage = 0; [long]$graphTotal = 0
    # The links followed and the empty pages in a row, so that a list that would never end stops (Assert-PosturePageGuard).
    $graphGuard = Initialize-PosturePageGuard -First $graphNext
    while ($graphNext) {
        $graphResponse = Invoke-PostureGraphPage -Url $graphNext -Method $Method -Body $Body -Headers $Headers
        if ($Single) { return $graphResponse }
        # A list read takes a list: an answer without 'value', or with one that is not a list, is thrown here and
        # never handed on as no rows (Get-PosturePageItem). A read of one object says -Single.
        $graphValues = @(Get-PosturePageItem -Page $graphResponse -Service 'Microsoft Graph' -Address "$Method $graphNext")
        $graphPage++
        $graphTotal += $graphValues.Count
        $graphFollowing = if ($graphResponse.Contains('@odata.nextLink')) { [string]$graphResponse['@odata.nextLink'] } else { $null }
        Assert-PosturePageGuard -Guard $graphGuard -Next ([string]$graphFollowing) -Rows $graphValues.Count -Service 'Microsoft Graph' -Address "$Method $graphUrl"
        if ($OnPage) { & $OnPage $graphValues @{ number = $graphPage; count = $graphTotal; nextLink = $graphFollowing } }
        else { foreach ($graphValue in $graphValues) { $graphItems.Add($graphValue) } }
        if ($graphFollowing -and $graphPage -ge 2 -and $script:PostureProgress) {
            $script:PostureProgress.label = "$(if ($Label) { $Label } else { 'reading' }): page $graphPage, $('{0:N0}' -f $graphTotal) so far"
            Write-PostureProgress
        }
        $graphNext = $graphFollowing
    }
    if ($OnPage) { return $graphTotal }
    return $graphItems.ToArray()
}

function Invoke-PostureGraphStream {
    <#
    .SYNOPSIS
        One Graph GET whose answer is a file's bytes, not JSON (an image of the company branding). Returns the bytes,
        or $null when Graph has none (404, or an empty answer).
    .DESCRIPTION
        The version is pinned and recorded and the call is counted, like every other read. The answer is written to
        a temporary file and read back, never kept on disk, and refused above -MaxBytes: what comes back is the
        tenant's to choose.
    #>
    [CmdletBinding()]
    [OutputType([byte[]])]
    param(
        [Parameter(Mandatory)] [string] $Uri,
        [Parameter(Mandatory)] [ValidateSet('v1.0', 'beta')] [string] $ApiVersion,
        [ValidateRange(1, 5242880)] [int] $MaxBytes = 524288
    )

    $ErrorActionPreference = 'Stop'
    $url = "https://graph.microsoft.com/$ApiVersion/$($Uri.TrimStart('/'))"
    Assert-PostureGraphSessionPermission -Context $(try { Get-MgContext } catch { $null })
    $null = $script:GraphApiVersionsUsed.Add($ApiVersion)
    Add-PostureCallRecord -Service graph -Method GET -Target $url
    $temp = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-stream-$([guid]::NewGuid().ToString('n'))"
    # Written to a file, the Graph module draws a progress bar of its own ("WriteRequestProgressActivity") and leaves
    # it on the screen under the run's. Silenced for this call only.
    $ProgressPreference = 'SilentlyContinue'
    try {
        Write-Verbose "GET $url"
        try { $null = Invoke-MgGraphRequest -Method GET -Uri $url -OutputFilePath $temp -ErrorAction Stop }
        catch { if ((Get-PostureHttpStatus -ErrorRecord $_) -eq 404) { return $null }; throw }
        if (-not (Test-Path -LiteralPath $temp -PathType Leaf)) { return $null }
        $length = ([System.IO.FileInfo]$temp).Length
        if ($length -eq 0) { return $null }
        if ($length -gt $MaxBytes) { throw "$Uri answered $length bytes, more than the $MaxBytes this read keeps." }
        return , [System.IO.File]::ReadAllBytes($temp)
    }
    finally { if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue } }
}

function Invoke-PostureGraphPage {
    <#
    .SYNOPSIS
        One Graph request with the retry policy: throttling and transient failures waited out, an expired token
        renewed. Throws only what persists, with Graph's own message and the URL it stopped at. A request that is not
        one of the module's reads is refused before it is sent (Assert-PostureGraphRead), and so is any request on a
        Connect-MgGraph session that carries a permission that can write (Assert-PostureGraphSessionPermission).
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [string] $Url,
        [string] $Method = 'GET',
        [hashtable] $Body,
        [hashtable] $Headers
    )

    $ErrorActionPreference = 'Stop'
    # Here and not in the wrapper: this is the one place that calls Invoke-MgGraphRequest with JSON back, so every
    # page is held to it, the first and each next link, whoever calls.
    Assert-PostureGraphRead -Url $Url -Method $Method -Body $Body
    # And the session it goes out on: a Connect-MgGraph session that can write is refused here too, whoever calls.
    Assert-PostureGraphSessionPermission -Context $(try { Get-MgContext } catch { $null })
    $policy = $script:PostureGraphRetry
    $attempt = 0; $renewals = 0
    # The ledger counts the page once, however many retries it takes; a batch counts each request inside it too.
    Add-PostureCallRecord -Service graph -Method $Method -Target $Url
    if ($Body -and $Body.Contains('requests')) { foreach ($inner in @($Body['requests'])) { Add-PostureCallRecord -Service graph -Method ([string]$inner['method']) -Target "$(([uri]$Url).Segments[1])$(([string]$inner['url']).TrimStart('/'))" } }
    while ($true) {
        $attempt++
        $params = @{ Uri = $Url; Method = $Method; OutputType = 'HashTable'; ErrorAction = 'Stop' }
        if ($Body) { $params.Body = ($Body | ConvertTo-Json -Depth 20 -Compress); $params.ContentType = 'application/json' }
        if ($Headers -and $Headers.Count -gt 0) { $params.Headers = $Headers }
        Write-Verbose "$Method $Url"
        try { return (Invoke-MgGraphRequest @params) }
        catch {
            $err = $_
            $status = Get-PostureHttpStatus -ErrorRecord $err
            $detail = $(if ($err.ErrorDetails) { [string]$err.ErrorDetails.Message } else { '' })
            # An expired access token: renew it from the sign-in and ask again (hours-long reads outlive one token).
            if ($status -eq 401 -and $renewals -lt $policy.maxTokenRenewals -and $script:PostureSession -and ($script:PostureSession['refreshToken'] -or ($script:PostureSession.ContainsKey('tokenPipe') -and $script:PostureSession['tokenPipe']))) {
                $renewals++
                Write-Verbose "Graph token refused (401); renewing it ($renewals of $($policy.maxTokenRenewals))."
                $null = Get-PostureToken -Resource graph -Force
                Connect-PostureService -Name graph
                $attempt--
                continue
            }
            $transient = $status -in 429, 500, 502, 503, 504 -or ($status -eq 0 -and (Test-PostureTransientError -ErrorRecord $err))
            if ($transient -and $attempt -lt $policy.maxAttempts) {
                $wait = Get-PostureRetryDelay -ErrorRecord $err -Attempt $attempt
                Write-Verbose "Graph answered $(if ($status) { $status } else { 'no response' }) for $Url; waiting $([int]$wait) s (attempt $attempt of $($policy.maxAttempts))."
                if ($script:PostureProgress) { $script:PostureProgress.label = Get-PostureRetryLabel -ErrorRecord $err -Status $status -Seconds $wait; Write-PostureProgress -Force }
                if ($wait -gt 0) { Start-Sleep -Milliseconds ([int]($wait * 1000)) }
                continue
            }
            # The SDK's message is only the status; Graph's own error text is in the response body.
            $graphMessage = Get-PostureGraphErrorText -Detail $detail
            $what = "$Method $Url"
            $tries = $(if ($attempt -gt 1) { " after $attempt attempts" } else { '' })
            # A server error that outlasted every retry is said in words first: the service failed, and nothing in the
            # sign-in or the request is known to be wrong.
            $plain = $(if ($transient -and $status -ge 500 -and $status -ne 503) { "Microsoft's service failed ($status) on each of $attempt tries. " } else { '' })
            if ($graphMessage) { throw "$plain$($err.Exception.Message) [$what]$tries $graphMessage" }
            throw "$plain$($err.Exception.Message) [$what]$tries"
        }
    }
}

function Get-PostureGraphErrorText {
    <#
    .SYNOPSIS
        Microsoft's own words in the text of a failed Graph response, or an empty string when it has none.
    .DESCRIPTION
        The text can hold more than the body: the request, the status and the headers come before it, and one header
        Graph sends (x-ms-ags-diagnostic) is JSON of its own, so the first brace is not always the body's (verify where
        the SDK puts the headers on a live 400). Each JSON object in the text is tried in turn, and the first that is an
        error answer is read. Graph puts its words in error.message, as its page on error responses documents, and may
        add more in error.innerError (nested) and error.details; advanced hunting's reason for a refused query was
        not seen there on a live tenant (verify), so all three are read, each text once. The Intune service answers with
        a top-level Message, whose first part is the reason.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowEmptyString()] [AllowNull()] [string] $Detail)

    if (-not $Detail) { return '' }
    # The object that starts at a brace: to the brace that closes it, outside quoted text.
    $closing = {
        param([int] $Start)
        $depth = 0; $quoted = $false; $escaped = $false
        for ($k = $Start; $k -lt $Detail.Length; $k++) {
            $ch = $Detail[$k]
            if ($quoted) { if ($escaped) { $escaped = $false } elseif ($ch -eq '\') { $escaped = $true } elseif ($ch -eq '"') { $quoted = $false }; continue }
            if ($ch -eq '"') { $quoted = $true }
            elseif ($ch -eq '{') { $depth++ }
            elseif ($ch -eq '}') { $depth--; if ($depth -eq 0) { return $k } }
        }
        -1
    }
    $texts = [System.Collections.Generic.List[string]]::new()
    $add = { param($x) $t = ([string]$x).Trim(); if ($t -and -not $texts.Contains($t)) { $texts.Add($t) } }
    $member = { param($o, [string] $Name) if ($o -is [System.Management.Automation.PSCustomObject] -and $o.PSObject.Properties[$Name]) { $o.PSObject.Properties[$Name].Value } else { $null } }
    $start = $Detail.IndexOf('{')
    while ($start -ge 0) {
        $end = & $closing $start
        # A brace that never closes: no whole object starts here or after it.
        if ($end -lt 0) { return '' }
        $body = $null
        try { $body = ConvertFrom-Json -InputObject $Detail.Substring($start, $end - $start + 1) } catch { Write-Verbose "Not JSON at $start of the error text." }
        $err = & $member $body 'error'
        if ($err -is [System.Management.Automation.PSCustomObject]) {
            & $add (& $member $err 'message')
            $inner = & $member $err 'innerError'
            for ($depth = 0; $inner -is [System.Management.Automation.PSCustomObject] -and $depth -lt 5; $depth++) { & $add (& $member $inner 'message'); $inner = & $member $inner 'innerError' }
            foreach ($d in @(& $member $err 'details')) { & $add (& $member $d 'message') }
            return ($texts -join ' ')
        }
        $top = & $member $body 'Message'
        if ($top) { return (([string]$top -split ' - ')[0]).Trim() }
        $start = $Detail.IndexOf('{', $start + 1)
    }
    ''
}

function Get-PostureHttpStatus {
    <#
    .SYNOPSIS
        The HTTP status of a failed Graph request, from the response when the SDK kept it, else from the message
        text ("... does not indicate success: TooManyRequests (Too Many Requests)"). 0 when there was no response.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param([Parameter(Mandatory)] [System.Management.Automation.ErrorRecord] $ErrorRecord)

    $ex = $ErrorRecord.Exception
    foreach ($candidate in @($ex, $ex.InnerException)) {
        if ($candidate -and $candidate.PSObject.Properties['Response'] -and $candidate.Response -and $candidate.Response.PSObject.Properties['StatusCode']) {
            try { return [int]$candidate.Response.StatusCode } catch { Write-Verbose 'No status on the response.' }
        }
        if ($candidate -and $candidate.PSObject.Properties['StatusCode'] -and $candidate.StatusCode) { try { return [int]$candidate.StatusCode } catch { Write-Verbose 'No status code.' } }
    }
    $names = @{ TooManyRequests = 429; ServiceUnavailable = 503; GatewayTimeout = 504; BadGateway = 502; InternalServerError = 500; Unauthorized = 401; Forbidden = 403; NotFound = 404; BadRequest = 400 }
    $m = [regex]::Match([string]$ex.Message, 'does not indicate success: (\w+)')
    if ($m.Success -and $names.ContainsKey($m.Groups[1].Value)) { return $names[$m.Groups[1].Value] }
    $n = [regex]::Match([string]$ex.Message, '\b(4\d\d|5\d\d)\b')
    if ($n.Success) { return [int]$n.Groups[1].Value }
    return 0
}

function Test-PostureTransientError {
    <#
    .SYNOPSIS
        A failure with no HTTP answer that is worth trying again: a timeout, a dropped or refused connection, DNS.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)] [System.Management.Automation.ErrorRecord] $ErrorRecord)

    $ex = $ErrorRecord.Exception
    while ($ex) {
        if ($ex -is [System.Net.Http.HttpRequestException] -or $ex -is [System.IO.IOException] -or $ex -is [System.TimeoutException] -or $ex -is [System.Threading.Tasks.TaskCanceledException] -or $ex -is [System.Net.Sockets.SocketException]) { return $true }
        $ex = $ex.InnerException
    }
    return [bool]([string]$ErrorRecord.Exception.Message -match '(?i)(timed out|timeout|connection (was )?(reset|closed|refused)|No such host|temporarily unavailable)')
}

function Get-PostureRetryLabel {
    <#
    .SYNOPSIS
        What the progress line says while a request waits to be sent again. Only 429 and 503, or an answer with
        Retry-After, ask the caller to slow down; any other server error is the service failing, and no answer at all
        is said as that.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [System.Management.Automation.ErrorRecord] $ErrorRecord,
        [int] $Status,
        [double] $Seconds,
        # Who answered: Microsoft for Graph, Azure, Power BI or Power Platform.
        [string] $Service = 'Microsoft',
        # The answer carried Retry-After (the callers that read their own headers say so).
        [switch] $RetryAfter
    )

    $asked = [bool]$RetryAfter
    if (-not $asked -and $ErrorRecord) {
        foreach ($candidate in @($ErrorRecord.Exception, $ErrorRecord.Exception.InnerException)) {
            if (-not ($candidate -and $candidate.PSObject.Properties['Response'] -and $candidate.Response)) { continue }
            try { $ra = $candidate.Response.Headers.RetryAfter; if ($ra -and ($ra.Delta -or $ra.Date)) { $asked = $true } }
            catch { Write-Verbose 'No Retry-After header.' }
        }
    }
    $wait = "waiting $([int]$Seconds) s: "
    if ($Status -in 429, 503 -or ($asked -and $Status -gt 0)) { return "$wait$Service asked to slow down ($Status)" }
    if ($Status -gt 0) { return "$wait$(if ($Service -eq 'Microsoft') { "Microsoft's" } else { "$Service's" }) service failed ($Status), trying again" }
    return "${wait}no answer from $Service, trying again"
}

function Get-PostureRetryDelay {
    <#
    .SYNOPSIS
        Seconds to wait before the next attempt: Graph's Retry-After when it sent one, else 2^attempt times the base
        with jitter, never more than PostureGraphRetry.maxWaitSeconds.
    #>
    [CmdletBinding()]
    [OutputType([double])]
    param(
        [Parameter(Mandatory)] [System.Management.Automation.ErrorRecord] $ErrorRecord,
        [Parameter(Mandatory)] [int] $Attempt
    )

    $policy = $script:PostureGraphRetry
    $after = $null
    foreach ($candidate in @($ErrorRecord.Exception, $ErrorRecord.Exception.InnerException)) {
        if (-not ($candidate -and $candidate.PSObject.Properties['Response'] -and $candidate.Response)) { continue }
        try {
            $ra = $candidate.Response.Headers.RetryAfter
            if ($ra -and $ra.Delta) { $after = $ra.Delta.TotalSeconds } elseif ($ra -and $ra.Date) { $after = ($ra.Date.UtcDateTime - [datetime]::UtcNow).TotalSeconds }
        }
        catch { Write-Verbose 'No Retry-After header.' }
    }
    if ($null -eq $after) { $after = $policy.baseSeconds * [Math]::Pow(2, $Attempt - 1) * (0.75 + 0.5 * (Get-Random -Minimum 0.0 -Maximum 1.0)) }
    return [double][Math]::Min([Math]::Max(0, $after), $policy.maxWaitSeconds)
}
