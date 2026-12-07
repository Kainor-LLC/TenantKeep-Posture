# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
# Why a collection step failed, in words an admin can act on: the cause read from the error text, and from
# requirements.json the role, scopes and licence the step needs.

$script:PostureRequirements = $null
$script:PostureCurrentCollector = $null

function Get-PostureRequirementMap {
    <#
    .SYNOPSIS
        requirements.json, loaded once.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()
    if (-not $script:PostureRequirements) { $script:PostureRequirements = Get-Content -Raw -LiteralPath (Join-Path $script:ModuleRoot 'requirements.json') | ConvertFrom-Json -AsHashtable -Depth 10 }
    return $script:PostureRequirements
}

function Resolve-PostureStepRequirement {
    <#
    .SYNOPSIS
        What a step needs: the step's own entry when one matches its label, else its collector's.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [string] $Collector,
        [Parameter(Mandatory)] [string] $Label
    )
    $map = Get-PostureRequirementMap
    $base = $(if ($Collector -and $map['collectors'].Contains($Collector)) { $map['collectors'][$Collector] } else { @{} })
    $step = @($map['steps'] | Where-Object { (-not $Collector -or $_['collector'] -eq $Collector) -and $Label -match $_['match'] } | Select-Object -First 1)
    $pick = { param([string] $k) if ($step.Count -gt 0 -and $step[0].Contains($k)) { $step[0][$k] } elseif ($base.Contains($k)) { $base[$k] } else { $null } }
    # Three keys belong to the step alone, never to its collector: the permissions an application reads it with when
    # they differ from a person's (applicationScopes), why no broader permission makes the read
    # (noBroaderPermission, the short list Get-PostureFailureAdvice is certain on), and why an application cannot make
    # it whatever it is granted (personOnly).
    $own = { param([string] $k) if ($step.Count -gt 0 -and $step[0].Contains($k)) { $step[0][$k] } else { $null } }
    return @{
        collector           = $Collector
        service             = $(if ($base.Contains('service')) { [string]$base['service'] } else { $null })
        roles               = @(& $pick 'roles')
        scopes              = @(& $pick 'scopes')
        applicationScopes   = @(& $own 'applicationScopes' | Where-Object { $_ })
        noBroaderPermission = [string](& $own 'noBroaderPermission')
        personOnly          = [string](& $own 'personOnly')
        licence             = [string](& $pick 'licence')
        note                = [string](& $pick 'note')
    }
}

function Get-PostureScopeConsumer {
    <#
    .SYNOPSIS
        What reads with a permission, in words, from requirements.json: the steps that name it, by collector
        ("Entra: Risky users, Risk detections"), then any collector that names it for all its steps. For an API whose
        permission no step names (Power BI, Azure, Teams, Power Platform), the collector that reads that API. Empty
        when nothing names it.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [string] $Scope,
        [string] $Resource
    )

    $map = Get-PostureRequirementMap
    $byCollector = [ordered]@{}
    foreach ($step in @($map['steps'])) {
        if (-not ($step.Contains('scopes') -and @($step['scopes']) -contains $Scope)) { continue }
        # The step's label pattern as words: ^(Risky users|Risk detections)$ reads "Risky users, Risk detections".
        $label = ([string]$step['match']) -replace '^\^', '' -replace '\$$', '' -replace '\([^()|]*\)\?', '' -replace '^\((.*)\)$', '$1' -replace '\|', ', ' -replace '\\(.)', '$1'
        $label = $label.Trim()
        $collector = [string]$step['collector']
        if (-not $byCollector.Contains($collector)) { $byCollector[$collector] = [System.Collections.Generic.List[string]]::new() }
        if (-not $byCollector[$collector].Contains($label)) { $byCollector[$collector].Add($label) }
    }
    $parts = @(foreach ($c in @($byCollector.Keys)) { "${c}: $($byCollector[$c] -join ', ')" })
    $whole = @(foreach ($c in @($map['collectors'].Keys)) { $entry = $map['collectors'][$c]; if ($entry.Contains('scopes') -and @($entry['scopes']) -contains $Scope) { "the $c collector" } })
    $all = @($parts) + @($whole)
    if ($all.Count -eq 0 -and $Resource) {
        $collector = @{ powerbi = 'PowerBI'; azure = 'Azure'; teams = 'Teams'; powerplatform = 'PowerPlatform' }[$Resource]
        if ($collector) { $all = @("the $collector collector") }
    }
    return ($all -join '; ')
}

function Get-PostureFailureCause {
    <#
    .SYNOPSIS
        Classifies an error message: notReadable, licence, token, module, unavailable, permission, throttled, notProvisioned, network or unknown.
    .DESCRIPTION
        Licence comes before permission because Graph answers a missing licence with 403 too. The patterns are the
        error texts Graph, Exchange Online, Security & Compliance, PnP and Azure return (the ones seen on live runs
        are in the tests); an unknown text stays unknown rather than guessed. Security & Compliance hides a cmdlet
        from an account without the role or a tenant without the licence, which the collectors report as "<cmdlet> is not
        in this session": unavailable, since the text cannot tell which.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowEmptyString()] [string] $Message)

    $m = [string]$Message
    # What the module itself says when a read cannot be made with the sign-in it has. First, because the sentence
    # names a token and would otherwise read as a sign-in that ran out.
    if ($m -match '(?i)^Not readable with this sign-in') { return 'notReadable' }
    # Power BI refusing an account that holds no Power BI or Fabric licence. The account is what to fix (Microsoft
    # Fabric (Free) does it), not the tenant, so this is not the "tenant is not licensed" cause the next line gives.
    if ($m -match 'UserNotLicensed') { return 'permission' }
    if ($m -match '(?i)(not licensed|licen[cs]e (is )?required|required licen[cs]e|requires? (a |an )?(premium|P1|P2|E5)|AadPremiumLicenseRequired|tenant does not have a (valid )?licen[cs]e|LicenseRequired|SubscriptionNotFound|InvalidLicense|feature is not (enabled|available)|not enabled for (this|the) tenant|Tenant is not onboarded|RequestFromNonPremiumTenantOrB2CTenant|premium licen[cs]e)') { return 'licence' }
    # A consent that is missing comes back as invalid_grant, like an ended sign-in, and is a grant to make.
    if ($m -match '(?i)(AADSTS65001|consent_required|AADSTS650\d\d)') { return 'permission' }
    # A sign-in that has ended: the token, or the sign-in behind it, is no longer accepted. A sign-in frequency that
    # has passed is AADSTS70043 or 70044; the run's own words for it are "The sign-in ended".
    if ($m -match '(?i)(token.*(expired|lifetime)|InvalidAuthenticationToken|AADSTS700082|AADSTS50173|AADSTS70043|AADSTS70044|refresh token.*(expired|revoked)|CompactToken|\binvalid_grant\b|\binteraction_required\b|The sign-in ended)') { return 'token' }
    # A bare 401 is the service not accepting the token, which is nearly always a sign-in that ran out. The answer
    # that means a role is missing is 403, and a message that carries both stays a permission.
    if ($m -match '(?i)(\b401\b|does not indicate success: Unauthorized|\(Unauthorized\))' -and $m -notmatch '(?i)(\b403\b|Forbidden|Authorization_RequestDenied|Insufficient privileges|AccessDenied|Access (is )?denied)') { return 'token' }
    if ($m -match '(?i)(module (is )?not (available|installed)|Install-Module |Add-WindowsCapability)') { return 'module' }
    if ($m -match '(?i)-[A-Za-z]+ is not in this session') { return 'unavailable' }
    if ($m -match '(?i)(\b403\b|Forbidden|Authorization_RequestDenied|Insufficient privileges|AccessDenied|Access (is )?denied|does not have (the )?(required )?permission|is not authorized|isn''t authorized|not within your (current )?(write |management )?scope|UnauthorizedAccess|\b401\b|Unauthorized|missing scope|RoleNotAssigned|-[A-Za-z]+ is not available; import|The term ''[A-Za-z]+-[A-Za-z]+'' is not recognized)') { return 'permission' }
    if ($m -match '(?i)(\b429\b|TooManyRequests|throttl|rate limit)') { return 'throttled' }
    if ($m -match '(?i)(\b404\b|ResourceNotFound|Request_ResourceNotFound|not (yet )?provisioned|NotFound\b|could not be found|couldn''t be found|does not exist)') { return 'notProvisioned' }
    if ($m -match '(?i)(timed out|timeout|No such host|Name or service not known|nodename nor servname|connection (was )?(refused|reset|closed)|SSL|network is unreachable|\b50[234]\b|InternalServerError|ServiceUnavailable|Bad Gateway|service failed)') { return 'network' }
    return 'unknown'
}

function Get-PostureSignInScope {
    <#
    .SYNOPSIS
        The Graph permissions the current sign-in carries and what kind of sign-in it is, or nothing when that is
        not known.
    .DESCRIPTION
        Microsoft answers a read with 403 both when the sign-in lacks a permission and when the account lacks a
        role, and its message does not say which. The sign-in does: its permissions are listed in the token. Kind
        is app (a person signed in through the TenantKeep app), graph (a person who ran Connect-MgGraph) or
        application (a managed identity or an app's own sign-in, which lists its application permissions under the
        same names). Returns nothing without a Graph session. When the session lists no permission at all, the
        kind is still returned, with scopes $null, so that "not known" is never read as "not granted": a caller
        compares permissions only when scopes is not $null. For a sign-in through Connect-PostureSession, clientId
        is the registration it went through (the shipped app's or the organisation's own), so that the advice
        names the app the run really used.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()

    $context = $(try { Get-MgContext } catch { $null })
    if (-not $context) { return $null }
    $read = { param([string] $Name) if ($context -is [System.Collections.IDictionary]) { $context[$Name] } elseif ($context.PSObject.Properties[$Name]) { $context.$Name } }
    $granted = @(& $read 'Scopes' | Where-Object { $_ } | ForEach-Object { [string]$_ })
    $throughApp = [bool]($script:PostureSession -and $script:PostureSession['tokens'] -and $script:PostureSession['tokens'].ContainsKey('graph'))
    # After Connect-MgGraph -AccessToken the context may list nothing (see Assert-PostureGraphScope); the token does.
    if ($granted.Count -eq 0 -and $throughApp) {
        $claims = $(try { ConvertFrom-PostureJwt -Token ([string]$script:PostureSession['tokens']['graph']['accessToken']) } catch { @{} })
        if ($claims -and $claims.ContainsKey('scp')) { $granted = @(([string]$claims['scp']) -split ' ' | Where-Object { $_ }) }
    }
    $kind = $(if (Test-PostureAppOnlySignIn -AuthType ([string](& $read 'AuthType'))) { 'application' } elseif ($script:PostureSession) { 'app' } else { 'graph' })
    # A managed identity with no Graph role yet, or a session whose context lists nothing, is still known by kind.
    $clientId = $(if ($kind -eq 'app') { Get-PostureSessionClientId -App main } else { '' })
    if ($granted.Count -eq 0) { return @{ kind = $kind; scopes = $null; clientId = $clientId } }
    return @{ kind = $kind; scopes = $granted; clientId = $clientId }
}

function Write-PostureStepFailure {
    <#
    .SYNOPSIS
        Appends one failure to errors.jsonl in the run folder: step, collector, cause, what it needs, the message.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)] [string] $Folder,
        [Parameter(Mandatory)] [string] $Label,
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Message,
        [string] $Collector = $script:PostureCurrentCollector,
        # Where in the module it stopped and the request it was making, for support.
        [string[]] $Where = @(),
        [string] $Request = ''
    )

    $ErrorActionPreference = 'Stop'
    # A command in the message says {run}, not the folder the run has now (Invoke-PostureStep says why).
    $Message = ConvertTo-PostureUnresolvedCommand -Text $Message -Folder $Folder
    $need = $(try { Resolve-PostureStepRequirement -Collector $Collector -Label $Label } catch { @{ roles = @(); scopes = @(); licence = ''; note = ''; service = $null } })
    $entry = [ordered]@{
        timeUtc = [datetime]::UtcNow.ToString('o'); collector = $Collector; step = $Label; cause = (Get-PostureFailureCause -Message $Message)
        roles = @($need.roles); scopes = @($need.scopes); licence = $need.licence; note = $need.note; message = $Message
        request = $Request; where = @($Where); moduleVersion = [string]$script:ModuleVersion; powershell = [string]$PSVersionTable.PSVersion
        os = [System.Runtime.InteropServices.RuntimeInformation]::OSDescription
    }
    # A refusal does not say what was missing, the permission or the role. The sign-in does, so which of the step's
    # permissions it did not carry is recorded beside the message, and the advice is written from that. Left out
    # when the sign-in's own list is not known, which must not read as "nothing was missing"; the kind of sign-in is
    # recorded all the same, so that the advice names the sign-in the run used.
    # An application reads some steps with a permission of its own (company branding: OrganizationalBranding.Read.All
    # where a person needs User.Read), so for an app-only sign-in those are the permissions recorded and compared.
    $needed = @($need.scopes | Where-Object { $_ })
    $forApps = @($need.applicationScopes | Where-Object { $_ })
    if ($entry.cause -eq 'permission' -and ($needed.Count -gt 0 -or $forApps.Count -gt 0)) {
        $signIn = $(try { Get-PostureSignInScope } catch { $null })
        if ($signIn) {
            if ([string]$signIn.kind -eq 'application' -and $forApps.Count -gt 0) { $needed = $forApps; $entry['scopes'] = @($forApps) }
            $entry['signIn'] = [string]$signIn.kind
            if ($signIn['clientId']) { $entry['signInClientId'] = [string]$signIn['clientId'] }
            if ($needed.Count -gt 0 -and $null -ne $signIn.scopes) {
                $entry['scopesMissing'] = @($needed | Where-Object { $_ -notin $signIn.scopes })
                # The ReadWrite form of a missing permission, when the sign-in carries it: an application's own
                # sign-in (a customer's app, or their own Graph session) can hold AttackSimulation.ReadWrite.All,
                # which makes the read AttackSimulation.Read.All makes. Recorded even when empty, so that "none"
                # and "not recorded" stay apart.
                $entry['scopesReadWrite'] = @($entry['scopesMissing'] | ForEach-Object { [string]$_ -replace '\.Read(?=\.|$)', '.ReadWrite' } | Where-Object { $_ -notin $entry['scopesMissing'] -and $_ -in $signIn.scopes })
            }
        }
    }
    if (-not $PSCmdlet.ShouldProcess((Join-Path (Get-PostureRunLayout -Folder $Folder).errors 'errors.jsonl'), "Record the $Label failure")) { return }
    $line = $entry | ConvertTo-Json -Compress -Depth 5
    Invoke-PostureFolderLock -Folder $Folder -Script { Add-Content -Path (Join-Path (Get-PostureRunLayout -Folder $Folder).errors 'errors.jsonl') -Value $line }
}

function Read-PostureRunFailure {
    <#
    .SYNOPSIS
        The failures recorded in a run folder: errors.jsonl, plus any errors.txt line it does not cover (runs made
        before errors.jsonl existed), classified the same way.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.IDictionary[]])]
    param([Parameter(Mandatory)] [string] $Folder)

    $ErrorActionPreference = 'Stop'
    $out = [System.Collections.Generic.List[System.Collections.IDictionary]]::new()
    $jsonl = Join-Path (Get-PostureRunLayout -Folder $Folder).errors 'errors.jsonl'
    $covered = [System.Collections.Generic.HashSet[string]]::new()
    if (Test-Path -LiteralPath $jsonl) {
        foreach ($line in Get-Content -LiteralPath $jsonl) {
            if (-not $line.Trim()) { continue }
            try { $e = $line | ConvertFrom-Json -AsHashtable } catch { continue }
            # The reason is worked out again, so a run recorded by an older version reads with today's wording.
            $e['cause'] = Get-PostureFailureCause -Message ([string]$e['message'])
            $out.Add($e); $null = $covered.Add((ConvertTo-PostureUnresolvedCommand -Text "$($e['step']) :: $($e['message'])"))
        }
    }
    $txt = Join-Path (Get-PostureRunLayout -Folder $Folder).errors 'errors.txt'
    if (Test-Path -LiteralPath $txt) {
        foreach ($line in Get-Content -LiteralPath $txt) {
            if (-not $line.Trim() -or $covered.Contains((ConvertTo-PostureUnresolvedCommand -Text $line.Trim()))) { continue }
            $label, $message = $line -split ' :: ', 2
            $collector = $(if ($label -match '^(\w+) collector$') { $Matches[1] } else { $null })
            $need = Resolve-PostureStepRequirement -Collector $collector -Label $label
            $out.Add([ordered]@{ collector = $collector; step = $label; cause = (Get-PostureFailureCause -Message $message); roles = @($need.roles); scopes = @($need.scopes); licence = $need.licence; note = $need.note; message = [string]$message })
        }
    }
    return $out.ToArray()
}

function Test-PostureTeamsSignInOffer {
    <#
    .SYNOPSIS
        Whether a failure is one of the two Teams app reads in a run that was not asked to make them: the one
        "not readable with this sign-in" that another way of collecting does read.
    .DESCRIPTION
        The Teams module makes those two reads only with its own sign-in, which a run makes under -TeamsAppSignIn
        and never otherwise. The collector's message names the switch; a run that tried the sign-in and was
        refused by Conditional Access says something else, and is not this.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)] [AllowNull()] [System.Collections.IDictionary] $Failure)

    if (-not $Failure) { return $false }
    return ([string]$Failure['message'] -match '(?i)^Not readable with this sign-in' -and [string]$Failure['message'] -match '-TeamsAppSignIn reads it')
}

function Get-PostureFailureOtherApp {
    <#
    .SYNOPSIS
        The registration a failure's sign-in went through, when the run recorded it and it is not the shipped
        TenantKeep app; empty otherwise.
    .DESCRIPTION
        A person can sign in through Connect-PostureSession -ClientId with a registration of the organisation's own
        and collect without Start-PostureRun, which is what records the registration for the report. The failure
        records the client id itself (signInClientId), so its advice never tells that run to approve the TenantKeep
        app. A failure recorded before signInClientId was, or with no client id, is read as the shipped app's, as
        before.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Failure)

    if ([string]$Failure['signIn'] -ne 'app' -or -not $Failure.Contains('signInClientId')) { return '' }
    $id = [string]$Failure['signInClientId']
    return $(if ($id -and (Test-PostureOwnRegistration -App main -ClientId $id)) { $id } else { '' })
}

function Get-PostureFailureAdvice {
    <#
    .SYNOPSIS
        One plain sentence on what to do about a failure, the same in the report and at the console.
    .DESCRIPTION
        Where it says to collect again, the command names the run: -Folder is the run's folder, or its evidence
        folder. Without it the command says {run}, for Resolve-PostureResumeCommand to fill in.
    .PARAMETER OwnClientId
        The organisation's own registration the run's main sign-in went through, when it did: the advice for a
        permission the sign-in lacks then names that registration and says how to add the permission to it and
        grant consent in the organisation's own Entra admin center (Get-PostureOwnConsentStep), in place of
        approving the TenantKeep app again. No TenantKeep website is named.
    .PARAMETER TenantId
        The run's tenant, for the command in that advice.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Failure,
        [AllowEmptyString()] [AllowNull()] [string] $Folder,
        [AllowEmptyString()] [string] $OwnClientId,
        [AllowEmptyString()] [string] $TenantId
    )

    $roles = @($Failure['roles'] | Where-Object { $_ })
    $scopes = @($Failure['scopes'] | Where-Object { $_ })
    $licence = [string]$Failure['licence']
    # The command that collects this step's domain again, in this run (Get-PostureResumeCommand).
    $again = Get-PostureResumeCommand -Collector @([string]$Failure['collector'] | Where-Object { $_ }) -Folder $Folder
    # For a failure any second attempt can fix, no collector: one command collects all that is not whole, where one
    # named per row would take a command, and after a sign-in that ended a sign-in, for each.
    $againAll = Get-PostureResumeCommand -Folder $Folder
    # A sign-in through a registration that is not the shipped app, which the run did not record as the
    # organisation's own (-OwnClientId): never told to approve the TenantKeep app.
    $otherApp = $(if ($OwnClientId) { '' } else { Get-PostureFailureOtherApp -Failure $Failure })
    switch ([string]$Failure['cause']) {
        'permission' {
            # Power BI answers no account without a licence, whatever its role. Say only that: on a live run
            # (2026-11-23) a Global Administrator was told to get the Fabric Administrator role it did not need.
            # The collector has already said which case it is from the account's licences in Entra (no licence, one
            # that is switched off or not ready, or one Power BI has not taken up); its words are the advice, and
            # what Power BI answered, which follows them in the message, is left off.
            if ([string]$Failure['message'] -match 'UserNotLicensed') {
                $own = ([string]$Failure['message'] -replace '\s*Power BI answered \d{3} to .*$', '').Trim()
                # Its command says {run} (Get-PosturePowerBILicenceAdvice), filled in here when the run is known.
                if ($own -match '^Power BI refused') { return $(if ($Folder) { Resolve-PostureResumeCommand -Text $own -Folder $Folder -Stored } else { $own }) }
                return 'The account that signed in has no Power BI or Fabric licence, and Power BI answers no account without one, whatever its role. Give it a Microsoft Fabric (Free) licence and open app.powerbi.com with it once.'
            }
            # A read Microsoft gives to a person only: no role or permission helps an application's own sign-in.
            if ([string]$Failure['signIn'] -eq 'application' -and $Failure['step']) {
                $personOnly = $(try { (Resolve-PostureStepRequirement -Collector ([string]$Failure['collector']) -Label ([string]$Failure['step'])).personOnly } catch { '' })
                if ($personOnly) { return "$personOnly Nothing to grant. $again collects it when a person signs in for it." }
            }
            # For an application's own sign-in "the account" is the identity, and so it is called, here and below.
            $who = $(if ([string]$Failure['signIn'] -eq 'application') { 'identity the run signs in as' } else { 'account that runs the assessment' })
            $role = $(if ($roles.Count) { "Give the $who one of: $($roles -join ', ')." } elseif ([string]$Failure['signIn'] -eq 'application') { 'The identity was refused; the message says by what.' } else { 'The account was refused; the message says by what.' })
            # Microsoft says "forbidden" for a missing permission and for a missing role alike. When the run
            # recorded which of the step's permissions the sign-in did not carry, the advice says which it is. On
            # a live run (2026-11-23) a Global Administrator was told to get a reader role, in a tenant that had
            # approved the app before the step's permission was added to it.
            if ($Failure.Contains('scopesMissing') -and $null -ne $Failure['scopesMissing']) {
                $lacking = @($Failure['scopesMissing'] | Where-Object { $_ })
                if ($lacking.Count -eq 0) {
                    # What the list names is all the run knows. The read may need a permission the list does not
                    # name, so this does not say a permission is not what is missing.
                    $t = "The sign-in carries what this step's list names ($($scopes -join ', ')). $role"
                    if ($licence) { $t += " It also needs $licence." }
                    return $t
                }
                $what = "the $(if ($lacking.Count -eq 1) { 'permission' } else { 'permissions' }) $($lacking -join ', ')"
                $it = $(if ($lacking.Count -eq 1) { 'it' } else { 'them' })
                # Certain only when every permission the step names is missing, the step is on the short list of
                # reads no broader permission makes (noBroaderPermission in requirements.json, with the reason), and
                # the sign-in is the TenantKeep app or an application's own sign-in, and carries no ReadWrite form of
                # what it lacks (scopesReadWrite). Otherwise a broader permission the sign-in does carry
                # (Directory.Read.All for User.Read.All, AttackSimulation.ReadWrite.All for AttackSimulation.Read.All)
                # may make the read, and the refusal came from a role or a licence: the role is said, second. The
                # TenantKeep app asks for read permissions only; an application's own sign-in may be the customer's
                # app, so a failure recorded before scopesReadWrite was is not certain for it. A failure that names no
                # step is not on the list. An old run's failure is read against today's list, like its cause.
                $listed = $(if ($Failure['step']) { try { [bool](Resolve-PostureStepRequirement -Collector ([string]$Failure['collector']) -Label ([string]$Failure['step'])).noBroaderPermission } catch { $false } } else { $false })
                $kind = [string]$Failure['signIn']
                $rwRecorded = $Failure.Contains('scopesReadWrite') -and $null -ne $Failure['scopesReadWrite']
                $rwCarried = $rwRecorded -and @($Failure['scopesReadWrite'] | Where-Object { $_ }).Count -gt 0
                $certain = ($lacking.Count -ge $scopes.Count) -and $listed -and -not $rwCarried -and ($kind -eq 'app' -or ($kind -eq 'application' -and $rwRecorded))
                # For an application's own sign-in "the account" is the identity, and so it is called.
                $holder = $(if ($kind -eq 'application') { 'identity' } else { 'account' })
                $refused = $(if ($certain) { "and Microsoft refuses this read without $it, whatever role the $holder holds." } else { 'which this read can need.' })
                $after = $(if (-not $certain -and $roles.Count) { " If the step is refused again after that, give the $holder one of: $($roles -join ', ')." } else { '' })
                $next = $(if ($certain) { 'the next run reads this step' } else { 'the next run tries this step again' })
                # An application's own sign-in is the scheduled run's managed identity or an app registration of the
                # organisation's own (an app with a certificate, the GitHub Action sample's). The grant script is for
                # the first; the second is given the permission on its registration, with admin consent.
                switch ($kind) {
                    'application' { return "The identity the run signs in as has not been granted $what, $refused Grant $it (a managed identity: deploy/automation/Grant-ManagedIdentityGraphRole.ps1 -IncludePosture; an app registration of your own: add $it to the registration with admin consent), and $next.$after" }
                    'graph' { return "The Graph session does not carry $what, $refused Connect again with $it in -Scopes, then collect this step again.$after" }
                    default {
                        if ($OwnClientId) { return "Your own registration $OwnClientId does not include $what, $refused Add $it to the registration with admin consent, then $again collects this step. $((Get-PostureOwnConsentStep -App main -ClientId $OwnClientId -TenantId $TenantId).text) The script adds the permission too.$after" }
                        if ($otherApp) { return "The app this run signed in with ($otherApp) does not include $what, $refused Add $it to that app with admin consent in the Microsoft Entra admin center, then $again collects this step.$after" }
                        return "The tenant's approval of the TenantKeep app does not include $what, $refused A Global Administrator approves the app again, from the link the run prints when collecting starts, then $again collects this step.$after"
                    }
                }
            }
            $t = $role
            if ($scopes.Count) {
                # Said for the sign-in the run used, as above: the TenantKeep app only for a run recorded as signed in
                # through it, the organisation's own registration for a run that used one. A run whose sign-in was
                # not recorded (no Graph session when it failed, or a run made before signIn was) is told what the
                # sign-in needs without naming an app it may not have used.
                $list = $scopes -join ', '
                $noun = $(if ($scopes.Count -eq 1) { 'permission' } else { 'permissions' })
                $them = $(if ($scopes.Count -eq 1) { 'it' } else { 'them' })
                $t += switch ([string]$Failure['signIn']) {
                    'application' { " The identity the run signs in as needs the application $noun $list too: grant $them (a managed identity: deploy/automation/Grant-ManagedIdentityGraphRole.ps1 -IncludePosture; an app registration of your own: add $them to the registration with admin consent), and the next run tries this step again." }
                    'graph' { " The Graph session needs the delegated $noun $list too: connect again with $them in -Scopes, then collect this step again." }
                    default {
                        if ($OwnClientId) { " Your own registration $OwnClientId needs the delegated $noun $list too, with admin consent: run deploy/setup/New-PostureOwnApp.ps1 again, or grant $them in the Microsoft Entra admin center." }
                        elseif ($otherApp) { " The app this run signed in with ($otherApp) needs the delegated $noun $list too, with admin consent: grant $them in the Microsoft Entra admin center." }
                        elseif ([string]$Failure['signIn'] -eq 'app') { " The TenantKeep app needs the delegated $noun $list too, which the tenant's consent grants." }
                        else { " The sign-in needs the delegated $noun $list too." }
                    }
                }
            }
            if ($licence) { $t += " It also needs $licence." }
            return $t
        }
        'unavailable' {
            $t = 'Not available to this account or this tenant: '
            $t += $(if ($licence) { "it needs $licence" } else { 'the tenant may not be licensed for it' })
            $t += $(if ($roles.Count) { ", and one of these roles: $($roles -join ', ')." } else { '.' })
            return "$t After granting either, $again collects it again."
        }
        'licence' { return $(if ($licence) { "Needs $licence. Without it the checks that read this stay not applicable; nothing to grant." } else { 'The tenant is not licensed for this; nothing to grant.' }) }
        'notProvisioned' { return 'Not set up in this tenant, so there was nothing to read. Nothing to grant.' }
        'notReadable' {
            # The two Teams app reads have a way in, and this is where "what to do" is read. On a live run
            # (2026-11-23) the row said there was nothing to do, with the switch named only in the folded message.
            if (Test-PostureTeamsSignInOffer -Failure $Failure) {
                return "Read only through the Teams module's own sign-in, which this run was not asked to make. To read it, collect Teams again with: $(Get-PostureResumeCommand -Collector Teams -Switch TeamsAppSignIn -Folder $Folder). Teams then asks for a sign-in of its own: a browser window on Windows, a code to enter elsewhere, which a tenant that blocks device code sign-in refuses. Until then the check that needs it has no answer."
            }
            return 'Microsoft does not give this read to the sign-in the run uses; the message says why. Nothing to grant, and collecting again says the same. The check that needs it has no answer from this run.'
        }
        'throttled' { return "Microsoft asked the run to slow down. $againAll tries again." }
        'network' { return "A network or service error. $againAll tries again." }
        'token' { return "The sign-in ran out before this step. $againAll signs in again and collects it." }
        'module' { return 'A PowerShell module is missing; the message says which and how to install it.' }
        default { return "Not a failure the module recognises; Microsoft's message is below.$(if ($roles.Count) { " The step normally needs: $($roles -join ', ')." })" }
    }
}
