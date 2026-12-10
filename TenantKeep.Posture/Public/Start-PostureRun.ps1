# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Start-PostureRun {
    <#
    .SYNOPSIS
        One command: signs in, collects every domain, builds the profile, writes the report and opens it.
    .DESCRIPTION
        Signs the admin in once (Connect-PostureSession), then runs the whole posture cycle from that sign-in.
        Azure, Teams and Power Platform are read through a second app, TenantKeep Posture for Azure, Teams and
        Power Platform: those APIs offer no read-only permission, so they are kept off the TenantKeep app, which
        holds read-only permissions only. When the run reads one of them and the organisation has approved that
        app, its sign-in follows the first, as the same account; the browser usually passes it without asking. An
        organisation that has not approved it gets those three skipped, with the link, and no second window.

          1. Exchange and Purview start first, in a second process, tokens handed over standard input (the Exchange
             and PnP modules do not share a process well on macOS). Purview is the one service with a sign-in of its
             own: Security & Compliance PowerShell issues no delegated token to a third-party app, so a second window
             may open for the same admin (a device code with -DeviceCode or -NoBrowser). Starting it first puts that
             prompt in the first minute; after it the run needs nothing from anyone.
          2. At the same time, in this process: the Graph-based collectors (Entra, Intune, Defender when the token
             carries ThreatHunting.Read.All), Power BI and Power Platform where the organisation approved them, and
             Azure when the profile does not say azure: none and the Az modules are installed, then SharePoint and
             Teams with tokens from the broker.
          3. Hybrid: the client folder's hybrid/ad-* files, from the Windows collector, are brought into the run
             through Import-PostureEvidence's checks.
          4. The profile: created from the evidence on the first run, discovered keys refreshed on later runs, every
             other answer kept as New-PostureProfile last wrote it.
          5. The report, with the trend against the newest earlier run, and findings.csv in the run folder.
          6. The report opens in the browser. Without a Full licence for the tenant, the closing lines give the trial link
             with the tenant id filled in; the module sends nothing anywhere, the admin opens it or not.

        A progress bar shows the domain and step under way, the time so far and an estimate of the time left (from
        this tenant's previous run, or rough figures on the first). The machine is kept from idle sleep until the
        run ends, unless -AllowSleep; a closed laptop lid still sleeps.

        A collector whose module is not installed, or whose session fails, is skipped with a note and the report
        says what was not collected. A module older than the version the collectors were tested with gets a warning
        (Get-PostureRequirement lists them); the versions used are recorded in collection.json. The run folder keeps
        everything that was collected.

        Read-only throughout. Nothing the run reads leaves the machine: evidence under -OutRoot, client files under
        -Client. The mail checks look up the custom domains' public DNS records through the machine's own resolver.
    .PARAMETER TenantId
        Pin the run to one tenant, by id or by a verified domain such as contoso.onmicrosoft.com: a sign-in to any
        other is refused before anything is read. Optional: without it you pick the account in the browser and the
        tenant comes from that sign-in.
    .PARAMETER Name
        What to call this run's folder, for example "Contoso Q4 2026". Default: the date and time (2026-11-20-0957).
        Inside it, report.html, report.md, ai-brief.md, findings.csv and findings.json sit at the top and evidence/, affected/,
        errors/ and logs/ hold the rest.
    .PARAMETER Client
        The client folder (profile.json, exceptions.json, tenantkeep.lic, imports/, hybrid/), or the name of one
        under ~/tenantkeep/clients. A bare name that is not a folder where you are is taken as that name. Default:
        ~/tenantkeep/clients/<tenant display name, lower case, spaces to dashes>/, created on first run.
    .PARAMETER OutRoot
        Where run folders go, for this run. Default: outputRoot in the client's profile.json (New-PostureProfile
        asks for it), else ~/tenantkeep/evidence. Each run is a dated folder inside it, with report.html.
    .PARAMETER Collector
        Which collectors to run. Default: all of them.
    .PARAMETER Folder
        Collect into this existing run folder instead of a new one, keeping what is already there. Resume-PostureRun
        uses it to collect only what failed. The Conditional Access snapshot is not taken again when the folder has a
        whole one; it is taken again when it has a file missing, was read in part, or did not finish, even when no
        collector is named (-Collector @()).
    .PARAMETER DeviceCode
        Sign in with a device code instead of a browser window.
    .PARAMETER NoBrowser
        Print the sign-in address instead of opening the browser, and do not open the report.
    .PARAMETER SignInDays
        Days of Entra sign-in log to read, 1 to 30. Default 7. On a large tenant this is the longest part of a run;
        it streams, saves a checkpoint, carries on by itself after a failure and resumes with Resume-PostureRun.
    .PARAMETER FullPerUserMfa
        Read every member's per-user MFA state. Default: all of them up to 5,000 members; above that a sample, every
        admin and 1,000 at random, and the check says it judged a sample.
    .PARAMETER TeamsAppSignIn
        Let the Teams module sign in by itself to read the two app settings the one sign-in cannot (the org-wide
        app settings and each app's availability, which the Teams apps check goes by). The Teams module reads them
        with a token no permission of the TenantKeep app provides. It asks when the run reaches Teams, near
        its end, and the sign-in must be the account the run signed in as: a browser window on Windows, a code to
        enter elsewhere (the Teams module has no browser sign-in outside Windows). A tenant whose Conditional
        Access blocks device code sign-in refuses the code, and the run says so once. Without the switch those two
        steps say "Not readable with this sign-in" and that check has no answer.
    .PARAMETER Redact
        Also write share/ with the report, report.md, ai-brief.md and findings.json with the tenant's people and places replaced
        by placeholders, for a report that goes to an AI service or a third party (New-PostureReport -Redact).
    .PARAMETER AllowSleep
        Let the machine sleep during the run. Default: it is kept awake until the run ends.
    .PARAMETER SkipReport
        Collect only.
    .PARAMETER Force
        With -Folder: collect into the run even when another process holds its run lock and looks alive. Without it
        the run refuses before it writes anything while another collection is writing into the folder, naming the
        process, its machine and when it started. A lock whose process has ended is taken over with a warning.
    .PARAMETER ClientId
        The organisation's own app registration for the main sign-in, in place of the shipped TenantKeep app. It
        needs the delegated permissions app.json lists and nothing that can write. Default: clientId in the client
        folder's profile.json, else the shipped app. The profile is read before the sign-in when -Client or
        -TenantId names the folder; a folder found only from the sign-in that names another registration is refused
        before anything is collected.
    .PARAMETER ServicesClientId
        The organisation's own app registration for the Azure, Teams and Power Platform sign-in, with the
        permissions app-services.json lists. Default: servicesClientId in profile.json, else the shipped app.
    .PARAMETER AllowPermission
        Permissions to accept on the sign-ins' tokens although they can write, each named exactly
        (Connect-PostureSession -AllowPermission). Every sign-in refuses one otherwise. The run records the names
        given, and the report shows them as named, whether or not a token carried them.
    .PARAMETER PassThru
        Return a summary object: Folder, Client, Report, Skipped, Errors, Duration.
    .EXAMPLE
        Start-PostureRun
    .EXAMPLE
        Start-PostureRun -TenantId contoso.onmicrosoft.com -Collector Entra, Intune, Exchange
    .EXAMPLE
        Start-PostureRun -OutRoot ~/Clients/Contoso/Assessments
    .EXAMPLE
        Start-PostureRun -Name "Contoso Q4 2026"
    .EXAMPLE
        Start-PostureRun -Client contoso -ClientId 11111111-2222-3333-4444-555555555555

        Signs in through the organisation's own registration. New-PostureProfile -ClientId records it in the profile,
        so later runs need no parameter.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([string], [pscustomobject])]
    [System.Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Progress lines for the admin at the console.')]
    param(
        [ValidatePattern('^([0-9a-fA-F-]{36}|[A-Za-z0-9.-]+\.[A-Za-z]{2,})$')] [string] $TenantId,
        [string] $Name,
        [string] $Client,
        [string] $OutRoot,
        [ValidateSet('Entra', 'SignIns', 'Intune', 'Exchange', 'SharePoint', 'Teams', 'Defender', 'Purview', 'Azure', 'PowerBI', 'PowerPlatform')] [string[]] $Collector = @('Entra', 'SignIns', 'Intune', 'Exchange', 'SharePoint', 'Teams', 'Defender', 'Purview', 'Azure', 'PowerBI', 'PowerPlatform'),
        [string] $Folder,
        [switch] $DeviceCode,
        [switch] $NoBrowser,
        [switch] $AllowSleep,
        [ValidateRange(1, 30)] [int] $SignInDays = 7,
        [switch] $FullPerUserMfa,
        [switch] $TeamsAppSignIn,
        [switch] $Redact,
        [switch] $SkipReport,
        [switch] $Force,
        [ValidatePattern('^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')] [string] $ClientId,
        [ValidatePattern('^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')] [string] $ServicesClientId,
        [ValidatePattern('^[A-Za-z0-9._-]+$')] [string[]] $AllowPermission = @(),
        [switch] $PassThru
    )

    $ErrorActionPreference = 'Stop'
    Set-StrictMode -Version Latest
    # PowerShell names are case-insensitive: -Folder and the run's $folder below would be one variable.
    $into = $Folder

    if (-not $PSCmdlet.ShouldProcess($(if ($TenantId) { $TenantId } else { 'the tenant you sign in to' }), 'Sign in, collect read-only evidence, write the report')) { return }
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    # Folders this run makes that cannot be made the owner's alone are listed in its run.json; none from before it.
    $script:PostureFolderProtectionFailures.Clear()
    $skipped = [ordered]@{}
    # Module versions against the tested ones (Get-PostureRequirement): missing skips the collector, older warns once.
    $warned = [System.Collections.Generic.HashSet[string]]::new()
    $usable = {
        param([string] $Module)
        $check = Test-PostureModuleRequirement -Name $Module
        if ($check.status -eq 'older' -and $warned.Add($Module)) { Write-Warning $check.message }
        $check
    }

    # 1. The sign-in.
    Write-Host 'Sign in once with an admin account that has the read roles (Get-PostureRequirement lists them).'
    if (@($Collector | Where-Object { $_ -in 'Azure', 'Teams', 'PowerPlatform' }).Count -gt 0) { Write-Host 'Azure, Teams and Power Platform are read through a second app: its sign-in follows, and the browser passes it by itself or asks you to pick the same account.' }
    Write-Host 'Purview may ask once more, before collection starts.'
    $script:PostureTeamsAppSignIn = [bool]$TeamsAppSignIn
    $script:PostureTeamsOwnSession = $false; $script:PostureTeamsOwnSessionRefused = $null
    if ($TeamsAppSignIn) {
        if (Test-PostureTeamsBrowserSignIn) { Write-Host 'Teams will ask for a sign-in of its own near the end of the run: a browser window, as the same account.' }
        else { Write-Host 'Teams will ask for a sign-in of its own near the end of the run: a code to enter in a browser, as the same account. A tenant whose Conditional Access blocks device code sign-in refuses it, and the two reads then stay unread.' }
    }
    # The client folder's profile names the organisation's own app registrations (clientId, servicesClientId), so it
    # is read before the sign-in whenever the folder is known without it: from -Client, or from -TenantId through the
    # one client folder whose profile names that tenant. The tenant check below still runs once the tenant is known.
    $profileValue = { param($OrgProfile, [string] $Key) [string]$(if ($OrgProfile -is [System.Collections.IDictionary] -and $OrgProfile.Contains($Key)) { $OrgProfile[$Key] }) }
    if ($Client) { $Client = Resolve-PostureClientPath -Client $Client }
    elseif ($TenantId -match '^[0-9a-fA-F-]{36}$') {
        # None, or more than one, for the tenant: the folder is named after the tenant once signed in, as before.
        try { $Client = Resolve-PostureClientFolder -TenantId $TenantId } catch { Write-Verbose "No single client folder for tenant ${TenantId} before the sign-in: $($_.Exception.Message)" }
    }
    # Through the module's profile reader (Import-PostureProfile), whose model carries clientId and servicesClientId.
    $earlyProfile = $(if ($Client -and (Test-Path -LiteralPath (Join-Path $Client 'profile.json') -PathType Leaf)) { Import-PostureProfile -Path (Join-Path $Client 'profile.json') } else { $null })
    $mainClientId = $(if ($ClientId) { $ClientId } else { & $profileValue $earlyProfile 'clientId' })
    $connect = @{}
    if ($TenantId) { $connect.TenantId = $TenantId }
    if ($DeviceCode) { $connect.DeviceCode = $true } elseif ($NoBrowser) { $connect.NoBrowser = $true }
    if ($mainClientId) { $connect.ClientId = $mainClientId }
    if ($AllowPermission.Count -gt 0) { $connect.AllowPermission = $AllowPermission }
    $session = Connect-PostureSession @connect
    $context = Assert-PostureGraphScope -RequiredScope @('Policy.Read.All', 'Directory.Read.All')
    # Which registrations this run signed in through, for run.json and the report (Get-PostureRegistrationRecord),
    # and the permissions named with -AllowPermission. Those are the names given, not what a token was found to carry:
    # run.json is written before the tokens of Power BI, Azure, Teams and SharePoint are asked for.
    $signInRecord = [ordered]@{ main = (Get-PostureRegistrationRecord -App main -ClientId ([string]$session.clientId)); services = $null; namedPermissions = @($AllowPermission) }

    # 2. The client folder and where runs go.
    if (-not $Client) {
        $slug = (([string]$session.tenantDisplayName).ToLowerInvariant() -replace '[^a-z0-9]+', '-').Trim('-')
        if (-not $slug) { $slug = [string]$session.tenantId }
        $Client = Join-Path (Get-PostureHomeRoot) 'tenantkeep' 'clients' $slug
    }
    $Client = Resolve-PostureClientPath -Client $Client
    # The owner's alone where the module makes them; a client folder that is already there keeps its permissions.
    $null = New-PosturePrivateFolder -Path $Client, (Join-Path $Client 'imports'), (Join-Path $Client 'hybrid') -Confirm:$false
    $profilePath = Join-Path $Client 'profile.json'
    $profileParam = @{}
    $existing = $null
    if (Test-Path -LiteralPath $profilePath) {
        $existing = Get-Content -Raw -LiteralPath $profilePath | ConvertFrom-Json -AsHashtable -Depth 10
        $expected = [string]$(if ($existing.Contains('tenantId')) { $existing['tenantId'] })
        if ($expected -and $expected -ne [string]$session.tenantId) { throw "$profilePath belongs to tenant $expected, but the sign-in is to $($session.tenantId). Pass -Client for this tenant's folder." }
        # A folder found only from the sign-in (no -Client, no -TenantId) whose profile names a registration of the
        # organisation's own: the run signed in through another app, which this client asked not to use for it.
        $ownMain = & $profileValue $existing 'clientId'
        if (-not $ClientId -and $ownMain -and -not [string]::Equals($ownMain, [string]$session.clientId, [System.StringComparison]::OrdinalIgnoreCase)) {
            throw "$profilePath names the organisation's own app registration $ownMain for the sign-in, but this run signed in through $($session.clientId). Nothing was collected. Run again with -Client $Client (or -TenantId), so the sign-in uses it."
        }
        $profileParam.ProfilePath = $profilePath
        if ($existing.Contains('azure') -and [string]$existing['azure'] -eq 'none' -and 'Azure' -in $Collector) {
            $Collector = @($Collector | Where-Object { $_ -ne 'Azure' })
            $skipped['Azure'] = 'Profile says azure: none; if the tenant has Azure, set azure in the profile to platform or workloads.'
        }
    }
    if ($into) {
        $into = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($into)
        if (-not (Test-Path -LiteralPath $into -PathType Container)) { throw "Run folder not found: $into" }
        $into = (Get-PostureRunLayout -Folder $into).root
        $OutRoot = Split-Path $into -Parent
    }
    else { $OutRoot = Get-PostureOutputRoot -Client $Client -OutRoot $OutRoot }
    $null = New-PosturePrivateFolder -Path $OutRoot -Confirm:$false
    Write-Host "Client folder: $Client"

    # What runs where: decided before anything is collected, so the progress bar knows the whole run.
    $main = @($Collector | Where-Object { $_ -in 'Entra', 'SignIns', 'Intune' })
    if ('Defender' -in $Collector) {
        if ('ThreatHunting.Read.All' -in @($context.Scopes)) { $main += 'Defender' }
        else { $skipped['Defender'] = 'ThreatHunting.Read.All is not on the token; the tenant consented without it.' }
    }
    # The modules first: a collector whose module is missing is skipped, and is no reason for a second sign-in.
    $azureReady = $false
    if ('Azure' -in $Collector) {
        $az = @('Az.Accounts', 'Az.ResourceGraph' | ForEach-Object { & $usable $_ })
        if (@($az | Where-Object { $_.status -eq 'missing' }).Count -eq 0) { $azureReady = $true }
        else { $skipped['Azure'] = 'Az.Accounts and Az.ResourceGraph are not installed; the Azure domain was not collected. Set azure: none in the profile if there is nothing in Azure.' }
    }
    $need = @{ SharePoint = 'PnP.PowerShell'; Teams = 'MicrosoftTeams' }
    $localPlan = [System.Collections.Generic.List[string]]::new()
    # $svc, never $name: PowerShell variables ignore case, so a loop over $name would overwrite -Name.
    foreach ($svc in 'SharePoint', 'Teams') {
        if ($svc -notin $Collector) { continue }
        $check = & $usable $need[$svc]
        if ($check.status -eq 'missing') { $skipped[$svc] = $check.message; continue }
        $localPlan.Add($svc)
    }
    # Azure, Teams and Power Platform are read through the second app (app-services.json): the three APIs that offer
    # no read-only permission, kept off the app this run signed in to, which holds read-only permissions only. Graph
    # says first whether the organisation has that app at all, so one that never approved it sees no second browser
    # window: the three are skipped with the link, and the rest of the run is the same.
    $viaServices = @(@($(if ($azureReady) { 'Azure' }), $(if ($localPlan.Contains('Teams')) { 'Teams' }), $(if ('PowerPlatform' -in $Collector) { 'PowerPlatform' })) | Where-Object { $_ })
    if ($viaServices.Count -gt 0) {
        $servicesReason = ''
        # The organisation's own registration for these three when the parameter or the profile names one. ($svcAppId,
        # never $servicesClientId: PowerShell variables ignore case, and that one is the validated parameter.)
        $svcAppId = $(if ($ServicesClientId) { $ServicesClientId } else { & $profileValue $existing 'servicesClientId' })
        $access = Test-PostureServicesAccess -TenantId ([string]$session.tenantId) -ClientId $svcAppId
        if ($access.status -in 'present', 'unknown') {
            $second = @{ Services = $true }
            if ($DeviceCode) { $second.DeviceCode = $true } elseif ($NoBrowser) { $second.NoBrowser = $true }
            if ($svcAppId) { $second.ClientId = $svcAppId }
            if ($AllowPermission.Count -gt 0) { $second.AllowPermission = $AllowPermission }
            try {
                $secondResult = Connect-PostureSession @second
                $usedId = [string]$(if ($secondResult -is [System.Collections.IDictionary] -and $secondResult.Contains('clientId') -and $secondResult['clientId']) { $secondResult['clientId'] } elseif ($svcAppId) { $svcAppId } else { (Get-PostureAppManifest -Name services)['clientId'] })
                $signInRecord['services'] = Get-PostureRegistrationRecord -App services -ClientId $usedId
            }
            catch { $servicesReason = (([string]$_.Exception.Message) -replace '\s*[\r\n]+\s*', ' ').Trim() }
        }
        else { $servicesReason = [string]$access.reason }
        if ($servicesReason) {
            foreach ($svc in $viaServices) { $skipped[$svc] = "$(@{ Azure = 'Azure'; Teams = 'Teams'; PowerPlatform = 'Power Platform' }[$svc]) not read: $servicesReason" }
            $azureReady = $false
            $null = $localPlan.Remove('Teams')
        }
    }
    # The registration each sign-in went through, so every consent link and instruction names the one in use.
    $mainUsed = [string]$session.clientId
    $servicesUsed = [string]$(if ($signInRecord['services']) { $signInRecord['services']['clientId'] })
    if ($azureReady) {
        try { Connect-PostureService -Name azure; $main += 'Azure' }
        catch { $skipped['Azure'] = Get-PostureServicesSkipReason -Collector Azure -Message ([string]$_.Exception.Message) -TenantId ([string]$session.tenantId) -ClientId $servicesUsed }
    }
    # Power BI (the main sign-in) and Power Platform (the second) are each optional and approved from a link of
    # their own. The token is asked for now: a tenant that has not approved one is told before the run starts, with
    # the link, and the rest of the run is the same either way.
    foreach ($svc in 'PowerBI', 'PowerPlatform') {
        if ($svc -notin $Collector -or $skipped.Contains($svc)) { continue }
        try { $null = Get-PostureToken -Resource $svc.ToLowerInvariant(); $main += $svc }
        catch { $skipped[$svc] = Get-PosturePowerSkipReason -Collector $svc -Message ([string]$_.Exception.Message) -TenantId ([string]$session.tenantId) -ClientId $(if ($svc -eq 'PowerPlatform') { $servicesUsed } else { $mainUsed }) }
    }
    # Through the organisation's own registration, what its tokens lack of what the manifest names, for Run Health:
    # a newer release may need a permission the registration was never given. Compared for each API whose token the
    # run holds now (Graph, and Power BI, Azure and Power Platform when they are read); Teams' token is asked for
    # later, and a Teams permission missing shows as the Teams read's own reason.
    foreach ($signInApp in 'main', 'services') {
        $entry = $signInRecord[$signInApp]
        if (-not ($entry -and $entry['registration'] -eq 'own')) { continue }
        $entry['missing'] = @($(try { Get-PostureRegistrationGap -App $signInApp -Token $script:PostureSession['tokens'] } catch { Write-Verbose "The $signInApp registration's permissions were not compared: $($_.Exception.Message)" }) | Where-Object { $_ })
    }
    if ($main.Count -eq 0 -and -not $into) { $main = @('Entra') }
    # Into an existing run, the Conditional Access snapshot is kept when it is whole. One with a file missing (a read
    # that failed writes none), one the journal says was read in part (a group's members unread) and one the process
    # stopped in are taken again: the CA checks and the report tell the admin to collect it again.
    $caDone = [bool]($into -and (Get-PostureCaSnapshotState -Folder $into) -eq 'done')
    # The SharePoint admin read has its own app, granted to named admins only. Graph says first whether this admin
    # holds it, so a tenant that never set it up sees no second browser window; the SharePoint checks then use what
    # Graph returns (the Entra collector reads it).
    if ($localPlan.Contains('SharePoint')) {
        $spClient = Get-PostureSharePointClientId -OrgProfile $existing
        $access = $(if ($spClient) { Test-PostureSharePointAccess -ClientId $spClient } else { @{ status = 'absent'; reason = 'This build carries no app id for TenantKeep Posture for SharePoint.' } })
        if ($access.status -in 'granted', 'unknown') {
            $spConnect = @{ SharePoint = $true; ClientId = $spClient }
            if ($DeviceCode) { $spConnect.DeviceCode = $true } elseif ($NoBrowser) { $spConnect.NoBrowser = $true }
            try { $null = Connect-PostureSession @spConnect }
            catch { $skipped['SharePoint'] = "SharePoint admin read not used: $($_.Exception.Message) The SharePoint checks use what Graph returns."; $null = $localPlan.Remove('SharePoint') }
        }
        else { $skipped['SharePoint'] = "SharePoint admin read not used: $($access.reason)"; $null = $localPlan.Remove('SharePoint') }
    }
    $child = @($Collector | Where-Object { $_ -in 'Exchange', 'Purview' })
    if ($child.Count -gt 0) {
        $exo = & $usable 'ExchangeOnlineManagement'
        if ($exo.status -eq 'missing') { foreach ($n in $child) { $skipped[$n] = $exo.message }; $child = @() }
    }

    # Roles before a long run: what will come back empty, and what to grant. The run goes on either way.
    $coverage = @(); $heldRoles = @()
    try { $heldRoles = @(Get-PostureSignedInRole); $coverage = @(Test-PostureRoleCoverage -Collector (@($main) + @($localPlan) + @($child)) -HeldRole $heldRoles) }
    catch { Write-Verbose "Role check skipped: $($_.Exception.Message)" }
    $short = @($coverage | Where-Object { $_.Status -eq 'missing' })
    foreach ($row in $coverage) {
        $colour = @{ ok = 'Green'; missing = 'Yellow'; unknown = 'DarkGray' }[$row.Status]
        Write-Host ('  {0,-11} {1}' -f $row.Collector, $row.Detail) -ForegroundColor $colour
    }
    if ($short.Count -gt 0) { Write-Host "  $(Format-PostureCount $short.Count 'domain' 'domains') will come back incomplete. Grant the role and run again, or carry on: the end of the run says how to collect only what failed. PIM roles count once activated." -ForegroundColor Yellow }

    $awake = $(if ($AllowSleep) { $null } else { Enable-PostureKeepAwake })
    if ($awake) { Write-Host "Keeping this computer awake until the run ends ($($awake['method'])); a closed lid still sleeps." }
    $folder = $null
    $runLayout = $null
    $tokenServer = $null
    $reportFile = $null; $report = $null
    $hybridImport = $null
    $runLock = $null
    $childProcess = $null; $childId = $null; $childStart = $null
    try {
        # $folder is where evidence goes (what the collectors and the report read); $runLayout has the rest.
        $runLayout = $(if ($into) { Get-PostureRunLayout -Folder $into } else { New-PostureRunFolder -OutRoot $OutRoot -Name $Name -Confirm:$false })
        $folder = $runLayout.evidence
        # One collection per folder (Enter-PostureRunLock), before anything is written into it. Every collection
        # below shares it; the second process is handed its id and joins it.
        $runLock = Enter-PostureRunLock -Folder $runLayout.root -Command 'Start-PostureRun' -Force:$Force
        try { Start-Transcript -Path (Join-Path $runLayout.logs 'transcript.txt') -Append | Out-Null } catch { Write-Verbose "Transcript not started: $($_.Exception.Message)" }
        Write-Host "Run folder:    $($runLayout.root)"
        # How big the tenant is and what that means for this run, before anything long starts. Three small reads;
        # a count Graph will not give is said as unknown.
        if ($main.Count -gt 0) {
            $previewArgs = @{ Size = (Get-PostureTenantSize); Collector = @(@($main) + @($localPlan) + @($child)); FullPerUserMfa = [bool]$FullPerUserMfa; Folder = $runLayout.root }
            foreach ($line in @(Get-PostureRunPreview @previewArgs)) { Write-Host $line }
        }
        $runAs = [ordered]@{ account = [string]$session.account; roles = @($heldRoles); checkedUtc = [datetime]::UtcNow.ToString('o'); coverage = @($coverage | ForEach-Object { [ordered]@{ collector = $_.Collector; status = $_.Status; detail = $_.Detail } }); signIn = $signInRecord }
        Write-PostureRunPlan -Folder $runLayout.root -TenantId ([string]$session.tenantId) -Client $Client -Collector (@($main) + @($localPlan) + @($child)) -Skipped $skipped -RunAs $runAs -Resume:([bool]$into) -Confirm:$false
        $estimates = Get-PostureRunEstimate -OutRoot $OutRoot -TenantId ([string]$session.tenantId)
        $phases = @(@($(if (-not $caDone) { 'ConditionalAccess' })) + $main + @($localPlan) + @($(if ($child.Count -gt 0) { 'Second' })) + @($(if (-not $SkipReport) { 'Report' })) | Where-Object { $_ })
        $childFile = $(if ($child.Count -gt 0) { Join-Path $runLayout.logs '.progress-child.json' } else { $null })
        Start-PostureProgress -Phase $phases -Estimate $estimates -ChildFile $childFile -Activity "TenantKeep Posture: $(if ($session.tenantDisplayName) { $session.tenantDisplayName } else { $session.tenantId })" -Confirm:$false

        # 3. Exchange and Purview first, in their own process, tokens over standard input.
        $childProcess = $null
        if ($child.Count -gt 0) {
            $tokens = @{}
            # Graph only: Exchange and Purview sign in through the Exchange module's own app in that process.
            foreach ($svc in @('graph')) {
                $null = Get-PostureToken -Resource $svc -Force
                $tokens[$svc] = @{ accessToken = $script:PostureSession['tokens'][$svc]['accessToken']; expiresUtc = $script:PostureSession['tokens'][$svc]['expiresUtc'].ToString('o') }
            }
            $childEstimates = @{}
            foreach ($n in $child) { if ($estimates.ContainsKey($n)) { $childEstimates[$n] = $estimates[$n] } }
            $request = @{
                clientId = $session.clientId; tenantId = $session.tenantId; tenantName = $session.tenantName; account = $session.account; folder = $folder
                profilePath = $(if ($profileParam.Count -gt 0) { $profilePath } else { '' }); collectors = $child; tokens = $tokens
                purviewSignIn = $(if ($DeviceCode -or $NoBrowser) { 'device' } else { 'browser' }); progressFile = $childFile; estimates = $childEstimates
                runLockId = [string]$script:PostureRunLocks[$runLock].id
            }
            # A fresh Graph token for the second process on request, so it never meets an expired one.
            $tokenServer = Start-PostureTokenServer -Resource @($tokens.Keys) -Confirm:$false
            if ($tokenServer) { $request.tokenPipe = $tokenServer.pipe; $request.tokenSecret = $tokenServer.secret }
            $childProcess = Start-PostureChildCollection -Request $request -NoWait
            # The lock names the second process too, so it stays live while that process collects, whatever happens to this one.
            if ($childProcess) {
                # Its id and start time, for the finally: the process object may be disposed by then (the wait disposes
                # it). Taken before the lock is told, so that if telling it fails the finally still stops the process
                # rather than freeing the folder while it collects.
                $childId = $(try { $childProcess.Id } catch { $null })
                $childStart = $(try { $childProcess.StartTime.ToUniversalTime() } catch { $null })
                Add-PostureRunLockProcess -Path $runLock -Process $childProcess
            }
            Write-Host "Started $($child -join ' and ') in a second process.$(if ('Purview' -in $child) { ' Purview may open one more sign-in now; after that the run needs nothing from you.' })"
        }

        # 4. Graph-based collectors and Azure in this process, then SharePoint and Teams (PnP.PowerShell loads an
        # older Microsoft.Graph.Core, so it comes after every Graph read).
        # Into an existing run with no Graph collector named (Resume-PostureRun when the snapshot is all that is
        # left, or Exchange alone), the snapshot is still taken when it is not whole.
        if ($main.Count -gt 0 -or -not $caDone) { $null = Invoke-PostureCollection -OutputFolder $folder -Collector $main -SkipCaSnapshot:$caDone -SignInDays $SignInDays -FullPerUserMfa:$FullPerUserMfa -PassThru @profileParam }
        $local = [System.Collections.Generic.List[string]]::new()
        foreach ($svc in $localPlan) {
            try { Connect-PostureService -Name $svc.ToLowerInvariant(); $local.Add($svc) }
            catch { $skipped[$svc] = $(if ($svc -eq 'Teams') { Get-PostureServicesSkipReason -Collector Teams -Message ([string]$_.Exception.Message) -TenantId ([string]$session.tenantId) -ClientId $servicesUsed } else { "$svc sign-in failed: $($_.Exception.Message)" }) }
        }
        if ($local.Count -gt 0) {
            try { Invoke-PostureCollection -Collector @($local) -SkipCaSnapshot -OutputFolder $folder @profileParam | Out-Null }
            catch { foreach ($n in $local) { $skipped[$n] = $_.Exception.Message } }
        }
        if ($childProcess) {
            Set-PostureProgressPhase -Name 'Second' -Label 'waiting for the second process' -Confirm:$false
            $exit = Wait-PostureChildCollection -Process $childProcess
            $childProcess = $null; $childId = $null
            if ($exit -ne 0) { $skipped['Exchange or Purview'] = "The second process reported $(Format-PostureCount $exit 'failed collector' 'failed collectors'); see errors.txt in the run folder." }
            # The second process lists nothing as it goes (it would write over this process's progress display).
            $secondFiles = @(Get-ChildItem -LiteralPath $folder -File -Filter '*.json' -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(exo|pv)-' }).Count
            Write-Host "$($child -join ' and ') (second process): $(Format-PostureCount $secondFiles 'file' 'files') written."
        }

        # 5. The Active Directory read the client folder holds (hybrid/, from the Windows collector), through the same
        # checks as any evidence from another machine: every file against the collector's bundle.json, and the
        # forest's sign-in names against the tenant's domains. What an earlier attempt at this run brought in goes
        # first, so the client folder is the one source. A folder that fails a check is not used, and says why.
        $hybridFolder = Join-Path $Client 'hybrid'
        if (@(Get-ChildItem -LiteralPath $hybridFolder -Filter 'ad-*' -File -ErrorAction SilentlyContinue).Count -gt 0) {
            Get-ChildItem -LiteralPath $folder -File -Filter 'ad-*' | Where-Object { $_.Name -match '^ad-\d{2}-[a-z0-9-]+\.(json|csv)$' } | Remove-Item -Force
            try { $hybridImport = Import-PostureEvidence -Path $hybridFolder -Run $runLayout.root -NoReport -Confirm:$false }
            catch {
                $message = "The Active Directory evidence in $hybridFolder was not used: $((([string]$_.Exception.Message) -replace '\s*[\r\n]+\s*', ' ').Trim())"
                Write-Warning $message
                Invoke-PostureFolderLock -Folder $folder -Script { Add-Content -Path (Join-Path $runLayout.errors 'errors.txt') -Value "Active Directory evidence :: $message" }
                Write-PostureStepFailure -Folder $folder -Label 'Active Directory evidence' -Message $message -Collector 'Hybrid' -Confirm:$false
            }
        }
        # A site permissions report the admin saved straight into imports/ is filed first, with the same checks as
        # Import-PostureSharingReport (it is that report, it has sites, it is this tenant's); a file that is
        # anything else is left where it is and not read.
        foreach ($dropped in @(Get-ChildItem -LiteralPath (Join-Path $Client 'imports') -Filter '*.csv' -File -ErrorAction SilentlyContinue)) {
            try { $filedReport = Add-PostureSharingReportFile -Client $Client -Path $dropped.FullName -TenantId ([string]$session.tenantId) -Confirm:$false; if ($filedReport) { Write-Host "Site permissions report filed from imports/: $($dropped.Name)" } }
            catch { Write-Warning "imports/$($dropped.Name) was not used: $((([string]$_.Exception.Message) -replace '\s*[\r\n]+\s*', ' ').Trim())" }
        }
        # The newest SharePoint site permissions report filed with Import-PostureSharingReport, summarised into this run.
        $null = Write-PostureSharingSummary -Client $Client -Folder $folder -Confirm:$false
        # The calls made outside a collector (the role check, the SharePoint grant check) join the ledger.
        $null = Save-PostureCallLedger -Folder $folder -Confirm:$false

        # 6. Profile: discovered from the evidence; every other answer stays as the wizard or the cmdlets wrote it.
        Set-PostureProgressPhase -Name 'Report' -Label 'profile' -Confirm:$false
        $profileArgs = @{ Path = $profilePath; Evidence = $folder; NonInteractive = $true; TenantId = $session.tenantId }
        if (-not (Test-Path -LiteralPath $profilePath)) { $profileArgs.ClientName = [string]$session.tenantDisplayName }
        $null = New-PostureProfile @profileArgs

        if (-not $SkipReport) {
            # 7. Report, with the trend against the newest earlier run that has checks.json.
            Set-PostureProgressPhase -Name 'Report' -Label 'report' -Confirm:$false
            $previous = Get-PosturePreviousRun -Run $runLayout.root
            $reportArgs = @{ Evidence = $folder; Client = $Client; PassThru = $true; Redact = [bool]$Redact }
            if ($previous) { $reportArgs.Previous = $previous }
            $report = New-PostureReport @reportArgs
            $reportFile = @($report.Files | Where-Object { $_ -like '*.html' })[0]
            $null = Export-PostureFindings -Path $runLayout.root -OutputPath (Join-Path $runLayout.root 'findings.csv')
            Write-PostureRunReadme -Layout $runLayout -Confirm:$false
        }
    }
    finally {
        $script:PostureTeamsAppSignIn = $false; $script:PostureTeamsOwnSession = $false; $script:PostureTeamsOwnSessionRefused = $null
        # The run stopped before the second process finished: it is stopped too, before the lock goes, so nothing
        # writes into the folder without it. What it was writing stays a .part file, which no reader opens, and
        # Resume-PostureRun collects Exchange and Purview again.
        # One that cannot be stopped keeps the lock file, which names it, so the folder stays locked while it runs;
        # this session lets go of it, and judges it by that process like any other collection.
        # By id and start time, not the process object, which the wait has disposed when it was interrupted.
        $childLeft = $false
        if ($childId) {
            $running = Get-Process -Id $childId -ErrorAction SilentlyContinue
            $sameProcess = $running -and ($null -eq $childStart -or $(try { $running.StartTime.ToUniversalTime() -le $childStart.AddSeconds(5) } catch { $true }))
            if ($sameProcess) {
                Write-Warning "The run stopped before the second process (Exchange and Purview, process $childId) finished; it is being stopped too. $(Get-PostureResumeCommand -Collector $child -Folder $runLayout.root) collects them again."
                try { $running.Kill($true); $childLeft = -not $running.WaitForExit(30000) }
                catch { $childLeft = [bool](Get-Process -Id $childId -ErrorAction SilentlyContinue); Write-Verbose "The second process could not be stopped: $($_.Exception.Message)" }
                if ($childLeft) { Write-Warning "The second process (process $childId) could not be stopped. The run folder stays locked until it ends." }
            }
            if ($running) { $running.Dispose() }
        }
        if ($childProcess) { try { $childProcess.Dispose() } catch { Write-Verbose 'The second process was already let go.' } }
        Stop-PostureTokenServer -Server $tokenServer -Confirm:$false
        Exit-PostureRunLock -Path $runLock -KeepFile:$childLeft
        Complete-PostureProgress -Confirm:$false
        Disable-PostureKeepAwake -Handle $awake
        try { Stop-Transcript | Out-Null } catch { Write-Verbose 'No transcript to stop.' }
    }
    if ($reportFile -and -not $NoBrowser) { try { Start-Process $reportFile } catch { Write-Verbose "Report did not open: $($_.Exception.Message)" } }

    # errors.txt is appended by every process that wrote into the folder, so it is the count to report.
    $errorCount = 0
    $errorsFile = Join-Path (Get-PostureRunLayout -Folder $folder).errors 'errors.txt'
    if (Test-Path -LiteralPath $errorsFile) { $errorCount = @(Get-Content -LiteralPath $errorsFile | Where-Object { $_.Trim() }).Count }
    Write-Host ''
    Write-Host "Finished in $(Format-PostureDuration $clock.Elapsed.TotalSeconds)." -ForegroundColor Green
    if ($hybridImport) { Write-Host "Hybrid: $(@($hybridImport.Files).Count + @($hybridImport.Unchanged).Count) Active Directory files brought in from the client folder ($($hybridImport.Checked); tenant $($hybridImport.TenantCheck))" }
    Write-Host "Run folder: $($runLayout.root)"
    $versions = Get-PostureModuleVersionUsed
    Write-Host "PowerShell $($PSVersionTable.PSVersion); modules: $(@($versions.Keys | ForEach-Object { "$_ $(if ($versions[$_]) { $versions[$_] } else { 'not installed' })" }) -join ', ')"
    if ($reportFile) { Write-Host "Report: $reportFile" }
    if ($errorCount -gt 0) {
        $failures = @($(try { Read-PostureRunFailure -Folder $folder } catch { @() }))
        Write-Host "$(Format-PostureCount $errorCount 'step' 'steps') could not be read:" -ForegroundColor Yellow
        foreach ($group in @($failures | Group-Object { [string]$_['cause'] } | Sort-Object Count -Descending)) {
            $steps = @($group.Group | ForEach-Object { "$($_['collector']) $($_['step'])".Trim() } | Select-Object -Unique)
            Write-Host "  $($steps -join '; ')" -ForegroundColor Yellow
            # Through the organisation's own registration, the advice names it and says how to grant consent there.
            $ownMain = $(if (Test-PostureOwnRegistration -App main -ClientId $mainUsed) { $mainUsed } else { '' })
            foreach ($advice in @($group.Group | ForEach-Object { Get-PostureFailureAdvice -Failure $_ -Folder $runLayout.root -OwnClientId $ownMain -TenantId ([string]$session.tenantId) } | Select-Object -Unique)) { Write-Host "    $advice" }
        }
        # Only when collecting again can change something: a licence the tenant does not have, or a read Microsoft
        # does not give this sign-in, says the same the second time.
        if (@($failures | Where-Object { [string]$_['cause'] -in 'permission', 'token', 'throttled', 'network', 'module', 'unknown' }).Count -gt 0) {
            # The client's name is the shorter command, and only right when it finds this very run: Resume-PostureRun
            # -Client looks for the newest run under the client's own output root, so a run made under another
            # -OutRoot, or one that is not the newest, is named by its folder.
            $defaultClients = Join-Path (Get-PostureHomeRoot) 'tenantkeep' 'clients'
            $byName = (Split-Path $Client -Parent) -eq $defaultClients -and $(try { (Find-PostureLatestRun -Client (Split-Path $Client -Leaf)) -eq $runLayout.root } catch { $false })
            $resume = $(if ($byName) { "Resume-PostureRun -Client $(Split-Path $Client -Leaf)" } else { Get-PostureResumeCommand -Folder $runLayout.root })
            Write-Host "  Then collect only what failed, into this run: $resume" -ForegroundColor Cyan
        }
        elseif (@($failures | Where-Object { Test-PostureTeamsSignInOffer -Failure $_ }).Count -gt 0) { Write-Host '  None of these is fixed by collecting again the same way. A step that can be read another way says how, above.' }
        else { Write-Host '  None of these is fixed by collecting again.' }
    }
    foreach ($k in $skipped.Keys) { Write-Host "Skipped $($k): $($skipped[$k])" -ForegroundColor Yellow }
    # What the assessment still lacks, the same rows the report's overview shows.
    $todo = @($(if ($report -and $report.Report -and $report.Report.Contains('completion')) { $report.Report.completion }))
    if ($todo.Count -gt 0) {
        Write-Host ''
        Write-Host 'To complete this assessment:' -ForegroundColor Cyan
        foreach ($t in $todo) {
            Write-Host "  $($t.title)$(if ($null -ne $t.checks -and $t.checks -gt 0) { ": $($t.checks) check$(if ($t.checks -ne 1) { 's' }) waiting" })$(if ($t.note) { " ($($t.note))" })"
            Write-Host "      Who: $($t.who). Where: $($t.where)." -ForegroundColor DarkGray
            Write-Host "      $($t.get)"
            if ($t.bring) { Write-Host "      Then: $($t.bring)" -ForegroundColor DarkGray }
        }
    }
    # No network call here or anywhere: the trial is requested in the browser, by the admin, if they choose to.
    $licPath = Join-Path $Client 'tenantkeep.lic'
    $licArgs = @{ TenantId = [string]$session.tenantId }
    if (Test-Path -LiteralPath $licPath) { $licArgs.Path = $licPath }
    $lic = $(try { Get-PostureLicense @licArgs } catch { $null })
    if (-not ($lic -and $lic.Valid -and $lic.Tier -eq 'full')) {
        Write-Host "Conditional Access only: no Full licence for this tenant. To try every domain for 30 days, request a trial: https://tenantkeep.app/trial/?tenant=$($session.tenantId)" -ForegroundColor Cyan
    }

    if ($PassThru) { return [pscustomobject]@{ Folder = $runLayout.root; Evidence = $folder; Client = $Client; Report = $reportFile; Skipped = $skipped; Errors = $errorCount; Duration = $clock.Elapsed } }
    return $runLayout.root
}
