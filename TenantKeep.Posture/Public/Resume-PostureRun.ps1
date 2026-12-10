# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Resume-PostureRun {
    <#
    .SYNOPSIS
        Finishes a run that partly failed: collects again only the domains that had a failure a second attempt can
        fix, or never finished, into the same run folder, then rebuilds its report.
    .DESCRIPTION
        Reads the run's plan (run.json), what it collected (collection.json and logs/journal.jsonl) and what failed
        (errors.jsonl). A collector that finished is not collected again, even when the run stopped in a later one. A
        collector is collected again when it was planned and never finished, or when one of its steps failed for a
        reason a second attempt can fix: a role granted since, a sign-in that ran out, throttling, the network, a
        module installed since. The Conditional Access snapshot is taken again the same way: when the process stopped
        in it, or when a read in it failed for a reason a second attempt can fix (a group's members refused, say),
        and with any other domain collected again whenever it is not whole. Failures that are facts about the tenant
        (not licensed, not set up) are left, since collecting again would only say the same. A collector is rerun
        whole, not step by step, because later steps use what earlier ones read; everything it wrote before is
        replaced, and every other file stays.

        The failures being retried move from errors.jsonl and errors.txt to errors-previous.jsonl, so the report
        shows only what is still wrong. Then it signs in once (the run's tenant is pinned), collects, refreshes the
        profile and rebuilds report.html and findings.csv in the same folder.
    .PARAMETER Path
        A run folder, to resume one that is not the newest, or one made under another -OutRoot. Usually left out.
    .PARAMETER Client
        Resume the newest run of this client: a client folder, or its name under ~/tenantkeep/clients (kainor). Looks
        only under the client's own output root (outputRoot in its profile, else ~/tenantkeep/evidence), so a run
        started with another -OutRoot is resumed with -Path; Start-PostureRun prints the command that finds the run.
    .PARAMETER TenantId
        Resume the newest run of the client whose profile names this tenant.
    .PARAMETER Collector
        Collect these again instead of working it out, for example a domain that was skipped because its module was
        not installed.
    .PARAMETER DeviceCode
        Sign in with a device code instead of a browser window.
    .PARAMETER NoBrowser
        Print the sign-in address instead of opening the browser, and do not open the report.
    .PARAMETER AllowSleep
        Let the machine sleep during the run.
    .PARAMETER TeamsAppSignIn
        With -Collector Teams: let the Teams module sign in by itself, in a browser window on Windows and with a
        device code elsewhere, to read the two app settings the one sign-in cannot (Start-PostureRun -TeamsAppSignIn).
    .PARAMETER Force
        Resume even when another process holds the run's lock and looks alive. Without it Resume-PostureRun refuses
        before it signs in or changes anything while another collection is writing into the run (a run started in
        another window that only looks stuck), naming the process, its machine and when it started. A lock whose
        process has ended (the window was closed, the machine restarted) is taken over with a warning.
    .PARAMETER ClientId
        The organisation's own app registration for the main sign-in. Default: the one the run recorded signing in
        through, when it was the organisation's own; otherwise Start-PostureRun's default (the profile, else the
        shipped app).
    .PARAMETER ServicesClientId
        The same for the Azure, Teams and Power Platform sign-in.
    .PARAMETER AllowPermission
        Permissions to accept on the sign-ins' tokens although they can write, each named exactly
        (Start-PostureRun -AllowPermission). Not carried over from the run: name them again to allow them again.
    .PARAMETER PassThru
        Return the Start-PostureRun summary, with the collectors that were collected again.
    .EXAMPLE
        Resume-PostureRun
        The newest run, whichever client it was for.
    .EXAMPLE
        Resume-PostureRun -Client kainor
    .EXAMPLE
        Resume-PostureRun -Client kainor -Collector Purview
        Purview again, for example after granting a role it lacked.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([string], [pscustomobject])]
    [System.Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Tells the admin what will be collected again and why.')]
    param(
        [Parameter(Position = 0)] [string] $Path,
        [string] $Client,
        [ValidatePattern('^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')] [string] $TenantId,
        [ValidateSet('Entra', 'SignIns', 'Intune', 'Exchange', 'SharePoint', 'Teams', 'Defender', 'Purview', 'Azure', 'PowerBI', 'PowerPlatform')] [string[]] $Collector,
        [switch] $DeviceCode,
        [switch] $NoBrowser,
        [switch] $AllowSleep,
        # Passed on to Start-PostureRun: with -Collector Teams it collects the two app settings the one sign-in cannot.
        [switch] $TeamsAppSignIn,
        [switch] $Force,
        [ValidatePattern('^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')] [string] $ClientId,
        [ValidatePattern('^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')] [string] $ServicesClientId,
        [ValidatePattern('^[A-Za-z0-9._-]+$')] [string[]] $AllowPermission,
        [switch] $PassThru
    )

    $ErrorActionPreference = 'Stop'
    Set-StrictMode -Version Latest

    if ($Path) { $folder = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path) }
    else {
        $folder = Find-PostureLatestRun -Client $Client -TenantId $TenantId
        if (-not $folder) { throw "No run to resume$(if ($Client) { " for $Client" } elseif ($TenantId) { " for tenant $TenantId" }). Start one with Start-PostureRun." }
    }
    if (-not (Test-Path -LiteralPath $folder -PathType Container)) { throw "Run folder not found: $folder" }
    $layout = Get-PostureRunLayout -Folder $folder
    $folder = $layout.root
    $read = { param([string] $Path) if (Test-Path -LiteralPath $Path) { try { Get-Content -Raw -LiteralPath $Path | ConvertFrom-Json -AsHashtable -Depth 10 } catch { $null } } }
    $plan = & $read (Join-Path $layout.logs 'run.json')
    $manifest = & $read (Join-Path $layout.evidence 'collection.json')
    $runTenant = [string]$(if ($plan -and $plan['tenantId']) { $plan['tenantId'] } elseif ($manifest -and $manifest['tenantId']) { $manifest['tenantId'] })
    if (-not $runTenant) { throw "$folder has neither run.json nor collection.json with a tenant id; it is not a run folder Start-PostureRun made." }
    $clientFolder = [string]$(if ($plan -and $plan['client'] -and (Test-Path -LiteralPath $plan['client'])) { $plan['client'] } else { Resolve-PostureClientFolder -TenantId $runTenant })
    Write-Host "Resuming $(Split-Path $folder -Leaf) for $(Split-Path $clientFolder -Leaf) ($folder)"

    # The reason is worked out again from each message, so runs recorded by older versions get today's handling.
    $failures = @(Read-PostureRunFailure -Folder $folder | ForEach-Object { $_['cause'] = Get-PostureFailureCause -Message ([string]$_['message']); $_ })
    $retryable = @('permission', 'token', 'throttled', 'network', 'module', 'unknown')
    # The Conditional Access snapshot is not a collector anyone names: Start-PostureRun takes it again into the run
    # whenever it is not done, so its failures are retried with it.
    $caState = Get-PostureCaSnapshotState -Folder $folder
    if ($Collector) { $again = @($Collector); $why = @{}; foreach ($c in $again) { $why[$c] = 'asked for' } }
    else {
        $planned = @($(if ($plan) { $plan['planned'] } else { $manifest['collectors'] }) | Where-Object { $_ })
        # What finished: the manifest, which is written after every collector, and the journal, which says the same
        # line by line and survives a process that died before the manifest was written. A run from before the
        # journal has the manifest alone.
        # A collector that was started again and did not finish (the process died, the sign-in ended) is not
        # finished, whatever an earlier attempt put in the manifest.
        $done = @(Get-PostureFinishedCollector -Folder $folder -Manifest @($(if ($manifest) { $manifest['collectors'] })))
        $why = [ordered]@{}
        foreach ($c in $planned) { if ($c -notin $done) { $why[$c] = 'did not finish' } }
        foreach ($f in $failures) {
            $c = [string]$f['collector']
            if (-not $c -or $c -eq 'ConditionalAccess' -or [string]$f['cause'] -notin $retryable) { continue }
            if (-not $why.Contains($c)) { $why[$c] = "$([string]$f['step']) failed ($([string]$f['cause']))" }
        }
        # The snapshot: taken again when the process stopped in it, or when it is incomplete for a reason a second
        # attempt can fix. One whose only failures are facts about the tenant is left, as for any collector.
        $caRetry = @($failures | Where-Object { [string]$_['collector'] -eq 'ConditionalAccess' -and [string]$_['cause'] -in $retryable })
        if ($caState -eq 'stopped') { $why['ConditionalAccess'] = 'the Conditional Access snapshot did not finish' }
        elseif ($caState -eq 'incomplete' -and $caRetry.Count -gt 0) { $why['ConditionalAccess'] = "$([string]$caRetry[0]['step']) failed ($([string]$caRetry[0]['cause']))" }
        $again = @($why.Keys)
    }
    $valid = @('ConditionalAccess', 'Entra', 'SignIns', 'Intune', 'Exchange', 'SharePoint', 'Teams', 'Defender', 'Purview', 'Azure', 'PowerBI', 'PowerPlatform')
    $again = @($again | Where-Object { $_ -in $valid })
    if ($plan -and $plan['skipped'] -and @($plan['skipped'].Keys).Count -gt 0 -and -not $Collector) {
        foreach ($k in @($plan['skipped'].Keys)) { Write-Host "Skipped when the run started: $k ($($plan['skipped'][$k])). Add -Collector to try it now." -ForegroundColor DarkGray }
    }
    if ($again.Count -eq 0) {
        $left = @($failures | Where-Object { [string]$_['cause'] -notin $retryable })
        Write-Host "Nothing to collect again in $(Split-Path $folder -Leaf)$(if ($left.Count) { ": the $(Format-PostureCount $left.Count 'remaining failure needs a licence or role the tenant does not have, or is not set up there' 'remaining failures need a licence or role the tenant does not have, or are not set up there'), which a second attempt would not change. After granting one, name its domain with -Collector" })."
        return
    }
    foreach ($c in $again) { Write-Host "Collecting $c again: $($why[$c])" }
    if (-not $PSCmdlet.ShouldProcess($folder, "Collect $($again -join ', ') again and rebuild the report")) { return }

    # One collection per folder (Enter-PostureRunLock): refused before the sign-in and before any file changes while
    # another process is collecting into the run. Start-PostureRun, called below, shares the lock.
    $runLock = Enter-PostureRunLock -Folder $folder -Command 'Resume-PostureRun' -Force:$Force
    try {
        # The failures being retried leave the live files, so the report shows only what is still wrong.
        Invoke-PostureFolderLock -Folder $folder -Script {
            $jsonl = Join-Path (Get-PostureRunLayout -Folder $folder).errors 'errors.jsonl'; $txt = Join-Path (Get-PostureRunLayout -Folder $folder).errors 'errors.txt'
            # The snapshot's failures go too whenever it is taken again, named or not.
            $retaken = @(@($again) + @($(if ($caState -ne 'done') { 'ConditionalAccess' })))
            $retry = @($failures | Where-Object { [string]$_['collector'] -in $retaken })
            $keys = [System.Collections.Generic.HashSet[string]]::new()
            foreach ($f in $retry) { $null = $keys.Add((ConvertTo-PostureUnresolvedCommand -Text "$($f['step']) :: $($f['message'])")) }
            if ($retry.Count -gt 0) { Add-Content -LiteralPath (Join-Path (Get-PostureRunLayout -Folder $folder).errors 'errors-previous.jsonl') -Value @($retry | ForEach-Object { $_['retriedUtc'] = [datetime]::UtcNow.ToString('o'); $_ | ConvertTo-Json -Compress -Depth 5 }) }
            $keepJson = @($failures | Where-Object { [string]$_['collector'] -notin $retaken } | ForEach-Object { $_ | ConvertTo-Json -Compress -Depth 5 })
            if (Test-Path -LiteralPath $jsonl) { Set-Content -LiteralPath $jsonl -Value $keepJson }
            if (Test-Path -LiteralPath $txt) { Set-Content -LiteralPath $txt -Value @(Get-Content -LiteralPath $txt | Where-Object { $_.Trim() -and -not $keys.Contains((ConvertTo-PostureUnresolvedCommand -Text $_.Trim())) }) }
        }

        # The snapshot is no collector of Start-PostureRun's: it takes it again by itself, with no collector named
        # when the snapshot is all that is left.
        $runArgs = @{ TenantId = $runTenant; Client = $clientFolder; Folder = $folder; Collector = @($again | Where-Object { $_ -ne 'ConditionalAccess' }); PassThru = $true; Confirm = $false }
        foreach ($s in 'DeviceCode', 'NoBrowser', 'AllowSleep', 'TeamsAppSignIn', 'AllowPermission') { if ($PSBoundParameters.ContainsKey($s)) { $runArgs[$s] = $PSBoundParameters[$s] } }
        # The registrations the run signed in through (run.json, runAs.signIn; the newest attempt that recorded one),
        # when they were the organisation's own. A shipped one is left to Start-PostureRun's own default.
        $recorded = @(@($(if ($plan) { $plan['runAs'] })) + @($(if ($plan -and $plan['resumes']) { @($plan['resumes']) | ForEach-Object { Get-PostureValue $_ 'runAs' } })) | ForEach-Object { Get-PostureValue $_ 'signIn' } | Where-Object { $_ -is [System.Collections.IDictionary] })
        $last = $(if ($recorded.Count -gt 0) { $recorded[-1] } else { $null })
        foreach ($pair in @(@('ClientId', 'main'), @('ServicesClientId', 'services'))) {
            if ($PSBoundParameters.ContainsKey($pair[0])) { $runArgs[$pair[0]] = $PSBoundParameters[$pair[0]]; continue }
            $entry = $(if ($last) { Get-PostureValue $last $pair[1] } else { $null })
            if ($entry -and [string](Get-PostureValue $entry 'registration') -eq 'own' -and [string](Get-PostureValue $entry 'clientId')) { $runArgs[$pair[0]] = [string](Get-PostureValue $entry 'clientId') }
        }
        $result = Start-PostureRun @runArgs
    }
    finally { Exit-PostureRunLock -Path $runLock }
    if ($PassThru) { $result | Add-Member -NotePropertyName Recollected -NotePropertyValue $again -PassThru; return }
    return $result.Folder
}
