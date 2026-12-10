#Requires -Version 7.4
# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
<#
.SYNOPSIS
    One Conditional Access monitoring cycle: snapshot, document, compare with the previous run, notify, prune.
.DESCRIPTION
    The shared body behind the three schedulers in deploy/schedules (Azure Automation runbook, GitHub Action, macOS
    launchd). Expects an existing Microsoft Graph session; each scheduler signs in its own way before calling this.

    Steps:
      1. Export-PostureCaSnapshot into <OutRoot>/<stamp>-ca
      2. New-PostureCaDocument for the new snapshot, with the Coverage findings page, and checks.json next to it
      3. Compare-PostureCaSnapshot against the newest earlier <stamp>-ca folder that holds a whole snapshot, when
         one exists
      4. Notify, when there are risk-relevant changes (or always, with -EmailAlways):
           Teams Workflows webhook card, when -TeamsWebhookUrl is set
           email with ca-changes.html attached, when -EmailTo and -EmailFrom are set, through Graph sendMail
           (needs Mail.Send on the identity, opt-in) or an SMTP relay (-EmailMethod Smtp)
      5. Delete the oldest runs beyond -KeepRuns, when -KeepRuns is greater than 0

    A snapshot with a file missing is one whose read failed (Export-PostureCaSnapshot writes no file for a failed
    read). For it the cycle writes no document and compares nothing, and instead of a change notification it sends
    a notice that the snapshot could not be read, to the same Teams and email as configured, -EmailAlways or not.
    Such a folder is never the one a later run is compared with: that is the newest run that read the whole snapshot.

    A comparison that does not say how many risk-relevant changes it found is not taken for one that found none: the
    change notification goes out, titled "could not tell how many", and the summary's HasRiskRelevantChanges and
    RiskRelevantCount are $null (not known), as they are when nothing was compared.

    Returns a summary object. With -FailOnRiskRelevantChange it throws at the end when the comparison found
    risk-relevant changes, when it did not say how many it found, or when the snapshot could not be read whole and
    nothing was compared, so the scheduler's job fails and its own alerting fires too. Each has its own message: a
    night that could not read the policies
    says "Nothing was read tonight", and is never reported as a risk-relevant change. A night whose snapshot could
    not start (no Graph session, a scope missing) throws the same message with or without the switch; one whose
    snapshot stopped part way says it did not finish, and "Nothing was read tonight" only when it had not read the
    policies. A night that
    read the whole snapshot and found nothing risk-relevant returns normally. Every send goes to the customer's own
    services; see ca-notifications.ps1.
.EXAMPLE
    Connect-MgGraph -Identity -NoWelcome
    ./ca-snapshot-cycle.ps1 -OutRoot /mnt/snapshots -TeamsWebhookUrl $env:TEAMS_WEBHOOK -FailOnRiskRelevantChange
.EXAMPLE
    ./ca-snapshot-cycle.ps1 -OutRoot ~/tenantkeep/evidence -EmailTo secops@contoso.example -EmailFrom ca-monitor@contoso.example

    Emails through Graph as ca-monitor@contoso.example when a risk-relevant change appears. The identity needs Mail.Send.
.EXAMPLE
    ./ca-snapshot-cycle.ps1 -OutRoot ~/tenantkeep/evidence -EmailTo secops@contoso.example -EmailFrom ca-monitor@contoso.example -EmailMethod Smtp -SmtpServer smtp.contoso.example -SmtpCredential $cred -EmailAlways

    Daily digest through the customer's SMTP relay, sent even when nothing is risk-relevant.
#>
[CmdletBinding()]
param(
    [string] $OutRoot = (Join-Path $HOME 'tenantkeep' 'evidence'),
    [string] $Brand,
    [string[]] $BreakGlass,
    [string] $NamePattern,
    [string] $Baseline = 'standard',
    [Alias('Profile')] [string] $ProfilePath,
    [string] $Exceptions,
    [switch] $IncludeMembers,
    [string] $TeamsWebhookUrl,
    [string[]] $EmailTo,
    [string] $EmailFrom,
    [ValidateSet('Graph', 'Smtp')] [string] $EmailMethod = 'Graph',
    [string] $SmtpServer,
    [int] $SmtpPort = 587,
    [pscredential] $SmtpCredential,
    [bool] $SmtpUseTls = $true,
    [switch] $EmailAlways,
    [ValidateRange(0, 10000)] [int] $KeepRuns = 0,
    [switch] $FailOnRiskRelevantChange
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if (-not (Get-Module -Name TenantKeep.Posture)) { Import-Module TenantKeep.Posture -ErrorAction Stop }
. (Join-Path $PSScriptRoot 'ca-notifications.ps1')
if ($EmailTo -and -not $EmailFrom) { throw '-EmailFrom is required with -EmailTo.' }

$optional = @{}
if ($Brand) { $optional.Brand = $Brand }
$checkInputs = @{ Baseline = $Baseline }
if ($ProfilePath) { $checkInputs.ProfilePath = $ProfilePath }
if ($Exceptions) { $checkInputs.Exceptions = $Exceptions }

# The seven files of a snapshot (spec 5.1). Export-PostureCaSnapshot writes no file for a read that failed, so a
# folder without all seven could not read the tenant: it is not compared, and no later run is compared with it.
$snapshotFiles = 'policies', 'named-locations', 'auth-strengths', 'auth-context', 'resolved-names', 'group-scope', 'metadata'
$missingFrom = { param([string] $Folder) @($snapshotFiles | Where-Object { -not (Test-Path -LiteralPath (Join-Path $Folder "$_.json") -PathType Leaf) } | ForEach-Object { "$_.json" }) }
# The client's name from brand.json when it has one, else the tenant id. A brand file may name only who prepared it.
$tenantLabelFor = {
    param([string] $TenantId)
    $tenantLabel = $TenantId
    if ($Brand) {
        $brandData = Get-Content -Raw -LiteralPath $Brand | ConvertFrom-Json -AsHashtable
        $client = $(if ($brandData -is [System.Collections.IDictionary]) { $brandData['client'] } else { $null })
        if ($client -is [System.Collections.IDictionary] -and $client['name']) { $tenantLabel = [string]$client['name'] }
    }
    $tenantLabel
}

# 1. Snapshot. One that cannot start (the sign-in failed, so there is no Graph session, or a scope is missing) reads
#    nothing and writes no folder. One that stops part way has a folder with what it read, and is never compared
#    either: it lacks a file the comparison needs. The job says which, and nothing is compared.
$foldersBefore = @(Get-ChildItem -Path $OutRoot -Directory -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
try { $snapshot = Export-PostureCaSnapshot -OutRoot $OutRoot -IncludeMembers:$IncludeMembers -PassThru }
catch {
    $why = (([string]$_.Exception.Message) -replace '\s*[\r\n]+\s*', ' ').Trim().TrimEnd('.')
    $started = @(Get-ChildItem -Path $OutRoot -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^\d{8}-\d{4}-ca$' -and $_.Name -notin $foldersBefore } | Sort-Object Name | Select-Object -Last 1)
    if ($started.Count -eq 0) { throw "Nothing was read tonight: the Conditional Access snapshot did not start ($why), so there is no new snapshot to compare." }
    if (-not (Test-Path -LiteralPath (Join-Path $started[0].FullName 'policies.json') -PathType Leaf)) { throw "Nothing was read tonight: the Conditional Access snapshot did not finish ($why), so there is no new snapshot to compare. What it wrote is in $($started[0].FullName)." }
    throw "The Conditional Access snapshot did not finish ($why), so nothing was compared and whether anything changed is unknown. What it read is in $($started[0].FullName)."
}
$newFolder = $snapshot.Folder
$notRead = @(& $missingFrom $newFolder)
$unread = $notRead.Count -gt 0
if ($unread) { Write-Warning "Snapshot: $newFolder could not be read whole ($($notRead -join ', ') missing, $($snapshot.Errors) $(if ($snapshot.Errors -eq 1) { 'error' } else { 'errors' })). Nothing is compared; errors.txt there says why." }
else { Write-Information "Snapshot: $newFolder ($($snapshot.PolicyCount) $(if ($snapshot.PolicyCount -eq 1) { 'policy' } else { 'policies' }), $($snapshot.Errors) $(if ($snapshot.Errors -eq 1) { 'error' } else { 'errors' }))" -InformationAction Continue }

# 2. Document, for a whole snapshot. The checks run either way: on a snapshot with a file missing they are not evaluated, and say why.
$documents = @()
if (-not $unread) {
    $docParams = @{ Snapshot = $newFolder } + $optional + $checkInputs
    if ($NamePattern) { $docParams.NamePattern = $NamePattern }
    $documents = @(New-PostureCaDocument @docParams)
}
$checks = Invoke-PostureChecks -Evidence $newFolder -Domain ca @checkInputs -PassThru
Write-Information "Checks: pass $($checks.counts.pass), fail $($checks.counts.fail), not evaluated $($checks.counts.notEvaluated)" -InformationAction Continue

# 3. Compare with the previous run that read the whole snapshot
$previous = Get-ChildItem -Path $OutRoot -Directory |
    Where-Object { $_.Name -match '^\d{8}-\d{4}-ca$' -and $_.FullName -ne $newFolder -and @(& $missingFrom $_.FullName).Count -eq 0 } |
    Sort-Object Name |
    Select-Object -Last 1
$comparison = $null
if ($unread) {
    Write-Information "Nothing compared: this snapshot could not be read whole. $(if ($previous) { "The next run that reads the whole snapshot is compared with $($previous.Name)." } else { 'There is no earlier whole snapshot to compare with yet.' })" -InformationAction Continue
}
elseif ($previous) {
    $cmpParams = @{ Before = $previous.FullName; After = $newFolder; PassThru = $true } + $optional
    if ($BreakGlass) { $cmpParams.BreakGlass = $BreakGlass }
    $comparison = Compare-PostureCaSnapshot @cmpParams
    $riskCount = Get-CaRiskCount -Comparison $comparison
    Write-Information "Compared with $($previous.Name): $(if ($null -eq $riskCount) { 'the comparison did not say how many risk-relevant changes it found' } else { "$riskCount risk-relevant $(if ($riskCount -eq 1) { 'change' } else { 'changes' })" })" -InformationAction Continue
}
else {
    Write-Information 'No earlier whole snapshot under OutRoot; nothing to compare. The next run will diff against this one.' -InformationAction Continue
}

# 4. Notify
$notified = @()
if ($unread) {
    # Whatever the settings for changes: nothing was compared, so a quiet run would read as a night with no changes.
    $metaPath = Join-Path $newFolder 'metadata.json'
    $tenantId = $(if (Test-Path -LiteralPath $metaPath) { [string](Get-Content -Raw -LiteralPath $metaPath | ConvertFrom-Json -AsHashtable)['tenantId'] } else { '' })
    $noticeParams = @{ NotRead = $notRead; SnapshotName = (Split-Path $newFolder -Leaf); TenantLabel = (& $tenantLabelFor $tenantId) }
    if ($previous) { $noticeParams.PreviousName = $previous.Name }
    $notice = Get-CaReadFailureNotificationContent @noticeParams
    if ($TeamsWebhookUrl) {
        Send-CaTeamsNotice -WebhookUrl $TeamsWebhookUrl -Title $notice.Title -Text $notice.Text
        $notified += 'teams'
        Write-Information 'Posted to Teams that the snapshot could not be read.' -InformationAction Continue
    }
    if ($EmailTo) {
        $mailParams = @{ To = $EmailTo; From = $EmailFrom; Subject = $notice.Subject; HtmlBody = $notice.Body; Method = $EmailMethod; SmtpUseTls = $SmtpUseTls; SmtpPort = $SmtpPort }
        if ($SmtpServer) { $mailParams.SmtpServer = $SmtpServer }
        if ($SmtpCredential) { $mailParams.SmtpCredential = $SmtpCredential }
        Send-CaChangeEmail @mailParams
        $notified += "email:$($EmailMethod.ToLowerInvariant())"
        Write-Information "Emailed $($EmailTo -join ', ') through $EmailMethod that the snapshot could not be read." -InformationAction Continue
    }
}
elseif ($comparison) {
    # A count the comparison did not give is not taken for none: the notice goes out and says it could not tell.
    $risky = $comparison.HasRiskRelevantChanges -or $null -eq (Get-CaRiskCount -Comparison $comparison)
    $beforeName = $previous.Name
    $afterName = Split-Path $newFolder -Leaf
    if ($risky -and $TeamsWebhookUrl) {
        Send-CaTeamsCard -WebhookUrl $TeamsWebhookUrl -Comparison $comparison -BeforeName $beforeName -AfterName $afterName
        $notified += 'teams'
        Write-Information 'Posted the risk-relevant changes to Teams.' -InformationAction Continue
    }
    if ($EmailTo -and ($risky -or $EmailAlways)) {
        $tenantLabel = & $tenantLabelFor ([string]$comparison.Diff.after.tenantId)
        $content = Get-CaChangeNotificationContent -Comparison $comparison -BeforeName $beforeName -AfterName $afterName -TenantLabel $tenantLabel
        $html = @($comparison.Files | Where-Object { $_ -like '*.html' })
        $mailParams = @{ To = $EmailTo; From = $EmailFrom; Subject = $content.Subject; HtmlBody = $content.Body; AttachmentPath = $html; Method = $EmailMethod; SmtpUseTls = $SmtpUseTls; SmtpPort = $SmtpPort }
        if ($SmtpServer) { $mailParams.SmtpServer = $SmtpServer }
        if ($SmtpCredential) { $mailParams.SmtpCredential = $SmtpCredential }
        Send-CaChangeEmail @mailParams
        $notified += "email:$($EmailMethod.ToLowerInvariant())"
        Write-Information "Emailed $($EmailTo -join ', ') through $EmailMethod." -InformationAction Continue
    }
}

# 5. Prune. While this run could not read the whole snapshot, the last run that did stays, beyond -KeepRuns if need
#    be: the next run is compared with it, and the notice said so.
$pruned = @()
if ($KeepRuns -gt 0) {
    # @( ) around the whole pipeline: a first run finds one run, a scalar, and strict mode has no .Count on that.
    $runs = @(Get-ChildItem -Path $OutRoot -Directory | Where-Object { $_.Name -match '^\d{8}-\d{4}-ca$' } | Sort-Object Name)
    $excess = $runs.Count - $KeepRuns
    if ($excess -gt 0) {
        foreach ($old in ($runs | Select-Object -First $excess)) {
            if ($unread -and $previous -and $old.FullName -eq $previous.FullName) { continue }
            Remove-Item -LiteralPath $old.FullName -Recurse -Force
            $pruned += $old.Name
        }
    }
}

# A snapshot that could not be read whole was not compared, and a comparison that did not say how many risk-relevant
# changes it found gave no count: in both, whether anything risk-relevant changed is unknown (null), never false.
$result = [pscustomobject]@{
    Snapshot               = $newFolder
    Previous               = $(if ($previous) { $previous.FullName } else { $null })
    NotRead                = $notRead
    Documents              = $documents
    Checks                 = (Join-Path $newFolder 'checks.json')
    CheckCounts            = $checks.counts
    ChangeReports          = $(if ($comparison) { $comparison.Files } else { @() })
    RiskRelevantCount      = $(if ($comparison) { $riskCount } elseif ($unread) { $null } else { 0 })
    HasRiskRelevantChanges = $(if ($unread -or ($comparison -and $null -eq $riskCount)) { $null } else { [bool]($comparison -and $comparison.HasRiskRelevantChanges) })
    Notified               = $notified
    Pruned                 = $pruned
}
# Nothing compared is never a risk-relevant change: its own message, and the same failed job.
if ($FailOnRiskRelevantChange -and $unread) {
    $result | Format-List | Out-String | Write-Information -InformationAction Continue
    if ('policies.json' -in $notRead) { throw "Nothing was read tonight: the Conditional Access policies could not be read ($($notRead -join ', ') missing), so there is no new snapshot to compare. errors.txt in $newFolder says why." }
    throw "The Conditional Access snapshot could not be read whole ($($notRead -join ', ') missing), so nothing was compared and whether anything changed is unknown. errors.txt in $newFolder says why."
}
# A count that was not given fails the job as a change would: a quiet job would read as a night with none.
if ($FailOnRiskRelevantChange -and $comparison -and $null -eq $result.HasRiskRelevantChanges) {
    $result | Format-List | Out-String | Write-Information -InformationAction Continue
    throw "The comparison with $($previous.Name) did not say how many risk-relevant Conditional Access changes it found, so whether anything risk-relevant changed is not known.$(if (@($result.ChangeReports).Count) { " See $($result.ChangeReports -join ', ')" })"
}
if ($FailOnRiskRelevantChange -and $result.HasRiskRelevantChanges) {
    $result | Format-List | Out-String | Write-Information -InformationAction Continue
    throw "$($result.RiskRelevantCount) risk-relevant Conditional Access $(if ($result.RiskRelevantCount -eq 1) { 'change' } else { 'changes' }). See $($result.ChangeReports -join ', ')"
}
return $result
