# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
# Steps not attempted in this process because their sign-in had ended; the collection counts them per domain.
$script:PostureStepsSkipped = 0
# How each step ended in this process, by "<collector>|<label>": done (or kept), failed, skipped, or unreached (this
# sign-in could not reach it and an earlier read stands). -DependsOn reads it: only done counts.
$script:PostureStepOutcome = @{}

function ConvertTo-PostureSignInModeError {
    <#
    .SYNOPSIS
        The error a step throws when the run's sign-in cannot reach a source at all, before anything is read: the
        exception carries Data.SignInMode = $true.
    .DESCRIPTION
        Such a failure says how the run signed in, not what the tenant holds. Invoke-PostureStep reads the marker
        (Test-PostureSignInModeError), never the message: when the same run read the step earlier, that read stands.
        Use it only where the sign-in mode is the whole reason, never for a refusal (403), which can mean a
        permission was taken away, nor after the step has written anything.
    .PARAMETER Message
        What the step says, in words, with how a run does read it.
    #>
    [CmdletBinding()]
    [OutputType([System.Exception])]
    param([Parameter(Mandatory)] [string] $Message)

    $exception = [System.InvalidOperationException]::new($Message)
    $exception.Data['SignInMode'] = $true
    return $exception
}

function Test-PostureSignInModeError {
    <#
    .SYNOPSIS
        Whether a step's error is one ConvertTo-PostureSignInModeError made: the exception, or one it is wrapped in.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)] [AllowNull()] [System.Management.Automation.ErrorRecord] $ErrorRecord)

    if (-not $ErrorRecord) { return $false }
    for ($e = $ErrorRecord.Exception; $e; $e = $e.InnerException) {
        if ($e.Data.Contains('SignInMode') -and $e.Data['SignInMode'] -eq $true) { return $true }
    }
    return $false
}

function Invoke-PostureStep {
    <#
    .SYNOPSIS
        Runs one collection step. A failure is logged to errors.txt in the run folder, and to errors.jsonl with its
        cause and the role it needs (requirements.json), and the run continues.
    .DESCRIPTION
        Mirrors Invoke-Step from the audit plan's Appendix A. Permission errors on one endpoint must not abort a
        whole snapshot. Returns the step's output; on failure it returns nothing, so callers wrap the call in @().

        With -KeepDone, a step that already finished in this run is not run again when the run is resumed: the
        long lists (users, devices, mailboxes, sites) are hours of reading, and a run that stopped after them, or
        that is collected again for one small step that was refused, should not pay for them twice.
        Get-PostureKeptStep says when a result can be kept. -WhenKept is then called with the record of what the
        step wrote, to put back what later steps need from it; if it throws, the step runs after all.

        A step that writes a file and then fails leaves the file: it is what the step could read. The journal has the
        file under the step's attempt and the attempt's failure after it, and Get-PosturePartialEvidence names it as
        read in part, with the step's message.

        A step that fails with ConvertTo-PostureSignInModeError's marker (the run's sign-in cannot reach the source
        at all) and wrote nothing, in a run whose journal holds a read of it whose files are as they were written
        (Get-PostureEarlierRead), records no failure: the journal says "unreached" with when the kept read was
        made, and that read stays current. Any other failure supersedes an earlier read.
    .PARAMETER KeepKey
        What the step's result depends on besides the tenant (who holds a role, how many days count as stale). A
        result recorded under another key is not kept.
    .PARAMETER DependsOn
        The earlier steps of the same collector whose result this step reads, each with the sentence that says what
        is missing when it did not finish: @{ 'Azure subscriptions' = 'the subscription list was not read' }. When
        any of them failed, or was not attempted itself, in this collection, this step is not attempted either: it
        sends no request and writes nothing, and the journal records it as skipped with "Not attempted: the
        subscription list was not read." Built on a read that failed, the step would write what it found in nothing
        (no subscriptions, no policies) as if that were the tenant's answer.
    #>
    [CmdletBinding()]
    [System.Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'One line that says a list was kept from earlier in the run, a user-facing CLI convention.')]
    param(
        [Parameter(Mandatory)] [string] $Label,
        [Parameter(Mandatory)] [string] $Folder,
        [Parameter(Mandatory)] [scriptblock] $Script,
        [switch] $KeepDone,
        [string] $KeepKey = '',
        [scriptblock] $WhenKept,
        [System.Collections.IDictionary] $DependsOn
    )

    $ErrorActionPreference = 'Stop'
    Step-PostureProgress -Label $Label
    $script:PostureLastCall = ''
    $outcomeKey = "$([string]$script:PostureCurrentCollector)|$Label"

    if ($KeepDone) {
        $keptStep = Get-PostureKeptStep -Folder $Folder -Label $Label -Key $KeepKey
        if ($keptStep) {
            try {
                if ($WhenKept) { $null = & $WhenKept $keptStep }
                Write-PostureJournal -Folder $Folder -Entry @{ kind = 'step'; state = 'kept'; collector = [string]$script:PostureCurrentCollector; step = $Label; readUtc = $keptStep.doneUtc.ToString('o') }
                Write-Host ('{0,-42} kept, read {1} UTC' -f $Label, $keptStep.doneUtc.ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture))
                $script:PostureStepOutcome[$outcomeKey] = 'done'
                return
            }
            catch { Write-Verbose "$Label could not be kept ($($_.Exception.Message)); reading it again." }
        }
    }

    # The sign-in this collector depends on has ended and could not be renewed (Restore-PostureSignIn): the step is
    # not attempted. No request is sent and no failure is written for it; the collection writes one line for the
    # domain, with how many steps were left. A step kept from earlier in the run, above, needs no sign-in.
    if (Get-PostureEndedSignIn) {
        Write-PostureJournal -Folder $Folder -Entry @{ kind = 'step'; state = 'skipped'; collector = [string]$script:PostureCurrentCollector; step = $Label; cause = 'token' }
        $script:PostureStepsSkipped++
        $script:PostureStepOutcome[$outcomeKey] = 'skipped'
        return
    }

    # A step whose input is the result of an earlier step that did not finish is not attempted. Its own failure
    # is not written: the earlier step's is, and collecting that again collects this one.
    if ($DependsOn) {
        $notRead = @(foreach ($k in $DependsOn.get_Keys()) { if ($script:PostureStepOutcome["$([string]$script:PostureCurrentCollector)|$k"] -ne 'done') { ([string]$DependsOn[$k]).TrimEnd('.') } })
        if ($notRead.Count -gt 0) {
            $message = "Not attempted: $($notRead -join '; ')."
            Write-Verbose "$Label $message"
            Write-PostureJournal -Folder $Folder -Entry @{ kind = 'step'; state = 'skipped'; collector = [string]$script:PostureCurrentCollector; step = $Label; cause = 'dependency'; message = $message }
            $script:PostureStepOutcome[$outcomeKey] = 'skipped'
            return
        }
    }

    # The journal: started, then done or failed. Files the step writes are recorded under its label, and the label
    # of a step that runs inside another is restored when it ends.
    $outerStep = $script:PostureCurrentStep
    $script:PostureCurrentStep = $Label
    $stepClock = [System.Diagnostics.Stopwatch]::StartNew()
    $filesFrom = $script:PostureStepFiles.Count
    Write-PostureJournal -Folder $Folder -Entry @{ kind = 'step'; state = 'started'; collector = [string]$script:PostureCurrentCollector; step = $Label }
    try {
        $stepOutput = & $Script
        Write-PostureJournal -Folder $Folder -Entry @{ kind = 'step'; state = 'done'; collector = [string]$script:PostureCurrentCollector; step = $Label; seconds = [Math]::Round($stepClock.Elapsed.TotalSeconds, 1); key = $KeepKey }
        $script:PostureStepOutcome[$outcomeKey] = 'done'
        Invoke-PostureStepCompleted -Folder $Folder -Step $Label -State done -From $filesFrom
        $script:PostureCurrentStep = $outerStep
        return $stepOutput
    }
    catch {
        # One line per failure in errors.txt, whatever the exception text contains.
        # A command that names the run's folder is recorded as {run} (errors.jsonl, the journal): the run can be
        # reported on from another folder, under another home folder, and the report fills in the one it is in.
        $message = ConvertTo-PostureUnresolvedCommand -Text (([string]$_.Exception.Message) -replace '\s*[\r\n]+\s*', ' ').Trim() -Folder $Folder
        if ($message.Length -gt 600) {
            # Never inside the home folder, nor between it and the separator after it: what is left is no path the
            # report can write as ~ (ConvertTo-PostureTildePath), and it names the operator's account. The cut moves
            # to where the folder starts. A Windows folder is found with either slash, with backslashes doubled as a
            # message quoting JSON writes them, and in any case.
            $cut = 600
            $homeFolder = ([string](Get-PostureHomeRoot)).TrimEnd('\', '/')
            if ($homeFolder -and $homeFolder -notmatch '^[A-Za-z]:$') {
                $windows = $homeFolder -match '^[A-Za-z]:|\\'
                $spelled = $(if ($windows) { @($homeFolder -split '[\\/]' | ForEach-Object { [regex]::Escape($_) }) -join '(?:\\\\|\\|/)' } else { [regex]::Escape($homeFolder) })
                $options = $(if ($windows) { [System.Text.RegularExpressions.RegexOptions]::IgnoreCase } else { [System.Text.RegularExpressions.RegexOptions]::None })
                foreach ($m in [regex]::Matches($message, $spelled, $options)) {
                    if ($m.Index -lt $cut -and $m.Index + $m.Length -ge $cut) { $cut = $m.Index; break }
                }
            }
            $message = $message.Substring(0, $cut) + '...'
        }
        Write-Verbose "$Label failed at $($_.InvocationInfo.ScriptLineNumber): $($_.InvocationInfo.Line.Trim())`n$($_.ScriptStackTrace)"
        # What is read here, the warning and errors.txt, names the folder.
        $shown = Resolve-PostureResumeCommand -Text $message -Folder $Folder
        # This sign-in cannot reach the source at all, and the attempt read nothing: a read made earlier in this run
        # stands. The attempt says nothing about the tenant, so it writes no failure and leaves that read current;
        # the journal records it, and Run Health says when the kept read was made. A failure without the marker (a
        # permission taken away, a read that failed part way) supersedes the earlier read as before.
        $earlier = $(if (Test-PostureSignInModeError -ErrorRecord $_) { Get-PostureEarlierRead -Folder $Folder -Label $Label })
        if ($earlier) {
            $readAt = $earlier.doneUtc.ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture)
            Write-Warning "$Label was not read again: $shown The read made earlier in this run, at $readAt UTC, is kept."
            Write-PostureJournal -Folder $Folder -Entry @{ kind = 'step'; state = 'unreached'; collector = [string]$script:PostureCurrentCollector; step = $Label; seconds = [Math]::Round($stepClock.Elapsed.TotalSeconds, 1); cause = (Get-PostureFailureCause -Message $message); message = $message; readUtc = $earlier.doneUtc.ToString('o') }
            # Not 'done': this attempt returned nothing, and a step that reads what it returns must not run on nothing.
            $script:PostureStepOutcome[$outcomeKey] = 'unreached'
            Invoke-PostureStepCompleted -Folder $Folder -Step $Label -State done -From $filesFrom
            $script:PostureCurrentStep = $outerStep
            return
        }
        Write-Warning "$Label failed: $shown"
        Invoke-PostureFolderLock -Folder $Folder -Script { Add-Content -Path (Join-Path (Get-PostureRunLayout -Folder $Folder).errors 'errors.txt') -Value "$Label :: $shown" }
        # Where it stopped and the request it was making, for whoever is asked to look (Get-PostureSupportDetail).
        $where = @(([string]$_.ScriptStackTrace) -split "`n" | Where-Object { $_ } | Select-Object -First 4 | ForEach-Object { $_.Trim().Replace([string]$script:ModuleRoot, '<module>') })
        Write-PostureStepFailure -Folder $Folder -Label $Label -Message $message -Where $where -Request ([string]$script:PostureLastCall) -Confirm:$false
        Write-PostureJournal -Folder $Folder -Entry @{ kind = 'step'; state = 'failed'; collector = [string]$script:PostureCurrentCollector; step = $Label; seconds = [Math]::Round($stepClock.Elapsed.TotalSeconds, 1); cause = (Get-PostureFailureCause -Message $message); message = $message }
        $script:PostureStepOutcome[$outcomeKey] = 'failed'
        # What the step wrote before it failed is handed over too: it is this attempt's evidence.
        Invoke-PostureStepCompleted -Folder $Folder -Step $Label -State failed -From $filesFrom
        $script:PostureCurrentStep = $outerStep
        return
    }
}
