#Requires -Version 7.4
# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
<#
.SYNOPSIS
    Azure Automation runbook (PowerShell 7.6 runtime): nightly Conditional Access snapshot and diff with a managed identity.
.DESCRIPTION
    Deployed by deploy/automation/deploy.ps1 (Bicep in deploy/automation/main.bicep). The sandbox disk is wiped
    between jobs, so runs live in a blob container: the newest run that read the whole snapshot is downloaded, the
    cycle runs on local disk, the new run is uploaded, and runs beyond TENANTKEEP_KEEP_RUNS are deleted from the
    container. A run whose snapshot could not be read whole fails the job after it is uploaded.

    Identity: the account's system-assigned managed identity, with Storage Blob Data Contributor on the storage
    account (Bicep) and the Graph application roles from Grant-ManagedIdentityGraphRole.ps1.

    Variables: TENANTKEEP_CONTAINER_URL, TENANTKEEP_KEEP_RUNS, TEAMS_WEBHOOK (encrypted), EMAIL_TO, EMAIL_FROM, BREAK_GLASS.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Select-CaPreviousRun {
    <#
    .SYNOPSIS
        The newest '<stamp>-ca' run among the container's blob names that holds a whole snapshot, or nothing.
    .DESCRIPTION
        Export-PostureCaSnapshot writes no file for a read that failed, so a run with one of the seven files missing
        could not read the tenant. ca-snapshot-cycle.ps1 compares nothing for such a run, and it is never the one
        downloaded for the next run to compare with: the changes since the last whole snapshot are still reported.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [AllowEmptyCollection()] [string[]] $BlobName)

    $snapshotFiles = 'policies', 'named-locations', 'auth-strengths', 'auth-context', 'resolved-names', 'group-scope', 'metadata'
    $present = [System.Collections.Generic.HashSet[string]]::new([string[]]@($BlobName))
    $runs = @($BlobName | ForEach-Object { ($_ -split '/')[0] } | Where-Object { $_ -match '^\d{8}-\d{4}-ca$' } | Sort-Object -Unique)
    @($runs | Where-Object { $run = $_; @($snapshotFiles | Where-Object { -not $present.Contains("$run/$_.json") }).Count -eq 0 }) | Select-Object -Last 1
}

function Get-CaResultNotRead {
    <#
    .SYNOPSIS
        The snapshot files the cycle's result names as missing. A cycle script from before 0.4.1 returns no NotRead,
        and strict mode stops at a property that is not there: none, then.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([object] $Result)

    if ($null -eq $Result -or -not $Result.PSObject.Properties['NotRead']) { return }
    @($Result.NotRead | Where-Object { $_ } | ForEach-Object { [string]$_ })
}

function Get-CaNotReadMessage {
    <#
    .SYNOPSIS
        Why the job fails when the snapshot could not be read whole. A night that could not read the policies read
        nothing to compare, and says so in words of its own: it is never reported as a risk-relevant change. Nor is
        a night whose sign-in to Graph failed (-SignInFailed, with Graph's own error), which read nothing at all.
    #>
    [CmdletBinding(DefaultParameterSetName = 'NotRead')]
    [OutputType([string])]
    param(
        [Parameter(Mandatory, ParameterSetName = 'NotRead')] [string[]] $NotRead,
        [Parameter(Mandatory, ParameterSetName = 'NotRead')] [string] $Where,
        [Parameter(Mandatory, ParameterSetName = 'SignIn')] [string] $SignInFailed
    )

    if ($PSCmdlet.ParameterSetName -eq 'SignIn') {
        return "Nothing was read tonight: the sign-in to Microsoft Graph failed ($((($SignInFailed -replace '\s*[\r\n]+\s*', ' ').Trim()).TrimEnd('.'))), so there is no new snapshot to compare."
    }
    if ('policies.json' -in $NotRead) { return "Nothing was read tonight: the Conditional Access policies could not be read ($($NotRead -join ', ') missing), so there is no new snapshot to compare. Uploaded to $Where; errors.txt there says why." }
    "The Conditional Access snapshot could not be read whole ($($NotRead -join ', ') missing), so nothing was compared. Uploaded to $Where; errors.txt there says why."
}

function Select-CaRunToPrune {
    <#
    .SYNOPSIS
        The runs to delete from the container: the oldest beyond -KeepRuns.
    .DESCRIPTION
        While this job's run is not a whole snapshot, or the cycle failed, the run downloaded for it (-Latest) stays,
        beyond the count if need be: the next job downloads it to compare with, and the notice said so.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [string[]] $RunName,
        [int] $KeepRuns,
        [string] $Latest,
        [object] $Result
    )

    if ($KeepRuns -le 0) { return }
    $runs = @($RunName | Sort-Object -Unique)
    $spare = $(if ($Latest -and ($null -eq $Result -or @(Get-CaResultNotRead -Result $Result).Count -gt 0)) { $Latest } else { '' })
    @($runs | Select-Object -First ([Math]::Max(0, $runs.Count - $KeepRuns)) | Where-Object { $_ -ne $spare })
}

function Get-CaRiskMessage {
    <#
    .SYNOPSIS
        Why the job fails on a night that was compared: the risk-relevant changes it found, or that the comparison did
        not say how many it found. Nothing for a night with none, for a night that was not compared (Get-CaNotReadMessage
        says why), and for a result without HasRiskRelevantChanges.
    .DESCRIPTION
        The cycle's HasRiskRelevantChanges is $null when the count is not known, and a count that was not read is never
        taken for none: the job fails, as it does on a change, so the alert on a failed job fires.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [object] $Result,
        [Parameter(Mandatory)] [string] $Where
    )

    if ($null -eq $Result -or -not $Result.PSObject.Properties['HasRiskRelevantChanges'] -or @(Get-CaResultNotRead -Result $Result).Count -gt 0) { return }
    $has = $Result.HasRiskRelevantChanges
    if ($has -is [bool] -and -not $has) { return }
    $count = $(if ($Result.PSObject.Properties['RiskRelevantCount']) { $Result.RiskRelevantCount } else { $null })
    if ($null -eq $has -or $null -eq $count) { return "The comparison did not say how many risk-relevant Conditional Access changes it found, so whether anything risk-relevant changed is not known. Report uploaded to $Where" }
    "$count risk-relevant Conditional Access $(if ($count -eq 1) { 'change' } else { 'changes' }). Report uploaded to $Where"
}

# Everything below runs inside one try so a failure reports where it happened: Automation only surfaces the message.
try {
    Write-Output "step: read variables (PowerShell $($PSVersionTable.PSVersion))"
    $getVar = { param([string] $Name) try { [string](Get-AutomationVariable -Name $Name) } catch { '' } }
    $containerUrl = (& $getVar 'TENANTKEEP_CONTAINER_URL').Trim('"')
    if (-not $containerUrl) { throw 'Automation variable TENANTKEEP_CONTAINER_URL is not set.' }
    $keepRuns = [int]((& $getVar 'TENANTKEEP_KEEP_RUNS') -replace '[^0-9]', '0')
    $webhook = (& $getVar 'TEAMS_WEBHOOK').Trim('"')
    $emailTo = @(((& $getVar 'EMAIL_TO').Trim('"')) -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $emailFrom = (& $getVar 'EMAIL_FROM').Trim('"')
    $breakGlass = @(((& $getVar 'BREAK_GLASS').Trim('"')) -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })

    $uri = [uri]$containerUrl
    $accountName = $uri.Host.Split('.')[0]
    $containerName = $uri.AbsolutePath.Trim('/')

    Write-Output "step: sign in (account $accountName, container $containerName)"
    $null = Connect-AzAccount -Identity
    # A sign-in that fails reads nothing: the job fails with the same words as any night that read nothing, and
    # Graph's own error in brackets.
    try { Connect-MgGraph -Identity -NoWelcome }
    catch { throw (Get-CaNotReadMessage -SignInFailed ([string]$_.Exception.Message)) }
    Write-Output "step: import module"
    Import-Module TenantKeep.Posture
    Write-Output "module $((Get-Module TenantKeep.Posture).Version) from $((Get-Module TenantKeep.Posture).Path)"
    $storage = New-AzStorageContext -StorageAccountName $accountName -UseConnectedAccount

    $work = Join-Path ([System.IO.Path]::GetTempPath()) 'tenantkeep-ca'
    if (Test-Path $work) { Remove-Item -LiteralPath $work -Recurse -Force }
    # Made by the module's own helper, so the work folder is the job account's alone, as on an admin's machine
    # (docs/evidence-handling.md). The previous snapshot and every snapshot the cycle writes sit inside it.
    $null = & (Get-Module TenantKeep.Posture) { param($p) New-PosturePrivateFolder -Path $p -Confirm:$false } @($work)

    # Previous run: the newest '<stamp>-ca/' prefix in the container that holds a whole snapshot.
    Write-Output 'step: list previous runs'
    $blobs = @(Get-AzStorageBlob -Container $containerName -Context $storage)
    $runNames = @($blobs | ForEach-Object { ($_.Name -split '/')[0] } | Where-Object { $_ -match '^\d{8}-\d{4}-ca$' } | Sort-Object -Unique)
    $latest = Select-CaPreviousRun -BlobName @($blobs | ForEach-Object { [string]$_.Name })
    if ($latest) {
        $target = Join-Path $work $latest
        New-Item -ItemType Directory -Path $target -Force | Out-Null
        foreach ($b in ($blobs | Where-Object { $_.Name -like "$latest/*" })) {
            $null = Get-AzStorageBlobContent -Blob $b.Name -Container $containerName -Context $storage -Destination (Join-Path $target (Split-Path $b.Name -Leaf)) -Force
        }
        Write-Output "Downloaded previous run $latest"
    }

    $cycle = Join-Path (Split-Path (Get-Module TenantKeep.Posture).Path) 'schedules' 'ca-snapshot-cycle.ps1'
    if (-not (Test-Path $cycle)) { $cycle = Join-Path $PSScriptRoot 'ca-snapshot-cycle.ps1' }

    $params = @{ OutRoot = $work; KeepRuns = 0 }
    if ($webhook) { $params.TeamsWebhookUrl = $webhook }
    if ($breakGlass.Count -gt 0) { $params.BreakGlass = $breakGlass }
    if ($emailTo.Count -gt 0 -and $emailFrom) { $params.EmailTo = $emailTo; $params.EmailFrom = $emailFrom }

    Write-Output "step: run cycle $cycle"
    $result = $null
    $failure = $null
    try { $result = & $cycle @params }
    catch { $failure = $_; Write-Output "cycle failed: $($_.Exception.Message)`n$($_.ScriptStackTrace)" }

    # Upload whatever the cycle produced, even on failure, so the evidence survives.
    foreach ($folder in (Get-ChildItem -Path $work -Directory | Where-Object { $_.Name -match '^\d{8}-\d{4}-ca$' -and $_.Name -notin $runNames })) {
        foreach ($f in (Get-ChildItem -Path $folder.FullName -File)) {
            $null = Set-AzStorageBlobContent -File $f.FullName -Container $containerName -Blob "$($folder.Name)/$($f.Name)" -Context $storage -Force
        }
        Write-Output "Uploaded run $($folder.Name)"
    }

    $notRead = @(Get-CaResultNotRead -Result $result)
    if ($keepRuns -gt 0) {
        # @( ) around the whole pipeline: Sort-Object -Unique hands back a scalar for a single run, and strict mode has no .Count on that.
        $all = @(@($runNames) + @(Get-ChildItem -Path $work -Directory | Where-Object { $_.Name -match '^\d{8}-\d{4}-ca$' } | ForEach-Object { $_.Name }) | Sort-Object -Unique)
        foreach ($old in @(Select-CaRunToPrune -RunName $all -KeepRuns $keepRuns -Latest $latest -Result $result)) {
            foreach ($b in ($blobs | Where-Object { $_.Name -like "$old/*" })) { Remove-AzStorageBlob -Blob $b.Name -Container $containerName -Context $storage -Force }
            Write-Output "Pruned run $old"
        }
    }

    if ($failure) { throw $failure }
    # Not compared, so the job fails and the alert on a failed job fires: a quiet job would read as a night with no changes.
    if ($notRead.Count -gt 0) {
        throw (Get-CaNotReadMessage -NotRead $notRead -Where "$containerName/$(Split-Path $result.Snapshot -Leaf)/")
    }
    # Risk-relevant changes, or a count the comparison did not give (HasRiskRelevantChanges $null), fail the job too.
    $riskMessage = Get-CaRiskMessage -Result $result -Where "$containerName/$(if ($result) { Split-Path $result.Snapshot -Leaf })/ca-changes.html"
    if ($riskMessage) { throw $riskMessage }
    $result
}
catch {
    Write-Error "Runbook failed: $($_.Exception.Message)`nat $($_.InvocationInfo.ScriptLineNumber): $($_.InvocationInfo.Line.Trim())`n$($_.ScriptStackTrace)" -ErrorAction Continue
    throw
}
