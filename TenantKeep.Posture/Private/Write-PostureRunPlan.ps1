# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Write-PostureRunPlan {
    <#
    .SYNOPSIS
        Writes run.json in the run folder: the tenant, the client folder, the collectors the run set out to collect
        and the ones it skipped with why. Resume-PostureRun reads it to know what is still owed; a resume appends to
        its history instead of replacing the plan.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)] [string] $Folder,
        [Parameter(Mandatory)] [string] $TenantId,
        [Parameter(Mandatory)] [string] $Client,
        [AllowEmptyCollection()] [string[]] $Collector = @(),
        [System.Collections.IDictionary] $Skipped = @{},
        # Who ran it: the account, its active roles and the role check per domain.
        [System.Collections.IDictionary] $RunAs,
        [switch] $Resume
    )

    $ErrorActionPreference = 'Stop'
    $path = Join-Path (Get-PostureRunLayout -Folder $Folder).logs 'run.json'
    $now = [datetime]::UtcNow.ToString('o')
    $doc = $null
    # The module's reader: the dates already in run.json stay the text they were when it is written back.
    if ($Resume -and (Test-Path -LiteralPath $path)) { try { $doc = ConvertFrom-PostureJson -Json (Get-Content -Raw -LiteralPath $path) -Depth 10 } catch { $doc = $null } }
    if ($doc) {
        $doc['resumes'] = @(@($(if ($doc.Contains('resumes')) { $doc['resumes'] })) + @([ordered]@{ startedUtc = $now; collectors = @($Collector); runAs = $RunAs }) | Where-Object { $_ })
    }
    else {
        $doc = [ordered]@{ tenantId = $TenantId; client = $Client; startedUtc = $now; planned = @($Collector); skipped = [ordered]@{}; runAs = $RunAs; resumes = @() }
        foreach ($k in @($Skipped.Keys)) { $doc['skipped'][[string]$k] = [string]$Skipped[$k] }
    }
    # Folders this session made that could not be made the owner's alone (New-PosturePrivateFolder), each with the
    # reason: the diagnostics zip carries run.json. Absent when there were none.
    $unprotected = @(@($(if ($doc.Contains('unprotectedFolders')) { $doc['unprotectedFolders'] })) + @(Get-PostureFolderProtectionFailure) | Where-Object { $_ } | Select-Object -Unique)
    if ($unprotected.Count -gt 0) { $doc['unprotectedFolders'] = $unprotected }
    if ($PSCmdlet.ShouldProcess($path, 'Write the run plan')) { Save-PostureJsonFile -Path $path -InputObject $doc -Confirm:$false }
}
