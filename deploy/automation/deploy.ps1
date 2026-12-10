#Requires -Version 7.4
# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
<#
.SYNOPSIS
    Deploys the customer-hosted Conditional Access monitor: Bicep infrastructure, module upload, runbook content.
.DESCRIPTION
    Needs an Azure CLI session (az login) with Owner or Contributor plus User Access Administrator on the resource
    group, and the az automation extension. Steps:
      1. Resource group and Bicep deployment (main.bicep).
      2. Stage the module (./build.ps1 -Task Build), zip it, upload to the modules container, import it into the
         account's PowerShell 7.6 runtime through a user-delegation SAS. Dev builds are unsigned; releases are signed.
      3. Import Microsoft.Graph.Authentication from the PowerShell Gallery into the same runtime (and, with
         -IncludePosture, the collectors' modules).
      4. Upload automation-runbook.ps1 as the runbook content and publish it.
      5. Link the schedules.
      6. Wait for every package import to finish, retrying one that fails on Automation's side, and say when a job
         can start. Stops with an error if an import still fails or is still running after -ImportWaitMinutes.
    Then, once, a Global Administrator runs Grant-ManagedIdentityGraphRole.ps1 with the tenant id and the printed
    principal id.
.EXAMPLE
    ./deploy.ps1 -ResourceGroup rg-posture -Location centralus -WhatIf
.EXAMPLE
    ./deploy.ps1 -ResourceGroup rg-posture -Location centralus -EmailTo secops@contoso.example -EmailFrom ca-monitor@contoso.example
#>
[CmdletBinding(SupportsShouldProcess)]
[System.Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Deployment script output is for the console.')]
param(
    [Parameter(Mandatory)] [string] $ResourceGroup,
    [string] $Location = 'centralus',
    [string] $BaseName = 'tenantkeep',
    [ValidateSet('dev', 'test', 'prod')] [string] $EnvName = 'dev',
    [string] $ScheduleTimeUtc = '02:15',
    [int] $KeepRuns = 90,
    [string] $TeamsWebhookUrl,
    [string[]] $EmailTo,
    [string] $EmailFrom,
    [string[]] $BreakGlass,
    [string] $GraphAuthenticationVersion = '2.39.0',
    [switch] $SkipModuleImport,

    # Monthly full posture cycle (second runbook). Needs the collectors' modules in the runtime environment and the
    # posture roles from Grant-ManagedIdentityGraphRole.ps1 -IncludePosture.
    [switch] $IncludePosture,
    [string] $Organization,
    [string] $SharePointAdminUrl,
    # The scheduled run also reads the Power BI tenant settings. No role is granted for it: the identity joins a
    # security group (Grant-ManagedIdentityGraphRole.ps1 -IncludePowerBI) and a Fabric administrator names that group
    # in the tenant setting "Service principals can access read-only admin APIs". Power Platform is not read on a schedule.
    [switch] $IncludePowerBI,
    [ValidateRange(1, 28)] [int] $PostureDayOfMonth = 1,
    [string] $PostureTimeUtc = '03:00',
    [int] $PostureKeepRuns = 24,
    [string] $ClientFolder,
    # Only with the SharePoint admin read (Grant-ManagedIdentityGraphRole.ps1 -IncludeSharePointAdminRead, which grants
    # Sites.FullControl.All): leave -SharePointAdminUrl out and the scheduled run reads the SharePoint tenant settings
    # through Graph and nothing else of SharePoint.

    # A large tenant (docs/scheduling.md has the size) runs the posture runbook on a Hybrid Runbook Worker, which has
    # neither the sandbox's three hours nor its memory and disk. -HybridWorkerGroup names a worker group that already
    # exists in the Automation account; the monthly schedule then starts the runbook there. -HybridWorkerPrincipalId is
    # the object id of the identity the worker machine signs in as: it gets the storage and vault roles here, and the
    # tenant roles from Grant-ManagedIdentityGraphRole.ps1 -TenantId <tenant id> -PrincipalId <that id>.
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$')] [string] $HybridWorkerGroup,
    [ValidatePattern('^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')] [string] $HybridWorkerPrincipalId,
    # The versions the module is tested with (Get-PostureRequirement)
    [string] $ExchangeOnlineManagementVersion = '3.10.1',
    [string] $PnPPowerShellVersion = '3.2.0',
    [string] $MicrosoftTeamsVersion = '7.9.0',
    # How long to wait for Automation to finish the package imports before giving up.
    [ValidateRange(1, 120)] [int] $ImportWaitMinutes = 20,

    # Sign the staged module's integrity manifest through Key Vault so the report reads "Signed release" instead of "Development build".
    [string] $IntegrityVaultName,
    [string] $IntegrityKeyName = 'kainor-2026-10'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..' '..')).Path

function Invoke-Az {
    # Plain function on purpose: an advanced function would bind az flags such as -o and -g as its own parameters.
    # az writes its warnings and notices to the error stream ("A new Bicep release is available", a preview warning).
    # They are shown, and kept out of what is returned, so a caller that parses the output gets the output alone.
    $all = & az @args 2>&1
    $code = $LASTEXITCODE
    $notes = @($all | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] } | ForEach-Object { [string]$_ })
    $out = @($all | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] })
    if ($code -ne 0) { throw "az $($args -join ' ') failed: $((@($notes) + @($out)) -join "`n")" }
    foreach ($note in $notes) { if ($note.Trim()) { Write-Host $note } }
    return $out
}
function Format-UtcTime {
    # A time az gave back, for the console: ISO 8601 in UTC. az is taken to return ISO 8601 text here (verify: not
    # seen live), which ConvertFrom-Json turns into a DateTime, which a string writes in the invariant culture's US
    # order ("12/10/2027 01:02:03"), and one with an offset in this machine's zone. Anything else is written as it came.
    param($Value)
    if ($Value -is [System.DateTimeOffset]) { $Value = $Value.UtcDateTime }
    if ($Value -is [datetime]) {
        $utc = $(if ($Value.Kind -eq [System.DateTimeKind]::Local) { $Value.ToUniversalTime() } else { [datetime]::SpecifyKind($Value, [System.DateTimeKind]::Utc) })
        return $utc.ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture)
    }
    [string]$Value
}

$account = Invoke-Az account show -o json | ConvertFrom-Json
Write-Host "Subscription $($account.name) ($($account.id)), tenant $($account.tenantId), user $($account.user.name)"

# 1. Infrastructure
if ($PSCmdlet.ShouldProcess($ResourceGroup, "Create resource group in $Location")) {
    $null = Invoke-Az group create -n $ResourceGroup -l $Location -o none
}
$paramArgs = @("baseName=$BaseName", "envName=$EnvName", "scheduleTimeUtc=$ScheduleTimeUtc", "keepRuns=$KeepRuns",
    "emailTo=$(($EmailTo | ForEach-Object { $_ }) -join ',')", "emailFrom=$EmailFrom", "breakGlass=$(($BreakGlass | ForEach-Object { $_ }) -join ',')",
    "teamsWebhookUrl=$TeamsWebhookUrl",
    "includePosture=$($IncludePosture.IsPresent.ToString().ToLowerInvariant())", "postureDayOfMonth=$PostureDayOfMonth", "postureTimeUtc=$PostureTimeUtc", "postureKeepRuns=$PostureKeepRuns",
    "organization=$Organization", "sharePointAdminUrl=$SharePointAdminUrl", "includePowerBi=$(($IncludePosture -and $IncludePowerBI).ToString().ToLowerInvariant())", "workerPrincipalId=$HybridWorkerPrincipalId")
$bicep = Join-Path $PSScriptRoot 'main.bicep'
if (-not $PSCmdlet.ShouldProcess($ResourceGroup, 'Deploy main.bicep')) {
    Invoke-Az deployment group what-if -g $ResourceGroup -f $bicep -p @paramArgs | Write-Host
    return
}
$deployment = Invoke-Az deployment group create -g $ResourceGroup -f $bicep -p @paramArgs -o json | ConvertFrom-Json
$o = $deployment.properties.outputs
$automationAccount = $o.automationAccountName.value
$storageAccount = $o.storageAccountName.value
$runbookName = $o.runbookName.value
$runtimeEnv = $o.runtimeEnvironmentName.value
Write-Host "Automation account $automationAccount, identity $($o.automationPrincipalId.value), storage $storageAccount, first run $(Format-UtcTime $o.firstRunUtc.value)"

$subId = $account.id
$aaPath = "/subscriptions/$subId/resourceGroups/$ResourceGroup/providers/Microsoft.Automation/automationAccounts/$automationAccount"
$apiVersion = '2023-05-15-preview'

# Package imports run in the background: the PUT returns at once and the import finishes, or fails, minutes later.
# Every import sent is recorded so step 6 can wait for it and send it again if Automation fails it.
$imports = [System.Collections.Generic.List[object]]::new()
$sendImport = {
    param([string] $Name, [string] $Version, [string] $Uri)
    $body = @{ properties = @{ contentLink = @{ uri = $Uri } } } | ConvertTo-Json -Compress
    $null = Invoke-Az rest --method put --url "https://management.azure.com$aaPath/runtimeEnvironments/$runtimeEnv/packages/$($Name)?api-version=$apiVersion" --body $body -o none
}
$queueImport = {
    param([string] $Name, [string] $Version, [string] $Uri)
    & $sendImport $Name $Version $Uri
    $imports.Add([pscustomobject]@{ Name = $Name; Version = $Version; Uri = $Uri; State = 'Importing'; Attempts = 1; Error = $null })
    Write-Host "Import sent: $Name $Version"
}

# 2. Module
if (-not $SkipModuleImport) {
    if ($IntegrityVaultName) { & (Join-Path $repo 'build.ps1') -Task Build, Integrity -VaultName $IntegrityVaultName -KeyName $IntegrityKeyName | Out-Null }
    else { & (Join-Path $repo 'build.ps1') -Task Build | Out-Null }
    $version = (Import-PowerShellDataFile (Join-Path $repo 'TenantKeep.Posture' 'TenantKeep.Posture.psd1')).ModuleVersion
    $staged = Join-Path $repo 'out' 'TenantKeep.Posture' $version
    $zip = Join-Path $repo 'out' "TenantKeep.Posture-$version-unsigned.zip"
    if (Test-Path $zip) { Remove-Item $zip -Force }
    # Automation expects the module folder at the zip root (module.psd1 directly inside).
    Compress-Archive -Path (Join-Path $staged '*') -DestinationPath $zip
    $blobName = "TenantKeep.Posture-$version-$((Get-Date).ToString('yyyyMMddHHmm', [cultureinfo]::InvariantCulture)).zip"
    # The deployer's blob role comes from the same deployment; RBAC can take a minute or two to propagate.
    $attempt = 0
    while ($true) {
        try { $null = Invoke-Az storage blob upload --account-name $storageAccount --container-name modules --name $blobName --file $zip --auth-mode login --overwrite true -o none; break }
        catch { if (++$attempt -ge 8) { throw }; Write-Host "Waiting for blob data access to propagate ($attempt)"; Start-Sleep -Seconds 20 }
    }
    $expiry = (Get-Date).ToUniversalTime().AddHours(2).ToString('yyyy-MM-ddTHH:mmZ', [cultureinfo]::InvariantCulture)
    $sas = (Invoke-Az storage blob generate-sas --account-name $storageAccount --container-name modules --name $blobName --permissions r --expiry $expiry --auth-mode login --as-user --full-uri -o tsv) | Select-Object -Last 1
    $sas = [string]$sas
    $sas = $sas.Trim('"')
    & $queueImport 'TenantKeep.Posture' $version $sas

    # 3. Dependency from the Gallery
    & $queueImport 'Microsoft.Graph.Authentication' $GraphAuthenticationVersion "https://www.powershellgallery.com/api/v2/package/Microsoft.Graph.Authentication/$GraphAuthenticationVersion"
    if ($IncludePosture) {
        # The collectors' session modules. A job started before they finish runs without them and skips those domains.
        # Az.ResourceGraph comes with the runtime's Az rollup; a separately imported newer version needs a newer Az.Accounts and breaks the import.
        foreach ($pkg in @(@('ExchangeOnlineManagement', $ExchangeOnlineManagementVersion), @('PnP.PowerShell', $PnPPowerShellVersion), @('MicrosoftTeams', $MicrosoftTeamsVersion))) {
            & $queueImport $pkg[0] $pkg[1] "https://www.powershellgallery.com/api/v2/package/$($pkg[0])/$($pkg[1])"
        }
    }
}

# 4. Runbook content
$runbookFile = Join-Path $repo 'deploy' 'schedules' 'automation-runbook.ps1'
$null = Invoke-Az automation runbook replace-content -g $ResourceGroup --automation-account-name $automationAccount -n $runbookName --content "@$runbookFile" -o none
$null = Invoke-Az automation runbook publish -g $ResourceGroup --automation-account-name $automationAccount -n $runbookName -o none
Write-Host "Published runbook $runbookName"
if ($IncludePosture) {
    $postureRunbook = $o.postureRunbookName.value
    $postureFile = Join-Path $repo 'deploy' 'schedules' 'posture-runbook.ps1'
    $null = Invoke-Az automation runbook replace-content -g $ResourceGroup --automation-account-name $automationAccount -n $postureRunbook --content "@$postureFile" -o none
    $null = Invoke-Az automation runbook publish -g $ResourceGroup --automation-account-name $automationAccount -n $postureRunbook -o none
    Write-Host "Published runbook $postureRunbook"
    if ($ClientFolder) {
        # profile.json, brand.json, exceptions.json, tenantkeep.lic; hybrid/ad-* for hybrid tenants.
        foreach ($f in (Get-ChildItem -Path $ClientFolder -File -Recurse | Where-Object { $_.Name -in 'profile.json', 'brand.json', 'exceptions.json', 'tenantkeep.lic' -or $_.Name -like 'ad-*' })) {
            $rel = $f.FullName.Substring((Resolve-Path $ClientFolder).Path.Length).TrimStart('/', '\') -replace '\\', '/'
            if ($f.Name -like 'ad-*' -and $rel -notlike 'hybrid/*') { $rel = "hybrid/$($f.Name)" }
            $null = Invoke-Az storage blob upload --account-name $storageAccount --container-name client --name $rel --file $f.FullName --auth-mode login --overwrite true -o none
            Write-Host "Uploaded client/$rel"
        }
    }
}

# 5. Link the schedule (only once the runbook has a published version, which is why it is not in Bicep).
$scheduleName = $o.scheduleName.value
$links = (Invoke-Az rest --method get --url "https://management.azure.com$aaPath/jobSchedules?api-version=2023-11-01" -o json | ConvertFrom-Json).value
$linked = $links | Where-Object { $_.properties.runbook.name -eq $runbookName -and $_.properties.schedule.name -eq $scheduleName }
if (-not $linked) {
    $linkId = [guid]::NewGuid().ToString()
    $body = @{ properties = @{ runbook = @{ name = $runbookName }; schedule = @{ name = $scheduleName } } } | ConvertTo-Json -Compress
    $null = Invoke-Az rest --method put --url "https://management.azure.com$aaPath/jobSchedules/$linkId`?api-version=2023-11-01" --body $body -o none
    Write-Host "Linked schedule $scheduleName to $runbookName"
}
else { Write-Host "Schedule $scheduleName already linked" }
if ($IncludePosture) {
    # The posture schedule starts the runbook in the sandbox, or on a Hybrid Runbook Worker group when one is named.
    # A link cannot be changed, so one that points at the other place is removed and made again.
    $postureSchedule = $o.postureScheduleName.value
    $plinked = @($links | Where-Object { $_.properties.runbook.name -eq $postureRunbook -and $_.properties.schedule.name -eq $postureSchedule })
    $runOn = [string]$HybridWorkerGroup
    $linkPosture = $true
    if ($runOn) {
        try { $null = Invoke-Az rest --method get --url "https://management.azure.com$aaPath/hybridRunbookWorkerGroups/$runOn`?api-version=2023-11-01" -o none }
        catch {
            Write-Warning "Hybrid Runbook Worker group '$runOn' is not in $automationAccount. Create the group and add a worker to it (docs/scheduling.md), then run this script again. The posture schedule was left as it is."
            $linkPosture = $false
        }
    }
    if ($linkPosture) {
        foreach ($old in @($plinked | Where-Object { [string]$_.properties.runOn -ne $runOn })) {
            $null = Invoke-Az rest --method delete --url "https://management.azure.com$aaPath/jobSchedules/$(($old.id -split '/')[-1])`?api-version=2023-11-01" -o none
            Write-Host "Removed the link that started $postureRunbook $(if ([string]$old.properties.runOn) { "on $($old.properties.runOn)" } else { 'in the sandbox' })"
        }
        if (@($plinked | Where-Object { [string]$_.properties.runOn -eq $runOn }).Count -eq 0) {
            $properties = @{ runbook = @{ name = $postureRunbook }; schedule = @{ name = $postureSchedule } }
            if ($runOn) { $properties.runOn = $runOn }
            $body = @{ properties = $properties } | ConvertTo-Json -Compress
            $null = Invoke-Az rest --method put --url "https://management.azure.com$aaPath/jobSchedules/$([guid]::NewGuid())`?api-version=2023-11-01" --body $body -o none
            Write-Host "Linked schedule $postureSchedule to $postureRunbook$(if ($runOn) { ", to run on $runOn" })"
        }
        else { Write-Host "Schedule $postureSchedule already linked$(if ($runOn) { ", to run on $runOn" })" }
    }
}

# 6. Wait for the imports. Automation has failed a good import on its side (a 500 or a timeout while storing the content)
# and passed the same import on the next try, so a failed import is sent again, twice at most.
if ($imports.Count -gt 0) {
    Write-Host "Waiting for $($imports.Count) package $(if ($imports.Count -eq 1) { 'import' } else { 'imports' }) in $runtimeEnv (up to $ImportWaitMinutes minutes)"
    $deadline = (Get-Date).AddMinutes($ImportWaitMinutes)
    while (@($imports | Where-Object State -EQ 'Importing').Count -gt 0 -and (Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 20
        foreach ($p in @($imports | Where-Object State -EQ 'Importing')) {
            $pkg = Invoke-Az rest --method get --url "https://management.azure.com$aaPath/runtimeEnvironments/$runtimeEnv/packages/$($p.Name)?api-version=$apiVersion" -o json | ConvertFrom-Json
            $state = [string]$pkg.properties.provisioningState
            if ($state -eq 'Succeeded') { $p.State = 'Succeeded'; Write-Host "  $($p.Name) $($p.Version): imported" }
            elseif ($state -eq 'Failed') {
                $reason = (([string]$pkg.properties.error.message) -split '\r?\n|   at ')[0]
                if ($p.Attempts -lt 3) {
                    Write-Host "  $($p.Name) $($p.Version): failed on Automation's side, sending it again ($($p.Attempts) of 2): $reason"
                    $p.Attempts++
                    & $sendImport $p.Name $p.Version $p.Uri
                }
                else { $p.State = 'Failed'; $p.Error = $reason }
            }
        }
    }
    foreach ($p in @($imports | Where-Object State -EQ 'Importing')) { $p.State = 'Still importing' }
    Write-Host ''
    foreach ($p in $imports) { Write-Host ('  {0,-32} {1,-10} {2}{3}' -f $p.Name, $p.Version, $p.State, $(if ($p.Error) { ": $($p.Error)" })) }
}
$notReady = @($imports | Where-Object State -NE 'Succeeded')

Write-Host ''
Write-Host 'Next, once, as a Global Administrator of the tenant:'
# The grant script refuses without these; with -IncludePosture it also assigns Global Reader, which needs the third.
Write-Host "  Connect-MgGraph -TenantId $($account.tenantId) -Scopes AppRoleAssignment.ReadWrite.All, Application.Read.All$(if ($IncludePosture) { ', RoleManagement.ReadWrite.Directory' })$(if ($IncludePosture -and $IncludePowerBI) { ', Group.ReadWrite.All' }) -NoWelcome"
Write-Host "  ./deploy/automation/Grant-ManagedIdentityGraphRole.ps1 -TenantId $($account.tenantId) -PrincipalId $($o.automationPrincipalId.value)$(if ($EmailTo) { ' -IncludeMailSend' })$(if ($IncludePosture) { ' -IncludePosture' })$(if ($IncludePosture -and $SharePointAdminUrl) { ' -IncludeSharePointAdminRead' })$(if ($IncludePosture -and $IncludePowerBI) { ' -IncludePowerBI' })"
if ($IncludePosture -and $IncludePowerBI) { Write-Host '  (-IncludePowerBI puts the identity in a security group and grants nothing. A Fabric administrator then names that group in the Fabric admin portal, Tenant settings, Admin API settings, "Service principals can access read-only admin APIs".)' }
if ($IncludePosture -and $SharePointAdminUrl) { Write-Host '  (-IncludeSharePointAdminRead grants Sites.FullControl.All on SharePoint Online, which the site list needs. Its help says what that means; leave -SharePointAdminUrl out to do without.)' }
if ($IncludePosture -and $HybridWorkerGroup) {
    Write-Host "  The posture runbook runs on the worker group $HybridWorkerGroup, as the identity of the worker machine: grant that identity the same roles,"
    Write-Host "  ./deploy/automation/Grant-ManagedIdentityGraphRole.ps1 -TenantId $($account.tenantId) -PrincipalId $(if ($HybridWorkerPrincipalId) { $HybridWorkerPrincipalId } else { '<object id of the worker machine''s identity>' }) -IncludePosture"
    if (-not $HybridWorkerPrincipalId) { Write-Host '  and run this script again with -HybridWorkerPrincipalId <that id>, so it can read and write the storage containers and read the Purview certificate.' }
}
$after = $(if ($notReady) { ' (once the imports above show Succeeded)' } else { '' })
Write-Host "Then start a job$($after): az automation runbook start -g $ResourceGroup --automation-account-name $automationAccount -n $runbookName"
if ($IncludePosture) {
    Write-Host "Purview (once): ./deploy/setup/New-PosturePurviewApp.ps1 -ResourceGroup $ResourceGroup -AutomationAccount $automationAccount -VaultName $($o.purviewVaultName.value)"
    Write-Host "Posture run$($after): az automation runbook start -g $ResourceGroup --automation-account-name $automationAccount -n $postureRunbook$(if ($HybridWorkerGroup) { " --run-on $HybridWorkerGroup" })   (after the Azure Reader roles)"
}
if ($notReady) {
    Write-Host ''
    Write-Host 'To send an import again:'
    foreach ($p in $notReady) {
        # The module's own link is a user-delegation SAS; it is not printed. Rerunning the script uploads and imports it again.
        if ($p.Name -eq 'TenantKeep.Posture') { Write-Host '  TenantKeep.Posture: run this script again with the same parameters'; continue }
        $body = (@{ properties = @{ contentLink = @{ uri = $p.Uri } } } | ConvertTo-Json -Compress) -replace "'", "''"
        Write-Host "  az rest --method put --url `"https://management.azure.com$aaPath/runtimeEnvironments/$runtimeEnv/packages/$($p.Name)?api-version=$apiVersion`" --body '$body' -o none"
    }
}

[pscustomobject]@{
    ResourceGroup     = $ResourceGroup
    AutomationAccount = $automationAccount
    PrincipalId       = $o.automationPrincipalId.value
    StorageAccount    = $storageAccount
    ContainerUrl      = $o.containerUrl.value
    Runbook           = $runbookName
    FirstRunUtc       = $o.firstRunUtc.value
}
if ($notReady) { throw "Package import not finished in ${runtimeEnv}: $(($notReady | ForEach-Object { "$($_.Name) ($($_.State))" }) -join ', '). Everything else is deployed." }
