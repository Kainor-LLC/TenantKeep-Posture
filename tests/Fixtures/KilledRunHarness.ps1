# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
<#
.SYNOPSIS
    Runs Start-PostureRun or Resume-PostureRun in a process of its own, with every Microsoft call answered by a
    made-up tenant, so that tests/ResumeAfterKill.Tests.ps1 can kill the process part-way and resume it.
.DESCRIPTION
    Nothing here signs in or reaches the network. The module's own seams are replaced in the module's scope:
      - Invoke-MgGraphRequest, under Invoke-PostureGraphRequest, so the wrapper's paging and the list cursor are the
        module's own. Routes come from tests/Fixtures/GraphFixture.ps1, with the Intune device list paged over many
        pages; a route the fixture lacks throws, which the run records as a failed step.
      - Invoke-PostureExoCommand, answered from ExchangeFixture.ps1 and PurviewFixture.ps1, with a mailbox list long
        enough to be killed in.
      - Resolve-PostureDnsRecord, the sign-ins (Connect-PostureSession, Connect-PostureService, Get-PostureToken),
        Get-MgContext and the session tests, the role check, the tenant size and the token service.
      - Start-PostureChildCollection, so the second process Start-PostureRun starts for Exchange and Purview runs this
        file too, with the same answers.
    Every answered call is written to calls-<process id>.log in TKP_KILL_CONTROL: the collector it was made for, the
    kind (graph or exo) and what was asked. TKP_KILL_HANG names a place to stop and wait for the kill:
    'graph:managedDevices:<page>' when that page of the Intune device list is asked for, or
    'exo:Get-EXOMailbox:<row>' before that mailbox is handed over. There the process writes hung.json (its process id
    and where) and waits; it gives up and throws after ten minutes, so a test that fails never leaves it behind.
.PARAMETER Mode
    Run (Start-PostureRun), Resume (Resume-PostureRun) or Child (the second process, started by Start-PostureRun).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [ValidateSet('Run', 'Resume', 'Child')] [string] $Mode,
    [string] $Client,
    [string] $OutRoot,
    [string] $Name,
    [string] $Folder,
    # Comma-separated: a process started with -File passes one string.
    [string] $Collector = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$control = $env:TKP_KILL_CONTROL
if (-not $control -or -not (Test-Path -LiteralPath $control -PathType Container)) { throw 'TKP_KILL_CONTROL must name an existing folder.' }

Import-Module (Join-Path $PSScriptRoot '..' '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
$module = Get-Module TenantKeep.Posture

. $module {
    param([string] $Fixtures, [string] $Control, [string] $Harness)
    # The made-up tenant.
    . (Join-Path $Fixtures 'GraphFixture.ps1')
    . (Join-Path $Fixtures 'ExchangeFixture.ps1')
    . (Join-Path $Fixtures 'PurviewFixture.ps1')
    $env:TKP_TEST_PIM = 'ok'
    $script:TkpControl = $Control
    $script:TkpTenant = '77777777-7777-7777-7777-777777777777'
    $script:TkpScopes = @('Policy.Read.All', 'Directory.Read.All', 'Group.Read.All', 'User.Read.All', 'AuditLog.Read.All', 'OnPremDirectorySynchronization.Read.All',
        'UserAuthenticationMethod.Read.All', 'RoleManagement.Read.Directory', 'IdentityRiskyUser.Read.All', 'IdentityRiskEvent.Read.All',
        'DeviceManagementManagedDevices.Read.All', 'DeviceManagementConfiguration.Read.All', 'DeviceManagementServiceConfig.Read.All', 'DeviceManagementApps.Read.All',
        'BitLockerKey.ReadBasic.All', 'AttackSimulation.Read.All', 'AccessReview.Read.All', 'EntitlementManagement.Read.All', 'LifecycleWorkflows.Read.All',
        'PrivilegedEligibilitySchedule.Read.AzureADGroup', 'AdministrativeUnit.Read.All', 'SharePointTenantSettings.Read.All', 'DeviceManagementRBAC.Read.All',
        'SecurityIdentitiesHealth.Read.All', 'SecurityIdentitiesSensors.Read.All', 'ServiceHealth.Read.All', 'ServiceMessage.Read.All', 'Domain-InternalFederation.Read.All', 'NetworkAccess.Read.All',
        'AgentIdentity.Read.All', 'AgentIdentityBlueprint.Read.All', 'AgentIdentityBlueprintPrincipal.Read.All', 'BackupRestore-Configuration.Read.All')
    # An unsigned token with the tenant and scopes, as the broker would hand the second process: only its claims are read.
    $b64 = { param([string] $Text) [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Text)).TrimEnd('=').Replace('+', '-').Replace('/', '_') }
    $script:TkpToken = "$(& $b64 '{"alg":"none"}').$(& $b64 (@{ tid = $script:TkpTenant; scp = ($script:TkpScopes -join ' ') } | ConvertTo-Json -Compress)).x"
    $script:TkpHang = [string]$env:TKP_KILL_HANG

    function script:Write-TkpCall {
        param([string] $Kind, [string] $Target)
        [System.IO.File]::AppendAllText((Join-Path $script:TkpControl "calls-$PID.log"), "$([string]$script:PostureCurrentCollector)`t$Kind`t$Target`n")
    }
    function script:Wait-TkpKill {
        param([string] $Where)
        $signal = Join-Path $script:TkpControl 'hung.json'
        $tmp = "$signal.tmp-$PID"
        [System.IO.File]::WriteAllText($tmp, (@{ pid = $PID; where = $Where } | ConvertTo-Json -Compress))
        [System.IO.File]::Move($tmp, $signal, $true)
        $clock = [System.Diagnostics.Stopwatch]::StartNew()
        while ($clock.Elapsed.TotalSeconds -lt 600) { Start-Sleep -Milliseconds 100 }
        throw "The test harness waited ten minutes at $Where to be killed, and was not."
    }

    # Graph, below the module's wrapper. The Intune device list is 14 pages of 4; every other route is the fixture's.
    # The list saves its cursor after page 10. Page 11's devices carry long model names: about a megabyte, so that what
    # is written after the cursor reaches the disk before a kill at page 12, as ten pages of a large tenant do.
    $script:TkpDevicePages = 14
    $script:TkpLongModel = 'Book ' + ('x' * 300000)
    function script:Invoke-MgGraphRequest {
        [CmdletBinding()]
        param([string] $Uri, [string] $Method = 'GET', $Body, [string] $OutputType, [string] $ContentType, [hashtable] $Headers, [string] $OutputFilePath)
        $path = [uri]::UnescapeDataString(([uri]$Uri).PathAndQuery) -replace '^/(v1\.0|beta)/', ''
        Write-TkpCall -Kind graph -Target $path
        if ($path -match '^deviceManagement/managedDevices\?(.*)$') {
            $page = $(if ($Matches[1] -match '\$skiptoken=page(\d+)') { [int]$Matches[1] } else { 1 })
            if ($script:TkpHang -eq "graph:managedDevices:$page") { Wait-TkpKill -Where "Intune devices page $page" }
            $value = @(foreach ($i in 1..4) {
                    $n = ($page - 1) * 4 + $i
                    @{ id = "md$n"; deviceName = "DEVICE-$n"; userPrincipalName = "user$n@contoso.example"; operatingSystem = $(if ($n % 3) { 'Windows' } else { 'iOS' }); osVersion = "10.0.26100.$($n % 5)"
                        complianceState = $(if ($n % 4) { 'compliant' } else { 'noncompliant' }); managementAgent = 'mdm'; joinType = 'azureADJoined'; deviceEnrollmentType = 'windowsAzureADJoin'; managedDeviceOwnerType = 'company'
                        autopilotEnrolled = ($n % 2 -eq 0); isEncrypted = $true; isSupervised = $false; lastSyncDateTime = '2026-11-20T08:00:00Z'; enrolledDateTime = '2026-01-15T08:00:00Z'
                        manufacturer = 'Contoso'; model = $(if ($page -eq 11) { $script:TkpLongModel } else { 'Book' }); serialNumber = "SN$n"; azureADDeviceId = "aad-$n"; skuFamily = $null; configurationManagerClientEnabledFeatures = $null
                    }
                })
            $answer = @{ value = $value }
            if ($page -lt $script:TkpDevicePages) { $answer['@odata.nextLink'] = "https://graph.microsoft.com/beta/deviceManagement/managedDevices?`$skiptoken=page$($page + 1)" }
            return $answer
        }
        if ($path -match '^security/attackSimulation/simulations') { return @{ value = @() } }
        try { return (& $script:GraphRoute $Uri $Body) }
        catch { [System.IO.File]::AppendAllText((Join-Path $script:TkpControl "unexpected-$PID.log"), "graph`t$path`n"); throw }
    }
    function script:Get-MgContext { [pscustomobject]@{ TenantId = $script:TkpTenant; Account = 'admin@contoso.example'; AuthType = 'Delegated'; Scopes = $script:TkpScopes } }

    # Exchange and Security & Compliance, at the module's one entry point for them.
    function script:Invoke-PostureExoCommand {
        [CmdletBinding()]
        param([string] $Name, [hashtable] $Parameters = @{}, [scriptblock] $OnItem)
        Add-PostureCallRecord -Service exchange -Method cmdlet -Target $Name
        Write-TkpCall -Kind exo -Target $Name
        $items = @(switch ($Name) {
                'Get-EXOMailbox' {
                    foreach ($n in 1..300) { [pscustomobject]@{ UserPrincipalName = "user$n@contoso.example"; DisplayName = "User $n"; RecipientTypeDetails = $(if ($n % 10) { 'UserMailbox' } else { 'SharedMailbox' }); LitigationHoldEnabled = ($n % 7 -eq 0); InPlaceHolds = @(); ArchiveStatus = 'None'; ForwardingSmtpAddress = $(if ($n % 50 -eq 0) { "smtp:out$n@fabrikam.example" } else { $null }); ForwardingAddress = $null; DeliverToMailboxAndForward = $false; AuditEnabled = $true; WhenMailboxCreated = [datetime]'2025-03-01T00:00:00Z'; ExternalDirectoryObjectId = "obj-$n" } }
                }
                'Get-EXOCASMailbox' {
                    foreach ($n in 1..300) { [pscustomobject]@{ PrimarySmtpAddress = "user$n@contoso.example"; ActiveSyncEnabled = $true; ImapEnabled = ($n % 9 -eq 0); PopEnabled = $false; SmtpClientAuthenticationDisabled = $null; OWAEnabled = $true; MAPIEnabled = $true; EwsEnabled = $true } }
                }
                default { if ([string]$script:PostureCurrentCollector -eq 'Purview') { Get-PurviewFixtureObject -Name $Name } else { Get-ExchangeFixtureObject -Name $Name } }
            })
        if (-not $OnItem) { return $items }
        $row = 0
        foreach ($item in $items) {
            $row++
            if ($script:TkpHang -eq "exo:$($Name):$row") { Wait-TkpKill -Where "$Name row $row" }
            & $OnItem $item
        }
    }
    function script:Resolve-PostureDnsRecord { [CmdletBinding()] param([string] $Name, [string] $Type = 'TXT') Write-TkpCall -Kind dns -Target "$Type $Name"; @(Get-ExchangeFixtureDnsRecord -Name $Name -Type $Type) }
    function script:Test-PostureExoSession { [CmdletBinding()] param([string] $TenantId) $true }
    function script:Test-PosturePurviewSession { [CmdletBinding()] param([string] $TenantId) $true }

    # The sign-ins, and what Start-PostureRun asks before it collects.
    function script:Connect-PostureSession {
        [CmdletBinding()]
        param([string] $TenantId, [switch] $DeviceCode, [switch] $NoBrowser, [switch] $Services, [switch] $SharePoint, [string] $ClientId)
        $script:PostureSession = @{ clientId = 'aaaaaaaa-0000-0000-0000-00000000000a'; tenantId = $script:TkpTenant; tenantName = 'contoso'; account = 'admin@contoso.example'; refreshToken = ''; signedInUtc = [datetime]::UtcNow; tokens = @{ graph = @{ accessToken = $script:TkpToken; expiresUtc = [datetime]::UtcNow.AddHours(1); scope = '' } } }
        @{ tenantId = $script:TkpTenant; tenantName = 'contoso'; tenantDisplayName = 'Contoso'; account = 'admin@contoso.example'; clientId = 'aaaaaaaa-0000-0000-0000-00000000000a'; scopes = $script:TkpScopes; expiresUtc = [datetime]::UtcNow.AddHours(1) }
    }
    function script:Connect-PostureService { [CmdletBinding()] param([string] $Name) Write-TkpCall -Kind connect -Target $Name }
    function script:Get-PostureToken { [CmdletBinding()] param([string] $Resource, [switch] $Force) $script:TkpToken }
    function script:Test-PostureModuleRequirement { [CmdletBinding()] param([string] $Name) @{ name = $Name; installed = '9.9.9'; tested = '9.9.9'; status = 'ok'; collectors = @(); install = ''; message = ''; note = '' } }
    function script:Get-PostureSignedInRole { [CmdletBinding()] param() @() }
    function script:Test-PostureRoleCoverage { [CmdletBinding()] param([string[]] $Collector, $HeldRole) @() }
    function script:Get-PostureTenantSize { [CmdletBinding()] param() @{ users = 300; devices = 100; groups = 5 } }
    function script:Start-PostureTokenServer { [CmdletBinding(SupportsShouldProcess)] param([string[]] $Resource) if ($PSCmdlet.ShouldProcess('the token service', 'Not started in this test')) { $null } }
    function script:Get-PostureHomeRoot { [CmdletBinding()] param() [string]$env:TKP_KILL_HOME }

    # The second process runs this file too.
    $script:TkpStartChild = ${function:Start-PostureChildCollection}
    $script:TkpChildCommand = "& '$($Harness -replace "'", "''")' -Mode Child; exit `$LASTEXITCODE"
    function script:Start-PostureChildCollection {
        [CmdletBinding(SupportsShouldProcess)]
        param([hashtable] $Request, [string] $Command, [switch] $NoWait)
        if ($PSCmdlet.ShouldProcess('the second process', 'Start')) { & $script:TkpStartChild -Request $Request -Command $script:TkpChildCommand -NoWait:$NoWait -Confirm:$false }
    }
} -Fixtures $PSScriptRoot -Control $control -Harness $PSCommandPath

switch ($Mode) {
    'Child' { exit [int](& $module { Invoke-PostureChildCollection }) }
    'Run' {
        $null = Start-PostureRun -Client $Client -OutRoot $OutRoot -Name $Name -Collector @($Collector -split ',' | Where-Object { $_ }) -NoBrowser -AllowSleep -SkipReport -Confirm:$false
    }
    'Resume' {
        $result = [ordered]@{ recollected = @(); warnings = @(); error = '' }
        try {
            $r = Resume-PostureRun -Path $Folder -NoBrowser -AllowSleep -PassThru -Confirm:$false -WarningVariable resumeWarnings
            $result.recollected = @($r.Recollected)
        }
        catch { $result.error = [string]$_.Exception.Message }
        $result.warnings = @($resumeWarnings | ForEach-Object { [string]$_ })
        [System.IO.File]::WriteAllText((Join-Path $control 'resume.json'), ($result | ConvertTo-Json -Depth 5))
        if ($result.error) { exit 1 }
    }
}
exit 0
